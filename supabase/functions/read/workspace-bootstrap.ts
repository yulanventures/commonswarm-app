/**
 * Single-RTT human workspace bootstrap read resource (`workspace_bootstrap`).
 *
 * Replaces the initial waterfall of separate human reads (workspaces,
 * conversations, members, roster, and initial conversation history) with one
 * strictly sequential read-only transaction under `swarm_read` and the caller's
 * verified JWT claims.
 */
import type postgres from "npm:postgres@3.4.9";
import { executeConversationRead } from "./conversations.ts";

const AGENT_TOKEN_RE = /^swm_agt_[A-Za-z0-9_-]{43}$/;
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export const WORKSPACE_BOOTSTRAP_RESOURCE = "workspace_bootstrap" as const;
export const WORKSPACE_BOOTSTRAP_DEFAULT_LIMIT = 50;
export const WORKSPACE_BOOTSTRAP_MAX_LIMIT = 100;

const WORKSPACE_BOOTSTRAP_ALLOWED_KEYS = new Set([
  "resource",
  "workspace_id",
  "conversation_id",
  "limit",
]);

/** Exact column projections matching PostgREST `swarm_read` views. */
export const WORKSPACE_BOOTSTRAP_WORKSPACE_COLUMNS = Object.freeze([
  "workspace_id",
  "name",
  "archived_at",
  "org_id",
  "org_display_name",
  "lead_agent_principal_id",
  "channel_creation_policy",
] as const);

export const WORKSPACE_BOOTSTRAP_MEMBER_COLUMNS = Object.freeze([
  "workspace_id",
  "user_id",
  "display_name",
  "role",
] as const);

export const WORKSPACE_BOOTSTRAP_AGENT_COLUMNS = Object.freeze([
  "principal_id",
  "workspace_id",
  "owner_user_id",
  "name",
  "created_at",
  "revoked_at",
  "model",
  "managed_at",
  "transport",
  "turn_only",
  "is_thread_agent",
] as const);

export interface WorkspaceBootstrapReadRequest {
  resource: typeof WORKSPACE_BOOTSTRAP_RESOURCE;
  workspace_id: string | null;
  conversation_id: string | null;
  limit: number;
}

export interface WorkspaceBootstrapResponse {
  [key: string]: unknown;
  workspaces: Record<string, unknown>[];
  workspace_id: string | null;
  conversations: Record<string, unknown>[];
  initial_conversation_id: string | null;
  messages: unknown[];
  next_after: unknown;
  next_before: unknown;
  members: Record<string, unknown>[];
  agents: Record<string, unknown>[];
}

export type WorkspaceBootstrapAuthResult =
  | { readonly ok: true; readonly userId: string }
  | { readonly ok: false; readonly status: 401 | 403; readonly body: { error: string } };

/**
 * Strictly parses a `workspace_bootstrap` request body.
 * Rejects any unexpected key, malformed UUID, or non-integer/out-of-range limit.
 */
export function parseWorkspaceBootstrapRequest(
  body: Record<string, unknown>,
): WorkspaceBootstrapReadRequest | null {
  if (body.resource !== WORKSPACE_BOOTSTRAP_RESOURCE) return null;
  if (!Object.keys(body).every((key) => WORKSPACE_BOOTSTRAP_ALLOWED_KEYS.has(key))) {
    return null;
  }

  let workspaceId: string | null = null;
  if (body.workspace_id !== undefined && body.workspace_id !== null) {
    if (typeof body.workspace_id !== "string" || !UUID_RE.test(body.workspace_id)) {
      return null;
    }
    workspaceId = body.workspace_id.toLowerCase();
  }

  let conversationId: string | null = null;
  if (body.conversation_id !== undefined && body.conversation_id !== null) {
    if (typeof body.conversation_id !== "string" || !UUID_RE.test(body.conversation_id)) {
      return null;
    }
    conversationId = body.conversation_id.toLowerCase();
  }

  let limit = WORKSPACE_BOOTSTRAP_DEFAULT_LIMIT;
  if (Object.hasOwn(body, "limit") && body.limit !== undefined) {
    if (
      typeof body.limit !== "number" ||
      !Number.isSafeInteger(body.limit) ||
      body.limit < 1 ||
      body.limit > WORKSPACE_BOOTSTRAP_MAX_LIMIT
    ) {
      return null;
    }
    limit = body.limit;
  }

  return {
    resource: WORKSPACE_BOOTSTRAP_RESOURCE,
    workspace_id: workspaceId,
    conversation_id: conversationId,
    limit,
  };
}

/**
 * Strictly human-only auth gate for `workspace_bootstrap`.
 * Rejects agent tokens with 403 credential_kind_forbidden and fails closed
 * via GoTrue `getUser` with 401 unauthenticated for all other non-human tokens.
 */
export async function authorizeWorkspaceBootstrapHuman(
  token: string,
  getUser: (jwt: string) => Promise<{ data: { user: { id?: unknown } | null }; error: unknown }>,
): Promise<WorkspaceBootstrapAuthResult> {
  if (AGENT_TOKEN_RE.test(token)) {
    return { ok: false, status: 403, body: { error: "credential_kind_forbidden" } };
  }
  const { data, error } = await getUser(token);
  const rawUserId = data?.user?.id;
  if (error || typeof rawUserId !== "string" || !UUID_RE.test(rawUserId)) {
    return { ok: false, status: 401, body: { error: "unauthenticated" } };
  }
  return { ok: true, userId: rawUserId.toLowerCase() };
}

/**
 * Executes all bootstrap queries strictly sequentially on a single `postgres.js`
 * transaction handle with `swarm_read` role and caller JWT claims already installed.
 */
export async function executeWorkspaceBootstrapRead(
  tx: postgres.TransactionSql,
  req: WorkspaceBootstrapReadRequest,
): Promise<WorkspaceBootstrapResponse> {
  const workspaces: Record<string, unknown>[] = await tx<Record<string, unknown>[]>`
    SELECT
      workspace_id,
      name,
      archived_at,
      org_id,
      org_display_name,
      lead_agent_principal_id,
      channel_creation_policy,
      CASE WHEN ${req.workspace_id === null}::boolean THEN workspace_id IN (
        SELECT workspace_id FROM swarm_read.my_automatic_thread_workspaces
      ) ELSE false END AS has_my_thread
    FROM swarm_read.workspaces
    WHERE archived_at IS NULL
    ORDER BY workspace_id ASC
  `;
  // Keep the rail in its original order. With no preference, choose a workspace
  // only if it uniquely contains the caller's threads. Never return the hint.
  const mine = workspaces.filter((ws) => !ws.archived_at && ws.has_my_thread === true);
  const activeWorkspaces = workspaces.filter((ws) => !ws.archived_at)
    .map(({ has_my_thread: _hint, ...workspace }) => workspace);
  const requestedWs = req.workspace_id !== null
    ? activeWorkspaces.find(
      (ws: Record<string, unknown>) =>
        typeof ws.workspace_id === "string" &&
        ws.workspace_id.toLowerCase() === req.workspace_id,
    )
    : undefined;
  const targetWs = requestedWs ?? (req.workspace_id === null && mine.length === 1 ? mine[0] : null)
    ?? activeWorkspaces[0] ?? null;
  const targetWorkspaceId =
    targetWs !== null && typeof targetWs.workspace_id === "string"
      ? targetWs.workspace_id.toLowerCase()
      : null;

  if (targetWorkspaceId === null) {
    return {
      workspaces: activeWorkspaces,
      workspace_id: null,
      conversations: [],
      initial_conversation_id: null,
      messages: [],
      next_after: null,
      next_before: null,
      members: [],
      agents: [],
    };
  }

  const convResult = await executeConversationRead(tx, {
    resource: "conversations",
    workspace_id: targetWorkspaceId,
    include_archived: false,
  });

  const members = await tx<Record<string, unknown>[]>`
    SELECT
      workspace_id,
      user_id,
      display_name,
      role
    FROM swarm_read.member_profiles
    WHERE workspace_id = ${targetWorkspaceId}::uuid
    ORDER BY user_id ASC
  `;

  // Parity with PostgREST `swarm_read.agent_principals`: include revoked rows
  // with `revoked_at` so clients resolve historical message author names while
  // filtering live roster entries on `revoked_at === null`.
  const agents = await tx<Record<string, unknown>[]>`
    SELECT
      principal_id,
      workspace_id,
      owner_user_id,
      name,
      created_at,
      revoked_at,
      model,
      managed_at,
      transport,
      turn_only,
      is_thread_agent
    FROM swarm_read.agent_principals
    WHERE workspace_id = ${targetWorkspaceId}::uuid
    ORDER BY principal_id ASC
  `;

  const conversations = Array.isArray(convResult.body.conversations)
    ? (convResult.body.conversations as Record<string, unknown>[])
    : [];
  const requestedConv = req.conversation_id !== null
    ? conversations.find(
      (c) =>
        typeof c.conversation_id === "string" &&
        c.conversation_id.toLowerCase() === req.conversation_id,
    )
    : undefined;
  const defaultConv =
    requestedConv ??
    conversations.find((c) => c.kind === "general") ??
    conversations.find((c) => c.kind === "public_channel" || c.kind === "private_channel") ??
    conversations[0] ??
    null;
  const initialConversationId =
    defaultConv !== null && typeof defaultConv.conversation_id === "string"
      ? defaultConv.conversation_id.toLowerCase()
      : null;

  let messages: unknown[] = [];
  let nextAfter: unknown = null;
  let nextBefore: unknown = null;
  if (initialConversationId !== null) {
    const histResult = await executeConversationRead(tx, {
      resource: "conversation_history",
      workspace_id: targetWorkspaceId,
      conversation_id: initialConversationId,
      before_created_at: null,
      before_id: null,
      after_created_at: null,
      after_id: null,
      limit: req.limit,
      include_mentions: true,
      include_reactions: true,
    });
    if (histResult.status === 200) {
      messages = Array.isArray(histResult.body.messages) ? histResult.body.messages : [];
      nextAfter = histResult.body.next_after ?? null;
      nextBefore = histResult.body.next_before ?? null;
    }
  }

  return {
    workspaces: activeWorkspaces,
    workspace_id: targetWorkspaceId,
    conversations,
    initial_conversation_id: initialConversationId,
    messages,
    next_after: nextAfter,
    next_before: nextBefore,
    members,
    agents,
  };
}
