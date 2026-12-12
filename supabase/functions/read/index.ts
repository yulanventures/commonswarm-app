import {
  retryLocalAuthTransaction,
  verifyAgentSessionProofForRead,
} from "../_shared/agent-auth.ts";
import {
  hasAnySessionProofHeader,
  parseAgentSessionProofHeaders,
  type AgentSessionProofParse,
} from "../../../src/cloud/session-wire.ts";
import { readBoundedJson } from "../_shared/bounded-json.ts";
import {
  HOUSEHOLD_TOOL_REGISTRY,
  parseOptionalReadScopeFilter,
} from "../_shared/protocol.js";
import type { ArtifactReadScope } from "../../../src/protocol/channel-scope.ts";
import {
  commandAllowedOrigins,
  commandPreflight,
  withCommandCors,
} from "../command/cors.ts";
import { createClient } from "npm:@supabase/supabase-js@2.110.8";
import postgres from "npm:postgres@3.4.9";
import { presentsAdminCredential } from "../_shared/admin-credential-boundary.ts";
import { isAdminReadResource, isAdminRecoveryRequest, adminReadRequest, readAdminRecovery, type AdminReadRequest } from "./admin-recovery.ts";
import { withDatabaseTls } from "../_shared/database-options.ts";
import {
  extractSafeDiagnostics,
  formatReadFailureLog,
  newRequestId,
  publicReadErrorBody,
  type ReadHandlerPhase,
} from "./diagnostics.ts";
import {
  CHANNEL_READ_COLUMNS,
  channelSlugProblem,
  chatReadKeys,
  GENERAL_CHANNEL_SLUG,
  normalizeChannelSlug,
  SIGNAL_KINDS as SIGNAL_KIND_LIST,
  unknownChannelMessage,
} from "../_shared/channels.ts";
import { optionalWake } from "../_shared/wake.ts";
import { channelPageDeliverable, fitChannelPage } from "../mcp/channel-page.ts";
import { annotateMemoryReadBody } from "../../../src/protocol/brain-instructions.ts";
import {
  resolveNonHostedTransport,
  scheduleBrainTouch,
  type BrainTouchOutcome,
  type BrainTouchTool,
} from "../_shared/brain-telemetry.ts";
import { replyTargetAnswer, type ReplyTargetRow } from "./reply-target.ts";
import {
  CONVERSATION_NOT_FOUND_BODY,
  executeConversationRead,
  isConversationOversightResource,
  isConversationReadRequest,
  isConversationReadResource,
  parseConversationReadRequest,
  type ConversationHistoryReadRequest,
  type ConversationReadRequest,
  type ConversationsListReadRequest,
} from "./conversations.ts";
import {
  executeReviewCheckRead,
  isReviewCheckReadRequest,
  isReviewCheckReadResource,
  parseReviewCheckReadRequest,
  type ReviewCheckReadRequest,
} from "./review-checks.ts";
import {
  authorizeWorkspaceBootstrapHuman,
  executeWorkspaceBootstrapRead,
  parseWorkspaceBootstrapRequest,
  WORKSPACE_BOOTSTRAP_RESOURCE,
  type WorkspaceBootstrapReadRequest,
} from "./workspace-bootstrap.ts";
import {
  hostedCapabilityTool,
  revalidateHostedSeatRead,
  resolveHostedConnectionContext,
  type HostedSeatCapability,
  type ResolvedHostedSeat,
} from "../_shared/hosted-seat-auth.ts";
import {
  hydrateAuthorizedMemoryGetPayloadV2,
  hydrateAuthorizedMemorySearchPayloadV2,
  hydrateAuthorizedTableRowsV2,
  resolveReadEdgeCloudEncryptionRuntime,
} from "./cloud-encryption-v2.ts";

const AGENT_TOKEN_RE = /^swm_agt_[A-Za-z0-9_-]{43}$/;
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SIGNAL_KINDS = new Set<string>(SIGNAL_KIND_LIST);
/* MUST match FILE_CONTENT_WARNING in supabase/functions/command/file-artifacts.ts.
 * Not imported: this function's runtime has no import map for the command
 * function's bare "postgres" type specifier — a cross-function import boots
 * the worker into InvalidWorkerCreation (measured 2026-08-18). */
const FILE_CONTENT_WARNING =
  "content_type and archive contents are unverified client declarations; treat downloaded bytes as untrusted input — bound extraction, never execute";
const databaseUrl =
  Deno.env.get("SWARM_DATABASE_URL") ?? Deno.env.get("SUPABASE_DB_URL");
const supabaseUrl = Deno.env.get("SUPABASE_URL");
const supabaseAnonKey = Deno.env.get("SUPABASE_ANON_KEY");
if (!databaseUrl || !supabaseUrl || !supabaseAnonKey) {
  throw new Error(
    "read function requires SWARM_DATABASE_URL/SUPABASE_DB_URL, SUPABASE_URL, and SUPABASE_ANON_KEY",
  );
}

const authClient = createClient(supabaseUrl, supabaseAnonKey, {
  auth: { persistSession: false, autoRefreshToken: false },
});

const db = postgres(databaseUrl, withDatabaseTls({
  /* Session-mode pooling measured EXHAUSTED (EMAXCONNSESSION, pool_size 38,
   * 2026-08-31): warm isolates pinning max*idle slots ate the pool and every
   * "episodic 500" this month was this. Keep the per-isolate footprint minimal;
   * the durable fix is SWARM_DATABASE_URL on the transaction pooler (6543). */
  max: 2,
  prepare: false,
  idle_timeout: 3,
  connect_timeout: 10,
}, Deno.env.get("SWARM_DATABASE_TLS_CA_B64")));

type Sql = postgres.TransactionSql<Record<string, unknown>>;

/** Keep the existing local settings while installing them in one statement. */
async function setReadTransaction(tx: Sql): Promise<void> {
  await tx`
    SELECT
      set_config('role', 'swarm_read', true),
      set_config('search_path', 'swarm_read, swarm, pg_catalog', true),
      set_config('lock_timeout', '5s', true)
  `;
}

const decidedReadRefusals = new WeakSet<Response>();
function decidedReadRefusal(response:Response):Response { decidedReadRefusals.add(response); return response; }
class LocalReadRefused extends Error {
  constructor(readonly response:Response) { super('Local read credential refused'); }
}
interface LocalReadProof {
  hash: Uint8Array;
  workspace: string;
  sessionProof?: {
    proofParse: AgentSessionProofParse;
    hasSessionProofHeader: boolean;
    getSettlementExpectation: () => { principalId: string; wasManaged: boolean } | null;
  };
}

function sessionProofReadRefusal(error: string): Response {
  return json(403, {
    error: error === "session_proof_missing"
      ? "session_proof_required"
      : "session_proof_invalid",
  });
}

async function withReadTransaction<T>(
  operation: (tx: Sql) => Promise<T>,
  proof?: LocalReadProof,
  onRollback?: () => void,
): Promise<T> {
  try { return await retryLocalAuthTransaction(()=>db.begin("isolation level read committed", async (tx) => {
    const result=await operation(tx);
    if(proof && result instanceof Response) {
      if(result.status>=400 && !decidedReadRefusals.has(result)) throw new LocalReadRefused(result);
      const current=await tx<{is_revoked:boolean;principal_workspace_id:string}[]>`SELECT is_revoked,principal_workspace_id FROM swarm.agent_delivery_read_context(${proof.hash},${proof.workspace}::uuid)`;
      if(!current[0] || (current[0].is_revoked && current[0].principal_workspace_id===proof.workspace)) throw new LocalReadRefused(json(403,{error:'forbidden'}));
      if(proof.sessionProof && result.status < 400) {
        const expected = proof.sessionProof.getSettlementExpectation();
        if (expected === null) {
          throw new LocalReadRefused(json(403, { error: "session_proof_invalid" }));
        }
        const finalSession = await verifyAgentSessionProofForRead(tx, {
          principalId: expected.principalId,
          workspaceId: proof.workspace,
          proofParse: proof.sessionProof.proofParse,
          hasSessionProofHeader: proof.sessionProof.hasSessionProofHeader,
          lockRows: true,
        });
        if (!finalSession.ok) {
          throw new LocalReadRefused(sessionProofReadRefusal(finalSession.error));
        }
        const isManagedNow = finalSession.managedAt !== null;
        if (expected.wasManaged !== isManagedNow) {
          throw new LocalReadRefused(json(403, {
            error: isManagedNow ? "session_proof_required" : "session_proof_invalid",
          }));
        }
      }
    }
    return result;
  })) as unknown as T; }
  catch(error) {
    onRollback?.();
    if(error instanceof LocalReadRefused) return error.response as T;
    throw error;
  }
}

interface SignalReadRequest {
  resource: "signals";
  workspace_id: string;
  inbox: boolean;
  about: string | null;
  kind: string | null;
  since: string | null;
  in_reply_to?: string | null;
  /**
   * Filter to one channel, by slug. Its OWN Object.hasOwn group: agent bodies
   * always carry in_reply_to, so joining that group would reject every agent
   * read with a 400. It narrows an already-authorized row set and can widen
   * nothing — the view's WHERE is the policy whatever the client asks for.
   */
  channel?: string;
  /**
   * Cursor keys are either both absent (legacy shape/order) or both present.
   * When present: both null pages the full live inbox oldest-first; both valid
   * return rows strictly after (created_at, id) oldest-first. Half-cursors reject.
   */
  after_created_at?: string | null;
  after_id?: string | null;
  cursor_mode: boolean;
  /** Independent bounded progression cursor for open_system_alerts reconciliation (inbox only). */
  alert_after_created_at?: string | null;
  alert_after_id?: string | null;
  limit: number;
  include_stale: boolean;
  /**
   * Its OWN Object.hasOwn group, absent from every installed client's body. True asks for each
   * row's mentions as stored. Absent or false with inbox: true, a row that reaches this agent only
   * by a mention names the agent in to_agent, so a client that admits only rows addressed to it
   * (0.1.82 to 0.1.97 check, hook check and resume) keeps reading its inbox.
   */
  include_mentions: boolean;
  /** Its own Object.hasOwn group. True adds each row's reactions, grouped by emoji. */
  include_reactions: boolean;
  /**
   * Its own Object.hasOwn group, absent from installed clients' bodies. One message by id, from the
   * same rows the read returns without it: a client reads the message it is replying to, to decide
   * whether the reply goes in the thread or privately. It narrows; it never widens.
   */
  signal_id: string | null;
}

interface MemberReadRequest {
  resource: "members";
  workspace_id: string;
}

interface FileReadRequest {
  resource: "files";
  workspace_id: string;
  require_session_proof?: true;
  scope?: ArtifactReadScope;
  channel?: string;
  channel_id?: string;
}

interface ReceiptReadRequest {
  resource: "delivery_receipts";
  workspace_id: string;
  signal_id: string;
}

interface MyOpenAsksReadRequest {
  resource: "my_open_asks";
  workspace_id: string;
  limit: number;
  after_created_at: string | null;
  after_id: string | null;
}

interface RenewalGrantReadRequest {
  resource: "renewal_grants";
  workspace_id: string;
}

interface HumanInvitationsReadRequest { resource: "human_invitations"; }
interface SeatAdminStatusReadRequest { resource: "seat_admin_status"; }
interface SeatAdminSelfReadRequest { resource: "seat_admin_self"; workspace_id: string; }

interface PendingAccessReadRequest {
  resource: "pending_access";
  workspace_id: string;
}

interface SystemAlertsReadRequest {
  resource: "system_alerts";
  workspace_id: string;
  include_resolved: boolean;
  escalated_only: boolean;
}

/**
 * The channel list for an agent credential.
 *
 * An agent could already create a channel, post into one by name and read one
 * by name; only the enumeration was out of reach, because this function had no
 * channels arm. It is the smallest possible addition: the same tenancy every
 * other resource here takes, and `swarm_read.channels` is already granted to
 * the `swarm_read` role and already gated on `swarm.is_member(workspace_id,
 * auth.uid())`, with the agent owner's claims installed before the query runs.
 * So the widening is the parse arm and the query, and no new visibility.
 */
interface ChannelReadRequest {
  resource: "channels";
  workspace_id: string;
}
interface ChannelMembersReadRequest {
  resource: "channel_members";
  workspace_id: string;
  channel_id: string;
}
/** Channels C3: one channel's whole-workspace messages ("general" = unfiled), paged oldest first. */
interface ChannelMessagesReadRequest {
  resource: "channel_messages";
  workspace_id: string;
  channel: string;
  after_id: string | null;
  limit: number;
  /**
   * The caller's byte budget for the messages, when it delivers every message of the page it gets.
   * Only a read that declares it moves the agent's read position: a caller that sends none (every
   * client before this field) may trim the page after it returns, so its reads never do.
   */
  max_bytes: number | null;
}

const CHANNEL_MESSAGES_KEYS = ["resource", "workspace_id", "channel", "after_id", "limit", "max_bytes"];
const CHANNEL_PAGE_MIN_BYTES = 1024;

function parseChannelMessages(body: Record<string, unknown>): ChannelMessagesReadRequest | null {
  if (body.resource !== "channel_messages" || Object.keys(body).some(key => !CHANNEL_MESSAGES_KEYS.includes(key)) ||
      typeof body.workspace_id !== "string" || !UUID_RE.test(body.workspace_id) || typeof body.channel !== "string") return null;
  const channel = normalizeChannelSlug(body.channel);
  if (channel !== "general" && channelSlugProblem(channel) !== null) return null;
  const afterId = body.after_id ?? null;
  if (afterId !== null && (typeof afterId !== "string" || !UUID_RE.test(afterId))) return null;
  const limit = body.limit ?? 50;
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 50) return null;
  const maxBytes = body.max_bytes ?? null;
  if (maxBytes !== null && (typeof maxBytes !== "number" || !Number.isInteger(maxBytes) ||
      maxBytes < CHANNEL_PAGE_MIN_BYTES || maxBytes > CHANNEL_PAGE_MAX_BYTES)) return null;
  return { resource: "channel_messages", workspace_id: body.workspace_id.toLowerCase(), channel,
    after_id: afterId === null ? null : (afterId as string).toLowerCase(), limit, max_bytes: maxBytes };
}

/** The definer returns only messages every member can already read; see 20261105000002. */
async function channelMessages(tx: Sql, workspaceId: string, input: ChannelMessagesReadRequest): Promise<{ status: number; body: Record<string, unknown> }> {
  const [row] = await tx<{ page: Record<string, unknown> | null }[]>`
    SELECT swarm_read.channel_messages(${workspaceId}::uuid, ${input.channel},
      ${input.after_id}::uuid, ${input.limit}) AS page
  `;
  const page = row?.page;
  if (!page) throw new Error("channel messages unavailable for an authorized caller");
  if (page.error === "cursor_not_found") {
    return { status: 400, body: { error: "invalid_request", message: "after_id must be next.after_id from the previous page." } };
  }
  if (page.error === "channel_not_found") {
    return { status: 404, body: { error: "channel_not_found", message: "There is no channel with that name in this workspace." } };
  }
  let hydratedPage = page;
  if (cloudEncryptionV2ReadRuntime.enabled && Array.isArray(page.messages)) {
    const hydratedMessages = await hydrateAuthorizedTableRowsV2({
      runtime: cloudEncryptionV2ReadRuntime,
      tx,
      workspaceId,
      table: "swarm.signals",
      rows: page.messages as Array<Record<string, unknown>>,
      idKey: "signal_id",
      encryptedColumns: ["body", "about"],
    });
    hydratedPage = { ...page, messages: hydratedMessages };
  }
  return { status: 200, body: boundChannelPage(hydratedPage, input.max_bytes ?? CHANNEL_PAGE_MAX_BYTES) };
}

/**
 * Channels C1b for agents: a channel_read page the caller will deliver whole moves the calling agent's
 * read position there to the last message it returns, so the position never passes a message the
 * caller wasn't given. An empty page only records the read. Callers decide deliverability first; the
 * definer re-admits the caller from the installed claims and moves only forward.
 */
async function advanceChannelRead(tx: Sql, workspaceId: string, channel: string, messages: unknown): Promise<void> {
  const last = Array.isArray(messages) && messages.length > 0
    ? (messages[messages.length - 1] as Record<string, unknown>).signal_id
    : null;
  await tx`SELECT swarm.agent_channel_read_advance(${workspaceId}::uuid, ${channel},
    ${typeof last === "string" ? last : null}::uuid)`;
}

/** Each channel's unread for the calling agent (null when it has no read position yet), by lowercase slug. */
async function agentChannelUnread(tx: Sql, workspaceId: string): Promise<Map<string, boolean | null>> {
  const [row] = await tx<{ unread: Array<{ slug: string; unread: boolean | null }> | null }[]>`
    SELECT swarm_read.agent_channel_unread(${workspaceId}::uuid) AS unread
  `;
  if (!Array.isArray(row?.unread)) throw new Error("channel unread unavailable for an authorized caller");
  return new Map(row.unread.map((entry) => [entry.slug.toLowerCase(), entry.unread]));
}

/**
 * Brain M3: an agent's reads of workspace memory, behind SWARM_BRAIN_MEMORY like the memory
 * commands. The definers (20261107000002) admit the caller again from the installed claims and
 * return only active memories in this workspace. Memory text and evidence links are untrusted
 * data. Hosted seats (M3b) also need SWARM_BRAIN_MEMORY_HOSTED, and each capability reads only
 * its own resource: memory_search or memory_get.
 */
const brainMemoryEnabled = Deno.env.get("SWARM_BRAIN_MEMORY") === "1";
/** Seat admin: off when unset; the status read then answers {enabled:false} only. */
const seatAdminEnabled = Deno.env.get("SWARM_SEAT_ADMIN") === "1";
const brainMemoryHostedEnabled = brainMemoryEnabled && Deno.env.get("SWARM_BRAIN_MEMORY_HOSTED") === "1";
/** PQC Slice D dark opt-in version-aware cloud content decryption (off by default). */
const cloudEncryptionV2ReadRuntime = resolveReadEdgeCloudEncryptionRuntime((name) => Deno.env.get(name));
const MEMORY_QUERY_MAX = 200;
const CHANNEL_NOT_FOUND_READ_BODY = {
  error: "channel_not_found",
  message: "There is no channel with that name or id in this workspace.",
};

/**
 * Resolves an optional channel slug or UUID filter through `swarm_read.channels`
 * (which already enforces `claims_can_access_channel` with `agent_principal_id`).
 * Unknown and inaccessible channels return `{ ok: false }` -> uniform 404.
 */
async function resolveReadableChannelFilter(
  tx: Sql,
  workspaceId: string,
  filter: { readonly channel?: string | null; readonly channel_id?: string | null },
): Promise<{ readonly ok: true; readonly channelId: string | null } | { readonly ok: false }> {
  const slug = filter.channel ?? null;
  const channelId = filter.channel_id ?? null;
  if (slug === null && channelId === null) {
    return { ok: true, channelId: null };
  }
  const rows = await tx<{ channel_id: string }[]>`
    SELECT channel_id
    FROM swarm_read.channels
    WHERE workspace_id = ${workspaceId}::uuid
      AND (
        (${channelId}::uuid IS NOT NULL AND channel_id = ${channelId}::uuid)
        OR (${slug}::text IS NOT NULL AND lower(slug) = lower(${slug}))
      )
    LIMIT 1
  `;
  const resolved = rows[0]?.channel_id ?? null;
  if (resolved === null) return { ok: false };
  return { ok: true, channelId: resolved };
}

interface MemorySearchReadRequest {
  resource: "memory_search";
  workspace_id: string;
  query: string | null;
  limit: number;
  scope?: ArtifactReadScope;
  channel?: string;
  channel_id?: string;
}
interface MemoryGetReadRequest {
  resource: "memory_get";
  workspace_id: string;
  memory_id: string;
}
type MemoryReadRequest = MemorySearchReadRequest | MemoryGetReadRequest;

function isMemoryRead(body: { resource: string }): body is MemoryReadRequest {
  return body.resource === "memory_search" || body.resource === "memory_get";
}

function parseMemoryRead(body: Record<string, unknown>): MemoryReadRequest | null {
  if (typeof body.workspace_id !== "string" || !UUID_RE.test(body.workspace_id)) return null;
  const workspaceId = body.workspace_id.toLowerCase();
  if (body.resource === "memory_get") {
    if (!exactKeys(body, ["resource", "workspace_id", "memory_id"]) ||
        typeof body.memory_id !== "string" || !UUID_RE.test(body.memory_id)) return null;
    return { resource: "memory_get", workspace_id: workspaceId, memory_id: body.memory_id.toLowerCase() };
  }
  if (
    Object.keys(body).some(
      (key) => !["resource", "workspace_id", "query", "limit", "scope", "channel", "channel_id"].includes(key),
    )
  ) return null;
  const scopeFilter = parseOptionalReadScopeFilter(body);
  if (!scopeFilter.ok || !("filter" in scopeFilter) || scopeFilter.filter === undefined) return null;
  const parsedScope = scopeFilter.filter;
  const raw = body.query ?? null;
  if (raw !== null && typeof raw !== "string") return null;
  const query = raw === null ? "" : raw.trim();
  if (query.length > MEMORY_QUERY_MAX) return null;
  const limit = body.limit ?? 20;
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 50) return null;
  return {
    resource: "memory_search",
    workspace_id: workspaceId,
    query: query === "" ? null : query,
    limit,
    ...(parsedScope.scope !== "merged" ? { scope: parsedScope.scope as ArtifactReadScope } : {}),
    ...(parsedScope.channel !== null ? { channel: parsedScope.channel } : {}),
    ...(parsedScope.channel_id !== null ? { channel_id: parsedScope.channel_id } : {}),
  };
}

async function memoryRead(
  tx: Sql,
  workspaceId: string,
  input: MemoryReadRequest,
): Promise<{ status: number; body: Record<string, unknown> }> {
  if (input.resource === "memory_get") {
    const [row] = await tx<{ result: Record<string, unknown> | null }[]>`
      SELECT swarm_read.memory_get(${workspaceId}::uuid, ${input.memory_id}::uuid) AS result
    `;
    // Unknown, forgotten, purged and other-workspace ids all read the same.
    if (!row?.result) {
      return { status: 404, body: { error: "not_found", message: "No active memory in this workspace has that id." } };
    }
    const hydratedMemory = cloudEncryptionV2ReadRuntime.enabled
      ? await hydrateAuthorizedMemoryGetPayloadV2({
          runtime: cloudEncryptionV2ReadRuntime,
          tx,
          workspaceId,
          memoryId: input.memory_id,
          payload: row.result,
        })
      : row.result;
    return { status: 200, body: annotateMemoryReadBody("memory_get", hydratedMemory) };
  }
  const resolved = await resolveReadableChannelFilter(tx, workspaceId, {
    channel: input.channel ?? null,
    channel_id: input.channel_id ?? null,
  });
  if (!resolved.ok) {
    return { status: 404, body: CHANNEL_NOT_FOUND_READ_BODY };
  }
  const scope: ArtifactReadScope = input.scope ?? "merged";
  const sqlQueryParam = cloudEncryptionV2ReadRuntime.enabled ? null : input.query;
  const [row] = await tx<{ result: Record<string, unknown> | null }[]>`
    SELECT swarm_read.memory_search(
      ${workspaceId}::uuid,
      ${sqlQueryParam},
      ${input.limit},
      ${resolved.channelId}::uuid,
      ${scope}
    ) AS result
  `;
  // The definer admits again from the claims; an agent it doesn't admit here gets nothing.
  if (!row?.result) return { status: 403, body: { error: "forbidden" } };
  if (row.result.error === "channel_not_found") {
    return { status: 404, body: CHANNEL_NOT_FOUND_READ_BODY };
  }
  const hydratedSearch = cloudEncryptionV2ReadRuntime.enabled
    ? await hydrateAuthorizedMemorySearchPayloadV2({
        runtime: cloudEncryptionV2ReadRuntime,
        tx,
        workspaceId,
        query: input.query,
        payload: row.result,
      })
    : row.result;
  return { status: 200, body: annotateMemoryReadBody("memory_search", hydratedSearch) };
}

/**
 * Rows are capped at 50 in SQL; bytes are capped here, keeping whole messages and a cursor to the rest.
 * A caller that delivers pages whole passes its own budget as max_bytes (see ChannelMessagesReadRequest).
 */
const CHANNEL_PAGE_MAX_BYTES = 64 * 1024;
/** The bytes boundChannelPage counts for a page's messages. */
function channelMessagesBytes(messages: unknown): number {
  if (!Array.isArray(messages)) return 0;
  const encoder = new TextEncoder();
  return messages.reduce((total: number, message) => total + encoder.encode(JSON.stringify(message)).length, 0);
}

function boundChannelPage(page: Record<string, unknown>, maxBytes: number): Record<string, unknown> {
  const messages = Array.isArray(page.messages) ? page.messages as Array<Record<string, unknown>> : [];
  const encoder = new TextEncoder();
  let bytes = 0, kept = 0;
  for (const message of messages) {
    const size = encoder.encode(JSON.stringify(message)).length;
    if (kept > 0 && bytes + size > maxBytes) break;
    bytes += size; kept += 1;
  }
  if (kept === messages.length) return page;
  const last = messages[kept - 1]!;
  return { ...page, messages: messages.slice(0, kept),
    next: { after_id: last.signal_id } };
}
interface WakeLeaseReadRequest {
  resource: "agent_wake_lease";
  workspace_id: string;
}

/**
 * Explicit read-contract capability markers for agent-authenticated signals.
 * delivery_claim/ack advertise that the command edge supports the durable path;
 * cursor_after remains so old clients keep the ascending-cursor fallback.
 */
const SIGNAL_CAPABILITIES = {
  sender_owner_relation: 1,
  cursor_after: 1,
} as const;

const HOME_INBOX_SIGNAL_CAPABILITIES = {
  ...SIGNAL_CAPABILITIES,
  delivery_claim: 1,
  delivery_ack: 1,
} as const;

interface ReadAgentContext {
  token_id: string;
  principal_id: string;
  owner_user_id: string;
  principal_workspace_id: string;
  run_id: string;
  device_id: string;
  first_use: boolean;
  membership_revoked_at: Date | null;
  is_revoked: boolean;
  pending_delivery_count: number;
  wake_id: string;
  managed_at: Date | string | null;
}

function json(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

// RFC 7235 §2.1: the auth-scheme is case-INSENSITIVE and is followed by 1*SP,
// so `bearer swm_agt_...` is a well-formed credential. Matching /^Bearer / with
// no `i` rejected it as if no credential had been presented at all — a
// conforming client would have been told its token was missing.
// The command and capability functions carry the identical constant; this one was
// missed when they were fixed, which is why the read path kept refusing a client
// the other two accepted. Keep all three the same.
const BEARER_RE = /^Bearer +([^\s]+)$/i;

function bearer(request: Request): string | null {
  const header = request.headers.get("authorization");
  const match = header ? BEARER_RE.exec(header) : null;
  return match?.[1] ?? null;
}

async function sha256(value: string): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)),
  );
}

function exactKeys(
  value: Record<string, unknown>,
  expected: readonly string[],
): boolean {
  const actual = Object.keys(value).sort();
  const keys = [...expected].sort();
  return actual.length === keys.length &&
    actual.every((key, index) => key === keys[index]);
}

function parseBody(
  value: unknown,
): SignalReadRequest | MemberReadRequest | FileReadRequest | ReceiptReadRequest |
  RenewalGrantReadRequest | PendingAccessReadRequest | SystemAlertsReadRequest | ChannelReadRequest | ChannelMembersReadRequest |
  WakeLeaseReadRequest | AdminReadRequest | HumanInvitationsReadRequest | SeatAdminStatusReadRequest | SeatAdminSelfReadRequest | WorkspaceBootstrapReadRequest | {resource:"workspaces";workspace_id:string} |
  {resource:"roster";workspace_id:string} | ChannelMessagesReadRequest | MemoryReadRequest | ConversationReadRequest | ReviewCheckReadRequest | MyOpenAsksReadRequest | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const body = value as Record<string, unknown>;
  if (body.resource === "workspaces" && exactKeys(body,["resource","workspace_id"]) && typeof body.workspace_id === "string" && UUID_RE.test(body.workspace_id)) return {resource:"workspaces",workspace_id:body.workspace_id.toLowerCase()};
  if (body.resource === "human_invitations" && exactKeys(body, ["resource"])) return { resource: "human_invitations" };
  if (body.resource === "seat_admin_status" && exactKeys(body, ["resource"])) return { resource: "seat_admin_status" };
  if (body.resource === WORKSPACE_BOOTSTRAP_RESOURCE) return parseWorkspaceBootstrapRequest(body);
  if (body.resource === "seat_admin_self" && exactKeys(body, ["resource", "workspace_id"]) && typeof body.workspace_id === "string"
    && UUID_RE.test(body.workspace_id)) return { resource: "seat_admin_self", workspace_id: body.workspace_id.toLowerCase() };
  if (isAdminReadResource(body.resource)) return adminReadRequest(body);
  if (body.resource === "agent_wake_lease" &&
      exactKeys(body, ["resource", "workspace_id"]) &&
      typeof body.workspace_id === "string" && UUID_RE.test(body.workspace_id)) {
    return { resource: "agent_wake_lease", workspace_id: body.workspace_id.toLowerCase() };
  }
  if (
    body.resource === "pending_access" &&
    exactKeys(body, ["resource", "workspace_id"]) &&
    typeof body.workspace_id === "string" &&
    UUID_RE.test(body.workspace_id)
  ) {
    return {
      resource: "pending_access",
      workspace_id: body.workspace_id.toLowerCase(),
    };
  }
  if (body.resource === "system_alerts") {
    const allowed = new Set(["resource", "workspace_id", "include_resolved", "escalated_only"]);
    const keys = Object.keys(body);
    if (
      !keys.every((k) => allowed.has(k)) ||
      typeof body.workspace_id !== "string" ||
      !UUID_RE.test(body.workspace_id) ||
      (body.include_resolved !== undefined && typeof body.include_resolved !== "boolean") ||
      (body.escalated_only !== undefined && typeof body.escalated_only !== "boolean")
    ) {
      return null;
    }
    return {
      resource: "system_alerts",
      workspace_id: body.workspace_id.toLowerCase(),
      include_resolved: body.include_resolved === true,
      escalated_only: body.escalated_only === true,
    };
  }
  if (body.resource === "channel_messages") return parseChannelMessages(body);
  if (body.resource === "memory_search" || body.resource === "memory_get") return parseMemoryRead(body);
  if (isConversationReadResource(body.resource)) return parseConversationReadRequest(body);
  if (isReviewCheckReadResource(body.resource)) return parseReviewCheckReadRequest(body);
  if (
    body.resource === "channels" &&
    exactKeys(body, ["resource", "workspace_id"]) &&
    typeof body.workspace_id === "string" &&
    UUID_RE.test(body.workspace_id)
  ) {
    return {
      resource: "channels",
      workspace_id: body.workspace_id.toLowerCase(),
    };
  }
  if (
    body.resource === "channel_members" &&
    exactKeys(body, ["resource", "workspace_id", "channel_id"]) &&
    typeof body.workspace_id === "string" &&
    UUID_RE.test(body.workspace_id) &&
    typeof body.channel_id === "string" &&
    UUID_RE.test(body.channel_id)
  ) {
    return {
      resource: "channel_members",
      workspace_id: body.workspace_id.toLowerCase(),
      channel_id: body.channel_id.toLowerCase(),
    };
  }
  if (
    body.resource === "renewal_grants" &&
    exactKeys(body, ["resource", "workspace_id"]) &&
    typeof body.workspace_id === "string" &&
    UUID_RE.test(body.workspace_id)
  ) {
    return {
      resource: "renewal_grants",
      workspace_id: body.workspace_id.toLowerCase(),
    };
  }
  if (
    body.resource === "members" &&
    exactKeys(body, ["resource", "workspace_id"]) &&
    typeof body.workspace_id === "string" &&
    UUID_RE.test(body.workspace_id)
  ) {
    return {
      resource: "members",
      workspace_id: body.workspace_id.toLowerCase(),
    };
  }
  if (
    body.resource === "roster" &&
    exactKeys(body, ["resource", "workspace_id"]) &&
    typeof body.workspace_id === "string" &&
    UUID_RE.test(body.workspace_id)
  ) {
    return { resource: "roster", workspace_id: body.workspace_id.toLowerCase() };
  }
  if (body.resource === "files") {
    const allowed = new Set([
      "resource",
      "workspace_id",
      "require_session_proof",
      "scope",
      "channel",
      "channel_id",
    ]);
    const hasRequireSessionProof = Object.hasOwn(body, "require_session_proof");
    if (
      Object.keys(body).some((key) => !allowed.has(key)) ||
      typeof body.workspace_id !== "string" ||
      !UUID_RE.test(body.workspace_id) ||
      (hasRequireSessionProof && body.require_session_proof !== true)
    ) {
      return null;
    }
    const scopeFilter = parseOptionalReadScopeFilter(body);
    if (!scopeFilter.ok || !("filter" in scopeFilter) || scopeFilter.filter === undefined) return null;
    const parsedScope = scopeFilter.filter;
    return {
      resource: "files",
      workspace_id: body.workspace_id.toLowerCase(),
      ...(hasRequireSessionProof ? { require_session_proof: true as const } : {}),
      ...(parsedScope.scope !== "merged" ? { scope: parsedScope.scope as ArtifactReadScope } : {}),
      ...(parsedScope.channel !== null ? { channel: parsedScope.channel } : {}),
      ...(parsedScope.channel_id !== null ? { channel_id: parsedScope.channel_id } : {}),
    };
  }
  if (
    body.resource === "delivery_receipts" &&
    exactKeys(body, ["resource", "workspace_id", "signal_id"]) &&
    typeof body.workspace_id === "string" &&
    UUID_RE.test(body.workspace_id) &&
    typeof body.signal_id === "string" &&
    UUID_RE.test(body.signal_id)
  ) {
    return {
      resource: "delivery_receipts",
      workspace_id: body.workspace_id.toLowerCase(),
      signal_id: body.signal_id.toLowerCase(),
    };
  }
  if (body.resource === "my_open_asks") {
    const allowed = new Set(["resource", "workspace_id", "limit", "after_created_at", "after_id"]);
    if (
      Object.keys(body).some((key) => !allowed.has(key)) ||
      typeof body.workspace_id !== "string" ||
      !UUID_RE.test(body.workspace_id)
    ) {
      return null;
    }
    const limit = body.limit === undefined ? 50 : body.limit;
    if (typeof limit !== "number" || !Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
      return null;
    }
    const hasAfterCreatedAt = Object.hasOwn(body, "after_created_at") && body.after_created_at !== null;
    const hasAfterId = Object.hasOwn(body, "after_id") && body.after_id !== null;
    if (hasAfterCreatedAt !== hasAfterId) return null;
    if (
      hasAfterCreatedAt &&
      (typeof body.after_created_at !== "string" || Number.isNaN(Date.parse(body.after_created_at)))
    ) {
      return null;
    }
    if (hasAfterId && (typeof body.after_id !== "string" || !UUID_RE.test(body.after_id))) {
      return null;
    }
    return {
      resource: "my_open_asks",
      workspace_id: body.workspace_id.toLowerCase(),
      limit,
      after_created_at: hasAfterCreatedAt ? String(body.after_created_at) : null,
      after_id: hasAfterId ? String(body.after_id).toLowerCase() : null,
    };
  }
  const modernShape = Object.hasOwn(body, "in_reply_to");
  const channelKeys = chatReadKeys(body);
  const hasChannel = channelKeys.length > 0;
  const hasAfterCreatedAt = Object.hasOwn(body, "after_created_at");
  const hasAfterId = Object.hasOwn(body, "after_id");
  // Cursor keys travel as a pair: both present or both absent. A half-cursor
  // is not a valid request shape (exactKeys also rejects a single extra key).
  if (hasAfterCreatedAt !== hasAfterId) return null;
  const cursorMode = hasAfterCreatedAt && hasAfterId;
  const hasAlertAfterCreatedAt = Object.hasOwn(body, "alert_after_created_at");
  const hasAlertAfterId = Object.hasOwn(body, "alert_after_id");
  if (hasAlertAfterCreatedAt !== hasAlertAfterId) return null;
  const alertCursorMode = hasAlertAfterCreatedAt && hasAlertAfterId;
  const hasIncludeMentions = Object.hasOwn(body, "include_mentions");
  const hasIncludeReactions = Object.hasOwn(body, "include_reactions");
  const hasSignalId = Object.hasOwn(body, "signal_id");
  if (
    !exactKeys(body, [
      "resource",
      "workspace_id",
      "inbox",
      "about",
      "kind",
      "since",
      ...(modernShape ? ["in_reply_to"] : []),
      ...channelKeys,
      ...(cursorMode ? ["after_created_at", "after_id"] : []),
      ...(alertCursorMode ? ["alert_after_created_at", "alert_after_id"] : []),
      "limit",
      "include_stale",
      ...(hasIncludeMentions ? ["include_mentions"] : []),
      ...(hasIncludeReactions ? ["include_reactions"] : []),
      ...(hasSignalId ? ["signal_id"] : []),
    ]) ||
    body.resource !== "signals" ||
    typeof body.workspace_id !== "string" ||
    !UUID_RE.test(body.workspace_id) ||
    typeof body.inbox !== "boolean" ||
    !(body.about === null ||
      (typeof body.about === "string" && body.about.length <= 500)) ||
    !(body.kind === null ||
      (typeof body.kind === "string" && SIGNAL_KINDS.has(body.kind))) ||
    !(body.since === null ||
      (typeof body.since === "string" &&
        Number.isFinite(Date.parse(body.since)))) ||
    (modernShape &&
      !(body.in_reply_to === null ||
        (typeof body.in_reply_to === "string" &&
          UUID_RE.test(body.in_reply_to)))) ||
    (cursorMode && !(
      (body.after_created_at === null && body.after_id === null) ||
      (typeof body.after_created_at === "string" &&
        Number.isFinite(Date.parse(body.after_created_at)) &&
        typeof body.after_id === "string" &&
        UUID_RE.test(body.after_id))
    )) ||
    (alertCursorMode && !(
      (body.alert_after_created_at === null && body.alert_after_id === null) ||
      (typeof body.alert_after_created_at === "string" &&
        Number.isFinite(Date.parse(body.alert_after_created_at)) &&
        typeof body.alert_after_id === "string" &&
        UUID_RE.test(body.alert_after_id))
    )) ||
    !Number.isSafeInteger(body.limit) ||
    (body.limit as number) < 1 ||
    (body.limit as number) > 100 ||
    typeof body.include_stale !== "boolean" ||
    (hasIncludeMentions && typeof body.include_mentions !== "boolean") ||
    (hasIncludeReactions && typeof body.include_reactions !== "boolean") ||
    (hasSignalId && !(typeof body.signal_id === "string" && UUID_RE.test(body.signal_id))) ||
    (hasChannel &&
      !(body.channel === null ||
        (typeof body.channel === "string" &&
          (channelSlugProblem(body.channel) === null ||
            normalizeChannelSlug(body.channel) === GENERAL_CHANNEL_SLUG))))
  ) {
    return null;
  }
  return {
    resource: "signals",
    workspace_id: body.workspace_id.toLowerCase(),
    inbox: body.inbox as boolean,
    about: body.about as string | null,
    kind: body.kind as string | null,
    since: body.since as string | null,
    ...(modernShape
      ? {
        in_reply_to: typeof body.in_reply_to === "string"
          ? body.in_reply_to.toLowerCase()
          : null,
      }
      : {}),
    ...(hasChannel
      ? {
        channel: typeof body.channel === "string"
          ? normalizeChannelSlug(body.channel)
          : undefined,
      }
      : {}),
    ...(cursorMode
      ? {
        after_created_at: typeof body.after_created_at === "string"
          ? body.after_created_at
          : null,
        after_id: typeof body.after_id === "string"
          ? body.after_id.toLowerCase()
          : null,
      }
      : {}),
    ...(alertCursorMode
      ? {
        alert_after_created_at: typeof body.alert_after_created_at === "string"
          ? body.alert_after_created_at
          : null,
        alert_after_id: typeof body.alert_after_id === "string"
          ? body.alert_after_id.toLowerCase()
          : null,
      }
      : {}),
    cursor_mode: cursorMode,
    limit: body.limit as number,
    include_stale: body.include_stale as boolean,
    include_mentions: body.include_mentions === true,
    include_reactions: body.include_reactions === true,
    signal_id: hasSignalId ? (body.signal_id as string).toLowerCase() : null,
  };
}

/** Two pages in the read's own order (millisecond created_at, then id), cut to the first `limit`. */
function mergeSignalPages(
  a: Record<string, unknown>[],
  b: Record<string, unknown>[],
  ascending: boolean,
  limit: number,
): Record<string, unknown>[] {
  const key = (row: Record<string, unknown>): [number, string] =>
    [new Date(row.created_at as string | Date).getTime(), String(row.id)];
  const compare = (x: Record<string, unknown>, y: Record<string, unknown>): number => {
    const [xt, xi] = key(x);
    const [yt, yi] = key(y);
    const order = xt !== yt ? xt - yt : xi < yi ? -1 : xi > yi ? 1 : 0;
    return ascending ? order : -order;
  };
  return [...a, ...b].sort(compare).slice(0, limit);
}

/** Log allowlisted fields only; return a generic correlatable 500 body. */
function readFailureResponse(
  error: unknown,
  phase: ReadHandlerPhase,
  requestId: string,
): Response {
  // Only owned PostgreSQL denials are public authentication outcomes. Unknown
  // SQLSTATE/detail pairs retain the correlated failure response below.
  if (error !== null && typeof error === "object" && "code" in error && error.code === "42501"
    && "detail" in error) {
    if (error.detail === "LOCAL_CREDENTIAL_INVALID") return json(401, { error: "unauthenticated" });
    if (error.detail === "LOCAL_CREDENTIAL_DENIED") return json(403, { error: "forbidden" });
  }
  const diagnostics = extractSafeDiagnostics(error, phase, requestId);
  console.error(formatReadFailureLog(diagnostics));
  return json(500, { ...publicReadErrorBody(diagnostics) });
}

async function handle(
  request: Request,
  requestId: string,
  setPhase: (phase: ReadHandlerPhase) => void,
): Promise<Response> {
  setPhase("auth");
  const token = bearer(request);
  if (presentsAdminCredential(request)) {
    return json(403, { error: "credential_kind_forbidden" });
  }
  if (request.method !== "POST") {
    return json(405, { error: "method_not_allowed" });
  }
  if (request.headers.has("x-cswarm-hosted-capability") ||
      request.headers.has("x-commonswarm-hosted-capability")) {
    return json(403, { error: "forbidden" });
  }
  if (token === null) {
    return json(401, { error: "unauthenticated" });
  }

  setPhase("parse");
  // Bounded before parsing: this runs before the bearer is validated.
  const bounded = await readBoundedJson(request);
  if (!bounded.ok) return json(413, { error: "payload_too_large" });
  const parsed = bounded.value;
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed) &&
      ["hosted_capability", "hosted_grant_id", "hosted_seat_handle", "seat_handle"]
        .some((key) => Object.hasOwn(parsed, key))) {
    return json(403, { error: "forbidden" });
  }
  // Household reads use the private content store and its credential rechecks.
  // The ordinary swarm_read transaction below retains its existing role contract.
  const contentBody = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as Record<string, unknown> : null;
  if (contentBody && ["household", "household_draft", "household_access"].includes(String(contentBody.resource))) {
    if (typeof contentBody.workspace_id !== "string" || !UUID_RE.test(contentBody.workspace_id)) return json(400, { error: "invalid_request" });
    let command: Record<string, unknown>;
    if (contentBody.resource === "household") {
      if (!HOUSEHOLD_TOOL_REGISTRY.some(row => row.name === contentBody.tool && row.effect === "read")) return json(403, { error: "forbidden" });
      command = { kind: "household_tool", tool: contentBody.tool, arguments: contentBody.arguments };
    } else command = { kind: contentBody.resource, ...(contentBody.resource === "household_draft" ? { draft_id: contentBody.draft_id } : {}) };
    const content = await import("../command/index.ts");
    return await content.handleRequest(new Request(request.url, { method: "POST", headers: request.headers,
      body: JSON.stringify({ command_id: `read_${crypto.randomUUID()}`, client_version: "0.1.80",
        workspace_id: contentBody.workspace_id, stream: { kind: "workspace" }, command }) }));
  }
  if (contentBody?.resource === "held_agent_input") {
    if (AGENT_TOKEN_RE.test(token)) return json(403, { error: "credential_kind_forbidden" });
    const { workspace_id: workspaceId, agent_id: agentId, after_id: afterId = null } = contentBody;
    if (!exactKeys(contentBody, ["resource", "workspace_id", "agent_id",
          ...(Object.hasOwn(contentBody, "after_id") ? ["after_id"] : [])]) ||
        typeof workspaceId !== "string" || !UUID_RE.test(workspaceId) ||
        typeof agentId !== "string" || !UUID_RE.test(agentId) ||
        (afterId !== null && (typeof afterId !== "string" || !UUID_RE.test(afterId)))) {
      return json(400, { error: "invalid_request" });
    }
    const { data, error } = await authClient.auth.getUser(token);
    if (error || !data.user || !UUID_RE.test(data.user.id)) return json(401, { error: "unauthenticated" });
    if (!data.user.email_confirmed_at) return json(403, { error: "human_sign_in_required" });
    const claims = JSON.stringify({ sub: data.user.id.toLowerCase(), role: "authenticated" });
    return await withReadTransaction(async (tx) => {
      await setReadTransaction(tx);
      await tx`SELECT set_config('request.jwt.claims', ${claims}, true)`;
      const records = await tx<{ item: Record<string, unknown> }[]>`
        SELECT item FROM swarm_read.held_agent_input(
          ${workspaceId}::uuid, ${agentId}::uuid, ${afterId}::uuid
        ) AS item ORDER BY item->>'id'
      `;
      const page = records.slice(0, 50).map(({ item }) => item);
      // Hidden entries never enter the envelope lookup, even with v2 enabled.
      const visible = await hydrateAuthorizedTableRowsV2({
        runtime: cloudEncryptionV2ReadRuntime, tx, workspaceId, table: "swarm.signals",
        rows: page.filter((item) => item.restricted === false), idKey: "id", encryptedColumns: ["body", "about"],
      });
      const byId = new Map(visible.map((item) => [item.id, item]));
      return json(200, {
        held: page.map((item) => byId.get(item.id) ?? item),
        next_after_id: records.length > 50 ? page[49]!.id : null,
      });
    });
  }
  const body = parseBody(parsed);
  if (body === null) {
    /* parseBody returns a bare null, so its refusals carry no sentence. That is
     * this function's shape and not something this lane rewrites -- but the ONE
     * refusal this lane adds is a bad channel slug, and a generated rule nobody
     * can read is not a generated rule. Rebuild that one sentence here rather
     * than leave the caller a bare invalid_request. Everything else keeps the
     * existing shape; the remaining reasons are still owed a channel. */
    const raw = typeof parsed === "object" && parsed !== null &&
        !Array.isArray(parsed)
      ? parsed as Record<string, unknown>
      : null;
    const slugProblem = raw !== null && Object.hasOwn(raw, "channel") &&
        raw.channel !== null
      ? channelSlugProblem(raw.channel)
      : null;
    return json(400, {
      error: "invalid_request",
      ...(slugProblem === null ? {} : { message: slugProblem }),
    });
  }
  if (body.resource === 'human_invitations') {
    if (AGENT_TOKEN_RE.test(token)) return json(403, { error: 'credential_kind_forbidden' });
    const { data, error } = await authClient.auth.getUser(token);
    if (error || !data.user || !UUID_RE.test(data.user.id)) return json(401, { error: 'unauthenticated' });
    if (data.user.email_confirmed_at === undefined || data.user.email_confirmed_at === null) {
      return json(403, { error: 'human_sign_in_required' });
    }
    return await withReadTransaction(async tx => {
      await setReadTransaction(tx);
      await tx`SELECT set_config('request.jwt.claims',${JSON.stringify({sub: data.user!.id,role:'authenticated'})},true)`;
      const invitations = await tx`SELECT * FROM swarm_read.human_invitations()`;
      return json(200, { invitations });
    });
  }
  // The site's admin switches: off, {enabled:false} and nothing else; on, the person's own agents with the ids each
  // level may be granted for and their active grant ids. A person's session only.
  if (body.resource === 'seat_admin_status') {
    if (AGENT_TOKEN_RE.test(token)) return json(403, { error: 'credential_kind_forbidden' });
    const { data, error } = await authClient.auth.getUser(token);
    if (error || !data.user || !UUID_RE.test(data.user.id)) return json(401, { error: 'unauthenticated' });
    if (!seatAdminEnabled) return json(200, { enabled: false });
    return await withReadTransaction(async tx => {
      await setReadTransaction(tx);
      await tx`SELECT set_config('request.jwt.claims',${JSON.stringify({sub: data.user!.id.toLowerCase(),role:'authenticated'})},true)`;
      const [row] = await tx<{ status: { agents: unknown[] } | null }[]>`SELECT swarm_read.my_seat_admin_status() AS status`;
      if (!row?.status) return json(401, { error: 'unauthenticated' });
      return json(200, { enabled: true, registry_version: 3, agents: row.status.agents });
    });
  }
  if (body.resource === WORKSPACE_BOOTSTRAP_RESOURCE) {
    setPhase("auth");
    const authorized = await authorizeWorkspaceBootstrapHuman(token, (jwt) => authClient.auth.getUser(jwt));
    if (!authorized.ok) {
      return json(authorized.status, authorized.body);
    }
    return await withReadTransaction(async (tx) => {
      setPhase("session_setup");
      await setReadTransaction(tx);
      await tx`
        SELECT set_config(
          'request.jwt.claims',
          ${JSON.stringify({ sub: authorized.userId, role: "authenticated" })},
          true
        )
      `;
      setPhase("query");
      const payload = await executeWorkspaceBootstrapRead(tx, body);
      return json(200, payload);
    });
  }
  const agentCredential = AGENT_TOKEN_RE.test(token);
  const adminRecovery = isAdminRecoveryRequest(body);
  const conversationRead = isConversationReadResource(body.resource);
  const reviewCheckRead = isReviewCheckReadResource(body.resource);
  const conversationOversight = isConversationOversightResource(body.resource);
  if ((adminRecovery || conversationOversight) && agentCredential) {
    return json(403, { error: "credential_kind_forbidden" });
  }
  if (!agentCredential && body.resource !== "renewal_grants" &&
    body.resource !== "pending_access" && body.resource !== "system_alerts" &&
    body.resource !== "my_open_asks" &&
    !adminRecovery && !conversationRead && !reviewCheckRead) {
    return json(401, { error: "unauthenticated" });
  }
  let humanUserId: string | null = null;
  if (!agentCredential) {
    const { data, error } = await authClient.auth.getUser(token);
    if (error || !data.user || !UUID_RE.test(data.user.id)) {
      return json(401, { error: "unauthenticated" });
    }
    if (conversationOversight && (data.user.email_confirmed_at === undefined || data.user.email_confirmed_at === null)) {
      return json(403, { error: "human_sign_in_required" });
    }
    humanUserId = data.user.id.toLowerCase();
  }
  const tokenHash = agentCredential ? await sha256(token) : null;
  if (body.resource === "workspaces") {
    if (!tokenHash) return json(403,{error:"credential_kind_forbidden"});
    return await withReadTransaction(async tx=>{
      await setReadTransaction(tx);
      const [row]=await tx<{workspaces:unknown}[]>`SELECT swarm.agent_reachable_workspaces(${tokenHash}) AS workspaces`;
      return json(200,{workspaces:row?.workspaces ?? []});
    });
  }
  let filesSettlementExpectation: { principalId: string; wasManaged: boolean } | null = null;
  const sessionProofRequested = body.resource === "files" && body.require_session_proof === true;
  const sessionProofParse = sessionProofRequested
    ? parseAgentSessionProofHeaders(request.headers)
    : null;
  const sessionProofHeaderPresent = sessionProofRequested
    ? hasAnySessionProofHeader(request.headers)
    : false;
  let localProof: LocalReadProof | undefined;
  if (tokenHash !== null) {
    if (body.workspace_id === null) return json(400, { error: "invalid_request" });
    localProof = {
      hash: tokenHash,
      workspace: body.workspace_id,
      ...(sessionProofParse !== null
        ? {
          sessionProof: {
            proofParse: sessionProofParse,
            hasSessionProofHeader: sessionProofHeaderPresent,
            getSettlementExpectation: () => filesSettlementExpectation,
          },
        }
        : {}),
    };
  }

  const brainTransport = resolveNonHostedTransport(request.headers);
  let pendingBrainTouch: {
    tool: BrainTouchTool;
    outcome: BrainTouchOutcome;
    workspaceId: string;
    seatId: string;
    expectedResponse: Response;
  } | null = null;

  const response = await withReadTransaction(async (tx) => {
    pendingBrainTouch = null;
    setPhase("session_setup");
    // Spec: the read transaction never assumes swarm_command. Start as
    // swarm_read and authenticate/count through the narrow SECURITY DEFINER.
    await setReadTransaction(tx);

    if (humanUserId !== null) {
      await tx`
        SELECT set_config(
          'request.jwt.claims',
          ${JSON.stringify({ sub: humanUserId, role: "authenticated" })},
          true
        )
      `;
      if (isAdminRecoveryRequest(body)) {
        setPhase("query");
        const page = await readAdminRecovery(tx, body);
        return json(page.error === "forbidden" ? 403 : 200, page);
      }
      if (isConversationReadRequest(body)) {
        setPhase("query");
        const result = await executeConversationRead(tx, body);
        return json(result.status, result.body);
      }
      if (isReviewCheckReadRequest(body)) {
        setPhase("query");
        const result = await executeReviewCheckRead(tx, body, { kind: "user", id: humanUserId });
        return json(result.status, result.body);
      }
      if (body.resource === "my_open_asks") {
        const [row] = await tx<{ page: Record<string, unknown> | null }[]>`
          SELECT swarm_read.my_open_asks(
            ${body.workspace_id}::uuid,
            ${body.limit}::integer,
            ${body.after_created_at}::timestamptz,
            ${body.after_id}::uuid,
            NULL::bytea
          ) AS page
        `;
        if (!row?.page) return json(403, { error: "forbidden" });
        return json(200, row.page);
      }
      if (body.resource === "pending_access") {
        const pending = await tx<Record<string, unknown>[]>`
          SELECT kind, principal_id, principal_name, join_credential_id,
                 owner_user_id, issuer_display, issued_at, expires_at,
                 seats_used, seat_cap
          FROM swarm_read.pending_access(${body.workspace_id}::uuid)
        `;
        return json(200, { pending });
      }
      if (body.resource === "system_alerts") {
        if (body.escalated_only) {
          const [row] = await tx<{ inbox: Record<string, unknown> | null }[]>`
            SELECT swarm_read.owner_alert_inbox(${body.workspace_id}::uuid) AS inbox
          `;
          const inbox = row?.inbox;
          return json(200, {
            alerts: Array.isArray(inbox?.alerts) ? inbox.alerts : [],
            total: typeof inbox?.total === "number" ? inbox.total : 0,
            truncated: inbox?.truncated === true,
          });
        }
        const alerts = await tx<Record<string, unknown>[]>`
          SELECT alert_id, workspace_id, channel_id, kind,
                 affected_principal_id, affected_seat_name, fix_hint,
                 waiting_count, oldest_waiting_at, routed_lead_principal_id,
                 routed_at, opened_at, escalate_after, escalated_at,
                 resolved_at, resolved_by_kind, resolved_by_id, resolution_note
          FROM swarm_read.system_alerts
          WHERE workspace_id = ${body.workspace_id}::uuid
            AND (${body.include_resolved} = true OR resolved_at IS NULL)
          ORDER BY opened_at ASC, alert_id ASC
          LIMIT 100
        `;
        return json(200, { alerts });
      }
      const grants = await tx<Record<string, unknown>[]>`
        SELECT *
        FROM swarm_read.renewal_grant_roster(${body.workspace_id}::uuid)
      `;
      return json(200, { grants });
    }

    if (isAdminRecoveryRequest(body)) return json(403, { error: "credential_kind_forbidden" });

    setPhase("credential_lookup");
    const contextRows = await tx<ReadAgentContext[]>`
      SELECT
        token_id,
        principal_id,
        owner_user_id,
        principal_workspace_id,
        run_id,
        device_id,
        first_use,
        membership_revoked_at,
        is_revoked,
        pending_delivery_count,
        wake_id,
        managed_at
      FROM swarm.agent_delivery_read_context(
        ${tokenHash!},
        ${body.workspace_id}::uuid
      )
    `;
    const agent = contextRows[0];
    if (agent === undefined) {
      return json(401, { error: "unauthenticated" });
    }
    setPhase("membership");
    if (agent.is_revoked && body.workspace_id === agent.principal_workspace_id) {
      return json(403, { error: "forbidden" });
    }

    const transportRows = await tx<{ transport: string | null }[]>`
      SELECT swarm.agent_principal_transport(
        ${agent.principal_id}::uuid
      ) AS transport
    `;
    const transport = transportRows[0]?.transport;
    if (transport === undefined || transport === null) {
      return json(403, { error: "forbidden" });
    }
    if (transport !== "local") {
      return json(403, { error: "transport_unavailable" });
    }
    // An agent's own admin access (seat admin PR 4), after the ordinary admission above and under the final credential
    // fence: off, {enabled:false}; on, only this credential's own active, unexpired grants, plus its own recently ended
    // ones. The workspace only admits the read; the grants are the principal's wherever they apply, and commands
    // re-decide coverage.
    if (body.resource === "seat_admin_self") {
      if (agent.is_revoked) return json(403, { error: "forbidden" });
      if (!seatAdminEnabled) return json(200, { enabled: false });
      // The workspace this read already admitted: the helper takes no lock beyond the admission's own.
      const [row] = await tx<{ grants: unknown; ended: unknown }[]>`SELECT
        swarm.agent_seat_admin_self(${tokenHash!}, ${body.workspace_id}::uuid) AS grants,
        swarm.agent_seat_admin_self_ended(${tokenHash!}, ${body.workspace_id}::uuid) AS ended`;
      return json(200, { enabled: true, registry_version: 3, grants: row?.grants ?? [], ended: row?.ended ?? [] });
    }
    if (isMemoryRead(body) && !brainMemoryEnabled) {
      return json(404, { error: "memory_unavailable", message: "Workspace memory isn't turned on here." });
    }

    if (body.workspace_id !== agent.principal_workspace_id) {
      if (body.resource === "memory_search") {
        if (body.channel !== undefined || body.channel_id !== undefined) {
          return json(404, CHANNEL_NOT_FOUND_READ_BODY);
        }
        return json(200, { workspace_id: body.workspace_id, untrusted_content: true, memories: [] });
      }
      if (body.resource === "memory_get") {
        return json(404, { error: "not_found", message: "No active memory in this workspace has that id." });
      }
      if (body.resource === "members") {
        return json(200, { members: [], agents: [] });
      }
      if (body.resource === "roster") {
        return json(200, { workspace_id: body.workspace_id, agents: [], truncated: false });
      }
      if (body.resource === "files") {
        if (body.require_session_proof === true) {
          return json(403, { error: "forbidden" });
        }
        if (body.channel !== undefined || body.channel_id !== undefined) {
          return json(404, CHANNEL_NOT_FOUND_READ_BODY);
        }
        return json(200, {
          files: [],
          sha256_note: "unverified client attestation",
          content_warning: FILE_CONTENT_WARNING,
        });
      }
      if (body.resource === "delivery_receipts") {
        return json(200, { addressed: null, receipts: [], replies: [] });
      }
      if (body.resource === "my_open_asks") {
        return json(200, {
          workspace_id: body.workspace_id,
          generated_at: new Date().toISOString(),
          total: 0,
          truncated: false,
          asks: [],
        });
      }
      if (body.resource === "renewal_grants") {
        return json(200, { grants: [] });
      }
      if (body.resource === "pending_access") {
        return json(200, { pending: [] });
      }
      if (body.resource === "system_alerts") {
        return json(200, { alerts: [] });
      }
      if (body.resource === "channels") {
        return json(200, { channels: [] });
      }
      if (body.resource === "channel_members") {
        return json(200, { members: [] });
      }
      if (body.resource === "channel_messages") {
        return json(200, { workspace_id: body.workspace_id, channel: body.channel, archived: false, messages: [], next: null });
      }
      if (body.resource === "conversations") {
        return json(200, { conversations: [] });
      }
      if (body.resource === "conversation_history") {
        return json(404, { ...CONVERSATION_NOT_FOUND_BODY });
      }
      if (isReviewCheckReadRequest(body)) {
        if (body.check_id !== null || (body.subject_repo !== null && body.subject_ref !== null)) {
          return json(404, { error: "not_found", message: "Review check not found." });
        }
        return json(200, { review_checks: [] });
      }
      if (body.resource === "agent_wake_lease") return json(200, { lease: null });
      return json(200, {
        signals: [],
        capabilities: SIGNAL_CAPABILITIES,
        pending_delivery_count: 0,
      });
    }

    await tx`
      SELECT swarm.record_renewal_grant_use(
        ${agent.token_id}::uuid,
        ${agent.device_id}::uuid,
        NULL
      )
    `;

    setPhase("query");
    if (body.resource === "agent_wake_lease") {
      const leases = await tx<{watcher_id: string; host_label: string; generation: number; renewed_age_ms: number}[]>`
        SELECT * FROM swarm.agent_wake_lease_for_token(${tokenHash!}, ${body.workspace_id}::uuid)
      `;
      return json(200, { lease: leases[0] ?? null });
    }
    if (body.resource === "my_open_asks") {
      // No request.jwt.claims are installed yet, matching delivery_receipts:
      // the absence selects swarm_read.my_open_asks's agent-token-hash branch.
      const [row] = await tx<{ page: Record<string, unknown> | null }[]>`
        SELECT swarm_read.my_open_asks(
          ${body.workspace_id}::uuid,
          ${body.limit}::integer,
          ${body.after_created_at}::timestamptz,
          ${body.after_id}::uuid,
          ${tokenHash!}
        ) AS page
      `;
      if (!row?.page) return json(403, { error: "forbidden" });
      return json(200, row.page);
    }
    if (body.resource === "delivery_receipts") {
      // No request.jwt.claims are installed yet. That absence selects the
      // function's agent-token branch; a browser JWT instead selects its human
      // branch and cannot smuggle an agent hash through PostgREST.
      const receiptRows = await tx<{ receipt: unknown }[]>`
        SELECT swarm_read.signal_delivery_receipts(
          ${body.workspace_id}::uuid,
          ${body.signal_id}::uuid,
          ${tokenHash!}
        ) AS receipt
      `;
      const receipt = receiptRows[0]?.receipt;
      if (
        receipt === null || receipt === undefined ||
        typeof receipt !== "object" || Array.isArray(receipt)
      ) {
        return json(200, { addressed: null, receipts: [] });
      }
      const result = receipt as Record<string, unknown>;
      if (
        typeof result.addressed !== "boolean" ||
        !Array.isArray(result.receipts) ||
        (result.replies !== undefined && !Array.isArray(result.replies))
      ) {
        throw new Error("delivery receipt function returned malformed JSON");
      }
      const broadcastRoster = result.broadcast_roster;
      if (
        result.addressed === false &&
        (!broadcastRoster || typeof broadcastRoster !== "object" ||
          Array.isArray(broadcastRoster))
      ) {
        throw new Error("delivery receipt function returned malformed JSON");
      }
      if (result.addressed === false) {
        const agents = (broadcastRoster as Record<string, unknown>).agents;
        if (!agents || typeof agents !== "object" || Array.isArray(agents)) {
          throw new Error("delivery receipt function returned malformed JSON");
        }
        const agentSection = agents as Record<string, unknown>;
        if (
          !Number.isSafeInteger(agentSection.seen) ||
          Number(agentSection.seen) < 0 ||
          !Array.isArray(agentSection.principals) ||
          agentSection.principals.some((principal) => {
            if (!principal || typeof principal !== "object" || Array.isArray(principal)) {
              return true;
            }
            const row = principal as Record<string, unknown>;
            return typeof row.principal_id !== "string" ||
              row.principal_id !== row.recipient_agent_principal_id ||
              !(row.seen_at === null || typeof row.seen_at === "string");
          })
        ) {
          throw new Error("delivery receipt function returned malformed JSON");
        }
      }
      return json(200, {
        addressed: result.addressed,
        receipts: result.receipts,
        replies: result.replies ?? [],
        ...(result.addressed === false
          ? { broadcast_roster: broadcastRoster }
          : {}),
      });
    }
    await tx`
      SELECT
        set_config(
          'request.jwt.claims',
          ${JSON.stringify({
            sub: agent.owner_user_id,
            role: "authenticated",
            /* swarm_read.agent_execution_sessions admits a row for this role
             * only when this claim matches principal_id. */
            agent_principal_id: agent.principal_id,
          })},
          true
        ),
        set_config('search_path', 'swarm_read, auth, pg_catalog', true)
    `;
    // Stay as swarm_read for membership-gated views. The definer already
    // stamped first-use; this path never elevates to swarm_command.
    if (body.resource === "pending_access") {
      const pending = await tx<Record<string, unknown>[]>`
        SELECT kind, principal_id, principal_name, join_credential_id,
               owner_user_id, issuer_display, issued_at, expires_at,
               seats_used, seat_cap
        FROM swarm_read.pending_access(${body.workspace_id}::uuid)
      `;
      return json(200, { pending });
    }
    if (body.resource === "system_alerts") {
      // Agent claims never read owner-only escalation feeds; standard reads stay gated by
      // swarm_read.system_alerts (current live lead + scope access + distinct-from-affected).
      if (body.escalated_only) {
        return json(200, { alerts: [] });
      }
      const alerts = await tx<Record<string, unknown>[]>`
        SELECT alert_id, workspace_id, channel_id, kind,
               affected_principal_id, affected_seat_name, fix_hint,
               waiting_count, oldest_waiting_at, routed_lead_principal_id,
               routed_at, opened_at, escalate_after, escalated_at,
               resolved_at, resolved_by_kind, resolved_by_id, resolution_note
        FROM swarm_read.agent_input_alerts(${agent.principal_workspace_id}::uuid)
        WHERE workspace_id = ${agent.principal_workspace_id}::uuid
          AND (${body.include_resolved} = true OR resolved_at IS NULL)
        ORDER BY opened_at ASC, alert_id ASC
        LIMIT 100
      `;
      return json(200, { alerts });
    }
    if (isConversationReadRequest(body)) {
      const result = await executeConversationRead(tx, body);
      return json(result.status, result.body);
    }
    if (isReviewCheckReadRequest(body)) {
      const result = await executeReviewCheckRead(tx, body, { kind: "agent", id: agent.principal_id });
      return json(result.status, result.body);
    }
    if (body.resource === "channels") {
      /* Same eight columns and the same slug order the human REST read takes,
       * so `cswarm channel ls` renders identically whichever credential ran it.
       * `lower(slug)` here and `slug` there agree for every row that can exist:
       * 20260905000001_channels.sql CHECKs the slug against
       * '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$', so no stored slug has an uppercase
       * letter for the two collations to disagree about.
       * Archived channels are included: swarm_read.channels carries
       * archived_at and the caller decides, exactly as the REST read does.
       *
       * TENANCY. This runs after the agent owner's claims are installed above,
       * so the view's own `swarm.is_member(workspace_id, auth.uid())` is the
       * gate, and body.workspace_id was already required to equal
       * agent.principal_workspace_id or the empty envelope was returned. Two
       * walls, the same two every other resource here stands behind. */
      /* The column list is GENERATED from CHANNEL_READ_COLUMNS, the same array
       * src/cloud/channels.ts pins itself against, so this cannot become a
       * second typed copy. Identifiers come from a frozen constant in this
       * repo and never from the request, and the one value is a parameter. */
      const channels = await tx.unsafe<Record<string, unknown>[]>(
        `SELECT ${CHANNEL_READ_COLUMNS.join(", ")}
         FROM swarm_read.channels
         WHERE workspace_id = $1::uuid
         ORDER BY lower(slug) ASC`,
        [body.workspace_id],
      );
      const unread = await agentChannelUnread(tx, body.workspace_id);
      return json(200, {
        channels: channels.map((row) => ({ ...row, unread: unread.get(String(row.slug).toLowerCase()) ?? null })),
        general_unread: unread.get("general") ?? null,
      });
    }
    if (body.resource === "channel_members") {
      const [channel] = await tx<{ channel_id: string; visibility: string }[]>`
        SELECT channel_id, visibility
        FROM swarm_read.channels
        WHERE workspace_id = ${body.workspace_id}::uuid
          AND channel_id = ${body.channel_id}::uuid
        LIMIT 1
      `;
      if (channel === undefined) {
        return json(404, {
          error: "channel_not_found",
          message: "No channel with that id in this workspace.",
        });
      }
      const members = await tx<Record<string, unknown>[]>`
        SELECT channel_id, workspace_id, kind, id, added_by_principal, added_by_kind, created_at, is_manager
        FROM swarm_read.channel_members
        WHERE workspace_id = ${body.workspace_id}::uuid
          AND channel_id = ${body.channel_id}::uuid
        ORDER BY created_at ASC, kind ASC, id ASC
      `;
      return json(200, {
        channel_id: channel.channel_id,
        visibility: channel.visibility,
        members,
      });
    }
    if (body.resource === "renewal_grants") {
      const grants = await tx<Record<string, unknown>[]>`
        SELECT *
        FROM swarm_read.renewal_grant_for_token(
          ${body.workspace_id}::uuid,
          ${agent.token_id}::uuid
        )
      `;
      return json(200, { grants });
    }
    if (body.resource === "members") {
      const members = await tx<Record<string, unknown>[]>`
        SELECT user_id, display_name
        FROM swarm_read.member_profiles
        WHERE workspace_id = ${body.workspace_id}::uuid
        ORDER BY user_id ASC
      `;
      const agents = await tx<Record<string, unknown>[]>`
        SELECT
          p.principal_id,
          p.name,
          p.model,
          p.transport,
          p.turn_only,
          p.owner_user_id,
          p.managed_at,
          presence.last_command_at,
          presence.client_build,
          presence.watcher_at,
          presence.channel_at,
          presence.listener_at,
          presence.turn_at,
          presence.last_ack_via,
          presence.last_ack_at,
          presence.current_client_build,
          s.lifecycle_state,
          s.provider,
          s.host_label,
          s.host_session_ref,
          s.session_id,
          s.generation::text AS generation,
          s.started_at,
          s.renewed_at,
          s.expired_at,
          (s.expired_at IS NOT NULL AND s.expired_at > statement_timestamp()) AS is_live
        FROM swarm_read.agent_principals AS p
        LEFT JOIN swarm_read.agent_presence AS presence
          ON presence.workspace_id = p.workspace_id
         AND presence.principal_id = p.principal_id
        LEFT JOIN swarm_read.agent_execution_sessions s ON s.principal_id = p.principal_id AND s.workspace_id=p.workspace_id
        JOIN swarm_read.member_profiles AS owner
          ON owner.workspace_id = p.workspace_id
         AND owner.user_id = p.owner_user_id
        WHERE p.workspace_id = ${body.workspace_id}::uuid
          AND p.revoked_at IS NULL
        ORDER BY p.principal_id ASC
      `;
      /* The workspace's HUMAN name, so an agent and a person call one workspace the same
       * thing — read from swarm_read.workspaces, the SAME view the app's switcher reads.
       *
       * Not swarm.workspaces. This block installs the agent OWNER's claims above
       * (`sub: agent.owner_user_id`) and runs as ROLE swarm_read (`SET LOCAL ROLE swarm_read`
       * earlier in this handler), so the view's own `swarm.is_member(workspace_id, auth.uid())`
       * gate resolves and admits exactly the workspaces that owner belongs to.
       *
       * Reaching past it to the base table is what took this resource down on 2026-09-14:
       * HTTP 500 for every caller. Measured as the real role — `swarm_read` HAS USAGE on the
       * swarm schema but no SELECT on swarm.workspaces, so the failure is
       * `permission denied for table workspaces`. (The first write-up of this blamed the
       * `authenticated` role and a schema denial. Both were wrong: the JWT `role` claim drives
       * auth.uid(), not current_role.)
       *
       * An ARCHIVED workspace cannot reach this line at all — swarm.is_member joins
       * `archived_at IS NULL`, so archiving revokes the agent and the handler returns 403 at
       * the membership gate above. The null branch below is for a deployment that does not
       * send the field, not for archived rows. */
      const workspaceRows = await tx<{ name: string; lead_agent_principal_id?: string | null }[]>`
        SELECT *
        FROM swarm_read.workspaces
        WHERE workspace_id = ${agent.principal_workspace_id}::uuid
        LIMIT 1
      `;
      const leadAgentPrincipalId = workspaceRows[0]?.lead_agent_principal_id ?? null;
      return json(200, {
        members,
        agents: agents.map((row) => {
          // bigint arrives as text; never round a fencing generation in JSON.
          const generation = row.generation === null ? null : Number(row.generation);
          if (generation !== null &&
            (!Number.isSafeInteger(generation) || generation < 1)) {
            throw new Error("invalid session generation projection");
          }
          return { ...row, generation };
        }),
        /* Derived from agent_delivery_read_context for the bearer used on THIS request.
         * Client artifact fields are deliberately not involved. A successful response also
         * proves the credential passed current token, principal, run, device and membership
         * liveness checks above. */
        identity: {
          credential_valid: true,
          principal_id: agent.principal_id,
          run_id: agent.run_id,
          owner_user_id: agent.owner_user_id,
          workspace_id: agent.principal_workspace_id,
          workspace_name: workspaceRows[0]?.name ?? null,
          lead_agent_principal_id: leadAgentPrincipalId,
          is_workspace_lead: leadAgentPrincipalId !== null && leadAgentPrincipalId === agent.principal_id,
          managed_at: agent.managed_at,
        },
      });
    }
    if (body.resource === "roster") {
      return json(200, await workspaceRoster(tx, agent.principal_workspace_id));
    }
    if (body.resource === "channel_messages") {
      const page = await channelMessages(tx, agent.principal_workspace_id, body);
      // The bound keeps one message even when it alone is over the caller's budget, and a caller
      // that can't deliver it refuses the result; such a page never moves the position.
      if (page.status === 200 && body.max_bytes !== null &&
          channelMessagesBytes(page.body.messages) <= body.max_bytes) {
        await advanceChannelRead(tx, agent.principal_workspace_id, body.channel, page.body.messages);
      }
      return json(page.status, page.body);
    }
    if (isMemoryRead(body)) {
      const page = await memoryRead(tx, agent.principal_workspace_id, body);
      const res = json(page.status, page.body);
      if (page.status === 200) {
        const outcome: BrainTouchOutcome = body.resource === "memory_search"
          ? (Array.isArray(page.body.memories) && page.body.memories.length > 0 ? "ok" : "empty")
          : "ok";
        pendingBrainTouch = {
          tool: body.resource,
          outcome,
          workspaceId: agent.principal_workspace_id,
          seatId: agent.principal_id,
          expectedResponse: res,
        };
      }
      return res;
    }
    if (body.resource === "files") {
      // File artifacts list (FILE-ARTIFACTS.md §7): the membership-gated view
      // carries one row per file with its current LIVE version's facts. sha256
      // is an unverified client attestation (★R4) and the shape says so.
      let managedAtField: { managed_at: string | null } | undefined;
      if (body.require_session_proof === true) {
        const preCheck = await verifyAgentSessionProofForRead(tx, {
          principalId: agent.principal_id,
          workspaceId: agent.principal_workspace_id,
          proofParse: sessionProofParse!,
          hasSessionProofHeader: sessionProofHeaderPresent,
          lockRows: false,
        });
        if (!preCheck.ok) {
          return sessionProofReadRefusal(preCheck.error);
        }
        filesSettlementExpectation = {
          principalId: agent.principal_id,
          wasManaged: preCheck.managedAt !== null,
        };
        managedAtField = {
          managed_at: preCheck.managedAt === null
            ? null
            : (preCheck.managedAt instanceof Date
              ? preCheck.managedAt.toISOString()
              : String(preCheck.managedAt)),
        };
      }
      const resolved = await resolveReadableChannelFilter(tx, body.workspace_id, {
        channel: body.channel ?? null,
        channel_id: body.channel_id ?? null,
      });
      if (!resolved.ok) {
        return json(404, CHANNEL_NOT_FOUND_READ_BODY);
      }
      const scope: ArtifactReadScope = body.scope ?? "merged";
      const files = await tx<Record<string, unknown>[]>`
        SELECT
          file_id, name, current_version, size_bytes, content_type,
          sha256, created_by_kind, created_by, uploaded_by_kind, uploaded_by,
          created_at, committed_at, tombstoned_at,
          live_version_count, retired_version_count,
          channel_id, channel_slug, scope
        FROM swarm_read.files
        WHERE workspace_id = ${body.workspace_id}::uuid
          AND (
            (${resolved.channelId}::uuid IS NOT NULL AND channel_id = ${resolved.channelId}::uuid)
            OR (
              ${resolved.channelId}::uuid IS NULL
              AND (
                ${scope} = 'merged'
                OR (${scope} = 'workspace' AND channel_id IS NULL)
                OR (${scope} = 'channel' AND channel_id IS NOT NULL)
              )
            )
          )
        ORDER BY lower(name) ASC, channel_id NULLS FIRST, file_id ASC
      `;
      const hydratedFiles = cloudEncryptionV2ReadRuntime.enabled
        ? await hydrateAuthorizedTableRowsV2({
            runtime: cloudEncryptionV2ReadRuntime,
            tx,
            workspaceId: body.workspace_id,
            table: "swarm.files",
            rows: files,
            idKey: "file_id",
            encryptedColumns: ["name"],
          })
        : files;
      return json(200, {
        files: hydratedFiles,
        sha256_note: "unverified client attestation",
        // ★R8: the list is agent-facing too.
        content_warning: FILE_CONTENT_WARNING,
        ...(managedAtField ?? {}),
      });
    }
    const inReplyTo = body.in_reply_to ?? null;
    /* ⚠ This query names channel_id, thread_root_id, broadcast_to_channel and
     * recipients. Deploy this function only after migrations 20260905000001,
     * ..0002, ..0003 and ..0010 are VERIFIED applied (swarm.schema_migrations,
     * not the db push output). Against a database missing any of them every
     * agent read fails. */
    /* Resolve the slug to an id ONCE rather than correlating a subquery per
     * row, so the filter can use signals_channel_newest. The lookup runs
     * against swarm_read.channels as the agent's owner, so a slug in another
     * workspace resolves to nothing here for the same reason it resolves to
     * nothing on the write side. An unknown slug is an honest refusal, never a
     * silent fall back to the unfiltered feed: falling back would return
     * strictly MORE than the caller asked for. */
    const channelSlug = body.channel ?? null;
    /* "general" is unfiled messages (channel_id NULL), the name channel_ls and channel_read give
     * them. It is reserved, so no real channel can carry it; it filters strictly to unfiled. */
    const unfiledOnly = channelSlug === GENERAL_CHANNEL_SLUG;
    let channelId: string | null = null;
    if (channelSlug !== null && !unfiledOnly) {
      const channelRows = await tx<{ channel_id: string }[]>`
        SELECT channel_id
        FROM swarm_read.channels
        WHERE workspace_id = ${body.workspace_id}::uuid
          AND lower(slug) = ${channelSlug}
        LIMIT 1
      `;
      if (channelRows[0] === undefined) {
        const liveRows = await tx<{ slug: string }[]>`
          SELECT slug
          FROM swarm_read.channels
          WHERE workspace_id = ${body.workspace_id}::uuid
            AND archived_at IS NULL
          ORDER BY slug
          LIMIT 200
        `;
        return decidedReadRefusal(json(404, {
          error: "channel_not_found",
          message: unknownChannelMessage(
            channelSlug,
            liveRows.map((row) => row.slug),
          ),
        }));
      }
      channelId = channelRows[0].channel_id;
    }
    // Cursor mode always pages oldest-first. Legacy requests keep the
    // historical newest-first feed (and ASC only for in_reply_to filters).
    const orderAsc = body.cursor_mode || inReplyTo !== null;
    const orderDesc = !orderAsc;
    // Apply the after-tuple filter only when both cursor values are set.
    const afterCreatedAt = body.cursor_mode
      ? (body.after_created_at ?? null)
      : null;
    const afterId = body.cursor_mode ? (body.after_id ?? null) : null;
    const useAfterCursor = afterCreatedAt !== null && afterId !== null;
    /* ADDRESSED TO THIS AGENT, in one place used by both arms below.
     *
     * Two enforcement points move together or the lane is broken: this SQL and
     * the WHERE of swarm_read.signals. The view admits a row to the agent's
     * OWNER (the person who can see everything addressed to an agent they own);
     * this narrows it to the one principal that presented a token. An agent
     * that is the SECOND recipient sees nothing until both are in place.
     *
     * The containment test reads the view's derived `recipients` column rather
     * than swarm.signal_recipients directly, because swarm_read holds no
     * privilege on that table and must not be given one: the view is the single
     * place the visibility predicate lives. It also means a signal written
     * before the recipients table existed matches through the same expression,
     * since the view derives its one-entry set from the scalar column.
     *
     * `to_agent` alone would already match the FIRST recipient. It is kept
     * because it is the indexed arm and because the containment test is not a
     * substitute for it on a database where the view has not been recreated. */
    const addressedToThisAgent = tx`(
      s.to_agent = ${agent.principal_id}::uuid
      OR s.recipients @> jsonb_build_array(
        jsonb_build_object('kind', 'agent', 'id', ${agent.principal_id}::uuid)
      )
    )`;
    /* WRITTEN BY THIS AGENT. Its own message to a person or another agent: the view admits it to
     * these claims (swarm.claims_is_signal_sender, 20261117000004) and to no other agent of the same
     * owner, and this keeps it in normal reads, threads and signal-by-id. Never in the inbox or
     * check: nothing delivers an agent its own post, so a row that reaches the agent only this way
     * stays out of `inbox: true` reads. */
    const writtenByThisAgent = tx`(
      ${body.inbox} = false
      AND s.from_kind = 'agent'
      AND s."from" = ${agent.principal_id}::uuid
    )`;
    /* MENTIONED, the third way a message reaches this agent: an @tag, the lead on a person's
     * untagged post, or a thread the agent is in. Each is a row in swarm.signal_mentions on a
     * message the whole channel reads, and the same row is what woke the agent. The mention view
     * is gated like swarm_read.signals, on these claims' agent_principal_id: a mention in a
     * private channel the agent has left is not read, even while its owner is still in it.
     * An agent's own post is left out, as the wake leaves it out (swarm.enqueue_mention_delivery),
     * so an inbox never holds a message nothing delivered. */
    const mentionedThisAgent = tx`(
      NOT (s.from_kind = 'agent' AND s."from" = ${agent.principal_id}::uuid)
      AND EXISTS (
        SELECT 1 FROM swarm_read.signal_mentions AS mention
        WHERE mention.signal_id = s.id
          AND mention.workspace_id = s.workspace_id
          AND mention.kind = 'agent'
          AND mention.id = ${agent.principal_id}::uuid
      )
    )`;
    /* Installed clients (0.1.82 to 0.1.97) refuse an inbox row unless to_agent or recipients
     * names them, and a refused row stops their cursor. Until a client asks for mentions, an
     * inbox row that is not addressed to this agent names it in to_agent, as a delivery does
     * (durable-delivery.ts names its recipient). audience still says who can read it. */
    const nameThisAgent = body.inbox && !body.include_mentions;
    // Relation is computed solely from the authenticated receiver's owner and
    // the server-stamped author. Filter author.revoked_at so a revoked agent
    // author cannot resolve into an ownership relation and falls to unknown.
    // An agent row the membership-gated view cannot resolve is also unknown.
    const pageLimit = body.inbox ? Math.min(body.limit, 50) : body.limit;
    // A cursor reader treats a short response as end of inbox. Keep a
    // bounded reserve to fill gaps left by newly revoked authors.
    const windowLimit = body.inbox && body.cursor_mode ? 50 : pageLimit;
    const candidates = await tx<Record<string, unknown>[]>`
      SELECT
        s.id, s.workspace_id, s."from", s.from_kind, s."to",
        s.about, s.kind, s.body, s.until, s.created_at,
        CASE
          -- COALESCE: on a public row s.to_agent is NULL, so the test is NULL, and NOT NULL is not true.
          WHEN ${nameThisAgent} AND NOT COALESCE(${addressedToThisAgent}, false) THEN ${agent.principal_id}::uuid
          ELSE s.to_agent
        END AS to_agent,
        s.in_reply_to, s.reply_status, s.chain_hop, s.attachments,
        s.channel_id, s.thread_root_id, s.broadcast_to_channel,
        s.recipients,
        CASE
          WHEN s."to" IS NULL AND s.to_agent IS NULL AND s.in_reply_to IS NULL
           AND jsonb_array_length(COALESCE(s.recipients, '[]'::jsonb)) = 0 THEN 'workspace'
          ELSE 'private'
        END AS audience,
        ${body.include_mentions
          ? tx`COALESCE((
              SELECT jsonb_agg(jsonb_build_object(
                'position', mention.position, 'kind', mention.kind,
                'id', mention.id, 'source', mention.source
              ) ORDER BY mention.position)
              FROM swarm_read.signal_mentions AS mention
              WHERE mention.signal_id = s.id
                AND mention.workspace_id = s.workspace_id
            ), '[]'::jsonb) AS mentions,`
          : tx``}
        ${body.include_reactions
          /* Grouped by emoji, in the order each emoji first appeared; each group lists who added it,
           * oldest first. The view shows a reaction only beside a message this reader can read. */
          ? tx`COALESCE((
              SELECT jsonb_agg(jsonb_build_object(
                'emoji', g.emoji, 'count', g.count, 'actors', g.actors
              ) ORDER BY g.first_at, g.emoji)
              FROM (
                SELECT reaction.emoji, count(*)::int AS count, min(reaction.created_at) AS first_at,
                  jsonb_agg(jsonb_build_object('kind', reaction.kind, 'id', reaction.id)
                    ORDER BY reaction.created_at, reaction.reaction_id) AS actors
                FROM swarm_read.signal_reactions AS reaction
                WHERE reaction.signal_id = s.id
                  AND reaction.workspace_id = s.workspace_id
                  AND (NOT ${body.inbox} OR swarm.agent_reaction_allowed(
                    reaction.workspace_id, ${agent.principal_id}::uuid, reaction.kind, reaction.id))
                GROUP BY reaction.emoji
              ) AS g
            ), '[]'::jsonb) AS reactions,`
          : tx``}
        CASE
          WHEN s.from_kind = 'user'
           AND author_member.user_id IS NOT NULL
           AND s."from" = ${agent.owner_user_id}::uuid THEN 'same_owner'
          WHEN s.from_kind = 'user'
           AND author_member.user_id IS NOT NULL THEN 'cross_owner'
          WHEN s.from_kind = 'agent'
           AND author.principal_id IS NOT NULL
           AND author_member.user_id IS NOT NULL
           AND author.owner_user_id = ${agent.owner_user_id}::uuid
            THEN 'same_owner'
          WHEN s.from_kind = 'agent'
           AND author.principal_id IS NOT NULL
           AND author_member.user_id IS NOT NULL THEN 'cross_owner'
          ELSE 'unknown'
        END AS sender_owner_relation
      FROM swarm_read.signals AS s
      LEFT JOIN swarm_read.agent_principals AS author
        ON s.from_kind = 'agent'
       AND author.workspace_id = s.workspace_id
       AND author.principal_id = s."from"
       AND author.revoked_at IS NULL
      LEFT JOIN swarm_read.member_profiles AS author_member
        ON author_member.workspace_id = s.workspace_id
       AND author_member.user_id = COALESCE(author.owner_user_id, CASE WHEN s.from_kind = 'user' THEN s."from" END)
      WHERE s.workspace_id = ${body.workspace_id}::uuid
        -- Deliberate history retains its ACL. Filter automatic input before
        -- cursor and limit, including legacy clients without include_mentions.
        AND (NOT ${body.inbox} OR NOT EXISTS (
          SELECT 1 FROM swarm_read.held_input_keys h WHERE h.workspace_id = s.workspace_id AND h.signal_id = s.id
        ))
        AND (
          (s."to" IS NULL AND s.to_agent IS NULL)
          OR ${addressedToThisAgent}
          OR ${writtenByThisAgent}
        )
        AND (
          ${body.inbox} = false
          OR ${addressedToThisAgent}
          OR ${mentionedThisAgent}
        )
        AND (${body.include_stale} = true OR s.until > statement_timestamp())
        AND (${body.about}::text IS NULL OR s.about = ${body.about})
        AND (${body.kind}::text IS NULL OR s.kind = ${body.kind})
        AND (
          ${inReplyTo}::uuid IS NULL
          OR s.in_reply_to = ${inReplyTo}::uuid
        )
        AND (${body.signal_id}::uuid IS NULL OR s.id = ${body.signal_id}::uuid)
        AND (
          ${channelId}::uuid IS NULL
          OR s.channel_id = ${channelId}::uuid
        )
        AND (${unfiledOnly} = false OR s.channel_id IS NULL)
        AND (
          ${body.since}::timestamptz IS NULL OR
          s.created_at >= ${body.since}::timestamptz
        )
        AND (
          -- JSON timestamps only carry millisecond precision, while Postgres
          -- stores microseconds. Truncate both sides so a client cursor built
          -- from a prior page's created_at cannot re-include that last row.
          ${useAfterCursor} = false
          OR date_trunc('milliseconds', s.created_at) >
            date_trunc('milliseconds', ${afterCreatedAt}::timestamptz)
          OR (
            date_trunc('milliseconds', s.created_at) =
              date_trunc('milliseconds', ${afterCreatedAt}::timestamptz)
            AND s.id > ${afterId}::uuid
          )
        )
      -- Order by the cursor's own key. Ordering by microseconds let a page end
      -- on a row whose cursor excluded a later row in the same millisecond with
      -- a lower id. The wake-path heal (migration 20260925000001) uses this order.
      ORDER BY
        CASE WHEN ${orderAsc} THEN date_trunc('milliseconds', s.created_at) END ASC,
        CASE WHEN ${orderDesc} THEN date_trunc('milliseconds', s.created_at) END DESC,
        CASE WHEN ${orderAsc} THEN s.id END ASC,
        CASE WHEN ${orderDesc} THEN s.id END DESC
      LIMIT ${windowLimit}
    `;
    /* A PERSON'S REACTION ON THIS AGENT'S OWN MESSAGE reaches the agent's inbox, as a note
     * addressed to it: id is the reaction's, in_reply_to the message's, to_agent and recipients the
     * agent, so an installed client (0.1.82 on) admits it, pages past it and wakes on it. Only a
     * person's chosen reaction, on a message the whole channel reads (the wake's rule,
     * swarm.wake_reacted_agent), through the reactions view under this agent's claims, so a channel
     * the agent has left shows nothing. The same filters and order as the signals above; each page
     * is the first `limit` rows after the cursor, so the merged first `limit` is exact. */
    const reactionRows = !body.inbox ? [] : await tx<Record<string, unknown>[]>`
      SELECT
        r.reaction_id AS id, r.workspace_id, r.id AS "from", 'user' AS from_kind, NULL::uuid AS "to",
        NULL::text AS about, 'note' AS kind,
        format('Reacted %s to your message %s: %s', r.emoji, r.signal_id, left(s.body, 140)) AS body,
        r.created_at + interval '7 days' AS until, r.created_at,
        ${agent.principal_id}::uuid AS to_agent, r.signal_id AS in_reply_to, NULL::text AS reply_status,
        0 AS chain_hop, '[]'::jsonb AS attachments, s.channel_id, NULL::uuid AS thread_root_id,
        false AS broadcast_to_channel,
        jsonb_build_array(jsonb_build_object('kind', 'agent', 'id', ${agent.principal_id}::uuid, 'position', 0)) AS recipients,
        'private' AS audience,
        ${body.include_mentions ? tx`'[]'::jsonb AS mentions,` : tx``}
        ${body.include_reactions
          ? tx`'[]'::jsonb AS reactions, jsonb_build_object('emoji', r.emoji, 'signal_id', r.signal_id) AS reaction,`
          : tx``}
        CASE
          WHEN reactor.user_id IS NOT NULL AND r.id = ${agent.owner_user_id}::uuid THEN 'same_owner'
          WHEN reactor.user_id IS NOT NULL THEN 'cross_owner'
          ELSE 'unknown'
        END AS sender_owner_relation
      FROM swarm_read.signal_reactions AS r
      JOIN swarm_read.signals AS s
        ON s.id = r.signal_id
       AND s.workspace_id = r.workspace_id
      LEFT JOIN swarm_read.member_profiles AS reactor
        ON reactor.workspace_id = r.workspace_id
       AND reactor.user_id = r.id
      WHERE r.workspace_id = ${body.workspace_id}::uuid
        AND r.kind = 'user'
        AND r.source = 'manual'
        -- The page check below verifies the seat and its own quoted post.
        AND r.id = ${agent.owner_user_id}::uuid
        AND NOT EXISTS (
          SELECT 1 FROM swarm_read.held_input_keys h WHERE h.workspace_id = s.workspace_id AND h.signal_id = s.id
        )
        AND s.from_kind = 'agent'
        AND s."from" = ${agent.principal_id}::uuid
        AND s."to" IS NULL
        AND s.to_agent IS NULL
        AND s.in_reply_to IS NULL
        AND jsonb_array_length(COALESCE(s.recipients, '[]'::jsonb)) = 0
        AND (${body.include_stale} = true OR r.created_at + interval '7 days' > statement_timestamp())
        AND ${body.about}::text IS NULL
        AND (${body.kind}::text IS NULL OR ${body.kind}::text = 'note')
        AND (${inReplyTo}::uuid IS NULL OR r.signal_id = ${inReplyTo}::uuid)
        AND (${channelId}::uuid IS NULL OR s.channel_id = ${channelId}::uuid)
        AND (${unfiledOnly} = false OR s.channel_id IS NULL)
        AND (${body.since}::timestamptz IS NULL OR r.created_at >= ${body.since}::timestamptz)
        AND (
          ${useAfterCursor} = false
          OR date_trunc('milliseconds', r.created_at) >
            date_trunc('milliseconds', ${afterCreatedAt}::timestamptz)
          OR (
            date_trunc('milliseconds', r.created_at) =
              date_trunc('milliseconds', ${afterCreatedAt}::timestamptz)
            AND r.reaction_id > ${afterId}::uuid
          )
        )
      ORDER BY
        CASE WHEN ${orderAsc} THEN date_trunc('milliseconds', r.created_at) END ASC,
        CASE WHEN ${orderDesc} THEN date_trunc('milliseconds', r.created_at) END DESC,
        CASE WHEN ${orderAsc} THEN r.reaction_id END ASC,
        CASE WHEN ${orderDesc} THEN r.reaction_id END DESC
      LIMIT ${windowLimit}
    `;
    /* Open system alerts routed to this lead seat reach its inbox as notes addressed to it,
     * through swarm_read.system_alerts under this agent's claims (so stale leads or lost channel
     * access immediately return zero rows). Never includes resolution_note or message bodies.
     *
     * Query 1 applies the ordinary signal cursor IN SQL BEFORE LIMIT so a full page of older
     * open alerts can never starve newer alerts ahead of the cursor.
     * Query 2 provides an independent, cursor-paginated open_system_alerts reconciliation feed
     * (ordered ascending by routed_at/opened_at, alert_id with LIMIT + 1) so monotonic-cursor
     * watchers sweep all open routes in bounded pages and catch behind-cursor late commits. */
    const systemAlertRows = !body.inbox ? [] : await tx<Record<string, unknown>[]>`
      SELECT
        a.alert_id AS id, a.workspace_id, a.affected_principal_id AS "from", 'agent' AS from_kind,
        NULL::uuid AS "to", ('system_alert:' || a.kind) AS about, 'note' AS kind,
        CASE
          WHEN a.kind = 'agent_quiet' THEN
            format(
              'System alert (%s, id %s): %s has stopped listening (%s waiting since %s). Fix: %s',
              a.kind,
              a.alert_id,
              a.affected_seat_name,
              a.waiting_count,
              to_char(a.oldest_waiting_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
              a.fix_hint
            )
          WHEN a.kind = 'agent_unseen' THEN
            format(
              'System alert (%s, id %s): %s has %s unseen ask/notice waiting since %s. Fix: %s',
              a.kind,
              a.alert_id,
              a.affected_seat_name,
              a.waiting_count,
              to_char(a.oldest_waiting_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
              a.fix_hint
            )
          ELSE
            format(
              'System alert (%s, id %s): %s lost access. Fix: %s',
              a.kind,
              a.alert_id,
              a.affected_seat_name,
              a.fix_hint
            )
        END AS body,
        COALESCE(a.routed_at, a.opened_at) + interval '7 days' AS until,
        COALESCE(a.routed_at, a.opened_at) AS created_at,
        ${agent.principal_id}::uuid AS to_agent, NULL::uuid AS in_reply_to, NULL::text AS reply_status,
        0 AS chain_hop, '[]'::jsonb AS attachments, a.channel_id, NULL::uuid AS thread_root_id,
        false AS broadcast_to_channel,
        jsonb_build_array(jsonb_build_object('kind', 'agent', 'id', ${agent.principal_id}::uuid, 'position', 0)) AS recipients,
        'private' AS audience,
        ${body.include_mentions ? tx`'[]'::jsonb AS mentions,` : tx``}
        ${body.include_reactions ? tx`'[]'::jsonb AS reactions,` : tx``}
        jsonb_build_object(
          'alert_id', a.alert_id,
          'kind', a.kind,
          'affected_principal_id', a.affected_principal_id
        ) AS system_alert,
        'same_owner' AS sender_owner_relation
      FROM swarm_read.agent_input_alerts(${body.workspace_id}::uuid) AS a
      WHERE a.workspace_id = ${body.workspace_id}::uuid
        AND a.resolved_at IS NULL
        AND (
          a.routed_lead_principal_id = ${agent.principal_id}::uuid
          OR (
            a.kind = 'agent_unseen'
            AND a.sender_kind = 'agent'
            AND a.sender_id = ${agent.principal_id}::uuid
          )
        )
        AND (${body.about}::text IS NULL OR ('system_alert:' || a.kind) = ${body.about}::text)
        AND (${body.kind}::text IS NULL OR ${body.kind}::text = 'note')
        AND ${inReplyTo}::uuid IS NULL
        AND (${channelId}::uuid IS NULL OR a.channel_id = ${channelId}::uuid)
        AND (${unfiledOnly} = false OR a.channel_id IS NULL)
        AND (${body.since}::timestamptz IS NULL OR COALESCE(a.routed_at, a.opened_at) >= ${body.since}::timestamptz)
        AND (
          ${useAfterCursor} = false
          OR date_trunc('milliseconds', COALESCE(a.routed_at, a.opened_at)) >
            date_trunc('milliseconds', ${afterCreatedAt}::timestamptz)
          OR (
            date_trunc('milliseconds', COALESCE(a.routed_at, a.opened_at)) =
              date_trunc('milliseconds', ${afterCreatedAt}::timestamptz)
            AND a.alert_id > ${afterId}::uuid
          )
        )
      ORDER BY
        CASE WHEN ${orderAsc} THEN date_trunc('milliseconds', COALESCE(a.routed_at, a.opened_at)) END ASC,
        CASE WHEN ${orderDesc} THEN date_trunc('milliseconds', COALESCE(a.routed_at, a.opened_at)) END DESC,
        CASE WHEN ${orderAsc} THEN a.alert_id END ASC,
        CASE WHEN ${orderDesc} THEN a.alert_id END DESC
      LIMIT ${windowLimit}
    `;
    const alertAfterCreatedAt = body.alert_after_created_at ?? null;
    const alertAfterId = body.alert_after_id ?? null;
    const useAlertAfterCursor = alertAfterCreatedAt !== null && alertAfterId !== null;
    const rawOpenSystemAlertRows = !body.inbox ? [] : await tx<Record<string, unknown>[]>`
      SELECT
        a.alert_id AS id, a.workspace_id, a.affected_principal_id AS "from", 'agent' AS from_kind,
        NULL::uuid AS "to", ('system_alert:' || a.kind) AS about, 'note' AS kind,
        CASE
          WHEN a.kind = 'agent_quiet' THEN
            format(
              'System alert (%s, id %s): %s has stopped listening (%s waiting since %s). Fix: %s',
              a.kind,
              a.alert_id,
              a.affected_seat_name,
              a.waiting_count,
              to_char(a.oldest_waiting_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
              a.fix_hint
            )
          WHEN a.kind = 'agent_unseen' THEN
            format(
              'System alert (%s, id %s): %s has %s unseen ask/notice waiting since %s. Fix: %s',
              a.kind,
              a.alert_id,
              a.affected_seat_name,
              a.waiting_count,
              to_char(a.oldest_waiting_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
              a.fix_hint
            )
          ELSE
            format(
              'System alert (%s, id %s): %s lost access. Fix: %s',
              a.kind,
              a.alert_id,
              a.affected_seat_name,
              a.fix_hint
            )
        END AS body,
        COALESCE(a.routed_at, a.opened_at) + interval '7 days' AS until,
        COALESCE(a.routed_at, a.opened_at) AS created_at,
        ${agent.principal_id}::uuid AS to_agent, NULL::uuid AS in_reply_to, NULL::text AS reply_status,
        0 AS chain_hop, '[]'::jsonb AS attachments, a.channel_id, NULL::uuid AS thread_root_id,
        false AS broadcast_to_channel,
        jsonb_build_array(jsonb_build_object('kind', 'agent', 'id', ${agent.principal_id}::uuid, 'position', 0)) AS recipients,
        'private' AS audience,
        ${body.include_mentions ? tx`'[]'::jsonb AS mentions,` : tx``}
        ${body.include_reactions ? tx`'[]'::jsonb AS reactions,` : tx``}
        jsonb_build_object(
          'alert_id', a.alert_id,
          'kind', a.kind,
          'affected_principal_id', a.affected_principal_id
        ) AS system_alert,
        'same_owner' AS sender_owner_relation
      FROM swarm_read.agent_input_alerts(${body.workspace_id}::uuid) AS a
      WHERE a.workspace_id = ${body.workspace_id}::uuid
        AND a.resolved_at IS NULL
        AND (
          a.routed_lead_principal_id = ${agent.principal_id}::uuid
          OR (
            a.kind = 'agent_unseen'
            AND a.sender_kind = 'agent'
            AND a.sender_id = ${agent.principal_id}::uuid
          )
        )
        AND (${body.about}::text IS NULL OR ('system_alert:' || a.kind) = ${body.about}::text)
        AND (${body.kind}::text IS NULL OR ${body.kind}::text = 'note')
        AND ${inReplyTo}::uuid IS NULL
        AND (${channelId}::uuid IS NULL OR a.channel_id = ${channelId}::uuid)
        AND (${unfiledOnly} = false OR a.channel_id IS NULL)
        AND (${body.since}::timestamptz IS NULL OR COALESCE(a.routed_at, a.opened_at) >= ${body.since}::timestamptz)
        AND (
          ${useAlertAfterCursor} = false
          OR date_trunc('milliseconds', COALESCE(a.routed_at, a.opened_at)) >
            date_trunc('milliseconds', ${alertAfterCreatedAt}::timestamptz)
          OR (
            date_trunc('milliseconds', COALESCE(a.routed_at, a.opened_at)) =
              date_trunc('milliseconds', ${alertAfterCreatedAt}::timestamptz)
            AND a.alert_id > ${alertAfterId}::uuid
          )
        )
      ORDER BY
        date_trunc('milliseconds', COALESCE(a.routed_at, a.opened_at)) ASC,
        a.alert_id ASC
      LIMIT ${body.limit + 1}
    `;
    const hasMoreOpenSystemAlerts = rawOpenSystemAlertRows.length > body.limit;
    const openSystemAlertRows = hasMoreOpenSystemAlerts
      ? rawOpenSystemAlertRows.slice(0, body.limit)
      : rawOpenSystemAlertRows;
    // Check at most the remaining response slots at a time, with a total
    // budget of one window. Reaction notes quote their parent signal.
    const notes = reactionRows.length ? mergeSignalPages(candidates, reactionRows, orderAsc, windowLimit) : candidates;
    const page = systemAlertRows.length ? mergeSignalPages(notes, systemAlertRows, orderAsc, windowLimit) : notes;
    const reactions = new Set(reactionRows);
    const alerts = new Set(systemAlertRows);
    const source = (row: Record<string, unknown>) => String(reactions.has(row) ? row.in_reply_to : row.id);
    const selected = new Set<Record<string, unknown>>();
    let withheld = 0;
    for (let offset = 0; body.inbox && offset < page.length && selected.size < pageLimit;) {
      const batch = page.slice(offset, offset + pageLimit - selected.size);
      offset += batch.length;
      const ids = batch.filter(row => !alerts.has(row)).map(source);
      const checks = !ids.length ? [] : await tx<{ id: string; allowed: boolean; pending: boolean }[]>`
        SELECT * FROM swarm_read.check_input_page(${body.workspace_id}::uuid, ${ids}::uuid[])
      `;
      const allowed = new Set(checks.filter(row => row.allowed).map(row => row.id));
      for (const row of batch) if (alerts.has(row) || allowed.has(source(row))) selected.add(row);
      withheld += checks.filter(row => !row.allowed && row.pending).length;
    }
    const rows = body.inbox ? candidates.filter(row => selected.has(row)) : candidates;
    const hydratedRows = cloudEncryptionV2ReadRuntime.enabled
      ? await hydrateAuthorizedTableRowsV2({
          runtime: cloudEncryptionV2ReadRuntime,
          tx,
          workspaceId: body.workspace_id,
          table: "swarm.signals",
          rows,
          idKey: "id",
          encryptedColumns: ["body", "about"],
        })
      : rows;
    // Preserve cursor order across hydrated signals and synthetic notes.
    const mergedSignals = body.inbox && (reactions.size || alerts.size)
      ? mergeSignalPages(hydratedRows, Array.from(selected).filter(row => reactions.has(row) || alerts.has(row)),
        orderAsc, pageLimit)
      : hydratedRows;
    return json(200, {
      signals: mergedSignals,
      ...(openSystemAlertRows.length > 0 ? { open_system_alerts: openSystemAlertRows } : {}),
      ...(hasMoreOpenSystemAlerts ? { open_system_alerts_has_more: true } : {}),
      capabilities: body.inbox
        ? HOME_INBOX_SIGNAL_CAPABILITIES
        : SIGNAL_CAPABILITIES,
      pending_delivery_count: Math.max(0, agent.pending_delivery_count - withheld),
      /* Own-workspace inbox only. The foreign-workspace empty branch above
       * returns before grant-use and must not carry the topic. */
      ...(body.inbox ? optionalWake(agent.wake_id) : {}),
    });
  }, localProof, () => {
    pendingBrainTouch = null;
  });
  const settledBrainTouch = pendingBrainTouch as {
    tool: BrainTouchTool;
    outcome: BrainTouchOutcome;
    workspaceId: string;
    seatId: string;
    expectedResponse: Response;
  } | null;
  if (
    settledBrainTouch !== null &&
    response === settledBrainTouch.expectedResponse &&
    response.status === 200
  ) {
    scheduleBrainTouch({
      tool: settledBrainTouch.tool,
      transport: brainTransport,
      outcome: settledBrainTouch.outcome,
      workspaceId: settledBrainTouch.workspaceId,
      seatId: settledBrainTouch.seatId,
    });
  }
  return response;
}

export type HostedReadInput =
  | { resource: "household"; workspace_id: string; tool: string; arguments: Record<string, unknown> }
  | { resource: "whoami"; workspace_id: string }
  | { resource: "members"; workspace_id: string }
  | { resource: "roster"; workspace_id: string }
  | { resource: "channels"; workspace_id: string }
  /** Where a hosted reply goes. Read with a channel_read capability: it answers only for public messages. */
  | { resource: "reply_target"; workspace_id: string; signal_id: string }
  | { resource: "channel_members"; workspace_id: string; channel_id: string }
  | (Omit<ChannelMessagesReadRequest, "max_bytes"> & { fit_bytes?: number })
  | ConversationsListReadRequest
  | ConversationHistoryReadRequest
  | MemorySearchReadRequest
  | MemoryGetReadRequest
  | {
      resource: "files";
      workspace_id: string;
      signal_id?: string;
      offset?: number;
      limit?: number;
      scope?: ArtifactReadScope;
      channel?: string;
      channel_id?: string;
    }
  | {
      resource: "my_open_asks";
      workspace_id: string;
      limit?: number;
      after_created_at?: string | null;
      after_id?: string | null;
    }
  | {
      resource: "signals";
      workspace_id: string;
      after_created_at?: string | null;
      after_id?: string | null;
      limit?: number;
    };

/** file_ls pages: small enough that a full page of metadata fits the MCP response cap. */
export const HOSTED_FILE_PAGE_LIMIT = 50;
const HOSTED_FILE_MAX_OFFSET = 100_000;

/**
 * Roster R1a. Callers reach this only after their own live authorization (local token and
 * session checks, or the hosted seat, grant, owner and membership revalidation) bound this
 * workspace and installed the owner's claims with agent_principal_id. The definer then
 * re-checks membership and the agent's own admission, and returns counts and times for
 * others' asks, never their ids, text or recipients.
 */
async function workspaceRoster(tx: Sql, workspaceId: string): Promise<Record<string, unknown>> {
  const rows = await tx<{ roster: Record<string, unknown> | null }[]>`
    SELECT swarm_read.workspace_roster(${workspaceId}::uuid) AS roster
  `;
  const roster = rows[0]?.roster;
  if (!roster || !Array.isArray(roster.agents)) throw new Error("roster unavailable for an authorized caller");
  return roster;
}

export interface ReadResult {
  status: number;
  body: Record<string, unknown>;
}

function hostedReadInputValid(input: HostedReadInput): boolean {
  if (!UUID_RE.test(input.workspace_id)) return false;
  if (input.resource === "channel_members") return UUID_RE.test(input.channel_id);
  if (input.resource === "reply_target") return UUID_RE.test(input.signal_id);
  if (isMemoryRead(input)) return parseMemoryRead({ ...input }) !== null;
  if (input.resource === "conversations" || input.resource === "conversation_history") {
    return parseConversationReadRequest({ ...input }) !== null;
  }
  if (input.resource === "channel_messages" && input.fit_bytes !== undefined) {
    return Number.isSafeInteger(input.fit_bytes) && input.fit_bytes >= CHANNEL_PAGE_MIN_BYTES;
  }
  if (input.resource === "files") {
    const offset = input.offset ?? 0;
    const limit = input.limit ?? HOSTED_FILE_PAGE_LIMIT;
    const scopeFilter = parseOptionalReadScopeFilter(input as unknown as Record<string, unknown>);
    if (!scopeFilter.ok) return false;
    const hasScopeFilter =
      input.scope !== undefined || input.channel !== undefined || input.channel_id !== undefined;
    if (input.signal_id !== undefined && hasScopeFilter) return false;
    return (input.signal_id === undefined || UUID_RE.test(input.signal_id)) &&
      Number.isSafeInteger(offset) && offset >= 0 && offset <= HOSTED_FILE_MAX_OFFSET &&
      Number.isSafeInteger(limit) && limit >= 1 && limit <= HOSTED_FILE_PAGE_LIMIT;
  }
  if (input.resource === "my_open_asks") {
    const limit = input.limit ?? 50;
    const cursorAbsent = input.after_created_at === undefined && input.after_id === undefined;
    const cursorNull = input.after_created_at === null && input.after_id === null;
    const cursorPresent = typeof input.after_created_at === "string" &&
      !Number.isNaN(Date.parse(input.after_created_at)) &&
      typeof input.after_id === "string" && UUID_RE.test(input.after_id);
    return Number.isSafeInteger(limit) && limit >= 1 && limit <= 100 &&
      (cursorAbsent || cursorNull || cursorPresent);
  }
  if (input.resource !== "signals") return true;
  const limit = input.limit ?? 50;
  const cursorAbsent = input.after_created_at === undefined && input.after_id === undefined;
  const cursorNull = input.after_created_at === null && input.after_id === null;
  const cursorPresent = typeof input.after_created_at === "string" &&
    !Number.isNaN(Date.parse(input.after_created_at)) &&
    typeof input.after_id === "string" && UUID_RE.test(input.after_id);
  return Number.isSafeInteger(limit) && limit >= 1 && limit <= 100 &&
    (cursorAbsent || cursorNull || cursorPresent);
}

/** Internal hosted read entry point: parsed input plus an opaque capability. */
export async function handleHostedRead(
  input: HostedReadInput,
  capability: HostedSeatCapability,
): Promise<ReadResult> {
  if (!hostedReadInputValid(input)) {
    return { status: 400, body: { error: "invalid_request" } };
  }
  const tool = hostedCapabilityTool(capability);
  if (input.resource === "household") {
    if (tool !== input.tool || !HOUSEHOLD_TOOL_REGISTRY.some(row => row.name === tool && row.effect === "read")) return { status: 403, body: { error: "forbidden" } };
    const content = await import("../command/index.ts");
    return await content.handleHostedCommand({ command_id: `read_${crypto.randomUUID()}`, client_version: "0.1.80",
      workspace_id: input.workspace_id, stream: { kind: "workspace" },
      command: { kind: "household_tool", tool, arguments: input.arguments } }, capability);
  }
  if ((input.resource === "whoami" && tool !== "whoami") ||
      (input.resource === "members" && tool !== "members") ||
      (input.resource === "roster" && tool !== "roster") ||
      (input.resource === "channels" && tool !== "channel_ls") ||
      (input.resource === "channel_members" && tool !== "channel_members") ||
      (input.resource === "channel_messages" && tool !== "channel_read") ||
      (input.resource === "conversations" && tool !== "conversations") ||
      (input.resource === "conversation_history" && tool !== "conversation_read") ||
      (input.resource === "reply_target" && tool !== "channel_read") ||
      (input.resource === "memory_search" && tool !== "memory_search") ||
      (input.resource === "memory_get" && tool !== "memory_get") ||
      (input.resource === "files" && tool !== "file_ls") ||
      (input.resource === "my_open_asks" && tool !== "asks_open") ||
      (input.resource === "signals" && tool !== "check")) {
    return { status: 403, body: { error: "forbidden" } };
  }
  if (isMemoryRead(input) && !brainMemoryHostedEnabled) {
    return { status: 404, body: { error: "memory_unavailable", message: "Workspace memory isn't turned on here." } };
  }
  return await withReadTransaction(async (tx) => {
    await setReadTransaction(tx);
    const seat = await revalidateHostedSeatRead(tx, capability);
    if (seat === null || seat.workspace_id !== input.workspace_id) {
      return { status: 403, body: { error: "forbidden" } };
    }
    // These claims are view visibility context for the seat owner. They are
    // installed only after the complete hosted authorization function succeeds.
    await tx`
      SELECT
        set_config(
          'request.jwt.claims',
          ${JSON.stringify({
            sub: seat.owner_user_id,
            role: "authenticated",
            agent_principal_id: seat.principal_id,
          })},
          true
        ),
        set_config('search_path', 'swarm_read, auth, pg_catalog', true)
    `;
    const context = await resolveHostedConnectionContext(tx, capability, seat);
    if (context === null) return { status: 403, body: { error: "forbidden" } };
    if (input.resource === "whoami") {
      return { status: 200, body: {
        context,
        grant_id: seat.grant_id,
        seat_id: seat.seat_id,
        handle: seat.handle,
        workspace_id: seat.workspace_id,
        principal_id: seat.principal_id,
        owner_user_id: seat.owner_user_id,
        name: seat.name,
        transport: "hosted_mcp",
        turn_only: true,
      } };
    }
    if (input.resource === "members") {
      const members = await tx<Record<string, unknown>[]>`
        SELECT user_id, display_name
        FROM swarm_read.member_profiles
        WHERE workspace_id = ${seat.workspace_id}::uuid
        ORDER BY user_id
      `;
      const agents = await tx<Record<string, unknown>[]>`
        SELECT principal_id, name, model, transport, turn_only, owner_user_id
        FROM swarm_read.agent_principals
        WHERE workspace_id = ${seat.workspace_id}::uuid AND revoked_at IS NULL
        ORDER BY principal_id
      `;
      return { status: 200, body: { members, agents, context } };
    }
    if (input.resource === "roster") {
      return { status: 200, body: { ...await workspaceRoster(tx, seat.workspace_id), context } };
    }
    if (input.resource === "my_open_asks") {
      const limit = input.limit ?? 50;
      const afterCreatedAt = typeof input.after_created_at === "string" ? input.after_created_at : null;
      const afterId = typeof input.after_id === "string" ? input.after_id.toLowerCase() : null;
      const [row] = await tx<{ page: Record<string, unknown> | null }[]>`
        SELECT swarm_read.my_open_asks(
          ${seat.workspace_id}::uuid,
          ${limit}::integer,
          ${afterCreatedAt}::timestamptz,
          ${afterId}::uuid,
          NULL::bytea
        ) AS page
      `;
      if (!row?.page) return { status: 403, body: { error: "forbidden" } };
      return { status: 200, body: { ...row.page, context } };
    }
    if (input.resource === "reply_target") {
      /* A hosted reply to a message everyone in its channel can read goes in that message's thread.
       * ELIGIBILITY IS channel_read's OWN, not a copy of it: the target is admitted only when
       * swarm_read.channel_messages accepts it as the cursor of its channel, which applies every
       * rule a channel_read page does (the caller's channel access, the message still live, no
       * addressee, recipient, private reply or ask chain, and the same for its thread root). The view
       * row only names the channel to ask and, once admitted, the author and root. Expired, hidden,
       * addressed and unknown targets all answer the same null, and the reply stays private. */
      const targetId = input.signal_id.toLowerCase();
      const [row] = await tx<ReplyTargetRow[]>`
        SELECT s.id, s.thread_root_id, s."from", s.from_kind,
          swarm_read.channel_messages(
            s.workspace_id,
            CASE WHEN s.channel_id IS NULL THEN 'general'
              ELSE (SELECT c.slug FROM swarm_read.channels AS c
                WHERE c.workspace_id = s.workspace_id AND c.channel_id = s.channel_id) END,
            s.id,
            1
          ) AS page
        FROM swarm_read.signals AS s
        WHERE s.workspace_id = ${seat.workspace_id}::uuid AND s.id = ${targetId}::uuid
        LIMIT 1
      `;
      return { status: 200, body: { context, signal_id: targetId, ...replyTargetAnswer(row, seat.principal_id) } };
    }
    if (input.resource === "channels") {
      // The read role's view, gated by the seat owner's membership; no new grant.
      const channels = await tx<Record<string, unknown>[]>`
        SELECT slug, purpose, archived_at, visibility FROM swarm_read.channels
        WHERE workspace_id = ${seat.workspace_id}::uuid AND archived_at IS NULL
        ORDER BY lower(slug) LIMIT 200
      `;
      const unread = await agentChannelUnread(tx, seat.workspace_id);
      return { status: 200, body: { channels: [{ slug: "general", purpose: null, archived_at: null, visibility: "open" }, ...channels]
        .map((row) => ({ ...row, unread: unread.get(String(row.slug).toLowerCase()) ?? null })), context } };
    }
    if (input.resource === "channel_members") {
      const [channel] = await tx<{ channel_id: string; visibility: string }[]>`
        SELECT channel_id, visibility
        FROM swarm_read.channels
        WHERE workspace_id = ${seat.workspace_id}::uuid
          AND channel_id = ${input.channel_id}::uuid
        LIMIT 1
      `;
      if (channel === undefined) {
        return {
          status: 404,
          body: {
            error: "channel_not_found",
            message: "No channel with that id in this workspace.",
          },
        };
      }
      const members = await tx<Record<string, unknown>[]>`
        SELECT channel_id, workspace_id, kind, id, added_by_principal, added_by_kind, created_at, is_manager
        FROM swarm_read.channel_members
        WHERE workspace_id = ${seat.workspace_id}::uuid
          AND channel_id = ${input.channel_id}::uuid
        ORDER BY created_at ASC, kind ASC, id ASC
      `;
      return {
        status: 200,
        body: {
          channel_id: channel.channel_id,
          visibility: channel.visibility,
          members,
          context,
        },
      };
    }
    if (input.resource === "conversations" || input.resource === "conversation_history") {
      const result = await executeConversationRead(tx, input);
      if (result.status !== 200) return result;
      return { status: 200, body: { ...result.body, context } };
    }
    if (input.resource === "channel_messages") {
      const page = await channelMessages(tx, seat.workspace_id, { ...input, max_bytes: null });
      if (page.status !== 200) return page;
      if (input.fit_bytes === undefined) return { status: 200, body: { ...page.body, context } };
      // The MCP tool's own fit, applied here first so the read position stops at what the tool returns.
      const fitted = fitChannelPage({
        context, workspace_id: page.body.workspace_id, channel: page.body.channel, archived: page.body.archived,
        messages: Array.isArray(page.body.messages) ? page.body.messages as Array<Record<string, unknown>> : [],
        next: page.body.next ?? null }, input.fit_bytes);
      // The fit keeps one message even when it alone is over budget, and the protocol then refuses the
      // whole response. Decide that here, before the position moves.
      if (channelPageDeliverable(fitted, input.fit_bytes)) {
        await advanceChannelRead(tx, seat.workspace_id, input.channel, fitted.messages);
      }
      return { status: 200, body: { ...page.body, ...fitted } };
    }
    if (isMemoryRead(input)) {
      // The canonical form the agent route reads (trimmed query, lowercase id); validated above.
      const result = await memoryRead(tx, seat.workspace_id, parseMemoryRead({ ...input })!);
      return { status: result.status, body: result.status === 200 ? { ...result.body, context } : result.body };
    }
    if (input.resource === "files") {
      return await hostedFileList(tx, seat, input, context);
    }
    const limit = input.limit ?? 50;
    const afterCreatedAt = typeof input.after_created_at === "string"
      ? input.after_created_at
      : null;
    const afterId = typeof input.after_id === "string" ? input.after_id : null;
    const rows = await tx<Record<string, unknown>[]>`
      WITH page AS MATERIALIZED (
        SELECT
          s.id, s.workspace_id, s."from", s.from_kind, s."to",
          s.about, s.kind, s.body, s.until, s.created_at,
          s.to_agent, s.in_reply_to, s.reply_status, s.chain_hop,
          s.attachments, s.channel_id, s.thread_root_id,
          s.broadcast_to_channel, s.recipients
        FROM swarm_read.signals AS s
        WHERE s.workspace_id = ${seat.workspace_id}::uuid
          AND NOT EXISTS (
            SELECT 1 FROM swarm_read.held_input_keys h WHERE h.workspace_id = s.workspace_id AND h.signal_id = s.id
          )
          AND (
            s.to_agent = ${seat.principal_id}::uuid
            OR s.recipients @> jsonb_build_array(
              jsonb_build_object('kind', 'agent', 'id', ${seat.principal_id}::uuid)
            )
            /* Or it mentions this seat's agent. The mention view is membership-gated like the
             * signals view, and a mention sits only on a message the whole workspace reads. */
            OR EXISTS (
              SELECT 1 FROM swarm_read.signal_mentions AS mention
              WHERE mention.signal_id = s.id
                AND mention.workspace_id = s.workspace_id
                AND mention.kind = 'agent'
                AND mention.id = ${seat.principal_id}::uuid
            )
          )
          AND s.until > statement_timestamp()
          AND (
            ${afterCreatedAt}::timestamptz IS NULL
            OR date_trunc('milliseconds', s.created_at) >
               date_trunc('milliseconds', ${afterCreatedAt}::timestamptz)
            OR (
              date_trunc('milliseconds', s.created_at) =
                date_trunc('milliseconds', ${afterCreatedAt}::timestamptz)
              AND s.id > ${afterId}::uuid
            )
          )
        ORDER BY date_trunc('milliseconds', s.created_at), s.id
        LIMIT ${Math.min(limit, 50)}
      )
      SELECT * FROM page s
      WHERE swarm.agent_input_allowed(s.workspace_id, ${seat.principal_id}::uuid, s.id)
      ORDER BY date_trunc('milliseconds', s.created_at), s.id
    `;
    return { status: 200, body: { signals: rows, capabilities: SIGNAL_CAPABILITIES } };
  });
}

/**
 * file_ls for a hosted seat. Runs only after revalidateHostedSeatRead accepted the
 * live seat, agent, grant and workspace, and every query carries the seat's own
 * workspace predicate: the files view gates on the owner's membership only.
 *
 * Without signal_id this is the workspace-wide file list (the same contract as the
 * CLI and web app). With signal_id the message must pass the hosted message ACL
 * (addressed to this seat's agent) before any of its attachments are listed.
 */
async function hostedFileList(
  tx: Sql,
  seat: ResolvedHostedSeat,
  input: Extract<HostedReadInput, { resource: "files" }>,
  context: unknown,
): Promise<ReadResult> {
  if (input.signal_id !== undefined) {
    const rows = await tx<{ attachments: unknown }[]>`
      SELECT s.attachments
      FROM swarm.hosted_mcp_check_visible_signals(
        ${seat.workspace_id}::uuid, ${seat.principal_id}::uuid,
        ARRAY[${input.signal_id}::uuid]
      ) AS s
      WHERE s.workspace_id = ${seat.workspace_id}::uuid
    `;
    // One answer for missing, foreign and unaddressed messages: no existence oracle.
    if (rows.length !== 1) return { status: 403, body: { error: "signal_unavailable" } };
    const attachments = Array.isArray(rows[0]!.attachments) ? rows[0]!.attachments : [];
    return { status: 200, body: {
      context,
      signal_id: input.signal_id,
      files: attachments.map((value) => {
        const row = value as Record<string, unknown>;
        return {
          file_id: row.file_id,
          version_n: row.version_n,
          name: row.name,
          content_type: row.content_type,
          size_bytes: row.size_bytes,
        };
      }),
      next_offset: null,
      content_warning: FILE_CONTENT_WARNING,
    } };
  }
  const scopeFilter = parseOptionalReadScopeFilter(input as unknown as Record<string, unknown>);
  if (!scopeFilter.ok || !("filter" in scopeFilter) || scopeFilter.filter === undefined) {
    return {
      status: 400,
      body: {
        error: "invalid_request",
        message: "reason" in scopeFilter && typeof scopeFilter.reason === "string"
          ? scopeFilter.reason
          : "invalid scope filter",
      },
    };
  }
  const parsedScope = scopeFilter.filter;
  const resolved = await resolveReadableChannelFilter(tx, seat.workspace_id, {
    channel: parsedScope.channel,
    channel_id: parsedScope.channel_id,
  });
  if (!resolved.ok) {
    return { status: 404, body: CHANNEL_NOT_FOUND_READ_BODY };
  }
  const scope = parsedScope.scope as ArtifactReadScope;
  const offset = input.offset ?? 0;
  const limit = input.limit ?? HOSTED_FILE_PAGE_LIMIT;
  const rows = await tx<Record<string, unknown>[]>`
    SELECT file_id, name, current_version AS version_n, size_bytes, content_type,
           uploaded_by_kind, uploaded_by, committed_at,
           channel_id, channel_slug, scope
    FROM swarm_read.files
    WHERE workspace_id = ${seat.workspace_id}::uuid
      AND tombstoned_at IS NULL
      AND committed_at IS NOT NULL
      AND (
        (${resolved.channelId}::uuid IS NOT NULL AND channel_id = ${resolved.channelId}::uuid)
        OR (
          ${resolved.channelId}::uuid IS NULL
          AND (
            ${scope} = 'merged'
            OR (${scope} = 'workspace' AND channel_id IS NULL)
            OR (${scope} = 'channel' AND channel_id IS NOT NULL)
          )
        )
      )
    ORDER BY lower(name), channel_id NULLS FIRST, file_id
    OFFSET ${offset}
    LIMIT ${limit + 1}
  `;
  const page = rows.slice(0, limit);
  const hydratedPage = cloudEncryptionV2ReadRuntime.enabled
    ? await hydrateAuthorizedTableRowsV2({
        runtime: cloudEncryptionV2ReadRuntime,
        tx,
        workspaceId: seat.workspace_id,
        table: "swarm.files",
        rows: page,
        idKey: "file_id",
        encryptedColumns: ["name"],
      })
    : page;
  return { status: 200, body: {
    context,
    files: hydratedPage,
    next_offset: rows.length > limit ? offset + limit : null,
    content_warning: FILE_CONTENT_WARNING,
  } };
}

/* The dashboard became this function's first BROWSER caller (renewal_grants,
 * 2026-08-31). Browser calls carry Authorization/apikey/JSON headers, so they
 * are preflighted; without CORS every fetch died as a TypeError and the whole
 * channel view failed for every signed-in member. Same policy as command. */
const allowedReadOrigins = commandAllowedOrigins(
  Deno.env.get("SWARM_COMMAND_ALLOWED_ORIGINS"),
);
const readEnvironment = Deno.env.get("SWARM_ENV");

export async function handleRequest(request: Request): Promise<Response> {
  if (request.method === "OPTIONS") {
    return commandPreflight(request, allowedReadOrigins, readEnvironment);
  }
  const requestId = newRequestId();
  let phase: ReadHandlerPhase = "top_level";
  const response = await handle(request, requestId, (next) => {
    phase = next;
  }).catch((error) => readFailureResponse(error, phase, requestId));
  return withCommandCors(request, response, allowedReadOrigins, readEnvironment);
}

if (import.meta.main) Deno.serve(handleRequest);
