import type postgres from "npm:postgres@3.4.9";

import { HOUSEHOLD_TOOL_REGISTRY } from "./protocol.js";

type Sql = postgres.TransactionSql<Record<string, unknown>>;

export const HOSTED_GRANT_TOOLS = ["claim_hosted_seat", "seat_list"] as const;
export const HOSTED_SEAT_COMMAND_TOOLS = ["ask", "note", "reply", "reraise", "react", "withdraw", "working_on", "check", "file_get", "file_put", "seat_release", "memory_save", "memory_forget", "dm", "thread", "mark_read", ...HOUSEHOLD_TOOL_REGISTRY.filter(row => row.effect !== "read").map(row => row.name)] as const;
export const HOSTED_SEAT_READ_TOOLS = ["whoami", "members", "roster", "asks_open", "channel_ls", "channel_read", "conversations", "conversation_read", "file_ls", "memory_search", "memory_get", ...HOUSEHOLD_TOOL_REGISTRY.filter(row => row.effect === "read").map(row => row.name)] as const;

export type HostedGrantTool = typeof HOSTED_GRANT_TOOLS[number];
export type HostedSeatCommandTool = typeof HOSTED_SEAT_COMMAND_TOOLS[number];
export type HostedSeatReadTool = typeof HOSTED_SEAT_READ_TOOLS[number];
export type HostedSeatTool = HostedSeatCommandTool | HostedSeatReadTool;

export type ProviderGrantStatus = (
  providerGrantId: string,
) => Promise<{ active: boolean }>;

declare const hostedCapabilityBrand: unique symbol;

export interface HostedGrantCapability {
  readonly kind: "hosted_grant";
  readonly [hostedCapabilityBrand]: true;
}

export interface HostedSeatCapability {
  readonly kind: "hosted_seat";
  readonly [hostedCapabilityBrand]: true;
}

export type HostedCapability = HostedGrantCapability | HostedSeatCapability;

interface GrantBinding {
  kind: "hosted_grant";
  grantId: string;
  ownerUserId: string;
  providerGrantId: string;
  workspaceId: string;
  tool: HostedGrantTool;
  providerStatus: ProviderGrantStatus;
}

interface SeatBinding {
  kind: "hosted_seat";
  grantId: string;
  providerGrantId: string;
  handle: string;
  tool: HostedSeatTool;
  providerStatus: ProviderGrantStatus;
}

const bindings = new WeakMap<object, GrantBinding | SeatBinding>();

export interface ResolvedHostedGrant {
  grant_id: string;
  owner_user_id: string;
  provider_grant_id: string;
  workspace_id: string;
  stream_id: string;
  manifest_digest: string;
}

export interface ResolvedHostedSeat {
  grant_id: string;
  provider_grant_id: string;
  seat_id: string;
  handle: string;
  workspace_id: string;
  stream_id: string;
  owner_user_id: string;
  principal_id: string;
  name: string;
  ask_lifecycle_epoch: number | null;
}

function grantTool(value: string): value is HostedGrantTool {
  return (HOSTED_GRANT_TOOLS as readonly string[]).includes(value);
}

function seatTool(value: string): value is HostedSeatTool {
  return (HOSTED_SEAT_COMMAND_TOOLS as readonly string[]).includes(value) ||
    (HOSTED_SEAT_READ_TOOLS as readonly string[]).includes(value);
}

/**
 * The SQL resolvers know only the original tool categories. Newer tools reuse the narrowest
 * existing category, as the household tools do; the opaque capability keeps the real tool
 * name, so the command allowlist still binds file_get to an exact file_download_url.
 */
export function sqlSeatTool(tool: string, use: "command" | "read"): string {
  if (HOUSEHOLD_TOOL_REGISTRY.some(row => row.name === tool)) return use === "command" ? "note" : "members";
  if (tool === "file_ls" || tool === "roster" || tool === "asks_open" || tool === "channel_ls" || tool === "channel_read" ||
    tool === "conversations" || tool === "conversation_read" ||
    tool === "memory_search" || tool === "memory_get") return "members";
  if (tool === "file_get" || tool === "file_put" || tool === "seat_release" || tool === "reraise" || tool === "react" ||
    tool === "withdraw" || tool === "memory_save" || tool === "memory_forget" ||
    tool === "dm" || tool === "thread" || tool === "mark_read") return "note";
  return tool;
}

/**
 * Maps a capability binding to the narrow SQL tool category accepted by
 * `swarm.resolve_hosted_mcp_connection_context` (`claim_hosted_seat`, `whoami`, `members`, `check`).
 * Derives hosted-seat read tool categories from `HOSTED_SEAT_READ_TOOLS` + `sqlSeatTool` so new
 * read tools (such as `asks_open`) cannot drift from connection-context resolution, while
 * non-`check` command tools fail closed.
 */
export function sqlConnectionContextTool(
  kind: "hosted_grant" | "hosted_seat",
  tool: HostedGrantTool | HostedSeatTool,
): string {
  if (kind !== "hosted_seat") return tool;
  if (tool === "check") return "check";
  if ((HOSTED_SEAT_READ_TOOLS as readonly string[]).includes(tool)) {
    return sqlSeatTool(tool, "read");
  }
  return tool;
}

async function providerActive(binding: GrantBinding | SeatBinding): Promise<boolean> {
  const status = await binding.providerStatus(binding.providerGrantId);
  return status.active === true;
}

async function resolveGrant(
  tx: Sql,
  binding: GrantBinding,
): Promise<ResolvedHostedGrant | null> {
  if (!grantTool(binding.tool) || !await providerActive(binding)) return null;
  const rows = await tx<ResolvedHostedGrant[]>`
    SELECT grant_id, owner_user_id, provider_grant_id, workspace_id,
           stream_id, encode(manifest_digest, 'hex') AS manifest_digest
    FROM swarm.resolve_hosted_grant_authorization(
      ${binding.grantId}::uuid,
      ${binding.ownerUserId}::uuid,
      ${binding.workspaceId}::uuid,
      ${binding.tool === "seat_list" ? "claim_hosted_seat" : binding.tool}
    )
  `;
  const row = rows[0];
  return row?.provider_grant_id === binding.providerGrantId ? row : null;
}

async function resolveSeat(
  tx: Sql,
  binding: SeatBinding,
  use: "command" | "read",
): Promise<ResolvedHostedSeat | null> {
  const allowed = use === "command"
    ? (HOSTED_SEAT_COMMAND_TOOLS as readonly string[]).includes(binding.tool)
    : (HOSTED_SEAT_READ_TOOLS as readonly string[]).includes(binding.tool);
  if (!allowed || !seatTool(binding.tool) || !await providerActive(binding)) return null;
  const databaseTool = sqlSeatTool(binding.tool, use);
  const rows = use === "command" && binding.tool === "check"
    ? await tx<(Omit<ResolvedHostedSeat, "ask_lifecycle_epoch"> & { ask_lifecycle_epoch: string | number | null })[]>`
      SELECT r.*, swarm.seat_ask_lifecycle_epoch(r.workspace_id, r.principal_id) AS ask_lifecycle_epoch
      FROM swarm.resolve_hosted_mcp_check_authorization(
        ${binding.grantId}::uuid,
        ${binding.handle}
      ) AS r
    `
    : use === "command"
    ? await tx<(Omit<ResolvedHostedSeat, "ask_lifecycle_epoch"> & { ask_lifecycle_epoch: string | number | null })[]>`
      SELECT r.*, swarm.seat_ask_lifecycle_epoch(r.workspace_id, r.principal_id) AS ask_lifecycle_epoch
      FROM swarm.resolve_hosted_seat_command_authorization(
        ${binding.grantId}::uuid,
        ${binding.handle},
        ${databaseTool}
      ) AS r
    `
    : await tx<(Omit<ResolvedHostedSeat, "ask_lifecycle_epoch"> & { ask_lifecycle_epoch: string | number | null })[]>`
      SELECT r.*, NULL::bigint AS ask_lifecycle_epoch
      FROM swarm.resolve_hosted_seat_read_authorization(
        ${binding.grantId}::uuid,
        ${binding.handle},
        ${databaseTool}
      ) AS r
    `;
  const row = rows[0];
  if (row?.provider_grant_id !== binding.providerGrantId) return null;
  return {
    ...row,
    ask_lifecycle_epoch: row.ask_lifecycle_epoch === null || row.ask_lifecycle_epoch === undefined
      ? null
      : Number(row.ask_lifecycle_epoch),
  };
}

/**
 * Trusted MCP authentication calls these constructors only after JWT/provider
 * verification. The returned object contains no identifiers and is accepted
 * only while it remains in this module's WeakMap, so JSON/HTTP input cannot
 * manufacture a capability by matching a TypeScript shape.
 */
export async function authenticateHostedGrantCapability(
  tx: Sql,
  input: Omit<GrantBinding, "kind">,
): Promise<HostedGrantCapability | null> {
  const binding: GrantBinding = { kind: "hosted_grant", ...input };
  if (await resolveGrant(tx, binding) === null) return null;
  const capability = Object.freeze({ kind: "hosted_grant" }) as HostedGrantCapability;
  bindings.set(capability, binding);
  return capability;
}

export async function authenticateHostedSeatCapability(
  tx: Sql,
  input: Omit<SeatBinding, "kind">,
  use: "command" | "read",
): Promise<HostedSeatCapability | null> {
  const binding: SeatBinding = { kind: "hosted_seat", ...input };
  if (await resolveSeat(tx, binding, use) === null) return null;
  const capability = Object.freeze({ kind: "hosted_seat" }) as HostedSeatCapability;
  bindings.set(capability, binding);
  return capability;
}

export async function revalidateHostedGrantCommand(
  tx: Sql,
  capability: HostedGrantCapability,
): Promise<ResolvedHostedGrant | null> {
  const binding = bindings.get(capability);
  return binding?.kind === "hosted_grant" ? await resolveGrant(tx, binding) : null;
}

/**
 * Checks provider family liveness for a competing grant through the trusted
 * `providerStatus` callback bound inside an already-authenticated grant capability.
 * Fail-closed: returns `true` (still usable) if the capability is unrecognized or
 * `providerStatus` fails, so transient failures can never mark a live grant retired.
 */
export async function checkHostedProviderFamilyActive(
  capability: HostedGrantCapability,
  providerGrantId: string,
): Promise<boolean> {
  const binding = bindings.get(capability);
  if (binding?.kind !== "hosted_grant") return true;
  try {
    const status = await binding.providerStatus(providerGrantId);
    return status.active === true;
  } catch {
    return true;
  }
}

export async function revalidateHostedSeatCommand(
  tx: Sql,
  capability: HostedSeatCapability,
): Promise<ResolvedHostedSeat | null> {
  const binding = bindings.get(capability);
  return binding?.kind === "hosted_seat" ? await resolveSeat(tx, binding, "command") : null;
}

export async function revalidateHostedSeatRead(
  tx: Sql,
  capability: HostedSeatCapability,
): Promise<ResolvedHostedSeat | null> {
  const binding = bindings.get(capability);
  return binding?.kind === "hosted_seat" ? await resolveSeat(tx, binding, "read") : null;
}

export function hostedCapabilityTool(capability: HostedCapability): string | null {
  return bindings.get(capability)?.tool ?? null;
}

/** Content still requires its separate member and connection consent in the store. */
export async function revalidateHostedSeatContent(tx: Sql, capability: HostedSeatCapability): Promise<ResolvedHostedSeat | null> {
  const binding = bindings.get(capability);
  if (binding?.kind !== "hosted_seat") return null;
  const tool = HOUSEHOLD_TOOL_REGISTRY.find(row => row.name === binding.tool);
  return tool ? await resolveSeat(tx, binding, tool.effect === "read" ? "read" : "command") : null;
}

/** Household content tables are granted to swarm_command, so a read stays in
 * that transaction. The read resolver is executable by swarm_read only: take
 * that role for this call, then restore the command role before any store
 * statement. Writes keep the command resolver. */
export async function revalidateHouseholdSeat(
  tx: Sql,
  capability: HostedSeatCapability,
  restoreCommandRole: (tx: Sql) => Promise<void>,
): Promise<ResolvedHostedSeat | null> {
  const name = hostedCapabilityTool(capability);
  const reading = HOUSEHOLD_TOOL_REGISTRY.some((row) => row.name === name && row.effect === "read");
  if (!reading) return await revalidateHostedSeatContent(tx, capability);
  await tx`SELECT set_config('role', 'swarm_read', true)`;
  try {
    return await revalidateHostedSeatContent(tx, capability);
  } finally {
    await restoreCommandRole(tx);
  }
}

/** One response shape for hosted account context. Names come from durable rows;
 * nullable email remains null when no verified-login email has been retained. */
export interface HostedConnectionContext {
  account: { user_id: string; display_name: string; email: string | null };
  workspace: { workspace_id: string; name: string };
  /** The seat's agent and its current name, so a renamed agent learns its name on its next turn. */
  agent?: { principal_id: string; name: string };
  connection: {
    grant_id: string;
    home_workspace_id: string | null;
    reachable_workspaces: Array<{ workspace_id: string; name: string }>;
  };
  summary: string;
}

/** Call after any authority-lock waits and before effects. The caller supplies
 * only a canonical authorization result, never request-supplied owner claims.
 * The private capability binding and SQL resolver independently fence the tuple.
 * Claims use the existing hosted-read owner/principal visibility convention. */
export async function resolveHostedConnectionContext(
  tx: Sql,
  capability: HostedCapability,
  authorized: ResolvedHostedGrant | ResolvedHostedSeat,
  claimedSeat?: Pick<ResolvedHostedSeat, "handle" | "principal_id" | "name">,
): Promise<HostedConnectionContext | null> {
  const binding = bindings.get(capability);
  if (!binding || binding.grantId !== authorized.grant_id ||
      binding.providerGrantId !== authorized.provider_grant_id ||
      !await providerActive(binding)) return null;
  const seat = "handle" in authorized ? authorized : claimedSeat ?? null;
  if (binding.kind === "hosted_grant") {
    if ("handle" in authorized || binding.ownerUserId !== authorized.owner_user_id ||
        binding.workspaceId !== authorized.workspace_id) return null;
  } else if (seat === null || seat.handle !== binding.handle) return null;
  const [previous] = await tx<{ claims: string | null }[]>`
    SELECT current_setting('request.jwt.claims', true) AS claims
  `;
  try {
    await tx`SELECT set_config('request.jwt.claims', ${JSON.stringify({
      sub: authorized.owner_user_id,
      role: "authenticated",
      ...(seat === null ? {} : { agent_principal_id: seat.principal_id }),
    })}, true)`;
    // A resolver SQL error must leave the transaction usable for restoration.
    return await tx.savepoint(async (scope: postgres.TransactionSql<Record<string, unknown>>) => {
      const rows = await scope<{ context: HostedConnectionContext | null }[]>`
        SELECT swarm.resolve_hosted_mcp_connection_context(
          ${binding.grantId}::uuid, ${binding.providerGrantId},
          ${sqlConnectionContextTool(binding.kind, binding.tool)},
          ${authorized.workspace_id}::uuid, ${seat?.handle ?? null}
        ) AS context
      `;
      const context = rows[0]?.context ?? null;
      // The name is the seat row's, which rename_agent keeps current. The SQL resolver above
      // is pinned by release catalogs, so the agent is added here rather than there.
      if (context === null || seat === null) return context;
      // A name may hold U+2028 or U+2029, which no name rule refuses. The summary stays on one
      // line, as the resolver keeps its own part; agent.name keeps the name exactly.
      const oneLine = seat.name.replace(/[\p{Cc}\u2028\u2029]/gu, " ");
      return {
        ...context,
        agent: { principal_id: seat.principal_id, name: seat.name },
        summary: `${context.summary} This chat's agent is "${oneLine}".`,
      };
    });
  } finally {
    // PostgreSQL represents an unset custom GUC as empty after its first use.
    await tx`SELECT set_config('request.jwt.claims', ${previous?.claims ?? ""}, true)`;
  }
}
