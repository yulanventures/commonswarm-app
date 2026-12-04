/**
 * Channel agent-permission & member admission helpers for open and private channels.
 *
 * Matches server rules in `supabase/functions/command/index.ts` (`channel_member_add`,
 * `channel_member_remove`, and `canManageChannel`):
 * - Human managers only (`owner`/`admin`, human creator, human owner of agent creator, or
 *   promoted private-channel `is_manager = true`) may admit/remove members.
 * - On `open` channels: humans already have access (`409 channel_is_open`); agents require
 *   explicit admission via `channel_member_add` and are removed via `channel_member_remove`.
 * - On `private` channels: both humans and agents are admitted/removed via `channel_member_add`
 *   and `channel_member_remove`.
 * - `#general` and archived channels do not permit membership mutations.
 */
import type {
  AgentSeatRecord,
  ChannelMemberRecord,
  ChannelRecord,
  WorkspaceMemberRecord,
} from "../../contracts/src/index.ts";

const CHANNEL_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const MAX_CHANNEL_MEMBER_BATCH = 100;

export interface ChannelMemberTarget {
  readonly kind: "user" | "agent";
  readonly id: string;
}

export interface ChannelAccessPermissions {
  readonly canManageAgents: boolean;
  readonly canManageHumans: boolean;
  readonly isReadOnly: boolean;
}

export type ChannelAccessActionResult =
  | { readonly ok: true; readonly members: readonly ChannelMemberRecord[] }
  | { readonly ok: false; readonly message: string };

function isChannelUuid(value: unknown): value is string {
  return typeof value === "string" && CHANNEL_UUID_RE.test(value);
}

/** Exact `channel_member_add` wire payload for `/functions/v1/command`. */
export function channelMemberAddCommand(input: {
  readonly channelId: string;
  readonly members: readonly ChannelMemberTarget[];
}): Record<string, unknown> {
  if (!isChannelUuid(input.channelId)) {
    throw new Error("channel_member_add requires a valid channel_id UUID.");
  }
  if (!Array.isArray(input.members) || input.members.length === 0 || input.members.length > MAX_CHANNEL_MEMBER_BATCH) {
    throw new Error(`channel_member_add requires 1 to ${MAX_CHANNEL_MEMBER_BATCH} members.`);
  }
  const seen = new Set<string>();
  const normalized: Array<{ kind: "user" | "agent"; id: string }> = [];
  for (const entry of input.members) {
    if ((entry.kind !== "user" && entry.kind !== "agent") || !isChannelUuid(entry.id)) {
      throw new Error("channel_member_add member entries require kind ('user' | 'agent') and a valid UUID id.");
    }
    const id = entry.id.toLowerCase();
    const key = `${entry.kind}:${id}`;
    if (seen.has(key)) {
      throw new Error("channel_member_add cannot name the same member twice.");
    }
    seen.add(key);
    normalized.push({ kind: entry.kind, id });
  }
  return {
    kind: "channel_member_add",
    channel_id: input.channelId.toLowerCase(),
    members: normalized,
  };
}

/** Exact `channel_member_remove` wire payload for `/functions/v1/command`. */
export function channelMemberRemoveCommand(input: {
  readonly channelId: string;
  readonly member: ChannelMemberTarget;
}): Record<string, unknown> {
  if (!isChannelUuid(input.channelId)) {
    throw new Error("channel_member_remove requires a valid channel_id UUID.");
  }
  if (
    !input.member ||
    (input.member.kind !== "user" && input.member.kind !== "agent") ||
    !isChannelUuid(input.member.id)
  ) {
    throw new Error("channel_member_remove requires member kind ('user' | 'agent') and a valid UUID id.");
  }
  return {
    kind: "channel_member_remove",
    channel_id: input.channelId.toLowerCase(),
    member: {
      kind: input.member.kind,
      id: input.member.id.toLowerCase(),
    },
  };
}

/** Parses one row from `swarm_read.channel_members` or a `channel_member_add`/`remove` response. */
export function normalizeChannelMemberRow(raw: unknown): ChannelMemberRecord | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const channelId = typeof r.channel_id === "string" && r.channel_id.trim() ? r.channel_id.trim().toLowerCase() : null;
  const kind = r.kind === "agent" ? "agent" : r.kind === "user" ? "user" : null;
  const id = typeof r.id === "string" && r.id.trim() ? r.id.trim().toLowerCase() : null;
  if (!channelId || !kind || !id) return null;
  return {
    channelId,
    kind,
    id,
    isManager: r.is_manager === true,
    createdAt: typeof r.created_at === "string" && r.created_at.length > 0 ? r.created_at : null,
  };
}

/**
 * Mirrors server `canManageChannel` (`supabase/functions/command/index.ts`):
 * - Workspace `owner` or `admin`
 * - Human creator of the channel
 * - Human owner of the agent that created the channel
 * - Promoted manager (`is_manager = true`) on a private channel
 * Fails closed on `#general`, archived channels, or missing viewer identity.
 */
export function canManageChannelForViewer(input: {
  readonly channel: Pick<
    ChannelRecord,
    "isGeneral" | "isPrivate" | "archivedAt" | "createdByKind" | "createdByPrincipal"
  >;
  readonly viewerUserId: string | null;
  readonly viewerRole: WorkspaceMemberRecord["role"] | null | undefined;
  readonly roster: readonly Pick<AgentSeatRecord, "principalId" | "ownerUserId">[];
  readonly channelMembers: readonly ChannelMemberRecord[];
}): boolean {
  const { channel, viewerUserId, viewerRole, roster, channelMembers } = input;
  if (!viewerUserId || channel.isGeneral || channel.archivedAt !== null) return false;
  if (viewerRole === "owner" || viewerRole === "admin") return true;
  const viewerLower = viewerUserId.toLowerCase();
  const creatorLower = channel.createdByPrincipal?.toLowerCase() ?? null;
  if (creatorLower) {
    if (channel.createdByKind === "user" && creatorLower === viewerLower) return true;
    if (
      channel.createdByKind === "agent" &&
      roster.some(
        (agent) =>
          agent.principalId.toLowerCase() === creatorLower &&
          agent.ownerUserId.toLowerCase() === viewerLower,
      )
    ) {
      return true;
    }
  }
  if (
    channel.isPrivate &&
    channelMembers.some(
      (member) =>
        member.kind === "user" &&
        member.id.toLowerCase() === viewerLower &&
        member.isManager,
    )
  ) {
    return true;
  }
  return false;
}

/**
 * Resolves exact UI permissions for a channel's access controls:
 * - `#general` and archived channels: strictly read-only.
 * - `open` channels: agents can be admitted/removed by human managers; humans already belong.
 * - `private` channels: both agents and humans can be admitted/removed by human managers.
 */
export function channelAccessPermissions(input: {
  readonly channel: Pick<ChannelRecord, "isGeneral" | "isPrivate" | "archivedAt">;
  readonly canManage: boolean;
}): ChannelAccessPermissions {
  const { channel, canManage } = input;
  if (channel.isGeneral || channel.archivedAt !== null || !canManage) {
    return { canManageAgents: false, canManageHumans: false, isReadOnly: true };
  }
  return {
    canManageAgents: true,
    canManageHumans: channel.isPrivate,
    isReadOnly: false,
  };
}

/** Maps channel membership command refusals to concise, honest copy. */
export function channelAccessErrorMessage(error: unknown, action: "add" | "remove" | "load"): string {
  const err = error as { code?: unknown; status?: unknown; detail?: unknown } | null;
  const code = typeof err?.code === "string" ? err.code : "";
  const detail = typeof err?.detail === "string" && err.detail.trim().length > 0 ? err.detail.trim() : null;

  if (code === "channel_forbidden" || code === "forbidden") {
    return "Only a channel manager or workspace admin can change channel access.";
  }
  if (code === "channel_is_open") {
    return "Workspace members already have access to open channels.";
  }
  if (code === "channel_last_manager") {
    return detail ?? "A private channel needs at least one manager.";
  }
  if (code === "channel_archived") {
    return "Archived channels are read-only.";
  }
  if (code === "channel_not_found") {
    return "That channel is no longer available.";
  }
  if (detail) return detail;
  if (action === "add") return "Could not update channel access.";
  if (action === "remove") return "Could not remove from channel.";
  return "Could not load channel access.";
}

export type ChannelLead = { mode: "workspace" | "none" } | { mode: "agent"; principalId: string };

export function parseChannelLead(row: Record<string, unknown>): Pick<ChannelRecord, "leadMode" | "leadAgentPrincipalId"> | null {
  if (row.lead_mode === "agent" && typeof row.lead_agent_principal_id === "string" && row.lead_agent_principal_id.trim()) {
    return { leadMode: "agent", leadAgentPrincipalId: row.lead_agent_principal_id };
  }
  return row.lead_mode === "workspace" || row.lead_mode === "none"
    ? { leadMode: row.lead_mode, leadAgentPrincipalId: null } : null;
}

export function channelLeadOptions(
  roster: readonly AgentSeatRecord[], members: readonly WorkspaceMemberRecord[], admitted: readonly ChannelMemberRecord[],
) {
  const owners = new Set(members.filter((member) => !member.revokedAt).map((member) => member.userId));
  const admittedIds = new Set(admitted.filter((member) => member.kind === "agent").map((member) => member.id));
  return roster
    .filter((seat) => seat.transport === "local" && seat.turnOnly === false && owners.has(seat.ownerUserId))
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((seat) => ({ ...seat, admitted: admittedIds.has(seat.principalId) }));
}

export interface AdmittedChannelAgent {
  readonly id: string;
  readonly name: string;
}

export interface AdmittedChannelHuman {
  readonly id: string;
  readonly name: string;
  readonly isManager: boolean;
}

export interface ResolvedChannelAccessLists {
  readonly admittedAgents: readonly AdmittedChannelAgent[];
  readonly availableAgents: readonly AgentSeatRecord[];
  readonly admittedHumans: readonly AdmittedChannelHuman[];
  readonly availableHumans: readonly WorkspaceMemberRecord[];
}

/**
 * Splits live workspace agents and people into admitted ("In #<channel>") and available
 * ("Not in #<channel>") lists, omitting stale/removed agent or revoked-user rows whose
 * IDs are no longer in the live roster so raw UUIDs never appear in the channel panel.
 */
export function resolveChannelAccessLists(input: {
  readonly channelMembers: readonly ChannelMemberRecord[];
  readonly agents: readonly AgentSeatRecord[];
  readonly members: readonly WorkspaceMemberRecord[];
}): ResolvedChannelAccessLists {
  const { channelMembers, agents, members } = input;
  const liveAgentsById = new Map(agents.map((a) => [a.principalId.toLowerCase(), a]));
  const admittedAgentIds = new Set<string>();
  const admittedAgents: AdmittedChannelAgent[] = [];

  for (const entry of channelMembers) {
    if (entry.kind !== "agent") continue;
    const key = entry.id.toLowerCase();
    if (admittedAgentIds.has(key)) continue;
    admittedAgentIds.add(key);
    const live = liveAgentsById.get(key);
    if (live) {
      admittedAgents.push({ id: live.principalId, name: live.name });
    }
  }
  admittedAgents.sort((a, b) => a.name.localeCompare(b.name));

  const availableAgents = agents
    .filter((agent) => !admittedAgentIds.has(agent.principalId.toLowerCase()))
    .slice()
    .sort((a, b) => a.name.localeCompare(b.name));

  const liveHumans = members
    .filter((m) => m.revokedAt === null)
    .slice()
    .sort((a, b) => a.displayName.localeCompare(b.displayName));
  const liveHumansById = new Map(liveHumans.map((m) => [m.userId.toLowerCase(), m]));
  const admittedUserIds = new Set<string>();
  const admittedHumans: AdmittedChannelHuman[] = [];

  for (const entry of channelMembers) {
    if (entry.kind !== "user") continue;
    const key = entry.id.toLowerCase();
    if (admittedUserIds.has(key)) continue;
    admittedUserIds.add(key);
    const live = liveHumansById.get(key);
    if (live) {
      admittedHumans.push({ id: live.userId, name: live.displayName, isManager: entry.isManager });
    }
  }
  admittedHumans.sort((a, b) => a.name.localeCompare(b.name));

  const availableHumans = liveHumans.filter((m) => !admittedUserIds.has(m.userId.toLowerCase()));

  return { admittedAgents, availableAgents, admittedHumans, availableHumans };
}
