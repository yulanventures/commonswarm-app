import type { AgentSeatRecord, ChannelMemberRecord, PinnedAccountContext } from "../../../../packages/contracts/src/index.ts";
import {
  canManageChannelForViewer,
  channelAccessPermissions,
  channelLeadOptions,
  normalizeChannelMemberRow,
} from "../../../../packages/runtime/src/channel-access.ts";
import type { ShellConnectionManager } from "../../../../packages/runtime/src/connection-manager.ts";
import type { WorkspaceController, WorkspaceControllerState } from "../../../../packages/runtime/src/workspace-controller.ts";
import { displayedHostPresence, type OwnerHostDirectorySnapshot, type RemoteStockCandidate } from "../company/host-directory-view.ts";

export interface AgentChannel {
  readonly id: string;
  readonly slug: string;
  readonly isGeneral: boolean;
  readonly isPrivate: boolean;
  readonly joined: boolean;
  readonly joinedAt: string | null;
  readonly lead: boolean;
  readonly canOpen: boolean;
  readonly canJoin: boolean;
  readonly canRemove: boolean;
}

export function channelLabel(row: AgentChannel): string {
  return `#${row.slug}${row.lead ? " · Lead" : ""}`;
}

function agentHosts(
  agent: AgentSeatRecord,
  viewerId: string | undefined,
  directory: OwnerHostDirectorySnapshot | undefined,
  remotePresenceByHost?: ReadonlyMap<string, RemoteStockCandidate["presence"]>,
) {
  if (!viewerId || viewerId !== agent.ownerUserId || !directory?.directoryLoaded) return [];
  return directory.hosts
    .filter((host) => host.bindings.some((binding) =>
      binding.ownerUserId === viewerId && !binding.revokedAt && !binding.channelWakeOnly &&
      binding.principalId === agent.principalId && binding.primaryWorkspaceId === directory.workspaceId &&
      binding.deviceGeneration === host.deviceGeneration))
    .map((host) => ({
      label: host.label,
      availability: displayedHostPresence(host, remotePresenceByHost?.get(host.deviceId)).presenceLabel,
    }));
}

// Only the viewer's joined conversations enter this projection. Missing membership
// reads never mean "not joined". General is implicit and has no channel_members row.
export function agentChannels(
  state: WorkspaceControllerState,
  principalId: string,
  permissions?: ReadonlyMap<string, boolean>,
): AgentChannel[] {
  const viewerId = state.activeAccount?.userId;
  const agent = state.roster.find((seat) => seat.principalId === principalId);
  if (!agent || !viewerId || !state.activeWorkspaceId || !state.listsLoaded || state.authRecoveryRequired) return [];
  const viewer = state.members.find((member) => member.userId === viewerId && !member.revokedAt);
  const owner = agent.ownerUserId === viewerId;
  const workspace = state.workspaces.find((item) => item.workspaceId === state.activeWorkspaceId);
  const eligible = channelLeadOptions([agent], state.members, []).length > 0;
  const rows: AgentChannel[] = [];
  for (const channel of state.channels) {
    if (channel.archivedAt !== null) continue;
    const { isGeneral, isPrivate, slug } = channel;
    const id = channel.channelId.toLowerCase();
    const loaded = state.channelMembersLoaded[id];
    if (permissions && !isGeneral && !permissions.has(id)) continue;
    if (!isGeneral && !loaded && !channel.admittedAgentIds) continue;
    const members = state.channelMembersByChannel[id] ?? [];
    const admission = members.find((row) => row.kind === "agent" && row.id === principalId);
    const joined = isGeneral || (loaded ? Boolean(admission) : channel.admittedAgentIds?.includes(principalId) === true);
    const canManage = (loaded ? undefined : permissions?.get(id)) ?? canManageChannelForViewer({
      channel, viewerUserId: viewerId, viewerRole: viewer?.role, roster: state.roster, channelMembers: members,
    });
    const { canManageAgents } = channelAccessPermissions({ channel, canManage });
    if (!joined && !canManageAgents) continue;
    const leadId = isGeneral || channel.leadMode === "workspace"
      ? workspace?.workspaceLeadAgentPrincipalId
      : channel.leadMode === "agent" ? channel.leadAgentPrincipalId : null;
    rows.push({
      id, slug, isGeneral, isPrivate, joined, joinedAt: admission?.createdAt ?? null,
      lead: joined && eligible && leadId === principalId,
      canOpen: joined && (owner || canManageAgents),
      canJoin: !joined && canManageAgents,
      canRemove: joined && canManageAgents,
    });
  }
  return rows;
}

export function agentRosterDetail(
  state: WorkspaceControllerState,
  agent: AgentSeatRecord,
  directory?: OwnerHostDirectorySnapshot,
  remotePresenceByHost?: ReadonlyMap<string, RemoteStockCandidate["presence"]>,
) {
  return {
    hosts: agentHosts(agent, state.activeAccount?.userId,
      directory?.workspaceId === state.activeWorkspaceId ? directory : undefined, remotePresenceByHost),
    channels: agentChannels(state, agent.principalId)
      .filter((row) => row.joined)
      .map((row) => ({ label: channelLabel(row), lead: row.lead })),
  };
}

// Conversation summaries omit creators and promoted managers. Resolve these
// only for an opened picker, without writing the channel pane's access cache.
export function needsManagerRead(state: WorkspaceControllerState): boolean {
  const viewer = state.members.find((member) => member.userId === state.activeAccount?.userId && !member.revokedAt);
  return viewer?.role !== "owner" && viewer?.role !== "admin" &&
    state.channels.some((channel) => !channel.isGeneral && !channel.archivedAt &&
      !state.channelMembersLoaded[channel.channelId]);
}

export async function readChannelPermissions(
  connection: Pick<ShellConnectionManager, "read">,
  pinned: PinnedAccountContext,
  state: WorkspaceControllerState,
): Promise<ReadonlyMap<string, boolean>> {
  const workspaceId = pinned.workspaceId;
  if (!workspaceId || state.activeWorkspaceId !== workspaceId || state.activeAccount?.loginId !== pinned.loginId ||
      state.activeAccount.userId !== pinned.userId || !pinned.isCurrent(workspaceId)) throw new Error("Workspace changed.");
  const [metadata, access] = await Promise.all([
    connection.read<{ channels: Record<string, unknown>[] }>(pinned, { resource: "channels", workspaceId }),
    state.channels.some((channel) => channel.isPrivate && !channel.archivedAt && !state.channelMembersLoaded[channel.channelId])
      ? connection.read<{ members: unknown[] }>(pinned, { resource: "channel_members", workspaceId })
      : { members: [] },
  ]);
  if (!pinned.isCurrent(workspaceId)) throw new Error("Workspace changed.");
  const viewer = state.members.find((member) => member.userId === pinned.userId && !member.revokedAt);
  const managed = new Map<string, ChannelMemberRecord>();
  for (const raw of access.members) {
    const member = normalizeChannelMemberRow(raw);
    if (member?.kind === "user" && member.id === pinned.userId && member.isManager) managed.set(member.channelId, member);
  }
  const visible = new Map(state.channels.map((channel) => [channel.channelId, channel]));
  const permissions = new Map<string, boolean>();
  for (const row of metadata.channels) {
    if (typeof row.channel_id !== "string" || row.archived_at || row.workspace_id !== workspaceId) continue;
    const channel = visible.get(row.channel_id);
    if (!channel) continue;
    const createdByKind = row.created_by_kind === "agent" || row.created_by_kind === "user" ? row.created_by_kind : null;
    const createdByPrincipal = typeof row.created_by_principal === "string" ? row.created_by_principal : null;
    const manager = managed.get(channel.channelId);
    permissions.set(channel.channelId, canManageChannelForViewer({
      channel: { ...channel, createdByKind, createdByPrincipal },
      viewerUserId: pinned.userId, viewerRole: viewer?.role, roster: state.roster,
      channelMembers: manager ? [manager] : [],
    }));
  }
  return permissions;
}

export type AgentChannelAction = "join" | "remove" | "open";

export function channelQuestion(action: AgentChannelAction, row: AgentChannel, label: string) {
  if (action === "open") return null;
  if (action === "join") return {
    title: `Add ${label} to ${row.isPrivate ? "private channel " : ""}#${row.slug}?`,
    detail: null,
    button: "Add to channel",
  };
  return {
    title: `Remove ${label} from #${row.slug}?`,
    detail: row.lead
      ? "This channel will inherit the workspace lead if that agent has access. Otherwise it will have no lead."
      : `${label} will lose access to #${row.slug}.`,
    button: "Remove",
  };
}

export interface AgentChannelSession {
  readonly principalId: string;
  readonly label: string;
  readonly controller: Pick<WorkspaceController,
    "getState" | "refreshPeople" | "loadChannelAccess" | "admitChannelMembers" | "removeChannelMember">;
  readonly isCurrent: () => boolean;
  readonly readPermissions: () => Promise<ReadonlyMap<string, boolean>>;
  readonly open: (channelId: string) => void;
}

export interface ChannelPicker {
  readonly session: AgentChannelSession;
  readonly joining: boolean;
}

export async function runChannelAction(
  session: AgentChannelSession,
  action: AgentChannelAction,
  row: AgentChannel,
  confirmed = false,
) {
  const { controller, principalId, isCurrent } = session;
  const changed = "Channel membership or access changed. Reopen Channels and try again.";
  if (!isCurrent()) throw new Error("The account, workspace or agent changed.");
  if (action !== "open" && !confirmed) throw new Error("Confirm the channel change first.");
  if (row.isGeneral) {
    await controller.refreshPeople();
    if (!isCurrent()) throw new Error("The account, workspace or agent changed.");
  } else {
    const members = await controller.loadChannelAccess(row.id, true).catch(() => null);
    if (!isCurrent()) throw new Error("The account, workspace or agent changed.");
    // Superseded and stale reads return an empty array without publishing it.
    if (!members || controller.getState().channelMembersByChannel[row.id] !== members) {
      throw new Error("Could not verify channel membership. Try again.");
    }
  }
  const live = agentChannels(controller.getState(), principalId).find((item) => item.id === row.id);
  if (!live || live.joined !== row.joined || (row.joinedAt !== null && live.joinedAt !== row.joinedAt) || live.lead !== row.lead ||
      live.isPrivate !== row.isPrivate || live.slug !== row.slug || live.isGeneral !== row.isGeneral ||
      !(action === "open" ? live.canOpen : action === "join" ? live.canJoin : live.canRemove)) {
    throw new Error(changed);
  }
  if (action === "open") return session.open(row.id);
  const target = { kind: "agent" as const, id: principalId };
  const result = action === "join"
    ? await controller.admitChannelMembers(row.id, [target])
    : await controller.removeChannelMember(row.id, target);
  if (!result.ok) throw new Error(result.message);
}
