/**
 * Pure resolver for the sidebar's Agents and People sections of `/app`.
 *
 * Unifies all active workspace agents (`roster`) and human workspace members (`members`)
 * with existing DM and group-DM conversations so every workspace agent and teammate with
 * access to the current workspace is directly accessible from the sidebar, strictly
 * workspace-scoped, deduplicated by authoritative principal/user ID, with empty ghost
 * `"You"` rows suppressed unless currently active or carrying unread messages.
 *
 * When any item is unread or waiting on the user (`needs-you`), splits into two
 * quiet groups (`unread` and `other`); otherwise returns a single flat list.
 */
import type {
  ActiveFeedTarget,
  AgentSeatRecord,
  ConversationRecord,
  WorkspaceMemberRecord,
} from "../../contracts/src/index.ts";
import type { AgentStatusIndicator } from "./agent-status-indicator.ts";
import { agentProviderLabel, resolveAgentProviderKind } from "./agent-thread-status.ts";

export type SidebarAgentKind = "thread" | "mcp" | "external";

export interface SidebarAgentSubThread {
  readonly threadId: string;
  readonly deviceId: string;
  readonly title: string;
  readonly branch?: string | null;
  readonly runState?: string | null;
}

export interface SidebarAgentRowDetail {
  readonly agentKind: SidebarAgentKind;
  readonly hostId?: string | null;
  readonly hostLabel?: string | null;
  readonly hostOnline?: boolean;
  /** Shared host state kind (`checking`, `online`, `offline`, ...) and its label, when known. */
  readonly hostPresenceKind?: string;
  readonly hostPresenceLabel?: string;
  readonly isLocalMac?: boolean;
  readonly modelLabel?: string | null;
  /**
   * Provider driver that runs the agent ("claudeAgent", "codex", ...), from its live thread when
   * one is known, else from the roster's model text. Absent when neither names one: no icon then.
   */
  readonly providerKind?: string | null;
  readonly providerLabel?: string | null;
  /** Bound engine thread this row opens, when the viewer owns one on a host. */
  readonly threadId?: string | null;
  readonly branchLabel?: string | null;
  readonly threadTitle?: string | null;
  /** Number of active workspaces this owned agent has access to (>1 shows multi-workspace badge). */
  readonly sharedWorkspaceCount?: number;
  readonly subThreads?: readonly SidebarAgentSubThread[];
}

export type SidebarEntityKind = "agent" | "person" | "group";

export interface SidebarDirectMessageItem {
  readonly key: string;
  readonly kind: "agent" | "person" | "conversation";
  readonly entityKind: SidebarEntityKind;
  readonly title: string;
  readonly principalId: string | null;
  readonly userId: string | null;
  readonly conversationId: string | null;
  readonly transport: "local" | "hosted_mcp" | null;
  readonly model: string | null;
  readonly agentDetail: SidebarAgentRowDetail | null;
  readonly unreadCount: number;
  /**
   * Every conversation whose unread messages make up `unreadCount`. One row can stand for
   * several conversations with the same agent or person, and marking the row read marks them all.
   */
  readonly unreadConversationIds: readonly string[];
  readonly needsAttention: boolean;
  readonly lastActivityAt: string | null;
  readonly status: AgentStatusIndicator | null;
}

export interface SidebarDirectMessagesResult {
  readonly unread: readonly SidebarDirectMessageItem[];
  readonly other: readonly SidebarDirectMessageItem[];
  readonly total: number;
}

/**
 * Classifies an active workspace agent for distinct sidebar presentation:
 * - `"thread"`: CommonSwarm-hosted execution thread agent bound to an enrolled host.
 * - `"mcp"`: Hosted MCP connected agent.
 * - `"external"`: Local/CLI or non-host-bound external agent.
 */
export function classifySidebarAgentKind(
  agent: Pick<AgentSeatRecord, "transport">,
  isHostBound: boolean,
): SidebarAgentKind {
  if (isHostBound) return "thread";
  if (agent.transport === "hosted_mcp") return "mcp";
  return "external";
}

function isGhostSelfConversation(
  conversation: ConversationRecord,
  activeConversationId: string | null,
): boolean {
  if (conversation.peerAgentId || conversation.peerUserId || conversation.soleActiveAgentId) return false;
  if (conversation.participantNames.length > 0) return false;
  if (conversation.unreadCount > 0) return false;
  if (activeConversationId && conversation.conversationId === activeConversationId) return false;
  return true;
}

function isBetterDirectConversation(
  candidate: ConversationRecord,
  current: ConversationRecord,
): boolean {
  const candidateIsDm = candidate.kind === "dm" ? 1 : 0;
  const currentIsDm = current.kind === "dm" ? 1 : 0;
  if (candidateIsDm !== currentIsDm) return candidateIsDm > currentIsDm;
  if (candidate.unreadCount !== current.unreadCount) {
    return candidate.unreadCount > current.unreadCount;
  }
  const candTime = candidate.lastActivityAt ?? "";
  const currTime = current.lastActivityAt ?? "";
  if (candTime !== currTime) return candTime > currTime;
  return candidate.conversationId < current.conversationId;
}

function statusNeedsAttention(status: AgentStatusIndicator | null): boolean {
  return Boolean(status && (status.attention || status.tone === "needs-you"));
}

function sortByAttentionAndActivity(
  a: SidebarDirectMessageItem,
  b: SidebarDirectMessageItem,
): number {
  const aWaiting = statusNeedsAttention(a.status) ? 1 : 0;
  const bWaiting = statusNeedsAttention(b.status) ? 1 : 0;
  if (aWaiting !== bWaiting) return bWaiting - aWaiting;
  if (a.unreadCount !== b.unreadCount) return b.unreadCount - a.unreadCount;
  const aWorking = a.status?.kind === "working" ? 1 : 0;
  const bWorking = b.status?.kind === "working" ? 1 : 0;
  if (aWorking !== bWorking) return bWorking - aWorking;
  const aTime = a.lastActivityAt ?? "";
  const bTime = b.lastActivityAt ?? "";
  if (aTime !== bTime) return bTime.localeCompare(aTime);
  return a.title.localeCompare(b.title, undefined, { sensitivity: "base" });
}

export function resolveSidebarDirectMessages(params: {
  readonly roster: readonly AgentSeatRecord[];
  readonly members?: readonly WorkspaceMemberRecord[];
  readonly viewerUserId?: string | null;
  readonly conversations: readonly ConversationRecord[];
  readonly activeFeed?: ActiveFeedTarget | null;
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  readonly agentDetailFor?: (principalId: string) => SidebarAgentRowDetail | null;
}): SidebarDirectMessagesResult {
  const activeConversationId =
    params.activeFeed?.kind === "conversation" ? params.activeFeed.conversationId : null;
  const normalizedViewer = params.viewerUserId ? params.viewerUserId.trim().toLowerCase() : null;

  const activeAgentsById = new Map<string, AgentSeatRecord>();
  for (const agent of params.roster) {
    activeAgentsById.set(agent.principalId.toLowerCase(), agent);
  }

  const activeMembersById = new Map<string, WorkspaceMemberRecord>();
  for (const member of params.members ?? []) {
    if (member.revokedAt !== null) continue;
    const idLower = member.userId.toLowerCase();
    if (normalizedViewer && idLower === normalizedViewer) continue;
    activeMembersById.set(idLower, member);
  }

  // Deduplicate conversations strictly by authoritative principal/user id
  // and collect multi-person / ambiguous / legacy conversations separately.
  const bestConvByAgentId = new Map<string, ConversationRecord>();
  const unreadSumByAgentId = new Map<string, number>();
  const unreadIdsByAgentId = new Map<string, string[]>();
  const bestConvByUserId = new Map<string, ConversationRecord>();
  const unreadSumByUserId = new Map<string, number>();
  const unreadIdsByUserId = new Map<string, string[]>();
  const otherConversations: ConversationRecord[] = [];

  for (const conv of params.conversations) {
    if (isGhostSelfConversation(conv, activeConversationId)) {
      continue;
    }

    if (conv.kind === "dm" && conv.peerAgentId) {
      const matchedAgentId = conv.peerAgentId.toLowerCase();
      if (!activeAgentsById.has(matchedAgentId)) {
        // Keep a removed/archived agent's DM only if currently open or carrying unread messages.
        if (conv.conversationId === activeConversationId || conv.unreadCount > 0) {
          otherConversations.push(conv);
        }
        continue;
      }
      unreadSumByAgentId.set(
        matchedAgentId,
        (unreadSumByAgentId.get(matchedAgentId) ?? 0) + conv.unreadCount,
      );
      if (conv.unreadCount > 0) {
        unreadIdsByAgentId.set(matchedAgentId, [...(unreadIdsByAgentId.get(matchedAgentId) ?? []), conv.conversationId]);
      }
      const current = bestConvByAgentId.get(matchedAgentId);
      if (
        !current ||
        conv.conversationId === activeConversationId ||
        (current.conversationId !== activeConversationId && isBetterDirectConversation(conv, current))
      ) {
        bestConvByAgentId.set(matchedAgentId, conv);
      }
      continue;
    }

    if (conv.kind === "dm" && conv.peerUserId) {
      const matchedUserId = conv.peerUserId.toLowerCase();
      if (activeMembersById.has(matchedUserId)) {
        unreadSumByUserId.set(
          matchedUserId,
          (unreadSumByUserId.get(matchedUserId) ?? 0) + conv.unreadCount,
        );
        if (conv.unreadCount > 0) {
          unreadIdsByUserId.set(matchedUserId, [...(unreadIdsByUserId.get(matchedUserId) ?? []), conv.conversationId]);
        }
        const current = bestConvByUserId.get(matchedUserId);
        if (
          !current ||
          conv.conversationId === activeConversationId ||
          (current.conversationId !== activeConversationId && isBetterDirectConversation(conv, current))
        ) {
          bestConvByUserId.set(matchedUserId, conv);
        }
        continue;
      }
    }

    // Suppress idle, non-active collapsed single-agent group_dms ONLY when backed by an
    // authoritative principal id matching an active workspace agent. Never match by display name,
    // and never attach a group_dm as an agent row's canonical 1:1 DM target.
    if (
      conv.kind === "group_dm" &&
      conv.soleActiveAgentId &&
      conv.conversationId !== activeConversationId &&
      conv.unreadCount === 0 &&
      activeAgentsById.has(conv.soleActiveAgentId.toLowerCase())
    ) {
      continue;
    }

    otherConversations.push(conv);
  }

  const items: SidebarDirectMessageItem[] = [];

  // Every active workspace agent appears once, in Agents.
  for (const [agentIdLower, agent] of activeAgentsById.entries()) {
    const conv = bestConvByAgentId.get(agentIdLower) ?? null;
    const status = params.agentStatusFor?.(agent.principalId) ?? null;
    const suppliedDetail = params.agentDetailFor?.(agent.principalId) ?? null;
    const baseDetail: SidebarAgentRowDetail = suppliedDetail ?? {
      agentKind: classifySidebarAgentKind(agent, false),
      modelLabel: agent.model,
    };
    // A live thread names its provider itself. Without one, the roster's model text may name
    // it. When neither does, the row has no provider mark.
    const namedProvider = baseDetail.providerKind ? null : resolveAgentProviderKind(agent.model);
    const agentDetail: SidebarAgentRowDetail = namedProvider
      ? { ...baseDetail, providerKind: namedProvider, providerLabel: agentProviderLabel(namedProvider) }
      : baseDetail;
    const unreadCount = unreadSumByAgentId.get(agentIdLower) ?? 0;
    const needsAttention = unreadCount > 0 || statusNeedsAttention(status);
    items.push({
      key: `agent:${agentIdLower}`,
      kind: "agent",
      entityKind: "agent",
      title: agent.name,
      principalId: agent.principalId,
      userId: null,
      conversationId: conv?.conversationId ?? null,
      transport: agent.transport,
      model: agent.model,
      agentDetail,
      unreadCount,
      unreadConversationIds: unreadIdsByAgentId.get(agentIdLower) ?? [],
      needsAttention,
      lastActivityAt: conv?.lastActivityAt ?? null,
      status,
    });
  }

  // Every other active human member in this workspace appears once, in People.
  for (const [userIdLower, member] of activeMembersById.entries()) {
    const conv = bestConvByUserId.get(userIdLower) ?? null;
    const unreadCount = unreadSumByUserId.get(userIdLower) ?? 0;
    const needsAttention = unreadCount > 0;
    items.push({
      key: `person:${userIdLower}`,
      kind: "person",
      entityKind: "person",
      title: member.displayName || member.email || "Member",
      principalId: null,
      userId: member.userId,
      conversationId: conv?.conversationId ?? null,
      transport: null,
      model: null,
      agentDetail: null,
      unreadCount,
      unreadConversationIds: unreadIdsByUserId.get(userIdLower) ?? [],
      needsAttention,
      lastActivityAt: conv?.lastActivityAt ?? null,
      status: null,
    });
  }

  // Include multi-member group DMs, human DMs without member hydration, and any currently-open legacy conversation.
  for (const conv of otherConversations) {
    const peerAgentId = conv.peerAgentId ?? null;
    const peerUserId = conv.peerUserId ?? null;
    // Only agents on the live workspace roster carry live host/beacon status.
    const status =
      peerAgentId && activeAgentsById.has(peerAgentId.toLowerCase())
        ? (params.agentStatusFor?.(peerAgentId) ?? null)
        : null;
    const needsAttention = conv.unreadCount > 0 || statusNeedsAttention(status);
    const entityKind: SidebarEntityKind =
      peerAgentId ? "agent" : conv.kind === "group_dm" ? "group" : "person";
    items.push({
      key: `conversation:${conv.conversationId}`,
      kind: "conversation",
      entityKind,
      title: conv.title,
      principalId: peerAgentId,
      userId: peerUserId,
      conversationId: conv.conversationId,
      transport: null,
      model: null,
      agentDetail: null,
      unreadCount: conv.unreadCount,
      unreadConversationIds: conv.unreadCount > 0 ? [conv.conversationId] : [],
      needsAttention,
      lastActivityAt: conv.lastActivityAt,
      status,
    });
  }

  const unread = items.filter((item) => item.needsAttention).sort(sortByAttentionAndActivity);
  const other = items.filter((item) => !item.needsAttention).sort(sortByAttentionAndActivity);

  return {
    unread,
    other,
    total: unread.length + other.length,
  };
}

export type SidebarKindFilter = "all" | "unread" | "agents" | "people";

export type SidebarRuntimeFilter =
  | { readonly kind: "all" }
  | { readonly kind: "host"; readonly hostId: string }
  | { readonly kind: "mcp" }
  | { readonly kind: "external" };

export interface SidebarAgentsPeopleFilter {
  readonly kindFilter: SidebarKindFilter;
  readonly runtimeFilter: SidebarRuntimeFilter;
}

export const DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER: SidebarAgentsPeopleFilter = Object.freeze({
  kindFilter: "all",
  runtimeFilter: Object.freeze({ kind: "all" }),
});

export interface SidebarHostFilterOption {
  readonly id: string;
  readonly label: string;
  readonly isLocalMac: boolean;
}

export type SidebarAgentHostResolver = (principalId: string) => {
  readonly deviceId?: string | null;
  readonly label: string;
  readonly isLocalMac?: boolean;
} | null;

export function isSidebarFilterActive(filter: SidebarAgentsPeopleFilter): boolean {
  return filter.kindFilter !== "all" || filter.runtimeFilter.kind !== "all";
}

function resolveItemRuntime(
  item: SidebarDirectMessageItem,
  agentHostFor?: SidebarAgentHostResolver,
): {
  readonly agentKind: SidebarAgentKind;
  readonly hostId: string | null;
  readonly hostLabel: string | null;
  readonly isLocalMac: boolean;
} | null {
  if (item.entityKind !== "agent") return null;
  const fallbackHost = item.principalId ? (agentHostFor?.(item.principalId) ?? null) : null;
  const hostLabel = item.agentDetail?.hostLabel ?? fallbackHost?.label ?? null;
  const hostId = item.agentDetail?.hostId ?? fallbackHost?.deviceId ?? null;
  const isLocalMac = item.agentDetail?.hostLabel
    ? (item.agentDetail.isLocalMac ?? false)
    : (fallbackHost?.isLocalMac ?? false);
  const agentKind =
    item.agentDetail?.agentKind ?? (hostLabel ? "thread" : item.transport === "hosted_mcp" ? "mcp" : "external");
  return { agentKind, hostId, hostLabel, isLocalMac };
}

export function collectSidebarHostOptions(
  groups: SidebarDirectMessagesResult,
  agentHostFor?: SidebarAgentHostResolver,
  extraHosts?: readonly SidebarHostFilterOption[],
): readonly SidebarHostFilterOption[] {
  const byId = new Map<string, SidebarHostFilterOption>();
  for (const host of extraHosts ?? []) {
    const id = host.id.trim();
    const label = host.label.trim();
    if (!id || !label) continue;
    if (!byId.has(id)) byId.set(id, { id, label, isLocalMac: host.isLocalMac });
  }
  for (const item of [...groups.unread, ...groups.other]) {
    const info = resolveItemRuntime(item, agentHostFor);
    if (!info || info.agentKind !== "thread" || !info.hostLabel || !info.hostId) continue;
    const id = info.hostId.trim();
    const label = info.hostLabel.trim();
    if (!id || !label) continue;
    const existing = byId.get(id);
    if (!existing) {
      byId.set(id, { id, label, isLocalMac: info.isLocalMac });
    } else if (info.isLocalMac && !existing.isLocalMac) {
      byId.set(id, { id: existing.id, label: existing.label, isLocalMac: true });
    }
  }
  return [...byId.values()].sort((a, b) => {
    if (a.isLocalMac !== b.isLocalMac) return a.isLocalMac ? -1 : 1;
    const byLabel = a.label.localeCompare(b.label, undefined, { sensitivity: "base" });
    return byLabel !== 0 ? byLabel : a.id.localeCompare(b.id);
  });
}

/**
 * Synchronously drops a host runtime filter whose opaque hostId is not present in the
 * current scoped host directory, so stale host selections never persist across scope changes.
 */
export function resolveEffectiveSidebarFilter(
  filter: SidebarAgentsPeopleFilter,
  availableHosts: readonly SidebarHostFilterOption[],
): SidebarAgentsPeopleFilter {
  if (filter.runtimeFilter.kind !== "host") return filter;
  const hostId = filter.runtimeFilter.hostId;
  if (availableHosts.some((host) => host.id === hostId)) return filter;
  return {
    kindFilter: filter.kindFilter,
    runtimeFilter: { kind: "all" },
  };
}

function matchesSidebarFilter(
  item: SidebarDirectMessageItem,
  filter: SidebarAgentsPeopleFilter,
  agentHostFor?: SidebarAgentHostResolver,
): boolean {
  if (filter.kindFilter === "unread" && !item.needsAttention && item.unreadCount === 0) return false;
  if (filter.kindFilter === "agents" && item.entityKind !== "agent") return false;
  if (filter.kindFilter === "people" && item.entityKind === "agent") return false;

  if (filter.runtimeFilter.kind !== "all") {
    const info = resolveItemRuntime(item, agentHostFor);
    if (!info) return false;
    if (filter.runtimeFilter.kind === "host") {
      if (info.agentKind !== "thread" || !info.hostId) return false;
      if (info.hostId !== filter.runtimeFilter.hostId) {
        return false;
      }
    } else if (filter.runtimeFilter.kind === "mcp") {
      if (info.agentKind !== "mcp") return false;
    } else if (filter.runtimeFilter.kind === "external") {
      if (info.agentKind !== "external") return false;
    }
  }
  return true;
}

export function filterSidebarDirectMessages(
  groups: SidebarDirectMessagesResult,
  filter: SidebarAgentsPeopleFilter,
  agentHostFor?: SidebarAgentHostResolver,
  availableHosts?: readonly SidebarHostFilterOption[],
): SidebarDirectMessagesResult {
  const effective = availableHosts ? resolveEffectiveSidebarFilter(filter, availableHosts) : filter;
  if (!isSidebarFilterActive(effective)) return groups;
  const unread = groups.unread.filter((item) => matchesSidebarFilter(item, effective, agentHostFor));
  const other = groups.other.filter((item) => matchesSidebarFilter(item, effective, agentHostFor));
  return {
    unread,
    other,
    total: unread.length + other.length,
  };
}

export function formatSidebarFilterSummary(
  filter: SidebarAgentsPeopleFilter,
  availableHosts: readonly SidebarHostFilterOption[],
): string {
  const effective = resolveEffectiveSidebarFilter(filter, availableHosts);
  const parts: string[] = [];
  if (effective.kindFilter === "unread") parts.push("Unread");
  else if (effective.kindFilter === "agents") parts.push("Agents");
  else if (effective.kindFilter === "people") parts.push("People");

  if (effective.runtimeFilter.kind === "host") {
    const targetHostId = effective.runtimeFilter.hostId;
    const matched = availableHosts.find((host) => host.id === targetHostId);
    if (matched) parts.push(matched.label);
  } else if (effective.runtimeFilter.kind === "mcp") {
    parts.push("MCP");
  } else if (effective.runtimeFilter.kind === "external") {
    parts.push("External");
  }

  return parts.join(" / ");
}
