/**
 * Pure sidebar "Agents and People" resolver for `/app`.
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
  readonly hostLabel?: string | null;
  readonly hostOnline?: boolean;
  /** Shared host state kind (`checking`, `online`, `offline`, ...) and its label, when known. */
  readonly hostPresenceKind?: string;
  readonly hostPresenceLabel?: string;
  readonly isLocalMac?: boolean;
  readonly modelLabel?: string | null;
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
  const bestConvByUserId = new Map<string, ConversationRecord>();
  const unreadSumByUserId = new Map<string, number>();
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

  // Every active workspace agent appears once in "Agents and People".
  for (const [agentIdLower, agent] of activeAgentsById.entries()) {
    const conv = bestConvByAgentId.get(agentIdLower) ?? null;
    const status = params.agentStatusFor?.(agent.principalId) ?? null;
    const suppliedDetail = params.agentDetailFor?.(agent.principalId) ?? null;
    const agentDetail: SidebarAgentRowDetail = suppliedDetail ?? {
      agentKind: classifySidebarAgentKind(agent, false),
      modelLabel: agent.model,
    };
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
      needsAttention,
      lastActivityAt: conv?.lastActivityAt ?? null,
      status,
    });
  }

  // Every other active human member in this workspace appears once in "Agents and People".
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
