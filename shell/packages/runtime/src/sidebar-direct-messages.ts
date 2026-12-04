/**
 * Pure sidebar Direct Messages resolver for `/app`.
 *
 * Unifies all active workspace agents (`roster`) with existing DM and group-DM
 * conversations so every workspace agent is directly accessible from the sidebar
 * thread list, deduplicated by agent, with empty ghost `"You"` rows
 * suppressed unless currently active or carrying unread messages.
 *
 * When any item is unread or waiting on the user (`needs-you`), splits into two
 * quiet groups (`unread` and `other`); otherwise returns a single flat list.
 */
import type {
  ActiveFeedTarget,
  AgentSeatRecord,
  ConversationRecord,
} from "../../contracts/src/index.ts";
import type { AgentStatusIndicator } from "./agent-status-indicator.ts";

export interface SidebarDirectMessageItem {
  readonly key: string;
  readonly kind: "agent" | "conversation";
  readonly title: string;
  readonly principalId: string | null;
  readonly conversationId: string | null;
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

function isGhostSelfConversation(
  conversation: ConversationRecord,
  activeConversationId: string | null,
): boolean {
  if (conversation.peerAgentId || conversation.soleActiveAgentId) return false;
  if (conversation.participantNames.length > 0) return false;
  if (conversation.unreadCount > 0) return false;
  if (activeConversationId && conversation.conversationId === activeConversationId) return false;
  return true;
}

function isBetterAgentConversation(
  candidate: ConversationRecord,
  current: ConversationRecord,
): boolean {
  // Prefer a canonical 1:1 DM over a group_dm that happened to collapse to one peer.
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
  readonly conversations: readonly ConversationRecord[];
  readonly activeFeed?: ActiveFeedTarget | null;
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
}): SidebarDirectMessagesResult {
  const activeConversationId =
    params.activeFeed?.kind === "conversation" ? params.activeFeed.conversationId : null;

  const activeAgentsById = new Map<string, AgentSeatRecord>();
  for (const agent of params.roster) {
    activeAgentsById.set(agent.principalId.toLowerCase(), agent);
  }

  // Deduplicate conversations per active agent strictly by authoritative principal id
  // and collect non-agent (human / multi-person / ambiguous group) DMs separately.
  const bestConvByAgentId = new Map<string, ConversationRecord>();
  const unreadSumByAgentId = new Map<string, number>();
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
        (current.conversationId !== activeConversationId && isBetterAgentConversation(conv, current))
      ) {
        bestConvByAgentId.set(matchedAgentId, conv);
      }
      continue;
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

  // Every active workspace agent appears once in Direct messages.
  for (const [agentIdLower, agent] of activeAgentsById.entries()) {
    const conv = bestConvByAgentId.get(agentIdLower) ?? null;
    const status = params.agentStatusFor?.(agent.principalId) ?? null;
    const unreadCount = unreadSumByAgentId.get(agentIdLower) ?? 0;
    const needsAttention = unreadCount > 0 || statusNeedsAttention(status);
    items.push({
      key: `agent:${agentIdLower}`,
      kind: "agent",
      title: agent.name,
      principalId: agent.principalId,
      conversationId: conv?.conversationId ?? null,
      unreadCount,
      needsAttention,
      lastActivityAt: conv?.lastActivityAt ?? null,
      status,
    });
  }

  // Include human 1:1 DMs, multi-member group DMs, and any currently-open legacy conversation.
  for (const conv of otherConversations) {
    const peerAgentId = conv.peerAgentId ?? null;
    const status = peerAgentId ? (params.agentStatusFor?.(peerAgentId) ?? null) : null;
    const needsAttention = conv.unreadCount > 0 || statusNeedsAttention(status);
    items.push({
      key: `conversation:${conv.conversationId}`,
      kind: "conversation",
      title: conv.title,
      principalId: peerAgentId,
      conversationId: conv.conversationId,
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
