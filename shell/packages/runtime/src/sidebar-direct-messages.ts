import type {
  ActiveFeedTarget,
  ConversationRecord,
  WorkspaceMemberRecord,
} from "../../contracts/src/index.ts";

export interface SidebarDirectMessageItem {
  readonly key: string;
  readonly entityKind: "person" | "group";
  readonly title: string;
  readonly userId: string | null;
  readonly conversationId: string | null;
  readonly unreadCount: number;
  readonly unreadConversationIds: readonly string[];
  readonly lastActivityAt: string | null;
}

const normalized = (value?: string | null) => value?.trim().toLowerCase() ?? "";

/** Native threads own every private agent destination, including when old DMs have unread history. */
export function isPeopleConversation(conversation: ConversationRecord, viewerId?: string | null): boolean {
  if (conversation.peerAgentId || conversation.soleActiveAgentId) return false;
  if (conversation.kind === "group_dm") return conversation.participantNames.length > 0;
  const peer = normalized(conversation.peerUserId);
  return Boolean(peer && peer !== normalized(viewerId));
}

function byActivity(a: Pick<ConversationRecord, "unreadCount" | "lastActivityAt">,
                    b: Pick<ConversationRecord, "unreadCount" | "lastActivityAt">): number {
  return b.unreadCount - a.unreadCount || (b.lastActivityAt ?? "").localeCompare(a.lastActivityAt ?? "");
}

/**
 * One row per human identity, including members without a DM yet, and one per group.
 * Keep the open conversation selected if an older workspace has duplicate human DMs.
 * Mark read covers all unread conversations for that person.
 */
export function resolveSidebarDirectMessages(input: {
  readonly members?: readonly WorkspaceMemberRecord[];
  readonly viewerUserId?: string | null;
  readonly conversations: readonly ConversationRecord[];
  readonly activeFeed?: ActiveFeedTarget | null;
}): readonly SidebarDirectMessageItem[] {
  const activeId = input.activeFeed?.kind === "conversation" ? input.activeFeed.conversationId : null;
  const viewer = normalized(input.viewerUserId);
  const people = new Map<string, { userId: string; title: string; dms: ConversationRecord[] }>();
  const revoked = new Set<string>();
  const items: SidebarDirectMessageItem[] = [];
  for (const member of input.members ?? []) {
    const key = normalized(member.userId);
    if (!key || key === viewer) continue;
    if (member.revokedAt !== null) {
      revoked.add(key);
      continue;
    }
    people.set(key, { userId: member.userId, title: member.displayName || member.email || "Member", dms: [] });
  }
  for (const conversation of input.conversations) {
    if (!isPeopleConversation(conversation, viewer)) continue;
    if (conversation.kind === "group_dm") {
      items.push({
        key: `conversation:${conversation.conversationId}`,
        entityKind: "group",
        title: conversation.title,
        userId: null,
        conversationId: conversation.conversationId,
        unreadCount: conversation.unreadCount,
        unreadConversationIds: conversation.unreadCount > 0 ? [conversation.conversationId] : [],
        lastActivityAt: conversation.lastActivityAt,
      });
      continue;
    }
    const userId = conversation.peerUserId!;
    const key = normalized(userId);
    if (revoked.has(key)) continue;
    const person = people.get(key) ?? { userId, title: conversation.title, dms: [] as ConversationRecord[] };
    person.dms.push(conversation);
    people.set(key, person);
  }
  for (const [key, person] of people) {
    const { userId, title, dms } = person;
    const current = dms.find((dm) => dm.conversationId === activeId) ??
      dms.sort((a, b) => byActivity(a, b) || a.conversationId.localeCompare(b.conversationId))[0];
    items.push({
      key: `person:${key}`,
      entityKind: "person",
      title,
      userId,
      conversationId: current?.conversationId ?? null,
      unreadCount: dms.reduce((total, dm) => total + dm.unreadCount, 0),
      unreadConversationIds: dms.filter((dm) => dm.unreadCount > 0).map((dm) => dm.conversationId),
      lastActivityAt: current?.lastActivityAt ?? null,
    });
  }
  return items.sort((a, b) => byActivity(a, b) ||
    a.title.localeCompare(b.title, undefined, { sensitivity: "base" }) || a.key.localeCompare(b.key));
}
