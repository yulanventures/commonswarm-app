/**
 * Chat on the wire: the exact request bodies and row shapes for channels, direct messages,
 * history and posts, as the server's validators and SQL define them.
 *
 * Everything here is pure, so `tests/shell-wire-contract.test.ts` (repository root) can run
 * these bodies through the server's own parsers, and the normalizers can be tested against
 * rows shaped like the SQL instead of invented ones.
 *
 * Sources of truth:
 * - list and history requests: `parseConversationReadRequest` in the read edge
 * - list row and history envelope: the conversation read functions in the migrations
 * - post body: the `post_signal` branch of the command edge (an exact key set) and the site's
 *   `browserSignalCommand`, which this follows case by case
 */
import type {
  ChannelRecord,
  ConversationRecord,
  SignalMention,
  SignalRecord,
} from "../../contracts/src/index.ts";
import { mentionTargets as rosterMentionTargets } from "../../../../src/protocol/mention-targets.ts";
import {
  MENTION_MAX_RECIPIENTS,
  addressFromBody,
  bodyMayMention,
  type MentionEntity,
  type MentionTarget,
  type WireMention,
} from "../../../../src/protocol/mention-address.ts";

export const CHAT_HISTORY_PAGE = 50;

/** `conversations` takes only its resource and workspace; the transport adds both. */
export function conversationsRequest(): Record<string, unknown> {
  return {};
}

export interface HistoryCursor {
  readonly created_at: string;
  readonly id: string;
}

/**
 * `conversation_history` for a channel or a direct message alike. A page is the newest `limit`
 * rows, oldest first. `before` asks for the page older than a row; `after` for rows newer than
 * one. The server refuses a body that carries both.
 */
export function historyRequest(
  conversationId: string,
  page: { readonly before?: HistoryCursor | null; readonly after?: HistoryCursor | null } = {},
): Record<string, unknown> {
  if (page.before && page.after) throw new Error("History takes an older-than or a newer-than cursor, not both.");
  return {
    conversation_id: conversationId.toLowerCase(),
    limit: CHAT_HISTORY_PAGE,
    include_mentions: true,
    ...(page.before ? { before_created_at: page.before.created_at, before_id: page.before.id } : {}),
    ...(page.after ? { after_created_at: page.after.created_at, after_id: page.after.id } : {}),
  };
}

function cursorFrom(value: unknown): HistoryCursor | null {
  if (value === null || typeof value !== "object") return null;
  const { created_at: createdAt, id } = value as Record<string, unknown>;
  return typeof createdAt === "string" && typeof id === "string" ? { created_at: createdAt, id } : null;
}

/** The cursor for the next older page, kept in controller state as a string; null when there is none. */
export function olderCursorOf(response: Record<string, unknown>): string | null {
  const next = cursorFrom(response.next_before);
  return response.has_more === true && next ? JSON.stringify(next) : null;
}

/**
 * Where to ask for newer rows from: the newest row of a page the server returned. It is never
 * taken from the list on screen, which can hold this person's own message ahead of one that
 * landed a moment before it.
 */
export function newerCursorOf(response: Record<string, unknown>): HistoryCursor | null {
  return cursorFrom(response.next_after);
}

/** A row's time to the millisecond, which is how the server orders and pages. */
function milliseconds(createdAt: string): number {
  const at = Date.parse(createdAt.replace(/(\.\d{3})\d+/, "$1"));
  return Number.isNaN(at) ? Number.POSITIVE_INFINITY : at;
}

function serverOrder(a: { readonly at: string; readonly id: string }, b: { readonly at: string; readonly id: string }): number {
  return milliseconds(a.at) - milliseconds(b.at) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}

/** The later of two positions; a cursor only ever moves forward. */
export function laterCursor(a: HistoryCursor | null, b: HistoryCursor | null): HistoryCursor | null {
  if (!a || !b) return a ?? b;
  return serverOrder({ at: a.created_at, id: a.id }, { at: b.created_at, id: b.id }) >= 0 ? a : b;
}

/** Rows in the server's order: by time to the millisecond, then by id. */
export function inServerOrder(signals: readonly SignalRecord[]): SignalRecord[] {
  return [...signals].sort((a, b) => serverOrder({ at: a.createdAt, id: a.id }, { at: b.createdAt, id: b.id }));
}

export function parseOlderCursor(cursor: string | null | undefined): HistoryCursor | null {
  if (!cursor) return null;
  try {
    return cursorFrom(JSON.parse(cursor));
  } catch {
    return null;
  }
}

/* ---- Mentions --------------------------------------------------------------------------------
 * The shared parser (`src/protocol/mention-address.ts`) says who a body names, and the shared
 * `mentionTargets` (`src/protocol/mention-targets.ts`, the function the site uses) builds the
 * list it reads names against, so a name means the same thing here as in every other client.
 * This file only joins the two to the wire.
 * --------------------------------------------------------------------------------------------- */

/**
 * The parser calls a human `person`; the wire and the stored rows call one `user`. These two
 * functions are the only place either becomes the other.
 */
export function wireMentions(entities: readonly MentionEntity[]): WireMention[] {
  return entities.map((entity) => ({ kind: entity.kind === "agent" ? "agent" : "user", id: entity.id.toLowerCase() }));
}

export function mentionEntity(mention: { readonly kind: "user" | "agent"; readonly id: string }): MentionEntity {
  return { kind: mention.kind === "agent" ? "agent" : "person", id: mention.id };
}

/** The people and agents a message in this workspace can name. Two that share a name get a label each. */
export function workspaceMentionTargets(
  members: ReadonlyArray<{ readonly userId: string; readonly displayName: string }>,
  agents: ReadonlyArray<{ readonly principalId: string; readonly name: string }>,
): MentionTarget[] {
  return rosterMentionTargets(
    agents.map((agent) => ({ principalId: agent.principalId, name: agent.name })),
    members.map((member) => ({ userId: member.userId, name: member.displayName })),
  );
}

/**
 * The people and agents a message's body may be marked for: the rows the sender wrote
 * (`source: "author"`), as tag targets. Rows the server added, for the channel's lead or the
 * agents already in a thread, have no word in the body and are left out.
 */
export function authoredMentionTargets(
  mentions: ReadonlyArray<{ readonly kind: "user" | "agent"; readonly id: string; readonly source: string }> | undefined,
  targets: readonly MentionTarget[],
): MentionTarget[] {
  const authored = (mentions ?? []).filter((mention) => mention.source === "author").map(mentionEntity);
  if (authored.length === 0) return [];
  const keys = new Set(authored.map((entity) => `${entity.kind}:${entity.id.toLowerCase()}`));
  return targets.filter((target) => keys.has(`${target.entity.kind}:${target.entity.id.toLowerCase()}`));
}

export type MentionOutcome =
  | { readonly ok: true; readonly mentions: WireMention[] }
  | { readonly ok: false; readonly reason: string };

const quoted = (names: readonly string[]): string => names.map((name) => `@${name}`).join(", ");

/**
 * The mention list for a body, or why it cannot be sent as written. A tag is never dropped in
 * silence: a shared name, a ninth mention, or a list of people that did not load (`targets`
 * null) each stop the send with a sentence, because the message would otherwise go out naming
 * nobody and wake the channel's lead agent in their place.
 */
export function mentionsForBody(body: string, targets: readonly MentionTarget[] | null): MentionOutcome {
  if (!bodyMayMention(body)) return { ok: true, mentions: [] };
  if (targets === null) {
    return { ok: false, reason: "People and agents did not load, so a mention cannot be sent yet." };
  }
  const address = addressFromBody(body, targets);
  if (address.ambiguous.length > 0) {
    return {
      ok: false,
      reason: `More than one here is named ${quoted(address.ambiguous)}. Pick one from the list.`,
    };
  }
  if (address.overflow.length > 0) {
    return { ok: false, reason: `A message mentions at most ${MENTION_MAX_RECIPIENTS}. Remove ${quoted(address.overflow)}.` };
  }
  return { ok: true, mentions: wireMentions(address.recipients) };
}

/** Raised before anything is sent, with a sentence the composer shows. The text stays in the field. */
export class ChatSendRefusedError extends Error {
  override readonly name = "ChatSendRefusedError";
}

export type PostPlace =
  /** A channel, #general included. Public: everyone in the channel can read it. */
  | { readonly kind: "channel"; readonly conversationId: string }
  /** A direct message or a group. */
  | { readonly kind: "conversation"; readonly conversationId: string };

/**
 * The `post_signal` command. The server accepts an exact key set, so every key here is
 * deliberate:
 *
 * - `to_user_id` and `about` are required and null; `to_agent_principal_id` and `in_reply_to`
 *   come as a pair.
 * - A public message always carries `mentions`, empty when nobody is tagged: the key is what
 *   says "public". A direct message never carries it.
 * - A thread reply names its root with `thread_root_id`. In a channel the root places the reply,
 *   so no `conversation_id` goes with it; in a direct message both are sent.
 */
export function postSignalCommand(input: {
  readonly body: string;
  readonly signalKind?: "note" | "ask";
  readonly place: PostPlace;
  readonly threadRootId?: string | null;
  /** Who the body names, for a channel. A direct message never carries a list. */
  readonly mentions?: readonly WireMention[];
}): Record<string, unknown> {
  const thread = input.threadRootId ? { thread_root_id: input.threadRootId } : {};
  const mentions = (input.mentions ?? []).map((mention) => ({ kind: mention.kind, id: mention.id }));
  return {
    kind: "post_signal",
    signal_kind: input.signalKind ?? "note",
    body: input.body,
    to_user_id: null,
    to_agent_principal_id: null,
    in_reply_to: null,
    about: null,
    ...(input.place.kind === "channel"
      ? { mentions, ...(input.threadRootId ? thread : { conversation_id: input.place.conversationId }) }
      : { conversation_id: input.place.conversationId, ...thread }),
  };
}

const record = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
const text = (value: unknown, fallback = ""): string => (typeof value === "string" && value.length > 0 ? value : fallback);
const textOrNull = (value: unknown): string | null => (typeof value === "string" && value.length > 0 ? value : null);
const count = (value: unknown): number => (typeof value === "number" && Number.isFinite(value) ? value : 0);
const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

const CHANNEL_KINDS = new Set(["general", "public_channel", "private_channel"]);

/**
 * The person has read a place through one of its messages. One command for every kind: the
 * server moves the channel cursor for a channel and the conversation cursor for a direct message.
 */
export function markReadCommand(conversationId: string, throughSignalId: string): Record<string, unknown> {
  return {
    kind: "conversation_mark_read",
    conversation_id: conversationId.toLowerCase(),
    through_signal_id: throughSignalId.toLowerCase(),
  };
}

/**
 * The `conversations` read returns every kind in one list: #general, channels, direct messages
 * and groups. A channel's conversation id is its channel id; #general has its own id and no
 * channel id. People who left and archived or unjoined channels are left out.
 */
export function splitConversations(
  rows: readonly unknown[],
  viewerUserId: string,
): { channels: ChannelRecord[]; conversations: ConversationRecord[] } {
  const channels: ChannelRecord[] = [];
  const conversations: ConversationRecord[] = [];
  for (const raw of rows) {
    const row = record(raw);
    const conversationId = text(row.conversation_id);
    const kind = text(row.kind);
    if (!conversationId) continue;
    if (CHANNEL_KINDS.has(kind)) {
      if (row.joined === false || textOrNull(row.archived_at) !== null) continue;
      const slug = text(row.slug, "general");
      channels.push({
        channelId: conversationId,
        conversationId,
        name: slug,
        slug,
        isGeneral: kind === "general",
        isPrivate: kind === "private_channel",
        unreadCount: count(row.unread_count),
        archivedAt: null,
      });
    } else if (kind === "dm" || kind === "group_dm") {
      const others = list(row.members)
        .map(record)
        .filter((member) => textOrNull(member.left_at) === null)
        .filter((member) => !(member.kind === "user" && member.id === viewerUserId))
        .map((member) => text(member.name, member.kind === "agent" ? "Agent" : "Member"));
      conversations.push({
        conversationId,
        kind,
        title: others.join(", ") || "You",
        participantNames: others,
        unreadCount: count(row.unread_count),
        lastActivityAt: textOrNull(row.last_message_at),
      });
    }
  }
  channels.sort((a, b) => Number(b.isGeneral) - Number(a.isGeneral) || a.slug.localeCompare(b.slug));
  conversations.sort((a, b) => (b.lastActivityAt ?? "").localeCompare(a.lastActivityAt ?? ""));
  return { channels, conversations };
}

/**
 * One history row, or the `signal` of an accepted post: the two have the same fields. A row
 * carries no display name and no reply count; the name comes from the people and agents already
 * loaded, and the count from the replies loaded with it (see `withReplyCounts`).
 */
export function signalFromRow(
  raw: unknown,
  context: {
    readonly workspaceId: string;
    readonly place: PostPlace;
    readonly nameOf: (kind: "user" | "agent", id: string) => string;
  },
): SignalRecord | null {
  const row = record(raw);
  const id = text(row.id);
  const from = text(row.from);
  if (!id || !from) return null;
  const authorKind = row.from_kind === "agent" ? "agent" : "user";
  const mentions: SignalMention[] = list(row.mentions)
    .map(record)
    .filter((m) => (m.kind === "user" || m.kind === "agent") && typeof m.id === "string")
    .map((m) => ({ kind: m.kind as "user" | "agent", id: m.id as string, source: text(m.source, "author") }));
  return {
    id,
    workspaceId: text(row.workspace_id, context.workspaceId),
    channelId: context.place.kind === "channel" ? context.place.conversationId : null,
    conversationId: context.place.kind === "conversation" ? context.place.conversationId : null,
    parentSignalId: textOrNull(row.thread_root_id),
    kind: text(row.kind, "note"),
    body: text(row.body),
    author: { kind: authorKind, id: from, displayName: context.nameOf(authorKind, from) },
    createdAt: text(row.created_at),
    replyCount: 0,
    attachmentFileIds: list(row.attachments)
      .map((attachment) => record(attachment).file_id)
      .filter((fileId): fileId is string => typeof fileId === "string"),
    mentions,
  };
}

/** The server sends no reply count; a root's count is the replies loaded for it. */
export function withReplyCounts(signals: readonly SignalRecord[]): SignalRecord[] {
  const replies = new Map<string, number>();
  for (const signal of signals) {
    if (signal.parentSignalId) replies.set(signal.parentSignalId, (replies.get(signal.parentSignalId) ?? 0) + 1);
  }
  return signals.map((signal) => {
    const replyCount = signal.parentSignalId ? 0 : (replies.get(signal.id) ?? 0);
    return signal.replyCount === replyCount ? signal : { ...signal, replyCount };
  });
}

/** Rows by id, first occurrence wins, in the order given. */
export function mergeSignals(...pages: ReadonlyArray<readonly SignalRecord[]>): SignalRecord[] {
  const seen = new Set<string>();
  const merged: SignalRecord[] = [];
  for (const page of pages) {
    for (const signal of page) {
      if (seen.has(signal.id)) continue;
      seen.add(signal.id);
      merged.push(signal);
    }
  }
  return merged;
}

/** A channel name as the slug `channel_create` takes: lower case, hyphens for runs of anything else. */
export function channelSlugFrom(name: string): string {
  return name
    .trim()
    .toLowerCase()
    .replace(/^#+/, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}
