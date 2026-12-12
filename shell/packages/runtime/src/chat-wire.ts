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
import {
  CHAT_ATTACHMENT_MAX,
  type ChannelRecord,
  type ConversationRecord,
  type SignalAttachmentRecord,
  type SignalMention,
  type SignalRecord,
} from "../../contracts/src/index.ts";
import { parseChannelLead } from "./channel-access.ts";
import { parseSignalReactions } from "./chat-reactions.ts";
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
    include_reactions: true,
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
  /** Private directed reply (`in_reply_to`) answering a directed channel ask/message. Never carries mentions/conversation_id/broadcast. */
  readonly inReplyToId?: string | null;
  /** Also post a channel thread reply to the channel timeline. Ignored outside channel threads. */
  readonly broadcastToChannel?: boolean;
  /** Who the body names, for a channel. A direct message never carries a list. */
  readonly mentions?: readonly WireMention[];
  /** Committed workspace or channel file refs for channel messages. Never emitted on direct messages. */
  readonly attachments?: ReadonlyArray<{ readonly fileId: string; readonly versionN: number }>;
  /** Privately staged attachment refs promoted atomically under the server channel access fence. */
  readonly stagedAttachments?: ReadonlyArray<{ readonly uploadId: string; readonly sha256: string }>;
}): Record<string, unknown> {
  if (input.inReplyToId) {
    // Private reply to a directed signal: addressed strictly by `in_reply_to` (no mentions, no
    // conversation_id, no thread_root_id, no broadcast_to_channel, and always `signal_kind: "note"`).
    return {
      kind: "post_signal",
      signal_kind: "note",
      body: input.body,
      to_user_id: null,
      to_agent_principal_id: null,
      in_reply_to: input.inReplyToId.toLowerCase(),
      about: null,
    };
  }
  const thread = input.threadRootId ? { thread_root_id: input.threadRootId } : {};
  const broadcast = input.place.kind === "channel" && Boolean(input.threadRootId) && input.broadcastToChannel === true
    ? { broadcast_to_channel: true }
    : {};
  const attachments =
    input.place.kind === "channel" && input.attachments && input.attachments.length > 0
      ? {
          attachments: input.attachments.map((ref) => ({
            file_id: ref.fileId,
            version_n: ref.versionN,
          })),
        }
      : {};
  const stagedAttachments =
    input.place.kind === "channel" && input.stagedAttachments && input.stagedAttachments.length > 0
      ? {
          staged_attachments: input.stagedAttachments.map((ref) => ({
            upload_id: ref.uploadId.toLowerCase(),
            sha256: ref.sha256.toLowerCase(),
          })),
        }
      : {};
  const mentions = (input.mentions ?? []).map((mention) => ({ kind: mention.kind, id: mention.id }));
  return {
    kind: "post_signal",
    signal_kind: input.signalKind ?? "note",
    body: input.body,
    to_user_id: null,
    to_agent_principal_id: null,
    in_reply_to: null,
    about: null,
    ...attachments,
    ...stagedAttachments,
    ...(input.place.kind === "channel"
      ? { mentions, ...(input.threadRootId ? { ...thread, ...broadcast } : { conversation_id: input.place.conversationId }) }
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

/** The person has read a place through its newest message, whichever that is by now. */
export function markReadNowCommand(conversationId: string): Record<string, unknown> {
  return { kind: "conversation_mark_read", conversation_id: conversationId.toLowerCase() };
}

/**
 * The person's own star on a channel. #general has no channel id on the server, so its
 * preference is addressed with `null`.
 */
export function channelStarCommand(
  channel: { readonly channelId: string; readonly isGeneral: boolean },
  starred: boolean,
): Record<string, unknown> {
  return {
    kind: "channel_preference_set",
    channel_id: channel.isGeneral ? null : channel.channelId.toLowerCase(),
    starred,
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
        ...parseChannelLead(row),
        ...(Array.isArray(row.members) && kind !== "general" ? {
          admittedAgentIds: row.members.map(record)
            .filter((member) => member.kind === "agent" && member.left_at == null)
            .map((member) => text(member.id).toLowerCase()).filter(Boolean),
        } : {}),
        unreadCount: count(row.unread_count),
        ...(row.starred === true ? { starred: true } : {}),
        readThroughAt: textOrNull(row.read_through_at),
        readThroughId: textOrNull(row.read_through_id),
        archivedAt: null,
      });
    } else if (kind === "dm" || kind === "group_dm") {
      const otherMembers = list(row.members)
        .map(record)
        .filter((member) => textOrNull(member.left_at) === null)
        .filter((member) => !(member.kind === "user" && member.id === viewerUserId));
      const others = otherMembers.map((member) => text(member.name, member.kind === "agent" ? "Agent" : "Member"));
      const solePeer = otherMembers.length === 1 ? otherMembers[0] : null;
      const soleAgentId = solePeer && solePeer.kind === "agent" ? textOrNull(solePeer.id) : null;
      const soleUserId = solePeer && solePeer.kind === "user" ? textOrNull(solePeer.id) : null;
      const peerAgentId = kind === "dm" ? soleAgentId : null;
      const peerUserId = kind === "dm" ? soleUserId : null;
      const soleActiveAgentId = kind === "group_dm" ? soleAgentId : null;
      conversations.push({
        conversationId,
        kind,
        title: others.join(", ") || "You",
        participantNames: others,
        ...(peerAgentId ? { peerAgentId } : {}),
        ...(peerUserId ? { peerUserId } : {}),
        ...(soleActiveAgentId ? { soleActiveAgentId } : {}),
        unreadCount: count(row.unread_count),
        readThroughAt: textOrNull(row.read_through_at),
        readThroughId: textOrNull(row.read_through_id),
        lastActivityAt: textOrNull(row.last_message_at),
      });
    }
  }
  // #general first, then the person's starred channels, then the rest by name.
  channels.sort(
    (a, b) =>
      Number(b.isGeneral) - Number(a.isGeneral) ||
      Number(b.starred === true) - Number(a.starred === true) ||
      a.slug.localeCompare(b.slug),
  );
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
  const rawAttachments = list(row.attachments).slice(0, CHAT_ATTACHMENT_MAX);
  const parsedAttachments: SignalAttachmentRecord[] = [];
  for (const item of rawAttachments) {
    const a = record(item);
    const fileId = text(a.file_id);
    const versionN = typeof a.version_n === "number" && Number.isSafeInteger(a.version_n) && a.version_n >= 1 ? a.version_n : 0;
    const name = text(a.name);
    const contentType = typeof a.content_type === "string" ? a.content_type : "";
    const sizeBytes = typeof a.size_bytes === "number" && Number.isSafeInteger(a.size_bytes) && a.size_bytes >= 0 ? a.size_bytes : -1;
    if (fileId && versionN >= 1 && name && sizeBytes >= 0) {
      parsedAttachments.push({ fileId, versionN, name, contentType, sizeBytes });
    }
  }
  const reactions = parseSignalReactions(row.reactions);
  const inReplyToId = textOrNull(row.in_reply_to);
  const toUserId = textOrNull(row.to ?? row.to_user_id);
  const toAgentId = textOrNull(row.to_agent ?? row.to_agent_principal_id);
  const directedTo = toUserId
    ? ({ kind: "user", id: toUserId } as const)
    : toAgentId
      ? ({ kind: "agent", id: toAgentId } as const)
      : null;
  const recipients = list(row.recipients)
    .map(record)
    .filter((entry) => (entry.kind === "user" || entry.kind === "agent") && typeof entry.id === "string" && entry.id.length > 0)
    .map((entry) => ({ kind: entry.kind as "user" | "agent", id: entry.id as string }));
  const audience = textOrNull(row.audience);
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
    attachmentFileIds: rawAttachments
      .map((attachment) => record(attachment).file_id)
      .filter((fileId): fileId is string => typeof fileId === "string"),
    ...(parsedAttachments.length > 0 ? { attachments: parsedAttachments } : {}),
    ...(row.broadcast_to_channel === true ? { broadcastToChannel: true } : {}),
    mentions,
    ...(reactions.length > 0 ? { reactions } : {}),
    ...(inReplyToId ? { inReplyToId } : {}),
    ...(directedTo ? { directedTo } : {}),
    ...(recipients.length > 0 ? { recipients } : {}),
    ...(audience ? { audience } : {}),
  };
}

/**
 * True when a channel signal is privately addressed/directed (never a valid public `thread_root_id`).
 * Mirrors `resolveThreadRoot` (`command/index.ts`: `to_user_id IS NULL AND to_agent_principal_id IS NULL
 * AND in_reply_to IS NULL`) and `conversation_signals.audience = 'addressed'`.
 */
export function isDirectedChannelSignal(
  signal: Pick<SignalRecord, "channelId" | "directedTo" | "inReplyToId" | "recipients" | "audience">,
): boolean {
  if (!signal.channelId) return false;
  return (
    Boolean(signal.directedTo) ||
    Boolean(signal.inReplyToId) ||
    signal.audience === "addressed" ||
    (Array.isArray(signal.recipients) && signal.recipients.length > 0)
  );
}

/** True when a signal can legally anchor a `thread_root_id` thread on the server. */
export function canStartThreadOnSignal(
  signal: Pick<SignalRecord, "channelId" | "parentSignalId" | "directedTo" | "inReplyToId" | "recipients" | "audience">,
): boolean {
  if (signal.parentSignalId !== null) return false;
  if (signal.inReplyToId) return false;
  if (isDirectedChannelSignal(signal)) return false;
  return true;
}

/**
 * True when the signed-in viewer can privately answer a directed channel signal using `in_reply_to`.
 * Mirrors `resolveSignalWriteTarget` (`command/index.ts`): target must be an `ask` or `note`
 * addressed to the viewer (or to a workspace agent owned by the viewer).
 */
export function canPrivateReplyToSignal(
  signal: Pick<SignalRecord, "channelId" | "kind" | "directedTo" | "inReplyToId" | "recipients" | "audience">,
  viewerUserId: string | null | undefined,
  ownedAgentIds?: ReadonlySet<string>,
): boolean {
  if (!isDirectedChannelSignal(signal)) return false;
  if (signal.kind !== "ask" && signal.kind !== "note") return false;
  if (!viewerUserId) return false;
  const viewerLower = viewerUserId.toLowerCase();
  const isOwnedAgent = (id: string) => Boolean(ownedAgentIds?.has(id.toLowerCase()));
  if (signal.directedTo) {
    if (signal.directedTo.kind === "user" && signal.directedTo.id.toLowerCase() === viewerLower) return true;
    if (signal.directedTo.kind === "agent" && isOwnedAgent(signal.directedTo.id)) return true;
  }
  if (Array.isArray(signal.recipients)) {
    for (const r of signal.recipients) {
      if (r.kind === "user" && r.id.toLowerCase() === viewerLower) return true;
      if (r.kind === "agent" && isOwnedAgent(r.id)) return true;
    }
  }
  return false;
}

/** Resolves how (or whether) the signed-in viewer can reply to a signal from the timeline. */
export function signalReplyMode(
  signal: Pick<
    SignalRecord,
    "channelId" | "parentSignalId" | "kind" | "directedTo" | "inReplyToId" | "recipients" | "audience"
  >,
  viewerUserId: string | null | undefined,
  ownedAgentIds?: ReadonlySet<string>,
): "thread" | "private-reply" | null {
  if (canStartThreadOnSignal(signal)) return "thread";
  if (canPrivateReplyToSignal(signal, viewerUserId, ownedAgentIds)) return "private-reply";
  return null;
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

/** Server-authoritative read state carried by a channel or conversation summary. */
export interface UnreadReadCursor {
  readonly unreadCount: number;
  readonly readThroughAt?: string | null;
  readonly readThroughId?: string | null;
}

/** Parse ISO-8601 timestamp to Postgres microsecond precision; returns null if malformed. */
function parseTimestampMicros(iso: string): bigint | null {
  const ms = Date.parse(iso.replace(/(\.\d{3})\d+/, "$1"));
  if (Number.isNaN(ms)) return null;
  const fracMatch = /\.(\d+)/.exec(iso);
  const frac = fracMatch ? fracMatch[1]!.padEnd(6, "0").slice(0, 6) : "000000";
  const subMsMicros = Number.parseInt(frac.slice(3, 6), 10);
  return BigInt(ms) * 1000n + BigInt(Number.isNaN(subMsMicros) ? 0 : subMsMicros);
}

/**
 * Resolve the exact first unread visible message in a channel or DM from the server's
 * authoritative read cursor (`read_through_at`, `read_through_id`, `unread_count`), matching
 * `swarm.conversation_summary_json` in Postgres.
 *
 * Honesty invariants (fail closed, never fabricates unread state):
 * - Returns `null` when `unreadCount <= 0` or no valid `readThroughAt` cursor exists.
 * - Viewer-authored messages are never marked unread.
 * - If `hasEarlier` is true and every loaded visible message is already strictly after the read
 *   cursor, returns `null` because the true boundary sits on an earlier unloaded history page.
 */
export function findFirstUnreadSignalId(input: {
  readonly visibleSignals: readonly SignalRecord[];
  readonly cursor: UnreadReadCursor | null | undefined;
  readonly viewerUserId: string | null;
  readonly hasEarlier: boolean;
}): string | null {
  const { visibleSignals, cursor, viewerUserId, hasEarlier } = input;
  if (!cursor || cursor.unreadCount <= 0 || !cursor.readThroughAt) return null;
  const readMicros = parseTimestampMicros(cursor.readThroughAt);
  if (readMicros === null || visibleSignals.length === 0) return null;
  const readIdLower = cursor.readThroughId ? cursor.readThroughId.toLowerCase() : null;

  let sawReadOrOlder = false;
  for (const signal of visibleSignals) {
    const signalIdLower = signal.id.toLowerCase();
    if (readIdLower !== null && signalIdLower === readIdLower) {
      sawReadOrOlder = true;
      continue;
    }
    const signalMicros = parseTimestampMicros(signal.createdAt);
    if (signalMicros === null) continue;
    const isAfterCursor =
      signalMicros > readMicros ||
      (signalMicros === readMicros && readIdLower !== null && signalIdLower > readIdLower);
    if (!isAfterCursor) {
      sawReadOrOlder = true;
      continue;
    }
    const isViewerMessage =
      signal.author.kind === "user" && viewerUserId !== null && signal.author.id === viewerUserId;
    if (isViewerMessage) continue;
    if (hasEarlier && !sawReadOrOlder) {
      return null;
    }
    return signal.id;
  }
  return null;
}
