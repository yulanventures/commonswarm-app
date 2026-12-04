/**
 * What the timeline shows, worked out from the flat signal list.
 * Pure, so the grouping rules are testable without a browser.
 */
import type { SignalRecord } from "../../../../packages/contracts/src/index.ts";

/** Messages from one author this close together read as one run and share a header. */
export const RUN_WINDOW_MS = 5 * 60_000;

/** Distance from bottom (px) before the calm "Jump to newest" pill appears when scrolled up. */
export const JUMP_PILL_THRESHOLD = 160;

export type TimelineItem =
  | { readonly type: "day"; readonly key: string; readonly at: Date }
  | { readonly type: "unread"; readonly key: string }
  | {
      readonly type: "message";
      readonly key: string;
      readonly signal: SignalRecord;
      /** Continues the run above: no avatar, name or time. */
      readonly compact: boolean;
      /** Replies already loaded for this root, oldest first. */
      readonly replies: readonly SignalRecord[];
      /** Set when this timeline row is a thread reply (broadcast to channel, or root not yet loaded). */
      readonly threadReplyTo?: string;
      /** True when `threadReplyTo` is loaded in this timeline and can be opened directly. */
      readonly canOpenParentThread?: boolean;
    };

const dayKey = (at: Date) => `${at.getFullYear()}-${at.getMonth()}-${at.getDate()}`;

export function buildTimeline(
  signals: readonly SignalRecord[],
  options: { readonly firstUnreadSignalId?: string | null } = {},
): TimelineItem[] {
  const rootIds = new Set<string>();
  const replies = new Map<string, SignalRecord[]>();
  for (const signal of signals) {
    if (signal.parentSignalId === null) rootIds.add(signal.id);
  }
  for (const signal of signals) {
    if (signal.parentSignalId === null || !rootIds.has(signal.parentSignalId)) continue;
    const list = replies.get(signal.parentSignalId) ?? [];
    list.push(signal);
    replies.set(signal.parentSignalId, list);
  }

  const firstUnreadId = options.firstUnreadSignalId ?? null;
  const items: TimelineItem[] = [];
  let previous: { readonly signal: SignalRecord; readonly isThreadReply: boolean } | null = null;
  let previousDay = "";
  for (const signal of signals) {
    const isRoot = signal.parentSignalId === null;
    const isOrphanReply = !isRoot && !rootIds.has(signal.parentSignalId!);
    const isBroadcastReply = !isRoot && signal.broadcastToChannel === true;
    // A normal reply with a loaded root lives in its thread. A broadcast reply also appears in the
    // channel timeline, and a reply whose root is older than the loaded page is shown rather than dropped.
    if (!isRoot && !isOrphanReply && !isBroadcastReply) continue;

    const at = new Date(signal.createdAt);
    const day = Number.isNaN(at.getTime()) ? "unknown" : dayKey(at);
    if (day !== previousDay) {
      items.push({ type: "day", key: `day-${day}`, at });
      previousDay = day;
      previous = null;
    }
    if (firstUnreadId !== null && signal.id === firstUnreadId) {
      items.push({ type: "unread", key: "unread-divider" });
      // The first unread message always starts a fresh author header so it never sits orphaned under the divider.
      previous = null;
    }
    const isThreadReply = !isRoot;
    const compact =
      !isThreadReply &&
      previous !== null &&
      !previous.isThreadReply &&
      previous.signal.author.kind === signal.author.kind &&
      previous.signal.author.id === signal.author.id &&
      // A question or a status always gets its own header, and nothing tucks in under a thread.
      signal.kind === "note" &&
      previous.signal.kind === "note" &&
      previous.signal.replyCount === 0 &&
      at.getTime() - new Date(previous.signal.createdAt).getTime() < RUN_WINDOW_MS;
    items.push({
      type: "message",
      key: signal.id,
      signal,
      compact,
      replies: isRoot ? (replies.get(signal.id) ?? []) : [],
      ...(isThreadReply
        ? {
            threadReplyTo: signal.parentSignalId!,
            canOpenParentThread: rootIds.has(signal.parentSignalId!),
          }
        : {}),
    });
    previous = { signal, isThreadReply };
  }
  return items;
}

/**
 * First newly-arrived message from someone else after `prevNewestId` when appending live messages
 * while the reader is scrolled up. Returns null if only viewer-authored messages arrived or if
 * `prevNewestId` is no longer present.
 */
export function firstIncomingUnreadId(input: {
  readonly prevNewestId: string;
  readonly visibleSignals: readonly SignalRecord[];
  readonly viewerUserId: string | null;
}): string | null {
  const { prevNewestId, visibleSignals, viewerUserId } = input;
  if (!prevNewestId) return null;
  const prevIdx = visibleSignals.findIndex((signal) => signal.id === prevNewestId);
  if (prevIdx < 0) return null;
  for (let i = prevIdx + 1; i < visibleSignals.length; i += 1) {
    const signal = visibleSignals[i]!;
    const isViewer = signal.author.kind === "user" && viewerUserId !== null && signal.author.id === viewerUserId;
    if (!isViewer) return signal.id;
  }
  return null;
}

/** Decide which jump-to-bottom affordance to render: live unread arrivals, calm jump-to-newest, or none. */
export function jumpPillKind(input: {
  readonly distanceFromBottom: number;
  readonly hasNewBelow: boolean;
  readonly threshold?: number;
}): "new" | "jump" | null {
  if (input.hasNewBelow) return "new";
  const threshold = input.threshold ?? JUMP_PILL_THRESHOLD;
  if (Number.isFinite(input.distanceFromBottom) && input.distanceFromBottom >= threshold) {
    return "jump";
  }
  return null;
}

/**
 * Closed-thread roots in the loaded page that gained a newly arrived reply from someone else.
 * Broadcast replies already render directly in the channel timeline, and older-page prepends
 * represent history rather than new activity, so neither triggers an unread thread badge.
 */
export function newlyRepliedThreadRoots(input: {
  readonly seenReplyIds: ReadonlySet<string>;
  readonly signals: readonly SignalRecord[];
  readonly activeThreadRootId: string | null;
  readonly viewerUserId: string | null;
  readonly isOlderPagePrepend: boolean;
}): string[] {
  if (input.isOlderPagePrepend) return [];
  const loadedRootIds = new Set<string>();
  for (const signal of input.signals) {
    if (signal.parentSignalId === null) loadedRootIds.add(signal.id);
  }
  const roots: string[] = [];
  const added = new Set<string>();
  for (const signal of input.signals) {
    const rootId = signal.parentSignalId;
    if (!rootId || input.seenReplyIds.has(signal.id)) continue;
    if (!loadedRootIds.has(rootId)) continue;
    if (signal.broadcastToChannel === true) continue;
    if (rootId === input.activeThreadRootId) continue;
    if (signal.author.kind === "user" && input.viewerUserId && signal.author.id === input.viewerUserId) continue;
    if (!added.has(rootId)) {
      added.add(rootId);
      roots.push(rootId);
    }
  }
  return roots;
}

export function dayLabel(at: Date, now: Date = new Date()): string {
  if (Number.isNaN(at.getTime())) return "Earlier";
  const start = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  const days = Math.round((start(now) - start(at)) / 86_400_000);
  if (days === 0) return "Today";
  if (days === 1) return "Yesterday";
  return new Intl.DateTimeFormat(undefined, {
    weekday: "short",
    month: "short",
    day: "numeric",
    ...(at.getFullYear() === now.getFullYear() ? {} : { year: "numeric" }),
  }).format(at);
}

const CLOCK = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });

export function clockTime(iso: string): string {
  const at = new Date(iso);
  return Number.isNaN(at.getTime()) ? "" : CLOCK.format(at);
}
