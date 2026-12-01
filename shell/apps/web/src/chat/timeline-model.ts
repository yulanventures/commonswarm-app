/**
 * What the timeline shows, worked out from the flat signal list.
 * Pure, so the grouping rules are testable without a browser.
 */
import type { SignalRecord } from "../../../../packages/contracts/src/index.ts";

/** Messages from one author this close together read as one run and share a header. */
export const RUN_WINDOW_MS = 5 * 60_000;

export type TimelineItem =
  | { readonly type: "day"; readonly key: string; readonly at: Date }
  | {
      readonly type: "message";
      readonly key: string;
      readonly signal: SignalRecord;
      /** Continues the run above: no avatar, name or time. */
      readonly compact: boolean;
      /** Replies already loaded for this root, oldest first. */
      readonly replies: readonly SignalRecord[];
    };

const dayKey = (at: Date) => `${at.getFullYear()}-${at.getMonth()}-${at.getDate()}`;

export function buildTimeline(signals: readonly SignalRecord[]): TimelineItem[] {
  const replies = new Map<string, SignalRecord[]>();
  for (const signal of signals) {
    if (signal.parentSignalId === null) continue;
    const list = replies.get(signal.parentSignalId) ?? [];
    list.push(signal);
    replies.set(signal.parentSignalId, list);
  }

  const items: TimelineItem[] = [];
  let previous: SignalRecord | null = null;
  let previousDay = "";
  for (const signal of signals) {
    if (signal.parentSignalId !== null) continue;
    const at = new Date(signal.createdAt);
    const day = Number.isNaN(at.getTime()) ? "unknown" : dayKey(at);
    if (day !== previousDay) {
      items.push({ type: "day", key: `day-${day}`, at });
      previousDay = day;
      previous = null;
    }
    const compact =
      previous !== null &&
      previous.author.kind === signal.author.kind &&
      previous.author.id === signal.author.id &&
      // A question or a status always gets its own header, and nothing tucks in under a thread.
      signal.kind === "note" &&
      previous.kind === "note" &&
      previous.replyCount === 0 &&
      at.getTime() - new Date(previous.createdAt).getTime() < RUN_WINDOW_MS;
    items.push({ type: "message", key: signal.id, signal, compact, replies: replies.get(signal.id) ?? [] });
    previous = signal;
  }
  return items;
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
