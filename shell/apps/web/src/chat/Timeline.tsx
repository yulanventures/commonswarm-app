import { ArrowDownIcon, HashIcon, LockIcon } from "lucide-react";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { SignalRecord } from "../../../../packages/contracts/src/index.ts";
import { Button, TimelineSystemDivider, createUpwardScrollDetector } from "../kit/index.ts";
import { MessageRow } from "./MessageRow.tsx";
import type { MarkdownContext } from "./markdown-pipeline.ts";
import { buildTimeline, dayLabel } from "./timeline-model.ts";

export interface TimelineProps {
  /** Identity of the place shown. The parent keys this component by it, so each place mounts fresh. */
  readonly placeKey: string;
  readonly signals: readonly SignalRecord[];
  readonly context: MarkdownContext;
  readonly hasEarlier: boolean;
  readonly onLoadEarlier: () => void;
  readonly onOpenTopic: (topic: string) => void;
  readonly onOpenThread: (signalId: string) => void;
  /** Shown when the place has no messages. */
  readonly emptyTitle: ReactNode;
  /**
   * The reader is at the newest message: on opening at the end, when a new message is followed,
   * on coming back to the end, and when the tab is shown again while there. Not called while the
   * reader is further up with newer messages below.
   */
  readonly onAtNewest?: () => void;
  /** Changes when something that can lie over the timeline opens or closes (a thread), so it can report once uncovered. */
  readonly coverSignal?: unknown;
}

/** Where each place was last left: its offset, or that it was following the end. */
const remembered = new Map<string, { readonly top: number; readonly atEnd: boolean }>();
const END_SLACK = 48;

export function Timeline({ placeKey, signals, context, hasEarlier, onLoadEarlier, onOpenTopic, onOpenThread, emptyTitle, onAtNewest, coverSignal }: TimelineProps) {
  const scrollerRef = useRef<HTMLDivElement>(null);
  const followingRef = useRef(true);
  const atNewestRef = useRef(onAtNewest);
  atNewestRef.current = onAtNewest;
  const rootRef = useRef<HTMLDivElement>(null);
  /** A report held back because something was drawn over the timeline. */
  const heldRef = useRef(false);
  /**
   * Whether the timeline is what the person sees where it sits. A thread laid over it on a
   * phone, the navigation drawer, a dialog and the palette all make it not: the browser is asked
   * what is on top at the timeline's centre, so no overlay has to be known here by name.
   */
  const isShown = () => {
    const root = rootRef.current;
    if (!root) return false;
    const box = root.getBoundingClientRect();
    if (box.width === 0 || box.height === 0) return false;
    const onTop = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
    return onTop !== null && root.contains(onTop);
  };
  /** Say the reader is at the newest message. Covered is not read: the report is held until it shows again. */
  const reportAtNewest = () => {
    if (!isShown()) {
      heldRef.current = true;
      return;
    }
    heldRef.current = false;
    atNewestRef.current?.();
  };
  const detectorRef = useRef<ReturnType<typeof createUpwardScrollDetector> | null>(null);
  /** What the list looked like after the last layout, to tell an older page from a new message. */
  const seenRef = useRef<{ readonly first: string; readonly newest: string; readonly height: number } | null>(null);
  const [newBelow, setNewBelow] = useState(false);
  const items = useMemo(() => buildTimeline(signals), [signals]);

  // Replies live in the thread, so only root messages count as "new in this place".
  let firstRootId = "";
  let newestRootId = "";
  for (const item of items) {
    if (item.type !== "message") continue;
    if (!firstRootId) firstRootId = item.key;
    newestRootId = item.key;
  }

  const toEnd = () => {
    const scroller = scrollerRef.current;
    if (!scroller) return;
    scroller.scrollTop = scroller.scrollHeight;
    followingRef.current = true;
    setNewBelow(false);
    reportAtNewest();
  };

  useLayoutEffect(() => {
    const scroller = scrollerRef.current;
    // Nothing to place yet: the place is empty or its messages are still loading.
    if (!scroller || !newestRootId) return;
    const seen = seenRef.current;

    if (seen === null) {
      // First messages for this place: back to where it was left, or to its newest message.
      const last = remembered.get(placeKey);
      if (last && !last.atEnd) {
        scroller.scrollTop = last.top;
        followingRef.current = false;
      } else {
        scroller.scrollTop = scroller.scrollHeight;
        followingRef.current = true;
      }
      detectorRef.current = createUpwardScrollDetector({ top: scroller.scrollTop, height: scroller.scrollHeight });
    } else if (firstRootId !== seen.first && newestRootId === seen.newest) {
      // An older page was added on top: keep the reader on the message they were reading.
      scroller.scrollTop += scroller.scrollHeight - seen.height;
    } else if (newestRootId !== seen.newest) {
      // A new message: follow it if the reader is at the end, otherwise say there is one.
      if (followingRef.current) scroller.scrollTop = scroller.scrollHeight;
      else setNewBelow(true);
    }
    seenRef.current = { first: firstRootId, newest: newestRootId, height: scroller.scrollHeight };
    if (followingRef.current) reportAtNewest();
  }, [placeKey, firstRootId, newestRootId]);

  // Uncovered again while at the end (a thread closed on a phone): what arrived under it is now read.
  useEffect(() => {
    if (followingRef.current && seenRef.current !== null) reportAtNewest();
  }, [coverSignal]);

  // Coming back to the tab while at the end is reading what arrived meanwhile. A report held
  // back by a drawer or a dialog is tried again on the person's next move, once it has closed.
  useEffect(() => {
    const shown = () => {
      if (document.visibilityState === "visible" && followingRef.current && seenRef.current !== null) reportAtNewest();
    };
    const acted = () => {
      if (heldRef.current && followingRef.current) reportAtNewest();
    };
    const moves = ["pointerdown", "pointermove", "keyup", "focusin"] as const;
    document.addEventListener("visibilitychange", shown);
    for (const move of moves) document.addEventListener(move, acted, { passive: true });
    return () => {
      document.removeEventListener("visibilitychange", shown);
      for (const move of moves) document.removeEventListener(move, acted);
    };
  }, []);

  const onScroll = () => {
    const scroller = scrollerRef.current;
    if (!scroller) return;
    const atEnd = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < END_SLACK;
    // Upstream's detector separates a person scrolling up from content growing under a fixed offset.
    const scrolledUp = detectorRef.current?.({ top: scroller.scrollTop, height: scroller.scrollHeight }) ?? false;
    if (atEnd) {
      const cameBack = !followingRef.current || newBelow || heldRef.current;
      followingRef.current = true;
      if (newBelow) setNewBelow(false);
      if (cameBack) reportAtNewest();
    } else if (scrolledUp) {
      followingRef.current = false;
    }
    if (seenRef.current !== null) {
      remembered.set(placeKey, { top: scroller.scrollTop, atEnd });
      if (remembered.size > 100) remembered.delete(remembered.keys().next().value!);
    }
  };

  return (
    <div ref={rootRef} data-slot="timeline" className="relative flex min-h-0 flex-1 flex-col">
      {/* Anchoring is done by hand above, so the browser's own must not also move the list. */}
      <div ref={scrollerRef} onScroll={onScroll} data-slot="timeline-scroller" className="flex min-h-0 flex-1 flex-col overflow-y-auto px-3 pb-2 [overflow-anchor:none]">
        <div aria-hidden="true" className="flex-1" />
        {hasEarlier ? (
          <div className="flex justify-center py-2">
            <Button tone="quiet" size="sm" onClick={onLoadEarlier}>
              Earlier messages
            </Button>
          </div>
        ) : null}
        {items.length === 0 ? (
          <h3 data-slot="timeline-empty" className="flex items-center gap-2 px-3 pb-4 font-semibold text-ink text-xl tracking-tighter">
            {emptyTitle}
          </h3>
        ) : null}
        <div role="log" aria-live="polite" aria-relevant="additions" data-slot="timeline-rows" className="flex flex-col md:px-3">
          {items.map((item) =>
            item.type === "day" ? (
              <div key={item.key} data-slot="day-divider" className="px-3">
                <TimelineSystemDivider label={dayLabel(item.at)} />
              </div>
            ) : (
              <MessageRow
                key={item.key}
                signal={item.signal}
                compact={item.compact}
                replies={item.replies}
                context={context}
                onOpenTopic={onOpenTopic}
                onOpenThread={onOpenThread}
              />
            ),
          )}
        </div>
      </div>

      {newBelow ? (
        <div className="pointer-events-none absolute inset-x-0 bottom-3 flex justify-center">
          <Button tone="secondary" size="sm" onClick={toEnd} className="pointer-events-auto rounded-pill shadow-popover">
            <ArrowDownIcon />
            New messages
          </Button>
        </div>
      ) : null}
    </div>
  );
}

/** The glyph and name used for an empty place and the composer's label. */
export function PlaceTitle({ kind, name }: { readonly kind: "channel" | "private" | "dm"; readonly name: string }) {
  const Glyph = kind === "private" ? LockIcon : HashIcon;
  return (
    <>
      {kind === "dm" ? null : <Glyph className="size-5 text-ink-muted" aria-hidden="true" />}
      {name}
    </>
  );
}
