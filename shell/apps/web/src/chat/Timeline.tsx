import { ArrowDownIcon, HashIcon, LockIcon, MessageSquareReplyIcon } from "lucide-react";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { SignalReactionActor, SignalRecord } from "../../../../packages/contracts/src/index.ts";
import {
  findFirstUnreadSignalId,
  signalReplyMode,
  type AgentStatusIndicator,
  type UnreadReadCursor,
} from "../../../../packages/runtime/src/index.ts";
import { Button, TimelineSystemDivider, createUpwardScrollDetector } from "../kit/index.ts";
import { MessageRow } from "./MessageRow.tsx";
import type { LoadAttachmentBlob } from "./MessageAttachments.tsx";
import type { ToggleReactionHandler } from "./MessageReactions.tsx";
import type { MarkdownContext } from "./markdown-pipeline.ts";
import {
  buildTimeline,
  dayLabel,
  firstIncomingUnreadId,
  jumpPillKind,
  newlyRepliedThreadRoots,
} from "./timeline-model.ts";

export interface TimelineProps {
  /** Identity of the place shown. The parent keys this component by it, so each place mounts fresh. */
  readonly placeKey: string;
  /** Account + workspace + place scope for per-session scroll memory (never bleeds across accounts). */
  readonly scrollScopeKey?: string;
  readonly signals: readonly SignalRecord[];
  readonly context: MarkdownContext;
  readonly hasEarlier: boolean;
  readonly onLoadEarlier: () => void;
  readonly onOpenTopic: (topic: string) => void;
  readonly onOpenThread: (signalId: string) => void;
  /** Loads attachment bytes for inline raster previews and safe file downloads. */
  readonly onLoadAttachment?: LoadAttachmentBlob;
  /** Resolves a display name for a reaction actor (member or agent). */
  readonly reactionActorName?: (actor: SignalReactionActor) => string;
  /** Toggles one emoji reaction on a message. */
  readonly onToggleReaction?: ToggleReactionHandler;
  /** Resolves live status for agent message authors. */
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  /** Returns a click handler opening an agent's active live thread (or DM), or null if unavailable. */
  readonly agentStatusActionFor?: (principalId: string) => (() => void) | null;
  /** Currently open thread root id, so replies inside it are not marked unread. */
  readonly activeThreadRootId?: string | null;
  /** Signed-in viewer user id, so the viewer's own messages and replies are never marked unread. */
  readonly viewerUserId?: string | null;
  /** Lowercase principal IDs of workspace agents owned by the viewer, for directed private-reply eligibility. */
  readonly ownedAgentIds?: ReadonlySet<string>;
  /** Authoritative server read cursor captured when opening the place (never fabricated). */
  readonly initialUnreadCursor?: UnreadReadCursor | null;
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

/** Where each scoped place was last left: its offset, or that it was following the end. */
const remembered = new Map<string, { readonly top: number; readonly atEnd: boolean }>();
const END_SLACK = 48;

/** Purge remembered scroll positions for signed-out or removed accounts. */
export function pruneRememberedTimelineScroll(ownedLoginIds: ReadonlySet<string>): void {
  if (ownedLoginIds.size === 0) {
    remembered.clear();
    return;
  }
  for (const key of [...remembered.keys()]) {
    const colon = key.indexOf(":");
    const loginId = colon > 0 ? key.slice(0, colon) : "";
    if (!loginId || !ownedLoginIds.has(loginId)) {
      remembered.delete(key);
    }
  }
}

function visibleSignalsFrom(signals: readonly SignalRecord[]): SignalRecord[] {
  const rootIds = new Set<string>();
  for (const signal of signals) {
    if (signal.parentSignalId === null) rootIds.add(signal.id);
  }
  return signals.filter((signal) => {
    if (signal.parentSignalId === null) return true;
    if (!rootIds.has(signal.parentSignalId)) return true;
    return signal.broadcastToChannel === true;
  });
}

function scrollDividerIntoView(scroller: HTMLDivElement): boolean {
  const divider = scroller.querySelector<HTMLElement>('[data-slot="unread-divider"]');
  if (!divider) return false;
  const dividerTop = divider.getBoundingClientRect().top - scroller.getBoundingClientRect().top + scroller.scrollTop;
  const maxScroll = Math.max(0, scroller.scrollHeight - scroller.clientHeight);
  const target = Math.min(maxScroll, Math.max(0, dividerTop - Math.round(scroller.clientHeight * 0.25)));
  scroller.scrollTop = target;
  return true;
}

export function Timeline({
  placeKey,
  scrollScopeKey,
  signals,
  context,
  hasEarlier,
  onLoadEarlier,
  onOpenTopic,
  onOpenThread,
  onLoadAttachment,
  reactionActorName,
  onToggleReaction,
  agentStatusFor,
  agentStatusActionFor,
  activeThreadRootId = null,
  viewerUserId = null,
  ownedAgentIds,
  initialUnreadCursor = null,
  emptyTitle,
  onAtNewest,
  coverSignal,
}: TimelineProps) {
  const scrollKey = scrollScopeKey ?? placeKey;
  const scrollerRef = useRef<HTMLDivElement>(null);
  const jumpButtonRef = useRef<HTMLButtonElement>(null);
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
  const initialCursorRef = useRef<UnreadReadCursor | null>(initialUnreadCursor);
  // Capture the first non-null server cursor before the initial page loads, never after markActiveRead clears it.
  if (seenRef.current === null && initialCursorRef.current === null && initialUnreadCursor !== null) {
    initialCursorRef.current = initialUnreadCursor;
  }
  /** Retained only when the initial unread boundary sat on an earlier unloaded page (`hasEarlier`). */
  const pendingEarlierCursorRef = useRef<UnreadReadCursor | null>(null);
  /** True when the initial unread divider was latched after mount and needs one layout alignment pass. */
  const pendingUnreadAlignRef = useRef(false);
  /** True when loading an older page revealed the initial unread divider above the viewport. */
  const pendingEarlierDividerRef = useRef(false);

  const visibleSignals = useMemo(() => visibleSignalsFrom(signals), [signals]);
  const [unreadDividerId, setUnreadDividerId] = useState<string | null>(() => {
    if (visibleSignals.length === 0) return null;
    return findFirstUnreadSignalId({
      visibleSignals,
      cursor: initialUnreadCursor,
      viewerUserId,
      hasEarlier,
    });
  });

  const [newBelow, setNewBelow] = useState(false);
  const [scrolledAway, setScrolledAway] = useState(false);
  const scrolledAwayRef = useRef(false);
  const syncScrolledAway = (scroller: HTMLDivElement) => {
    const distance = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
    const away = jumpPillKind({ distanceFromBottom: distance, hasNewBelow: false }) === "jump";
    if (away !== scrolledAwayRef.current) {
      scrolledAwayRef.current = away;
      setScrolledAway(away);
    }
  };

  /** Closed-thread roots that gained a new reply during this stay, oldest unread first. */
  const [unreadThreads, setUnreadThreads] = useState<readonly string[]>([]);
  const seenRepliesRef = useRef<Set<string> | null>(null);
  const trackedBoundsRef = useRef<{ first: string; newest: string }>({ first: "", newest: "" });
  const items = useMemo(
    () => buildTimeline(signals, { firstUnreadSignalId: unreadDividerId }),
    [signals, unreadDividerId],
  );
  const loadedRootIds = useMemo(() => {
    const ids = new Set<string>();
    for (const signal of signals) if (signal.parentSignalId === null) ids.add(signal.id);
    return ids;
  }, [signals]);
  const visibleUnreadThreads = useMemo(
    () => unreadThreads.filter((id) => id !== activeThreadRootId && loadedRootIds.has(id)),
    [unreadThreads, activeThreadRootId, loadedRootIds],
  );
  const unreadThreadSet = useMemo(() => new Set(visibleUnreadThreads), [visibleUnreadThreads]);
  const latestUnreadThreadId = visibleUnreadThreads.at(-1) ?? null;

  // Visible rows in the channel timeline (roots, broadcast replies, and orphan replies).
  const firstRootId = visibleSignals[0]?.id ?? "";
  const newestSignal = visibleSignals.at(-1) ?? null;
  const newestRootId = newestSignal?.id ?? "";

  useEffect(() => {
    if (signals.length === 0) return;
    if (seenRepliesRef.current === null) {
      seenRepliesRef.current = new Set(signals.filter((s) => s.parentSignalId !== null).map((s) => s.id));
      trackedBoundsRef.current = { first: firstRootId, newest: newestRootId };
      return;
    }
    const prev = trackedBoundsRef.current;
    const isOlderPagePrepend = firstRootId !== prev.first && newestRootId === prev.newest;
    const newlyUnread = newlyRepliedThreadRoots({
      seenReplyIds: seenRepliesRef.current,
      signals,
      activeThreadRootId,
      viewerUserId,
      isOlderPagePrepend,
    });
    for (const signal of signals) {
      if (signal.parentSignalId !== null) seenRepliesRef.current.add(signal.id);
    }
    trackedBoundsRef.current = { first: firstRootId, newest: newestRootId };
    if (newlyUnread.length > 0) {
      setUnreadThreads((current) => {
        const next = current.filter((id) => !newlyUnread.includes(id));
        return [...next, ...newlyUnread];
      });
    }
  }, [signals, firstRootId, newestRootId, activeThreadRootId, viewerUserId]);

  useEffect(() => {
    if (!activeThreadRootId) return;
    setUnreadThreads((current) => (current.includes(activeThreadRootId) ? current.filter((id) => id !== activeThreadRootId) : current));
  }, [activeThreadRootId]);

  const toEnd = () => {
    const scroller = scrollerRef.current;
    if (!scroller) return;
    const restoreFocus = document.activeElement === jumpButtonRef.current;
    scroller.scrollTop = scroller.scrollHeight;
    followingRef.current = true;
    setNewBelow(false);
    if (scrolledAwayRef.current) {
      scrolledAwayRef.current = false;
      setScrolledAway(false);
    }
    remembered.set(scrollKey, { top: scroller.scrollTop, atEnd: true });
    reportAtNewest();
    if (restoreFocus) {
      scroller.focus({ preventScroll: true });
    }
  };

  useLayoutEffect(() => {
    const scroller = scrollerRef.current;
    // Nothing to place yet: the place is empty or its messages are still loading.
    if (!scroller || !newestRootId) return;
    const seen = seenRef.current;

    if (seen === null) {
      // First messages for this place: resolve honest initial unread boundary if not already latched.
      const resolvedInitialUnread =
        unreadDividerId ??
        findFirstUnreadSignalId({
          visibleSignals,
          cursor: initialCursorRef.current,
          viewerUserId,
          hasEarlier,
        });
      if (resolvedInitialUnread === null && hasEarlier && initialCursorRef.current && initialCursorRef.current.unreadCount > 0 && initialCursorRef.current.readThroughAt) {
        pendingEarlierCursorRef.current = initialCursorRef.current;
      }

      const last = remembered.get(scrollKey);
      if (last && !last.atEnd) {
        scroller.scrollTop = last.top;
        followingRef.current = false;
        if (resolvedInitialUnread !== null && unreadDividerId === null) {
          setUnreadDividerId(resolvedInitialUnread);
        }
      } else if (resolvedInitialUnread !== null) {
        if (unreadDividerId === null) {
          // Latch the divider and align scroll on the synchronous follow-up layout pass once it is in the DOM.
          pendingUnreadAlignRef.current = true;
          setUnreadDividerId(resolvedInitialUnread);
          seenRef.current = { first: firstRootId, newest: newestRootId, height: scroller.scrollHeight };
          return;
        }
        if (scrollDividerIntoView(scroller)) {
          const atEnd = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < END_SLACK;
          followingRef.current = atEnd;
        } else {
          scroller.scrollTop = scroller.scrollHeight;
          followingRef.current = true;
        }
      } else {
        scroller.scrollTop = scroller.scrollHeight;
        followingRef.current = true;
      }
      detectorRef.current = createUpwardScrollDetector({ top: scroller.scrollTop, height: scroller.scrollHeight });
      syncScrolledAway(scroller);
    } else if (firstRootId !== seen.first && newestRootId === seen.newest) {
      // An older page was added on top: keep the reader on the message they were reading.
      scroller.scrollTop += scroller.scrollHeight - seen.height;
      if (unreadDividerId === null && pendingEarlierCursorRef.current !== null) {
        const found = findFirstUnreadSignalId({
          visibleSignals,
          cursor: pendingEarlierCursorRef.current,
          viewerUserId,
          hasEarlier,
        });
        if (found !== null) {
          pendingEarlierCursorRef.current = null;
          pendingEarlierDividerRef.current = true;
          setUnreadDividerId(found);
        }
      }
      syncScrolledAway(scroller);
    } else if (newestRootId !== seen.newest) {
      const newestIsViewer =
        newestSignal !== null &&
        newestSignal.author.kind === "user" &&
        viewerUserId !== null &&
        newestSignal.author.id === viewerUserId;
      if (newestIsViewer) {
        // The reader just sent a message here: follow it and clear any latched unread boundary.
        scroller.scrollTop = scroller.scrollHeight;
        followingRef.current = true;
        setNewBelow(false);
        if (unreadDividerId !== null) setUnreadDividerId(null);
        pendingEarlierCursorRef.current = null;
        syncScrolledAway(scroller);
      } else if (followingRef.current) {
        scroller.scrollTop = scroller.scrollHeight;
        syncScrolledAway(scroller);
      } else {
        setNewBelow(true);
        if (unreadDividerId === null) {
          const firstLiveUnread = firstIncomingUnreadId({
            prevNewestId: seen.newest,
            visibleSignals,
            viewerUserId,
          });
          if (firstLiveUnread !== null) setUnreadDividerId(firstLiveUnread);
        }
        syncScrolledAway(scroller);
      }
    }
    seenRef.current = { first: firstRootId, newest: newestRootId, height: scroller.scrollHeight };
    if (followingRef.current) reportAtNewest();
  }, [scrollKey, firstRootId, newestRootId]);

  // Keep scroll alignment and cached scrollHeight exact whenever the unread divider mounts or clears.
  useLayoutEffect(() => {
    const scroller = scrollerRef.current;
    if (!scroller) return;
    if (pendingUnreadAlignRef.current && unreadDividerId !== null) {
      pendingUnreadAlignRef.current = false;
      if (scrollDividerIntoView(scroller)) {
        const atEnd = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < END_SLACK;
        followingRef.current = atEnd;
      } else {
        scroller.scrollTop = scroller.scrollHeight;
        followingRef.current = true;
      }
      detectorRef.current = createUpwardScrollDetector({ top: scroller.scrollTop, height: scroller.scrollHeight });
      seenRef.current = { first: firstRootId, newest: newestRootId, height: scroller.scrollHeight };
      syncScrolledAway(scroller);
      if (followingRef.current) reportAtNewest();
      return;
    }
    if (seenRef.current !== null) {
      if (pendingEarlierDividerRef.current) {
        pendingEarlierDividerRef.current = false;
        scroller.scrollTop += scroller.scrollHeight - seenRef.current.height;
      }
      seenRef.current = { ...seenRef.current, height: scroller.scrollHeight };
      syncScrolledAway(scroller);
    }
  }, [unreadDividerId]);

  // Uncovered again while at the end (a thread closed on a phone): what arrived under it is now read.
  useEffect(() => {
    if (followingRef.current && seenRef.current !== null) reportAtNewest();
  }, [coverSignal]);

  // Coming back to the tab while at the end is reading what arrived meanwhile. A report held
  // back by a drawer or a dialog is tried again on the person's next move, once it has closed.
  useEffect(() => {
    let lastMoveCheck = Number.NEGATIVE_INFINITY;
    const shown = () => {
      if (document.visibilityState === "visible" && followingRef.current && seenRef.current !== null) reportAtNewest();
    };
    const acted = () => {
      if (heldRef.current && followingRef.current) {
        lastMoveCheck = Number.NEGATIVE_INFINITY;
        reportAtNewest();
      }
    };
    // Throttle high-frequency pointer moves while an overlay covers the timeline so hit-testing
    // (`getBoundingClientRect` + `elementFromPoint`) does not force layout at 60-120Hz.
    const moved = () => {
      if (!heldRef.current || !followingRef.current) {
        lastMoveCheck = Number.NEGATIVE_INFINITY;
        return;
      }
      const now = performance.now();
      if (now - lastMoveCheck < 150) return;
      lastMoveCheck = now;
      reportAtNewest();
    };
    const immediateMoves = ["pointerdown", "keyup", "focusin"] as const;
    document.addEventListener("visibilitychange", shown);
    document.addEventListener("pointermove", moved, { passive: true });
    for (const move of immediateMoves) document.addEventListener(move, acted, { passive: true });
    return () => {
      document.removeEventListener("visibilitychange", shown);
      document.removeEventListener("pointermove", moved);
      for (const move of immediateMoves) document.removeEventListener(move, acted);
    };
  }, []);

  const onScroll = () => {
    const scroller = scrollerRef.current;
    if (!scroller) return;
    const distanceFromBottom = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
    const atEnd = distanceFromBottom < END_SLACK;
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
    syncScrolledAway(scroller);
    if (seenRef.current !== null) {
      remembered.set(scrollKey, { top: scroller.scrollTop, atEnd });
      if (remembered.size > 100) remembered.delete(remembered.keys().next().value!);
    }
  };

  const pill = newBelow ? "new" : scrolledAway ? "jump" : null;

  return (
    <div ref={rootRef} data-slot="timeline" className="relative flex min-h-0 flex-1 flex-col">
      {/* Anchoring is done by hand above, so the browser's own must not also move the list. */}
      <div
        ref={scrollerRef}
        tabIndex={-1}
        onScroll={onScroll}
        data-slot="timeline-scroller"
        className="flex min-h-0 flex-1 flex-col overflow-y-auto px-3 pb-2 outline-none [overflow-anchor:none]"
      >
        <div aria-hidden="true" className="flex-1" />
        {hasEarlier ? (
          <div className="flex justify-center py-2">
            <Button
              tone="quiet"
              size="sm"
              onClick={() => {
                if (scrollerRef.current && seenRef.current) {
                  seenRef.current = { ...seenRef.current, height: scrollerRef.current.scrollHeight };
                }
                onLoadEarlier();
              }}
            >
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
            ) : item.type === "unread" ? (
              <div key={item.key} role="separator" aria-label="Unread messages" data-slot="unread-divider" className="px-3">
                <span data-slot="unread-divider-line" aria-hidden="true" />
                <span data-slot="unread-divider-label">New</span>
                <span data-slot="unread-divider-line" aria-hidden="true" />
              </div>
            ) : (
              <MessageRow
                key={item.key}
                signal={item.signal}
                compact={item.compact}
                replies={item.replies}
                unreadReplies={!item.threadReplyTo && unreadThreadSet.has(item.signal.id)}
                context={context}
                onOpenTopic={onOpenTopic}
                agentStatus={item.signal.author.kind === "agent" ? (agentStatusFor?.(item.signal.author.id) ?? null) : null}
                onOpenAgentStatus={item.signal.author.kind === "agent" ? (agentStatusActionFor?.(item.signal.author.id) ?? null) : null}
                viewerUserId={viewerUserId}
                {...(reactionActorName ? { reactionActorName } : {})}
                {...(onToggleReaction ? { onToggleReaction } : {})}
                {...(onLoadAttachment ? { onLoadAttachment } : {})}
                {...(item.threadReplyTo
                  ? item.canOpenParentThread
                    ? { onOpenParentThread: onOpenThread }
                    : {}
                  : (() => {
                      const mode = signalReplyMode(item.signal, viewerUserId, ownedAgentIds);
                      return mode !== null ? { onOpenThread, replyMode: mode } : {};
                    })())}
              />
            ),
          )}
        </div>
      </div>

      {pill || latestUnreadThreadId ? (
        <div className="pointer-events-none absolute inset-x-0 bottom-3 px-3 md:px-pad-header">
          <div className="flex w-full max-w-[calc(var(--spacing-message-max)+48px)] items-center justify-center gap-2">
            {pill ? (
              <Button
                ref={jumpButtonRef}
                tone="secondary"
                size="sm"
                data-slot="jump-to-newest"
                data-has-new={pill === "new" ? "" : undefined}
                onClick={toEnd}
                className="pointer-events-auto rounded-pill shadow-popover"
              >
                <ArrowDownIcon />
                {pill === "new" ? "New messages" : "Jump to newest"}
              </Button>
            ) : null}
            {pill !== "new" && latestUnreadThreadId ? (
              <Button
                tone="secondary"
                size="sm"
                data-slot="new-reply-pill"
                onClick={() => onOpenThread(latestUnreadThreadId)}
                className="pointer-events-auto rounded-pill shadow-popover"
              >
                <MessageSquareReplyIcon />
                {visibleUnreadThreads.length === 1 ? "New reply" : `${visibleUnreadThreads.length} new replies`}
              </Button>
            ) : null}
          </div>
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
