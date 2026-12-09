import { ArrowDownIcon, ArrowLeftIcon, XIcon } from "lucide-react";
import { Fragment, useLayoutEffect, useRef, useState } from "react";
import type {
  ChannelRecord,
  SignalReactionActor,
  SignalRecord,
  WorkspaceFileRecord,
} from "../../../../packages/contracts/src/index.ts";
import type {
  AgentStatusIndicator,
  ComposerDraftScope,
  ComposerDraftStore,
} from "../../../../packages/runtime/src/index.ts";
import { Button, DetailPane, TimelineSystemDivider, createUpwardScrollDetector } from "../kit/index.ts";
import { Composer, type ComposerSendOptions } from "./Composer.tsx";
import type { MentionCandidate } from "./mention-query.ts";
import type { LoadAttachmentBlob } from "./MessageAttachments.tsx";
import type { ToggleReactionHandler } from "./MessageReactions.tsx";
import { MessageRow } from "./MessageRow.tsx";
import type { MarkdownContext } from "./Markdown.tsx";
import { FEED_MIN_WIDTH, THREAD_MAX_WIDTH, THREAD_MIN_WIDTH, THREAD_WIDTH_KEY, THREAD_WIDTH_STEP } from "./thread-width.ts";
import { firstIncomingUnreadId, jumpPillKind } from "./timeline-model.ts";

const THREAD_END_SLACK = 48;

export interface ThreadPanelProps {
  readonly root: SignalRecord;
  readonly replies: readonly SignalRecord[];
  /** `"thread"` for public/DM threads (`thread_root_id`); `"private-reply"` for directed channel replies (`in_reply_to`). */
  readonly mode?: "thread" | "private-reply";
  readonly context: MarkdownContext;
  /** Channel name when replying inside a channel thread; omitted in direct messages. */
  readonly channelName?: string;
  /** Prefix scoping unsent drafts and staged files when `draftStore` is omitted. */
  readonly draftPrefix?: string;
  /** Persistent per-account/workspace/surface draft store. */
  readonly draftStore?: ComposerDraftStore;
  /** Account + workspace scope for thread reply drafts (`surfaceKey` becomes `thread:<root.id>`). */
  readonly draftScopeBase?: Omit<ComposerDraftScope, "surfaceKey"> | null;
  /** Signed-in viewer user id, so the viewer's own replies follow cleanly without an unread divider. */
  readonly viewerUserId?: string | null;
  /** True in unarchived open, private, and #general channels; false in DMs and archived channels. */
  readonly attachmentsEnabled?: boolean;
  /** Shown if the person drops or pastes files where attachments are not allowed. */
  readonly attachmentsDisabledReason?: string;
  /** Committed files eligible for attachment in this channel (exact channel + workspace base). */
  readonly attachableFiles?: readonly WorkspaceFileRecord[];
  readonly channels?: readonly ChannelRecord[];
  readonly onOpenTopic: (topic: string) => void;
  readonly onClose: () => void;
  readonly onReply: (body: string, broadcastToChannel?: boolean, options?: ComposerSendOptions) => Promise<void>;
  /** Loads attachment bytes for inline raster previews and safe file downloads. */
  readonly onLoadAttachment?: LoadAttachmentBlob;
  /** Resolves a display name for a reaction actor (member or agent). */
  readonly reactionActorName?: (actor: SignalReactionActor) => string;
  /** Toggles one emoji reaction on the thread root or a reply. */
  readonly onToggleReaction?: ToggleReactionHandler;
  /** Resolves live status for agent message authors and mention candidates. */
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  /** Returns a click handler opening an agent's active live thread (or DM), or null if unavailable. */
  readonly agentStatusActionFor?: (principalId: string) => (() => void) | null;
  /** Who a reply can mention. Omitted in a direct message. */
  readonly people?: readonly MentionCandidate[];
}

/**
 * One thread: its root, its replies, and a reply composer. A rail on desktop, the whole stage on a phone.
 * On desktop its left edge drags (upstream's resize drag) or steps with the arrow keys to make it
 * wider; the width is kept for the next thread and the next visit, and a double-click puts it back.
 */
export function ThreadPanel({
  root,
  replies,
  mode = "thread",
  context,
  channelName,
  draftPrefix,
  draftStore,
  draftScopeBase = null,
  viewerUserId = null,
  attachmentsEnabled = false,
  attachmentsDisabledReason,
  attachableFiles = [],
  channels = [],
  onOpenTopic,
  onClose,
  onReply,
  onLoadAttachment,
  reactionActorName,
  onToggleReaction,
  agentStatusFor,
  agentStatusActionFor,
  people,
}: ThreadPanelProps) {
  const scrollerRef = useRef<HTMLDivElement>(null);
  const jumpButtonRef = useRef<HTMLButtonElement>(null);
  const followingRef = useRef(true);
  const detectorRef = useRef<ReturnType<typeof createUpwardScrollDetector> | null>(null);
  const seenNewestRef = useRef<string | null>(null);
  const scrolledAwayRef = useRef(false);
  const [scrolledAway, setScrolledAway] = useState(false);
  const [newBelow, setNewBelow] = useState(false);
  const [unreadDividerId, setUnreadDividerId] = useState<string | null>(null);
  const [broadcastToChannel, setBroadcastToChannel] = useState(false);

  const syncScrolledAway = (scroller: HTMLDivElement) => {
    const distance = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
    const away = jumpPillKind({ distanceFromBottom: distance, hasNewBelow: false }) === "jump";
    if (away !== scrolledAwayRef.current) {
      scrolledAwayRef.current = away;
      setScrolledAway(away);
    }
  };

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
    if (restoreFocus) {
      scroller.focus({ preventScroll: true });
    }
  };

  const newestReply = replies.at(-1) ?? null;
  const newestId = newestReply?.id ?? root.id;

  useLayoutEffect(() => {
    const scroller = scrollerRef.current;
    if (!scroller) return;
    const prevNewest = seenNewestRef.current;
    if (prevNewest === null) {
      scroller.scrollTop = scroller.scrollHeight;
      followingRef.current = true;
      detectorRef.current = createUpwardScrollDetector({ top: scroller.scrollTop, height: scroller.scrollHeight });
      syncScrolledAway(scroller);
    } else if (newestId !== prevNewest) {
      const newestIsViewer =
        newestReply !== null &&
        newestReply.author.kind === "user" &&
        viewerUserId !== null &&
        newestReply.author.id === viewerUserId;
      if (newestIsViewer) {
        scroller.scrollTop = scroller.scrollHeight;
        followingRef.current = true;
        setNewBelow(false);
        if (unreadDividerId !== null) setUnreadDividerId(null);
        syncScrolledAway(scroller);
      } else if (followingRef.current) {
        scroller.scrollTop = scroller.scrollHeight;
        syncScrolledAway(scroller);
      } else {
        setNewBelow(true);
        if (unreadDividerId === null) {
          const incomingId = firstIncomingUnreadId({
            prevNewestId: prevNewest,
            visibleSignals: [root, ...replies],
            viewerUserId,
          });
          if (incomingId !== null) setUnreadDividerId(incomingId);
        }
        syncScrolledAway(scroller);
      }
    }
    seenNewestRef.current = newestId;
  }, [newestId]);

  const onScroll = () => {
    const scroller = scrollerRef.current;
    if (!scroller) return;
    const distanceFromBottom = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
    const atEnd = distanceFromBottom < THREAD_END_SLACK;
    const scrolledUp = detectorRef.current?.({ top: scroller.scrollTop, height: scroller.scrollHeight }) ?? false;
    if (atEnd) {
      followingRef.current = true;
      if (newBelow) setNewBelow(false);
    } else if (scrolledUp) {
      followingRef.current = false;
    }
    syncScrolledAway(scroller);
  };

  const isPrivateReply = mode === "private-reply";
  const draftScope: ComposerDraftScope | null = draftScopeBase
    ? { ...draftScopeBase, surfaceKey: `${isPrivateReply ? "reply" : "thread"}:${root.id}` }
    : null;
  const pill = newBelow ? "new" : scrolledAway ? "jump" : null;

  return (
    <DetailPane
      slot="thread-panel"
      resizeSlot="thread-resize"
      storageKey={THREAD_WIDTH_KEY}
      aria-label={isPrivateReply ? "Reply" : "Thread"}
      resizeLabel={isPrivateReply ? "Resize reply" : "Resize thread"}
      defaultWidth={THREAD_MIN_WIDTH}
      minWidth={THREAD_MIN_WIDTH}
      maxWidth={THREAD_MAX_WIDTH}
      siblingMinWidth={FEED_MIN_WIDTH}
      step={THREAD_WIDTH_STEP}
      mobileMode="overlay"
    >
      <header className="flex h-header shrink-0 items-center gap-1.5 border-hairline border-b pr-2 pl-2 min-[900px]:pl-pad-panel">
        <Button tone="quiet" size="sm" iconOnly aria-label="Back to messages" onClick={onClose} className="min-[900px]:hidden">
          <ArrowLeftIcon />
        </Button>
        <h3 className="flex-1 font-semibold text-ink text-lg tracking-tight min-[900px]:text-sm">
          {isPrivateReply ? "Reply" : "Thread"}
        </h3>
        <Button tone="quiet" size="sm" iconOnly aria-label={isPrivateReply ? "Close reply" : "Close thread"} onClick={onClose} className="max-[899px]:hidden">
          <XIcon />
        </Button>
      </header>
      <div className="relative flex min-h-0 flex-1 flex-col">
        <div
          ref={scrollerRef}
          tabIndex={-1}
          onScroll={onScroll}
          data-slot="thread-scroller"
          className="flex min-h-0 flex-1 flex-col overflow-y-auto px-2 py-3 outline-none [overflow-anchor:none]"
        >
          <MessageRow
            dense
            signal={root}
            context={context}
            onOpenTopic={onOpenTopic}
            viewerUserId={viewerUserId}
            {...(reactionActorName ? { reactionActorName } : {})}
            {...(onToggleReaction ? { onToggleReaction } : {})}
            agentStatus={root.author.kind === "agent" ? (agentStatusFor?.(root.author.id) ?? null) : null}
            onOpenAgentStatus={root.author.kind === "agent" ? (agentStatusActionFor?.(root.author.id) ?? null) : null}
            {...(onLoadAttachment ? { onLoadAttachment } : {})}
          />
          <div data-slot="day-divider" className="px-3">
            <TimelineSystemDivider label={replies.length === 1 ? "1 reply" : `${replies.length} replies`} />
          </div>
          {replies.map((reply) => (
            <Fragment key={reply.id}>
              {unreadDividerId === reply.id ? (
                <div role="separator" aria-label="Unread replies" data-slot="unread-divider" className="px-3">
                  <span data-slot="unread-divider-line" aria-hidden="true" />
                  <span data-slot="unread-divider-label">New</span>
                  <span data-slot="unread-divider-line" aria-hidden="true" />
                </div>
              ) : null}
              <MessageRow
                dense
                signal={reply}
                context={context}
                onOpenTopic={onOpenTopic}
                viewerUserId={viewerUserId}
                {...(reactionActorName ? { reactionActorName } : {})}
                {...(onToggleReaction ? { onToggleReaction } : {})}
                agentStatus={reply.author.kind === "agent" ? (agentStatusFor?.(reply.author.id) ?? null) : null}
                onOpenAgentStatus={reply.author.kind === "agent" ? (agentStatusActionFor?.(reply.author.id) ?? null) : null}
                {...(onLoadAttachment ? { onLoadAttachment } : {})}
              />
            </Fragment>
          ))}
        </div>
        {pill ? (
          <div className="pointer-events-none absolute inset-x-0 bottom-3 flex justify-center px-3">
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
              {pill === "new" ? "New replies" : "Jump to newest"}
            </Button>
          </div>
        ) : null}
      </div>
      <Composer
        compact
        label={isPrivateReply ? `Reply to ${root.author.displayName}` : "Reply in thread"}
        draftKey={`${draftPrefix ? `${draftPrefix}:` : ""}${isPrivateReply ? "reply" : "thread"}:${root.id}`}
        attemptFingerprint={isPrivateReply ? "private-reply" : `thread:${broadcastToChannel ? "broadcast" : "quiet"}`}
        {...(draftStore ? { draftStore } : {})}
        draftScope={draftScope}
        attachmentsEnabled={!isPrivateReply && attachmentsEnabled}
        {...(isPrivateReply
          ? { attachmentsDisabledReason: "Attachments aren't available on private replies." }
          : attachmentsDisabledReason
            ? { attachmentsDisabledReason }
            : {})}
        attachableFiles={isPrivateReply ? [] : attachableFiles}
        brainTopics={context.brainTopics}
        channels={channels}
        {...(agentStatusFor ? { agentStatusFor } : {})}
        onSend={async (body, options) => {
          const alsoSend = !isPrivateReply && Boolean(channelName) && broadcastToChannel;
          await onReply(body, alsoSend, options);
          if (alsoSend) setBroadcastToChannel(false);
        }}
        {...(!isPrivateReply && people ? { people } : {})}
      />
      {channelName && !isPrivateReply ? (
        <label data-slot="thread-broadcast">
          <input
            type="checkbox"
            checked={broadcastToChannel}
            onChange={(event) => setBroadcastToChannel(event.currentTarget.checked)}
          />
          <span data-slot="broadcast-mark" aria-hidden="true" />
          <span className="min-w-0 truncate">Also send to #{channelName}</span>
        </label>
      ) : null}
    </DetailPane>
  );
}
