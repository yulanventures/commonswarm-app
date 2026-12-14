import { CheckIcon, CopyIcon, MessageSquareReplyIcon } from "lucide-react";
import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { SignalReactionActor, SignalRecord } from "../../../../packages/contracts/src/index.ts";
import {
  authoredMentionTargets,
  hasViewerReacted,
  type AgentStatusIndicator,
} from "../../../../packages/runtime/src/index.ts";
import { AgentStatusInline, Avatar, Button, StatusPill, Tooltip, TooltipPopup, TooltipTrigger, cn } from "../kit/index.ts";
import { copyTextToClipboard } from "../shell/clipboard.ts";
import { Markdown } from "./Markdown.tsx";
import { MessageAttachments, type LoadAttachmentBlob } from "./MessageAttachments.tsx";
import {
  ActionReactionButton,
  MessageReactionBar,
  type ToggleReactionHandler,
} from "./MessageReactions.tsx";
import type { MarkdownContext, MessageMentions } from "./Markdown.tsx";
import { clockTime } from "./timeline-model.ts";

export interface MessageRowProps {
  readonly signal: SignalRecord;
  /** Continues the run above: no avatar, name or time. */
  readonly compact?: boolean;
  /** Replies already loaded for this message. */
  readonly replies?: readonly SignalRecord[];
  /** True when this root gained a reply while the thread was closed. */
  readonly unreadReplies?: boolean;
  readonly context: MarkdownContext;
  readonly onOpenTopic: (topic: string) => void;
  /** Omitted inside a thread, on a reply row, or on a directed message the viewer cannot reply to. */
  readonly onOpenThread?: (signalId: string) => void;
  /** Distinguishes standard channel/DM threads from private `in_reply_to` replies on directed channel messages. */
  readonly replyMode?: "thread" | "private-reply";
  /** Opens the parent thread for a broadcast reply rendered in the channel timeline. */
  readonly onOpenParentThread?: (signalId: string) => void;
  /** Loads attachment bytes for inline raster previews and safe file downloads. */
  readonly onLoadAttachment?: LoadAttachmentBlob;
  /** Signed-in viewer user id, used to highlight viewer-owned reaction pills. */
  readonly viewerUserId?: string | null;
  /** Resolves a display name for a reaction actor (member or agent). */
  readonly reactionActorName?: (actor: SignalReactionActor) => string;
  /** Toggles one emoji reaction on this message. */
  readonly onToggleReaction?: ToggleReactionHandler;
  /** Live agent status indicator when the message author is an agent. */
  readonly agentStatus?: AgentStatusIndicator | null;
  /** Opens the agent's thread when clicking their live status pill. */
  readonly onOpenAgentStatus?: (() => void) | null;
  /** Narrow column (the thread rail): smaller avatar, more room for text. */
  readonly dense?: boolean;
}

function CopyText({ text }: { readonly text: string }) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timerRef.current), []);
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <Button
            tone="quiet"
            size="xs"
            iconOnly
            aria-label="Copy text"
            onClick={() => {
              void copyTextToClipboard(text).then((ok) => {
                if (!ok) return;
                setCopied(true);
                window.clearTimeout(timerRef.current);
                timerRef.current = window.setTimeout(() => setCopied(false), 1600);
              });
            }}
          />
        }
      >
        {copied ? <CheckIcon /> : <CopyIcon />}
      </TooltipTrigger>
      <TooltipPopup>{copied ? "Copied" : "Copy text"}</TooltipPopup>
    </Tooltip>
  );
}

const EMPTY_MARKDOWN_CONTEXT: MarkdownContext = { brainTopics: [] };

const defaultActorName = (actor: SignalReactionActor) => (actor.kind === "agent" ? "Agent" : "Member");

export const MessageRow = memo(function MessageRow({
  signal,
  compact = false,
  replies = [],
  unreadReplies = false,
  context,
  onOpenTopic,
  onOpenThread,
  replyMode = "thread",
  onOpenParentThread,
  onLoadAttachment,
  viewerUserId = null,
  reactionActorName = defaultActorName,
  onToggleReaction,
  agentStatus = null,
  onOpenAgentStatus = null,
  dense = false,
}: MessageRowProps) {
  const time = clockTime(signal.createdAt);
  const liveAgentStatus = signal.author.kind === "agent" ? agentStatus : null;
  const [openPicker, setOpenPicker] = useState<"actions" | "bar" | null>(null);
  const [reactionError, setReactionError] = useState<string | null>(null);
  const errorTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (errorTimerRef.current !== null) window.clearTimeout(errorTimerRef.current);
    };
  }, []);

  const reactions = signal.reactions ?? [];
  const reactedEmojis = useMemo(() => {
    const mine = new Set<string>();
    for (const group of reactions) {
      if (hasViewerReacted(group, viewerUserId)) mine.add(group.emoji);
    }
    return mine;
  }, [reactions, viewerUserId]);

  const handleToggleReaction = useCallback(
    (emoji: string) => {
      if (!onToggleReaction) return;
      if (errorTimerRef.current !== null) {
        window.clearTimeout(errorTimerRef.current);
        errorTimerRef.current = null;
      }
      setReactionError(null);
      void onToggleReaction(signal.id, emoji).then((result) => {
        if (!mountedRef.current) return;
        if (!result.ok) {
          setReactionError(result.message);
          errorTimerRef.current = window.setTimeout(() => {
            if (mountedRef.current) setReactionError(null);
          }, 6000);
        }
      });
    },
    [onToggleReaction, signal.id],
  );

  // Only the mentions the sender wrote are drawn. The ones the server added (the channel's lead,
  // the agents already in a thread) have no word in the body.
  // A row left over during navigation must not borrow the new channel's roster or Brain links.
  const otherChannel = context.channelId !== undefined &&
    (context.channelId?.toLowerCase() ?? null) !== (signal.channelId?.toLowerCase() ?? null);
  const visibleContext = (context.workspaceId && context.workspaceId !== signal.workspaceId) || otherChannel
    ? EMPTY_MARKDOWN_CONTEXT
    : context;
  const mentions = useMemo<MessageMentions | null>(() => {
    const people = visibleContext.people;
    if (!people) return null;
    const targets = authoredMentionTargets(signal.mentions, people.targets);
    return targets.length > 0 ? { targets, isViewer: people.isViewer } : null;
  }, [signal.mentions, visibleContext.people]);
  const lastReply = replies.at(-1);
  // The server's count can trail a reply just posted here; the loaded replies can trail the server.
  const replyCount = Math.max(signal.replyCount, replies.length);
  const avatar = (
    <Avatar
      id={signal.author.id}
      name={signal.author.displayName}
      size={dense ? "md" : "lg"}
      shape={signal.author.kind === "agent" ? "tile" : "round"}
      status={liveAgentStatus}
      cutout="ground"
    />
  );
  return (
    <article
      data-slot="message"
      data-signal-id={signal.id}
      data-compact={compact || undefined}
      data-kind={signal.kind}
      data-dense={dense || undefined}
      data-picker-open={openPicker === "actions" ? "" : undefined}
      className={cn("group/message relative grid gap-x-3 rounded-panel px-3", dense ? "grid-cols-[28px_minmax(0,1fr)] gap-x-2.5" : "grid-cols-[36px_minmax(0,1fr)]")}
    >
      <div data-slot="message-gutter" className="flex justify-end">
        {compact ? (
          <time dateTime={signal.createdAt} className="pt-[3px] text-3xs text-ink-muted opacity-0 group-hover/message:opacity-100 group-focus-within/message:opacity-100">
            {time.replace(/\s?[AP]M$/i, "")}
          </time>
        ) : liveAgentStatus ? (
          <Tooltip>
            <TooltipTrigger
              render={
                <span
                  data-slot="message-avatar-status"
                  tabIndex={liveAgentStatus.inlineLabel ? undefined : 0}
                  aria-label={liveAgentStatus.inlineLabel ? undefined : `${signal.author.displayName}: ${liveAgentStatus.detail}`}
                  className="inline-flex self-start rounded-panel focus-visible:outline-2 focus-visible:outline-accent focus-visible:outline-offset-2"
                />
              }
            >
              {avatar}
            </TooltipTrigger>
            <TooltipPopup>{liveAgentStatus.detail}</TooltipPopup>
          </Tooltip>
        ) : (
          avatar
        )}
      </div>

      <div className="flex min-w-0 flex-col items-start">
        {compact ? null : (
          <header className="flex min-h-5 flex-wrap items-baseline gap-x-2 gap-y-0.5">
            {signal.author.kind === "agent" && onOpenAgentStatus ? (
              <button type="button" onClick={onOpenAgentStatus} data-open-author-thread=""
                aria-label={`Open ${signal.author.displayName} thread`}
                className="rounded-sm font-semibold text-ink text-sm tracking-tight hover:underline focus-visible:outline-2 focus-visible:outline-accent">
                {signal.author.displayName}
              </button>
            ) : (
              <strong className="font-semibold text-ink text-sm tracking-tight">{signal.author.displayName}</strong>
            )}
            <AgentStatusInline
              status={liveAgentStatus}
              agentName={signal.author.displayName}
              onClick={signal.author.kind === "agent" ? onOpenAgentStatus : null}
            />
            <time dateTime={signal.createdAt} className="text-ink-muted text-xs">
              {time}
            </time>
            {signal.kind === "ask" ? (
              // The record does not say who a question is for, so the label does not claim it is you.
              <StatusPill tone="needs-you" className="self-center">
                Question
              </StatusPill>
            ) : null}
            {signal.kind === "working-on" && liveAgentStatus?.kind !== "working" ? (
              signal.author.kind === "agent" && onOpenAgentStatus ? (
                <button
                  type="button"
                  data-slot="agent-status-inline"
                  data-interactive=""
                  data-status="working"
                  data-tone="working"
                  aria-label={`Open ${signal.author.displayName}'s live thread`}
                  onClick={onOpenAgentStatus}
                >
                  Working
                </button>
              ) : (
                <StatusPill tone="working" className="self-center">
                  Working
                </StatusPill>
              )
            ) : null}
          </header>
        )}

        <Markdown text={signal.body} context={visibleContext} mentions={mentions} onOpenTopic={onOpenTopic} className="w-full max-w-message-max" />

        {/* An authored tag confirms a post only. Cross-owner requests have no
            per-recipient hold or decision record in signal history yet. */}
        {signal.author.kind === "user" && signal.author.id === viewerUserId && mentions
          ? mentions.targets.map((target) => target.entity.kind === "agent" && !mentions.isViewer(target.entity)
            ? null
            : <span key={`${target.entity.kind}:${target.entity.id}`} data-slot="mention-receipt" className="mr-3 text-xs text-ink-muted">
                @{target.label ?? target.name} · Sent
              </span>)
          : null}

        {signal.attachments && signal.attachments.length > 0 ? (
          <MessageAttachments attachments={signal.attachments} {...(onLoadAttachment ? { onLoadAttachment } : {})} />
        ) : null}

        {onToggleReaction ? (
          <MessageReactionBar
            reactions={reactions}
            viewerUserId={viewerUserId}
            nameOf={reactionActorName}
            onToggle={handleToggleReaction}
            pickerOpen={openPicker === "bar"}
            onPickerOpenChange={(next) => setOpenPicker(next ? "bar" : null)}
            reactedEmojis={reactedEmojis}
            error={reactionError}
          />
        ) : null}

        {onOpenThread && replyCount > 0 ? (
          <button
            type="button"
            data-slot="thread-line"
            data-unread={unreadReplies ? "" : undefined}
            onClick={() => onOpenThread(signal.id)}
          >
            {unreadReplies ? <span data-slot="thread-unread-dot" aria-hidden="true" /> : null}
            <span>{replyCount === 1 ? "1 reply" : `${replyCount} replies`}</span>
            {lastReply ? <span data-slot="thread-line-meta">Last reply {clockTime(lastReply.createdAt)}</span> : null}
          </button>
        ) : onOpenParentThread && signal.parentSignalId ? (
          <button type="button" data-slot="thread-line" onClick={() => onOpenParentThread(signal.parentSignalId!)}>
            <span>View thread</span>
          </button>
        ) : null}
      </div>

      <div data-slot="message-actions">
        {onToggleReaction ? (
          <ActionReactionButton
            open={openPicker === "actions"}
            onOpenChange={(next) => setOpenPicker(next ? "actions" : null)}
            reactedEmojis={reactedEmojis}
            onSelect={handleToggleReaction}
          />
        ) : null}
        {onOpenThread ? (
          <Tooltip>
            <TooltipTrigger
              render={
                <Button
                  tone="quiet"
                  size="xs"
                  iconOnly
                  aria-label={replyMode === "private-reply" ? "Reply privately" : "Reply in thread"}
                  onClick={() => onOpenThread(signal.id)}
                />
              }
            >
              <MessageSquareReplyIcon />
            </TooltipTrigger>
            <TooltipPopup>{replyMode === "private-reply" ? "Reply privately" : "Reply in thread"}</TooltipPopup>
          </Tooltip>
        ) : null}
        <span data-slot="message-action-hover">
          <CopyText text={signal.body} />
        </span>
      </div>
    </article>
  );
});
