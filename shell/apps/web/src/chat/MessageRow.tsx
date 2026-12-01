import { CheckIcon, CopyIcon, MessageSquareReplyIcon } from "lucide-react";
import { memo, useMemo, useState } from "react";
import type { SignalRecord } from "../../../../packages/contracts/src/index.ts";
import { authoredMentionTargets } from "../../../../packages/runtime/src/index.ts";
import { Avatar, Button, StatusPill, Tooltip, TooltipPopup, TooltipTrigger, cn } from "../kit/index.ts";
import { Markdown } from "./Markdown.tsx";
import type { MarkdownContext, MessageMentions } from "./markdown-pipeline.ts";
import { clockTime } from "./timeline-model.ts";

export interface MessageRowProps {
  readonly signal: SignalRecord;
  /** Continues the run above: no avatar, name or time. */
  readonly compact?: boolean;
  /** Replies already loaded for this message. */
  readonly replies?: readonly SignalRecord[];
  readonly context: MarkdownContext;
  readonly onOpenTopic: (topic: string) => void;
  /** Omitted inside a thread, where the message is already open. */
  readonly onOpenThread?: (signalId: string) => void;
  /** Narrow column (the thread rail): smaller avatar, more room for text. */
  readonly dense?: boolean;
}

function CopyText({ text }: { readonly text: string }) {
  const [copied, setCopied] = useState(false);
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
              void navigator.clipboard?.writeText(text).then(() => {
                setCopied(true);
                window.setTimeout(() => setCopied(false), 1600);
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

export const MessageRow = memo(function MessageRow({ signal, compact = false, replies = [], context, onOpenTopic, onOpenThread, dense = false }: MessageRowProps) {
  const time = clockTime(signal.createdAt);
  // Only the mentions the sender wrote are drawn. The ones the server added (the channel's lead,
  // the agents already in a thread) have no word in the body.
  const mentions = useMemo<MessageMentions | null>(() => {
    const people = context.people;
    if (!people) return null;
    const targets = authoredMentionTargets(signal.mentions, people.targets);
    return targets.length > 0 ? { targets, isViewer: people.isViewer } : null;
  }, [signal.mentions, context.people]);
  const lastReply = replies.at(-1);
  // The server's count can trail a reply just posted here; the loaded replies can trail the server.
  const replyCount = Math.max(signal.replyCount, replies.length);
  return (
    <article data-slot="message" data-compact={compact || undefined} data-kind={signal.kind} data-dense={dense || undefined} className={cn("group/message relative grid gap-x-3 rounded-panel px-3", dense ? "grid-cols-[28px_minmax(0,1fr)] gap-x-2.5" : "grid-cols-[36px_minmax(0,1fr)]")}>
      <div data-slot="message-gutter" className="flex justify-end">
        {compact ? (
          <time dateTime={signal.createdAt} className="pt-[3px] text-3xs text-ink-muted opacity-0 group-hover/message:opacity-100 group-focus-within/message:opacity-100">
            {time.replace(/\s?[AP]M$/i, "")}
          </time>
        ) : (
          <Avatar id={signal.author.id} name={signal.author.displayName} size={dense ? "md" : "lg"} shape={signal.author.kind === "agent" ? "tile" : "round"} />
        )}
      </div>

      <div className="flex min-w-0 flex-col items-start">
        {compact ? null : (
          <header className="flex min-h-5 items-baseline gap-2">
            <strong className="font-semibold text-ink text-sm tracking-tight">{signal.author.displayName}</strong>
            <time dateTime={signal.createdAt} className="text-ink-muted text-xs">
              {time}
            </time>
            {signal.kind === "ask" ? (
              // The record does not say who a question is for, so the label does not claim it is you.
              <StatusPill tone="needs-you" className="self-center">
                Question
              </StatusPill>
            ) : null}
            {signal.kind === "working-on" ? (
              <StatusPill tone="working" className="self-center">
                Working
              </StatusPill>
            ) : null}
          </header>
        )}

        <Markdown text={signal.body} context={context} mentions={mentions} onOpenTopic={onOpenTopic} className="w-full max-w-message-max" />

        {onOpenThread && replyCount > 0 ? (
          <button type="button" data-slot="thread-line" onClick={() => onOpenThread(signal.id)}>
            <span>{replyCount === 1 ? "1 reply" : `${replyCount} replies`}</span>
            {lastReply ? <span data-slot="thread-line-meta">Last reply {clockTime(lastReply.createdAt)}</span> : null}
          </button>
        ) : null}
      </div>

      <div data-slot="message-actions">
        {onOpenThread ? (
          <Tooltip>
            <TooltipTrigger
              render={<Button tone="quiet" size="xs" iconOnly aria-label="Reply in thread" onClick={() => onOpenThread(signal.id)} />}
            >
              <MessageSquareReplyIcon />
            </TooltipTrigger>
            <TooltipPopup>Reply in thread</TooltipPopup>
          </Tooltip>
        ) : null}
        <span data-slot="message-action-hover">
          <CopyText text={signal.body} />
        </span>
      </div>
    </article>
  );
});
