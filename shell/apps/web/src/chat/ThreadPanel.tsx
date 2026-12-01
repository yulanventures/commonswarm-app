import { ArrowLeftIcon, XIcon } from "lucide-react";
import { useLayoutEffect, useRef } from "react";
import type { SignalRecord } from "../../../../packages/contracts/src/index.ts";
import { Button, TimelineSystemDivider } from "../kit/index.ts";
import { Composer } from "./Composer.tsx";
import type { MentionCandidate } from "./mention-query.ts";
import { MessageRow } from "./MessageRow.tsx";
import type { MarkdownContext } from "./markdown-pipeline.ts";

export interface ThreadPanelProps {
  readonly root: SignalRecord;
  readonly replies: readonly SignalRecord[];
  readonly context: MarkdownContext;
  readonly onOpenTopic: (topic: string) => void;
  readonly onClose: () => void;
  readonly onReply: (body: string) => Promise<void>;
  /** Who a reply can mention. Omitted in a direct message. */
  readonly people?: readonly MentionCandidate[];
}

/** One thread: its root, its replies, and a reply composer. A rail on desktop, the whole stage on a phone. */
export function ThreadPanel({ root, replies, context, onOpenTopic, onClose, onReply, people }: ThreadPanelProps) {
  const scrollerRef = useRef<HTMLDivElement>(null);
  const newestId = replies.at(-1)?.id ?? root.id;

  useLayoutEffect(() => {
    const scroller = scrollerRef.current;
    if (scroller) scroller.scrollTop = scroller.scrollHeight;
  }, [newestId]);

  return (
    <aside data-slot="thread-panel" aria-label="Thread">
      <header className="flex h-header shrink-0 items-center gap-1.5 border-hairline border-b pr-2 pl-2 min-[900px]:pl-pad-panel">
        <Button tone="quiet" size="sm" iconOnly aria-label="Back to messages" onClick={onClose} className="min-[900px]:hidden">
          <ArrowLeftIcon />
        </Button>
        <h3 className="flex-1 font-semibold text-ink text-lg tracking-tight min-[900px]:text-sm">Thread</h3>
        <Button tone="quiet" size="sm" iconOnly aria-label="Close thread" onClick={onClose} className="max-[899px]:hidden">
          <XIcon />
        </Button>
      </header>
      <div ref={scrollerRef} className="flex min-h-0 flex-1 flex-col overflow-y-auto px-2 py-3">
        <MessageRow dense signal={root} context={context} onOpenTopic={onOpenTopic} />
        <div data-slot="day-divider" className="px-3">
          <TimelineSystemDivider label={replies.length === 1 ? "1 reply" : `${replies.length} replies`} />
        </div>
        {replies.map((reply) => (
          <MessageRow dense key={reply.id} signal={reply} context={context} onOpenTopic={onOpenTopic} />
        ))}
      </div>
      <Composer compact label="Reply in thread" draftKey={`thread:${root.id}`} onSend={onReply} {...(people ? { people } : {})} />
    </aside>
  );
}
