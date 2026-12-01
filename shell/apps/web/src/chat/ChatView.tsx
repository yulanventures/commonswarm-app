import { useCallback, useMemo } from "react";
import type {
  ActiveFeedTarget,
  AgentSeatRecord,
  BrainTopicSummary,
  ChannelRecord,
  ConversationRecord,
  SignalRecord,
  WorkspaceMemberRecord,
} from "../../../../packages/contracts/src/index.ts";
import { workspaceMentionTargets } from "../../../../packages/runtime/src/index.ts";
import { Composer } from "./Composer.tsx";
import type { MarkdownContext, MessageMentions } from "./markdown-pipeline.ts";
import type { MentionCandidate } from "./mention-query.ts";
import { ThreadPanel } from "./ThreadPanel.tsx";
import { PlaceTitle, Timeline } from "./Timeline.tsx";

export interface ChatViewProps {
  readonly activeFeed: ActiveFeedTarget | null;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly signals: readonly SignalRecord[];
  readonly nextCursor: string | null;
  readonly activeThreadRootId: string | null;
  readonly brainTopics: readonly BrainTopicSummary[];
  /** The people and agents of the workspace, for mentions. */
  readonly members: readonly WorkspaceMemberRecord[];
  readonly agents: readonly AgentSeatRecord[];
  readonly viewerUserId: string | null;
  readonly onLoadMore: () => void;
  readonly onPostSignal: (input: { body: string; parentSignalId?: string | null }) => Promise<void>;
  readonly onSelectThread: (signalId: string | null) => void;
  readonly onOpenBrainTopic: (topic: string) => void;
  /** The reader is at the newest message of the open place. */
  readonly onReadNewest?: () => void;
}

/** A channel or a direct message: timeline, composer and, when open, one thread. */
export function ChatView(props: ChatViewProps) {
  const { activeFeed, channels, conversations, signals, brainTopics, members, agents, viewerUserId, onPostSignal, onSelectThread } = props;

  const place = useMemo(() => {
    if (!activeFeed) return null;
    if (activeFeed.kind === "channel") {
      const channel = channels.find((c) => c.channelId === activeFeed.channelId);
      const name = channel?.name ?? "channel";
      return { key: `channel:${activeFeed.channelId}`, kind: channel?.isPrivate ? ("private" as const) : ("channel" as const), name, label: `Message #${name}` };
    }
    const conversation = conversations.find((c) => c.conversationId === activeFeed.conversationId);
    const name = conversation?.title ?? "Direct message";
    return { key: `conversation:${activeFeed.conversationId}`, kind: "dm" as const, name, label: `Message ${name}` };
  }, [activeFeed, channels, conversations]);

  // A direct message carries no mentions: everyone in it is told already. So it gets no list of
  // people, and with that no picker and no chips.
  const mentionable = place !== null && place.kind !== "dm";
  const people = useMemo<MessageMentions | null>(() => {
    if (!mentionable) return null;
    const mine = new Set(agents.filter((agent) => agent.ownerUserId === viewerUserId).map((agent) => agent.principalId));
    return {
      targets: workspaceMentionTargets(members, agents),
      isViewer: (entity) => (entity.kind === "person" ? entity.id === viewerUserId : mine.has(entity.id)),
    };
  }, [mentionable, members, agents, viewerUserId]);
  const candidates = useMemo<readonly MentionCandidate[] | null>(
    () => people?.targets.map((target) => ({ id: target.entity.id, kind: target.entity.kind, name: target.label ?? target.name })) ?? null,
    [people],
  );

  const context = useMemo<MarkdownContext>(
    () => ({ brainTopics: brainTopics.map((t) => t.topic), ...(people ? { people } : {}) }),
    [brainTopics, people],
  );

  const threadRoot = props.activeThreadRootId ? (signals.find((s) => s.id === props.activeThreadRootId) ?? null) : null;
  const threadReplies = useMemo(
    () => (threadRoot ? signals.filter((s) => s.parentSignalId === threadRoot.id) : []),
    [signals, threadRoot],
  );

  const send = useCallback((body: string) => onPostSignal({ body }), [onPostSignal]);
  const reply = useCallback(
    (body: string) => onPostSignal({ body, parentSignalId: threadRoot?.id ?? null }),
    [onPostSignal, threadRoot?.id],
  );
  const closeThread = useCallback(() => onSelectThread(null), [onSelectThread]);

  if (!place) return <div data-slot="chat" className="flex min-h-0 flex-1" />;

  return (
    <div data-slot="chat" data-thread-open={threadRoot ? "" : undefined} className="relative flex min-h-0 flex-1">
      <div data-slot="chat-main" className="flex min-h-0 min-w-0 flex-1 flex-col">
        <Timeline
          // Siblings need distinct keys: the same key on the timeline and the composer made React
          // keep the old timeline mounted beside the new one.
          key={`timeline:${place.key}`}
          placeKey={place.key}
          signals={signals}
          context={context}
          hasEarlier={props.nextCursor !== null}
          onLoadEarlier={props.onLoadMore}
          onOpenTopic={props.onOpenBrainTopic}
          onOpenThread={onSelectThread}
          emptyTitle={<PlaceTitle kind={place.kind} name={place.name} />}
          {...(props.onReadNewest ? { onAtNewest: props.onReadNewest } : {})}
          // On a phone the thread is laid over the timeline; this tells it when that changes.
          coverSignal={threadRoot?.id ?? null}
        />
        <Composer key={`composer:${place.key}`} label={place.label} draftKey={place.key} onSend={send} {...(candidates ? { people: candidates } : {})} />
      </div>
      {threadRoot ? (
        <ThreadPanel
          key={threadRoot.id}
          root={threadRoot}
          replies={threadReplies}
          context={context}
          onOpenTopic={props.onOpenBrainTopic}
          onClose={closeThread}
          onReply={reply}
          {...(candidates ? { people: candidates } : {})}
        />
      ) : null}
    </div>
  );
}
