import { useState } from "react";
import type {
  ActiveFeedTarget,
  BrainTopicSummary,
  ChannelRecord,
  ConversationRecord,
  SignalRecord,
} from "../../../../packages/contracts/src/index.ts";
import { BrainLinkText } from "./BrainLinkText.tsx";

export interface ChatViewProps {
  readonly activeFeed: ActiveFeedTarget | null;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly signals: readonly SignalRecord[];
  readonly nextCursor: string | null;
  readonly activeThreadRootId: string | null;
  readonly brainTopics: readonly BrainTopicSummary[];
  readonly onLoadMore: () => void;
  readonly onPostSignal: (input: { body: string; parentSignalId?: string | null }) => Promise<void>;
  readonly onCreateChannel: (name: string) => Promise<void>;
  readonly onSelectThread: (signalId: string | null) => void;
  readonly onOpenBrainTopic: (topic: string) => void;
}

export function ChatView(props: ChatViewProps) {
  const [draft, setDraft] = useState("");
  const [threadDraft, setThreadDraft] = useState("");
  const [newChannelName, setNewChannelName] = useState("");
  const [showNewChannel, setShowNewChannel] = useState(false);

  const topicNames = props.brainTopics.map((b) => b.topic);

  const feedTitle = (() => {
    const feed = props.activeFeed;
    if (!feed) return "Channels";
    if (feed.kind === "channel") {
      const ch = props.channels.find((c) => c.channelId === feed.channelId);
      return ch ? `# ${ch.name}` : "# channel";
    }
    const conv = props.conversations.find((c) => c.conversationId === feed.conversationId);
    return conv ? conv.title : "Direct message";
  })();

  const rootSignals = props.signals.filter((s) => s.parentSignalId === null);
  const threadRoot = props.activeThreadRootId
    ? props.signals.find((s) => s.id === props.activeThreadRootId) ?? null
    : null;
  const threadReplies = threadRoot
    ? props.signals.filter((s) => s.parentSignalId === threadRoot.id)
    : [];

  return (
    <div className={threadRoot ? "cs-split" : "cs-split-single"}>
      <div className="cs-stage">
        <header className="cs-topbar">
          <span className="cs-topbar-title">{feedTitle}</span>
          <div className="cs-topbar-actions">
            {showNewChannel ? (
              <form
                className="cs-row"
                onSubmit={(e) => {
                  e.preventDefault();
                  const name = newChannelName.trim();
                  if (!name) return;
                  void props.onCreateChannel(name).then(() => {
                    setNewChannelName("");
                    setShowNewChannel(false);
                  });
                }}
              >
                <input
                  className="cs-input"
                  placeholder="channel-name"
                  value={newChannelName}
                  onChange={(e) => setNewChannelName(e.target.value)}
                />
                <button type="submit" className="cs-btn-primary">
                  Create
                </button>
                <button type="button" className="cs-btn" onClick={() => setShowNewChannel(false)}>
                  Cancel
                </button>
              </form>
            ) : (
              <button type="button" className="cs-btn" onClick={() => setShowNewChannel(true)}>
                New channel
              </button>
            )}
          </div>
        </header>

        <div className="cs-pane">
          {props.nextCursor ? (
            <button type="button" className="cs-btn" onClick={props.onLoadMore}>
              Load earlier messages
            </button>
          ) : null}

          {rootSignals.map((sig) => (
            <article key={sig.id} className="cs-card">
              <div className="cs-row">
                <strong>{sig.author.displayName}</strong>
                <span className="cs-meta">{sig.createdAt}</span>
              </div>
              <p className="cs-pre">
                <BrainLinkText text={sig.body} topics={topicNames} onOpenTopic={props.onOpenBrainTopic} />
              </p>
              <div className="cs-row">
                <span className="cs-meta">{sig.kind}</span>
                <button type="button" className="cs-btn" onClick={() => props.onSelectThread(sig.id)}>
                  {sig.replyCount > 0 ? `${sig.replyCount} replies` : "Reply"}
                </button>
              </div>
            </article>
          ))}
        </div>

        {props.activeFeed ? (
          <form
            className="cs-composer"
            onSubmit={(e) => {
              e.preventDefault();
              const text = draft.trim();
              if (!text) return;
              void props.onPostSignal({ body: text }).then(() => setDraft(""));
            }}
          >
            <textarea
              className="cs-textarea"
              rows={2}
              placeholder={`Message ${feedTitle}`}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
            />
            <button type="submit" className="cs-btn-primary">
              Send
            </button>
          </form>
        ) : null}
      </div>

      {threadRoot ? (
        <aside className="cs-inspector" aria-label="Thread">
          <div className="cs-row">
            <strong>Thread</strong>
            <button type="button" className="cs-btn" onClick={() => props.onSelectThread(null)}>
              Close
            </button>
          </div>
          <article className="cs-card">
            <div className="cs-row">
              <strong>{threadRoot.author.displayName}</strong>
              <span className="cs-meta">{threadRoot.createdAt}</span>
            </div>
            <p className="cs-pre">
              <BrainLinkText text={threadRoot.body} topics={topicNames} onOpenTopic={props.onOpenBrainTopic} />
            </p>
          </article>
          {threadReplies.map((reply) => (
            <article key={reply.id} className="cs-card">
              <div className="cs-row">
                <strong>{reply.author.displayName}</strong>
                <span className="cs-meta">{reply.createdAt}</span>
              </div>
              <p className="cs-pre">
                <BrainLinkText text={reply.body} topics={topicNames} onOpenTopic={props.onOpenBrainTopic} />
              </p>
            </article>
          ))}
          <form
            className="cs-row"
            onSubmit={(e) => {
              e.preventDefault();
              const text = threadDraft.trim();
              if (!text) return;
              void props
                .onPostSignal({ body: text, parentSignalId: threadRoot.id })
                .then(() => setThreadDraft(""));
            }}
          >
            <input
              className="cs-input"
              placeholder="Reply in thread"
              value={threadDraft}
              onChange={(e) => setThreadDraft(e.target.value)}
            />
            <button type="submit" className="cs-btn-primary">
              Reply
            </button>
          </form>
        </aside>
      ) : null}
    </div>
  );
}
