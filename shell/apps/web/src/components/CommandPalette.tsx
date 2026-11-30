import { useMemo, useState } from "react";
import type {
  ActiveFeedTarget,
  BrainTopicSummary,
  ChannelRecord,
  ConversationRecord,
  ShellWorkspaceSection,
  TodoItem,
} from "../../../../packages/contracts/src/index.ts";

export interface CommandPaletteProps {
  readonly open: boolean;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly brainTopics: readonly BrainTopicSummary[];
  readonly todos: readonly TodoItem[];
  readonly onClose: () => void;
  readonly onSelectSection: (section: ShellWorkspaceSection) => void;
  readonly onSelectFeed: (target: ActiveFeedTarget) => void;
  readonly onOpenBrainTopic: (topic: string) => void;
  readonly onOpenTodo: (todoId: string) => void;
}

interface PaletteEntry {
  readonly key: string;
  readonly label: string;
  readonly group: string;
  readonly run: () => void;
}

export function CommandPalette(props: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const entries = useMemo<PaletteEntry[]>(() => {
    const list: PaletteEntry[] = [
      { key: "sec-todos", label: "Waiting & To-dos", group: "Section", run: () => props.onSelectSection("todos") },
      { key: "sec-brain", label: "Brain", group: "Section", run: () => props.onSelectSection("brain") },
      { key: "sec-roster", label: "Agents", group: "Section", run: () => props.onSelectSection("roster") },
      { key: "sec-files", label: "Files", group: "Section", run: () => props.onSelectSection("files") },
      { key: "sec-inv", label: "Invitations", group: "Section", run: () => props.onSelectSection("invitations") },
      { key: "sec-set", label: "Settings", group: "Section", run: () => props.onSelectSection("settings") },
      ...props.channels.map((c) => ({
        key: `ch-${c.channelId}`,
        label: `# ${c.name}`,
        group: "Channel",
        run: () => {
          props.onSelectSection("channels");
          props.onSelectFeed({ kind: "channel", channelId: c.channelId });
        },
      })),
      ...props.conversations.map((d) => ({
        key: `dm-${d.conversationId}`,
        label: d.title,
        group: d.kind === "group_dm" ? "Group DM" : "DM",
        run: () => {
          props.onSelectSection("channels");
          props.onSelectFeed({ kind: "conversation", conversationId: d.conversationId });
        },
      })),
      ...props.brainTopics.map((b) => ({
        key: `br-${b.topic}`,
        label: `${b.title} (${b.topic})`,
        group: "Brain",
        run: () => props.onOpenBrainTopic(b.topic),
      })),
      ...props.todos.map((t) => ({
        key: `td-${t.todoId}`,
        label: t.title,
        group: t.kind === "approval" ? "Approval" : "To-do",
        run: () => {
          props.onSelectSection("todos");
          props.onOpenTodo(t.todoId);
        },
      })),
    ];
    const q = query.trim().toLowerCase();
    if (!q) return list;
    return list.filter((e) => e.label.toLowerCase().includes(q) || e.group.toLowerCase().includes(q));
  }, [props, query]);

  if (!props.open) return null;

  return (
    <div
      className="cs-palette-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onClick={(e) => {
        if (e.target === e.currentTarget) props.onClose();
      }}
    >
      <div className="cs-palette">
        <div className="cs-palette-search">
          <input
            autoFocus
            type="search"
            className="cs-input"
            placeholder="Jump to channel, brain topic, or to-do…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") props.onClose();
              if (e.key === "Enter" && entries[0]) {
                entries[0].run();
                setQuery("");
                props.onClose();
              }
            }}
          />
        </div>
        <div className="cs-palette-list">
          {entries.map((entry) => (
            <button
              key={entry.key}
              type="button"
              className="cs-rail-item"
              onClick={() => {
                entry.run();
                setQuery("");
                props.onClose();
              }}
            >
              <span>{entry.label}</span>
              <span className="cs-meta">{entry.group}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
