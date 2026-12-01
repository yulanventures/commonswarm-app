import { useEffect, useMemo, useRef, useState } from "react";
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
  const [activeIndex, setActiveIndex] = useState(0);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (props.open) {
      previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      setActiveIndex(0);
      return;
    }
    const prior = previousFocusRef.current;
    previousFocusRef.current = null;
    if (prior && prior.isConnected) {
      prior.focus();
    }
  }, [props.open]);

  const entries = useMemo<PaletteEntry[]>(() => {
    const list: PaletteEntry[] = [
      { key: "sec-todos", label: "Waiting on you", group: "Section", run: () => props.onSelectSection("todos") },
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

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  if (!props.open) return null;

  const clampedIndex = entries.length > 0 ? Math.min(activeIndex, entries.length - 1) : -1;

  const closePalette = () => {
    setQuery("");
    setActiveIndex(0);
    props.onClose();
  };

  return (
    <div
      className="cs-palette-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onClick={(e) => {
        if (e.target === e.currentTarget) closePalette();
      }}
    >
      <div className="cs-palette">
        <div className="cs-palette-search">
          <input
            autoFocus
            type="search"
            className="cs-input"
            aria-label="Jump to channel, brain topic, or to-do"
            placeholder="Jump to channel, brain topic, or to-do…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                closePalette();
              } else if (e.key === "ArrowDown" && entries.length > 0) {
                e.preventDefault();
                setActiveIndex((prev) => (prev + 1) % entries.length);
              } else if (e.key === "ArrowUp" && entries.length > 0) {
                e.preventDefault();
                setActiveIndex((prev) => (prev - 1 + entries.length) % entries.length);
              } else if (e.key === "Enter" && clampedIndex >= 0 && entries[clampedIndex]) {
                e.preventDefault();
                entries[clampedIndex].run();
                closePalette();
              }
            }}
          />
          <span className="cs-sr-only" aria-live="polite">
            {entries.length === 1 ? "1 result" : `${entries.length} results`}
          </span>
        </div>
        <div className="cs-palette-list" role="listbox" aria-label="Results">
          {entries.map((entry, index) => (
            <button
              key={entry.key}
              type="button"
              role="option"
              aria-selected={index === clampedIndex}
              data-active={index === clampedIndex}
              className="cs-rail-item"
              onMouseEnter={() => setActiveIndex(index)}
              onClick={() => {
                entry.run();
                closePalette();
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
