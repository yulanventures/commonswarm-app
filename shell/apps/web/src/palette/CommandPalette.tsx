import {
  BookOpenIcon,
  BotIcon,
  CheckIcon,
  CheckSquareIcon,
  CircleDotIcon,
  FileIcon,
  FolderIcon,
  HashIcon,
  LockIcon,
  MessageSquareIcon,
  SearchIcon,
  SettingsIcon,
  UserPlusIcon,
  XIcon,
} from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from "react";
import type {
  ActiveFeedTarget,
  AgentSeatRecord,
  ChannelRecord,
  ConversationRecord,
  ShellWorkspaceSection,
  TodoItem,
  WorkspaceFileRecord,
  WorkspaceSummary,
} from "../../../../packages/contracts/src/index.ts";
import {
  buildPaletteItems,
  filterPaletteGroups,
  type AgentStatusIndicator,
  type PaletteItem,
  type PaletteTarget,
} from "../../../../packages/runtime/src/index.ts";
import {
  Avatar,
  Button,
  CountBadge,
  Dialog,
  DialogPopup,
  DialogTitle,
  Kbd,
} from "../kit/index.ts";

export interface CommandPaletteProps {
  readonly open: boolean;
  readonly workspaces: readonly WorkspaceSummary[];
  readonly activeWorkspaceId: string | null;
  readonly section: ShellWorkspaceSection;
  readonly activeFeed: ActiveFeedTarget | null;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly roster: readonly AgentSeatRecord[];
  readonly files: readonly WorkspaceFileRecord[];
  readonly todos: readonly TodoItem[];
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  readonly onClose: () => void;
  readonly onSelectWorkspace: (workspaceId: string) => void;
  readonly onSelectSection: (section: ShellWorkspaceSection) => void;
  readonly onSelectFeed: (target: ActiveFeedTarget) => void;
  readonly onOpenTodo: (todoId: string) => void;
}

function sectionIcon(section: ShellWorkspaceSection) {
  switch (section) {
    case "todos":
      return <CircleDotIcon data-slot="palette-glyph" aria-hidden="true" />;
    case "roster":
      return <BotIcon data-slot="palette-glyph" aria-hidden="true" />;
    case "files":
      return <FolderIcon data-slot="palette-glyph" aria-hidden="true" />;
    case "invitations":
      return <UserPlusIcon data-slot="palette-glyph" aria-hidden="true" />;
    case "settings":
      return <SettingsIcon data-slot="palette-glyph" aria-hidden="true" />;
    case "brain":
      return <BookOpenIcon data-slot="palette-glyph" aria-hidden="true" />;
    default:
      return <MessageSquareIcon data-slot="palette-glyph" aria-hidden="true" />;
  }
}

function itemLeading(
  item: PaletteItem,
  agentStatusFor?: (principalId: string) => AgentStatusIndicator | null,
) {
  switch (item.target.type) {
    case "channel":
      return item.isPrivate ? (
        <LockIcon data-slot="palette-glyph" aria-hidden="true" />
      ) : (
        <HashIcon data-slot="palette-glyph" aria-hidden="true" />
      );
    case "conversation":
      if (item.peerAgentId) {
        return (
          <Avatar
            id={item.peerAgentId}
            name={item.label}
            size="xs"
            shape="tile"
            status={agentStatusFor?.(item.peerAgentId) ?? null}
            cutout="raised"
          />
        );
      }
      return <Avatar id={item.target.conversationId} name={item.label} size="xs" />;
    case "workspace":
      return <Avatar id={item.target.workspaceId} name={item.label} size="xs" shape="tile" />;
    case "agent":
      return (
        <Avatar
          id={item.target.principalId}
          name={item.label}
          size="xs"
          shape="tile"
          status={agentStatusFor?.(item.target.principalId) ?? null}
          cutout="raised"
        />
      );
    case "file":
      return <FileIcon data-slot="palette-glyph" aria-hidden="true" />;
    case "todo":
      return <CheckSquareIcon data-slot="palette-glyph" aria-hidden="true" />;
    case "section":
      return sectionIcon(item.target.section);
  }
}

/**
 * Keyboard-first workspace jumper (`⌘K` / `Ctrl+K`) built on kit Dialog and style.md tokens.
 * Searches channels, DMs, workspaces, sections, agents, files, and to-dos with deterministic ranking.
 */
export function CommandPalette(props: CommandPaletteProps) {
  const {
    open,
    workspaces,
    activeWorkspaceId,
    section,
    activeFeed,
    channels,
    conversations,
    roster,
    files,
    todos,
    agentStatusFor,
    onClose,
    onSelectWorkspace,
    onSelectSection,
    onSelectFeed,
    onOpenTodo,
  } = props;

  const listboxId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const optionRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);

  // Reset search state on close, and focus the search combobox immediately on open.
  useEffect(() => {
    if (!open) {
      setQuery("");
      setActiveIndex(0);
      return;
    }
    const frame = requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
    return () => cancelAnimationFrame(frame);
  }, [open]);

  const catalog = useMemo(
    () =>
      buildPaletteItems({
        workspaces,
        activeWorkspaceId,
        section,
        activeFeed,
        channels,
        conversations,
        roster,
        files,
        todos,
      }),
    [workspaces, activeWorkspaceId, section, activeFeed, channels, conversations, roster, files, todos],
  );

  const { groups, flat } = useMemo(() => filterPaletteGroups(catalog, query), [catalog, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  const clampedIndex = flat.length > 0 ? Math.min(activeIndex, flat.length - 1) : -1;
  const activeItem = clampedIndex >= 0 ? flat[clampedIndex] ?? null : null;

  useEffect(() => {
    if (!open || !activeItem) return;
    const node = optionRefs.current.get(activeItem.id);
    if (node && typeof node.scrollIntoView === "function") {
      node.scrollIntoView({ block: "nearest" });
    }
  }, [open, activeItem]);

  const executeTarget = (target: PaletteTarget) => {
    switch (target.type) {
      case "channel":
        onSelectSection("channels");
        onSelectFeed({ kind: "channel", channelId: target.channelId });
        break;
      case "conversation":
        onSelectSection("channels");
        onSelectFeed({ kind: "conversation", conversationId: target.conversationId });
        break;
      case "workspace":
        if (target.workspaceId !== activeWorkspaceId) {
          onSelectWorkspace(target.workspaceId);
        }
        break;
      case "section":
        onSelectSection(target.section);
        break;
      case "agent":
        onSelectSection("roster");
        break;
      case "file":
        onSelectSection("files");
        break;
      case "todo":
        onSelectSection("todos");
        onOpenTodo(target.todoId);
        break;
    }
    onClose();
  };

  const handleInputKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowDown" && flat.length > 0) {
      event.preventDefault();
      setActiveIndex((prev) => (prev + 1) % flat.length);
    } else if (event.key === "ArrowUp" && flat.length > 0) {
      event.preventDefault();
      setActiveIndex((prev) => (prev - 1 + flat.length) % flat.length);
    } else if (event.key === "Home" && flat.length > 0) {
      event.preventDefault();
      setActiveIndex(0);
    } else if (event.key === "End" && flat.length > 0) {
      event.preventDefault();
      setActiveIndex(flat.length - 1);
    } else if (event.key === "Enter" && activeItem) {
      event.preventDefault();
      executeTarget(activeItem.target);
    }
  };

  const flatIndexById = useMemo(() => {
    const map = new Map<string, number>();
    flat.forEach((item, index) => map.set(item.id, index));
    return map;
  }, [flat]);

  return (
    <Dialog
      open={open}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) onClose();
      }}
    >
      <DialogPopup
        aria-label="Command palette"
        data-command-palette=""
        bottomStickOnMobile={false}
        showCloseButton={false}
        initialFocus={inputRef}
      >
        <DialogTitle className="sr-only">Command palette</DialogTitle>

        <div data-slot="palette-search">
          <SearchIcon data-slot="palette-search-icon" aria-hidden="true" />
          <input
            ref={inputRef}
            autoFocus
            type="search"
            role="combobox"
            aria-expanded="true"
            aria-controls={listboxId}
            aria-activedescendant={activeItem ? `${listboxId}-${activeItem.id}` : undefined}
            aria-autocomplete="list"
            aria-label="Jump to channel, person, or file"
            placeholder="Jump to channel, person, or file…"
            value={query}
            data-slot="palette-input"
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={handleInputKeyDown}
          />
          {query ? (
            <Button
              tone="quiet"
              size="xs"
              iconOnly
              aria-label="Clear search"
              onClick={() => {
                setQuery("");
                inputRef.current?.focus();
              }}
            >
              <XIcon className="size-3.5" aria-hidden="true" />
            </Button>
          ) : null}
          <span className="sr-only" aria-live="polite">
            {flat.length === 1 ? "1 result" : `${flat.length} results`}
          </span>
        </div>

        <div
          id={listboxId}
          role="listbox"
          aria-label="Results"
          data-slot="palette-list"
        >
          {groups.length === 0 ? (
            <p role="status" data-slot="palette-empty">
              No matching results.
            </p>
          ) : (
            groups.map((group) => (
              <div key={group.kind} role="group" aria-label={group.label} data-slot="palette-group">
                <div data-slot="palette-group-label" aria-hidden="true">
                  {group.label}
                </div>
                {group.items.map((item) => {
                  const index = flatIndexById.get(item.id) ?? -1;
                  const selected = index === clampedIndex;
                  const status =
                    item.target.type === "agent"
                      ? agentStatusFor?.(item.target.principalId) ?? null
                      : item.peerAgentId
                        ? agentStatusFor?.(item.peerAgentId) ?? null
                        : null;
                  return (
                    <button
                      key={item.id}
                      id={`${listboxId}-${item.id}`}
                      ref={(node) => {
                        if (node) optionRefs.current.set(item.id, node);
                        else optionRefs.current.delete(item.id);
                      }}
                      type="button"
                      role="option"
                      aria-selected={selected}
                      data-slot="palette-item"
                      data-active={selected ? "true" : undefined}
                      data-palette-id={item.id}
                      tabIndex={-1}
                      onMouseEnter={() => {
                        if (index >= 0) setActiveIndex(index);
                      }}
                      onClick={() => executeTarget(item.target)}
                    >
                      <span data-slot="palette-item-lead">
                        {itemLeading(item, agentStatusFor)}
                        <span data-slot="palette-item-label">{item.label}</span>
                      </span>
                      <span data-slot="palette-item-trail">
                        {status?.inlineLabel ? (
                          <span data-slot="palette-status" data-tone={status.tone}>
                            {status.inlineLabel}
                          </span>
                        ) : null}
                        {item.detail ? <span data-slot="palette-detail">{item.detail}</span> : null}
                        {item.unreadCount && item.unreadCount > 0 ? (
                          <CountBadge count={item.unreadCount} label={`${item.unreadCount} unread`} />
                        ) : null}
                        {item.active ? <CheckIcon data-slot="palette-current" aria-label="Current" /> : null}
                      </span>
                    </button>
                  );
                })}
              </div>
            ))
          )}
        </div>

        <div data-slot="palette-footer" aria-hidden="true">
          <span data-slot="palette-hint">
            <Kbd>↑</Kbd>
            <Kbd>↓</Kbd>
            Navigate
          </span>
          <span data-slot="palette-hint">
            <Kbd>↵</Kbd>
            Open
          </span>
          <span data-slot="palette-hint">
            <Kbd>Esc</Kbd>
            Close
          </span>
        </div>
      </DialogPopup>
    </Dialog>
  );
}
