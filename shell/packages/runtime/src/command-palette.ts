/**
 * Command palette (`⌘K`) item construction, multi-token filtering, relevance ranking,
 * and deterministic grouping. Pure runtime logic shared across shells; zero DOM or `site/` imports.
 */
import type {
  ActiveFeedTarget,
  WorkspaceMemberRecord,
  ChannelRecord,
  ConversationRecord,
  ShellWorkspaceSection,
  TodoItem,
  WorkspaceFileRecord,
  WorkspaceSummary,
} from "../../contracts/src/index.ts";

import { resolveSidebarDirectMessages } from "./sidebar-direct-messages.js";

export type PaletteGroupKind =
  | "channels"
  | "conversations"
  | "workspaces"
  | "people"
  | "files"
  | "todos"
  | "sections";

export type PaletteTarget =
  | { readonly type: "channel"; readonly channelId: string }
  | { readonly type: "conversation"; readonly conversationId: string }
  | { readonly type: "workspace"; readonly workspaceId: string }
  | { readonly type: "person"; readonly userId: string }
  | { readonly type: "file"; readonly fileId: string }
  | { readonly type: "todo"; readonly todoId: string }
  | { readonly type: "section"; readonly section: ShellWorkspaceSection };

export interface PaletteItem {
  readonly id: string;
  readonly group: PaletteGroupKind;
  readonly label: string;
  readonly detail: string | null;
  readonly keywords: readonly string[];
  readonly target: PaletteTarget;
  readonly active?: boolean;
  readonly unreadCount?: number;
  readonly isPrivate?: boolean;
  /** True for high-signal jump items shown when the search field is empty. */
  readonly defaultVisible: boolean;
}

export interface PaletteGroup {
  readonly kind: PaletteGroupKind;
  readonly label: string;
  readonly items: readonly PaletteItem[];
}

export interface BuildPaletteItemsInput {
  readonly workspaces: readonly WorkspaceSummary[];
  readonly activeWorkspaceId: string | null;
  readonly section: ShellWorkspaceSection;
  readonly activeFeed: ActiveFeedTarget | null;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly members?: readonly WorkspaceMemberRecord[];
  readonly viewerUserId?: string | null;
  readonly files: readonly WorkspaceFileRecord[];
  readonly todos: readonly TodoItem[];
}

export const PALETTE_GROUP_ORDER: readonly PaletteGroupKind[] = Object.freeze([
  "channels",
  "conversations",
  "workspaces",
  "sections",
  "people",
  "files",
  "todos",
]);

export const PALETTE_GROUP_LABELS: Readonly<Record<PaletteGroupKind, string>> = Object.freeze({
  channels: "Channels",
  conversations: "Direct messages",
  workspaces: "Workspaces",
  sections: "Sections",
  people: "People",
  files: "Files",
  todos: "To-dos",
});

const SECTION_ITEMS: ReadonlyArray<{
  readonly section: ShellWorkspaceSection;
  readonly label: string;
  readonly keywords: readonly string[];
}> = [
  { section: "todos", label: "Waiting on you", keywords: ["waiting", "todos", "tasks", "approvals", "questions"] },
  { section: "roster", label: "Agents", keywords: ["roster", "bots", "fleet", "connect"] },
  { section: "files", label: "Files", keywords: ["uploads", "documents", "attachments"] },
  { section: "invitations", label: "Invitations", keywords: ["invites", "join", "members"] },
  { section: "settings", label: "Settings", keywords: ["accounts", "sign out", "preferences", "notices"] },
  { section: "brain", label: "Brain", keywords: ["wiki", "knowledge", "docs"] },
];

const WORD_BOUNDARY_RE = /[\s\-_/.:#]+/;

/** Builds the complete searchable command palette catalog for the active workspace context. */
export function buildPaletteItems(input: BuildPaletteItemsInput): PaletteItem[] {
  const items: PaletteItem[] = [];

  const liveChannels = [...input.channels]
    .filter((channel) => channel.archivedAt === null)
    .sort((a, b) => {
      if (a.isGeneral !== b.isGeneral) return a.isGeneral ? -1 : 1;
      if ((a.unreadCount > 0) !== (b.unreadCount > 0)) return a.unreadCount > 0 ? -1 : 1;
      return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
    });

  for (const channel of liveChannels) {
    const active =
      input.section === "channels" &&
      input.activeFeed?.kind === "channel" &&
      input.activeFeed.channelId === channel.channelId;
    items.push({
      id: `channel:${channel.channelId}`,
      group: "channels",
      label: channel.name,
      detail: channel.isPrivate ? "Private" : null,
      keywords: [channel.slug, `#${channel.name}`, channel.isPrivate ? "private" : "public", "channel"],
      target: { type: "channel", channelId: channel.channelId },
      active,
      unreadCount: channel.unreadCount,
      isPrivate: channel.isPrivate,
      defaultVisible: true,
    });
  }

  // The stock palette indexes native threads. Reuse the same human identities as the sidebar.
  const conversations = new Map(input.conversations.map((row) => [row.conversationId, row]));
  for (const row of resolveSidebarDirectMessages(input)) {
    const dm = row.conversationId ? conversations.get(row.conversationId) : null;
    if (dm) {
      items.push({
        id: "conversation:" + dm.conversationId,
        group: "conversations",
        label: row.title,
        detail: dm.kind === "group_dm" ? "Group DM" : null,
        keywords: [...dm.participantNames, dm.kind === "group_dm" ? "group dm" : "person", "dm", "direct message"],
        target: { type: "conversation", conversationId: dm.conversationId },
        active: input.section === "channels" && input.activeFeed?.kind === "conversation" &&
          input.activeFeed.conversationId === dm.conversationId,
        unreadCount: row.unreadCount,
        defaultVisible: true,
      });
    } else if (row.userId) {
      items.push({
        id: row.key, group: "people", label: row.title, detail: null,
        keywords: ["person", "member", "dm"],
        target: { type: "person", userId: row.userId },
        defaultVisible: false,
      });
    }
  }

  if (input.workspaces.length > 1) {
    for (const workspace of input.workspaces) {
      const active = workspace.workspaceId === input.activeWorkspaceId;
      items.push({
        id: `workspace:${workspace.workspaceId}`,
        group: "workspaces",
        label: workspace.name,
        detail: active ? "Current" : workspace.role,
        keywords: ["workspace", "switch", workspace.role],
        target: { type: "workspace", workspaceId: workspace.workspaceId },
        active,
        defaultVisible: true,
      });
    }
  }

  for (const entry of SECTION_ITEMS) {
    items.push({
      id: `section:${entry.section}`,
      group: "sections",
      label: entry.label,
      detail: null,
      keywords: [...entry.keywords, "section"],
      target: { type: "section", section: entry.section },
      active: input.section === entry.section,
      defaultVisible: true,
    });
  }

  for (const file of input.files) {
    items.push({
      id: `file:${file.fileId}`,
      group: "files",
      label: file.name,
      detail: file.contentType,
      keywords: ["file", file.contentType],
      target: { type: "file", fileId: file.fileId },
      defaultVisible: false,
    });
  }

  for (const todo of input.todos) {
    items.push({
      id: `todo:${todo.todoId}`,
      group: "todos",
      label: todo.title,
      detail: todo.kind === "approval" ? "Approval" : todo.state === "doing" ? "Doing" : todo.state === "done" ? "Done" : "To-do",
      keywords: ["todo", "to-do", todo.kind, todo.state, ...(todo.assignee?.label ? [todo.assignee.label] : [])],
      target: { type: "todo", todoId: todo.todoId },
      defaultVisible: false,
    });
  }

  return items;
}

function matchRank(item: PaletteItem, query: string, tokens: readonly string[]): number | null {
  const labelLower = item.label.toLowerCase();
  const groupLower = PALETTE_GROUP_LABELS[item.group].toLowerCase();
  const detailLower = item.detail?.toLowerCase() ?? "";
  const haystack = `${labelLower} ${detailLower} ${groupLower} ${item.keywords.join(" ").toLowerCase()}`;

  for (const token of tokens) {
    if (!haystack.includes(token)) return null;
  }

  if (labelLower === query) return 0;
  if (labelLower.startsWith(query)) return 1;
  const words = labelLower.split(WORD_BOUNDARY_RE).filter(Boolean);
  if (tokens.every((token) => words.some((word) => word.startsWith(token)))) return 2;
  if (labelLower.includes(query) || tokens.every((token) => labelLower.includes(token))) return 3;
  return 4;
}

/**
 * Filters, ranks, and groups palette items.
 * When `query` is empty, returns the focused high-signal default jump list.
 * When `query` is non-empty, searches all groups and ranks exact/prefix/word-boundary matches first.
 */
export function filterPaletteGroups(
  items: readonly PaletteItem[],
  query: string,
): { readonly groups: readonly PaletteGroup[]; readonly flat: readonly PaletteItem[] } {
  const trimmed = query.trim().toLowerCase();
  const tokens = trimmed ? trimmed.split(/\s+/).filter(Boolean) : [];

  const buckets = new Map<PaletteGroupKind, Array<{ readonly item: PaletteItem; readonly rank: number; readonly index: number }>>();
  for (const kind of PALETTE_GROUP_ORDER) buckets.set(kind, []);

  for (let index = 0; index < items.length; index += 1) {
    const item = items[index]!;
    if (tokens.length === 0) {
      if (!item.defaultVisible) continue;
      buckets.get(item.group)!.push({ item, rank: 0, index });
      continue;
    }
    const rank = matchRank(item, trimmed, tokens);
    if (rank === null) continue;
    buckets.get(item.group)!.push({ item, rank, index });
  }

  const groups: PaletteGroup[] = [];
  const flat: PaletteItem[] = [];

  for (const kind of PALETTE_GROUP_ORDER) {
    const bucket = buckets.get(kind)!;
    if (bucket.length === 0) continue;
    if (tokens.length > 0) {
      bucket.sort((a, b) => (a.rank !== b.rank ? a.rank - b.rank : a.index - b.index));
    }
    const groupItems = bucket.map((entry) => entry.item);
    groups.push({ kind, label: PALETTE_GROUP_LABELS[kind], items: groupItems });
    for (const item of groupItems) flat.push(item);
  }

  return { groups, flat };
}
