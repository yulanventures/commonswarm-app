/**
 * Right-click menus for every row of the navigation column, and for a host row in Settings.
 *
 * Pure: each builder returns the items for one row from what that row is and what the shell
 * can really do for it. An action the shell has no handler for is left out, so a menu never
 * offers something that does nothing. The items go to the engine's own context menu
 * (`showNavMenu`), which draws a native menu on Desktop and a page menu in the browser.
 */

/** Where and how a row's menu was asked for. */
export interface NavMenuPlace {
  readonly position: { readonly x: number; readonly y: number };
  readonly source: "mouse" | "keyboard";
}

/** Structurally the engine's context menu item. */
export interface NavMenuItem<T extends string = NavMenuActionId> {
  readonly id: T;
  readonly label: string;
  readonly destructive?: boolean;
  readonly disabled?: boolean;
  readonly separatorBefore?: boolean;
  readonly children?: readonly NavMenuItem<T>[];
}

export type NavMenuActionId =
  | "open"
  | "open-dm"
  | "copy"
  | "copy-link"
  | "copy-name"
  | "copy-id"
  | "copy-thread-id"
  | "copy-email"
  | "star"
  | "unstar"
  | "mark-read"
  | "rename"
  | "leave"
  | "archive"
  | "filter-host"
  | "settings"
  | "remove";

function withCopy(
  items: NavMenuItem[],
  children: ReadonlyArray<NavMenuItem | null>,
): void {
  const entries = children.filter((child): child is NavMenuItem => child !== null);
  if (entries.length === 0) return;
  if (entries.length === 1) {
    const only = entries[0]!;
    items.push({ id: only.id, label: `Copy ${only.label.charAt(0).toLowerCase()}${only.label.slice(1)}`, separatorBefore: true });
    return;
  }
  items.push({ id: "copy", label: "Copy", separatorBefore: true, children: entries });
}

/** A destination: Waiting on you, Agents, Brain, Files, Usage, Settings. */
export function destinationMenu(input: { readonly canCopyLink: boolean }): readonly NavMenuItem[] {
  const items: NavMenuItem[] = [{ id: "open", label: "Open" }];
  if (input.canCopyLink) items.push({ id: "copy-link", label: "Copy link" });
  return items;
}

export interface ChannelMenuInput {
  readonly isGeneral: boolean;
  readonly isPrivate: boolean;
  readonly starred: boolean;
  readonly unreadCount: number;
  /** The reader may rename and archive it: an owner or admin here, or its creator. */
  readonly canManage: boolean;
  readonly can: {
    readonly star: boolean;
    readonly markRead: boolean;
    readonly rename: boolean;
    readonly leave: boolean;
    readonly archive: boolean;
  };
}

/**
 * A channel. #general can be neither renamed, left nor archived, and an open channel holds
 * everyone in the workspace, so only a private channel can be left.
 */
export function channelMenu(input: ChannelMenuInput): readonly NavMenuItem[] {
  const items: NavMenuItem[] = [{ id: "open", label: "Open" }];
  if (input.can.star) {
    items.push(input.starred ? { id: "unstar", label: "Unstar" } : { id: "star", label: "Star" });
  }
  if (input.can.markRead) {
    items.push({ id: "mark-read", label: "Mark read", disabled: input.unreadCount <= 0 });
  }
  if (input.can.rename && (input.canManage || input.isGeneral)) {
    items.push({ id: "rename", label: "Rename channel", disabled: input.isGeneral });
  }
  withCopy(items, [
    { id: "copy-name", label: "Name" },
    { id: "copy-id", label: "ID" },
  ]);
  if (input.can.leave && input.isPrivate && !input.isGeneral) {
    items.push({ id: "leave", label: "Leave channel", separatorBefore: true, destructive: true });
  }
  if (input.can.archive && (input.canManage || input.isGeneral)) {
    items.push({
      id: "archive",
      label: "Archive channel",
      destructive: true,
      disabled: input.isGeneral,
      ...(input.can.leave && input.isPrivate && !input.isGeneral ? {} : { separatorBefore: true }),
    });
  }
  return items;
}

export interface AgentMenuInput {
  readonly unreadCount: number;
  /** The agent runs in a thread on one of the reader's hosts. */
  readonly hostBound: boolean;
  readonly hostLabel: string | null;
  /** The bound engine thread, when the reader owns one. */
  readonly threadId: string | null;
  /** The server lets this reader rename and remove it: its owner, or an owner or admin here. */
  readonly mayManage: boolean;
  /** The list is already narrowed to this agent's host. */
  readonly filteredToHost: boolean;
  readonly can: {
    readonly openDm: boolean;
    readonly markRead: boolean;
    readonly rename: boolean;
    readonly filterHost: boolean;
    readonly settings: boolean;
    readonly remove: boolean;
  };
}

/** An agent, whether it opens a host thread, a hosted connection or an external one. */
export function agentMenu(input: AgentMenuInput): readonly NavMenuItem[] {
  const items: NavMenuItem[] = [{ id: "open", label: "Open agent" }];
  // A host-bound agent opens its thread, so its messages need their own way in.
  if (input.can.openDm && input.hostBound) items.push({ id: "open-dm", label: "Open DM" });
  if (input.can.markRead) {
    items.push({ id: "mark-read", label: "Mark read", disabled: input.unreadCount <= 0 });
  }
  if (input.can.rename && input.mayManage) items.push({ id: "rename", label: "Rename agent" });
  if (input.can.filterHost && input.hostBound && input.hostLabel && !input.filteredToHost) {
    items.push({ id: "filter-host", label: `Filter by ${input.hostLabel}` });
  }
  withCopy(items, [
    { id: "copy-link", label: "Link" },
    { id: "copy-name", label: "Name" },
    { id: "copy-id", label: "Agent ID" },
    input.threadId ? { id: "copy-thread-id", label: "Thread ID" } : null,
  ]);
  // There is no page for one agent: its settings are its row on the Agents page.
  if (input.can.settings) items.push({ id: "settings", label: "Show in Agents", separatorBefore: true });
  if (input.can.remove && input.mayManage) {
    items.push({
      id: "remove",
      label: "Remove from workspace",
      destructive: true,
      ...(input.can.settings ? {} : { separatorBefore: true }),
    });
  }
  return items;
}

/** A person in the workspace. */
export function personMenu(input: {
  readonly unreadCount: number;
  readonly email: string | null;
  readonly userId: string | null;
  readonly can: { readonly markRead: boolean };
}): readonly NavMenuItem[] {
  const items: NavMenuItem[] = [{ id: "open", label: "Open DM" }];
  if (input.can.markRead) {
    items.push({ id: "mark-read", label: "Mark read", disabled: input.unreadCount <= 0 });
  }
  withCopy(items, [
    input.email ? { id: "copy-email", label: "Email" } : null,
    input.userId ? { id: "copy-id", label: "User ID" } : null,
  ]);
  return items;
}

/** A group, or any direct conversation with no single agent or person behind it. */
export function groupMenu(input: {
  readonly unreadCount: number;
  readonly can: { readonly markRead: boolean };
}): readonly NavMenuItem[] {
  const items: NavMenuItem[] = [{ id: "open", label: "Open" }];
  if (input.can.markRead) {
    items.push({ id: "mark-read", label: "Mark read", disabled: input.unreadCount <= 0 });
  }
  withCopy(items, [{ id: "copy-id", label: "Conversation ID" }]);
  return items;
}

/** A host in Settings > Hosts & devices. */
export function hostMenu(input: { readonly canRemove: boolean }): readonly NavMenuItem[] {
  const items: NavMenuItem[] = [{ id: "copy-id", label: "Copy host ID" }];
  if (input.canRemove) {
    items.push({ id: "remove", label: "Remove host", destructive: true, separatorBefore: true });
  }
  return items;
}

/** Every action id a menu can answer with, submenu items included. */
export function navMenuActionIds(items: readonly NavMenuItem[]): readonly NavMenuActionId[] {
  return items.flatMap((item) => (item.children ? navMenuActionIds(item.children) : [item.id]));
}

const WEB_APP_URL = "https://commonswarm.com/app";

/**
 * The address of a destination, for Copy link. A browser copies its own origin and base path.
 * Desktop serves the app from a private scheme nobody else can open, so it copies the web
 * address of the same destination.
 */
export function navDestinationLink(
  path: string,
  location: { readonly protocol: string; readonly origin: string } | null | undefined,
  baseUrl = "/",
): string {
  const route = path.startsWith("/") ? path : `/${path}`;
  if (location && (location.protocol === "https:" || location.protocol === "http:")) {
    return `${location.origin}${baseUrl.replace(/\/+$/, "")}${route}`;
  }
  return `${WEB_APP_URL}${route}`;
}

/** Shareable CommonSwarm URL for an agent principal. */
export function navAgentLink(
  principalId: string,
  location: { readonly protocol: string; readonly origin: string } | null | undefined,
  baseUrl = "/",
): string | null {
  const trimmed = principalId.trim();
  if (!trimmed) return null;
  const base = navDestinationLink(NAV_DESTINATION_PATHS.roster, location, baseUrl);
  return `${base}?agent=${encodeURIComponent(trimmed)}`;
}

/** Routes the shell navigates to for each destination row. */
export const NAV_DESTINATION_PATHS = Object.freeze({
  todos: "/company/todos",
  roster: "/company/roster",
  brain: "/company/brain",
  files: "/company/files",
  invitations: "/company/roster",
  usage: "/usage",
  settings: "/settings/workspace",
} as const);

export type NavDestinationKey = keyof typeof NAV_DESTINATION_PATHS;
