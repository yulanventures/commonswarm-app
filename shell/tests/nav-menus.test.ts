/**
 * Right-click menus of the navigation column and of a host row in Settings.
 *
 * Each builder is pure, so the tests read the items a row would offer and check that a menu
 * never carries an action the shell has no handler for.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  NAV_DESTINATION_PATHS,
  agentMenu,
  channelMenu,
  destinationMenu,
  groupMenu,
  hostMenu,
  navAgentLink,
  navDestinationLink,
  navMenuActionIds,
  personMenu,
  type AgentMenuInput,
  type ChannelMenuInput,
  type NavMenuItem,
} from "../apps/web/src/shell/nav-menus.ts";

const ALL_CHANNEL_ACTIONS = { star: true, markRead: true, rename: true, leave: true, archive: true } as const;
const NO_CHANNEL_ACTIONS = { star: false, markRead: false, rename: false, leave: false, archive: false } as const;

function channel(over: Partial<ChannelMenuInput> = {}): ChannelMenuInput {
  return {
    isGeneral: false,
    isPrivate: false,
    starred: false,
    unreadCount: 0,
    canManage: true,
    can: ALL_CHANNEL_ACTIONS,
    ...over,
  };
}

const ALL_AGENT_ACTIONS = {
  openDm: true,
  markRead: true,
  rename: true,
  filterHost: true,
  settings: true,
  remove: true,
} as const;

function agent(over: Partial<AgentMenuInput> = {}): AgentMenuInput {
  return {
    unreadCount: 0,
    hostBound: true,
    hostLabel: "Mac mini",
    threadId: "thread-1",
    mayManage: true,
    filteredToHost: false,
    can: ALL_AGENT_ACTIONS,
    ...over,
  };
}

function labels(items: readonly NavMenuItem[]): string[] {
  return items.map((item) => item.label);
}

function find(items: readonly NavMenuItem[], id: string): NavMenuItem | undefined {
  for (const item of items) {
    if (item.id === id) return item;
    const child = item.children ? find(item.children, id) : undefined;
    if (child) return child;
  }
  return undefined;
}

test("a destination opens, and copies a link only when it has an address", () => {
  assert.deepEqual(labels(destinationMenu({ canCopyLink: true })), ["Open", "Copy link"]);
  assert.deepEqual(labels(destinationMenu({ canCopyLink: false })), ["Open"]);
});

test("a channel offers star, mark read, rename, copy, leave and archive in that order", () => {
  const items = channelMenu(channel({ isPrivate: true, unreadCount: 3 }));
  assert.deepEqual(labels(items), ["Open", "Star", "Mark read", "Rename channel", "Copy", "Leave channel", "Archive channel"]);
  assert.deepEqual(navMenuActionIds(items), ["open", "star", "mark-read", "rename", "copy-name", "copy-id", "leave", "archive"]);
  assert.deepEqual(labels(find(items, "copy")?.children ?? []), ["Name", "ID"]);
  assert.equal(find(items, "mark-read")?.disabled, false);
  assert.equal(find(items, "leave")?.destructive, true);
  assert.equal(find(items, "archive")?.destructive, true);
  // Leave starts the destructive group, so Archive does not start a second one.
  assert.equal(find(items, "leave")?.separatorBefore, true);
  assert.equal(find(items, "archive")?.separatorBefore, undefined);
});

test("a starred channel offers Unstar, and a read channel cannot be marked read", () => {
  const items = channelMenu(channel({ starred: true }));
  assert.equal(find(items, "star"), undefined);
  assert.equal(find(items, "unstar")?.label, "Unstar");
  assert.equal(find(items, "mark-read")?.disabled, true);
});

test("#general shows Rename and Archive disabled and can never be left", () => {
  // Disabled even for a member who manages nothing: the row says why nothing happens.
  for (const canManage of [true, false]) {
    const items = channelMenu(channel({ isGeneral: true, isPrivate: true, canManage }));
    assert.equal(find(items, "rename")?.disabled, true);
    assert.equal(find(items, "archive")?.disabled, true);
    assert.equal(find(items, "leave"), undefined);
  }
});

test("an open channel cannot be left, and only a manager renames or archives", () => {
  const open = channelMenu(channel({ isPrivate: false }));
  assert.equal(find(open, "leave"), undefined);
  assert.equal(find(open, "archive")?.separatorBefore, true);

  const member = channelMenu(channel({ isPrivate: true, canManage: false }));
  assert.equal(find(member, "rename"), undefined);
  assert.equal(find(member, "archive"), undefined);
  assert.equal(find(member, "leave")?.label, "Leave channel");
});

test("a channel with no handlers offers only Open and Copy", () => {
  const items = channelMenu(channel({ isPrivate: true, unreadCount: 2, can: NO_CHANNEL_ACTIONS }));
  assert.deepEqual(navMenuActionIds(items), ["open", "copy-name", "copy-id"]);
});

test("a host-bound agent offers its thread, its DM, its host filter and removal", () => {
  const items = agentMenu(agent({ unreadCount: 1 }));
  assert.deepEqual(labels(items), [
    "Open agent",
    "Open DM",
    "Mark read",
    "Rename agent",
    "Filter by Mac mini",
    "Copy",
    "Show in Agents",
    "Remove from workspace",
  ]);
  assert.deepEqual(labels(find(items, "copy")?.children ?? []), ["Link", "Name", "Agent ID", "Thread ID"]);
  assert.equal(find(items, "remove")?.destructive, true);
  assert.equal(find(items, "settings")?.separatorBefore, true);
  assert.equal(find(items, "remove")?.separatorBefore, undefined);
});

test("an agent with no host thread has no DM entry, host filter or thread id", () => {
  const items = agentMenu(agent({ hostBound: false, hostLabel: null, threadId: null }));
  assert.deepEqual(navMenuActionIds(items), ["open", "mark-read", "rename", "copy-link", "copy-name", "copy-id", "settings", "remove"]);
  assert.equal(find(items, "mark-read")?.disabled, true);
});

test("an agent the reader may not manage cannot be renamed or removed", () => {
  const items = agentMenu(agent({ mayManage: false }));
  assert.equal(find(items, "rename"), undefined);
  assert.equal(find(items, "remove"), undefined);
  assert.equal(find(items, "settings")?.label, "Show in Agents");
});

test("the host filter is not offered when the list is already narrowed to that host", () => {
  assert.equal(find(agentMenu(agent({ filteredToHost: true })), "filter-host"), undefined);
  assert.equal(find(agentMenu(agent({ hostLabel: null })), "filter-host"), undefined);
});

test("Remove starts its own group when there is no Agents page entry", () => {
  const items = agentMenu(agent({ can: { ...ALL_AGENT_ACTIONS, settings: false } }));
  assert.equal(find(items, "settings"), undefined);
  assert.equal(find(items, "remove")?.separatorBefore, true);
});

test("a person opens a DM and copies only what is known about them", () => {
  const full = personMenu({ unreadCount: 2, email: "sam@example.com", userId: "user-sam", can: { markRead: true } });
  assert.deepEqual(labels(full), ["Open DM", "Mark read", "Copy"]);
  assert.deepEqual(labels(find(full, "copy")?.children ?? []), ["Email", "User ID"]);

  // A single copy target sits on the menu itself, with no submenu.
  const idOnly = personMenu({ unreadCount: 0, email: null, userId: "user-sam", can: { markRead: false } });
  assert.deepEqual(labels(idOnly), ["Open DM", "Copy user ID"]);
  assert.deepEqual(navMenuActionIds(idOnly), ["open", "copy-id"]);

  const nothing = personMenu({ unreadCount: 0, email: null, userId: null, can: { markRead: false } });
  assert.deepEqual(labels(nothing), ["Open DM"]);
});

test("a group opens, marks read and copies its conversation id", () => {
  const items = groupMenu({ unreadCount: 4, can: { markRead: true } });
  assert.deepEqual(labels(items), ["Open", "Mark read", "Copy conversation ID"]);
  assert.equal(find(items, "mark-read")?.disabled, false);
  assert.deepEqual(navMenuActionIds(groupMenu({ unreadCount: 0, can: { markRead: false } })), ["open", "copy-id"]);
});

test("a host row copies its id and removes the host only when removal is allowed", () => {
  const removable = hostMenu({ canRemove: true });
  assert.deepEqual(labels(removable), ["Copy host ID", "Remove host"]);
  assert.equal(find(removable, "remove")?.destructive, true);
  assert.equal(find(removable, "remove")?.separatorBefore, true);
  assert.deepEqual(labels(hostMenu({ canRemove: false })), ["Copy host ID"]);
});

test("every menu item has a label, and no id repeats within one menu", () => {
  const menus = [
    destinationMenu({ canCopyLink: true }),
    channelMenu(channel({ isPrivate: true, unreadCount: 1 })),
    channelMenu(channel({ isGeneral: true })),
    agentMenu(agent({ unreadCount: 1 })),
    personMenu({ unreadCount: 1, email: "sam@example.com", userId: "user-sam", can: { markRead: true } }),
    groupMenu({ unreadCount: 1, can: { markRead: true } }),
    hostMenu({ canRemove: true }),
  ];
  for (const menu of menus) {
    const ids = navMenuActionIds(menu);
    assert.equal(new Set(ids).size, ids.length, `ids repeat in ${ids.join(", ")}`);
    const walk = (items: readonly NavMenuItem[]) => {
      for (const item of items) {
        assert.ok(item.label.trim().length > 0);
        if (item.children) walk(item.children);
      }
    };
    walk(menu);
  }
});

test("a destination link uses the page's own origin in a browser and the web address on Desktop", () => {
  assert.equal(
    navDestinationLink("/company/brain", { protocol: "https:", origin: "https://commonswarm.com" }, "/app/"),
    "https://commonswarm.com/app/company/brain",
  );
  assert.equal(
    navDestinationLink("usage", { protocol: "http:", origin: "http://localhost:5173" }),
    "http://localhost:5173/usage",
  );
  // Desktop serves the app from a private scheme nobody else can open.
  assert.equal(
    navDestinationLink("/settings/workspace", { protocol: "app:", origin: "app://commonswarm" }),
    "https://commonswarm.com/app/settings/workspace",
  );
  assert.equal(navDestinationLink("/company/files", null), "https://commonswarm.com/app/company/files");
  assert.equal(
    navAgentLink("c1111111-1111-4111-8111-111111111111", { protocol: "https:", origin: "https://commonswarm.com" }, "/app/"),
    "https://commonswarm.com/app/company/roster?agent=c1111111-1111-4111-8111-111111111111",
  );
  assert.equal(
    navAgentLink("c1111111-1111-4111-8111-111111111111", { protocol: "app:", origin: "app://commonswarm" }),
    "https://commonswarm.com/app/company/roster?agent=c1111111-1111-4111-8111-111111111111",
  );
  assert.equal(navAgentLink("   ", null), null);
});

test("every destination has an absolute route", () => {
  for (const path of Object.values(NAV_DESTINATION_PATHS)) assert.match(path, /^\/[a-z/]+$/);
  assert.equal(NAV_DESTINATION_PATHS.settings, "/settings/workspace");
  assert.equal(NAV_DESTINATION_PATHS.usage, "/usage");
});
