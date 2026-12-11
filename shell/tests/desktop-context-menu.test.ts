/**
 * The native context menu on Desktop.
 *
 * The renderer names the items and the main process draws them, so the request is untrusted
 * input: it is read strictly and bounded before any of it reaches the system menu.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  CONTEXT_MENU_LIMITS,
  buildContextMenuTemplate,
  parseContextMenuRequest,
  showDesktopContextMenu,
  type ContextMenuTemplateItem,
  type DesktopContextMenuRequest,
} from "../apps/desktop/src/context-menu.ts";
import { DesktopIpcSecurityError, type IpcEventLike } from "../apps/desktop/src/ipc-guard.ts";
import { registerStockDesktopBridge } from "../apps/desktop/src/upstream-shims/stock-desktop.ts";
import { createStockDesktopApi } from "../apps/desktop/src/upstream-shims/stock-preload.ts";
import * as channels from "../apps/desktop/upstream/src/ipc/channels.ts";

function refuses(raw: unknown, why: string): void {
  assert.throws(
    () => parseContextMenuRequest(raw),
    (error: unknown) =>
      error instanceof DesktopIpcSecurityError && error.code === "invalid_payload" && error.message === "Invalid context menu.",
    why,
  );
}

test("a well-formed request is read as given", () => {
  const request = parseContextMenuRequest({
    items: [
      { id: "open", label: "Open" },
      { id: "mark-read", label: "Mark read", disabled: true },
      {
        id: "copy",
        label: "Copy",
        separatorBefore: true,
        children: [
          { id: "copy-name", label: "Name" },
          { id: "copy-id", label: "ID", detail: "abc" },
        ],
      },
      { id: "remove", label: "Remove", destructive: true, icon: "trash", checked: false },
      { id: "group", label: "Group", header: true, children: [] },
    ],
    position: { x: 12.5, y: 40 },
    source: "keyboard",
  });
  assert.deepEqual(request, {
    items: [
      { id: "open", label: "Open" },
      { id: "mark-read", label: "Mark read", disabled: true },
      {
        id: "copy",
        label: "Copy",
        separatorBefore: true,
        children: [
          { id: "copy-name", label: "Name" },
          { id: "copy-id", label: "ID", detail: "abc" },
        ],
      },
      // A picture is accepted and not drawn. An empty submenu is dropped.
      { id: "remove", label: "Remove", destructive: true, checked: false },
      { id: "group", label: "Group", header: true },
    ],
    position: { x: 12.5, y: 40 },
    source: "keyboard",
  });
});

test("a missing or off-page position opens the menu at the pointer", () => {
  const items = [{ id: "open", label: "Open" }];
  assert.deepEqual(parseContextMenuRequest({ items }), { items, position: null, source: null });
  assert.equal(parseContextMenuRequest({ items, position: null, source: null }).position, null);
  for (const position of [{ x: -1, y: 4 }, { x: 4, y: -1 }, { x: Number.NaN, y: 4 }, { x: 4, y: Number.POSITIVE_INFINITY }]) {
    assert.equal(parseContextMenuRequest({ items, position }).position, null);
  }
});

test("anything the main process does not know is refused", () => {
  const item = { id: "open", label: "Open" };
  refuses(null, "no request");
  refuses("open", "a string");
  refuses([item], "a bare list");
  refuses({}, "no items");
  refuses({ items: "open" }, "items is not a list");
  refuses({ items: [item], extra: true }, "an unknown request key");
  refuses({ items: [null] }, "an item that is not an object");
  refuses({ items: [[item]] }, "an item that is a list");
  refuses({ items: [{ ...item, run: "rm -rf" }] }, "an unknown item key");
  refuses({ items: [{ label: "Open" }] }, "no id");
  refuses({ items: [{ id: "", label: "Open" }] }, "an empty id");
  refuses({ items: [{ id: "open", label: "" }] }, "an empty label");
  refuses({ items: [{ id: 7, label: "Open" }] }, "an id that is not text");
  refuses({ items: [{ ...item, disabled: "yes" }] }, "a flag that is not a boolean");
  refuses({ items: [{ ...item, icon: {} }] }, "a picture that is not text");
  refuses({ items: [{ ...item, children: {} }] }, "children that are not a list");
  refuses({ items: [item], position: [1, 2] }, "a position that is a list");
  refuses({ items: [item], position: { x: 1 } }, "a position with no y");
  refuses({ items: [item], position: { x: "1", y: 2 } }, "a position that is not numeric");
  refuses({ items: [item], position: { x: 1, y: 2, z: 3 } }, "an unknown position key");
  refuses({ items: [item], source: "touch" }, "an unknown source");
  // A class instance could carry getters; only plain objects are read.
  refuses(new (class Request { items = [item]; })(), "a request that is not a plain object");
});

test("control characters cannot forge a second line or hide text", () => {
  for (const label of ["Open\nDelete everything", "Open\u0000", "Open\u001b[31m", "Open\u007f", "\tOpen"]) {
    refuses({ items: [{ id: "open", label }] }, JSON.stringify(label));
  }
  refuses({ items: [{ id: "open\n", label: "Open" }] }, "a control character in an id");
  refuses({ items: [{ id: "open", label: "Open", detail: "a\rb" }] }, "a control character in a detail");
});

test("size, count and depth are bounded", () => {
  const item = { id: "open", label: "Open" };
  assert.equal(parseContextMenuRequest({ items: [{ id: "open", label: "x".repeat(CONTEXT_MENU_LIMITS.text) }] }).items.length, 1);
  refuses({ items: [{ id: "open", label: "x".repeat(CONTEXT_MENU_LIMITS.text + 1) }] }, "a label that is too long");
  refuses({ items: [{ id: "x".repeat(CONTEXT_MENU_LIMITS.id + 1), label: "Open" }] }, "an id that is too long");

  const many = (count: number) => Array.from({ length: count }, (_, index) => ({ id: `item-${index}`, label: `Item ${index}` }));
  assert.equal(parseContextMenuRequest({ items: many(CONTEXT_MENU_LIMITS.items) }).items.length, CONTEXT_MENU_LIMITS.items);
  refuses({ items: many(CONTEXT_MENU_LIMITS.items + 1) }, "too many items");
  // The count covers submenu items too.
  refuses(
    { items: [{ id: "more", label: "More", children: many(CONTEXT_MENU_LIMITS.items) }] },
    "too many items across levels",
  );

  const nest = (depth: number): unknown => (depth <= 1 ? [item] : [{ id: `level-${depth}`, label: "More", children: nest(depth - 1) }]);
  assert.equal(parseContextMenuRequest({ items: nest(CONTEXT_MENU_LIMITS.depth) }).items.length, 1);
  refuses({ items: nest(CONTEXT_MENU_LIMITS.depth + 1) }, "a menu that is too deep");

  // Sparse arrays must never bypass the item budget or reach template construction with holes.
  refuses({ items: new Array(CONTEXT_MENU_LIMITS.items + 1) }, "top-level empty sparse array exceeding budget");
  const topSparseOverBudget: unknown[] = [];
  topSparseOverBudget[0] = item;
  topSparseOverBudget[CONTEXT_MENU_LIMITS.items + 50] = { id: "tail", label: "Tail" };
  refuses({ items: topSparseOverBudget }, "top-level sparse array with declared length > 200");

  const topHoleLeading: unknown[] = [];
  topHoleLeading[1] = item;
  refuses({ items: topHoleLeading }, "top-level sparse array with leading hole within budget");

  const topHoleMiddle: unknown[] = [item];
  topHoleMiddle[2] = { id: "two", label: "Two" };
  refuses({ items: topHoleMiddle }, "top-level sparse array with middle hole within budget");

  const topHoleTrailing: unknown[] = [item];
  topHoleTrailing.length = 2;
  refuses({ items: topHoleTrailing }, "top-level sparse array with trailing hole within budget");

  const nestedSparseOverBudget: unknown[] = [];
  nestedSparseOverBudget[0] = item;
  nestedSparseOverBudget[CONTEXT_MENU_LIMITS.items + 10] = { id: "nested-tail", label: "Nested tail" };
  refuses(
    { items: [{ id: "more", label: "More", children: nestedSparseOverBudget }] },
    "nested submenu sparse array with declared length > 200",
  );
  refuses(
    { items: [{ id: "more", label: "More", children: new Array(CONTEXT_MENU_LIMITS.items) }] },
    "nested submenu sparse array exceeding remaining budget",
  );

  const nestedHoleWithinBudget: unknown[] = [item];
  nestedHoleWithinBudget[2] = { id: "nested-two", label: "Nested two" };
  refuses(
    { items: [{ id: "more", label: "More", children: nestedHoleWithinBudget }] },
    "nested submenu sparse array with hole within budget",
  );

  const nestedTrailingHole: unknown[] = [item];
  nestedTrailingHole.length = 2;
  refuses(
    { items: [{ id: "more", label: "More", children: nestedTrailingHole }] },
    "nested submenu sparse array with trailing hole within budget",
  );
});

function shape(template: readonly ContextMenuTemplateItem[]): unknown[] {
  return template.map((item) =>
    item.type === "separator"
      ? "---"
      : {
          label: item.label,
          enabled: item.enabled,
          ...(item.type ? { type: item.type, checked: item.checked } : {}),
          ...(item.sublabel ? { sublabel: item.sublabel } : {}),
          ...(item.submenu ? { submenu: shape(item.submenu) } : {}),
          clickable: typeof item.click === "function",
        },
  );
}

test("the system menu groups, disables and nests the way the request says", () => {
  const picked: string[] = [];
  const template = buildContextMenuTemplate(
    [
      { id: "open", label: "Open" },
      { id: "mark-read", label: "Mark read", disabled: true },
      { id: "copy", label: "Copy", separatorBefore: true, children: [{ id: "copy-id", label: "ID", detail: "abc" }] },
      { id: "starred", label: "Starred", checked: true },
      { id: "head", label: "Danger", header: true },
      { id: "remove", label: "Remove & forget", destructive: true, separatorBefore: true },
    ],
    (id) => picked.push(id),
  );
  assert.deepEqual(shape(template), [
    { label: "Open", enabled: true, clickable: true },
    { label: "Mark read", enabled: false, clickable: true },
    "---",
    { label: "Copy", enabled: true, submenu: [{ label: "ID", enabled: true, sublabel: "abc", clickable: true }], clickable: false },
    { label: "Starred", enabled: true, type: "checkbox", checked: true, clickable: true },
    // A header cannot be picked.
    { label: "Danger", enabled: false, clickable: false },
    "---",
    // The system reads a single & as a mnemonic marker, so it is doubled.
    { label: "Remove && forget", enabled: true, clickable: true },
  ]);
  template[0]?.click?.();
  template[3]?.submenu?.[0]?.click?.();
  template.at(-1)?.click?.();
  assert.deepEqual(picked, ["open", "copy-id", "remove"]);
});

test("a destructive item is set apart once, and never by a leading or doubled separator", () => {
  const plain = buildContextMenuTemplate(
    [
      { id: "open", label: "Open" },
      { id: "leave", label: "Leave", destructive: true },
      { id: "archive", label: "Archive", destructive: true },
    ],
    () => undefined,
  );
  assert.deepEqual(plain.map((item) => item.type ?? item.label), ["Open", "separator", "Leave", "Archive"]);

  const first = buildContextMenuTemplate(
    [{ id: "remove", label: "Remove", destructive: true, separatorBefore: true }],
    () => undefined,
  );
  assert.deepEqual(first.map((item) => item.type ?? item.label), ["Remove"]);

  const grouped = buildContextMenuTemplate(
    [
      { id: "open", label: "Open" },
      { id: "copy", label: "Copy", separatorBefore: true },
      { id: "remove", label: "Remove", destructive: true },
    ],
    () => undefined,
  );
  assert.deepEqual(grouped.map((item) => item.type ?? item.label), ["Open", "separator", "Copy", "Remove"]);
});

interface PopupCall {
  readonly window?: unknown;
  readonly x?: number;
  readonly y?: number;
  readonly sourceType?: string;
  readonly callback: () => void;
}

function fakeMenu() {
  const popups: PopupCall[] = [];
  const templates: Array<readonly ContextMenuTemplateItem[]> = [];
  return {
    popups,
    templates,
    port: {
      buildFromTemplate(template: readonly ContextMenuTemplateItem[]) {
        templates.push(template);
        return { popup: (options: PopupCall) => void popups.push(options) };
      },
    },
  };
}

const REQUEST: DesktopContextMenuRequest = {
  items: [{ id: "open", label: "Open" }, { id: "remove", label: "Remove", destructive: true }],
  position: { x: 10.4, y: 21.6 },
  source: "mouse",
};

test("the menu opens on the app window at the asked place, scaled by the page zoom", async () => {
  const menu = fakeMenu();
  const window = { id: "main" };
  const pending = showDesktopContextMenu(menu.port, REQUEST, { window, zoomFactor: 1.5 });
  assert.equal(menu.popups.length, 1);
  assert.equal(menu.popups[0]?.window, window);
  assert.equal(menu.popups[0]?.x, 15);
  assert.equal(menu.popups[0]?.y, 32);
  assert.equal(menu.popups[0]?.sourceType, "mouse");
  menu.templates[0]?.[0]?.click?.();
  assert.equal(await pending, "open");
});

test("closing the menu on nothing answers null, and the first answer wins", async () => {
  const closed = fakeMenu();
  const pendingClosed = showDesktopContextMenu(closed.port, REQUEST, { window: {}, zoomFactor: 1 });
  closed.popups[0]?.callback();
  assert.equal(await pendingClosed, null);

  // The system reports the close after a pick as well; the pick stands.
  const picked = fakeMenu();
  const pendingPicked = showDesktopContextMenu(picked.port, REQUEST, { window: {}, zoomFactor: 1 });
  picked.templates[0]?.at(-1)?.click?.();
  picked.popups[0]?.callback();
  assert.equal(await pendingPicked, "remove");
});

test("no position opens at the pointer, a bad zoom reads as 1, and an empty menu is never drawn", async () => {
  const atPointer = fakeMenu();
  void showDesktopContextMenu(atPointer.port, { ...REQUEST, position: null, source: null }, { window: {}, zoomFactor: 2 });
  assert.equal("x" in (atPointer.popups[0] ?? {}), false);
  assert.equal("y" in (atPointer.popups[0] ?? {}), false);
  assert.equal("sourceType" in (atPointer.popups[0] ?? {}), false);

  for (const zoomFactor of [0, -2, Number.NaN, Number.POSITIVE_INFINITY]) {
    const menu = fakeMenu();
    void showDesktopContextMenu(menu.port, REQUEST, { window: {}, zoomFactor });
    assert.equal(menu.popups[0]?.x, 10, String(zoomFactor));
    assert.equal(menu.popups[0]?.y, 21, String(zoomFactor));
  }

  const empty = fakeMenu();
  assert.equal(await showDesktopContextMenu(empty.port, { items: [], position: null, source: null }, { window: {}, zoomFactor: 1 }), null);
  assert.equal(empty.popups.length, 0);
});

function bridge(showContextMenu?: (request: DesktopContextMenuRequest) => Promise<string | null>) {
  const handlers = new Map<string, (event: IpcEventLike, ...args: unknown[]) => Promise<unknown>>();
  const mainFrame = { url: "app://commonswarm/app/" };
  const shell = { mainFrame };
  registerStockDesktopBridge({
    handle: (name, handler) => void handlers.set(name, handler),
    getShell: () => shell,
    origins: new Set(["app://commonswarm"]),
    dispatch: async () => ({ ok: true, data: null }) as never,
    updater: {} as never,
    revealWindow: () => undefined,
    pickFolder: async () => null,
    ...(showContextMenu ? { showContextMenu } : {}),
  });
  const handler = handlers.get(channels.CONTEXT_MENU_CHANNEL);
  assert.ok(handler, "the context menu channel is registered");
  return { handler, shell, event: { sender: shell, senderFrame: mainFrame } as IpcEventLike };
}

test("the bridge draws only a strictly read request from the app's own top frame", async () => {
  const seen: DesktopContextMenuRequest[] = [];
  const { handler, shell, event } = bridge(async (request) => {
    seen.push(request);
    return "remove";
  });

  assert.equal(await handler(event, { items: REQUEST.items, position: REQUEST.position, source: "mouse" }), "remove");
  assert.deepEqual(seen, [REQUEST]);

  // A malformed request never reaches the system menu.
  await assert.rejects(
    handler(event, { items: [{ id: "open", label: "Open\nDelete" }] }),
    (error: unknown) => error instanceof DesktopIpcSecurityError && error.code === "invalid_payload",
  );
  await assert.rejects(
    handler(event, { items: REQUEST.items }, { x: 1, y: 2 }),
    (error: unknown) => error instanceof DesktopIpcSecurityError && error.code === "invalid_payload",
  );
  // Another window, or another frame of the app window, is refused before the request is read.
  await assert.rejects(
    handler({ sender: {}, senderFrame: shell.mainFrame } as IpcEventLike, { items: REQUEST.items }),
    (error: unknown) => error instanceof DesktopIpcSecurityError && error.code === "untrusted_sender",
  );
  await assert.rejects(
    handler({ sender: shell, senderFrame: { url: "app://commonswarm/app/" } } as IpcEventLike, { items: REQUEST.items }),
    (error: unknown) => error instanceof DesktopIpcSecurityError && error.code === "untrusted_frame",
  );
  assert.equal(seen.length, 1);
});

test("a build with no menu port answers null instead of failing", async () => {
  const { handler, event } = bridge();
  assert.equal(await handler(event, { items: REQUEST.items }), null);
});

test("the preload sends one object on the context menu channel", async () => {
  const calls: Array<readonly [string, ...unknown[]]> = [];
  const api = createStockDesktopApi(
    {
      invoke: async (channel: string, ...args: unknown[]) => {
        calls.push([channel, ...args]);
        return "open";
      },
      on: () => undefined,
      removeListener: () => undefined,
      send: () => undefined,
      sendSync: () => undefined,
    } as never,
    {
      customFrontendEnabled: false,
      config: null,
      branding: {} as never,
      relayTelemetryEnabled: false,
      platform: "darwin",
      languages: ["en-US"],
    } as never,
  ) as unknown as {
    showContextMenu(items: unknown, position?: unknown, source?: unknown): Promise<string | null>;
  };

  assert.equal(await api.showContextMenu(REQUEST.items, REQUEST.position, "mouse"), "open");
  assert.equal(await api.showContextMenu(REQUEST.items), "open");
  assert.deepEqual(calls, [
    [channels.CONTEXT_MENU_CHANNEL, { items: REQUEST.items, position: REQUEST.position, source: "mouse" }],
    [channels.CONTEXT_MENU_CHANNEL, { items: REQUEST.items }],
  ]);
  // What the preload sends is what the main process reads.
  assert.deepEqual(parseContextMenuRequest(calls[0]?.[1]), REQUEST);
});
