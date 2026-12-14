import assert from "node:assert/strict";
import test from "node:test";
import {
  setStockSettingsScope,
  sidebarSettingsForView,
  stockSettingsGeneration,
  stockSettingsStorage as store,
} from "../apps/web/src/upstream-shims/lib/stock-settings-storage.ts";

test("the same view keeps only presentation choices across client settings hydration", () => {
  const defaults = {
    sidebarRowLayout: {}, sidebarWorkingShelfEnabled: true, boringSidebarEnabled: false,
    projectDirectory: "", sidebarProjectGroupingOverrides: {}, sidebarUnknown: "",
  };
  const local = {
    sidebarRowLayout: { top: ["title"] }, sidebarWorkingShelfEnabled: false, boringSidebarEnabled: true,
    projectDirectory: "/private", sidebarProjectGroupingOverrides: { "/private": "a" }, sidebarUnknown: "private",
  };
  assert.deepEqual(sidebarSettingsForView(defaults, local), {
    ...defaults, sidebarRowLayout: { top: ["title"] }, sidebarWorkingShelfEnabled: false, boringSidebarEnabled: true,
  });
  assert.deepEqual(defaults.sidebarRowLayout, {});
});

test("switching agents preserves only this view's shelf and group choices", (t) => {
  const notifications: Array<string | null> = [];
  class TestStorageEvent {
    readonly key: string | null;
    constructor(_type: string, init: StorageEventInit) {
      this.key = init.key ?? null;
    }
  }
  const win = { dispatchEvent: (event: TestStorageEvent) => notifications.push(event.key) };
  for (const [name, value] of Object.entries({ window: win, StorageEvent: TestStorageEvent })) {
    const previous = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { value, configurable: true });
    t.after(() => {
      if (previous) Object.defineProperty(globalThis, name, previous);
      else Reflect.deleteProperty(globalThis, name);
    });
  }

  const view = "one/workspace/1";
  const shared = [
    "commonswarm:sidebar:settled-expanded",
    "commonswarm:sidebar:snoozed-expanded",
    "commonswarm:sidebar:working-expanded",
    "commonswarm:sidebar:collapsed-groups",
    ["t3", "code:sidebar:working-expanded"].join(""),
  ];
  const privateKeys = [
    "commonswarm:sidebar:unknown",
    "commonswarm:sidebar:collapsed-groups:other",
    "other:sidebar:settled-expanded",
    "commonswarm:client-settings:v1",
    "commonswarm:right-panel-state:v1",
  ];
  setStockSettingsScope(undefined, view);
  for (const key of shared) store.setItem(key, "chosen");
  setStockSettingsScope("agent-a", view);
  const generation = stockSettingsGeneration();
  for (const key of privateKeys) store.setItem(key, "private");
  notifications.length = 0;
  setStockSettingsScope("agent-a", view);
  assert.equal(stockSettingsGeneration(), generation);
  assert.deepEqual(notifications, []);
  for (const key of privateKeys) assert.equal(store.getItem(key), "private");

  setStockSettingsScope("agent-b", view);
  assert.equal(stockSettingsGeneration(), generation + 1);
  assert.deepEqual(notifications, privateKeys);
  for (const key of privateKeys) assert.equal(store.getItem(key), null);
  setStockSettingsScope(undefined, view);
  for (const key of shared) assert.equal(store.getItem(key), "chosen");

  for (const next of ["one/workspace/2", "one/another/2", "two/another/2", undefined]) {
    for (const key of shared) store.setItem(key, "chosen");
    setStockSettingsScope(undefined, next);
    assert.equal(notifications.at(-1), null);
    for (const key of shared) assert.equal(store.getItem(key), null);
  }
  setStockSettingsScope("stale", undefined);
  for (const key of [...shared, ...privateKeys]) {
    store.setItem(key, "stale");
    assert.equal(store.getItem(key), null);
  }
});
