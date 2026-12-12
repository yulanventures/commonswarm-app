import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  formatRunStateLabel,
  getMobileComposerCapabilities,
} from "../apps/mobile/src/agent-dm-model.ts";
import { selectOwnedRosterAgents } from "../apps/mobile/src/lib/mobile-surfaces-model.ts";
import { deriveComposerToolbarState } from "../apps/mobile/src/lib/work-log-model.ts";
import { AgentThreadStore, type AgentThreadStoreState } from "../packages/session-client/src/index.ts";

function makeThreadState(overrides: Partial<AgentThreadStoreState>): AgentThreadStoreState {
  const store = new AgentThreadStore({
    apiUrl: "https://api.example.com",
    anonKey: "test",
    pinned: {
      userId: "viewer",
      loginId: "login",
      workspaceId: "workspace",
      viewGeneration: 1,
      isCurrent: () => true,
    },
    binding: null,
    device: null,
    getAccessToken: async () => "test",
  });
  const snapshot = store.getSnapshot();
  store.dispose();
  return { ...snapshot, ...overrides };
}

test("not_owner fallback disables all mobile composer capabilities", () => {
  const state = makeThreadState({ mode: "async_fallback", fallbackReason: "not_owner" });
  assert.deepEqual(getMobileComposerCapabilities(state), {
    mode: "async_fallback",
    canSend: false,
    canQueueOffline: false,
    canSteer: false,
    canInterrupt: false,
    canCancelHostQueue: false,
    canSwitchModel: false,
    primaryActionLabel: "Send",
  });
});

test("owner fallback and live DMs keep their composer capabilities", () => {
  for (const fallbackReason of ["unbound", "new_thread_placement"] as const) {
    const state = makeThreadState({ mode: "async_fallback", fallbackReason });
    assert.equal(getMobileComposerCapabilities(state).canSend, true, fallbackReason);
  }
  const live = makeThreadState({
    mode: "live_owner",
    fallbackReason: null,
    connected: true,
    hostOnline: true,
    runState: "working",
  });
  assert.deepEqual(getMobileComposerCapabilities(live), {
    mode: "live_owner",
    canSend: true,
    canQueueOffline: false,
    canSteer: true,
    canInterrupt: true,
    canCancelHostQueue: true,
    canSwitchModel: true,
    primaryActionLabel: "Queue",
  });
});

test("only an explicit not_owner fallback is labeled Owner only", () => {
  assert.equal(formatRunStateLabel("async_fallback", "offline", "not_owner"), "Owner only");
  assert.equal(formatRunStateLabel("async_fallback", "offline"), "Direct");
  assert.equal(formatRunStateLabel("async_fallback", "offline", "unbound"), "Direct");
});

test("the fallback toolbar blocks not_owner and preserves unbound sending", () => {
  const input = {
    isOwnerLane: false,
    hostThreadAligned: false,
    hasSwitchableModelChoices: false,
  };
  const denied = makeThreadState({ mode: "async_fallback", fallbackReason: "not_owner" });
  const unbound = makeThreadState({ mode: "async_fallback", fallbackReason: "unbound" });
  assert.equal(deriveComposerToolbarState({ ...input, state: denied }).canSend, false);
  assert.equal(deriveComposerToolbarState({ ...input, state: unbound }).canSend, true);
  assert.equal(deriveComposerToolbarState({ ...input, state: unbound, readOnly: true }).canSend, false);
});

test("owned roster agents retain their order and require a nonblank viewer ID", () => {
  const roster = [
    { principalId: "first", ownerUserId: " VIEWER " },
    { principalId: "second", ownerUserId: "other" },
    { principalId: "third", ownerUserId: "viewer" },
  ];
  const owned = selectOwnedRosterAgents(roster, " Viewer ");
  assert.deepEqual(owned, [roster[0], roster[2]]);
  assert.ok(Object.isFrozen(owned));
  for (const viewerId of [null, undefined, "  "]) {
    const empty = selectOwnedRosterAgents([...roster, { principalId: "blank", ownerUserId: "" }], viewerId);
    assert.deepEqual(empty, []);
    assert.ok(Object.isFrozen(empty));
  }
});

test("mobile channel agent chips use the owned roster selector", () => {
  const source = readFileSync(
    new URL("../apps/mobile/src/surfaces/MobileChannelsView.tsx", import.meta.url),
    "utf8",
  );
  assert.match(source, /selectOwnedRosterAgents\(/);
  assert.doesNotMatch(source, /workspaceState\.roster\.map\(/);
});
