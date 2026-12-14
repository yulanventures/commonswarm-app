import { mobileInbox, threadDestination } from "../apps/mobile/src/lib/mobile-inbox.ts";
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

test("one inbox preserves native thread identity, human chat, group messages and external agents", () => {
  const binding = { principalId: "native", deviceId: "mac", environmentId: "stock-a", threadId: "thread-1" };
  const input = {
    scope: "current", viewerId: "me",
    status: { scopeKey: "current", threads: [binding], pairingStatesByDeviceId: { mac: "ready" as const } },
    registry: [{ id: "stock-a", hostId: "mac", seatId: "native", threadId: "thread-1", presence: "connected" as const }],
    threads: [
      { environmentId: "other", id: "thread-1", title: "Foreign title", updatedAt: "" },
      { environmentId: "stock-a", id: "thread-1", title: "Original task", updatedAt: "2026-12-13" },
    ],
    ownedAgents: [
      { principalId: "native", name: "Alex" },
      { principalId: "external", name: "Alex" },
      { principalId: "new-agent", name: "New" },
    ],
    members: ["ME", "alex", "new-person", "former"].map(userId => ({
      userId, displayName: "Alex", revokedAt: userId === "former" ? "yesterday" : null,
    })),
    conversations: [
      { kind: "dm" as const, conversationId: "old", peerAgentId: "NATIVE" },
      { kind: "dm" as const, conversationId: "bot", peerAgentId: "external" },
      { kind: "dm" as const, conversationId: "human", peerUserId: "ALEX" },
      { kind: "group_dm" as const, conversationId: "group", soleActiveAgentId: "native" },
    ].map(c => ({ ...c, title: "Alex", participantNames: ["Alex"], lastActivityAt: null, unreadCount: 2 })),
  };
  const result = mobileInbox(input);
  assert.deepEqual(result.rows.map(row => row.key).sort(), ["agent:new-agent", "dm:bot", "dm:group", "dm:human", "thread:stock-a"]);
  assert.deepEqual(result.rows[0]?.target, { kind: "thread", binding });
  assert.equal(result.rows[0]?.detail, "Original task");
  assert.equal(result.rows[0]?.unreadCount, 2);
  assert.deepEqual(result.contacts.map(row => row.target), [{ kind: "user", userId: "new-person" }]);
  assert.deepEqual(result.rows.find(row => row.key === "dm:bot")?.target, { kind: "conversation", conversationId: "bot" });
  const offline = mobileInbox({ ...input, registry: [] });
  assert.equal(offline.rows.some(row => row.key === "dm:old"), false);
  assert.equal(offline.rows.find(row => row.key === "thread:stock-a")?.detail, "Reconnect host");
  for (const scope of [null, "new-login"]) {
    assert.equal(mobileInbox({ ...input, scope }).rows.some(row => row.target.kind === "thread"), false);
  }
  assert.equal(mobileInbox({ ...input, ownedAgents: [] }).rows.some(row => row.target.kind === "thread"), false);
});

test("a native DM only opens the original thread on the live, current registration", () => {
  const binding = { principalId: "a", deviceId: "mac", environmentId: "stock-v1", threadId: "t" };
  const status = { scopeKey: "s", threads: [binding], pairingStatesByDeviceId: { mac: "ready" as const } };
  const entry = { id: "stock-v1", hostId: "mac", seatId: "a", threadId: "t", presence: "connected" as const };
  assert.deepEqual(threadDestination(binding, "s", status, [entry]), { environmentId: "stock-v1", threadId: "t" });
  for (const change of [
    { hostId: "other" }, { seatId: "b" }, { id: "stock-v2" }, { threadId: "another" },
    { presence: "connecting" as const }, { presence: "offline" as const },
  ]) {
    assert.equal(threadDestination(binding, "s", status, [{ ...entry, ...change }]), null);
  }
  assert.equal(threadDestination(binding, "s", { ...status, threads: [] }, [entry]), null);
  assert.equal(threadDestination(binding, "s", { ...status, pairingStatesByDeviceId: { mac: "key_revoked" } }, [entry]), null);
  assert.equal(threadDestination(binding, "other", status, [entry]), null);
  assert.equal(threadDestination(binding, null, status, [entry]), null);
});
