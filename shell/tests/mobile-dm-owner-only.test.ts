import {
  channelAuthorThreads, connectionIssue, currentThreadAttempt, groupAgentRows, mobileInbox, threadDestination, threadRegistration,
} from "../apps/mobile/src/lib/mobile-inbox.ts";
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
    { principalId: "third", ownerUserId: "viewer", transport: "local", isThreadAgent: true },
    { principalId: "retired", ownerUserId: "viewer", transport: "local", isThreadAgent: false },
    { principalId: "external", ownerUserId: "viewer", transport: "hosted_mcp" },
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

test("mobile taps recheck ownership and never create an agent DM", () => {
  const source = readFileSync(
    new URL("../apps/mobile/src/surfaces/MobileChannelsView.tsx", import.meta.url),
    "utf8",
  );
  assert.match(source, /selectOwnedRosterAgents\(/);
  assert.doesNotMatch(source, /workspaceState\.roster\.map\(|openAgentDirectMessage|resolveForAgent/);
});

test("the inbox has native threads and people only, even before discovery and after a scope change", () => {
  const binding = { principalId: "native", deviceId: "mac", environmentId: "stock-a", threadId: "thread-1" };
  const input = {
    scope: "current", viewerId: "me",
    status: {
      scopeKey: "current", threads: [binding], pairingStatesByDeviceId: { mac: "ready" as const },
      devices: [{ deviceId: "mac", label: "Studio Mac" }],
    },
    registry: [{ id: "stock-a", hostId: "mac", seatId: "native", threadId: "thread-1", presence: "connected" as const }],
    threads: [
      { environmentId: "other", id: "thread-1", title: "Foreign title", updatedAt: "" },
      { environmentId: "stock-a", id: "thread-1", title: "Original task", updatedAt: "2026-12-13", unread: true },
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
      { kind: "group_dm" as const, conversationId: "collapsed", soleActiveAgentId: "native" },
      { kind: "group_dm" as const, conversationId: "group" },
      { kind: "dm" as const, conversationId: "self", peerUserId: "ME" },
      { kind: "dm" as const, conversationId: "orphan" },
    ].map(c => ({ ...c, title: "Alex", participantNames: ["Alex"], lastActivityAt: null, unreadCount: 2 })),
  };
  const result = mobileInbox(input);
  const author = { kind: "agent" as const, id: "NATIVE", displayName: "Alex" };
  const signal = { workspaceId: "workspace", channelId: "general", author };
  const resolve = channelAuthorThreads(result.rows, "workspace");
  assert.deepEqual(resolve(signal)?.target, { kind: "thread", binding });
  assert.equal(resolve(signal)?.computer?.label, "Studio Mac");
  assert.equal(resolve({ ...signal, channelId: null }), null);
  assert.equal(resolve({ ...signal, workspaceId: "other" }), null);
  assert.equal(resolve({ ...signal, author: { ...author, kind: "user" } }), null);
  assert.equal(resolve({ ...signal, author: { ...author, id: "external" } }), null);
  assert.equal(channelAuthorThreads(result.rows, null)(signal), null);
  assert.deepEqual(result.rows.map(row => row.key).sort(), ["dm:group", "dm:human", "thread:stock-a"]);
  assert.deepEqual(result.rows[0]?.target, { kind: "thread", binding });
  assert.equal(result.rows[0]?.title, "Original task");
  assert.deepEqual(result.rows[0]?.computer, { id: "mac", label: "Studio Mac" });
  const agents = groupAgentRows(result.rows);
  assert.deepEqual(agents.get("mac")?.rows.map((row) => row.key), ["thread:stock-a"]);
  assert.equal(agents.size, 1);
  assert.equal(result.rows[0]?.unreadCount, 1);
  assert.equal(mobileInbox({ ...input, threads: [] }).rows.find(row => row.agent)?.unreadCount, 0);
  assert.deepEqual(result.contacts.map(row => row.target), [{ kind: "user", userId: "new-person" }]);
  assert.deepEqual(result.rows.find(row => row.key === "dm:human")?.target, { kind: "conversation", conversationId: "human" });
  const offline = mobileInbox({ ...input, registry: [] });
  assert.equal(offline.rows.some(row => row.key === "dm:old"), false);
  assert.equal(offline.rows.find(row => row.key === "thread:stock-a")?.detail, "Connecting");
  const disconnected = mobileInbox({ ...input, registry: [{ ...input.registry[0]!, presence: "offline" }] });
  assert.equal(disconnected.rows.find(row => row.key === "thread:stock-a")?.detail, "Offline");
  const sameLabel = mobileInbox({
    ...input,
    status: {
      ...input.status,
      devices: [...input.status.devices, { deviceId: "other", label: "Studio Mac" }],
      threads: [...input.status.threads, { ...binding, environmentId: "stock-b", deviceId: "other" }],
      pairingStatesByDeviceId: { mac: "ready", other: "identity_changed" },
    },
  });
  const groups = groupAgentRows(sameLabel.rows);
  assert.equal(channelAuthorThreads(sameLabel.rows, "workspace")(signal), null, "never guess a computer");
  assert.equal(groups.size, 2);
  assert.equal(groups.get("other")?.rows[0]?.detail, "Computer identity changed");
  assert.equal(groups.get("other")?.rows[0]?.unreadCount, 0);
  const earlier = mobileInbox({
    ...input,
    status: {
      ...input.status,
      devices: [...input.status.devices, { deviceId: "earlier", label: "Studio Mac", olderInstallation: true }],
      threads: [{ ...binding, environmentId: "past", deviceId: "earlier" }, binding],
      pairingStatesByDeviceId: { mac: "ready", earlier: "host_update_required" },
    },
  });
  assert.deepEqual([...groupAgentRows(earlier.rows).keys()], ["mac"]);
  assert.deepEqual(channelAuthorThreads(earlier.rows, "workspace")(signal)?.target, { kind: "thread", binding });
  assert.equal(earlier.rows.some((item) => item.key === "thread:past"), false);
  assert.deepEqual(earlier.rows, result.rows);
  assert.equal(connectionIssue("host_update_required"), "Waiting for computer");
  for (const restricted of [
    mobileInbox({ ...input, isChannelOnly: (environmentId) => environmentId === "stock-a" }),
    mobileInbox({ ...input, status: { ...input.status, threads: [] } }),
    mobileInbox({ ...input, scope: null }),
    mobileInbox({ ...input, scope: "new-login" }),
    mobileInbox({ ...input, ownedAgents: [] }),
    mobileInbox({ ...input, status: { ...input.status, threads: [{ ...binding, threadId: "" }] } }),
  ]) {
    assert.deepEqual(restricted.rows.map((r) => r.key).sort(), ["dm:group", "dm:human"]);
    assert.equal(groupAgentRows(restricted.rows).size, 0);
    assert.equal(channelAuthorThreads(restricted.rows, "workspace")(signal), null);
  }
  const emptySelf = {
    conversationId: "empty", kind: "dm" as const, title: "You",
    participantNames: [], lastActivityAt: null, unreadCount: 2,
  };
  const historical = [emptySelf, { ...emptySelf, kind: "group_dm" as const }, input.conversations[3]!];
  assert.deepEqual(mobileInbox({ ...input, conversations: historical }).rows.map(r => r.key), ["thread:stock-a"]);
});

test("mobile agent failures stay with the selected thread and clear on recovery, removal, visit or scope change", () => {
  const failed = { principalId: "a", deviceId: "mini", environmentId: "stock-1", threadId: "t" };
  const active = { principalId: "b", deviceId: "mini", environmentId: "stock-2", threadId: "u" };
  const offline = { id: "stock-1", hostId: "mini", seatId: "a", threadId: "t", presence: "offline" as const };
  const connected = { id: "stock-2", hostId: "mini", seatId: "b", threadId: "u", presence: "connected" as const };
  const input = {
    scope: "current", viewerId: "me",
    status: {
      scopeKey: "current", threads: [failed, active], pairingStatesByDeviceId: { mini: "ready" as const },
      devices: [{ deviceId: "mini", label: "Office Mac" }],
    },
    registry: [offline, connected], threads: [], contacts: [], members: [], conversations: [],
    ownedAgents: [{ principalId: "a", name: "Research" }, { principalId: "b", name: "Builder" }],
  };
  const { rows } = mobileInbox(input);
  assert.equal(rows.find((r) => r.key === "thread:stock-1")?.detail, "Unavailable");
  assert.equal(rows.find((r) => r.key === "thread:stock-2")?.detail, null);
  for (const changed of [
    { registry: [offline, { ...connected, hostId: "another" }] },
    { registry: [offline, { ...connected, threadId: "unrelated" }] },
    { isChannelOnly: (environmentId: string) => environmentId === active.environmentId },
    { ownedAgents: [input.ownedAgents[0]!] },
  ]) assert.equal(mobileInbox({ ...input, ...changed }).rows.find((r) => r.key === "thread:stock-1")?.detail, "Offline");
  const attempt = { scope: "current", visit: 4, requestId: 12, binding: failed, failed: true };
  assert.equal(currentThreadAttempt(attempt, "current", 4, rows), attempt);
  assert.equal(currentThreadAttempt(attempt, "other", 4, rows), null);
  assert.equal(currentThreadAttempt(attempt, "current", 5, rows), null);
  assert.equal(currentThreadAttempt(attempt, "current", 4, []), null);
  for (const change of [
    { deviceId: "laptop" }, { threadId: "other" }, { environmentId: "stock-next" }, { principalId: "replacement" },
  ]) {
    const stale = { ...attempt, binding: { ...failed, ...change } };
    assert.equal(currentThreadAttempt(stale, "current", 4, rows), null);
  }
  const recovered = mobileInbox({ ...input, registry: [{ ...offline, presence: "connected" }, connected] });
  assert.equal(currentThreadAttempt(attempt, "current", 4, recovered.rows), null);
  const pending = { ...attempt, failed: false };
  assert.equal(currentThreadAttempt(pending, "current", 4, recovered.rows), pending, "only the active tap can navigate");
});

test("a native DM only opens the original thread on the live, current registration", () => {
  const binding = { principalId: "a", deviceId: "mac", environmentId: "stock-v1", threadId: "t" };
  const status = { scopeKey: "s", threads: [binding], pairingStatesByDeviceId: { mac: "ready" as const } };
  const entry = { id: "stock-v1", hostId: "mac", seatId: "a", threadId: "t", presence: "connected" as const };
  const pending = { ...entry, presence: "connecting" as const };
  assert.equal(threadRegistration(binding, "s", status, [pending]), pending);
  assert.equal(threadRegistration(binding, "s", status, [{ ...pending, seatId: "b" }]), null);
  assert.equal(threadRegistration(binding, "s", status, [{ ...pending, hostId: "b" }]), null);
  assert.equal(threadRegistration(binding, "s", status, [{ ...pending, id: "stock-v2" }]), null);
  assert.equal(threadRegistration(binding, "s", { ...status, pairingStatesByDeviceId: { mac: "key_revoked" } }, [pending]), null);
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
