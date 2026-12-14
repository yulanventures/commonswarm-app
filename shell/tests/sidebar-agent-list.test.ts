import assert from "node:assert/strict";
import test from "node:test";
import { isPeopleConversation } from "../packages/runtime/src/sidebar-direct-messages.ts";
import { nativeSidebarThreads, ownerThreadCandidates, threadsAwaitingShell, workspaceAgentThreads } from "../apps/web/src/shell/agent-threads.ts";
import { reconcileLocalThreadBindings } from "../apps/web/src/company/local-thread-bindings.ts";
import {
  EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT, findConnectingRemoteStockCandidate, resolveDirectAgentRemoteNavigation,
  type OwnerHostEntry,
} from "../apps/web/src/company/host-directory-view.ts";
import type { AgentSeatRecord, ConversationRecord } from "../packages/contracts/src/index.ts";
import { remoteStockEnvironmentId } from "../packages/contracts/src/stock-scope.ts";
import type { AgentThreadBindingDescriptor } from "../packages/session-client/src/types.ts";

const scopeKey = "login/workspace/1";
const agent = (principalId: string, ownerUserId = "viewer"): AgentSeatRecord =>
  ({ principalId, name: "Builder", ownerUserId, transport: "local", model: "codex" });
const placement: AgentThreadBindingDescriptor = {
  principalId: "desktop", ownerUserId: "viewer", primaryWorkspaceId: "workspace",
  bindingId: "d1111111-1111-4111-8111-111111111111", bindingEpoch: 1,
  engineThreadId: "real-thread", deviceId: "mini", deviceGeneration: 2, inboundPolicy: "owner_only",
};
const host: OwnerHostEntry = {
  deviceId: "mini", deviceGeneration: 2, label: "Mac mini", isLocalMac: false,
  paired: true, online: true, lastSeenAt: null, pairingMode: "account_auto",
  trustSource: "account", presenceKind: "online", presenceLabel: "Online", bindings: [placement],
};
const id = remoteStockEnvironmentId(placement.bindingId, 1, 2);
const directory = {
  ...EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT, directoryLoaded: true, scopeKey, workspaceId: "workspace",
  hosts: [host], bindingsByPrincipalId: new Map([["desktop", { host, binding: placement }]]),
};
const remote = { id, seatId: "desktop", hostId: "mini", threadId: "real-thread", presence: "connected" as const };
const base: Parameters<typeof workspaceAgentThreads>[0] = {
  scopeKey, viewerId: "viewer", roster: [agent("desktop"), agent("cli"),
    { ...agent("mcp"), transport: "hosted_mcp" }, agent("stranger", "other")],
  local: [], registrations: [], directory, remote: [remote], isChannelOnly: () => false,
};

test("a partial local refresh may only narrow the last confirmed list for this view", () => {
  const current = { state: "running", deviceId: "mini", deviceGeneration: 2, ownerUserId: "viewer" } as const;
  const hosting = {
    ...current, ownedByThisAccount: true, hostProfile: "embedded", pairingMode: "account_auto", pairingModeExplicit: true,
  } as const;
  const extra = { ...placement, bindingId: "other", principalId: "other", engineThreadId: "second" };
  const refresh = (device: Parameters<typeof reconcileLocalThreadBindings>[1], rows?: readonly AgentThreadBindingDescriptor[]) =>
    reconcileLocalThreadBindings([placement], device, rows, "viewer", "workspace");
  assert.deepEqual(refresh(undefined, [extra, placement]), [placement]);
  assert.deepEqual(refresh(current), [placement]);
  assert.deepEqual(refresh(current, [placement, extra]), [placement, extra]);
  assert.deepEqual(refresh({ ...current, deviceId: null, deviceGeneration: null, hosting }, [placement]), [placement]);
  assert.deepEqual(reconcileLocalThreadBindings([], undefined, [placement], "viewer", "workspace"), []);
  assert.deepEqual(refresh(undefined, []), []);
  for (const change of [
    { revokedAt: "now" }, { ownerUserId: "another" }, { primaryWorkspaceId: "another" }, { deviceGeneration: 3 },
    { bindingEpoch: 2 }, { deviceId: "laptop" }, { principalId: "other" }, { engineThreadId: "other" },
    { bindingId: "another" }, { channelWakeOnly: true },
  ]) assert.deepEqual(refresh(undefined, [{ ...placement, ...change }]), [], JSON.stringify(change));
  for (const device of [
    null, { ...current, state: "stopped" }, { ...current, deviceGeneration: 3 }, { ...current, deviceId: "another" },
    { ...current, enrollmentRevoked: true }, { ...current, ownerUserId: "another" },
    { ...current, hosting: { ...hosting, state: "revoked" } },
    { ...current, hosting: { ...hosting, deviceId: "other" } },
    { ...current, hosting: { ...hosting, deviceGeneration: 3 } },
    { ...current, hosting: { ...hosting, ownedByThisAccount: false } },
  ] as const) {
    assert.deepEqual(refresh(device), []);
    assert.deepEqual(refresh(device, [placement]), []);
  }
});

test("the sidebar only admits a native thread, even when CLI, MCP and human names match", () => {
  const result = workspaceAgentThreads(base);
  assert.deepEqual(result.roster.map((r) => r.principalId), ["desktop"]);
  assert.deepEqual([...result.environments], [[id, {
    principalId: "desktop", threadId: "real-thread", hostId: "mini", hostLabel: "Mac mini", channelOnly: false, remoteId: id,
  }]]);
  assert.deepEqual([...result.byPrincipalId.keys()], ["desktop"]);
  for (const patch of [{ scopeKey: "" }, { scopeKey: "next" }, { viewerId: "other" }, { roster: [] }]) {
    const stale = workspaceAgentThreads({ ...base, ...patch });
    assert.equal(stale.environments.size, 0);
    assert.equal(stale.remotePresenceByHost.size, 0);
    assert.equal(stale.byPrincipalId.size, 0);
  }
});

test("a different owner's channel agent has neither a private thread nor a computer label", () => {
  const result = workspaceAgentThreads({
    ...base, roster: [{ ...agent("desktop", "other"), isThreadAgent: true },
      { ...agent("external"), transport: "hosted_mcp", isThreadAgent: true }],
  });
  assert.deepEqual(result.roster.map((r) => r.principalId), ["desktop"]);
  assert.equal(result.byPrincipalId.size, 0);
  assert.equal(result.environments.size, 0);
});

test("a pending computer or a channel-only broker decision cannot become a DM or a live engine", () => {
  for (const presence of ["connecting", "offline"] as const) {
    const result = workspaceAgentThreads({ ...base, remote: [{ ...remote, presence }] });
    assert.equal(result.roster.length, 1);
    assert.equal(result.environments.size, 0);
    assert.equal(result.byPrincipalId.get("desktop")?.hostLabel, "Mac mini");
  }
  const denied = workspaceAgentThreads({ ...base, isChannelOnly: (key) => key === id });
  assert.equal(denied.byPrincipalId.get("desktop")?.channelOnly, true);
  assert.equal(denied.environments.size, 0);
  assert.equal(denied.remotePresenceByHost.size, 0);
  const revoked = workspaceAgentThreads({ ...base, directory: {
    ...directory, hosts: [{ ...host, bindings: [{ ...placement, revokedAt: "yesterday" }] }],
  }});
  assert.equal(revoked.byPrincipalId.size, 0);
  assert.equal(revoked.environments.size, 0);
  assert.equal(revoked.remotePresenceByHost.size, 0);
});

test("skip stale owner bindings before requesting local registrations or remote tickets", () => {
  const roster = [agent("first"), { ...agent("unbound"), isThreadAgent: false }, agent("second", "peer"),
    { ...agent("external"), transport: "hosted_mcp" as const }, { ...agent("Current"), isThreadAgent: true }];
  assert.deepEqual([...ownerThreadCandidates(roster, "viewer")], ["first", "current"]);
  assert.equal(ownerThreadCandidates(roster, null).size, 0);
  const stale = workspaceAgentThreads({ ...base, roster: [{ ...agent("desktop"), isThreadAgent: false }] });
  assert.equal(stale.byPrincipalId.size, 0);
  assert.equal(stale.environments.size, 0);
});

test("the admission must match the exact live placement, generation, thread and workspace", () => {
  for (const patch of [
    { bindingEpoch: 2 }, { deviceGeneration: 3 }, { deviceId: "laptop" }, { principalId: "cli" },
    { primaryWorkspaceId: "elsewhere" }, { engineThreadId: "unrelated" }, { engineThreadId: null },
    { ownerUserId: "other" }, { channelWakeOnly: true },
  ]) {
    const result = workspaceAgentThreads({ ...base, directory: {
      ...directory, hosts: [{ ...host, bindings: [{ ...placement, ...patch }] }],
    }});
    assert.equal(result.environments.size, 0, JSON.stringify(patch));
    assert.equal(result.remotePresenceByHost.size, 0, JSON.stringify(patch));
  }
});

test("a computer stays online when another thread fails, in either order, without lending it access", () => {
  const other = { ...placement, principalId: "ops", engineThreadId: "ops-thread",
    bindingId: "d2222222-2222-4222-8222-222222222222" };
  const offline = { ...remote, presence: "offline" as const };
  const ops = { ...remote, seatId: "ops", id: remoteStockEnvironmentId(other.bindingId, 1, 2),
    threadId: other.engineThreadId };
  for (const bindings of [[placement, other], [other, placement]]) {
    const computer = { ...host, online: false, presenceKind: "offline" as const, bindings };
    const pair = { ...base, directory: { ...directory, hosts: [computer] }, roster: [agent("desktop"), agent("ops")] };
    for (const presence of ["connected", "connecting", "offline"] as const) {
      const second = { ...ops, presence };
      for (const entries of [[offline, second], [second, offline]]) {
        const result = workspaceAgentThreads({ ...pair, remote: entries });
        assert.equal(result.remotePresenceByHost.get(host.deviceId), presence);
        assert.equal(result.environments.has(id), false);
        assert.equal(result.environments.has(ops.id), presence === "connected");
        assert.deepEqual(resolveDirectAgentRemoteNavigation({
          scopeKey, hostDirectory: pair.directory, principalId: "desktop",
          placement: result.byPrincipalId.get("desktop")!, remote: entries,
        }), { kind: "none" });
      }
    }
    for (const patch of [{ roster: [agent("desktop")] }, { isChannelOnly: (key: string) => key === ops.id }]) {
      const result = workspaceAgentThreads({ ...pair, remote: [offline, ops], ...patch });
      assert.equal(result.remotePresenceByHost.get(host.deviceId), "offline");
    }
    for (const patch of [{ isLocalMac: true }, { paired: false }, { presenceKind: "identity_changed" as const }]) {
      const result = workspaceAgentThreads({ ...pair, remote: [offline, ops], directory: {
        ...directory, hosts: [{ ...computer, ...patch }],
      } });
      assert.equal(result.remotePresenceByHost.size, 0);
    }
  }
});

test("local thread registrations keep distinct native placements and never manufacture a DM alias", () => {
  const local = ["one", "two", "read"].map((threadId) => ({
    threadId, seatId: "desktop", channelWakeOnly: threadId === "read",
  }));
  const registrations = local.map((row) => ({ ...row, kind: "seat" as const, environmentId: row.threadId, scopeKey }));
  const result = workspaceAgentThreads({
    ...base, directory: EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT, remote: [], local, registrations: [
      ...registrations, { ...registrations[0]!, scopeKey: "previous", environmentId: "old" },
      { ...registrations[0]!, kind: "host", environmentId: "host" },
    ],
  });
  assert.deepEqual([...result.environments.keys()], ["one", "two"]);
  assert.equal(result.byPrincipalId.size, 0, "an ambiguous channel author has no default private thread");
  assert.equal(result.roster.length, 1);
  assert.equal(result.environments.get("one")?.hostLabel, "This Mac");
});

test("People is for human conversations and groups, regardless of legacy agent unread counts", () => {
  const dm: ConversationRecord = {
    kind: "dm", conversationId: "dm", title: "Builder", participantNames: ["Builder"],
    unreadCount: 3, lastActivityAt: null,
  };
  assert.ok(isPeopleConversation({ ...dm, peerUserId: "person" }));
  assert.ok(isPeopleConversation({ ...dm, kind: "group_dm" }));
  assert.equal(isPeopleConversation({ ...dm, peerAgentId: "desktop" }), false);
  assert.equal(isPeopleConversation({ ...dm, kind: "group_dm", soleActiveAgentId: "cli" }), false);
});

test("a local broker's channel-only result wins even if the cloud binding omits it", () => {
  const seat = { seatId: "desktop", threadId: "real-thread", deviceId: "mini" };
  const result = workspaceAgentThreads({
    ...base, local: [seat], remote: [], directory: { ...directory, hosts: [{ ...host, isLocalMac: true }] },
    registrations: [{ ...seat, channelWakeOnly: true, kind: "seat", scopeKey, environmentId: "test" }],
  });
  assert.equal(result.byPrincipalId.get("desktop")?.channelOnly, true);
  assert.equal(result.roster.length, 1);
  assert.equal(result.environments.size, 0);
  assert.deepEqual(threadsAwaitingShell(result, () => false), []);
});

test("an unloaded native thread appears once, and never reappears when T3 hides or settles it", () => {
  const admitted = workspaceAgentThreads(base);
  const pending = threadsAwaitingShell(admitted, () => false);
  assert.deepEqual(pending.map((row) => row.threadId), ["real-thread"]);
  assert.deepEqual(threadsAwaitingShell(admitted, (env, thread) => env === id && thread === "real-thread"), []);
  const hidden = workspaceAgentThreads({ ...base, isChannelOnly: () => true });
  assert.deepEqual(threadsAwaitingShell(hidden, () => false), []);
});

test("real T3 rows survive a transport handoff once, with distinct children and computers preserved", () => {
  const directory = workspaceAgentThreads(base);
  const original = directory.environments.get(id)!;
  const live = { ...directory, environments: new Map([
    [id, original], ["handoff", original], ["second-host", { ...original, hostId: "laptop" }],
  ]) };
  const first = { environmentId: id, id: original.threadId };
  const child = { environmentId: id, id: "child" };
  const laptop = { ...first, environmentId: "second-host" };
  const clean = [first, child, laptop];
  assert.equal(nativeSidebarThreads(clean, live), clean);
  assert.deepEqual(nativeSidebarThreads([
    first, child, { ...first, environmentId: "handoff" }, laptop, { ...first, environmentId: "previous" },
  ], live), clean);
  const ownChild = { id: "child", environmentId: "own" };
  const own = new Map(live.environments).set("own", { ...original, threadId: "child" });
  assert.deepEqual(nativeSidebarThreads([first, child, laptop, ownChild], { ...live, environments: own }),
    [first, ownChild, laptop]);
});

test("two computers for one identity keep independent destinations through a reconnect", () => {
  const other = { ...placement, deviceId: "laptop", engineThreadId: "work", bindingEpoch: 3,
    bindingId: "d2222222-2222-4222-8222-222222222222" };
  const laptop = { ...host, deviceId: other.deviceId, bindings: [other], label: "MacBook" };
  const away = { ...remote, id: remoteStockEnvironmentId(other.bindingId, 3, 2),
    hostId: other.deviceId, threadId: "work", presence: "connecting" as const };
  const both = { ...directory, hosts: [host, laptop] };
  const result = workspaceAgentThreads({ ...base, directory: both, remote: [remote, away] });
  assert.equal(result.remotePresenceByHost.get("mini"), "connected");
  assert.equal(result.remotePresenceByHost.get("laptop"), "connecting");
  assert.equal(result.byPrincipalId.get("desktop"), undefined, "a channel click cannot guess a computer");
  const pending = threadsAwaitingShell(result, (env) => env === id);
  assert.deepEqual(pending.map((row) => row.hostLabel), ["MacBook"]);
  const input = { scopeKey, principalId: "desktop", hostDirectory: both, placement: pending[0]!, remote: [remote, away] };
  assert.equal(findConnectingRemoteStockCandidate(input), away);
  assert.deepEqual(resolveDirectAgentRemoteNavigation(input), { kind: "none" });
  const connected = { ...input, remote: [remote, { ...away, presence: "connected" as const }] };
  assert.deepEqual(resolveDirectAgentRemoteNavigation(connected),
    { kind: "stock", environmentId: away.id, threadId: "work" });
  assert.deepEqual(resolveDirectAgentRemoteNavigation({ ...connected, hostDirectory: directory }), { kind: "none" });
  const rotated = { ...laptop, bindings: [{ ...other, bindingEpoch: 4 }] };
  assert.equal(findConnectingRemoteStockCandidate({ ...input,
    hostDirectory: { ...directory, hosts: [host, rotated] } }), null);
});
