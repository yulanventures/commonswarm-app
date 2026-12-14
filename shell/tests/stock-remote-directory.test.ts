import assert from "node:assert/strict";
import { test } from "node:test";
import { StockRelayConnection, StockRelayUnsupportedBindingError } from "../packages/session-client/src/stock-relay.ts";
import {
  CONNECTING_POLL_DELAY,
  HIDDEN_POLL_DELAY,
  STEADY_POLL_DELAY,
  TRANSIENT_ERROR_BASE_DELAY,
  TRANSIENT_ERROR_MAX_DELAY,
  getRemoteStockHostUpdateTarget,
  hasLiveRemoteConnection,
  isChannelWakeOnlyEnvironment,
  isRemoteStockCurrent,
  nextStockDirectoryPollDelayMs,
  observeRemoteStock,
  openRemoteStock,
  releaseRemoteStock,
  remoteStockEnvironments,
  requestStockDirectoryRefresh,
  subscribeStockDirectory,
  updateRemoteStock,
  type RemoteStockEnvironment,
  type StockHostTarget,
} from "../apps/web/src/upstream-shims/lib/stock-remote.ts";
import {
  createDisabledEnvironmentCacheStore,
  stockEnvironmentCache,
} from "../apps/web/src/upstream-shims/lib/stock-cache-fence.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/auth.ts";
import {
  buildOwnerHostDirectory,
  presenceLabelForOwnerHostKind,
} from "../apps/web/src/company/host-directory-view.ts";
import {
  AUTO_PAIR_BACKOFF_BASE_MS,
  AUTO_PAIR_BACKOFF_MAX_MS,
  createStockAutoPairingCoordinator,
  nextAutoPairBackoffMs,
} from "../apps/web/src/company/stock-pairing.ts";
import type { HostDeviceDescriptor } from "../packages/session-client/src/types.ts";

test("stock registrations follow paired host ownership, real heartbeat age, and the live account fence", async (t) => {
  t.after(() => releaseRemoteStock());
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  let login = "account-a";
  const a: PinnedAccountContext = {
    loginId: login, userId: "owner-a", workspaceId: "workspace-a", viewGeneration: 1, isCurrent: () => login === "account-a",
  };
  const b: PinnedAccountContext = {
    loginId: "account-b", userId: "owner-b", workspaceId: "workspace-b", viewGeneration: 2, isCurrent: () => login === "account-b",
  };
  const target = (pinned: PinnedAccountContext, id: string, lastSeenAt: string | null): StockHostTarget => ({
    host: {
      deviceId: id, deviceGeneration: 1, ownerUserId: pinned.userId, label: id, controlKeyEpoch: 1, lastSeenAt,
      identityPubEd25519: "", secretBoxPubX25519: "", secretBoxPubSig: "",
    },
    binding: {
      bindingId: `binding-${id}`, bindingEpoch: 1, deviceId: id, deviceGeneration: 1,
      ownerUserId: pinned.userId, primaryWorkspaceId: pinned.workspaceId!, principalId: `seat-${id}`,
      engineThreadId: `thread-${id}`, inboundPolicy: "owner_only",
    },
    options: {
      apiUrl: "https://api.commonswarm.com", anonKey: "fixture-anon",
      getAccessToken: async () => { throw new Error("Directory reads must not open a relay."); },
      relayE2eeV2: {
        workspaceId: pinned.workspaceId!, deviceKeyId: id, expectedHostFingerprintSha384: "fixture",
        pinnedHostPublicKey: {
          suite: "ed25519+ml-dsa-65", classicalPublicKey: new Uint8Array(), mlDsa65PublicKey: new Uint8Array(),
        },
        ownerSigner: {
          suite: "ecdsa-p256+ml-dsa-65", clientKeyId: "fixture",
          signClassical: () => { throw new Error("Directory reads must not use signing keys."); },
          mlDsa65SecretKey: new Uint8Array(),
        },
      },
    },
  });
  const fresh = target(a, "recent-host", new Date(now).toISOString());
  const sleeping = target(a, "sleeping-host", new Date(Date.now() - 5 * 60_000).toISOString());
  const other = target(b, "unrelated-host", null);
  updateRemoteStock(a, [fresh, fresh, sleeping, other, {
    ...fresh, host: { ...fresh.host, deviceId: "foreign-generation", deviceGeneration: 2 },
  }]);
  assert.deepEqual(remoteStockEnvironments().map(row => [row.label, row.presence]), [
    ["recent-host", "connecting"], ["sleeping-host", "offline"],
  ]);
  const marker = remoteStockEnvironments()[0]?.marker;
  now += 90_001;
  updateRemoteStock(a, [fresh, sleeping]);
  assert.deepEqual(remoteStockEnvironments().map(row => row.presence), ["offline", "offline"]);
  updateRemoteStock(a, [target(a, fresh.host.deviceId, new Date(now).toISOString()), sleeping]);
  assert.deepEqual(remoteStockEnvironments().map(row => row.presence), ["connecting", "offline"]);
  assert.equal(remoteStockEnvironments()[0]?.marker, marker);
  login = "account-b";
  assert.deepEqual(remoteStockEnvironments(), []);
  updateRemoteStock(a, [fresh]);
  assert.deepEqual(remoteStockEnvironments(), []);
  updateRemoteStock(b, [other]);
  assert.deepEqual(remoteStockEnvironments().map(row => row.label), ["unrelated-host"]);
  assert.notEqual(remoteStockEnvironments()[0]?.marker, marker);

  // Closing an open remote tunnel marks the host offline and increments cacheEpoch immediately
  // so platform.ts invalidates any cached snapshot without rotating the bearer marker or causing
  // stale-token ConnectionBlockedError storms.
  const openedEnv = remoteStockEnvironments()[0]!;
  const beforeCloseMarker = openedEnv.marker;
  const beforeCloseCacheEpoch = openedEnv.cacheEpoch;
  const conn = openRemoteStock(openedEnv);
  await conn.registration.catch(() => {});
  conn.relay.dispose();
  assert.equal(remoteStockEnvironments()[0]?.presence, "offline");
  assert.equal(remoteStockEnvironments()[0]?.marker, beforeCloseMarker);
  assert.equal(remoteStockEnvironments()[0]?.cacheEpoch, beforeCloseCacheEpoch + 1);
  assert.equal(isChannelWakeOnlyEnvironment(openedEnv.id), false, "ordinary failures are retryable");

  // A remote host may only reveal this policy when the client attempts to register.
  t.mock.method(StockRelayConnection.prototype, "connect", async () => {
    throw new StockRelayUnsupportedBindingError("channel_wake_only");
  });
  await assert.rejects(openRemoteStock(openedEnv).registration, StockRelayUnsupportedBindingError);
  assert.equal(isChannelWakeOnlyEnvironment(openedEnv.id), true);
  assert.deepEqual(remoteStockEnvironments(), []);
  updateRemoteStock(b, [other]);
  assert.equal(isChannelWakeOnlyEnvironment(openedEnv.id), true);
  assert.deepEqual(remoteStockEnvironments(), []);
  login = "account-a";
  assert.equal(isChannelWakeOnlyEnvironment(openedEnv.id), false);
  login = "account-b";

  // Rotating controlKeyEpoch is a real authority/key change: rotates marker and resets cacheEpoch.
  updateRemoteStock(b, [{
    ...other,
    host: { ...other.host, controlKeyEpoch: other.host.controlKeyEpoch + 1 },
  }]);
  assert.notEqual(remoteStockEnvironments()[0]?.marker, beforeCloseMarker);
  assert.equal(remoteStockEnvironments()[0]?.cacheEpoch, 0);
  assert.equal(isChannelWakeOnlyEnvironment(openedEnv.id), false);
});

test("multiple bound agents on the same remote host all register independently", (t) => {
  t.after(() => releaseRemoteStock());
  const now = Date.now();
  t.mock.method(Date, "now", () => now);
  const pinned: PinnedAccountContext = {
    loginId: "login-multi",
    userId: "owner-multi",
    workspaceId: "ws-multi",
    viewGeneration: 1,
    isCurrent: () => true,
  };
  const sharedHost = {
    deviceId: "dev-mac-mini",
    deviceGeneration: 1,
    ownerUserId: pinned.userId,
    label: "Mac mini",
    controlKeyEpoch: 1,
    lastSeenAt: new Date(now).toISOString(),
    identityPubEd25519: "",
    secretBoxPubX25519: "",
    secretBoxPubSig: "",
  };
  const baseOptions = {
    apiUrl: "https://api.commonswarm.com",
    anonKey: "fixture-anon",
    getAccessToken: async () => {
      throw new Error("Directory reads must not open a relay.");
    },
    relayE2eeV2: {
      workspaceId: pinned.workspaceId!,
      deviceKeyId: "dev-mac-mini",
      expectedHostFingerprintSha384: "fixture",
      pinnedHostPublicKey: {
        suite: "ed25519+ml-dsa-65" as const,
        classicalPublicKey: new Uint8Array(),
        mlDsa65PublicKey: new Uint8Array(),
      },
      ownerSigner: {
        suite: "ecdsa-p256+ml-dsa-65" as const,
        clientKeyId: "fixture",
        signClassical: () => {
          throw new Error("Directory reads must not use signing keys.");
        },
        mlDsa65SecretKey: new Uint8Array(),
      },
    },
  };
  const targetA: StockHostTarget = {
    host: sharedHost,
    binding: {
      bindingId: "bind-builder",
      bindingEpoch: 1,
      deviceId: sharedHost.deviceId,
      deviceGeneration: 1,
      ownerUserId: pinned.userId,
      primaryWorkspaceId: pinned.workspaceId!,
      principalId: "seat-builder",
      engineThreadId: "thread-builder",
      inboundPolicy: "owner_only",
    },
    options: baseOptions,
  };
  const targetB: StockHostTarget = {
    host: sharedHost,
    binding: {
      bindingId: "bind-reviewer",
      bindingEpoch: 1,
      deviceId: sharedHost.deviceId,
      deviceGeneration: 1,
      ownerUserId: pinned.userId,
      primaryWorkspaceId: pinned.workspaceId!,
      principalId: "seat-reviewer",
      engineThreadId: "thread-reviewer",
      inboundPolicy: "owner_only",
    },
    options: baseOptions,
  };

  updateRemoteStock(pinned, [targetA, targetB, targetA]);
  const envs = remoteStockEnvironments();
  assert.equal(envs.length, 2, "both bound agents on the same remote host must register");
  assert.deepEqual(
    envs.map((env) => [env.seatId, env.threadId, env.label]),
    [
      ["seat-builder", "thread-builder", "Mac mini"],
      ["seat-reviewer", "thread-reviewer", "Mac mini"],
    ],
  );
  assert.notEqual(envs[0]!.id, envs[1]!.id);
  assert.notEqual(envs[0]!.httpOrigin, envs[1]!.httpOrigin);
  assert.notEqual(envs[0]!.socketUrl, envs[1]!.socketUrl);
});

test("buildOwnerHostDirectory exposes all bindings per host, keeps unpaired hosts out of pairedTargets, and disambiguates duplicate labels", async () => {
  const { buildOwnerHostDirectory } = await import("../apps/web/src/company/host-directory-view.ts");
  const nowMs = Date.UTC(2026, 11, 9, 17, 0, 0);
  const recentIso = new Date(nowMs - 10_000).toISOString();
  const staleIso = new Date(nowMs - 10 * 60_000).toISOString();

  const devices = [
    {
      deviceId: "11111111-1111-4111-8111-111111111111",
      deviceGeneration: 1,
      ownerUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      label: "Mac mini",
      controlKeyEpoch: 1,
      lastSeenAt: recentIso,
      createdAt: "2026-12-01T00:00:00Z",
      revokedAt: null,
      identityPubEd25519: "k1",
      secretBoxPubX25519: "x1",
      secretBoxPubSig: "s1",
    },
    {
      deviceId: "22222222-2222-4222-8222-222222222222",
      deviceGeneration: 1,
      ownerUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      label: "MacBook Pro",
      controlKeyEpoch: 1,
      lastSeenAt: recentIso,
      createdAt: "2026-12-02T00:00:00Z",
      revokedAt: null,
      identityPubEd25519: "k2",
      secretBoxPubX25519: "x2",
      secretBoxPubSig: "s2",
    },
    {
      deviceId: "33333333-3333-4333-8333-333333333333",
      deviceGeneration: 1,
      ownerUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      label: "MacBook Pro",
      controlKeyEpoch: 1,
      lastSeenAt: staleIso,
      createdAt: "2026-12-03T00:00:00Z",
      revokedAt: null,
      identityPubEd25519: "k3",
      secretBoxPubX25519: "x3",
      secretBoxPubSig: "s3",
    },
  ];
  const bindings = [
    {
      bindingId: "b1111111-1111-4111-8111-111111111111",
      bindingEpoch: 1,
      principalId: "p1111111-1111-4111-8111-111111111111",
      primaryWorkspaceId: "w1111111-1111-4111-8111-111111111111",
      ownerUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      deviceId: devices[0]!.deviceId,
      deviceGeneration: 1,
      engineThreadId: "thr-1",
      inboundPolicy: "owner_only" as const,
      revokedAt: null,
    },
    {
      bindingId: "b2222222-2222-4222-8222-222222222222",
      bindingEpoch: 1,
      principalId: "p2222222-2222-4222-8222-222222222222",
      primaryWorkspaceId: "w1111111-1111-4111-8111-111111111111",
      ownerUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      deviceId: devices[0]!.deviceId,
      deviceGeneration: 1,
      engineThreadId: "thr-2",
      inboundPolicy: "owner_only" as const,
      revokedAt: null,
    },
    {
      bindingId: "b3333333-3333-4333-8333-333333333333",
      bindingEpoch: 1,
      principalId: "p3333333-3333-4333-8333-333333333333",
      primaryWorkspaceId: "w1111111-1111-4111-8111-111111111111",
      ownerUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      deviceId: devices[1]!.deviceId,
      deviceGeneration: 1,
      engineThreadId: "thr-3",
      inboundPolicy: "owner_only" as const,
      revokedAt: null,
    },
  ];
  const pairedConfig = {
    workspaceId: "w1111111-1111-4111-8111-111111111111",
    deviceKeyId: "k1",
    expectedHostFingerprintSha384: "fp1",
    pinnedHostPublicKey: {
      suite: "ed25519+ml-dsa-65" as const,
      classicalPublicKey: new Uint8Array(),
      mlDsa65PublicKey: new Uint8Array(),
    },
    ownerSigner: {
      suite: "ecdsa-p256+ml-dsa-65" as const,
      clientKeyId: "c1",
      signClassical: () => {
        throw new Error("must not sign during directory build");
      },
      mlDsa65SecretKey: new Uint8Array(),
    },
  };

  const built = buildOwnerHostDirectory({
    ownerUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    workspaceId: "w1111111-1111-4111-8111-111111111111",
    devices,
    bindings,
    pairedConfigsByDeviceId: new Map([[devices[0]!.deviceId, pairedConfig]]),
    nowMs,
  });

  // All 3 hosts appear with disambiguated labels; MacBook Pro hosts are unpaired.
  assert.deepEqual(
    built.snapshot.hosts.map((h) => [h.label, h.paired, h.online, h.presenceKind, h.presenceLabel, h.bindings.length]),
    [
      ["Mac mini", true, true, "online", "Online", 2],
      ["MacBook Pro", false, true, "not_paired", "Pair host", 1],
      ["MacBook Pro (2)", false, false, "not_paired", "Pair host", 0],
    ],
  );
  // All 3 workspace agents resolve their host binding.
  assert.equal(built.snapshot.bindingsByPrincipalId.get(bindings[0]!.principalId)?.host.label, "Mac mini");
  assert.equal(built.snapshot.bindingsByPrincipalId.get(bindings[1]!.principalId)?.host.label, "Mac mini");
  assert.equal(built.snapshot.bindingsByPrincipalId.get(bindings[2]!.principalId)?.host.label, "MacBook Pro");
  assert.equal(built.snapshot.bindingsByPrincipalId.get(bindings[2]!.principalId)?.host.presenceKind, "not_paired");

  // Only paired Mac mini's 2 bindings become relay targets; unpaired MacBook Pro NEVER enters pairedTargets.
  assert.deepEqual(
    built.pairedTargets.map((entry) => [entry.host.label, entry.binding.principalId, entry.binding.engineThreadId]),
    [
      ["Mac mini", bindings[0]!.principalId, "thr-1"],
      ["Mac mini", bindings[1]!.principalId, "thr-2"],
    ],
  );
});

test("directory settlement follows registry publication even for empty results and reports failed reads", async (t) => {
  const pinned: PinnedAccountContext = {
    loginId: "login", userId: "owner", workspaceId: "workspace", viewGeneration: 1, isCurrent: () => true,
  };
  const events: string[] = [];
  t.after(observeRemoteStock(() => events.push("published")));
  for (const result of ["empty", "transient", "throw"]) {
    events.length = 0;
    const stop = subscribeStockDirectory(pinned, async () => {
      if (result === "throw") throw new Error("Directory unavailable");
      return result === "empty" ? [] : undefined;
    }, { onRefreshSettled: () => events.push("settled") });
    try {
      assert.deepEqual(events, []);
      await new Promise<void>((resolve) => setImmediate(resolve));
      assert.equal(events.at(-1), "settled", result);
      assert.equal(events.includes("published"), result === "empty", result);
    } finally {
      stop();
    }
  }
});

test("stock directory polling uses calm steady-state, hidden-tab, and failure-backoff cadences with immediate manual wake", async (t) => {
  t.after(() => releaseRemoteStock());
  const env = (presence: RemoteStockEnvironment["presence"]): RemoteStockEnvironment => ({
    id: `env-${presence}`,
    label: "Mac mini",
    hostId: "host-1",
    seatId: "seat-1",
    threadId: "thr-1",
    httpOrigin: "https://stock-1.stock.invalid",
    socketUrl: "wss://stock-1.stock.invalid/ws",
    marker: "m",
    lastSeenAt: null,
    presence,
  });

  // Pure cadence checks: no 2s polling when empty, connected, offline, or hidden.
  assert.equal(nextStockDirectoryPollDelayMs({ entries: [], hidden: false, consecutiveFailures: 0 }), STEADY_POLL_DELAY);
  assert.equal(nextStockDirectoryPollDelayMs({ entries: [env("connected")], hidden: false, consecutiveFailures: 0 }), STEADY_POLL_DELAY);
  assert.equal(nextStockDirectoryPollDelayMs({ entries: [env("offline")], hidden: false, consecutiveFailures: 0 }), STEADY_POLL_DELAY);
  assert.equal(nextStockDirectoryPollDelayMs({ entries: [env("connecting")], hidden: false, consecutiveFailures: 0 }), CONNECTING_POLL_DELAY);
  assert.equal(nextStockDirectoryPollDelayMs({ entries: [env("connecting")], hidden: true, consecutiveFailures: 0 }), HIDDEN_POLL_DELAY);
  assert.equal(nextStockDirectoryPollDelayMs({ entries: [], hidden: false, consecutiveFailures: 1 }), TRANSIENT_ERROR_BASE_DELAY);
  assert.equal(nextStockDirectoryPollDelayMs({ entries: [], hidden: false, consecutiveFailures: 2 }), TRANSIENT_ERROR_BASE_DELAY * 2);
  assert.equal(nextStockDirectoryPollDelayMs({ entries: [], hidden: false, consecutiveFailures: 5 }), TRANSIENT_ERROR_MAX_DELAY);

  // Timer-driven subscription verification.
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let now = 1_000_000;
  let hidden = false;
  let calls = 0;
  const pinned: PinnedAccountContext = {
    loginId: "login-poll",
    userId: "owner-poll",
    workspaceId: "ws-poll",
    viewGeneration: 1,
    isCurrent: () => true,
  };
  const stop = subscribeStockDirectory(
    pinned,
    async () => {
      calls += 1;
      return [];
    },
    { isHidden: () => hidden, nowMs: () => now },
  );
  t.after(() => stop());

  await new Promise<void>((r) => setImmediate(r));
  assert.equal(calls, 1, "initial refresh runs immediately");

  // Advance 25s: must NOT have polled at 2s intervals (still 1 call).
  now += 25_000;
  t.mock.timers.tick(25_000);
  await new Promise<void>((r) => setImmediate(r));
  assert.equal(calls, 1, "empty steady-state directory must not poll before 30s");

  // Advance remaining 5s (total 30s) -> second poll runs.
  now += 5_000;
  t.mock.timers.tick(5_000);
  await new Promise<void>((r) => setImmediate(r));
  assert.equal(calls, 2);

  // Explicit user/action refresh wakes immediately without waiting 30s.
  now += 5_000;
  requestStockDirectoryRefresh();
  await new Promise<void>((r) => setImmediate(r));
  assert.equal(calls, 3);

  // Hidden tab stretches cadence to 120s.
  hidden = true;
  now += 35_000;
  t.mock.timers.tick(35_000);
  await new Promise<void>((r) => setImmediate(r));
  assert.equal(calls, 4, "previous 30s timer fired once and rescheduled at 120s while hidden");

  now += 90_000;
  t.mock.timers.tick(90_000);
  await new Promise<void>((r) => setImmediate(r));
  assert.equal(calls, 4, "must stay quiet while hidden until 120s elapses");

  now += 30_000;
  t.mock.timers.tick(30_000);
  await new Promise<void>((r) => setImmediate(r));
  assert.equal(calls, 5, "hidden poll fires at 120s");
});

test("buildOwnerHostDirectory maps all PR 3 presence states and includes only ready hosts in pairedTargets", () => {
  const ownerUserId = "owner-1";
  const workspaceId = "ws-1";
  const nowMs = Date.parse("2026-12-10T00:00:00Z");
  const recentIso = new Date(nowMs - 5_000).toISOString();
  const makeDevice = (id: string, label: string): HostDeviceDescriptor => ({
    deviceId: id,
    deviceGeneration: 1,
    ownerUserId,
    label,
    identityPubEd25519: "ed",
    secretBoxPubX25519: "x2",
    secretBoxPubSig: "sig",
    controlKeyEpoch: 1,
    lastSeenAt: recentIso,
    revokedAt: null,
  });
  const devices = [
    makeDevice("dev-ready", "Ready Mac"),
    makeDevice("dev-pending", "Pending Mac"),
    makeDevice("dev-update", "Old Mac"),
    makeDevice("dev-manual", "Manual Mac"),
    makeDevice("dev-changed", "Rotated Mac"),
    makeDevice("dev-signin", "Stale Auth Mac"),
    makeDevice("dev-limit", "Limit Mac"),
    makeDevice("dev-revoked", "Revoked Mac"),
  ];
  const bindings = devices.map((d, i) => ({
    bindingId: `bind-${i}`,
    bindingEpoch: 1,
    principalId: `seat-${i}`,
    primaryWorkspaceId: workspaceId,
    ownerUserId,
    deviceId: d.deviceId,
    deviceGeneration: 1,
    inboundPolicy: "owner_only" as const,
    engineThreadId: `thr-${i}`,
    revokedAt: null,
  }));
  const readyConfig = {
    workspaceId,
    deviceKeyId: "kid-ready",
    expectedHostFingerprintSha384: "a".repeat(96),
    pinnedHostPublicKey: {
      suite: "ed25519+ml-dsa-65" as const,
      classicalPublicKey: new Uint8Array(32),
      mlDsa65PublicKey: new Uint8Array(1952),
    },
    ownerSigner: {
      suite: "ecdsa-p256+ml-dsa-65" as const,
      clientKeyId: "key-1",
      signHello: async () => {
        throw new Error("unused");
      },
    },
  };
  const built = buildOwnerHostDirectory({
    scopeKey: "scope-1",
    ownerUserId,
    workspaceId,
    devices,
    bindings,
    pairedConfigsByDeviceId: new Map([["dev-ready", readyConfig]]),
    pairingStatesByDeviceId: new Map([
      ["dev-ready", "ready"],
      ["dev-pending", "pending"],
      ["dev-update", "host_update_required"],
      ["dev-manual", "manual_pairing_required"],
      ["dev-changed", "identity_changed"],
      ["dev-signin", "sign_in_required"],
      ["dev-limit", "device_limit"],
      ["dev-revoked", "key_revoked"],
    ]),
    nowMs,
  });

  const byId = new Map(built.snapshot.hosts.map((h) => [h.deviceId, h] as const));
  assert.deepEqual(
    [
      [byId.get("dev-ready")?.presenceKind, byId.get("dev-ready")?.presenceLabel],
      [byId.get("dev-pending")?.presenceKind, byId.get("dev-pending")?.presenceLabel],
      [byId.get("dev-update")?.presenceKind, byId.get("dev-update")?.presenceLabel],
      [byId.get("dev-manual")?.presenceKind, byId.get("dev-manual")?.presenceLabel],
      [byId.get("dev-changed")?.presenceKind, byId.get("dev-changed")?.presenceLabel],
      [byId.get("dev-signin")?.presenceKind, byId.get("dev-signin")?.presenceLabel],
      [byId.get("dev-limit")?.presenceKind, byId.get("dev-limit")?.presenceLabel],
      [byId.get("dev-revoked")?.presenceKind, byId.get("dev-revoked")?.presenceLabel],
    ],
    [
      ["online", "Online"],
      ["connecting", "Connecting"],
      ["identity_pending", "Waiting for host"],
      ["not_paired", "Pair host"],
      ["identity_changed", "Identity changed"],
      ["sign_in_required", "Verification needed"],
      ["device_limit", "Device limit"],
      ["key_revoked", "Revoked"],
    ],
  );
  assert.equal(presenceLabelForOwnerHostKind("offline"), "Offline");
  assert.deepEqual(
    built.pairedTargets.map((t) => t.host.deviceId),
    ["dev-ready"],
    "pairedTargets must include ready hosts ONLY",
  );
});

test("createStockAutoPairingCoordinator memoizes attempts, applies 2s->60s exponential backoff, and sticks blocked states until login changes or retry", async () => {
  assert.deepEqual(
    [0, 1, 2, 3, 4, 5, 6, 7].map((n) => nextAutoPairBackoffMs(n)),
    [0, AUTO_PAIR_BACKOFF_BASE_MS, 4_000, 8_000, 16_000, 32_000, AUTO_PAIR_BACKOFF_MAX_MS, AUTO_PAIR_BACKOFF_MAX_MS],
  );

  let now = 10_000;
  let ensureCalls = 0;
  let pinCalls = 0;
  let ensureBehavior: "fail" | "sign_in_required" | "ready" = "fail";
  let pinBehavior: "identity_changed" | "pinned" = "identity_changed";

  const host: HostDeviceDescriptor = {
    deviceId: "dev-auto",
    deviceGeneration: 1,
    ownerUserId: "owner-1",
    label: "Auto Mac",
    identityPubEd25519: "ed",
    secretBoxPubX25519: "x2",
    secretBoxPubSig: "sig",
    controlKeyEpoch: 1,
    lastSeenAt: new Date(now).toISOString(),
    revokedAt: null,
    accountIdentity: {
      deviceGeneration: 1,
      identityPubEd25519: "ed",
      identityPubMlDsa65: "mldsa",
      hybridFingerprintSha384: "b".repeat(96),
      identityKeyId: "kid-1",
      attestation: {},
      pairingMode: "account_auto",
      publishedAt: new Date(now).toISOString(),
    },
  };

  const makePinned = (loginId: string): PinnedAccountContext => ({
    loginId,
    userId: "owner-1",
    workspaceId: "ws-1",
    viewGeneration: 1,
    isCurrent: () => true,
  });

  const coordinator = createStockAutoPairingCoordinator(
    {
      ensureKey: async () => {
        ensureCalls += 1;
        if (ensureBehavior === "fail") throw new Error("transient 503");
        if (ensureBehavior === "sign_in_required") {
          return { kind: "sign_in_required", record: null, cloudKey: null, reason: "fresh_auth_required" };
        }
        return {
          kind: "ready",
          record: {} as never,
          cloudKey: {} as never,
          accountTrusted: true,
        };
      },
      pinHost: async () => {
        pinCalls += 1;
        if (pinBehavior === "identity_changed") {
          return { kind: "identity_changed", existingPin: {} as never, reason: "same_generation_key_changed" };
        }
        return { kind: "pinned", identity: {} as never, changed: true };
      },
      resolve: async (_h, _p, opts) => {
        if (opts?.pinResult?.kind === "identity_changed") return { kind: "identity_changed" };
        if (opts?.keyStatus?.kind === "sign_in_required") return { kind: "sign_in_required" };
        if (opts?.keyStatus?.kind === "ready" && opts?.pinResult?.kind === "pinned") {
          return { kind: "ready", config: { workspaceId: "ws-1" } as never, trustSource: "account" };
        }
        return { kind: "pending" };
      },
    },
    { nowMs: () => now },
  );

  const login1 = makePinned("login-1");

  // Transient failure #1 -> backs off 2s; identity_changed pins sticks immediately.
  const r1 = await coordinator.sync([host], login1);
  assert.equal(ensureCalls, 1);
  assert.equal(pinCalls, 1);
  assert.equal(r1.pairingStatesByDeviceId.get("dev-auto"), "identity_changed");

  // Poll at +1.5s: inside 2s backoff -> zero extra ensureKey or pinHost calls.
  now += 1_500;
  await coordinator.sync([host], login1);
  assert.equal(ensureCalls, 1);
  assert.equal(pinCalls, 1);

  // Poll at +2s: ensureKey retries (failure #2 -> backs off 4s); blocked pin still sticks.
  now += 600;
  await coordinator.sync([host], login1);
  assert.equal(ensureCalls, 2);
  assert.equal(pinCalls, 1);

  // Poll at +3s: inside 4s backoff -> still 2 calls.
  now += 3_000;
  await coordinator.sync([host], login1);
  assert.equal(ensureCalls, 2);

  // Poll at +4s -> returns blocked sign_in_required -> STICKS on subsequent polls!
  ensureBehavior = "sign_in_required";
  now += 1_500;
  await coordinator.sync([host], login1);
  assert.equal(ensureCalls, 3);
  now += 120_000;
  await coordinator.sync([host], login1);
  assert.equal(ensureCalls, 3, "blocked sign_in_required state must stick across polls");
  assert.equal(pinCalls, 1, "blocked identity_changed state must stick across polls");

  // Explicit retry() unblocks both ensureKey and pinHost!
  ensureBehavior = "ready";
  pinBehavior = "pinned";
  coordinator.retry();
  const rReady = await coordinator.sync([host], login1);
  assert.equal(ensureCalls, 4);
  assert.equal(pinCalls, 2);
  assert.equal(rReady.pairingStatesByDeviceId.get("dev-auto"), "ready");
  assert.equal(rReady.pairedConfigsByDeviceId.size, 1);

  // Memoized once ready: subsequent polls make zero extra ensureKey/pinHost calls.
  now += 60_000;
  await coordinator.sync([host], login1);
  assert.equal(ensureCalls, 4);
  assert.equal(pinCalls, 2);

  // Changing loginId resets memoization automatically.
  const login2 = makePinned("login-2");
  await coordinator.sync([host], login2);
  assert.equal(ensureCalls, 5);
  assert.equal(pinCalls, 3);
});

test("rapid multi-binding onClosed and directory poll overlap keep markers stable, bump cacheEpoch, and filter channelWakeOnly", async (t) => {
  t.after(() => releaseRemoteStock());
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const pinned: PinnedAccountContext = {
    loginId: "login-burst",
    userId: "owner-burst",
    workspaceId: "ws-burst",
    viewGeneration: 1,
    isCurrent: () => true,
  };
  const makeTarget = (idx: number, opts?: { controlKeyEpoch?: number; channelWakeOnly?: boolean }): StockHostTarget => ({
    host: {
      deviceId: "dev-mac-mini",
      deviceGeneration: 1,
      ownerUserId: pinned.userId,
      label: "Mac mini",
      controlKeyEpoch: opts?.controlKeyEpoch ?? 1,
      lastSeenAt: new Date(now).toISOString(),
      identityPubEd25519: "",
      secretBoxPubX25519: "",
      secretBoxPubSig: "",
    },
    binding: {
      bindingId: `bind-${idx}`,
      bindingEpoch: 1,
      deviceId: "dev-mac-mini",
      deviceGeneration: 1,
      ownerUserId: pinned.userId,
      primaryWorkspaceId: pinned.workspaceId!,
      principalId: `seat-${idx}`,
      engineThreadId: `thread-${idx}`,
      inboundPolicy: "owner_only",
      ...(opts?.channelWakeOnly ? { channelWakeOnly: true } : {}),
    },
    options: {
      apiUrl: "https://api.commonswarm.com",
      anonKey: "fixture-anon",
      getAccessToken: async () => {
        throw new Error("Simulated transient relay failure.");
      },
      relayE2eeV2: {
        workspaceId: pinned.workspaceId!,
        deviceKeyId: "dev-mac-mini",
        expectedHostFingerprintSha384: "fixture",
        pinnedHostPublicKey: {
          suite: "ed25519+ml-dsa-65",
          classicalPublicKey: new Uint8Array(),
          mlDsa65PublicKey: new Uint8Array(),
        },
        ownerSigner: {
          suite: "ecdsa-p256+ml-dsa-65",
          clientKeyId: "fixture",
          signClassical: () => {
            throw new Error("Not used.");
          },
          mlDsa65SecretKey: new Uint8Array(),
        },
      },
    },
  });

  // 5 active bindings + 1 channelWakeOnly binding (which must be filtered out immediately).
  const initialTargets = [1, 2, 3, 4, 5].map((idx) => makeTarget(idx));
  updateRemoteStock(pinned, [...initialTargets, makeTarget(6, { channelWakeOnly: true })]);
  const initialEnvs = remoteStockEnvironments();
  assert.equal(initialEnvs.length, 5, "channelWakeOnly binding must be excluded from remote stock environments");
  const initialMarkers = new Map(initialEnvs.map((e) => [e.id, e.marker]));

  // Rapidly open + close all 5 bindings overlapping with heartbeat directory refreshes.
  for (let round = 1; round <= 3; round += 1) {
    const conns = remoteStockEnvironments().map((env) => openRemoteStock(env));
    await Promise.all(conns.map((c) => c.registration.catch(() => {})));
    for (const c of conns) c.relay.dispose();
    now += 1_000;
    updateRemoteStock(pinned, [1, 2, 3, 4, 5].map((idx) => makeTarget(idx)));
    const after = remoteStockEnvironments();
    assert.equal(after.length, 5);
    for (const env of after) {
      assert.equal(env.marker, initialMarkers.get(env.id), `marker must stay stable across transient onClosed round ${round}`);
      assert.equal(env.cacheEpoch, round, `cacheEpoch must increment on each onClosed round ${round}`);
    }
  }

  // Real controlKeyEpoch rotation rotates every marker and resets cacheEpoch to 0.
  now += 1_000;
  updateRemoteStock(pinned, [1, 2, 3, 4, 5].map((idx) => makeTarget(idx, { controlKeyEpoch: 2 })));
  for (const env of remoteStockEnvironments()) {
    assert.notEqual(env.marker, initialMarkers.get(env.id), "controlKeyEpoch rotation must mint fresh marker");
    assert.equal(env.cacheEpoch, 0, "controlKeyEpoch rotation must reset cacheEpoch");
  }
});

test("unchanged directory poll retains connected relay target identity and never rolls back cacheEpoch after real close", async (t) => {
  t.after(() => releaseRemoteStock());
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const pinned: PinnedAccountContext = {
    loginId: "login-connected-poll",
    userId: "owner-connected-poll",
    workspaceId: "ws-connected-poll",
    viewGeneration: 1,
    isCurrent: () => true,
  };
  let updateCallTag = "";
  let stopPendingToken: (() => void) | undefined;
  t.after(() => stopPendingToken?.());
  const makeTarget = (tag?: string): StockHostTarget => ({
    host: {
      deviceId: "dev-connected-poll",
      deviceGeneration: 1,
      ownerUserId: pinned.userId,
      label: "Mac mini",
      controlKeyEpoch: 1,
      lastSeenAt: new Date(now).toISOString(),
      identityPubEd25519: "",
      secretBoxPubX25519: "",
      secretBoxPubSig: "",
    },
    binding: {
      bindingId: "bind-connected-poll",
      bindingEpoch: 1,
      deviceId: "dev-connected-poll",
      deviceGeneration: 1,
      ownerUserId: pinned.userId,
      primaryWorkspaceId: pinned.workspaceId!,
      principalId: "seat-connected-poll",
      engineThreadId: "thread-connected-poll",
      inboundPolicy: "owner_only",
    },
    options: {
      apiUrl: "https://api.commonswarm.com",
      anonKey: "fixture-anon",
      getAccessToken: async () => new Promise<string>((_resolve, reject) => {
        stopPendingToken = () => reject(new Error("test_done"));
      }),
      relayE2eeV2: {
        workspaceId: pinned.workspaceId!,
        deviceKeyId: "dev-connected-poll",
        expectedHostFingerprintSha384: "fixture",
        pinnedHostPublicKey: {
          suite: "ed25519+ml-dsa-65",
          classicalPublicKey: new Uint8Array(),
          mlDsa65PublicKey: new Uint8Array(),
        },
        ownerSigner: {
          suite: "ecdsa-p256+ml-dsa-65",
          clientKeyId: "fixture",
          signClassical: () => { throw new Error("unused"); },
          mlDsa65SecretKey: new Uint8Array(),
        },
      },
    },
    ...(tag !== undefined
      ? {
          sendHostUpdate: async (targetVersion) => {
            updateCallTag = tag;
            return { ok: true, commandId: "cmd-1", fromVersion: "0.1.113", targetVersion, restartScheduled: true };
          },
        }
      : {}),
  });

  updateRemoteStock(pinned, [makeTarget("v1")]);
  const env = remoteStockEnvironments()[0]!;
  const conn = openRemoteStock(env);
  let disposeCount = 0;
  const origDispose = conn.relay.dispose.bind(conn.relay);
  conn.relay.dispose = () => {
    disposeCount += 1;
    origDispose();
  };
  assert.equal(isRemoteStockCurrent(conn), true);
  assert.equal(hasLiveRemoteConnection(env.id), true);

  // Unchanged directory poll with a brand-new StockHostTarget object and refreshed sendHostUpdate callback
  // MUST retain target identity, keep the healthy connection alive, and refresh sendHostUpdate.
  now += 5_000;
  updateRemoteStock(pinned, [makeTarget("v2")]);
  assert.equal(disposeCount, 0, "unchanged directory poll must not dispose an active connection");
  assert.equal(isRemoteStockCurrent(conn), true);
  assert.equal(hasLiveRemoteConnection(env.id), true);
  assert.equal(remoteStockEnvironments()[0]?.marker, env.marker);
  assert.equal(remoteStockEnvironments()[0]?.cacheEpoch, 0);
  const updateTarget = getRemoteStockHostUpdateTarget(env.id);
  assert.ok(updateTarget);
  await updateTarget.sendHostUpdate("0.1.114");
  assert.equal(updateCallTag, "v2");

  // Unchanged directory poll that intentionally omits sendHostUpdate must clear host update capability
  // without falling back to the retained prior target's stale callback, while keeping the relay alive.
  now += 5_000;
  updateRemoteStock(pinned, [makeTarget(undefined)]);
  assert.equal(disposeCount, 0, "omitting sendHostUpdate on unchanged poll must not dispose active relay");
  assert.equal(isRemoteStockCurrent(conn), true);
  assert.equal(
    getRemoteStockHostUpdateTarget(env.id),
    null,
    "omitted sendHostUpdate must not fall back to retained prior target callback",
  );

  // Real close increments cacheEpoch to 1; subsequent unchanged poll must NEVER roll cacheEpoch back to 0.
  conn.relay.dispose();
  assert.equal(remoteStockEnvironments()[0]?.presence, "offline");
  assert.equal(remoteStockEnvironments()[0]?.cacheEpoch, 1);
  assert.equal(hasLiveRemoteConnection(env.id), false);
  updateRemoteStock(pinned, [makeTarget("v3")]);
  assert.equal(remoteStockEnvironments()[0]?.cacheEpoch, 1, "unchanged poll must never roll back incremented cacheEpoch");
  assert.equal(remoteStockEnvironments()[0]?.marker, env.marker);
});

test("stockEnvironmentCache disables cross-close/re-admission retention against delayed saves, same-ID/sequence content drift, and empty provider inventories", () => {
  const envId = "stock-remote-env-1";
  const stores = [stockEnvironmentCache, createDisabledEnvironmentCacheStore()];

  const oldShell = {
    snapshotSequence: 10,
    projects: [{ id: "proj-1" }],
    threads: [{ id: "thread-1", title: "old-secret-title" }],
    archivedThreads: [],
  };
  const newShellSameIdsSeq = {
    snapshotSequence: 10,
    projects: [{ id: "proj-1" }],
    threads: [{ id: "thread-1", title: "new-sanitized-title" }],
    archivedThreads: [],
  };
  const oldThreadSameIdSeq = {
    snapshotSequence: 10,
    projection: { thread: { id: "thread-1", title: "old-secret-thread-body" } },
  };
  const newThreadSameIdSeq = {
    snapshotSequence: 10,
    projection: { thread: { id: "thread-1", title: "new-thread-body" } },
  };
  const oldConfigWithProviders = {
    cwd: "/work/a",
    providers: [{ instanceId: "codex", provider: "codex", status: "ready", enabled: true }],
  };
  const newConfigEmptyProviders = {
    cwd: "/work/a",
    providers: [],
  };

  for (const store of stores) {
    // Live save, delayed save after close/reconnect, same-(id,seq) different-content delayed save,
    // and delayed save with old providers after a fresh empty provider inventory must all never retain data.
    assert.equal(store.saveShell(envId, newShellSameIdsSeq), false);
    assert.equal(store.saveShell(envId, oldShell), false);
    assert.equal(store.loadShell(envId), undefined);

    assert.equal(store.saveThread(envId, newThreadSameIdSeq), false);
    assert.equal(store.saveThread(envId, oldThreadSameIdSeq), false);
    assert.equal(store.loadThread(envId, "thread-1"), undefined);

    assert.equal(store.saveServerConfig(envId, newConfigEmptyProviders), false);
    assert.equal(store.saveServerConfig(envId, oldConfigWithProviders), false);
    assert.equal(store.loadServerConfig(envId), undefined);
  }
});
