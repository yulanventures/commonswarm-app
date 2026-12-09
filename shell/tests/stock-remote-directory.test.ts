import assert from "node:assert/strict";
import { test } from "node:test";
import {
  CONNECTING_POLL_DELAY,
  HIDDEN_POLL_DELAY,
  STEADY_POLL_DELAY,
  TRANSIENT_ERROR_BASE_DELAY,
  TRANSIENT_ERROR_MAX_DELAY,
  nextStockDirectoryPollDelayMs,
  openRemoteStock,
  releaseRemoteStock,
  remoteStockEnvironments,
  requestStockDirectoryRefresh,
  subscribeStockDirectory,
  updateRemoteStock,
  type RemoteStockEnvironment,
  type StockHostTarget,
} from "../apps/web/src/upstream-shims/lib/stock-remote.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/auth.ts";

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

  // Closing an open remote tunnel marks the host offline and rotates its marker immediately
  // so platform.ts invalidates any cached snapshot without waiting for a directory refresh.
  const openedEnv = remoteStockEnvironments()[0]!;
  const beforeCloseMarker = openedEnv.marker;
  const conn = openRemoteStock(openedEnv);
  await conn.registration.catch(() => {});
  conn.relay.dispose();
  assert.equal(remoteStockEnvironments()[0]?.presence, "offline");
  assert.notEqual(remoteStockEnvironments()[0]?.marker, beforeCloseMarker);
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
