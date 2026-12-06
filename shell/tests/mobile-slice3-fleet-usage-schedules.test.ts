import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  AgentSheetFenceController,
  MOBILE_KEYCHAIN_ACCESSIBILITY,
  MobileHost,
  armDeleteScheduleConfirmation,
  armRevokeControlKeyConfirmation,
  armUnpinHostConfirmation,
  buildHostFleetViewModel,
  buildLinkedPrViewModels,
  buildScheduleListViewModel,
  buildThreadFileQuickSummaries,
  createPreviewMobileHost,
  deriveQuotaMeterTone,
  executeTargetBoundConfirmation,
  extractHostProviderUsage,
  formatQuotaResetLabel,
  matchesDeleteScheduleConfirmation,
  matchesRevokeControlKeyConfirmation,
  matchesUnpinHostConfirmation,
  normalizeProviderUsageEntries,
  type MobileSecureStorePort,
} from "../apps/mobile/src/index.ts";
import {
  resolveControlKeyScope,
  type HostDeviceDescriptor,
  type HostScheduledTask,
  type PinnedHostIdentity,
} from "../packages/session-client/src/index.ts";
import { checkShellTrademarkHygiene } from "../scripts/check-trademark-hygiene.mjs";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const MOBILE_SRC_DIR = resolve(SHELL_ROOT, "apps/mobile/src");

function makeDevice(overrides: Partial<HostDeviceDescriptor> = {}): HostDeviceDescriptor {
  return {
    deviceId: "91000000-0000-4000-8000-000000000001",
    deviceGeneration: 1,
    ownerUserId: "00000000-0000-4000-8000-0000000000a1",
    label: "Mac mini Studio",
    identityPubEd25519: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    secretBoxPubX25519: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
    secretBoxPubSig: "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw==",
    controlKeyEpoch: 1,
    lastSeenAt: "2026-12-06T00:00:00.000Z",
    revokedAt: null,
    capabilities: { providers: ["codex", "gemini"] },
    ...overrides,
  };
}

function makePinned(overrides: Partial<PinnedHostIdentity> = {}): PinnedHostIdentity {
  return {
    deviceId: "91000000-0000-4000-8000-000000000001",
    deviceGeneration: 1,
    identityPubEd25519: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    identityFingerprintSha256: "a4f921c89e3b0000000000000000000000000000000000000000000000000000",
    identitySasFingerprint: "A4F9-21C8-9E3B",
    pinnedAt: "2026-12-05T00:00:00.000Z",
    ...overrides,
  };
}

function makeTask(overrides: Partial<HostScheduledTask> = {}): HostScheduledTask {
  return {
    id: "sched-1",
    title: "Nightly test suite",
    prompt: "Run unit tests",
    enabled: true,
    schedule: { type: "interval", everyMs: 60 * 60_000 },
    projectId: "proj-1",
    threadId: null,
    threadMode: "new_thread",
    workspaceStrategy: { type: "root" },
    modelSelection: { provider: "codex", model: "gpt-6.2", runtimeMode: "approval-required" },
    runtimeMode: "approval-required",
    interactionMode: "default",
    createdAt: "2026-12-01T00:00:00.000Z",
    updatedAt: "2026-12-06T00:00:00.000Z",
    nextRunAt: "2026-12-06T01:00:00.000Z",
    lastRunAt: "2026-12-05T23:00:00.000Z",
    lastRunStatus: "succeeded",
    lastRunError: null,
    runCount: 5,
    blockedByPolicy: null,
    isReadOnlyWebhook: false,
    ...overrides,
  };
}

test("Slice 3 host-fleet-model classifies online, degraded, key-rotated, offline, and revoked hosts", () => {
  const nowMs = Date.parse("2026-12-06T00:01:00.000Z");

  const onlinePinned = makeDevice({
    deviceId: "91000000-0000-4000-8000-000000000001",
    label: "Mac mini Studio",
    lastSeenAt: "2026-12-06T00:00:30.000Z",
  });
  const rotatedHost = makeDevice({
    deviceId: "91000000-0000-4000-8000-000000000002",
    label: "Rotated Host",
    deviceGeneration: 2,
    lastSeenAt: "2026-12-06T00:00:45.000Z",
  });
  const offlineUnpinned = makeDevice({
    deviceId: "91000000-0000-4000-8000-000000000003",
    label: "Archive Box",
    lastSeenAt: "2026-12-05T20:00:00.000Z",
  });
  const revokedHost = makeDevice({
    deviceId: "91000000-0000-4000-8000-000000000004",
    label: "Old Laptop",
    revokedAt: "2026-12-05T12:00:00.000Z",
  });

  const fleet = buildHostFleetViewModel({
    devices: [revokedHost, offlineUnpinned, rotatedHost, onlinePinned],
    pinnedByDevice: {
      [onlinePinned.deviceId]: makePinned({ deviceId: onlinePinned.deviceId }),
      [rotatedHost.deviceId]: makePinned({
        deviceId: rotatedHost.deviceId,
        deviceGeneration: 1,
      }),
    },
    nowMs,
  });

  assert.equal(fleet.total, 4);
  assert.equal(fleet.onlineCount, 1);
  assert.equal(fleet.pinnedCount, 1);
  assert.equal(fleet.degradedCount, 1);

  // Pinned online host sorts first and can launch agents.
  assert.equal(fleet.items[0]!.device.label, "Mac mini Studio");
  assert.equal(fleet.items[0]!.health, "online");
  assert.equal(fleet.items[0]!.pinStatus, "pinned");
  assert.equal(fleet.items[0]!.canLaunchAgent, true);
  assert.equal(fleet.items[0]!.fingerprintDisplay, "A4F9-21C8-9E3B");
  assert.deepEqual(fleet.items[0]!.providerLabels, ["Codex", "Gemini"]);

  // Rotated host fails closed: degraded, Re-pin required, cannot launch agents.
  const rotatedVm = fleet.items.find((i) => i.device.label === "Rotated Host")!;
  assert.equal(rotatedVm.pinStatus, "key_rotated");
  assert.equal(rotatedVm.health, "degraded");
  assert.equal(rotatedVm.healthLabel, "Re-pin required");
  assert.equal(rotatedVm.canLaunchAgent, false);

  // Offline unpinned host cannot launch agents until pinned.
  const offlineVm = fleet.items.find((i) => i.device.label === "Archive Box")!;
  assert.equal(offlineVm.health, "offline");
  assert.equal(offlineVm.pinStatus, "unpinned");
  assert.equal(offlineVm.canLaunchAgent, false);

  // Revoked host fails closed.
  const revokedVm = fleet.items.find((i) => i.device.label === "Old Laptop")!;
  assert.equal(revokedVm.health, "revoked");
  assert.equal(revokedVm.canLaunchAgent, false);
});

test("Slice 3 provider usage normalizer enforces strict bounds and never fabricates percentages", () => {
  const nowMs = Date.parse("2026-12-06T00:00:00.000Z");

  const normalized = normalizeProviderUsageEntries(
    [
      {
        driver: "codex",
        instanceId: "codex",
        installed: true,
        enabled: true,
        version: "0.42.1",
        latestVersion: "0.43.0",
        advisory: "behind_latest",
        windows: [
          { kind: "session", usedPercent: 25, resetsAt: "2026-12-06T02:30:00.000Z" },
          { kind: "weekly", usedPercent: 88, resetsAt: "2026-12-09T04:00:00.000Z" },
          { kind: "monthly", usedPercent: 140, resetsAt: "2026-12-31T00:00:00.000Z" }, // rejected > 100
          { kind: "other", usedPercent: -5, resetsAt: "invalid" }, // rejected < 0
        ],
      },
      {
        driver: "gemini",
        instanceId: "gemini",
        installed: true,
        enabled: true,
        version: "not-a-valid-version!!!",
        meterStatus: "access_required",
        windows: [],
      },
      {
        driver: "untrusted_arbitrary_driver",
        installed: true,
        windows: [{ kind: "session", usedPercent: 10 }],
      },
    ],
    { activeThreadsByProvider: { codex: 2 }, nowMs },
  );

  assert.equal(normalized.length, 2);

  const codex = normalized[0]!;
  assert.equal(codex.displayName, "Codex");
  assert.equal(codex.version, "0.42.1");
  assert.equal(codex.latestVersion, "0.43.0");
  assert.equal(codex.advisory, "behind_latest");
  assert.equal(codex.activeThreadsCount, 2);
  assert.equal(codex.windows.length, 2);
  assert.equal(codex.windows[0]!.remainingPercent, 75);
  assert.equal(codex.windows[0]!.tone, "working");
  assert.equal(codex.windows[0]!.resetLabel, "Resets in 2h 30m");
  assert.equal(codex.windows[1]!.remainingPercent, 12);
  assert.equal(codex.windows[1]!.tone, "danger");
  assert.equal(codex.windows[1]!.resetLabel, "Resets in 3d 4h");

  const gemini = normalized[1]!;
  assert.equal(gemini.version, null);
  assert.equal(gemini.windows.length, 0);
  assert.equal(gemini.statusMessage, "Usage access is off");

  assert.equal(deriveQuotaMeterTone(10), "danger");
  assert.equal(deriveQuotaMeterTone(30), "needsYou");
  assert.equal(deriveQuotaMeterTone(80), "working");
  assert.equal(formatQuotaResetLabel("2026-12-05T23:59:00.000Z", nowMs), "Resets soon");

  // Host without published usage windows surfaces configured providers honestly with zero meters.
  const noMeters = extractHostProviderUsage({
    device: makeDevice({ capabilities: { providers: ["codex", "antigravity"] } }),
    hostHealth: "online",
    nowMs,
  });
  assert.equal(noMeters.hasMeters, false);
  assert.equal(noMeters.providers.length, 2);
  assert.equal(noMeters.providers[0]!.windows.length, 0);
  assert.equal(noMeters.providers[0]!.statusMessage, "No usage meters available");
});

test("Slice 3 schedule view-model filters cleanly and enforces fail-closed action gating", () => {
  const activeTask = makeTask({ id: "t-active", enabled: true });
  const pausedWebhook = makeTask({
    id: "t-webhook",
    enabled: false,
    isReadOnlyWebhook: true,
    schedule: { type: "webhook", hasSecret: true },
  });
  const blockedTask = makeTask({
    id: "t-blocked",
    enabled: true,
    blockedByPolicy: "Policy blocked",
  });
  const runningTask = makeTask({
    id: "t-running",
    enabled: true,
    lastRunStatus: "running",
  });

  const liveAll = buildScheduleListViewModel({
    tasks: [activeTask, pausedWebhook, blockedTask, runningTask],
    filter: "all",
    timeZone: "America/Chicago",
    isLive: true,
    nowMs: Date.parse("2026-12-06T00:00:00.000Z"),
  });
  assert.equal(liveAll.totalCount, 4);
  assert.equal(liveAll.activeCount, 3);
  assert.equal(liveAll.pausedCount, 1);
  assert.equal(liveAll.items[0]!.nextRunLabel, "in 1h");
  assert.equal(liveAll.items[0]!.lastRunLabel, "1h");

  assert.equal(liveAll.items[0]!.canRunNow, true);
  assert.equal(liveAll.items[0]!.canToggle, true);
  assert.equal(liveAll.items[0]!.canEdit, true);

  // Read-only paused webhook cannot be re-enabled or edited from mobile.
  assert.equal(liveAll.items[1]!.canToggle, false);
  assert.equal(liveAll.items[1]!.canEdit, false);

  // Blocked and currently running tasks cannot trigger Run now.
  assert.equal(liveAll.items[2]!.statusLabel, "Blocked");
  assert.equal(liveAll.items[2]!.canRunNow, false);
  assert.equal(liveAll.items[3]!.statusLabel, "Running");
  assert.equal(liveAll.items[3]!.canRunNow, false);

  // Offline host fails closed on all mutating actions.
  const offlinePaused = buildScheduleListViewModel({
    tasks: [activeTask, pausedWebhook],
    filter: "paused",
    timeZone: null,
    isLive: false,
  });
  assert.equal(offlinePaused.items.length, 1);
  assert.equal(offlinePaused.items[0]!.canRunNow, false);
  assert.equal(offlinePaused.items[0]!.canToggle, false);
  assert.equal(offlinePaused.items[0]!.canDelete, false);
});

test("Slice 3 PRs and thread files inspector enforces https:// PR URLs and parses changed file stats", () => {
  const prs = buildLinkedPrViewModels([
    {
      repository: "yulanventures/commonswarm-app",
      number: 947,
      url: "https://github.com/yulanventures/commonswarm-app/pull/947",
      state: "merged",
      checksState: "passed",
      watching: false,
    },
    {
      repository: "yulanventures/commonswarm-app",
      number: 948,
      url: "https://github.com/yulanventures/commonswarm-app/pull/948",
      state: "open",
      checksState: "failing",
      watching: true,
    },
    {
      repository: "evil/repo",
      number: 1,
      url: "javascript:alert(1)",
      state: "open",
    },
    {
      repository: "evil/repo",
      number: 2,
      url: "http://github.com/evil/repo/pull/2",
      state: "open",
    },
    {
      repository: "evil/repo",
      number: 3,
      url: "https://user:pass@github.com/evil/repo/pull/3",
      state: "open",
    },
  ]);

  assert.equal(prs.length, 2);
  assert.equal(prs[0]!.displayRef, "yulanventures/commonswarm-app#947");
  assert.equal(prs[0]!.stateLabel, "Merged");
  assert.equal(prs[0]!.stateTone, "accent");
  assert.equal(prs[0]!.checksTone, "working");
  assert.equal(prs[1]!.stateTone, "working");
  assert.equal(prs[1]!.checksTone, "danger");

  const files = buildThreadFileQuickSummaries([
    {
      filePath: "shell/apps/mobile/src/screens/SchedulesScreen.tsx",
      patch: [
        "@@ -1,2 +1,4 @@",
        " import React from 'react';",
        "-const a = 1;",
        "+const a = 2;",
        "+const b = 3;",
        "+const c = 4;",
      ].join("\n"),
    },
  ]);
  assert.equal(files.length, 1);
  assert.equal(files[0]!.fileName, "SchedulesScreen.tsx");
  assert.equal(files[0]!.directory, "shell/apps/mobile/src/screens");
  assert.equal(files[0]!.addedLines, 3);
  assert.equal(files[0]!.removedLines, 1);
  assert.equal(files[0]!.language, "ts");
});

test("Slice 3 security review AgentSheetFenceController.runSafe drops both late successes and late rejections on context switch", async () => {
  const fence = new AgentSheetFenceController({
    contextFenceKey: "acct-a:ws-1:1",
    deviceId: "dev-1:1",
    threadKey: null,
  });

  let rejectStale!: (err: Error) => void;
  const inflightErr = fence.runSafe(
    () =>
      new Promise<string>((_resolve, reject) => {
        rejectStale = reject;
      }),
  );

  fence.updateAnchor({
    contextFenceKey: "acct-b:ws-2:2",
    deviceId: "dev-1:1",
    threadKey: null,
  });

  rejectStale(new Error("Old account token expired"));
  assert.deepEqual(await inflightErr, { status: "stale" });

  // Active anchor rejection surfaces cleanly as status: "error".
  const activeErr = await fence.runSafe(async () => {
    throw new Error("Host busy");
  });
  assert.equal(activeErr.status, "error");
});

test("Slice 3 security review target-bound confirmations block Revoke, Unpin, and Schedule Delete when target drifts between tap 1 and tap 2", async () => {
  const ctxA = "acct-a:ws-1:1";
  const ctxB = "acct-b:ws-2:2";

  // 1. Control key Revoke confirmation bound to (contextFenceKey, keyId, sasFingerprint).
  const keyV1 = { keyId: "key-1", sasFingerprint: "1111-2222-3333" };
  const keyV2 = { keyId: "key-2", sasFingerprint: "4444-5555-6666" };
  let armedRevoke = armRevokeControlKeyConfirmation(ctxA, keyV1);
  assert.ok(armedRevoke);
  assert.equal(matchesRevokeControlKeyConfirmation(armedRevoke, ctxA, keyV1), true);
  assert.equal(matchesRevokeControlKeyConfirmation(armedRevoke, ctxA, keyV2), false);
  assert.equal(matchesRevokeControlKeyConfirmation(armedRevoke, ctxB, keyV1), false);

  // Refresh replaces the active key between tap 1 and tap 2 -> mutation MUST be blocked & disarmed.
  let currentKey = keyV2;
  let revokeCalls = 0;
  const revokeDrifted = await executeTargetBoundConfirmation({
    isStillCurrent: () => true,
    isTargetCurrent: () => matchesRevokeControlKeyConfirmation(armedRevoke, ctxA, currentKey),
    onTargetChanged: () => {
      armedRevoke = null;
    },
    mutate: async () => {
      revokeCalls += 1;
    },
  });
  assert.equal(revokeDrifted.status, "target_changed");
  assert.equal(revokeCalls, 0);
  assert.equal(armedRevoke, null);

  // Fresh confirmation on keyV2 executes cleanly.
  armedRevoke = armRevokeControlKeyConfirmation(ctxA, keyV2);
  const revokeFresh = await executeTargetBoundConfirmation({
    isStillCurrent: () => true,
    isTargetCurrent: () => matchesRevokeControlKeyConfirmation(armedRevoke, ctxA, currentKey),
    onTargetChanged: () => {
      armedRevoke = null;
    },
    mutate: async () => {
      revokeCalls += 1;
    },
  });
  assert.equal(revokeFresh.status, "executed");
  assert.equal(revokeCalls, 1);

  // 2. Host Unpin confirmation bound to (contextFenceKey, deviceId, deviceGeneration, identityPubEd25519, sasFingerprint).
  const deviceGen1 = makeDevice({ deviceGeneration: 1 });
  const pinnedGen1 = makePinned({ deviceGeneration: 1 });
  const deviceGen2 = makeDevice({ deviceGeneration: 2 });
  const pinnedGen2 = makePinned({ deviceGeneration: 2 });
  const pinnedDifferentSas = makePinned({
    deviceGeneration: 1,
    identitySasFingerprint: "FFFF-EEEE-DDDD",
  });

  let armedUnpin = armUnpinHostConfirmation(ctxA, deviceGen1, pinnedGen1);
  assert.ok(armedUnpin);
  assert.equal(matchesUnpinHostConfirmation(armedUnpin, ctxA, deviceGen1, pinnedGen1), true);
  assert.equal(matchesUnpinHostConfirmation(armedUnpin, ctxA, deviceGen2, pinnedGen2), false);
  assert.equal(matchesUnpinHostConfirmation(armedUnpin, ctxA, deviceGen1, pinnedDifferentSas), false);
  assert.equal(matchesUnpinHostConfirmation(armedUnpin, ctxB, deviceGen1, pinnedGen1), false);

  // Device generation rotates between tap 1 and tap 2 -> unpin mutation MUST be blocked & disarmed.
  let unpinCalls = 0;
  const unpinDrifted = await executeTargetBoundConfirmation({
    isStillCurrent: () => true,
    isTargetCurrent: () => matchesUnpinHostConfirmation(armedUnpin, ctxA, deviceGen2, pinnedGen2),
    onTargetChanged: () => {
      armedUnpin = null;
    },
    mutate: async () => {
      unpinCalls += 1;
    },
  });
  assert.equal(unpinDrifted.status, "target_changed");
  assert.equal(unpinCalls, 0);
  assert.equal(armedUnpin, null);

  // 3. Schedule Delete confirmation bound to (contextFenceKey, deviceId, deviceGeneration, scheduleId, updatedAt).
  const taskV1 = makeTask({ id: "sched-1", updatedAt: "2026-12-06T00:00:00.000Z" });
  const taskV2 = makeTask({ id: "sched-1", updatedAt: "2026-12-06T00:05:00.000Z" });
  let armedDelete = armDeleteScheduleConfirmation(ctxA, deviceGen1, taskV1);
  assert.ok(armedDelete);
  assert.equal(matchesDeleteScheduleConfirmation(armedDelete, ctxA, deviceGen1, taskV1), true);
  assert.equal(matchesDeleteScheduleConfirmation(armedDelete, ctxA, deviceGen1, taskV2), false);
  assert.equal(matchesDeleteScheduleConfirmation(armedDelete, ctxA, deviceGen2, taskV1), false);
  assert.equal(matchesDeleteScheduleConfirmation(armedDelete, ctxB, deviceGen1, taskV1), false);

  let deleteCalls = 0;
  const deleteDrifted = await executeTargetBoundConfirmation({
    isStillCurrent: () => true,
    isTargetCurrent: () => matchesDeleteScheduleConfirmation(armedDelete, ctxA, deviceGen1, taskV2),
    onTargetChanged: () => {
      armedDelete = null;
    },
    mutate: async () => {
      deleteCalls += 1;
    },
  });
  assert.equal(deleteDrifted.status, "target_changed");
  assert.equal(deleteCalls, 0);
  assert.equal(armedDelete, null);

  // 4. Async account-switch race DURING in-flight listPinnedHosts() / getLocalControlKey() readback:
  // even if the readback itself resolves with matching target data, switching accounts while
  // the readback is pending MUST block mutation and disarm confirmation before mutate() runs.
  {
    const fence = new AgentSheetFenceController({
      contextFenceKey: ctxA,
      deviceId: null,
      threadKey: null,
    });
    let armedRaceUnpin = armUnpinHostConfirmation(ctxA, deviceGen1, pinnedGen1);
    let resolveListPinned!: (pins: readonly PinnedHostIdentity[]) => void;
    let raceUnpinMutateCalls = 0;

    const pendingUnpin = executeTargetBoundConfirmation({
      isStillCurrent: () => fence.getAnchor().contextFenceKey === armedRaceUnpin?.contextFenceKey,
      isTargetCurrent: async () => {
        const pins = await new Promise<readonly PinnedHostIdentity[]>((resolve) => {
          resolveListPinned = resolve;
        });
        return matchesUnpinHostConfirmation(
          armedRaceUnpin,
          fence.getAnchor().contextFenceKey,
          deviceGen1,
          pins[0] ?? null,
        );
      },
      onTargetChanged: () => {
        armedRaceUnpin = null;
      },
      mutate: async () => {
        raceUnpinMutateCalls += 1;
      },
    });

    // Account switches to ctxB while listPinnedHosts() is still pending!
    fence.updateAnchor({ contextFenceKey: ctxB, deviceId: null, threadKey: null });
    resolveListPinned([pinnedGen1]);

    const raceUnpinResult = await pendingUnpin;
    assert.equal(raceUnpinResult.status, "target_changed");
    assert.equal(raceUnpinMutateCalls, 0);
    assert.equal(armedRaceUnpin, null);

    // Same in-flight race for Revoke during getLocalControlKey():
    const revokeFence = new AgentSheetFenceController({
      contextFenceKey: ctxA,
      deviceId: null,
      threadKey: null,
    });
    let armedRaceRevoke = armRevokeControlKeyConfirmation(ctxA, keyV1);
    let resolveGetKey!: (key: typeof keyV1) => void;
    let raceRevokeMutateCalls = 0;

    const pendingRevoke = executeTargetBoundConfirmation({
      isStillCurrent: () =>
        revokeFence.getAnchor().contextFenceKey === armedRaceRevoke?.contextFenceKey,
      isTargetCurrent: async () => {
        const liveKey = await new Promise<typeof keyV1>((resolve) => {
          resolveGetKey = resolve;
        });
        // Simulate readback returning a matching key even though account switched mid-flight.
        return liveKey.keyId === keyV1.keyId;
      },
      onTargetChanged: () => {
        armedRaceRevoke = null;
      },
      mutate: async () => {
        raceRevokeMutateCalls += 1;
      },
    });

    revokeFence.updateAnchor({ contextFenceKey: ctxB, deviceId: null, threadKey: null });
    resolveGetKey(keyV1);

    const raceRevokeResult = await pendingRevoke;
    assert.equal(raceRevokeResult.status, "target_changed");
    assert.equal(raceRevokeMutateCalls, 0);
    assert.equal(armedRaceRevoke, null);
  }
});

test("Slice 3 security review MobileHost.unpinHostDevice and revokeClientControlKey reject stale expectedContext after account switch", async () => {
  const apiUrl = "https://api.commonswarm.com";
  const sharedDeviceId = "91000000-0000-4000-8000-000000000001";
  const userA = "00000000-0000-4000-8000-0000000000a1";
  const userB = "00000000-0000-4000-8000-0000000000b2";
  const wsA = "10000000-0000-4000-8000-000000000001";
  const wsB = "10000000-0000-4000-8000-000000000002";

  const entries = new Map<string, string>();
  const secureStore: MobileSecureStorePort = {
    isAvailable: () => true,
    isAvailableAsync: async () => true,
    getItem: (k, opts) => {
      assert.equal(opts.keychainAccessible, MOBILE_KEYCHAIN_ACCESSIBILITY);
      return entries.get(k) ?? null;
    },
    setItem: (k, v, opts) => {
      assert.equal(opts.keychainAccessible, MOBILE_KEYCHAIN_ACCESSIBILITY);
      entries.set(k, v);
    },
    deleteItem: (k) => {
      entries.delete(k);
    },
  };

  let signInCount = 0;
  const encodeJwt = (payload: Record<string, unknown>) => {
    const b64 = (o: unknown) =>
      Buffer.from(JSON.stringify(o)).toString("base64url");
    return `${b64({ alg: "HS256", typ: "JWT" })}.${b64(payload)}.sig`;
  };

  let fetchCalls = 0;
  const host = new MobileHost({
    config: { apiUrl, anonKey: encodeJwt({ role: "anon", ref: "test" }) },
    secureStore,
    webBrowser: {
      async openAuthSessionAsync(url, redirectUrl) {
        const state = new URL(url).searchParams.get("state") ?? "";
        return { type: "success", url: `${redirectUrl}?code=c&state=${encodeURIComponent(state)}` };
      },
    },
    goTrue: {
      buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
        const u = new URL("/auth/v1/authorize", apiUrl);
        u.searchParams.set("provider", provider);
        u.searchParams.set("redirect_to", redirectTo);
        u.searchParams.set("code_challenge", codeChallenge);
        u.searchParams.set("code_challenge_method", "S256");
        u.searchParams.set("state", state);
        return u.toString();
      },
      async exchangePkceCode() {
        signInCount += 1;
        const isFirst = signInCount === 1;
        return {
          accessToken: encodeJwt({ sub: isFirst ? userA : userB }),
          refreshToken: isFirst ? "ref-a" : "ref-b",
          expiresAt: Math.floor(Date.now() / 1000) + 3600,
          user: {
            id: isFirst ? userA : userB,
            email: isFirst ? "a@example.test" : "b@example.test",
            displayName: isFirst ? "Account A" : "Account B",
          },
        };
      },
      async verifyUser() {
        const isFirst = signInCount === 1;
        return {
          id: isFirst ? userA : userB,
          email: isFirst ? "a@example.test" : "b@example.test",
          displayName: isFirst ? "Account A" : "Account B",
        };
      },
      async refreshSession() {
        return {
          accessToken: encodeJwt({ sub: userB }),
          refreshToken: "ref-b",
          expiresAt: Math.floor(Date.now() / 1000) + 3600,
          user: { id: userB, email: "b@example.test", displayName: "Account B" },
        };
      },
      async signOutLocal() {
        return { revoked: true };
      },
    },
    transport: {
      getCapabilities: () => ({
        supportsCloudWorkspaces: true,
        supportsRealtimeSignals: false,
        supportsLocalWorktrees: false,
        supportsInlineDiffs: true,
        supportsTerminal: false,
        supportsAcpProviders: false,
      }),
      connect: async () => {},
      disconnect: async () => {},
      read: async (pinned, req) => {
        if (req.resource === "workspaces") {
          const isA = pinned.userId === userA;
          return {
            workspaces: [
              { workspace_id: isA ? wsA : wsB, name: isA ? "WS A" : "WS B", role: "owner" },
            ],
          } as never;
        }
        return {} as never;
      },
      command: async () => ({ status: "committed" }) as never,
      subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
    },
    agentDmFetch: (async () => {
      fetchCalls += 1;
      return { ok: true, status: 200, json: async () => ({}), text: async () => "{}" } as Response;
    }) as typeof globalThis.fetch,
  });

  try {
    await host.initialize();
    await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
    await host.controller.loadAccountOverview();
    await host.selectWorkspace(wsA);

    const pinnedCtxA = host.accounts.pinContext();
    assert.ok(pinnedCtxA);
    assert.equal(pinnedCtxA.userId, userA);

    // Pin the same deviceId under Account A AND Account B.
    await host.controlKeys.putPinnedHost(resolveControlKeyScope(apiUrl, userA), makePinned({ deviceId: sharedDeviceId }));
    await host.controlKeys.putPinnedHost(resolveControlKeyScope(apiUrl, userB), makePinned({ deviceId: sharedDeviceId }));

    // Add and switch to Account B.
    await host.signInWithOAuth({ provider: "google", purpose: "add-account" });
    await host.controller.loadAccountOverview();
    await host.selectWorkspace(wsB);
    assert.equal(host.getAuthStateSnapshot().activeAccount?.userId, userB);

    // Stale PinnedAccountContext from Account A MUST reject unpinHostDevice and leave Account B's pin intact!
    await assert.rejects(
      () => host.unpinHostDevice(sharedDeviceId, { expectedContext: pinnedCtxA }),
      /stale_context|changed/i,
    );
    await assert.rejects(
      () =>
        host.unpinHostDevice(sharedDeviceId, {
          expectedContext: { loginId: pinnedCtxA.loginId, workspaceId: wsA },
        }),
      /stale_context|changed/i,
    );

    const pinsOnB = await host.listPinnedHosts();
    assert.equal(pinsOnB.length, 1);
    assert.equal(pinsOnB[0]!.deviceId, sharedDeviceId);

    // Stale expectedContext from Account A MUST reject revokeClientControlKey with zero network calls!
    await assert.rejects(
      () =>
        host.revokeClientControlKey("00000000-0000-4000-8000-000000000099", {
          expectedContext: pinnedCtxA,
        }),
      /stale_context|changed/i,
    );
    await assert.rejects(
      () =>
        host.revokeClientControlKey("00000000-0000-4000-8000-000000000099", {
          expectedContext: { loginId: pinnedCtxA.loginId, workspaceId: wsA },
        }),
      /stale_context|changed/i,
    );
    assert.equal(fetchCalls, 0);

    // Stale readbacks scoped to Account A return empty/null after switching to Account B.
    assert.deepEqual(await host.listPinnedHosts({ expectedContext: pinnedCtxA }), []);
    assert.equal(await host.getLocalControlKey({ expectedContext: pinnedCtxA }), null);
  } finally {
    host.destroy();
  }
});

test("Slice 3 preview host supplies pure in-memory host fleet, usage, and schedules with zero network", async () => {
  const host = await createPreviewMobileHost();
  try {
    const dir = await host.fetchHostDirectory();
    assert.equal(dir.kind, "ok");
    assert.equal(dir.directory.devices.length, 2);

    const pinned = await host.listPinnedHosts();
    assert.equal(pinned.length, 1);

    const mac = dir.directory.devices[0]!;
    const usage = extractHostProviderUsage({
      device: mac,
      hostHealth: "online",
    });
    assert.equal(usage.hasMeters, true);
    assert.ok(usage.providers.some((p) => p.driver === "codex" && p.windows.length === 2));

    const wsId = host.getAuthStateSnapshot().activeWorkspaceId!;
    const shell = host.agentDms.acquireHostShell(mac, wsId);
    assert.ok(shell);
    assert.equal(shell.getSnapshot().schedules.length, 3);
    await shell.runScheduleNow("sched-nightly-ci");
    assert.equal(
      shell.getSnapshot().schedules.find((s) => s.id === "sched-nightly-ci")?.lastRunStatus,
      "running",
    );
  } finally {
    host.destroy();
  }
});

test("Slice 3 static security, view-fencing, em-dash, and trademark hygiene invariants hold", () => {
  const slice3Files = [
    "lib/host-fleet-model.ts",
    "MobileHostPairingPanel.tsx",
    "MobileHostSchedulesPanel.tsx",
    "screens/ProviderUsageScreen.tsx",
    "screens/SchedulesScreen.tsx",
    "screens/RosterAndHostsScreen.tsx",
    "screens/WorkspaceHubAndSettings.tsx",
    "navigation/MobileNavigator.tsx",
    "MobileAgentThreadView.tsx",
    "components/agent/AgentDiffViewer.tsx",
    "ui/AppSymbol.tsx",
    "ui/Primitives.tsx",
  ];

  for (const rel of slice3Files) {
    const src = readFileSync(join(MOBILE_SRC_DIR, rel), "utf8");
    const codeOnly = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    assert.doesNotMatch(src, /from\s+["']node:/, `${rel} must not import node:*`);
    assert.doesNotMatch(codeOnly, /\bBuffer\b/, `${rel} must not reference Buffer`);
    assert.doesNotMatch(codeOnly, /\bAsyncStorage\b/, `${rel} must not reference AsyncStorage`);
    assert.doesNotMatch(codeOnly, /\blocalStorage\b/, `${rel} must not reference localStorage`);
    assert.doesNotMatch(src, /[—–]/, `${rel} must not contain em/en dashes`);
    assert.doesNotMatch(
      src,
      /EXPO_PUBLIC_MOBILE_LOCAL_E2E_URL|local-e2e-host/,
      `${rel} must not reintroduce local HTTP E2E harness`,
    );
  }

  for (const fenced of [
    "MobileHostPairingPanel.tsx",
    "MobileHostSchedulesPanel.tsx",
    "screens/ProviderUsageScreen.tsx",
    "screens/SchedulesScreen.tsx",
  ]) {
    assert.match(
      readFileSync(join(MOBILE_SRC_DIR, fenced), "utf8"),
      /AgentSheetFenceController/,
      `${fenced} must wire AgentSheetFenceController`,
    );
  }

  const pairingSrc = readFileSync(join(MOBILE_SRC_DIR, "MobileHostPairingPanel.tsx"), "utf8");
  assert.match(pairingSrc, /matchesRevokeControlKeyConfirmation/);
  assert.match(pairingSrc, /matchesUnpinHostConfirmation/);
  assert.match(pairingSrc, /executeTargetBoundConfirmation/);
  for (const schedFile of ["screens/SchedulesScreen.tsx", "MobileHostSchedulesPanel.tsx"]) {
    const src = readFileSync(join(MOBILE_SRC_DIR, schedFile), "utf8");
    assert.match(src, /matchesDeleteScheduleConfirmation/);
    assert.match(src, /executeTargetBoundConfirmation/);
  }

  const hygiene = checkShellTrademarkHygiene(SHELL_ROOT);
  assert.equal(hygiene.ok, true, `Trademark hygiene violations: ${JSON.stringify(hygiene.violations)}`);
});
