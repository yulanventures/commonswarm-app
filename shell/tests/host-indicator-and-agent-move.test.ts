import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { test } from "node:test";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import {
  MemoryAgentMoveStorage,
  SessionClientError,
  buildHostX25519AttestationMessage,
  clearAgentMoveJournalForAccount,
  computeHostSasFingerprint,
  listAgentMoveRecords,
  upsertAgentMoveRecord,
  type AgentThreadBindingDescriptor,
  type HostDeviceDescriptor,
  type HostDeviceShellStoreState,
} from "../packages/session-client/src/index.ts";
import {
  resolveAgentHostLocation,
} from "../apps/web/src/agent-dm/thread-handoff-model.ts";
import {
  createAppAgentMoveService,
} from "../apps/web/src/agent-dm/app-agent-move.ts";
import {
  cleanupAbandonedAgentMove,
  executeClientThreadHandoffOverRelay,
  reconcilePendingAgentMove,
  type HandoffShellPort,
  type MoveCloudAgentBindingInput,
} from "../apps/web/src/agent-dm/thread-handoff-coordinator.ts";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function makeDevice(overrides: Partial<HostDeviceDescriptor> & { readonly deviceId: string }): HostDeviceDescriptor {
  return {
    deviceGeneration: 1,
    ownerUserId: "user-owner",
    label: overrides.deviceId,
    identityPubEd25519: "ed25519-pub-placeholder",
    secretBoxPubX25519: "x25519-pub-placeholder",
    secretBoxPubSig: "sig-placeholder",
    controlKeyEpoch: 1,
    lastSeenAt: "2026-12-07T12:00:00Z",
    ...overrides,
  };
}

function makeAttestedDevice(
  overrides: Partial<HostDeviceDescriptor> & { readonly deviceId: string },
): HostDeviceDescriptor {
  const deviceGeneration = overrides.deviceGeneration ?? 1;
  const edPair = generateKeyPairSync("ed25519");
  const xPair = generateKeyPairSync("x25519");
  const edPubB64u = (edPair.publicKey.export({ format: "jwk" }) as { x: string }).x;
  const xPubB64u = (xPair.publicKey.export({ format: "jwk" }) as { x: string }).x;
  const msg = buildHostX25519AttestationMessage(overrides.deviceId, deviceGeneration, xPubB64u);
  const sigB64u = sign(null, Buffer.from(msg, "utf8"), edPair.privateKey).toString("base64url");
  return makeDevice({
    ...overrides,
    deviceGeneration,
    identityPubEd25519: overrides.identityPubEd25519 ?? edPubB64u,
    secretBoxPubX25519: overrides.secretBoxPubX25519 ?? xPubB64u,
    secretBoxPubSig: overrides.secretBoxPubSig ?? sigB64u,
  });
}

function makeBinding(
  overrides: Partial<AgentThreadBindingDescriptor> & { readonly bindingId: string },
): AgentThreadBindingDescriptor {
  return {
    bindingEpoch: 1,
    ownerUserId: "user-owner",
    principalId: "00000000-0000-4000-8000-0000000000a1",
    primaryWorkspaceId: "00000000-0000-4000-8000-0000000000w1",
    deviceId: "dev-source",
    deviceGeneration: 1,
    engineEnvId: "local",
    engineProjectId: "proj-1",
    engineThreadId: "thr-src-1",
    inboundPolicy: "owner_only",
    ...overrides,
  };
}

function makeShellState(
  device: HostDeviceDescriptor,
  overrides?: Partial<HostDeviceShellStoreState>,
): HostDeviceShellStoreState {
  return {
    device,
    mode: "live_owner",
    connected: true,
    hostOnline: true,
    lastSeenAt: "2026-12-07T12:00:00Z",
    clockSkewMs: 0,
    shellSequence: 1,
    shellSnapshot: null,
    projects: [],
    threads: [],
    schedules: [],
    schedulesTimeZone: null,
    schedulesLoaded: true,
    activeThreadId: null,
    activeThreadSeq: 0,
    activeThreadProjection: null,
    activeRunId: null,
    runState: "ready",
    modelSelection: null,
    items: [],
    toolActivities: [],
    diffHunks: [],
    pendingApprovals: [],
    pendingUserInputs: [],
    pendingSecrets: [],
    queuedTurns: [],
    offlineQueue: [],
    subagents: [],
    linkedPrs: [],
    hasMoreOnHost: false,
    lastError: null,
    ...overrides,
  };
}

function makePinnedContext(
  userId: string,
  activeWorkspaceId: string,
  isStillCurrent: () => boolean,
): PinnedAccountContext {
  return {
    loginId: `login:${userId}`,
    userId,
    workspaceId: activeWorkspaceId,
    viewGeneration: 1,
    isCurrent: (wsId?: string | null) =>
      isStillCurrent() && (!wsId || wsId.toLowerCase() === activeWorkspaceId.toLowerCase()),
  };
}

test("resolveAgentHostLocation: resolves active owned agent host metadata and fails closed for non-owned, wrong workspace, or revoked seats", () => {
  const localDev = makeDevice({ deviceId: "dev-mac", label: "MacBook Pro" });
  const foreignDev = makeDevice({ deviceId: "dev-teammate", label: "Teammate Box", ownerUserId: "user-other" });
  const revokedDev = makeDevice({
    deviceId: "dev-revoked",
    label: "Old Mac",
    revokedAt: "2026-12-06T00:00:00Z",
  });

  const ownedBinding = makeBinding({
    bindingId: "00000000-0000-4000-8000-0000000000b1",
    bindingEpoch: 3,
    principalId: "00000000-0000-4000-8000-0000000000a1",
    primaryWorkspaceId: "00000000-0000-4000-8000-0000000000w1",
    deviceId: "dev-mac",
  });
  const foreignBinding = makeBinding({
    bindingId: "00000000-0000-4000-8000-0000000000b2",
    ownerUserId: "user-other",
    principalId: "00000000-0000-4000-8000-0000000000a2",
    deviceId: "dev-teammate",
  });
  const revokedBinding = makeBinding({
    bindingId: "00000000-0000-4000-8000-0000000000b3",
    principalId: "00000000-0000-4000-8000-0000000000a3",
    deviceId: "dev-mac",
    revokedAt: "2026-12-06T00:00:00Z",
  });
  const revokedDevBinding = makeBinding({
    bindingId: "00000000-0000-4000-8000-0000000000b4",
    principalId: "00000000-0000-4000-8000-0000000000a4",
    deviceId: "dev-revoked",
  });

  const location = resolveAgentHostLocation({
    principalId: ownedBinding.principalId,
    viewerUserId: "USER-OWNER",
    workspaceId: ownedBinding.primaryWorkspaceId,
    bindings: [ownedBinding, foreignBinding, revokedBinding, revokedDevBinding],
    devices: [localDev, foreignDev, revokedDev],
    pinnedHostFingerprints: { "dev-mac": "aa:bb:cc:dd" },
    hostShellStatesByDeviceId: {
      "dev-mac": makeShellState(localDev, { hostOnline: false }),
    },
    localHostDeviceId: "DEV-MAC",
  });

  assert.ok(location);
  assert.equal(location.deviceId, "dev-mac");
  assert.equal(location.label, "MacBook Pro");
  assert.equal(location.isLocalMac, true);
  assert.equal(location.online, false, "Live shell snapshot offline status overrides stale lastSeenAt");
  assert.equal(location.sasFingerprint, "aa:bb:cc:dd");
  assert.equal(location.bindingId, ownedBinding.bindingId);
  assert.equal(location.bindingEpoch, 3);
  assert.equal(location.ownedByViewer, true);

  // Non-owned agent never resolves host metadata
  assert.equal(
    resolveAgentHostLocation({
      principalId: foreignBinding.principalId,
      viewerUserId: "user-owner",
      workspaceId: ownedBinding.primaryWorkspaceId,
      bindings: [ownedBinding, foreignBinding],
      devices: [localDev, foreignDev],
    }),
    null,
  );

  // Signed-out viewer fails closed
  assert.equal(
    resolveAgentHostLocation({
      principalId: ownedBinding.principalId,
      viewerUserId: null,
      workspaceId: ownedBinding.primaryWorkspaceId,
      bindings: [ownedBinding],
      devices: [localDev],
    }),
    null,
  );

  // Different workspace fails closed
  assert.equal(
    resolveAgentHostLocation({
      principalId: ownedBinding.principalId,
      viewerUserId: "user-owner",
      workspaceId: "00000000-0000-4000-8000-0000000000w2",
      bindings: [ownedBinding],
      devices: [localDev],
    }),
    null,
  );

  // Revoked binding or revoked device fails closed
  assert.equal(
    resolveAgentHostLocation({
      principalId: revokedBinding.principalId,
      viewerUserId: "user-owner",
      workspaceId: ownedBinding.primaryWorkspaceId,
      bindings: [revokedBinding],
      devices: [localDev],
    }),
    null,
  );
  assert.equal(
    resolveAgentHostLocation({
      principalId: revokedDevBinding.principalId,
      viewerUserId: "user-owner",
      workspaceId: ownedBinding.primaryWorkspaceId,
      bindings: [revokedDevBinding],
      devices: [revokedDev],
    }),
    null,
  );

  // Device generation mismatch fails closed
  assert.equal(
    resolveAgentHostLocation({
      principalId: ownedBinding.principalId,
      viewerUserId: "user-owner",
      workspaceId: ownedBinding.primaryWorkspaceId,
      bindings: [{ ...ownedBinding, deviceGeneration: 2 }],
      devices: [localDev],
    }),
    null,
  );
});

test("executeClientThreadHandoffOverRelay: atomically moves owned agent seat with deterministic command IDs, retries transient target bind, and refreshes directory", async () => {
  const src = makeAttestedDevice({ deviceId: "dev-source", label: "MacBook Pro" });
  const dst = makeAttestedDevice({ deviceId: "dev-target", label: "Linux Workstation", deviceGeneration: 2 });
  const dstPin = await computeHostSasFingerprint(dst.identityPubEd25519);
  assert.ok(dstPin);

  const wsId = "00000000-0000-4000-8000-0000000000w1";
  const bindingId = "00000000-0000-4000-8000-0000000000b1";
  const principalId = "00000000-0000-4000-8000-0000000000a1";
  const launchAuthToken = "a".repeat(64);
  const opaqueEnvelope = {
    version: 1,
    domain: "commonswarm-thread-handoff-v1",
    handoffId: "hf_move_seat_001",
    workspaceId: wsId,
    ownerUserId: "user-owner",
    sourceDeviceId: src.deviceId,
    sourceDeviceGeneration: 1,
    sourceThreadId: "thr-src-1",
    targetDeviceId: dst.deviceId,
    targetDeviceGeneration: 2,
    sourceSignatureEd25519: "sig-src",
    ciphertextB64: "b3BhcXVl",
  };

  let moveInput: MoveCloudAgentBindingInput | null = null;
  const bindAttempts: Array<{ readonly commandId: string; readonly launchAuthToken: string; readonly bindingEpoch: number; readonly workspaceRoot?: string }> = [];
  let afterRebindCalls = 0;

  const srcPort: HandoffShellPort = {
    getSnapshot: () => makeShellState(src),
    connect: async () => {},
    packThreadHandoff: async (opts) => ({
      handoffId: opts.handoffId,
      envelope: opaqueEnvelope,
      ack: { ok: true, ack: {} } as never,
    }),
    applyThreadHandoff: async () => {
      throw new Error("source should not apply");
    },
  };

  const dstPort: HandoffShellPort = {
    getSnapshot: () => makeShellState(dst),
    connect: async () => {},
    packThreadHandoff: async () => {
      throw new Error("target should not pack");
    },
    applyThreadHandoff: async () => ({
      handoffId: "hf_move_seat_001",
      threadId: "thr-dst-99",
      projectId: "proj-dst-resolved",
      launchAuthToken,
      launchAuthExpiresAt: new Date(Date.now() + 600_000).toISOString(),
      worktreePath: "/home/dev/.commonswarm-worktrees/wt-1",
      branch: "feat/move",
      tip: "b".repeat(40),
      ack: { ok: true, ack: {} } as never,
    }),
    bindLaunchedThread: async (opts) => {
      bindAttempts.push({
        commandId: opts.commandId,
        launchAuthToken: opts.launchAuthToken,
        bindingEpoch: opts.bindingEpoch,
        workspaceRoot: opts.workspaceRoot,
      });
      if (bindAttempts.length < 3) {
        throw Object.assign(new Error("Producer ticket stale"), { status: 503, code: "producer_ticket_stale" });
      }
      return { ok: true, ack: {} } as never;
    },
  };

  const result = await executeClientThreadHandoffOverRelay({
    request: {
      handoffId: "hf_move_seat_001",
      workspaceId: wsId,
      sourceDeviceId: src.deviceId,
      sourceThreadId: "thr-src-1",
      targetDeviceId: dst.deviceId,
      targetDeviceGeneration: 2,
      targetLabel: dst.label,
      targetProjectId: null,
      rebindAgentSeat: {
        bindingId,
        expectedBindingEpoch: 4,
        principalId,
        engineEnvId: "local",
      },
    },
    devices: [src, dst],
    pinnedHostFingerprints: { [dst.deviceId]: dstPin },
    viewerUserId: "user-owner",
    acquireHostShell: (id) => (id === src.deviceId ? srcPort : id === dst.deviceId ? dstPort : null),
    pinContext: () => makePinnedContext("user-owner", wsId, () => true),
    moveCloudBinding: async (input) => {
      moveInput = input;
      return { bindingEpoch: 5, engineProjectId: input.engineProjectId };
    },
    onAfterRebind: async () => {
      afterRebindCalls += 1;
    },
    rebindRetryDelayMs: 1,
  });

  assert.ok(moveInput);
  const capturedMove = moveInput as MoveCloudAgentBindingInput;
  assert.match(capturedMove.commandId, UUID_RE);
  assert.equal(capturedMove.bindingId, bindingId);
  assert.equal(capturedMove.expectedBindingEpoch, 4);
  assert.equal(capturedMove.deviceId, dst.deviceId);
  assert.equal(capturedMove.deviceGeneration, 2);
  assert.equal(capturedMove.engineProjectId, "proj-dst-resolved");
  assert.equal(capturedMove.engineThreadId, "thr-dst-99");

  assert.equal(bindAttempts.length, 3, "Should retry transient 503 bind errors and succeed on attempt 3");
  assert.match(bindAttempts[0]!.commandId, UUID_RE);
  assert.notEqual(bindAttempts[0]!.commandId, capturedMove.commandId);
  assert.equal(bindAttempts[1]!.commandId, bindAttempts[0]!.commandId, "Retries must reuse deterministic commandId");
  assert.equal(bindAttempts[2]!.commandId, bindAttempts[0]!.commandId, "Retries must reuse deterministic commandId");
  assert.equal(bindAttempts[2]!.launchAuthToken, launchAuthToken);
  assert.equal(bindAttempts[2]!.bindingEpoch, 5);
  assert.equal(bindAttempts[2]!.workspaceRoot, undefined, "Should omit workspaceRoot so broker resolves checkout authoritatively");

  assert.equal(afterRebindCalls, 1);
  assert.equal(result.rebindWarning, null);
  assert.deepEqual(result.reboundBinding, {
    bindingId,
    bindingEpoch: 5,
    deviceId: dst.deviceId,
    deviceGeneration: 2,
    engineProjectId: "proj-dst-resolved",
    engineThreadId: "thr-dst-99",
  });
});

test("executeClientThreadHandoffOverRelay: degrades cleanly on legacy target host without moving cloud binding, and throws loudly on permanent target bind failure", async () => {
  const src = makeAttestedDevice({ deviceId: "dev-source", label: "MacBook Pro" });
  const dst = makeAttestedDevice({ deviceId: "dev-target", label: "Linux Box" });
  const dstPin = await computeHostSasFingerprint(dst.identityPubEd25519);
  assert.ok(dstPin);
  const wsId = "00000000-0000-4000-8000-0000000000w1";
  const bindingId = "00000000-0000-4000-8000-0000000000b1";
  const principalId = "00000000-0000-4000-8000-0000000000a1";

  const makeEnvelope = (handoffId: string) => ({
    version: 1,
    domain: "commonswarm-thread-handoff-v1",
    handoffId,
    workspaceId: wsId,
    ownerUserId: "user-owner",
    sourceDeviceId: src.deviceId,
    sourceDeviceGeneration: 1,
    sourceThreadId: "thr-src-1",
    targetDeviceId: dst.deviceId,
    targetDeviceGeneration: 1,
    sourceSignatureEd25519: "sig-src",
    ciphertextB64: "b3BhcXVl",
  });

  // 1. Legacy target host omits launchAuthToken -> zero cloud mutation + clear warning
  let moveCalls = 0;
  let bindCalls = 0;
  const legacySrc: HandoffShellPort = {
    getSnapshot: () => makeShellState(src),
    connect: async () => {},
    packThreadHandoff: async (opts) => ({
      handoffId: opts.handoffId,
      envelope: makeEnvelope(opts.handoffId),
      ack: { ok: true, ack: {} } as never,
    }),
    applyThreadHandoff: async () => {
      throw new Error("unused");
    },
  };
  const legacyDst: HandoffShellPort = {
    getSnapshot: () => makeShellState(dst),
    connect: async () => {},
    packThreadHandoff: async () => {
      throw new Error("unused");
    },
    applyThreadHandoff: async () => ({
      handoffId: "hf_legacy_001",
      threadId: "thr-dst-legacy",
      projectId: "proj-1",
      launchAuthToken: null,
      launchAuthExpiresAt: null,
      worktreePath: null,
      branch: null,
      tip: null,
      ack: { ok: true, ack: {} } as never,
    }),
    bindLaunchedThread: async () => {
      bindCalls += 1;
      return { ok: true, ack: {} } as never;
    },
  };

  const legacyResult = await executeClientThreadHandoffOverRelay({
    request: {
      handoffId: "hf_legacy_001",
      workspaceId: wsId,
      sourceDeviceId: src.deviceId,
      sourceThreadId: "thr-src-1",
      targetDeviceId: dst.deviceId,
      targetDeviceGeneration: 1,
      targetLabel: dst.label,
      targetProjectId: "proj-1",
      rebindAgentSeat: { bindingId, expectedBindingEpoch: 1, principalId },
    },
    devices: [src, dst],
    pinnedHostFingerprints: { [dst.deviceId]: dstPin },
    viewerUserId: "user-owner",
    acquireHostShell: (id) => (id === src.deviceId ? legacySrc : legacyDst),
    pinContext: () => makePinnedContext("user-owner", wsId, () => true),
    moveCloudBinding: async () => {
      moveCalls += 1;
      return { bindingEpoch: 2 };
    },
  });

  assert.equal(moveCalls, 0, "Legacy target host without launchAuthToken must never mutate cloud binding");
  assert.equal(bindCalls, 0);
  assert.equal(legacyResult.reboundBinding, null);
  assert.match(legacyResult.rebindWarning ?? "", /needs an update/i);

  // 2. Permanent target bind failure after cloud move -> throws loud rebind_incomplete error
  let afterRebindCalled = false;
  const failingDst: HandoffShellPort = {
    ...legacyDst,
    applyThreadHandoff: async () => ({
      handoffId: "hf_fail_bind_001",
      threadId: "thr-dst-fail",
      projectId: "proj-1",
      launchAuthToken: "c".repeat(64),
      launchAuthExpiresAt: new Date(Date.now() + 600_000).toISOString(),
      worktreePath: null,
      branch: null,
      tip: null,
      ack: { ok: true, ack: {} } as never,
    }),
    bindLaunchedThread: async () => {
      throw Object.assign(new Error("remote_launch_denied"), { status: 403, code: "remote_launch_denied" });
    },
  };

  await assert.rejects(
    () =>
      executeClientThreadHandoffOverRelay({
        request: {
          handoffId: "hf_fail_bind_001",
          workspaceId: wsId,
          sourceDeviceId: src.deviceId,
          sourceThreadId: "thr-src-1",
          targetDeviceId: dst.deviceId,
          targetDeviceGeneration: 1,
          targetLabel: dst.label,
          targetProjectId: "proj-1",
          rebindAgentSeat: { bindingId, expectedBindingEpoch: 1, principalId },
        },
        devices: [src, dst],
        pinnedHostFingerprints: { [dst.deviceId]: dstPin },
        viewerUserId: "user-owner",
        acquireHostShell: (id) => (id === src.deviceId ? legacySrc : failingDst),
        pinContext: () => makePinnedContext("user-owner", wsId, () => true),
        moveCloudBinding: async () => ({ bindingEpoch: 2 }),
        onAfterRebind: async () => {
          afterRebindCalled = true;
        },
        rebindRetryDelayMs: 1,
      }),
    (err: unknown) =>
      err instanceof SessionClientError &&
      err.code === "unavailable" &&
      err.serverCode === "rebind_incomplete",
  );
  assert.equal(afterRebindCalled, false);
});

test("executeClientThreadHandoffOverRelay: fences stale account/workspace context across pack, apply, moveCloudBinding, and retry backoff", async () => {
  const src = makeAttestedDevice({ deviceId: "dev-source", label: "MacBook Pro" });
  const dst = makeAttestedDevice({ deviceId: "dev-target", label: "Linux Box" });
  const dstPin = await computeHostSasFingerprint(dst.identityPubEd25519);
  assert.ok(dstPin);
  const wsId = "00000000-0000-4000-8000-0000000000w1";
  const bindingId = "00000000-0000-4000-8000-0000000000b1";
  const principalId = "00000000-0000-4000-8000-0000000000a1";

  const makeEnvelope = (handoffId: string) => ({
    version: 1,
    domain: "commonswarm-thread-handoff-v1",
    handoffId,
    workspaceId: wsId,
    ownerUserId: "user-owner",
    sourceDeviceId: src.deviceId,
    sourceDeviceGeneration: 1,
    sourceThreadId: "thr-src-1",
    targetDeviceId: dst.deviceId,
    targetDeviceGeneration: 1,
    sourceSignatureEd25519: "sig-src",
    ciphertextB64: "b3BhcXVl",
  });

  // Case A: account/workspace switches during pack -> never applies or mutates cloud
  {
    let stillCurrent = true;
    let applyCalls = 0;
    let moveCalls = 0;
    const srcPort: HandoffShellPort = {
      getSnapshot: () => makeShellState(src),
      connect: async () => {},
      packThreadHandoff: async (opts) => {
        stillCurrent = false;
        return { handoffId: opts.handoffId, envelope: makeEnvelope(opts.handoffId), ack: { ok: true, ack: {} } as never };
      },
      applyThreadHandoff: async () => {
        throw new Error("unused");
      },
    };
    const dstPort: HandoffShellPort = {
      getSnapshot: () => makeShellState(dst),
      connect: async () => {},
      packThreadHandoff: async () => {
        throw new Error("unused");
      },
      applyThreadHandoff: async () => {
        applyCalls += 1;
        throw new Error("must not be called");
      },
      bindLaunchedThread: async () => {
        throw new Error("must not be called");
      },
    };
    await assert.rejects(
      () =>
        executeClientThreadHandoffOverRelay({
          request: {
            handoffId: "hf_fence_pack",
            workspaceId: wsId,
            sourceDeviceId: src.deviceId,
            sourceThreadId: "thr-src-1",
            targetDeviceId: dst.deviceId,
            targetDeviceGeneration: 1,
            targetLabel: dst.label,
            targetProjectId: "proj-1",
            rebindAgentSeat: { bindingId, expectedBindingEpoch: 1, principalId },
          },
          devices: [src, dst],
          pinnedHostFingerprints: { [dst.deviceId]: dstPin },
          viewerUserId: "user-owner",
          acquireHostShell: (id) => (id === src.deviceId ? srcPort : dstPort),
          pinContext: () => makePinnedContext("user-owner", wsId, () => stillCurrent),
          moveCloudBinding: async () => {
            moveCalls += 1;
            return { bindingEpoch: 2 };
          },
        }),
      (err: unknown) => err instanceof SessionClientError && err.code === "stale_context",
    );
    assert.equal(applyCalls, 0);
    assert.equal(moveCalls, 0);
  }

  // Case B: account/workspace switches during apply -> never calls moveCloudBinding or bindLaunchedThread
  {
    let stillCurrent = true;
    let moveCalls = 0;
    let bindCalls = 0;
    const srcPort: HandoffShellPort = {
      getSnapshot: () => makeShellState(src),
      connect: async () => {},
      packThreadHandoff: async (opts) => ({
        handoffId: opts.handoffId,
        envelope: makeEnvelope(opts.handoffId),
        ack: { ok: true, ack: {} } as never,
      }),
      applyThreadHandoff: async () => {
        throw new Error("unused");
      },
    };
    const dstPort: HandoffShellPort = {
      getSnapshot: () => makeShellState(dst),
      connect: async () => {},
      packThreadHandoff: async () => {
        throw new Error("unused");
      },
      applyThreadHandoff: async () => {
        stillCurrent = false;
        return {
          handoffId: "hf_fence_apply",
          threadId: "thr-dst-1",
          projectId: "proj-1",
          launchAuthToken: "d".repeat(64),
          launchAuthExpiresAt: "2026-12-07T12:10:00Z",
          worktreePath: null,
          branch: null,
          tip: null,
          ack: { ok: true, ack: {} } as never,
        };
      },
      bindLaunchedThread: async () => {
        bindCalls += 1;
        return { ok: true, ack: {} } as never;
      },
    };
    await assert.rejects(
      () =>
        executeClientThreadHandoffOverRelay({
          request: {
            handoffId: "hf_fence_apply",
            workspaceId: wsId,
            sourceDeviceId: src.deviceId,
            sourceThreadId: "thr-src-1",
            targetDeviceId: dst.deviceId,
            targetDeviceGeneration: 1,
            targetLabel: dst.label,
            targetProjectId: "proj-1",
            rebindAgentSeat: { bindingId, expectedBindingEpoch: 1, principalId },
          },
          devices: [src, dst],
          pinnedHostFingerprints: { [dst.deviceId]: dstPin },
          viewerUserId: "user-owner",
          acquireHostShell: (id) => (id === src.deviceId ? srcPort : dstPort),
          pinContext: () => makePinnedContext("user-owner", wsId, () => stillCurrent),
          moveCloudBinding: async () => {
            moveCalls += 1;
            return { bindingEpoch: 2 };
          },
        }),
      (err: unknown) => err instanceof SessionClientError && err.code === "stale_context",
    );
    assert.equal(moveCalls, 0);
    assert.equal(bindCalls, 0);
  }

  // Case C: account/workspace switches during moveCloudBinding -> never calls bindLaunchedThread or onAfterRebind
  {
    let stillCurrent = true;
    let bindCalls = 0;
    let afterCalls = 0;
    const srcPort: HandoffShellPort = {
      getSnapshot: () => makeShellState(src),
      connect: async () => {},
      packThreadHandoff: async (opts) => ({
        handoffId: opts.handoffId,
        envelope: makeEnvelope(opts.handoffId),
        ack: { ok: true, ack: {} } as never,
      }),
      applyThreadHandoff: async () => {
        throw new Error("unused");
      },
    };
    const dstPort: HandoffShellPort = {
      getSnapshot: () => makeShellState(dst),
      connect: async () => {},
      packThreadHandoff: async () => {
        throw new Error("unused");
      },
      applyThreadHandoff: async () => ({
        handoffId: "hf_fence_move",
        threadId: "thr-dst-1",
        projectId: "proj-1",
        launchAuthToken: "e".repeat(64),
        launchAuthExpiresAt: "2026-12-07T12:10:00Z",
        worktreePath: null,
        branch: null,
        tip: null,
        ack: { ok: true, ack: {} } as never,
      }),
      bindLaunchedThread: async () => {
        bindCalls += 1;
        return { ok: true, ack: {} } as never;
      },
    };
    await assert.rejects(
      () =>
        executeClientThreadHandoffOverRelay({
          request: {
            handoffId: "hf_fence_move",
            workspaceId: wsId,
            sourceDeviceId: src.deviceId,
            sourceThreadId: "thr-src-1",
            targetDeviceId: dst.deviceId,
            targetDeviceGeneration: 1,
            targetLabel: dst.label,
            targetProjectId: "proj-1",
            rebindAgentSeat: { bindingId, expectedBindingEpoch: 1, principalId },
          },
          devices: [src, dst],
          pinnedHostFingerprints: { [dst.deviceId]: dstPin },
          viewerUserId: "user-owner",
          acquireHostShell: (id) => (id === src.deviceId ? srcPort : dstPort),
          pinContext: () => makePinnedContext("user-owner", wsId, () => stillCurrent),
          moveCloudBinding: async () => {
            stillCurrent = false;
            return { bindingEpoch: 2 };
          },
          onAfterRebind: async () => {
            afterCalls += 1;
          },
        }),
      (err: unknown) => err instanceof SessionClientError && err.code === "stale_context",
    );
    assert.equal(bindCalls, 0);
    assert.equal(afterCalls, 0);
  }
});

test("Host indicator & move UI: uses native mirrored Popover/Select/PickerRowContent/MiddleTruncate primitives and enforces strict owner-only wiring", async () => {
  const shellDir = resolve(import.meta.dirname, "..");
  const repoDir = resolve(shellDir, "..");

  const badgeSrc = await readFile(resolve(shellDir, "apps/web/src/agent-dm/AgentHostBadge.tsx"), "utf8");
  assert.equal(badgeSrc.includes("Popover"), true);
  assert.equal(badgeSrc.includes("PopoverPopup"), true);
  assert.equal(badgeSrc.includes("MiddleTruncate"), true);
  assert.equal(badgeSrc.includes("location.ownedByViewer && canMove && onMoveToAnotherComputer"), true);
  assert.equal(badgeSrc.includes("style={{"), false);
  assert.equal(/from\s+["']~\//.test(badgeSrc), false);

  const dialogSrc = await readFile(resolve(shellDir, "apps/web/src/agent-dm/ThreadHandoffDialog.tsx"), "utf8");
  assert.equal(/<select\b/.test(dialogSrc), false, "ThreadHandoffDialog must use mirrored Select, never raw <select>");
  assert.equal(dialogSrc.includes("SelectTrigger"), true);
  assert.equal(dialogSrc.includes("PickerRowContent"), true);
  assert.equal(dialogSrc.includes("MiddleTruncate"), true);

  const navSrc = await readFile(resolve(shellDir, "apps/web/src/shell/NavColumn.tsx"), "utf8");
  assert.equal(navSrc.includes('data-slot="sidebar-agent-host"'), true);
  assert.equal(navSrc.includes("MiddleTruncate"), true);

  const appShellSrc = await readFile(resolve(shellDir, "apps/web/src/shell/AppShell.tsx"), "utf8");
  assert.equal(appShellSrc.includes("stageMeta?: ReactNode"), true);
  assert.equal(appShellSrc.includes("agentHostFor"), true);

  const appSrc = await readFile(resolve(shellDir, "apps/web/src/App.tsx"), "utf8");
  assert.equal(appSrc.includes("stageMeta={activeStageHostMeta}"), true);
  assert.equal(appSrc.includes("agentHostFor={agentHostFor}"), true);
  assert.equal(appSrc.includes("createAppAgentMoveService"), true);
  assert.equal(appSrc.includes("<PendingAgentMoveBanner"), true);
  assert.equal(appSrc.includes("agentDmRoute.binding.bindingEpoch"), true);

  const appMoveSrc = await readFile(resolve(shellDir, "apps/web/src/agent-dm/app-agent-move.ts"), "utf8");
  assert.equal(appMoveSrc.includes('kind: "move_agent_thread_binding"'), true);
  assert.equal(appMoveSrc.includes('kind: "unbind_agent_thread"'), true);

  const bannerSrc = await readFile(resolve(shellDir, "apps/web/src/agent-dm/PendingAgentMoveBanner.tsx"), "utf8");
  assert.equal(bannerSrc.includes("data-agent-move-cleanup="), true);
  assert.equal(bannerSrc.includes("style={{"), false);
  assert.equal(/from\s+["']~\//.test(bannerSrc), false);

  const brokerSrc = await readFile(resolve(repoDir, "src/host/broker/broker.ts"), "utf8");
  assert.equal(
    brokerSrc.includes("this.replayStore.assertLaunchAuthorizationCapacity("),
    true,
    "HostBroker thread.handoff.apply must verify launch_auth capacity before import side effects",
  );
  assert.equal(
    brokerSrc.includes('workspaceStrategyType: hasWorktree ? "worktree" : "root"'),
    true,
    "HostBroker thread.handoff.apply must record worktree/root workspaceStrategyType for binding.bind checkout confinement",
  );
});

test("durable agent-move reconciliation: restart immediately after cloud commit converges without second import or epoch advance", async () => {
  const src = makeAttestedDevice({ deviceId: "dev-source", label: "MacBook Pro" });
  const dst = makeAttestedDevice({ deviceId: "dev-target", label: "Linux Box", deviceGeneration: 2 });
  const dstPin = await computeHostSasFingerprint(dst.identityPubEd25519);
  assert.ok(dstPin);

  const wsId = "00000000-0000-4000-8000-0000000000w1";
  const bindingId = "00000000-0000-4000-8000-0000000000b1";
  const principalId = "00000000-0000-4000-8000-0000000000a1";
  const handoffId = "hf_restart_after_cloud_001";
  const launchAuthToken = "1".repeat(64);
  const storage = new MemoryAgentMoveStorage();
  const originHash = "origin-abc";
  let nowMs = 1_760_000_000_000;
  const expiresAt = new Date(nowMs + 600_000).toISOString();

  let packCalls = 0;
  let applyCalls = 0;
  let moveCalls = 0;
  let bindCalls = 0;
  let stillCurrent = true;
  let committedEpoch = 4;

  const opaqueEnvelope = {
    version: 1,
    domain: "commonswarm-thread-handoff-v1",
    handoffId,
    workspaceId: wsId,
    ownerUserId: "user-owner",
    sourceDeviceId: src.deviceId,
    sourceDeviceGeneration: 1,
    sourceThreadId: "thr-src-1",
    targetDeviceId: dst.deviceId,
    targetDeviceGeneration: 2,
    sourceSignatureEd25519: "sig-src",
    ciphertextB64: "b3BhcXVl",
  };

  const makePorts = () => {
    const srcPort: HandoffShellPort = {
      getSnapshot: () => makeShellState(src),
      connect: async () => {},
      packThreadHandoff: async (opts) => {
        packCalls += 1;
        return { handoffId: opts.handoffId, envelope: opaqueEnvelope, ack: { ok: true, ack: {} } as never };
      },
      applyThreadHandoff: async () => {
        throw new Error("source should not apply");
      },
    };
    const dstPort: HandoffShellPort = {
      getSnapshot: () => makeShellState(dst),
      connect: async () => {},
      packThreadHandoff: async () => {
        throw new Error("target should not pack");
      },
      applyThreadHandoff: async () => {
        applyCalls += 1;
        return {
          handoffId,
          threadId: "thr-dst-77",
          projectId: "proj-dst-1",
          launchAuthToken,
          launchAuthExpiresAt: expiresAt,
          worktreePath: "/home/dev/wt-77",
          branch: "feat/move",
          tip: "a".repeat(40),
          ack: { ok: true, ack: {} } as never,
        };
      },
      bindLaunchedThread: async (opts) => {
        bindCalls += 1;
        assert.equal(opts.launchAuthToken, launchAuthToken);
        assert.equal(opts.bindingEpoch, 5);
        assert.equal(opts.engineThreadId, "thr-dst-77");
        return { ok: true, ack: {} } as never;
      },
    };
    return (id: string) => (id === src.deviceId ? srcPort : id === dst.deviceId ? dstPort : null);
  };

  // Invocation 1: cloud commit succeeds (epoch 4 -> 5), then renderer interrupts / context switches BEFORE first bind!
  await assert.rejects(
    () =>
      executeClientThreadHandoffOverRelay({
        request: {
          handoffId,
          workspaceId: wsId,
          sourceDeviceId: src.deviceId,
          sourceThreadId: "thr-src-1",
          targetDeviceId: dst.deviceId,
          targetDeviceGeneration: 2,
          targetLabel: dst.label,
          targetProjectId: "proj-dst-1",
          rebindAgentSeat: { bindingId, expectedBindingEpoch: 4, principalId, engineEnvId: "local" },
        },
        devices: [src, dst],
        pinnedHostFingerprints: { [dst.deviceId]: dstPin },
        viewerUserId: "user-owner",
        acquireHostShell: makePorts(),
        pinContext: () => makePinnedContext("user-owner", wsId, () => stillCurrent),
        moveJournal: { storage, originHash, nowMs: () => nowMs },
        moveCloudBinding: async () => {
          moveCalls += 1;
          committedEpoch = 5;
          // Simulate context switch / renderer shutdown immediately after cloud commit returns
          stillCurrent = false;
          return { bindingEpoch: 5, engineProjectId: "proj-dst-1" };
        },
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "stale_context",
  );

  // Even though context switched right after cloud commit, the journal MUST retain the move
  // in moving_cloud/binding_target with exact launchAuthToken and bindCommandId.
  const pendingBeforeRestart = listAgentMoveRecords(storage, { originHash, userId: "user-owner" }, { nowMs: () => nowMs });
  assert.equal(pendingBeforeRestart.length, 1);
  assert.equal(pendingBeforeRestart[0]!.handoffId, handoffId);
  assert.equal(pendingBeforeRestart[0]!.launchAuthToken, launchAuthToken);
  assert.equal(pendingBeforeRestart[0]!.cloudMoveAttempted, true);
  assert.equal(packCalls, 1);
  assert.equal(applyCalls, 1);
  assert.equal(moveCalls, 1);
  assert.equal(bindCalls, 0);

  // Starting a competing second move for the same seat fails closed while reconciliation is pending.
  await assert.rejects(
    () =>
      executeClientThreadHandoffOverRelay({
        request: {
          handoffId: "hf_competing_002",
          workspaceId: wsId,
          sourceDeviceId: src.deviceId,
          sourceThreadId: "thr-src-1",
          targetDeviceId: dst.deviceId,
          targetDeviceGeneration: 2,
          targetLabel: dst.label,
          targetProjectId: "proj-dst-1",
          rebindAgentSeat: { bindingId, expectedBindingEpoch: 4, principalId, engineEnvId: "local" },
        },
        devices: [src, dst],
        pinnedHostFingerprints: { [dst.deviceId]: dstPin },
        viewerUserId: "user-owner",
        acquireHostShell: makePorts(),
        pinContext: () => makePinnedContext("user-owner", wsId, () => true),
        moveJournal: { storage, originHash, nowMs: () => nowMs },
        moveCloudBinding: async () => {
          moveCalls += 1;
          return { bindingEpoch: 6 };
        },
      }),
    (err: unknown) => err instanceof SessionClientError && err.httpStatus === 409,
  );
  assert.equal(packCalls, 1);
  assert.equal(applyCalls, 1);
  assert.equal(moveCalls, 1);

  // Invocation 2 (fresh renderer restart): reconciles from durable journal with ZERO second import and ZERO epoch advance!
  let afterRebindCalls = 0;
  const reconciled = await reconcilePendingAgentMove({
    handoffId,
    devices: [src, dst],
    pinnedHostFingerprints: { [dst.deviceId]: dstPin },
    viewerUserId: "user-owner",
    acquireHostShell: makePorts(),
    pinContext: () => makePinnedContext("user-owner", wsId, () => true),
    moveJournal: { storage, originHash, nowMs: () => nowMs },
    fetchCurrentCloudBinding: async () =>
      makeBinding({
        bindingId,
        bindingEpoch: committedEpoch,
        principalId,
        primaryWorkspaceId: wsId,
        deviceId: dst.deviceId,
        deviceGeneration: 2,
        engineProjectId: "proj-dst-1",
        engineThreadId: "thr-dst-77",
      }),
    moveCloudBinding: async () => {
      moveCalls += 1;
      throw new Error("Must NOT advance epoch or re-invoke moveCloudBinding when cloud already moved!");
    },
    onAfterRebind: async () => {
      afterRebindCalls += 1;
    },
  });

  assert.equal(packCalls, 1, "Restart reconciliation must NEVER re-pack");
  assert.equal(applyCalls, 1, "Restart reconciliation must NEVER perform a second import");
  assert.equal(moveCalls, 1, "Restart reconciliation must NEVER advance binding_epoch");
  assert.equal(bindCalls, 1, "Restart reconciliation must execute target binding.bind");
  assert.equal(afterRebindCalls, 1);
  assert.deepEqual(reconciled.reboundBinding, {
    bindingId,
    bindingEpoch: 5,
    deviceId: dst.deviceId,
    deviceGeneration: 2,
    engineProjectId: "proj-dst-1",
    engineThreadId: "thr-dst-77",
  });
  assert.equal(
    listAgentMoveRecords(storage, { originHash, userId: "user-owner" }, { nowMs: () => nowMs }).length,
    0,
    "Completed reconciliation must remove journal record",
  );
});

test("durable agent-move reconciliation: restart after target bind with lost reply converges even past token expiry without second import or epoch advance", async () => {
  const src = makeAttestedDevice({ deviceId: "dev-source", label: "MacBook Pro" });
  const dst = makeAttestedDevice({ deviceId: "dev-target", label: "Linux Box" });
  const dstPin = await computeHostSasFingerprint(dst.identityPubEd25519);
  assert.ok(dstPin);

  const wsId = "00000000-0000-4000-8000-0000000000w1";
  const bindingId = "00000000-0000-4000-8000-0000000000b1";
  const principalId = "00000000-0000-4000-8000-0000000000a1";
  const handoffId = "hf_lost_bind_reply_001";
  const launchAuthToken = "2".repeat(64);
  const storage = new MemoryAgentMoveStorage();
  const originHash = "origin-abc";
  let nowMs = 1_760_000_000_000;
  const expiresAt = new Date(nowMs + 600_000).toISOString();

  let applyCalls = 0;
  let moveCalls = 0;
  const receivedBindCommandIds: string[] = [];
  // Simulates HostBroker's SQLite receipt cache: first bind commits and caches receipt, then
  // drops the reply on the wire; replaying the exact same commandId returns cached ok: true
  // even after launchAuthExpiresAt has passed.
  const brokerCommittedBindReceipts = new Set<string>();
  let dropFirstReply = true;

  const opaqueEnvelope = {
    version: 1,
    domain: "commonswarm-thread-handoff-v1",
    handoffId,
    workspaceId: wsId,
    ownerUserId: "user-owner",
    sourceDeviceId: src.deviceId,
    sourceDeviceGeneration: 1,
    sourceThreadId: "thr-src-1",
    targetDeviceId: dst.deviceId,
    targetDeviceGeneration: 1,
    sourceSignatureEd25519: "sig-src",
    ciphertextB64: "b3BhcXVl",
  };

  const srcPort: HandoffShellPort = {
    getSnapshot: () => makeShellState(src),
    connect: async () => {},
    packThreadHandoff: async (opts) => ({
      handoffId: opts.handoffId,
      envelope: opaqueEnvelope,
      ack: { ok: true, ack: {} } as never,
    }),
    applyThreadHandoff: async () => {
      throw new Error("unused");
    },
  };
  const dstPort: HandoffShellPort = {
    getSnapshot: () => makeShellState(dst),
    connect: async () => {},
    packThreadHandoff: async () => {
      throw new Error("unused");
    },
    applyThreadHandoff: async () => {
      applyCalls += 1;
      return {
        handoffId,
        threadId: "thr-dst-88",
        projectId: "proj-dst-1",
        launchAuthToken,
        launchAuthExpiresAt: expiresAt,
        worktreePath: null,
        branch: null,
        tip: null,
        ack: { ok: true, ack: {} } as never,
      };
    },
    bindLaunchedThread: async (opts) => {
      receivedBindCommandIds.push(opts.commandId);
      if (brokerCommittedBindReceipts.has(opts.commandId)) {
        return { ok: true, ack: { replayed: true } } as never;
      }
      if (dropFirstReply) {
        brokerCommittedBindReceipts.add(opts.commandId);
        dropFirstReply = false;
        // Simulate transport disconnect after broker committed, before ACK arrived at client
        throw new SessionClientError("transport_closed", "WebSocket closed before ACK arrived.", 0);
      }
      brokerCommittedBindReceipts.add(opts.commandId);
      return { ok: true, ack: {} } as never;
    },
  };

  await assert.rejects(
    () =>
      executeClientThreadHandoffOverRelay({
        request: {
          handoffId,
          workspaceId: wsId,
          sourceDeviceId: src.deviceId,
          sourceThreadId: "thr-src-1",
          targetDeviceId: dst.deviceId,
          targetDeviceGeneration: 1,
          targetLabel: dst.label,
          targetProjectId: "proj-dst-1",
          rebindAgentSeat: { bindingId, expectedBindingEpoch: 1, principalId },
        },
        devices: [src, dst],
        pinnedHostFingerprints: { [dst.deviceId]: dstPin },
        viewerUserId: "user-owner",
        acquireHostShell: (id) => (id === src.deviceId ? srcPort : dstPort),
        pinContext: () => makePinnedContext("user-owner", wsId, () => true),
        moveJournal: { storage, originHash, nowMs: () => nowMs },
        moveCloudBinding: async () => {
          moveCalls += 1;
          return { bindingEpoch: 2, engineProjectId: "proj-dst-1" };
        },
        rebindRetryDelayMs: 1,
      }),
    (err: unknown) => err instanceof SessionClientError && err.serverCode === "rebind_incomplete",
  );

  assert.equal(applyCalls, 1);
  assert.equal(moveCalls, 1);
  assert.equal(receivedBindCommandIds.length, 1);

  // Advance clock 20 minutes PAST launchAuthExpiresAt (simulating app restart much later).
  // Because targetBindAttempted === true, reconciliation MUST replay the exact bindCommandId
  // and converge via the broker's cached completion receipt!
  nowMs += 20 * 60 * 1000;

  const result = await reconcilePendingAgentMove({
    handoffId,
    devices: [src, dst],
    pinnedHostFingerprints: { [dst.deviceId]: dstPin },
    viewerUserId: "user-owner",
    acquireHostShell: (id) => (id === src.deviceId ? srcPort : dstPort),
    pinContext: () => makePinnedContext("user-owner", wsId, () => true),
    moveJournal: { storage, originHash, nowMs: () => nowMs },
    moveCloudBinding: async () => {
      moveCalls += 1;
      throw new Error("Must not call moveCloudBinding again after cloudMoved=true");
    },
  });

  assert.equal(applyCalls, 1, "Lost-reply recovery must NEVER re-import");
  assert.equal(moveCalls, 1, "Lost-reply recovery must NEVER advance epoch");
  assert.equal(receivedBindCommandIds.length, 2);
  assert.equal(
    receivedBindCommandIds[1],
    receivedBindCommandIds[0],
    "Lost-reply recovery must replay the exact persisted bindCommandId",
  );
  assert.equal(result.reboundBinding?.bindingEpoch, 2);
  assert.equal(
    listAgentMoveRecords(storage, { originHash, userId: "user-owner" }, { nowMs: () => nowMs }).length,
    0,
  );
});

test("durable agent-move reconciliation: handles token expiry fail-closed, explicit cleanup via unbind_agent_thread, and sign-out erasure", async () => {
  const src = makeAttestedDevice({ deviceId: "dev-source", label: "MacBook Pro" });
  const dst = makeAttestedDevice({ deviceId: "dev-target", label: "Linux Box" });
  const dstPin = await computeHostSasFingerprint(dst.identityPubEd25519);
  assert.ok(dstPin);

  const wsId = "00000000-0000-4000-8000-0000000000w1";
  const bindingId = "00000000-0000-4000-8000-0000000000b1";
  const principalId = "00000000-0000-4000-8000-0000000000a1";
  const handoffId = "hf_token_expired_001";
  const storage = new MemoryAgentMoveStorage();
  const originHash = "origin-abc";
  let nowMs = 1_760_000_000_000;
  const expiresAt = new Date(nowMs + 600_000).toISOString();

  let bindCalls = 0;
  let stillCurrent = true;
  const opaqueEnvelope = {
    version: 1,
    domain: "commonswarm-thread-handoff-v1",
    handoffId,
    workspaceId: wsId,
    ownerUserId: "user-owner",
    sourceDeviceId: src.deviceId,
    sourceDeviceGeneration: 1,
    sourceThreadId: "thr-src-1",
    targetDeviceId: dst.deviceId,
    targetDeviceGeneration: 1,
    sourceSignatureEd25519: "sig-src",
    ciphertextB64: "b3BhcXVl",
  };
  const srcPort: HandoffShellPort = {
    getSnapshot: () => makeShellState(src),
    connect: async () => {},
    packThreadHandoff: async (opts) => ({
      handoffId: opts.handoffId,
      envelope: opaqueEnvelope,
      ack: { ok: true, ack: {} } as never,
    }),
    applyThreadHandoff: async () => {
      throw new Error("unused");
    },
  };
  const dstPort: HandoffShellPort = {
    getSnapshot: () => makeShellState(dst),
    connect: async () => {},
    packThreadHandoff: async () => {
      throw new Error("unused");
    },
    applyThreadHandoff: async () => ({
      handoffId,
      threadId: "thr-dst-exp",
      projectId: "proj-dst-1",
      launchAuthToken: "3".repeat(64),
      launchAuthExpiresAt: expiresAt,
      worktreePath: null,
      branch: null,
      tip: null,
      ack: { ok: true, ack: {} } as never,
    }),
    bindLaunchedThread: async () => {
      bindCalls += 1;
      throw new SessionClientError("command_rejected", "launch_auth_invalid_or_expired", 403, "launch_auth_invalid_or_expired");
    },
  };

  // Interrupt right after cloud commit BEFORE targetBindAttempted is set
  await assert.rejects(
    () =>
      executeClientThreadHandoffOverRelay({
        request: {
          handoffId,
          workspaceId: wsId,
          sourceDeviceId: src.deviceId,
          sourceThreadId: "thr-src-1",
          targetDeviceId: dst.deviceId,
          targetDeviceGeneration: 1,
          targetLabel: dst.label,
          targetProjectId: "proj-dst-1",
          rebindAgentSeat: { bindingId, expectedBindingEpoch: 7, principalId },
        },
        devices: [src, dst],
        pinnedHostFingerprints: { [dst.deviceId]: dstPin },
        viewerUserId: "user-owner",
        acquireHostShell: (id) => (id === src.deviceId ? srcPort : dstPort),
        pinContext: () => makePinnedContext("user-owner", wsId, () => stillCurrent),
        moveJournal: { storage, originHash, nowMs: () => nowMs },
        moveCloudBinding: async () => {
          stillCurrent = false;
          return { bindingEpoch: 8, engineProjectId: "proj-dst-1" };
        },
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "stale_context",
  );

  // Advance clock 15 minutes past launchAuthExpiresAt while targetBindAttempted is still false.
  nowMs += 15 * 60 * 1000;

  await assert.rejects(
    () =>
      reconcilePendingAgentMove({
        handoffId,
        devices: [src, dst],
        pinnedHostFingerprints: { [dst.deviceId]: dstPin },
        viewerUserId: "user-owner",
        acquireHostShell: (id) => (id === src.deviceId ? srcPort : dstPort),
        pinContext: () => makePinnedContext("user-owner", wsId, () => true),
        moveJournal: { storage, originHash, nowMs: () => nowMs },
        fetchCurrentCloudBinding: async () =>
          makeBinding({
            bindingId,
            bindingEpoch: 8,
            principalId,
            primaryWorkspaceId: wsId,
            deviceId: dst.deviceId,
            deviceGeneration: 1,
            engineProjectId: "proj-dst-1",
            engineThreadId: "thr-dst-exp",
          }),
        moveCloudBinding: async () => ({ bindingEpoch: 8 }),
      }),
    (err: unknown) => err instanceof SessionClientError && err.serverCode === "launch_auth_expired",
  );
  assert.equal(bindCalls, 0, "Pre-attempt expired token must not spam destination host");

  const expiredList = listAgentMoveRecords(storage, { originHash, userId: "user-owner" }, { nowMs: () => nowMs });
  assert.equal(expiredList.length, 1);
  assert.equal(expiredList[0]!.stage, "expired");
  assert.equal(expiredList[0]!.launchAuthToken, null, "Expired transition must scrub launchAuthToken");

  // Explicit cleanup reads live cloud binding, verifies exact moved target + epoch, calls unbind_agent_thread, and removes record
  const unbindCalls: Array<{ readonly commandId: string; readonly bindingId: string; readonly expectedBindingEpoch: number }> = [];
  const cleaned = await cleanupAbandonedAgentMove({
    handoffId,
    viewerUserId: "user-owner",
    pinContext: () => makePinnedContext("user-owner", wsId, () => true),
    moveJournal: { storage, originHash, nowMs: () => nowMs },
    fetchCurrentCloudBinding: async () =>
      makeBinding({
        bindingId,
        bindingEpoch: 8,
        principalId,
        primaryWorkspaceId: wsId,
        deviceId: dst.deviceId,
        deviceGeneration: 1,
        engineProjectId: "proj-dst-1",
        engineThreadId: "thr-dst-exp",
      }),
    unbindCloudBinding: async (input) => {
      unbindCalls.push(input);
    },
  });
  assert.equal(cleaned.cloudUnbound, true);
  assert.equal(unbindCalls.length, 1);
  assert.match(unbindCalls[0]!.commandId, UUID_RE);
  assert.equal(unbindCalls[0]!.bindingId, bindingId);
  assert.equal(unbindCalls[0]!.expectedBindingEpoch, 8);
  assert.equal(
    listAgentMoveRecords(storage, { originHash, userId: "user-owner" }, { nowMs: () => nowMs }).length,
    0,
  );

  // Account-scoped sign-out erasure scrubs only the signing-out user's pending moves
  storage.setItem(
    `commonswarm:shell:v1:agent-move:${originHash}:user-a`,
    JSON.stringify([{ version: 1 }]),
  );
  storage.setItem(
    `commonswarm:shell:v1:agent-move:${originHash}:user-b`,
    JSON.stringify([{ version: 1 }]),
  );
  clearAgentMoveJournalForAccount(storage, originHash, "user-a");
  assert.equal(storage.getItem(`commonswarm:shell:v1:agent-move:${originHash}:user-a`), null);
  assert.notEqual(storage.getItem(`commonswarm:shell:v1:agent-move:${originHash}:user-b`), null);
});

test("App entry point (createAppAgentMoveService): lost apply reply + restart resolves receipt without second import or extra epoch advance and blocks competing moves", async () => {
  const src = makeAttestedDevice({ deviceId: "dev-source", label: "MacBook Pro" });
  const dst = makeAttestedDevice({ deviceId: "dev-target", label: "Linux Box", deviceGeneration: 2 });
  const dstPin = await computeHostSasFingerprint(dst.identityPubEd25519);
  assert.ok(dstPin);

  const wsId = "00000000-0000-4000-8000-0000000000w1";
  const bindingId = "00000000-0000-4000-8000-0000000000b1";
  const principalId = "00000000-0000-4000-8000-0000000000a1";
  const handoffId = "hf_lost_apply_reply_001";
  const launchAuthToken = "4".repeat(64);
  const storage = new MemoryAgentMoveStorage();
  const originHash = "origin-app";
  const nowMs = 1_760_000_000_000;
  const expiresAt = new Date(nowMs + 600_000).toISOString();

  let packCalls = 0;
  let applyCalls = 0;
  let statusCalls = 0;
  let moveCommands = 0;
  let bindCalls = 0;
  let currentCloudBinding: AgentThreadBindingDescriptor = makeBinding({
    bindingId,
    bindingEpoch: 4,
    principalId,
    primaryWorkspaceId: wsId,
    deviceId: src.deviceId,
    deviceGeneration: 1,
    engineProjectId: "proj-src-1",
    engineThreadId: "thr-src-1",
  });
  // Simulates Target Host persisting completed apply receipt before WebSocket drops reply!
  const targetApplyReceipts = new Map<
    string,
    {
      readonly handoffId: string;
      readonly threadId: string;
      readonly projectId: string;
      readonly launchAuthToken: string;
      readonly launchAuthExpiresAt: string;
    }
  >();

  const makePorts = () => {
    const srcPort: HandoffShellPort = {
      getSnapshot: () => makeShellState(src),
      connect: async () => {},
      packThreadHandoff: async (opts) => {
        packCalls += 1;
        return {
          handoffId: opts.handoffId,
          envelope: {
            version: 1,
            domain: "commonswarm-thread-handoff-v1",
            handoffId: opts.handoffId,
            workspaceId: wsId,
            ownerUserId: "user-owner",
            sourceDeviceId: src.deviceId,
            sourceDeviceGeneration: 1,
            sourceThreadId: "thr-src-1",
            targetDeviceId: dst.deviceId,
            targetDeviceGeneration: 2,
            sourceSignatureEd25519: "sig-src",
            ciphertextB64: "b3BhcXVl",
          },
          ack: { ok: true, ack: {} } as never,
        };
      },
      applyThreadHandoff: async () => {
        throw new Error("unused");
      },
    };
    const dstPort: HandoffShellPort = {
      getSnapshot: () => makeShellState(dst),
      connect: async () => {},
      packThreadHandoff: async () => {
        throw new Error("unused");
      },
      applyThreadHandoff: async (opts) => {
        applyCalls += 1;
        assert.ok(opts.commandId, "applyThreadHandoff must send stable persisted applyCommandId");
        targetApplyReceipts.set(opts.commandId, {
          handoffId,
          threadId: "thr-dst-lost-apply",
          projectId: "proj-dst-1",
          launchAuthToken,
          launchAuthExpiresAt: expiresAt,
        });
        // Drop reply on wire AFTER target imported!
        throw new SessionClientError("transport_closed", "Relay dropped apply reply.", 0);
      },
      getThreadHandoffApplyStatus: async (opts) => {
        statusCalls += 1;
        const receipt = targetApplyReceipts.get(opts.applyCommandId);
        if (!receipt || receipt.handoffId !== opts.handoffId) {
          return { status: "not_found" };
        }
        return {
          status: "completed",
          handoffId: receipt.handoffId,
          threadId: receipt.threadId,
          projectId: receipt.projectId,
          launchAuthToken: receipt.launchAuthToken,
          launchAuthExpiresAt: receipt.launchAuthExpiresAt,
          worktreePath: "/home/dev/wt-lost-apply",
          branch: "feat/lost-apply",
          tip: "d".repeat(40),
        };
      },
      bindLaunchedThread: async (opts) => {
        bindCalls += 1;
        assert.equal(opts.launchAuthToken, launchAuthToken);
        assert.equal(opts.bindingEpoch, 5);
        assert.equal(opts.engineThreadId, "thr-dst-lost-apply");
        return { ok: true, ack: {} } as never;
      },
    };
    return (id: string) => (id === src.deviceId ? srcPort : id === dst.deviceId ? dstPort : null);
  };

  const makeService = () =>
    createAppAgentMoveService({
      viewerUserId: "user-owner",
      workspaceId: wsId,
      originHash,
      storage,
      devices: [src, dst],
      pinnedHostFingerprints: { [dst.deviceId]: dstPin },
      commandPort: {
        command: async <T = unknown>(_pinned: PinnedAccountContext, req: { readonly command: Readonly<Record<string, unknown>> }) => {
          if (req.command.kind === "move_agent_thread_binding") {
            moveCommands += 1;
            assert.equal(req.command.expected_binding_epoch, 4);
            currentCloudBinding = makeBinding({
              bindingId,
              bindingEpoch: 5,
              principalId,
              primaryWorkspaceId: wsId,
              deviceId: dst.deviceId,
              deviceGeneration: 2,
              engineProjectId: "proj-dst-1",
              engineThreadId: "thr-dst-lost-apply",
            });
            return {
              binding: { binding_epoch: 5, engine_project_id: "proj-dst-1" },
            } as T;
          }
          throw new Error(`Unexpected command: ${String(req.command.kind)}`);
        },
      },
      pinContext: () => makePinnedContext("user-owner", wsId, () => true),
      acquireHostShell: makePorts(),
      getHostShellOnline: () => true,
      refreshDirectoryAndReadBinding: async () => currentCloudBinding,
      nowMs: () => nowMs,
      rebindRetryDelayMs: 1,
    });

  // 1) Initial App move call drops reply during apply
  const serviceBeforeRestart = makeService();
  await assert.rejects(
    () =>
      serviceBeforeRestart.startMove({
        handoffId,
        workspaceId: wsId,
        sourceDeviceId: src.deviceId,
        sourceThreadId: "thr-src-1",
        targetDeviceId: dst.deviceId,
        targetDeviceGeneration: 2,
        targetLabel: dst.label,
        targetProjectId: "proj-dst-1",
        rebindAgentSeat: { bindingId, expectedBindingEpoch: 4, principalId },
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "transport_closed",
  );

  // Journal MUST retain stage="applying" and block competing moves until resolved!
  const retained = serviceBeforeRestart.listReconcilableMoves();
  assert.equal(retained.length, 1);
  assert.equal(retained[0]!.stage, "applying");
  assert.equal(retained[0]!.applyOutcomeUnknown, true);

  await assert.rejects(
    () =>
      serviceBeforeRestart.startMove({
        handoffId: "hf_competing_while_applying",
        workspaceId: wsId,
        sourceDeviceId: src.deviceId,
        sourceThreadId: "thr-src-1",
        targetDeviceId: dst.deviceId,
        targetDeviceGeneration: 2,
        targetLabel: dst.label,
        targetProjectId: "proj-dst-1",
        rebindAgentSeat: { bindingId, expectedBindingEpoch: 4, principalId },
      }),
    (err: unknown) => err instanceof SessionClientError && err.httpStatus === 409,
  );
  assert.equal(packCalls, 1);
  assert.equal(applyCalls, 1);

  // 2) Simulated renderer restart: fresh App service reconciles applying -> moving_cloud -> binding_target!
  const serviceAfterRestart = makeService();
  const outcomes = await serviceAfterRestart.reconcilePendingMoves();
  assert.equal(outcomes.length, 1);
  assert.equal(outcomes[0]!.ok, true);
  assert.equal(packCalls, 1, "Lost-apply restart must NEVER re-pack");
  assert.equal(applyCalls, 1, "Lost-apply restart must NEVER perform a second import");
  assert.equal(statusCalls, 1, "Lost-apply restart must query exact applyCommandId receipt");
  assert.equal(moveCommands, 1, "Cloud binding must advance epoch exactly once (4 -> 5)");
  assert.equal(bindCalls, 1, "Target host bind must execute once");
  assert.equal(serviceAfterRestart.listReconcilableMoves().length, 0);
  assert.equal(currentCloudBinding.bindingEpoch, 5);
});

test("App entry point (createAppAgentMoveService): surfaces expired post-commit move for owner cleanup and never unbinds valid source binding on unknown cloudMoveAttempted", async () => {
  const src = makeAttestedDevice({ deviceId: "dev-source", label: "MacBook Pro" });
  const dst = makeAttestedDevice({ deviceId: "dev-target", label: "Linux Box" });
  const dstPin = await computeHostSasFingerprint(dst.identityPubEd25519);
  assert.ok(dstPin);

  const wsId = "00000000-0000-4000-8000-0000000000w1";
  const bindingId = "00000000-0000-4000-8000-0000000000b1";
  const principalId = "00000000-0000-4000-8000-0000000000a1";
  const storage = new MemoryAgentMoveStorage();
  const originHash = "origin-app";
  let nowMs = 1_760_000_000_000;
  const expiredAt = new Date(nowMs - 60_000).toISOString();

  // Case A: Expired post-commit move surfaced by App entry point and cleaned up cleanly via unbind_agent_thread
  const expiredHandoffId = "hf_app_expired_post_commit";
  upsertAgentMoveRecord(
    storage,
    { originHash, userId: "user-owner" },
    {
      version: 1,
      handoffId: expiredHandoffId,
      userId: "user-owner",
      workspaceId: wsId,
      principalId,
      bindingId,
      expectedBindingEpoch: 4,
      sourceDeviceId: src.deviceId,
      sourceDeviceGeneration: 1,
      sourceThreadId: "thr-src-1",
      targetDeviceId: dst.deviceId,
      targetDeviceGeneration: 1,
      targetLabel: dst.label,
      targetProjectId: "proj-dst-1",
      engineEnvId: "local",
      applyCommandId: "00000000-0000-4000-8000-000000000101",
      moveCommandId: "00000000-0000-4000-8000-000000000102",
      bindCommandId: "00000000-0000-4000-8000-000000000103",
      cleanupCommandId: "00000000-0000-4000-8000-000000000104",
      stage: "binding_target",
      targetThreadId: "thr-dst-expired",
      resolvedProjectId: "proj-dst-1",
      worktreePath: null,
      branch: null,
      launchAuthToken: "5".repeat(64),
      launchAuthExpiresAt: expiredAt,
      movedBindingEpoch: 5,
      applyOutcomeUnknown: false,
      cloudMoveAttempted: true,
      cloudMoved: true,
      targetBindAttempted: false,
      lastError: null,
      createdAtMs: nowMs - 120_000,
      updatedAtMs: nowMs - 120_000,
    },
    nowMs,
  );

  const unbindCommands: Array<Readonly<Record<string, unknown>>> = [];
  let afterMutationCalls = 0;
  let journalChangeCount = 0;
  const service = createAppAgentMoveService({
    viewerUserId: "user-owner",
    workspaceId: wsId,
    originHash,
    storage,
    devices: [src, dst],
    pinnedHostFingerprints: { [dst.deviceId]: dstPin },
    commandPort: {
      command: async <T = unknown>(_pinned: PinnedAccountContext, req: { readonly command: Readonly<Record<string, unknown>> }) => {
        if (req.command.kind === "unbind_agent_thread") {
          unbindCommands.push(req.command);
          return { ok: true } as T;
        }
        throw new Error(`Unexpected command: ${String(req.command.kind)}`);
      },
    },
    pinContext: () => makePinnedContext("user-owner", wsId, () => true),
    acquireHostShell: () => ({
      getSnapshot: () => makeShellState(dst),
      connect: async () => {},
      packThreadHandoff: async () => {
        throw new Error("unused");
      },
      applyThreadHandoff: async () => {
        throw new Error("unused");
      },
      bindLaunchedThread: async () => {
        throw new Error("Must not attempt bind on pre-attempt expired token");
      },
    }),
    getHostShellOnline: () => true,
    refreshDirectoryAndReadBinding: async () =>
      makeBinding({
        bindingId,
        bindingEpoch: 5,
        principalId,
        primaryWorkspaceId: wsId,
        deviceId: dst.deviceId,
        deviceGeneration: 1,
        engineProjectId: "proj-dst-1",
        engineThreadId: "thr-dst-expired",
      }),
    onAfterMutation: async () => {
      afterMutationCalls += 1;
    },
    onJournalChange: () => {
      journalChangeCount += 1;
    },
    nowMs: () => nowMs,
  });

  // Startup reconciliation detects pre-attempt expiry -> marks stage="expired" & scrubs token
  const reconcileResults = await service.reconcilePendingMoves();
  assert.equal(reconcileResults.length, 1);
  assert.equal(reconcileResults[0]!.ok, false);
  const expiredMoves = service.listExpiredMoves();
  assert.equal(expiredMoves.length, 1);
  assert.equal(expiredMoves[0]!.handoffId, expiredHandoffId);
  assert.equal(expiredMoves[0]!.launchAuthToken, null);

  // Owner triggers cleanup from App entry point -> unbinds EXACT moved target + epoch 5!
  const cleanupResult = await service.cleanupExpiredMove(expiredHandoffId);
  assert.equal(cleanupResult.cloudUnbound, true);
  assert.equal(unbindCommands.length, 1);
  assert.equal(unbindCommands[0]!.binding_id, bindingId);
  assert.equal(unbindCommands[0]!.expected_binding_epoch, 5);
  assert.equal(afterMutationCalls, 1);
  assert.ok(journalChangeCount >= 2);
  assert.equal(service.listExpiredMoves().length, 0);

  // Case B: Negative safety check -> when only cloudMoveAttempted=true (movedBindingEpoch=null)
  // and live cloud binding is STILL the valid source binding at expectedBindingEpoch=4,
  // cleanupAbandonedAgentMove MUST NEVER unbind the valid source binding!
  const sourceSafeHandoffId = "hf_never_unbind_source";
  upsertAgentMoveRecord(
    storage,
    { originHash, userId: "user-owner" },
    {
      version: 1,
      handoffId: sourceSafeHandoffId,
      userId: "user-owner",
      workspaceId: wsId,
      principalId,
      bindingId,
      expectedBindingEpoch: 4,
      sourceDeviceId: src.deviceId,
      sourceDeviceGeneration: 1,
      sourceThreadId: "thr-src-1",
      targetDeviceId: dst.deviceId,
      targetDeviceGeneration: 1,
      targetLabel: dst.label,
      targetProjectId: "proj-dst-1",
      engineEnvId: "local",
      applyCommandId: "00000000-0000-4000-8000-000000000201",
      moveCommandId: "00000000-0000-4000-8000-000000000202",
      bindCommandId: "00000000-0000-4000-8000-000000000203",
      cleanupCommandId: "00000000-0000-4000-8000-000000000204",
      stage: "moving_cloud",
      targetThreadId: "thr-dst-never-committed",
      resolvedProjectId: "proj-dst-1",
      worktreePath: null,
      branch: null,
      launchAuthToken: null,
      launchAuthExpiresAt: expiredAt,
      movedBindingEpoch: null,
      applyOutcomeUnknown: false,
      cloudMoveAttempted: true,
      cloudMoved: false,
      targetBindAttempted: false,
      lastError: "Network timeout during moveCloudBinding",
      createdAtMs: nowMs - 120_000,
      updatedAtMs: nowMs - 120_000,
    },
    nowMs,
  );

  let sourceUnbindAttempts = 0;
  const safeCleanup = await cleanupAbandonedAgentMove({
    handoffId: sourceSafeHandoffId,
    viewerUserId: "user-owner",
    pinContext: () => makePinnedContext("user-owner", wsId, () => true),
    moveJournal: { storage, originHash, nowMs: () => nowMs },
    fetchCurrentCloudBinding: async () =>
      makeBinding({
        bindingId,
        bindingEpoch: 4,
        principalId,
        primaryWorkspaceId: wsId,
        deviceId: src.deviceId,
        deviceGeneration: 1,
        engineProjectId: "proj-src-1",
        engineThreadId: "thr-src-1",
      }),
    unbindCloudBinding: async () => {
      sourceUnbindAttempts += 1;
    },
  });
  assert.equal(sourceUnbindAttempts, 0, "Cleanup must NEVER unbind the still-valid source binding");
  assert.equal(safeCleanup.cloudUnbound, false);
  assert.equal(safeCleanup.alreadyClean, true);
  assert.equal(
    listAgentMoveRecords(storage, { originHash, userId: "user-owner" }, { nowMs: () => nowMs }).length,
    0,
  );
});
