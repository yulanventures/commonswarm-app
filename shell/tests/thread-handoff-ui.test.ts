import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { test } from "node:test";
import {
  SessionClientError,
  buildHostX25519AttestationMessage,
  computeHostSasFingerprint,
  type HostDeviceDescriptor,
  type HostDeviceShellStoreState,
} from "../packages/session-client/src/index.ts";
import {
  IDLE_THREAD_HANDOFF_STATE,
  defaultHandoffTarget,
  reduceThreadHandoffClientState,
  threadCanStartHandoff,
  threadHandoffClosesComposer,
  threadHandoffSendBlockReason,
} from "../packages/upstream-orchestration/src/index.ts";
import {
  createThreadHandoffId,
  selectHandoffTargetHosts,
} from "../apps/web/src/agent-dm/thread-handoff-model.ts";
import {
  executeClientThreadHandoffOverRelay,
  type HandoffShellPort,
} from "../apps/web/src/agent-dm/thread-handoff-coordinator.ts";

function makeDevice(overrides: Partial<HostDeviceDescriptor> & { readonly deviceId: string }): HostDeviceDescriptor {
  return {
    deviceGeneration: 1,
    ownerUserId: "user-owner",
    label: overrides.deviceId,
    identityPubEd25519: "ed25519-pub-placeholder",
    secretBoxPubX25519: "x25519-pub-placeholder",
    secretBoxPubSig: "sig-placeholder",
    controlKeyEpoch: 1,
    lastSeenAt: "2026-12-06T12:00:00Z",
    ...overrides,
  };
}

function makeShellState(device: HostDeviceDescriptor, overrides?: Partial<HostDeviceShellStoreState>): HostDeviceShellStoreState {
  return {
    device,
    mode: "live_owner",
    connected: true,
    hostOnline: true,
    lastSeenAt: "2026-12-06T12:00:00Z",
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

test("Slice 4b UI model: selectHandoffTargetHosts enforces owner, attestation, pinning, online, and self-exclusion boundaries", () => {
  const src = makeDevice({ deviceId: "dev-source", label: "Mac Studio" });
  const peerOnline = makeDevice({ deviceId: "dev-linux", label: "Linux Box" });
  const peerOffline = makeDevice({ deviceId: "dev-laptop", label: "Laptop", lastSeenAt: null });
  const peerUnpinned = makeDevice({ deviceId: "dev-unpinned", label: "Unpinned Box" });
  const peerUnattested = makeDevice({ deviceId: "dev-unattested", label: "Legacy Box", secretBoxPubSig: "" });
  const peerRevoked = makeDevice({ deviceId: "dev-revoked", label: "Revoked", revokedAt: "2026-12-05T00:00:00Z" });
  const otherOwner = makeDevice({ deviceId: "dev-other", label: "Teammate Mac", ownerUserId: "user-other" });

  // Fail closed when viewerUserId is missing
  assert.deepEqual(
    selectHandoffTargetHosts({
      devices: [peerOnline],
      viewerUserId: null,
      sourceDeviceId: src.deviceId,
      pinnedHostFingerprints: { "dev-linux": "aa:bb:cc:dd" },
    }),
    [],
  );

  const options = selectHandoffTargetHosts({
    devices: [src, peerOnline, peerOffline, peerUnpinned, peerUnattested, peerRevoked, otherOwner],
    viewerUserId: "USER-OWNER",
    sourceDeviceId: "DEV-SOURCE",
    pinnedHostFingerprints: {
      "dev-linux": "11:22:33:44",
      "dev-laptop": "55:66:77:88",
      "dev-unattested": "99:aa:bb:cc",
    },
    hostShellStatesByDeviceId: {
      "dev-linux": makeShellState(peerOnline, {
        hostOnline: true,
        projects: [
          { projectId: "p-1", title: "acme-app", workspaceRoot: "/projects/acme-app" },
          { projectId: "p-2", title: "other", workspaceRoot: "/projects/other" },
        ],
      }),
      "dev-laptop": makeShellState(peerOffline, { hostOnline: false }),
    },
    sourceRepoName: "acme-app",
  });

  // Excluded: self, revoked, otherOwner
  assert.deepEqual(
    options.map((o) => o.deviceId),
    ["dev-linux", "dev-laptop", "dev-unattested", "dev-unpinned"],
  );

  const linux = options.find((o) => o.deviceId === "dev-linux")!;
  assert.equal(linux.eligible, true);
  assert.equal(linux.reason, null);
  assert.equal(linux.projectId, "p-1");
  assert.equal(linux.projectSelectionRequired, false);

  const laptop = options.find((o) => o.deviceId === "dev-laptop")!;
  assert.equal(laptop.eligible, false);
  assert.equal(laptop.reason, "Host offline");

  const unpinned = options.find((o) => o.deviceId === "dev-unpinned")!;
  assert.equal(unpinned.eligible, false);
  assert.match(unpinned.reason ?? "", /Verify host fingerprint/i);

  const unattested = options.find((o) => o.deviceId === "dev-unattested")!;
  assert.equal(unattested.eligible, false);
  assert.match(unattested.reason ?? "", /not attested/i);

  // Sole eligible host auto-selected by defaultHandoffTarget
  assert.equal(defaultHandoffTarget(options, null)?.deviceId, "dev-linux");
});

test("Slice 4b UI model: client handoff state machine locks composer during departing/departed and recovers cleanly on failure", () => {
  assert.equal(threadCanStartHandoff(IDLE_THREAD_HANDOFF_STATE), true);
  assert.equal(threadHandoffClosesComposer(IDLE_THREAD_HANDOFF_STATE), false);
  assert.equal(threadHandoffSendBlockReason(IDLE_THREAD_HANDOFF_STATE), null);

  const handoffId = createThreadHandoffId();
  assert.match(handoffId, /^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$/);

  const departing = reduceThreadHandoffClientState(IDLE_THREAD_HANDOFF_STATE, {
    type: "start",
    handoffId,
    targetDeviceId: "dev-linux",
    targetLabel: "Linux Box",
  });
  assert.equal(departing.state, "departing");
  assert.equal(threadCanStartHandoff(departing), false);
  assert.equal(threadHandoffClosesComposer(departing), true);
  assert.equal(threadHandoffSendBlockReason(departing), "Moving to Linux Box");

  // Stale handoffId events are ignored
  const ignoredStage = reduceThreadHandoffClientState(departing, {
    type: "stage",
    handoffId: "hf_wrong_id",
    stage: "applying",
  });
  assert.equal(ignoredStage, departing);

  const applying = reduceThreadHandoffClientState(departing, {
    type: "stage",
    handoffId,
    stage: "applying",
  });
  assert.equal(applying.state, "departing");
  if (applying.state === "departing") {
    assert.equal(applying.stage, "applying");
  }

  // Failure unlocks composer and permits retry or dismiss
  const failed = reduceThreadHandoffClientState(applying, {
    type: "fail",
    handoffId,
    lastError: "Branch diverged on target host.",
  });
  assert.equal(failed.state, "failed");
  assert.equal(threadCanStartHandoff(failed), true);
  assert.equal(threadHandoffClosesComposer(failed), false);

  const dismissed = reduceThreadHandoffClientState(failed, { type: "dismiss" });
  assert.equal(dismissed.state, "idle");

  // Retry succeeds -> departed keeps composer locked read-only
  const retryId = createThreadHandoffId();
  const retrying = reduceThreadHandoffClientState(failed, {
    type: "start",
    handoffId: retryId,
    targetDeviceId: "dev-linux",
    targetLabel: "Linux Box",
  });
  const departed = reduceThreadHandoffClientState(retrying, {
    type: "succeed",
    handoffId: retryId,
    targetThreadId: "thr-new-99",
    branch: "feat/handoff",
  });
  assert.equal(departed.state, "departed");
  assert.equal(threadCanStartHandoff(departed), false);
  assert.equal(threadHandoffClosesComposer(departed), true);
  assert.equal(threadHandoffSendBlockReason(departed), "Continues on Linux Box");
});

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

test("Slice 4b production client coordinator: relays opaque signed envelope between source and target HostDeviceShellStore and wires App.tsx", async () => {
  const src = makeAttestedDevice({ deviceId: "dev-source", label: "Mac Studio" });
  const dst = makeAttestedDevice({ deviceId: "dev-target", label: "Linux Box" });
  const dstPin = await computeHostSasFingerprint(dst.identityPubEd25519);
  assert.ok(dstPin, "Expected valid SAS fingerprint for attested target host");
  const stages: string[] = [];
  let packCalls = 0;
  let applyCalls = 0;
  let packedArgs: unknown = null;
  let appliedArgs: unknown = null;

  const opaqueEnvelope = {
    version: 1,
    domain: "commonswarm-thread-handoff-v1",
    handoffId: "hf_client_relay_001",
    workspaceId: "ws-prod-1",
    ownerUserId: "user-owner",
    sourceDeviceId: src.deviceId,
    sourceDeviceGeneration: 1,
    sourceThreadId: "thr-src-1",
    targetDeviceId: dst.deviceId,
    targetDeviceGeneration: 1,
    sourceSignatureEd25519: "signed-source-sig-placeholder",
    ciphertextB64: "b3BhcXVl",
  };

  const makeMockPort = (device: HostDeviceDescriptor): HandoffShellPort => ({
    getSnapshot: () => makeShellState(device),
    connect: async () => {},
    packThreadHandoff: async (opts) => {
      packCalls += 1;
      packedArgs = opts;
      return { handoffId: opts.handoffId, envelope: opaqueEnvelope, ack: { ok: true, ack: {} } as never };
    },
    applyThreadHandoff: async (opts) => {
      applyCalls += 1;
      appliedArgs = opts;
      return {
        handoffId: "hf_client_relay_001",
        threadId: "thr-dst-42",
        worktreePath: "/tmp/wt/feat-x",
        branch: "feat/x",
        tip: "a".repeat(40),
        ack: { ok: true, ack: {} } as never,
      };
    },
  });

  const ports = new Map<string, HandoffShellPort>([
    [src.deviceId, makeMockPort(src)],
    [dst.deviceId, makeMockPort(dst)],
  ]);

  const result = await executeClientThreadHandoffOverRelay({
    request: {
      handoffId: "hf_client_relay_001",
      workspaceId: "ws-prod-1",
      sourceDeviceId: src.deviceId,
      sourceThreadId: "thr-src-1",
      targetDeviceId: dst.deviceId,
      targetDeviceGeneration: 1,
      targetLabel: dst.label,
      targetProjectId: "proj-dst-1",
      onStage: (stage) => stages.push(stage),
    },
    devices: [src, dst],
    pinnedHostFingerprints: { [dst.deviceId]: dstPin },
    viewerUserId: "user-owner",
    acquireHostShell: (id) => ports.get(id) ?? null,
  });

  assert.deepEqual(stages, ["packing", "transferring", "applying"]);
  assert.equal(result.targetDeviceId, dst.deviceId);
  assert.equal(result.targetThreadId, "thr-dst-42");
  assert.equal(result.branch, "feat/x");
  assert.ok(packedArgs !== null);
  assert.deepEqual((appliedArgs as { envelope: unknown }).envelope, opaqueEnvelope);
  assert.equal(packCalls, 1);
  assert.equal(applyCalls, 1);

  // Unpinned target host fails closed before touching either host shell
  await assert.rejects(
    () =>
      executeClientThreadHandoffOverRelay({
        request: {
          handoffId: "hf_client_relay_002",
          workspaceId: "ws-prod-1",
          sourceDeviceId: src.deviceId,
          sourceThreadId: "thr-src-1",
          targetDeviceId: dst.deviceId,
          targetDeviceGeneration: 1,
          targetLabel: dst.label,
          targetProjectId: "proj-dst-1",
        },
        devices: [src, dst],
        pinnedHostFingerprints: {},
        viewerUserId: "user-owner",
        acquireHostShell: (id) => ports.get(id) ?? null,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "missing_pinned_host",
  );

  // HOLD #1 regression: valid self-attestation under a DIFFERENT Ed25519 key while an existing
  // old SAS pin is stored MUST fail closed with ZERO pack calls and ZERO envelope delivery!
  const rotatedAttackerDst = makeAttestedDevice({
    deviceId: dst.deviceId,
    deviceGeneration: dst.deviceGeneration,
    label: dst.label,
  });
  await assert.rejects(
    () =>
      executeClientThreadHandoffOverRelay({
        request: {
          handoffId: "hf_client_relay_003",
          workspaceId: "ws-prod-1",
          sourceDeviceId: src.deviceId,
          sourceThreadId: "thr-src-1",
          targetDeviceId: dst.deviceId,
          targetDeviceGeneration: 1,
          targetLabel: dst.label,
          targetProjectId: "proj-dst-1",
        },
        devices: [src, rotatedAttackerDst],
        pinnedHostFingerprints: { [dst.deviceId]: dstPin },
        viewerUserId: "user-owner",
        acquireHostShell: (id) => ports.get(id) ?? null,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "sas_mismatch",
  );

  // Swapped X25519 key under the pinned Ed25519 key fails attestation BEFORE pack/delivery!
  const tamperedX25519Dst: HostDeviceDescriptor = {
    ...dst,
    secretBoxPubX25519: rotatedAttackerDst.secretBoxPubX25519,
  };
  await assert.rejects(
    () =>
      executeClientThreadHandoffOverRelay({
        request: {
          handoffId: "hf_client_relay_004",
          workspaceId: "ws-prod-1",
          sourceDeviceId: src.deviceId,
          sourceThreadId: "thr-src-1",
          targetDeviceId: dst.deviceId,
          targetDeviceGeneration: 1,
          targetLabel: dst.label,
          targetProjectId: "proj-dst-1",
        },
        devices: [src, tamperedX25519Dst],
        pinnedHostFingerprints: { [dst.deviceId]: dstPin },
        viewerUserId: "user-owner",
        acquireHostShell: (id) => ports.get(id) ?? null,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "x25519_attestation_failed",
  );

  assert.equal(packCalls, 1, "Rejected client handoffs must never invoke source packThreadHandoff");
  assert.equal(applyCalls, 1, "Rejected client handoffs must never invoke target applyThreadHandoff");

  // Verify production App.tsx wires BOTH onHandoffThread and onOpenHandedOffThread,
  // and AgentThreadView requires onHandoffThread before exposing the action.
  const shellDir = resolve(import.meta.dirname, "..");
  const appSrc = await readFile(resolve(shellDir, "apps/web/src/App.tsx"), "utf8");
  assert.equal(appSrc.includes("onHandoffThread={"), true, "App.tsx must wire onHandoffThread");
  assert.equal(appSrc.includes("executeClientThreadHandoffOverRelay"), true, "App.tsx must use executeClientThreadHandoffOverRelay");
  assert.equal(appSrc.includes("onOpenHandedOffThread={"), true, "App.tsx must wire onOpenHandedOffThread");

  const viewSrc = await readFile(resolve(shellDir, "apps/web/src/agent-dm/AgentThreadView.tsx"), "utf8");
  assert.equal(
    viewSrc.includes("onHandoffThread &&\n      handoffTargetOptions.length > 0"),
    true,
    "AgentThreadView must hide handoff action unless onHandoffThread is connected",
  );
});

test("Slice 4b UI hygiene: handoff surfaces contain zero hosted upstream relay, third-party auth SDKs, inline JSX styles, or direct ~/ imports", async () => {
  const shellDir = resolve(import.meta.dirname, "..");
  const files = [
    resolve(shellDir, "apps/web/src/agent-dm/ThreadHandoffDialog.tsx"),
    resolve(shellDir, "apps/web/src/agent-dm/ThreadHandoffBanner.tsx"),
    resolve(shellDir, "apps/web/src/agent-dm/thread-handoff-model.ts"),
    resolve(shellDir, "apps/web/src/agent-dm/thread-handoff-coordinator.ts"),
    resolve(shellDir, "packages/upstream-orchestration/src/thread-handoff.ts"),
  ];
  const forbiddenAuthPkg = ["@", "clerk/"].join("");
  const forbiddenRelayRe = new RegExp(["t3", "\\s*connect"].join(""), "i");
  for (const filePath of files) {
    const src = await readFile(filePath, "utf8");
    assert.equal(src.includes(forbiddenAuthPkg), false, `${filePath} must not import third-party auth SDK`);
    assert.equal(forbiddenRelayRe.test(src), false, `${filePath} must not reference hosted upstream relay`);
    assert.equal(src.includes("style={{"), false, `${filePath} must not use inline JSX style={{}}`);
    assert.equal(/from\s+["']~\//.test(src), false, `${filePath} must import UI primitives via kit/index.ts`);
  }
});
