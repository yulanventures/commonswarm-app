/**
 * Option 2 (`PR-Opt2-B`) Comprehensive Verification Suite:
 * - `HostDeviceShellStore` over device-scoped Owner lane (`binding_id: "-"`, `binding_epoch: 0`)
 *   using mirrored upstream `applyShellStreamEvents`, `reuseUnchangedThreadShells`,
 *   `mergeShellSnapshotProjects`, and `applyOrchestrationV2ProjectionEvent`.
 * - Non-sequential global Engine sequence progression, `ChunkFrame` reassembly for oversized
 *   native `orchestration_v2_shell_item` / `orchestration_v2_thread_item` frames, live
 *   `command_execution` + `orchestration_v2_command_output` streaming, `file_change` diff hunks,
 *   and `pullRequests` (`pr.snapshot.state`) projection.
 * - 1:Many host thread switching (`selectThread`, `orchestration.subscribeThread` /
 *   `unsubscribeThread`, `launchThread`, `forkThread`), cross-layer ECDSA P-256 verification
 *   under real `HostBroker` crypto, and device-scoped E2EE `request_secret` sealing/unsealing
 *   (`bindingId: "-"`, `bindingEpoch: 0`) with AAD tamper rejection.
 * - Web `OwnerSessionRegistry` lazy `acquireHostShell`/`releaseHostShell`/`dispose` + switcher presenter.
 * - Mobile `MobileAgentDmManager` lazy `hostShellStore` attachment, strict teammate/unbound
 *   isolation (0 host shell stores, 0 relay sockets), and synchronous `disposeAll()` teardown.
 */
import { persistTestHostEnrollment } from "./support/desktop-provider-enrollment.ts";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test, type TestContext } from "node:test";
import { createDefaultHostPolicy, type HostPolicy } from "../../src/host/broker/policy.ts";
import { randomUUID } from "node:crypto";
import { HostBroker } from "../../src/host/broker/broker.ts";
import {
  generateHostDeviceIdentity,
  generateRelayTicketSigningKey,
  computeEngineThreadIdSha256,
  signRelayTicketJwt,
  RELAY_TICKET_ISSUER,
  RELAY_TICKET_AUDIENCE,
  unsealSecretBox,
  verifyOwnerCommandSignature,
} from "../../src/host/broker/crypto.ts";
import { BrokerIpcClient, BrokerIpcServer } from "../../src/host/broker/ipc.ts";
import { EngineAdapter, type EngineTransport } from "../../src/host/engine-adapter/index.ts";
import { DesktopSessionTransportManager } from "../apps/desktop/src/session-transport.ts";
import { createDesktopSessionWebSocketFactory } from "../apps/web/src/agent-dm/desktop-session-socket.ts";
import type {
  AgentSeatRecord,
  ConversationRecord,
  PinnedAccountContext,
} from "../packages/contracts/src/index.ts";
import {
  AgentThreadStore,
  HostDeviceShellStore,
  MAX_RAW_BYTES_PER_BASE64_CHUNK,
  MemoryControlKeyStore,
  ORCHESTRATION_V2_ENVELOPE_VERSION,
  SessionClientError,
  appendScopedComposerStagedImage,
  clearScopedComposerDraft,
  computeKeyFingerprints,
  createEmptyHostComposerDraftMap,
  decodeBase64Url,
  encodeBase64,
  generateOwnerControlKeyPair,
  getScopedComposerDraft,
  hostThreadRunError,
  isHostThreadDestinationAligned,
  prepareScopedComposerSubmission,
  removeScopedComposerStagedImage,
  resolveAgentComposerDestinationKey,
  setScopedComposerDraftText,
  type AgentThreadBindingDescriptor,
  type HostComposerStagedImage,
  type HostDeviceDescriptor,
  type HostDeviceShellStoreOptions,
  type PinnedHostIdentity,
  type RelayWebSocketLike,
  type SealedSecretBox,
  type SignedOwnerCommandEnvelope,
} from "../packages/session-client/src/index.ts";
import {
  canSendLiveOwnerAction,
  formatHostThreadKindBadge,
  selectHostSwitcherThreads,
  selectRetryableOwnerTurnText,
} from "../apps/web/src/agent-dm/model.ts";
import { OwnerSessionRegistry } from "../apps/web/src/agent-dm/owner-session-registry.ts";
import {
  MobileAgentDmManager,
  formatMobileHostThreadKindBadge,
  resolveMobileDmRoute,
  selectMobileHostSwitcherThreads,
  type MobileAgentBindingResolver,
} from "../apps/mobile/src/index.ts";

const API_URL = "https://api.commonswarm.example";
const ANON_KEY = "anon-public-key-opt2b";
const OWNER_ID = "10000000-0000-4000-8000-000000000001";
const TEAMMATE_ID = "10000000-0000-4000-8000-000000000002";
const WS_ID = "20000000-0000-4000-8000-000000000001";
const DEVICE_ID = "30000000-0000-4000-8000-000000000001";
const BINDING_ID = "40000000-0000-4000-8000-000000000001";
const PRINCIPAL_OWNED = "50000000-0000-4000-8000-000000000001";
const PRINCIPAL_TEAMMATE = "50000000-0000-4000-8000-000000000002";

function createMutablePinned(userId = OWNER_ID, workspaceId: string | null = WS_ID) {
  let valid = true;
  let currentWs = workspaceId;
  const pinned: PinnedAccountContext = {
    loginId: `login-${userId}`,
    userId,
    workspaceId: currentWs,
    viewGeneration: 1,
    isCurrent(expectedWs?: string | null) {
      if (!valid) return false;
      if (expectedWs !== undefined && expectedWs !== currentWs) return false;
      return true;
    },
  };
  return {
    pinned,
    invalidate() {
      valid = false;
    },
    setWorkspace(next: string | null) {
      currentWs = next;
    },
  };
}

class FakeRelayWebSocket implements RelayWebSocketLike {
  readyState = 0;
  readonly sent: Record<string, unknown>[] = [];
  readonly closed: Array<{ code?: number; reason?: string }> = [];
  private readonly listeners = new Map<string, Set<(event: unknown) => void>>();

  constructor(private readonly autoOpen = true) {
    if (autoOpen) {
      queueMicrotask(() => {
        if (this.readyState !== 0) return;
        this.readyState = 1;
        this.emit("open", {});
      });
    }
  }

  send(data: string): void {
    this.sent.push(JSON.parse(data) as Record<string, unknown>);
  }

  close(code?: number, reason?: string): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closed.push({ code, reason });
    this.emit("close", { code: code ?? 1000, reason: reason ?? "" });
  }

  addEventListener(type: string, listener: (event: unknown) => void): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  serverSend(frame: Record<string, unknown>): void {
    this.emit("message", { data: JSON.stringify(frame) });
  }

  private emit(type: string, event: unknown): void {
    for (const listener of this.listeners.get(type) ?? []) {
      listener(event);
    }
  }
}

async function setupHostAndControlKey(deviceGeneration = 1) {
  const brokerHost = generateHostDeviceIdentity({
    deviceId: DEVICE_ID,
    deviceGeneration,
  });
  const keyStore = new MemoryControlKeyStore();
  const scope = { origin: API_URL, userId: OWNER_ID };
  const controlKey = await generateOwnerControlKeyPair(
    "60000000-0000-4000-8000-000000000001",
    {
      label: "Test Mac",
      clientKind: "web",
    },
  );
  await keyStore.putControlKey(scope, {
    metadata: controlKey.metadata,
    privateKey: controlKey.privateKey,
  });

  const edPubRaw = decodeBase64Url(brokerHost.identityPubEd25519)!;
  const hostFp = await computeKeyFingerprints(edPubRaw);
  const pinnedHost: PinnedHostIdentity = {
    deviceId: DEVICE_ID,
    deviceGeneration,
    identityPubEd25519: brokerHost.identityPubEd25519,
    identityFingerprintSha256: hostFp.fingerprintSha256,
    identitySasFingerprint: hostFp.sasFingerprint,
    pinnedAt: "2026-12-02T12:00:00.000Z",
  };
  await keyStore.putPinnedHost(scope, pinnedHost);

  const device: HostDeviceDescriptor = {
    deviceId: DEVICE_ID,
    deviceGeneration,
    ownerUserId: OWNER_ID,
    label: "Mac Studio",
    identityPubEd25519: brokerHost.identityPubEd25519,
    secretBoxPubX25519: brokerHost.secretBoxPubX25519,
    secretBoxPubSig: brokerHost.secretBoxPubSig,
    controlKeyEpoch: 1,
    lastSeenAt: "2026-12-02T12:00:00.000Z",
    revokedAt: null,
  };

  const binding: AgentThreadBindingDescriptor = {
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    principalId: PRINCIPAL_OWNED,
    primaryWorkspaceId: WS_ID,
    ownerUserId: OWNER_ID,
    deviceId: DEVICE_ID,
    deviceGeneration,
    inboundPolicy: "owner_only",
    engineEnvId: "env-mac",
    engineProjectId: "proj-cs",
    engineThreadId: "thr-inbox",
    inboxThreadId: "thr-inbox",
    wakeThreadMode: "inbox",
    lastSeenAt: "2026-12-02T12:00:00.000Z",
    revokedAt: null,
  };

  return { brokerHost, keyStore, controlKey, pinnedHost, device, binding };
}

function createRelayAuthFetch(deviceGeneration = 1): {
  fetchFn: typeof globalThis.fetch;
  requestedBodies: Record<string, unknown>[];
} {
  const requestedBodies: Record<string, unknown>[] = [];
  const fetchFn: typeof globalThis.fetch = async (_input, init) => {
    const body = typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : {};
    requestedBodies.push(body);
    const isDeviceScoped = typeof body.device_id === "string" && body.binding_id === undefined;
    return new Response(
      JSON.stringify({
        ticket: isDeviceScoped ? "es256.device.ticket" : "es256.binding.ticket",
        role: "viewer",
        lane: "owner",
        device_id: DEVICE_ID,
        device_generation: deviceGeneration,
        binding_id: isDeviceScoped ? "-" : String(body.binding_id),
        binding_epoch: isDeviceScoped ? 0 : 1,
        control_key_epoch: 1,
        expires_at: "2026-12-02T12:05:00.000Z",
        ttl_seconds: 60,
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };
  return { fetchFn, requestedBodies };
}

function makeShellThread(overrides: Record<string, unknown>) {
  return {
    id: "thr-inbox",
    projectId: "proj-cs",
    title: "Inbox Thread",
    providerInstanceId: "codex-default",
    modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
    runtimeMode: "approval-required",
    interactionMode: "default",
    branch: null,
    worktreePath: null,
    lineage: { rootThreadId: "thr-inbox", parentThreadId: null },
    forkedFrom: null,
    activeProviderThreadId: null,
    latestRunId: null,
    activeRunId: null,
    status: "idle",
    pendingRuntimeRequest: null,
    latestVisibleMessage: null,
    latestUserMessageAt: null,
    hasActionableProposedPlan: false,
    itemCount: 0,
    visibleItemCount: 0,
    createdAt: "2026-12-02T11:00:00.000Z",
    updatedAt: "2026-12-02T12:00:00.000Z",
    archivedAt: null,
    settledOverride: null,
    settledAt: null,
    ...overrides,
  };
}

test("HostDeviceShellStore: device-scoped shell stream, ChunkFrame reassembly, non-sequential sequences, 1:many switching, rich diffs/cmd output, and real Broker E2EE secret verification", async () => {
  const { brokerHost, keyStore, controlKey, device, binding } = await setupHostAndControlKey();
  const { pinned, invalidate } = createMutablePinned();
  const { fetchFn, requestedBodies } = createRelayAuthFetch();
  const sockets: FakeRelayWebSocket[] = [];
  const sentCommands: SignedOwnerCommandEnvelope[] = [];

  const store = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    device,
    seatBindings: [binding],
    getAccessToken: async () => "user-jwt",
    controlKeyStore: keyStore,
    fetchFn,
    webSocketFactory: () => {
      const ws = new FakeRelayWebSocket();
      sockets.push(ws);
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const parsed = JSON.parse(data) as Record<string, unknown>;
        if (parsed.type === "auth") {
          queueMicrotask(() => {
            ws.serverSend({
              type: "auth_ok",
              protocol: "cs-relay-v1",
              role: "viewer",
              lane: "owner",
              expires_at_ms: Date.now() + 60_000,
              server_time_ms: Date.now(),
            });
          });
        } else if (parsed.type === "hello") {
          const helloId = String(parsed.hello_id);
          queueMicrotask(() => {
            ws.serverSend({
              type: "hello_ack",
              lane: "owner",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: "-",
              binding_epoch: 0,
              hello_id: helloId,
              payload: {
                binding_id: "-",
                binding_epoch: 0,
                hello_id: helloId,
                broker_time_ms: Date.now(),
              },
            });
          });
        } else if (parsed.type === "OwnerCommand") {
          const env = parsed.payload as SignedOwnerCommandEnvelope;
          sentCommands.push(env);
          // Every command MUST carry device-scoped framing & pass REAL HostBroker signature verification!
          assert.equal(env.binding_id, "-");
          assert.equal(env.binding_epoch, 0);
          assert.equal(
            verifyOwnerCommandSignature(env, {
              algorithm: "ecdsa-p256",
              publicKey: controlKey.metadata.publicKeyP256,
            }).ok,
            true,
          );

          const payloadObj = JSON.parse(env.canonical_payload_utf8) as Record<string, unknown>;
          const ackExtra: Record<string, unknown> =
            env.command_kind === "thread.launch"
              ? { thread_id: "thr-launched-new" }
              : env.command_kind === "orchestration.dispatchCommand" &&
                  (payloadObj.command as Record<string, unknown> | undefined)?.type === "thread.fork"
                ? { thread_id: "thr-forked-new" }
                : {};
          queueMicrotask(() => {
            ws.serverSend({
              type: "CommandAck",
              lane: "owner",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: "-",
              binding_epoch: 0,
              payload: {
                ok: true,
                command_id: env.command_id,
                ack: { ok: true, command_id: env.command_id, ...ackExtra },
              },
            });
          });
        }
      };
      return ws;
    },
    reauthIntervalMs: 0,
    autoReconnect: false,
  });

  try {
  await store.connect();
  assert.equal(requestedBodies.length, 1);
  assert.deepEqual(requestedBodies[0], { lane: "owner", device_id: DEVICE_ID });

  const ws = sockets[0]!;
  // Wait for hello_ack microtask
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(store.getSnapshot().mode, "live_owner");
  assert.equal(store.getSnapshot().hostOnline, true);

  // 1. Send initial shell snapshot over oversized ChunkFrame reassembly (verifies chunked native frames!).
  const shellPayload = {
    version: ORCHESTRATION_V2_ENVELOPE_VERSION,
    type: "orchestration_v2_shell_item",
    binding_id: "-",
    binding_epoch: 0,
    item: {
      kind: "snapshot",
      snapshot: {
        snapshotSequence: 10,
        projects: [
          {
            id: "proj-cs",
            title: "CommonSwarm",
            workspaceRoot: "/workspace/commonswarm",
            defaultBranch: "main",
            createdAt: "2026-12-02T10:00:00.000Z",
            updatedAt: "2026-12-02T10:00:00.000Z",
          },
        ],
        threads: [
          makeShellThread({
            id: "thr-inbox",
            title: "Lead Inbox",
            updatedAt: "2026-12-02T12:00:00.000Z",
          }),
          makeShellThread({
            id: "thr-wt-feature",
            title: "Option 2 Worktree",
            branch: "feat/opt2-b",
            worktreePath: "/tmp/wt-opt2",
            status: "running",
            activeRunId: "run-wt-1",
            updatedAt: "2026-12-02T12:02:00.000Z",
          }),
          makeShellThread({
            id: "thr-subagent",
            title: "Subagent Auditor",
            delegatedFrom: { environmentId: "env-mac", threadId: "thr-inbox", title: "Lead Inbox" },
            updatedAt: "2026-12-02T12:01:00.000Z",
          }),
          makeShellThread({
            id: "thr-sched",
            title: "Nightly Patrol " + "x".repeat(40_000),
            historyOrigin: "scheduled",
            updatedAt: "2026-12-02T11:59:00.000Z",
          }),
        ],
        archivedThreads: [],
        updatedAt: "2026-12-02T12:02:00.000Z",
      },
    },
  };
  const shellRaw = new TextEncoder().encode(JSON.stringify(shellPayload));
  assert.ok(shellRaw.byteLength > MAX_RAW_BYTES_PER_BASE64_CHUNK, "shell payload must span multiple chunks");
  const totalChunks = Math.ceil(shellRaw.byteLength / MAX_RAW_BYTES_PER_BASE64_CHUNK);
  for (let i = 0; i < totalChunks; i += 1) {
    const slice = shellRaw.subarray(
      i * MAX_RAW_BYTES_PER_BASE64_CHUNK,
      Math.min(shellRaw.byteLength, (i + 1) * MAX_RAW_BYTES_PER_BASE64_CHUNK),
    );
    ws.serverSend({
      type: "ChunkFrame",
      lane: "owner",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: "-",
      binding_epoch: 0,
      stream_id: "shell-snap-1",
      chunk_index: i,
      chunk_total: totalChunks,
      encoding: "base64",
      payload: encodeBase64(slice),
    });
  }

  let snap = store.getSnapshot();
  assert.equal(snap.shellSequence, 10);
  assert.equal(snap.projects.length, 1);
  assert.equal(snap.threads.length, 4);
  assert.equal(snap.threads[0]!.threadId, "thr-inbox");
  assert.equal(snap.threads[0]!.kind, "inbox");
  assert.equal(snap.threads[0]!.isInbox, true);
  assert.equal(snap.threads.find((t) => t.threadId === "thr-wt-feature")?.kind, "worktree");
  assert.equal(snap.threads.find((t) => t.threadId === "thr-subagent")?.kind, "subagent");
  assert.equal(snap.threads.find((t) => t.threadId === "thr-sched")?.kind, "scheduled");

  // 2. Non-sequential shell delta (+17 jump -> sequence 27) adds a forked thread cleanly via applyShellStreamEvents.
  ws.serverSend({
    type: "ThreadDelta",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: "-",
    binding_epoch: 0,
    payload: {
      version: ORCHESTRATION_V2_ENVELOPE_VERSION,
      type: "orchestration_v2_shell_item",
      binding_id: "-",
      binding_epoch: 0,
      item: {
        kind: "thread.updated",
        sequence: 27,
        location: "active",
        thread: makeShellThread({
          id: "thr-fork",
          title: "Forked Experiment",
          forkedFrom: { threadId: "thr-inbox", runId: "run-0" },
          updatedAt: "2026-12-02T12:05:00.000Z",
        }),
      },
    },
  });
  snap = store.getSnapshot();
  assert.equal(snap.shellSequence, 27);
  assert.equal(snap.threads.find((t) => t.threadId === "thr-fork")?.kind, "fork");

  // Smuggled ChunkFrame whose inner binding_id mismatches the active ticket MUST be dropped!
  const smuggledPayload = new TextEncoder().encode(
    JSON.stringify({
      version: ORCHESTRATION_V2_ENVELOPE_VERSION,
      type: "orchestration_v2_shell_item",
      binding_id: BINDING_ID,
      binding_epoch: 1,
      item: {
        kind: "thread.updated",
        sequence: 99,
        location: "active",
        thread: makeShellThread({ id: "thr-smuggled", title: "Smuggled" }),
      },
    }),
  );
  ws.serverSend({
    type: "ChunkFrame",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: "-",
    binding_epoch: 0,
    stream_id: "smuggled-chunk-1",
    chunk_index: 0,
    chunk_total: 1,
    encoding: "base64",
    payload: encodeBase64(smuggledPayload),
  });
  assert.equal(
    store.getSnapshot().threads.some((t) => t.threadId === "thr-smuggled"),
    false,
    "smuggled ChunkFrame with mismatched inner binding_id must be rejected",
  );
  assert.equal(store.getSnapshot().shellSequence, 27);

  // 3. Switch to sibling worktree thread -> sends signed orchestration.subscribeThread with viewer_id.
  await store.selectThread("thr-wt-feature");
  assert.equal(sentCommands.at(-1)?.command_kind, "orchestration.subscribeThread");
  const subPayload = JSON.parse(sentCommands.at(-1)!.canonical_payload_utf8) as Record<string, unknown>;
  assert.equal(subPayload.thread_id, "thr-wt-feature");
  assert.equal(typeof subPayload.viewer_id, "string");
  assert.ok((subPayload.viewer_id as string).length > 0);

  // Deliver native OrchestrationV2ThreadFrame snapshot with command_execution, file_change diff, secret_request, and PR snapshot state.
  ws.serverSend({
    type: "ThreadSnapshot",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: "-",
    binding_epoch: 0,
    payload: {
      version: ORCHESTRATION_V2_ENVELOPE_VERSION,
      type: "orchestration_v2_thread_item",
      binding_id: "-",
      binding_epoch: 0,
      thread_id: "thr-wt-feature",
      item: {
        kind: "snapshot",
        snapshotSequence: 100,
        projection: {
          thread: {
            id: "thr-wt-feature",
            projectId: "proj-cs",
            runtimeMode: "auto-accept-edits",
            interactionMode: "default",
            modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
            pullRequests: [
              {
                repository: "yulanventures/commonswarm-app",
                number: 861,
                url: "https://github.com/yulanventures/commonswarm-app/pull/861",
                snapshot: { state: "merged" },
              },
            ],
          },
          runs: [{ id: "run-wt-1", status: "running", createdAt: "2026-12-02T12:02:00.000Z" }],
          messages: [
            { id: "m-1", role: "user", text: "Check diffs", createdAt: "2026-12-02T12:02:00.000Z" },
            { id: "m-2", role: "assistant", text: "Running tests", createdAt: "2026-12-02T12:02:01.000Z" },
          ],
          turnItems: [
            {
              id: "cmd-1",
              type: "command_execution",
              status: "in_progress",
              input: "npm test",
              output: "starting...",
              createdAt: "2026-12-02T12:02:02.000Z",
            },
            {
              id: "fc-1",
              type: "file_change",
              status: "completed",
              fileName: "src/app.ts",
              diffStr: "@@ -1,1 +1,2 @@\n-old\n+new\n+line2",
              createdAt: "2026-12-02T12:02:03.000Z",
            },
            {
              id: "sec-1",
              type: "secret_request",
              status: "pending",
              label: "NPM Token",
              reason: "Publish dry run",
              delivery: "secretRef",
              fields: [{ name: "token", label: "Token", secret: true }],
              createdAt: "2026-12-02T12:02:04.000Z",
            },
          ],
          runtimeRequests: [],
          subagents: [],
        },
      },
    },
  });

  snap = store.getSnapshot();
  assert.equal(snap.activeThreadId, "thr-wt-feature");
  assert.equal(snap.activeThreadSeq, 100);
  assert.equal(snap.items.length, 2);
  assert.equal(snap.diffHunks.length, 1);
  assert.equal(snap.diffHunks[0]!.filePath, "src/app.ts");
  assert.ok(snap.diffHunks[0]!.patch.includes("+line2"));
  assert.equal(snap.linkedPrs.length, 1);
  assert.equal(snap.linkedPrs[0]!.state, "merged");
  assert.equal(snap.pendingSecrets.length, 1);
  assert.equal(snap.runState, "waiting");

  // Stream live command output chunk -> updates toolActivities summary!
  ws.serverSend({
    type: "ThreadDelta",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: "-",
    binding_epoch: 0,
    payload: {
      version: ORCHESTRATION_V2_ENVELOPE_VERSION,
      type: "orchestration_v2_command_output",
      binding_id: "-",
      binding_epoch: 0,
      thread_id: "thr-wt-feature",
      item_id: "cmd-1",
      frame: { delta: "\n272 tests passed\n" },
    },
  });
  const cmdActivity = store.getSnapshot().toolActivities.find((t) => t.activityId === "cmd-1");
  assert.ok(cmdActivity?.summary?.includes("272 tests passed"));

  // Non-sequential thread projection event (+19 jump -> seq 119) updates message cleanly!
  ws.serverSend({
    type: "ThreadDelta",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: "-",
    binding_epoch: 0,
    payload: {
      version: ORCHESTRATION_V2_ENVELOPE_VERSION,
      type: "orchestration_v2_thread_item",
      binding_id: "-",
      binding_epoch: 0,
      thread_id: "thr-wt-feature",
      item: {
        kind: "event",
        sequence: 119,
        event: {
          type: "message.updated",
          threadId: "thr-wt-feature",
          occurredAt: "2026-12-02T12:02:10.000Z",
          payload: {
            id: "m-2",
            role: "assistant",
            text: "Running tests — all green!",
            streaming: false,
            createdAt: "2026-12-02T12:02:01.000Z",
          },
        },
      },
    },
  });
  assert.equal(store.getSnapshot().activeThreadSeq, 119);
  assert.equal(store.getSnapshot().items[1]!.text, "Running tests — all green!");

  // 4. Device-scoped E2EE respondSecretRequest seals with binding_id="-", binding_epoch=0 and unseals under real HostBroker!
  await store.respondSecretRequest("sec-1", { token: "super-secret-opt2b" });
  const secretCmd = sentCommands.at(-1)!;
  assert.equal(secretCmd.command_kind, "secretRequest.respond");
  assert.equal(secretCmd.binding_id, "-");
  assert.equal(secretCmd.binding_epoch, 0);
  const secretPayload = JSON.parse(secretCmd.canonical_payload_utf8) as {
    thread_id: string;
    request_id: string;
    sealed_box: SealedSecretBox;
  };
  assert.equal(secretPayload.thread_id, "thr-wt-feature");
  assert.ok(!secretCmd.canonical_payload_utf8.includes("super-secret-opt2b"));

  const unsealed = unsealSecretBox({
    brokerX25519PrivJwk: brokerHost.secretBoxPrivX25519Jwk,
    sealedBox: secretPayload.sealed_box,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    bindingId: "-",
    bindingEpoch: 0,
    requestId: "sec-1",
    keyId: controlKey.metadata.keyId,
  });
  assert.deepEqual(unsealed.values, { token: "super-secret-opt2b" });

  // AAD tamper check: transplanting a device-scoped sealed box into a binding-scoped context MUST fail!
  assert.throws(() =>
    unsealSecretBox({
      brokerX25519PrivJwk: brokerHost.secretBoxPrivX25519Jwk,
      sealedBox: secretPayload.sealed_box,
      deviceId: DEVICE_ID,
      deviceGeneration: 1,
      bindingId: BINDING_ID,
      bindingEpoch: 1,
      requestId: "sec-1",
      keyId: controlKey.metadata.keyId,
    }),
  );

  // 5. Switch to another thread -> emits unsubscribeThread(prev) + subscribeThread(next).
  await store.selectThread("thr-fork");
  const kindsAfterSwitch = sentCommands.slice(-2).map((c) => c.command_kind);
  assert.deepEqual(kindsAfterSwitch, [
    "orchestration.unsubscribeThread",
    "orchestration.subscribeThread",
  ]);

  // 6. launchThread & forkThread auto-select the returned thread ID.
  const launched = await store.launchThread({ projectId: "proj-cs", title: "Fresh" });
  assert.equal(launched.threadId, "thr-launched-new");
  assert.equal(store.getSnapshot().activeThreadId, "thr-launched-new");

  const forked = await store.forkThread({ title: "Fork 2" });
  assert.equal(forked.threadId, "thr-forked-new");
  assert.equal(store.getSnapshot().activeThreadId, "thr-forked-new");

  // 7. PinnedAccountContext staleness immediately tears down and refuses subsequent calls.
  invalidate();
  await assert.rejects(
    () => store.sendTurn("should fail"),
    (err: unknown) => err instanceof SessionClientError && err.code === "stale_context",
  );
  assert.equal(ws.readyState, 3);
  } finally {
    store.dispose();
  }
});

test("Web OwnerSessionRegistry & MobileAgentDmManager: lazy host shell lifecycle, switcher sorting, and strict teammate/unbound isolation", async () => {
  const { keyStore, device, binding } = await setupHostAndControlKey();
  const { pinned } = createMutablePinned();
  const { fetchFn } = createRelayAuthFetch();
  const openedSockets: FakeRelayWebSocket[] = [];
  const webSocketFactory = () => {
    const ws = new FakeRelayWebSocket();
    openedSockets.push(ws);
    const origSend = ws.send.bind(ws);
    ws.send = (data: string) => {
      origSend(data);
      const parsed = JSON.parse(data) as Record<string, unknown>;
      if (parsed.type === "auth") {
        queueMicrotask(() => {
          ws.serverSend({
            type: "auth_ok",
            protocol: "cs-relay-v1",
            role: "viewer",
            lane: "owner",
            expires_at_ms: Date.now() + 60_000,
            server_time_ms: Date.now(),
          });
        });
      }
    };
    return ws;
  };

  // --- Web OwnerSessionRegistry ---
  const registry = new OwnerSessionRegistry({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    workspaceId: WS_ID,
    pinned,
    getAccessToken: async () => "jwt",
    controlKeyStore: keyStore,
    fetchFn,
    webSocketFactory,
  });

  registry.syncDirectory({
    devices: [device],
    bindings: [binding],
    hostFingerprints: {},
  });
  // Zero eager sockets on syncDirectory!
  assert.equal(registry.getActiveSocketCount(), 0);
  assert.equal(registry.getActiveHostShellCount(), 0);
  assert.equal(openedSockets.length, 0);

  const shellStore = registry.acquireHostShell(DEVICE_ID);
  assert.ok(shellStore !== null);
  assert.equal(registry.getHostShellStore(DEVICE_ID), shellStore);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(registry.getActiveHostShellCount(), 1);
  assert.equal(openedSockets.length, 1);

  registry.releaseHostShell(DEVICE_ID);
  assert.equal(registry.getActiveHostShellCount(), 0);
  registry.dispose();
  assert.equal(registry.getHostShellStore(DEVICE_ID), null);

  // --- Presenter sorting & badges (Web + Mobile parity) ---
  const sampleThreads = [
    {
      threadId: "thr-worktree",
      projectId: "proj-cs",
      title: "Worktree",
      kind: "worktree" as const,
      runState: "working" as const,
      activeRunId: "r-1",
      branch: "feat/x",
      worktreePath: "/tmp/wt",
      parentThreadId: null,
      rootThreadId: "thr-worktree",
      hasPendingRequest: false,
      pinned: false,
      updatedAt: "2026-12-02T12:10:00.000Z",
      createdAt: "2026-12-02T12:00:00.000Z",
      isInbox: false,
      boundBindingId: null,
      boundPrincipalId: null,
      modelSelection: null,
    },
    {
      threadId: "thr-inbox",
      projectId: "proj-cs",
      title: "Inbox",
      kind: "inbox" as const,
      runState: "ready" as const,
      activeRunId: null,
      branch: null,
      worktreePath: null,
      parentThreadId: null,
      rootThreadId: "thr-inbox",
      hasPendingRequest: false,
      pinned: false,
      updatedAt: "2026-12-02T11:00:00.000Z",
      createdAt: "2026-12-02T11:00:00.000Z",
      isInbox: true,
      boundBindingId: BINDING_ID,
      boundPrincipalId: PRINCIPAL_OWNED,
      modelSelection: null,
    },
  ];
  assert.deepEqual(
    selectHostSwitcherThreads(sampleThreads, "thr-inbox").map((t) => t.threadId),
    ["thr-inbox", "thr-worktree"],
  );
  assert.deepEqual(
    selectMobileHostSwitcherThreads(sampleThreads, "thr-inbox").map((t) => t.threadId),
    ["thr-inbox", "thr-worktree"],
  );
  assert.equal(formatHostThreadKindBadge("worktree"), "Worktree");
  assert.equal(formatMobileHostThreadKindBadge("subagent"), "Subagent");

  // --- Mobile MobileAgentDmManager ---
  const mobileSocketsBefore = openedSockets.length;
  const resolver: MobileAgentBindingResolver = {
    async resolveForAgent(_pinned, principalId) {
      if (principalId === PRINCIPAL_OWNED) {
        return { binding, device };
      }
      return { binding: null, device: null };
    },
  };
  const manager = new MobileAgentDmManager({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    getPinnedContext: () => pinned,
    getAccessToken: async () => "jwt",
    controlKeyStore: keyStore,
    bindingResolver: resolver,
    fetchFn,
    webSocketFactory,
    autoReconnect: false,
  });

  const roster: AgentSeatRecord[] = [
    {
      principalId: PRINCIPAL_OWNED,
      name: "Owned Agent",
      ownerUserId: OWNER_ID,
      ownerName: "Owner",
      transport: "local",
      status: "online",
    },
    {
      principalId: PRINCIPAL_TEAMMATE,
      name: "Teammate Agent",
      ownerUserId: TEAMMATE_ID,
      ownerName: "Teammate",
      transport: "local",
      status: "online",
    },
  ];

  // Teammate agent DM MUST NOT create a hostShellStore or open any relay socket!
  const teammateConv: ConversationRecord = {
    conversationId: "conv-teammate",
    kind: "dm",
    title: "Teammate Agent",
    participantNames: ["Teammate Agent"],
    peerAgentId: PRINCIPAL_TEAMMATE,
    peerUserId: null,
    unreadCount: 0,
    lastActivityAt: "2026-12-02T12:00:00.000Z",
  };
  const teammateSession = await manager.openConversation(teammateConv, { roster, awaitConnect: false });
  assert.equal(teammateSession?.route.routeKind, "async_fallback");
  assert.equal(teammateSession?.hostShellStore, null);
  assert.equal(openedSockets.length, mobileSocketsBefore, "teammate DM opens 0 sockets");

  // Owned bound agent DM attaches a lazy hostShellStore (only the binding socket connects eagerly; hostShell stays idle until opened!).
  const ownedConv: ConversationRecord = {
    conversationId: "conv-owned",
    kind: "dm",
    title: "Owned Agent",
    participantNames: ["Owned Agent"],
    peerAgentId: PRINCIPAL_OWNED,
    peerUserId: null,
    unreadCount: 0,
    lastActivityAt: "2026-12-02T12:00:00.000Z",
  };
  const ownedSession = await manager.openConversation(ownedConv, { roster, awaitConnect: true });
  assert.ok(ownedSession?.hostShellStore !== null);
  assert.equal(ownedSession!.hostShellStore!.getRelayClient().getState(), "idle");
  assert.equal(openedSockets.length, mobileSocketsBefore + 1, "only binding socket opened initially");

  // On-demand hostShellStore.connect() opens the device-scoped socket cleanly.
  await ownedSession!.hostShellStore!.connect();
  assert.equal(openedSockets.length, mobileSocketsBefore + 2);

  // disposeAll() synchronously tears down both binding & hostShell stores.
  manager.disposeAll();
  assert.equal(manager.getHostShellStore(DEVICE_ID), null);
  assert.equal(ownedSession!.hostShellStore!.getRelayClient().getState(), "disposed");
});

test("AgentThreadStore: rich OrchestrationV2 file_change diff hunks, command_execution live streaming output, and PR snapshot state", async () => {
  const { keyStore, device, binding } = await setupHostAndControlKey();
  const { pinned } = createMutablePinned();

  const store = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding,
    device,
    getAccessToken: async () => "jwt",
    controlKeyStore: keyStore,
    autoReconnect: false,
  });

  store.applyOrchestrationV2ThreadFrame({
    version: ORCHESTRATION_V2_ENVELOPE_VERSION,
    type: "orchestration_v2_thread_item",
    binding_id: BINDING_ID,
    binding_epoch: 1,
    thread_id: "thr-inbox",
    item: {
      kind: "snapshot",
      snapshotSequence: 50,
      projection: {
        thread: {
          id: "thr-inbox",
          runtimeMode: "auto",
          modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
          pullRequests: [
            {
              repository: "yulanventures/commonswarm-app",
              number: 900,
              url: "https://github.com/yulanventures/commonswarm-app/pull/900",
              snapshot: { state: "closed" },
            },
          ],
        },
        runs: [{ id: "run-1", status: "running", createdAt: "2026-12-02T12:00:00.000Z" }],
        messages: [{ id: "msg-1", role: "assistant", text: "Patching", createdAt: "2026-12-02T12:00:00.000Z" }],
        turnItems: [
          {
            id: "cmd-inbox-1",
            type: "command_execution",
            status: "in_progress",
            input: "pnpm test",
            createdAt: "2026-12-02T12:00:01.000Z",
          },
          {
            id: "fc-inbox-1",
            type: "file_change",
            status: "completed",
            fileName: "src/index.ts",
            oldStr: "const a = 1;",
            newStr: "const a = 2;",
            createdAt: "2026-12-02T12:00:02.000Z",
          },
        ],
        runtimeRequests: [],
        subagents: [],
      },
    },
  });

  assert.equal(store.getSnapshot().activeThreadId, "thr-inbox");
  assert.equal(store.getSnapshot().diffHunks.length, 1);
  assert.equal(store.getSnapshot().diffHunks[0]!.filePath, "src/index.ts");
  assert.equal(store.getSnapshot().diffHunks[0]!.patch, "-const a = 1;\n+const a = 2;");
  assert.equal(store.getSnapshot().linkedPrs[0]!.state, "closed");

  store.applyOrchestrationV2CommandOutput({
    version: ORCHESTRATION_V2_ENVELOPE_VERSION,
    type: "orchestration_v2_command_output",
    binding_id: BINDING_ID,
    binding_epoch: 1,
    thread_id: "thr-inbox",
    item_id: "cmd-inbox-1",
    frame: { text: "PASS 42/42\n" },
  });
  const act = store.getSnapshot().toolActivities.find((t) => t.activityId === "cmd-inbox-1");
  assert.ok(act?.summary?.includes("PASS 42/42"));

  // Foreign thread_id frames on a seat binding with known inboxThreadId MUST be ignored.
  store.applyOrchestrationV2ThreadFrame({
    version: ORCHESTRATION_V2_ENVELOPE_VERSION,
    type: "orchestration_v2_thread_item",
    binding_id: BINDING_ID,
    binding_epoch: 1,
    thread_id: "thr-foreign",
    item: {
      kind: "snapshot",
      snapshotSequence: 999,
      projection: {
        thread: { id: "thr-foreign", runtimeMode: "auto" },
        messages: [{ id: "msg-foreign", role: "assistant", text: "Hijacked", createdAt: "2026-12-02T12:05:00.000Z" }],
      },
    },
  });
  store.applyOrchestrationV2CommandOutput({
    version: ORCHESTRATION_V2_ENVELOPE_VERSION,
    type: "orchestration_v2_command_output",
    binding_id: BINDING_ID,
    binding_epoch: 1,
    thread_id: "thr-foreign",
    item_id: "cmd-inbox-1",
    frame: { text: "HIJACKED_OUTPUT\n" },
  });
  assert.equal(store.getSnapshot().activeThreadId, "thr-inbox");
  assert.equal(store.getSnapshot().items.some((i) => i.itemId === "msg-foreign"), false);
  assert.equal(
    store.getSnapshot().toolActivities.find((t) => t.activityId === "cmd-inbox-1")?.summary?.includes("HIJACKED_OUTPUT"),
    false,
  );

  store.dispose();
});

async function connectLocalShell(
  t: TestContext,
  engineAdapter: EngineAdapter,
  options: {
    initialPolicy?: HostPolicy;
    bridgeAuthToken?: string;
    includeFixtureBinding?: boolean;
    providerOwner?: { embeddedWorkspace: string; ownerAuthToken: string };
    prepareProvider?: HostDeviceShellStoreOptions["prepareProvider"];
  },
) {
  const currentUid = process.getuid!();
  const tempDir = await mkdtemp(join(tmpdir(), "cs-opt2b-e2e-"));
  chmodSync(tempDir, 0o700);
  t.after(() => rm(tempDir, { recursive: true, force: true }));

  const stateDir = join(tempDir, "broker-state");
  mkdirSync(stateDir, { mode: 0o700 });
  const ownerSock = join(stateDir, "owner.sock");
  const bridgeSock = join(stateDir, "bridge.sock");

  const relayKey = generateRelayTicketSigningKey("kid-opt2b-e2e");
  const broker = new HostBroker({
    stateDir,
    ownerUserId: OWNER_ID,
    engineAdapter,
    initialPolicy: options.initialPolicy,
    embeddedWorkspace: options.providerOwner?.embeddedWorkspace,
    relayTicketVerifyJwks: { keys: [relayKey.publicJwk] },
  });
  t.after(() => broker.close());
  if (options.providerOwner) {
    persistTestHostEnrollment(stateDir, broker);
    broker.updateLocalPolicy(broker.getPolicy());
  }

  const localDeviceId = broker.identity.deviceId.toLowerCase();
  const keyId = "60000000-0000-4000-8000-000000000099";
  const keyPair = await generateOwnerControlKeyPair(keyId);
  const keyStore = new MemoryControlKeyStore();
  await keyStore.putControlKey(
    { origin: API_URL, userId: OWNER_ID },
    { metadata: keyPair.metadata, privateKey: keyPair.privateKey },
  );
  broker.approveControlKey({
    key_id: keyId,
    algorithm: "ecdsa-p256",
    public_key: keyPair.metadata.publicKeyP256,
    fingerprint_sha256: keyPair.metadata.fingerprintSha256,
    label: "Owner Local Key",
  });

  const ipcServer = new BrokerIpcServer({
    broker,
    bridgeSocketPath: bridgeSock,
    bridgeAuthToken: options.bridgeAuthToken,
    ownerSocketPath: ownerSock,
    ownerAuthToken: options.providerOwner?.ownerAuthToken,
    hardened: !options.bridgeAuthToken,
    expectedOwnerUid: currentUid,
    expectedBridgeUid: options.bridgeAuthToken ? currentUid : currentUid + 1,
    socketMode: options.bridgeAuthToken ? 0o600 : 0o660,
  });
  await ipcServer.start();
  t.after(() => ipcServer.close());

  const { pinned } = createMutablePinned(OWNER_ID, WS_ID);
  const listeners = new Set<(event: { sessionId: string; kind: string; [k: string]: unknown }) => void>();
  const transportMgr = new DesktopSessionTransportManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    localBrokerSocketPath: ownerSock,
    remoteWebSocketFactory: () => {
      throw new Error("Cloud Relay is offline");
    },
    onSessionEvent: (event) => {
      for (const listener of listeners) listener(event as unknown as { sessionId: string; kind: string });
    },
  });
  t.after(() => transportMgr.closeAll("test_done"));

  const wsFactory = createDesktopSessionWebSocketFactory(
    {
      openSessionSocket: async (input) => {
        try {
          const data = await transportMgr.openSession(pinned, {
            lane: input.lane,
            relayUrl: input.relayUrl,
            deviceId: input.deviceId,
            deviceGeneration: input.deviceGeneration,
            bindingId: input.bindingId,
            bindingEpoch: input.bindingEpoch,
            workspaceId: input.workspaceId,
          });
          return { ok: true, data };
        } catch (err) {
          return {
            ok: false,
            error: {
              code: (err as { code?: string })?.code ?? "open_failed",
              message: err instanceof Error ? err.message : String(err),
            },
          };
        }
      },
      sendSessionFrame: async (input) => {
        try {
          await transportMgr.sendSessionFrame(pinned, input.sessionId, input.frameJson);
          return { ok: true, data: { sent: true } };
        } catch (err) {
          return {
            ok: false,
            error: {
              code: (err as { code?: string })?.code ?? "send_failed",
              message: err instanceof Error ? err.message : String(err),
            },
          };
        }
      },
      closeSessionSocket: async (input) => {
        const closed = transportMgr.closeSession(input.sessionId, input.code, input.reason);
        return { ok: true, data: { closed } };
      },
      onSessionEvent: (listener) => {
        const wrapped = (ev: { sessionId: string; kind: string; [k: string]: unknown }) => {
          listener(ev as Parameters<typeof listener>[0]);
        };
        listeners.add(wrapped);
        return () => listeners.delete(wrapped);
      },
    },
    () => ({ loginId: pinned.loginId, workspaceId: WS_ID, viewGeneration: pinned.viewGeneration }),
  );

  const localDevice: HostDeviceDescriptor = {
    deviceId: localDeviceId,
    deviceGeneration: broker.identity.deviceGeneration,
    ownerUserId: OWNER_ID,
    label: "Local Mac",
    identityPubEd25519: broker.identity.identityPubEd25519,
    secretBoxPubX25519: broker.identity.secretBoxPubX25519,
    secretBoxPubSig: broker.identity.secretBoxPubSig,
    controlKeyEpoch: 1,
    lastSeenAt: "2026-12-02T12:10:00.000Z",
    revokedAt: null,
  };

  const shellStore = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    device: localDevice,
    prepareProvider: options.prepareProvider,
    seatBindings: options.includeFixtureBinding ? [{
      bindingId: BINDING_ID,
      bindingEpoch: 1,
      principalId: PRINCIPAL_OWNED,
      primaryWorkspaceId: WS_ID,
      ownerUserId: OWNER_ID,
      deviceId: localDeviceId,
      deviceGeneration: broker.identity.deviceGeneration,
      inboundPolicy: "owner_only",
      engineEnvId: "env-local",
      engineProjectId: "proj-cs",
      engineThreadId: "thr-inbox",
      inboxThreadId: "thr-inbox",
      wakeThreadMode: "inbox",
    }] : [],
    getAccessToken: async () => "user-jwt",
    controlKeyStore: keyStore,
    fetchFn: async () =>
      new Response(
        JSON.stringify({
          ticket: "local.device.ticket",
          role: "viewer",
          lane: "owner",
          device_id: localDeviceId,
          device_generation: broker.identity.deviceGeneration,
          binding_id: "-",
          binding_epoch: 0,
          control_key_epoch: 1,
          expires_at: "2026-12-02T12:15:00.000Z",
          ttl_seconds: 60,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    webSocketFactory: wsFactory,
    reauthIntervalMs: 0,
    autoReconnect: false,
  });
  t.after(() => shellStore.dispose());

  await shellStore.connect();

  const waitUntil = async (pred: () => boolean | Promise<boolean>, label: string) => {
    const deadline = Date.now() + 10_000;
    while (!(await pred())) {
      if (Date.now() > deadline) {
        throw new Error(`Timed out waiting for ${label}`);
      }
      await new Promise((r) => setTimeout(r, 15));
    }
  };

  return { shellStore, waitUntil, broker, relayKey, keyId, keyStore, keyPair, localDevice, pinned, wsFactory, ownerSock, bridgeSock };
}

test("paired owner config stream revalidates project roots and generation against the bundled engine", {
  skip: !process.env.CS_TEST_ENGINE_DIR && "Set CS_TEST_ENGINE_DIR to the pinned engine",
}, async t => {
  const { withBundledEngine } = await import("../../tests/support/bundled-engine.ts");
  const { projectServerConfig } = await import("../apps/web/src/settings/native/project-settings-session.ts");
  await withBundledEngine(process.env.CS_TEST_ENGINE_DIR!, async ({ adapter, projectId, workspaceRoot, settings, enableProvider }) => {
    const ownerAuthToken = randomUUID();
    const { broker, keyId, ownerSock, bridgeSock, waitUntil } = await connectLocalShell(t, adapter, {
      initialPolicy: { ...createDefaultHostPolicy(), allowed_workspace_roots: [workspaceRoot], allowed_providers: ["antigravity"] },
      includeFixtureBinding: false, providerOwner: { embeddedWorkspace: workspaceRoot, ownerAuthToken },
    });
    const target = { deviceId: broker.identity.deviceId, deviceGeneration: broker.identity.deviceGeneration, projectId,
      context: { workspaceId: WS_ID, loginId: "test-login", viewGeneration: 1 } };
    const request = { projectId, deviceId: target.deviceId, deviceGeneration: target.deviceGeneration, ownerUserId: OWNER_ID, keyId };
    const seen: Array<boolean | undefined> = [];
    let disconnected = false;
    const client = new BrokerIpcClient(ownerSock, {
      authField: "owner_auth_token", authToken: ownerAuthToken,
      onProjectProviders: snapshot => {
        const config = projectServerConfig(target, "Local host", snapshot);
        assert.deepEqual(config.providers.map(p => p.instanceId), ["antigravity"]);
        assert.equal(config.cwd, workspaceRoot);
        assert.equal(config.directEndpoints, undefined);
        assert.equal(config.secretReferences, undefined);
        seen.push(Object.values(config.settings.projectSettingsOverrides)[0]?.providerInstances?.antigravity?.enabled);
      },
      onDisconnect: () => { disconnected = true; },
    });
    try {
      const relayed = new BrokerIpcClient(bridgeSock);
      try {
        // Hardened peer UID enforcement can close the bridge before dispatch.
        await assert.rejects(async () => {
          await relayed.connect();
          await relayed.call("subscribe_project_providers", request);
        });
      } finally { relayed.close(); }
      const noBootToken = new BrokerIpcClient(ownerSock);
      try {
        await noBootToken.connect();
        await assert.rejects(noBootToken.call("subscribe_project_providers", request), /authorization/i);
      } finally { noBootToken.close(); }
      await client.connect();
      await assert.rejects(client.call("subscribe_project_providers", { ...request, ownerUserId: randomUUID() }), /authorization/i);
      await assert.rejects(client.call("subscribe_project_providers", { ...request, keyId: randomUUID() }), /authorization/i);
      await assert.rejects(client.call("subscribe_project_providers", { ...request, deviceGeneration: target.deviceGeneration + 1 }), /authorization/i);
      await client.call("subscribe_project_providers", request);
      await waitUntil(() => seen.length > 0, "initial native config");
      assert.equal(seen[0], undefined);
      await enableProvider("antigravity");
      await waitUntil(() => seen.includes(true), "live project override");
      broker.updateLocalPolicy({ ...broker.getPolicy(), allowed_workspace_roots: [broker.getPolicy().allowed_workspace_roots[0]! + "/other"] });
      const count = seen.length;
      await settings.call("server.updateSettings", { patch: { projectSettingsOverrides: { [projectId]: null } } });
      await waitUntil(() => disconnected, "withdrawn project authorization");
      assert.equal(seen.length, count);
    } finally {
      client.close();
    }
  });
});

test("native bound client reaches the pinned engine through owner IPC and the WebSocket relay", {
  skip: !process.env.CS_TEST_ENGINE_DIR && "set CS_TEST_ENGINE_DIR to a packaged engine directory",
  timeout: 120_000,
}, async (t) => {
  const { withBundledEngine } = await import("../../tests/support/bundled-engine.ts");
  const { exerciseBoundThread, verifyBoundThreadReconnect } = await import("../apps/web/test/bound-thread-client.ts");
  const { startRelayServer } = await import("../../services/host-relay/src/server.ts");
  const { RelayBridge } = await import("../../src/host/bridge/relay-bridge.ts");
  // Start the same FD 4 issuer as Desktop. It grants a provider session only
  // after the broker below has enrolled the device and committed the binding.
  const { DesktopHost } = await import("../apps/desktop/src/desktop-host.ts");
  const dataDir = await mkdtemp(join(tmpdir(), "cs-bound-desktop-"));
  const ownerAuthToken = randomUUID();
  let connectedHost: Awaited<ReturnType<typeof connectLocalShell>> | undefined;
  const desktop = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: `test.${Buffer.from(JSON.stringify({ role: "anon" })).toString("base64url")}.test` },
    dataDir, platform: "darwin",
    safeStorage: { isEncryptionAvailable: () => true, encryptString: value => Buffer.from(value), decryptString: value => value.toString() },
    openExternal: () => {}, getMainFrame: () => null, autoStartEmbeddedHost: false,
    embeddedHost: {
      get stateDir() { return connectedHost && dirname(connectedHost.ownerSock); },
      getStatus: () => connectedHost && ({ mode: "embedded", state: "running", ownerUserId: OWNER_ID,
        deviceId: connectedHost.broker.identity.deviceId, deviceGeneration: connectedHost.broker.identity.deviceGeneration }),
      getOwnerAuthToken: () => ownerAuthToken,
      getVerifiedOwnerSocketPath: () => connectedHost?.ownerSock ?? null,
      getBundledEngineManifest: () => null, stop: async () => {},
    } as unknown as import("../apps/desktop/src/embedded-host.ts").EmbeddedHostSupervisor,
  });
  t.after(async () => { await desktop.destroy(); await rm(dataDir, { recursive: true, force: true }); });
  await desktop.accounts.commitSignedInSession({ accessToken: randomUUID(), refreshToken: randomUUID(),
    expiresAt: Date.now() / 1000 + 3600, user: { id: OWNER_ID, email: null, displayName: "Owner" } });
  desktop.accounts.setActiveWorkspace(WS_ID);
  await withBundledEngine(process.env.CS_TEST_ENGINE_DIR!, async ({ adapter, projectId, workspaceRoot }) => {
    // Keep a real Codex CLI turn open on a loopback model endpoint while testing queue and interrupt.
    const { createServer } = await import("node:http");
    const { mkdir, writeFile } = await import("node:fs/promises");
    const { execFileSync } = await import("node:child_process");
    execFileSync("git", ["init", "-q", workspaceRoot]);
    execFileSync("git", ["-C", workspaceRoot, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
      "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "Initial checkpoint"]);
    let modelRequests = 0;
    let siblingReply: string | null = null;
    let richTurn: { file: string; step: number } | null = null;
    const model = createServer(async (req, res) => {
      if (req.method !== "POST" || req.url !== "/v1/responses") { res.writeHead(404).end(); return; }
      modelRequests++;
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      if (!richTurn && !siblingReply) { req.resume(); res.write(": waiting for interrupt\n\n"); return; }
      // Only the model output is scripted. Codex executes the tools in the disposable project.
      const step = richTurn ? richTurn.step++ : -1;
      const file = richTurn?.file;
      const callId = randomUUID();
      const item = step === 0
        ? { type: "function_call", id: "fc_" + callId, call_id: callId, name: "update_plan",
            arguments: JSON.stringify({ plan: [{ step: "Write session notes", status: "completed" },
              { step: "Verify the contents", status: "in_progress" }] }) }
        : step === 1
        ? { type: "custom_tool_call", id: "ct_" + callId, call_id: callId, name: "apply_patch",
            input: "*** Begin Patch\n*** Add File: " + file + "\n+# Session notes\n+Keep the thread and its changes together.\n*** End Patch" }
        : step === 2
          ? { type: "function_call", id: "fc_" + callId, call_id: callId, name: "exec_command",
              arguments: JSON.stringify({ cmd: "cat " + file }) }
          : { type: "message", id: "msg_" + callId, role: "assistant", status: "completed",
              content: [{ type: "output_text", text: siblingReply ?? "Added the session notes and verified their contents.", annotations: [] }] };
      const event = (type: string, data: Record<string, unknown>) =>
        res.write("data: " + JSON.stringify({ type, ...data }) + "\n\n");
      const response = { id: "resp_" + callId, object: "response", status: "completed", output: [item] };
      event("response.created", { response: { ...response, status: "in_progress", output: [] } });
      event("response.output_item.added", { output_index: 0, item });
      event("response.output_item.done", { output_index: 0, item });
      event("response.completed", { response });
      res.end();
    });
    await new Promise<void>(resolve => model.listen(0, "127.0.0.1", resolve));
    t.after(() => { model.closeAllConnections(); model.close(); });
    const address = model.address();
    assert.ok(address && typeof address === "object");
    const codexHome = join(workspaceRoot, "..", ".codex");
    await mkdir(codexHome, { recursive: true });
    await writeFile(join(codexHome, "config.toml"), [
      'model_provider = "loopback"', '[projects.' + JSON.stringify(workspaceRoot) + ']', 'trust_level = "trusted"', '[model_providers.loopback]', 'name = "Loopback test"',
      'base_url = "http://127.0.0.1:' + address.port + '/v1"', 'wire_api = "responses"', 'requires_openai_auth = false',
    ].join("\n"));
    const bridgeAuthToken = randomUUID();
    const host = await connectLocalShell(t, adapter, { bridgeAuthToken,
      providerOwner: { embeddedWorkspace: workspaceRoot, ownerAuthToken },
      initialPolicy: { ...createDefaultHostPolicy(), allowed_providers: ["codex", "claudeAgent"], allowed_workspace_roots: [workspaceRoot],
        max_runtime_mode: "full-access", allow_remote_launch: true } });
    connectedHost = host;
    const { broker, localDevice: device, pinned, keyStore, relayKey, keyId } = host;
    const remoteKeyId = randomUUID();
    const remoteKey = await generateOwnerControlKeyPair(remoteKeyId);
    broker.approveControlKey({ key_id: remoteKeyId, algorithm: "ecdsa-p256", public_key: remoteKey.metadata.publicKeyP256,
      fingerprint_sha256: remoteKey.metadata.fingerprintSha256, label: "Paired remote test client" });
    const { threadId } = await adapter.launchThread({ projectId, cwd: workspaceRoot, title: "Native thread",
      provider: "codex", runtimeMode: "full-access", workspaceStrategy: { type: "root" } });
    assert.equal(typeof threadId, "string");
    const binding: AgentThreadBindingDescriptor = { bindingId: randomUUID(), bindingEpoch: 1, ownerUserId: OWNER_ID,
      primaryWorkspaceId: WS_ID, principalId: randomUUID(), deviceId: device.deviceId, deviceGeneration: device.deviceGeneration,
      inboundPolicy: "owner_only", engineEnvId: "local", engineProjectId: projectId, engineThreadId: String(threadId),
      inboxThreadId: String(threadId), wakeThreadMode: "inbox" };
    await broker.addOrUpdateLocalBinding({ binding_id: binding.bindingId, binding_epoch: 1, principal_id: binding.principalId,
      workspace_id: WS_ID, engine_env_id: "local", engine_project_id: projectId, engine_thread_id: String(threadId),
      owner_launch_runtime_mode: "full-access", workspace_root: workspaceRoot, provider: "codex", inbound_policy: "owner_only" });
    const base = { iss: RELAY_TICKET_ISSUER, aud: RELAY_TICKET_AUDIENCE,
      device_id: device.deviceId, device_generation: device.deviceGeneration, control_key_epoch: 1 };
    const claims = () => ({ ...base, jti: randomUUID(), iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 60 });
    const relay = await startRelayServer({ env: { HOST: "127.0.0.1", PORT: "0",
      RELAY_TICKET_VERIFY_JWKS: JSON.stringify({ keys: [relayKey.publicJwk] }) }, writeLog() {} });
    const bridge = new RelayBridge({ broker: new BrokerIpcClient(host.bridgeSock, { authField: "bridge_auth_token", authToken: bridgeAuthToken }),
      relayUrl: relay.wsUrl, allowInsecureLocalhostWsForTests: true, reauthIntervalMs: 0,
      fetchProducerTicket: async () => signRelayTicketJwt({ ...claims(), role: "producer", owner_user_id: OWNER_ID,
        active_control_key_ids: [keyId, remoteKeyId], bindings: [{ binding_id: binding.bindingId, binding_epoch: 1, workspace_id: WS_ID,
          principal_id: binding.principalId, engine_thread_id_sha256: computeEngineThreadIdSha256("local", String(threadId)) }] }, relayKey) });
    try {
      await bridge.start();
      assert.equal(bridge.getStatus().state, "connected", bridge.getStatus().lastError ?? "relay disconnected");
      await keyStore.putControlKey({ origin: relay.baseUrl, userId: OWNER_ID }, { metadata: remoteKey.metadata, privateKey: remoteKey.privateKey });
      for (const lane of ["local", "relay"]) {
        const local = lane === "local";
        const store = new AgentThreadStore({ apiUrl: local ? API_URL : relay.baseUrl, anonKey: ANON_KEY, pinned, binding, device,
          negotiateNativeComposer: true,
          controlKeyStore: keyStore, autoReconnect: false, reauthIntervalMs: 0, getAccessToken: async () => "test",
          ...(local ? { webSocketFactory: host.wsFactory } : { relayUrl: relay.wsUrl, allowInsecureLoopbackForTests: true }),
          fetchFn: async () => {
            assert.equal(local, false, "local socket must connect without cloud auth");
            const viewer = { ...claims(), role: "viewer" as const, lane: "owner" as const, sub: OWNER_ID,
              binding_id: binding.bindingId, binding_epoch: 1 };
            return Response.json({ ...viewer, ticket: signRelayTicketJwt(viewer, relayKey),
              expires_at: new Date(viewer.exp * 1000).toISOString(), ttl_seconds: 60 });
          } });
        try {
          const connected = await store.connect();
          assert.equal(connected.lastError, null);
          await host.waitUntil(() => store.getSnapshot().mode === "live_owner", lane + " bound thread");
          const previousCount = modelRequests;
          await exerciseBoundThread(store, "Hi from " + lane, async () => {
            try { await host.waitUntil(() => modelRequests > previousCount, "local model request"); }
            catch (cause) {
              const snapshot = await adapter.getThreadProjection(String(threadId));
              throw new Error("Loopback model did not receive the turn: " + JSON.stringify(snapshot.runs), { cause });
            }
          });
          t.diagnostic(lane + " completed turn controls");
          await verifyBoundThreadReconnect(store, "Hi from " + lane);
          t.diagnostic(lane + " reconnected");
          if (process.env.CS_TEST_THREAD_SCREENSHOTS) {
            const { captureBoundComposer } = await import("./support/native-thread-renderer.ts");
            await captureBoundComposer(store, join(process.env.CS_TEST_THREAD_SCREENSHOTS, lane + ".png"),
              () => { richTurn = { file: "notes-" + lane + ".md", step: 0 }; }, "notes-" + lane + ".md");
            richTurn = null;
          }
          const { signOwnerCommandEnvelope } = await import("../packages/session-client/src/crypto.ts");
          const key = local ? host.keyPair : remoteKey;
          const target = { workspaceId: WS_ID, projectId, threadId };
          const read = async (nativeThread: typeof target, method = "commonswarm.getThreadConfig", bindingId = binding.bindingId) => {
            const now = Date.now();
            const envelope = await signOwnerCommandEnvelope({ device_id: device.deviceId, device_generation: device.deviceGeneration,
              binding_id: bindingId, binding_epoch: 1, key_id: key.metadata.keyId,
              client_seq: await keyStore.nextClientSeq({ origin: local ? API_URL : relay.baseUrl, userId: OWNER_ID }, device.deviceId, key.metadata.keyId),
              command_id: randomUUID(), command_kind: "orchestration.read", issued_at_ms: now, expires_at_ms: now + 30000,
              canonical_payload_utf8: JSON.stringify({ nativeThread, method, params: method === "orchestration.getTurnDiff" ? { threadId, fromTurnCount: 0, toTurnCount: 1 } : { threadId } }) }, key);
            if (bindingId !== binding.bindingId) return broker.handleRemoteOwnerCommand(envelope, {
              trustSource: local ? "local_owner_ipc" : "bridge",
            });
            return store.getRelayClient()!.sendOwnerCommand(envelope);
          };
          await assert.rejects(read({ ...target, workspaceId: randomUUID() }), /seat cannot open/);
          await assert.rejects(read({ ...target, projectId: randomUUID() }), /seat cannot open/);
          const previousPolicy = broker.getPolicy();
          await assert.rejects(read(target, "orchestration.getTurnDiff", randomUUID()), /binding|seat/i);
          const readItem = (itemId: string) => store.nativeThreadRequest("orchestration.getTurnItem", { threadId, itemId });
          await assert.rejects(readItem(randomUUID()), /unavailable on the bound thread/);
          const commandItem = store.getSnapshot().nativeProjection?.turnItems.find(item => item.type === "command_execution");
          if (process.env.CS_TEST_THREAD_SCREENSHOTS) {
            assert.ok(commandItem);
            const hydrated = await readItem(commandItem.id);
            assert.equal(hydrated.item.threadId, threadId);
            assert.match(hydrated.item.output, /Keep the thread and its changes together/);
            const original = adapter.getTurnItem.bind(adapter);
            const wrongOwner = t.mock.method(adapter, "getTurnItem", async (params: Record<string, unknown>) => {
              const detail = await original(params);
              return { item: { ...(detail.item as object), threadId: randomUUID() } };
            });
            try { await assert.rejects(readItem(commandItem.id), /unavailable on the bound thread/); }
            finally { wrongOwner.mock.restore(); }
            const getSnapshot = adapter.getThreadProjection.bind(adapter);
            let snapshotCount = 0;
            const removed = t.mock.method(adapter, "getThreadProjection", async (id: string) => {
              const snapshot = await getSnapshot(id);
              return ++snapshotCount === 1 ? snapshot : { ...snapshot, turnItems: [] };
            });
            try { await assert.rejects(readItem(commandItem.id), /unavailable on the bound thread/); }
            finally { removed.mock.restore(); }
            const withdraw = t.mock.method(adapter, "getTurnItem", async (params: Record<string, unknown>) => {
              const detail = await original(params);
              broker.updateLocalPolicy({ ...previousPolicy, allowed_workspace_roots: [codexHome] });
              return detail;
            });
            try { await assert.rejects(readItem(commandItem.id), /outside|escape|root/i); }
            finally { withdraw.mock.restore(); broker.updateLocalPolicy(previousPolicy); }
          }
          const readDiff = () => read(target, "orchestration.getTurnDiff");
          await assert.rejects(read({ ...target, threadId: randomUUID() }, "orchestration.getTurnDiff"), /seat cannot open/);
          const getProjection = adapter.getThreadProjection.bind(adapter);
          const outside = t.mock.method(adapter, "getThreadProjection", async (id: string) => {
            const snapshot = await getProjection(id);
            return { ...snapshot, checkpointScopes: [{ threadId: id, cwd: codexHome }] };
          });
          try { await assert.rejects(readDiff(), /outside|escape|root/i); }
          finally { outside.mock.restore(); }
          // Both checkouts have a regular .git file and a cwd inside the bound root.
          // Only one is registered to the authorized repository.
          if (local) {
            const managed = join(workspaceRoot, "managed");
            const foreign = join(workspaceRoot, "foreign");
            const externalRepo = join(codexHome, "other-repository");
            const git = (cwd: string, ...args: string[]) => execFileSync("git", ["-C", cwd, ...args], { stdio: "pipe" });
            git(codexHome, "init", "-q", externalRepo);
            git(externalRepo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
              "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "Initial checkpoint");
            git(workspaceRoot, "worktree", "add", "-q", "--detach", managed);
            git(externalRepo, "worktree", "add", "-q", "--detach", foreign);
            let scopeCwd = foreign;
            const scopes = t.mock.method(adapter, "getThreadProjection", async (id: string) => ({
              ...await getProjection(id), checkpointScopes: [{ threadId: id, cwd: scopeCwd }],
            }));
            let moveDuringRead = false;
            const displaced = join(workspaceRoot, "moved");
            const diffRead = t.mock.method(adapter, "getTurnDiff", async (params: Record<string, unknown>) => {
              if (moveDuringRead) {
                git(workspaceRoot, "worktree", "move", managed, displaced);
                git(workspaceRoot, "worktree", "add", "-q", "--detach", managed);
              }
              return { ...params, diff: "checkpoint contents" };
            });
            try {
              await assert.rejects(readDiff(), /checkpoint repository/i);
              assert.equal(diffRead.mock.callCount(), 0);
              broker.updateLocalPolicy({ ...previousPolicy, allowed_workspace_roots: [workspaceRoot, externalRepo] });
              try { await readDiff(); }
              finally { broker.updateLocalPolicy(previousPolicy); }
              assert.equal(diffRead.mock.callCount(), 1);
              scopeCwd = managed;
              await readDiff();
              assert.equal(diffRead.mock.callCount(), 2);
              moveDuringRead = true;
              await assert.rejects(readDiff(), /checkpoint repository/i);
              assert.equal(diffRead.mock.callCount(), 3);
            } finally {
              scopes.mock.restore();
              diffRead.mock.restore();
              git(workspaceRoot, "worktree", "remove", "--force", managed);
              if (moveDuringRead) git(workspaceRoot, "worktree", "remove", "--force", displaced);
              git(externalRepo, "worktree", "remove", "--force", foreign);
            }
          }
          // This policy fence also runs without renderer captures, when interrupted turns may have no checkpoints.
          const withdrawalScope = t.mock.method(adapter, "getThreadProjection", async (id: string) => ({
            ...await getProjection(id), checkpointScopes: [{ threadId: id, cwd: workspaceRoot }],
          }));
          const withdrawal = t.mock.method(adapter, "getTurnDiff", async (params: Record<string, unknown>) => {
            // Pause the engine response at the disclosure boundary. Earlier turns exercise the real read.
            await new Promise<void>(resolve => setImmediate(resolve));
            broker.updateLocalPolicy({ ...previousPolicy, allowed_workspace_roots: [codexHome] });
            return { ...params, diff: "must not reach the client" };
          });
          try {
            await assert.rejects(readDiff(), /outside|escape|root/i);
            assert.equal(withdrawal.mock.callCount(), 1);
          } finally {
            withdrawal.mock.restore();
            withdrawalScope.mock.restore();
            broker.updateLocalPolicy(previousPolicy);
          }
          broker.updateLocalPolicy({ ...previousPolicy, allowed_workspace_roots: [codexHome] });
          try {
            await assert.rejects(read(target), /outside|escape|root/i);
          } finally { broker.updateLocalPolicy(previousPolicy); }
        } finally { store.dispose(); }
      }
      const sibling = await host.shellStore.launchThread({ projectId, cwd: workspaceRoot, provider: "codex" });
      assert.ok(sibling.threadId && sibling.threadId !== threadId);
      const png = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aG9kAAAAASUVORK5CYII=", "base64");
      const upload = await host.shellStore.uploadImage(png, "sibling.png", sibling.threadId);
      for (const [text, attachments] of [["Image turn", [upload.uploadId]], ["Text turn", []]] as const) {
        siblingReply = "Completed " + text;
        const sent = await host.shellStore.sendTurn(text, { threadId: sibling.threadId, attachments });
        assert.equal(sent.ack?.ok, true);
        await host.waitUntil(() => host.shellStore.getSnapshot().items.some(item => item.text === siblingReply), siblingReply);
      }
      await host.waitUntil(async () => {
        const { runs } = await adapter.getThreadProjection(sibling.threadId);
        return Array.isArray(runs) && runs.length === 2 && runs.every(run => run.status === "completed");
      }, "both sibling runs to complete");
      const projection = await adapter.getThreadProjection(sibling.threadId);
      assert.deepEqual((projection.runs as { status: string }[]).map(run => run.status), ["completed", "completed"]);
      assert.deepEqual((projection.messages as { text: string; attachments?: unknown[] }[]).map(row =>
        [row.text, row.attachments?.length ?? 0]), [
        ["Image turn", 1], ["Completed Image turn", 0], ["Text turn", 0], ["Completed Text turn", 0],
      ]);
    } finally { await bridge.stop(); await relay.close(); }
  }, undefined, await desktop.ensureProviderMcpIssuanceBridge());
});

test("signed local launches and turns survive the bundled engine contract", {
  skip: !process.env.CS_TEST_ENGINE_DIR && "set CS_TEST_ENGINE_DIR to a packaged engine directory",
  timeout: 120_000,
}, async (t) => {
  const { withBundledEngine } = await import("../../tests/support/bundled-engine.ts");
  await withBundledEngine(process.env.CS_TEST_ENGINE_DIR!, async ({ adapter, projectId, workspaceRoot, enableProvider, transport }) => {
    const { shellStore, waitUntil, broker, relayKey, keyId } = await connectLocalShell(t, adapter, {
      initialPolicy: {
        ...createDefaultHostPolicy(),
        max_runtime_mode: "full-access",
        allowed_workspace_roots: [workspaceRoot],
        allowed_providers: ["codex", "antigravity"],
        allow_remote_launch: true,
      },
      prepareProvider: async (_deviceId, targetProjectId, provider) => {
        assert.equal(targetProjectId, projectId);
        await enableProvider(provider);
      },
    });
    await waitUntil(() => shellStore.getSnapshot().projects.some((p) => p.projectId === projectId), "engine project");
    const { openLocalProject } = await import("../../src/host/engine-adapter/local-project.ts");
    await transport.call("projects.mutate", { type: "project.update", projectId, commandId: randomUUID(), archived: true });
    await waitUntil(() => !shellStore.getSnapshot().projects.some(p => p.projectId === projectId), "closed folder to leave the picker");
    assert.equal((await openLocalProject(transport, workspaceRoot, () => {})).id, projectId);
    await waitUntil(() => shellStore.getSnapshot().projects.some(p => p.projectId === projectId), "reopened folder in the picker");
    const git = (cwd: string, ...args: string[]) => execFileSync("git", ["-C", cwd, ...args], { encoding: "utf8" }).trim();
    git(workspaceRoot, "init", "-b", "main");
    git(workspaceRoot, "-c", "commit.gpgsign=false", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
      "commit", "--allow-empty", "-m", "project");
    git(workspaceRoot, "switch", "-qc", "release");
    git(workspaceRoot, "-c", "commit.gpgsign=false", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
      "commit", "--allow-empty", "-m", "release base");
    const releaseCommit = git(workspaceRoot, "rev-parse", "HEAD");
    git(workspaceRoot, "switch", "-q", "main");
    const refs = await shellStore.listVcsRefs(workspaceRoot);
    assert.ok(refs.some(ref => ref.name === "main" && ref.isCurrent), JSON.stringify(refs));
    assert.ok(refs.some(ref => ref.name === "release"));
    for (const provider of ["codex", "antigravity"] as const) {
      const launch = await shellStore.launchThread({
        projectId, cwd: workspaceRoot, provider, model: "default", runtimeMode: "full-access",
        workspaceStrategy: { type: "worktree", branch: "agent/" + provider, baseRef: "release", startFromOrigin: false },
      });
      assert.ok(launch.threadId);
      assert.ok(launch.launchAuthToken);
      const bindingId = randomUUID();
      const principalId = randomUUID();
      const now = Math.floor(Date.now() / 1000);
      // The cloud half has separate edge wire tests. Use an isolated signing key for
      // its receipt so the real broker verifies the binding before the first turn.
      await broker.acceptProducerTicket(signRelayTicketJwt({
        iss: RELAY_TICKET_ISSUER, aud: RELAY_TICKET_AUDIENCE,
        role: "producer", lane: "owner", iat: now, exp: now + 60, jti: randomUUID(),
        owner_user_id: OWNER_ID, device_id: broker.identity.deviceId,
        device_generation: broker.identity.deviceGeneration, control_key_epoch: 1,
        active_control_key_ids: [keyId], bindings: [{
          binding_id: bindingId, binding_epoch: 1, workspace_id: WS_ID,
          principal_id: principalId, engine_thread_id_sha256: computeEngineThreadIdSha256("local", launch.threadId),
        }],
      }, relayKey));
      const binding = await shellStore.bindLaunchedThread({
        launchAuthToken: launch.launchAuthToken, bindingId, bindingEpoch: 1,
        workspaceId: WS_ID, principalId, engineEnvId: "local", engineProjectId: projectId,
        engineThreadId: launch.threadId, provider, workspaceRoot, inboundPolicy: "owner_only",
      });
      assert.equal(binding.ack.ok, true);
      const projection = await adapter.getThreadProjection(launch.threadId);
      const checkout = (projection.thread as { worktreePath: string }).worktreePath;
      assert.equal(git(checkout, "branch", "--show-current"), "agent/" + provider);
      assert.equal(git(checkout, "rev-parse", "HEAD"), releaseCommit);
      const result = await shellStore.sendTurn("Hi", { threadId: launch.threadId, runtimeMode: "full-access" });
      assert.equal(result.queuedOffline, false);
      assert.equal(result.ack?.ok, true);
      await waitUntil(() => shellStore.getSnapshot().items.some((m) => m.text === "Hi"), provider + " message projection");
      assert.equal(shellStore.getSnapshot().hostOnline, true);
      assert.equal(shellStore.getSnapshot().modelSelection?.runtimeMode, "full-access");
      assert.equal(shellStore.getSnapshot().modelSelection?.provider, provider);
    }
  });
});

test("End-to-end Option 2 witness: HostDeviceShellStore <-> real DesktopSessionTransportManager (local owner.sock UDS) <-> real BrokerIpcServer <-> real HostBroker 1:many switching", async (t) => {
  if (process.platform !== "darwin" && process.platform !== "linux") return;
  const engineCalls: Array<{ readonly method: string; readonly params: Record<string, unknown> }> = [];
  const streamHandlers = new Map<string, (raw: unknown) => void>();

  const mockEngineTransport: EngineTransport = {
    async call<TResult = unknown>(method: string, params: Record<string, unknown>): Promise<TResult> {
      engineCalls.push({ method, params });
      if (method === "orchestration.getThreadProjection") {
        const tid = String(params.threadId ?? "thr-sibling-wt");
        return {
          thread: {
            id: tid,
            projectId: "proj-cs",
            runtimeMode: "approval-required",
            interactionMode: "default",
            modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
          },
          runs: [],
          messages: [
            {
              id: `msg-init-${tid}`,
              role: "assistant",
              text: `Live projection for ${tid}`,
              createdAt: "2026-12-02T12:10:00.000Z",
            },
          ],
          turnItems: [
            {
              id: `fc-${tid}`,
              type: "file_change",
              status: "completed",
              fileName: "src/switcher.ts",
              diffStr: "@@ -1 +1 @@\n-old\n+new",
              createdAt: "2026-12-02T12:10:01.000Z",
            },
          ],
          runtimeRequests: [],
          subagents: [],
          providerSessions: [],
        } as TResult;
      }
      return { ok: true, method, commandId: params.commandId } as TResult;
    },
    async subscribe(method, params, handlers) {
      const key =
        method === "orchestration.subscribeShell"
          ? "__shell__"
          : String(params.threadId ?? "__unknown__");
      streamHandlers.set(key, handlers.onItem);
      if (key === "__shell__") {
        queueMicrotask(() => {
          handlers.onItem({
            kind: "snapshot",
            snapshot: {
              snapshotSequence: 42,
              projects: [
                {
                  id: "proj-cs",
                  title: "CommonSwarm",
                  workspaceRoot: "/tmp/cs",
                  defaultBranch: "main",
                  createdAt: "2026-12-02T10:00:00.000Z",
                  updatedAt: "2026-12-02T10:00:00.000Z",
                },
              ],
              threads: [
                makeShellThread({ id: "thr-inbox", title: "Lead Inbox" }),
                makeShellThread({
                  id: "thr-sibling-wt",
                  title: "Sibling Worktree",
                  branch: "feat/sibling",
                  worktreePath: "/tmp/wt-sibling",
                  status: "running",
                }),
              ],
              archivedThreads: [],
              updatedAt: "2026-12-02T12:10:00.000Z",
            },
          });
        });
      } else {
        queueMicrotask(() => {
          handlers.onItem({
            kind: "snapshot",
            snapshotSequence: 55,
            projection: {
              thread: {
                id: key,
                projectId: "proj-cs",
                runtimeMode: "approval-required",
                interactionMode: "default",
                modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
              },
              runs: [],
              messages: [
                {
                  id: `msg-stream-${key}`,
                  role: "assistant",
                  text: `Live projection for ${key}`,
                  createdAt: "2026-12-02T12:10:00.000Z",
                },
              ],
              turnItems: [
                {
                  id: `fc-${key}`,
                  type: "file_change",
                  status: "completed",
                  fileName: "src/switcher.ts",
                  diffStr: "@@ -1 +1 @@\n-old\n+new",
                  createdAt: "2026-12-02T12:10:01.000Z",
                },
              ],
              runtimeRequests: [],
              subagents: [],
              providerSessions: [],
            },
          });
        });
      }
      return async () => {
        if (streamHandlers.get(key) === handlers.onItem) {
          streamHandlers.delete(key);
        }
      };
    },
  };

  const { shellStore, waitUntil } = await connectLocalShell(t, new EngineAdapter({ transport: mockEngineTransport }), { includeFixtureBinding: true });

  // 1. Live shell snapshot arrives over real local owner.sock UDS!
  await waitUntil(
    () => shellStore.getSnapshot().hostOnline && shellStore.getSnapshot().threads.length === 2,
    "real Broker shell snapshot over owner.sock",
  );
  assert.equal(shellStore.getSnapshot().threads[0]!.threadId, "thr-inbox");
  assert.equal(shellStore.getSnapshot().threads[1]!.threadId, "thr-sibling-wt");
  assert.equal(shellStore.getSnapshot().threads[1]!.kind, "worktree");

  // 2. Switch to sibling worktree thread -> real signed orchestration.subscribeThread -> live projection + diff!
  await shellStore.selectThread("thr-sibling-wt");
  await waitUntil(
    () =>
      shellStore.getSnapshot().activeThreadId === "thr-sibling-wt" &&
      shellStore.getSnapshot().items.length === 1 &&
      shellStore.getSnapshot().diffHunks.length === 1,
    "real Broker thread projection over owner.sock",
  );
  assert.equal(shellStore.getSnapshot().items[0]!.text, "Live projection for thr-sibling-wt");
  assert.equal(shellStore.getSnapshot().diffHunks[0]!.filePath, "src/switcher.ts");

  // 3. Dispatch a real signed device-scoped turn to thr-sibling-wt -> verified by real HostBroker -> delivered to Engine!
  const turnRes = await shellStore.sendTurn("Ship Option 2 PR-Opt2-B!");
  assert.equal(turnRes.queuedOffline, false);
  assert.equal(turnRes.ack?.ok, true);
  assert.ok(
    engineCalls.some(
      (c) =>
        c.method === "orchestration.dispatchCommand" &&
        c.params.threadId === "thr-sibling-wt" &&
        c.params.text === "Ship Option 2 PR-Opt2-B!",
    ),
    "real HostBroker must verify device-scoped turn.start and dispatch to thr-sibling-wt on Engine",
  );
});

test("Composer draft & staged-image isolation across thread switches (Web, Desktop, and Mobile)", async () => {
  const { keyStore, device, binding } = await setupHostAndControlKey();
  const { pinned } = createMutablePinned();
  const { fetchFn } = createRelayAuthFetch();

  const sentBindingCommands: SignedOwnerCommandEnvelope[] = [];
  const sentDeviceCommands: SignedOwnerCommandEnvelope[] = [];
  const makeConnectedWs = (collector: SignedOwnerCommandEnvelope[]) => {
    const ws = new FakeRelayWebSocket();
    const origSend = ws.send.bind(ws);
    ws.send = (data: string) => {
      origSend(data);
      const parsed = JSON.parse(data) as Record<string, unknown>;
      if (parsed.type === "auth") {
        queueMicrotask(() => {
          ws.serverSend({
            type: "auth_ok",
            protocol: "cs-relay-v1",
            role: "viewer",
            lane: "owner",
            expires_at_ms: Date.now() + 60_000,
            server_time_ms: Date.now(),
          });
        });
      } else if (parsed.type === "hello") {
        const helloId = String(parsed.hello_id ?? "");
        const bId = String(parsed.binding_id ?? "-");
        const bEpoch = typeof parsed.binding_epoch === "number" ? parsed.binding_epoch : 0;
        queueMicrotask(() => {
          ws.serverSend({
            type: "hello_ack",
            lane: "owner",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: bId,
            binding_epoch: bEpoch,
            hello_id: helloId,
            payload: { hello_id: helloId, broker_time_ms: Date.now() },
          });
        });
      } else if (parsed.type === "OwnerCommand") {
        const env = parsed.payload as SignedOwnerCommandEnvelope;
        collector.push(env);
        queueMicrotask(() => {
          ws.serverSend({
            type: "CommandAck",
            lane: "owner",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: env.binding_id,
            binding_epoch: env.binding_epoch,
            payload: {
              ok: true,
              command_id: env.command_id,
              ack: { ok: true, command_id: env.command_id },
            },
          });
        });
      }
    };
    return ws;
  };

  const bindingStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding,
    device,
    getAccessToken: async () => "jwt",
    controlKeyStore: keyStore,
    fetchFn,
    webSocketFactory: () => makeConnectedWs(sentBindingCommands),
    reauthIntervalMs: 0,
    autoReconnect: false,
  });
  const hostShellStore = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    device,
    seatBindings: [binding],
    getAccessToken: async () => "jwt",
    controlKeyStore: keyStore,
    fetchFn,
    webSocketFactory: () => makeConnectedWs(sentDeviceCommands),
    reauthIntervalMs: 0,
    autoReconnect: false,
  });

  try {
    await bindingStore.connect();
    await hostShellStore.connect();
    await new Promise((r) => setTimeout(r, 25));

    // Helper mirroring Web AgentThreadView + AgentComposer and Mobile MobileAgentThreadView submission gating.
    let drafts = createEmptyHostComposerDraftMap<HostComposerStagedImage>();
    let selectedHostThreadId: string | null = null;
    const inboxThreadId = "thr-inbox";

    const currentDestKey = () =>
      resolveAgentComposerDestinationKey({
        bindingId: binding.bindingId,
        principalId: binding.principalId,
        deviceId: device.deviceId,
        inboxThreadId,
        selectedHostThreadId,
      });

    const attemptSubmitCurrentThread = async (): Promise<boolean> => {
      const submitDestKey = currentDestKey();
      const prepared = prepareScopedComposerSubmission(drafts, submitDestKey);
      if (!prepared) return false;
      const targetExternal =
        selectedHostThreadId !== null && selectedHostThreadId !== inboxThreadId
          ? selectedHostThreadId
          : null;
      if (targetExternal) {
        await hostShellStore.sendTurn(prepared.text, {
          threadId: targetExternal,
          ...(prepared.attachmentIds.length > 0 ? { attachments: prepared.attachmentIds } : {}),
        });
      } else {
        await bindingStore.sendTurn(prepared.text, {
          ...(prepared.attachmentIds.length > 0 ? { attachments: prepared.attachmentIds } : {}),
        });
      }
      drafts = clearScopedComposerDraft(drafts, submitDestKey);
      return true;
    };

    // 1. Start a draft + staged image in Inbox.
    const inboxDestKey = currentDestKey();
    assert.equal(
      resolveAgentComposerDestinationKey({
        bindingId: binding.bindingId,
        principalId: binding.principalId,
        deviceId: device.deviceId,
        inboxThreadId: null,
        selectedHostThreadId: null,
      }),
      inboxDestKey,
      "inbox destination key must remain stable when inboxThreadId hydrates from null",
    );
    drafts = setScopedComposerDraftText(drafts, inboxDestKey, "Sensitive inbox draft");
    drafts = appendScopedComposerStagedImage(drafts, inboxDestKey, {
      uploadId: "upload-inbox-1",
      name: "inbox-secret.png",
      mime: "image/png",
      totalBytes: 2048,
    });
    assert.equal(getScopedComposerDraft(drafts, inboxDestKey).text, "Sensitive inbox draft");
    assert.equal(getScopedComposerDraft(drafts, inboxDestKey).stagedImages.length, 1);

    // 2. Switch to sibling worktree thread -> composer MUST be empty and CANNOT send the old Inbox draft!
    selectedHostThreadId = "thr-wt-feature";
    await hostShellStore.selectThread("thr-wt-feature");
    const wtDestKey = currentDestKey();
    assert.notEqual(wtDestKey, inboxDestKey);
    assert.equal(getScopedComposerDraft(drafts, wtDestKey).text, "");
    assert.deepEqual(getScopedComposerDraft(drafts, wtDestKey).stagedImages, []);
    assert.equal(prepareScopedComposerSubmission(drafts, wtDestKey), null);

    const deviceTurnsBefore = sentDeviceCommands.filter((c) => c.command_kind === "turn.start").length;
    const sentOnSwitched = await attemptSubmitCurrentThread();
    assert.equal(sentOnSwitched, false, "switched thread must refuse to submit empty draft");
    assert.equal(
      sentDeviceCommands.filter((c) => c.command_kind === "turn.start").length,
      deviceTurnsBefore,
      "switching threads must never transmit the previous thread's draft or staged image",
    );
    assert.equal(sentBindingCommands.length, 0);

    // 3. Late-resolving image upload started on Inbox stages strictly on Inbox, never on the active worktree thread!
    drafts = appendScopedComposerStagedImage(drafts, inboxDestKey, {
      uploadId: "upload-inbox-late",
      name: "late.png",
      mime: "image/png",
      totalBytes: 512,
    });
    assert.deepEqual(getScopedComposerDraft(drafts, wtDestKey).stagedImages, []);
    assert.equal(getScopedComposerDraft(drafts, inboxDestKey).stagedImages.length, 2);

    // 4. Draft on worktree A, then switch to worktree B / newly launched thread -> B cannot send A's draft!
    drafts = setScopedComposerDraftText(drafts, wtDestKey, "Worktree A draft");
    selectedHostThreadId = "mcp:thr-launched:with:colons";
    await hostShellStore.selectThread(selectedHostThreadId);
    const launchedDestKey = currentDestKey();
    assert.notEqual(launchedDestKey, wtDestKey);
    assert.notEqual(launchedDestKey, inboxDestKey);
    assert.equal(getScopedComposerDraft(drafts, launchedDestKey).text, "");
    assert.equal(await attemptSubmitCurrentThread(), false);
    assert.equal(sentDeviceCommands.filter((c) => c.command_kind === "turn.start").length, deviceTurnsBefore);

    // 5. Type and send on the newly launched thread -> sends ONLY the new thread's text to its own thread_id!
    drafts = setScopedComposerDraftText(drafts, launchedDestKey, "Fresh thread prompt");
    assert.equal(await attemptSubmitCurrentThread(), true);
    const turnCmds = sentDeviceCommands.filter((c) => c.command_kind === "turn.start");
    assert.equal(turnCmds.length, deviceTurnsBefore + 1);
    const launchedPayload = JSON.parse(turnCmds.at(-1)!.canonical_payload_utf8) as Record<string, unknown>;
    assert.equal(launchedPayload.thread_id, "mcp:thr-launched:with:colons");
    assert.equal(launchedPayload.text, "Fresh thread prompt");
    assert.equal(launchedPayload.attachments, undefined);
    // Clearing launchedDestKey leaves Inbox and Worktree A drafts intact for their own threads.
    assert.equal(getScopedComposerDraft(drafts, launchedDestKey).text, "");
    assert.equal(getScopedComposerDraft(drafts, wtDestKey).text, "Worktree A draft");
    assert.equal(getScopedComposerDraft(drafts, inboxDestKey).text, "Sensitive inbox draft");

    // 6. Switch back to Inbox (selecting inboxThreadId clears external selection) -> Inbox draft sends ONLY to Inbox!
    selectedHostThreadId = null;
    assert.equal(currentDestKey(), inboxDestKey);
    drafts = removeScopedComposerStagedImage(drafts, inboxDestKey, "upload-inbox-late");
    assert.equal(await attemptSubmitCurrentThread(), true);
    assert.equal(sentBindingCommands.length, 1);
    const inboxPayload = JSON.parse(sentBindingCommands[0]!.canonical_payload_utf8) as Record<string, unknown>;
    assert.equal(inboxPayload.text, "Sensitive inbox draft");
    assert.deepEqual(inboxPayload.attachments, ["upload-inbox-1"]);
    assert.equal(getScopedComposerDraft(drafts, inboxDestKey).text, "");
    assert.deepEqual(getScopedComposerDraft(drafts, inboxDestKey).stagedImages, []);

    // 7. Mobile destination key isolation (inbox conversation <-> external host thread <-> different conversation) & prototype safety.
    const mobileInboxA = resolveAgentComposerDestinationKey({
      conversationId: "conv-agent-a",
      bindingId: binding.bindingId,
      deviceId: device.deviceId,
      inboxThreadId: "thr-inbox",
      selectedHostThreadId: null,
    });
    const mobileHostWt = resolveAgentComposerDestinationKey({
      conversationId: "conv-agent-a",
      bindingId: binding.bindingId,
      deviceId: device.deviceId,
      inboxThreadId: "thr-inbox",
      selectedHostThreadId: "thr-wt-feature",
    });
    const mobileInboxB = resolveAgentComposerDestinationKey({
      conversationId: "conv-agent-b",
      bindingId: null,
      deviceId: null,
      inboxThreadId: null,
      selectedHostThreadId: null,
    });
    assert.notEqual(mobileInboxA, mobileHostWt);
    assert.notEqual(mobileInboxA, mobileInboxB);
    let mobileDrafts = createEmptyHostComposerDraftMap();
    mobileDrafts = setScopedComposerDraftText(mobileDrafts, mobileInboxA, "Mobile inbox draft");
    assert.equal(getScopedComposerDraft(mobileDrafts, mobileHostWt).text, "");
    assert.equal(prepareScopedComposerSubmission(mobileDrafts, mobileHostWt), null);
    assert.equal(getScopedComposerDraft(mobileDrafts, "__proto__").text, "");
    assert.equal(getScopedComposerDraft(mobileDrafts, "constructor").text, "");

    // 8. Verify Web/Desktop & Mobile component source wiring enforces destination scoping & keying.
    const shellRoot = resolve(import.meta.dirname, "..");
    const webThreadSrc = readFileSync(join(shellRoot, "apps/web/src/agent-dm/AgentThreadView.tsx"), "utf8");
    const webComposerSrc = readFileSync(join(shellRoot, "apps/web/src/agent-dm/AgentComposer.tsx"), "utf8");
    const mobileThreadSrc = readFileSync(join(shellRoot, "apps/mobile/src/MobileAgentThreadView.tsx"), "utf8");
    const mobileComposerSrc = readFileSync(
      join(shellRoot, "apps/mobile/src/components/agent/AgentComposer.tsx"),
      "utf8",
    );

    assert.match(webThreadSrc, /resolveAgentComposerDestinationKey/);
    assert.match(webThreadSrc, /<AgentComposer[\s\S]*key=\{composerDestinationKey\}[\s\S]*destinationKey=\{composerDestinationKey\}/);
    assert.match(webThreadSrc, /setScopedDrafts\(createEmptyHostComposerDraftMap\(\)\)/);
    assert.match(webComposerSrc, /uploadDestKey = activeDestKeyRef\.current/);
    assert.match(webComposerSrc, /submitDestKey = activeDestKeyRef\.current/);
    assert.match(mobileThreadSrc, /resolveAgentComposerDestinationKey/);
    assert.match(mobileThreadSrc, /<AgentComposer[\s\S]*destinationKey=\{composerDestinationKey\}/);
    assert.match(mobileComposerSrc, /<TextInput[\s\S]*key=\{destinationKey\}/);
    assert.match(mobileThreadSrc, /reconcileContextFencedDrafts\(/);
    assert.match(mobileThreadSrc, /prepareScopedComposerSubmission\(alignedDrafts, submitDestKey\)/);
    assert.equal(
      mobileThreadSrc.includes("setComposerText("),
      false,
      "MobileAgentThreadView must not keep unscoped composerText state across thread switches",
    );
  } finally {
    bindingStore.dispose();
    hostShellStore.dispose();
  }
});

test("Delayed subscription ack during launchThread(): zero render/action mismatch and all actions disabled while transitioning (Web, Desktop, and Mobile)", async () => {
  const { keyStore, device, binding } = await setupHostAndControlKey();
  const { pinned } = createMutablePinned();
  const { fetchFn } = createRelayAuthFetch();

  const sentCommands: SignedOwnerCommandEnvelope[] = [];
  let releaseDelayedSubscribeAck: (() => void) | null = null;
  let delayedSubscribeSawCommandResolve!: () => void;
  const delayedSubscribeSawCommand = new Promise<void>((r) => {
    delayedSubscribeSawCommandResolve = r;
  });

  let ws!: FakeRelayWebSocket;
  const store = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    device,
    seatBindings: [binding],
    getAccessToken: async () => "jwt",
    controlKeyStore: keyStore,
    fetchFn,
    reauthIntervalMs: 0,
    autoReconnect: false,
    webSocketFactory: () => {
      ws = new FakeRelayWebSocket();
      const origSend = ws.send.bind(ws);
      ws.send = (data: string) => {
        origSend(data);
        const parsed = JSON.parse(data) as Record<string, unknown>;
        if (parsed.type === "auth") {
          queueMicrotask(() => {
            ws.serverSend({
              type: "auth_ok",
              protocol: "cs-relay-v1",
              role: "viewer",
              lane: "owner",
              expires_at_ms: Date.now() + 60_000,
              server_time_ms: Date.now(),
            });
          });
        } else if (parsed.type === "hello") {
          const helloId = String(parsed.hello_id ?? "");
          queueMicrotask(() => {
            ws.serverSend({
              type: "hello_ack",
              lane: "owner",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: "-",
              binding_epoch: 0,
              hello_id: helloId,
              payload: { hello_id: helloId, broker_time_ms: Date.now() },
            });
          });
        } else if (parsed.type === "OwnerCommand") {
          const env = parsed.payload as SignedOwnerCommandEnvelope;
          sentCommands.push(env);
          const payload = JSON.parse(env.canonical_payload_utf8) as Record<string, unknown>;
          const sendAck = () => {
            ws.serverSend({
              type: "CommandAck",
              lane: "owner",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: "-",
              binding_epoch: 0,
              payload: {
                ok: true,
                command_id: env.command_id,
                ack:
                  env.command_kind === "thread.launch"
                    ? { ok: true, command_id: env.command_id, threadId: "thr-launched-delayed" }
                    : { ok: true, command_id: env.command_id },
              },
            });
          };
          // Hold the subscribeThread ack for the newly launched thread to exercise the transition gap.
          if (
            env.command_kind === "orchestration.subscribeThread" &&
            payload.thread_id === "thr-launched-delayed"
          ) {
            releaseDelayedSubscribeAck = sendAck;
            delayedSubscribeSawCommandResolve();
            return;
          }
          queueMicrotask(sendAck);
        }
      };
      return ws;
    },
  });

  try {
    await store.connect();
    await new Promise((r) => setTimeout(r, 25));

    // 1. Select thread A and hydrate its live projection.
    let selectedHostThreadId = "thr-prev-a";
    await store.selectThread(selectedHostThreadId);
    ws.serverSend({
      type: "ThreadSnapshot",
      lane: "owner",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: "-",
      binding_epoch: 0,
      payload: {
        version: ORCHESTRATION_V2_ENVELOPE_VERSION,
        type: "orchestration_v2_thread_item",
        binding_id: "-",
        binding_epoch: 0,
        thread_id: "thr-prev-a",
        item: {
          kind: "snapshot",
          snapshotSequence: 10,
          projection: {
            thread: { id: "thr-prev-a", runtimeMode: "approval-required" },
            messages: [
              { id: "msg-a", role: "assistant", text: "Thread A content", createdAt: "2026-12-02T12:00:00.000Z" },
            ],
            runtimeRequests: [],
            turnItems: [],
            runs: [],
            subagents: [],
          },
        },
      },
    });
    assert.equal(isHostThreadDestinationAligned(store.getSnapshot(), selectedHostThreadId), true);
    const alignedViewBefore = store.toAgentThreadStateView(binding, selectedHostThreadId);
    assert.equal(alignedViewBefore.mode, "live_owner");
    assert.equal(alignedViewBefore.items[0]!.text, "Thread A content");

    // 2. Call launchThread() (default autoSelect: true), whose subscribeThread ack is delayed!
    const launchPromise = store.launchThread({ projectId: "proj-cs", title: "Delayed Launch" });
    await delayedSubscribeSawCommand;

    // Even if the broker pushes a snapshot for the newly launched thread BEFORE launchThread() resolves:
    ws.serverSend({
      type: "ThreadSnapshot",
      lane: "owner",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: "-",
      binding_epoch: 0,
      payload: {
        version: ORCHESTRATION_V2_ENVELOPE_VERSION,
        type: "orchestration_v2_thread_item",
        binding_id: "-",
        binding_epoch: 0,
        thread_id: "thr-launched-delayed",
        item: {
          kind: "snapshot",
          snapshotSequence: 20,
          projection: {
            thread: { id: "thr-launched-delayed", runtimeMode: "approval-required" },
            messages: [
              {
                id: "msg-new",
                role: "assistant",
                text: "Newly launched thread content",
                createdAt: "2026-12-02T12:01:00.000Z",
              },
            ],
            runtimeRequests: [
              {
                id: "apr-new-1",
                kind: "approval",
                status: "pending",
                description: "Run command on new thread",
                createdAt: "2026-12-02T12:01:01.000Z",
              },
              {
                id: "ask-new-1",
                kind: "user_input",
                status: "pending",
                prompt: "Confirm new thread?",
                createdAt: "2026-12-02T12:01:02.000Z",
              },
            ],
            turnItems: [
              {
                id: "sec-new-1",
                type: "secret_request",
                status: "pending",
                label: "New Thread Secret",
                reason: "Secret for newly launched thread",
                delivery: "secretRef",
                fields: [{ name: "token", label: "Token", secret: true }],
                createdAt: "2026-12-02T12:01:03.000Z",
              },
            ],
            runs: [],
            subagents: [],
          },
        },
      },
    });

    // 3. During this gap, store.activeThreadId is "thr-launched-delayed" while the view's
    //    selectedHostThreadId is still "thr-prev-a"!
    assert.equal(store.getSnapshot().activeThreadId, "thr-launched-delayed");
    assert.equal(isHostThreadDestinationAligned(store.getSnapshot(), selectedHostThreadId), false);

    // View MUST NOT display the new thread's items or pending prompts, and MUST disable live actions!
    const gapView = store.toAgentThreadStateView(binding, selectedHostThreadId);
    assert.equal(gapView.mode, "connecting");
    assert.equal(gapView.hostOnline, false);
    assert.equal(gapView.activeThreadId, "thr-prev-a");
    assert.equal(gapView.items.length, 0, "must never display newly launched thread content under previous selection");
    assert.equal(gapView.pendingApprovals.length, 0, "must never display newly launched thread approvals under previous selection");
    assert.equal(gapView.pendingUserInputs.length, 0);
    assert.equal(gapView.pendingSecrets.length, 0);
    assert.equal(canSendLiveOwnerAction(gapView), false, "live actions must be disabled during launch mismatch gap");

    // Guarded send/prompt dispatch MUST send zero commands during the gap!
    const commandsBeforeGapAttempts = sentCommands.length;
    const trySendWhileSelected = async (text: string) => {
      if (!isHostThreadDestinationAligned(store.getSnapshot(), selectedHostThreadId)) return false;
      await store.sendTurn(text, { threadId: selectedHostThreadId });
      return true;
    };
    const tryApproveWhileSelected = async (requestId: string) => {
      if (!isHostThreadDestinationAligned(store.getSnapshot(), selectedHostThreadId)) return false;
      await store.respondApproval(requestId, "approve", selectedHostThreadId);
      return true;
    };
    assert.equal(await trySendWhileSelected("Should be blocked"), false);
    assert.equal(await tryApproveWhileSelected("apr-new-1"), false);
    assert.equal(sentCommands.length, commandsBeforeGapAttempts, "zero commands may dispatch while destination mismatches active projection");

    // 4. Release the delayed subscribeThread ack, await launchThread(), and update selectedHostThreadId.
    assert.ok(releaseDelayedSubscribeAck !== null);
    releaseDelayedSubscribeAck!();
    const launched = await launchPromise;
    assert.equal(launched.threadId, "thr-launched-delayed");
    selectedHostThreadId = launched.threadId!;

    // Now view selection and active projection align -> new thread renders and actions route exclusively to it!
    assert.equal(isHostThreadDestinationAligned(store.getSnapshot(), selectedHostThreadId), true);
    const alignedAfter = store.toAgentThreadStateView(binding, selectedHostThreadId);
    assert.equal(alignedAfter.mode, "live_owner");
    assert.equal(alignedAfter.items[0]!.text, "Newly launched thread content");
    assert.equal(alignedAfter.pendingApprovals[0]!.requestId, "apr-new-1");
    assert.equal(alignedAfter.pendingUserInputs[0]!.requestId, "ask-new-1");
    assert.equal(alignedAfter.pendingSecrets[0]!.requestId, "sec-new-1");
    assert.equal(canSendLiveOwnerAction(alignedAfter), true);

    assert.equal(await trySendWhileSelected("Aligned message"), true);
    assert.equal(await tryApproveWhileSelected("apr-new-1"), true);
    const turnPayload = JSON.parse(sentCommands.at(-2)!.canonical_payload_utf8) as Record<string, unknown>;
    const approvalPayload = JSON.parse(sentCommands.at(-1)!.canonical_payload_utf8) as Record<string, unknown>;
    assert.equal(turnPayload.thread_id, "thr-launched-delayed");
    assert.equal(approvalPayload.thread_id, "thr-launched-delayed");
    assert.equal(approvalPayload.request_id, "apr-new-1");

    // 5. Verify Web & Mobile component wiring enforces alignment + autoSelect: false on launch.
    const shellRoot = resolve(import.meta.dirname, "..");
    const webThreadSrc = readFileSync(join(shellRoot, "apps/web/src/agent-dm/AgentThreadView.tsx"), "utf8");
    const mobileThreadSrc = readFileSync(join(shellRoot, "apps/mobile/src/MobileAgentThreadView.tsx"), "utf8");
    assert.match(webThreadSrc, /toAgentThreadStateView\(bindingState\.binding,\s*externalTargetThreadId\)/);
    assert.match(webThreadSrc, /isHostThreadDestinationAligned\(hostShellState,\s*externalTargetThreadId\)/);
    assert.match(webThreadSrc, /autoSelect:\s*false/);
    assert.match(mobileThreadSrc, /toAgentThreadStateView\(bindingState\.binding,\s*externalTargetThreadId\)/);
    assert.match(mobileThreadSrc, /isHostThreadDestinationAligned\(hostShellState,\s*externalTargetThreadId\)/);
    assert.match(mobileThreadSrc, /autoSelect:\s*false/);
  } finally {
    store.dispose();
  }
});

/* ---------------- Test 7: Upstream 18757dfd wire parity (secrets, multi-question ask_question, replace output, launch cwd/strategy, fork) ---------------- */

async function waitForCondition(predicate: () => boolean, timeoutMs = 4_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.ok(predicate(), "Timed out waiting for condition");
}

test("PR-Opt2-C: upstream 18757dfd secret_request status='waiting', multi-question ask_question IDs, replace command output, launch cwd/workspace_strategy, and fork targetThreadId/sourcePoint", async () => {
  const { pinned } = createMutablePinned(OWNER_ID, WS_ID);
  const { keyStore, device, binding } = await setupHostAndControlKey();
  const { fetchFn } = createRelayAuthFetch();
  const sentCommands: SignedOwnerCommandEnvelope[] = [];
  let ws!: FakeRelayWebSocket;

  const store = new HostDeviceShellStore({
    prepareProvider: async (_deviceId, _projectId, provider) => {
      if (provider === "muse") throw new Error("Provider setup failed.");
    },
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    device,
    seatBindings: [binding],
    getAccessToken: async () => "jwt-owner-token",
    controlKeyStore: keyStore,
    fetchFn,
    webSocketFactory: () => {
      ws = new FakeRelayWebSocket(true);
      const origSend = ws.send.bind(ws);
      ws.send = (raw: string) => {
        origSend(raw);
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          queueMicrotask(() => {
            ws.serverSend({ type: "auth_ok", protocol: "cs-relay-v1", role: "viewer", lane: "owner", expires_at_ms: Date.now() + 60_000, server_time_ms: Date.now() });
          });
          return;
        }
        if (msg.type === "hello") {
          const helloId = (msg.payload as Record<string, unknown>)?.hello_id;
          queueMicrotask(() => {
            ws.serverSend({
              type: "hello_ack",
              lane: "owner",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: "-",
              binding_epoch: 0,
              payload: { binding_id: "-", binding_epoch: 0, engine_seq: 1, broker_time_ms: Date.now(), hello_id: helloId },
            });
            ws.serverSend({
              type: "ThreadSnapshot",
              lane: "owner",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: "-",
              binding_epoch: 0,
              payload: {
                version: ORCHESTRATION_V2_ENVELOPE_VERSION,
                type: "orchestration_v2_shell_item",
                binding_id: "-",
                binding_epoch: 0,
                item: {
                  kind: "snapshot",
                  snapshot: {
                    schemaVersion: 1,
                    snapshotSequence: 10,
                    projects: [{ id: "proj-main", title: "App", workspaceRoot: "/workspace/app" }],
                    threads: [
                      makeShellThread({
                        id: "thr-inbox-1",
                        projectId: "proj-main",
                        title: "Inbox",
                        status: "ready",
                        modelSelection: { instanceId: "codex", model: "gpt-6.2" },
                        runtimeMode: "auto-accept-edits",
                      }),
                    ],
                    archivedThreads: [],
                    updatedAt: "2026-12-03T00:00:00.000Z",
                  },
                },
              },
            });
          });
          return;
        }
        if (msg.type === "OwnerCommand") {
          const env = msg.payload as SignedOwnerCommandEnvelope;
          sentCommands.push(env);
          queueMicrotask(() => {
            if (env.command_kind === "thread.launch") {
              ws.serverSend({
                type: "CommandAck",
                lane: "owner",
                device_id: DEVICE_ID,
                device_generation: 1,
                binding_id: "-",
                binding_epoch: 0,
                payload: { ok: true, command_id: env.command_id, ack: { ok: true, thread_id: "thr-launched-1" } },
              });
              return;
            }
            if (env.command_kind === "orchestration.dispatchCommand") {
              // Upstream OrchestrationV2DispatchCommandResult returns ONLY { sequence }.
              ws.serverSend({
                type: "CommandAck",
                lane: "owner",
                device_id: DEVICE_ID,
                device_generation: 1,
                binding_id: "-",
                binding_epoch: 0,
                payload: { ok: true, command_id: env.command_id, ack: { ok: true, engine: { sequence: 99 } } },
              });
              return;
            }
            ws.serverSend({
              type: "CommandAck",
              lane: "owner",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: "-",
              binding_epoch: 0,
              payload: { ok: true, command_id: env.command_id, ack: { ok: true } },
            });
          });
        }
      };
      return ws;
    },
  });

  try {
    await store.connect();
    await store.selectThread("thr-inbox-1");

    // 1. Real upstream 18757dfd secret_request (status: "waiting", secretStatus: "pending") +
    //    multi-question user_input_request paired with a pending runtimeRequest of the same ID.
    ws.serverSend({
      type: "ThreadSnapshot",
      lane: "owner",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: "-",
      binding_epoch: 0,
      payload: {
        version: ORCHESTRATION_V2_ENVELOPE_VERSION,
        type: "orchestration_v2_thread_item",
        binding_id: "-",
        binding_epoch: 0,
        thread_id: "thr-inbox-1",
        item: {
          kind: "snapshot",
          snapshotSequence: 20,
          projection: {
            thread: {
              id: "thr-inbox-1",
              projectId: "proj-main",
              modelSelection: { instanceId: "codex", model: "gpt-6.2" },
              runtimeMode: "auto-accept-edits",
            },
            messages: [],
            runs: [{ id: "run-1", status: "waiting" }],
            runtimeRequests: [
              { id: "req-ask-multi", kind: "user_input", status: "pending", createdAt: "2026-12-03T00:00:00.000Z" },
              { id: "req-apr-1", kind: "command", status: "pending", createdAt: "2026-12-03T00:00:01.000Z" },
            ],
            turnItems: [
              {
                id: "ti-secret-1",
                type: "secret_request",
                status: "waiting",
                secretStatus: "pending",
                label: "NPM Token",
                reason: "Publish package",
                fields: [{ name: "token", label: "NPM Token", secret: true }],
                createdAt: "2026-12-03T00:00:02.000Z",
              },
              {
                id: "ti-ask-1",
                type: "user_input_request",
                requestId: "req-ask-multi",
                status: "waiting",
                questions: [
                  {
                    id: "q_env",
                    header: "Environment",
                    question: "Which environment?",
                    options: [
                      { label: "Staging", value: "staging", description: "Staging box" },
                      { label: "Prod", value: "prod", description: "Production box" },
                    ],
                  },
                  {
                    id: "q_region",
                    header: "Region",
                    question: "Which regions?",
                    multiSelect: true,
                    options: [
                      { label: "US", value: "us-east", description: "" },
                      { label: "EU", value: "eu-west", description: "" },
                    ],
                  },
                ],
                createdAt: "2026-12-03T00:00:00.000Z",
              },
              {
                id: "ti-apr-1",
                type: "approval_request",
                requestId: "req-apr-1",
                status: "waiting",
                requestKind: "command",
                prompt: "Run npm test",
                fullAccessOverride: { allow: true },
                createdAt: "2026-12-03T00:00:01.000Z",
              },
              {
                id: "cmd-live-1",
                type: "command_execution",
                status: "running",
                input: "npm test",
                output: "",
              },
            ],
            subagents: [],
          },
        },
      },
    });

    const snap = store.getSnapshot();
    assert.equal(snap.pendingSecrets.length, 1, "secret_request with status='waiting' & secretStatus='pending' must render");
    assert.equal(snap.pendingSecrets[0]!.requestId, "ti-secret-1");
    assert.equal(snap.pendingSecrets[0]!.label, "NPM Token");

    assert.equal(snap.pendingUserInputs.length, 1);
    assert.equal(snap.pendingUserInputs[0]!.requestId, "req-ask-multi");
    assert.equal(snap.pendingUserInputs[0]!.prompt, "Which environment?");
    assert.equal(snap.pendingUserInputs[0]!.questions?.length, 2, "must preserve all questions even when runtimeRequest shares requestId");
    assert.equal(snap.pendingUserInputs[0]!.questions![0]!.id, "q_env");
    assert.equal(snap.pendingUserInputs[0]!.questions![0]!.options![0]!.value, "staging");
    assert.equal(snap.pendingUserInputs[0]!.questions![1]!.id, "q_region");
    assert.equal(snap.pendingUserInputs[0]!.questions![1]!.multiSelect, true);

    assert.equal(snap.pendingApprovals.length, 1);
    assert.equal(snap.pendingApprovals[0]!.description, "Run npm test");
    assert.equal(snap.pendingApprovals[0]!.allowAcceptAlways, true);

    // Resolving secret via turn-item.updated (secretStatus: "saved", status: "completed") removes it immediately.
    ws.serverSend({
      type: "ThreadDelta",
      lane: "owner",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: "-",
      binding_epoch: 0,
      payload: {
        version: ORCHESTRATION_V2_ENVELOPE_VERSION,
        type: "orchestration_v2_thread_item",
        binding_id: "-",
        binding_epoch: 0,
        thread_id: "thr-inbox-1",
        item: {
          kind: "event",
          sequence: 21,
          event: {
            type: "turn-item.updated",
            payload: {
              id: "ti-secret-1",
              type: "secret_request",
              status: "completed",
              secretStatus: "saved",
              label: "NPM Token",
              reason: "Publish package",
            },
          },
        },
      },
    });
    assert.equal(store.getSnapshot().pendingSecrets.length, 0);

    // 2. Command output `append` then `replace` must replace, NOT append!
    ws.serverSend({
      type: "ThreadDelta",
      lane: "owner",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: "-",
      binding_epoch: 0,
      payload: {
        version: ORCHESTRATION_V2_ENVELOPE_VERSION,
        type: "orchestration_v2_command_output",
        binding_id: "-",
        binding_epoch: 0,
        thread_id: "thr-inbox-1",
        item_id: "cmd-live-1",
        frame: { kind: "append", text: "line-1\nline-2\n", truncated: false, running: true },
      },
    });
    assert.match(store.getSnapshot().toolActivities[0]!.summary ?? "", /line-2/);

    ws.serverSend({
      type: "ThreadDelta",
      lane: "owner",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: "-",
      binding_epoch: 0,
      payload: {
        version: ORCHESTRATION_V2_ENVELOPE_VERSION,
        type: "orchestration_v2_command_output",
        binding_id: "-",
        binding_epoch: 0,
        thread_id: "thr-inbox-1",
        item_id: "cmd-live-1",
        frame: { kind: "replace", text: "fresh-bounded-tail\n", truncated: true, running: true },
      },
    });
    const summaryAfterReplace = store.getSnapshot().toolActivities[0]!.summary ?? "";
    assert.match(summaryAfterReplace, /fresh-bounded-tail/);
    assert.doesNotMatch(summaryAfterReplace, /line-1|line-2/);

    // 3. launchThread resolves project cwd, provider/model fallback, and canonical workspace_strategy.
    await store.launchThread({ projectId: "proj-main", autoSelect: false });
    const launchPayload1 = JSON.parse(sentCommands.at(-1)!.canonical_payload_utf8) as Record<string, unknown>;
    assert.equal(launchPayload1.project_id, "proj-main");
    assert.equal(launchPayload1.cwd, "/workspace/app");
    assert.equal(launchPayload1.provider, "codex");
    assert.equal(launchPayload1.model, "gpt-6.2");
    assert.deepEqual(launchPayload1.workspace_strategy, { type: "root" });

    const beforePreflightFailure = sentCommands.length;
    await assert.rejects(store.launchThread({ projectId: "proj-main", provider: "muse" }),
      { code: "invalid_request", message: "Provider setup failed." });
    assert.equal(sentCommands.length, beforePreflightFailure);

    await store.launchThread({
      projectId: "proj-main",
      provider: "antigravity",
      worktreePath: "/workspace/app-wt",
      branch: "feat/demo",
      autoSelect: false,
    });
    const launchPayload2 = JSON.parse(sentCommands.at(-1)!.canonical_payload_utf8) as Record<string, unknown>;
    assert.equal(launchPayload2.provider, "antigravity");
    assert.equal(launchPayload2.model, undefined, "Use the engine provider default instead of inheriting the Codex model.");
    assert.deepEqual(launchPayload2.workspace_strategy, {
      type: "existing_worktree",
      worktreePath: "/workspace/app-wt",
      branch: "feat/demo",
    });

    // 4. forkThread generates targetThreadId, passes sourcePoint, and returns targetThreadId even when Engine returns only { sequence }.
    const forked = await store.forkThread({ sourceThreadId: "thr-inbox-1", title: "Forked", autoSelect: false });
    assert.equal(typeof forked.threadId, "string");
    assert.ok(forked.threadId.length > 0);
    const forkCmd = JSON.parse(sentCommands.at(-1)!.canonical_payload_utf8) as { command: Record<string, unknown> };
    assert.equal(forkCmd.command.type, "thread.fork");
    assert.equal(forkCmd.command.sourceThreadId, "thr-inbox-1");
    assert.equal(forkCmd.command.targetThreadId, forked.threadId);
    assert.deepEqual(forkCmd.command.sourcePoint, { type: "latest_stable" });
    assert.equal(forkCmd.command.title, "Forked");

    // 5. Verify Web & Mobile RequestCards submit answers keyed by upstream question ID ([q.id]).
    const shellRoot = resolve(import.meta.dirname, "..");
    const webCardsSrc = readFileSync(join(shellRoot, "apps/web/src/agent-dm/RequestCards.tsx"), "utf8");
    const mobileThreadSrc = readFileSync(join(shellRoot, "apps/mobile/src/MobileAgentThreadView.tsx"), "utf8");
    assert.match(webCardsSrc, /\[q\.id\]:\s*submitValue/);
    assert.match(mobileThreadSrc, /\[q\.id\]:\s*submitValue/);
  } finally {
    store.dispose();
  }
});

/* ---------------- Test 8: Packaged Desktop owner.sock offline cold-open + >64 KiB chunked CommandAck ---------------- */

test("PR-Opt2-C: Packaged Desktop cold-opens owner.sock directly when Cloud API ticket minting is offline, and reassembles >64 KiB chunked orchestration.read CommandAck", async (t) => {
  const tempRoot = await mkdtemp(join(tmpdir(), "cs-opt2c-desktop-offline-"));
  chmodSync(tempRoot, 0o700);
  const stateDir = join(tempRoot, "broker");
  mkdirSync(stateDir, { mode: 0o700 });
  const ipcDir = join(tempRoot, "ipc");
  mkdirSync(ipcDir, { mode: 0o750 });
  const bridgeSock = join(ipcDir, "bridge.sock");
  const ownerSock = join(ipcDir, "owner.sock");
  t.after(() => rm(tempRoot, { recursive: true, force: true }));

  const largeDiffText = `diff --git a/src/big.ts b/src/big.ts\n${"+const line = '0123456789abcdef';\n".repeat(6_000)}`; // ~198 KiB (> 64 KiB frame cap)
  assert.ok(Buffer.byteLength(largeDiffText, "utf8") > 180_000);

  const engineTransport: EngineTransport = {
    async call<TResult = unknown>(method: string): Promise<TResult> {
      if (method === "orchestration.getFullThreadDiff") {
        return { threadId: "thr-local-1", diff: largeDiffText } as TResult;
      }
      return { ok: true } as TResult;
    },
    async subscribe(method, _params, handlers) {
      if (method === "orchestration.subscribeShell") {
        queueMicrotask(() => {
          handlers.onItem({
            kind: "snapshot",
            snapshot: {
              schemaVersion: 1,
              snapshotSequence: 5,
              projects: [{ id: "proj-local", title: "Local", workspaceRoot: tempRoot }],
              threads: [
                makeShellThread({
                  id: "thr-local-1",
                  projectId: "proj-local",
                  title: "Local Inbox",
                  status: "ready",
                }),
              ],
              archivedThreads: [],
              updatedAt: "2026-12-03T00:00:00.000Z",
            },
          });
        });
      }
      return async () => {};
    },
  };

  const identity = generateHostDeviceIdentity();
  const broker = new HostBroker({
    stateDir,
    ownerUserId: OWNER_ID,
    identity,
    engineAdapter: new EngineAdapter({
      transport: engineTransport,
      grantedScopes: ["orchestration:read", "orchestration:operate"],
    }),
    relayTicketVerifyJwks: { keys: [] },
    initialPolicy: {
      version: 1,
      max_runtime_mode: "auto-accept-edits",
      allowed_workspace_roots: [tempRoot],
      allowed_providers: ["codex"],
      allow_accept_always: false,
      allow_remote_launch: true,
      allow_remote_provider_manage: false,
      allow_remote_terminal: false,
      max_dm_image_bytes: 10_485_760,
      seat_policies: {},
    },
  });
  const keyId = "60000000-0000-4000-8000-000000000088";
  const keyPair = await generateOwnerControlKeyPair(keyId);
  const keyStore = new MemoryControlKeyStore();
  await keyStore.putControlKey(
    { origin: API_URL, userId: OWNER_ID },
    { metadata: keyPair.metadata, privateKey: keyPair.privateKey },
  );
  broker.approveControlKey({
    key_id: keyId,
    algorithm: "ecdsa-p256",
    public_key: keyPair.metadata.publicKeyP256,
    fingerprint_sha256: keyPair.metadata.fingerprintSha256,
    label: "Desktop Offline Key",
    approved_at: new Date().toISOString(),
  });
  await broker.addOrUpdateLocalBinding({
    binding_id: BINDING_ID,
    binding_epoch: 1,
    workspace_id: WS_ID,
    principal_id: PRINCIPAL_OWNED,
    engine_env_id: "env-local",
    engine_project_id: "proj-local",
    engine_thread_id: "thr-local-1",
    provider: "codex",
    inbound_policy: "owner_only",
  });
  t.after(() => broker.close());

  const currentUid = typeof process.getuid === "function" ? process.getuid() : 501;
  const ipcServer = new BrokerIpcServer({
    broker,
    bridgeSocketPath: bridgeSock,
    ownerSocketPath: ownerSock,
    hardened: true,
    expectedOwnerUid: currentUid,
    expectedBridgeUid: currentUid + 1,
    socketMode: 0o660,
  });
  await ipcServer.start();
  t.after(() => ipcServer.close());

  const { pinned } = createMutablePinned(OWNER_ID, WS_ID);
  const listeners = new Set<(event: { sessionId: string; kind: string; [k: string]: unknown }) => void>();
  const transportMgr = new DesktopSessionTransportManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    localBrokerSocketPath: ownerSock,
    remoteWebSocketFactory: () => {
      throw new Error("Cloud Relay is offline");
    },
    onSessionEvent: (event) => {
      for (const listener of listeners) listener(event as unknown as { sessionId: string; kind: string });
    },
  });
  t.after(() => transportMgr.closeAll("test_done"));

  const wsFactory = createDesktopSessionWebSocketFactory(
    {
      openSessionSocket: async (input) => {
        try {
          const data = await transportMgr.openSession(pinned, {
            lane: input.lane,
            relayUrl: input.relayUrl,
            deviceId: input.deviceId,
            deviceGeneration: input.deviceGeneration,
            bindingId: input.bindingId,
            bindingEpoch: input.bindingEpoch,
            workspaceId: input.workspaceId,
            localOnly: input.localOnly,
          });
          return { ok: true, data };
        } catch (err) {
          return {
            ok: false,
            error: {
              code: (err as { code?: string })?.code ?? "open_failed",
              message: err instanceof Error ? err.message : String(err),
            },
          };
        }
      },
      sendSessionFrame: async (input) => {
        try {
          await transportMgr.sendSessionFrame(pinned, input.sessionId, input.frameJson);
          return { ok: true, data: { sent: true } };
        } catch (err) {
          return {
            ok: false,
            error: {
              code: (err as { code?: string })?.code ?? "send_failed",
              message: err instanceof Error ? err.message : String(err),
            },
          };
        }
      },
      closeSessionSocket: async (input) => {
        const closed = transportMgr.closeSession(input.sessionId, input.code, input.reason);
        return { ok: true, data: { closed } };
      },
      onSessionEvent: (listener) => {
        const wrapped = (ev: { sessionId: string; kind: string; [k: string]: unknown }) => {
          listener(ev as Parameters<typeof listener>[0]);
        };
        listeners.add(wrapped);
        return () => listeners.delete(wrapped);
      },
    },
    () => ({ loginId: pinned.loginId, workspaceId: WS_ID, viewGeneration: pinned.viewGeneration }),
  );

  let cloudFetchCalls = 0;
  const offlineFetch = (async () => {
    cloudFetchCalls += 1;
    throw new Error("ENOTFOUND api.commonswarm.com");
  }) as unknown as typeof globalThis.fetch;

  const localDevice: HostDeviceDescriptor = {
    deviceId: identity.deviceId.toLowerCase(),
    deviceGeneration: identity.deviceGeneration,
    ownerUserId: OWNER_ID,
    label: "Offline Mac",
    identityPubEd25519: identity.identityPubEd25519,
    secretBoxPubX25519: identity.secretBoxPubX25519,
    secretBoxPubSig: identity.secretBoxPubSig,
    controlKeyEpoch: 1,
    lastSeenAt: new Date().toISOString(),
  };

  // 1. Cold-open HostDeviceShellStore with Cloud API 100% unreachable -> connects directly via owner.sock!
  const shellStore = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    device: localDevice,
    getAccessToken: async () => {
      throw new Error("Cloud auth unreachable");
    },
    controlKeyStore: keyStore,
    fetchFn: offlineFetch,
    webSocketFactory: wsFactory,
  });
  t.after(() => shellStore.dispose());

  await shellStore.connect();
  await waitForCondition(() => shellStore.getSnapshot().threads.length === 1);
  assert.equal(cloudFetchCalls, 0, "Desktop owner.sock cold-open must not call Cloud API relay-auth");
  assert.equal(shellStore.getSnapshot().mode, "live_owner");
  assert.equal(shellStore.getSnapshot().threads[0]!.threadId, "thr-local-1");

  // 2. Large (>64 KiB) orchestration.read CommandAck auto-chunks across Desktop UDS and reassembles intact!
  const diffAck = await shellStore.readOrchestration("orchestration.getFullThreadDiff", {
    threadId: "thr-local-1",
  });
  assert.equal(diffAck.ok, true);
  assert.equal((diffAck.ack.result as { diff?: string })?.diff, largeDiffText);

  // 3. Cold-open AgentThreadStore (binding-scoped) with Cloud API unreachable -> also connects via owner.sock!
  const localBinding: AgentThreadBindingDescriptor = {
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    principalId: PRINCIPAL_OWNED,
    primaryWorkspaceId: WS_ID,
    ownerUserId: OWNER_ID,
    deviceId: identity.deviceId.toLowerCase(),
    deviceGeneration: identity.deviceGeneration,
    inboundPolicy: "owner_only",
    engineEnvId: "env-local",
    engineProjectId: "proj-local",
    engineThreadId: "thr-local-1",
    inboxThreadId: "thr-local-1",
    wakeThreadMode: "inbox",
    lastSeenAt: new Date().toISOString(),
    revokedAt: null,
  };
  const threadStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding: localBinding,
    device: localDevice,
    getAccessToken: async () => {
      throw new Error("Cloud auth unreachable");
    },
    controlKeyStore: keyStore,
    fetchFn: offlineFetch,
    webSocketFactory: wsFactory,
  });
  t.after(() => threadStore.dispose());

  await threadStore.connect();
  await waitForCondition(() => threadStore.getSnapshot().mode === "live_owner");
  assert.equal(cloudFetchCalls, 0, "Binding-scoped Desktop cold-open must also bypass Cloud API when local owner.sock matches");

  // 4. Remote device (non-matching deviceId) with localOnly probe fails silently and falls back to Cloud Relay mint.
  const remoteDevice: HostDeviceDescriptor = {
    ...localDevice,
    deviceId: "99999999-9999-4999-8999-999999999999",
  };
  const remoteStore = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    device: remoteDevice,
    getAccessToken: async () => "jwt-token",
    controlKeyStore: keyStore,
    fetchFn: offlineFetch,
    webSocketFactory: wsFactory,
    autoReconnect: false,
  });
  t.after(() => remoteStore.dispose());
  await remoteStore.connect();
  assert.equal(cloudFetchCalls, 1, "Non-local device must cleanly fall back to Cloud API ticket mint");
  assert.equal(remoteStore.getSnapshot().mode, "offline_bound");
  assert.ok(remoteStore.getSnapshot().lastError !== null);
});

test("PR-P2-A: new_thread placement skips binding-scoped relay ticket minting cleanly on Web and Mobile", async (t) => {
  const { pinned } = createMutablePinned(OWNER_ID, WS_ID);
  let fetchCalls = 0;
  const countingFetch = (async () => {
    fetchCalls += 1;
    throw new Error("Must never call relay-auth for new_thread binding");
  }) as unknown as typeof fetch;

  const newThreadBinding: AgentThreadBindingDescriptor = {
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    principalId: PRINCIPAL_OWNED,
    primaryWorkspaceId: WS_ID,
    ownerUserId: OWNER_ID,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    inboundPolicy: "members_allowed",
    engineEnvId: "env-local",
    engineProjectId: "proj-local",
    engineThreadId: null,
    inboxThreadId: null,
    wakeThreadMode: "new_thread",
    lastSeenAt: new Date().toISOString(),
    revokedAt: null,
  };
  const device: HostDeviceDescriptor = {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    ownerUserId: OWNER_ID,
    label: "Mac mini",
    identityPubEd25519: "ed25519-pub",
    e2eePubX25519: "x25519-pub",
    lastSeenAt: new Date().toISOString(),
    revokedAt: null,
  };

  const store = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding: newThreadBinding,
    device,
    getAccessToken: async () => "jwt",
    controlKeyStore: new MemoryControlKeyStore(),
    fetchFn: countingFetch,
  });
  t.after(() => store.dispose());

  await store.connect();
  assert.equal(fetchCalls, 0, "new_thread binding must not mint a binding-scoped Owner ticket");
  assert.equal(store.getSnapshot().mode, "async_fallback");
  assert.equal(store.getSnapshot().fallbackReason, "new_thread_placement");

  const mobileConv: ConversationRecord = {
    conversationId: "conv-new-thread",
    workspaceId: WS_ID,
    kind: "dm",
    title: "Builder",
    peerAgentId: PRINCIPAL_OWNED,
    peerUserId: null,
    unread: false,
    lastActivityAt: new Date().toISOString(),
    memberCount: 2,
  };
  const route = resolveMobileDmRoute({
    conversation: mobileConv,
    activeUserId: OWNER_ID,
    binding: newThreadBinding,
    device,
    storeState: store.getSnapshot(),
  });
  assert.equal(route.routeKind, "async_fallback");
  assert.equal(route.fallbackReason, "new_thread_placement");
  assert.equal(route.showOwnerControls, true, "Owner still retains device-scoped host switcher controls");
  assert.equal(route.shouldConnectRelay, false, "Mobile must not open a binding-scoped relay ticket for new_thread");
});

test("a failed run's reason from the engine reaches the thread summary and the thread view's banner", async () => {
  const { keyStore, device, binding } = await setupHostAndControlKey();
  const { pinned } = createMutablePinned();
  const { fetchFn } = createRelayAuthFetch();
  const store = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    device,
    seatBindings: [binding],
    getAccessToken: async () => "jwt",
    controlKeyStore: keyStore,
    fetchFn,
    reauthIntervalMs: 0,
    autoReconnect: false,
    webSocketFactory: () => new FakeRelayWebSocket(),
  });
  const shellFrame = (sequence: number, threads: unknown[]) =>
    ({
      version: ORCHESTRATION_V2_ENVELOPE_VERSION,
      type: "orchestration_v2_shell_item",
      binding_id: "-",
      binding_epoch: 0,
      item: {
        kind: "snapshot",
        snapshot: {
          snapshotSequence: sequence,
          projects: [{ id: "proj-cs", title: "CommonSwarm", workspaceRoot: "/workspace/commonswarm" }],
          threads,
        },
      },
    }) as unknown as Parameters<HostDeviceShellStore["applyOrchestrationV2ShellFrame"]>[0];
  const REASON = "Workspace preparation failed: worktree path is not a git repository.";

  try {
    store.applyOrchestrationV2ShellFrame(
      shellFrame(10, [
        makeShellThread({ id: "thr-inbox" }),
        makeShellThread({
          id: "thr-b",
          title: "Thread B",
          status: "failed",
          lastError: `  ${REASON}  `,
          lastErrorClass: "workspace_error",
          lastErrorCode: "worktree_not_git",
        }),
        makeShellThread({ id: "thr-c", title: "Thread C", status: "failed", lastError: REASON, lastErrorClass: "provider_error" }),
        makeShellThread({ id: "thr-d", title: "Thread D", status: "failed", lastError: "   " }),
      ]),
    );

    // 1. The projection copies the engine's three fields onto the summary, trimmed; blank is null.
    const threads = store.getSnapshot().threads;
    const summary = (id: string) => threads.find((thread) => thread.threadId === id)!;
    assert.equal(summary("thr-b").runState, "error");
    assert.equal(summary("thr-b").lastError, REASON);
    assert.equal(summary("thr-b").lastErrorClass, "workspace_error");
    assert.equal(summary("thr-b").lastErrorCode, "worktree_not_git");
    assert.equal(summary("thr-d").lastError, null);
    assert.equal(summary("thr-inbox").lastError, null);
    assert.equal(summary("thr-inbox").lastErrorClass, null);
    assert.equal(summary("thr-inbox").lastErrorCode, null);

    // 2. The failed thread's view carries the reason: the engine's code, or its class, or a plain one.
    await store.selectThread("thr-b");
    const failedView = store.toAgentThreadStateView(binding, "thr-b");
    assert.equal(failedView.runState, "error");
    assert.deepEqual(failedView.lastError, { code: "worktree_not_git", message: REASON });
    await store.selectThread("thr-c");
    assert.deepEqual(store.toAgentThreadStateView(binding, "thr-c").lastError, { code: "provider_error", message: REASON });
    assert.deepEqual(hostThreadRunError({ lastError: REASON }), { code: "run_failed", message: REASON });

    // 3. A failed run with no reason from the engine says nothing rather than something made up.
    await store.selectThread("thr-d");
    assert.equal(store.toAgentThreadStateView(binding, "thr-d").runState, "error");
    assert.equal(store.toAgentThreadStateView(binding, "thr-d").lastError, null);
    assert.equal(hostThreadRunError(null), null);
    assert.equal(hostThreadRunError({ lastError: null, lastErrorCode: "x" }), null);

    // 4. A thread that is not in error shows no reason, even if its shell still carries an old one.
    store.applyOrchestrationV2ShellFrame(
      shellFrame(11, [
        makeShellThread({ id: "thr-inbox" }),
        makeShellThread({ id: "thr-b", title: "Thread B", status: "running", activeRunId: "run-2", lastError: REASON }),
      ]),
    );
    await store.selectThread("thr-inbox");
    await store.selectThread("thr-b");
    assert.equal(store.toAgentThreadStateView(binding, "thr-b").runState, "working");
    assert.equal(store.toAgentThreadStateView(binding, "thr-b").lastError, null);

    // 5. The same reason, once the thread's own projection (the view's run state) says failed.
    store.applyOrchestrationV2ShellFrame(
      shellFrame(12, [
        makeShellThread({ id: "thr-inbox" }),
        makeShellThread({ id: "thr-b", title: "Thread B", status: "failed", lastError: REASON, lastErrorCode: "worktree_not_git" }),
      ]),
    );
    store.applyOrchestrationV2ThreadFrame({
      version: ORCHESTRATION_V2_ENVELOPE_VERSION,
      type: "orchestration_v2_thread_item",
      binding_id: "-",
      binding_epoch: 0,
      thread_id: "thr-b",
      item: {
        kind: "snapshot",
        snapshotSequence: 20,
        projection: {
          thread: { id: "thr-b", runtimeMode: "approval-required" },
          messages: [{ id: "msg-u", role: "user", text: "Fix the build", createdAt: "2026-12-02T12:00:00.000Z" }],
          runtimeRequests: [],
          turnItems: [],
          runs: [{ id: "run-1", status: "failed", userMessageId: "msg-u" }],
          subagents: [],
        },
      },
    } as unknown as Parameters<HostDeviceShellStore["applyOrchestrationV2ThreadFrame"]>[0]);
    const projected = store.toAgentThreadStateView(binding, "thr-b");
    assert.equal(projected.runState, "error", "run state from the thread projection");
    assert.deepEqual(projected.lastError, { code: "worktree_not_git", message: REASON });
    assert.equal(selectRetryableOwnerTurnText(projected.items), "Fix the build");

    // 6. A connection fault comes first: it is what the person has to act on.
    store.markHostOffline();
    assert.deepEqual(store.toAgentThreadStateView(binding, "thr-b").lastError, {
      code: "host_offline",
      message: "Enrolled host is currently offline.",
    });
  } finally {
    store.dispose();
  }
});
