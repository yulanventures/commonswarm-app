/**
 * Owner Fleet Control Verification Suite:
 * 1. Required `baseRef` & tracked-repository worktree launch (`HostDeviceShellStore` + `HostBroker`
 *    cross-layer + Web/Mobile source contracts).
 * 2. Project-aware global host thread routing (`resolveBindingForHostThread`).
 * 3. Host-wide unresolved request discovery into `Waiting on you` (`HostDeviceShellStore` +
 *    `OwnerSessionRegistry` `autoConnectHostShells` + `mergeOwnerWaitingItems` deduplication +
 *    direct host-scoped `respondApproval` & immediate clearance + unpaired/teammate 0-socket fence).
 * 4. Model `options` array round-trip (`thought_level` / `reasoningEffort`) + live host catalog
 *    harvesting + Track B `schedule-codec` re-export parity.
 * 5. Cursor-based bounded history paging (`orchestration.getThreadHistoryPage`) with live-event
 *    preservation and graceful fallback to fenced `orchestration.getThreadProjection` on older Brokers.
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync } from "node:fs";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { HostBroker } from "../../src/host/broker/broker.ts";
import {
  generateHostDeviceIdentity,
  generateRelayTicketSigningKey,
} from "../../src/host/broker/crypto.ts";
import { BrokerIpcServer } from "../../src/host/broker/ipc.ts";
import { EngineAdapter, type EngineTransport } from "../../src/host/engine-adapter/index.ts";
import { DesktopSessionTransportManager } from "../apps/desktop/src/session-transport.ts";
import { createDesktopSessionWebSocketFactory } from "../apps/web/src/agent-dm/desktop-session-socket.ts";
import {
  buildNextModelSelection,
  buildProviderSwitcherCatalog,
  extractReasoningEffort,
  mergeOwnerWaitingItems,
  resolveBindingForHostThread,
} from "../apps/web/src/agent-dm/model.ts";
import {
  OwnerSessionRegistry,
  parseHostWaitingBindingId,
} from "../apps/web/src/agent-dm/owner-session-registry.ts";
import type { AgentSeatRecord, PinnedAccountContext } from "../packages/contracts/src/index.ts";
import {
  AgentThreadStore,
  HostDeviceShellStore,
  MemoryControlKeyStore,
  SessionClientError,
  collectOwnerWaitingMirrorItems,
  createWebCryptoOwnerControlKeySigner,
  deriveHostProjectsAndThreads,
  encodeModelOptionSelections,
  generateOwnerControlKeyPair,
  mapModelSelection,
  normalizeHostSchedulesSnapshot,
  normalizeNativeShellSnapshot,
  type AgentThreadBindingDescriptor,
  type HostDeviceDescriptor,
  type HostThreadSummary,
  type RelayWebSocketFactory,
  type RelayWebSocketLike,
} from "../packages/session-client/src/index.ts";
import { normalizeHostSchedulesSnapshot as normalizeFromScheduleCodec } from "../packages/session-client/src/schedule-codec.ts";

const API_URL = "https://api.commonswarm.example";
const ANON_KEY = "anon-public-key-fleet";
const OWNER_ID = "10000000-0000-4000-8000-000000000088";
const WS_ID = "20000000-0000-4000-8000-000000000088";
const DEVICE_ID = "30000000-0000-4000-8000-000000000088";
const BINDING_A_ID = "40000000-0000-4000-8000-000000000081";
const BINDING_B_ID = "40000000-0000-4000-8000-000000000082";
const PRINCIPAL_A_ID = "50000000-0000-4000-8000-000000000081";
const PRINCIPAL_B_ID = "50000000-0000-4000-8000-000000000082";

function createPinned(): PinnedAccountContext {
  return {
    loginId: `${API_URL}|${OWNER_ID}`,
    userId: OWNER_ID,
    workspaceId: WS_ID,
    viewGeneration: 1,
    isCurrent: () => true,
  } as PinnedAccountContext;
}

async function waitFor(predicate: () => boolean, timeoutMs = 3_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.fail("Timed out waiting for condition");
}

function makeDevice(overrides: Partial<HostDeviceDescriptor> = {}): HostDeviceDescriptor {
  return {
    deviceId: DEVICE_ID,
    ownerUserId: OWNER_ID,
    label: "Mac Mini Fleet",
    deviceGeneration: 1,
    identityPubEd25519: "ed25519-pub-placeholder",
    secretBoxPubX25519: "x25519-pub-placeholder",
    secretBoxPubSig: "x25519-sig-placeholder",
    capabilities: {},
    lastSeenAt: "2026-12-03T18:00:00.000Z",
    revokedAt: null,
    ...overrides,
  };
}

function makeBinding(overrides: Partial<AgentThreadBindingDescriptor> = {}): AgentThreadBindingDescriptor {
  return {
    bindingId: BINDING_A_ID,
    bindingEpoch: 1,
    principalId: PRINCIPAL_A_ID,
    primaryWorkspaceId: WS_ID,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    ownerUserId: OWNER_ID,
    engineProjectId: "proj-alpha",
    inboxThreadId: "thr-alpha-inbox",
    engineThreadId: "thr-alpha-inbox",
    placementMode: "inbox_thread",
    revokedAt: null,
    ...overrides,
  };
}

function makeTicketFetch(defaultBindingId = "-", defaultBindingEpoch = 0) {
  return async (_input: RequestInfo | URL, init?: RequestInit) => {
    let bindingId = defaultBindingId;
    let bindingEpoch = defaultBindingEpoch;
    try {
      if (typeof init?.body === "string") {
        const parsed = JSON.parse(init.body) as Record<string, unknown>;
        if (typeof parsed.binding_id === "string") bindingId = parsed.binding_id;
        if (typeof parsed.binding_epoch === "number") bindingEpoch = parsed.binding_epoch;
      }
    } catch {
      // ignore
    }
    return new Response(
      JSON.stringify({
        ticket: `jwt-${bindingId}`,
        relay_url: "wss://api.commonswarm.example/relay/v1",
        lane: "owner",
        role: "viewer",
        device_id: DEVICE_ID,
        device_generation: 1,
        binding_id: bindingId,
        binding_epoch: bindingEpoch,
        control_key_epoch: 1,
        expires_in_sec: 60,
        expires_at: new Date(Date.now() + 60_000).toISOString(),
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };
}

/** Lightweight in-memory WebSocket harness matching `RelayWebSocketLike` (`addEventListener`). */
class FakeRelaySocket implements RelayWebSocketLike {
  readyState = 0;
  private readonly listeners: Record<string, Set<(ev: unknown) => void>> = {
    open: new Set(),
    message: new Set(),
    close: new Set(),
    error: new Set(),
  };
  readonly sent: unknown[] = [];

  constructor(private readonly onClientFrame: (frame: Record<string, unknown>, sock: FakeRelaySocket) => void) {
    queueMicrotask(() => {
      if (this.readyState === 3) return;
      this.readyState = 1;
      for (const fn of this.listeners.open!) fn({});
    });
  }

  addEventListener(type: "open" | "message" | "close" | "error", listener: (ev: any) => void): void {
    this.listeners[type]?.add(listener);
  }

  removeEventListener(type: "open" | "message" | "close" | "error", listener: (ev: any) => void): void {
    this.listeners[type]?.delete(listener);
  }

  send(data: string): void {
    if (this.readyState !== 1) return;
    const parsed = JSON.parse(data) as Record<string, unknown>;
    this.sent.push(parsed);
    this.onClientFrame(parsed, this);
  }

  deliver(frame: Record<string, unknown>): void {
    if (this.readyState !== 1) return;
    const withLane = frame.lane ? frame : { lane: "owner", ...frame };
    const ev = { data: JSON.stringify(withLane) };
    for (const fn of this.listeners.message!) fn(ev);
  }

  close(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    for (const fn of this.listeners.close!) fn({ code, reason });
  }
}

test("resolveBindingForHostThread routes exact thread -> project binding -> device fallback", () => {
  const bindingA = makeBinding({
    bindingId: BINDING_A_ID,
    principalId: PRINCIPAL_A_ID,
    engineProjectId: "proj-alpha",
    inboxThreadId: "thr-alpha-inbox",
    engineThreadId: "thr-alpha-inbox",
  });
  const bindingB = makeBinding({
    bindingId: BINDING_B_ID,
    principalId: PRINCIPAL_B_ID,
    engineProjectId: "proj-beta",
    inboxThreadId: "thr-beta-inbox",
    engineThreadId: "thr-beta-inbox",
  });
  const revokedBinding = makeBinding({
    bindingId: "40000000-0000-4000-8000-000000000089",
    principalId: "50000000-0000-4000-8000-000000000089",
    engineProjectId: "proj-beta",
    inboxThreadId: "thr-revoked",
    revokedAt: "2026-12-01T00:00:00.000Z",
  });
  const threads: readonly HostThreadSummary[] = [
    {
      threadId: "thr-beta-sched-1",
      projectId: "proj-beta",
      projectTitle: "Beta",
      title: "Nightly Audit",
      kind: "scheduled",
      isInbox: false,
      boundBindingId: null,
      boundPrincipalId: null,
      runState: "ready",
      activeRunId: null,
      modelSelection: null,
      hasPendingRequest: false,
      pendingRuntimeRequest: null,
      pinned: false,
      settled: false,
      archived: false,
      updatedAt: "2026-12-03T18:00:00.000Z",
    },
    {
      threadId: "thr-gamma-wt",
      projectId: "proj-gamma",
      projectTitle: "Gamma",
      title: "Unbound project worktree",
      kind: "worktree",
      isInbox: false,
      boundBindingId: null,
      boundPrincipalId: null,
      runState: "ready",
      activeRunId: null,
      modelSelection: null,
      hasPendingRequest: false,
      pendingRuntimeRequest: null,
      pinned: false,
      settled: false,
      archived: false,
      updatedAt: "2026-12-03T18:00:00.000Z",
    },
  ];

  // 1. Exact inbox thread match picks binding B even when binding A is first in the list.
  const exact = resolveBindingForHostThread({
    deviceId: DEVICE_ID,
    threadId: "thr-beta-inbox",
    bindings: [revokedBinding, bindingA, bindingB],
    threads,
  });
  assert.equal(exact?.bindingId, BINDING_B_ID);

  // 2. Unbound scheduled thread in proj-beta routes to Project B's binding, NOT Project A.
  const byProject = resolveBindingForHostThread({
    deviceId: DEVICE_ID,
    threadId: "thr-beta-sched-1",
    bindings: [revokedBinding, bindingA, bindingB],
    threads,
  });
  assert.equal(byProject?.bindingId, BINDING_B_ID);

  // 3. Project with no dedicated binding falls back to first non-revoked binding on the device.
  const fallback = resolveBindingForHostThread({
    deviceId: DEVICE_ID,
    threadId: "thr-gamma-wt",
    bindings: [revokedBinding, bindingA, bindingB],
    threads,
  });
  assert.equal(fallback?.bindingId, BINDING_A_ID);

  // 4. Other device returns null.
  const otherDevice = resolveBindingForHostThread({
    deviceId: "30000000-0000-4000-8000-000000000099",
    threadId: "thr-beta-sched-1",
    bindings: [bindingA, bindingB],
    threads,
  });
  assert.equal(otherDevice, null);
});

test("model options array round-trip, live host catalog harvesting, and Track B schedule-codec re-export", () => {
  // Upstream array options + instanceId preference.
  const mappedAgy = mapModelSelection({
    provider: "antigravity",
    instanceId: "agy-primary",
    model: "gemini-3-pro",
    runtimeMode: "auto",
    interactionMode: "default",
    options: [{ id: "thought_level", value: "high" }],
  });
  assert.ok(mappedAgy);
  assert.equal(mappedAgy.provider, "agy-primary");
  assert.equal(mappedAgy.model, "gemini-3-pro");
  assert.equal(extractReasoningEffort(mappedAgy), "high");
  assert.deepEqual(mappedAgy.optionsList, [{ id: "thought_level", value: "high" }]);
  assert.deepEqual(encodeModelOptionSelections(mappedAgy), [{ id: "thought_level", value: "high" }]);

  // Legacy object options decode & encode cleanly to canonical upstream array form.
  const mappedLegacy = mapModelSelection({
    provider: "codex",
    model: "gpt-6.2",
    runtimeMode: "full-access",
    options: { reasoningEffort: "xhigh" },
  });
  assert.ok(mappedLegacy);
  assert.equal(extractReasoningEffort(mappedLegacy), "xhigh");
  assert.deepEqual(encodeModelOptionSelections(mappedLegacy), [{ id: "reasoningEffort", value: "xhigh" }]);

  // Harvest providers, models, and effort levels from hostProjects & hostThreads when device capabilities are empty.
  const shell = normalizeNativeShellSnapshot({
    projects: [
      {
        id: "proj-alpha",
        title: "Alpha",
        workspaceRoot: "/repo/alpha",
        defaultBranch: "main",
        trackedFolders: [
          { name: "api", path: "/repo/alpha/api" },
          { name: "web", path: "/repo/alpha/web" },
        ],
        defaultModelSelection: {
          provider: "antigravity",
          model: "gemini-3-pro",
          options: [{ id: "thought_level", value: "high" }],
        },
      },
    ],
    threads: [
      {
        id: "thr-1",
        projectId: "proj-alpha",
        title: "Lead Thread",
        modelSelection: {
          provider: "codex",
          model: "gpt-6.2",
          options: [{ id: "reasoningEffort", value: "max" }],
        },
      },
    ],
  });
  const derived = deriveHostProjectsAndThreads(shell, []);
  assert.equal(derived.projects[0]?.trackedFolders?.length, 2);
  assert.equal(derived.projects[0]?.defaultModelSelection?.provider, "antigravity");

  const catalog = buildProviderSwitcherCatalog(mappedAgy, makeDevice({ capabilities: {} }), {
    hostProjects: derived.projects,
    hostThreads: derived.threads,
  });
  assert.ok(catalog.providers.includes("antigravity"));
  assert.ok(catalog.providers.includes("codex"));
  assert.ok(catalog.modelsByProvider.codex?.includes("gpt-6.2"));
  assert.ok(catalog.modelsByProvider.antigravity?.includes("gemini-3-pro"));
  assert.ok(catalog.reasoningEfforts.includes("max"));

  // Updating reasoningEffort on an antigravity selection preserves the `thought_level` key.
  const nextAgy = buildNextModelSelection(mappedAgy, { reasoningEffort: "medium" }, catalog);
  assert.deepEqual(nextAgy.optionsList, [{ id: "thought_level", value: "medium" }]);
  assert.equal(nextAgy.options?.thought_level, "medium");

  // Track B schedule-codec re-export parity.
  const rawSchedules = {
    timeZone: "America/Chicago",
    tasks: [
      {
        id: "sched-1",
        title: "Nightly",
        prompt: "Run checks",
        enabled: true,
        schedule: { kind: "daily", time: "02:00" },
        projectId: "proj-alpha",
        workspaceStrategy: { type: "root" },
        modelSelection: {
          provider: "codex",
          model: "gpt-6.2",
          options: [{ id: "reasoningEffort", value: "high" }],
        },
        threadMode: "fresh",
      },
    ],
  };
  assert.deepEqual(
    normalizeHostSchedulesSnapshot(rawSchedules),
    normalizeFromScheduleCodec(rawSchedules),
  );
});

test("HostBroker + HostDeviceShellStore worktree launch requires baseRef, forwards tracked repositories, and encodes switchProvider options array", async () => {
  const root = await mkdtemp(join(tmpdir(), "cs-fleet-wt-"));
  const stateDir = join(root, "broker-state");
  const repoDir = join(root, "repo");
  const apiDir = join(repoDir, "api");
  const webDir = join(repoDir, "web");
  const bridgeSock = join(root, "bridge.sock");
  const ownerSock = join(root, "owner.sock");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  mkdirSync(apiDir, { recursive: true });
  mkdirSync(webDir, { recursive: true });

  const currentUid = typeof process.getuid === "function" ? process.getuid() : 0;
  const identity = generateHostDeviceIdentity({ deviceId: DEVICE_ID, deviceGeneration: 1 });
  const ticketKey = generateRelayTicketSigningKey();
  const controlKeyStore = new MemoryControlKeyStore();
  const ownerKp = await generateOwnerControlKeyPair("key-fleet-1");
  const ownerSigner = createWebCryptoOwnerControlKeySigner(ownerKp.metadata, ownerKp.privateKey);

  const rpcCalls: Array<{ readonly method: string; readonly params: Record<string, unknown> }> = [];
  const fakeTransport: EngineTransport = {
    async call(method: string, params: Record<string, unknown>) {
      rpcCalls.push({ method, params });
      if (method === "orchestration.launchThread") {
        return { threadId: "thr-wt-99" };
      }
      if (method === "orchestration.dispatchCommand") {
        return { sequence: 10 };
      }
      if (method === "orchestration.getThreadProjection") {
        return {
          snapshotSequence: 1,
          projection: {
            thread: {
              id: String(params.threadId ?? "thr-wt-99"),
              projectId: "proj-alpha",
              title: "Worktree Thread",
            },
          },
        };
      }
      return {};
    },
    subscribe(method: string, params: Record<string, unknown>, handlers) {
      if (method === "orchestration.subscribeShell") {
        queueMicrotask(() => {
          handlers.onItem({
            kind: "snapshot",
            snapshotSequence: 1,
            snapshot: {
              snapshotSequence: 1,
              projects: [
                {
                  id: "proj-alpha",
                  title: "Alpha",
                  workspaceRoot: resolve(repoDir),
                  trackedFolders: [
                    { name: "api", path: resolve(apiDir) },
                    { name: "web", path: resolve(webDir) },
                  ],
                  createdAt: "2026-12-03T18:00:00.000Z",
                  updatedAt: "2026-12-03T18:00:00.000Z",
                },
              ],
              threads: [],
              archivedThreads: [],
              updatedAt: "2026-12-03T18:00:00.000Z",
            },
          });
        });
        return () => {};
      }
      if (method === "scheduledTasks.subscribe") {
        queueMicrotask(() => handlers.onItem({ tasks: [], timeZone: "UTC" }));
        return () => {};
      }
      if (method === "orchestration.subscribeThread") {
        const tid = String(params.threadId ?? "thr-wt-99");
        queueMicrotask(() => {
          handlers.onItem({
            kind: "snapshot",
            snapshotSequence: 2,
            projection: {
              thread: { id: tid, projectId: "proj-alpha", title: "Worktree Thread" },
            },
          });
        });
        return () => {};
      }
      return () => {};
    },
  };

  const engineAdapter = new EngineAdapter({
    transport: fakeTransport,
    grantedScopes: ["orchestration:read", "orchestration:operate"],
  });
  const broker = new HostBroker({
    stateDir,
    ownerUserId: OWNER_ID,
    engineAdapter,
    relayTicketVerifyJwks: { keys: [ticketKey.publicJwk] },
    identity,
    initialPolicy: {
      version: 1,
      allowed_workspace_roots: [resolve(repoDir)],
      allowed_providers: ["antigravity", "codex"],
      max_runtime_mode: "auto",
      allow_remote_launch: true,
      allow_accept_always: false,
      allow_remote_provider_manage: false,
      allow_remote_terminal: false,
      max_dm_image_bytes: 5 * 1024 * 1024,
      seat_policies: {},
    },
  });
  broker.approveControlKey({
    key_id: ownerKp.metadata.keyId,
    algorithm: "ecdsa-p256",
    public_key: ownerKp.metadata.publicKeyP256,
    fingerprint_sha256: ownerKp.metadata.fingerprintSha256,
    label: "Fleet Test",
  });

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

  const pinned = createPinned();
  const listeners = new Set<(event: { sessionId: string; kind: string; [k: string]: unknown }) => void>();
  const desktopManager = new DesktopSessionTransportManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    localBrokerSocketPath: ownerSock,
    remoteWebSocketFactory: () => {
      throw new Error("Cloud Relay is offline");
    },
    onSessionEvent: (event) => {
      for (const listener of listeners) listener(event as unknown as { sessionId: string; kind: string });
    },
  });
  const wsFactory = createDesktopSessionWebSocketFactory(
    {
      openSessionSocket: async (input) => {
        try {
          const data = await desktopManager.openSession(pinned, {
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
          await desktopManager.sendSessionFrame(pinned, input.sessionId, input.frameJson);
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
        desktopManager.closeSession(input.sessionId, input.reason);
        return { ok: true, data: { closed: true } };
      },
      onSessionEvent: (listener) => {
        const fn = listener as unknown as (event: { sessionId: string; kind: string }) => void;
        listeners.add(fn);
        return () => listeners.delete(fn);
      },
    },
    () => ({ deviceId: DEVICE_ID, deviceGeneration: 1, bindingId: "-", bindingEpoch: 0, workspaceId: WS_ID }),
  );

  const shellStore = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    relayUrl: "wss://api.commonswarm.example/relay/v1",
    pinned,
    expectedWorkspaceId: WS_ID,
    device: makeDevice({
      identityPubEd25519: identity.identityPubEd25519,
      secretBoxPubX25519: identity.secretBoxPubX25519,
      secretBoxPubSig: identity.secretBoxPubSig,
    }),
    getAccessToken: async () => "jwt-token",
    controlKeyStore,
    signer: ownerSigner,
    webSocketFactory: wsFactory,
    reauthIntervalMs: 0,
    autoReconnect: false,
    fetchFn: makeTicketFetch("-", 0),
  });

  try {
    await shellStore.connect();
    await waitFor(() => shellStore.getSnapshot().hostOnline && shellStore.getSnapshot().projects.length === 1);

    // 1. Missing baseRef on worktree launch MUST fail closed before hitting the Broker.
    await assert.rejects(
      () =>
        shellStore.launchThread({
          projectId: "proj-alpha",
          workspaceStrategy: { type: "worktree", branch: "feat/no-base", baseRef: "   " },
          autoSelect: false,
        }),
      (err: unknown) => err instanceof SessionClientError && err.code === "invalid_request",
    );
    assert.equal(rpcCalls.some((c) => c.method === "orchestration.launchThread"), false);

    // 1b. Worktree launch with repository OUTSIDE allowed_workspace_roots MUST be rejected by HostBroker!
    const outsideDir = join(root, "outside-repo");
    mkdirSync(outsideDir, { recursive: true });
    await assert.rejects(
      () =>
        shellStore.launchThread({
          projectId: "proj-alpha",
          provider: "antigravity",
          model: "gemini-3-pro",
          workspaceStrategy: {
            type: "worktree",
            branch: "feat/outside-repo",
            baseRef: "origin/main",
            repositories: [{ path: resolve(outsideDir) }],
          },
          autoSelect: false,
        }),
      (err: unknown) =>
        err instanceof SessionClientError &&
        err.code === "command_rejected" &&
        err.serverCode === "workspace_path_outside_roots",
    );
    assert.equal(rpcCalls.some((c) => c.method === "orchestration.launchThread"), false);

    // 2. Valid worktree launch with baseRef + deduplicated tracked repositories succeeds end-to-end.
    const launched = await shellStore.launchThread({
      projectId: "proj-alpha",
      workspaceStrategy: {
        type: "worktree",
        branch: "feat/tracked-repos",
        baseRef: "origin/main",
        startFromOrigin: true,
        repositories: [{ path: resolve(apiDir) }, { path: resolve(webDir) }, { path: resolve(apiDir) }],
    },
    provider: "antigravity",
    model: "gemini-3-pro",
    runtimeMode: "auto",
    autoSelect: false,
  });
    assert.equal(launched.threadId, "thr-wt-99");
    const launchRpc = rpcCalls.find((c) => c.method === "orchestration.launchThread");
    assert.ok(launchRpc);
    assert.deepEqual(launchRpc.params.workspaceStrategy, {
      type: "worktree",
      branch: "feat/tracked-repos",
      baseRef: "origin/main",
      startFromOrigin: true,
      repositories: [{ path: await realpath(apiDir) }, { path: await realpath(webDir) }],
    });

    // 3. switchProvider sends canonical upstream array options through HostBroker to EngineAdapter.
    await shellStore.switchProvider(
      {
        provider: "antigravity",
        model: "gemini-3-pro",
        runtimeMode: "auto",
        interactionMode: "default",
        options: { thought_level: "high" },
      },
      "thr-wt-99",
    );
    const dispatchRpc = rpcCalls.find(
      (c) => c.method === "orchestration.dispatchCommand" && c.params.type === "provider.switch",
    );
    assert.ok(dispatchRpc);
    const modelSel = dispatchRpc.params.modelSelection as Record<string, unknown>;
    assert.deepEqual(modelSel.options, [{ id: "thought_level", value: "high" }]);

    // 4. Static UI wiring checks for Web & Mobile worktree launch.
    const shellRoot = resolve(import.meta.dirname, "..");
    const webDialogSrc = readFileSync(
      join(shellRoot, "apps/web/src/agent-dm/LaunchHostThreadDialog.tsx"),
      "utf8",
    );
    const mobileThreadSrc = readFileSync(
      join(shellRoot, "apps/mobile/src/MobileAgentThreadView.tsx"),
      "utf8",
    );
    const mobileLaunchSheetSrc = readFileSync(
      join(shellRoot, "apps/mobile/src/components/agent/LaunchHostThreadSheet.tsx"),
      "utf8",
    );
    const mobileLaunchFenceSrc = readFileSync(
      join(shellRoot, "apps/mobile/src/lib/agent-thread-fence.ts"),
      "utf8",
    );
    assert.match(webDialogSrc, /baseRef\.trim\(\)\.length > 0/);
    assert.match(webDialogSrc, /data-launch-repo-path=/);
    assert.match(mobileThreadSrc, /<LaunchHostThreadSheet\b/);
    assert.match(mobileLaunchSheetSrc, /listVcsRefs/);
    assert.match(mobileLaunchSheetSrc, /baseRef:\s*validation\.resolvedBaseRef!/);
    assert.match(mobileLaunchFenceSrc, /if \(!resolvedBaseRef\)/);
  } finally {
    shellStore.dispose();
    desktopManager.closeAll("test_done");
    await ipcServer.close();
    broker.close();
    await rm(root, { recursive: true, force: true });
  }
});

test("OwnerSessionRegistry autoConnectHostShells discovers unopened thread pending requests into Waiting on you, deduplicates by (deviceId, requestId), responds directly, and opens 0 sockets when unpaired", async () => {
  const ownerKp = await generateOwnerControlKeyPair("key-waiting-1");
  const ownerSigner = createWebCryptoOwnerControlKeySigner(ownerKp.metadata, ownerKp.privateKey);

  // 1. Unpaired browser (`localControlKey === null`, no signer): 0 host shell sockets opened!
  let unpairedSocketCount = 0;
  const unpairedRegistry = new OwnerSessionRegistry({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    workspaceId: WS_ID,
    pinned: createPinned(),
    controlKeyStore: new MemoryControlKeyStore(),
    autoConnectHostShells: true,
    webSocketFactory: () => {
      unpairedSocketCount += 1;
      return new FakeRelaySocket(() => {});
    },
    getAccessToken: async () => "jwt-token",
    fetchFn: async () => new Response(JSON.stringify({}), { status: 200 }),
  });
  unpairedRegistry.syncDirectory({
    devices: [makeDevice()],
    bindings: [makeBinding()],
    hostFingerprints: {},
  });
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(unpairedSocketCount, 0);
  unpairedRegistry.dispose();

  // 2. Paired owner with autoConnectHostShells: 1 host shell WS, 0 binding WSs!
  let openedSockets = 0;
  const respondedCommands: Array<Record<string, unknown>> = [];
  const sockets: FakeRelaySocket[] = [];
  const wsFactory: RelayWebSocketFactory = () => {
    openedSockets += 1;
    const sock = new FakeRelaySocket((frame, self) => {
      if (frame.type === "auth") {
        self.deliver({
          type: "auth_ok",
          lane: "owner",
          role: "viewer",
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: "-",
          binding_epoch: 0,
          host_online: true,
        });
        return;
      }
      if (frame.type === "hello") {
        const bId = String(frame.binding_id ?? "-");
        const bEpoch = Number(frame.binding_epoch ?? 0);
        self.deliver({
          type: "hello_ack",
          hello_id: frame.hello_id,
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: bId,
          binding_epoch: bEpoch,
          payload: {
            hello_id: frame.hello_id,
            host_online: true,
            server_time_ms: Date.now(),
          },
        });
        // Push shell snapshot announcing an UNOPENED scheduled thread with an open approval!
        if (bId === "-") {
          self.deliver({
            type: "ThreadSnapshot",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: "-",
            binding_epoch: 0,
            payload: {
              type: "orchestration_v2_shell_item",
              device_id: DEVICE_ID,
              binding_id: "-",
              binding_epoch: 0,
              item: {
                kind: "snapshot",
                snapshotSequence: 2,
                snapshot: {
                  snapshotSequence: 2,
                  projects: [{ id: "proj-beta", title: "Beta", workspaceRoot: "/repo/beta" }],
                  threads: [
                    {
                      id: "thr-sched-2",
                      projectId: "proj-beta",
                      title: "Nightly Deploy",
                      kind: "scheduled",
                      updatedAt: "2026-12-03T18:05:00.000Z",
                      pendingRuntimeRequest: {
                        id: "req-unopened-1",
                        kind: "approval",
                        createdAt: "2026-12-03T18:05:00.000Z",
                        blocking: true,
                      },
                    },
                  ],
                  archivedThreads: [],
                },
              },
            },
          });
        }
        return;
      }
      if (frame.type === "OwnerCommand") {
        const env = frame.payload as Record<string, unknown>;
        const cmdId = String(env.command_id);
        const cmdKind = String(env.command_kind);
        const bId = String(env.binding_id ?? "-");
        const bEpoch = Number(env.binding_epoch ?? 0);
        const payload = JSON.parse(String(env.canonical_payload_utf8)) as Record<string, unknown>;
        if (cmdKind === "orchestration.read" && payload.method === "orchestration.getThreadProjection") {
          self.deliver({
            type: "CommandAck",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: bId,
            binding_epoch: bEpoch,
            payload: {
              ok: true,
              command_id: cmdId,
              ack: {
                command_id: cmdId,
                result: {
                  snapshotSequence: 5,
                  projection: {
                    thread: {
                      id: "thr-sched-2",
                      projectId: "proj-beta",
                      title: "Nightly Deploy",
                    },
                    runtimeRequests: [
                      {
                        id: "req-unopened-1",
                        kind: "approval",
                        status: "pending",
                        toolName: "shell.exec",
                        title: "Run database backup",
                        createdAt: "2026-12-03T18:05:00.000Z",
                      },
                    ],
                  },
                },
              },
            },
          });
          return;
        }
        if (cmdKind === "runtimeRequest.respond") {
          respondedCommands.push(payload);
          self.deliver({
            type: "CommandAck",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: bId,
            binding_epoch: bEpoch,
            payload: {
              ok: true,
              command_id: cmdId,
              ack: { command_id: cmdId, result: { ok: true } },
            },
          });
          return;
        }
        self.deliver({
          type: "CommandAck",
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: bId,
          binding_epoch: bEpoch,
          payload: { ok: true, command_id: cmdId, ack: { command_id: cmdId, result: {} } },
        });
      }
    });
    sockets.push(sock);
    return sock;
  };

  const registry = new OwnerSessionRegistry({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    relayUrl: "wss://api.commonswarm.example/relay/v1",
    workspaceId: WS_ID,
    pinned: createPinned(),
    controlKeyStore: new MemoryControlKeyStore(),
    signer: ownerSigner,
    autoConnectBindings: false,
    autoConnectHostShells: true,
    webSocketFactory: wsFactory,
    getAccessToken: async () => "jwt-token",
    fetchFn: makeTicketFetch("-", 0),
  });

  try {
    const bindingB = makeBinding({
      bindingId: BINDING_B_ID,
      principalId: PRINCIPAL_B_ID,
      engineProjectId: "proj-beta",
    });
    registry.syncDirectory({
      devices: [makeDevice()],
      bindings: [makeBinding(), bindingB],
      hostFingerprints: {},
    });

    await waitFor(() => registry.getSnapshot().waitingItems.length === 1);
    assert.equal(registry.getActiveSocketCount(), 0, "Binding sockets stay lazy (0)");
    assert.equal(registry.getActiveHostShellCount(), 1, "Exactly 1 host shell socket per device");
    assert.equal(openedSockets, 1);

    const discovered = registry.getSnapshot().waitingItems[0]!;
    assert.equal(discovered.requestId, "req-unopened-1");
    assert.equal(discovered.threadId, "thr-sched-2");
    assert.equal(discovered.threadTitle, "Nightly Deploy");
    assert.equal(discovered.principalId, PRINCIPAL_B_ID);
    const parsedHostBinding = parseHostWaitingBindingId(discovered.bindingId);
    assert.deepEqual(parsedHostBinding, { deviceId: DEVICE_ID, threadId: "thr-sched-2" });

    // Deduplication check: if a concrete AgentThreadStore ALSO holds the same (deviceId, requestId),
    // collectOwnerWaitingMirrorItems & mergeOwnerWaitingItems collapse to 1 item without duplication!
    const roster: readonly AgentSeatRecord[] = [
      {
        principalId: PRINCIPAL_B_ID,
        name: "Beta Lead",
        ownerUserId: OWNER_ID,
      } as AgentSeatRecord,
    ];
    const duplicateBindingState = {
      binding: bindingB,
      device: makeDevice(),
      mode: "live_owner" as const,
      fallbackReason: null,
      connected: true,
      hostOnline: true,
      lastSeenAt: null,
      clockSkewMs: 0,
      engineSeq: 5,
      activeThreadId: "thr-sched-2",
      activeRunId: null,
      runState: "ready" as const,
      modelSelection: null,
      nativeProjection: null,
      items: [],
      toolActivities: [],
      diffHunks: [],
      pendingApprovals: [discovered.approval!],
      pendingUserInputs: [],
      pendingSecrets: [],
      queuedTurns: [],
      subagents: [],
      linkedPrs: [],
      hasMoreOnHost: false,
      offlineQueue: [],
      lastError: null,
    };
    const deduped = collectOwnerWaitingMirrorItems([
      duplicateBindingState,
      ...registry.getAllHostShellStores(),
    ]);
    assert.equal(deduped.length, 1);
    assert.equal(deduped[0]!.bindingId, BINDING_B_ID);
    assert.equal(deduped[0]!.threadTitle, "Nightly Deploy");

    const enriched = mergeOwnerWaitingItems({
      sources: [...registry.getAllStores(), ...registry.getAllHostShellStores()],
      viewerUserId: OWNER_ID,
      workspaceId: WS_ID,
      roster,
      devices: [makeDevice()],
    });
    assert.equal(enriched.length, 1);
    assert.equal(enriched[0]!.agentName, "Beta Lead");
    assert.equal(enriched[0]!.threadTitle, "Nightly Deploy");

    // Answer the unopened thread approval directly from cold Waiting on you!
    await registry.respondApproval(discovered.bindingId, "req-unopened-1", "approve");
    assert.equal(respondedCommands.length, 1);
    assert.deepEqual(respondedCommands[0], {
      thread_id: "thr-sched-2",
      request_id: "req-unopened-1",
      decision: "approve",
    });
    assert.equal(registry.getSnapshot().waitingItems.length, 0, "Cleared immediately post-ACK");
  } finally {
    registry.dispose();
  }
});

test("cursor-based history paging in HostDeviceShellStore & AgentThreadStore preserves live events and falls back cleanly on older Brokers", async () => {
  const ownerKp = await generateOwnerControlKeyPair("key-paging-1");
  const ownerSigner = createWebCryptoOwnerControlKeySigner(ownerKp.metadata, ownerKp.privateKey);

  // --- Part A: Cursor-based paging preserves prepended items across live events ---
  let activeSock: FakeRelaySocket | null = null;
  const readMethods: Array<{ readonly method: string; readonly params: Record<string, unknown> }> = [];
  let rejectHistoryPage = false;

  const wsFactory: RelayWebSocketFactory = () => {
    const sock = new FakeRelaySocket((frame, self) => {
      if (frame.type === "auth") {
        const isBinding = String(frame.ticket ?? "").includes(BINDING_A_ID);
        self.deliver({
          type: "auth_ok",
          lane: "owner",
          role: "viewer",
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: isBinding ? BINDING_A_ID : "-",
          binding_epoch: isBinding ? 1 : 0,
          host_online: true,
        });
        return;
      }
      if (frame.type === "hello") {
        const bId = String(frame.binding_id ?? "-");
        const bEpoch = Number(frame.binding_epoch ?? 0);
        self.deliver({
          type: "hello_ack",
          hello_id: frame.hello_id,
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: bId,
          binding_epoch: bEpoch,
          payload: {
            hello_id: frame.hello_id,
            host_online: true,
            server_time_ms: Date.now(),
          },
        });
        if (bId === "-") {
          self.deliver({
            type: "ThreadSnapshot",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: "-",
            binding_epoch: 0,
            payload: {
              type: "orchestration_v2_shell_item",
              device_id: DEVICE_ID,
              binding_id: "-",
              binding_epoch: 0,
              item: {
                kind: "snapshot",
                snapshotSequence: 1,
                snapshot: {
                  snapshotSequence: 1,
                  projects: [{ id: "proj-alpha", title: "Alpha" }],
                  threads: [{ id: "thr-big", projectId: "proj-alpha", title: "Big Thread" }],
                  archivedThreads: [],
                },
              },
            },
          });
        } else {
          self.deliver({
            type: "ThreadSnapshot",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: BINDING_A_ID,
            binding_epoch: 1,
            payload: {
              type: "orchestration_v2_thread_item",
              device_id: DEVICE_ID,
              binding_id: BINDING_A_ID,
              binding_epoch: 1,
              thread_id: "thr-big",
              item: {
                kind: "snapshot",
                snapshotSequence: 10,
                historyCursor: "cur-1",
                hasMoreHistory: true,
                projection: {
                  thread: { id: "thr-big", projectId: "proj-alpha", title: "Big Thread" },
                  messages: [
                    { id: "msg-3", role: "user", text: "Recent message", createdAt: "2026-12-03T18:03:00.000Z" },
                  ],
                },
              },
            },
          });
        }
        return;
      }
      if (frame.type === "OwnerCommand") {
        const env = frame.payload as Record<string, unknown>;
        const cmdId = String(env.command_id);
        const cmdKind = String(env.command_kind);
        const bId = String(env.binding_id ?? "-");
        const bEpoch = Number(env.binding_epoch ?? 0);
        const payload = JSON.parse(String(env.canonical_payload_utf8)) as Record<string, unknown>;
        if (cmdKind === "orchestration.subscribeThread") {
          self.deliver({
            type: "CommandAck",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: bId,
            binding_epoch: bEpoch,
            payload: { ok: true, command_id: cmdId, ack: { command_id: cmdId, result: {} } },
          });
          self.deliver({
            type: "ThreadSnapshot",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: "-",
            binding_epoch: 0,
            payload: {
              type: "orchestration_v2_thread_item",
              device_id: DEVICE_ID,
              binding_id: "-",
              binding_epoch: 0,
              thread_id: "thr-big",
              item: {
                kind: "snapshot",
                snapshotSequence: 10,
                historyCursor: "cur-1",
                hasMoreHistory: true,
                projection: {
                  thread: { id: "thr-big", projectId: "proj-alpha", title: "Big Thread" },
                  messages: [
                    { id: "msg-3", role: "user", text: "Recent message", createdAt: "2026-12-03T18:03:00.000Z" },
                  ],
                },
              },
            },
          });
          return;
        }
        if (cmdKind === "orchestration.read") {
          const method = String(payload.method ?? "");
          const params = (payload.params ?? {}) as Record<string, unknown>;
          readMethods.push({ method, params });
          if (method === "orchestration.getThreadHistoryPage") {
            if (rejectHistoryPage) {
              self.deliver({
                type: "CommandAck",
                device_id: DEVICE_ID,
                device_generation: 1,
                binding_id: bId,
                binding_epoch: bEpoch,
                payload: {
                  ok: false,
                  command_id: cmdId,
                  error: {
                    code: "method_not_allowed",
                    message: "Method orchestration.getThreadHistoryPage is not allowed",
                  },
                },
              });
              return;
            }
            self.deliver({
              type: "CommandAck",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: bId,
              binding_epoch: bEpoch,
              payload: {
                ok: true,
                command_id: cmdId,
                ack: {
                  command_id: cmdId,
                  result: {
                    snapshotSequence: 10,
                    nextCursor: null,
                    hasMoreHistory: false,
                    items: [
                      {
                        type: "message",
                        id: "msg-1",
                        role: "user",
                        text: "Earlier message 1",
                        createdAt: "2026-12-03T18:01:00.000Z",
                      },
                      {
                        type: "message",
                        id: "msg-2",
                        role: "assistant",
                        text: "Earlier reply 2",
                        createdAt: "2026-12-03T18:02:00.000Z",
                      },
                    ],
                  },
                },
              },
            });
            return;
          }
          if (method === "orchestration.getThreadProjection") {
            self.deliver({
              type: "CommandAck",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: bId,
              binding_epoch: bEpoch,
              payload: {
                ok: true,
                command_id: cmdId,
                ack: {
                  command_id: cmdId,
                  result: {
                    snapshotSequence: 10,
                    projection: {
                      thread: { id: "thr-big", projectId: "proj-alpha", title: "Big Thread" },
                      messages: [
                        { id: "msg-0", role: "user", text: "Full fallback message", createdAt: "2026-12-03T18:00:00.000Z" },
                        { id: "msg-3", role: "user", text: "Recent message", createdAt: "2026-12-03T18:03:00.000Z" },
                      ],
                    },
                  },
                },
              },
            });
            return;
          }
        }
        self.deliver({
          type: "CommandAck",
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: bId,
          binding_epoch: bEpoch,
          payload: { ok: true, command_id: cmdId, ack: { command_id: cmdId, result: {} } },
        });
      }
    });
    activeSock = sock;
    return sock;
  };

  // Test HostDeviceShellStore cursor paging + live event preservation.
  const shellStore = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    relayUrl: "wss://api.commonswarm.example/relay/v1",
    pinned: createPinned(),
    expectedWorkspaceId: WS_ID,
    device: makeDevice(),
    getAccessToken: async () => "jwt-token",
    controlKeyStore: new MemoryControlKeyStore(),
    signer: ownerSigner,
    webSocketFactory: wsFactory,
    reauthIntervalMs: 0,
    autoReconnect: false,
    fetchFn: makeTicketFetch("-", 0),
  });

  try {
    await shellStore.connect();
    await waitFor(() => shellStore.getSnapshot().hostOnline);
    await shellStore.selectThread("thr-big");
    await waitFor(() => shellStore.getSnapshot().items.length === 1);
    assert.equal(shellStore.getSnapshot().hasMoreOnHost, true);

    const loaded = await shellStore.loadEarlierHistory();
    assert.equal(loaded, true);
    assert.equal(readMethods.at(-1)?.method, "orchestration.getThreadHistoryPage");
    assert.deepEqual(readMethods.at(-1)?.params, { threadId: "thr-big", cursor: "cur-1" });
    assert.deepEqual(
      shellStore.getSnapshot().items.map((i) => i.itemId),
      ["msg-1", "msg-2", "msg-3"],
    );
    assert.equal(shellStore.getSnapshot().hasMoreOnHost, false);

    // Live event arrives after cursor paging: prepended historical messages stay intact!
    activeSock!.deliver({
      type: "ThreadDelta",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: "-",
      binding_epoch: 0,
      payload: {
        type: "orchestration_v2_thread_item",
        device_id: DEVICE_ID,
        binding_id: "-",
        binding_epoch: 0,
        thread_id: "thr-big",
        item: {
          kind: "event",
          sequence: 11,
          event: {
            type: "message.updated",
            threadId: "thr-big",
            occurredAt: "2026-12-03T18:04:00.000Z",
            payload: {
              id: "msg-4",
              role: "assistant",
              text: "Live reply",
              streaming: false,
              createdAt: "2026-12-03T18:04:00.000Z",
            },
          },
        },
      },
    });
    await waitFor(() => shellStore.getSnapshot().items.length === 4);
    assert.deepEqual(
      shellStore.getSnapshot().items.map((i) => i.itemId),
      ["msg-1", "msg-2", "msg-3", "msg-4"],
    );
  } finally {
    shellStore.dispose();
  }

  // --- Part B: AgentThreadStore falls back cleanly to getThreadProjection on older Brokers ---
  rejectHistoryPage = true;
  readMethods.length = 0;

  const bindingStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    relayUrl: "wss://api.commonswarm.example/relay/v1",
    pinned: createPinned(),
    expectedWorkspaceId: WS_ID,
    binding: makeBinding({ inboxThreadId: "thr-big", engineThreadId: "thr-big" }),
    device: makeDevice(),
    getAccessToken: async () => "jwt-token",
    controlKeyStore: new MemoryControlKeyStore(),
    signer: ownerSigner,
    webSocketFactory: wsFactory,
    reauthIntervalMs: 0,
    autoReconnect: false,
    fetchFn: makeTicketFetch(BINDING_A_ID, 1),
  });

  try {
    await bindingStore.connect();
    await waitFor(() => bindingStore.getSnapshot().items.length === 1);
    assert.equal(bindingStore.getSnapshot().hasMoreOnHost, true);

    const loadedFallback = await bindingStore.loadEarlierHistory();
    assert.equal(loadedFallback, true);
    assert.deepEqual(
      readMethods.map((m) => m.method),
      ["orchestration.getThreadHistoryPage", "orchestration.getThreadProjection"],
    );
    assert.deepEqual(
      bindingStore.getSnapshot().items.map((i) => i.itemId),
      ["msg-0", "msg-3"],
    );
  } finally {
    bindingStore.dispose();
  }
});

test("HostDeviceShellStore background hydration rejects mismatched thread IDs, ignores unadvertised prompts, and fences held responses after shell changes", async () => {
  const ownerKp = await generateOwnerControlKeyPair("key-hydrate-fence-1");
  const ownerSigner = createWebCryptoOwnerControlKeySigner(ownerKp.metadata, ownerKp.privateKey);

  let sockRef: FakeRelaySocket | null = null;
  let heldProjectionReply: (() => void) | null = null;
  let hydrationMode: "mismatch_thread" | "extra_unadvertised" | "held_then_cleared" = "mismatch_thread";

  const sendShellFrame = (
    sock: FakeRelaySocket,
    seq: number,
    pendingReq: { readonly id: string; readonly kind: string; readonly createdAt: string } | null,
  ) => {
    sock.deliver({
      type: "ThreadSnapshot",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: "-",
      binding_epoch: 0,
      payload: {
        type: "orchestration_v2_shell_item",
        device_id: DEVICE_ID,
        binding_id: "-",
        binding_epoch: 0,
        item: {
          kind: "snapshot",
          snapshotSequence: seq,
          snapshot: {
            snapshotSequence: seq,
            projects: [{ id: "proj-beta", title: "Beta", workspaceRoot: "/repo/beta" }],
            threads: [
              {
                id: "thr-bg-1",
                projectId: "proj-beta",
                title: "Background Thread",
                kind: "scheduled",
                updatedAt: "2026-12-03T18:10:00.000Z",
                pendingRuntimeRequest: pendingReq,
              },
            ],
            archivedThreads: [],
          },
        },
      },
    });
  };

  let readCount = 0;
  const wsFactory: RelayWebSocketFactory = () => {
    const sock = new FakeRelaySocket((frame, self) => {
      if (frame.type === "auth") {
        self.deliver({
          type: "auth_ok",
          lane: "owner",
          role: "viewer",
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: "-",
          binding_epoch: 0,
          host_online: true,
        });
        return;
      }
      if (frame.type === "hello") {
        self.deliver({
          type: "hello_ack",
          hello_id: frame.hello_id,
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: "-",
          binding_epoch: 0,
          payload: {
            hello_id: frame.hello_id,
            host_online: true,
            server_time_ms: Date.now(),
          },
        });
        // Case 1: advertise req-mismatch-1, but getThreadProjection returns a DIFFERENT thread.id!
        sendShellFrame(self, 1, {
          id: "req-mismatch-1",
          kind: "approval",
          createdAt: "2026-12-03T18:10:00.000Z",
        });
        return;
      }
      if (frame.type === "OwnerCommand") {
        const env = frame.payload as Record<string, unknown>;
        const cmdId = String(env.command_id);
        const cmdKind = String(env.command_kind);
        const payload = JSON.parse(String(env.canonical_payload_utf8)) as Record<string, unknown>;
        if (cmdKind === "orchestration.read" && payload.method === "orchestration.getThreadProjection") {
          readCount += 1;
          if (hydrationMode === "mismatch_thread") {
            self.deliver({
              type: "CommandAck",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: "-",
              binding_epoch: 0,
              payload: {
                ok: true,
                command_id: cmdId,
                ack: {
                  command_id: cmdId,
                  result: {
                    snapshotSequence: 2,
                    projection: {
                      thread: { id: "thr-WRONG-THREAD", projectId: "proj-beta", title: "Other" },
                      runtimeRequests: [
                        {
                          id: "req-mismatch-1",
                          kind: "approval",
                          status: "pending",
                          title: "Wrong thread approval",
                          createdAt: "2026-12-03T18:10:00.000Z",
                        },
                      ],
                    },
                  },
                },
              },
            });
            return;
          }
          if (hydrationMode === "extra_unadvertised") {
            self.deliver({
              type: "CommandAck",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: "-",
              binding_epoch: 0,
              payload: {
                ok: true,
                command_id: cmdId,
                ack: {
                  command_id: cmdId,
                  result: {
                    snapshotSequence: 3,
                    projection: {
                      thread: { id: "thr-bg-1", projectId: "proj-beta", title: "Background Thread" },
                      runtimeRequests: [
                        {
                          id: "req-advertised-2",
                          kind: "approval",
                          status: "pending",
                          title: "Advertised approval",
                          createdAt: "2026-12-03T18:11:00.000Z",
                        },
                        {
                          id: "req-unadvertised-stale",
                          kind: "approval",
                          status: "pending",
                          title: "Unadvertised stale prompt",
                          createdAt: "2026-12-03T18:09:00.000Z",
                        },
                      ],
                    },
                  },
                },
              },
            });
            return;
          }
          if (hydrationMode === "held_then_cleared") {
            heldProjectionReply = () => {
              self.deliver({
                type: "CommandAck",
                device_id: DEVICE_ID,
                device_generation: 1,
                binding_id: "-",
                binding_epoch: 0,
                payload: {
                  ok: true,
                  command_id: cmdId,
                  ack: {
                    command_id: cmdId,
                    result: {
                      snapshotSequence: 4,
                      projection: {
                        thread: { id: "thr-bg-1", projectId: "proj-beta", title: "Background Thread" },
                        runtimeRequests: [
                          {
                            id: "req-held-3",
                            kind: "approval",
                            status: "pending",
                            title: "Late held approval",
                            createdAt: "2026-12-03T18:12:00.000Z",
                          },
                        ],
                      },
                    },
                  },
                },
              });
            };
            return;
          }
        }
        self.deliver({
          type: "CommandAck",
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: "-",
          binding_epoch: 0,
          payload: { ok: true, command_id: cmdId, ack: { command_id: cmdId, result: {} } },
        });
      }
    });
    sockRef = sock;
    return sock;
  };

  const shellStore = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    relayUrl: "wss://api.commonswarm.example/relay/v1",
    pinned: createPinned(),
    expectedWorkspaceId: WS_ID,
    device: makeDevice(),
    getAccessToken: async () => "jwt-token",
    controlKeyStore: new MemoryControlKeyStore(),
    signer: ownerSigner,
    webSocketFactory: wsFactory,
    reauthIntervalMs: 0,
    autoReconnect: false,
    fetchFn: makeTicketFetch("-", 0),
  });

  try {
    await shellStore.connect();
    await waitFor(() => readCount === 1);
    await new Promise((r) => setTimeout(r, 30));
    // Case 1: Mismatched thread.id in projection MUST NOT publish any waiting items!
    assert.equal(shellStore.getPendingWaitingItems().length, 0);

    // Case 2: Projection has both advertised req-advertised-2 and unrelated req-unadvertised-stale.
    // ONLY req-advertised-2 may be published!
    hydrationMode = "extra_unadvertised";
    sendShellFrame(sockRef!, 2, {
      id: "req-advertised-2",
      kind: "approval",
      createdAt: "2026-12-03T18:11:00.000Z",
    });
    await waitFor(() => shellStore.getPendingWaitingItems().length === 1);
    assert.deepEqual(
      shellStore.getPendingWaitingItems().map((i) => i.requestId),
      ["req-advertised-2"],
    );

    // Case 3: Held hydration for req-held-3 returns AFTER shell clears pendingRuntimeRequest -> MUST be dropped!
    hydrationMode = "held_then_cleared";
    sendShellFrame(sockRef!, 3, {
      id: "req-held-3",
      kind: "approval",
      createdAt: "2026-12-03T18:12:00.000Z",
    });
    await waitFor(() => heldProjectionReply !== null);
    assert.equal(shellStore.getPendingWaitingItems().length, 0, "Old req-advertised-2 pruned on shell change");

    // Shell clears pendingRuntimeRequest while req-held-3 hydration is still in flight.
    sendShellFrame(sockRef!, 4, null);
    heldProjectionReply!();
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(shellStore.getPendingWaitingItems().length, 0, "Late held hydration must not publish cleared request");
  } finally {
    shellStore.dispose();
  }
});
