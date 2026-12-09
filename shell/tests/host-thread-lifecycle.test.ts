/**
 * PR-N4 Comprehensive Verification Suite:
 * - Pure `normalizeHostVcsRefs`, enriched `LinkedPr` (`host`, `checksState`, `watching`,
 *   `failedChecks`), `HostThreadSummary.settled`, and `normalizeLinkedPrs` strict HTTPS + CI/watch metadata.
 * - Real cross-layer `HostBroker` + `BrokerIpcServer` + `DesktopSessionTransportManager` +
 *   `HostDeviceShellStore` + `AgentThreadStore` interop:
 *   - `vcs.listRefs` workspace boundary enforcement (allowed root succeeds, outside root fails closed 403,
 *     binding-scoped `vcs.listRefs` fails closed 403).
 *   - Full worktree thread launch (`workspaceStrategy: { type: "worktree", branch, baseRef, startFromOrigin }`).
 *   - Thread organization (`renameThread`, `forkThread`, `pinThread`, `settleThread`, `archiveThread`).
 *   - Queue editing (`queued-run.edit`) & promote-to-steer (`queued-message.promote-to-steer`, failing
 *     closed when no active run exists).
 *   - PR watch toggle (`thread.pull-request.watch`).
 */
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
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
import { normalizeLinkedPrs } from "../apps/web/src/agent-dm/model.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import {
  AgentThreadStore,
  HostDeviceShellStore,
  MemoryControlKeyStore,
  canCommitPostActionNavigation,
  createWebCryptoOwnerControlKeySigner,
  deriveHostProjectsAndThreads,
  deriveStatePatchFromNativeProjection,
  generateOwnerControlKeyPair,
  normalizeHostVcsRefs,
  normalizeNativeProjection,
  normalizeNativeShellSnapshot,
  type AgentThreadBindingDescriptor,
  type HostDeviceDescriptor,
  type HostThreadNavigationToken,
} from "../packages/session-client/src/index.ts";

const API_URL = "https://api.commonswarm.example";
const ANON_KEY = "anon-public-key-n4";
const OWNER_ID = "10000000-0000-4000-8000-000000000044";
const WS_ID = "20000000-0000-4000-8000-000000000044";
const DEVICE_ID = "30000000-0000-4000-8000-000000000044";
const BINDING_ID = "40000000-0000-4000-8000-000000000044";
const PRINCIPAL_ID = "50000000-0000-4000-8000-000000000044";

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

test("normalizeHostVcsRefs, enriched LinkedPr projection, normalizeLinkedPrs, and HostThreadSummary.settled work cleanly", () => {
  const refs = normalizeHostVcsRefs({
    refs: [
      { name: "origin/main", kind: "remote" },
      { name: "feat/a", kind: "local" },
      { name: "main", kind: "local", isCurrent: true, worktreePath: "/repo" },
      { name: "main", kind: "local" }, // duplicate
    ],
  });
  assert.equal(refs.length, 3);
  assert.equal(refs[0]!.name, "main");
  assert.equal(refs[0]!.isCurrent, true);
  assert.equal(refs[1]!.name, "feat/a");
  assert.equal(refs[2]!.name, "origin/main");
  assert.equal(refs[2]!.kind, "remote");

  const proj = normalizeNativeProjection(
    {
      thread: {
        id: "thr-pr",
        pullRequests: [
          {
            host: "github.com",
            repository: "acme/demo",
            number: 876,
            url: "https://github.com/acme/demo/pull/876",
            snapshot: {
              state: "open",
              title: "Rich transcript",
              isDraft: false,
              checksState: "failing",
              reviewDecision: "approved",
            },
            watch: {
              startedAt: "2026-12-03T12:00:00.000Z",
              failedChecks: ["server-suite"],
              passed: false,
              until: "merged",
            },
          },
          {
            host: "evil.example",
            repository: "acme/demo",
            number: 999,
            url: "javascript:alert(1)",
            snapshot: { state: "open", checksState: "passing" },
          },
        ],
      },
    },
    "thr-pr",
  );

  const derived = deriveStatePatchFromNativeProjection(proj, OWNER_ID);
  assert.equal(derived.linkedPrs.length, 2);
  assert.equal(derived.linkedPrs[0]!.host, "github.com");
  assert.equal(derived.linkedPrs[0]!.checksState, "failing");
  assert.equal(derived.linkedPrs[0]!.watching, true);
  assert.equal(derived.linkedPrs[0]!.watchUntil, "merged");
  assert.deepEqual(derived.linkedPrs[0]!.failedChecks, ["server-suite"]);

  const normalized = normalizeLinkedPrs(derived.linkedPrs);
  assert.equal(normalized[0]!.safeUrl, "https://github.com/acme/demo/pull/876");
  assert.equal(normalized[0]!.checksState, "failing");
  assert.equal(normalized[0]!.watching, true);
  assert.deepEqual(normalized[0]!.failedChecks, ["server-suite"]);
  assert.equal(normalized[1]!.safeUrl, null, "javascript: URL must remain blocked");

  const shellSnap = normalizeNativeShellSnapshot({
    snapshotSequence: 2,
    projects: [{ id: "p1", title: "CS", workspaceRoot: "/repo", defaultBranch: "main" }],
    threads: [
      {
        id: "t-settled",
        projectId: "p1",
        title: "Done thread",
        status: "idle",
        settledOverride: "settled",
        pinnedAt: "2026-12-03T12:00:00.000Z",
        updatedAt: "2026-12-03T12:00:00.000Z",
        createdAt: "2026-12-03T11:00:00.000Z",
      },
    ],
  });
  const { threads } = deriveHostProjectsAndThreads(shellSnap);
  assert.equal(threads[0]!.pinned, true);
  assert.equal(threads[0]!.settled, true);
});

test("HostBroker + HostDeviceShellStore + AgentThreadStore cross-layer vcs.listRefs boundary, worktree launch, thread organization, queue edit/promote, and PR watch", async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), "cs-n4-lifecycle-"));
  const stateDir = join(tmpDir, "state");
  const allowedWorkspace = join(tmpDir, "repo");
  const outsideWorkspace = join(tmpDir, "outside");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  mkdirSync(allowedWorkspace, { recursive: true });
  mkdirSync(outsideWorkspace, { recursive: true });
  const bridgeSock = join(tmpDir, "bridge.sock");
  const ownerSock = join(tmpDir, "owner.sock");
  const currentUid = typeof process.getuid === "function" ? process.getuid() : 0;

  const controlKeyStore = new MemoryControlKeyStore();
  const scope = { origin: API_URL, userId: OWNER_ID };
  const ownerKp = await generateOwnerControlKeyPair("key-n4");
  await controlKeyStore.putControlKey(scope, ownerKp.metadata, ownerKp.privateKey);
  const signer = createWebCryptoOwnerControlKeySigner(ownerKp.metadata, ownerKp.privateKey);

  const identity = generateHostDeviceIdentity({ deviceId: DEVICE_ID, deviceGeneration: 1 });
  const ticketKey = generateRelayTicketSigningKey("kid-n4");

  const rpcCalls: Array<{ method: string; params: Record<string, unknown> }> = [];
  const dispatchedCommands: Array<Record<string, unknown>> = [];

  const activeThreadProjection = {
    thread: {
      id: "thr-main",
      projectId: "proj-cs",
      title: "Main thread",
      modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
      runtimeMode: "approval-required",
      interactionMode: "default",
      pullRequests: [
        {
          host: "github.com",
          repository: "acme/demo",
          number: 876,
          url: "https://github.com/acme/demo/pull/876",
          snapshot: { state: "open", checksState: "pending" },
        },
      ],
    },
    messages: [{ id: "m1", role: "user", text: "Hello", createdAt: "2026-12-03T12:00:00.000Z" }],
    runs: [
      { id: "run-active-1", status: "running", createdAt: "2026-12-03T12:00:00.000Z" },
      { id: "run-queued-1", status: "queued", prompt: "Follow up later", createdAt: "2026-12-03T12:01:00.000Z" },
    ],
    turnItems: [],
    subagents: [],
  };

  const fakeTransport: EngineTransport = {
    async call<TResult = unknown>(method: string, params: Record<string, unknown>): Promise<TResult> {
      const p = params ?? {};
      rpcCalls.push({ method, params: p });
      if (method === "vcs.listRefs") {
        return {
          refs: [
            { name: "origin/main", kind: "remote" },
            { name: "main", kind: "local", isCurrent: true },
            { name: "feat/existing", kind: "local" },
          ],
        } as TResult;
      }
      if (method === "orchestration.launchThread") {
        const requestedId = typeof p.threadId === "string" && p.threadId.trim().length > 0 ? p.threadId.trim() : "thr-launched-wt";
        return { threadId: requestedId } as TResult;
      }
      if (method === "orchestration.dispatchCommand") {
        dispatchedCommands.push(p);
        return { ok: true, threadId: p.targetThreadId ?? p.threadId } as TResult;
      }
      if (method === "orchestration.getThreadProjection") {
        return activeThreadProjection as TResult;
      }
      if (method === "scheduledTasks.list") {
        return { tasks: [], timeZone: "UTC" } as TResult;
      }
      return { ok: true } as TResult;
    },
    async subscribe(method, params, handlers) {
      if (method === "orchestration.subscribeShell") {
        queueMicrotask(() => {
          handlers.onItem({
            kind: "snapshot",
            snapshot: {
              snapshotSequence: 1,
              projects: [
                {
                  id: "proj-cs",
                  title: "CommonSwarm",
                  workspaceRoot: resolve(allowedWorkspace),
                  defaultBranch: "main",
                  createdAt: "2026-12-03T10:00:00.000Z",
                  updatedAt: "2026-12-03T10:00:00.000Z",
                },
              ],
              threads: [
                {
                  id: "thr-main",
                  projectId: "proj-cs",
                  title: "Main thread",
                  status: "running",
                  activeRunId: "run-active-1",
                  worktreePath: resolve(allowedWorkspace),
                  updatedAt: "2026-12-03T12:01:00.000Z",
                  createdAt: "2026-12-03T12:00:00.000Z",
                },
              ],
              archivedThreads: [],
              updatedAt: "2026-12-03T12:01:00.000Z",
            },
          });
        });
        return () => {};
      }
      if (method === "orchestration.subscribeThread") {
        const tid = String(params.threadId ?? "thr-main");
        queueMicrotask(() => {
          handlers.onItem({
            kind: "snapshot",
            snapshotSequence: 3,
            projection: {
              ...activeThreadProjection,
              thread: { ...activeThreadProjection.thread, id: tid },
            },
          });
        });
        return () => {};
      }
      if (method === "scheduledTasks.subscribe") {
        queueMicrotask(() => handlers.onItem({ tasks: [], timeZone: "UTC" }));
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
      allowed_workspace_roots: [resolve(allowedWorkspace)],
      allowed_providers: ["codex"],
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
    label: "Test Client",
  });
  await broker.addOrUpdateLocalBinding({
    binding_id: BINDING_ID,
    binding_epoch: 1,
    primary_workspace_id: WS_ID,
    principal_id: PRINCIPAL_ID,
    engine_env_id: "env-local",
    engine_project_id: "proj-cs",
    engine_thread_id: "thr-main",
    workspace_root: resolve(allowedWorkspace),
    provider: "codex",
    max_runtime_mode: "auto",
    inbound_policy: "owner_only",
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
  const desktopTransport = new DesktopSessionTransportManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    localBrokerSocketPath: ownerSock,
    remoteWebSocketFactory: () => {
      throw new Error("Cloud Relay is offline");
    },
    onSessionEvent: (event) => {
      for (const listener of listeners) listener(event as unknown as { sessionId: string; kind: string });
    },
  });

  const desktopSocketFactory = createDesktopSessionWebSocketFactory(
    {
      openSessionSocket: async (input) => {
        try {
          const data = await desktopTransport.openSession(pinned, {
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
          await desktopTransport.sendSessionFrame(pinned, input.sessionId, input.frameJson);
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
        desktopTransport.closeSession(input.sessionId, input.reason);
        return { ok: true, data: { closed: true } };
      },
      onSessionEvent: (cb) => {
        listeners.add(cb as unknown as (event: { sessionId: string; kind: string }) => void);
        return () => {
          listeners.delete(cb as unknown as (event: { sessionId: string; kind: string }) => void);
        };
      },
    },
    () => ({ loginId: pinned.loginId, workspaceId: WS_ID, viewGeneration: pinned.viewGeneration }),
  );

  const deviceDescriptor: HostDeviceDescriptor = {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    ownerUserId: OWNER_ID,
    label: "Mac Studio",
    identityPubEd25519: identity.identityPubEd25519,
    secretBoxPubX25519: identity.secretBoxPubX25519,
    secretBoxPubSig: identity.secretBoxPubSig,
    capabilities: { providers: ["codex"], platform: "darwin" },
    lastSeenAt: "2026-12-03T12:00:00.000Z",
    revokedAt: null,
  };

  const bindingDescriptor: AgentThreadBindingDescriptor = {
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    ownerUserId: OWNER_ID,
    primaryWorkspaceId: WS_ID,
    principalId: PRINCIPAL_ID,
    engineThreadId: "thr-main",
    inboxThreadId: "thr-main",
    engineProjectId: "proj-cs",
    maxRuntimeMode: "auto",
    inboundPolicy: "owner_only",
    lastSeenAt: "2026-12-03T12:00:00.000Z",
    revokedAt: null,
  };

  const makeTicketFetch = (bindingId: string, bindingEpoch: number) => async () =>
    new Response(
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

  const shellStore = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    relayUrl: "wss://api.commonswarm.example/relay/v1",
    device: deviceDescriptor,
    pinned,
    expectedWorkspaceId: WS_ID,
    controlKeyStore,
    signer,
    getAccessToken: async () => "unused-local-token",
    fetchFn: makeTicketFetch("-", 0),
    webSocketFactory: desktopSocketFactory,
    reauthIntervalMs: 0,
    autoReconnect: false,
  });

  const threadStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    relayUrl: "wss://api.commonswarm.example/relay/v1",
    binding: bindingDescriptor,
    device: deviceDescriptor,
    pinned,
    expectedWorkspaceId: WS_ID,
    controlKeyStore,
    signer,
    getAccessToken: async () => "unused-local-token",
    fetchFn: makeTicketFetch(BINDING_ID, 1),
    webSocketFactory: desktopSocketFactory,
    reauthIntervalMs: 0,
    autoReconnect: false,
  });

  try {
    await shellStore.connect();
    await broker.flushPendingSubscriptions();
    await waitFor(() => shellStore.getSnapshot().hostOnline && shellStore.getSnapshot().threads.length === 1);
    await shellStore.selectThread("thr-main");
    await waitFor(
      () =>
        shellStore.getSnapshot().activeRunId === "run-active-1" &&
        shellStore.getSnapshot().queuedTurns.length === 1 &&
        shellStore.getSnapshot().linkedPrs.length === 1,
    );

    // 1. vcs.listRefs succeeds inside allowed workspace and fails closed outside.
    const refs = await shellStore.listVcsRefs(resolve(allowedWorkspace));
    assert.equal(refs.length, 3);
    assert.equal(refs[0]!.name, "main");
    assert.equal(refs[0]!.isCurrent, true);
    await assert.rejects(() => shellStore.listVcsRefs(resolve(outsideWorkspace)));

    // 2. Full worktree thread launch passes workspaceStrategy + baseRef + prompt.
    const launched = await shellStore.launchThread({
      projectId: "proj-cs",
      cwd: resolve(allowedWorkspace),
      workspaceStrategy: {
        type: "worktree",
        branch: "feat/n4-worktree",
        baseRef: "origin/main",
        startFromOrigin: true,
      },
      title: "N4 Worktree",
      prompt: "Audit PR-N4",
      provider: "codex",
      model: "gpt-5.3-codex",
      runtimeMode: "auto",
      autoSelect: false,
    });
    const launchRpc = rpcCalls.find((c) => c.method === "orchestration.launchThread");
    assert.ok(launchRpc);
    const expectedThreadId =
      typeof launchRpc.params.threadId === "string" && launchRpc.params.threadId.length > 0
        ? launchRpc.params.threadId
        : "thr-launched-wt";
    assert.equal(launched.threadId, expectedThreadId);
    assert.equal(launchRpc.params.title, "N4 Worktree");

    // 3. Thread organization (rename, fork, pin, settle, archive) on HostDeviceShellStore.
    await shellStore.renameThread("Renamed Main");
    await shellStore.forkThread({ sourceThreadId: "thr-main", autoSelect: false });
    await shellStore.pinThread(true);
    await shellStore.settleThread(true);
    await shellStore.archiveThread(true);

    // 4. Queue edit & promote-to-steer + PR watch toggle on HostDeviceShellStore.
    await shellStore.editQueuedTurn("run-queued-1", "Updated queued prompt");
    await shellStore.promoteQueuedTurnToSteer("run-queued-1");
    await shellStore.setPullRequestWatch(
      { host: "github.com", repository: "acme/demo", number: 876 },
      true,
      { until: "checks" },
    );

    const expectedTypes = [
      "thread.metadata.update",
      "thread.fork",
      "thread.pin",
      "thread.settle",
      "thread.archive",
      "queued-run.edit",
      "queued-message.promote-to-steer",
      "thread.pull-request.watch",
    ];
    for (const type of expectedTypes) {
      assert.ok(
        dispatchedCommands.some((cmd) => cmd.type === type),
        `Expected dispatched command type "${type}"`,
      );
    }

    // 5. Binding-scoped AgentThreadStore: rename, pin, settle, editQueuedTurn, promoteQueuedTurnToSteer,
    //    setPullRequestWatch succeed; binding-scoped vcs.listRefs fails closed!
    await threadStore.connect();
    await waitFor(
      () =>
        threadStore.getSnapshot().hostOnline &&
        threadStore.getSnapshot().activeRunId === "run-active-1" &&
        threadStore.getSnapshot().queuedTurns.length === 1,
    );

    await assert.rejects(() =>
      threadStore.readOrchestration("vcs.listRefs", { cwd: resolve(allowedWorkspace) }),
    );
    const beforeBindCount = dispatchedCommands.length;
    await threadStore.renameThread("Inbox Renamed");
    await threadStore.pinThread(false);
    await threadStore.settleThread(false);
    await threadStore.editQueuedTurn("run-queued-1", "Inbox edited queue");
    await threadStore.promoteQueuedTurnToSteer("run-queued-1");
    await threadStore.setPullRequestWatch(
      { repository: "acme/demo", number: 876, url: "https://github.com/acme/demo/pull/876" },
      false,
    );
    const bindTypes = dispatchedCommands.slice(beforeBindCount).map((c) => c.type);
    assert.deepEqual(bindTypes, [
      "thread.metadata.update",
      "thread.unpin",
      "thread.unsettle",
      "queued-run.edit",
      "queued-message.promote-to-steer",
      "thread.pull-request.watch",
    ]);

    // Fail closed if promoting without an active run when explicit targetRunId is empty on another thread.
    await assert.rejects(() =>
      shellStore.promoteQueuedTurnToSteer("run-queued-1", { threadId: "thr-other-no-run" }),
    );
  } finally {
    shellStore.dispose();
    threadStore.dispose();
    desktopTransport.closeAll("test_done");
    await ipcServer.close();
    broker.close();
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("canCommitPostActionNavigation rejects unmount, store/account swap, destination change, or newer selection generation", () => {
  const storeA = { id: "store-a" };
  const storeB = { id: "store-b" };
  const hostA = { id: "host-a" };
  const hostB = { id: "host-b" };
  const base: HostThreadNavigationToken = {
    storeRef: storeA,
    hostShellStoreRef: hostA,
    destinationKey: "host:dev-1:thr-main",
    selectionGen: 3,
    hostSelectionGen: 7,
  };

  assert.equal(canCommitPostActionNavigation(base, { ...base, mounted: true }), true);
  assert.equal(canCommitPostActionNavigation(base, { ...base, mounted: false }), false);
  assert.equal(canCommitPostActionNavigation(base, { ...base, storeRef: storeB, mounted: true }), false);
  assert.equal(canCommitPostActionNavigation(base, { ...base, hostShellStoreRef: hostB, mounted: true }), false);
  assert.equal(
    canCommitPostActionNavigation(base, { ...base, destinationKey: "host:dev-1:thr-other", mounted: true }),
    false,
  );
  // Even if the user switched away and back to the same destination, selectionGen changed.
  assert.equal(canCommitPostActionNavigation(base, { ...base, selectionGen: 4, mounted: true }), false);
  assert.equal(canCommitPostActionNavigation(base, { ...base, hostSelectionGen: 8, mounted: true }), false);
});

test("delayed forkThread, launchThread, and archiveThread ACKs never override a newer explicit thread selection", async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), "cs-n4-delayed-ack-"));
  const stateDir = join(tmpDir, "state");
  const allowedWorkspace = join(tmpDir, "repo");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  mkdirSync(allowedWorkspace, { recursive: true });
  const bridgeSock = join(tmpDir, "bridge.sock");
  const ownerSock = join(tmpDir, "owner.sock");
  const currentUid = typeof process.getuid === "function" ? process.getuid() : 0;

  const controlKeyStore = new MemoryControlKeyStore();
  const scope = { origin: API_URL, userId: OWNER_ID };
  const ownerKp = await generateOwnerControlKeyPair("key-n4-delay");
  await controlKeyStore.putControlKey(scope, ownerKp.metadata, ownerKp.privateKey);
  const signer = createWebCryptoOwnerControlKeySigner(ownerKp.metadata, ownerKp.privateKey);

  const identity = generateHostDeviceIdentity({ deviceId: DEVICE_ID, deviceGeneration: 1 });
  const ticketKey = generateRelayTicketSigningKey("kid-n4-delay");

  type Deferred<T> = { promise: Promise<T>; resolve: (value: T) => void };
  const makeDeferred = <T,>(): Deferred<T> => {
    let resolve!: (value: T) => void;
    const promise = new Promise<T>((r) => {
      resolve = r;
    });
    return { promise, resolve };
  };

  let heldFork: Deferred<{ ok: true; threadId: string }> | null = null;
  let heldLaunch: Deferred<{ threadId: string }> | null = null;
  let heldArchive: Deferred<{ ok: true }> | null = null;
  let forkStarted = makeDeferred<void>();
  let launchStarted = makeDeferred<void>();
  let archiveStarted = makeDeferred<void>();

  const fakeTransport: EngineTransport = {
    async call<TResult = unknown>(method: string, params: Record<string, unknown>): Promise<TResult> {
      const p = params ?? {};
      if (method === "orchestration.launchThread") {
        heldLaunch = makeDeferred<{ threadId: string }>();
        launchStarted.resolve();
        return (await heldLaunch.promise) as TResult;
      }
      if (method === "orchestration.dispatchCommand") {
        if (p.type === "thread.fork") {
          heldFork = makeDeferred<{ ok: true; threadId: string }>();
          forkStarted.resolve();
          return (await heldFork.promise) as TResult;
        }
        if (p.type === "thread.archive") {
          heldArchive = makeDeferred<{ ok: true }>();
          archiveStarted.resolve();
          return (await heldArchive.promise) as TResult;
        }
        return { ok: true, threadId: p.targetThreadId ?? p.threadId } as TResult;
      }
      if (method === "scheduledTasks.list") {
        return { tasks: [], timeZone: "UTC" } as TResult;
      }
      return { ok: true } as TResult;
    },
    async subscribe(method, params, handlers) {
      if (method === "orchestration.subscribeShell") {
        queueMicrotask(() => {
          handlers.onItem({
            kind: "snapshot",
            snapshot: {
              snapshotSequence: 1,
              projects: [
                {
                  id: "proj-cs",
                  title: "CommonSwarm",
                  workspaceRoot: resolve(allowedWorkspace),
                  defaultBranch: "main",
                  createdAt: "2026-12-03T10:00:00.000Z",
                  updatedAt: "2026-12-03T10:00:00.000Z",
                },
              ],
              threads: [
                {
                  id: "thr-main",
                  projectId: "proj-cs",
                  title: "Main thread",
                  status: "idle",
                  worktreePath: resolve(allowedWorkspace),
                  updatedAt: "2026-12-03T12:01:00.000Z",
                  createdAt: "2026-12-03T12:00:00.000Z",
                },
                {
                  id: "thr-other",
                  projectId: "proj-cs",
                  title: "Other thread",
                  status: "idle",
                  worktreePath: resolve(allowedWorkspace),
                  updatedAt: "2026-12-03T12:02:00.000Z",
                  createdAt: "2026-12-03T12:00:00.000Z",
                },
              ],
              archivedThreads: [],
              updatedAt: "2026-12-03T12:02:00.000Z",
            },
          });
        });
        return () => {};
      }
      if (method === "orchestration.subscribeThread") {
        const tid = String(params.threadId ?? "thr-main");
        queueMicrotask(() => {
          handlers.onItem({
            kind: "snapshot",
            snapshotSequence: 1,
            projection: {
              thread: { id: tid, projectId: "proj-cs", title: tid },
              messages: [],
              runs: [],
              turnItems: [],
              subagents: [],
            },
          });
        });
        return () => {};
      }
      if (method === "scheduledTasks.subscribe") {
        queueMicrotask(() => handlers.onItem({ tasks: [], timeZone: "UTC" }));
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
      allowed_workspace_roots: [resolve(allowedWorkspace)],
      allowed_providers: ["codex"],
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
    label: "Test Client",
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
  const desktopTransport = new DesktopSessionTransportManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    localBrokerSocketPath: ownerSock,
    remoteWebSocketFactory: () => {
      throw new Error("Cloud Relay is offline");
    },
    onSessionEvent: (event) => {
      for (const listener of listeners) listener(event as unknown as { sessionId: string; kind: string });
    },
  });
  const desktopSocketFactory = createDesktopSessionWebSocketFactory(
    {
      openSessionSocket: async (input) => ({
        ok: true,
        data: await desktopTransport.openSession(pinned, {
          lane: input.lane,
          relayUrl: input.relayUrl,
          deviceId: input.deviceId,
          deviceGeneration: input.deviceGeneration,
          bindingId: input.bindingId,
          bindingEpoch: input.bindingEpoch,
          workspaceId: input.workspaceId,
        }),
      }),
      sendSessionFrame: async (input) => {
        await desktopTransport.sendSessionFrame(pinned, input.sessionId, input.frameJson);
        return { ok: true, data: { sent: true } };
      },
      closeSessionSocket: async (input) => {
        desktopTransport.closeSession(input.sessionId, input.reason);
        return { ok: true, data: { closed: true } };
      },
      onSessionEvent: (cb) => {
        listeners.add(cb as unknown as (event: { sessionId: string; kind: string }) => void);
        return () => {
          listeners.delete(cb as unknown as (event: { sessionId: string; kind: string }) => void);
        };
      },
    },
    () => ({ loginId: pinned.loginId, workspaceId: WS_ID, viewGeneration: pinned.viewGeneration }),
  );

  const deviceDescriptor: HostDeviceDescriptor = {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    ownerUserId: OWNER_ID,
    label: "Mac Studio",
    identityPubEd25519: identity.identityPubEd25519,
    secretBoxPubX25519: identity.secretBoxPubX25519,
    secretBoxPubSig: identity.secretBoxPubSig,
    capabilities: { providers: ["codex"], platform: "darwin" },
    lastSeenAt: "2026-12-03T12:00:00.000Z",
    revokedAt: null,
  };

  const shellStore = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    relayUrl: "wss://api.commonswarm.example/relay/v1",
    device: deviceDescriptor,
    pinned,
    expectedWorkspaceId: WS_ID,
    controlKeyStore,
    signer,
    getAccessToken: async () => "unused-local-token",
    fetchFn: async () =>
      new Response(
        JSON.stringify({
          ticket: "jwt-delay",
          relay_url: "wss://api.commonswarm.example/relay/v1",
          lane: "owner",
          role: "viewer",
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: "-",
          binding_epoch: 0,
          control_key_epoch: 1,
          expires_in_sec: 60,
          expires_at: new Date(Date.now() + 60_000).toISOString(),
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    webSocketFactory: desktopSocketFactory,
    reauthIntervalMs: 0,
    autoReconnect: false,
  });

  const viewStoreRef = { id: "binding-store" };
  let uiSelectionGen = 0;
  let uiDestinationKey = `host:${DEVICE_ID}:thr-main`;
  const readUiNavToken = (): HostThreadNavigationToken & { readonly mounted: boolean } => ({
    mounted: true,
    storeRef: viewStoreRef,
    hostShellStoreRef: shellStore,
    destinationKey: uiDestinationKey,
    selectionGen: uiSelectionGen,
    hostSelectionGen: shellStore.getSelectionGeneration(),
  });
  const selectUiThread = async (threadId: string) => {
    uiSelectionGen += 1;
    uiDestinationKey = `host:${DEVICE_ID}:${threadId}`;
    await shellStore.selectThread(threadId);
  };

  try {
    await shellStore.connect();
    await broker.flushPendingSubscriptions();
    await waitFor(() => shellStore.getSnapshot().hostOnline && shellStore.getSnapshot().threads.length === 2);
    await selectUiThread("thr-main");
    assert.equal(shellStore.getSnapshot().activeThreadId, "thr-main");

    // 1. Delayed forkThread ACK: user picks "thr-other" while fork is in flight.
    const capturedBeforeFork = readUiNavToken();
    const pendingFork = shellStore.forkThread({
      sourceThreadId: "thr-main",
      targetThreadId: "thr-forked-late",
      autoSelect: true,
    });
    await forkStarted.promise;
    await selectUiThread("thr-other");
    assert.equal(shellStore.getSnapshot().activeThreadId, "thr-other");

    heldFork!.resolve({ ok: true, threadId: "thr-forked-late" });
    const forkRes = await pendingFork;
    assert.equal(forkRes.threadId, "thr-forked-late");
    assert.equal(
      shellStore.getSnapshot().activeThreadId,
      "thr-other",
      "Delayed fork ACK must not override newer explicit thread selection in store",
    );
    assert.equal(
      canCommitPostActionNavigation(capturedBeforeFork, readUiNavToken()),
      false,
      "Delayed fork ACK must not trigger post-await UI navigation",
    );

    // 2. Delayed launchThread ACK: user picks "thr-main" while launch is in flight.
    const capturedBeforeLaunch = readUiNavToken();
    const pendingLaunch = shellStore.launchThread({
      projectId: "proj-cs",
      cwd: resolve(allowedWorkspace),
      workspaceStrategy: { type: "root" },
      title: "Late Launch",
      provider: "codex",
      runtimeMode: "auto",
      autoSelect: true,
    });
    await launchStarted.promise;
    await selectUiThread("thr-main");
    assert.equal(shellStore.getSnapshot().activeThreadId, "thr-main");

    heldLaunch!.resolve({ threadId: "thr-launched-late" });
    const launchRes = await pendingLaunch;
    assert.equal(launchRes.threadId, "thr-launched-late");
    assert.equal(
      shellStore.getSnapshot().activeThreadId,
      "thr-main",
      "Delayed launch ACK must not override newer explicit thread selection in store",
    );
    assert.equal(
      canCommitPostActionNavigation(capturedBeforeLaunch, readUiNavToken()),
      false,
      "Delayed launch ACK must not trigger post-await UI navigation",
    );

    // 3. Delayed archiveThread ACK: user switches to "thr-other" while archive is in flight.
    const capturedBeforeArchive = readUiNavToken();
    const pendingArchive = shellStore.archiveThread(true, "thr-main");
    await archiveStarted.promise;
    await selectUiThread("thr-other");
    assert.equal(shellStore.getSnapshot().activeThreadId, "thr-other");

    heldArchive!.resolve({ ok: true });
    await pendingArchive;
    assert.equal(
      canCommitPostActionNavigation(capturedBeforeArchive, readUiNavToken()),
      false,
      "Delayed archive ACK must not navigate back to inbox after user switched threads",
    );
    assert.equal(shellStore.getSnapshot().activeThreadId, "thr-other");
  } finally {
    shellStore.dispose();
    desktopTransport.closeAll("test_done");
    await ipcServer.close();
    broker.close();
    await rm(tmpDir, { recursive: true, force: true });
  }
});
