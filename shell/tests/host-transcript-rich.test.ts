/**
 * PR-N3 Comprehensive Verification Suite:
 * - Rich `deriveStatePatchFromNativeProjection` for `command_execution` (live output + exitCode +
 *   `outputOmitted` -> `bodyTruncated`), `reasoning`, `proposed_plan`, `todo_list`, `dynamic_tool`,
 *   `file_change`, `file_search`, `web_search`, and `subagents` (`childThreadId` + `title`).
 * - `extractTurnItemDetailText` 128 KiB cap and `sanitizeMultilineDisplayText` /
 *   `projectToolActivitiesToWorkLog` Trojan-Source/control-char defense.
 * - Real cross-layer wire interop through `HostBroker` + `BrokerIpcServer` +
 *   `DesktopSessionTransportManager` + `HostDeviceShellStore` and `AgentThreadStore`:
 *   - Live `orchestration_v2_command_output` streaming into `toolActivities[].output`
 *   - On-demand `fetchTurnItemBody()` (`orchestration.getTurnItem`) with Broker secret redaction
 *   - On-demand `loadFullHistory()` (`orchestration.getThreadProjection`) clearing `hasMoreOnHost`
 *     while preserving hydrated turn-item buffers
 *   - Subagent `childThreadId` drill-down via `selectThread`
 *   - Strict thread-switch & binding-epoch fencing against stale/mismatched responses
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
import {
  projectToolActivitiesToWorkLog,
  sanitizeMultilineDisplayText,
} from "../apps/web/src/agent-dm/model.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import {
  AgentThreadStore,
  HostDeviceShellStore,
  MAX_TURN_ITEM_DETAIL_CHARS,
  MemoryControlKeyStore,
  createWebCryptoOwnerControlKeySigner,
  deriveStatePatchFromNativeProjection,
  extractTurnItemDetailText,
  generateOwnerControlKeyPair,
  normalizeNativeProjection,
  type AgentThreadBindingDescriptor,
  type HostDeviceDescriptor,
} from "../packages/session-client/src/index.ts";

const API_URL = "https://api.commonswarm.example";
const ANON_KEY = "anon-public-key-n3";
const OWNER_ID = "10000000-0000-4000-8000-000000000033";
const WS_ID = "20000000-0000-4000-8000-000000000033";
const DEVICE_ID = "30000000-0000-4000-8000-000000000033";
const BINDING_ID = "40000000-0000-4000-8000-000000000033";
const PRINCIPAL_ID = "50000000-0000-4000-8000-000000000033";

function createPinned(): PinnedAccountContext {
  return {
    loginId: `${API_URL}|${OWNER_ID}`,
    userId: OWNER_ID,
    workspaceId: WS_ID,
    viewGeneration: 1,
    isCurrent: () => true,
  } as PinnedAccountContext;
}

async function waitFor(predicate: () => boolean, detail?: () => string, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
  assert.fail(`Timed out waiting for condition${detail ? `: ${detail()}` : ""}`);
}

test("deriveStatePatchFromNativeProjection projects rich command output, reasoning, plans, dynamic tools, and subagent childThreadId", () => {
  const proj = normalizeNativeProjection(
    {
      thread: {
        id: "thr-rich",
        projectId: "proj-1",
        modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
        runtimeMode: "auto",
      },
      messages: [
        { id: "m-2", role: "assistant", text: "Running checks.", createdAt: "2026-12-03T12:01:00.000Z" },
      ],
      turnItems: [
        {
          id: "ti-cmd",
          type: "command_execution",
          status: "completed",
          input: "npm test",
          output: "snapshot tail",
          outputOmitted: true,
          exitCode: 0,
        },
        {
          id: "ti-reason",
          type: "reasoning",
          status: "completed",
          streaming: false,
          text: "Inspecting projection reducer\nChecking command outputs",
        },
        {
          id: "ti-plan",
          type: "todo_list",
          status: "running",
          planId: "plan-1",
          explanation: "Ship PR-N3",
          steps: [
            { id: "s1", text: "Enrich ToolActivity", status: "completed" },
            { id: "s2", text: "Wire pagination", status: "running" },
          ],
        },
        {
          id: "ti-prop",
          type: "proposed_plan",
          status: "completed",
          planId: "plan-2",
          streaming: false,
          markdown: "# Rollout Plan\n1. Update stores\n2. Add tests",
        },
        {
          id: "ti-dyn",
          type: "dynamic_tool",
          status: "completed",
          toolName: "github.read_pr",
          input: { number: 875 },
          output: { state: "merged" },
          outputOmitted: true,
        },
      ],
      subagents: [
        {
          id: "sub-1",
          runId: "run-1",
          childThreadId: "thr-child-1",
          title: "Security Auditor",
          status: "waiting",
        },
        {
          id: "sub-2",
          runId: "run-1",
          childThreadId: null,
          role: "Explorer",
          status: "running",
        },
      ],
      timelineWindow: { hasOlderTurnItems: true },
    },
    "thr-rich",
  );

  const liveOutputs = new Map<string, string>([["ti-cmd", "line 1\nline 2\nALL PASS"]]);
  const derived = deriveStatePatchFromNativeProjection(proj, OWNER_ID, liveOutputs);

  assert.equal(derived.hasMoreOnHost, true);
  assert.equal(derived.toolActivities.length, 5);

  const cmd = derived.toolActivities[0]!;
  assert.equal(cmd.toolKind, "command");
  assert.equal(cmd.command, "npm test");
  assert.equal(cmd.output, "line 1\nline 2\nALL PASS");
  assert.equal(cmd.exitCode, 0);
  assert.equal(cmd.bodyTruncated, true);

  const reason = derived.toolActivities[1]!;
  assert.equal(reason.toolKind, "reasoning");
  assert.equal(reason.summary, "Inspecting projection reducer");
  assert.equal(reason.output, "Inspecting projection reducer\nChecking command outputs");

  const todo = derived.toolActivities[2]!;
  assert.equal(todo.toolKind, "plan");
  assert.equal(todo.summary, "1/2 steps");
  assert.ok(todo.output?.includes("[x] Enrich ToolActivity"));
  assert.ok(todo.output?.includes("[~] Wire pagination"));

  const prop = derived.toolActivities[3]!;
  assert.equal(prop.toolKind, "plan");
  assert.equal(prop.summary, "Rollout Plan");
  assert.ok(prop.output?.includes("1. Update stores"));

  const dyn = derived.toolActivities[4]!;
  assert.equal(dyn.toolKind, "github.read_pr");
  assert.equal(dyn.bodyTruncated, true);
  assert.ok(dyn.output?.includes('"merged"'));

  // Marking ti-cmd as hydrated clears bodyTruncated.
  const hydratedDerived = deriveStatePatchFromNativeProjection(
    proj,
    OWNER_ID,
    liveOutputs,
    new Set(["ti-cmd"]),
  );
  assert.equal(hydratedDerived.toolActivities[0]!.bodyTruncated, undefined);

  assert.equal(derived.subagents.length, 2);
  assert.equal(derived.subagents[0]!.childThreadId, "thr-child-1");
  assert.equal(derived.subagents[0]!.title, "Security Auditor");
  assert.equal(derived.subagents[0]!.role, "Security Auditor");
  assert.equal(derived.subagents[0]!.state, "waiting");
  assert.equal(derived.subagents[1]!.childThreadId, undefined);
  assert.equal(derived.subagents[1]!.state, "working");
});

test("extractTurnItemDetailText bounds huge payloads to 128 KiB and sanitizeMultilineDisplayText strips bidi/control chars while preserving newlines", () => {
  const huge = "x".repeat(MAX_TURN_ITEM_DETAIL_CHARS + 5_000);
  const extracted = extractTurnItemDetailText({ type: "command_execution", output: huge });
  assert.ok(extracted);
  assert.ok(extracted.length <= MAX_TURN_ITEM_DETAIL_CHARS + 32);
  assert.ok(extracted.endsWith("… [truncated]"));

  const rawOutput = "ok\r\n\tindented\u202eTROJAN\u0007bell\rnext";
  assert.equal(sanitizeMultilineDisplayText(rawOutput), "ok\n\tindentedTROJANbell\nnext");

  const workLog = projectToolActivitiesToWorkLog([
    {
      activityId: "a1",
      toolKind: "command",
      status: "completed",
      summary: "npm test",
      command: "npm test",
      output: rawOutput,
      exitCode: 0,
      bodyTruncated: true,
    },
    {
      activityId: "a2",
      toolKind: "noop",
      status: "completed",
      summary: "bare item",
    },
  ]);
  assert.equal(workLog[0]!.expandable, true);
  assert.equal(workLog[0]!.exitCode, 0);
  assert.equal(workLog[0]!.bodyTruncated, true);
  assert.equal(workLog[0]!.output, "ok\n\tindentedTROJANbell\nnext");
  assert.equal(workLog[1]!.expandable, false);
});

test("HostBroker + HostDeviceShellStore + AgentThreadStore cross-layer live command output, getTurnItem redaction, loadFullHistory pagination, subagent drill-down, and stale-thread fencing", async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), "cs-n3-transcript-"));
  const stateDir = join(tmpDir, "state");
  const allowedWorkspace = join(tmpDir, "repo");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  mkdirSync(allowedWorkspace, { recursive: true });
  const bridgeSock = join(tmpDir, "bridge.sock");
  const ownerSock = join(tmpDir, "owner.sock");
  const currentUid = typeof process.getuid === "function" ? process.getuid() : 0;

  const controlKeyStore = new MemoryControlKeyStore();
  const scope = { origin: API_URL, userId: OWNER_ID };
  const ownerKp = await generateOwnerControlKeyPair("key-n3");
  await controlKeyStore.putControlKey(scope, ownerKp.metadata, ownerKp.privateKey);
  const signer = createWebCryptoOwnerControlKeySigner(ownerKp.metadata, ownerKp.privateKey);

  const identity = generateHostDeviceIdentity({ deviceId: DEVICE_ID, deviceGeneration: 1 });
  const ticketKey = generateRelayTicketSigningKey("kid-n3");

  const syntheticPat = ["ghp", "123456789012345678901234567890123456"].join("_");
  const cmdListeners = new Map<string, Set<(frame: Record<string, unknown>) => void>>();
  const rpcLog: Array<{ method: string; params: Record<string, unknown> }> = [];

  let holdProjectionResolve: ((value: unknown) => void) | null = null;
  let holdNextProjection = false;

  const parentWindowedProjection = {
    thread: {
      id: "thr-parent",
      projectId: "proj-cs",
      title: "Parent thread",
      modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
      runtimeMode: "approval-required",
      interactionMode: "default",
    },
    messages: [
      { id: "msg-2", role: "assistant", text: "Latest turn on host.", createdAt: "2026-12-03T12:02:00.000Z" },
    ],
    turnItems: [
      {
        id: "ti-cmd-1",
        type: "command_execution",
        status: "running",
        input: "npm run verify",
        output: "starting...",
        outputOmitted: true,
      },
    ],
    subagents: [
      {
        id: "sub-child",
        runId: "run-p1",
        childThreadId: "thr-subagent",
        title: "Diff Checker",
        status: "running",
      },
    ],
    runs: [{ id: "run-p1", status: "running", createdAt: "2026-12-03T12:01:00.000Z" }],
    timelineWindow: { hasOlderTurnItems: true },
  };

  const parentFullProjection = {
    ...parentWindowedProjection,
    messages: [
      { id: "msg-1", role: "user", text: "Earlier prompt from history.", createdAt: "2026-12-03T11:50:00.000Z" },
      ...parentWindowedProjection.messages,
    ],
    timelineWindow: { hasOlderTurnItems: false },
  };

  const childProjection = {
    thread: {
      id: "thr-subagent",
      projectId: "proj-cs",
      title: "Diff Checker",
      modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
      runtimeMode: "approval-required",
      interactionMode: "default",
    },
    messages: [
      { id: "c-msg-1", role: "assistant", text: "Inspecting child diff.", createdAt: "2026-12-03T12:03:00.000Z" },
    ],
    turnItems: [],
    subagents: [],
    runs: [],
    timelineWindow: { hasOlderTurnItems: false },
  };

  const fakeTransport: EngineTransport = {
    async call<TResult = unknown>(method: string, params: Record<string, unknown>): Promise<TResult> {
      const p = params ?? {};
      rpcLog.push({ method, params: p });
      if (method === "orchestration.getShellSnapshot") {
        return {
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
              id: "thr-parent",
              projectId: "proj-cs",
              title: "Parent thread",
              status: "running",
              worktreePath: resolve(allowedWorkspace),
              updatedAt: "2026-12-03T12:02:00.000Z",
              createdAt: "2026-12-03T11:50:00.000Z",
            },
            {
              id: "thr-subagent",
              projectId: "proj-cs",
              title: "Diff Checker",
              status: "ready",
              worktreePath: resolve(allowedWorkspace),
              delegatedFrom: { threadId: "thr-parent" },
              updatedAt: "2026-12-03T12:03:00.000Z",
              createdAt: "2026-12-03T12:03:00.000Z",
            },
          ],
          archivedThreads: [],
          updatedAt: "2026-12-03T12:03:00.000Z",
        } as TResult;
      }
      if (method === "orchestration.getThreadProjection") {
        if (holdNextProjection) {
          holdNextProjection = false;
          return new Promise<TResult>((resolvePromise) => {
            holdProjectionResolve = resolvePromise as (value: unknown) => void;
          });
        }
        return (p.threadId === "thr-subagent" ? childProjection : parentFullProjection) as TResult;
      }
      if (method === "orchestration.getTurnItem") {
        return {
          item: {
            id: p.itemId,
            threadId: p.threadId,
            type: "command_execution",
            status: "completed",
            input: "npm run verify",
            exitCode: 0,
            output: `Full stdout line 1\nTOKEN=${syntheticPat}\nDone!`,
          },
        } as TResult;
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
                  id: "thr-parent",
                  projectId: "proj-cs",
                  title: "Parent thread",
                  status: "running",
                  worktreePath: resolve(allowedWorkspace),
                  updatedAt: "2026-12-03T12:02:00.000Z",
                  createdAt: "2026-12-03T11:50:00.000Z",
                },
                {
                  id: "thr-subagent",
                  projectId: "proj-cs",
                  title: "Diff Checker",
                  status: "ready",
                  worktreePath: resolve(allowedWorkspace),
                  delegatedFrom: { threadId: "thr-parent" },
                  updatedAt: "2026-12-03T12:03:00.000Z",
                  createdAt: "2026-12-03T12:03:00.000Z",
                },
              ],
              archivedThreads: [],
              updatedAt: "2026-12-03T12:03:00.000Z",
            },
          });
        });
        return () => {};
      }
      if (method === "orchestration.subscribeThread") {
        const tid = String(params.threadId ?? "");
        queueMicrotask(() => {
          handlers.onItem({
            kind: "snapshot",
            snapshotSequence: 5,
            projection: tid === "thr-subagent" ? childProjection : parentWindowedProjection,
          });
        });
        return () => {};
      }
      if (method === "orchestration.subscribeCommandOutput") {
        const key = `${String(params.threadId ?? "")}:${String(params.itemId ?? "")}`;
        let set = cmdListeners.get(key);
        if (!set) {
          set = new Set();
          cmdListeners.set(key, set);
        }
        const cb = (frame: Record<string, unknown>) => handlers.onItem(frame);
        set.add(cb);
        return () => set?.delete(cb);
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
    engine_thread_id: "thr-parent",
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
    engineThreadId: "thr-parent",
    inboxThreadId: "thr-parent",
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
    // 1. Connect HostDeviceShellStore and select parent thread.
    await shellStore.connect();
    await broker.flushPendingSubscriptions();
    await waitFor(
      () => shellStore.getSnapshot().hostOnline && shellStore.getSnapshot().threads.length === 2,
      () => JSON.stringify({
        mode: shellStore.getSnapshot().mode,
        connected: shellStore.getSnapshot().connected,
        hostOnline: shellStore.getSnapshot().hostOnline,
        threads: shellStore.getSnapshot().threads.length,
        projects: shellStore.getSnapshot().projects.length,
        lastError: shellStore.getSnapshot().lastError,
      }),
    );

    await shellStore.selectThread("thr-parent");
    await waitFor(() => shellStore.getSnapshot().items.length === 1 && shellStore.getSnapshot().hasMoreOnHost);

    assert.equal(shellStore.getSnapshot().toolActivities[0]!.command, "npm run verify");
    assert.equal(shellStore.getSnapshot().toolActivities[0]!.bodyTruncated, true);
    assert.equal(shellStore.getSnapshot().subagents[0]!.childThreadId, "thr-subagent");

    // 2. Push live command output chunk over Engine subscription -> updates toolActivities[0].output live!
    await waitFor(() => (cmdListeners.get("thr-parent:ti-cmd-1")?.size ?? 0) > 0);
    for (const listener of cmdListeners.get("thr-parent:ti-cmd-1")!) {
      listener({ delta: "running tests...\n42 passed\n" });
    }
    await waitFor(() => shellStore.getSnapshot().toolActivities[0]!.output === "running tests...\n42 passed\n");

    // 3. On-demand fetchTurnItemBody() hydrates full body with Broker secret redaction & clears bodyTruncated.
    const hydrated = await shellStore.fetchTurnItemBody("ti-cmd-1");
    assert.ok(hydrated);
    assert.ok(hydrated.includes("Full stdout line 1"));
    assert.equal(hydrated.includes(syntheticPat), false, "Broker must redact secrets");
    assert.equal(shellStore.getSnapshot().toolActivities[0]!.output, hydrated);
    assert.equal(shellStore.getSnapshot().toolActivities[0]!.bodyTruncated, undefined);

    // 4. On-demand loadFullHistory() fetches unbounded projection, clears hasMoreOnHost, and keeps hydrated output!
    const loaded = await shellStore.loadFullHistory();
    assert.equal(loaded, true);
    assert.equal(shellStore.getSnapshot().hasMoreOnHost, false);
    assert.equal(shellStore.getSnapshot().items.length, 2);
    assert.equal(shellStore.getSnapshot().items[0]!.text, "Earlier prompt from history.");
    assert.equal(shellStore.getSnapshot().toolActivities[0]!.output, hydrated);

    // 5. Stale-thread fencing: start loadFullHistory on thr-parent, switch to subagent childThreadId before response resolves.
    holdNextProjection = true;
    const stalePromise = shellStore.loadFullHistory("thr-parent");
    await waitFor(() => holdProjectionResolve !== null);

    // Drill down into subagent's childThreadId.
    await shellStore.selectThread("thr-subagent");
    await waitFor(() => shellStore.getSnapshot().activeThreadId === "thr-subagent" && shellStore.getSnapshot().items[0]?.itemId === "c-msg-1");

    // Resolve the stale parent projection now — must NOT pollute thr-subagent!
    holdProjectionResolve!(parentFullProjection);
    await stalePromise;
    assert.equal(shellStore.getSnapshot().activeThreadId, "thr-subagent");
    assert.equal(shellStore.getSnapshot().items.length, 1);
    assert.equal(shellStore.getSnapshot().items[0]!.itemId, "c-msg-1");

    // 6. Binding-scoped AgentThreadStore: loadFullHistory + fetchTurnItemBody work over pinned binding scope!
    await threadStore.connect();
    await waitFor(() => threadStore.getSnapshot().hostOnline && threadStore.getSnapshot().items.length === 1);
    assert.equal(threadStore.getSnapshot().hasMoreOnHost, true);

    const bindingHydrated = await threadStore.fetchTurnItemBody("ti-cmd-1");
    assert.ok(bindingHydrated);
    assert.equal(bindingHydrated.includes(syntheticPat), false);
    assert.equal(threadStore.getSnapshot().toolActivities[0]!.bodyTruncated, undefined);

    const bindingLoaded = await threadStore.loadFullHistory();
    assert.equal(bindingLoaded, true);
    assert.equal(threadStore.getSnapshot().hasMoreOnHost, false);
    assert.equal(threadStore.getSnapshot().items.length, 2);
    assert.equal(threadStore.getSnapshot().toolActivities[0]!.output, bindingHydrated);

    // Verify Broker pinned threadId on binding-scoped reads automatically.
    const bindingGetTurnCalls = rpcLog.filter(
      (r) => r.method === "orchestration.getTurnItem" && r.params.threadId === "thr-parent",
    );
    assert.ok(bindingGetTurnCalls.length >= 2);
  } finally {
    shellStore.dispose();
    threadStore.dispose();
    desktopTransport.closeAll("test_done");
    await ipcServer.close();
    broker.close();
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("loadFullHistory fails closed on delayed earlier reads after intervening live prompt resolution or snapshot advancement in both HostDeviceShellStore and AgentThreadStore", async () => {
  const tmpDir = await mkdtemp(join(tmpdir(), "cs-n3-race-"));
  const stateDir = join(tmpDir, "state");
  const allowedWorkspace = join(tmpDir, "repo");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  mkdirSync(allowedWorkspace, { recursive: true });
  const bridgeSock = join(tmpDir, "bridge.sock");
  const ownerSock = join(tmpDir, "owner.sock");
  const currentUid = typeof process.getuid === "function" ? process.getuid() : 0;

  const controlKeyStore = new MemoryControlKeyStore();
  const scope = { origin: API_URL, userId: OWNER_ID };
  const ownerKp = await generateOwnerControlKeyPair("key-n3-race");
  await controlKeyStore.putControlKey(scope, ownerKp.metadata, ownerKp.privateKey);
  const signer = createWebCryptoOwnerControlKeySigner(ownerKp.metadata, ownerKp.privateKey);

  const identity = generateHostDeviceIdentity({ deviceId: DEVICE_ID, deviceGeneration: 1 });
  const ticketKey = generateRelayTicketSigningKey("kid-n3-race");

  const threadStreamHandlers = new Map<string, Set<(item: Record<string, unknown>) => void>>();
  let pendingProjectionResolve: ((value: unknown) => void) | null = null;
  let holdNextProjection = false;

  const openPromptsProjection = {
    thread: {
      id: "thr-race",
      projectId: "proj-cs",
      title: "Race thread",
      modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
      runtimeMode: "approval-required",
      interactionMode: "default",
    },
    messages: [
      { id: "m-new", role: "assistant", text: "Need approval & secret.", createdAt: "2026-12-03T12:02:00.000Z" },
    ],
    runtimeRequests: [
      {
        id: "req-approval-1",
        kind: "command",
        status: "pending",
        description: "Run git status",
        createdAt: "2026-12-03T12:02:01.000Z",
      },
    ],
    turnItems: [
      {
        id: "ti-secret-1",
        requestId: "req-secret-1",
        type: "secret_request",
        status: "waiting",
        secretStatus: "pending",
        label: "API Key",
        reason: "Deploy",
        delivery: "secretRef",
        fields: [{ name: "api_key", label: "API Key", secret: true }],
        createdAt: "2026-12-03T12:02:02.000Z",
      },
    ],
    runs: [{ id: "run-1", status: "waiting", createdAt: "2026-12-03T12:01:00.000Z" }],
    timelineWindow: { hasOlderTurnItems: true },
  };

  const staleFullProjectionWithOldPrompts = {
    ...openPromptsProjection,
    messages: [
      { id: "m-old", role: "user", text: "Earlier turn", createdAt: "2026-12-03T11:50:00.000Z" },
      ...openPromptsProjection.messages,
    ],
    timelineWindow: { hasOlderTurnItems: false },
  };

  const resolvedNewerProjection = {
    ...openPromptsProjection,
    messages: [
      ...openPromptsProjection.messages,
      { id: "m-after", role: "assistant", text: "Approved and finished.", createdAt: "2026-12-03T12:03:00.000Z" },
    ],
    runtimeRequests: [
      {
        id: "req-approval-1",
        kind: "command",
        status: "resolved",
        description: "Run git status",
        createdAt: "2026-12-03T12:02:01.000Z",
      },
    ],
    turnItems: [
      {
        id: "ti-secret-1",
        requestId: "req-secret-1",
        type: "secret_request",
        status: "completed",
        secretStatus: "submitted",
        label: "API Key",
        reason: "Deploy",
        delivery: "secretRef",
        fields: [{ name: "api_key", label: "API Key", secret: true }],
        createdAt: "2026-12-03T12:02:02.000Z",
      },
    ],
    runs: [{ id: "run-1", status: "completed", createdAt: "2026-12-03T12:01:00.000Z" }],
    timelineWindow: { hasOlderTurnItems: true },
  };

  const fakeTransport: EngineTransport = {
    async call<TResult = unknown>(method: string, params: Record<string, unknown>): Promise<TResult> {
      if (method === "orchestration.getThreadProjection") {
        if (holdNextProjection) {
          holdNextProjection = false;
          return new Promise<TResult>((resolvePromise) => {
            pendingProjectionResolve = resolvePromise as (value: unknown) => void;
          });
        }
        const tid = String(params?.threadId ?? "thr-race");
        return {
          ...openPromptsProjection,
          thread: { ...openPromptsProjection.thread, id: tid },
        } as TResult;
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
                  id: "thr-race",
                  projectId: "proj-cs",
                  title: "Race thread",
                  status: "waiting",
                  worktreePath: resolve(allowedWorkspace),
                  updatedAt: "2026-12-03T12:02:00.000Z",
                  createdAt: "2026-12-03T11:50:00.000Z",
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
        const tid = String(params.threadId ?? "");
        let set = threadStreamHandlers.get(tid);
        if (!set) {
          set = new Set();
          threadStreamHandlers.set(tid, set);
        }
        const cb = (item: Record<string, unknown>) => handlers.onItem(item);
        set.add(cb);
        queueMicrotask(() => {
          handlers.onItem({
            kind: "snapshot",
            snapshotSequence: 10,
            projection: {
              ...openPromptsProjection,
              thread: { ...openPromptsProjection.thread, id: tid },
            },
          });
        });
        return () => set?.delete(cb);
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
    engine_thread_id: "thr-race-binding",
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
    engineThreadId: "thr-race-binding",
    inboxThreadId: "thr-race-binding",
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
    // --- A. HostDeviceShellStore held-response race with intervening prompt resolution & newer snapshot ---
    await shellStore.connect();
    await broker.flushPendingSubscriptions();
    await waitFor(() => shellStore.getSnapshot().hostOnline && shellStore.getSnapshot().threads.length === 1);
    await shellStore.selectThread("thr-race");
    await waitFor(
      () =>
        shellStore.getSnapshot().pendingApprovals.length === 1 &&
        shellStore.getSnapshot().pendingSecrets.length === 1 &&
        shellStore.getSnapshot().activeThreadSeq === 10,
    );

    // Case A1: Intervening PendingRequestResolved while loadFullHistory() is held in flight.
    pendingProjectionResolve = null;
    holdNextProjection = true;
    const deviceHeld1 = shellStore.loadFullHistory("thr-race");
    await waitFor(() => pendingProjectionResolve !== null);
    shellStore.applyPendingRequestResolved({
      version: 2,
      type: "pending_request_resolved",
      binding_id: "-",
      binding_epoch: 0,
      thread_id: "thr-race",
      request_id: "req-approval-1",
      kind: "approval",
      resolved_at: "2026-12-03T12:02:10.000Z",
    });
    assert.equal(shellStore.getSnapshot().pendingApprovals.length, 0);

    const resolve1 = pendingProjectionResolve!;
    pendingProjectionResolve = null;
    resolve1(staleFullProjectionWithOldPrompts);
    assert.equal(await deviceHeld1, false, "Delayed read must fail closed after intervening prompt resolution");
    assert.equal(shellStore.getSnapshot().pendingApprovals.length, 0, "Resolved approval must not reappear");
    assert.equal(shellStore.getSnapshot().activeThreadSeq, 10);

    // Case A2: Intervening newer live snapshot advancing seq (10 -> 15) & clearing secret prompt while held.
    holdNextProjection = true;
    const deviceHeld2 = shellStore.loadFullHistory("thr-race");
    await waitFor(() => pendingProjectionResolve !== null);
    for (const cb of threadStreamHandlers.get("thr-race") ?? []) {
      cb({ kind: "snapshot", snapshotSequence: 15, projection: resolvedNewerProjection });
    }
    await waitFor(
      () =>
        shellStore.getSnapshot().activeThreadSeq === 15 &&
        shellStore.getSnapshot().pendingSecrets.length === 0 &&
        shellStore.getSnapshot().items.length === 2,
    );

    const resolve2 = pendingProjectionResolve!;
    pendingProjectionResolve = null;
    resolve2(staleFullProjectionWithOldPrompts);
    assert.equal(await deviceHeld2, false, "Delayed read must fail closed after newer live snapshot");
    assert.equal(shellStore.getSnapshot().activeThreadSeq, 15);
    assert.equal(shellStore.getSnapshot().pendingApprovals.length, 0);
    assert.equal(shellStore.getSnapshot().pendingSecrets.length, 0);
    assert.equal(shellStore.getSnapshot().items.at(-1)?.itemId, "m-after");

    // --- B. AgentThreadStore (binding-scoped) held-response race with intervening prompt resolution & newer snapshot ---
    await threadStore.connect();
    await waitFor(
      () =>
        threadStore.getSnapshot().hostOnline &&
        threadStore.getSnapshot().pendingApprovals.length === 1 &&
        threadStore.getSnapshot().pendingSecrets.length === 1 &&
        threadStore.getSnapshot().engineSeq === 10,
      () =>
        JSON.stringify({
          hostOnline: threadStore.getSnapshot().hostOnline,
          mode: threadStore.getSnapshot().mode,
          engineSeq: threadStore.getSnapshot().engineSeq,
          approvals: threadStore.getSnapshot().pendingApprovals.length,
          secrets: threadStore.getSnapshot().pendingSecrets.length,
          items: threadStore.getSnapshot().items.length,
          lastError: threadStore.getSnapshot().lastError,
        }),
    );

    // Case B1: Intervening PendingRequestResolved while loadFullHistory() is held in flight.
    pendingProjectionResolve = null;
    holdNextProjection = true;
    const bindingHeld1 = threadStore.loadFullHistory();
    await waitFor(() => pendingProjectionResolve !== null);
    threadStore.applyPendingRequestResolved({
      version: 2,
      type: "pending_request_resolved",
      binding_id: BINDING_ID,
      binding_epoch: 1,
      thread_id: "thr-race-binding",
      request_id: "req-secret-1",
      kind: "secret",
      resolved_at: "2026-12-03T12:02:11.000Z",
    });
    assert.equal(threadStore.getSnapshot().pendingSecrets.length, 0);

    const resolve3 = pendingProjectionResolve!;
    pendingProjectionResolve = null;
    resolve3({
      ...staleFullProjectionWithOldPrompts,
      thread: { ...staleFullProjectionWithOldPrompts.thread, id: "thr-race-binding" },
    });
    assert.equal(await bindingHeld1, false, "Delayed binding read must fail closed after intervening secret resolution");
    assert.equal(threadStore.getSnapshot().pendingSecrets.length, 0, "Resolved secret must not reappear");
    assert.equal(threadStore.getSnapshot().engineSeq, 10);

    // Case B2: Intervening newer live snapshot advancing seq (10 -> 15) while loadFullHistory() is held.
    holdNextProjection = true;
    const bindingHeld2 = threadStore.loadFullHistory();
    await waitFor(() => pendingProjectionResolve !== null);
    for (const cb of threadStreamHandlers.get("thr-race-binding") ?? []) {
      cb({
        kind: "snapshot",
        snapshotSequence: 15,
        projection: {
          ...resolvedNewerProjection,
          thread: { ...resolvedNewerProjection.thread, id: "thr-race-binding" },
        },
      });
    }
    await waitFor(
      () =>
        threadStore.getSnapshot().engineSeq === 15 &&
        threadStore.getSnapshot().pendingApprovals.length === 0 &&
        threadStore.getSnapshot().pendingSecrets.length === 0,
    );

    const resolve4 = pendingProjectionResolve!;
    pendingProjectionResolve = null;
    resolve4({
      ...staleFullProjectionWithOldPrompts,
      thread: { ...staleFullProjectionWithOldPrompts.thread, id: "thr-race-binding" },
    });
    assert.equal(await bindingHeld2, false, "Delayed binding read must fail closed after newer live snapshot");
    assert.equal(threadStore.getSnapshot().engineSeq, 15);
    assert.equal(threadStore.getSnapshot().pendingApprovals.length, 0);
    assert.equal(threadStore.getSnapshot().pendingSecrets.length, 0);
    assert.equal(threadStore.getSnapshot().items.at(-1)?.itemId, "m-after");
  } finally {
    shellStore.dispose();
    threadStore.dispose();
    desktopTransport.closeAll("test_done");
    await ipcServer.close();
    broker.close();
    await rm(tmpDir, { recursive: true, force: true });
  }
});
