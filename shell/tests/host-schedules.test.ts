/**
 * PR-N2 Comprehensive Verification Suite:
 * - Real HostBroker `scheduledTasks.subscribe` lifecycle, webhook URL/secret scrubbing,
 *   HostBroker secret redaction, device-scoped `viewer_hello` resync, and `scheduledTasks.list`.
 * - Fail-closed `schedule.upsert` hardening: unconditional webhook refusal (`403`),
 *   `workspaceStrategy.worktreePath` workspace-boundary check, `runtimeMode` clamp/default,
 *   `allowed_providers` enforcement, untrusted `createdBy`/`creationSource`/`repositories` stripping,
 *   closed payloads + ack redaction on `schedule.{toggle,delete,run_now}`, and binding-scope rejection.
 * - Real cross-layer wire interop through `BrokerIpcServer` + `DesktopSessionTransportManager` +
 *   `HostDeviceShellStore` (live push snapshots, `refreshSchedules`, signed `upsertSchedule` /
 *   `toggleSchedule` / `deleteSchedule` / `runScheduleNow`, and binding-scoped drop guard).
 * - Pure `formatHostScheduleSummary` and `normalizeHostSchedulesSnapshot` helpers.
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
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import {
  HostDeviceShellStore,
  MemoryControlKeyStore,
  ORCHESTRATION_V2_ENVELOPE_VERSION,
  RelaySessionClient,
  createWebCryptoOwnerControlKeySigner,
  formatHostScheduleSummary,
  generateOwnerControlKeyPair,
  isOrchestrationV2SchedulesFrame,
  signOwnerCommandEnvelope,
  type HostDeviceDescriptor,
  type RelayWebSocketLike,
} from "../packages/session-client/src/index.ts";
import {
  buildScheduleEdit,
  encodeScheduledTask,
  normalizeHostSchedulesSnapshot,
} from "../packages/session-client/src/schedule-codec.ts";

// Fleet job characteristics with local fixture IDs and options.
const fleetSchedules = [
  { id: "fleet-watchdog", title: "Telemetry & Error Watchdog", hours: 4, freshSession: true },
  { id: "fleet-audit", title: "Hourly maintainer missed-work & reply audit", hours: 1, freshSession: false },
].map(({ hours, ...task }) => {
  const { threadMode: _legacyMode, ...wire } = makeRawSchedule({
    ...task,
    schedule: { type: "interval", everyMs: hours * 3_600_000 },
    modelSelection: {
      instanceId: "antigravity",
      model: "gemini-4-neon",
      options: [{ id: "reasoningEffort", value: "high" }],
    },
    interactionMode: "plan",
  });
  return wire;
});

const API_URL = "https://api.commonswarm.example";
const ANON_KEY = "anon-public-key-n2";
const OWNER_ID = "10000000-0000-4000-8000-000000000011";
const WS_ID = "20000000-0000-4000-8000-000000000011";
const DEVICE_ID = "30000000-0000-4000-8000-000000000011";
const BINDING_ID = "40000000-0000-4000-8000-000000000011";

function createPinned(): PinnedAccountContext {
  return {
    loginId: `https://api.commonswarm.example|${OWNER_ID}`,
    userId: OWNER_ID,
    workspaceId: WS_ID,
    viewGeneration: 1,
    isCurrent: () => true,
  } as PinnedAccountContext;
}

function makeRawSchedule(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "sched-1",
    title: "Nightly Audit",
    prompt: "Check repo status",
    enabled: true,
    schedule: { type: "interval", everyMs: 900_000 },
    projectId: "proj-cs",
    threadId: "thr-audit",
    threadMode: "continue",
    workspaceStrategy: { type: "root" },
    modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
    runtimeMode: "approval-required",
    interactionMode: "default",
    createdBy: { kind: "user", label: "Owner" },
    creationSource: "ui",
    createdAt: "2026-12-03T10:00:00.000Z",
    updatedAt: "2026-12-03T11:00:00.000Z",
    nextRunAt: "2026-12-03T12:00:00.000Z",
    lastRunAt: "2026-12-03T11:45:00.000Z",
    lastRunStatus: "succeeded",
    lastRunError: null,
    runCount: 4,
    ...overrides,
  };
}

test("normalizeHostSchedulesSnapshot and formatHostScheduleSummary cover all cadences and scrub webhooks", () => {
  const normalized = normalizeHostSchedulesSnapshot({
    timeZone: "America/Chicago",
    tasks: [
      makeRawSchedule({ id: "s-int", title: "Every 15m", schedule: { type: "interval", everyMs: 900_000 }, updatedAt: "2026-12-03T12:00:00.000Z" }),
      makeRawSchedule({ id: "s-daily", title: "Daily standup", schedule: { type: "fixed_time", cadence: "daily", hour: 9, minute: 5 }, updatedAt: "2026-12-03T11:00:00.000Z" }),
      makeRawSchedule({ id: "s-week", title: "Mon Wed", schedule: { type: "fixed_time", cadence: "weekly", weekdays: [3, 1], hour: 10, minute: 30 }, updatedAt: "2026-12-03T10:00:00.000Z" }),
      makeRawSchedule({ id: "s-month", title: "Monthly", schedule: { type: "fixed_time", cadence: "monthly", dayOfMonth: 1, hour: 0, minute: 0 }, updatedAt: "2026-12-03T09:00:00.000Z" }),
      makeRawSchedule({ id: "s-once", title: "One shot", schedule: { type: "once", runAt: "2026-12-05T15:30:00.000Z" }, updatedAt: "2026-12-03T08:00:00.000Z" }),
      makeRawSchedule({
        id: "s-wh",
        title: "Inbound Hook",
        schedule: { type: "webhook", signature: { header: "x-sig", algorithm: "sha256" } },
        webhook: { path: "/hooks/secret-path", url: "https://hook.local/secret", hasSecret: true },
        updatedAt: "2026-12-03T07:00:00.000Z",
      }),
    ],
  });

  assert.equal(normalized.timeZone, "America/Chicago");
  assert.equal(normalized.tasks.length, 6);
  assert.equal(formatHostScheduleSummary(normalized.tasks[0]!.schedule), "Every 15m");
  assert.equal(formatHostScheduleSummary(normalized.tasks[1]!.schedule, "America/Chicago"), "Daily 09:05 America/Chicago");
  assert.equal(formatHostScheduleSummary(normalized.tasks[2]!.schedule), "Mon, Wed 10:30");
  assert.equal(formatHostScheduleSummary(normalized.tasks[3]!.schedule), "Monthly day 1 00:00");
  assert.equal(formatHostScheduleSummary(normalized.tasks[4]!.schedule), "Once 2026-12-05 15:30 UTC");
  assert.equal(normalized.tasks[5]!.isReadOnlyWebhook, true);
  assert.equal(formatHostScheduleSummary(normalized.tasks[5]!.schedule), "Webhook · Read-only");
  assert.deepEqual(normalized.tasks[5]!.schedule, { type: "webhook", hasSecret: true });
  assert.equal(JSON.stringify(normalized.tasks[5]).includes("secret-path"), false);
  assert.equal(JSON.stringify(normalized.tasks[5]).includes("hook.local"), false);
});

test("HostBroker schedules pipeline: live subscription, webhook scrubbing, secret redaction, fail-closed mutation clamps, and cross-layer HostDeviceShellStore interop", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "cs-n2-schedules-"));
  const allowedWorkspace = join(dir, "workspace");
  const outsideWorkspace = join(dir, "outside");
  mkdirSync(allowedWorkspace, { recursive: true });
  mkdirSync(outsideWorkspace, { recursive: true });

  const stateDir = join(dir, "broker-state");
  const bridgeSock = join(dir, "bridge.sock");
  const ownerSock = join(dir, "owner.sock");
  const currentUid = typeof process.getuid === "function" ? process.getuid() : 0;
  const ticketKey = generateRelayTicketSigningKey("kid-n2");
  const identity = generateHostDeviceIdentity({ deviceId: DEVICE_ID, deviceGeneration: 1 });

  const engineCalls: Array<{ readonly method: string; readonly params: Record<string, unknown> }> = [];
  let schedulesEmit: ((raw: unknown) => void) | null = null;
  let schedulesOnEnd: (() => void) | null = null;
  let blockResubscribe = false;
  let schedulesUnsubscribed = false;

  const fleetState = new Map(fleetSchedules.map((task) => [task.id, task]));
  const mockEngineTransport: EngineTransport = {
    async call<TResult = unknown>(method: string, params: Record<string, unknown>): Promise<TResult> {
      engineCalls.push({ method, params });
      if (method === "scheduledTasks.upsert") {
        const existing = fleetState.get(params.id);
        if (existing) {
          const { requireExisting, unbindThread, ...fields } = params;
          const task = { ...existing, ...fields, ...(unbindThread ? { threadId: null } : {}) };
          fleetState.set(params.id, task);
          return { task } as TResult;
        }
        return {
          task: makeRawSchedule({
            id: typeof params.id === "string" ? params.id : "sched-created-1",
            title: String(params.title ?? "Created"),
            prompt: String(params.prompt ?? ""),
            enabled: Boolean(params.enabled),
            schedule: params.schedule,
            projectId: String(params.projectId ?? "proj-cs"),
            threadId: params.threadId === undefined ? null : params.threadId,
            workspaceStrategy: params.workspaceStrategy ?? { type: "root" },
            modelSelection: params.modelSelection ?? { provider: "codex", model: "gpt-5.3-codex" },
            ...(typeof params.freshSession === "boolean" ? {
              freshSession: params.freshSession,
              threadMode: params.threadMode,
            } : {}),
            runtimeMode: params.runtimeMode,
            interactionMode: params.interactionMode ?? "default",
            webhook: { path: "/internal/leaked", url: "https://internal/leaked", hasSecret: true },
          }),
        } as TResult;
      }
      if (method === "scheduledTasks.setEnabled") {
        const existing = fleetState.get(params.id);
        if (existing) {
          const task = { ...existing, enabled: params.enabled };
          fleetState.set(params.id, task);
          return { task } as TResult;
        }
        return {
          task: makeRawSchedule({ id: String(params.id), enabled: Boolean(params.enabled) }),
        } as TResult;
      }
      if (method === "scheduledTasks.delete") {
        return { id: String(params.id) } as TResult;
      }
      if (method === "scheduledTasks.runNow") {
        return {
          task: makeRawSchedule({ id: String(params.id), lastRunStatus: "running" }),
        } as TResult;
      }
      return { ok: true } as TResult;
    },
    async subscribe(method, _params, handlers) {
      if (method === "orchestration.subscribeShell") {
        queueMicrotask(() => {
          handlers.onItem({
            kind: "snapshot",
            snapshot: {
              snapshotSequence: 7,
              projects: [
                {
                  id: "proj-cs",
                  title: "CommonSwarm",
                  workspaceRoot: allowedWorkspace,
                  defaultBranch: "main",
                  createdAt: "2026-12-03T10:00:00.000Z",
                  updatedAt: "2026-12-03T10:00:00.000Z",
                },
                {
                  id: "proj-outside",
                  title: "Outside Repo",
                  workspaceRoot: outsideWorkspace,
                  defaultBranch: "main",
                  createdAt: "2026-12-03T10:00:00.000Z",
                  updatedAt: "2026-12-03T10:00:00.000Z",
                },
              ],
              threads: [
                {
                  id: "thr-audit",
                  projectId: "proj-cs",
                  title: "Audit Thread",
                  status: "idle",
                  worktreePath: allowedWorkspace,
                  createdAt: "2026-12-03T10:00:00.000Z",
                  updatedAt: "2026-12-03T10:00:00.000Z",
                },
                {
                  id: "thr-outside-wt",
                  projectId: "proj-cs",
                  title: "Escaped Worktree Thread",
                  status: "idle",
                  worktreePath: outsideWorkspace,
                  createdAt: "2026-12-03T10:00:00.000Z",
                  updatedAt: "2026-12-03T10:00:00.000Z",
                },
              ],
              archivedThreads: [],
              updatedAt: "2026-12-03T11:00:00.000Z",
            },
          });
        });
        return () => {};
      }
      if (method === "scheduledTasks.subscribe") {
        if (blockResubscribe) {
          throw new Error("schedules stream unavailable");
        }
        schedulesEmit = handlers.onItem;
        schedulesOnEnd = handlers.onEnd ?? null;
        queueMicrotask(() => {
          handlers.onItem({
            timeZone: "America/Chicago",
            tasks: [
              ...fleetSchedules,
              makeRawSchedule({
                id: "sched-hook",
                title: "Webhook Job",
                enabled: false,
                threadId: null,
                prompt: "Run with sk-secret-token-value-1234567890",
                schedule: {
                  type: "webhook",
                  signature: { header: "x-hub-sig", signingSecret: "whsec_super_secret" },
                },
                webhook: {
                  path: "/hooks/private-endpoint-xyz",
                  url: "https://private.host.local/hooks/private-endpoint-xyz",
                  hasSecret: true,
                },
              }),
              makeRawSchedule({
                id: "sched-daily",
                title: "Daily Digest",
                schedule: { type: "fixed_time", cadence: "daily", hour: 8, minute: 30 },
              }),
              makeRawSchedule({
                id: "sched-bad-provider",
                title: "Legacy Disallowed Provider",
                enabled: true,
                threadId: null,
                modelSelection: { provider: "disallowed-provider", model: "x" },
              }),
              makeRawSchedule({
                id: "sched-elevated-mode",
                title: "Legacy Full Access",
                enabled: true,
                threadId: null,
                runtimeMode: "full-access",
              }),
              makeRawSchedule({
                id: "sched-outside-project",
                title: "Legacy Outside Project",
                enabled: true,
                threadId: null,
                projectId: "proj-outside",
              }),
              makeRawSchedule({
                id: "sched-outside-wt",
                title: "Legacy Outside Worktree",
                enabled: true,
                threadId: null,
                workspaceStrategy: { type: "existing_worktree", worktreePath: outsideWorkspace },
              }),
              makeRawSchedule({
                id: "sched-outside-repo",
                title: "Legacy Outside Multi-Repo",
                enabled: true,
                threadId: null,
                workspaceStrategy: { type: "worktree", repositories: [{ path: outsideWorkspace }] },
              }),
              makeRawSchedule({
                id: "sched-outside-thread",
                title: "Legacy Escaped Bound Thread",
                enabled: true,
                threadId: "thr-outside-wt",
              }),
              makeRawSchedule({
                id: "sched-unverified-thread",
                title: "Legacy Missing Bound Thread",
                enabled: true,
                threadId: "thr-missing-unknown",
              }),
            ],
          });
        });
        return () => {
          schedulesUnsubscribed = true;
        };
      }
      return () => {};
    },
  };

  const engineAdapter = new EngineAdapter({
    transport: mockEngineTransport,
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
      allowed_providers: ["codex", "antigravity"],
      max_runtime_mode: "auto-accept-edits",
      allow_remote_launch: true,
      allow_accept_always: false,
      allow_remote_provider_manage: false,
      allow_remote_terminal: false,
      max_dm_image_bytes: 5 * 1024 * 1024,
      seat_policies: {},
    },
  });

  const controlKeyPair = await generateOwnerControlKeyPair("key-n2");
  const signer = createWebCryptoOwnerControlKeySigner(controlKeyPair.metadata, controlKeyPair.privateKey);
  broker.approveControlKey({
    key_id: controlKeyPair.metadata.keyId,
    algorithm: "ecdsa-p256",
    public_key: controlKeyPair.metadata.publicKeyP256,
    fingerprint_sha256: controlKeyPair.metadata.fingerprintSha256,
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

  const wsFactory = createDesktopSessionWebSocketFactory(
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

  const controlKeyStore = new MemoryControlKeyStore();
  const deviceDesc: HostDeviceDescriptor = {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    ownerUserId: OWNER_ID,
    label: "Studio Mac",
    identityPubEd25519: identity.identityPubEd25519,
    secretBoxPubX25519: identity.secretBoxPubX25519,
    secretBoxPubSig: identity.secretBoxPubSig,
    capabilities: { providers: ["codex"], platform: "darwin" },
    lastSeenAt: "2026-12-03T11:55:00.000Z",
    revokedAt: null,
  };

  const store = new HostDeviceShellStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    device: deviceDesc,
    getAccessToken: async () => "test-token",
    controlKeyStore,
    signer,
    fetchFn: async () =>
      new Response(
        JSON.stringify({
          ticket: "jwt-device-n2",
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
    webSocketFactory: wsFactory,
    reauthIntervalMs: 0,
    autoReconnect: false,
  });

  t.after(async () => {
    store.dispose();
    desktopTransport.closeAll("test_done");
    await ipcServer.close();
    broker.close();
    await rm(dir, { recursive: true, force: true });
  });

  await store.connect();
  await broker.flushPendingSubscriptions();
  // Wait one tick for initial schedules snapshot push over UDS
  await new Promise((r) => setTimeout(r, 80));

  // 1. Live push snapshot arrived and scrubbed webhook URL/path/secret
  const snap = store.getSnapshot();
  assert.equal(
    snap.schedulesLoaded,
    true,
    `snap=${JSON.stringify({ connected: snap.connected, hostOnline: snap.hostOnline, mode: snap.mode, lastError: snap.lastError, projects: snap.projects.length })}`,
  );
  assert.equal(snap.schedulesTimeZone, "America/Chicago");
  assert.equal(snap.schedules.length, 11);
  const webhookTask = snap.schedules.find((s) => s.id === "sched-hook");
  assert.ok(webhookTask);
  assert.equal(webhookTask.isReadOnlyWebhook, true);
  assert.equal(JSON.stringify(snap.schedules).includes("private-endpoint-xyz"), false);
  assert.equal(JSON.stringify(snap.schedules).includes("whsec_super_secret"), false);

  // 2. Explicit orchestration.read("scheduledTasks.list") returns sanitized cache
  const listed = await store.refreshSchedules();
  assert.equal(listed.length, 11);

  // 3. Signed upsertSchedule clamps runtimeMode, strips spoofed createdBy/creationSource, scrubs ack
  const upsertRes = await store.upsertSchedule({
    title: "Hourly Health",
    prompt: "Check CI status",
    enabled: true,
    schedule: { type: "interval", everyMs: 3_600_000 },
    projectId: "proj-cs",
    threadMode: "fresh_session",
    workspaceStrategy: { type: "root" },
    modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
    runtimeMode: "full-access", // must be clamped to policy max_runtime_mode ("auto-accept-edits")
  });
  assert.equal(upsertRes.ok, true);
  const upsertCall = engineCalls.find((c) => c.method === "scheduledTasks.upsert");
  assert.ok(upsertCall);
  assert.equal(upsertCall.params.threadMode, "fresh_session");
  assert.equal(upsertCall.params.freshSession, true);
  assert.equal(upsertCall.params.runtimeMode, "auto-accept-edits");
  assert.equal("createdBy" in upsertCall.params, false);
  assert.equal("creationSource" in upsertCall.params, false);
  assert.equal(JSON.stringify(upsertRes.ack).includes("https://internal/leaked"), false);
  assert.equal(JSON.stringify(upsertRes.ack).includes("/internal/leaked"), false);

  // 4. Signed toggleSchedule (disable -> setEnabled, enable -> atomic verified upsert), runScheduleNow (re-asserts verified upsert -> runNow), deleteSchedule
  await store.toggleSchedule("sched-daily", false);
  const toggleDisableCall = engineCalls.find((c) => c.method === "scheduledTasks.setEnabled");
  assert.deepEqual(toggleDisableCall?.params, { id: "sched-daily", enabled: false });

  const callsBeforeEnable = engineCalls.length;
  await store.toggleSchedule("sched-daily", true);
  const enableUpsert = engineCalls.slice(callsBeforeEnable).find((c) => c.method === "scheduledTasks.upsert");
  assert.ok(enableUpsert, "enable must atomically re-assert policy-verified config via scheduledTasks.upsert");
  assert.equal(enableUpsert.params.id, "sched-daily");
  assert.equal(enableUpsert.params.requireExisting, true);
  assert.equal(enableUpsert.params.enabled, true);
  assert.equal(
    engineCalls.slice(callsBeforeEnable).some((c) => c.method === "scheduledTasks.setEnabled"),
    false,
    "enable must not call bare scheduledTasks.setEnabled",
  );

  const callsBeforeRun = engineCalls.length;
  await assert.rejects(
    () => store.runScheduleNow("sched-daily"),
    (err: { serverCode?: string; httpStatus?: number }) =>
      err.serverCode === "schedule_run_now_unsupported" && err.httpStatus === 403,
  );
  assert.equal(
    engineCalls.length,
    callsBeforeRun,
    "Refused schedule.run_now must never invoke scheduledTasks.upsert or scheduledTasks.runNow",
  );

  for (const wire of fleetSchedules) {
    const [task] = normalizeHostSchedulesSnapshot({ tasks: [wire] }).tasks;
    assert.ok(task);
    assert.equal(task.modelSelection?.provider, "antigravity");
    assert.equal(task.modelSelection?.model, "gemini-4-neon");
    assert.equal(task.threadMode, wire.freshSession ? "fresh_session" : "continue");
    assert.deepEqual(encodeScheduledTask(task), wire);
    const editedSchedule = { type: "interval" as const, everyMs: (wire.schedule as { everyMs: number }).everyMs + 60_000 };
    const edit = buildScheduleEdit(task, {
      title: task.title,
      prompt: "Updated fleet prompt",
      projectId: task.projectId,
      threadMode: task.threadMode,
      schedule: editedSchedule,
    });
    assert.ok(edit);
    await store.upsertSchedule(edit);
    const expected = { ...wire, prompt: edit.prompt, schedule: editedSchedule, threadMode: task.threadMode };
    assert.deepEqual(fleetState.get(wire.id), expected);
    await store.toggleSchedule(task.id, false);
    assert.deepEqual(fleetState.get(wire.id), { ...expected, enabled: false });
    await store.toggleSchedule(task.id, true);
    assert.equal(engineCalls.at(-1)?.params.freshSession, wire.freshSession);
    assert.deepEqual(fleetState.get(wire.id), expected);
  }

  // An omitted destination retains the verified stored binding.
  const callsBeforeEdit = engineCalls.length;
  await store.upsertSchedule({
    id: "sched-daily",
    requireExisting: true,
    title: "Daily Digest Edited",
    prompt: "Updated prompt",
    enabled: true,
    schedule: { type: "fixed_time", cadence: "daily", hour: 9, minute: 0 },
    projectId: "proj-cs",
    workspaceStrategy: { type: "root" },
    modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
  });
  const editCall = engineCalls.slice(callsBeforeEdit).find((c) => c.method === "scheduledTasks.upsert");
  assert.ok(editCall);
  assert.equal(editCall.params.unbindThread, undefined);
  assert.equal(editCall.params.threadId, "thr-audit");

  const unverifiedEdit = {
    id: "sched-daily",
    requireExisting: true,
    title: "Daily Digest Edited",
    prompt: "Updated prompt",
    enabled: true,
    schedule: { type: "interval" as const, everyMs: 60_000 },
    projectId: "proj-cs",
    workspaceStrategy: { type: "root" as const },
    modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
  };
  // The stored task has no freshSession field before the explicit mode edit.
  assert.equal("freshSession" in editCall.params, false);
  await store.upsertSchedule({ ...unverifiedEdit, threadMode: "fresh_session" });
  const freshEdit = engineCalls.at(-1);
  assert.equal(freshEdit?.method, "scheduledTasks.upsert");
  assert.equal(freshEdit?.params.id, "sched-daily");
  assert.equal(freshEdit?.params.threadMode, "fresh_session");
  assert.equal(freshEdit?.params.freshSession, true);
  assert.equal(freshEdit?.params.threadId, "thr-audit");

  await store.upsertSchedule(unverifiedEdit);
  assert.equal(engineCalls.at(-1)?.params.freshSession, true);
  await store.upsertSchedule({ ...unverifiedEdit, threadMode: "continue" });
  assert.equal(engineCalls.at(-1)?.params.freshSession, false);
  await store.upsertSchedule(unverifiedEdit);
  assert.equal(engineCalls.at(-1)?.params.freshSession, false);

  const callsBeforeUnverified = engineCalls.length;
  await assert.rejects(
    () => store.upsertSchedule({ ...unverifiedEdit, threadId: "unknown-thread" }),
    (err: { serverCode?: string; httpStatus?: number }) =>
      err.serverCode === "schedule_thread_unverified" && err.httpStatus === 403,
  );
  assert.equal(engineCalls.length, callsBeforeUnverified);
  await store.upsertSchedule({ ...unverifiedEdit, unbindThread: true });
  const clearCall = engineCalls.at(-1);
  assert.equal(clearCall?.params.unbindThread, true);
  assert.equal(clearCall?.params.threadId, undefined);

  await store.deleteSchedule("sched-daily");
  const delCall = engineCalls.find((c) => c.method === "scheduledTasks.delete");
  assert.deepEqual(delCall?.params, { id: "sched-daily" });

  // 5. Broker direct fail-closed mutation checks:
  let seq = 500;
  const signBrokerCmd = async (kind: string, payloadObj: Record<string, unknown>, bindingId = "-", bindingEpoch = 0) => {
    const now = Date.now();
    seq += 1;
    return signOwnerCommandEnvelope(
      {
        version: 1,
        device_id: DEVICE_ID,
        device_generation: 1,
        binding_id: bindingId,
        binding_epoch: bindingEpoch,
        key_id: signer.keyId,
        client_seq: seq,
        command_id: `cmd-${seq}`,
        command_kind: kind as never,
        issued_at_ms: now,
        expires_at_ms: now + 30_000,
        canonical_payload_utf8: JSON.stringify(payloadObj),
      },
      signer,
    );
  };

  // 5a. Webhook schedule upsert MUST be refused (403 webhook_schedules_disabled)
  const webhookEnv = await signBrokerCmd("schedule.upsert", {
    title: "Bad Hook",
    prompt: "Run",
    enabled: true,
    schedule: { type: "webhook", signature: null },
    projectId: "proj-cs",
    workspaceStrategy: { type: "root" },
    modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
  });
  await assert.rejects(
    () => broker.handleRemoteOwnerCommand(webhookEnv, { trustSource: "local_owner_ipc" }),
    (err: { code?: string; httpStatus?: number }) =>
      err.code === "webhook_schedules_disabled" && err.httpStatus === 403,
  );

  // 5b. workspaceStrategy.worktreePath outside allowed_workspaces MUST be refused
  const escapeEnv = await signBrokerCmd("schedule.upsert", {
    title: "Escape",
    prompt: "Run",
    enabled: true,
    schedule: { type: "interval", everyMs: 60_000 },
    projectId: "proj-cs",
    workspaceStrategy: { type: "existing_worktree", worktreePath: outsideWorkspace },
    modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
  });
  await assert.rejects(
    () => broker.handleRemoteOwnerCommand(escapeEnv, { trustSource: "local_owner_ipc" }),
    (err: { httpStatus?: number }) => err.httpStatus === 403,
  );

  // 5c. Disallowed provider MUST be refused (403 provider_not_allowed)
  const badProviderEnv = await signBrokerCmd("schedule.upsert", {
    title: "Bad Provider",
    prompt: "Run",
    enabled: true,
    schedule: { type: "interval", everyMs: 60_000 },
    projectId: "proj-cs",
    workspaceStrategy: { type: "root" },
    modelSelection: { provider: "disallowed-provider", model: "x" },
  });
  await assert.rejects(
    () => broker.handleRemoteOwnerCommand(badProviderEnv, { trustSource: "local_owner_ipc" }),
    (err: { code?: string; httpStatus?: number }) =>
      err.code === "provider_not_allowed" && err.httpStatus === 403,
  );

  // 5d. Spoofed createdBy / creationSource / workspaceStrategy.repositories stripped
  const spoofEnv = await signBrokerCmd("schedule.upsert", {
    title: "Clean Strip",
    prompt: "Run",
    enabled: true,
    schedule: { type: "interval", everyMs: 60_000 },
    projectId: "proj-cs",
    createdBy: { kind: "system", label: "spoofed" },
    creationSource: "system_spoof",
    workspaceStrategy: {
      type: "worktree",
      baseRef: "origin/main",
      repositories: [{ path: outsideWorkspace }],
    },
    modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
  });
  await broker.handleRemoteOwnerCommand(spoofEnv, { trustSource: "local_owner_ipc" });
  const lastUpsert = [...engineCalls].reverse().find((c) => c.method === "scheduledTasks.upsert");
  assert.ok(lastUpsert);
  assert.equal("createdBy" in lastUpsert.params, false);
  assert.equal("creationSource" in lastUpsert.params, false);
  assert.equal("repositories" in (lastUpsert.params.workspaceStrategy as Record<string, unknown>), false);
  assert.equal(lastUpsert.params.runtimeMode, "approval-required");

  // 5e. Binding-scoped scheduledTasks.list MUST be refused
  const bindingListEnv = await signBrokerCmd(
    "orchestration.read",
    { method: "scheduledTasks.list", params: {} },
    BINDING_ID,
    1,
  );
  await assert.rejects(
    () => broker.handleRemoteOwnerCommand(bindingListEnv, { trustSource: "local_owner_ipc" }),
    (err: { httpStatus?: number }) => err.httpStatus === 403 || err.httpStatus === 400,
  );

  // 5f. Pre-existing out-of-policy tasks MUST fail closed on enable & run_now, while disable & delete remain available for cleanup!
  const disallowedPreExistingCases: ReadonlyArray<{
    readonly id: string;
    readonly expectedCode?: string;
  }> = [
    { id: "sched-hook", expectedCode: "webhook_schedules_disabled" },
    { id: "sched-bad-provider", expectedCode: "provider_not_allowed" },
    { id: "sched-elevated-mode", expectedCode: "runtime_mode_exceeds_policy" },
    { id: "sched-outside-project" },
    { id: "sched-outside-wt" },
    { id: "sched-outside-repo" },
    { id: "sched-outside-thread" },
    { id: "sched-unverified-thread", expectedCode: "schedule_thread_unverified" },
    { id: "sched-unknown-never-seen", expectedCode: "schedule_policy_unverified" },
  ];

  for (const tc of disallowedPreExistingCases) {
    const callsBefore = engineCalls.length;
    const enableEnv = await signBrokerCmd("schedule.toggle", { id: tc.id, enabled: true });
    await assert.rejects(
      () => broker.handleRemoteOwnerCommand(enableEnv, { trustSource: "local_owner_ipc" }),
      (err: { code?: string; httpStatus?: number }) =>
        err.httpStatus === 403 && (!tc.expectedCode || err.code === tc.expectedCode),
      `Expected enable of ${tc.id} to be refused`,
    );
    const runNowEnv = await signBrokerCmd("schedule.run_now", { id: tc.id });
    await assert.rejects(
      () => broker.handleRemoteOwnerCommand(runNowEnv, { trustSource: "local_owner_ipc" }),
      (err: { code?: string; httpStatus?: number }) =>
        err.httpStatus === 403 && err.code === "schedule_run_now_unsupported",
      `Expected run_now of ${tc.id} to be refused`,
    );
    assert.equal(
      engineCalls.length,
      callsBefore,
      `Refused enable/run_now for ${tc.id} must never invoke any Engine RPC`,
    );
  }

  // Cleanup: disable (`enabled: false`) and delete MUST succeed even on pre-existing webhooks and out-of-policy tasks!
  for (const cleanupId of ["sched-hook", "sched-bad-provider", "sched-elevated-mode", "sched-outside-project"]) {
    const disableEnv = await signBrokerCmd("schedule.toggle", { id: cleanupId, enabled: false });
    const disableRes = await broker.handleRemoteOwnerCommand(disableEnv, { trustSource: "local_owner_ipc" });
    assert.equal(disableRes.ok, true);
    const deleteEnv = await signBrokerCmd("schedule.delete", { id: cleanupId });
    const deleteRes = await broker.handleRemoteOwnerCommand(deleteEnv, { trustSource: "local_owner_ipc" });
    assert.equal(deleteRes.ok, true);
  }

  // 5g. schedule.upsert targeting a project outside allowed_workspace_roots MUST be refused
  const outsideProjectUpsert = await signBrokerCmd("schedule.upsert", {
    title: "Outside Project Upsert",
    prompt: "Run",
    enabled: true,
    schedule: { type: "interval", everyMs: 60_000 },
    projectId: "proj-outside",
    workspaceStrategy: { type: "root" },
    modelSelection: { provider: "codex", model: "gpt-5.3-codex" },
  });
  await assert.rejects(
    () => broker.handleRemoteOwnerCommand(outsideProjectUpsert, { trustSource: "local_owner_ipc" }),
    (err: { httpStatus?: number }) => err.httpStatus === 403,
  );

  // 6. Live push update propagates immediately to HostDeviceShellStore, and atomic enable on an
  // unbound task (threadId: null) explicitly sends unbindThread: true.
  assert.ok(schedulesEmit);
  schedulesEmit({
    timeZone: "UTC",
    tasks: [makeRawSchedule({ id: "sched-pushed", title: "Live Pushed", enabled: false, threadId: null })],
  });
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(store.getSnapshot().schedules.length, 1);
  assert.equal(store.getSnapshot().schedules[0]?.id, "sched-pushed");
  assert.equal(store.getSnapshot().schedulesTimeZone, "UTC");

  const callsBeforeUnboundEnable = engineCalls.length;
  const unboundEnableEnv = await signBrokerCmd("schedule.toggle", { id: "sched-pushed", enabled: true });
  assert.equal((await broker.handleRemoteOwnerCommand(unboundEnableEnv, { trustSource: "local_owner_ipc" })).ok, true);
  const unboundEnableCall = engineCalls.slice(callsBeforeUnboundEnable).find((c) => c.method === "scheduledTasks.upsert");
  assert.ok(unboundEnableCall);
  assert.equal(unboundEnableCall.params.unbindThread, true);
  assert.equal("threadId" in unboundEnableCall.params, false);
  assert.equal(unboundEnableCall.params.enabled, true);

  // 6b. If scheduledTasks.subscribe drops and cannot be re-verified, enable & run_now fail closed,
  // while disable & delete remain available for cleanup.
  blockResubscribe = true;
  schedulesOnEnd?.();
  const droppedEnableEnv = await signBrokerCmd("schedule.toggle", { id: "sched-pushed", enabled: true });
  await assert.rejects(
    () => broker.handleRemoteOwnerCommand(droppedEnableEnv, { trustSource: "local_owner_ipc" }),
    (err: { code?: string; httpStatus?: number }) =>
      err.code === "schedule_policy_unverified" && err.httpStatus === 403,
  );
  const droppedRunEnv = await signBrokerCmd("schedule.run_now", { id: "sched-pushed" });
  await assert.rejects(
    () => broker.handleRemoteOwnerCommand(droppedRunEnv, { trustSource: "local_owner_ipc" }),
    (err: { code?: string; httpStatus?: number }) =>
      err.code === "schedule_run_now_unsupported" && err.httpStatus === 403,
  );
  const droppedDisableEnv = await signBrokerCmd("schedule.toggle", { id: "sched-pushed", enabled: false });
  assert.equal((await broker.handleRemoteOwnerCommand(droppedDisableEnv, { trustSource: "local_owner_ipc" })).ok, true);
  const droppedDeleteEnv = await signBrokerCmd("schedule.delete", { id: "sched-pushed" });
  assert.equal((await broker.handleRemoteOwnerCommand(droppedDeleteEnv, { trustSource: "local_owner_ipc" })).ok, true);

  // 7. Close cleans up scheduledTasks.subscribe handle (re-enable stream briefly to verify unsubscribe)
  blockResubscribe = false;
  const resubListEnv = await signBrokerCmd("orchestration.read", { method: "scheduledTasks.list", params: {} });
  await broker.handleRemoteOwnerCommand(resubListEnv, { trustSource: "local_owner_ipc" });
  await broker.flushPendingSubscriptions();
  broker.close();
  assert.equal(schedulesUnsubscribed, true);
});

test("RelaySessionClient drops orchestration_v2_schedules_snapshot on binding-scoped sessions", async () => {
  let received = 0;
  let openHandler: (() => void) | null = null;
  let messageHandler: ((ev: { readonly data: unknown }) => void) | null = null;

  const fakeWs: RelayWebSocketLike = {
    readyState: 1,
    send() {},
    close() {},
    addEventListener(type: string, listener: (...args: any[]) => void) {
      if (type === "open") openHandler = listener as () => void;
      if (type === "message") messageHandler = listener as (ev: { readonly data: unknown }) => void;
    },
  };

  const client = new RelaySessionClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    relayUrl: "wss://api.commonswarm.example/relay/v1",
    target: { lane: "owner", bindingId: BINDING_ID },
    pinned: createPinned(),
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "tok",
    fetchFn: async () =>
      new Response(
        JSON.stringify({
          ticket: "jwt-test",
          relay_url: "wss://api.commonswarm.example/relay/v1",
          lane: "owner",
          role: "viewer",
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: BINDING_ID,
          binding_epoch: 1,
          control_key_epoch: 1,
          expires_in_sec: 60,
          expires_at: new Date(Date.now() + 60_000).toISOString(),
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    webSocketFactory: () => fakeWs,
    reauthIntervalMs: 0,
    autoReconnect: false,
    sendHelloOnConnect: false,
    onOrchestrationSchedulesFrame: () => {
      received += 1;
    },
  });

  const connectPromise = client.connect();
  await new Promise((r) => setTimeout(r, 15));
  openHandler?.();
  messageHandler?.({ data: JSON.stringify({ type: "auth_ok", lane: "owner", role: "viewer" }) });
  await connectPromise;

  const validFrame = {
    version: ORCHESTRATION_V2_ENVELOPE_VERSION,
    type: "orchestration_v2_schedules_snapshot",
    binding_id: "-",
    binding_epoch: 0,
    snapshot: { tasks: [makeRawSchedule()] },
  };
  assert.equal(isOrchestrationV2SchedulesFrame(validFrame), true);

  messageHandler?.({
    data: JSON.stringify({
      type: "ThreadSnapshot",
      lane: "owner",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      payload: validFrame,
    }),
  });

  assert.equal(received, 0);
  client.dispose();
});
