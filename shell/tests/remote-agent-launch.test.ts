/**
 * Bounded, account/device-scoped remote agent launch journal & resumable orchestration tests.
 *
 * Covers every client durability & safety requirement for PR 2 of 2:
 * - Persists operation record with stable command IDs (including `thread.launch`) BEFORE the
 *   first mutation, strictly scoped to `(originHash, userId, deviceId)`, bounded to 16 entries
 *   and 24h TTL.
 * - Resumes the exact same operation after restart or unknown outcomes at any step
 *   (`thread.launch`, `create_agent_principal`, `bind_agent_thread`, `binding.bind`) without
 *   duplicating host threads, cloud seats, or cloud bindings.
 * - Makes cloud-bound / local-pending state visibly recoverable and supports explicit
 *   owner-authorized cleanup (`unbind_agent_thread` with stable `cleanupCommandId`).
 * - Fences mid-flight account/workspace switches (`stale_context`) and erases journals on
 *   account sign-out / sign-out-all.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import type { PinnedAccountContext } from "../packages/runtime/src/account-manager.ts";
import {
  MemoryRemoteAgentLaunchStorage,
  REMOTE_AGENT_LAUNCH_MAX_ENTRIES,
  REMOTE_AGENT_LAUNCH_TTL_MS,
  SessionClientError,
  cleanupAbandonedRemoteAgentLaunch,
  clearAllRemoteAgentLaunchJournals,
  clearRemoteAgentLaunchJournalForAccount,
  describeRemoteAgentLaunchStage,
  executeOrResumeRemoteAgentLaunch,
  listRemoteAgentLaunchRecords,
  type BindLaunchedHostThreadOptions,
  type LaunchHostThreadOptions,
  type RemoteAgentLaunchCommandPort,
  type RemoteAgentLaunchHostPort,
} from "../packages/session-client/src/index.ts";

const ORIGIN_HASH = "orig-1";
const USER_A = "11111111-1111-4111-8111-111111111111";
const USER_B = "22222222-2222-4222-8222-222222222222";
const WS_A = "33333333-3333-4333-8333-333333333333";
const DEVICE_A = "44444444-4444-4444-8444-444444444444";
const DEVICE_B = "55555555-5555-4555-8555-555555555555";
const PRINCIPAL_A = "66666666-6666-4666-8666-666666666666";

function makePinned(userId: string, activeRef: { current: boolean }): PinnedAccountContext {
  return {
    loginId: `login-${userId}`,
    userId,
    workspaceId: WS_A,
    viewGeneration: 1,
    isCurrent: (workspaceId?: string | null) =>
      activeRef.current && (workspaceId === undefined || workspaceId === null || workspaceId.toLowerCase() === WS_A),
  } as PinnedAccountContext;
}

test("remote agent launch persists before first mutation, resumes across restarts at every step with identical command IDs, and deletes record on completion", async () => {
  const storage = new MemoryRemoteAgentLaunchStorage();
  const active = { current: true };
  const pinned = makePinned(USER_A, active);
  const scope = { originHash: ORIGIN_HASH, userId: USER_A, deviceId: DEVICE_A };

  const launchCalls: LaunchHostThreadOptions[] = [];
  const bindHostCalls: BindLaunchedHostThreadOptions[] = [];
  const cloudCalls: Array<{
    readonly commandId: string;
    readonly workspaceId: string;
    readonly scope?: "workspace" | "account";
    readonly command: Readonly<Record<string, unknown>>;
  }> = [];

  let failAt: "launch" | "seat" | "cloud_bind" | "local_bind" | null = "launch";

  const hostPort: RemoteAgentLaunchHostPort = {
    launchThread: async (opts) => {
      // Journal record MUST already be persisted BEFORE thread.launch mutates the host!
      const persistedBefore = listRemoteAgentLaunchRecords(storage, scope, { workspaceId: WS_A });
      assert.equal(persistedBefore.length, 1);
      assert.equal(persistedBefore[0]!.launchCommandId, opts.commandId);
      launchCalls.push(opts);
      if (failAt === "launch") {
        throw new Error("network timeout after thread.launch");
      }
      return {
        threadId: "thr-1",
        launchAuthToken: "f".repeat(64),
        launchAuthExpiresAt: "2026-12-05T00:10:00Z",
        cwd: "/workspace/repo",
        ack: { ok: true, commandId: opts.commandId ?? "", ack: { thread_id: "thr-1" } },
      };
    },
    bindLaunchedThread: async (opts) => {
      bindHostCalls.push(opts);
      if (failAt === "local_bind") {
        throw new SessionClientError("unavailable", "Host briefly offline (503)", 503, "live_cloud_binding_unverified");
      }
      return { ok: true, commandId: opts.commandId ?? "", ack: { ok: true } };
    },
  };

  const commandPort: RemoteAgentLaunchCommandPort = {
    command: async (_p, input) => {
      cloudCalls.push(input);
      if (input.command.kind === "create_agent_principal") {
        if (failAt === "seat") throw new Error("502 gateway timeout on create_agent_principal");
        return { principal: { principal_id: PRINCIPAL_A } };
      }
      if (input.command.kind === "bind_agent_thread") {
        if (failAt === "cloud_bind") throw new Error("502 gateway timeout on bind_agent_thread");
        return { binding: { binding_id: input.command.binding_id, binding_epoch: 1 } };
      }
      throw new Error(`Unexpected command ${String(input.command.kind)}`);
    },
  };

  const baseInput = {
    storage,
    originHash: ORIGIN_HASH,
    pinned,
    workspaceId: WS_A,
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    hostPort,
    commandPort,
    agentName: "Builder",
    projectId: "proj-1",
    cwd: "/workspace/repo",
    workspaceStrategy: { type: "root" as const },
    provider: "codex",
    model: "gpt-5.3-codex",
    runtimeMode: "approval-required" as const,
  };

  // Attempt 1: unknown outcome on thread.launch
  await assert.rejects(() => executeOrResumeRemoteAgentLaunch(baseInput), /network timeout/);
  let records = listRemoteAgentLaunchRecords(storage, scope, { workspaceId: WS_A });
  assert.equal(records.length, 1);
  assert.equal(records[0]!.stage, "launching_thread");
  assert.equal(records[0]!.cloudBound, false);
  const opId = records[0]!.operationId;
  const firstLaunchCmdId = records[0]!.launchCommandId;

  // Attempt 2 (simulated restart/retry): thread.launch succeeds with SAME launchCommandId, fails on seat
  failAt = "seat";
  await assert.rejects(() => executeOrResumeRemoteAgentLaunch(baseInput), /create_agent_principal/);
  assert.equal(launchCalls.length, 2);
  assert.equal(launchCalls[1]!.commandId, firstLaunchCmdId, "Retry must reuse exact same launchCommandId");
  records = listRemoteAgentLaunchRecords(storage, scope, { workspaceId: WS_A });
  assert.equal(records[0]!.operationId, opId);
  assert.equal(records[0]!.stage, "creating_seat");
  assert.equal(records[0]!.threadId, "thr-1");
  const firstSeatCmdId = records[0]!.seatCommandId;

  // Attempt 3: skips thread.launch, retries create_agent_principal with SAME seatCommandId, fails on bind_agent_thread
  failAt = "cloud_bind";
  await assert.rejects(() => executeOrResumeRemoteAgentLaunch(baseInput), /bind_agent_thread/);
  assert.equal(launchCalls.length, 2, "Must NOT re-run thread.launch once persisted");
  const seatCalls = cloudCalls.filter((c) => c.command.kind === "create_agent_principal");
  assert.equal(seatCalls.length, 2);
  assert.equal(seatCalls[0]!.commandId, firstSeatCmdId);
  assert.equal(seatCalls[1]!.commandId, firstSeatCmdId);
  records = listRemoteAgentLaunchRecords(storage, scope, { workspaceId: WS_A });
  assert.equal(records[0]!.stage, "binding_cloud");
  assert.equal(records[0]!.principalId, PRINCIPAL_A);
  const firstBindCmdId = records[0]!.bindCommandId;

  // Attempt 4: skips Steps 1-2, cloud bind succeeds, local binding.bind fails (cloud-bound / local-pending!)
  failAt = "local_bind";
  await assert.rejects(() => executeOrResumeRemoteAgentLaunch(baseInput), /503/);
  records = listRemoteAgentLaunchRecords(storage, scope, { workspaceId: WS_A });
  assert.equal(records.length, 1);
  assert.equal(records[0]!.stage, "binding_local");
  assert.equal(records[0]!.cloudBound, true);
  assert.equal(describeRemoteAgentLaunchStage(records[0]!), "Cloud bound, host bind pending");
  assert.match(records[0]!.lastError ?? "", /503/);
  const cloudBindCalls = cloudCalls.filter((c) => c.command.kind === "bind_agent_thread");
  assert.equal(cloudBindCalls.length, 2);
  assert.equal(cloudBindCalls[0]!.commandId, firstBindCmdId);
  assert.equal(cloudBindCalls[1]!.commandId, firstBindCmdId);
  assert.equal(cloudBindCalls[1]!.command.wake_thread_mode, "inbox");
  assert.equal(cloudBindCalls[1]!.command.inbound_policy, "owner_only");
  assert.equal(cloudBindCalls[1]!.command.engine_thread_id, "thr-1");

  // Attempt 5 (explicit Resume by operationId): skips Steps 1-3, retries Step 4 with SAME localBindCommandId!
  failAt = null;
  const result = await executeOrResumeRemoteAgentLaunch({
    storage,
    originHash: ORIGIN_HASH,
    pinned,
    workspaceId: WS_A,
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    hostPort,
    commandPort,
    resumeOperationId: opId,
  });
  assert.equal(result.operationId, opId);
  assert.equal(result.principalId, PRINCIPAL_A);
  assert.equal(result.threadId, "thr-1");
  assert.equal(result.bindingId, records[0]!.bindingId);
  assert.equal(bindHostCalls.length, 2);
  assert.equal(bindHostCalls[0]!.commandId, bindHostCalls[1]!.commandId);
  assert.equal(cloudCalls.filter((c) => c.command.kind === "bind_agent_thread").length, 2, "Must NOT duplicate cloud bind");
  assert.equal(listRemoteAgentLaunchRecords(storage, scope, { workspaceId: WS_A }).length, 0, "Journal cleared on completion");
});

test("abandoned cloud-bound / local-pending launch cleans up via owner-authorized unbind_agent_thread", async () => {
  const storage = new MemoryRemoteAgentLaunchStorage();
  const active = { current: true };
  const pinned = makePinned(USER_A, active);
  const scope = { originHash: ORIGIN_HASH, userId: USER_A, deviceId: DEVICE_A };

  const unbindCalls: Array<Readonly<Record<string, unknown>>> = [];
  const hostPort: RemoteAgentLaunchHostPort = {
    launchThread: async (opts) => ({
      threadId: "thr-abandon",
      launchAuthToken: "e".repeat(64),
      launchAuthExpiresAt: "2026-12-05T00:10:00Z",
      cwd: "/workspace/repo",
      ack: { ok: true, commandId: opts.commandId ?? "", ack: {} },
    }),
    bindLaunchedThread: async () => {
      throw new SessionClientError("command_rejected", "Launch authorization expired", 403, "launch_auth_expired");
    },
  };
  const commandPort: RemoteAgentLaunchCommandPort = {
    command: async (_p, input) => {
      if (input.command.kind === "create_agent_principal") {
        return { principal: { principal_id: PRINCIPAL_A } };
      }
      if (input.command.kind === "bind_agent_thread") {
        return { binding: { binding_id: input.command.binding_id, binding_epoch: 2 } };
      }
      if (input.command.kind === "unbind_agent_thread") {
        unbindCalls.push({ commandId: input.commandId, ...input.command });
        return { binding: { binding_id: input.command.binding_id, binding_epoch: 3 } };
      }
      throw new Error(`Unexpected command ${String(input.command.kind)}`);
    },
  };

  await assert.rejects(
    () =>
      executeOrResumeRemoteAgentLaunch({
        storage,
        originHash: ORIGIN_HASH,
        pinned,
        workspaceId: WS_A,
        deviceId: DEVICE_A,
        deviceGeneration: 1,
        hostPort,
        commandPort,
        agentName: "Abandoned",
        projectId: "proj-1",
      }),
    /expired/,
  );

  const pending = listRemoteAgentLaunchRecords(storage, scope, { workspaceId: WS_A });
  assert.equal(pending.length, 1);
  assert.equal(pending[0]!.cloudBound, true);

  const cleaned = await cleanupAbandonedRemoteAgentLaunch({
    storage,
    originHash: ORIGIN_HASH,
    pinned,
    workspaceId: WS_A,
    deviceId: DEVICE_A,
    operationId: pending[0]!.operationId,
    commandPort,
  });
  assert.equal(cleaned.cloudUnbound, true);
  assert.equal(unbindCalls.length, 1);
  assert.equal(unbindCalls[0]!.binding_id, pending[0]!.bindingId);
  assert.equal(unbindCalls[0]!.expected_binding_epoch, 2);
  assert.equal(unbindCalls[0]!.commandId, pending[0]!.cleanupCommandId);
  assert.equal(listRemoteAgentLaunchRecords(storage, scope, { workspaceId: WS_A }).length, 0);
});

test("journal enforces 16-entry cap, 24h TTL, mid-flight account fence, and sign-out erasure", async () => {
  const storage = new MemoryRemoteAgentLaunchStorage();
  let now = 1_760_000_000_000;
  const activeA = { current: true };
  const activeB = { current: true };
  const pinnedA = makePinned(USER_A, activeA);
  const pinnedB = makePinned(USER_B, activeB);

  const failingHost: RemoteAgentLaunchHostPort = {
    launchThread: async () => {
      throw new Error("host offline");
    },
    bindLaunchedThread: async () => {
      throw new Error("unreachable");
    },
  };
  const noopCloud: RemoteAgentLaunchCommandPort = {
    command: async () => ({}),
  };

  // Create 20 failed operations for USER_A / DEVICE_A -> bounded to 16 newest entries
  for (let i = 0; i < 20; i += 1) {
    now += 1000;
    await assert.rejects(() =>
      executeOrResumeRemoteAgentLaunch({
        storage,
        originHash: ORIGIN_HASH,
        pinned: pinnedA,
        workspaceId: WS_A,
        deviceId: DEVICE_A,
        deviceGeneration: 1,
        hostPort: failingHost,
        commandPort: noopCloud,
        agentName: `Agent-${i}`,
        projectId: "proj-1",
        nowMs: () => now,
      }),
    );
  }
  const capped = listRemoteAgentLaunchRecords(
    storage,
    { originHash: ORIGIN_HASH, userId: USER_A, deviceId: DEVICE_A },
    { workspaceId: WS_A, nowMs: () => now },
  );
  assert.equal(capped.length, REMOTE_AGENT_LAUNCH_MAX_ENTRIES);
  assert.equal(capped[0]!.agentName, "Agent-19");

  // Also add entries for USER_A / DEVICE_B and USER_B / DEVICE_A
  await assert.rejects(() =>
    executeOrResumeRemoteAgentLaunch({
      storage,
      originHash: ORIGIN_HASH,
      pinned: pinnedA,
      workspaceId: WS_A,
      deviceId: DEVICE_B,
      deviceGeneration: 1,
      hostPort: failingHost,
      commandPort: noopCloud,
      agentName: "DevB-Agent",
      projectId: "proj-1",
      nowMs: () => now,
    }),
  );
  await assert.rejects(() =>
    executeOrResumeRemoteAgentLaunch({
      storage,
      originHash: ORIGIN_HASH,
      pinned: pinnedB,
      workspaceId: WS_A,
      deviceId: DEVICE_A,
      deviceGeneration: 1,
      hostPort: failingHost,
      commandPort: noopCloud,
      agentName: "UserB-Agent",
      projectId: "proj-1",
      nowMs: () => now,
    }),
  );

  // Account switch mid-flight fences with stale_context
  const switchingHost: RemoteAgentLaunchHostPort = {
    launchThread: async (opts) => {
      activeB.current = false; // Simulate account switch during await
      return {
        threadId: "thr-stale",
        launchAuthToken: "c".repeat(64),
        launchAuthExpiresAt: null,
        cwd: "/repo",
        ack: { ok: true, commandId: opts.commandId ?? "", ack: {} },
      };
    },
    bindLaunchedThread: async () => {
      throw new Error("must not reach bindLaunchedThread");
    },
  };
  await assert.rejects(
    () =>
      executeOrResumeRemoteAgentLaunch({
        storage,
        originHash: ORIGIN_HASH,
        pinned: pinnedB,
        workspaceId: WS_A,
        deviceId: DEVICE_A,
        deviceGeneration: 1,
        hostPort: switchingHost,
        commandPort: noopCloud,
        agentName: "Stale-Agent",
        projectId: "proj-1",
        nowMs: () => now,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "stale_context",
  );

  // Sign-out for USER_A clears BOTH DEVICE_A and DEVICE_B for USER_A without touching USER_B!
  clearRemoteAgentLaunchJournalForAccount(storage, ORIGIN_HASH, USER_A);
  assert.equal(
    listRemoteAgentLaunchRecords(storage, { originHash: ORIGIN_HASH, userId: USER_A, deviceId: DEVICE_A }, { nowMs: () => now }).length,
    0,
  );
  assert.equal(
    listRemoteAgentLaunchRecords(storage, { originHash: ORIGIN_HASH, userId: USER_A, deviceId: DEVICE_B }, { nowMs: () => now }).length,
    0,
  );
  assert.ok(
    listRemoteAgentLaunchRecords(storage, { originHash: ORIGIN_HASH, userId: USER_B, deviceId: DEVICE_A }, { nowMs: () => now }).length > 0,
  );

  // 24h TTL prunes expired entries
  assert.equal(
    listRemoteAgentLaunchRecords(
      storage,
      { originHash: ORIGIN_HASH, userId: USER_B, deviceId: DEVICE_A },
      { nowMs: () => now + REMOTE_AGENT_LAUNCH_TTL_MS + 1 },
    ).length,
    0,
  );

  // clearAllRemoteAgentLaunchJournals wipes all remaining accounts
  activeB.current = true;
  await assert.rejects(() =>
    executeOrResumeRemoteAgentLaunch({
      storage,
      originHash: ORIGIN_HASH,
      pinned: pinnedB,
      workspaceId: WS_A,
      deviceId: DEVICE_A,
      deviceGeneration: 1,
      hostPort: failingHost,
      commandPort: noopCloud,
      agentName: "UserB-Fresh",
      projectId: "proj-1",
      nowMs: () => now,
    }),
  );
  clearAllRemoteAgentLaunchJournals(storage);
  assert.equal(storage.length, 0);
});
