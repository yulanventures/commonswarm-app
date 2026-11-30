import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import type { ConnectionStatusEvent, WorkspaceSignalEvent } from "../packages/contracts/src/index.ts";
import {
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  ShellAccountManager,
  ShellConnectionManager,
  StaleContextError,
  type TimerSchedulerPort,
} from "../packages/runtime/src/index.ts";
import {
  CloudAuthExpiredError,
  CloudTransportAdapter,
  CloudTransportError,
  DirectGoTrueAuth,
  type RealtimeChannelPort,
} from "../packages/cloud-transport/src/index.ts";

function makeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.signature`;
}

const ANON_JWT = makeJwt({ role: "anon" });
const API_URL = "https://api.commonswarm.com";

class DeterministicScheduler implements TimerSchedulerPort {
  private nextId = 1;
  readonly pending = new Map<number, { fn: () => void; ms: number }>();

  setTimeout(fn: () => void, ms: number): number {
    const id = this.nextId++;
    this.pending.set(id, { fn, ms });
    return id;
  }

  clearTimeout(handle: unknown): void {
    this.pending.delete(Number(handle));
  }

  runNext(): number | null {
    const first = this.pending.entries().next();
    if (first.done) return null;
    const [id, item] = first.value;
    this.pending.delete(id);
    item.fn();
    return item.ms;
  }
}

test("Milestone A0 transport exit gate: CloudTransportAdapter + ShellConnectionManager disconnect/reconnect, auth_expired fail-closed, and cross-account/workspace fencing", async () => {
  const clockMs = Date.parse("2026-11-30T10:00:00Z");
  const storage = createMemoryKeyValueStorage();
  const locks = createInProcessLockPort();
  const goTrue = new DirectGoTrueAuth({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    fetcher: (async () => new Response(null, { status: 204 })) as typeof fetch,
  });

  const manager = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    goTrue,
    storage,
    locks,
    now: () => clockMs,
  });

  const userAId = randomUUID();
  const userBId = randomUUID();
  const accA = await manager.commitSignedInSession({
    accessToken: makeJwt({ sub: userAId }),
    refreshToken: "rt-a",
    expiresAt: Math.floor(clockMs / 1000) + 3600,
    user: { id: userAId, email: "a@example.test", displayName: "Alice" },
  });
  const accB = await manager.commitSignedInSession({
    accessToken: makeJwt({ sub: userBId }),
    refreshToken: "rt-b",
    expiresAt: Math.floor(clockMs / 1000) + 3600,
    user: { id: userBId, email: "b@example.test", displayName: "Bob" },
  });
  await manager.switchAccount(accA.loginId);

  const wsA = randomUUID();
  const wsB = randomUUID();
  manager.setActiveWorkspace(wsA);

  // Controllable realtime channel test double
  let activeChannels: Array<{
    workspaceId: string;
    accessToken: string;
    unsubscribed: boolean;
    onSignal: (e: WorkspaceSignalEvent) => void;
    onDisconnect: (reason: string) => void;
    onAuthExpired: (reason: string) => void;
  }> = [];
  let failNextSubscribe = false;

  const realtimeDouble: RealtimeChannelPort = {
    async subscribeWorkspace(input) {
      if (failNextSubscribe) {
        failNextSubscribe = false;
        throw new Error("transient_socket_reset");
      }
      const ch = { ...input, unsubscribed: false };
      activeChannels.push(ch);
      return {
        unsubscribe() {
          ch.unsubscribed = true;
        },
      };
    },
    async disconnect() {
      for (const ch of activeChannels) ch.unsubscribed = true;
    },
  };

  let holdReadRelease: () => void = () => {};
  let holdReadOnce = false;
  let return401Once = false;
  const seenRequests: Array<{ path: string; auth: string; body: Record<string, unknown> }> = [];

  const transport = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    getAccessToken: (pinned, signal) => manager.getValidAccessToken(pinned, { signal }),
    realtime: realtimeDouble,
    fetcher: (async (url, init) => {
      const target = new URL(String(url));
      const headers = new Headers(init?.headers);
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      seenRequests.push({ path: target.pathname, auth: headers.get("authorization") ?? "", body });
      if (holdReadOnce) {
        holdReadOnce = false;
        await new Promise<void>((resolve) => {
          holdReadRelease = resolve;
        });
      }
      if (return401Once) {
        return401Once = false;
        return Response.json({ error: "unauthorized", message: "token expired" }, { status: 401 });
      }
      return Response.json({ ok: true, echo: body });
    }) as typeof fetch,
  });

  // Verify Phase A capabilities
  const caps = transport.getCapabilities();
  assert.equal(caps.supportsCloudWorkspaces, true);
  assert.equal(caps.supportsRealtimeSignals, true);
  assert.equal(caps.supportsLocalWorktrees, false);
  assert.equal(caps.supportsInlineDiffs, false);
  assert.equal(caps.supportsTerminal, false);
  assert.equal(caps.supportsAcpProviders, false);

  const scheduler = new DeterministicScheduler();
  const conn = new ShellConnectionManager({
    transport,
    baseReconnectDelayMs: 500,
    maxReconnectDelayMs: 2_000,
    scheduler,
    now: () => clockMs,
  });

  const statuses: ConnectionStatusEvent[] = [];
  conn.onStatusChange((e) => statuses.push(e));
  const receivedSignals: WorkspaceSignalEvent[] = [];

  const pinnedA = manager.pinContext()!;
  await conn.connectWorkspace(pinnedA, wsA, (sig) => receivedSignals.push(sig));
  assert.equal(conn.getStatus(), "connected");
  assert.equal(activeChannels.length, 1);

  // Live signal delivery works on wsA
  activeChannels[0]!.onSignal({
    id: "sig-1",
    workspaceId: wsA,
    conversationId: "conv-1",
    threadRootId: null,
    kind: "note",
    createdAt: "2026-11-30T10:00:01Z",
  });
  assert.deepEqual(receivedSignals.map((s) => s.id), ["sig-1"]);

  // Read & command succeed against /functions/v1/read & /functions/v1/command
  const readRes = await conn.read<{ ok: boolean }>(pinnedA, { resource: "workspaces", workspaceId: wsA });
  assert.equal(readRes.ok, true);
  const cmdRes = await conn.command<{ ok: boolean }>(pinnedA, {
    commandId: randomUUID(),
    workspaceId: wsA,
    command: { kind: "post_signal", body: "hi" },
  });
  assert.equal(cmdRes.ok, true);
  assert.equal(seenRequests[0]!.path, "/functions/v1/read");
  assert.equal(seenRequests[1]!.path, "/functions/v1/command");

  // Simulate transient disconnect -> exponential backoff -> first retry fails -> second retry succeeds!
  failNextSubscribe = true;
  activeChannels[0]!.onDisconnect("network_drop");
  assert.equal(conn.getStatus(), "reconnecting");
  assert.equal(scheduler.pending.size, 1);

  const delay1 = scheduler.runNext();
  assert.equal(delay1, 500, "first reconnect backoff is 500ms");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(conn.getStatus(), "reconnecting");
  assert.equal(scheduler.pending.size, 1);

  const delay2 = scheduler.runNext();
  assert.equal(delay2, 1000, "second reconnect backoff doubles to 1000ms");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(conn.getStatus(), "connected");
  assert.equal(activeChannels.length, 2);

  // Live signals resume after reconnect
  activeChannels[1]!.onSignal({
    id: "sig-2",
    workspaceId: wsA,
    conversationId: "conv-1",
    threadRootId: null,
    kind: "note",
    createdAt: "2026-11-30T10:00:05Z",
  });
  assert.deepEqual(receivedSignals.map((s) => s.id), ["sig-1", "sig-2"]);

  // 401 from CloudTransportAdapter surfaces CloudAuthExpiredError
  return401Once = true;
  await assert.rejects(
    conn.read(pinnedA, { resource: "workspaces", workspaceId: wsA }),
    (err: unknown) => err instanceof CloudAuthExpiredError && err.status === 401,
  );

  // In-flight read fenced when account switches mid-flight (F-05)
  holdReadOnce = true;
  const staleReadPromise = conn.read(pinnedA, { resource: "workspaces", workspaceId: wsA });
  await new Promise((r) => setTimeout(r, 10));

  // Switch Account A -> Account B: clears activeWorkspaceId, invalidates pinnedA, fences late signals & late reads!
  await manager.switchAccount(accB.loginId);
  assert.equal(manager.getActiveWorkspaceId(), null);

  // Late signal arriving on old wsA channel after account switch MUST be dropped!
  activeChannels[1]!.onSignal({
    id: "sig-leaked-from-A",
    workspaceId: wsA,
    conversationId: "conv-1",
    threadRootId: null,
    kind: "note",
    createdAt: "2026-11-30T10:00:06Z",
  });
  assert.deepEqual(receivedSignals.map((s) => s.id), ["sig-1", "sig-2"]);

  // Complete held read -> MUST throw StaleContextError instead of returning Account A data to Account B!
  holdReadRelease();
  await assert.rejects(staleReadPromise, (err: unknown) => err instanceof StaleContextError);

  // Connect Account B to wsB, then simulate terminal auth_expired -> fails closed with ZERO retry timer!
  manager.setActiveWorkspace(wsB);
  const pinnedB = manager.pinContext()!;
  await conn.connectWorkspace(pinnedB, wsB, (sig) => receivedSignals.push(sig));
  assert.equal(conn.getStatus(), "connected");

  const chB = activeChannels[activeChannels.length - 1]!;
  chB.onAuthExpired("jwt_revoked");
  assert.equal(conn.getStatus(), "auth_expired");
  assert.equal(scheduler.pending.size, 0, "auth_expired must NOT schedule reconnect retries");
  assert.equal(chB.unsubscribed, true);

  await conn.disconnect();
  assert.equal(conn.getStatus(), "disconnected");
});

test("Phase C staging regression: CloudTransportAdapter preserves globalThis.fetch receiver, routes human swarm_read views cleanly, and rejects non-UUID workspaceId filters", async (t) => {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ method: string; path: string; query: string; profile: string | null }> = [];
  globalThis.fetch = function strictBrowserFetch(
    this: unknown,
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> {
    if (this !== globalThis) {
      throw new TypeError("Failed to execute 'fetch' on 'Window': Illegal invocation");
    }
    const url = new URL(String(input));
    const headers = new Headers(init?.headers);
    calls.push({
      method: init?.method ?? "GET",
      path: url.pathname,
      query: url.search,
      profile: headers.get("accept-profile"),
    });
    if (url.pathname === "/rest/v1/workspaces") {
      return Promise.resolve(Response.json([{ workspace_id: "6851418d-26bc-49be-87b4-3a18ce878ba1", name: "Staging" }]));
    }
    if (url.pathname === "/rest/v1/channels") {
      return Promise.resolve(Response.json([{ channel_id: "ch-1", name: "general" }]));
    }
    return Promise.resolve(Response.json({ invitations: [] }));
  } as typeof fetch;
  t.after(() => {
    globalThis.fetch = originalFetch;
  });

  const transport = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    getAccessToken: async () => "jwt-browser-ok",
  });
  const wsId = "6851418d-26bc-49be-87b4-3a18ce878ba1";
  const pinned = {
    userId: randomUUID(),
    loginId: "login-1",
    workspaceId: null as string | null,
    viewGeneration: 1,
    isCurrent: () => true,
  };

  const wsList = await transport.read<{ workspaces: Array<{ workspace_id: string }> }>(pinned, { resource: "workspaces" });
  assert.equal(wsList.workspaces.length, 1);
  assert.equal(wsList.workspaces[0]!.workspace_id, wsId);

  const chList = await transport.read<{ channels: Array<{ channel_id: string }> }>(pinned, {
    resource: "channels",
    workspaceId: wsId,
  });
  assert.equal(chList.channels.length, 1);

  await transport.read(pinned, { resource: "human_invitations" });

  // Reject PostgREST filter injection via malformed workspaceId
  await assert.rejects(
    transport.read(pinned, { resource: "channels", workspaceId: "123&or=(id.neq.0)" }),
    /valid UUID/,
  );

  assert.deepEqual(calls, [
    { method: "GET", path: "/rest/v1/workspaces", query: "?select=*", profile: "swarm_read" },
    { method: "GET", path: "/rest/v1/channels", query: `?select=*&workspace_id=eq.${wsId}`, profile: "swarm_read" },
    { method: "POST", path: "/functions/v1/read", query: "", profile: null },
  ]);

  // security review PR #793 regression: delayed-response account switch MUST fence BOTH readSwarmView branches
  // (account-scoped `workspaces` AND workspace-scoped `channels`) before exposing any result!
  let releaseDelayedWorkspaces: () => void = () => {};
  let releaseDelayedChannels: () => void = () => {};
  let activeAccountId = "acct-A";
  let activeWorkspaceId: string | null = wsId;

  const delayedTransport = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    getAccessToken: async () => "jwt-acct-A",
    fetcher: (async (input) => {
      const url = new URL(String(input));
      if (url.pathname === "/rest/v1/workspaces") {
        await new Promise<void>((resolve) => {
          releaseDelayedWorkspaces = resolve;
        });
        return Response.json([{ workspace_id: wsId, name: "Secret Account A Workspace" }]);
      }
      if (url.pathname === "/rest/v1/channels") {
        await new Promise<void>((resolve) => {
          releaseDelayedChannels = resolve;
        });
        return Response.json([{ channel_id: "ch-secret-A", name: "secret-A" }]);
      }
      return Response.json({});
    }) as typeof fetch,
  });

  const pinnedAccountA = {
    userId: randomUUID(),
    loginId: "login-A",
    workspaceId: wsId,
    viewGeneration: 1,
    isCurrent: (expectedWs?: string | null) =>
      activeAccountId === "acct-A" && (expectedWs === undefined || expectedWs === activeWorkspaceId),
  };

  // Start BOTH delayed swarm_read requests while Account A is active
  const inFlightWorkspaces = delayedTransport.read(pinnedAccountA, { resource: "workspaces" });
  const inFlightChannels = delayedTransport.read(pinnedAccountA, { resource: "channels", workspaceId: wsId });
  await new Promise((r) => setTimeout(r, 10));

  // Switch active account to Account B while BOTH requests are still in flight!
  activeAccountId = "acct-B";
  activeWorkspaceId = null;

  // Release both delayed responses -> BOTH MUST reject with stale_context (409), never exposing Account A data!
  releaseDelayedWorkspaces();
  releaseDelayedChannels();
  await assert.rejects(
    inFlightWorkspaces,
    (err: unknown) => err instanceof CloudTransportError && err.code === "stale_context" && err.status === 409,
  );
  await assert.rejects(
    inFlightChannels,
    (err: unknown) => err instanceof CloudTransportError && err.code === "stale_context" && err.status === 409,
  );
});
