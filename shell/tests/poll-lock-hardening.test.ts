import assert from "node:assert/strict";
import { test } from "node:test";
import {
  CloudRequestTimeoutError,
  CloudTransportAdapter,
  DirectGoTrueAuth,
} from "../packages/cloud-transport/src/index.ts";
import {
  shellAccountsStorageKey,
  shellSlotStorageKey,
  type EnvironmentTransportPort,
  type PinnedAccountContext,
  type SubscriptionHandle,
  type TransportCommandRequest,
  type TransportReadRequest,
} from "../packages/contracts/src/index.ts";
import {
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  deploymentOriginHash,
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
} from "../packages/runtime/src/index.ts";

function makeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.signature`;
}

const ANON_JWT = makeJwt({ role: "anon", iss: "commonswarm" });
const API_URL = "https://api.commonswarm.com";
const USER_ID = "00000000-0000-4000-8000-0000000000a1";
const LOGIN_ID = "11111111-1111-4111-8111-111111111111";
const WS_A = "22222222-2222-4222-8222-222222222221";
const WS_B = "22222222-2222-4222-8222-222222222222";
const CH_GENERAL = "33333333-3333-4333-8333-333333333331";

function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function seedSignedInAccount(storage: ReturnType<typeof createMemoryKeyValueStorage>, expiresAt: number) {
  const originHash = deploymentOriginHash(API_URL);
  const nowIso = "2026-12-01T12:00:00.000Z";
  storage.setItem(
    shellAccountsStorageKey(originHash),
    JSON.stringify({
      version: 1,
      allSignOutGen: 1,
      accounts: [{ userId: USER_ID, loginId: LOGIN_ID, label: "Owner", email: "owner@example.com", addedAt: nowIso, lastUsedAt: nowIso }],
    }),
  );
  storage.setItem(
    shellSlotStorageKey(originHash, LOGIN_ID),
    JSON.stringify({
      accessToken: "token-initial",
      refreshToken: "refresh-initial",
      expiresAt,
      user: { id: USER_ID, email: "owner@example.com", displayName: "Owner" },
    }),
  );
}

test("DirectGoTrueAuth refresh timeout releases ShellAccountManager Web Locks and does not expire the session", async () => {
  const storage = createMemoryKeyValueStorage();
  const locks = createInProcessLockPort();
  const nowMs = Date.parse("2026-12-01T12:00:00.000Z");
  // Already expired so getValidAccessToken triggers refreshSession under registry + slot locks.
  seedSignedInAccount(storage, Math.floor(nowMs / 1000) - 60);

  let refreshAttempts = 0;
  let abortedSignals = 0;
  const goTrue = new DirectGoTrueAuth({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    requestTimeoutMs: 40,
    fetcher: (async (_input, init) => {
      refreshAttempts += 1;
      if (refreshAttempts === 1) {
        // Stall forever on the first refresh until aborted by timeout.
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            abortedSignals += 1;
            reject(init.signal?.reason ?? new Error("aborted"));
          });
        });
      }
      return Response.json({
        access_token: "token-rotated",
        refresh_token: "refresh-rotated",
        expires_at: Math.floor(nowMs / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.com", user_metadata: { full_name: "Owner" } },
      });
    }) as typeof fetch,
  });

  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    goTrue,
    storage,
    locks,
    now: () => nowMs,
  });
  await accounts.restorePersistedAccount();
  const pinned = accounts.pinContext()!;

  await assert.rejects(
    () => accounts.getValidAccessToken(pinned),
    (err: unknown) => err instanceof CloudRequestTimeoutError && err.name === "CloudRequestTimeoutError",
  );
  assert.equal(abortedSignals, 1, "stalled refresh fetch receives AbortSignal abort");

  // Locks MUST have been released cleanly so the next refresh succeeds immediately.
  const token = await accounts.getValidAccessToken(pinned);
  assert.equal(token, "token-rotated");
  assert.equal(refreshAttempts, 2);
});

test("CloudTransportAdapter enforces per-request timeout across views, RPCs, edge reads, commands, and stalled bodies while preserving caller aborts", async () => {
  const pinned: PinnedAccountContext = {
    userId: USER_ID,
    loginId: LOGIN_ID,
    workspaceId: WS_A,
    viewGeneration: 1,
    isCurrent: () => true,
  };

  let aborts = 0;
  const hangingFetcher = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    return new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => {
        aborts += 1;
        reject(init.signal?.reason ?? new Error("aborted"));
      });
    });
  }) as typeof fetch;

  const adapter = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    getAccessToken: async () => "token-ok",
    requestTimeoutMs: 35,
    fetcher: hangingFetcher,
  });

  // PostgREST view
  await assert.rejects(() => adapter.read(pinned, { resource: "members", workspaceId: WS_A }), CloudRequestTimeoutError);
  // PostgREST RPC
  await assert.rejects(() => adapter.read(pinned, { resource: "home_overview" }), CloudRequestTimeoutError);
  // Edge read
  await assert.rejects(() => adapter.read(pinned, { resource: "conversations", workspaceId: WS_A }), CloudRequestTimeoutError);
  // Edge command
  await assert.rejects(
    () => adapter.command(pinned, { commandId: "cmd-1", workspaceId: WS_A, command: { kind: "noop" } }),
    CloudRequestTimeoutError,
  );
  assert.equal(aborts, 4);

  // Stalled body after headers still times out cleanly.
  const bodyStallAdapter = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    getAccessToken: async () => "token-ok",
    requestTimeoutMs: 35,
    fetcher: (async () => ({
      ok: true,
      status: 200,
      json: () => new Promise(() => {}),
      text: () => new Promise(() => {}),
    }) as unknown as Response) as typeof fetch,
  });
  await assert.rejects(() => bodyStallAdapter.read(pinned, { resource: "conversations", workspaceId: WS_A }), CloudRequestTimeoutError);

  // Caller abort (pre-aborted and mid-flight) propagates as caller error, NOT CloudRequestTimeoutError.
  const preAborted = new AbortController();
  const preReason = new Error("caller_pre_cancelled");
  const slowAdapter = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    getAccessToken: async () => "token-ok",
    requestTimeoutMs: 5_000,
    fetcher: hangingFetcher,
  });
  preAborted.abort(preReason);
  await assert.rejects(() => slowAdapter.read(pinned, { resource: "conversations", workspaceId: WS_A }, preAborted.signal), (err: unknown) => err === preReason);

  const midAbort = new AbortController();
  const midReason = new Error("caller_mid_cancelled");
  const fetchStarted = deferred();
  const midAdapter = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    getAccessToken: async () => "token-ok",
    requestTimeoutMs: 5_000,
    fetcher: (async (_input: RequestInfo | URL, init?: RequestInit) => {
      fetchStarted.resolve();
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(init.signal?.reason ?? new Error("aborted")));
      });
    }) as typeof fetch,
  });
  const midPending = midAdapter.read(pinned, { resource: "conversations", workspaceId: WS_A }, midAbort.signal);
  await fetchStarted.promise;
  midAbort.abort(midReason);
  await assert.rejects(() => midPending, (err: unknown) => err === midReason);
});

test("Mid-flight caller cancellation during body read settles immediately (rejecting body, pending body, late-resolving body, and GoTrue json().catch)", async () => {
  const pinned: PinnedAccountContext = {
    userId: USER_ID,
    loginId: LOGIN_ID,
    workspaceId: WS_A,
    viewGeneration: 1,
    isCurrent: () => true,
  };

  // 1. GoTrue refreshSession: body rejects on abort (must NOT be swallowed by json().catch(() => null) into CloudGoTrueError 502).
  {
    const bodyStarted = deferred();
    const callerAbort = new AbortController();
    const callerReason = new Error("caller_abort_body_reject");
    let innerAborted = false;
    const goTrue = new DirectGoTrueAuth({
      config: { apiUrl: API_URL, anonKey: ANON_JWT },
      requestTimeoutMs: 50,
      fetcher: (async (_input, init) => {
        init?.signal?.addEventListener("abort", () => {
          innerAborted = true;
        });
        return {
          ok: true,
          status: 200,
          json: () => {
            bodyStarted.resolve();
            return new Promise((_resolve, reject) => {
              init?.signal?.addEventListener("abort", () => reject(new Error("body_stream_aborted")));
            });
          },
        } as unknown as Response;
      }) as typeof fetch,
    });
    const pending = goTrue.refreshSession("refresh-1", callerAbort.signal);
    await bodyStarted.promise;
    callerAbort.abort(callerReason);
    await assert.rejects(() => pending, (err: unknown) => err === callerReason);
    assert.equal(innerAborted, true, "inner signal aborted on caller cancel");
  }

  // 2. GoTrue refreshSession: body remains pending forever on abort (must settle immediately with callerReason, NOT CloudRequestTimeoutError).
  {
    const bodyStarted = deferred();
    const callerAbort = new AbortController();
    const callerReason = new Error("caller_abort_body_pending");
    let innerAborted = false;
    const goTrue = new DirectGoTrueAuth({
      config: { apiUrl: API_URL, anonKey: ANON_JWT },
      requestTimeoutMs: 40,
      fetcher: (async (_input, init) => {
        init?.signal?.addEventListener("abort", () => {
          innerAborted = true;
        });
        return {
          ok: true,
          status: 200,
          json: () => {
            bodyStarted.resolve();
            return new Promise(() => {});
          },
        } as unknown as Response;
      }) as typeof fetch,
    });
    const pending = goTrue.refreshSession("refresh-2", callerAbort.signal);
    await bodyStarted.promise;
    const t0 = Date.now();
    callerAbort.abort(callerReason);
    await assert.rejects(() => pending, (err: unknown) => err === callerReason);
    assert.ok(Date.now() - t0 < 35, "settled immediately without waiting for timeout");
    assert.equal(innerAborted, true);
    // Wait past the original 40ms timeout to prove the timer was cleared and no late error escapes.
    await new Promise((r) => setTimeout(r, 60));
  }

  // 3. CloudTransportAdapter.read: body resolves late after caller abort (late result MUST be ignored).
  {
    const bodyStarted = deferred();
    const bodyResolve = deferred<Record<string, unknown>>();
    const callerAbort = new AbortController();
    const callerReason = new Error("caller_abort_late_resolve");
    const adapter = new CloudTransportAdapter({
      config: { apiUrl: API_URL, anonKey: ANON_JWT },
      getAccessToken: async () => "token-ok",
      requestTimeoutMs: 40,
      fetcher: (async () => ({
        ok: true,
        status: 200,
        json: () => {
          bodyStarted.resolve();
          return bodyResolve.promise;
        },
      }) as unknown as Response) as typeof fetch,
    });
    const pending = adapter.read(pinned, { resource: "conversations", workspaceId: WS_A }, callerAbort.signal);
    await bodyStarted.promise;
    callerAbort.abort(callerReason);
    bodyResolve.resolve({ conversations: [] });
    await assert.rejects(() => pending, (err: unknown) => err === callerReason);
  }

  // 4. CloudTransportAdapter.read: body rejects late after caller abort AND unbounded timeout (requestTimeoutMs: 0) settles immediately.
  {
    const bodyStarted = deferred();
    const bodyGate = deferred<Record<string, unknown>>();
    const callerAbort = new AbortController();
    const callerReason = new Error("caller_abort_unbounded_late_reject");
    const adapter = new CloudTransportAdapter({
      config: { apiUrl: API_URL, anonKey: ANON_JWT },
      getAccessToken: async () => "token-ok",
      requestTimeoutMs: 0,
      fetcher: (async () => ({
        ok: true,
        status: 200,
        json: () => {
          bodyStarted.resolve();
          return bodyGate.promise;
        },
      }) as unknown as Response) as typeof fetch,
    });
    const pending = adapter.read(pinned, { resource: "conversations", workspaceId: WS_A }, callerAbort.signal);
    await bodyStarted.promise;
    callerAbort.abort(callerReason);
    await assert.rejects(() => pending, (err: unknown) => err === callerReason);
    // Late body rejection after wrapper already settled MUST NOT cause an unhandled rejection.
    bodyGate.reject(new Error("late_body_failure"));
    await new Promise((r) => setTimeout(r, 10));
  }
});

test("WorkspaceController deduplicates overlapping background polls, skips no-op emissions, preserves explicit reloads, and clears tokens on workspace switch", async () => {
  const storage = createMemoryKeyValueStorage();
  const locks = createInProcessLockPort();
  const nowMs = Date.parse("2026-12-01T12:00:00.000Z");
  seedSignedInAccount(storage, Math.floor(nowMs / 1000) + 3600);

  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    goTrue: new DirectGoTrueAuth({ config: { apiUrl: API_URL, anonKey: ANON_JWT } }),
    storage,
    locks,
    now: () => nowMs,
  });
  await accounts.restorePersistedAccount();

  const readCounts: Record<string, number> = {};
  let convGate: ReturnType<typeof deferred> | null = null;
  let peopleGate: ReturnType<typeof deferred> | null = null;
  let feedGate: ReturnType<typeof deferred> | null = null;
  let unreadCount = 0;
  let rosterNames = ["Lead"];

  const transport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    subscribeWorkspaceSignals: async (): Promise<SubscriptionHandle> => ({ unsubscribe() {} }),
    command: async () => ({ status: "accepted" }) as never,
    read: async <T,>(_pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> => {
      readCounts[req.resource] = (readCounts[req.resource] ?? 0) + 1;
      if (req.resource === "workspaces") {
        return {
          workspaces: [
            { workspace_id: WS_A, name: "Alpha", role: "owner", org_id: "org-1", archived_at: null },
            { workspace_id: WS_B, name: "Beta", role: "owner", org_id: "org-1", archived_at: null },
          ],
        } as T;
      }
      if (req.resource === "conversations") {
        if (convGate) await convGate.promise;
        return {
          conversations: [
            { conversation_id: CH_GENERAL, kind: "general", slug: "general", joined: true, archived_at: null, unread_count: unreadCount },
          ],
        } as T;
      }
      if (req.resource === "members") {
        if (peopleGate) await peopleGate.promise;
        return { members: [{ user_id: USER_ID, display_name: "Owner", email: "owner@example.com", role: "owner", revoked_at: null }] } as T;
      }
      if (req.resource === "roster") {
        if (peopleGate) await peopleGate.promise;
        return {
          agents: rosterNames.map((name, idx) => ({
            principal_id: `00000000-0000-4000-8000-0000000000b${idx + 1}`,
            name,
            owner_user_id: USER_ID,
            transport: "local",
            model: "claude",
            revoked_at: null,
          })),
        } as T;
      }
      if (req.resource === "household") return { todos: [] } as T;
      if (req.resource === "files") return { files: [] } as T;
      if (req.resource === "home_overview") {
        return { viewer_user_id: USER_ID, generated_at: "2026-12-01T12:00:00Z", workspaces: [{ workspace_id: req.workspaceId ?? WS_A, people: [] }] } as T;
      }
      if (req.resource === "conversation_history") {
        if (feedGate && req.workspaceId === WS_A) await feedGate.promise;
        return { messages: [], has_more: false, next_before: null, next_after: null } as T;
      }
      return {} as T;
    },
  };

  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });
  await controller.loadAccountOverview();
  await controller.selectWorkspace(WS_A);

  let emissions = 0;
  controller.subscribe(() => {
    emissions += 1;
  });

  // 1. Unchanged background refreshes emit ZERO state updates (prevents 30s full-tree re-renders).
  const channelsBefore = controller.getState().channels;
  const membersBefore = controller.getState().members;
  const rosterBefore = controller.getState().roster;
  await controller.refreshConversations();
  await controller.refreshPeople({ ifIdle: true });
  assert.equal(emissions, 0, "unchanged conversations and people polls must not emit");
  assert.equal(controller.getState().channels, channelsBefore);
  assert.equal(controller.getState().members, membersBefore);
  assert.equal(controller.getState().roster, rosterBefore);

  // 2. Changed unread count or roster DOES emit.
  unreadCount = 3;
  await controller.refreshConversations();
  assert.equal(emissions, 1);
  assert.equal(controller.getState().channels[0]!.unreadCount, 3);

  rosterNames = ["Lead", "Scout"];
  await controller.refreshPeople({ ifIdle: true });
  assert.equal(emissions, 2);
  assert.deepEqual(controller.getState().roster.map((a) => a.name), ["Lead", "Scout"]);
  assert.equal(controller.getState().members, membersBefore, "unchanged members array keeps referential identity");

  // 3. Overlapping refreshConversations calls deduplicate cleanly.
  const convBefore = readCounts.conversations ?? 0;
  convGate = deferred();
  const c1 = controller.refreshConversations();
  const c2 = controller.refreshConversations();
  const c3 = controller.refreshConversations();
  assert.equal((readCounts.conversations ?? 0) - convBefore, 1, "concurrent refreshConversations calls fire once");
  convGate.resolve();
  await Promise.all([c1, c2, c3]);
  convGate = null;

  // 4. Timed refreshPeople({ ifIdle: true }) skips overlap, while explicit refreshPeople() still runs fresh.
  const membersBeforeOverlap = readCounts.members ?? 0;
  peopleGate = deferred();
  const p1 = controller.refreshPeople({ ifIdle: true });
  const p2 = controller.refreshPeople({ ifIdle: true }); // skipped!
  assert.equal((readCounts.members ?? 0) - membersBeforeOverlap, 1, "overlapping timed refreshPeople is skipped");
  const pExplicit = controller.refreshPeople(); // explicit reload still runs!
  assert.equal((readCounts.members ?? 0) - membersBeforeOverlap, 2, "explicit refreshPeople bypasses ifIdle");
  peopleGate.resolve();
  await Promise.all([p1, p2, pExplicit]);
  peopleGate = null;

  // 5. Switching workspace mid-feed-refresh clears the in-flight token so the new workspace polls immediately.
  feedGate = deferred();
  const stalledFeed = controller.refreshActiveFeed();
  await controller.selectWorkspace(WS_B);
  const histAfterSwitch = readCounts.conversation_history ?? 0;
  const oldGate = feedGate;
  feedGate = null;
  await controller.refreshActiveFeed();
  assert.equal((readCounts.conversation_history ?? 0) - histAfterSwitch, 1, "new workspace is not blocked by old workspace poll");
  oldGate.resolve();
  await stalledFeed;
});

test("WorkspaceController monotonic people refresh sequence discards out-of-order older reads for state and memberNames/agentNames", async () => {
  const storage = createMemoryKeyValueStorage();
  const locks = createInProcessLockPort();
  const nowMs = Date.parse("2026-12-01T12:00:00.000Z");
  seedSignedInAccount(storage, Math.floor(nowMs / 1000) + 3600);

  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    goTrue: new DirectGoTrueAuth({ config: { apiUrl: API_URL, anonKey: ANON_JWT } }),
    storage,
    locks,
    now: () => nowMs,
  });
  await accounts.restorePersistedAccount();

  let membersCall = 0;
  let rosterCall = 0;
  let historyCall = 0;
  const staleMembersEntered = deferred();
  const staleRosterEntered = deferred();
  const releaseStaleMembers = deferred();
  const releaseStaleRoster = deferred();

  const transport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: false,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    command: async <T = Record<string, unknown>>(): Promise<T> => ({} as T),
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
    read: async <T = Record<string, unknown>>(_pinned, req): Promise<T> => {
      if (req.resource === "workspaces") {
        return { workspaces: [{ workspace_id: WS_A, name: "Alpha", role: "owner" }] } as T;
      }
      if (req.resource === "conversations") {
        return {
          conversations: [
            { conversation_id: CH_GENERAL, kind: "general", slug: "general", joined: true, archived_at: null, unread_count: 0 },
          ],
        } as T;
      }
      if (req.resource === "conversation_history") {
        historyCall += 1;
        return {
          messages: [
            {
              id: `msg-user-${historyCall}`,
              workspace_id: WS_A,
              conversation_id: CH_GENERAL,
              from_kind: "user",
              from: USER_ID,
              body: "hello from user",
              created_at: `2026-12-10T10:00:0${historyCall}.000Z`,
            },
            {
              id: `msg-agent-${historyCall}`,
              workspace_id: WS_A,
              conversation_id: CH_GENERAL,
              from_kind: "agent",
              from: "agent-1",
              body: "hello from agent",
              created_at: `2026-12-10T10:00:1${historyCall}.000Z`,
            },
          ],
          has_more_before: false,
        } as T;
      }
      if (req.resource === "members") {
        membersCall += 1;
        if (membersCall === 1) {
          return { members: [{ user_id: USER_ID, display_name: "Initial Owner", role: "owner" }] } as T;
        }
        if (membersCall === 2) {
          // Older background refresh (stalled): carries stale role and old name.
          staleMembersEntered.resolve();
          await releaseStaleMembers.promise;
          return { members: [{ user_id: USER_ID, display_name: "Stale Owner Name", role: "owner" }] } as T;
        }
        // Newer explicit refresh: downgraded role and updated display name.
        return { members: [{ user_id: USER_ID, display_name: "Downgraded Member", role: "member" }] } as T;
      }
      if (req.resource === "roster") {
        rosterCall += 1;
        if (rosterCall === 1) {
          return {
            agents: [
              { principal_id: "agent-1", name: "Lead", kind: "agent", transport: "local" },
              { principal_id: "agent-removed", name: "RemovedAgent", kind: "agent", transport: "local" },
            ],
          } as T;
        }
        if (rosterCall === 2) {
          // Older background refresh (stalled): still lists RemovedAgent and old Lead name.
          staleRosterEntered.resolve();
          await releaseStaleRoster.promise;
          return {
            agents: [
              { principal_id: "agent-1", name: "Stale Lead", kind: "agent", transport: "local" },
              { principal_id: "agent-removed", name: "RemovedAgent", kind: "agent", transport: "local" },
            ],
          } as T;
        }
        // Newer explicit refresh: RemovedAgent is removed, Lead is renamed.
        return {
          agents: [
            { principal_id: "agent-1", name: "Lead Renamed", kind: "agent", transport: "local" },
            { principal_id: "agent-removed", name: "RemovedAgent", kind: "agent", transport: "local", revoked_at: "2026-12-10T10:05:00.000Z" },
          ],
        } as T;
      }
      if (req.resource === "files") return { files: [] } as T;
      if (req.resource === "home_overview") return { workspaces: [{ workspace_id: WS_A, agents: [] }] } as T;
      if (req.resource === "household") return { todos: [] } as T;
      return {} as T;
    },
  };

  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });
  await controller.loadAccountOverview();
  await controller.selectWorkspace(WS_A);

  // 1. Start older background refreshPeople({ ifIdle: true }) and pause it in flight.
  const staleBackgroundPromise = controller.refreshPeople({ ifIdle: true });
  await Promise.all([staleMembersEntered.promise, staleRosterEntered.promise]);

  // 2. Start newer explicit refreshPeople() and let it complete FIRST.
  await controller.refreshPeople();
  assert.equal(controller.getState().members[0]?.role, "member");
  assert.equal(controller.getState().members[0]?.displayName, "Downgraded Member");
  assert.deepEqual(controller.getState().roster.map((a) => a.name), ["Lead Renamed"]);

  // 3. Complete the older background read AFTER the newer explicit refresh.
  releaseStaleMembers.resolve();
  releaseStaleRoster.resolve();
  await staleBackgroundPromise;

  // 4. State MUST keep the newer downgraded role and removed-agent roster.
  assert.equal(controller.getState().members[0]?.role, "member", "older background refresh must never restore prior owner role");
  assert.equal(controller.getState().members[0]?.displayName, "Downgraded Member");
  assert.deepEqual(
    controller.getState().roster.map((a) => a.name),
    ["Lead Renamed"],
    "older background refresh must never republish removed agent or stale agent name",
  );

  // 5. Verify internal memberNames and agentNames maps were NOT clobbered by the older read.
  await controller.refreshActiveFeed();
  const userSignal = controller.getState().signals.find((s) => s.id === `msg-user-${historyCall}`);
  const agentSignal = controller.getState().signals.find((s) => s.id === `msg-agent-${historyCall}`);
  assert.equal(userSignal?.author.displayName, "Downgraded Member", "memberNames must keep newer display name");
  assert.equal(agentSignal?.author.displayName, "Lead Renamed", "agentNames must keep newer agent name");
});

test("WorkspaceController.bootstrapInitialWorkspace captures people refresh sequences before workspace_bootstrap so a newer same-workspace refresh is never overwritten", async () => {
  const storage = createMemoryKeyValueStorage();
  const locks = createInProcessLockPort();
  const nowMs = Date.parse("2026-12-01T12:00:00.000Z");
  seedSignedInAccount(storage, Math.floor(nowMs / 1000) + 3600);

  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    goTrue: new DirectGoTrueAuth({ config: { apiUrl: API_URL, anonKey: ANON_JWT } }),
    storage,
    locks,
    now: () => nowMs,
  });
  await accounts.restorePersistedAccount();
  accounts.setActiveWorkspace(WS_A);

  const bootEntered = deferred();
  const releaseBoot = deferred();

  const transport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: false,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    command: async <T = Record<string, unknown>>(): Promise<T> => ({} as T),
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
    read: async <T = Record<string, unknown>>(_pinned, req): Promise<T> => {
      if (req.resource === "workspace_bootstrap") {
        bootEntered.resolve();
        await releaseBoot.promise;
        return {
          workspace_id: WS_A,
          initial_conversation_id: CH_GENERAL,
          workspaces: [{ workspace_id: WS_A, name: "Alpha", role: "owner", org_id: "org-1", archived_at: null }],
          conversations: [
            { conversation_id: CH_GENERAL, kind: "general", slug: "general", joined: true, archived_at: null, unread_count: 0 },
          ],
          members: [{ user_id: USER_ID, display_name: "Stale Boot Owner", role: "owner", revoked_at: null }],
          agents: [
            { principal_id: "agent-1", name: "Stale Boot Lead", kind: "agent", transport: "local", revoked_at: null },
            { principal_id: "agent-removed", name: "RemovedAgent", kind: "agent", transport: "local", revoked_at: null },
          ],
          messages: [
            {
              id: "msg-boot-user",
              workspace_id: WS_A,
              conversation_id: CH_GENERAL,
              from_kind: "user",
              from: USER_ID,
              body: "boot user message",
              created_at: "2026-12-10T10:00:00.000Z",
            },
            {
              id: "msg-boot-agent",
              workspace_id: WS_A,
              conversation_id: CH_GENERAL,
              from_kind: "agent",
              from: "agent-1",
              body: "boot agent message",
              created_at: "2026-12-10T10:00:01.000Z",
            },
          ],
          has_more_before: false,
        } as T;
      }
      if (req.resource === "members") {
        return {
          members: [{ user_id: USER_ID, display_name: "Fresh Member Name", role: "member", revoked_at: null }],
        } as T;
      }
      if (req.resource === "roster") {
        return {
          agents: [
            { principal_id: "agent-1", name: "Fresh Lead Name", kind: "agent", transport: "local", revoked_at: null },
            {
              principal_id: "agent-removed",
              name: "RemovedAgent",
              kind: "agent",
              transport: "local",
              revoked_at: "2026-12-10T10:05:00.000Z",
            },
          ],
        } as T;
      }
      if (req.resource === "files") return { files: [] } as T;
      if (req.resource === "home_overview") return { viewer_user_id: USER_ID, generated_at: "2026-12-10T10:05:00.000Z", workspaces: [{ workspace_id: WS_A, people: [] }] } as T;
      if (req.resource === "household") return { todos: [] } as T;
      if (req.resource === "waiting_asks_page") return { asks: [], total: 0, has_more: false } as T;
      if (req.resource === "waiting_todos_page") return { todos: [], total: 0, has_more: false } as T;
      return {} as T;
    },
  };

  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });

  // 1. Start bootstrapInitialWorkspace for active workspace WS_A and pause workspace_bootstrap in flight.
  const bootPromise = controller.bootstrapInitialWorkspace({ preferredWorkspaceId: WS_A });
  await bootEntered.promise;

  // 2. While workspace_bootstrap is in flight, a newer same-workspace refreshPeople completes.
  await controller.refreshPeople();
  assert.equal(controller.getState().members[0]?.role, "member");
  assert.equal(controller.getState().members[0]?.displayName, "Fresh Member Name");
  assert.deepEqual(controller.getState().roster.map((a) => a.name), ["Fresh Lead Name"]);

  // 3. Complete the older workspace_bootstrap read AFTER the newer same-workspace refresh.
  releaseBoot.resolve();
  await bootPromise;

  // 4. Newer same-workspace people state and name maps MUST be preserved intact.
  assert.equal(controller.getState().members[0]?.role, "member", "stale bootstrap must not restore owner role");
  assert.equal(controller.getState().members[0]?.displayName, "Fresh Member Name");
  assert.deepEqual(
    controller.getState().roster.map((a) => a.name),
    ["Fresh Lead Name"],
    "stale bootstrap must not republish removed agent or stale agent name",
  );
  const bootUserSig = controller.getState().signals.find((s) => s.id === "msg-boot-user");
  const bootAgentSig = controller.getState().signals.find((s) => s.id === "msg-boot-agent");
  assert.equal(bootUserSig?.author.displayName, "Fresh Member Name", "memberNames must not be overwritten by stale bootstrap");
  assert.equal(bootAgentSig?.author.displayName, "Fresh Lead Name", "agentNames must not be overwritten by stale bootstrap");
});
