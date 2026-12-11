/**
 * Performance optimization & security-fencing regression tests.
 *
 * Verifies every caching, coalescing, warm-pooling, prefetching, and single-RTT
 * bootstrap optimization across runtime, transport, Desktop host, stock bridge,
 * and built web bundle while asserting zero cross-account, cross-workspace,
 * post-sign-out, post-auth-expiry, or post-revocation data leakage.
 */
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { randomBytes, randomUUID } from "node:crypto";

import { CloudTransportAdapter, type RealtimeChannelPort } from "../packages/cloud-transport/src/index.ts";
import type { GoTrueAuthPort, ShellSessionTokens } from "../packages/contracts/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
} from "../packages/runtime/src/index.ts";
import { launchNativeLocalAgent, closePooledOwnerSocket } from "../apps/desktop/src/local-host-onboarding.ts";
import { DesktopLocalProviderAuthManager } from "../apps/desktop/src/local-provider-auth.ts";
import { StockBridgePool } from "../apps/desktop/src/stock-bridge-pool.ts";
import { type StockEngineLease, type StockSocketEvent } from "../apps/desktop/src/stock-engine-bridge.ts";
import {
  readLocalStockEnvironments,
  readStockEnvironment,
  readStockMarker,
  readStockSocketUrl,
  releaseAllLocalStockSeats,
  selectStockHost,
  selectStockSeat,
  setStockContextScopeKey,
  stockFetch,
  stockSocket,
  syncLocalStockSeats,
} from "../apps/web/src/upstream-shims/lib/stock-ipc.ts";
import { HostBroker } from "../../src/host/broker/broker.ts";
import { BrokerIpcServer } from "../../src/host/broker/ipc.ts";
import { generateHostDeviceIdentity, generateRelayTicketSigningKey } from "../../src/host/broker/crypto.ts";
import { createDefaultHostPolicy, writePrivateBrokerJsonSync } from "../../src/host/broker/policy.ts";
import { ensureHostStateDir, writeHostEnrollmentFile, writeHostIdentityFile } from "../../src/host/cli/state.ts";
import { EngineAdapter } from "../../src/host/engine-adapter/client.ts";

const SHELL_ROOT = resolve(fileURLToPath(import.meta.url), "../..");
const API_URL = "https://api.commonswarm.com";
const CALLBACK_URL = "https://commonswarm.com/app";

const USER_1 = "11111111-1111-4111-8111-111111111111";
const USER_2 = "22222222-2222-4222-8222-222222222222";
const WS_A = "33333333-3333-4333-8333-333333333331";
const WS_B = "33333333-3333-4333-8333-333333333332";
const CH_A1 = "44444444-4444-4444-8444-444444444401";
const CH_A2 = "44444444-4444-4444-8444-444444444402";
const CH_B1 = "44444444-4444-4444-8444-444444444403";

function fakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });

function createMockGoTrue(): GoTrueAuthPort {
  let seq = 0;
  return {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      return `${API_URL}/auth/v1/authorize?provider=${provider}&redirect_to=${encodeURIComponent(redirectTo)}&code_challenge=${codeChallenge}&state=${state}`;
    },
    async exchangePkceCode(input) {
      seq += 1;
      const code = typeof input === "string" ? input : input.code;
      const userId = code.includes("user2") ? USER_2 : USER_1;
      const tokens: ShellSessionTokens = {
        accessToken: fakeJwt({ sub: userId, session_id: `sess-${seq}` }),
        refreshToken: `ref-${seq}`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: {
          id: userId,
          email: userId === USER_2 ? "other@example.test" : "owner@example.test",
          displayName: userId === USER_2 ? "Other User" : "Owner",
        },
      };
      return tokens;
    },
    async verifyUser(accessToken) {
      const payload = JSON.parse(Buffer.from(accessToken.split(".")[1]!, "base64url").toString("utf8")) as { sub: string };
      return {
        id: payload.sub,
        email: payload.sub === USER_2 ? "other@example.test" : "owner@example.test",
        displayName: payload.sub === USER_2 ? "Other User" : "Owner",
      };
    },
    async refreshSession(refreshToken) {
      return {
        accessToken: fakeJwt({ sub: USER_1, session_id: "sess-refreshed" }),
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_1, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
}

function createFakeCloud(options: { readonly supportBootstrap?: boolean } = {}) {
  const supportBootstrap = options.supportBootstrap !== false;
  const counts: Record<string, number> = {};
  const bump = (key: string) => {
    counts[key] = (counts[key] ?? 0) + 1;
  };
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

  const makeConvMsg = (wsId: string, convId: string, label: string) => ({
    id: `${convId.slice(0, 8)}-0000-4000-8000-000000000001`,
    workspace_id: wsId,
    conversation_id: convId,
    kind: "note",
    body: `Secret message for ${label}`,
    from_kind: "user",
    from: USER_1,
    thread_root_id: null,
    created_at: "2026-12-10T10:00:00.000Z",
  });

  const fetcher: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    const path = url.pathname;
    const body = typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : null;
    const auth = new Headers(init?.headers).get("authorization") ?? "";
    const jwtSub = auth.startsWith("Bearer ")
      ? (JSON.parse(Buffer.from(auth.slice(7).split(".")[1]!, "base64url").toString("utf8")) as { sub?: string }).sub ?? USER_1
      : USER_1;

    if (path === "/rest/v1/workspaces") {
      bump("workspaces");
      if (jwtSub === USER_2) {
        return json([{ workspace_id: WS_B, name: "User2 Workspace", role: "owner", org_id: "org-2", archived_at: null }]);
      }
      return json([
        { workspace_id: WS_A, name: "Workspace A", role: "owner", org_id: "org-1", archived_at: null },
        { workspace_id: WS_B, name: "Workspace B", role: "owner", org_id: "org-1", archived_at: null },
      ]);
    }
    if (path === "/rest/v1/member_profiles") {
      bump("members");
      return json([{ user_id: jwtSub, display_name: jwtSub === USER_2 ? "Other User" : "Owner", email: "u@example.test", role: "owner", revoked_at: null }]);
    }
    if (path === "/rest/v1/agent_principals") {
      bump("roster");
      return json([]);
    }
    if (path === "/rest/v1/files") {
      bump("files");
      return json([]);
    }
    if (path === "/rest/v1/rpc/home_overview") {
      bump("home_overview");
      const nowIso = new Date().toISOString();
      return json({
        viewer_user_id: jwtSub,
        generated_at: nowIso,
        workspaces: [
          { workspace_id: WS_A, people: [], needs_you: { asks: [], assigned: [], waiting: [] } },
          { workspace_id: WS_B, people: [], needs_you: { asks: [], assigned: [], waiting: [] } },
        ],
      });
    }
    if (path === "/rest/v1/rpc/decision_queue") {
      bump("decision_queue");
      return json({ workspace_id: String(body?.p_workspace_id ?? WS_A), generated_at: "2026-12-10T10:00:00.000Z", total: 0, truncated: false, asks: [] });
    }
    if (path === "/rest/v1/rpc/waiting_todos_page") {
      bump("waiting_todos");
      return json({ workspace_id: String(body?.p_workspace_id ?? WS_A), generated_at: "2026-12-10T10:00:00.000Z", total: 0, truncated: false, todos: [] });
    }
    if (path === "/functions/v1/read") {
      const resource = String(body?.resource ?? "");
      bump(`read:${resource}`);
      if (resource === "workspace_bootstrap") {
        if (!supportBootstrap) {
          return json({ error: "invalid_request", message: "Unsupported read resource." }, 400);
        }
        const wsList =
          jwtSub === USER_2
            ? [{ workspace_id: WS_B, name: "User2 Workspace", role: "owner", org_id: "org-2", archived_at: null }]
            : [
                { workspace_id: WS_A, name: "Workspace A", role: "owner", org_id: "org-1", archived_at: null },
                { workspace_id: WS_B, name: "Workspace B", role: "owner", org_id: "org-1", archived_at: null },
              ];
        const targetWs = jwtSub === USER_2 ? WS_B : (typeof body?.workspace_id === "string" && body.workspace_id.toLowerCase() === WS_B ? WS_B : WS_A);
        const convs =
          targetWs === WS_B
            ? [{ conversation_id: CH_B1, kind: "general", slug: "general", joined: true, unread_count: 0 }]
            : [
                { conversation_id: CH_A1, kind: "general", slug: "general", joined: true, unread_count: 0 },
                { conversation_id: CH_A2, kind: "public_channel", slug: "engineering", joined: true, unread_count: 0 },
              ];
        const initialConv = convs[0]!.conversation_id;
        const msg = makeConvMsg(targetWs, initialConv, targetWs === WS_B ? "WS_B_SECRET" : "WS_A_SECRET");
        return json({
          workspaces: wsList,
          workspace_id: targetWs,
          conversations: convs,
          initial_conversation_id: initialConv,
          messages: [msg],
          next_after: { created_at: msg.created_at, id: msg.id },
          next_before: null,
          members: [{ user_id: jwtSub, display_name: "Owner", email: "o@example.test", role: "owner", revoked_at: null }],
          agents: [],
        });
      }
      if (resource === "conversations") {
        const wsId = String(body?.workspace_id ?? WS_A).toLowerCase();
        const convs =
          wsId === WS_B
            ? [{ conversation_id: CH_B1, kind: "general", slug: "general", joined: true, unread_count: 0 }]
            : [
                { conversation_id: CH_A1, kind: "general", slug: "general", joined: true, unread_count: 0 },
                { conversation_id: CH_A2, kind: "public_channel", slug: "engineering", joined: true, unread_count: 0 },
              ];
        return json({ conversations: convs });
      }
      if (resource === "conversation_history") {
        const wsId = String(body?.workspace_id ?? WS_A).toLowerCase();
        const convId = String(body?.conversation_id ?? CH_A1).toLowerCase();
        const hasAfter = Boolean(body?.after_created_at || body?.after_id);
        const msg = makeConvMsg(wsId, convId, convId === CH_B1 ? "WS_B_SECRET" : convId === CH_A2 ? "WS_A_ENG" : "WS_A_GENERAL");
        return json({
          messages: hasAfter ? [] : [msg],
          next_after: { created_at: msg.created_at, id: msg.id },
          next_before: null,
        });
      }
      if (resource === "household") {
        return json({ todos: [] });
      }
      return json({});
    }
    if (path === "/functions/v1/command") {
      bump("command");
      return json({ status: "accepted" });
    }
    return json({ error: "not_found" }, 404);
  };

  const realtime: RealtimeChannelPort = {
    async subscribeWorkspace() {
      return { unsubscribe() {} };
    },
    async disconnect() {},
  };

  return { fetcher, realtime, counts };
}

test("WorkspaceController bootstrapInitialWorkspace uses 1-RTT bootstrap, restores SWR on restart, and falls back on 400", async () => {
  const storage = createMemoryKeyValueStorage();
  const cloud = createFakeCloud({ supportBootstrap: true });
  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue: createMockGoTrue(),
    storage,
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [CALLBACK_URL],
  });
  const { attempt } = accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: CALLBACK_URL });
  await accounts.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}?code=user1&state=${attempt.state}`, replaceUrl: () => {} });

  const transport = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    getAccessToken: (pinned, signal) => accounts.getValidAccessToken(pinned, { signal }),
    fetcher: cloud.fetcher,
    realtime: cloud.realtime,
  });
  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection, storage });

  await controller.bootstrapInitialWorkspace();
  assert.equal(cloud.counts["read:workspace_bootstrap"], 1);
  assert.equal(cloud.counts["workspaces"] ?? 0, 0, "1-RTT bootstrap should avoid separate workspaces read");
  assert.equal(cloud.counts["read:conversations"] ?? 0, 0, "1-RTT bootstrap should avoid separate conversations read");
  assert.equal(controller.getState().activeWorkspaceId, WS_A);
  assert.equal(controller.getState().signals.length, 1);
  assert.match(controller.getState().signals[0]!.body, /WS_A_SECRET/);

  // Returning restart with same storage restores persisted SWR synchronously before network finishes.
  const accounts2 = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue: createMockGoTrue(),
    storage,
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [CALLBACK_URL],
  });
  await accounts2.restorePersistedAccount();
  const transport2 = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    getAccessToken: (pinned, signal) => accounts2.getValidAccessToken(pinned, { signal }),
    fetcher: cloud.fetcher,
    realtime: cloud.realtime,
  });
  const connection2 = new ShellConnectionManager({ transport: transport2 });
  const controller2 = new WorkspaceController({ accounts: accounts2, connection: connection2, storage });

  let sawSyncSwr = false;
  const unsub = controller2.subscribe(() => {
    const st = controller2.getState();
    // Perf PR 2 persists only closed metadata (channels/conversations/members/roster), never free-text signals.
    if (st.listsLoaded && st.channels.length > 0 && st.signals.length === 0) {
      sawSyncSwr = true;
    }
  });
  const bootPromise = controller2.bootstrapInitialWorkspace({ preferredWorkspaceId: WS_A });
  assert.equal(sawSyncSwr, true, "Returning restart must restore persisted metadata SWR synchronously without persisting free-text signals");
  unsub();
  await bootPromise;
  assert.ok(controller2.getState().workspaces.length > 0, "Background overview must hydrate workspaces");
  assert.ok(controller2.getState().signals.length > 0, "Background revalidation must hydrate live signals");

  // Fallback path against older deployed Edge function returning 400 invalid_request.
  const oldCloud = createFakeCloud({ supportBootstrap: false });
  const oldTransport = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    getAccessToken: (pinned, signal) => accounts.getValidAccessToken(pinned, { signal }),
    fetcher: oldCloud.fetcher,
    realtime: oldCloud.realtime,
  });
  const oldController = new WorkspaceController({ accounts, connection: new ShellConnectionManager({ transport: oldTransport }) });
  await oldController.bootstrapInitialWorkspace();
  assert.equal(oldCloud.counts["read:workspace_bootstrap"], 1);
  assert.equal(oldCloud.counts["workspaces"], 1);
  assert.equal(oldCloud.counts["read:conversations"], 1);
  assert.equal(oldController.getState().signals.length, 1);
});

test("WorkspaceController and ShellConnectionManager strictly fence caches across workspace switch, account switch, sign-out, and command mutations", async () => {
  const storage = createMemoryKeyValueStorage();
  const cloud = createFakeCloud({ supportBootstrap: true });
  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue: createMockGoTrue(),
    storage,
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [CALLBACK_URL],
  });
  const { attempt: a1 } = accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: CALLBACK_URL });
  const { account: acc1 } = await accounts.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}?code=user1&state=${a1.state}`, replaceUrl: () => {} });

  const transport = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    getAccessToken: (pinned, signal) => accounts.getValidAccessToken(pinned, { signal }),
    fetcher: cloud.fetcher,
    realtime: cloud.realtime,
  });
  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection, storage });

  await controller.bootstrapInitialWorkspace();
  assert.match(controller.getState().signals[0]!.body, /WS_A_SECRET/);

  // Single-flight coalescing + readCached invalidation on command mutation.
  const pinnedA = accounts.pinContext()!;
  const beforeFiles = cloud.counts["files"] ?? 0;
  await Promise.all([
    connection.readCached(pinnedA, { resource: "files", workspaceId: WS_A }, 10_000),
    connection.readCached(pinnedA, { resource: "files", workspaceId: WS_A }, 10_000),
  ]);
  assert.equal((cloud.counts["files"] ?? 0) - beforeFiles, 1, "Concurrent reads must coalesce into 1 transport request");
  await connection.readCached(pinnedA, { resource: "files", workspaceId: WS_A }, 10_000);
  assert.equal((cloud.counts["files"] ?? 0) - beforeFiles, 1, "Fresh readCached must hit cache");
  await connection.command(pinnedA, { commandId: randomUUID(), workspaceId: WS_A, command: { kind: "noop" } });
  await connection.readCached(pinnedA, { resource: "files", workspaceId: WS_A }, 10_000);
  assert.equal((cloud.counts["files"] ?? 0) - beforeFiles, 2, "Any command mutation must invalidate readCached");

  // Workspace switch A -> B must never surface Workspace A signals in Workspace B.
  await controller.selectWorkspace(WS_B);
  assert.equal(controller.getState().activeWorkspaceId, WS_B);
  assert.ok(controller.getState().signals.every((s) => !s.body.includes("WS_A_SECRET")));
  assert.match(controller.getState().signals[0]!.body, /WS_B_SECRET/);

  // Sign-out of account 1 must erase persisted SWR keys for acc1.loginId.
  const swrKeyA = `cs:swr:v1:${acc1.loginId}:${USER_1}:${WS_A.toLowerCase()}`;
  assert.ok(storage.getItem(swrKeyA) !== null, "Expected persisted SWR key before sign-out");
  await accounts.signOut(acc1.loginId);
  assert.equal(storage.getItem(swrKeyA), null, "Sign-out must purge persisted SWR snapshot");
  assert.equal(controller.getState().signals.length, 0);
  assert.equal(controller.getState().channels.length, 0);

  // Sign in as User 2: zero leakage of User 1 data.
  const { attempt: a2 } = accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: CALLBACK_URL });
  await accounts.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}?code=user2&state=${a2.state}`, replaceUrl: () => {} });
  await controller.bootstrapInitialWorkspace();
  assert.equal(controller.getState().activeWorkspaceId, WS_B);
  assert.ok(controller.getState().signals.every((s) => !s.body.includes("WS_A_SECRET")));
});

test("StockEngineBridge warm pool keeps seats warm within same context and atomically evicts all seats on context change", async () => {
  const events: StockSocketEvent[] = [];
  const fakeFrame = { url: "app://commonswarm/index.html" };
  const fakeWindow = { mainFrame: fakeFrame };
  let workspaceId = WS_A;
  let viewGen = 1;
  const makeContext = () => {
    const capturedWs = workspaceId;
    const capturedGen = viewGen;
    return {
      loginId: "login-1",
      userId: USER_1,
      workspaceId: capturedWs,
      viewGeneration: capturedGen,
      isCurrent: () => workspaceId === capturedWs && viewGen === capturedGen,
    };
  };
  const lease: StockEngineLease = {
    port: 49999,
    token: "tok-" + "a".repeat(32),
    readinessSecret: "sec-" + "b".repeat(32),
    generation: 1,
    engineEnvironmentId: "0fe0a0b8-fa1b-4df7-93e7-6c10d01ffc4e",
    expiresAt: Date.now() + 60_000,
    signal: new AbortController().signal,
  };

  let resolveCount = 0;
  const bridge = new StockBridgePool({
    getWindow: () => fakeWindow,
    origins: new Set(["app://commonswarm"]),
    getContext: () => makeContext(),
    resolveBinding: async (_ctx, threadId) => {
      resolveCount += 1;
      const seatId = threadId === "thread-b" ? "seat-b" : "seat-a";
      return {
        ownerId: USER_1,
        deviceId: "dev-1",
        deviceGeneration: 1,
        workspaceId,
        seatId,
        bindingId: seatId === "seat-b" ? "bind-b" : "bind-a",
        epoch: 1,
        engineId: "local",
        projectId: "proj-1",
        threadId,
        role: "owner",
        runtimeCeiling: "auto",
        canWrite: true,
        allowTerminal: false,
        allowAcceptAlways: false,
        localOwner: true,
        provider: "codex",
      };
    },
    getLease: () => lease,
    send: (_target, ev) => events.push(ev),
  });

  const caller = { sender: fakeWindow, senderFrame: fakeFrame };
  const listeners = new Set<(ev: StockSocketEvent) => void>();
  const stockWindow = {
    location: { protocol: "app:", host: "commonswarm" },
    setInterval: globalThis.setInterval.bind(globalThis),
    commonswarmStock: {
      register: (p: unknown) => bridge.invoke("register", caller, p),
      release: (p: unknown) => bridge.invoke("release", caller, p),
      http: () => Promise.resolve({ ok: false }),
      cancel: () => Promise.resolve({ ok: true, data: undefined }),
      open: () => Promise.resolve({ ok: false }),
      send: () => Promise.resolve({ ok: false }),
      close: () => Promise.resolve({ ok: true, data: undefined }),
      onEvent: (fn: (ev: StockSocketEvent) => void) => {
        listeners.add(fn);
        return () => listeners.delete(fn);
      },
    },
  };
  const prevWin = (globalThis as { window?: unknown }).window;
  (globalThis as { window?: unknown }).window = stockWindow;
  try {
    setStockContextScopeKey(`login-1::${WS_A}::1`);
    await syncLocalStockSeats(
      [
        { seatId: "seat-a", threadId: "thread-a", label: "Agent A" },
        { seatId: "seat-b", threadId: "thread-b", label: "Agent B" },
      ],
      `login-1::${WS_A}::1`,
    );
    assert.equal(await selectStockSeat("seat-a", "thread-a", `login-1::${WS_A}::1`), true);
    const refA1 = readStockMarker();
    const envA1 = readStockEnvironment();
    assert.equal(await selectStockSeat("seat-b", "thread-b", `login-1::${WS_A}::1`), true);
    assert.equal(readLocalStockEnvironments().length, 2, "Departed seat A must remain in pooled local seats");
    assert.equal(await selectStockSeat("seat-a", "thread-a", `login-1::${WS_A}::1`), true);
    assert.equal(readStockMarker(), refA1, "Warm switch back to seat A must reuse exact registration marker");
    assert.equal(readStockEnvironment(), envA1);
    assert.ok(resolveCount >= 2);

    // Context change (workspace switch) must atomically dispose every pooled registration.
    workspaceId = WS_B;
    viewGen += 1;
    setStockContextScopeKey(`login-1::${WS_B}::${viewGen}`);
    bridge.handleChange();
    for (const ev of events.splice(0)) {
      for (const l of listeners) l(ev);
    }
    assert.equal(readStockMarker(), null);
    assert.equal(readLocalStockEnvironments().length, 0);
  } finally {
    setStockContextScopeKey("");
    releaseAllLocalStockSeats();
    bridge.clear();
    if (prevWin === undefined) delete (globalThis as { window?: unknown }).window;
    else (globalThis as { window?: unknown }).window = prevWin;
  }
});

test("launchNativeLocalAgent uses 1-RTT atomic create_and_bind_agent_thread and falls back cleanly on 400", async () => {
  const root = realpathSync(mkdtempSync(join(existsSync("/private/tmp") ? "/private/tmp" : tmpdir(), "cs-perf-test-")));
  const wsDir = join(root, "Workspace");
  mkdirSync(wsDir, { recursive: true, mode: 0o700 });
  const paths = ensureHostStateDir(root);
  const identity = generateHostDeviceIdentity(1);
  writeHostIdentityFile(paths, identity);
  writeHostEnrollmentFile(paths, {
    version: 1,
    owner_user_id: USER_1,
    device_id: identity.deviceId,
    device_generation: 1,
    label: "Test Mac",
    label_source: "computer_name",
    api_url: API_URL,
    enrolled_at: "2026-12-01T00:00:00.000Z",
  });
  const policy = { ...createDefaultHostPolicy(), allowed_providers: ["codex"], max_runtime_mode: "auto" as const };
  writePrivateBrokerJsonSync(paths.policyPath, policy);
  const relaySigning = generateRelayTicketSigningKey("kid-test");
  const broker = new HostBroker({
    embeddedWorkspace: wsDir,
    stateDir: root,
    identity,
    ownerUserId: USER_1,
    relayTicketVerifyJwks: { keys: [relaySigning.publicJwk] },
    engineAdapter: new EngineAdapter({
      transport: { call: async () => ({}), subscribe: async () => () => {}, close: async () => {} } as never,
    }),
    initialPolicy: policy,
  });
  const ownerAuthToken = "tok-" + randomBytes(20).toString("hex");
  const ownerSock = join(root, "owner.sock");
  const ipcServer = new BrokerIpcServer({
    broker,
    ownerSocketPath: ownerSock,
    bridgeSocketPath: join(root, "bridge.sock"),
    ownerAuthToken,
  });
  await ipcServer.start();
  try {
    // 1. Atomic fast path: 1 cloud command call.
    const atomicKinds: string[] = [];
    const atomicRes = await launchNativeLocalAgent({
      confirmAction: async () => true,
      userId: USER_1,
      workspaceId: WS_A,
      name: "Fast Agent",
      provider: "codex",
      cwd: wsDir,
      preferAtomicCloudBind: true,
      launchEngineThread: async (inp) => ({ projectId: "proj-1", threadId: inp.engineThreadId, workspaceRoot: wsDir, runtimeMode: "auto" }),
      embeddedHost: { stateDir: root, getVerifiedOwnerSocketPath: () => ownerSock, getOwnerAuthToken: () => ownerAuthToken } as never,
      transport: {
        command: async (c) => {
          atomicKinds.push(String(c.command.kind));
          return { status: "accepted", ok: true, principal_id: randomUUID(), binding: { binding_id: c.command.binding_id, binding_epoch: 1 } };
        },
        read: async () => ({}),
      },
      assertCurrent: () => {},
    });
    assert.deepEqual(atomicKinds, ["create_and_bind_agent_thread"]);
    assert.ok(atomicRes.principalId);

    // 2. Fallback path when older server rejects create_and_bind_agent_thread with 400.
    const fallbackKinds: string[] = [];
    let markedUnsupported = false;
    const fallbackRes = await launchNativeLocalAgent({
      confirmAction: async () => true,
      userId: USER_1,
      workspaceId: WS_A,
      name: "Compat Agent",
      provider: "codex",
      cwd: wsDir,
      preferAtomicCloudBind: true,
      onAtomicCloudBindUnsupported: () => {
        markedUnsupported = true;
      },
      launchEngineThread: async (inp) => ({ projectId: "proj-1", threadId: inp.engineThreadId, workspaceRoot: wsDir, runtimeMode: "auto" }),
      embeddedHost: { stateDir: root, getVerifiedOwnerSocketPath: () => ownerSock, getOwnerAuthToken: () => ownerAuthToken } as never,
      transport: {
        command: async (c) => {
          const kind = String(c.command.kind);
          fallbackKinds.push(kind);
          if (kind === "create_and_bind_agent_thread") {
            const err = new Error("unexpected cloud command") as Error & { status: number };
            err.status = 400;
            throw err;
          }
          if (kind === "create_agent_principal") {
            return { status: "accepted", principal: { principal_id: randomUUID() } };
          }
          return { status: "accepted", binding: { binding_id: c.command.binding_id, binding_epoch: 1 } };
        },
        read: async () => ({}),
      },
      assertCurrent: () => {},
    });
    assert.equal(markedUnsupported, true);
    assert.deepEqual(fallbackKinds, ["create_and_bind_agent_thread", "create_agent_principal", "bind_agent_thread"]);
    assert.ok(fallbackRes.principalId);
  } finally {
    closePooledOwnerSocket(ownerSock);
    await ipcServer.close();
    rmSync(root, { recursive: true, force: true });
  }
});

test("DesktopLocalProviderAuthManager caches non-refresh listProviders per owner/boot and clears on reset or refresh", async () => {
  const root = realpathSync(mkdtempSync(join(existsSync("/private/tmp") ? "/private/tmp" : tmpdir(), "cs-prov-cache-")));
  const paths = ensureHostStateDir(root);
  const identity = generateHostDeviceIdentity(1);
  writeHostIdentityFile(paths, identity);
  writeHostEnrollmentFile(paths, {
    version: 1,
    owner_user_id: USER_1,
    device_id: identity.deviceId,
    device_generation: 1,
    label: "Test Mac",
    label_source: "computer_name",
    api_url: API_URL,
    enrolled_at: "2026-12-01T00:00:00.000Z",
  });
  writePrivateBrokerJsonSync(paths.policyPath, { ...createDefaultHostPolicy(), allowed_providers: ["codex"] });
  let engineCalls = 0;
  const fakeHost = {
    stateDir: root,
    getEffectiveStateDir: () => root,
    isLocalOwnerAttached: () => true,
    getStatus: () => ({
      mode: "embedded" as const,
      state: "running" as const,
      engineBundled: true,
      bundledEngineSha256: null,
      appVersion: "0.3.14",
      deviceId: identity.deviceId,
      deviceGeneration: 1,
      ownerUserId: USER_1,
      engineReady: true,
      brokerReady: true,
      relayReady: true,
      upgradeApplied: false,
      errorCode: null,
      errorMessage: null,
    }),
    getOwnerAuthToken: () => "boot-token-1",
    openLocalOwnerEngineTransport: async () => {
      engineCalls += 1;
      const transport = {
        call: async () => ({
          providers: [{ driver: "codex", instanceId: "codex", displayName: "Codex", enabled: true, installed: true, status: "ready", auth: { status: "authenticated" }, models: [] }],
        }),
        subscribe: async () => () => {},
        close: async () => {},
      };
      return { transport, close: async () => {} };
    },
    withOwnerEngineTransport: async (_scopes: unknown, fn: (t: unknown) => Promise<unknown>) => {
      engineCalls += 1;
      return fn({
        call: async () => ({
          providers: [{ driver: "codex", instanceId: "codex", displayName: "Codex", enabled: true, installed: true, status: "ready", auth: { status: "authenticated" }, models: [] }],
        }),
      });
    },
  };
  const manager = new DesktopLocalProviderAuthManager({ getHost: () => fakeHost as never });
  const pinned = {
    loginId: "login-1",
    userId: USER_1,
    workspaceId: WS_A,
    viewGeneration: 1,
    isCurrent: () => true,
  };
  try {
    await manager.listProviders(pinned, { refresh: false });
    await manager.listProviders(pinned, { refresh: false });
    assert.equal(engineCalls, 1, "Second non-refresh listProviders within TTL must hit fenced cache");
    await manager.listProviders(pinned, { refresh: true });
    assert.equal(engineCalls, 2, "Explicit refresh: true must bypass cache");
    await manager.reset();
    await manager.listProviders(pinned, { refresh: false });
    assert.equal(engineCalls, 3, "reset() must clear provider list cache");
  } finally {
    await manager.reset();
    rmSync(root, { recursive: true, force: true });
  }
});

test("Web bundle Stage 1 entry stays minimal (zero-React boot shell <= 64 KB raw)", () => {
  const distDir = resolve(SHELL_ROOT, "apps/web/dist");
  const indexHtmlPath = join(distDir, "index.html");
  if (!existsSync(indexHtmlPath)) return;
  const html = readFileSync(indexHtmlPath, "utf8");
  const refs = [
    ...new Set([
      ...[...html.matchAll(/src="\/assets\/([^"]+)"/g)].map((m) => m[1]!),
      ...[...html.matchAll(/href="\/assets\/([^"]+)"/g)].map((m) => m[1]!),
    ]),
  ];
  let totalRaw = 0;
  for (const rel of refs) {
    totalRaw += statSync(join(distDir, "assets", rel)).size;
  }
  assert.ok(refs.length <= 4, `Expected <= 4 initial assets in index.html, got ${refs.length}: ${refs.join(", ")}`);
  assert.ok(totalRaw <= 64 * 1024, `Expected Stage 1 raw bytes <= 64 KB, got ${totalRaw}`);
});

test("stock-ipc pre-opened WS prewarms hydration RPCs with monotonic wire-ID remapping and zero unadopted leakage", async () => {
  const listeners = new Set<(ev: StockSocketEvent) => void>();
  const emitEvent = (ev: StockSocketEvent) => {
    for (const fn of [...listeners]) fn(ev);
  };
  const sentWireFrames: Array<{ id: string | number; tag?: string; _tag: string; requestId?: string | number }> = [];
  let openedSocketId = "";
  const stockWindow = {
    location: { protocol: "app:", host: "commonswarm" },
    setInterval: globalThis.setInterval.bind(globalThis),
    commonswarmStock: {
      register: async (input: { seatId: string; threadId: string }) => ({
        ok: true,
        data: { reference: `ref-${input.seatId}`, environmentId: `env-${input.seatId}` },
      }),
      release: async () => ({ ok: true, data: undefined }),
      http: async () => ({ ok: false }),
      cancel: async () => ({ ok: true, data: undefined }),
      open: async (input: { id: string }) => {
        openedSocketId = input.id;
        queueMicrotask(() => emitEvent({ id: input.id, kind: "open" }));
        return { ok: true, data: { id: input.id } };
      },
      send: async (input: { id: string; frame: string }) => {
        const parsed = JSON.parse(input.frame) as { _tag: string; id: string | number; tag?: string; requestId?: string | number };
        sentWireFrames.push(parsed);
        if (parsed._tag === "Request" && parsed.tag === "orchestration.subscribeShell") {
          queueMicrotask(() =>
            emitEvent({
              id: input.id,
              kind: "message",
              frame: JSON.stringify({ _tag: "Chunk", requestId: parsed.id, values: [{ kind: "snapshot", seq: 42 }] }),
            }),
          );
        } else if (parsed._tag === "Request" && parsed.tag === "orchestration.getThreadProjection") {
          queueMicrotask(() =>
            emitEvent({
              id: input.id,
              kind: "message",
              frame: JSON.stringify({ _tag: "Exit", requestId: parsed.id, exit: { _tag: "Success", value: { ok: true } } }),
            }),
          );
        }
        return { ok: true, data: undefined };
      },
      close: async () => ({ ok: true, data: undefined }),
      onEvent: (fn: (ev: StockSocketEvent) => void) => {
        listeners.add(fn);
        return () => listeners.delete(fn);
      },
    },
  };
  const prevWin = (globalThis as { window?: unknown }).window;
  (globalThis as { window?: unknown }).window = stockWindow;
  try {
    assert.equal(await selectStockSeat("seat-pre", "thread-pre"), true);
    // Allow pre-opened WS open + prewarm send + buffered Chunk arrival.
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(openedSocketId.length > 0, "Expected pre-opened socket");
    const prewarmRequests = sentWireFrames.filter((f) => f._tag === "Request");
    assert.equal(prewarmRequests.length, 5, "Expected 5 prewarmed read-only RPCs");
    assert.deepEqual(
      prewarmRequests.map((f) => f.id),
      [1, 2, 3, 4, 5],
      "Prewarmed wire IDs must be strictly monotonic",
    );

    const ws = stockSocket(readStockSocketUrl(readStockEnvironment()!));
    const received: Array<Record<string, unknown>> = [];
    ws.addEventListener("message", (ev) => {
      received.push(JSON.parse(String((ev as MessageEvent).data)) as Record<string, unknown>);
    });
    await new Promise<void>((resolveOpen) => {
      if (ws.readyState === 1) resolveOpen();
      else ws.addEventListener("open", () => resolveOpen(), { once: true });
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(received.length, 0, "Unadopted prewarm frames must never be emitted to caller");

    // Matched prewarmed RPC replays buffered Chunk using caller's exact string ID without sending on the wire again.
    const wireCountBeforeMatch = sentWireFrames.length;
    ws.send(JSON.stringify({ _tag: "Request", id: "101", tag: "orchestration.subscribeShell", payload: {}, headers: [] }));
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(sentWireFrames.length, wireCountBeforeMatch, "Matched prewarmed RPC must reuse in-flight stream");
    assert.equal(received.length, 1);
    assert.equal(received[0]?.requestId, "101", "Caller string requestId must be preserved");

    // Unmatched RPC gets next strictly monotonic wire ID (6) and maps reply back to caller's numeric ID (1).
    ws.send(JSON.stringify({ _tag: "Request", id: 1, tag: "orchestration.getThreadProjection", payload: { threadId: "thread-pre" }, headers: [] }));
    await new Promise((r) => setTimeout(r, 10));
    const lastSent = sentWireFrames.at(-1);
    assert.equal(lastSent?.id, 6, "Unmatched RPC must allocate strictly monotonic wire ID > prewarm IDs");
    assert.equal(received.length, 2);
    assert.equal(received[1]?.requestId, 1, "Caller numeric requestId must be preserved on reply");

    ws.close();
  } finally {
    setStockContextScopeKey("");
    releaseAllLocalStockSeats();
    if (prevWin === undefined) delete (globalThis as { window?: unknown }).window;
    else (globalThis as { window?: unknown }).window = prevWin;
  }
});

test("stock-ipc prewarm fences scope switches, bearer checks, FIFO flush ordering, failed/retired frames, and skips host scope", async () => {
  const listeners = new Set<(ev: StockSocketEvent) => void>();
  const emitEvent = (ev: StockSocketEvent) => {
    for (const fn of [...listeners]) fn(ev);
  };
  const cancelledHttp: string[] = [];
  const closedSockets: string[] = [];
  const httpCalls: string[] = [];
  const openCalls: string[] = [];
  let seq = 0;
  let activeSocketId = "";

  const stockWindow = {
    location: { protocol: "app:", host: "commonswarm", pathname: "/settings/providers", hash: "" },
    setInterval: globalThis.setInterval.bind(globalThis),
    commonswarmStock: {
      register: async (input: { seatId?: string; threadId?: string; scope?: string }) => {
        seq += 1;
        if (input.scope === "host") {
          return { ok: true, data: { reference: `ref-host-${seq}`, environmentId: `env-host-${seq}` } };
        }
        return {
          ok: true,
          data: { reference: `ref-${input.seatId}-${seq}`, environmentId: `env-${input.seatId}-${seq}` },
        };
      },
      release: async () => ({ ok: true, data: undefined }),
      http: async (input: { id: string; segments: string[] }) => {
        const path = `/${input.segments.join("/")}`;
        httpCalls.push(path);
        return {
          ok: true,
          data: {
            status: 200,
            headers: [["content-type", "application/json"]] as [string, string][],
            body: JSON.stringify({ path, seq }),
          },
        };
      },
      cancel: async (input: { id: string }) => {
        cancelledHttp.push(input.id);
        return { ok: true, data: undefined };
      },
      open: async (input: { id: string }) => {
        openCalls.push(input.id);
        activeSocketId = input.id;
        queueMicrotask(() => emitEvent({ id: input.id, kind: "open" }));
        return { ok: true, data: { id: input.id } };
      },
      send: async (input: { id: string; frame: string }) => {
        const parsed = JSON.parse(input.frame) as { _tag: string; id?: number; tag?: string };
        if (parsed._tag === "Request" && parsed.tag === "orchestration.subscribeShell") {
          queueMicrotask(() =>
            emitEvent({
              id: input.id,
              kind: "message",
              frame: JSON.stringify({ _tag: "Chunk", requestId: parsed.id, values: [{ seq: 1 }] }),
            }),
          );
        } else if (parsed._tag === "Request" && parsed.tag === "server.getSettings") {
          queueMicrotask(() => {
            emitEvent({
              id: input.id,
              kind: "message",
              frame: JSON.stringify({ _tag: "Exit", requestId: parsed.id, exit: { _tag: "Failure", cause: "denied" } }),
            });
            emitEvent({
              id: input.id,
              kind: "message",
              frame: JSON.stringify({ _tag: "Chunk", requestId: parsed.id, values: [{ leaked: true }] }),
            });
          });
        }
        return { ok: true, data: undefined };
      },
      close: async (input: { id: string }) => {
        closedSockets.push(input.id);
        return { ok: true, data: undefined };
      },
      onEvent: (fn: (ev: StockSocketEvent) => void) => {
        listeners.add(fn);
        return () => listeners.delete(fn);
      },
    },
  };
  const prevWin = (globalThis as { window?: unknown }).window;
  (globalThis as { window?: unknown }).window = stockWindow;
  try {
    // 1. Host-scoped registration must NEVER prewarm seat HTTP or WS resources.
    setStockContextScopeKey("login-1::ws-1::1");
    assert.equal(await selectStockHost("login-1::ws-1::1"), true);
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(httpCalls.length, 0, "Host-scoped registration must not prewarm seat HTTP");
    assert.equal(openCalls.length, 0, "Host-scoped registration must not preopen seat WS");

    // 2. Seat registration prewarms HTTP + WS; wrong bearer must fail closed BEFORE consuming prefetch.
    assert.equal(await selectStockSeat("seat-fence", "thread-fence", "login-1::ws-1::1"), true);
    await new Promise((r) => setTimeout(r, 20));
    const httpCountAfterWarm = httpCalls.length;
    assert.equal(httpCountAfterWarm, 4, "Expected 4 prewarmed HTTP endpoints");

    await assert.rejects(
      stockFetch("app://commonswarm/api/orchestration/shell", {
        headers: { Authorization: "Bearer wrong-marker" },
      }),
      /unavailable/,
    );
    const res = await stockFetch("app://commonswarm/api/orchestration/shell", {
      headers: { Authorization: `Bearer ${readStockMarker()}` },
    });
    assert.equal(res.status, 200);
    assert.equal(httpCalls.length, httpCountAfterWarm, "Prefetched HTTP must serve valid bearer without second IPC");

    // 3. FIFO ordering when a live frame arrives during buffered flush, and failed prewarm wireId drops leaked chunks.
    const ws = stockSocket(readStockSocketUrl(readStockEnvironment()!));
    const received: Array<Record<string, unknown>> = [];
    ws.addEventListener("message", (ev) => {
      received.push(JSON.parse(String((ev as MessageEvent).data)) as Record<string, unknown>);
    });
    await new Promise<void>((resolveOpen) => {
      if (ws.readyState === 1) resolveOpen();
      else ws.addEventListener("open", () => resolveOpen(), { once: true });
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(received.length, 0, "Failed prewarm Exit and follow-up chunk must not leak");

    ws.send(JSON.stringify({ _tag: "Request", id: "201", tag: "orchestration.subscribeShell", payload: {}, headers: [] }));
    emitEvent({
      id: activeSocketId,
      kind: "message",
      frame: JSON.stringify({ _tag: "Chunk", requestId: 1, values: [{ seq: 2 }] }),
    });
    await new Promise((r) => setTimeout(r, 15));
    assert.deepEqual(
      received.map((m) => [m.requestId, (m.values as Array<{ seq: number }>)[0]?.seq]),
      [
        ["201", 1],
        ["201", 2],
      ],
      "Buffered seq:1 must emit strictly BEFORE live seq:2 arrived during flush, preserving caller requestId",
    );
    ws.close();

    // 4. Scope switch synchronously cancels remaining prefetched HTTP and closes preopened WS.
    assert.equal(await selectStockSeat("seat-scope2", "thread-scope2", "login-1::ws-1::1"), true);
    await new Promise((r) => setTimeout(r, 15));
    const cancelledBefore = cancelledHttp.length;
    const closedBefore = closedSockets.length;
    setStockContextScopeKey("login-2::ws-2::2");
    assert.ok(cancelledHttp.length > cancelledBefore, "Scope switch must cancel prefetched HTTP entries");
    assert.ok(closedSockets.length > closedBefore, "Scope switch must close unadopted preopened WS");
    assert.equal(readStockEnvironment(), undefined);
  } finally {
    setStockContextScopeKey("");
    releaseAllLocalStockSeats();
    if (prevWin === undefined) delete (globalThis as { window?: unknown }).window;
    else (globalThis as { window?: unknown }).window = prevWin;
  }
});

test("stock-ipc mutation Interrupt waits for its queued mutation Request and BrokerIpcServer survives abrupt peer disconnect", async () => {
  const listeners = new Set<(ev: StockSocketEvent) => void>();
  const emitEvent = (ev: StockSocketEvent) => {
    for (const fn of [...listeners]) fn(ev);
  };
  const sendOrder: string[] = [];
  let releaseFirstMutation!: () => void;
  const firstMutationGate = new Promise<void>((resolveGate) => {
    releaseFirstMutation = resolveGate;
  });

  const stockWindow = {
    location: { protocol: "app:", host: "commonswarm", pathname: "/", hash: "" },
    setInterval: globalThis.setInterval.bind(globalThis),
    commonswarmStock: {
      register: async () => ({ ok: true, data: { reference: "ref-mut", environmentId: "env-mut" } }),
      release: async () => ({ ok: true, data: undefined }),
      http: async () => ({ ok: false }),
      cancel: async () => ({ ok: true, data: undefined }),
      open: async (input: { id: string }) => {
        queueMicrotask(() => emitEvent({ id: input.id, kind: "open" }));
        return { ok: true, data: { id: input.id } };
      },
      send: async (input: { frame: string }) => {
        const parsed = JSON.parse(input.frame) as { _tag: string; tag?: string; id?: number; requestId?: number };
        if (parsed._tag === "Request" && parsed.tag === "orchestration.dispatchCommand") {
          const isFirst = sendOrder.length === 0;
          sendOrder.push(`req:${parsed.id}`);
          if (isFirst) await firstMutationGate;
        } else if (parsed._tag === "Interrupt") {
          sendOrder.push(`int:${parsed.requestId}`);
        }
        return { ok: true, data: undefined };
      },
      close: async () => ({ ok: true, data: undefined }),
      onEvent: (fn: (ev: StockSocketEvent) => void) => {
        listeners.add(fn);
        return () => listeners.delete(fn);
      },
    },
  };
  const prevWin = (globalThis as { window?: unknown }).window;
  (globalThis as { window?: unknown }).window = stockWindow;
  try {
    setStockContextScopeKey("login-mut::ws-mut::1");
    assert.equal(await selectStockSeat("seat-mut", "thread-mut", "login-mut::ws-mut::1"), true);
    await new Promise((r) => setTimeout(r, 15));
    const ws = stockSocket(readStockSocketUrl(readStockEnvironment()!));
    await new Promise<void>((resolveOpen) => {
      if (ws.readyState === 1) resolveOpen();
      else ws.addEventListener("open", () => resolveOpen(), { once: true });
    });

    // Queue mutation #1 (blocked), then mutation #2 + immediate Interrupt for #2 in the same tick.
    ws.send(JSON.stringify({ _tag: "Request", id: 50, tag: "orchestration.dispatchCommand", payload: {}, headers: [] }));
    ws.send(JSON.stringify({ _tag: "Request", id: 51, tag: "orchestration.dispatchCommand", payload: {}, headers: [] }));
    ws.send(JSON.stringify({ _tag: "Interrupt", requestId: 51 }));
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(sendOrder, ["req:6"], "Interrupt for queued mutation #2 must wait behind mutation #1 and #2");
    releaseFirstMutation();
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(
      sendOrder,
      ["req:6", "req:7", "int:7"],
      "Interrupt must arrive strictly AFTER its queued mutation Request on the wire",
    );
    ws.close();
  } finally {
    setStockContextScopeKey("");
    releaseAllLocalStockSeats();
    if (prevWin === undefined) delete (globalThis as { window?: unknown }).window;
    else (globalThis as { window?: unknown }).window = prevWin;
  }

  // BrokerIpcServer survives abrupt client socket destruction during an async handler without unhandled EPIPE.
  const root = realpathSync(mkdtempSync(join(existsSync("/private/tmp") ? "/private/tmp" : tmpdir(), "cs-ipc-epipe-")));
  const ownerSock = join(root, "o.sock");
  const bridgeSock = join(root, "b.sock");
  let releaseHandler!: () => void;
  const handlerGate = new Promise<void>((resolveGate) => {
    releaseHandler = resolveGate;
  });
  const epipeAuthToken = `epipe-tok-${randomUUID()}`;
  let callCount = 0;
  const ipcServer = new BrokerIpcServer({
    broker: {
      onOutbound: () => () => {},
      setBridgeAttachmentProbe: () => {},
      readLocalProviderUsage: async () => {
        callCount += 1;
        if (callCount === 1) await handlerGate;
        return { ok: true, providers: [] };
      },
    } as never,
    bridgeSocketPath: bridgeSock,
    ownerSocketPath: ownerSock,
    ownerAuthToken: epipeAuthToken,
    requireOwnerAuth: true,
  });
  try {
    await ipcServer.start();
    const { createConnection } = await import("node:net");
    const client = createConnection(ownerSock);
    await new Promise<void>((resolveConn, rejectConn) => {
      client.once("connect", () => resolveConn());
      client.once("error", rejectConn);
    });
    client.write(
      `${JSON.stringify({ type: "request", id: "2", method: "read_local_provider_usage", params: { owner_auth_token: epipeAuthToken } })}\n`,
    );
    await new Promise((r) => setTimeout(r, 15));
    // Abruptly destroy the peer socket before the async response writes back.
    client.destroy();
    await new Promise((r) => setTimeout(r, 10));
    releaseHandler();
    await new Promise((r) => setTimeout(r, 25));
    // Server must remain healthy and accept a fresh follow-up request.
    const nextClient = createConnection(ownerSock);
    const replyLine = await new Promise<string>((resolveReply, rejectReply) => {
      let buf = "";
      nextClient.once("error", rejectReply);
      nextClient.once("connect", () => {
        nextClient.write(
          `${JSON.stringify({ type: "request", id: "3", method: "read_local_provider_usage", params: { owner_auth_token: epipeAuthToken } })}\n`,
        );
      });
      nextClient.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        const idx = buf.indexOf("\n");
        if (idx !== -1) {
          nextClient.end();
          resolveReply(buf.slice(0, idx));
        }
      });
    });
    const parsed = JSON.parse(replyLine) as { ok?: boolean };
    assert.equal(parsed.ok, true, "BrokerIpcServer must stay alive after peer disconnect mid-write");
  } finally {
    await ipcServer.close();
    rmSync(root, { recursive: true, force: true });
  }
});

test("stock-ipc enforces strictly monotonic wire IDs across mixed reads and queued mutations in remap and non-remap modes", async () => {
  const listeners = new Set<(ev: StockSocketEvent) => void>();
  const emitEvent = (ev: StockSocketEvent) => {
    for (const fn of [...listeners]) fn(ev);
  };
  const lastIdBySocket = new Map<string, bigint>();
  const rejectedFrames: Array<{ socketId: string; id: string | number; lastId: bigint }> = [];
  const admittedRequests: Array<{ socketId: string; id: string | number; tag: string }> = [];
  let releaseRemapMut1!: () => void;
  const remapMut1Gate = new Promise<void>((r) => { releaseRemapMut1 = r; });
  let releasePlainMut1!: () => void;
  const plainMut1Gate = new Promise<void>((r) => { releasePlainMut1 = r; });
  let remapMut1Blocked = false;
  let plainMut1Blocked = false;
  let remapSocketId = "";

  const stockWindow = {
    location: { protocol: "app:", host: "commonswarm", pathname: "/", hash: "" },
    setInterval: globalThis.setInterval.bind(globalThis),
    commonswarmStock: {
      register: async () => ({ ok: true, data: { reference: "ref-mono", environmentId: "env-mono" } }),
      release: async () => ({ ok: true, data: undefined }),
      http: async () => ({ ok: false }),
      cancel: async () => ({ ok: true, data: undefined }),
      open: async (input: { id: string }) => {
        if (!remapSocketId) remapSocketId = input.id;
        lastIdBySocket.set(input.id, -1n);
        queueMicrotask(() => emitEvent({ id: input.id, kind: "open" }));
        return { ok: true, data: { id: input.id } };
      },
      send: async (input: { id: string; frame: string }) => {
        const parsed = JSON.parse(input.frame) as { _tag: string; id?: string | number; tag?: string };
        if (parsed._tag === "Request") {
          const numeric = BigInt(parsed.id!);
          const prev = lastIdBySocket.get(input.id) ?? -1n;
          if (numeric <= prev) {
            rejectedFrames.push({ socketId: input.id, id: parsed.id!, lastId: prev });
            return { ok: false };
          }
          lastIdBySocket.set(input.id, numeric);
          admittedRequests.push({ socketId: input.id, id: parsed.id!, tag: parsed.tag ?? "" });
          if (parsed.tag === "orchestration.dispatchCommand") {
            if (input.id === remapSocketId && !remapMut1Blocked) {
              remapMut1Blocked = true;
              await remapMut1Gate;
            } else if (input.id !== remapSocketId && !plainMut1Blocked) {
              plainMut1Blocked = true;
              await plainMut1Gate;
            }
          }
          queueMicrotask(() =>
            emitEvent({
              id: input.id,
              kind: "message",
              frame: JSON.stringify({
                _tag: "Exit",
                requestId: parsed.id,
                exit: { _tag: "Success", value: { tag: parsed.tag, wireId: parsed.id } },
              }),
            }),
          );
        }
        return { ok: true, data: undefined };
      },
      close: async () => ({ ok: true, data: undefined }),
      onEvent: (fn: (ev: StockSocketEvent) => void) => {
        listeners.add(fn);
        return () => listeners.delete(fn);
      },
    },
  };
  const prevWin = (globalThis as { window?: unknown }).window;
  (globalThis as { window?: unknown }).window = stockWindow;
  try {
    setStockContextScopeKey("login-mono::ws-mono::1");
    assert.equal(await selectStockSeat("seat-mono", "thread-mono", "login-mono::ws-mono::1"), true);
    await new Promise((r) => setTimeout(r, 15));

    // Part A: Remap mode (adopted preopened socket with prewarmed IDs 1..5).
    const wsRemap = stockSocket(readStockSocketUrl(readStockEnvironment()!));
    const remapReplies: Array<{ requestId: unknown; tag: unknown }> = [];
    wsRemap.addEventListener("message", (ev) => {
      const m = JSON.parse(String((ev as MessageEvent).data)) as { requestId?: unknown; exit?: { value?: { tag?: unknown } } };
      remapReplies.push({ requestId: m.requestId, tag: m.exit?.value?.tag });
    });
    await new Promise<void>((resolveOpen) => {
      if (wsRemap.readyState === 1) resolveOpen();
      else wsRemap.addEventListener("open", () => resolveOpen(), { once: true });
    });

    // Queue Mutation #1 (blocks in authorize/send), Mutation #2 (deferred), and Pipelined Read #3.
    wsRemap.send(JSON.stringify({ _tag: "Request", id: 100, tag: "orchestration.dispatchCommand", payload: {}, headers: [] }));
    wsRemap.send(JSON.stringify({ _tag: "Request", id: 101, tag: "orchestration.dispatchCommand", payload: {}, headers: [] }));
    wsRemap.send(JSON.stringify({ _tag: "Request", id: 102, tag: "orchestration.getThreadProjection", payload: { threadId: "thread-mono" }, headers: [] }));
    await new Promise((r) => setTimeout(r, 15));

    // Read #3 must overtake blocked Mutation #1 and deferred Mutation #2 cleanly with wire ID 7 > 6.
    assert.equal(rejectedFrames.length, 0, "Zero monotonic ID rejections while read overtakes deferred mutation");
    assert.equal(wsRemap.readyState, 1, "Remap socket must stay open");
    assert.deepEqual(
      remapReplies,
      [{ requestId: 102, tag: "orchestration.getThreadProjection" }],
      "Pipelined read must complete immediately and remap back to caller ID 102",
    );

    releaseRemapMut1();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(rejectedFrames.length, 0, "Deferred Mutation #2 must receive wire ID 8 > 7 with zero rejections");
    assert.equal(wsRemap.readyState, 1, "Remap socket must stay open after deferred mutation completes");
    const remapAfterPrewarm = admittedRequests.filter((r) => r.socketId === remapSocketId).slice(5);
    assert.deepEqual(
      remapAfterPrewarm.map((r) => [r.id, r.tag]),
      [
        [6, "orchestration.dispatchCommand"],
        [7, "orchestration.getThreadProjection"],
        [8, "orchestration.dispatchCommand"],
      ],
      "Broker ingress must receive strictly increasing wire IDs [6, 7, 8]",
    );
    assert.deepEqual(
      remapReplies.map((r) => r.requestId),
      [102, 100, 101],
      "All remap replies must preserve their exact caller IDs",
    );

    // Part B: Non-remap mode (second socket on same seat, no prewarm).
    const wsPlain = stockSocket(readStockSocketUrl(readStockEnvironment()!));
    const plainReplies: Array<unknown> = [];
    wsPlain.addEventListener("message", (ev) => {
      const m = JSON.parse(String((ev as MessageEvent).data)) as { requestId?: unknown };
      plainReplies.push(m.requestId);
    });
    await new Promise<void>((resolveOpen) => {
      if (wsPlain.readyState === 1) resolveOpen();
      else wsPlain.addEventListener("open", () => resolveOpen(), { once: true });
    });

    wsPlain.send(JSON.stringify({ _tag: "Request", id: 1, tag: "orchestration.dispatchCommand", payload: {}, headers: [] }));
    wsPlain.send(JSON.stringify({ _tag: "Request", id: 2, tag: "orchestration.dispatchCommand", payload: {}, headers: [] }));
    wsPlain.send(JSON.stringify({ _tag: "Request", id: 3, tag: "orchestration.getThreadProjection", payload: { threadId: "thread-mono" }, headers: [] }));
    await new Promise((r) => setTimeout(r, 15));
    releasePlainMut1();
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(rejectedFrames.length, 0, "Non-remap socket must never violate broker monotonic ID ingress");
    assert.equal(wsPlain.readyState, 1, "Non-remap socket must stay open");
    const plainAdmitted = admittedRequests.filter((r) => r.socketId !== remapSocketId);
    assert.deepEqual(
      plainAdmitted.map((r) => r.id),
      [1, 2, 3],
      "Non-remap socket must preserve strictly increasing caller IDs [1, 2, 3] across mutations and reads",
    );
    assert.deepEqual(plainReplies, [1, 2, 3]);

    wsRemap.close();
    wsPlain.close();
  } finally {
    setStockContextScopeKey("");
    releaseAllLocalStockSeats();
    if (prevWin === undefined) delete (globalThis as { window?: unknown }).window;
    else (globalThis as { window?: unknown }).window = prevWin;
  }
});

test("stock-ipc remap mode drops unmapped Ack and Interrupt frames after Exit or prior Interrupt without touching unrelated active wire IDs", async () => {
  const listeners = new Set<(ev: StockSocketEvent) => void>();
  const emitEvent = (ev: StockSocketEvent) => {
    for (const fn of [...listeners]) fn(ev);
  };
  let socketId = "";
  const controlFramesSent: Array<{ _tag: string; requestId: unknown }> = [];
  const activeStreams = new Set<number>();

  const stockWindow = {
    location: { protocol: "app:", host: "commonswarm", pathname: "/", hash: "" },
    setInterval: globalThis.setInterval.bind(globalThis),
    commonswarmStock: {
      register: async () => ({ ok: true, data: { reference: "ref-ctrl", environmentId: "env-ctrl" } }),
      release: async () => ({ ok: true, data: undefined }),
      http: async () => ({ ok: false }),
      cancel: async () => ({ ok: true, data: undefined }),
      open: async (input: { id: string }) => {
        socketId = input.id;
        queueMicrotask(() => emitEvent({ id: input.id, kind: "open" }));
        return { ok: true, data: { id: input.id } };
      },
      send: async (input: { id: string; frame: string }) => {
        const parsed = JSON.parse(input.frame) as { _tag: string; id?: number; tag?: string; requestId?: unknown };
        if (parsed._tag === "Request" && typeof parsed.id === "number") {
          activeStreams.add(parsed.id);
          if (parsed.tag === "git.status") {
            // One-shot request exits immediately.
            queueMicrotask(() => {
              activeStreams.delete(parsed.id!);
              emitEvent({
                id: input.id,
                kind: "message",
                frame: JSON.stringify({ _tag: "Exit", requestId: parsed.id, exit: { _tag: "Success", value: { clean: true } } }),
              });
            });
          }
        } else if (parsed._tag === "Ack" || parsed._tag === "Interrupt") {
          controlFramesSent.push({ _tag: parsed._tag, requestId: parsed.requestId });
          if (parsed._tag === "Interrupt" && typeof parsed.requestId === "number") {
            activeStreams.delete(parsed.requestId);
          }
        }
        return { ok: true, data: undefined };
      },
      close: async () => ({ ok: true, data: undefined }),
      onEvent: (fn: (ev: StockSocketEvent) => void) => {
        listeners.add(fn);
        return () => listeners.delete(fn);
      },
    },
  };
  const prevWin = (globalThis as { window?: unknown }).window;
  (globalThis as { window?: unknown }).window = stockWindow;
  try {
    setStockContextScopeKey("login-ctrl::ws-ctrl::1");
    assert.equal(await selectStockSeat("seat-ctrl", "thread-ctrl", "login-ctrl::ws-ctrl::1"), true);
    await new Promise((r) => setTimeout(r, 15));

    const ws = stockSocket(readStockSocketUrl(readStockEnvironment()!));
    const received: Array<{ _tag?: string; requestId?: unknown; values?: unknown }> = [];
    ws.addEventListener("message", (ev) => {
      received.push(JSON.parse(String((ev as MessageEvent).data)) as { _tag?: string; requestId?: unknown; values?: unknown });
    });
    await new Promise<void>((resolveOpen) => {
      if (ws.readyState === 1) resolveOpen();
      else ws.addEventListener("open", () => resolveOpen(), { once: true });
    });

    // 1. Start unrelated active stream A (callerId 900 -> wireId 6).
    ws.send(JSON.stringify({ _tag: "Request", id: 900, tag: "subscribeServerLifecycle", payload: {}, headers: [] }));
    // 2. Start one-shot request B whose callerId IS 6 (collides with stream A's active wireId 6!) -> wireId 7, exits immediately.
    ws.send(JSON.stringify({ _tag: "Request", id: 6, tag: "git.status", payload: {}, headers: [] }));
    // 3. Start stream C (callerId 60 -> wireId 8) so we can also test duplicate Interrupt after prior Interrupt.
    ws.send(JSON.stringify({ _tag: "Request", id: 60, tag: "subscribeAuthAccess", payload: {}, headers: [] }));
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(activeStreams.has(6), true, "Stream A must be active on wireId 6");
    assert.equal(activeStreams.has(7), false, "Request B on wireId 7 must have exited");
    assert.equal(activeStreams.has(8), true, "Stream C must be active on wireId 8");

    // Send late Ack and Interrupt for exited callerId 6 (raw ID collides with Stream A's wireId 6!).
    ws.send(JSON.stringify({ _tag: "Ack", requestId: 6 }));
    ws.send(JSON.stringify({ _tag: "Interrupt", requestId: 6 }));
    // Send valid Interrupt for Stream C (callerId 60 -> wireId 8), then a late duplicate Interrupt + Ack.
    ws.send(JSON.stringify({ _tag: "Interrupt", requestId: 60 }));
    ws.send(JSON.stringify({ _tag: "Interrupt", requestId: 60 }));
    ws.send(JSON.stringify({ _tag: "Ack", requestId: 60 }));
    // Also send malformed/unknown control frames in remap mode.
    ws.send(JSON.stringify({ _tag: "Interrupt", requestId: "not-a-number" }));
    ws.send(JSON.stringify({ _tag: "Ack", requestId: 9999 }));
    await new Promise((r) => setTimeout(r, 15));

    assert.deepEqual(
      controlFramesSent,
      [{ _tag: "Interrupt", requestId: 8 }],
      "Only the single mapped Interrupt for Stream C (wireId 8) may cross the bridge; all unmapped/late Ack/Interrupt frames must be dropped",
    );
    assert.equal(activeStreams.has(6), true, "Unrelated active Stream A on wireId 6 must remain untouched");

    // Prove Stream A still delivers subsequent chunks remapped to callerId 900.
    emitEvent({
      id: socketId,
      kind: "message",
      frame: JSON.stringify({ _tag: "Chunk", requestId: 6, values: [{ alive: true }] }),
    });
    await new Promise((r) => setTimeout(r, 10));
    const streamAChunks = received.filter((m) => m._tag === "Chunk" && m.requestId === 900);
    assert.equal(streamAChunks.length, 1, "Stream A must continue receiving chunks remapped to callerId 900");
    ws.close();
  } finally {
    setStockContextScopeKey("");
    releaseAllLocalStockSeats();
    if (prevWin === undefined) delete (globalThis as { window?: unknown }).window;
    else (globalThis as { window?: unknown }).window = prevWin;
  }
});
