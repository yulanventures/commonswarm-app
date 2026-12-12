import assert from "node:assert/strict";
import { installStockStream, previewRegistrations } from "../apps/web/src/upstream-shims/lib/stock-stream.ts";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";

import type { WebSocket, WebSocketServer } from "../apps/desktop/node_modules/@types/ws/index.d.ts";
import { deriveHostIdentityFingerprints } from "../../src/host/cli/fingerprints.ts";
import {
  resolveHostStatePaths,
  writeHostEnrollmentFile,
  writeHostIdentityFile,
} from "../../src/host/cli/state.ts";
import { deriveDesktopReadinessProof } from "../../src/host/engine-adapter/embedded-launcher.ts";
import { invalidateStockEngineLease } from "../../src/host/broker/stock-engine-lease.ts";
import type {
  EnvironmentTransportPort,
  PinnedAccountContext,
  TransportCommandRequest,
  TransportReadRequest,
} from "../packages/contracts/src/index.ts";
import type { StockBinding } from "../packages/contracts/src/stock-scope.ts";
import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_STOCK_CHANNELS,
  DESKTOP_STOCK_EVENT,
} from "../apps/desktop/src/constants.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { createStockPreloadApi } from "../apps/desktop/src/preload.ts";
import {
  STOCK_BRIDGE_POOL_MAX_SEATS,
  StockBridgePool,
  type StockBridgePoolOptions,
} from "../apps/desktop/src/stock-bridge-pool.ts";
import type { StockEngineLease, StockSocketEvent } from "../apps/desktop/src/stock-engine-bridge.ts";
import {
  readLocalStockEnvironments,
  readStockEnvironment,
  readStockEnvironmentKind,
  readStockMarker,
  readStockSocketUrl,
  registerLocalStockSeat,
  releaseAllLocalStockSeats,
  selectStockHost,
  selectStockSeat,
  setStockContextScopeKey,
  stockFetch,
  stockSocket,
  syncLocalStockSeats,
} from "../apps/web/src/upstream-shims/lib/stock-ipc.ts";

const require = createRequire(new URL("../apps/desktop/package.json", import.meta.url));
const { WebSocketServer: Server } = require("ws") as { WebSocketServer: typeof WebSocketServer };

const TOKEN = "test-pool-engine-token-unique";
const PROOF_SECRET = "test-pool-readiness-secret-unique";
const ENGINE_ENV_ID = "0fe0a0b8-fa1b-4df7-93e7-6c10d01ffc4e";
const OWNER_USER_ID = "11111111-1111-4111-8111-111111111111";
const WORKSPACE_A = "22222222-2222-4222-8222-222222222222";
const WORKSPACE_B = "33333333-3333-4333-8333-333333333333";
const DEVICE_ID = "44444444-4444-4444-8444-444444444444";
const FAKE_ANON_JWT = [
  Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
  Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm-test" })).toString("base64url"),
  "sig",
].join(".");

const DATE = "2026-12-10T00:00:00Z";
const CREATION = { createdBy: "user", creationSource: "web" };
const THREAD_DEFAULTS = {
  ...CREATION,
  providerInstanceId: "local-provider",
  modelSelection: { instanceId: "local-provider", model: "model" },
  runtimeMode: "approval-required",
  interactionMode: "default",
  branch: null,
  activeProviderThreadId: null,
  latestRunId: null,
  activeRunId: null,
  status: "idle",
  latestUserMessageAt: null,
  hasActionableProposedPlan: false,
  itemCount: 0,
  visibleItemCount: 0,
  createdAt: DATE,
  updatedAt: DATE,
  archivedAt: null,
  settledOverride: null,
  settledAt: null,
  lastVisitedAt: null,
  deletedAt: null,
};

function seatIdFor(n: number): string {
  return `aaaaaaaa-aaaa-4aaa-8aaa-${String(n).padStart(12, "0")}`;
}

function bindingIdFor(n: number): string {
  return `bbbbbbbb-bbbb-4bbb-8bbb-${String(n).padStart(12, "0")}`;
}

function threadIdFor(n: number): string {
  return `thread:project:11111111-1111-4111-8111-111111111111:00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
}

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

async function startTestEngine(t: TestContext, count = 20, generation = 1) {
  const threads = Array.from({ length: count }, (_, idx) => {
    const n = idx + 1;
    return {
      ...THREAD_DEFAULTS,
      id: threadIdFor(n),
      projectId: "project-a",
      title: `Agent ${n}`,
    };
  });
  const projects = [{ id: "project-a", title: "Allowed project", defaultModelSelection: null, createdAt: DATE, updatedAt: DATE }];
  const shellSnapshot = { schemaVersion: 2, snapshotSequence: 10, threads, archivedThreads: [], projects };

  const server = createHttpServer((req, res) => {
    const url = new URL(req.url!, "http://127.0.0.1");
    if (url.pathname.endsWith("/desktop-readiness")) {
      res.end(deriveDesktopReadinessProof(PROOF_SECRET, url.searchParams.get("challenge")!));
      return;
    }
    res.setHeader("content-type", "application/json");
    if (url.pathname === "/api/auth/session") {
      res.end(JSON.stringify({ authenticated: true, permissions: ["orchestration:read", "orchestration:operate"] }));
      return;
    }
    if (url.pathname.endsWith("/environment")) {
      res.end(JSON.stringify({
        environmentId: ENGINE_ENV_ID,
        orchestrationProtocolVersion: 2,
        serverVersion: "1.0.0",
        platform: { os: "darwin", arch: "arm64" },
      }));
      return;
    }
    if (url.pathname === "/api/orchestration/shell") {
      res.end(JSON.stringify(shellSnapshot));
      return;
    }
    const match = /\/api\/orchestration\/threads\/([^/]+)\/bounded$/.exec(url.pathname);
    if (match) {
      const tid = decodeURIComponent(match[1]!);
      const row = threads.find((entry) => entry.id === tid) ?? threads[0]!;
      res.end(JSON.stringify({
        snapshotSequence: 10,
        projection: { thread: row, updatedAt: DATE, messages: [], visibleTurnItems: [] },
        hasMoreHistory: false,
      }));
      return;
    }
    res.writeHead(404).end();
  });

  const ws = new Server({ noServer: true });
  const sockets = new Set<WebSocket>();
  server.on("upgrade", (req, socket, head) => {
    ws.handleUpgrade(req, socket, head, (connection) => {
      sockets.add(connection);
      connection.once("close", () => sockets.delete(connection));
      connection.on("message", (bytes) => {
        const request = JSON.parse(bytes.toString()) as { _tag?: string; id?: string | number; tag?: string; payload?: { threadId?: string } };
        if (request._tag !== "Request") return;
        if (request.tag === "orchestration.getThreadProjection") {
          const tid = request.payload?.threadId ?? "";
          const row = threads.find((entry) => entry.id === tid);
          if (row) {
            connection.send(JSON.stringify({
              _tag: "Exit",
              requestId: request.id,
              exit: { _tag: "Success", value: { thread: row, updatedAt: DATE, messages: [], visibleTurnItems: [] } },
            }));
          }
        }
      });
    });
  });

  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const addr = server.address();
  assert(addr && typeof addr !== "string");
  t.after(() => {
    for (const sock of sockets) sock.terminate();
    ws.close();
    server.closeAllConnections();
    server.close();
  });

  const lease: StockEngineLease = {
    port: addr.port,
    generation,
    token: TOKEN,
    readinessSecret: PROOF_SECRET,
    expiresAt: Date.now() + 600_000,
    engineEnvironmentId: ENGINE_ENV_ID,
  };
  return { lease, sockets };
}

function createPoolHarness(
  t: TestContext,
  initialLease: StockEngineLease,
  options?: {
    readonly preview?: boolean;
    readonly seatCount?: number;
    readonly maxSeats?: number;
    readonly foregroundMonitorIntervalMs?: number;
    readonly backgroundMonitorIntervalMs?: number;
    readonly idleMonitorIntervalMs?: number;
    readonly activeWindowMs?: number;
    readonly authorityCacheTtlMs?: number;
    readonly now?: () => number;
    readonly resolveDelayMs?: number;
  },
) {
  let lease: StockEngineLease | null = initialLease;
  let loginId = "login-a";
  let workspaceId: string | null = WORKSPACE_A;
  let viewGeneration = 1;
  let signedOut = false;

  const count = options?.seatCount ?? 20;
  const bindings = new Map<string, StockBinding>();
  for (let n = 1; n <= count; n++) {
    const threadId = threadIdFor(n);
    bindings.set(threadId, {
      ownerId: OWNER_USER_ID,
      workspaceId: WORKSPACE_A,
      seatId: seatIdFor(n),
      projectId: "project-a",
      threadId,
      engineId: "local",
      deviceId: DEVICE_ID,
      deviceGeneration: 1,
      bindingId: bindingIdFor(n),
      epoch: 1,
      role: "owner",
      canWrite: true,
      localOwner: true,
      runtimeCeiling: "approval-required",
      provider: "codex",
      keyId: "local-key",
    });
  }

  const revokers = new Map<string, () => void>();
  const resolveCalls: Array<{ threadId: string; loginId: string; workspaceId: string | null; viewGeneration: number }> = [];
  const authorizeSettingsCalls: Array<{ threadId: string; write: boolean }> = [];
  let cacheInvalidations = 0;

  const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const events: StockSocketEvent[] = [];
  const eventListeners = new Set<(_event: unknown, data: unknown) => void>();
  const windowObj = {
    mainFrame: frame,
    send(_channel: string, data: unknown) {
      events.push(data as StockSocketEvent);
      for (const listener of [...eventListeners]) listener(null, data);
    },
  };
  const caller = { sender: windowObj, senderFrame: frame };

  const getContext = (): PinnedAccountContext | null => {
    if (signedOut) return null;
    const pinnedLogin = loginId;
    const pinnedWorkspace = workspaceId;
    const pinnedGen = viewGeneration;
    return {
      loginId: pinnedLogin,
      workspaceId: pinnedWorkspace,
      viewGeneration: pinnedGen,
      userId: OWNER_USER_ID,
      isCurrent: (expectedWorkspace?: string | null) =>
        !signedOut &&
        loginId === pinnedLogin &&
        workspaceId === pinnedWorkspace &&
        viewGeneration === pinnedGen &&
        (expectedWorkspace === undefined || expectedWorkspace === pinnedWorkspace),
    };
  };

  const poolOptions: StockBridgePoolOptions = {
    getWindow: () => windowObj,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    getContext,
    getLease: () => lease,
    resolveBinding: async (context, threadId, signal) => {
      resolveCalls.push({
        threadId,
        loginId: context.loginId,
        workspaceId: context.workspaceId,
        viewGeneration: context.viewGeneration,
      });
      if (options?.resolveDelayMs) {
        await new Promise((done) => setTimeout(done, options.resolveDelayMs));
      }
      if (signal.aborted || !context.isCurrent(context.workspaceId)) return null;
      const binding = bindings.get(threadId);
      if (!binding || binding.workspaceId !== context.workspaceId) return null;
      return binding;
    },
    ...(options?.preview ? {
      previewFence: async () => () => {},
      providerSetup: { call: async () => ({}), subscribe: async () => () => {} },
    } : {}),
    authorizeSettings: async (_context, scope, write) => {
      authorizeSettingsCalls.push({ threadId: scope.threadId, write });
      return { workspaceRoot: tmpdir(), allowedProviders: ["codex"] };
    },
    watchBinding: async (scope, signal, revoked) => {
      revokers.set(scope.threadId, revoked);
      signal.addEventListener("abort", () => {
        if (revokers.get(scope.threadId) === revoked) revokers.delete(scope.threadId);
      }, { once: true });
    },
    onInvalidateAuthorityCache: () => {
      cacheInvalidations += 1;
    },
    send: (target, event) => target.send(DESKTOP_STOCK_EVENT, event),
    ...(options?.maxSeats !== undefined ? { maxSeats: options.maxSeats } : {}),
    ...(options?.foregroundMonitorIntervalMs !== undefined
      ? { foregroundMonitorIntervalMs: options.foregroundMonitorIntervalMs }
      : {}),
    ...(options?.backgroundMonitorIntervalMs !== undefined
      ? { backgroundMonitorIntervalMs: options.backgroundMonitorIntervalMs }
      : {}),
    ...(options?.idleMonitorIntervalMs !== undefined ? { idleMonitorIntervalMs: options.idleMonitorIntervalMs } : {}),
    ...(options?.activeWindowMs !== undefined ? { activeWindowMs: options.activeWindowMs } : {}),
    ...(options?.authorityCacheTtlMs !== undefined ? { authorityCacheTtlMs: options.authorityCacheTtlMs } : {}),
    ...(options?.now ? { now: options.now } : {}),
  };

  const pool = new StockBridgePool(poolOptions);
  t.after(() => pool.clearAll());

  const ipc = createStockPreloadApi({
    invoke: async (channel, payload) => {
      const entry = Object.entries(DESKTOP_STOCK_CHANNELS).find(([, ch]) => ch === channel);
      assert.ok(entry, `unexpected stock channel: ${channel}`);
      return pool.invoke(entry[0] as keyof typeof DESKTOP_STOCK_CHANNELS, caller, payload);
    },
    on: (channel, listener) => {
      if (channel === DESKTOP_STOCK_EVENT) eventListeners.add(listener);
    },
    removeListener: (channel, listener) => {
      if (channel === DESKTOP_STOCK_EVENT) eventListeners.delete(listener);
    },
  });

  return {
    pool,
    caller,
    windowObj,
    frame,
    ipc,
    events,
    bindings,
    revokers,
    resolveCalls,
    authorizeSettingsCalls,
    get cacheInvalidations() { return cacheInvalidations; },
    getContext,
    setWorkspace: (next: string | null) => { workspaceId = next; },
    setLogin: (next: string) => { loginId = next; },
    bumpViewGeneration: () => { viewGeneration += 1; },
    setLease: (next: StockEngineLease | null) => { lease = next; },
    signOut: () => { signedOut = true; workspaceId = null; },
    revokeSeat: (n: number) => {
      const tid = threadIdFor(n);
      bindings.delete(tid);
      revokers.get(tid)?.();
    },
  };
}

test("StockBridgePool + DesktopHost single-flight 2s authority cache collapses cloud reads across 12 concurrent local seats", { timeout: 15_000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "cs-pool-host-"));
  const stateDir = join(dir, "host-state");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const paths = resolveHostStatePaths(stateDir);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const identityPubEd25519 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url");
  const identityPrivEd25519 = privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32).toString("base64url");
  const fingerprints = deriveHostIdentityFingerprints(identityPubEd25519);
  writeHostIdentityFile(paths, {
    version: 1,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519,
    identityPrivEd25519,
    identityFingerprintSha256: fingerprints.fingerprintSha256,
    identitySasFingerprint: fingerprints.sasFingerprint,
    createdAt: DATE,
  });
  writeHostEnrollmentFile(paths, {
    version: 1,
    owner_user_id: OWNER_USER_ID,
    device_id: DEVICE_ID,
    device_generation: 1,
    label: "Test Mac",
    api_url: "https://api.commonswarm.com",
    enrolled_at: DATE,
  });

  const seatCount = 12;
  const ownerAuthToken = "owner-socket-secret-token";
  const socketPath = join(dir, "owner.sock");
  const activeBindings = new Map<number, Record<string, unknown>>();
  for (let n = 1; n <= seatCount; n++) {
    activeBindings.set(n, {
      owner_user_id: OWNER_USER_ID,
      device_id: DEVICE_ID,
      device_generation: 1,
      workspace_id: WORKSPACE_A,
      principal_id: seatIdFor(n),
      binding_id: bindingIdFor(n),
      binding_epoch: 1,
      engine_env_id: "local",
      engine_project_id: "project-a",
      engine_thread_id: threadIdFor(n),
      runtime_ceiling: "approval-required",
      can_write: true,
      allow_terminal: false,
      allow_accept_always: false,
      local_owner: true,
      provider: "codex",
    });
  }

  const brokerServer = createNetServer((socket) => {
    let buffer = "";
    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      for (;;) {
        const nl = buffer.indexOf("\n");
        if (nl < 0) break;
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (!line) continue;
        const req = JSON.parse(line) as { id: string; method: string; params?: Record<string, unknown> };
        if (req.method === "status") {
          socket.write(JSON.stringify({
            type: "response",
            id: req.id,
            ok: true,
            result: {
              owner_user_id: OWNER_USER_ID,
              device_id: DEVICE_ID,
              device_generation: 1,
              control_keys: [],
            },
          }) + "\n");
        } else if (req.method === "resolve_stock_binding") {
          const tid = req.params?.thread_id;
          let found: Record<string, unknown> | null = null;
          for (const row of activeBindings.values()) {
            if (row.engine_thread_id === tid) {
              found = row;
              break;
            }
          }
          socket.write(JSON.stringify({ type: "response", id: req.id, ok: true, result: found }) + "\n");
        } else if (req.method === "watch_stock_binding") {
          socket.write(JSON.stringify({ type: "response", id: req.id, ok: true, result: { watching: true } }) + "\n");
        } else {
          socket.write(JSON.stringify({ type: "response", id: req.id, ok: false, error: { code: "unsupported", message: "unsupported" } }) + "\n");
        }
      }
    });
  });
  await new Promise<void>((resolve) => brokerServer.listen(socketPath, resolve));
  t.after(() => brokerServer.close());

  let fakeNow = 1_700_000_000_000;
  const cloudReads: Array<{ resource: string; workspaceId?: string; payload?: Record<string, unknown> }> = [];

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
    read: async <T = Record<string, unknown>>(_pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> => {
      cloudReads.push({ resource: req.resource, workspaceId: req.workspaceId, payload: req.payload as Record<string, unknown> | undefined });
      await new Promise((done) => setTimeout(done, 15));
      if (req.resource === "members") {
        return { members: [{ user_id: OWNER_USER_ID, role: "owner", revoked_at: null }] } as T;
      }
      if (req.resource === "roster") {
        return {
          agents: Array.from({ length: seatCount }, (_, idx) => ({
            principal_id: seatIdFor(idx + 1),
            owner_user_id: OWNER_USER_ID,
            transport: "local",
            revoked_at: null,
          })),
        } as T;
      }
      if (req.resource === "my_agent_thread_bindings") {
        return {
          bindings: Array.from({ length: seatCount }, (_, idx) => {
            const n = idx + 1;
            return {
              binding_id: bindingIdFor(n),
              binding_epoch: 1,
              primary_workspace_id: WORKSPACE_A,
              principal_id: seatIdFor(n),
              owner_user_id: OWNER_USER_ID,
              device_id: DEVICE_ID,
              device_generation: 1,
              engine_env_id: "local",
              engine_project_id: "project-a",
              engine_thread_id: threadIdFor(n),
              revoked_at: null,
            };
          }),
        } as T;
      }
      return {} as T;
    },
    command: async <T = Record<string, unknown>>(_pinned: PinnedAccountContext, _req: TransportCommandRequest): Promise<T> => ({} as T),
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };

  const engine = await startTestEngine(t, seatCount);
  const statusListeners = new Set<(status: unknown) => void>();
  let currentToken = ownerAuthToken;
  const fakeEmbeddedHost = {
    stateDir,
    getEffectiveStateDir: () => stateDir,
    getStatus: () => ({
      mode: "embedded",
      state: "running",
      ownerUserId: OWNER_USER_ID,
      deviceId: DEVICE_ID,
      deviceGeneration: 1,
    }),
    getVerifiedOwnerSocketPath: () => socketPath,
    getOwnerAuthToken: () => currentToken,
    getStockEngineLease: () => engine.lease,
    acquireStockEngineLease: async () => engine.lease,
    addStatusListener: (listener: (status: unknown) => void) => {
      statusListeners.add(listener);
      return () => statusListeners.delete(listener);
    },
    stop: async () => {},
  };

  const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const windowObj = { mainFrame: frame, send: () => {} };
  const caller = { sender: windowObj, senderFrame: frame };

  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: FAKE_ANON_JWT },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (plain) => Buffer.from(`enc:${plain}`, "utf8"),
      decryptString: (buf) => buf.toString("utf8").replace(/^enc:/, ""),
    },
    dataDir: join(dir, "desktop-data"),
    getMainFrame: () => frame,
    openExternal: () => {},
    transport,
    embeddedHost: fakeEmbeddedHost as unknown as ConstructorParameters<typeof DesktopHost>[0]["embeddedHost"],
    autoStartEmbeddedHost: false,
    disableAutoUpdate: true,
    now: () => fakeNow,
  });
  t.after(() => host.destroy());

  const pinned: PinnedAccountContext = {
    loginId: "login-a",
    userId: OWNER_USER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    isCurrent: (ws?: string | null) => ws === undefined || ws === WORKSPACE_A,
  };
  host.accounts.pinContext = () => pinned;

  const pool = new StockBridgePool({
    getWindow: () => windowObj,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    getContext: () => host.accounts.pinContext(),
    resolveBinding: (context, thread, signal, opts) =>
      host.resolveStockBinding(context, thread, signal, opts?.bypassCache ? { bypassCloudCache: true } : undefined),
    getLease: () => engine.lease,
    watchBinding: (scope, signal, revoked) => host.watchStockBinding(scope, signal, revoked),
    onInvalidateAuthorityCache: () => host.invalidateStockBindingAuthorityCache(),
    send: (target, event) => target.send(DESKTOP_STOCK_EVENT, event),
    now: () => fakeNow,
  });
  t.after(() => pool.clearAll());

  // 1. Register 12 seats concurrently (seat 1 foreground, seats 2..12 background).
  // Initial admission and post-watch confirmation always bypass cached workspace membership.
  const registrations = await Promise.all(
    Array.from({ length: seatCount }, (_, idx) => {
      const n = idx + 1;
      return pool.invoke("register", caller, n === 1
        ? { seatId: seatIdFor(n), threadId: threadIdFor(n) }
        : { seatId: seatIdFor(n), threadId: threadIdFor(n), foreground: false });
    }),
  );

  for (const reg of registrations) {
    assert.equal(reg.ok, true, "every local seat registration must succeed");
  }
  assert.equal(pool.size, seatCount);
  assert.ok(
    cloudReads.length >= seatCount * 6,
    `initial admission + post-watch confirmation across ${seatCount} seats must bypass cloud cache, got ${cloudReads.length} reads`,
  );

  // 2. After initial admission TTL expires, steady-state concurrent HTTP reads across all 12 pooled seats
  // collapse into ONE single-flight batch of 3 cloud reads (members, roster, my_agent_thread_bindings).
  fakeNow += 2_500;
  cloudReads.length = 0;

  const shells = await Promise.all(
    registrations.map((reg, idx) => {
      assert.equal(reg.ok, true);
      const ref = (reg as { ok: true; data: { reference: string } }).data.reference;
      return pool.invoke("http", caller, {
        id: `shell-${idx + 1}`,
        reference: ref,
        method: "GET",
        segments: ["api", "orchestration", "shell"],
        query: [],
      });
    }),
  );
  for (const [idx, reply] of shells.entries()) {
    assert.equal(reply.ok, true);
    const body = JSON.parse((reply as { ok: true; data: { body: string } }).data.body) as { threads: Array<{ id: string }> };
    assert.deepEqual(body.threads.map((row) => row.id), [threadIdFor(idx + 1)], "each pooled seat sees only its own thread");
  }
  assert.equal(cloudReads.length, 3, `expected 3 single-flight cloud reads across 12 steady-state seats, got ${cloudReads.length}`);
  assert.deepEqual(
    cloudReads.map((read) => read.resource).sort(),
    ["members", "my_agent_thread_bindings", "roster"],
  );

  // Repeat burst within the 2s TTL triggers ZERO additional cloud reads.
  const secondBurst = await Promise.all(
    registrations.map((reg, idx) => {
      assert.equal(reg.ok, true);
      const ref = (reg as { ok: true; data: { reference: string } }).data.reference;
      return pool.invoke("http", caller, {
        id: `shell-second-${idx + 1}`,
        reference: ref,
        method: "GET",
        segments: ["api", "orchestration", "shell"],
        query: [],
      });
    }),
  );
  for (const reply of secondBurst) {
    assert.equal(reply.ok, true);
  }
  assert.equal(cloudReads.length, 3, "burst HTTP across 12 seats within 2s TTL must hit cache");

  // 3. Advancing past the 2,000ms TTL triggers ONE single-flight refresh batch across all 12 concurrent calls.
  fakeNow += 2_001;
  await Promise.all(
    Array.from({ length: seatCount }, (_, idx) =>
      host.resolveStockBinding(pinned, threadIdFor(idx + 1), new AbortController().signal),
    ),
  );
  assert.equal(cloudReads.length, 6, "post-TTL burst across 12 seats must collapse into one fresh batch of 3 reads");

  // 4. Synchronous invalidation on host status change immediately forces a fresh cloud read even within 2s.
  currentToken = "rotated-owner-token";
  for (const listener of statusListeners) listener({ state: "running" });
  await host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal);
  assert.equal(cloudReads.length, 9, "host status change must invalidate the 2s cloud authority cache synchronously");
});

test("StockBridgePool enforces 16-seat cap with LRU eviction of inactive seats while preserving foreground seat", { timeout: 15_000 }, async (t) => {
  const engine = await startTestEngine(t, 20);
  const h = createPoolHarness(t, engine.lease, { seatCount: 20 });

  const refs = new Map<number, string>();
  // Register seat 1 as foreground and seats 2..16 as background (fills pool to exact cap of 16).
  for (let n = 1; n <= STOCK_BRIDGE_POOL_MAX_SEATS; n++) {
    const res = await h.pool.invoke(
      "register",
      h.caller,
      n === 1
        ? { seatId: seatIdFor(n), threadId: threadIdFor(n) }
        : { seatId: seatIdFor(n), threadId: threadIdFor(n), foreground: false },
    );
    assert.equal(res.ok, true);
    refs.set(n, (res as { ok: true; data: { reference: string } }).data.reference);
  }
  assert.equal(h.pool.size, 16);
  assert.equal(h.pool.foregroundReference, refs.get(1));

  // Touch seat 2 via HTTP so seat 3 is the oldest inactive seat (seat 1 is foreground and protected).
  const touch2 = await h.pool.invoke("http", h.caller, {
    id: "touch-2",
    reference: refs.get(2),
    method: "GET",
    segments: ["api", "auth", "session"],
    query: [],
  });
  assert.equal(touch2.ok, true);

  // Register seat 17 -> must evict seat 3 cleanly and keep pool.size === 16.
  const reg17 = await h.pool.invoke("register", h.caller, {
    seatId: seatIdFor(17),
    threadId: threadIdFor(17),
    foreground: false,
  });
  assert.equal(reg17.ok, true);
  assert.equal(h.pool.size, 16);
  assert.equal(h.pool.hasReference(refs.get(3)!), false, "LRU inactive seat 3 must be evicted");
  assert.equal(h.pool.hasReference(refs.get(1)!), true, "foreground seat 1 must not be evicted");
  assert.equal(h.pool.hasReference(refs.get(2)!), true, "recently touched seat 2 must not be evicted");
  assert.ok(
    h.events.some((ev) => ev.kind === "reset" && ev.id === refs.get(3)),
    "evicted seat 3 must emit reset event",
  );

  // Evicted reference is refused fail-closed.
  const refusedEvicted = await h.pool.invoke("http", h.caller, {
    id: "after-evict",
    reference: refs.get(3),
    method: "GET",
    segments: ["api", "auth", "session"],
    query: [],
  });
  assert.equal(refusedEvicted.ok, false);

  // Register seat 18 -> must evict seat 4, never foreground seat 1.
  const reg18 = await h.pool.invoke("register", h.caller, {
    seatId: seatIdFor(18),
    threadId: threadIdFor(18),
    foreground: false,
  });
  assert.equal(reg18.ok, true);
  assert.equal(h.pool.size, 16);
  assert.equal(h.pool.hasReference(refs.get(4)!), false, "next LRU inactive seat 4 must be evicted");
  assert.equal(h.pool.hasReference(refs.get(1)!), true, "foreground seat 1 must remain intact");
});

test("Revoking one binding clears ONLY that seat's bridge and invalidates the authority cache immediately", { timeout: 15_000 }, async (t) => {
  const engine = await startTestEngine(t, 6);
  const h = createPoolHarness(t, engine.lease, { seatCount: 6 });

  const refs: Record<number, string> = {};
  for (const n of [1, 2, 3, 4]) {
    const res = await h.pool.invoke(
      "register",
      h.caller,
      n === 1
        ? { seatId: seatIdFor(n), threadId: threadIdFor(n) }
        : { seatId: seatIdFor(n), threadId: threadIdFor(n), foreground: false },
    );
    assert.equal(res.ok, true);
    refs[n] = (res as { ok: true; data: { reference: string } }).data.reference;
    const open = await h.pool.invoke("open", h.caller, { reference: refs[n], id: `sock-${n}`, path: "ws" });
    assert.equal(open.ok, true);
  }
  assert.equal(h.pool.size, 4);

  const invalidationsBefore = h.cacheInvalidations;
  // Revoke background seat 2.
  h.revokeSeat(2);

  assert.equal(h.cacheInvalidations, invalidationsBefore + 1, "revocation must invalidate authority cache synchronously");
  assert.equal(h.pool.size, 3, "only seat 2 must be removed from the pool");
  assert.equal(h.pool.hasReference(refs[2]!), false);
  assert.equal(h.pool.hasReference(refs[1]!), true);
  assert.equal(h.pool.hasReference(refs[3]!), true);
  assert.equal(h.pool.hasReference(refs[4]!), true);
  assert.ok(h.events.some((ev) => ev.kind === "reset" && ev.id === refs[2] && ev.reconnect === false));
  assert.equal(h.events.some((ev) => ev.kind === "reset" && ev.id === refs[1]), false);
  assert.equal(h.events.some((ev) => ev.kind === "reset" && ev.id === refs[3]), false);

  // Seat 2 is refused; seats 1, 3, 4 keep working.
  assert.equal((await h.pool.invoke("http", h.caller, {
    id: "r2", reference: refs[2], method: "GET", segments: ["api", "auth", "session"], query: [],
  })).ok, false);
  for (const n of [1, 3, 4]) {
    assert.equal((await h.pool.invoke("http", h.caller, {
      id: `ok-${n}`, reference: refs[n], method: "GET", segments: ["api", "auth", "session"], query: [],
    })).ok, true);
  }

  // Revoking foreground seat 1 aborts connectorAuthorization immediately while seats 3 and 4 survive.
  const connAuthBefore = h.pool.connectorAuthorization();
  assert.equal(connAuthBefore.signal.aborted, false);
  h.revokeSeat(1);
  assert.equal(connAuthBefore.signal.aborted, true, "foreground revocation must abort connectorAuthorization signal");
  assert.equal(h.pool.connectorAuthorization().signal.aborted, true);
  assert.equal(h.pool.size, 2);
  assert.equal(h.pool.hasReference(refs[3]!), true);
  assert.equal(h.pool.hasReference(refs[4]!), true);
});

for (const scenario of ["workspace-switch", "account-switch", "view-generation-bump", "host-restart", "lease-abort", "sign-out"] as const) {
  test(`StockBridgePool immediately clears EVERY pooled bridge and invalidates cache on ${scenario}`, { timeout: 15_000 }, async (t) => {
    const engine1 = await startTestEngine(t, 5, 1);
    const engine2 = scenario === "host-restart" ? await startTestEngine(t, 5, 2) : null;
    const h = createPoolHarness(t, engine1.lease, { seatCount: 5 });

    const refs: string[] = [];
    for (const n of [1, 2, 3]) {
      const res = await h.pool.invoke(
        "register",
        h.caller,
        n === 1
          ? { seatId: seatIdFor(n), threadId: threadIdFor(n) }
          : { seatId: seatIdFor(n), threadId: threadIdFor(n), foreground: false },
      );
      assert.equal(res.ok, true);
      refs.push((res as { ok: true; data: { reference: string } }).data.reference);
    }
    assert.equal(h.pool.size, 3);
    const invalidationsBefore = h.cacheInvalidations;

    if (scenario === "workspace-switch") {
      h.setWorkspace(WORKSPACE_B);
      h.pool.handleChange();
    } else if (scenario === "account-switch") {
      h.setLogin("login-b");
      h.pool.handleChange();
    } else if (scenario === "view-generation-bump") {
      h.bumpViewGeneration();
      h.pool.handleChange();
    } else if (scenario === "host-restart") {
      h.setLease(engine2!.lease);
      h.pool.handleChange();
    } else if (scenario === "lease-abort") {
      invalidateStockEngineLease(engine1.lease);
    } else if (scenario === "sign-out") {
      h.signOut();
      h.pool.handleChange();
    }

    assert.equal(h.pool.size, 0, `${scenario} must clear every pooled bridge`);
    assert.ok(h.cacheInvalidations > invalidationsBefore, `${scenario} must invalidate authority cache`);
    assert.equal(h.pool.connectorAuthorization().signal.aborted, true);
    for (const ref of refs) {
      assert.equal(h.pool.hasReference(ref), false);
      assert.ok(h.events.some((ev) => ev.kind === "reset" && ev.id === ref), `seat ${ref} must receive reset`);
      const reply = await h.pool.invoke("http", h.caller, {
        id: `stale-${ref}`, reference: ref, method: "GET", segments: ["api", "auth", "session"], query: [],
      });
      assert.equal(reply.ok, false, `old reference ${ref} must fail closed after ${scenario}`);
    }
  });
}

test("StockBridgePool refuses wrong-reference, cross-seat, untrusted-sender, and malformed-payload IPC calls fail-closed", { timeout: 15_000 }, async (t) => {
  const engine = await startTestEngine(t, 4);
  const h = createPoolHarness(t, engine.lease, { seatCount: 4 });

  const reg1 = await h.pool.invoke("register", h.caller, { seatId: seatIdFor(1), threadId: threadIdFor(1) });
  const reg2 = await h.pool.invoke("register", h.caller, { seatId: seatIdFor(2), threadId: threadIdFor(2), foreground: false });
  assert.equal(reg1.ok, true);
  assert.equal(reg2.ok, true);
  const ref1 = (reg1 as { ok: true; data: { reference: string } }).data.reference;
  const ref2 = (reg2 as { ok: true; data: { reference: string } }).data.reference;

  // Unknown reference refused on every routed method.
  for (const method of ["http", "cancel", "open", "send", "closeFromRenderer", "release"] as const) {
    const reply = await h.pool.invoke(method, h.caller, { reference: "nonexistent-reference", id: "x" });
    assert.equal(reply.ok, false, `${method} must refuse unknown reference`);
  }

  // Cross-seat thread access refused by seat 1's isolated StockEngineBridge.
  const crossSeat = await h.pool.invoke("http", h.caller, {
    id: "cross-seat",
    reference: ref1,
    method: "GET",
    segments: ["api", "orchestration", "threads", threadIdFor(2), "bounded"],
    query: [],
  });
  assert.equal(crossSeat.ok, false, "seat 1 reference must never read seat 2 thread");

  // Untrusted sender / origin refused before routing.
  const evilCaller = { sender: h.windowObj, senderFrame: { url: "https://evil.example/index.html" } };
  assert.equal((await h.pool.invoke("http", evilCaller, {
    id: "evil-http", reference: ref1, method: "GET", segments: ["api", "auth", "session"], query: [],
  })).ok, false);
  assert.equal((await h.pool.invoke("register", evilCaller, { seatId: seatIdFor(3), threadId: threadIdFor(3) })).ok, false);

  // Wrong sender object refused.
  const foreignSender = { sender: { mainFrame: h.frame, send: () => {} }, senderFrame: h.frame };
  assert.equal((await h.pool.invoke("http", foreignSender, {
    id: "foreign-sender", reference: ref2, method: "GET", segments: ["api", "auth", "session"], query: [],
  })).ok, false);

  // Strict register payload schema: unknown keys and non-boolean foreground refused.
  assert.equal((await h.pool.invoke("register", h.caller, {
    seatId: seatIdFor(3), threadId: threadIdFor(3), extra: true,
  })).ok, false);
  assert.equal((await h.pool.invoke("register", h.caller, {
    seatId: seatIdFor(3), threadId: threadIdFor(3), foreground: "yes",
  })).ok, false);
});

test("connectorAuthorization resolves strictly for the foreground active seat and never a background pooled seat", { timeout: 15_000 }, async (t) => {
  const engine = await startTestEngine(t, 4);
  const h = createPoolHarness(t, engine.lease, { seatCount: 4 });

  // Register 2 background seats with no foreground seat.
  const bg1 = await h.pool.invoke("register", h.caller, { seatId: seatIdFor(1), threadId: threadIdFor(1), foreground: false });
  const bg2 = await h.pool.invoke("register", h.caller, { seatId: seatIdFor(2), threadId: threadIdFor(2), foreground: false });
  assert.equal(bg1.ok, true);
  assert.equal(bg2.ok, true);
  assert.equal(h.pool.size, 2);

  // Must fail closed with only background seats pooled.
  const authNoFg = h.pool.connectorAuthorization();
  assert.equal(authNoFg.signal.aborted, true);
  await assert.rejects(() => authNoFg.verify(h.getContext()!, false));

  // Promote seat 2 to foreground -> keeps same reference and admits connectorAuthorization for seat 2 only.
  const bg2Ref = (bg2 as { ok: true; data: { reference: string } }).data.reference;
  const fg2 = await h.pool.invoke("register", h.caller, { seatId: seatIdFor(2), threadId: threadIdFor(2) });
  assert.equal(fg2.ok, true);
  assert.equal((fg2 as { ok: true; data: { reference: string } }).data.reference, bg2Ref, "promoting pooled seat preserves its bridge registration");
  assert.equal(h.pool.foregroundReference, bg2Ref);

  const authFg2 = h.pool.connectorAuthorization();
  assert.equal(authFg2.signal.aborted, false);
  await authFg2.verify(h.getContext()!, true);
  assert.equal(h.authorizeSettingsCalls.at(-1)?.threadId, threadIdFor(2));

  // Promote seat 3 to foreground -> seat 2 remains pooled in background, connectorAuthorization moves to seat 3.
  const fg3 = await h.pool.invoke("register", h.caller, { seatId: seatIdFor(3), threadId: threadIdFor(3) });
  assert.equal(fg3.ok, true);
  const fg3Ref = (fg3 as { ok: true; data: { reference: string } }).data.reference;
  assert.equal(h.pool.size, 3);
  assert.equal(h.pool.hasReference(bg2Ref), true, "previous foreground seat stays pooled in background");
  assert.equal(h.pool.foregroundReference, fg3Ref);

  const authFg3 = h.pool.connectorAuthorization();
  assert.equal(authFg3.signal.aborted, false);
  await authFg3.verify(h.getContext()!, false);
  assert.equal(h.authorizeSettingsCalls.at(-1)?.threadId, threadIdFor(3));

  // Release foreground seat 3 -> connectorAuthorization fails closed (never falls back to background seat 1 or 2).
  assert.equal((await h.pool.invoke("release", h.caller, { reference: fg3Ref })).ok, true);
  assert.equal(h.pool.size, 2);
  assert.equal(h.pool.foregroundReference, null);
  const authAfterRelease = h.pool.connectorAuthorization();
  assert.equal(authAfterRelease.signal.aborted, true);
  await assert.rejects(() => authAfterRelease.verify(h.getContext()!, false));
});

test("Foreground seat monitors at fast interval while background pooled seats monitor at slow interval", { timeout: 10_000 }, async (t) => {
  const engine = await startTestEngine(t, 2);
  const h = createPoolHarness(t, engine.lease, {
    seatCount: 2,
    foregroundMonitorIntervalMs: 60,
    backgroundMonitorIntervalMs: 800,
    authorityCacheTtlMs: 0,
  });

  assert.equal((await h.pool.invoke("register", h.caller, { seatId: seatIdFor(1), threadId: threadIdFor(1) })).ok, true);
  assert.equal((await h.pool.invoke("register", h.caller, { seatId: seatIdFor(2), threadId: threadIdFor(2), foreground: false })).ok, true);

  const callsAfterRegister1 = h.resolveCalls.filter((c) => c.threadId === threadIdFor(1)).length;
  const callsAfterRegister2 = h.resolveCalls.filter((c) => c.threadId === threadIdFor(2)).length;

  await new Promise((done) => setTimeout(done, 260));

  const ticks1 = h.resolveCalls.filter((c) => c.threadId === threadIdFor(1)).length - callsAfterRegister1;
  const ticks2 = h.resolveCalls.filter((c) => c.threadId === threadIdFor(2)).length - callsAfterRegister2;
  assert.ok(ticks1 >= 2, `expected foreground seat to tick at least twice in 260ms, got ${ticks1}`);
  assert.equal(ticks2, 0, `expected background seat not to tick before 800ms, got ${ticks2}`);
});

test("An idle seat stops re-reading cloud authority on the fast interval, and its next request brings the fast interval back", { timeout: 10_000 }, async (t) => {
  const engine = await startTestEngine(t, 1);
  const h = createPoolHarness(t, engine.lease, {
    seatCount: 1,
    foregroundMonitorIntervalMs: 50,
    idleMonitorIntervalMs: 5_000,
    activeWindowMs: 250,
    authorityCacheTtlMs: 0,
  });
  const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
  const reads = () => h.resolveCalls.filter((c) => c.threadId === threadIdFor(1)).length;

  const registered = await h.pool.invoke("register", h.caller, { seatId: seatIdFor(1), threadId: threadIdFor(1) });
  assert.equal(registered.ok, true);
  const reference = (registered as { ok: true; data: { reference: string } }).data.reference;

  // Active: just registered, so the monitor re-reads on the fast interval.
  const atStart = reads();
  await sleep(200);
  assert.ok(reads() - atStart >= 2, `expected fast re-reads while active, got ${reads() - atStart}`);

  // Idle: past the active window, no request and no engine reply, so no re-read for the idle interval.
  await sleep(250);
  const idleStart = reads();
  await sleep(500);
  assert.equal(reads() - idleStart, 0, "an idle seat must not re-read on the fast interval");

  // The next request re-authorizes on its own, and the monitor is back on the fast interval at once.
  const request = await h.pool.invoke("http", h.caller, {
    id: "wake-1",
    reference,
    method: "GET",
    segments: ["api", "auth", "session"],
    query: [],
  });
  assert.equal(request.ok, true);
  const afterRequest = reads();
  await sleep(200);
  assert.ok(reads() - afterRequest >= 2, `expected fast re-reads after a request, got ${reads() - afterRequest}`);
});

test("An RPC frame from the renderer and a reply from the engine each wake an idle seat; pings do not", { timeout: 10_000 }, async (t) => {
  const engine = await startTestEngine(t, 1);
  const h = createPoolHarness(t, engine.lease, {
    seatCount: 1,
    foregroundMonitorIntervalMs: 50,
    idleMonitorIntervalMs: 5_000,
    activeWindowMs: 150,
    authorityCacheTtlMs: 0,
  });
  const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
  const reads = () => h.resolveCalls.filter((c) => c.threadId === threadIdFor(1)).length;
  const registered = await h.pool.invoke("register", h.caller, { seatId: seatIdFor(1), threadId: threadIdFor(1) });
  assert.equal(registered.ok, true);
  const reference = (registered as { ok: true; data: { reference: string } }).data.reference;
  assert.equal((await h.pool.invoke("open", h.caller, { reference, id: "sock-1", path: "ws" })).ok, true);
  for (let n = 0; n < 50 && !h.events.some((event) => event.kind === "open"); n++) await sleep(10);
  assert.ok(h.events.some((event) => event.kind === "open"));
  assert.equal(engine.sockets.size, 1);
  const engineSocket = [...engine.sockets][0]!;
  // Each wake is one authorize of its own plus the fast monitor; asleep it is that one authorize at most.
  const wakes = async (wake: () => Promise<void>) => {
    await sleep(300);
    const quiet = reads();
    await sleep(200);
    assert.equal(reads(), quiet, "idle before the wake");
    await wake();
    const start = reads();
    await sleep(250);
    return reads() - start;
  };

  const ping = await wakes(async () => {
    assert.equal((await h.pool.invoke("send", h.caller, { reference, id: "sock-1", frame: '{"_tag":"Ping"}' })).ok, true);
  });
  assert.ok(ping <= 1, `a ping must not wake the monitor, got ${ping} re-reads`);

  const request = await wakes(async () => {
    await h.pool.invoke("send", h.caller, {
      reference, id: "sock-1",
      // The test engine answers only known threads, so no reply comes back to wake the seat instead.
      frame: JSON.stringify({ _tag: "Request", id: "1", tag: "orchestration.getThreadProjection", payload: { threadId: threadIdFor(9) }, headers: [] }),
    });
  });
  assert.ok(request >= 3, `a renderer RPC frame must wake the monitor, got ${request} re-reads`);

  const reply = await wakes(async () => {
    engineSocket.send(JSON.stringify({ _tag: "Chunk", requestId: "999", values: [] }));
  });
  assert.ok(reply >= 3, `an engine reply must wake the monitor, got ${reply} re-reads`);
});

test("A clock that steps back keeps a just-active seat on the fast interval", { timeout: 10_000 }, async (t) => {
  const engine = await startTestEngine(t, 1);
  let clock = Date.now();
  const h = createPoolHarness(t, engine.lease, {
    seatCount: 1,
    foregroundMonitorIntervalMs: 50,
    idleMonitorIntervalMs: 5_000,
    activeWindowMs: 10_000,
    authorityCacheTtlMs: 0,
    now: () => clock,
  });
  assert.equal((await h.pool.invoke("register", h.caller, { seatId: seatIdFor(1), threadId: threadIdFor(1) })).ok, true);
  clock -= 60_000;
  const start = h.resolveCalls.length;
  await new Promise((done) => setTimeout(done, 300));
  assert.ok(h.resolveCalls.length - start >= 3, `expected fast re-reads after the clock stepped back, got ${h.resolveCalls.length - start}`);
});

test("A revocation pushed to an idle seat still clears it at once", { timeout: 10_000 }, async (t) => {
  const engine = await startTestEngine(t, 1);
  const h = createPoolHarness(t, engine.lease, {
    seatCount: 1,
    foregroundMonitorIntervalMs: 50,
    idleMonitorIntervalMs: 5_000,
    activeWindowMs: 100,
    authorityCacheTtlMs: 0,
  });
  const registered = await h.pool.invoke("register", h.caller, { seatId: seatIdFor(1), threadId: threadIdFor(1) });
  assert.equal(registered.ok, true);
  const reference = (registered as { ok: true; data: { reference: string } }).data.reference;
  await new Promise((done) => setTimeout(done, 300));
  h.revokeSeat(1);
  assert.ok(h.events.some((event) => event.kind === "reset" && event.id === reference), "the idle seat is reset on a pushed revocation");
  const refused = await h.pool.invoke("http", h.caller, {
    id: "after-revoke", reference, method: "GET", segments: ["api", "auth", "session"], query: [],
  });
  assert.equal(refused.ok, false);
});

test("Web stock-ipc multi-registration multiplexes HTTP, WebSockets, and targeted reset events across pooled local seats", { timeout: 15_000 }, async (t) => {
  const engine = await startTestEngine(t, 4);
  const h = createPoolHarness(t, engine.lease, { seatCount: 4 });

  const renderer = {
    location: { protocol: "app:", host: "commonswarm" },
    commonswarmStock: h.ipc,
    setInterval,
    clearInterval,
  };
  Object.defineProperty(globalThis, "window", { value: renderer, configurable: true });
  t.after(() => {
    releaseAllLocalStockSeats();
    Reflect.deleteProperty(globalThis, "window");
  });

  // Register seat 1 as foreground and seats 2 & 3 as background pooled seats.
  assert.equal(await selectStockSeat(seatIdFor(1), threadIdFor(1)), true);
  await syncLocalStockSeats([
    { seatId: seatIdFor(1), threadId: threadIdFor(1), label: "Agent 1" },
    { seatId: seatIdFor(2), threadId: threadIdFor(2), label: "Agent 2" },
    { seatId: seatIdFor(3), threadId: threadIdFor(3), label: "Agent 3" },
  ]);

  const locals = readLocalStockEnvironments();
  assert.equal(locals.length, 3);
  const env1 = locals.find((e) => e.seatId === seatIdFor(1))!;
  const env2 = locals.find((e) => e.seatId === seatIdFor(2))!;
  const env3 = locals.find((e) => e.seatId === seatIdFor(3))!;
  assert.equal(env1.foreground, true);
  assert.equal(env2.foreground, false);
  assert.equal(env3.foreground, false);
  assert.equal(readStockEnvironment(), env1.environmentId);

  // Foreground HTTP works on app://commonswarm, background seats work on https://<envId>.stock.invalid.
  const res1 = await stockFetch(`${DESKTOP_APP_ORIGIN}/api/orchestration/shell`, {
    headers: { Authorization: `Bearer ${readStockMarker()}` },
  });
  assert.deepEqual((await res1.json()).threads.map((row: { id: string }) => row.id), [threadIdFor(1)]);

  const res2 = await stockFetch(`${env2.httpOrigin}/api/orchestration/shell`, {
    headers: { Authorization: `Bearer ${env2.marker}` },
  });
  assert.deepEqual((await res2.json()).threads.map((row: { id: string }) => row.id), [threadIdFor(2)]);

  const res3 = await stockFetch(`${env3.httpOrigin}/api/orchestration/shell`, {
    headers: { Authorization: `Bearer ${env3.marker}` },
  });
  assert.deepEqual((await res3.json()).threads.map((row: { id: string }) => row.id), [threadIdFor(3)]);

  // Cross-seat bearer marker must be refused fail-closed.
  await assert.rejects(
    stockFetch(`${env2.httpOrigin}/api/orchestration/shell`, {
      headers: { Authorization: `Bearer ${env3.marker}` },
    }),
    /unavailable/,
  );

  // Open WebSockets on all 3 seats simultaneously and verify strict event multiplexing.
  const sock1 = stockSocket(readStockSocketUrl(env1.environmentId));
  const sock2 = stockSocket(env2.socketUrl);
  const sock3 = stockSocket(env3.socketUrl);
  const waitOpen = (sock: ReturnType<typeof stockSocket>) => {
    const done = deferred();
    sock.addEventListener("open", () => done.resolve(), { once: true });
    return done.promise;
  };
  await Promise.all([waitOpen(sock1), waitOpen(sock2), waitOpen(sock3)]);

  const sendProjection = (sock: ReturnType<typeof stockSocket>, id: string, threadId: string) => {
    const reply = deferred<string>();
    sock.addEventListener("message", (ev) => reply.resolve(String((ev as MessageEvent).data)), { once: true });
    sock.send(JSON.stringify({ _tag: "Request", id, tag: "orchestration.getThreadProjection", payload: { threadId } }));
    return reply.promise.then((raw) => JSON.parse(raw) as { exit: { value: { thread: { id: string } } } });
  };

  const [wire1, wire2, wire3] = await Promise.all([
    sendProjection(sock1, "1", threadIdFor(1)),
    sendProjection(sock2, "1", threadIdFor(2)),
    sendProjection(sock3, "1", threadIdFor(3)),
  ]);
  assert.equal(wire1.exit.value.thread.id, threadIdFor(1));
  assert.equal(wire2.exit.value.thread.id, threadIdFor(2));
  assert.equal(wire3.exit.value.thread.id, threadIdFor(3));

  // Revoke seat 2 -> ONLY sock2 closes and env2 is dropped; sock1 and sock3 stay open.
  h.revokeSeat(2);
  assert.equal(sock2.readyState, 3, "revoked seat 2 socket must close immediately");
  assert.equal(sock1.readyState, 1, "seat 1 socket must stay open");
  assert.equal(sock3.readyState, 1, "seat 3 socket must stay open");
  assert.deepEqual(
    readLocalStockEnvironments().map((entry) => entry.seatId).sort(),
    [seatIdFor(1), seatIdFor(3)].sort(),
  );

  // Promoting seat 3 to foreground via selectStockSeat works while seat 1 stays pooled.
  assert.equal(await selectStockSeat(seatIdFor(3), threadIdFor(3)), true);
  assert.equal(readStockEnvironment(), env3.environmentId);
  assert.equal(h.pool.foregroundReference, env3.reference);
  assert.equal(readLocalStockEnvironments().length, 2);

  // Adding a seat via registerLocalStockSeat(foreground: false) does not clobber foreground seat 3.
  const added4 = await registerLocalStockSeat(seatIdFor(4), threadIdFor(4), { foreground: false, label: "Agent 4" });
  assert.ok(added4);
  assert.equal(readStockEnvironment(), env3.environmentId);
  assert.equal(h.pool.foregroundReference, env3.reference);

  // Global reset ("*") clears every local registration and closes every socket.
  h.windowObj.send(DESKTOP_STOCK_EVENT, { id: "*", kind: "reset", reconnect: false });
  assert.equal(sock1.readyState, 3);
  assert.equal(sock3.readyState, 3);
  assert.equal(readLocalStockEnvironments().length, 0);
  assert.equal(readStockEnvironment(), undefined);
});

test("StockBridgePool admits { scope: 'host' } live without caching and keeps connectorAuthorization aborted", { timeout: 15_000 }, async (t) => {
  const { lease } = await startTestEngine(t);
  let hostResolveCount = 0;
  let hostBindingAlive = true;
  let clock = Date.now();
  const frame = { url: `${DESKTOP_APP_ORIGIN}/settings/providers` };
  const windowObj = {
    mainFrame: frame,
    send: (_channel: string, _event: StockSocketEvent) => {},
  };
  const caller = { sender: windowObj, senderFrame: frame };
  const hostScope: StockBinding = {
    kind: "host",
    ownerId: OWNER_USER_ID,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    workspaceId: WORKSPACE_A,
    seatId: "",
    bindingId: "",
    epoch: 0,
    engineId: "local",
    projectId: "",
    threadId: "",
    role: "owner",
    runtimeCeiling: "full-access",
    canWrite: true,
    allowTerminal: false,
    allowAcceptAlways: false,
    localOwner: true,
    keyId: "local-key",
    allowedProviders: ["codex"],
  };
  const seatScope: StockBinding = {
    ownerId: OWNER_USER_ID,
    workspaceId: WORKSPACE_A,
    seatId: seatIdFor(1),
    projectId: "project-a",
    threadId: threadIdFor(1),
    engineId: "local",
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    bindingId: bindingIdFor(1),
    epoch: 1,
    role: "owner",
    canWrite: true,
    localOwner: true,
    runtimeCeiling: "approval-required",
    provider: "codex",
    keyId: "local-key",
  };
  const pool = new StockBridgePool({
    getWindow: () => windowObj,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    getContext: () => ({
      loginId: "login-a",
      workspaceId: WORKSPACE_A,
      viewGeneration: 1,
      userId: OWNER_USER_ID,
      isCurrent: () => true,
    }),
    getLease: () => lease,
    resolveBinding: async (_ctx, threadId) => (threadId === seatScope.threadId ? seatScope : null),
    resolveHostBinding: async () => {
      hostResolveCount += 1;
      return hostBindingAlive ? hostScope : null;
    },
    authorizeSettings: async () => ({ allowedProviders: ["codex"], projectSettingsAllowed: false }),
    send: (target, event) => target.send(DESKTOP_STOCK_EVENT, event),
    now: () => clock,
  });
  t.after(() => pool.clearAll());

  const hostReg = await pool.invoke("register", caller, { scope: "host" });
  assert.equal(hostReg.ok, true, "host-scoped registration must succeed inside StockBridgePool");
  if (!hostReg.ok) return;
  assert.equal(pool.foregroundReference, hostReg.data.reference);
  assert.equal(
    pool.connectorAuthorization().signal.aborted,
    true,
    "host-scoped foreground registration must never expose connectorAuthorization",
  );
  const callsAfterReg = hostResolveCount;
  // HTTP shell read resolves host binding live (never served from seat authority cache).
  const httpRes = await pool.invoke("http", caller, {
    id: "h-shell",
    reference: hostReg.data.reference,
    method: "GET",
    segments: ["api", "orchestration", "shell"],
    query: [],
  });
  assert.equal(httpRes.ok, true);
  assert.ok(hostResolveCount > callsAfterReg, "host-scoped reads must resolve live without TTL caching");

  // Revoking host binding fails the very next call immediately even with clock unchanged.
  hostBindingAlive = false;
  const revokedRes = await pool.invoke("http", caller, {
    id: "h-shell-2",
    reference: hostReg.data.reference,
    method: "GET",
    segments: ["api", "orchestration", "shell"],
    query: [],
  });
  assert.equal(revokedRes.ok, false);
  assert.equal(pool.hasReference(hostReg.data.reference), false);

  // Seat registration remains unaffected and admits connectorAuthorization cleanly.
  const seatReg = await pool.invoke("register", caller, { seatId: seatScope.seatId, threadId: seatScope.threadId });
  assert.equal(seatReg.ok, true);
  assert.equal(pool.connectorAuthorization().signal.aborted, false);
});

test("StockBridgePool bypasses authority cache on mutating RPCs and fails closed immediately upon revocation inside 2s TTL", { timeout: 15_000 }, async (t) => {
  const { lease } = await startTestEngine(t);
  let clock = Date.now();
  let seatAlive = true;
  let resolveCount = 0;
  let bypassCount = 0;
  let dispatched = 0;
  const events: StockSocketEvent[] = [];
  const frame = { url: `${DESKTOP_APP_ORIGIN}/company/agents` };
  const windowObj = {
    mainFrame: frame,
    send: (_channel: string, event: StockSocketEvent) => events.push(event),
  };
  const caller = { sender: windowObj, senderFrame: frame };
  const seatScope: StockBinding = {
    ownerId: OWNER_USER_ID,
    workspaceId: WORKSPACE_A,
    seatId: seatIdFor(1),
    projectId: "project-a",
    threadId: threadIdFor(1),
    engineId: "local",
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    bindingId: bindingIdFor(1),
    epoch: 1,
    role: "owner",
    canWrite: true,
    localOwner: true,
    runtimeCeiling: "approval-required",
    provider: "codex",
    keyId: "local-key",
  };

  const pool = new StockBridgePool({
    getWindow: () => windowObj,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    getContext: () => ({
      loginId: "login-a",
      workspaceId: WORKSPACE_A,
      viewGeneration: 1,
      userId: OWNER_USER_ID,
      isCurrent: () => true,
    }),
    getLease: () => lease,
    resolveBinding: async (_ctx, threadId, _signal, opts) => {
      resolveCount += 1;
      if (opts?.bypassCache) bypassCount += 1;
      if (!seatAlive || threadId !== seatScope.threadId) return null;
      return seatScope;
    },
    dispatchCommand: async () => {
      dispatched += 1;
      return { sequence: 1 };
    },
    send: (target, event) => target.send(DESKTOP_STOCK_EVENT, event),
    now: () => clock,
    authorityCacheTtlMs: 2_000,
    foregroundMonitorIntervalMs: 5_000,
  });
  t.after(() => pool.clearAll());

  const reg = await pool.invoke("register", caller, { seatId: seatScope.seatId, threadId: seatScope.threadId });
  assert.equal(reg.ok, true);
  if (!reg.ok) return;
  const openRes = await pool.invoke("open", caller, { id: "sock-1", reference: reg.data.reference, path: "ws" });
  assert.equal(openRes.ok, true);

  // Read-only HTTP inside TTL reuses cached authority (zero new resolve calls).
  const countBeforeRead = resolveCount;
  const readRes = await pool.invoke("http", caller, {
    id: "read-1",
    reference: reg.data.reference,
    method: "GET",
    segments: ["api", "orchestration", "shell"],
    query: [],
  });
  assert.equal(readRes.ok, true);
  assert.equal(resolveCount, countBeforeRead, "read-only HTTP within 2s TTL must hit authority cache");

  // Revoke seat silently (without firing watchBinding) while STILL inside the 2s TTL window.
  clock += 100;
  seatAlive = false;
  const bypassBeforeWrite = bypassCount;
  const writeRes = await pool.invoke("send", caller, {
    id: "sock-1",
    reference: reg.data.reference,
    frame: JSON.stringify({
      _tag: "Request",
      id: "1",
      tag: "orchestration.dispatchCommand",
      payload: {
        type: "thread.pin",
        commandId: "cmd-pin-1",
        threadId: seatScope.threadId,
        createdAt: new Date(clock).toISOString(),
      },
    }),
  });
  assert.equal(writeRes.ok, false, "mutating RPC must bypass 2s authority cache and reject revoked seat");
  assert.ok(bypassCount > bypassBeforeWrite, "mutating RPC must pass bypassCache=true");
  assert.equal(dispatched, 0, "revoked seat write must never reach dispatchCommand");
});

test("setStockContextScopeKey releases all pooled local seats and host fallback synchronously and discards delayed replies", { timeout: 15_000 }, async (t) => {
  const { lease } = await startTestEngine(t);
  const h = createPoolHarness(t, lease, {
    foregroundMonitorIntervalMs: 5_000,
    backgroundMonitorIntervalMs: 5_000,
  });
  const baseIpc = h.ipc;
  let holdNextRegister = false;
  let releaseDelayedRegister: (() => void) | null = null;
  const releasedRefs: string[] = [];
  const closedSocks: string[] = [];
  const wrappedIpc = {
    ...baseIpc,
    register: async (input: { seatId: string; threadId: string; foreground?: boolean } | { scope: "host" }) => {
      if (holdNextRegister) {
        holdNextRegister = false;
        await new Promise<void>((resolve) => {
          releaseDelayedRegister = resolve;
        });
      }
      return baseIpc.register(input);
    },
    release: async (input: { reference: string }) => {
      releasedRefs.push(input.reference);
      return baseIpc.release(input);
    },
    close: async (input: { id: string; reference: string }) => {
      closedSocks.push(input.id);
      return baseIpc.close(input);
    },
  };
  const listeners = new Map<string, Set<() => void>>();
  const renderer = {
    location: { protocol: "app:", host: "commonswarm", pathname: "/company/agents", hash: "" },
    history: {
      pushState: (_s: unknown, _t: string, url?: string | URL | null) => {
        if (typeof url === "string") renderer.location.pathname = url;
      },
      replaceState: (_s: unknown, _t: string, url?: string | URL | null) => {
        if (typeof url === "string") renderer.location.pathname = url;
      },
    },
    addEventListener: (type: string, fn: () => void) => {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type)!.add(fn);
    },
    removeEventListener: (type: string, fn: () => void) => listeners.get(type)?.delete(fn),
    setInterval: globalThis.setInterval.bind(globalThis),
    clearInterval: globalThis.clearInterval.bind(globalThis),
    commonswarmStock: wrappedIpc,
  };
  Object.defineProperty(globalThis, "window", { value: renderer, configurable: true });
  t.after(() => {
    setStockContextScopeKey("");
    releaseAllLocalStockSeats();
    Reflect.deleteProperty(globalThis, "window");
  });

  setStockContextScopeKey("loginA:wsA:1");
  assert.equal(await selectStockSeat(seatIdFor(1), threadIdFor(1)), true);
  await syncLocalStockSeats([
    { seatId: seatIdFor(1), threadId: threadIdFor(1), label: "Agent 1" },
    { seatId: seatIdFor(2), threadId: threadIdFor(2), label: "Agent 2" },
  ]);
  const localsA = readLocalStockEnvironments();
  assert.equal(localsA.length, 2);
  assert.equal(readStockEnvironmentKind(), "seat");
  const sock1 = stockSocket(readStockSocketUrl(localsA.find((e) => e.foreground)!.environmentId));
  const sock2 = stockSocket(localsA.find((e) => !e.foreground)!.socketUrl);
  await Promise.all([
    new Promise<void>((r) => sock1.addEventListener("open", () => r(), { once: true })),
    new Promise<void>((r) => sock2.addEventListener("open", () => r(), { once: true })),
  ]);

  // Queue a delayed register for seat 3 under scope A, then switch scope to B synchronously.
  holdNextRegister = true;
  const delayedSeat3 = registerLocalStockSeat(seatIdFor(3), threadIdFor(3), { foreground: false });
  setStockContextScopeKey("loginB:wsB:2");

  // Scope switch MUST immediately clear all pooled seats and close every socket.
  assert.equal(readLocalStockEnvironments().length, 0);
  assert.equal(readStockEnvironment(), undefined);
  assert.equal(sock1.readyState, 3);
  assert.equal(sock2.readyState, 3);
  assert.ok(closedSocks.length >= 2, "scope switch must send bridge.close for every open pooled socket");

  // Releasing delayed seat 3 registration from scope A must NOT expose it in scope B and must release it.
  const releasedBefore = releasedRefs.length;
  releaseDelayedRegister!();
  assert.equal(await delayedSeat3, null);
  assert.equal(readLocalStockEnvironments().length, 0);
  assert.ok(releasedRefs.length > releasedBefore, "stale delayed register reply must be released immediately");

  // Explicit selectStockHost with empty scope fails closed.
  setStockContextScopeKey("");
  assert.equal(await selectStockHost(""), false);
});

test("overlapping foreground promotions A then B keep B as foreground and connector authority", { timeout: 15_000 }, async (t) => {
  const { lease } = await startTestEngine(t);
  const seatA = {
    ownerId: OWNER_USER_ID,
    workspaceId: WORKSPACE_A,
    seatId: seatIdFor(1),
    projectId: "project-a",
    threadId: threadIdFor(1),
    engineId: "local",
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    bindingId: bindingIdFor(1),
    epoch: 1,
    role: "owner" as const,
    canWrite: true,
    localOwner: true,
    runtimeCeiling: "approval-required" as const,
    provider: "codex",
    keyId: "local-key",
  };
  const seatB = {
    ...seatA,
    seatId: seatIdFor(2),
    threadId: threadIdFor(2),
    bindingId: bindingIdFor(2),
  };
  const holdA = deferred<void>();
  const aStarted = deferred<void>();
  let holdFirstA = true;
  const authorizedThreads: string[] = [];
  const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const windowObj = { mainFrame: frame, send: () => {} };
  const caller = { sender: windowObj, senderFrame: frame };
  const ctx: PinnedAccountContext = {
    loginId: "login-a",
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    userId: OWNER_USER_ID,
    isCurrent: () => true,
  };
  const pool = new StockBridgePool({
    getWindow: () => windowObj,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    getContext: () => ctx,
    getLease: () => lease,
    resolveBinding: async (_c, threadId) => {
      if (threadId === seatA.threadId) {
        if (holdFirstA) {
          holdFirstA = false;
          aStarted.resolve();
          await holdA.promise;
        }
        return seatA;
      }
      if (threadId === seatB.threadId) return seatB;
      return null;
    },
    authorizeSettings: async (_c, scope) => {
      authorizedThreads.push(scope.threadId);
      return { workspaceRoot: tmpdir(), allowedProviders: ["codex"] };
    },
    send: (target, event) => target.send(DESKTOP_STOCK_EVENT, event),
  });
  t.after(() => pool.clearAll());

  // Start foreground promotion A (stalled), then start and finish foreground promotion B.
  const regAPromise = pool.invoke("register", caller, { seatId: seatA.seatId, threadId: seatA.threadId, foreground: true });
  await aStarted.promise;
  const regB = await pool.invoke("register", caller, { seatId: seatB.seatId, threadId: seatB.threadId, foreground: true });
  assert.equal(regB.ok, true);
  if (!regB.ok) return;
  assert.equal(pool.foregroundReference, regB.data.reference);

  // Now allow earlier promotion A to complete -> B MUST stay foreground and own connectorAuthorization.
  holdA.resolve();
  const regA = await regAPromise;
  assert.equal(regA.ok, true);
  if (!regA.ok) return;
  assert.equal(pool.hasReference(regA.data.reference), true, "A remains pooled in background");
  assert.equal(pool.foregroundReference, regB.data.reference, "late promotion A must never steal foreground from B");

  const grant = pool.connectorAuthorization();
  assert.equal(grant.signal.aborted, false);
  await grant.verify(ctx, false);
  assert.deepEqual(authorizedThreads, [seatB.threadId], "connectorAuthorization must resolve to B, never A");
});

test("demoting foreground seat A to background immediately aborts its connectorAuthorization grant and pending verify", { timeout: 15_000 }, async (t) => {
  const { lease } = await startTestEngine(t);
  const seatA: StockBinding = {
    ownerId: OWNER_USER_ID,
    workspaceId: WORKSPACE_A,
    seatId: seatIdFor(1),
    projectId: "project-a",
    threadId: threadIdFor(1),
    engineId: "local",
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    bindingId: bindingIdFor(1),
    epoch: 1,
    role: "owner",
    canWrite: true,
    localOwner: true,
    runtimeCeiling: "approval-required",
    provider: "codex",
    keyId: "local-key",
  };
  const seatB: StockBinding = {
    ...seatA,
    seatId: seatIdFor(2),
    threadId: threadIdFor(2),
    bindingId: bindingIdFor(2),
  };
  const hostScope: StockBinding = {
    kind: "host",
    ownerId: OWNER_USER_ID,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    workspaceId: WORKSPACE_A,
    seatId: "",
    bindingId: "",
    epoch: 0,
    engineId: "local",
    projectId: "",
    threadId: "",
    role: "owner",
    runtimeCeiling: "full-access",
    canWrite: true,
    allowTerminal: false,
    allowAcceptAlways: false,
    localOwner: true,
    keyId: "local-key",
    allowedProviders: ["codex"],
  };
  let delaySettings: ReturnType<typeof deferred<void>> | null = null;
  let settingsEntered: ReturnType<typeof deferred<void>> | null = null;
  const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const windowObj = { mainFrame: frame, send: () => {} };
  const caller = { sender: windowObj, senderFrame: frame };
  const ctx: PinnedAccountContext = {
    loginId: "login-a",
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    userId: OWNER_USER_ID,
    isCurrent: () => true,
  };
  const pool = new StockBridgePool({
    getWindow: () => windowObj,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    getContext: () => ctx,
    getLease: () => lease,
    resolveBinding: async (_c, threadId) =>
      threadId === seatA.threadId ? seatA : threadId === seatB.threadId ? seatB : null,
    resolveHostBinding: async () => hostScope,
    authorizeSettings: async () => {
      if (delaySettings) {
        settingsEntered?.resolve();
        await delaySettings.promise;
      }
      return { workspaceRoot: tmpdir(), allowedProviders: ["codex"] };
    },
    send: (target, event) => target.send(DESKTOP_STOCK_EVENT, event),
  });
  t.after(() => pool.clearAll());

  const regA = await pool.invoke("register", caller, { seatId: seatA.seatId, threadId: seatA.threadId, foreground: true });
  assert.equal(regA.ok, true);
  if (!regA.ok) return;

  // Mint connector grant while A is foreground and start a pending verify().
  const grantA = pool.connectorAuthorization();
  assert.equal(grantA.signal.aborted, false);
  delaySettings = deferred<void>();
  settingsEntered = deferred<void>();
  const pendingVerifyA = grantA.verify(ctx, true);
  await settingsEntered.promise;

  // Promote B to foreground -> A stays admitted in background, but grantA immediately aborts and rejects verify.
  const regB = await pool.invoke("register", caller, { seatId: seatB.seatId, threadId: seatB.threadId, foreground: true });
  assert.equal(regB.ok, true);
  assert.equal(pool.hasReference(regA.data.reference), true, "A remains admitted in background");
  assert.equal(grantA.signal.aborted, true, "demoting A must immediately abort grantA.signal");
  await assert.rejects(pendingVerifyA, /unavailable/, "pending verify on demoted A must reject immediately");
  delaySettings.resolve();
  delaySettings = null;
  await assert.rejects(grantA.verify(ctx, false), /unavailable/, "future verify on demoted A must reject");

  // Mint connector grant while B is foreground -> switching to host scope immediately aborts grantB too.
  const grantB = pool.connectorAuthorization();
  assert.equal(grantB.signal.aborted, false);
  const regHost = await pool.invoke("register", caller, { scope: "host" });
  assert.equal(regHost.ok, true);
  assert.equal(regB.ok && pool.hasReference(regB.data.reference), true, "B remains admitted in background");
  assert.equal(grantB.signal.aborted, true, "host scope takeover must immediately abort grantB.signal");
  await assert.rejects(grantB.verify(ctx, false), /unavailable/, "verify on demoted B after host takeover must reject");
});

test("StockBridgePool returns null on mid-flight cache invalidation and never renews an existing Desktop cloud snapshot TTL", { timeout: 15_000 }, async (t) => {
  // Part 1: Mid-flight invalidation during single-flight read cache returns null even if resolver ignores abort.
  {
    const { lease } = await startTestEngine(t);
    let clock = 100_000;
    const seatA: StockBinding = {
      ownerId: OWNER_USER_ID,
      workspaceId: WORKSPACE_A,
      seatId: seatIdFor(1),
      projectId: "project-a",
      threadId: threadIdFor(1),
      engineId: "local",
      deviceId: DEVICE_ID,
      deviceGeneration: 1,
      bindingId: bindingIdFor(1),
      epoch: 1,
      role: "owner",
      canWrite: true,
      localOwner: true,
      runtimeCeiling: "approval-required",
      provider: "codex",
      keyId: "local-key",
    };
    let holdNextResolve: ReturnType<typeof deferred<void>> | null = null;
    let resolveEntered: ReturnType<typeof deferred<void>> | null = null;
    const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
    const windowObj = { mainFrame: frame, send: () => {} };
    const caller = { sender: windowObj, senderFrame: frame };
    const ctx: PinnedAccountContext = {
      loginId: "login-a",
      workspaceId: WORKSPACE_A,
      viewGeneration: 1,
      userId: OWNER_USER_ID,
      isCurrent: () => true,
    };
    const pool = new StockBridgePool({
      getWindow: () => windowObj,
      origins: new Set([DESKTOP_APP_ORIGIN]),
      getContext: () => ctx,
      getLease: () => lease,
      resolveBinding: async (_c, threadId) => {
        if (holdNextResolve) {
          resolveEntered?.resolve();
          await holdNextResolve.promise;
        }
        // Deliberately ignore signal.aborted to prove StockBridgePool rejects stale resolved values itself.
        return threadId === seatA.threadId ? seatA : null;
      },
      send: (target, event) => target.send(DESKTOP_STOCK_EVENT, event),
      now: () => clock,
      authorityCacheTtlMs: 2_000,
      foregroundMonitorIntervalMs: 5_000,
    });
    t.after(() => pool.clearAll());

    const reg = await pool.invoke("register", caller, { seatId: seatA.seatId, threadId: seatA.threadId });
    assert.equal(reg.ok, true);
    if (!reg.ok) return;

    // Expire initial cache so next read enters single-flight shared read.
    clock += 2_500;
    holdNextResolve = deferred<void>();
    resolveEntered = deferred<void>();
    const inflightHttp = pool.invoke("http", caller, {
      id: "stale-flight",
      reference: reg.data.reference,
      method: "GET",
      segments: ["api", "orchestration", "shell"],
      query: [],
    });
    await resolveEntered.promise;
    // Invalidate cache mid-flight, then allow resolver to return stale binding.
    pool.invalidateAuthorityCache();
    holdNextResolve.resolve();
    holdNextResolve = null;
    const res = await inflightHttp;
    assert.equal(res.ok, false, "invalidated mid-flight shared authority read must return null and fail closed");
  }

  // Part 2: Copying an already-cached Desktop cloud snapshot into StockBridgePool preserves original TTL (no renewal).
  {
    const { lease } = await startTestEngine(t, 4);
    let clock = 200_000;
    let cloudReadCount = 0;
    const dir = mkdtempSync(join(tmpdir(), "cs-h3-ttl-"));
    const stateDir = join(dir, "host-state");
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const identityPubEd25519 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url");
    const identityPrivEd25519 = privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32).toString("base64url");
    const fingerprints = deriveHostIdentityFingerprints(identityPubEd25519);
    const paths = resolveHostStatePaths(stateDir);
    writeHostIdentityFile(paths, {
      version: 1,
      deviceId: DEVICE_ID,
      deviceGeneration: 1,
      identityPubEd25519,
      identityPrivEd25519,
      identityFingerprintSha256: fingerprints.fingerprintSha256,
      identitySasFingerprint: fingerprints.sasFingerprint,
      createdAt: DATE,
    });
    writeHostEnrollmentFile(paths, {
      version: 1,
      owner_user_id: OWNER_USER_ID,
      device_id: DEVICE_ID,
      device_generation: 1,
      label: "Local Mac",
      api_url: "https://api.commonswarm.com",
      enrolled_at: DATE,
    });

    const ownerAuthToken = "owner-ttl-token";
    const ownerSocketPath = join(dir, "owner.sock");
    const server = createNetServer((socket) => {
      let buf = "";
      socket.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        let idx = buf.indexOf("\n");
        while (idx !== -1) {
          const line = buf.slice(0, idx);
          buf = buf.slice(idx + 1);
          idx = buf.indexOf("\n");
          if (!line.trim()) continue;
          const req = JSON.parse(line) as { id?: string; method?: string; params?: { thread_id?: string } };
          if (req.method === "status") {
            socket.write(`${JSON.stringify({
              type: "response",
              id: req.id,
              ok: true,
              result: {
                owner_user_id: OWNER_USER_ID,
                device_id: DEVICE_ID,
                device_generation: 1,
                approved_owner_control_keys: [],
              },
            })}\n`);
          } else if (req.method === "resolve_stock_binding") {
            const threadId = req.params?.thread_id ?? "";
            const n = threadId === threadIdFor(1) ? 1 : threadId === threadIdFor(2) ? 2 : 0;
            socket.write(`${JSON.stringify({
              type: "response",
              id: req.id,
              ok: true,
              result: n
                ? {
                    owner_user_id: OWNER_USER_ID,
                    device_id: DEVICE_ID,
                    device_generation: 1,
                    workspace_id: WORKSPACE_A,
                    principal_id: seatIdFor(n),
                    binding_id: bindingIdFor(n),
                    binding_epoch: 1,
                    engine_env_id: "local",
                    engine_project_id: "project-a",
                    engine_thread_id: threadId,
                    can_write: true,
                    local_owner: true,
                    runtime_ceiling: "approval-required",
                    provider: "codex",
                    allowed_providers: ["codex"],
                  }
                : null,
            })}\n`);
          }
        }
      });
    });
    await new Promise<void>((resolve) => server.listen(ownerSocketPath, resolve));
    t.after(() => server.close());

    const transport: EnvironmentTransportPort = {
      async read(_pinned, request: TransportReadRequest) {
        if (request.resource === "members") {
          cloudReadCount += 1;
          return { members: [{ user_id: OWNER_USER_ID, role: "owner", revoked_at: null }] };
        }
        if (request.resource === "roster") {
          return {
            agents: [1, 2].map((n) => ({
              principal_id: seatIdFor(n),
              owner_user_id: OWNER_USER_ID,
              transport: "local",
              revoked_at: null,
            })),
          };
        }
        if (request.resource === "my_agent_thread_bindings") {
          return {
            bindings: [1, 2].map((n) => ({
              binding_id: bindingIdFor(n),
              binding_epoch: 1,
              primary_workspace_id: WORKSPACE_A,
              principal_id: seatIdFor(n),
              owner_user_id: OWNER_USER_ID,
              device_id: DEVICE_ID,
              device_generation: 1,
              engine_env_id: "local",
              engine_project_id: "project-a",
              engine_thread_id: threadIdFor(n),
              revoked_at: null,
            })),
          };
        }
        return {};
      },
      async command(_pinned, _request: TransportCommandRequest) {
        return {};
      },
      async disconnect() {},
    };

    const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
    const windowObj = { mainFrame: frame, send: () => {} };
    const caller = { sender: windowObj, senderFrame: frame };
    const fakeEmbeddedHost = {
      stateDir,
      getVerifiedOwnerSocketPath: () => ownerSocketPath,
      getOwnerAuthToken: () => ownerAuthToken,
      getStockEngineLease: () => lease,
      getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: OWNER_USER_ID, deviceId: DEVICE_ID, deviceGeneration: 1 }),
      addStatusListener: () => () => {},
      stop: async () => {},
    };
    const host = new DesktopHost({
      config: {
        apiUrl: "https://api.commonswarm.com",
        supabaseUrl: "https://api.commonswarm.com",
        anonKey: FAKE_ANON_JWT,
      },
      safeStorage: {
        isEncryptionAvailable: () => true,
        encryptString: (s) => Buffer.from(`enc:${s}`, "utf8"),
        decryptString: (buf) => buf.toString("utf8").replace(/^enc:/, ""),
      },
      dataDir: join(dir, "desktop-data"),
      getMainFrame: () => frame,
      openExternal: () => {},
      transport,
      embeddedHost: fakeEmbeddedHost as unknown as ConstructorParameters<typeof DesktopHost>[0]["embeddedHost"],
      autoStartEmbeddedHost: false,
      disableAutoUpdate: true,
      now: () => clock,
    });
    t.after(() => host.destroy());

    const pinned: PinnedAccountContext = {
      loginId: "login-a",
      userId: OWNER_USER_ID,
      workspaceId: WORKSPACE_A,
      viewGeneration: 1,
      isCurrent: (ws?: string | null) => ws === undefined || ws === WORKSPACE_A,
    };
    host.accounts.pinContext = () => pinned;

    const pool = new StockBridgePool({
      getWindow: () => windowObj,
      origins: new Set([DESKTOP_APP_ORIGIN]),
      getContext: () => host.accounts.pinContext(),
      getLease: () => lease,
      resolveBinding: (context, thread, signal, opts) =>
        host.resolveStockBinding(context, thread, signal, opts?.bypassCache ? { bypassCloudCache: true } : undefined),
      onInvalidateAuthorityCache: () => host.invalidateStockBindingAuthorityCache(),
      send: (target, event) => target.send(DESKTOP_STOCK_EVENT, event),
      now: () => clock,
      authorityCacheTtlMs: 2_000,
      foregroundMonitorIntervalMs: 5_000,
      backgroundMonitorIntervalMs: 5_000,
    });
    t.after(() => pool.clearAll());

    // t = 0: Register seat 1 and seat 2 (fresh cloud snapshots at t=0), then advance to t=2050 so pool cache expires.
    const reg1 = await pool.invoke("register", caller, { seatId: seatIdFor(1), threadId: threadIdFor(1), foreground: true });
    const reg2 = await pool.invoke("register", caller, { seatId: seatIdFor(2), threadId: threadIdFor(2), foreground: false });
    assert.equal(reg1.ok, true);
    assert.equal(reg2.ok, true);
    if (!reg1.ok || !reg2.ok) return;

    // Advance to fresh window t = 2050: seat 1 read populates Desktop cloud snapshot with cachedAtMs = 2050.
    clock += 2_050;
    const readsBeforeSeat1 = cloudReadCount;
    const seat1Read = await pool.invoke("http", caller, {
      id: "ttl-seat1",
      reference: reg1.data.reference,
      method: "GET",
      segments: ["api", "orchestration", "shell"],
      query: [],
    });
    assert.equal(seat1Read.ok, true);
    assert.equal(cloudReadCount, readsBeforeSeat1 + 1, "seat 1 read creates fresh cloud snapshot at t=2050");

    // Advance +1800ms (t = 3850, 200ms left on Desktop's t=2050 snapshot): seat 2 reads and copies snapshot into pool.
    clock += 1_800;
    const seat2ReadWarm = await pool.invoke("http", caller, {
      id: "ttl-seat2-warm",
      reference: reg2.data.reference,
      method: "GET",
      segments: ["api", "orchestration", "shell"],
      query: [],
    });
    assert.equal(seat2ReadWarm.ok, true);
    assert.equal(cloudReadCount, readsBeforeSeat1 + 1, "seat 2 at +1800ms reuses Desktop's existing cloud snapshot");

    // Advance +250ms (t = 4100, +2050ms past original snapshot at t=2050, only +250ms past seat 2 copy):
    // Pool MUST NOT have renewed the TTL to t=5850; seat 2 read MUST hit cloud fresh now!
    clock += 250;
    const seat2ReadExpired = await pool.invoke("http", caller, {
      id: "ttl-seat2-expired",
      reference: reg2.data.reference,
      method: "GET",
      segments: ["api", "orchestration", "shell"],
      query: [],
    });
    assert.equal(seat2ReadExpired.ok, true);
    assert.equal(
      cloudReadCount,
      readsBeforeSeat1 + 2,
      "copying an existing Desktop cloud snapshot into StockBridgePool must preserve its original 2s expiry without renewal",
    );
  }
});

test("StockBridgePool initial admission and post-watch confirmation bypass warm workspace cloud membership cache", { timeout: 15_000 }, async (t) => {
  const { lease } = await startTestEngine(t, 4);
  let clock = 300_000;
  let memberRevoked = false;
  let membersReadCount = 0;
  let revokeOnWatchThread: string | null = null;
  const bypassFlagsSeen: Array<{ threadId: string; bypassCache: boolean }> = [];

  const dir = mkdtempSync(join(tmpdir(), "cs-h3-warm-admit-"));
  const stateDir = join(dir, "host-state");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const identityPubEd25519 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url");
  const identityPrivEd25519 = privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32).toString("base64url");
  const fingerprints = deriveHostIdentityFingerprints(identityPubEd25519);
  const paths = resolveHostStatePaths(stateDir);
  writeHostIdentityFile(paths, {
    version: 1,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519,
    identityPrivEd25519,
    identityFingerprintSha256: fingerprints.fingerprintSha256,
    identitySasFingerprint: fingerprints.sasFingerprint,
    createdAt: DATE,
  });
  writeHostEnrollmentFile(paths, {
    version: 1,
    owner_user_id: OWNER_USER_ID,
    device_id: DEVICE_ID,
    device_generation: 1,
    label: "Local Mac",
    api_url: "https://api.commonswarm.com",
    enrolled_at: DATE,
  });

  const ownerAuthToken = "owner-warm-admit-token";
  const ownerSocketPath = join(dir, "owner.sock");
  const server = createNetServer((socket) => {
    let buf = "";
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let idx = buf.indexOf("\n");
      while (idx !== -1) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        idx = buf.indexOf("\n");
        if (!line.trim()) continue;
        const req = JSON.parse(line) as { id?: string; method?: string; params?: { thread_id?: string } };
        if (req.method === "status") {
          socket.write(`${JSON.stringify({
            type: "response",
            id: req.id,
            ok: true,
            result: {
              owner_user_id: OWNER_USER_ID,
              device_id: DEVICE_ID,
              device_generation: 1,
              approved_owner_control_keys: [],
            },
          })}\n`);
        } else if (req.method === "resolve_stock_binding") {
          const threadId = req.params?.thread_id ?? "";
          const n = threadId === threadIdFor(1) ? 1 : threadId === threadIdFor(2) ? 2 : 0;
          socket.write(`${JSON.stringify({
            type: "response",
            id: req.id,
            ok: true,
            result: n
              ? {
                  owner_user_id: OWNER_USER_ID,
                  device_id: DEVICE_ID,
                  device_generation: 1,
                  workspace_id: WORKSPACE_A,
                  principal_id: seatIdFor(n),
                  binding_id: bindingIdFor(n),
                  binding_epoch: 1,
                  engine_env_id: "local",
                  engine_project_id: "project-a",
                  engine_thread_id: threadId,
                  can_write: true,
                  local_owner: true,
                  runtime_ceiling: "approval-required",
                  provider: "codex",
                  allowed_providers: ["codex"],
                }
              : null,
          })}\n`);
        } else if (req.method === "watch_stock_binding") {
          socket.write(`${JSON.stringify({ type: "response", id: req.id, ok: true, result: { watching: true } })}\n`);
        }
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(ownerSocketPath, resolve));
  t.after(() => server.close());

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
    read: async <T = Record<string, unknown>>(_pinned: PinnedAccountContext, request: TransportReadRequest): Promise<T> => {
      if (request.resource === "members") {
        membersReadCount += 1;
        return {
          members: [{ user_id: OWNER_USER_ID, role: "owner", revoked_at: memberRevoked ? DATE : null }],
        } as T;
      }
      if (request.resource === "roster") {
        return {
          agents: [1, 2].map((n) => ({
            principal_id: seatIdFor(n),
            owner_user_id: OWNER_USER_ID,
            transport: "local",
            revoked_at: null,
          })),
        } as T;
      }
      if (request.resource === "my_agent_thread_bindings") {
        return {
          bindings: [1, 2].map((n) => ({
            binding_id: bindingIdFor(n),
            binding_epoch: 1,
            primary_workspace_id: WORKSPACE_A,
            principal_id: seatIdFor(n),
            owner_user_id: OWNER_USER_ID,
            device_id: DEVICE_ID,
            device_generation: 1,
            engine_env_id: "local",
            engine_project_id: "project-a",
            engine_thread_id: threadIdFor(n),
            revoked_at: null,
          })),
        } as T;
      }
      return {} as T;
    },
    command: async <T = Record<string, unknown>>(_pinned: PinnedAccountContext, _request: TransportCommandRequest): Promise<T> => ({} as T),
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };

  const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const windowObj = { mainFrame: frame, send: () => {} };
  const caller = { sender: windowObj, senderFrame: frame };
  const fakeEmbeddedHost = {
    stateDir,
    getVerifiedOwnerSocketPath: () => ownerSocketPath,
    getOwnerAuthToken: () => ownerAuthToken,
    getStockEngineLease: () => lease,
    getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: OWNER_USER_ID, deviceId: DEVICE_ID, deviceGeneration: 1 }),
    addStatusListener: () => () => {},
    stop: async () => {},
  };
  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: FAKE_ANON_JWT },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (s) => Buffer.from(`enc:${s}`, "utf8"),
      decryptString: (buf) => buf.toString("utf8").replace(/^enc:/, ""),
    },
    dataDir: join(dir, "desktop-data"),
    getMainFrame: () => frame,
    openExternal: () => {},
    transport,
    embeddedHost: fakeEmbeddedHost as unknown as ConstructorParameters<typeof DesktopHost>[0]["embeddedHost"],
    autoStartEmbeddedHost: false,
    disableAutoUpdate: true,
    now: () => clock,
  });
  t.after(() => host.destroy());

  const pinned: PinnedAccountContext = {
    loginId: "login-a",
    userId: OWNER_USER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    isCurrent: (ws?: string | null) => ws === undefined || ws === WORKSPACE_A,
  };
  host.accounts.pinContext = () => pinned;

  const pool = new StockBridgePool({
    getWindow: () => windowObj,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    getContext: () => host.accounts.pinContext(),
    getLease: () => lease,
    resolveBinding: (context, thread, signal, opts) => {
      bypassFlagsSeen.push({ threadId: thread, bypassCache: opts?.bypassCache === true });
      return host.resolveStockBinding(context, thread, signal, opts?.bypassCache ? { bypassCloudCache: true } : undefined);
    },
    watchBinding: async (scope, signal, revoked) => {
      await host.watchStockBinding(scope, signal, revoked);
      if (revokeOnWatchThread === scope.threadId) {
        memberRevoked = true;
      }
    },
    onInvalidateAuthorityCache: () => host.invalidateStockBindingAuthorityCache(),
    send: (target, event) => target.send(DESKTOP_STOCK_EVENT, event),
    now: () => clock,
    authorityCacheTtlMs: 2_000,
    foregroundMonitorIntervalMs: 5_000,
    backgroundMonitorIntervalMs: 5_000,
  });
  t.after(() => pool.clearAll());

  // Register seat 1 and perform a steady-state read to warm DesktopHost's workspace cloud cache.
  const reg1 = await pool.invoke("register", caller, { seatId: seatIdFor(1), threadId: threadIdFor(1), foreground: true });
  assert.equal(reg1.ok, true);
  if (!reg1.ok) return;
  const warmRead = await pool.invoke("http", caller, {
    id: "warm-seat1",
    reference: reg1.data.reference,
    method: "GET",
    segments: ["api", "orchestration", "shell"],
    query: [],
  });
  assert.equal(warmRead.ok, true);

  // Case 1: Revoke workspace membership within the warm 2s cloud TTL, then try to admit seat 2.
  clock += 100;
  memberRevoked = true;
  bypassFlagsSeen.length = 0;
  const readsBeforeInitialAdmit = membersReadCount;
  const deniedInitial = await pool.invoke("register", caller, {
    seatId: seatIdFor(2),
    threadId: threadIdFor(2),
    foreground: false,
  });
  assert.equal(deniedInitial.ok, false, "initial seat admission must bypass warm cloud cache and refuse revoked membership");
  assert.equal(membersReadCount, readsBeforeInitialAdmit + 1, "initial admission must hit cloud fresh");
  assert.deepEqual(
    bypassFlagsSeen,
    [{ threadId: threadIdFor(2), bypassCache: true }],
    "StockBridgePool must pass explicit bypassCache: true for initial admission",
  );
  assert.equal(pool.size, 1);

  // Case 2: Restore membership so seat 2 passes initial admission (warming cache), then revoke membership
  // inside watchBinding before post-watch confirmation runs. Post-watch confirmation must ALSO bypass cache.
  clock += 100;
  memberRevoked = false;
  revokeOnWatchThread = threadIdFor(2);
  bypassFlagsSeen.length = 0;
  const readsBeforePostWatch = membersReadCount;
  const deniedPostWatch = await pool.invoke("register", caller, {
    seatId: seatIdFor(2),
    threadId: threadIdFor(2),
    foreground: false,
  });
  assert.equal(deniedPostWatch.ok, false, "post-watch confirmation must bypass warm cloud cache and refuse revoked membership");
  assert.equal(
    membersReadCount,
    readsBeforePostWatch + 2,
    "initial admission and post-watch confirmation must each perform a fresh cloud membership read",
  );
  assert.deepEqual(
    bypassFlagsSeen,
    [
      { threadId: threadIdFor(2), bypassCache: true },
      { threadId: threadIdFor(2), bypassCache: true },
    ],
    "both initial admission and post-watch confirmation must pass explicit bypassCache: true",
  );
  assert.equal(pool.size, 1);
});

test("StockBridgePool binds cached authority TTL to the exact source snapshot even when a newer snapshot replaces the cloud cache mid-resolve", { timeout: 15_000 }, async (t) => {
  const { lease } = await startTestEngine(t, 4);
  let clock = 400_000;
  let seat2Revoked = false;
  let seat2ResolveCount = 0;
  let holdSeat2SecondConfirm: ReturnType<typeof deferred<void>> | null = null;
  let seat2SecondConfirmEntered: ReturnType<typeof deferred<void>> | null = null;
  let resolveBindingCallsForSeat2 = 0;

  const dir = mkdtempSync(join(tmpdir(), "cs-h3-snap-ts-"));
  const stateDir = join(dir, "host-state");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const identityPubEd25519 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url");
  const identityPrivEd25519 = privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32).toString("base64url");
  const fingerprints = deriveHostIdentityFingerprints(identityPubEd25519);
  const paths = resolveHostStatePaths(stateDir);
  writeHostIdentityFile(paths, {
    version: 1,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519,
    identityPrivEd25519,
    identityFingerprintSha256: fingerprints.fingerprintSha256,
    identitySasFingerprint: fingerprints.sasFingerprint,
    createdAt: DATE,
  });
  writeHostEnrollmentFile(paths, {
    version: 1,
    owner_user_id: OWNER_USER_ID,
    device_id: DEVICE_ID,
    device_generation: 1,
    label: "Local Mac",
    api_url: "https://api.commonswarm.com",
    enrolled_at: DATE,
  });

  const ownerAuthToken = "owner-snap-ts-token";
  const ownerSocketPath = join(dir, "owner.sock");
  const server = createNetServer((socket) => {
    let buf = "";
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let idx = buf.indexOf("\n");
      while (idx !== -1) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        idx = buf.indexOf("\n");
        if (!line.trim()) continue;
        const req = JSON.parse(line) as { id?: string; method?: string; params?: { thread_id?: string } };
        if (req.method === "status") {
          socket.write(`${JSON.stringify({
            type: "response",
            id: req.id,
            ok: true,
            result: {
              owner_user_id: OWNER_USER_ID,
              device_id: DEVICE_ID,
              device_generation: 1,
              approved_owner_control_keys: [],
            },
          })}\n`);
        } else if (req.method === "resolve_stock_binding") {
          const threadId = req.params?.thread_id ?? "";
          const n = threadId === threadIdFor(1) ? 1 : threadId === threadIdFor(2) ? 2 : 0;
          const sendReply = () => {
            socket.write(`${JSON.stringify({
              type: "response",
              id: req.id,
              ok: true,
              result: n
                ? {
                    owner_user_id: OWNER_USER_ID,
                    device_id: DEVICE_ID,
                    device_generation: 1,
                    workspace_id: WORKSPACE_A,
                    principal_id: seatIdFor(n),
                    binding_id: bindingIdFor(n),
                    binding_epoch: 1,
                    engine_env_id: "local",
                    engine_project_id: "project-a",
                    engine_thread_id: threadId,
                    can_write: true,
                    local_owner: true,
                    runtime_ceiling: "approval-required",
                    provider: "codex",
                    allowed_providers: ["codex"],
                  }
                : null,
            })}\n`);
          };
          sendReply();
        }
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(ownerSocketPath, resolve));
  t.after(() => server.close());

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
    read: async <T = Record<string, unknown>>(_pinned: PinnedAccountContext, request: TransportReadRequest): Promise<T> => {
      if (request.resource === "members") {
        return { members: [{ user_id: OWNER_USER_ID, role: "owner", revoked_at: null }] } as T;
      }
      if (request.resource === "roster") {
        return {
          agents: [1, 2].map((n) => ({
            principal_id: seatIdFor(n),
            owner_user_id: OWNER_USER_ID,
            transport: "local",
            revoked_at: null,
          })),
        } as T;
      }
      if (request.resource === "my_agent_thread_bindings") {
        return {
          bindings: [1, 2].map((n) => ({
            binding_id: bindingIdFor(n),
            binding_epoch: 1,
            primary_workspace_id: WORKSPACE_A,
            principal_id: seatIdFor(n),
            owner_user_id: OWNER_USER_ID,
            device_id: DEVICE_ID,
            device_generation: 1,
            engine_env_id: "local",
            engine_project_id: "project-a",
            engine_thread_id: threadIdFor(n),
            revoked_at: n === 2 && seat2Revoked ? DATE : null,
          })),
        } as T;
      }
      return {} as T;
    },
    command: async <T = Record<string, unknown>>(_pinned: PinnedAccountContext, _request: TransportCommandRequest): Promise<T> => ({} as T),
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };

  const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const windowObj = { mainFrame: frame, send: () => {} };
  const caller = { sender: windowObj, senderFrame: frame };
  const fakeEmbeddedHost = {
    stateDir,
    getVerifiedOwnerSocketPath: () => ownerSocketPath,
    getOwnerAuthToken: () => ownerAuthToken,
    getStockEngineLease: () => lease,
    getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: OWNER_USER_ID, deviceId: DEVICE_ID, deviceGeneration: 1 }),
    addStatusListener: () => () => {},
    stop: async () => {},
  };
  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: FAKE_ANON_JWT },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (s) => Buffer.from(`enc:${s}`, "utf8"),
      decryptString: (buf) => buf.toString("utf8").replace(/^enc:/, ""),
    },
    dataDir: join(dir, "desktop-data"),
    getMainFrame: () => frame,
    openExternal: () => {},
    transport,
    embeddedHost: fakeEmbeddedHost as unknown as ConstructorParameters<typeof DesktopHost>[0]["embeddedHost"],
    autoStartEmbeddedHost: false,
    disableAutoUpdate: true,
    now: () => clock,
  });
  t.after(() => host.destroy());

  const pinned: PinnedAccountContext = {
    loginId: "login-a",
    userId: OWNER_USER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    isCurrent: (ws?: string | null) => ws === undefined || ws === WORKSPACE_A,
  };
  host.accounts.pinContext = () => pinned;

  const pool = new StockBridgePool({
    getWindow: () => windowObj,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    getContext: () => host.accounts.pinContext(),
    getLease: () => lease,
    resolveBinding: async (context, thread, signal, opts) => {
      if (thread === threadIdFor(2)) resolveBindingCallsForSeat2 += 1;
      const resolved = await host.resolveStockBinding(
        context,
        thread,
        signal,
        opts?.bypassCache ? { bypassCloudCache: true } : undefined,
      );
      if (thread === threadIdFor(2) && holdSeat2SecondConfirm) {
        seat2SecondConfirmEntered?.resolve();
        await holdSeat2SecondConfirm.promise;
      }
      return resolved;
    },
    onInvalidateAuthorityCache: () => host.invalidateStockBindingAuthorityCache(),
    send: (target, event) => target.send(DESKTOP_STOCK_EVENT, event),
    now: () => clock,
    authorityCacheTtlMs: 2_000,
    foregroundMonitorIntervalMs: 5_000,
    backgroundMonitorIntervalMs: 5_000,
  });
  t.after(() => pool.clearAll());

  const reg1 = await pool.invoke("register", caller, { seatId: seatIdFor(1), threadId: threadIdFor(1), foreground: true });
  const reg2 = await pool.invoke("register", caller, { seatId: seatIdFor(2), threadId: threadIdFor(2), foreground: false });
  assert.equal(reg1.ok, true);
  assert.equal(reg2.ok, true);
  if (!reg1.ok || !reg2.ok) return;

  // Move to a clean window t = 403_000: seat 1 populates cloud snapshot S1 (cachedAtMs = 403_000).
  clock = 403_000;
  const s1Seed = await pool.invoke("http", caller, {
    id: "snap-s1-seed",
    reference: reg1.data.reference,
    method: "GET",
    segments: ["api", "orchestration", "shell"],
    query: [],
  });
  assert.equal(s1Seed.ok, true);

  // At t = 403_800 (+800ms past S1), start seat 2's read and pause it during its final broker
  // confirmation (after DesktopHost has already evaluated S1 at cachedAtMs = 403_000).
  clock = 403_800;
  seat2ResolveCount = 0;
  resolveBindingCallsForSeat2 = 0;
  holdSeat2SecondConfirm = deferred<void>();
  seat2SecondConfirmEntered = deferred<void>();

  const seat2InFlight = pool.invoke("http", caller, {
    id: "snap-seat2-s1",
    reference: reg2.data.reference,
    method: "GET",
    segments: ["api", "orchestration", "shell"],
    query: [],
  });
  await seat2SecondConfirmEntered.promise;

  // While seat 2 is paused, revoke seat 2 in cloud and advance clock to t = 404_900 (+1,900ms past S1).
  // Seat 1 runs a bypass refresh, populating a newer cloud snapshot S2 (cachedAtMs = 404_900)
  // in DesktopHost while seat 1 stays valid.
  clock = 404_900;
  seat2Revoked = true;
  const s2Binding = await host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, {
    bypassCloudCache: true,
  });
  assert.ok(s2Binding, "concurrent S2 refresh for seat 1 must succeed and replace cloud snapshot with t=404_900");

  // Release seat 2's paused S1 resolution. Its pool cache entry MUST keep S1's exact timestamp (403_000),
  // NEVER S2's newer timestamp (404_900).
  holdSeat2SecondConfirm.resolve();
  holdSeat2SecondConfirm = null;
  const seat2FirstResult = await seat2InFlight;
  assert.equal(seat2FirstResult.ok, true);
  assert.equal(resolveBindingCallsForSeat2, 1);

  // At t = 405_050 (+2,050ms past S1, ONLY +150ms past S2):
  // Seat 2's pool entry MUST have expired at 405_000 (not 406_900), forcing a re-check that observes
  // seat 2's revocation in S2 and fails closed immediately.
  clock = 405_050;
  const seat2AfterS1Expiry = await pool.invoke("http", caller, {
    id: "snap-seat2-expired",
    reference: reg2.data.reference,
    method: "GET",
    segments: ["api", "orchestration", "shell"],
    query: [],
  });
  assert.equal(seat2AfterS1Expiry.ok, false, "seat 2 cached from S1 must expire at S1+2000ms, not borrow S2's newer timestamp");
  assert.equal(resolveBindingCallsForSeat2, 2, "expired S1 entry must re-query DesktopHost instead of serving stale cache");
});

test("DesktopHost cloud snapshot publication uses monotonic request sequence so an older fixed-clock read never overwrites newer downgraded authority", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "cs-pool-monoseq-"));
  const stateDir = join(dir, "state");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const ownerAuthToken = "owner-monoseq-token-0123456789abcdef";
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const identityPubEd25519 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url");
  const identityPrivEd25519 = privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32).toString("base64url");
  const fingerprints = deriveHostIdentityFingerprints(identityPubEd25519);
  const paths = resolveHostStatePaths(stateDir);
  writeHostIdentityFile(paths, {
    version: 1,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519,
    identityPrivEd25519,
    identityFingerprintSha256: fingerprints.fingerprintSha256,
    identitySasFingerprint: fingerprints.sasFingerprint,
    createdAt: DATE,
  });
  writeHostEnrollmentFile(paths, {
    version: 1,
    device_id: DEVICE_ID,
    device_generation: 1,
    owner_user_id: OWNER_USER_ID,
    api_url: "https://api.commonswarm.com",
    label: "MonoSeq Mac",
    enrolled_at: DATE,
  });

  let brokerConfirmHold: ReturnType<typeof deferred<void>> | null = null;
  let brokerConfirmEntered: ReturnType<typeof deferred<void>> | null = null;
  let seat1ResolveCalls = 0;

  const ownerSocketPath = join(dir, "owner.sock");
  const server = createNetServer((socket) => {
    let buffer = "";
    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      for (;;) {
        const idx = buffer.indexOf("\n");
        if (idx === -1) break;
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 1);
        if (!line.trim()) continue;
        const req = JSON.parse(line) as { id: string; method: string; params?: { thread_id?: string } };
        if (req.method === "status") {
          socket.write(`${JSON.stringify({
            type: "response",
            id: req.id,
            ok: true,
            result: {
              device_id: DEVICE_ID,
              device_generation: 1,
              owner_user_id: OWNER_USER_ID,
              approved_control_keys: [],
            },
          })}\n`);
        } else if (req.method === "resolve_stock_binding") {
          const isSeat1 = req.params?.thread_id === threadIdFor(1);
          const sendBindingReply = () => {
            socket.write(`${JSON.stringify({
              type: "response",
              id: req.id,
              ok: true,
              result: {
                binding_id: bindingIdFor(isSeat1 ? 1 : 2),
                binding_epoch: 1,
                workspace_id: WORKSPACE_A,
                principal_id: seatIdFor(isSeat1 ? 1 : 2),
                owner_user_id: OWNER_USER_ID,
                device_id: DEVICE_ID,
                device_generation: 1,
                engine_env_id: "local",
                engine_project_id: "project-a",
                engine_thread_id: threadIdFor(isSeat1 ? 1 : 2),
                provider: "codex",
                runtime_ceiling: "auto",
                can_write: true,
                local_owner: true,
              },
            })}\n`);
          };
          if (isSeat1 && brokerConfirmHold) {
            seat1ResolveCalls += 1;
            if (seat1ResolveCalls === 2) {
              const gate = brokerConfirmHold;
              brokerConfirmEntered?.resolve();
              void gate.promise.then(sendBindingReply);
              continue;
            }
          }
          sendBindingReply();
        }
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(ownerSocketPath, resolve));
  t.after(() => server.close());

  const fixedClock = 500_000;
  let membersReadSeq = 0;
  let currentCloudRole: "owner" | "viewer" = "owner";
  let seat1Revoked = false;
  let pauseFirstMembersRead = true;
  const olderReadEntered = deferred<void>();
  const releaseOlderRead = deferred<void>();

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
    read: async <T = Record<string, unknown>>(_pinned: PinnedAccountContext, request: TransportReadRequest): Promise<T> => {
      if (request.resource === "members") {
        membersReadSeq += 1;
        if (pauseFirstMembersRead && membersReadSeq === 1) {
          olderReadEntered.resolve();
          await releaseOlderRead.promise;
          return { members: [{ user_id: OWNER_USER_ID, role: "owner", revoked_at: null }] } as T;
        }
        return { members: [{ user_id: OWNER_USER_ID, role: currentCloudRole, revoked_at: null }] } as T;
      }
      if (request.resource === "roster") {
        return {
          agents: [1, 2].map((n) => ({
            principal_id: seatIdFor(n),
            owner_user_id: OWNER_USER_ID,
            transport: "local",
            revoked_at: null,
          })),
        } as T;
      }
      if (request.resource === "my_agent_thread_bindings") {
        return {
          bindings: [1, 2].map((n) => ({
            binding_id: bindingIdFor(n),
            binding_epoch: 1,
            primary_workspace_id: WORKSPACE_A,
            principal_id: seatIdFor(n),
            owner_user_id: OWNER_USER_ID,
            device_id: DEVICE_ID,
            device_generation: 1,
            engine_env_id: "local",
            engine_project_id: "project-a",
            engine_thread_id: threadIdFor(n),
            revoked_at: n === 1 && seat1Revoked ? DATE : null,
          })),
        } as T;
      }
      return {} as T;
    },
    command: async <T = Record<string, unknown>>(_pinned: PinnedAccountContext, _request: TransportCommandRequest): Promise<T> => ({} as T),
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };

  const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const fakeEmbeddedHost = {
    stateDir,
    getVerifiedOwnerSocketPath: () => ownerSocketPath,
    getOwnerAuthToken: () => ownerAuthToken,
    getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: OWNER_USER_ID, deviceId: DEVICE_ID, deviceGeneration: 1 }),
    addStatusListener: () => () => {},
    stop: async () => {},
  };
  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: FAKE_ANON_JWT },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (s) => Buffer.from(`enc:${s}`, "utf8"),
      decryptString: (buf) => buf.toString("utf8").replace(/^enc:/, ""),
    },
    dataDir: join(dir, "desktop-data"),
    getMainFrame: () => frame,
    openExternal: () => {},
    transport,
    embeddedHost: fakeEmbeddedHost as unknown as ConstructorParameters<typeof DesktopHost>[0]["embeddedHost"],
    autoStartEmbeddedHost: false,
    disableAutoUpdate: true,
    now: () => fixedClock,
  });
  t.after(() => host.destroy());

  const pinned: PinnedAccountContext = {
    loginId: "login-monoseq",
    userId: OWNER_USER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    isCurrent: (ws?: string | null) => ws === undefined || ws === WORKSPACE_A,
  };

  // 1. Start older bypass read #1 (role: owner) and pause it while clock stays fixed.
  const olderPromise = host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, {
    bypassCloudCache: true,
  });
  await olderReadEntered.promise;

  // 2. Start newer bypass read #2 (downgraded role: viewer) at the EXACT same fixedClock and finish it first.
  currentCloudRole = "viewer";
  const newerBinding = await host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, {
    bypassCloudCache: true,
  });
  assert.ok(newerBinding, "newer downgraded read must resolve");
  assert.equal(newerBinding.role, "viewer");
  assert.equal(newerBinding.canWrite, false);
  assert.equal(newerBinding.localOwner, false);

  // 3. Release older delayed read #1 (stale role: owner) at the same fixedClock.
  // It MUST adopt the newer viewer authority (never return stale owner/canWrite/localOwner).
  releaseOlderRead.resolve();
  const olderBinding = await olderPromise;
  assert.ok(olderBinding === null || olderBinding.role === "viewer", "superseded older read must never return stale owner role");
  if (olderBinding) {
    assert.equal(olderBinding.canWrite, false, "superseded older read must never grant canWrite");
    assert.equal(olderBinding.localOwner, false, "superseded older read must never grant localOwner");
  }

  // 4. Subsequent cacheable read MUST reuse newer downgraded authority (viewer), never stale owner.
  const readsBeforeCached = membersReadSeq;
  const cachedBinding = await host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, {
    bypassCloudCache: false,
  });
  assert.equal(membersReadSeq, readsBeforeCached, "subsequent non-bypass read should hit cached snapshot");
  assert.ok(cachedBinding, "cached read must resolve");
  assert.equal(cachedBinding.role, "viewer", "older fixed-clock read must never overwrite newer downgraded authority");
  assert.equal(cachedBinding.canWrite, false);
  assert.equal(cachedBinding.localOwner, false);

  // 5. Downgrade happening DURING broker confirmation: seat 1 evaluates owner, pauses in broker confirmation,
  // while seat 2 refreshes downgraded viewer at the same fixedClock -> seat 1 MUST return viewer (never owner/canWrite).
  pauseFirstMembersRead = false;
  currentCloudRole = "owner";
  seat1ResolveCalls = 0;
  brokerConfirmHold = deferred<void>();
  brokerConfirmEntered = deferred<void>();
  const downgradeConfirmPromise = host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, {
    bypassCloudCache: true,
  });
  await brokerConfirmEntered.promise;

  currentCloudRole = "viewer";
  const seat2Downgraded = await host.resolveStockBinding(pinned, threadIdFor(2), new AbortController().signal, {
    bypassCloudCache: true,
  });
  assert.equal(seat2Downgraded?.role, "viewer");

  brokerConfirmHold.resolve();
  brokerConfirmHold = null;
  brokerConfirmEntered = null;
  const downgradeConfirmResult = await downgradeConfirmPromise;
  assert.ok(
    downgradeConfirmResult === null || downgradeConfirmResult.role === "viewer",
    "downgrade published during broker confirmation must never return stale owner role",
  );
  if (downgradeConfirmResult) {
    assert.equal(downgradeConfirmResult.canWrite, false);
    assert.equal(downgradeConfirmResult.localOwner, false);
  }

  // 6. Seat revocation happening DURING broker confirmation -> paused seat 1 MUST return null.
  currentCloudRole = "owner";
  seat1ResolveCalls = 0;
  brokerConfirmHold = deferred<void>();
  brokerConfirmEntered = deferred<void>();
  const revokeConfirmPromise = host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, {
    bypassCloudCache: true,
  });
  await brokerConfirmEntered.promise;

  seat1Revoked = true;
  const seat2AfterRevoke = await host.resolveStockBinding(pinned, threadIdFor(2), new AbortController().signal, {
    bypassCloudCache: true,
  });
  assert.ok(seat2AfterRevoke, "seat 2 remains valid and publishes snapshot showing seat 1 revoked");

  brokerConfirmHold.resolve();
  brokerConfirmHold = null;
  brokerConfirmEntered = null;
  const revokeConfirmResult = await revokeConfirmPromise;
  assert.equal(revokeConfirmResult, null, "seat revoked in newer snapshot during broker confirmation must return null");
});

test("DesktopHost retains per-scope publishedSeq high-water across TTL expiry so stale owner reads fail closed and never repopulate cache", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "cs-pool-ttl-highwater-"));
  const stateDir = join(dir, "state");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const ownerAuthToken = "owner-ttl-highwater-token-0123456789abcdef";
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const identityPubEd25519 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url");
  const identityPrivEd25519 = privateKey.export({ type: "pkcs8", format: "der" }).subarray(-32).toString("base64url");
  const fingerprints = deriveHostIdentityFingerprints(identityPubEd25519);
  const paths = resolveHostStatePaths(stateDir);
  writeHostIdentityFile(paths, {
    version: 1,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519,
    identityPrivEd25519,
    identityFingerprintSha256: fingerprints.fingerprintSha256,
    identitySasFingerprint: fingerprints.sasFingerprint,
    createdAt: DATE,
  });
  writeHostEnrollmentFile(paths, {
    version: 1,
    device_id: DEVICE_ID,
    device_generation: 1,
    owner_user_id: OWNER_USER_ID,
    api_url: "https://api.commonswarm.com",
    label: "TTL HighWater Mac",
    enrolled_at: DATE,
  });

  let trustedControlKey: { key_id: string; algorithm: string; public_key: string; revoked_at: null } | null = null;
  let brokerConfirmHold: ReturnType<typeof deferred<void>> | null = null;
  let brokerConfirmEntered: ReturnType<typeof deferred<void>> | null = null;
  let seat1ResolveCalls = 0;

  const ownerSocketPath = join(dir, "owner.sock");
  const server = createNetServer((socket) => {
    let buffer = "";
    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      for (;;) {
        const idx = buffer.indexOf("\n");
        if (idx === -1) break;
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 1);
        if (!line.trim()) continue;
        const req = JSON.parse(line) as { id: string; method: string; params?: { thread_id?: string } };
        if (req.method === "status") {
          socket.write(`${JSON.stringify({
            type: "response",
            id: req.id,
            ok: true,
            result: {
              device_id: DEVICE_ID,
              device_generation: 1,
              owner_user_id: OWNER_USER_ID,
              identity_pubkey_ed25519: identityPubEd25519,
              trusted_control_keys: trustedControlKey ? [trustedControlKey] : [],
            },
          })}\n`);
        } else if (req.method === "resolve_stock_binding") {
          const isSeat1 = req.params?.thread_id === threadIdFor(1);
          const sendBindingReply = () => {
            socket.write(`${JSON.stringify({
              type: "response",
              id: req.id,
              ok: true,
              result: {
                binding_id: bindingIdFor(isSeat1 ? 1 : 2),
                binding_epoch: 1,
                workspace_id: WORKSPACE_A,
                principal_id: seatIdFor(isSeat1 ? 1 : 2),
                owner_user_id: OWNER_USER_ID,
                device_id: DEVICE_ID,
                device_generation: 1,
                engine_env_id: "local",
                engine_project_id: "project-a",
                engine_thread_id: threadIdFor(isSeat1 ? 1 : 2),
                provider: "codex",
                runtime_ceiling: "auto",
                can_write: true,
                local_owner: true,
              },
            })}\n`);
          };
          if (isSeat1 && brokerConfirmHold) {
            seat1ResolveCalls += 1;
            if (seat1ResolveCalls === 2) {
              const gate = brokerConfirmHold;
              brokerConfirmEntered?.resolve();
              void gate.promise.then(sendBindingReply);
              continue;
            }
          }
          sendBindingReply();
        }
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(ownerSocketPath, resolve));
  t.after(() => server.close());

  let clock = 600_000;
  let membersReadCount = 0;
  let currentCloudRole: "owner" | "viewer" = "owner";
  const membersReadGates = new Map<
    number,
    {
      readonly entered: ReturnType<typeof deferred<void>>;
      readonly release: ReturnType<typeof deferred<void>>;
      readonly role: "owner" | "viewer";
    }
  >();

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
    read: async <T = Record<string, unknown>>(_pinned: PinnedAccountContext, request: TransportReadRequest): Promise<T> => {
      if (request.resource === "members") {
        membersReadCount += 1;
        const gate = membersReadGates.get(membersReadCount);
        if (gate) {
          gate.entered.resolve();
          await gate.release.promise;
          return { members: [{ user_id: OWNER_USER_ID, role: gate.role, revoked_at: null }] } as T;
        }
        return { members: [{ user_id: OWNER_USER_ID, role: currentCloudRole, revoked_at: null }] } as T;
      }
      if (request.resource === "roster") {
        return {
          agents: [1, 2].map((n) => ({
            principal_id: seatIdFor(n),
            owner_user_id: OWNER_USER_ID,
            transport: "local",
            revoked_at: null,
          })),
        } as T;
      }
      if (request.resource === "my_agent_thread_bindings") {
        return {
          bindings: [1, 2].map((n) => ({
            binding_id: bindingIdFor(n),
            binding_epoch: 1,
            primary_workspace_id: WORKSPACE_A,
            principal_id: seatIdFor(n),
            owner_user_id: OWNER_USER_ID,
            device_id: DEVICE_ID,
            device_generation: 1,
            engine_env_id: "local",
            engine_project_id: "project-a",
            engine_thread_id: threadIdFor(n),
            revoked_at: null,
          })),
        } as T;
      }
      return {} as T;
    },
    command: async <T = Record<string, unknown>>(_pinned: PinnedAccountContext, _request: TransportCommandRequest): Promise<T> => ({} as T),
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };

  const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const fakeEmbeddedHost = {
    stateDir,
    getVerifiedOwnerSocketPath: () => ownerSocketPath,
    getOwnerAuthToken: () => ownerAuthToken,
    getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: OWNER_USER_ID, deviceId: DEVICE_ID, deviceGeneration: 1 }),
    addStatusListener: () => () => {},
    stop: async () => {},
  };
  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: FAKE_ANON_JWT },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (s) => Buffer.from(`enc:${s}`, "utf8"),
      decryptString: (buf) => buf.toString("utf8").replace(/^enc:/, ""),
    },
    dataDir: join(dir, "desktop-data"),
    getMainFrame: () => frame,
    openExternal: () => {},
    transport,
    embeddedHost: fakeEmbeddedHost as unknown as ConstructorParameters<typeof DesktopHost>[0]["embeddedHost"],
    autoStartEmbeddedHost: false,
    disableAutoUpdate: true,
    now: () => clock,
  });
  t.after(() => host.destroy());

  // Pair a real installation control key so writable owner authority is genuinely reachable when allowed.
  const installKeys = (host as unknown as {
    installationKeys: {
      getOrCreate(userId: string): { keyId: string; publicKeyP256: string };
      rememberPairing(
        userId: string,
        keyId: string,
        pairedHost: { deviceId: string; deviceGeneration: number; identityPubEd25519: string },
      ): void;
    };
  }).installationKeys;
  const controlKey = installKeys.getOrCreate(OWNER_USER_ID);
  installKeys.rememberPairing(OWNER_USER_ID, controlKey.keyId, {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519,
  });
  trustedControlKey = {
    key_id: controlKey.keyId,
    algorithm: "ecdsa-p256",
    public_key: controlKey.publicKeyP256,
    revoked_at: null,
  };

  const pinned: PinnedAccountContext = {
    loginId: "login-ttl-highwater",
    userId: OWNER_USER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    isCurrent: (ws?: string | null) => ws === undefined || ws === WORKSPACE_A,
  };

  // Baseline sanity check: owner role yields writable localOwner authority.
  const baselineOwner = await host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, {
    bypassCloudCache: true,
  });
  assert.ok(baselineOwner, "baseline owner read must resolve");
  assert.equal(baselineOwner.role, "owner");
  assert.equal(baselineOwner.canWrite, true);
  assert.equal(baselineOwner.localOwner, true);

  // Part A: TTL expiry clears stockBindingCloudCache while an older owner read is in flight.
  // Read #2 (older owner) pauses in cloud members; Read #3 (newer viewer) completes first.
  const olderOwnerGate = { entered: deferred<void>(), release: deferred<void>(), role: "owner" as const };
  const replacementRefreshGate = { entered: deferred<void>(), release: deferred<void>(), role: "viewer" as const };
  membersReadGates.set(2, olderOwnerGate);
  membersReadGates.set(4, replacementRefreshGate);

  const olderOwnerPromise = host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, {
    bypassCloudCache: true,
  });
  await olderOwnerGate.entered.promise;

  currentCloudRole = "viewer";
  const newerViewer = await host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, {
    bypassCloudCache: true,
  });
  assert.ok(newerViewer, "newer viewer downgrade must resolve");
  assert.equal(newerViewer.role, "viewer");
  assert.equal(newerViewer.canWrite, false);
  assert.equal(newerViewer.localOwner, false);

  // Advance clock past the 2,000ms cache TTL and start a cacheable replacement refresh (Read #4).
  // This clears the expired cache entry and pauses in cloud I/O without changing generation.
  clock += 2_500;
  const replacementRefreshPromise = host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, {
    bypassCloudCache: false,
  });
  await replacementRefreshGate.entered.promise;
  assert.equal(membersReadCount, 4, "replacement refresh must start a new cloud read after TTL expiry");

  // Complete the older owner read while the replacement refresh is still pending.
  // It MUST fail closed (null) and MUST NOT repopulate stockBindingCloudCache with owner.
  olderOwnerGate.release.resolve();
  const olderOwnerResult = await olderOwnerPromise;
  assert.equal(olderOwnerResult, null, "superseded older owner read after TTL expiry must fail closed with null");

  // Prove the cache was NOT repopulated with owner: another cacheable read must join the
  // still-pending replacement refresh instead of returning immediately from a poisoned owner cache.
  let joinedSettled = false;
  const joinedCacheablePromise = host
    .resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, { bypassCloudCache: false })
    .then((binding) => {
      joinedSettled = true;
      return binding;
    });
  await new Promise((resolve) => setTimeout(resolve, 25));
  assert.equal(joinedSettled, false, "cacheable read must not hit a repopulated owner cache while replacement refresh is pending");
  assert.equal(membersReadCount, 4, "cacheable read must join the in-flight replacement refresh");

  // Release the replacement refresh (viewer); both pending cacheable reads and a follow-up cached read see viewer.
  replacementRefreshGate.release.resolve();
  const [replacementResult, joinedResult] = await Promise.all([replacementRefreshPromise, joinedCacheablePromise]);
  assert.ok(replacementResult && joinedResult, "replacement and joined reads must resolve");
  for (const resolved of [replacementResult, joinedResult]) {
    assert.equal(resolved.role, "viewer");
    assert.equal(resolved.canWrite, false);
    assert.equal(resolved.localOwner, false);
  }
  const readsBeforeCachedCheck = membersReadCount;
  const cachedAfterReplacement = await host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, {
    bypassCloudCache: false,
  });
  assert.equal(membersReadCount, readsBeforeCachedCheck, "follow-up cacheable read must hit fresh viewer cache");
  assert.equal(cachedAfterReplacement?.role, "viewer");
  assert.equal(cachedAfterReplacement?.canWrite, false);
  assert.equal(cachedAfterReplacement?.localOwner, false);

  // Part B: Post-broker confirmation after a newer viewer snapshot expires and is cleared by a replacement refresh.
  // Seat 1 evaluates owner (Read #5) and pauses in broker confirmation; seat 2 publishes viewer (Read #6);
  // TTL expires and replacement refresh (Read #7) clears cache and pauses; seat 1 broker confirmation completes -> null.
  const confirmReplacementGate = { entered: deferred<void>(), release: deferred<void>(), role: "viewer" as const };
  membersReadGates.set(7, confirmReplacementGate);
  currentCloudRole = "owner";
  seat1ResolveCalls = 0;
  brokerConfirmHold = deferred<void>();
  brokerConfirmEntered = deferred<void>();

  const confirmOwnerPromise = host.resolveStockBinding(pinned, threadIdFor(1), new AbortController().signal, {
    bypassCloudCache: true,
  });
  await brokerConfirmEntered.promise;

  currentCloudRole = "viewer";
  const seat2Viewer = await host.resolveStockBinding(pinned, threadIdFor(2), new AbortController().signal, {
    bypassCloudCache: true,
  });
  assert.equal(seat2Viewer?.role, "viewer");
  assert.equal(seat2Viewer?.canWrite, false);

  clock += 2_500;
  const confirmReplacementPromise = host.resolveStockBinding(pinned, threadIdFor(2), new AbortController().signal, {
    bypassCloudCache: false,
  });
  await confirmReplacementGate.entered.promise;

  brokerConfirmHold.resolve();
  brokerConfirmHold = null;
  brokerConfirmEntered = null;
  const confirmOwnerResult = await confirmOwnerPromise;
  assert.equal(
    confirmOwnerResult,
    null,
    "post-broker confirmation after newer viewer snapshot expired must fail closed with null",
  );

  confirmReplacementGate.release.resolve();
  const confirmReplacementResult = await confirmReplacementPromise;
  assert.equal(confirmReplacementResult?.role, "viewer");
  assert.equal(confirmReplacementResult?.canWrite, false);
  assert.equal(confirmReplacementResult?.localOwner, false);
});

test("PV1 C9 the pool refuses another window, frame and seat before consulting the engine", async (t) => {
  const engine = await startTestEngine(t, 2);
  const h = createPoolHarness(t, engine.lease, { seatCount: 2, preview: true });
  const first = await h.pool.register(h.caller, { seatId: seatIdFor(1), threadId: threadIdFor(1) });
  const second = await h.pool.register(h.caller, { seatId: seatIdFor(2), threadId: threadIdFor(2) });
  assert.ok(first.previewKey && second.previewKey && first.previewKey !== second.previewKey);
  const cmd = { action: "open", kind: "preview", stream: randomUUID(), reference: first.reference, key: first.previewKey,
    url: DESKTOP_APP_ORIGIN + "/api/device-hub/scoped/" + first.previewKey +
      "/ws?threadId=" + encodeURIComponent(threadIdFor(1)) + "&tabId=tab&maxWidth=100&maxHeight=100" };
  const checked = h.resolveCalls.length;
  for (const caller of [{ ...h.caller, sender: { ...h.windowObj } }, { ...h.caller, senderFrame: { ...h.frame } }]) {
    assert.equal((await h.pool.invoke("stockStream", caller, cmd)).ok, false);
  }
  assert.equal((await h.pool.invoke("stockStream", h.caller, { ...cmd, reference: second.reference })).ok, false);
  assert.equal(h.resolveCalls.length, checked);
});

test("PV1 socket seam passes all other URLs unchanged and preserves native and preview instanceof", async (t) => {
  const key = randomUUID();
  previewRegistrations.set(key, randomUUID());
  t.after(() => { previewRegistrations.delete(key); });
  const calls: unknown[][] = [];
  class Native {
    static OPEN = 1;
    constructor(...args: unknown[]) { calls.push(args); }
  }
  const target = { WebSocket: Native } as unknown as Window & typeof globalThis;
  let command: Record<string, string> = {};
  let deliver: (event: any) => void = () => {};
  const port: Parameters<typeof installStockStream>[1] = {
    stockStream: async (request) => { command = request as Record<string, string>; return { ok: true }; },
    onStockStream: (listener) => { deliver = listener; return () => {}; },
  };
  installStockStream(target, port);
  const Wrapped = target.WebSocket;
  installStockStream(target, port);
  assert.equal(Wrapped, target.WebSocket);
  assert.equal(Object.getOwnPropertyDescriptor(target, "WebSocket")?.writable, false);
  const url = "app://commonswarm/api/device-hub/scoped/" + key + "/ws?threadId=foo&tabId=bar&maxWidth=1&maxHeight=1";
  for (const input of [url.replace("app:", "wss:"), url.replace("commonswarm", "commonswarm.example"),
    url.replace(key, randomUUID()), url.replace("/ws?", "/wss?"), url.replace("/ws?", "/x/../ws?"),
    url.replace("device-hub", "voice"), new URL("wss://example.org/")]) {
    const instance = new Wrapped(input, ["original"]);
    assert.ok(instance instanceof Native && instance instanceof Wrapped);
    assert.deepEqual(calls.at(-1), [input, ["original"]]);
  }
  const socket = new Wrapped(url);
  assert.ok(socket instanceof Wrapped);
  assert.equal(command.url, url);
  socket.binaryType = "arraybuffer";
  const address = { id: command.reference, stream: command.stream };
  deliver({ ...address, type: "open" });
  assert.equal(socket.readyState, Wrapped.OPEN);
  let received: unknown;
  socket.onmessage = (event) => { received = event.data; };
  deliver({ ...address, type: "message", binary: new Uint8Array([255, 216]) });
  assert.ok(received instanceof ArrayBuffer);
  assert.deepEqual([...new Uint8Array(received)], [255, 216]);
});


test("PV1 stock entry installs the preview socket before loading the app graph", () => {
  const source = readFileSync(new URL("../apps/web/src/upstream-shims/stock-entry.tsx", import.meta.url), "utf8");
  const shim = source.search(/^import\s+["']\.\/lib\/stock-stream["']/m);
  assert.ok(shim >= 0);
  assert.equal(shim, source.search(/^import\b/m));
  assert.ok(source.indexOf('import("./stock-app-runtime.tsx")') > shim);
});
