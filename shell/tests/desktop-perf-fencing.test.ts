import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer as createNetServer, type Socket as NetSocket } from "node:net";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";

import type { WebSocket, WebSocketServer } from "../apps/desktop/node_modules/@types/ws/index.d.ts";
import { BrokerReplayStore } from "../../src/host/broker/replay-store.ts";
import { invalidateStockEngineLease } from "../../src/host/broker/stock-engine-lease.ts";
import { deriveDesktopReadinessProof } from "../../src/host/engine-adapter/embedded-launcher.ts";
import { deriveHostIdentityFingerprints } from "../../src/host/cli/fingerprints.ts";
import {
  resolveHostStatePaths,
  writeHostEnrollmentFile,
  writeHostIdentityFile,
} from "../../src/host/cli/state.ts";
import { createDefaultHostPolicy } from "../../src/host/broker/policy.ts";
import { connectAuthenticatedEngine, requestStockEngine } from "../../src/host/broker/stock-engine-transport.ts";
import type { EngineTransport } from "../../src/host/engine-adapter/client.ts";
import type {
  EnvironmentTransportPort,
  PinnedAccountContext,
  TransportCommandRequest,
  TransportReadRequest,
} from "../packages/contracts/src/index.ts";
import type { StockBinding } from "../packages/contracts/src/stock-scope.ts";
import { DESKTOP_APP_ORIGIN } from "../apps/desktop/src/constants.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import {
  callAuthenticatedOwnerSocket,
  closePooledOwnerSocket,
  detectInstalledLocalProviders,
  invalidateDetectedLocalProvidersCache,
  launchNativeLocalAgent,
} from "../apps/desktop/src/local-host-onboarding.ts";
import {
  DesktopLocalProviderAuthManager,
  type LocalProviderAuthHostPort,
} from "../apps/desktop/src/local-provider-auth.ts";
import { StockEngineBridge, type StockEngineLease } from "../apps/desktop/src/stock-engine-bridge.ts";

const require = createRequire(new URL("../apps/desktop/package.json", import.meta.url));
const { WebSocketServer: Server } = require("ws") as { WebSocketServer: typeof WebSocketServer };

const OWNER_USER_ID = "11111111-1111-4111-8111-111111111111";
const WORKSPACE_ID = "22222222-2222-4222-8222-222222222222";
const DEVICE_ID = "44444444-4444-4444-8444-444444444444";
const SEAT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-000000000001";
const BINDING_ID = "bbbbbbbb-bbbb-4bbb-8bbb-000000000001";
const KEY_ID = "cccccccc-cccc-4ccc-8ccc-000000000001";
const THREAD_ID = "thread:project:11111111-1111-4111-8111-111111111111:00000000-0000-4000-8000-000000000001";
const ENGINE_ENV_ID = "0fe0a0b8-fa1b-4df7-93e7-6c10d01ffc4e";
const DATE = "2026-12-10T00:00:00Z";
const FAKE_ANON_JWT = [
  Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
  Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm-test" })).toString("base64url"),
  "sig",
].join(".");

const FAKE_SAFE_STORAGE = {
  isEncryptionAvailable: () => true,
  encryptString: (plain: string) => Buffer.from(`enc:${plain}`, "utf8"),
  decryptString: (buf: Buffer) => buf.toString("utf8").replace(/^enc:/, ""),
};

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeHostStateDir(t: TestContext, allowedProviders: string[] = ["codex", "claudeAgent"]) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "cs-perf-fence-")));
  t.after(() => {
    closePooledOwnerSocket();
    rmSync(dir, { recursive: true, force: true });
  });
  const stateDir = join(dir, "host-state");
  const workspaceDir = join(stateDir, "Workspace");
  mkdirSync(workspaceDir, { recursive: true, mode: 0o700 });
  const paths = resolveHostStatePaths(stateDir);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const identityPubEd25519 = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
  const identityPrivEd25519 = privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32).toString("base64url");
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
    label: "Local Mac",
    api_url: "https://api.commonswarm.com",
    enrolled_at: DATE,
  });
  writeFileSync(
    paths.policyPath,
    JSON.stringify({
      ...createDefaultHostPolicy(),
      allowed_providers: allowedProviders,
      allowed_workspace_roots: [workspaceDir],
    }),
    { mode: 0o600 },
  );
  writeFileSync(
    paths.bindingsPath,
    JSON.stringify([
      {
        binding_id: BINDING_ID,
        binding_epoch: 1,
        workspace_id: WORKSPACE_ID,
        principal_id: SEAT_ID,
        engine_env_id: "local",
        engine_project_id: "project-a",
        engine_thread_id: THREAD_ID,
        wake_thread_mode: "inbox",
        workspace_root: workspaceDir,
        provider: "codex",
        inbound_policy: "owner_only",
      },
    ]),
    { mode: 0o600 },
  );
  writeFileSync(
    paths.trustedControlKeysPath,
    JSON.stringify([
      {
        key_id: KEY_ID,
        owner_user_id: OWNER_USER_ID,
        public_key_ed25519: identityPubEd25519,
        approved_at: DATE,
        revoked_at: null,
      },
    ]),
    { mode: 0o600 },
  );
  return { dir, stateDir, workspaceDir, paths, pubB64: identityPubEd25519 };
}

function makePinned(userId = OWNER_USER_ID, loginId = "login-owner", viewGeneration = 1): PinnedAccountContext {
  let current = true;
  return {
    loginId,
    userId,
    workspaceId: WORKSPACE_ID,
    viewGeneration,
    isCurrent: (expectedWorkspaceId?: string) => current && (!expectedWorkspaceId || expectedWorkspaceId === WORKSPACE_ID),
    setStale: () => {
      current = false;
    },
  } as PinnedAccountContext & { setStale: () => void };
}

test("authorizeStockSettings coalesces concurrent reads, never caches or coalesces write=true, and fails closed on mid-flight invalidation", async (t) => {
  const { dir, stateDir, workspaceDir, pubB64 } = makeHostStateDir(t);
  let now = 10_000;
  let ownerAuthToken = "owner-settings-token-1";
  const statusListeners = new Set<(status: { mode: string; state: string; ownerUserId: string | null; deviceId: string; deviceGeneration: number }) => void>();

  const authorizeCalls: Array<{ write: boolean; atMs: number }> = [];
  let holdReadGate: ReturnType<typeof deferred<void>> | null = null;
  let readStartedGate: ReturnType<typeof deferred<void>> | null = null;
  const sockets = new Set<NetSocket>();
  const ownerSocketPath = join(dir, "owner-settings.sock");

  const server = createNetServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let buf = "";
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let idx = buf.indexOf("\n");
      while (idx !== -1) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        idx = buf.indexOf("\n");
        if (!line.trim()) continue;
        const req = JSON.parse(line) as {
          id: string;
          method: string;
          params?: { write?: boolean; thread_id?: string; owner_auth_token?: string };
        };
        const reply = (result: unknown) => {
          if (!socket.destroyed) {
            socket.write(`${JSON.stringify({ type: "response", id: req.id, ok: true, result })}\n`);
          }
        };
        if (req.method === "status") {
          reply({
            owner_user_id: OWNER_USER_ID,
            device_id: DEVICE_ID,
            device_generation: 1,
            identity_pubkey_ed25519: pubB64,
            policy: { max_runtime_mode: "auto", allowed_providers: ["codex", "claudeAgent"] },
            trusted_control_keys: [
              {
                key_id: KEY_ID,
                owner_user_id: OWNER_USER_ID,
                public_key_ed25519: pubB64,
                approved_at: DATE,
                revoked_at: null,
              },
            ],
          });
        } else if (req.method === "resolve_stock_binding") {
          reply({
            owner_user_id: OWNER_USER_ID,
            device_id: DEVICE_ID,
            device_generation: 1,
            workspace_id: WORKSPACE_ID,
            principal_id: SEAT_ID,
            binding_id: BINDING_ID,
            binding_epoch: 1,
            engine_env_id: "local",
            engine_project_id: "project-a",
            engine_thread_id: THREAD_ID,
            workspace_root: workspaceDir,
            can_write: true,
            local_owner: true,
            runtime_ceiling: "auto",
            provider: "codex",
            allowed_providers: ["codex", "claudeAgent"],
          });
        } else if (req.method === "authorize_stock_settings") {
          const isWrite = req.params?.write === true;
          authorizeCalls.push({ write: isWrite, atMs: now });
          const sendOk = () =>
            reply({
              workspaceRoot: workspaceDir,
              allowedProviders: ["codex", "claudeAgent"],
              projectSettingsAllowed: true,
            });
          if (!isWrite && holdReadGate) {
            const gate = holdReadGate;
            readStartedGate?.resolve();
            void gate.promise.then(() => sendOk());
          } else {
            sendOk();
          }
        }
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(ownerSocketPath, resolve));
  t.after(() => {
    closePooledOwnerSocket(ownerSocketPath);
    for (const sock of sockets) sock.destroy();
    server.close();
  });

  const transport: EnvironmentTransportPort = {
    async read(_pinned, request: TransportReadRequest) {
      if (request.resource === "members") {
        return { members: [{ user_id: OWNER_USER_ID, role: "owner", revoked_at: null }] };
      }
      if (request.resource === "roster") {
        return {
          agents: [
            {
              principal_id: SEAT_ID,
              owner_user_id: OWNER_USER_ID,
              transport: "local",
              revoked_at: null,
            },
          ],
        };
      }
      if (request.resource === "my_agent_thread_bindings") {
        return {
          bindings: [
            {
              binding_id: BINDING_ID,
              binding_epoch: 1,
              primary_workspace_id: WORKSPACE_ID,
              principal_id: SEAT_ID,
              owner_user_id: OWNER_USER_ID,
              device_id: DEVICE_ID,
              device_generation: 1,
              engine_env_id: "local",
              engine_project_id: "project-a",
              engine_thread_id: THREAD_ID,
              revoked_at: null,
            },
          ],
        };
      }
      return {};
    },
    async command(_pinned, _request: TransportCommandRequest) {
      return {};
    },
    async disconnect() {},
  };

  const fakeEmbeddedHost = {
    stateDir,
    getVerifiedOwnerSocketPath: () => ownerSocketPath,
    getOwnerAuthToken: () => ownerAuthToken,
    getStatus: () => ({
      mode: "embedded",
      state: "running",
      ownerUserId: OWNER_USER_ID,
      deviceId: DEVICE_ID,
      deviceGeneration: 1,
    }),
    addStatusListener: (listener: (status: { mode: string; state: string; ownerUserId: string | null; deviceId: string; deviceGeneration: number }) => void) => {
      statusListeners.add(listener);
      return () => statusListeners.delete(listener);
    },
    stop: async () => {},
  };

  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: FAKE_ANON_JWT, allowSelfServe: true },
    trustedOrigins: [DESKTOP_APP_ORIGIN],
    safeStorage: FAKE_SAFE_STORAGE,
    dataDir: join(dir, "desktop-data"),
    disableAutoUpdate: true,
    now: () => now,
    getMainFrame: () => ({ url: `${DESKTOP_APP_ORIGIN}/index.html` }),
    openExternal: async () => {},
    embeddedHost: fakeEmbeddedHost as never,
    transport,
  });
  t.after(() => host.destroy());

  // Seed installation key approval so `resolveStockBinding` attaches `keyId`.
  const installKey = (host as unknown as {
    installationKeys: { approvedMetadata: (u: string, s: unknown) => { keyId: string } | null };
  }).installationKeys;
  installKey.approvedMetadata = () => ({ keyId: KEY_ID });

  const pinned = makePinned();
  const scope: StockBinding = {
    ownerId: OWNER_USER_ID,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    workspaceId: WORKSPACE_ID,
    seatId: SEAT_ID,
    bindingId: BINDING_ID,
    epoch: 1,
    engineId: "local",
    projectId: "project-a",
    threadId: THREAD_ID,
    role: "owner",
    runtimeCeiling: "auto",
    canWrite: true,
    allowTerminal: false,
    allowAcceptAlways: false,
    localOwner: true,
    workspaceRoot: workspaceDir,
    allowedProviders: ["codex", "claudeAgent"],
    keyId: KEY_ID,
    provider: "codex",
  };

  // 1. Concurrent read-only calls coalesce into a single broker RPC, while a concurrent
  //    write=true call NEVER shares the in-flight read and issues its own live write=true RPC.
  holdReadGate = deferred<void>();
  readStartedGate = deferred<void>();
  const read1 = host.authorizeStockSettings(pinned, scope, false, new AbortController().signal);
  const read2 = host.authorizeStockSettings(pinned, scope, false, new AbortController().signal);
  await readStartedGate.promise;
  const writeDuringRead = await host.authorizeStockSettings(pinned, scope, true, new AbortController().signal);
  assert.deepEqual(writeDuringRead.allowedProviders, ["codex", "claudeAgent"]);
  assert.equal(authorizeCalls.filter((c) => c.write).length, 1, "write=true must run live immediately");
  assert.equal(authorizeCalls.filter((c) => !c.write).length, 1, "concurrent reads must coalesce to 1 broker call");

  // Release the coalesced read; both read1 and read2 succeed and populate the read cache.
  holdReadGate.resolve();
  holdReadGate = null;
  readStartedGate = null;
  const [r1, r2] = await Promise.all([read1, read2]);
  assert.deepEqual(r1.allowedProviders, ["codex", "claudeAgent"]);
  assert.deepEqual(r2.allowedProviders, ["codex", "claudeAgent"]);
  assert.equal(authorizeCalls.filter((c) => !c.write).length, 1);

  // 2. Cached read within 3s skips `authorize_stock_settings`; write=true still bypasses cache.
  now += 1_000;
  await host.authorizeStockSettings(pinned, scope, false, new AbortController().signal);
  assert.equal(authorizeCalls.filter((c) => !c.write).length, 1, "read within 3s must hit cache");
  await host.authorizeStockSettings(pinned, scope, true, new AbortController().signal);
  assert.equal(authorizeCalls.filter((c) => c.write).length, 2, "write=true must bypass read cache");

  // 3. Advancing past 3s from original fetch start expires the cache (never renews TTL).
  now += 2_500;
  await host.authorizeStockSettings(pinned, scope, false, new AbortController().signal);
  assert.equal(authorizeCalls.filter((c) => !c.write).length, 2, "expired read must refetch");

  // 4. Mid-flight invalidation MUST abort & reject the in-flight read fail-closed AND never populate cache.
  host.invalidateStockBindingAuthorityCache();
  holdReadGate = deferred<void>();
  readStartedGate = deferred<void>();
  const doomedRead = host.authorizeStockSettings(pinned, scope, false, new AbortController().signal);
  await readStartedGate.promise;
  // Invalidate mid-flight via host status change listener.
  for (const listener of statusListeners) {
    listener({ mode: "embedded", state: "running", ownerUserId: OWNER_USER_ID, deviceId: DEVICE_ID, deviceGeneration: 1 });
  }
  await assert.rejects(doomedRead, /authority changed/i);
  holdReadGate.resolve();
  holdReadGate = null;
  readStartedGate = null;
  // Next read MUST perform a fresh broker RPC because the invalidated flight must NOT have populated cache.
  const readsBefore = authorizeCalls.filter((c) => !c.write).length;
  await host.authorizeStockSettings(pinned, scope, false, new AbortController().signal);
  assert.equal(authorizeCalls.filter((c) => !c.write).length, readsBefore + 1);
});

test("pooled UDS sockets strictly fence (socketPath, ownerAuthToken) and close synchronously on rotation, error, or closePooledOwnerSocket", async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "cs-uds-pool-")));
  const socketPath = join(dir, "owner.sock");
  let connections = 0;
  let closedConnections = 0;
  const seenTokensPerSocket = new Map<number, Set<string | null>>();
  const activeSockets = new Set<NetSocket>();
  let failNextMethod = false;

  const server = createNetServer((socket) => {
    const connId = ++connections;
    const seen = new Set<string | null>();
    seenTokensPerSocket.set(connId, seen);
    activeSockets.add(socket);
    socket.on("close", () => {
      closedConnections += 1;
      activeSockets.delete(socket);
    });
    let buf = "";
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let idx = buf.indexOf("\n");
      while (idx !== -1) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        idx = buf.indexOf("\n");
        if (!line.trim()) continue;
        const req = JSON.parse(line) as { id: string; method: string; params?: { owner_auth_token?: string } };
        const token = typeof req.params?.owner_auth_token === "string" ? req.params.owner_auth_token : null;
        seen.add(token);
        if (failNextMethod) {
          failNextMethod = false;
          socket.write(`${JSON.stringify({ type: "response", id: req.id, ok: false, error: { code: "unauthorized", message: "bad token" } })}\n`);
          continue;
        }
        socket.write(`${JSON.stringify({ type: "response", id: req.id, ok: true, result: { connId, token } })}\n`);
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(socketPath, resolve));
  t.after(() => {
    closePooledOwnerSocket();
    for (const s of activeSockets) s.destroy();
    server.close();
    rmSync(dir, { recursive: true, force: true });
  });

  // 1. Same (socketPath, token-A) reuses 1 UDS connection.
  const r1 = await callAuthenticatedOwnerSocket<{ connId: number; token: string | null }>(socketPath, "token-A", "status", {});
  const r2 = await callAuthenticatedOwnerSocket<{ connId: number; token: string | null }>(socketPath, "token-A", "status", {});
  assert.equal(r1.connId, r2.connId);
  assert.equal(r1.token, "token-A");
  assert.equal(connections, 1);

  // 2. Unauthenticated call (ownerAuthToken === null) MUST NOT reuse token-A's socket or attach token-A!
  const rNull = await callAuthenticatedOwnerSocket<{ connId: number; token: string | null }>(socketPath, null, "status", {});
  assert.notEqual(rNull.connId, r1.connId, "null token call must use a separate unauthenticated socket");
  assert.equal(rNull.token, null, "null token call must never send an authenticated owner token");
  assert.equal(connections, 2);

  // 3. Token rotation (token-B) opens a new socket AND immediately closes token-A's pooled socket.
  const rRot = await callAuthenticatedOwnerSocket<{ connId: number; token: string | null }>(socketPath, "token-B", "status", {});
  assert.equal(rRot.token, "token-B");
  assert.equal(connections, 3);
  await new Promise((r) => setTimeout(r, 25));
  assert.ok(closedConnections >= 1, "rotated token-A socket must be closed immediately");

  // 4. Error response immediately drops & closes the pooled socket.
  failNextMethod = true;
  await assert.rejects(callAuthenticatedOwnerSocket(socketPath, "token-B", "update_policy", {}), /bad token/);
  const rAfterErr = await callAuthenticatedOwnerSocket<{ connId: number; token: string | null }>(socketPath, "token-B", "status", {});
  assert.notEqual(rAfterErr.connId, rRot.connId, "errored socket must be evicted and replaced");

  // 5. closePooledOwnerSocket closes all remaining sockets for that path.
  closePooledOwnerSocket(socketPath);
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(activeSockets.size, 0);
});

test("pooled UDS sockets do not evict authenticated add_local_binding on concurrent null status, sibling timeout/error, or stale socket drop", async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "cs-uds-race-")));
  const socketPath = join(dir, "owner.sock");
  const activeSockets = new Set<NetSocket>();
  let holdBindingGate: ReturnType<typeof deferred<void>> | null = null;
  let bindingStartedGate: ReturnType<typeof deferred<void>> | null = null;
  let dropNextBindingSocket = false;
  let bindingCalls = 0;

  const server = createNetServer((socket) => {
    activeSockets.add(socket);
    socket.on("close", () => activeSockets.delete(socket));
    let buf = "";
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let idx = buf.indexOf("\n");
      while (idx !== -1) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        idx = buf.indexOf("\n");
        if (!line.trim()) continue;
        const req = JSON.parse(line) as { id: string; method: string; params?: Record<string, unknown> };
        const reply = (payload: Record<string, unknown>) => {
          if (!socket.destroyed) socket.write(`${JSON.stringify({ type: "response", id: req.id, ...payload })}\n`);
        };
        if (req.method === "add_local_binding") {
          bindingCalls += 1;
          if (dropNextBindingSocket) {
            dropNextBindingSocket = false;
            socket.destroy();
            return;
          }
          if (holdBindingGate) {
            const gate = holdBindingGate;
            bindingStartedGate?.resolve();
            void gate.promise.then(() => reply({ ok: true, result: { binding_id: "b-ok" } }));
            continue;
          }
          reply({ ok: true, result: { binding_id: "b-ok" } });
        } else if (req.method === "slow_read") {
          // Intentionally never replies so sibling timeout triggers.
        } else if (req.method === "app_error") {
          reply({ ok: false, error: { code: "binding_not_found", message: "missing binding", httpStatus: 404 } });
        } else {
          reply({ ok: true, result: { ok: true, token: req.params?.owner_auth_token ?? null } });
        }
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(socketPath, resolve));
  t.after(() => {
    closePooledOwnerSocket();
    for (const s of activeSockets) s.destroy();
    server.close();
    rmSync(dir, { recursive: true, force: true });
  });

  // 1. Concurrent unauthenticated `status` (ownerAuthToken === null) MUST NOT kill in-flight
  //    authenticated `add_local_binding` on the same owner.sock!
  holdBindingGate = deferred<void>();
  bindingStartedGate = deferred<void>();
  const bindPromise1 = callAuthenticatedOwnerSocket<{ binding_id: string }>(
    socketPath,
    "boot-token-1",
    "add_local_binding",
    { binding: { binding_id: "b-1" } },
    5_000,
  );
  await bindingStartedGate.promise;
  const nullStatus = await callAuthenticatedOwnerSocket<{ ok: boolean; token: string | null }>(
    socketPath,
    null,
    "status",
    {},
    5_000,
  );
  assert.equal(nullStatus.ok, true);
  assert.equal(nullStatus.token, null);
  holdBindingGate.resolve();
  holdBindingGate = null;
  bindingStartedGate = null;
  const bindRes1 = await bindPromise1;
  assert.equal(bindRes1.binding_id, "b-ok");

  // 2. Sibling timeout AND sibling application error on the same (socketPath, bootToken) socket
  //    MUST retire the socket from future reuse WITHOUT killing an in-flight `add_local_binding`!
  holdBindingGate = deferred<void>();
  bindingStartedGate = deferred<void>();
  const bindPromise2 = callAuthenticatedOwnerSocket<{ binding_id: string }>(
    socketPath,
    "boot-token-1",
    "add_local_binding",
    { binding: { binding_id: "b-2" } },
    5_000,
  );
  await bindingStartedGate.promise;
  await assert.rejects(
    callAuthenticatedOwnerSocket(socketPath, "boot-token-1", "slow_read", {}, 40),
    /timed out/,
  );
  await assert.rejects(
    callAuthenticatedOwnerSocket(socketPath, "boot-token-1", "app_error", {}, 5_000),
    /missing binding/,
  );
  holdBindingGate.resolve();
  holdBindingGate = null;
  bindingStartedGate = null;
  const bindRes2 = await bindPromise2;
  assert.equal(bindRes2.binding_id, "b-ok");

  // 3. Stale/dropped socket during `add_local_binding` reconnects cleanly and succeeds without
  //    surfacing "Broker IPC connection closed.".
  await callAuthenticatedOwnerSocket(socketPath, "boot-token-1", "status", {}, 5_000);
  bindingCalls = 0;
  dropNextBindingSocket = true;
  const bindRes3 = await callAuthenticatedOwnerSocket<{ binding_id: string }>(
    socketPath,
    "boot-token-1",
    "add_local_binding",
    { binding: { binding_id: "b-3" } },
    5_000,
  );
  assert.equal(bindRes3.binding_id, "b-ok");
  assert.equal(bindingCalls, 2, "add_local_binding must transparently retry once on a fresh socket after disconnect");
});

test("pooledOwnerEngineSessions reuses transport within same boot/lease and closes synchronously on lease abort, token rotation, or destroy", async (t) => {
  const { dir, stateDir } = makeHostStateDir(t);
  let ownerAuthToken = "owner-boot-1";
  let leaseAbort = new AbortController();
  let lease: StockEngineLease = {
    port: 49991,
    token: "lease-tok-1",
    readinessSecret: "ready-1",
    expiresAt: Date.now() + 60_000,
    generation: 1,
    engineEnvironmentId: ENGINE_ENV_ID,
    signal: leaseAbort.signal,
  };
  let openCount = 0;
  let closeCount = 0;

  const fakeEmbeddedHost = {
    stateDir,
    getVerifiedOwnerSocketPath: () => null,
    getOwnerAuthToken: () => ownerAuthToken,
    getStockEngineLease: () => lease,
    getStatus: () => ({
      mode: "embedded",
      state: "running",
      ownerUserId: OWNER_USER_ID,
      deviceId: DEVICE_ID,
      deviceGeneration: 1,
    }),
    openLocalOwnerEngineTransport: async () => {
      openCount += 1;
      const transport: EngineTransport = {
        call: async () => ({ ok: true }) as never,
      };
      return {
        transport,
        close: async () => {
          closeCount += 1;
        },
      };
    },
    withOwnerEngineTransport: async <T,>(_scopes: readonly string[], fn: (tr: EngineTransport) => Promise<T>) =>
      fn({ call: async () => ({ ok: true }) as never }),
    addStatusListener: () => () => {},
    stop: async () => {},
  };

  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: FAKE_ANON_JWT, allowSelfServe: true },
    trustedOrigins: [DESKTOP_APP_ORIGIN],
    safeStorage: FAKE_SAFE_STORAGE,
    dataDir: join(dir, "desktop-data"),
    disableAutoUpdate: true,
    getMainFrame: () => ({ url: `${DESKTOP_APP_ORIGIN}/index.html` }),
    openExternal: async () => {},
    embeddedHost: fakeEmbeddedHost as never,
  });

  const poolCall = () =>
    (host as unknown as {
      withPooledOwnerEngineTransport: <T>(
        h: typeof fakeEmbeddedHost,
        scopes: readonly ("orchestration:read")[],
        fn: (tr: EngineTransport) => Promise<T>,
      ) => Promise<T>;
    }).withPooledOwnerEngineTransport(fakeEmbeddedHost, ["orchestration:read"], async (tr) => tr.call("server.probe", {}));

  // 1. Consecutive calls reuse 1 pooled engine session.
  await poolCall();
  await poolCall();
  assert.equal(openCount, 1);
  assert.equal(closeCount, 0);

  // 2. Lease abort synchronously closes and tears down the pooled session.
  invalidateStockEngineLease(lease);
  leaseAbort.abort();
  assert.equal(closeCount, 1, "lease abort must close pooled session synchronously");

  // 3. New lease opens a fresh session; token rotation synchronously closes it.
  leaseAbort = new AbortController();
  lease = { ...lease, generation: 2, signal: leaseAbort.signal };
  await poolCall();
  assert.equal(openCount, 2);
  ownerAuthToken = "owner-boot-2";
  await poolCall();
  assert.equal(openCount, 3);
  assert.equal(closeCount, 2, "token rotation must close prior pooled session");

  // 4. destroy() synchronously closes active pooled sessions.
  await host.destroy();
  assert.equal(closeCount, 3, "destroy() must close remaining pooled sessions");
});

test("providerListCache fences by policy/device/lease generation and bypasses when refresh=true", async (t) => {
  const { stateDir, paths } = makeHostStateDir(t, ["codex", "claudeAgent"]);
  let now = 20_000;
  let deviceGeneration = 1;
  let leaseGeneration = 1;
  let ownerAuthToken = "prov-boot-1";
  let openCalls = 0;

  const fakeHost: LocalProviderAuthHostPort = {
    stateDir,
    getStatus: () => ({
      mode: "embedded",
      state: "running",
      ownerUserId: OWNER_USER_ID,
      deviceId: DEVICE_ID,
      deviceGeneration,
    }),
    getOwnerAuthToken: () => ownerAuthToken,
    getStockEngineLease: () => ({ generation: leaseGeneration }),
    openLocalOwnerEngineTransport: async () => {
      openCalls += 1;
      const transport: EngineTransport = {
        call: async (method) => {
          if (method === "server.getConfig") {
            return {
              providers: [
                {
                  driver: "codex",
                  instanceId: "codex",
                  displayName: "Codex",
                  enabled: true,
                  installed: true,
                  status: "ready",
                  checkedAt: DATE,
                  auth: { status: "authenticated" },
                  models: [{ slug: "gpt-6", name: "GPT-6", isDefault: true }],
                },
                {
                  driver: "claudeAgent",
                  instanceId: "claudeAgent",
                  displayName: "Claude",
                  enabled: true,
                  installed: true,
                  status: "ready",
                  checkedAt: DATE,
                  auth: { status: "authenticated" },
                  models: [{ slug: "claude-opus", name: "Claude Opus", isDefault: true }],
                },
              ],
            } as never;
          }
          if (method === "server.refreshProviders") {
            return { providers: [] } as never;
          }
          return {} as never;
        },
      };
      return { transport, close: async () => {} };
    },
  };

  const manager = new DesktopLocalProviderAuthManager({
    getHost: () => fakeHost,
    now: () => now,
  });
  const pinned = makePinned();

  // 1. First call fetches; second call within 10s hits cache.
  const first = await manager.listProviders(pinned);
  assert.equal(first.providers.length, 2);
  assert.equal(openCalls, 1);

  now += 2_000;
  const cached = await manager.listProviders(pinned);
  assert.equal(cached.providers.length, 2);
  assert.equal(openCalls, 1, "second non-refresh call within 10s must hit cache");

  // 2. refresh=true ALWAYS bypasses cache.
  await manager.listProviders(pinned, { refresh: true });
  assert.equal(openCalls, 2, "refresh=true must always bypass cache");

  // 3. Policy fingerprint change invalidates cache immediately.
  writeFileSync(
    paths.policyPath,
    JSON.stringify({
      ...createDefaultHostPolicy(),
      allowed_providers: ["codex"],
    }),
    { mode: 0o600 },
  );
  const afterPolicy = await manager.listProviders(pinned);
  assert.deepEqual(afterPolicy.providers.map((p) => p.instanceId), ["codex"]);
  assert.equal(openCalls, 3, "policy change must miss cache");

  // 4. Engine lease generation change invalidates cache immediately.
  leaseGeneration = 2;
  await manager.listProviders(pinned);
  assert.equal(openCalls, 4, "engineLeaseGeneration change must miss cache");

  // 5. Device generation change invalidates cache immediately.
  deviceGeneration = 2;
  await manager.listProviders(pinned);
  assert.equal(openCalls, 5, "deviceGeneration change must miss cache");

  // 6. Owner boot token rotation invalidates cache immediately.
  ownerAuthToken = "prov-boot-2";
  await manager.listProviders(pinned);
  assert.equal(openCalls, 6, "ownerAuthToken rotation must miss cache");

  // 7. TTL expiration after 10s misses cache.
  now += 10_001;
  await manager.listProviders(pinned);
  assert.equal(openCalls, 7, "cache entry older than 10s must expire");

  // 8. reset() synchronously clears cache.
  await manager.reset();
  await manager.listProviders(pinned);
  assert.equal(openCalls, 8, "reset() must clear providerListCache");

  // 9. Post-read policy/lease/device drift MUST reject fail-closed without disclosing stale providers.
  const driftGate = deferred<void>();
  const driftEntered = deferred<void>();
  let holdNextOpen = false;
  const origOpen = fakeHost.openLocalOwnerEngineTransport;
  fakeHost.openLocalOwnerEngineTransport = async (scopes) => {
    const res = await origOpen(scopes);
    if (!holdNextOpen) return res;
    holdNextOpen = false;
    return {
      close: res.close,
      transport: {
        call: async <T,>(method: string, params: Record<string, unknown>, beforeSend?: () => void): Promise<T> => {
          const out = await res.transport.call<T>(method, params, beforeSend);
          if (method === "server.getConfig") {
            driftEntered.resolve();
            await driftGate.promise;
          }
          return out;
        },
      },
    };
  };
  await manager.reset();
  holdNextOpen = true;
  const driftingRead = manager.listProviders(pinned);
  await driftEntered.promise;
  // Mutate engine lease generation mid-read so liveAfter diverges from authority.
  leaseGeneration = 3;
  driftGate.resolve();
  await assert.rejects(
    driftingRead,
    (err: unknown) => err instanceof Error && /changed while reading providers/i.test(err.message),
    "Mid-read lease/policy/device drift must reject instead of returning stale providers",
  );

  // 10. Policy/lease drift during delayed ephemeral closeTransport() MUST ALSO reject without disclosing or caching.
  const closeDriftGate = deferred<void>();
  const closeDriftEntered = deferred<void>();
  let holdNextClose = false;
  fakeHost.openLocalOwnerEngineTransport = async (scopes) => {
    const res = await origOpen(scopes);
    if (!holdNextClose) return res;
    holdNextClose = false;
    return {
      transport: res.transport,
      close: async () => {
        closeDriftEntered.resolve();
        await closeDriftGate.promise;
        await res.close();
      },
    };
  };
  await manager.reset();
  holdNextClose = true;
  const closeDriftingRead = manager.listProviders(pinned);
  await closeDriftEntered.promise;
  // Mutate engine lease generation while ephemeral closeTransport() is pending.
  leaseGeneration = 4;
  closeDriftGate.resolve();
  await assert.rejects(
    closeDriftingRead,
    (err: unknown) => err instanceof Error && /changed while reading providers/i.test(err.message),
    "Lease/policy drift during delayed ephemeral closeTransport must reject fail-closed",
  );
  // Prove nothing was cached under the new generation.
  const openCallsBeforeFresh = openCalls;
  await manager.listProviders(pinned);
  assert.equal(openCalls, openCallsBeforeFresh + 1, "Rejected close-drift read must not populate cache");
});

test("create_and_bind_agent_thread sends bind_command_id !== command_id and falls back to 2-step on HTTP 400", async (t) => {
  const { stateDir, workspaceDir, pubB64 } = makeHostStateDir(t);
  const embeddedHost = {
    stateDir,
    getVerifiedOwnerSocketPath: () => "/tmp/verified-atomic-owner.sock",
    getOwnerAuthToken: () => "atomic-owner-tok",
  } as never;

  const brokerIpc = {
    getStatus: async () => ({
      owner_user_id: OWNER_USER_ID,
      device_id: DEVICE_ID,
      device_generation: 1,
      identity_pubkey_ed25519: pubB64,
      policy: { max_runtime_mode: "auto", allowed_providers: ["codex"] },
      trusted_control_keys: [],
    }),
    approveControlKey: async () => { throw new Error("unused"); },
    addOrUpdateBinding: async (_s: string, _t: string | null, binding: unknown) => binding as never,
  };

  // Case A: Atomic 1-RTT success; verifies bind_command_id !== command_id.
  const atomicCommands: Array<{ commandId: string; kind: string; bindCommandId?: string }> = [];
  const atomicPrincipalId = randomUUID();
  const atomicRes = await launchNativeLocalAgent({
    confirmAction: async () => true,
    userId: OWNER_USER_ID,
    workspaceId: WORKSPACE_ID,
    name: "Fast Agent",
    provider: "codex",
    cwd: workspaceDir,
    preferAtomicCloudBind: true,
    embeddedHost,
    brokerIpc: brokerIpc as never,
    assertCurrent: () => {},
    transport: {
      command: async (req) => {
        const kind = String(req.command.kind);
        const bindCommandId = typeof req.command.bind_command_id === "string" ? req.command.bind_command_id : undefined;
        atomicCommands.push({ commandId: req.commandId, kind, bindCommandId });
        assert.equal(kind, "create_and_bind_agent_thread");
        assert.ok(bindCommandId && bindCommandId.toLowerCase() !== req.commandId.toLowerCase(), "bind_command_id must differ from command_id");
        return {
          principal: { principal_id: atomicPrincipalId },
          binding: { binding_id: req.command.binding_id, binding_epoch: 1 },
        };
      },
      read: async () => ({}),
    },
  });
  assert.equal(atomicRes.principalId, atomicPrincipalId.toLowerCase());
  assert.equal(atomicCommands.length, 1, "atomic path must commit in 1 cloud RTT");

  // Case B: Server returns HTTP 400 (invalid_request / unknown command kind) -> transparent fallback to 2-step sequence.
  const fallbackCommands: string[] = [];
  let unsupportedCalled = 0;
  const fallbackPrincipalId = randomUUID();
  const fallbackRes = await launchNativeLocalAgent({
    confirmAction: async () => true,
    userId: OWNER_USER_ID,
    workspaceId: WORKSPACE_ID,
    name: "Fallback Agent",
    provider: "codex",
    cwd: workspaceDir,
    preferAtomicCloudBind: true,
    onAtomicCloudBindUnsupported: () => {
      unsupportedCalled += 1;
    },
    embeddedHost,
    brokerIpc: brokerIpc as never,
    assertCurrent: () => {},
    transport: {
      command: async (req) => {
        const kind = String(req.command.kind);
        fallbackCommands.push(kind);
        if (kind === "create_and_bind_agent_thread") {
          const err = new Error("unknown command kind") as Error & { status?: number; code?: string };
          err.status = 400;
          err.code = "invalid_request";
          throw err;
        }
        if (kind === "create_agent_principal") {
          return { principal: { principal_id: fallbackPrincipalId } };
        }
        if (kind === "bind_agent_thread") {
          return { binding: { binding_id: req.command.binding_id, binding_epoch: 2 } };
        }
        throw new Error(`unexpected kind: ${kind}`);
      },
      read: async () => ({}),
    },
  });
  assert.equal(unsupportedCalled, 1);
  assert.deepEqual(fallbackCommands, ["create_and_bind_agent_thread", "create_agent_principal", "bind_agent_thread"]);
  assert.equal(fallbackRes.principalId, fallbackPrincipalId.toLowerCase());
  assert.equal(fallbackRes.bindingEpoch, 2);

  // Case C: Non-400 error (e.g. HTTP 500 with matching text) MUST NOT trigger compatibility fallback.
  const non400Commands: string[] = [];
  let non400UnsupportedCalled = 0;
  await assert.rejects(
    launchNativeLocalAgent({
      confirmAction: async () => true,
      userId: OWNER_USER_ID,
      workspaceId: WORKSPACE_ID,
      name: "Non400 Agent",
      provider: "codex",
      cwd: workspaceDir,
      preferAtomicCloudBind: true,
      onAtomicCloudBindUnsupported: () => {
        non400UnsupportedCalled += 1;
      },
      embeddedHost,
      brokerIpc: brokerIpc as never,
      assertCurrent: () => {},
      transport: {
        command: async (req) => {
          non400Commands.push(String(req.command.kind));
          const err = new Error("unknown command kind") as Error & { status?: number; code?: string };
          err.status = 500;
          err.code = "invalid_request";
          throw err;
        },
        read: async () => ({}),
      },
    }),
    /unknown command kind/,
  );
  assert.equal(non400UnsupportedCalled, 0);
  assert.deepEqual(non400Commands, ["create_and_bind_agent_thread"], "HTTP 500 must never fall back to 2-step mutations");

  // Case D: Unrelated HTTP 400 validation error MUST NOT trigger compatibility fallback.
  const other400Commands: string[] = [];
  await assert.rejects(
    launchNativeLocalAgent({
      confirmAction: async () => true,
      userId: OWNER_USER_ID,
      workspaceId: WORKSPACE_ID,
      name: "Taken Agent",
      provider: "codex",
      cwd: workspaceDir,
      preferAtomicCloudBind: true,
      embeddedHost,
      brokerIpc: brokerIpc as never,
      assertCurrent: () => {},
      transport: {
        command: async (req) => {
          other400Commands.push(String(req.command.kind));
          const err = new Error("name already taken") as Error & { status?: number; code?: string };
          err.status = 400;
          err.code = "invalid_request";
          throw err;
        },
        read: async () => ({}),
      },
    }),
    /name already taken/,
  );
  assert.deepEqual(other400Commands, ["create_and_bind_agent_thread"], "Non-unsupported HTTP 400 must never fall back");

  // Case E: Malformed HTTP 200 success MUST reject WITHOUT issuing create_agent_principal / bind_agent_thread.
  const malformedSuccessCommands: string[] = [];
  await assert.rejects(
    launchNativeLocalAgent({
      confirmAction: async () => true,
      userId: OWNER_USER_ID,
      workspaceId: WORKSPACE_ID,
      name: "Malformed Success Agent",
      provider: "codex",
      cwd: workspaceDir,
      preferAtomicCloudBind: true,
      embeddedHost,
      brokerIpc: brokerIpc as never,
      assertCurrent: () => {},
      transport: {
        command: async (req) => {
          malformedSuccessCommands.push(String(req.command.kind));
          return { principal: { principal_id: randomUUID() } };
        },
        read: async () => ({}),
      },
    }),
    /malformed create_and_bind_agent_thread response/i,
  );
  assert.deepEqual(
    malformedSuccessCommands,
    ["create_and_bind_agent_thread"],
    "Malformed atomic success must reject without issuing a second mutation",
  );
});

test("StockEngineBridge per-requestKey WS lanes and pipelined send auth preserve revocation and secret scrubbing", async (t) => {
  const proofSecret = "perf-ws-readiness-secret";
  const engineToken = "perf-ws-engine-token";
  const submittedSecret = "sk-top-secret-lane-value-9999";

  const engineReceivedOrder: number[] = [];
  let wsServerConn: WebSocket | null = null;
  const server = createHttpServer((req, res) => {
    const url = new URL(req.url!, "http://127.0.0.1");
    if (url.pathname.endsWith("/desktop-readiness")) {
      res.end(deriveDesktopReadinessProof(proofSecret, url.searchParams.get("challenge")!));
      return;
    }
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ authenticated: true, permissions: ["orchestration:read", "orchestration:operate"] }));
  });
  const wss = new Server({ server, path: "/ws" });
  wss.on("connection", (ws) => {
    wsServerConn = ws;
    ws.on("message", (raw) => {
      const msg = JSON.parse(String(raw)) as { _tag?: string; id?: number; tag?: string };
      if (msg._tag === "Request" && typeof msg.id === "number") {
        engineReceivedOrder.push(msg.id);
        if (msg.tag === "server.getSettings") {
          ws.send(JSON.stringify({ _tag: "Exit", requestId: msg.id, exit: { _tag: "Success", value: { enableProviderUpdateChecks: false } } }));
        } else if (msg.tag === "server.probe") {
          ws.send(JSON.stringify({ _tag: "Exit", requestId: msg.id, exit: { _tag: "Success", value: { serverTime: `t:${submittedSecret}` } } }));
        } else if (msg.tag === "secrets.answerRequest") {
          ws.send(JSON.stringify({ _tag: "Exit", requestId: msg.id, exit: { _tag: "Success", value: null } }));
        }
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  t.after(() => {
    wsServerConn?.terminate();
    wss.close();
    server.close();
  });

  const lease: StockEngineLease = {
    port,
    token: engineToken,
    readinessSecret: proofSecret,
    expiresAt: Date.now() + 60_000,
    generation: 1,
    engineEnvironmentId: ENGINE_ENV_ID,
  };
  const scope: StockBinding = {
    ownerId: OWNER_USER_ID,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    workspaceId: WORKSPACE_ID,
    seatId: SEAT_ID,
    bindingId: BINDING_ID,
    epoch: 1,
    engineId: "local",
    projectId: "project-a",
    threadId: THREAD_ID,
    role: "owner",
    runtimeCeiling: "auto",
    canWrite: true,
    allowTerminal: false,
    allowAcceptAlways: false,
    localOwner: true,
    keyId: KEY_ID,
    provider: "codex",
    allowedProviders: ["codex"],
  };

  let revoked = false;
  let holdSettingsGate: ReturnType<typeof deferred<void>> | null = null;
  let settingsGateEntered: ReturnType<typeof deferred<void>> | null = null;
  const emittedFrames: Array<{ kind: string; frame?: string }> = [];
  const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const win = {
    mainFrame: frame,
    send: (_channel: string, data: unknown) => {
      emittedFrames.push(data as { kind: string; frame?: string });
    },
  };
  const caller = { sender: win, senderFrame: frame };
  const context = makePinned();

  const bridge = new StockEngineBridge({
    getWindow: () => win,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    getContext: () => context,
    resolveBinding: async () => (revoked ? null : scope),
    getLease: () => lease,
    send: (target, event) => target.send("stock", event),
    authorizeSettings: async () => {
      if (holdSettingsGate) {
        const gate = holdSettingsGate;
        settingsGateEntered?.resolve();
        await gate.promise;
      }
      return { allowedProviders: ["codex"] };
    },
  });
  t.after(() => bridge.clear());

  const { reference } = await bridge.register(caller, { seatId: SEAT_ID, threadId: THREAD_ID });
  const { id: sockId } = await bridge.open(caller, { reference, id: "sock-1", path: "ws", headers: [] });
  // Wait for WS open event.
  for (let i = 0; i < 40 && !emittedFrames.some((e) => e.kind === "open"); i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(emittedFrames.some((e) => e.kind === "open"));

  // Register a submitted secret so later responses must scrub it across every lane.
  await bridge.send(caller, {
    reference,
    id: sockId,
    frame: JSON.stringify({
      _tag: "Request",
      id: 1,
      tag: "secrets.answerRequest",
      payload: { threadId: THREAD_ID, turnItemId: "item-sec-1", answer: { type: "save", secret: submittedSecret } },
      headers: [],
    }),
  });

  // 1. Pipelined send auth + per-requestKey receive lanes:
  //    Request 2 (`server.getSettings`) blocks inside `authorizeSettings`, while Request 3
  //    (`server.probe`) runs concurrently on its own lane and completes WITHOUT waiting on Request 2!
  holdSettingsGate = deferred<void>();
  settingsGateEntered = deferred<void>();
  await Promise.all([
    bridge.send(caller, {
      reference,
      id: sockId,
      frame: JSON.stringify({ _tag: "Request", id: 2, tag: "server.getSettings", payload: {}, headers: [] }),
    }),
    bridge.send(caller, {
      reference,
      id: sockId,
      frame: JSON.stringify({ _tag: "Request", id: 3, tag: "server.probe", payload: {}, headers: [] }),
    }),
  ]);
  await settingsGateEntered.promise;

  // Wait for Request 3's Exit frame while Request 2 is still blocked in authorizeSettings!
  let probeExit: string | undefined;
  for (let i = 0; i < 50; i++) {
    probeExit = emittedFrames.find((e) => e.kind === "message" && e.frame?.includes('"requestId":3'))?.frame;
    if (probeExit) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(probeExit, "request 3 lane must complete without head-of-line blocking on request 2");
  assert.ok(!probeExit.includes(submittedSecret), "registered secret must be scrubbed on concurrent lane");
  assert.ok(!emittedFrames.some((e) => e.kind === "message" && e.frame?.includes('"requestId":2')));

  // 2. Revocation while request 2 is still in-flight MUST tear down fail-closed and NEVER emit request 2.
  revoked = true;
  bridge.clear();
  holdSettingsGate.resolve();
  holdSettingsGate = null;
  await new Promise((r) => setTimeout(r, 30));
  assert.ok(
    !emittedFrames.some((e) => e.kind === "message" && e.frame?.includes('"requestId":2')),
    "revoked lane must never emit after bridge clear",
  );
  assert.ok(emittedFrames.some((e) => e.kind === "reset"));
});

test("StockEngineBridge fences shell membership removal ahead of concurrent pullRequests.linkedThreads reply", async (t) => {
  const { workspaceDir } = makeHostStateDir(t);
  const childWt = join(workspaceDir, ".worktrees", "child-1");
  mkdirSync(childWt, { recursive: true });
  const proofSecret = "family-order-readiness-secret";
  const engineToken = "family-order-engine-token";
  const childThreadId = "thread:project:11111111-1111-4111-8111-111111111111:33333333-3333-4333-8333-333333333399";
  let wsServerConn: WebSocket | null = null;
  let shellReqId = 0;
  let linkedThreadsReqId = 0;

  const threadDefaults = {
    modelSelection: { provider: "codex", model: "gpt-6" },
    runtimeMode: "auto",
    interactionMode: "default",
    session: null,
    latestTurn: null,
    lastVisitedAt: null,
    branch: null,
    createdAt: DATE,
    updatedAt: DATE,
    archivedAt: null,
    deletedAt: null,
    pinnedAt: null,
    snoozedUntil: null,
    snoozedAt: null,
    unsettledAt: null,
    autoSettleDisabledAt: null,
    pinOrderKey: null,
    estimatedContextTokens: null,
    modelContextWindowTokens: null,
    goal: null,
    delegatedFrom: null,
    lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: THREAD_ID },
  };

  const server = createHttpServer((req, res) => {
    const url = new URL(req.url!, "http://127.0.0.1");
    if (url.pathname.endsWith("/desktop-readiness")) {
      res.end(deriveDesktopReadinessProof(proofSecret, url.searchParams.get("challenge")!));
      return;
    }
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ authenticated: true, permissions: ["orchestration:read", "orchestration:operate"] }));
  });
  const wss = new Server({ server, path: "/ws" });
  wss.on("connection", (ws) => {
    wsServerConn = ws;
    ws.on("message", (raw) => {
      const msg = JSON.parse(String(raw)) as { _tag?: string; id?: number; tag?: string };
      if (msg._tag !== "Request" || typeof msg.id !== "number") return;
      if (msg.tag === "orchestration.subscribeShell") {
        shellReqId = msg.id;
        // Admit childThreadId into familyThreadIds via initial snapshot.
        ws.send(JSON.stringify({
          _tag: "Chunk",
          requestId: msg.id,
          values: [
            {
              kind: "snapshot",
              snapshot: {
                schemaVersion: 2,
                snapshotSequence: 1,
                projects: [
                  { id: "project-a", title: "Project A", workspaceRoot: workspaceDir, defaultModelSelection: null, createdAt: DATE, updatedAt: DATE, scripts: [] },
                ],
                threads: [
                  { ...threadDefaults, id: THREAD_ID, projectId: "project-a", title: "Root", worktreePath: workspaceDir },
                  {
                    ...threadDefaults,
                    id: childThreadId,
                    projectId: "project-a",
                    title: "Child",
                    worktreePath: childWt,
                    lineage: { parentThreadId: THREAD_ID, relationshipToParent: "subagent", rootThreadId: THREAD_ID },
                    delegatedFrom: { environmentId: ENGINE_ENV_ID, threadId: THREAD_ID, title: "Root" },
                  },
                ],
                archivedThreads: [],
              },
            },
          ],
        }));
      } else if (msg.tag === "pullRequests.linkedThreads") {
        linkedThreadsReqId = msg.id;
        // Send thread.removed on subscribeShell FIRST, followed IMMEDIATELY by linkedThreads Exit
        // referencing the just-removed childThreadId.
        ws.send(JSON.stringify({
          _tag: "Chunk",
          requestId: shellReqId,
          values: [{ kind: "thread.removed", threadId: childThreadId }],
        }));
        ws.send(JSON.stringify({
          _tag: "Exit",
          requestId: linkedThreadsReqId,
          exit: {
            _tag: "Success",
            value: {
              threads: [
                { id: THREAD_ID, projectId: "project-a", title: "Root", archivedAt: null },
                { id: childThreadId, projectId: "project-a", title: "Removed Child Should Not Leak", archivedAt: null },
              ],
            },
          },
        }));
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  t.after(() => {
    wsServerConn?.terminate();
    wss.close();
    server.close();
  });

  const lease: StockEngineLease = {
    port,
    token: engineToken,
    readinessSecret: proofSecret,
    expiresAt: Date.now() + 60_000,
    generation: 1,
    engineEnvironmentId: ENGINE_ENV_ID,
  };
  const scope: StockBinding = {
    ownerId: OWNER_USER_ID,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    workspaceId: WORKSPACE_ID,
    seatId: SEAT_ID,
    bindingId: BINDING_ID,
    epoch: 1,
    engineId: "local",
    projectId: "project-a",
    threadId: THREAD_ID,
    workspaceRoot: workspaceDir,
    role: "owner",
    runtimeCeiling: "auto",
    canWrite: true,
    allowTerminal: false,
    allowAcceptAlways: false,
    localOwner: true,
    keyId: KEY_ID,
    provider: "codex",
    allowedProviders: ["codex"],
  };

  let slowNextResolveBinding = false;
  const emittedFrames: Array<{ kind: string; frame?: string }> = [];
  const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const win = {
    mainFrame: frame,
    send: (_channel: string, data: unknown) => {
      emittedFrames.push(data as { kind: string; frame?: string });
    },
  };
  const caller = { sender: win, senderFrame: frame };
  const context = makePinned();

  const bridge = new StockEngineBridge({
    getWindow: () => win,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    getContext: () => context,
    resolveBinding: async () => {
      if (slowNextResolveBinding) {
        slowNextResolveBinding = false;
        // Delay the subscribeShell removal's authorize() so an unordered lane would overtake it.
        await new Promise((r) => setTimeout(r, 40));
      }
      return scope;
    },
    getLease: () => lease,
    send: (target, event) => target.send("stock", event),
  });
  t.after(() => bridge.clear());

  const { reference } = await bridge.register(caller, { seatId: SEAT_ID, threadId: THREAD_ID });
  const { id: sockId } = await bridge.open(caller, { reference, id: "sock-family", path: "ws", headers: [] });
  for (let i = 0; i < 40 && !emittedFrames.some((e) => e.kind === "open"); i++) {
    await new Promise((r) => setTimeout(r, 10));
  }

  // Subscribe to shell and wait for initial snapshot admitting childThreadId.
  await bridge.send(caller, {
    reference,
    id: sockId,
    frame: JSON.stringify({ _tag: "Request", id: 1, tag: "orchestration.subscribeShell", payload: {}, headers: [] }),
  });
  for (let i = 0; i < 50 && !emittedFrames.some((e) => e.frame?.includes(childThreadId)); i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(emittedFrames.some((e) => e.frame?.includes(childThreadId)), "Expected initial snapshot to admit child thread");

  // Trigger linkedThreads; delay the shell removal's authorize() call so only proper cross-lane ordering
  // prevents linkedThreads from observing stale childThreadId membership.
  slowNextResolveBinding = true;
  await bridge.send(caller, {
    reference,
    id: sockId,
    frame: JSON.stringify({
      _tag: "Request",
      id: 2,
      tag: "pullRequests.linkedThreads",
      payload: { projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053 },
      headers: [],
    }),
  });

  let linkedExit: string | undefined;
  for (let i = 0; i < 60; i++) {
    linkedExit = emittedFrames.find((e) => e.kind === "message" && e.frame?.includes('"requestId":2'))?.frame;
    if (linkedExit) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(linkedExit, "Expected linkedThreads Exit reply");
  assert.ok(linkedExit.includes(THREAD_ID), "Root thread must remain present in linkedThreads reply");
  assert.ok(
    !linkedExit.includes(childThreadId),
    `Removed child thread must NEVER leak into later linkedThreads reply: ${linkedExit}`,
  );
  // Also confirm thread.removed was still forwarded cleanly to the renderer.
  assert.ok(
    emittedFrames.some((e) => e.kind === "message" && e.frame?.includes('"kind":"thread.removed"') && e.frame?.includes(childThreadId)),
    "thread.removed must still be forwarded to the renderer for the removed child",
  );
});

test("StockEngineBridge orders shell membership removal on socket 1 ahead of pullRequests.linkedThreads on socket 2 across the same registration", async (t) => {
  const { workspaceDir } = makeHostStateDir(t);
  const childWt = join(workspaceDir, ".worktrees", "child-2");
  mkdirSync(childWt, { recursive: true });
  const proofSecret = "two-sock-family-readiness-secret";
  const engineToken = "two-sock-family-engine-token";
  const childThreadId = "thread:project:11111111-1111-4111-8111-111111111111:33333333-3333-4333-8333-333333333388";
  const serverConns: WebSocket[] = [];
  let shellWs: WebSocket | null = null;
  let shellReqId = 0;

  const threadDefaults = {
    modelSelection: { provider: "codex", model: "gpt-6" },
    runtimeMode: "auto",
    interactionMode: "default",
    session: null,
    latestTurn: null,
    lastVisitedAt: null,
    branch: null,
    createdAt: DATE,
    updatedAt: DATE,
    archivedAt: null,
    deletedAt: null,
    pinnedAt: null,
    snoozedUntil: null,
    snoozedAt: null,
    unsettledAt: null,
    autoSettleDisabledAt: null,
    pinOrderKey: null,
    estimatedContextTokens: null,
    modelContextWindowTokens: null,
    goal: null,
    delegatedFrom: null,
    lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: THREAD_ID },
  };

  const server = createHttpServer((req, res) => {
    const url = new URL(req.url!, "http://127.0.0.1");
    if (url.pathname.endsWith("/desktop-readiness")) {
      res.end(deriveDesktopReadinessProof(proofSecret, url.searchParams.get("challenge")!));
      return;
    }
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ authenticated: true, permissions: ["orchestration:read", "orchestration:operate"] }));
  });
  const wss = new Server({ server, path: "/ws" });
  wss.on("connection", (ws) => {
    serverConns.push(ws);
    ws.on("message", (raw) => {
      const msg = JSON.parse(String(raw)) as { _tag?: string; id?: number; tag?: string };
      if (msg._tag !== "Request" || typeof msg.id !== "number") return;
      if (msg.tag === "orchestration.subscribeShell") {
        shellWs = ws;
        shellReqId = msg.id;
        ws.send(JSON.stringify({
          _tag: "Chunk",
          requestId: msg.id,
          values: [
            {
              kind: "snapshot",
              snapshot: {
                schemaVersion: 2,
                snapshotSequence: 1,
                projects: [
                  { id: "project-a", title: "Project A", workspaceRoot: workspaceDir, defaultModelSelection: null, createdAt: DATE, updatedAt: DATE, scripts: [] },
                ],
                threads: [
                  { ...threadDefaults, id: THREAD_ID, projectId: "project-a", title: "Root", worktreePath: workspaceDir },
                  {
                    ...threadDefaults,
                    id: childThreadId,
                    projectId: "project-a",
                    title: "Child Two-Sock",
                    worktreePath: childWt,
                    lineage: { parentThreadId: THREAD_ID, relationshipToParent: "subagent", rootThreadId: THREAD_ID },
                    delegatedFrom: { environmentId: ENGINE_ENV_ID, threadId: THREAD_ID, title: "Root" },
                  },
                ],
                archivedThreads: [],
              },
            },
          ],
        }));
      } else if (msg.tag === "pullRequests.linkedThreads") {
        // Send thread.removed on socket 1 FIRST, followed IMMEDIATELY by linkedThreads Exit on socket 2!
        assert.ok(shellWs && shellWs !== ws, "Expected pullRequests.linkedThreads on a distinct second socket");
        shellWs.send(JSON.stringify({
          _tag: "Chunk",
          requestId: shellReqId,
          values: [{ kind: "thread.removed", threadId: childThreadId }],
        }));
        ws.send(JSON.stringify({
          _tag: "Exit",
          requestId: msg.id,
          exit: {
            _tag: "Success",
            value: {
              threads: [
                { id: THREAD_ID, projectId: "project-a", title: "Root", archivedAt: null },
                { id: childThreadId, projectId: "project-a", title: "Removed Child Across Socket Should Not Leak", archivedAt: null },
              ],
            },
          },
        }));
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  t.after(() => {
    for (const c of serverConns) c.terminate();
    wss.close();
    server.close();
  });

  const lease: StockEngineLease = {
    port,
    token: engineToken,
    readinessSecret: proofSecret,
    expiresAt: Date.now() + 60_000,
    generation: 1,
    engineEnvironmentId: ENGINE_ENV_ID,
  };
  const scope: StockBinding = {
    ownerId: OWNER_USER_ID,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    workspaceId: WORKSPACE_ID,
    seatId: SEAT_ID,
    bindingId: BINDING_ID,
    epoch: 1,
    engineId: "local",
    projectId: "project-a",
    threadId: THREAD_ID,
    workspaceRoot: workspaceDir,
    role: "owner",
    runtimeCeiling: "auto",
    canWrite: true,
    allowTerminal: false,
    allowAcceptAlways: false,
    localOwner: true,
    keyId: KEY_ID,
    provider: "codex",
    allowedProviders: ["codex"],
  };

  let slowNextResolveBinding = false;
  const emittedFrames: Array<{ id?: string; kind: string; frame?: string }> = [];
  const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const win = {
    mainFrame: frame,
    send: (_channel: string, data: unknown) => {
      emittedFrames.push(data as { id?: string; kind: string; frame?: string });
    },
  };
  const caller = { sender: win, senderFrame: frame };
  const context = makePinned();

  const bridge = new StockEngineBridge({
    getWindow: () => win,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    getContext: () => context,
    resolveBinding: async () => {
      if (slowNextResolveBinding) {
        slowNextResolveBinding = false;
        // Delay socket 1's thread.removed authorize() so a per-socket lane on socket 2 would overtake it.
        await new Promise((r) => setTimeout(r, 50));
      }
      return scope;
    },
    getLease: () => lease,
    send: (target, event) => target.send("stock", event),
  });
  t.after(() => bridge.clear());

  const { reference } = await bridge.register(caller, { seatId: SEAT_ID, threadId: THREAD_ID });
  const { id: sock1 } = await bridge.open(caller, { reference, id: "sock-fam-1", path: "ws", headers: [] });
  const { id: sock2 } = await bridge.open(caller, { reference, id: "sock-fam-2", path: "ws", headers: [] });
  for (
    let i = 0;
    i < 50 &&
    (!emittedFrames.some((e) => e.id === sock1 && e.kind === "open") ||
      !emittedFrames.some((e) => e.id === sock2 && e.kind === "open"));
    i++
  ) {
    await new Promise((r) => setTimeout(r, 10));
  }

  // Subscribe to shell on socket 1 and wait for initial snapshot admitting childThreadId.
  await bridge.send(caller, {
    reference,
    id: sock1,
    frame: JSON.stringify({ _tag: "Request", id: 1, tag: "orchestration.subscribeShell", payload: {}, headers: [] }),
  });
  for (let i = 0; i < 50 && !emittedFrames.some((e) => e.id === sock1 && e.frame?.includes(childThreadId)); i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(emittedFrames.some((e) => e.id === sock1 && e.frame?.includes(childThreadId)));

  // Send pullRequests.linkedThreads on socket 2 while socket 1's removal authorize() is delayed 50ms.
  slowNextResolveBinding = true;
  await bridge.send(caller, {
    reference,
    id: sock2,
    frame: JSON.stringify({
      _tag: "Request",
      id: 1,
      tag: "pullRequests.linkedThreads",
      payload: { projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053 },
      headers: [],
    }),
  });

  let linkedExit: string | undefined;
  for (let i = 0; i < 60; i++) {
    linkedExit = emittedFrames.find((e) => e.id === sock2 && e.kind === "message" && e.frame?.includes('"requestId":1'))?.frame;
    if (linkedExit) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(linkedExit, "Expected linkedThreads Exit reply on socket 2");
  assert.ok(linkedExit.includes(THREAD_ID), "Root thread must remain present in socket 2 linkedThreads reply");
  assert.ok(
    !linkedExit.includes(childThreadId),
    `Removed child from socket 1 must NEVER leak into socket 2 linkedThreads reply: ${linkedExit}`,
  );
});

test("StockEngineBridge invalidates familyThreadIds to root when socket 1 closes with a queued removal while socket 2 serves linkedThreads", async (t) => {
  const { workspaceDir } = makeHostStateDir(t);
  const childWt = join(workspaceDir, ".worktrees", "child-close");
  mkdirSync(childWt, { recursive: true });
  const proofSecret = "close-sock-family-readiness-secret";
  const engineToken = "close-sock-family-engine-token";
  const childThreadId = "thread:project:11111111-1111-4111-8111-111111111111:33333333-3333-4333-8333-333333333377";
  const serverConns: WebSocket[] = [];
  let shellWs: WebSocket | null = null;
  let shellReqId = 0;

  const threadDefaults = {
    modelSelection: { provider: "codex", model: "gpt-6" },
    runtimeMode: "auto",
    interactionMode: "default",
    session: null,
    latestTurn: null,
    lastVisitedAt: null,
    branch: null,
    createdAt: DATE,
    updatedAt: DATE,
    archivedAt: null,
    deletedAt: null,
    pinnedAt: null,
    snoozedUntil: null,
    snoozedAt: null,
    unsettledAt: null,
    autoSettleDisabledAt: null,
    pinOrderKey: null,
    estimatedContextTokens: null,
    modelContextWindowTokens: null,
    goal: null,
    delegatedFrom: null,
    lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: THREAD_ID },
  };

  const server = createHttpServer((req, res) => {
    const url = new URL(req.url!, "http://127.0.0.1");
    if (url.pathname.endsWith("/desktop-readiness")) {
      res.end(deriveDesktopReadinessProof(proofSecret, url.searchParams.get("challenge")!));
      return;
    }
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ authenticated: true, permissions: ["orchestration:read", "orchestration:operate"] }));
  });
  const wss = new Server({ server, path: "/ws" });
  wss.on("connection", (ws) => {
    serverConns.push(ws);
    ws.on("message", (raw) => {
      const msg = JSON.parse(String(raw)) as { _tag?: string; id?: number; tag?: string };
      if (msg._tag !== "Request" || typeof msg.id !== "number") return;
      if (msg.tag === "orchestration.subscribeShell") {
        shellWs = ws;
        shellReqId = msg.id;
        ws.send(JSON.stringify({
          _tag: "Chunk",
          requestId: msg.id,
          values: [
            {
              kind: "snapshot",
              snapshot: {
                schemaVersion: 2,
                snapshotSequence: 1,
                projects: [
                  { id: "project-a", title: "Project A", workspaceRoot: workspaceDir, defaultModelSelection: null, createdAt: DATE, updatedAt: DATE, scripts: [] },
                ],
                threads: [
                  { ...threadDefaults, id: THREAD_ID, projectId: "project-a", title: "Root", worktreePath: workspaceDir },
                  {
                    ...threadDefaults,
                    id: childThreadId,
                    projectId: "project-a",
                    title: "Child Close-Sock",
                    worktreePath: childWt,
                    lineage: { parentThreadId: THREAD_ID, relationshipToParent: "subagent", rootThreadId: THREAD_ID },
                    delegatedFrom: { environmentId: ENGINE_ENV_ID, threadId: THREAD_ID, title: "Root" },
                  },
                ],
                archivedThreads: [],
              },
            },
          ],
        }));
      } else if (msg.tag === "pullRequests.linkedThreads") {
        assert.ok(shellWs && shellWs !== ws, "Expected pullRequests.linkedThreads on surviving socket 2");
        // Pause socket 1's removal authorize() so socket 1 closes BEFORE receive() finishes,
        // and deliver linkedThreads Exit on socket 2 immediately.
        delayNextResolve = true;
        shellWs.send(JSON.stringify({
          _tag: "Chunk",
          requestId: shellReqId,
          values: [{ kind: "thread.removed", threadId: childThreadId }],
        }));
        shellWs.close();
        ws.send(JSON.stringify({
          _tag: "Exit",
          requestId: msg.id,
          exit: {
            _tag: "Success",
            value: {
              threads: [
                { id: THREAD_ID, projectId: "project-a", title: "Root", archivedAt: null },
                { id: childThreadId, projectId: "project-a", title: "Removed Child After Socket 1 Close", archivedAt: null },
              ],
            },
          },
        }));
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  t.after(() => {
    for (const c of serverConns) c.terminate();
    wss.close();
    server.close();
  });

  const lease: StockEngineLease = {
    port,
    token: engineToken,
    readinessSecret: proofSecret,
    expiresAt: Date.now() + 60_000,
    generation: 1,
    engineEnvironmentId: ENGINE_ENV_ID,
  };
  const scope: StockBinding = {
    ownerId: OWNER_USER_ID,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    workspaceId: WORKSPACE_ID,
    seatId: SEAT_ID,
    bindingId: BINDING_ID,
    epoch: 1,
    engineId: "local",
    projectId: "project-a",
    threadId: THREAD_ID,
    workspaceRoot: workspaceDir,
    role: "owner",
    runtimeCeiling: "auto",
    canWrite: true,
    allowTerminal: false,
    allowAcceptAlways: false,
    localOwner: true,
    keyId: KEY_ID,
    provider: "codex",
    allowedProviders: ["codex"],
  };

  let holdRemovalAuthorize: ReturnType<typeof deferred<void>> | null = null;
  let delayNextResolve = false;
  const emittedFrames: Array<{ id?: string; kind: string; frame?: string }> = [];
  const frame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const win = {
    mainFrame: frame,
    send: (_channel: string, data: unknown) => {
      emittedFrames.push(data as { id?: string; kind: string; frame?: string });
    },
  };
  const caller = { sender: win, senderFrame: frame };
  const context = makePinned();

  const bridge = new StockEngineBridge({
    getWindow: () => win,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    getContext: () => context,
    resolveBinding: async () => {
      if (delayNextResolve) {
        delayNextResolve = false;
        holdRemovalAuthorize = deferred<void>();
        await holdRemovalAuthorize.promise;
      }
      return scope;
    },
    getLease: () => lease,
    send: (target, event) => target.send("stock", event),
  });
  t.after(() => bridge.clear());

  const { reference } = await bridge.register(caller, { seatId: SEAT_ID, threadId: THREAD_ID });
  const { id: sock1 } = await bridge.open(caller, { reference, id: "sock-close-1", path: "ws", headers: [] });
  const { id: sock2 } = await bridge.open(caller, { reference, id: "sock-close-2", path: "ws", headers: [] });
  for (
    let i = 0;
    i < 50 &&
    (!emittedFrames.some((e) => e.id === sock1 && e.kind === "open") ||
      !emittedFrames.some((e) => e.id === sock2 && e.kind === "open"));
    i++
  ) {
    await new Promise((r) => setTimeout(r, 10));
  }

  await bridge.send(caller, {
    reference,
    id: sock1,
    frame: JSON.stringify({ _tag: "Request", id: 1, tag: "orchestration.subscribeShell", payload: {}, headers: [] }),
  });
  for (let i = 0; i < 50 && !emittedFrames.some((e) => e.id === sock1 && e.frame?.includes(childThreadId)); i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(emittedFrames.some((e) => e.id === sock1 && e.frame?.includes(childThreadId)));

  await bridge.send(caller, {
    reference,
    id: sock2,
    frame: JSON.stringify({
      _tag: "Request",
      id: 1,
      tag: "pullRequests.linkedThreads",
      payload: { projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053 },
      headers: [],
    }),
  });
  for (let i = 0; i < 50 && !emittedFrames.some((e) => e.id === sock1 && e.kind === "close"); i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(emittedFrames.some((e) => e.id === sock1 && e.kind === "close"), "Expected socket 1 close");
  holdRemovalAuthorize?.resolve();

  let linkedExit: string | undefined;
  for (let i = 0; i < 60; i++) {
    linkedExit = emittedFrames.find((e) => e.id === sock2 && e.kind === "message" && e.frame?.includes('"requestId":1'))?.frame;
    if (linkedExit) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(linkedExit, "Expected linkedThreads Exit reply on surviving socket 2");
  assert.ok(linkedExit.includes(THREAD_ID), "Root thread must remain present in socket 2 linkedThreads reply");
  assert.ok(
    !linkedExit.includes(childThreadId),
    `Removed child must NEVER leak on surviving socket 2 after socket 1 closed: ${linkedExit}`,
  );
});

test("detectInstalledLocalProviders cache bypasses on refresh/invalidation and BrokerReplayStore no-op guards preserve PRAGMAs", (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "cs-replay-guard-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  invalidateDetectedLocalProvidersCache();
  const a = detectInstalledLocalProviders();
  const b = detectInstalledLocalProviders();
  assert.equal(a, b, "default call within 10s returns cached frozen result");
  const c = detectInstalledLocalProviders({ refresh: true });
  assert.notEqual(c, b, "refresh=true bypasses 10s cache");
  invalidateDetectedLocalProvidersCache();
  const d = detectInstalledLocalProviders();
  assert.notEqual(d, c, "invalidateDetectedLocalProvidersCache clears cache");

  const store = new BrokerReplayStore(join(dir, "replay.db"));
  t.after(() => store.close());
  // No-op guards on absent rows succeed cleanly and keep state accurate.
  store.clearBindingFenced("absent-binding");
  assert.equal(store.isBindingFenced("absent-binding"), false);
  store.markBindingFenced("b-1", "test", Date.now());
  assert.equal(store.isBindingFenced("b-1"), true);
  store.clearBindingFenced("b-1");
  assert.equal(store.isBindingFenced("b-1"), false);

  store.retirePrivateThread("absent-thread");
  store.recordPrivateThread(
    "priv-1",
    { ownerUserId: OWNER_USER_ID, deviceId: DEVICE_ID, deviceGeneration: 1 },
    { project_id: "proj-1", canonical_root: dir },
  );
  assert.ok(store.getPrivateThread("priv-1", { ownerUserId: OWNER_USER_ID, deviceId: DEVICE_ID, deviceGeneration: 1 }));
  store.retirePrivateThread("priv-1");
  assert.equal(store.getPrivateThread("priv-1", { ownerUserId: OWNER_USER_ID, deviceId: DEVICE_ID, deviceGeneration: 1 }), undefined);
  // Second retire is a clean no-op.
  store.retirePrivateThread("priv-1");
  assert.equal(store.hasPrivateThreadRecord("priv-1"), true);

  // Verify SQLite PRAGMAs remain untouched (DELETE + FULL = 2).
  const db = (store as unknown as { db: { prepare: (sql: string) => { get: () => Record<string, unknown> } } }).db;
  const journalMode = db.prepare("PRAGMA journal_mode").get();
  const synchronous = db.prepare("PRAGMA synchronous").get();
  assert.equal(String(Object.values(journalMode)[0]).toLowerCase(), "delete");
  assert.equal(Number(Object.values(synchronous)[0]), 2);
});

test("stock-engine-transport parallel authenticate+authorize fails closed with zero credential emission when authorize rejects", async (t) => {
  const proofSecret = "transport-fence-secret";
  const engineToken = "transport-fence-bearer-token";
  let sawBearerToken = false;
  let sawReadiness = false;
  let sawUpgrade = false;

  const server = createHttpServer((req, res) => {
    const authHeader = String(req.headers.authorization ?? "");
    if (authHeader.includes(engineToken)) sawBearerToken = true;
    const url = new URL(req.url!, "http://127.0.0.1");
    if (url.pathname.endsWith("/desktop-readiness")) {
      sawReadiness = true;
      res.end(deriveDesktopReadinessProof(proofSecret, url.searchParams.get("challenge")!));
      return;
    }
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ ok: true }));
  });
  server.on("upgrade", () => {
    sawUpgrade = true;
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  t.after(() => server.close());

  const lease: StockEngineLease = {
    port,
    token: engineToken,
    readinessSecret: proofSecret,
    expiresAt: Date.now() + 60_000,
    generation: 1,
    engineEnvironmentId: ENGINE_ENV_ID,
  };

  await assert.rejects(
    requestStockEngine(lease, "/api/auth/session", "GET", new AbortController().signal, async () => {
      throw new Error("denied");
    }),
    /Local engine request failed/,
  );
  await assert.rejects(
    connectAuthenticatedEngine(lease, new AbortController().signal, async () => {
      throw new Error("denied");
    }),
    /Local engine socket failed/,
  );
  assert.equal(sawBearerToken, false, "Bearer token must never be emitted before authorize() succeeds");
  assert.equal(sawUpgrade, false, "WS upgrade must never start when authorize() rejects");
  // Positive control: when both succeed, readiness + bearer request succeed.
  const okRes = await requestStockEngine(lease, "/api/auth/session", "GET", new AbortController().signal, async () => {});
  assert.equal(okRes.status, 200);
  await okRes.text();
  assert.equal(sawReadiness, true);
  assert.equal(sawBearerToken, true);
});

test("localHostStatusCache caches within 3s and clears synchronously on embedded host status listener event", async (t) => {
  const { dir, stateDir, pubB64 } = makeHostStateDir(t);
  let now = 50_000;
  let statusRpcCount = 0;
  const statusListeners = new Set<(status: { mode: string; state: string; ownerUserId: string | null; deviceId: string; deviceGeneration: number }) => void>();
  const sockets = new Set<NetSocket>();
  const ownerSocketPath = join(dir, "owner-status-cache.sock");

  const server = createNetServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let buf = "";
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let idx = buf.indexOf("\n");
      while (idx !== -1) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        idx = buf.indexOf("\n");
        if (!line.trim()) continue;
        const req = JSON.parse(line) as { id: string; method: string };
        if (req.method === "status") {
          statusRpcCount += 1;
          socket.write(`${JSON.stringify({
            type: "response",
            id: req.id,
            ok: true,
            result: {
              owner_user_id: OWNER_USER_ID,
              device_id: DEVICE_ID,
              device_generation: 1,
              identity_pubkey_ed25519: pubB64,
              policy: { max_runtime_mode: "auto", allowed_providers: ["codex"] },
              trusted_control_keys: [],
            },
          })}\n`);
        }
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(ownerSocketPath, resolve));
  t.after(() => {
    closePooledOwnerSocket(ownerSocketPath);
    for (const sock of sockets) sock.destroy();
    server.close();
  });

  const fakeEmbeddedHost = {
    stateDir,
    getVerifiedOwnerSocketPath: () => ownerSocketPath,
    getOwnerAuthToken: () => "status-cache-tok-1",
    getStatus: () => ({
      mode: "embedded",
      state: "running",
      ownerUserId: OWNER_USER_ID,
      deviceId: DEVICE_ID,
      deviceGeneration: 1,
    }),
    addStatusListener: (listener: (status: { mode: string; state: string; ownerUserId: string | null; deviceId: string; deviceGeneration: number }) => void) => {
      statusListeners.add(listener);
      return () => statusListeners.delete(listener);
    },
    stop: async () => {},
  };

  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: FAKE_ANON_JWT, allowSelfServe: true },
    trustedOrigins: [DESKTOP_APP_ORIGIN],
    safeStorage: FAKE_SAFE_STORAGE,
    dataDir: join(dir, "desktop-data"),
    disableAutoUpdate: true,
    now: () => now,
    getMainFrame: () => ({ url: `${DESKTOP_APP_ORIGIN}/index.html` }),
    openExternal: async () => {},
    embeddedHost: fakeEmbeddedHost as never,
  });
  t.after(() => host.destroy());

  const pinned = makePinned();
  host.accounts.pinContext = () => pinned;
  const claim = { loginId: pinned.loginId, userId: pinned.userId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration };

  const s1 = await host.getAuthorizedLocalHostStatus(claim);
  assert.equal(s1.deviceId, DEVICE_ID);
  assert.equal(statusRpcCount, 1);

  now += 1_000;
  const s2 = await host.getAuthorizedLocalHostStatus(claim);
  assert.equal(s2.deviceId, DEVICE_ID);
  assert.equal(statusRpcCount, 1, "repeat status within 3s must hit localHostStatusCache");

  // Embedded host status listener event synchronously clears localHostStatusCache.
  for (const listener of statusListeners) {
    listener({ mode: "embedded", state: "running", ownerUserId: OWNER_USER_ID, deviceId: DEVICE_ID, deviceGeneration: 1 });
  }
  await host.getAuthorizedLocalHostStatus(claim);
  assert.equal(statusRpcCount, 2, "status listener event must synchronously invalidate localHostStatusCache");

  // Advancing past 3s expires cache.
  now += 3_001;
  await host.getAuthorizedLocalHostStatus(claim);
  assert.equal(statusRpcCount, 3, "localHostStatusCache must expire after 3s");

  // Mid-flight invalidation restarts the ENTIRE scoped lookup with fresh bare host status,
  // and fails closed if generation changes again during the retry.
  let bareState: "running" | "stopped" = "running";
  let bareMode: "embedded" | "stopped" = "embedded";
  let invalidateCountRemaining = 1;
  fakeEmbeddedHost.getStatus = () => ({
    mode: bareMode,
    state: bareState,
    ownerUserId: OWNER_USER_ID,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
  });
  const origReadHosting = (host as unknown as {
    readLocalHostingStatus: (p: PinnedAccountContext, b: unknown) => Promise<unknown>;
  }).readLocalHostingStatus.bind(host);
  (host as unknown as {
    readLocalHostingStatus: (p: PinnedAccountContext, b: unknown) => Promise<unknown>;
  }).readLocalHostingStatus = async (p, b) => {
    const out = await origReadHosting(p, b);
    if (invalidateCountRemaining > 0) {
      invalidateCountRemaining -= 1;
      bareState = "stopped";
      bareMode = "stopped";
      host.invalidateStockBindingAuthorityCache();
    }
    return out;
  };
  now += 5_000;
  const restartedStatus = await host.getAuthorizedLocalHostStatus(claim);
  assert.equal(
    restartedStatus.state,
    "stopped",
    "Mid-flight invalidation must restart with fresh bare status instead of returning stale running status",
  );

  // If generation changes AGAIN during the retry, fail closed with 409 instead of returning stale status.
  bareState = "running";
  bareMode = "embedded";
  invalidateCountRemaining = 2;
  now += 5_000;
  await assert.rejects(
    host.getAuthorizedLocalHostStatus(claim),
    (err: unknown) => err instanceof Error && /status changed while loading/i.test(err.message),
    "Repeated mid-flight invalidation during retry must reject fail-closed",
  );
});
