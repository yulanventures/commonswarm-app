import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";

import type { WebSocket, WebSocketServer } from "../apps/desktop/node_modules/@types/ws/index.d.ts";
import { HostBroker } from "../../src/host/broker/broker.ts";
import { generateRelayTicketSigningKey } from "../../src/host/broker/crypto.ts";
import { BrokerIpcServer } from "../../src/host/broker/ipc.ts";
import { createDefaultHostPolicy, writePrivateBrokerJsonSync } from "../../src/host/broker/policy.ts";
import { RemoteStockSession } from "../../src/host/broker/remote-stock-session.ts";
import {
  isAdmittedHostScopedStockBinding, isHostScopedStockBinding, sameStockBinding,
  STOCK_HOST_EMPTY_SHELL, type StockBinding,
} from "../../src/host/broker/stock-scope.ts";
import {
  stockHostProviderSettingsUpdate,
} from "../../src/host/broker/stock-provider-setup.ts";
import { resolveHostStatePaths } from "../../src/host/cli/state.ts";
import { EngineAdapter, type EngineTransport } from "../../src/host/engine-adapter/client.ts";
import { deriveDesktopReadinessProof } from "../../src/host/engine-adapter/embedded-launcher.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import { DESKTOP_APP_ORIGIN, DESKTOP_STOCK_CHANNELS, DESKTOP_STOCK_EVENT } from "../apps/desktop/src/constants.ts";
import { EncryptedDesktopCredentialStore } from "../apps/desktop/src/credential-vault.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import type { EmbeddedHostSupervisor } from "../apps/desktop/src/embedded-host.ts";
import { InstallationControlKeys } from "../apps/desktop/src/installation-control-key.ts";
import { DesktopLocalProviderAuthManager, type LocalProviderAuthHostPort } from "../apps/desktop/src/local-provider-auth.ts";
import { createStockPreloadApi } from "../apps/desktop/src/preload.ts";
import { StockEngineBridge, type StockEngineLease, type StockSocketEvent } from "../apps/desktop/src/stock-engine-bridge.ts";
import { createStockProviderSetupPort } from "../apps/desktop/src/stock-provider-setup-port.ts";
import {
  isStockSettingsRoutePath, observeStockEnvironment, readLocalStockEnvironments, readStockEnvironment,
  readStockEnvironmentKind, readStockMarker, readStockSocketUrl, releaseStockSeat, selectStockHost, selectStockSeat,
  setStockContextScopeKey, stockFetch, stockSocket, syncLocalStockSeats, syncStockHostFallback,
} from "../apps/web/src/upstream-shims/lib/stock-ipc.ts";
import {
  OrchestrationV2ShellHttpSnapshot, OrchestrationV2ShellStreamItem,
} from "../packages/upstream-orchestration/src/generated/contracts/orchestrationV2.ts";
import { ProviderAuthState, ProviderInstallState } from "../packages/upstream-orchestration/src/generated/contracts/providerSetup.ts";
import { ServerConfigStreamEvent } from "../packages/upstream-orchestration/src/generated/contracts/server.ts";
import { persistTestHostEnrollment } from "./support/desktop-provider-enrollment.ts";

const require = createRequire(new URL("../apps/desktop/package.json", import.meta.url));
const { WebSocketServer: Server } = require("ws") as { WebSocketServer: typeof WebSocketServer };
const upstreamRequire = createRequire(new URL("../packages/upstream-orchestration/package.json", import.meta.url));
const { decodeUnknownSync } = await import(upstreamRequire.resolve("effect/Schema"));
const strict = (schema: unknown) => (value: unknown) => decodeUnknownSync(schema, { onExcessProperty: "error" })(value);

const leaseToken = "host-scope-lease-bearer-unique";
const proofSecret = "host-scope-readiness-unique";
const bootToken = "host-scope-boot-token-unique";
const engineEnvironmentId = "1fe0a0b8-fa1b-4df7-93e7-6c10d01ffc4e";
const threadA = "thread:project:11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222";
const root = "app://commonswarm";
const date = "2026-12-10T00:00:00Z";

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

async function until(condition: () => boolean, label: string): Promise<void> {
  const deadline = Date.now() + 5_000;
  while (!condition()) {
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${label}`);
    await new Promise((done) => setTimeout(done, 2));
  }
}

function makeHostBinding(overrides: Partial<StockBinding> = {}): StockBinding {
  return {
    kind: "host",
    ownerId: "user-owner-1",
    workspaceId: "ws-1",
    seatId: "",
    projectId: "",
    threadId: "",
    engineId: "local",
    deviceId: "device-1",
    deviceGeneration: 1,
    bindingId: "",
    epoch: 0,
    role: "owner",
    canWrite: true,
    localOwner: true,
    keyId: "key-1",
    allowedProviders: ["codex", "claudeAgent", "antigravity"],
    ...overrides,
  };
}

function makeThreadBinding(overrides: Partial<StockBinding> = {}): StockBinding {
  return {
    kind: "thread",
    ownerId: "user-owner-1",
    workspaceId: "ws-1",
    seatId: "seat-a",
    projectId: "project-a",
    threadId: threadA,
    engineId: "local",
    deviceId: "device-1",
    deviceGeneration: 1,
    bindingId: "binding-1",
    epoch: 1,
    runtimeCeiling: "auto",
    provider: "codex",
    allowedProviders: ["codex", "claudeAgent"],
    workspaceRoot: "/tmp/workspace-a",
    allowTerminal: true,
    canWrite: true,
    localOwner: true,
    keyId: "key-1",
    role: "owner",
    ...overrides,
  };
}

function rawProvider(id: string, extra: Record<string, unknown> = {}) {
  return {
    driver: id,
    instanceId: id,
    displayName: id,
    enabled: id === "codex",
    installed: true,
    version: "1.0.0",
    status: "ready",
    checkedAt: date,
    auth: { status: "authenticated", canLogout: true },
    models: [{ slug: "model-a", name: "Model A", isCustom: false, isDefault: true, capabilities: null }],
    setup: { canAuthenticate: true, canInstall: true },
    ...extra,
  };
}

function rawConfig(providers: unknown[], settings: Record<string, unknown> = {}) {
  return {
    environment: {
      environmentId: engineEnvironmentId,
      platform: { os: "darwin", arch: "arm64" },
      serverVersion: "1.0.0",
      capabilities: {
        threadStop: true,
        modelCatalogRefresh: true,
        threadPinning: true,
        threadAutoSettleOptOut: true,
        fileAttachments: { maxUploadBytes: 8 * 1024 * 1024 },
        pullRequests: true,
        pullRequestChecks: true,
        threadPullRequests: true,
        threadPullRequestWatch: true,
        linkedThreadRefreshes: true,
        shellThreadFamilies: true,
        oneTimeSchedules: true,
        scheduledTaskThreadModes: true,
        projectProviderInstanceOverrides: true,
      },
    },
    providers,
    settings: {
      enableProviderUpdateChecks: true,
      ...settings,
    },
  };
}

async function leaseEngine(t: TestContext) {
  const httpPaths: string[] = [];
  const requests: Array<{ id: string | number; tag: string; payload: unknown }> = [];
  const frames: Array<{ _tag: string; tag?: string; requestId?: string | number }> = [];
  const server = createServer((req, res) => {
    const url = new URL(req.url!, "http://127.0.0.1");
    if (url.pathname.endsWith("/desktop-readiness")) {
      res.end(deriveDesktopReadinessProof(proofSecret, url.searchParams.get("challenge")!));
      return;
    }
    httpPaths.push(url.pathname);
    res.setHeader("content-type", "application/json");
    if (url.pathname === "/api/auth/session") {
      res.end(JSON.stringify({
        authenticated: true,
        sessionId: leaseToken,
        permissions: [
          "orchestration:read",
          "orchestration:operate",
          "filesystem:read",
          "terminal:read",
          "terminal:operate",
          "source-control:write",
          "settings:write",
          "providers:manage",
          "environment:maintain",
        ],
      }));
    } else if (url.pathname.endsWith("/environment")) {
      res.end(JSON.stringify({
        environmentId: engineEnvironmentId,
        orchestrationProtocolVersion: 2,
        serverVersion: "1.0.0",
        platform: { os: "darwin", arch: "arm64" },
        capabilities: {
          threadStop: true,
          modelCatalogRefresh: true,
          threadPinning: true,
          pullRequests: true,
          oneTimeSchedules: true,
        },
      }));
    } else {
      res.statusCode = 500;
      res.end(JSON.stringify({ error: `unexpected engine http ${url.pathname}` }));
    }
  });
  const ws = new Server({ noServer: true });
  let upstream: WebSocket | undefined;
  server.on("upgrade", (req, socket, head) => {
    ws.handleUpgrade(req, socket, head, (connection) => {
      upstream = connection;
      connection.on("message", (bytes) => {
        const frame = JSON.parse(bytes.toString());
        frames.push(frame);
        if (frame._tag === "Request") requests.push(frame);
      });
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address !== "string");
  t.after(() => { upstream?.terminate(); ws.close(); server.closeAllConnections(); server.close(); });
  const lease: StockEngineLease = {
    port: address.port,
    generation: 1,
    token: leaseToken,
    readinessSecret: proofSecret,
    expiresAt: Date.now() + 600_000,
    engineEnvironmentId,
  };
  return {
    lease,
    httpPaths,
    requests,
    frames,
    send: async (requestId: string, values: unknown[]) => {
      await until(() => requests.some((request) => String(request.id) === requestId), `lease request ${requestId}`);
      upstream!.send(JSON.stringify({ _tag: "Chunk", requestId, values }));
    },
    succeed: async (requestId: string, value: unknown) => {
      await until(() => requests.some((request) => String(request.id) === requestId), `lease request ${requestId}`);
      upstream!.send(JSON.stringify({ _tag: "Exit", requestId, exit: { _tag: "Success", value } }));
    },
  };
}

function ownerEngine(initialSettings: Record<string, unknown> = {}) {
  const calls: Array<{ kind: "call" | "subscribe"; method: string; payload: Record<string, unknown> }> = [];
  const storedSettings: Record<string, unknown> = structuredClone(initialSettings);
  const gates = new Map<string, Promise<void>>();
  const streams: Array<{
    method: string; instanceId: unknown; cancelled: boolean;
    handlers: Parameters<NonNullable<EngineTransport["subscribe"]>>[2];
  }> = [];

  const open: LocalProviderAuthHostPort["openLocalOwnerEngineTransport"] = async () => {
    const transport: EngineTransport = {
      call: async <T>(method: string, params: Record<string, unknown>, beforeDispatch?: () => void) => {
        beforeDispatch?.();
        calls.push({ kind: "call", method, payload: structuredClone(params) });
        await gates.get(method);
        if (method === "server.getSettings") {
          return structuredClone(storedSettings) as T;
        }
        if (method === "server.updateSettings") {
          const patch = (params.patch ?? {}) as Record<string, unknown>;
          if (patch.providerInstances && typeof patch.providerInstances === "object") {
            const existing = (storedSettings.providerInstances ?? {}) as Record<string, unknown>;
            storedSettings.providerInstances = {
              ...existing,
              ...(patch.providerInstances as Record<string, unknown>),
            };
          }
          return structuredClone(storedSettings) as T;
        }
        if (method === "server.refreshProviders") {
          return { providers: [] } as T;
        }
        if (method === "server.getConfig") {
          const instances = (storedSettings.providerInstances ?? {}) as Record<string, Record<string, unknown>>;
          return {
            providers: ["codex", "claudeAgent", "antigravity"].map((id) => ({
              ...rawProvider(id),
              enabled: typeof instances[id]?.enabled === "boolean" ? instances[id]!.enabled : id === "codex",
            })),
            settings: structuredClone(storedSettings),
          } as T;
        }
        if (method === "provider.auth.start") {
          return {
            instanceId: params.instanceId,
            phase: "waiting",
            flowId: "flow-host-1",
            authorizationUrl: "https://auth.example.com/authorize?state=host",
            expiresAt: date,
            message: "Continue in browser.",
            interaction: { type: "browser", id: "int-host-1", url: "https://auth.example.com/authorize?state=host", requiresConsent: false },
          } as T;
        }
        if (method === "provider.auth.cancel") {
          return { instanceId: params.instanceId, phase: "cancelled", flowId: null, authorizationUrl: null, expiresAt: null, message: null, interaction: null } as T;
        }
        if (method === "provider.install.start") {
          return {
            driver: params.instanceId,
            operationId: "op-host-1",
            phase: "downloading",
            downloadedBytes: 64,
            totalBytes: 128,
            version: "1.2.0",
            installedVersion: null,
            canRemove: false,
            message: "Downloading",
          } as T;
        }
        if (method === "provider.install.cancel") {
          return {
            driver: params.instanceId,
            operationId: null,
            phase: "cancelled",
            downloadedBytes: 0,
            totalBytes: null,
            version: null,
            installedVersion: null,
            canRemove: false,
            message: null,
          } as T;
        }
        if (method === "server.updateProvider") {
          return { providers: [rawProvider(String(params.instanceId))] } as T;
        }
        throw new Error(`unexpected owner engine call ${method}`);
      },
      subscribe: async (method, params, handlers, beforeDispatch) => {
        beforeDispatch?.();
        calls.push({ kind: "subscribe", method, payload: structuredClone(params) });
        if (method === "server.updateProvider") {
          queueMicrotask(() => handlers.onEnd?.());
          return async () => undefined;
        }
        const entry = { method, instanceId: params.instanceId, cancelled: false, handlers };
        streams.push(entry);
        return async () => { entry.cancelled = true; };
      },
    };
    return { transport, close: async () => undefined };
  };

  return {
    calls,
    storedSettings,
    open,
    hold: (method: string) => {
      const gate = deferred();
      gates.set(method, gate.promise);
      return () => { gates.delete(method); gate.resolve(); };
    },
    named: (method: string) => calls.filter((call) => call.method === method),
  };
}

function createHostHarness(t: TestContext, lease: StockEngineLease, options: {
  readonly hostBinding?: StockBinding | null;
  readonly threadBinding?: StockBinding | null;
  readonly allowed?: readonly string[];
  readonly workspaceId?: string | null;
  readonly initialSettings?: Record<string, unknown>;
  readonly omitHostResolver?: boolean;
  readonly omitProviderSetup?: boolean;
  readonly writeProviderOverride?: (provider: string, enabled: boolean | null) => void;
} = {}) {
  const stateDir = mkdtempSync(join(tmpdir(), "cs-host-scope-"));
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));
  const paths = resolveHostStatePaths(stateDir);
  mkdirSync(stateDir, { recursive: true });
  let allowed = [...(options.allowed ?? ["codex", "claudeAgent", "antigravity"])];
  const writePolicy = (next: readonly string[]) => {
    allowed = [...next];
    writePrivateBrokerJsonSync(paths.policyPath, { ...createDefaultHostPolicy(), allowed_providers: [...next] });
  };
  writePolicy(allowed);

  let hostScope: StockBinding | null = options.hostBinding === undefined
    ? makeHostBinding({ workspaceId: options.workspaceId === undefined ? "ws-1" : (options.workspaceId ?? ""), allowedProviders: allowed })
    : options.hostBinding;
  const threadScope: StockBinding | null = options.threadBinding === undefined
    ? makeThreadBinding({ allowedProviders: allowed })
    : options.threadBinding;

  const owner = ownerEngine(options.initialSettings);
  let current = true;
  let signedIn = true;
  let hostRunning = true;
  let viewGeneration = 1;
  const workspaceId = options.workspaceId === undefined ? "ws-1" : options.workspaceId;
  const makeContext = (): PinnedAccountContext => {
    const gen = viewGeneration;
    return {
      userId: "user-owner-1",
      loginId: "login-owner-1",
      workspaceId,
      viewGeneration: gen,
      isCurrent: (expectedWorkspace?: string | null) =>
        current && signedIn && viewGeneration === gen &&
        (expectedWorkspace === undefined || expectedWorkspace === workspaceId),
    };
  };
  let pinned = makeContext();

  const hostPort: LocalProviderAuthHostPort = {
    stateDir,
    getStatus: () => ({ mode: "embedded", state: hostRunning ? "running" : "stopped", ownerUserId: "user-owner-1" }),
    getOwnerAuthToken: () => (hostRunning ? bootToken : null),
    openLocalOwnerEngineTransport: owner.open,
  };
  const manager = new DesktopLocalProviderAuthManager({ getHost: () => hostPort });

  const authorizeSettings = async (
    ctx: PinnedAccountContext,
    scope: StockBinding,
    _write: boolean,
    signal: AbortSignal,
  ) => {
    signal.throwIfAborted();
    if (!ctx.isCurrent() || !hostRunning) throw new Error("unauthorized");
    if (isHostScopedStockBinding(scope)) {
      return { allowedProviders: [...allowed], projectSettingsAllowed: false };
    }
    return { workspaceRoot: scope.workspaceRoot, allowedProviders: [...allowed], projectSettingsAllowed: true };
  };

  const providerSetup = options.omitProviderSetup
    ? undefined
    : createStockProviderSetupPort({ manager, authorizeSettings });

  const events: StockSocketEvent[] = [];
  const listeners = new Set<(event: StockSocketEvent) => void>();
  const windowObj = {
    mainFrame: { url: root + "/index.html" },
    send: (_channel: string, data: unknown) => {
      const event = data as StockSocketEvent;
      events.push(event);
      for (const listener of listeners) listener(event);
    },
  };
  const caller = { sender: windowObj, senderFrame: windowObj.mainFrame };
  const denials: Array<{ method: string; reason: string }> = [];

  const bridge = new StockEngineBridge({
    getWindow: () => windowObj,
    origins: new Set([root]),
    getContext: () => (signedIn ? pinned : null),
    resolveBinding: async () => (signedIn && hostRunning ? threadScope : null),
    ...(options.omitHostResolver
      ? {}
      : {
          resolveHostBinding: async () =>
            signedIn && hostRunning && hostScope
              ? { ...hostScope, ...(hostScope.allowedProviders ? { allowedProviders: [...allowed] } : {}) }
              : null,
        }),
    getLease: () => lease,
    authorizeSettings,
    ...(options.writeProviderOverride
      ? { writeProviderOverride: async (_ctx, _scope, provider, enabled) => options.writeProviderOverride!(provider, enabled) }
      : {}),
    ...(providerSetup ? { providerSetup } : {}),
    onDenied: (method, reason) => { denials.push({ method, reason }); },
    send: (target, event) => target.send(DESKTOP_STOCK_EVENT, event),
  });
  t.after(() => { bridge.clear(); void manager.reset(); });

  const handlers = new Map<string, (payload: unknown) => Promise<unknown>>();
  for (const [method, channel] of Object.entries(DESKTOP_STOCK_CHANNELS)) {
    handlers.set(channel, (payload) => bridge.invoke(method as keyof typeof DESKTOP_STOCK_CHANNELS, caller, payload));
  }
  const ipc = createStockPreloadApi({
    invoke: (channel, payload) => handlers.get(channel)!(payload),
    on: (_channel, listener) => { listeners.add((data) => listener({}, data)); },
    removeListener: () => {},
  });

  const replies = () =>
    events
      .filter((event) => event.kind === "message" && typeof event.frame === "string")
      .map((event) => JSON.parse(event.frame!));

  return {
    bridge,
    ipc,
    owner,
    events,
    denials,
    replies,
    writePolicy,
    setHostScope: (next: StockBinding | null) => { hostScope = next; },
    signOut: () => {
      signedIn = false;
      current = false;
      viewGeneration++;
      bridge.handleChange();
    },
    stopHost: () => {
      hostRunning = false;
      bridge.handleChange();
    },
    bumpView: () => {
      viewGeneration++;
      pinned = makeContext();
      bridge.handleChange();
    },
    registerHost: () => ipc.register({ scope: "host" }) as Promise<{ ok: boolean; data?: { reference: string; environmentId: string } }>,
    registerThread: () => ipc.register({ seatId: "seat-a", threadId: threadA }) as Promise<{ ok: boolean; data?: { reference: string; environmentId: string } }>,
    http: (reference: string, path: string, query: [string, string][] = []) =>
      ipc.http({ id: randomUUID(), reference, method: "GET", segments: path.slice(1).split("/"), query }) as Promise<{
        ok: boolean; data?: { status: number; headers: [string, string][]; body: string };
      }>,
    open: async (reference: string, socketId = "sock-1") => {
      const res = await ipc.open({ id: socketId, reference, path: "ws" }) as { ok: boolean };
      assert.equal(res.ok, true);
      await until(() => events.some((event) => event.id === socketId && event.kind === "open"), "socket open");
      return socketId;
    },
    sendRpc: (reference: string, id: number, tag: string, payload: unknown, socketId = "sock-1") =>
      ipc.send({ id: socketId, reference, frame: JSON.stringify({ _tag: "Request", id: String(id), tag, payload }) }) as Promise<{ ok: boolean }>,
    sendFrame: (reference: string, frame: Record<string, unknown>, socketId = "sock-1") =>
      ipc.send({ id: socketId, reference, frame: JSON.stringify(frame) }) as Promise<{ ok: boolean }>,
    waitExit: async (id: number) => {
      await until(() => replies().some((frame) => frame._tag === "Exit" && String(frame.requestId) === String(id)), `exit ${id}`);
      return replies().find((frame) => frame._tag === "Exit" && String(frame.requestId) === String(id))!;
    },
    chunks: (id: number) =>
      replies()
        .filter((frame) => frame._tag === "Chunk" && String(frame.requestId) === String(id))
        .flatMap((frame) => frame.values as unknown[]),
  };
}

test("host-scoped registration reaches connected state with synthetic empty shell and zero thread/project engine queries", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease);

  const reg = await ui.registerHost();
  assert.equal(reg.ok, true);
  assert.ok(reg.data?.reference);
  assert.ok(reg.data?.environmentId);
  const { reference, environmentId } = reg.data!;

  // Idempotent re-registration returns the same registration.
  const regAgain = await ui.registerHost();
  assert.deepEqual(regAgain, reg);

  // Environment descriptor is admitted with narrowed host capabilities only.
  const envResp = await ui.http(reference, "/.well-known/t3/environment");
  assert.equal(envResp.ok, true);
  const envBody = JSON.parse(envResp.data!.body);
  assert.equal(envBody.environmentId, environmentId);
  assert.equal(envBody.orchestrationProtocolVersion, 2);
  assert.deepEqual(envBody.capabilities, { modelCatalogRefresh: true });

  // Session exposes orchestration:read + settings:write + providers:manage when built-in providers are allowed.
  const sessionResp = await ui.http(reference, "/api/auth/session");
  assert.equal(sessionResp.ok, true);
  const sessionBody = JSON.parse(sessionResp.data!.body);
  assert.equal(sessionBody.authenticated, true);
  assert.deepEqual(sessionBody.permissions, ["orchestration:read", "settings:write", "providers:manage"]);
  assert.deepEqual(sessionBody.scopes, sessionBody.permissions);
  for (const forbidden of ["orchestration:operate", "filesystem:read", "terminal:read", "terminal:operate", "source-control:write", "environment:maintain"]) {
    assert.ok(!sessionBody.permissions.includes(forbidden), `unexpected scope ${forbidden}`);
  }

  // GET /api/orchestration/shell is answered synthetically without querying the engine.
  const shellResp = await ui.http(reference, "/api/orchestration/shell");
  assert.equal(shellResp.ok, true);
  const shellBody = JSON.parse(shellResp.data!.body);
  assert.deepEqual(shellBody, STOCK_HOST_EMPTY_SHELL);
  strict(OrchestrationV2ShellHttpSnapshot)(shellBody);
  assert.ok(!host.httpPaths.includes("/api/orchestration/shell"), "host-scoped shell must not hit engine HTTP");

  // Open WS and subscribe to shell + server config.
  await ui.open(reference);
  assert.equal((await ui.sendRpc(reference, 1, "orchestration.subscribeShell", { requestCompletionMarker: true })).ok, true);
  await until(() => ui.chunks(1).length === 2, "synthetic shell chunk");
  const shellItems = ui.chunks(1);
  assert.deepEqual(shellItems, [
    { kind: "snapshot", snapshot: STOCK_HOST_EMPTY_SHELL },
    { kind: "synchronized", throughSequence: 0 },
  ]);
  for (const item of shellItems) {
    strict(OrchestrationV2ShellStreamItem)(item);
  }
  // Ack and Interrupt on synthetic shell are absorbed locally without hitting the engine socket.
  assert.equal((await ui.sendFrame(reference, { _tag: "Ack", requestId: "1" })).ok, true);
  assert.equal((await ui.sendFrame(reference, { _tag: "Interrupt", requestId: "1" })).ok, true);
  assert.equal(host.requests.length, 0, "synthetic subscribeShell must not reach engine socket");
  assert.equal(host.frames.length, 0, "Ack/Interrupt for synthetic subscribeShell must not reach engine socket");

  // subscribeServerConfig, server.getConfig, server.getSettings, server.refreshProviders, server.probe work.
  assert.equal((await ui.sendRpc(reference, 2, "subscribeServerConfig", {})).ok, true);
  await host.send("2", [{
    version: 1,
    type: "snapshot",
    config: rawConfig([rawProvider("codex"), rawProvider("claudeAgent"), rawProvider("grok")]),
  }]);
  await until(() => ui.chunks(2).length === 1, "config snapshot");
  const configEvent = ui.chunks(2)[0] as { config: Record<string, any> };
  decodeUnknownSync(ServerConfigStreamEvent)(configEvent);
  assert.equal(configEvent.config.environment.environmentId, environmentId);
  assert.deepEqual(configEvent.config.environment.capabilities, { modelCatalogRefresh: true });
  assert.equal(configEvent.config.cwd, "/");
  assert.ok(!Object.hasOwn(configEvent.config, "shellThreadFamilies"));
  assert.deepEqual(configEvent.config.settings.projectSettingsOverrides, {});
  assert.equal(configEvent.config.settings.enableProviderUpdateChecks, true);
  assert.deepEqual(configEvent.config.providers.map((p: { instanceId: string }) => p.instanceId), ["codex", "claudeAgent"]);
  assert.deepEqual(configEvent.config.managedPolicy.limits.providers.allowedDrivers, ["antigravity", "claudeAgent", "codex"]);

  assert.equal((await ui.sendRpc(reference, 3, "server.getConfig", {})).ok, true);
  await host.succeed("3", rawConfig([rawProvider("codex")]));
  const cfgExit = await ui.waitExit(3);
  assert.equal(cfgExit.exit._tag, "Success");
  assert.equal(cfgExit.exit.value.environment.environmentId, environmentId);

  assert.equal((await ui.sendRpc(reference, 4, "server.getSettings", {})).ok, true);
  await host.succeed("4", { enableProviderUpdateChecks: true });
  const settingsExit = await ui.waitExit(4);
  assert.equal(settingsExit.exit._tag, "Success");
  assert.equal(settingsExit.exit.value.enableProviderUpdateChecks, true);
  assert.deepEqual(settingsExit.exit.value.projectSettingsOverrides, {});

  assert.equal((await ui.sendRpc(reference, 5, "server.refreshProviders", { instanceId: "codex", fresh: true })).ok, true);
  await host.succeed("5", { providers: [rawProvider("codex"), rawProvider("grok")] });
  const refreshExit = await ui.waitExit(5);
  assert.equal(refreshExit.exit._tag, "Success");
  assert.deepEqual(refreshExit.exit.value.providers.map((p: { instanceId: string }) => p.instanceId), ["codex"]);

  assert.equal((await ui.sendRpc(reference, 6, "server.probe", {})).ok, true);
  await host.succeed("6", { serverTime: date });
  const probeExit = await ui.waitExit(6);
  assert.equal(probeExit.exit._tag, "Success");
  assert.deepEqual(probeExit.exit.value, { serverTime: date });
});

test("host-scoped registration withholds providers:manage and settings:write when policy allows no built-in providers", { timeout: 15_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease, { allowed: [] });
  const reg = await ui.registerHost();
  assert.equal(reg.ok, true);
  const sessionResp = await ui.http(reg.data!.reference, "/api/auth/session");
  assert.equal(sessionResp.ok, true);
  const session = JSON.parse(sessionResp.data!.body);
  assert.deepEqual(session.permissions, ["orchestration:read"]);
});

test("host-scoped registration refuses every thread, project, file, terminal, VCS, PR, schedule, attachment, secret, keybinding, and connector call with zero engine calls", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease);
  const reg = await ui.registerHost();
  assert.equal(reg.ok, true);
  const reference = reg.data!.reference;

  // connectorAuthorization is always aborted and refuses verification for host-scoped bindings.
  const connectorAuth = ui.bridge.connectorAuthorization();
  assert.equal(connectorAuth.signal.aborted, true);
  await assert.rejects(
    connectorAuth.verify({ userId: "user-owner-1", loginId: "login-owner-1", workspaceId: "ws-1", viewGeneration: 1, isCurrent: () => true }, false),
    /unavailable/,
  );

  // Thread HTTP routes are denied with zero engine HTTP calls.
  const httpCountBefore = host.httpPaths.length;
  assert.equal((await ui.http(reference, `/api/orchestration/threads/${encodeURIComponent(threadA)}/bounded`)).ok, false);
  assert.equal((await ui.http(reference, `/api/orchestration/threads/${encodeURIComponent(threadA)}/history`, [["cursor", "c1"]])).ok, false);
  assert.equal(host.httpPaths.length, httpCountBefore);

  await ui.open(reference);

  const deniedRpcs: Array<[string, Record<string, unknown>]> = [
    ["orchestration.dispatchCommand", { type: "thread.stop", commandId: "cmd-1", threadId: threadA }],
    ["orchestration.getThreadProjection", { threadId: threadA }],
    ["orchestration.subscribeThread", { threadId: threadA }],
    ["orchestration.getThreadFamily", { threadId: threadA }],
    ["orchestration.searchThread", { threadId: threadA, query: "hello" }],
    ["orchestration.forceStopThread", { threadId: threadA }],
    ["orchestration.getFullThreadDiff", { threadId: threadA, toTurnCount: 1 }],
    ["orchestration.getTurnDiff", { threadId: threadA, fromTurnCount: 0, toTurnCount: 1 }],
    ["orchestration.getTurnItem", { threadId: threadA, itemId: "item-1" }],
    ["orchestration.subscribeCommandOutput", { threadId: threadA, itemId: "item-1" }],
    ["orchestration.subscribePromptSuggestion", { threadId: threadA }],
    ["subscribeWorktreeSetup", { threadId: threadA }],
    ["projects.listEntries", { cwd: "/tmp/workspace-a" }],
    ["projects.searchEntries", { cwd: "/tmp/workspace-a", query: "a", limit: 10 }],
    ["projects.readFile", { cwd: "/tmp/workspace-a", relativePath: "README.md" }],
    ["projects.searchContents", { cwd: "/tmp/workspace-a", query: "a", limit: 10, caseSensitive: false, wholeWord: false, useRegex: false }],
    ["projects.listIgnoredFiles", { cwd: "/tmp/workspace-a" }],
    ["review.getBranchCommits", { cwd: "/tmp/workspace-a" }],
    ["review.getDiffPreview", { cwd: "/tmp/workspace-a" }],
    ["review.getDiffFileContents", { cwd: "/tmp/workspace-a", sourceKind: "working-tree", changeType: "change", baseRef: null, headRef: null, oldPath: "a.ts", newPath: "a.ts" }],
    ["subscribeTerminalMetadata", {}],
    ["terminal.open", { threadId: threadA, terminalId: "term-1", cwd: "/tmp/workspace-a" }],
    ["terminal.attach", { threadId: threadA, terminalId: "term-1" }],
    ["terminal.observe", { threadId: threadA, terminalId: "term-1" }],
    ["terminal.write", { threadId: threadA, terminalId: "term-1", data: "ls\n" }],
    ["terminal.resize", { threadId: threadA, terminalId: "term-1", cols: 80, rows: 24 }],
    ["terminal.clear", { threadId: threadA, terminalId: "term-1" }],
    ["terminal.close", { threadId: threadA, terminalId: "term-1" }],
    ["vcs.listRefs", { cwd: "/tmp/workspace-a" }],
    ["vcs.refreshBranch", { cwd: "/tmp/workspace-a" }],
    ["vcs.refreshStatus", { cwd: "/tmp/workspace-a" }],
    ["vcs.pull", { cwd: "/tmp/workspace-a" }],
    ["vcs.createRef", { cwd: "/tmp/workspace-a", refName: "feat/x" }],
    ["vcs.switchRef", { cwd: "/tmp/workspace-a", refName: "main" }],
    ["vcs.init", { cwd: "/tmp/workspace-a" }],
    ["subscribeVcsBranch", { cwd: "/tmp/workspace-a" }],
    ["subscribeVcsStatus", { cwd: "/tmp/workspace-a" }],
    ["git.runStackedAction", { cwd: "/tmp/workspace-a", actionId: "act-1", action: "commit" }],
    ["pullRequests.list", { projectId: "project-a", state: "open" }],
    ["pullRequests.listStats", { projectId: "project-a" }],
    ["pullRequests.filterOptions", { projectId: "project-a", kind: "labels" }],
    ["pullRequests.routing", { projectId: "project-a" }],
    ["pullRequests.summary", { projectId: "project-a", repository: "org/repo", number: 1 }],
    ["pullRequests.preview", { projectId: "project-a", repository: "org/repo", number: 1 }],
    ["pullRequests.detail", { projectId: "project-a", repository: "org/repo", number: 1 }],
    ["pullRequests.checks", { projectId: "project-a", repository: "org/repo", number: 1 }],
    ["pullRequests.stack", { projectId: "project-a", repository: "org/repo", number: 1 }],
    ["pullRequests.changeBreakdown", { projectId: "project-a", repository: "org/repo", number: 1 }],
    ["pullRequests.activity", { projectId: "project-a", repository: "org/repo", number: 1 }],
    ["pullRequests.threadComments", { projectId: "project-a", repository: "org/repo", number: 1 }],
    ["pullRequests.linkedThreads", { projectId: "project-a", repository: "org/repo", number: 1 }],
    ["pullRequests.diffFileContents", { projectId: "project-a", repository: "org/repo", number: 1, path: "a.ts" }],
    ["pullRequests.filesViewed", { projectId: "project-a", repository: "org/repo", number: 1 }],
    ["pullRequests.subscribeRefreshes", { projectId: "project-a" }],
    ["pullRequests.subscribeLinkedThreadRefreshes", { projectId: "project-a" }],
    ["scheduledTasks.subscribe", {}],
    ["scheduledTasks.upsert", { title: "t", prompt: "p", enabled: true, projectId: "project-a", threadId: threadA, runtimeMode: "auto", interactionMode: "default", workspaceStrategy: { type: "root" }, modelSelection: { instanceId: "codex", model: "m" }, schedule: { type: "interval", everyMs: 60000 } }],
    ["scheduledTasks.setEnabled", { id: "sched-1", enabled: false }],
    ["scheduledTasks.delete", { id: "sched-1" }],
    ["scheduledTasks.runNow", { id: "sched-1" }],
    ["attachments.createUploadUrl", { type: "file", name: "a.txt", mimeType: "text/plain", sizeBytes: 4 }],
    ["attachments.delete", { attachmentId: "upload-123" }],
    ["assets.createUrl", { resource: { _tag: "attachment", attachmentId: "upload-123" } }],
    ["secrets.answerRequest", { threadId: threadA, turnItemId: "item-1", answer: { type: "decline" } }],
    ["agentFeedback.answerRequest", { threadId: threadA, turnItemId: "item-1", answer: "decline" }],
    ["server.upsertKeybinding", { key: "cmd+k", command: "palette" }],
    ["server.removeKeybinding", { key: "cmd+k", command: "palette" }],
    ["server.getProviderRuntimeModeLimits", { instanceId: "codex", cwd: "/tmp/workspace-a" }],
    ["server.refreshProviders", { instanceId: "codex", cwd: "/tmp/workspace-a" }],
    ["server.updateSettings", { patch: { projectSettingsOverrides: { "project-a": { providerInstances: { codex: { enabled: false } } } } } }],
  ];

  let id = 1;
  for (const [tag, payload] of deniedRpcs) {
    const reqId = id++;
    assert.equal((await ui.sendRpc(reference, reqId, tag, payload)).ok, true, tag);
    const exit = await ui.waitExit(reqId);
    assert.equal(exit.exit._tag, "Failure", `expected ${tag} to fail on host-scoped binding`);
  }

  assert.deepEqual(host.requests, [], "zero denied requests may reach the engine socket");
  assert.deepEqual(ui.owner.calls, [], "zero denied requests may reach the owner engine session");
});

test("host-scoped registration runs provider auth, install, update, and allowlisted host-level server.updateSettings without threads", { timeout: 20_000 }, async (t) => {
  const binDir = mkdtempSync(join(tmpdir(), "cs-trusted-bin-"));
  t.after(() => rmSync(binDir, { recursive: true, force: true }));
  chmodSync(binDir, 0o700);
  const validBin = join(binDir, "codex-cli");
  writeFileSync(validBin, "#!/bin/sh\necho ok\n", { mode: 0o700 });
  chmodSync(validBin, 0o700);

  const redactedEnv = [{ name: "OPENAI_API_KEY", value: "sk-redacted-must-survive", sensitive: true }];
  const redactedLaunchArgs = ["--flag-redacted-must-survive"];
  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease, {
    initialSettings: {
      providerInstances: {
        codex: {
          driver: "codex",
          enabled: true,
          environment: redactedEnv,
          config: {
            enabled: true,
            launchArgs: redactedLaunchArgs,
            setupMode: "managed",
          },
        },
      },
    },
  });

  const reg = await ui.registerHost();
  assert.equal(reg.ok, true);
  const reference = reg.data!.reference;
  await ui.open(reference);

  // 1. Provider auth start + cancel works on host-scoped binding.
  assert.equal((await ui.sendRpc(reference, 1, "provider.auth.start", { instanceId: "codex" })).ok, true);
  const authExit = await ui.waitExit(1);
  assert.equal(authExit.exit._tag, "Success");
  strict(ProviderAuthState)(authExit.exit.value);
  assert.equal(authExit.exit.value.flowId, "flow-host-1");

  assert.equal((await ui.sendRpc(reference, 2, "provider.auth.cancel", { instanceId: "codex", flowId: "flow-host-1" })).ok, true);
  assert.equal((await ui.waitExit(2)).exit._tag, "Success");

  // 2. Provider install start + cancel works on host-scoped binding.
  assert.equal((await ui.sendRpc(reference, 3, "provider.install.start", { instanceId: "claudeAgent" })).ok, true);
  const installExit = await ui.waitExit(3);
  assert.equal(installExit.exit._tag, "Success");
  strict(ProviderInstallState)(installExit.exit.value);

  assert.equal((await ui.sendRpc(reference, 4, "provider.install.cancel", { instanceId: "claudeAgent", operationId: "op-host-1" })).ok, true);
  assert.equal((await ui.waitExit(4)).exit._tag, "Success");

  // 3. server.updateProvider works on host-scoped binding.
  assert.equal((await ui.sendRpc(reference, 5, "server.updateProvider", { provider: "codex", instanceId: "codex" })).ok, true);
  const updateProviderExit = await ui.waitExit(5);
  assert.equal(updateProviderExit.exit._tag, "Success");
  assert.deepEqual(updateProviderExit.exit.value.providers.map((p: { instanceId: string }) => p.instanceId), ["codex", "claudeAgent", "antigravity"]);

  // 4. Host-level server.updateSettings via upstream providerInstanceMutation (enabled + validated binaryPath).
  assert.equal((await ui.sendRpc(reference, 6, "server.updateSettings", {
    patch: {},
    providerInstanceMutation: {
      operation: "upsert",
      instanceId: "codex",
      instance: {
        driver: "codex",
        enabled: false,
        config: { binaryPath: validBin },
      },
    },
  })).ok, true);
  const setBinExit = await ui.waitExit(6);
  assert.equal(setBinExit.exit._tag, "Success");
  assert.doesNotMatch(JSON.stringify(setBinExit.exit.value), /sk-redacted-must-survive|--flag-redacted-must-survive|codex-cli/);
  const savedAfterSet = (ui.owner.storedSettings.providerInstances as Record<string, any>).codex;
  assert.equal(savedAfterSet.enabled, false);
  assert.equal(savedAfterSet.config.enabled, false);
  assert.ok(typeof savedAfterSet.config.binaryPath === "string" && savedAfterSet.config.binaryPath.endsWith("/codex-cli"));
  // Redacted fields are NEVER overwritten or stripped on the engine!
  assert.deepEqual(savedAfterSet.environment, redactedEnv);
  assert.deepEqual(savedAfterSet.config.launchArgs, redactedLaunchArgs);
  assert.equal(savedAfterSet.config.setupMode, "managed");

  // 5. Host-level server.updateSettings via patch.providerInstances toggling enabled only preserves binaryPath and redacted fields.
  assert.equal((await ui.sendRpc(reference, 7, "server.updateSettings", {
    patch: {
      providerInstances: {
        codex: { enabled: true },
      },
    },
  })).ok, true);
  assert.equal((await ui.waitExit(7)).exit._tag, "Success");
  const savedAfterEnable = (ui.owner.storedSettings.providerInstances as Record<string, any>).codex;
  assert.equal(savedAfterEnable.enabled, true);
  assert.ok(savedAfterEnable.config.binaryPath.endsWith("/codex-cli"), "toggling enabled must keep existing binaryPath");
  assert.deepEqual(savedAfterEnable.environment, redactedEnv);
  assert.deepEqual(savedAfterEnable.config.launchArgs, redactedLaunchArgs);

  // 6. Clearing binaryPath (null) preserves enabled and redacted fields.
  assert.equal((await ui.sendRpc(reference, 8, "server.updateSettings", {
    patch: {},
    providerInstanceMutation: {
      operation: "upsert",
      instanceId: "codex",
      instance: {
        driver: "codex",
        config: { binaryPath: null },
      },
    },
  })).ok, true);
  assert.equal((await ui.waitExit(8)).exit._tag, "Success");
  const savedAfterClear = (ui.owner.storedSettings.providerInstances as Record<string, any>).codex;
  assert.equal(savedAfterClear.enabled, true);
  assert.equal(savedAfterClear.config.binaryPath, undefined);
  assert.deepEqual(savedAfterClear.environment, redactedEnv);
  assert.deepEqual(savedAfterClear.config.launchArgs, redactedLaunchArgs);
  assert.equal(savedAfterClear.config.setupMode, "managed");

  // None of these hit the lease socket.
  assert.deepEqual(host.requests, []);
});

test("host-level server.updateSettings rejects forbidden fields, disallowed providers, unsafe binaryPath, and policy revocation mid-flight", { timeout: 20_000 }, async (t) => {
  const binDir = mkdtempSync(join(tmpdir(), "cs-bad-bin-"));
  t.after(() => rmSync(binDir, { recursive: true, force: true }));
  chmodSync(binDir, 0o700);
  const nonExecBin = join(binDir, "not-exec");
  writeFileSync(nonExecBin, "data", { mode: 0o600 });
  const worldWritableBin = join(binDir, "world-writable");
  writeFileSync(worldWritableBin, "#!/bin/sh\necho bad\n", { mode: 0o777 });
  chmodSync(worldWritableBin, 0o777);
  const validBin = join(binDir, "ok-bin");
  writeFileSync(validBin, "#!/bin/sh\necho ok\n", { mode: 0o700 });
  chmodSync(validBin, 0o700);

  // Unit check of stockHostProviderSettingsUpdate parser allowlist.
  const polluted = JSON.parse('{"patch":{"providerInstances":{"__proto__":{"enabled":true}}}}');
  assert.equal(stockHostProviderSettingsUpdate(polluted), null);
  assert.equal(stockHostProviderSettingsUpdate({ patch: { mcpServers: {} } }), null);
  assert.equal(stockHostProviderSettingsUpdate({ patch: { providerInstances: { acpRegistry: { enabled: true } } } }), null);
  assert.equal(stockHostProviderSettingsUpdate({ patch: { providerInstances: { codex: { enabled: true, environment: [] } } } }), null);
  assert.equal(stockHostProviderSettingsUpdate({ patch: { providerInstances: { codex: { enabled: true, config: { launchArgs: ["--x"] } } } } }), null);
  assert.equal(stockHostProviderSettingsUpdate({ patch: { providerInstances: { codex: { enabled: true, config: { setupMode: "managed" } } } } }), null);
  assert.equal(stockHostProviderSettingsUpdate({ patch: {}, providerInstanceMutation: { operation: "create", instanceId: "codex", instance: { driver: "codex", enabled: true } } }), null);
  assert.equal(stockHostProviderSettingsUpdate({ patch: {}, providerInstanceMutation: { operation: "remove", instanceId: "codex" } }), null);
  assert.equal(stockHostProviderSettingsUpdate({ patch: {}, providerInstanceMutation: { operation: "upsert", instanceId: "codex", instance: { driver: "claudeAgent", enabled: true } } }), null);
  assert.equal(stockHostProviderSettingsUpdate({ patch: { textGenerationModelSelection: { instanceId: "codex", model: "m" } }, providerInstanceMutation: { operation: "upsert", instanceId: "codex", instance: { driver: "codex", enabled: false } } }), null);

  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease, { allowed: ["codex", "claudeAgent"] });
  const reg = await ui.registerHost();
  assert.equal(reg.ok, true);
  const reference = reg.data!.reference;
  await ui.open(reference);

  const rejectedPayloads: Array<[string, Record<string, unknown>]> = [
    ["environment", { patch: {}, providerInstanceMutation: { operation: "upsert", instanceId: "codex", instance: { driver: "codex", enabled: true, environment: [{ name: "K", value: "V", sensitive: true }] } } }],
    ["launchArgs", { patch: {}, providerInstanceMutation: { operation: "upsert", instanceId: "codex", instance: { driver: "codex", config: { launchArgs: ["--danger"] } } } }],
    ["setupMode", { patch: {}, providerInstanceMutation: { operation: "upsert", instanceId: "codex", instance: { driver: "codex", config: { setupMode: "managed" } } } }],
    ["mcpServers", { patch: { mcpServers: { bad: { command: "sh" } } } }],
    ["unknown top-level key", { patch: { providerInstances: { codex: { enabled: true } } }, extraKey: true }],
    ["unknown instance key", { patch: { providerInstances: { codex: { enabled: true, displayName: "Hacked" } } } }],
    ["unknown config key", { patch: { providerInstances: { codex: { config: { binaryPath: validBin, extra: 1 } } } } }],
    ["non-built-in provider", { patch: { providerInstances: { customProvider: { enabled: true } } } }],
    ["disallowed built-in provider", { patch: { providerInstances: { antigravity: { enabled: true } } } }],
    ["relative binaryPath", { patch: { providerInstances: { codex: { config: { binaryPath: "bin/codex" } } } } }],
    ["traversal binaryPath", { patch: { providerInstances: { codex: { config: { binaryPath: "/usr/bin/../bin/codex" } } } } }],
    ["nonexistent binaryPath", { patch: { providerInstances: { codex: { config: { binaryPath: join(binDir, "missing") } } } } }],
    ["non-executable binaryPath", { patch: { providerInstances: { codex: { config: { binaryPath: nonExecBin } } } } }],
    ["world-writable binaryPath", { patch: { providerInstances: { codex: { config: { binaryPath: worldWritableBin } } } } }],
  ];

  let reqId = 1;
  for (const [label, payload] of rejectedPayloads) {
    const id = reqId++;
    assert.equal((await ui.sendRpc(reference, id, "server.updateSettings", payload)).ok, true, label);
    const exit = await ui.waitExit(id);
    assert.equal(exit.exit._tag, "Failure", `expected rejection for ${label}`);
  }
  assert.equal(ui.owner.named("server.updateSettings").length, 0, "no rejected payload may write to the engine");

  // Policy revocation mid-flight (during server.getSettings await) aborts before server.updateSettings!
  const releaseGetSettings = ui.owner.hold("server.getSettings");
  const midId = reqId++;
  const inflight = ui.sendRpc(reference, midId, "server.updateSettings", {
    patch: { providerInstances: { codex: { enabled: false } } },
  });
  await until(() => ui.owner.named("server.getSettings").length === 1, "getSettings reached");
  ui.writePolicy(["claudeAgent"]);
  releaseGetSettings();
  await inflight;
  const midExit = await ui.waitExit(midId);
  assert.equal(midExit.exit._tag, "Failure");
  assert.equal(ui.owner.named("server.updateSettings").length, 0, "revoked provider must never reach engine updateSettings");
});

test("local-owner thread-scoped binding supports both host-level provider settings and projectSettingsOverrides intact", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const projectWrites: Array<[string, boolean | null]> = [];
  const ui = createHostHarness(t, host.lease, {
    writeProviderOverride: (provider, enabled) => { projectWrites.push([provider, enabled]); },
    initialSettings: {
      providerInstances: {
        codex: { driver: "codex", enabled: true, config: { enabled: true } },
      },
    },
  });

  const reg = await ui.registerThread();
  assert.equal(reg.ok, true);
  const reference = reg.data!.reference;
  await ui.open(reference);

  // Prime providerOverrides via subscribeServerConfig snapshot.
  assert.equal((await ui.sendRpc(reference, 1, "subscribeServerConfig", {})).ok, true);
  await host.send("1", [{
    version: 1,
    type: "snapshot",
    config: rawConfig([rawProvider("codex"), rawProvider("claudeAgent")], {
      projectSettingsOverrides: {
        "project-a": { providerInstances: { codex: { enabled: true } } },
      },
    }),
  }]);
  await until(() => ui.chunks(1).length === 1, "thread config snapshot");

  // 1. Existing projectSettingsOverrides write still works 100% intact.
  assert.equal((await ui.sendRpc(reference, 2, "server.updateSettings", {
    patch: {
      projectSettingsOverrides: {
        "project-a": { providerInstances: { codex: { enabled: false } } },
      },
    },
  })).ok, true);
  const projExit = await ui.waitExit(2);
  assert.equal(projExit.exit._tag, "Success");
  assert.deepEqual(projectWrites, [["codex", false]]);

  // 2. Host-level provider mutation also works on local-owner thread-scoped binding.
  assert.equal((await ui.sendRpc(reference, 3, "server.updateSettings", {
    patch: {},
    providerInstanceMutation: {
      operation: "upsert",
      instanceId: "codex",
      instance: { driver: "codex", enabled: false },
    },
  })).ok, true);
  const hostExit = await ui.waitExit(3);
  assert.equal(hostExit.exit._tag, "Success");
  assert.equal((ui.owner.storedSettings.providerInstances as Record<string, any>).codex.enabled, false);
});

test("viewer, relayed, foreign-owner, non-owner, keyless, malformed, and post-signout contexts are refused fail-closed", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);

  // Binding invariant checks: host-scoped can never be confused with thread-scoped.
  assert.equal(isHostScopedStockBinding(makeHostBinding()), true);
  assert.equal(isAdmittedHostScopedStockBinding(makeHostBinding()), true);
  assert.equal(isHostScopedStockBinding(makeThreadBinding()), false);
  assert.equal(isAdmittedHostScopedStockBinding(makeThreadBinding()), false);
  assert.equal(sameStockBinding(makeHostBinding(), makeThreadBinding()), false);

  const invalidHostScopes: Array<[string, StockBinding]> = [
    ["viewer role", makeHostBinding({ role: "viewer" })],
    ["member role", makeHostBinding({ role: "member" })],
    ["admin role", makeHostBinding({ role: "admin" })],
    ["localOwner false", makeHostBinding({ localOwner: false })],
    ["canWrite false", makeHostBinding({ canWrite: false })],
    ["keyless", makeHostBinding({ keyId: undefined })],
    ["empty keyId", makeHostBinding({ keyId: "  " })],
    ["foreign owner", makeHostBinding({ ownerId: "user-other" })],
    ["wrong workspace", makeHostBinding({ workspaceId: "ws-other" })],
    ["non-local engineId", makeHostBinding({ engineId: engineEnvironmentId })],
    ["non-empty threadId", makeHostBinding({ threadId: threadA })],
    ["non-empty projectId", makeHostBinding({ projectId: "project-a" })],
    ["non-empty seatId", makeHostBinding({ seatId: "seat-a" })],
    ["workspaceRoot set", makeHostBinding({ workspaceRoot: "/tmp/ws" })],
    ["allowTerminal true", makeHostBinding({ allowTerminal: true })],
    ["allowAcceptAlways true", makeHostBinding({ allowAcceptAlways: true })],
    ["kind thread", { ...makeHostBinding(), kind: "thread" }],
  ];

  for (const [label, badScope] of invalidHostScopes) {
    const ui = createHostHarness(t, host.lease, { hostBinding: badScope });
    const reg = await ui.registerHost();
    assert.equal(reg.ok, false, `must reject host registration for ${label}`);
  }

  // Relayed / missing resolveHostBinding refuses host registration.
  {
    const ui = createHostHarness(t, host.lease, { omitHostResolver: true });
    assert.equal((await ui.registerHost()).ok, false);
  }

  // RemoteStockSession cannot accept host-scoped registration or host-level provider settings.
  {
    const remote = new RemoteStockSession({
      scope: makeThreadBinding({ localOwner: false, role: "member" }),
      getLease: () => host.lease,
      current: () => true,
      resolve: async () => makeThreadBinding({ localOwner: false, role: "member" }),
      watch: () => () => {},
      send: async () => {},
      revoke: () => {},
      dispatchCommand: async () => ({ sequence: 1 }),
    });
    t.after(() => remote.close());
    // RemoteStockSession ignores caller register payloads and binds only its fixed thread scope,
    // and lacks resolveHostBinding / providerSetup entirely.
    const hostRegReply = await remote.invoke("register", { scope: "host" });
    if (hostRegReply.ok) {
      const ref = (hostRegReply.data as { reference: string }).reference;
      const openReply = await remote.invoke("open", { reference: ref, id: "s1", path: "ws" });
      assert.equal(openReply.ok, true);
    }
    assert.equal(host.requests.length, 0);
  }

  // Post-signout and host-stop immediately invalidate an active host-scoped registration.
  {
    const ui = createHostHarness(t, host.lease);
    const reg = await ui.registerHost();
    assert.equal(reg.ok, true);
    const reference = reg.data!.reference;
    await ui.open(reference);

    ui.signOut();
    assert.equal((await ui.http(reference, "/api/auth/session")).ok, false);
    assert.equal((await ui.http(reference, "/api/orchestration/shell")).ok, false);
    assert.equal((await ui.registerHost()).ok, false);
    assert.ok(ui.events.some((event) => event.kind === "reset"));
  }
});

test("DesktopHost.resolveStockHostBinding and authorizeStockSettings verify owner, enrollment, control key, and live policy with zero threads", { timeout: 20_000 }, async (t) => {
  const rootDir = mkdtempSync(join(tmpdir(), "cs-desktop-host-scope-"));
  const dataDir = join(rootDir, "desktop");
  const stateDir = join(rootDir, "broker");
  const workspaceRoot = join(rootDir, "workspace");
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  chmodSync(stateDir, 0o700);
  mkdirSync(workspaceRoot, { recursive: true });
  t.after(() => rmSync(rootDir, { recursive: true, force: true }));

  const ownerUserId = randomUUID();
  const ownerAuthToken = randomUUID();
  const policy = {
    ...createDefaultHostPolicy(),
    allowed_providers: ["codex", "claudeAgent"],
    allowed_workspace_roots: [workspaceRoot],
  };
  const broker = new HostBroker({
    stateDir,
    embeddedWorkspace: workspaceRoot,
    ownerUserId,
    engineAdapter: new EngineAdapter({ transport: { async call<T>() { return {} as T; } } }),
    initialPolicy: policy,
    relayTicketVerifyJwks: { keys: [generateRelayTicketSigningKey().publicJwk] },
  });
  persistTestHostEnrollment(stateDir, broker);
  broker.updateLocalPolicy(policy);
  const ownerSocketPath = join(stateDir, "owner.sock");
  const server = new BrokerIpcServer({
    broker,
    ownerSocketPath,
    bridgeSocketPath: join(stateDir, "bridge.sock"),
    ownerAuthToken,
  });
  await server.start();
  t.after(async () => {
    await server.close();
    broker.close();
  });

  const publicConfig = { apiUrl: "https://api.commonswarm.example", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" };
  const safeStorage = {
    isEncryptionAvailable: () => true,
    encryptString: (s: string) => Buffer.from(s),
    decryptString: (b: Buffer) => b.toString(),
  };
  const keys = new InstallationControlKeys(new EncryptedDesktopCredentialStore({
    dataDir, platform: "darwin", safeStorage, fileName: "installation-control.vault.json",
  }), publicConfig.apiUrl);
  const key = keys.getOrCreate(ownerUserId);
  const { deviceId, deviceGeneration, identityPubEd25519 } = broker.identity;
  keys.rememberPairing(ownerUserId, key.keyId, { deviceId, deviceGeneration, identityPubEd25519 });
  broker.approveControlKey({
    key_id: key.keyId,
    algorithm: "ecdsa-p256",
    public_key: key.publicKeyP256,
    fingerprint_sha256: key.fingerprintSha256,
    label: "Test installation",
  });

  let hostRunning = true;
  let clockMs = 1_700_000_000_000;
  let memberReadCount = 0;
  let holdNextMemberRead: ReturnType<typeof deferred<Record<string, unknown>>> | null = null;
  const activeWorkspaceId = randomUUID();
  let activeMemberRole: "owner" | "admin" | "member" | "viewer" | null = "owner";
  let activeMemberRevokedAt: string | null = null;
  const host = new DesktopHost({
    config: publicConfig,
    dataDir,
    safeStorage,
    platform: "darwin",
    nowMs: () => clockMs,
    openExternal: () => {},
    getMainFrame: () => ({ url: DESKTOP_APP_ORIGIN + "/index.html" }),
    autoStartEmbeddedHost: false,
    embeddedHost: {
      stateDir,
      getBundledEngineManifest: () => null,
      getStatus: () => ({
        mode: "embedded",
        state: hostRunning ? "running" : "stopped",
        ownerUserId,
        deviceId,
        deviceGeneration,
      }),
      stop: async () => {},
      getVerifiedOwnerSocketPath: () => (hostRunning ? ownerSocketPath : null),
      getOwnerAuthToken: () => (hostRunning ? ownerAuthToken : null),
    } as unknown as EmbeddedHostSupervisor,
  });
  t.after(async () => { await host.destroy(); });

  // Stub cloud membership read on DesktopHost's live connection so production resolveStockHostBinding
  // exercises real active-workspace role verification.
  (host as unknown as {
    connection: {
      read: (
        pinned: PinnedAccountContext,
        req: { resource: string; workspaceId?: string },
      ) => Promise<Record<string, unknown>>;
    };
  }).connection.read = async (_pinned, req) => {
    if (req.resource === "members" && req.workspaceId === activeWorkspaceId) {
      memberReadCount += 1;
      if (holdNextMemberRead) {
        const held = holdNextMemberRead;
        holdNextMemberRead = null;
        return await held.promise;
      }
      return {
        members: activeMemberRole
          ? [{ user_id: ownerUserId, role: activeMemberRole, revoked_at: activeMemberRevokedAt }]
          : [],
      };
    }
    return { members: [] };
  };

  // Signed in with NO workspace selected fails closed (no active workspace owner role).
  await host.accounts.commitSignedInSession({
    accessToken: "tok",
    refreshToken: "ref",
    expiresAt: Date.now() / 1000 + 3600,
    user: { id: ownerUserId, email: null, displayName: "Owner" },
  });
  const pinnedNoWorkspace = host.accounts.pinContext()!;
  assert.equal(pinnedNoWorkspace.workspaceId, null);
  assert.equal(await host.resolveStockHostBinding(pinnedNoWorkspace, AbortSignal.timeout(5_000)), null);

  // Select active workspace and verify non-owner / revoked roles are rejected fail-closed.
  host.accounts.setActiveWorkspace(activeWorkspaceId);
  const pinnedOwner = host.accounts.pinContext()!;
  assert.equal(pinnedOwner.workspaceId, activeWorkspaceId);

  for (const deniedRole of ["viewer", "member", "admin", null] as const) {
    activeMemberRole = deniedRole;
    assert.equal(
      await host.resolveStockHostBinding(pinnedOwner, AbortSignal.timeout(5_000)),
      null,
      `resolveStockHostBinding must reject workspace role=${String(deniedRole)}`,
    );
  }
  activeMemberRole = "owner";
  activeMemberRevokedAt = "2026-12-10T00:00:00Z";
  assert.equal(
    await host.resolveStockHostBinding(pinnedOwner, AbortSignal.timeout(5_000)),
    null,
    "resolveStockHostBinding must reject revoked workspace owner",
  );
  activeMemberRevokedAt = null;

  const binding = await host.resolveStockHostBinding(pinnedOwner, AbortSignal.timeout(5_000));
  assert.ok(binding, "local device owner with active workspace owner role resolves host-scoped binding with zero threads");
  assert.equal(isAdmittedHostScopedStockBinding(binding), true);
  assert.equal(binding.ownerId, ownerUserId);
  assert.equal(binding.workspaceId, activeWorkspaceId);
  assert.equal(binding.keyId, key.keyId);
  assert.deepEqual(binding.allowedProviders, ["codex", "claudeAgent"]);

  const access = await host.authorizeStockSettings(pinnedOwner, binding, true, AbortSignal.timeout(5_000));
  assert.deepEqual(access, { allowedProviders: ["codex", "claudeAgent"], projectSettingsAllowed: false });

  // Read-only calls within <=2s reuse the fenced members cache; writes ALWAYS bypass it.
  const readsAfterWrite = memberReadCount;
  clockMs += 500;
  const cachedReadBinding = await host.resolveStockHostBinding(pinnedOwner, AbortSignal.timeout(5_000), { bypassCache: false });
  assert.ok(cachedReadBinding);
  assert.equal(memberReadCount, readsAfterWrite, "read-only resolveStockHostBinding reuses <=2s members cache");
  const readOnlyAccess = await host.authorizeStockSettings(pinnedOwner, binding, false, AbortSignal.timeout(5_000));
  assert.deepEqual(readOnlyAccess, { allowedProviders: ["codex", "claudeAgent"], projectSettingsAllowed: false });
  assert.equal(memberReadCount, readsAfterWrite, "read-only authorizeStockSettings reuses <=2s members cache");
  await host.authorizeStockSettings(pinnedOwner, binding, true, AbortSignal.timeout(5_000));
  assert.equal(memberReadCount, readsAfterWrite + 1, "write authorizeStockSettings must bypass members cache");

  // Older delayed owner read completing AFTER a newer viewer downgrade AND TTL expiry must NEVER resurrect owner authority.
  const delayedOwnerRead = deferred<Record<string, unknown>>();
  holdNextMemberRead = delayedOwnerRead;
  const readsBeforeRace = memberReadCount;
  const olderCall = host.resolveStockHostBinding(pinnedOwner, AbortSignal.timeout(5_000), { bypassCache: true });
  await until(() => memberReadCount === readsBeforeRace + 1, "older members read in flight");
  activeMemberRole = "viewer";
  assert.equal(await host.resolveStockHostBinding(pinnedOwner, AbortSignal.timeout(5_000), { bypassCache: true }), null);
  clockMs += 2_500; // expire cached viewer snapshot while retaining monotonic high-water seq
  delayedOwnerRead.resolve({ members: [{ user_id: ownerUserId, role: "owner", revoked_at: null }] });
  assert.equal(await olderCall, null, "stale older owner read must fail closed after viewer downgrade + TTL expiry");
  assert.equal(
    await host.resolveStockHostBinding(pinnedOwner, AbortSignal.timeout(5_000), { bypassCache: false }),
    null,
    "expired high-water fence must prevent stale owner resurrection",
  );
  activeMemberRole = "owner";

  // Downgrading the workspace role to viewer fails closed immediately on reauthorization.
  activeMemberRole = "viewer";
  await assert.rejects(host.authorizeStockSettings(pinnedOwner, binding, true, AbortSignal.timeout(5_000)), /changed/);
  assert.equal(await host.resolveStockHostBinding(pinnedOwner, AbortSignal.timeout(5_000)), null);
  activeMemberRole = "owner";

  // Thread-only methods refuse host-scoped binding directly on DesktopHost too.
  await assert.rejects(host.watchStockBinding(binding, AbortSignal.timeout(1_000), () => {}), /unavailable/);
  await assert.rejects(host.dispatchStockCommand(binding, { type: "thread.stop" }, AbortSignal.timeout(1_000)), /unavailable/);
  await assert.rejects(host.writeStockSchedule(pinnedOwner, binding, "scheduledTasks.delete", { id: "x" }, AbortSignal.timeout(1_000)), /unavailable/);
  await assert.rejects(host.writeStockProviderOverride(pinnedOwner, binding, "codex", false, AbortSignal.timeout(1_000)), /unavailable/);

  // Policy change invalidates existing binding authority check and reflects live policy on re-resolve.
  broker.updateLocalPolicy({ ...policy, allowed_providers: ["claudeAgent"] });
  await assert.rejects(host.authorizeStockSettings(pinnedOwner, binding, true, AbortSignal.timeout(5_000)), /changed/);
  const updated = await host.resolveStockHostBinding(pinnedOwner, AbortSignal.timeout(5_000));
  assert.deepEqual(updated?.allowedProviders, ["claudeAgent"]);

  // Stopped host fails closed.
  hostRunning = false;
  assert.equal(await host.resolveStockHostBinding(pinnedOwner, AbortSignal.timeout(5_000)), null);
  hostRunning = true;

  // Switching to a foreign account refuses host-scoped binding.
  await host.accounts.commitSignedInSession({
    accessToken: "tok-other",
    refreshToken: "ref-other",
    expiresAt: Date.now() / 1000 + 3600,
    user: { id: randomUUID(), email: null, displayName: "Other" },
  });
  host.accounts.setActiveWorkspace(activeWorkspaceId);
  const foreignPinned = host.accounts.pinContext()!;
  assert.equal(await host.resolveStockHostBinding(foreignPinned, AbortSignal.timeout(5_000)), null);
});

test("renderer stock-ipc falls back to host-scoped registration on stock settings routes with no seat selected", { timeout: 15_000 }, async (t) => {
  assert.equal(isStockSettingsRoutePath("/settings/providers"), true);
  assert.equal(isStockSettingsRoutePath("/settings/appearance"), true);
  assert.equal(isStockSettingsRoutePath("/settings/keybindings"), true);
  assert.equal(isStockSettingsRoutePath("/settings/workspace"), false);
  assert.equal(isStockSettingsRoutePath("/settings/hosts"), false);
  assert.equal(isStockSettingsRoutePath("/settings/accounts"), false);
  assert.equal(isStockSettingsRoutePath("/company/channels"), false);

  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease);
  const routeListeners = new Map<string, Set<() => void>>();
  const releasedRefs: string[] = [];
  let holdRegister: ReturnType<typeof deferred<{ ok: true; data: { reference: string; environmentId: string } }>> | null = null;
  const wrappedIpc = {
    ...ui.ipc,
    register: async (payload: { seatId: string; threadId: string } | { scope: "host" }) => {
      if (holdRegister) {
        const pending = holdRegister;
        holdRegister = null;
        return pending.promise;
      }
      return ui.ipc.register(payload);
    },
    release: async (input: { reference: string }) => {
      releasedRefs.push(input.reference);
      return ui.ipc.release(input);
    },
  };
  const locationObj = { protocol: "app:", host: "commonswarm", pathname: "/index.html", hash: "#/company/channels" };
  const historyObj = {
    pushState(_state: unknown, _title: string, url?: string | URL | null) {
      if (typeof url === "string") {
        if (url.startsWith("#")) {
          locationObj.hash = url;
        } else {
          locationObj.hash = "";
          locationObj.pathname = url;
        }
      }
    },
    replaceState(_state: unknown, _title: string, url?: string | URL | null) {
      if (typeof url === "string") {
        if (url.startsWith("#")) {
          locationObj.hash = url;
        } else {
          locationObj.hash = "";
          locationObj.pathname = url;
        }
      }
    },
  };
  const rendererWindow = {
    location: locationObj,
    history: historyObj,
    commonswarmStock: wrappedIpc,
    addEventListener: (type: string, fn: () => void) => {
      if (!routeListeners.has(type)) routeListeners.set(type, new Set());
      routeListeners.get(type)!.add(fn);
    },
    removeEventListener: (type: string, fn: () => void) => {
      routeListeners.get(type)?.delete(fn);
    },
  };
  Object.defineProperty(globalThis, "window", { value: rendererWindow, configurable: true });
  t.after(() => {
    setStockContextScopeKey("");
    releaseStockSeat();
    Reflect.deleteProperty(globalThis, "window");
  });

  const scopeA = JSON.stringify(["login-a", "ws-1", 1]);
  const scopeB = JSON.stringify(["login-b", "ws-2", 2]);
  setStockContextScopeKey("");

  const observed: Array<string | undefined> = [];
  const stopObserve = observeStockEnvironment((id) => observed.push(id), { allowHostFallback: true });
  t.after(() => stopObserve());

  // With empty scopeKey (signed out), even on /settings/providers nothing registers.
  rendererWindow.location.hash = "#/settings/providers";
  for (const fn of routeListeners.get("hashchange") ?? []) fn();
  assert.equal(readStockEnvironment(), undefined);
  assert.equal(await selectStockHost(), false);

  // Set live scopeA and navigate to /company/channels: nothing registered.
  rendererWindow.location.hash = "#/company/channels";
  setStockContextScopeKey(scopeA);
  assert.equal(readStockEnvironment(), undefined);
  assert.equal(readStockEnvironmentKind(), undefined);

  // Navigate to #/settings/providers with no seat selected: auto-registers host scope!
  rendererWindow.location.hash = "#/settings/providers";
  for (const fn of routeListeners.get("hashchange") ?? []) fn();
  await until(() => readStockEnvironment() !== undefined, "host fallback registered");
  assert.equal(readStockEnvironmentKind(), "host");
  assert.match(readStockMarker() ?? "", /^commonswarm-host-managed:/);

  // Fetch synthetic empty shell over stockFetch + open socket & subscribeShell.
  const shellResp = await stockFetch(root + "/api/orchestration/shell", {
    headers: { Authorization: `Bearer ${readStockMarker()}` },
  });
  assert.equal(shellResp.status, 200);
  assert.deepEqual(await shellResp.json(), STOCK_HOST_EMPTY_SHELL);

  const socket = stockSocket(readStockSocketUrl(readStockEnvironment()!));
  const opened = deferred();
  socket.addEventListener("open", () => opened.resolve(), { once: true });
  await opened.promise;
  const received = deferred<string>();
  socket.addEventListener("message", (event) => received.resolve(String((event as MessageEvent).data)), { once: true });
  socket.send(JSON.stringify({ _tag: "Request", id: "1", tag: "orchestration.subscribeShell", payload: { requestCompletionMarker: true } }));
  const wire = JSON.parse(await received.promise);
  assert.equal(wire._tag, "Chunk");
  assert.deepEqual(wire.values, [
    { kind: "snapshot", snapshot: STOCK_HOST_EMPTY_SHELL },
    { kind: "synchronized", throughSequence: 0 },
  ]);
  socket.close();

  // Direct history.pushState out of Settings synchronously releases host registration with zero poll delay!
  const beforePushRef = readStockMarker()?.split(":")[1];
  assert.ok(beforePushRef);
  rendererWindow.history.pushState(null, "", "/company/channels");
  assert.equal(readStockEnvironment(), undefined, "pushState out of Settings must release synchronously");
  assert.equal(readStockEnvironmentKind(), undefined);
  assert.equal(readStockMarker(), null);
  assert.ok(releasedRefs.includes(beforePushRef!));

  // Direct history.pushState back into /settings/providers re-registers cleanly.
  rendererWindow.history.pushState(null, "", "/settings/providers");
  await until(() => readStockEnvironment() !== undefined, "pushState into settings re-registers host");
  assert.equal(readStockEnvironmentKind(), "host");

  // Navigate away to company settings (/settings/workspace): automatic host fallback releases.
  rendererWindow.location.hash = "#/settings/workspace";
  for (const fn of routeListeners.get("hashchange") ?? []) fn();
  assert.equal(readStockEnvironment(), undefined);
  assert.equal(readStockEnvironmentKind(), undefined);

  // Delayed host registration response resolving AFTER an account switch exposes zero stale registration
  // and immediately releases the stale reference.
  rendererWindow.location.hash = "#/company/channels";
  const delayed = deferred<{ ok: true; data: { reference: string; environmentId: string } }>();
  holdRegister = delayed;
  const pendingSelect = selectStockHost(scopeA);
  // Account switches synchronously to scopeB while register() is still in flight!
  setStockContextScopeKey(scopeB);
  assert.equal(readStockEnvironment(), undefined);
  assert.equal(readStockEnvironmentKind(), undefined);
  delayed.resolve({ ok: true, data: { reference: "stale-host-ref-from-scope-a", environmentId: "scoped-stale-host-a" } });
  assert.equal(await pendingSelect, false);
  assert.equal(readStockEnvironment(), undefined, "delayed register from old scope must never surface");
  assert.equal(readStockEnvironmentKind(), undefined);
  assert.equal(readStockMarker(), null);
  assert.ok(releasedRefs.includes("stale-host-ref-from-scope-a"), "stale delayed host registration must be released");

  // Explicit selectStockHost under live scopeB works and is replaced cleanly by selectStockSeat.
  assert.equal(await selectStockHost(scopeB), true);
  assert.equal(readStockEnvironmentKind(), "host");
  const hostEnvId = readStockEnvironment();
  assert.equal(await selectStockSeat("seat-a", threadA, scopeB), true);
  assert.equal(readStockEnvironmentKind(), "seat");
  assert.notEqual(readStockEnvironment(), hostEnvId);

  // Leaving settings route does not drop an explicit seat selection.
  rendererWindow.location.hash = "#/company/channels";
  syncStockHostFallback();
  assert.equal(readStockEnvironmentKind(), "seat");

  // Background / failed desired seats (foreground: false) must NOT suppress automatic host fallback on /settings/providers,
  // and syncing background seats while on /settings/providers must NOT release active host fallback.
  releaseStockSeat();
  rendererWindow.location.hash = "#/settings/providers";
  await syncLocalStockSeats([{ seatId: "seat-a", threadId: threadA, label: "Builder" }], scopeB);
  syncStockHostFallback();
  await until(() => readStockEnvironmentKind() === "host", "host fallback registers despite desired background/failed seats");
  const activeHostEnvId = readStockEnvironment();
  assert.ok(activeHostEnvId);
  await syncLocalStockSeats([{ seatId: "seat-a", threadId: threadA, label: "Builder" }], scopeB);
  assert.equal(readStockEnvironmentKind(), "host", "background syncLocalStockSeats must preserve active host fallback");
  assert.equal(readStockEnvironment(), activeHostEnvId);
  assert.ok(readLocalStockEnvironments().some((e) => e.kind === "host" && e.foreground));
});
