import assert from "node:assert/strict";
import { ManagedPolicySummary } from "../packages/upstream-orchestration/src/generated/contracts/managedPolicy.ts";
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
  cleanStockValue, isAdmittedHostScopedStockBinding, isHostScopedStockBinding, sameStockBinding, scopedAcpResult,
  scopedIssueResult, scopedLocalOwnerSettingsPatch, scopedRpcInput, scopedToolsResult, scopedWorkflowValue, stockDisposition,
  STOCK_HOST_EMPTY_SHELL, type StockBinding,
} from "../../src/host/broker/stock-scope.ts";
import {
  stockHostProviderSettingsUpdate, stockOwnerRpcAdmits,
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
import type { StockOwnerRpcPort } from "../../src/host/broker/stock-engine-bridge.ts";
import { createStockOwnerRpcPort } from "../apps/desktop/src/stock-owner-rpc-port.ts";
import {
  isStockSettingsRoutePath, isStockUsageRoutePath, isStockWorkflowsRoutePath, observeStockEnvironment, readLocalStockEnvironments,
  readStockEnvironment, readStockEnvironmentKind, readStockMarker, readStockSocketUrl, releaseStockSeat,
  selectStockHost, selectStockSeat, setStockContextScopeKey, stockFetch, stockSocket, syncLocalStockSeats,
  syncStockHostFallback,
} from "../apps/web/src/upstream-shims/lib/stock-ipc.ts";
import {
  OrchestrationV2ShellHttpSnapshot, OrchestrationV2ShellStreamItem,
} from "../packages/upstream-orchestration/src/generated/contracts/orchestrationV2.ts";
import { ProviderAuthState, ProviderInstallState } from "../packages/upstream-orchestration/src/generated/contracts/providerSetup.ts";
import { ServerConfigStreamEvent } from "../packages/upstream-orchestration/src/generated/contracts/server.ts";
import { DatabaseStorageStatus } from "../packages/upstream-orchestration/src/generated/contracts/settings.ts";
import { WorkflowCounts, WorkflowRunDetail, WorkflowRunsUpdate } from "../packages/upstream-orchestration/src/generated/contracts/workflow.ts";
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
          "diagnostics:read",
          "preview:operate",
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
  const extra = new Map<string, (params: Record<string, unknown>) => unknown>();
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
        const reply = extra.get(method);
        if (reply) return reply(params) as T;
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
    reply: (method: string, reply: (params: Record<string, unknown>) => unknown) => { extra.set(method, reply); },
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
  readonly withOwnerRpc?: boolean;
  /** Wires the owner settings port (MCP sign-in, ACP registry) with this ACP agent allowlist. */
  readonly ownerRpc?: { readonly acpAgents: readonly string[] };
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
    const acp = options.ownerRpc ? { allowedAcpAgents: [...options.ownerRpc.acpAgents] } : {};
    if (isHostScopedStockBinding(scope)) {
      return { allowedProviders: [...allowed], projectSettingsAllowed: false, ...acp };
    }
    return { workspaceRoot: scope.workspaceRoot, allowedProviders: [...allowed], projectSettingsAllowed: true, ...acp };
  };
  let ownerLive = true;
  const realOwnerRpc = options.ownerRpc
    ? createStockOwnerRpcPort({
        openTransport: async (scopes) => owner.open(scopes),
        authorizeSettings,
        admits: (input, access) => stockOwnerRpcAdmits(input, access),
        assertLive: () => { if (!ownerLive || !hostRunning) throw new Error("Stock settings authority changed."); },
      })
    : undefined;

  const providerSetup = options.omitProviderSetup
    ? undefined
    : createStockProviderSetupPort({ manager, authorizeSettings });
  const ownerRpcCalls: string[] = [];
  const stubOwnerRpc: StockOwnerRpcPort | undefined = options.withOwnerRpc
    ? { call: async (_context, _scope, input) => { ownerRpcCalls.push(input.method); return undefined; } }
    : undefined;
  const ownerRpc = realOwnerRpc ?? stubOwnerRpc;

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
    previewFence: async () => () => {},
    authorizeSettings,
    ...(options.writeProviderOverride
      ? { writeProviderOverride: async (_ctx, _scope, provider, enabled) => options.writeProviderOverride!(provider, enabled) }
      : {}),
    ...(providerSetup ? { providerSetup } : {}),
    ...(ownerRpc ? { ownerRpc } : {}),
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
    ownerRpcCalls,
    events,
    denials,
    replies,
    writePolicy,
    setHostScope: (next: StockBinding | null) => { hostScope = next; },
    /** Flips the host's live local authority as the owner port's send fence reads it. */
    setOwnerLive: (next: boolean) => { ownerLive = next; },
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

  // Session exposes orchestration:read + diagnostics:read + settings:write + providers:manage + environment:maintain
  // to the admitted local owner host scope when built-in providers are allowed.
  const sessionResp = await ui.http(reference, "/api/auth/session");
  assert.equal(sessionResp.ok, true);
  const sessionBody = JSON.parse(sessionResp.data!.body);
  assert.equal(sessionBody.authenticated, true);
  assert.deepEqual(sessionBody.permissions, [
    "orchestration:read", "diagnostics:read", "settings:write", "providers:manage", "environment:maintain",
  ]);
  assert.deepEqual(sessionBody.scopes, sessionBody.permissions);
  for (const forbidden of ["orchestration:operate", "filesystem:read", "terminal:read", "terminal:operate", "source-control:write"]) {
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
  const policy = strict(ManagedPolicySummary)(configEvent.config.managedPolicy);
  assert.equal(policy.limits.maxRuntimeMode, "approval-required");
  assert.equal(policy.limits.webhookTasks, false);
  assert.deepEqual(policy.limits.providers.allowedDrivers, ["antigravity", "claudeAgent", "codex"]);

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
  // Maintenance does not depend on the provider allowlist, so it stays with the admitted local owner.
  assert.deepEqual(session.permissions, ["orchestration:read", "diagnostics:read", "environment:maintain"]);
});

test("host-scoped registration refuses every thread, project, file, terminal, VCS, PR, schedule, attachment, secret, keybinding, and connector call with zero engine calls", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease, { withOwnerRpc: true });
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

  // C9 even with a live preview port the host has neither a preview key nor an HTTP grant.
  const httpCountBefore = host.httpPaths.length;
  assert.ok(!Object.hasOwn(reg.data!, "previewKey"));
  const fake = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  assert.equal((await ui.bridge.readResource(new Request(root + "/api/preview-stream/scoped/" + fake + "/download/" + fake))).status, 404);
  assert.equal((await ui.http(reference, `/api/orchestration/threads/${encodeURIComponent(threadA)}/bounded`)).ok, false);
  assert.equal((await ui.http(reference, `/api/orchestration/threads/${encodeURIComponent(threadA)}/history`, [["cursor", "c1"]])).ok, false);
  assert.equal(host.httpPaths.length, httpCountBefore);

  await ui.open(reference);

  const deniedRpcs: Array<[string, Record<string, unknown>]> = [
    ["preview.open", { threadId: threadA }],
    ["preview.list", { threadId: threadA }],
    ["subscribePreviewEvents", {}],
    ["orchestration.dispatchCommand", { type: "thread.stop", commandId: "cmd-1", threadId: threadA }],
    ["orchestration.getThreadProjection", { threadId: threadA }],
    ["orchestration.subscribeThread", { threadId: threadA }],
    ["orchestration.getThreadFamily", { threadId: threadA }],
    ["orchestration.searchThread", { threadId: threadA, query: "hello" }],
    ["orchestration.searchThreads", { query: "hello" }],
    ["orchestration.getOlderSettledThreads", { before: { settledAt: date }, limit: 10 }],
    ["orchestration.getArchivedShellSnapshot", {}],
    ["orchestration.getNativeChildWork", { threadId: threadA }],
    ["orchestration.getWorkflowScript", { threadId: threadA, scriptPath: "workflows/a.ts" }],
    ["orchestration.stopWorkflow", { threadId: threadA, subagentId: "node-1" }],
    ["workflows.saveDefinition", { name: "deploy.ts", source: "export default 1" }],
    ["workflows.deleteDefinition", { name: "deploy.ts" }],
    ["scheduledTasks.rotateWebhookToken", { id: "sched-1" }],
    ["scheduledTasks.listWebhookDeliveries", { id: "sched-1" }],
    ["scheduledTasks.getWebhookDelivery", { id: "sched-1", deliveryId: "d-1" }],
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
    // PR writes, issues and source control carry no project on a host binding.
    ["pullRequests.comment", { projectId: "project-a", repository: "org/repo", number: 1, body: "hi" }],
    ["pullRequests.submitReview", { projectId: "project-a", repository: "org/repo", number: 1, verdict: "approve", body: "", comments: [] }],
    ["pullRequests.invalidate", {}],
    ["pullRequests.reviewGuide", { projectId: "project-a", repository: "org/repo", number: 1 }],
    ["pullRequests.routingIdentity", { host: "github.com" }],
    ["git.resolvePullRequest", { cwd: "/tmp/workspace-a", reference: "1" }],
    ["git.preparePullRequestThread", { cwd: "/tmp/workspace-a", reference: "1", mode: "local" }],
    ["issueTrackers.list", {}],
    ["issues.list", { state: "open" }],
    ["issues.linkedThreads", { tracker: "github", host: "github.com", scope: "org/repo", key: "1" }],
    ["issues.comment", { projectId: "project-a", tracker: "github", host: "github.com", scope: "org/repo", key: "1", body: "hi" }],
    ["server.discoverSourceControl", {}],
    ["sourceControl.starred", { provider: "github", host: "github.com", repository: "org/repo" }],
    ["sourceControl.star", { provider: "github", host: "github.com", repository: "org/repo" }],
    ["issueTrackers.connect", { tracker: "linear", token: "synthetic-tracker-token" }],
    ["issueTrackers.bindProject", { projectId: "project-a", binding: null }],
    ["sourceControl.signInStart", { provider: "github", host: "github.com" }],
    ["sourceControl.signInWait", { provider: "github", host: "github.com" }],
    ["sourceControl.signInCancel", { provider: "github", host: "github.com" }],
    ["orchestration.dispatchCommand", { type: "thread.issue.unlink", commandId: "cmd-2", threadId: threadA, tracker: "github", host: "github.com", scope: "org/repo", key: "1" }],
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
  assert.deepEqual(ui.ownerRpcCalls, [], "zero denied requests may reach the owner settings port");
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
  assert.deepEqual(access, { allowedProviders: ["codex", "claudeAgent"], projectSettingsAllowed: false, allowedAcpAgents: [] });

  // Read-only calls within <=2s reuse the fenced members cache; writes ALWAYS bypass it.
  const readsAfterWrite = memberReadCount;
  clockMs += 500;
  const cachedReadBinding = await host.resolveStockHostBinding(pinnedOwner, AbortSignal.timeout(5_000), { bypassCache: false });
  assert.ok(cachedReadBinding);
  assert.equal(memberReadCount, readsAfterWrite, "read-only resolveStockHostBinding reuses <=2s members cache");
  const readOnlyAccess = await host.authorizeStockSettings(pinnedOwner, binding, false, AbortSignal.timeout(5_000));
  assert.deepEqual(readOnlyAccess, { allowedProviders: ["codex", "claudeAgent"], projectSettingsAllowed: false, allowedAcpAgents: [] });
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
  assert.equal(isStockSettingsRoutePath("/workflows"), false);
  assert.equal(isStockWorkflowsRoutePath("/workflows"), true);
  assert.equal(isStockWorkflowsRoutePath("/workflows/run-1"), true);
  assert.equal(isStockWorkflowsRoutePath("/workflows-other"), false);
  assert.equal(isStockWorkflowsRoutePath("/company/channels"), false);
  assert.equal(isStockSettingsRoutePath("/settings/maintenance"), true);
  assert.equal(isStockSettingsRoutePath("/settings/diagnostics"), true);
  assert.equal(isStockUsageRoutePath("/usage"), true);
  assert.equal(isStockUsageRoutePath("/usage/"), true);
  assert.equal(isStockUsageRoutePath("/usage-other"), false);
  assert.equal(isStockUsageRoutePath("/settings/usage"), false);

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

  // Navigate to #/workflows with no foreground seat: automatic host fallback registers host scope,
  // and leaving #/workflows synchronously releases it.
  rendererWindow.location.hash = "#/workflows";
  for (const fn of routeListeners.get("hashchange") ?? []) fn();
  await until(() => readStockEnvironment() !== undefined, "host fallback registered on /workflows");
  assert.equal(readStockEnvironmentKind(), "host");
  rendererWindow.history.pushState(null, "", "/company/channels");
  assert.equal(readStockEnvironment(), undefined, "pushState out of /workflows must release host scope synchronously");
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

const workflowRun = (runId: string, extra: Record<string, unknown> = {}) => ({
  runId, workflow: "triage", version: 3, title: "Triage new issues", status: "waiting", detail: "Waiting for an answer",
  result: null, pauses: 0, retired: false, resumesAt: null, parentRunId: null, parentStep: null,
  subject: {
    kind: "issue", key: "org/repo#7", title: "Crash on start", url: "https://example.com/org/repo/issues/7",
    address: { projectId: "project-foreign", tracker: "github", scope: "org/repo", key: "7" },
  },
  startedAt: date, updatedAt: date, endedAt: null,
  ...extra,
});
const workflowQuestion = {
  runId: "run-1", name: "approve", request: { title: "Ship it?", choices: ["yes", "no"] }, askedAt: date,
  thread: { threadId: "thread:project:99999999-9999-4999-8999-999999999999:88888888-8888-4888-8888-888888888888", environmentId: null },
};
const workflowSnapshot = {
  workflows: [{ name: "triage", version: 3, triggers: ["every 1h"] }],
  runs: [workflowRun("run-1")],
  questions: [workflowQuestion],
  hooks: [{ workflow: "triage", name: "issues", path: "/api/hooks/triage/hook-secret-path" }],
};
const workflowDetail = {
  run: workflowRun("run-1"),
  steps: [
    {
      name: "agent", kind: "agent", status: "completed", attempts: 1, detail: null,
      threadId: "thread:project:99999999-9999-4999-8999-999999999999:88888888-8888-4888-8888-888888888888",
      environmentId: "env-linked", result: { said: "ok" }, said: "ok", startedAt: date, endedAt: date,
    },
  ],
  references: [
    {
      kind: "thread", key: "t-1", title: "Agent thread", url: null, address: { threadId: "thread-x" },
      state: null, steps: ["agent"], origin: "step",
    },
  ],
};

test("admitted local owner host scope reads and answers workflows with workflowsEnabled; thread pointers are detached and secret frames dropped", { timeout: 20_000 }, async (t) => {
  for (const method of [
    "workflows.subscribe", "workflows.counts", "workflows.get", "workflows.about", "workflows.getDefinition",
    "workflows.answer", "workflows.resume", "workflows.cancel",
  ]) {
    assert.notEqual(stockDisposition("rpc", method), "unavailable", method);
    assert.notEqual(stockDisposition("rpc", method), "denied", method);
    assert.equal(stockDisposition("rpc", method).startsWith("local_owner_"), false, `${method} must not use local_owner_*`);
  }
  assert.equal(stockDisposition("subscription", "workflows.subscribe"), "scoped_stream");
  assert.equal(stockDisposition("subscription", "workflows.counts"), "scoped_stream");
  for (const method of [
    "workflows.saveDefinition", "workflows.deleteDefinition", "scheduledTasks.rotateWebhookToken",
    "scheduledTasks.listWebhookDeliveries", "scheduledTasks.getWebhookDelivery",
  ]) {
    assert.equal(stockDisposition("rpc", method), "unavailable", method);
  }
  assert.equal(stockDisposition("event", "scheduledTask.ts:webhook"), "unavailable");

  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease);
  const reg = await ui.registerHost();
  assert.equal(reg.ok, true);
  const reference = reg.data!.reference;
  await ui.open(reference);

  // Settings: the host scope sees the engine's workflows switch and never the thread groups switch.
  assert.equal((await ui.sendRpc(reference, 1, "server.getSettings", {})).ok, true);
  await host.succeed("1", { enableProviderUpdateChecks: true, workflowsEnabled: true, threadGroupsEnabled: true });
  const settings = await ui.waitExit(1);
  assert.equal(settings.exit._tag, "Success");
  assert.equal(settings.exit.value.workflowsEnabled, true);
  assert.equal(settings.exit.value.threadGroupsEnabled, false);

  assert.equal((await ui.sendRpc(reference, 2, "subscribeServerConfig", {})).ok, true);
  await host.send("2", [{
    version: 1, type: "snapshot",
    config: rawConfig([rawProvider("codex")], { workflowsEnabled: true, threadGroupsEnabled: true }),
  }]);
  await until(() => ui.chunks(2).length === 1, "config snapshot");
  const config = ui.chunks(2)[0] as { config: { settings: Record<string, unknown> } };
  decodeUnknownSync(ServerConfigStreamEvent)(config);
  assert.equal(config.config.settings.workflowsEnabled, true);
  assert.equal(config.config.settings.threadGroupsEnabled, false);

  // workflows.subscribe: rebuilt input, detached pointers, hooks dropped, secret frames dropped whole.
  assert.equal((await ui.sendRpc(reference, 3, "workflows.subscribe", { changes: true, extra: "dropped" })).ok, true);
  await host.send("3", [
    workflowSnapshot,
    { ...workflowSnapshot, runs: [workflowRun("run-2", { detail: `leak ${leaseToken}` })] },
    {
      _tag: "changed", runs: [workflowRun("run-3")], removed: ["run-0"], questions: [], closed: [{ runId: "run-0", name: "approve" }],
    },
  ]);
  await until(() => ui.chunks(3).length === 2, "workflow frames");
  const [snapshot, change] = ui.chunks(3) as [Record<string, any>, Record<string, any>];
  decodeUnknownSync(WorkflowRunsUpdate)(snapshot);
  decodeUnknownSync(WorkflowRunsUpdate)(change);
  assert.equal("hooks" in snapshot, false, "hook addresses are never forwarded");
  assert.equal(snapshot.questions[0].thread, null);
  assert.equal(snapshot.runs[0].subject.address, null);
  assert.deepEqual(change.removed, ["run-0"]);
  assert.doesNotMatch(JSON.stringify(ui.chunks(3)), new RegExp(`${leaseToken}|hook-secret-path|project-foreign|99999999-9999`));

  assert.equal((await ui.sendRpc(reference, 4, "workflows.counts", {})).ok, true);
  await host.send("4", [{ needsYou: 1, active: 2, total: 9 }]);
  await until(() => ui.chunks(4).length === 1, "workflow counts");
  decodeUnknownSync(WorkflowCounts)(ui.chunks(4)[0]);

  assert.equal((await ui.sendRpc(reference, 5, "workflows.get", { runId: "run-1", include: "everything" })).ok, true);
  await host.succeed("5", workflowDetail);
  const detail = await ui.waitExit(5);
  assert.equal(detail.exit._tag, "Success");
  decodeUnknownSync(WorkflowRunDetail)(detail.exit.value);
  assert.equal(detail.exit.value.steps[0].threadId, null);
  assert.equal(detail.exit.value.steps[0].environmentId, null);
  assert.equal(detail.exit.value.references[0].address, null);

  assert.equal((await ui.sendRpc(reference, 6, "workflows.get", { runId: "run-2" })).ok, true);
  await host.succeed("6", { ...workflowDetail, run: workflowRun("run-2", { title: leaseToken }) });
  assert.equal((await ui.waitExit(6)).exit._tag, "Failure", "a secret-bearing reply is refused whole");

  assert.equal((await ui.sendRpc(reference, 7, "workflows.answer", {
    runId: "run-1", name: "approve", choice: "yes", reason: "Looks good\nShip it", extra: true,
  })).ok, true);
  await host.succeed("7", null);
  assert.equal((await ui.waitExit(7)).exit._tag, "Success");
  assert.equal((await ui.sendRpc(reference, 8, "workflows.cancel", { runId: "run-1" })).ok, true);
  await host.succeed("8", null);
  assert.equal((await ui.waitExit(8)).exit._tag, "Success");

  const before = host.requests.length;
  for (const [index, [tag, payload]] of ([
    ["workflows.saveDefinition", { name: "deploy.ts", source: "export default 1" }],
    ["workflows.deleteDefinition", { name: "deploy.ts" }],
    ["workflows.get", { runId: "../run" }],
    ["workflows.answer", { runId: "run-1", name: "approve", choice: "bad\u0000choice" }],
    ["workflows.answer", { runId: "run-1", name: "approve", choice: "yes", reason: "r".repeat(64_001) }],
    ["workflows.resume", {}],
    ["workflows.about", { subject: "" }],
    ["scheduledTasks.rotateWebhookToken", { id: "sched-1" }],
  ] as const).entries()) {
    const reqId = 20 + index;
    assert.equal((await ui.sendRpc(reference, reqId, tag, payload)).ok, true);
    assert.equal((await ui.waitExit(reqId)).exit._tag, "Failure", tag);
  }
  assert.equal(host.requests.length, before, "refused workflow calls never reach the engine");
  assert.deepEqual(
    host.requests.filter((request) => request.tag.startsWith("workflows.")).map((request) => [request.tag, request.payload]),
    [
      ["workflows.subscribe", { changes: true }],
      ["workflows.counts", {}],
      ["workflows.get", { runId: "run-1" }],
      ["workflows.get", { runId: "run-2" }],
      ["workflows.answer", { runId: "run-1", name: "approve", choice: "yes", reason: "Looks good\nShip it" }],
      ["workflows.cancel", { runId: "run-1" }],
    ],
  );
});

test("seat scopes and non-admitted host bindings get workflows unavailable and workflowsEnabled false", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease);
  const reg = await ui.registerThread();
  assert.equal(reg.ok, true);
  const reference = reg.data!.reference;
  await ui.open(reference);

  assert.equal((await ui.sendRpc(reference, 1, "server.getSettings", {})).ok, true);
  await host.succeed("1", { enableProviderUpdateChecks: true, workflowsEnabled: true, threadGroupsEnabled: true });
  const settings = await ui.waitExit(1);
  assert.equal(settings.exit._tag, "Success");
  assert.equal(settings.exit.value.workflowsEnabled, false, "a seat never offers /workflows");
  assert.equal(settings.exit.value.threadGroupsEnabled, true, "a seat sees the engine's thread groups switch");

  const before = host.requests.length;
  for (const [index, [tag, payload]] of ([
    ["workflows.subscribe", {}],
    ["workflows.counts", {}],
    ["workflows.get", { runId: "run-1" }],
    ["workflows.about", { subject: "https://example.com/org/repo/issues/7" }],
    ["workflows.getDefinition", {}],
    ["workflows.answer", { runId: "run-1", name: "approve", choice: "yes" }],
    ["workflows.resume", { runId: "run-1" }],
    ["workflows.cancel", { runId: "run-1" }],
    ["workflows.saveDefinition", { name: "deploy.ts", source: "export default 1" }],
    ["workflows.deleteDefinition", { name: "deploy.ts" }],
  ] as const).entries()) {
    const reqId = 10 + index;
    assert.equal((await ui.sendRpc(reference, reqId, tag, payload)).ok, true);
    assert.equal((await ui.waitExit(reqId)).exit._tag, "Failure", tag);
  }
  assert.equal(host.requests.length, before, "seat workflow calls never reach the engine");
  assert(ui.denials.filter((denial) => denial.method.startsWith("workflows.")).every((denial) => denial.reason === "unavailable"));

  // Input and output helpers refuse every scope but the admitted host.
  const clean = (scope: StockBinding) => (value: unknown) => cleanStockValue(value, scope, () => false);
  for (const scope of [
    makeThreadBinding(),
    makeHostBinding({ canWrite: false }),
    makeHostBinding({ role: "admin" }),
    makeHostBinding({ localOwner: false }),
    makeHostBinding({ engineId: "remote-engine" }),
    makeHostBinding({ keyId: undefined }),
  ]) {
    for (const [method, payload] of [
      ["workflows.subscribe", {}], ["workflows.counts", {}], ["workflows.get", { runId: "run-1" }],
      ["workflows.getDefinition", {}], ["workflows.answer", { runId: "run-1", name: "a", choice: "b" }],
      ["workflows.resume", { runId: "run-1" }], ["workflows.cancel", { runId: "run-1" }],
      ["workflows.about", { subject: "https://example.com" }],
    ] as const) {
      assert.equal(scopedRpcInput(method, payload, scope, () => false), null, `${method} for ${JSON.stringify(scope.kind)}`);
    }
    assert.equal(scopedWorkflowValue(workflowSnapshot, scope, clean(scope)), undefined);
  }
  const admitted = makeHostBinding();
  assert.equal(isAdmittedHostScopedStockBinding(admitted), true);
  assert.deepEqual(scopedRpcInput("workflows.resume", { runId: "run-1", extra: 1 }, admitted, () => false), { runId: "run-1" });
  assert.equal(scopedRpcInput("workflows.saveDefinition", { name: "a.ts", source: "" }, admitted, () => false), null);
  assert.equal(scopedRpcInput("workflows.deleteDefinition", { name: "a.ts" }, admitted, () => false), null);
});

test("git.preparePullRequestThread always carries the bound thread and refuses a foreign one or a host binding", () => {
  const owner: StockBinding = {
    ownerId: "owner-1", workspaceId: "workspace-1", seatId: "seat-1", projectId: "project-a", threadId: "thread-a",
    engineId: "engine-1", deviceId: "device-1", deviceGeneration: 1, bindingId: "binding-1", epoch: 1,
    workspaceRoot: "/tmp/workspace-a", canWrite: true, localOwner: true, keyId: "key-1", role: "owner",
  };
  const base = { cwd: "/tmp/workspace-a", reference: "1053", mode: "local" };
  assert.deepEqual(scopedRpcInput("git.preparePullRequestThread", base, owner, () => false), { ...base, threadId: "thread-a" });
  assert.deepEqual(
    scopedRpcInput("git.preparePullRequestThread", { ...base, threadId: "thread-a" }, owner, () => false),
    { ...base, threadId: "thread-a" },
  );
  assert.equal(scopedRpcInput("git.preparePullRequestThread", { ...base, threadId: "thread-b" }, owner, () => false), null);
  assert.equal(scopedRpcInput("git.preparePullRequestThread", { ...base, mode: "worktree" }, owner, () => false), null);
  assert.equal(scopedRpcInput("git.preparePullRequestThread", base, { ...owner, threadId: "" }, () => false), null);
  assert.equal(scopedRpcInput("git.preparePullRequestThread", base, { ...owner, canWrite: false }, () => false), null);
  assert.equal(scopedRpcInput("git.preparePullRequestThread", base, { ...owner, kind: "host" }, () => false), null);
});

test("issueTrackers.list discloses account detail and scopes only through the bound project's own binding", () => {
  const owner: StockBinding = {
    ownerId: "owner-1", workspaceId: "workspace-1", seatId: "seat-1", projectId: "project-a", threadId: "thread-a",
    engineId: "engine-1", deviceId: "device-1", deviceGeneration: 1, bindingId: "binding-1", epoch: 1,
    workspaceRoot: "/tmp/workspace-a", canWrite: true, localOwner: true, keyId: "key-1", role: "owner",
  };
  const clean = (value: unknown) => cleanStockValue(value, owner, () => false);
  const connection = (tracker: string, extra: Record<string, unknown>) => ({
    tracker, host: `${tracker}.app.example.org`, displayName: tracker, scopeNoun: "team",
    credential: { label: "API key", helpUrl: null, fields: [] },
    connected: true, account: `${tracker}-bot`, detail: null, workspace: `${tracker}-workspace`,
    fields: { site: `${tracker}-site` }, hostWideNote: `${tracker}-note`, ...extra,
  });
  const trackers = [
    connection("linear", { scopes: [{ key: "OURS", name: "Ours" }, { key: "THEIRS", name: "Theirs" }, { key: "FREE", name: "Free" }] }),
    connection("jira", { scopes: [{ key: "FOREIGN", name: "Foreign" }] }),
    connection("plane", { scopes: [{ key: "UNUSED", name: "Unused" }] }),
  ];
  const accounts = [
    connection("linear", { accountId: "second", scopes: [{ key: "OTHER", name: "Other" }] }),
    connection("linear", { accountId: "third", scopes: [{ key: "MINE", name: "Mine" }, { key: "SPARE", name: "Spare" }] }),
    connection("linear", { accountId: "fourth", scopes: [{ key: "LOOSE", name: "Loose" }] }),
  ];
  const list = (raw: unknown) => {
    const outcome = scopedIssueResult("issueTrackers.list", raw, owner, clean);
    assert.equal(outcome.ok, true);
    return (outcome as { value: Record<string, any> }).value;
  };
  const descriptorOnly = (entry: Record<string, unknown>, tracker: string) => {
    assert.deepEqual(entry, {
      tracker, displayName: tracker, host: `${tracker}.app.example.org`, scopeNoun: "team",
      credential: { label: "API key", helpUrl: null, fields: [] },
      connected: false, account: null, detail: null, scopes: [],
    });
  };

  // 1. The bound project's own bindings name a first and an added account.
  const value = list({
    trackers, accounts,
    bindings: {
      "project-a": { tracker: "linear", scope: "OURS" },
      "project-b": { tracker: "linear", scope: "THEIRS" },
      "project-c": { tracker: "jira", scope: "FOREIGN" },
    },
    accountBindings: {
      "project-a": { tracker: "linear", accountId: "third", scope: "MINE" },
      "project-d": { tracker: "linear", accountId: "second", scope: "OTHER" },
    },
  });
  const byTracker = Object.fromEntries(value.trackers.map((entry: Record<string, unknown>) => [entry.tracker, entry]));
  // A shared account keeps only the scopes the bound project names: not another project's, not a reachable unbound one.
  assert.deepEqual(byTracker.linear.scopes.map((item: { key: string }) => item.key), ["OURS"]);
  assert.equal(byTracker.linear.account, "linear-bot");
  descriptorOnly(byTracker.jira, "jira");
  descriptorOnly(byTracker.plane, "plane");
  assert.deepEqual(value.accounts.map((entry: Record<string, unknown>) => entry.accountId), ["third"]);
  assert.deepEqual(value.accounts[0].scopes.map((item: { key: string }) => item.key), ["MINE"]);
  assert.deepEqual(Object.keys(value.bindings), ["project-a"]);
  assert.deepEqual(Object.keys(value.accountBindings), ["project-a"]);
  assert.doesNotMatch(JSON.stringify(value), /THEIRS|FREE|FOREIGN|UNUSED|OTHER|SPARE|LOOSE|project-[bcd]|jira-|plane-|second|fourth/);

  // 2. Empty and missing binding maps disclose no account detail at all.
  for (const raw of [
    { trackers, accounts, bindings: {}, accountBindings: {} },
    { trackers, accounts, bindings: {} },
    { trackers, accounts, bindings: { "project-b": { tracker: "linear", scope: "THEIRS" } } },
  ]) {
    const empty = list(raw);
    for (const entry of empty.trackers) descriptorOnly(entry, entry.tracker as string);
    assert.deepEqual(empty.accounts, []);
    assert.doesNotMatch(JSON.stringify(empty), /-bot|-workspace|-site|-note|OURS|THEIRS|FREE|second|third|fourth/);
  }
});

test("issueTrackers.list keys membership on the raw validated identity, so a redacted or malformed id never borrows a bound account", () => {
  const owner: StockBinding = {
    ownerId: "owner-1", workspaceId: "workspace-1", seatId: "seat-1", projectId: "project-a", threadId: "thread-a",
    engineId: "engine-1", deviceId: "device-1", deviceGeneration: 1, bindingId: "binding-1", epoch: 1,
    workspaceRoot: "/tmp/workspace-a", canWrite: true, localOwner: true, keyId: "key-1", role: "owner",
  };
  // The secret filter redacts this account id, so cleaning removes it from the row.
  const clean = (value: unknown) => cleanStockValue(value, owner, (text) => text === "redacted-id");
  const row = (extra: Record<string, unknown>) => ({
    tracker: "linear", host: "linear.app.example.org", displayName: "Linear", scopeNoun: "team",
    credential: { label: "API key", helpUrl: null, fields: [] }, connected: true, detail: null, ...extra,
  });
  const outcome = scopedIssueResult("issueTrackers.list", {
    trackers: [
      row({ account: "bound-bot", workspace: "bound-ws", scopes: [{ key: "OURS", name: "Ours" }] }),
      // A first-account row that carries an id is malformed and drops out.
      row({ accountId: "stray", account: "stray-bot", workspace: "stray-ws", scopes: [{ key: "OURS", name: "Ours" }] }),
    ],
    accounts: [
      row({ accountId: "redacted-id", account: "intruder-bot", workspace: "intruder-ws", fields: { site: "intruder-site" },
        scopes: [{ key: "OURS", name: "Ours" }, { key: "INTRUDER", name: "Intruder" }] }),
      row({ account: "no-id-bot", workspace: "no-id-ws", scopes: [{ key: "OURS", name: "Ours" }] }),
      row({ accountId: "Bad_Id", account: "bad-id-bot", workspace: "bad-id-ws", scopes: [{ key: "OURS", name: "Ours" }] }),
    ],
    bindings: { "project-a": { tracker: "linear", scope: "OURS" } },
    accountBindings: {},
  }, owner, clean);
  assert.equal(outcome.ok, true);
  const value = (outcome as { value: Record<string, any> }).value;
  assert.equal(value.trackers.length, 1);
  assert.equal(value.trackers[0].account, "bound-bot");
  assert.deepEqual(value.trackers[0].scopes.map((item: { key: string }) => item.key), ["OURS"]);
  assert.deepEqual(value.accounts, []);
  assert.doesNotMatch(JSON.stringify(value), /intruder|INTRUDER|no-id|bad-id|stray/);
});

const ITEM_10A_METHODS = [
  "server.getUsageSummary", "server.getHostResources", "server.getProcessDiagnostics",
  "server.getProcessResourceHistory", "server.getResourceTelemetryHistory", "server.getTraceDiagnostics",
  "server.refreshUsageRates", "server.retryResourceTelemetry", "server.signalProcess", "server.runStorageCleanup",
  "server.reclaimDatabaseSpace", "subscribeResourceTelemetry", "server.getDatabaseStorage", "server.getStorageCleanupReport",
] as const;
const ITEM_10A_VALID_INPUT: Record<(typeof ITEM_10A_METHODS)[number], Record<string, unknown>> = {
  "server.getUsageSummary": { sinceDay: "2026-12-01", untilDay: "2026-12-10", timeZone: "UTC" },
  "server.getHostResources": {},
  "server.getProcessDiagnostics": {},
  "server.getProcessResourceHistory": { windowMs: 3_600_000, bucketMs: 60_000 },
  "server.getResourceTelemetryHistory": { windowMs: 3_600_000, bucketMs: 60_000 },
  "server.getTraceDiagnostics": {},
  "server.refreshUsageRates": {},
  "server.retryResourceTelemetry": {},
  "server.signalProcess": { pid: 4200, startTimeMs: 2000, signal: "SIGINT" },
  "server.runStorageCleanup": {},
  "server.reclaimDatabaseSpace": {},
  "subscribeResourceTelemetry": {},
  "server.getDatabaseStorage": {},
  "server.getStorageCleanupReport": {},
};

function diagnosticsProcess(pid: number, startTimeMs: number, depth: number, command: string) {
  return {
    pid, startTimeMs, ppid: depth === 0 ? 1 : 4100, pgid: { _tag: "None" }, status: "S", cpuPercent: 0.5,
    rssBytes: 1024, elapsed: "01:00", command, depth, childPids: [],
  };
}

function telemetryProcess(pid: number, startTimeMs: number, category: string) {
  return {
    identity: { pid, startTimeMs }, ppid: 4100, childPids: [], depth: category === "server" ? 0 : 1,
    name: "proc", command: "proc --serve", status: "S", category, cpuPercent: 0, cpuTimeMs: 0,
    residentBytes: 0, peakResidentBytes: 0, virtualBytes: 0, ioReadBytes: 0, ioWriteBytes: 0,
    ioReadBytesPerSecond: 0, ioWriteBytesPerSecond: 0, ioSemantics: "storage", runTimeMs: 0, firstSeenAt: date,
  };
}

test("admitted local owner host scope reads usage and diagnostics, runs maintenance, and signals only observed engine descendants", { timeout: 20_000 }, async (t) => {
  for (const method of [
    "server.getUsageSummary", "server.getHostResources", "server.getProcessDiagnostics",
    "server.getProcessResourceHistory", "server.getResourceTelemetryHistory", "server.getTraceDiagnostics",
  ]) {
    assert.equal(stockDisposition("rpc", method), "scoped_read", method);
  }
  for (const method of [
    "server.refreshUsageRates", "server.retryResourceTelemetry", "server.signalProcess",
    "server.runStorageCleanup", "server.reclaimDatabaseSpace",
  ]) {
    assert.equal(stockDisposition("rpc", method), "local_owner_write", method);
  }
  for (const method of ["subscribeResourceTelemetry", "server.getDatabaseStorage", "server.getStorageCleanupReport"]) {
    assert.equal(stockDisposition("rpc", method), "local_owner_stream", method);
    assert.equal(stockDisposition("subscription", method), "local_owner_stream", method);
  }

  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease);
  const reg = await ui.registerHost();
  assert.equal(reg.ok, true);
  const reference = reg.data!.reference;
  const session = JSON.parse((await ui.http(reference, "/api/auth/session")).data!.body);
  assert.ok(session.permissions.includes("diagnostics:read"));
  assert.ok(session.permissions.includes("environment:maintain"));
  await ui.open(reference);

  // Usage: the input is rebuilt and the access requests keep only allowed built-in providers.
  assert.equal((await ui.sendRpc(reference, 1, "server.getUsageSummary", {
    sinceDay: "2026-12-01", untilDay: "2026-12-10", timeZone: "UTC", resolution: "day",
    modelFilter: { include: [{ provider: "codex", model: "gpt-5" }] }, extra: "dropped",
  })).ok, true);
  await host.succeed("1", {
    contractVersion: 1, readAt: date, timeZone: "UTC", sinceDay: "2026-12-01", untilDay: "2026-12-10",
    buckets: [], sources: [], scanDurationMs: 4,
    accessRequests: [
      { instanceId: "codex", driver: "codex", provider: "codex", paths: [] },
      { instanceId: "foreignProvider", driver: "foreign", provider: "foreign", paths: [] },
    ],
  });
  const usage = await ui.waitExit(1);
  assert.equal(usage.exit._tag, "Success");
  assert.deepEqual(usage.exit.value.accessRequests.map((row: { instanceId: string }) => row.instanceId), ["codex"]);
  assert.deepEqual(host.requests.find((request) => request.tag === "server.getUsageSummary")?.payload, {
    sinceDay: "2026-12-01", untilDay: "2026-12-10", timeZone: "UTC", resolution: "day",
    modelFilter: { include: [{ provider: "codex", model: "gpt-5" }] },
  });

  // Before any diagnostics read, no pid is signalable.
  const beforeSeed = host.requests.length;
  assert.equal((await ui.sendRpc(reference, 2, "server.signalProcess", { pid: 4200, startTimeMs: 2000, signal: "SIGINT" })).ok, true);
  assert.equal((await ui.waitExit(2)).exit._tag, "Failure");
  assert.equal(host.requests.length, beforeSeed);

  // Process diagnostics seed the observed descendants and drop a secret-bearing command line.
  assert.equal((await ui.sendRpc(reference, 3, "server.getProcessDiagnostics", {})).ok, true);
  await host.succeed("3", {
    serverPid: 4100, readAt: date, processCount: 4, totalRssBytes: 4096, totalCpuPercent: 2,
    processes: [
      diagnosticsProcess(4100, 1000, 0, "node server"),
      diagnosticsProcess(4200, 2000, 1, "codex app-server"),
      diagnosticsProcess(4300, 3000, 2, `curl -H ${leaseToken}`),
      diagnosticsProcess(4400, 4000, 0, "unrelated root"),
    ],
    error: { _tag: "None" },
  });
  const diagnostics = await ui.waitExit(3);
  assert.equal(diagnostics.exit._tag, "Success");
  assert.equal(diagnostics.exit.value.processes.length, 4);
  assert.equal(diagnostics.exit.value.processes[2].command, "[redacted]");
  assert.doesNotMatch(JSON.stringify(diagnostics.exit.value), new RegExp(leaseToken));

  // Resource telemetry adds signalable categories only.
  assert.equal((await ui.sendRpc(reference, 4, "subscribeResourceTelemetry", { extra: true })).ok, true);
  await host.send("4", [{
    readAt: date, sampleIntervalMs: 1000,
    processes: [
      telemetryProcess(4100, 1000, "server"),
      telemetryProcess(4500, 5000, "server-child"),
      telemetryProcess(4600, 6000, "electron-main"),
    ],
    groups: {}, power: {}, speedLimitPercent: { _tag: "None" }, attribution: { readAt: date, entries: [] }, health: {},
  }]);
  await until(() => ui.chunks(4).length === 1, "telemetry snapshot");
  assert.equal((ui.chunks(4)[0] as { processes: unknown[] }).processes.length, 3);
  assert.deepEqual(host.requests.find((request) => request.tag === "subscribeResourceTelemetry")?.payload, {});

  // Accepted: observed, non-root descendants with their exact start time and SIGINT or SIGKILL.
  assert.equal((await ui.sendRpc(reference, 5, "server.signalProcess", { pid: 4200, startTimeMs: 2000, signal: "SIGINT" })).ok, true);
  await host.succeed("5", { pid: 4200, signal: "SIGINT", signaled: true, message: { _tag: "None" } });
  const signaled = await ui.waitExit(5);
  assert.equal(signaled.exit._tag, "Success");
  assert.equal(signaled.exit.value.signaled, true);
  assert.equal((await ui.sendRpc(reference, 6, "server.signalProcess", { pid: 4500, startTimeMs: 5000, signal: "SIGKILL" })).ok, true);
  await host.succeed("6", { pid: 4500, signal: "SIGKILL", signaled: true, message: { _tag: "None" } });
  assert.equal((await ui.waitExit(6)).exit._tag, "Success");

  // Refused before the engine: serverPid, unobserved, wrong start time, root-level row, unsignalable
  // category, and malformed pid, start time, signal or keys.
  const beforeRefusals = host.requests.length;
  for (const [index, payload] of ([
    { pid: 4100, startTimeMs: 1000, signal: "SIGINT" },
    { pid: 9999, startTimeMs: 1, signal: "SIGINT" },
    { pid: 4200, startTimeMs: 2001, signal: "SIGINT" },
    { pid: 4400, startTimeMs: 4000, signal: "SIGINT" },
    { pid: 4600, startTimeMs: 6000, signal: "SIGINT" },
    { pid: 1, startTimeMs: 0, signal: "SIGINT" },
    { pid: 2_147_483_648, startTimeMs: 0, signal: "SIGINT" },
    { pid: 4200.5, startTimeMs: 2000, signal: "SIGINT" },
    { pid: "4200", startTimeMs: 2000, signal: "SIGINT" },
    { pid: 4200, startTimeMs: -1, signal: "SIGINT" },
    { pid: 4200, startTimeMs: 2000, signal: "SIGTERM" },
    { pid: 4200, startTimeMs: 2000, signal: "sigint" },
    { pid: 4200, startTimeMs: 2000 },
    { pid: 4200, startTimeMs: 2000, signal: "SIGINT", serverPid: 4100 },
  ] as const).entries()) {
    const reqId = 20 + index;
    assert.equal((await ui.sendRpc(reference, reqId, "server.signalProcess", payload)).ok, true);
    assert.equal((await ui.waitExit(reqId)).exit._tag, "Failure", JSON.stringify(payload));
  }
  assert.equal(host.requests.length, beforeRefusals, "refused signals never reach the engine");
  assert.deepEqual(
    host.requests.filter((request) => request.tag === "server.signalProcess").map((request) => request.payload),
    [{ pid: 4200, startTimeMs: 2000, signal: "SIGINT" }, { pid: 4500, startTimeMs: 5000, signal: "SIGKILL" }],
  );

  // Maintenance: cleanup reports detach foreign thread ids; database status streams null first.
  assert.equal((await ui.sendRpc(reference, 40, "server.runStorageCleanup", { force: true })).ok, true);
  await host.succeed("40", {
    trigger: "manual", startedAt: date, finishedAt: date, omittedCount: 0, bytesFreed: 2048,
    counts: { removed: 1, kept: 0, failed: 0 },
    entries: [{
      kind: "worktree", outcome: "removed", reason: "merged", path: "/tmp/worktrees/feature", projectPath: null,
      threadId: "thread:project:33333333-3333-4333-8333-333333333333:44444444-4444-4444-8444-444444444444",
      threadTitle: "Feature", bytes: 2048, files: 3,
    }],
  });
  const cleanup = await ui.waitExit(40);
  assert.equal(cleanup.exit._tag, "Success");
  assert.equal(cleanup.exit.value.entries[0].threadId, null);
  assert.equal(cleanup.exit.value.counts.removed, 1);
  assert.deepEqual(host.requests.find((request) => request.tag === "server.runStorageCleanup")?.payload, {});

  assert.equal((await ui.sendRpc(reference, 41, "server.getDatabaseStorage", {})).ok, true);
  const storage = {
    databaseBytes: 1_048_576, reclaimableBytes: 524_288, incrementalVacuumEnabled: false,
    compactCommand: "doctor --compact", canReclaim: true,
  };
  await host.send("41", [null, storage]);
  await until(() => ui.chunks(41).length === 2, "database storage");
  assert.deepEqual(ui.chunks(41), [null, storage]);
  decodeUnknownSync(DatabaseStorageStatus)(ui.chunks(41)[1]);

  assert.equal((await ui.sendRpc(reference, 42, "server.reclaimDatabaseSpace", {})).ok, true);
  await host.succeed("42", null);
  assert.equal((await ui.waitExit(42)).exit._tag, "Success");
});

test("Item 10A fails closed without provider setup admission and for every non-admitted scope", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease, { omitProviderSetup: true });
  const reg = await ui.registerThread();
  assert.equal(reg.ok, true);
  const reference = reg.data!.reference;
  const session = JSON.parse((await ui.http(reference, "/api/auth/session")).data!.body);
  assert.ok(session.permissions.includes("diagnostics:read"), "a local owner seat still reads diagnostics");
  assert.equal(session.permissions.includes("environment:maintain"), false);
  await ui.open(reference);
  const before = host.requests.length;
  for (const [index, method] of ([
    "server.refreshUsageRates", "server.retryResourceTelemetry", "server.signalProcess", "server.runStorageCleanup",
    "server.reclaimDatabaseSpace", "subscribeResourceTelemetry", "server.getDatabaseStorage", "server.getStorageCleanupReport",
  ] as const).entries()) {
    const reqId = 1 + index;
    assert.equal((await ui.sendRpc(reference, reqId, method, ITEM_10A_VALID_INPUT[method])).ok, true);
    assert.equal((await ui.waitExit(reqId)).exit._tag, "Failure", method);
  }
  assert.equal(host.requests.length, before, "no maintenance call reaches the engine without provider setup");
  const item10aDenials = ui.denials.filter((denial) => (ITEM_10A_METHODS as readonly string[]).includes(denial.method));
  assert.equal(item10aDenials.length, 8);
  assert(item10aDenials.every((denial) => denial.reason === "unavailable"));

  // Input validation refuses every Item 10A method for scopes that are not the local owner, and every
  // local owner write or stream for scopes that cannot write.
  for (const scope of [
    makeThreadBinding({ localOwner: false }),
    makeThreadBinding({ role: "viewer" }),
    makeHostBinding({ localOwner: false }),
    makeHostBinding({ role: "admin" }),
    makeHostBinding({ canWrite: false }),
    makeHostBinding({ keyId: undefined }),
  ]) {
    for (const method of ITEM_10A_METHODS) {
      assert.equal(scopedRpcInput(method, ITEM_10A_VALID_INPUT[method], scope, () => false), null,
        `${method} for ${JSON.stringify({ kind: scope.kind, role: scope.role, localOwner: scope.localOwner })}`);
    }
  }
  for (const scope of [makeThreadBinding({ canWrite: false }), makeThreadBinding({ keyId: undefined })]) {
    for (const method of [
      "server.refreshUsageRates", "server.retryResourceTelemetry", "server.signalProcess", "server.runStorageCleanup",
      "server.reclaimDatabaseSpace", "subscribeResourceTelemetry", "server.getDatabaseStorage", "server.getStorageCleanupReport",
    ] as const) {
      assert.equal(scopedRpcInput(method, ITEM_10A_VALID_INPUT[method], scope, () => false), null, method);
    }
  }
  const admitted = makeHostBinding();
  for (const method of ITEM_10A_METHODS) {
    assert.notEqual(scopedRpcInput(method, ITEM_10A_VALID_INPUT[method], admitted, () => false), null, method);
  }
  assert.deepEqual(
    scopedRpcInput("server.signalProcess", { pid: 4200, startTimeMs: 2000, signal: "SIGKILL" }, admitted, () => false),
    { pid: 4200, startTimeMs: 2000, signal: "SIGKILL" },
  );
  assert.equal(scopedRpcInput("server.getProcessResourceHistory", { windowMs: 1000, bucketMs: 0 }, admitted, () => false), null);
});

test("admitted local owner host scope gets usage limit sources, host pressure and the narrow maintenance settings allowlist without leaking keys", { timeout: 20_000 }, async (t) => {
  const managementKey = "mgmt-key-canary-7f3a91";
  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease);
  const reg = await ui.registerHost();
  assert.equal(reg.ok, true);
  const reference = reg.data!.reference;
  await ui.open(reference);

  // The opt-in flags reach the engine only for the local owner; anything else is dropped.
  assert.equal((await ui.sendRpc(reference, 1, "subscribeServerConfig", {
    usageLimitSources: true, hostPressure: true, extra: "dropped",
  })).ok, true);
  const foreignThread = "thread:project:55555555-5555-4555-8555-555555555555:66666666-6666-4666-8666-666666666666";
  await host.send("1", [
    {
      version: 1, type: "usageLimitSourcesUpdated", payload: {
        sources: [{
          id: "hub-1", kind: "cliproxy", label: "Hub", checkedAt: date,
          accounts: [{
            id: "acct-1", driver: "codex", email: "owner@example.com", workspaceId: "other-workspace",
            usageLimits: {
              checkedAt: date, credentialFingerprint: "fingerprint", resetCredits: { availableCount: 1 },
              windows: [{ id: "w-session", kind: "session", label: "5 hours", usedPercent: 40, resetsAt: date }],
            },
          }],
        }],
      },
    },
    {
      version: 1, type: "hostPressureUpdated", payload: {
        memory: "severe", cpu: "none", io: "none", disk: "elevated", diskFreeBytes: 1_048_576,
        heaviestAgents: [{ threadId: foreignThread, agent: "codex", memoryBytes: 2048, cpuCores: null }],
        severeSince: { memory: 1000 },
      },
    },
  ]);
  await until(() => ui.chunks(1).length === 2, "usage and pressure events");
  const [sourcesEvent, pressureEvent] = ui.chunks(1) as [Record<string, any>, Record<string, any>];
  decodeUnknownSync(ServerConfigStreamEvent)(sourcesEvent);
  decodeUnknownSync(ServerConfigStreamEvent)(pressureEvent);
  const account = sourcesEvent.payload.sources[0].accounts[0];
  assert.deepEqual(account.usageLimits, {
    checkedAt: date, windows: [{ id: "w-session", kind: "session", label: "5 hours", usedPercent: 40, resetsAt: date }],
  });
  assert.equal("workspaceId" in account, false);
  assert.equal(pressureEvent.payload.heaviestAgents[0].threadId, null, "a host scope never learns thread ids");
  assert.deepEqual(host.requests.find((request) => request.tag === "subscribeServerConfig")?.payload, {
    usageLimitSources: true, hostPressure: true,
  });
  for (const scope of [makeThreadBinding({ localOwner: false }), makeHostBinding({ localOwner: false })]) {
    const input = scopedRpcInput("subscribeServerConfig", { usageLimitSources: true, hostPressure: true }, scope, () => false);
    assert.ok(input === null || Object.keys(input).length === 0, "flags are local owner only");
  }

  // Storage cleanup and usage limit sources: forwarded rebuilt, the management key registered as a secret.
  assert.equal((await ui.sendRpc(reference, 2, "server.updateSettings", {
    patch: { storageCleanup: { logsAfterDays: 7, worktreeOnMerge: true } },
  })).ok, true);
  await host.succeed("2", { storageCleanup: { logsAfterDays: 7, worktreeOnMerge: true, worktreeKeepWhen: "uncommitted-changes" } });
  const cleanupSettings = await ui.waitExit(2);
  assert.equal(cleanupSettings.exit._tag, "Success");
  assert.deepEqual(cleanupSettings.exit.value.storageCleanup, {
    logsAfterDays: 7, worktreeOnMerge: true, worktreeKeepWhen: "uncommitted-changes",
  });

  assert.equal((await ui.sendRpc(reference, 3, "server.updateSettings", {
    patch: { usageLimitSources: { "hub-1": { kind: "cliproxy", url: "https://hub.example.com/", managementKey, label: "Hub" } } },
    sparseResult: true,
  })).ok, true);
  await host.succeed("3", {
    usageLimitSources: { "hub-1": { kind: "cliproxy", url: "https://hub.example.com/", managementKey, label: "Hub", enabled: true } },
  });
  const sourceSettings = await ui.waitExit(3);
  assert.equal(sourceSettings.exit._tag, "Success");
  assert.equal(sourceSettings.exit.value.usageLimitSources["hub-1"].managementKey, "");
  assert.deepEqual(host.requests.filter((request) => request.tag === "server.updateSettings").map((request) => request.payload), [
    { patch: { storageCleanup: { logsAfterDays: 7, worktreeOnMerge: true } } },
    { patch: { usageLimitSources: { "hub-1": { kind: "cliproxy", url: "https://hub.example.com/", label: "Hub", managementKey } } } },
  ]);

  // Refused before the engine: metadata hosts, credentials in URLs, unknown keys and mixed patches.
  const before = host.requests.length;
  for (const [index, payload] of ([
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: "http://169.254.169.254/latest" } } } },
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: "http://[fe80::1]/" } } } },
    // Any name under the non-public `internal` label, the cloud metadata host first, in any case and with a root dot.
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: `http://${["metadata", "google", "internal"].join(".")}/` } } } },
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: `http://${["METADATA", "GOOGLE", "INTERNAL"].join(".")}./` } } } },
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: `https://${["hub", "corp", "internal"].join(".")}/` } } } },
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: "http://metadata.goog/" } } } },
    // Literal metadata forms the URL parser normalizes: IPv4-mapped IPv6 (dotted and hex), a root dot, all of fe80::/10.
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: "http://[::ffff:169.254.169.254]/latest/meta-data/" } } } },
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: "http://[::ffff:a9fe:a9fe]/" } } } },
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: "http://[::169.254.169.254]/" } } } },
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: "http://metadata.goog./computeMetadata/v1/" } } } },
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: "http://[febf::1]/" } } } },
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: "http://[fd00:ec2:0::254]/" } } } },
    { patch: { usageLimitSources: { hub: { kind: "cliproxy", url: "https://user:pass@hub.example.com/" } } } },
    { patch: { usageLimitSources: { hub: { kind: "ftp", url: "https://hub.example.com/" } } } },
    { patch: { storageCleanup: { logsAfterDays: 0 } } },
    { patch: { storageCleanup: { deleteEverything: true } } },
    { patch: { storageCleanup: { logsAfterDays: 7 }, mcpServers: {} } },
  ] as const).entries()) {
    const reqId = 10 + index;
    assert.equal((await ui.sendRpc(reference, reqId, "server.updateSettings", payload)).ok, true);
    assert.equal((await ui.waitExit(reqId)).exit._tag, "Failure", JSON.stringify(payload));
  }
  assert.equal(host.requests.length, before);
  assert.doesNotMatch(JSON.stringify(ui.events), new RegExp(managementKey), "the management key is never echoed");
});

test("usage-limit source URLs: ordinary hosts pass, literal metadata forms do not, and an empty management key is never forwarded", () => {
  const source = (url: string, extra: Record<string, unknown> = {}) =>
    scopedLocalOwnerSettingsPatch({ patch: { usageLimitSources: { hub: { kind: "cliproxy", url, ...extra } } } });
  for (const url of [
    "https://hub.example.com/", "http://10.0.0.5:8317/", "http://[::1]/", "http://[::ffff:8.8.8.8]/", "http://[fec0::1]/",
    "http://internal.example.com/",
  ]) {
    assert.notEqual(source(url), null, url);
  }
  for (const url of [
    "http://169.254.169.254/", "http://[::ffff:169.254.169.254]/", "http://[0:0:0:0:0:ffff:a9fe:0101]/",
    "http://[fe80::1]/", "http://[febf::1]/", "http://METADATA.GOOG./",
    `http://${["metadata", "google", "internal"].join(".")}./`,
  ]) {
    assert.equal(source(url), null, url);
  }
  // The projection shows an empty key, so a whole-source save must not blank the stored one.
  assert.deepEqual(source("https://hub.example.com/", { managementKey: "  " }), {
    patch: { usageLimitSources: { hub: { kind: "cliproxy", url: "https://hub.example.com/" } } }, secrets: [],
  });
  assert.deepEqual(source("https://hub.example.com/", { managementKey: "mk-live" })?.secrets, ["mk-live"]);
});

test("the host binding's settings disclose MCP servers as names, switches and https origins only, and seats see none", { timeout: 20_000 }, async (t) => {
  const secret = "mcp-header-canary-secret-value";
  const raw = {
    enableProviderUpdateChecks: true,
    mcpGatewayEnabled: true,
    mcpServers: {
      linear: {
        enabled: true,
        transport: { type: "http", url: `https://mcp.example.com/v1/sse?key=${secret}`, headers: [{ name: "Authorization", value: secret }] },
        variables: { token: secret },
      },
      files: { transport: { type: "stdio", command: "/opt/tools/files-mcp --token " + secret, args: [secret], env: [{ name: "TOKEN", value: secret }] } },
      plain: { transport: { type: "http", url: "http://mcp.example.com/sse" } },
      "Bad Name": { transport: { type: "http", url: "https://mcp.example.com/" } },
    },
  };
  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease, { ownerRpc: { acpAgents: [] } });
  const reg = await ui.registerHost();
  assert.equal(reg.ok, true);
  const reference = reg.data!.reference;
  await ui.open(reference);
  assert.equal((await ui.sendRpc(reference, 1, "server.getSettings", {})).ok, true);
  await host.succeed("1", structuredClone(raw));
  const settings = await ui.waitExit(1);
  assert.equal(settings.exit._tag, "Success");
  assert.equal(settings.exit.value.mcpGatewayEnabled, true);
  assert.deepEqual(settings.exit.value.mcpServers, {
    linear: { enabled: true, transport: { type: "http", url: "https://mcp.example.com", headers: [] } },
    files: { enabled: true, transport: { type: "stdio", command: "files-mcp", args: [], env: [] } },
  });
  assert.doesNotMatch(JSON.stringify(settings.exit.value), new RegExp(`${secret}|variables|/opt/tools|Authorization`));

  // The same engine settings reach a seat without any MCP server inventory.
  const seatHost = await leaseEngine(t);
  const seatUi = createHostHarness(t, seatHost.lease, { ownerRpc: { acpAgents: [] } });
  const seatReg = await seatUi.registerThread();
  assert.equal(seatReg.ok, true);
  await seatUi.open(seatReg.data!.reference);
  assert.equal((await seatUi.sendRpc(seatReg.data!.reference, 1, "server.getSettings", {})).ok, true);
  await seatHost.succeed("1", structuredClone(raw));
  const seatSettings = await seatUi.waitExit(1);
  assert.equal(seatSettings.exit._tag, "Success");
  assert.ok(!Object.hasOwn(seatSettings.exit.value, "mcpServers"));
  assert.ok(!Object.hasOwn(seatSettings.exit.value, "mcpGatewayEnabled"));
  assert.doesNotMatch(JSON.stringify(seatSettings.exit.value), new RegExp(secret));
});

test("MCP gateway sign-in and ACP installs run on the owner session only for the admitted host binding, fenced at send", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease, { ownerRpc: { acpAgents: [] } });
  const reg = await ui.registerHost();
  assert.equal(reg.ok, true);
  const reference = reg.data!.reference;
  await ui.open(reference);
  const ownerCalls = () => ui.owner.calls.filter((call) => /^(mcpGateway|server\.[a-z]+AcpRegistry)/.test(call.method));

  // The pasted return address must be this sign-in's own loopback shape.
  let id = 1;
  for (const callbackUrl of [
    "http://localhost:43210/callback?code=code-value-1234",
    "http://127.0.0.2:43210/callback?code=code-value-1234",
    "https://127.0.0.1:43210/callback?code=code-value-1234",
    "http://127.0.0.1:43210/other?code=code-value-1234",
    "http://127.0.0.1:8080/callback?code=code-value-1234",
    "http://127.0.0.1:65000/callback?code=code-value-1234",
    "http://user:pass@127.0.0.1:43210/callback?code=code-value-1234",
    "http://127.0.0.1:43210/callback?code=code-value-1234#frag",
    " http://127.0.0.1:43210/callback?code=code-value-1234",
  ]) {
    assert.equal((await ui.sendRpc(reference, id, "mcpGateway.signIn.complete", { server: "linear", callbackUrl })).ok, true);
    assert.equal((await ui.waitExit(id)).exit._tag, "Failure", callbackUrl);
    id++;
  }
  // An ACP install needs the agent on the host policy's allowlist; empty refuses every agent.
  assert.equal((await ui.sendRpc(reference, id, "server.prepareAcpRegistryAgent", { agentId: "agent-a" })).ok, true);
  assert.equal((await ui.waitExit(id++)).exit._tag, "Failure");
  assert.deepEqual(ownerCalls(), [], "no refused write reaches the owner engine");

  // Positive control: the sign-in starts on the owner's own session.
  ui.owner.reply("mcpGateway.signIn.start", () => ({ authorizationUrl: "https://auth.example.com/authorize?client=a" }));
  assert.equal((await ui.sendRpc(reference, id, "mcpGateway.signIn.start", { server: "linear" })).ok, true);
  const started = await ui.waitExit(id++);
  assert.equal(started.exit._tag, "Success");
  assert.deepEqual(started.exit.value, { authorizationUrl: "https://auth.example.com/authorize?client=a" });
  assert.equal(ownerCalls().length, 1);

  // A pasted code is a secret before it leaves: an echo anywhere in the reply fails closed.
  const code = "pasted-code-canary-123";
  const callbackUrl = `http://127.0.0.1:43210/callback?code=${code}&state=state-canary-456`;
  ui.owner.reply("mcpGateway.signIn.complete", () => ({ signedInAt: date, detail: `accepted ${code}` }));
  assert.equal((await ui.sendRpc(reference, id, "mcpGateway.signIn.complete", { server: "linear", callbackUrl })).ok, true);
  const echoed = await ui.waitExit(id++);
  assert.equal(echoed.exit._tag, "Failure");
  assert.doesNotMatch(JSON.stringify(ui.replies()), new RegExp(code));
  ui.owner.reply("mcpGateway.signIn.complete", () => ({ signedInAt: date }));
  assert.equal((await ui.sendRpc(reference, id, "mcpGateway.signIn.complete", { server: "linear", callbackUrl })).ok, true);
  assert.deepEqual((await ui.waitExit(id++)).exit.value, { signedInAt: date });

  // Live authority drifting between authorization and send reaches no engine call.
  const before = ownerCalls().length;
  ui.setOwnerLive(false);
  assert.equal((await ui.sendRpc(reference, id, "mcpGateway.signIn.start", { server: "linear" })).ok, true);
  assert.equal((await ui.waitExit(id++)).exit._tag, "Failure");
  assert.equal(ownerCalls().length, before, "the send fence stops the call before the engine");
});

test("ACP installs follow the live agent allowlist, and seats or a bridge without the owner port reach no owner engine", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = createHostHarness(t, host.lease, { ownerRpc: { acpAgents: ["agent-a"] } });
  const reg = await ui.registerHost();
  assert.equal(reg.ok, true);
  const reference = reg.data!.reference;
  await ui.open(reference);
  ui.owner.reply("server.prepareAcpRegistryAgent", (params) => ({
    agentId: params.agentId, version: "1.2.3", distribution: "npx", prepared: true, path: "/opt/agents/a",
  }));
  assert.equal((await ui.sendRpc(reference, 1, "server.prepareAcpRegistryAgent", { agentId: "agent-a" })).ok, true);
  const prepared = await ui.waitExit(1);
  assert.equal(prepared.exit._tag, "Success");
  assert.deepEqual(prepared.exit.value, { agentId: "agent-a", version: "1.2.3", distribution: "npx", prepared: true });
  assert.equal((await ui.sendRpc(reference, 2, "server.prepareAcpRegistryAgent", { agentId: "agent-b" })).ok, true);
  assert.equal((await ui.waitExit(2)).exit._tag, "Failure");
  assert.equal(ui.owner.calls.filter((call) => call.method === "server.prepareAcpRegistryAgent").length, 1);

  // A seat may not reach environment-wide owner writes, even for the local owner.
  const seatHost = await leaseEngine(t);
  const seat = createHostHarness(t, seatHost.lease, { ownerRpc: { acpAgents: ["agent-a"] } });
  const seatReg = await seat.registerThread();
  assert.equal(seatReg.ok, true);
  await seat.open(seatReg.data!.reference);
  for (const [index, [tag, payload]] of ([
    ["mcpGateway.signIn.start", { server: "linear" }],
    ["mcpGateway.signOut", { server: "linear" }],
    ["tools.agentMcpServers", {}],
    ["server.prepareAcpRegistryAgent", { agentId: "agent-a" }],
    ["server.uninstallAcpRegistryManagedBinary", { agentId: "agent-a" }],
    ["mcpGateway.servers", {}],
  ] as const).entries()) {
    assert.equal((await seat.sendRpc(seatReg.data!.reference, 10 + index, tag, payload)).ok, true);
    assert.equal((await seat.waitExit(10 + index)).exit._tag, "Failure", tag);
  }
  assert.deepEqual(seat.owner.calls, [], "a seat reaches no owner engine call");

  // Without the owner port (a relayed session never has one) every owner write is refused.
  const bareHost = await leaseEngine(t);
  const bare = createHostHarness(t, bareHost.lease);
  const bareReg = await bare.registerHost();
  assert.equal(bareReg.ok, true);
  await bare.open(bareReg.data!.reference);
  assert.equal((await bare.sendRpc(bareReg.data!.reference, 1, "mcpGateway.signIn.start", { server: "linear" })).ok, true);
  assert.equal((await bare.waitExit(1)).exit._tag, "Failure");
  assert.deepEqual(bare.owner.calls, []);
});

test("MCP App documents, tool lists and ACP reads are scoped to the local owner's bound thread and project", () => {
  const owner = makeThreadBinding({ localOwner: true, workspaceRoot: "/work/project-a", allowedProviders: ["codex", "acp-a"] });
  const member = makeThreadBinding({ localOwner: false, workspaceRoot: "/work/project-a", allowedProviders: ["codex", "acp-a"] });
  const clean = (value: unknown) => cleanStockValue(value, owner, () => false);
  const documentId = "3f2a7c1e-5b4d-4e8f-9a6b-0c1d2e3f4a5b";
  const app = { _tag: "attachment", attachmentId: "app-1", renderIntent: "mcp-app", mcpAppDocumentId: documentId };
  const mint = (scope: StockBinding, resource: unknown, owned = true) =>
    scopedRpcInput("assets.createUrl", { resource }, scope, () => true, undefined, undefined, undefined, () => owned);

  assert.deepEqual(mint(owner, app), { resource: app });
  assert.equal(mint(member, app), null, "a member never mints an app document");
  assert.equal(mint(owner, app, false), null, "only an app the bound thread produced");
  assert.equal(mint(owner, { ...app, renderIntent: "html" }), null);
  assert.equal(mint(owner, { ...app, mcpAppDocumentId: "not-a-uuid" }), null);
  assert.equal(mint(owner, { ...app, disposition: "inline" }), null);
  assert.equal(mint(makeHostBinding(), app), null);

  const call = { threadId: threadA, itemId: "item-1", name: "create_issue", arguments: { title: "a" } };
  assert.deepEqual(scopedRpcInput("mcpApps.callTool", call, owner, () => false), call);
  assert.equal(scopedRpcInput("mcpApps.callTool", call, member, () => false), null);
  assert.equal(scopedRpcInput("mcpApps.callTool", call, { ...owner, canWrite: false }, () => false), null, "read-only");
  assert.equal(scopedRpcInput("mcpApps.callTool", call, { ...owner, role: "viewer" }, () => false), null, "viewer");
  assert.equal(scopedRpcInput("mcpApps.callTool", { ...call, threadId: "thread:project:other" }, owner, () => false), null);
  assert.equal(scopedRpcInput("mcpApps.callTool", { ...call, extra: 1 }, owner, () => false), null);
  assert.equal(scopedRpcInput("mcpApps.readResource", { threadId: threadA, itemId: "item-1", uri: "https://example.com/" }, owner, () => false), null);
  assert.deepEqual(scopedRpcInput("tools.list", { threadId: threadA }, owner, () => false), { threadId: threadA });
  assert.equal(scopedRpcInput("tools.list", { projectId: "project-a" }, owner, () => false), null);

  // Skills keep only allowlisted providers; a server row keeps an origin, never its path or key.
  const tools = scopedToolsResult({
    mcpServers: [
      { name: "linear", summary: "https://mcp.example.com/v1?key=sk-canary-1", definedBy: "settings", settingsEnabled: true, enabled: true },
      { name: "files", summary: "/opt/bin/files-mcp --token sk-canary-2", definedBy: "project", settingsEnabled: true, enabled: false },
    ],
    skills: [
      { name: "review", description: "Reviews", providers: ["codex", "hermes"], settingsEnabled: true, enabled: true },
      { name: "hidden", description: "Other", providers: ["hermes"], settingsEnabled: true, enabled: true },
    ],
  }, owner, clean);
  assert.equal(tools.ok, true);
  assert.deepEqual(tools.ok && tools.value, {
    mcpServers: [
      { name: "linear", summary: "https://mcp.example.com", definedBy: "settings", settingsEnabled: true, enabled: true },
      { name: "files", summary: "files-mcp", definedBy: "project", settingsEnabled: true, enabled: false },
    ],
    skills: [{ name: "review", description: "Reviews", providers: ["codex"], settingsEnabled: true, enabled: true }],
  });

  // ACP sessions show only the bound workspace, never another folder, and never offer import or delete.
  const sessions = scopedAcpResult("server.listAcpRegistrySessions", {
    sessions: [
      { sessionId: "s-1", cwd: "/work/project-a", title: "Mine", updatedAt: date, importedThreadId: "thread:project:other" },
      { sessionId: "s-2", cwd: "/work/project-b", title: "Theirs", updatedAt: date },
    ],
    nextCursor: null, canLoad: true, canResume: true, canDelete: true,
  }, owner, clean, (path) => path);
  assert.equal(sessions.ok, true);
  const sessionValue = sessions.ok ? sessions.value as { sessions: Array<Record<string, unknown>>; canDelete: boolean } : null;
  assert.deepEqual(sessionValue?.sessions.map((row) => [row.sessionId, row.importedThreadId]), [["s-1", null]]);
  assert.equal(sessionValue?.canDelete, false);
  assert.equal(scopedAcpResult("server.listAcpRegistrySessions", { sessions: [], canLoad: true, canResume: true, canDelete: true }, member, clean).ok, false);
  const providers = scopedAcpResult("server.listAcpRegistryProviders", {
    providers: [
      { providerId: "p-1", supported: ["openai"], required: true, current: { apiType: "openai", baseUrl: "https://llm.example.com/v1?api_key=sk-canary-3" } },
      { providerId: "p-2", supported: ["openai"], required: false, current: { apiType: "openai", baseUrl: "https://llm.example.com/v1" } },
    ],
  }, owner, clean);
  assert.deepEqual(providers.ok && (providers.value as { providers: unknown[] }).providers, [
    { providerId: "p-1", supported: ["openai"], required: true, current: null },
    { providerId: "p-2", supported: ["openai"], required: false, current: { apiType: "openai", baseUrl: "https://llm.example.com/v1" } },
  ]);
  assert.doesNotMatch(JSON.stringify([tools, sessions, providers]), /sk-canary|project-b|\/opt\/bin/);
});
