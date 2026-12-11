import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";

import type { WebSocket, WebSocketServer } from "../apps/desktop/node_modules/@types/ws/index.d.ts";
import { deriveDesktopReadinessProof } from "../../src/host/engine-adapter/embedded-launcher.ts";
import { LoopbackWsEffectRpcTransport, type EngineTransport } from "../../src/host/engine-adapter/client.ts";
import { createDefaultHostPolicy, writePrivateBrokerJsonSync } from "../../src/host/broker/policy.ts";
import { resolveHostStatePaths } from "../../src/host/cli/state.ts";
import stockProtocolInventory from "../../src/host/broker/stock-protocol-inventory.ts";
import {
  STOCK_PROVIDER_AUTH_UNAVAILABLE, STOCK_PROVIDER_SETUP_STREAMS, STOCK_PROVIDER_SETUP_WRITES,
  isUnsafeStockProviderText, sanitizeStockProviderAuthState, sanitizeStockProviderInstallState,
  sanitizeStockUpdateState, sanitizeStockVersionAdvisory, stockManagedPolicySummary, stockProviderSetupInput,
} from "../../src/host/broker/stock-provider-setup.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import type { StockBinding } from "../packages/contracts/src/stock-scope.ts";
import { DESKTOP_STOCK_CHANNELS, DESKTOP_STOCK_EVENT } from "../apps/desktop/src/constants.ts";
import { DesktopLocalProviderAuthManager, type LocalProviderAuthHostPort } from "../apps/desktop/src/local-provider-auth.ts";
import { createStockPreloadApi } from "../apps/desktop/src/preload.ts";
import { StockEngineBridge, type StockEngineLease, type StockSocketEvent } from "../apps/desktop/src/stock-engine-bridge.ts";
import type { StockProviderSetupPort } from "../../src/host/broker/stock-engine-bridge.ts";
import { createStockProviderSetupPort } from "../apps/desktop/src/stock-provider-setup-port.ts";
import { ManagedPolicySummary } from "../packages/upstream-orchestration/src/generated/contracts/managedPolicy.ts";
import { OrchestrationV2ThreadStreamItem } from "../packages/upstream-orchestration/src/generated/contracts/orchestrationV2.ts";
import { ProviderAuthState, ProviderInstallState } from "../packages/upstream-orchestration/src/generated/contracts/providerSetup.ts";
import { WS_METHODS } from "../packages/upstream-orchestration/src/generated/contracts/rpc.ts";
import {
  ServerConfigStreamEvent, ServerProviderUpdateState, ServerProviderUpdatedPayload, ServerProviderVersionAdvisory,
} from "../packages/upstream-orchestration/src/generated/contracts/server.ts";
import { applyBrandRewrites } from "../scripts/brand-rewrites.mjs";

const require = createRequire(new URL("../apps/desktop/package.json", import.meta.url));
const { WebSocketServer: Server } = require("ws") as { WebSocketServer: typeof WebSocketServer };
const upstreamRequire = createRequire(new URL("../packages/upstream-orchestration/package.json", import.meta.url));
const { decodeUnknownSync } = await import(upstreamRequire.resolve("effect/Schema"));
/** Decodes against the mirrored upstream schema and refuses any key the schema does not name. */
const strict = (schema: unknown) => (value: unknown) => decodeUnknownSync(schema, { onExcessProperty: "error" })(value);

const leaseToken = "test-lease-bearer-unique";
const proofSecret = "test-lease-readiness-unique";
const bootToken = "test-owner-boot-token-unique";
const threadA = "thread:project:11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222";
const engineEnvironmentId = "0fe0a0b8-fa1b-4df7-93e7-6c10d01ffc4e";
const root = "app://commonswarm";
const date = "2026-12-08T00:00:00Z";
const ALL_CALLS = [...STOCK_PROVIDER_SETUP_WRITES, ...STOCK_PROVIDER_SETUP_STREAMS] as const;

// Assembled so this file holds no literal secret manager reference.
const SECRET_SCHEME = ["op", "//"].join(":");

/** Planted in every raw engine field a sanitizer must drop. None may reach the renderer. */
const CANARY = {
  path: "/home/private-owner/.codex/bin/codex",
  env: "OPENAI_API_KEY=sk-canary-environment-value",
  secretRef: `${SECRET_SCHEME}vault/canary-item/credential`,
  email: "private-owner@example.com",
  httpUrl: "http://127.0.0.1:53111/callback?code=canary-code",
  endpoint: "https://api.direct-canary.example/v1",
  command: "npm install -g @openai/codex@canary",
  output: "canary installer output line",
  token: "canary-access-token-value",
};
const LEAK = new RegExp([
  "private-owner", "sk-canary", SECRET_SCHEME, "canary-item", "127\\.0\\.0\\.1", "direct-canary", "npm install",
  "canary installer", "canary-access-token", "/home/", "\\.codex/bin", "OPENAI_API_KEY", "http://",
  leaseToken, proofSecret, bootToken,
].join("|"));
const noLeak = (value: unknown) => assert.doesNotMatch(JSON.stringify(value), LEAK);

const rawAuth = (extra: Record<string, unknown> = {}) => ({
  instanceId: "codex", phase: "idle", flowId: null, authorizationUrl: null, expiresAt: null, message: null,
  methods: [
    { id: "chatgpt", name: "ChatGPT", description: "Use your subscription", type: "agent", canRemove: true,
      accountEmail: CANARY.email, executablePath: CANARY.path },
    { id: "api-key", name: "API key", description: `Reads ${CANARY.env}`, type: "credentials", secretReference: CANARY.secretRef },
    { id: "cli-login", name: "Terminal login", description: null, type: "terminal", command: CANARY.command },
  ],
  credentialOwner: { email: CANARY.email, label: CANARY.email },
  executablePath: CANARY.path, environment: [{ key: "OPENAI_API_KEY", value: CANARY.env }],
  secretReference: CANARY.secretRef, endpoint: CANARY.endpoint, accessToken: CANARY.token, returnUrl: CANARY.httpUrl,
  ...extra,
});
const browser = (extra: Record<string, unknown> = {}) => ({
  type: "browser", id: "int-1", url: "https://auth.example.com/authorize?state=one", requiresConsent: true,
  acceptsCallback: true, callbackPort: 53111, redirectUri: CANARY.httpUrl, ...extra,
});
const waiting = (extra: Record<string, unknown> = {}) => rawAuth({
  phase: "waiting", flowId: "flow-1", authorizationUrl: "https://auth.example.com/authorize?state=one",
  expiresAt: date, message: "Continue in your browser.", interaction: browser(), ...extra,
});
const rawInstall = (extra: Record<string, unknown> = {}) => ({
  driver: "codex", operationId: null, phase: "idle", downloadedBytes: 0, totalBytes: null, version: null,
  installedVersion: "1.0.0", executablePath: CANARY.path, source: "managed", canRemove: true,
  message: `Installed at ${CANARY.path}`, downloadUrl: CANARY.endpoint, environment: CANARY.env, ...extra,
});
const rawProvider = (id: string, extra: Record<string, unknown> = {}) => ({
  driver: id, instanceId: id, displayName: id, enabled: true, installed: true, version: "1.0.0",
  status: "ready", checkedAt: date,
  auth: { status: "authenticated", email: CANARY.email, label: CANARY.email, canLogout: true, token: CANARY.token },
  models: [{ slug: "model-a", name: "Model A", isCustom: false, isDefault: true, capabilities: null }],
  setup: { canAuthenticate: true, canInstall: true, documentationUrl: CANARY.endpoint, installCommand: CANARY.command },
  versionAdvisory: {
    status: "behind_latest", currentVersion: "1.0.0", latestVersion: "1.1.0", updateCommand: CANARY.command,
    canUpdate: true, canInstallVersion: true, checkedAt: date, message: `Run ${CANARY.command} to update.`,
  },
  updateState: { status: "succeeded", startedAt: date, finishedAt: date, message: "Updated to 1.1.0.", output: CANARY.output },
  compatibilityAdvisory: { status: "unsupported", recommendedVersion: "0.9.0", message: CANARY.command },
  usageLimits: { needsUsageAccess: true, resetCredits: { availableCount: 2 }, windows: [], accountEmail: CANARY.email },
  runtimePaths: { executable: CANARY.path }, binaryPath: CANARY.path,
  environment: [{ key: "OPENAI_API_KEY", value: CANARY.env }], secretReference: CANARY.secretRef,
  ...extra,
});
const rawConfig = (providers: unknown[], settings: Record<string, unknown> = {}) => ({
  environment: { environmentId: engineEnvironmentId, platform: { os: "darwin", arch: "arm64" }, serverVersion: "1" },
  providers,
  featureFlags: ["secretProviders"], secretReferences: true,
  managedPolicy: { organization: "Engine Corp", lockedSettings: [], supportUrl: CANARY.endpoint },
  settings: {
    enableProviderUpdateChecks: true,
    secretProviders: { vault: { reference: CANARY.secretRef } },
    providerInstances: { codex: {
      driver: "codex", config: { setupMode: "managed", binaryPath: CANARY.path, launchArgs: [CANARY.env] },
      environment: [{ key: "OPENAI_API_KEY", value: CANARY.env }],
    } },
    ...settings,
  },
});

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

/** The lease socket engine. Provider setup must never reach it. */
async function leaseEngine(t: TestContext) {
  const requests: Array<{ id: string | number; tag: string; payload: unknown }> = [];
  const frames: Array<{ _tag: string }> = [];
  const server = createServer((req, res) => {
    const url = new URL(req.url!, "http://127.0.0.1");
    if (url.pathname.endsWith("/desktop-readiness")) {
      res.end(deriveDesktopReadinessProof(proofSecret, url.searchParams.get("challenge")!));
      return;
    }
    res.setHeader("content-type", "application/json");
    if (url.pathname === "/api/auth/session") {
      res.end(JSON.stringify({ authenticated: true, sessionId: leaseToken, permissions: [
        "orchestration:read", "orchestration:operate", "settings:write", "providers:manage", "environment:maintain",
        "access:write", "filesystem:read",
      ] }));
    } else if (url.pathname.endsWith("/environment")) {
      res.end(JSON.stringify({ environmentId: engineEnvironmentId, orchestrationProtocolVersion: 2,
        serverVersion: "1.0.0", platform: { os: "darwin", arch: "arm64" } }));
    } else {
      res.end("{}");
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
    port: address.port, generation: 1, token: leaseToken, readinessSecret: proofSecret,
    expiresAt: Date.now() + 600_000, engineEnvironmentId,
  };
  return {
    lease, requests, frames,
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

type OwnerCall = { kind: "call" | "subscribe"; method: string; payload: Record<string, unknown> };
type OwnerReply = (payload: Record<string, unknown>) => unknown;

/** The owner's own engine session: the only place provider setup may run. */
function ownerEngine() {
  const calls: OwnerCall[] = [];
  const replies = new Map<string, OwnerReply>([
    ["server.refreshProviders", () => ({ providers: [] })],
    ["provider.auth.cancel", () => rawAuth({ phase: "cancelled" })],
    ["provider.install.cancel", () => rawInstall({ phase: "cancelled" })],
  ]);
  const gates = new Map<string, Promise<void>>();
  const streams: Array<{
    method: string; instanceId: unknown; session: number; cancelled: boolean;
    handlers: Parameters<NonNullable<EngineTransport["subscribe"]>>[2];
  }> = [];
  const sessions: Array<{ scopes: readonly string[]; shut: boolean }> = [];
  let openGate: Promise<void> | null = null;
  let opening = 0;
  const open: LocalProviderAuthHostPort["openLocalOwnerEngineTransport"] = async (scopes) => {
    opening++;
    if (openGate) await openGate;
    const session = { scopes: [...scopes], shut: false };
    const index = sessions.push(session) - 1;
    const transport: EngineTransport = {
      call: async <T>(method: string, params: Record<string, unknown>, beforeDispatch?: () => void) => {
        if (session.shut) throw new Error("Engine transport is closed.");
        beforeDispatch?.();
        calls.push({ kind: "call", method, payload: structuredClone(params) });
        await gates.get(method);
        if (session.shut) throw new Error("Engine transport is closed.");
        const reply = replies.get(method);
        if (!reply) throw new Error(`unexpected owner engine call ${method}`);
        return reply(params) as T;
      },
      subscribe: async (method, params, handlers) => {
        if (session.shut) throw new Error("Engine transport is closed.");
        calls.push({ kind: "subscribe", method, payload: structuredClone(params) });
        if (method === "server.updateProvider") {
          const entry = { method, instanceId: params.instanceId, session: index, cancelled: false, handlers };
          streams.push(entry);
          void (async () => {
            try {
              await gates.get(method);
              if (entry.cancelled) return;
              const reply = replies.get(method);
              if (!reply) throw new Error("unexpected provider update");
              reply(params);
            } catch (error) {
              if (!entry.cancelled) handlers.onError?.(error as Error);
            }
            if (!entry.cancelled) {
              entry.cancelled = true;
              handlers.onEnd?.();
            }
          })();
          return async () => { entry.cancelled = true; };
        }
        const entry = { method, instanceId: params.instanceId, session: index, cancelled: false, handlers };
        streams.push(entry);
        return async () => { entry.cancelled = true; };
      },
    };
    return {
      transport,
      close: async () => {
        session.shut = true;
        for (const stream of streams) if (stream.session === index) stream.cancelled = true;
      },
    };
  };
  return {
    calls, replies, sessions, open,
    get opening() { return opening; },
    reply: (method: string, reply: OwnerReply) => { replies.set(method, reply); },
    hold: (method: string) => { const gate = deferred(); gates.set(method, gate.promise); return () => { gates.delete(method); gate.resolve(); }; },
    holdOpen: () => { const gate = deferred(); openGate = gate.promise; return () => { openGate = null; gate.resolve(); }; },
    live: (method: string) => streams.filter((stream) => !stream.cancelled && stream.method === method).length,
    push: (method: string, instanceId: string, item: unknown) => {
      for (const stream of streams) {
        if (!stream.cancelled && stream.method === method && stream.instanceId === instanceId) stream.handlers.onItem(item);
      }
    },
    /** The engine ends the owner session, as it does when another owner session replaces it. */
    displace: () => {
      const index = sessions.length - 1;
      sessions[index]!.shut = true;
      for (const stream of streams) {
        if (stream.session !== index || stream.cancelled) continue;
        stream.cancelled = true;
        stream.handlers.onError?.(new Error("Engine WebSocket transport closed."));
        stream.handlers.onEnd?.();
      }
    },
    named: (method: string) => calls.filter((call) => call.method === method),
  };
}

interface DeskOptions {
  readonly scope?: Partial<StockBinding>;
  readonly allowed?: readonly string[];
  readonly providerSetup?: boolean;
  readonly settingsAuthority?: boolean;
  /** Replaces the Desktop owner port, to observe the bridge alone. */
  readonly port?: StockProviderSetupPort;
}

function desk(t: TestContext, lease: StockEngineLease, options: DeskOptions = {}) {
  const stateDir = mkdtempSync(join(tmpdir(), "cs-stock-provider-setup-"));
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));
  const writePolicy = (allowed: readonly string[]) => writePrivateBrokerJsonSync(
    resolveHostStatePaths(stateDir).policyPath, { ...createDefaultHostPolicy(), allowed_providers: [...allowed] });
  let allowed = [...(options.allowed ?? ["codex", "claudeAgent"])];
  writePolicy(allowed);
  let loginId = "login-a";
  let workspaceId = "workspace-a";
  let generation = 1;
  const scope: StockBinding = {
    ownerId: "owner", workspaceId, seatId: "seat-a", projectId: "project-a", threadId: threadA,
    engineId: "local", deviceId: "device-a", deviceGeneration: 1, bindingId: "binding-a", epoch: 1,
    role: "owner", canWrite: true, runtimeCeiling: "approval-required", provider: "codex",
    keyId: "local-key", localOwner: true, ...options.scope,
  };
  const context = (): PinnedAccountContext => {
    const pinned = { loginId, workspaceId, viewGeneration: generation };
    return { ...pinned, userId: "owner", isCurrent: () =>
      pinned.loginId === loginId && pinned.workspaceId === workspaceId && pinned.viewGeneration === generation };
  };
  const owner = ownerEngine();
  const hostPort: LocalProviderAuthHostPort = {
    stateDir,
    getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: "owner" }),
    getOwnerAuthToken: () => bootToken,
    openLocalOwnerEngineTransport: owner.open,
  };
  const manager = new DesktopLocalProviderAuthManager({ getHost: () => hostPort });
  let authorizations = 0;
  const authorizeSettings = async () => { authorizations++; return { allowedProviders: [...allowed] }; };
  const frame = { url: root + "/index.html" };
  const window = { mainFrame: frame, send() {} };
  const sender = { sender: window, senderFrame: frame };
  const events: StockSocketEvent[] = [];
  const listeners = new Set<(_event: unknown, data: unknown) => void>();
  const bridge = new StockEngineBridge({
    getWindow: () => window, getContext: context, getLease: () => lease, origins: new Set([root]),
    ...(options.settingsAuthority === false ? {} : { authorizeSettings, writeProviderOverride: async () => undefined }),
    ...(options.providerSetup === false ? {} : {
      providerSetup: options.port ?? createStockProviderSetupPort({ manager, authorizeSettings }),
    }),
    resolveBinding: async (_pinned, thread) => scope.threadId === thread ? scope : null,
    watchBinding: async () => undefined,
    send: (_window, event) => {
      events.push(event);
      for (const listener of listeners) listener({}, event);
    },
  });
  t.after(async () => { bridge.clear(); await manager.reset(); });
  const ipc = createStockPreloadApi({
    invoke: async (channel, payload) => {
      const pair = Object.entries(DESKTOP_STOCK_CHANNELS).find(([, name]) => name === channel);
      assert(pair);
      return bridge.invoke(pair[0] as keyof typeof DESKTOP_STOCK_CHANNELS, sender, payload);
    },
    on: (channel, listener) => { assert.equal(channel, DESKTOP_STOCK_EVENT); listeners.add(listener); },
    removeListener: (_channel, listener) => { listeners.delete(listener); },
  });
  let reference = "";
  const wire = (payload: Record<string, unknown>) => ipc.send({ reference, id: "socket", frame: JSON.stringify(payload) });
  const frames = () => events.flatMap((event) => event.kind === "message" && event.frame ? [JSON.parse(event.frame)] : []);
  return {
    bridge, manager, owner, events, frames,
    get authorizations() { return authorizations; },
    connect: async () => {
      const result = await ipc.register({ threadId: threadA, seatId: "seat-a" }) as { ok: boolean; data: { reference: string } };
      assert.equal(result.ok, true);
      reference = result.data.reference;
      assert.equal((await ipc.open({ reference, id: "socket", path: "ws", headers: [] }) as { ok: boolean }).ok, true);
      await until(() => events.some((event) => event.kind === "open"), "socket open");
    },
    session: async () => {
      const res = await ipc.http({ reference, id: "request", segments: ["api", "auth", "session"], method: "GET" }) as {
        ok: boolean; data: { body: string };
      };
      assert.equal(res.ok, true);
      return JSON.parse(res.data.body) as { permissions: string[]; scopes: string[] };
    },
    send: (id: number, tag: string, payload: unknown) => wire({ _tag: "Request", id: String(id), tag, payload, headers: [] }),
    ack: (id: number) => wire({ _tag: "Ack", requestId: String(id) }),
    interrupt: (id: number) => wire({ _tag: "Interrupt", requestId: String(id) }),
    exit: async (id: number) => {
      const match = () => frames().find((entry) => entry._tag === "Exit" && entry.requestId === String(id));
      await until(() => match() !== undefined, `exit ${id}`);
      return match().exit as { _tag: string; value?: any };
    },
    chunks: (id: number) => frames().filter((entry) => entry._tag === "Chunk" && entry.requestId === String(id))
      .flatMap((entry) => entry.values as any[]),
    chunk: async (id: number, index: number) => {
      const values = () => frames().filter((entry) => entry._tag === "Chunk" && entry.requestId === String(id))
        .flatMap((entry) => entry.values as any[]);
      await until(() => values().length > index, `chunk ${index} of ${id}`);
      return values()[index];
    },
    closed: () => events.some((event) => event.kind === "close"),
    setAllowed: (next: readonly string[], level: "both" | "bridge" | "policy" = "both") => {
      if (level !== "policy") allowed = [...next];
      if (level !== "bridge") writePolicy(next);
    },
    switchAccount: () => { loginId = "login-other"; generation++; bridge.handleChange(); },
    switchWorkspace: () => { workspaceId = "workspace-b"; generation++; bridge.handleChange(); },
  };
}

/** One well-formed request per admitted call, in an order a fresh view can run. */
const SAMPLE: Record<(typeof ALL_CALLS)[number], unknown> = {
  "provider.auth.subscribe": { instanceId: "codex" },
  "provider.install.subscribe": { instanceId: "codex" },
  "provider.auth.start": { instanceId: "codex", methodId: "chatgpt", callbackMode: "client" },
  "provider.auth.respond": { instanceId: "codex", flowId: "flow-1", interactionId: "int-1", response: { type: "browser", action: "accept" } },
  "provider.auth.complete": { instanceId: "codex", flowId: "flow-1", callbackUrl: "https://auth.example.com/done?code=abc" },
  "provider.auth.cancel": { instanceId: "codex", flowId: "flow-1" },
  "provider.auth.logout": { instanceId: "codex" },
  "provider.auth.removeMethod": { instanceId: "codex", methodId: "api-key" },
  "provider.install.start": { instanceId: "codex" },
  "provider.install.cancel": { instanceId: "codex", operationId: "op-1" },
  "provider.install.remove": { instanceId: "codex" },
  "server.updateProvider": { provider: "codex", instanceId: "codex" },
};

test("the inventory admits exactly the twelve provider setup calls for the local owner", () => {
  const rpc = stockProtocolInventory.classifications.rpc as Record<string, string>;
  const subscription = stockProtocolInventory.classifications.subscription as Record<string, string>;
  assert.equal(ALL_CALLS.length, 12);
  assert.deepEqual(Object.keys(SAMPLE).sort(), [...ALL_CALLS].sort());
  assert.deepEqual(Object.keys(rpc).filter((name) => rpc[name] === "local_owner_write").sort(), [...STOCK_PROVIDER_SETUP_WRITES].sort());
  assert.deepEqual(Object.keys(rpc).filter((name) => rpc[name] === "local_owner_stream").sort(), [...STOCK_PROVIDER_SETUP_STREAMS].sort());
  assert.deepEqual(Object.keys(subscription).filter((name) => subscription[name].startsWith("local_owner")).sort(),
    [...STOCK_PROVIDER_SETUP_STREAMS].sort());
  for (const name of ["server.updateServer", "server.updateServerWithProgress", "server.getNpmRelease", "server.commitDesktopUpdate"]) {
    assert.equal(rpc[name], "unavailable", name);
  }
});

test("the local owner runs all twelve calls on the owner session and every frame decodes as the upstream schema", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  const { owner } = ui;
  await ui.connect();
  assert.ok((await ui.session()).permissions.includes("providers:manage"));
  const auth = strict(ProviderAuthState);
  const install = strict(ProviderInstallState);

  await ui.send(1, "provider.auth.subscribe", SAMPLE["provider.auth.subscribe"]);
  await until(() => owner.live("provider.auth.subscribe") === 1, "auth stream");
  owner.push("provider.auth.subscribe", "codex", rawAuth());
  const idle = auth(await ui.chunk(1, 0));
  assert.deepEqual(idle.methods, [
    { id: "chatgpt", name: "ChatGPT", description: "Use your subscription", type: "agent", canRemove: true },
    { id: "api-key", name: "API key", description: null, type: "credentials" },
  ]);
  await ui.ack(1);

  await ui.send(2, "provider.install.subscribe", SAMPLE["provider.install.subscribe"]);
  await until(() => owner.live("provider.install.subscribe") === 1, "install stream");
  owner.push("provider.install.subscribe", "codex", rawInstall());
  assert.deepEqual(install(await ui.chunk(2, 0)), {
    driver: "codex", operationId: null, phase: "idle", downloadedBytes: 0, totalBytes: null, version: null,
    installedVersion: "1.0.0", source: "managed", canRemove: true, message: null,
  });

  owner.reply("provider.auth.start", () => waiting());
  await ui.send(3, "provider.auth.start", SAMPLE["provider.auth.start"]);
  const started = await ui.exit(3);
  assert.equal(started._tag, "Success");
  assert.deepEqual(auth(started.value).interaction, {
    type: "browser", id: "int-1", url: "https://auth.example.com/authorize?state=one", requiresConsent: true, acceptsCallback: true,
  });
  assert.equal(auth(await ui.chunk(1, 1)).phase, "waiting");

  owner.reply("provider.auth.respond", () => waiting({ message: "Waiting for the browser." }));
  await ui.send(4, "provider.auth.respond", SAMPLE["provider.auth.respond"]);
  assert.equal(auth((await ui.exit(4)).value).flowId, "flow-1");

  owner.reply("provider.auth.complete", () => rawAuth({ phase: "verifying", flowId: "flow-1" }));
  await ui.send(5, "provider.auth.complete", SAMPLE["provider.auth.complete"]);
  assert.equal(auth((await ui.exit(5)).value).phase, "verifying");

  await ui.send(6, "provider.auth.cancel", SAMPLE["provider.auth.cancel"]);
  assert.equal(auth((await ui.exit(6)).value).phase, "cancelled");

  owner.reply("provider.auth.removeMethod", () => rawAuth({ methods: [rawAuth().methods[0]] }));
  await ui.send(7, "provider.auth.removeMethod", SAMPLE["provider.auth.removeMethod"]);
  assert.deepEqual(auth((await ui.exit(7)).value).methods.map((method: { id: string }) => method.id), ["chatgpt"]);

  owner.reply("provider.auth.logout", () => rawAuth());
  await ui.send(8, "provider.auth.logout", SAMPLE["provider.auth.logout"]);
  assert.equal(auth((await ui.exit(8)).value).phase, "idle");

  owner.reply("provider.install.start", () => rawInstall({
    phase: "downloading", operationId: "op-1", downloadedBytes: 10, totalBytes: 100, version: "1.1.0",
  }));
  await ui.send(9, "provider.install.start", SAMPLE["provider.install.start"]);
  assert.deepEqual(install((await ui.exit(9)).value), {
    driver: "codex", operationId: "op-1", phase: "downloading", downloadedBytes: 10, totalBytes: 100, version: "1.1.0",
    installedVersion: "1.0.0", source: "managed", canRemove: true, message: null,
  });

  await ui.send(10, "provider.install.cancel", SAMPLE["provider.install.cancel"]);
  assert.equal(install((await ui.exit(10)).value).phase, "cancelled");

  owner.reply("provider.install.remove", () => rawInstall({ installedVersion: null, canRemove: false, message: "Removed." }));
  await ui.send(11, "provider.install.remove", SAMPLE["provider.install.remove"]);
  assert.equal(install((await ui.exit(11)).value).message, "Removed.");

  owner.reply("server.updateProvider", () => ({ providers: [] }));
  owner.reply("server.getConfig", () => rawConfig([rawProvider("codex"), rawProvider("grok"), rawProvider("acpRegistry")]));
  await ui.send(12, "server.updateProvider", SAMPLE["server.updateProvider"]);
  const updated = await ui.exit(12);
  assert.equal(updated._tag, "Success");
  decodeUnknownSync(ServerProviderUpdatedPayload)(updated.value);
  assert.deepEqual(updated.value.providers.map((row: { instanceId: string }) => row.instanceId), ["codex"]);
  const [row] = updated.value.providers;
  assert.deepEqual(strict(ServerProviderVersionAdvisory)(row.versionAdvisory), {
    status: "behind_latest", currentVersion: "1.0.0", latestVersion: "1.1.0", updateCommand: null, canUpdate: true,
    checkedAt: date, message: null,
  });
  assert.ok(Object.hasOwn(row.versionAdvisory, "updateCommand"));
  assert.deepEqual(strict(ServerProviderUpdateState)(row.updateState), {
    status: "succeeded", startedAt: date, finishedAt: date, message: "Updated to 1.1.0.", output: null,
  });
  assert.ok(Object.hasOwn(row.updateState, "output"));
  assert.deepEqual(row.setup, { canAuthenticate: true, canInstall: true });
  assert.deepEqual(row.auth, { status: "authenticated", canLogout: true });

  // The exact payloads the engine received: nothing the renderer sent beyond the allowlist.
  assert.deepEqual(owner.calls.filter((call) => call.method !== "server.refreshProviders"), [
    { kind: "subscribe", method: "provider.auth.subscribe", payload: { instanceId: "codex" } },
    { kind: "subscribe", method: "provider.install.subscribe", payload: { instanceId: "codex" } },
    { kind: "call", method: "provider.auth.start", payload: { instanceId: "codex", methodId: "chatgpt", callbackMode: "server" } },
    { kind: "call", method: "provider.auth.respond", payload: SAMPLE["provider.auth.respond"] },
    { kind: "call", method: "provider.auth.complete", payload: SAMPLE["provider.auth.complete"] },
    { kind: "call", method: "provider.auth.cancel", payload: SAMPLE["provider.auth.cancel"] },
    { kind: "call", method: "provider.auth.removeMethod", payload: SAMPLE["provider.auth.removeMethod"] },
    { kind: "call", method: "provider.auth.logout", payload: { instanceId: "codex" } },
    { kind: "call", method: "provider.install.start", payload: { instanceId: "codex" } },
    { kind: "call", method: "provider.install.cancel", payload: SAMPLE["provider.install.cancel"] },
    { kind: "call", method: "provider.install.remove", payload: { instanceId: "codex" } },
    { kind: "subscribe", method: "server.updateProvider", payload: { provider: "codex", instanceId: "codex" } },
    { kind: "call", method: "server.getConfig", payload: {} },
  ]);
  assert.deepEqual(owner.sessions.map((session) => session.scopes), [["orchestration:read", "settings:write", "providers:manage"]]);
  // The lease socket carried none of it, not even the acknowledgement.
  assert.deepEqual(host.frames, []);
  for (const value of ui.chunks(1)) auth(value);
  for (const value of ui.chunks(2)) install(value);
  noLeak(ui.events);
});

test("viewer, relayed, keyless and read-only bindings are refused every call before any engine is reached", { timeout: 30_000 }, async (t) => {
  const refused: Array<[string, DeskOptions]> = [
    ["viewer", { scope: { role: "viewer" } }],
    ["not the local owner", { scope: { localOwner: false } }],
    ["no local owner flag", { scope: { localOwner: undefined } }],
    ["missing key", { scope: { keyId: undefined } }],
    ["read-only", { scope: { canWrite: false } }],
    ["no owner port", { providerSetup: false }],
    ["no settings authority", { settingsAuthority: false }],
  ];
  for (const [label, options] of refused) {
    const host = await leaseEngine(t);
    const ui = desk(t, host.lease, options);
    await ui.connect();
    const session = await ui.session();
    assert.ok(!session.permissions.includes("providers:manage"), label);
    assert.ok(!session.scopes.includes("providers:manage"), label);
    assert.ok(!session.permissions.includes("environment:maintain"), label);
    for (const [index, method] of ALL_CALLS.entries()) {
      await ui.send(index + 1, method, SAMPLE[method]);
      assert.equal((await ui.exit(index + 1))._tag, "Failure", `${label} ${method}`);
    }
    assert.match(JSON.stringify(ui.frames()), /Scoped operation unavailable/, label);
    assert.equal(ui.owner.opening, 0, label);
    assert.deepEqual(ui.owner.calls, [], label);
    assert.deepEqual(host.requests, [], label);
    assert.equal(ui.chunks(1).length + ui.chunks(2).length, 0, label);
  }
  // Positive control: the same harness admits the local owner.
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  await ui.connect();
  ui.owner.reply("provider.install.start", () => rawInstall({ phase: "downloading", operationId: "op-1" }));
  await ui.send(1, "provider.install.start", SAMPLE["provider.install.start"]);
  assert.equal((await ui.exit(1))._tag, "Success");
  assert.equal(ui.owner.named("provider.install.start").length, 1);
});

test("payloads outside the exact allowlist are refused with no engine call", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  await ui.connect();
  await ui.send(1, "provider.auth.subscribe", { instanceId: "codex" });
  await until(() => ui.owner.live("provider.auth.subscribe") === 1, "auth stream");
  ui.owner.push("provider.auth.subscribe", "codex", waiting());
  await ui.chunk(1, 0);
  const before = ui.owner.calls.length;
  const rejected: Array<[string, unknown]> = [
    ["server.updateProvider", { provider: "codex", instanceId: "codex", targetVersion: "9.9.9" }],
    ["server.updateProvider", { provider: "codex", instanceId: "codex", command: CANARY.command }],
    ["server.updateProvider", { provider: "codex" }],
    ["server.updateProvider", { provider: "codex", instanceId: "claudeAgent" }],
    ["server.updateProvider", { provider: "grok", instanceId: "grok" }],
    ["provider.auth.start", { instanceId: "codex", returnUrl: "https://evil.example/return" }],
    ["provider.auth.start", { instanceId: "codex", callbackMode: "relay" }],
    ["provider.auth.start", { instanceId: "codex", methodId: "cli-login" }],
    ["provider.auth.start", { instanceId: "codex", methodId: "unknown-method" }],
    ["provider.auth.start", { instanceId: "codex-work" }],
    ["provider.auth.start", { instanceId: "acpRegistry" }],
    ["provider.auth.start", { instanceId: "__proto__" }],
    ["provider.auth.start", { instanceId: "grok" }],
    ["provider.auth.start", "codex"],
    ["provider.auth.start", [{ instanceId: "codex" }]],
    ["provider.auth.respond", { instanceId: "codex", flowId: "flow-1", interactionId: "int-1", response: { type: "terminal", input: "y\n" } }],
    ["provider.auth.respond", { instanceId: "codex", flowId: "flow-1", interactionId: "int-1", response: { type: "browser", action: "accept", url: "https://evil.example" } }],
    ["provider.auth.respond", { instanceId: "codex", flowId: "flow-1", interactionId: "int-1", response: { type: "credentials", values: {} } }],
    ["provider.auth.respond", { instanceId: "codex", flowId: "flow-1", interactionId: "int-1", response: { type: "credentials", values: { key: 1 } } }],
    ["provider.auth.complete", { instanceId: "codex", flowId: "flow-1", callbackUrl: "https://auth.example.com/done", returnUrl: "x" }],
    ["provider.auth.complete", { instanceId: "codex", flowId: "flow-1", callbackUrl: "line\nbreak" }],
    ["provider.auth.cancel", { instanceId: "codex", flowId: "flow-1", force: true }],
    ["provider.auth.logout", { instanceId: "codex", all: true }],
    ["provider.auth.removeMethod", { instanceId: "codex" }],
    ["provider.install.start", { instanceId: "codex", version: "9.9.9" }],
    ["provider.install.start", { instanceId: "codex", url: CANARY.endpoint }],
    ["provider.install.cancel", { instanceId: "codex" }],
    ["provider.install.remove", { instanceId: "codex", path: CANARY.path }],
    ["provider.install.subscribe", { instanceId: "codex", after: 1 }],
    ["provider.auth.subscribe", { instanceId: "hermes" }],
  ];
  for (const [index, [method, payload]] of rejected.entries()) {
    await ui.send(100 + index, method, payload);
    assert.equal((await ui.exit(100 + index))._tag, "Failure", `${method} ${JSON.stringify(payload)}`);
  }
  assert.equal(ui.owner.calls.length, before);
  assert.deepEqual(host.requests, []);
  // Positive control: the well-formed twin of a refused request goes through.
  ui.owner.reply("provider.auth.respond", () => waiting());
  await ui.send(900, "provider.auth.respond", SAMPLE["provider.auth.respond"]);
  assert.equal((await ui.exit(900))._tag, "Success");
});

test("the allowlist validator forwards an exact payload and nothing else", () => {
  assert.deepEqual(stockProviderSetupInput("provider.auth.start", { instanceId: "codex", callbackMode: "client" }), {
    method: "provider.auth.start", provider: "codex", payload: { instanceId: "codex", callbackMode: "server" },
  });
  assert.deepEqual(stockProviderSetupInput("server.updateProvider", { provider: "muse", instanceId: "muse" })?.payload,
    { provider: "muse", instanceId: "muse" });
  assert.deepEqual(stockProviderSetupInput("provider.auth.respond", {
    instanceId: "codex", flowId: "f", interactionId: "i", response: { type: "credentials", values: { apiKey: "value" } },
  })?.payload.response, { type: "credentials", values: { apiKey: "value" } });
  const polluted = JSON.parse('{"instanceId":"codex","__proto__":{"targetVersion":"1"}}');
  assert.equal(stockProviderSetupInput("provider.install.start", polluted), null);
  assert.equal(stockProviderSetupInput("provider.install.start", Object.create({ instanceId: "codex" })), null);
  assert.equal(stockProviderSetupInput("provider.install.start", new (class Payload { instanceId = "codex"; })()), null);
  for (const method of ["server.updateServer", "provider.chatgpt.import-profile", "provider.mcpSignIn.start",
    "provider.consumeResetCredit", "server.updateSettings", "toString"]) {
    assert.equal(stockProviderSetupInput(method, { instanceId: "codex" }), null, method);
  }
});

test("free text that could carry a path, a value, a reference, an email or an address is withheld", () => {
  for (const text of [
    CANARY.path, `Installed at ${CANARY.path}`, "see ~/.codex/config.toml", "C:\\Users\\owner\\codex.exe", "open ./bin/codex",
    CANARY.env, "set FOO=bar first", CANARY.secretRef, "uses $OPENAI_API_KEY", "from ${HOME}", "keychain:codex",
    CANARY.email, CANARY.httpUrl, CANARY.endpoint, "visit https://example.com/docs", "file:///etc/passwd",
  ]) assert.equal(isUnsafeStockProviderText(text), true, text);
  for (const text of [
    "Continue in your browser.", "Updated to 1.1.0.", "Sign in and/or retry.", "Downloading 10 of 100 MB (10%).",
    "Version 2.0.0-beta.1 is available.", "Signed in.", "Removed.",
  ]) assert.equal(isUnsafeStockProviderText(text), false, text);
});

test("sanitizers rebuild each state field by field and keep the required nullable keys", () => {
  const auth = sanitizeStockProviderAuthState(waiting({ message: `Token ${CANARY.token} at ${CANARY.path}` }), "codex")!;
  strict(ProviderAuthState)(auth);
  assert.equal(auth.message, null);
  noLeak(auth);
  assert.equal(sanitizeStockProviderAuthState(waiting({ instanceId: "claudeAgent" }), "codex"), null);
  assert.equal(sanitizeStockProviderAuthState({ instanceId: "codex", phase: "exploded" }, "codex"), null);
  const device = sanitizeStockProviderAuthState(waiting({
    interaction: { type: "deviceCode", id: "int-2", url: "https://auth.example.com/device", userCode: "ABCD-1234", secret: CANARY.token },
  }), "codex")!;
  assert.deepEqual(strict(ProviderAuthState)(device).interaction,
    { type: "deviceCode", id: "int-2", url: "https://auth.example.com/device", userCode: "ABCD-1234" });
  const credentials = sanitizeStockProviderAuthState(waiting({
    authorizationUrl: null,
    interaction: { type: "credentials", id: "int-3", fields: [{ name: "apiKey", label: "API key", secret: true, value: CANARY.token }] },
  }), "codex")!;
  assert.deepEqual(strict(ProviderAuthState)(credentials).interaction,
    { type: "credentials", id: "int-3", fields: [{ name: "apiKey", label: "API key", secret: true }] });
  for (const interaction of [
    { type: "terminal", id: "term-1", output: CANARY.output },
    browser({ url: CANARY.httpUrl }),
    browser({ url: "https://user:pass@auth.example.com/authorize" }),
    { type: "deviceCode", id: "int-2", url: "javascript:alert(1)", userCode: "ABCD" },
    { type: "mystery", id: "int-9" },
  ]) {
    const blocked = sanitizeStockProviderAuthState(waiting({ interaction }), "codex")!;
    strict(ProviderAuthState)(blocked);
    assert.deepEqual([blocked.phase, blocked.interaction, blocked.authorizationUrl, blocked.message],
      ["failed", null, null, STOCK_PROVIDER_AUTH_UNAVAILABLE], JSON.stringify(interaction));
    noLeak(blocked);
  }
  const install = sanitizeStockProviderInstallState({ driver: "codex", phase: "verifying", canRemove: "yes", totalBytes: -1 }, "codex")!;
  assert.deepEqual(strict(ProviderInstallState)(install), {
    driver: "codex", operationId: null, phase: "verifying", downloadedBytes: 0, totalBytes: null, version: null,
    installedVersion: null, canRemove: false, message: null,
  });
  assert.equal(sanitizeStockProviderInstallState(rawInstall({ driver: "grok" }), "codex"), null);
  const advisory = sanitizeStockVersionAdvisory({ status: "unknown" })!;
  assert.deepEqual(strict(ServerProviderVersionAdvisory)(advisory), {
    status: "unknown", currentVersion: null, latestVersion: null, updateCommand: null, canUpdate: false, checkedAt: null, message: null,
  });
  assert.equal(sanitizeStockVersionAdvisory({ status: "invented" }), null);
  const update = sanitizeStockUpdateState({ status: "failed", message: CANARY.output, output: `first line\n${CANARY.output}\n` })!;
  assert.deepEqual(strict(ServerProviderUpdateState)(update),
    { status: "failed", startedAt: null, finishedAt: null, message: null, output: null });
});

test("a terminal sign-in is never offered and a flow that needs one is ended on the engine", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  const { owner } = ui;
  await ui.connect();
  const auth = strict(ProviderAuthState);
  await ui.send(1, "provider.auth.subscribe", { instanceId: "codex" });
  await until(() => owner.live("provider.auth.subscribe") === 1, "auth stream");
  owner.push("provider.auth.subscribe", "codex", rawAuth());
  assert.ok(!JSON.stringify(await ui.chunk(1, 0)).includes("cli-login"));

  // The engine answers a start with a terminal interaction: the owner sees a failed flow, the engine a cancel.
  owner.reply("provider.auth.start", () => waiting({
    flowId: "flow-term", authorizationUrl: null, interaction: { type: "terminal", id: "term-1", output: CANARY.output },
  }));
  await ui.send(2, "provider.auth.start", { instanceId: "codex" });
  const started = auth((await ui.exit(2)).value);
  assert.deepEqual([started.phase, started.interaction, started.message], ["failed", null, STOCK_PROVIDER_AUTH_UNAVAILABLE]);
  await until(() => owner.named("provider.auth.cancel").length === 1, "terminal flow cancel");
  assert.deepEqual(owner.named("provider.auth.cancel")[0]!.payload, { instanceId: "codex", flowId: "flow-term" });

  // The same holds when the terminal interaction arrives on the stream, and for an unsafe sign-in address.
  owner.push("provider.auth.subscribe", "codex", waiting({ flowId: "flow-late", interaction: { type: "terminal", id: "term-2" } }));
  await until(() => owner.named("provider.auth.cancel").some((call) => call.payload.flowId === "flow-late"), "late terminal cancel");
  owner.push("provider.auth.subscribe", "codex", waiting({ flowId: "flow-http", interaction: browser({ url: CANARY.httpUrl }) }));
  await until(() => owner.named("provider.auth.cancel").some((call) => call.payload.flowId === "flow-http"), "unsafe address cancel");
  await until(() => ui.chunks(1).some((value) => value.flowId === "flow-http"), "unsafe address chunk");
  for (const value of ui.chunks(1)) {
    auth(value);
    assert.ok(value.interaction === null || value.interaction === undefined || value.interaction.type !== "terminal");
  }
  // Nothing can answer a flow that was refused.
  const respond = owner.named("provider.auth.respond").length;
  await ui.send(3, "provider.auth.respond", { instanceId: "codex", flowId: "flow-http", interactionId: "int-1", response: { type: "browser", action: "accept" } });
  assert.equal((await ui.exit(3))._tag, "Failure");
  assert.equal(owner.named("provider.auth.respond").length, respond);
  noLeak(ui.events);
});

test("respond, complete, cancel and remove act only on what the engine confirmed for this view", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  const { owner } = ui;
  await ui.connect();
  const mutating = () => owner.calls.filter((call) => call.kind === "call" && call.method !== "server.refreshProviders").length;
  // Before any flow exists nothing can be answered.
  for (const [index, method] of (["provider.auth.respond", "provider.auth.complete", "provider.auth.cancel",
    "provider.auth.removeMethod", "provider.install.cancel"] as const).entries()) {
    await ui.send(1 + index, method, SAMPLE[method]);
    assert.equal((await ui.exit(1 + index))._tag, "Failure", method);
  }
  assert.equal(mutating(), 0);
  // A guess opens no owner session at all.
  assert.equal(owner.opening, 0);

  await ui.send(11, "provider.auth.subscribe", { instanceId: "codex" });
  await ui.send(12, "provider.install.subscribe", { instanceId: "codex" });
  await until(() => owner.live("provider.auth.subscribe") === 1 && owner.live("provider.install.subscribe") === 1, "streams");
  owner.push("provider.auth.subscribe", "codex", waiting());
  owner.push("provider.install.subscribe", "codex", rawInstall({ phase: "downloading", operationId: "op-1" }));
  await ui.chunk(11, 0);
  await ui.chunk(12, 0);
  const guessed: Array<[string, unknown]> = [
    ["provider.auth.respond", { ...(SAMPLE["provider.auth.respond"] as object), flowId: "flow-2" }],
    ["provider.auth.respond", { ...(SAMPLE["provider.auth.respond"] as object), interactionId: "int-2" }],
    ["provider.auth.complete", { ...(SAMPLE["provider.auth.complete"] as object), flowId: "flow-2" }],
    ["provider.auth.cancel", { instanceId: "codex", flowId: "flow-2" }],
    ["provider.auth.cancel", { instanceId: "claudeAgent", flowId: "flow-1" }],
    ["provider.auth.removeMethod", { instanceId: "codex", methodId: "cli-login" }],
    ["provider.auth.removeMethod", { instanceId: "codex", methodId: "not-listed" }],
    ["provider.install.cancel", { instanceId: "codex", operationId: "op-2" }],
  ];
  for (const [index, [method, payload]] of guessed.entries()) {
    await ui.send(30 + index, method, payload);
    assert.equal((await ui.exit(30 + index))._tag, "Failure", `${method} ${JSON.stringify(payload)}`);
  }
  assert.equal(mutating(), 0);
  // Positive control: the confirmed ids are honored.
  await ui.send(50, "provider.auth.cancel", SAMPLE["provider.auth.cancel"]);
  await ui.send(51, "provider.install.cancel", SAMPLE["provider.install.cancel"]);
  assert.equal((await ui.exit(50))._tag, "Success");
  assert.equal((await ui.exit(51))._tag, "Success");
  // A finished flow cannot be answered again.
  await ui.send(52, "provider.auth.cancel", SAMPLE["provider.auth.cancel"]);
  assert.equal((await ui.exit(52))._tag, "Failure");
  assert.equal(owner.named("provider.auth.cancel").length, 1);
});

test("a provider removed from the allowlist during an await is refused after it with zero mutation", { timeout: 20_000 }, async (t) => {
  // Removed while the owner session is still being opened: the engine sees nothing at all.
  {
    const host = await leaseEngine(t);
    const ui = desk(t, host.lease);
    await ui.connect();
    const release = ui.owner.holdOpen();
    await ui.send(1, "provider.install.start", SAMPLE["provider.install.start"]);
    await until(() => ui.owner.opening === 1, "owner session opening");
    ui.setAllowed(["claudeAgent"], "policy");
    release();
    assert.equal((await ui.exit(1))._tag, "Failure");
    assert.deepEqual(ui.owner.calls, []);
    assert.deepEqual(host.requests, []);
    // Positive control: with the provider back, the same request goes through.
    ui.setAllowed(["codex", "claudeAgent"], "policy");
    ui.owner.reply("provider.install.start", () => rawInstall({ phase: "downloading", operationId: "op-1" }));
    await ui.send(2, "provider.install.start", SAMPLE["provider.install.start"]);
    assert.equal((await ui.exit(2))._tag, "Success");
  }
  // Removed while the engine is already working: the result is withheld and the started flow is ended.
  {
    const host = await leaseEngine(t);
    const ui = desk(t, host.lease);
    await ui.connect();
    ui.owner.reply("provider.auth.start", () => waiting({ flowId: "flow-9" }));
    const release = ui.owner.hold("provider.auth.start");
    await ui.send(1, "provider.auth.start", { instanceId: "codex" });
    await until(() => ui.owner.named("provider.auth.start").length === 1, "start dispatched");
    ui.setAllowed(["claudeAgent"], "policy");
    release();
    assert.equal((await ui.exit(1))._tag, "Failure");
    assert.deepEqual(ui.owner.named("provider.auth.cancel").map((call) => call.payload), [{ instanceId: "codex", flowId: "flow-9" }]);
    assert.ok(!ui.frames().some((frame) => frame._tag === "Exit" && frame.exit._tag === "Success"));
  }
  // Removed for this binding only, while the engine works: no result, the flow is ended, the registration resets.
  {
    const host = await leaseEngine(t);
    const ui = desk(t, host.lease);
    await ui.connect();
    ui.owner.reply("provider.auth.start", () => waiting({ flowId: "flow-7" }));
    const release = ui.owner.hold("provider.auth.start");
    await ui.send(1, "provider.auth.start", { instanceId: "codex" });
    await until(() => ui.owner.named("provider.auth.start").length === 1, "start dispatched");
    ui.setAllowed(["claudeAgent"], "bridge");
    release();
    await until(() => ui.owner.named("provider.auth.cancel").length === 1, "flow ended");
    assert.deepEqual(ui.owner.named("provider.auth.cancel")[0]!.payload, { instanceId: "codex", flowId: "flow-7" });
    assert.ok(!ui.frames().some((frame) => frame._tag === "Exit" && frame.exit._tag === "Success"));
    // The next request finds the changed authority and is not served.
    await ui.send(2, "provider.install.start", SAMPLE["provider.install.start"]);
    await until(() => ui.closed() || ui.frames().some((frame) => frame.requestId === "2"), "second request settled");
    assert.equal(ui.owner.named("provider.install.start").length, 0);
  }
});

test("an account, workspace or view change cancels this view's flows on the engine", { timeout: 20_000 }, async (t) => {
  for (const change of ["switchAccount", "switchWorkspace"] as const) {
    const host = await leaseEngine(t);
    const ui = desk(t, host.lease);
    const { owner } = ui;
    await ui.connect();
    await ui.send(1, "provider.auth.subscribe", { instanceId: "codex" });
    await ui.send(2, "provider.install.subscribe", { instanceId: "codex" });
    await until(() => owner.live("provider.auth.subscribe") === 1 && owner.live("provider.install.subscribe") === 1, "streams");
    owner.reply("provider.auth.start", () => waiting());
    owner.reply("provider.install.start", () => rawInstall({ phase: "downloading", operationId: "op-1" }));
    await ui.send(3, "provider.auth.start", { instanceId: "codex" });
    await ui.send(4, "provider.install.start", { instanceId: "codex" });
    assert.equal((await ui.exit(3))._tag, "Success");
    assert.equal((await ui.exit(4))._tag, "Success");
    assert.equal(owner.named("provider.auth.cancel").length + owner.named("provider.install.cancel").length, 0);
    ui[change]();
    await until(() => owner.sessions[0]!.shut, `${change} closes the owner session`);
    assert.deepEqual(owner.named("provider.auth.cancel").map((call) => call.payload), [{ instanceId: "codex", flowId: "flow-1" }], change);
    assert.deepEqual(owner.named("provider.install.cancel").map((call) => call.payload), [{ instanceId: "codex", operationId: "op-1" }], change);
    assert.equal(owner.live("provider.auth.subscribe") + owner.live("provider.install.subscribe"), 0, change);
    // The old view cannot answer the cancelled flow.
    const calls = owner.calls.length;
    await ui.send(5, "provider.auth.respond", SAMPLE["provider.auth.respond"]).catch(() => undefined);
    await new Promise((done) => setTimeout(done, 50));
    assert.equal(owner.calls.length, calls, change);
  }
  // The host resets the manager on every account change: a flow with no open stream is cancelled too.
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  await ui.connect();
  ui.owner.reply("provider.auth.start", () => waiting());
  await ui.send(1, "provider.auth.start", { instanceId: "codex" });
  assert.equal((await ui.exit(1))._tag, "Success");
  await ui.manager.reset();
  assert.deepEqual(ui.owner.named("provider.auth.cancel").map((call) => call.payload), [{ instanceId: "codex", flowId: "flow-1" }]);
  assert.equal(ui.owner.sessions[0]!.shut, true);
});

test("a stream the renderer interrupts stops, and an idle owner session is released", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  const { owner } = ui;
  await ui.connect();
  await ui.send(1, "provider.auth.subscribe", { instanceId: "codex" });
  await until(() => owner.live("provider.auth.subscribe") === 1, "auth stream");
  owner.push("provider.auth.subscribe", "codex", rawAuth());
  await ui.chunk(1, 0);
  await ui.interrupt(1);
  await until(() => owner.sessions[0]!.shut, "idle session released");
  assert.equal(owner.live("provider.auth.subscribe"), 0);
  // The stream is bounded by unacknowledged states: the newest replaces the unread ones.
  await ui.send(2, "provider.install.subscribe", { instanceId: "codex" });
  await until(() => owner.live("provider.install.subscribe") === 1, "install stream");
  for (let bytes = 1; bytes <= 40; bytes++) {
    owner.push("provider.install.subscribe", "codex", rawInstall({ phase: "downloading", operationId: "op-1", downloadedBytes: bytes }));
    await new Promise((done) => setImmediate(done));
  }
  await until(() => ui.chunks(2).length >= 16, "bounded chunks");
  await new Promise((done) => setTimeout(done, 30));
  assert.equal(ui.chunks(2).length, 16);
  await ui.ack(2);
  await until(() => ui.chunks(2).length === 17, "chunk after acknowledgement");
  assert.equal(ui.chunks(2)[16].downloadedBytes, 40);
});

test("a replaced owner session is reopened, its streams resume, and reopening is bounded", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  const { owner } = ui;
  await ui.connect();
  await ui.send(1, "provider.auth.subscribe", { instanceId: "codex" });
  await until(() => owner.live("provider.auth.subscribe") === 1, "auth stream");
  owner.push("provider.auth.subscribe", "codex", waiting());
  await ui.chunk(1, 0);
  for (let round = 1; round <= 3; round++) {
    owner.displace();
    await until(() => owner.sessions.length === round + 1 && owner.live("provider.auth.subscribe") === 1, `reopen ${round}`);
    owner.push("provider.auth.subscribe", "codex", waiting({ message: `Round ${round}.` }));
    assert.equal((await ui.chunk(1, round)).message, `Round ${round}.`);
    await ui.ack(1);
  }
  // The confirmed flow survived the reopen and can still be cancelled.
  await ui.send(2, "provider.auth.cancel", SAMPLE["provider.auth.cancel"]);
  assert.equal((await ui.exit(2))._tag, "Success");
  owner.displace();
  assert.equal((await ui.exit(1))._tag, "Failure");
  assert.equal(owner.sessions.length, 4);
});

test("the bridge refuses before the owner port is reached and re-reads authority after it returns", { timeout: 30_000 }, async (t) => {
  const reached: string[] = [];
  let release: (() => void) | undefined;
  const port: StockProviderSetupPort = {
    call: async (_context, _scope, input) => {
      reached.push(input.method);
      if (release === undefined) return rawInstall({ phase: "downloading", operationId: "op-1" });
      await new Promise<void>((done) => { release = done; });
      return rawInstall({ phase: "downloading", operationId: "op-held" });
    },
    subscribe: async (_context, _scope, input) => { reached.push(input.method); return () => undefined; },
  };
  for (const [label, options] of [
    ["viewer", { scope: { role: "viewer" } }],
    ["not the local owner", { scope: { localOwner: false } }],
    ["read-only", { scope: { canWrite: false } }],
    ["missing key", { scope: { keyId: undefined } }],
    ["no settings authority", { settingsAuthority: false }],
    ["provider not allowed", { allowed: ["claudeAgent"] }],
  ] as Array<[string, DeskOptions]>) {
    const host = await leaseEngine(t);
    const ui = desk(t, host.lease, { ...options, port });
    await ui.connect();
    for (const [index, method] of ALL_CALLS.entries()) {
      await ui.send(index + 1, method, SAMPLE[method]);
      assert.equal((await ui.exit(index + 1))._tag, "Failure", `${label} ${method}`);
    }
    assert.deepEqual(reached, [], label);
  }
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease, { port });
  await ui.connect();
  // Positive control: the same port serves the local owner.
  await ui.send(1, "provider.install.start", SAMPLE["provider.install.start"]);
  assert.equal(strict(ProviderInstallState)((await ui.exit(1)).value).operationId, "op-1");
  const authorizedBefore = ui.authorizations;
  await ui.send(2, "provider.install.remove", SAMPLE["provider.install.remove"]);
  await ui.exit(2);
  assert.ok(ui.authorizations - authorizedBefore >= 2, "authority is read before and after the owner port");
  // Authority changes while the port works: the bridge withholds the result on its own.
  release = () => undefined;
  await ui.send(3, "provider.install.start", SAMPLE["provider.install.start"]);
  await until(() => reached.length === 3, "held port call");
  ui.setAllowed(["claudeAgent"], "bridge");
  release();
  await until(() => ui.closed() || ui.frames().some((frame) => frame.requestId === "3"), "held request settled");
  assert.ok(!JSON.stringify(ui.frames()).includes("op-held"));
  assert.ok(!ui.frames().some((frame) => frame.requestId === "3" && frame._tag === "Exit" && frame.exit._tag === "Success"));
});

test("the owner port and the manager each refuse on their own, without the bridge in front", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  const pinned: PinnedAccountContext = { loginId: "login-a", userId: "owner", workspaceId: "workspace-a", viewGeneration: 1, isCurrent: () => true };
  const scope: StockBinding = {
    ownerId: "owner", workspaceId: "workspace-a", seatId: "seat-a", projectId: "project-a", threadId: threadA,
    engineId: "local", deviceId: "device-a", deviceGeneration: 1, bindingId: "binding-a", epoch: 1,
    role: "owner", canWrite: true, keyId: "local-key", localOwner: true,
  };
  const signal = new AbortController().signal;
  const start = stockProviderSetupInput("provider.install.start", { instanceId: "codex" })!;
  const watch = stockProviderSetupInput("provider.install.subscribe", { instanceId: "codex" })!;
  let managerCalls = 0;
  let allowed = ["codex"];
  const port = createStockProviderSetupPort({
    manager: {
      call: async () => { managerCalls++; return {}; },
      subscribe: async () => { managerCalls++; return () => undefined; },
      reset: async () => undefined,
    },
    authorizeSettings: async () => ({ allowedProviders: allowed }),
  });
  for (const refused of [
    { ...scope, localOwner: false }, { ...scope, localOwner: undefined }, { ...scope, role: "viewer" as const },
    { ...scope, canWrite: false }, { ...scope, canWrite: undefined }, { ...scope, keyId: undefined },
  ]) {
    await assert.rejects(port.call(pinned, refused, start as never, signal));
    await assert.rejects(port.subscribe(pinned, refused, watch as never, { onItem() {}, onEnd() {} }, signal));
  }
  allowed = ["claudeAgent"];
  await assert.rejects(port.call(pinned, scope, start as never, signal));
  await assert.rejects(port.call({ ...pinned, isCurrent: () => false }, scope, start as never, signal));
  assert.equal(managerCalls, 0);
  allowed = ["codex"];
  await port.call(pinned, scope, start as never, signal);
  assert.equal(managerCalls, 1);

  // The manager applies the allowlist itself: a caller cannot hand it a payload the validator would refuse.
  const { manager, owner } = ui;
  for (const forged of [
    { method: "server.updateProvider", provider: "codex", payload: { provider: "codex", instanceId: "codex", targetVersion: "9.9.9" } },
    { method: "server.updateServer", provider: "codex", payload: {} },
    { method: "provider.install.start", provider: "claudeAgent", payload: { instanceId: "codex" } },
    { method: "provider.install.start", provider: "codex", payload: { instanceId: "codex", url: CANARY.endpoint } },
    { method: "provider.install.subscribe", provider: "codex", payload: { instanceId: "codex" } },
  ]) await assert.rejects(manager.call(pinned, forged as never), { code: "invalid_provider_setup_request" });
  await assert.rejects(manager.subscribe(pinned, start as never, { onItem() {}, onEnd() {} }), { code: "invalid_provider_setup_request" });
  // A provider the host policy does not allow, a stale view and another account's owner are refused too.
  await assert.rejects(manager.call(pinned, stockProviderSetupInput("provider.install.start", { instanceId: "grok" })! as never),
    { code: "provider_not_allowed" });
  await assert.rejects(manager.call({ ...pinned, isCurrent: () => false }, start as never), { code: "stale_context" });
  await assert.rejects(manager.call({ ...pinned, userId: "someone-else" }, start as never), { code: "local_owner_required" });
  assert.equal(owner.opening, 0);
  assert.deepEqual(owner.calls, []);
});

const configEvent = async (ui: ReturnType<typeof desk>, host: Awaited<ReturnType<typeof leaseEngine>>, id: number, events: unknown[]) => {
  await ui.send(id, "subscribeServerConfig", {});
  await host.send(String(id), events);
  await until(() => ui.chunks(id).length >= events.length, "config events");
  return ui.chunks(id);
};

test("provider rows, policy and the update flag are projected for the local owner alone and leak nothing", { timeout: 20_000 }, async (t) => {
  const snapshotEvent = { version: 1, type: "snapshot", config: rawConfig([rawProvider("codex"), rawProvider("claudeAgent"), rawProvider("grok")]) };
  const deltaRow = (() => { const { models: _models, ...row } = rawProvider("codex", { status: "warning" }); return row; })();
  const deltaEvent = { version: 1, type: "providerStatusDeltas", payload: { providers: [deltaRow] } };
  const statusEvent = { version: 1, type: "providerStatuses", payload: { providers: [rawProvider("codex")] } };
  {
    const host = await leaseEngine(t);
    const ui = desk(t, host.lease);
    await ui.connect();
    const [snapshot, delta, statuses] = await configEvent(ui, host, 1, [snapshotEvent, deltaEvent, statusEvent]);
    for (const event of [snapshot, delta, statuses]) decodeUnknownSync(ServerConfigStreamEvent)(event);
    assert.deepEqual(strict(ManagedPolicySummary)(snapshot.config.managedPolicy), {
      organization: "CommonSwarm", lockedSettings: ["providerInstances", "mcpServers"],
      limits: { providers: {
        allowedDrivers: ["claudeAgent", "codex"],
        lockedInstanceFields: {
          claudeAgent: ["config.launchArgs", "config.setupMode", "environment"],
          codex: ["config.launchArgs", "config.setupMode", "environment"],
        },
      } },
    });
    assert.equal(snapshot.config.settings.enableProviderUpdateChecks, true);
    assert.deepEqual(snapshot.config.providers.map((row: { instanceId: string }) => row.instanceId), ["codex", "claudeAgent"]);
    for (const row of [...snapshot.config.providers, ...delta.payload.providers, ...statuses.payload.providers]) {
      strict(ServerProviderVersionAdvisory)(row.versionAdvisory);
      strict(ServerProviderUpdateState)(row.updateState);
      assert.equal(row.versionAdvisory.updateCommand, null);
      assert.equal(row.updateState.output, null);
      assert.deepEqual(row.setup, { canAuthenticate: true, canInstall: true });
      assert.deepEqual(Object.keys(row.auth).sort(), ["canLogout", "status"]);
      for (const key of ["usageLimits", "compatibilityAdvisory", "runtimePaths", "binaryPath", "environment", "secretReference"]) {
        assert.ok(!Object.hasOwn(row, key), key);
      }
      assert.ok(!Object.hasOwn(row.versionAdvisory, "canInstallVersion"));
    }
    assert.ok(!Object.hasOwn(delta.payload.providers[0], "models"));
    assert.equal(delta.payload.providers[0].status, "warning");
    noLeak(ui.events);
  }
  for (const [label, options] of [
    ["not the local owner", { scope: { localOwner: false } }],
    ["no owner port", { providerSetup: false }],
  ] as Array<[string, DeskOptions]>) {
    const host = await leaseEngine(t);
    const ui = desk(t, host.lease, options);
    await ui.connect();
    const [snapshot, delta, statuses] = await configEvent(ui, host, 1, [snapshotEvent, deltaEvent, statusEvent]);
    assert.ok(!Object.hasOwn(snapshot.config, "managedPolicy"), label);
    assert.equal(snapshot.config.settings.enableProviderUpdateChecks, false, label);
    for (const row of [...snapshot.config.providers, ...delta.payload.providers, ...statuses.payload.providers]) {
      assert.deepEqual(row.auth, { status: "authenticated" }, label);
      for (const key of ["setup", "versionAdvisory", "updateState", "usageLimits", "compatibilityAdvisory", "runtimePaths"]) {
        assert.ok(!Object.hasOwn(row, key), `${label} ${key}`);
      }
    }
    noLeak(ui.events);
  }
});

test("providers:manage is projected only to a local owner whose policy allows a built-in provider", { timeout: 20_000 }, async (t) => {
  const cases: Array<[string, DeskOptions, boolean]> = [
    ["local owner", {}, true],
    ["local admin", { scope: { role: "admin" } }, true],
    ["no built-in provider allowed", { allowed: ["hermes"] }, false],
    ["nothing allowed", { allowed: [] }, false],
    ["viewer", { scope: { role: "viewer" } }, false],
    ["not the local owner", { scope: { localOwner: false } }, false],
    ["missing key", { scope: { keyId: undefined } }, false],
  ];
  for (const [label, options, expected] of cases) {
    const host = await leaseEngine(t);
    const ui = desk(t, host.lease, options);
    await ui.connect();
    const session = await ui.session();
    assert.equal(session.permissions.includes("providers:manage"), expected, label);
    assert.deepEqual(session.permissions, session.scopes, label);
    // The engine session holds these. The tunnel never hands them on.
    for (const never of ["environment:maintain", "access:write"]) assert.ok(!session.permissions.includes(never), `${label} ${never}`);
  }
  assert.equal(stockManagedPolicySummary(["hermes"]), null);
  assert.equal(stockManagedPolicySummary([]), null);
});

test("the connector sign-in a provider setup holder would be offered is projected as a plain notice", { timeout: 20_000 }, async (t) => {
  const thread = {
    id: threadA, projectId: "project-a", title: "Thread", createdBy: "user", creationSource: "web",
    providerInstanceId: "codex", modelSelection: { instanceId: "codex", model: "model-a" },
    runtimeMode: "approval-required", interactionMode: "default", branch: null, activeProviderThreadId: null,
    latestRunId: null, activeRunId: null, status: "idle", latestUserMessageAt: null, hasActionableProposedPlan: false,
    itemCount: 0, visibleItemCount: 0, createdAt: date, updatedAt: date, archivedAt: null, settledOverride: null,
    settledAt: null, lastVisitedAt: null, deletedAt: null,
  };
  const notice = {
    id: "notice-1", threadId: threadA, runId: null, nodeId: null, type: "system_notice", ordinal: 1, status: "completed",
    title: null, startedAt: null, completedAt: date, updatedAt: date, parentItemId: null, providerThreadId: "provider-thread",
    providerTurnId: null, nativeItemRef: null, message: "Sign in to linear", level: "info",
    mcpSignIn: { server: "linear", requested: true },
  };
  const stream = [
    { kind: "snapshot", projection: { thread, updatedAt: date, messages: [], visibleTurnItems: [] } },
    { kind: "event", sequence: 2, event: { id: "event-1", threadId: threadA, type: "turn-item.updated", payload: notice, occurredAt: date } },
  ];
  const projected = async (options: DeskOptions) => {
    const host = await leaseEngine(t);
    const ui = desk(t, host.lease, options);
    await ui.connect();
    await ui.send(1, "orchestration.subscribeThread", { threadId: threadA });
    await host.send("1", stream);
    await until(() => ui.chunks(1).length === 2, "thread stream");
    const event = ui.chunks(1)[1];
    decodeUnknownSync(OrchestrationV2ThreadStreamItem)(event);
    return event.event.payload as { providerThreadId: string | null; mcpSignIn?: { server: string } };
  };
  // Upstream renders the sign-in card and action only when `providerThreadId` is set.
  const source = readFileSync(new URL("../apps/web/upstream/src/components/chat/TimelineWorkEntryRow.tsx", import.meta.url), "utf8");
  assert.match(source, /notice\.mcpSignIn\?\.requested === true &&\s+notice\.providerThreadId !== null/);
  assert.match(source, /payload\.mcpSignIn !== undefined &&\s+payload\.providerThreadId !== null/);
  assert.equal((await projected({})).providerThreadId, null);
  // Without the scope upstream shows the notice inert, so it keeps its shape there.
  const relayed = await projected({ scope: { localOwner: false } });
  assert.equal(relayed.providerThreadId, threadA);
  assert.equal(relayed.mcpSignIn?.server, "linear");
});

test("no dead controls: every command a rendered control can reach is admitted, and the rest are hidden", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  await ui.connect();
  const session = await ui.session();
  const [snapshot] = await configEvent(ui, host, 1, [{
    version: 1, type: "snapshot", config: rawConfig([rawProvider("codex"), rawProvider("claudeAgent"), rawProvider("acpRegistry")]),
  }]);
  const config = snapshot.config as {
    managedPolicy: { lockedSettings: string[]; limits: { providers: { allowedDrivers: string[]; lockedInstanceFields: Record<string, string[]> } } };
    providers: Array<Record<string, any>>; settings: Record<string, unknown>; featureFlags?: unknown; secretReferences?: unknown;
  };
  const policy = config.managedPolicy;
  const rpc = stockProtocolInventory.classifications.rpc as Record<string, string>;
  const admitted = (name: string) => rpc[name] !== undefined && rpc[name] !== "unavailable";
  const manifest = JSON.parse(readFileSync(new URL("../UPSTREAM_MIRROR.json", import.meta.url), "utf8")) as {
    brandRewrites: Record<string, Array<{ from?: string; to: string }>>;
  };
  /** The mirrored upstream source as the shell builds it. A stale rewrite throws. */
  const shipped = (upstreamPath: string) => applyBrandRewrites(
    readFileSync(new URL(`../apps/web/upstream/src/${upstreamPath.slice("apps/web/src/".length)}`, import.meta.url), "utf8"),
    upstreamPath, { fileRewrites: manifest.brandRewrites[upstreamPath] ?? [] },
  ).code;
  const pin = (upstreamPath: string, gate: string) =>
    assert.ok(shipped(upstreamPath).replace(/\s+/g, " ").includes(gate), `${upstreamPath} no longer gates on: ${gate}`);

  // Each row: a control the scope could reveal, the commands behind it, whether the projection
  // renders it, and the upstream gate (pinned in the mirrored source) that decides so.
  const census: Array<{ control: string; commands: readonly string[]; rendered: boolean; pins: ReadonlyArray<readonly [string, string]> }> = [
    {
      control: "provider card and chat banner: install, sign in, sign out, update",
      commands: ALL_CALLS,
      rendered: session.permissions.includes("providers:manage") &&
        config.providers.every((row) => row.setup?.canInstall === true && row.setup?.canAuthenticate === true && row.auth.canLogout === true),
      pins: [["apps/web/src/components/ProviderUpdatesAction.tsx", "input: { provider: candidate.driver, instanceId: candidate.instanceId },"]],
    },
    {
      control: "add provider (settings and composer)",
      commands: ["server.updateSettings:providerInstances"],
      rendered: !policy.lockedSettings.includes("providerInstances") && policy.limits.providers.allowedDrivers.length !== 0,
      pins: [
        ["apps/web/src/components/settings/ProviderSettingsPanel.tsx",
          '!readOnly && managedPolicy?.limits?.providers?.allowedDrivers?.length !== 0 && managedPolicy?.lockedSettings.includes("providerInstances") !== true;'],
        ["apps/web/src/components/chat/ChatComposer.tsx",
          'canManageProviders && managedPolicy?.limits?.providers?.allowedDrivers?.length !== 0 && managedPolicy?.lockedSettings.includes("providerInstances") !== true;'],
        ["apps/web/src/components/chat/ChatComposer.tsx", "onAddProvider={canAddProvider ? openAddProvider : undefined}"],
      ],
    },
    {
      control: "ACP registry search, agents and sessions",
      commands: Object.keys(rpc).filter((name) => /AcpRegistry/.test(name)),
      rendered: policy.limits.providers.allowedDrivers.includes("acpRegistry") ||
        config.providers.some((row) => row.driver === "acpRegistry"),
      pins: [],
    },
    {
      control: "ChatGPT accounts (managed Codex runtime)",
      commands: ["provider.chatgpt.handoff.subscribe", "provider.chatgpt.import-profile", "provider.chatgpt.reconnect-profile"],
      rendered: Object.hasOwn(config.settings, "providerInstances") ||
        !policy.limits.providers.allowedDrivers.every((driver) => policy.limits.providers.lockedInstanceFields[driver]?.includes("config.setupMode")),
      pins: [["apps/web/src/components/settings/CodexSetupSection.logic.ts", 'config.setupMode === "managed"']],
    },
    {
      control: "usage reset credits and usage access",
      commands: ["provider.consumeResetCredit", "server.getUsageSummary"],
      rendered: config.providers.some((row) => Object.hasOwn(row, "usageLimits")),
      pins: [
        ["apps/web/src/components/usage/UsageLimitsPooled.tsx", "account.limits.resetCredits?.availableCount"],
        ["apps/web/src/components/chat/ThreadDetailsUsage.tsx", "resolved?.limits.needsUsageAccess && providerInstanceId !== null"],
      ],
    },
    {
      control: "secret references",
      commands: ["server.checkSecretSource"],
      rendered: Object.hasOwn(config, "featureFlags") || Object.hasOwn(config, "secretReferences") ||
        Object.hasOwn(config.settings, "secretProviders"),
      pins: [["apps/web/src/components/settings/SecretSourceInput.tsx",
        '(config) => hasFeatureFlag(config, "secretProviders") && config?.secretReferences === true,']],
    },
    {
      control: "install a recommended version",
      commands: ["server.updateProvider:targetVersion"],
      rendered: config.providers.some((row) => Object.hasOwn(row, "compatibilityAdvisory") || row.versionAdvisory?.canInstallVersion === true),
      pins: [
        ["apps/web/src/components/settings/ProviderSettingsPanel.tsx",
          "Boolean(recommendedVersion) && liveProvider.versionAdvisory?.canInstallVersion === true;"],
        ["apps/web/src/components/settings/ProviderSettingsPanel.tsx", "...(targetVersion ? { targetVersion } : {}),"],
        ["apps/web/src/components/settings/providerStatus.ts", "const targetVersion = compatibility.recommendedVersion;"],
      ],
    },
    {
      control: "connector sign-in on a thread notice",
      commands: ["provider.mcpSignIn.start", "provider.mcpSignIn.complete"],
      // Decided per notice: see the connector sign-in test above.
      rendered: false,
      pins: [["apps/web/src/components/chat/TimelineWorkEntryRow.tsx", "notice.mcpSignIn?.requested === true && notice.providerThreadId !== null"]],
    },
    {
      control: "MCP server sign-in and new MCP servers (Tools)",
      commands: ["mcpGateway.signIn.start", "mcpGateway.signIn.complete", "mcpGateway.signOut", "mcpGateway.servers", "server.updateSettings:mcpServers"],
      rendered: !policy.lockedSettings.includes("mcpServers") || Object.hasOwn(config.settings, "mcpServers"),
      pins: [["apps/web/src/components/settings/ToolsSettingsPanel.tsx",
        'const addLockedReason = policy?.lockedSettings.includes("mcpServers") ? managed : undefined;']],
    },
    {
      control: "host update",
      commands: ["server.updateServer", "server.updateServerWithProgress", "server.getNpmRelease", "server.commitDesktopUpdate"],
      rendered: session.permissions.includes("environment:maintain"),
      pins: [],
    },
  ];
  for (const row of census) {
    for (const [path, gate] of row.pins) pin(path, gate);
    const real = row.commands.filter((command) => !command.includes(":"));
    for (const command of real) assert.ok(Object.hasOwn(rpc, command), `${row.control}: unknown command ${command}`);
    if (row.rendered) {
      for (const command of real) assert.ok(admitted(command), `${row.control} renders but ${command} is not admitted`);
    } else {
      assert.ok(real.every((command) => !admitted(command)) || row.commands.some((command) => command.includes(":")),
        `${row.control} is hidden although its commands are admitted`);
    }
  }
  assert.deepEqual(census.filter((row) => row.rendered).map((row) => row.control),
    ["provider card and chat banner: install, sign in, sign out, update"]);

  // Completeness: every call upstream guards with the provider scope, and every provider call in
  // the inventory, is either admitted or sits behind a hidden row above.
  const covered = new Set(census.flatMap((row) => row.commands));
  const guards = readFileSync(new URL("../packages/upstream-orchestration/upstream/contracts/clientRpcPermissions.ts", import.meta.url), "utf8");
  const guarded = [...guards.matchAll(/\[WS_METHODS\.(\w+)\]: AuthProvidersManageScope/g)]
    .map((match) => (WS_METHODS as Record<string, string>)[match[1]!]!);
  assert.ok(guarded.length >= 6 && guarded.every((name) => typeof name === "string"));
  assert.match(guards, /method === WS_METHODS\.serverCheckSecretSource\) \{\s+return \[AuthSettingsWriteScope, AuthProvidersManageScope\];/);
  for (const name of [...guarded, ...Object.keys(rpc).filter((entry) => entry.startsWith("provider."))]) {
    // Feedback upload is offered with the operate scope, before and after this change.
    if (name === "provider.uploadFeedback") continue;
    assert.ok(covered.has(name), `${name} is reachable with providers:manage but is in no census row`);
  }
});

test("provider.auth.respond scrubs echoed credentials including short PINs and fails closed at capacity", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  const { owner } = ui;
  await ui.connect();
  await ui.send(1, "provider.auth.subscribe", { instanceId: "codex" });
  await until(() => owner.live("provider.auth.subscribe") === 1, "auth stream");
  const credFlow = waiting({
    flowId: "flow-cred",
    interaction: {
      type: "credentials",
      id: "cred-1",
      fields: [
        { name: "apiKey", label: "API Key", secret: true },
        { name: "pin", label: "PIN", secret: true },
      ],
    },
  });
  owner.push("provider.auth.subscribe", "codex", credFlow);
  await ui.chunk(1, 0);

  const shortPin = "9471";
  const apiKey = "sk-echo-canary-secret-token";
  owner.reply("provider.auth.respond", () => rawAuth({
    phase: "failed",
    flowId: "flow-cred",
    message: `Rejected key ${apiKey} with pin ${shortPin}.`,
  }));
  await ui.send(2, "provider.auth.respond", {
    instanceId: "codex",
    flowId: "flow-cred",
    interactionId: "cred-1",
    response: { type: "credentials", values: { apiKey, pin: shortPin } },
  });
  const reply = await ui.exit(2);
  assert.equal(reply._tag, "Success");
  const serialized = JSON.stringify(reply.value);
  assert.doesNotMatch(serialized, new RegExp(`${apiKey}|${shortPin}`));

  // Saturate the 64-entry registration secret budget across 16-field batches; the overflow must fail closed before dispatch.
  let dispatches = owner.named("provider.auth.respond").length;
  for (let batch = 0; batch < 5; batch++) {
    owner.push("provider.auth.subscribe", "codex", waiting({
      flowId: `flow-cap-${batch}`,
      interaction: {
        type: "credentials",
        id: `cred-cap-${batch}`,
        fields: Array.from({ length: 16 }, (_, idx) => ({ name: `f${idx}`, label: `F${idx}`, secret: true })),
      },
    }));
    await ui.chunk(1, batch + 2);
    const values = Object.fromEntries(
      Array.from({ length: 16 }, (_, idx) => [`f${idx}`, `secret-slot-${batch}-${idx}`]),
    );
    owner.reply("provider.auth.respond", () => rawAuth({ phase: "succeeded", flowId: `flow-cap-${batch}` }));
    const reqId = 10 + batch;
    await ui.send(reqId, "provider.auth.respond", {
      instanceId: "codex",
      flowId: `flow-cap-${batch}`,
      interactionId: `cred-cap-${batch}`,
      response: { type: "credentials", values },
    });
    const out = await ui.exit(reqId);
    if (batch < 3) {
      assert.equal(out._tag, "Success", `batch ${batch} fits inside secret budget`);
      dispatches++;
    } else if (out._tag === "Failure") {
      assert.equal(owner.named("provider.auth.respond").length, dispatches, "overflow must fail closed before dispatch");
      return;
    } else {
      dispatches++;
    }
  }
  assert.fail("expected secret registration budget overflow to fail closed");
});

test("interrupting server.updateProvider unsubscribes immediately and releases the idle owner session", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  const { owner } = ui;
  await ui.connect();
  const releaseUpdate = owner.hold("server.updateProvider");
  await ui.send(1, "server.updateProvider", { provider: "codex", instanceId: "codex" });
  await until(() => owner.live("server.updateProvider") === 1, "update stream live");
  await ui.interrupt(1);
  await until(() => owner.live("server.updateProvider") === 0, "update stream unsubscribed on interrupt");
  await until(() => owner.sessions[0]!.shut, "idle owner session released after update interrupt");
  releaseUpdate();
  assert.equal(owner.named("server.getConfig").length, 0, "aborted update never reads config");
});

test("recoverFrameSession drops a newly disallowed provider without re-subscribing while keeping allowed watches", { timeout: 20_000 }, async (t) => {
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease, { allowed: ["codex", "claudeAgent"] });
  const { owner } = ui;
  await ui.connect();
  await ui.send(1, "provider.auth.subscribe", { instanceId: "codex" });
  await ui.send(2, "provider.auth.subscribe", { instanceId: "claudeAgent" });
  await until(() => owner.live("provider.auth.subscribe") === 2, "both auth streams live");
  owner.push("provider.auth.subscribe", "codex", waiting({ instanceId: "codex" }));
  owner.push("provider.auth.subscribe", "claudeAgent", waiting({ instanceId: "claudeAgent" }));
  await ui.chunk(1, 0);
  await ui.chunk(2, 0);

  // Remove claudeAgent from host policy before session displacement.
  ui.setAllowed(["codex"], "policy");
  const claudeSubsBefore = owner.calls.filter(
    (call) => call.kind === "subscribe" && call.method === "provider.auth.subscribe" && call.payload.instanceId === "claudeAgent",
  ).length;
  owner.displace();

  await until(() => owner.sessions.length === 2 && owner.live("provider.auth.subscribe") === 1, "codex watch recovered");
  assert.equal((await ui.exit(2))._tag, "Failure", "disallowed claudeAgent watch ended");
  const claudeSubsAfter = owner.calls.filter(
    (call) => call.kind === "subscribe" && call.method === "provider.auth.subscribe" && call.payload.instanceId === "claudeAgent",
  ).length;
  assert.equal(claudeSubsAfter, claudeSubsBefore, "recoverFrameSession never re-subscribes to a disallowed provider");

  owner.push("provider.auth.subscribe", "codex", waiting({ instanceId: "codex", message: "Still live." }));
  assert.equal((await ui.chunk(1, 1)).message, "Still live.");
});

test("short PIN echoed in projected IDs or URLs is rejected across both RPC replies and stream events", { timeout: 20_000 }, async (t) => {
  const shortPin = "8317";
  const cases: ReadonlyArray<{
    readonly label: string;
    readonly mode: "rpc" | "stream";
    readonly state: Record<string, unknown>;
  }> = [
    {
      label: "RPC reply with PIN in flowId",
      mode: "rpc",
      state: waiting({ flowId: `flow-${shortPin}` }),
    },
    {
      label: "RPC reply with PIN in authorizationUrl and interaction url",
      mode: "rpc",
      state: waiting({
        flowId: "flow-clean",
        authorizationUrl: `https://auth.example.com/start?pin=${shortPin}`,
        interaction: browser({ id: "int-clean", url: `https://auth.example.com/start?pin=${shortPin}` }),
      }),
    },
    {
      label: "RPC reply with PIN in interaction.id",
      mode: "rpc",
      state: waiting({ flowId: "flow-clean", interaction: browser({ id: `int-${shortPin}` }) }),
    },
    {
      label: "stream event with PIN in flowId",
      mode: "stream",
      state: waiting({ flowId: `flow-stream-${shortPin}` }),
    },
    {
      label: "stream event with PIN in authorizationUrl",
      mode: "stream",
      state: waiting({
        flowId: "flow-stream-url",
        authorizationUrl: `https://auth.example.com/continue?code=${shortPin}`,
        interaction: browser({ id: "int-stream-url", url: `https://auth.example.com/continue?code=${shortPin}` }),
      }),
    },
    {
      label: "stream event with PIN in deviceCode userCode",
      mode: "stream",
      state: waiting({
        flowId: "flow-stream-dev",
        interaction: { type: "deviceCode", id: "dev-1", url: "https://auth.example.com/device", userCode: `CODE-${shortPin}` },
      }),
    },
  ];

  for (const item of cases) {
    const host = await leaseEngine(t);
    const ui = desk(t, host.lease);
    const { owner } = ui;
    await ui.connect();
    await ui.send(1, "provider.auth.subscribe", { instanceId: "codex" });
    await until(() => owner.live("provider.auth.subscribe") === 1, `${item.label}: auth stream`);
    owner.push("provider.auth.subscribe", "codex", waiting({
      flowId: "flow-pin",
      interaction: {
        type: "credentials",
        id: "cred-pin",
        fields: [{ name: "pin", label: "PIN", secret: true }],
      },
    }));
    await ui.chunk(1, 0);

    if (item.mode === "rpc") {
      owner.reply("provider.auth.respond", () => item.state);
      await ui.send(2, "provider.auth.respond", {
        instanceId: "codex",
        flowId: "flow-pin",
        interactionId: "cred-pin",
        response: { type: "credentials", values: { pin: shortPin } },
      });
      const out = await ui.exit(2);
      assert.equal(out._tag, "Failure", item.label);
    } else {
      owner.reply("provider.auth.respond", () => rawAuth({ phase: "verifying", flowId: "flow-pin" }));
      await ui.send(2, "provider.auth.respond", {
        instanceId: "codex",
        flowId: "flow-pin",
        interactionId: "cred-pin",
        response: { type: "credentials", values: { pin: shortPin } },
      });
      assert.equal((await ui.exit(2))._tag, "Success", `${item.label}: pin registration`);
      owner.push("provider.auth.subscribe", "codex", item.state);
      const streamExit = await ui.exit(1);
      assert.equal(streamExit._tag, "Failure", item.label);
    }
    assert.doesNotMatch(JSON.stringify(ui.events), new RegExp(shortPin), `${item.label}: pin must never appear on wire`);
  }
});

test("abort or policy removal while LoopbackWsEffectRpcTransport ensureConnected is pending dispatches zero subscribe requests", { timeout: 20_000 }, async (t) => {
  const { WebSocket: ClientWebSocket } = require("ws") as { WebSocket: typeof WebSocket };
  const runCase = async (kind: "update_abort" | "update_policy" | "watch_abort" | "watch_policy" | "recover_policy") => {
    const received: Array<{ tag: string; payload: unknown }> = [];
    let holdUpgrade: ReturnType<typeof deferred<void>> | null = null;
    let upgradeCount = 0;
    const activeSockets = new Set<WebSocket>();
    const server = createServer();
    const ws = new Server({ noServer: true });
    server.on("upgrade", (req, socket, head) => {
      upgradeCount++;
      const gate = holdUpgrade;
      void (async () => {
        if (gate) await gate.promise;
        if (socket.destroyed) return;
        ws.handleUpgrade(req, socket, head, (connection) => {
          activeSockets.add(connection);
          connection.on("close", () => activeSockets.delete(connection));
          connection.on("message", (bytes) => {
            const frame = JSON.parse(bytes.toString()) as { _tag?: string; tag?: string; payload?: unknown };
            if (frame._tag === "Request" && typeof frame.tag === "string") {
              received.push({ tag: frame.tag, payload: frame.payload });
            }
          });
        });
      })();
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const port = (server.address() as { port: number }).port;
    t.after(async () => {
      holdUpgrade?.resolve();
      for (const sock of activeSockets) sock.close();
      ws.close();
      server.close();
    });

    const stateDir = mkdtempSync(join(tmpdir(), "cs-cli-presend-"));
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    t.after(() => rmSync(stateDir, { recursive: true, force: true }));
    const writePolicy = (allowed: readonly string[]) => writePrivateBrokerJsonSync(
      resolveHostStatePaths(stateDir).policyPath, { ...createDefaultHostPolicy(), allowed_providers: [...allowed] },
    );
    writePolicy(["codex", "claudeAgent"]);
    const pinned: PinnedAccountContext = {
      loginId: "login-a", userId: "owner", workspaceId: "workspace-a", viewGeneration: 1, isCurrent: () => true,
    };
    const hostPort: LocalProviderAuthHostPort = {
      stateDir,
      getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: "owner" }),
      getOwnerAuthToken: () => bootToken,
      openLocalOwnerEngineTransport: async () => {
        const transport = new LoopbackWsEffectRpcTransport({
          endpointUrl: `ws://127.0.0.1:${port}/ws`,
          sessionToken: bootToken,
          grantedScopes: ["orchestration:read", "settings:write", "providers:manage"],
          webSocketFactory: (url, opts) => new ClientWebSocket(url, opts) as unknown as ReturnType<NonNullable<ConstructorParameters<typeof LoopbackWsEffectRpcTransport>[0]["webSocketFactory"]>>,
        });
        return { transport, close: () => transport.close() };
      },
    };
    const manager = new DesktopLocalProviderAuthManager({ getHost: () => hostPort });
    t.after(() => manager.reset());

    if (kind === "recover_policy") {
      // Establish an initial live watch, then hold the replacement socket's upgrade and drop policy before connect finishes.
      let ended = false;
      await manager.subscribe(
        pinned,
        { method: "provider.auth.subscribe", provider: "codex", payload: { instanceId: "codex" } },
        { onItem: () => undefined, onEnd: () => { ended = true; } },
      );
      await until(() => received.some((r) => r.tag === "provider.auth.subscribe"), "initial watch sent");
      const beforeRecoverCount = received.length;
      holdUpgrade = deferred<void>();
      // Drop the live socket to trigger recoverFrameSession; wait until the replacement WS upgrade is pending.
      for (const sock of activeSockets) sock.close();
      await until(() => upgradeCount >= 2, "recovery upgrade pending");
      writePolicy(["claudeAgent"]);
      holdUpgrade.resolve();
      await until(() => ended, "disallowed watch ended during recovery");
      await new Promise((done) => setTimeout(done, 40));
      assert.equal(received.length, beforeRecoverCount, "zero watch subscribe frames dispatched after policy removal during recovery ensureConnected");
      return;
    }

    holdUpgrade = deferred<void>();
    const ac = new AbortController();
    let op: Promise<unknown>;
    if (kind === "update_abort" || kind === "update_policy") {
      op = manager.call(
        pinned,
        { method: "server.updateProvider", provider: "codex", payload: { provider: "codex", instanceId: "codex" } },
        ac.signal,
      );
    } else {
      op = manager.subscribe(
        pinned,
        { method: "provider.auth.subscribe", provider: "codex", payload: { instanceId: "codex" } },
        { onItem: () => undefined, onEnd: () => undefined },
        ac.signal,
      );
    }
    await until(() => upgradeCount === 1, `${kind}: upgrade pending`);
    if (kind === "update_abort" || kind === "watch_abort") {
      ac.abort();
    } else {
      writePolicy(["claudeAgent"]);
    }
    holdUpgrade.resolve();
    await assert.rejects(op, `${kind}: operation must reject`);
    await new Promise((done) => setTimeout(done, 40));
    assert.deepEqual(received, [], `${kind}: zero subscribe frames may reach the engine`);
  };

  for (const kind of ["update_abort", "update_policy", "watch_abort", "watch_policy", "recover_policy"] as const) {
    await runCase(kind);
  }
});

test("sanitizeProviders strips versionAdvisory echoing a registered PIN across providerStatusDeltas and server.refreshProviders", { timeout: 20_000 }, async (t) => {
  const shortPin = "6429";
  const host = await leaseEngine(t);
  const ui = desk(t, host.lease);
  const { owner } = ui;
  await ui.connect();

  // Register a short PIN via provider.auth.respond on this registration.
  await ui.send(1, "provider.auth.subscribe", { instanceId: "codex" });
  await until(() => owner.live("provider.auth.subscribe") === 1, "auth stream");
  owner.push("provider.auth.subscribe", "codex", waiting({
    flowId: "flow-adv-pin",
    interaction: {
      type: "credentials",
      id: "cred-adv-pin",
      fields: [{ name: "pin", label: "PIN", secret: true }],
    },
  }));
  await ui.chunk(1, 0);
  owner.reply("provider.auth.respond", () => rawAuth({ phase: "succeeded", flowId: "flow-adv-pin" }));
  await ui.send(2, "provider.auth.respond", {
    instanceId: "codex",
    flowId: "flow-adv-pin",
    interactionId: "cred-adv-pin",
    response: { type: "credentials", values: { pin: shortPin } },
  });
  assert.equal((await ui.exit(2))._tag, "Success");

  // 1. Config stream providerStatusDeltas carrying the registered PIN inside versionAdvisory.latestVersion / currentVersion.
  await ui.send(3, "subscribeServerConfig", {});
  await until(() => host.requests.some((req) => req.tag === "subscribeServerConfig"), "config stream");
  const deltaRow = rawProvider("codex", {
    models: undefined,
    versionAdvisory: {
      status: "behind_latest",
      currentVersion: `1.0.${shortPin}`,
      latestVersion: `2.0.${shortPin}`,
      updateCommand: CANARY.command,
      canUpdate: true,
      checkedAt: date,
      message: "Update available.",
    },
  });
  await host.send("3", [{ version: 1, type: "providerStatusDeltas", payload: { providers: [deltaRow] } }]);
  const deltaChunk = await ui.chunk(3, 0);
  assert.equal(deltaChunk.type, "providerStatusDeltas");
  assert.equal(deltaChunk.payload.providers.length, 1);
  assert.equal(deltaChunk.payload.providers[0].versionAdvisory, undefined, "PIN-bearing versionAdvisory stripped from delta");
  assert.doesNotMatch(JSON.stringify(deltaChunk), new RegExp(shortPin));

  // 2. server.refreshProviders reply carrying the registered PIN inside versionAdvisory.latestVersion.
  await ui.send(4, "server.refreshProviders", {});
  await until(() => host.requests.some((req) => req.tag === "server.refreshProviders"), "refreshProviders");
  await host.succeed("4", {
    providers: [rawProvider("codex", {
      versionAdvisory: {
        status: "behind_latest",
        currentVersion: "1.0.0",
        latestVersion: `1.1.${shortPin}`,
        updateCommand: CANARY.command,
        canUpdate: true,
        checkedAt: date,
        message: "Update available.",
      },
    })],
  });
  const refreshReply = await ui.exit(4);
  assert.equal(refreshReply._tag, "Success");
  assert.equal(refreshReply.value.providers.length, 1);
  assert.equal(refreshReply.value.providers[0].versionAdvisory, undefined, "PIN-bearing versionAdvisory stripped from refresh");
  assert.doesNotMatch(JSON.stringify(refreshReply), new RegExp(shortPin));
});
