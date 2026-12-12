import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { runInNewContext } from "node:vm";
import { transformSync } from "esbuild";
import { ProviderAuthState, ProviderInstallState } from "../packages/upstream-orchestration/src/generated/contracts/providerSetup.ts";
import {
  assertAllowedLocalProvider,
  configureLocalEngineProvider,
  listLocalEngineProviders,
  LocalProviderAuthError,
  sanitizeLocalProviderAuthState,
  sanitizeLocalProviderInstallState,
  sanitizeLocalProviderSummary,
  sanitizeProviderAuthUrl,
  verifyTrustedLocalBinaryPath,
  type LocalProviderAuthState,
  type LocalProviderInstallState,
} from "../../src/host/engine-adapter/local-provider-auth.js";
import {
  allocateLoopbackPort,
  spawnBundledEngine,
  verifyReadinessAndExchangeOnSingleConnection,
} from "../../src/host/engine-adapter/embedded-launcher.js";
import { LoopbackWsEffectRpcTransport, type EngineTransport } from "../../src/host/engine-adapter/client.js";
import { createDefaultHostPolicy, writePrivateBrokerJsonSync } from "../../src/host/broker/policy.js";
import { resolveHostStatePaths } from "../../src/host/cli/state.js";
import { formatOwnerDirectoryScopeKey } from "../apps/web/src/company/host-directory-view.ts";
import type { PinnedAccountContext } from "../packages/runtime/src/index.ts";
import { DesktopLocalProviderAuthManager, type LocalProviderAuthHostPort } from "../apps/desktop/src/local-provider-auth.ts";

function makeTempStateDir(allowedProviders: readonly string[] = ["antigravity", "claudeAgent", "codex"]): string {
  const dir = mkdtempSync(join(tmpdir(), "cs-local-provider-auth-"));
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const paths = resolveHostStatePaths(dir);
  writePrivateBrokerJsonSync(paths.policyPath, {
    ...createDefaultHostPolicy(),
    allowed_providers: [...allowedProviders],
  });
  return dir;
}

function makePinned(userId: string, loginId = "login-1", isCurrentRef = { value: true }): PinnedAccountContext {
  return {
    userId,
    loginId,
    workspaceId: "ws-1",
    viewGeneration: 1,
    isCurrent: () => isCurrentRef.value,
  };
}

test("sanitizeProviderAuthUrl accepts only https URLs without credentials or control chars", () => {
  assert.equal(
    sanitizeProviderAuthUrl("https://accounts.google.com/o/oauth2/auth?client_id=abc"),
    "https://accounts.google.com/o/oauth2/auth?client_id=abc",
  );
  assert.equal(sanitizeProviderAuthUrl("http://accounts.google.com/auth"), null);
  assert.equal(sanitizeProviderAuthUrl("javascript:alert(1)"), null);
  assert.equal(sanitizeProviderAuthUrl("file:///etc/passwd"), null);
  assert.equal(sanitizeProviderAuthUrl("https://user:pass@accounts.google.com/auth"), null);
  assert.equal(sanitizeProviderAuthUrl("https://accounts.google.com/\nfoo"), null);
  assert.equal(sanitizeProviderAuthUrl("https://accounts.google.com/" + "a".repeat(4200)), null);
});

test("verifyTrustedLocalBinaryPath enforces absolute non-traversal regular executable with safe permissions", (t) => {
  const root = mkdtempSync(join(tmpdir(), "cs-bin-verify-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const safeDir = join(root, "bin");
  mkdirSync(safeDir, { mode: 0o700 });
  const goodBin = join(safeDir, "provider-bin");
  writeFileSync(goodBin, "#!/bin/sh\necho ok\n", { mode: 0o700 });

  const resolved = verifyTrustedLocalBinaryPath(goodBin);
  assert.ok(resolved.endsWith("/bin/provider-bin"));

  // Non-executable file fails closed.
  const nonExec = join(safeDir, "non-exec");
  writeFileSync(nonExec, "data", { mode: 0o600 });
  assert.throws(() => verifyTrustedLocalBinaryPath(nonExec), { code: "binary_not_executable" });

  // Group-writable binary fails closed.
  const groupWritable = join(safeDir, "group-writable");
  writeFileSync(groupWritable, "#!/bin/sh\n", { mode: 0o770 });
  chmodSync(groupWritable, 0o770);
  assert.throws(() => verifyTrustedLocalBinaryPath(groupWritable), { code: "binary_writable" });

  // Group-writable parent directory fails closed.
  const badParent = join(root, "writable-dir");
  mkdirSync(badParent, { mode: 0o775 });
  chmodSync(badParent, 0o775);
  const binInBadParent = join(badParent, "bin");
  writeFileSync(binInBadParent, "#!/bin/sh\n", { mode: 0o700 });
  assert.throws(() => verifyTrustedLocalBinaryPath(binInBadParent), { code: "binary_writable_parent" });

  // Relative, traversal, directory, and control-char paths fail closed.
  assert.throws(() => verifyTrustedLocalBinaryPath("relative/bin"), { code: "invalid_binary_path" });
  assert.throws(() => verifyTrustedLocalBinaryPath(`${safeDir}/../bin/provider-bin`), { code: "invalid_binary_path" });
  assert.throws(() => verifyTrustedLocalBinaryPath(`${goodBin}\0`), { code: "invalid_binary_path" });
  assert.throws(() => verifyTrustedLocalBinaryPath(safeDir), { code: "binary_not_file" });
  assert.throws(() => verifyTrustedLocalBinaryPath(join(safeDir, "missing")), { code: "binary_not_found" });
});

test("sanitizers strip raw terminal streams, unknown providers, and secrets", () => {
  assert.throws(() => assertAllowedLocalProvider("__proto__", ["antigravity"]), { code: "invalid_provider" });
  assert.throws(() => assertAllowedLocalProvider("hermes", ["antigravity", "hermes"]), { code: "invalid_provider" });
  assert.throws(() => assertAllowedLocalProvider("antigravity", ["codex"]), { code: "provider_not_allowed" });

  const authState = sanitizeLocalProviderAuthState({
    instanceId: "antigravity",
    phase: "waiting",
    flowId: "flow-1",
    authorizationUrl: "javascript:alert(1)",
    message: "Sign in",
    interaction: { type: "terminal", id: "term-1", output: "secret pty bytes" },
    accessToken: "secret-token",
  });
  assert.deepEqual(authState, {
    instanceId: "antigravity",
    phase: "waiting",
    flowId: "flow-1",
    authorizationUrl: null,
    expiresAt: null,
    message: "Finish signing in.",
    interaction: { type: "unsupported_terminal", id: "term-1" },
  });

  const summary = sanitizeLocalProviderSummary(
    {
      instanceId: "antigravity",
      driver: "antigravity",
      displayName: "Antigravity",
      enabled: true,
      installed: true,
      version: "1.5.20",
      status: "ready",
      auth: { status: "authenticated", type: "oauth-personal", email: "private@example.com", token: "secret" },
      setup: { canAuthenticate: true, canInstall: true },
      models: [{ slug: "gemini-4-neon", name: "Gemini 4 Neon", isDefault: true }],
    },
    { config: { binaryPath: "/opt/safe/bin" } },
  );
  assert.ok(summary);
  assert.equal(summary.hasCustomBinaryPath, true);
  assert.equal(JSON.stringify(summary).includes("/opt/safe/bin"), false);
  assert.equal(JSON.stringify(summary).includes("private@example.com"), false);
  assert.equal(JSON.stringify(summary).includes("secret"), false);
  assert.deepEqual(summary.models, [{ slug: "gemini-4-neon", name: "Gemini 4 Neon", isDefault: true }]);
});

test("DesktopLocalProviderAuthManager enforces local owner, policy allowlist, flow ownership, and teardown on context reset", async (t) => {
  const ownerId = randomUUID();
  const stateDir = makeTempStateDir(["antigravity", "codex"]);
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));

  const calls: Array<{ method: string; params: Record<string, unknown> }> = [];
  let onAuthItem: ((item: unknown) => void) | null = null;
  let onInstallItem: ((item: unknown) => void) | null = null;
  let transportClosedCount = 0;
  let hostOwner: string | null = ownerId;
  let hostMode = "embedded";
  let bootToken: string | null = "boot-token-1";

  const fakeTransport: EngineTransport = {
    async call<T>(method: string, params: Record<string, unknown>): Promise<T> {
      calls.push({ method, params });
      if (method === "server.getSettings") {
        return { providerInstances: { antigravity: { driver: "antigravity", enabled: false, config: { enabled: false } } } } as T;
      }
      if (method === "server.updateSettings" || method === "server.refreshProviders") {
        return { ok: true } as T;
      }
      if (method === "server.getConfig") {
        return {
          providers: [
            {
              instanceId: "antigravity",
              driver: "antigravity",
              displayName: "Antigravity",
              enabled: true,
              installed: true,
              version: "1.5.20",
              status: "ready",
              auth: { status: "authenticated", type: "oauth-personal" },
              setup: { canAuthenticate: true, canInstall: true },
              models: [{ slug: "gemini-4-neon", name: "Gemini 4 Neon", isDefault: true }],
            },
            {
              instanceId: "claudeAgent",
              driver: "claudeAgent",
              displayName: "Claude",
              enabled: true,
              installed: true,
              version: "1.0.0",
              status: "ready",
              auth: { status: "authenticated" },
              setup: { canAuthenticate: true, canInstall: false },
              models: [],
            },
          ],
          settings: { providerInstances: { antigravity: { enabled: true } } },
        } as T;
      }
      if (method === "provider.auth.start") {
        return {
          instanceId: "antigravity",
          phase: "starting",
          flowId: "flow-ag-1",
          authorizationUrl: null,
          message: "Starting Google sign-in.",
        } as T;
      }
      if (method === "provider.auth.respond") {
        return {
          instanceId: "antigravity",
          phase: "verifying",
          flowId: "flow-ag-1",
          message: "Verifying.",
        } as T;
      }
      if (method === "provider.auth.cancel" || method === "provider.auth.logout" || method === "provider.install.cancel") {
        return { ok: true } as T;
      }
      if (method === "provider.install.start") {
        return {
          instanceId: "antigravity",
          phase: "downloading",
          operationId: "inst-1",
          downloadedBytes: 100,
          totalBytes: 1000,
        } as T;
      }
      throw new Error(`Unexpected RPC ${method}`);
    },
    async subscribe(method, _params, handlers) {
      if (method === "provider.auth.subscribe") {
        onAuthItem = handlers.onItem;
        return async () => { onAuthItem = null; };
      }
      if (method === "provider.install.subscribe") {
        onInstallItem = handlers.onItem;
        return async () => { onInstallItem = null; };
      }
      throw new Error(`Unexpected subscribe ${method}`);
    },
    async close() {
      transportClosedCount += 1;
    },
  };

  const fakeHost: LocalProviderAuthHostPort = {
    stateDir,
    getStatus: () => ({ mode: hostMode, state: "running", ownerUserId: hostOwner }),
    getOwnerAuthToken: () => bootToken,
    async openLocalOwnerEngineTransport(scopes) {
      assert.deepEqual(scopes, ["orchestration:read", "settings:write", "providers:manage"]);
      return {
        transport: fakeTransport,
        close: async () => {
          await fakeTransport.close();
        },
      };
    },
  };

  const authEvents: LocalProviderAuthState[] = [];
  const installEvents: LocalProviderInstallState[] = [];
  const manager = new DesktopLocalProviderAuthManager({
    getHost: () => fakeHost,
    onAuthEvent: (ev) => authEvents.push(ev),
    onInstallEvent: (ev) => installEvents.push(ev),
  });

  const pinned = makePinned(ownerId);

  // List filters strictly to policy.allowed_providers (claudeAgent excluded here).
  const listed = await manager.listProviders(pinned, { refresh: true });
  assert.deepEqual(listed.providers.map((p) => p.instanceId), ["antigravity"]);
  assert.equal(listed.providers[0]?.models[0]?.slug, "gemini-4-neon");

  // Disallowed provider fails closed.
  await assert.rejects(
    manager.configureProvider(pinned, { instanceId: "claudeAgent", enabled: true }),
    (err: unknown) => err instanceof LocalProviderAuthError && err.code === "provider_not_allowed",
  );

  // Foreign owner and non-embedded host fail closed.
  const foreignPinned = makePinned(randomUUID(), "login-foreign");
  await assert.rejects(
    manager.listProviders(foreignPinned),
    (err: unknown) => err instanceof LocalProviderAuthError && err.code === "local_owner_required",
  );
  hostMode = "external";
  await assert.rejects(
    manager.listProviders(pinned),
    (err: unknown) => err instanceof LocalProviderAuthError && err.code === "local_owner_required",
  );
  hostMode = "embedded";

  // Interactive auth start -> waiting event -> respond -> reset cancels active flow and closes transport.
  const started = await manager.startAuth(pinned, { instanceId: "antigravity" });
  assert.equal(started.auth.flowId, "flow-ag-1");
  onAuthItem?.({
    instanceId: "antigravity",
    phase: "waiting",
    flowId: "flow-ag-1",
    authorizationUrl: "https://accounts.google.com/o/oauth2/auth?state=1",
    interaction: { type: "credentials", id: "int-1", fields: [{ name: "code", label: "Code", secret: false }] },
  });
  assert.equal(authEvents.length, 1);
  assert.equal(authEvents[0]?.authorizationUrl, "https://accounts.google.com/o/oauth2/auth?state=1");

  const responded = await manager.respondAuth(pinned, {
    instanceId: "antigravity",
    flowId: "flow-ag-1",
    interactionId: "int-1",
    response: { type: "credentials", values: { code: "test-oauth-code" } },
  });
  assert.equal(responded.auth.phase, "verifying");

  // Start install on same active session without displacing DPoP transport.
  const inst = await manager.startInstall(pinned, { instanceId: "antigravity" });
  assert.equal(inst.install.operationId, "inst-1");
  onInstallItem?.({
    instanceId: "antigravity",
    phase: "downloading",
    operationId: "inst-1",
    downloadedBytes: 500,
    totalBytes: 1000,
  });
  assert.equal(installEvents.length, 1);

  // Mismatched flowId / operationId must not cancel active auth or install flows.
  const wrongCancelAuth = await manager.cancelAuth(pinned, { instanceId: "antigravity", flowId: "flow-other" });
  assert.equal(wrongCancelAuth.cancelled, false);
  const wrongCancelInstall = await manager.cancelInstall(pinned, { instanceId: "antigravity", operationId: "inst-other" });
  assert.equal(wrongCancelInstall.cancelled, false);
  assert.equal(calls.filter((c) => c.method === "provider.auth.cancel" || c.method === "provider.install.cancel").length, 0);

  // Reset cancels BOTH active auth and active install and closes transport cleanly.
  const beforeClose = transportClosedCount;
  await manager.reset();
  assert.ok(calls.some((c) => c.method === "provider.auth.cancel" && c.params.flowId === "flow-ag-1"));
  assert.ok(calls.some((c) => c.method === "provider.install.cancel" && c.params.operationId === "inst-1"));
  assert.equal(transportClosedCount, beforeClose + 1);

  // Context switch mid-transport open closes the newly opened transport and dispatches zero engine RPCs.
  let isCurrent = true;
  const stalePinned = {
    ...makePinned(ownerId),
    isCurrent: () => isCurrent,
  };
  const callsBeforeStale = calls.length;
  const closeBeforeStale = transportClosedCount;
  let staleOpenCalled = false;
  const racyHost: LocalProviderAuthHostPort = {
    ...fakeHost,
    async openLocalOwnerEngineTransport(scopes) {
      staleOpenCalled = true;
      const opened = await fakeHost.openLocalOwnerEngineTransport(scopes);
      isCurrent = false;
      return opened;
    },
  };
  const racyManager = new DesktopLocalProviderAuthManager({
    getHost: () => racyHost,
  });
  await assert.rejects(
    racyManager.startAuth(stalePinned, { instanceId: "antigravity" }),
    (err: unknown) => err instanceof LocalProviderAuthError && err.code === "stale_context",
  );
  assert.equal(staleOpenCalled, true, "transport open must have executed before context flipped");
  assert.equal(calls.length, callsBeforeStale, "stale open must not dispatch any engine RPC");
  assert.equal(transportClosedCount, closeBeforeStale + 1, "stale open must close the transport immediately");

  // Regression A: context/owner switch during awaited transport acquisition before logout dispatches zero logout RPCs.
  let logoutContextCurrent = true;
  let logoutOpenCalled = false;
  const logoutPinned = {
    ...makePinned(ownerId),
    isCurrent: () => logoutContextCurrent,
  };
  const logoutRacyHost: LocalProviderAuthHostPort = {
    ...fakeHost,
    async openLocalOwnerEngineTransport(scopes) {
      logoutOpenCalled = true;
      const opened = await fakeHost.openLocalOwnerEngineTransport(scopes);
      logoutContextCurrent = false;
      return opened;
    },
  };
  const logoutRacyManager = new DesktopLocalProviderAuthManager({
    getHost: () => logoutRacyHost,
  });
  const callsBeforeLogout = calls.length;
  const closeBeforeLogout = transportClosedCount;
  await assert.rejects(
    logoutRacyManager.logoutAuth(logoutPinned, { instanceId: "antigravity" }),
    (err: unknown) => err instanceof LocalProviderAuthError && err.code === "stale_context",
  );
  assert.equal(logoutOpenCalled, true, "logout transport acquisition must have run");
  assert.equal(calls.length, callsBeforeLogout, "stale logout must not dispatch provider.auth.logout");
  assert.equal(transportClosedCount, closeBeforeLogout + 1, "stale logout must close its transport immediately");

  // Regression B: provider removed from live policy.allowed_providers during install subscription setup blocks install start.
  const policyRaceStateDir = makeTempStateDir(["antigravity"]);
  t.after(() => rmSync(policyRaceStateDir, { recursive: true, force: true }));
  let installSubscribeCalled = false;
  let installUnsubCalled = false;
  let installStartCalled = false;
  let policyRaceClosed = 0;
  const policyRaceTransport: EngineTransport = {
    async call<T>(method: string): Promise<T> {
      if (method === "provider.install.start") {
        installStartCalled = true;
      }
      throw new Error(`unexpected RPC after policy removal: ${method}`);
    },
    async subscribe(method) {
      if (method === "provider.install.subscribe") {
        installSubscribeCalled = true;
        // Remove antigravity from host policy while subscription setup is in flight.
        writePrivateBrokerJsonSync(join(policyRaceStateDir, "policy.json"), {
          ...createDefaultHostPolicy(),
          allowed_providers: ["codex"],
        });
      }
      return async () => {
        installUnsubCalled = true;
      };
    },
    async close() {
      policyRaceClosed += 1;
    },
  };
  const policyRaceHost: LocalProviderAuthHostPort = {
    stateDir: policyRaceStateDir,
    getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: ownerId }),
    getOwnerAuthToken: () => bootToken,
    async openLocalOwnerEngineTransport() {
      return {
        transport: policyRaceTransport,
        close: async () => {
          await policyRaceTransport.close();
        },
      };
    },
  };
  const policyRaceManager = new DesktopLocalProviderAuthManager({
    getHost: () => policyRaceHost,
  });
  await assert.rejects(
    policyRaceManager.startInstall(makePinned(ownerId), { instanceId: "antigravity" }),
    (err: unknown) => err instanceof LocalProviderAuthError && err.code === "provider_not_allowed",
  );
  assert.equal(installSubscribeCalled, true, "install subscribe must have run before policy check");
  assert.equal(installStartCalled, false, "provider.install.start must not fire after provider removal");
  assert.equal(installUnsubCalled, true, "install subscription must be torn down on refusal");
  assert.equal(policyRaceClosed, 1, "ephemeral transport must close on policy refusal");
});

test("DesktopLocalProviderAuthManager blocks configureProvider if policy removes provider during server.getSettings", async (t) => {
  const ownerId = randomUUID();
  const stateDir = makeTempStateDir(["antigravity", "codex"]);
  const binDir = join(stateDir, "safe-bin");
  mkdirSync(binDir, { mode: 0o700 });
  const safeBin = join(binDir, "ag-bin");
  writeFileSync(safeBin, "#!/bin/sh\nexit 0\n", { mode: 0o700 });
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));

  let getSettingsCalled = false;
  let updateSettingsCalls = 0;
  let transportClosed = 0;

  const transport: EngineTransport = {
    async call<T>(method: string): Promise<T> {
      if (method === "server.getSettings") {
        getSettingsCalled = true;
        // Remove antigravity from host policy while getSettings is in flight.
        writePrivateBrokerJsonSync(join(stateDir, "policy.json"), {
          ...createDefaultHostPolicy(),
          allowed_providers: ["codex"],
        });
        return {
          providerInstances: {
            antigravity: { driver: "antigravity", enabled: false, config: { enabled: false } },
          },
        } as T;
      }
      if (method === "server.updateSettings") {
        updateSettingsCalls += 1;
        return { ok: true } as T;
      }
      throw new Error(`unexpected RPC after policy removal: ${method}`);
    },
    async close() {
      transportClosed += 1;
    },
  };

  const host: LocalProviderAuthHostPort = {
    stateDir,
    getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: ownerId }),
    getOwnerAuthToken: () => "boot-token-policy-race",
    async openLocalOwnerEngineTransport() {
      return {
        transport,
        close: async () => {
          await transport.close();
        },
      };
    },
  };

  const manager = new DesktopLocalProviderAuthManager({ getHost: () => host });
  await assert.rejects(
    manager.configureProvider(makePinned(ownerId), {
      instanceId: "antigravity",
      enabled: true,
      binaryPath: safeBin,
    }),
    (err: unknown) => err instanceof LocalProviderAuthError && err.code === "provider_not_allowed",
  );
  assert.equal(getSettingsCalled, true, "server.getSettings must have executed before revalidation");
  assert.equal(updateSettingsCalls, 0, "server.updateSettings must never fire after provider removal");
  assert.equal(transportClosed, 1, "ephemeral transport must close on policy refusal");
});

test("DesktopLocalProviderAuthManager requires exact confirmed slot ID for renderer cancelAuth and cancelInstall", async (t) => {
  const ownerId = randomUUID();
  const stateDir = makeTempStateDir(["antigravity"]);
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));

  const cancelCalls: Array<{ method: string; params: Record<string, unknown> }> = [];
  let onAuthItem: ((item: unknown) => void) | null = null;
  let onInstallItem: ((item: unknown) => void) | null = null;
  let authUnsubCount = 0;
  let installUnsubCount = 0;
  let transportClosed = 0;

  const transport: EngineTransport = {
    async call<T>(method: string, params: Record<string, unknown>): Promise<T> {
      if (method === "provider.auth.start") {
        // Return starting state with NO confirmed flowId yet.
        return { instanceId: "antigravity", phase: "starting", flowId: null, message: "Starting." } as T;
      }
      if (method === "provider.install.start") {
        // Return downloading state with NO confirmed operationId yet.
        return { instanceId: "antigravity", phase: "downloading", operationId: null, message: "Starting install." } as T;
      }
      if (method === "provider.auth.cancel" || method === "provider.install.cancel") {
        cancelCalls.push({ method, params });
        return { ok: true } as T;
      }
      throw new Error(`unexpected RPC ${method}`);
    },
    async subscribe(method, _params, handlers) {
      if (method === "provider.auth.subscribe") {
        onAuthItem = handlers.onItem;
        return async () => {
          authUnsubCount += 1;
          onAuthItem = null;
        };
      }
      if (method === "provider.install.subscribe") {
        onInstallItem = handlers.onItem;
        return async () => {
          installUnsubCount += 1;
          onInstallItem = null;
        };
      }
      throw new Error(`unexpected subscribe ${method}`);
    },
    async close() {
      transportClosed += 1;
    },
  };

  const host: LocalProviderAuthHostPort = {
    stateDir,
    getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: ownerId }),
    getOwnerAuthToken: () => "boot-slot-id",
    async openLocalOwnerEngineTransport() {
      return {
        transport,
        close: async () => {
          await transport.close();
        },
      };
    },
  };

  const manager = new DesktopLocalProviderAuthManager({ getHost: () => host });
  const pinned = makePinned(ownerId);

  const startedAuth = await manager.startAuth(pinned, { instanceId: "antigravity" });
  assert.equal(startedAuth.auth.flowId, null);
  const startedInstall = await manager.startInstall(pinned, { instanceId: "antigravity" });
  assert.equal(startedInstall.install.operationId, null);

  // While slot IDs are unconfirmed (null), omitted, empty, and caller-selected IDs MUST be rejected.
  assert.deepEqual(
    await manager.cancelAuth(pinned, { instanceId: "antigravity", flowId: undefined as unknown as string }),
    { cancelled: false },
  );
  assert.deepEqual(
    await manager.cancelAuth(pinned, { instanceId: "antigravity", flowId: "caller-chosen-flow" }),
    { cancelled: false },
  );
  assert.deepEqual(
    await manager.cancelInstall(pinned, { instanceId: "antigravity", operationId: undefined as unknown as string }),
    { cancelled: false },
  );
  assert.deepEqual(
    await manager.cancelInstall(pinned, { instanceId: "antigravity", operationId: "caller-chosen-op" }),
    { cancelled: false },
  );
  await assert.rejects(
    manager.respondAuth(pinned, {
      instanceId: "antigravity",
      flowId: "caller-chosen-flow",
      interactionId: "int-1",
      response: { type: "credentials", values: { code: "abc" } },
    }),
    (err: unknown) => err instanceof LocalProviderAuthError && err.code === "auth_flow_not_active",
  );
  assert.equal(cancelCalls.length, 0, "unconfirmed slot must never dispatch cancel RPC");

  // Internal lifecycle reset still cleans up unconfirmed slots cleanly without renderer IDs.
  await manager.reset();
  assert.equal(authUnsubCount, 1);
  assert.equal(installUnsubCount, 1);
  assert.equal(transportClosed, 1);
  assert.equal(cancelCalls.length, 0);

  // Start again and confirm slot IDs via stream events; only the exact confirmed IDs may cancel.
  await manager.startAuth(pinned, { instanceId: "antigravity" });
  await manager.startInstall(pinned, { instanceId: "antigravity" });
  onAuthItem?.({ instanceId: "antigravity", phase: "waiting", flowId: "confirmed-flow-1" });
  onInstallItem?.({ instanceId: "antigravity", phase: "downloading", operationId: "confirmed-op-1" });

  assert.deepEqual(
    await manager.cancelAuth(pinned, { instanceId: "antigravity", flowId: "" }),
    { cancelled: false },
  );
  assert.deepEqual(
    await manager.cancelAuth(pinned, { instanceId: "antigravity", flowId: "wrong-flow" }),
    { cancelled: false },
  );
  assert.deepEqual(
    await manager.cancelInstall(pinned, { instanceId: "antigravity", operationId: "" }),
    { cancelled: false },
  );
  assert.deepEqual(
    await manager.cancelInstall(pinned, { instanceId: "antigravity", operationId: "wrong-op" }),
    { cancelled: false },
  );
  assert.equal(cancelCalls.length, 0);

  assert.deepEqual(
    await manager.cancelAuth(pinned, { instanceId: "antigravity", flowId: "confirmed-flow-1" }),
    { cancelled: true },
  );
  assert.deepEqual(
    await manager.cancelInstall(pinned, { instanceId: "antigravity", operationId: "confirmed-op-1" }),
    { cancelled: true },
  );
  assert.deepEqual(cancelCalls, [
    { method: "provider.auth.cancel", params: { instanceId: "antigravity", flowId: "confirmed-flow-1" } },
    { method: "provider.install.cancel", params: { instanceId: "antigravity", operationId: "confirmed-op-1" } },
  ]);
  assert.equal(transportClosed, 2, "transport closes once both auth and install slots clear");
});

test("provider summaries show fixed status text, never engine diagnostics", () => {
  const planted = "Logged in as private@example.com using /private/bin/provider";
  const row = (status: string, enabled = true, installed = true) => sanitizeLocalProviderSummary({
    instanceId: "codex", driver: "codex", displayName: "Codex", enabled, installed, version: null,
    status, message: planted, auth: { status: "authenticated", email: "private@example.com" },
    setup: { canAuthenticate: true, canInstall: true }, models: [],
  }, {});
  assert.equal(row("error")?.message, "Not working on this Mac.");
  assert.equal(row("warning")?.message, "Needs attention.");
  assert.equal(row("ready")?.message, null);
  assert.equal(row("disabled", false)?.message, null);
  assert.equal(row("error", true, false)?.message, null);
  assert.doesNotMatch(JSON.stringify(["error", "warning", "ready", "disabled"].map((status) => row(status))),
    /private@example|private\/bin|Logged in as/);
  assert.deepEqual(["ready", "warning", "error", "disabled", planted, "READY"].map((status) => row(status)?.status),
    ["ready", "warning", "error", "disabled", "unknown", "unknown"]);
});

// Decode the wire fixtures against the engine pin, including its optional fields.
const requireUpstream = createRequire(new URL("../packages/upstream-orchestration/package.json", import.meta.url));
const { decodeUnknownSync } = await import(requireUpstream.resolve("effect/Schema"));
const decodeInstall = decodeUnknownSync(ProviderInstallState, { onExcessProperty: "error" });
const decodeAuth = decodeUnknownSync(ProviderAuthState, { onExcessProperty: "error" });

type SetupProvider = "codex" | "claudeAgent";

function installState(driver: SetupProvider, phase = "downloading", operationId: string | null = "current") {
  return decodeInstall({
    driver, operationId, phase, downloadedBytes: 100, totalBytes: 100, version: "1.0",
    installedVersion: phase === "succeeded" ? "1.0" : null,
    executablePath: "/private/bin/provider", source: "local", canRemove: false,
    message: phase === "failed" ? "raw installer error" : null,
  });
}

function authState(instanceId: SetupProvider, phase = "waiting", acceptsCallback?: boolean) {
  const url = "https://auth.example.com/sign-in";
  const codex = instanceId === "codex";
  return decodeAuth({
    instanceId, phase, flowId: "flow", expiresAt: "2026-12-12T12:00:00Z",
    authorizationUrl: phase === "waiting" ? url : null,
    message: phase === "failed" ? "raw sign-in error" : "Complete sign-in to continue.",
    methods: [
      { id: codex ? "chatgpt" : "claudeai", type: "agent", name: "Account", description: null, accountEmail: "private@example.com" },
      { id: "terminal", type: "terminal", name: "CLI", description: null },
      { id: "apiKey", type: "credentials", name: "API key", description: null },
    ],
    interaction: phase === "waiting" ? {
      type: "browser", id: codex ? "browser" : "flow", url, requiresConsent: false,
      ...(acceptsCallback !== undefined ? { acceptsCallback } : {}),
    } : null,
  });
}

function setupHarness(t: TestContext, instanceId: SetupProvider) {
  const stateDir = makeTempStateDir();
  const pinned = makePinned(randomUUID());
  const calls: { method: string; params: Record<string, unknown> }[] = [];
  const subscriptions = new Map<string, (item: unknown) => void>();
  const authEvents: LocalProviderAuthState[] = [];
  const installEvents: LocalProviderInstallState[] = [];
  const replies = {
    install: () => installState(instanceId),
    auth: () => authState(instanceId, "starting"),
  };
  const transport: EngineTransport = {
    async call<T>(method: string, params: Record<string, unknown>) {
      calls.push({ method, params });
      if (method === "provider.install.start") return replies.install() as T;
      if (method === "provider.auth.start") return replies.auth() as T;
      if (method === "server.getConfig") return { providers: [] } as T;
      return {} as T;
    },
    async subscribe(method, _params, handlers) {
      subscriptions.set(method, handlers.onItem);
      return () => { subscriptions.delete(method); };
    },
  };
  const host: LocalProviderAuthHostPort = {
    stateDir,
    getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: pinned.userId }),
    getOwnerAuthToken: () => "test-boot",
    openLocalOwnerEngineTransport: async () => ({ transport, close: async () => {} }),
  };
  const manager = new DesktopLocalProviderAuthManager({
    getHost: () => host,
    onAuthEvent: (state) => authEvents.push(state),
    onInstallEvent: (state) => installEvents.push(state),
  });
  t.after(async () => {
    await manager.reset();
    rmSync(stateDir, { recursive: true, force: true });
  });
  return {
    manager, pinned, replies, authEvents, installEvents, subscriptions,
    paramsFor: (method: string) => calls.filter((call) => call.method === method).map((call) => call.params),
    emitInstall: (state: unknown) => subscriptions.get("provider.install.subscribe")!(state),
    emitAuth: (state: unknown) => subscriptions.get("provider.auth.subscribe")!(state),
  };
}

for (const instanceId of ["codex", "claudeAgent"] as const) {
  test(`${instanceId} install success refreshes once, invalidates the list and frees the slot`, async (t) => {
    const h = setupHarness(t, instanceId);
    // Keep the session open so teardown cannot mask a missing cache invalidation.
    await h.manager.startAuth(h.pinned, { instanceId });
    await h.manager.startInstall(h.pinned, { instanceId });
    await h.manager.listProviders(h.pinned);
    await h.manager.listProviders(h.pinned);
    assert.equal(h.paramsFor("server.getConfig").length, 1);
    const done = installState(instanceId, "succeeded");
    h.emitInstall(done);
    h.emitInstall(done);
    await h.manager.listProviders(h.pinned);
    assert.deepEqual(h.installEvents.map((e) => [e.instanceId, e.phase]), [[instanceId, "installed"]]);
    assert.deepEqual(h.paramsFor("server.refreshProviders"), [{ instanceId }]);
    assert.equal(h.paramsFor("server.getConfig").length, 2);
    assert.equal(h.subscriptions.has("provider.install.subscribe"), false);
    assert.deepEqual(await h.manager.cancelInstall(h.pinned, { instanceId, operationId: "current" }), { cancelled: false });
    assert.equal(sanitizeLocalProviderInstallState(done)?.instanceId, instanceId);
    assert.equal(sanitizeLocalProviderInstallState({ instanceId, phase: "installed" })?.phase, "installed");
  });

  test(`${instanceId} ignores another driver even with the same operation ID`, async (t) => {
    const h = setupHarness(t, instanceId);
    await h.manager.startInstall(h.pinned, { instanceId });
    h.emitInstall(installState(instanceId === "codex" ? "claudeAgent" : "codex", "succeeded"));
    assert.deepEqual(h.installEvents, []);
    assert.deepEqual(await h.manager.cancelInstall(h.pinned, { instanceId, operationId: "current" }), { cancelled: true });
    assert.deepEqual(h.paramsFor("server.refreshProviders"), []);
  });

  test(`${instanceId} ignores an earlier operation after start`, async (t) => {
    const h = setupHarness(t, instanceId);
    await h.manager.startInstall(h.pinned, { instanceId });
    h.emitInstall(installState(instanceId, "succeeded", "earlier"));
    assert.deepEqual(h.installEvents, []);
    assert.deepEqual(await h.manager.cancelInstall(h.pinned, { instanceId, operationId: "current" }), { cancelled: true });
    assert.deepEqual(h.paramsFor("server.refreshProviders"), []);
  });

  test(`${instanceId} early progress binds once and fast completion survives the start reply`, async (t) => {
    const h = setupHarness(t, instanceId);
    h.replies.install = () => {
      h.emitInstall(installState(instanceId, "succeeded", "previous"));
      h.emitInstall(installState(instanceId, "verifying"));
      h.emitInstall(installState(instanceId, "succeeded"));
      h.emitInstall(installState(instanceId, "failed", "other"));
      return installState(instanceId);
    };
    const { install } = await h.manager.startInstall(h.pinned, { instanceId });
    assert.equal(install.phase, "installed");
    assert.deepEqual(h.installEvents.map((e) => e.operationId), ["current"]);
    await h.manager.listProviders(h.pinned);
    assert.deepEqual(h.paramsFor("server.refreshProviders"), [{ instanceId }]);
  });

  test(`${instanceId} requests server callback mode with or without a method`, async (t) => {
    const h = setupHarness(t, instanceId);
    const methodId = instanceId === "codex" ? "chatgpt" : "claudeai";
    await h.manager.startAuth(h.pinned, { instanceId });
    await h.manager.startAuth(h.pinned, { instanceId, methodId });
    assert.deepEqual(h.paramsFor("provider.auth.start"), [
      { instanceId, callbackMode: "server" },
      { instanceId, callbackMode: "server", methodId },
    ]);
  });

  test(`${instanceId} browser callback flag and only non-terminal method IDs and types reach the renderer`, async (t) => {
    const h = setupHarness(t, instanceId);
    await h.manager.startAuth(h.pinned, { instanceId });
    for (const acceptsCallback of [true, false, undefined]) {
      h.emitAuth(authState(instanceId, "waiting", acceptsCallback));
      const event = h.authEvents.at(-1)!;
      assert.equal(event.interaction?.type, "browser");
      assert.equal(event.interaction.acceptsCallback, acceptsCallback ?? false);
      assert.deepEqual(event.methods, [
        { id: instanceId === "codex" ? "chatgpt" : "claudeai", type: "agent" },
        { id: "apiKey", type: "credentials" },
      ]);
    }
    h.emitAuth({ ...authState(instanceId), methods: Array(40).fill({ id: "x".repeat(200), type: "agent" }) });
    assert.equal(h.authEvents.at(-1)?.methods?.length, 32);
    assert.equal(h.authEvents.at(-1)?.methods?.[0]?.id.length, 128);
  });

  test(`${instanceId} keeps paths, source, credential values and raw errors out of renderer state`, async (t) => {
    const h = setupHarness(t, instanceId);
    const start = await h.manager.startInstall(h.pinned, { instanceId });
    const auth = await h.manager.startAuth(h.pinned, { instanceId });
    h.emitAuth({
      ...authState(instanceId), authorizationUrl: null,
      interaction: {
        type: "credentials", id: "apiKey", values: { apiKey: "secret-value" },
        fields: [{ name: "apiKey", label: "Key", secret: true, value: "secret-value" }],
      },
    });
    // Provider progress text can name the account or a path in any phase.
    const planted = "Signed in as private@example.com via /private/bin/provider";
    for (const phase of ["starting", "waiting", "verifying", "succeeded"]) {
      h.emitAuth({ ...authState(instanceId, phase), message: planted });
    }
    for (const phase of ["downloading", "extracting", "verifying"]) {
      h.emitInstall({ ...installState(instanceId, phase), message: planted });
    }
    h.emitAuth(authState(instanceId, "failed"));
    h.emitInstall(installState(instanceId, "failed"));
    assert.equal(h.authEvents.at(-1)?.phase, "failed");
    assert.equal(h.installEvents.at(-1)?.phase, "failed");
    assert.deepEqual(h.authEvents.slice(-5).map((e) => e.message),
      ["Starting sign-in.", "Finish signing in.", "Checking sign-in.", "Signed in.", "Sign-in failed. Try again."]);
    assert.deepEqual(h.installEvents.slice(-4).map((e) => e.message),
      ["Downloading.", "Unpacking.", "Checking the install.", "Installation failed. Try again."]);
    assert.doesNotMatch(JSON.stringify([start, auth, h.installEvents, h.authEvents]),
      /executablePath|private\/bin|"source"|secret-value|raw installer error|raw sign-in error|private@example|Signed in as/);
  });
}

test("Codex can reuse a local executable in the start reply with no operation ID", async (t) => {
  const h = setupHarness(t, "codex");
  h.replies.install = () => installState("codex", "succeeded", null);
  const { install } = await h.manager.startInstall(h.pinned, { instanceId: "codex" });
  assert.equal(install.phase, "installed");
  await h.manager.listProviders(h.pinned);
  assert.deepEqual(h.paramsFor("server.refreshProviders"), [{ instanceId: "codex" }]);
  assert.equal(h.subscriptions.size, 0);
});

test("a replayed earlier completion does not hide a start reply that reuses a local executable", async (t) => {
  const h = setupHarness(t, "codex");
  h.replies.install = () => {
    h.emitInstall(installState("codex", "succeeded", "previous"));
    return installState("codex", "succeeded", null);
  };
  const { install } = await h.manager.startInstall(h.pinned, { instanceId: "codex" });
  assert.equal(install.phase, "installed");
  assert.equal(install.operationId, null);
  await h.manager.listProviders(h.pinned);
  assert.deepEqual(h.paramsFor("server.refreshProviders"), [{ instanceId: "codex" }]);
  assert.equal(h.subscriptions.size, 0);
});

test("a malformed start reply never adopts a replayed earlier operation", async (t) => {
  const h = setupHarness(t, "claudeAgent");
  h.replies.install = () => {
    h.emitInstall(installState("claudeAgent", "succeeded", "previous"));
    return null;
  };
  const { install } = await h.manager.startInstall(h.pinned, { instanceId: "claudeAgent" });
  assert.equal(install.phase, "downloading");
  await h.manager.listProviders(h.pinned);
  assert.deepEqual(h.paramsFor("server.refreshProviders"), []);
  assert.equal(h.subscriptions.has("provider.install.subscribe"), true);
});

function loadSetupHook(react: object) {
  const source = readFileSync(new URL("../apps/web/src/company/useLocalProviderSetup.ts", import.meta.url), "utf8");
  const { code } = transformSync(source, { loader: "ts", format: "cjs" });
  const mod = { exports: {} as typeof import("../apps/web/src/company/useLocalProviderSetup.ts") };
  runInNewContext(code, {
    module: mod,
    require(id: string) {
      if (id === "react") return react;
      if (id === "./host-directory-view.ts") return { formatOwnerDirectoryScopeKey };
      throw new Error(`Unexpected hook import: ${id}`);
    },
  });
  return mod.exports;
}

function scopeKey(pinned: PinnedAccountContext) {
  return formatOwnerDirectoryScopeKey(pinned.loginId, pinned.workspaceId, pinned.viewGeneration);
}

// Drive the hook's state updater directly so a list response can land between scope changes.
function setupRefreshHarness() {
  const current = { value: true };
  const pinned = makePinned("owner", "login", current);
  const codex = sanitizeLocalProviderSummary({ instanceId: "codex", driver: "codex" }, {})!;
  const claude = sanitizeLocalProviderSummary({ instanceId: "claudeAgent", driver: "claudeAgent" }, {})!;
  const result = Promise.withResolvers<{ ok: true; data: { providers: typeof codex[] } }>();
  const requested = Promise.withResolvers<{ instanceId?: string; refresh?: boolean }>();
  let state = { scopeKey: scopeKey(pinned), providers: [codex, claude] };
  const { useLocalProviderSetup } = loadSetupHook({
    useCallback: (fn: unknown) => fn,
    useEffect: () => {},
    useState: (init: () => object) => {
      state = { ...init(), ...state };
      return [state, (update: (prev: typeof state) => typeof state) => { state = update(state); }];
    },
  });
  const bridge = {
    listLocalProviders(input: Parameters<typeof requested.resolve>[0]) {
      requested.resolve(input);
      return result.promise;
    },
  };
  const runtime = { accounts: { pinContext: () => pinned } };
  const setup = useLocalProviderSetup(
    bridge as Parameters<typeof useLocalProviderSetup>[0],
    runtime as Parameters<typeof useLocalProviderSetup>[1],
    state.scopeKey,
  );
  return { setup, requested, result, codex, claude, current, providers: () => state.providers };
}

test("local provider setup refresh replaces only the requested instance from a full response", async () => {
  const h = setupRefreshHarness();
  const pending = h.setup.loadProviders(true, "codex");
  const input = await h.requested.promise;
  assert.equal(input.instanceId, "codex");
  assert.equal(input.refresh, true);
  const refreshed = { ...h.codex, enabled: true };
  h.result.resolve({ ok: true, data: { providers: [{ ...h.claude, enabled: true }, refreshed] } });
  await pending;
  assert.equal(h.providers().length, 2);
  assert.equal(h.providers()[0], refreshed);
  assert.equal(h.providers()[1], h.claude);
});

test("local provider setup drops a refresh that completes after the pinned scope changes", async () => {
  const h = setupRefreshHarness();
  const pending = h.setup.loadProviders(true, "codex");
  await h.requested.promise;
  h.current.value = false;
  h.result.resolve({ ok: true, data: { providers: [{ ...h.codex, enabled: true }] } });
  await pending;
  assert.equal(h.providers()[0], h.codex);
  assert.equal(h.providers()[1], h.claude);
});

// Mount the settings view with an active owner and capture the actual Cancel handler.
function renderSettings(h: ReturnType<typeof setupHarness>, auth: LocalProviderAuthState) {
  const requireWeb = createRequire(new URL("../apps/web/package.json", import.meta.url));
  const React = requireWeb("react");
  const { renderToStaticMarkup } = requireWeb("react-dom/server");
  const source = readFileSync(new URL("../apps/web/src/company/LocalProvidersSettings.tsx", import.meta.url), "utf8");
  const { code } = transformSync(source, { loader: "tsx", format: "cjs" });
  const mod = { exports: {} as { LocalProvidersSettings: () => unknown } };
  const provider = sanitizeLocalProviderSummary({
    instanceId: auth.instanceId, driver: auth.instanceId, enabled: true, installed: true,
    setup: { canAuthenticate: true },
  }, {});
  const bridge = {
    listLocalProviders: () => {},
    cancelLocalProviderAuth: async (input: { instanceId: string; flowId: string }) =>
      ({ ok: true, data: await h.manager.cancelAuth(h.pinned, input) }),
  };
  const runtime = { accounts: { pinContext: () => h.pinned } };
  const hooks = {
    ...React,
    useState: (init: () => object) => React.useState(() => ({
      ...init(), providers: [provider], authById: { [auth.instanceId]: auth },
    })),
  };
  const setupHook = loadSetupHook(hooks);
  const buttons = new Map<string, () => void>();
  runInNewContext(code, {
    module: mod,
    React: {
      ...React,
      createElement(type: string, props: Record<string, unknown> | null, ...children: unknown[]) {
        if (type === "button" && !props?.disabled && typeof children[0] === "string") {
          buttons.set(children[0], props?.onClick as () => void);
        }
        return React.createElement(type, props, ...children);
      },
    },
    require(id: string) {
      if (id === "./useLocalProviderSetup.ts") return setupHook;
      if (id === "./workspace.tsx") {
        return { useCompanyWorkspace: () => ({ runtime }), useCompanyContextScopeKey: () => scopeKey(h.pinned) };
      }
      if (id === "../agents/desktop-onboarding.ts") return { detectDesktopOnboardingBridge: () => bridge };
      throw new Error(`Unexpected settings import: ${id}`);
    },
  });
  return { html: renderToStaticMarkup(React.createElement(mod.exports.LocalProvidersSettings)), buttons };
}

test("claudeAgent paste-only fallback explains the limitation and Cancel stops the flow", async (t) => {
  const h = setupHarness(t, "claudeAgent");
  h.replies.auth = () => {
    h.emitAuth(authState("claudeAgent", "waiting", true));
    return authState("claudeAgent", "starting");
  };
  const { auth } = await h.manager.startAuth(h.pinned, { instanceId: "claudeAgent" });
  const { html, buttons } = renderSettings(h, auth);
  assert.match(html, /This sign-in can’t be finished in the app yet\./);
  assert.doesNotMatch(html, /Complete sign-in|Open browser|<form/);
  assert.ok(buttons.has("Cancel sign-in"));
  buttons.get("Cancel sign-in")!();
  await h.manager.listProviders(h.pinned);
  assert.deepEqual(h.paramsFor("provider.auth.cancel"), [{ instanceId: "claudeAgent", flowId: "flow" }]);
  assert.equal(h.subscriptions.size, 0);
});

test("ordinary Claude and both CLI and managed Codex keep the browser action", (t) => {
  for (const [instanceId, acceptsCallback] of [["claudeAgent", false], ["codex", false], ["codex", true]] as const) {
    const auth = sanitizeLocalProviderAuthState(authState(instanceId, "waiting", acceptsCallback))!;
    const { html } = renderSettings(setupHarness(t, instanceId), auth);
    assert.match(html, /Open browser/);
    assert.doesNotMatch(html, /can’t be finished/);
  }
});

const PACKAGED_ENGINE_ENTRY = "/Applications/CommonSwarm.app/Contents/Resources/engine/bundle/bin.mjs";

test(
  "real bundled engine: configureLocalEngineProvider enables antigravity and starts/cancels auth in isolated engineHome",
  { skip: !existsSync(PACKAGED_ENGINE_ENTRY), timeout: 45_000 },
  async (t) => {
    const tmp = mkdtempSync(join(tmpdir(), "cs-ag-real-engine-"));
    const home = join(tmp, "engine-home");
    const ws = join(tmp, "ws");
    mkdirSync(join(home, "userdata"), { recursive: true, mode: 0o700 });
    mkdirSync(ws, { recursive: true, mode: 0o700 });

    const port = await allocateLoopbackPort();
    const bootstrapSecret = randomBytes(32).toString("base64url");
    const readinessSecret = randomBytes(32).toString("base64url");
    const { child } = spawnBundledEngine({
      nodeExecPath: process.execPath,
      engineEntryPath: PACKAGED_ENGINE_ENTRY,
      engineHome: home,
      userHome: process.env.HOME,
      workspaceDir: ws,
      port,
      bootstrapSecret,
      readinessSecret,
      runAsNode: false,
    });
    t.after(async () => {
      child.kill("SIGTERM");
      await new Promise((r) => setTimeout(r, 400));
      if (child.exitCode === null) child.kill("SIGKILL");
      rmSync(tmp, { recursive: true, force: true });
    });

    let token: string | null = null;
    const deadline = Date.now() + 25_000;
    while (Date.now() < deadline) {
      try {
        const exchanged = await verifyReadinessAndExchangeOnSingleConnection({
          port,
          readinessSecret,
          bootstrapSecret,
          requiredScopes: ["orchestration:read", "settings:write", "providers:manage"],
        });
        token = exchanged.accessToken;
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 250));
      }
    }
    assert.ok(token, "packaged engine failed to boot");
    const transport = new LoopbackWsEffectRpcTransport({
      endpointUrl: `ws://127.0.0.1:${port}/ws`,
      sessionToken: token,
      grantedScopes: ["orchestration:read", "settings:write", "providers:manage"],
    });
    t.after(() => transport.close());

    const allowed = ["antigravity", "claudeAgent", "codex"];
    const initial = await listLocalEngineProviders(transport, allowed, () => {});
    const agInitial = initial.find((p) => p.instanceId === "antigravity");
    assert.ok(agInitial);
    assert.equal(agInitial.enabled, false);

    // Find a non-wrapper Caskroom antigravity binary if present on this Mac, otherwise test default enable.
    let caskBinary: string | undefined;
    const caskRoot = "/opt/homebrew/Caskroom/antigravity-cli";
    if (existsSync(caskRoot)) {
      const dirs = readdirSync(caskRoot).sort();
      for (const entry of dirs.reverse()) {
        const candidate = join(caskRoot, entry, "antigravity");
        if (existsSync(candidate)) {
          caskBinary = candidate;
          break;
        }
      }
    }

    const enabled = await configureLocalEngineProvider(
      transport,
      { instanceId: "antigravity", enabled: true, ...(caskBinary ? { binaryPath: caskBinary } : {}) },
      allowed,
      () => {},
    );
    assert.equal(enabled.enabled, true);
    assert.equal(enabled.installed, true);

    if (caskBinary) {
      const stateDir = makeTempStateDir(allowed);
      t.after(() => rmSync(stateDir, { recursive: true, force: true }));
      const ownerId = randomUUID();
      const events: LocalProviderAuthState[] = [];
      const liveHost: LocalProviderAuthHostPort = {
        stateDir,
        getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: ownerId }),
        getOwnerAuthToken: () => "live-boot",
        openLocalOwnerEngineTransport: async () => ({ transport, close: async () => {} }),
      };
      const manager = new DesktopLocalProviderAuthManager({
        getHost: () => liveHost,
        onAuthEvent: (ev) => events.push(ev),
      });
      const started = await manager.startAuth(makePinned(ownerId), { instanceId: "antigravity" });
      assert.ok(started.auth.flowId);
      const waitDeadline = Date.now() + 8_000;
      while (Date.now() < waitDeadline) {
        if (events.some((e) => e.phase === "waiting" && e.authorizationUrl?.startsWith("https://accounts.google.com/"))) {
          break;
        }
        await new Promise((r) => setTimeout(r, 150));
      }
      const waiting = events.find((e) => e.phase === "waiting");
      assert.ok(waiting?.authorizationUrl?.startsWith("https://accounts.google.com/"));
      assert.equal(waiting?.interaction?.type, "credentials");
      const cancelled = await manager.cancelAuth(makePinned(ownerId), {
        instanceId: "antigravity",
        flowId: started.auth.flowId!,
      });
      assert.equal(cancelled.cancelled, true);
    }
  },
);

test(
  "real bundled engine: synthetic antigravity sign-in persists credentials strictly in 0700/0600 engineHome tree and logout removes them",
  { skip: !existsSync(PACKAGED_ENGINE_ENTRY), timeout: 45_000 },
  async (t) => {
    const tmp = mkdtempSync(join(tmpdir(), "cs-ag-custody-"));
    const engineHome = join(tmp, "engine-home");
    const fakeUserHome = join(tmp, "fake-user-home");
    const ws = join(tmp, "ws");
    const binDir = join(tmp, "bin");
    mkdirSync(join(engineHome, "userdata"), { recursive: true, mode: 0o700 });
    mkdirSync(fakeUserHome, { recursive: true, mode: 0o700 });
    mkdirSync(ws, { recursive: true, mode: 0o700 });
    mkdirSync(binDir, { recursive: true, mode: 0o700 });

    const SYNTHETIC_CODE = "synthetic-oauth-code-42";
    const SYNTHETIC_SECRET = "synthetic-secret-token-never-expose";

    // Synthetic Antigravity CLI executable implementing the shipped engine's exact --login + ACP JSON-RPC contract.
    const synthBin = join(binDir, "antigravity");
    const synthScript = `#!${process.execPath}
const fs = require("node:fs");
const path = require("node:path");
const readline = require("node:readline");

const args = process.argv.slice(2);
if (args.includes("--version") || args.includes("-v")) {
  process.stdout.write("1.5.25\\n");
  process.exit(0);
}

const geminiDirIdx = args.indexOf("--gemini-dir");
const geminiDir = (geminiDirIdx >= 0 ? args[geminiDirIdx + 1] : null) || process.env.GEMINI_HOME;
const appDataIdx = args.indexOf("--app-data-dir");
const appDataDir = (appDataIdx >= 0 ? args[appDataIdx + 1] : null) || "antigravity-acp";
const tokenPath = path.join(geminiDir, appDataDir, "acp_token.json");

if (args.includes("--login")) {
  if (process.env.AGY_ACP_FORCE_FILE_STORAGE !== "1" || !geminiDir) {
    process.stderr.write("missing isolated file storage env\\n");
    process.exit(2);
  }
  process.stdout.write(
    "https://accounts.google.com/o/oauth2/auth?response_type=code&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback&state=synth-state-1\\n"
  );
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.once("line", (line) => {
    const submitted = line.trim();
    if (submitted !== ${JSON.stringify(SYNTHETIC_CODE)}) {
      process.stderr.write("unexpected code\\n");
      process.exit(3);
    }
    fs.mkdirSync(path.dirname(tokenPath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      tokenPath,
      JSON.stringify({ access_token: ${JSON.stringify(SYNTHETIC_SECRET)}, submitted_code: submitted }),
      { mode: 0o600 }
    );
    fs.chmodSync(tokenPath, 0o600);
    rl.close();
    process.exit(0);
  });
} else {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const send = (obj) => process.stdout.write(JSON.stringify(obj) + "\\n");
  rl.on("line", (line) => {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); } catch { return; }
    if (msg.id === undefined) return;
    const { id, method } = msg;
    if (method === "initialize") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: 1,
          agentInfo: { name: "Antigravity ACP Server", version: "1.5.25" },
          agentCapabilities: {
            loadSession: true,
            sessionCapabilities: { resume: {} },
            auth: { logout: {} },
          },
          authMethods: [{ id: "oauth-personal", name: "Google" }],
        },
      });
      return;
    }
    if (method === "authenticate") {
      if (!fs.existsSync(tokenPath)) {
        send({ jsonrpc: "2.0", id, error: { code: -32000, message: "Authentication required" } });
      } else {
        send({ jsonrpc: "2.0", id, result: {} });
      }
      return;
    }
    if (method === "session/new") {
      if (!fs.existsSync(tokenPath)) {
        send({ jsonrpc: "2.0", id, error: { code: -32000, message: "Authentication required" } });
        return;
      }
      send({
        jsonrpc: "2.0",
        id,
        result: {
          sessionId: "synth-session-1",
          configOptions: [
            {
              id: "model",
              name: "Model",
              category: "model",
              type: "select",
              currentValue: "gemini-4-neon",
              options: [{ value: "gemini-4-neon", name: "Gemini 4 Neon" }],
            },
          ],
        },
      });
      return;
    }
    if (method === "session/set_config_option") {
      send({ jsonrpc: "2.0", id, result: { configOptions: [] } });
      return;
    }
    if (method === "logout") {
      fs.rmSync(tokenPath, { force: true });
      send({ jsonrpc: "2.0", id, result: {} });
      return;
    }
    send({ jsonrpc: "2.0", id, result: {} });
  });
}
`;
    writeFileSync(synthBin, synthScript, { mode: 0o700 });
    chmodSync(synthBin, 0o700);

    const port = await allocateLoopbackPort();
    const bootstrapSecret = randomBytes(32).toString("base64url");
    const readinessSecret = randomBytes(32).toString("base64url");
    const { child } = spawnBundledEngine({
      nodeExecPath: process.execPath,
      engineEntryPath: PACKAGED_ENGINE_ENTRY,
      engineHome,
      userHome: fakeUserHome,
      workspaceDir: ws,
      port,
      bootstrapSecret,
      readinessSecret,
      runAsNode: false,
    });
    t.after(async () => {
      child.kill("SIGTERM");
      await new Promise((r) => setTimeout(r, 400));
      if (child.exitCode === null) child.kill("SIGKILL");
      rmSync(tmp, { recursive: true, force: true });
    });

    let token: string | null = null;
    const deadline = Date.now() + 25_000;
    while (Date.now() < deadline) {
      try {
        const exchanged = await verifyReadinessAndExchangeOnSingleConnection({
          port,
          readinessSecret,
          bootstrapSecret,
          requiredScopes: ["orchestration:read", "settings:write", "providers:manage"],
        });
        token = exchanged.accessToken;
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 250));
      }
    }
    assert.ok(token, "packaged engine failed to boot");
    const transport = new LoopbackWsEffectRpcTransport({
      endpointUrl: `ws://127.0.0.1:${port}/ws`,
      sessionToken: token,
      grantedScopes: ["orchestration:read", "settings:write", "providers:manage"],
    });
    t.after(() => transport.close());

    const stateDir = makeTempStateDir(["antigravity"]);
    t.after(() => rmSync(stateDir, { recursive: true, force: true }));
    const ownerId = randomUUID();
    const pinned = makePinned(ownerId);
    const events: LocalProviderAuthState[] = [];
    const liveHost: LocalProviderAuthHostPort = {
      stateDir,
      getStatus: () => ({ mode: "embedded", state: "running", ownerUserId: ownerId }),
      getOwnerAuthToken: () => "live-custody-boot",
      openLocalOwnerEngineTransport: async () => ({ transport, close: async () => {} }),
    };
    const manager = new DesktopLocalProviderAuthManager({
      getHost: () => liveHost,
      onAuthEvent: (ev) => events.push(ev),
    });

    const configured = await manager.configureProvider(pinned, {
      instanceId: "antigravity",
      enabled: true,
      binaryPath: synthBin,
    });
    assert.equal(configured.provider.enabled, true);
    assert.equal(configured.provider.installed, true);

    const started = await manager.startAuth(pinned, { instanceId: "antigravity" });
    assert.ok(started.auth.flowId, "auth flowId must be confirmed");

    const waitDeadline = Date.now() + 12_000;
    while (Date.now() < waitDeadline) {
      if (events.some((e) => e.phase === "waiting" && e.authorizationUrl?.startsWith("https://accounts.google.com/"))) {
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    const waiting = events.find((e) => e.phase === "waiting");
    assert.ok(waiting?.flowId, "waiting auth event must carry flowId");
    assert.equal(waiting?.interaction?.type, "credentials");
    const fieldName = waiting.interaction.fields[0]?.name ?? "code";

    await manager.respondAuth(pinned, {
      instanceId: "antigravity",
      flowId: waiting.flowId,
      interactionId: waiting.interaction.id,
      response: { type: "credentials", values: { [fieldName]: SYNTHETIC_CODE } },
    });

    const successDeadline = Date.now() + 15_000;
    while (Date.now() < successDeadline) {
      if (events.some((e) => e.phase === "succeeded" || e.phase === "failed")) {
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    const terminal = events.find((e) => e.phase === "succeeded" || e.phase === "failed");
    assert.equal(terminal?.phase, "succeeded", `expected succeeded auth, got: ${JSON.stringify(events)}`);

    // Verify credential custody on disk: profile + acp dir are 0o700 and token file is 0o600 strictly inside engineHome.
    const instanceHash = createHash("sha256").update("antigravity").digest("hex");
    const profileDir = join(engineHome, "userdata", "providers", "antigravity", instanceHash);
    const acpDir = join(profileDir, "antigravity-acp");
    const tokenPath = join(acpDir, "acp_token.json");
    assert.equal(existsSync(profileDir), true, "antigravity profile dir must exist inside engineHome/userdata");
    assert.equal(existsSync(acpDir), true, "antigravity-acp dir must exist inside profile dir");
    assert.equal(existsSync(tokenPath), true, "synthetic acp_token.json must persist inside 0700 profile dir");
    assert.equal(statSync(profileDir).mode & 0o777, 0o700, "profile dir must be 0700 owner-only");
    assert.equal(statSync(acpDir).mode & 0o777, 0o700, "antigravity-acp dir must be 0700 owner-only");
    assert.equal(statSync(tokenPath).mode & 0o777, 0o600, "credential file must be 0600 owner-only");
    assert.deepEqual(readdirSync(fakeUserHome), [], "fake user HOME must remain completely untouched");

    // Verify sanitized provider listing reflects authenticated state + catalog without exposing secrets.
    const listed = await manager.listProviders(pinned, { refresh: true, instanceId: "antigravity" });
    const ag = listed.providers.find((p) => p.instanceId === "antigravity");
    assert.ok(ag);
    assert.equal(ag.auth.status, "authenticated");
    assert.ok(ag.models.some((m) => m.slug === "gemini-4-neon"), `expected gemini-4-neon model in ${JSON.stringify(ag.models)}`);
    const serialized = JSON.stringify({ listed, events });
    assert.equal(serialized.includes(SYNTHETIC_CODE), false, "OAuth code must never appear in events or provider listing");
    assert.equal(serialized.includes(SYNTHETIC_SECRET), false, "provider secret must never appear in events or provider listing");
    const profileSettings = readFileSync(join(acpDir, "settings.json"), "utf8");
    assert.equal(profileSettings.includes(SYNTHETIC_CODE), false);
    assert.equal(profileSettings.includes(SYNTHETIC_SECRET), false);

    // Verify logout executes real ACP logout RPC and deletes the stored credential file.
    const loggedOut = await manager.logoutAuth(pinned, { instanceId: "antigravity" });
    assert.equal(existsSync(tokenPath), false, "logoutAuth must delete persisted credential file");
    assert.notEqual(loggedOut.provider?.auth.status, "authenticated", "provider must not remain authenticated after logout");
  },
);
