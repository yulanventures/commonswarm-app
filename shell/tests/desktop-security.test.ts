import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  FILE_CONTENT_WARNING,
  shellRegistryLockName,
  shellSlotLockName,
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type ExclusiveLockPort,
  type GoTrueAuthPort,
  type PinnedAccountContext,
  type ShellSessionTokens,
  type SubscriptionHandle,
  type TransportCommandRequest,
  type TransportReadRequest,
} from "../packages/contracts/src/index.ts";
import { createInProcessLockPort } from "../packages/runtime/src/index.ts";
import {
  DESKTOP_APP_ID,
  DESKTOP_APP_ORIGIN,
  DESKTOP_CLAIMED_HTTPS_CALLBACK_URL,
  DESKTOP_CUSTOM_CALLBACK_URL,
  DESKTOP_CUSTOM_SCHEME,
  DESKTOP_IPC_CHANNELS,
  DESKTOP_RELEASES_URL,
} from "../apps/desktop/src/constants.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { sanitizeIpcError, stripSecretsFromIpcResponse, type IpcFrameLike } from "../apps/desktop/src/ipc-guard.ts";
import { createDesktopPreloadApi } from "../apps/desktop/src/preload.ts";
import { DesktopIpcTransportAdapter } from "../apps/desktop/src/renderer-transport.ts";
import {
  DesktopPrefsStore,
  DesktopStorageSecurityError,
  EncryptedDesktopCredentialStore,
  type ElectronSafeStoragePort,
} from "../apps/desktop/src/safe-storage.ts";
import {
  createHardenedWebPreferences,
  handleQuarantinedDownload,
  installNavigationGuards,
  installSessionCspHeaders,
} from "../apps/desktop/src/window-security.ts";
import { checkShellTrademarkHygiene } from "../scripts/check-trademark-hygiene.mjs";

const SHELL_ROOT = resolve(import.meta.dirname, "..");

function fakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });
const API_URL = "https://api.commonswarm.com";

function createFakeSafeStorage(options: {
  available?: boolean;
  backend?: string;
} = {}): ElectronSafeStoragePort & { available: boolean; backend: string } {
  const state = {
    available: options.available ?? true,
    backend: options.backend ?? "gnome_libsecret",
    isEncryptionAvailable() {
      return state.available;
    },
    getSelectedStorageBackend() {
      return state.backend;
    },
    encryptString(plainText: string): Buffer {
      // Reversible test cipher XOR'd with 0x5a so plaintext never appears verbatim on disk.
      const bytes = Buffer.from(plainText, "utf8");
      const out = Buffer.alloc(bytes.length);
      for (let i = 0; i < bytes.length; i += 1) out[i] = bytes[i]! ^ 0x5a;
      return out;
    },
    decryptString(encrypted: Buffer): string {
      const out = Buffer.alloc(encrypted.length);
      for (let i = 0; i < encrypted.length; i += 1) out[i] = encrypted[i]! ^ 0x5a;
      return out.toString("utf8");
    },
  };
  return state;
}

function createTestGoTrue(): GoTrueAuthPort {
  let seq = 0;
  return {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const u = new URL("/auth/v1/authorize", API_URL);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("code_challenge_method", "S256");
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode({ code }) {
      seq += 1;
      const isCharlie = code.startsWith("charlie");
      const isBob = code.startsWith("bob");
      const userId = isCharlie
        ? "00000000-0000-4000-8000-000000000003"
        : isBob
          ? "00000000-0000-4000-8000-000000000002"
          : "00000000-0000-4000-8000-000000000001";
      const email = isCharlie ? "charlie@example.test" : isBob ? "bob@example.test" : "alice@example.test";
      const displayName = isCharlie ? "Charlie" : isBob ? "Bob" : "Alice";
      const tokens: ShellSessionTokens = {
        accessToken: fakeJwt({ sub: userId, session_id: `desk-sess-${seq}` }),
        refreshToken: `desk-refresh-secret-${seq}`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: userId, email, displayName },
      };
      return tokens;
    },
    async verifyUser(accessToken) {
      const payload = JSON.parse(Buffer.from(accessToken.split(".")[1]!, "base64url").toString("utf8")) as { sub: string };
      return {
        id: payload.sub,
        email: payload.sub.endsWith("3")
          ? "charlie@example.test"
          : payload.sub.endsWith("2")
            ? "bob@example.test"
            : "alice@example.test",
        displayName: payload.sub.endsWith("3") ? "Charlie" : payload.sub.endsWith("2") ? "Bob" : "Alice",
      };
    },
    async refreshSession(refreshToken) {
      return {
        accessToken: fakeJwt({ sub: "00000000-0000-4000-8000-000000000001", session_id: "desk-refreshed" }),
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: "00000000-0000-4000-8000-000000000001", email: "alice@example.test", displayName: "Alice" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
}

class SpyTransport implements EnvironmentTransportPort {
  readCalls = 0;
  commandCalls = 0;
  nextReadResult: Record<string, unknown> = { status: "ok", channels: [] };
  nextError: Error | null = null;

  getCapabilities(): EnvironmentCapabilities {
    return {
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    };
  }

  async connect(): Promise<void> {}
  onDisconnectHook: ((reason: string) => Promise<void> | void) | null = null;
  async disconnect(reason = "manual"): Promise<void> {
    if (this.onDisconnectHook) {
      await this.onDisconnectHook(reason);
    }
  }

  async read<T = Record<string, unknown>>(_pinned: PinnedAccountContext, _req: TransportReadRequest): Promise<T> {
    this.readCalls += 1;
    if (this.nextError) {
      const err = this.nextError;
      this.nextError = null;
      throw err;
    }
    return this.nextReadResult as T;
  }

  async command<T = Record<string, unknown>>(_pinned: PinnedAccountContext, _req: TransportCommandRequest): Promise<T> {
    this.commandCalls += 1;
    if (this.nextError) {
      const err = this.nextError;
      this.nextError = null;
      throw err;
    }
    return { status: "committed" } as T;
  }

  async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
    return { unsubscribe() {} };
  }
}

test("Milestone A2 security review Criterion #1: safeStorage fails closed on unavailable or Linux basic_text backends and never writes plaintext", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "commonswarm-a2-vault-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  // 1. Unavailable safeStorage fails closed before any disk write.
  assert.throws(
    () => new EncryptedDesktopCredentialStore({ safeStorage: createFakeSafeStorage({ available: false }), dataDir: dir }),
    (err: unknown) => err instanceof DesktopStorageSecurityError && err.code === "safe_storage_unavailable",
  );
  assert.equal(existsSync(join(dir, "credentials.vault.json")), false);

  // 2. Linux basic_text weak backend fails closed explicitly.
  assert.throws(
    () =>
      new EncryptedDesktopCredentialStore({
        safeStorage: createFakeSafeStorage({ available: true, backend: "basic_text" }),
        dataDir: dir,
        platform: "linux",
      }),
    (err: unknown) => err instanceof DesktopStorageSecurityError && err.code === "weak_storage_backend",
  );
  assert.throws(
    () =>
      new EncryptedDesktopCredentialStore({
        safeStorage: createFakeSafeStorage({ available: true, backend: "unknown" }),
        dataDir: dir,
        platform: "linux",
      }),
    (err: unknown) => err instanceof DesktopStorageSecurityError && err.code === "weak_storage_backend",
  );
  assert.equal(existsSync(join(dir, "credentials.vault.json")), false);

  // 3. Strong backend encrypts at rest with 0600 permissions; mid-flight degradation fails closed.
  const strong = createFakeSafeStorage({ available: true, backend: "gnome_libsecret" });
  const store = new EncryptedDesktopCredentialStore({ safeStorage: strong, dataDir: dir, platform: "linux" });
  store.setItem("slot:1", JSON.stringify({ refreshToken: "super-secret-refresh-token-value" }));
  const vaultPath = join(dir, "credentials.vault.json");
  const rawDisk = readFileSync(vaultPath, "utf8");
  assert.doesNotMatch(rawDisk, /super-secret-refresh-token-value/, "vault file must never contain plaintext tokens");
  if (process.platform !== "win32") {
    assert.equal(statSync(vaultPath).mode & 0o777, 0o600);
  }
  assert.match(store.getItem("slot:1") ?? "", /super-secret-refresh-token-value/);

  // Degrading to basic_text after startup MUST fail closed on subsequent reads & writes.
  strong.backend = "basic_text";
  assert.throws(() => store.getItem("slot:1"), /weak_storage_backend|weak desktop credential storage/);
  assert.throws(() => store.setItem("slot:2", "x"), /weak_storage_backend|weak desktop credential storage/);

  // 4. DesktopPrefsStore refuses non-allowlisted / credential keys.
  const prefs = new DesktopPrefsStore(dir);
  assert.deepEqual(prefs.write({ theme: "dark" }), { theme: "dark" });
  assert.throws(
    () => prefs.write({ refreshToken: "nope" }),
    (err: unknown) => err instanceof DesktopStorageSecurityError && err.code === "forbidden_pref_key",
  );
});

test("Milestone A2 security review Criteria #1, #2, #3: live loopback OAuth, untrusted-frame/origin IPC refusal, authoritative state fencing, and zero credentials in IPC responses/errors", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "commonswarm-a2-host-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const mainFrame: IpcFrameLike = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const subFrameSameOrigin: IpcFrameLike = { url: `${DESKTOP_APP_ORIGIN}/iframe.html` };
  const evilOriginFrame: IpcFrameLike = { url: "https://evil.example/phish.html" };

  const openedUrls: string[] = [];
  let cacheCleared = 0;
  const transport = new SpyTransport();
  const safeStorage = createFakeSafeStorage();

  const host = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage,
    dataDir: dir,
    trustedOrigins: [DESKTOP_APP_ORIGIN],
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      openedUrls.push(url);
    },
    clearCachePartition: () => {
      cacheCleared += 1;
    },
    goTrue: createTestGoTrue(),
    transport,
  });
  t.after(() => host.destroy());

  // 1. Untrusted sender/frame/origin IPC refusal (security review Criterion #2).
  for (const badEvent of [
    { senderFrame: null },
    { senderFrame: subFrameSameOrigin }, // different object reference than mainFrame!
    { senderFrame: evilOriginFrame },
    { senderFrame: { url: "file:///tmp/evil.html" } },
  ]) {
    const res = await host.handleIpc(DESKTOP_IPC_CHANNELS.AUTH_GET_STATE, badEvent);
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.match(res.error.code, /^untrusted_(sender|frame|origin)$/);
    }
  }

  // 2. Live ephemeral loopback OAuth flow (security review Criterion #3):
  const beginRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH,
    { senderFrame: mainFrame },
    { provider: "github", purpose: "signed-out" },
  );
  assert.equal(beginRes.ok, true);
  if (beginRes.ok) {
    assert.deepEqual(beginRes.data, { started: true, callbackMode: "loopback" });
  }
  assert.equal(openedUrls.length, 1);
  const authUrl = new URL(openedUrls[0]!);
  assert.equal(authUrl.origin, API_URL);
  assert.equal(authUrl.pathname, "/auth/v1/authorize");
  const loopbackCallback = authUrl.searchParams.get("redirect_to")!;
  const oauthState = authUrl.searchParams.get("state")!;
  assert.match(loopbackCallback, /^http:\/\/127\.0\.0\.1:\d+\/callback$/);

  // Wrong path on loopback server returns 404 with strict anti-framing headers.
  const wrongPath = await fetch(loopbackCallback.replace("/callback", "/other"));
  assert.equal(wrongPath.status, 404);
  assert.equal(wrongPath.headers.get("x-frame-options"), "DENY");
  assert.match(wrongPath.headers.get("content-security-policy") ?? "", /frame-ancestors 'none'/);

  // Valid single-use loopback callback completes sign-in in main process and shuts down immediately.
  const cbRes = await fetch(`${loopbackCallback}?code=alice-ok&state=${encodeURIComponent(oauthState)}`);
  assert.equal(cbRes.status, 200);
  assert.equal(cbRes.headers.get("x-frame-options"), "DENY");
  assert.match(cbRes.headers.get("content-security-policy") ?? "", /default-src 'none'.*frame-ancestors 'none'/);
  const cbHtml = await cbRes.text();
  assert.doesNotMatch(cbHtml, /alice-ok|desk-refresh|desk-sess/, "callback HTML must never echo codes or tokens");

  // Replaying the exact callback URL via native handler MUST fail closed (attempt consumed + loopback closed).
  await assert.rejects(
    () => host.handleNativeOAuthCallback(`${loopbackCallback}?code=alice-ok&state=${encodeURIComponent(oauthState)}`),
    (err: unknown) =>
      err instanceof Error &&
      "code" in err &&
      ((err as { code: string }).code === "unregistered_callback" ||
        (err as { code: string }).code === "no_outstanding_attempt"),
  );

  // 3. Renderer state snapshot contains zero tokens, and authoritative state fencing works.
  const stateRes = await host.handleIpc(DESKTOP_IPC_CHANNELS.AUTH_GET_STATE, { senderFrame: mainFrame });
  assert.equal(stateRes.ok, true);
  assert.doesNotMatch(JSON.stringify(stateRes), /desk-refresh-secret|desk-sess|accessToken|refreshToken/);
  assert.ok(stateRes.ok);
  const snap = stateRes.data as { activeAccount: { loginId: string }; viewGeneration: number; activeWorkspaceId: string | null };
  const loginId = snap.activeAccount.loginId;

  // Set active workspace via IPC with exact authoritative claim.
  const wsId = "10000000-0000-4000-8000-000000000001";
  const setWsRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE,
    { senderFrame: mainFrame },
    { context: { loginId, workspaceId: null, viewGeneration: snap.viewGeneration }, workspaceId: wsId },
  );
  assert.equal(setWsRes.ok, true);
  assert.ok(setWsRes.ok);
  const nextGen = (setWsRes.data as { viewGeneration: number }).viewGeneration;
  assert.ok(nextGen > snap.viewGeneration);

  // Stale viewGeneration / wrong workspaceId / wrong loginId MUST fail closed BEFORE reaching transport!
  const readsBefore = transport.readCalls;
  for (const staleContext of [
    { loginId, workspaceId: wsId, viewGeneration: snap.viewGeneration }, // stale viewGeneration
    { loginId, workspaceId: "10000000-0000-4000-8000-000000000099", viewGeneration: nextGen }, // wrong workspaceId
    { loginId: "wrong-login-id", workspaceId: wsId, viewGeneration: nextGen }, // wrong loginId
  ]) {
    const staleRead = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.TRANSPORT_READ,
      { senderFrame: mainFrame },
      { context: staleContext, resource: "channels", workspaceId: wsId },
    );
    assert.equal(staleRead.ok, false);
    if (!staleRead.ok) assert.equal(staleRead.error.code, "stale_context");
  }
  assert.equal(transport.readCalls, readsBefore, "stale IPC context must never reach transport");

  // 4. Credentials forbidden in IPC payloads, stripped from responses, and redacted from error messages!
  const injectedCred = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_READ,
    { senderFrame: mainFrame },
    {
      context: { loginId, workspaceId: wsId, viewGeneration: nextGen },
      resource: "channels",
      workspaceId: wsId,
      payload: { refresh_token: "injected" },
    },
  );
  assert.equal(injectedCred.ok, false);
  if (!injectedCred.ok) assert.equal(injectedCred.error.code, "forbidden_credential_field");

  // Stray token fields in transport response are stripped before reaching renderer.
  transport.nextReadResult = {
    channels: [{ id: "c1" }],
    refresh_token: "leaked-refresh-token",
    accessToken: "leaked-access-token",
    note: `Bearer ${fakeJwt({ sub: "x" })}`,
  };
  const cleanRead = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_READ,
    { senderFrame: mainFrame },
    { context: { loginId, workspaceId: wsId, viewGeneration: nextGen }, resource: "channels", workspaceId: wsId },
  );
  assert.equal(cleanRead.ok, true);
  assert.doesNotMatch(JSON.stringify(cleanRead), /leaked-refresh-token|leaked-access-token|eyJ/);

  // Transport error carrying JWT/Bearer/refresh_token is scrubbed before reaching renderer.
  const leakedJwt = fakeJwt({ sub: "secret-user" });
  transport.nextError = new Error(`upstream failed Authorization: Bearer ${leakedJwt} refresh_token=topsecret123`);
  const errRead = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_READ,
    { senderFrame: mainFrame },
    { context: { loginId, workspaceId: wsId, viewGeneration: nextGen }, resource: "channels", workspaceId: wsId },
  );
  assert.equal(errRead.ok, false);
  if (!errRead.ok) {
    assert.doesNotMatch(errRead.error.message, new RegExp(leakedJwt.replaceAll(".", "\\.")));
    assert.doesNotMatch(errRead.error.message, /topsecret123/);
  }

  // 5. Preload bridge + DesktopIpcTransportAdapter work cleanly with zero tokens in renderer.
  const preloadApi = createDesktopPreloadApi({
    invoke: (channel, payload) => host.handleIpc(channel as never, { senderFrame: mainFrame }, payload),
    on: () => {},
    removeListener: () => {},
  });
  const rendererTransport = new DesktopIpcTransportAdapter(preloadApi);
  transport.nextReadResult = { channels: [{ id: "ch-live" }] };
  const pinnedForRenderer = host.accounts.pinContext()!;
  const viaPreload = await rendererTransport.read<{ channels: { id: string }[] }>(pinnedForRenderer, {
    resource: "channels",
    workspaceId: wsId,
  });
  assert.deepEqual(viaPreload.channels, [{ id: "ch-live" }]);

  // 6. Sign-out-all wipes credentials, closes loopback, clears cache partition.
  const signOutAllRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.AUTH_SIGN_OUT_ALL,
    { senderFrame: mainFrame },
    { context: { loginId, workspaceId: wsId, viewGeneration: nextGen } },
  );
  assert.equal(signOutAllRes.ok, true);
  assert.equal(cacheCleared, 1);
  assert.equal(host.accounts.getAccounts().length, 0);

  // Verify standalone error/response scrubbers directly too.
  assert.doesNotMatch(sanitizeIpcError(new Error(`Bearer ${leakedJwt} code_verifier=abc123`)).message, /eyJ|abc123/);
  assert.deepEqual(stripSecretsFromIpcResponse({ ok: true, refreshToken: "x", nested: { access_token: "y", keep: 1 } }), {
    ok: true,
    nested: { keep: 1 },
  });
});

test("Milestone A2 claimed HTTPS / custom scheme callback priority, negative OAuth rejections, BrowserWindow hardening, and trademark hygiene", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "commonswarm-a2-cb-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const mainFrame: IpcFrameLike = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const opened: string[] = [];

  // 1. Claimed HTTPS callback is preferred over loopback when configured.
  const hostClaimed = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: createFakeSafeStorage(),
    dataDir: dir,
    claimedHttpsCallbackUrl: DESKTOP_CLAIMED_HTTPS_CALLBACK_URL,
    getMainFrame: () => mainFrame,
    openExternal: (u) => {
      opened.push(u);
    },
    goTrue: createTestGoTrue(),
    transport: new SpyTransport(),
  });
  t.after(() => hostClaimed.destroy());

  const beginClaimed = await hostClaimed.handleIpc(
    DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH,
    { senderFrame: mainFrame },
    { provider: "google", purpose: "signed-out" },
  );
  assert.equal(beginClaimed.ok, true);
  if (beginClaimed.ok) {
    assert.deepEqual(beginClaimed.data, { started: true, callbackMode: "claimed-https" });
  }
  const claimedState = new URL(opened[0]!).searchParams.get("state")!;

  // Wrong endpoint (custom scheme when attempt was bound to claimed HTTPS) MUST fail!
  await assert.rejects(
    () => hostClaimed.handleNativeOAuthCallback(`${DESKTOP_CUSTOM_CALLBACK_URL}?code=bob-1&state=${claimedState}`),
    (err: unknown) => err instanceof Error && "code" in err && (err as { code: string }).code === "callback_endpoint_mismatch",
  );

  // Bearer hash fragment MUST fail!
  await assert.rejects(
    () => hostClaimed.handleNativeOAuthCallback(`${DESKTOP_CLAIMED_HTTPS_CALLBACK_URL}#access_token=evil`),
    (err: unknown) => err instanceof Error && "code" in err && (err as { code: string }).code === "forbidden_bearer_fragment",
  );

  // Wrong state MUST fail!
  await assert.rejects(
    () => hostClaimed.handleNativeOAuthCallback(`${DESKTOP_CLAIMED_HTTPS_CALLBACK_URL}?code=bob-1&state=wrong-state`),
    (err: unknown) => err instanceof Error && "code" in err && (err as { code: string }).code === "state_mismatch",
  );

  // Exact matching claimed HTTPS callback succeeds!
  const doneClaimed = await hostClaimed.handleNativeOAuthCallback(
    `${DESKTOP_CLAIMED_HTTPS_CALLBACK_URL}?code=bob-1&state=${claimedState}`,
  );
  assert.equal(doneClaimed.account.email, "bob@example.test");

  // 2. Hardened BrowserWindow preferences, navigation & popup guards, CSP session header injection, quarantined download.
  const prefs = createHardenedWebPreferences("/app/preload.js");
  assert.equal(prefs.contextIsolation, true);
  assert.equal(prefs.nodeIntegration, false);
  assert.equal(prefs.sandbox, true);
  assert.equal(prefs.webSecurity, true);
  assert.equal(prefs.allowRunningInsecureContent, false);
  assert.equal(prefs.webviewTag, false);

  let navListener: ((ev: { preventDefault(): void }, url: string) => void) | null = null;
  let openHandler: ((details: { url: string }) => { action: "deny" }) | null = null;
  const externalClicks: string[] = [];
  installNavigationGuards(
    {
      on: (_ev, fn) => {
        navListener = fn;
      },
      setWindowOpenHandler: (fn) => {
        openHandler = fn;
      },
    },
    new Set([DESKTOP_APP_ORIGIN]),
    (u) => {
      externalClicks.push(u);
    },
  );

  let prevented = false;
  navListener!({ preventDefault: () => { prevented = true; } }, "https://evil.example/steal");
  assert.equal(prevented, true, "untrusted navigation must be prevented");

  prevented = false;
  navListener!({ preventDefault: () => { prevented = true; } }, `${DESKTOP_APP_ORIGIN}/todos`);
  assert.equal(prevented, false, "trusted app origin navigation allowed");

  assert.deepEqual(openHandler!({ url: "javascript:alert(1)" }), { action: "deny" });
  assert.deepEqual(openHandler!({ url: "file:///etc/passwd" }), { action: "deny" });
  assert.deepEqual(openHandler!({ url: "https://commonswarm.com/docs" }), { action: "deny" });
  assert.deepEqual(externalClicks, ["https://commonswarm.com/docs"]);

  let injectedHeaders: Record<string, string[]> = {};
  installSessionCspHeaders(
    {
      webRequest: {
        onHeadersReceived: (fn) => {
          fn({ url: `${DESKTOP_APP_ORIGIN}/index.html`, responseHeaders: {} }, (res) => {
            injectedHeaders = res.responseHeaders;
          });
        },
      },
    },
    hostClaimed.config,
    new Set([DESKTOP_APP_ORIGIN]),
  );
  assert.match(injectedHeaders["Content-Security-Policy"]?.[0] ?? "", /frame-ancestors 'none'/);
  assert.equal(injectedHeaders["X-Frame-Options"]?.[0], "DENY");

  // Quarantined download passes FILE_CONTENT_WARNING and cancels when dismissed.
  let canceled = false;
  let dialogMessage = "";
  const dl = await handleQuarantinedDownload(
    { getFilename: () => "../../evil.sh", setSavePath: () => {}, cancel: () => { canceled = true; } },
    async (opts) => {
      dialogMessage = opts.message;
      assert.equal(opts.defaultPath, ".._.._evil.sh");
      return { canceled: true };
    },
  );
  assert.equal(dl.saved, false);
  assert.equal(canceled, true);
  assert.equal(dialogMessage, FILE_CONTENT_WARNING);

  // 3. Packaging manifest + trademark hygiene
  const builderCfg = JSON.parse(readFileSync(join(SHELL_ROOT, "apps/desktop/electron-builder.json"), "utf8")) as Record<string, unknown>;
  assert.equal(builderCfg.appId, DESKTOP_APP_ID);
  assert.deepEqual((builderCfg.protocols as Array<{ schemes: string[] }>)[0]!.schemes, [DESKTOP_CUSTOM_SCHEME]);
  assert.equal((builderCfg.publish as Array<{ url: string }>)[0]!.url, DESKTOP_RELEASES_URL);

  const hygiene = checkShellTrademarkHygiene(SHELL_ROOT);
  assert.equal(hygiene.ok, true, `Hygiene violations: ${JSON.stringify(hygiene.violations)}`);
});

test("Milestone A2 interleaving regression: concurrent OAuth promotion or context change during disconnect teardown or storage-lock waits fences WORKSPACE_SET_ACTIVE, AUTH_SWITCH_ACCOUNT, and AUTH_SIGN_OUT", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "commonswarm-a2-race-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const mainFrame: IpcFrameLike = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const opened: string[] = [];
  let cacheCleared = 0;
  const transport = new SpyTransport();
  const baseLocks = createInProcessLockPort();
  let onLockWaitHook: ((name: string) => Promise<void> | void) | null = null;
  const instrumentedLocks: ExclusiveLockPort = {
    async request<T>(name: string, fn: () => Promise<T>): Promise<T> {
      if (onLockWaitHook) {
        await onLockWaitHook(name);
      }
      return baseLocks.request(name, fn);
    },
  };

  const host = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: createFakeSafeStorage(),
    dataDir: dir,
    claimedHttpsCallbackUrl: DESKTOP_CLAIMED_HTTPS_CALLBACK_URL,
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      opened.push(url);
    },
    clearCachePartition: () => {
      cacheCleared += 1;
    },
    goTrue: createTestGoTrue(),
    transport,
    locks: instrumentedLocks,
  });
  t.after(() => host.destroy());

  async function beginAndGetState(purpose: "signed-out" | "add-account"): Promise<string> {
    const res = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH,
      { senderFrame: mainFrame },
      { provider: "github", purpose },
    );
    assert.equal(res.ok, true);
    return new URL(opened[opened.length - 1]!).searchParams.get("state")!;
  }

  // Sign in Alice first.
  const aliceState = await beginAndGetState("signed-out");
  const { account: alice } = await host.handleNativeOAuthCallback(
    `${DESKTOP_CLAIMED_HTTPS_CALLBACK_URL}?code=alice-1&state=${aliceState}`,
  );
  const aliceSnap = host.getAuthStateSnapshot();
  assert.equal(aliceSnap.activeAccount?.loginId, alice.loginId);
  assert.equal(aliceSnap.activeWorkspaceId, null);

  // 1. WORKSPACE_SET_ACTIVE races with OAuth promotion of Bob during disconnect teardown.
  const bobState = await beginAndGetState("add-account");
  let enteredWsDisconnect!: () => void;
  const wsDisconnectEntered = new Promise<void>((resolve) => {
    enteredWsDisconnect = resolve;
  });
  let releaseWsDisconnect!: () => void;
  const wsDisconnectGate = new Promise<void>((resolve) => {
    releaseWsDisconnect = resolve;
  });
  transport.onDisconnectHook = async (reason) => {
    if (reason === "workspace_switch") {
      enteredWsDisconnect();
      await wsDisconnectGate;
    }
  };

  const wsPromise = host.handleIpc(
    DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE,
    { senderFrame: mainFrame },
    {
      context: {
        loginId: alice.loginId,
        workspaceId: null,
        viewGeneration: aliceSnap.viewGeneration,
      },
      workspaceId: "10000000-0000-4000-8000-0000000000aa",
    },
  );
  await wsDisconnectEntered;

  // Promote Bob while WORKSPACE_SET_ACTIVE is awaiting connection.disconnect("workspace_switch").
  const { account: bob } = await host.handleNativeOAuthCallback(
    `${DESKTOP_CLAIMED_HTTPS_CALLBACK_URL}?code=bob-2&state=${bobState}`,
  );
  assert.equal(host.accounts.getActiveAccount()?.loginId, bob.loginId);
  assert.equal(host.accounts.getActiveWorkspaceId(), null);

  releaseWsDisconnect();
  transport.onDisconnectHook = null;

  const wsRes = await wsPromise;
  assert.equal(wsRes.ok, false, "WORKSPACE_SET_ACTIVE must fail closed after concurrent OAuth promotion");
  if (!wsRes.ok) {
    assert.equal(wsRes.error.code, "stale_context");
  }
  assert.equal(host.accounts.getActiveAccount()?.loginId, bob.loginId);
  assert.equal(
    host.accounts.getActiveWorkspaceId(),
    null,
    "Alice's workspace ID must NEVER carry into Bob's newly promoted view",
  );

  // 2. AUTH_SWITCH_ACCOUNT races with OAuth promotion of Charlie during disconnect teardown.
  const bobSnap = host.getAuthStateSnapshot();
  const charlieState = await beginAndGetState("add-account");
  let enteredSwitchDisconnect!: () => void;
  const switchDisconnectEntered = new Promise<void>((resolve) => {
    enteredSwitchDisconnect = resolve;
  });
  let releaseSwitchDisconnect!: () => void;
  const switchDisconnectGate = new Promise<void>((resolve) => {
    releaseSwitchDisconnect = resolve;
  });
  transport.onDisconnectHook = async (reason) => {
    if (reason === "account_switch") {
      enteredSwitchDisconnect();
      await switchDisconnectGate;
    }
  };

  const switchPromise = host.handleIpc(
    DESKTOP_IPC_CHANNELS.AUTH_SWITCH_ACCOUNT,
    { senderFrame: mainFrame },
    {
      context: {
        loginId: bob.loginId,
        workspaceId: null,
        viewGeneration: bobSnap.viewGeneration,
      },
      targetLoginId: alice.loginId,
    },
  );
  await switchDisconnectEntered;

  const { account: charlie } = await host.handleNativeOAuthCallback(
    `${DESKTOP_CLAIMED_HTTPS_CALLBACK_URL}?code=charlie-3&state=${charlieState}`,
  );
  assert.equal(host.accounts.getActiveAccount()?.loginId, charlie.loginId);

  releaseSwitchDisconnect();
  transport.onDisconnectHook = null;

  const switchRes = await switchPromise;
  assert.equal(switchRes.ok, false, "AUTH_SWITCH_ACCOUNT must fail closed after concurrent OAuth promotion");
  if (!switchRes.ok) {
    assert.equal(switchRes.error.code, "stale_context");
  }
  assert.equal(host.accounts.getActiveAccount()?.loginId, charlie.loginId);

  // 3. AUTH_SIGN_OUT races with account switch during disconnect teardown.
  const charlieSnap = host.getAuthStateSnapshot();
  let enteredSignOutDisconnect!: () => void;
  const signOutDisconnectEntered = new Promise<void>((resolve) => {
    enteredSignOutDisconnect = resolve;
  });
  let releaseSignOutDisconnect!: () => void;
  const signOutDisconnectGate = new Promise<void>((resolve) => {
    releaseSignOutDisconnect = resolve;
  });
  transport.onDisconnectHook = async (reason) => {
    if (reason === "sign_out") {
      enteredSignOutDisconnect();
      await signOutDisconnectGate;
    }
  };

  const signOutPromise = host.handleIpc(
    DESKTOP_IPC_CHANNELS.AUTH_SIGN_OUT,
    { senderFrame: mainFrame },
    {
      context: {
        loginId: charlie.loginId,
        workspaceId: null,
        viewGeneration: charlieSnap.viewGeneration,
      },
      targetLoginId: charlie.loginId,
    },
  );
  await signOutDisconnectEntered;

  // Switch active account to Alice during sign-out teardown.
  await host.accounts.switchAccount(alice.loginId);
  assert.equal(host.accounts.getActiveAccount()?.loginId, alice.loginId);

  releaseSignOutDisconnect();
  transport.onDisconnectHook = null;

  const signOutRes = await signOutPromise;
  assert.equal(signOutRes.ok, false, "AUTH_SIGN_OUT must fail closed after context change during teardown");
  if (!signOutRes.ok) {
    assert.equal(signOutRes.error.code, "stale_context");
  }
  assert.equal(cacheCleared, 0, "failed stale sign-out must not clear cache partition");
  assert.equal(host.accounts.getAccounts().length, 3, "stale sign-out must not remove Charlie's account");
  assert.equal(host.accounts.getActiveAccount()?.loginId, alice.loginId);

  // 4. Storage-lock-wait interleaving: AUTH_SWITCH_ACCOUNT waiting on registry lock AND
  //    AUTH_SIGN_OUT waiting on slot lock MUST revalidate after lock acquisition before mutating.
  const aliceSnap2 = host.getAuthStateSnapshot();
  let enteredRegistryLock!: () => void;
  const registryLockEntered = new Promise<void>((resolve) => {
    enteredRegistryLock = resolve;
  });
  let releaseRegistryLock!: () => void;
  const registryLockGate = new Promise<void>((resolve) => {
    releaseRegistryLock = resolve;
  });
  const expectedRegistryLock = shellRegistryLockName(host.accounts.originHash);
  let interceptedRegistryOnce = false;
  onLockWaitHook = async (name) => {
    if (!interceptedRegistryOnce && name === expectedRegistryLock) {
      interceptedRegistryOnce = true;
      enteredRegistryLock();
      await registryLockGate;
    }
  };

  const lockRaceSwitch = host.handleIpc(
    DESKTOP_IPC_CHANNELS.AUTH_SWITCH_ACCOUNT,
    { senderFrame: mainFrame },
    {
      context: {
        loginId: alice.loginId,
        workspaceId: null,
        viewGeneration: aliceSnap2.viewGeneration,
      },
      targetLoginId: bob.loginId,
    },
  );
  await registryLockEntered;
  onLockWaitHook = null;

  // Concurrent switch to Charlie completes while lockRaceSwitch was waiting for the registry lock.
  await host.accounts.switchAccount(charlie.loginId);
  releaseRegistryLock();

  const lockRaceSwitchRes = await lockRaceSwitch;
  assert.equal(lockRaceSwitchRes.ok, false, "AUTH_SWITCH_ACCOUNT must revalidate after registry lock wait");
  if (!lockRaceSwitchRes.ok) {
    assert.equal(lockRaceSwitchRes.error.code, "stale_context");
  }
  assert.equal(host.accounts.getActiveAccount()?.loginId, charlie.loginId);

  // Now test AUTH_SIGN_OUT revalidation after awaiting the slot lock (without mutating ownership!).
  const charlieSnap2 = host.getAuthStateSnapshot();
  let enteredSlotLock!: () => void;
  const slotLockEntered = new Promise<void>((resolve) => {
    enteredSlotLock = resolve;
  });
  let releaseSlotLock!: () => void;
  const slotLockGate = new Promise<void>((resolve) => {
    releaseSlotLock = resolve;
  });
  const expectedCharlieSlotLock = shellSlotLockName(host.accounts.originHash, charlie.loginId);
  let interceptedSlotOnce = false;
  onLockWaitHook = async (name) => {
    if (!interceptedSlotOnce && name === expectedCharlieSlotLock) {
      interceptedSlotOnce = true;
      enteredSlotLock();
      await slotLockGate;
    }
  };

  const lockRaceSignOut = host.handleIpc(
    DESKTOP_IPC_CHANNELS.AUTH_SIGN_OUT,
    { senderFrame: mainFrame },
    {
      context: {
        loginId: charlie.loginId,
        workspaceId: null,
        viewGeneration: charlieSnap2.viewGeneration,
      },
      targetLoginId: charlie.loginId,
    },
  );
  await slotLockEntered;
  onLockWaitHook = null;

  // Mutate active viewGeneration while AUTH_SIGN_OUT is paused awaiting the slot lock.
  host.accounts.setActiveWorkspace("10000000-0000-4000-8000-0000000000cc");
  releaseSlotLock();

  const lockRaceSignOutRes = await lockRaceSignOut;
  assert.equal(lockRaceSignOutRes.ok, false, "AUTH_SIGN_OUT must revalidate after slot lock wait before mutating storage");
  if (!lockRaceSignOutRes.ok) {
    assert.equal(lockRaceSignOutRes.error.code, "stale_context");
  }
  assert.equal(cacheCleared, 0);
  assert.equal(host.accounts.getAccounts().length, 3, "ownership table must remain intact after stale slot-lock refusal");
  assert.equal(host.accounts.getActiveAccount()?.loginId, charlie.loginId);
  assert.equal(host.accounts.getActiveWorkspaceId(), "10000000-0000-4000-8000-0000000000cc");
});
