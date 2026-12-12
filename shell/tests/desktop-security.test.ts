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
import { verifyOwnerCommandSignature } from "../../src/host/broker/crypto.ts";
import { createDefaultHostPolicy } from "../../src/host/broker/policy.ts";
import type { BrokerOwnerStatusResult } from "../../src/host/cli/owner-ipc.ts";
import { InstallationControlKeys } from "../apps/desktop/src/installation-control-key.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { sanitizeIpcError, stripSecretsFromIpcResponse, type IpcFrameLike } from "../apps/desktop/src/ipc-guard.ts";
import { createDesktopPreloadApi } from "../apps/desktop/src/preload.ts";
import { DesktopIpcTransportAdapter } from "../apps/desktop/src/renderer-transport.ts";
import {
  DesktopPrefsStore,
  DesktopStorageSecurityError,
  EncryptedDesktopCredentialStore,
  type ElectronSafeStoragePort,
} from "../apps/desktop/src/credential-vault.ts";
import {
  createHardenedWebPreferences,
  deriveHttpAppPathPrefix,
  handleQuarantinedDownload,
  installNavigationGuards,
  installSessionCspHeaders,
  isAllowedExternalUrl,
  isAllowedInAppNavigation,
} from "../apps/desktop/src/window-security.ts";
import { evaluateDesktopBeforeRequest } from "../apps/desktop/src/electron-entry.ts";
import { handleExternalLinkClick } from "../apps/web/src/shell/external-link.ts";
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

test("installation key signs only for the approved local identity and survives a vault reopen", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "cs-install-key-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const safeStorage = createFakeSafeStorage();
  const reopen = (origin = API_URL) => new InstallationControlKeys(new EncryptedDesktopCredentialStore({
    safeStorage, dataDir: dir, fileName: "installation-control.vault.json",
  }), origin);
  const main = reopen();
  const pinned = { userId: "owner", loginId: "login", workspaceId: "workspace", viewGeneration: 1, isCurrent: () => true };
  const key = main.getOrCreate(pinned.userId);
  assert.ok(!("privateKeyJwk" in key));
  const trusted = { key_id: key.keyId, algorithm: key.algorithm, public_key: key.publicKeyP256,
    fingerprint_sha256: key.fingerprintSha256, label: "Desktop", approved_at: key.createdAt };
  const status: BrokerOwnerStatusResult = {
    device_id: "host", device_generation: 1, owner_user_id: pinned.userId, identity_pubkey_ed25519: "host-identity",
    identity_sas: "host-sas", bindings: [], policy: createDefaultHostPolicy(), trusted_control_keys: [trusted],
  };
  const command = { command_kind: "thread.launch", command_id: "launch", key_id: key.keyId, device_id: "host",
    device_generation: 1, binding_id: "-", binding_epoch: 0, canonical_payload_utf8: "{}", client_seq: 999 };
  assert.throws(() => main.signForLocalDispatch(pinned, status, command, "-", 0));
  main.rememberPairing(pinned.userId, key.keyId, { deviceId: "host", deviceGeneration: 1, identityPubEd25519: "host-identity" });
  const signed = main.signForLocalDispatch(pinned, status, command, "-", 0);
  assert.equal(signed.client_seq, 1);
  assert.ok(verifyOwnerCommandSignature(signed, { algorithm: key.algorithm, publicKey: key.publicKeyP256 }).ok);
  const cold = reopen();
  assert.deepEqual(cold.approvedMetadata(pinned.userId, status), key);
  assert.equal(cold.signForLocalDispatch(pinned, status, command, "-", 0).client_seq, 2);
  assert.equal(reopen("https://other.test").approvedMetadata(pinned.userId, status), null);
  for (const changed of [
    { owner_user_id: "other" }, { device_generation: 2 }, { identity_pubkey_ed25519: "other" },
    { trusted_control_keys: [{ ...trusted, public_key: "other" }] },
    { trusted_control_keys: [{ ...trusted, revoked_at: key.createdAt }] },
  ]) {
    assert.throws(() => cold.signForLocalDispatch(pinned, { ...status, ...changed }, command, "-", 0));
  }
  for (const changed of [{ key_id: "foreign" }, { signature: "supplied" }, { binding_epoch: 1 },
    { command_kind: "binding.bind", canonical_payload_utf8: '{"workspace_id":"other"}' }]) {
    assert.throws(() => cold.signForLocalDispatch(pinned, status, { ...command, ...changed }, "-", 0));
  }
  assert.throws(() => cold.signForLocalDispatch({ ...pinned, isCurrent: () => false }, status, command, "-", 0));
  cold.forgetRevokedKey(pinned.userId, key.keyId);
  assert.throws(() => main.signForLocalDispatch(pinned, status, command, "-", 0));
  assert.notEqual(main.getOrCreate(pinned.userId).keyId, key.keyId);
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
  );

  let prevented = false;
  navListener!({ preventDefault: () => { prevented = true; } }, "https://evil.example/steal");
  assert.equal(prevented, true, "untrusted navigation must be prevented");

  for (const unsafeNav of [
    "javascript:alert(1)",
    "file:///etc/passwd",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "http://evil.example/insecure",
    "https://user:pass@evil.example/phish",
  ]) {
    prevented = false;
    navListener!({ preventDefault: () => { prevented = true; } }, unsafeNav);
    assert.equal(prevented, true, `unsafe navigation ${unsafeNav} must be prevented`);
  }

  prevented = false;
  navListener!({ preventDefault: () => { prevented = true; } }, `${DESKTOP_APP_ORIGIN}/todos`);
  assert.equal(prevented, false, "trusted app origin navigation allowed");

  assert.deepEqual(openHandler!({ url: "javascript:alert(1)" }), { action: "deny" });
  assert.deepEqual(openHandler!({ url: "file:///etc/passwd" }), { action: "deny" });
  assert.deepEqual(openHandler!({ url: "data:text/html,hi" }), { action: "deny" });
  assert.deepEqual(openHandler!({ url: "vbscript:msgbox(1)" }), { action: "deny" });
  assert.deepEqual(openHandler!({ url: "https://user:pass@commonswarm.com/docs" }), { action: "deny" });
  assert.deepEqual(openHandler!({ url: "https://commonswarm.com/docs" }), { action: "deny" });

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

  const saveDialogCalls: Array<Record<string, unknown>> = [];
  const downloadItem = {
    getFilename: () => "report.pdf",
    getURLChain: () => [],
    setSaveDialogOptions: (options: Record<string, unknown>) => saveDialogCalls.push(options),
  };
  handleQuarantinedDownload(downloadItem, "/Downloads", "../path/report.pdf");
  assert.deepEqual(saveDialogCalls, [{
    title: "Save downloaded file",
    message: FILE_CONTENT_WARNING,
    defaultPath: "/Downloads/report.pdf",
  }]);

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

test("Desktop navigation security: programmatic popups/navigations produce zero external launches while genuine link clicks open once", async (t) => {
  // 1. deriveHttpAppPathPrefix restricts http(s) origins to their app subpath and fails closed to /app
  assert.equal(deriveHttpAppPathPrefix("app://commonswarm/index.html"), "/app");
  assert.equal(deriveHttpAppPathPrefix("https://commonswarm.com/app"), "/app");
  assert.equal(deriveHttpAppPathPrefix("https://commonswarm.com/app/"), "/app");
  assert.equal(deriveHttpAppPathPrefix("https://commonswarm.com/app/index.html"), "/app");
  assert.equal(deriveHttpAppPathPrefix("https://commonswarm.com/next/index.html"), "/next");
  assert.equal(deriveHttpAppPathPrefix("https://commonswarm.com/"), "/app");
  assert.equal(deriveHttpAppPathPrefix("https://commonswarm.com/index.html"), "/app");

  // 2. app://commonswarm/* stays in-app; https://commonswarm.com allows ONLY /app and /app/...
  const appSchemeOrigins = new Set([DESKTOP_APP_ORIGIN]);
  assert.equal(isAllowedInAppNavigation(`${DESKTOP_APP_ORIGIN}/index.html`, appSchemeOrigins), true);
  assert.equal(isAllowedInAppNavigation(`${DESKTOP_APP_ORIGIN}/channels/general`, appSchemeOrigins), true);
  assert.equal(isAllowedInAppNavigation("app://evil.example/index.html", appSchemeOrigins), false);
  assert.equal(isAllowedInAppNavigation("https://commonswarm.com/app", appSchemeOrigins), false);

  const httpsOrigins = new Set(["https://commonswarm.com"]);
  for (const allowed of [
    "https://commonswarm.com/app",
    "https://commonswarm.com/app/",
    "https://commonswarm.com/app/index.html",
    "https://commonswarm.com/app/todos?w=1",
  ]) {
    assert.equal(isAllowedInAppNavigation(allowed, httpsOrigins), true, `expected ${allowed} to stay in-app`);
  }
  for (const disallowed of [
    "https://commonswarm.com",
    "https://commonswarm.com/",
    "https://commonswarm.com/download",
    "https://commonswarm.com/docs",
    "https://commonswarm.com/support",
    "https://commonswarm.com/pricing",
    "https://commonswarm.com/start-agent.md",
    "https://commonswarm.com/apple",
    "https://commonswarm.com/app/../download",
    "https://commonswarm.com/app/%2e%2e/download",
    "https://commonswarm.com/app/%2fdownload",
    "https://user:pass@commonswarm.com/app",
    "https://example.com/app",
    "javascript:alert(1)",
    "file:///etc/passwd",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
  ]) {
    assert.equal(isAllowedInAppNavigation(disallowed, httpsOrigins), false, `expected ${disallowed} to be disallowed in-app`);
    // Even if someone tries to pass "/" as appPathPrefix, it must fail closed to "/app"
    assert.equal(isAllowedInAppNavigation(disallowed, httpsOrigins, { appPathPrefix: "/" }), false, `root prefix must fail closed for ${disallowed}`);
  }

  // 3. isAllowedExternalUrl fails closed on non-https and credentials
  assert.equal(isAllowedExternalUrl("https://commonswarm.com/download"), true);
  assert.equal(isAllowedExternalUrl("https://example.com/path"), true);
  for (const bad of [
    "http://example.com",
    "javascript:alert(1)",
    "file:///etc/passwd",
    "data:text/html,hi",
    "vbscript:msgbox(1)",
    "https://user:pass@example.com",
    "https://user@example.com",
    "not-a-url",
  ]) {
    assert.equal(isAllowedExternalUrl(bad), false, `expected isAllowedExternalUrl to reject ${bad}`);
  }

  // 4. End-to-end Desktop window guard + guarded click IPC regression:
  //    - Programmatic will-navigate and programmatic window.open() popups produce ZERO external launches.
  //    - Synthetic untrusted clicks (isTrusted: false) produce ZERO external launches.
  //    - Genuine user clicks (isTrusted: true) route through handleExternalLinkClick -> preload openExternal -> DesktopHost IPC and launch strictly ONCE.
  const dir = mkdtempSync(join(tmpdir(), "commonswarm-nav-guard-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const mainFrame: IpcFrameLike = { url: "https://commonswarm.com/app/index.html" };
  const openedExternally: string[] = [];
  const host = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: createFakeSafeStorage(),
    dataDir: dir,
    trustedOrigins: ["https://commonswarm.com"],
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      openedExternally.push(url);
    },
    goTrue: createTestGoTrue(),
    transport: new SpyTransport(),
  });
  t.after(() => host.destroy());

  const preloadApi = createDesktopPreloadApi({
    invoke: (channel, payload) => host.handleIpc(channel as typeof DESKTOP_IPC_CHANNELS.SHELL_OPEN_EXTERNAL, { senderFrame: mainFrame }, payload),
    on: () => {},
    removeListener: () => {},
  });
  const rendererWindow = {
    location: { href: "https://commonswarm.com/app/index.html" },
    commonswarmDesktop: preloadApi,
  };

  let navListener: ((ev: { preventDefault(): void }, url: string) => void) | null = null;
  let openHandler: ((details: { url: string }) => { action: "deny" }) | null = null;
  installNavigationGuards(
    {
      on: (_ev, fn) => {
        navListener = fn;
      },
      setWindowOpenHandler: (fn) => {
        openHandler = fn;
      },
    },
    httpsOrigins,
    { appPathPrefix: "/app" },
  );

  // In-app /app navigation stays inside window and does not open externally
  let prevented = false;
  navListener!({ preventDefault: () => { prevented = true; } }, "https://commonswarm.com/app/channels");
  assert.equal(prevented, false);
  assert.deepEqual(openedExternally, []);

  // In-app /app window-open is denied and does not open externally
  assert.deepEqual(openHandler!({ url: "https://commonswarm.com/app" }), { action: "deny" });
  assert.deepEqual(openedExternally, []);

  for (const url of [
    "https://commonswarm.com/",
    "https://commonswarm.com/download",
    "https://commonswarm.com/docs",
    "https://commonswarm.com/support",
    "https://commonswarm.com/start-agent.md",
    "https://example.com/article",
  ]) {
    // Programmatic navigation: prevented in-window, zero external launches
    prevented = false;
    openedExternally.length = 0;
    navListener!({ preventDefault: () => { prevented = true; } }, url);
    assert.equal(prevented, true, `will-navigate must prevent ${url}`);
    assert.deepEqual(openedExternally, [], `will-navigate must produce zero external launches for ${url}`);

    // Programmatic window.open() popup: denied, zero external launches
    openedExternally.length = 0;
    assert.deepEqual(openHandler!({ url }), { action: "deny" }, `setWindowOpenHandler must deny ${url}`);
    assert.deepEqual(openedExternally, [], `programmatic popup must produce zero external launches for ${url}`);

    // Synthetic untrusted DOM click: ignored, zero external launches
    prevented = false;
    openedExternally.length = 0;
    const syntheticHandled = handleExternalLinkClick(
      { button: 0, isTrusted: false, preventDefault: () => { prevented = true; } },
      url,
      { win: rendererWindow },
    );
    await Promise.resolve();
    assert.equal(syntheticHandled, false, `untrusted synthetic click must not launch ${url}`);
    assert.equal(prevented, false);
    assert.deepEqual(openedExternally, []);

    // Genuine user click (isTrusted: true): prevented in-window and opened externally strictly ONCE
    prevented = false;
    openedExternally.length = 0;
    const genuineHandled = handleExternalLinkClick(
      { button: 0, isTrusted: true, preventDefault: () => { prevented = true; } },
      url,
      { win: rendererWindow },
    );
    await new Promise((r) => setImmediate(r));
    assert.equal(genuineHandled, true, `genuine click must handle ${url}`);
    assert.equal(prevented, true, `genuine click must call preventDefault for ${url}`);
    assert.deepEqual(openedExternally, [url], `genuine click must launch ${url} strictly once`);
  }

  // Subframe or untrusted origin attempting SHELL_OPEN_EXTERNAL IPC directly is rejected with zero launches
  openedExternally.length = 0;
  const subframeRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.SHELL_OPEN_EXTERNAL,
    { senderFrame: { url: "https://commonswarm.com/app/index.html" } },
    { url: "https://example.com/article" },
  );
  assert.equal(subframeRes.ok, false);
  assert.deepEqual(openedExternally, []);
});

test("Desktop AUTH_COMPLETE_MANUAL_CALLBACK enforces sender trust, strict URL schema, PKCE/state binding, single-use, and zero secret leaks", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-desktop-manual-oauth-"));
  const opened: string[] = [];
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const safe = createFakeSafeStorage();
  const host = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: safe,
    dataDir,
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      opened.push(url);
    },
    goTrue: createTestGoTrue(),
  });

  try {
    await host.initialize();
    const beginRes = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH,
      { senderFrame: mainFrame },
      { provider: "google", purpose: "signed-out" },
    );
    assert.equal(beginRes.ok, true);
    if (beginRes.ok) {
      assert.equal((beginRes.data as { callbackMode: string }).callbackMode, "loopback");
    }
    assert.equal(opened.length, 1);

    const authUrl = new URL(opened[0]!);
    const redirectTo = new URL(authUrl.searchParams.get("redirect_to")!);
    const state = authUrl.searchParams.get("state")!;
    assert.equal(redirectTo.hostname, "127.0.0.1");
    assert.equal(redirectTo.pathname, "/callback");

    // 1. Untrusted sender is rejected.
    const badSender = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_COMPLETE_MANUAL_CALLBACK,
      { senderFrame: { url: "https://evil.example/" } },
      { callbackUrl: `${redirectTo.origin}${redirectTo.pathname}?code=alice-1&state=${state}` },
    );
    assert.equal(badSender.ok, false);

    // 2. Extra payload properties, forbidden schemes, credentials in URL, and oversized URLs are rejected.
    for (const badPayload of [
      { callbackUrl: `${redirectTo.origin}${redirectTo.pathname}?code=alice-1&state=${state}`, extra: 1 },
      { callbackUrl: "javascript:alert(1)" },
      { callbackUrl: "file:///etc/passwd" },
      { callbackUrl: `http://user:pass@127.0.0.1:${redirectTo.port}/callback?code=alice-1&state=${state}` },
      { callbackUrl: "not-a-url" },
      { callbackUrl: `http://127.0.0.1:${redirectTo.port}/callback?code=${"a".repeat(5000)}&state=${state}` },
    ]) {
      const badRes = await host.handleIpc(
        DESKTOP_IPC_CHANNELS.AUTH_COMPLETE_MANUAL_CALLBACK,
        { senderFrame: mainFrame },
        badPayload,
      );
      assert.equal(badRes.ok, false, `must reject payload ${JSON.stringify(badPayload).slice(0, 80)}`);
    }

    // 3. Wrong state and bearer hash fragment are rejected without consuming valid state.
    const wrongState = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_COMPLETE_MANUAL_CALLBACK,
      { senderFrame: mainFrame },
      { callbackUrl: `${redirectTo.origin}${redirectTo.pathname}?code=alice-1&state=wrong-state` },
    );
    assert.equal(wrongState.ok, false);

    const bearerFragment = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_COMPLETE_MANUAL_CALLBACK,
      { senderFrame: mainFrame },
      { callbackUrl: `${redirectTo.origin}${redirectTo.pathname}#access_token=evil&state=${state}` },
    );
    assert.equal(bearerFragment.ok, false);

    // 4. Valid manual callback completes sign-in, closes loopback server, and leaks zero tokens.
    const validCallback = `${redirectTo.origin}${redirectTo.pathname}?code=alice-1&state=${state}`;
    const okRes = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_COMPLETE_MANUAL_CALLBACK,
      { senderFrame: mainFrame },
      { callbackUrl: validCallback },
    );
    assert.equal(okRes.ok, true);
    const serialized = JSON.stringify(okRes);
    assert.equal(serialized.includes("desk-refresh-secret"), false, "IPC response must never leak refresh token");
    assert.equal(serialized.includes("access_token"), false, "IPC response must never leak access token");
    assert.equal(host.accounts.getActiveAccount()?.email, "alice@example.test");

    // 5. Replaying the exact same callback URL fails closed (single-use attempt consumed).
    const replayRes = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_COMPLETE_MANUAL_CALLBACK,
      { senderFrame: mainFrame },
      { callbackUrl: validCallback },
    );
    assert.equal(replayRes.ok, false);
  } finally {
    await host.destroy();
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("Desktop rejected unconsumed manual callback preserves live loopback listener, and delayed manual exchange never closes a replacement listener", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-desktop-manual-preserve-"));
  const opened: string[] = [];
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const safe = createFakeSafeStorage();
  const baseGoTrue = createTestGoTrue();

  let releasePausedExchange: (() => void) | null = null;
  let pausedExchangeEntered: (() => void) | null = null;
  const pausedExchangePromise = new Promise<void>((resolve) => {
    pausedExchangeEntered = resolve;
  });

  const host = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: safe,
    dataDir,
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      opened.push(url);
    },
    goTrue: {
      ...baseGoTrue,
      async exchangePkceCode(input) {
        if (input.code === "slow-alice") {
          pausedExchangeEntered?.();
          await new Promise<void>((resolve) => {
            releasePausedExchange = resolve;
          });
        }
        return baseGoTrue.exchangePkceCode(input);
      },
    },
  });

  try {
    await host.initialize();

    // 1. Start attempt #1 (loopback). Reject wrong-state and wrong-endpoint manual pastes,
    //    then prove the original loopback listener is STILL LIVE and completes attempt #1 via HTTP.
    const begin1 = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH,
      { senderFrame: mainFrame },
      { provider: "google", purpose: "signed-out" },
    );
    assert.equal(begin1.ok, true);
    const authUrl1 = new URL(opened[0]!);
    const redirect1 = new URL(authUrl1.searchParams.get("redirect_to")!);
    const state1 = authUrl1.searchParams.get("state")!;

    const badStatePaste = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_COMPLETE_MANUAL_CALLBACK,
      { senderFrame: mainFrame },
      { callbackUrl: `${redirect1.origin}${redirect1.pathname}?code=alice-1&state=typo-state` },
    );
    assert.equal(badStatePaste.ok, false);

    const badPortPaste = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_COMPLETE_MANUAL_CALLBACK,
      { senderFrame: mainFrame },
      { callbackUrl: `http://127.0.0.1:1/callback?code=alice-1&state=${state1}` },
    );
    assert.equal(badPortPaste.ok, false);

    // Real browser redirect hits the still-live loopback listener and succeeds.
    const loopbackResp1 = await fetch(`${redirect1.origin}${redirect1.pathname}?code=alice-1&state=${state1}`);
    assert.equal(loopbackResp1.status, 200);
    assert.equal(host.accounts.getActiveAccount()?.email, "alice@example.test");

    // 2. Start attempt #2 (add-account loopback) and begin a slow manual exchange on it.
    //    While that exchange is in flight, start attempt #3 (replacement loopback listener).
    //    When attempt #2's delayed exchange finishes, attempt #3's replacement listener must stay live!
    const begin2 = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH,
      { senderFrame: mainFrame },
      { provider: "github", purpose: "add-account" },
    );
    assert.equal(begin2.ok, true);
    const authUrl2 = new URL(opened[1]!);
    const redirect2 = new URL(authUrl2.searchParams.get("redirect_to")!);
    const state2 = authUrl2.searchParams.get("state")!;

    const slowManual = host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_COMPLETE_MANUAL_CALLBACK,
      { senderFrame: mainFrame },
      { callbackUrl: `${redirect2.origin}${redirect2.pathname}?code=slow-alice&state=${state2}` },
    );
    await pausedExchangePromise;

    // User starts replacement attempt #3 while slow manual #2 is still exchanging.
    const begin3 = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH,
      { senderFrame: mainFrame },
      { provider: "google", purpose: "add-account" },
    );
    assert.equal(begin3.ok, true);
    const authUrl3 = new URL(opened[2]!);
    const redirect3 = new URL(authUrl3.searchParams.get("redirect_to")!);
    const state3 = authUrl3.searchParams.get("state")!;
    assert.notEqual(redirect3.port, redirect2.port);

    // Finish delayed manual exchange #2 (stale generation -> rejected/cleaned up without closing #3).
    releasePausedExchange?.();
    await slowManual;

    // Replacement listener #3 MUST still be alive and accept Bob's browser redirect!
    const loopbackResp3 = await fetch(`${redirect3.origin}${redirect3.pathname}?code=bob-3&state=${state3}`);
    assert.equal(loopbackResp3.status, 200);
    assert.equal(host.accounts.getActiveAccount()?.email, "bob@example.test");
  } finally {
    await host.destroy();
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("Rich document viewers: Electron subFrame admission is restricted to scoped assets while keeping webviewTag false and CSP tight", () => {
  // webviewTag stays permanently disabled on hardened BrowserWindow preferences.
  const prefs = createHardenedWebPreferences("/tmp/preload-entry.cjs");
  assert.equal(prefs.webviewTag, false);
  assert.equal(prefs.sandbox, true);
  assert.equal(prefs.contextIsolation, true);
  assert.equal(prefs.nodeIntegration, false);

  const mainWebContents = { id: "main-wc" };
  const mainFrame = { id: "main-frame" };
  const childFrame = { id: "child-frame", parent: mainFrame };
  const scopedUrl = `${DESKTOP_APP_ORIGIN}/api/assets/scoped/00000000-0000-4000-8000-000000000001`;
  const uploadUrl = `${DESKTOP_APP_ORIGIN}/api/attachments/upload/00000000-0000-4000-8000-000000000002`;

  const calls: Array<{ url: string; allowSubFrame?: boolean }> = [];
  const stockBridge = {
    allowsResourceRequest(
      url: string,
      sender: unknown,
      frame: unknown,
      options?: { readonly allowSubFrame?: boolean },
    ) {
      calls.push({ url, allowSubFrame: options?.allowSubFrame });
      if (sender !== mainWebContents) return false;
      if (url === scopedUrl) {
        return frame === mainFrame || (options?.allowSubFrame === true && frame === childFrame);
      }
      if (url === uploadUrl) {
        return frame === mainFrame && options?.allowSubFrame !== true;
      }
      return false;
    },
  };

  // 1. Scoped asset subFrame (GET/HEAD) from direct child frame is admitted.
  assert.equal(
    evaluateDesktopBeforeRequest(
      { url: scopedUrl, method: "GET", webContents: mainWebContents, frame: childFrame, resourceType: "subFrame" },
      { activeMainWebContents: mainWebContents, stockBridge },
    ),
    "allow-scoped",
  );
  assert.equal(calls.at(-1)?.allowSubFrame, true);
  assert.equal(
    evaluateDesktopBeforeRequest(
      { url: scopedUrl, method: "HEAD", webContents: mainWebContents, frame: childFrame, resourceType: "subFrame" },
      { activeMainWebContents: mainWebContents, stockBridge },
    ),
    "allow-scoped",
  );

  // 2. Scoped asset mainFrame, POST, wrong frame, or unapproved scoped URL are canceled.
  assert.equal(
    evaluateDesktopBeforeRequest(
      { url: scopedUrl, method: "GET", webContents: mainWebContents, frame: mainFrame, resourceType: "mainFrame" },
      { activeMainWebContents: mainWebContents, stockBridge },
    ),
    "cancel",
  );
  assert.equal(
    evaluateDesktopBeforeRequest(
      { url: scopedUrl, method: "POST", webContents: mainWebContents, frame: childFrame, resourceType: "subFrame" },
      { activeMainWebContents: mainWebContents, stockBridge },
    ),
    "cancel",
  );
  assert.equal(
    evaluateDesktopBeforeRequest(
      {
        url: `${DESKTOP_APP_ORIGIN}/api/assets/scoped/00000000-0000-4000-8000-000000000099`,
        method: "GET",
        webContents: mainWebContents,
        frame: childFrame,
        resourceType: "subFrame",
      },
      { activeMainWebContents: mainWebContents, stockBridge },
    ),
    "cancel",
  );

  // 3. Upload endpoint is never allowed in a subFrame, only as non-frame POST from mainFrame.
  assert.equal(
    evaluateDesktopBeforeRequest(
      { url: uploadUrl, method: "POST", webContents: mainWebContents, frame: mainFrame, resourceType: "subFrame" },
      { activeMainWebContents: mainWebContents, stockBridge },
    ),
    "cancel",
  );
  assert.equal(
    evaluateDesktopBeforeRequest(
      { url: uploadUrl, method: "POST", webContents: mainWebContents, frame: mainFrame, resourceType: "xhr" },
      { activeMainWebContents: mainWebContents, stockBridge },
    ),
    "allow-scoped",
  );

  // 4. Arbitrary subFrame origins and non-scoped app subFrames are canceled; about:/blob: subFrames allowed.
  for (const blockedSubFrameUrl of [
    "https://evil.example/embed.html",
    "http://127.0.0.1:3000/embed.html",
    `${DESKTOP_APP_ORIGIN}/index.html`,
  ]) {
    assert.equal(
      evaluateDesktopBeforeRequest(
        {
          url: blockedSubFrameUrl,
          method: "GET",
          webContents: mainWebContents,
          frame: childFrame,
          resourceType: "subFrame",
        },
        { activeMainWebContents: mainWebContents, stockBridge },
      ),
      "cancel",
      `subFrame must reject ${blockedSubFrameUrl}`,
    );
  }
  assert.equal(
    evaluateDesktopBeforeRequest(
      { url: "about:srcdoc", method: "GET", webContents: mainWebContents, frame: childFrame, resourceType: "subFrame" },
      { activeMainWebContents: mainWebContents, stockBridge },
    ),
    "allow",
  );
  assert.equal(
    evaluateDesktopBeforeRequest(
      {
        url: "blob:app://commonswarm/00000000-0000-4000-8000-000000000003",
        method: "GET",
        webContents: mainWebContents,
        frame: childFrame,
        resourceType: "subFrame",
      },
      { activeMainWebContents: mainWebContents, stockBridge },
    ),
    "allow",
  );

  // 5. installSessionCspHeaders enforces narrow parent CSP while preserving per-kind scoped asset CSP.
  let headersListener:
    | ((
        details: { url: string; responseHeaders?: Record<string, string[]> },
        callback: (response: { responseHeaders: Record<string, string[]> }) => void,
      ) => void)
    | undefined;
  installSessionCspHeaders(
    {
      webRequest: {
        onHeadersReceived: (fn) => {
          headersListener = fn;
        },
      },
    },
    { apiUrl: API_URL, anonKey: ANON_KEY },
    new Set([DESKTOP_APP_ORIGIN]),
  );
  assert.ok(headersListener);

  let parentHeaders: Record<string, string[]> = {};
  headersListener({ url: `${DESKTOP_APP_ORIGIN}/index.html`, responseHeaders: {} }, (res) => {
    parentHeaders = res.responseHeaders;
  });
  const parentCsp = parentHeaders["Content-Security-Policy"]?.[0] ?? "";
  assert.match(parentCsp, /\bframe-src 'self' blob:/);
  assert.match(parentCsp, /\bworker-src 'self' blob:/);
  assert.match(parentCsp, /\bfont-src 'self' blob: data:/);
  assert.match(parentCsp, /\bmedia-src 'self' blob:/);
  assert.match(parentCsp, /\bscript-src 'self'/);
  assert.match(parentCsp, /\bobject-src 'none'/);
  assert.match(parentCsp, /\bframe-ancestors 'none'/);
  assert.equal(parentHeaders["X-Frame-Options"]?.[0], "DENY");

  // Scoped asset response preserves its own sandboxed CSP and is NOT clobbered by X-Frame-Options: DENY.
  const htmlRenderCsp =
    "default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; form-action 'none'; frame-ancestors 'self'; sandbox allow-scripts";
  let scopedHeaders: Record<string, string[]> = {};
  headersListener(
    {
      url: scopedUrl,
      responseHeaders: { "content-security-policy": [htmlRenderCsp] },
    },
    (res) => {
      scopedHeaders = res.responseHeaders;
    },
  );
  assert.equal(scopedHeaders["content-security-policy"]?.[0], htmlRenderCsp);
  assert.equal(scopedHeaders["X-Frame-Options"], undefined);
  assert.equal(scopedHeaders["X-Content-Type-Options"]?.[0], "nosniff");

  // Scoped asset response missing CSP fails closed.
  let missingCspHeaders: Record<string, string[]> = {};
  headersListener({ url: scopedUrl, responseHeaders: {} }, (res) => {
    missingCspHeaders = res.responseHeaders;
  });
  assert.equal(
    missingCspHeaders["Content-Security-Policy"]?.[0],
    "default-src 'none'; frame-ancestors 'none'; sandbox",
  );

  // Non-UUID paths under the scoped prefix must NOT bypass parent shell X-Frame-Options / CSP.
  let spoofedHeaders: Record<string, string[]> = {};
  headersListener({ url: `${DESKTOP_APP_ORIGIN}/api/assets/scoped/not-a-uuid`, responseHeaders: {} }, (res) => {
    spoofedHeaders = res.responseHeaders;
  });
  assert.equal(spoofedHeaders["X-Frame-Options"]?.[0], "DENY");
});
