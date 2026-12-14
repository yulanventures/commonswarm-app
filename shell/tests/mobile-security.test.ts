import { testAuthorizeBuilder, testOAuthRedirect } from "./gotrue-fixture.ts";
import { DirectGoTrueAuth } from "../packages/cloud-transport/src/index.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type ExclusiveLockPort,
  type GoTrueAuthPort,
  type PinnedAccountContext,
  type ShellSessionTokens,
  type SubscriptionHandle,
  type TransportCommandRequest,
  type TransportReadRequest,
  BRAIN_SLUG_SEPARATORS,
  FILE_CONTENT_WARNING,
  SHELL_OPEN_SOURCE_ATTRIBUTION,
  brainLinkSegments,
  shellRegistryLockName,
  shellSlotLockName,
  shellViewStateStorageKey,
} from "../packages/contracts/src/index.ts";
import {
  resolveControlKeyScope,
  createStockRemoteRegistry,
  webCryptoPqProvider,
  type HostDeviceDescriptor,
  type HostScheduledTask,
  type HostThreadSummary,
  type PinnedHostIdentity,
} from "../packages/session-client/src/index.ts";
import {
  ShellAuthError,
  derivePkceS256Challenge,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
} from "../packages/runtime/src/index.ts";
import {
  AgentSheetFenceController,
  MOBILE_BUNDLE_ID,
  MOBILE_CLAIMED_HTTPS_CALLBACK_URL,
  MOBILE_CUSTOM_CALLBACK_URL,
  MOBILE_CUSTOM_SCHEME,
  MOBILE_KEYCHAIN_ACCESSIBILITY,
  MobileAuthSecurityError,
  MobileDeepLinkSecurityError,
  MobileHost,
  MobilePrefsStore,
  MobilePushSecurityError,
  MobileSecureCredentialStore,
  MobileStorageSecurityError,
  armDeleteScheduleConfirmation,
  armRevokeControlKeyConfirmation,
  armUnpinHostConfirmation,
  classifyMobileFilePreview,
  createExpoLinkingPort,
  createExpoSecureStorePort,
  createExpoWebBrowserPort,
  encodeSecureStoreKey,
  executeTargetBoundConfirmation,
  matchesDeleteScheduleConfirmation,
  matchesRevokeControlKeyConfirmation,
  matchesUnpinHostConfirmation,
  parseMobileDeepLink,
  parseOpaqueWakePayload,
  readContextFencedWarmResume,
  reconcileHostDirectorySnapshot,
  reconcilePinnedHostSnapshot,
  resolveExpoPublicConfig,
  startMobileStockDirectory,
  validateMobileAuthorizeUrl,
  writeContextFencedWarmResume,
  type ExpoSecureStoreModuleLike,
  type MobileAuthSessionResult,
  type MobileDeepLinkOutcome,
  type MobileSecureStoreOptions,
  type MobileSecureStorePort,
  type MobileWebBrowserPort,
} from "../apps/mobile/src/index.ts";
import { checkShellTrademarkHygiene } from "../scripts/check-trademark-hygiene.mjs";

const SHELL_ROOT = resolve(import.meta.dirname, "..");

function fakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });
const API_URL = "https://api.commonswarm.com";

function createFakeSecureStore(options: {
  available?: boolean;
  asyncAvailable?: boolean;
} = {}): MobileSecureStorePort & {
  available: boolean;
  asyncAvailable: boolean;
  seenOptions: MobileSecureStoreOptions[];
  rawEntries: Map<string, string>;
} {
  const rawEntries = new Map<string, string>();
  const seenOptions: MobileSecureStoreOptions[] = [];
  const state = {
    available: options.available ?? true,
    asyncAvailable: options.asyncAvailable ?? (options.available ?? true),
    seenOptions,
    rawEntries,
    isAvailable(): boolean {
      return state.available;
    },
    async isAvailableAsync(): Promise<boolean> {
      return state.available && state.asyncAvailable;
    },
    getItem(key: string, opts: MobileSecureStoreOptions): string | null {
      seenOptions.push(opts);
      assert.equal(opts.keychainAccessible, MOBILE_KEYCHAIN_ACCESSIBILITY);
      assert.match(key, /^[A-Za-z0-9._-]+$/);
      return rawEntries.has(key) ? rawEntries.get(key)! : null;
    },
    setItem(key: string, value: string, opts: MobileSecureStoreOptions): void {
      seenOptions.push(opts);
      assert.equal(opts.keychainAccessible, MOBILE_KEYCHAIN_ACCESSIBILITY);
      assert.match(key, /^[A-Za-z0-9._-]+$/);
      rawEntries.set(key, value);
    },
    deleteItem(key: string, opts: MobileSecureStoreOptions): void {
      seenOptions.push(opts);
      assert.equal(opts.keychainAccessible, MOBILE_KEYCHAIN_ACCESSIBILITY);
      assert.match(key, /^[A-Za-z0-9._-]+$/);
      rawEntries.delete(key);
    },
  };
  return state;
}

function createTestGoTrue(): GoTrueAuthPort {
  let seq = 0;
  return {
    buildPkceAuthorizeUrl: testAuthorizeBuilder(API_URL),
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
        accessToken: fakeJwt({ sub: userId, session_id: `mob-sess-${seq}` }),
        refreshToken: `mob-refresh-secret-${seq}`,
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
        accessToken: fakeJwt({ sub: "00000000-0000-4000-8000-000000000001", session_id: "mob-refreshed" }),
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

class SpyMobileTransport implements EnvironmentTransportPort {
  readRequests: TransportReadRequest[] = [];
  commandRequests: TransportCommandRequest[] = [];
  onDisconnectHook: ((reason: string) => Promise<void> | void) | null = null;
  todosPayload: Record<string, unknown>[] = [];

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
  async disconnect(reason = "manual"): Promise<void> {
    if (this.onDisconnectHook) {
      await this.onDisconnectHook(reason);
    }
  }

  async read<T = Record<string, unknown>>(_pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> {
    this.readRequests.push(req);
    if (req.resource === "channels") {
      return { channels: [{ id: "ch-general", name: "general", is_general: true }] } as T;
    }
    if (req.resource === "household" && req.payload?.tool === "todo_list") {
      return { todos: this.todosPayload } as T;
    }
    if (req.resource === "files") {
      return {
        files: [{ id: "f-1", name: "diagram.svg", mime_type: "image/svg+xml", size_bytes: 120 }],
      } as T;
    }
    return { items: [] } as T;
  }

  async command<T = Record<string, unknown>>(_pinned: PinnedAccountContext, req: TransportCommandRequest): Promise<T> {
    this.commandRequests.push(req);
    return { status: "committed", version: 2 } as T;
  }

  async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
    return { unsubscribe() {} };
  }
}

test("a tap wins over automatic selection in either order during disconnect", async (t) => {
  for (const manualFirst of [true, false]) {
    const transport = new SpyMobileTransport();
    const host = new MobileHost({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      secureStore: createFakeSecureStore(),
      goTrue: createTestGoTrue(),
      transport,
      webBrowser: {
        async openAuthSessionAsync(url, redirectUrl) {
          const state = testOAuthRedirect(url).searchParams.get("state")!;
          return { type: "success", url: redirectUrl + "?code=ok&state=" + encodeURIComponent(state) };
        },
      },
    });
    t.after(() => host.destroy());
    await host.initialize();
    await host.signInWithOAuth({ provider: "google", purpose: "signed-out" });
    const gate = Promise.withResolvers<void>();
    let waiting = false;
    transport.onDisconnectHook = async (reason) => {
      if (reason !== "workspace_switch" || waiting) return;
      waiting = true;
      await gate.promise;
    };
    const tap = () => host.selectWorkspace("chosen");
    const start = () => host.selectWorkspace("default", { initial: true });
    const first = manualFirst ? tap() : start();
    assert.ok(waiting);
    await (manualFirst ? start() : tap());
    gate.resolve();
    await first;
    assert.equal(host.getAuthStateSnapshot().activeWorkspaceId, "chosen");
    assert.equal(host.rememberedWorkspaceId(), "chosen");
  }
});

test("cold launch restores only a still-accessible workspace for the same login", async (t) => {
  const secureStore = createFakeSecureStore();
  const goTrue = createTestGoTrue();
  const first = "22222222-2222-4222-8222-222222222222";
  const choice = "33333333-3333-4333-8333-333333333333";
  let includeChoice = true;
  let code = "alice";
  class DirectoryTransport extends SpyMobileTransport {
    override async read<T>(pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> {
      if (req.resource === "workspaces") {
        return { workspaces: [
          { workspace_id: first },
          ...(includeChoice ? [{ workspace_id: choice }] : []),
        ] } as T;
      }
      return super.read<T>(pinned, req);
    }
  }
  const transport = new DirectoryTransport();
  function mobile() {
    return new MobileHost({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      secureStore, goTrue, transport,
      webBrowser: {
        async openAuthSessionAsync(url, redirectUrl) {
          const state = testOAuthRedirect(url).searchParams.get("state")!;
          return { type: "success", url: redirectUrl + "?code=" + code + "&state=" + encodeURIComponent(state) };
        },
      },
    });
  }
  async function coldLaunch(expected: string) {
    const host = mobile();
    await host.initialize();
    assert.equal(host.getAuthStateSnapshot().activeWorkspaceId, null);
    const registry = createStockRemoteRegistry();
    const selected = new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("workspace did not restore")), 3000);
      const off = host.accounts.onChange(() => {
        if (!host.accounts.getActiveWorkspaceId()) return;
        clearTimeout(timer);
        off();
        resolve();
      });
    });
    const directory = startMobileStockDirectory({
      host, registry, pqProvider: webCryptoPqProvider,
      webSocketFactory: () => { throw new Error("unexpected relay"); },
      installThreadOutboxDelivery: () => { throw new Error("unexpected delivery"); },
    });
    try {
      await selected;
      assert.equal(host.getAuthStateSnapshot().activeWorkspaceId, expected);
    } finally {
      directory.stop();
      await host.destroy();
    }
  }

  const original = mobile();
  await original.initialize();
  await original.signInWithOAuth({ provider: "google", purpose: "signed-out" });
  const login = original.getAuthStateSnapshot().activeAccount!.loginId;
  const storageKey = encodeSecureStoreKey(shellViewStateStorageKey(original.accounts.originHash, login));
  await original.selectWorkspace(choice);
  await original.destroy();
  assert.ok(secureStore.rawEntries.has(storageKey));
  await coldLaunch(choice);
  assert.equal(transport.readRequests.some((r) => r.resource === "account_agents"), false);
  includeChoice = false;
  await coldLaunch(first);

  const next = mobile();
  t.after(() => next.destroy());
  await next.initialize();
  code = "bob";
  await next.signInWithOAuth({ provider: "google", purpose: "add-account" });
  assert.equal(next.rememberedWorkspaceId(), null);
  await next.selectWorkspace(first);
  await next.switchAccount(login);
  assert.equal(next.rememberedWorkspaceId(), choice);
  await next.signOut();
  assert.equal(secureStore.rawEntries.has(storageKey), false);
  await next.signOutAll();
  assert.equal(next.rememberedWorkspaceId(), null);
});

test("Milestone A3 SecureStore hardening: AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY enforced, unavailable keystore fails closed, zero plaintext prefs leakage", async () => {
  // 1. Unavailable sync-only SecureStore fails closed immediately in constructor.
  const syncUnavailable = createFakeSecureStore({ available: false });
  assert.throws(
    () =>
      new MobileSecureCredentialStore({
        isAvailable: () => syncUnavailable.isAvailable(),
        getItem: (k, o) => syncUnavailable.getItem(k, o),
        setItem: (k, v, o) => syncUnavailable.setItem(k, v, o),
        deleteItem: (k, o) => syncUnavailable.deleteItem(k, o),
      }),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "secure_store_unavailable",
  );

  // 2. Async keystore unavailability fails closed during verifyAvailability() and locks out subsequent access.
  const asyncUnavailable = createFakeSecureStore({ available: true, asyncAvailable: false });
  const asyncStore = new MobileSecureCredentialStore(asyncUnavailable);
  await assert.rejects(
    () => asyncStore.verifyAvailability(),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "secure_store_unavailable",
  );
  assert.throws(
    () => asyncStore.setItem("commonswarm:shell:v1:slot:abc:1", "secret"),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "secure_store_unavailable",
  );
  assert.equal(asyncUnavailable.rawEntries.size, 0, "unavailable SecureStore must never persist tokens");

  // 3. Available SecureStore encodes keys bijectively, passes AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY, and fails closed on mid-session degradation.
  const k1 = encodeSecureStoreKey("commonswarm:shell:v1:slot:orig:login-1");
  const k2 = encodeSecureStoreKey("commonswarm:shell:v1:slot:orig:login-2");
  assert.notEqual(k1, k2);
  assert.match(k1, /^[A-Za-z0-9._-]+$/);

  const healthy = createFakeSecureStore({ available: true });
  const credStore = new MobileSecureCredentialStore(healthy);
  await credStore.verifyAvailability();
  credStore.setItem("commonswarm:shell:v1:slot:orig:login-1", JSON.stringify({ refreshToken: "mob-rt-1" }));
  assert.match(credStore.getItem("commonswarm:shell:v1:slot:orig:login-1") ?? "", /mob-rt-1/);
  assert.ok(healthy.seenOptions.length >= 2);
  assert.ok(healthy.seenOptions.every((o) => o.keychainAccessible === MOBILE_KEYCHAIN_ACCESSIBILITY));

  // Mid-session degradation fails closed immediately.
  healthy.available = false;
  assert.throws(
    () => credStore.getItem("commonswarm:shell:v1:slot:orig:login-1"),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "secure_store_unavailable",
  );
  assert.throws(
    () => credStore.setItem("commonswarm:shell:v1:slot:orig:login-2", "x"),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "secure_store_unavailable",
  );

  // 4. Separate MobilePrefsStore rejects non-allowlisted / credential keys.
  const prefs = new MobilePrefsStore(createMemoryKeyValueStorage());
  assert.deepEqual(prefs.write({ theme: "dark", lastSurface: "todos" }), { theme: "dark", lastSurface: "todos" });
  assert.throws(
    () => prefs.write({ refreshToken: "never" }),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "forbidden_pref_key",
  );
  assert.throws(
    () => prefs.write({ access_token: "never" }),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "forbidden_pref_key",
  );
});

test("mobile authorize validation binds the GoTrue redirect and S256 challenge to the attempt", () => {
  const auth = new DirectGoTrueAuth({ config: { apiUrl: API_URL, anonKey: ANON_KEY } });
  const expected = { callbackUrl: MOBILE_CUSTOM_CALLBACK_URL, state: "client-state" };
  const raw = auth.buildPkceAuthorizeUrl({
    provider: "google",
    redirectTo: expected.callbackUrl,
    state: expected.state,
    codeChallenge: derivePkceS256Challenge("v".repeat(43)),
  });
  assert.equal(validateMobileAuthorizeUrl(raw, auth.config), raw);
  const upper = new URL(raw);
  upper.searchParams.set("code_challenge_method", "S256");
  assert.equal(validateMobileAuthorizeUrl(upper.href, auth.config, { expected }), upper.href);

  for (const [key, value] of [
    ["code_challenge_method", "plain"],
    ["code_challenge_method", null],
    ["code_challenge", null],
    ["code_challenge", "a".repeat(42)],
    ["code_challenge", "a".repeat(129)],
    ["code_challenge", "a".repeat(43) + "="],
    ["redirect_to", null],
    ["redirect_to", "malformed"],
    ["redirect_to", expected.callbackUrl],
    ["redirect_to", expected.callbackUrl + "?state="],
  ] as const) {
    const url = new URL(raw);
    if (value === null) url.searchParams.delete(key);
    else url.searchParams.set(key, value);
    url.searchParams.set("state", expected.state);
    assert.throws(
      () => validateMobileAuthorizeUrl(url.href, auth.config),
      { name: "MobileAuthSecurityError", code: key === "redirect_to" ? "invalid_redirect_to" : "missing_pkce_params" },
    );
  }

  for (const target of [
    "commonswarm://other/callback?state=client-state",
    "commonswarm://auth/other?state=client-state",
    "other://auth/callback?state=client-state",
    "commonswarm://auth/callback?state=wrong",
    "commonswarm://auth/callback?state=client-state&code=injected",
    "commonswarm://auth/callback?state=client-state&state=wrong",
    "commonswarm://auth/callback?state=client-state#fragment",
  ]) {
    const url = new URL(raw);
    url.searchParams.set("redirect_to", target);
    assert.throws(
      () => validateMobileAuthorizeUrl(url.href, auth.config, { expected }),
      { name: "MobileAuthSecurityError", code: "invalid_redirect_to" },
      target,
    );
  }
});

for (const tamperState of [false, true]) {
  test(`mobile Google OAuth with real GoTrue URLs ${tamperState ? "rejects altered state before exchange" : "commits the verified account"}`, async (t) => {
    const config = { apiUrl: API_URL, anonKey: ANON_KEY };
    const user = { id: "00000000-0000-4000-8000-000000000001", email: "owner@example.test" };
    const accessToken = fakeJwt({ sub: user.id, session_id: "mobile-google" });
    const requests: string[] = [];
    let challenge: string | null = null;
    const goTrue = new DirectGoTrueAuth({
      config,
      async fetcher(input, init) {
        const url = new URL(input instanceof Request ? input.url : input);
        assert.equal(url.origin, API_URL);
        requests.push(`${init?.method} ${url.pathname}${url.search}`);
        if (url.pathname === "/auth/v1/token") {
          const body = JSON.parse(String(init?.body));
          assert.equal(body.auth_code, "test-code");
          assert.equal(typeof body.code_verifier, "string");
          assert.equal(derivePkceS256Challenge(body.code_verifier), challenge);
          return Response.json({ access_token: accessToken, refresh_token: "test-refresh", expires_in: 3600, user });
        }
        assert.equal(url.pathname, "/auth/v1/user");
        assert.equal(new Headers(init?.headers).get("authorization"), `Bearer ${accessToken}`);
        return Response.json(user);
      },
    });
    const host = new MobileHost({
      config,
      goTrue,
      secureStore: createFakeSecureStore(),
      transport: new SpyMobileTransport(),
      webBrowser: {
        async openAuthSessionAsync(authorizeUrl, redirectUrl) {
          assert.equal(redirectUrl, "commonswarm://auth/callback");
          const params = new URL(authorizeUrl).searchParams;
          assert.equal(params.get("code_challenge_method"), "s256");
          assert.equal(params.has("state"), false);
          challenge = params.get("code_challenge");
          const callback = new URL(params.get("redirect_to")!);
          if (tamperState) callback.searchParams.set("state", "tampered");
          callback.searchParams.append("code", "test-code");
          return { type: "success", url: callback.href };
        },
      },
    });
    t.after(() => host.destroy());
    await host.initialize();
    const signIn = host.signInWithOAuth({ provider: "google", purpose: "signed-out" });
    if (tamperState) {
      await assert.rejects(signIn, (err) => err instanceof ShellAuthError && err.code === "state_mismatch");
      assert.deepEqual(requests, []);
      assert.equal(host.getAuthStateSnapshot().activeAccount, null);
      return;
    }
    const result = await signIn;
    assert.equal(result.status, "signed_in");
    assert.equal(result.callbackMode, "custom-scheme");
    assert.equal(result.account.userId, user.id);
    assert.equal(host.getAuthStateSnapshot().activeAccount?.userId, user.id);
    assert.deepEqual(requests, ["POST /auth/v1/token?grant_type=pkce", "GET /auth/v1/user"]);
  });
}

test("security review custom-scheme OAuth guardrails: code-only callback, single-use expiring state, S256, commonswarm scheme, no logging", async (t) => {
  const config = { apiUrl: API_URL, anonKey: ANON_KEY };
  const user = { id: "00000000-0000-4000-8000-000000000002", email: "owner@example.test" };
  const accessToken = fakeJwt({ sub: user.id, session_id: "mobile-guardrails" });
  type Variant = "ok" | "wrong_state" | "empty_state" | "fragment_token" | "expired";
  const run = async (variant: Variant) => {
    const requests: string[] = [];
    let nowMs = 1_800_000_000_000;
    let callbackUrl = "";
    const opened: Array<{ redirectUrl: string; options: unknown }> = [];
    const goTrue = new DirectGoTrueAuth({
      config,
      async fetcher(input, init) {
        const url = new URL(input instanceof Request ? input.url : input);
        requests.push(`${init?.method} ${url.pathname}`);
        if (url.pathname === "/auth/v1/token") {
          return Response.json({ access_token: accessToken, refresh_token: "guard-refresh", expires_in: 3600, user });
        }
        return Response.json(user);
      },
    });
    const host = new MobileHost({
      config,
      goTrue,
      now: () => nowMs,
      secureStore: createFakeSecureStore(),
      transport: new SpyMobileTransport(),
      // Guardrail 4: the production Expo port passes the custom-scheme redirect through unchanged.
      webBrowser: createExpoWebBrowserPort({
        async openAuthSessionAsync(authorizeUrl, redirectUrl, options) {
          opened.push({ redirectUrl, options });
          const params = new URL(authorizeUrl).searchParams;
          assert.equal(params.get("code_challenge_method"), "s256");
          const callback = new URL(params.get("redirect_to")!);
          if (variant === "wrong_state") callback.searchParams.set("state", "x".repeat(43));
          if (variant === "empty_state") callback.searchParams.set("state", "");
          callback.searchParams.append("code", "guard-code");
          if (variant === "fragment_token") callback.hash = "access_token=stolen";
          if (variant === "expired") nowMs += 11 * 60_000;
          callbackUrl = callback.href;
          return { type: "success", url: callbackUrl };
        },
      }),
    });
    t.after(() => host.destroy());
    await host.initialize();
    const signIn = host.signInWithOAuth({ provider: "google", purpose: "signed-out" });
    return { host, signIn, requests, opened, callbackUrl: () => callbackUrl };
  };

  // Guardrails 2 and 4: success over commonswarm://, then the same callback cannot be replayed.
  const ok = await run("ok");
  const result = await ok.signIn;
  assert.equal(result.callbackMode, "custom-scheme");
  assert.equal(ok.opened.length, 1);
  assert.equal(ok.opened[0]!.redirectUrl, "commonswarm://auth/callback");
  assert.equal(new URL(ok.opened[0]!.redirectUrl).protocol, "commonswarm:");
  assert.equal(JSON.stringify(ok.opened[0]!.options).includes("preferUniversalLinks"), false);
  assert.deepEqual(ok.requests, ["POST /auth/v1/token", "GET /auth/v1/user"]);
  await assert.rejects(
    ok.host.handleIncomingUrl(ok.callbackUrl()),
    (err: unknown) => err instanceof ShellAuthError && err.code === "no_outstanding_attempt",
  );
  assert.equal(ok.requests.length, 2);

  // Guardrails 1 and 2: wrong, empty or expired state and fragment tokens fail before any token request.
  const expectations: Array<[Variant, RegExp]> = [
    ["wrong_state", /state_mismatch/],
    ["empty_state", /state_mismatch/],
    ["fragment_token", /fragment/],
    ["expired", /attempt_expired/],
  ];
  for (const [variant, code] of expectations) {
    const attempt = await run(variant);
    await assert.rejects(attempt.signIn, (err: unknown) => {
      const errCode = (err as { code?: unknown })?.code;
      return typeof errCode === "string" && code.test(errCode);
    }, variant);
    assert.deepEqual(attempt.requests, [], variant);
    assert.equal(attempt.host.getAuthStateSnapshot().activeAccount, null, variant);
  }

  // Guardrail 5: nothing on the sign-in path logs.
  for (const file of [
    "apps/mobile/src/mobile-auth.ts",
    "apps/mobile/src/mobile-host.ts",
    "apps/mobile/src/deep-links.ts",
    "apps/mobile/src/expo-adapter-factories.ts",
    "packages/runtime/src/account-manager.ts",
    "packages/cloud-transport/src/gotrue-auth.ts",
  ]) {
    const source = readFileSync(join(SHELL_ROOT, file), "utf8");
    assert.doesNotMatch(source, /\bconsole\.|\blogger\.|Sentry|reportError\(/, file);
  }
});

test("Milestone A3 security review Criterion #3 & deep-link allowlist: claimed HTTPS Universal Links enabled, negative OAuth & deep-link attacks rejected", async (t) => {
  const secureStore = createFakeSecureStore();
  let lastAuthorizeUrl = "";
  let nextBrowserResult: MobileAuthSessionResult | null = null;
  let memoryCachesCleared = 0;

  const webBrowser: MobileWebBrowserPort = {
    async openAuthSessionAsync(authorizeUrl, redirectUrl) {
      lastAuthorizeUrl = authorizeUrl;
      assert.equal(testOAuthRedirect(authorizeUrl).href.split("?")[0], redirectUrl);
      if (nextBrowserResult) {
        const res = nextBrowserResult;
        nextBrowserResult = null;
        return res;
      }
      const state = testOAuthRedirect(authorizeUrl).searchParams.get("state")!;
      return { type: "success", url: `${redirectUrl}?code=alice-ok&state=${encodeURIComponent(state)}` };
    },
  };

  let nowMs = 1_700_000_000_000;
  const host = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore,
    supportsClaimedHttpsLinks: true,
    webBrowser,
    goTrue: createTestGoTrue(),
    transport: new SpyMobileTransport(),
    clearMemoryCaches: () => {
      memoryCachesCleared += 1;
    },
    now: () => nowMs,
  });
  t.after(() => host.destroy());

  await host.initialize();

  // 1. Claimed HTTPS Universal Link / App Link preferred over custom scheme.
  const signedIn = await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  assert.equal(signedIn.status, "signed_in");
  assert.equal(signedIn.callbackMode, "claimed-https");
  if (signedIn.status === "signed_in") {
    assert.equal(signedIn.account.email, "alice@example.test");
  }
  assert.equal(testOAuthRedirect(lastAuthorizeUrl).href.split("?")[0], MOBILE_CLAIMED_HTTPS_CALLBACK_URL);
  assert.ok(memoryCachesCleared >= 1);

  // Replaying the exact callback URL MUST fail closed (attempt consumed).
  const usedState = testOAuthRedirect(lastAuthorizeUrl).searchParams.get("state")!;
  await assert.rejects(
    () => host.handleIncomingUrl(`${MOBILE_CLAIMED_HTTPS_CALLBACK_URL}?code=alice-ok&state=${usedState}`),
    (err: unknown) => err instanceof ShellAuthError && err.code === "no_outstanding_attempt",
  );

  // 2. Cancelled AND dismissed OAuth sessions BOTH immediately clear the matching outstanding
  //    attempt so late/replayed callbacks fail closed instead of staying consumable until expiry.
  for (const abortOutcome of [{ type: "cancel" as const }, { type: "dismiss" as const }]) {
    nextBrowserResult = abortOutcome;
    const aborted = await host.signInWithOAuth({ provider: "google", purpose: "add-account" });
    assert.equal(aborted.status, "cancelled");
    const abortedState = testOAuthRedirect(lastAuthorizeUrl).searchParams.get("state")!;
    await assert.rejects(
      () => host.handleIncomingUrl(`${MOBILE_CLAIMED_HTTPS_CALLBACK_URL}?code=bob-${abortOutcome.type}&state=${abortedState}`),
      (err: unknown) => err instanceof ShellAuthError && err.code === "no_outstanding_attempt",
      `browser ${abortOutcome.type} MUST clear the outstanding OAuth attempt`,
    );
  }

  // 3. Wrong callback endpoint (custom scheme delivered when attempt bound to claimed HTTPS) MUST fail closed.
  const { attempt: claimedAttempt } = host.accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "add-account",
    callbackUrl: MOBILE_CLAIMED_HTTPS_CALLBACK_URL,
  });
  await assert.rejects(
    () => host.handleIncomingUrl(`${MOBILE_CUSTOM_CALLBACK_URL}?code=bob-wrong-ep&state=${claimedAttempt.state}`),
    (err: unknown) => err instanceof ShellAuthError && err.code === "callback_endpoint_mismatch",
  );
  // Wrong state MUST fail closed.
  await assert.rejects(
    () => host.handleIncomingUrl(`${MOBILE_CLAIMED_HTTPS_CALLBACK_URL}?code=bob-wrong-state&state=not-matching`),
    (err: unknown) => err instanceof ShellAuthError && err.code === "state_mismatch",
  );
  // Expired attempt MUST fail closed.
  nowMs += 11 * 60_000;
  await assert.rejects(
    () => host.handleIncomingUrl(`${MOBILE_CLAIMED_HTTPS_CALLBACK_URL}?code=bob-expired&state=${claimedAttempt.state}`),
    (err: unknown) => err instanceof ShellAuthError && err.code === "attempt_expired",
  );

  // 4. Explicitly disabling claimed links selects the custom scheme.
  const customHost = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: createFakeSecureStore(),
    webBrowser,
    supportsClaimedHttpsLinks: false,
    goTrue: createTestGoTrue(),
    transport: new SpyMobileTransport(),
  });
  t.after(() => customHost.destroy());
  const customRes = await customHost.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  assert.equal(customRes.status, "signed_in");
  assert.equal(customRes.callbackMode, "custom-scheme");
  assert.equal(testOAuthRedirect(lastAuthorizeUrl).href.split("?")[0], MOBILE_CUSTOM_CALLBACK_URL);

  // Different custom scheme with identical pathname MUST NOT collide with commonswarm://auth/callback!
  const { attempt: customSchemeAttempt } = customHost.accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "add-account",
    callbackUrl: MOBILE_CUSTOM_CALLBACK_URL,
  });
  await assert.rejects(
    () =>
      customHost.accounts.completeOAuthCallback({
        rawCallbackUrl: `evilscheme://other/callback?code=bad&state=${customSchemeAttempt.state}`,
      }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "unregistered_callback",
  );

  // 5. Authorize URL validator enforces HTTPS + configured apiUrl origin + S256 PKCE.
  assert.throws(
    () => validateMobileAuthorizeUrl("http://api.commonswarm.com/auth/v1/authorize?code_challenge=a&code_challenge_method=S256&state=b", host.config),
    (err: unknown) => err instanceof MobileAuthSecurityError && err.code === "insecure_authorize_url",
  );
  assert.throws(
    () => validateMobileAuthorizeUrl("https://evil.example/auth/v1/authorize?code_challenge=a&code_challenge_method=S256&state=b", host.config),
    (err: unknown) => err instanceof MobileAuthSecurityError && err.code === "untrusted_authorize_origin",
  );

  // 6. Strict deep-link allowlist: /auth/callback, /invite, /app only; reject secret params, fragments, traversal, untrusted origins/schemes.
  const okApp = parseMobileDeepLink("https://commonswarm.com/app?workspace=ws-1&surface=todos&utm_source=stripme");
  assert.deepEqual(okApp, { route: "app", workspaceId: "ws-1", surface: "todos", transport: "claimed-https" });
  const okInvite = parseMobileDeepLink("commonswarm://invite/inv-example-token");
  assert.deepEqual(okInvite, { route: "invite", inviteToken: "inv-example-token", transport: "custom-scheme" });

  const rejectedLinks: Array<[string, RegExp]> = [
    ["https://evil.example/auth/callback?code=a&state=b", /untrusted_deep_link_origin/],
    ["http://commonswarm.com/app?workspace=ws-1", /disallowed_scheme/],
    ["javascript:alert(1)", /disallowed_scheme/],
    ["file:///etc/passwd", /disallowed_scheme/],
    ["https://user:pass@commonswarm.com/app", /embedded_credentials/],
    ["https://commonswarm.com/settings/danger", /disallowed_route/],
    ["commonswarm://exec/whoami", /disallowed_route/],
    ["https://commonswarm.com/app/../auth/callback?code=a&state=b", /path_traversal/],
    ["https://commonswarm.com/app/%2e%2e/auth/callback", /path_traversal/],
    ["https://commonswarm.com/auth/callback#access_token=stolen", /forbidden_bearer_fragment/],
    ["https://commonswarm.com/auth/callback#token_hash=stolen", /forbidden_bearer_fragment/],
    ["https://commonswarm.com/auth/callback?token_hash=stolen", /forbidden_callback_param/],
    ["https://commonswarm.com/auth/callback?code=a&state=b&type=recovery", /forbidden_callback_type/],
    ["https://commonswarm.com/app?workspace=ws-1&access_token=leak", /forbidden_query_secret/],
    ["https://commonswarm.com/app?workspace=ws-1&refresh_token=leak", /forbidden_query_secret/],
    ["https://commonswarm.com/invite/inv-example-token#secret=1", /forbidden_fragment/],
  ];
  for (const [badUrl, expectedCode] of rejectedLinks) {
    assert.throws(
      () => parseMobileDeepLink(badUrl),
      (err: unknown) => err instanceof MobileDeepLinkSecurityError && expectedCode.test(err.code),
      `Expected deep link to fail closed: ${badUrl}`,
    );
  }
});

test("Milestone A3 untrusted file classification & opaque-wake push notification fencing", async (t) => {
  // 1. Untrusted files (FILE_CONTENT_WARNING): raster/plain text allowed ONLY when bytes don't sniff as active markup; SVG/HTML/PDF/polyglots forced to OS share sheet.
  const validPngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
  const okPng = classifyMobileFilePreview({
    name: "photo.png",
    declaredMimeType: "image/png",
    bytes: validPngBytes,
    downloadUrl: "https://r2.commonswarm.com/signed/photo.png",
  });
  assert.equal(okPng.mode, "inline-raster");
  assert.equal(okPng.warning, FILE_CONTENT_WARNING);

  const okText = classifyMobileFilePreview({
    name: "notes.md",
    declaredMimeType: "text/markdown",
    bytes: new TextEncoder().encode("# Meeting notes\n- Action item"),
  });
  assert.equal(okText.mode, "inline-text");
  assert.equal(okText.warning, FILE_CONTENT_WARNING);

  // SVG declared honestly -> OS share sheet with warning.
  const svgDecision = classifyMobileFilePreview({
    name: "diagram.svg",
    declaredMimeType: "image/svg+xml",
    bytes: new TextEncoder().encode("<svg onload='alert(1)'></svg>"),
  });
  assert.equal(svgDecision.mode, "os-share-sheet");
  assert.equal(svgDecision.warning, FILE_CONTENT_WARNING);

  // Polyglot HTML disguised as image/png -> forced to OS share sheet!
  const spoofedPng = classifyMobileFilePreview({
    name: "avatar.png",
    declaredMimeType: "image/png",
    bytes: new TextEncoder().encode("<!doctype html><script>alert(1)</script>"),
  });
  assert.equal(spoofedPng.mode, "os-share-sheet");
  assert.equal(spoofedPng.warning, FILE_CONTENT_WARNING);

  // HTML disguised as text/plain -> forced to OS share sheet!
  const spoofedText = classifyMobileFilePreview({
    name: "readme.txt",
    declaredMimeType: "text/plain",
    bytes: new TextEncoder().encode("<html><body>phish</body></html>"),
  });
  assert.equal(spoofedText.mode, "os-share-sheet");
  assert.equal(spoofedText.warning, FILE_CONTENT_WARNING);

  // Non-HTTPS download URL fails closed.
  assert.throws(() =>
    classifyMobileFilePreview({
      name: "photo.png",
      declaredMimeType: "image/png",
      downloadUrl: "http://r2.commonswarm.com/signed/photo.png",
    }),
  );

  // 2. Opaque push wake strips stray body/token fields and fetches ONLY under matching pinned workspace.
  const strippedWake = parseOpaqueWakePayload({
    kind: "workspace_wake",
    workspaceId: "ws-active",
    conversationId: "conv-1",
    wakeId: "wake-99",
    body: "SHOULD NEVER SURFACE FROM PUSH",
    accessToken: "leaked",
  });
  assert.deepEqual(strippedWake, {
    kind: "workspace_wake",
    workspaceId: "ws-active",
    conversationId: "conv-1",
    wakeId: "wake-99",
  });
  assert.equal("body" in strippedWake, false);
  assert.throws(
    () => parseOpaqueWakePayload({ kind: "message_preview", workspaceId: "ws-active" }),
    (err: unknown) => err instanceof MobilePushSecurityError && err.code === "unsupported_wake_kind",
  );

  const transport = new SpyMobileTransport();
  const webBrowser: MobileWebBrowserPort = {
    async openAuthSessionAsync(authorizeUrl, redirectUrl) {
      const state = testOAuthRedirect(authorizeUrl).searchParams.get("state")!;
      return { type: "success", url: `${redirectUrl}?code=alice-push&state=${encodeURIComponent(state)}` };
    },
  };
  const host = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: createFakeSecureStore(),
    webBrowser,
    goTrue: createTestGoTrue(),
    transport,
  });
  t.after(() => host.destroy());

  // Unauthenticated wake triggers ZERO reads.
  const unauthWake = await host.handleOpaquePushWake({ workspaceId: "ws-active" });
  assert.equal(unauthWake.fetched, false);
  assert.equal(unauthWake.reason, "unauthenticated");
  assert.equal(transport.readRequests.length, 0);

  await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  await host.selectWorkspace("ws-active");
  const readsAfterSelect = transport.readRequests.length;

  // Non-active workspace wake triggers ZERO cross-workspace reads.
  const otherWsWake = await host.handleOpaquePushWake({ workspaceId: "ws-other" });
  assert.equal(otherWsWake.fetched, false);
  assert.equal(otherWsWake.reason, "non_active_workspace");
  assert.equal(transport.readRequests.length, readsAfterSelect);

  // Matching active workspace wake triggers direct cloud fetch from api.commonswarm.com!
  const activeWake = await host.handleOpaquePushWake({ workspaceId: "ws-active", wakeId: "w-1" });
  assert.equal(activeWake.fetched, true);
  assert.ok(transport.readRequests.length > readsAfterSelect);
});

test("Milestone A3 interleaving regression & Phase A parity (closing Swift F-06/F-05 gaps), Expo ATS/App Links manifest, and trademark hygiene", async (t) => {
  const secureStore = createFakeSecureStore();
  const transport = new SpyMobileTransport();
  transport.todosPayload = [
    {
      todo_id: "todo-approval-1",
      title: "Approve production deploy",
      kind: "approval",
      state: "open",
      version: 3,
      origin_placement: "group_dm",
      decision_status: null,
    },
    {
      todo_id: "todo-task-1",
      title: "Draft quarterly notes",
      kind: "task",
      state: "open",
      version: 4,
      origin_placement: "dm",
    },
    {
      todo_id: "todo-offer-1",
      title: "Review vendor offer",
      kind: "task",
      state: "open",
      version: 1,
      origin_placement: "channel",
      assigned_to: { kind: "human", user_id: "00000000-0000-4000-8000-000000000001" },
      offer: {
        status: "pending",
        terms_summary: "Detailed scope requires full read",
        has_prerequisites: true,
        prerequisites: [{ label: "Security audit signed off", satisfied: false }],
      },
    },
  ];

  let cacheCleared = 0;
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

  let nextCode = "alice-1";
  const webBrowser: MobileWebBrowserPort = {
    async openAuthSessionAsync(authorizeUrl, redirectUrl) {
      const state = testOAuthRedirect(authorizeUrl).searchParams.get("state")!;
      return { type: "success", url: `${redirectUrl}?code=${nextCode}&state=${encodeURIComponent(state)}` };
    },
  };

  const host = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore,
    webBrowser,
    goTrue: createTestGoTrue(),
    transport,
    locks: instrumentedLocks,
    clearImageAndHttpCaches: () => {
      cacheCleared += 1;
    },
  });
  t.after(() => host.destroy());

  // Sign in Alice.
  const aliceRes = await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  assert.equal(aliceRes.status, "signed_in");
  assert.ok(aliceRes.status === "signed_in");
  const alice = aliceRes.account;

  // 1. selectWorkspace races with concurrent OAuth promotion of Bob during disconnect teardown.
  const { attempt: bobAttempt } = host.accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "add-account",
    callbackUrl: MOBILE_CLAIMED_HTTPS_CALLBACK_URL,
  });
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

  const wsRace = host.selectWorkspace("ws-alice-stale");
  await wsDisconnectEntered;

  const bobDone = await host.handleIncomingUrl(
    `${MOBILE_CLAIMED_HTTPS_CALLBACK_URL}?code=bob-2&state=${bobAttempt.state}`,
  );
  assert.equal(bobDone.route, "auth-callback");
  assert.ok(bobDone.route === "auth-callback");
  const bob = bobDone.account;
  assert.equal(host.accounts.getActiveAccount()?.loginId, bob.loginId);

  releaseWsDisconnect();
  transport.onDisconnectHook = null;

  await assert.rejects(
    () => wsRace,
    (err: unknown) => err instanceof ShellAuthError && err.code === "stale_context",
  );
  assert.equal(host.accounts.getActiveAccount()?.loginId, bob.loginId);
  assert.equal(host.accounts.getActiveWorkspaceId(), null, "Alice's workspace must NEVER bleed into Bob's view");

  // 2. switchAccount races with registry lock wait.
  nextCode = "charlie-3";
  const charlieRes = await host.signInWithOAuth({ provider: "google", purpose: "add-account" });
  assert.equal(charlieRes.status, "signed_in");
  assert.ok(charlieRes.status === "signed_in");
  const charlie = charlieRes.account;

  const expectedRegistryLock = shellRegistryLockName(host.accounts.originHash);
  let enteredRegLock!: () => void;
  const regLockEntered = new Promise<void>((resolve) => {
    enteredRegLock = resolve;
  });
  let releaseRegLock!: () => void;
  const regLockGate = new Promise<void>((resolve) => {
    releaseRegLock = resolve;
  });
  let interceptedReg = false;
  onLockWaitHook = async (name) => {
    if (!interceptedReg && name === expectedRegistryLock) {
      interceptedReg = true;
      enteredRegLock();
      await regLockGate;
    }
  };

  const switchRace = host.switchAccount(alice.loginId);
  await regLockEntered;
  onLockWaitHook = null;
  await host.accounts.switchAccount(bob.loginId);
  releaseRegLock();

  await assert.rejects(
    () => switchRace,
    (err: unknown) => err instanceof ShellAuthError && err.code === "stale_context",
  );
  assert.equal(host.accounts.getActiveAccount()?.loginId, bob.loginId);

  // 3. signOut races with slot-lock wait (zero account removal, zero image/HTTP cache clear!).
  const expectedBobSlotLock = shellSlotLockName(host.accounts.originHash, bob.loginId);
  let enteredSlotLock!: () => void;
  const slotLockEntered = new Promise<void>((resolve) => {
    enteredSlotLock = resolve;
  });
  let releaseSlotLock!: () => void;
  const slotLockGate = new Promise<void>((resolve) => {
    releaseSlotLock = resolve;
  });
  let interceptedSlot = false;
  onLockWaitHook = async (name) => {
    if (!interceptedSlot && name === expectedBobSlotLock) {
      interceptedSlot = true;
      enteredSlotLock();
      await slotLockGate;
    }
  };

  const signOutRace = host.signOut(bob.loginId);
  await slotLockEntered;
  onLockWaitHook = null;
  host.accounts.setActiveWorkspace("ws-bob-fresh");
  releaseSlotLock();

  await assert.rejects(
    () => signOutRace,
    (err: unknown) => err instanceof ShellAuthError && err.code === "stale_context",
  );
  assert.equal(cacheCleared, 0, "stale signOut refusal must not clear image/HTTP caches");
  assert.equal(host.accounts.getAccounts().length, 3);
  assert.equal(host.accounts.getActiveAccount()?.loginId, bob.loginId);

  // 4. Phase A parity via shared WorkspaceController (explicitly closing legacy Swift F-06/F-05 gaps).
  await host.switchAccount(alice.loginId);
  await host.selectWorkspace("ws-home");
  const state = host.controller.getState();
  assert.equal(state.todos.length, 3);
  const approvalTodo = state.todos.find((x) => x.todoId === "todo-approval-1")!;
  assert.equal(approvalTodo.kind, "approval");
  assert.equal(approvalTodo.placement, "group_dm");

  // Approval todo decides explicitly via household_todo_decide with base_version (human decision path).
  await host.controller.decideApproval(approvalTodo, "approve", "Verified checks");
  const decideCmd = transport.commandRequests.find((c) => c.command.kind === "household_todo_decide");
  assert.ok(decideCmd, "household_todo_decide command must be sent for approval todos");
  assert.equal(decideCmd.command.decision, "approve");
  assert.equal(decideCmd.command.base_version, 3);

  // Starting a task todo always sends F-09 base_version via household_tool todo_start.
  const taskTodo = state.todos.find((x) => x.todoId === "todo-task-1")!;
  assert.equal(taskTodo.placement, "dm");
  await host.controller.startTodo(taskTodo);
  const startCmd = transport.commandRequests.find(
    (c) => c.command.kind === "household_tool" && c.command.tool === "todo_start",
  );
  assert.ok(startCmd, "todo_start command must be sent");
  assert.equal((startCmd.command.arguments as Record<string, unknown>).base_version, 4);

  // Brain link parsing reuses canonical BRAIN_SLUG_SEPARATORS.
  assert.ok(BRAIN_SLUG_SEPARATORS.length > 0);
  const sampleTopic = `ops${BRAIN_SLUG_SEPARATORS[0]}runbook`;
  const segs = brainLinkSegments(`See ${sampleTopic} now`, [sampleTopic]);
  assert.ok(segs.some((s) => s.topic === sampleTopic));

  // Sign-out-all wipes SecureStore accounts & clears image/HTTP caches.
  await host.signOutAll();
  assert.equal(cacheCleared, 1);
  assert.equal(host.accounts.getAccounts().length, 0);

  // 5. Expo app.json manifest enforces ATS/cleartext-free transport, Universal Links & App Links, and brand hygiene.
  const appJson = JSON.parse(readFileSync(join(SHELL_ROOT, "apps/mobile/app.json"), "utf8")) as {
    expo: {
      scheme: string;
      ios: { bundleIdentifier: string; associatedDomains: string[]; infoPlist: { NSAppTransportSecurity: { NSAllowsArbitraryLoads: boolean } } };
      android: { package: string; usesCleartextTraffic: boolean; intentFilters: Array<{ autoVerify: boolean; data: Array<{ scheme: string; host: string; pathPrefix: string }> }> };
    };
  };
  assert.equal(appJson.expo.scheme, MOBILE_CUSTOM_SCHEME);
  assert.equal(appJson.expo.ios.bundleIdentifier, MOBILE_BUNDLE_ID);
  assert.deepEqual(appJson.expo.ios.associatedDomains, ["applinks:commonswarm.com"]);
  assert.equal(appJson.expo.ios.infoPlist.NSAppTransportSecurity.NSAllowsArbitraryLoads, false);
  assert.equal(appJson.expo.android.package, MOBILE_BUNDLE_ID);
  assert.equal(appJson.expo.android.usesCleartextTraffic, false);
  assert.equal(appJson.expo.android.intentFilters[0]!.autoVerify, true);
  assert.deepEqual(
    appJson.expo.android.intentFilters[0]!.data.map((d) => d.pathPrefix),
    ["/auth/callback", "/invite", "/app"],
  );

  // 6. Plain-text attribution + full shell/ trademark hygiene check.
  assert.match(SHELL_OPEN_SOURCE_ATTRIBUTION.statement, /not affiliated with/i);
  const hygiene = checkShellTrademarkHygiene(SHELL_ROOT);
  assert.equal(hygiene.ok, true, `Hygiene violations: ${JSON.stringify(hygiene.violations)}`);
  assert.ok(charlie.loginId.length > 0);
});

test("Milestone A3 production Expo wiring: registered index.ts entry, expo-secure-store/WebBrowser/Linking native adapters, dismiss clearing, and async delete flush", async (t) => {
  // 1. Verify production entry point & native SDK bindings in source tree.
  const pkgJson = JSON.parse(readFileSync(join(SHELL_ROOT, "apps/mobile/package.json"), "utf8")) as {
    main: string;
    dependencies: Record<string, string>;
  };
  assert.equal(pkgJson.main, "index.ts");
  assert.ok(pkgJson.dependencies["expo"]);
  assert.ok(pkgJson.dependencies["expo-secure-store"]);
  assert.ok(pkgJson.dependencies["expo-web-browser"]);
  assert.ok(pkgJson.dependencies["expo-linking"]);
  assert.ok(pkgJson.dependencies["expo-constants"]);

  const entrySrc = readFileSync(join(SHELL_ROOT, "apps/mobile/index.ts"), "utf8");
  assert.match(entrySrc, /registerRootComponent\s*\(\s*MobileApp\s*\)/);

  const nativeAdaptersSrc = readFileSync(join(SHELL_ROOT, "apps/mobile/src/native-adapters.ts"), "utf8");
  assert.match(nativeAdaptersSrc, /from\s+"expo-secure-store"/);
  assert.match(nativeAdaptersSrc, /from\s+"expo-web-browser"/);
  assert.match(nativeAdaptersSrc, /from\s+"expo-linking"/);
  assert.match(nativeAdaptersSrc, /from\s+"expo-constants"/);

  const appSrc = readFileSync(join(SHELL_ROOT, "apps/mobile/src/App.tsx"), "utf8");
  assert.match(appSrc, /upstream-shims\/App\.tsx/);
  const cloudAuthSrc = readFileSync(
    join(SHELL_ROOT, "apps/mobile/src/upstream-shims/features/cloud/CloudAuthProvider.tsx"),
    "utf8",
  );
  assert.match(cloudAuthSrc, /createProductionMobileHost/);
  assert.match(cloudAuthSrc, /attachLinkingListener/);

  // 2. Exercise createExpoSecureStorePort against real expo-secure-store numeric accessibility constant & async deleteItemAsync.
  const ACCESS_CONSTANT = 2; // numeric expo-secure-store AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY
  const nativeMap = new Map<string, string>();
  const seenAccessibility: number[] = [];
  let deletedAsyncCount = 0;
  let availableFlag = true;
  const mockExpoSecureStore: ExpoSecureStoreModuleLike = {
    AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: ACCESS_CONSTANT,
    async isAvailableAsync() {
      return availableFlag;
    },
    getItem(key, opts) {
      seenAccessibility.push(opts?.keychainAccessible ?? -1);
      return nativeMap.has(key) ? nativeMap.get(key)! : null;
    },
    setItem(key, value, opts) {
      seenAccessibility.push(opts?.keychainAccessible ?? -1);
      nativeMap.set(key, value);
    },
    async deleteItemAsync(key, opts) {
      seenAccessibility.push(opts?.keychainAccessible ?? -1);
      await Promise.resolve();
      nativeMap.delete(key);
      deletedAsyncCount += 1;
    },
  };

  const expoSecurePort = createExpoSecureStorePort(mockExpoSecureStore);
  // Before isAvailableAsync() runs, SecureStore MUST fail closed.
  assert.equal(expoSecurePort.isAvailable(), false);
  const preVerifyCreds = new MobileSecureCredentialStore(expoSecurePort);
  assert.throws(
    () => preVerifyCreds.getItem("commonswarm:shell:v1:accounts:test"),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "secure_store_unavailable",
  );

  // 3. Exercise createExpoWebBrowserPort + createExpoLinkingPort + resolveExpoPublicConfig end-to-end inside MobileHost.
  const cfg = resolveExpoPublicConfig(
    { expoConfig: { extra: { apiUrl: API_URL, mcpOrigin: "https://mcp.commonswarm.com" } } },
    { EXPO_PUBLIC_SUPABASE_ANON_KEY: ANON_KEY },
  );
  assert.equal(cfg.apiUrl, API_URL);
  assert.throws(
    () =>
      resolveExpoPublicConfig(
        { expoConfig: { extra: { apiUrl: API_URL } } },
        { EXPO_PUBLIC_SUPABASE_ANON_KEY: fakeJwt({ role: "service_role", ref: "commonswarm" }) },
      ),
    /service_role/i,
  );

  let nextBrowserType: "success" | "dismiss" = "success";
  let lastOpenedAuthorize = "";
  const expoWebBrowserPort = createExpoWebBrowserPort({
    async openAuthSessionAsync(url, redirectUrl) {
      lastOpenedAuthorize = url;
      const state = testOAuthRedirect(url).searchParams.get("state")!;
      if (nextBrowserType === "dismiss") {
        return { type: "dismiss" };
      }
      return { type: "success", url: `${redirectUrl}?code=alice-expo&state=${encodeURIComponent(state)}` };
    },
  });

  let urlListener: ((ev: { url: string }) => void) | null = null;
  let initialCleared = false;
  let removedListener = false;
  const expoLinkingPort = createExpoLinkingPort({
    async getInitialURL() {
      return "https://commonswarm.com/app?workspace=ws-init&surface=todos";
    },
    addEventListener(_type, handler) {
      urlListener = handler;
      return {
        remove() {
          removedListener = true;
          urlListener = null;
        },
      };
    },
    clearInitialURL() {
      initialCleared = true;
    },
    async openURL() {
      return true;
    },
  });

  // External openURL refuses cleartext http:// and javascript:.
  await assert.rejects(() => expoLinkingPort.openURL!("http://commonswarm.com/docs"));
  await assert.rejects(() => expoLinkingPort.openURL!("javascript:alert(1)"));

  const host = new MobileHost({
    config: cfg,
    secureStore: expoSecurePort,
    supportsClaimedHttpsLinks: true,
    webBrowser: expoWebBrowserPort,
    goTrue: createTestGoTrue(),
    transport: new SpyMobileTransport(),
  });
  t.after(() => host.destroy());

  await host.initialize();
  assert.equal(expoSecurePort.isAvailable(), true);

  const handledOutcomes: MobileDeepLinkOutcome[] = [];
  const rejectedUrls: string[] = [];
  const detach = await host.attachLinkingListener(expoLinkingPort, {
    onHandled: (o) => handledOutcomes.push(o),
    onRejected: (_err, raw) => rejectedUrls.push(raw),
  });
  assert.equal(initialCleared, true, "initial deep link URL must be cleared immediately after dispatch");
  assert.deepEqual(handledOutcomes, [{ route: "app", workspaceId: "ws-init", surface: "todos" }]);

  // Live untrusted deep link arriving via expo-linking is rejected cleanly.
  urlListener!({ url: "https://evil.example/auth/callback?code=evil&state=x" });
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(rejectedUrls, ["https://evil.example/auth/callback?code=evil&state=x"]);

  // Full OAuth sign-in via expo-web-browser persists encrypted slot using numeric AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY.
  const signInRes = await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  assert.equal(signInRes.status, "signed_in");
  assert.ok(nativeMap.size >= 2);
  assert.ok(seenAccessibility.length > 0 && seenAccessibility.every((v) => v === ACCESS_CONSTANT));

  // Browser `dismiss` clears the matching outstanding attempt immediately.
  nextBrowserType = "dismiss";
  const dismissed = await host.signInWithOAuth({ provider: "google", purpose: "add-account" });
  assert.equal(dismissed.status, "cancelled");
  const dismissedState = testOAuthRedirect(lastOpenedAuthorize).searchParams.get("state")!;
  await assert.rejects(
    () => host.handleIncomingUrl(`${MOBILE_CLAIMED_HTTPS_CALLBACK_URL}?code=bob-dismiss&state=${dismissedState}`),
    (err: unknown) => err instanceof ShellAuthError && err.code === "no_outstanding_attempt",
  );

  // Sign-out awaits expo-secure-store deleteItemAsync via flushPendingDeletes() before resolving!
  await host.signOut();
  assert.ok(deletedAsyncCount >= 1, "signOut must flush native deleteItemAsync before resolving");
  assert.equal(host.accounts.getAccounts().length, 0);

  // Unavailable keystore during initialize fails closed cleanly.
  availableFlag = false;
  const unavailableHost = new MobileHost({
    config: cfg,
    secureStore: createExpoSecureStorePort(mockExpoSecureStore),
    webBrowser: expoWebBrowserPort,
    goTrue: createTestGoTrue(),
    transport: new SpyMobileTransport(),
  });
  t.after(() => unavailableHost.destroy());
  await assert.rejects(
    () => unavailableHost.initialize(),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "secure_store_unavailable",
  );

  detach();
  assert.equal(removedListener, true);
});

test("Milestone A3 native delete failure regression: rejected deleteItemAsync while remote logout is pending is observed immediately, retained until flush reports/retries, and never silently succeeds", async (t) => {
  const ACCESS_CONSTANT = 2;
  const nativeMap = new Map<string, string>();
  let failDeletes = true;
  let deleteAttempts = 0;

  let deleteFailedFirstTime!: () => void;
  const firstDeleteRejected = new Promise<void>((resolve) => {
    deleteFailedFirstTime = resolve;
  });

  const failingSecureStore: ExpoSecureStoreModuleLike = {
    AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: ACCESS_CONSTANT,
    async isAvailableAsync() {
      return true;
    },
    getItem(key) {
      return nativeMap.has(key) ? nativeMap.get(key)! : null;
    },
    setItem(key, value) {
      nativeMap.set(key, value);
    },
    async deleteItemAsync(key) {
      deleteAttempts += 1;
      if (failDeletes) {
        if (deleteAttempts === 1) {
          queueMicrotask(() => deleteFailedFirstTime());
        }
        throw new Error("OS keychain locked during delete");
      }
      nativeMap.delete(key);
    },
  };

  let releaseRemoteLogout!: () => void;
  const remoteLogoutGate = new Promise<void>((resolve) => {
    releaseRemoteLogout = resolve;
  });
  let remoteLogoutStarted!: () => void;
  const remoteLogoutEntered = new Promise<void>((resolve) => {
    remoteLogoutStarted = resolve;
  });

  const baseGoTrue = createTestGoTrue();
  const slowLogoutGoTrue: GoTrueAuthPort = {
    ...baseGoTrue,
    async signOutLocal() {
      remoteLogoutStarted();
      await remoteLogoutGate;
      return { revoked: true };
    },
  };

  const unhandledRejections: unknown[] = [];
  const onUnhandled = (reason: unknown) => {
    unhandledRejections.push(reason);
  };
  process.on("unhandledRejection", onUnhandled);
  t.after(() => process.off("unhandledRejection", onUnhandled));

  const webBrowser = createExpoWebBrowserPort({
    async openAuthSessionAsync(url, redirectUrl) {
      const state = testOAuthRedirect(url).searchParams.get("state")!;
      return { type: "success", url: `${redirectUrl}?code=alice-del&state=${encodeURIComponent(state)}` };
    },
  });

  let cacheCleared = 0;
  const host = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: createExpoSecureStorePort(failingSecureStore),
    webBrowser,
    goTrue: slowLogoutGoTrue,
    transport: new SpyMobileTransport(),
    clearImageAndHttpCaches: () => {
      cacheCleared += 1;
    },
  });
  t.after(() => host.destroy());

  await host.initialize();
  await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  assert.ok(nativeMap.size >= 2);

  // Start signOut: deleteItemAsync rejects IMMEDIATELY while remote signOutLocal is still pending!
  const signOutPromise = host.signOut();
  await Promise.all([remoteLogoutEntered, firstDeleteRejected]);
  // Give the microtask/macrotask queue a full turn to catch any unhandled rejection while logout is pending.
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(unhandledRejections.length, 0, "native deleteItemAsync failure while remote logout is pending must NEVER cause an unhandled rejection");

  // Release remote logout: flushPendingDeletes retries once, still fails, retains the failure, and throws!
  releaseRemoteLogout();
  await assert.rejects(
    () => signOutPromise,
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "secure_store_delete_failed",
  );
  assert.equal(cacheCleared, 0, "failed secure deletion must not report clean sign-out completion");
  assert.equal(deleteAttempts, 2, "initial failed delete + one flush retry");

  // Calling flushPendingDeletes again while still failing MUST still fail (failure retained!).
  await assert.rejects(
    () => host.credentials.flushPendingDeletes(),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "secure_store_delete_failed",
  );
  assert.equal(deleteAttempts, 3);

  // Once OS keystore recovers, flushPendingDeletes retries the retained deletion and succeeds cleanly!
  failDeletes = false;
  await host.credentials.flushPendingDeletes();
  assert.equal(deleteAttempts, 4);
  // Subsequent flush is now a clean no-op (zero retained failures).
  await host.credentials.flushPendingDeletes();
  assert.equal(deleteAttempts, 4);
  assert.equal(unhandledRejections.length, 0);
});

test("Phase C mobile store config: eas.json has development/preview/production profiles, HTTPS-only URLs, and zero embedded secrets", () => {
  const raw = readFileSync(join(SHELL_ROOT, "apps/mobile/eas.json"), "utf8");
  const eas = JSON.parse(raw) as {
    cli: { version: string; appVersionSource: string };
    build: Record<string, { env?: Record<string, string>; autoIncrement?: boolean; android?: { buildType?: string } }>;
    submit: { production: { ios: Record<string, unknown>; android: { track: string } } };
  };
  assert.equal(eas.cli.appVersionSource, "remote");
  for (const profile of ["development", "preview", "production"]) {
    const p = eas.build[profile];
    assert.ok(p, `eas.json missing build.${profile}`);
    assert.equal(p.env?.EXPO_PUBLIC_SUPABASE_URL, "https://api.commonswarm.com");
    assert.equal(p.env?.EXPO_PUBLIC_MCP_ORIGIN, "https://mcp.commonswarm.com");
    assert.equal(p.env?.EXPO_PUBLIC_SUPABASE_ANON_KEY, undefined, "anon key stays injected at build time, not hardcoded");
  }
  assert.equal(eas.build.production.autoIncrement, true);
  assert.equal(eas.build.production.android?.buildType, "app-bundle");
  assert.equal(eas.submit.production.android.track, "internal");
  assert.deepEqual(eas.submit.production.ios, {}, "eas.json must never hardcode Apple IDs, Team IDs, or ASC app IDs");
  assert.doesNotMatch(raw, /serviceAccountKeyPath|appleId|ascAppId|appleTeamId|service_role|BEGIN PRIVATE KEY/i);
});

function makeFleetDevice(overrides: Partial<HostDeviceDescriptor> = {}): HostDeviceDescriptor {
  return {
    deviceId: "91000000-0000-4000-8000-000000000001",
    deviceGeneration: 1,
    ownerUserId: "00000000-0000-4000-8000-0000000000a1",
    label: "Mac Studio",
    identityPubEd25519: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    secretBoxPubX25519: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
    secretBoxPubSig:
      "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw==",
    controlKeyEpoch: 1,
    lastSeenAt: "2026-12-06T00:00:00.000Z",
    revokedAt: null,
    capabilities: { providers: ["codex", "gemini"] },
    ...overrides,
  };
}

function makePinnedHost(overrides: Partial<PinnedHostIdentity> = {}): PinnedHostIdentity {
  return {
    deviceId: "91000000-0000-4000-8000-000000000001",
    deviceGeneration: 1,
    identityPubEd25519: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    identityFingerprintSha256: "a4f921c89e3b0000000000000000000000000000000000000000000000000000",
    identitySasFingerprint: "A4F9-21C8-9E3B",
    pinnedAt: "2026-12-05T00:00:00.000Z",
    ...overrides,
  };
}

function makeScheduleTask(overrides: Partial<HostScheduledTask> = {}): HostScheduledTask {
  return {
    id: "sched-1",
    title: "Nightly test suite",
    prompt: "Run unit tests",
    enabled: true,
    schedule: { type: "interval", everyMs: 60 * 60_000 },
    projectId: "proj-1",
    threadId: null,
    threadMode: "new_thread",
    workspaceStrategy: { type: "root" },
    modelSelection: { provider: "codex", model: "gpt-6.2", runtimeMode: "approval-required" },
    runtimeMode: "approval-required",
    interactionMode: "default",
    createdAt: "2026-12-01T00:00:00.000Z",
    updatedAt: "2026-12-06T00:00:00.000Z",
    nextRunAt: "2026-12-06T01:00:00.000Z",
    lastRunAt: "2026-12-05T23:00:00.000Z",
    lastRunStatus: "succeeded",
    lastRunError: null,
    runCount: 5,
    blockedByPolicy: null,
    isReadOnlyWebhook: false,
    ...overrides,
  };
}

function makeWarmResumeThread(
  id: string,
  overrides: Partial<HostThreadSummary> = {},
): HostThreadSummary {
  return {
    threadId: id,
    projectId: "proj-1",
    title: `Thread ${id}`,
    kind: "thread",
    runState: "ready",
    branch: "main",
    settled: false,
    pinned: false,
    hasPendingRequest: false,
    updatedAt: "2026-12-06T12:00:00.000Z",
    modelSelection: {
      provider: "openai",
      model: "gpt-5.4",
      runtimeMode: "approval-required",
    },
    ...overrides,
  };
}

function createSignedInWarmResumeHost(options: {
  readonly networkGetState: () => Promise<{ isConnected: boolean; isInternetReachable: boolean }>;
  readonly directoryDevices: () => readonly HostDeviceDescriptor[];
}) {
  const entries = new Map<string, string>();
  const secureStore: MobileSecureStorePort = {
    isAvailable: () => true,
    isAvailableAsync: async () => true,
    getItem: (k, opts) => {
      assert.equal(opts.keychainAccessible, MOBILE_KEYCHAIN_ACCESSIBILITY);
      return entries.get(k) ?? null;
    },
    setItem: (k, v, opts) => {
      assert.equal(opts.keychainAccessible, MOBILE_KEYCHAIN_ACCESSIBILITY);
      entries.set(k, v);
    },
    deleteItem: (k) => {
      entries.delete(k);
    },
  };

  const host = new MobileHost({
    config: {
      apiUrl: API_URL,
      anonKey: ANON_KEY,
    },
    secureStore,
    prefsStorage: createMemoryKeyValueStorage(),
    webBrowser: {
      openAuthSessionAsync: async () => ({ type: "cancel" }),
    },
    networkAdapter: {
      getNetworkState: options.networkGetState,
      addNetworkStateListener: () => ({ remove() {} }),
      addAppStateListener: () => ({ remove() {} }),
    },
    warmResumeHostTimeoutMs: 120,
    agentDmFetch: (async (url: string | URL) => {
      const urlStr = String(url);
      if (urlStr.includes("my_host_devices")) {
        const devices = options.directoryDevices();
        return new Response(
          JSON.stringify({
            devices: devices.map((d) => ({
              device_id: d.deviceId,
              device_generation: d.deviceGeneration,
              owner_user_id: d.ownerUserId,
              label: d.label,
              identity_pubkey_ed25519: d.identityPubEd25519,
              secret_box_pubkey_x25519: d.secretBoxPubX25519,
              secret_box_pubkey_sig: d.secretBoxPubSig,
              control_key_epoch: d.controlKeyEpoch,
              last_seen_at: d.lastSeenAt,
              revoked_at: d.revokedAt,
              capabilities: d.capabilities ?? {},
              ...(d.pqProtocolFloor !== undefined ? { pq_protocol_floor: d.pqProtocolFloor } : {}),
              ...(d.pqV2
                ? {
                    pq_suite: d.pqV2.suite,
                    pq_identity_key_id: d.pqV2.identityKeyId,
                    pq_identity_pubkey_ml_dsa_65: d.pqV2.identityMlDsa65Pk,
                    pq_kem_key_id: d.pqV2.kemKeyId,
                    pq_kem_pubkey_xwing: d.pqV2.xwingPk,
                    pq_hybrid_fingerprint_sha384: d.pqV2.hybridFingerprintSha384,
                    ...(d.pqV2.attestationCarrier
                      ? { pq_device_attestation_v2: d.pqV2.attestationCarrier }
                      : {}),
                    ...(d.pqV2.devicePublicBundleV2
                      ? { pq_device_public_bundle_v2: d.pqV2.devicePublicBundleV2 }
                      : {}),
                  }
                : {}),
            })),
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (urlStr.includes("my_agent_thread_bindings")) {
        return new Response(JSON.stringify({ bindings: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof globalThis.fetch,
  });

  const fakePinned = {
    loginId: "login-1",
    userId: "00000000-0000-4000-8000-0000000000a1",
    workspaceId: "ws-1",
    viewGeneration: 1,
    isCurrent: (wsId?: string | null) => wsId === undefined || wsId === null || wsId === "ws-1",
  };
  (host.accounts as unknown as { pinContext: () => typeof fakePinned }).pinContext = () =>
    fakePinned;
  (
    host.accounts as unknown as { getValidAccessToken: () => Promise<string> }
  ).getValidAccessToken = async () => fakeJwt({ sub: fakePinned.userId });
  return host;
}

test("security review AgentSheetFenceController.runSafe drops both late successes and late rejections on context switch", async () => {
  const fence = new AgentSheetFenceController({
    contextFenceKey: "acct-a:ws-1:1",
    deviceId: "dev-1:1",
    threadKey: null,
  });

  let rejectStale!: (err: Error) => void;
  const inflightErr = fence.runSafe(
    () =>
      new Promise<string>((_resolve, reject) => {
        rejectStale = reject;
      }),
  );

  fence.updateAnchor({
    contextFenceKey: "acct-b:ws-2:2",
    deviceId: "dev-1:1",
    threadKey: null,
  });

  rejectStale(new Error("Old account token expired"));
  assert.deepEqual(await inflightErr, { status: "stale" });

  const activeErr = await fence.runSafe(async () => {
    throw new Error("Host busy");
  });
  assert.equal(activeErr.status, "error");
});

test("security review target-bound confirmations block Revoke, Unpin, and Schedule Delete when target drifts or account switches mid-flight", async () => {
  const ctxA = "acct-a:ws-1:1";
  const ctxB = "acct-b:ws-2:2";

  const keyV1 = { keyId: "key-1", sasFingerprint: "1111-2222-3333" };
  const keyV2 = { keyId: "key-2", sasFingerprint: "4444-5555-6666" };
  let armedRevoke = armRevokeControlKeyConfirmation(ctxA, keyV1);
  assert.ok(armedRevoke);
  assert.equal(matchesRevokeControlKeyConfirmation(armedRevoke, ctxA, keyV1), true);
  assert.equal(matchesRevokeControlKeyConfirmation(armedRevoke, ctxA, keyV2), false);
  assert.equal(matchesRevokeControlKeyConfirmation(armedRevoke, ctxB, keyV1), false);

  let revokeCalls = 0;
  const revokeDrifted = await executeTargetBoundConfirmation({
    isStillCurrent: () => true,
    isTargetCurrent: () => matchesRevokeControlKeyConfirmation(armedRevoke, ctxA, keyV2),
    onTargetChanged: () => {
      armedRevoke = null;
    },
    mutate: async () => {
      revokeCalls += 1;
    },
  });
  assert.equal(revokeDrifted.status, "target_changed");
  assert.equal(revokeCalls, 0);
  assert.equal(armedRevoke, null);

  armedRevoke = armRevokeControlKeyConfirmation(ctxA, keyV2);
  const revokeFresh = await executeTargetBoundConfirmation({
    isStillCurrent: () => true,
    isTargetCurrent: () => matchesRevokeControlKeyConfirmation(armedRevoke, ctxA, keyV2),
    onTargetChanged: () => {
      armedRevoke = null;
    },
    mutate: async () => {
      revokeCalls += 1;
    },
  });
  assert.equal(revokeFresh.status, "executed");
  assert.equal(revokeCalls, 1);

  const deviceGen1 = makeFleetDevice({ deviceGeneration: 1 });
  const pinnedGen1 = makePinnedHost({ deviceGeneration: 1 });
  const deviceGen2 = makeFleetDevice({ deviceGeneration: 2 });
  const pinnedGen2 = makePinnedHost({ deviceGeneration: 2 });
  const pinnedDifferentSas = makePinnedHost({
    deviceGeneration: 1,
    identitySasFingerprint: "FFFF-EEEE-DDDD",
  });

  let armedUnpin = armUnpinHostConfirmation(ctxA, deviceGen1, pinnedGen1);
  assert.ok(armedUnpin);
  assert.equal(matchesUnpinHostConfirmation(armedUnpin, ctxA, deviceGen1, pinnedGen1), true);
  assert.equal(matchesUnpinHostConfirmation(armedUnpin, ctxA, deviceGen2, pinnedGen2), false);
  assert.equal(matchesUnpinHostConfirmation(armedUnpin, ctxA, deviceGen1, pinnedDifferentSas), false);
  assert.equal(matchesUnpinHostConfirmation(armedUnpin, ctxB, deviceGen1, pinnedGen1), false);

  let unpinCalls = 0;
  const unpinDrifted = await executeTargetBoundConfirmation({
    isStillCurrent: () => true,
    isTargetCurrent: () => matchesUnpinHostConfirmation(armedUnpin, ctxA, deviceGen2, pinnedGen2),
    onTargetChanged: () => {
      armedUnpin = null;
    },
    mutate: async () => {
      unpinCalls += 1;
    },
  });
  assert.equal(unpinDrifted.status, "target_changed");
  assert.equal(unpinCalls, 0);
  assert.equal(armedUnpin, null);

  const taskV1 = makeScheduleTask({ id: "sched-1", updatedAt: "2026-12-06T00:00:00.000Z" });
  const taskV2 = makeScheduleTask({ id: "sched-1", updatedAt: "2026-12-06T00:05:00.000Z" });
  let armedDelete = armDeleteScheduleConfirmation(ctxA, deviceGen1, taskV1);
  assert.ok(armedDelete);
  assert.equal(matchesDeleteScheduleConfirmation(armedDelete, ctxA, deviceGen1, taskV1), true);
  assert.equal(matchesDeleteScheduleConfirmation(armedDelete, ctxA, deviceGen1, taskV2), false);
  assert.equal(matchesDeleteScheduleConfirmation(armedDelete, ctxA, deviceGen2, taskV1), false);
  assert.equal(matchesDeleteScheduleConfirmation(armedDelete, ctxB, deviceGen1, taskV1), false);

  let deleteCalls = 0;
  const deleteDrifted = await executeTargetBoundConfirmation({
    isStillCurrent: () => true,
    isTargetCurrent: () => matchesDeleteScheduleConfirmation(armedDelete, ctxA, deviceGen1, taskV2),
    onTargetChanged: () => {
      armedDelete = null;
    },
    mutate: async () => {
      deleteCalls += 1;
    },
  });
  assert.equal(deleteDrifted.status, "target_changed");
  assert.equal(deleteCalls, 0);
  assert.equal(armedDelete, null);

  // Async account-switch race during in-flight readback must abort before mutating.
  const fence = new AgentSheetFenceController({
    contextFenceKey: ctxA,
    deviceId: null,
    threadKey: null,
  });
  let armedRaceUnpin = armUnpinHostConfirmation(ctxA, deviceGen1, pinnedGen1);
  let resolveListPinned!: (pins: readonly PinnedHostIdentity[]) => void;
  let raceUnpinMutateCalls = 0;

  const pendingUnpin = executeTargetBoundConfirmation({
    isStillCurrent: () => fence.getAnchor().contextFenceKey === armedRaceUnpin?.contextFenceKey,
    isTargetCurrent: async () => {
      const pins = await new Promise<readonly PinnedHostIdentity[]>((resolve) => {
        resolveListPinned = resolve;
      });
      return matchesUnpinHostConfirmation(
        armedRaceUnpin,
        fence.getAnchor().contextFenceKey,
        deviceGen1,
        pins[0] ?? null,
      );
    },
    onTargetChanged: () => {
      armedRaceUnpin = null;
    },
    mutate: async () => {
      raceUnpinMutateCalls += 1;
    },
  });

  fence.updateAnchor({ contextFenceKey: ctxB, deviceId: null, threadKey: null });
  resolveListPinned([pinnedGen1]);

  const raceUnpinResult = await pendingUnpin;
  assert.equal(raceUnpinResult.status, "target_changed");
  assert.equal(raceUnpinMutateCalls, 0);
  assert.equal(armedRaceUnpin, null);
});

test("security review MobileHost.unpinHostDevice and revokeClientControlKey reject stale expectedContext after account switch", async () => {
  const sharedDeviceId = "91000000-0000-4000-8000-000000000001";
  const userA = "00000000-0000-4000-8000-0000000000a1";
  const userB = "00000000-0000-4000-8000-0000000000b2";
  const wsA = "10000000-0000-4000-8000-000000000001";
  const wsB = "10000000-0000-4000-8000-000000000002";

  const entries = new Map<string, string>();
  const secureStore: MobileSecureStorePort = {
    isAvailable: () => true,
    isAvailableAsync: async () => true,
    getItem: (k, opts) => {
      assert.equal(opts.keychainAccessible, MOBILE_KEYCHAIN_ACCESSIBILITY);
      return entries.get(k) ?? null;
    },
    setItem: (k, v, opts) => {
      assert.equal(opts.keychainAccessible, MOBILE_KEYCHAIN_ACCESSIBILITY);
      entries.set(k, v);
    },
    deleteItem: (k) => {
      entries.delete(k);
    },
  };

  let signInCount = 0;
  let fetchCalls = 0;
  const host = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore,
    webBrowser: {
      async openAuthSessionAsync(url, redirectUrl) {
        const state = testOAuthRedirect(url).searchParams.get("state") ?? "";
        return { type: "success", url: `${redirectUrl}?code=c&state=${encodeURIComponent(state)}` };
      },
    },
    goTrue: {
      buildPkceAuthorizeUrl: testAuthorizeBuilder(API_URL),
      async exchangePkceCode() {
        signInCount += 1;
        const isFirst = signInCount === 1;
        return {
          accessToken: fakeJwt({ sub: isFirst ? userA : userB }),
          refreshToken: isFirst ? "ref-a" : "ref-b",
          expiresAt: Math.floor(Date.now() / 1000) + 3600,
          user: {
            id: isFirst ? userA : userB,
            email: isFirst ? "a@example.test" : "b@example.test",
            displayName: isFirst ? "Account A" : "Account B",
          },
        };
      },
      async verifyUser() {
        const isFirst = signInCount === 1;
        return {
          id: isFirst ? userA : userB,
          email: isFirst ? "a@example.test" : "b@example.test",
          displayName: isFirst ? "Account A" : "Account B",
        };
      },
      async refreshSession() {
        return {
          accessToken: fakeJwt({ sub: userB }),
          refreshToken: "ref-b",
          expiresAt: Math.floor(Date.now() / 1000) + 3600,
          user: { id: userB, email: "b@example.test", displayName: "Account B" },
        };
      },
      async signOutLocal() {
        return { revoked: true };
      },
    },
    transport: {
      getCapabilities: () => ({
        supportsCloudWorkspaces: true,
        supportsRealtimeSignals: false,
        supportsLocalWorktrees: false,
        supportsInlineDiffs: true,
        supportsTerminal: false,
        supportsAcpProviders: false,
      }),
      connect: async () => {},
      disconnect: async () => {},
      read: async (pinned, req) => {
        if (req.resource === "workspaces") {
          const isA = pinned.userId === userA;
          return {
            workspaces: [
              { workspace_id: isA ? wsA : wsB, name: isA ? "WS A" : "WS B", role: "owner" },
            ],
          } as never;
        }
        return {} as never;
      },
      command: async () => ({ status: "committed" }) as never,
      subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
    },
    agentDmFetch: (async () => {
      fetchCalls += 1;
      return { ok: true, status: 200, json: async () => ({}), text: async () => "{}" } as Response;
    }) as typeof globalThis.fetch,
  });

  try {
    await host.initialize();
    await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
    await host.controller.loadAccountOverview();
    await host.selectWorkspace(wsA);

    const pinnedCtxA = host.accounts.pinContext();
    assert.ok(pinnedCtxA);
    assert.equal(pinnedCtxA.userId, userA);

    await host.controlKeys.putPinnedHost(
      resolveControlKeyScope(API_URL, userA),
      makePinnedHost({ deviceId: sharedDeviceId }),
    );
    await host.controlKeys.putPinnedHost(
      resolveControlKeyScope(API_URL, userB),
      makePinnedHost({ deviceId: sharedDeviceId }),
    );

    await host.signInWithOAuth({ provider: "google", purpose: "add-account" });
    await host.controller.loadAccountOverview();
    await host.selectWorkspace(wsB);
    assert.equal(host.getAuthStateSnapshot().activeAccount?.userId, userB);

    await assert.rejects(
      () => host.unpinHostDevice(sharedDeviceId, { expectedContext: pinnedCtxA }),
      /stale_context|changed/i,
    );
    await assert.rejects(
      () =>
        host.unpinHostDevice(sharedDeviceId, {
          expectedContext: { loginId: pinnedCtxA.loginId, workspaceId: wsA },
        }),
      /stale_context|changed/i,
    );

    const pinsOnB = await host.listPinnedHosts();
    assert.equal(pinsOnB.length, 1);
    assert.equal(pinsOnB[0]!.deviceId, sharedDeviceId);

    await assert.rejects(
      () =>
        host.revokeClientControlKey("00000000-0000-4000-8000-000000000099", {
          expectedContext: pinnedCtxA,
        }),
      /stale_context|changed/i,
    );
    await assert.rejects(
      () =>
        host.revokeClientControlKey("00000000-0000-4000-8000-000000000099", {
          expectedContext: { loginId: pinnedCtxA.loginId, workspaceId: wsA },
        }),
      /stale_context|changed/i,
    );
    assert.equal(fetchCalls, 0);

    assert.deepEqual(await host.listPinnedHosts({ expectedContext: pinnedCtxA }), []);
    assert.equal(await host.getLocalControlKey({ expectedContext: pinnedCtxA }), null);
  } finally {
    host.destroy();
  }
});

test("Warm resume: security-field mutations force host directory & pin refresh even when lastSeenAt is unchanged", async (t) => {
  const FIXED_SEEN = "2026-12-06T12:00:00.000Z";
  const FP_96_A = "a".repeat(96);
  const FP_96_B = "b".repeat(96);
  const makeFullPqV2 = (overrides: Partial<NonNullable<HostDeviceDescriptor["pqV2"]>> = {}) => ({
    v: 2 as const,
    suite: "ed25519+ml-dsa-65" as const,
    identityKeyId: "id-k1",
    identityMlDsa65Pk: "mldsa-pk-1",
    kemKeyId: "kem-k1",
    xwingPk: "xwing-pk-1",
    hybridFingerprintSha384: FP_96_A,
    attestationCarrier: { version: 2, controlKeyEpoch: 1, sigEd25519: "att-ed-1", sigMlDsa65: "att-ml-1" },
    ...overrides,
  });

  const baseDev = makeFleetDevice({
    deviceId: "91000000-0000-4000-8000-0000000000aa",
    lastSeenAt: FIXED_SEEN,
    pqProtocolFloor: 1,
    pqV2: makeFullPqV2(),
  });

  assert.equal(reconcileHostDirectorySnapshot([baseDev], [{ ...baseDev, pqV2: makeFullPqV2() }]).rebuilt, false);
  assert.equal(
    reconcileHostDirectorySnapshot([baseDev], [{ ...baseDev, controlKeyEpoch: 2 }]).rebuilt,
    true,
  );
  assert.equal(
    reconcileHostDirectorySnapshot([baseDev], [{ ...baseDev, pqProtocolFloor: 2 }]).rebuilt,
    true,
  );

  const basePin = makePinnedHost({
    deviceId: "91000000-0000-4000-8000-0000000000aa",
    pinnedAt: FIXED_SEEN,
    protocolFloor: 1,
    legacyPin: true,
    pqV2: {
      suite: "ed25519+ml-dsa-65",
      identityKeyId: "id-k1",
      identityClassicalPk: baseDev.identityPubEd25519,
      identityMlDsa65Pk: "mldsa-pk-1",
      kemKeyId: "kem-k1",
      xwingPk: "xwing-pk-1",
      hybridFingerprintSha384: FP_96_A,
      hybridSasFingerprint: "AAAA-BBBB",
      controlKeyEpoch: 1,
      attestedExpiresAtMs: 1_900_000_000_000,
    },
  });
  const upgradedPin: PinnedHostIdentity = {
    ...basePin,
    protocolFloor: 2,
    legacyPin: false,
    pqV2: { ...basePin.pqV2!, kemKeyId: "kem-k2", xwingPk: "xwing-pk-2" },
  };
  assert.equal(reconcilePinnedHostSnapshot([basePin], [{ ...basePin, pqV2: { ...basePin.pqV2! } }]).rebuilt, false);
  const pinUpgradeRes = reconcilePinnedHostSnapshot([basePin], [upgradedPin]);
  assert.equal(pinUpgradeRes.rebuilt, true);
  assert.equal(pinUpgradeRes.pinnedHosts[0]!.protocolFloor, 2);

  let currentDevice = baseDev;
  const host = createSignedInWarmResumeHost({
    networkGetState: async () => ({ isConnected: true, isInternetReachable: true }),
    directoryDevices: () => [currentDevice],
  });
  t.after(async () => {
    await host.destroy();
  });

  const s1 = await host.resumeAfterDrop({ targetDeviceIds: [] });
  assert.equal(s1.status, "resumed");
  assert.equal(s1.devices[0]!.controlKeyEpoch, 1);

  currentDevice = { ...baseDev, controlKeyEpoch: 3 };
  const s2 = await host.resumeAfterDrop({ targetDeviceIds: [] });
  assert.equal(s2.directoryRebuilt, true);
  assert.equal(s2.devices[0]!.controlKeyEpoch, 3);

  currentDevice = {
    ...currentDevice,
    secretBoxPubX25519: "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=",
    secretBoxPubSig:
      "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE==",
  };
  const s3 = await host.resumeAfterDrop({ targetDeviceIds: [] });
  assert.equal(s3.directoryRebuilt, true);

  currentDevice = { ...currentDevice, pqProtocolFloor: 2 };
  const s4 = await host.resumeAfterDrop({ targetDeviceIds: [] });
  assert.equal(s4.directoryRebuilt, true);
  assert.equal(s4.devices[0]!.pqProtocolFloor, 2);

  currentDevice = {
    ...currentDevice,
    pqV2: makeFullPqV2({
      kemKeyId: "kem-k3",
      xwingPk: "xwing-pk-3",
      hybridFingerprintSha384: FP_96_B,
      attestationCarrier: { version: 2, controlKeyEpoch: 3, sigEd25519: "att-ed-3", sigMlDsa65: "att-ml-3" },
    }),
  };
  const s5 = await host.resumeAfterDrop({ targetDeviceIds: [] });
  assert.equal(s5.directoryRebuilt, true);
  assert.equal(s5.devices[0]!.pqV2?.kemKeyId, "kem-k3");
});

test("Warm resume: context-fenced summary returns null synchronously on A -> B switch and offline sign-out", async (t) => {
  const ownerA = "00000000-0000-4000-8000-0000000000a1";
  const ownerB = "00000000-0000-4000-8000-0000000000b2";
  const devAId = "91000000-0000-4000-8000-0000000000a1";
  let networkOnline = true;
  let activeCtx: {
    loginId: string;
    userId: string;
    workspaceId: string;
    viewGeneration: number;
  } | null = {
    loginId: "login-A",
    userId: ownerA,
    workspaceId: "ws-A",
    viewGeneration: 1,
  };

  const devA = makeFleetDevice({ deviceId: devAId, ownerUserId: ownerA, label: "Host A" });
  const host = createSignedInWarmResumeHost({
    networkGetState: async () => ({
      isConnected: networkOnline,
      isInternetReachable: networkOnline,
    }),
    directoryDevices: () => (activeCtx?.userId === ownerA ? [devA] : []),
  });
  t.after(async () => {
    await host.destroy();
  });

  (host.accounts as unknown as { pinContext: () => unknown }).pinContext = () => {
    const snap = activeCtx;
    if (!snap) return null;
    return {
      loginId: snap.loginId,
      userId: snap.userId,
      workspaceId: snap.workspaceId,
      viewGeneration: snap.viewGeneration,
      isCurrent: (wsId?: string | null) =>
        activeCtx !== null &&
        activeCtx.loginId === snap.loginId &&
        activeCtx.viewGeneration === snap.viewGeneration &&
        (wsId === undefined || wsId === null || activeCtx.workspaceId === wsId),
    };
  };

  const resA = await host.resumeAfterDrop({
    targetDeviceIds: [devAId],
    reconnectHost: async () => {},
    readHostThreads: () => [makeWarmResumeThread("thr-secret-A", { title: "Secret A Thread" })],
  });
  assert.equal(resA.status, "resumed");
  assert.equal(resA.contextFenceKey, "login-A:ws-A:1");
  assert.equal(host.getLastWarmResumeSummary()?.contextFenceKey, "login-A:ws-A:1");

  const stateA = writeContextFencedWarmResume("login-A:ws-A:1", resA);
  assert.equal(readContextFencedWarmResume(stateA, "login-A:ws-A:1"), resA);
  assert.equal(readContextFencedWarmResume(stateA, "login-B:ws-B:2"), null);
  assert.equal(readContextFencedWarmResume(stateA, ""), null);
  assert.equal(writeContextFencedWarmResume("login-B:ws-B:2", resA).summary, null);

  networkOnline = false;
  activeCtx = { loginId: "login-B", userId: ownerB, workspaceId: "ws-B", viewGeneration: 2 };
  assert.equal(host.getLastWarmResumeSummary(), null);

  const offlineResB = await host.resumeAfterDrop({ targetDeviceIds: [] });
  assert.equal(offlineResB.status, "offline");
  assert.equal(offlineResB.contextFenceKey, "login-B:ws-B:2");
  assert.deepEqual(offlineResB.devices, []);
  assert.deepEqual(offlineResB.pinnedHosts, []);
  assert.deepEqual(offlineResB.threadsByDevice, {});

  networkOnline = true;
  activeCtx = { loginId: "login-A", userId: ownerA, workspaceId: "ws-A", viewGeneration: 3 };
  const resA2 = await host.resumeAfterDrop({
    targetDeviceIds: [devAId],
    reconnectHost: async () => {},
    readHostThreads: () => [makeWarmResumeThread("thr-secret-A2", { title: "Secret A2" })],
  });
  assert.equal(resA2.status, "resumed");
  assert.equal(host.getLastWarmResumeSummary()?.contextFenceKey, "login-A:ws-A:3");

  networkOnline = false;
  activeCtx = null;
  assert.equal(host.getLastWarmResumeSummary(), null);
});
