import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import {
  accountsStorageKey as legacyAccountsStorageKey,
  sessionStorageKeyForDeployment as legacySessionStorageKey,
  slotStorageKey as legacySlotStorageKey,
} from "../../shared/browser-session/index.ts";
import { BRAIN_SLUG_SEPARATORS as SITE_BRAIN_SEPARATORS } from "../../site/src/lib/brain-links.ts";
import {
  BRAIN_SLUG_SEPARATORS,
  buildShellProductionCsp,
  FILE_CONTENT_WARNING,
  MAX_SIGNED_IN_ACCOUNTS,
  SHELL_OPEN_SOURCE_ATTRIBUTION,
  shellAccountsStorageKey,
  shellSlotStorageKey,
  SIGN_IN_ATTEMPT_TTL_MS,
  validatePublicShellConfig,
} from "../packages/contracts/src/index.ts";
import {
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  deploymentOriginHash,
  derivePkceS256Challenge,
  scrubAuthCallbackUrl,
  ShellAccountManager,
  ShellAuthError,
} from "../packages/runtime/src/index.ts";
import { DirectGoTrueAuth } from "../packages/cloud-transport/src/index.ts";

function makeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.signature`;
}

const ANON_JWT = makeJwt({ role: "anon", iss: "commonswarm" });
const SERVICE_ROLE_JWT = makeJwt({ role: "service_role", iss: "commonswarm" });
const API_URL = "https://api.commonswarm.com";
const MCP_ORIGIN = "https://mcp.commonswarm.com";
const CALLBACK_URL = "https://staging.commonswarm.com/auth/callback";

test("Milestone A0 contracts: public anon-key enforcement, strict CSP, shared separators/warning, and namespace isolation", () => {
  const cfg = validatePublicShellConfig({ apiUrl: API_URL, anonKey: ANON_JWT, mcpOrigin: MCP_ORIGIN });
  assert.equal(cfg.apiUrl, API_URL);
  assert.equal(cfg.mcpOrigin, MCP_ORIGIN);

  // Refuses service_role JWT, non-anon role, non-JWT, non-HTTPS, embedded credentials
  assert.throws(() => validatePublicShellConfig({ apiUrl: API_URL, anonKey: SERVICE_ROLE_JWT }), /role=anon/);
  assert.throws(() => validatePublicShellConfig({ apiUrl: API_URL, anonKey: makeJwt({ role: "authenticated" }) }), /role=anon/);
  assert.throws(() => validatePublicShellConfig({ apiUrl: API_URL, anonKey: "not-a-jwt" }), /valid JWT/);
  assert.throws(() => validatePublicShellConfig({ apiUrl: "http://api.commonswarm.com", anonKey: ANON_JWT }), /https:\/\//);
  assert.throws(() => validatePublicShellConfig({ apiUrl: "https://user:pass@api.commonswarm.com", anonKey: ANON_JWT }), /credentials/);

  // Strict CSP has zero unsafe-inline / unsafe-eval, path-scoped storage img-src, and exact connect-src
  const csp = buildShellProductionCsp(cfg);
  assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/i);
  assert.match(csp, /default-src 'self'/);
  assert.match(csp, /img-src 'self' blob: data: https:\/\/api\.commonswarm\.com\/storage\/v1\/object\/sign\/;/);
  assert.match(csp, /connect-src 'self' https:\/\/api\.commonswarm\.com wss:\/\/api\.commonswarm\.com https:\/\/mcp\.commonswarm\.com/);
  assert.match(csp, /frame-ancestors 'none'/);

  // Single-sourced invariants match site/ verbatim
  assert.equal(BRAIN_SLUG_SEPARATORS, SITE_BRAIN_SEPARATORS);
  assert.match(FILE_CONTENT_WARNING, /unverified client declarations/);
  assert.match(SHELL_OPEN_SOURCE_ATTRIBUTION.statement, /independent product and is not affiliated with, endorsed by, or maintained by/i);

  // Versioned shell storage namespace never collides with live site/ /app keys
  const originHash = deploymentOriginHash(API_URL);
  const loginId = randomUUID();
  assert.notEqual(shellAccountsStorageKey(originHash), legacyAccountsStorageKey(originHash));
  assert.notEqual(shellSlotStorageKey(originHash, loginId), legacySlotStorageKey(originHash, loginId));
  assert.notEqual(shellSlotStorageKey(originHash, loginId), legacySessionStorageKey(API_URL));
});

test("Milestone A0 auth core: S256 PKCE OAuth single-use binding, negative callback guards, provider-token stripping, F-05 workspace clearing, and sign-out fencing", async () => {
  let clockMs = Date.parse("2026-11-30T10:00:00Z");
  const storage = createMemoryKeyValueStorage();
  const locks = createInProcessLockPort();
  const loggedOutTokens: string[] = [];
  const nextUsers = new Map<string, { id: string; email: string; displayName: string; verifyId?: string }>();
  let holdExchangeRelease: () => void = () => {};
  let holdExchangeArmed = false;

  const goTrue = new DirectGoTrueAuth({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    fetcher: (async (url, init) => {
      const target = new URL(String(url));
      if (target.pathname === "/auth/v1/token" && target.searchParams.get("grant_type") === "pkce") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { auth_code: string; code_verifier: string };
        if (holdExchangeArmed) {
          holdExchangeArmed = false;
          await new Promise<void>((resolve) => {
            holdExchangeRelease = resolve;
          });
        }
        const entry = nextUsers.get(body.auth_code);
        if (!entry) {
          return Response.json({ error: "invalid_grant", error_description: "unknown code" }, { status: 400 });
        }
        return Response.json({
          access_token: makeJwt({ sub: entry.id, session_id: `sess-${body.auth_code}` }),
          refresh_token: `rt-${body.auth_code}`,
          expires_at: Math.floor(clockMs / 1000) + 3600,
          // Upstream provider tokens MUST be stripped and never persisted!
          provider_token: "gho_secret_upstream_token",
          provider_refresh_token: "ghr_secret_upstream_refresh",
          user: { id: entry.id, email: entry.email, user_metadata: { full_name: entry.displayName } },
        });
      }
      if (target.pathname === "/auth/v1/user") {
        const authHeader = new Headers(init?.headers).get("authorization") ?? "";
        const jwt = authHeader.replace(/^Bearer\s+/i, "");
        const payload = JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString("utf8")) as { sub: string };
        const matched = [...nextUsers.values()].find((u) => u.id === payload.sub);
        return Response.json({
          id: matched?.verifyId ?? payload.sub,
          email: matched?.email ?? "unknown@example.test",
          user_metadata: { full_name: matched?.displayName ?? "User" },
        });
      }
      if (target.pathname === "/auth/v1/logout") {
        assert.equal(target.searchParams.get("scope"), "local", "sign-out must use scope=local");
        const authHeader = new Headers(init?.headers).get("authorization") ?? "";
        loggedOutTokens.push(authHeader.replace(/^Bearer\s+/i, ""));
        return new Response(null, { status: 204 });
      }
      return Response.json({ error: "not_found" }, { status: 404 });
    }) as typeof fetch,
  });

  const INVITE_CALLBACK_URL = "https://staging.commonswarm.com/invite";
  const manager = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    goTrue,
    storage,
    locks,
    now: () => clockMs,
    registeredCallbackUrls: [CALLBACK_URL, INVITE_CALLBACK_URL],
  });

  // 1. Refuse unregistered callback endpoint before launching browser
  assert.throws(
    () => manager.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: "https://evil.example/cb" }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "unregistered_callback",
  );

  // 2. Begin S256 PKCE sign-in for Account A and verify authorize URL carries S256 challenge
  const userA = { id: randomUUID(), email: "a@example.test", displayName: "Alice" };
  nextUsers.set("code-a", userA);
  const { attempt: attemptA, authorizeUrl } = manager.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: CALLBACK_URL,
  });
  const authUrl = new URL(authorizeUrl);
  assert.equal(authUrl.origin, API_URL);
  assert.equal(authUrl.searchParams.get("code_challenge_method"), "s256");
  assert.equal(authUrl.searchParams.get("code_challenge"), derivePkceS256Challenge(attemptA.pkceVerifier));
  // Real GoTrue drops top-level `state`; client CSRF state must be embedded inside `redirect_to`.
  assert.equal(authUrl.searchParams.get("state"), null);
  const redirectTarget = new URL(authUrl.searchParams.get("redirect_to") ?? "");
  assert.equal(`${redirectTarget.origin}${redirectTarget.pathname}`, CALLBACK_URL);
  assert.equal(redirectTarget.searchParams.get("state"), attemptA.state);

  // 3. Negative callback checks before consuming attemptA
  await assert.rejects(
    manager.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}#access_token=stolen&refresh_token=stolen` }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "forbidden_bearer_fragment",
  );
  await assert.rejects(
    manager.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}?token_hash=abc&type=recovery` }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "forbidden_callback_param",
  );
  await assert.rejects(
    manager.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}?code=code-a&state=wrong-state` }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "state_mismatch",
  );
  await assert.rejects(
    manager.completeOAuthCallback({ rawCallbackUrl: `https://other.commonswarm.com/auth/callback?code=code-a&state=${attemptA.state}` }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "unregistered_callback",
  );
  await assert.rejects(
    manager.completeOAuthCallback({ rawCallbackUrl: `${INVITE_CALLBACK_URL}?code=code-a&state=${attemptA.state}` }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "callback_endpoint_mismatch",
  );

  // 4. Valid callback completes sign-in, scrubs URL, and strips upstream provider tokens
  const validCallback = `${CALLBACK_URL}?code=code-a&state=${attemptA.state}#ignored=1`;
  const scrubbedCheck = scrubAuthCallbackUrl(validCallback);
  assert.equal(scrubbedCheck.cleanUrl, CALLBACK_URL);
  assert.equal(scrubbedCheck.hadAuthParams, true);

  const signedInA = await manager.completeOAuthCallback({ rawCallbackUrl: validCallback });
  assert.equal(signedInA.account.userId, userA.id);
  assert.equal(signedInA.scrubbedUrl, CALLBACK_URL);
  const rawSlotA = storage.getItem(shellSlotStorageKey(manager.originHash, signedInA.account.loginId)) ?? "";
  assert.ok(!rawSlotA.includes("gho_secret_upstream_token"), "upstream provider_token must never be persisted");
  assert.ok(!rawSlotA.includes("ghr_secret_upstream_refresh"), "upstream provider_refresh_token must never be persisted");

  // 5. Replaying the exact same callback URL fails closed (single-use attempt already consumed)
  await assert.rejects(
    manager.completeOAuthCallback({ rawCallbackUrl: validCallback }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "no_outstanding_attempt",
  );

  // 6. Expired attempt is rejected
  const { attempt: expiredAttempt } = manager.beginOAuthSignIn({
    provider: "google",
    purpose: "add-account",
    callbackUrl: CALLBACK_URL,
  });
  clockMs += SIGN_IN_ATTEMPT_TTL_MS + 1;
  await assert.rejects(
    manager.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}?code=code-a&state=${expiredAttempt.state}` }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "attempt_expired",
  );

  // 7. Superseded attempt (starting attempt 2 invalidates attempt 1)
  const { attempt: oldAttempt } = manager.beginOAuthSignIn({
    provider: "github",
    purpose: "add-account",
    callbackUrl: CALLBACK_URL,
  });
  const userB = { id: randomUUID(), email: "b@example.test", displayName: "Bob" };
  nextUsers.set("code-b", userB);
  const { attempt: attemptB } = manager.beginOAuthSignIn({
    provider: "github",
    purpose: "add-account",
    callbackUrl: CALLBACK_URL,
  });
  await assert.rejects(
    manager.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}?code=code-b&state=${oldAttempt.state}` }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "state_mismatch",
  );

  // 8. F-05 invariant: selecting ws-A under Account A, then adding Account B clears activeWorkspaceId = null
  //    and invalidates Account A's PinnedAccountContext!
  const wsA = randomUUID();
  manager.setActiveWorkspace(wsA);
  const pinnedA = manager.pinContext();
  assert.ok(pinnedA && pinnedA.isCurrent(wsA));

  const signedInB = await manager.completeOAuthCallback({
    rawCallbackUrl: `${CALLBACK_URL}?code=code-b&state=${attemptB.state}`,
  });
  assert.equal(signedInB.account.userId, userB.id);
  assert.equal(manager.getActiveWorkspaceId(), null, "promoting new account must clear activeWorkspaceId");
  assert.equal(pinnedA.isCurrent(wsA), false, "Account A pinned context must be invalidated");

  // 9. Select ws-B under Account B, then sign out Account B (scope=local) -> promotes Account A & clears activeWorkspaceId
  const wsB = randomUUID();
  manager.setActiveWorkspace(wsB);
  const pinnedB = manager.pinContext();
  assert.ok(pinnedB && pinnedB.isCurrent(wsB));

  const signOutB = await manager.signOut(signedInB.account.loginId);
  assert.equal(signOutB.scope, "local");
  assert.equal(signOutB.remoteRevoked, true);
  assert.equal(signOutB.nextActiveLoginId, signedInA.account.loginId);
  assert.equal(manager.getActiveWorkspaceId(), null, "active departure/promotion must clear activeWorkspaceId");
  assert.equal(pinnedB.isCurrent(wsB), false);
  assert.equal(storage.getItem(shellSlotStorageKey(manager.originHash, signedInB.account.loginId)), null);
  assert.equal(loggedOutTokens.length, 1);

  // 10. signOutAll() fences an in-flight OAuth sign-in that finishes after signOutAll()!
  const userC = { id: randomUUID(), email: "c@example.test", displayName: "Carol" };
  nextUsers.set("code-c", userC);
  const { attempt: attemptC } = manager.beginOAuthSignIn({
    provider: "github",
    purpose: "add-account",
    callbackUrl: CALLBACK_URL,
  });
  holdExchangeArmed = true;
  const inFlightC = manager.completeOAuthCallback({
    rawCallbackUrl: `${CALLBACK_URL}?code=code-c&state=${attemptC.state}`,
  });
  // Wait a microtask so exchangePkceCode is paused mid-flight, then trigger signOutAll()
  await new Promise((r) => setTimeout(r, 10));
  const outAll = await manager.signOutAll();
  assert.equal(outAll.allSignOutGen, 2);
  assert.equal(manager.getAccounts().length, 0);
  holdExchangeRelease();
  await assert.rejects(
    inFlightC,
    (err: unknown) => err instanceof ShellAuthError && err.code === "fenced_by_sign_out_all",
  );
  assert.equal(manager.getAccounts().length, 0, "fenced sign-in must not resurrect after signOutAll");

  // 11. MAX_SIGNED_IN_ACCOUNTS cap is enforced
  for (let i = 0; i < MAX_SIGNED_IN_ACCOUNTS; i += 1) {
    await manager.commitSignedInSession({
      accessToken: makeJwt({ sub: `u-${i}` }),
      refreshToken: `rt-${i}`,
      expiresAt: Math.floor(clockMs / 1000) + 3600,
      user: { id: randomUUID(), email: `u${i}@example.test`, displayName: `User ${i}` },
    });
  }
  await assert.rejects(
    manager.commitSignedInSession({
      accessToken: makeJwt({ sub: "overflow" }),
      refreshToken: "rt-overflow",
      expiresAt: Math.floor(clockMs / 1000) + 3600,
      user: { id: randomUUID(), email: "overflow@example.test", displayName: "Overflow" },
    }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "account_limit_reached",
  );
});

test("Milestone A0 security review regressions: empty callback allowlist fails closed, web ingress scrubs URL synchronously before awaits & on rejections, and stale loginGeneration is fenced at locked write (including after slot-lock wait)", async () => {
  const clockMs = Date.parse("2026-11-30T10:00:00Z");
  const storage = createMemoryKeyValueStorage();
  const baseLocks = createInProcessLockPort();
  const loggedOutTokens: string[] = [];
  const users = new Map<string, { id: string; email: string; displayName: string }>();

  let visibleUrl = "";
  let urlObservedDuringExchange = "";
  let replaceStateCalls: string[] = [];
  let holdExchange = false;
  let releaseExchange: () => void = () => {};
  let holdSlotLockOnce = false;
  let onSlotLockWaiting: () => void = () => {};
  let releaseSlotLock: () => void = () => {};
  let onSlotLockUnwind: (() => void) | null = null;

  const controllableLocks = {
    async request<T>(name: string, fn: () => Promise<T>): Promise<T> {
      if (holdSlotLockOnce && name.includes(":slot:")) {
        holdSlotLockOnce = false;
        onSlotLockWaiting();
        await new Promise<void>((resolve) => {
          releaseSlotLock = resolve;
        });
      }
      const res = await baseLocks.request(name, fn);
      if (name.includes(":slot:") && onSlotLockUnwind) {
        const hook = onSlotLockUnwind;
        onSlotLockUnwind = null;
        // Simulate another synchronous action running during slot-lock unwind before caller resumes.
        await Promise.resolve();
        hook();
      }
      return res;
    },
  };

  const goTrue = new DirectGoTrueAuth({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    fetcher: (async (url, init) => {
      const target = new URL(String(url));
      if (target.pathname === "/auth/v1/token" && target.searchParams.get("grant_type") === "pkce") {
        // Capture visible browser URL at the moment the async network exchange begins.
        urlObservedDuringExchange = visibleUrl;
        const body = JSON.parse(String(init?.body ?? "{}")) as { auth_code: string };
        if (holdExchange) {
          holdExchange = false;
          await new Promise<void>((resolve) => {
            releaseExchange = resolve;
          });
        }
        const u = users.get(body.auth_code)!;
        return Response.json({
          access_token: makeJwt({ sub: u.id, session_id: `sess-${body.auth_code}` }),
          refresh_token: `rt-${body.auth_code}`,
          expires_at: Math.floor(clockMs / 1000) + 3600,
          user: { id: u.id, email: u.email, user_metadata: { full_name: u.displayName } },
        });
      }
      if (target.pathname === "/auth/v1/user") {
        const jwt = (new Headers(init?.headers).get("authorization") ?? "").replace(/^Bearer\s+/i, "");
        const payload = JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString("utf8")) as { sub: string };
        const u = [...users.values()].find((x) => x.id === payload.sub)!;
        return Response.json({ id: u.id, email: u.email, user_metadata: { full_name: u.displayName } });
      }
      if (target.pathname === "/auth/v1/logout") {
        const jwt = (new Headers(init?.headers).get("authorization") ?? "").replace(/^Bearer\s+/i, "");
        loggedOutTokens.push(jwt);
        return new Response(null, { status: 204 });
      }
      return Response.json({ error: "not_found" }, { status: 404 });
    }) as typeof fetch,
  });

  // 1. Empty / omitted registeredCallbackUrls MUST fail closed on both beginOAuthSignIn and completeOAuthCallback.
  const emptyAllowlistManager = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    goTrue,
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [],
  });
  assert.throws(
    () => emptyAllowlistManager.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: CALLBACK_URL }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "unregistered_callback",
  );
  await assert.rejects(
    emptyAllowlistManager.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}?code=x&state=y` }),
    (err: unknown) => err instanceof ShellAuthError && err.code === "unregistered_callback",
  );

  // 2. Web ingress synchronously replaces visible URL BEFORE any await AND on rejected callbacks.
  const manager = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_JWT },
    goTrue,
    storage,
    locks: controllableLocks,
    now: () => clockMs,
    registeredCallbackUrls: [CALLBACK_URL],
  });

  const makeWebHarness = (initialHref: string) => {
    visibleUrl = initialHref;
    replaceStateCalls = [];
    return {
      location: { get href() { return visibleUrl; } },
      history: {
        replaceState(_data: unknown, _unused: string, url: string) {
          replaceStateCalls.push(url);
          visibleUrl = url;
        },
      },
    };
  };

  // 2a. Rejected callback (bearer fragment / wrong state) still scrubs visible URL synchronously!
  const rejectedHarness = makeWebHarness(`${CALLBACK_URL}?state=bad#access_token=leaked&refresh_token=leaked`);
  const rejectedPromise = manager.handleWebOAuthCallback(rejectedHarness.location, rejectedHarness.history);
  // Assert URL was already scrubbed synchronously BEFORE awaiting the rejected promise!
  assert.equal(visibleUrl, CALLBACK_URL);
  assert.deepEqual(replaceStateCalls, [CALLBACK_URL]);
  await assert.rejects(rejectedPromise, (err: unknown) => err instanceof ShellAuthError && err.code === "forbidden_bearer_fragment");

  // 2b. Accepted callback scrubs visible URL synchronously BEFORE exchangePkceCode network await!
  const u1 = { id: randomUUID(), email: "u1@example.test", displayName: "User 1" };
  users.set("code-1", u1);
  const { attempt: a1 } = manager.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: CALLBACK_URL });
  const acceptedHarness = makeWebHarness(`${CALLBACK_URL}?code=code-1&state=${a1.state}#frag=secret`);
  urlObservedDuringExchange = "";
  const acceptedPromise = manager.handleWebOAuthCallback(acceptedHarness.location, acceptedHarness.history);
  assert.equal(visibleUrl, CALLBACK_URL, "visible URL must be scrubbed synchronously before awaits");
  const res1 = await acceptedPromise;
  assert.equal(urlObservedDuringExchange, CALLBACK_URL, "URL must already be scrubbed when exchangePkceCode executes");
  assert.equal(res1.account.userId, u1.id);

  // 3a. Newer OAuth attempt starts while earlier exchangePkceCode is in flight -> earlier callback MUST NOT persist or promote!
  const u2 = { id: randomUUID(), email: "u2@example.test", displayName: "User 2" };
  users.set("code-2", u2);
  const { attempt: a2 } = manager.beginOAuthSignIn({ provider: "github", purpose: "add-account", callbackUrl: CALLBACK_URL });
  holdExchange = true;
  const inFlightA2 = manager.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}?code=code-2&state=${a2.state}` });
  await new Promise((r) => setTimeout(r, 10));

  // Start newer attempt a3 while a2 is mid-exchange
  const { attempt: a3 } = manager.beginOAuthSignIn({ provider: "google", purpose: "add-account", callbackUrl: CALLBACK_URL });
  assert.ok(a3.loginGeneration > a2.loginGeneration);
  releaseExchange();

  await assert.rejects(
    inFlightA2,
    (err: unknown) => err instanceof ShellAuthError && err.code === "stale_login_generation",
  );
  assert.equal(manager.getAccounts().length, 1, "superseded exchange must not persist u2");
  assert.equal(manager.getActiveAccount()?.userId, u1.id, "superseded exchange must not promote u2");
  assert.equal(loggedOutTokens.length, 1, "superseded session token must be locally revoked");

  // 3b. Newer OAuth attempt starts while earlier commit is waiting on a slot lock -> post-slot-lock recheck fences write!
  const u3 = { id: randomUUID(), email: "u3@example.test", displayName: "User 3" };
  users.set("code-3", u3);
  holdSlotLockOnce = true;
  const slotLockWaiting = new Promise<void>((resolve) => {
    onSlotLockWaiting = resolve;
  });
  const inFlightA3 = manager.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}?code=code-3&state=${a3.state}` });
  await slotLockWaiting;

  // Start newer attempt a4 while a3 is blocked waiting for its slot lock!
  const { attempt: a4 } = manager.beginOAuthSignIn({ provider: "github", purpose: "add-account", callbackUrl: CALLBACK_URL });
  releaseSlotLock();

  await assert.rejects(
    inFlightA3,
    (err: unknown) => err instanceof ShellAuthError && err.code === "stale_login_generation",
  );
  assert.equal(manager.getAccounts().length, 1, "post-slot-lock generation recheck must prevent persisting u3");
  assert.equal(manager.getActiveAccount()?.userId, u1.id, "post-slot-lock generation recheck must prevent promoting u3");
  assert.equal(loggedOutTokens.length, 2, "post-slot-lock fenced token must be locally revoked");

  // 3c. Active promotion happens synchronously inside the fenced write block (before slot-lock unwind):
  //     starting a new OAuth attempt (and setting a workspace) during slot-lock unwind observes the
  //     already-promoted account and is NOT clobbered after await writeSlots(...) resumes!
  const u4 = { id: randomUUID(), email: "u4@example.test", displayName: "User 4" };
  users.set("code-4", u4);
  const wsPostUnwind = randomUUID();
  let observedActiveUserDuringUnwind: string | null = null;
  let observedWorkspaceDuringUnwind: string | null = "unset";
  let viewGenDuringUnwind = -1;
  onSlotLockUnwind = () => {
    observedActiveUserDuringUnwind = manager.getActiveAccount()?.userId ?? null;
    observedWorkspaceDuringUnwind = manager.getActiveWorkspaceId();
    // Start a newer OAuth attempt AND select a workspace during slot-lock unwind!
    manager.beginOAuthSignIn({ provider: "google", purpose: "add-account", callbackUrl: CALLBACK_URL });
    manager.setActiveWorkspace(wsPostUnwind);
    viewGenDuringUnwind = manager.getViewGeneration();
  };

  const res4 = await manager.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}?code=code-4&state=${a4.state}` });
  assert.equal(res4.account.userId, u4.id);
  assert.equal(
    observedActiveUserDuringUnwind,
    u4.id,
    "activeLoginId must already be promoted synchronously inside the fenced write block before slot-lock unwind",
  );
  assert.equal(observedWorkspaceDuringUnwind, null, "activeWorkspaceId must be cleared synchronously during promotion");
  assert.equal(
    manager.getActiveWorkspaceId(),
    wsPostUnwind,
    "post-unwind code must not overwrite workspace or re-promote after slot-lock unwind",
  );
  assert.equal(
    manager.getViewGeneration(),
    viewGenDuringUnwind,
    "post-unwind code must not bump viewGeneration after slot-lock unwind",
  );
});

test("verifying an existing client survives a Web redirect and cannot promote another account or stale session", async () => {
  const storage = createMemoryKeyValueStorage();
  const locks = createInProcessLockPort();
  const attemptStorage = createMemoryKeyValueStorage();
  const discarded: string[] = [];
  const user = { id: randomUUID(), email: "owner@example.test", displayName: "Owner" };
  const other = { id: randomUUID(), email: "other@example.test", displayName: "Other" };
  let now = Date.now();
  const token = (code: string) => ({
    user: code === "other" ? other : user,
    accessToken: code,
    refreshToken: "refresh-" + code,
    expiresAt: Math.floor(now / 1000) + 3600,
  });
  const manager = () => new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_JWT }, storage, locks, attemptStorage,
    now: () => now, registeredCallbackUrls: [CALLBACK_URL],
    goTrue: {
      buildPkceAuthorizeUrl: () => API_URL,
      exchangePkceCode: async ({ code }) => token(code),
      verifyUser: async (accessToken) => token(accessToken).user,
      refreshSession: async () => { throw new Error("unexpected refresh"); },
      signOutLocal: async (accessToken) => { discarded.push(accessToken); return { revoked: true }; },
    },
  });
  const verify = (accounts: ShellAccountManager, code: string) => {
    const { attempt } = accounts.beginOAuthSignIn({
      provider: "google", purpose: "verify-account", callbackUrl: CALLBACK_URL,
      verificationSelection: "the-selected-thread",
    });
    return { rawCallbackUrl: `${CALLBACK_URL}?state=${attempt.state}&code=${code}` };
  };
  const first = manager();
  assert.throws(() => verify(first, "no-login"), { code: "not_signed_in" });
  const login = await first.commitSignedInSession(token("initial"));
  first.setActiveWorkspace("work");
  const redirected = verify(first, "verified");
  const current = manager();
  const result = await current.completeOAuthCallback(redirected);
  assert.equal(result.verifiedExistingLogin?.selection, "the-selected-thread");
  assert.equal(result.verifiedExistingLogin?.workspaceId, "work");
  assert.equal(current.getActiveAccount()?.loginId, login.loginId);
  assert.equal(await current.getValidAccessToken(current.pinContext()!), "verified");
  assert.equal(await first.getValidAccessToken(first.pinContext()!), "verified");
  await assert.rejects(current.completeOAuthCallback(redirected), { code: "no_outstanding_attempt" });
  current.setActiveWorkspace("work");
  await assert.rejects(current.completeOAuthCallback(verify(current, "other")), { code: "identity_mismatch" });
  const stale = verify(current, "old-view");
  current.setActiveWorkspace("switched");
  current.setActiveWorkspace("work");
  await assert.rejects(current.completeOAuthCallback(stale), { code: "stale_context" });

  // The slot lock also fences late callbacks after an exchange is already in flight.
  const superseded = current.completeOAuthCallback(verify(current, "superseded"));
  const expired = verify(current, "expired");
  await assert.rejects(superseded, { code: "stale_context" });
  now += SIGN_IN_ATTEMPT_TTL_MS;
  await assert.rejects(current.completeOAuthCallback(expired), { code: "attempt_expired" });
  assert.deepEqual(discarded, ["other", "old-view", "superseded"]);
  assert.equal(current.getAccounts().length, 1);
  assert.equal(await current.getValidAccessToken(current.pinContext()!), "verified");
  const afterSignOut = verify(current, "signed-out");
  await first.signOut(login.loginId);
  await assert.rejects(manager().completeOAuthCallback(afterSignOut), { code: "stale_context" });
  assert.equal(current.getAccounts().length, 0);
  assert.ok(discarded.includes("signed-out"));
});

test("Phase C staging regression: DirectGoTrueAuth preserves globalThis.fetch receiver (no Window Illegal invocation) and omits apikey on GoTrue CORS endpoints", async (t) => {
  const originalFetch = globalThis.fetch;
  const seenHeaders: Array<{ path: string; hasApikey: boolean; hasAuth: boolean }> = [];
  globalThis.fetch = function strictBrowserFetch(
    this: unknown,
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> {
    if (this !== globalThis) {
      throw new TypeError("Failed to execute 'fetch' on 'Window': Illegal invocation");
    }
    const url = new URL(String(input));
    const headers = new Headers(init?.headers);
    seenHeaders.push({
      path: url.pathname,
      hasApikey: headers.has("apikey"),
      hasAuth: headers.has("authorization"),
    });
    if (url.pathname === "/auth/v1/logout") {
      return Promise.resolve(new Response(null, { status: 204 }));
    }
    return Promise.resolve(
      Response.json({
        access_token: "acc-browser-ok",
        refresh_token: "ref-browser-ok",
        expires_in: 3600,
        user: { id: randomUUID(), email: "staging@example.test" },
      }),
    );
  } as typeof fetch;
  t.after(() => {
    globalThis.fetch = originalFetch;
  });

  const goTrue = new DirectGoTrueAuth({ config: { apiUrl: API_URL, anonKey: ANON_JWT } });
  const tokens = await goTrue.exchangePkceCode({ code: "pkce-1", codeVerifier: "verifier-1" });
  assert.equal(tokens.accessToken, "acc-browser-ok");
  const out = await goTrue.signOutLocal(tokens.accessToken);
  assert.equal(out.revoked, true);

  assert.deepEqual(seenHeaders, [
    { path: "/auth/v1/token", hasApikey: false, hasAuth: false },
    { path: "/auth/v1/logout", hasApikey: false, hasAuth: true },
  ]);
});
