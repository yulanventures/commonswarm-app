import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import test from "node:test";
import { createStockPairing } from "../apps/web/src/company/stock-pairing.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/auth.ts";
import { ShellConnectionManager } from "../packages/runtime/src/connection-manager.ts";
import { MemoryControlKeyStore, computeKeyFingerprints } from "../packages/session-client/src/crypto.ts";
import { resolveControlKeyScope } from "../packages/session-client/src/owner-pairing.ts";
import { createRelayClientHelloV2 } from "../packages/session-client/src/relay-e2ee-v2.ts";
import { pqDecodeBase64Url, verifyEnrollmentPopV2 } from "../packages/session-client/src/pq-crypto.ts";
import { generateHostDeviceIdentity, generateHostDeviceIdentityPqV2, signHostDeviceAttestationV2 } from "../../src/host/broker/crypto.ts";

test("browser stock pairing signs a fresh owner proof and restores the signer only inside the same login", async () => {
  const userId = randomUUID();
  const workspaceId = randomUUID();
  const loginId = randomUUID();
  let current = true;
  const pinned: PinnedAccountContext = {
    userId, loginId, workspaceId, viewGeneration: 1,
    isCurrent: expected => current && (expected == null || expected === workspaceId),
  };
  const identity = generateHostDeviceIdentity();
  const pqV2 = await generateHostDeviceIdentityPqV2(identity);
  const signed = await signHostDeviceAttestationV2({
    identity, pqV2, ownerUserId: userId, controlKeyEpoch: 1, issuedAtMs: Date.now(), expiresAtMs: Date.now() + 60_000,
  });
  let challenge = randomBytes(32).toString("base64url");
  let cloudKey: Record<string, unknown> | undefined;
  const config = { apiUrl: "https://api.commonswarm.com", anonKey: "fixture-anon", mcpOrigin: "https://mcp.commonswarm.com" };
  const store = new MemoryControlKeyStore();
  const host = {
    ownerUserId: userId, label: "Host", lastSeenAt: null, revokedAt: null, controlKeyEpoch: 1,
    deviceId: identity.deviceId, deviceGeneration: identity.deviceGeneration, identityPubEd25519: identity.identityPubEd25519,
    secretBoxPubX25519: identity.secretBoxPubX25519, secretBoxPubSig: identity.secretBoxPubSig,
  };
  const connection = new ShellConnectionManager({
    transport: {
      read: async () => ({ keys: cloudKey ? [cloudKey] : [] }) as never,
      command: async (_pinned, request) => {
        assert.equal(request.scope, "account");
        assert.equal(request.workspaceId, "account");
        const submitted = request.command;
        const tuple = submitted.pq_v2 as Record<string, unknown>;
        const verified = await verifyEnrollmentPopV2({
          carrier: tuple.enrollment_pop, expectedRole: "owner", expectedOwnerUserId: userId,
          expectedTargetId: host.deviceId, expectedKeyId: String(submitted.key_id),
          expectedChallengeNonce: pqDecodeBase64Url(challenge, { exactBytes: 32 }),
          nowMs: Date.now(),
        });
        assert.ok(verified.ok);
        cloudKey = {
          user_id: userId, key_id: submitted.key_id, client_kind: submitted.client_kind, label: submitted.label,
          public_key_p256: submitted.public_key_p256, fingerprint_sha256: submitted.fingerprint_sha256,
          created_at: new Date().toISOString(), revoked_at: null, pq_protocol_floor: 2,
          pq_suite: tuple.suite, pq_pubkey_ml_dsa_65: tuple.ml_dsa_65_public_key,
          pq_hybrid_fingerprint_sha384: verified.fingerprintSha384,
        };
        return { key: cloudKey } as never;
      },
    } as ConstructorParameters<typeof ShellConnectionManager>[0]["transport"],
  });
  const pairing = createStockPairing(config, store, connection);
  assert.deepEqual(await pairing.resolve(host, pinned), { kind: "host_update_required" });
  const input = { pinned, host, challenge, attestationCarrier: signed.carrier, clientKind: "web" as const };
  await assert.rejects(pairing.pair({ ...input, hostSas: "0000:0000:0000:0000:0000:0000:0000:0000" }));
  const approval = await pairing.pair({ ...input, hostSas: signed.sasFingerprint });
  const saved = await store.getControlKey(resolveControlKeyScope(config.apiUrl, userId));
  assert.equal(saved?.privateKey.extractable, false);
  assert.equal(saved?.wrappedHybridKey?.wrappingKey.extractable, false);
  assert.ok(saved?.wrappedHybridKey?.ciphertext instanceof ArrayBuffer);
  const resolvedResult = await createStockPairing(config, store, connection).resolve(host, pinned);
  assert.equal(resolvedResult.kind, "ready");
  assert.equal(resolvedResult.trustSource, "sas");
  const resolved = resolvedResult.config;
  assert.equal(resolved.ownerSigner.clientKeyId, approval.proof.key_id);
  assert.equal("mlDsa65SecretKey" in resolved.ownerSigner, false);
  const hello = {
    owner_user_id: userId, workspace_id: workspaceId, device_id: host.deviceId, device_generation: host.deviceGeneration,
    control_key_epoch: 1, binding_id: randomUUID(), binding_epoch: 1, device_key_id: resolved.deviceKeyId,
    signer: resolved.ownerSigner,
  };
  assert.equal((await createRelayClientHelloV2(hello)).wireFrame.client_key_id, approval.proof.key_id);
  assert.deepEqual(
    await pairing.resolve({ ...host, deviceGeneration: host.deviceGeneration + 1 }, pinned),
    { kind: "identity_changed" },
  );
  assert.deepEqual(
    await pairing.resolve(host, { ...pinned, loginId: randomUUID() }),
    { kind: "host_update_required" },
  );
  assert.equal(await pairing.isActive(pinned), true);
  assert.ok(cloudKey);
  cloudKey.revoked_at = new Date().toISOString();
  assert.equal(await pairing.isActive(pinned), false);
  challenge = randomBytes(32).toString("base64url");
  const next = await pairing.pair({ ...input, challenge, hostSas: signed.sasFingerprint });
  assert.notEqual(next.proof.key_id, approval.proof.key_id);
  current = false;
  assert.equal(resolved.checkLiveAuthority?.(), false);
  await assert.rejects(createRelayClientHelloV2(hello));
});

test("browser sign-out and scope changes clear all stock UI localStorage keys and stock UI stores bypass localStorage", async (t) => {
  const { readdirSync, readFileSync } = await import("node:fs");
  const { join, resolve } = await import("node:path");
  const { shellAccountsStorageKey, shellSlotStorageKey } = await import("../packages/contracts/src/index.ts");
  const { deploymentOriginHash } = await import("../packages/runtime/src/account-manager.ts");
  const { bootstrapWebShell } = await import("../apps/web/src/bootstrap.ts");
  const { isStockUiLocalStorageKey } = await import("../apps/web/src/upstream-shims/lib/stock-settings-storage.ts");
  const { upstreamOverlayPlugin } = await import("../apps/web/vite/upstream-overlay.ts");

  const backing = new Map<string, string>();
  const fakeLocalStorage = {
    get length() { return backing.size; },
    key: (index: number) => [...backing.keys()][index] ?? null,
    getItem: (key: string) => backing.get(key) ?? null,
    setItem: (key: string, value: string) => { backing.set(key, String(value)); },
    removeItem: (key: string) => { backing.delete(key); },
    clear: () => { backing.clear(); },
  };
  const prevWindow = (globalThis as { window?: unknown }).window;
  const prevDocument = (globalThis as { document?: unknown }).document;
  const prevNavigator = (globalThis as { navigator?: unknown }).navigator;
  const prevFetch = globalThis.fetch;
  const fakeAnonJwt = [
    Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
    Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm-test" })).toString("base64url"),
    "sig",
  ].join(".");
  const metaValues: Record<string, string> = {
    'meta[name="commonswarm:url"]': "https://api.commonswarm.com",
    'meta[name="commonswarm:anon-key"]': fakeAnonJwt,
  };
  (globalThis as { window?: unknown }).window = {
    localStorage: fakeLocalStorage,
    sessionStorage: fakeLocalStorage,
    location: { href: "https://commonswarm.com/app/", origin: "https://commonswarm.com", pathname: "/app/", search: "", hash: "" },
    history: { replaceState: () => {} },
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => true,
  };
  (globalThis as { document?: unknown }).document = {
    querySelector: (selector: string) => (selector in metaValues ? { content: metaValues[selector] } : null),
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { locks: { request: async (_name: string, _opts: unknown, fn: () => Promise<unknown>) => fn() } },
  });
  globalThis.fetch = (async () => new Response(JSON.stringify({ ok: true, workspaces: [] }), {
    status: 200,
    headers: { "content-type": "application/json" },
  })) as typeof fetch;
  t.after(() => {
    if (prevWindow === undefined) delete (globalThis as { window?: unknown }).window;
    else (globalThis as { window?: unknown }).window = prevWindow;
    if (prevDocument === undefined) delete (globalThis as { document?: unknown }).document;
    else (globalThis as { document?: unknown }).document = prevDocument;
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: prevNavigator });
    globalThis.fetch = prevFetch;
  });

  const legacyPrefix = ["t3", "code:"].join("");
  const legacyDotPrefix = ["t3", "code."].join("");
  const stockKeys = [
    `${legacyPrefix}right-panel-state:v2`,
    `${legacyPrefix}closed-views:v2`,
    `${legacyPrefix}terminal-state:v1`,
    `${legacyPrefix}ui-state:v1`,
    `${legacyPrefix}thread-details-expanded:v1:env-1:thr-1:issues`,
    `${legacyDotPrefix}diffFileTreeOpen`,
    "t3.backgroundActivity.clientId",
    "commonswarm:right-panel-state:v2",
    "commonswarm:closed-views:v2",
    "commonswarm:terminal-state:v1",
    "commonswarm:ui-state:v1",
    "commonswarm:thread-details-expanded:v1:env-1:thr-1:pullRequests",
    "commonswarm:browser-history:v1",
    "commonswarm:browser-favicons:v1",
    "commonswarm:voice-audio-grant:v1:saved:grant-1",
    "commonswarm:snap-shot-setup-resume:v1",
    "commonswarm:update-everything-result:v1",
    "commonswarm.diffFileTreeOpen",
  ];
  const preservedKeys = [
    // Shell persistence keys
    "commonswarm:shell:v1:theme",
    "commonswarm:shell:v1:oauth-attempt:test-origin",
    "commonswarm:shell:v1:control-key-fence:test-origin:scope-1",
    // Same-origin site/ and shared/browser-session/ keys that MUST never be swept
    "commonswarm:auth:v1:origin123:login:login-1",
    "commonswarm:accounts:v1:origin123",
    "commonswarm:active-account:v1:origin123",
    "commonswarm:tab-account:v1:origin123",
    "commonswarm:invite-resume:11111111-1111-4111-8111-111111111111",
    "commonswarm:add-agent:last-host",
    "commonswarm:add-agent:joined",
    "commonswarm:composer-draft:user-1:ws-1:chan-1",
    "commonswarm:composer-to:user-1:ws-1:chan-1",
    "commonswarm:channel-rail-expanded:ws-1",
    "commonswarm:household-purpose:ws-1",
    "commonswarm:household-setup-needed:v1:ws-1",
    "commonswarm:palette-recent:user-1",
    "commonswarm:seat-admin-reauth:v1:ws-1",
    "commonswarm:app-create-intent:v1:user-1",
    "commonswarm:app-dismissed-build:abc",
    "unrelated:keep",
  ];
  const seedLeakedKeys = () => {
    for (const key of stockKeys) fakeLocalStorage.setItem(key, JSON.stringify({ stale: true }));
    for (const key of preservedKeys) fakeLocalStorage.setItem(key, "ok");
  };
  const leakedKeys = () => stockKeys.filter((k) => backing.has(k));
  const assertPreservedKeysIntact = () => {
    for (const key of preservedKeys) {
      assert.equal(isStockUiLocalStorageKey(key), false, `same-origin key ${key} must never match stock UI sweep`);
      assert.equal(fakeLocalStorage.getItem(key), "ok", `same-origin key ${key} must survive sweep`);
    }
  };

  const originHash = deploymentOriginHash("https://api.commonswarm.com");
  const loginA = randomUUID();
  const loginB = randomUUID();
  const userA = randomUUID();
  const userB = randomUUID();
  const nowIso = new Date().toISOString();
  const expiresAt = Math.floor(Date.now() / 1000) + 3600;
  fakeLocalStorage.setItem(
    shellAccountsStorageKey(originHash),
    JSON.stringify({
      version: 1,
      allSignOutGen: 1,
      activeLoginId: loginA,
      accounts: [
        { userId: userA, loginId: loginA, label: "A", email: "a@example.com", addedAt: nowIso, lastUsedAt: nowIso },
        { userId: userB, loginId: loginB, label: "B", email: "b@example.com", addedAt: nowIso, lastUsedAt: nowIso },
      ],
    }),
  );
  fakeLocalStorage.setItem(
    shellSlotStorageKey(originHash, loginA),
    JSON.stringify({ accessToken: "tok-a", refreshToken: "rt-a", expiresAt, user: { id: userA, email: "a@example.com", displayName: "A" } }),
  );
  fakeLocalStorage.setItem(
    shellSlotStorageKey(originHash, loginB),
    JSON.stringify({ accessToken: "tok-b", refreshToken: "rt-b", expiresAt, user: { id: userB, email: "b@example.com", displayName: "B" } }),
  );

  seedLeakedKeys();
  const boot = await bootstrapWebShell({ capturedCallbackUrl: null, desktopBridge: null });
  assert.equal(boot.status, "ready");
  assert.deepEqual(leakedKeys(), [], "bootstrap must clear pre-existing stock UI keys");
  assertPreservedKeysIntact();
  assert.ok(backing.has(shellAccountsStorageKey(originHash)), "shell accounts registry must survive sweep");
  assert.ok(backing.has(shellSlotStorageKey(originHash, loginA)), "shell slot must survive sweep");

  // Workspace switch sweeps all stock UI localStorage keys while preserving site/shared/shell keys.
  seedLeakedKeys();
  boot.runtime.accounts.setActiveWorkspace(randomUUID());
  assert.deepEqual(leakedKeys(), [], "workspace transition must clear stock UI keys");
  assertPreservedKeysIntact();

  // Account switch sweeps all stock UI localStorage keys while preserving site/shared/shell keys.
  seedLeakedKeys();
  await boot.runtime.accounts.switchAccount(loginB);
  assert.deepEqual(leakedKeys(), [], "account switch must clear stock UI keys");
  assertPreservedKeysIntact();

  // Single-account sign-out sweeps all stock UI localStorage keys while preserving site/shared/shell keys.
  seedLeakedKeys();
  await boot.runtime.signOutAccount!(loginA);
  assert.deepEqual(leakedKeys(), [], "signOutAccount must clear stock UI keys");
  assertPreservedKeysIntact();

  // Sign-out-all sweeps all stock UI localStorage keys while preserving site/shared/shell keys.
  seedLeakedKeys();
  await boot.runtime.signOutAllAccounts!();
  assert.deepEqual(leakedKeys(), [], "signOutAllAccounts must clear stock UI keys");
  assert.equal(boot.runtime.accounts.getAccounts().length, 0);
  assertPreservedKeysIntact();

  // Static completeness witness: every upstream storage key literal under upstream/src/
  // (both raw and brand-rewritten) must match isStockUiLocalStorageKey.
  const shellRoot = resolve(import.meta.dirname, "..");
  const upstreamSrcRoot = join(shellRoot, "apps/web/upstream/src");
  const upstreamKeyPattern = new RegExp(`["\`']((?:${["t3", "code"].join("")}[:.]|t3\\.|codething:)[^"\`'\\s\${}]+)`, "g");
  const brandRewritePattern = new RegExp(`^${["t3", "code"].join("")}([:.])`);
  const discoveredUpstreamKeys = new Set<string>();
  const walkUpstream = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const fullPath = join(dir, entry.name);
      if (entry.isDirectory()) walkUpstream(fullPath);
      else if (/\.(ts|tsx)$/.test(entry.name) && !/\.test\.|\.spec\./.test(entry.name)) {
        const text = readFileSync(fullPath, "utf8");
        for (const match of text.matchAll(upstreamKeyPattern)) {
          if (match[1]) discoveredUpstreamKeys.add(match[1]);
        }
      }
    }
  };
  walkUpstream(upstreamSrcRoot);
  assert.ok(discoveredUpstreamKeys.size > 40, "upstream scan must find real upstream storage keys");
  for (const rawKey of discoveredUpstreamKeys) {
    const rewrittenKey = rawKey.replace(brandRewritePattern, "commonswarm$1");
    assert.equal(isStockUiLocalStorageKey(rawKey), true, `raw upstream key ${rawKey} must be covered by sweep`);
    assert.equal(isStockUiLocalStorageKey(rewrittenKey), true, `rewritten upstream key ${rewrittenKey} must be covered by sweep`);
  }

  // Vite upstream overlay routes all stock UI stores through scoped in-memory storage.
  const plugin = upstreamOverlayPlugin(shellRoot, { stockEntry: true });
  const transform = typeof plugin.transform === "function" ? plugin.transform : plugin.transform?.handler;
  assert.ok(transform, "upstreamOverlayPlugin must expose transform");
  for (const rel of [
    "rightPanelStore.ts",
    "closedViewStore.ts",
    "terminalUiStateStore.ts",
    "threadDetailsExpandedStore.ts",
    "uiStateStore.ts",
    "diffPanelStore.ts",
    "worktreeRepositoryChoiceStore.ts",
  ]) {
    const filePath = join(shellRoot, "apps/web/upstream/src", rel);
    const source = readFileSync(filePath, "utf8");
    const out = await transform.call({} as never, source, filePath);
    const transformed = typeof out === "string" ? out : out?.code;
    assert.ok(transformed, `${rel} must be transformed by upstreamOverlayPlugin`);
    assert.match(transformed, /stockSettingsStorage/, `${rel} must use stockSettingsStorage`);
    assert.equal(/\blocalStorage\b/.test(transformed), false, `${rel} must not retain localStorage references`);
  }
});

test("web stock branding uses production CommonSwarm title instead of Development", async () => {
  const { APP_BASE_NAME, APP_DISPLAY_NAME, APP_STAGE_LABEL } = await import("../apps/web/src/upstream-shims/branding.ts");
  const { resolveServerBackedAppDisplayName, resolveWindowTitle } = await import("../apps/web/upstream/src/branding.logic.ts");
  assert.equal(APP_BASE_NAME, "CommonSwarm");
  assert.equal(APP_DISPLAY_NAME, "CommonSwarm");
  assert.equal(APP_STAGE_LABEL, "Beta");
  assert.doesNotMatch(APP_DISPLAY_NAME, /development/i);
  assert.doesNotMatch(APP_STAGE_LABEL, /development/i);
  const title = resolveWindowTitle({
    appDisplayName: resolveServerBackedAppDisplayName({
      baseName: APP_BASE_NAME,
      fallbackDisplayName: APP_DISPLAY_NAME,
      fallbackStageLabel: APP_STAGE_LABEL,
      primaryServerVersion: null,
    }),
    projectTitle: null,
    threadTitle: null,
    desktop: false,
  });
  assert.equal(title, "CommonSwarm");
});

test("PR 3 ensureKey stores private key first, uses account-scoped PoP v2, deduplicates racing tabs, and enforces 401 fresh_auth_required / device_limit / key_revoked / legacy fallback / stale-context fencing", async () => {
  const { CloudAuthExpiredError, CloudTransportAdapter, CloudTransportError } = await import(
    "../packages/cloud-transport/src/cloud-adapter.ts"
  );
  const { createInProcessLockPort } = await import("../packages/runtime/src/account-manager.ts");

  const userId = randomUUID();
  const workspaceId = randomUUID();
  const loginId = randomUUID();
  const config = {
    apiUrl: "https://api.commonswarm.com",
    anonKey: [
      Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
      Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm-test" })).toString("base64url"),
      "sig",
    ].join("."),
    mcpOrigin: "https://mcp.commonswarm.com",
  };
  const scope = resolveControlKeyScope(config.apiUrl, userId);

  // 0. CloudTransportAdapter preserves 401 fresh_auth_required as CloudTransportError (NEVER CloudAuthExpiredError).
  {
    const adapter = new CloudTransportAdapter({
      config,
      getAccessToken: async () => "valid-session-jwt",
      fetcher: async () =>
        new Response(JSON.stringify({ error: "fresh_auth_required" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        }),
    });
    const pinnedAuth: PinnedAccountContext = {
      userId,
      loginId,
      workspaceId,
      viewGeneration: 1,
      isCurrent: () => true,
    };
    await assert.rejects(
      () =>
        adapter.command(pinnedAuth, {
          commandId: randomUUID(),
          workspaceId: "account",
          scope: "account",
          command: { kind: "register_owner_control_key", account_trust: true },
        }),
      (err: unknown) => {
        assert.equal(err instanceof CloudAuthExpiredError, false, "must NOT mark session expired on fresh_auth_required");
        return err instanceof CloudTransportError && err.status === 401 && err.code === "fresh_auth_required";
      },
    );
  }

  // 1. Two tabs racing ensureKey with shared navigator.locks -> single cloud registration, store-first ordering, PoP target account:<userId>.
  {
    const store = new MemoryControlKeyStore();
    const sharedLocks = createInProcessLockPort();
    const cloudKeys: Record<string, unknown>[] = [];
    let registerCalls = 0;
    let storedBeforeRegister = false;

    const pinned: PinnedAccountContext = {
      userId,
      loginId,
      workspaceId,
      viewGeneration: 1,
      isCurrent: (ws) => ws == null || ws === workspaceId,
    };

    const makeConn = () =>
      new ShellConnectionManager({
        transport: {
          read: async () => ({ keys: [...cloudKeys] }) as never,
          command: async (_p, request) => {
            registerCalls += 1;
            const submitted = request.command;
            // Verify private key was persisted in store BEFORE the cloud register call ran!
            const localNow = await store.getControlKey(scope);
            storedBeforeRegister = localNow?.metadata.keyId === submitted.key_id;
            assert.equal(submitted.account_trust, true);
            const tuple = submitted.pq_v2 as Record<string, unknown>;
            const popCarrier = tuple.enrollment_pop as Record<string, unknown>;
            const nonceBytes = pqDecodeBase64Url(String(popCarrier.challenge_nonce), { exactBytes: 32 });
            const verified = await verifyEnrollmentPopV2({
              carrier: popCarrier,
              expectedRole: "owner",
              expectedOwnerUserId: userId,
              expectedTargetId: `account:${userId.toLowerCase()}`,
              expectedKeyId: String(submitted.key_id),
              expectedChallengeNonce: nonceBytes,
              nowMs: Date.now(),
            });
            assert.ok(verified.ok, `PoP v2 must verify for account:${userId}`);
            const row = {
              user_id: userId,
              key_id: submitted.key_id,
              client_kind: submitted.client_kind,
              label: submitted.label,
              public_key_p256: submitted.public_key_p256,
              fingerprint_sha256: submitted.fingerprint_sha256,
              created_at: new Date().toISOString(),
              revoked_at: null,
              account_trusted_at: new Date().toISOString(),
              pq_protocol_floor: 2,
              pq_suite: tuple.suite,
              pq_pubkey_ml_dsa_65: tuple.ml_dsa_65_public_key,
              pq_hybrid_fingerprint_sha384: verified.fingerprintSha384,
            };
            cloudKeys.push(row);
            return { key: row } as never;
          },
        } as ConstructorParameters<typeof ShellConnectionManager>[0]["transport"],
      });

    const tabA = createStockPairing(config, store, makeConn(), { locks: sharedLocks });
    const tabB = createStockPairing(config, store, makeConn(), { locks: sharedLocks });
    const [resA, resB] = await Promise.all([tabA.ensureKey(pinned), tabB.ensureKey(pinned)]);
    assert.equal(resA.kind, "ready");
    assert.equal(resB.kind, "ready");
    assert.equal(resA.accountTrusted, true);
    assert.equal(resB.accountTrusted, true);
    assert.equal(resA.record.metadata.keyId, resB.record.metadata.keyId);
    assert.equal(registerCalls, 1, "two racing tabs with shared lock must register exactly ONE key");
    assert.equal(storedBeforeRegister, true, "private key must be stored BEFORE cloud registration");
  }

  // 2. Two tabs racing ensureKey WITHOUT locks -> createIfAbsent backstop converges on one winning keyId!
  {
    const store = new MemoryControlKeyStore();
    const registeredKeyIds = new Set<string>();
    const cloudById = new Map<string, Record<string, unknown>>();
    const pinned: PinnedAccountContext = {
      userId,
      loginId,
      workspaceId,
      viewGeneration: 1,
      isCurrent: () => true,
    };
    const makeConn = () =>
      new ShellConnectionManager({
        transport: {
          read: async () => ({ keys: [...cloudById.values()] }) as never,
          command: async (_p, request) => {
            const submitted = request.command;
            const keyId = String(submitted.key_id);
            registeredKeyIds.add(keyId);
            const tuple = submitted.pq_v2 as Record<string, unknown>;
            const row = {
              user_id: userId,
              key_id: keyId,
              client_kind: submitted.client_kind,
              label: submitted.label,
              public_key_p256: submitted.public_key_p256,
              fingerprint_sha256: submitted.fingerprint_sha256,
              created_at: new Date().toISOString(),
              revoked_at: null,
              account_trusted_at: new Date().toISOString(),
              pq_protocol_floor: 2,
              pq_suite: tuple.suite,
              pq_pubkey_ml_dsa_65: tuple.ml_dsa_65_public_key,
              pq_hybrid_fingerprint_sha384: tuple.hybrid_fingerprint_sha384,
            };
            cloudById.set(keyId, row);
            return { key: row } as never;
          },
        } as ConstructorParameters<typeof ShellConnectionManager>[0]["transport"],
      });
    const tabA = createStockPairing(config, store, makeConn(), { locks: null });
    const tabB = createStockPairing(config, store, makeConn(), { locks: null });
    const [resA, resB] = await Promise.all([tabA.ensureKey(pinned), tabB.ensureKey(pinned)]);
    assert.equal(resA.kind, "ready");
    assert.equal(resB.kind, "ready");
    assert.equal(resA.record.metadata.keyId, resB.record.metadata.keyId);
    assert.equal(registeredKeyIds.size, 1, "losing tab must adopt winner key via createIfAbsent");
  }

  // 3. Active-but-untrusted key + 401 fresh_auth_required:
  //    preserves session, keeps working on SAS-approved host, surfaces sign_in_required on account_auto host!
  {
    const store = new MemoryControlKeyStore();
    const pinned: PinnedAccountContext = {
      userId,
      loginId,
      workspaceId,
      viewGeneration: 1,
      isCurrent: (ws) => ws == null || ws === workspaceId,
    };
    const sasHostId = generateHostDeviceIdentity({ deviceGeneration: 1 });
    const sasHostPq = await generateHostDeviceIdentityPqV2(sasHostId);
    const sasAtt = await signHostDeviceAttestationV2({
      identity: sasHostId,
      pqV2: sasHostPq,
      ownerUserId: userId,
      controlKeyEpoch: 1,
      issuedAtMs: Date.now(),
      expiresAtMs: Date.now() + 60_000,
    });
    const sasHost = {
      ownerUserId: userId,
      label: "SAS Host",
      lastSeenAt: null,
      revokedAt: null,
      controlKeyEpoch: 1,
      deviceId: sasHostId.deviceId,
      deviceGeneration: 1,
      identityPubEd25519: sasHostId.identityPubEd25519,
      secretBoxPubX25519: sasHostId.secretBoxPubX25519,
      secretBoxPubSig: sasHostId.secretBoxPubSig,
    };

    const autoHostId = generateHostDeviceIdentity({ deviceGeneration: 1 });
    const autoHostPq = await generateHostDeviceIdentityPqV2(autoHostId);
    const autoAtt = await signHostDeviceAttestationV2({
      identity: autoHostId,
      pqV2: autoHostPq,
      ownerUserId: userId,
      controlKeyEpoch: 1,
      issuedAtMs: Date.now(),
      expiresAtMs: Date.now() + 60_000,
    });
    const autoHost = {
      ownerUserId: userId,
      label: "Auto Host",
      lastSeenAt: null,
      revokedAt: null,
      controlKeyEpoch: 1,
      deviceId: autoHostId.deviceId,
      deviceGeneration: 1,
      identityPubEd25519: autoHostId.identityPubEd25519,
      secretBoxPubX25519: autoHostId.secretBoxPubX25519,
      secretBoxPubSig: autoHostId.secretBoxPubSig,
      accountIdentity: {
        deviceGeneration: 1,
        identityPubEd25519: autoHostId.identityPubEd25519,
        identityPubMlDsa65: autoHostPq.identityPubMlDsa65,
        hybridFingerprintSha384: autoAtt.fingerprintSha384,
        identityKeyId: autoHostPq.identityKeyId,
        attestation: autoAtt.carrier,
        pairingMode: "account_auto" as const,
        publishedAt: new Date().toISOString(),
      },
    };

    let cloudKey: Record<string, unknown> | undefined;
    let rejectAccountTrustWith: { status: number; code: string } | null = null;
    const conn = new ShellConnectionManager({
      transport: {
        read: async () => ({ keys: cloudKey ? [cloudKey] : [] }) as never,
        command: async (_p, request) => {
          const cmd = request.command;
          if (cmd.account_trust === true && rejectAccountTrustWith) {
            throw new CloudTransportError(
              rejectAccountTrustWith.status,
              rejectAccountTrustWith.code,
              rejectAccountTrustWith.code,
            );
          }
          const tuple = cmd.pq_v2 as Record<string, unknown>;
          cloudKey = {
            user_id: userId,
            key_id: cmd.key_id,
            client_kind: cmd.client_kind,
            label: cmd.label,
            public_key_p256: cmd.public_key_p256,
            fingerprint_sha256: cmd.fingerprint_sha256,
            created_at: new Date().toISOString(),
            revoked_at: null,
            account_trusted_at: cmd.account_trust === true ? new Date().toISOString() : null,
            pq_protocol_floor: 2,
            pq_suite: tuple.suite,
            pq_pubkey_ml_dsa_65: tuple.ml_dsa_65_public_key,
            pq_hybrid_fingerprint_sha384: tuple.hybrid_fingerprint_sha384,
          };
          return { key: cloudKey } as never;
        },
      } as ConstructorParameters<typeof ShellConnectionManager>[0]["transport"],
    });

    const pairing = createStockPairing(config, store, conn, { locks: null });
    // Manually SAS-pair the first host (leaves cloudKey active with account_trusted_at = null).
    await pairing.pair({
      pinned,
      host: sasHost,
      attestationCarrier: sasAtt.carrier,
      hostSas: sasAtt.sasFingerprint,
      challenge: randomBytes(32).toString("base64url"),
      clientKind: "web",
    });

    // Now attempt account_trust promotion on a stale session (>300s) -> 401 fresh_auth_required.
    rejectAccountTrustWith = { status: 401, code: "fresh_auth_required" };
    const staleKeyRes = await pairing.ensureKey(pinned);
    assert.equal(staleKeyRes.kind, "sign_in_required");
    assert.ok(staleKeyRes.cloudKey !== null);

    // SAS-approved host STILL resolves ready!
    const sasResolved = await pairing.resolve(sasHost, pinned, { keyStatus: staleKeyRes });
    assert.equal(sasResolved.kind, "ready");
    assert.equal(sasResolved.trustSource, "sas");

    // Account-auto host surfaces sign_in_required!
    await pairing.pinHost(autoHost, pinned);
    const autoResolved = await pairing.resolve(autoHost, pinned, { keyStatus: staleKeyRes });
    assert.deepEqual(autoResolved, { kind: "sign_in_required" });

    // Legacy self-hosted cloud rejecting account_trust -> manual_pairing_required (SAS host still works!).
    rejectAccountTrustWith = { status: 400, code: "invalid_request" };
    const legacyRes = await pairing.ensureKey(pinned);
    assert.equal(legacyRes.kind, "manual_pairing_required");
    assert.equal((await pairing.resolve(sasHost, pinned, { keyStatus: legacyRes })).kind, "ready");
    assert.deepEqual(await pairing.resolve(autoHost, pinned, { keyStatus: legacyRes }), {
      kind: "manual_pairing_required",
    });

    // 409 control_key_limit -> device_limit.
    rejectAccountTrustWith = { status: 409, code: "control_key_limit" };
    const limitRes = await pairing.ensureKey(pinned);
    assert.deepEqual(limitRes, { kind: "device_limit" });
    assert.deepEqual(await pairing.resolve(autoHost, pinned, { keyStatus: limitRes }), {
      kind: "device_limit",
    });

    // Revoked key in cloud -> key_revoked (NEVER auto-replaced under same loginId!).
    rejectAccountTrustWith = null;
    assert.ok(cloudKey);
    const originalKeyId = String(cloudKey.key_id);
    cloudKey.revoked_at = new Date().toISOString();
    const revokedRes = await pairing.ensureKey(pinned);
    assert.deepEqual(revokedRes, { kind: "key_revoked", keyId: originalKeyId });
    assert.equal(
      (await store.getControlKey(scope))?.metadata.keyId,
      originalKeyId,
      "revoked key must never be silently replaced under the same loginId",
    );
    assert.deepEqual(await pairing.resolve(sasHost, pinned, { keyStatus: revokedRes }), { kind: "key_revoked" });
    assert.deepEqual(await pairing.resolve(autoHost, pinned, { keyStatus: revokedRes }), { kind: "key_revoked" });
  }

  // 4. Account/workspace switch during ensureKey or pinHost -> result discarded, nothing written under new scope.
  {
    const store = new MemoryControlKeyStore();
    let activeWorkspace = workspaceId;
    const pinnedA: PinnedAccountContext = {
      userId,
      loginId,
      workspaceId,
      viewGeneration: 1,
      isCurrent: (ws) => activeWorkspace === workspaceId && (ws == null || ws === workspaceId),
    };
    const otherUserId = randomUUID();
    let releaseRead!: () => void;
    const readGate = new Promise<void>((r) => {
      releaseRead = r;
    });
    const conn = new ShellConnectionManager({
      transport: {
        read: async () => {
          await readGate;
          return { keys: [] } as never;
        },
        command: async () => {
          throw new Error("stale context must never register a key");
        },
      } as ConstructorParameters<typeof ShellConnectionManager>[0]["transport"],
    });
    const pairing = createStockPairing(config, store, conn, { locks: null });
    // Seed a local key so ensureKey enters read("my_owner_control_keys") and suspends on readGate.
    const seeded = await pairing.ensureKey({ ...pinnedA, isCurrent: () => false });
    assert.equal(seeded.kind, "stale_context");
    assert.equal(await store.getControlKey(scope), null);

    // Trigger workspace change while command is suspended.
    const slowConn = new ShellConnectionManager({
      transport: {
        read: async () => ({ keys: [] }) as never,
        command: async () => {
          await readGate;
          return { key: {} } as never;
        },
      } as ConstructorParameters<typeof ShellConnectionManager>[0]["transport"],
    });
    const slowPairing = createStockPairing(config, store, slowConn, { locks: null });
    const inflight = slowPairing.ensureKey(pinnedA);
    activeWorkspace = randomUUID();
    releaseRead();
    const outcome = await inflight;
    assert.equal(outcome.kind, "stale_context");
    assert.equal(await store.getControlKey(resolveControlKeyScope(config.apiUrl, otherUserId)), null);
  }
});

test("PR 3 security review Gates D5 & Offline Sign-Out Honesty: public pins/floors survive sign-out per-owner, private keys erase immediately on sign-out and same-user re-login, and offline revocations persist as revocation_pending", async () => {
  const { createInProcessLockPort, ShellAccountManager } = await import(
    "../packages/runtime/src/account-manager.ts"
  );
  const { createWebControlKeyLifecycle } = await import(
    "../apps/web/src/agent-dm/fenced-control-key-store.ts"
  );
  const { pinHostDeviceIdentity, pinHostDeviceIdentityV2, pinHostIdentityFromDirectory } = await import(
    "../packages/session-client/src/owner-pairing.ts"
  );
  const { generateOwnerControlKeyPair } = await import("../packages/session-client/src/crypto.ts");

  const apiUrl = "https://api.commonswarm.com";
  const anonKey = [
    Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
    Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm-test" })).toString("base64url"),
    "sig",
  ].join(".");
  const ownerA = randomUUID();
  const ownerB = randomUUID();
  const scopeA = resolveControlKeyScope(apiUrl, ownerA);
  const scopeB = resolveControlKeyScope(apiUrl, ownerB);

  const kv = new Map<string, string>();
  const storage = {
    getItem: (k: string) => kv.get(k) ?? null,
    setItem: (k: string, v: string) => { kv.set(k, v); },
    removeItem: (k: string) => { kv.delete(k); },
    keys: () => [...kv.keys()],
  };
  const locks = createInProcessLockPort();
  const events: string[] = [];
  let cloudRevokeMode: "ok" | "offline" = "ok";
  const revokedInCloud: string[] = [];

  const accounts = new ShellAccountManager({
    config: { apiUrl, anonKey },
    goTrue: {
      buildPkceAuthorizeUrl: () => `${apiUrl}/auth/v1/authorize`,
      exchangePkceCode: async () => { throw new Error("unused"); },
      verifyUser: async () => { throw new Error("unused"); },
      refreshSession: async () => { throw new Error("unused"); },
      signOutLocal: async (token) => {
        events.push(`gotrue_signout:${token}`);
        return { revoked: true };
      },
    },
    storage,
    locks,
    registeredCallbackUrls: ["https://commonswarm.com/app"],
  });

  const innerStore = new MemoryControlKeyStore();
  const lifecycle = createWebControlKeyLifecycle({
    accounts,
    apiUrl,
    controlKeyStore: innerStore,
    fenceStorage: storage,
    locks,
    revokeCloudControlKey: async ({ keyId, accessToken }) => {
      events.push(`cloud_revoke:${keyId}:${accessToken ?? "pinned"}`);
      if (cloudRevokeMode === "offline") {
        throw new Error("Network offline");
      }
      revokedInCloud.push(keyId);
      return { status: "revoked", keyId };
    },
  });

  const makeTokens = (userId: string, token: string) => ({
    accessToken: token,
    refreshToken: `rt-${token}`,
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: userId, email: `${userId}@example.com`, displayName: userId },
  });

  // 1. Owner A signs in, creates a control key, SAS-pins Host 1 (floor 2), and account-pins Host 2 (floor 2).
  const loginA1 = await accounts.commitSignedInSession(makeTokens(ownerA, "tok-a1"));
  const pinnedA1: PinnedAccountContext = {
    userId: ownerA,
    loginId: loginA1.loginId,
    workspaceId: randomUUID(),
    viewGeneration: 1,
    isCurrent: () => accounts.getActiveAccount()?.loginId === loginA1.loginId,
  };

  const keyA1 = await generateOwnerControlKeyPair(undefined, { clientKind: "web", label: "Web A1" });
  await lifecycle.controlKeyStore.putControlKey(scopeA, {
    metadata: keyA1.metadata,
    privateKey: keyA1.privateKey,
    publicKey: keyA1.publicKey,
  });
  await lifecycle.controlKeyStore.nextClientSeq(scopeA, randomUUID(), keyA1.metadata.keyId);

  const sasHostId = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const sasHostPq = await generateHostDeviceIdentityPqV2(sasHostId);
  const sasAtt = await signHostDeviceAttestationV2({
    identity: sasHostId,
    pqV2: sasHostPq,
    ownerUserId: ownerA,
    controlKeyEpoch: 1,
    issuedAtMs: Date.now(),
    expiresAtMs: Date.now() + 60_000,
  });
  const sasHost = {
    ownerUserId: ownerA,
    label: "SAS Mac",
    lastSeenAt: null,
    revokedAt: null,
    controlKeyEpoch: 1,
    deviceId: sasHostId.deviceId,
    deviceGeneration: 1,
    identityPubEd25519: sasHostId.identityPubEd25519,
    secretBoxPubX25519: sasHostId.secretBoxPubX25519,
    secretBoxPubSig: sasHostId.secretBoxPubSig,
  };
  await pinHostDeviceIdentityV2({
    apiUrl,
    pinned: pinnedA1,
    controlKeyStore: lifecycle.controlKeyStore,
    expectedHost: sasHost,
    attestationCarrier: sasAtt.carrier,
    expectedHybridSasFingerprint: sasAtt.sasFingerprint,
  });

  const autoHostId = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const autoHostPq = await generateHostDeviceIdentityPqV2(autoHostId);
  const autoAtt = await signHostDeviceAttestationV2({
    identity: autoHostId,
    pqV2: autoHostPq,
    ownerUserId: ownerA,
    controlKeyEpoch: 1,
    issuedAtMs: Date.now(),
    expiresAtMs: Date.now() + 60_000,
  });
  const autoHost = {
    ownerUserId: ownerA,
    label: "Auto Mac",
    lastSeenAt: null,
    revokedAt: null,
    controlKeyEpoch: 1,
    deviceId: autoHostId.deviceId,
    deviceGeneration: 1,
    identityPubEd25519: autoHostId.identityPubEd25519,
    secretBoxPubX25519: autoHostId.secretBoxPubX25519,
    secretBoxPubSig: autoHostId.secretBoxPubSig,
    accountIdentity: {
      deviceGeneration: 1,
      identityPubEd25519: autoHostId.identityPubEd25519,
      identityPubMlDsa65: autoHostPq.identityPubMlDsa65,
      hybridFingerprintSha384: autoAtt.fingerprintSha384,
      identityKeyId: autoHostPq.identityKeyId,
      attestation: autoAtt.carrier,
      pairingMode: "account_auto" as const,
      publishedAt: new Date().toISOString(),
    },
  };
  const pinA = await pinHostIdentityFromDirectory({
    apiUrl,
    pinned: pinnedA1,
    device: autoHost,
    controlKeyStore: lifecycle.controlKeyStore,
  });
  assert.equal(pinA.kind, "pinned");

  // 2. Online sign-out: erases local private key immediately, calls cloud revoke BEFORE GoTrue signOutLocal,
  //    clears pending revocations on ack, AND RETAINS Owner A's public host pins & floor 2 (D5)!
  await lifecycle.signOutAccount(loginA1.loginId);
  assert.equal(await lifecycle.controlKeyStore.getControlKey(scopeA), null, "private key must be erased on sign-out");
  assert.equal(lifecycle.listPendingControlKeyRevocations(ownerA).length, 0, "acknowledged revocation clears pending state");
  assert.deepEqual(revokedInCloud, [keyA1.metadata.keyId.toLowerCase()]);
  const revokeIdx = events.findIndex((e) => e.startsWith("cloud_revoke:"));
  const signOutIdx = events.findIndex((e) => e.startsWith("gotrue_signout:"));
  assert.ok(revokeIdx >= 0 && signOutIdx > revokeIdx, "cloud key revocation must run before GoTrue invalidates token");

  // 3. Cross-owner isolation: Owner B signs in and MUST NOT inherit or read Owner A's pins, floors, or revocations.
  const loginB1 = await accounts.commitSignedInSession(makeTokens(ownerB, "tok-b1"));
  assert.equal(await lifecycle.controlKeyStore.getPinnedHost(scopeB, sasHostId.deviceId), null);
  assert.equal(await lifecycle.controlKeyStore.getAccountPinnedHost(scopeB, autoHostId.deviceId), null);
  assert.equal(await lifecycle.controlKeyStore.getHostProtocolFloor(scopeB, sasHostId.deviceId), 1);
  assert.equal(lifecycle.listPendingControlKeyRevocations(ownerB).length, 0);
  await lifecycle.signOutAccount(loginB1.loginId);

  // 4. Owner A signs back in (loginA2): D5 retained public pins & floor 2 MUST survive and enforce TOFU Invariant 8!
  const loginA2 = await accounts.commitSignedInSession(makeTokens(ownerA, "tok-a2"));
  const pinnedA2: PinnedAccountContext = {
    userId: ownerA,
    loginId: loginA2.loginId,
    workspaceId: randomUUID(),
    viewGeneration: 2,
    isCurrent: () => accounts.getActiveAccount()?.loginId === loginA2.loginId,
  };
  assert.equal((await lifecycle.controlKeyStore.getPinnedHost(scopeA, sasHostId.deviceId))?.trustSource, "sas");
  assert.equal((await lifecycle.controlKeyStore.getAccountPinnedHost(scopeA, autoHostId.deviceId))?.trustSource, "account");
  assert.equal(await lifecycle.controlKeyStore.getHostProtocolFloor(scopeA, sasHostId.deviceId), 2);

  // TOFU across sign-out: if Auto Host swapped keys while Owner A was signed out -> identity_changed!
  const swappedAutoId = generateHostDeviceIdentity({ deviceId: autoHostId.deviceId, deviceGeneration: 1 });
  const swappedAutoPq = await generateHostDeviceIdentityPqV2(swappedAutoId);
  const swappedAutoAtt = await signHostDeviceAttestationV2({
    identity: swappedAutoId,
    pqV2: swappedAutoPq,
    ownerUserId: ownerA,
    controlKeyEpoch: 1,
    issuedAtMs: Date.now(),
    expiresAtMs: Date.now() + 60_000,
  });
  const tofuRes = await pinHostIdentityFromDirectory({
    apiUrl,
    pinned: pinnedA2,
    device: {
      ...autoHost,
      identityPubEd25519: swappedAutoId.identityPubEd25519,
      secretBoxPubX25519: swappedAutoId.secretBoxPubX25519,
      secretBoxPubSig: swappedAutoId.secretBoxPubSig,
      accountIdentity: {
        ...autoHost.accountIdentity,
        identityPubEd25519: swappedAutoId.identityPubEd25519,
        identityPubMlDsa65: swappedAutoPq.identityPubMlDsa65,
        hybridFingerprintSha384: swappedAutoAtt.fingerprintSha384,
        identityKeyId: swappedAutoPq.identityKeyId,
        attestation: swappedAutoAtt.carrier,
      },
    },
    controlKeyStore: lifecycle.controlKeyStore,
  });
  assert.equal(tofuRes.kind, "identity_changed", "TOFU Invariant 8 must hold across sign-out");

  // Floor 2 continuity across sign-out: v1 downgrade on SAS Host is refused!
  const sasClassicalFp = await computeKeyFingerprints(pqDecodeBase64Url(sasHostId.identityPubEd25519, { exactBytes: 32 }));
  await assert.rejects(
    () =>
      pinHostDeviceIdentity({
        apiUrl,
        pinned: pinnedA2,
        device: sasHost,
        controlKeyStore: lifecycle.controlKeyStore,
        expectedSasFingerprint: sasClassicalFp.sasFingerprint,
      }),
    (err: unknown) => err instanceof Error && "code" in err && (err as { code?: string }).code === "protocol_downgrade_refused",
  );

  // 5. Offline sign-out honesty: local private key erased IMMEDIATELY, cloud failure persists "revocation_pending"!
  const keyA2 = await generateOwnerControlKeyPair(undefined, { clientKind: "web", label: "Web A2" });
  await lifecycle.controlKeyStore.putControlKey(scopeA, {
    metadata: keyA2.metadata,
    privateKey: keyA2.privateKey,
    publicKey: keyA2.publicKey,
  });
  cloudRevokeMode = "offline";
  await lifecycle.signOutAccount(loginA2.loginId);
  assert.equal(await lifecycle.controlKeyStore.getControlKey(scopeA), null, "local private key MUST erase immediately even offline");
  const pendingAfterOffline = lifecycle.listPendingControlKeyRevocations(ownerA);
  assert.equal(pendingAfterOffline.length, 1);
  assert.equal(pendingAfterOffline[0]?.keyId, keyA2.metadata.keyId.toLowerCase());
  assert.equal(pendingAfterOffline[0]?.status, "revocation_pending");
  assert.match(pendingAfterOffline[0]?.lastError ?? "", /Network offline/);
  assert.equal(lifecycle.listPendingControlKeyRevocations(ownerB).length, 0, "pending revocations stay strictly per-owner");

  // 6. Owner A returns online -> retryPendingControlKeyRevocations succeeds and clears "revocation_pending";
  //    same-user re-login ALSO erases old private key immediately while retaining D5 pins/floors!
  const loginA3 = await accounts.commitSignedInSession(makeTokens(ownerA, "tok-a3"));
  const pinnedA3: PinnedAccountContext = {
    userId: ownerA,
    loginId: loginA3.loginId,
    workspaceId: randomUUID(),
    viewGeneration: 3,
    isCurrent: () => accounts.getActiveAccount()?.loginId === loginA3.loginId,
  };
  cloudRevokeMode = "ok";
  const retried = await lifecycle.retryPendingControlKeyRevocations(pinnedA3, { accessToken: "tok-a3" });
  assert.deepEqual(retried.cleared, [keyA2.metadata.keyId.toLowerCase()]);
  assert.equal(retried.pending.length, 0);
  assert.equal(lifecycle.listPendingControlKeyRevocations(ownerA).length, 0);

  const keyA3 = await generateOwnerControlKeyPair(undefined, { clientKind: "web", label: "Web A3" });
  await lifecycle.controlKeyStore.putControlKey(scopeA, {
    metadata: keyA3.metadata,
    privateKey: keyA3.privateKey,
    publicKey: keyA3.publicKey,
  });
  // Same-user re-login replaces loginA3 -> loginA4 while offline:
  cloudRevokeMode = "offline";
  await accounts.commitSignedInSession(makeTokens(ownerA, "tok-a4"));
  await lifecycle.awaitScopeErasureIfPending(ownerA);
  assert.equal(
    await lifecycle.controlKeyStore.getControlKey(scopeA),
    null,
    "same-user re-login MUST immediately erase departing login private key",
  );
  assert.equal(
    lifecycle.listPendingControlKeyRevocations(ownerA)[0]?.keyId,
    keyA3.metadata.keyId.toLowerCase(),
    "offline same-user re-login must track departing key as revocation_pending",
  );
  assert.equal(
    (await lifecycle.controlKeyStore.getAccountPinnedHost(scopeA, autoHostId.deviceId))?.trustSource,
    "account",
    "D5 public pins survive same-user re-login",
  );

  lifecycle.dispose();
  accounts.destroy();
});

test("PR 3 security review HOLD #3 & KEM-swap coordinator guard: generic 404/302/malformed/missing rows keep pending receipt intact, exact ack or revoked row clears only that keyId, and KEM swap busts memoization", async () => {
  const { createCloudControlKeyRevoker } = await import("../apps/web/src/bootstrap.ts");
  const { createWebControlKeyLifecycle } = await import("../apps/web/src/agent-dm/fenced-control-key-store.ts");
  const { ShellAccountManager } = await import("../packages/runtime/src/account-manager.ts");
  const { generateOwnerControlKeyPair } = await import("../packages/session-client/src/crypto.ts");
  const { createStockAutoPairingCoordinator } = await import("../apps/web/src/company/stock-pairing.ts");

  const apiUrl = "https://api.commonswarm.com";
  const anonKey = [
    Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
    Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm-test" })).toString("base64url"),
    "sig",
  ].join(".");
  const ownerId = randomUUID();
  const scope = resolveControlKeyScope(apiUrl, ownerId);
  const storageMap = new Map<string, string>();
  const storage = {
    getItem: (k: string) => storageMap.get(k) ?? null,
    setItem: (k: string, v: string) => { storageMap.set(k, v); },
    removeItem: (k: string) => { storageMap.delete(k); },
    keys: () => [...storageMap.keys()],
  };
  const lockTails = new Map<string, Promise<unknown>>();
  const locks = {
    request<T>(name: string, fn: () => Promise<T>): Promise<T> {
      const prev = lockTails.get(name) ?? Promise.resolve();
      const next = prev.catch(() => {}).then(() => fn());
      lockTails.set(name, next);
      void next.finally(() => {
        if (lockTails.get(name) === next) lockTails.delete(name);
      });
      return next;
    },
  };

  let fetchScenario:
    | "offline"
    | "redirect_302"
    | "generic_404_json"
    | "generic_404_html"
    | "mismatched_key_200"
    | "malformed_200"
    | "ack_exact_key_a"
    | "typed_not_found_503"
    | "typed_not_found_401"
    | "typed_not_found_key_b" = "offline";
  const observedFetchInits: (RequestInit | undefined)[] = [];
  let keyAId = "";
  let keyBId = "";

  const revoker = createCloudControlKeyRevoker({
    config: { apiUrl, anonKey },
    fetchFn: async (_input, init) => {
      observedFetchInits.push(init);
      const reqBody = typeof init?.body === "string" ? (JSON.parse(init.body) as { command?: { key_id?: string } }) : {};
      const requestedKeyId = String(reqBody.command?.key_id ?? "").toLowerCase();
      switch (fetchScenario) {
        case "offline":
          throw new Error("Network offline");
        case "redirect_302":
          return new Response(null, { status: 302, headers: { location: "https://evil.example/steal" } });
        case "generic_404_json":
          return new Response(JSON.stringify({ error: "not_found" }), {
            status: 404,
            headers: { "content-type": "application/json" },
          });
        case "generic_404_html":
          return new Response("<html>404 Not Found</html>", {
            status: 404,
            headers: { "content-type": "text/html" },
          });
        case "mismatched_key_200":
          return new Response(
            JSON.stringify({
              status: "accepted",
              ok: true,
              key_id: randomUUID(),
              revoked_at: new Date().toISOString(),
              already_revoked: false,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        case "malformed_200":
          return new Response(JSON.stringify({ status: "accepted", ok: true }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        case "ack_exact_key_a":
          if (requestedKeyId === keyAId) {
            return new Response(
              JSON.stringify({
                status: "accepted",
                ok: true,
                key_id: keyAId,
                revoked_at: new Date().toISOString(),
                already_revoked: false,
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          }
          return new Response(JSON.stringify({ error: "not_found" }), {
            status: 404,
            headers: { "content-type": "application/json" },
          });
        case "typed_not_found_503":
          return new Response(
            JSON.stringify({ error: "control_key_not_found", key_id: requestedKeyId }),
            { status: 503, headers: { "content-type": "application/json" } },
          );
        case "typed_not_found_401":
          return new Response(
            JSON.stringify({ error: "control_key_not_found", key_id: requestedKeyId }),
            { status: 401, headers: { "content-type": "application/json" } },
          );
        case "typed_not_found_key_b":
          if (requestedKeyId === keyBId) {
            return new Response(
              JSON.stringify({ error: "control_key_not_found", key_id: keyBId }),
              { status: 404, headers: { "content-type": "application/json" } },
            );
          }
          return new Response(JSON.stringify({ error: "not_found" }), {
            status: 404,
            headers: { "content-type": "application/json" },
          });
      }
    },
  });

  const accounts = new ShellAccountManager({
    config: { apiUrl, anonKey, mcpOrigin: "https://mcp.commonswarm.com" },
    goTrue: {
      buildPkceAuthorizeUrl: () => `${apiUrl}/auth/v1/authorize`,
      exchangePkceCode: async () => { throw new Error("unused"); },
      verifyUser: async () => { throw new Error("unused"); },
      refreshSession: async () => { throw new Error("unused"); },
      signOutLocal: async () => ({ revoked: true }),
    },
    storage,
    locks,
    registeredCallbackUrls: ["https://commonswarm.com/app"],
  });

  const lifecycle = createWebControlKeyLifecycle({
    accounts,
    apiUrl,
    controlKeyStore: new MemoryControlKeyStore(),
    fenceStorage: storage,
    locks,
    revokeCloudControlKey: revoker,
  });

  const makeTokens = (token: string) => ({
    accessToken: token,
    refreshToken: `rt-${token}`,
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: ownerId, email: "owner@example.com", displayName: "Owner" },
  });

  // Enqueue TWO offline pending revocations: keyA and keyB.
  const login1 = await accounts.commitSignedInSession(makeTokens("tok-1"));
  const keyA = await generateOwnerControlKeyPair(undefined, { clientKind: "web", label: "Key A" });
  keyAId = keyA.metadata.keyId.toLowerCase();
  await lifecycle.controlKeyStore.putControlKey(scope, {
    metadata: keyA.metadata,
    privateKey: keyA.privateKey,
    publicKey: keyA.publicKey,
  });
  await lifecycle.signOutAccount(login1.loginId);

  const login2 = await accounts.commitSignedInSession(makeTokens("tok-2"));
  const keyB = await generateOwnerControlKeyPair(undefined, { clientKind: "web", label: "Key B" });
  keyBId = keyB.metadata.keyId.toLowerCase();
  await lifecycle.controlKeyStore.putControlKey(scope, {
    metadata: keyB.metadata,
    privateKey: keyB.privateKey,
    publicKey: keyB.publicKey,
  });
  await lifecycle.signOutAccount(login2.loginId);

  const login3 = await accounts.commitSignedInSession(makeTokens("tok-3"));
  const pinned3: PinnedAccountContext = {
    userId: ownerId,
    loginId: login3.loginId,
    workspaceId: randomUUID(),
    viewGeneration: 3,
    isCurrent: () => accounts.getActiveAccount()?.loginId === login3.loginId,
  };
  assert.deepEqual(
    lifecycle.listPendingControlKeyRevocations(ownerId).map((e) => e.keyId).sort(),
    [keyAId, keyBId].sort(),
  );

  // 1. HTTP 302 redirect on bearer POST -> refused (redirect: "error" set AND 3xx explicitly refused), receipts kept!
  fetchScenario = "redirect_302";
  const redirRes = await lifecycle.retryPendingControlKeyRevocations(pinned3, { accessToken: "tok-3" });
  assert.equal(redirRes.cleared.length, 0);
  assert.equal(redirRes.pending.length, 2);
  assert.ok(observedFetchInits.every((init) => init?.redirect === "error"), "bearer revocation POST MUST set redirect: 'error'");
  assert.match(redirRes.pending[0]?.lastError ?? "", /Refused redirect \(HTTP 302\)/);

  // 2. Generic HTTP 404 (both JSON { error: "not_found" } and reverse-proxy HTML 404) -> receipts kept!
  for (const scenario of ["generic_404_json", "generic_404_html", "mismatched_key_200", "malformed_200"] as const) {
    fetchScenario = scenario;
    const res = await lifecycle.retryPendingControlKeyRevocations(pinned3, { accessToken: "tok-3" });
    assert.equal(res.cleared.length, 0, `${scenario} must NEVER clear pending revocation`);
    assert.equal(res.pending.length, 2, `${scenario} must retain both pending revocations`);
  }

  // 3. Malformed, filtered, foreign, active, or missing rows in my_owner_control_keys keep receipts intact!
  const keyC = await generateOwnerControlKeyPair(undefined, { clientKind: "web", label: "Key C Active" });
  const rawDirectoryRows: unknown[] = [
    // Malformed row (dropped by parseOwnerControlKeyRow)
    { key_id: keyAId, user_id: ownerId, broken: true },
    // Tampered fingerprint row (filtered out by parseOwnerControlKeyRow)
    {
      key_id: keyBId,
      user_id: ownerId,
      label: "Tampered",
      client_kind: "web",
      public_key_p256: keyB.metadata.publicKeyP256,
      fingerprint_sha256: "f".repeat(64),
      created_at: new Date().toISOString(),
      revoked_at: new Date().toISOString(),
    },
    // Foreign user's revoked row with matching keyAId (filtered out)
    {
      key_id: keyAId,
      user_id: randomUUID(),
      label: "Foreign",
      client_kind: "web",
      public_key_p256: keyA.metadata.publicKeyP256,
      fingerprint_sha256: keyA.metadata.fingerprintSha256,
      created_at: new Date().toISOString(),
      revoked_at: new Date().toISOString(),
    },
    // Active unrelated keyC (keyA and keyB are missing from valid parsed rows)
    {
      key_id: keyC.metadata.keyId,
      user_id: ownerId,
      label: "Key C Active",
      client_kind: "web",
      public_key_p256: keyC.metadata.publicKeyP256,
      fingerprint_sha256: keyC.metadata.fingerprintSha256,
      created_at: new Date().toISOString(),
      revoked_at: null,
    },
  ];
  const observeConn = new ShellConnectionManager({
    transport: {
      read: async () => ({ keys: rawDirectoryRows }) as never,
      command: async () => { throw new Error("unused"); },
    } as ConstructorParameters<typeof ShellConnectionManager>[0]["transport"],
  });
  const observePairing = createStockPairing(
    { apiUrl, anonKey: "fixture-anon", mcpOrigin: "https://mcp.commonswarm.com" },
    lifecycle.controlKeyStore,
    observeConn,
    {
      onCloudKeysObserved: (uid, keys) => lifecycle.reconcilePendingControlKeyRevocations(uid, keys),
    },
  );
  // Trigger fetchParsedCloudKeys via ensureKey (using local keyC so no register command runs).
  await lifecycle.controlKeyStore.putControlKey(scope, {
    metadata: keyC.metadata,
    privateKey: keyC.privateKey,
    publicKey: keyC.publicKey,
    wrappedHybridKey: {
      wrappingKey: (await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"])) as CryptoKey,
      iv: new Uint8Array(12),
      ciphertext: new ArrayBuffer(0),
      publicKey: "stub",
      loginId: login3.loginId,
    },
  });
  await observePairing.ensureKey(pinned3, { accountTrust: false });
  assert.deepEqual(
    lifecycle.listPendingControlKeyRevocations(ownerId).map((e) => e.keyId).sort(),
    [keyAId, keyBId].sort(),
    "malformed, filtered, foreign, active, and missing rows must keep both pending revocations intact",
  );

  // 4. Explicit revoked row for keyA ONLY in my_owner_control_keys clears ONLY keyA (keyB remains pending!).
  rawDirectoryRows.push({
    key_id: keyAId,
    user_id: ownerId,
    label: "Key A",
    client_kind: "web",
    public_key_p256: keyA.metadata.publicKeyP256,
    fingerprint_sha256: keyA.metadata.fingerprintSha256,
    created_at: new Date().toISOString(),
    revoked_at: new Date().toISOString(),
  });
  await observePairing.ensureKey(pinned3, { accountTrust: false });
  assert.deepEqual(
    lifecycle.listPendingControlKeyRevocations(ownerId).map((e) => e.keyId),
    [keyBId],
    "explicit revoked row for keyA must clear ONLY keyA",
  );

  // 5. Re-queue keyA and verify operation-specific authoritative HTTP 200 ack clears ONLY keyA,
  //    then typed control_key_not_found with exact key_id clears keyB!
  lifecycle.reconcilePendingControlKeyRevocations(ownerId, [{ keyId: keyBId, userId: randomUUID(), revokedAt: new Date().toISOString() }]);
  assert.equal(lifecycle.listPendingControlKeyRevocations(ownerId).length, 1, "foreign userId revoked row must not clear");

  fetchScenario = "offline";
  const login4 = await accounts.commitSignedInSession(makeTokens("tok-4"));
  await lifecycle.awaitScopeErasureIfPending(ownerId);
  // keyC was erased on same-user re-login -> pending now has [keyB, keyC]!
  const keyCId = keyC.metadata.keyId.toLowerCase();
  assert.deepEqual(
    lifecycle.listPendingControlKeyRevocations(ownerId).map((e) => e.keyId).sort(),
    [keyBId, keyCId].sort(),
  );
  // Authoritative HTTP 200 ack for keyC (reusing keyAId slot for exact match):
  keyAId = keyCId;
  fetchScenario = "ack_exact_key_a";
  const pinned4: PinnedAccountContext = {
    userId: ownerId,
    loginId: login4.loginId,
    workspaceId: randomUUID(),
    viewGeneration: 4,
    isCurrent: () => accounts.getActiveAccount()?.loginId === login4.loginId,
  };
  const ackRes = await lifecycle.retryPendingControlKeyRevocations(pinned4, { accessToken: "tok-4" });
  assert.deepEqual(ackRes.cleared, [keyCId]);
  assert.deepEqual(ackRes.pending.map((e) => e.keyId), [keyBId]);

  // Matching-body 503 and 401 MUST keep keyB persisted as pending; only exact typed 404 clears it.
  for (const scenario of ["typed_not_found_503", "typed_not_found_401"] as const) {
    fetchScenario = scenario;
    const nonAuthoritativeRes = await lifecycle.retryPendingControlKeyRevocations(pinned4, { accessToken: "tok-4" });
    assert.deepEqual(nonAuthoritativeRes.cleared, [], `${scenario} must never clear pending revocation`);
    assert.deepEqual(
      nonAuthoritativeRes.pending.map((e) => e.keyId),
      [keyBId],
      `${scenario} must retain pending revocation`,
    );
    assert.deepEqual(
      lifecycle.listPendingControlKeyRevocations(ownerId).map((e) => e.keyId),
      [keyBId],
      `${scenario} must remain persisted in storage`,
    );
  }

  fetchScenario = "typed_not_found_key_b";
  const typedRes = await lifecycle.retryPendingControlKeyRevocations(pinned4, { accessToken: "tok-4" });
  assert.deepEqual(typedRes.cleared, [keyBId]);
  assert.equal(typedRes.pending.length, 0);
  assert.deepEqual(lifecycle.listPendingControlKeyRevocations(ownerId), []);

  // 6. Coordinator KEM-swap witness: same signing keys + changed kem_key_id on a subsequent poll
  //    MUST bust pinMemoKey and resolve identity_changed!
  const hostId = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const hostPq1 = await generateHostDeviceIdentityPqV2(hostId);
  const hostAtt1 = await signHostDeviceAttestationV2({
    identity: hostId,
    pqV2: hostPq1,
    ownerUserId: ownerId,
    controlKeyEpoch: 1,
    issuedAtMs: Date.now(),
    expiresAtMs: Date.now() + 60_000,
  });
  const hostPq2 = { ...hostPq1, kemKeyId: randomUUID() };
  const hostAtt2 = await signHostDeviceAttestationV2({
    identity: hostId,
    pqV2: hostPq2,
    ownerUserId: ownerId,
    controlKeyEpoch: 1,
    issuedAtMs: Date.now(),
    expiresAtMs: Date.now() + 60_000,
  });
  const makeAutoHost = (att: typeof hostAtt1) => ({
    ownerUserId: ownerId,
    label: "Auto KEM Host",
    lastSeenAt: new Date().toISOString(),
    revokedAt: null,
    controlKeyEpoch: 1,
    deviceId: hostId.deviceId,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
    secretBoxPubX25519: hostId.secretBoxPubX25519,
    secretBoxPubSig: hostId.secretBoxPubSig,
    accountIdentity: {
      deviceGeneration: 1,
      identityPubEd25519: hostId.identityPubEd25519,
      identityPubMlDsa65: hostPq1.identityPubMlDsa65,
      hybridFingerprintSha384: att.fingerprintSha384,
      identityKeyId: hostPq1.identityKeyId,
      attestation: att.carrier,
      pairingMode: "account_auto" as const,
      publishedAt: new Date().toISOString(),
    },
  });
  const cloudStoreKeys: Record<string, unknown>[] = [];
  const coordConn = new ShellConnectionManager({
    transport: {
      read: async () => ({ keys: [...cloudStoreKeys] }) as never,
      command: async (_p, request) => {
        const sub = request.command;
        const tup = sub.pq_v2 as Record<string, unknown>;
        const popCarrier = tup.enrollment_pop as Record<string, unknown>;
        const verified = await verifyEnrollmentPopV2({
          carrier: popCarrier,
          expectedRole: "owner",
          expectedOwnerUserId: ownerId,
          expectedTargetId: `account:${ownerId.toLowerCase()}`,
          expectedKeyId: String(sub.key_id),
          expectedChallengeNonce: pqDecodeBase64Url(String(popCarrier.challenge_nonce), { exactBytes: 32 }),
          nowMs: Date.now(),
        });
        assert.ok(verified.ok);
        const row = {
          user_id: ownerId,
          key_id: sub.key_id,
          client_kind: sub.client_kind,
          label: sub.label,
          public_key_p256: sub.public_key_p256,
          fingerprint_sha256: sub.fingerprint_sha256,
          created_at: new Date().toISOString(),
          revoked_at: null,
          account_trusted_at: new Date().toISOString(),
          pq_protocol_floor: 2,
          pq_suite: tup.suite,
          pq_pubkey_ml_dsa_65: tup.ml_dsa_65_public_key,
          pq_hybrid_fingerprint_sha384: verified.fingerprintSha384,
        };
        cloudStoreKeys.push(row);
        return { key: row } as never;
      },
    } as ConstructorParameters<typeof ShellConnectionManager>[0]["transport"],
  });
  const coordPairing = createStockPairing(
    { apiUrl, anonKey: "fixture-anon", mcpOrigin: "https://mcp.commonswarm.com" },
    new MemoryControlKeyStore(),
    coordConn,
  );
  const coord = createStockAutoPairingCoordinator(coordPairing);
  const sync1 = await coord.sync([makeAutoHost(hostAtt1)], pinned4);
  assert.equal(sync1.pairingStatesByDeviceId.get(hostId.deviceId), "ready");
  const sync2 = await coord.sync([makeAutoHost(hostAtt2)], pinned4);
  assert.equal(sync2.pairingStatesByDeviceId.get(hostId.deviceId), "identity_changed");
  assert.equal(sync2.pairedConfigsByDeviceId.size, 0);

  lifecycle.dispose();
  accounts.destroy();
});
