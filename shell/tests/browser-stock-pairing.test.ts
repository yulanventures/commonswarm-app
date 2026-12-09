import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import test from "node:test";
import { createStockPairing } from "../apps/web/src/company/stock-pairing.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/auth.ts";
import { ShellConnectionManager } from "../packages/runtime/src/connection-manager.ts";
import { MemoryControlKeyStore } from "../packages/session-client/src/crypto.ts";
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
  assert.equal(await pairing.resolve(host, pinned), null);
  const input = { pinned, host, challenge, attestationCarrier: signed.carrier, clientKind: "web" as const };
  await assert.rejects(pairing.pair({ ...input, hostSas: "0000:0000:0000:0000:0000:0000:0000:0000" }));
  const approval = await pairing.pair({ ...input, hostSas: signed.sasFingerprint });
  const saved = await store.getControlKey(resolveControlKeyScope(config.apiUrl, userId));
  assert.equal(saved?.privateKey.extractable, false);
  assert.equal(saved?.wrappedHybridKey?.wrappingKey.extractable, false);
  assert.ok(saved?.wrappedHybridKey?.ciphertext instanceof ArrayBuffer);
  const resolved = await createStockPairing(config, store, connection).resolve(host, pinned);
  assert.ok(resolved);
  assert.equal(resolved.ownerSigner.clientKeyId, approval.proof.key_id);
  assert.equal("mlDsa65SecretKey" in resolved.ownerSigner, false);
  const hello = {
    owner_user_id: userId, workspace_id: workspaceId, device_id: host.deviceId, device_generation: host.deviceGeneration,
    control_key_epoch: 1, binding_id: randomUUID(), binding_epoch: 1, device_key_id: resolved.deviceKeyId,
    signer: resolved.ownerSigner,
  };
  assert.equal((await createRelayClientHelloV2(hello)).wireFrame.client_key_id, approval.proof.key_id);
  assert.equal(await pairing.resolve({ ...host, deviceGeneration: host.deviceGeneration + 1 }, pinned), null);
  assert.equal(await pairing.resolve(host, { ...pinned, loginId: randomUUID() }), null);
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
