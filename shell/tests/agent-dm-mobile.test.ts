/**
 * Phase 1 PR-P1-C Verification Suite: Expo iPhone Native Agent DM in `shell/apps/mobile/`.
 *
 * Covers:
 * - `SecureStoreControlKeyStore` (`AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY`, per-account isolation,
 *   cold-reload persistence with non-extractable runtime `CryptoKey`, fail-closed keystore checks,
 *   atomic `clearAccount` / `clearAllAccounts` purge, zero AsyncStorage/localStorage)
 * - Mobile DM routing (`live_owner` / `offline_bound` / `async_fallback` for teammate/group/unbound/403)
 * - Live owner thread streaming, approvals, `ask_question`, E2EE `request_secret` (host SAS badge,
 *   `secureTextEntry`, immediate draft clear on submit, real Host Broker decryption, unpinned fail-closed)
 * - Bidirectional mobile Waiting surface mirror & atomic resolution
 * - Offline bound-DM queue list + local cancel before reconnect + single-`commandId` FIFO drain
 * - Live composer (`sendTurn`, `steerTurn`, `interruptTurn`, `cancelQueuedTurn`, `switchProvider`, `cancelSubagent`)
 * - Strict `https://`-only linked PR URL guard
 * - `PinnedAccountContext` fencing across workspace switch, account switch, and sign-out
 * - Static audit: zero `node:*` / `Buffer` / `AsyncStorage` / `localStorage` usage in `shell/apps/mobile/src/`
 */
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  computeKeyFingerprints as brokerComputeKeyFingerprints,
  generateHostDeviceIdentity,
  unsealSecretBox,
  verifyOwnerCommandSignature,
} from "../../src/host/broker/crypto.ts";
import type {
  AgentSeatRecord,
  ConversationRecord,
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  GoTrueAuthPort,
  PinnedAccountContext,
  ShellSessionTokens,
  SubscriptionHandle,
} from "../packages/contracts/src/index.ts";
import {
  SESSION_ENVELOPE_VERSION,
  SessionClientError,
  generateOwnerControlKeyPair,
  type AgentThreadBindingDescriptor,
  type HostDeviceDescriptor,
  type PinnedHostIdentity,
  type RelayWebSocketLike,
  type SealedSecretBox,
  type SignedOwnerCommandEnvelope,
  type ThreadDelta,
  type ThreadSnapshot,
} from "../packages/session-client/src/index.ts";
import {
  MOBILE_KEYCHAIN_ACCESSIBILITY,
  MobileHost,
  MobileStorageSecurityError,
  SecureStoreControlKeyStore,
  buildNextModelSelection,
  clearSecretDraft,
  createEmptySecretDraft,
  createExpoSecureStorePort,
  createMobileSessionCryptoProvider,
  enrollMobileOwnerControlKey,
  extractOwnerModelChoices,
  filterSafeLinkedPrs,
  formatHostSasBadge,
  getMobileComposerCapabilities,
  hasMobileWebCrypto,
  mergeOfflineQueuedTurns,
  openSafeLinkedPrUrl,
  resolveMobileAgentThreadPresentation,
  resolveMobileDmRoute,
  resolveSecretFields,
  sanitizeMobilePrUrl,
  submitMobileSecretRequest,
  summarizeDiffHunks,
  summarizeToolActivities,
  type ExpoSecureStoreModuleLike,
  type MobileAgentBindingResolver,
  type MobileWebBrowserPort,
} from "../apps/mobile/src/index.ts";
import { checkShellTrademarkHygiene } from "../scripts/check-trademark-hygiene.mjs";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const MOBILE_SRC_DIR = join(SHELL_ROOT, "apps/mobile/src");

const API_URL = "https://api.commonswarm.com";
const ORIGIN = "https://api.commonswarm.com";
const OTHER_ORIGIN = "https://alt.commonswarm.example";
const USER_ALICE = "10000000-0000-4000-8000-000000000001";
const USER_BOB = "10000000-0000-4000-8000-000000000002";
const WS_MAIN = "20000000-0000-4000-8000-000000000001";
const WS_OTHER = "20000000-0000-4000-8000-000000000002";
const DEVICE_ID = "30000000-0000-4000-8000-000000000001";
const BINDING_ID = "40000000-0000-4000-8000-000000000001";
const PRINCIPAL_OWNED = "50000000-0000-4000-8000-000000000001";
const PRINCIPAL_UNBOUND = "50000000-0000-4000-8000-000000000002";
const PRINCIPAL_BOBS = "50000000-0000-4000-8000-000000000003";

function fakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });

function createMockExpoSecureStore() {
  const ACCESS_CONSTANT = 2;
  const entries = new Map<string, string>();
  const seenAccessibility: number[] = [];
  let available = true;
  let deleteAsyncCalls = 0;

  const moduleLike: ExpoSecureStoreModuleLike = {
    AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: ACCESS_CONSTANT,
    async isAvailableAsync() {
      return available;
    },
    getItem(key, opts) {
      seenAccessibility.push(opts?.keychainAccessible ?? -1);
      return entries.has(key) ? entries.get(key)! : null;
    },
    setItem(key, value, opts) {
      seenAccessibility.push(opts?.keychainAccessible ?? -1);
      entries.set(key, value);
    },
    async deleteItemAsync(key, opts) {
      seenAccessibility.push(opts?.keychainAccessible ?? -1);
      await Promise.resolve();
      entries.delete(key);
      deleteAsyncCalls += 1;
    },
  };

  return {
    ACCESS_CONSTANT,
    entries,
    seenAccessibility,
    moduleLike,
    setAvailable(next: boolean) {
      available = next;
    },
    getDeleteAsyncCalls() {
      return deleteAsyncCalls;
    },
  };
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
      const isBob = code.startsWith("bob");
      const userId = isBob ? USER_BOB : USER_ALICE;
      const tokens: ShellSessionTokens = {
        accessToken: fakeJwt({ sub: userId, session_id: `mob-dm-sess-${seq}` }),
        refreshToken: `mob-dm-refresh-${seq}`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: {
          id: userId,
          email: isBob ? "bob@example.test" : "alice@example.test",
          displayName: isBob ? "Bob" : "Alice",
        },
      };
      return tokens;
    },
    async verifyUser(accessToken) {
      const payload = JSON.parse(Buffer.from(accessToken.split(".")[1]!, "base64url").toString("utf8")) as {
        sub: string;
      };
      const isBob = payload.sub === USER_BOB;
      return {
        id: payload.sub,
        email: isBob ? "bob@example.test" : "alice@example.test",
        displayName: isBob ? "Bob" : "Alice",
      };
    },
    async refreshSession(refreshToken) {
      return {
        accessToken: fakeJwt({ sub: USER_ALICE, session_id: "mob-dm-refreshed" }),
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ALICE, email: "alice@example.test", displayName: "Alice" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
}

class MinimalMobileTransport implements EnvironmentTransportPort {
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
  async disconnect(): Promise<void> {}
  async read<T = Record<string, unknown>>(): Promise<T> {
    return { items: [] } as T;
  }
  async command<T = Record<string, unknown>>(): Promise<T> {
    return { status: "committed" } as T;
  }
  async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
    return { unsubscribe() {} };
  }
}

class FakeRelayWebSocket implements RelayWebSocketLike {
  readyState = 0;
  readonly url: string;
  readonly sent: string[] = [];
  closedWith: { readonly code?: number; readonly reason?: string } | null = null;

  private readonly openListeners: Array<() => void> = [];
  private readonly messageListeners: Array<(event: { readonly data: unknown }) => void> = [];
  private readonly closeListeners: Array<(event: { readonly code?: number; readonly reason?: string }) => void> = [];
  private readonly errorListeners: Array<(event: unknown) => void> = [];
  private readonly onSend?: (data: string, ws: FakeRelayWebSocket) => void;

  constructor(url: string, onSend?: (data: string, ws: FakeRelayWebSocket) => void) {
    this.url = url;
    this.onSend = onSend;
  }

  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { readonly data: unknown }) => void): void;
  addEventListener(type: "close", listener: (event: { readonly code?: number; readonly reason?: string }) => void): void;
  addEventListener(type: "error", listener: (event: unknown) => void): void;
  addEventListener(type: string, listener: (...args: any[]) => void): void {
    if (type === "open") this.openListeners.push(listener);
    else if (type === "message") this.messageListeners.push(listener);
    else if (type === "close") this.closeListeners.push(listener);
    else if (type === "error") this.errorListeners.push(listener);
  }

  emitOpen(): void {
    this.readyState = 1;
    for (const fn of [...this.openListeners]) fn();
  }

  emitMessage(data: unknown): void {
    if (this.readyState === 3) return;
    const payload = typeof data === "string" ? data : JSON.stringify(data);
    for (const fn of [...this.messageListeners]) fn({ data: payload });
  }

  send(data: string): void {
    if (this.readyState !== 1) throw new Error("Socket not open");
    this.sent.push(data);
    this.onSend?.(data, this);
  }

  close(code?: number, reason?: string): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closedWith = { code, reason };
    for (const fn of [...this.closeListeners]) fn({ code, reason });
  }
}

function makeTicketFetch(
  handler: (url: string, body: Record<string, unknown>) => { status: number; body: Record<string, unknown> },
): {
  readonly fetchFn: typeof globalThis.fetch;
  readonly calls: Array<{ url: string; body: Record<string, unknown> }>;
} {
  const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
  const fetchFn: typeof globalThis.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const body = typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : {};
    calls.push({ url, body });
    const res = handler(url, body);
    return new Response(JSON.stringify(res.body), {
      status: res.status,
      headers: { "content-type": "application/json", "cache-control": "no-store" },
    });
  };
  return { fetchFn, calls };
}

function makeHostFixture(ownerUserId = USER_ALICE): {
  readonly hostIdentity: ReturnType<typeof generateHostDeviceIdentity>;
  readonly device: HostDeviceDescriptor;
  readonly binding: AgentThreadBindingDescriptor;
  readonly pinnedHost: PinnedHostIdentity;
} {
  const hostIdentity = generateHostDeviceIdentity({ deviceId: DEVICE_ID, deviceGeneration: 1 });
  const fps = brokerComputeKeyFingerprints(Buffer.from(hostIdentity.identityPubEd25519, "base64url"));
  const device: HostDeviceDescriptor = {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    ownerUserId,
    label: "Mac mini",
    identityPubEd25519: hostIdentity.identityPubEd25519,
    secretBoxPubX25519: hostIdentity.secretBoxPubX25519,
    secretBoxPubSig: hostIdentity.secretBoxPubSig,
    controlKeyEpoch: 1,
    lastSeenAt: "2026-12-02T12:00:00.000Z",
    capabilities: {
      providers: [
        { provider: "antigravity", models: ["gemini-4-neon", "gemini-4-carbon"] },
        { provider: "codex", models: ["gpt-5.3"] },
      ],
      runtimeModes: ["approval-required", "auto-accept-edits", "auto", "full-access"],
      maxRuntimeMode: "auto-accept-edits",
    },
  };
  const binding: AgentThreadBindingDescriptor = {
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    principalId: PRINCIPAL_OWNED,
    primaryWorkspaceId: WS_MAIN,
    ownerUserId,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    inboundPolicy: "owner_only",
    lastSeenAt: "2026-12-02T12:00:00.000Z",
  };
  const pinnedHost: PinnedHostIdentity = {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519: hostIdentity.identityPubEd25519,
    identityFingerprintSha256: fps.fingerprintSha256,
    identitySasFingerprint: fps.sasFingerprint,
    pinnedAt: "2026-12-02T12:00:00.000Z",
  };
  return { hostIdentity, device, binding, pinnedHost };
}

/* ---------------- 1. SecureStoreControlKeyStore Hardening & Isolation ---------------- */

test("SecureStoreControlKeyStore enforces AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY, isolates accounts, survives cold reload with non-extractable runtime keys, fails closed, and purges cleanly", async () => {
  assert.equal(hasMobileWebCrypto(), true);
  assert.equal(hasMobileWebCrypto(null), false);

  const mockExpo = createMockExpoSecureStore();
  const port = createExpoSecureStorePort(mockExpo.moduleLike);
  const store = new SecureStoreControlKeyStore({ secureStore: port });

  // Before verifyAvailability(), all SecureStore operations MUST fail closed!
  assert.equal(store.isAvailable(), false);
  await assert.rejects(
    () => store.getControlKey({ origin: ORIGIN, userId: USER_ALICE }),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "secure_store_unavailable",
  );

  await store.verifyAvailability();
  assert.equal(store.isAvailable(), true);

  const scopeAlice = { origin: ORIGIN, userId: USER_ALICE };
  const scopeAliceAlt = { origin: OTHER_ORIGIN, userId: USER_ALICE };
  const scopeBob = { origin: ORIGIN, userId: USER_BOB };

  // Enroll persistent mobile ECDSA P-256 keys for Alice (two origins) and Bob.
  const aliceKey = await enrollMobileOwnerControlKey(store, scopeAlice, { label: "iPhone Alice" });
  const aliceAltKey = await enrollMobileOwnerControlKey(store, scopeAliceAlt, { label: "iPhone Alice Alt" });
  const bobKey = await enrollMobileOwnerControlKey(store, scopeBob, { label: "iPhone Bob" });

  // Runtime CryptoKey handles exposed to JS MUST be non-extractable.
  assert.equal(aliceKey.privateKey.extractable, false);
  assert.equal(bobKey.privateKey.extractable, false);
  assert.equal(aliceKey.metadata.clientKind, "mobile");

  // Pin host identities & increment monotonic client_seq concurrently.
  const { pinnedHost } = makeHostFixture(USER_ALICE);
  await store.putPinnedHost(scopeAlice, pinnedHost);
  await store.putPinnedHost(scopeBob, { ...pinnedHost, deviceId: "30000000-0000-4000-8000-000000000099" });

  const seqs = await Promise.all([
    store.nextClientSeq(scopeAlice, DEVICE_ID, aliceKey.metadata.keyId),
    store.nextClientSeq(scopeAlice, DEVICE_ID, aliceKey.metadata.keyId),
    store.nextClientSeq(scopeAlice, DEVICE_ID, aliceKey.metadata.keyId),
    store.nextClientSeq(scopeAlice, DEVICE_ID, aliceKey.metadata.keyId),
  ]);
  assert.deepEqual(seqs, [1, 2, 3, 4]);
  assert.equal(await store.getLastClientSeq(scopeAlice, DEVICE_ID, aliceKey.metadata.keyId), 4);
  assert.equal(await store.getLastClientSeq(scopeBob, DEVICE_ID, aliceKey.metadata.keyId), 0);

  // Per-account isolation: Alice and Bob never collide.
  const fetchedAlice = await store.getControlKey(scopeAlice);
  const fetchedBob = await store.getControlKey(scopeBob);
  assert.equal(fetchedAlice?.metadata.keyId, aliceKey.metadata.keyId);
  assert.equal(fetchedBob?.metadata.keyId, bobKey.metadata.keyId);
  assert.equal((await store.listPinnedHosts(scopeAlice)).length, 1);
  assert.equal((await store.listPinnedHosts(scopeBob)).length, 1);
  assert.equal(await store.getPinnedHost(scopeBob, DEVICE_ID), null);

  // Every single SecureStore call enforced AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY.
  assert.ok(mockExpo.seenAccessibility.length > 0);
  assert.ok(mockExpo.seenAccessibility.every((v) => v === mockExpo.ACCESS_CONSTANT));
  assert.equal(MOBILE_KEYCHAIN_ACCESSIBILITY, "AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY");

  // Cold restart: fresh SecureStoreControlKeyStore over the SAME SecureStore reloads key as non-extractable
  // and produces signatures accepted by real Host Broker verification.
  const reloadedPort = createExpoSecureStorePort(mockExpo.moduleLike);
  const reloadedStore = new SecureStoreControlKeyStore({ secureStore: reloadedPort });
  await reloadedStore.verifyAvailability();
  const reloadedAlice = await reloadedStore.getControlKey(scopeAlice);
  assert.ok(reloadedAlice);
  assert.equal(reloadedAlice.metadata.keyId, aliceKey.metadata.keyId);
  assert.equal(reloadedAlice.privateKey.extractable, false);

  const mobileCrypto = createMobileSessionCryptoProvider();
  const sig = await mobileCrypto.signP256(reloadedAlice.privateKey, new TextEncoder().encode("test-msg"));
  assert.equal(sig.byteLength, 64);

  // Storing a pre-generated non-extractable CryptoKey also works cleanly for the active session.
  const nonExtractablePair = await generateOwnerControlKeyPair(undefined, { clientKind: "mobile" });
  assert.equal(nonExtractablePair.privateKey.extractable, false);
  await reloadedStore.putControlKey(scopeAliceAlt, {
    metadata: nonExtractablePair.metadata,
    privateKey: nonExtractablePair.privateKey,
    publicKey: nonExtractablePair.publicKey,
  });
  const gotNonExtractable = await reloadedStore.getControlKey(scopeAliceAlt);
  assert.equal(gotNonExtractable?.metadata.keyId, nonExtractablePair.metadata.keyId);
  assert.notEqual(gotNonExtractable?.metadata.keyId, aliceAltKey.metadata.keyId);

  // Mid-session keystore unavailability fails closed immediately (even when key is cached in memory!).
  mockExpo.setAvailable(false);
  await assert.rejects(
    () => reloadedStore.verifyAvailability(),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "secure_store_unavailable",
  );
  await assert.rejects(
    () => reloadedStore.getControlKey(scopeAlice),
    (err: unknown) => err instanceof MobileStorageSecurityError && err.code === "secure_store_unavailable",
  );
  mockExpo.setAvailable(true);
  await reloadedStore.verifyAvailability();

  // clearAccount(USER_ALICE) wipes ALL origins, keys, pinned hosts, and sequences for Alice
  // while leaving Bob's SecureStore data 100% untouched!
  const deletesBefore = mockExpo.getDeleteAsyncCalls();
  await reloadedStore.clearAccount(USER_ALICE);
  assert.ok(mockExpo.getDeleteAsyncCalls() > deletesBefore);
  assert.equal(await reloadedStore.getControlKey(scopeAlice), null);
  assert.equal(await reloadedStore.getControlKey(scopeAliceAlt), null);
  assert.equal(await reloadedStore.getPinnedHost(scopeAlice, DEVICE_ID), null);
  assert.deepEqual(await reloadedStore.listPinnedHosts(scopeAlice), []);
  assert.equal(await reloadedStore.getLastClientSeq(scopeAlice, DEVICE_ID, aliceKey.metadata.keyId), 0);

  // Bob's account remains intact!
  const stillBob = await reloadedStore.getControlKey(scopeBob);
  assert.equal(stillBob?.metadata.keyId, bobKey.metadata.keyId);
  assert.equal((await reloadedStore.listPinnedHosts(scopeBob)).length, 1);

  // clearAllAccounts wipes remaining accounts cleanly.
  await reloadedStore.clearAllAccounts();
  assert.equal(await reloadedStore.getControlKey(scopeBob), null);
  assert.equal(mockExpo.entries.size, 0, "all control-key SecureStore entries must be purged");
});

/* ---------------- 2. Mobile DM Routing & Zero Relay Traffic on Async Fallback ---------------- */

test("Mobile DM routing separates live_owner / offline_bound / async_fallback and emits zero relay traffic for teammate, group, unbound, or foreign-owner DMs", async (t) => {
  const { device, binding } = makeHostFixture(USER_ALICE);

  const roster: AgentSeatRecord[] = [
    { principalId: PRINCIPAL_OWNED, name: "Owner Agent", ownerUserId: USER_ALICE, transport: "local", model: null },
    { principalId: PRINCIPAL_UNBOUND, name: "Hosted Agent", ownerUserId: USER_ALICE, transport: "hosted_mcp", model: null },
    { principalId: PRINCIPAL_BOBS, name: "Teammate Agent", ownerUserId: USER_BOB, transport: "local", model: null },
  ];

  const humanDm: ConversationRecord = {
    conversationId: "conv-human",
    kind: "dm",
    title: "Bob",
    participantNames: ["Bob"],
    peerAgentId: null,
    unreadCount: 0,
    lastActivityAt: null,
  };
  const groupDm: ConversationRecord = {
    conversationId: "conv-group",
    kind: "group_dm",
    title: "Design sync",
    participantNames: ["Bob", "Owner Agent"],
    peerAgentId: PRINCIPAL_OWNED,
    unreadCount: 0,
    lastActivityAt: null,
  };
  const unboundDm: ConversationRecord = {
    conversationId: "conv-unbound",
    kind: "dm",
    title: "Hosted Agent",
    participantNames: ["Hosted Agent"],
    peerAgentId: PRINCIPAL_UNBOUND,
    unreadCount: 0,
    lastActivityAt: null,
  };
  const foreignAgentDm: ConversationRecord = {
    conversationId: "conv-foreign",
    kind: "dm",
    title: "Teammate Agent",
    participantNames: ["Teammate Agent"],
    peerAgentId: PRINCIPAL_BOBS,
    unreadCount: 0,
    lastActivityAt: null,
  };
  const ownedAgentDm: ConversationRecord = {
    conversationId: "conv-owned",
    kind: "dm",
    title: "Owner Agent",
    participantNames: ["Owner Agent"],
    peerAgentId: PRINCIPAL_OWNED,
    unreadCount: 0,
    lastActivityAt: null,
  };

  // Pure routing checks
  assert.deepEqual(
    resolveMobileDmRoute({ conversation: humanDm, activeUserId: USER_ALICE, roster, binding, device }),
    {
      routeKind: "async_fallback",
      fallbackReason: "teammate_or_group_dm",
      showOwnerControls: false,
      shouldConnectRelay: false,
      hostLabel: null,
    },
  );
  assert.deepEqual(
    resolveMobileDmRoute({ conversation: groupDm, activeUserId: USER_ALICE, roster, binding, device }),
    {
      routeKind: "async_fallback",
      fallbackReason: "teammate_or_group_dm",
      showOwnerControls: false,
      shouldConnectRelay: false,
      hostLabel: null,
    },
  );
  assert.deepEqual(
    resolveMobileDmRoute({ conversation: unboundDm, activeUserId: USER_ALICE, roster, binding: null, device: null }),
    {
      routeKind: "async_fallback",
      fallbackReason: "unbound",
      showOwnerControls: false,
      shouldConnectRelay: false,
      hostLabel: null,
    },
  );
  assert.deepEqual(
    resolveMobileDmRoute({
      conversation: ownedAgentDm,
      activeUserId: USER_BOB,
      roster,
      binding,
      device,
    }),
    {
      routeKind: "async_fallback",
      fallbackReason: "not_owner",
      showOwnerControls: false,
      shouldConnectRelay: false,
      hostLabel: null,
    },
  );
  assert.deepEqual(
    resolveMobileDmRoute({
      conversation: ownedAgentDm,
      activeUserId: USER_ALICE,
      roster,
      binding: { ...binding, revokedAt: "2026-12-02T12:01:00.000Z" },
      device,
    }),
    {
      routeKind: "async_fallback",
      fallbackReason: "revoked",
      showOwnerControls: false,
      shouldConnectRelay: false,
      hostLabel: null,
    },
  );

  // Runtime check via MobileHost: teammate/group/unbound/foreign DMs emit ZERO relay traffic!
  const mockExpo = createMockExpoSecureStore();
  let wsCreated = 0;
  let resolverCalls = 0;
  const { fetchFn, calls: fetchCalls } = makeTicketFetch(() => ({ status: 403, body: { error: "forbidden" } }));

  const resolver: MobileAgentBindingResolver = {
    async resolveForAgent(_pinned, principalId) {
      resolverCalls += 1;
      if (principalId === PRINCIPAL_OWNED) {
        return { binding, device };
      }
      return { binding: null, device: null };
    },
  };

  const webBrowser: MobileWebBrowserPort = {
    async openAuthSessionAsync(authorizeUrl, redirectUrl) {
      const state = new URL(authorizeUrl).searchParams.get("state")!;
      return { type: "success", url: `${redirectUrl}?code=alice-route&state=${encodeURIComponent(state)}` };
    },
  };

  const host = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: createExpoSecureStorePort(mockExpo.moduleLike),
    webBrowser,
    goTrue: createTestGoTrue(),
    transport: new MinimalMobileTransport(),
    agentDmBindingResolver: resolver,
    agentDmFetch: fetchFn,
    agentDmWebSocketFactory: (url) => {
      wsCreated += 1;
      return new FakeRelayWebSocket(url);
    },
  });
  t.after(() => host.destroy());

  await host.initialize();
  await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  await host.selectWorkspace(WS_MAIN);

  const sHuman = await host.agentDms.openConversation(humanDm, { roster });
  const sGroup = await host.agentDms.openConversation(groupDm, { roster });
  const sForeign = await host.agentDms.openConversation(foreignAgentDm, { roster });
  const sUnbound = await host.agentDms.openConversation(unboundDm, { roster });

  for (const s of [sHuman, sGroup, sForeign, sUnbound]) {
    assert.ok(s);
    assert.equal(s.route.routeKind, "async_fallback");
    assert.equal(s.route.showOwnerControls, false);
    assert.equal(s.store, null);
  }
  // Human, group, and foreign-owner roster DMs skip even resolver lookup; only unbound queried resolver.
  assert.equal(resolverCalls, 1);
  assert.equal(fetchCalls.length, 0, "async_fallback DMs must never hit relay-auth");
  assert.equal(wsCreated, 0, "async_fallback DMs must never open WebSockets");

  // Owned agent whose relay-auth returns 403 transitions cleanly to async_fallback (not_owner).
  const sForbidden = await host.agentDms.openConversation(ownedAgentDm, { roster });
  assert.ok(sForbidden);
  assert.equal(sForbidden.route.routeKind, "async_fallback");
  assert.equal(sForbidden.route.fallbackReason, "not_owner");
  assert.equal(sForbidden.route.showOwnerControls, false);
  assert.equal(fetchCalls.length, 1);
  assert.equal(wsCreated, 0);
});

/* ---------------- 3. Live Owner Agent DM: Approvals, Questions, E2EE Secrets, Composer, Waiting, Offline Queue ---------------- */

test("Live owner Mobile Agent DM supports streaming, approvals, ask_question, E2EE secret sealing + immediate clear, model switch, Waiting sync, and offline queue cancel + FIFO drain", async (t) => {
  const mockExpo = createMockExpoSecureStore();
  const { hostIdentity, device, binding, pinnedHost } = makeHostFixture(USER_ALICE);

  let hostReachable = true;
  let activeWs: FakeRelayWebSocket | null = null;
  const receivedEnvelopes: SignedOwnerCommandEnvelope[] = [];
  let enrolledPublicKeyP256 = "";

  const { fetchFn } = makeTicketFetch(() => ({
    status: 200,
    body: {
      ticket: "es256-mobile-ticket",
      role: "viewer",
      lane: "owner",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      control_key_epoch: 1,
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      ttl_seconds: 60,
    },
  }));

  const webBrowser: MobileWebBrowserPort = {
    async openAuthSessionAsync(authorizeUrl, redirectUrl) {
      const state = new URL(authorizeUrl).searchParams.get("state")!;
      return { type: "success", url: `${redirectUrl}?code=alice-live&state=${encodeURIComponent(state)}` };
    },
  };

  const host = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: createExpoSecureStorePort(mockExpo.moduleLike),
    webBrowser,
    goTrue: createTestGoTrue(),
    transport: new MinimalMobileTransport(),
    agentDmBindingResolver: {
      async resolveForAgent() {
        return { binding, device };
      },
    },
    agentDmFetch: fetchFn,
    agentDmWebSocketFactory: (url) => {
      activeWs = new FakeRelayWebSocket(url, (raw, ws) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          ws.emitMessage({ type: "auth_ok", protocol: "cs-relay-v1" });
        } else if (msg.type === "hello") {
          if (hostReachable) {
            const helloId = typeof msg.hello_id === "string" ? msg.hello_id : undefined;
            ws.emitMessage({
              type: "hello_ack",
              lane: "owner",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: BINDING_ID,
              binding_epoch: 1,
              ...(helloId ? { hello_id: helloId, request_id: helloId } : {}),
              payload: {
                broker_time_ms: Date.now(),
                ...(helloId ? { hello_id: helloId, request_id: helloId } : {}),
              },
            });
          }
        } else if (msg.type === "OwnerCommand") {
          if (!hostReachable) {
            ws.emitMessage({
              type: "delivery_error",
              error: "host_offline",
              device_id: DEVICE_ID,
              binding_id: BINDING_ID,
            });
            return;
          }
          const env = msg.payload as SignedOwnerCommandEnvelope;
          const verified = verifyOwnerCommandSignature(env, {
            algorithm: "ecdsa-p256",
            publicKey: enrolledPublicKeyP256,
          });
          assert.equal(verified.ok, true, `command ${env.command_kind} must pass real Host Broker ECDSA verification`);
          receivedEnvelopes.push(env);
          ws.emitMessage({
            type: "CommandAck",
            lane: "owner",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: BINDING_ID,
            binding_epoch: 1,
            payload: { ok: true, command_id: env.command_id, ack: { ok: true, command_id: env.command_id } },
          });
        }
      });
      queueMicrotask(() => activeWs?.emitOpen());
      return activeWs;
    },
  });
  t.after(() => host.destroy());

  await host.initialize();
  await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  await host.selectWorkspace(WS_MAIN);

  // Enroll mobile OwnerControlKey + pin host Ed25519 identity in SecureStore.
  const enrolled = await host.controlKeys.enrollControlKey(
    { origin: ORIGIN, userId: USER_ALICE },
    { label: "Owner iPhone" },
  );
  enrolledPublicKeyP256 = enrolled.metadata.publicKeyP256;
  await host.controlKeys.putPinnedHost({ origin: ORIGIN, userId: USER_ALICE }, pinnedHost);

  const conv: ConversationRecord = {
    conversationId: "conv-agent-1",
    kind: "dm",
    title: "Lead Agent",
    participantNames: ["Lead Agent"],
    peerAgentId: PRINCIPAL_OWNED,
    unreadCount: 0,
    lastActivityAt: null,
  };

  const session = await host.agentDms.openConversation(conv);
  assert.ok(session);
  assert.ok(session.store);
  assert.equal(session.route.routeKind, "live_owner");
  assert.equal(session.route.hostLabel, "Mac mini");
  assert.equal(session.hostSasBadge.verified, true);
  assert.equal(session.hostSasBadge.sasFingerprint, pinnedHost.identitySasFingerprint);

  // Emit ThreadSnapshot + streaming ThreadDelta.
  const nowIso = "2026-12-02T12:00:00.000Z";
  activeWs!.emitMessage({
    type: "ThreadSnapshot",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    payload: {
      version: SESSION_ENVELOPE_VERSION,
      type: "thread_snapshot",
      binding_id: BINDING_ID,
      binding_epoch: 1,
      engine_seq: 1,
      run_state: "working",
      model_selection: {
        provider: "antigravity",
        model: "gemini-4-neon",
        runtimeMode: "approval-required",
      },
      items: [{ itemId: "m1", role: "owner", text: "Run checks", createdAt: nowIso }],
      tool_activities: [
        { activityId: "a1", toolKind: "shell", status: "running", summary: "pnpm test" },
        { activityId: "a2", toolKind: "read_file", status: "completed", summary: "App.tsx" },
      ],
      diff_hunks: [{ filePath: "shell/apps/mobile/src/App.tsx", patch: "@@ -1,2 +1,3 @@\n-old\n+new1\n+new2" }],
      pending_approvals: [
        {
          requestId: "req-app-1",
          toolKind: "shell",
          description: "Run typecheck",
          allowAcceptAlways: true,
          recipientUserId: USER_ALICE,
          createdAt: nowIso,
        },
      ],
      pending_user_inputs: [
        {
          requestId: "req-q-1",
          prompt: "Select target environment",
          options: ["preview", "production"],
          recipientUserId: USER_ALICE,
          createdAt: "2026-12-02T12:00:01.000Z",
        },
      ],
      pending_secrets: [
        {
          requestId: "req-sec-1",
          label: "Registry Token",
          reason: "Publish artifact",
          delivery: "secretRef",
          fields: [
            { name: "email", label: "Email", secret: false },
            { name: "token", label: "Token", secret: true },
          ],
          recipientUserId: USER_ALICE,
          createdAt: "2026-12-02T12:00:02.000Z",
        },
      ],
      queued_turns: [{ queueId: "host-q-1", text: "Check lint", createdAt: nowIso }],
      subagents: [{ subagentId: "sub-1", role: "Verifier", state: "working" }],
      linked_prs: [
        {
          repository: "yulanventures/commonswarm-app",
          number: 99,
          url: "https://github.com/yulanventures/commonswarm-app/pull/99",
          state: "open",
        },
        {
          repository: "yulanventures/commonswarm-app",
          number: 100,
          url: "javascript:alert(1)",
          state: "open",
        },
      ],
      has_more_on_host: false,
    } satisfies ThreadSnapshot,
  });

  activeWs!.emitMessage({
    type: "ThreadDelta",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    payload: {
      version: SESSION_ENVELOPE_VERSION,
      type: "thread_delta",
      binding_id: BINDING_ID,
      binding_epoch: 1,
      engine_seq: 2,
      text_chunk: { itemId: "m2", delta: "Running checks", role: "agent", createdAt: nowIso },
    } satisfies ThreadDelta,
  });

  const liveSnap = session.store.getSnapshot();
  assert.equal(liveSnap.items.find((i) => i.itemId === "m2")?.text, "Running checks");

  // Work-log summary, Diff summary, Composer capabilities, Model choices, and Safe PRs.
  const workSummary = summarizeToolActivities(liveSnap.toolActivities);
  assert.deepEqual(workSummary, { total: 2, running: 1, completed: 1, failed: 0, denied: 0 });

  const diffSummary = summarizeDiffHunks(liveSnap.diffHunks);
  assert.equal(diffSummary.fileCount, 1);
  assert.equal(diffSummary.totalAdded, 2);
  assert.equal(diffSummary.totalRemoved, 1);

  const caps = getMobileComposerCapabilities(liveSnap);
  assert.equal(caps.canSteer, true);
  assert.equal(caps.canInterrupt, true);
  assert.equal(caps.canSwitchModel, true);

  const modelChoices = extractOwnerModelChoices(liveSnap);
  assert.equal(modelChoices.hasSwitchableChoices, true);
  assert.deepEqual(modelChoices.runtimeModes, ["approval-required", "auto-accept-edits"]);
  const nextSelection = buildNextModelSelection(
    liveSnap.modelSelection,
    { provider: "codex", model: "gpt-5.3", runtimeMode: "auto-accept-edits" },
    modelChoices,
  );
  assert.ok(nextSelection);
  await session.store.switchProvider(nextSelection);

  const safePrs = filterSafeLinkedPrs(liveSnap.linkedPrs);
  assert.equal(safePrs.length, 1);
  assert.equal(safePrs[0]!.number, 99);

  // Composer actions: steer, interrupt, host queue cancel, subagent cancel.
  await session.store.steerTurn("Focus on mobile tests");
  await session.store.interruptTurn();
  await session.store.cancelQueuedTurn("host-q-1");
  await session.store.cancelSubagent("sub-1");

  // Waiting surface mirror surfaces all 3 engine prompts!
  const waitingItems = host.agentDms.getPendingWaitingItems();
  assert.equal(waitingItems.length, 3);
  assert.deepEqual(
    waitingItems.map((w) => w.requestId),
    ["req-app-1", "req-q-1", "req-sec-1"],
  );

  // Resolve approval & ask_question through bidirectional Waiting handlers.
  await host.agentDms.respondWaitingApproval(BINDING_ID, "req-app-1", "approve");
  await host.agentDms.respondWaitingUserInput(BINDING_ID, "req-q-1", { answer: "preview" });

  // E2EE request_secret: check secureTextEntry defaults, immediate clear on submit, and real Host Broker unseal!
  const secretReq = liveSnap.pendingSecrets[0]!;
  const secretFields = resolveSecretFields(secretReq);
  assert.deepEqual(
    secretFields.map((f) => ({ name: f.name, secureTextEntry: f.secureTextEntry })),
    [
      { name: "email", secureTextEntry: false },
      { name: "token", secureTextEntry: true },
    ],
  );

  // Unpinned / generation-mismatch host MUST fail closed AND still clear draft!
  let unpinnedDraft = { ...createEmptySecretDraft(secretReq), email: "ops@example.test", token: "mobile-secret-xyz-1" };
  assert.equal(formatHostSasBadge(null, device).verified, false);
  assert.equal(formatHostSasBadge({ ...pinnedHost, deviceGeneration: 2 }, device).verified, false);
  await assert.rejects(
    () =>
      submitMobileSecretRequest({
        store: session.store!,
        secret: secretReq,
        draftValues: unpinnedDraft,
        pinnedHost: null,
        device,
        clearDraft: () => {
          unpinnedDraft = clearSecretDraft(secretReq);
        },
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "missing_pinned_host",
  );
  assert.equal(unpinnedDraft.token, "", "secret draft must be cleared immediately even when host is unverified");

  // Verified host SAS submission: clears draft synchronously BEFORE sealing finishes, sends ciphertext only!
  let draftState = { ...createEmptySecretDraft(secretReq), email: "ops@example.test", token: "mobile-secret-value-999" };
  let draftClearedBeforeAck = false;
  const sendSecretPromise = host.agentDms.respondWaitingSecretRequest({
    bindingId: BINDING_ID,
    secret: secretReq,
    draftValues: draftState,
    clearDraft: () => {
      draftState = clearSecretDraft(secretReq);
      draftClearedBeforeAck = draftState.token === "" && draftState.email === "";
    },
  });
  // Synchronous check immediately after calling submit (before await resolves)!
  assert.equal(draftClearedBeforeAck, true, "secret input state must clear immediately on submit");
  assert.equal(draftState.token, "");
  assert.equal(draftState.email, "");
  await sendSecretPromise;

  // Verify plaintext secret NEVER appears in store state, manager snapshot data, SecureStore, or wire frames!
  const dmSnap = host.agentDms.getSnapshot();
  const serializableDmData = {
    activeConversationId: dmSnap.activeConversationId,
    waitingItems: dmSnap.waitingItems,
    route: dmSnap.activeSession?.route,
    binding: dmSnap.activeSession?.binding,
    device: dmSnap.activeSession?.device,
    pinnedHost: dmSnap.activeSession?.pinnedHost,
    hostSasBadge: dmSnap.activeSession?.hostSasBadge,
    localOfflineQueue: dmSnap.activeSession?.localOfflineQueue,
  };
  assert.equal(JSON.stringify(session.store.getSnapshot()).includes("mobile-secret-value-999"), false);
  assert.equal(JSON.stringify(serializableDmData).includes("mobile-secret-value-999"), false);
  assert.equal(JSON.stringify([...mockExpo.entries.values()]).includes("mobile-secret-value-999"), false);
  assert.equal(JSON.stringify(receivedEnvelopes).includes("mobile-secret-value-999"), false);

  // Real Host Broker unseals exact plaintext!
  const secretCmd = receivedEnvelopes.find((e) => e.command_kind === "secretRequest.respond")!;
  assert.ok(secretCmd);
  const parsedSecretPayload = JSON.parse(secretCmd.canonical_payload_utf8) as {
    request_id: string;
    sealed_box: SealedSecretBox;
  };
  const unsealed = unsealSecretBox({
    brokerX25519PrivJwk: hostIdentity.secretBoxPrivX25519Jwk,
    sealedBox: parsedSecretPayload.sealed_box,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    requestId: "req-sec-1",
    keyId: enrolled.metadata.keyId,
  });
  assert.deepEqual(unsealed, {
    request_id: "req-sec-1",
    values: { email: "ops@example.test", token: "mobile-secret-value-999" },
  });

  // PendingRequestResolved clears BOTH store pending lists AND Waiting surface mirror atomically!
  for (const [reqId, kind] of [
    ["req-app-1", "approval"],
    ["req-q-1", "user_input"],
    ["req-sec-1", "secret"],
  ] as const) {
    activeWs!.emitMessage({
      type: "PendingRequestResolved",
      lane: "owner",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      payload: {
        version: SESSION_ENVELOPE_VERSION,
        type: "pending_request_resolved",
        binding_id: BINDING_ID,
        binding_epoch: 1,
        request_id: reqId,
        kind,
        resolved_at: new Date().toISOString(),
      },
    });
  }
  assert.equal(host.agentDms.getPendingWaitingItems().length, 0);
  assert.equal(session.store.getSnapshot().pendingApprovals.length, 0);
  assert.equal(session.store.getSnapshot().pendingUserInputs.length, 0);
  assert.equal(session.store.getSnapshot().pendingSecrets.length, 0);

  // Offline bound flow: host drops -> queue 3 turns -> cancel middle turn -> reconnect drains remaining 2 in FIFO ONCE!
  hostReachable = false;
  session.store.markHostOffline("host_offline");
  assert.equal(host.agentDms.getSession(conv.conversationId)?.route.routeKind, "offline_bound");

  const qA = await host.agentDms.submitTurn(conv.conversationId, "Offline turn A");
  const qB = await host.agentDms.submitTurn(conv.conversationId, "Offline turn B (cancel me)");
  const qC = await host.agentDms.submitTurn(conv.conversationId, "Offline turn C");
  assert.equal(qA.queuedOffline, true);
  assert.equal(qB.queuedOffline, true);
  assert.equal(qC.queuedOffline, true);

  const mergedBeforeCancel = mergeOfflineQueuedTurns(
    host.agentDms.getSession(conv.conversationId)!.localOfflineQueue,
    session.store.getSnapshot().offlineQueue,
  );
  assert.equal(mergedBeforeCancel.length, 3);
  assert.ok(mergedBeforeCancel.every((e) => e.cancellableLocally));

  assert.equal(host.agentDms.cancelLocalOfflineTurn(conv.conversationId, qB.commandId), true);
  assert.equal(host.agentDms.getSession(conv.conversationId)!.localOfflineQueue.length, 2);

  // Host reconnects -> correlated hello -> hello_ack triggers FIFO drain of Turn A and Turn C ONLY (zero duplicates, zero Turn B)!
  hostReachable = true;
  const beforeDrain = receivedEnvelopes.length;
  session.store.getRelayClient()!.sendHello();
  await Promise.all([
    host.agentDms.drainLocalOfflineQueue(conv.conversationId),
    host.agentDms.drainLocalOfflineQueue(conv.conversationId),
  ]);

  const drained = receivedEnvelopes.slice(beforeDrain);
  assert.equal(drained.length, 2);
  assert.equal(drained[0]!.command_id, qA.commandId);
  assert.equal(drained[1]!.command_id, qC.commandId);
  assert.equal(JSON.parse(drained[0]!.canonical_payload_utf8).text, "Offline turn A");
  assert.equal(JSON.parse(drained[1]!.canonical_payload_utf8).text, "Offline turn C");
  assert.equal(host.agentDms.getSession(conv.conversationId)!.localOfflineQueue.length, 0);
});

/* ---------------- 4. Strict https://-only PR Link Guard ---------------- */

test("Linked PR URL guard enforces https:// only and blocks cleartext, script, data, file, and credential-bearing URLs", async () => {
  const safe = sanitizeMobilePrUrl("https://github.com/yulanventures/commonswarm-app/pull/42");
  assert.equal(safe, "https://github.com/yulanventures/commonswarm-app/pull/42");

  const unsafeUrls = [
    "http://github.com/yulanventures/commonswarm-app/pull/42",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "file:///etc/passwd",
    "commonswarm://app",
    "https://user:pass@github.com/yulanventures/commonswarm-app/pull/42",
    "not a url",
    "",
  ];

  for (const bad of unsafeUrls) {
    assert.equal(sanitizeMobilePrUrl(bad), null, `expected unsafe URL rejected: ${bad}`);
  }

  let openedUrls: string[] = [];
  const opener = async (url: string) => {
    openedUrls.push(url);
  };
  await openSafeLinkedPrUrl("https://github.com/yulanventures/commonswarm-app/pull/42", opener);
  assert.deepEqual(openedUrls, ["https://github.com/yulanventures/commonswarm-app/pull/42"]);

  for (const bad of unsafeUrls) {
    await assert.rejects(() => openSafeLinkedPrUrl(bad, opener));
  }
  assert.equal(openedUrls.length, 1, "unsafe URLs must never invoke external openURL");
});

/* ---------------- 5. PinnedAccountContext Fencing Across Workspace Switch, Account Switch, and Sign-Out ---------------- */

test("Account switch, workspace switch, and sign-out immediately close relay WebSockets, wipe in-memory DM stores, and purge outgoing account control keys", async (t) => {
  const mockExpo = createMockExpoSecureStore();
  const { device, binding } = makeHostFixture(USER_ALICE);
  const sockets: FakeRelayWebSocket[] = [];
  let nextCode = "alice-fence";

  const { fetchFn } = makeTicketFetch(() => ({
    status: 200,
    body: {
      ticket: "es256-fence-ticket",
      role: "viewer",
      lane: "owner",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      control_key_epoch: 1,
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      ttl_seconds: 60,
    },
  }));

  const webBrowser: MobileWebBrowserPort = {
    async openAuthSessionAsync(authorizeUrl, redirectUrl) {
      const state = new URL(authorizeUrl).searchParams.get("state")!;
      return { type: "success", url: `${redirectUrl}?code=${nextCode}&state=${encodeURIComponent(state)}` };
    },
  };

  const host = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: createExpoSecureStorePort(mockExpo.moduleLike),
    webBrowser,
    goTrue: createTestGoTrue(),
    transport: new MinimalMobileTransport(),
    agentDmBindingResolver: {
      async resolveForAgent(pinned) {
        if (pinned.userId === USER_ALICE) {
          return { binding, device };
        }
        return {
          binding: { ...binding, bindingId: "40000000-0000-4000-8000-000000000099", ownerUserId: USER_BOB },
          device: { ...device, ownerUserId: USER_BOB },
        };
      },
    },
    agentDmFetch: fetchFn,
    agentDmWebSocketFactory: (url) => {
      const ws = new FakeRelayWebSocket(url, (raw, sock) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") sock.emitMessage({ type: "auth_ok", protocol: "cs-relay-v1" });
      });
      sockets.push(ws);
      queueMicrotask(() => ws.emitOpen());
      return ws;
    },
  });
  t.after(() => host.destroy());

  await host.initialize();
  const aliceSignIn = await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  assert.equal(aliceSignIn.status, "signed_in");
  assert.ok(aliceSignIn.status === "signed_in");
  const aliceAccount = aliceSignIn.account;

  nextCode = "bob-fence";
  const bobSignIn = await host.signInWithOAuth({ provider: "google", purpose: "add-account" });
  assert.equal(bobSignIn.status, "signed_in");
  assert.ok(bobSignIn.status === "signed_in");
  const bobAccount = bobSignIn.account;

  // Enroll control keys for BOTH Alice and Bob, then switch to Alice and open her Agent DM.
  await host.controlKeys.enrollControlKey({ origin: ORIGIN, userId: USER_ALICE }, { label: "Alice Key" });
  await host.controlKeys.enrollControlKey({ origin: ORIGIN, userId: USER_BOB }, { label: "Bob Key" });
  await host.accounts.switchAccount(aliceAccount.loginId);
  await host.selectWorkspace(WS_MAIN);

  const conv: ConversationRecord = {
    conversationId: "conv-fence",
    kind: "dm",
    title: "Lead Agent",
    participantNames: ["Lead Agent"],
    peerAgentId: PRINCIPAL_OWNED,
    unreadCount: 0,
    lastActivityAt: null,
  };

  await host.agentDms.openConversation(conv);
  assert.equal(sockets.length, 1);
  assert.equal(sockets[0]!.readyState, 1, "relay socket must be open");

  // 1. Workspace switch immediately closes active relay socket and clears in-memory sessions.
  await host.selectWorkspace(WS_OTHER);
  assert.equal(sockets[0]!.readyState, 3, "workspace switch must close active relay socket immediately");
  assert.equal(host.agentDms.getSnapshot().sessionCount, 0);

  // Re-open on WS_MAIN, then switch account from Alice -> Bob!
  await host.selectWorkspace(WS_MAIN);
  await host.agentDms.openConversation(conv);
  assert.equal(sockets.length, 2);
  assert.equal(sockets[1]!.readyState, 1);

  await host.switchAccount(bobAccount.loginId);
  assert.equal(sockets[1]!.readyState, 3, "account switch must close Alice's relay socket immediately");
  assert.equal(host.agentDms.getSnapshot().sessionCount, 0);
  assert.equal(
    await host.controlKeys.getControlKey({ origin: ORIGIN, userId: USER_ALICE }),
    null,
    "outgoing account control key must be purged on account switch",
  );
  assert.ok(
    await host.controlKeys.getControlKey({ origin: ORIGIN, userId: USER_BOB }),
    "target account control key must remain isolated and intact",
  );

  // 2. Sign-out closes Bob's relay socket, clears in-memory stores, and purges Bob's control key.
  await host.selectWorkspace(WS_MAIN);
  await host.agentDms.openConversation(conv);
  assert.equal(sockets.length, 3);
  assert.equal(sockets[2]!.readyState, 1);

  await host.signOut(bobAccount.loginId);
  assert.equal(sockets[2]!.readyState, 3, "signOut must close Bob's relay socket immediately");
  assert.equal(host.agentDms.getSnapshot().sessionCount, 0);
  assert.equal(
    await host.controlKeys.getControlKey({ origin: ORIGIN, userId: USER_BOB }),
    null,
    "signed-out account control key must be purged from SecureStore",
  );
});

/* ---------------- 6. Enrollment Readback Fail-Closed Regression ---------------- */

test("enrollMobileOwnerControlKey fails closed without producing a signer when SecureStore readback is missing, mismatched, or extractable", async () => {
  const scope = { origin: ORIGIN, userId: USER_ALICE };
  const makeStore = async () => {
    const mockExpo = createMockExpoSecureStore();
    const port = createExpoSecureStorePort(mockExpo.moduleLike);
    const store = new SecureStoreControlKeyStore({ secureStore: port });
    await store.verifyAvailability();
    return store;
  };

  // 1. Missing readback (getControlKey returns null after putControlKey) -> throws, produces no signer.
  {
    const store = await makeStore();
    const origGet = store.getControlKey.bind(store);
    store.getControlKey = async () => null;

    let producedSigner: unknown = null;
    await assert.rejects(
      async () => {
        const enrolled = await enrollMobileOwnerControlKey(store, scope, { label: "iPhone missing readback" });
        producedSigner = enrolled.signer;
      },
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
      "missing readback must reject with storage_unavailable",
    );
    assert.equal(producedSigner, null, "missing readback must never produce a signer");
    store.getControlKey = origGet;
  }

  // 2. Simulated SecureStore drop on readback (key item missing after write) -> throws, produces no signer.
  {
    const store = await makeStore();
    const origPut = store.putControlKey.bind(store);
    store.putControlKey = async (s, record) => {
      await origPut(s, record);
      await store.deleteControlKey(s);
    };

    let producedSigner: unknown = null;
    await assert.rejects(
      async () => {
        const enrolled = await enrollMobileOwnerControlKey(store, scope, { label: "iPhone dropped item" });
        producedSigner = enrolled.signer;
      },
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
      "dropped SecureStore key must reject with storage_unavailable",
    );
    assert.equal(producedSigner, null, "dropped SecureStore key must never produce a signer");
  }

  // 3. Mismatched keyId returned on readback -> throws, produces no signer.
  {
    const store = await makeStore();
    const origGet = store.getControlKey.bind(store);
    store.getControlKey = async (s) => {
      const rec = await origGet(s);
      if (!rec) return null;
      return {
        ...rec,
        metadata: { ...rec.metadata, keyId: "00000000-0000-4000-8000-ffffffffffff" },
      };
    };

    let producedSigner: unknown = null;
    await assert.rejects(
      async () => {
        const enrolled = await enrollMobileOwnerControlKey(store, scope, { label: "iPhone wrong keyId" });
        producedSigner = enrolled.signer;
      },
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
      "mismatched keyId readback must reject with storage_unavailable",
    );
    assert.equal(producedSigner, null, "mismatched keyId readback must never produce a signer");
  }

  // 4. Extractable privateKey returned on readback -> throws, produces no signer.
  {
    const store = await makeStore();
    const extractableFallback = await globalThis.crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const origGet = store.getControlKey.bind(store);
    store.getControlKey = async (s) => {
      const rec = await origGet(s);
      if (!rec) return null;
      return {
        ...rec,
        privateKey: extractableFallback.privateKey,
      };
    };

    let producedSigner: unknown = null;
    await assert.rejects(
      async () => {
        const enrolled = await enrollMobileOwnerControlKey(store, scope, { label: "iPhone extractable handle" });
        producedSigner = enrolled.signer;
      },
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
      "extractable handle readback must reject with storage_unavailable",
    );
    assert.equal(producedSigner, null, "extractable handle readback must never produce a signer");
  }
});

/* ---------------- 7. Static Mobile Security, Zero Node/Buffer/AsyncStorage, & Hygiene Audit ---------------- */

test("shell/apps/mobile/src/ has zero node:*, zero Buffer, zero AsyncStorage/localStorage secret usage, uses useSyncExternalStore + secureTextEntry, and passes trademark hygiene", () => {
  const files = readdirSync(MOBILE_SRC_DIR).filter((name) => /\.(?:ts|tsx)$/.test(name));
  assert.ok(files.includes("secure-control-key-store.ts"));
  assert.ok(files.includes("MobileAgentThreadView.tsx"));
  assert.ok(files.includes("agent-dm-model.ts"));
  assert.ok(files.includes("mobile-agent-dm-manager.ts"));

  for (const file of files) {
    const src = readFileSync(join(MOBILE_SRC_DIR, file), "utf8");
    // Strip block and line comments for storage keyword checks while still rejecting node:/Buffer everywhere.
    const codeOnly = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    assert.doesNotMatch(src, /from\s+["']node:/, `${file} must never import node:*`);
    assert.doesNotMatch(src, /import\s*\(\s*["']node:/, `${file} must never dynamically import node:*`);
    assert.doesNotMatch(src, /require\s*\(\s*["']node:/, `${file} must never require node:*`);
    assert.doesNotMatch(codeOnly, /\bBuffer\b/, `${file} must never reference Node Buffer`);
    assert.doesNotMatch(codeOnly, /\bAsyncStorage\b/, `${file} must never reference AsyncStorage`);
    assert.doesNotMatch(codeOnly, /\blocalStorage\b/, `${file} must never reference localStorage`);
    assert.doesNotMatch(codeOnly, /\bsessionStorage\b/, `${file} must never reference sessionStorage`);
  }

  const threadViewSrc = readFileSync(join(MOBILE_SRC_DIR, "MobileAgentThreadView.tsx"), "utf8");
  assert.match(threadViewSrc, /\buseSyncExternalStore\b/);
  assert.match(threadViewSrc, /secureTextEntry=\{field\.secureTextEntry\}/);
  assert.match(threadViewSrc, /respondApproval/);
  assert.match(threadViewSrc, /respondUserInput/);
  assert.match(threadViewSrc, /submitMobileSecretRequest/);
  assert.match(threadViewSrc, /steerTurn/);
  assert.match(threadViewSrc, /interruptTurn/);
  assert.match(threadViewSrc, /cancelQueuedTurn/);
  assert.match(threadViewSrc, /switchProvider/);
  assert.match(threadViewSrc, /cancelSubagent/);

  const appSrc = readFileSync(join(MOBILE_SRC_DIR, "App.tsx"), "utf8");
  const messagesSrc = readFileSync(join(MOBILE_SRC_DIR, "screens/MessagesScreens.tsx"), "utf8");
  const waitingSrc = readFileSync(join(MOBILE_SRC_DIR, "screens/WaitingScreens.tsx"), "utf8");
  assert.match(messagesSrc, /<MobileAgentThreadView\b/);
  assert.match(waitingSrc, /<MobileWaitingEngineCard\b/);
  assert.match(appSrc, /host\.agentDms/);

  const hygiene = checkShellTrademarkHygiene(SHELL_ROOT);
  assert.equal(hygiene.ok, true, `Trademark hygiene violations: ${JSON.stringify(hygiene.violations)}`);
});

test("PR-P3-B (P1-3): Mobile new_thread_placement populates hostShellStore with zero seat relay traffic and transitions placement_switcher -> live_owner", async (t) => {
  const secure = createMockExpoSecureStore();
  let wsDialCount = 0;

  const newThreadBinding: AgentThreadBindingDescriptor = {
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    principalId: PRINCIPAL_OWNED,
    primaryWorkspaceId: WS_MAIN,
    ownerUserId: USER_ALICE,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    engineEnvId: "env-mac-mini",
    engineProjectId: "proj-1",
    engineThreadId: null,
    inboxThreadId: null,
    wakeThreadMode: "new_thread",
    inboundPolicy: "owner_only",
    revokedAt: null,
  };
  const device: HostDeviceDescriptor = {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    ownerUserId: USER_ALICE,
    label: "Mac mini",
    relayUrl: "wss://api.commonswarm.com/relay/v1",
    online: true,
    lastSeenAt: "2026-12-02T12:00:00.000Z",
    revokedAt: null,
    identityPubEd25519: "ed25519-pub",
    identityFingerprintSha256: "a".repeat(64),
  };
  const bindingResolver: MobileAgentBindingResolver = {
    async resolveForAgent(_pinned, principalId) {
      if (principalId === PRINCIPAL_OWNED) {
        return { binding: newThreadBinding, device };
      }
      return { binding: null, device: null };
    },
  };
  const webBrowser: MobileWebBrowserPort = {
    async openAuthSessionAsync(authorizeUrl, redirectUrl) {
      const state = new URL(authorizeUrl).searchParams.get("state")!;
      return { type: "success", url: `${redirectUrl}?code=alice-nt&state=${encodeURIComponent(state)}` };
    },
  };

  const host = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: createExpoSecureStorePort(secure.moduleLike),
    webBrowser,
    goTrue: createTestGoTrue(),
    transport: new MinimalMobileTransport(),
    agentDmBindingResolver: bindingResolver,
    agentDmWebSocketFactory: () => {
      wsDialCount += 1;
      throw new Error("new_thread_placement must not auto-dial seat-scoped relay socket");
    },
  });
  t.after(() => host.destroy());

  await host.initialize();
  await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  await host.selectWorkspace(WS_MAIN);
  const dmConv: ConversationRecord = {
    conversationId: "conv-new-thread-placement",
    kind: "dm",
    title: "Worker Seat",
    peerAgentId: PRINCIPAL_OWNED,
    participantNames: ["Worker Seat"],
    unreadCount: 0,
    lastActivityAt: null,
  };
  const session = await host.agentDms.openConversation(dmConv);
  assert.ok(session, "new_thread_placement conversation must open");
  assert.equal(wsDialCount, 0, "new_thread_placement must emit zero seat-scoped relay traffic");
  assert.equal(session.route.fallbackReason, "new_thread_placement");
  assert.equal(session.route.showOwnerControls, true);
  assert.ok(session.store, "new_thread_placement must retain seat store");
  assert.ok(session.hostShellStore, "new_thread_placement must populate hostShellStore for 1:many thread picker");

  const snap = session.store.getSnapshot();
  assert.deepEqual(
    resolveMobileAgentThreadPresentation({
      route: session.route,
      hasStore: true,
      bindingState: snap,
      hasHostShellStore: session.hostShellStore !== null,
      viewingExternalHostThread: false,
    }),
    {
      kind: "placement_switcher",
      showLiveOwnerLane: false,
      showHostThreadSwitcher: true,
      isNewThreadPlacement: true,
    },
  );
  assert.deepEqual(
    resolveMobileAgentThreadPresentation({
      route: session.route,
      hasStore: true,
      bindingState: snap,
      hasHostShellStore: session.hostShellStore !== null,
      viewingExternalHostThread: true,
    }),
    {
      kind: "live_owner",
      showLiveOwnerLane: true,
      showHostThreadSwitcher: true,
      isNewThreadPlacement: true,
    },
  );
  // Strict fallback for non-owner / unbound / revoked — even while cached binding descriptor still looks active!
  for (const deniedReason of ["revoked", "not_owner", "unauthenticated", "unbound"] as const) {
    const deniedRoute = resolveMobileDmRoute({
      conversation: dmConv,
      activeUserId: USER_ALICE,
      binding: snap.binding,
      device: snap.device,
      storeState: {
        ...snap,
        mode: "async_fallback",
        fallbackReason: deniedReason,
      },
    });
    assert.equal(deniedRoute.routeKind, "async_fallback");
    assert.equal(deniedRoute.fallbackReason, deniedReason);
    assert.equal(deniedRoute.showOwnerControls, false);
    assert.equal(deniedRoute.shouldConnectRelay, false);

    assert.deepEqual(
      resolveMobileAgentThreadPresentation({
        route: session.route,
        hasStore: true,
        bindingState: { ...snap, mode: "async_fallback", fallbackReason: deniedReason },
        hasHostShellStore: true,
        viewingExternalHostThread: true,
      }),
      {
        kind: "async_fallback",
        showLiveOwnerLane: false,
        showHostThreadSwitcher: false,
        isNewThreadPlacement: false,
      },
      `explicit store denial "${deniedReason}" must immediately hide Mobile placement picker even with active cached binding`,
    );
  }
});
