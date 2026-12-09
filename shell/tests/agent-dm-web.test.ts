// Owner host directory and login-fenced control key coverage.
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { test } from "node:test";
import {
  generateHostDeviceIdentity,
  unsealSecretBox,
  verifyOwnerCommandSignature,
} from "../../src/host/broker/crypto.ts";
import type { AgentWorkFacts, HomeOverview } from "../../src/protocol/home-contract.ts";
import type {
  AgentSeatRecord,
  ConversationRecord,
  GoTrueAuthPort,
  KeyValueStoragePort,
  PinnedAccountContext,
  ShellSessionTokens,
  WorkspaceMemberRecord,
} from "../packages/contracts/src/index.ts";
import {
  ShellAccountManager,
  createInProcessLockPort,
  workspaceOverviewFrom,
} from "../packages/runtime/src/index.ts";
import {
  AgentThreadStore,
  MAX_DM_IMAGE_BYTES,
  MemoryControlKeyStore,
  SESSION_ENVELOPE_VERSION,
  SessionClientError,
  WORKSPACE_BEACON_TTL_MS,
  WorkspaceStatusBeaconStore,
  computeKeyFingerprints,
  decodeBase64Url,
  generateOwnerControlKeyPair,
  type AgentStatusBeacon,
  type AgentThreadBindingDescriptor,
  type ControlKeyScope,
  type ControlKeyStore,
  type HostDeviceDescriptor,
  type PinnedHostIdentity,
  type RelayWebSocketLike,
  type SealedSecretBox,
  type SignedOwnerCommandEnvelope,
  type StoredControlKeyRecord,
  type ThreadSnapshot,
} from "../packages/session-client/src/index.ts";
import {
  FencedControlKeyStore,
  controlKeyErasureFenceStorageKey,
  createWebControlKeyLifecycle,
  type DurableFenceStoragePort,
} from "../apps/web/src/agent-dm/fenced-control-key-store.ts";
import {
  fetchOwnerHostDirectory,
  parseAgentThreadBindingRow,
  parseHostDeviceRow,
} from "../apps/web/src/agent-dm/host-directory.ts";
// @ts-expect-error plain ESM guard script
import { checkShellTrademarkHygiene } from "../scripts/check-trademark-hygiene.mjs";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const API_URL = "https://api.commonswarm.example";
const ANON_KEY = "anon-public-key-p1b";
const OWNER_ID = "10000000-0000-4000-8000-000000000001";
const TEAMMATE_ID = "10000000-0000-4000-8000-000000000002";
const WS_ID = "20000000-0000-4000-8000-000000000001";
const OTHER_WS_ID = "20000000-0000-4000-8000-000000000002";
const DEVICE_A = "30000000-0000-4000-8000-000000000001";
const DEVICE_B = "30000000-0000-4000-8000-000000000002";
const BINDING_A = "40000000-0000-4000-8000-000000000001";
const BINDING_B = "40000000-0000-4000-8000-000000000002";
const AGENT_BOUND_1 = "50000000-0000-4000-8000-000000000001";
const AGENT_BOUND_2 = "50000000-0000-4000-8000-000000000002";
const AGENT_UNBOUND = "50000000-0000-4000-8000-000000000003";
const AGENT_TEAMMATE = "50000000-0000-4000-8000-000000000004";
const NOW_MS = Date.parse("2026-12-02T12:00:00.000Z");

function createMutablePinned(params: {
  userId: string;
  workspaceId: string | null;
}): {
  readonly pinned: PinnedAccountContext;
  invalidate(): void;
  setWorkspace(ws: string | null): void;
} {
  let valid = true;
  let workspace = params.workspaceId;
  const pinned: PinnedAccountContext = Object.freeze({
    userId: params.userId,
    loginId: `login-${params.userId}`,
    workspaceId: params.workspaceId,
    viewGeneration: 1,
    isCurrent(expectedWorkspaceId?: string | null): boolean {
      if (!valid) return false;
      if (expectedWorkspaceId !== undefined && workspace !== expectedWorkspaceId) return false;
      return true;
    },
  });
  return {
    pinned,
    invalidate() {
      valid = false;
    },
    setWorkspace(ws: string | null) {
      workspace = ws;
    },
  };
}

class FakeRelaySocket implements RelayWebSocketLike {
  readyState = 0;
  readonly url: string;
  readonly sent: string[] = [];
  closed = false;

  private readonly listeners = new Map<string, Array<(arg?: any) => void>>();
  private readonly onSend?: (data: string, ws: FakeRelaySocket) => void;

  constructor(url: string, onSend?: (data: string, ws: FakeRelaySocket) => void) {
    this.url = url;
    this.onSend = onSend;
  }

  addEventListener(type: string, listener: (...args: any[]) => void): void {
    const arr = this.listeners.get(type) ?? [];
    arr.push(listener);
    this.listeners.set(type, arr);
  }

  emitOpen(): void {
    this.readyState = 1;
    for (const fn of [...(this.listeners.get("open") ?? [])]) fn();
  }

  emitMessage(payload: unknown): void {
    if (this.readyState === 3) return;
    const raw = typeof payload === "string" ? payload : JSON.stringify(payload);
    for (const fn of [...(this.listeners.get("message") ?? [])]) fn({ data: raw });
  }

  send(data: string): void {
    this.sent.push(data);
    this.onSend?.(data, this);
  }

  close(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closed = true;
    for (const fn of [...(this.listeners.get("close") ?? [])]) fn({ code, reason });
  }
}

function makeDevice(over: Partial<HostDeviceDescriptor> = {}): HostDeviceDescriptor {
  const id = over.deviceId ?? DEVICE_A;
  const gen = over.deviceGeneration ?? 1;
  const host = generateHostDeviceIdentity({ deviceId: id, deviceGeneration: gen });
  return Object.freeze({
    deviceId: id,
    deviceGeneration: gen,
    ownerUserId: OWNER_ID,
    label: "Mac mini",
    identityPubEd25519: host.identityPubEd25519,
    secretBoxPubX25519: host.secretBoxPubX25519,
    secretBoxPubSig: host.secretBoxPubSig,
    controlKeyEpoch: 1,
    lastSeenAt: new Date(NOW_MS - 10_000).toISOString(),
    revokedAt: null,
    capabilities: {
      platform: "macOS",
      providers: ["antigravity", "codex", "claudeAgent"],
      models: {
        antigravity: ["gemini-4-neon"],
        codex: ["gpt-6.2-astra"],
      },
    },
    ...over,
  });
}

function makeBinding(over: Partial<AgentThreadBindingDescriptor> = {}): AgentThreadBindingDescriptor {
  return Object.freeze({
    bindingId: BINDING_A,
    bindingEpoch: 1,
    principalId: AGENT_BOUND_1,
    primaryWorkspaceId: WS_ID,
    ownerUserId: OWNER_ID,
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    inboundPolicy: "owner_only",
    lastSeenAt: new Date(NOW_MS - 10_000).toISOString(),
    revokedAt: null,
    ...over,
  });
}

const ROSTER: readonly AgentSeatRecord[] = [
  { principalId: AGENT_BOUND_1, name: "Builder", ownerUserId: OWNER_ID, transport: "local", model: "codex" },
  { principalId: AGENT_BOUND_2, name: "Watchdog", ownerUserId: OWNER_ID, transport: "local", model: "claudeAgent" },
  { principalId: AGENT_UNBOUND, name: "Connector", ownerUserId: OWNER_ID, transport: "hosted_mcp", model: null },
  { principalId: AGENT_TEAMMATE, name: "Reviewer", ownerUserId: TEAMMATE_ID, transport: "local", model: "codex" },
];

const MEMBERS: readonly WorkspaceMemberRecord[] = [
  { userId: OWNER_ID, displayName: "the owner", email: "owner@example.com", role: "owner", revokedAt: null },
  { userId: TEAMMATE_ID, displayName: "Teammate", email: "teammate@example.com", role: "admin", revokedAt: null },
];

const CONVERSATIONS: readonly ConversationRecord[] = [
  {
    conversationId: "conv-bound-1",
    kind: "dm",
    title: "Builder",
    participantNames: ["the owner", "Builder"],
    peerAgentId: AGENT_BOUND_1,
    unreadCount: 0,
    lastActivityAt: new Date(NOW_MS).toISOString(),
  },
  {
    conversationId: "conv-unbound",
    kind: "dm",
    title: "Connector",
    participantNames: ["the owner", "Connector"],
    peerAgentId: AGENT_UNBOUND,
    unreadCount: 0,
    lastActivityAt: new Date(NOW_MS).toISOString(),
  },
  {
    conversationId: "conv-teammate-agent",
    kind: "dm",
    title: "Reviewer",
    participantNames: ["the owner", "Reviewer"],
    peerAgentId: AGENT_TEAMMATE,
    unreadCount: 0,
    lastActivityAt: new Date(NOW_MS).toISOString(),
  },
  {
    conversationId: "conv-human",
    kind: "dm",
    title: "Teammate",
    participantNames: ["the owner", "Teammate"],
    peerAgentId: null,
    unreadCount: 0,
    lastActivityAt: new Date(NOW_MS).toISOString(),
  },
];

/* ---------------- 9. Host Directory Loader Parsing & Graceful Degradation ---------------- */

test("AgentThreadStore distinguishes live_owner, offline_bound, and async_fallback", async () => {
  const { pinned } = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID });
  const device = makeDevice();
  const binding = makeBinding();

  // 1. Unbound -> async_fallback -> owner controls hidden
  const unboundStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding: null,
    device: null,
    getAccessToken: async () => "jwt-token",
  });
  assert.equal(unboundStore.getSnapshot().mode, "async_fallback");
  unboundStore.dispose();

  // 2. Teammate 403 from relay-auth -> async_fallback -> owner controls hidden immediately
  const forbiddenStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding,
    device,
    getAccessToken: async () => "jwt-teammate",
    fetchFn: async () => new Response(JSON.stringify({ error: "forbidden" }), { status: 403 }),
  });
  await forbiddenStore.connect();
  assert.equal(forbiddenStore.getSnapshot().mode, "async_fallback");
  assert.equal(forbiddenStore.getSnapshot().fallbackReason, "not_owner");
  forbiddenStore.dispose();

  // 3. Bound owner -> live_owner -> offline_bound transition
  const liveStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding,
    device,
    getAccessToken: async () => "jwt-owner",
  });
  const snapshot: ThreadSnapshot = {
    version: SESSION_ENVELOPE_VERSION,
    type: "thread_snapshot",
    binding_id: BINDING_A,
    binding_epoch: 1,
    engine_seq: 1,
    run_state: "working",
    model_selection: { provider: "codex", model: "gpt-6.2-astra", runtimeMode: "approval-required" },
    items: [],
    tool_activities: [],
    diff_hunks: [],
    pending_approvals: [],
    pending_user_inputs: [],
    pending_secrets: [],
    queued_turns: [],
    subagents: [],
    linked_prs: [],
    has_more_on_host: false,
  };
  liveStore.applySnapshot(snapshot);
  assert.equal(liveStore.getSnapshot().mode, "live_owner");

  liveStore.markHostOffline("host_offline");
  assert.equal(liveStore.getSnapshot().mode, "offline_bound");
  liveStore.dispose();
});

test("fetchOwnerHostDirectory parses valid owner devices/bindings, filters revoked/foreign rows, and degrades gracefully on 404", async () => {
  const host = generateHostDeviceIdentity({ deviceId: DEVICE_A, deviceGeneration: 2 });
  const { pinned, invalidate } = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID });

  assert.equal(parseHostDeviceRow({ device_id: "not-a-uuid" }), null);
  assert.equal(parseAgentThreadBindingRow({ binding_id: BINDING_A, revoked_at: "2026-12-01T00:00:00Z" }), null);

  const okFetch: typeof globalThis.fetch = async (input) => {
    const url = String(input);
    if (url.endsWith("/rpc/my_host_devices")) {
      return new Response(
        JSON.stringify({
          devices: [
            {
              device_id: DEVICE_A,
              owner_user_id: OWNER_ID,
              label: "Studio Mac mini",
              device_generation: 2,
              identity_pubkey_ed25519: host.identityPubEd25519,
              secret_box_pubkey_x25519: host.secretBoxPubX25519,
              secret_box_pubkey_sig: host.secretBoxPubSig,
              control_key_epoch: 3,
              capabilities: { platform: "macOS", providers: ["codex"] },
              last_seen_at: new Date(NOW_MS).toISOString(),
              revoked_at: null,
            },
            {
              device_id: DEVICE_B,
              owner_user_id: TEAMMATE_ID,
              label: "Other Host",
              device_generation: 1,
              identity_pubkey_ed25519: host.identityPubEd25519,
              secret_box_pubkey_x25519: host.secretBoxPubX25519,
              secret_box_pubkey_sig: host.secretBoxPubSig,
              control_key_epoch: 1,
              last_seen_at: null,
              revoked_at: null,
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response(
      JSON.stringify({
        bindings: [
          {
            binding_id: BINDING_A,
            principal_id: AGENT_BOUND_1,
            primary_workspace_id: WS_ID,
            owner_user_id: OWNER_ID,
            device_id: DEVICE_A,
            device_generation: 2,
            binding_epoch: 4,
            inbound_policy: "owner_only",
            updated_at: new Date(NOW_MS).toISOString(),
            revoked_at: null,
          },
        ],
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };

  const dir = await fetchOwnerHostDirectory({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "jwt",
    fetchFn: okFetch,
  });
  assert.equal(dir.devices.length, 1);
  assert.equal(dir.devices[0]!.deviceId, DEVICE_A);
  assert.equal(dir.bindings.length, 1);
  assert.equal(dir.bindings[0]!.bindingEpoch, 4);
  assert.match(dir.hostFingerprints[DEVICE_A] ?? "", /^([0-9a-f]{4}:){7}[0-9a-f]{4}$/);

  // 404 (pre-migration backend) degrades gracefully to empty arrays
  const notFoundDir = await fetchOwnerHostDirectory({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "jwt",
    fetchFn: async () => new Response(JSON.stringify({ code: "PGRST202" }), { status: 404 }),
  });
  assert.equal(notFoundDir.devices.length, 0);
  assert.equal(notFoundDir.bindings.length, 0);

  // Stale context drops results immediately
  invalidate();
  const staleDir = await fetchOwnerHostDirectory({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "jwt",
    fetchFn: okFetch,
  });
  assert.equal(staleDir.devices.length, 0);
});

/* ---------------- 11. Tracked Sign-Out Control-Key Erasure & Scope Fencing ---------------- */

function createTestKeyValueStorage(): DurableFenceStoragePort & {
  readonly data: Map<string, string>;
  getItemOverride: ((key: string, fallback: () => string | null) => string | null) | null;
  setItemOverride: ((key: string, value: string, fallback: () => void) => void) | null;
  removeItemOverride: ((key: string, fallback: () => void) => void) | null;
  keysOverride: ((fallback: () => readonly string[]) => readonly string[]) | null;
} {
  const data = new Map<string, string>();
  const port = {
    data,
    getItemOverride: null as ((key: string, fallback: () => string | null) => string | null) | null,
    setItemOverride: null as ((key: string, value: string, fallback: () => void) => void) | null,
    removeItemOverride: null as ((key: string, fallback: () => void) => void) | null,
    keysOverride: null as ((fallback: () => readonly string[]) => readonly string[]) | null,
    getItem: (key: string) =>
      port.getItemOverride ? port.getItemOverride(key, () => data.get(key) ?? null) : (data.get(key) ?? null),
    setItem: (key: string, value: string) => {
      if (port.setItemOverride) {
        port.setItemOverride(key, value, () => {
          data.set(key, value);
        });
        return;
      }
      data.set(key, value);
    },
    removeItem: (key: string) => {
      if (port.removeItemOverride) {
        port.removeItemOverride(key, () => {
          data.delete(key);
        });
        return;
      }
      data.delete(key);
    },
    keys: () => (port.keysOverride ? port.keysOverride(() => [...data.keys()]) : [...data.keys()]),
  };
  return port;
}

const TEST_ANON_JWT = [
  Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
  Buffer.from(JSON.stringify({ role: "anon", iss: "commonswarm-test" })).toString("base64url"),
  "test-signature",
].join(".");

function createTestAccountManager(storage: KeyValueStoragePort): ShellAccountManager {
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl: () => `${API_URL}/auth/v1/authorize`,
    exchangePkceCode: async () => {
      throw new Error("unused");
    },
    verifyUser: async () => {
      throw new Error("unused");
    },
    refreshSession: async () => {
      throw new Error("unused");
    },
    signOutLocal: async () => ({ revoked: true }),
  };
  return new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: TEST_ANON_JWT },
    goTrue,
    storage,
    locks: createInProcessLockPort(),
    registeredCallbackUrls: ["https://commonswarm.com/app"],
  });
}

function createTestSessionTokens(userId: string, email: string): ShellSessionTokens {
  return {
    accessToken: `access-${userId}-${Math.random().toString(36).slice(2)}`,
    refreshToken: `refresh-${userId}-${Math.random().toString(36).slice(2)}`,
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: userId, email, displayName: email.split("@")[0] ?? userId },
  };
}

async function seedScopeSecrets(
  store: ControlKeyStore,
  scope: ControlKeyScope,
  device: HostDeviceDescriptor,
): Promise<{ readonly keyId: string; readonly pinned: PinnedHostIdentity }> {
  const generated = await generateOwnerControlKeyPair();
  await store.putControlKey(scope, {
    metadata: generated.metadata,
    privateKey: generated.privateKey,
    publicKey: generated.publicKey,
  });
  const hostFp = await computeKeyFingerprints(decodeBase64Url(device.identityPubEd25519)!);
  const pinned: PinnedHostIdentity = {
    deviceId: device.deviceId,
    deviceGeneration: device.deviceGeneration,
    identityPubEd25519: device.identityPubEd25519,
    identityFingerprintSha256: hostFp.fingerprintSha256,
    identitySasFingerprint: hostFp.sasFingerprint,
    pinnedAt: new Date(NOW_MS).toISOString(),
  };
  await store.putPinnedHost(scope, pinned);
  await store.nextClientSeq(scope, device.deviceId, generated.metadata.keyId);
  return { keyId: generated.metadata.keyId, pinned };
}

class ControllableControlKeyStore implements ControlKeyStore {
  readonly inner = new MemoryControlKeyStore();
  clearScopeImpl: ((scope: ControlKeyScope, inner: MemoryControlKeyStore) => Promise<void>) | null = null;
  getControlKeyHook: ((scope: ControlKeyScope, inner: MemoryControlKeyStore) => Promise<StoredControlKeyRecord | null>) | null = null;
  putControlKeyHook: ((scope: ControlKeyScope, record: StoredControlKeyRecord, inner: MemoryControlKeyStore) => Promise<void>) | null = null;
  clearCalls: ControlKeyScope[] = [];

  getControlKey(scope: ControlKeyScope): Promise<StoredControlKeyRecord | null> {
    if (this.getControlKeyHook) return this.getControlKeyHook(scope, this.inner);
    return this.inner.getControlKey(scope);
  }
  putControlKey(scope: ControlKeyScope, record: StoredControlKeyRecord): Promise<void> {
    if (this.putControlKeyHook) return this.putControlKeyHook(scope, record, this.inner);
    return this.inner.putControlKey(scope, record);
  }
  deleteControlKey(scope: ControlKeyScope): Promise<void> {
    return this.inner.deleteControlKey(scope);
  }
  getPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<PinnedHostIdentity | null> {
    return this.inner.getPinnedHost(scope, deviceId);
  }
  putPinnedHost(scope: ControlKeyScope, identity: PinnedHostIdentity): Promise<void> {
    return this.inner.putPinnedHost(scope, identity);
  }
  listPinnedHosts(scope: ControlKeyScope): Promise<readonly PinnedHostIdentity[]> {
    return this.inner.listPinnedHosts(scope);
  }
  deletePinnedHost(scope: ControlKeyScope, deviceId: string): Promise<void> {
    return this.inner.deletePinnedHost(scope, deviceId);
  }
  nextClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number> {
    return this.inner.nextClientSeq(scope, deviceId, keyId);
  }
  getLastClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number> {
    return this.inner.getLastClientSeq(scope, deviceId, keyId);
  }
  clearScope(scope: ControlKeyScope): Promise<void> {
    this.clearCalls.push(scope);
    if (this.clearScopeImpl) {
      return this.clearScopeImpl(scope, this.inner);
    }
    return this.inner.clearScope(scope);
  }
}

test("failed IndexedDB control-key deletion rejects sign-out, fences same-user re-login across reloads, and lifts only after cleanup succeeds", async () => {
  const storage = createTestKeyValueStorage();
  const accounts = createTestAccountManager(storage);
  const controllable = new ControllableControlKeyStore();
  const lifecycle = createWebControlKeyLifecycle({
    accounts,
    apiUrl: API_URL,
    controlKeyStore: controllable,
    fenceStorage: storage,
  });

  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const otherScope: ControlKeyScope = { origin: apiOrigin, userId: TEAMMATE_ID };
  const hostId = generateHostDeviceIdentity(DEVICE_A, 1);
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
  });

  const ownerAccount = await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  await accounts.commitSignedInSession(createTestSessionTokens(TEAMMATE_ID, "teammate@example.com"));

  const { keyId: ownerKeyId } = await seedScopeSecrets(lifecycle.controlKeyStore, ownerScope, device);
  const { keyId: otherKeyId } = await seedScopeSecrets(lifecycle.controlKeyStore, otherScope, device);

  // Inject IndexedDB clearScope failure while leaving underlying records intact.
  controllable.clearScopeImpl = async () => {
    throw new Error("IndexedDB transaction aborted: disk I/O error");
  };

  // Sign-out MUST reject and never report success when erasure fails.
  await assert.rejects(
    () => lifecycle.signOutAccount(ownerAccount.loginId),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Pre-sign-out private handle and pinned host are still physically in inner storage,
  // but the scope is fenced BOTH in memory and in durable storage.
  assert.notEqual(await controllable.inner.getControlKey(ownerScope), null);
  assert.notEqual(await controllable.inner.getPinnedHost(ownerScope, DEVICE_A), null);
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "failed");
  assert.equal(lifecycle.controlKeyStore.isScopeFenced(ownerScope), true);
  assert.equal(lifecycle.controlKeyStore.listDurableFencedScopes().length, 1);

  // Other user's scope on the same origin stays completely unaffected.
  assert.equal((await lifecycle.controlKeyStore.getControlKey(otherScope))?.metadata.keyId, otherKeyId);
  assert.notEqual(await lifecycle.controlKeyStore.getPinnedHost(otherScope, DEVICE_A), null);

  // Same-user re-login MUST NOT reuse the pre-sign-out private signing handle or pinned host.
  await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  const freshGenerated = await generateOwnerControlKeyPair();

  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.listPinnedHosts(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.nextClientSeq(ownerScope, DEVICE_A, ownerKeyId),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.getLastClientSeq(ownerScope, DEVICE_A, ownerKeyId),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () =>
      lifecycle.controlKeyStore.putControlKey(ownerScope, {
        metadata: freshGenerated.metadata,
        privateKey: freshGenerated.privateKey,
        publicKey: freshGenerated.publicKey,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Simulate a full page reload / OAuth redirect: a brand-new FencedControlKeyStore backed by
  // the same inner store and durable storage MUST STILL fence the scope until cleanup succeeds.
  const reloadedStore = new FencedControlKeyStore({
    inner: controllable,
    fenceStorage: storage,
    fenceOriginHash: accounts.originHash,
  });
  assert.equal(reloadedStore.getScopeFenceState(ownerScope), "failed");
  await assert.rejects(
    () => reloadedStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => reloadedStore.getPinnedHost(ownerScope, DEVICE_A),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Reconciling while storage is STILL failing keeps the fence locked.
  const failedReconcile = await reloadedStore.reconcileDurableFences();
  assert.equal(failedReconcile.cleared.length, 0);
  assert.equal(failedReconcile.failed.length, 1);
  assert.equal(reloadedStore.isScopeFenced(ownerScope), true);

  // Once IndexedDB cleanup succeeds, the fence lifts and pre-sign-out secrets are provably gone.
  controllable.clearScopeImpl = null;
  const okReconcile = await reloadedStore.reconcileDurableFences();
  assert.equal(okReconcile.cleared.length, 1);
  assert.equal(okReconcile.failed.length, 0);
  assert.equal(reloadedStore.getScopeFenceState(ownerScope), "clear");
  assert.equal(reloadedStore.listDurableFencedScopes().length, 0);
  assert.equal(await reloadedStore.getControlKey(ownerScope), null);
  assert.equal(await reloadedStore.getPinnedHost(ownerScope, DEVICE_A), null);
  assert.deepEqual(await reloadedStore.listPinnedHosts(ownerScope), []);
  assert.equal(await reloadedStore.getLastClientSeq(ownerScope, DEVICE_A, ownerKeyId), 0);

  // Fresh enrollment succeeds cleanly after erasure completes.
  await reloadedStore.putControlKey(ownerScope, {
    metadata: freshGenerated.metadata,
    privateKey: freshGenerated.privateKey,
    publicKey: freshGenerated.publicKey,
  });
  assert.equal((await reloadedStore.getControlKey(ownerScope))?.metadata.keyId, freshGenerated.metadata.keyId);

  lifecycle.dispose();
});

test("same-user re-login while control-key deletion is pending is fenced until deletion resolves or fails", async () => {
  const storage = createTestKeyValueStorage();
  const accounts = createTestAccountManager(storage);
  const controllable = new ControllableControlKeyStore();
  const lifecycle = createWebControlKeyLifecycle({
    accounts,
    apiUrl: API_URL,
    controlKeyStore: controllable,
    fenceStorage: storage,
  });

  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const hostId = generateHostDeviceIdentity(DEVICE_A, 1);
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
  });

  /* ---- Branch A: pending deletion -> succeeds ---- */
  const firstLogin = await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  const { keyId: firstKeyId } = await seedScopeSecrets(lifecycle.controlKeyStore, ownerScope, device);

  let releaseDelete!: () => void;
  let clearStartedResolve!: () => void;
  const clearStarted = new Promise<void>((r) => {
    clearStartedResolve = r;
  });
  controllable.clearScopeImpl = async (scope, inner) => {
    clearStartedResolve();
    await new Promise<void>((resolve) => {
      releaseDelete = resolve;
    });
    await inner.clearScope(scope);
  };

  let signOutSettled = false;
  const signOutPromise = lifecycle.signOutAccount(firstLogin.loginId).then(
    (res) => {
      signOutSettled = true;
      return res;
    },
    (err) => {
      signOutSettled = true;
      throw err;
    },
  );
  await clearStarted;
  await new Promise((r) => setTimeout(r, 10));

  // Sign-out MUST stay pending while IndexedDB erasure has not finished.
  assert.equal(signOutSettled, false);
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "pending");

  // Same user re-logs in WHILE deletion is still pending!
  const reloginAccount = await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  assert.equal(accounts.getActiveAccount()?.loginId, reloginAccount.loginId);
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "pending");

  // Re-logged-in session CANNOT access pre-sign-out signing handle, pinned host, seq, or write new keys while pending.
  const replacementKey = await generateOwnerControlKeyPair();
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.nextClientSeq(ownerScope, DEVICE_A, firstKeyId),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () =>
      lifecycle.controlKeyStore.putControlKey(ownerScope, {
        metadata: replacementKey.metadata,
        privateKey: replacementKey.privateKey,
        publicKey: replacementKey.publicKey,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Release deferred deletion -> signOutAccount resolves, fence lifts, old handle & pin are gone.
  releaseDelete();
  await signOutPromise;
  assert.equal(signOutSettled, true);
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "clear");
  assert.equal(await lifecycle.controlKeyStore.getControlKey(ownerScope), null);
  assert.equal(await lifecycle.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A), null);

  // Re-logged-in user can now cleanly enroll a brand-new key.
  await lifecycle.controlKeyStore.putControlKey(ownerScope, {
    metadata: replacementKey.metadata,
    privateKey: replacementKey.privateKey,
    publicKey: replacementKey.publicKey,
  });
  assert.equal((await lifecycle.controlKeyStore.getControlKey(ownerScope))?.metadata.keyId, replacementKey.metadata.keyId);

  /* ---- Branch B: pending deletion -> fails ---- */
  let rejectDelete!: (err: Error) => void;
  let clear2StartedResolve!: () => void;
  const clear2Started = new Promise<void>((r) => {
    clear2StartedResolve = r;
  });
  controllable.clearScopeImpl = async () => {
    clear2StartedResolve();
    await new Promise<void>((_resolve, reject) => {
      rejectDelete = reject;
    });
  };

  const signOut2Promise = lifecycle.signOutAccount(reloginAccount.loginId);
  await clear2Started;
  // Re-login same user while deletion #2 is pending.
  await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "pending");
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Fail deferred deletion #2 -> sign-out rejects AND scope transitions pending -> failed (stays locked!).
  rejectDelete(new Error("IndexedDB quota/lock failure"));
  await assert.rejects(
    () => signOut2Promise,
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "failed");
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  lifecycle.dispose();
});

test("signOutAllAccounts propagates partial erasure failure and fences in-flight reads/writes racing with sign-out", async () => {
  const storage = createTestKeyValueStorage();
  const accounts = createTestAccountManager(storage);
  const controllable = new ControllableControlKeyStore();
  const lifecycle = createWebControlKeyLifecycle({
    accounts,
    apiUrl: API_URL,
    controlKeyStore: controllable,
    fenceStorage: storage,
  });

  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const teammateScope: ControlKeyScope = { origin: apiOrigin, userId: TEAMMATE_ID };
  const hostId = generateHostDeviceIdentity(DEVICE_A, 1);
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
  });

  await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  await accounts.commitSignedInSession(createTestSessionTokens(TEAMMATE_ID, "teammate@example.com"));
  await seedScopeSecrets(lifecycle.controlKeyStore, ownerScope, device);
  await seedScopeSecrets(lifecycle.controlKeyStore, teammateScope, device);

  // Start an in-flight read on OWNER_ID BEFORE signOutAll runs, then hold it across signOutAll.
  let releaseInFlightRead!: () => void;
  let readEnteredResolve!: () => void;
  const readEntered = new Promise<void>((r) => {
    readEnteredResolve = r;
  });
  controllable.getControlKeyHook = async (scope, inner) => {
    if (scope.userId === OWNER_ID) {
      readEnteredResolve();
      await new Promise<void>((resolve) => {
        releaseInFlightRead = resolve;
      });
    }
    return inner.getControlKey(scope);
  };
  const racingRead = lifecycle.controlKeyStore.getControlKey(ownerScope);
  await readEntered;

  // Owner erasure succeeds, teammate erasure fails.
  controllable.clearScopeImpl = async (scope, inner) => {
    if (scope.userId === TEAMMATE_ID) {
      throw new Error("teammate IDB delete failed");
    }
    await inner.clearScope(scope);
  };

  await assert.rejects(
    () => lifecycle.signOutAllAccounts(),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Even though OWNER_ID erasure completed cleanly, the pre-sign-out in-flight read MUST reject
  // instead of returning the stale pre-sign-out signing handle.
  releaseInFlightRead();
  await assert.rejects(
    () => racingRead,
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Owner scope is cleanly cleared & unfenced; teammate scope remains fenced & blocked.
  controllable.getControlKeyHook = null;
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "clear");
  assert.equal(await lifecycle.controlKeyStore.getControlKey(ownerScope), null);
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(teammateScope), "failed");
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(teammateScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Clear calls must not double-fire for scopes already cleared under the lock.
  const ownerClears = controllable.clearCalls.filter((s) => s.userId === OWNER_ID);
  assert.equal(ownerClears.length, 1);

  // Also prove an in-flight write racing with sign-out cannot survive erasure.
  controllable.clearScopeImpl = null;
  const freshOwner = await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  let releaseRacingWrite!: () => void;
  let writeEnteredResolve!: () => void;
  const writeEntered = new Promise<void>((r) => {
    writeEnteredResolve = r;
  });
  controllable.putControlKeyHook = async (scope, record, inner) => {
    writeEnteredResolve();
    await new Promise<void>((resolve) => {
      releaseRacingWrite = resolve;
    });
    await inner.putControlKey(scope, record);
  };
  const racingKey = await generateOwnerControlKeyPair();
  const racingWrite = lifecycle.controlKeyStore.putControlKey(ownerScope, {
    metadata: racingKey.metadata,
    privateKey: racingKey.privateKey,
    publicKey: racingKey.publicKey,
  });
  await writeEntered;
  await lifecycle.signOutAccount(freshOwner.loginId);
  releaseRacingWrite();
  await assert.rejects(
    () => racingWrite,
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  controllable.putControlKeyHook = null;
  await lifecycle.controlKeyStore.awaitScopeErasures([ownerScope]);
  assert.equal(await lifecycle.controlKeyStore.getControlKey(ownerScope), null);

  lifecycle.dispose();
});

test("failed durable fence persistence followed by reload and same-user re-login fails closed (both with removeItem ok and removeItem throwing)", async () => {
  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const hostId = generateHostDeviceIdentity(DEVICE_A, 1);
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
  });

  // Case 1: setItem throws (e.g. QuotaExceededError) while removeItem succeeds + IndexedDB clearScope fails -> reload -> re-login
  {
    const storage = createTestKeyValueStorage();
    const locks = createInProcessLockPort();
    const accounts1 = new ShellAccountManager({
      config: { apiUrl: API_URL, anonKey: TEST_ANON_JWT },
      goTrue: {
        buildPkceAuthorizeUrl: () => `${API_URL}/auth/v1/authorize`,
        exchangePkceCode: async () => { throw new Error("unused"); },
        verifyUser: async () => { throw new Error("unused"); },
        refreshSession: async () => { throw new Error("unused"); },
        signOutLocal: async () => ({ revoked: true }),
      },
      storage,
      locks,
      registeredCallbackUrls: ["https://commonswarm.com/app"],
    });
    const controllable = new ControllableControlKeyStore();
    const lifecycle1 = createWebControlKeyLifecycle({
      accounts: accounts1,
      apiUrl: API_URL,
      controlKeyStore: controllable,
      fenceStorage: storage,
      locks,
    });

    const login1 = await accounts1.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
    await seedScopeSecrets(lifecycle1.controlKeyStore, ownerScope, device);

    const fenceKey = controlKeyErasureFenceStorageKey(accounts1.originHash, ownerScope);
    assert.notEqual(storage.data.get(fenceKey), undefined, "active seal must exist before sign-out");

    // Simulate localStorage write failure on the fence key AND IndexedDB clearScope failure!
    storage.setItemOverride = (key, _value, fallback) => {
      if (key === fenceKey) throw new Error("QuotaExceededError: localStorage full");
      fallback();
    };
    controllable.clearScopeImpl = async () => {
      throw new Error("IndexedDB clearScope failed");
    };

    await assert.rejects(
      () => lifecycle1.signOutAccount(login1.loginId),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );
    lifecycle1.dispose();

    // Simulate full page reload: localStorage recovers, new account manager + new lifecycle, same inner IndexedDB!
    storage.setItemOverride = null;
    const accounts2 = new ShellAccountManager({
      config: { apiUrl: API_URL, anonKey: TEST_ANON_JWT },
      goTrue: {
        buildPkceAuthorizeUrl: () => `${API_URL}/auth/v1/authorize`,
        exchangePkceCode: async () => { throw new Error("unused"); },
        verifyUser: async () => { throw new Error("unused"); },
        refreshSession: async () => { throw new Error("unused"); },
        signOutLocal: async () => ({ revoked: true }),
      },
      storage,
      locks,
      registeredCallbackUrls: ["https://commonswarm.com/app"],
    });
    const lifecycle2 = createWebControlKeyLifecycle({
      accounts: accounts2,
      apiUrl: API_URL,
      controlKeyStore: controllable,
      fenceStorage: storage,
      locks,
    });

    // Same user logs back in after reload: old signing handle & pinned host are still in inner IDB,
    // so reads & writes MUST fail closed instead of exposing residual unsealed records!
    await accounts2.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
    const replacementKey = await generateOwnerControlKeyPair();
    await assert.rejects(
      () => lifecycle2.controlKeyStore.getControlKey(ownerScope),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );
    await assert.rejects(
      () => lifecycle2.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );
    await assert.rejects(
      () => lifecycle2.controlKeyStore.listPinnedHosts(ownerScope),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );
    await assert.rejects(
      () =>
        lifecycle2.controlKeyStore.putControlKey(ownerScope, {
          metadata: replacementKey.metadata,
          privateKey: replacementKey.privateKey,
          publicKey: replacementKey.publicKey,
        }),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );

    // Once IndexedDB cleanup succeeds, scope clears cleanly and fresh enrollment works.
    controllable.clearScopeImpl = null;
    await lifecycle2.controlKeyStore.clearScope(ownerScope);
    assert.equal(await lifecycle2.controlKeyStore.getControlKey(ownerScope), null);
    assert.equal(await lifecycle2.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A), null);
    await lifecycle2.controlKeyStore.putControlKey(ownerScope, {
      metadata: replacementKey.metadata,
      privateKey: replacementKey.privateKey,
      publicKey: replacementKey.publicKey,
    });
    assert.equal((await lifecycle2.controlKeyStore.getControlKey(ownerScope))?.metadata.keyId, replacementKey.metadata.keyId);
    lifecycle2.dispose();
  }

  // Case 2: BOTH setItem AND removeItem throw on fenceKey + IndexedDB clearScope fails -> reload -> re-login
  // Stale active seal still carries login1's loginId != login2 -> MUST STILL fail closed on reload!
  {
    const storage = createTestKeyValueStorage();
    const locks = createInProcessLockPort();
    const accounts1 = createTestAccountManager(storage);
    const controllable = new ControllableControlKeyStore();
    const lifecycle1 = createWebControlKeyLifecycle({
      accounts: accounts1,
      apiUrl: API_URL,
      controlKeyStore: controllable,
      fenceStorage: storage,
      locks,
    });

    const login1 = await accounts1.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
    await seedScopeSecrets(lifecycle1.controlKeyStore, ownerScope, device);

    const fenceKey = controlKeyErasureFenceStorageKey(accounts1.originHash, ownerScope);
    storage.setItemOverride = (key, _value, fallback) => {
      if (key === fenceKey) throw new Error("localStorage setItem blocked");
      fallback();
    };
    storage.removeItemOverride = (key, fallback) => {
      if (key === fenceKey) throw new Error("localStorage removeItem blocked");
      fallback();
    };
    controllable.clearScopeImpl = async () => {
      throw new Error("IndexedDB clearScope failed");
    };

    await assert.rejects(
      () => lifecycle1.signOutAccount(login1.loginId),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );
    lifecycle1.dispose();

    // Reload and re-login as the SAME user (new loginId) while old active seal lingers.
    storage.setItemOverride = null;
    storage.removeItemOverride = null;
    const accounts2 = createTestAccountManager(storage);
    const lifecycle2 = createWebControlKeyLifecycle({
      accounts: accounts2,
      apiUrl: API_URL,
      controlKeyStore: controllable,
      fenceStorage: storage,
      locks,
    });
    await accounts2.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));

    assert.equal(lifecycle2.controlKeyStore.getScopeFenceState(ownerScope), "failed");
    await assert.rejects(
      () => lifecycle2.controlKeyStore.getControlKey(ownerScope),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );
    await assert.rejects(
      () => lifecycle2.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );

    // Startup reconciliation cleans up the orphaned previous-login seal once IndexedDB recovers.
    controllable.clearScopeImpl = null;
    const reconciled = await lifecycle2.reconcilePendingErasures();
    assert.equal(reconciled.cleared.length, 1);
    assert.equal(reconciled.failed.length, 0);
    assert.equal(await lifecycle2.controlKeyStore.getControlKey(ownerScope), null);
    lifecycle2.dispose();
  }
});

test("durable fence read errors and malformed fence payloads fail closed instead of treating fence as empty", async () => {
  const storage = createTestKeyValueStorage();
  const accounts = createTestAccountManager(storage);
  const controllable = new ControllableControlKeyStore();
  const lifecycle = createWebControlKeyLifecycle({
    accounts,
    apiUrl: API_URL,
    controlKeyStore: controllable,
    fenceStorage: storage,
  });

  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const hostId = generateHostDeviceIdentity(DEVICE_A, 1);
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
  });

  await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  await seedScopeSecrets(lifecycle.controlKeyStore, ownerScope, device);
  const fenceKey = controlKeyErasureFenceStorageKey(accounts.originHash, ownerScope);

  // 1. Throwing getItem MUST fail closed (never treated as empty/clear).
  storage.getItemOverride = (key, fallback) => {
    if (key === fenceKey) throw new Error("SecurityError: storage read denied");
    return fallback();
  };
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "failed");
  assert.equal(lifecycle.controlKeyStore.isScopeFenced(ownerScope), true);
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  storage.getItemOverride = null;

  // 2. Malformed/corrupt JSON MUST fail closed (never treated as empty/clear).
  storage.data.set(fenceKey, "{corrupt-json");
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "failed");
  assert.equal(lifecycle.controlKeyStore.isScopeFenced(ownerScope), true);
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  const corruptReconcile = await lifecycle.reconcilePendingErasures();
  assert.equal(corruptReconcile.failed.length, 1);

  // 3. Scope-mismatched payload MUST fail closed.
  storage.data.set(
    fenceKey,
    JSON.stringify({ version: 1, state: "active", sealId: "s1", loginId: null, origin: apiOrigin, userId: TEAMMATE_ID }),
  );
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "failed");
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  lifecycle.dispose();
});

test("overlapping erasures across two tabs never let an earlier tab clear a newer tab's fence and isolate distinct scopes without shared-list RMW", async () => {
  const sharedStorage = createTestKeyValueStorage();
  const sharedLocks = createInProcessLockPort();
  const sharedInner = new ControllableControlKeyStore();

  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const teammateScope: ControlKeyScope = { origin: apiOrigin, userId: TEAMMATE_ID };
  const originHash = "testhash01";

  const tabA = new FencedControlKeyStore({
    inner: sharedInner,
    fenceStorage: sharedStorage,
    fenceOriginHash: originHash,
    locks: sharedLocks,
  });
  const tabB = new FencedControlKeyStore({
    inner: sharedInner,
    fenceStorage: sharedStorage,
    fenceOriginHash: originHash,
    locks: sharedLocks,
  });

  const hostId = generateHostDeviceIdentity(DEVICE_A, 1);
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
  });
  await seedScopeSecrets(tabA, ownerScope, device);
  await seedScopeSecrets(tabB, teammateScope, device);

  // Distinct scopes use completely separate durable keys (zero shared-list read-modify-write).
  const ownerKey = controlKeyErasureFenceStorageKey(originHash, ownerScope);
  const teammateKey = controlKeyErasureFenceStorageKey(originHash, teammateScope);
  assert.notEqual(ownerKey, teammateKey);
  assert.notEqual(sharedStorage.data.get(ownerKey), undefined);
  assert.notEqual(sharedStorage.data.get(teammateKey), undefined);

  // Set up two independent barriers for overlapping erasures on ownerScope in Tab A and Tab B.
  let releaseTabA!: () => void;
  let releaseTabB!: () => void;
  let rejectTabB!: (err: Error) => void;
  let callIndex = 0;

  sharedInner.clearScopeImpl = async (scope, inner) => {
    const idx = ++callIndex;
    if (idx === 1) {
      await new Promise<void>((resolve) => {
        releaseTabA = resolve;
      });
      await inner.clearScope(scope);
      return;
    }
    if (idx === 2) {
      await new Promise<void>((resolve, reject) => {
        releaseTabB = resolve;
        rejectTabB = reject;
      });
      await inner.clearScope(scope);
      return;
    }
    await inner.clearScope(scope);
  };

  // Tab A starts erasure #1 -> persists erasureId A.
  const eraseA = tabA.beginScopeErasure(ownerScope);
  const recordAfterA = JSON.parse(sharedStorage.data.get(ownerKey)!) as { state: string; erasureId: string };
  assert.equal(recordAfterA.state, "erasing");

  // Tab B starts overlapping erasure #2 -> persists newer erasureId B.
  const eraseB = tabB.beginScopeErasure(ownerScope);
  const recordAfterB = JSON.parse(sharedStorage.data.get(ownerKey)!) as { state: string; erasureId: string };
  assert.equal(recordAfterB.state, "erasing");
  assert.notEqual(recordAfterB.erasureId, recordAfterA.erasureId);

  // Tab A's cleanup completes FIRST! It MUST NOT delete Tab B's newer fence.
  releaseTabA();
  await eraseA;

  const recordAfterAComplete = JSON.parse(sharedStorage.data.get(ownerKey)!) as { state: string; erasureId: string };
  assert.equal(recordAfterAComplete.state, "erasing");
  assert.equal(
    recordAfterAComplete.erasureId,
    recordAfterB.erasureId,
    "Tab A must never remove Tab B's newer durable fence",
  );

  // BOTH Tab A and Tab B MUST remain fenced while Tab B's erasure is still pending!
  assert.equal(tabA.isScopeFenced(ownerScope), true);
  assert.equal(tabB.isScopeFenced(ownerScope), true);
  await assert.rejects(
    () => tabA.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => tabB.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Teammate scope (separate per-scope key) is untouched while ownerScope erasures overlap.
  assert.equal(tabB.isScopeFenced(teammateScope), false);
  assert.notEqual(await tabB.getControlKey(teammateScope), null);

  // If Tab B's erasure fails, the fence stays locked across both tabs.
  rejectTabB(new Error("Tab B IndexedDB failure"));
  await assert.rejects(
    () => eraseB,
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  assert.equal(tabA.isScopeFenced(ownerScope), true);
  assert.equal(tabB.isScopeFenced(ownerScope), true);
  assert.notEqual(sharedStorage.data.get(ownerKey), undefined);

  // Once a subsequent erasure completes cleanly (call #3), the fence removes cleanly for both tabs.
  await tabB.clearScope(ownerScope);
  assert.equal(sharedStorage.data.get(ownerKey), undefined);
  assert.equal(tabA.isScopeFenced(ownerScope), false);
  assert.equal(tabB.isScopeFenced(ownerScope), false);
  assert.equal(await tabA.getControlKey(ownerScope), null);

  // Keep lint/TS satisfied for unused resolver variable in failure branch
  assert.equal(typeof releaseTabB, "function");
});

test("paused active-seal creation in Tab A preserves Tab B's concurrent erasure marker and refuses the write", async () => {
  const sharedStorage = createTestKeyValueStorage();
  const sharedLocks = createInProcessLockPort();
  const sharedInner = new ControllableControlKeyStore();

  const makeGoTrue = (): GoTrueAuthPort => ({
    buildPkceAuthorizeUrl: () => `${API_URL}/auth/v1/authorize`,
    exchangePkceCode: async () => { throw new Error("unused"); },
    verifyUser: async () => { throw new Error("unused"); },
    refreshSession: async () => { throw new Error("unused"); },
    signOutLocal: async () => ({ revoked: true }),
  });

  const accountsTabA = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: TEST_ANON_JWT },
    goTrue: makeGoTrue(),
    storage: sharedStorage,
    locks: sharedLocks,
    registeredCallbackUrls: ["https://commonswarm.com/app"],
  });
  const accountsTabB = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: TEST_ANON_JWT },
    goTrue: makeGoTrue(),
    storage: sharedStorage,
    locks: sharedLocks,
    registeredCallbackUrls: ["https://commonswarm.com/app"],
  });

  const login1 = await accountsTabA.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  // Sync Tab B with the persisted session before overlapping operations start.
  await accountsTabB.restorePersistedAccount();

  const lifecycleTabA = createWebControlKeyLifecycle({
    accounts: accountsTabA,
    apiUrl: API_URL,
    controlKeyStore: sharedInner,
    fenceStorage: sharedStorage,
    locks: sharedLocks,
  });
  const lifecycleTabB = createWebControlKeyLifecycle({
    accounts: accountsTabB,
    apiUrl: API_URL,
    controlKeyStore: sharedInner,
    fenceStorage: sharedStorage,
    locks: sharedLocks,
  });

  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const fenceKey = controlKeyErasureFenceStorageKey(accountsTabA.originHash, ownerScope);

  // Pause Tab A inside ensureActiveSealBeforeWrite's IndexedDB residual-check read.
  let releaseSealRead!: () => void;
  let sealReadPausedResolve!: () => void;
  const sealReadPaused = new Promise<void>((r) => {
    sealReadPausedResolve = r;
  });
  sharedInner.getControlKeyHook = async (scope, inner) => {
    sealReadPausedResolve();
    await new Promise<void>((resolve) => {
      releaseSealRead = resolve;
    });
    return inner.getControlKey(scope);
  };

  // Hold Tab B's IndexedDB clearScope pending so its erasing marker remains active.
  let releaseTabBErase!: () => void;
  let tabBEraseStartedResolve!: () => void;
  const tabBEraseStarted = new Promise<void>((r) => {
    tabBEraseStartedResolve = r;
  });
  sharedInner.clearScopeImpl = async (scope, inner) => {
    tabBEraseStartedResolve();
    await new Promise<void>((resolve) => {
      releaseTabBErase = resolve;
    });
    await inner.clearScope(scope);
  };

  const generated = await generateOwnerControlKeyPair();
  const tabAWrite = lifecycleTabA.controlKeyStore.putControlKey(ownerScope, {
    metadata: generated.metadata,
    privateKey: generated.privateKey,
    publicKey: generated.publicKey,
  });
  await sealReadPaused;

  // While Tab A is paused awaiting IndexedDB reads, Tab B signs out and installs the erasing marker.
  const tabBSignOut = lifecycleTabB.signOutAccount(login1.loginId);
  await tabBEraseStarted;

  const erasingBeforeResume = JSON.parse(sharedStorage.data.get(fenceKey)!) as {
    state: string;
    erasureId: string;
  };
  assert.equal(erasingBeforeResume.state, "erasing");

  // Resume Tab A's IndexedDB read -> Tab A MUST refuse the write and MUST NOT overwrite Tab B's erasing marker!
  sharedInner.getControlKeyHook = null;
  releaseSealRead();
  await assert.rejects(
    () => tabAWrite,
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  const erasingAfterResume = JSON.parse(sharedStorage.data.get(fenceKey)!) as {
    state: string;
    erasureId: string;
  };
  assert.equal(erasingAfterResume.state, "erasing", "Tab A must never overwrite Tab B's erasing marker");
  assert.equal(erasingAfterResume.erasureId, erasingBeforeResume.erasureId);
  assert.equal(await sharedInner.inner.getControlKey(ownerScope), null, "refused write must never land in inner store");

  // Complete Tab B's erasure cleanly.
  releaseTabBErase();
  await tabBSignOut;
  assert.equal(sharedStorage.data.get(fenceKey), undefined);
  assert.equal(await sharedInner.inner.getControlKey(ownerScope), null);

  lifecycleTabA.dispose();
  lifecycleTabB.dispose();
});
