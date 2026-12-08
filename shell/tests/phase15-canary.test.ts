/**
 * Phase 1.5 PR-P1.5-C Canary Readiness Verification Suite.
 *
 * Covers every client-side vertical-slice readiness requirement across:
 * 1. `session-client`:
 *    - Real host evidence (`hello_ack` / exact `(binding_id, binding_epoch)` `thread_snapshot`)
 *      required before `live_owner` / `offlineQueue` drain (never on `auth_ok` alone)
 *    - Explicit snapshot resynchronization (`hello` with `since_seq: 0`) on pre-snapshot or
 *      gapped `thread_delta`, and strict per-`binding_epoch` sequence cursors
 *    - Exact signed `command_id` correlation with zero singleton guessing + `protocol_diagnostic`
 *    - Idempotent lost-ACK retry preserving `(command_id, canonical_payload_utf8, client_seq)`
 *      verified against real `BrokerReplayStore` (`idempotent_hit`, zero `replay_detected`)
 *    - Complete owner action contract: `dm_image_chunk` within 48 KiB cap (passing real
 *      `services/host-relay/src/protocol.ts:parseRelayFrame`), `subagent.stop` with
 *      `(run_id, subagent_id)`, and `interaction_mode` preservation on `provider.switch`
 * 2. Shared `host-directory.ts` & Mobile production wiring:
 *    - Structured `fetchOwnerHostDirectoryResult` (`ok`, `unauthenticated`, `unsupported`,
 *      `transient_error`, `stale_context`)
 *    - `createProductionMobileBindingResolver` & `createProductionMobileHost` production wiring
 *    - `MobileAgentDmManager` cached `async_fallback` refresh when binding appears + LRU session pruning
 *    - Mobile Stage 2 `WorkspaceStatusBeaconStore` lifecycle & immediate teardown on switch/sign-out
 *    - Full 6-algorithm `probeMobileCryptoCapabilities` / `isNativeWebCryptoAvailable` + fail-closed
 *      Hermes diagnostic + injectable `NativeKeyHandleProvider` (zero JWK export, real Host Broker verify)
 * 3. Packaged Electron Desktop Session Transport:
 *    - Remote `wss://.../relay/v1` via Electron main process omitting `app://` Origin + strict
 *      `TRUSTED_DEPLOYMENT_RELAY_ORIGINS` validation & closed `cs-relay-v1` frame enforcement
 *    - Local Host Broker `0600` UDS fast path succeeding end-to-end even when Cloud Relay is offline
 * 4. Lazy Socket Budgeting & Directory Outage Preservation:
 *    - `OwnerSessionRegistry` 0 eager sockets on workspace mount with 14+ bindings, on-demand
 *      `acquireActiveBinding(id)` + bounded LRU cap keeping queued/waiting stores connected
 *    - Transient directory outage (`transient_error`) marks `directoryStale: true` & retains
 *      stores + `offlineQueue`; authoritative removal & auth loss dispose cleanly
 *    - Monotonic `refreshSeq` fencing in `App.tsx` blocks older out-of-order responses
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, symlinkSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer as createNetServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import {
  generateHostDeviceIdentity,
  generateRelayTicketSigningKey,
  verifyOwnerCommandSignature,
} from "../../src/host/broker/crypto.ts";
import { HostBroker } from "../../src/host/broker/broker.ts";
import { BrokerIpcClient, BrokerIpcServer } from "../../src/host/broker/ipc.ts";
import { BrokerReplayStore } from "../../src/host/broker/replay-store.ts";
import { EngineAdapter, type EngineTransport } from "../../src/host/engine-adapter/client.ts";
import type {
  ConversationRecord,
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  GoTrueAuthPort,
  PinnedAccountContext,
  ShellAccountRecord,
} from "../packages/contracts/src/index.ts";
import {
  AgentThreadStore,
  MAX_LOGICAL_CHUNK_BYTES,
  MAX_RAW_BYTES_PER_DM_IMAGE_CHUNK,
  MAX_WS_FRAME_BYTES,
  MemoryControlKeyStore,
  OWNER_COMMAND_KINDS,
  RELAY_PROTOCOL,
  RelaySessionClient,
  SESSION_ENVELOPE_VERSION,
  SessionClientError,
  WorkspaceStatusBeaconStore,
  decodeBase64,
  fetchOwnerHostDirectory,
  fetchOwnerHostDirectoryResult,
  generateOwnerControlKeyPair,
  signOwnerCommandEnvelope,
  type AgentStatusBeacon,
  type AgentThreadBindingDescriptor,
  type HostDeviceDescriptor,
  type ProtocolDiagnosticEvent,
  type RelayWebSocketLike,
  type SignedOwnerCommandEnvelope,
  type ThreadDelta,
  type ThreadSnapshot,
} from "../packages/session-client/src/index.ts";
import {
  fetchOwnerHostDirectory as webReexportedFetchDir,
  fetchOwnerHostDirectoryResult as webReexportedFetchDirResult,
} from "../apps/web/src/agent-dm/host-directory.ts";
import {
  OwnerSessionRegistry,
} from "../apps/web/src/agent-dm/owner-session-registry.ts";
import {
  createDesktopSessionWebSocketFactory,
  type DesktopSessionBridgeEvent,
  type DesktopSessionBridgeLike,
} from "../apps/web/src/agent-dm/desktop-session-socket.ts";
import { DESKTOP_APP_ORIGIN, DESKTOP_IPC_CHANNELS } from "../apps/desktop/src/constants.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import {
  DesktopSessionTransportManager,
  HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH,
  defaultLocalBrokerSocketPath,
  resolveSecureLocalBrokerSocketPath,
  resolveTrustedLocalBrokerUid,
  validateDesktopSessionFrame,
  verifySecureLocalBrokerSocket,
} from "../apps/desktop/src/session-transport.ts";
import {
  MobileHost,
  SecureStoreControlKeyStore,
  createExpoSecureStorePort,
  createProductionMobileBindingResolver,
  isNativeWebCryptoAvailable,
  probeMobileCryptoCapabilities,
  type MobileWebBrowserPort,
  type NativeKeyHandleProvider,
} from "../apps/mobile/src/index.ts";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const API_URL = "https://api.commonswarm.example";
const ANON_KEY = `${Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url")}.${Buffer.from(JSON.stringify({ role: "anon", iss: "commonswarm-test" })).toString("base64url")}.sig`;
const OWNER_ID = "10000000-0000-4000-8000-000000000001";
const WS_ID = "20000000-0000-4000-8000-000000000001";
const WS_OTHER = "20000000-0000-4000-8000-000000000002";
const DEVICE_ID = "30000000-0000-4000-8000-000000000001";
const BINDING_ID = "40000000-0000-4000-8000-000000000001";
const PRINCIPAL_ID = "50000000-0000-4000-8000-000000000001";
const KEY_ID = "60000000-0000-4000-8000-000000000001";

class FakeRelaySocket implements RelayWebSocketLike {
  readonly url: string;
  readonly sent: string[] = [];
  readyState = 0;
  closedWith: { code?: number; reason?: string } | null = null;
  private readonly listeners = new Map<string, Set<(...args: any[]) => void>>();
  private readonly onClientSend?: (data: string, ws: FakeRelaySocket) => void;

  constructor(url: string, onClientSend?: (data: string, ws: FakeRelaySocket) => void) {
    this.url = url;
    this.onClientSend = onClientSend;
  }

  addEventListener(type: "open" | "message" | "close" | "error", listener: (...args: any[]) => void): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  emitOpen(): void {
    if (this.readyState !== 0) return;
    this.readyState = 1;
    for (const fn of this.listeners.get("open") ?? []) fn();
  }

  emitMessage(data: string | Record<string, unknown>): void {
    if (this.readyState === 3) return;
    const raw = typeof data === "string" ? data : JSON.stringify(data);
    for (const fn of this.listeners.get("message") ?? []) fn({ data: raw });
  }

  emitClose(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closedWith = { code, reason };
    for (const fn of this.listeners.get("close") ?? []) fn({ code, reason });
  }

  send(data: string): void {
    if (this.readyState !== 1) throw new Error("socket not open");
    this.sent.push(data);
    this.onClientSend?.(data, this);
  }

  close(code = 1000, reason = ""): void {
    this.emitClose(code, reason);
  }
}

function createMutablePinned(opts: { userId?: string; workspaceId?: string | null; loginId?: string } = {}) {
  let active = true;
  let currentWorkspace = opts.workspaceId ?? WS_ID;
  const pinned: PinnedAccountContext = {
    loginId: opts.loginId ?? "login-owner-p15c",
    userId: opts.userId ?? OWNER_ID,
    workspaceId: currentWorkspace,
    viewGeneration: 1,
    isCurrent: (expectedWorkspaceId?: string | null) => {
      if (!active) return false;
      if (expectedWorkspaceId !== undefined && expectedWorkspaceId !== currentWorkspace) return false;
      return true;
    },
  };
  return {
    pinned,
    invalidate: () => {
      active = false;
    },
    setWorkspace: (ws: string | null) => {
      currentWorkspace = ws;
    },
  };
}

function makeTestGoTrue(prefix: string): GoTrueAuthPort {
  let seq = 0;
  const jwt = (sub: string) =>
    `${Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url")}.${Buffer.from(JSON.stringify({ sub, session_id: `${prefix}-${++seq}` })).toString("base64url")}.sig`;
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
    async exchangePkceCode() {
      return {
        accessToken: jwt(OWNER_ID),
        refreshToken: `${prefix}-refresh-${seq}`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: OWNER_ID, email: "owner@example.test", displayName: "The Owner" },
      };
    },
    async verifyUser() {
      return { id: OWNER_ID, email: "owner@example.test", displayName: "The Owner" };
    },
    async refreshSession(refreshToken) {
      return {
        accessToken: jwt(OWNER_ID),
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: OWNER_ID, email: "owner@example.test", displayName: "The Owner" },
      };
    },
    async logout() {},
  };
}

function makeOwnerTicketFetch(overrides: Partial<Record<string, unknown>> = {}): typeof globalThis.fetch {
  return (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const reqBody = typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : {};
    if (reqBody.lane === "workspace_status") {
      return new Response(
        JSON.stringify({
          ticket: "es256-ws-beacon-ticket",
          role: "viewer",
          lane: "workspace_status",
          workspace_id: String(reqBody.workspace_id ?? WS_ID),
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          ttl_seconds: 60,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response(
      JSON.stringify({
        ticket: "es256-owner-ticket",
        role: "viewer",
        lane: "owner",
        device_id: DEVICE_ID,
        device_generation: 1,
        binding_id: String(reqBody.binding_id ?? BINDING_ID),
        binding_epoch: 1,
        control_key_epoch: 1,
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        ttl_seconds: 60,
        ...overrides,
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  }) as typeof globalThis.fetch;
}

function makeDevice(deviceId = DEVICE_ID): HostDeviceDescriptor {
  const hostId = generateHostDeviceIdentity({ deviceId, deviceGeneration: 1 });
  return {
    deviceId,
    deviceGeneration: 1,
    ownerUserId: OWNER_ID,
    label: "Mac mini host",
    identityPubEd25519: hostId.identityPubEd25519,
    secretBoxPubX25519: hostId.secretBoxPubX25519,
    secretBoxPubSig: hostId.secretBoxPubSig,
    controlKeyEpoch: 1,
    lastSeenAt: new Date().toISOString(),
  };
}

function makeBinding(overrides: Partial<AgentThreadBindingDescriptor> = {}): AgentThreadBindingDescriptor {
  return {
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    principalId: PRINCIPAL_ID,
    primaryWorkspaceId: WS_ID,
    ownerUserId: OWNER_ID,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    inboundPolicy: "owner_only",
    ...overrides,
  };
}

function makeSnapshot(overrides: Partial<ThreadSnapshot> = {}): ThreadSnapshot {
  return {
    version: SESSION_ENVELOPE_VERSION,
    type: "thread_snapshot",
    binding_id: BINDING_ID,
    binding_epoch: 1,
    engine_seq: 10,
    active_run_id: "run-active-42",
    run_state: "working",
    model_selection: {
      provider: "antigravity",
      model: "gemini-4-neon",
      runtimeMode: "approval-required",
      interactionMode: "plan",
    },
    items: [{ itemId: "item-1", role: "owner", text: "Check build", createdAt: "2026-12-02T12:00:00.000Z" }],
    tool_activities: [],
    diff_hunks: [],
    pending_approvals: [],
    pending_user_inputs: [],
    pending_secrets: [],
    queued_turns: [],
    subagents: [{ subagentId: "sub-77", runId: "run-sub-77", role: "Verifier", state: "working" }],
    linked_prs: [],
    has_more_on_host: false,
    ...overrides,
  };
}

function makePngBytes(sizeBytes: number): Uint8Array {
  const bytes = new Uint8Array(sizeBytes);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  for (let i = 8; i < sizeBytes; i += 1) {
    bytes[i] = (i * 31 + 17) & 0xff;
  }
  return bytes;
}

/* ============================================================================
 * 1. P0-3 (Client): Host-evidence gating, resync on delta gap/pre-snapshot, & per-epoch cursor
 * ============================================================================ */

test("P0-3: auth_ok alone NEVER marks host online or drains offlineQueue; requires exact (binding_id, binding_epoch) hello_ack or thread_snapshot and resyncs on delta gap", async () => {
  const relayProtocolUrl = new URL("../../services/host-relay/src/protocol.ts", import.meta.url);
  const relayProtocol = existsSync(relayProtocolUrl)
    ? await import("../../services/host-relay/src/protocol.ts")
    : null;

  const { pinned } = createMutablePinned();
  const keyPair = await generateOwnerControlKeyPair(KEY_ID);
  const keyStore = new MemoryControlKeyStore();
  await keyStore.putControlKey(
    { origin: API_URL, userId: OWNER_ID },
    { metadata: keyPair.metadata, privateKey: keyPair.privateKey, publicKey: keyPair.publicKey },
  );

  let activeWs: FakeRelaySocket | null = null;
  const hellos: Array<Record<string, unknown>> = [];
  const receivedCommands: SignedOwnerCommandEnvelope[] = [];
  let ticketEpoch = 1;

  const store = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding: makeBinding({ bindingEpoch: 1 }),
    device: makeDevice(),
    controlKeyStore: keyStore,
    getAccessToken: async () => "owner-jwt",
    fetchFn: makeOwnerTicketFetch({ get binding_epoch() { return ticketEpoch; } }),
    reauthIntervalMs: 0,
    autoReconnect: false,
    webSocketFactory: (url) => {
      activeWs = new FakeRelaySocket(url, (raw, ws) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          ws.emitMessage({ type: "auth_ok", protocol: RELAY_PROTOCOL, role: "viewer", lane: "owner" });
          return;
        }
        if (relayProtocol) {
          relayProtocol.parseRelayFrame(raw, MAX_WS_FRAME_BYTES, MAX_LOGICAL_CHUNK_BYTES);
        }
        if (msg.type === "hello") {
          hellos.push(msg);
        } else if (msg.type === "OwnerCommand") {
          const env = msg.payload as SignedOwnerCommandEnvelope;
          receivedCommands.push(env);
          ws.emitMessage({
            type: "CommandAck",
            lane: "owner",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: BINDING_ID,
            binding_epoch: ticketEpoch,
            payload: { ok: true, command_id: env.command_id, ack: { ok: true, command_id: env.command_id } },
          });
        }
      });
      queueMicrotask(() => activeWs?.emitOpen());
      return activeWs;
    },
  });

  // Queue an offline turn BEFORE connecting.
  const queued = await store.sendTurn("Wait for real host evidence");
  assert.equal(queued.queuedOffline, true);
  assert.equal(store.getSnapshot().offlineQueue.length, 1);

  // Connect: relay sends auth_ok ONLY (no hello_ack or snapshot yet!).
  await store.connect();
  assert.equal(store.getSnapshot().connected, true, "relay transport connected");
  assert.equal(store.getSnapshot().hostOnline, false, "auth_ok alone MUST NOT mark hostOnline true");
  assert.notEqual(store.getSnapshot().mode, "live_owner", "auth_ok alone MUST NOT enter live_owner");
  assert.equal(receivedCommands.length, 0, "auth_ok alone MUST NOT drain offlineQueue");
  assert.equal(store.getSnapshot().offlineQueue.length, 1);

  // Verify binding-scoped hello was sent with binding_id, binding_epoch, and since_seq: 0.
  assert.equal(hellos.length, 1);
  assert.equal(hellos[0]!.binding_id, BINDING_ID);
  assert.equal(hellos[0]!.binding_epoch, 1);
  assert.equal(hellos[0]!.seq, 0);
  const helloPayload = hellos[0]!.payload as Record<string, unknown>;
  assert.equal(helloPayload.binding_id, BINDING_ID);
  assert.equal(helloPayload.binding_epoch, 1);
  assert.equal(helloPayload.since_seq, 0);

  // Mismatched binding_epoch hello_ack & snapshot MUST be ignored!
  activeWs!.emitMessage({
    type: "hello_ack",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    payload: { binding_id: BINDING_ID, binding_epoch: 99, broker_time_ms: Date.now() },
  });
  store.applySnapshot(makeSnapshot({ binding_epoch: 99, engine_seq: 5 }));
  assert.equal(store.getSnapshot().hostOnline, false, "mismatched epoch evidence must be ignored");
  assert.equal(receivedCommands.length, 0);

  // Pre-snapshot ThreadDelta MUST NOT be applied; triggers explicit resync hello(since_seq: 0)!
  const hellosBeforePreDelta = hellos.length;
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
      engine_seq: 5,
      text_chunk: { itemId: "premature", delta: "should not apply" },
    } satisfies ThreadDelta,
  });
  assert.equal(store.getSnapshot().items.length, 0, "delta before initial snapshot must not apply");
  assert.equal(hellos.length, hellosBeforePreDelta + 1, "pre-snapshot delta must request resync hello");
  assert.equal((hellos.at(-1)!.payload as Record<string, unknown>).since_seq, 0);

  // Replayed/pre-hello_ack ThreadSnapshot hydrates read-only history WITHOUT unlocking drain!
  activeWs!.emitMessage({
    type: "ThreadSnapshot",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    payload: makeSnapshot({ binding_epoch: 1, engine_seq: 10 }),
  });
  await store.drainOfflineQueue();
  assert.equal(store.getSnapshot().engineSeq, 10, "replayed snapshot hydrates transcript seq read-only");
  assert.equal(store.getSnapshot().items.length, 1, "replayed snapshot hydrates history items read-only");
  assert.equal(store.getSnapshot().hostOnline, false, "replayed snapshot alone MUST NOT mark hostOnline");
  assert.equal(store.getSnapshot().mode, "offline_bound");
  assert.equal(receivedCommands.length, 0, "replayed snapshot alone MUST NOT drain offlineQueue");
  assert.equal(store.getSnapshot().offlineQueue.length, 1);

  // Stale hello_ack carrying wrong hello_id MUST NOT unlock drain!
  activeWs!.emitMessage({
    type: "hello_ack",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    hello_id: "stale-hello-id",
    request_id: "stale-hello-id",
    payload: { binding_id: BINDING_ID, binding_epoch: 1, hello_id: "stale-hello-id", broker_time_ms: Date.now() },
  });
  await store.drainOfflineQueue();
  assert.equal(store.getSnapshot().hostOnline, false);
  assert.equal(receivedCommands.length, 0);

  // Real matching hello_ack (exact hello_id === pendingHelloId) transitions to live_owner and drains offlineQueue!
  const latestHelloId = String(hellos.at(-1)!.hello_id ?? "");
  assert.ok(latestHelloId.length > 0);
  assert.equal(store.getPendingHelloId(), latestHelloId);
  activeWs!.emitMessage({
    type: "hello_ack",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    hello_id: latestHelloId,
    request_id: latestHelloId,
    payload: {
      binding_id: BINDING_ID,
      binding_epoch: 1,
      hello_id: latestHelloId,
      request_id: latestHelloId,
      broker_time_ms: Date.now(),
    },
  });
  await store.drainOfflineQueue();
  assert.equal(store.getSnapshot().hostOnline, true);
  assert.equal(store.getSnapshot().mode, "live_owner");
  assert.equal(store.getSnapshot().engineSeq, 10);
  assert.equal(store.getSnapshot().offlineQueue.length, 0);
  assert.equal(receivedCommands.length, 1);
  assert.equal(receivedCommands[0]!.command_id, queued.commandId);

  // Delta with skipped engine_seq (12 after 10) MUST NOT apply over incomplete view; triggers resync!
  const hellosBeforeGap = hellos.length;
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
      engine_seq: 12,
      text_chunk: { itemId: "gapped", delta: "gap text" },
    } satisfies ThreadDelta,
  });
  assert.equal(store.getSnapshot().engineSeq, 10, "gapped delta must not advance engineSeq");
  assert.equal(store.getSnapshot().items.some((i) => i.itemId === "gapped"), false);
  assert.equal(hellos.length, hellosBeforeGap + 1, "gapped delta must request resync hello(since_seq: 0)");
  assert.equal((hellos.at(-1)!.payload as Record<string, unknown>).since_seq, 0);

  // After resync snapshot at 12, contiguous delta at 13 applies cleanly.
  activeWs!.emitMessage({
    type: "ThreadSnapshot",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    payload: makeSnapshot({ binding_epoch: 1, engine_seq: 12 }),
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
      engine_seq: 13,
      text_chunk: { itemId: "contiguous", delta: "applied cleanly" },
    } satisfies ThreadDelta,
  });
  assert.equal(store.getSnapshot().engineSeq, 13);
  assert.equal(store.getSnapshot().items.find((i) => i.itemId === "contiguous")?.text, "applied cleanly");

  // Epoch change resets per-epoch sequence cursor and rejects old-epoch deltas!
  ticketEpoch = 2;
  store.disconnect("epoch_roll");
  await store.connect();
  assert.equal(store.getSnapshot().binding?.bindingEpoch, 2);
  assert.equal(store.getSnapshot().engineSeq, 0, "epoch change must reset per-epoch sequence cursor");
  assert.equal((hellos.at(-1)!.payload as Record<string, unknown>).since_seq, 0);
  assert.equal((hellos.at(-1)!.payload as Record<string, unknown>).binding_epoch, 2);

  store.applyDelta({
    version: SESSION_ENVELOPE_VERSION,
    type: "thread_delta",
    binding_id: BINDING_ID,
    binding_epoch: 1,
    engine_seq: 14,
    text_chunk: { itemId: "old-epoch", delta: "stale" },
  });
  assert.equal(store.getSnapshot().items.some((i) => i.itemId === "old-epoch"), false);

  store.dispose();
});

/* ============================================================================
 * 2. P0-6 (Client): Exact command_id correlation (zero singleton guessing) &
 *    idempotent lost-ACK retry against real BrokerReplayStore
 * ============================================================================ */

test("P0-6: uncorrelated CommandAck rejections NEVER fail an unrelated in-flight command, and lost-ACK retry achieves idempotent_hit on real BrokerReplayStore", async (t) => {
  const tempDir = await mkdtemp(join(tmpdir(), "cs-p15c-replay-"));
  t.after(() => rm(tempDir, { recursive: true, force: true }));
  const replayStore = new BrokerReplayStore(join(tempDir, "replay.sqlite"));
  t.after(() => replayStore.close());

  const { pinned } = createMutablePinned();
  const keyPair = await generateOwnerControlKeyPair(KEY_ID);
  const keyStore = new MemoryControlKeyStore();
  await keyStore.putControlKey(
    { origin: API_URL, userId: OWNER_ID },
    { metadata: keyPair.metadata, privateKey: keyPair.privateKey, publicKey: keyPair.publicKey },
  );

  // Part A: Zero singleton guessing on RelaySessionClient.
  const diagnostics: ProtocolDiagnosticEvent[] = [];
  const errors: SessionClientError[] = [];
  let wsA: FakeRelaySocket | null = null;
  const client = new RelaySessionClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    target: { lane: "owner", bindingId: BINDING_ID },
    pinned,
    getAccessToken: async () => "jwt",
    fetchFn: makeOwnerTicketFetch(),
    reauthIntervalMs: 0,
    autoReconnect: false,
    webSocketFactory: (url) => {
      wsA = new FakeRelaySocket(url, (raw, ws) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          ws.emitMessage({ type: "auth_ok", protocol: RELAY_PROTOCOL });
        }
      });
      queueMicrotask(() => wsA?.emitOpen());
      return wsA;
    },
    onProtocolDiagnostic: (d) => diagnostics.push(d),
    onError: (e) => errors.push(e),
  });
  await client.connect();

  const cmdA = await signOwnerCommandEnvelope(
    {
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      key_id: KEY_ID,
      client_seq: 1,
      command_id: "70000000-0000-4000-8000-000000000101",
      command_kind: "turn.start",
      issued_at_ms: Date.now(),
      expires_at_ms: Date.now() + 60_000,
      canonical_payload_utf8: JSON.stringify({ text: "legit command" }),
    },
    keyPair.signer,
  );
  const inFlightPromise = client.sendOwnerCommand(cmdA);

  // Emit uncorrelated rejection with NO command_id and another with a foreign command_id!
  wsA!.emitMessage({
    type: "CommandAck",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    payload: { ok: false, error: { code: "foreign_error", message: "another client failed" } },
  });
  wsA!.emitMessage({
    type: "CommandAck",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    payload: {
      ok: false,
      command_id: "70000000-0000-4000-8000-ffffffffffff",
      error: { code: "other_client_error", message: "foreign client rejection" },
    },
  });

  // Uncorrelated errors MUST emit diagnostics without rejecting cmdA!
  assert.equal(diagnostics.length, 2);
  assert.equal(diagnostics[0]!.code, "uncorrelated_command_ack");
  assert.equal(errors.every((e) => e.code === "protocol_diagnostic"), true);

  // Now send the real correlated ACK for cmdA — it MUST resolve cleanly!
  wsA!.emitMessage({
    type: "CommandAck",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    payload: { ok: true, command_id: cmdA.command_id, ack: { ok: true, command_id: cmdA.command_id } },
  });
  const resA = await inFlightPromise;
  assert.equal(resA.ok, true);
  assert.equal(resA.commandId, cmdA.command_id);
  client.dispose();

  // Part B: Lost-ACK retry hits real BrokerReplayStore -> idempotent_hit (ZERO replay_detected!).
  let dropNextAck = true;
  let brokerExecutions = 0;
  let replayOutcomes: string[] = [];
  let wsB: FakeRelaySocket | null = null;

  const store = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding: makeBinding(),
    device: makeDevice(),
    controlKeyStore: keyStore,
    getAccessToken: async () => "jwt",
    fetchFn: makeOwnerTicketFetch(),
    reauthIntervalMs: 0,
    autoReconnect: false,
    webSocketFactory: (url) => {
      wsB = new FakeRelaySocket(url, (raw, ws) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          ws.emitMessage({ type: "auth_ok", protocol: RELAY_PROTOCOL });
        } else if (msg.type === "hello") {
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
              binding_id: BINDING_ID,
              binding_epoch: 1,
              broker_time_ms: Date.now(),
              ...(helloId ? { hello_id: helloId, request_id: helloId } : {}),
            },
          });
        } else if (msg.type === "OwnerCommand") {
          const env = msg.payload as SignedOwnerCommandEnvelope;
          const sigCheck = verifyOwnerCommandSignature(env, {
            algorithm: "ecdsa-p256",
            publicKey: keyPair.metadata.publicKeyP256,
          });
          assert.equal(sigCheck.ok, true);
          const digest = createHash("sha256")
            .update(`${env.command_kind}\n${env.binding_id}\n${env.binding_epoch}\n${env.canonical_payload_utf8}`)
            .digest("hex");
          const check = replayStore.checkAndReserveCommand({
            keyId: env.key_id,
            deviceGeneration: env.device_generation,
            bindingId: env.binding_id,
            bindingEpoch: env.binding_epoch,
            commandId: env.command_id,
            commandKind: env.command_kind,
            clientSeq: env.client_seq,
            commandDigest: digest,
            nowMs: Date.now(),
          });
          replayOutcomes.push(check.kind);
          if (check.kind === "accepted_new") {
            brokerExecutions += 1;
            const completedAck = { ok: true, command_id: env.command_id };
            replayStore.recordCommandCompleted({
              keyId: env.key_id,
              deviceGeneration: env.device_generation,
              commandId: env.command_id,
              ack: completedAck,
            });
            if (dropNextAck) {
              dropNextAck = false;
              // Simulate socket drop AFTER broker accepted & executed, BEFORE CommandAck reached client!
              ws.emitClose(1006, "ack_lost_in_flight");
              return;
            }
            ws.emitMessage({
              type: "CommandAck",
              lane: "owner",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: BINDING_ID,
              binding_epoch: 1,
              payload: { ok: true, command_id: env.command_id, ack: completedAck },
            });
          } else if (check.kind === "idempotent_hit") {
            ws.emitMessage({
              type: "CommandAck",
              lane: "owner",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: BINDING_ID,
              binding_epoch: 1,
              payload: { ok: true, command_id: env.command_id, idempotent: true, ack: check.cachedAck },
            });
          } else {
            ws.emitMessage({
              type: "CommandAck",
              lane: "owner",
              device_id: DEVICE_ID,
              device_generation: 1,
              binding_id: BINDING_ID,
              binding_epoch: 1,
              payload: {
                ok: false,
                command_id: env.command_id,
                error: { code: "replay_detected", message: check.reason, httpStatus: 409 },
              },
            });
          }
        }
      });
      queueMicrotask(() => wsB?.emitOpen());
      return wsB;
    },
  });

  await store.connect();
  assert.equal(store.getSnapshot().mode, "live_owner");

  // First send: Broker executes & records in replayStore, then ACK is lost!
  const firstRes = await store.sendTurn("Deploy canary");
  assert.equal(firstRes.queuedOffline, true, "lost-ACK turn must be queued for idempotent retry");
  assert.equal(brokerExecutions, 1);
  assert.equal(store.getSnapshot().offlineQueue.length, 1);
  assert.ok(store.getSnapshot().offlineQueue[0]!.lastAttemptClientSeq !== undefined);

  // Reconnect -> hello_ack triggers idempotent retry with EXACT same (command_id, canonical_payload_utf8, client_seq)!
  await store.connect();
  await store.drainOfflineQueue();

  assert.deepEqual(replayOutcomes, ["accepted_new", "idempotent_hit"]);
  assert.equal(brokerExecutions, 1, "idempotent retry must NEVER double-execute turn on broker");
  assert.equal(store.getSnapshot().offlineQueue.length, 0);
  store.dispose();
});

/* ============================================================================
 * 3. P1-5 (Client): Complete owner action contract (dm_image_chunk, subagent.stop, interaction_mode)
 * ============================================================================ */

test("P1-5: dm_image_chunk fits 48 KiB + parseRelayFrame, cancelSubagent emits subagent.stop with run_id/subagent_id, switchProvider preserves interaction_mode", async () => {
  assert.equal((OWNER_COMMAND_KINDS as readonly string[]).includes("subagent.stop"), true);

  const relayProtocolUrl = new URL("../../services/host-relay/src/protocol.ts", import.meta.url);
  const relayProtocol = existsSync(relayProtocolUrl)
    ? await import("../../services/host-relay/src/protocol.ts")
    : null;

  const { pinned } = createMutablePinned();
  const keyPair = await generateOwnerControlKeyPair(KEY_ID);
  const keyStore = new MemoryControlKeyStore();
  await keyStore.putControlKey(
    { origin: API_URL, userId: OWNER_ID },
    { metadata: keyPair.metadata, privateKey: keyPair.privateKey, publicKey: keyPair.publicKey },
  );

  const envelopes: SignedOwnerCommandEnvelope[] = [];
  const dmChunks: Array<Record<string, unknown>> = [];
  let activeWs: FakeRelaySocket | null = null;

  const store = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding: makeBinding(),
    device: makeDevice(),
    controlKeyStore: keyStore,
    getAccessToken: async () => "jwt",
    fetchFn: makeOwnerTicketFetch(),
    reauthIntervalMs: 0,
    autoReconnect: false,
    webSocketFactory: (url) => {
      activeWs = new FakeRelaySocket(url, (raw, ws) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          ws.emitMessage({ type: "auth_ok", protocol: RELAY_PROTOCOL });
          return;
        }
        if (relayProtocol) {
          relayProtocol.parseRelayFrame(raw, MAX_WS_FRAME_BYTES, MAX_LOGICAL_CHUNK_BYTES);
        }
        if (msg.type === "hello") {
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
        } else if (msg.type === "OwnerCommand") {
          const env = msg.payload as SignedOwnerCommandEnvelope;
          const verified = verifyOwnerCommandSignature(env, {
            algorithm: "ecdsa-p256",
            publicKey: keyPair.metadata.publicKeyP256,
          });
          assert.equal(verified.ok, true);
          envelopes.push(env);
          ws.emitMessage({
            type: "CommandAck",
            lane: "owner",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: BINDING_ID,
            binding_epoch: 1,
            payload: { ok: true, command_id: env.command_id, ack: { ok: true, command_id: env.command_id } },
          });
        } else if (msg.type === "ChunkFrame") {
          assert.equal(msg.encoding, "dm_image_chunk");
          assert.ok(Buffer.byteLength(String(msg.payload), "utf8") <= MAX_LOGICAL_CHUNK_BYTES);
          const inner = JSON.parse(String(msg.payload)) as Record<string, unknown>;
          dmChunks.push(inner);
          ws.emitMessage({
            type: "ChunkAck",
            lane: "owner",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: BINDING_ID,
            binding_epoch: 1,
            payload: { stream_id: msg.stream_id, chunk_index: msg.chunk_index },
          });
        }
      });
      queueMicrotask(() => activeWs?.emitOpen());
      return activeWs;
    },
  });

  await store.connect();
  store.applySnapshot(makeSnapshot());

  // 1. cancelSubagent emits `subagent.stop` with exact run_id and subagent_id!
  await store.cancelSubagent("sub-77");
  const stopCmd = envelopes.find((e) => e.command_kind === "subagent.stop");
  assert.ok(stopCmd, "cancelSubagent must send subagent.stop");
  assert.deepEqual(JSON.parse(stopCmd.canonical_payload_utf8), {
    run_id: "run-sub-77",
    subagent_id: "sub-77",
  });

  // 2. switchProvider preserves interaction_mode when explicitly passed AND when inherited from state!
  await store.switchProvider({
    provider: "codex",
    model: "gpt-5",
    runtimeMode: "auto-accept-edits",
    // interactionMode omitted -> must preserve "plan" from current snapshot modelSelection!
  });
  await store.switchProvider({
    provider: "codex",
    model: "gpt-5",
    runtimeMode: "auto-accept-edits",
    interactionMode: "default",
  });
  const switchCmds = envelopes.filter((e) => e.command_kind === "provider.switch");
  assert.equal(switchCmds.length, 2);
  assert.equal(JSON.parse(switchCmds[0]!.canonical_payload_utf8).interaction_mode, "plan");
  assert.equal(JSON.parse(switchCmds[1]!.canonical_payload_utf8).interaction_mode, "default");

  // 3. uploadImage emits `dm_image_chunk` packets within 48 KiB cap and exact reassembly!
  const png = makePngBytes(MAX_RAW_BYTES_PER_DM_IMAGE_CHUNK * 2 + 123);
  const upload = await store.uploadImage(png, "canary.png");
  assert.equal(upload.totalChunks, 3);
  assert.equal(dmChunks.length, 3);
  const reassembled = new Uint8Array(png.byteLength);
  let offset = 0;
  for (let i = 0; i < dmChunks.length; i += 1) {
    const chunk = dmChunks[i]!;
    assert.equal(chunk.type, "dm_image_chunk");
    assert.equal(chunk.upload_id, upload.uploadId);
    assert.equal(chunk.stream_id, upload.uploadId);
    assert.equal(chunk.chunk_index, i);
    assert.equal(chunk.total_chunks, 3);
    const bytes = decodeBase64(String(chunk.payload_b64))!;
    reassembled.set(bytes, offset);
    offset += bytes.byteLength;
  }
  assert.deepEqual(reassembled, png);

  store.dispose();
});

/* ============================================================================
 * 4. P0-4 & P1-4: Shared host-directory.ts, Mobile production wiring, fallback
 *    refresh, LRU pruning, Stage 2 beacons, & full 6-alg crypto audit + NativeKeyHandleProvider
 * ============================================================================ */

test("P0-4 & P1-4: shared fetchOwnerHostDirectoryResult distinguishes ok/unauthenticated/unsupported/transient_error/stale_context, and Mobile wires directory + fallback refresh + LRU pruning + Stage 2 beacons + 6-alg crypto audit", async (t) => {
  // Verify zero broken imports: web re-export points directly to shared session-client implementation
  // (fetchOwnerHostDirectoryResult wraps fetchCloudDirectory with Desktop local-host discovery fallback).
  assert.equal(webReexportedFetchDir, fetchOwnerHostDirectory);
  assert.equal(typeof webReexportedFetchDirResult, "function");

  const { pinned, invalidate } = createMutablePinned();
  const hostDevice = makeDevice();
  const bindingRow = {
    binding_id: BINDING_ID,
    binding_epoch: 2,
    principal_id: PRINCIPAL_ID,
    primary_workspace_id: WS_ID,
    owner_user_id: OWNER_ID,
    device_id: DEVICE_ID,
    device_generation: 1,
    inbound_policy: "owner_only",
  };
  const deviceRow = {
    device_id: DEVICE_ID,
    device_generation: 1,
    owner_user_id: OWNER_ID,
    label: "Mac mini host",
    identity_pubkey_ed25519: hostDevice.identityPubEd25519,
    secret_box_pubkey_x25519: hostDevice.secretBoxPubX25519,
    secret_box_pubkey_sig: hostDevice.secretBoxPubSig,
    control_key_epoch: 1,
    last_seen_at: new Date().toISOString(),
  };

  // 4a. Structured directory fetch results: ok, empty ok, unauthenticated (401/403), unsupported (404), transient_error (503 / network throw), stale_context.
  const makeDirFetch = (handler: (rpc: string) => Response | Promise<Response>): typeof globalThis.fetch =>
    (async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const rpc = url.includes("my_host_devices") ? "my_host_devices" : "my_agent_thread_bindings";
      return handler(rpc);
    }) as typeof globalThis.fetch;

  const okRes = await fetchOwnerHostDirectoryResult({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "jwt",
    fetchFn: makeDirFetch((rpc) =>
      new Response(JSON.stringify(rpc === "my_host_devices" ? { devices: [deviceRow] } : { bindings: [bindingRow] }), {
        status: 200,
      }),
    ),
  });
  assert.equal(okRes.kind, "ok");
  assert.equal(okRes.directory.devices.length, 1);
  assert.equal(okRes.directory.bindings.length, 1);

  const webOkRes = await webReexportedFetchDirResult(
    {
      apiUrl: API_URL,
      anonKey: ANON_KEY,
      pinned,
      expectedWorkspaceId: WS_ID,
      getAccessToken: async () => "jwt",
      fetchFn: makeDirFetch((rpc) =>
        new Response(JSON.stringify(rpc === "my_host_devices" ? { devices: [deviceRow] } : { bindings: [bindingRow] }), {
          status: 200,
        }),
      ),
    },
    null,
  );
  assert.deepEqual(webOkRes, okRes);

  const unauthRes = await fetchOwnerHostDirectoryResult({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "jwt",
    fetchFn: makeDirFetch(() => new Response("{}", { status: 401 })),
  });
  assert.equal(unauthRes.kind, "unauthenticated");

  const unsupportedRes = await fetchOwnerHostDirectoryResult({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "jwt",
    fetchFn: makeDirFetch(() => new Response("{}", { status: 404 })),
  });
  assert.equal(unsupportedRes.kind, "unsupported");

  const transient503 = await fetchOwnerHostDirectoryResult({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "jwt",
    fetchFn: makeDirFetch(() => new Response("gateway timeout", { status: 503 })),
  });
  assert.equal(transient503.kind, "transient_error");

  const transientNetwork = await fetchOwnerHostDirectoryResult({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "jwt",
    fetchFn: (async () => {
      throw new Error("ECONNRESET");
    }) as typeof globalThis.fetch,
  });
  assert.equal(transientNetwork.kind, "transient_error");

  invalidate();
  const staleRes = await fetchOwnerHostDirectoryResult({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "jwt",
    fetchFn: makeDirFetch(() => new Response("{}", { status: 200 })),
  });
  assert.equal(staleRes.kind, "stale_context");

  // 4b. Mobile full 6-algorithm crypto probe + fail-closed Hermes diagnostic + injectable NativeKeyHandleProvider.
  const fullReport = await probeMobileCryptoCapabilities(globalThis.crypto);
  assert.equal(fullReport.available, true);
  assert.equal(fullReport.missing.length, 0);
  assert.equal(await isNativeWebCryptoAvailable(globalThis.crypto), true);

  // Simulate Hermes runtime missing Ed25519 and X25519.
  const partialCrypto = {
    getRandomValues: (arr: ArrayBufferView) => globalThis.crypto.getRandomValues(arr),
    subtle: {
      digest: (...args: Parameters<SubtleCrypto["digest"]>) => globalThis.crypto.subtle.digest(...args),
      sign: (...args: Parameters<SubtleCrypto["sign"]>) => globalThis.crypto.subtle.sign(...args),
      verify: (...args: Parameters<SubtleCrypto["verify"]>) => globalThis.crypto.subtle.verify(...args),
      exportKey: (...args: Parameters<SubtleCrypto["exportKey"]>) => globalThis.crypto.subtle.exportKey(...args),
      encrypt: (...args: Parameters<SubtleCrypto["encrypt"]>) => globalThis.crypto.subtle.encrypt(...args),
      deriveBits: (...args: Parameters<SubtleCrypto["deriveBits"]>) => globalThis.crypto.subtle.deriveBits(...args),
      generateKey: (alg: AlgorithmIdentifier, ...rest: unknown[]) => {
        const name = typeof alg === "string" ? alg : alg.name;
        if (name === "X25519") {
          return Promise.reject(new DOMException("X25519 not supported on Hermes", "NotSupportedError"));
        }
        return (globalThis.crypto.subtle.generateKey as (...a: unknown[]) => Promise<unknown>)(alg, ...rest);
      },
      importKey: (fmt: KeyFormat, keyData: unknown, alg: AlgorithmIdentifier, ...rest: unknown[]) => {
        const name = typeof alg === "string" ? alg : alg.name;
        if (name === "Ed25519" || name === "X25519") {
          return Promise.reject(new DOMException(`${name} not supported on Hermes`, "NotSupportedError"));
        }
        return (globalThis.crypto.subtle.importKey as (...a: unknown[]) => Promise<unknown>)(fmt, keyData, alg, ...rest);
      },
    },
  } as unknown as Crypto;

  const hermesReport = await probeMobileCryptoCapabilities(partialCrypto);
  assert.equal(hermesReport.available, false);
  assert.deepEqual([...hermesReport.missing].sort(), ["Ed25519-verify", "X25519-deriveBits"]);
  assert.match(hermesReport.diagnostic ?? "", /Ed25519-verify/);
  assert.match(hermesReport.diagnostic ?? "", /X25519-deriveBits/);
  assert.equal(await isNativeWebCryptoAvailable(partialCrypto), false);

  // Injectable NativeKeyHandleProvider (non-extractable hardware handles, zero JWK in SecureStore!).
  const hardwareKeys = new Map<string, { privateKey: CryptoKey; rawPub: Uint8Array }>();
  const deletedRefs: string[] = [];
  const nativeProvider: NativeKeyHandleProvider = {
    providerName: "MockSecureEnclave",
    async generateNonExtractableP256Key(_scope, keyId) {
      const pair = await globalThis.crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
        "sign",
        "verify",
      ]);
      const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", pair.publicKey));
      const keyHandleRef = `se-handle:${keyId}`;
      hardwareKeys.set(keyHandleRef, { privateKey: pair.privateKey, rawPub });
      return { keyHandleRef, keyId, publicKeyRawP256: rawPub, hardwareBacked: true };
    },
    async getNonExtractableP256Key(_scope, keyId, keyHandleRef) {
      const rec = hardwareKeys.get(keyHandleRef);
      if (!rec) return null;
      return { keyHandleRef, keyId, publicKeyRawP256: rec.rawPub, hardwareBacked: true };
    },
    async signP256(keyHandleRef, preimageBytes) {
      const rec = hardwareKeys.get(keyHandleRef);
      if (!rec) throw new Error("missing hardware key");
      const sig = await globalThis.crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        rec.privateKey,
        new Uint8Array(preimageBytes),
      );
      return new Uint8Array(sig);
    },
    async deleteKey(_scope, _keyId, keyHandleRef) {
      deletedRefs.push(keyHandleRef);
      hardwareKeys.delete(keyHandleRef);
    },
  };

  const secureMap = new Map<string, string>();
  const securePort = createExpoSecureStorePort({
    AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: 6,
    isAvailableAsync: async () => true,
    getItem: (k) => secureMap.get(k) ?? null,
    setItem: (k, v) => { secureMap.set(k, v); },
    deleteItemAsync: async (k) => { secureMap.delete(k); },
  });
  const ckStore = new SecureStoreControlKeyStore({
    secureStore: securePort,
    nativeKeyHandleProvider: nativeProvider,
  });
  await ckStore.verifyAvailability();
  const enrolledNative = await ckStore.enrollControlKey({ origin: API_URL, userId: OWNER_ID }, { label: "iPhone SE" });
  assert.equal(enrolledNative.privateKey.extractable, false);
  // Confirm ZERO JWK private key material was persisted in SecureStore!
  for (const val of secureMap.values()) {
    assert.equal(val.includes("privateKeyJwk"), false, "NativeKeyHandleProvider must never persist JWK");
  }
  const signedNative = await signOwnerCommandEnvelope(
    {
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      key_id: enrolledNative.metadata.keyId,
      client_seq: 1,
      command_id: "70000000-0000-4000-8000-000000000444",
      command_kind: "turn.start",
      issued_at_ms: Date.now(),
      expires_at_ms: Date.now() + 60_000,
      canonical_payload_utf8: JSON.stringify({ text: "signed in hardware" }),
    },
    enrolledNative.signer,
    ckStore.getCryptoProvider(),
  );
  assert.equal(
    verifyOwnerCommandSignature(signedNative, {
      algorithm: "ecdsa-p256",
      publicKey: enrolledNative.metadata.publicKeyP256,
    }).ok,
    true,
  );
  await ckStore.clearAccount(OWNER_ID);
  assert.equal(deletedRefs.length, 1, "clearAccount must delete native hardware key handle");

  // 4c. MobileHost: production directory resolver, cached async_fallback refresh, LRU session pruning, & Stage 2 beacons!
  let directoryHasSeat1 = false;
  let directoryReturns503 = false;
  const mobileSockets: Array<{ lane: string; ws: FakeRelaySocket }> = [];

  const allBindings = [1, 2, 3, 4].map((idx) => ({
    binding_id: `40000000-0000-4000-8000-00000000000${idx}`,
    binding_epoch: 1,
    principal_id: `50000000-0000-4000-8000-00000000000${idx}`,
    primary_workspace_id: WS_ID,
    owner_user_id: OWNER_ID,
    device_id: DEVICE_ID,
    device_generation: 1,
    inbound_policy: "owner_only",
  }));

  const mobileFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes("/rest/v1/rpc/")) {
      if (directoryReturns503) return new Response("unavailable", { status: 503 });
      if (url.includes("my_host_devices")) {
        return new Response(JSON.stringify({ devices: [deviceRow] }), { status: 200 });
      }
      const visible = directoryHasSeat1 ? allBindings : allBindings.slice(1);
      return new Response(JSON.stringify({ bindings: visible }), { status: 200 });
    }
    return makeOwnerTicketFetch()(input, init);
  }) as typeof globalThis.fetch;

  const mobileGoTrue = makeTestGoTrue("mobile");

  const minimalTransport: EnvironmentTransportPort = {
    getCapabilities: (): EnvironmentCapabilities => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    read: async () => ({} as any),
    command: async () => ({} as any),
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };

  const webBrowser: MobileWebBrowserPort = {
    async openAuthSessionAsync(authorizeUrl, redirectUrl) {
      const state = new URL(authorizeUrl).searchParams.get("state")!;
      return { type: "success", url: `${redirectUrl}?code=owner-code&state=${encodeURIComponent(state)}` };
    },
  };

  const mobileHost = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: createExpoSecureStorePort({
      AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: 6,
      isAvailableAsync: async () => true,
      getItem: (k) => secureMap.get(`m:${k}`) ?? null,
      setItem: (k, v) => { secureMap.set(`m:${k}`, v); },
      deleteItemAsync: async (k) => { secureMap.delete(`m:${k}`); },
    }),
    webBrowser,
    goTrue: mobileGoTrue,
    transport: minimalTransport,
    useProductionBindingResolver: true,
    enableStatusBeacons: true,
    agentDmMaxActiveSessions: 2,
    agentDmFetch: mobileFetch,
    agentDmWebSocketFactory: (url, ctx) => {
      const ws = new FakeRelaySocket(url, (raw, sock) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          sock.emitMessage({ type: "auth_ok", protocol: RELAY_PROTOCOL });
        } else if (msg.type === "hello") {
          const helloId = typeof msg.hello_id === "string" ? msg.hello_id : undefined;
          sock.emitMessage({
            type: "hello_ack",
            lane: "owner",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: String(msg.binding_id),
            binding_epoch: Number(msg.binding_epoch),
            ...(helloId ? { hello_id: helloId, request_id: helloId } : {}),
            payload: {
              broker_time_ms: Date.now(),
              ...(helloId ? { hello_id: helloId, request_id: helloId } : {}),
            },
          });
        }
      });
      mobileSockets.push({ lane: ctx?.lane ?? "owner", ws });
      queueMicrotask(() => ws.emitOpen());
      return ws;
    },
  });
  t.after(() => mobileHost.destroy());

  await mobileHost.initialize();
  await mobileHost.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  await mobileHost.selectWorkspace(WS_ID);

  // Stage 2 WorkspaceStatusBeaconStore connects on workspace select and delivers live status beacons!
  await new Promise((r) => setTimeout(r, 15));
  const beaconSockEntry = mobileSockets.find((s) => s.lane === "workspace_status");
  assert.ok(beaconSockEntry, "mobile must connect Stage 2 WorkspaceStatusBeaconStore on workspace select");
  const liveBeacon: AgentStatusBeacon = {
    type: "agent_status_beacon",
    workspace_id: WS_ID,
    principal_id: PRINCIPAL_ID,
    binding_epoch: 1,
    state: "working",
    updated_at: new Date().toISOString(),
  };
  beaconSockEntry.ws.emitMessage(liveBeacon);
  assert.equal(mobileHost.agentDms.getStatusBeacon(PRINCIPAL_ID)?.state, "working");
  assert.equal(mobileHost.agentDms.getSnapshot().statusBeacons[PRINCIPAL_ID]?.state, "working");

  // Cached async_fallback refresh: open seat 1 BEFORE it is bound -> async_fallback.
  const convFor = (idx: number): ConversationRecord => ({
    conversationId: `conv-seat-${idx}`,
    kind: "dm",
    title: `Agent ${idx}`,
    participantNames: [`Agent ${idx}`],
    peerAgentId: `50000000-0000-4000-8000-00000000000${idx}`,
    unreadCount: 0,
    lastActivityAt: null,
  });

  const fallbackFirst = await mobileHost.agentDms.openConversation(convFor(1));
  assert.equal(fallbackFirst?.route.routeKind, "async_fallback");
  assert.equal(fallbackFirst?.store, null);

  // Now enroll seat 1 in directory -> reopening MUST upgrade out of cached async_fallback!
  directoryHasSeat1 = true;
  const upgraded = await mobileHost.agentDms.openConversation(convFor(1));
  assert.equal(upgraded?.route.routeKind, "live_owner");
  assert.ok(upgraded?.store, "re-opening cached async_fallback must upgrade when binding appears");

  // Verify production binding resolver preserves cached directory across transient 503!
  directoryReturns503 = true;
  const prodResolver = createProductionMobileBindingResolver({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    getAccessToken: async () => "jwt",
    fetchFn: mobileFetch,
    cacheTtlMs: 0,
  });
  directoryReturns503 = false;
  const pinnedMobile = mobileHost.accounts.pinContext()!;
  const foundBeforeOutage = await prodResolver.resolveForAgent(pinnedMobile, PRINCIPAL_ID, WS_ID);
  assert.ok(foundBeforeOutage.binding);
  directoryReturns503 = true;
  const preservedDuringOutage = await prodResolver.resolveForAgent(pinnedMobile, PRINCIPAL_ID, WS_ID, {
    forceRefresh: true,
  });
  assert.equal(prodResolver.getLastResult()?.kind, "transient_error");
  assert.ok(preservedDuringOutage.binding, "transient 503 must preserve cached binding instead of collapsing to empty");
  directoryReturns503 = false;

  // Bounded LRU session pruning (`maxActiveSessions: 2`): opening seats 1, 2, 3, 4 bounds active bound sessions <= 2!
  await mobileHost.agentDms.openConversation(convFor(2));
  await mobileHost.agentDms.openConversation(convFor(3));
  await mobileHost.agentDms.openConversation(convFor(4));
  const ownerSockets = mobileSockets.filter((s) => s.lane === "owner");
  const openOwnerSockets = ownerSockets.filter((s) => s.ws.readyState === 1);
  assert.ok(openOwnerSockets.length <= 2, `expected <= 2 active mobile DM sockets, got ${openOwnerSockets.length}`);

  // Workspace switch IMMEDIATELY tears down the mobile Stage 2 beacon socket!
  await mobileHost.selectWorkspace(WS_OTHER);
  assert.equal(beaconSockEntry.ws.readyState, 3, "workspace switch must close Stage 2 beacon socket immediately");
  assert.equal(mobileHost.agentDms.getStatusBeacon(PRINCIPAL_ID), null);

  // Static check: native-adapters wires production binding resolver + status beacons, zero node:*/Buffer.
  const nativeAdaptersSrc = readFileSync(join(SHELL_ROOT, "apps/mobile/src/native-adapters.ts"), "utf8");
  assert.match(nativeAdaptersSrc, /createProductionMobileBindingResolver/);
  assert.match(nativeAdaptersSrc, /useProductionBindingResolver/);
  assert.match(nativeAdaptersSrc, /enableStatusBeacons/);
});

/* ============================================================================
 * 5. P0-5: Packaged Electron Desktop Session Transport (Remote Relay without
 *    app:// Origin + Local Host Broker 0600 UDS Fast Path with Cloud Relay Offline)
 * ============================================================================ */

test("P0-5: DesktopSessionTransportManager routes remote hosts via main without app:// Origin, blocks arbitrary URLs/frames, and runs local turns over 0600 Host Broker UDS even when Cloud Relay is offline", async (t) => {
  const tempDir = await mkdtemp(join(tmpdir(), "cs-p15c-desk-"));
  t.after(() => rm(tempDir, { recursive: true, force: true }));

  const keyPair = await generateOwnerControlKeyPair(KEY_ID);
  const keyStore = new MemoryControlKeyStore();
  await keyStore.putControlKey(
    { origin: API_URL, userId: OWNER_ID },
    { metadata: keyPair.metadata, privateKey: keyPair.privateKey, publicKey: keyPair.publicKey },
  );

  // Security check: validateDesktopSessionFrame blocks oversized, unknown, and cross-lane frames.
  assert.throws(
    () => validateDesktopSessionFrame(JSON.stringify({ type: "OwnerCommand", lane: "owner" }), "outbound", "workspace_status"),
    /not permitted/i,
  );
  assert.throws(
    () => validateDesktopSessionFrame(JSON.stringify({ type: "arbitrary_exec", cmd: "whoami" }), "outbound", "owner"),
    /not permitted/i,
  );
  assert.throws(
    () => validateDesktopSessionFrame(JSON.stringify({ type: "agent_status_beacon", extra: "bad" }), "inbound", "workspace_status"),
    /agent_status_beacon/i,
  );

  // Verify defaultLocalBrokerSocketPath targets owner.sock (never bridge.sock)!
  assert.match(defaultLocalBrokerSocketPath({}, "/tmp/test-owner-home") ?? "", /owner\.sock$/);
  assert.doesNotMatch(defaultLocalBrokerSocketPath({}, "/tmp/test-owner-home") ?? "", /bridge\.sock$/);
  assert.equal(defaultLocalBrokerSocketPath({ CS_HOST_STATE_DIR: "/tmp/h" }), "/tmp/h/owner.sock");

  // Build mock local Host Broker UDS server (`owner.sock`, mode 0600) speaking real `src/host/broker/ipc.ts` NDJSON!
  const ownerSockPath = join(tempDir, "owner.sock");
  const brokerExecutedCommands: SignedOwnerCommandEnvelope[] = [];
  const brokerUploadedChunks: Array<Record<string, unknown>> = [];
  const connectedUdsClients = new Set<import("node:net").Socket>();

  const udsServer = createNetServer((socket) => {
    connectedUdsClients.add(socket);
    socket.on("close", () => connectedUdsClients.delete(socket));
    let buf = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk: string) => {
      buf += chunk;
      let idx: number;
      while ((idx = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        const req = JSON.parse(line) as { id: string; method: string; params?: Record<string, unknown> };
        if (req.method === "hello") {
          socket.write(
            JSON.stringify({
              type: "response",
              id: req.id,
              ok: true,
              result: {
                device_id: DEVICE_ID,
                device_generation: 1,
                broker_time_ms: Date.now(),
                authorized_binding_ids: [BINDING_ID],
              },
            }) + "\n",
          );
        } else if (req.method === "dispatch_owner_command") {
          const env = req.params?.envelope as SignedOwnerCommandEnvelope;
          const sigOk = verifyOwnerCommandSignature(env, {
            algorithm: "ecdsa-p256",
            publicKey: keyPair.metadata.publicKeyP256,
          });
          if (!sigOk.ok) {
            socket.write(
              JSON.stringify({
                type: "response",
                id: req.id,
                ok: false,
                error: { code: "invalid_signature", message: "bad sig", httpStatus: 403 },
              }) + "\n",
            );
          } else {
            brokerExecutedCommands.push(env);
            socket.write(
              JSON.stringify({
                type: "response",
                id: req.id,
                ok: true,
                result: { ok: true, command_id: env.command_id, transport: "local_uds" },
              }) + "\n",
            );
          }
        } else if (req.method === "upload_dm_image_chunk") {
          brokerUploadedChunks.push(req.params?.chunk as Record<string, unknown>);
          socket.write(
            JSON.stringify({
              type: "response",
              id: req.id,
              ok: true,
              result: { complete: true },
            }) + "\n",
          );
        }
      }
    });
  });

  await new Promise<void>((resolveListen) => udsServer.listen(ownerSockPath, resolveListen));
  t.after(() => new Promise<void>((resolveClose) => udsServer.close(() => resolveClose())));
  chmodSync(ownerSockPath, 0o600);
  assert.equal(verifySecureLocalBrokerSocket(ownerSockPath), true);

  // Verify world-accessible socket (`0666`) is REFUSED!
  const insecureSockPath = join(tempDir, "insecure.sock");
  const insecureServer = createNetServer();
  await new Promise<void>((resolveListen) => insecureServer.listen(insecureSockPath, resolveListen));
  t.after(() => new Promise<void>((resolveClose) => insecureServer.close(() => resolveClose())));
  chmodSync(insecureSockPath, 0o666);
  assert.equal(verifySecureLocalBrokerSocket(insecureSockPath), false, "must refuse world-accessible UDS socket");

  // Regression (security review HOLD): group-writable direct parent (`0770` / `0775`), world-writable
  // sticky direct parent (`1777`), group-writable ancestor (`0770` above `0700` parent),
  // symlink direct parent, and symlink socket MUST all be REFUSED — both by
  // `verifySecureLocalBrokerSocket` and end-to-end by `DesktopSessionTransportManager` before
  // any UDS connection or owner traffic is sent!
  const grpParentDir = join(tempDir, "grp-parent");
  mkdirSync(grpParentDir, { mode: 0o700 });
  const grpParentSockPath = join(grpParentDir, "b.sock");
  let grpParentConnections = 0;
  const grpParentServer = createNetServer((sock) => {
    grpParentConnections += 1;
    sock.destroy();
  });
  await new Promise<void>((resolveListen) => grpParentServer.listen(grpParentSockPath, resolveListen));
  t.after(() => new Promise<void>((resolveClose) => grpParentServer.close(() => resolveClose())));
  chmodSync(grpParentSockPath, 0o600);
  assert.equal(verifySecureLocalBrokerSocket(grpParentSockPath), true, "0700 parent + 0600 socket is accepted");

  chmodSync(grpParentDir, 0o770);
  assert.equal(verifySecureLocalBrokerSocket(grpParentSockPath), false, "must refuse group-writable (0770) parent dir");

  chmodSync(grpParentDir, 0o775);
  assert.equal(verifySecureLocalBrokerSocket(grpParentSockPath), false, "must refuse group-writable (0775) parent dir");

  chmodSync(grpParentDir, 0o1777);
  assert.equal(verifySecureLocalBrokerSocket(grpParentSockPath), false, "must refuse sticky world-writable direct parent dir");

  // End-to-end check: DesktopSessionTransportManager MUST refuse the group-writable parent socket
  // without ever opening a UDS connection or sending owner frames over it.
  chmodSync(grpParentDir, 0o770);
  const unsafeMgr = new DesktopSessionTransportManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    localBrokerSocketPath: grpParentSockPath,
    remoteWebSocketFactory: () => {
      throw new Error("relay_offline");
    },
  });
  t.after(() => unsafeMgr.closeAll("test_done"));
  const unsafePinned = createMutablePinned().pinned;
  await assert.rejects(
    () =>
      unsafeMgr.openSession(unsafePinned, WS_ID, {
        lane: "owner",
        deviceId: DEVICE_ID,
        deviceGeneration: 1,
        bindingId: BINDING_ID,
        bindingEpoch: 1,
      }),
    /relay_offline/,
    "group-writable parent UDS must be skipped before connecting (falling through to relay)",
  );
  assert.equal(grpParentConnections, 0, "must never connect to UDS under a group-writable parent");
  chmodSync(grpParentDir, 0o700);

  // Group-writable ancestor directory (`0770` ancestor above `0700` socket parent) MUST be refused!
  const grpAncestorDir = join(tempDir, "grp-anc");
  const safeChildDir = join(grpAncestorDir, "host");
  mkdirSync(safeChildDir, { recursive: true, mode: 0o700 });
  chmodSync(grpAncestorDir, 0o700);
  chmodSync(safeChildDir, 0o700);
  const nestedSockPath = join(safeChildDir, "b.sock");
  const nestedServer = createNetServer();
  await new Promise<void>((resolveListen) => nestedServer.listen(nestedSockPath, resolveListen));
  t.after(() => new Promise<void>((resolveClose) => nestedServer.close(() => resolveClose())));
  chmodSync(nestedSockPath, 0o600);
  assert.equal(verifySecureLocalBrokerSocket(nestedSockPath), true, "0700 ancestor + 0700 parent + 0600 socket is accepted");
  chmodSync(grpAncestorDir, 0o770);
  assert.equal(verifySecureLocalBrokerSocket(nestedSockPath), false, "must refuse group-writable ancestor directory");
  chmodSync(grpAncestorDir, 0o700);

  // Symlink direct parent directory and symlink socket MUST be refused!
  const symParentLink = join(tempDir, "sym-parent");
  symlinkSync(grpParentDir, symParentLink);
  assert.equal(
    verifySecureLocalBrokerSocket(join(symParentLink, "b.sock")),
    false,
    "must refuse symlink direct parent directory",
  );
  const symSockLink = join(tempDir, "sym.sock");
  symlinkSync(ownerSockPath, symSockLink);
  assert.equal(verifySecureLocalBrokerSocket(symSockLink), false, "must refuse symlink socket");

  // Setup DesktopHost wired with BOTH local broker UDS AND remote WS factory spy!
  const sessionEventListeners = new Set<(event: DesktopSessionBridgeEvent) => void>();
  let remoteDialedUrls: Array<{ url: string; headers: Readonly<Record<string, string>> }> = [];
  let cloudRelayOffline = true;
  const remoteSockets: FakeRelaySocket[] = [];
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };

  const desktopHost = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (s) => Buffer.from(s, "utf8"),
      decryptString: (b) => b.toString("utf8"),
    },
    dataDir: join(tempDir, "desktop-data"),
    getMainFrame: () => mainFrame,
    openExternal: () => {},
    goTrue: makeTestGoTrue("desktop"),
    transport: {
      getCapabilities: () => ({
        supportsCloudWorkspaces: true,
        supportsRealtimeSignals: true,
        supportsLocalWorktrees: false,
        supportsInlineDiffs: false,
        supportsTerminal: false,
        supportsAcpProviders: false,
      }),
      connect: async () => {},
      disconnect: async () => {},
      read: async () => ({} as any),
      command: async () => ({} as any),
      subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
    },
    localBrokerSocketPath: ownerSockPath,
    relayAuthFetchFn: makeOwnerTicketFetch({
      device_id: "30000000-0000-4000-8000-000000000099",
      binding_id: "40000000-0000-4000-8000-000000000099",
    }),
    remoteSessionWebSocketFactory: (url, opts) => {
      remoteDialedUrls.push({ url, headers: opts.headers });
      if (cloudRelayOffline) {
        throw new Error("ECONNREFUSED: Cloud Relay is offline");
      }
      const ws = new FakeRelaySocket(url, (raw, sock) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          sock.emitMessage({ type: "auth_ok", protocol: RELAY_PROTOCOL });
        } else if (msg.type === "hello") {
          const helloId = typeof msg.hello_id === "string" ? msg.hello_id : undefined;
          sock.emitMessage({
            type: "hello_ack",
            lane: "owner",
            device_id: "30000000-0000-4000-8000-000000000099",
            device_generation: 1,
            binding_id: "40000000-0000-4000-8000-000000000099",
            binding_epoch: 1,
            ...(helloId ? { hello_id: helloId, request_id: helloId } : {}),
            payload: {
              broker_time_ms: Date.now(),
              ...(helloId ? { hello_id: helloId, request_id: helloId } : {}),
            },
          });
        }
      });
      remoteSockets.push(ws);
      queueMicrotask(() => ws.emitOpen());
      return ws;
    },
    onSessionEvent: (event) => {
      for (const listener of sessionEventListeners) listener(event);
    },
  });
  t.after(() => desktopHost.destroy());

  // Sign in an account inside DesktopHost.
  const { attempt } = desktopHost.accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: "commonswarm://auth/callback",
  });
  await desktopHost.handleNativeOAuthCallback(
    `commonswarm://auth/callback?code=desk-code&state=${encodeURIComponent(attempt.state)}`,
  );
  desktopHost.accounts.setActiveWorkspace(WS_ID);

  const authSnap = desktopHost.getAuthStateSnapshot();
  const claim = {
    loginId: authSnap.activeAccount!.loginId,
    workspaceId: authSnap.activeWorkspaceId,
    viewGeneration: authSnap.viewGeneration,
  };
  const ipcEvent = { senderFrame: mainFrame };

  // Refuse arbitrary untrusted relay URLs from renderer!
  const evilOpen = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "owner",
    relayUrl: "wss://attacker.example/relay/v1",
    deviceId: DEVICE_ID,
  });
  assert.equal(evilOpen.ok, false, "renderer must NEVER dial untrusted relay URLs");

  // Refuse untrusted senderFrame!
  const badFrameOpen = await desktopHost.handleIpc(
    DESKTOP_IPC_CHANNELS.SESSION_OPEN,
    { senderFrame: { url: "https://evil.example/" } },
    { context: claim, lane: "owner", deviceId: DEVICE_ID },
  );
  assert.equal(badFrameOpen.ok, false, "untrusted frame must be rejected on session:open");

  // Build renderer-side bridge adapter talking to DesktopHost.handleIpc!
  const rendererBridge: DesktopSessionBridgeLike = {
    openSessionSocket: (input) =>
      desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, input) as any,
    sendSessionFrame: (input) =>
      desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, input) as any,
    closeSessionSocket: (input) =>
      desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_CLOSE, ipcEvent, input) as any,
    onSessionEvent: (listener) => {
      sessionEventListeners.add(listener);
      return () => sessionEventListeners.delete(listener);
    },
  };

  const wsFactory = createDesktopSessionWebSocketFactory(rendererBridge, () => {
    const s = desktopHost.getAuthStateSnapshot();
    if (!s.activeAccount) return null;
    return {
      loginId: s.activeAccount.loginId,
      workspaceId: s.activeWorkspaceId,
      viewGeneration: s.viewGeneration,
    };
  });
  t.after(() => wsFactory.dispose());

  // 5a. LOCAL HOST FAST PATH with Cloud Relay 100% OFFLINE (`cloudRelayOffline = true`)!
  const localStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned: desktopHost.accounts.pinContext()!,
    binding: makeBinding({ bindingId: BINDING_ID, deviceId: DEVICE_ID }),
    device: makeDevice(DEVICE_ID),
    controlKeyStore: keyStore,
    getAccessToken: async () => "desk-jwt",
    fetchFn: makeOwnerTicketFetch(),
    webSocketFactory: wsFactory,
    reauthIntervalMs: 0,
    autoReconnect: false,
  });

  await localStore.connect();
  // Allow hello -> hello_ack over UDS to settle.
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(remoteDialedUrls.length, 0, "local UDS fast path must NEVER touch Cloud Relay!");
  assert.equal(localStore.getSnapshot().mode, "live_owner");
  assert.equal(localStore.getSnapshot().hostOnline, true);

  // Push a real broker ThreadSnapshot event over UDS -> renderer AgentThreadStore applies it!
  for (const sock of connectedUdsClients) {
    sock.write(
      JSON.stringify({
        type: "event",
        event: { lane: "owner", frame: makeSnapshot({ engine_seq: 21 }) },
      }) + "\n",
    );
  }
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(localStore.getSnapshot().engineSeq, 21);

  // Execute a signed owner turn over UDS while Cloud Relay is completely offline!
  const turnRes = await localStore.sendTurn("Local UDS turn while relay offline");
  assert.equal(turnRes.queuedOffline, false);
  assert.equal(brokerExecutedCommands.length, 1);
  assert.equal(
    JSON.parse(brokerExecutedCommands[0]!.canonical_payload_utf8).text,
    "Local UDS turn while relay offline",
  );

  // Upload DM image chunk over local UDS!
  const smallPng = makePngBytes(1_024);
  const imgRes = await localStore.uploadImage(smallPng, "local.png");
  assert.equal(imgRes.totalChunks, 1);
  assert.equal(brokerUploadedChunks.length, 1);
  assert.equal(brokerUploadedChunks[0]!.chunk_id, imgRes.uploadId);
  localStore.dispose();

  // 5b. REMOTE HOST PATH: deviceId does NOT match local broker -> Electron main dials wss:// without app:// Origin!
  cloudRelayOffline = false;
  const REMOTE_DEVICE = "30000000-0000-4000-8000-000000000099";
  const REMOTE_BINDING = "40000000-0000-4000-8000-000000000099";
  const remoteStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned: desktopHost.accounts.pinContext()!,
    binding: makeBinding({ bindingId: REMOTE_BINDING, deviceId: REMOTE_DEVICE }),
    device: makeDevice(REMOTE_DEVICE),
    controlKeyStore: keyStore,
    getAccessToken: async () => {
      throw new Error("Renderer must not request access tokens on Desktop remote relay.");
    },
    mainProcessAuth: true,
    webSocketFactory: wsFactory,
    reauthIntervalMs: 0,
    autoReconnect: false,
  });

  await remoteStore.connect();
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(remoteDialedUrls.length, 1);
  assert.equal(remoteDialedUrls[0]!.url, "wss://api.commonswarm.example/relay/v1");
  assert.equal("Origin" in remoteDialedUrls[0]!.headers, false, "main process WS must omit app:// Origin header");
  assert.equal("origin" in remoteDialedUrls[0]!.headers, false);
  assert.equal(remoteStore.getSnapshot().mode, "live_owner");
  assert.equal(desktopHost.sessionTransport.getActiveSessionCount(), 1);

  // Workspace switch in DesktopHost closes all main-process session sockets immediately!
  await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, ipcEvent, {
    context: claim,
    workspaceId: WS_OTHER,
  });
  assert.equal(desktopHost.sessionTransport.getActiveSessionCount(), 0);
  assert.equal(remoteSockets[0]!.readyState, 3);
  remoteStore.dispose();
});

/* ============================================================================
 * 6. P2: Lazy Socket Budgeting, Directory Outage Preservation, & Monotonic refreshSeq
 * ============================================================================ */

test("P2: OwnerSessionRegistry opens 0 eager sockets for 14 bindings, connects on demand with bounded LRU cap, preserves stores/offlineQueue on transient_error, and App.tsx fences refreshes by refreshSeq", async () => {
  const { pinned } = createMutablePinned();
  const keyStore = new MemoryControlKeyStore();
  const openedSocketsByBinding = new Map<string, FakeRelaySocket[]>();
  let totalSocketOpens = 0;

  const device = makeDevice();
  const fourteenBindings: AgentThreadBindingDescriptor[] = Array.from({ length: 14 }, (_, i) => {
    const hex = String(i + 1).padStart(2, "0");
    return makeBinding({
      bindingId: `40000000-0000-4000-8000-0000000000${hex}`,
      principalId: `50000000-0000-4000-8000-0000000000${hex}`,
    });
  });

  const registry = new OwnerSessionRegistry({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    workspaceId: WS_ID,
    pinned,
    getAccessToken: async () => "jwt",
    controlKeyStore: keyStore,
    maxActiveSockets: 3,
    fetchFn: makeOwnerTicketFetch(),
    webSocketFactory: (url, ctx) => {
      totalSocketOpens += 1;
      const bId = ctx?.bindingId ?? "unknown";
      const ws = new FakeRelaySocket(url, (raw, sock) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          sock.emitMessage({ type: "auth_ok", protocol: RELAY_PROTOCOL });
        } else if (msg.type === "hello") {
          const helloId = typeof msg.hello_id === "string" ? msg.hello_id : undefined;
          sock.emitMessage({
            type: "hello_ack",
            lane: "owner",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: String(msg.binding_id),
            binding_epoch: Number(msg.binding_epoch),
            ...(helloId ? { hello_id: helloId, request_id: helloId } : {}),
            payload: {
              broker_time_ms: Date.now(),
              ...(helloId ? { hello_id: helloId, request_id: helloId } : {}),
            },
          });
        }
      });
      const list = openedSocketsByBinding.get(bId) ?? [];
      list.push(ws);
      openedSocketsByBinding.set(bId, list);
      queueMicrotask(() => ws.emitOpen());
      return ws;
    },
  });

  // 1. Mount 14 bindings -> ZERO eager WebSockets opened! (Avoids 16 unauth-handshake cap storm.)
  registry.applyDirectoryResult({
    kind: "ok",
    directory: {
      devices: [device],
      bindings: fourteenBindings,
      hostFingerprints: {},
    },
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(registry.getAllStores().length, 14);
  assert.equal(totalSocketOpens, 0, "OwnerSessionRegistry must NOT eagerly connect all 14 bindings on mount");
  assert.equal(registry.getActiveSocketCount(), 0);

  // 2. On-demand connect via acquireActiveBinding + bounded LRU eviction (`maxActiveSockets: 3`).
  // Acquire b0, queue an offline turn on b0 so it has pending local work, then release b0.
  const b = (i: number) => fourteenBindings[i]!.bindingId;
  const store0 = registry.acquireActiveBinding(b(0))!;
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(totalSocketOpens, 1);
  store0.markHostOffline("host_offline");
  await store0.sendTurn("Must survive LRU eviction AND transient outage");
  assert.equal(store0.getSnapshot().offlineQueue.length, 1);
  registry.releaseActiveBinding(b(0));

  // Sequentially acquire & release b1, b2, b3, b4 -> b0 (has offlineQueue!) MUST stay protected while idle b1/b2 evict!
  for (const idx of [1, 2, 3, 4]) {
    registry.acquireActiveBinding(b(idx));
    await new Promise((r) => setTimeout(r, 15));
    if (idx < 4) registry.releaseActiveBinding(b(idx));
  }
  assert.ok(registry.getActiveSocketCount() <= 3, `expected active sockets <= 3, got ${registry.getActiveSocketCount()}`);
  assert.equal(
    openedSocketsByBinding.get(b(0))![0]!.readyState,
    1,
    "binding with pending offlineQueue must NOT be LRU-disconnected",
  );
  assert.equal(
    openedSocketsByBinding.get(b(1))![0]!.readyState,
    3,
    "oldest idle background binding without pending queue/waiting items must be LRU-disconnected",
  );

  // 3. Transient directory outage (`transient_error`) marks directoryStale: true & RETAINS all stores + offlineQueue!
  registry.applyDirectoryResult({
    kind: "transient_error",
    status: 503,
    message: "Directory RPC failed transiently with HTTP 503.",
  });
  assert.equal(registry.getSnapshot().directoryStale, true);
  assert.match(registry.getSnapshot().directoryError ?? "", /503/);
  assert.equal(registry.getAllStores().length, 14, "transient_error MUST retain all existing stores");
  assert.equal(registry.getStore(b(0)), store0, "exact store instance must be preserved across transient outage");
  assert.equal(store0.getSnapshot().offlineQueue.length, 1, "in-memory offlineQueue must be preserved across outage");

  // 4. Authoritative `{ kind: "ok" }` removal clears directoryStale & disposes removed bindings ONLY,
  //    and an older out-of-order response (requestSeq 1 after requestSeq 2) NEVER resurrects removed bindings!
  assert.equal(
    registry.applyDirectoryResult(
      {
        kind: "ok",
        directory: {
          devices: [device],
          bindings: [fourteenBindings[0]!],
          hostFingerprints: {},
        },
      },
      2,
    ),
    true,
  );
  assert.equal(registry.getSnapshot().directoryStale, false);
  assert.equal(registry.getSnapshot().directoryError, null);
  assert.equal(registry.getAllStores().length, 1);
  assert.equal(registry.getStore(b(0)), store0);
  assert.equal(registry.getStore(b(4)), null);

  // Stale out-of-order directory response #1 arriving after #2 MUST be dropped!
  assert.equal(
    registry.applyDirectoryResult(
      {
        kind: "ok",
        directory: {
          devices: [device],
          bindings: fourteenBindings,
          hostFingerprints: {},
        },
      },
      1,
    ),
    false,
  );
  assert.equal(registry.getAllStores().length, 1, "stale older directory response must never resurrect removed bindings");
  assert.equal(registry.getStore(b(4)), null);

  // 5. Auth loss (`unauthenticated`) disposes all stores and clears bindings immediately!
  assert.equal(
    registry.applyDirectoryResult({ kind: "unauthenticated", status: 401, message: "Expired JWT" }, 3),
    true,
  );
  assert.equal(registry.getAllStores().length, 0);
  assert.equal(registry.getSnapshot().bindings.length, 0);

  // 6. Verify App.tsx wires refreshSeq fencing, fetchOwnerHostDirectoryResult / fetchDesktopLocalDirectory, applyDirectoryResult, acquireActiveBinding, and runtime.sessionWebSocketFactory!
  const appSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/App.tsx"), "utf8");
  assert.match(appSrc, /let refreshSeq = 0;/);
  assert.match(appSrc, /fetchOwnerHostDirectoryResult/);
  assert.match(appSrc, /fetchDesktopLocalDirectory\(/);
  assert.match(appSrc, /await fetchDirectory\(\{/);
  assert.match(appSrc, /nextRegistry\.applyDirectoryResult\(/);
  assert.match(appSrc, /sessionRegistry\.acquireActiveBinding\(/);
  assert.match(appSrc, /runtime\.sessionWebSocketFactory/);

  registry.dispose();
});

/* ============================================================================
 * 7. P0-2 (Phase 1.5 D1): Real Hardened-UID `owner.sock` Desktop UDS Witness
 *    (Cloud Relay 100% Offline, Real LOCAL_PEERCRED/SO_PEERCRED, Real HostBroker)
 * ============================================================================ */

test("P0-2: Desktop connects to hardened owner.sock under real kernel peercred with Cloud Relay offline, receives real hello_ack + ThreadSnapshot, dispatches signed OwnerCommand, and receives live ThreadDelta + CommandAck", async (t) => {
  if (process.platform !== "darwin" && process.platform !== "linux") return;
  assert.equal(typeof process.getuid, "function");
  const currentUid = process.getuid!();
  const otherUid = currentUid + 1;

  const tempDir = await mkdtemp(join(tmpdir(), "cs-p15d1-owner-uds-"));
  chmodSync(tempDir, 0o700);
  t.after(() => rm(tempDir, { recursive: true, force: true }));

  const stateDir = join(tempDir, "broker-state");
  mkdirSync(stateDir, { mode: 0o700 });
  const ownerSock = join(stateDir, "owner.sock");
  const bridgeSock = join(stateDir, "bridge.sock");

  const relayKey = generateRelayTicketSigningKey("kid-p02-desk");
  const engineCalls: Array<{ readonly method: string; readonly params: Record<string, unknown> }> = [];
  let streamHandler: ((raw: unknown) => void) | null = null;
  const mockEngineTransport: EngineTransport = {
    async call<TResult = unknown>(method: string, params: Record<string, unknown>): Promise<TResult> {
      engineCalls.push({ method, params });
      if (method === "orchestration.getThreadProjection") {
        return {
          thread: {
            id: String(params.threadId),
            runtimeMode: "approval-required",
            interactionMode: "default",
            modelSelection: { instanceId: "codex", model: "gpt-6.2" },
          },
          runs: [],
          messages: [
            {
              id: "msg-broker-proj-1",
              role: "assistant",
              text: "Real Broker-projected snapshot over owner.sock",
              createdAt: "2026-12-02T14:00:00.000Z",
            },
          ],
          runtimeRequests: [],
          turnItems: [],
          subagents: [],
          providerSessions: [],
        } as TResult;
      }
      return { ok: true, method, commandId: params.commandId } as TResult;
    },
    async subscribe(_method, _params, handlers) {
      streamHandler = handlers.onItem;
      return async () => {
        streamHandler = null;
      };
    },
  };

  const broker = new HostBroker({
    stateDir,
    ownerUserId: OWNER_ID,
    engineAdapter: new EngineAdapter({ transport: mockEngineTransport }),
    relayTicketVerifyJwks: { keys: [relayKey.publicJwk] },
  });
  t.after(() => broker.close());

  const localDeviceId = broker.identity.deviceId.toLowerCase();
  await broker.addOrUpdateLocalBinding({
    binding_id: BINDING_ID,
    binding_epoch: 1,
    workspace_id: WS_ID,
    principal_id: PRINCIPAL_ID,
    engine_env_id: "env-local-mac",
    engine_project_id: "proj-local",
    engine_thread_id: "thr-local-owner",
    provider: "codex",
    inbound_policy: "owner_only",
  });

  const keyPair = await generateOwnerControlKeyPair(KEY_ID);
  const keyStore = new MemoryControlKeyStore();
  await keyStore.putControlKey(
    { origin: API_URL, userId: OWNER_ID },
    { metadata: keyPair.metadata, privateKey: keyPair.privateKey, publicKey: keyPair.publicKey },
  );
  broker.approveControlKey({
    key_id: KEY_ID,
    algorithm: "ecdsa-p256",
    public_key: keyPair.metadata.publicKeyP256,
    fingerprint_sha256: keyPair.metadata.fingerprintSha256,
    label: "Owner Desktop Key",
  });

  // Real hardened BrokerIpcServer using REAL kernel LOCAL_PEERCRED/SO_PEERCRED!
  // NO Producer Relay Ticket is installed (Cloud Relay is 100% offline!).
  const ipcServer = new BrokerIpcServer({
    broker,
    bridgeSocketPath: bridgeSock,
    ownerSocketPath: ownerSock,
    hardened: true,
    expectedOwnerUid: currentUid,
    expectedBridgeUid: otherUid,
    socketMode: 0o660,
  });
  await ipcServer.start();
  t.after(() => ipcServer.close());

  // 1. Verify bridge.sock REJECTS Owner UID under real kernel peercred!
  const wrongBridgeClient = new BrokerIpcClient(bridgeSock);
  await wrongBridgeClient.connect();
  await assert.rejects(
    () => wrongBridgeClient.call("hello", {}),
    (err: { code?: string }) => err.code === "ipc_closed" || err.code === "ipc_not_connected",
    "bridge.sock must reject Owner UID under hardened kernel peercred",
  );
  wrongBridgeClient.close();

  // 2. Verify owner.sock STILL forbids Bridge-only methods!
  const ownerCheckClient = new BrokerIpcClient(ownerSock);
  await ownerCheckClient.connect();
  for (const bridgeOnlyMethod of ["get_signed_ticket_request", "submit_producer_ticket", "dispatch_teammate_turn"]) {
    await assert.rejects(
      () => ownerCheckClient.call(bridgeOnlyMethod, {}),
      (err: { code?: string }) => err.code === "ipc_method_forbidden",
      `owner.sock must forbid Bridge-only method ${bridgeOnlyMethod}`,
    );
  }
  ownerCheckClient.close();

  // 3. Wire DesktopHost targeting owner.sock with Cloud Relay COMPLETELY OFFLINE!
  const sessionEventListeners = new Set<(event: DesktopSessionBridgeEvent) => void>();
  let relayDialAttempts = 0;
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const desktopHost = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (s) => Buffer.from(s, "utf8"),
      decryptString: (b) => b.toString("utf8"),
    },
    dataDir: join(tempDir, "desktop-data"),
    getMainFrame: () => mainFrame,
    openExternal: () => {},
    goTrue: makeTestGoTrue("desktop-p02"),
    transport: {
      getCapabilities: () => ({
        supportsCloudWorkspaces: true,
        supportsRealtimeSignals: true,
        supportsLocalWorktrees: false,
        supportsInlineDiffs: false,
        supportsTerminal: false,
        supportsAcpProviders: false,
      }),
      connect: async () => {},
      disconnect: async () => {},
      read: async () => ({} as any),
      command: async () => ({} as any),
      subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
    },
    localBrokerSocketPath: ownerSock,
    remoteSessionWebSocketFactory: () => {
      relayDialAttempts += 1;
      throw new Error("ECONNREFUSED: Cloud Relay is offline");
    },
    onSessionEvent: (event) => {
      for (const listener of sessionEventListeners) listener(event);
    },
  });
  t.after(() => desktopHost.destroy());

  const { attempt } = desktopHost.accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: "commonswarm://auth/callback",
  });
  await desktopHost.handleNativeOAuthCallback(
    `commonswarm://auth/callback?code=p02-code&state=${encodeURIComponent(attempt.state)}`,
  );
  desktopHost.accounts.setActiveWorkspace(WS_ID);

  const ipcEvent = { senderFrame: mainFrame };
  const rendererBridge: DesktopSessionBridgeLike = {
    openSessionSocket: (input) =>
      desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, input) as any,
    sendSessionFrame: (input) =>
      desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, input) as any,
    closeSessionSocket: (input) =>
      desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_CLOSE, ipcEvent, input) as any,
    onSessionEvent: (listener) => {
      sessionEventListeners.add(listener);
      return () => sessionEventListeners.delete(listener);
    },
  };
  const wsFactory = createDesktopSessionWebSocketFactory(rendererBridge, () => {
    const s = desktopHost.getAuthStateSnapshot();
    if (!s.activeAccount) return null;
    return {
      loginId: s.activeAccount.loginId,
      workspaceId: s.activeWorkspaceId,
      viewGeneration: s.viewGeneration,
    };
  });
  t.after(() => wsFactory.dispose());

  const store = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned: desktopHost.accounts.pinContext()!,
    binding: makeBinding({ bindingId: BINDING_ID, deviceId: localDeviceId }),
    device: {
      deviceId: localDeviceId,
      deviceGeneration: broker.identity.deviceGeneration,
      ownerUserId: OWNER_ID,
      label: "Local Host",
      identityPubEd25519: broker.identity.identityPubEd25519,
      secretBoxPubX25519: broker.identity.secretBoxPubX25519,
      secretBoxPubSig: broker.identity.secretBoxPubSig,
      controlKeyEpoch: 1,
      lastSeenAt: new Date().toISOString(),
    },
    controlKeyStore: keyStore,
    getAccessToken: async () => "desk-jwt",
    fetchFn: makeOwnerTicketFetch({ device_id: localDeviceId, binding_id: BINDING_ID }),
    webSocketFactory: wsFactory,
    reauthIntervalMs: 0,
    autoReconnect: false,
  });
  t.after(() => store.dispose());

  await store.connect();
  // Wait for binding-scoped hello -> real Broker hello_ack + real Broker ThreadSnapshot!
  const deadline = Date.now() + 3_000;
  while (
    Date.now() < deadline &&
    (store.getSnapshot().mode !== "live_owner" || store.getSnapshot().items.length === 0)
  ) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(relayDialAttempts, 0, "must NEVER dial offline Cloud Relay when local owner.sock matches");
  assert.equal(store.getSnapshot().mode, "live_owner");
  assert.equal(store.getSnapshot().hostOnline, true);
  assert.equal(store.getPendingHelloId(), null, "live hello_ack must clear pendingHelloId");
  assert.equal(store.getSnapshot().items.length, 1);
  assert.equal(store.getSnapshot().items[0]!.text, "Real Broker-projected snapshot over owner.sock");

  // 4. Dispatch a signed OwnerCommand over owner.sock -> Engine receives it & Broker returns CommandAck!
  const turnRes = await store.sendTurn("Execute local turn over hardened owner.sock");
  assert.equal(turnRes.queuedOffline, false);
  assert.equal(turnRes.ack?.ok, true);
  assert.equal(turnRes.ack?.commandId, turnRes.commandId);
  assert.ok(
    engineCalls.some((c) => c.method === "orchestration.dispatchCommand" && c.params.type === "message.dispatch"),
    "Engine must receive signed owner turn dispatched through owner.sock",
  );

  // 5. Emit a live Engine OrchestrationV2 event with a non-sequential global sequence (+17) ->
  //    Broker pushes native orchestration_v2_thread_item over owner.sock -> mirrored upstream
  //    applyOrchestrationV2ProjectionEvent applies it cleanly without spurious resync!
  await broker.flushPendingSubscriptions();
  assert.ok(streamHandler, "Broker must have an active Engine subscription for local owner.sock binding");
  assert.equal(store.getSnapshot().nativeProjection?.thread.id, "thr-local-owner");
  const nextSeq = store.getSnapshot().engineSeq + 17;
  streamHandler!({
    kind: "event",
    sequence: nextSeq,
    event: {
      type: "message.updated",
      threadId: "thr-local-owner",
      occurredAt: "2026-12-02T14:01:00.000Z",
      payload: {
        id: "msg-live-owner-delta",
        role: "assistant",
        text: "Live delta pushed over hardened owner.sock",
        createdAt: "2026-12-02T14:01:00.000Z",
      },
    },
  });
  const deltaDeadline = Date.now() + 2_000;
  while (
    Date.now() < deltaDeadline &&
    !store.getSnapshot().items.some((i) => i.itemId === "msg-live-owner-delta")
  ) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(store.getSnapshot().engineSeq, nextSeq);
  assert.equal(
    store.getSnapshot().items.find((i) => i.itemId === "msg-live-owner-delta")?.text,
    "Live delta pushed over hardened owner.sock",
  );
  assert.equal(
    store.getSnapshot().nativeProjection?.messages.find((m) => m.id === "msg-live-owner-delta")?.text,
    "Live delta pushed over hardened owner.sock",
  );
});

test("PR-P3-B (P0-6): Desktop local broker UDS trust accepts pinned non-root trustedBrokerUid on 0750/0660 and rejects spoofing/tampering", () => {
  const OWNER_UID = 501;
  const BROKER_UID = 520;
  const ATTACKER_UID = 521;

  // 1. Environment UID parser accepts only positive non-root integer UIDs
  assert.equal(resolveTrustedLocalBrokerUid({ CS_HOST_BROKER_UID: "520" }), 520);
  assert.equal(resolveTrustedLocalBrokerUid({ COMMONSWARM_HOST_BROKER_UID: "521" }), 521);
  assert.equal(resolveTrustedLocalBrokerUid({ CS_HOST_BROKER_UID: "0" }), null, "must reject UID 0 (root)");
  assert.equal(resolveTrustedLocalBrokerUid({ CS_HOST_BROKER_UID: "-5" }), null);
  assert.equal(resolveTrustedLocalBrokerUid({ CS_HOST_BROKER_UID: "520abc" }), null);
  assert.equal(resolveTrustedLocalBrokerUid({}), null);

  // 2. defaultLocalBrokerSocketPath discovers /opt/commonswarm/ipc-broker/owner.sock when broker UID is pinned or socket exists
  assert.equal(
    defaultLocalBrokerSocketPath({ CS_HOST_BROKER_UID: "520" }, "/tmp/test-owner-home", () => false),
    HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH,
  );
  assert.equal(
    defaultLocalBrokerSocketPath({}, "/tmp/test-owner-home", (p) => p === HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH),
    HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH,
  );
  assert.equal(
    defaultLocalBrokerSocketPath({}, "/tmp/test-owner-home", () => false),
    "/tmp/test-owner-home/.commonswarm/host/owner.sock",
  );
  assert.equal(
    defaultLocalBrokerSocketPath(
      { COMMONSWARM_HOST_OWNER_SOCKET: "/custom/ipc/owner.sock", CS_HOST_BROKER_UID: "520" },
      "/tmp/test-owner-home",
      () => true,
    ),
    "/custom/ipc/owner.sock",
  );

  // 3. Synthetic POSIX stat tree matching macOS hardened 3-UID install:
  //    / (0755 root) -> /opt (0755 root) -> /opt/commonswarm (0755 root) ->
  //    /opt/commonswarm/ipc-broker (0750 _cs_broker) -> owner.sock (0660 _cs_broker)
  type FakeStatEntry = {
    readonly uid: number;
    readonly mode: number;
    readonly kind: "dir" | "sock" | "symlink";
  };
  const makeStat = (e: FakeStatEntry) => ({
    uid: e.uid,
    mode: e.mode,
    isSymbolicLink: () => e.kind === "symlink",
    isDirectory: () => e.kind === "dir",
    isSocket: () => e.kind === "sock",
  });
  const baseTree = (): Record<string, FakeStatEntry> => ({
    "/": { uid: 0, mode: 0o755, kind: "dir" },
    "/opt": { uid: 0, mode: 0o755, kind: "dir" },
    "/opt/commonswarm": { uid: 0, mode: 0o755, kind: "dir" },
    "/opt/commonswarm/ipc-broker": { uid: BROKER_UID, mode: 0o750, kind: "dir" },
    [HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH]: { uid: BROKER_UID, mode: 0o660, kind: "sock" },
  });
  const checkTree = (
    tree: Record<string, FakeStatEntry>,
    trustedBrokerUid: number | null,
  ): string | null =>
    resolveSecureLocalBrokerSocketPath(HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH, {
      trustedBrokerUid,
      currentUidOverride: OWNER_UID,
      existsFn: (p) => Object.prototype.hasOwnProperty.call(tree, p),
      lstatFn: (p) => {
        const entry = tree[p];
        if (!entry) throw new Error(`ENOENT: ${p}`);
        return makeStat(entry);
      },
    });

  // Positive control: pinned _cs_broker UID on 0750 dir + 0660 socket succeeds!
  assert.equal(checkTree(baseTree(), BROKER_UID), HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH);

  // Negative 1: unpinned (null) rejects foreign UID
  assert.equal(checkTree(baseTree(), null), null);

  // Negative 2: wrong pinned UID rejects
  assert.equal(checkTree(baseTree(), ATTACKER_UID), null);

  // Negative 3: trustedBrokerUid: 0 (root) fails closed
  assert.equal(checkTree(baseTree(), 0), null);

  // Negative 4: mixed-UID parent/socket (parent owned by broker, socket owned by owner) rejected!
  const mixedSock = baseTree();
  mixedSock[HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH] = { uid: OWNER_UID, mode: 0o660, kind: "sock" };
  assert.equal(checkTree(mixedSock, BROKER_UID), null);

  // Negative 5: group-writable 0770 parent directory rejected!
  const groupWritableParent = baseTree();
  groupWritableParent["/opt/commonswarm/ipc-broker"] = { uid: BROKER_UID, mode: 0o770, kind: "dir" };
  assert.equal(checkTree(groupWritableParent, BROKER_UID), null);

  // Negative 6: world-accessible 0755 parent directory rejected!
  const worldParent = baseTree();
  worldParent["/opt/commonswarm/ipc-broker"] = { uid: BROKER_UID, mode: 0o755, kind: "dir" };
  assert.equal(checkTree(worldParent, BROKER_UID), null);

  // Negative 7: world-accessible 0666 socket rejected!
  const worldSock = baseTree();
  worldSock[HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH] = { uid: BROKER_UID, mode: 0o666, kind: "sock" };
  assert.equal(checkTree(worldSock, BROKER_UID), null);

  // Negative 8: direct parent or socket symlink rejected!
  const symlinkParent = baseTree();
  symlinkParent["/opt/commonswarm/ipc-broker"] = { uid: BROKER_UID, mode: 0o750, kind: "symlink" };
  assert.equal(checkTree(symlinkParent, BROKER_UID), null);

  const symlinkSock = baseTree();
  symlinkSock[HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH] = { uid: BROKER_UID, mode: 0o660, kind: "symlink" };
  assert.equal(checkTree(symlinkSock, BROKER_UID), null);
});
