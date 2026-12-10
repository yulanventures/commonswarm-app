/**
 * Phase 1 PR-P1-A Verification Suite for `@commonswarm/session-client` and Stage 2
 * `AgentStatusBeacon` runtime indicator upgrade.
 *
 * Covers:
 * - Real cross-layer WebCrypto <-> Host Broker ECDSA P-256 & E2EE X25519+HKDF+AES-256-GCM interop
 * - Real cross-layer `cs-relay-v1` wire frame validation against `services/host-relay/src/protocol.ts`
 * - `PinnedAccountContext` fencing across account/workspace switches
 * - `512 KiB` inbound snapshot chunk reassembly + `2 MiB` PNG upload with `<= 4` unacked chunk window
 * - `AgentThreadStore` lifecycle (live stream, steer/interrupt/cancel, E2EE secret, Waiting mirror,
 *   offline bound-DM single-command_id drain, teammate 403 async_fallback)
 * - Stage 2 `WorkspaceStatusBeaconStore` + `agentStatusIndicator` live upgrade & >60s fallback
 * - Zero Node-only imports in `shell/packages/session-client/src/`
 */
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import {
  computeKeyFingerprints as brokerComputeKeyFingerprints,
  generateHostDeviceIdentity,
  unsealSecretBox,
  verifyOwnerCommandSignature,
} from "../../src/host/broker/crypto.ts";
import type { AgentWorkFacts, HomeOverview } from "../../src/protocol/home-contract.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import {
  agentStatusIndicator,
  workspaceOverviewFrom,
} from "../packages/runtime/src/index.ts";
import {
  ALLOWED_DM_IMAGE_MIMES,
  AgentThreadStore,
  IndexedDbControlKeyStore,
  MAX_DM_IMAGE_BYTES,
  MAX_LOGICAL_CHUNK_BYTES,
  MAX_RAW_BYTES_PER_BASE64_CHUNK,
  MAX_RAW_BYTES_PER_DM_IMAGE_CHUNK,
  MAX_UNACKED_CHUNKS,
  MAX_WS_FRAME_BYTES,
  MemoryControlKeyStore,
  OWNER_COMMAND_MAX_WINDOW_MS,
  RELAY_PROTOCOL,
  RelaySessionClient,
  SESSION_ENVELOPE_VERSION,
  SessionClientError,
  WORKSPACE_BEACON_TTL_MS,
  WorkspaceStatusBeaconStore,
  assertSafeRelayUrl,
  assertSafeRelayUrlForApiOrigin,
  collectOwnerWaitingMirrorItems,
  computeKeyFingerprints,
  decodeBase64,
  decodeBase64Url,
  detectImageMimeFromMagicBytes,
  encodeBase64,
  generateOwnerControlKeyPair,
  sealSecretBoxForHost,
  signOwnerCommandEnvelope,
  validateAgentStatusBeacon,
  verifyHostX25519Attestation,
  webCryptoSessionProvider,
  type AgentStatusBeacon,
  type AgentThreadBindingDescriptor,
  type HostDeviceDescriptor,
  type RelayWebSocketFactory,
  type RelayWebSocketLike,
  type SealedSecretBox,
  type SessionCryptoProvider,
  type SignedOwnerCommandEnvelope,
  type ThreadDelta,
  type ThreadSnapshot,
} from "../packages/session-client/src/index.ts";

const API_URL = "https://api.commonswarm.example";
const ANON_KEY = "anon-public-key-test";
const USER_OWNER = "10000000-0000-4000-8000-000000000001";
const USER_TEAMMATE = "10000000-0000-4000-8000-000000000002";
const WS_ID = "20000000-0000-4000-8000-000000000001";
const OTHER_WS_ID = "20000000-0000-4000-8000-000000000002";
const DEVICE_ID = "30000000-0000-4000-8000-000000000001";
const BINDING_ID = "40000000-0000-4000-8000-000000000001";
const PRINCIPAL_ID = "50000000-0000-4000-8000-000000000001";
const KEY_ID = "60000000-0000-4000-8000-000000000001";

function createMutablePinnedContext(initial: {
  userId: string;
  loginId?: string;
  workspaceId: string | null;
}): {
  readonly pinned: PinnedAccountContext;
  invalidate(): void;
  setWorkspace(ws: string | null): void;
} {
  let valid = true;
  let currentWorkspace = initial.workspaceId;
  const pinned: PinnedAccountContext = Object.freeze({
    userId: initial.userId,
    loginId: initial.loginId ?? `login-${initial.userId}`,
    workspaceId: initial.workspaceId,
    viewGeneration: 1,
    isCurrent(expectedWorkspaceId?: string | null): boolean {
      if (!valid) return false;
      if (expectedWorkspaceId !== undefined && currentWorkspace !== expectedWorkspaceId) return false;
      return true;
    },
  });
  return {
    pinned,
    invalidate() {
      valid = false;
    },
    setWorkspace(ws: string | null) {
      currentWorkspace = ws;
    },
  };
}

class FakeRelayWebSocket implements RelayWebSocketLike {
  readyState = 0; // CONNECTING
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

  emitClose(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closedWith = { code, reason };
    for (const fn of [...this.closeListeners]) fn({ code, reason });
  }

  send(data: string): void {
    if (this.readyState !== 1) {
      throw new Error("FakeRelayWebSocket not open");
    }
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

function makeFakeFetchForTickets(
  handler: (url: string, init: RequestInit | undefined, parsedBody: Record<string, unknown>) => {
    status: number;
    body: Record<string, unknown>;
  },
): {
  readonly fetchFn: typeof globalThis.fetch;
  readonly calls: Array<{ url: string; init: RequestInit | undefined; body: Record<string, unknown> }>;
} {
  const calls: Array<{ url: string; init: RequestInit | undefined; body: Record<string, unknown> }> = [];
  const fetchFn: typeof globalThis.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const rawBody = typeof init?.body === "string" ? init.body : "{}";
    const parsedBody = JSON.parse(rawBody) as Record<string, unknown>;
    calls.push({ url, init, body: parsedBody });
    const res = handler(url, init, parsedBody);
    return new Response(JSON.stringify(res.body), {
      status: res.status,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
      },
    });
  };
  return { fetchFn, calls };
}

function ownerTicketBody(overrides?: Partial<Record<string, unknown>>): Record<string, unknown> {
  return {
    ticket: "header.payload.signature-owner",
    role: "viewer",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    control_key_epoch: 1,
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    ttl_seconds: 60,
    ...overrides,
  };
}

function workspaceTicketBody(overrides?: Partial<Record<string, unknown>>): Record<string, unknown> {
  return {
    ticket: "header.payload.signature-workspace",
    role: "viewer",
    lane: "workspace_status",
    workspace_id: WS_ID,
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    ttl_seconds: 60,
    ...overrides,
  };
}

function makePngBytes(sizeBytes: number): Uint8Array {
  const out = new Uint8Array(Math.max(16, sizeBytes));
  out.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
  for (let i = 12; i < out.byteLength; i += 1) {
    out[i] = (i * 31 + 17) & 0xff;
  }
  return out;
}

/* ---------------- 1. Pure WebCrypto <-> Host Broker Real Cross-Layer Interop ---------------- */

test("cross-layer crypto interop: WebCrypto ECDSA P-256 signatures and fingerprints match Host Broker byte-for-byte", async () => {
  const generated = await generateOwnerControlKeyPair(KEY_ID, { label: "Web Safari", clientKind: "web" });

  // Non-extractable private key invariant
  assert.equal(generated.privateKey.extractable, false);
  assert.equal(generated.metadata.algorithm, "ecdsa-p256");

  // Uncompressed 65-byte SEC1 public key (0x04 || X || Y)
  const rawPub = decodeBase64Url(generated.metadata.publicKeyP256);
  assert.ok(rawPub);
  assert.equal(rawPub.byteLength, 65);
  assert.equal(rawPub[0], 0x04);

  // Fingerprint & SAS match Host Broker's computeKeyFingerprints identically
  const brokerFp = brokerComputeKeyFingerprints(rawPub);
  assert.equal(generated.metadata.fingerprintSha256, brokerFp.fingerprintSha256);
  assert.equal(generated.metadata.sasFingerprint, brokerFp.sasFingerprint);
  assert.match(generated.metadata.sasFingerprint, /^([0-9a-f]{4}:){7}[0-9a-f]{4}$/);

  const now = Date.now();
  const signed = await signOwnerCommandEnvelope(
    {
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 2,
      key_id: KEY_ID,
      client_seq: 1,
      command_id: "70000000-0000-4000-8000-000000000001",
      command_kind: "turn.start",
      issued_at_ms: now,
      expires_at_ms: now + OWNER_COMMAND_MAX_WINDOW_MS,
      canonical_payload_utf8: JSON.stringify({ text: "Ship PR-P1-A", runtime_mode: "approval-required" }),
    },
    generated.signer,
  );

  // Verify against real Host Broker verifier (`src/host/broker/crypto.ts`)!
  const brokerCheck = verifyOwnerCommandSignature(signed, {
    algorithm: "ecdsa-p256",
    publicKey: generated.metadata.publicKeyP256,
  });
  assert.equal(brokerCheck.ok, true);

  // Tampering with payload fails Host Broker verification
  const tampered: SignedOwnerCommandEnvelope = {
    ...signed,
    canonical_payload_utf8: JSON.stringify({ text: "Escalated", runtime_mode: "full-access" }),
  };
  assert.equal(
    verifyOwnerCommandSignature(tampered, {
      algorithm: "ecdsa-p256",
      publicKey: generated.metadata.publicKeyP256,
    }).ok,
    false,
  );

  // Signing refuses expiry windows > 60s or <= 0
  await assert.rejects(
    () =>
      signOwnerCommandEnvelope(
        {
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: BINDING_ID,
          binding_epoch: 1,
          key_id: KEY_ID,
          client_seq: 2,
          command_id: "70000000-0000-4000-8000-000000000002",
          command_kind: "turn.start",
          issued_at_ms: now,
          expires_at_ms: now + OWNER_COMMAND_MAX_WINDOW_MS + 1,
          canonical_payload_utf8: "{}",
        },
        generated.signer,
      ),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_command_window",
  );
  await assert.rejects(
    () =>
      signOwnerCommandEnvelope(
        {
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: BINDING_ID,
          binding_epoch: 1,
          key_id: KEY_ID,
          client_seq: 2,
          command_id: "70000000-0000-4000-8000-000000000003",
          command_kind: "turn.start",
          issued_at_ms: now,
          expires_at_ms: now,
          canonical_payload_utf8: "{}",
        },
        generated.signer,
      ),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_command_window",
  );
});

test("cross-layer E2EE request_secret: WebCrypto X25519+HKDF+AES-256-GCM unseals under Host Broker, rejects tampered attestation BEFORE sealing, and defeats AAD transplant", async () => {
  const hostIdentity = generateHostDeviceIdentity({ deviceId: DEVICE_ID, deviceGeneration: 3 });

  // Pinning fingerprint matches Host Broker byte-for-byte
  const rawHostEdPub = decodeBase64Url(hostIdentity.identityPubEd25519)!;
  const clientHostFp = await computeKeyFingerprints(rawHostEdPub);
  assert.equal(clientHostFp.fingerprintSha256, hostIdentity.identityFingerprintSha256);
  assert.equal(clientHostFp.sasFingerprint, hostIdentity.identitySasFingerprint);

  // Valid attestation passes
  assert.equal(
    await verifyHostX25519Attestation({
      pinnedDeviceIdentityPubEd25519: hostIdentity.identityPubEd25519,
      deviceId: hostIdentity.deviceId,
      deviceGeneration: hostIdentity.deviceGeneration,
      secretBoxPubX25519: hostIdentity.secretBoxPubX25519,
      secretBoxPubSig: hostIdentity.secretBoxPubSig,
    }),
    true,
  );

  // Seal with WebCrypto in session-client
  const secretValues = { api_token: "super-secret-value-98765", email: "ops@example.test" };
  const sealed = await sealSecretBoxForHost({
    pinnedDeviceIdentityPubEd25519: hostIdentity.identityPubEd25519,
    brokerX25519Pub: hostIdentity.secretBoxPubX25519,
    x25519AttestationSig: hostIdentity.secretBoxPubSig,
    deviceId: hostIdentity.deviceId,
    deviceGeneration: hostIdentity.deviceGeneration,
    bindingId: BINDING_ID,
    bindingEpoch: 4,
    requestId: "req-secret-42",
    keyId: KEY_ID,
    values: secretValues,
  });

  // Wire ciphertext does not leak plaintext
  assert.equal(JSON.stringify(sealed).includes("super-secret-value-98765"), false);

  // Unseal with real Host Broker `unsealSecretBox`
  const unsealed = unsealSecretBox({
    brokerX25519PrivJwk: hostIdentity.secretBoxPrivX25519Jwk,
    sealedBox: sealed,
    deviceId: hostIdentity.deviceId,
    deviceGeneration: hostIdentity.deviceGeneration,
    bindingId: BINDING_ID,
    bindingEpoch: 4,
    requestId: "req-secret-42",
    keyId: KEY_ID,
  });
  assert.deepEqual(unsealed, { request_id: "req-secret-42", values: secretValues });

  // AAD transplant: swapping request_id or binding_epoch fails GCM auth in Host Broker!
  assert.throws(
    () =>
      unsealSecretBox({
        brokerX25519PrivJwk: hostIdentity.secretBoxPrivX25519Jwk,
        sealedBox: sealed,
        deviceId: hostIdentity.deviceId,
        deviceGeneration: hostIdentity.deviceGeneration,
        bindingId: BINDING_ID,
        bindingEpoch: 5, // transplanted epoch
        requestId: "req-secret-42",
        keyId: KEY_ID,
      }),
    /failed authenticated decryption/i,
  );
  assert.throws(
    () =>
      unsealSecretBox({
        brokerX25519PrivJwk: hostIdentity.secretBoxPrivX25519Jwk,
        sealedBox: { ...sealed, request_id: "req-secret-other" },
        deviceId: hostIdentity.deviceId,
        deviceGeneration: hostIdentity.deviceGeneration,
        bindingId: BINDING_ID,
        bindingEpoch: 4,
        requestId: "req-secret-other",
        keyId: KEY_ID,
      }),
    /failed authenticated decryption/i,
  );

  // Tampered X25519 key (attacker DB swap) MUST fail BEFORE ephemeral keygen or encryption!
  const attackerHost = generateHostDeviceIdentity({ deviceId: DEVICE_ID, deviceGeneration: 3 });
  let ephKeygenCalled = false;
  let encryptCalled = false;
  const spyProvider: SessionCryptoProvider = {
    ...webCryptoSessionProvider,
    async generateEphemeralX25519() {
      ephKeygenCalled = true;
      return webCryptoSessionProvider.generateEphemeralX25519();
    },
    async aesGcmEncrypt(k, n, p, a) {
      encryptCalled = true;
      return webCryptoSessionProvider.aesGcmEncrypt(k, n, p, a);
    },
  };
  await assert.rejects(
    () =>
      sealSecretBoxForHost(
        {
          pinnedDeviceIdentityPubEd25519: hostIdentity.identityPubEd25519,
          brokerX25519Pub: attackerHost.secretBoxPubX25519, // swapped X25519 key!
          x25519AttestationSig: hostIdentity.secretBoxPubSig,
          deviceId: hostIdentity.deviceId,
          deviceGeneration: hostIdentity.deviceGeneration,
          bindingId: BINDING_ID,
          bindingEpoch: 4,
          requestId: "req-secret-42",
          keyId: KEY_ID,
          values: secretValues,
        },
        spyProvider,
      ),
    (err: unknown) => err instanceof SessionClientError && err.code === "x25519_attestation_failed",
  );
  assert.equal(ephKeygenCalled, false, "must reject tampered attestation BEFORE ephemeral keygen");
  assert.equal(encryptCalled, false, "must reject tampered attestation BEFORE encrypting plaintext");
});

/* ---------------- 2. Cross-Layer cs-relay-v1 Wire Interop & Transport Hardening ---------------- */

test("cross-layer relay wire interop: every frame emitted by RelaySessionClient parses cleanly under services/host-relay/src/protocol.ts", async () => {
  const relayDirUrl = new URL("../../services/host-relay", import.meta.url);
  const relayProtocolUrl = new URL("../../services/host-relay/src/protocol.ts", import.meta.url);
  if (existsSync(relayDirUrl)) {
    assert.equal(existsSync(relayProtocolUrl), true, "expected services/host-relay/src/protocol.ts in monorepo");
  }
  const relayProtocol = existsSync(relayProtocolUrl)
    ? await import("../../services/host-relay/src/protocol.ts")
    : null;
  const parseAuthFrame = relayProtocol?.parseAuthFrame ?? ((raw: string) => JSON.parse(raw) as { protocol: string });
  const parseRelayFrame =
    relayProtocol?.parseRelayFrame ??
    ((raw: string) =>
      JSON.parse(raw) as { type: string; payload?: unknown; stream_id?: string; chunk_index?: number });

  // Strict URL guards
  assert.throws(() => assertSafeRelayUrl("ws://api.commonswarm.example/relay/v1"), /wss:\/\//i);
  assert.throws(() => assertSafeRelayUrl("wss://api.commonswarm.example/relay/v1?token=leak"), /query/i);
  assert.throws(() => assertSafeRelayUrl("wss://user:pass@api.commonswarm.example/relay/v1"), /credentials/i);
  assert.throws(() => assertSafeRelayUrl("wss://api.commonswarm.example/other"), /\/relay\/v1/i);
  assert.equal(assertSafeRelayUrl("wss://api.commonswarm.example/relay/v1").pathname, "/relay/v1");
  assert.equal(assertSafeRelayUrl("ws://127.0.0.1:3589/relay/v1", true).protocol, "ws:");

  const { pinned } = createMutablePinnedContext({ userId: USER_OWNER, workspaceId: WS_ID });
  const key = await generateOwnerControlKeyPair(KEY_ID);
  const { fetchFn, calls: fetchCalls } = makeFakeFetchForTickets(() => ({
    status: 200,
    body: ownerTicketBody(),
  }));

  const observedWireFrames: string[] = [];
  let activeWs: FakeRelayWebSocket | null = null;
  const receivedSnapshots: ThreadSnapshot[] = [];

  const client = new RelaySessionClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    target: { lane: "owner", bindingId: BINDING_ID },
    pinned,
    getAccessToken: async () => "jwt-live-owner-token",
    fetchFn,
    reauthIntervalMs: 0, // driven manually via reauthNow()
    webSocketFactory: (url) => {
      activeWs = new FakeRelayWebSocket(url, (raw, ws) => {
        observedWireFrames.push(raw);
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        if (parsed.type === "auth") {
          // Validate first-frame auth with real host-relay parser!
          const authFrame = parseAuthFrame(raw);
          assert.equal(authFrame.protocol, RELAY_PROTOCOL);
          ws.emitMessage({
            type: "auth_ok",
            protocol: RELAY_PROTOCOL,
            role: "viewer",
            lane: "owner",
            expires_at_ms: Date.now() + 60_000,
            server_time_ms: Date.now(),
          });
          return;
        }
        // Validate EVERY subsequent outbound frame with real host-relay parser!
        const relayParsed = parseRelayFrame(raw, MAX_WS_FRAME_BYTES, MAX_LOGICAL_CHUNK_BYTES);
        if (relayParsed.type === "reauth") {
          ws.emitMessage({ type: "reauth_ok", expires_at_ms: Date.now() + 60_000, server_time_ms: Date.now() });
        } else if (relayParsed.type === "OwnerCommand") {
          const env = relayParsed.payload as SignedOwnerCommandEnvelope;
          ws.emitMessage({
            type: "CommandAck",
            lane: "owner",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: BINDING_ID,
            binding_epoch: 1,
            payload: { ok: true, command_id: env.command_id, ack: { ok: true, command_id: env.command_id } },
          });
        } else if (relayParsed.type === "ChunkFrame") {
          ws.emitMessage({
            type: "ChunkAck",
            lane: "owner",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: BINDING_ID,
            binding_epoch: 1,
            payload: { stream_id: relayParsed.stream_id, chunk_index: relayParsed.chunk_index },
          });
        }
      });
      queueMicrotask(() => activeWs?.emitOpen());
      return activeWs;
    },
    onThreadSnapshot: (snap) => receivedSnapshots.push(snap),
  });

  await client.connect();
  assert.equal(fetchCalls.length, 1);
  assert.equal(fetchCalls[0]!.url, `${API_URL}/functions/v1/relay-auth`);
  assert.equal(fetchCalls[0]!.init?.cache, "no-store");
  assert.deepEqual(fetchCalls[0]!.body, { lane: "owner", binding_id: BINDING_ID });

  // Trigger reauth frame (validated by parseRelayFrame above)
  await client.reauthNow();

  // Send signed OwnerCommand (validated by parseRelayFrame above)
  const now = Date.now();
  const signedCmd = await signOwnerCommandEnvelope(
    {
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      key_id: KEY_ID,
      client_seq: 1,
      command_id: "70000000-0000-4000-8000-000000000010",
      command_kind: "turn.start",
      issued_at_ms: now,
      expires_at_ms: now + 60_000,
      canonical_payload_utf8: JSON.stringify({ text: "hello wire" }),
    },
    key.signer,
  );
  const cmdAck = await client.sendOwnerCommand(signedCmd);
  assert.equal(cmdAck.ok, true);
  assert.equal(cmdAck.commandId, signedCmd.command_id);

  // Send inbound 512 KiB chunked ThreadSnapshot -> client emits ChunkAck (validated by parseRelayFrame!) & reassembles
  const largeText = "A".repeat(420_000);
  const bigSnapshot: ThreadSnapshot = {
    version: SESSION_ENVELOPE_VERSION,
    type: "thread_snapshot",
    binding_id: BINDING_ID,
    binding_epoch: 1,
    engine_seq: 99,
    run_state: "ready",
    model_selection: { provider: "codex", model: "gpt-5", runtimeMode: "approval-required" },
    items: [{ itemId: "item-big", role: "agent", text: largeText, createdAt: new Date(now).toISOString() }],
    tool_activities: [],
    diff_hunks: [],
    pending_approvals: [],
    pending_user_inputs: [],
    pending_secrets: [],
    queued_turns: [],
    subagents: [],
    linked_prs: [],
    has_more_on_host: true,
  };
  const snapBytes = new TextEncoder().encode(JSON.stringify(bigSnapshot));
  assert.ok(snapBytes.byteLength > 400_000 && snapBytes.byteLength <= 524_288);
  const totalSnapChunks = Math.ceil(snapBytes.byteLength / MAX_RAW_BYTES_PER_BASE64_CHUNK);
  assert.ok(totalSnapChunks >= 10);
  const snapStreamId = "snap-stream-512k";
  for (let i = 0; i < totalSnapChunks; i += 1) {
    const chunk = snapBytes.subarray(
      i * MAX_RAW_BYTES_PER_BASE64_CHUNK,
      Math.min(snapBytes.byteLength, (i + 1) * MAX_RAW_BYTES_PER_BASE64_CHUNK),
    );
    activeWs!.emitMessage({
      type: "ChunkFrame",
      lane: "owner",
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      stream_id: snapStreamId,
      chunk_index: i,
      chunk_total: totalSnapChunks,
      encoding: "base64",
      payload: encodeBase64(chunk),
    });
  }
  assert.equal(receivedSnapshots.length, 1);
  assert.equal(receivedSnapshots[0]!.items[0]!.text.length, largeText.length);
  assert.equal(receivedSnapshots[0]!.has_more_on_host, true);

  // Send a small PNG upload to also verify ChunkFrame passes parseRelayFrame
  const smallPng = makePngBytes(40_000);
  const uploadResult = await client.uploadOwnerDmImage({
    bytes: smallPng,
    fileName: "shot.png",
    signInitCommand: (payload) =>
      signOwnerCommandEnvelope(
        {
          device_id: DEVICE_ID,
          device_generation: 1,
          binding_id: BINDING_ID,
          binding_epoch: 1,
          key_id: KEY_ID,
          client_seq: 2,
          command_id: "70000000-0000-4000-8000-000000000011",
          command_kind: "attachment.upload.init",
          issued_at_ms: Date.now(),
          expires_at_ms: Date.now() + 60_000,
          canonical_payload_utf8: JSON.stringify(payload),
        },
        key.signer,
      ),
  });
  assert.equal(uploadResult.mime, "image/png");
  assert.equal(uploadResult.totalChunks, 2);

  // Confirm all 6 expected wire frame types were observed and validated
  const seenTypes = new Set(observedWireFrames.map((f) => (JSON.parse(f) as { type: string }).type));
  assert.ok(seenTypes.has("auth"));
  assert.ok(seenTypes.has("hello"));
  assert.ok(seenTypes.has("reauth"));
  assert.ok(seenTypes.has("OwnerCommand"));
  assert.ok(seenTypes.has("ChunkAck"));
  assert.ok(seenTypes.has("ChunkFrame"));

  // Inbound chunk stream exceeding 512 KiB ceiling fails closed via onError
  const errors: SessionClientError[] = [];
  const capClient = new RelaySessionClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    target: { lane: "owner", bindingId: BINDING_ID },
    pinned,
    getAccessToken: async () => "jwt-live-owner-token",
    fetchFn,
    reauthIntervalMs: 0,
    maxInboundReassemblyBytes: 64,
    webSocketFactory: (url) => {
      activeWs = new FakeRelayWebSocket(url, (raw, ws) => {
        if ((JSON.parse(raw) as { type: string }).type === "auth") {
          ws.emitMessage({
            type: "auth_ok",
            protocol: RELAY_PROTOCOL,
            role: "viewer",
            lane: "owner",
            expires_at_ms: Date.now() + 60_000,
            server_time_ms: Date.now(),
          });
        }
      });
      queueMicrotask(() => activeWs?.emitOpen());
      return activeWs;
    },
    onError: (err) => errors.push(err),
  });
  await capClient.connect();
  activeWs!.emitMessage({
    type: "ChunkFrame",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    stream_id: "oversize-stream",
    chunk_index: 0,
    chunk_total: 2,
    encoding: "base64",
    payload: encodeBase64(new Uint8Array(100)),
  });
  assert.equal(errors.some((e) => e.code === "chunk_limit_exceeded"), true);
  capClient.dispose();

  client.dispose();
});

test("RelaySessionClient propagates 401/403/404/503 from relay-auth, enforces bounded auth timeout, and handles 4403/4409 closes", async () => {
  const { pinned } = createMutablePinnedContext({ userId: USER_OWNER, workspaceId: WS_ID });

  for (const [status, expectedCode] of [
    [401, "unauthenticated"],
    [403, "forbidden"],
    [404, "not_found"],
    [503, "unavailable"],
  ] as const) {
    const { fetchFn } = makeFakeFetchForTickets(() => ({ status, body: { error: expectedCode } }));
    const c = new RelaySessionClient({
      apiUrl: API_URL,
      anonKey: ANON_KEY,
      target: { lane: "owner", deviceId: DEVICE_ID },
      pinned,
      getAccessToken: async () => "jwt",
      fetchFn,
      autoReconnect: false,
    });
    await assert.rejects(
      () => c.mintRelayTicket(),
      (err: unknown) => err instanceof SessionClientError && err.code === expectedCode && err.httpStatus === status,
    );
    c.dispose();
  }

  // Bounded first-frame auth deadline closes socket with 4401 and rejects with auth_timeout
  const { fetchFn } = makeFakeFetchForTickets(() => ({ status: 200, body: ownerTicketBody() }));
  let timeoutWs: FakeRelayWebSocket | null = null;
  const timeoutClient = new RelaySessionClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    target: { lane: "owner", bindingId: BINDING_ID },
    pinned,
    getAccessToken: async () => "jwt",
    fetchFn,
    authTimeoutMs: 30,
    autoReconnect: false,
    webSocketFactory: (url) => {
      timeoutWs = new FakeRelayWebSocket(url); // never sends auth_ok
      queueMicrotask(() => timeoutWs?.emitOpen());
      return timeoutWs;
    },
  });
  await assert.rejects(
    () => timeoutClient.connect(),
    (err: unknown) => err instanceof SessionClientError && err.code === "auth_timeout",
  );
  assert.equal(timeoutWs!.closedWith?.code, 4401);
  timeoutClient.dispose();

  // 4409 fenced close notifies onFenced and does not reconnect when reconnectOnFenced is false
  let fencedEvents = 0;
  let ws4409: FakeRelayWebSocket | null = null;
  const fenceClient = new RelaySessionClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    target: { lane: "owner", bindingId: BINDING_ID },
    pinned,
    getAccessToken: async () => "jwt",
    fetchFn,
    reauthIntervalMs: 0,
    autoReconnect: true,
    reconnectOnFenced: false,
    webSocketFactory: (url) => {
      ws4409 = new FakeRelayWebSocket(url, (raw, sock) => {
        if ((JSON.parse(raw) as { type: string }).type === "auth") {
          sock.emitMessage({
            type: "auth_ok",
            protocol: RELAY_PROTOCOL,
            role: "viewer",
            lane: "owner",
            expires_at_ms: Date.now() + 60_000,
            server_time_ms: Date.now(),
          });
        }
      });
      queueMicrotask(() => ws4409?.emitOpen());
      return ws4409;
    },
    onFenced: () => {
      fencedEvents += 1;
    },
  });
  await fenceClient.connect();
  ws4409!.emitClose(4409, "binding_epoch_fenced");
  assert.equal(fencedEvents, 1);
  assert.equal(fenceClient.getState(), "closed");
  fenceClient.dispose();
});

/* ---------------- 3. PinnedAccountContext Fencing ---------------- */

test("PinnedAccountContext fencing closes sockets immediately on account switch and rejects in-flight/subsequent ticket fetches and commands with stale_context", async () => {
  const { pinned, invalidate } = createMutablePinnedContext({ userId: USER_OWNER, workspaceId: WS_ID });
  const key = await generateOwnerControlKeyPair(KEY_ID);
  let activeWs: FakeRelayWebSocket | null = null;
  let ticketFetchCount = 0;

  const { fetchFn } = makeFakeFetchForTickets(() => {
    ticketFetchCount += 1;
    return { status: 200, body: ownerTicketBody() };
  });

  const client = new RelaySessionClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    target: { lane: "owner", bindingId: BINDING_ID },
    pinned,
    getAccessToken: async () => "jwt-token",
    fetchFn,
    reauthIntervalMs: 0,
    webSocketFactory: (url) => {
      activeWs = new FakeRelayWebSocket(url, (raw, ws) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          ws.emitMessage({
            type: "auth_ok",
            protocol: RELAY_PROTOCOL,
            role: "viewer",
            lane: "owner",
            expires_at_ms: Date.now() + 60_000,
            server_time_ms: Date.now(),
          });
        }
        // Intentionally do not ack OwnerCommand yet so it stays in flight across account switch
      });
      queueMicrotask(() => activeWs?.emitOpen());
      return activeWs;
    },
  });

  await client.connect();
  assert.equal(client.getState(), "connected");

  const now = Date.now();
  const cmd = await signOwnerCommandEnvelope(
    {
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      key_id: KEY_ID,
      client_seq: 1,
      command_id: "70000000-0000-4000-8000-000000000020",
      command_kind: "turn.start",
      issued_at_ms: now,
      expires_at_ms: now + 60_000,
      canonical_payload_utf8: JSON.stringify({ text: "in-flight" }),
    },
    key.signer,
  );
  const inFlightPromise = client.sendOwnerCommand(cmd);

  // Account switch invalidates PinnedAccountContext!
  invalidate();
  assert.equal(client.checkContextOrDispose(), false);
  assert.equal(activeWs!.readyState, 3, "socket must close immediately on stale context");
  assert.equal(client.getActiveTicket(), null, "in-memory ticket must be wiped on stale context");
  assert.equal(client.getState(), "disposed");

  // In-flight command rejected with stale_context
  await assert.rejects(
    () => inFlightPromise,
    (err: unknown) => err instanceof SessionClientError && err.code === "stale_context",
  );

  // Subsequent ticket fetch and command send fail immediately without hitting network
  const countBefore = ticketFetchCount;
  await assert.rejects(
    () => client.mintRelayTicket(),
    (err: unknown) => err instanceof SessionClientError && err.code === "stale_context",
  );
  assert.equal(ticketFetchCount, countBefore, "must not make HTTP request once context is stale");
  await assert.rejects(
    () => client.sendOwnerCommand(cmd),
    (err: unknown) => err instanceof SessionClientError && err.code === "stale_context",
  );
});

/* ---------------- 4. 2 MiB PNG Sliding-Window Upload & Spoofed/Oversize Rejection ---------------- */

test("Owner DM image upload: 2 MiB PNG enforces <= 4 unacked chunk sliding window and rejects spoofed HTML and >10 MiB before sending", async () => {
  const { pinned } = createMutablePinnedContext({ userId: USER_OWNER, workspaceId: WS_ID });
  const key = await generateOwnerControlKeyPair(KEY_ID);
  const { fetchFn } = makeFakeFetchForTickets(() => ({ status: 200, body: ownerTicketBody() }));

  // Check all 4 allowed magic-byte headers & rejection of spoofed payloads
  assert.equal(detectImageMimeFromMagicBytes(makePngBytes(32)), "image/png");
  assert.equal(detectImageMimeFromMagicBytes(new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0])), "image/jpeg");
  assert.equal(detectImageMimeFromMagicBytes(new TextEncoder().encode("GIF89a1234567890")), "image/gif");
  assert.equal(detectImageMimeFromMagicBytes(new TextEncoder().encode("RIFF\x00\x00\x00\x00WEBP1234")), "image/webp");
  assert.equal(detectImageMimeFromMagicBytes(new TextEncoder().encode("<html><script>alert(1)</script></html>")), null);
  assert.equal(detectImageMimeFromMagicBytes(new TextEncoder().encode("<svg xmlns='http://www.w3.org/2000/svg'/>")), null);
  assert.equal(ALLOWED_DM_IMAGE_MIMES.size, 4);

  const pendingServerChunks: Array<{ stream_id: string; chunk_index: number }> = [];
  let maxObservedUnacked = 0;
  let initFrameCount = 0;
  let chunkFrameCount = 0;
  const reassembledParts = new Map<number, Uint8Array>();

  const client = new RelaySessionClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    target: { lane: "owner", bindingId: BINDING_ID },
    pinned,
    getAccessToken: async () => "jwt-token",
    fetchFn,
    reauthIntervalMs: 0,
    webSocketFactory: (url) => {
      const ws = new FakeRelayWebSocket(url, (raw, sock) => {
        assert.ok(new TextEncoder().encode(raw).byteLength <= MAX_WS_FRAME_BYTES);
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          sock.emitMessage({
            type: "auth_ok",
            protocol: RELAY_PROTOCOL,
            role: "viewer",
            lane: "owner",
            expires_at_ms: Date.now() + 60_000,
            server_time_ms: Date.now(),
          });
        } else if (msg.type === "OwnerCommand") {
          initFrameCount += 1;
          const env = msg.payload as SignedOwnerCommandEnvelope;
          sock.emitMessage({
            type: "CommandAck",
            lane: "owner",
            device_id: DEVICE_ID,
            device_generation: 1,
            binding_id: BINDING_ID,
            binding_epoch: 1,
            payload: { ok: true, command_id: env.command_id, ack: { ok: true, command_id: env.command_id } },
          });
        } else if (msg.type === "ChunkFrame") {
          chunkFrameCount += 1;
          assert.equal(msg.encoding, "dm_image_chunk");
          const payloadStr = msg.payload as string;
          assert.ok(new TextEncoder().encode(payloadStr).byteLength <= MAX_LOGICAL_CHUNK_BYTES);
          const dmChunk = JSON.parse(payloadStr) as Record<string, unknown>;
          assert.equal(dmChunk.type, "dm_image_chunk");
          assert.equal(dmChunk.upload_id, msg.stream_id);
          assert.equal(dmChunk.stream_id, msg.stream_id);
          assert.equal(dmChunk.chunk_index, msg.chunk_index);
          assert.equal(dmChunk.total_chunks, msg.chunk_total);
          assert.equal(typeof dmChunk.payload_b64, "string");
          const decoded = decodeBase64(dmChunk.payload_b64 as string);
          assert.ok(decoded);
          reassembledParts.set(msg.chunk_index as number, decoded);

          pendingServerChunks.push({
            stream_id: msg.stream_id as string,
            chunk_index: msg.chunk_index as number,
          });
          if (pendingServerChunks.length > maxObservedUnacked) {
            maxObservedUnacked = pendingServerChunks.length;
          }
          assert.ok(
            pendingServerChunks.length <= MAX_UNACKED_CHUNKS,
            `sliding window violated: ${pendingServerChunks.length} > ${MAX_UNACKED_CHUNKS}`,
          );

          // Delay ChunkAck slightly so client genuinely fills window up to 4 and waits!
          queueMicrotask(() => {
            const nextAck = pendingServerChunks.shift();
            if (nextAck) {
              sock.emitMessage({
                type: "ChunkAck",
                lane: "owner",
                device_id: DEVICE_ID,
                device_generation: 1,
                binding_id: BINDING_ID,
                binding_epoch: 1,
                payload: nextAck,
              });
            }
          });
        }
      });
      queueMicrotask(() => ws.emitOpen());
      return ws;
    },
  });

  await client.connect();

  let seq = 0;
  const signInit = (payload: Record<string, unknown>) =>
    signOwnerCommandEnvelope(
      {
        device_id: DEVICE_ID,
        device_generation: 1,
        binding_id: BINDING_ID,
        binding_epoch: 1,
        key_id: KEY_ID,
        client_seq: ++seq,
        command_id: `70000000-0000-4000-8000-00000000003${seq}`,
        command_kind: "attachment.upload.init",
        issued_at_ms: Date.now(),
        expires_at_ms: Date.now() + 60_000,
        canonical_payload_utf8: JSON.stringify(payload),
      },
      key.signer,
    );

  // Reject spoofed HTML BEFORE sending any init or chunk frame!
  await assert.rejects(
    () =>
      client.uploadOwnerDmImage({
        bytes: new TextEncoder().encode("<!doctype html><html><body>fake png</body></html>"),
        signInitCommand: signInit,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_dm_image_mime",
  );
  assert.equal(initFrameCount, 0);
  assert.equal(chunkFrameCount, 0);

  // Reject > 10 MiB PNG BEFORE sending any init or chunk frame!
  const oversizePng = makePngBytes(MAX_DM_IMAGE_BYTES + 1);
  await assert.rejects(
    () => client.uploadOwnerDmImage({ bytes: oversizePng, signInitCommand: signInit }),
    (err: unknown) => err instanceof SessionClientError && err.code === "dm_image_too_large",
  );
  assert.equal(initFrameCount, 0);
  assert.equal(chunkFrameCount, 0);

  // Upload 2 MiB real PNG -> streams 57 chunks with <= 4 unacked sliding window
  const twoMibPng = makePngBytes(2 * 1024 * 1024);
  const res = await client.uploadOwnerDmImage({
    bytes: twoMibPng,
    fileName: "architecture-2mb.png",
    signInitCommand: signInit,
  });

  assert.equal(res.mime, "image/png");
  assert.equal(res.totalBytes, 2 * 1024 * 1024);
  assert.equal(res.totalChunks, Math.ceil((2 * 1024 * 1024) / MAX_RAW_BYTES_PER_DM_IMAGE_CHUNK));
  assert.equal(initFrameCount, 1);
  assert.equal(chunkFrameCount, res.totalChunks);
  assert.equal(maxObservedUnacked, MAX_UNACKED_CHUNKS);
  assert.equal(client.getStats().peakUnackedChunks, MAX_UNACKED_CHUNKS);

  // Reassembled bytes match original 2 MiB PNG byte-for-byte
  const merged = new Uint8Array(twoMibPng.byteLength);
  let offset = 0;
  for (let i = 0; i < res.totalChunks; i += 1) {
    const part = reassembledParts.get(i)!;
    merged.set(part, offset);
    offset += part.byteLength;
  }
  assert.equal(offset, twoMibPng.byteLength);
  assert.deepEqual(merged, twoMibPng);

  client.dispose();
});

/* ---------------- 5. AgentThreadStore Full Lifecycle ---------------- */

test("AgentThreadStore lifecycle: snapshot/delta, signed owner actions, E2EE secret, Waiting mirror dedupe, offline queued drain (0 dupes), and teammate 403 async_fallback", async () => {
  const hostIdentity = generateHostDeviceIdentity({ deviceId: DEVICE_ID, deviceGeneration: 1 });
  const keyPair = await generateOwnerControlKeyPair(KEY_ID);
  const controlKeyStore = new MemoryControlKeyStore();
  const scope = { origin: API_URL, userId: USER_OWNER };

  await controlKeyStore.putControlKey(scope, {
    metadata: keyPair.metadata,
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
  });
  await controlKeyStore.putPinnedHost(scope, {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519: hostIdentity.identityPubEd25519,
    identityFingerprintSha256: hostIdentity.identityFingerprintSha256,
    identitySasFingerprint: hostIdentity.identitySasFingerprint,
    pinnedAt: new Date().toISOString(),
  });

  const device: HostDeviceDescriptor = {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    ownerUserId: USER_OWNER,
    label: "Mac mini host",
    identityPubEd25519: hostIdentity.identityPubEd25519,
    secretBoxPubX25519: hostIdentity.secretBoxPubX25519,
    secretBoxPubSig: hostIdentity.secretBoxPubSig,
    controlKeyEpoch: 1,
    lastSeenAt: new Date().toISOString(),
  };

  const binding: AgentThreadBindingDescriptor = {
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    principalId: PRINCIPAL_ID,
    primaryWorkspaceId: WS_ID,
    ownerUserId: USER_OWNER,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    inboundPolicy: "owner_only",
  };

  const { pinned } = createMutablePinnedContext({ userId: USER_OWNER, workspaceId: WS_ID });
  const { fetchFn } = makeFakeFetchForTickets(() => ({ status: 200, body: ownerTicketBody() }));

  const receivedEnvelopes: SignedOwnerCommandEnvelope[] = [];
  let hostReachable = true;
  let advertisesNative = false;
  let currentWs: FakeRelayWebSocket | null = null;

  const store = new AgentThreadStore({
    negotiateNativeComposer: true,
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding,
    device,
    controlKeyStore,
    getAccessToken: async () => "owner-jwt",
    fetchFn,
    reauthIntervalMs: 0,
    autoReconnect: false,
    webSocketFactory: (url) => {
      currentWs = new FakeRelayWebSocket(url, (raw, ws) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          ws.emitMessage({
            type: "auth_ok",
            protocol: RELAY_PROTOCOL,
            role: "viewer",
            lane: "owner",
            expires_at_ms: Date.now() + 60_000,
            server_time_ms: Date.now(),
          });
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
                ...(advertisesNative ? { native_thread_session: true } : {}),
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
          // Every owner action MUST pass Host Broker's real ECDSA P-256 verification!
          const sigCheck = verifyOwnerCommandSignature(env, {
            algorithm: "ecdsa-p256",
            publicKey: keyPair.metadata.publicKeyP256,
          });
          assert.equal(sigCheck.ok, true, `command ${env.command_kind} signature failed Host Broker verification`);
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
      queueMicrotask(() => currentWs?.emitOpen());
      return currentWs;
    },
  });

  // Subscribe verifies React useSyncExternalStore compatibility (stable refs when unchanged)
  let notifications = 0;
  const unsub = store.subscribe(() => {
    notifications += 1;
  });
  const snapBefore = store.getSnapshot();
  assert.equal(store.getSnapshot(), snapBefore);

  await store.connect();
  assert.equal(store.getSnapshot().mode, "live_owner");
  assert.ok(notifications > 0);

  // Apply ThreadSnapshot + streaming ThreadDelta
  const createdAt = "2026-12-02T12:00:00.000Z";
  currentWs!.emitMessage({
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
      engine_seq: 10,
      run_state: "working",
      model_selection: { provider: "antigravity", model: "gemini-4-neon", runtimeMode: "approval-required" },
      items: [{ itemId: "t1", role: "owner", text: "Fix build", createdAt }],
      tool_activities: [{ activityId: "act-1", toolKind: "shell", status: "running", summary: "npm test" }],
      diff_hunks: [],
      pending_approvals: [
        {
          requestId: "req-approve-1",
          toolKind: "bash",
          description: "Run git status",
          allowAcceptAlways: true,
          recipientUserId: USER_OWNER,
          createdAt,
        },
      ],
      pending_user_inputs: [
        {
          requestId: "req-input-1",
          prompt: "Choose target branch",
          options: ["main", "release"],
          recipientUserId: USER_OWNER,
          createdAt: "2026-12-02T12:00:01.000Z",
        },
      ],
      pending_secrets: [
        {
          requestId: "req-secret-1",
          label: "API Key",
          reason: "Run deploy check",
          delivery: "secretRef",
          fields: [{ name: "token", label: "Token", secret: true }],
          recipientUserId: USER_OWNER,
          createdAt: "2026-12-02T12:00:02.000Z",
        },
      ],
      queued_turns: [{ queueId: "q-1", text: "Follow-up check", createdAt }],
      subagents: [{ subagentId: "sub-1", role: "Researcher", state: "working" }],
      linked_prs: [{ repository: "yulanventures/commonswarm-app", number: 42, url: "https://github.com/yulanventures/commonswarm-app/pull/42", state: "open" }],
      has_more_on_host: false,
    } satisfies ThreadSnapshot,
  });

  currentWs!.emitMessage({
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
      engine_seq: 11,
      text_chunk: { itemId: "t2", delta: "Working on ", role: "agent", createdAt },
      diff_hunk: { filePath: "src/app.ts", patch: "+export const ok = true;" },
    } satisfies ThreadDelta,
  });
  currentWs!.emitMessage({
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
      text_chunk: { itemId: "t2", delta: "it now." },
    } satisfies ThreadDelta,
  });

  const liveState = store.getSnapshot();
  assert.equal(liveState.engineSeq, 12);
  assert.equal(liveState.items.find((i) => i.itemId === "t2")?.text, "Working on it now.");
  assert.equal(liveState.diffHunks.length, 1);

  // Bidirectional Waiting on you mirror lists all 3 deduplicated items
  const mirrorItems = collectOwnerWaitingMirrorItems([store, store.getSnapshot()]);
  assert.equal(mirrorItems.length, 3);
  assert.deepEqual(
    mirrorItems.map((m) => m.requestId),
    ["req-approve-1", "req-input-1", "req-secret-1"],
  );

  // Mid-turn steer, interrupt, queue cancel, provider switch, subagent cancel
  await store.steerTurn("Focus on unit tests");
  await store.interruptTurn();
  await store.cancelQueuedTurn("q-1");
  await store.switchProvider({ provider: "codex", model: "gpt-5", runtimeMode: "auto-accept-edits" });
  await store.cancelSubagent("sub-1");

  // Approval, user input, and E2EE secret fulfillment
  await store.respondApproval("req-approve-1", "approve_always");
  await store.respondUserInput("req-input-1", { branch: "main" });
  await store.respondSecretRequest("req-secret-1", { token: "my-ultra-secret-token" });

  // Verify plaintext secret NEVER appears in store state or serialized wire envelopes!
  assert.equal(JSON.stringify(store.getSnapshot()).includes("my-ultra-secret-token"), false);
  assert.equal(JSON.stringify(receivedEnvelopes).includes("my-ultra-secret-token"), false);

  // Verify Host Broker can decrypt the emitted secretRequest.respond envelope!
  const secretCmd = receivedEnvelopes.find((e) => e.command_kind === "secretRequest.respond")!;
  assert.ok(secretCmd);
  const secretPayload = JSON.parse(secretCmd.canonical_payload_utf8) as {
    request_id: string;
    sealed_box: SealedSecretBox;
  };
  const brokerUnsealed = unsealSecretBox({
    brokerX25519PrivJwk: hostIdentity.secretBoxPrivX25519Jwk,
    sealedBox: secretPayload.sealed_box,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    requestId: "req-secret-1",
    keyId: KEY_ID,
  });
  assert.deepEqual(brokerUnsealed, { request_id: "req-secret-1", values: { token: "my-ultra-secret-token" } });

  // Verify approve_always mapped to Host Broker's policy-gated `accept_always`
  const approveCmd = receivedEnvelopes.find((e) => e.command_kind === "runtimeRequest.respond")!;
  assert.equal(JSON.parse(approveCmd.canonical_payload_utf8).decision, "accept_always");

  // PendingRequestResolved atomically clears BOTH store pending lists AND Waiting on you mirror
  for (const [reqId, kind] of [
    ["req-approve-1", "approval"],
    ["req-input-1", "user_input"],
    ["req-secret-1", "secret"],
  ] as const) {
    currentWs!.emitMessage({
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
  assert.equal(store.getPendingWaitingItems().length, 0);
  assert.equal(store.getSnapshot().pendingApprovals.length, 0);
  assert.equal(store.getSnapshot().pendingUserInputs.length, 0);
  assert.equal(store.getSnapshot().pendingSecrets.length, 0);

  // Offline bound-DM flow: host goes offline -> sendTurn queues ONE stable command_id -> reconnect drains ONCE
  hostReachable = false;
  const offlineRes1 = await store.sendTurn("Queued turn 1");
  assert.equal(offlineRes1.queuedOffline, true);
  assert.equal(store.getSnapshot().mode, "offline_bound");
  const offlineRes2 = await store.sendTurn("Queued turn 2");
  assert.equal(offlineRes2.queuedOffline, true);
  assert.equal(store.getSnapshot().offlineQueue.length, 2);

  // Reconnect & host comes back online -> correlated hello -> hello_ack drains BOTH in FIFO order ONCE (zero duplicates!)
  hostReachable = true;
  const beforeDrainCount = receivedEnvelopes.length;
  store.getRelayClient()!.sendHello();
  // Concurrent drain call must not send duplicates!
  await Promise.all([store.drainOfflineQueue(), store.drainOfflineQueue()]);

  assert.equal(store.getSnapshot().offlineQueue.length, 0);
  const drainedEnvelopes = receivedEnvelopes.slice(beforeDrainCount);
  assert.equal(drainedEnvelopes.length, 2);
  assert.equal(drainedEnvelopes[0]!.command_id, offlineRes1.commandId);
  assert.equal(drainedEnvelopes[1]!.command_id, offlineRes2.commandId);
  assert.equal(JSON.parse(drainedEnvelopes[0]!.canonical_payload_utf8).text, "Queued turn 1");
  assert.equal(JSON.parse(drainedEnvelopes[1]!.canonical_payload_utf8).text, "Queued turn 2");

  // Monotonic client_seq across all commands
  for (let i = 1; i < receivedEnvelopes.length; i += 1) {
    assert.ok(receivedEnvelopes[i]!.client_seq > receivedEnvelopes[i - 1]!.client_seq);
  }

  // A legacy offline turn must not cross a host upgrade. A later hello cannot downgrade it.
  hostReachable = false;
  const pending = await store.sendTurn("Queued on the older host");
  assert.equal(pending.queuedOffline, true);
  hostReachable = true;
  const beforeUpgrade = receivedEnvelopes.length;
  for (advertisesNative of [true, false]) {
    store.getRelayClient()!.sendHello();
    await store.drainOfflineQueue();
    assert.equal(store.getSnapshot().nativeThreadSessionAvailable, true);
    assert.equal(store.getSnapshot().offlineQueue[0]?.commandId, pending.commandId);
    assert.equal(receivedEnvelopes.length, beforeUpgrade);
  }

  unsub();
  store.dispose();

  // Teammate 403 -> clean async_fallback (not_owner), zero crash
  const { pinned: teammatePinned } = createMutablePinnedContext({ userId: USER_TEAMMATE, workspaceId: WS_ID });
  const { fetchFn: forbiddenFetch } = makeFakeFetchForTickets(() => ({
    status: 403,
    body: { error: "forbidden" },
  }));
  const teammateStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned: teammatePinned,
    binding,
    device: null,
    getAccessToken: async () => "teammate-jwt",
    fetchFn: forbiddenFetch,
  });
  const fallbackState = await teammateStore.connect();
  assert.equal(fallbackState.mode, "async_fallback");
  assert.equal(fallbackState.fallbackReason, "not_owner");
  await assert.rejects(
    () => teammateStore.sendTurn("blocked"),
    (err: unknown) => err instanceof SessionClientError && err.code === "forbidden",
  );
  teammateStore.dispose();

  // Unbound agent (binding: null) -> immediate async_fallback (unbound)
  const unboundStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding: null,
    device: null,
    getAccessToken: async () => "owner-jwt",
    fetchFn,
  });
  assert.equal(unboundStore.getSnapshot().mode, "async_fallback");
  assert.equal(unboundStore.getSnapshot().fallbackReason, "unbound");
  unboundStore.dispose();
});

/* ---------------- 6. IndexedDbControlKeyStore Persistence & Monotonic Sequences ---------------- */

test("IndexedDbControlKeyStore persists non-extractable CryptoKey handles, pinned hosts, atomic monotonic client_seq, and wipes on clearScope", async () => {
  const storesData = new Map<string, Map<string, unknown>>();

  const fakeDb = {
    objectStoreNames: { contains: (name: string) => storesData.has(name) },
    createObjectStore: (name: string) => {
      if (!storesData.has(name)) storesData.set(name, new Map());
      return {} as IDBObjectStore;
    },
    transaction: (_names: string | string[], _mode?: IDBTransactionMode) => {
      let pending = 0;
      let commitScheduled = false;
      const tx: Record<string, unknown> = {
        oncomplete: null,
        onerror: null,
        onabort: null,
      };
      const maybeCommit = () => {
        if (pending === 0 && !commitScheduled) {
          commitScheduled = true;
          queueMicrotask(() => {
            if (pending === 0 && typeof tx.oncomplete === "function") {
              (tx.oncomplete as () => void)();
            } else {
              commitScheduled = false;
            }
          });
        }
      };
      const enqueueRequest = <T,>(getResult: () => T): IDBRequest<T> => {
        pending += 1;
        const req: Record<string, unknown> = { result: undefined, error: null, onsuccess: null, onerror: null };
        queueMicrotask(() => {
          try {
            req.result = getResult();
            if (typeof req.onsuccess === "function") (req.onsuccess as () => void)();
          } catch (err) {
            req.error = err;
            if (typeof req.onerror === "function") (req.onerror as () => void)();
          } finally {
            pending -= 1;
            maybeCommit();
          }
        });
        return req as unknown as IDBRequest<T>;
      };
      tx.objectStore = (name: string) => {
        const map = storesData.get(name)!;
        return {
          get: (key: string) => enqueueRequest(() => map.get(key)),
          put: (value: unknown, key: string) => enqueueRequest(() => { map.set(key, value); return key; }),
          delete: (key: string) => enqueueRequest(() => { map.delete(key); return undefined; }),
          getAllKeys: () => enqueueRequest(() => [...map.keys()]),
          getAll: () => enqueueRequest(() => [...map.values()]),
        };
      };
      return tx as unknown as IDBTransaction;
    },
    close: () => {},
  } as unknown as IDBDatabase;

  const fakeIndexedDb = {
    open: () => {
      const req: Record<string, unknown> = {
        result: fakeDb,
        error: null,
        onupgradeneeded: null,
        onsuccess: null,
        onerror: null,
      };
      queueMicrotask(() => {
        if (typeof req.onupgradeneeded === "function") (req.onupgradeneeded as () => void)();
        if (typeof req.onsuccess === "function") (req.onsuccess as () => void)();
      });
      return req as unknown as IDBOpenDBRequest;
    },
  } as unknown as IDBFactory;

  const idbStore = new IndexedDbControlKeyStore({ indexedDB: fakeIndexedDb });
  const scope = { origin: API_URL, userId: USER_OWNER };
  const key = await generateOwnerControlKeyPair(KEY_ID);

  await idbStore.putControlKey(scope, { metadata: key.metadata, privateKey: key.privateKey, publicKey: key.publicKey });
  const restored = await idbStore.getControlKey(scope);
  assert.ok(restored);
  assert.equal(restored.metadata.keyId, KEY_ID);
  assert.equal(restored.privateKey.extractable, false);

  await idbStore.putPinnedHost(scope, {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    identityFingerprintSha256: "0".repeat(64),
    identitySasFingerprint: "0000:0000:0000:0000:0000:0000:0000:0000",
    pinnedAt: new Date().toISOString(),
  });
  assert.equal((await idbStore.listPinnedHosts(scope)).length, 1);

  // Concurrent nextClientSeq calls serialize cleanly with zero duplicates
  const seqs = await Promise.all([
    idbStore.nextClientSeq(scope, DEVICE_ID, KEY_ID),
    idbStore.nextClientSeq(scope, DEVICE_ID, KEY_ID),
    idbStore.nextClientSeq(scope, DEVICE_ID, KEY_ID),
  ]);
  assert.deepEqual(seqs, [1, 2, 3]);
  assert.equal(await idbStore.getLastClientSeq(scope, DEVICE_ID, KEY_ID), 3);

  await idbStore.clearScope(scope);
  assert.equal(await idbStore.getControlKey(scope), null);
  assert.equal(await idbStore.getPinnedHost(scope, DEVICE_ID), null);
  assert.equal(await idbStore.getLastClientSeq(scope, DEVICE_ID, KEY_ID), 0);
  await idbStore.close();
});

test("IndexedDbControlKeyStore PR 3: createIfAbsent atomicity, account_pinned_hosts isolation, and clearControlKeyState D5 retention", async () => {
  const storesData = new Map<string, Map<string, unknown>>();
  const fakeDb = {
    objectStoreNames: { contains: (name: string) => storesData.has(name) },
    createObjectStore: (name: string) => {
      if (!storesData.has(name)) storesData.set(name, new Map());
      return {} as IDBObjectStore;
    },
    transaction: (_names: string | string[], _mode?: IDBTransactionMode) => {
      let pending = 0;
      let commitScheduled = false;
      const tx: Record<string, unknown> = { oncomplete: null, onerror: null, onabort: null };
      const maybeCommit = () => {
        if (pending === 0 && !commitScheduled) {
          commitScheduled = true;
          queueMicrotask(() => {
            if (pending === 0 && typeof tx.oncomplete === "function") (tx.oncomplete as () => void)();
            else commitScheduled = false;
          });
        }
      };
      const enqueueRequest = <T,>(getResult: () => T): IDBRequest<T> => {
        pending += 1;
        const req: Record<string, unknown> = { result: undefined, error: null, onsuccess: null, onerror: null };
        queueMicrotask(() => {
          try {
            req.result = getResult();
            if (typeof req.onsuccess === "function") (req.onsuccess as () => void)();
          } catch (err) {
            req.error = err;
            if (typeof req.onerror === "function") (req.onerror as () => void)();
          } finally {
            pending -= 1;
            maybeCommit();
          }
        });
        return req as unknown as IDBRequest<T>;
      };
      tx.objectStore = (name: string) => {
        const map = storesData.get(name)!;
        return {
          get: (key: string) => enqueueRequest(() => map.get(key)),
          put: (value: unknown, key: string) => enqueueRequest(() => { map.set(key, value); return key; }),
          delete: (key: string) => enqueueRequest(() => { map.delete(key); return undefined; }),
          getAllKeys: () => enqueueRequest(() => [...map.keys()]),
          getAll: () => enqueueRequest(() => [...map.values()]),
        };
      };
      return tx as unknown as IDBTransaction;
    },
    close: () => {},
  } as unknown as IDBDatabase;

  const fakeIndexedDb = {
    open: () => {
      const req: Record<string, unknown> = {
        result: fakeDb,
        error: null,
        onupgradeneeded: null,
        onsuccess: null,
        onerror: null,
      };
      queueMicrotask(() => {
        if (typeof req.onupgradeneeded === "function") (req.onupgradeneeded as () => void)();
        if (typeof req.onsuccess === "function") (req.onsuccess as () => void)();
      });
      return req as unknown as IDBOpenDBRequest;
    },
  } as unknown as IDBFactory;

  const idbStore = new IndexedDbControlKeyStore({ indexedDB: fakeIndexedDb });
  const scopeA = { origin: API_URL, userId: USER_OWNER };
  const scopeAUpper = { origin: API_URL, userId: USER_OWNER.toUpperCase() };
  const scopeB = { origin: API_URL, userId: "10000000-0000-4000-8000-000000000099" };

  const key1 = await generateOwnerControlKeyPair("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1");
  const key2 = await generateOwnerControlKeyPair("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2");

  // 1. createIfAbsent inserts once and preserves winner on subsequent call (including uppercase userId).
  const first = await idbStore.createIfAbsent(scopeA, {
    metadata: key1.metadata,
    privateKey: key1.privateKey,
    publicKey: key1.publicKey,
  });
  assert.equal(first.created, true);
  assert.equal(first.record.metadata.keyId, key1.metadata.keyId);

  const second = await idbStore.createIfAbsent(scopeAUpper, {
    metadata: key2.metadata,
    privateKey: key2.privateKey,
    publicKey: key2.publicKey,
  });
  assert.equal(second.created, false);
  assert.equal(second.record.metadata.keyId, key1.metadata.keyId);

  // 2. Account pins live in account_pinned_hosts, isolated from pinned_hosts and protocol_floors.
  const autoHostId = "99999999-9999-4999-8999-999999999991";
  await idbStore.putPinnedHost(scopeA, {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    identityFingerprintSha256: "0".repeat(64),
    identitySasFingerprint: "0000:0000:0000:0000:0000:0000:0000:0000",
    pinnedAt: new Date().toISOString(),
    trustSource: "sas",
    protocolFloor: 2,
    pqV2: {
      v: 2,
      suite: "ed25519+ml-dsa-65",
      identityKeyId: "sas-id-1",
      identityClassicalPk: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      identityMlDsa65Pk: "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE",
      kemKeyId: "sas-kem-1",
      xwingPk: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
      hybridFingerprintSha384: "0".repeat(96),
      hybridSasFingerprint: "0000:0000:0000:0000:0000:0000:0000:0000",
      controlKeyEpoch: 1,
      attestedExpiresAtMs: Date.now() + 60_000,
    },
  });
  await idbStore.putAccountPinnedHost(scopeA, {
    deviceId: autoHostId,
    deviceGeneration: 2,
    identityPubEd25519: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
    identityFingerprintSha256: "1".repeat(64),
    identitySasFingerprint: "1111:1111:1111:1111:1111:1111:1111:1111",
    pinnedAt: new Date().toISOString(),
    trustSource: "account",
    protocolFloor: 2,
    pqV2: {
      v: 2,
      suite: "ed25519+ml-dsa-65",
      identityKeyId: "id-1",
      identityClassicalPk: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
      identityMlDsa65Pk: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
      kemKeyId: "kem-1",
      xwingPk: "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
      hybridFingerprintSha384: "2".repeat(96),
      hybridSasFingerprint: "2222:2222:2222:2222:2222:2222:2222:2222",
      controlKeyEpoch: 1,
      attestedExpiresAtMs: Date.now() + 60_000,
    },
  });
  assert.equal(await idbStore.getPinnedHost(scopeA, autoHostId), null, "account pin must not pollute pinned_hosts");
  assert.equal(await idbStore.getHostProtocolFloor(scopeA, autoHostId), 1, "account pin must not raise legacy secret-reply floor");
  assert.equal(await idbStore.getHostProtocolFloor(scopeA, DEVICE_ID), 2);
  assert.equal(await idbStore.nextClientSeq(scopeA, DEVICE_ID, key1.metadata.keyId), 1);

  // 3. Per-owner isolation: Owner B sees none of Owner A's keys, pins, or floors.
  assert.equal(await idbStore.getControlKey(scopeB), null);
  assert.equal(await idbStore.getPinnedHost(scopeB, DEVICE_ID), null);
  assert.equal(await idbStore.getAccountPinnedHost(scopeB, autoHostId), null);
  assert.equal(await idbStore.getHostProtocolFloor(scopeB, DEVICE_ID), 1);

  // 4. clearControlKeyState (security review D5): wipes private keys + client_seqs, retains public pins & floors!
  await idbStore.clearControlKeyState(scopeA);
  assert.equal(await idbStore.getControlKey(scopeA), null);
  assert.equal(await idbStore.getLastClientSeq(scopeA, DEVICE_ID, key1.metadata.keyId), 0);
  assert.equal((await idbStore.getPinnedHost(scopeA, DEVICE_ID))?.trustSource, "sas");
  assert.equal((await idbStore.getAccountPinnedHost(scopeA, autoHostId))?.trustSource, "account");
  assert.equal(await idbStore.getHostProtocolFloor(scopeA, DEVICE_ID), 2);

  await idbStore.close();
});

/* ---------------- 7. Stage 2 AgentStatusBeacon & agentStatusIndicator Upgrade ---------------- */

test("Stage 2 WorkspaceStatusBeaconStore + agentStatusIndicator: live 5-state upgrade, extra-key rejection, removed-seat preservation, and >60s fallback to Stage 1", async () => {
  const NOW = Date.parse("2026-12-02T15:00:00.000Z");
  const atMs = (deltaMs: number) => new Date(NOW + deltaMs).toISOString();

  const baseFacts = (over: Partial<AgentWorkFacts>): AgentWorkFacts => ({
    transport: "local",
    turn_only: false,
    connection: "live",
    last_activity_at: atMs(-120_000),
    messages_waiting_since: null,
    messages_waiting_count: 0,
    wake: { watcher_at: null, channel_at: null, listener_at: atMs(-30_000), turn_at: null },
    doing: null,
    working_on: null,
    ...over,
  });

  const REMOVED_PRINCIPAL = "50000000-0000-4000-8000-000000000099";
  const OVERVIEW = workspaceOverviewFrom(
    {
      viewer_user_id: USER_OWNER,
      generated_at: atMs(0),
      workspaces: [
        {
          workspace_id: WS_ID,
          name: "Acme",
          role: "owner",
          last_seen_at: atMs(0),
          new_messages: 0,
          content: null,
          needs_you: { asks: [], assigned: [], waiting: [] },
          people: [
            {
              user_id: USER_OWNER,
              display_name: "Owner",
              role: "owner",
              is_viewer: true,
              agents: [
                {
                  principal_id: PRINCIPAL_ID,
                  name: "Builder",
                  queue: { working: 0, up_next: 0, not_yet: 0, requests: 0 },
                  status: {
                    work: "idle",
                    facts: baseFacts({}),
                  },
                },
                {
                  principal_id: REMOVED_PRINCIPAL,
                  name: "Retired",
                  queue: { working: 0, up_next: 0, not_yet: 0, requests: 0 },
                  status: {
                    work: "disconnected",
                    facts: baseFacts({ connection: "removed" }),
                  },
                },
              ],
            },
          ],
        },
      ],
    } satisfies HomeOverview,
    WS_ID,
  )!;

  // Connect WorkspaceStatusBeaconStore over workspace_status lane
  const { pinned } = createMutablePinnedContext({ userId: USER_TEAMMATE, workspaceId: WS_ID });
  const { fetchFn } = makeFakeFetchForTickets(() => ({ status: 200, body: workspaceTicketBody() }));
  let currentNow = NOW;
  let wsRef: FakeRelayWebSocket | null = null;

  const statusStore = new WorkspaceStatusBeaconStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    workspaceId: WS_ID,
    pinned,
    getAccessToken: async () => "teammate-jwt",
    fetchFn,
    reauthIntervalMs: 0,
    nowMs: () => currentNow,
    webSocketFactory: (url) => {
      wsRef = new FakeRelayWebSocket(url, (raw, sock) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          sock.emitMessage({
            type: "auth_ok",
            protocol: RELAY_PROTOCOL,
            role: "viewer",
            lane: "workspace_status",
            expires_at_ms: NOW + 60_000,
            server_time_ms: NOW,
          });
        }
      });
      queueMicrotask(() => wsRef?.emitOpen());
      return wsRef;
    },
  });

  await statusStore.connect();

  // Invalid beacons (extra keys, non-enum state, wrong workspace) MUST be dropped and counted
  wsRef!.emitMessage({
    type: "agent_status_beacon",
    workspace_id: WS_ID,
    principal_id: PRINCIPAL_ID,
    binding_epoch: 1,
    state: "working",
    updated_at: atMs(0),
    leaked_prompt: "secret!",
  });
  wsRef!.emitMessage({
    type: "agent_status_beacon",
    workspace_id: WS_ID,
    principal_id: PRINCIPAL_ID,
    binding_epoch: 1,
    state: "executing_shell",
    updated_at: atMs(0),
  });
  wsRef!.emitMessage({
    type: "agent_status_beacon",
    workspace_id: OTHER_WS_ID,
    principal_id: PRINCIPAL_ID,
    binding_epoch: 1,
    state: "working",
    updated_at: atMs(0),
  });
  assert.equal(statusStore.getBeacon(WS_ID, PRINCIPAL_ID, NOW), null);
  assert.equal(statusStore.getDroppedInvalidBeacons(), 3);
  assert.equal(validateAgentStatusBeacon({ type: "agent_status_beacon" }), null);

  // Emit all 5 valid Stage 2 states and verify exact AgentStatusIndicator mapping
  const cases: ReadonlyArray<{
    readonly state: AgentStatusBeacon["state"];
    readonly expected: {
      readonly tone: string;
      readonly shape: string;
      readonly pulse: boolean;
      readonly attention: boolean;
      readonly inlineLabel: string | null;
    };
  }> = [
    { state: "working", expected: { tone: "working", shape: "dot", pulse: true, attention: false, inlineLabel: "Working" } },
    { state: "waiting", expected: { tone: "needs-you", shape: "diamond", pulse: false, attention: false, inlineLabel: "Waiting" } },
    { state: "error", expected: { tone: "needs-you", shape: "diamond", pulse: false, attention: true, inlineLabel: "Error" } },
    { state: "ready", expected: { tone: "ready", shape: "dot", pulse: false, attention: false, inlineLabel: null } },
    { state: "offline", expected: { tone: "offline", shape: "ring", pulse: false, attention: false, inlineLabel: null } },
  ];

  let offsetMs = 1_000;
  for (const c of cases) {
    currentNow = NOW + offsetMs;
    wsRef!.emitMessage({
      type: "agent_status_beacon",
      workspace_id: WS_ID,
      principal_id: PRINCIPAL_ID,
      binding_epoch: 1,
      state: c.state,
      updated_at: new Date(currentNow).toISOString(),
    });
    const beacon = statusStore.getBeacon(WS_ID, PRINCIPAL_ID, currentNow);
    assert.ok(beacon);
    assert.equal(beacon.state, c.state);

    const indicator = agentStatusIndicator(OVERVIEW, PRINCIPAL_ID, currentNow, {}, undefined, beacon);
    assert.ok(indicator);
    assert.equal(indicator.tone, c.expected.tone);
    assert.equal(indicator.shape, c.expected.shape);
    assert.equal(indicator.pulse, c.expected.pulse);
    assert.equal(indicator.attention, c.expected.attention);
    assert.equal(indicator.inlineLabel, c.expected.inlineLabel);
    offsetMs += 1_000;
  }

  // Removed seat MUST remain "Removed" even with a fresh "working" beacon!
  const removedBeacon: AgentStatusBeacon = {
    type: "agent_status_beacon",
    workspace_id: WS_ID,
    principal_id: REMOVED_PRINCIPAL,
    binding_epoch: 1,
    state: "working",
    updated_at: new Date(currentNow).toISOString(),
  };
  const removedIndicator = agentStatusIndicator(OVERVIEW, REMOVED_PRINCIPAL, currentNow, {}, undefined, removedBeacon);
  assert.equal(removedIndicator?.kind, "removed");
  assert.equal(removedIndicator?.inlineLabel, "Removed");

  // Extra-key tampered beacon passed directly to agentStatusIndicator falls back cleanly to Stage 1
  const tamperedBeacon = {
    type: "agent_status_beacon",
    workspace_id: WS_ID,
    principal_id: PRINCIPAL_ID,
    binding_epoch: 1,
    state: "error",
    updated_at: new Date(currentNow).toISOString(),
    extra: "evil",
  } as unknown as AgentStatusBeacon;
  const fallbackFromTampered = agentStatusIndicator(OVERVIEW, PRINCIPAL_ID, currentNow, {}, undefined, tamperedBeacon);
  assert.equal(fallbackFromTampered?.kind, "listening");
  assert.equal(fallbackFromTampered?.inlineLabel, null);

  // Stale beacon (> 60s) returns null from WorkspaceStatusBeaconStore and falls back to Stage 1 home_overview!
  const freshWorkingBeacon: AgentStatusBeacon = {
    type: "agent_status_beacon",
    workspace_id: WS_ID,
    principal_id: PRINCIPAL_ID,
    binding_epoch: 2,
    state: "working",
    updated_at: new Date(currentNow).toISOString(),
  };
  statusStore.ingestBeacon(freshWorkingBeacon, currentNow);
  assert.equal(statusStore.getBeacon(WS_ID, PRINCIPAL_ID, currentNow + WORKSPACE_BEACON_TTL_MS)?.state, "working");
  assert.equal(statusStore.getBeacon(WS_ID, PRINCIPAL_ID, currentNow + WORKSPACE_BEACON_TTL_MS + 1), null);

  const staleTime = currentNow + WORKSPACE_BEACON_TTL_MS + 1;
  const freshOverviewLater = { ...OVERVIEW, receivedAtMs: staleTime };
  const afterStale = agentStatusIndicator(freshOverviewLater, PRINCIPAL_ID, staleTime, {}, undefined, freshWorkingBeacon);
  // Stage 1 overview has Builder as idle/listening (not working!)
  assert.equal(afterStale?.kind, "listening");
  assert.equal(afterStale?.pulse, false);
  assert.equal(afterStale?.inlineLabel, null);

  // If Stage 1 overview is also null and beacon is stale > 60s -> returns null (never fabricates status)
  assert.equal(agentStatusIndicator(null, PRINCIPAL_ID, staleTime, {}, undefined, freshWorkingBeacon), null);

  statusStore.dispose();
});

/* ---------------- 8. Relay Override Origin Pinning Regression ---------------- */

test("RelaySessionClient rejects off-origin relayUrl overrides before minting or sending any Viewer Ticket", async () => {
  const { pinned } = createMutablePinnedContext({ userId: USER_OWNER, workspaceId: WS_ID });
  const offOriginCases = [
    {
      label: "arbitrary external wss:// host",
      apiUrl: "https://api.commonswarm.com",
      relayUrl: "wss://attacker.example/relay/v1",
      allowLoopback: false,
    },
    {
      label: "lookalike subdomain suffix",
      apiUrl: "https://api.commonswarm.com",
      relayUrl: "wss://api.commonswarm.com.attacker.example/relay/v1",
      allowLoopback: false,
    },
    {
      label: "non-matching port on API host",
      apiUrl: "https://api.commonswarm.com",
      relayUrl: "wss://api.commonswarm.com:8443/relay/v1",
      allowLoopback: false,
    },
    {
      label: "loopback relay paired with production apiUrl even with test flag",
      apiUrl: "https://api.commonswarm.com",
      relayUrl: "ws://127.0.0.1:9443/relay/v1",
      allowLoopback: true,
    },
    {
      label: "cross-host loopback mismatch (localhost vs 127.0.0.1)",
      apiUrl: "http://127.0.0.1:54321",
      relayUrl: "ws://localhost:9443/relay/v1",
      allowLoopback: true,
    },
    {
      label: "cross-deployment relay for production apiUrl",
      apiUrl: "https://api.commonswarm.com",
      relayUrl: "wss://other-deployment.example.com/relay/v1",
      allowLoopback: false,
    },
  ];

  const host = generateHostDeviceIdentity({ deviceId: DEVICE_ID, deviceGeneration: 1 });
  const binding: AgentThreadBindingDescriptor = {
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    principalId: PRINCIPAL_ID,
    primaryWorkspaceId: WS_ID,
    ownerUserId: USER_OWNER,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    inboundPolicy: "owner_only",
  };
  const device: HostDeviceDescriptor = {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    label: "Mac mini",
    identityPubEd25519: host.identityPubEd25519,
    secretBoxPubX25519: host.secretBoxPubX25519,
    secretBoxPubSig: host.secretBoxPubSig,
  };

  for (const tc of offOriginCases) {
    let fetchCalls = 0;
    let openedSockets = 0;
    const sentFrames: string[] = [];

    const instrumentedFetch: typeof globalThis.fetch = async () => {
      fetchCalls += 1;
      throw new Error("fetch must never be called for an off-origin relayUrl");
    };
    const instrumentedWsFactory: RelayWebSocketFactory = (url: string) => {
      openedSockets += 1;
      return new FakeRelayWebSocket(url, (data) => {
        sentFrames.push(data);
      });
    };

    assert.throws(
      () => assertSafeRelayUrlForApiOrigin(tc.relayUrl, tc.apiUrl, tc.allowLoopback),
      (err: unknown) => err instanceof SessionClientError && err.code === "invalid_relay_url",
      `assertSafeRelayUrlForApiOrigin must reject ${tc.label}`,
    );

    assert.throws(
      () =>
        new RelaySessionClient({
          apiUrl: tc.apiUrl,
          anonKey: ANON_KEY,
          relayUrl: tc.relayUrl,
          allowInsecureLoopbackForTests: tc.allowLoopback,
          target: { lane: "owner", bindingId: BINDING_ID },
          pinned,
          getAccessToken: async () => "user-jwt",
          fetchFn: instrumentedFetch,
          webSocketFactory: instrumentedWsFactory,
        }),
      (err: unknown) => err instanceof SessionClientError && err.code === "invalid_relay_url",
      `RelaySessionClient must reject ${tc.label}`,
    );

    assert.throws(
      () =>
        new AgentThreadStore({
          apiUrl: tc.apiUrl,
          anonKey: ANON_KEY,
          relayUrl: tc.relayUrl,
          allowInsecureLoopbackForTests: tc.allowLoopback,
          binding,
          device,
          pinned,
          getAccessToken: async () => "user-jwt",
          fetchFn: instrumentedFetch,
          webSocketFactory: instrumentedWsFactory,
        }),
      (err: unknown) => err instanceof SessionClientError && err.code === "invalid_relay_url",
      `AgentThreadStore must reject ${tc.label}`,
    );

    assert.equal(fetchCalls, 0, `${tc.label}: must not fetch relay-auth ticket`);
    assert.equal(openedSockets, 0, `${tc.label}: must not open any WebSocket`);
    assert.equal(sentFrames.length, 0, `${tc.label}: must not send any Viewer Ticket frame`);
  }

  // Same-origin deployment override succeeds cleanly.
  const sameOriginClient = new RelaySessionClient({
    apiUrl: "https://api.commonswarm.com",
    anonKey: ANON_KEY,
    relayUrl: "wss://api.commonswarm.com/relay/v1",
    target: { lane: "owner", bindingId: BINDING_ID },
    pinned,
    getAccessToken: async () => "user-jwt",
  });
  assert.equal(sameOriginClient.relayUrl, "wss://api.commonswarm.com/relay/v1");
  sameOriginClient.dispose();

  // Loopback test override on the same loopback host with distinct port succeeds ONLY when opted in.
  const loopbackClient = new RelaySessionClient({
    apiUrl: "http://127.0.0.1:54321",
    anonKey: ANON_KEY,
    relayUrl: "ws://127.0.0.1:59999/relay/v1",
    allowInsecureLoopbackForTests: true,
    target: { lane: "owner", bindingId: BINDING_ID },
    pinned,
    getAccessToken: async () => "user-jwt",
  });
  assert.equal(loopbackClient.relayUrl, "ws://127.0.0.1:59999/relay/v1");
  loopbackClient.dispose();
});

/* ---------------- 9. P1-1: Live hello/hello_ack (hello_id) Correlation Across Replay Ring ---------------- */

test("P1-1: replayed ring ThreadSnapshot and stale/uncorrelated hello_ack hydrate history read-only without draining offlineQueue until matching hello_ack(hello_id) arrives", async () => {
  const { pinned } = createMutablePinnedContext({ userId: USER_OWNER, workspaceId: WS_ID });
  const keyPair = await generateOwnerControlKeyPair(KEY_ID);
  const controlKeyStore = new MemoryControlKeyStore();
  await controlKeyStore.putControlKey(
    { origin: API_URL, userId: USER_OWNER },
    { metadata: keyPair.metadata, privateKey: keyPair.privateKey, publicKey: keyPair.publicKey },
  );
  const hostId = generateHostDeviceIdentity({ deviceId: DEVICE_ID, deviceGeneration: 1 });
  const binding: AgentThreadBindingDescriptor = {
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    principalId: PRINCIPAL_ID,
    primaryWorkspaceId: WS_ID,
    ownerUserId: USER_OWNER,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    inboundPolicy: "owner_only",
  };
  const device: HostDeviceDescriptor = {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    ownerUserId: USER_OWNER,
    label: "Mac Studio",
    identityPubEd25519: hostId.identityPubEd25519,
    secretBoxPubX25519: hostId.secretBoxPubX25519,
    secretBoxPubSig: hostId.secretBoxPubSig,
    controlKeyEpoch: 1,
    lastSeenAt: new Date().toISOString(),
  };

  let activeWs: FakeRelayWebSocket | null = null;
  const sentHellos: Array<Record<string, unknown>> = [];
  const receivedCommands: SignedOwnerCommandEnvelope[] = [];

  const { fetchFn } = makeFakeFetchForTickets(() => ({
    status: 200,
    body: {
      ticket: "es256-owner-ticket",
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

  const store = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding,
    device,
    controlKeyStore,
    getAccessToken: async () => "owner-jwt",
    fetchFn,
    reauthIntervalMs: 0,
    autoReconnect: false,
    webSocketFactory: (url) => {
      activeWs = new FakeRelayWebSocket(url, (raw, ws) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          ws.emitMessage({ type: "auth_ok", protocol: RELAY_PROTOCOL, role: "viewer", lane: "owner" });
        } else if (msg.type === "hello") {
          sentHellos.push(msg);
        } else if (msg.type === "OwnerCommand") {
          const env = msg.payload as SignedOwnerCommandEnvelope;
          receivedCommands.push(env);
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

  // Queue an offline turn before attaching.
  const queued = await store.sendTurn("Only drain on live hello_ack");
  assert.equal(queued.queuedOffline, true);
  assert.equal(store.getSnapshot().offlineQueue.length, 1);

  await store.connect();
  assert.equal(sentHellos.length, 1);
  const currentHelloId = String(sentHellos[0]!.hello_id ?? "");
  assert.ok(currentHelloId.length >= 16, "outbound hello must carry fresh UUID hello_id");
  assert.equal(sentHellos[0]!.request_id, currentHelloId);
  assert.equal((sentHellos[0]!.payload as Record<string, unknown>).hello_id, currentHelloId);
  assert.equal(store.getPendingHelloId(), currentHelloId);

  // 1. Replayed ring ThreadSnapshot populates read-only history WITHOUT unlocking drain!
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
      engine_seq: 14,
      run_state: "ready",
      model_selection: { provider: "codex", model: "gpt-6.2", runtimeMode: "approval-required" },
      items: [{ itemId: "ring-msg-1", role: "agent", text: "Replayed history item", createdAt: "2026-12-02T10:00:00.000Z" }],
      tool_activities: [],
      diff_hunks: [],
      pending_approvals: [],
      pending_user_inputs: [],
      pending_secrets: [],
      queued_turns: [],
      subagents: [],
      linked_prs: [],
      has_more_on_host: false,
    },
  });
  await store.drainOfflineQueue();
  assert.equal(store.getSnapshot().items.length, 1, "replayed snapshot must populate read-only history");
  assert.equal(store.getSnapshot().items[0]!.text, "Replayed history item");
  assert.equal(store.getSnapshot().engineSeq, 14);
  assert.equal(store.getSnapshot().hostOnline, false, "replayed snapshot MUST NOT mark hostOnline");
  assert.equal(store.getSnapshot().mode, "offline_bound");
  assert.equal(receivedCommands.length, 0, "replayed snapshot MUST NOT drain offlineQueue");
  assert.equal(store.getSnapshot().offlineQueue.length, 1);

  // 2. Stale hello_ack with a different hello_id AND hello_ack missing hello_id MUST be ignored!
  activeWs!.emitMessage({
    type: "hello_ack",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    hello_id: "stale-hello-from-previous-session",
    request_id: "stale-hello-from-previous-session",
    payload: { binding_id: BINDING_ID, binding_epoch: 1, hello_id: "stale-hello-from-previous-session", broker_time_ms: Date.now() },
  });
  activeWs!.emitMessage({
    type: "hello_ack",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    payload: { binding_id: BINDING_ID, binding_epoch: 1, broker_time_ms: Date.now() },
  });
  await store.drainOfflineQueue();
  assert.equal(store.getSnapshot().hostOnline, false, "stale or missing hello_id hello_ack must be ignored");
  assert.equal(receivedCommands.length, 0);
  assert.equal(store.getPendingHelloId(), currentHelloId);

  // 3. Live hello_ack matching currentHelloId unlocks live_owner and drains offlineQueue ONCE!
  activeWs!.emitMessage({
    type: "hello_ack",
    lane: "owner",
    device_id: DEVICE_ID,
    device_generation: 1,
    binding_id: BINDING_ID,
    binding_epoch: 1,
    hello_id: currentHelloId,
    request_id: currentHelloId,
    payload: {
      binding_id: BINDING_ID,
      binding_epoch: 1,
      hello_id: currentHelloId,
      request_id: currentHelloId,
      broker_time_ms: Date.now(),
    },
  });
  await store.drainOfflineQueue();
  assert.equal(store.getPendingHelloId(), null);
  assert.equal(store.getSnapshot().hostOnline, true);
  assert.equal(store.getSnapshot().mode, "live_owner");
  assert.equal(store.getSnapshot().items[0]!.text, "Replayed history item");
  assert.equal(store.getSnapshot().offlineQueue.length, 0);
  assert.equal(receivedCommands.length, 1);
  assert.equal(receivedCommands[0]!.command_id, queued.commandId);

  store.dispose();
});

/* ---------------- 10. Runtime Portability Guard (Zero Node-Only Imports in session-client/src) ---------------- */

test("@commonswarm/session-client src contains zero Node-only imports or Buffer references", () => {
  const srcDir = new URL("../packages/session-client/src/", import.meta.url);
  const files = readdirSync(srcDir).filter((f) => f.endsWith(".ts"));
  assert.ok(files.length >= 6);
  for (const file of files) {
    const content = readFileSync(new URL(file, srcDir), "utf8");
    const codeOnly = content.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    assert.doesNotMatch(codeOnly, /from\s+["']node:/, `${file} must not import node:* modules`);
    assert.doesNotMatch(codeOnly, /\bBuffer\.(?:from|concat|byteLength|alloc)\b/, `${file} must not rely on Node Buffer`);
    assert.doesNotMatch(codeOnly, /\blocalStorage\b/, `${file} must never touch localStorage`);
  }
});
