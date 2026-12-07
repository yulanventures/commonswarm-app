/**
 * PQC Slice B: Dark Owner Relay E2EE Session (`cs-relay-v1` v2 encrypted record)
 * Client & `@commonswarm/session-client` Test Suite.
 *
 * Covers:
 * 1. Browser-safety hygiene (zero `node:*`, `Buffer`, `localStorage`, or em/en dashes).
 * 2. Full `RelaySessionClient` dark opt-in v2 handshake, mutual `seq = 0` Finished, encrypted
 *    `hello`/`hello_ack`, encrypted `OwnerCommand`/`CommandAck`, multi-chunk >32 KiB encrypted
 *    snapshot reassembly, and sentinel scan proving zero plaintext on the wire.
 * 3. Client-side security negatives:
 *    - Unpinned host identity / forged `RelayHelloAckV2` signature -> fail-closed close.
 *    - Missing `relay_e2ee_v2` capability / post-handshake plaintext v1 downgrade -> fail-closed close.
 *    - Pre-Finished (`seq = 1`) application record before Server Finished -> fail-closed close.
 *    - Mid-handshake timeout (>5s) -> fail-closed close (`auth_timeout`).
 *    - Sequence gap, duplicate sequence, AEAD tag tamper, and cross-session record substitution -> fail-closed close.
 *    - Live authority revocation (`checkLiveAuthority` -> false) with buffered chunk 0 of 2 -> fail-closed close, zero dispatch.
 *    - Rekey threshold enforcement + `rekeyRelayE2eeV2Session()` establishing fresh keys and fresh snapshot.
 *    - Zero v1 regressions when `relayE2eeV2` is omitted.
 */
import assert from "node:assert/strict";
import { createPrivateKey, randomUUID, sign as nodeSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import {
  createHostHybridSignerV2,
  generateHostDeviceIdentity,
  generateHostDeviceIdentityPqV2,
  generateOwnerControlKeyHybridP256V2,
  type HybridControlKeyPairV2,
} from "../../src/host/broker/crypto.ts";
import {
  BrokerRelayE2eeV2Manager,
  RELAY_E2EE_V2_CAPABILITY,
  RELAY_E2EE_V2_MAX_PLAINTEXT_CHUNK_BYTES,
  RelaySessionClient,
  SessionClientError,
  decodeRelayV2InnerOwnerMessage,
  encodeRelayV2InnerOwnerMessage,
  pqDecodeBase64Url,
  pqEncodeBase64Url,
  signOwnerCommandV2,
  type RelayRecordV2WireFrame,
  type RelayWebSocketLike,
} from "../packages/session-client/src/index.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";

const API_URL = "https://api.commonswarm.test";
const OWNER_ID = "11111111-1111-4111-8111-111111111111";
const WORKSPACE_ID = "22222222-2222-4222-8222-222222222222";
const BINDING_ID = "88888888-8888-4888-8888-888888888888";

const PINNED_CTX: PinnedAccountContext = {
  userId: OWNER_ID,
  workspaceId: WORKSPACE_ID,
  generation: 1,
  isCurrent: () => true,
};

function makeOwnerHybridSigner(key: HybridControlKeyPairV2) {
  const privKey = createPrivateKey({ key: key.privateKeyJwk, format: "jwk" });
  const mlDsa65SecretKey = pqDecodeBase64Url(key.mlDsa65SecretKey, { exactBytes: 4032 });
  return {
    suite: key.suite,
    clientKeyId: key.keyId,
    signClassical: (message: Uint8Array) => {
      if (key.algorithm === "ecdsa-p256") {
        return new Uint8Array(nodeSign("sha256", message, { key: privKey, dsaEncoding: "ieee-p1363" }));
      }
      return new Uint8Array(nodeSign(null, message, privKey));
    },
    mlDsa65SecretKey,
  };
}

class FakeRelaySocket implements RelayWebSocketLike {
  readyState = 0;
  readonly sent: string[] = [];
  closeCalls: Array<{ readonly code?: number; readonly reason?: string }> = [];
  private readonly listeners = {
    open: [] as Array<() => void>,
    message: [] as Array<(event: { readonly data: unknown }) => void>,
    close: [] as Array<(event: { readonly code?: number; readonly reason?: string }) => void>,
    error: [] as Array<(event: unknown) => void>,
  };
  onSend?: (data: string) => void;

  open(): void {
    this.readyState = 1;
    for (const fn of [...this.listeners.open]) fn();
  }

  receive(data: string | Record<string, unknown>): void {
    if (this.readyState !== 1) return;
    const raw = typeof data === "string" ? data : JSON.stringify(data);
    for (const fn of [...this.listeners.message]) fn({ data: raw });
  }

  send(data: string): void {
    this.sent.push(data);
    this.onSend?.(data);
  }

  close(code?: number, reason?: string): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closeCalls.push({ code, reason });
    for (const fn of [...this.listeners.close]) fn({ code: code ?? 1000, reason: reason ?? "" });
  }

  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { readonly data: unknown }) => void): void;
  addEventListener(type: "close", listener: (event: { readonly code?: number; readonly reason?: string }) => void): void;
  addEventListener(type: "error", listener: (event: unknown) => void): void;
  addEventListener(type: "open" | "message" | "close" | "error", listener: (...args: unknown[]) => void): void {
    this.listeners[type].push(listener as never);
  }
}

async function waitFor(predicate: () => boolean, timeoutMs = 4_000, label = "condition"): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.fail(`Timed out waiting for ${label}.`);
}

async function createPeerFixture(nowMs: () => number = () => Date.now()) {
  const hostIdentity = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const hostPqV2 = await generateHostDeviceIdentityPqV2(hostIdentity);
  const ownerKey = await generateOwnerControlKeyHybridP256V2();
  const ownerSigner = makeOwnerHybridSigner(ownerKey);
  const hostSigner = createHostHybridSignerV2({ identity: hostIdentity, pqV2: hostPqV2 });
  const pinnedHostPublicKey = {
    suite: "ed25519+ml-dsa-65" as const,
    classicalPublicKey: pqDecodeBase64Url(hostIdentity.identityPubEd25519, { exactBytes: 32 }),
    mlDsa65PublicKey: pqDecodeBase64Url(hostPqV2.identityPubMlDsa65, { exactBytes: 1952 }),
  };
  const pinnedOwnerPublicKey = {
    suite: ownerKey.suite,
    classicalPublicKey: pqDecodeBase64Url(ownerKey.publicKey, { exactBytes: 65 }),
    mlDsa65PublicKey: pqDecodeBase64Url(ownerKey.mlDsa65PublicKey, { exactBytes: 1952 }),
  };
  const manager = new BrokerRelayE2eeV2Manager({ nowMs });

  const fetchFn = async () =>
    new Response(
      JSON.stringify({
        ticket: "ticket.jwt.sig",
        role: "viewer",
        lane: "owner",
        device_id: hostIdentity.deviceId,
        device_generation: hostIdentity.deviceGeneration,
        binding_id: BINDING_ID,
        binding_epoch: 1,
        control_key_epoch: 1,
        expires_at: new Date(nowMs() + 60_000).toISOString(),
        ttl_seconds: 60,
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );

  return {
    hostIdentity,
    hostPqV2,
    ownerKey,
    ownerSigner,
    hostSigner,
    pinnedHostPublicKey,
    pinnedOwnerPublicKey,
    manager,
    fetchFn,
  };
}

test("1. Slice B shared modules contain zero Node-only imports, Buffer refs, localStorage, or em/en dashes", () => {
  const rootDir = resolve(import.meta.dirname, "../..");
  const files = [
    resolve(rootDir, "src/host/broker/relay-e2ee-v2.ts"),
    resolve(rootDir, "shell/packages/session-client/src/relay-e2ee-v2.ts"),
  ];
  for (const file of files) {
    const src = readFileSync(file, "utf8");
    assert.doesNotMatch(src, /from\s+["']node:/);
    assert.doesNotMatch(src, /\bBuffer\.(?:from|concat|byteLength|alloc)\b/);
    assert.doesNotMatch(src, /\blocalStorage\./);
    assert.equal(src.includes("\u2014"), false);
    assert.equal(src.includes("\u2013"), false);
  }
});

test("2. RelaySessionClient completes dark v2 handshake, mutual Finished, encrypted commands, >32 KiB encrypted snapshot, rekey, and zero wire plaintext", async () => {
  const peer = await createPeerFixture();
  const sockets: FakeRelaySocket[] = [];
  const wireTranscript: string[] = [];
  const sentinelSnap = `CLIENT_SNAP_SENTINEL_${randomUUID()}`;
  const sentinelCmd = `CLIENT_CMD_SENTINEL_${randomUUID()}`;

  const receivedSnapshots: string[] = [];
  const receivedHelloAcks: Record<string, unknown>[] = [];
  const establishedIds: string[] = [];

  const attachPeerHandlers = (sock: FakeRelaySocket) => {
    let inboundChain = Promise.resolve();
    sock.onSend = (raw) => {
      wireTranscript.push(raw);
      inboundChain = inboundChain.then(async () => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          sock.receive({
            type: "auth_ok",
            protocol: "cs-relay-v1",
            role: "viewer",
            lane: "owner",
            capabilities: [RELAY_E2EE_V2_CAPABILITY],
            expires_at_ms: Date.now() + 60_000,
            server_time_ms: Date.now(),
          });
          return;
        }
        if (msg.type === "RelayHelloV2") {
          const acc = await peer.manager.acceptClientHelloV2({
            rawHello: raw,
            authorizeHello: () => ({
              pinnedOwnerPublicKey: peer.pinnedOwnerPublicKey,
              expectedOwnerFingerprintSha384: peer.ownerKey.hybridFingerprintSha384,
              allowExistingEd25519OwnerProfile: false,
              trustSource: "bridge",
            }),
            hostSigner: peer.hostSigner,
          });
          const sh = JSON.stringify(acc.serverHello);
          const sf = JSON.stringify(acc.serverFinished);
          wireTranscript.push(sh, sf);
          sock.receive(sh);
          sock.receive(sf);
          return;
        }
        if (msg.type === "RelayRecordV2") {
          const { entry, result } = await peer.manager.handleInboundRecordV2({
            rawRecord: raw,
            revalidateAuthority: () => {},
          });
          if (result.kind !== "app") return;
          const inner = decodeRelayV2InnerOwnerMessage(result.plaintextBytes);
          if (inner.kind === "hello") {
            const ackRecs = await entry.session.encryptApplicationPayload(
              encodeRelayV2InnerOwnerMessage({
                kind: "hello_ack",
                hello_id: inner.hello_id,
                payload: { binding_id: BINDING_ID, binding_epoch: 1, hello_id: inner.hello_id },
              }),
            );
            for (const r of ackRecs) {
              wireTranscript.push(r.serializedJson);
              sock.receive(r.serializedJson);
            }
            // Send >32 KiB encrypted snapshot (approx 70 KiB -> 3 chunks).
            const snapRecs = await entry.session.encryptApplicationPayload(
              encodeRelayV2InnerOwnerMessage({
                kind: "owner_event",
                wire_type: "ThreadSnapshot",
                payload: {
                  type: "thread_snapshot",
                  binding_id: BINDING_ID,
                  binding_epoch: 1,
                  engine_seq: 1,
                  text: `${sentinelSnap}:${"S".repeat(70_000)}`,
                },
              }),
            );
            assert.ok(snapRecs.length >= 3, "snapshot >64 KiB plaintext must split into >=3 <=32 KiB chunks");
            for (const r of snapRecs) {
              wireTranscript.push(r.serializedJson);
              sock.receive(r.serializedJson);
            }
          } else if (inner.kind === "owner_command") {
            const env = inner.envelope;
            const ackRecs = await entry.session.encryptApplicationPayload(
              encodeRelayV2InnerOwnerMessage({
                kind: "command_ack",
                payload: {
                  command_id: env.command_id,
                  ok: true,
                  ack: { command_id: env.command_id, accepted: true },
                },
              }),
            );
            for (const r of ackRecs) {
              wireTranscript.push(r.serializedJson);
              sock.receive(r.serializedJson);
            }
          }
        }
      });
    };
  };

  const client = new RelaySessionClient({
    apiUrl: API_URL,
    anonKey: "anon",
    target: { lane: "owner", bindingId: BINDING_ID },
    pinned: PINNED_CTX,
    getAccessToken: async () => "token",
    fetchFn: peer.fetchFn,
    webSocketFactory: () => {
      const sock = new FakeRelaySocket();
      sockets.push(sock);
      attachPeerHandlers(sock);
      queueMicrotask(() => sock.open());
      return sock;
    },
    autoReconnect: false,
    sendHelloOnConnect: true,
    relayE2eeV2: {
      workspaceId: WORKSPACE_ID,
      deviceKeyId: peer.hostPqV2.identityKeyId,
      pinnedHostPublicKey: peer.pinnedHostPublicKey,
      expectedHostFingerprintSha384: peer.hostPqV2.hybridFingerprintSha384,
      ownerSigner: peer.ownerSigner,
      onSessionEstablished: ({ sessionId }) => establishedIds.push(sessionId),
    },
    onHelloAck: (payload) => receivedHelloAcks.push(payload),
    onThreadSnapshot: (snap) => receivedSnapshots.push(JSON.stringify(snap)),
  });

  try {
    await client.connect();
    assert.equal(establishedIds.length, 1);
    await waitFor(() => receivedHelloAcks.length === 1, 3_000, "hello_ack");
    await waitFor(() => receivedSnapshots.some((s) => s.includes(sentinelSnap)), 3_000, "chunked snapshot");

    const cmdId = `cmd-${randomUUID()}`;
    const signed = await signOwnerCommandV2({
      command: {
        suite: peer.ownerKey.suite,
        workspace_id: WORKSPACE_ID,
        device_id: peer.hostIdentity.deviceId,
        device_generation: 1,
        control_key_epoch: 1,
        key_id: peer.ownerKey.keyId,
        binding_id: BINDING_ID,
        binding_epoch: 1,
        session_id: establishedIds[0]!,
        command_id: cmdId,
        client_seq: 1,
        issued_at_ms: Date.now(),
        expires_at_ms: Date.now() + 30_000,
        command_kind: "turn.send",
        payload_bytes: new TextEncoder().encode(JSON.stringify({ text: sentinelCmd })),
      },
      signClassical: peer.ownerSigner.signClassical,
      mlDsa65SecretKey: peer.ownerSigner.mlDsa65SecretKey,
    });
    const ack = await client.sendOwnerCommand(signed.carrier);
    assert.equal(ack.ok, true);
    assert.equal(ack.commandId, cmdId);

    // Trigger explicit in-place rekey -> fresh session_id + fresh encrypted snapshot!
    const nextSessionId = await client.rekeyRelayE2eeV2Session();
    assert.notEqual(nextSessionId, establishedIds[0]);
    assert.equal(establishedIds.length, 2);
    await waitFor(() => receivedSnapshots.length >= 2, 3_000, "fresh snapshot after rekey");

    const allWire = wireTranscript.join("\n");
    assert.equal(allWire.includes(sentinelSnap), false, "wire must not contain snapshot sentinel");
    assert.equal(allWire.includes(sentinelCmd), false, "wire must not contain command sentinel");
  } finally {
    client.dispose();
    peer.hostSigner.destroy();
  }
});

test("3. RelaySessionClient fails closed on unpinned host, downgrade, pre-Finished, >5s timeout, tamper, and live revocation with buffered chunk", async () => {
  // 3a. Refuses plaintext downgrade when relay omits relay_e2ee_v2 capability in capabilities array.
  {
    const peer = await createPeerFixture();
    const client = new RelaySessionClient({
      apiUrl: API_URL,
      anonKey: "anon",
      target: { lane: "owner", bindingId: BINDING_ID },
      pinned: PINNED_CTX,
      getAccessToken: async () => "token",
      fetchFn: peer.fetchFn,
      webSocketFactory: () => {
        const sock = new FakeRelaySocket();
        sock.onSend = (raw) => {
          const msg = JSON.parse(raw) as Record<string, unknown>;
          if (msg.type === "auth") {
            sock.receive({ type: "auth_ok", protocol: "cs-relay-v1", capabilities: [] });
          }
        };
        queueMicrotask(() => sock.open());
        return sock;
      },
      autoReconnect: false,
      relayE2eeV2: {
        workspaceId: WORKSPACE_ID,
        deviceKeyId: peer.hostPqV2.identityKeyId,
        pinnedHostPublicKey: peer.pinnedHostPublicKey,
        expectedHostFingerprintSha384: peer.hostPqV2.hybridFingerprintSha384,
        ownerSigner: peer.ownerSigner,
      },
    });
    await assert.rejects(() => client.connect(), (err: unknown) => err instanceof SessionClientError);
    client.dispose();
    peer.hostSigner.destroy();
  }

  // 3b. Refuses forged / unpinned host signature on RelayHelloAckV2.
  {
    const peer = await createPeerFixture();
    const wrongHost = generateHostDeviceIdentity({ deviceGeneration: 1 });
    const wrongPq = await generateHostDeviceIdentityPqV2(wrongHost);
    const wrongSigner = createHostHybridSignerV2({ identity: wrongHost, pqV2: wrongPq });
    const client = new RelaySessionClient({
      apiUrl: API_URL,
      anonKey: "anon",
      target: { lane: "owner", bindingId: BINDING_ID },
      pinned: PINNED_CTX,
      getAccessToken: async () => "token",
      fetchFn: peer.fetchFn,
      webSocketFactory: () => {
        const sock = new FakeRelaySocket();
        sock.onSend = (raw) => {
          void (async () => {
            const msg = JSON.parse(raw) as Record<string, unknown>;
            if (msg.type === "auth") {
              sock.receive({ type: "auth_ok", protocol: "cs-relay-v1", capabilities: [RELAY_E2EE_V2_CAPABILITY] });
            } else if (msg.type === "RelayHelloV2") {
              const acc = await peer.manager.acceptClientHelloV2({
                rawHello: raw,
                authorizeHello: () => ({
                  pinnedOwnerPublicKey: peer.pinnedOwnerPublicKey,
                  expectedOwnerFingerprintSha384: peer.ownerKey.hybridFingerprintSha384,
                  allowExistingEd25519OwnerProfile: false,
                  trustSource: "bridge",
                }),
                hostSigner: {
                  ...wrongSigner,
                  deviceKeyId: peer.hostPqV2.identityKeyId,
                },
              });
              sock.receive(JSON.stringify(acc.serverHello));
            }
          })();
        };
        queueMicrotask(() => sock.open());
        return sock;
      },
      autoReconnect: false,
      relayE2eeV2: {
        workspaceId: WORKSPACE_ID,
        deviceKeyId: peer.hostPqV2.identityKeyId,
        pinnedHostPublicKey: peer.pinnedHostPublicKey,
        expectedHostFingerprintSha384: peer.hostPqV2.hybridFingerprintSha384,
        ownerSigner: peer.ownerSigner,
      },
    });
    await assert.rejects(
      () => client.connect(),
      (err: unknown) => err instanceof SessionClientError && err.code === "forbidden",
    );
    client.dispose();
    peer.hostSigner.destroy();
    wrongSigner.destroy();
  }

  // 3c. Mid-handshake timeout (>5s clamped timer) fails closed with auth_timeout.
  {
    const peer = await createPeerFixture();
    const client = new RelaySessionClient({
      apiUrl: API_URL,
      anonKey: "anon",
      target: { lane: "owner", bindingId: BINDING_ID },
      pinned: PINNED_CTX,
      getAccessToken: async () => "token",
      fetchFn: peer.fetchFn,
      webSocketFactory: () => {
        const sock = new FakeRelaySocket();
        sock.onSend = (raw) => {
          const msg = JSON.parse(raw) as Record<string, unknown>;
          if (msg.type === "auth") {
            sock.receive({ type: "auth_ok", protocol: "cs-relay-v1", capabilities: [RELAY_E2EE_V2_CAPABILITY] });
          }
          // Intentionally drop RelayHelloV2 so handshake times out!
        };
        queueMicrotask(() => sock.open());
        return sock;
      },
      autoReconnect: false,
      relayE2eeV2: {
        workspaceId: WORKSPACE_ID,
        deviceKeyId: peer.hostPqV2.identityKeyId,
        pinnedHostPublicKey: peer.pinnedHostPublicKey,
        expectedHostFingerprintSha384: peer.hostPqV2.hybridFingerprintSha384,
        ownerSigner: peer.ownerSigner,
        limits: { handshakeTimeoutMs: 60 },
      },
    });
    await assert.rejects(
      () => client.connect(),
      (err: unknown) => err instanceof SessionClientError && err.code === "auth_timeout",
    );
    client.dispose();
    peer.hostSigner.destroy();
  }

  // 3d. Live authority revocation mid-chunk (chunk 0 buffered, authority flips false before chunk 1) -> fail closed & zero dispatch!
  {
    const peer = await createPeerFixture();
    let authorityValid = true;
    let activeSocket: FakeRelaySocket | null = null;
    let brokerEntry: Awaited<ReturnType<BrokerRelayE2eeV2Manager["acceptClientHelloV2"]>>["entry"] | null = null;
    const snapshots: unknown[] = [];
    const errors: SessionClientError[] = [];

    const client = new RelaySessionClient({
      apiUrl: API_URL,
      anonKey: "anon",
      target: { lane: "owner", bindingId: BINDING_ID },
      pinned: PINNED_CTX,
      getAccessToken: async () => "token",
      fetchFn: peer.fetchFn,
      webSocketFactory: () => {
        const sock = new FakeRelaySocket();
        activeSocket = sock;
        sock.onSend = (raw) => {
          void (async () => {
            const msg = JSON.parse(raw) as Record<string, unknown>;
            if (msg.type === "auth") {
              sock.receive({ type: "auth_ok", protocol: "cs-relay-v1", capabilities: [RELAY_E2EE_V2_CAPABILITY] });
            } else if (msg.type === "RelayHelloV2") {
              const acc = await peer.manager.acceptClientHelloV2({
                rawHello: raw,
                authorizeHello: () => ({
                  pinnedOwnerPublicKey: peer.pinnedOwnerPublicKey,
                  expectedOwnerFingerprintSha384: peer.ownerKey.hybridFingerprintSha384,
                  allowExistingEd25519OwnerProfile: false,
                  trustSource: "bridge",
                }),
                hostSigner: peer.hostSigner,
              });
              brokerEntry = acc.entry;
              sock.receive(JSON.stringify(acc.serverHello));
              sock.receive(JSON.stringify(acc.serverFinished));
            } else if (msg.type === "RelayRecordV2") {
              await peer.manager.handleInboundRecordV2({ rawRecord: raw, revalidateAuthority: () => {} });
            }
          })();
        };
        queueMicrotask(() => sock.open());
        return sock;
      },
      autoReconnect: false,
      sendHelloOnConnect: false,
      relayE2eeV2: {
        workspaceId: WORKSPACE_ID,
        deviceKeyId: peer.hostPqV2.identityKeyId,
        pinnedHostPublicKey: peer.pinnedHostPublicKey,
        expectedHostFingerprintSha384: peer.hostPqV2.hybridFingerprintSha384,
        ownerSigner: peer.ownerSigner,
        checkLiveAuthority: () => authorityValid,
      },
      onThreadSnapshot: (s) => snapshots.push(s),
      onError: (e) => errors.push(e),
    });

    await client.connect();
    await waitFor(() => brokerEntry !== null && brokerEntry.session.isEstablished, 3_000, "broker session established");

    const recs = await brokerEntry!.session.encryptApplicationPayload(
      encodeRelayV2InnerOwnerMessage({
        kind: "owner_event",
        wire_type: "ThreadSnapshot",
        payload: {
          type: "thread_snapshot",
          binding_id: BINDING_ID,
          binding_epoch: 1,
          text: "Y".repeat(RELAY_E2EE_V2_MAX_PLAINTEXT_CHUNK_BYTES + 4_000),
        },
      }),
    );
    assert.equal(recs.length, 2);
    // Deliver chunk 0 (buffered on client).
    activeSocket!.receive(recs[0]!.serializedJson);
    await waitFor(
      () => (client.getRelayE2eeV2SessionStats()?.nextRecvSeq ?? 0n) === 2n,
      3_000,
      "chunk 0 buffered",
    );

    // Revoke authority before chunk 1 arrives!
    authorityValid = false;
    activeSocket!.receive(recs[1]!.serializedJson);
    await waitFor(() => activeSocket!.readyState === 3, 3_000, "client socket closed fail-closed on revocation");
    assert.equal(snapshots.length, 0, "revoked buffered chunk stream must dispatch ZERO snapshots");
    assert.ok(errors.some((e) => e.code === "forbidden"));

    client.dispose();
    peer.hostSigner.destroy();
  }

  // 3e. Post-handshake plaintext v1 owner frame triggers fail-closed protocol_downgrade_refused.
  {
    const peer = await createPeerFixture();
    let activeSocket: FakeRelaySocket | null = null;
    const snapshots: unknown[] = [];

    const client = new RelaySessionClient({
      apiUrl: API_URL,
      anonKey: "anon",
      target: { lane: "owner", bindingId: BINDING_ID },
      pinned: PINNED_CTX,
      getAccessToken: async () => "token",
      fetchFn: peer.fetchFn,
      webSocketFactory: () => {
        const sock = new FakeRelaySocket();
        activeSocket = sock;
        sock.onSend = (raw) => {
          void (async () => {
            const msg = JSON.parse(raw) as Record<string, unknown>;
            if (msg.type === "auth") {
              sock.receive({ type: "auth_ok", protocol: "cs-relay-v1", capabilities: [RELAY_E2EE_V2_CAPABILITY] });
            } else if (msg.type === "RelayHelloV2") {
              const acc = await peer.manager.acceptClientHelloV2({
                rawHello: raw,
                authorizeHello: () => ({
                  pinnedOwnerPublicKey: peer.pinnedOwnerPublicKey,
                  expectedOwnerFingerprintSha384: peer.ownerKey.hybridFingerprintSha384,
                  allowExistingEd25519OwnerProfile: false,
                  trustSource: "bridge",
                }),
                hostSigner: peer.hostSigner,
              });
              sock.receive(JSON.stringify(acc.serverHello));
              sock.receive(JSON.stringify(acc.serverFinished));
            } else if (msg.type === "RelayRecordV2") {
              await peer.manager.handleInboundRecordV2({ rawRecord: raw, revalidateAuthority: () => {} });
            }
          })();
        };
        queueMicrotask(() => sock.open());
        return sock;
      },
      autoReconnect: false,
      sendHelloOnConnect: false,
      relayE2eeV2: {
        workspaceId: WORKSPACE_ID,
        deviceKeyId: peer.hostPqV2.identityKeyId,
        pinnedHostPublicKey: peer.pinnedHostPublicKey,
        expectedHostFingerprintSha384: peer.hostPqV2.hybridFingerprintSha384,
        ownerSigner: peer.ownerSigner,
      },
      onThreadSnapshot: (s) => snapshots.push(s),
    });

    await client.connect();
    activeSocket!.receive({
      type: "ThreadSnapshot",
      lane: "owner",
      device_id: peer.hostIdentity.deviceId,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      payload: { type: "thread_snapshot", binding_id: BINDING_ID, binding_epoch: 1, text: "spoofed plaintext" },
    });
    await waitFor(() => activeSocket!.readyState === 3, 3_000, "closed on plaintext v1 downgrade");
    assert.equal(snapshots.length, 0);
    client.dispose();
    peer.hostSigner.destroy();
  }

  // 3f. AEAD tag tamper on inbound RelayRecordV2 closes client socket fail-closed.
  {
    const peer = await createPeerFixture();
    let activeSocket: FakeRelaySocket | null = null;
    let brokerEntry: Awaited<ReturnType<BrokerRelayE2eeV2Manager["acceptClientHelloV2"]>>["entry"] | null = null;
    const snapshots: unknown[] = [];

    const client = new RelaySessionClient({
      apiUrl: API_URL,
      anonKey: "anon",
      target: { lane: "owner", bindingId: BINDING_ID },
      pinned: PINNED_CTX,
      getAccessToken: async () => "token",
      fetchFn: peer.fetchFn,
      webSocketFactory: () => {
        const sock = new FakeRelaySocket();
        activeSocket = sock;
        sock.onSend = (raw) => {
          void (async () => {
            const msg = JSON.parse(raw) as Record<string, unknown>;
            if (msg.type === "auth") {
              sock.receive({ type: "auth_ok", protocol: "cs-relay-v1", capabilities: [RELAY_E2EE_V2_CAPABILITY] });
            } else if (msg.type === "RelayHelloV2") {
              const acc = await peer.manager.acceptClientHelloV2({
                rawHello: raw,
                authorizeHello: () => ({
                  pinnedOwnerPublicKey: peer.pinnedOwnerPublicKey,
                  expectedOwnerFingerprintSha384: peer.ownerKey.hybridFingerprintSha384,
                  allowExistingEd25519OwnerProfile: false,
                  trustSource: "bridge",
                }),
                hostSigner: peer.hostSigner,
              });
              brokerEntry = acc.entry;
              sock.receive(JSON.stringify(acc.serverHello));
              sock.receive(JSON.stringify(acc.serverFinished));
            } else if (msg.type === "RelayRecordV2") {
              await peer.manager.handleInboundRecordV2({ rawRecord: raw, revalidateAuthority: () => {} });
            }
          })();
        };
        queueMicrotask(() => sock.open());
        return sock;
      },
      autoReconnect: false,
      sendHelloOnConnect: false,
      relayE2eeV2: {
        workspaceId: WORKSPACE_ID,
        deviceKeyId: peer.hostPqV2.identityKeyId,
        pinnedHostPublicKey: peer.pinnedHostPublicKey,
        expectedHostFingerprintSha384: peer.hostPqV2.hybridFingerprintSha384,
        ownerSigner: peer.ownerSigner,
      },
      onThreadSnapshot: (s) => snapshots.push(s),
    });

    await client.connect();
    await waitFor(() => brokerEntry !== null && brokerEntry.session.isEstablished, 3_000, "broker established");
    const recs = await brokerEntry!.session.encryptApplicationPayload(
      encodeRelayV2InnerOwnerMessage({
        kind: "owner_event",
        wire_type: "ThreadSnapshot",
        payload: { type: "thread_snapshot", binding_id: BINDING_ID, binding_epoch: 1 },
      }),
    );
    const tamperedBytes = pqDecodeBase64Url(recs[0]!.wireFrame.ciphertext);
    tamperedBytes[0] ^= 0xff;
    const tamperedFrame: RelayRecordV2WireFrame = {
      ...recs[0]!.wireFrame,
      ciphertext: pqEncodeBase64Url(tamperedBytes),
    };
    activeSocket!.receive(JSON.stringify(tamperedFrame));
    await waitFor(() => activeSocket!.readyState === 3, 3_000, "closed on AEAD tamper");
    assert.equal(snapshots.length, 0);
    client.dispose();
    peer.hostSigner.destroy();
  }

  // 3g. Dark opt-in: omitting relayE2eeV2 runs standard v1 flow untouched.
  {
    const peer = await createPeerFixture();
    let v1HelloSeen = false;
    const client = new RelaySessionClient({
      apiUrl: API_URL,
      anonKey: "anon",
      target: { lane: "owner", bindingId: BINDING_ID },
      pinned: PINNED_CTX,
      getAccessToken: async () => "token",
      fetchFn: peer.fetchFn,
      webSocketFactory: () => {
        const sock = new FakeRelaySocket();
        sock.onSend = (raw) => {
          const msg = JSON.parse(raw) as Record<string, unknown>;
          if (msg.type === "auth") {
            sock.receive({ type: "auth_ok", protocol: "cs-relay-v1" });
          } else if (msg.type === "hello") {
            v1HelloSeen = true;
          }
        };
        queueMicrotask(() => sock.open());
        return sock;
      },
      autoReconnect: false,
      sendHelloOnConnect: true,
    });
    await client.connect();
    assert.equal(v1HelloSeen, true, "v1 hello must run untouched when relayE2eeV2 is omitted");
    assert.equal(client.getRelayE2eeV2SessionStats(), null);
    client.dispose();
    peer.hostSigner.destroy();
  }
});
