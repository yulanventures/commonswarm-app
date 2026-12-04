/**
 * Native Migration PR-N1 Verification Suite:
 * Client-side OwnerControlKey enrollment/rotation/revocation, cloud key directory byte-derived
 * SAS verification, two-way SAS host Ed25519 attestation & pinning, OwnerSessionRegistry live
 * reactivity, MobileHost Secure Enclave pairing, and Web/Mobile UI wiring + hygiene.
 */
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as nodeCryptoSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";
import {
  generateHostDeviceIdentity,
  unsealSecretBox,
  verifyOwnerCommandSignature,
} from "../../src/host/broker/crypto.ts";
import type {
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  GoTrueAuthPort,
  PinnedAccountContext,
  ShellSessionTokens,
  SubscriptionHandle,
} from "../packages/contracts/src/index.ts";
import {
  MemoryControlKeyStore,
  SessionClientError,
  computeKeyFingerprints,
  createWebCryptoOwnerControlKeySigner,
  decodeBase64Url,
  encodeBase64Url,
  fetchOwnerControlKeysResult,
  formatHardenedHostPairCommand,
  formatHostPairCommand,
  normalizeSasFingerprint,
  pinHostDeviceIdentity,
  registerClientControlKey,
  resolveControlKeyScope,
  revokeClientControlKey,
  sasFingerprintsEqual,
  sealSecretBoxForHost,
  signOwnerCommandEnvelope,
  unpinHostDeviceIdentity,
  type HostDeviceDescriptor,
} from "../packages/session-client/src/index.ts";
import { OwnerSessionRegistry } from "../apps/web/src/agent-dm/owner-session-registry.ts";
import {
  MobileHost,
  createExpoSecureStorePort,
  createNativeControlKeyHandleProvider,
  getNativeKeyHandleRef,
  type CommonSwarmControlKeyNativeModule,
  type ExpoSecureStoreModuleLike,
} from "../apps/mobile/src/index.ts";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const API_URL = "https://api.commonswarm.example";
const ANON_KEY = `${Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url")}.${Buffer.from(
  JSON.stringify({ role: "anon", ref: "commonswarm" }),
).toString("base64url")}.sig`;
const OWNER_ID = "10000000-0000-4000-8000-000000000010";
const OTHER_USER_ID = "10000000-0000-4000-8000-000000000099";
const WS_ID = "20000000-0000-4000-8000-000000000010";
const BINDING_ID = "40000000-0000-4000-8000-000000000010";
const NOW_MS = Date.parse("2026-12-03T12:00:00.000Z");

function createMutablePinned(params: {
  readonly userId: string;
  readonly workspaceId: string | null;
}) {
  let valid = true;
  let workspace = params.workspaceId;
  const pinned: PinnedAccountContext = {
    loginId: `login-${params.userId}`,
    userId: params.userId,
    workspaceId: params.workspaceId,
    viewGeneration: 1,
    isCurrent(expectedWorkspaceId?: string | null) {
      if (!valid) return false;
      if (expectedWorkspaceId !== undefined && expectedWorkspaceId !== workspace) return false;
      return true;
    },
  };
  return {
    pinned,
    invalidate() {
      valid = false;
    },
    setWorkspace(next: string | null) {
      workspace = next;
    },
  };
}

function makeHostDescriptor(
  identity: ReturnType<typeof generateHostDeviceIdentity>,
  overrides: Partial<HostDeviceDescriptor> = {},
): HostDeviceDescriptor {
  return Object.freeze({
    deviceId: identity.deviceId.toLowerCase(),
    deviceGeneration: identity.deviceGeneration,
    ownerUserId: OWNER_ID,
    label: "Mac mini",
    identityPubEd25519: identity.identityPubEd25519,
    secretBoxPubX25519: identity.secretBoxPubX25519,
    secretBoxPubSig: identity.secretBoxPubSig,
    controlKeyEpoch: 1,
    lastSeenAt: new Date(NOW_MS).toISOString(),
    revokedAt: null,
    ...overrides,
  });
}

function createJsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

test("formatHostPairCommand and SAS helpers enforce strict UUID + 8x4-hex validation", () => {
  const validId = "550e8400-e29b-41d4-a716-446655440000";
  const validSas = "1122:3344:5566:7788:99aa:bbcc:ddee:ff00";
  assert.equal(
    formatHardenedHostPairCommand(validId, validSas),
    `/opt/commonswarm/node/bin/node /opt/commonswarm/runtime/dist/cli.js host pair --key-id ${validId} --confirm-sas ${validSas} --owner-socket /opt/commonswarm/ipc-broker/owner.sock`,
  );
  assert.equal(
    formatHostPairCommand(validId.toUpperCase(), "1122-3344-5566-7788-99AA-BBCC-DDEE-FF00"),
    `cswarm host pair --key-id ${validId} --confirm-sas ${validSas}`,
  );
  assert.equal(normalizeSasFingerprint("1122-3344-5566-7788-99aa-bbcc-ddee-ff00"), validSas);
  assert.equal(sasFingerprintsEqual(validSas, "1122-3344-5566-7788-99AA-BBCC-DDEE-FF00"), true);
  assert.equal(sasFingerprintsEqual(validSas, "0000:3344:5566:7788:99aa:bbcc:ddee:ff00"), false);

  assert.throws(
    () => formatHostPairCommand("not-a-uuid; rm -rf /", validSas),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_request",
  );
  assert.throws(
    () => formatHostPairCommand(validId, `${validSas}$(whoami)`),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_request",
  );
});

test("fetchOwnerControlKeysResult verifies byte-derived SHA-256 and drops tampered/foreign rows", async () => {
  const validPub = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, 0x11)]);
  const validPubB64u = encodeBase64Url(validPub);
  const validFp = await computeKeyFingerprints(validPub);

  const foreignPub = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, 0x22)]);
  const foreignPubB64u = encodeBase64Url(foreignPub);
  const foreignFp = await computeKeyFingerprints(foreignPub);

  const { pinned } = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID });
  const fetchFn: typeof fetch = async (input, init) => {
    const url = String(input);
    assert.equal(url, `${API_URL}/rest/v1/rpc/my_owner_control_keys`);
    assert.equal((init?.headers as Record<string, string>)["accept-profile"], "swarm_read");
    assert.equal(init?.cache, "no-store");
    return createJsonResponse(200, {
      keys: [
        {
          key_id: "60000000-0000-4000-8000-000000000001",
          user_id: OWNER_ID,
          label: "Owner Browser",
          client_kind: "web",
          public_key_p256: validPubB64u,
          fingerprint_sha256: validFp.fingerprintSha256,
          created_at: "2026-12-03T10:00:00.000Z",
          revoked_at: null,
        },
        {
          // Tampered fingerprint_sha256 must be dropped!
          key_id: "60000000-0000-4000-8000-000000000002",
          user_id: OWNER_ID,
          label: "Tampered Key",
          client_kind: "web",
          public_key_p256: validPubB64u,
          fingerprint_sha256: "f".repeat(64),
          created_at: "2026-12-03T10:00:00.000Z",
          revoked_at: null,
        },
        {
          // Wrong owner must be dropped!
          key_id: "60000000-0000-4000-8000-000000000003",
          user_id: OTHER_USER_ID,
          label: "Foreign Key",
          client_kind: "desktop",
          public_key_p256: foreignPubB64u,
          fingerprint_sha256: foreignFp.fingerprintSha256,
          created_at: "2026-12-03T10:00:00.000Z",
          revoked_at: null,
        },
      ],
    });
  };

  const result = await fetchOwnerControlKeysResult({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "user-jwt-token",
    fetchFn,
  });

  assert.equal(result.kind, "ok");
  assert.equal(result.keys.length, 1);
  assert.equal(result.keys[0]!.keyId, "60000000-0000-4000-8000-000000000001");
  assert.equal(result.keys[0]!.sasFingerprint, validFp.sasFingerprint);
});

test("registerClientControlKey enrolls, reuses idempotently, recovers on cloud revoke, rotates, and signs for real HostBroker", async () => {
  const controlKeyStore = new MemoryControlKeyStore();
  const cloudKeys = new Map<string, Record<string, unknown>>();
  const revokedIds: string[] = [];

  const fetchFn: typeof fetch = async (input, init) => {
    const url = String(input);
    assert.equal(url, `${API_URL}/functions/v1/command`);
    const body = JSON.parse(String(init?.body)) as { command: Record<string, unknown> };
    const cmd = body.command;

    if (cmd.kind === "register_owner_control_key") {
      const keyId = String(cmd.key_id).toLowerCase();
      const existing = cloudKeys.get(keyId);
      if (existing && existing.revoked_at !== null) {
        return createJsonResponse(409, { error: "control_key_revoked" });
      }
      const record = {
        key_id: keyId,
        user_id: OWNER_ID,
        label: String(cmd.label),
        client_kind: String(cmd.client_kind),
        public_key_p256: String(cmd.public_key_p256),
        fingerprint_sha256: String(cmd.fingerprint_sha256),
        created_at: new Date(NOW_MS).toISOString(),
        revoked_at: null,
      };
      cloudKeys.set(keyId, record);
      return createJsonResponse(200, { status: "accepted", ok: true, key: record, created: !existing });
    }

    if (cmd.kind === "revoke_owner_control_key") {
      const keyId = String(cmd.key_id).toLowerCase();
      const existing = cloudKeys.get(keyId);
      if (!existing) return createJsonResponse(404, { error: "not_found" });
      existing.revoked_at = new Date(NOW_MS + 1000).toISOString();
      revokedIds.push(keyId);
      return createJsonResponse(200, {
        status: "accepted",
        ok: true,
        key_id: keyId,
        revoked_at: existing.revoked_at,
        already_revoked: false,
        control_key_epoch: revokedIds.length + 1,
      });
    }

    return createJsonResponse(400, { error: "unexpected_command" });
  };

  const { pinned, invalidate } = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID });

  // 1. Fresh enrollment creates non-extractable P-256 key, registers in cloud, and persists locally.
  const first = await registerClientControlKey({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "user-jwt-token",
    controlKeyStore,
    clientKind: "web",
    label: "MacBook Safari",
    fetchFn,
    nowMs: () => NOW_MS,
  });
  assert.equal(first.status, "created");
  assert.equal(first.pairCommand, formatHostPairCommand(first.metadata.keyId, first.metadata.sasFingerprint));

  // Verify the persisted key actually signs a command accepted by real HostBroker crypto!
  const scope = resolveControlKeyScope(API_URL, OWNER_ID);
  const storedFirst = await controlKeyStore.getControlKey(scope);
  assert.ok(storedFirst);
  assert.equal(storedFirst.privateKey.extractable, false);
  const signer = createWebCryptoOwnerControlKeySigner(storedFirst.metadata, storedFirst.privateKey);
  const signed = await signOwnerCommandEnvelope(
    {
      device_id: "30000000-0000-4000-8000-000000000001",
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      key_id: signer.keyId,
      client_seq: 1,
      command_id: "70000000-0000-4000-8000-000000000001",
      command_kind: "turn.start",
      issued_at_ms: NOW_MS,
      expires_at_ms: NOW_MS + 30_000,
      canonical_payload_utf8: JSON.stringify({ text: "hello native commonswarm" }),
    },
    signer,
  );
  const verifyRes = verifyOwnerCommandSignature(signed, {
    algorithm: "ecdsa-p256",
    publicKey: storedFirst.metadata.publicKeyP256,
  });
  assert.equal(verifyRes.ok, true);

  // 2. Calling again without rotate reuses the exact local key idempotently.
  const reused = await registerClientControlKey({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "user-jwt-token",
    controlKeyStore,
    clientKind: "web",
    label: "MacBook Safari",
    fetchFn,
    nowMs: () => NOW_MS,
  });
  assert.equal(reused.status, "existing");
  assert.equal(reused.metadata.keyId, first.metadata.keyId);

  // 3. If the local key is revoked remotely in cloud, next enroll recovers automatically with a fresh key.
  cloudKeys.get(first.metadata.keyId.toLowerCase())!.revoked_at = new Date(NOW_MS + 500).toISOString();
  const recovered = await registerClientControlKey({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "user-jwt-token",
    controlKeyStore,
    clientKind: "web",
    label: "MacBook Safari",
    fetchFn,
    nowMs: () => NOW_MS + 600,
  });
  assert.equal(recovered.status, "created");
  assert.notEqual(recovered.metadata.keyId, first.metadata.keyId);

  // 4. Rotation registers a new key and revokes the previous active key.
  const rotated = await registerClientControlKey({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "user-jwt-token",
    controlKeyStore,
    clientKind: "web",
    label: "MacBook Safari v2",
    rotate: true,
    revokePrevious: true,
    fetchFn,
    nowMs: () => NOW_MS + 2000,
  });
  assert.equal(rotated.status, "created");
  assert.notEqual(rotated.metadata.keyId, recovered.metadata.keyId);
  assert.equal(rotated.previousRevokedKeyId, recovered.metadata.keyId.toLowerCase());
  assert.equal(revokedIds.includes(recovered.metadata.keyId.toLowerCase()), true);

  // 5. Revoking the current local key clears the local slot cleanly.
  const revRes = await revokeClientControlKey({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "user-jwt-token",
    controlKeyStore,
    keyId: rotated.metadata.keyId,
    fetchFn,
  });
  assert.equal(revRes.clearedLocalKey, true);
  assert.equal(await controlKeyStore.getControlKey(scope), null);

  // 6. Stale context fails closed before any write.
  invalidate();
  await assert.rejects(
    () =>
      registerClientControlKey({
        apiUrl: API_URL,
        anonKey: ANON_KEY,
        pinned,
        expectedWorkspaceId: WS_ID,
        getAccessToken: async () => "user-jwt-token",
        controlKeyStore,
        clientKind: "web",
        label: "Should fail",
        fetchFn,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "stale_context",
  );
  assert.equal(await controlKeyStore.getControlKey(scope), null);
});

test("pinHostDeviceIdentity enforces Ed25519 X25519 attestation, SAS match, owner check, and unlocks E2EE sealing", async () => {
  const hostId = generateHostDeviceIdentity({ deviceGeneration: 2 });
  const device = makeHostDescriptor(hostId);
  const edBytes = decodeBase64Url(hostId.identityPubEd25519)!;
  const hostFp = await computeKeyFingerprints(edBytes);
  const controlKeyStore = new MemoryControlKeyStore();
  const { pinned } = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID });

  // Negative control 1: tampered X25519 attestation signature MUST be refused.
  const tamperedAttestation = makeHostDescriptor(hostId, {
    secretBoxPubSig: encodeBase64Url(new Uint8Array(64).fill(0x5a)),
  });
  await assert.rejects(
    () =>
      pinHostDeviceIdentity({
        apiUrl: API_URL,
        pinned,
        expectedWorkspaceId: WS_ID,
        device: tamperedAttestation,
        controlKeyStore,
        expectedSasFingerprint: hostFp.sasFingerprint,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "x25519_attestation_failed",
  );

  // Negative control 2: missing, blank, malformed, and mismatched SAS MUST all be refused without writing a pin.
  const scope = resolveControlKeyScope(API_URL, OWNER_ID);
  const badSasInputs: unknown[] = [
    undefined,
    "",
    "   ",
    "not-a-sas",
    "0000:0000:0000:0000:0000:0000:0000:0000",
  ];
  for (const badSas of badSasInputs) {
    await assert.rejects(
      () =>
        pinHostDeviceIdentity({
          apiUrl: API_URL,
          pinned,
          expectedWorkspaceId: WS_ID,
          device,
          controlKeyStore,
          expectedSasFingerprint: badSas as string,
        }),
      (err: unknown) => err instanceof SessionClientError && err.code === "sas_mismatch",
      `Expected sas_mismatch for expectedSasFingerprint=${JSON.stringify(badSas)}`,
    );
    assert.equal(
      await controlKeyStore.getPinnedHost(scope, device.deviceId),
      null,
      `ControlKeyStore must remain empty after rejected SAS=${JSON.stringify(badSas)}`,
    );
  }

  // Negative control 3: foreign owner device MUST be refused.
  await assert.rejects(
    () =>
      pinHostDeviceIdentity({
        apiUrl: API_URL,
        pinned,
        expectedWorkspaceId: WS_ID,
        device: makeHostDescriptor(hostId, { ownerUserId: OTHER_USER_ID }),
        controlKeyStore,
        expectedSasFingerprint: hostFp.sasFingerprint,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "forbidden",
  );

  // Positive control: valid attestation + matching SAS pins cleanly and unlocks real E2EE secret sealing!
  const pinnedIdentity = await pinHostDeviceIdentity({
    apiUrl: API_URL,
    pinned,
    expectedWorkspaceId: WS_ID,
    device,
    controlKeyStore,
    expectedSasFingerprint: hostFp.sasFingerprint.toUpperCase().replaceAll(":", "-"),
    nowMs: () => NOW_MS,
  });
  assert.equal(pinnedIdentity.identitySasFingerprint, hostFp.sasFingerprint);
  assert.equal(pinnedIdentity.deviceGeneration, 2);

  const sealed = await sealSecretBoxForHost({
    pinnedDeviceIdentityPubEd25519: pinnedIdentity.identityPubEd25519,
    brokerX25519Pub: device.secretBoxPubX25519,
    x25519AttestationSig: device.secretBoxPubSig,
    deviceId: device.deviceId,
    deviceGeneration: device.deviceGeneration,
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    requestId: "req-secret-1",
    keyId: "60000000-0000-4000-8000-000000000055",
    values: { api_token: "super-secret-value" },
  });
  const unsealed = unsealSecretBox({
    brokerX25519PrivJwk: hostId.secretBoxPrivX25519Jwk,
    sealedBox: sealed,
    deviceId: device.deviceId,
    deviceGeneration: device.deviceGeneration,
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    requestId: "req-secret-1",
    keyId: "60000000-0000-4000-8000-000000000055",
  });
  assert.deepEqual(unsealed.values, { api_token: "super-secret-value" });

  // Unpinning removes the local pin cleanly.
  await unpinHostDeviceIdentity({
    apiUrl: API_URL,
    pinned,
    expectedWorkspaceId: WS_ID,
    deviceId: device.deviceId,
    controlKeyStore,
  });
  assert.equal(await controlKeyStore.getPinnedHost(scope, device.deviceId), null);
});

test("OwnerSessionRegistry reactively updates localControlKey and pinnedHostFingerprints across enroll/pin/unpin/revoke", async () => {
  const hostId = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const device = makeHostDescriptor(hostId);
  const hostFp = await computeKeyFingerprints(decodeBase64Url(hostId.identityPubEd25519)!);
  const controlKeyStore = new MemoryControlKeyStore();
  const { pinned } = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID });
  const cloudKeys = new Map<string, Record<string, unknown>>();

  const fetchFn: typeof fetch = async (input, init) => {
    const url = String(input);
    if (url.endsWith("/rest/v1/rpc/my_owner_control_keys")) {
      return createJsonResponse(200, { keys: [...cloudKeys.values()] });
    }
    const body = JSON.parse(String(init?.body)) as { command: Record<string, unknown> };
    const cmd = body.command;
    if (cmd.kind === "register_owner_control_key") {
      const rec = {
        key_id: String(cmd.key_id).toLowerCase(),
        user_id: OWNER_ID,
        label: String(cmd.label),
        client_kind: String(cmd.client_kind),
        public_key_p256: String(cmd.public_key_p256),
        fingerprint_sha256: String(cmd.fingerprint_sha256),
        created_at: new Date(NOW_MS).toISOString(),
        revoked_at: null,
      };
      cloudKeys.set(rec.key_id, rec);
      return createJsonResponse(200, { status: "accepted", ok: true, key: rec, created: true });
    }
    if (cmd.kind === "revoke_owner_control_key") {
      const keyId = String(cmd.key_id).toLowerCase();
      const rec = cloudKeys.get(keyId);
      if (rec) rec.revoked_at = new Date(NOW_MS + 1000).toISOString();
      return createJsonResponse(200, {
        status: "accepted",
        ok: true,
        key_id: keyId,
        revoked_at: new Date(NOW_MS + 1000).toISOString(),
        already_revoked: false,
        control_key_epoch: 2,
      });
    }
    return createJsonResponse(400, { error: "unexpected" });
  };

  const registry = new OwnerSessionRegistry({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    workspaceId: WS_ID,
    pinned,
    getAccessToken: async () => "user-jwt-token",
    controlKeyStore,
    fetchFn,
    nowMs: () => NOW_MS,
  });

  registry.syncDirectory({
    devices: [device],
    bindings: [],
    hostFingerprints: { [device.deviceId]: hostFp.sasFingerprint },
  });
  await registry.refreshLocalSecurityState();
  assert.equal(registry.getSnapshot().localControlKeyLoaded, true);
  assert.equal(registry.getSnapshot().localControlKey, null);
  assert.deepEqual(registry.getSnapshot().pinnedHostFingerprints, {});

  // Enroll client control key -> snapshot updates immediately.
  const enrolled = await registry.enrollLocalControlKey({
    clientKind: "desktop",
    label: "CommonSwarm Desktop",
  });
  assert.equal(registry.getSnapshot().localControlKey?.keyId, enrolled.metadata.keyId);
  assert.equal(registry.getSnapshot().localControlKey?.sasFingerprint, enrolled.metadata.sasFingerprint);

  // Blank, omitted, and mismatched SAS MUST be rejected by OwnerSessionRegistry before writing any pin.
  for (const badSas of ["", "   ", undefined as unknown as string, "0000:0000:0000:0000:0000:0000:0000:0000"]) {
    await assert.rejects(
      () => registry.pinHost(device.deviceId, badSas),
      (err: unknown) => err instanceof SessionClientError && err.code === "sas_mismatch",
    );
    assert.deepEqual(registry.getSnapshot().pinnedHostFingerprints, {});
  }

  // Pin host with exact host-verified SAS -> pinnedHostFingerprints updates immediately.
  await registry.pinHost(device.deviceId, hostFp.sasFingerprint);
  assert.equal(registry.getSnapshot().pinnedHostFingerprints[device.deviceId], hostFp.sasFingerprint);

  // Fetch cloud keys returns the enrolled key with verified SAS.
  const listRes = await registry.fetchCloudControlKeys();
  assert.equal(listRes.kind, "ok");
  assert.equal(listRes.keys.length, 1);
  assert.equal(listRes.keys[0]!.keyId, enrolled.metadata.keyId.toLowerCase());

  // Unpin host -> clears pinnedHostFingerprints immediately.
  await registry.unpinHost(device.deviceId);
  assert.deepEqual(registry.getSnapshot().pinnedHostFingerprints, {});

  // Revoke local key -> clears localControlKey immediately.
  await registry.revokeControlKey(enrolled.metadata.keyId);
  assert.equal(registry.getSnapshot().localControlKey, null);

  registry.dispose();
});

test("MobileHost enrollClientControlKey uses hardware NativeKeyHandleProvider and pinHostDevice updates local pins", async () => {
  const secureMap = new Map<string, string>();
  const secureMod: ExpoSecureStoreModuleLike = {
    AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: 2,
    async isAvailableAsync() {
      return true;
    },
    getItem: (k) => (secureMap.has(k) ? secureMap.get(k)! : null),
    setItem: (k, v) => {
      secureMap.set(k, v);
    },
    async deleteItemAsync(k) {
      secureMap.delete(k);
    },
  };

  // Simulated hardware Secure Enclave / AndroidKeyStore module.
  const nativeKeys = new Map<string, ReturnType<typeof generateKeyPairSync>>();
  const exportRaw65B64u = (pair: ReturnType<typeof generateKeyPairSync>): string => {
    const spkiDer = pair.publicKey.export({ format: "der", type: "spki" });
    return encodeBase64Url(new Uint8Array(spkiDer.subarray(spkiDer.length - 65)));
  };
  const nativeModule: CommonSwarmControlKeyNativeModule = {
    async generateNonExtractableP256Key(tag) {
      const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
      nativeKeys.set(tag, pair);
      return { keyHandleRef: tag, publicKeyP256: exportRaw65B64u(pair), backedByHardware: true };
    },
    async getNonExtractableP256Key(tag) {
      const pair = nativeKeys.get(tag);
      if (!pair) return null;
      return { keyHandleRef: tag, publicKeyP256: exportRaw65B64u(pair), backedByHardware: true };
    },
    async signP256(tag, preimageBase64) {
      const pair = nativeKeys.get(tag);
      if (!pair) throw new Error("missing native key");
      const data = Buffer.from(preimageBase64, "base64");
      const sig = nodeCryptoSign("sha256", data, {
        key: pair.privateKey,
        dsaEncoding: "ieee-p1363",
      });
      return encodeBase64Url(new Uint8Array(sig));
    },
    async deleteKey(tag) {
      return nativeKeys.delete(tag);
    },
  };

  const nativeProvider = createNativeControlKeyHandleProvider(nativeModule);
  const hostId = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const device = makeHostDescriptor(hostId);
  const hostFp = await computeKeyFingerprints(decodeBase64Url(hostId.identityPubEd25519)!);

  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const url = new URL(`${API_URL}/auth/v1/authorize`);
      url.searchParams.set("provider", provider);
      url.searchParams.set("redirect_to", redirectTo);
      url.searchParams.set("code_challenge", codeChallenge);
      url.searchParams.set("code_challenge_method", "S256");
      url.searchParams.set("state", state);
      return url.toString();
    },
    async exchangePkceCode() {
      const tokens: ShellSessionTokens = {
        accessToken: "mobile-access-jwt",
        refreshToken: "mobile-refresh-jwt",
        expiresAt: Math.floor((NOW_MS + 3_600_000) / 1000),
        user: {
          id: OWNER_ID,
          email: "owner@yulan.example",
          displayName: "Owner",
        },
      };
      return tokens;
    },
    async verifyUser() {
      return {
        id: OWNER_ID,
        email: "owner@yulan.example",
        displayName: "Owner",
      };
    },
    async refreshSession() {
      throw new Error("not used");
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };

  const transport: EnvironmentTransportPort = {
    getCapabilities(): EnvironmentCapabilities {
      return {
        supportsCloudWorkspaces: true,
        supportsRealtimeSignals: false,
        supportsLocalWorktrees: false,
        supportsInlineDiffs: false,
        supportsTerminal: false,
        supportsAcpProviders: false,
      };
    },
    async connect() {},
    async disconnect() {},
    async read() {
      return { workspaces: [] } as Record<string, unknown>;
    },
    async command() {
      return {} as Record<string, unknown>;
    },
    async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
      return { unsubscribe() {} };
    },
  };

  const fetchFn: typeof fetch = async (input, init) => {
    const url = String(input);
    if (url.endsWith("/functions/v1/command")) {
      const body = JSON.parse(String(init?.body)) as { command: Record<string, unknown> };
      const cmd = body.command;
      if (cmd.kind === "register_owner_control_key") {
        assert.equal(cmd.client_kind, "mobile");
        return createJsonResponse(200, {
          status: "accepted",
          ok: true,
          created: true,
          key: {
            key_id: cmd.key_id,
            user_id: OWNER_ID,
            label: cmd.label,
            client_kind: "mobile",
            public_key_p256: cmd.public_key_p256,
            fingerprint_sha256: cmd.fingerprint_sha256,
            created_at: new Date(NOW_MS).toISOString(),
            revoked_at: null,
          },
        });
      }
      if (cmd.kind === "revoke_owner_control_key") {
        return createJsonResponse(200, {
          status: "accepted",
          ok: true,
          key_id: cmd.key_id,
          revoked_at: new Date(NOW_MS + 500).toISOString(),
          already_revoked: false,
          control_key_epoch: 2,
        });
      }
    }
    if (url.endsWith("/rest/v1/rpc/my_host_devices")) {
      return createJsonResponse(200, {
        devices: [
          {
            device_id: device.deviceId,
            owner_user_id: OWNER_ID,
            label: device.label,
            device_generation: device.deviceGeneration,
            identity_pubkey_ed25519: device.identityPubEd25519,
            secret_box_pubkey_x25519: device.secretBoxPubX25519,
            secret_box_pubkey_sig: device.secretBoxPubSig,
            control_key_epoch: 1,
            last_seen_at: device.lastSeenAt,
            revoked_at: null,
          },
        ],
      });
    }
    if (url.endsWith("/rest/v1/rpc/my_agent_thread_bindings")) {
      return createJsonResponse(200, { bindings: [] });
    }
    return createJsonResponse(404, { error: "not_found" });
  };

  const mobileHost = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: createExpoSecureStorePort(secureMod),
    webBrowser: {
      async openAuthSessionAsync(authorizeUrl) {
        const parsed = new URL(authorizeUrl);
        const redirectTo = new URL(parsed.searchParams.get("redirect_to") ?? "https://commonswarm.com/auth/callback");
        redirectTo.searchParams.set("code", "auth-code-1");
        const state = parsed.searchParams.get("state");
        if (state) redirectTo.searchParams.set("state", state);
        return { type: "success", url: redirectTo.toString() };
      },
    },
    goTrue,
    transport,
    nativeKeyHandleProvider: nativeProvider,
    requireNativeKeyHandle: true,
    agentDmFetch: fetchFn,
    now: () => NOW_MS,
  });

  await mobileHost.initialize();

  // Establish active signed-in session.
  const signInRes = await mobileHost.signInWithOAuth({
    provider: "github",
    purpose: "signed-out",
  });
  assert.equal(signInRes.status, "signed_in");

  // Enroll mobile control key -> must use NativeKeyHandleProvider (non-extractable hardware handle).
  const enrolled = await mobileHost.enrollClientControlKey({ label: "Owner iPhone" });
  assert.equal(enrolled.status, "created");
  assert.equal(nativeKeys.size, 1);

  const scope = resolveControlKeyScope(API_URL, OWNER_ID);
  const stored = await mobileHost.controlKeys.getControlKey(scope);
  assert.ok(stored);
  assert.equal(stored.privateKey.extractable, false);
  assert.ok(getNativeKeyHandleRef(stored.privateKey), "private key must remain a native hardware handle");

  // Blank, omitted, and mismatched SAS MUST be rejected by MobileHost before writing any pin.
  for (const badSas of ["", "   ", undefined as unknown as string, "0000:0000:0000:0000:0000:0000:0000:0000"]) {
    await assert.rejects(
      () => mobileHost.pinHostDevice(device, badSas),
      (err: unknown) => err instanceof SessionClientError && err.code === "sas_mismatch",
    );
    assert.equal((await mobileHost.listPinnedHosts()).length, 0);
  }

  // Pin host device via MobileHost with explicit host-side SAS.
  const pinned = await mobileHost.pinHostDevice(device, hostFp.sasFingerprint);
  assert.equal(pinned.identitySasFingerprint, hostFp.sasFingerprint);
  assert.equal((await mobileHost.listPinnedHosts()).length, 1);

  // Unpin and revoke cleanly -> removes native handle from hardware store too.
  await mobileHost.unpinHostDevice(device.deviceId);
  assert.equal((await mobileHost.listPinnedHosts()).length, 0);

  const revoked = await mobileHost.revokeClientControlKey(enrolled.metadata.keyId);
  assert.equal(revoked.clearedLocalKey, true);
  assert.equal(await mobileHost.getLocalControlKey(), null);
  assert.equal(nativeKeys.size, 0);

  await mobileHost.destroy();
});

test("Static security & token hygiene: owner-pairing files stay zero-node, zero-Buffer, and token-only CSS", () => {
  const files = [
    join(SHELL_ROOT, "packages/session-client/src/owner-pairing.ts"),
    join(SHELL_ROOT, "apps/web/src/settings/HostPairingSection.tsx"),
    join(SHELL_ROOT, "apps/mobile/src/MobileHostPairingPanel.tsx"),
  ];
  for (const file of files) {
    const src = readFileSync(file, "utf8");
    const stripped = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    assert.equal(/\bfrom\s+["']node:/.test(stripped), false, `${file} must not import node:*`);
    assert.equal(/\bBuffer\b/.test(stripped), false, `${file} must not use Node Buffer`);
    assert.equal(/dangerouslySetInnerHTML/.test(stripped), false, `${file} must not use dangerouslySetInnerHTML`);
  }

  const webPairingSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/settings/HostPairingSection.tsx"), "utf8");
  const mobilePairingSrc = readFileSync(join(SHELL_ROOT, "apps/mobile/src/MobileHostPairingPanel.tsx"), "utf8");
  assert.equal(
    /\bhostFingerprints\b/.test(webPairingSrc),
    false,
    "HostPairingSection must never read or fall back to cloud-supplied hostFingerprints when pinning",
  );
  assert.equal(
    /\bhostFingerprints\b/.test(mobilePairingSrc),
    false,
    "MobileHostPairingPanel must never read or fall back to cloud-supplied hostFingerprints when pinning",
  );
  assert.equal(
    /pinSasInput\.trim\(\)\s*\|\|/.test(webPairingSrc),
    false,
    "HostPairingSection must never fall back when pinSasInput is blank",
  );
  assert.equal(
    /pinSasInput\.trim\(\)\s*\|\|/.test(mobilePairingSrc),
    false,
    "MobileHostPairingPanel must never fall back when pinSasInput is blank",
  );

  const settingsCss = readFileSync(join(SHELL_ROOT, "apps/web/src/styles/settings.css"), "utf8");
  assert.equal(/#[0-9a-fA-F]{3,8}\b/.test(settingsCss), false, "settings.css must not hardcode hex colors");
  assert.equal(/rgb\(|hsl\(/.test(settingsCss), false, "settings.css must use style.md CSS variables only");
  // Prevent accidentally omitting SHA-256 import check usage (ensures createHash test helper stays real)
  assert.equal(createHash("sha256").update("ok").digest("hex").length, 64);
});
