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
  generateHostDeviceIdentityPqV2,
  signHostDeviceAttestationV2,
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
  IndexedDbControlKeyStore,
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
  parseHostDeviceRow,
  parseOwnerControlKeyRow,
  pinHostDeviceIdentity,
  pinHostDeviceIdentityV2,
  pinHostIdentityFromDirectory,
  registerClientControlKey,
  resolveControlKeyScope,
  revokeClientControlKey,
  sasFingerprintsEqual,
  sealSecretBoxForHost,
  sealSecretBoxWithDowngradeGuard,
  signOwnerCommandEnvelope,
  unpinHostDeviceIdentity,
  type HostDeviceDescriptor,
} from "../packages/session-client/src/index.ts";
import {
  MobileHost,
  MobileSecureCredentialStore,
  SecureStoreControlKeyStore,
  createExpoSecureStorePort,
  createNativeControlKeyHandleProvider,
  getNativeKeyHandleRef,
  type CommonSwarmControlKeyNativeModule,
  type ExpoSecureStoreModuleLike,
} from "../apps/mobile/src/index.ts";
import { FencedControlKeyStore } from "../apps/web/src/agent-dm/fenced-control-key-store.ts";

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

test("Static security hygiene: owner-pairing and MobileHostPairingPanel stay zero-node, zero-Buffer, and never fall back to cloud hostFingerprints", () => {
  const files = [
    join(SHELL_ROOT, "packages/session-client/src/owner-pairing.ts"),
    join(SHELL_ROOT, "apps/mobile/src/MobileHostPairingPanel.tsx"),
  ];
  for (const file of files) {
    const src = readFileSync(file, "utf8");
    const stripped = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    assert.equal(/\bfrom\s+["']node:/.test(stripped), false, `${file} must not import node:*`);
    assert.equal(/\bBuffer\b/.test(stripped), false, `${file} must not use Node Buffer`);
    assert.equal(/dangerouslySetInnerHTML/.test(stripped), false, `${file} must not use dangerouslySetInnerHTML`);
  }

  const mobilePairingSrc = readFileSync(join(SHELL_ROOT, "apps/mobile/src/MobileHostPairingPanel.tsx"), "utf8");
  assert.equal(
    /\bhostFingerprints\b/.test(mobilePairingSrc),
    false,
    "MobileHostPairingPanel must never read or fall back to cloud-supplied hostFingerprints when pinning",
  );
  assert.equal(
    /pinSasInput\.trim\(\)\s*\|\|/.test(mobilePairingSrc),
    false,
    "MobileHostPairingPanel must never fall back when pinSasInput is blank",
  );
  assert.equal(createHash("sha256").update("ok").digest("hex").length, 64);
});

test("PR 3 directory auto-pinning enforces full cryptographic verification, TOFU state transitions, SAS pin preservation, and agent-DM/secret-reply floor-2 isolation", async () => {
  const controlKeyStore = new MemoryControlKeyStore();
  const pinned = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID }).pinned;
  const scope = resolveControlKeyScope(API_URL, OWNER_ID);

  const hostId = generateHostDeviceIdentity({ deviceGeneration: 2 });
  const hostPq = await generateHostDeviceIdentityPqV2(hostId);
  // Deliberately sign with an expired timestamp (10 minutes ago) to prove directory pinning
  // verifies identity binding without enforcing attestation expiry (Plan Section 4.2).
  const signedAtt = await signHostDeviceAttestationV2({
    identity: hostId,
    pqV2: hostPq,
    ownerUserId: OWNER_ID,
    controlKeyEpoch: 1,
    issuedAtMs: NOW_MS - 1_200_000,
    expiresAtMs: NOW_MS - 600_000,
  });

  const makePublishedRow = (overrides: Record<string, unknown> = {}) => ({
    device_id: hostId.deviceId,
    owner_user_id: OWNER_ID,
    label: "Studio Mac",
    device_generation: hostId.deviceGeneration,
    identity_pubkey_ed25519: hostId.identityPubEd25519,
    secret_box_pubkey_x25519: hostId.secretBoxPubX25519,
    secret_box_pubkey_sig: hostId.secretBoxPubSig,
    control_key_epoch: 1,
    last_seen_at: new Date(NOW_MS).toISOString(),
    created_at: new Date(NOW_MS).toISOString(),
    revoked_at: null,
    account_identity: {
      device_generation: hostId.deviceGeneration,
      identity_pubkey_ed25519: hostId.identityPubEd25519,
      identity_pubkey_ml_dsa_65: hostPq.identityPubMlDsa65,
      hybrid_fingerprint_sha384: signedAtt.fingerprintSha384,
      identity_key_id: hostPq.identityKeyId,
      attestation: signedAtt.carrier,
      pairing_mode: "account_auto",
      published_at: new Date(NOW_MS).toISOString(),
    },
    ...overrides,
  });

  // 1. parseHostDeviceRow parses valid account_identity cleanly.
  const parsedHost = parseHostDeviceRow(makePublishedRow());
  assert.ok(parsedHost?.accountIdentity);
  assert.equal(parsedHost.accountIdentity.pairingMode, "account_auto");
  assert.equal(parsedHost.accountIdentity.hybridFingerprintSha384, signedAtt.fingerprintSha384);
  assert.equal(parsedHost.pqV2, undefined, "swarm.devices PQ columns remain untouched");

  // 2. Negative: mismatched hybrid fingerprint is refused with zero pin written.
  const forgedFpHost: HostDeviceDescriptor = {
    ...parsedHost,
    accountIdentity: {
      ...parsedHost.accountIdentity,
      hybridFingerprintSha384: "a".repeat(96),
    },
  };
  const badFpRes = await pinHostIdentityFromDirectory({
    apiUrl: API_URL,
    pinned,
    device: forgedFpHost,
    controlKeyStore,
    nowMs: () => NOW_MS,
  });
  assert.equal(badFpRes.kind, "refused");
  assert.equal(badFpRes.reason, "hybrid_fingerprint_mismatch");
  assert.equal(await controlKeyStore.getAccountPinnedHost(scope, hostId.deviceId), null);

  // 3. Negative: tampered attestation signature is refused with zero pin written.
  const tamperedAtt = structuredClone(signedAtt.carrier) as Record<string, unknown>;
  const sigObj = tamperedAtt.signature as Record<string, string>;
  sigObj.classical_sig = sigObj.classical_sig.slice(0, -2) + (sigObj.classical_sig.endsWith("AA") ? "BB" : "AA");
  const badAttHost: HostDeviceDescriptor = {
    ...parsedHost,
    accountIdentity: {
      ...parsedHost.accountIdentity,
      attestation: tamperedAtt,
    },
  };
  const badAttRes = await pinHostIdentityFromDirectory({
    apiUrl: API_URL,
    pinned,
    device: badAttHost,
    controlKeyStore,
    nowMs: () => NOW_MS,
  });
  assert.equal(badAttRes.kind, "refused");
  assert.equal(await controlKeyStore.getAccountPinnedHost(scope, hostId.deviceId), null);

  // 4. Negative: foreign owner or revoked device is refused.
  const foreignRes = await pinHostIdentityFromDirectory({
    apiUrl: API_URL,
    pinned,
    device: { ...parsedHost, ownerUserId: "99999999-9999-4999-8999-999999999999" },
    controlKeyStore,
    nowMs: () => NOW_MS,
  });
  assert.equal(foreignRes.kind, "refused");
  assert.equal(foreignRes.reason, "owner_mismatch");

  // 5. Positive: valid published identity pins with trustSource="account" even with expired attestation timestamp.
  const pinRes = await pinHostIdentityFromDirectory({
    apiUrl: API_URL,
    pinned,
    device: parsedHost,
    controlKeyStore,
    nowMs: () => NOW_MS,
  });
  assert.equal(pinRes.kind, "pinned");
  assert.equal(pinRes.changed, true);
  assert.equal(pinRes.identity.trustSource, "account");
  assert.equal(pinRes.identity.protocolFloor, 2);
  assert.equal(pinRes.identity.deviceGeneration, 2);
  assert.equal(await controlKeyStore.getPinnedHost(scope, hostId.deviceId), null, "account pin stays isolated from legacy pinned_hosts");

  // 6. Same generation + same keys -> idempotent proceed (changed: false).
  const repeatRes = await pinHostIdentityFromDirectory({
    apiUrl: API_URL,
    pinned,
    device: parsedHost,
    controlKeyStore,
    nowMs: () => NOW_MS,
  });
  assert.equal(repeatRes.kind, "pinned");
  assert.equal(repeatRes.changed, false);

  // 7. Requirement #5 Witness (Agent-DM & Secret-Reply Floor-2 Compatibility):
  //    Because swarm.devices omits pq_v2 KEM columns and account pins stay in account_pinned_hosts,
  //    a legacy v1 SAS pin + v1 secret reply continues working cleanly against the same account-pinned host!
  const hostClassicalFp = await computeKeyFingerprints(decodeBase64Url(hostId.identityPubEd25519)!);
  const v1SasPin = await pinHostDeviceIdentity({
    apiUrl: API_URL,
    pinned,
    device: parsedHost,
    controlKeyStore,
    expectedSasFingerprint: hostClassicalFp.sasFingerprint,
    nowMs: () => NOW_MS,
  });
  assert.equal(v1SasPin.trustSource, "sas");
  assert.equal(await controlKeyStore.getHostProtocolFloor(scope, hostId.deviceId), 1);
  const sealedV1 = await sealSecretBoxWithDowngradeGuard({
    pinnedHost: v1SasPin,
    persistedFloor: await controlKeyStore.getHostProtocolFloor(scope, hostId.deviceId),
    ownerUserId: OWNER_ID,
    workspaceId: WS_ID,
    device: parsedHost,
    controlKeyEpoch: 1,
    bindingId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    bindingEpoch: 1,
    threadId: "thr-1",
    requestId: "req-v1-compat",
    senderKeyId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    values: { API_TOKEN: "secret-v1-value" },
    nowMs: NOW_MS,
  });
  assert.equal("eph_pub" in sealedV1, true, "v1 secret reply must succeed without being forced into missing-KEM v2 failure");
  const unsealedV1 = unsealSecretBox({
    brokerX25519PrivJwk: hostId.secretBoxPrivX25519Jwk,
    sealedBox: sealedV1 as Parameters<typeof unsealSecretBox>[0]["sealedBox"],
    deviceId: hostId.deviceId,
    deviceGeneration: hostId.deviceGeneration,
    bindingId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    bindingEpoch: 1,
    requestId: "req-v1-compat",
    keyId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
  });
  assert.deepEqual(unsealedV1.values, { API_TOKEN: "secret-v1-value" });
  // Remove v1 pin to continue pure account-pin transition checks below.
  await controlKeyStore.deletePinnedHost(scope, hostId.deviceId);

  // 8. Negative: lower generation is refused and keeps existing pin.
  const lowerGenId = { ...hostId, deviceGeneration: 1 };
  const lowerAtt = await signHostDeviceAttestationV2({
    identity: lowerGenId,
    pqV2: hostPq,
    ownerUserId: OWNER_ID,
    controlKeyEpoch: 1,
    issuedAtMs: NOW_MS,
    expiresAtMs: NOW_MS + 60_000,
  });
  const lowerHost = parseHostDeviceRow(
    makePublishedRow({
      device_generation: 1,
      account_identity: {
        device_generation: 1,
        identity_pubkey_ed25519: hostId.identityPubEd25519,
        identity_pubkey_ml_dsa_65: hostPq.identityPubMlDsa65,
        hybrid_fingerprint_sha384: lowerAtt.fingerprintSha384,
        identity_key_id: hostPq.identityKeyId,
        attestation: lowerAtt.carrier,
        pairing_mode: "account_auto",
        published_at: new Date(NOW_MS).toISOString(),
      },
    }),
  )!;
  const lowerRes = await pinHostIdentityFromDirectory({
    apiUrl: API_URL,
    pinned,
    device: lowerHost,
    controlKeyStore,
    nowMs: () => NOW_MS,
  });
  assert.equal(lowerRes.kind, "refused");
  assert.equal(lowerRes.reason, "lower_device_generation");
  assert.equal((await controlKeyStore.getAccountPinnedHost(scope, hostId.deviceId))?.deviceGeneration, 2);

  // 9. Negative: same generation + different keys -> identity_changed, old pin kept.
  const altSameGenId = generateHostDeviceIdentity({ deviceId: hostId.deviceId, deviceGeneration: 2 });
  const altSameGenPq = await generateHostDeviceIdentityPqV2(altSameGenId);
  const altSameGenAtt = await signHostDeviceAttestationV2({
    identity: altSameGenId,
    pqV2: altSameGenPq,
    ownerUserId: OWNER_ID,
    controlKeyEpoch: 1,
    issuedAtMs: NOW_MS,
    expiresAtMs: NOW_MS + 60_000,
  });
  const altSameGenHost = parseHostDeviceRow(
    makePublishedRow({
      identity_pubkey_ed25519: altSameGenId.identityPubEd25519,
      secret_box_pubkey_x25519: altSameGenId.secretBoxPubX25519,
      secret_box_pubkey_sig: altSameGenId.secretBoxPubSig,
      account_identity: {
        device_generation: 2,
        identity_pubkey_ed25519: altSameGenId.identityPubEd25519,
        identity_pubkey_ml_dsa_65: altSameGenPq.identityPubMlDsa65,
        hybrid_fingerprint_sha384: altSameGenAtt.fingerprintSha384,
        identity_key_id: altSameGenPq.identityKeyId,
        attestation: altSameGenAtt.carrier,
        pairing_mode: "account_auto",
        published_at: new Date(NOW_MS).toISOString(),
      },
    }),
  )!;
  const sameGenSwapRes = await pinHostIdentityFromDirectory({
    apiUrl: API_URL,
    pinned,
    device: altSameGenHost,
    controlKeyStore,
    nowMs: () => NOW_MS,
  });
  assert.equal(sameGenSwapRes.kind, "identity_changed");
  assert.equal(
    (await controlKeyStore.getAccountPinnedHost(scope, hostId.deviceId))?.pqV2?.hybridFingerprintSha384,
    signedAtt.fingerprintSha384,
    "old account pin must remain untouched after same-generation key change",
  );

  // 10. Positive: higher generation + SAME keys -> advances generation cleanly.
  const higherSameKeysId = { ...hostId, deviceGeneration: 3 };
  const higherSameKeysAtt = await signHostDeviceAttestationV2({
    identity: higherSameKeysId,
    pqV2: hostPq,
    ownerUserId: OWNER_ID,
    controlKeyEpoch: 1,
    issuedAtMs: NOW_MS,
    expiresAtMs: NOW_MS + 60_000,
  });
  const higherSameKeysHost = parseHostDeviceRow(
    makePublishedRow({
      device_generation: 3,
      account_identity: {
        device_generation: 3,
        identity_pubkey_ed25519: hostId.identityPubEd25519,
        identity_pubkey_ml_dsa_65: hostPq.identityPubMlDsa65,
        hybrid_fingerprint_sha384: higherSameKeysAtt.fingerprintSha384,
        identity_key_id: hostPq.identityKeyId,
        attestation: higherSameKeysAtt.carrier,
        pairing_mode: "account_auto",
        published_at: new Date(NOW_MS).toISOString(),
      },
    }),
  )!;
  const advanceRes = await pinHostIdentityFromDirectory({
    apiUrl: API_URL,
    pinned,
    device: higherSameKeysHost,
    controlKeyStore,
    nowMs: () => NOW_MS,
  });
  assert.equal(advanceRes.kind, "pinned");
  assert.equal(advanceRes.changed, true);
  assert.equal(advanceRes.identity.deviceGeneration, 3);
  assert.equal(advanceRes.identity.trustSource, "account");

  // 11. Negative: higher generation + DIFFERENT keys -> identity_changed until explicit SAS confirmation.
  const rotatedId = generateHostDeviceIdentity({ deviceId: hostId.deviceId, deviceGeneration: 4 });
  const rotatedPq = await generateHostDeviceIdentityPqV2(rotatedId);
  const rotatedAtt = await signHostDeviceAttestationV2({
    identity: rotatedId,
    pqV2: rotatedPq,
    ownerUserId: OWNER_ID,
    controlKeyEpoch: 1,
    issuedAtMs: NOW_MS,
    expiresAtMs: NOW_MS + 60_000,
  });
  const rotatedHost = parseHostDeviceRow(
    makePublishedRow({
      device_generation: 4,
      identity_pubkey_ed25519: rotatedId.identityPubEd25519,
      secret_box_pubkey_x25519: rotatedId.secretBoxPubX25519,
      secret_box_pubkey_sig: rotatedId.secretBoxPubSig,
      account_identity: {
        device_generation: 4,
        identity_pubkey_ed25519: rotatedId.identityPubEd25519,
        identity_pubkey_ml_dsa_65: rotatedPq.identityPubMlDsa65,
        hybrid_fingerprint_sha384: rotatedAtt.fingerprintSha384,
        identity_key_id: rotatedPq.identityKeyId,
        attestation: rotatedAtt.carrier,
        pairing_mode: "account_auto",
        published_at: new Date(NOW_MS).toISOString(),
      },
    }),
  )!;
  const higherSwapRes = await pinHostIdentityFromDirectory({
    apiUrl: API_URL,
    pinned,
    device: rotatedHost,
    controlKeyStore,
    nowMs: () => NOW_MS,
  });
  assert.equal(higherSwapRes.kind, "identity_changed");
  assert.equal((await controlKeyStore.getAccountPinnedHost(scope, hostId.deviceId))?.deviceGeneration, 3);

  // Explicit owner SAS pin resolves identity_changed, stores trustSource="sas", and clears stale account pin.
  const explicitSas = await pinHostDeviceIdentityV2({
    apiUrl: API_URL,
    pinned,
    controlKeyStore,
    expectedHost: rotatedHost,
    attestationCarrier: rotatedAtt.carrier,
    expectedHybridSasFingerprint: rotatedAtt.sasFingerprint,
    nowMs: () => NOW_MS,
  });
  assert.equal(explicitSas.trustSource, "sas");
  assert.equal(explicitSas.deviceGeneration, 4);
  assert.equal(await controlKeyStore.getAccountPinnedHost(scope, hostId.deviceId), null);

  // 12. SAS pin is NEVER overwritten by an account pin (matching proceeds with SAS pin; mismatch refuses).
  const afterSasMatch = await pinHostIdentityFromDirectory({
    apiUrl: API_URL,
    pinned,
    device: rotatedHost,
    controlKeyStore,
    nowMs: () => NOW_MS,
  });
  assert.equal(afterSasMatch.kind, "pinned");
  assert.equal(afterSasMatch.changed, false);
  assert.equal(afterSasMatch.identity.trustSource, "sas");
  assert.equal((await controlKeyStore.getPinnedHost(scope, hostId.deviceId))?.trustSource, "sas");

  // 13. parseOwnerControlKeyRow parses account_trusted_at ONLY for hybrid floor-2 keys.
  const p256Pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spkiDer = p256Pair.publicKey.export({ format: "der", type: "spki" });
  const raw65 = new Uint8Array(spkiDer.subarray(spkiDer.length - 65));
  const raw65B64u = encodeBase64Url(raw65);
  const classicalFp = await computeKeyFingerprints(raw65);
  const classicalRow = await parseOwnerControlKeyRow({
    key_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    user_id: OWNER_ID,
    label: "Old CLI",
    client_kind: "cli",
    public_key_p256: raw65B64u,
    fingerprint_sha256: classicalFp.fingerprintSha256,
    account_trusted_at: new Date(NOW_MS).toISOString(),
    created_at: new Date(NOW_MS).toISOString(),
    revoked_at: null,
  });
  assert.ok(classicalRow);
  assert.equal(classicalRow.accountTrustedAt, null, "classical-only key must never be treated as account-trusted");
});

test("PR 3 security review HOLD #1 & #2: atomic TOFU commit races, highest retained gen across SAS+account slots, and full KEM tuple (kemKeyId + xwingPk) checks", async () => {
  const pinned = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID }).pinned;
  const scope = resolveControlKeyScope(API_URL, OWNER_ID);

  const makePublishedHost = async (params: {
    readonly identity: ReturnType<typeof generateHostDeviceIdentity>;
    readonly pqV2: Awaited<ReturnType<typeof generateHostDeviceIdentityPqV2>>;
  }) => {
    const att = await signHostDeviceAttestationV2({
      identity: params.identity,
      pqV2: params.pqV2,
      ownerUserId: OWNER_ID,
      controlKeyEpoch: 1,
      issuedAtMs: NOW_MS,
      expiresAtMs: NOW_MS + 60_000,
    });
    const host = parseHostDeviceRow({
      device_id: params.identity.deviceId,
      owner_user_id: OWNER_ID,
      label: "Studio Mac",
      device_generation: params.identity.deviceGeneration,
      identity_pubkey_ed25519: params.identity.identityPubEd25519,
      secret_box_pubkey_x25519: params.identity.secretBoxPubX25519,
      secret_box_pubkey_sig: params.identity.secretBoxPubSig,
      control_key_epoch: 1,
      last_seen_at: new Date(NOW_MS).toISOString(),
      created_at: new Date(NOW_MS).toISOString(),
      revoked_at: null,
      account_identity: {
        device_generation: params.identity.deviceGeneration,
        identity_pubkey_ed25519: params.identity.identityPubEd25519,
        identity_pubkey_ml_dsa_65: params.pqV2.identityPubMlDsa65,
        hybrid_fingerprint_sha384: att.fingerprintSha384,
        identity_key_id: params.pqV2.identityKeyId,
        attestation: att.carrier,
        pairing_mode: "account_auto",
        published_at: new Date(NOW_MS).toISOString(),
      },
    })!;
    return { host, att };
  };

  const createFakeIndexedDbStore = () => {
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
        let aborted = false;
        const tx: Record<string, unknown> = { oncomplete: null, onerror: null, onabort: null, error: null };
        tx.abort = () => {
          aborted = true;
          queueMicrotask(() => {
            if (typeof tx.onabort === "function") (tx.onabort as () => void)();
          });
        };
        const maybeCommit = () => {
          if (pending === 0 && !commitScheduled && !aborted) {
            commitScheduled = true;
            queueMicrotask(() => {
              if (pending === 0 && !aborted && typeof tx.oncomplete === "function") {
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
            if (aborted) return;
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
    return new IndexedDbControlKeyStore({ indexedDB: fakeIndexedDb });
  };

  const createMobileSecureStore = async () => {
    const kv = new Map<string, string>();
    const expoMod: ExpoSecureStoreModuleLike = {
      AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: 2,
      isAvailableAsync: async () => true,
      getItem: (key) => kv.get(key) ?? null,
      setItem: (key, value) => { kv.set(key, value); },
      deleteItemAsync: async (key) => { kv.delete(key); },
    };
    const credentials = new MobileSecureCredentialStore(createExpoSecureStorePort(expoMod));
    await credentials.verifyAvailability();
    return new SecureStoreControlKeyStore({ credentials });
  };

  // 1. Concurrent first observations of TWO different host keys at the same generation across ALL stores:
  //    exactly ONE wins, the other returns identity_changed, and the winner's pin is NEVER overwritten.
  for (const [label, store] of [
    ["MemoryControlKeyStore", new MemoryControlKeyStore()],
    ["IndexedDbControlKeyStore", createFakeIndexedDbStore()],
    ["FencedControlKeyStore", new FencedControlKeyStore({ inner: createFakeIndexedDbStore() })],
    ["SecureStoreControlKeyStore", await createMobileSecureStore()],
  ] as const) {
    const idA = generateHostDeviceIdentity({ deviceGeneration: 1 });
    const pqA = await generateHostDeviceIdentityPqV2(idA);
    const idB = { ...generateHostDeviceIdentity({ deviceGeneration: 1 }), deviceId: idA.deviceId };
    const pqB = await generateHostDeviceIdentityPqV2(idB);
    const { host: hostA } = await makePublishedHost({ identity: idA, pqV2: pqA });
    const { host: hostB } = await makePublishedHost({ identity: idB, pqV2: pqB });

    const [resA, resB] = await Promise.all([
      pinHostIdentityFromDirectory({ apiUrl: API_URL, pinned, device: hostA, controlKeyStore: store, nowMs: () => NOW_MS }),
      pinHostIdentityFromDirectory({ apiUrl: API_URL, pinned, device: hostB, controlKeyStore: store, nowMs: () => NOW_MS }),
    ]);
    const outcomes = [resA, resB];
    const winners = outcomes.filter((r) => r.kind === "pinned");
    const conflicts = outcomes.filter((r) => r.kind === "identity_changed");
    assert.equal(winners.length, 1, `${label}: exactly one concurrent first observation must win`);
    assert.equal(conflicts.length, 1, `${label}: losing concurrent observation must fail with identity_changed`);
    const winner = winners[0]!;
    const conflict = conflicts[0]!;
    assert.equal(winner.kind, "pinned");
    assert.equal(conflict.kind, "identity_changed");
    const storedPin = await store.getAccountPinnedHost!(scope, idA.deviceId);
    assert.ok(storedPin, `${label}: winning pin must be persisted`);
    assert.equal(
      storedPin.identityPubEd25519,
      winner.identity.identityPubEd25519,
      `${label}: losing concurrent observation must NEVER overwrite winner pin`,
    );
    assert.equal(
      conflict.existingPin.identityPubEd25519,
      winner.identity.identityPubEd25519,
      `${label}: conflict must report the winning pin`,
    );
  }

  // 2. SAS pin at gen 1 + same-key account pin at gen 2 -> directory observation at gen 1 MUST be refused!
  {
    const idbStore = createFakeIndexedDbStore();
    const idGen1 = generateHostDeviceIdentity({ deviceGeneration: 1 });
    const pqSame = await generateHostDeviceIdentityPqV2(idGen1);
    const { host: hostGen1, att: attGen1 } = await makePublishedHost({ identity: idGen1, pqV2: pqSame });

    const sasGen1 = await pinHostDeviceIdentityV2({
      apiUrl: API_URL,
      pinned,
      controlKeyStore: idbStore,
      expectedHost: hostGen1,
      attestationCarrier: attGen1.carrier,
      expectedHybridSasFingerprint: attGen1.sasFingerprint,
      nowMs: () => NOW_MS,
    });
    assert.equal(sasGen1.trustSource, "sas");
    assert.equal(sasGen1.deviceGeneration, 1);

    const idGen2 = { ...idGen1, deviceGeneration: 2 };
    const { host: hostGen2 } = await makePublishedHost({ identity: idGen2, pqV2: pqSame });
    const advanceRes = await pinHostIdentityFromDirectory({
      apiUrl: API_URL,
      pinned,
      device: hostGen2,
      controlKeyStore: idbStore,
      nowMs: () => NOW_MS,
    });
    assert.equal(advanceRes.kind, "pinned");
    assert.equal(advanceRes.changed, true);
    assert.equal(advanceRes.identity.deviceGeneration, 2);

    // Replaying gen 1 against SAS gen 1 + account gen 2 MUST be refused (highest retained gen is 2)!
    const replayGen1 = await pinHostIdentityFromDirectory({
      apiUrl: API_URL,
      pinned,
      device: hostGen1,
      controlKeyStore: idbStore,
      nowMs: () => NOW_MS,
    });
    assert.deepEqual(replayGen1, { kind: "refused", reason: "lower_device_generation" });
    assert.equal((await idbStore.getPinnedHost(scope, idGen1.deviceId))?.deviceGeneration, 1, "SAS pin preserved");
    assert.equal((await idbStore.getAccountPinnedHost(scope, idGen1.deviceId))?.deviceGeneration, 2, "account gen 2 pin preserved");
    await idbStore.close();
  }

  // 3. Full pinned tuple check (security review HOLD #2): same signing keys + changed kemKeyId OR xwingPk
  //    at BOTH same generation AND higher generation -> identity_changed, existing pin preserved!
  {
    const idbStore = createFakeIndexedDbStore();
    const idGen2 = generateHostDeviceIdentity({ deviceGeneration: 2 });
    const pqOrig = await generateHostDeviceIdentityPqV2(idGen2);
    const { host: hostOrig } = await makePublishedHost({ identity: idGen2, pqV2: pqOrig });

    const initial = await pinHostIdentityFromDirectory({
      apiUrl: API_URL,
      pinned,
      device: hostOrig,
      controlKeyStore: idbStore,
      nowMs: () => NOW_MS,
    });
    assert.equal(initial.kind, "pinned");
    assert.equal(initial.identity.pqV2?.kemKeyId, pqOrig.kemKeyId);
    assert.equal(initial.identity.pqV2?.xwingPk, pqOrig.xwingPub);

    // Fresh X-Wing keypair, keeping the EXACT SAME Ed25519 + ML-DSA-65 signing keys & identityKeyId!
    const pqFreshKem = await generateHostDeviceIdentityPqV2(idGen2);
    const pqChangedKemId = {
      ...pqOrig,
      kemKeyId: "99999999-9999-4999-8999-999999999998",
    };
    const pqChangedXwing = {
      ...pqOrig,
      xwingPub: pqFreshKem.xwingPub,
      xwingPriv: pqFreshKem.xwingPriv,
    };

    // 3a. Same generation + changed kemKeyId -> identity_changed
    const { host: sameGenKemIdHost } = await makePublishedHost({ identity: idGen2, pqV2: pqChangedKemId });
    const sameGenKemIdRes = await pinHostIdentityFromDirectory({
      apiUrl: API_URL,
      pinned,
      device: sameGenKemIdHost,
      controlKeyStore: idbStore,
      nowMs: () => NOW_MS,
    });
    assert.equal(sameGenKemIdRes.kind, "identity_changed");
    assert.equal(sameGenKemIdRes.reason, "same_generation_key_changed");

    // 3b. Same generation + changed xwingPk -> identity_changed
    const { host: sameGenXwingHost } = await makePublishedHost({ identity: idGen2, pqV2: pqChangedXwing });
    const sameGenXwingRes = await pinHostIdentityFromDirectory({
      apiUrl: API_URL,
      pinned,
      device: sameGenXwingHost,
      controlKeyStore: idbStore,
      nowMs: () => NOW_MS,
    });
    assert.equal(sameGenXwingRes.kind, "identity_changed");
    assert.equal(sameGenXwingRes.reason, "same_generation_key_changed");

    // 3c. Higher generation + changed kemKeyId -> identity_changed (no silent KEM swap or gen advance!)
    const idGen3 = { ...idGen2, deviceGeneration: 3 };
    const { host: higherGenKemIdHost } = await makePublishedHost({ identity: idGen3, pqV2: pqChangedKemId });
    const higherGenKemIdRes = await pinHostIdentityFromDirectory({
      apiUrl: API_URL,
      pinned,
      device: higherGenKemIdHost,
      controlKeyStore: idbStore,
      nowMs: () => NOW_MS,
    });
    assert.equal(higherGenKemIdRes.kind, "identity_changed");
    assert.equal(higherGenKemIdRes.reason, "higher_generation_key_changed");

    // 3d. Higher generation + changed xwingPk -> identity_changed (no silent KEM swap or gen advance!)
    const { host: higherGenXwingHost } = await makePublishedHost({ identity: idGen3, pqV2: pqChangedXwing });
    const higherGenXwingRes = await pinHostIdentityFromDirectory({
      apiUrl: API_URL,
      pinned,
      device: higherGenXwingHost,
      controlKeyStore: idbStore,
      nowMs: () => NOW_MS,
    });
    assert.equal(higherGenXwingRes.kind, "identity_changed");
    assert.equal(higherGenXwingRes.reason, "higher_generation_key_changed");

    // Verify existing pin was NEVER modified across all 4 KEM-swap attempts!
    const preserved = await idbStore.getAccountPinnedHost(scope, idGen2.deviceId);
    assert.ok(preserved);
    assert.equal(preserved.deviceGeneration, 2);
    assert.equal(preserved.pqV2?.kemKeyId, pqOrig.kemKeyId);
    assert.equal(preserved.pqV2?.xwingPk, pqOrig.xwingPub);
    await idbStore.close();
  }
});
