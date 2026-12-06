/**
 * PQC Slice A: Dark Secret Reply v2 (`commonswarm-secret-box-v2`) client & session-client suite.
 *
 * Covers:
 * 1. Browser-safety hygiene: zero `node:*`, `Buffer`, `localStorage`, or em/en dashes in Slice A modules.
 * 2. Versioned Device Public Bundle v2 parsing/verification, silent independent host KEM key rotation
 *    under the same locally pinned hybrid host identity, and refusal of unpinned identity swaps.
 * 3. Single-use attested per-request recipient key (`PendingSecret.pqRecipientV2`) verification,
 *    strict request_id/owner/device/expiry binding, and refusal to fall back to static KEM or v1.
 * 4. Strict v1 downgrade refusal under v2 pin, persisted floor 2, `device.pqProtocolFloor === 2`,
 *    v2-required profile (`requireV2: true`), missing directory v2 key, and PQ crypto backend failure.
 * 5. Cross-layer seal (`sealSecretBoxV2ForHost` / `sealSecretBoxWithDowngradeGuard`) <-> unseal
 *    (`unsealSecretReplyV2`) with fresh encapsulation per reply, legacy v1 compatibility preserved,
 *    async input-snapshot hardening, and plaintext sentinel opacity.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import {
  generateHostDeviceIdentity,
  generateHostDeviceIdentityPqV2,
  signHostDeviceAttestationV2,
} from "../../src/host/broker/crypto.ts";
import {
  MemoryControlKeyStore,
  PQ_PROTOCOL_FLOOR_HYBRID_V2,
  PQ_PROTOCOL_FLOOR_LEGACY,
  SECRET_REPLY_V2_DEFAULT_KEM_SUITE,
  SessionClientError,
  buildDevicePublicBundleV2FromAttestation,
  parseHostDeviceRow,
  pinHostDeviceIdentity,
  pinHostDeviceIdentityV2,
  pqDecodeBase64Url,
  pqEncodeBase64Url,
  resolveControlKeyScope,
  resolveHostSecretReplyMode,
  sealSecretBoxV2ForHost,
  sealSecretBoxWithDowngradeGuard,
  unsealSecretReplyV2,
  verifyDevicePublicBundleV2,
  verifyHostRecipientForSecretReplyV2,
  webCryptoPqProvider,
  xwingGenerateKeyPair,
  type DevicePublicBundleV2,
  type HostDeviceDescriptor,
  type PendingSecret,
  type PendingSecretSingleUseRecipientV2,
  type PqCryptoProvider,
  type SecretBoxV2Envelope,
} from "../packages/session-client/src/index.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";

const API_URL = "https://api.commonswarm.test";
const OWNER_ID = "11111111-1111-4111-8111-111111111111";
const WORKSPACE_ID = "22222222-2222-4222-8222-222222222222";
const BINDING_ID = "88888888-8888-4888-8888-888888888888";
const THREAD_ID = "thr-client-slice-a-1";
const SENDER_KEY_ID = "55555555-5555-4555-8555-555555555555";
const PINNED_CTX: PinnedAccountContext = {
  userId: OWNER_ID,
  workspaceId: WORKSPACE_ID,
  generation: 1,
  isCurrent: () => true,
};

async function createHostFixture(nowMs = 1_760_000_000_000) {
  const identity = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const pqV2 = await generateHostDeviceIdentityPqV2(identity);
  const signed = await signHostDeviceAttestationV2({
    identity,
    pqV2,
    ownerUserId: OWNER_ID,
    controlKeyEpoch: 1,
    issuedAtMs: nowMs,
    expiresAtMs: nowMs + 15 * 60 * 1000,
  });
  const bundle = buildDevicePublicBundleV2FromAttestation({
    carrier: signed.carrier,
    fingerprintSha384: signed.fingerprintSha384,
  });
  const directoryRow = {
    device_id: identity.deviceId,
    owner_user_id: OWNER_ID,
    label: "Host A",
    device_generation: identity.deviceGeneration,
    identity_pubkey_ed25519: identity.identityPubEd25519,
    secret_box_pubkey_x25519: identity.secretBoxPubX25519,
    secret_box_pubkey_sig: identity.secretBoxPubSig,
    control_key_epoch: 1,
    last_seen_at: new Date(nowMs).toISOString(),
    revoked_at: null,
    pq_protocol_floor: 2,
    pq_suite: "ed25519+ml-dsa-65",
    pq_identity_key_id: pqV2.identityKeyId,
    pq_identity_pubkey_ml_dsa_65: pqV2.identityPubMlDsa65,
    pq_kem_key_id: pqV2.kemKeyId,
    pq_kem_pubkey_xwing: pqV2.xwingPub,
    pq_hybrid_fingerprint_sha384: pqV2.hybridFingerprintSha384,
    pq_device_attestation_v2: signed.carrier,
    pq_device_public_bundle_v2: bundle,
  };
  const device = parseHostDeviceRow(directoryRow);
  assert.ok(device, "parseHostDeviceRow must parse valid v2 host row");
  return { identity, pqV2, signed, bundle, device: device! };
}

test("1. Slice A shared modules contain zero Node-only imports, Buffer refs, localStorage, or em/en dashes", () => {
  const rootDir = resolve(import.meta.dirname, "../..");
  const files = [
    resolve(rootDir, "src/host/broker/secret-reply-v2.ts"),
    resolve(rootDir, "shell/packages/session-client/src/secret-reply-v2.ts"),
  ];
  for (const file of files) {
    const src = readFileSync(file, "utf8");
    assert.doesNotMatch(src, /from\s+["']node:/, `${file} must not import node:*`);
    assert.doesNotMatch(src, /\bBuffer\.(?:from|concat|byteLength|alloc)\b/, `${file} must not rely on Node Buffer`);
    assert.doesNotMatch(src, /\blocalStorage\.(?:getItem|setItem|removeItem|clear)\b/, `${file} must not access localStorage`);
    assert.equal(src.includes("\u2014"), false, `${file} must not contain em dashes`);
    assert.equal(src.includes("\u2013"), false, `${file} must not contain en dashes`);
  }
});

test("2. Host directory v2 bundle parsing, silent KEM rotation under pinned hybrid identity, and refusal of unpinned identity swaps", async () => {
  const nowMs = 1_760_000_000_000;
  const host = await createHostFixture(nowMs);
  const store = new MemoryControlKeyStore();
  const pinnedHost = await pinHostDeviceIdentityV2({
    apiUrl: API_URL,
    pinned: PINNED_CTX,
    controlKeyStore: store,
    attestationCarrier: host.signed.carrier,
    expectedHybridSasFingerprint: host.signed.sasFingerprint,
    nowMs: () => nowMs,
  });

  // Initial host bundle verifies and seals cleanly.
  const verified1 = await verifyHostRecipientForSecretReplyV2({
    pinnedHost,
    ownerUserId: OWNER_ID,
    device: host.device,
    requestId: "req-rot-1",
    nowMs,
  });
  assert.equal(verified1.kind, "host_kem");
  assert.equal(verified1.kemKeyId, host.pqV2.kemKeyId);

  // Rotate host KEM key independently of host hybrid identity -> verifies silently against the SAME pin!
  const rotatedKemPair = xwingGenerateKeyPair();
  const rotatedKemId = "kem2-rotated-independent-2";
  const rotatedAtt = await signHostDeviceAttestationV2({
    identity: host.identity,
    pqV2: {
      ...host.pqV2,
      kemKeyId: rotatedKemId,
      xwingPub: pqEncodeBase64Url(rotatedKemPair.publicKey),
    },
    ownerUserId: OWNER_ID,
    controlKeyEpoch: 2,
    issuedAtMs: nowMs + 60_000,
    expiresAtMs: nowMs + 16 * 60 * 1000,
  });
  const rotatedBundle: DevicePublicBundleV2 = buildDevicePublicBundleV2FromAttestation({
    carrier: rotatedAtt.carrier,
    fingerprintSha384: rotatedAtt.fingerprintSha384,
  });
  const rotatedDevice: HostDeviceDescriptor = {
    ...host.device,
    controlKeyEpoch: 2,
    pqV2: {
      ...host.device.pqV2!,
      kemKeyId: rotatedKemId,
      xwingPk: pqEncodeBase64Url(rotatedKemPair.publicKey),
      attestationCarrier: rotatedAtt.carrier,
      devicePublicBundleV2: rotatedBundle,
    },
  };

  const sealedRotated = await sealSecretBoxV2ForHost({
    pinnedHost,
    ownerUserId: OWNER_ID,
    workspaceId: WORKSPACE_ID,
    device: rotatedDevice,
    controlKeyEpoch: 2,
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    threadId: THREAD_ID,
    requestId: "req-rot-2",
    senderKeyId: SENDER_KEY_ID,
    values: { token: "rotated-kem-secret" },
    nowMs: nowMs + 60_000,
  });
  assert.equal(sealedRotated.kem_key_id, rotatedKemId);

  const unsealedRotated = await unsealSecretReplyV2({
    envelope: sealedRotated,
    context: {
      suite: SECRET_REPLY_V2_DEFAULT_KEM_SUITE,
      owner_user_id: OWNER_ID,
      workspace_id: WORKSPACE_ID,
      device_id: host.identity.deviceId,
      device_generation: 1,
      control_key_epoch: 2,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      thread_id: THREAD_ID,
      request_id: "req-rot-2",
      sender_key_id: SENDER_KEY_ID,
      kem_key_id: rotatedKemId,
      recipient_public_key: rotatedKemPair.publicKey,
    },
    recipientSecretKey: rotatedKemPair.secretKey,
  });
  assert.deepEqual(unsealedRotated.values, { token: "rotated-kem-secret" });

  // Swapping the host's hybrid identity WITHOUT owner re-pinning MUST FAIL CLOSED!
  const imposterPqV2 = await generateHostDeviceIdentityPqV2(host.identity);
  const imposterAtt = await signHostDeviceAttestationV2({
    identity: host.identity,
    pqV2: imposterPqV2,
    ownerUserId: OWNER_ID,
    controlKeyEpoch: 2,
    issuedAtMs: nowMs + 60_000,
    expiresAtMs: nowMs + 16 * 60 * 1000,
  });
  const imposterBundle = buildDevicePublicBundleV2FromAttestation({
    carrier: imposterAtt.carrier,
    fingerprintSha384: imposterAtt.fingerprintSha384,
  });
  const imposterDevice: HostDeviceDescriptor = {
    ...host.device,
    pqV2: {
      v: 2,
      suite: "ed25519+ml-dsa-65",
      identityKeyId: imposterPqV2.identityKeyId,
      identityMlDsa65Pk: imposterPqV2.identityPubMlDsa65,
      kemKeyId: imposterPqV2.kemKeyId,
      xwingPk: imposterPqV2.xwingPub,
      hybridFingerprintSha384: imposterPqV2.hybridFingerprintSha384,
      attestationCarrier: imposterAtt.carrier,
      devicePublicBundleV2: imposterBundle,
    },
  };
  await assert.rejects(
    () =>
      sealSecretBoxV2ForHost({
        pinnedHost,
        ownerUserId: OWNER_ID,
        workspaceId: WORKSPACE_ID,
        device: imposterDevice,
        controlKeyEpoch: 2,
        bindingId: BINDING_ID,
        bindingEpoch: 1,
        threadId: THREAD_ID,
        requestId: "req-imposter",
        senderKeyId: SENDER_KEY_ID,
        values: { token: "never-seal-to-unpinned-identity" },
        nowMs: nowMs + 60_000,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "pq_attestation_failed",
  );

  // Tampered outer bundle field disagreeing with inner attestation MUST FAIL CLOSED!
  const spoofedBundle = {
    ...rotatedBundle,
    kem_key_id: "kem2-spoofed-outer",
  };
  const checkSpoofed = await verifyDevicePublicBundleV2({
    bundle: spoofedBundle,
    expectedOwnerUserId: OWNER_ID,
    expectedDeviceId: host.identity.deviceId,
    nowMs: nowMs + 60_000,
  });
  assert.equal(checkSpoofed.ok, false);
});

test("3. Single-use attested recipient key in PendingSecret: verifies, seals, and refuses downgrade/mismatch", async () => {
  const nowMs = 1_760_000_000_000;
  const host = await createHostFixture(nowMs);
  const store = new MemoryControlKeyStore();
  const pinnedHost = await pinHostDeviceIdentityV2({
    apiUrl: API_URL,
    pinned: PINNED_CTX,
    controlKeyStore: store,
    attestationCarrier: host.signed.carrier,
    expectedHybridSasFingerprint: host.signed.sasFingerprint,
    nowMs: () => nowMs,
  });

  const singleUsePair = xwingGenerateKeyPair();
  const singleUseKemId = "sru-client-test-1";
  const reqId = "req-single-use-client-1";
  const suAtt = await signHostDeviceAttestationV2({
    identity: host.identity,
    pqV2: {
      ...host.pqV2,
      kemKeyId: singleUseKemId,
      xwingPub: pqEncodeBase64Url(singleUsePair.publicKey),
    },
    ownerUserId: OWNER_ID,
    controlKeyEpoch: 1,
    issuedAtMs: nowMs,
    expiresAtMs: nowMs + 60_000,
  });
  const suRecipient: PendingSecretSingleUseRecipientV2 = {
    v: 2,
    suite: SECRET_REPLY_V2_DEFAULT_KEM_SUITE,
    request_id: reqId,
    kem_key_id: singleUseKemId,
    xwing_pk: pqEncodeBase64Url(singleUsePair.publicKey),
    issued_at_ms: String(nowMs),
    expires_at_ms: String(nowMs + 60_000),
    attestation: suAtt.carrier,
  };
  const pendingSecret: PendingSecret = {
    requestId: reqId,
    label: "Single-Use Prompt",
    reason: "Per-request forward secrecy",
    delivery: "secretRef",
    fields: [{ name: "pass", label: "Pass", secret: true }],
    recipientUserId: OWNER_ID,
    createdAt: new Date(nowMs).toISOString(),
    pqRecipientV2: suRecipient,
  };

  // Seals specifically to the single-use key (NOT the static host KEM key!).
  const sealed = await sealSecretBoxWithDowngradeGuard({
    pinnedHost,
    persistedFloor: PQ_PROTOCOL_FLOOR_HYBRID_V2,
    ownerUserId: OWNER_ID,
    workspaceId: WORKSPACE_ID,
    device: host.device,
    pendingSecret,
    controlKeyEpoch: 1,
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    threadId: THREAD_ID,
    requestId: reqId,
    senderKeyId: SENDER_KEY_ID,
    values: { pass: "single-use-client-secret" },
    nowMs,
  });
  assert.equal("v" in sealed && sealed.v === 2, true);
  assert.equal((sealed as SecretBoxV2Envelope).kem_key_id, singleUseKemId);

  const decrypted = await unsealSecretReplyV2({
    envelope: sealed as SecretBoxV2Envelope,
    context: {
      suite: SECRET_REPLY_V2_DEFAULT_KEM_SUITE,
      owner_user_id: OWNER_ID,
      workspace_id: WORKSPACE_ID,
      device_id: host.identity.deviceId,
      device_generation: 1,
      control_key_epoch: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      thread_id: THREAD_ID,
      request_id: reqId,
      sender_key_id: SENDER_KEY_ID,
      kem_key_id: singleUseKemId,
      recipient_public_key: singleUsePair.publicKey,
    },
    recipientSecretKey: singleUsePair.secretKey,
  });
  assert.deepEqual(decrypted.values, { pass: "single-use-client-secret" });

  // Expired single-use recipient MUST fail closed (NEVER fall back to host rotating KEM key or v1!).
  await assert.rejects(
    () =>
      sealSecretBoxWithDowngradeGuard({
        pinnedHost,
        persistedFloor: PQ_PROTOCOL_FLOOR_HYBRID_V2,
        ownerUserId: OWNER_ID,
        workspaceId: WORKSPACE_ID,
        device: host.device,
        pendingSecret,
        controlKeyEpoch: 1,
        bindingId: BINDING_ID,
        bindingEpoch: 1,
        threadId: THREAD_ID,
        requestId: reqId,
        senderKeyId: SENDER_KEY_ID,
        values: { pass: "must-not-fallback" },
        nowMs: nowMs + 120_000,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "pq_attestation_failed",
  );

  // Wrong request_id on single-use recipient MUST fail closed!
  await assert.rejects(
    () =>
      sealSecretBoxWithDowngradeGuard({
        pinnedHost,
        persistedFloor: PQ_PROTOCOL_FLOOR_HYBRID_V2,
        ownerUserId: OWNER_ID,
        workspaceId: WORKSPACE_ID,
        device: host.device,
        pendingSecret,
        controlKeyEpoch: 1,
        bindingId: BINDING_ID,
        bindingEpoch: 1,
        threadId: THREAD_ID,
        requestId: "req-different-id",
        senderKeyId: SENDER_KEY_ID,
        values: { pass: "must-not-transplant" },
        nowMs,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "pq_attestation_failed",
  );
});

test("4. Strict v1 downgrade refusal under v2 pin / v2-required profile (missing directory key & crypto backend failure) + legacy v1 compat", async () => {
  const nowMs = 1_760_000_000_000;
  const host = await createHostFixture(nowMs);
  const store = new MemoryControlKeyStore();
  const scope = resolveControlKeyScope(API_URL, OWNER_ID);

  // A. Legacy v1 pin WITHOUT requireV2 stays on v1 cleanly (zero v1 regressions).
  const legacyDevice: HostDeviceDescriptor = {
    ...host.device,
    pqProtocolFloor: undefined,
    pqV2: undefined,
  };
  const legacyPin = await pinHostDeviceIdentity({
    apiUrl: API_URL,
    pinned: PINNED_CTX,
    device: legacyDevice,
    controlKeyStore: store,
    expectedSasFingerprint: host.identity.identitySasFingerprint,
    nowMs: () => nowMs,
  });
  assert.equal(resolveHostSecretReplyMode({ pinnedHost: legacyPin, persistedFloor: PQ_PROTOCOL_FLOOR_LEGACY }), "v1");
  const v1Sealed = await sealSecretBoxWithDowngradeGuard({
    pinnedHost: legacyPin,
    persistedFloor: PQ_PROTOCOL_FLOOR_LEGACY,
    requireV2: false,
    ownerUserId: OWNER_ID,
    workspaceId: WORKSPACE_ID,
    device: legacyDevice,
    controlKeyEpoch: 1,
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    threadId: THREAD_ID,
    requestId: "req-legacy-v1-ok",
    senderKeyId: SENDER_KEY_ID,
    values: { k: "legacy-v1-works" },
    nowMs,
  });
  assert.equal("eph_pub" in v1Sealed, true);

  // B. Legacy v1 pin WITH v2-required profile (`requireV2: true`) MUST REFUSE v1!
  await assert.rejects(
    () =>
      sealSecretBoxWithDowngradeGuard({
        pinnedHost: legacyPin,
        persistedFloor: PQ_PROTOCOL_FLOOR_LEGACY,
        requireV2: true,
        ownerUserId: OWNER_ID,
        workspaceId: WORKSPACE_ID,
        device: legacyDevice,
        controlKeyEpoch: 1,
        bindingId: BINDING_ID,
        bindingEpoch: 1,
        threadId: THREAD_ID,
        requestId: "req-require-v2-refuses-v1",
        senderKeyId: SENDER_KEY_ID,
        values: { k: "never-v1" },
        nowMs,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "protocol_downgrade_refused",
  );

  // C. Upgrade to v2 pin -> directory omitting `pqV2` MUST REFUSE v1!
  const v2Pin = await pinHostDeviceIdentityV2({
    apiUrl: API_URL,
    pinned: PINNED_CTX,
    controlKeyStore: store,
    attestationCarrier: host.signed.carrier,
    expectedHybridSasFingerprint: host.signed.sasFingerprint,
    nowMs: () => nowMs,
  });
  const persistedFloor = await store.getHostProtocolFloor(scope, host.identity.deviceId);
  assert.equal(persistedFloor, PQ_PROTOCOL_FLOOR_HYBRID_V2);

  await assert.rejects(
    () =>
      sealSecretBoxWithDowngradeGuard({
        pinnedHost: v2Pin,
        persistedFloor,
        ownerUserId: OWNER_ID,
        workspaceId: WORKSPACE_ID,
        device: legacyDevice, // directory omits pqV2 completely!
        controlKeyEpoch: 1,
        bindingId: BINDING_ID,
        bindingEpoch: 1,
        threadId: THREAD_ID,
        requestId: "req-dir-omits-v2",
        senderKeyId: SENDER_KEY_ID,
        values: { k: "never-downgrade" },
        nowMs,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "protocol_downgrade_refused",
  );

  // D. Directory omits attestationCarrier -> MUST REFUSE v1!
  const strippedAttDevice: HostDeviceDescriptor = {
    ...host.device,
    pqV2: {
      ...host.device.pqV2!,
      attestationCarrier: null,
      devicePublicBundleV2: null,
    },
  };
  await assert.rejects(
    () =>
      sealSecretBoxWithDowngradeGuard({
        pinnedHost: v2Pin,
        persistedFloor,
        ownerUserId: OWNER_ID,
        workspaceId: WORKSPACE_ID,
        device: strippedAttDevice,
        controlKeyEpoch: 1,
        bindingId: BINDING_ID,
        bindingEpoch: 1,
        threadId: THREAD_ID,
        requestId: "req-dir-omits-attestation",
        senderKeyId: SENDER_KEY_ID,
        values: { k: "never-downgrade" },
        nowMs,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "protocol_downgrade_refused",
  );

  // E. Native / WebCrypto PQ backend failure under v2 pin MUST fail closed and NEVER fall back to v1!
  const failingPqProviders: ReadonlyArray<{ readonly name: string; readonly provider: PqCryptoProvider }> = [
    {
      name: "aes256GcmEncrypt failure",
      provider: {
        ...webCryptoPqProvider,
        async aes256GcmEncrypt() {
          throw new Error("Simulated native AEAD backend unavailable");
        },
      },
    },
    {
      name: "hkdfSha384 failure",
      provider: {
        ...webCryptoPqProvider,
        async hkdfSha384() {
          throw new Error("Simulated native HKDF backend unavailable");
        },
      },
    },
    {
      name: "verifyEd25519 failure",
      provider: {
        ...webCryptoPqProvider,
        async verifyEd25519() {
          throw new Error("Simulated native Ed25519 backend unavailable");
        },
      },
    },
  ];
  for (const tc of failingPqProviders) {
    await assert.rejects(
      () =>
        sealSecretBoxWithDowngradeGuard({
          pinnedHost: v2Pin,
          persistedFloor,
          ownerUserId: OWNER_ID,
          workspaceId: WORKSPACE_ID,
          device: host.device,
          controlKeyEpoch: 1,
          bindingId: BINDING_ID,
          bindingEpoch: 1,
          threadId: THREAD_ID,
          requestId: "req-crypto-fail",
          senderKeyId: SENDER_KEY_ID,
          values: { k: "must-fail-closed" },
          nowMs,
          pqProvider: tc.provider,
        }),
      (err: unknown) => err instanceof SessionClientError,
      `Backend failure (${tc.name}) must fail closed with SessionClientError and never fall back to v1`,
    );
  }
});

test("5. Client async-hardening snapshot & plaintext sentinel opacity across envelopes and errors", async () => {
  const nowMs = 1_760_000_000_000;
  const host = await createHostFixture(nowMs);
  const store = new MemoryControlKeyStore();
  const v2Pin = await pinHostDeviceIdentityV2({
    apiUrl: API_URL,
    pinned: PINNED_CTX,
    controlKeyStore: store,
    attestationCarrier: host.signed.carrier,
    expectedHybridSasFingerprint: host.signed.sasFingerprint,
    nowMs: () => nowMs,
  });

  const SENTINEL = "CS_CLIENT_SLICE_A_SENTINEL_8b6d1e9a";
  const mutableValues: Record<string, string> = { api_token: SENTINEL };
  const mutatingProvider: PqCryptoProvider = {
    ...webCryptoPqProvider,
    async sha384(data) {
      // Mutate caller's object mid-await; sealed plaintext must retain entry snapshot!
      mutableValues.api_token = "mutated-mid-await";
      return webCryptoPqProvider.sha384(data);
    },
  };

  const env1 = await sealSecretBoxV2ForHost(
    {
      pinnedHost: v2Pin,
      ownerUserId: OWNER_ID,
      workspaceId: WORKSPACE_ID,
      device: host.device,
      controlKeyEpoch: 1,
      bindingId: BINDING_ID,
      bindingEpoch: 1,
      threadId: THREAD_ID,
      requestId: "req-sentinel-client-1",
      senderKeyId: SENDER_KEY_ID,
      values: mutableValues,
      nowMs,
    },
    mutatingProvider,
  );
  // Restore sentinel for a second seal to confirm fresh X-Wing encapsulation per reply.
  const env2 = await sealSecretBoxV2ForHost({
    pinnedHost: v2Pin,
    ownerUserId: OWNER_ID,
    workspaceId: WORKSPACE_ID,
    device: host.device,
    controlKeyEpoch: 1,
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    threadId: THREAD_ID,
    requestId: "req-sentinel-client-1",
    senderKeyId: SENDER_KEY_ID,
    values: { api_token: SENTINEL },
    nowMs,
  });

  assert.notEqual(env1.kem_ct, env2.kem_ct);
  assert.notEqual(env1.nonce, env2.nonce);
  assert.notEqual(env1.ciphertext, env2.ciphertext);
  assert.equal(JSON.stringify(env1).includes(SENTINEL), false);
  assert.equal(JSON.stringify(env2).includes(SENTINEL), false);

  const decrypted = await unsealSecretReplyV2({
    envelope: env1,
    context: {
      suite: SECRET_REPLY_V2_DEFAULT_KEM_SUITE,
      owner_user_id: OWNER_ID,
      workspace_id: WORKSPACE_ID,
      device_id: host.identity.deviceId,
      device_generation: 1,
      control_key_epoch: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      thread_id: THREAD_ID,
      request_id: "req-sentinel-client-1",
      sender_key_id: SENDER_KEY_ID,
      kem_key_id: host.pqV2.kemKeyId,
      recipient_public_key: pqDecodeBase64Url(host.pqV2.xwingPub, { exactBytes: 1216 }),
    },
    recipientSecretKey: pqDecodeBase64Url(host.pqV2.xwingPriv, { exactBytes: 32 }),
  });
  assert.deepEqual(decrypted.values, { api_token: SENTINEL });
});
