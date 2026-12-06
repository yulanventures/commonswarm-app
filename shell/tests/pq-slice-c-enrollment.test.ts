/**
 * PQC Slice C (Dark Hybrid Enrollment & Hybrid Signatures) client & protocol test suite.
 *
 * Covers:
 * - Role-specific hybrid suites (`host`/`delegated`: `ed25519+ml-dsa-65`; `owner`: `ecdsa-p256+ml-dsa-65`,
 *   with `ed25519+ml-dsa-65` allowed ONLY for explicitly opted-in existing Ed25519 owner profiles)
 * - Separate v1 and v2 device bundle parsers; rejection of unknown suites, missing components,
 *   cross-version confusion, duplicate JSON keys, and unpaired UTF-16 surrogates
 * - Enrollment Proof of Possession v2 (`commonswarm-enrollment-pop-v2`) bound to fresh challenge
 *   and owner identity (verifying BOTH classical + ML-DSA-65 signatures)
 * - Hybrid SAS / SHA-384 fingerprint committing to BOTH component public keys AND role
 * - Legacy v1 pinning (`legacyPin: true`, `protocolFloor: 1`), explicit v2 upgrade via
 *   `pinHostDeviceIdentityV2`, refusal of v1-only pin upgrades, and monotonic protocol floor `2`
 *   surviving `deletePinnedHost` / unpin
 * - Dark v2 owner & delegated command verification, empty grant field isolation, and device-scope
 *   binding sentinel (`binding_id = "-"`, `binding_epoch = 0`)
 */
import assert from "node:assert/strict";
import { createPrivateKey, randomBytes, randomUUID, sign as nodeSign } from "node:crypto";
import { test } from "node:test";
import {
  generateDelegatedLeadKeyHybridV2,
  generateHostDeviceIdentity,
  generateHostDeviceIdentityPqV2,
  generateOwnerControlKeyHybridEd25519V2,
  generateOwnerControlKeyHybridP256V2,
  signHostDeviceAttestationV2,
  type HybridControlKeyPairV2,
} from "../../src/host/broker/crypto.ts";
import {
  MemoryControlKeyStore,
  PQ_DEVICE_SCOPE_BINDING_SENTINEL,
  PQ_PROTOCOL_FLOOR_HYBRID_V2,
  PQ_PROTOCOL_FLOOR_LEGACY,
  PqCryptoError,
  SessionClientError,
  assertMonotonicProtocolFloor,
  computeKeyFingerprints,
  decodeBase64Url,
  isPqSigSuiteAllowedForRolePolicy,
  mlDsa65GenerateKeyPair,
  parseDelegatedCommandV2CarrierJson,
  parseDeviceAttestationV2CarrierJson,
  parseDevicePublicBundleV1,
  parseEnrollmentPopV2CarrierJson,
  parseHostDeviceRow,
  parseOwnerCommandV2CarrierJson,
  parseOwnerControlKeyRow,
  pinHostDeviceIdentity,
  pinHostDeviceIdentityV2,
  pqComputeHybridKeyFingerprint,
  pqDecodeBase64Url,
  pqEncodeBase64Url,
  pqUtf8Encode,
  resolveControlKeyScope,
  resolvePinnedHostProtocolFloor,
  signDelegatedCommandV2,
  signEnrollmentPopV2,
  signOwnerCommandV2,
  signOwnerCommandV2Envelope,
  verifyDelegatedCommandV2,
  verifyDeviceAttestationV2,
  verifyEnrollmentPopV2,
  verifyOwnerCommandV2,
  type HostDeviceDescriptor,
} from "../packages/session-client/src/index.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";

const API_URL = "https://api.commonswarm.test";
const OWNER_USER_ID = "11111111-1111-4111-8111-111111111111";
const WORKSPACE_ID = "22222222-2222-4222-8222-222222222222";
const PINNED_CTX: PinnedAccountContext = {
  userId: OWNER_USER_ID,
  workspaceId: WORKSPACE_ID,
  generation: 1,
  isCurrent: () => true,
};

function makeHybridSigner(key: HybridControlKeyPairV2): {
  signClassical: (message: Uint8Array) => Uint8Array;
  mlDsa65SecretKeyBytes: Uint8Array;
} {
  const privKey = createPrivateKey({ key: key.privateKeyJwk, format: "jwk" });
  const mlDsa65SecretKeyBytes = pqDecodeBase64Url(key.mlDsa65SecretKey, { exactBytes: 4032 });
  return {
    signClassical: (message: Uint8Array) => {
      if (key.algorithm === "ecdsa-p256") {
        return new Uint8Array(
          nodeSign("sha256", message, { key: privKey, dsaEncoding: "ieee-p1363" }),
        );
      }
      return new Uint8Array(nodeSign(null, message, privKey));
    },
    mlDsa65SecretKeyBytes,
  };
}

test("1. Role-specific suite policy and hybrid SHA-384 fingerprint / SAS role binding", async () => {
  // Host & delegated ONLY permit ed25519+ml-dsa-65.
  assert.equal(isPqSigSuiteAllowedForRolePolicy("host", "ed25519+ml-dsa-65"), true);
  assert.equal(isPqSigSuiteAllowedForRolePolicy("host", "ecdsa-p256+ml-dsa-65"), false);
  assert.equal(isPqSigSuiteAllowedForRolePolicy("delegated", "ed25519+ml-dsa-65"), true);
  assert.equal(isPqSigSuiteAllowedForRolePolicy("delegated", "ecdsa-p256+ml-dsa-65"), false);

  // Hardware owner defaults to ecdsa-p256+ml-dsa-65; ed25519+ml-dsa-65 ONLY when existing profile flag is set.
  assert.equal(isPqSigSuiteAllowedForRolePolicy("owner", "ecdsa-p256+ml-dsa-65"), true);
  assert.equal(isPqSigSuiteAllowedForRolePolicy("owner", "ed25519+ml-dsa-65"), false);
  assert.equal(
    isPqSigSuiteAllowedForRolePolicy("owner", "ed25519+ml-dsa-65", {
      allowExistingEd25519OwnerProfile: true,
    }),
    true,
  );
  assert.equal(isPqSigSuiteAllowedForRolePolicy("owner", "unknown-suite"), false);

  // Hybrid fingerprint and SAS commit to BOTH component public keys AND role.
  const edPair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const edPk = new Uint8Array(await crypto.subtle.exportKey("raw", edPair.publicKey));
  const dsaA = mlDsa65GenerateKeyPair();
  const dsaB = mlDsa65GenerateKeyPair();

  const fpHost = await pqComputeHybridKeyFingerprint({
    role: "host",
    suite: "ed25519+ml-dsa-65",
    classicalPublicKey: edPk,
    mlDsa65PublicKey: dsaA.publicKey,
  });
  const fpDelegated = await pqComputeHybridKeyFingerprint({
    role: "delegated",
    suite: "ed25519+ml-dsa-65",
    classicalPublicKey: edPk,
    mlDsa65PublicKey: dsaA.publicKey,
  });
  const fpOwner = await pqComputeHybridKeyFingerprint({
    role: "owner",
    suite: "ed25519+ml-dsa-65",
    classicalPublicKey: edPk,
    mlDsa65PublicKey: dsaA.publicKey,
  });
  const fpDifferentPq = await pqComputeHybridKeyFingerprint({
    role: "host",
    suite: "ed25519+ml-dsa-65",
    classicalPublicKey: edPk,
    mlDsa65PublicKey: dsaB.publicKey,
  });

  assert.notEqual(fpHost.fingerprintSha384, fpDelegated.fingerprintSha384);
  assert.notEqual(fpHost.fingerprintSha384, fpOwner.fingerprintSha384);
  assert.notEqual(fpDelegated.fingerprintSha384, fpOwner.fingerprintSha384);
  assert.notEqual(fpHost.fingerprintSha384, fpDifferentPq.fingerprintSha384);
  assert.notEqual(fpHost.sasFingerprint, fpDifferentPq.sasFingerprint);
  assert.match(fpHost.fingerprintSha384, /^[0-9a-f]{96}$/);
  assert.match(fpHost.sasFingerprint, /^[0-9a-f]{4}(?::[0-9a-f]{4}){7}$/);
});

test("2. Separate v1 and v2 device bundle parsers fail closed on cross-version, duplicate JSON keys, and unpaired surrogates", async () => {
  const hostV1 = generateHostDeviceIdentity({ deviceId: randomUUID(), deviceGeneration: 1 });
  const hostV2 = await generateHostDeviceIdentityPqV2(hostV1);
  const nowMs = Date.now();
  const signedAtt = await signHostDeviceAttestationV2({
    identity: hostV1,
    pqV2: hostV2,
    ownerUserId: OWNER_USER_ID,
    controlKeyEpoch: 1,
    issuedAtMs: nowMs,
    expiresAtMs: nowMs + 60_000,
  });

  // v1 parser accepts v1 bundle and explicitly marks legacy: true.
  const rawV1Bundle = {
    device_id: hostV1.deviceId,
    device_generation: hostV1.deviceGeneration,
    identity_pubkey_ed25519: hostV1.identityPubEd25519,
    secret_box_pubkey_x25519: hostV1.secretBoxPubX25519,
    secret_box_pubkey_sig: hostV1.secretBoxPubSig,
  };
  const parsedV1 = parseDevicePublicBundleV1(rawV1Bundle);
  assert.equal(parsedV1.v, 1);
  assert.equal(parsedV1.legacy, true);

  // v1 parser rejects v2 carrier fields & v=2.
  assert.throws(
    () => parseDevicePublicBundleV1(signedAtt.carrier),
    (err: unknown) => err instanceof PqCryptoError,
  );
  assert.throws(
    () => parseDevicePublicBundleV1({ ...rawV1Bundle, v: 2 }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_version",
  );

  // v2 parser accepts v2 attestation and rejects v1 bundle, unknown suite, missing signature component,
  // duplicate JSON keys, and unpaired UTF-16 surrogates.
  const validJson = JSON.stringify(signedAtt.carrier);
  const parsedV2 = parseDeviceAttestationV2CarrierJson(validJson);
  assert.equal(parsedV2.attestation.device_id, hostV1.deviceId);

  const verified = await verifyDeviceAttestationV2({
    rawJson: validJson,
    expectedOwnerUserId: OWNER_USER_ID,
    expectedDeviceId: hostV1.deviceId,
    expectedDeviceGeneration: 1,
    nowMs: nowMs + 1000,
  });
  assert.equal(verified.ok, true);

  // Reject v1 object passed to v2 parser.
  assert.throws(
    () => parseDeviceAttestationV2CarrierJson(JSON.stringify(parsedV1)),
    (err: unknown) => err instanceof PqCryptoError,
  );

  // Reject duplicate JSON key.
  const dupJson = validJson.replace('"v":2,', '"v":2,"v":2,');
  assert.throws(
    () => parseDeviceAttestationV2CarrierJson(dupJson),
    (err: unknown) => err instanceof PqCryptoError && err.code === "duplicate_json_key",
  );

  // Reject unpaired UTF-16 surrogate in JSON string.
  const surrogateJson = validJson.replace(hostV2.identityKeyId, `bad-\\ud800-key`);
  assert.throws(
    () => parseDeviceAttestationV2CarrierJson(surrogateJson),
    (err: unknown) => err instanceof PqCryptoError,
  );

  // Reject missing ML-DSA signature component.
  const missingPq = structuredClone(signedAtt.carrier) as unknown as Record<string, unknown>;
  delete (missingPq.signature as Record<string, unknown>).ml_dsa_sig;
  assert.throws(
    () => parseDeviceAttestationV2CarrierJson(JSON.stringify(missingPq)),
    (err: unknown) => err instanceof PqCryptoError,
  );

  // Reject unknown suite.
  const badSuite = { ...signedAtt.carrier, suite: "rsa-2048+ml-dsa-65" };
  assert.throws(
    () => parseDeviceAttestationV2CarrierJson(JSON.stringify(badSuite)),
    (err: unknown) => err instanceof PqCryptoError,
  );

  // Reject tampered classical or tampered ML-DSA-65 signature component.
  const tamperedClassical = structuredClone(signedAtt.carrier);
  const cBytes = pqDecodeBase64Url(tamperedClassical.signature.classical_sig, { exactBytes: 64 });
  cBytes[0] ^= 0xff;
  (tamperedClassical.signature as { classical_sig: string }).classical_sig = pqEncodeBase64Url(cBytes);
  const resBadC = await verifyDeviceAttestationV2({ carrier: tamperedClassical, nowMs: nowMs + 1000 });
  assert.equal(resBadC.ok, false);

  const tamperedPq = structuredClone(signedAtt.carrier);
  const pBytes = pqDecodeBase64Url(tamperedPq.signature.ml_dsa_sig, { exactBytes: 3309 });
  pBytes[0] ^= 0xff;
  (tamperedPq.signature as { ml_dsa_sig: string }).ml_dsa_sig = pqEncodeBase64Url(pBytes);
  const resBadPq = await verifyDeviceAttestationV2({ carrier: tamperedPq, nowMs: nowMs + 1000 });
  assert.equal(resBadPq.ok, false);
});

test("3. Enrollment Proof of Possession v2 verifies BOTH classical and ML-DSA-65 over fresh challenge", async () => {
  const p256Key = await generateOwnerControlKeyHybridP256V2();
  const p256Signer = makeHybridSigner(p256Key);
  const challenge = new Uint8Array(randomBytes(32));
  const nowMs = Date.now();
  const keyId = p256Key.keyId;
  const targetId = randomUUID();

  const signedPop = await signEnrollmentPopV2({
    pop: {
      role: "owner",
      suite: "ecdsa-p256+ml-dsa-65",
      owner_user_id: OWNER_USER_ID,
      target_id: targetId,
      key_id: keyId,
      classical_pk: pqDecodeBase64Url(p256Key.publicKey, { exactBytes: 65 }),
      ml_dsa_pk: pqDecodeBase64Url(p256Key.mlDsa65PublicKey, { exactBytes: 1952 }),
      challenge_nonce: challenge,
      issued_at_ms: nowMs,
      expires_at_ms: nowMs + 60_000,
    },
    signClassical: p256Signer.signClassical,
    mlDsa65SecretKey: p256Signer.mlDsa65SecretKeyBytes,
  });

  const popJson = JSON.stringify(signedPop.carrier);
  parseEnrollmentPopV2CarrierJson(popJson);

  const okRes = await verifyEnrollmentPopV2({
    rawJson: popJson,
    expectedRole: "owner",
    expectedOwnerUserId: OWNER_USER_ID,
    expectedTargetId: targetId,
    expectedKeyId: keyId,
    expectedChallengeNonce: challenge,
    nowMs: nowMs + 1000,
  });
  assert.equal(okRes.ok, true);

  // Wrong challenge nonce fails closed.
  const wrongChallenge = new Uint8Array(challenge);
  wrongChallenge[0] ^= 0x01;
  const badChallengeRes = await verifyEnrollmentPopV2({
    carrier: signedPop.carrier,
    expectedRole: "owner",
    expectedOwnerUserId: OWNER_USER_ID,
    expectedTargetId: targetId,
    expectedKeyId: keyId,
    expectedChallengeNonce: wrongChallenge,
    nowMs: nowMs + 1000,
  });
  assert.equal(badChallengeRes.ok, false);

  // Expired PoP fails closed.
  const expiredRes = await verifyEnrollmentPopV2({
    carrier: signedPop.carrier,
    expectedRole: "owner",
    expectedOwnerUserId: OWNER_USER_ID,
    expectedTargetId: targetId,
    expectedKeyId: keyId,
    expectedChallengeNonce: challenge,
    nowMs: nowMs + 61_000,
  });
  assert.equal(expiredRes.ok, false);

  // Wrong role fails closed (e.g. hardware owner PoP cannot be accepted as delegated role).
  const wrongRoleRes = await verifyEnrollmentPopV2({
    carrier: signedPop.carrier,
    expectedRole: "delegated",
    expectedOwnerUserId: OWNER_USER_ID,
    expectedTargetId: targetId,
    expectedKeyId: keyId,
    expectedChallengeNonce: challenge,
    nowMs: nowMs + 1000,
  });
  assert.equal(wrongRoleRes.ok, false);

  // Ed25519 owner profile PoP rejected unless allowExistingEd25519OwnerProfile=true.
  const edOwner = await generateOwnerControlKeyHybridEd25519V2();
  const edSigner = makeHybridSigner(edOwner);
  await assert.rejects(
    () =>
      signEnrollmentPopV2({
        pop: {
          role: "owner",
          suite: "ed25519+ml-dsa-65",
          owner_user_id: OWNER_USER_ID,
          target_id: targetId,
          key_id: edOwner.keyId,
          classical_pk: pqDecodeBase64Url(edOwner.publicKey, { exactBytes: 32 }),
          ml_dsa_pk: pqDecodeBase64Url(edOwner.mlDsa65PublicKey, { exactBytes: 1952 }),
          challenge_nonce: challenge,
          issued_at_ms: nowMs,
          expires_at_ms: nowMs + 60_000,
        },
        signClassical: edSigner.signClassical,
        mlDsa65SecretKey: edSigner.mlDsa65SecretKeyBytes,
      }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_role_suite",
  );
  const edOwnerPop = await signEnrollmentPopV2({
    pop: {
      role: "owner",
      suite: "ed25519+ml-dsa-65",
      owner_user_id: OWNER_USER_ID,
      target_id: targetId,
      key_id: edOwner.keyId,
      classical_pk: pqDecodeBase64Url(edOwner.publicKey, { exactBytes: 32 }),
      ml_dsa_pk: pqDecodeBase64Url(edOwner.mlDsa65PublicKey, { exactBytes: 1952 }),
      challenge_nonce: challenge,
      issued_at_ms: nowMs,
      expires_at_ms: nowMs + 60_000,
    },
    signClassical: edSigner.signClassical,
    mlDsa65SecretKey: edSigner.mlDsa65SecretKeyBytes,
    allowExistingEd25519OwnerProfile: true,
  });
  const deniedWithoutFlag = await verifyEnrollmentPopV2({
    carrier: edOwnerPop.carrier,
    expectedRole: "owner",
    expectedOwnerUserId: OWNER_USER_ID,
    expectedTargetId: targetId,
    expectedKeyId: edOwner.keyId,
    expectedChallengeNonce: challenge,
    nowMs: nowMs + 1000,
  });
  assert.equal(deniedWithoutFlag.ok, false);
  const allowedWithFlag = await verifyEnrollmentPopV2({
    carrier: edOwnerPop.carrier,
    expectedRole: "owner",
    expectedOwnerUserId: OWNER_USER_ID,
    expectedTargetId: targetId,
    expectedKeyId: edOwner.keyId,
    expectedChallengeNonce: challenge,
    allowExistingEd25519OwnerProfile: true,
    nowMs: nowMs + 1000,
  });
  assert.equal(allowedWithFlag.ok, true);
});

test("4. Monotonic client pin store: legacy v1 pin cannot silently upgrade, and floor 2 rejects all v1 downgrades even after unpin", async () => {
  const store = new MemoryControlKeyStore();
  const scope = resolveControlKeyScope(API_URL, OWNER_USER_ID);
  const deviceId = randomUUID();
  const hostGen1 = generateHostDeviceIdentity({ deviceId, deviceGeneration: 1 });
  const v1Fp = await computeKeyFingerprints(decodeBase64Url(hostGen1.identityPubEd25519)!);

  const deviceV1: HostDeviceDescriptor = {
    deviceId,
    deviceGeneration: 1,
    ownerUserId: OWNER_USER_ID,
    label: "Mac Studio",
    identityPubEd25519: hostGen1.identityPubEd25519,
    secretBoxPubX25519: hostGen1.secretBoxPubX25519,
    secretBoxPubSig: hostGen1.secretBoxPubSig,
    controlKeyEpoch: 1,
    lastSeenAt: null,
  };

  // Step A: Pin legacy v1 device -> explicitly marked legacyPin=true, protocolFloor=1.
  const pinnedV1 = await pinHostDeviceIdentity({
    apiUrl: API_URL,
    pinned: PINNED_CTX,
    device: deviceV1,
    controlKeyStore: store,
    expectedSasFingerprint: v1Fp.sasFingerprint,
  });
  assert.equal(pinnedV1.protocolFloor, PQ_PROTOCOL_FLOOR_LEGACY);
  assert.equal(pinnedV1.legacyPin, true);
  assert.equal(resolvePinnedHostProtocolFloor(pinnedV1), 1);

  // Attempting to pass a v1-only device bundle (no v2 attestation) to pinHostDeviceIdentityV2 fails closed!
  await assert.rejects(
    () =>
      pinHostDeviceIdentityV2({
        apiUrl: API_URL,
        pinned: PINNED_CTX,
        attestationCarrier: deviceV1,
        controlKeyStore: store,
        expectedHybridSasFingerprint: v1Fp.sasFingerprint,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "pq_attestation_failed",
  );
  assert.equal(await store.getHostProtocolFloor(scope, deviceId), 1);

  // Step B: Owner-approved upgrade to v2 (generation 2 with verified hybrid attestation + PoP + hybrid SAS match).
  const hostGen2 = generateHostDeviceIdentity({ deviceId, deviceGeneration: 2 });
  const hostPqV2 = await generateHostDeviceIdentityPqV2(hostGen2);
  const nowMs = Date.now();
  const attV2 = await signHostDeviceAttestationV2({
    identity: hostGen2,
    pqV2: hostPqV2,
    ownerUserId: OWNER_USER_ID,
    controlKeyEpoch: 2,
    issuedAtMs: nowMs,
    expiresAtMs: nowMs + 60_000,
  });
  const hostPopChallenge = new Uint8Array(randomBytes(32));
  const hostEdPriv = createPrivateKey({ key: hostGen2.identityPrivEd25519Jwk, format: "jwk" });
  const hostPop = await signEnrollmentPopV2({
    pop: {
      role: "host",
      suite: "ed25519+ml-dsa-65",
      owner_user_id: OWNER_USER_ID,
      target_id: deviceId,
      key_id: hostPqV2.identityKeyId,
      classical_pk: pqDecodeBase64Url(hostGen2.identityPubEd25519, { exactBytes: 32 }),
      ml_dsa_pk: pqDecodeBase64Url(hostPqV2.identityPubMlDsa65, { exactBytes: 1952 }),
      challenge_nonce: hostPopChallenge,
      issued_at_ms: nowMs,
      expires_at_ms: nowMs + 60_000,
    },
    signClassical: (msg) => new Uint8Array(nodeSign(null, msg, hostEdPriv)),
    mlDsa65SecretKey: pqDecodeBase64Url(hostPqV2.identityPrivMlDsa65, { exactBytes: 4032 }),
  });

  const deviceV2: HostDeviceDescriptor = {
    deviceId,
    deviceGeneration: 2,
    ownerUserId: OWNER_USER_ID,
    label: "Mac Studio",
    identityPubEd25519: hostGen2.identityPubEd25519,
    secretBoxPubX25519: hostGen2.secretBoxPubX25519,
    secretBoxPubSig: hostGen2.secretBoxPubSig,
    controlKeyEpoch: 2,
    lastSeenAt: null,
    pqProtocolFloor: 2,
    pqV2: {
      v: 2,
      suite: "ed25519+ml-dsa-65",
      identityKeyId: hostPqV2.identityKeyId,
      identityMlDsa65Pk: hostPqV2.identityPubMlDsa65,
      kemKeyId: hostPqV2.kemKeyId,
      xwingPk: hostPqV2.xwingPub,
      hybridFingerprintSha384: hostPqV2.hybridFingerprintSha384,
      attestationCarrier: attV2.carrier as unknown as Record<string, unknown>,
    },
  };

  // Wrong hybrid SAS fails closed before mutating pin or floor.
  await assert.rejects(
    () =>
      pinHostDeviceIdentityV2({
        apiUrl: API_URL,
        pinned: PINNED_CTX,
        attestationCarrier: attV2.carrier,
        enrollmentPopCarrier: hostPop.carrier,
        expectedChallengeNonce: hostPopChallenge,
        controlKeyStore: store,
        expectedHybridSasFingerprint: "0000:0000:0000:0000:0000:0000:0000:0000",
        nowMs: () => nowMs + 1000,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "sas_mismatch",
  );
  assert.equal(await store.getHostProtocolFloor(scope, deviceId), 1);

  // Correct owner-approved hybrid SAS + verified PoP upgrades pin to floor 2.
  const pinnedV2 = await pinHostDeviceIdentityV2({
    apiUrl: API_URL,
    pinned: PINNED_CTX,
    attestationJson: JSON.stringify(attV2.carrier),
    enrollmentPopJson: JSON.stringify(hostPop.carrier),
    expectedChallengeNonce: hostPopChallenge,
    controlKeyStore: store,
    expectedHybridSasFingerprint: hostPqV2.hybridSasFingerprint,
    nowMs: () => nowMs + 1000,
  });
  assert.equal(pinnedV2.protocolFloor, PQ_PROTOCOL_FLOOR_HYBRID_V2);
  assert.equal(pinnedV2.legacyPin, false);
  assert.equal(pinnedV2.pqV2?.hybridFingerprintSha384, hostPqV2.hybridFingerprintSha384);
  assert.equal(await store.getHostProtocolFloor(scope, deviceId), 2);

  // Step C: Once floor 2 is persisted, v1 pin fails closed (`protocol_downgrade_refused`).
  const v2ClassicalSas = (
    await computeKeyFingerprints(decodeBase64Url(hostGen2.identityPubEd25519)!)
  ).sasFingerprint;
  await assert.rejects(
    () =>
      pinHostDeviceIdentity({
        apiUrl: API_URL,
        pinned: PINNED_CTX,
        device: deviceV2,
        controlKeyStore: store,
        expectedSasFingerprint: v2ClassicalSas,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "protocol_downgrade_refused",
  );

  // Even after deleting the pinned host, the monotonic floor persists and blocks v1 downgrade!
  await store.deletePinnedHost(scope, deviceId);
  assert.equal(await store.getHostProtocolFloor(scope, deviceId), 2);
  await assert.rejects(
    () =>
      pinHostDeviceIdentity({
        apiUrl: API_URL,
        pinned: PINNED_CTX,
        device: deviceV1,
        controlKeyStore: store,
        expectedSasFingerprint: v1Fp.sasFingerprint,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "protocol_downgrade_refused",
  );

  // assertMonotonicProtocolFloor rejects 2 -> 1 directly.
  assert.throws(
    () => assertMonotonicProtocolFloor(2, 1),
    (err: unknown) => err instanceof PqCryptoError && err.code === "protocol_downgrade_refused",
  );
});

test("5. Dark v2 owner & delegated command separation, empty grant field isolation, and device-scope sentinel", async () => {
  const ownerKey = await generateOwnerControlKeyHybridP256V2();
  const ownerSigner = makeHybridSigner(ownerKey);
  const delegatedKey = await generateDelegatedLeadKeyHybridV2();
  const delSigner = makeHybridSigner(delegatedKey);
  const nowMs = Date.now();
  const deviceId = randomUUID();
  const grantId = randomUUID();
  const bindingId = randomUUID();

  // Owner v2 command via session-client helper preserves device-scope sentinel ("-", 0) & empty grant fields.
  const ownerSigned = await signOwnerCommandV2Envelope({
    suite: "ecdsa-p256+ml-dsa-65",
    workspaceId: WORKSPACE_ID,
    deviceId,
    deviceGeneration: 2,
    controlKeyEpoch: 3,
    keyId: ownerKey.keyId,
    bindingId: PQ_DEVICE_SCOPE_BINDING_SENTINEL,
    bindingEpoch: 0,
    sessionId: "sess-owner-1",
    commandId: randomUUID(),
    clientSeq: 1,
    issuedAtMs: nowMs,
    expiresAtMs: nowMs + 30_000,
    commandKind: "orchestration.read",
    payload: { method: "snapshot" },
    signClassical: ownerSigner.signClassical,
    mlDsa65SecretKey: ownerSigner.mlDsa65SecretKeyBytes,
  });

  const ownerVerified = await verifyOwnerCommandV2({
    rawJson: JSON.stringify(ownerSigned.carrier),
    pinnedOwnerPublicKey: {
      suite: "ecdsa-p256+ml-dsa-65",
      classicalPublicKey: pqDecodeBase64Url(ownerKey.publicKey, { exactBytes: 65 }),
      mlDsa65PublicKey: pqDecodeBase64Url(ownerKey.mlDsa65PublicKey, { exactBytes: 1952 }),
    },
    expectedHybridFingerprintSha384: ownerKey.hybridFingerprintSha384,
  });
  assert.equal(ownerVerified.ok, true);

  // Owner carrier MUST NOT be accepted by delegated parser/verifier (domain + missing grant fields).
  assert.throws(
    () => parseDelegatedCommandV2CarrierJson(JSON.stringify(ownerSigned.carrier)),
    (err: unknown) => err instanceof PqCryptoError,
  );

  // Owner carrier carrying non-empty grant fields MUST fail closed.
  const ownerWithGrant = {
    ...ownerSigned.carrier,
    grant_id: grantId,
    grant_epoch: "1",
  };
  assert.throws(
    () => parseOwnerCommandV2CarrierJson(JSON.stringify(ownerWithGrant)),
    (err: unknown) => err instanceof PqCryptoError,
  );

  // Delegated v2 command with non-empty grant_id and grant_epoch >= 1 verifies cleanly.
  const delSigned = await signDelegatedCommandV2({
    command: {
      suite: "ed25519+ml-dsa-65",
      workspace_id: WORKSPACE_ID,
      device_id: deviceId,
      device_generation: 2,
      control_key_epoch: 3,
      key_id: delegatedKey.keyId,
      grant_id: grantId,
      grant_epoch: 1,
      binding_id: bindingId,
      binding_epoch: 1,
      session_id: "sess-del-1",
      command_id: randomUUID(),
      client_seq: 1,
      issued_at_ms: nowMs,
      expires_at_ms: nowMs + 30_000,
      command_kind: "host_status_read",
      payload_bytes: pqUtf8Encode("{}"),
    },
    signClassical: delSigner.signClassical,
    mlDsa65SecretKey: delSigner.mlDsa65SecretKeyBytes,
  });
  const delVerified = await verifyDelegatedCommandV2({
    rawJson: JSON.stringify(delSigned.carrier),
    pinnedDelegatedPublicKey: {
      suite: "ed25519+ml-dsa-65",
      classicalPublicKey: pqDecodeBase64Url(delegatedKey.publicKey, { exactBytes: 32 }),
      mlDsa65PublicKey: pqDecodeBase64Url(delegatedKey.mlDsa65PublicKey, { exactBytes: 1952 }),
    },
    expectedHybridFingerprintSha384: delegatedKey.hybridFingerprintSha384,
  });
  assert.equal(delVerified.ok, true);

  // Delegated command MUST fail closed if grant_id is empty or grant_epoch is 0.
  await assert.rejects(
    () =>
      signDelegatedCommandV2({
        command: {
          ...delSigned.command,
          grant_id: "",
        },
        signClassical: delSigner.signClassical,
        mlDsa65SecretKey: delSigner.mlDsa65SecretKeyBytes,
      }),
    (err: unknown) => err instanceof PqCryptoError,
  );
  await assert.rejects(
    () =>
      signDelegatedCommandV2({
        command: {
          ...delSigned.command,
          grant_epoch: 0,
        },
        signClassical: delSigner.signClassical,
        mlDsa65SecretKey: delSigner.mlDsa65SecretKeyBytes,
      }),
    (err: unknown) => err instanceof PqCryptoError,
  );

  // Delegated carrier MUST NOT be accepted by owner parser/verifier.
  assert.throws(
    () => parseOwnerCommandV2CarrierJson(JSON.stringify(delSigned.carrier)),
    (err: unknown) => err instanceof PqCryptoError,
  );

  // Wrong-role tuple: verifyOwnerCommandV2 rejects a delegated key fingerprint or wrong suite.
  const wrongFp = await verifyOwnerCommandV2({
    carrier: ownerSigned.carrier,
    pinnedOwnerPublicKey: {
      suite: "ecdsa-p256+ml-dsa-65",
      classicalPublicKey: pqDecodeBase64Url(ownerKey.publicKey, { exactBytes: 65 }),
      mlDsa65PublicKey: pqDecodeBase64Url(ownerKey.mlDsa65PublicKey, { exactBytes: 1952 }),
    },
    expectedHybridFingerprintSha384: delegatedKey.hybridFingerprintSha384,
  });
  assert.equal(wrongFp.ok, false);

  // Also test existing Ed25519 owner profile signing & policy gating.
  const edOwner = await generateOwnerControlKeyHybridEd25519V2();
  const edOwnerSigner = makeHybridSigner(edOwner);
  const edOwnerCmd = await signOwnerCommandV2({
    command: {
      suite: "ed25519+ml-dsa-65",
      workspace_id: WORKSPACE_ID,
      device_id: deviceId,
      device_generation: 2,
      control_key_epoch: 3,
      key_id: edOwner.keyId,
      binding_id: "-",
      binding_epoch: 0,
      session_id: "sess-ed-owner",
      command_id: randomUUID(),
      client_seq: 2,
      issued_at_ms: nowMs,
      expires_at_ms: nowMs + 30_000,
      command_kind: "orchestration.read",
      payload_bytes: pqUtf8Encode("{}"),
    },
    signClassical: edOwnerSigner.signClassical,
    mlDsa65SecretKey: edOwnerSigner.mlDsa65SecretKeyBytes,
    allowExistingEd25519OwnerProfile: true,
  });
  const edDeniedByDefault = await verifyOwnerCommandV2({
    carrier: edOwnerCmd.carrier,
    pinnedOwnerPublicKey: {
      suite: "ed25519+ml-dsa-65",
      classicalPublicKey: pqDecodeBase64Url(edOwner.publicKey, { exactBytes: 32 }),
      mlDsa65PublicKey: pqDecodeBase64Url(edOwner.mlDsa65PublicKey, { exactBytes: 1952 }),
    },
    expectedHybridFingerprintSha384: edOwner.hybridFingerprintSha384,
  });
  assert.equal(edDeniedByDefault.ok, false);
  const edAllowedWhenOptedIn = await verifyOwnerCommandV2({
    carrier: edOwnerCmd.carrier,
    pinnedOwnerPublicKey: {
      suite: "ed25519+ml-dsa-65",
      classicalPublicKey: pqDecodeBase64Url(edOwner.publicKey, { exactBytes: 32 }),
      mlDsa65PublicKey: pqDecodeBase64Url(edOwner.mlDsa65PublicKey, { exactBytes: 1952 }),
    },
    expectedHybridFingerprintSha384: edOwner.hybridFingerprintSha384,
    allowExistingEd25519OwnerProfile: true,
  });
  assert.equal(edAllowedWhenOptedIn.ok, true);
});

test("6. Cloud directory parsers verify dark v2 PQ metadata and reject tampered fingerprints", async () => {
  const ownerKey = await generateOwnerControlKeyHybridP256V2();
  const classicalFp = await computeKeyFingerprints(decodeBase64Url(ownerKey.publicKey)!);
  const keyRow = {
    key_id: ownerKey.keyId,
    user_id: OWNER_USER_ID,
    label: "MacBook Pro Hardware Key",
    client_kind: "desktop",
    public_key_p256: ownerKey.publicKey,
    fingerprint_sha256: classicalFp.fingerprintSha256,
    pq_protocol_floor: 2,
    pq_suite: "ecdsa-p256+ml-dsa-65",
    pq_pubkey_ml_dsa_65: ownerKey.mlDsa65PublicKey,
    pq_hybrid_fingerprint_sha384: ownerKey.hybridFingerprintSha384,
    created_at: new Date().toISOString(),
    revoked_at: null,
  };
  const parsedKey = await parseOwnerControlKeyRow(keyRow);
  assert.ok(parsedKey);
  assert.equal(parsedKey.protocolFloor, 2);
  assert.equal(parsedKey.pqV2?.hybridFingerprintSha384, ownerKey.hybridFingerprintSha384);

  // Tampered hybrid SHA-384 fingerprint rejected by parseOwnerControlKeyRow.
  const tamperedRow = {
    ...keyRow,
    pq_hybrid_fingerprint_sha384: "0".repeat(96),
  };
  assert.equal(await parseOwnerControlKeyRow(tamperedRow), null);

  // Host device row preserves dark PQ v2 metadata.
  const hostV1 = generateHostDeviceIdentity({ deviceId: randomUUID(), deviceGeneration: 2 });
  const hostV2 = await generateHostDeviceIdentityPqV2(hostV1);
  const hostRow = parseHostDeviceRow({
    device_id: hostV1.deviceId,
    owner_user_id: OWNER_USER_ID,
    label: "Host Box",
    device_generation: 2,
    identity_pubkey_ed25519: hostV1.identityPubEd25519,
    secret_box_pubkey_x25519: hostV1.secretBoxPubX25519,
    secret_box_pubkey_sig: hostV1.secretBoxPubSig,
    control_key_epoch: 1,
    pq_protocol_floor: 2,
    pq_suite: "ed25519+ml-dsa-65",
    pq_identity_key_id: hostV2.identityKeyId,
    pq_identity_pubkey_ml_dsa_65: hostV2.identityPubMlDsa65,
    pq_kem_key_id: hostV2.kemKeyId,
    pq_kem_pubkey_xwing: hostV2.xwingPub,
    pq_hybrid_fingerprint_sha384: hostV2.hybridFingerprintSha384,
    last_seen_at: null,
    revoked_at: null,
  });
  assert.ok(hostRow);
  assert.equal(hostRow.pqProtocolFloor, 2);
  assert.equal(hostRow.pqV2?.hybridFingerprintSha384, hostV2.hybridFingerprintSha384);
});
