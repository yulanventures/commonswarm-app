/**
 * PQC Slice A: Dark Secret Reply v2 (`commonswarm-secret-box-v2`).
 *
 * Browser-safe shared protocol module (zero `node:*`, `Buffer`, or `localStorage` dependencies)
 * used by HostBroker (Node), Web (Vite), Desktop (Electron), Mobile (Hermes), and Edge (Deno).
 *
 * Security invariants:
 * - Versioned Device Public Bundle v2 with hybrid-attested (`ed25519+ml-dsa-65`) X-Wing
 *   recipient key (`kem_key_id`, `xwing_pk`) rotated independently of host identity.
 * - Envelope v2 (`v=2, suite, kem_key_id, kem_ct, nonce, ciphertext`) with fresh X-Wing
 *   encapsulation per reply, exact 16-field canonical LP AAD, HKDF-SHA-384 key derivation
 *   `K("commonswarm-secret-key-v2", H(aad), xwing_ss, 32)`, and AES-256-GCM (12B nonce, 16B tag).
 * - Bounded `{ request_id, values }` plaintext with strict duplicate-key, prototype-pollution,
 *   and size enforcement before cryptographic operations.
 * - Async hardening: every async helper captures all validated inputs and clones mutable buffers
 *   into local constants BEFORE the first `await`, and zeroes secret buffers in `finally`.
 * - Short KEM rotation window with explicit zeroing/destruction of retired private keys and
 *   optional single-use attested recipient keys erased immediately on consumption or expiry.
 * - Generic decryption errors only (no cryptographic or inner-field oracle leaks).
 */
import {
  PQ_AES_256_GCM_NONCE_BYTES,
  PQ_AES_256_GCM_TAG_BYTES,
  PQ_DEFAULT_MAX_CARRIER_JSON_BYTES,
  PQ_ED25519_PUBLIC_KEY_BYTES,
  PQ_HOST_SIG_SUITES_V2,
  PQ_KEM_SUITES_V2,
  PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
  PQ_PROTOCOL_VERSION_V2,
  PQ_XWING_ENCAPS_SEED_BYTES,
  PQ_XWING_PUBLIC_KEY_BYTES,
  PQ_XWING_SECRET_KEY_BYTES,
  PqCryptoError,
  assertStrictObjectKeys,
  isPqKemSuiteV2,
  isPqSigSuiteAllowedForRole,
  isPqVersionV2,
  normalizePqU64,
  parseDeviceAttestationV2CarrierObject,
  parseSecretBoxV2EnvelopeJson,
  parseStrictJsonObject,
  parseStrictU64Decimal,
  pqAssertWellFormedUnicode,
  pqBytesToHex,
  pqConstantTimeEqual,
  pqDecodeBase64Url,
  pqEncodeBase64Url,
  pqToArrayBufferBytes,
  pqUtf8Encode,
  pqValidateXWingPublicKey,
  pqZeroBytes,
  sealSecretBoxV2,
  unsealSecretBoxV2,
  validateSecretBoxV2EnvelopeObject,
  verifyDeviceAttestationV2,
  webCryptoPqProvider,
  xwingGenerateKeyPair,
  type DecodedSecretBoxV2Envelope,
  type DeviceAttestationV2Carrier,
  type DeviceAttestationV2Params,
  type PqCryptoProvider,
  type PqHybridPublicKey,
  type PqHybridSignature,
  type PqKemSuiteV2,
  type PqU64Input,
  type SecretBoxV2AadParams,
  type SecretBoxV2Envelope,
} from "./pq-crypto.js";

/* ---------------- Constants & Bounds ---------------- */

export const SECRET_REPLY_V2_DEFAULT_KEM_SUITE: PqKemSuiteV2 = PQ_KEM_SUITES_V2[0];
export const SECRET_REPLY_V2_MAX_PLAINTEXT_BYTES = 32_768 as const;
export const SECRET_REPLY_V2_MAX_CIPHERTEXT_BYTES =
  (SECRET_REPLY_V2_MAX_PLAINTEXT_BYTES + PQ_AES_256_GCM_TAG_BYTES) as number;
export const SECRET_REPLY_V2_MAX_FIELD_COUNT = 64 as const;
export const SECRET_REPLY_V2_MAX_FIELD_NAME_BYTES = 128 as const;
export const SECRET_REPLY_V2_MAX_FIELD_VALUE_BYTES = 16_384 as const;

export const SECRET_REPLY_V2_DEFAULT_KEM_ROTATION_WINDOW_MS = 15 * 60 * 1000;
export const SECRET_REPLY_V2_DEFAULT_RETIRED_GRACE_MS = 5 * 60 * 1000;
export const SECRET_REPLY_V2_DEFAULT_SINGLE_USE_TTL_MS = 5 * 60 * 1000;
export const SECRET_REPLY_V2_MAX_RETIRED_KEYS = 8 as const;
export const SECRET_REPLY_V2_MAX_SINGLE_USE_KEYS = 256 as const;

export const SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE = "Secret reply decryption failed." as const;

const SHA384_HEX_RE = /^[0-9a-f]{96}$/;
const FORBIDDEN_RECORD_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

/* ---------------- Typed Errors ---------------- */

export type SecretReplyV2ErrorCode =
  | "secret_box_v2_failed"
  | "invalid_bundle_v2"
  | "invalid_single_use_recipient_v2"
  | "invalid_secret_plaintext_v2"
  | "protocol_downgrade_refused"
  | "kem_capacity_exceeded";

export class SecretReplyV2Error extends Error {
  readonly code: SecretReplyV2ErrorCode;
  readonly httpStatus: number;

  constructor(code: SecretReplyV2ErrorCode, message: string, httpStatus = 403) {
    super(message);
    this.name = "SecretReplyV2Error";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

/* ---------------- Strict Envelope Version Classification ---------------- */

const SECRET_BOX_V1_ONLY_KEYS: readonly string[] = ["eph_pub", "salt", "ciphertext_with_tag"];
const SECRET_BOX_V2_ONLY_KEYS: readonly string[] = ["suite", "kem_key_id", "kem_ct", "ciphertext"];

export type SecretBoxEnvelopeVersionKind = "v1" | "v2" | "invalid";

/**
 * Strictly distinguish legacy v1 envelopes from v2 envelopes without conflating or mixing schemas.
 * Rejects any object mixing v1 and v2 fields, or carrying an unknown version number.
 */
export function classifySecretBoxEnvelopeVersion(candidate: unknown): SecretBoxEnvelopeVersionKind {
  if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
    return "invalid";
  }
  const obj = candidate as Record<string, unknown>;
  const hasV1Keys = SECRET_BOX_V1_ONLY_KEYS.some((k) => Object.prototype.hasOwnProperty.call(obj, k));
  const hasV2Keys = SECRET_BOX_V2_ONLY_KEYS.some((k) => Object.prototype.hasOwnProperty.call(obj, k));
  const hasVField = Object.prototype.hasOwnProperty.call(obj, "v");

  if (hasV1Keys && hasV2Keys) {
    return "invalid";
  }
  if (hasVField) {
    if (obj.v === PQ_PROTOCOL_VERSION_V2 && !hasV1Keys) {
      return "v2";
    }
    if (obj.v === 1 && !hasV2Keys && hasV1Keys) {
      return "v1";
    }
    return "invalid";
  }
  if (hasV2Keys) {
    // v2 requires explicit `v: 2`
    return "invalid";
  }
  if (hasV1Keys) {
    return "v1";
  }
  return "invalid";
}

/* ---------------- Versioned Device Public Bundle v2 ---------------- */

export interface DevicePublicBundleV2 {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly suite: (typeof PQ_HOST_SIG_SUITES_V2)[number];
  readonly kem_suite: PqKemSuiteV2;
  readonly owner_user_id: string;
  readonly device_id: string;
  readonly device_generation: string;
  readonly control_key_epoch: string;
  readonly identity_key_id: string;
  readonly identity_classical_pk: string;
  readonly identity_ml_dsa_pk: string;
  readonly hybrid_fingerprint_sha384: string;
  readonly kem_key_id: string;
  readonly xwing_pk: string;
  readonly kem_issued_at_ms: string;
  readonly kem_expires_at_ms: string;
  readonly attestation: DeviceAttestationV2Carrier;
}

export interface DecodedDevicePublicBundleV2 {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly suite: (typeof PQ_HOST_SIG_SUITES_V2)[number];
  readonly kem_suite: PqKemSuiteV2;
  readonly owner_user_id: string;
  readonly device_id: string;
  readonly device_generation: bigint;
  readonly control_key_epoch: bigint;
  readonly identity_key_id: string;
  readonly identity_classical_pk: Uint8Array<ArrayBuffer>;
  readonly identity_ml_dsa_pk: Uint8Array<ArrayBuffer>;
  readonly hybrid_fingerprint_sha384: string;
  readonly kem_key_id: string;
  readonly xwing_pk: Uint8Array<ArrayBuffer>;
  readonly kem_issued_at_ms: bigint;
  readonly kem_expires_at_ms: bigint;
  readonly attestation: DeviceAttestationV2Params;
  readonly signature: PqHybridSignature;
  readonly rawAttestationCarrier: DeviceAttestationV2Carrier;
}

const DEVICE_PUBLIC_BUNDLE_V2_KEYS: ReadonlySet<string> = new Set([
  "v",
  "suite",
  "kem_suite",
  "owner_user_id",
  "device_id",
  "device_generation",
  "control_key_epoch",
  "identity_key_id",
  "identity_classical_pk",
  "identity_ml_dsa_pk",
  "hybrid_fingerprint_sha384",
  "kem_key_id",
  "xwing_pk",
  "kem_issued_at_ms",
  "kem_expires_at_ms",
  "attestation",
]);

function requireNonEmptyString(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new PqCryptoError("invalid_field", `${fieldName} must be a non-empty string.`);
  }
  pqAssertWellFormedUnicode(value, fieldName);
  return value;
}

/**
 * Construct a strict versioned `DevicePublicBundleV2` directly from a signed
 * `DeviceAttestationV2Carrier` and its verified SHA-384 hybrid identity fingerprint.
 */
export function buildDevicePublicBundleV2FromAttestation(params: {
  readonly carrier: DeviceAttestationV2Carrier;
  readonly fingerprintSha384: string;
  readonly kemSuite?: PqKemSuiteV2;
}): DevicePublicBundleV2 {
  const kemSuite = params.kemSuite ?? SECRET_REPLY_V2_DEFAULT_KEM_SUITE;
  if (!isPqKemSuiteV2(kemSuite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported KEM suite: ${String(kemSuite)}`);
  }
  const normalizedFp =
    typeof params.fingerprintSha384 === "string" ? params.fingerprintSha384.trim().toLowerCase() : "";
  if (!SHA384_HEX_RE.test(normalizedFp)) {
    throw new PqCryptoError("invalid_field", "hybrid_fingerprint_sha384 must be 96 lowercase hex characters.");
  }
  // Validate carrier shape strictly before assembling the bundle.
  parseDeviceAttestationV2CarrierObject(params.carrier);
  return Object.freeze({
    v: PQ_PROTOCOL_VERSION_V2,
    suite: params.carrier.suite,
    kem_suite: kemSuite,
    owner_user_id: params.carrier.owner_user_id,
    device_id: params.carrier.device_id,
    device_generation: params.carrier.device_generation,
    control_key_epoch: params.carrier.control_key_epoch,
    identity_key_id: params.carrier.identity_key_id,
    identity_classical_pk: params.carrier.identity_classical_pk,
    identity_ml_dsa_pk: params.carrier.identity_ml_dsa_pk,
    hybrid_fingerprint_sha384: normalizedFp,
    kem_key_id: params.carrier.kem_key_id,
    xwing_pk: params.carrier.xwing_pk,
    kem_issued_at_ms: params.carrier.issued_at_ms,
    kem_expires_at_ms: params.carrier.expires_at_ms,
    attestation: Object.freeze({
      ...params.carrier,
      signature: Object.freeze({ ...params.carrier.signature }),
    }),
  });
}

/**
 * Strictly parse a `DevicePublicBundleV2` object (completely separate from v1 parsing).
 * Cross-checks all outer bundle fields against the inner `DeviceAttestationV2Carrier`.
 */
export function parseDevicePublicBundleV2Object(candidate: unknown): DecodedDevicePublicBundleV2 {
  const obj = assertStrictObjectKeys(
    candidate,
    DEVICE_PUBLIC_BUNDLE_V2_KEYS,
    DEVICE_PUBLIC_BUNDLE_V2_KEYS,
  );
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected device bundle v=2, got ${String(obj.v)}.`);
  }
  if (!isPqSigSuiteAllowedForRole("host", obj.suite)) {
    throw new PqCryptoError("invalid_role_suite", `Invalid host bundle suite: ${String(obj.suite)}`);
  }
  if (!isPqKemSuiteV2(obj.kem_suite)) {
    throw new PqCryptoError("invalid_suite", `Invalid bundle KEM suite: ${String(obj.kem_suite)}`);
  }

  const ownerUserId = requireNonEmptyString(obj.owner_user_id, "owner_user_id");
  const deviceId = requireNonEmptyString(obj.device_id, "device_id");
  const deviceGeneration = parseStrictU64Decimal(obj.device_generation, "device_generation");
  if (deviceGeneration < 1n) {
    throw new PqCryptoError("invalid_field", "device_generation must be >= 1.");
  }
  const controlKeyEpoch = parseStrictU64Decimal(obj.control_key_epoch, "control_key_epoch");
  const identityKeyId = requireNonEmptyString(obj.identity_key_id, "identity_key_id");
  const identityClassicalPk = pqDecodeBase64Url(obj.identity_classical_pk, {
    exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
    fieldName: "identity_classical_pk",
  });
  const identityMlDsaPk = pqDecodeBase64Url(obj.identity_ml_dsa_pk, {
    exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
    fieldName: "identity_ml_dsa_pk",
  });
  const hybridFingerprint = requireNonEmptyString(obj.hybrid_fingerprint_sha384, "hybrid_fingerprint_sha384");
  if (!SHA384_HEX_RE.test(hybridFingerprint)) {
    throw new PqCryptoError(
      "invalid_field",
      "hybrid_fingerprint_sha384 must be 96 lowercase hexadecimal characters.",
    );
  }
  const kemKeyId = requireNonEmptyString(obj.kem_key_id, "kem_key_id");
  const xwingPk = pqDecodeBase64Url(obj.xwing_pk, {
    exactBytes: PQ_XWING_PUBLIC_KEY_BYTES,
    fieldName: "xwing_pk",
  });
  if (!pqValidateXWingPublicKey(xwingPk)) {
    throw new PqCryptoError("invalid_field", "xwing_pk failed X-Wing public key validation.");
  }
  const kemIssuedAtMs = parseStrictU64Decimal(obj.kem_issued_at_ms, "kem_issued_at_ms");
  const kemExpiresAtMs = parseStrictU64Decimal(obj.kem_expires_at_ms, "kem_expires_at_ms");
  if (kemExpiresAtMs <= kemIssuedAtMs) {
    throw new PqCryptoError("invalid_field", "kem_expires_at_ms must be greater than kem_issued_at_ms.");
  }

  const parsedAtt = parseDeviceAttestationV2CarrierObject(obj.attestation);
  const att = parsedAtt.attestation;

  // Enforce exact outer-to-inner binding across every field so outer metadata can never diverge.
  if (
    att.suite !== obj.suite ||
    att.owner_user_id !== ownerUserId ||
    att.device_id !== deviceId ||
    normalizePqU64(att.device_generation, "attestation.device_generation") !== deviceGeneration ||
    normalizePqU64(att.control_key_epoch, "attestation.control_key_epoch") !== controlKeyEpoch ||
    att.identity_key_id !== identityKeyId ||
    !pqConstantTimeEqual(att.identity_classical_pk, identityClassicalPk) ||
    !pqConstantTimeEqual(att.identity_ml_dsa_pk, identityMlDsaPk) ||
    att.kem_key_id !== kemKeyId ||
    !pqConstantTimeEqual(att.xwing_pk, xwingPk) ||
    normalizePqU64(att.issued_at_ms, "attestation.issued_at_ms") !== kemIssuedAtMs ||
    normalizePqU64(att.expires_at_ms, "attestation.expires_at_ms") !== kemExpiresAtMs
  ) {
    throw new PqCryptoError(
      "attestation_failed",
      "DevicePublicBundleV2 outer fields do not match inner DeviceAttestationV2Carrier.",
    );
  }

  return {
    v: PQ_PROTOCOL_VERSION_V2,
    suite: obj.suite,
    kem_suite: obj.kem_suite,
    owner_user_id: ownerUserId,
    device_id: deviceId,
    device_generation: deviceGeneration,
    control_key_epoch: controlKeyEpoch,
    identity_key_id: identityKeyId,
    identity_classical_pk: identityClassicalPk,
    identity_ml_dsa_pk: identityMlDsaPk,
    hybrid_fingerprint_sha384: hybridFingerprint,
    kem_key_id: kemKeyId,
    xwing_pk: xwingPk,
    kem_issued_at_ms: kemIssuedAtMs,
    kem_expires_at_ms: kemExpiresAtMs,
    attestation: att,
    signature: parsedAtt.signature,
    rawAttestationCarrier: obj.attestation as DeviceAttestationV2Carrier,
  };
}

export function parseDevicePublicBundleV2Json(
  rawJson: string,
  options?: { readonly maxBytes?: number },
): DecodedDevicePublicBundleV2 {
  const obj = parseStrictJsonObject(rawJson, {
    maxBytes: options?.maxBytes ?? PQ_DEFAULT_MAX_CARRIER_JSON_BYTES,
    allowedKeys: DEVICE_PUBLIC_BUNDLE_V2_KEYS,
    requiredKeys: DEVICE_PUBLIC_BUNDLE_V2_KEYS,
    maxDepth: 4,
  });
  return parseDevicePublicBundleV2Object(obj);
}

export type VerifyDevicePublicBundleV2Result =
  | {
      readonly ok: true;
      readonly bundle: DecodedDevicePublicBundleV2;
      readonly fingerprintSha384: string;
      readonly sasFingerprint: string;
    }
  | { readonly ok: false; readonly reason: string };

/**
 * Cryptographically verify a `DevicePublicBundleV2` using Slice C hybrid signature verification
 * (`ed25519+ml-dsa-65`). Captures all mutable inputs into local constants BEFORE the first `await`.
 */
export async function verifyDevicePublicBundleV2(
  params: {
    readonly rawJson?: string;
    readonly bundle?: unknown;
    readonly expectedOwnerUserId?: string;
    readonly expectedDeviceId?: string;
    readonly expectedIdentityKeyId?: string;
    readonly minDeviceGeneration?: PqU64Input;
    readonly minControlKeyEpoch?: PqU64Input;
    readonly pinnedHostPublicKey?: PqHybridPublicKey;
    readonly expectedHybridFingerprintSha384?: string;
    readonly revoked?: boolean;
    readonly nowMs?: number;
    readonly maxBytes?: number;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<VerifyDevicePublicBundleV2Result> {
  // Capture all inputs and snapshot buffers BEFORE the first await.
  const rawJson = params.rawJson;
  const bundleInput = params.bundle;
  const expectedOwnerUserId = params.expectedOwnerUserId;
  const expectedDeviceId = params.expectedDeviceId;
  const expectedIdentityKeyId = params.expectedIdentityKeyId;
  const minDeviceGeneration = params.minDeviceGeneration;
  const minControlKeyEpoch = params.minControlKeyEpoch;
  const expectedHybridFingerprintSha384 = params.expectedHybridFingerprintSha384;
  const revoked = params.revoked === true;
  const nowMs = params.nowMs;
  const maxBytes = params.maxBytes;
  const pinnedHostPublicKey: PqHybridPublicKey | undefined = params.pinnedHostPublicKey
    ? {
        suite: params.pinnedHostPublicKey.suite,
        classicalPublicKey: pqToArrayBufferBytes(params.pinnedHostPublicKey.classicalPublicKey),
        mlDsa65PublicKey: pqToArrayBufferBytes(params.pinnedHostPublicKey.mlDsa65PublicKey),
      }
    : undefined;

  try {
    if (revoked) {
      return { ok: false, reason: "device_revoked" };
    }
    const decoded =
      rawJson !== undefined
        ? parseDevicePublicBundleV2Json(rawJson, {
            ...(maxBytes !== undefined ? { maxBytes } : {}),
          })
        : parseDevicePublicBundleV2Object(bundleInput);

    if (expectedIdentityKeyId !== undefined && decoded.identity_key_id !== expectedIdentityKeyId) {
      return { ok: false, reason: "identity_key_id_mismatch" };
    }

    // Clone attestation carrier snapshot before awaiting verification.
    const carrierSnapshot: DeviceAttestationV2Carrier = {
      ...decoded.rawAttestationCarrier,
      signature: { ...decoded.rawAttestationCarrier.signature },
    };

    const verified = await verifyDeviceAttestationV2(
      {
        carrier: carrierSnapshot,
        ...(expectedOwnerUserId !== undefined ? { expectedOwnerUserId } : {}),
        ...(expectedDeviceId !== undefined ? { expectedDeviceId } : {}),
        ...(minDeviceGeneration !== undefined ? { minDeviceGeneration } : {}),
        ...(minControlKeyEpoch !== undefined ? { minControlKeyEpoch } : {}),
        ...(pinnedHostPublicKey !== undefined ? { pinnedHostPublicKey } : {}),
        expectedHybridFingerprintSha384:
          expectedHybridFingerprintSha384 !== undefined
            ? expectedHybridFingerprintSha384
            : decoded.hybrid_fingerprint_sha384,
        revoked,
        ...(nowMs !== undefined ? { nowMs } : {}),
      },
      provider,
    );
    if (!verified.ok) {
      return { ok: false, reason: verified.reason };
    }
    if (
      !pqConstantTimeEqual(
        pqUtf8Encode(verified.fingerprintSha384),
        pqUtf8Encode(decoded.hybrid_fingerprint_sha384),
      )
    ) {
      return { ok: false, reason: "hybrid_fingerprint_mismatch" };
    }
    return {
      ok: true,
      bundle: decoded,
      fingerprintSha384: verified.fingerprintSha384,
      sasFingerprint: verified.sasFingerprint,
    };
  } catch (err) {
    if (err instanceof PqCryptoError) {
      return { ok: false, reason: err.code };
    }
    return { ok: false, reason: "attestation_failed" };
  }
}

/* ---------------- Single-Use Attested Recipient Key Carrier ---------------- */

export interface PendingSecretSingleUseRecipientV2 {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly suite: PqKemSuiteV2;
  readonly request_id: string;
  readonly kem_key_id: string;
  readonly xwing_pk: string;
  readonly issued_at_ms: string;
  readonly expires_at_ms: string;
  readonly attestation: DeviceAttestationV2Carrier;
}

export interface DecodedPendingSecretSingleUseRecipientV2 {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly suite: PqKemSuiteV2;
  readonly request_id: string;
  readonly kem_key_id: string;
  readonly xwing_pk: Uint8Array<ArrayBuffer>;
  readonly issued_at_ms: bigint;
  readonly expires_at_ms: bigint;
  readonly attestation: DeviceAttestationV2Params;
  readonly signature: PqHybridSignature;
  readonly rawAttestationCarrier: DeviceAttestationV2Carrier;
}

const SINGLE_USE_RECIPIENT_V2_KEYS: ReadonlySet<string> = new Set([
  "v",
  "suite",
  "request_id",
  "kem_key_id",
  "xwing_pk",
  "issued_at_ms",
  "expires_at_ms",
  "attestation",
]);

export function parsePendingSecretSingleUseRecipientV2Object(
  candidate: unknown,
): DecodedPendingSecretSingleUseRecipientV2 {
  const obj = assertStrictObjectKeys(
    candidate,
    SINGLE_USE_RECIPIENT_V2_KEYS,
    SINGLE_USE_RECIPIENT_V2_KEYS,
  );
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected single-use recipient v=2, got ${String(obj.v)}.`);
  }
  if (!isPqKemSuiteV2(obj.suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported KEM suite: ${String(obj.suite)}`);
  }
  const requestId = requireNonEmptyString(obj.request_id, "request_id");
  const kemKeyId = requireNonEmptyString(obj.kem_key_id, "kem_key_id");
  const xwingPk = pqDecodeBase64Url(obj.xwing_pk, {
    exactBytes: PQ_XWING_PUBLIC_KEY_BYTES,
    fieldName: "xwing_pk",
  });
  if (!pqValidateXWingPublicKey(xwingPk)) {
    throw new PqCryptoError("invalid_field", "xwing_pk failed X-Wing public key validation.");
  }
  const issuedAtMs = parseStrictU64Decimal(obj.issued_at_ms, "issued_at_ms");
  const expiresAtMs = parseStrictU64Decimal(obj.expires_at_ms, "expires_at_ms");
  if (expiresAtMs <= issuedAtMs) {
    throw new PqCryptoError("invalid_field", "expires_at_ms must be greater than issued_at_ms.");
  }

  const parsedAtt = parseDeviceAttestationV2CarrierObject(obj.attestation);
  const att = parsedAtt.attestation;
  if (
    att.kem_key_id !== kemKeyId ||
    !pqConstantTimeEqual(att.xwing_pk, xwingPk) ||
    normalizePqU64(att.issued_at_ms, "attestation.issued_at_ms") !== issuedAtMs ||
    normalizePqU64(att.expires_at_ms, "attestation.expires_at_ms") !== expiresAtMs
  ) {
    throw new PqCryptoError(
      "attestation_failed",
      "Single-use recipient carrier does not match inner DeviceAttestationV2Carrier.",
    );
  }

  return {
    v: PQ_PROTOCOL_VERSION_V2,
    suite: obj.suite,
    request_id: requestId,
    kem_key_id: kemKeyId,
    xwing_pk: xwingPk,
    issued_at_ms: issuedAtMs,
    expires_at_ms: expiresAtMs,
    attestation: att,
    signature: parsedAtt.signature,
    rawAttestationCarrier: obj.attestation as DeviceAttestationV2Carrier,
  };
}

export function parsePendingSecretSingleUseRecipientV2Json(
  rawJson: string,
  options?: { readonly maxBytes?: number },
): DecodedPendingSecretSingleUseRecipientV2 {
  const obj = parseStrictJsonObject(rawJson, {
    maxBytes: options?.maxBytes ?? PQ_DEFAULT_MAX_CARRIER_JSON_BYTES,
    allowedKeys: SINGLE_USE_RECIPIENT_V2_KEYS,
    requiredKeys: SINGLE_USE_RECIPIENT_V2_KEYS,
    maxDepth: 4,
  });
  return parsePendingSecretSingleUseRecipientV2Object(obj);
}

export type VerifyPendingSecretSingleUseRecipientV2Result =
  | {
      readonly ok: true;
      readonly recipient: DecodedPendingSecretSingleUseRecipientV2;
      readonly fingerprintSha384: string;
      readonly sasFingerprint: string;
    }
  | { readonly ok: false; readonly reason: string };

/**
 * Verify a single-use attested recipient key emitted in a `PendingSecret` request against the
 * client's locally pinned hybrid host identity. Captures all inputs BEFORE the first `await`.
 */
export async function verifyPendingSecretSingleUseRecipientV2(
  params: {
    readonly rawJson?: string;
    readonly recipient?: unknown;
    readonly expectedRequestId: string;
    readonly expectedOwnerUserId: string;
    readonly expectedDeviceId: string;
    readonly expectedIdentityKeyId?: string;
    readonly minDeviceGeneration: PqU64Input;
    readonly minControlKeyEpoch?: PqU64Input;
    readonly pinnedHostPublicKey: PqHybridPublicKey;
    readonly expectedHybridFingerprintSha384: string;
    readonly revoked?: boolean;
    readonly nowMs?: number;
    readonly maxBytes?: number;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<VerifyPendingSecretSingleUseRecipientV2Result> {
  const rawJson = params.rawJson;
  const recipientInput = params.recipient;
  const expectedRequestId = params.expectedRequestId;
  const expectedOwnerUserId = params.expectedOwnerUserId;
  const expectedDeviceId = params.expectedDeviceId;
  const expectedIdentityKeyId = params.expectedIdentityKeyId;
  const minDeviceGeneration = params.minDeviceGeneration;
  const minControlKeyEpoch = params.minControlKeyEpoch;
  const expectedHybridFingerprintSha384 = params.expectedHybridFingerprintSha384;
  const revoked = params.revoked === true;
  const nowMs = params.nowMs;
  const maxBytes = params.maxBytes;
  const pinnedHostPublicKey: PqHybridPublicKey = {
    suite: params.pinnedHostPublicKey.suite,
    classicalPublicKey: pqToArrayBufferBytes(params.pinnedHostPublicKey.classicalPublicKey),
    mlDsa65PublicKey: pqToArrayBufferBytes(params.pinnedHostPublicKey.mlDsa65PublicKey),
  };

  try {
    if (revoked) {
      return { ok: false, reason: "device_revoked" };
    }
    const decoded =
      rawJson !== undefined
        ? parsePendingSecretSingleUseRecipientV2Json(rawJson, {
            ...(maxBytes !== undefined ? { maxBytes } : {}),
          })
        : parsePendingSecretSingleUseRecipientV2Object(recipientInput);

    if (decoded.request_id !== expectedRequestId) {
      return { ok: false, reason: "request_id_mismatch" };
    }
    if (expectedIdentityKeyId !== undefined && decoded.attestation.identity_key_id !== expectedIdentityKeyId) {
      return { ok: false, reason: "identity_key_id_mismatch" };
    }

    const carrierSnapshot: DeviceAttestationV2Carrier = {
      ...decoded.rawAttestationCarrier,
      signature: { ...decoded.rawAttestationCarrier.signature },
    };
    const verified = await verifyDeviceAttestationV2(
      {
        carrier: carrierSnapshot,
        expectedOwnerUserId,
        expectedDeviceId,
        minDeviceGeneration,
        ...(minControlKeyEpoch !== undefined ? { minControlKeyEpoch } : {}),
        pinnedHostPublicKey,
        expectedHybridFingerprintSha384,
        revoked,
        ...(nowMs !== undefined ? { nowMs } : {}),
      },
      provider,
    );
    if (!verified.ok) {
      return { ok: false, reason: verified.reason };
    }
    return {
      ok: true,
      recipient: decoded,
      fingerprintSha384: verified.fingerprintSha384,
      sasFingerprint: verified.sasFingerprint,
    };
  } catch (err) {
    if (err instanceof PqCryptoError) {
      return { ok: false, reason: err.code };
    }
    return { ok: false, reason: "attestation_failed" };
  }
}

/* ---------------- Bounded `{ request_id, values }` Plaintext Codec ---------------- */

const SECRET_PLAINTEXT_TOP_KEYS: ReadonlySet<string> = new Set(["request_id", "values"]);

export interface SecretReplyV2Plaintext {
  readonly request_id: string;
  readonly values: Record<string, string>;
}

/**
 * Validate and encode the bounded `{ request_id, values }` plaintext into UTF-8 bytes.
 * Rejects forbidden prototype keys, non-string values, unpaired UTF-16 surrogates, and oversize inputs.
 */
export function encodeSecretReplyV2Plaintext(params: {
  readonly request_id: string;
  readonly values: Readonly<Record<string, string>>;
}): Uint8Array<ArrayBuffer> {
  if (typeof params.request_id !== "string" || params.request_id.length === 0) {
    throw new SecretReplyV2Error("invalid_secret_plaintext_v2", "request_id must be a non-empty string.", 400);
  }
  pqAssertWellFormedUnicode(params.request_id, "request_id");

  if (!params.values || typeof params.values !== "object" || Array.isArray(params.values)) {
    throw new SecretReplyV2Error("invalid_secret_plaintext_v2", "Secret values must be a plain object.", 400);
  }

  const entries = Object.entries(params.values);
  if (entries.length > SECRET_REPLY_V2_MAX_FIELD_COUNT) {
    throw new SecretReplyV2Error(
      "invalid_secret_plaintext_v2",
      `Secret values exceed maximum field count of ${SECRET_REPLY_V2_MAX_FIELD_COUNT}.`,
      400,
    );
  }

  const cleanValues: Record<string, string> = {};
  for (const [key, value] of entries) {
    if (typeof key !== "string" || key.length === 0 || FORBIDDEN_RECORD_KEYS.has(key)) {
      throw new SecretReplyV2Error("invalid_secret_plaintext_v2", "Invalid secret field name.", 400);
    }
    if (typeof value !== "string") {
      throw new SecretReplyV2Error("invalid_secret_plaintext_v2", "Secret field values must be strings.", 400);
    }
    const keyBytes = pqUtf8Encode(key);
    if (keyBytes.byteLength > SECRET_REPLY_V2_MAX_FIELD_NAME_BYTES) {
      throw new SecretReplyV2Error("invalid_secret_plaintext_v2", "Secret field name exceeds byte bound.", 400);
    }
    const valueBytes = pqUtf8Encode(value);
    const valueLen = valueBytes.byteLength;
    pqZeroBytes(valueBytes);
    if (valueLen > SECRET_REPLY_V2_MAX_FIELD_VALUE_BYTES) {
      throw new SecretReplyV2Error("invalid_secret_plaintext_v2", "Secret field value exceeds byte bound.", 400);
    }
    cleanValues[key] = value;
  }

  const encoded = pqUtf8Encode(JSON.stringify({ request_id: params.request_id, values: cleanValues }));
  if (encoded.byteLength > SECRET_REPLY_V2_MAX_PLAINTEXT_BYTES) {
    pqZeroBytes(encoded);
    throw new SecretReplyV2Error(
      "invalid_secret_plaintext_v2",
      `Secret plaintext exceeds maximum size of ${SECRET_REPLY_V2_MAX_PLAINTEXT_BYTES} bytes.`,
      400,
    );
  }
  return encoded;
}

/**
 * Strictly decode and validate decrypted `{ request_id, values }` plaintext bytes.
 * Enforces exact `request_id` agreement, bounded size/fields, strict JSON (no duplicate keys,
 * no unknown top-level keys), and no prototype-pollution keys.
 */
export function decodeSecretReplyV2Plaintext(
  plaintextBytes: Uint8Array,
  expectedRequestId: string,
): SecretReplyV2Plaintext {
  if (!(plaintextBytes instanceof Uint8Array) || plaintextBytes.byteLength > SECRET_REPLY_V2_MAX_PLAINTEXT_BYTES) {
    throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
  }
  if (typeof expectedRequestId !== "string" || expectedRequestId.length === 0) {
    throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
  }

  let rawJson: string;
  try {
    rawJson = utf8Decoder.decode(plaintextBytes);
  } catch {
    throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
  }

  let parsed: Record<string, unknown>;
  try {
    parsed = parseStrictJsonObject(rawJson, {
      maxBytes: SECRET_REPLY_V2_MAX_PLAINTEXT_BYTES,
      allowedKeys: SECRET_PLAINTEXT_TOP_KEYS,
      requiredKeys: SECRET_PLAINTEXT_TOP_KEYS,
      maxDepth: 3,
    });
  } catch {
    throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
  }

  if (typeof parsed.request_id !== "string" || parsed.request_id !== expectedRequestId) {
    throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
  }
  const rawValues = parsed.values;
  if (!rawValues || typeof rawValues !== "object" || Array.isArray(rawValues)) {
    throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
  }

  const entries = Object.entries(rawValues as Record<string, unknown>);
  if (entries.length > SECRET_REPLY_V2_MAX_FIELD_COUNT) {
    throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
  }

  const cleanValues: Record<string, string> = {};
  for (const [key, value] of entries) {
    if (typeof key !== "string" || key.length === 0 || FORBIDDEN_RECORD_KEYS.has(key)) {
      throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
    }
    if (typeof value !== "string") {
      throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
    }
    try {
      const keyBytes = pqUtf8Encode(key);
      if (keyBytes.byteLength > SECRET_REPLY_V2_MAX_FIELD_NAME_BYTES) {
        throw new Error("key too long");
      }
      const valueBytes = pqUtf8Encode(value);
      const valueLen = valueBytes.byteLength;
      pqZeroBytes(valueBytes);
      if (valueLen > SECRET_REPLY_V2_MAX_FIELD_VALUE_BYTES) {
        throw new Error("value too long");
      }
    } catch {
      throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
    }
    cleanValues[key] = value;
  }

  return {
    request_id: expectedRequestId,
    values: cleanValues,
  };
}

/* ---------------- Async-Hardened Secret Reply v2 Seal & Unseal ---------------- */

export interface SealSecretReplyV2Params {
  readonly suite?: PqKemSuiteV2;
  readonly ownerUserId: string;
  readonly workspaceId: string;
  readonly deviceId: string;
  readonly deviceGeneration: PqU64Input;
  readonly controlKeyEpoch: PqU64Input;
  readonly bindingId: string;
  readonly bindingEpoch: PqU64Input;
  readonly threadId: string;
  readonly requestId: string;
  readonly senderKeyId: string;
  readonly kemKeyId: string;
  readonly recipientPublicKey: Uint8Array;
  readonly values: Readonly<Record<string, string>>;
  /** Deterministic test-only overrides; omitted in production to use fresh CSPRNG entropy. */
  readonly encapsSeed?: Uint8Array;
  readonly nonce?: Uint8Array;
}

/**
 * Seal `{ request_id, values }` into a `SecretBoxV2Envelope` with fresh X-Wing encapsulation,
 * exact 16-field LP AAD, HKDF-SHA-384 key derivation, and AES-256-GCM.
 *
 * Async-hardened: snapshots all inputs, copies mutable buffers, and encodes plaintext BEFORE
 * the first `await`; zeroes plaintext and seed copies in `finally`.
 */
export async function sealSecretReplyV2(
  params: SealSecretReplyV2Params,
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<SecretBoxV2Envelope> {
  // Capture all mutable inputs into local constants BEFORE validation or any await.
  const suite: PqKemSuiteV2 = params.suite ?? SECRET_REPLY_V2_DEFAULT_KEM_SUITE;
  const ownerUserId = params.ownerUserId;
  const workspaceId = params.workspaceId;
  const deviceId = params.deviceId;
  const deviceGeneration = normalizePqU64(params.deviceGeneration, "device_generation");
  const controlKeyEpoch = normalizePqU64(params.controlKeyEpoch, "control_key_epoch");
  const bindingId = params.bindingId;
  const bindingEpoch = normalizePqU64(params.bindingEpoch, "binding_epoch");
  const threadId = params.threadId;
  const requestId = params.requestId;
  const senderKeyId = params.senderKeyId;
  const kemKeyId = params.kemKeyId;
  const recipientPublicKeyCopy = pqToArrayBufferBytes(params.recipientPublicKey);
  const encapsSeedCopy =
    params.encapsSeed !== undefined ? pqToArrayBufferBytes(params.encapsSeed) : undefined;
  const nonceCopy =
    params.nonce !== undefined ? pqToArrayBufferBytes(params.nonce) : undefined;

  if (!isPqKemSuiteV2(suite)) {
    pqZeroBytes(encapsSeedCopy);
    throw new PqCryptoError("invalid_suite", `Unsupported KEM suite: ${String(suite)}`);
  }
  if (!pqValidateXWingPublicKey(recipientPublicKeyCopy)) {
    pqZeroBytes(encapsSeedCopy);
    throw new PqCryptoError("invalid_field", "recipientPublicKey failed X-Wing public key validation.");
  }
  if (encapsSeedCopy !== undefined && encapsSeedCopy.byteLength !== PQ_XWING_ENCAPS_SEED_BYTES) {
    pqZeroBytes(encapsSeedCopy);
    throw new PqCryptoError("invalid_length", `encapsSeed must be ${PQ_XWING_ENCAPS_SEED_BYTES} bytes.`);
  }
  if (nonceCopy !== undefined && nonceCopy.byteLength !== PQ_AES_256_GCM_NONCE_BYTES) {
    pqZeroBytes(encapsSeedCopy);
    throw new PqCryptoError("invalid_length", `nonce must be ${PQ_AES_256_GCM_NONCE_BYTES} bytes.`);
  }

  const plaintextBytes = encodeSecretReplyV2Plaintext({
    request_id: requestId,
    values: params.values,
  });

  try {
    return await sealSecretBoxV2(
      {
        context: {
          suite,
          owner_user_id: ownerUserId,
          workspace_id: workspaceId,
          device_id: deviceId,
          device_generation: deviceGeneration,
          control_key_epoch: controlKeyEpoch,
          binding_id: bindingId,
          binding_epoch: bindingEpoch,
          thread_id: threadId,
          request_id: requestId,
          sender_key_id: senderKeyId,
          kem_key_id: kemKeyId,
          recipient_public_key: recipientPublicKeyCopy,
        },
        plaintext: plaintextBytes,
        ...(encapsSeedCopy !== undefined ? { encapsSeed: encapsSeedCopy } : {}),
        ...(nonceCopy !== undefined ? { nonce: nonceCopy } : {}),
      },
      provider,
    );
  } finally {
    pqZeroBytes(plaintextBytes, encapsSeedCopy);
  }
}

export interface UnsealSecretReplyV2Params {
  readonly envelope: SecretBoxV2Envelope | DecodedSecretBoxV2Envelope | string;
  readonly context: Omit<SecretBoxV2AadParams, "kem_ct" | "nonce">;
  readonly recipientSecretKey: Uint8Array;
}

/**
 * Unseal and validate a Secret Reply v2 envelope against the broker's authorized AAD context.
 *
 * Security invariants:
 * - Captures all inputs and clones mutable buffers BEFORE the first `await`.
 * - Bounds ciphertext size BEFORE X-Wing decapsulation.
 * - Verifies inner `request_id === context.request_id` and bounded `{ request_id, values }` JSON.
 * - Zeroes secret key copy and temporary plaintext bytes in `finally`.
 * - Returns ONLY a generic `SecretReplyV2Error("secret_box_v2_failed")` on ANY failure so no
 *   cryptographic or inner-payload oracle leaks occur.
 */
export async function unsealSecretReplyV2(
  params: UnsealSecretReplyV2Params,
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<SecretReplyV2Plaintext> {
  // Capture all mutable inputs BEFORE any await.
  const rawEnvelope = params.envelope;
  const expectedRequestId = params.context.request_id;
  let secretKeyCopy: Uint8Array<ArrayBuffer> | null = null;
  let plaintextBytes: Uint8Array<ArrayBuffer> | null = null;

  try {
    if (
      !(params.recipientSecretKey instanceof Uint8Array) ||
      params.recipientSecretKey.byteLength !== PQ_XWING_SECRET_KEY_BYTES
    ) {
      throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
    }
    secretKeyCopy = pqToArrayBufferBytes(params.recipientSecretKey);

    let decoded: DecodedSecretBoxV2Envelope;
    if (typeof rawEnvelope === "string") {
      decoded = parseSecretBoxV2EnvelopeJson(rawEnvelope, {
        maxCiphertextBytes: SECRET_REPLY_V2_MAX_CIPHERTEXT_BYTES,
      });
    } else if (
      rawEnvelope &&
      typeof rawEnvelope === "object" &&
      "kem_ct" in rawEnvelope &&
      rawEnvelope.kem_ct instanceof Uint8Array
    ) {
      const env = rawEnvelope as DecodedSecretBoxV2Envelope;
      if (
        env.ciphertext.byteLength < PQ_AES_256_GCM_TAG_BYTES ||
        env.ciphertext.byteLength > SECRET_REPLY_V2_MAX_CIPHERTEXT_BYTES
      ) {
        throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
      }
      decoded = {
        v: env.v,
        suite: env.suite,
        kem_key_id: env.kem_key_id,
        kem_ct: pqToArrayBufferBytes(env.kem_ct),
        nonce: pqToArrayBufferBytes(env.nonce),
        ciphertext: pqToArrayBufferBytes(env.ciphertext),
      };
    } else {
      decoded = validateSecretBoxV2EnvelopeObject(rawEnvelope, {
        maxCiphertextBytes: SECRET_REPLY_V2_MAX_CIPHERTEXT_BYTES,
      });
    }

    const contextSnapshot: Omit<SecretBoxV2AadParams, "kem_ct" | "nonce"> = {
      suite: params.context.suite,
      owner_user_id: params.context.owner_user_id,
      workspace_id: params.context.workspace_id,
      device_id: params.context.device_id,
      device_generation: normalizePqU64(params.context.device_generation, "device_generation"),
      control_key_epoch: normalizePqU64(params.context.control_key_epoch, "control_key_epoch"),
      binding_id: params.context.binding_id,
      binding_epoch: normalizePqU64(params.context.binding_epoch, "binding_epoch"),
      thread_id: params.context.thread_id,
      request_id: expectedRequestId,
      sender_key_id: params.context.sender_key_id,
      kem_key_id: params.context.kem_key_id,
      recipient_public_key: pqToArrayBufferBytes(params.context.recipient_public_key),
    };

    plaintextBytes = await unsealSecretBoxV2(
      {
        envelope: decoded,
        context: contextSnapshot,
        recipientSecretKey: secretKeyCopy,
      },
      provider,
    );

    return decodeSecretReplyV2Plaintext(plaintextBytes, expectedRequestId);
  } catch {
    throw new SecretReplyV2Error("secret_box_v2_failed", SECRET_REPLY_V2_GENERIC_ERROR_MESSAGE, 403);
  } finally {
    pqZeroBytes(secretKeyCopy, plaintextBytes);
  }
}

/* ---------------- Host KEM Key Rotation & Single-Use Forward-Secrecy Manager ---------------- */

interface ActiveKemKeyEntry {
  readonly kemKeyId: string;
  readonly publicKey: Uint8Array<ArrayBuffer>;
  readonly secretKey: Uint8Array<ArrayBuffer>;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
}

interface RetiredKemKeyEntry extends ActiveKemKeyEntry {
  readonly retiredAtMs: number;
  readonly destroyAfterMs: number;
}

interface SingleUseKemKeyEntry {
  readonly requestId: string;
  readonly threadId: string;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly kemKeyId: string;
  readonly publicKey: Uint8Array<ArrayBuffer>;
  readonly secretKey: Uint8Array<ArrayBuffer>;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
  consumed: boolean;
}

export interface SecretReplyV2ActiveKemPublicInfo {
  readonly kemKeyId: string;
  readonly publicKey: Uint8Array<ArrayBuffer>;
  readonly publicKeyB64u: string;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
}

export interface ResolvedSecretReplyV2DecryptionKey {
  readonly kind: "host_active" | "host_retired" | "single_use";
  readonly kemKeyId: string;
  readonly requestId?: string;
  readonly publicKey: Uint8Array<ArrayBuffer>;
  /** Cloned 32-byte X-Wing secret seed; caller MUST zero in `finally`. */
  readonly secretKeyCopy: Uint8Array<ArrayBuffer>;
  readonly expiresAtMs: number;
}

export interface SecretReplyV2KeyManagerOptions {
  readonly initialKemKeyId: string;
  readonly initialPublicKey: Uint8Array;
  readonly initialSecretKey: Uint8Array;
  readonly nowMs?: () => number;
  readonly rotationWindowMs?: number;
  readonly retiredGraceMs?: number;
  readonly singleUseTtlMs?: number;
  readonly provider?: PqCryptoProvider;
  readonly generateKeyId?: () => string;
}

function defaultGenerateKemKeyId(provider: PqCryptoProvider): string {
  const randomHex = pqBytesToHex(provider.randomBytes(16));
  return `kem2-${randomHex}`;
}

/**
 * Manages the host's independently rotating X-Wing KEM keys (short rotation window + explicit
 * destruction/zeroing of retired private keys) and single-use attested per-request recipient keys
 * (erased/zeroed immediately on consumption or expiry).
 */
export class SecretReplyV2KeyManager {
  private activeKey: ActiveKemKeyEntry;
  private readonly retiredKeys = new Map<string, RetiredKemKeyEntry>();
  private readonly singleUseByRequestId = new Map<string, SingleUseKemKeyEntry>();
  private readonly singleUseRequestIdByKemKeyId = new Map<string, string>();
  private readonly nowMs: () => number;
  private readonly rotationWindowMs: number;
  private readonly retiredGraceMs: number;
  private readonly singleUseTtlMs: number;
  private readonly provider: PqCryptoProvider;
  private readonly generateKeyId: () => string;
  private destroyed = false;

  constructor(options: SecretReplyV2KeyManagerOptions) {
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.provider = options.provider ?? webCryptoPqProvider;
    this.generateKeyId = options.generateKeyId ?? (() => defaultGenerateKemKeyId(this.provider));
    this.rotationWindowMs = Math.max(
      1_000,
      Math.floor(options.rotationWindowMs ?? SECRET_REPLY_V2_DEFAULT_KEM_ROTATION_WINDOW_MS),
    );
    this.retiredGraceMs = Math.max(
      0,
      Math.floor(options.retiredGraceMs ?? SECRET_REPLY_V2_DEFAULT_RETIRED_GRACE_MS),
    );
    this.singleUseTtlMs = Math.max(
      1_000,
      Math.floor(options.singleUseTtlMs ?? SECRET_REPLY_V2_DEFAULT_SINGLE_USE_TTL_MS),
    );

    const kemKeyId = requireNonEmptyString(options.initialKemKeyId, "initialKemKeyId");
    const pubCopy = pqToArrayBufferBytes(options.initialPublicKey);
    const secCopy = pqToArrayBufferBytes(options.initialSecretKey);
    if (!pqValidateXWingPublicKey(pubCopy)) {
      pqZeroBytes(secCopy);
      throw new PqCryptoError("invalid_field", "initialPublicKey failed X-Wing public key validation.");
    }
    if (secCopy.byteLength !== PQ_XWING_SECRET_KEY_BYTES) {
      pqZeroBytes(secCopy);
      throw new PqCryptoError("invalid_length", `initialSecretKey must be ${PQ_XWING_SECRET_KEY_BYTES} bytes.`);
    }

    const issuedAtMs = this.nowMs();
    this.activeKey = {
      kemKeyId,
      publicKey: pubCopy,
      secretKey: secCopy,
      issuedAtMs,
      expiresAtMs: issuedAtMs + this.rotationWindowMs,
    };
  }

  getActiveKemPublicInfo(): SecretReplyV2ActiveKemPublicInfo {
    this.assertNotDestroyed();
    return {
      kemKeyId: this.activeKey.kemKeyId,
      publicKey: pqToArrayBufferBytes(this.activeKey.publicKey),
      publicKeyB64u: pqEncodeBase64Url(this.activeKey.publicKey),
      issuedAtMs: this.activeKey.issuedAtMs,
      expiresAtMs: this.activeKey.expiresAtMs,
    };
  }

  isActiveKemExpired(nowMs = this.nowMs()): boolean {
    return this.destroyed || nowMs >= this.activeKey.expiresAtMs;
  }

  getKeyCounts(): { readonly active: number; readonly retired: number; readonly singleUse: number } {
    return {
      active: this.destroyed ? 0 : 1,
      retired: this.retiredKeys.size,
      singleUse: this.singleUseByRequestId.size,
    };
  }

  /**
   * Rotate the host's X-Wing recipient key independently of host identity.
   * Retires the previous active key into a bounded grace slot (or zeroes it immediately if
   * `retiredGraceMs === 0`), purges any expired retired/single-use keys, and returns the new
   * active public metadata plus a persistable copy of the new active secret key (zeroed by caller).
   */
  rotateHostKemKey(options?: {
    readonly kemKeyId?: string;
    readonly rotationWindowMs?: number;
    readonly retiredGraceMs?: number;
  }): {
    readonly previousKemKeyId: string;
    readonly active: SecretReplyV2ActiveKemPublicInfo;
    readonly newSecretKeyB64u: string;
  } {
    this.assertNotDestroyed();
    const now = this.nowMs();
    this.purgeExpiredKeys(now);

    const prev = this.activeKey;
    const graceMs = Math.max(0, Math.floor(options?.retiredGraceMs ?? this.retiredGraceMs));
    const nextWindowMs = Math.max(1_000, Math.floor(options?.rotationWindowMs ?? this.rotationWindowMs));

    if (graceMs === 0 || now >= prev.expiresAtMs) {
      pqZeroBytes(prev.secretKey);
    } else {
      // Bound retired key cache size; evict & zero oldest if at capacity.
      while (this.retiredKeys.size >= SECRET_REPLY_V2_MAX_RETIRED_KEYS) {
        const oldestKeyId = this.retiredKeys.keys().next().value;
        if (oldestKeyId === undefined) break;
        const oldest = this.retiredKeys.get(oldestKeyId);
        if (oldest) pqZeroBytes(oldest.secretKey);
        this.retiredKeys.delete(oldestKeyId);
      }
      this.retiredKeys.set(prev.kemKeyId, {
        ...prev,
        retiredAtMs: now,
        destroyAfterMs: Math.min(prev.expiresAtMs, now + graceMs),
      });
    }

    const nextPair = xwingGenerateKeyPair({ provider: this.provider });
    const nextKemKeyId =
      options?.kemKeyId !== undefined
        ? requireNonEmptyString(options.kemKeyId, "kemKeyId")
        : this.generateKeyId();
    if (
      nextKemKeyId === prev.kemKeyId ||
      this.retiredKeys.has(nextKemKeyId) ||
      this.singleUseRequestIdByKemKeyId.has(nextKemKeyId)
    ) {
      pqZeroBytes(nextPair.secretKey);
      throw new PqCryptoError("invalid_field", `KEM key ID "${nextKemKeyId}" is already in use.`);
    }

    const nextSecretB64u = pqEncodeBase64Url(nextPair.secretKey);
    this.activeKey = {
      kemKeyId: nextKemKeyId,
      publicKey: nextPair.publicKey,
      secretKey: nextPair.secretKey,
      issuedAtMs: now,
      expiresAtMs: now + nextWindowMs,
    };

    return {
      previousKemKeyId: prev.kemKeyId,
      active: this.getActiveKemPublicInfo(),
      newSecretKeyB64u: nextSecretB64u,
    };
  }

  /**
   * Explicitly purge and zero all retired host KEM keys and single-use keys whose TTL/grace
   * window has elapsed.
   */
  purgeExpiredKeys(nowMs = this.nowMs()): { readonly purgedRetired: number; readonly purgedSingleUse: number } {
    let purgedRetired = 0;
    for (const [kemKeyId, entry] of [...this.retiredKeys.entries()]) {
      if (nowMs >= entry.destroyAfterMs || nowMs >= entry.expiresAtMs) {
        pqZeroBytes(entry.secretKey);
        this.retiredKeys.delete(kemKeyId);
        purgedRetired += 1;
      }
    }

    let purgedSingleUse = 0;
    for (const [requestId, entry] of [...this.singleUseByRequestId.entries()]) {
      if (entry.consumed || nowMs >= entry.expiresAtMs) {
        pqZeroBytes(entry.secretKey);
        this.singleUseByRequestId.delete(requestId);
        this.singleUseRequestIdByKemKeyId.delete(entry.kemKeyId);
        purgedSingleUse += 1;
      }
    }

    return { purgedRetired, purgedSingleUse };
  }

  /**
   * Explicitly zero and destroy retired host KEM private keys immediately (e.g. once pending
   * requests expire or are resolved).
   */
  destroyRetiredKeysNow(options?: { readonly kemKeyId?: string }): number {
    if (options?.kemKeyId !== undefined) {
      const existing = this.retiredKeys.get(options.kemKeyId);
      if (!existing) return 0;
      pqZeroBytes(existing.secretKey);
      this.retiredKeys.delete(options.kemKeyId);
      return 1;
    }
    let count = 0;
    for (const [kemKeyId, entry] of [...this.retiredKeys.entries()]) {
      pqZeroBytes(entry.secretKey);
      this.retiredKeys.delete(kemKeyId);
      count += 1;
    }
    return count;
  }

  /**
   * Issue a single-use X-Wing recipient key bound strictly to `(requestId, threadId, bindingId,
   * bindingEpoch)` for per-request forward secrecy.
   */
  issueSingleUseKey(params: {
    readonly requestId: string;
    readonly threadId: string;
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly ttlMs?: number;
    readonly kemKeyId?: string;
  }): {
    readonly kemKeyId: string;
    readonly publicKey: Uint8Array<ArrayBuffer>;
    readonly publicKeyB64u: string;
    readonly issuedAtMs: number;
    readonly expiresAtMs: number;
  } {
    this.assertNotDestroyed();
    const requestId = requireNonEmptyString(params.requestId, "requestId");
    const threadId = requireNonEmptyString(params.threadId, "threadId");
    const bindingId = requireNonEmptyString(params.bindingId, "bindingId");
    if (!Number.isSafeInteger(params.bindingEpoch) || params.bindingEpoch < 0) {
      throw new PqCryptoError("invalid_field", "bindingEpoch must be a non-negative safe integer.");
    }

    const now = this.nowMs();
    this.purgeExpiredKeys(now);
    // Replace any existing single-use key for the same requestId (zeroing the prior key first).
    this.eraseSingleUseKeyForRequest(requestId);

    if (this.singleUseByRequestId.size >= SECRET_REPLY_V2_MAX_SINGLE_USE_KEYS) {
      throw new SecretReplyV2Error(
        "kem_capacity_exceeded",
        `Single-use KEM key table is full (max ${SECRET_REPLY_V2_MAX_SINGLE_USE_KEYS}).`,
        503,
      );
    }

    const ttlMs = Math.max(1_000, Math.floor(params.ttlMs ?? this.singleUseTtlMs));
    const pair = xwingGenerateKeyPair({ provider: this.provider });
    const kemKeyId =
      params.kemKeyId !== undefined
        ? requireNonEmptyString(params.kemKeyId, "kemKeyId")
        : `sru-${pqBytesToHex(this.provider.randomBytes(16))}`;
    if (
      kemKeyId === this.activeKey.kemKeyId ||
      this.retiredKeys.has(kemKeyId) ||
      this.singleUseRequestIdByKemKeyId.has(kemKeyId)
    ) {
      pqZeroBytes(pair.secretKey);
      throw new PqCryptoError("invalid_field", `Single-use KEM key ID "${kemKeyId}" is already in use.`);
    }

    const entry: SingleUseKemKeyEntry = {
      requestId,
      threadId,
      bindingId,
      bindingEpoch: params.bindingEpoch,
      kemKeyId,
      publicKey: pair.publicKey,
      secretKey: pair.secretKey,
      issuedAtMs: now,
      expiresAtMs: now + ttlMs,
      consumed: false,
    };
    this.singleUseByRequestId.set(requestId, entry);
    this.singleUseRequestIdByKemKeyId.set(kemKeyId, requestId);

    return {
      kemKeyId,
      publicKey: pqToArrayBufferBytes(pair.publicKey),
      publicKeyB64u: pqEncodeBase64Url(pair.publicKey),
      issuedAtMs: entry.issuedAtMs,
      expiresAtMs: entry.expiresAtMs,
    };
  }

  hasSingleUseKeyForRequest(requestId: string, nowMs = this.nowMs()): boolean {
    if (this.destroyed) return false;
    this.purgeExpiredKeys(nowMs);
    const entry = this.singleUseByRequestId.get(requestId);
    return entry !== undefined && !entry.consumed && nowMs < entry.expiresAtMs;
  }

  hasLiveKemKey(kemKeyId: string, nowMs = this.nowMs()): boolean {
    if (this.destroyed) return false;
    this.purgeExpiredKeys(nowMs);
    if (this.activeKey.kemKeyId === kemKeyId && nowMs < this.activeKey.expiresAtMs) {
      return true;
    }
    const retired = this.retiredKeys.get(kemKeyId);
    if (retired && nowMs < retired.destroyAfterMs && nowMs < retired.expiresAtMs) {
      return true;
    }
    const reqId = this.singleUseRequestIdByKemKeyId.get(kemKeyId);
    if (reqId) {
      const su = this.singleUseByRequestId.get(reqId);
      if (su && !su.consumed && nowMs < su.expiresAtMs) {
        return true;
      }
    }
    return false;
  }

  /**
   * Immediately zero and remove a single-use key for `requestId` (on consumption, decline,
   * expiry, cancellation, or thread cleanup).
   */
  eraseSingleUseKeyForRequest(requestId: string): boolean {
    const entry = this.singleUseByRequestId.get(requestId);
    if (!entry) return false;
    entry.consumed = true;
    pqZeroBytes(entry.secretKey);
    this.singleUseByRequestId.delete(requestId);
    this.singleUseRequestIdByKemKeyId.delete(entry.kemKeyId);
    return true;
  }

  /**
   * Consume a single-use key exactly once, zeroing its private key bytes immediately.
   */
  consumeSingleUseKey(requestId: string): boolean {
    return this.eraseSingleUseKeyForRequest(requestId);
  }

  /**
   * Resolve a decryption key snapshot for `(kemKeyId, requestId, threadId, bindingId, bindingEpoch)`.
   *
   * Security invariants:
   * - Purges expired retired & single-use keys first.
   * - When `requiredSingleUseKemKeyId` is supplied (an open request advertises `pqRecipientV2`),
   *   strictly requires `kemKeyId === requiredSingleUseKemKeyId` AND a live `single_use` key for
   *   `requestId`. On expiry, purge, consumption, or loss, returns `null` immediately and NEVER
   *   falls through to `host_active` or `host_retired`.
   * - If a single-use key is currently live for `requestId`, ONLY that exact single-use key is
   *   accepted (prevents downgrading a per-request forward-secret prompt to the host's static KEM key).
   * - Rejects cross-request single-use key reuse (`kemKeyId` belonging to another request).
   * - Returns a cloned `secretKeyCopy` (caller MUST zero it in `finally`).
   */
  resolveDecryptionKey(params: {
    readonly kemKeyId: string;
    readonly requestId: string;
    readonly threadId: string;
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly requiredSingleUseKemKeyId?: string;
    readonly nowMs?: number;
  }): ResolvedSecretReplyV2DecryptionKey | null {
    if (this.destroyed) return null;
    const now = params.nowMs ?? this.nowMs();
    this.purgeExpiredKeys(now);

    const requestSingleUse = this.singleUseByRequestId.get(params.requestId);
    if (params.requiredSingleUseKemKeyId !== undefined) {
      if (
        !requestSingleUse ||
        requestSingleUse.consumed ||
        now >= requestSingleUse.expiresAtMs ||
        params.kemKeyId !== params.requiredSingleUseKemKeyId ||
        requestSingleUse.kemKeyId !== params.requiredSingleUseKemKeyId ||
        requestSingleUse.threadId !== params.threadId ||
        requestSingleUse.bindingId !== params.bindingId ||
        requestSingleUse.bindingEpoch !== params.bindingEpoch
      ) {
        return null;
      }
      return {
        kind: "single_use",
        kemKeyId: requestSingleUse.kemKeyId,
        requestId: requestSingleUse.requestId,
        publicKey: pqToArrayBufferBytes(requestSingleUse.publicKey),
        secretKeyCopy: pqToArrayBufferBytes(requestSingleUse.secretKey),
        expiresAtMs: requestSingleUse.expiresAtMs,
      };
    }

    if (requestSingleUse) {
      if (
        requestSingleUse.consumed ||
        now >= requestSingleUse.expiresAtMs ||
        requestSingleUse.kemKeyId !== params.kemKeyId ||
        requestSingleUse.threadId !== params.threadId ||
        requestSingleUse.bindingId !== params.bindingId ||
        requestSingleUse.bindingEpoch !== params.bindingEpoch
      ) {
        return null;
      }
      return {
        kind: "single_use",
        kemKeyId: requestSingleUse.kemKeyId,
        requestId: requestSingleUse.requestId,
        publicKey: pqToArrayBufferBytes(requestSingleUse.publicKey),
        secretKeyCopy: pqToArrayBufferBytes(requestSingleUse.secretKey),
        expiresAtMs: requestSingleUse.expiresAtMs,
      };
    }

    // Refuse using a single-use key belonging to a different request.
    if (this.singleUseRequestIdByKemKeyId.has(params.kemKeyId)) {
      return null;
    }

    if (this.activeKey.kemKeyId === params.kemKeyId) {
      if (now >= this.activeKey.expiresAtMs) return null;
      return {
        kind: "host_active",
        kemKeyId: this.activeKey.kemKeyId,
        publicKey: pqToArrayBufferBytes(this.activeKey.publicKey),
        secretKeyCopy: pqToArrayBufferBytes(this.activeKey.secretKey),
        expiresAtMs: this.activeKey.expiresAtMs,
      };
    }

    const retired = this.retiredKeys.get(params.kemKeyId);
    if (retired) {
      if (now >= retired.destroyAfterMs || now >= retired.expiresAtMs) {
        pqZeroBytes(retired.secretKey);
        this.retiredKeys.delete(params.kemKeyId);
        return null;
      }
      return {
        kind: "host_retired",
        kemKeyId: retired.kemKeyId,
        publicKey: pqToArrayBufferBytes(retired.publicKey),
        secretKeyCopy: pqToArrayBufferBytes(retired.secretKey),
        expiresAtMs: Math.min(retired.destroyAfterMs, retired.expiresAtMs),
      };
    }

    return null;
  }

  /**
   * Re-check after an async decryption boundary that the resolved key is still live, unconsumed,
   * unexpired, and not destroyed. When `requiredSingleUseKemKeyId` is provided, also requires
   * `resolved.kind === "single_use"` and exact key ID match.
   */
  isResolvedKeyStillLive(
    resolved: ResolvedSecretReplyV2DecryptionKey,
    nowMs = this.nowMs(),
    options?: { readonly requiredSingleUseKemKeyId?: string },
  ): boolean {
    if (this.destroyed) return false;
    this.purgeExpiredKeys(nowMs);
    if (options?.requiredSingleUseKemKeyId !== undefined) {
      if (
        resolved.kind !== "single_use" ||
        resolved.kemKeyId !== options.requiredSingleUseKemKeyId ||
        !resolved.requestId
      ) {
        return false;
      }
      const entry = this.singleUseByRequestId.get(resolved.requestId);
      return (
        entry !== undefined &&
        !entry.consumed &&
        entry.kemKeyId === options.requiredSingleUseKemKeyId &&
        nowMs < entry.expiresAtMs
      );
    }
    if (resolved.kind === "single_use") {
      if (!resolved.requestId) return false;
      const entry = this.singleUseByRequestId.get(resolved.requestId);
      return (
        entry !== undefined &&
        !entry.consumed &&
        entry.kemKeyId === resolved.kemKeyId &&
        nowMs < entry.expiresAtMs
      );
    }
    if (this.activeKey.kemKeyId === resolved.kemKeyId) {
      return nowMs < this.activeKey.expiresAtMs;
    }
    const retired = this.retiredKeys.get(resolved.kemKeyId);
    return (
      retired !== undefined &&
      nowMs < retired.destroyAfterMs &&
      nowMs < retired.expiresAtMs
    );
  }

  /**
   * Zero and destroy every active, retired, and single-use private key held in memory.
   */
  destroyAll(): void {
    this.destroyed = true;
    pqZeroBytes(this.activeKey.secretKey);
    for (const entry of this.retiredKeys.values()) {
      pqZeroBytes(entry.secretKey);
    }
    this.retiredKeys.clear();
    for (const entry of this.singleUseByRequestId.values()) {
      entry.consumed = true;
      pqZeroBytes(entry.secretKey);
    }
    this.singleUseByRequestId.clear();
    this.singleUseRequestIdByKemKeyId.clear();
  }

  private assertNotDestroyed(): void {
    if (this.destroyed) {
      throw new SecretReplyV2Error("secret_box_v2_failed", "SecretReplyV2KeyManager has been destroyed.", 403);
    }
  }
}
