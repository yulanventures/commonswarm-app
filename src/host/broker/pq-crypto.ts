/**
 * Shared browser-safe Post-Quantum Cryptography (PQC) foundation for CommonSwarm.
 *
 * Security invariants:
 * - Zero Node-only imports (`node:*`, `Buffer`) and zero `localStorage` access so Web (Vite),
 *   Desktop (Electron), Mobile (Expo/Metro/Hermes), HostBroker (Node), and Edge (Deno)
 *   share identical canonical encodings, X-Wing draft-11 KEM, ML-DSA-65, hybrid signatures,
 *   HKDF-SHA-384, and AES-256-GCM primitives.
 * - Injectable `PqCryptoProvider` allows Hermes / native mobile adapters to supply OS entropy,
 *   SHA-384, HKDF-SHA-384, AES-256-GCM, Ed25519, and hardware-backed P-256 signing without
 *   weakening fail-closed checks.
 * - Strict canonical binary encoding (`LP(x) = u32be(len(x)) || x`), canonical unpadded
 *   base64url, strict decimal u64 strings, closed version/suite enums, and strict JSON carrier
 *   validation reject duplicates, unknown fields, malformed encodings, and oversize inputs
 *   BEFORE expensive cryptographic operations.
 * - Best-effort secret buffer zeroing (`pqZeroBytes`) in `finally` blocks.
 */
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

/* ---------------- Algorithm Sizes, Domains & Closed Enums ---------------- */

export const PQ_PROTOCOL_VERSION_V2 = 2 as const;

export const PQ_ML_KEM_768_PUBLIC_KEY_BYTES = 1184 as const;
export const PQ_ML_KEM_768_SECRET_KEY_BYTES = 2400 as const;
export const PQ_ML_KEM_768_CIPHERTEXT_BYTES = 1088 as const;
export const PQ_ML_KEM_768_SHARED_SECRET_BYTES = 32 as const;
export const PQ_ML_KEM_768_SEED_BYTES = 64 as const;
export const PQ_ML_KEM_768_MSG_BYTES = 32 as const;

export const PQ_X25519_PUBLIC_KEY_BYTES = 32 as const;
export const PQ_X25519_SECRET_KEY_BYTES = 32 as const;
export const PQ_X25519_SHARED_SECRET_BYTES = 32 as const;

export const PQ_XWING_PUBLIC_KEY_BYTES = 1216 as const;
export const PQ_XWING_SECRET_KEY_BYTES = 32 as const;
export const PQ_XWING_CIPHERTEXT_BYTES = 1120 as const;
export const PQ_XWING_SHARED_SECRET_BYTES = 32 as const;
export const PQ_XWING_ENCAPS_SEED_BYTES = 64 as const;
export const PQ_XWING_DRAFT_11_LABEL_HEX = "5c2e2f2f5e5c" as const;

export const PQ_ML_DSA_65_PUBLIC_KEY_BYTES = 1952 as const;
export const PQ_ML_DSA_65_SECRET_KEY_BYTES = 4032 as const;
export const PQ_ML_DSA_65_SIGNATURE_BYTES = 3309 as const;
export const PQ_ML_DSA_65_SEED_BYTES = 32 as const;
export const PQ_ML_DSA_65_SIGN_RAND_BYTES = 32 as const;

export const PQ_ED25519_PUBLIC_KEY_BYTES = 32 as const;
export const PQ_ED25519_SIGNATURE_BYTES = 64 as const;
export const PQ_P256_PUBLIC_KEY_BYTES = 65 as const;
export const PQ_P256_SIGNATURE_BYTES = 64 as const;

export const PQ_SHA384_BYTES = 48 as const;
export const PQ_HKDF_SHA384_MAX_OUTPUT_BYTES = 255 * PQ_SHA384_BYTES;
export const PQ_AES_256_GCM_KEY_BYTES = 32 as const;
export const PQ_AES_256_GCM_NONCE_BYTES = 12 as const;
export const PQ_AES_256_GCM_TAG_BYTES = 16 as const;
export const PQ_RELAY_NONCE_PREFIX_BYTES = 4 as const;
export const PQ_RELAY_RANDOM_BYTES = 32 as const;
export const PQ_RELAY_SESSION_ID_BYTES = 32 as const;

export const PQ_DEVICE_SCOPE_BINDING_SENTINEL = "-" as const;

export const PQ_DEVICE_ATTESTATION_DOMAIN_V2 = "commonswarm-device-pq-v2" as const;
export const PQ_OWNER_COMMAND_DOMAIN_V2 = "commonswarm-owner-command-pq-v2" as const;
export const PQ_DELEGATED_COMMAND_DOMAIN_V2 = "commonswarm-delegated-command-pq-v2" as const;
export const PQ_SECRET_BOX_DOMAIN_V2 = "commonswarm-secret-box-v2" as const;
export const PQ_SECRET_KEY_LABEL_V2 = "commonswarm-secret-key-v2" as const;
export const PQ_RELAY_CLIENT_HELLO_DOMAIN_V2 = "commonswarm-relay-pq-client-v2" as const;
export const PQ_RELAY_SERVER_HELLO_DOMAIN_V2 = "commonswarm-relay-pq-server-v2" as const;
export const PQ_RELAY_RECORD_DOMAIN_V2 = "commonswarm-relay-record-v2" as const;
export const PQ_CLOUD_RECORD_DOMAIN_V2 = "commonswarm-cloud-record-v2" as const;
export const PQ_HYBRID_KEY_FINGERPRINT_DOMAIN_V2 = "commonswarm-hybrid-key-fp-v2" as const;
export const PQ_ENROLLMENT_POP_DOMAIN_V2 = "commonswarm-enrollment-pop-v2" as const;
export const PQ_AUTHORITY_ROOT_FINGERPRINT_DOMAIN_V2 = "commonswarm-pq-authority-root-v2" as const;
export const PQ_RELAY_TICKET_AUTHORITY_DOMAIN_V2 = "commonswarm-relay-ticket-pq-auth-v2" as const;
export const PQ_GRANT_STATUS_AUTHORITY_DOMAIN_V2 = "commonswarm-grant-status-pq-auth-v2" as const;

export const PQ_PROTOCOL_FLOOR_LEGACY = 1 as const;
export const PQ_PROTOCOL_FLOOR_HYBRID_V2 = 2 as const;
export type PqProtocolFloor = typeof PQ_PROTOCOL_FLOOR_LEGACY | typeof PQ_PROTOCOL_FLOOR_HYBRID_V2;

export const PQ_AUTHORITY_SIG_SUITES_V2 = Object.freeze(["ed25519+ml-dsa-65"] as const);
export type PqAuthoritySigSuiteV2 = (typeof PQ_AUTHORITY_SIG_SUITES_V2)[number];

export const PQ_MAX_ENROLLMENT_POP_WINDOW_MS = 300_000 as const;
export const PQ_MAX_CLOCK_SKEW_FUTURE_MS = 10_000 as const;
export const PQ_MIN_CHALLENGE_NONCE_BYTES = 16 as const;
export const PQ_MAX_CHALLENGE_NONCE_BYTES = 64 as const;

export const PQ_RELAY_KDF_LABELS_V2 = Object.freeze({
  c2sKey: "commonswarm-relay-v2/c2s/key",
  s2cKey: "commonswarm-relay-v2/s2c/key",
  c2sNonce: "commonswarm-relay-v2/c2s/nonce",
  s2cNonce: "commonswarm-relay-v2/s2c/nonce",
} as const);

export const PQ_KEM_SUITES_V2 = Object.freeze(["xwing-draft11-hkdf-sha384-aes256gcm"] as const);
export type PqKemSuiteV2 = (typeof PQ_KEM_SUITES_V2)[number];

export const PQ_SIG_SUITES_V2 = Object.freeze(["ed25519+ml-dsa-65", "ecdsa-p256+ml-dsa-65"] as const);
export type PqSigSuiteV2 = (typeof PQ_SIG_SUITES_V2)[number];

export const PQ_HOST_SIG_SUITES_V2 = Object.freeze(["ed25519+ml-dsa-65"] as const);
export const PQ_DELEGATED_SIG_SUITES_V2 = Object.freeze(["ed25519+ml-dsa-65"] as const);
export const PQ_OWNER_SIG_SUITES_V2 = Object.freeze(["ecdsa-p256+ml-dsa-65", "ed25519+ml-dsa-65"] as const);

export const PQ_HYBRID_KEY_ROLES_V2 = Object.freeze(["host", "owner", "delegated"] as const);
export type PqHybridKeyRoleV2 = (typeof PQ_HYBRID_KEY_ROLES_V2)[number];

export const PQ_RELAY_DIRECTIONS_V2 = Object.freeze(["c2s", "s2c"] as const);
export type PqRelayDirectionV2 = (typeof PQ_RELAY_DIRECTIONS_V2)[number];

export const PQ_DEFAULT_MAX_CARRIER_JSON_BYTES = 65_536 as const;
export const PQ_DEFAULT_MAX_SIGNATURE_JSON_BYTES = 16_384 as const;
export const PQ_DEFAULT_MAX_SECRET_BOX_JSON_BYTES = 65_536 as const;

const U32_MAX = 0xffff_ffff;
const U64_MAX = 0xffff_ffff_ffff_ffffn;
const STRICT_U64_DECIMAL_RE = /^(?:0|[1-9][0-9]{0,19})$/;

const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64URL_DECODE_TABLE = new Int16Array(128).fill(-1);
for (let i = 0; i < 64; i += 1) {
  BASE64URL_DECODE_TABLE[BASE64URL_ALPHABET.charCodeAt(i)] = i;
}

const HEX_CHARS = "0123456789abcdef";
const textEncoder = new TextEncoder();

// Curve25519 field prime p = 2^255 - 19 and complete set of low-order Montgomery u-coordinates
// (order dividing cofactor 8 on the curve and its quadratic twist).
const X25519_PRIME = (1n << 255n) - 19n;
const X25519_LOW_ORDER_U: ReadonlySet<bigint> = new Set([
  0n,
  1n,
  X25519_PRIME - 1n,
  325606250916557431795983626356110631294008115727848805560023387167927233504n,
  39382357235489614581723060781553021112529911719440698176882885853963445705823n,
]);

/* ---------------- Typed Errors ---------------- */

export type PqCryptoErrorCode =
  | "invalid_encoding"
  | "invalid_base64url"
  | "invalid_u64"
  | "invalid_length"
  | "oversize_input"
  | "duplicate_json_key"
  | "unknown_json_field"
  | "missing_json_field"
  | "invalid_json"
  | "invalid_version"
  | "invalid_suite"
  | "invalid_role_suite"
  | "invalid_field"
  | "x25519_all_zero_shared_secret"
  | "kem_failed"
  | "signature_failed"
  | "aead_failed"
  | "provider_unavailable"
  | "protocol_downgrade_refused"
  | "pop_failed"
  | "attestation_failed"
  | "authority_failed"
  | "expired"
  | "revoked";

export class PqCryptoError extends Error {
  readonly code: PqCryptoErrorCode;

  constructor(code: PqCryptoErrorCode, message: string) {
    super(message);
    this.name = "PqCryptoError";
    this.code = code;
  }
}

/* ---------------- Closed Enum Guards ---------------- */

export function isPqVersionV2(value: unknown): value is typeof PQ_PROTOCOL_VERSION_V2 {
  return value === PQ_PROTOCOL_VERSION_V2;
}

export function isPqProtocolFloor(value: unknown): value is PqProtocolFloor {
  return value === PQ_PROTOCOL_FLOOR_LEGACY || value === PQ_PROTOCOL_FLOOR_HYBRID_V2;
}

export function isPqAuthoritySigSuiteV2(value: unknown): value is PqAuthoritySigSuiteV2 {
  return typeof value === "string" && (PQ_AUTHORITY_SIG_SUITES_V2 as readonly string[]).includes(value);
}

/**
 * Enforce a monotonic protocol version floor (1 = legacy, 2 = hybrid-PQ).
 * Fails closed on any invalid version or downgrade attempt below `currentFloor`.
 */
export function assertMonotonicProtocolFloor(
  currentFloor: PqProtocolFloor,
  incomingVersion: unknown,
  context = "protocol version",
): PqProtocolFloor {
  if (!isPqProtocolFloor(currentFloor)) {
    throw new PqCryptoError("invalid_version", `Invalid persisted floor for ${context}.`);
  }
  if (!isPqProtocolFloor(incomingVersion)) {
    throw new PqCryptoError(
      "invalid_version",
      `Unsupported ${context}: expected 1 or 2, got ${String(incomingVersion)}.`,
    );
  }
  if (incomingVersion < currentFloor) {
    throw new PqCryptoError(
      "protocol_downgrade_refused",
      `Refused downgrade of ${context} from floor v${currentFloor} to v${incomingVersion}.`,
    );
  }
  return incomingVersion;
}

export function isPqKemSuiteV2(value: unknown): value is PqKemSuiteV2 {
  return typeof value === "string" && (PQ_KEM_SUITES_V2 as readonly string[]).includes(value);
}

export function isPqSigSuiteV2(value: unknown): value is PqSigSuiteV2 {
  return typeof value === "string" && (PQ_SIG_SUITES_V2 as readonly string[]).includes(value);
}

export function isPqHybridKeyRoleV2(value: unknown): value is PqHybridKeyRoleV2 {
  return typeof value === "string" && (PQ_HYBRID_KEY_ROLES_V2 as readonly string[]).includes(value);
}

export type PqRoleSigSuiteV2<R extends PqHybridKeyRoleV2> = R extends "owner"
  ? PqSigSuiteV2
  : (typeof PQ_HOST_SIG_SUITES_V2)[number];

export function isPqSigSuiteAllowedForRole<R extends PqHybridKeyRoleV2>(
  role: R,
  suite: unknown,
): suite is PqRoleSigSuiteV2<R> {
  if (!isPqSigSuiteV2(suite)) return false;
  if (role === "host") {
    return (PQ_HOST_SIG_SUITES_V2 as readonly string[]).includes(suite);
  }
  if (role === "delegated") {
    return (PQ_DELEGATED_SIG_SUITES_V2 as readonly string[]).includes(suite);
  }
  if (role === "owner") {
    return (PQ_OWNER_SIG_SUITES_V2 as readonly string[]).includes(suite);
  }
  return false;
}

/**
 * Enforce exact role-specific signature suite policy:
 * - `host` and `delegated`: strictly `ed25519+ml-dsa-65`.
 * - `owner`: `ecdsa-p256+ml-dsa-65` by default; `ed25519+ml-dsa-65` allowed ONLY when
 *   `allowExistingEd25519OwnerProfile === true` for an existing Ed25519 owner profile.
 */
export function isPqSigSuiteAllowedForRolePolicy<R extends PqHybridKeyRoleV2>(
  role: R,
  suite: unknown,
  options?: { readonly allowExistingEd25519OwnerProfile?: boolean },
): suite is PqRoleSigSuiteV2<R> {
  if (!isPqSigSuiteAllowedForRole(role, suite)) return false;
  if (role === "owner" && suite === "ed25519+ml-dsa-65") {
    return options?.allowExistingEd25519OwnerProfile === true;
  }
  return true;
}

export function isPqRelayDirectionV2(value: unknown): value is PqRelayDirectionV2 {
  return typeof value === "string" && (PQ_RELAY_DIRECTIONS_V2 as readonly string[]).includes(value);
}

/* ---------------- Pure Byte, Hex, Zeroing & Base64url Helpers ---------------- */

export function pqToArrayBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(bytes.byteLength);
  const out = new Uint8Array(buffer);
  out.set(bytes);
  return out;
}

/**
 * Reject unpaired UTF-16 surrogates (lone high 0xD800..0xDBFF or lone low 0xDC00..0xDFFF)
 * before UTF-8 encoding so distinct strings can never alias via TextEncoder U+FFFD replacement.
 * Valid surrogate pairs (supplementary Unicode characters) are accepted.
 */
export function pqAssertWellFormedUnicode(text: string, fieldName = "string"): void {
  if (typeof text !== "string") {
    throw new PqCryptoError("invalid_encoding", `${fieldName} must be a string.`);
  }
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= text.length) {
        throw new PqCryptoError(
          "invalid_encoding",
          `${fieldName} contains an unpaired high UTF-16 surrogate.`,
        );
      }
      const next = text.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw new PqCryptoError(
          "invalid_encoding",
          `${fieldName} contains an unpaired high UTF-16 surrogate.`,
        );
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new PqCryptoError(
        "invalid_encoding",
        `${fieldName} contains an unpaired low UTF-16 surrogate.`,
      );
    }
  }
}

export function pqUtf8Encode(text: string): Uint8Array<ArrayBuffer> {
  pqAssertWellFormedUnicode(text, "UTF-8 string");
  return pqToArrayBufferBytes(textEncoder.encode(text));
}

export function pqBytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const b = bytes[i]!;
    out += HEX_CHARS[b >> 4]! + HEX_CHARS[b & 0x0f]!;
  }
  return out;
}

export function pqHexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new PqCryptoError("invalid_encoding", "Invalid hexadecimal byte string.");
  }
  const out = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let i = 0; i < out.byteLength; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function pqZeroBytes(...buffers: ReadonlyArray<Uint8Array | null | undefined>): void {
  for (const buf of buffers) {
    if (buf) {
      buf.fill(0);
    }
  }
}

export function pqConstantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function pqIsAllZeroBytes(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    acc |= bytes[i]!;
  }
  return acc === 0;
}

export function pqConcatBytes(parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const part of parts) {
    total += part.byteLength;
  }
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

export function pqEncodeBase64Url(bytes: Uint8Array): string {
  const len = bytes.byteLength;
  if (len === 0) return "";
  let out = "";
  for (let i = 0; i < len; i += 3) {
    const b0 = bytes[i]!;
    const has1 = i + 1 < len;
    const has2 = i + 2 < len;
    const b1 = has1 ? bytes[i + 1]! : 0;
    const b2 = has2 ? bytes[i + 2]! : 0;
    out += BASE64URL_ALPHABET[b0 >> 2]!;
    out += BASE64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]!;
    if (has1) out += BASE64URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)]!;
    if (has2) out += BASE64URL_ALPHABET[b2 & 0x3f]!;
  }
  return out;
}

export interface PqDecodeBase64UrlOptions {
  readonly exactBytes?: number;
  readonly minBytes?: number;
  readonly maxBytes?: number;
  readonly fieldName?: string;
}

/**
 * Strictly decode canonical unpadded base64url.
 * Rejects padding (`=`), non-alphabet chars, invalid lengths, oversize inputs,
 * and non-canonical trailing bits before decoding or allocating.
 */
export function pqDecodeBase64Url(
  value: unknown,
  options?: PqDecodeBase64UrlOptions,
): Uint8Array<ArrayBuffer> {
  const label = options?.fieldName ?? "base64url";
  if (typeof value !== "string") {
    throw new PqCryptoError("invalid_base64url", `${label} must be a canonical unpadded base64url string.`);
  }
  const len = value.length;
  const rem = len % 4;
  if (rem === 1) {
    throw new PqCryptoError("invalid_base64url", `${label} has invalid base64url length.`);
  }

  const fullQuads = (len - rem) / 4;
  const extraBytes = rem === 0 ? 0 : rem === 2 ? 1 : 2;
  const decodedByteLen = fullQuads * 3 + extraBytes;

  if (options?.maxBytes !== undefined && decodedByteLen > options.maxBytes) {
    throw new PqCryptoError(
      "oversize_input",
      `${label} exceeds maximum byte length of ${options.maxBytes}.`,
    );
  }
  if (value.indexOf("=") !== -1) {
    throw new PqCryptoError("invalid_base64url", `${label} must be unpadded base64url.`);
  }
  if (options?.exactBytes !== undefined && decodedByteLen !== options.exactBytes) {
    throw new PqCryptoError(
      "invalid_length",
      `${label} must decode to exactly ${options.exactBytes} bytes (got ${decodedByteLen}).`,
    );
  }
  if (options?.minBytes !== undefined && decodedByteLen < options.minBytes) {
    throw new PqCryptoError(
      "invalid_length",
      `${label} must decode to at least ${options.minBytes} bytes (got ${decodedByteLen}).`,
    );
  }

  if (len === 0) return new Uint8Array(new ArrayBuffer(0));

  const out = new Uint8Array(new ArrayBuffer(decodedByteLen));
  let outIdx = 0;
  let inIdx = 0;

  for (let q = 0; q < fullQuads; q += 1) {
    const c0 = value.charCodeAt(inIdx++);
    const c1 = value.charCodeAt(inIdx++);
    const c2 = value.charCodeAt(inIdx++);
    const c3 = value.charCodeAt(inIdx++);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128 || c3 >= 128) {
      throw new PqCryptoError("invalid_base64url", `${label} contains non-ASCII characters.`);
    }
    const v0 = BASE64URL_DECODE_TABLE[c0]!;
    const v1 = BASE64URL_DECODE_TABLE[c1]!;
    const v2 = BASE64URL_DECODE_TABLE[c2]!;
    const v3 = BASE64URL_DECODE_TABLE[c3]!;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw new PqCryptoError("invalid_base64url", `${label} contains invalid base64url characters.`);
    }
    out[outIdx++] = (v0 << 2) | (v1 >> 4);
    out[outIdx++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
    out[outIdx++] = ((v2 & 0x03) << 6) | v3;
  }

  if (rem === 2) {
    const c0 = value.charCodeAt(inIdx++);
    const c1 = value.charCodeAt(inIdx++);
    if (c0 >= 128 || c1 >= 128) {
      throw new PqCryptoError("invalid_base64url", `${label} contains non-ASCII characters.`);
    }
    const v0 = BASE64URL_DECODE_TABLE[c0]!;
    const v1 = BASE64URL_DECODE_TABLE[c1]!;
    if (v0 < 0 || v1 < 0 || (v1 & 0x0f) !== 0) {
      throw new PqCryptoError("invalid_base64url", `${label} is not canonical unpadded base64url.`);
    }
    out[outIdx++] = (v0 << 2) | (v1 >> 4);
  } else if (rem === 3) {
    const c0 = value.charCodeAt(inIdx++);
    const c1 = value.charCodeAt(inIdx++);
    const c2 = value.charCodeAt(inIdx++);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128) {
      throw new PqCryptoError("invalid_base64url", `${label} contains non-ASCII characters.`);
    }
    const v0 = BASE64URL_DECODE_TABLE[c0]!;
    const v1 = BASE64URL_DECODE_TABLE[c1]!;
    const v2 = BASE64URL_DECODE_TABLE[c2]!;
    if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 0x03) !== 0) {
      throw new PqCryptoError("invalid_base64url", `${label} is not canonical unpadded base64url.`);
    }
    out[outIdx++] = (v0 << 2) | (v1 >> 4);
    out[outIdx++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
  }

  return out;
}

export function pqTryDecodeBase64Url(
  value: unknown,
  options?: PqDecodeBase64UrlOptions,
): Uint8Array<ArrayBuffer> | null {
  try {
    return pqDecodeBase64Url(value, options);
  } catch {
    return null;
  }
}

/* ---------------- Strict u64 & Canonical LP(x) Binary Encoding ---------------- */

export type PqU64Input = bigint | number | string;

/**
 * Parse a strict canonical unsigned 64-bit decimal string (`"0"` or `[1-9][0-9]*`, <= 2^64 - 1).
 */
export function parseStrictU64Decimal(value: unknown, fieldName = "u64"): bigint {
  if (typeof value !== "string" || !STRICT_U64_DECIMAL_RE.test(value)) {
    throw new PqCryptoError(
      "invalid_u64",
      `${fieldName} must be a canonical unsigned 64-bit decimal string.`,
    );
  }
  const parsed = BigInt(value);
  if (parsed < 0n || parsed > U64_MAX) {
    throw new PqCryptoError("invalid_u64", `${fieldName} exceeds uint64 range.`);
  }
  return parsed;
}

export function normalizePqU64(value: PqU64Input, fieldName = "u64"): bigint {
  if (typeof value === "bigint") {
    if (value < 0n || value > U64_MAX) {
      throw new PqCryptoError("invalid_u64", `${fieldName} is out of uint64 range.`);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new PqCryptoError("invalid_u64", `${fieldName} must be a non-negative safe integer.`);
    }
    return BigInt(value);
  }
  if (typeof value === "string") {
    return parseStrictU64Decimal(value, fieldName);
  }
  throw new PqCryptoError("invalid_u64", `${fieldName} must be a uint64 value.`);
}

export function formatStrictU64Decimal(value: bigint | number, fieldName = "u64"): string {
  return normalizePqU64(value, fieldName).toString(10);
}

export function pqEncodeU32Be(value: number): Uint8Array<ArrayBuffer> {
  if (!Number.isInteger(value) || value < 0 || value > U32_MAX) {
    throw new PqCryptoError("invalid_encoding", `u32be value out of range: ${String(value)}`);
  }
  const out = new Uint8Array(new ArrayBuffer(4));
  const view = new DataView(out.buffer);
  view.setUint32(0, value, false);
  return out;
}

export function pqEncodeU64Be(value: PqU64Input, fieldName = "u64"): Uint8Array<ArrayBuffer> {
  const n = normalizePqU64(value, fieldName);
  const out = new Uint8Array(new ArrayBuffer(8));
  const view = new DataView(out.buffer);
  view.setBigUint64(0, n, false);
  return out;
}

/**
 * `LP(x) = u32be(len(x)) || x`
 */
export function pqEncodeLp(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (!(bytes instanceof Uint8Array)) {
    throw new PqCryptoError("invalid_encoding", "LP input must be a Uint8Array.");
  }
  if (bytes.byteLength > U32_MAX) {
    throw new PqCryptoError("oversize_input", "LP input exceeds u32be maximum length.");
  }
  const out = new Uint8Array(new ArrayBuffer(4 + bytes.byteLength));
  const view = new DataView(out.buffer);
  view.setUint32(0, bytes.byteLength, false);
  out.set(bytes, 4);
  return out;
}

export type PqCanonicalField =
  | { readonly kind: "utf8"; readonly value: string }
  | { readonly kind: "bytes"; readonly value: Uint8Array }
  | { readonly kind: "u64"; readonly value: PqU64Input }
  | { readonly kind: "empty" };

const EMPTY_BYTES = new Uint8Array(new ArrayBuffer(0));

export function pqEncodeFields(fields: readonly PqCanonicalField[]): Uint8Array<ArrayBuffer> {
  const encodedParts: Uint8Array<ArrayBuffer>[] = [];
  for (let i = 0; i < fields.length; i += 1) {
    const field = fields[i]!;
    if (field.kind === "utf8") {
      encodedParts.push(pqEncodeLp(pqUtf8Encode(field.value)));
    } else if (field.kind === "bytes") {
      encodedParts.push(pqEncodeLp(field.value));
    } else if (field.kind === "u64") {
      encodedParts.push(pqEncodeLp(pqEncodeU64Be(field.value, `field[${i}]`)));
    } else if (field.kind === "empty") {
      encodedParts.push(pqEncodeLp(EMPTY_BYTES));
    } else {
      throw new PqCryptoError("invalid_encoding", `Unsupported canonical field kind at index ${i}.`);
    }
  }
  return pqConcatBytes(encodedParts);
}

export function pqDecodeLpFields(
  encoded: Uint8Array,
  expectedCount?: number,
): Uint8Array<ArrayBuffer>[] {
  if (!(encoded instanceof Uint8Array)) {
    throw new PqCryptoError("invalid_encoding", "LP buffer must be a Uint8Array.");
  }
  const view = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength);
  const fields: Uint8Array<ArrayBuffer>[] = [];
  let offset = 0;
  while (offset < encoded.byteLength) {
    if (offset + 4 > encoded.byteLength) {
      throw new PqCryptoError("invalid_encoding", "Truncated LP length prefix.");
    }
    const len = view.getUint32(offset, false);
    offset += 4;
    if (offset + len > encoded.byteLength) {
      throw new PqCryptoError("invalid_encoding", "Truncated LP field payload.");
    }
    fields.push(pqToArrayBufferBytes(encoded.subarray(offset, offset + len)));
    offset += len;
  }
  if (expectedCount !== undefined && fields.length !== expectedCount) {
    throw new PqCryptoError(
      "invalid_encoding",
      `Expected ${expectedCount} LP fields, decoded ${fields.length}.`,
    );
  }
  return fields;
}

/* ---------------- Strict JSON Carrier Scanner & Validator ---------------- */

const JSON_NUMBER_STICKY_RE = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

function isJsonWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

/**
 * Scan raw RFC 8259 JSON text and reject duplicate object keys (including Unicode-escaped
 * aliases like `"a"` and `"\u0061"`), excessive nesting depth, and malformed syntax BEFORE
 * allocating full parsed objects or invoking cryptography.
 */
function assertJsonHasNoDuplicateKeys(rawJson: string, maxDepth: number): void {
  const len = rawJson.length;
  let pos = 0;

  function skipWs(): void {
    while (pos < len && isJsonWhitespace(rawJson.charCodeAt(pos))) {
      pos += 1;
    }
  }

  function scanString(): string {
    if (pos >= len || rawJson.charCodeAt(pos) !== 0x22) {
      throw new PqCryptoError("invalid_json", "Expected JSON string.");
    }
    const start = pos;
    pos += 1;
    while (pos < len) {
      const ch = rawJson.charCodeAt(pos);
      if (ch === 0x22) {
        pos += 1;
        const slice = rawJson.slice(start, pos);
        let decoded: string;
        try {
          decoded = JSON.parse(slice) as string;
        } catch {
          throw new PqCryptoError("invalid_json", "Malformed JSON string literal.");
        }
        pqAssertWellFormedUnicode(decoded, "JSON string");
        return decoded;
      }
      if (ch === 0x5c) {
        pos += 2;
        continue;
      }
      if (ch < 0x20) {
        throw new PqCryptoError("invalid_json", "Unescaped control character in JSON string.");
      }
      pos += 1;
    }
    throw new PqCryptoError("invalid_json", "Unterminated JSON string.");
  }

  function scanValue(depth: number): void {
    if (depth > maxDepth) {
      throw new PqCryptoError("oversize_input", `JSON nesting exceeds maximum depth of ${maxDepth}.`);
    }
    skipWs();
    if (pos >= len) {
      throw new PqCryptoError("invalid_json", "Unexpected end of JSON input.");
    }
    const ch = rawJson.charCodeAt(pos);
    if (ch === 0x7b) {
      // '{'
      pos += 1;
      skipWs();
      if (pos < len && rawJson.charCodeAt(pos) === 0x7d) {
        pos += 1;
        return;
      }
      const seenKeys = new Set<string>();
      for (;;) {
        skipWs();
        const key = scanString();
        if (seenKeys.has(key)) {
          throw new PqCryptoError("duplicate_json_key", `Duplicate JSON key "${key}".`);
        }
        seenKeys.add(key);
        skipWs();
        if (pos >= len || rawJson.charCodeAt(pos) !== 0x3a) {
          throw new PqCryptoError("invalid_json", "Expected ':' after JSON object key.");
        }
        pos += 1;
        scanValue(depth + 1);
        skipWs();
        if (pos >= len) {
          throw new PqCryptoError("invalid_json", "Unterminated JSON object.");
        }
        const sep = rawJson.charCodeAt(pos);
        if (sep === 0x2c) {
          pos += 1;
          continue;
        }
        if (sep === 0x7d) {
          pos += 1;
          return;
        }
        throw new PqCryptoError("invalid_json", "Expected ',' or '}' in JSON object.");
      }
    }
    if (ch === 0x5b) {
      // '['
      pos += 1;
      skipWs();
      if (pos < len && rawJson.charCodeAt(pos) === 0x5d) {
        pos += 1;
        return;
      }
      for (;;) {
        scanValue(depth + 1);
        skipWs();
        if (pos >= len) {
          throw new PqCryptoError("invalid_json", "Unterminated JSON array.");
        }
        const sep = rawJson.charCodeAt(pos);
        if (sep === 0x2c) {
          pos += 1;
          continue;
        }
        if (sep === 0x5d) {
          pos += 1;
          return;
        }
        throw new PqCryptoError("invalid_json", "Expected ',' or ']' in JSON array.");
      }
    }
    if (ch === 0x22) {
      scanString();
      return;
    }
    if (rawJson.startsWith("true", pos)) {
      pos += 4;
      return;
    }
    if (rawJson.startsWith("false", pos)) {
      pos += 5;
      return;
    }
    if (rawJson.startsWith("null", pos)) {
      pos += 4;
      return;
    }
    // Number
    JSON_NUMBER_STICKY_RE.lastIndex = pos;
    const numMatch = JSON_NUMBER_STICKY_RE.exec(rawJson);
    if (!numMatch) {
      throw new PqCryptoError("invalid_json", "Invalid JSON token.");
    }
    pos += numMatch[0].length;
  }

  scanValue(0);
  skipWs();
  if (pos !== len) {
    throw new PqCryptoError("invalid_json", "Unexpected trailing characters after JSON value.");
  }
}

export interface StrictJsonObjectOptions {
  readonly maxBytes: number;
  readonly allowedKeys: ReadonlySet<string>;
  readonly requiredKeys?: ReadonlySet<string>;
  readonly maxDepth?: number;
}

export function assertStrictObjectKeys(
  value: unknown,
  allowedKeys: ReadonlySet<string>,
  requiredKeys?: ReadonlySet<string>,
): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new PqCryptoError("invalid_json", "Expected a JSON object.");
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj);
  for (const key of keys) {
    if (!allowedKeys.has(key)) {
      throw new PqCryptoError("unknown_json_field", `Unknown field "${key}".`);
    }
  }
  if (requiredKeys) {
    for (const req of requiredKeys) {
      if (!Object.prototype.hasOwnProperty.call(obj, req) || obj[req] === undefined) {
        throw new PqCryptoError("missing_json_field", `Missing required field "${req}".`);
      }
    }
  }
  return obj;
}

/**
 * Strictly parse a JSON carrier object: enforces UTF-8 byte ceiling, rejects duplicate keys
 * at every nesting level, rejects unknown fields, and checks required keys BEFORE any crypto.
 */
export function parseStrictJsonObject(
  rawJson: string,
  options: StrictJsonObjectOptions,
): Record<string, unknown> {
  if (typeof rawJson !== "string") {
    throw new PqCryptoError("invalid_json", "JSON carrier must be a string.");
  }
  if (rawJson.length > options.maxBytes) {
    throw new PqCryptoError(
      "oversize_input",
      `JSON carrier exceeds maximum size of ${options.maxBytes} bytes.`,
    );
  }
  pqAssertWellFormedUnicode(rawJson, "JSON carrier");
  const utf8Bytes = textEncoder.encode(rawJson).byteLength;
  if (utf8Bytes > options.maxBytes) {
    throw new PqCryptoError(
      "oversize_input",
      `JSON carrier exceeds maximum size of ${options.maxBytes} UTF-8 bytes.`,
    );
  }
  assertJsonHasNoDuplicateKeys(rawJson, options.maxDepth ?? 8);
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new PqCryptoError("invalid_json", "Malformed JSON carrier.");
  }
  return assertStrictObjectKeys(parsed, options.allowedKeys, options.requiredKeys);
}

/* ---------------- Injectable Crypto Provider (WebCrypto Default) ---------------- */

export interface PqCryptoProvider {
  randomBytes(length: number): Uint8Array<ArrayBuffer>;
  sha384(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>>;
  hkdfSha384(
    ikm: Uint8Array,
    salt: Uint8Array,
    info: Uint8Array,
    lengthBytes: number,
  ): Promise<Uint8Array<ArrayBuffer>>;
  aes256GcmEncrypt(
    key: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array,
    aad: Uint8Array,
  ): Promise<Uint8Array<ArrayBuffer>>;
  aes256GcmDecrypt(
    key: Uint8Array,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
    aad: Uint8Array,
  ): Promise<Uint8Array<ArrayBuffer>>;
  verifyEd25519(
    publicKey: Uint8Array,
    signature: Uint8Array,
    message: Uint8Array,
  ): Promise<boolean>;
  signEd25519?(
    privateKey: CryptoKey,
    message: Uint8Array,
  ): Promise<Uint8Array<ArrayBuffer>>;
  verifyP256(
    publicKeyRaw65: Uint8Array,
    signatureP1363_64: Uint8Array,
    message: Uint8Array,
  ): Promise<boolean>;
  signP256?(
    privateKey: CryptoKey,
    message: Uint8Array,
  ): Promise<Uint8Array<ArrayBuffer>>;
}

function getWebCrypto(): Crypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle || typeof c.getRandomValues !== "function") {
    throw new PqCryptoError(
      "provider_unavailable",
      "Standard WebCrypto (globalThis.crypto.subtle) is not available in this runtime.",
    );
  }
  return c;
}

export const webCryptoPqProvider: PqCryptoProvider = Object.freeze({
  randomBytes(length: number): Uint8Array<ArrayBuffer> {
    if (!Number.isInteger(length) || length < 0) {
      throw new PqCryptoError("invalid_length", `Invalid randomBytes length: ${String(length)}`);
    }
    const c = getWebCrypto();
    const out = new Uint8Array(new ArrayBuffer(length));
    if (length > 0) {
      c.getRandomValues(out);
    }
    return out;
  },

  async sha384(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
    const c = getWebCrypto();
    const digest = await c.subtle.digest("SHA-384", pqToArrayBufferBytes(data));
    return new Uint8Array(digest);
  },

  async hkdfSha384(
    ikm: Uint8Array,
    salt: Uint8Array,
    info: Uint8Array,
    lengthBytes: number,
  ): Promise<Uint8Array<ArrayBuffer>> {
    if (ikm.byteLength === 0) {
      throw new PqCryptoError("invalid_length", "HKDF-SHA-384 IKM must be non-empty.");
    }
    if (!Number.isInteger(lengthBytes) || lengthBytes < 1 || lengthBytes > PQ_HKDF_SHA384_MAX_OUTPUT_BYTES) {
      throw new PqCryptoError(
        "invalid_length",
        `HKDF-SHA-384 output length must be 1..${PQ_HKDF_SHA384_MAX_OUTPUT_BYTES} bytes.`,
      );
    }
    const c = getWebCrypto();
    const ikmCopy = pqToArrayBufferBytes(ikm);
    const saltCopy = pqToArrayBufferBytes(salt);
    const infoCopy = pqToArrayBufferBytes(info);
    try {
      const baseKey = await c.subtle.importKey("raw", ikmCopy, "HKDF", false, ["deriveBits"]);
      const derived = await c.subtle.deriveBits(
        {
          name: "HKDF",
          hash: "SHA-384",
          salt: saltCopy,
          info: infoCopy,
        },
        baseKey,
        lengthBytes * 8,
      );
      return new Uint8Array(derived);
    } finally {
      pqZeroBytes(ikmCopy);
    }
  },

  async aes256GcmEncrypt(
    key: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array,
    aad: Uint8Array,
  ): Promise<Uint8Array<ArrayBuffer>> {
    if (key.byteLength !== PQ_AES_256_GCM_KEY_BYTES) {
      throw new PqCryptoError("invalid_length", "AES-256-GCM key must be 32 bytes.");
    }
    if (nonce.byteLength !== PQ_AES_256_GCM_NONCE_BYTES) {
      throw new PqCryptoError("invalid_length", "AES-256-GCM nonce must be 12 bytes.");
    }
    const c = getWebCrypto();
    const keyCopy = pqToArrayBufferBytes(key);
    const nonceCopy = pqToArrayBufferBytes(nonce);
    const aadCopy = pqToArrayBufferBytes(aad);
    const plaintextCopy = pqToArrayBufferBytes(plaintext);
    try {
      const aesKey = await c.subtle.importKey("raw", keyCopy, { name: "AES-GCM" }, false, ["encrypt"]);
      const encrypted = await c.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: nonceCopy,
          additionalData: aadCopy,
          tagLength: PQ_AES_256_GCM_TAG_BYTES * 8,
        },
        aesKey,
        plaintextCopy,
      );
      return new Uint8Array(encrypted);
    } finally {
      pqZeroBytes(keyCopy, plaintextCopy);
    }
  },

  async aes256GcmDecrypt(
    key: Uint8Array,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
    aad: Uint8Array,
  ): Promise<Uint8Array<ArrayBuffer>> {
    if (key.byteLength !== PQ_AES_256_GCM_KEY_BYTES) {
      throw new PqCryptoError("invalid_length", "AES-256-GCM key must be 32 bytes.");
    }
    if (nonce.byteLength !== PQ_AES_256_GCM_NONCE_BYTES) {
      throw new PqCryptoError("invalid_length", "AES-256-GCM nonce must be 12 bytes.");
    }
    if (ciphertext.byteLength < PQ_AES_256_GCM_TAG_BYTES) {
      throw new PqCryptoError("aead_failed", "AES-256-GCM authentication failed.");
    }
    const c = getWebCrypto();
    const keyCopy = pqToArrayBufferBytes(key);
    const nonceCopy = pqToArrayBufferBytes(nonce);
    const aadCopy = pqToArrayBufferBytes(aad);
    const ciphertextCopy = pqToArrayBufferBytes(ciphertext);
    try {
      const aesKey = await c.subtle.importKey("raw", keyCopy, { name: "AES-GCM" }, false, ["decrypt"]);
      const decrypted = await c.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: nonceCopy,
          additionalData: aadCopy,
          tagLength: PQ_AES_256_GCM_TAG_BYTES * 8,
        },
        aesKey,
        ciphertextCopy,
      );
      return new Uint8Array(decrypted);
    } catch {
      throw new PqCryptoError("aead_failed", "AES-256-GCM authentication failed.");
    } finally {
      pqZeroBytes(keyCopy);
    }
  },

  async verifyEd25519(
    publicKey: Uint8Array,
    signature: Uint8Array,
    message: Uint8Array,
  ): Promise<boolean> {
    if (
      publicKey.byteLength !== PQ_ED25519_PUBLIC_KEY_BYTES ||
      signature.byteLength !== PQ_ED25519_SIGNATURE_BYTES
    ) {
      return false;
    }
    try {
      const c = getWebCrypto();
      const pubKeyCopy = pqToArrayBufferBytes(publicKey);
      const sigCopy = pqToArrayBufferBytes(signature);
      const msgCopy = pqToArrayBufferBytes(message);
      const pubKey = await c.subtle.importKey(
        "raw",
        pubKeyCopy,
        { name: "Ed25519" },
        false,
        ["verify"],
      );
      return await c.subtle.verify(
        { name: "Ed25519" },
        pubKey,
        sigCopy,
        msgCopy,
      );
    } catch {
      return false;
    }
  },

  async signEd25519(privateKey: CryptoKey, message: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
    const c = getWebCrypto();
    const sig = await c.subtle.sign({ name: "Ed25519" }, privateKey, pqToArrayBufferBytes(message));
    const sigBytes = new Uint8Array(sig);
    if (sigBytes.byteLength !== PQ_ED25519_SIGNATURE_BYTES) {
      throw new PqCryptoError("signature_failed", "Ed25519 signature must be 64 bytes.");
    }
    return sigBytes;
  },

  async verifyP256(
    publicKeyRaw65: Uint8Array,
    signatureP1363_64: Uint8Array,
    message: Uint8Array,
  ): Promise<boolean> {
    if (
      publicKeyRaw65.byteLength !== PQ_P256_PUBLIC_KEY_BYTES ||
      publicKeyRaw65[0] !== 0x04 ||
      signatureP1363_64.byteLength !== PQ_P256_SIGNATURE_BYTES
    ) {
      return false;
    }
    try {
      const c = getWebCrypto();
      const pubKeyCopy = pqToArrayBufferBytes(publicKeyRaw65);
      const sigCopy = pqToArrayBufferBytes(signatureP1363_64);
      const msgCopy = pqToArrayBufferBytes(message);
      const pubKey = await c.subtle.importKey(
        "raw",
        pubKeyCopy,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      return await c.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        pubKey,
        sigCopy,
        msgCopy,
      );
    } catch {
      return false;
    }
  },

  async signP256(privateKey: CryptoKey, message: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
    const c = getWebCrypto();
    const sig = await c.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      pqToArrayBufferBytes(message),
    );
    const sigBytes = new Uint8Array(sig);
    if (sigBytes.byteLength !== PQ_P256_SIGNATURE_BYTES) {
      throw new PqCryptoError("signature_failed", "ECDSA P-256 signature must be 64 IEEE P1363 bytes.");
    }
    return sigBytes;
  },
});

/* ---------------- H = SHA-384, K = HKDF-SHA-384, and AES-256-GCM ---------------- */

/**
 * `H(data) = SHA-384(data)` (48 bytes).
 */
export async function pqSha384(
  data: Uint8Array,
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<Uint8Array<ArrayBuffer>> {
  const dataCopy = pqToArrayBufferBytes(data);
  const digest = await provider.sha384(dataCopy);
  if (digest.byteLength !== PQ_SHA384_BYTES) {
    throw new PqCryptoError("provider_unavailable", "SHA-384 provider did not return 48 bytes.");
  }
  return pqToArrayBufferBytes(digest);
}

/**
 * `K(label, th, ss, n) = HKDF-SHA-384(ss, salt=th, info=LP(UTF8(label)) || LP(th), length=n)`
 */
export async function pqDeriveKeyK(
  label: string,
  transcriptHash: Uint8Array,
  sharedSecret: Uint8Array,
  lengthBytes: number,
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<Uint8Array<ArrayBuffer>> {
  if (typeof label !== "string" || label.length === 0) {
    throw new PqCryptoError("invalid_field", "KDF label must be a non-empty string.");
  }
  pqAssertWellFormedUnicode(label, "KDF label");
  if (!(transcriptHash instanceof Uint8Array)) {
    throw new PqCryptoError("invalid_field", "KDF transcript hash must be a Uint8Array.");
  }
  if (!(sharedSecret instanceof Uint8Array) || sharedSecret.byteLength === 0) {
    throw new PqCryptoError("invalid_length", "KDF shared secret must be non-empty.");
  }
  if (!Number.isInteger(lengthBytes) || lengthBytes < 1 || lengthBytes > PQ_HKDF_SHA384_MAX_OUTPUT_BYTES) {
    throw new PqCryptoError(
      "invalid_length",
      `KDF length must be 1..${PQ_HKDF_SHA384_MAX_OUTPUT_BYTES} bytes.`,
    );
  }
  const thCopy = pqToArrayBufferBytes(transcriptHash);
  const ssCopy = pqToArrayBufferBytes(sharedSecret);
  try {
    const info = pqEncodeFields([
      { kind: "utf8", value: label },
      { kind: "bytes", value: thCopy },
    ]);
    const derived = await provider.hkdfSha384(ssCopy, thCopy, info, lengthBytes);
    if (derived.byteLength !== lengthBytes) {
      throw new PqCryptoError("provider_unavailable", `HKDF-SHA-384 provider returned ${derived.byteLength} bytes.`);
    }
    return pqToArrayBufferBytes(derived);
  } finally {
    pqZeroBytes(ssCopy);
  }
}

export async function pqAes256GcmEncrypt(
  params: {
    readonly key: Uint8Array;
    readonly nonce: Uint8Array;
    readonly plaintext: Uint8Array;
    readonly aad: Uint8Array;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<Uint8Array<ArrayBuffer>> {
  if (params.key.byteLength !== PQ_AES_256_GCM_KEY_BYTES) {
    throw new PqCryptoError("invalid_length", "AES-256-GCM key must be 32 bytes.");
  }
  if (params.nonce.byteLength !== PQ_AES_256_GCM_NONCE_BYTES) {
    throw new PqCryptoError("invalid_length", "AES-256-GCM nonce must be 12 bytes.");
  }
  const keyCopy = pqToArrayBufferBytes(params.key);
  const nonceCopy = pqToArrayBufferBytes(params.nonce);
  const plaintextCopy = pqToArrayBufferBytes(params.plaintext);
  const aadCopy = pqToArrayBufferBytes(params.aad);
  try {
    return await provider.aes256GcmEncrypt(keyCopy, nonceCopy, plaintextCopy, aadCopy);
  } finally {
    pqZeroBytes(keyCopy, plaintextCopy);
  }
}

export async function pqAes256GcmDecrypt(
  params: {
    readonly key: Uint8Array;
    readonly nonce: Uint8Array;
    readonly ciphertext: Uint8Array;
    readonly aad: Uint8Array;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<Uint8Array<ArrayBuffer>> {
  if (params.key.byteLength !== PQ_AES_256_GCM_KEY_BYTES) {
    throw new PqCryptoError("invalid_length", "AES-256-GCM key must be 32 bytes.");
  }
  if (params.nonce.byteLength !== PQ_AES_256_GCM_NONCE_BYTES) {
    throw new PqCryptoError("invalid_length", "AES-256-GCM nonce must be 12 bytes.");
  }
  if (params.ciphertext.byteLength < PQ_AES_256_GCM_TAG_BYTES) {
    throw new PqCryptoError("aead_failed", "AES-256-GCM authentication failed.");
  }
  const keyCopy = pqToArrayBufferBytes(params.key);
  const nonceCopy = pqToArrayBufferBytes(params.nonce);
  const ciphertextCopy = pqToArrayBufferBytes(params.ciphertext);
  const aadCopy = pqToArrayBufferBytes(params.aad);
  try {
    return await provider.aes256GcmDecrypt(keyCopy, nonceCopy, ciphertextCopy, aadCopy);
  } finally {
    pqZeroBytes(keyCopy);
  }
}

/* ---------------- X-Wing Draft Revision 11 (ML-KEM-768 + X25519) ---------------- */

function isLowOrderX25519Point(point32: Uint8Array): boolean {
  if (point32.byteLength !== PQ_X25519_PUBLIC_KEY_BYTES) return true;
  let u = 0n;
  for (let i = 31; i >= 0; i -= 1) {
    const byte = i === 31 ? point32[i]! & 0x7f : point32[i]!;
    u = (u << 8n) | BigInt(byte);
  }
  return X25519_LOW_ORDER_U.has(u % X25519_PRIME);
}

export interface XWingKeyPair {
  readonly publicKey: Uint8Array<ArrayBuffer>; // 1216 bytes: pk_M (1184) || pk_X (32)
  readonly secretKey: Uint8Array<ArrayBuffer>; // 32-byte seed
}

export interface XWingEncapsulation {
  readonly cipherText: Uint8Array<ArrayBuffer>; // 1120 bytes: ct_M (1088) || ct_X (32)
  readonly sharedSecret: Uint8Array<ArrayBuffer>; // 32 bytes
}

/**
 * Generate an X-Wing draft-11 key pair (1216-byte public key, 32-byte decapsulation seed).
 * Uses `provider.randomBytes(32)` when no deterministic seed is supplied.
 */
export function xwingGenerateKeyPair(options?: {
  readonly seed?: Uint8Array;
  readonly provider?: PqCryptoProvider;
}): XWingKeyPair {
  const provider = options?.provider ?? webCryptoPqProvider;
  let ownedSeed: Uint8Array<ArrayBuffer> | null = null;
  try {
    let seed: Uint8Array;
    if (options?.seed !== undefined) {
      if (!(options.seed instanceof Uint8Array) || options.seed.byteLength !== PQ_XWING_SECRET_KEY_BYTES) {
        throw new PqCryptoError(
          "invalid_length",
          `X-Wing seed must be exactly ${PQ_XWING_SECRET_KEY_BYTES} bytes.`,
        );
      }
      seed = options.seed;
    } else {
      ownedSeed = provider.randomBytes(PQ_XWING_SECRET_KEY_BYTES);
      seed = ownedSeed;
    }
    const { publicKey, secretKey } = ml_kem768_x25519.keygen(seed);
    return {
      publicKey: pqToArrayBufferBytes(publicKey),
      secretKey: pqToArrayBufferBytes(secretKey),
    };
  } catch (err) {
    if (err instanceof PqCryptoError) throw err;
    throw new PqCryptoError("kem_failed", "X-Wing key generation failed.");
  } finally {
    pqZeroBytes(ownedSeed);
  }
}

export function xwingGetPublicKey(secretKey: Uint8Array): Uint8Array<ArrayBuffer> {
  if (!(secretKey instanceof Uint8Array) || secretKey.byteLength !== PQ_XWING_SECRET_KEY_BYTES) {
    throw new PqCryptoError(
      "invalid_length",
      `X-Wing secret key must be exactly ${PQ_XWING_SECRET_KEY_BYTES} bytes.`,
    );
  }
  try {
    return pqToArrayBufferBytes(ml_kem768_x25519.getPublicKey(secretKey));
  } catch {
    throw new PqCryptoError("kem_failed", "X-Wing public key derivation failed.");
  }
}

/**
 * X-Wing draft-11 encapsulation.
 * Validates exact 1216-byte public key length, ML-KEM-768 FIPS 203 encapsulation key modulus,
 * and rejects all-zero / low-order X25519 public values.
 */
export function xwingEncapsulate(
  publicKey: Uint8Array,
  options?: {
    readonly seed?: Uint8Array;
    readonly provider?: PqCryptoProvider;
  },
): XWingEncapsulation {
  if (!(publicKey instanceof Uint8Array) || publicKey.byteLength !== PQ_XWING_PUBLIC_KEY_BYTES) {
    throw new PqCryptoError(
      "invalid_length",
      `X-Wing public key must be exactly ${PQ_XWING_PUBLIC_KEY_BYTES} bytes.`,
    );
  }
  const pkX = publicKey.subarray(PQ_ML_KEM_768_PUBLIC_KEY_BYTES, PQ_XWING_PUBLIC_KEY_BYTES);
  if (isLowOrderX25519Point(pkX)) {
    throw new PqCryptoError(
      "x25519_all_zero_shared_secret",
      "Rejected low-order X25519 public key in X-Wing encapsulation.",
    );
  }

  const provider = options?.provider ?? webCryptoPqProvider;
  let ownedSeed: Uint8Array<ArrayBuffer> | null = null;
  try {
    let eseed: Uint8Array;
    if (options?.seed !== undefined) {
      if (!(options.seed instanceof Uint8Array) || options.seed.byteLength !== PQ_XWING_ENCAPS_SEED_BYTES) {
        throw new PqCryptoError(
          "invalid_length",
          `X-Wing encapsulation seed must be exactly ${PQ_XWING_ENCAPS_SEED_BYTES} bytes.`,
        );
      }
      eseed = options.seed;
    } else {
      ownedSeed = provider.randomBytes(PQ_XWING_ENCAPS_SEED_BYTES);
      eseed = ownedSeed;
    }
    const res = ml_kem768_x25519.encapsulate(publicKey, eseed);
    const out: XWingEncapsulation = {
      cipherText: pqToArrayBufferBytes(res.cipherText),
      sharedSecret: pqToArrayBufferBytes(res.sharedSecret),
    };
    pqZeroBytes(res.sharedSecret);
    return out;
  } catch (err) {
    if (err instanceof PqCryptoError) throw err;
    throw new PqCryptoError("kem_failed", "X-Wing encapsulation failed.");
  } finally {
    pqZeroBytes(ownedSeed);
  }
}

/**
 * X-Wing draft-11 decapsulation.
 * Validates exact 1120-byte ciphertext and 32-byte secret key lengths, rejects low-order X25519
 * ciphertext shares (all-zero X25519 shared output), and preserves ML-KEM-768 implicit rejection.
 */
export function xwingDecapsulate(
  cipherText: Uint8Array,
  secretKey: Uint8Array,
): Uint8Array<ArrayBuffer> {
  if (!(cipherText instanceof Uint8Array) || cipherText.byteLength !== PQ_XWING_CIPHERTEXT_BYTES) {
    throw new PqCryptoError(
      "invalid_length",
      `X-Wing ciphertext must be exactly ${PQ_XWING_CIPHERTEXT_BYTES} bytes.`,
    );
  }
  if (!(secretKey instanceof Uint8Array) || secretKey.byteLength !== PQ_XWING_SECRET_KEY_BYTES) {
    throw new PqCryptoError(
      "invalid_length",
      `X-Wing secret key must be exactly ${PQ_XWING_SECRET_KEY_BYTES} bytes.`,
    );
  }
  const ctX = cipherText.subarray(PQ_ML_KEM_768_CIPHERTEXT_BYTES, PQ_XWING_CIPHERTEXT_BYTES);
  if (isLowOrderX25519Point(ctX)) {
    throw new PqCryptoError(
      "x25519_all_zero_shared_secret",
      "Rejected low-order X25519 ciphertext share in X-Wing decapsulation.",
    );
  }
  try {
    const raw = ml_kem768_x25519.decapsulate(cipherText, secretKey);
    const out = pqToArrayBufferBytes(raw);
    pqZeroBytes(raw);
    return out;
  } catch (err) {
    if (err instanceof PqCryptoError) throw err;
    throw new PqCryptoError("kem_failed", "X-Wing decapsulation failed.");
  }
}

/* ---------------- Standalone ML-KEM-768 Primitives (FIPS 203) ---------------- */

export function mlKem768GenerateKeyPair(options?: {
  readonly seed?: Uint8Array;
  readonly provider?: PqCryptoProvider;
}): { readonly publicKey: Uint8Array<ArrayBuffer>; readonly secretKey: Uint8Array<ArrayBuffer> } {
  const provider = options?.provider ?? webCryptoPqProvider;
  let ownedSeed: Uint8Array<ArrayBuffer> | null = null;
  try {
    let seed: Uint8Array;
    if (options?.seed !== undefined) {
      if (!(options.seed instanceof Uint8Array) || options.seed.byteLength !== PQ_ML_KEM_768_SEED_BYTES) {
        throw new PqCryptoError(
          "invalid_length",
          `ML-KEM-768 seed must be exactly ${PQ_ML_KEM_768_SEED_BYTES} bytes.`,
        );
      }
      seed = options.seed;
    } else {
      ownedSeed = provider.randomBytes(PQ_ML_KEM_768_SEED_BYTES);
      seed = ownedSeed;
    }
    const kp = ml_kem768.keygen(seed);
    const out = {
      publicKey: pqToArrayBufferBytes(kp.publicKey),
      secretKey: pqToArrayBufferBytes(kp.secretKey),
    };
    pqZeroBytes(kp.secretKey);
    return out;
  } catch (err) {
    if (err instanceof PqCryptoError) throw err;
    throw new PqCryptoError("kem_failed", "ML-KEM-768 key generation failed.");
  } finally {
    pqZeroBytes(ownedSeed);
  }
}

export function mlKem768Encapsulate(
  publicKey: Uint8Array,
  options?: { readonly msg?: Uint8Array; readonly provider?: PqCryptoProvider },
): { readonly cipherText: Uint8Array<ArrayBuffer>; readonly sharedSecret: Uint8Array<ArrayBuffer> } {
  if (!(publicKey instanceof Uint8Array) || publicKey.byteLength !== PQ_ML_KEM_768_PUBLIC_KEY_BYTES) {
    throw new PqCryptoError(
      "invalid_length",
      `ML-KEM-768 public key must be exactly ${PQ_ML_KEM_768_PUBLIC_KEY_BYTES} bytes.`,
    );
  }
  const provider = options?.provider ?? webCryptoPqProvider;
  let ownedMsg: Uint8Array<ArrayBuffer> | null = null;
  try {
    let msg: Uint8Array;
    if (options?.msg !== undefined) {
      if (!(options.msg instanceof Uint8Array) || options.msg.byteLength !== PQ_ML_KEM_768_MSG_BYTES) {
        throw new PqCryptoError(
          "invalid_length",
          `ML-KEM-768 encapsulation coins must be exactly ${PQ_ML_KEM_768_MSG_BYTES} bytes.`,
        );
      }
      msg = options.msg;
    } else {
      ownedMsg = provider.randomBytes(PQ_ML_KEM_768_MSG_BYTES);
      msg = ownedMsg;
    }
    const res = ml_kem768.encapsulate(publicKey, msg);
    const out = {
      cipherText: pqToArrayBufferBytes(res.cipherText),
      sharedSecret: pqToArrayBufferBytes(res.sharedSecret),
    };
    pqZeroBytes(res.sharedSecret);
    return out;
  } catch (err) {
    if (err instanceof PqCryptoError) throw err;
    throw new PqCryptoError("kem_failed", "ML-KEM-768 encapsulation failed.");
  } finally {
    pqZeroBytes(ownedMsg);
  }
}

export function mlKem768Decapsulate(
  cipherText: Uint8Array,
  secretKey: Uint8Array,
): Uint8Array<ArrayBuffer> {
  if (!(cipherText instanceof Uint8Array) || cipherText.byteLength !== PQ_ML_KEM_768_CIPHERTEXT_BYTES) {
    throw new PqCryptoError(
      "invalid_length",
      `ML-KEM-768 ciphertext must be exactly ${PQ_ML_KEM_768_CIPHERTEXT_BYTES} bytes.`,
    );
  }
  if (!(secretKey instanceof Uint8Array) || secretKey.byteLength !== PQ_ML_KEM_768_SECRET_KEY_BYTES) {
    throw new PqCryptoError(
      "invalid_length",
      `ML-KEM-768 secret key must be exactly ${PQ_ML_KEM_768_SECRET_KEY_BYTES} bytes.`,
    );
  }
  try {
    const raw = ml_kem768.decapsulate(cipherText, secretKey);
    const out = pqToArrayBufferBytes(raw);
    pqZeroBytes(raw);
    return out;
  } catch {
    throw new PqCryptoError("kem_failed", "ML-KEM-768 decapsulation failed.");
  }
}

/* ---------------- Pure ML-DSA-65 (FIPS 204, Empty Context) ---------------- */

export interface MlDsa65KeyPair {
  readonly publicKey: Uint8Array<ArrayBuffer>; // 1952 bytes
  readonly secretKey: Uint8Array<ArrayBuffer>; // 4032 bytes
}

export function mlDsa65GenerateKeyPair(options?: {
  readonly seed?: Uint8Array;
  readonly provider?: PqCryptoProvider;
}): MlDsa65KeyPair {
  const provider = options?.provider ?? webCryptoPqProvider;
  let ownedSeed: Uint8Array<ArrayBuffer> | null = null;
  try {
    let seed: Uint8Array;
    if (options?.seed !== undefined) {
      if (!(options.seed instanceof Uint8Array) || options.seed.byteLength !== PQ_ML_DSA_65_SEED_BYTES) {
        throw new PqCryptoError(
          "invalid_length",
          `ML-DSA-65 seed must be exactly ${PQ_ML_DSA_65_SEED_BYTES} bytes.`,
        );
      }
      seed = options.seed;
    } else {
      ownedSeed = provider.randomBytes(PQ_ML_DSA_65_SEED_BYTES);
      seed = ownedSeed;
    }
    const kp = ml_dsa65.keygen(seed);
    const out: MlDsa65KeyPair = {
      publicKey: pqToArrayBufferBytes(kp.publicKey),
      secretKey: pqToArrayBufferBytes(kp.secretKey),
    };
    pqZeroBytes(kp.secretKey);
    return out;
  } catch (err) {
    if (err instanceof PqCryptoError) throw err;
    throw new PqCryptoError("signature_failed", "ML-DSA-65 key generation failed.");
  } finally {
    pqZeroBytes(ownedSeed);
  }
}

export function mlDsa65GetPublicKey(secretKey: Uint8Array): Uint8Array<ArrayBuffer> {
  if (!(secretKey instanceof Uint8Array) || secretKey.byteLength !== PQ_ML_DSA_65_SECRET_KEY_BYTES) {
    throw new PqCryptoError(
      "invalid_length",
      `ML-DSA-65 secret key must be exactly ${PQ_ML_DSA_65_SECRET_KEY_BYTES} bytes.`,
    );
  }
  try {
    return pqToArrayBufferBytes(ml_dsa65.getPublicKey(secretKey));
  } catch {
    throw new PqCryptoError("signature_failed", "ML-DSA-65 public key derivation failed.");
  }
}

/**
 * Pure ML-DSA-65 signing with empty FIPS 204 context (`ctx = ""`).
 * Uses hedged signing via `provider.randomBytes(32)` by default, or caller-supplied
 * `extraEntropy` (`false` for deterministic FIPS 204 signing or explicit 32-byte `rnd`).
 */
export function mlDsa65Sign(
  message: Uint8Array,
  secretKey: Uint8Array,
  options?: {
    readonly extraEntropy?: Uint8Array | false;
    readonly provider?: PqCryptoProvider;
  },
): Uint8Array<ArrayBuffer> {
  if (!(message instanceof Uint8Array)) {
    throw new PqCryptoError("invalid_encoding", "ML-DSA-65 message must be a Uint8Array.");
  }
  if (!(secretKey instanceof Uint8Array) || secretKey.byteLength !== PQ_ML_DSA_65_SECRET_KEY_BYTES) {
    throw new PqCryptoError(
      "invalid_length",
      `ML-DSA-65 secret key must be exactly ${PQ_ML_DSA_65_SECRET_KEY_BYTES} bytes.`,
    );
  }
  const provider = options?.provider ?? webCryptoPqProvider;
  let ownedRnd: Uint8Array<ArrayBuffer> | null = null;
  try {
    let extraEntropy: Uint8Array | false;
    if (options?.extraEntropy === false) {
      extraEntropy = false;
    } else if (options?.extraEntropy !== undefined) {
      if (
        !(options.extraEntropy instanceof Uint8Array) ||
        options.extraEntropy.byteLength !== PQ_ML_DSA_65_SIGN_RAND_BYTES
      ) {
        throw new PqCryptoError(
          "invalid_length",
          `ML-DSA-65 extraEntropy must be false or ${PQ_ML_DSA_65_SIGN_RAND_BYTES} bytes.`,
        );
      }
      extraEntropy = options.extraEntropy;
    } else {
      ownedRnd = provider.randomBytes(PQ_ML_DSA_65_SIGN_RAND_BYTES);
      extraEntropy = ownedRnd;
    }
    const sig = ml_dsa65.sign(message, secretKey, { extraEntropy });
    if (sig.byteLength !== PQ_ML_DSA_65_SIGNATURE_BYTES) {
      throw new PqCryptoError("signature_failed", "ML-DSA-65 produced unexpected signature length.");
    }
    return pqToArrayBufferBytes(sig);
  } catch (err) {
    if (err instanceof PqCryptoError) throw err;
    throw new PqCryptoError("signature_failed", "ML-DSA-65 signing failed.");
  } finally {
    pqZeroBytes(ownedRnd);
  }
}

/**
 * Pure ML-DSA-65 verification with empty FIPS 204 context (`ctx = ""`).
 * Rejects wrong lengths before verification and fails closed (`false`) on any error.
 */
export function mlDsa65Verify(
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  if (
    !(signature instanceof Uint8Array) ||
    !(message instanceof Uint8Array) ||
    !(publicKey instanceof Uint8Array)
  ) {
    return false;
  }
  if (
    signature.byteLength !== PQ_ML_DSA_65_SIGNATURE_BYTES ||
    publicKey.byteLength !== PQ_ML_DSA_65_PUBLIC_KEY_BYTES
  ) {
    return false;
  }
  try {
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

/* ---------------- Hybrid Signatures (Ed25519+ML-DSA-65 & ECDSA-P256+ML-DSA-65) ---------------- */

export interface PqHybridPublicKey {
  readonly suite: PqSigSuiteV2;
  readonly classicalPublicKey: Uint8Array;
  readonly mlDsa65PublicKey: Uint8Array;
}

export interface PqHybridSignature {
  readonly suite: PqSigSuiteV2;
  readonly classicalSignature: Uint8Array;
  readonly mlDsa65Signature: Uint8Array;
}

export interface PqHybridSignatureCarrierV2 {
  readonly suite: PqSigSuiteV2;
  readonly classical_sig: string;
  readonly ml_dsa_sig: string;
}

const HYBRID_SIGNATURE_CARRIER_KEYS: ReadonlySet<string> = new Set([
  "suite",
  "classical_sig",
  "ml_dsa_sig",
]);

function expectedClassicalPublicKeyBytes(suite: PqSigSuiteV2): number {
  return suite === "ed25519+ml-dsa-65" ? PQ_ED25519_PUBLIC_KEY_BYTES : PQ_P256_PUBLIC_KEY_BYTES;
}

function isValidClassicalPublicKeyBytes(suite: PqSigSuiteV2, pk: Uint8Array): boolean {
  if (!(pk instanceof Uint8Array)) return false;
  if (suite === "ed25519+ml-dsa-65") {
    return pk.byteLength === PQ_ED25519_PUBLIC_KEY_BYTES;
  }
  return pk.byteLength === PQ_P256_PUBLIC_KEY_BYTES && pk[0] === 0x04;
}

function assertValidHybridPublicKey(pk: PqHybridPublicKey, role?: PqHybridKeyRoleV2): void {
  if (!isPqSigSuiteV2(pk.suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported hybrid signature suite: ${String(pk.suite)}`);
  }
  if (role !== undefined && !isPqSigSuiteAllowedForRole(role, pk.suite)) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Suite "${pk.suite}" is not allowed for role "${role}".`,
    );
  }
  if (!isValidClassicalPublicKeyBytes(pk.suite, pk.classicalPublicKey)) {
    throw new PqCryptoError(
      "invalid_length",
      `Classical public key for ${pk.suite} must be ${expectedClassicalPublicKeyBytes(pk.suite)} valid bytes.`,
    );
  }
  if (
    !(pk.mlDsa65PublicKey instanceof Uint8Array) ||
    pk.mlDsa65PublicKey.byteLength !== PQ_ML_DSA_65_PUBLIC_KEY_BYTES
  ) {
    throw new PqCryptoError(
      "invalid_length",
      `ML-DSA-65 public key must be ${PQ_ML_DSA_65_PUBLIC_KEY_BYTES} bytes.`,
    );
  }
}

/**
 * Compute role-specific hybrid key SHA-384 fingerprint and 8-pair SAS committing to
 * role, suite, classical public key, and ML-DSA-65 public key.
 */
export async function pqComputeHybridKeyFingerprint(
  params: {
    readonly role: PqHybridKeyRoleV2;
    readonly suite: PqSigSuiteV2;
    readonly classicalPublicKey: Uint8Array;
    readonly mlDsa65PublicKey: Uint8Array;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<{ readonly fingerprintSha384: string; readonly sasFingerprint: string }> {
  const { role, suite, classicalPublicKey, mlDsa65PublicKey } = params;
  if (!isPqHybridKeyRoleV2(role)) {
    throw new PqCryptoError("invalid_field", `Unknown hybrid key role: ${String(role)}`);
  }
  assertValidHybridPublicKey({ suite, classicalPublicKey, mlDsa65PublicKey }, role);
  const preimage = pqEncodeFields([
    { kind: "utf8", value: PQ_HYBRID_KEY_FINGERPRINT_DOMAIN_V2 },
    { kind: "utf8", value: role },
    { kind: "utf8", value: suite },
    { kind: "bytes", value: pqToArrayBufferBytes(classicalPublicKey) },
    { kind: "bytes", value: pqToArrayBufferBytes(mlDsa65PublicKey) },
  ]);
  const digest = await pqSha384(preimage, provider);
  const pairs: string[] = [];
  for (let i = 0; i < 8; i += 1) {
    pairs.push(pqBytesToHex(digest.subarray(i * 2, i * 2 + 2)));
  }
  return {
    fingerprintSha384: pqBytesToHex(digest),
    sasFingerprint: pairs.join(":"),
  };
}

/**
 * Sign identical canonical message bytes with both the classical signer (Ed25519 or P-256)
 * and pure ML-DSA-65.
 */
export async function pqSignHybrid(
  params: {
    readonly suite: PqSigSuiteV2;
    readonly role?: PqHybridKeyRoleV2;
    readonly message: Uint8Array;
    readonly signClassical: (message: Uint8Array) => Promise<Uint8Array> | Uint8Array;
    readonly mlDsa65SecretKey: Uint8Array;
    readonly extraEntropy?: Uint8Array | false;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<PqHybridSignature> {
  // Capture every mutable options property into local constants at entry BEFORE validation
  // and BEFORE the first await so mutating `params` mid-await cannot mislabel outputs.
  const suite = params.suite;
  const role = params.role;
  const message = params.message;
  const signClassical = params.signClassical;
  const mlDsa65SecretKey = params.mlDsa65SecretKey;
  const extraEntropy = params.extraEntropy;

  if (!isPqSigSuiteV2(suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported hybrid signature suite: ${String(suite)}`);
  }
  if (role !== undefined && !isPqSigSuiteAllowedForRole(role, suite)) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Suite "${suite}" is not allowed for role "${role}".`,
    );
  }
  if (!(message instanceof Uint8Array)) {
    throw new PqCryptoError("invalid_encoding", "Hybrid signature message must be a Uint8Array.");
  }
  if (
    !(mlDsa65SecretKey instanceof Uint8Array) ||
    mlDsa65SecretKey.byteLength !== PQ_ML_DSA_65_SECRET_KEY_BYTES
  ) {
    throw new PqCryptoError(
      "invalid_length",
      `ML-DSA-65 secret key must be exactly ${PQ_ML_DSA_65_SECRET_KEY_BYTES} bytes.`,
    );
  }
  if (
    extraEntropy !== undefined &&
    extraEntropy !== false &&
    (!(extraEntropy instanceof Uint8Array) ||
      extraEntropy.byteLength !== PQ_ML_DSA_65_SIGN_RAND_BYTES)
  ) {
    throw new PqCryptoError(
      "invalid_length",
      `ML-DSA-65 extraEntropy must be false or ${PQ_ML_DSA_65_SIGN_RAND_BYTES} bytes.`,
    );
  }

  // Snapshot all mutable inputs BEFORE the first await and pass the classical callback
  // its own isolated copy so caller or callback mutations cannot split the two components.
  const messageSnapshot = pqToArrayBufferBytes(message);
  const classicalMessageCopy = pqToArrayBufferBytes(messageSnapshot);
  const mlDsaSkSnapshot = pqToArrayBufferBytes(mlDsa65SecretKey);
  const extraEntropySnapshot =
    extraEntropy instanceof Uint8Array
      ? pqToArrayBufferBytes(extraEntropy)
      : extraEntropy;

  try {
    const classicalRaw = await signClassical(classicalMessageCopy);
    if (!(classicalRaw instanceof Uint8Array) || classicalRaw.byteLength !== 64) {
      throw new PqCryptoError("signature_failed", "Classical component signature must be 64 raw bytes.");
    }
    const classicalSignature = pqToArrayBufferBytes(classicalRaw);
    const mlDsa65Signature = mlDsa65Sign(messageSnapshot, mlDsaSkSnapshot, {
      ...(extraEntropySnapshot !== undefined ? { extraEntropy: extraEntropySnapshot } : {}),
      provider,
    });
    return {
      suite,
      classicalSignature,
      mlDsa65Signature,
    };
  } finally {
    pqZeroBytes(
      mlDsaSkSnapshot,
      extraEntropySnapshot instanceof Uint8Array ? extraEntropySnapshot : null,
    );
  }
}

/**
 * Verify a hybrid signature against a pinned role-specific `(suite, classical_pk, ml_dsa_pk)`
 * tuple over identical canonical message bytes. Fails closed (`false`) on any mismatch, wrong
 * suite/role, missing component, malformed length, or component verification failure.
 */
export async function pqVerifyHybrid(
  params: {
    readonly role?: PqHybridKeyRoleV2;
    readonly pinnedPublicKey: PqHybridPublicKey;
    readonly signature: PqHybridSignature;
    readonly message: Uint8Array;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<boolean> {
  try {
    const { role, pinnedPublicKey, signature, message } = params;
    if (!(message instanceof Uint8Array)) return false;
    if (!isPqSigSuiteV2(pinnedPublicKey.suite) || !isPqSigSuiteV2(signature.suite)) {
      return false;
    }
    if (signature.suite !== pinnedPublicKey.suite) {
      return false;
    }
    if (role !== undefined && !isPqSigSuiteAllowedForRole(role, pinnedPublicKey.suite)) {
      return false;
    }
    if (!isValidClassicalPublicKeyBytes(pinnedPublicKey.suite, pinnedPublicKey.classicalPublicKey)) {
      return false;
    }
    if (
      !(pinnedPublicKey.mlDsa65PublicKey instanceof Uint8Array) ||
      pinnedPublicKey.mlDsa65PublicKey.byteLength !== PQ_ML_DSA_65_PUBLIC_KEY_BYTES
    ) {
      return false;
    }
    if (
      !(signature.classicalSignature instanceof Uint8Array) ||
      signature.classicalSignature.byteLength !== 64 ||
      !(signature.mlDsa65Signature instanceof Uint8Array) ||
      signature.mlDsa65Signature.byteLength !== PQ_ML_DSA_65_SIGNATURE_BYTES
    ) {
      return false;
    }

    // Snapshot all mutable buffers BEFORE the first await and pass the classical verifier
    // its own isolated copy so caller or provider mutations cannot split verification inputs.
    const suite = pinnedPublicKey.suite;
    const messageSnapshot = pqToArrayBufferBytes(message);
    const classicalMessageCopy = pqToArrayBufferBytes(messageSnapshot);
    const classicalPkCopy = pqToArrayBufferBytes(pinnedPublicKey.classicalPublicKey);
    const classicalSigCopy = pqToArrayBufferBytes(signature.classicalSignature);
    const mlDsaPkSnapshot = pqToArrayBufferBytes(pinnedPublicKey.mlDsa65PublicKey);
    const mlDsaSigSnapshot = pqToArrayBufferBytes(signature.mlDsa65Signature);

    const classicalOk =
      suite === "ed25519+ml-dsa-65"
        ? await provider.verifyEd25519(classicalPkCopy, classicalSigCopy, classicalMessageCopy)
        : await provider.verifyP256(classicalPkCopy, classicalSigCopy, classicalMessageCopy);
    if (!classicalOk) {
      return false;
    }

    return mlDsa65Verify(mlDsaSigSnapshot, messageSnapshot, mlDsaPkSnapshot);
  } catch {
    return false;
  }
}

export function encodeHybridSignatureCarrierV2(sig: PqHybridSignature): PqHybridSignatureCarrierV2 {
  if (!isPqSigSuiteV2(sig.suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported hybrid signature suite: ${String(sig.suite)}`);
  }
  if (sig.classicalSignature.byteLength !== 64) {
    throw new PqCryptoError("invalid_length", "Classical signature must be 64 bytes.");
  }
  if (sig.mlDsa65Signature.byteLength !== PQ_ML_DSA_65_SIGNATURE_BYTES) {
    throw new PqCryptoError(
      "invalid_length",
      `ML-DSA-65 signature must be ${PQ_ML_DSA_65_SIGNATURE_BYTES} bytes.`,
    );
  }
  return {
    suite: sig.suite,
    classical_sig: pqEncodeBase64Url(sig.classicalSignature),
    ml_dsa_sig: pqEncodeBase64Url(sig.mlDsa65Signature),
  };
}

export function parseHybridSignatureCarrierV2Object(
  candidate: unknown,
  options?: { readonly expectedSuite?: PqSigSuiteV2; readonly role?: PqHybridKeyRoleV2 },
): PqHybridSignature {
  const obj = assertStrictObjectKeys(
    candidate,
    HYBRID_SIGNATURE_CARRIER_KEYS,
    HYBRID_SIGNATURE_CARRIER_KEYS,
  );
  if (!isPqSigSuiteV2(obj.suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported hybrid signature suite: ${String(obj.suite)}`);
  }
  if (options?.expectedSuite !== undefined && obj.suite !== options.expectedSuite) {
    throw new PqCryptoError(
      "invalid_suite",
      `Hybrid signature suite mismatch: expected ${options.expectedSuite}, got ${obj.suite}.`,
    );
  }
  if (options?.role !== undefined && !isPqSigSuiteAllowedForRole(options.role, obj.suite)) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Suite "${obj.suite}" is not allowed for role "${options.role}".`,
    );
  }
  const classicalSignature = pqDecodeBase64Url(obj.classical_sig, {
    exactBytes: 64,
    fieldName: "classical_sig",
  });
  const mlDsa65Signature = pqDecodeBase64Url(obj.ml_dsa_sig, {
    exactBytes: PQ_ML_DSA_65_SIGNATURE_BYTES,
    fieldName: "ml_dsa_sig",
  });
  return {
    suite: obj.suite,
    classicalSignature,
    mlDsa65Signature,
  };
}

export function parseHybridSignatureCarrierV2Json(
  rawJson: string,
  options?: {
    readonly maxBytes?: number;
    readonly expectedSuite?: PqSigSuiteV2;
    readonly role?: PqHybridKeyRoleV2;
  },
): PqHybridSignature {
  const obj = parseStrictJsonObject(rawJson, {
    maxBytes: options?.maxBytes ?? PQ_DEFAULT_MAX_SIGNATURE_JSON_BYTES,
    allowedKeys: HYBRID_SIGNATURE_CARRIER_KEYS,
    requiredKeys: HYBRID_SIGNATURE_CARRIER_KEYS,
    maxDepth: 2,
  });
  return parseHybridSignatureCarrierV2Object(obj, options);
}

/* ---------------- Canonical Preimage Builders & Strict Validators ---------------- */

function requireNonEmptyUtf8Field(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new PqCryptoError("invalid_field", `${fieldName} must be a non-empty string.`);
  }
  pqAssertWellFormedUnicode(value, fieldName);
  return value;
}

function requireExactBytesField(value: unknown, exactBytes: number, fieldName: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.byteLength !== exactBytes) {
    throw new PqCryptoError("invalid_length", `${fieldName} must be exactly ${exactBytes} bytes.`);
  }
  return value;
}

/* ---- 1. Section C: Device Attestation (`commonswarm-device-pq-v2`) ---- */

export interface DeviceAttestationV2Params {
  readonly suite: typeof PQ_HOST_SIG_SUITES_V2[number];
  readonly owner_user_id: string;
  readonly device_id: string;
  readonly device_generation: PqU64Input;
  readonly control_key_epoch: PqU64Input;
  readonly identity_key_id: string;
  readonly identity_classical_pk: Uint8Array;
  readonly identity_ml_dsa_pk: Uint8Array;
  readonly kem_key_id: string;
  readonly xwing_pk: Uint8Array;
  readonly issued_at_ms: PqU64Input;
  readonly expires_at_ms: PqU64Input;
}

/**
 * Exact canonical LP preimage for `commonswarm-device-pq-v2`:
 * `commonswarm-device-pq-v2, suite, owner_user_id, device_id, device_generation,
 * control_key_epoch, identity_key_id, identity_classical_pk, identity_ml_dsa_pk,
 * kem_key_id, xwing_pk, issued_at_ms, expires_at_ms`.
 */
export function buildDeviceAttestationV2Preimage(
  params: DeviceAttestationV2Params,
): Uint8Array<ArrayBuffer> {
  if (!isPqSigSuiteAllowedForRole("host", params.suite)) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Device attestation requires a host signature suite (got ${String(params.suite)}).`,
    );
  }
  const ownerUserId = requireNonEmptyUtf8Field(params.owner_user_id, "owner_user_id");
  const deviceId = requireNonEmptyUtf8Field(params.device_id, "device_id");
  const deviceGeneration = normalizePqU64(params.device_generation, "device_generation");
  if (deviceGeneration < 1n) {
    throw new PqCryptoError("invalid_field", "device_generation must be >= 1.");
  }
  const controlKeyEpoch = normalizePqU64(params.control_key_epoch, "control_key_epoch");
  const identityKeyId = requireNonEmptyUtf8Field(params.identity_key_id, "identity_key_id");
  const identityClassicalPk = requireExactBytesField(
    params.identity_classical_pk,
    PQ_ED25519_PUBLIC_KEY_BYTES,
    "identity_classical_pk",
  );
  const identityMlDsaPk = requireExactBytesField(
    params.identity_ml_dsa_pk,
    PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
    "identity_ml_dsa_pk",
  );
  const kemKeyId = requireNonEmptyUtf8Field(params.kem_key_id, "kem_key_id");
  const xwingPk = requireExactBytesField(params.xwing_pk, PQ_XWING_PUBLIC_KEY_BYTES, "xwing_pk");
  const issuedAtMs = normalizePqU64(params.issued_at_ms, "issued_at_ms");
  const expiresAtMs = normalizePqU64(params.expires_at_ms, "expires_at_ms");
  if (expiresAtMs <= issuedAtMs) {
    throw new PqCryptoError("invalid_field", "expires_at_ms must be greater than issued_at_ms.");
  }

  return pqEncodeFields([
    { kind: "utf8", value: PQ_DEVICE_ATTESTATION_DOMAIN_V2 },
    { kind: "utf8", value: params.suite },
    { kind: "utf8", value: ownerUserId },
    { kind: "utf8", value: deviceId },
    { kind: "u64", value: deviceGeneration },
    { kind: "u64", value: controlKeyEpoch },
    { kind: "utf8", value: identityKeyId },
    { kind: "bytes", value: identityClassicalPk },
    { kind: "bytes", value: identityMlDsaPk },
    { kind: "utf8", value: kemKeyId },
    { kind: "bytes", value: xwingPk },
    { kind: "u64", value: issuedAtMs },
    { kind: "u64", value: expiresAtMs },
  ]);
}

const DEVICE_ATTESTATION_CARRIER_KEYS: ReadonlySet<string> = new Set([
  "v",
  "suite",
  "owner_user_id",
  "device_id",
  "device_generation",
  "control_key_epoch",
  "identity_key_id",
  "identity_classical_pk",
  "identity_ml_dsa_pk",
  "kem_key_id",
  "xwing_pk",
  "issued_at_ms",
  "expires_at_ms",
  "signature",
]);

export function parseDeviceAttestationV2CarrierJson(
  rawJson: string,
  options?: { readonly maxBytes?: number },
): { readonly attestation: DeviceAttestationV2Params; readonly signature: PqHybridSignature } {
  const obj = parseStrictJsonObject(rawJson, {
    maxBytes: options?.maxBytes ?? PQ_DEFAULT_MAX_CARRIER_JSON_BYTES,
    allowedKeys: DEVICE_ATTESTATION_CARRIER_KEYS,
    requiredKeys: DEVICE_ATTESTATION_CARRIER_KEYS,
    maxDepth: 3,
  });
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected v=2, got ${String(obj.v)}.`);
  }
  if (!isPqSigSuiteAllowedForRole("host", obj.suite)) {
    throw new PqCryptoError("invalid_role_suite", `Invalid host attestation suite: ${String(obj.suite)}`);
  }
  const signature = parseHybridSignatureCarrierV2Object(obj.signature, {
    expectedSuite: obj.suite,
    role: "host",
  });
  const attestation: DeviceAttestationV2Params = {
    suite: obj.suite,
    owner_user_id: requireNonEmptyUtf8Field(obj.owner_user_id, "owner_user_id"),
    device_id: requireNonEmptyUtf8Field(obj.device_id, "device_id"),
    device_generation: parseStrictU64Decimal(obj.device_generation, "device_generation"),
    control_key_epoch: parseStrictU64Decimal(obj.control_key_epoch, "control_key_epoch"),
    identity_key_id: requireNonEmptyUtf8Field(obj.identity_key_id, "identity_key_id"),
    identity_classical_pk: pqDecodeBase64Url(obj.identity_classical_pk, {
      exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
      fieldName: "identity_classical_pk",
    }),
    identity_ml_dsa_pk: pqDecodeBase64Url(obj.identity_ml_dsa_pk, {
      exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
      fieldName: "identity_ml_dsa_pk",
    }),
    kem_key_id: requireNonEmptyUtf8Field(obj.kem_key_id, "kem_key_id"),
    xwing_pk: pqDecodeBase64Url(obj.xwing_pk, {
      exactBytes: PQ_XWING_PUBLIC_KEY_BYTES,
      fieldName: "xwing_pk",
    }),
    issued_at_ms: parseStrictU64Decimal(obj.issued_at_ms, "issued_at_ms"),
    expires_at_ms: parseStrictU64Decimal(obj.expires_at_ms, "expires_at_ms"),
  };
  // Validate range invariants eagerly (e.g. device_generation >= 1, expires_at_ms > issued_at_ms).
  buildDeviceAttestationV2Preimage(attestation);
  return { attestation, signature };
}

/* ---- 2. Section C: Owner & Delegated Commands (`commonswarm-owner-command-pq-v2`, `commonswarm-delegated-command-pq-v2`) ---- */

export interface OwnerCommandV2Params {
  readonly suite: PqSigSuiteV2;
  readonly workspace_id: string;
  readonly device_id: string;
  readonly device_generation: PqU64Input;
  readonly control_key_epoch: PqU64Input;
  readonly key_id: string;
  readonly grant_id?: undefined | "";
  readonly grant_epoch?: undefined | "";
  readonly binding_id: string;
  readonly binding_epoch: PqU64Input;
  readonly session_id: string;
  readonly command_id: string;
  readonly client_seq: PqU64Input;
  readonly issued_at_ms: PqU64Input;
  readonly expires_at_ms: PqU64Input;
  readonly command_kind: string;
  readonly payload_bytes: Uint8Array;
}

export interface DelegatedCommandV2Params {
  readonly suite: typeof PQ_DELEGATED_SIG_SUITES_V2[number];
  readonly workspace_id: string;
  readonly device_id: string;
  readonly device_generation: PqU64Input;
  readonly control_key_epoch: PqU64Input;
  readonly key_id: string;
  readonly grant_id: string;
  readonly grant_epoch: PqU64Input;
  readonly binding_id: string;
  readonly binding_epoch: PqU64Input;
  readonly session_id: string;
  readonly command_id: string;
  readonly client_seq: PqU64Input;
  readonly issued_at_ms: PqU64Input;
  readonly expires_at_ms: PqU64Input;
  readonly command_kind: string;
  readonly payload_bytes: Uint8Array;
}

function validateBindingScopePair(bindingId: string, bindingEpoch: bigint): void {
  if (bindingId === PQ_DEVICE_SCOPE_BINDING_SENTINEL) {
    if (bindingEpoch !== 0n) {
      throw new PqCryptoError(
        "invalid_field",
        'Device-scope binding sentinel "-" requires binding_epoch=0.',
      );
    }
  } else if (bindingEpoch < 1n) {
    throw new PqCryptoError(
      "invalid_field",
      "Binding-scoped command requires binding_epoch >= 1.",
    );
  }
}

/**
 * Exact canonical LP preimage for `commonswarm-owner-command-pq-v2`.
 * Encodes empty grant fields (`grant_id` and `grant_epoch`) strictly as empty LP fields.
 */
export async function buildOwnerCommandV2Preimage(
  params: OwnerCommandV2Params,
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<{ readonly preimage: Uint8Array<ArrayBuffer>; readonly payloadHash: Uint8Array<ArrayBuffer> }> {
  const suite = params.suite;
  if (!isPqSigSuiteAllowedForRole("owner", suite)) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Invalid owner command signature suite: ${String(suite)}`,
    );
  }
  if (params.grant_id !== undefined && params.grant_id !== "") {
    throw new PqCryptoError("invalid_field", "Owner commands must leave grant_id empty.");
  }
  if (params.grant_epoch !== undefined && params.grant_epoch !== "") {
    throw new PqCryptoError("invalid_field", "Owner commands must leave grant_epoch empty.");
  }
  const workspaceId = requireNonEmptyUtf8Field(params.workspace_id, "workspace_id");
  const deviceId = requireNonEmptyUtf8Field(params.device_id, "device_id");
  const deviceGeneration = normalizePqU64(params.device_generation, "device_generation");
  if (deviceGeneration < 1n) {
    throw new PqCryptoError("invalid_field", "device_generation must be >= 1.");
  }
  const controlKeyEpoch = normalizePqU64(params.control_key_epoch, "control_key_epoch");
  const keyId = requireNonEmptyUtf8Field(params.key_id, "key_id");
  const bindingId = requireNonEmptyUtf8Field(params.binding_id, "binding_id");
  const bindingEpoch = normalizePqU64(params.binding_epoch, "binding_epoch");
  validateBindingScopePair(bindingId, bindingEpoch);
  const sessionId = requireNonEmptyUtf8Field(params.session_id, "session_id");
  const commandId = requireNonEmptyUtf8Field(params.command_id, "command_id");
  const clientSeq = normalizePqU64(params.client_seq, "client_seq");
  if (clientSeq < 1n) {
    throw new PqCryptoError("invalid_field", "client_seq must be >= 1.");
  }
  const issuedAtMs = normalizePqU64(params.issued_at_ms, "issued_at_ms");
  const expiresAtMs = normalizePqU64(params.expires_at_ms, "expires_at_ms");
  if (expiresAtMs <= issuedAtMs) {
    throw new PqCryptoError("invalid_field", "expires_at_ms must be greater than issued_at_ms.");
  }
  const commandKind = requireNonEmptyUtf8Field(params.command_kind, "command_kind");
  if (!(params.payload_bytes instanceof Uint8Array)) {
    throw new PqCryptoError("invalid_field", "payload_bytes must be a Uint8Array.");
  }
  const payloadBytesSnapshot = pqToArrayBufferBytes(params.payload_bytes);

  const payloadHash = await pqSha384(payloadBytesSnapshot, provider);
  const preimage = pqEncodeFields([
    { kind: "utf8", value: PQ_OWNER_COMMAND_DOMAIN_V2 },
    { kind: "utf8", value: suite },
    { kind: "utf8", value: workspaceId },
    { kind: "utf8", value: deviceId },
    { kind: "u64", value: deviceGeneration },
    { kind: "u64", value: controlKeyEpoch },
    { kind: "utf8", value: keyId },
    { kind: "empty" },
    { kind: "empty" },
    { kind: "utf8", value: bindingId },
    { kind: "u64", value: bindingEpoch },
    { kind: "utf8", value: sessionId },
    { kind: "utf8", value: commandId },
    { kind: "u64", value: clientSeq },
    { kind: "u64", value: issuedAtMs },
    { kind: "u64", value: expiresAtMs },
    { kind: "utf8", value: commandKind },
    { kind: "bytes", value: payloadHash },
  ]);
  return { preimage, payloadHash };
}

/**
 * Exact canonical LP preimage for `commonswarm-delegated-command-pq-v2`.
 * Requires non-empty `grant_id`, `grant_epoch >= 1`, and delegated signature suite (`ed25519+ml-dsa-65`).
 */
export async function buildDelegatedCommandV2Preimage(
  params: DelegatedCommandV2Params,
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<{ readonly preimage: Uint8Array<ArrayBuffer>; readonly payloadHash: Uint8Array<ArrayBuffer> }> {
  const suite = params.suite;
  if (!isPqSigSuiteAllowedForRole("delegated", suite)) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Invalid delegated command signature suite: ${String(suite)}`,
    );
  }
  const workspaceId = requireNonEmptyUtf8Field(params.workspace_id, "workspace_id");
  const deviceId = requireNonEmptyUtf8Field(params.device_id, "device_id");
  const deviceGeneration = normalizePqU64(params.device_generation, "device_generation");
  if (deviceGeneration < 1n) {
    throw new PqCryptoError("invalid_field", "device_generation must be >= 1.");
  }
  const controlKeyEpoch = normalizePqU64(params.control_key_epoch, "control_key_epoch");
  const keyId = requireNonEmptyUtf8Field(params.key_id, "key_id");
  const grantId = requireNonEmptyUtf8Field(params.grant_id, "grant_id");
  const grantEpoch = normalizePqU64(params.grant_epoch, "grant_epoch");
  if (grantEpoch < 1n) {
    throw new PqCryptoError("invalid_field", "grant_epoch must be >= 1.");
  }
  const bindingId = requireNonEmptyUtf8Field(params.binding_id, "binding_id");
  const bindingEpoch = normalizePqU64(params.binding_epoch, "binding_epoch");
  validateBindingScopePair(bindingId, bindingEpoch);
  const sessionId = requireNonEmptyUtf8Field(params.session_id, "session_id");
  const commandId = requireNonEmptyUtf8Field(params.command_id, "command_id");
  const clientSeq = normalizePqU64(params.client_seq, "client_seq");
  if (clientSeq < 1n) {
    throw new PqCryptoError("invalid_field", "client_seq must be >= 1.");
  }
  const issuedAtMs = normalizePqU64(params.issued_at_ms, "issued_at_ms");
  const expiresAtMs = normalizePqU64(params.expires_at_ms, "expires_at_ms");
  if (expiresAtMs <= issuedAtMs) {
    throw new PqCryptoError("invalid_field", "expires_at_ms must be greater than issued_at_ms.");
  }
  const commandKind = requireNonEmptyUtf8Field(params.command_kind, "command_kind");
  if (!(params.payload_bytes instanceof Uint8Array)) {
    throw new PqCryptoError("invalid_field", "payload_bytes must be a Uint8Array.");
  }
  const payloadBytesSnapshot = pqToArrayBufferBytes(params.payload_bytes);

  const payloadHash = await pqSha384(payloadBytesSnapshot, provider);
  const preimage = pqEncodeFields([
    { kind: "utf8", value: PQ_DELEGATED_COMMAND_DOMAIN_V2 },
    { kind: "utf8", value: suite },
    { kind: "utf8", value: workspaceId },
    { kind: "utf8", value: deviceId },
    { kind: "u64", value: deviceGeneration },
    { kind: "u64", value: controlKeyEpoch },
    { kind: "utf8", value: keyId },
    { kind: "utf8", value: grantId },
    { kind: "u64", value: grantEpoch },
    { kind: "utf8", value: bindingId },
    { kind: "u64", value: bindingEpoch },
    { kind: "utf8", value: sessionId },
    { kind: "utf8", value: commandId },
    { kind: "u64", value: clientSeq },
    { kind: "u64", value: issuedAtMs },
    { kind: "u64", value: expiresAtMs },
    { kind: "utf8", value: commandKind },
    { kind: "bytes", value: payloadHash },
  ]);
  return { preimage, payloadHash };
}

const OWNER_COMMAND_V2_CARRIER_KEYS: ReadonlySet<string> = new Set([
  "v",
  "suite",
  "workspace_id",
  "device_id",
  "device_generation",
  "control_key_epoch",
  "key_id",
  "binding_id",
  "binding_epoch",
  "session_id",
  "command_id",
  "client_seq",
  "issued_at_ms",
  "expires_at_ms",
  "command_kind",
  "payload_b64u",
  "signature",
]);

const DELEGATED_COMMAND_V2_CARRIER_KEYS: ReadonlySet<string> = new Set([
  "v",
  "suite",
  "workspace_id",
  "device_id",
  "device_generation",
  "control_key_epoch",
  "key_id",
  "grant_id",
  "grant_epoch",
  "binding_id",
  "binding_epoch",
  "session_id",
  "command_id",
  "client_seq",
  "issued_at_ms",
  "expires_at_ms",
  "command_kind",
  "payload_b64u",
  "signature",
]);

export function parseOwnerCommandV2CarrierJson(
  rawJson: string,
  options?: { readonly maxBytes?: number; readonly maxPayloadBytes?: number },
): { readonly command: OwnerCommandV2Params; readonly signature: PqHybridSignature } {
  const maxBytes = options?.maxBytes ?? PQ_DEFAULT_MAX_CARRIER_JSON_BYTES;
  const obj = parseStrictJsonObject(rawJson, {
    maxBytes,
    allowedKeys: OWNER_COMMAND_V2_CARRIER_KEYS,
    requiredKeys: OWNER_COMMAND_V2_CARRIER_KEYS,
    maxDepth: 3,
  });
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected owner command v=2, got ${String(obj.v)}.`);
  }
  if (!isPqSigSuiteAllowedForRole("owner", obj.suite)) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Invalid owner command signature suite: ${String(obj.suite)}`,
    );
  }
  const signature = parseHybridSignatureCarrierV2Object(obj.signature, {
    expectedSuite: obj.suite,
    role: "owner",
  });
  const deviceGeneration = parseStrictU64Decimal(obj.device_generation, "device_generation");
  if (deviceGeneration < 1n) {
    throw new PqCryptoError("invalid_field", "device_generation must be >= 1.");
  }
  const controlKeyEpoch = parseStrictU64Decimal(obj.control_key_epoch, "control_key_epoch");
  const bindingId = requireNonEmptyUtf8Field(obj.binding_id, "binding_id");
  const bindingEpoch = parseStrictU64Decimal(obj.binding_epoch, "binding_epoch");
  validateBindingScopePair(bindingId, bindingEpoch);
  const clientSeq = parseStrictU64Decimal(obj.client_seq, "client_seq");
  if (clientSeq < 1n) {
    throw new PqCryptoError("invalid_field", "client_seq must be >= 1.");
  }
  const issuedAtMs = parseStrictU64Decimal(obj.issued_at_ms, "issued_at_ms");
  const expiresAtMs = parseStrictU64Decimal(obj.expires_at_ms, "expires_at_ms");
  if (expiresAtMs <= issuedAtMs) {
    throw new PqCryptoError("invalid_field", "expires_at_ms must be greater than issued_at_ms.");
  }
  const payloadBytes = pqDecodeBase64Url(obj.payload_b64u, {
    ...(options?.maxPayloadBytes !== undefined ? { maxBytes: options.maxPayloadBytes } : {}),
    fieldName: "payload_b64u",
  });
  const command: OwnerCommandV2Params = {
    suite: obj.suite,
    workspace_id: requireNonEmptyUtf8Field(obj.workspace_id, "workspace_id"),
    device_id: requireNonEmptyUtf8Field(obj.device_id, "device_id"),
    device_generation: deviceGeneration,
    control_key_epoch: controlKeyEpoch,
    key_id: requireNonEmptyUtf8Field(obj.key_id, "key_id"),
    binding_id: bindingId,
    binding_epoch: bindingEpoch,
    session_id: requireNonEmptyUtf8Field(obj.session_id, "session_id"),
    command_id: requireNonEmptyUtf8Field(obj.command_id, "command_id"),
    client_seq: clientSeq,
    issued_at_ms: issuedAtMs,
    expires_at_ms: expiresAtMs,
    command_kind: requireNonEmptyUtf8Field(obj.command_kind, "command_kind"),
    payload_bytes: payloadBytes,
  };
  return { command, signature };
}

export function parseDelegatedCommandV2CarrierJson(
  rawJson: string,
  options?: { readonly maxBytes?: number; readonly maxPayloadBytes?: number },
): { readonly command: DelegatedCommandV2Params; readonly signature: PqHybridSignature } {
  const maxBytes = options?.maxBytes ?? PQ_DEFAULT_MAX_CARRIER_JSON_BYTES;
  const obj = parseStrictJsonObject(rawJson, {
    maxBytes,
    allowedKeys: DELEGATED_COMMAND_V2_CARRIER_KEYS,
    requiredKeys: DELEGATED_COMMAND_V2_CARRIER_KEYS,
    maxDepth: 3,
  });
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected delegated command v=2, got ${String(obj.v)}.`);
  }
  if (!isPqSigSuiteAllowedForRole("delegated", obj.suite)) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Invalid delegated command signature suite: ${String(obj.suite)}`,
    );
  }
  const signature = parseHybridSignatureCarrierV2Object(obj.signature, {
    expectedSuite: obj.suite,
    role: "delegated",
  });
  const deviceGeneration = parseStrictU64Decimal(obj.device_generation, "device_generation");
  if (deviceGeneration < 1n) {
    throw new PqCryptoError("invalid_field", "device_generation must be >= 1.");
  }
  const controlKeyEpoch = parseStrictU64Decimal(obj.control_key_epoch, "control_key_epoch");
  const grantId = requireNonEmptyUtf8Field(obj.grant_id, "grant_id");
  const grantEpoch = parseStrictU64Decimal(obj.grant_epoch, "grant_epoch");
  if (grantEpoch < 1n) {
    throw new PqCryptoError("invalid_field", "grant_epoch must be >= 1.");
  }
  const bindingId = requireNonEmptyUtf8Field(obj.binding_id, "binding_id");
  const bindingEpoch = parseStrictU64Decimal(obj.binding_epoch, "binding_epoch");
  validateBindingScopePair(bindingId, bindingEpoch);
  const clientSeq = parseStrictU64Decimal(obj.client_seq, "client_seq");
  if (clientSeq < 1n) {
    throw new PqCryptoError("invalid_field", "client_seq must be >= 1.");
  }
  const issuedAtMs = parseStrictU64Decimal(obj.issued_at_ms, "issued_at_ms");
  const expiresAtMs = parseStrictU64Decimal(obj.expires_at_ms, "expires_at_ms");
  if (expiresAtMs <= issuedAtMs) {
    throw new PqCryptoError("invalid_field", "expires_at_ms must be greater than issued_at_ms.");
  }
  const payloadBytes = pqDecodeBase64Url(obj.payload_b64u, {
    ...(options?.maxPayloadBytes !== undefined ? { maxBytes: options.maxPayloadBytes } : {}),
    fieldName: "payload_b64u",
  });
  const command: DelegatedCommandV2Params = {
    suite: obj.suite,
    workspace_id: requireNonEmptyUtf8Field(obj.workspace_id, "workspace_id"),
    device_id: requireNonEmptyUtf8Field(obj.device_id, "device_id"),
    device_generation: deviceGeneration,
    control_key_epoch: controlKeyEpoch,
    key_id: requireNonEmptyUtf8Field(obj.key_id, "key_id"),
    grant_id: grantId,
    grant_epoch: grantEpoch,
    binding_id: bindingId,
    binding_epoch: bindingEpoch,
    session_id: requireNonEmptyUtf8Field(obj.session_id, "session_id"),
    command_id: requireNonEmptyUtf8Field(obj.command_id, "command_id"),
    client_seq: clientSeq,
    issued_at_ms: issuedAtMs,
    expires_at_ms: expiresAtMs,
    command_kind: requireNonEmptyUtf8Field(obj.command_kind, "command_kind"),
    payload_bytes: payloadBytes,
  };
  return { command, signature };
}

/* ---- 3. Section A: Secret Reply v2 (`commonswarm-secret-box-v2`) ---- */

export interface SecretBoxV2Envelope {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly suite: PqKemSuiteV2;
  readonly kem_key_id: string;
  readonly kem_ct: string; // canonical unpadded base64url of 1120B X-Wing ciphertext
  readonly nonce: string; // canonical unpadded base64url of 12B AES-256-GCM nonce
  readonly ciphertext: string; // canonical unpadded base64url of ciphertext || 16B tag
}

export interface DecodedSecretBoxV2Envelope {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly suite: PqKemSuiteV2;
  readonly kem_key_id: string;
  readonly kem_ct: Uint8Array<ArrayBuffer>;
  readonly nonce: Uint8Array<ArrayBuffer>;
  readonly ciphertext: Uint8Array<ArrayBuffer>;
}

export interface SecretBoxV2AadParams {
  readonly suite: PqKemSuiteV2;
  readonly owner_user_id: string;
  readonly workspace_id: string;
  readonly device_id: string;
  readonly device_generation: PqU64Input;
  readonly control_key_epoch: PqU64Input;
  readonly binding_id: string;
  readonly binding_epoch: PqU64Input;
  readonly thread_id: string;
  readonly request_id: string;
  readonly sender_key_id: string;
  readonly kem_key_id: string;
  readonly recipient_public_key: Uint8Array;
  readonly kem_ct: Uint8Array;
  readonly nonce: Uint8Array;
}

const SECRET_BOX_V2_ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  "v",
  "suite",
  "kem_key_id",
  "kem_ct",
  "nonce",
  "ciphertext",
]);

/**
 * Exact canonical LP AAD for `commonswarm-secret-box-v2`:
 * `commonswarm-secret-box-v2, suite, owner_user_id, workspace_id, device_id, device_generation,
 * control_key_epoch, binding_id, binding_epoch, thread_id, request_id, sender_key_id,
 * kem_key_id, recipient_public_key, kem_ct, nonce`.
 */
export function buildSecretBoxV2Aad(params: SecretBoxV2AadParams): Uint8Array<ArrayBuffer> {
  if (!isPqKemSuiteV2(params.suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported KEM suite: ${String(params.suite)}`);
  }
  const ownerUserId = requireNonEmptyUtf8Field(params.owner_user_id, "owner_user_id");
  const workspaceId = requireNonEmptyUtf8Field(params.workspace_id, "workspace_id");
  const deviceId = requireNonEmptyUtf8Field(params.device_id, "device_id");
  const deviceGeneration = normalizePqU64(params.device_generation, "device_generation");
  if (deviceGeneration < 1n) {
    throw new PqCryptoError("invalid_field", "device_generation must be >= 1.");
  }
  const controlKeyEpoch = normalizePqU64(params.control_key_epoch, "control_key_epoch");
  const bindingId = requireNonEmptyUtf8Field(params.binding_id, "binding_id");
  const bindingEpoch = normalizePqU64(params.binding_epoch, "binding_epoch");
  validateBindingScopePair(bindingId, bindingEpoch);
  const threadId = requireNonEmptyUtf8Field(params.thread_id, "thread_id");
  const requestId = requireNonEmptyUtf8Field(params.request_id, "request_id");
  const senderKeyId = requireNonEmptyUtf8Field(params.sender_key_id, "sender_key_id");
  const kemKeyId = requireNonEmptyUtf8Field(params.kem_key_id, "kem_key_id");
  const recipientPk = requireExactBytesField(
    params.recipient_public_key,
    PQ_XWING_PUBLIC_KEY_BYTES,
    "recipient_public_key",
  );
  const kemCt = requireExactBytesField(params.kem_ct, PQ_XWING_CIPHERTEXT_BYTES, "kem_ct");
  const nonce = requireExactBytesField(params.nonce, PQ_AES_256_GCM_NONCE_BYTES, "nonce");

  return pqEncodeFields([
    { kind: "utf8", value: PQ_SECRET_BOX_DOMAIN_V2 },
    { kind: "utf8", value: params.suite },
    { kind: "utf8", value: ownerUserId },
    { kind: "utf8", value: workspaceId },
    { kind: "utf8", value: deviceId },
    { kind: "u64", value: deviceGeneration },
    { kind: "u64", value: controlKeyEpoch },
    { kind: "utf8", value: bindingId },
    { kind: "u64", value: bindingEpoch },
    { kind: "utf8", value: threadId },
    { kind: "utf8", value: requestId },
    { kind: "utf8", value: senderKeyId },
    { kind: "utf8", value: kemKeyId },
    { kind: "bytes", value: recipientPk },
    { kind: "bytes", value: kemCt },
    { kind: "bytes", value: nonce },
  ]);
}

export function validateSecretBoxV2EnvelopeObject(
  candidate: unknown,
  options?: { readonly maxCiphertextBytes?: number },
): DecodedSecretBoxV2Envelope {
  const obj = assertStrictObjectKeys(
    candidate,
    SECRET_BOX_V2_ENVELOPE_KEYS,
    SECRET_BOX_V2_ENVELOPE_KEYS,
  );
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected secret box v=2, got ${String(obj.v)}.`);
  }
  if (!isPqKemSuiteV2(obj.suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported secret box suite: ${String(obj.suite)}`);
  }
  const kemKeyId = requireNonEmptyUtf8Field(obj.kem_key_id, "kem_key_id");
  const kemCt = pqDecodeBase64Url(obj.kem_ct, {
    exactBytes: PQ_XWING_CIPHERTEXT_BYTES,
    fieldName: "kem_ct",
  });
  const nonce = pqDecodeBase64Url(obj.nonce, {
    exactBytes: PQ_AES_256_GCM_NONCE_BYTES,
    fieldName: "nonce",
  });
  const ciphertext = pqDecodeBase64Url(obj.ciphertext, {
    minBytes: PQ_AES_256_GCM_TAG_BYTES,
    ...(options?.maxCiphertextBytes !== undefined ? { maxBytes: options.maxCiphertextBytes } : {}),
    fieldName: "ciphertext",
  });
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    suite: obj.suite,
    kem_key_id: kemKeyId,
    kem_ct: kemCt,
    nonce,
    ciphertext,
  };
}

export function parseSecretBoxV2EnvelopeJson(
  rawJson: string,
  options?: { readonly maxBytes?: number; readonly maxCiphertextBytes?: number },
): DecodedSecretBoxV2Envelope {
  const obj = parseStrictJsonObject(rawJson, {
    maxBytes: options?.maxBytes ?? PQ_DEFAULT_MAX_SECRET_BOX_JSON_BYTES,
    allowedKeys: SECRET_BOX_V2_ENVELOPE_KEYS,
    requiredKeys: SECRET_BOX_V2_ENVELOPE_KEYS,
    maxDepth: 2,
  });
  return validateSecretBoxV2EnvelopeObject(obj, {
    ...(options?.maxCiphertextBytes !== undefined ? { maxCiphertextBytes: options.maxCiphertextBytes } : {}),
  });
}

/**
 * Derive the 32-byte AES-256-GCM key for Secret Reply v2:
 * `K("commonswarm-secret-key-v2", H(aad), xwing_ss, 32)`.
 */
export async function deriveSecretBoxV2Key(
  aad: Uint8Array,
  xwingSharedSecret: Uint8Array,
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<Uint8Array<ArrayBuffer>> {
  if (xwingSharedSecret.byteLength !== PQ_XWING_SHARED_SECRET_BYTES) {
    throw new PqCryptoError("invalid_length", "X-Wing shared secret must be 32 bytes.");
  }
  const aadCopy = pqToArrayBufferBytes(aad);
  const ssCopy = pqToArrayBufferBytes(xwingSharedSecret);
  try {
    const aadHash = await pqSha384(aadCopy, provider);
    return await pqDeriveKeyK(
      PQ_SECRET_KEY_LABEL_V2,
      aadHash,
      ssCopy,
      PQ_AES_256_GCM_KEY_BYTES,
      provider,
    );
  } finally {
    pqZeroBytes(ssCopy);
  }
}

/**
 * Pure dark helper for sealing a Secret Reply v2 envelope with fresh X-Wing encapsulation,
 * exact LP AAD, HKDF-SHA-384 key derivation, AES-256-GCM, and secret buffer zeroing.
 */
export async function sealSecretBoxV2(
  params: {
    readonly context: Omit<SecretBoxV2AadParams, "kem_ct" | "nonce">;
    readonly plaintext: Uint8Array;
    readonly encapsSeed?: Uint8Array;
    readonly nonce?: Uint8Array;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<SecretBoxV2Envelope> {
  const contextSnapshot: Omit<SecretBoxV2AadParams, "kem_ct" | "nonce"> = {
    ...params.context,
    recipient_public_key: pqToArrayBufferBytes(params.context.recipient_public_key),
  };
  const suite = contextSnapshot.suite;
  const kemKeyId = contextSnapshot.kem_key_id;
  if (!isPqKemSuiteV2(suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported secret box suite: ${String(suite)}`);
  }
  if (!(params.plaintext instanceof Uint8Array)) {
    throw new PqCryptoError("invalid_encoding", "Secret box plaintext must be a Uint8Array.");
  }
  const plaintextCopy = pqToArrayBufferBytes(params.plaintext);
  const nonce =
    params.nonce !== undefined
      ? pqToArrayBufferBytes(requireExactBytesField(params.nonce, PQ_AES_256_GCM_NONCE_BYTES, "nonce"))
      : provider.randomBytes(PQ_AES_256_GCM_NONCE_BYTES);
  const enc = xwingEncapsulate(contextSnapshot.recipient_public_key, {
    ...(params.encapsSeed !== undefined ? { seed: params.encapsSeed } : {}),
    provider,
  });
  let aesKey: Uint8Array<ArrayBuffer> | null = null;
  try {
    const aad = buildSecretBoxV2Aad({
      ...contextSnapshot,
      kem_ct: enc.cipherText,
      nonce,
    });
    aesKey = await deriveSecretBoxV2Key(aad, enc.sharedSecret, provider);
    const ciphertext = await pqAes256GcmEncrypt(
      { key: aesKey, nonce, plaintext: plaintextCopy, aad },
      provider,
    );
    return {
      v: PQ_PROTOCOL_VERSION_V2,
      suite,
      kem_key_id: kemKeyId,
      kem_ct: pqEncodeBase64Url(enc.cipherText),
      nonce: pqEncodeBase64Url(nonce),
      ciphertext: pqEncodeBase64Url(ciphertext),
    };
  } finally {
    pqZeroBytes(plaintextCopy, enc.sharedSecret, aesKey);
  }
}

/**
 * Pure dark helper for unsealing a Secret Reply v2 envelope using the host's X-Wing secret key
 * and authorized outer context. Rejects kem_key_id mismatch, suite mismatch, malformed carrier,
 * low-order X25519 share, and AEAD authentication failures. Zeroes temporary secrets in `finally`.
 */
export async function unsealSecretBoxV2(
  params: {
    readonly envelope: SecretBoxV2Envelope | DecodedSecretBoxV2Envelope;
    readonly context: Omit<SecretBoxV2AadParams, "kem_ct" | "nonce">;
    readonly recipientSecretKey: Uint8Array;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<Uint8Array<ArrayBuffer>> {
  const decoded: DecodedSecretBoxV2Envelope =
    params.envelope.kem_ct instanceof Uint8Array
      ? {
          v: (params.envelope as DecodedSecretBoxV2Envelope).v,
          suite: (params.envelope as DecodedSecretBoxV2Envelope).suite,
          kem_key_id: (params.envelope as DecodedSecretBoxV2Envelope).kem_key_id,
          kem_ct: pqToArrayBufferBytes((params.envelope as DecodedSecretBoxV2Envelope).kem_ct),
          nonce: pqToArrayBufferBytes((params.envelope as DecodedSecretBoxV2Envelope).nonce),
          ciphertext: pqToArrayBufferBytes((params.envelope as DecodedSecretBoxV2Envelope).ciphertext),
        }
      : validateSecretBoxV2EnvelopeObject(params.envelope);

  if (!isPqVersionV2(decoded.v)) {
    throw new PqCryptoError("invalid_version", `Expected secret box v=2, got ${String(decoded.v)}.`);
  }
  if (decoded.suite !== params.context.suite) {
    throw new PqCryptoError("invalid_suite", "Secret box v2 suite mismatch.");
  }
  if (decoded.kem_key_id !== params.context.kem_key_id) {
    throw new PqCryptoError("invalid_field", "Secret box v2 kem_key_id mismatch.");
  }

  let sharedSecret: Uint8Array<ArrayBuffer> | null = null;
  let aesKey: Uint8Array<ArrayBuffer> | null = null;
  try {
    const aad = buildSecretBoxV2Aad({
      ...params.context,
      kem_ct: decoded.kem_ct,
      nonce: decoded.nonce,
    });
    sharedSecret = xwingDecapsulate(decoded.kem_ct, params.recipientSecretKey);
    aesKey = await deriveSecretBoxV2Key(aad, sharedSecret, provider);
    return await pqAes256GcmDecrypt(
      { key: aesKey, nonce: decoded.nonce, ciphertext: decoded.ciphertext, aad },
      provider,
    );
  } finally {
    pqZeroBytes(sharedSecret, aesKey);
  }
}

/* ---- 4. Section B: Owner Relay End-to-End Session v2 ---- */

export interface RelayClientHelloV2Params {
  readonly suite: PqKemSuiteV2;
  readonly owner_user_id: string;
  readonly workspace_id: string;
  readonly device_id: string;
  readonly device_generation: PqU64Input;
  readonly control_key_epoch: PqU64Input;
  readonly binding_id: string;
  readonly binding_epoch: PqU64Input;
  readonly session_id: Uint8Array;
  readonly client_key_id: string;
  readonly device_key_id: string;
  readonly client_random: Uint8Array;
  readonly client_ephemeral_xwing_pk: Uint8Array;
}

export interface RelayServerHelloV2Params {
  readonly clientHello: RelayClientHelloV2Params;
  readonly server_random: Uint8Array;
  readonly kem_ct: Uint8Array;
}

/**
 * Exact canonical LP preimage for `commonswarm-relay-pq-client-v2`:
 * `commonswarm-relay-pq-client-v2, suite, owner_user_id, workspace_id, device_id,
 * device_generation, control_key_epoch, binding_id, binding_epoch, session_id,
 * client_key_id, device_key_id, client_random, client_ephemeral_xwing_pk`.
 */
export function buildRelayClientHelloV2Preimage(
  params: RelayClientHelloV2Params,
): Uint8Array<ArrayBuffer> {
  if (!isPqKemSuiteV2(params.suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported relay KEM suite: ${String(params.suite)}`);
  }
  const ownerUserId = requireNonEmptyUtf8Field(params.owner_user_id, "owner_user_id");
  const workspaceId = requireNonEmptyUtf8Field(params.workspace_id, "workspace_id");
  const deviceId = requireNonEmptyUtf8Field(params.device_id, "device_id");
  const deviceGeneration = normalizePqU64(params.device_generation, "device_generation");
  if (deviceGeneration < 1n) {
    throw new PqCryptoError("invalid_field", "device_generation must be >= 1.");
  }
  const controlKeyEpoch = normalizePqU64(params.control_key_epoch, "control_key_epoch");
  const bindingId = requireNonEmptyUtf8Field(params.binding_id, "binding_id");
  const bindingEpoch = normalizePqU64(params.binding_epoch, "binding_epoch");
  validateBindingScopePair(bindingId, bindingEpoch);
  const sessionId = requireExactBytesField(params.session_id, PQ_RELAY_SESSION_ID_BYTES, "session_id");
  const clientKeyId = requireNonEmptyUtf8Field(params.client_key_id, "client_key_id");
  const deviceKeyId = requireNonEmptyUtf8Field(params.device_key_id, "device_key_id");
  const clientRandom = requireExactBytesField(
    params.client_random,
    PQ_RELAY_RANDOM_BYTES,
    "client_random",
  );
  const clientEphemeralXwingPk = requireExactBytesField(
    params.client_ephemeral_xwing_pk,
    PQ_XWING_PUBLIC_KEY_BYTES,
    "client_ephemeral_xwing_pk",
  );

  return pqEncodeFields([
    { kind: "utf8", value: PQ_RELAY_CLIENT_HELLO_DOMAIN_V2 },
    { kind: "utf8", value: params.suite },
    { kind: "utf8", value: ownerUserId },
    { kind: "utf8", value: workspaceId },
    { kind: "utf8", value: deviceId },
    { kind: "u64", value: deviceGeneration },
    { kind: "u64", value: controlKeyEpoch },
    { kind: "utf8", value: bindingId },
    { kind: "u64", value: bindingEpoch },
    { kind: "bytes", value: sessionId },
    { kind: "utf8", value: clientKeyId },
    { kind: "utf8", value: deviceKeyId },
    { kind: "bytes", value: clientRandom },
    { kind: "bytes", value: clientEphemeralXwingPk },
  ]);
}

/**
 * Exact canonical LP preimage for `commonswarm-relay-pq-server-v2`:
 * full canonical unsigned client hello transcript (including `commonswarm-relay-pq-client-v2`)
 * followed by `LP("commonswarm-relay-pq-server-v2") || LP(server_random) || LP(kem_ct)`.
 */
export function buildRelayServerHelloV2Preimage(
  params: RelayServerHelloV2Params,
): Uint8Array<ArrayBuffer> {
  const clientPreimage = buildRelayClientHelloV2Preimage(params.clientHello);
  const serverRandom = requireExactBytesField(
    params.server_random,
    PQ_RELAY_RANDOM_BYTES,
    "server_random",
  );
  const kemCt = requireExactBytesField(params.kem_ct, PQ_XWING_CIPHERTEXT_BYTES, "kem_ct");
  const serverTail = pqEncodeFields([
    { kind: "utf8", value: PQ_RELAY_SERVER_HELLO_DOMAIN_V2 },
    { kind: "bytes", value: serverRandom },
    { kind: "bytes", value: kemCt },
  ]);
  return pqConcatBytes([clientPreimage, serverTail]);
}

/**
 * Compute relay handshake transcript hash `th = H(unsigned client hello || server domain & fields)`.
 */
export async function computeRelayHandshakeV2TranscriptHash(
  params: RelayServerHelloV2Params,
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<Uint8Array<ArrayBuffer>> {
  const transcript = buildRelayServerHelloV2Preimage(params);
  return pqSha384(transcript, provider);
}

export interface RelaySessionV2KeySchedule {
  readonly c2sKey: Uint8Array<ArrayBuffer>; // 32 bytes
  readonly s2cKey: Uint8Array<ArrayBuffer>; // 32 bytes
  readonly c2sNoncePrefix: Uint8Array<ArrayBuffer>; // 4 bytes
  readonly s2cNoncePrefix: Uint8Array<ArrayBuffer>; // 4 bytes
}

/**
 * Derive directional AES-256-GCM keys (32B) and nonce prefixes (4B) using the four disjoint
 * `commonswarm-relay-v2/*` KDF labels.
 */
export async function deriveRelaySessionV2Keys(
  transcriptHash: Uint8Array,
  xwingSharedSecret: Uint8Array,
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<RelaySessionV2KeySchedule> {
  requireExactBytesField(transcriptHash, PQ_SHA384_BYTES, "th");
  requireExactBytesField(xwingSharedSecret, PQ_XWING_SHARED_SECRET_BYTES, "xwing_ss");
  const thCopy = pqToArrayBufferBytes(transcriptHash);
  const ssCopy = pqToArrayBufferBytes(xwingSharedSecret);
  try {
    const [c2sKey, s2cKey, c2sNoncePrefix, s2cNoncePrefix] = await Promise.all([
      pqDeriveKeyK(
        PQ_RELAY_KDF_LABELS_V2.c2sKey,
        thCopy,
        ssCopy,
        PQ_AES_256_GCM_KEY_BYTES,
        provider,
      ),
      pqDeriveKeyK(
        PQ_RELAY_KDF_LABELS_V2.s2cKey,
        thCopy,
        ssCopy,
        PQ_AES_256_GCM_KEY_BYTES,
        provider,
      ),
      pqDeriveKeyK(
        PQ_RELAY_KDF_LABELS_V2.c2sNonce,
        thCopy,
        ssCopy,
        PQ_RELAY_NONCE_PREFIX_BYTES,
        provider,
      ),
      pqDeriveKeyK(
        PQ_RELAY_KDF_LABELS_V2.s2cNonce,
        thCopy,
        ssCopy,
        PQ_RELAY_NONCE_PREFIX_BYTES,
        provider,
      ),
    ]);
    return { c2sKey, s2cKey, c2sNoncePrefix, s2cNoncePrefix };
  } finally {
    pqZeroBytes(ssCopy);
  }
}

/**
 * Construct a 12-byte relay record AES-256-GCM nonce: `noncePrefix(4B) || u64be(seq)`.
 */
export function buildRelayRecordV2Nonce(
  noncePrefix: Uint8Array,
  seq: PqU64Input,
): Uint8Array<ArrayBuffer> {
  requireExactBytesField(noncePrefix, PQ_RELAY_NONCE_PREFIX_BYTES, "noncePrefix");
  return pqConcatBytes([noncePrefix, pqEncodeU64Be(seq, "seq")]);
}

export interface RelayRecordV2AadParams {
  readonly th: Uint8Array;
  readonly session_id: Uint8Array;
  readonly direction: PqRelayDirectionV2;
  readonly seq: PqU64Input;
  readonly outer_type: string;
  readonly stream_id?: string;
  readonly chunk_index?: PqU64Input;
  readonly chunk_total?: PqU64Input;
}

/**
 * Exact canonical LP AAD for `commonswarm-relay-record-v2`:
 * `commonswarm-relay-record-v2, th, session_id, direction, seq, outer_type, stream_id,
 * chunk_index, chunk_total` (empty chunk fields for non-chunks).
 */
export function buildRelayRecordV2Aad(params: RelayRecordV2AadParams): Uint8Array<ArrayBuffer> {
  const th = requireExactBytesField(params.th, PQ_SHA384_BYTES, "th");
  const sessionId = requireExactBytesField(params.session_id, PQ_RELAY_SESSION_ID_BYTES, "session_id");
  if (!isPqRelayDirectionV2(params.direction)) {
    throw new PqCryptoError("invalid_field", `Invalid relay direction: ${String(params.direction)}`);
  }
  const seq = normalizePqU64(params.seq, "seq");
  const outerType = requireNonEmptyUtf8Field(params.outer_type, "outer_type");
  const streamId = params.stream_id ?? "";
  if (typeof streamId !== "string") {
    throw new PqCryptoError("invalid_field", "stream_id must be a string when provided.");
  }
  pqAssertWellFormedUnicode(streamId, "stream_id");

  const hasChunkIndex = params.chunk_index !== undefined;
  const hasChunkTotal = params.chunk_total !== undefined;
  if (hasChunkIndex !== hasChunkTotal) {
    throw new PqCryptoError(
      "invalid_field",
      "chunk_index and chunk_total must both be present for chunks or both omitted for non-chunks.",
    );
  }

  let chunkIndexField: PqCanonicalField;
  let chunkTotalField: PqCanonicalField;
  if (hasChunkIndex && hasChunkTotal) {
    const chunkIndex = normalizePqU64(params.chunk_index!, "chunk_index");
    const chunkTotal = normalizePqU64(params.chunk_total!, "chunk_total");
    if (chunkTotal < 1n || chunkIndex >= chunkTotal) {
      throw new PqCryptoError(
        "invalid_field",
        "Chunk fields must satisfy chunk_total >= 1 and chunk_index < chunk_total.",
      );
    }
    chunkIndexField = { kind: "u64", value: chunkIndex };
    chunkTotalField = { kind: "u64", value: chunkTotal };
  } else {
    chunkIndexField = { kind: "empty" };
    chunkTotalField = { kind: "empty" };
  }

  return pqEncodeFields([
    { kind: "utf8", value: PQ_RELAY_RECORD_DOMAIN_V2 },
    { kind: "bytes", value: th },
    { kind: "bytes", value: sessionId },
    { kind: "utf8", value: params.direction },
    { kind: "u64", value: seq },
    { kind: "utf8", value: outerType },
    streamId.length > 0 ? { kind: "utf8", value: streamId } : { kind: "empty" },
    chunkIndexField,
    chunkTotalField,
  ]);
}

/* ---- 5. Section D: Cloud Data at Rest Record (`commonswarm-cloud-record-v2`) ---- */

export interface CloudRecordV2AadParams {
  readonly workspace_id: string;
  readonly table: string;
  readonly record_id: string;
  readonly column: string;
  readonly data_revision: PqU64Input;
  readonly key_version: PqU64Input;
}

/**
 * Exact canonical LP AAD for `commonswarm-cloud-record-v2`:
 * `commonswarm-cloud-record-v2, workspace_id, table, record_id, column, data_revision, key_version`.
 */
export function buildCloudRecordV2Aad(params: CloudRecordV2AadParams): Uint8Array<ArrayBuffer> {
  const workspaceId = requireNonEmptyUtf8Field(params.workspace_id, "workspace_id");
  const table = requireNonEmptyUtf8Field(params.table, "table");
  const recordId = requireNonEmptyUtf8Field(params.record_id, "record_id");
  const column = requireNonEmptyUtf8Field(params.column, "column");
  const dataRevision = normalizePqU64(params.data_revision, "data_revision");
  const keyVersion = normalizePqU64(params.key_version, "key_version");
  if (keyVersion < 1n) {
    throw new PqCryptoError("invalid_field", "key_version must be >= 1.");
  }

  return pqEncodeFields([
    { kind: "utf8", value: PQ_CLOUD_RECORD_DOMAIN_V2 },
    { kind: "utf8", value: workspaceId },
    { kind: "utf8", value: table },
    { kind: "utf8", value: recordId },
    { kind: "utf8", value: column },
    { kind: "u64", value: dataRevision },
    { kind: "u64", value: keyVersion },
  ]);
}

/* ---------------- Slice C: Hybrid Enrollment, Commands v2, and PQ Authority Dual Verification ---------------- */

const LEGACY_DEVICE_BUNDLE_V1_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "v",
  "device_id",
  "device_generation",
  "identity_pubkey_ed25519",
  "secret_box_pubkey_x25519",
  "secret_box_pubkey_sig",
]);

const LEGACY_DEVICE_BUNDLE_V1_REQUIRED_KEYS: ReadonlySet<string> = new Set([
  "device_id",
  "device_generation",
  "identity_pubkey_ed25519",
  "secret_box_pubkey_x25519",
  "secret_box_pubkey_sig",
]);

export interface ParsedDevicePublicBundleV1 {
  readonly v: 1;
  readonly legacy: true;
  readonly device_id: string;
  readonly device_generation: number;
  readonly identity_pubkey_ed25519: string;
  readonly secret_box_pubkey_x25519: string;
  readonly secret_box_pubkey_sig: string;
}

/**
 * Strictly parse a legacy v1 device public bundle.
 * Rejects v2 carriers and any v2 PQ fields so v1 and v2 parsers remain strictly separate.
 */
export function parseDevicePublicBundleV1(candidate: unknown): ParsedDevicePublicBundleV1 {
  const obj = assertStrictObjectKeys(
    candidate,
    LEGACY_DEVICE_BUNDLE_V1_ALLOWED_KEYS,
    LEGACY_DEVICE_BUNDLE_V1_REQUIRED_KEYS,
  );
  if (obj.v !== undefined && obj.v !== 1) {
    throw new PqCryptoError("invalid_version", `Legacy v1 device bundle must omit v or set v=1 (got ${String(obj.v)}).`);
  }
  const deviceId = requireNonEmptyUtf8Field(obj.device_id, "device_id");
  const deviceGeneration = obj.device_generation;
  if (typeof deviceGeneration !== "number" || !Number.isSafeInteger(deviceGeneration) || deviceGeneration < 1) {
    throw new PqCryptoError("invalid_field", "device_generation must be a positive safe integer.");
  }
  const edPk = pqDecodeBase64Url(obj.identity_pubkey_ed25519, {
    exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
    fieldName: "identity_pubkey_ed25519",
  });
  const xPk = pqDecodeBase64Url(obj.secret_box_pubkey_x25519, {
    exactBytes: PQ_X25519_PUBLIC_KEY_BYTES,
    fieldName: "secret_box_pubkey_x25519",
  });
  if (isLowOrderX25519Point(xPk)) {
    throw new PqCryptoError("x25519_all_zero_shared_secret", "Rejected low-order X25519 public key.");
  }
  const sig = pqDecodeBase64Url(obj.secret_box_pubkey_sig, {
    exactBytes: PQ_ED25519_SIGNATURE_BYTES,
    fieldName: "secret_box_pubkey_sig",
  });
  return {
    v: 1,
    legacy: true,
    device_id: deviceId,
    device_generation: deviceGeneration,
    identity_pubkey_ed25519: pqEncodeBase64Url(edPk),
    secret_box_pubkey_x25519: pqEncodeBase64Url(xPk),
    secret_box_pubkey_sig: pqEncodeBase64Url(sig),
  };
}

/**
 * Validate a 1216-byte X-Wing public key (ML-KEM-768 FIPS 203 modulus + non-low-order X25519).
 */
export function pqValidateXWingPublicKey(publicKey: Uint8Array): boolean {
  if (!(publicKey instanceof Uint8Array) || publicKey.byteLength !== PQ_XWING_PUBLIC_KEY_BYTES) {
    return false;
  }
  const pkX = publicKey.subarray(PQ_ML_KEM_768_PUBLIC_KEY_BYTES, PQ_XWING_PUBLIC_KEY_BYTES);
  if (isLowOrderX25519Point(pkX)) {
    return false;
  }
  // Check FIPS 203 Section 7.2 12-bit coefficient modulus (< 3329) on the 1152-byte t_hat vector.
  // Each 3-byte group encodes two 12-bit little-endian coefficients.
  for (let i = 0; i < 1152; i += 3) {
    const b0 = publicKey[i]!;
    const b1 = publicKey[i + 1]!;
    const b2 = publicKey[i + 2]!;
    const c0 = b0 | ((b1 & 0x0f) << 8);
    const c1 = (b1 >> 4) | (b2 << 4);
    if (c0 >= 3329 || c1 >= 3329) {
      return false;
    }
  }
  return true;
}

export interface DeviceAttestationV2Carrier {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly suite: typeof PQ_HOST_SIG_SUITES_V2[number];
  readonly owner_user_id: string;
  readonly device_id: string;
  readonly device_generation: string;
  readonly control_key_epoch: string;
  readonly identity_key_id: string;
  readonly identity_classical_pk: string;
  readonly identity_ml_dsa_pk: string;
  readonly kem_key_id: string;
  readonly xwing_pk: string;
  readonly issued_at_ms: string;
  readonly expires_at_ms: string;
  readonly signature: PqHybridSignatureCarrierV2;
}

export function encodeDeviceAttestationV2Carrier(
  attestation: DeviceAttestationV2Params,
  signature: PqHybridSignature,
): DeviceAttestationV2Carrier {
  buildDeviceAttestationV2Preimage(attestation);
  if (!pqValidateXWingPublicKey(attestation.xwing_pk)) {
    throw new PqCryptoError("invalid_field", "xwing_pk failed X-Wing public key validation.");
  }
  if (signature.suite !== attestation.suite) {
    throw new PqCryptoError("invalid_suite", "Device attestation signature suite mismatch.");
  }
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    suite: attestation.suite,
    owner_user_id: attestation.owner_user_id,
    device_id: attestation.device_id,
    device_generation: normalizePqU64(attestation.device_generation, "device_generation").toString(10),
    control_key_epoch: normalizePqU64(attestation.control_key_epoch, "control_key_epoch").toString(10),
    identity_key_id: attestation.identity_key_id,
    identity_classical_pk: pqEncodeBase64Url(attestation.identity_classical_pk),
    identity_ml_dsa_pk: pqEncodeBase64Url(attestation.identity_ml_dsa_pk),
    kem_key_id: attestation.kem_key_id,
    xwing_pk: pqEncodeBase64Url(attestation.xwing_pk),
    issued_at_ms: normalizePqU64(attestation.issued_at_ms, "issued_at_ms").toString(10),
    expires_at_ms: normalizePqU64(attestation.expires_at_ms, "expires_at_ms").toString(10),
    signature: encodeHybridSignatureCarrierV2(signature),
  };
}

export function parseDeviceAttestationV2CarrierObject(
  candidate: unknown,
): { readonly attestation: DeviceAttestationV2Params; readonly signature: PqHybridSignature } {
  const obj = assertStrictObjectKeys(
    candidate,
    DEVICE_ATTESTATION_CARRIER_KEYS,
    DEVICE_ATTESTATION_CARRIER_KEYS,
  );
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected v=2, got ${String(obj.v)}.`);
  }
  if (!isPqSigSuiteAllowedForRole("host", obj.suite)) {
    throw new PqCryptoError("invalid_role_suite", `Invalid host attestation suite: ${String(obj.suite)}`);
  }
  const signature = parseHybridSignatureCarrierV2Object(obj.signature, {
    expectedSuite: obj.suite,
    role: "host",
  });
  const xwingPk = pqDecodeBase64Url(obj.xwing_pk, {
    exactBytes: PQ_XWING_PUBLIC_KEY_BYTES,
    fieldName: "xwing_pk",
  });
  if (!pqValidateXWingPublicKey(xwingPk)) {
    throw new PqCryptoError("invalid_field", "xwing_pk failed X-Wing public key validation.");
  }
  const attestation: DeviceAttestationV2Params = {
    suite: obj.suite,
    owner_user_id: requireNonEmptyUtf8Field(obj.owner_user_id, "owner_user_id"),
    device_id: requireNonEmptyUtf8Field(obj.device_id, "device_id"),
    device_generation: parseStrictU64Decimal(obj.device_generation, "device_generation"),
    control_key_epoch: parseStrictU64Decimal(obj.control_key_epoch, "control_key_epoch"),
    identity_key_id: requireNonEmptyUtf8Field(obj.identity_key_id, "identity_key_id"),
    identity_classical_pk: pqDecodeBase64Url(obj.identity_classical_pk, {
      exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
      fieldName: "identity_classical_pk",
    }),
    identity_ml_dsa_pk: pqDecodeBase64Url(obj.identity_ml_dsa_pk, {
      exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
      fieldName: "identity_ml_dsa_pk",
    }),
    kem_key_id: requireNonEmptyUtf8Field(obj.kem_key_id, "kem_key_id"),
    xwing_pk: xwingPk,
    issued_at_ms: parseStrictU64Decimal(obj.issued_at_ms, "issued_at_ms"),
    expires_at_ms: parseStrictU64Decimal(obj.expires_at_ms, "expires_at_ms"),
  };
  buildDeviceAttestationV2Preimage(attestation);
  return { attestation, signature };
}

export async function signDeviceAttestationV2(
  params: {
    readonly attestation: DeviceAttestationV2Params;
    readonly signClassical: (message: Uint8Array) => Promise<Uint8Array> | Uint8Array;
    readonly mlDsa65SecretKey: Uint8Array;
    readonly extraEntropy?: Uint8Array | false;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<{
  readonly attestation: DeviceAttestationV2Params;
  readonly signature: PqHybridSignature;
  readonly carrier: DeviceAttestationV2Carrier;
  readonly fingerprintSha384: string;
  readonly sasFingerprint: string;
}> {
  const attSnapshot: DeviceAttestationV2Params = {
    suite: params.attestation.suite,
    owner_user_id: params.attestation.owner_user_id,
    device_id: params.attestation.device_id,
    device_generation: normalizePqU64(params.attestation.device_generation, "device_generation"),
    control_key_epoch: normalizePqU64(params.attestation.control_key_epoch, "control_key_epoch"),
    identity_key_id: params.attestation.identity_key_id,
    identity_classical_pk: pqToArrayBufferBytes(params.attestation.identity_classical_pk),
    identity_ml_dsa_pk: pqToArrayBufferBytes(params.attestation.identity_ml_dsa_pk),
    kem_key_id: params.attestation.kem_key_id,
    xwing_pk: pqToArrayBufferBytes(params.attestation.xwing_pk),
    issued_at_ms: normalizePqU64(params.attestation.issued_at_ms, "issued_at_ms"),
    expires_at_ms: normalizePqU64(params.attestation.expires_at_ms, "expires_at_ms"),
  };
  if (!pqValidateXWingPublicKey(attSnapshot.xwing_pk)) {
    throw new PqCryptoError("invalid_field", "xwing_pk failed X-Wing public key validation.");
  }
  const preimage = buildDeviceAttestationV2Preimage(attSnapshot);
  const signature = await pqSignHybrid(
    {
      suite: attSnapshot.suite,
      role: "host",
      message: preimage,
      signClassical: params.signClassical,
      mlDsa65SecretKey: params.mlDsa65SecretKey,
      ...(params.extraEntropy !== undefined ? { extraEntropy: params.extraEntropy } : {}),
    },
    provider,
  );
  const { fingerprintSha384, sasFingerprint } = await pqComputeHybridKeyFingerprint(
    {
      role: "host",
      suite: attSnapshot.suite,
      classicalPublicKey: attSnapshot.identity_classical_pk,
      mlDsa65PublicKey: attSnapshot.identity_ml_dsa_pk,
    },
    provider,
  );
  return {
    attestation: attSnapshot,
    signature,
    carrier: encodeDeviceAttestationV2Carrier(attSnapshot, signature),
    fingerprintSha384,
    sasFingerprint,
  };
}

export type VerifyDeviceAttestationV2Result =
  | {
      readonly ok: true;
      readonly attestation: DeviceAttestationV2Params;
      readonly signature: PqHybridSignature;
      readonly fingerprintSha384: string;
      readonly sasFingerprint: string;
    }
  | { readonly ok: false; readonly reason: string };

/**
 * Strictly verify a `commonswarm-device-pq-v2` carrier (never falls back to v1).
 * Checks version, host role-suite, X-Wing public key validity, revocation, owner/device/generation/epoch
 * bindings, validity window, optional pinned host tuple, and BOTH Ed25519 + ML-DSA-65 signatures.
 */
export async function verifyDeviceAttestationV2(
  params: {
    readonly rawJson?: string;
    readonly carrier?: unknown;
    readonly expectedOwnerUserId?: string;
    readonly expectedDeviceId?: string;
    readonly minDeviceGeneration?: PqU64Input;
    readonly minControlKeyEpoch?: PqU64Input;
    readonly pinnedHostPublicKey?: PqHybridPublicKey;
    readonly expectedHybridFingerprintSha384?: string;
    readonly revoked?: boolean;
    readonly nowMs?: number;
    readonly maxBytes?: number;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<VerifyDeviceAttestationV2Result> {
  try {
    if (params.revoked === true) {
      return { ok: false, reason: "device_revoked" };
    }
    const parsed =
      params.rawJson !== undefined
        ? parseDeviceAttestationV2CarrierJson(params.rawJson, {
            ...(params.maxBytes !== undefined ? { maxBytes: params.maxBytes } : {}),
          })
        : parseDeviceAttestationV2CarrierObject(params.carrier);
    const { attestation, signature } = parsed;

    if (!pqValidateXWingPublicKey(attestation.xwing_pk)) {
      return { ok: false, reason: "invalid_xwing_public_key" };
    }
    if (
      params.expectedOwnerUserId !== undefined &&
      attestation.owner_user_id.toLowerCase() !== params.expectedOwnerUserId.toLowerCase()
    ) {
      return { ok: false, reason: "owner_mismatch" };
    }
    if (
      params.expectedDeviceId !== undefined &&
      attestation.device_id.toLowerCase() !== params.expectedDeviceId.toLowerCase()
    ) {
      return { ok: false, reason: "device_id_mismatch" };
    }
    const devGen = normalizePqU64(attestation.device_generation, "device_generation");
    if (params.minDeviceGeneration !== undefined) {
      const minGen = normalizePqU64(params.minDeviceGeneration, "minDeviceGeneration");
      if (devGen < minGen) {
        return { ok: false, reason: "stale_device_generation" };
      }
    }
    const ckEpoch = normalizePqU64(attestation.control_key_epoch, "control_key_epoch");
    if (params.minControlKeyEpoch !== undefined) {
      const minEpoch = normalizePqU64(params.minControlKeyEpoch, "minControlKeyEpoch");
      if (ckEpoch < minEpoch) {
        return { ok: false, reason: "stale_control_key_epoch" };
      }
    }
    const issuedAtMs = normalizePqU64(attestation.issued_at_ms, "issued_at_ms");
    const expiresAtMs = normalizePqU64(attestation.expires_at_ms, "expires_at_ms");
    if (params.nowMs !== undefined) {
      const now = normalizePqU64(Math.floor(params.nowMs), "nowMs");
      if (issuedAtMs > now + BigInt(PQ_MAX_CLOCK_SKEW_FUTURE_MS)) {
        return { ok: false, reason: "attestation_future_dated" };
      }
      if (now >= expiresAtMs) {
        return { ok: false, reason: "attestation_expired" };
      }
    }

    const identityPk: PqHybridPublicKey = {
      suite: attestation.suite,
      classicalPublicKey: pqToArrayBufferBytes(attestation.identity_classical_pk),
      mlDsa65PublicKey: pqToArrayBufferBytes(attestation.identity_ml_dsa_pk),
    };

    if (params.pinnedHostPublicKey !== undefined) {
      const pinned = params.pinnedHostPublicKey;
      if (
        pinned.suite !== identityPk.suite ||
        !pqConstantTimeEqual(pinned.classicalPublicKey, identityPk.classicalPublicKey) ||
        !pqConstantTimeEqual(pinned.mlDsa65PublicKey, identityPk.mlDsa65PublicKey)
      ) {
        return { ok: false, reason: "pinned_host_key_mismatch" };
      }
    }

    const preimage = buildDeviceAttestationV2Preimage(attestation);
    const sigOk = await pqVerifyHybrid(
      {
        role: "host",
        pinnedPublicKey: identityPk,
        signature,
        message: preimage,
      },
      provider,
    );
    if (!sigOk) {
      return { ok: false, reason: "invalid_hybrid_signature" };
    }

    const { fingerprintSha384, sasFingerprint } = await pqComputeHybridKeyFingerprint(
      {
        role: "host",
        suite: identityPk.suite,
        classicalPublicKey: identityPk.classicalPublicKey,
        mlDsa65PublicKey: identityPk.mlDsa65PublicKey,
      },
      provider,
    );

    if (params.expectedHybridFingerprintSha384 !== undefined) {
      const expected = pqUtf8Encode(params.expectedHybridFingerprintSha384.toLowerCase());
      const actual = pqUtf8Encode(fingerprintSha384);
      if (!pqConstantTimeEqual(expected, actual)) {
        return { ok: false, reason: "hybrid_fingerprint_mismatch" };
      }
    }

    return {
      ok: true,
      attestation,
      signature,
      fingerprintSha384,
      sasFingerprint,
    };
  } catch (err) {
    if (err instanceof PqCryptoError) {
      return { ok: false, reason: err.code };
    }
    return { ok: false, reason: "attestation_failed" };
  }
}

/* ---- Enrollment Proof-of-Possession v2 (`commonswarm-enrollment-pop-v2`) ---- */

export interface EnrollmentPopV2Params {
  readonly role: PqHybridKeyRoleV2;
  readonly suite: PqSigSuiteV2;
  readonly owner_user_id: string;
  readonly target_id: string;
  readonly key_id: string;
  readonly classical_pk: Uint8Array;
  readonly ml_dsa_pk: Uint8Array;
  readonly challenge_nonce: Uint8Array;
  readonly issued_at_ms: PqU64Input;
  readonly expires_at_ms: PqU64Input;
}

export interface EnrollmentPopV2Carrier {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly role: PqHybridKeyRoleV2;
  readonly suite: PqSigSuiteV2;
  readonly owner_user_id: string;
  readonly target_id: string;
  readonly key_id: string;
  readonly classical_pk: string;
  readonly ml_dsa_pk: string;
  readonly challenge_nonce: string;
  readonly issued_at_ms: string;
  readonly expires_at_ms: string;
  readonly signature: PqHybridSignatureCarrierV2;
}

const ENROLLMENT_POP_V2_CARRIER_KEYS: ReadonlySet<string> = new Set([
  "v",
  "role",
  "suite",
  "owner_user_id",
  "target_id",
  "key_id",
  "classical_pk",
  "ml_dsa_pk",
  "challenge_nonce",
  "issued_at_ms",
  "expires_at_ms",
  "signature",
]);

/**
 * Exact canonical LP preimage for `commonswarm-enrollment-pop-v2`:
 * `commonswarm-enrollment-pop-v2, role, suite, owner_user_id, target_id, key_id,
 * classical_pk, ml_dsa_pk, challenge_nonce, issued_at_ms, expires_at_ms`.
 */
export function buildEnrollmentPopV2Preimage(
  params: EnrollmentPopV2Params,
  options?: { readonly allowExistingEd25519OwnerProfile?: boolean },
): Uint8Array<ArrayBuffer> {
  if (!isPqHybridKeyRoleV2(params.role)) {
    throw new PqCryptoError("invalid_field", `Unknown enrollment PoP role: ${String(params.role)}`);
  }
  if (!isPqSigSuiteAllowedForRolePolicy(params.role, params.suite, options)) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Suite "${String(params.suite)}" is not allowed for enrollment role "${params.role}".`,
    );
  }
  assertValidHybridPublicKey(
    {
      suite: params.suite,
      classicalPublicKey: params.classical_pk,
      mlDsa65PublicKey: params.ml_dsa_pk,
    },
    params.role,
  );
  const ownerUserId = requireNonEmptyUtf8Field(params.owner_user_id, "owner_user_id");
  const targetId = requireNonEmptyUtf8Field(params.target_id, "target_id");
  const keyId = requireNonEmptyUtf8Field(params.key_id, "key_id");
  if (
    !(params.challenge_nonce instanceof Uint8Array) ||
    params.challenge_nonce.byteLength < PQ_MIN_CHALLENGE_NONCE_BYTES ||
    params.challenge_nonce.byteLength > PQ_MAX_CHALLENGE_NONCE_BYTES
  ) {
    throw new PqCryptoError(
      "invalid_length",
      `challenge_nonce must be ${PQ_MIN_CHALLENGE_NONCE_BYTES}..${PQ_MAX_CHALLENGE_NONCE_BYTES} bytes.`,
    );
  }
  const issuedAtMs = normalizePqU64(params.issued_at_ms, "issued_at_ms");
  const expiresAtMs = normalizePqU64(params.expires_at_ms, "expires_at_ms");
  if (expiresAtMs <= issuedAtMs || expiresAtMs - issuedAtMs > BigInt(PQ_MAX_ENROLLMENT_POP_WINDOW_MS)) {
    throw new PqCryptoError(
      "invalid_field",
      `Enrollment PoP window must satisfy 0 < expires_at_ms - issued_at_ms <= ${PQ_MAX_ENROLLMENT_POP_WINDOW_MS}.`,
    );
  }
  return pqEncodeFields([
    { kind: "utf8", value: PQ_ENROLLMENT_POP_DOMAIN_V2 },
    { kind: "utf8", value: params.role },
    { kind: "utf8", value: params.suite },
    { kind: "utf8", value: ownerUserId },
    { kind: "utf8", value: targetId },
    { kind: "utf8", value: keyId },
    { kind: "bytes", value: pqToArrayBufferBytes(params.classical_pk) },
    { kind: "bytes", value: pqToArrayBufferBytes(params.ml_dsa_pk) },
    { kind: "bytes", value: pqToArrayBufferBytes(params.challenge_nonce) },
    { kind: "u64", value: issuedAtMs },
    { kind: "u64", value: expiresAtMs },
  ]);
}

export function encodeEnrollmentPopV2Carrier(
  pop: EnrollmentPopV2Params,
  signature: PqHybridSignature,
  options?: { readonly allowExistingEd25519OwnerProfile?: boolean },
): EnrollmentPopV2Carrier {
  buildEnrollmentPopV2Preimage(pop, options);
  if (signature.suite !== pop.suite) {
    throw new PqCryptoError("invalid_suite", "Enrollment PoP signature suite mismatch.");
  }
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    role: pop.role,
    suite: pop.suite,
    owner_user_id: pop.owner_user_id,
    target_id: pop.target_id,
    key_id: pop.key_id,
    classical_pk: pqEncodeBase64Url(pop.classical_pk),
    ml_dsa_pk: pqEncodeBase64Url(pop.ml_dsa_pk),
    challenge_nonce: pqEncodeBase64Url(pop.challenge_nonce),
    issued_at_ms: normalizePqU64(pop.issued_at_ms, "issued_at_ms").toString(10),
    expires_at_ms: normalizePqU64(pop.expires_at_ms, "expires_at_ms").toString(10),
    signature: encodeHybridSignatureCarrierV2(signature),
  };
}

export function parseEnrollmentPopV2CarrierObject(
  candidate: unknown,
  options?: { readonly allowExistingEd25519OwnerProfile?: boolean },
): { readonly pop: EnrollmentPopV2Params; readonly signature: PqHybridSignature } {
  const obj = assertStrictObjectKeys(
    candidate,
    ENROLLMENT_POP_V2_CARRIER_KEYS,
    ENROLLMENT_POP_V2_CARRIER_KEYS,
  );
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected enrollment PoP v=2, got ${String(obj.v)}.`);
  }
  if (!isPqHybridKeyRoleV2(obj.role)) {
    throw new PqCryptoError("invalid_field", `Unknown enrollment PoP role: ${String(obj.role)}`);
  }
  if (!isPqSigSuiteAllowedForRolePolicy(obj.role, obj.suite, options)) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Suite "${String(obj.suite)}" is not allowed for enrollment role "${obj.role}".`,
    );
  }
  const signature = parseHybridSignatureCarrierV2Object(obj.signature, {
    expectedSuite: obj.suite,
    role: obj.role,
  });
  const classicalPk = pqDecodeBase64Url(obj.classical_pk, {
    exactBytes: expectedClassicalPublicKeyBytes(obj.suite),
    fieldName: "classical_pk",
  });
  const mlDsaPk = pqDecodeBase64Url(obj.ml_dsa_pk, {
    exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
    fieldName: "ml_dsa_pk",
  });
  const challengeNonce = pqDecodeBase64Url(obj.challenge_nonce, {
    minBytes: PQ_MIN_CHALLENGE_NONCE_BYTES,
    maxBytes: PQ_MAX_CHALLENGE_NONCE_BYTES,
    fieldName: "challenge_nonce",
  });
  const pop: EnrollmentPopV2Params = {
    role: obj.role,
    suite: obj.suite,
    owner_user_id: requireNonEmptyUtf8Field(obj.owner_user_id, "owner_user_id"),
    target_id: requireNonEmptyUtf8Field(obj.target_id, "target_id"),
    key_id: requireNonEmptyUtf8Field(obj.key_id, "key_id"),
    classical_pk: classicalPk,
    ml_dsa_pk: mlDsaPk,
    challenge_nonce: challengeNonce,
    issued_at_ms: parseStrictU64Decimal(obj.issued_at_ms, "issued_at_ms"),
    expires_at_ms: parseStrictU64Decimal(obj.expires_at_ms, "expires_at_ms"),
  };
  buildEnrollmentPopV2Preimage(pop, options);
  return { pop, signature };
}

export function parseEnrollmentPopV2CarrierJson(
  rawJson: string,
  options?: {
    readonly maxBytes?: number;
    readonly allowExistingEd25519OwnerProfile?: boolean;
  },
): { readonly pop: EnrollmentPopV2Params; readonly signature: PqHybridSignature } {
  const obj = parseStrictJsonObject(rawJson, {
    maxBytes: options?.maxBytes ?? PQ_DEFAULT_MAX_CARRIER_JSON_BYTES,
    allowedKeys: ENROLLMENT_POP_V2_CARRIER_KEYS,
    requiredKeys: ENROLLMENT_POP_V2_CARRIER_KEYS,
    maxDepth: 3,
  });
  return parseEnrollmentPopV2CarrierObject(obj, options);
}

export async function signEnrollmentPopV2(
  params: {
    readonly pop: EnrollmentPopV2Params;
    readonly signClassical: (message: Uint8Array) => Promise<Uint8Array> | Uint8Array;
    readonly mlDsa65SecretKey: Uint8Array;
    readonly allowExistingEd25519OwnerProfile?: boolean;
    readonly extraEntropy?: Uint8Array | false;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<{
  readonly pop: EnrollmentPopV2Params;
  readonly signature: PqHybridSignature;
  readonly carrier: EnrollmentPopV2Carrier;
  readonly fingerprintSha384: string;
  readonly sasFingerprint: string;
}> {
  const allowExisting = params.allowExistingEd25519OwnerProfile === true;
  const popSnapshot: EnrollmentPopV2Params = {
    role: params.pop.role,
    suite: params.pop.suite,
    owner_user_id: params.pop.owner_user_id,
    target_id: params.pop.target_id,
    key_id: params.pop.key_id,
    classical_pk: pqToArrayBufferBytes(params.pop.classical_pk),
    ml_dsa_pk: pqToArrayBufferBytes(params.pop.ml_dsa_pk),
    challenge_nonce: pqToArrayBufferBytes(params.pop.challenge_nonce),
    issued_at_ms: normalizePqU64(params.pop.issued_at_ms, "issued_at_ms"),
    expires_at_ms: normalizePqU64(params.pop.expires_at_ms, "expires_at_ms"),
  };
  const preimage = buildEnrollmentPopV2Preimage(popSnapshot, {
    allowExistingEd25519OwnerProfile: allowExisting,
  });
  const signature = await pqSignHybrid(
    {
      suite: popSnapshot.suite,
      role: popSnapshot.role,
      message: preimage,
      signClassical: params.signClassical,
      mlDsa65SecretKey: params.mlDsa65SecretKey,
      ...(params.extraEntropy !== undefined ? { extraEntropy: params.extraEntropy } : {}),
    },
    provider,
  );
  const { fingerprintSha384, sasFingerprint } = await pqComputeHybridKeyFingerprint(
    {
      role: popSnapshot.role,
      suite: popSnapshot.suite,
      classicalPublicKey: popSnapshot.classical_pk,
      mlDsa65PublicKey: popSnapshot.ml_dsa_pk,
    },
    provider,
  );
  return {
    pop: popSnapshot,
    signature,
    carrier: encodeEnrollmentPopV2Carrier(popSnapshot, signature, {
      allowExistingEd25519OwnerProfile: allowExisting,
    }),
    fingerprintSha384,
    sasFingerprint,
  };
}

export type VerifyEnrollmentPopV2Result =
  | {
      readonly ok: true;
      readonly pop: EnrollmentPopV2Params;
      readonly signature: PqHybridSignature;
      readonly fingerprintSha384: string;
      readonly sasFingerprint: string;
    }
  | { readonly ok: false; readonly reason: string };

/**
 * Verify a hybrid proof-of-possession bound to a fresh challenge nonce and owner-approved identity.
 * Verifies BOTH classical + ML-DSA-65 signatures over exact entry-time canonical bytes.
 */
export async function verifyEnrollmentPopV2(
  params: {
    readonly rawJson?: string;
    readonly carrier?: unknown;
    readonly expectedRole: PqHybridKeyRoleV2;
    readonly expectedOwnerUserId: string;
    readonly expectedTargetId: string;
    readonly expectedKeyId: string;
    readonly expectedChallengeNonce: Uint8Array;
    readonly allowExistingEd25519OwnerProfile?: boolean;
    readonly nowMs: number;
    readonly maxBytes?: number;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<VerifyEnrollmentPopV2Result> {
  try {
    const allowExisting = params.allowExistingEd25519OwnerProfile === true;
    const expectedRole = params.expectedRole;
    const expectedOwnerUserId = params.expectedOwnerUserId;
    const expectedTargetId = params.expectedTargetId;
    const expectedKeyId = params.expectedKeyId;
    const expectedChallengeSnapshot = pqToArrayBufferBytes(params.expectedChallengeNonce);
    const now = normalizePqU64(Math.floor(params.nowMs), "nowMs");

    if (
      expectedChallengeSnapshot.byteLength < PQ_MIN_CHALLENGE_NONCE_BYTES ||
      expectedChallengeSnapshot.byteLength > PQ_MAX_CHALLENGE_NONCE_BYTES
    ) {
      return { ok: false, reason: "invalid_expected_challenge" };
    }

    const parsed =
      params.rawJson !== undefined
        ? parseEnrollmentPopV2CarrierJson(params.rawJson, {
            ...(params.maxBytes !== undefined ? { maxBytes: params.maxBytes } : {}),
            allowExistingEd25519OwnerProfile: allowExisting,
          })
        : parseEnrollmentPopV2CarrierObject(params.carrier, {
            allowExistingEd25519OwnerProfile: allowExisting,
          });
    const { pop, signature } = parsed;

    if (pop.role !== expectedRole) {
      return { ok: false, reason: "role_mismatch" };
    }
    if (!isPqSigSuiteAllowedForRolePolicy(expectedRole, pop.suite, { allowExistingEd25519OwnerProfile: allowExisting })) {
      return { ok: false, reason: "invalid_role_suite" };
    }
    if (pop.owner_user_id.toLowerCase() !== expectedOwnerUserId.toLowerCase()) {
      return { ok: false, reason: "owner_mismatch" };
    }
    if (pop.target_id.toLowerCase() !== expectedTargetId.toLowerCase()) {
      return { ok: false, reason: "target_mismatch" };
    }
    if (pop.key_id.toLowerCase() !== expectedKeyId.toLowerCase()) {
      return { ok: false, reason: "key_id_mismatch" };
    }
    if (!pqConstantTimeEqual(pop.challenge_nonce, expectedChallengeSnapshot)) {
      return { ok: false, reason: "challenge_mismatch" };
    }

    const issuedAtMs = normalizePqU64(pop.issued_at_ms, "issued_at_ms");
    const expiresAtMs = normalizePqU64(pop.expires_at_ms, "expires_at_ms");
    if (issuedAtMs > now + BigInt(PQ_MAX_CLOCK_SKEW_FUTURE_MS)) {
      return { ok: false, reason: "pop_future_dated" };
    }
    if (now >= expiresAtMs) {
      return { ok: false, reason: "pop_expired" };
    }

    const preimage = buildEnrollmentPopV2Preimage(pop, { allowExistingEd25519OwnerProfile: allowExisting });
    const sigOk = await pqVerifyHybrid(
      {
        role: expectedRole,
        pinnedPublicKey: {
          suite: pop.suite,
          classicalPublicKey: pop.classical_pk,
          mlDsa65PublicKey: pop.ml_dsa_pk,
        },
        signature,
        message: preimage,
      },
      provider,
    );
    if (!sigOk) {
      return { ok: false, reason: "invalid_pop_signature" };
    }

    const { fingerprintSha384, sasFingerprint } = await pqComputeHybridKeyFingerprint(
      {
        role: expectedRole,
        suite: pop.suite,
        classicalPublicKey: pop.classical_pk,
        mlDsa65PublicKey: pop.ml_dsa_pk,
      },
      provider,
    );

    return {
      ok: true,
      pop,
      signature,
      fingerprintSha384,
      sasFingerprint,
    };
  } catch (err) {
    if (err instanceof PqCryptoError) {
      return { ok: false, reason: err.code };
    }
    return { ok: false, reason: "pop_failed" };
  }
}

/* ---- Dark v2 Owner & Delegated Command Carriers, Signing & Verification ---- */

export interface OwnerCommandV2Carrier {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly suite: PqSigSuiteV2;
  readonly workspace_id: string;
  readonly device_id: string;
  readonly device_generation: string;
  readonly control_key_epoch: string;
  readonly key_id: string;
  readonly binding_id: string;
  readonly binding_epoch: string;
  readonly session_id: string;
  readonly command_id: string;
  readonly client_seq: string;
  readonly issued_at_ms: string;
  readonly expires_at_ms: string;
  readonly command_kind: string;
  readonly payload_b64u: string;
  readonly signature: PqHybridSignatureCarrierV2;
}

export interface DelegatedCommandV2Carrier {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly suite: typeof PQ_DELEGATED_SIG_SUITES_V2[number];
  readonly workspace_id: string;
  readonly device_id: string;
  readonly device_generation: string;
  readonly control_key_epoch: string;
  readonly key_id: string;
  readonly grant_id: string;
  readonly grant_epoch: string;
  readonly binding_id: string;
  readonly binding_epoch: string;
  readonly session_id: string;
  readonly command_id: string;
  readonly client_seq: string;
  readonly issued_at_ms: string;
  readonly expires_at_ms: string;
  readonly command_kind: string;
  readonly payload_b64u: string;
  readonly signature: PqHybridSignatureCarrierV2;
}

export function encodeOwnerCommandV2Carrier(
  command: OwnerCommandV2Params,
  signature: PqHybridSignature,
): OwnerCommandV2Carrier {
  if (!isPqSigSuiteAllowedForRole("owner", command.suite) || signature.suite !== command.suite) {
    throw new PqCryptoError("invalid_role_suite", `Invalid owner command suite: ${String(command.suite)}`);
  }
  if (command.grant_id !== undefined && command.grant_id !== "") {
    throw new PqCryptoError("invalid_field", "Owner commands must leave grant_id empty.");
  }
  if (command.grant_epoch !== undefined && command.grant_epoch !== "") {
    throw new PqCryptoError("invalid_field", "Owner commands must leave grant_epoch empty.");
  }
  const bindingId = requireNonEmptyUtf8Field(command.binding_id, "binding_id");
  const bindingEpoch = normalizePqU64(command.binding_epoch, "binding_epoch");
  validateBindingScopePair(bindingId, bindingEpoch);
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    suite: command.suite,
    workspace_id: requireNonEmptyUtf8Field(command.workspace_id, "workspace_id"),
    device_id: requireNonEmptyUtf8Field(command.device_id, "device_id"),
    device_generation: normalizePqU64(command.device_generation, "device_generation").toString(10),
    control_key_epoch: normalizePqU64(command.control_key_epoch, "control_key_epoch").toString(10),
    key_id: requireNonEmptyUtf8Field(command.key_id, "key_id"),
    binding_id: bindingId,
    binding_epoch: bindingEpoch.toString(10),
    session_id: requireNonEmptyUtf8Field(command.session_id, "session_id"),
    command_id: requireNonEmptyUtf8Field(command.command_id, "command_id"),
    client_seq: normalizePqU64(command.client_seq, "client_seq").toString(10),
    issued_at_ms: normalizePqU64(command.issued_at_ms, "issued_at_ms").toString(10),
    expires_at_ms: normalizePqU64(command.expires_at_ms, "expires_at_ms").toString(10),
    command_kind: requireNonEmptyUtf8Field(command.command_kind, "command_kind"),
    payload_b64u: pqEncodeBase64Url(command.payload_bytes),
    signature: encodeHybridSignatureCarrierV2(signature),
  };
}

export function encodeDelegatedCommandV2Carrier(
  command: DelegatedCommandV2Params,
  signature: PqHybridSignature,
): DelegatedCommandV2Carrier {
  if (!isPqSigSuiteAllowedForRole("delegated", command.suite) || signature.suite !== command.suite) {
    throw new PqCryptoError("invalid_role_suite", `Invalid delegated command suite: ${String(command.suite)}`);
  }
  const grantId = requireNonEmptyUtf8Field(command.grant_id, "grant_id");
  const grantEpoch = normalizePqU64(command.grant_epoch, "grant_epoch");
  if (grantEpoch < 1n) {
    throw new PqCryptoError("invalid_field", "grant_epoch must be >= 1.");
  }
  const bindingId = requireNonEmptyUtf8Field(command.binding_id, "binding_id");
  const bindingEpoch = normalizePqU64(command.binding_epoch, "binding_epoch");
  validateBindingScopePair(bindingId, bindingEpoch);
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    suite: command.suite,
    workspace_id: requireNonEmptyUtf8Field(command.workspace_id, "workspace_id"),
    device_id: requireNonEmptyUtf8Field(command.device_id, "device_id"),
    device_generation: normalizePqU64(command.device_generation, "device_generation").toString(10),
    control_key_epoch: normalizePqU64(command.control_key_epoch, "control_key_epoch").toString(10),
    key_id: requireNonEmptyUtf8Field(command.key_id, "key_id"),
    grant_id: grantId,
    grant_epoch: grantEpoch.toString(10),
    binding_id: bindingId,
    binding_epoch: bindingEpoch.toString(10),
    session_id: requireNonEmptyUtf8Field(command.session_id, "session_id"),
    command_id: requireNonEmptyUtf8Field(command.command_id, "command_id"),
    client_seq: normalizePqU64(command.client_seq, "client_seq").toString(10),
    issued_at_ms: normalizePqU64(command.issued_at_ms, "issued_at_ms").toString(10),
    expires_at_ms: normalizePqU64(command.expires_at_ms, "expires_at_ms").toString(10),
    command_kind: requireNonEmptyUtf8Field(command.command_kind, "command_kind"),
    payload_b64u: pqEncodeBase64Url(command.payload_bytes),
    signature: encodeHybridSignatureCarrierV2(signature),
  };
}

export function parseOwnerCommandV2CarrierObject(
  candidate: unknown,
  options?: { readonly maxPayloadBytes?: number },
): { readonly command: OwnerCommandV2Params; readonly signature: PqHybridSignature } {
  const obj = assertStrictObjectKeys(
    candidate,
    OWNER_COMMAND_V2_CARRIER_KEYS,
    OWNER_COMMAND_V2_CARRIER_KEYS,
  );
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected owner command v=2, got ${String(obj.v)}.`);
  }
  if (!isPqSigSuiteAllowedForRole("owner", obj.suite)) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Invalid owner command signature suite: ${String(obj.suite)}`,
    );
  }
  const signature = parseHybridSignatureCarrierV2Object(obj.signature, {
    expectedSuite: obj.suite,
    role: "owner",
  });
  const deviceGeneration = parseStrictU64Decimal(obj.device_generation, "device_generation");
  if (deviceGeneration < 1n) {
    throw new PqCryptoError("invalid_field", "device_generation must be >= 1.");
  }
  const controlKeyEpoch = parseStrictU64Decimal(obj.control_key_epoch, "control_key_epoch");
  const bindingId = requireNonEmptyUtf8Field(obj.binding_id, "binding_id");
  const bindingEpoch = parseStrictU64Decimal(obj.binding_epoch, "binding_epoch");
  validateBindingScopePair(bindingId, bindingEpoch);
  const clientSeq = parseStrictU64Decimal(obj.client_seq, "client_seq");
  if (clientSeq < 1n) {
    throw new PqCryptoError("invalid_field", "client_seq must be >= 1.");
  }
  const issuedAtMs = parseStrictU64Decimal(obj.issued_at_ms, "issued_at_ms");
  const expiresAtMs = parseStrictU64Decimal(obj.expires_at_ms, "expires_at_ms");
  if (expiresAtMs <= issuedAtMs) {
    throw new PqCryptoError("invalid_field", "expires_at_ms must be greater than issued_at_ms.");
  }
  const payloadBytes = pqDecodeBase64Url(obj.payload_b64u, {
    ...(options?.maxPayloadBytes !== undefined ? { maxBytes: options.maxPayloadBytes } : {}),
    fieldName: "payload_b64u",
  });
  return {
    command: {
      suite: obj.suite,
      workspace_id: requireNonEmptyUtf8Field(obj.workspace_id, "workspace_id"),
      device_id: requireNonEmptyUtf8Field(obj.device_id, "device_id"),
      device_generation: deviceGeneration,
      control_key_epoch: controlKeyEpoch,
      key_id: requireNonEmptyUtf8Field(obj.key_id, "key_id"),
      binding_id: bindingId,
      binding_epoch: bindingEpoch,
      session_id: requireNonEmptyUtf8Field(obj.session_id, "session_id"),
      command_id: requireNonEmptyUtf8Field(obj.command_id, "command_id"),
      client_seq: clientSeq,
      issued_at_ms: issuedAtMs,
      expires_at_ms: expiresAtMs,
      command_kind: requireNonEmptyUtf8Field(obj.command_kind, "command_kind"),
      payload_bytes: payloadBytes,
    },
    signature,
  };
}

export function parseDelegatedCommandV2CarrierObject(
  candidate: unknown,
  options?: { readonly maxPayloadBytes?: number },
): { readonly command: DelegatedCommandV2Params; readonly signature: PqHybridSignature } {
  const obj = assertStrictObjectKeys(
    candidate,
    DELEGATED_COMMAND_V2_CARRIER_KEYS,
    DELEGATED_COMMAND_V2_CARRIER_KEYS,
  );
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected delegated command v=2, got ${String(obj.v)}.`);
  }
  if (!isPqSigSuiteAllowedForRole("delegated", obj.suite)) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Invalid delegated command signature suite: ${String(obj.suite)}`,
    );
  }
  const signature = parseHybridSignatureCarrierV2Object(obj.signature, {
    expectedSuite: obj.suite,
    role: "delegated",
  });
  const deviceGeneration = parseStrictU64Decimal(obj.device_generation, "device_generation");
  if (deviceGeneration < 1n) {
    throw new PqCryptoError("invalid_field", "device_generation must be >= 1.");
  }
  const controlKeyEpoch = parseStrictU64Decimal(obj.control_key_epoch, "control_key_epoch");
  const grantId = requireNonEmptyUtf8Field(obj.grant_id, "grant_id");
  const grantEpoch = parseStrictU64Decimal(obj.grant_epoch, "grant_epoch");
  if (grantEpoch < 1n) {
    throw new PqCryptoError("invalid_field", "grant_epoch must be >= 1.");
  }
  const bindingId = requireNonEmptyUtf8Field(obj.binding_id, "binding_id");
  const bindingEpoch = parseStrictU64Decimal(obj.binding_epoch, "binding_epoch");
  validateBindingScopePair(bindingId, bindingEpoch);
  const clientSeq = parseStrictU64Decimal(obj.client_seq, "client_seq");
  if (clientSeq < 1n) {
    throw new PqCryptoError("invalid_field", "client_seq must be >= 1.");
  }
  const issuedAtMs = parseStrictU64Decimal(obj.issued_at_ms, "issued_at_ms");
  const expiresAtMs = parseStrictU64Decimal(obj.expires_at_ms, "expires_at_ms");
  if (expiresAtMs <= issuedAtMs) {
    throw new PqCryptoError("invalid_field", "expires_at_ms must be greater than issued_at_ms.");
  }
  const payloadBytes = pqDecodeBase64Url(obj.payload_b64u, {
    ...(options?.maxPayloadBytes !== undefined ? { maxBytes: options.maxPayloadBytes } : {}),
    fieldName: "payload_b64u",
  });
  return {
    command: {
      suite: obj.suite,
      workspace_id: requireNonEmptyUtf8Field(obj.workspace_id, "workspace_id"),
      device_id: requireNonEmptyUtf8Field(obj.device_id, "device_id"),
      device_generation: deviceGeneration,
      control_key_epoch: controlKeyEpoch,
      key_id: requireNonEmptyUtf8Field(obj.key_id, "key_id"),
      grant_id: grantId,
      grant_epoch: grantEpoch,
      binding_id: bindingId,
      binding_epoch: bindingEpoch,
      session_id: requireNonEmptyUtf8Field(obj.session_id, "session_id"),
      command_id: requireNonEmptyUtf8Field(obj.command_id, "command_id"),
      client_seq: clientSeq,
      issued_at_ms: issuedAtMs,
      expires_at_ms: expiresAtMs,
      command_kind: requireNonEmptyUtf8Field(obj.command_kind, "command_kind"),
      payload_bytes: payloadBytes,
    },
    signature,
  };
}

export async function signOwnerCommandV2(
  params: {
    readonly command: OwnerCommandV2Params;
    readonly signClassical: (message: Uint8Array) => Promise<Uint8Array> | Uint8Array;
    readonly mlDsa65SecretKey: Uint8Array;
    readonly allowExistingEd25519OwnerProfile?: boolean;
    readonly extraEntropy?: Uint8Array | false;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<{
  readonly command: OwnerCommandV2Params;
  readonly signature: PqHybridSignature;
  readonly carrier: OwnerCommandV2Carrier;
  readonly payloadHashHex: string;
}> {
  const allowExisting = params.allowExistingEd25519OwnerProfile === true;
  const cmdSnapshot: OwnerCommandV2Params = {
    suite: params.command.suite,
    workspace_id: params.command.workspace_id,
    device_id: params.command.device_id,
    device_generation: normalizePqU64(params.command.device_generation, "device_generation"),
    control_key_epoch: normalizePqU64(params.command.control_key_epoch, "control_key_epoch"),
    key_id: params.command.key_id,
    ...(params.command.grant_id !== undefined ? { grant_id: params.command.grant_id } : {}),
    ...(params.command.grant_epoch !== undefined ? { grant_epoch: params.command.grant_epoch } : {}),
    binding_id: params.command.binding_id,
    binding_epoch: normalizePqU64(params.command.binding_epoch, "binding_epoch"),
    session_id: params.command.session_id,
    command_id: params.command.command_id,
    client_seq: normalizePqU64(params.command.client_seq, "client_seq"),
    issued_at_ms: normalizePqU64(params.command.issued_at_ms, "issued_at_ms"),
    expires_at_ms: normalizePqU64(params.command.expires_at_ms, "expires_at_ms"),
    command_kind: params.command.command_kind,
    payload_bytes: pqToArrayBufferBytes(params.command.payload_bytes),
  };
  if (!isPqSigSuiteAllowedForRolePolicy("owner", cmdSnapshot.suite, { allowExistingEd25519OwnerProfile: allowExisting })) {
    throw new PqCryptoError(
      "invalid_role_suite",
      `Suite "${String(cmdSnapshot.suite)}" is not allowed for owner command.`,
    );
  }
  const { preimage, payloadHash } = await buildOwnerCommandV2Preimage(cmdSnapshot, provider);
  const signature = await pqSignHybrid(
    {
      suite: cmdSnapshot.suite,
      role: "owner",
      message: preimage,
      signClassical: params.signClassical,
      mlDsa65SecretKey: params.mlDsa65SecretKey,
      ...(params.extraEntropy !== undefined ? { extraEntropy: params.extraEntropy } : {}),
    },
    provider,
  );
  return {
    command: cmdSnapshot,
    signature,
    carrier: encodeOwnerCommandV2Carrier(cmdSnapshot, signature),
    payloadHashHex: pqBytesToHex(payloadHash),
  };
}

export type VerifyOwnerCommandV2Result =
  | {
      readonly ok: true;
      readonly command: OwnerCommandV2Params;
      readonly signature: PqHybridSignature;
      readonly payloadHashHex: string;
    }
  | { readonly ok: false; readonly reason: string };

export async function verifyOwnerCommandV2(
  params: {
    readonly rawJson?: string;
    readonly carrier?: unknown;
    readonly pinnedOwnerPublicKey: PqHybridPublicKey;
    readonly expectedHybridFingerprintSha384?: string;
    readonly allowExistingEd25519OwnerProfile?: boolean;
    readonly maxBytes?: number;
    readonly maxPayloadBytes?: number;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<VerifyOwnerCommandV2Result> {
  try {
    const allowExisting = params.allowExistingEd25519OwnerProfile === true;
    const pinnedSnapshot: PqHybridPublicKey = {
      suite: params.pinnedOwnerPublicKey.suite,
      classicalPublicKey: pqToArrayBufferBytes(params.pinnedOwnerPublicKey.classicalPublicKey),
      mlDsa65PublicKey: pqToArrayBufferBytes(params.pinnedOwnerPublicKey.mlDsa65PublicKey),
    };
    const expectedFp = params.expectedHybridFingerprintSha384?.toLowerCase();

    if (!isPqSigSuiteAllowedForRolePolicy("owner", pinnedSnapshot.suite, { allowExistingEd25519OwnerProfile: allowExisting })) {
      return { ok: false, reason: "invalid_role_suite" };
    }
    assertValidHybridPublicKey(pinnedSnapshot, "owner");

    const parsed =
      params.rawJson !== undefined
        ? parseOwnerCommandV2CarrierJson(params.rawJson, {
            ...(params.maxBytes !== undefined ? { maxBytes: params.maxBytes } : {}),
            ...(params.maxPayloadBytes !== undefined ? { maxPayloadBytes: params.maxPayloadBytes } : {}),
          })
        : parseOwnerCommandV2CarrierObject(params.carrier, {
            ...(params.maxPayloadBytes !== undefined ? { maxPayloadBytes: params.maxPayloadBytes } : {}),
          });
    const { command, signature } = parsed;

    if (command.suite !== pinnedSnapshot.suite || signature.suite !== pinnedSnapshot.suite) {
      return { ok: false, reason: "suite_mismatch" };
    }
    if (expectedFp !== undefined) {
      const derived = await pqComputeHybridKeyFingerprint(
        {
          role: "owner",
          suite: pinnedSnapshot.suite,
          classicalPublicKey: pinnedSnapshot.classicalPublicKey,
          mlDsa65PublicKey: pinnedSnapshot.mlDsa65PublicKey,
        },
        provider,
      );
      if (!pqConstantTimeEqual(pqUtf8Encode(derived.fingerprintSha384), pqUtf8Encode(expectedFp))) {
        return { ok: false, reason: "hybrid_fingerprint_mismatch" };
      }
    }

    const { preimage, payloadHash } = await buildOwnerCommandV2Preimage(command, provider);
    const sigOk = await pqVerifyHybrid(
      {
        role: "owner",
        pinnedPublicKey: pinnedSnapshot,
        signature,
        message: preimage,
      },
      provider,
    );
    if (!sigOk) {
      return { ok: false, reason: "invalid_hybrid_signature" };
    }

    return {
      ok: true,
      command,
      signature,
      payloadHashHex: pqBytesToHex(payloadHash),
    };
  } catch (err) {
    if (err instanceof PqCryptoError) {
      return { ok: false, reason: err.code };
    }
    return { ok: false, reason: "signature_failed" };
  }
}

export async function signDelegatedCommandV2(
  params: {
    readonly command: DelegatedCommandV2Params;
    readonly signClassical: (message: Uint8Array) => Promise<Uint8Array> | Uint8Array;
    readonly mlDsa65SecretKey: Uint8Array;
    readonly extraEntropy?: Uint8Array | false;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<{
  readonly command: DelegatedCommandV2Params;
  readonly signature: PqHybridSignature;
  readonly carrier: DelegatedCommandV2Carrier;
  readonly payloadHashHex: string;
}> {
  const cmdSnapshot: DelegatedCommandV2Params = {
    suite: params.command.suite,
    workspace_id: params.command.workspace_id,
    device_id: params.command.device_id,
    device_generation: normalizePqU64(params.command.device_generation, "device_generation"),
    control_key_epoch: normalizePqU64(params.command.control_key_epoch, "control_key_epoch"),
    key_id: params.command.key_id,
    grant_id: params.command.grant_id,
    grant_epoch: normalizePqU64(params.command.grant_epoch, "grant_epoch"),
    binding_id: params.command.binding_id,
    binding_epoch: normalizePqU64(params.command.binding_epoch, "binding_epoch"),
    session_id: params.command.session_id,
    command_id: params.command.command_id,
    client_seq: normalizePqU64(params.command.client_seq, "client_seq"),
    issued_at_ms: normalizePqU64(params.command.issued_at_ms, "issued_at_ms"),
    expires_at_ms: normalizePqU64(params.command.expires_at_ms, "expires_at_ms"),
    command_kind: params.command.command_kind,
    payload_bytes: pqToArrayBufferBytes(params.command.payload_bytes),
  };
  const { preimage, payloadHash } = await buildDelegatedCommandV2Preimage(cmdSnapshot, provider);
  const signature = await pqSignHybrid(
    {
      suite: cmdSnapshot.suite,
      role: "delegated",
      message: preimage,
      signClassical: params.signClassical,
      mlDsa65SecretKey: params.mlDsa65SecretKey,
      ...(params.extraEntropy !== undefined ? { extraEntropy: params.extraEntropy } : {}),
    },
    provider,
  );
  return {
    command: cmdSnapshot,
    signature,
    carrier: encodeDelegatedCommandV2Carrier(cmdSnapshot, signature),
    payloadHashHex: pqBytesToHex(payloadHash),
  };
}

export type VerifyDelegatedCommandV2Result =
  | {
      readonly ok: true;
      readonly command: DelegatedCommandV2Params;
      readonly signature: PqHybridSignature;
      readonly payloadHashHex: string;
    }
  | { readonly ok: false; readonly reason: string };

export async function verifyDelegatedCommandV2(
  params: {
    readonly rawJson?: string;
    readonly carrier?: unknown;
    readonly pinnedDelegatedPublicKey: PqHybridPublicKey;
    readonly expectedHybridFingerprintSha384?: string;
    readonly maxBytes?: number;
    readonly maxPayloadBytes?: number;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<VerifyDelegatedCommandV2Result> {
  try {
    const pinnedSnapshot: PqHybridPublicKey = {
      suite: params.pinnedDelegatedPublicKey.suite,
      classicalPublicKey: pqToArrayBufferBytes(params.pinnedDelegatedPublicKey.classicalPublicKey),
      mlDsa65PublicKey: pqToArrayBufferBytes(params.pinnedDelegatedPublicKey.mlDsa65PublicKey),
    };
    const expectedFp = params.expectedHybridFingerprintSha384?.toLowerCase();

    if (!isPqSigSuiteAllowedForRole("delegated", pinnedSnapshot.suite)) {
      return { ok: false, reason: "invalid_role_suite" };
    }
    assertValidHybridPublicKey(pinnedSnapshot, "delegated");

    const parsed =
      params.rawJson !== undefined
        ? parseDelegatedCommandV2CarrierJson(params.rawJson, {
            ...(params.maxBytes !== undefined ? { maxBytes: params.maxBytes } : {}),
            ...(params.maxPayloadBytes !== undefined ? { maxPayloadBytes: params.maxPayloadBytes } : {}),
          })
        : parseDelegatedCommandV2CarrierObject(params.carrier, {
            ...(params.maxPayloadBytes !== undefined ? { maxPayloadBytes: params.maxPayloadBytes } : {}),
          });
    const { command, signature } = parsed;

    if (command.suite !== pinnedSnapshot.suite || signature.suite !== pinnedSnapshot.suite) {
      return { ok: false, reason: "suite_mismatch" };
    }
    if (expectedFp !== undefined) {
      const derived = await pqComputeHybridKeyFingerprint(
        {
          role: "delegated",
          suite: pinnedSnapshot.suite,
          classicalPublicKey: pinnedSnapshot.classicalPublicKey,
          mlDsa65PublicKey: pinnedSnapshot.mlDsa65PublicKey,
        },
        provider,
      );
      if (!pqConstantTimeEqual(pqUtf8Encode(derived.fingerprintSha384), pqUtf8Encode(expectedFp))) {
        return { ok: false, reason: "hybrid_fingerprint_mismatch" };
      }
    }

    const { preimage, payloadHash } = await buildDelegatedCommandV2Preimage(command, provider);
    const sigOk = await pqVerifyHybrid(
      {
        role: "delegated",
        pinnedPublicKey: pinnedSnapshot,
        signature,
        message: preimage,
      },
      provider,
    );
    if (!sigOk) {
      return { ok: false, reason: "invalid_hybrid_signature" };
    }

    return {
      ok: true,
      command,
      signature,
      payloadHashHex: pqBytesToHex(payloadHash),
    };
  } catch (err) {
    if (err instanceof PqCryptoError) {
      return { ok: false, reason: err.code };
    }
    return { ok: false, reason: "signature_failed" };
  }
}

/* ---- Dark PQ Authority Signing Root & Dual Verification (Relay Tickets & Grant Status) ---- */

export interface PqAuthorityRootPin {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly root_id: string;
  readonly suite: PqAuthoritySigSuiteV2;
  readonly ed25519_pk: string;
  readonly ml_dsa_65_pk: string;
  readonly fingerprint_sha384: string;
}

export interface PqAuthorityRootPinSet {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly roots: readonly PqAuthorityRootPin[];
}

export interface PqAuthorityAttestationV2Carrier {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly root_id: string;
  readonly suite: PqAuthoritySigSuiteV2;
  readonly issued_at_sec: string;
  readonly expires_at_sec: string;
  readonly signature: PqHybridSignatureCarrierV2;
}

const PQ_AUTHORITY_ROOT_PIN_KEYS: ReadonlySet<string> = new Set([
  "v",
  "root_id",
  "suite",
  "ed25519_pk",
  "ml_dsa_65_pk",
  "fingerprint_sha384",
]);

const PQ_AUTHORITY_PIN_SET_KEYS: ReadonlySet<string> = new Set(["v", "roots"]);

const PQ_AUTHORITY_ATTESTATION_KEYS: ReadonlySet<string> = new Set([
  "v",
  "root_id",
  "suite",
  "issued_at_sec",
  "expires_at_sec",
  "signature",
]);

const AUTHORITY_ROOT_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const SHA384_HEX_RE = /^[0-9a-f]{96}$/;

export async function pqComputeAuthorityRootFingerprint(
  params: {
    readonly root_id: string;
    readonly suite: PqAuthoritySigSuiteV2;
    readonly ed25519PublicKey: Uint8Array;
    readonly mlDsa65PublicKey: Uint8Array;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<string> {
  const { root_id, suite, ed25519PublicKey, mlDsa65PublicKey } = params;
  if (typeof root_id !== "string" || !AUTHORITY_ROOT_ID_RE.test(root_id)) {
    throw new PqCryptoError("invalid_field", "Invalid PQ authority root_id.");
  }
  if (!isPqAuthoritySigSuiteV2(suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported PQ authority suite: ${String(suite)}`);
  }
  const edPk = requireExactBytesField(ed25519PublicKey, PQ_ED25519_PUBLIC_KEY_BYTES, "ed25519PublicKey");
  const dsaPk = requireExactBytesField(mlDsa65PublicKey, PQ_ML_DSA_65_PUBLIC_KEY_BYTES, "mlDsa65PublicKey");
  const preimage = pqEncodeFields([
    { kind: "utf8", value: PQ_AUTHORITY_ROOT_FINGERPRINT_DOMAIN_V2 },
    { kind: "utf8", value: root_id },
    { kind: "utf8", value: suite },
    { kind: "bytes", value: pqToArrayBufferBytes(edPk) },
    { kind: "bytes", value: pqToArrayBufferBytes(dsaPk) },
  ]);
  const digest = await pqSha384(preimage, provider);
  return pqBytesToHex(digest);
}

export async function validatePqAuthorityRootPin(
  candidate: unknown,
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<PqAuthorityRootPin> {
  const obj = assertStrictObjectKeys(candidate, PQ_AUTHORITY_ROOT_PIN_KEYS, PQ_AUTHORITY_ROOT_PIN_KEYS);
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected PQ authority root pin v=2, got ${String(obj.v)}.`);
  }
  if (typeof obj.root_id !== "string" || !AUTHORITY_ROOT_ID_RE.test(obj.root_id)) {
    throw new PqCryptoError("invalid_field", "Invalid PQ authority root_id.");
  }
  if (!isPqAuthoritySigSuiteV2(obj.suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported PQ authority suite: ${String(obj.suite)}`);
  }
  const edPk = pqDecodeBase64Url(obj.ed25519_pk, {
    exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
    fieldName: "ed25519_pk",
  });
  const dsaPk = pqDecodeBase64Url(obj.ml_dsa_65_pk, {
    exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
    fieldName: "ml_dsa_65_pk",
  });
  if (typeof obj.fingerprint_sha384 !== "string" || !SHA384_HEX_RE.test(obj.fingerprint_sha384)) {
    throw new PqCryptoError("invalid_field", "fingerprint_sha384 must be 96 lowercase hex chars.");
  }
  const derived = await pqComputeAuthorityRootFingerprint(
    {
      root_id: obj.root_id,
      suite: obj.suite,
      ed25519PublicKey: edPk,
      mlDsa65PublicKey: dsaPk,
    },
    provider,
  );
  if (!pqConstantTimeEqual(pqUtf8Encode(derived), pqUtf8Encode(obj.fingerprint_sha384))) {
    throw new PqCryptoError("authority_failed", "PQ authority root fingerprint_sha384 mismatch.");
  }
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    root_id: obj.root_id,
    suite: obj.suite,
    ed25519_pk: pqEncodeBase64Url(edPk),
    ml_dsa_65_pk: pqEncodeBase64Url(dsaPk),
    fingerprint_sha384: derived,
  };
}

export async function validatePqAuthorityRootPinSet(
  candidate: unknown,
  options?: { readonly allowEmpty?: boolean; readonly provider?: PqCryptoProvider },
): Promise<PqAuthorityRootPinSet> {
  const provider = options?.provider ?? webCryptoPqProvider;
  const obj = assertStrictObjectKeys(candidate, PQ_AUTHORITY_PIN_SET_KEYS, PQ_AUTHORITY_PIN_SET_KEYS);
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected PQ authority pin set v=2, got ${String(obj.v)}.`);
  }
  if (!Array.isArray(obj.roots)) {
    throw new PqCryptoError("invalid_field", "PQ authority pin set roots must be an array.");
  }
  if ((obj.roots.length === 0 && options?.allowEmpty !== true) || obj.roots.length > 16) {
    throw new PqCryptoError("invalid_field", "PQ authority pin set must contain 1..16 roots.");
  }
  const seen = new Set<string>();
  const validated: PqAuthorityRootPin[] = [];
  for (const rawRoot of obj.roots) {
    const pin = await validatePqAuthorityRootPin(rawRoot, provider);
    if (seen.has(pin.root_id)) {
      throw new PqCryptoError("invalid_field", `Duplicate PQ authority root_id "${pin.root_id}".`);
    }
    seen.add(pin.root_id);
    validated.push(pin);
  }
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    roots: validated,
  };
}

export function parsePqAuthorityAttestationV2Object(
  candidate: unknown,
): {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly root_id: string;
  readonly suite: PqAuthoritySigSuiteV2;
  readonly issued_at_sec: bigint;
  readonly expires_at_sec: bigint;
  readonly signature: PqHybridSignature;
} {
  const obj = assertStrictObjectKeys(candidate, PQ_AUTHORITY_ATTESTATION_KEYS, PQ_AUTHORITY_ATTESTATION_KEYS);
  if (!isPqVersionV2(obj.v)) {
    throw new PqCryptoError("invalid_version", `Expected PQ authority attestation v=2, got ${String(obj.v)}.`);
  }
  if (typeof obj.root_id !== "string" || !AUTHORITY_ROOT_ID_RE.test(obj.root_id)) {
    throw new PqCryptoError("invalid_field", "Invalid PQ authority root_id.");
  }
  if (!isPqAuthoritySigSuiteV2(obj.suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported PQ authority suite: ${String(obj.suite)}`);
  }
  const issuedAtSec = parseStrictU64Decimal(obj.issued_at_sec, "issued_at_sec");
  const expiresAtSec = parseStrictU64Decimal(obj.expires_at_sec, "expires_at_sec");
  if (expiresAtSec <= issuedAtSec) {
    throw new PqCryptoError("invalid_field", "PQ authority attestation expires_at_sec must exceed issued_at_sec.");
  }
  const signature = parseHybridSignatureCarrierV2Object(obj.signature, {
    expectedSuite: obj.suite,
    role: "host",
  });
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    root_id: obj.root_id,
    suite: obj.suite,
    issued_at_sec: issuedAtSec,
    expires_at_sec: expiresAtSec,
    signature,
  };
}

export function parsePqAuthorityAttestationV2Json(
  rawJson: string,
  options?: { readonly maxBytes?: number },
): ReturnType<typeof parsePqAuthorityAttestationV2Object> {
  const obj = parseStrictJsonObject(rawJson, {
    maxBytes: options?.maxBytes ?? PQ_DEFAULT_MAX_SIGNATURE_JSON_BYTES,
    allowedKeys: PQ_AUTHORITY_ATTESTATION_KEYS,
    requiredKeys: PQ_AUTHORITY_ATTESTATION_KEYS,
    maxDepth: 3,
  });
  return parsePqAuthorityAttestationV2Object(obj);
}

/**
 * Exact canonical LP preimage for `commonswarm-relay-ticket-pq-auth-v2`:
 * `commonswarm-relay-ticket-pq-auth-v2, root_id, suite, ticket_jwt_utf8, issued_at_sec, expires_at_sec`.
 */
export function buildRelayTicketAuthorityV2Preimage(params: {
  readonly root_id: string;
  readonly suite: PqAuthoritySigSuiteV2;
  readonly ticket_jwt: string;
  readonly issued_at_sec: PqU64Input;
  readonly expires_at_sec: PqU64Input;
}): Uint8Array<ArrayBuffer> {
  if (typeof params.root_id !== "string" || !AUTHORITY_ROOT_ID_RE.test(params.root_id)) {
    throw new PqCryptoError("invalid_field", "Invalid PQ authority root_id.");
  }
  if (!isPqAuthoritySigSuiteV2(params.suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported PQ authority suite: ${String(params.suite)}`);
  }
  const ticketJwt = requireNonEmptyUtf8Field(params.ticket_jwt, "ticket_jwt");
  const issuedAtSec = normalizePqU64(params.issued_at_sec, "issued_at_sec");
  const expiresAtSec = normalizePqU64(params.expires_at_sec, "expires_at_sec");
  if (expiresAtSec <= issuedAtSec) {
    throw new PqCryptoError("invalid_field", "expires_at_sec must exceed issued_at_sec.");
  }
  return pqEncodeFields([
    { kind: "utf8", value: PQ_RELAY_TICKET_AUTHORITY_DOMAIN_V2 },
    { kind: "utf8", value: params.root_id },
    { kind: "utf8", value: params.suite },
    { kind: "utf8", value: ticketJwt },
    { kind: "u64", value: issuedAtSec },
    { kind: "u64", value: expiresAtSec },
  ]);
}

export async function signRelayTicketAuthorityV2(
  params: {
    readonly root_id: string;
    readonly suite: PqAuthoritySigSuiteV2;
    readonly ticket_jwt: string;
    readonly issued_at_sec: PqU64Input;
    readonly expires_at_sec: PqU64Input;
    readonly signEd25519: (message: Uint8Array) => Promise<Uint8Array> | Uint8Array;
    readonly mlDsa65SecretKey: Uint8Array;
    readonly extraEntropy?: Uint8Array | false;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<PqAuthorityAttestationV2Carrier> {
  const rootId = params.root_id;
  const suite = params.suite;
  const issuedAtSec = normalizePqU64(params.issued_at_sec, "issued_at_sec");
  const expiresAtSec = normalizePqU64(params.expires_at_sec, "expires_at_sec");
  const preimage = buildRelayTicketAuthorityV2Preimage({
    root_id: rootId,
    suite,
    ticket_jwt: params.ticket_jwt,
    issued_at_sec: issuedAtSec,
    expires_at_sec: expiresAtSec,
  });
  const signature = await pqSignHybrid(
    {
      suite,
      role: "host",
      message: preimage,
      signClassical: params.signEd25519,
      mlDsa65SecretKey: params.mlDsa65SecretKey,
      ...(params.extraEntropy !== undefined ? { extraEntropy: params.extraEntropy } : {}),
    },
    provider,
  );
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    root_id: rootId,
    suite,
    issued_at_sec: issuedAtSec.toString(10),
    expires_at_sec: expiresAtSec.toString(10),
    signature: encodeHybridSignatureCarrierV2(signature),
  };
}

export async function verifyRelayTicketAuthorityV2(
  params: {
    readonly ticket_jwt: string;
    readonly expected_iat_sec: PqU64Input;
    readonly expected_exp_sec: PqU64Input;
    readonly attestation: unknown;
    readonly rawAttestationJson?: string;
    readonly pinnedRoots: PqAuthorityRootPinSet;
    readonly nowSec?: number;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<{ readonly ok: true; readonly rootId: string } | { readonly ok: false; readonly reason: string }> {
  try {
    const expectedIat = normalizePqU64(params.expected_iat_sec, "expected_iat_sec");
    const expectedExp = normalizePqU64(params.expected_exp_sec, "expected_exp_sec");
    const parsed =
      params.rawAttestationJson !== undefined
        ? parsePqAuthorityAttestationV2Json(params.rawAttestationJson)
        : parsePqAuthorityAttestationV2Object(params.attestation);
    if (parsed.issued_at_sec !== expectedIat || parsed.expires_at_sec !== expectedExp) {
      return { ok: false, reason: "pq_authority_time_mismatch" };
    }
    if (params.nowSec !== undefined) {
      const now = normalizePqU64(Math.floor(params.nowSec), "nowSec");
      if (now >= parsed.expires_at_sec) {
        return { ok: false, reason: "pq_authority_expired" };
      }
    }
    const pin = params.pinnedRoots.roots.find((r) => r.root_id === parsed.root_id);
    if (!pin) {
      return { ok: false, reason: "unknown_pq_authority_root" };
    }
    if (pin.suite !== parsed.suite) {
      return { ok: false, reason: "pq_authority_suite_mismatch" };
    }
    const edPk = pqDecodeBase64Url(pin.ed25519_pk, {
      exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
      fieldName: "ed25519_pk",
    });
    const dsaPk = pqDecodeBase64Url(pin.ml_dsa_65_pk, {
      exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
      fieldName: "ml_dsa_65_pk",
    });
    const preimage = buildRelayTicketAuthorityV2Preimage({
      root_id: parsed.root_id,
      suite: parsed.suite,
      ticket_jwt: params.ticket_jwt,
      issued_at_sec: parsed.issued_at_sec,
      expires_at_sec: parsed.expires_at_sec,
    });
    const ok = await pqVerifyHybrid(
      {
        role: "host",
        pinnedPublicKey: {
          suite: pin.suite,
          classicalPublicKey: edPk,
          mlDsa65PublicKey: dsaPk,
        },
        signature: parsed.signature,
        message: preimage,
      },
      provider,
    );
    if (!ok) {
      return { ok: false, reason: "invalid_pq_authority_signature" };
    }
    return { ok: true, rootId: pin.root_id };
  } catch (err) {
    if (err instanceof PqCryptoError) {
      return { ok: false, reason: err.code };
    }
    return { ok: false, reason: "authority_failed" };
  }
}

export interface GrantStatusAuthorityPayloadV2 {
  readonly device_id: string;
  readonly device_generation: PqU64Input;
  readonly grant_id: string;
  readonly control_key_epoch: PqU64Input;
  readonly active: boolean;
  readonly reason?: string;
  readonly checked_at: string;
  readonly request_nonce?: string;
  readonly grant?: {
    readonly grant_id: string;
    readonly grant_epoch: PqU64Input;
    readonly workspace_id: string;
    readonly grantor_user_id: string;
    readonly lead_principal_id: string;
    readonly device_id: string;
    readonly device_generation: PqU64Input;
    readonly delegated_key_id: string;
    readonly delegated_key_fingerprint_sha256: string;
    readonly delegated_key_hybrid_fingerprint_sha384?: string | null;
    readonly capabilities: readonly string[];
    readonly allowed_providers: readonly string[];
    readonly max_runtime_mode: string;
    readonly allowed_workspace_roots: readonly string[];
    readonly grant_expires_at: string;
  };
}

/**
 * Exact canonical LP preimage for `commonswarm-grant-status-pq-auth-v2`.
 * Commits to the full grant status snapshot (including hybrid key fingerprint and request nonce).
 */
export async function buildGrantStatusAuthorityV2Preimage(
  params: {
    readonly root_id: string;
    readonly suite: PqAuthoritySigSuiteV2;
    readonly issued_at_sec: PqU64Input;
    readonly expires_at_sec: PqU64Input;
    readonly status: GrantStatusAuthorityPayloadV2;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<Uint8Array<ArrayBuffer>> {
  const rootId = params.root_id;
  const suite = params.suite;
  if (typeof rootId !== "string" || !AUTHORITY_ROOT_ID_RE.test(rootId)) {
    throw new PqCryptoError("invalid_field", "Invalid PQ authority root_id.");
  }
  if (!isPqAuthoritySigSuiteV2(suite)) {
    throw new PqCryptoError("invalid_suite", `Unsupported PQ authority suite: ${String(suite)}`);
  }
  const issuedAtSec = normalizePqU64(params.issued_at_sec, "issued_at_sec");
  const expiresAtSec = normalizePqU64(params.expires_at_sec, "expires_at_sec");
  if (expiresAtSec <= issuedAtSec) {
    throw new PqCryptoError("invalid_field", "expires_at_sec must exceed issued_at_sec.");
  }

  const st = params.status;
  const deviceId = requireNonEmptyUtf8Field(st.device_id.toLowerCase(), "device_id");
  const deviceGeneration = normalizePqU64(st.device_generation, "device_generation");
  const grantId = requireNonEmptyUtf8Field(st.grant_id.toLowerCase(), "grant_id");
  const controlKeyEpoch = normalizePqU64(st.control_key_epoch, "control_key_epoch");
  const checkedAt = requireNonEmptyUtf8Field(st.checked_at, "checked_at");
  const requestNonce = st.request_nonce ?? "";
  if (typeof requestNonce !== "string") {
    throw new PqCryptoError("invalid_field", "request_nonce must be a string when provided.");
  }
  pqAssertWellFormedUnicode(requestNonce, "request_nonce");

  let bodyBytes: Uint8Array<ArrayBuffer>;
  if (!st.active) {
    const reason = requireNonEmptyUtf8Field(st.reason ?? "inactive", "reason");
    bodyBytes = pqEncodeFields([
      { kind: "utf8", value: "inactive" },
      { kind: "utf8", value: reason },
    ]);
  } else {
    if (!st.grant) {
      throw new PqCryptoError("invalid_field", "Active grant status authority payload requires grant snapshot.");
    }
    const g = st.grant;
    const hybridFp = g.delegated_key_hybrid_fingerprint_sha384 ?? "";
    bodyBytes = pqEncodeFields([
      { kind: "utf8", value: "active" },
      { kind: "utf8", value: requireNonEmptyUtf8Field(g.grant_id.toLowerCase(), "grant.grant_id") },
      { kind: "u64", value: normalizePqU64(g.grant_epoch, "grant.grant_epoch") },
      { kind: "utf8", value: requireNonEmptyUtf8Field(g.workspace_id.toLowerCase(), "grant.workspace_id") },
      { kind: "utf8", value: requireNonEmptyUtf8Field(g.grantor_user_id.toLowerCase(), "grant.grantor_user_id") },
      { kind: "utf8", value: requireNonEmptyUtf8Field(g.lead_principal_id.toLowerCase(), "grant.lead_principal_id") },
      { kind: "utf8", value: requireNonEmptyUtf8Field(g.device_id.toLowerCase(), "grant.device_id") },
      { kind: "u64", value: normalizePqU64(g.device_generation, "grant.device_generation") },
      { kind: "utf8", value: requireNonEmptyUtf8Field(g.delegated_key_id.toLowerCase(), "grant.delegated_key_id") },
      { kind: "utf8", value: requireNonEmptyUtf8Field(g.delegated_key_fingerprint_sha256.toLowerCase(), "grant.delegated_key_fingerprint_sha256") },
      hybridFp.length > 0 ? { kind: "utf8", value: hybridFp.toLowerCase() } : { kind: "empty" },
      { kind: "utf8", value: [...g.capabilities].sort().join(",") },
      { kind: "utf8", value: [...g.allowed_providers].sort().join(",") },
      { kind: "utf8", value: requireNonEmptyUtf8Field(g.max_runtime_mode, "grant.max_runtime_mode") },
      { kind: "utf8", value: [...g.allowed_workspace_roots].sort().join("\n") },
      { kind: "utf8", value: requireNonEmptyUtf8Field(g.grant_expires_at, "grant.grant_expires_at") },
    ]);
  }

  const statusDigest = await pqSha384(bodyBytes, provider);
  return pqEncodeFields([
    { kind: "utf8", value: PQ_GRANT_STATUS_AUTHORITY_DOMAIN_V2 },
    { kind: "utf8", value: rootId },
    { kind: "utf8", value: suite },
    { kind: "utf8", value: deviceId },
    { kind: "u64", value: deviceGeneration },
    { kind: "utf8", value: grantId },
    { kind: "u64", value: controlKeyEpoch },
    { kind: "utf8", value: st.active ? "1" : "0" },
    { kind: "utf8", value: checkedAt },
    requestNonce.length > 0 ? { kind: "utf8", value: requestNonce } : { kind: "empty" },
    { kind: "u64", value: issuedAtSec },
    { kind: "u64", value: expiresAtSec },
    { kind: "bytes", value: statusDigest },
  ]);
}

export async function signGrantStatusAuthorityV2(
  params: {
    readonly root_id: string;
    readonly suite: PqAuthoritySigSuiteV2;
    readonly issued_at_sec: PqU64Input;
    readonly expires_at_sec: PqU64Input;
    readonly status: GrantStatusAuthorityPayloadV2;
    readonly signEd25519: (message: Uint8Array) => Promise<Uint8Array> | Uint8Array;
    readonly mlDsa65SecretKey: Uint8Array;
    readonly extraEntropy?: Uint8Array | false;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<PqAuthorityAttestationV2Carrier> {
  const rootId = params.root_id;
  const suite = params.suite;
  const issuedAtSec = normalizePqU64(params.issued_at_sec, "issued_at_sec");
  const expiresAtSec = normalizePqU64(params.expires_at_sec, "expires_at_sec");
  const preimage = await buildGrantStatusAuthorityV2Preimage(
    {
      root_id: rootId,
      suite,
      issued_at_sec: issuedAtSec,
      expires_at_sec: expiresAtSec,
      status: params.status,
    },
    provider,
  );
  const signature = await pqSignHybrid(
    {
      suite,
      role: "host",
      message: preimage,
      signClassical: params.signEd25519,
      mlDsa65SecretKey: params.mlDsa65SecretKey,
      ...(params.extraEntropy !== undefined ? { extraEntropy: params.extraEntropy } : {}),
    },
    provider,
  );
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    root_id: rootId,
    suite,
    issued_at_sec: issuedAtSec.toString(10),
    expires_at_sec: expiresAtSec.toString(10),
    signature: encodeHybridSignatureCarrierV2(signature),
  };
}

export async function verifyGrantStatusAuthorityV2(
  params: {
    readonly status: GrantStatusAuthorityPayloadV2;
    readonly attestation: unknown;
    readonly rawAttestationJson?: string;
    readonly pinnedRoots: PqAuthorityRootPinSet;
    readonly nowSec: number;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<{ readonly ok: true; readonly rootId: string } | { readonly ok: false; readonly reason: string }> {
  try {
    const now = normalizePqU64(Math.floor(params.nowSec), "nowSec");
    const parsed =
      params.rawAttestationJson !== undefined
        ? parsePqAuthorityAttestationV2Json(params.rawAttestationJson)
        : parsePqAuthorityAttestationV2Object(params.attestation);
    if (parsed.issued_at_sec > now + 10n) {
      return { ok: false, reason: "pq_authority_future_dated" };
    }
    if (now >= parsed.expires_at_sec) {
      return { ok: false, reason: "pq_authority_expired" };
    }
    const pin = params.pinnedRoots.roots.find((r) => r.root_id === parsed.root_id);
    if (!pin) {
      return { ok: false, reason: "unknown_pq_authority_root" };
    }
    if (pin.suite !== parsed.suite) {
      return { ok: false, reason: "pq_authority_suite_mismatch" };
    }
    const edPk = pqDecodeBase64Url(pin.ed25519_pk, {
      exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
      fieldName: "ed25519_pk",
    });
    const dsaPk = pqDecodeBase64Url(pin.ml_dsa_65_pk, {
      exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
      fieldName: "ml_dsa_65_pk",
    });
    const preimage = await buildGrantStatusAuthorityV2Preimage(
      {
        root_id: parsed.root_id,
        suite: parsed.suite,
        issued_at_sec: parsed.issued_at_sec,
        expires_at_sec: parsed.expires_at_sec,
        status: params.status,
      },
      provider,
    );
    const ok = await pqVerifyHybrid(
      {
        role: "host",
        pinnedPublicKey: {
          suite: pin.suite,
          classicalPublicKey: edPk,
          mlDsa65PublicKey: dsaPk,
        },
        signature: parsed.signature,
        message: preimage,
      },
      provider,
    );
    if (!ok) {
      return { ok: false, reason: "invalid_pq_authority_signature" };
    }
    return { ok: true, rootId: pin.root_id };
  } catch (err) {
    if (err instanceof PqCryptoError) {
      return { ok: false, reason: err.code };
    }
    return { ok: false, reason: "authority_failed" };
  }
}
