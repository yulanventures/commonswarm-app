/**
 * Pure Web Standard PQ authority and hybrid enrollment helper for Supabase Edge Functions.
 *
 * Byte-for-byte compatible with `src/host/broker/pq-crypto.ts` while introducing ZERO
 * `npm:` or external dependencies so offline edge bundles (`allowRemoteModules: false`)
 * and `tests/shell-wire-contract.test.ts` remain hermetically clean.
 *
 * ML-DSA-65 signing/verification is supplied via an explicit `PqDsa65Backend` and
 * ALWAYS fails closed (`pq_authority_unavailable`) whenever a PQ operation is requested
 * without a configured ML-DSA-65 backend.
 */

export const PQ_PROTOCOL_VERSION_V2 = 2 as const;
export const PQ_PROTOCOL_FLOOR_LEGACY = 1 as const;
export const PQ_PROTOCOL_FLOOR_HYBRID_V2 = 2 as const;

export const PQ_ED25519_PUBLIC_KEY_BYTES = 32 as const;
export const PQ_P256_PUBLIC_KEY_BYTES = 65 as const;
export const PQ_ML_DSA_65_PUBLIC_KEY_BYTES = 1952 as const;
export const PQ_ML_DSA_65_SECRET_KEY_BYTES = 4032 as const;
export const PQ_ML_DSA_65_SIGNATURE_BYTES = 3309 as const;
export const PQ_XWING_PUBLIC_KEY_BYTES = 1216 as const;
export const PQ_ML_KEM_768_PUBLIC_KEY_BYTES = 1184 as const;
export const PQ_CLASSICAL_SIG_BYTES = 64 as const;

export const PQ_DEVICE_ATTESTATION_DOMAIN_V2 = "commonswarm-device-pq-v2" as const;
export const PQ_HYBRID_KEY_FINGERPRINT_DOMAIN_V2 = "commonswarm-hybrid-key-fp-v2" as const;
export const PQ_ENROLLMENT_POP_DOMAIN_V2 = "commonswarm-enrollment-pop-v2" as const;
export const PQ_AUTHORITY_ROOT_FINGERPRINT_DOMAIN_V2 = "commonswarm-pq-authority-root-v2" as const;
export const PQ_RELAY_TICKET_AUTHORITY_DOMAIN_V2 = "commonswarm-relay-ticket-pq-auth-v2" as const;
export const PQ_GRANT_STATUS_AUTHORITY_DOMAIN_V2 = "commonswarm-grant-status-pq-auth-v2" as const;

export const PQ_MAX_ENROLLMENT_POP_WINDOW_MS = 300_000 as const;
export const PQ_MAX_CLOCK_SKEW_FUTURE_MS = 10_000 as const;
export const PQ_MIN_CHALLENGE_NONCE_BYTES = 16 as const;
export const PQ_MAX_CHALLENGE_NONCE_BYTES = 64 as const;

export type PqAuthoritySigSuiteV2 = "ed25519+ml-dsa-65";
export type PqSigSuiteV2 = "ed25519+ml-dsa-65" | "ecdsa-p256+ml-dsa-65";
export type PqHybridKeyRoleV2 = "host" | "owner" | "delegated";

export interface PqDsa65Backend {
  readonly sign: (message: Uint8Array, secretKey: Uint8Array) => Promise<Uint8Array> | Uint8Array;
  readonly verify: (
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ) => Promise<boolean> | boolean;
  readonly getPublicKey?: (secretKey: Uint8Array) => Uint8Array;
}

export interface PqHybridSignatureCarrierV2 {
  readonly suite: PqSigSuiteV2;
  readonly classical_sig: string;
  readonly ml_dsa_sig: string;
}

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

export interface LoadedPqAuthoritySigningKey {
  readonly root_id: string;
  readonly suite: PqAuthoritySigSuiteV2;
  readonly ed25519SigningKey: CryptoKey;
  readonly ed25519PublicKeyBytes: Uint8Array<ArrayBuffer>;
  readonly mlDsa65SecretKeyBytes: Uint8Array<ArrayBuffer>;
  readonly mlDsa65PublicKeyBytes: Uint8Array<ArrayBuffer>;
  readonly publicPin: PqAuthorityRootPin;
}

export interface GrantStatusAuthorityPayloadV2 {
  readonly device_id: string;
  readonly device_generation: number | bigint;
  readonly grant_id: string;
  readonly control_key_epoch: number | bigint;
  readonly active: boolean;
  readonly reason?: string;
  readonly checked_at: string;
  readonly request_nonce?: string;
  readonly grant?: {
    readonly grant_id: string;
    readonly grant_epoch: number | bigint;
    readonly workspace_id: string;
    readonly grantor_user_id: string;
    readonly lead_principal_id: string;
    readonly device_id: string;
    readonly device_generation: number | bigint;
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

const U64_MAX = 0xffff_ffff_ffff_ffffn;
const STRICT_U64_DECIMAL_RE = /^(?:0|[1-9][0-9]{0,19})$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const AUTHORITY_ROOT_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const SHA384_HEX_RE = /^[0-9a-f]{96}$/;
const HEX_CHARS = "0123456789abcdef";

const LOW_ORDER_X25519_POINTS: readonly Uint8Array[] = [
  new Uint8Array(32),
  Uint8Array.from([1, ...new Array(31).fill(0)]),
  Uint8Array.from([
    0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae,
    0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
    0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd,
    0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
  ]),
  Uint8Array.from([
    0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24,
    0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
    0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86,
    0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
  ]),
  Uint8Array.from([
    0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
  ]),
  Uint8Array.from([
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
  ]),
  Uint8Array.from([
    0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
  ]),
];

const textEncoder = new TextEncoder();

function toArrayBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  out.set(bytes);
  return out;
}

export function isWellFormedUnicode(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) return false;
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return false;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function utf8BytesStrict(value: string): Uint8Array<ArrayBuffer> {
  if (!isWellFormedUnicode(value)) {
    throw new Error("unpaired UTF-16 surrogate");
  }
  return toArrayBufferBytes(textEncoder.encode(value));
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const b = bytes[i]!;
    out += HEX_CHARS[b >> 4]! + HEX_CHARS[b & 0x0f]!;
  }
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function encodeBase64UrlEdge(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

export function decodeBase64UrlEdge(
  value: unknown,
  exactBytes?: number,
): Uint8Array<ArrayBuffer> | null {
  if (typeof value !== "string" || value.length === 0 || !BASE64URL_RE.test(value)) {
    return null;
  }
  if (value.length % 4 === 1) return null;
  const padded = value.replaceAll("-", "+").replaceAll("_", "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const out = new Uint8Array(new ArrayBuffer(binary.length));
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    if (encodeBase64UrlEdge(out) !== value) return null;
    if (exactBytes !== undefined && out.byteLength !== exactBytes) return null;
    return out;
  } catch {
    return null;
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasExactKeys(record: Record<string, unknown>, allowed: readonly string[]): boolean {
  const keys = Object.keys(record);
  if (keys.length !== allowed.length) return false;
  for (const key of allowed) {
    if (!Object.prototype.hasOwnProperty.call(record, key)) return false;
  }
  return true;
}

function normalizeU64(value: number | bigint | string): bigint | null {
  if (typeof value === "bigint") {
    return value >= 0n && value <= U64_MAX ? value : null;
  }
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : null;
  }
  if (typeof value === "string" && STRICT_U64_DECIMAL_RE.test(value)) {
    const parsed = BigInt(value);
    return parsed >= 0n && parsed <= U64_MAX ? parsed : null;
  }
  return null;
}

function encodeLp(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(4 + bytes.byteLength));
  const view = new DataView(out.buffer);
  view.setUint32(0, bytes.byteLength, false);
  out.set(bytes, 4);
  return out;
}

function encodeU64Be(value: bigint): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(8));
  const view = new DataView(out.buffer);
  view.setBigUint64(0, value, false);
  return out;
}

type CanonicalField =
  | { readonly kind: "utf8"; readonly value: string }
  | { readonly kind: "bytes"; readonly value: Uint8Array }
  | { readonly kind: "u64"; readonly value: bigint }
  | { readonly kind: "empty" };

const EMPTY_BYTES = new Uint8Array(new ArrayBuffer(0));

function encodeFields(fields: readonly CanonicalField[]): Uint8Array<ArrayBuffer> {
  const parts: Uint8Array<ArrayBuffer>[] = [];
  let total = 0;
  for (const field of fields) {
    const encoded =
      field.kind === "utf8"
        ? encodeLp(utf8BytesStrict(field.value))
        : field.kind === "bytes"
          ? encodeLp(field.value)
          : field.kind === "u64"
            ? encodeLp(encodeU64Be(field.value))
            : encodeLp(EMPTY_BYTES);
    parts.push(encoded);
    total += encoded.byteLength;
  }
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

async function sha384Bytes(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const digest = await crypto.subtle.digest("SHA-384", bytes);
  return new Uint8Array(digest);
}

export function validateXWingPublicKeyEdge(publicKey: Uint8Array): boolean {
  if (publicKey.byteLength !== PQ_XWING_PUBLIC_KEY_BYTES) return false;
  const pkX = publicKey.subarray(PQ_ML_KEM_768_PUBLIC_KEY_BYTES, PQ_XWING_PUBLIC_KEY_BYTES);
  const masked = new Uint8Array(pkX);
  masked[31] = masked[31]! & 0x7f;
  for (const low of LOW_ORDER_X25519_POINTS) {
    if (constantTimeEqual(pkX, low) || constantTimeEqual(masked, low)) {
      return false;
    }
  }
  for (let i = 0; i < 1152; i += 3) {
    const b0 = publicKey[i]!;
    const b1 = publicKey[i + 1]!;
    const b2 = publicKey[i + 2]!;
    const c0 = b0 | ((b1 & 0x0f) << 8);
    const c1 = (b1 >> 4) | (b2 << 4);
    if (c0 >= 3329 || c1 >= 3329) return false;
  }
  return true;
}

export async function computeHybridKeyFingerprintEdge(params: {
  readonly role: PqHybridKeyRoleV2;
  readonly suite: PqSigSuiteV2;
  readonly classicalPublicKey: Uint8Array;
  readonly mlDsa65PublicKey: Uint8Array;
}): Promise<{ readonly fingerprintSha384: string; readonly sasFingerprint: string }> {
  const preimage = encodeFields([
    { kind: "utf8", value: PQ_HYBRID_KEY_FINGERPRINT_DOMAIN_V2 },
    { kind: "utf8", value: params.role },
    { kind: "utf8", value: params.suite },
    { kind: "bytes", value: toArrayBufferBytes(params.classicalPublicKey) },
    { kind: "bytes", value: toArrayBufferBytes(params.mlDsa65PublicKey) },
  ]);
  const digest = await sha384Bytes(preimage);
  const pairs: string[] = [];
  for (let i = 0; i < 8; i += 1) {
    pairs.push(bytesToHex(digest.subarray(i * 2, i * 2 + 2)));
  }
  return {
    fingerprintSha384: bytesToHex(digest),
    sasFingerprint: pairs.join(":"),
  };
}

export async function computeAuthorityRootFingerprintEdge(params: {
  readonly root_id: string;
  readonly suite: PqAuthoritySigSuiteV2;
  readonly ed25519PublicKey: Uint8Array;
  readonly mlDsa65PublicKey: Uint8Array;
}): Promise<string> {
  const preimage = encodeFields([
    { kind: "utf8", value: PQ_AUTHORITY_ROOT_FINGERPRINT_DOMAIN_V2 },
    { kind: "utf8", value: params.root_id },
    { kind: "utf8", value: params.suite },
    { kind: "bytes", value: toArrayBufferBytes(params.ed25519PublicKey) },
    { kind: "bytes", value: toArrayBufferBytes(params.mlDsa65PublicKey) },
  ]);
  return bytesToHex(await sha384Bytes(preimage));
}

function buildEd25519Pkcs8FromSeed(seed32: Uint8Array): Uint8Array<ArrayBuffer> {
  // RFC 8410 OneAsymmetricKey PKCS#8 DER prefix for Ed25519 32-byte seed.
  const prefix = new Uint8Array([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
  ]);
  const out = new Uint8Array(new ArrayBuffer(prefix.byteLength + 32));
  out.set(prefix, 0);
  out.set(seed32, prefix.byteLength);
  return out;
}

export async function loadPqAuthoritySigningKey(params: {
  readonly signingKeyJson: string | undefined;
  readonly verifyRootsJson?: string | undefined;
  readonly pqDsaBackend?: PqDsa65Backend;
}): Promise<
  | { readonly ok: true; readonly configured: false }
  | {
    readonly ok: true;
    readonly configured: true;
    readonly signing: LoadedPqAuthoritySigningKey;
    readonly verifyRoots: readonly PqAuthorityRootPin[];
  }
  | { readonly ok: false; readonly reason: string }
> {
  const rawSigning = (params.signingKeyJson ?? "").trim();
  if (rawSigning.length === 0) {
    return { ok: true, configured: false };
  }
  if (!params.pqDsaBackend) {
    return { ok: false, reason: "pq_authority_backend_unavailable" };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawSigning);
  } catch {
    return { ok: false, reason: "malformed_pq_authority_signing_key_json" };
  }
  if (
    !isPlainRecord(parsed) ||
    !hasExactKeys(parsed, [
      "v",
      "root_id",
      "suite",
      "ed25519_pk",
      "ed25519_seed",
      "ml_dsa_65_pk",
      "ml_dsa_65_sk",
    ])
  ) {
    return { ok: false, reason: "invalid_pq_authority_signing_key_shape" };
  }
  if (
    parsed.v !== PQ_PROTOCOL_VERSION_V2 ||
    typeof parsed.root_id !== "string" ||
    !AUTHORITY_ROOT_ID_RE.test(parsed.root_id) ||
    parsed.suite !== "ed25519+ml-dsa-65"
  ) {
    return { ok: false, reason: "invalid_pq_authority_signing_key_header" };
  }

  const edPk = decodeBase64UrlEdge(parsed.ed25519_pk, PQ_ED25519_PUBLIC_KEY_BYTES);
  const edSeed = decodeBase64UrlEdge(parsed.ed25519_seed, 32);
  const dsaPk = decodeBase64UrlEdge(parsed.ml_dsa_65_pk, PQ_ML_DSA_65_PUBLIC_KEY_BYTES);
  const dsaSk = decodeBase64UrlEdge(parsed.ml_dsa_65_sk, PQ_ML_DSA_65_SECRET_KEY_BYTES);
  if (!edPk || !edSeed || !dsaPk || !dsaSk) {
    return { ok: false, reason: "invalid_pq_authority_signing_key_bytes" };
  }

  let edSigningKey: CryptoKey;
  try {
    edSigningKey = await crypto.subtle.importKey(
      "pkcs8",
      buildEd25519Pkcs8FromSeed(edSeed),
      "Ed25519",
      false,
      ["sign"],
    );
    const edVerifyKey = await crypto.subtle.importKey("raw", edPk, "Ed25519", false, ["verify"]);
    const probe = utf8BytesStrict("commonswarm-pq-authority-self-check");
    const edSig = new Uint8Array(await crypto.subtle.sign("Ed25519", edSigningKey, probe));
    const edOk = await crypto.subtle.verify("Ed25519", edVerifyKey, edSig, probe);
    if (!edOk) return { ok: false, reason: "mismatched_pq_authority_ed25519_keypair" };

    const dsaSig = await params.pqDsaBackend.sign(probe, dsaSk);
    if (!(dsaSig instanceof Uint8Array) || dsaSig.byteLength !== PQ_ML_DSA_65_SIGNATURE_BYTES) {
      return { ok: false, reason: "invalid_pq_authority_ml_dsa_sig_size" };
    }
    const dsaOk = await params.pqDsaBackend.verify(dsaSig, probe, dsaPk);
    if (!dsaOk) return { ok: false, reason: "mismatched_pq_authority_ml_dsa_keypair" };
  } catch {
    return { ok: false, reason: "invalid_pq_authority_signing_key_crypto" };
  }

  const fp = await computeAuthorityRootFingerprintEdge({
    root_id: parsed.root_id,
    suite: "ed25519+ml-dsa-65",
    ed25519PublicKey: edPk,
    mlDsa65PublicKey: dsaPk,
  });
  const publicPin: PqAuthorityRootPin = {
    v: PQ_PROTOCOL_VERSION_V2,
    root_id: parsed.root_id,
    suite: "ed25519+ml-dsa-65",
    ed25519_pk: encodeBase64UrlEdge(edPk),
    ml_dsa_65_pk: encodeBase64UrlEdge(dsaPk),
    fingerprint_sha384: fp,
  };

  const rootsById = new Map<string, PqAuthorityRootPin>([[publicPin.root_id, publicPin]]);
  const rawVerify = (params.verifyRootsJson ?? "").trim();
  if (rawVerify.length > 0) {
    let parsedVerify: unknown;
    try {
      parsedVerify = JSON.parse(rawVerify);
    } catch {
      return { ok: false, reason: "malformed_pq_authority_verify_roots_json" };
    }
    const validatedSet = await validatePqAuthorityRootPinSetEdge(parsedVerify);
    if (!validatedSet.ok) {
      return { ok: false, reason: validatedSet.reason };
    }
    for (const entry of validatedSet.pinSet.roots) {
      const existing = rootsById.get(entry.root_id);
      if (existing) {
        if (existing.fingerprint_sha384 !== entry.fingerprint_sha384) {
          return { ok: false, reason: "conflicting_pq_authority_root_id" };
        }
        continue;
      }
      rootsById.set(entry.root_id, entry);
    }
  }

  return {
    ok: true,
    configured: true,
    signing: {
      root_id: parsed.root_id,
      suite: "ed25519+ml-dsa-65",
      ed25519SigningKey: edSigningKey,
      ed25519PublicKeyBytes: edPk,
      mlDsa65SecretKeyBytes: dsaSk,
      mlDsa65PublicKeyBytes: dsaPk,
      publicPin,
    },
    verifyRoots: [...rootsById.values()],
  };
}

export async function validatePqAuthorityRootPinSetEdge(
  candidate: unknown,
): Promise<{ readonly ok: true; readonly pinSet: PqAuthorityRootPinSet } | { readonly ok: false; readonly reason: string }> {
  if (
    !isPlainRecord(candidate) ||
    !hasExactKeys(candidate, ["v", "roots"]) ||
    candidate.v !== PQ_PROTOCOL_VERSION_V2 ||
    !Array.isArray(candidate.roots) ||
    candidate.roots.length < 1 ||
    candidate.roots.length > 16
  ) {
    return { ok: false, reason: "invalid_pq_authority_pin_set" };
  }
  const seen = new Set<string>();
  const roots: PqAuthorityRootPin[] = [];
  for (const raw of candidate.roots) {
    if (
      !isPlainRecord(raw) ||
      !hasExactKeys(raw, ["v", "root_id", "suite", "ed25519_pk", "ml_dsa_65_pk", "fingerprint_sha384"]) ||
      raw.v !== PQ_PROTOCOL_VERSION_V2 ||
      typeof raw.root_id !== "string" ||
      !AUTHORITY_ROOT_ID_RE.test(raw.root_id) ||
      raw.suite !== "ed25519+ml-dsa-65" ||
      typeof raw.fingerprint_sha384 !== "string" ||
      !SHA384_HEX_RE.test(raw.fingerprint_sha384)
    ) {
      return { ok: false, reason: "invalid_pq_authority_root_pin" };
    }
    if (seen.has(raw.root_id)) {
      return { ok: false, reason: "duplicate_pq_authority_root_id" };
    }
    const edPk = decodeBase64UrlEdge(raw.ed25519_pk, PQ_ED25519_PUBLIC_KEY_BYTES);
    const dsaPk = decodeBase64UrlEdge(raw.ml_dsa_65_pk, PQ_ML_DSA_65_PUBLIC_KEY_BYTES);
    if (!edPk || !dsaPk) {
      return { ok: false, reason: "invalid_pq_authority_root_key" };
    }
    const derived = await computeAuthorityRootFingerprintEdge({
      root_id: raw.root_id,
      suite: "ed25519+ml-dsa-65",
      ed25519PublicKey: edPk,
      mlDsa65PublicKey: dsaPk,
    });
    if (!constantTimeEqual(utf8BytesStrict(derived), utf8BytesStrict(raw.fingerprint_sha384))) {
      return { ok: false, reason: "pq_authority_root_fingerprint_mismatch" };
    }
    seen.add(raw.root_id);
    roots.push({
      v: PQ_PROTOCOL_VERSION_V2,
      root_id: raw.root_id,
      suite: "ed25519+ml-dsa-65",
      ed25519_pk: encodeBase64UrlEdge(edPk),
      ml_dsa_65_pk: encodeBase64UrlEdge(dsaPk),
      fingerprint_sha384: derived,
    });
  }
  return { ok: true, pinSet: { v: PQ_PROTOCOL_VERSION_V2, roots } };
}

function parseAuthorityAttestationEdge(candidate: unknown): {
  readonly root_id: string;
  readonly suite: PqAuthoritySigSuiteV2;
  readonly issued_at_sec: bigint;
  readonly expires_at_sec: bigint;
  readonly classicalSig: Uint8Array<ArrayBuffer>;
  readonly mlDsaSig: Uint8Array<ArrayBuffer>;
} | null {
  if (
    !isPlainRecord(candidate) ||
    !hasExactKeys(candidate, ["v", "root_id", "suite", "issued_at_sec", "expires_at_sec", "signature"]) ||
    candidate.v !== PQ_PROTOCOL_VERSION_V2 ||
    typeof candidate.root_id !== "string" ||
    !AUTHORITY_ROOT_ID_RE.test(candidate.root_id) ||
    candidate.suite !== "ed25519+ml-dsa-65"
  ) {
    return null;
  }
  if (typeof candidate.issued_at_sec !== "string" || typeof candidate.expires_at_sec !== "string") {
    return null;
  }
  const issuedAtSec = normalizeU64(candidate.issued_at_sec);
  const expiresAtSec = normalizeU64(candidate.expires_at_sec);
  if (issuedAtSec === null || expiresAtSec === null || expiresAtSec <= issuedAtSec) {
    return null;
  }
  const sigObj = candidate.signature;
  if (
    !isPlainRecord(sigObj) ||
    !hasExactKeys(sigObj, ["suite", "classical_sig", "ml_dsa_sig"]) ||
    sigObj.suite !== "ed25519+ml-dsa-65"
  ) {
    return null;
  }
  const classicalSig = decodeBase64UrlEdge(sigObj.classical_sig, PQ_CLASSICAL_SIG_BYTES);
  const mlDsaSig = decodeBase64UrlEdge(sigObj.ml_dsa_sig, PQ_ML_DSA_65_SIGNATURE_BYTES);
  if (!classicalSig || !mlDsaSig) return null;
  return {
    root_id: candidate.root_id,
    suite: "ed25519+ml-dsa-65",
    issued_at_sec: issuedAtSec,
    expires_at_sec: expiresAtSec,
    classicalSig,
    mlDsaSig,
  };
}

export function buildRelayTicketAuthorityV2PreimageEdge(params: {
  readonly root_id: string;
  readonly suite: PqAuthoritySigSuiteV2;
  readonly ticket_jwt: string;
  readonly issued_at_sec: bigint;
  readonly expires_at_sec: bigint;
}): Uint8Array<ArrayBuffer> {
  return encodeFields([
    { kind: "utf8", value: PQ_RELAY_TICKET_AUTHORITY_DOMAIN_V2 },
    { kind: "utf8", value: params.root_id },
    { kind: "utf8", value: params.suite },
    { kind: "utf8", value: params.ticket_jwt },
    { kind: "u64", value: params.issued_at_sec },
    { kind: "u64", value: params.expires_at_sec },
  ]);
}

export async function signRelayTicketAuthorityV2Edge(params: {
  readonly signing: LoadedPqAuthoritySigningKey;
  readonly ticket_jwt: string;
  readonly issued_at_sec: number;
  readonly expires_at_sec: number;
  readonly pqDsaBackend: PqDsa65Backend;
}): Promise<PqAuthorityAttestationV2Carrier> {
  const issuedAtSec = normalizeU64(params.issued_at_sec);
  const expiresAtSec = normalizeU64(params.expires_at_sec);
  if (issuedAtSec === null || expiresAtSec === null || expiresAtSec <= issuedAtSec) {
    throw new Error("invalid ticket authority timestamps");
  }
  const preimage = buildRelayTicketAuthorityV2PreimageEdge({
    root_id: params.signing.root_id,
    suite: params.signing.suite,
    ticket_jwt: params.ticket_jwt,
    issued_at_sec: issuedAtSec,
    expires_at_sec: expiresAtSec,
  });
  const classicalSig = new Uint8Array(
    await crypto.subtle.sign("Ed25519", params.signing.ed25519SigningKey, preimage),
  );
  const mlDsaSig = toArrayBufferBytes(
    await params.pqDsaBackend.sign(preimage, params.signing.mlDsa65SecretKeyBytes),
  );
  if (classicalSig.byteLength !== PQ_CLASSICAL_SIG_BYTES || mlDsaSig.byteLength !== PQ_ML_DSA_65_SIGNATURE_BYTES) {
    throw new Error("unexpected PQ authority signature size");
  }
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    root_id: params.signing.root_id,
    suite: params.signing.suite,
    issued_at_sec: issuedAtSec.toString(10),
    expires_at_sec: expiresAtSec.toString(10),
    signature: {
      suite: params.signing.suite,
      classical_sig: encodeBase64UrlEdge(classicalSig),
      ml_dsa_sig: encodeBase64UrlEdge(mlDsaSig),
    },
  };
}

export async function verifyRelayTicketAuthorityV2Edge(params: {
  readonly ticket_jwt: string;
  readonly expected_iat_sec: number;
  readonly expected_exp_sec: number;
  readonly attestation: unknown;
  readonly pinnedRoots: PqAuthorityRootPinSet;
  readonly pqDsaBackend?: PqDsa65Backend;
  readonly nowSec?: number;
}): Promise<{ readonly ok: true; readonly rootId: string } | { readonly ok: false; readonly reason: string }> {
  if (!params.pqDsaBackend) {
    return { ok: false, reason: "pq_authority_unavailable" };
  }
  const parsed = parseAuthorityAttestationEdge(params.attestation);
  if (!parsed) {
    return { ok: false, reason: "invalid_pq_authority_attestation" };
  }
  const expectedIat = normalizeU64(params.expected_iat_sec);
  const expectedExp = normalizeU64(params.expected_exp_sec);
  if (expectedIat === null || expectedExp === null) {
    return { ok: false, reason: "invalid_pq_authority_timestamps" };
  }
  if (parsed.issued_at_sec !== expectedIat || parsed.expires_at_sec !== expectedExp) {
    return { ok: false, reason: "pq_authority_time_mismatch" };
  }
  if (params.nowSec !== undefined) {
    const now = normalizeU64(Math.floor(params.nowSec));
    if (now === null || now >= parsed.expires_at_sec) {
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
  const edPk = decodeBase64UrlEdge(pin.ed25519_pk, PQ_ED25519_PUBLIC_KEY_BYTES);
  const dsaPk = decodeBase64UrlEdge(pin.ml_dsa_65_pk, PQ_ML_DSA_65_PUBLIC_KEY_BYTES);
  if (!edPk || !dsaPk) {
    return { ok: false, reason: "invalid_pq_authority_root_key" };
  }
  let preimage: Uint8Array<ArrayBuffer>;
  try {
    preimage = buildRelayTicketAuthorityV2PreimageEdge({
      root_id: parsed.root_id,
      suite: parsed.suite,
      ticket_jwt: params.ticket_jwt,
      issued_at_sec: parsed.issued_at_sec,
      expires_at_sec: parsed.expires_at_sec,
    });
  } catch {
    return { ok: false, reason: "invalid_pq_authority_preimage" };
  }
  try {
    const edKey = await crypto.subtle.importKey("raw", edPk, "Ed25519", false, ["verify"]);
    const edOk = await crypto.subtle.verify("Ed25519", edKey, parsed.classicalSig, preimage);
    const pqOk = await params.pqDsaBackend.verify(parsed.mlDsaSig, preimage, dsaPk);
    if (!edOk || !pqOk) {
      return { ok: false, reason: "invalid_pq_authority_signature" };
    }
    return { ok: true, rootId: pin.root_id };
  } catch {
    return { ok: false, reason: "pq_authority_verification_error" };
  }
}

export async function buildGrantStatusAuthorityV2PreimageEdge(params: {
  readonly root_id: string;
  readonly suite: PqAuthoritySigSuiteV2;
  readonly issued_at_sec: bigint;
  readonly expires_at_sec: bigint;
  readonly status: GrantStatusAuthorityPayloadV2;
}): Promise<Uint8Array<ArrayBuffer>> {
  const st = params.status;
  const deviceGen = normalizeU64(st.device_generation);
  const controlEpoch = normalizeU64(st.control_key_epoch);
  if (deviceGen === null || controlEpoch === null) {
    throw new Error("invalid grant status u64 field");
  }
  const requestNonce = st.request_nonce ?? "";
  let bodyBytes: Uint8Array<ArrayBuffer>;
  if (!st.active) {
    bodyBytes = encodeFields([
      { kind: "utf8", value: "inactive" },
      { kind: "utf8", value: st.reason && st.reason.length > 0 ? st.reason : "inactive" },
    ]);
  } else {
    if (!st.grant) throw new Error("missing active grant snapshot");
    const g = st.grant;
    const grantEpoch = normalizeU64(g.grant_epoch);
    const grantDevGen = normalizeU64(g.device_generation);
    if (grantEpoch === null || grantDevGen === null) {
      throw new Error("invalid grant u64 field");
    }
    const hybridFp = g.delegated_key_hybrid_fingerprint_sha384 ?? "";
    bodyBytes = encodeFields([
      { kind: "utf8", value: "active" },
      { kind: "utf8", value: g.grant_id.toLowerCase() },
      { kind: "u64", value: grantEpoch },
      { kind: "utf8", value: g.workspace_id.toLowerCase() },
      { kind: "utf8", value: g.grantor_user_id.toLowerCase() },
      { kind: "utf8", value: g.lead_principal_id.toLowerCase() },
      { kind: "utf8", value: g.device_id.toLowerCase() },
      { kind: "u64", value: grantDevGen },
      { kind: "utf8", value: g.delegated_key_id.toLowerCase() },
      { kind: "utf8", value: g.delegated_key_fingerprint_sha256.toLowerCase() },
      hybridFp.length > 0 ? { kind: "utf8", value: hybridFp.toLowerCase() } : { kind: "empty" },
      { kind: "utf8", value: [...g.capabilities].sort().join(",") },
      { kind: "utf8", value: [...g.allowed_providers].sort().join(",") },
      { kind: "utf8", value: g.max_runtime_mode },
      { kind: "utf8", value: [...g.allowed_workspace_roots].sort().join("\n") },
      { kind: "utf8", value: g.grant_expires_at },
    ]);
  }
  const statusDigest = await sha384Bytes(bodyBytes);
  return encodeFields([
    { kind: "utf8", value: PQ_GRANT_STATUS_AUTHORITY_DOMAIN_V2 },
    { kind: "utf8", value: params.root_id },
    { kind: "utf8", value: params.suite },
    { kind: "utf8", value: st.device_id.toLowerCase() },
    { kind: "u64", value: deviceGen },
    { kind: "utf8", value: st.grant_id.toLowerCase() },
    { kind: "u64", value: controlEpoch },
    { kind: "utf8", value: st.active ? "1" : "0" },
    { kind: "utf8", value: st.checked_at },
    requestNonce.length > 0 ? { kind: "utf8", value: requestNonce } : { kind: "empty" },
    { kind: "u64", value: params.issued_at_sec },
    { kind: "u64", value: params.expires_at_sec },
    { kind: "bytes", value: statusDigest },
  ]);
}

export async function signGrantStatusAuthorityV2Edge(params: {
  readonly signing: LoadedPqAuthoritySigningKey;
  readonly issued_at_sec: number;
  readonly expires_at_sec: number;
  readonly status: GrantStatusAuthorityPayloadV2;
  readonly pqDsaBackend: PqDsa65Backend;
}): Promise<PqAuthorityAttestationV2Carrier> {
  const issuedAtSec = normalizeU64(params.issued_at_sec);
  const expiresAtSec = normalizeU64(params.expires_at_sec);
  if (issuedAtSec === null || expiresAtSec === null || expiresAtSec <= issuedAtSec) {
    throw new Error("invalid grant status authority timestamps");
  }
  const preimage = await buildGrantStatusAuthorityV2PreimageEdge({
    root_id: params.signing.root_id,
    suite: params.signing.suite,
    issued_at_sec: issuedAtSec,
    expires_at_sec: expiresAtSec,
    status: params.status,
  });
  const classicalSig = new Uint8Array(
    await crypto.subtle.sign("Ed25519", params.signing.ed25519SigningKey, preimage),
  );
  const mlDsaSig = toArrayBufferBytes(
    await params.pqDsaBackend.sign(preimage, params.signing.mlDsa65SecretKeyBytes),
  );
  if (classicalSig.byteLength !== PQ_CLASSICAL_SIG_BYTES || mlDsaSig.byteLength !== PQ_ML_DSA_65_SIGNATURE_BYTES) {
    throw new Error("unexpected PQ authority signature size");
  }
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    root_id: params.signing.root_id,
    suite: params.signing.suite,
    issued_at_sec: issuedAtSec.toString(10),
    expires_at_sec: expiresAtSec.toString(10),
    signature: {
      suite: params.signing.suite,
      classical_sig: encodeBase64UrlEdge(classicalSig),
      ml_dsa_sig: encodeBase64UrlEdge(mlDsaSig),
    },
  };
}

export async function verifyGrantStatusAuthorityV2Edge(params: {
  readonly status: GrantStatusAuthorityPayloadV2;
  readonly expected_iat_sec: number;
  readonly expected_exp_sec: number;
  readonly attestation: unknown;
  readonly pinnedRoots: PqAuthorityRootPinSet;
  readonly pqDsaBackend?: PqDsa65Backend;
  readonly nowSec?: number;
}): Promise<{ readonly ok: true; readonly rootId: string } | { readonly ok: false; readonly reason: string }> {
  if (!params.pqDsaBackend) {
    return { ok: false, reason: "pq_authority_unavailable" };
  }
  const parsed = parseAuthorityAttestationEdge(params.attestation);
  if (!parsed) {
    return { ok: false, reason: "invalid_pq_authority_attestation" };
  }
  const expectedIat = normalizeU64(params.expected_iat_sec);
  const expectedExp = normalizeU64(params.expected_exp_sec);
  if (expectedIat === null || expectedExp === null) {
    return { ok: false, reason: "invalid_pq_authority_timestamps" };
  }
  if (parsed.issued_at_sec !== expectedIat || parsed.expires_at_sec !== expectedExp) {
    return { ok: false, reason: "pq_authority_time_mismatch" };
  }
  if (params.nowSec !== undefined) {
    const now = normalizeU64(Math.floor(params.nowSec));
    if (now === null || now >= parsed.expires_at_sec) {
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
  const edPk = decodeBase64UrlEdge(pin.ed25519_pk, PQ_ED25519_PUBLIC_KEY_BYTES);
  const dsaPk = decodeBase64UrlEdge(pin.ml_dsa_65_pk, PQ_ML_DSA_65_PUBLIC_KEY_BYTES);
  if (!edPk || !dsaPk) {
    return { ok: false, reason: "invalid_pq_authority_root_key" };
  }
  let preimage: Uint8Array<ArrayBuffer>;
  try {
    preimage = await buildGrantStatusAuthorityV2PreimageEdge({
      root_id: parsed.root_id,
      suite: parsed.suite,
      issued_at_sec: parsed.issued_at_sec,
      expires_at_sec: parsed.expires_at_sec,
      status: params.status,
    });
  } catch {
    return { ok: false, reason: "invalid_pq_authority_preimage" };
  }
  try {
    const edKey = await crypto.subtle.importKey("raw", edPk, "Ed25519", false, ["verify"]);
    const edOk = await crypto.subtle.verify("Ed25519", edKey, parsed.classicalSig, preimage);
    const pqOk = await params.pqDsaBackend.verify(parsed.mlDsaSig, preimage, dsaPk);
    if (!edOk || !pqOk) {
      return { ok: false, reason: "invalid_pq_authority_signature" };
    }
    return { ok: true, rootId: pin.root_id };
  } catch {
    return { ok: false, reason: "pq_authority_verification_error" };
  }
}

/**
 * Verify a v2 host device attestation (`commonswarm-device-pq-v2`) server-side.
 * Enforces host role (`ed25519+ml-dsa-65`), exact key binding against classical Ed25519 key,
 * X-Wing public key modulus + low-order point check, and BOTH Ed25519 + ML-DSA-65 signatures.
 * Fails closed (`pq_authority_unavailable`) if `pqDsaBackend` is omitted.
 */
export async function verifyDeviceAttestationV2Edge(params: {
  readonly rawAttestation: unknown;
  readonly expectedOwnerUserId: string;
  readonly expectedDeviceId: string;
  readonly expectedDeviceGeneration: number;
  readonly expectedIdentityEd25519: string;
  readonly nowMs?: number;
  readonly pqDsaBackend?: PqDsa65Backend;
}): Promise<
  | {
    readonly ok: true;
    readonly suite: "ed25519+ml-dsa-65";
    readonly identityMlDsa65Pk: string;
    readonly kemXWingPk: string;
    readonly hybridFingerprintSha384: string;
    readonly hybridSasFingerprint: string;
  }
  | { readonly ok: false; readonly reason: string }
> {
  if (!params.pqDsaBackend) {
    return { ok: false, reason: "pq_authority_unavailable" };
  }
  if (
    !isPlainRecord(params.rawAttestation) ||
    !hasExactKeys(params.rawAttestation, [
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
    ])
  ) {
    return { ok: false, reason: "invalid_pq_device_attestation_shape" };
  }
  const obj = params.rawAttestation;
  if (obj.v !== PQ_PROTOCOL_VERSION_V2) {
    return { ok: false, reason: "invalid_pq_device_attestation_version" };
  }
  if (obj.suite !== "ed25519+ml-dsa-65") {
    return { ok: false, reason: "invalid_host_pq_suite" };
  }
  if (
    typeof obj.owner_user_id !== "string" ||
    obj.owner_user_id.toLowerCase() !== params.expectedOwnerUserId.toLowerCase() ||
    typeof obj.device_id !== "string" ||
    obj.device_id.toLowerCase() !== params.expectedDeviceId.toLowerCase() ||
    typeof obj.identity_key_id !== "string" ||
    obj.identity_key_id.length === 0 ||
    typeof obj.kem_key_id !== "string" ||
    obj.kem_key_id.length === 0 ||
    typeof obj.identity_classical_pk !== "string" ||
    obj.identity_classical_pk !== params.expectedIdentityEd25519
  ) {
    return { ok: false, reason: "pq_device_attestation_binding_mismatch" };
  }
  const deviceGen = typeof obj.device_generation === "string" ? normalizeU64(obj.device_generation) : null;
  const controlEpoch = typeof obj.control_key_epoch === "string" ? normalizeU64(obj.control_key_epoch) : null;
  const issuedAtMs = typeof obj.issued_at_ms === "string" ? normalizeU64(obj.issued_at_ms) : null;
  const expiresAtMs = typeof obj.expires_at_ms === "string" ? normalizeU64(obj.expires_at_ms) : null;
  if (
    deviceGen === null ||
    deviceGen !== BigInt(params.expectedDeviceGeneration) ||
    controlEpoch === null ||
    issuedAtMs === null ||
    expiresAtMs === null ||
    expiresAtMs <= issuedAtMs
  ) {
    return { ok: false, reason: "invalid_pq_device_attestation_fields" };
  }
  if (params.nowMs !== undefined) {
    const now = BigInt(Math.floor(params.nowMs));
    if (issuedAtMs > now + BigInt(PQ_MAX_CLOCK_SKEW_FUTURE_MS)) {
      return { ok: false, reason: "pq_device_attestation_future_dated" };
    }
    if (now >= expiresAtMs) {
      return { ok: false, reason: "pq_device_attestation_expired" };
    }
  }

  const classicalPk = decodeBase64UrlEdge(obj.identity_classical_pk, PQ_ED25519_PUBLIC_KEY_BYTES);
  const mlDsaPk = decodeBase64UrlEdge(obj.identity_ml_dsa_pk, PQ_ML_DSA_65_PUBLIC_KEY_BYTES);
  const xwingPk = decodeBase64UrlEdge(obj.xwing_pk, PQ_XWING_PUBLIC_KEY_BYTES);
  if (!classicalPk || !mlDsaPk || !xwingPk || !validateXWingPublicKeyEdge(xwingPk)) {
    return { ok: false, reason: "invalid_pq_device_public_keys" };
  }

  const sigObj = obj.signature;
  if (
    !isPlainRecord(sigObj) ||
    !hasExactKeys(sigObj, ["suite", "classical_sig", "ml_dsa_sig"]) ||
    sigObj.suite !== "ed25519+ml-dsa-65"
  ) {
    return { ok: false, reason: "invalid_pq_device_signature_shape" };
  }
  const classicalSig = decodeBase64UrlEdge(sigObj.classical_sig, PQ_CLASSICAL_SIG_BYTES);
  const mlDsaSig = decodeBase64UrlEdge(sigObj.ml_dsa_sig, PQ_ML_DSA_65_SIGNATURE_BYTES);
  if (!classicalSig || !mlDsaSig) {
    return { ok: false, reason: "invalid_pq_device_signature_bytes" };
  }

  let preimage: Uint8Array<ArrayBuffer>;
  try {
    preimage = encodeFields([
      { kind: "utf8", value: PQ_DEVICE_ATTESTATION_DOMAIN_V2 },
      { kind: "utf8", value: "ed25519+ml-dsa-65" },
      { kind: "utf8", value: obj.owner_user_id },
      { kind: "utf8", value: obj.device_id },
      { kind: "u64", value: deviceGen },
      { kind: "u64", value: controlEpoch },
      { kind: "utf8", value: obj.identity_key_id },
      { kind: "bytes", value: classicalPk },
      { kind: "bytes", value: mlDsaPk },
      { kind: "utf8", value: obj.kem_key_id },
      { kind: "bytes", value: xwingPk },
      { kind: "u64", value: issuedAtMs },
      { kind: "u64", value: expiresAtMs },
    ]);
  } catch {
    return { ok: false, reason: "invalid_pq_device_attestation_encoding" };
  }

  try {
    const edKey = await crypto.subtle.importKey("raw", classicalPk, "Ed25519", false, ["verify"]);
    const edOk = await crypto.subtle.verify("Ed25519", edKey, classicalSig, preimage);
    const pqOk = await params.pqDsaBackend.verify(mlDsaSig, preimage, mlDsaPk);
    if (!edOk || !pqOk) {
      return { ok: false, reason: "invalid_pq_device_attestation_signature" };
    }
  } catch {
    return { ok: false, reason: "invalid_pq_device_attestation_signature" };
  }

  const { fingerprintSha384, sasFingerprint } = await computeHybridKeyFingerprintEdge({
    role: "host",
    suite: "ed25519+ml-dsa-65",
    classicalPublicKey: classicalPk,
    mlDsa65PublicKey: mlDsaPk,
  });
  return {
    ok: true,
    suite: "ed25519+ml-dsa-65",
    identityMlDsa65Pk: encodeBase64UrlEdge(mlDsaPk),
    kemXWingPk: encodeBase64UrlEdge(xwingPk),
    hybridFingerprintSha384: fingerprintSha384,
    hybridSasFingerprint: sasFingerprint,
  };
}

/**
 * Verify a v2 hardware owner control key Enrollment PoP (`commonswarm-enrollment-pop-v2`) server-side.
 * Enforces `role = "owner"`, `suite = "ecdsa-p256+ml-dsa-65"`, exact binding to `ownerUserId`, `keyId`,
 * `publicKeyP256`, and BOTH ECDSA P-256 + ML-DSA-65 signatures.
 */
export async function verifyOwnerControlKeyPopV2Edge(params: {
  readonly rawPop: unknown;
  readonly expectedOwnerUserId: string;
  readonly expectedKeyId: string;
  readonly expectedPublicKeyP256: string;
  readonly expectedMlDsa65PublicKey: string;
  /**
   * When given, the signed `target_id` must equal this value exactly (no case folding, no
   * trimming). Omitted, any non-empty target is accepted, which is the manual pairing behaviour.
   */
  readonly expectedTargetId?: string;
  readonly nowMs?: number;
  readonly pqDsaBackend?: PqDsa65Backend;
}): Promise<
  | {
    readonly ok: true;
    readonly hybridFingerprintSha384: string;
    readonly hybridSasFingerprint: string;
  }
  | { readonly ok: false; readonly reason: string }
> {
  if (!params.pqDsaBackend) {
    return { ok: false, reason: "pq_authority_unavailable" };
  }
  if (
    !isPlainRecord(params.rawPop) ||
    !hasExactKeys(params.rawPop, [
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
    ])
  ) {
    return { ok: false, reason: "invalid_pq_enrollment_pop_shape" };
  }
  const obj = params.rawPop;
  if (obj.v !== PQ_PROTOCOL_VERSION_V2) {
    return { ok: false, reason: "invalid_pq_enrollment_pop_version" };
  }
  if (obj.role !== "owner" || obj.suite !== "ecdsa-p256+ml-dsa-65") {
    return { ok: false, reason: "invalid_owner_pq_suite" };
  }
  if (
    typeof obj.owner_user_id !== "string" ||
    obj.owner_user_id.toLowerCase() !== params.expectedOwnerUserId.toLowerCase() ||
    typeof obj.target_id !== "string" ||
    obj.target_id.length === 0 ||
    typeof obj.key_id !== "string" ||
    obj.key_id.toLowerCase() !== params.expectedKeyId.toLowerCase() ||
    obj.classical_pk !== params.expectedPublicKeyP256 ||
    obj.ml_dsa_pk !== params.expectedMlDsa65PublicKey
  ) {
    return { ok: false, reason: "pq_enrollment_pop_binding_mismatch" };
  }
  if (params.expectedTargetId !== undefined) {
    if (params.expectedTargetId.length === 0 || obj.target_id !== params.expectedTargetId) {
      return { ok: false, reason: "pq_enrollment_pop_target_mismatch" };
    }
  }
  const issuedAtMs = typeof obj.issued_at_ms === "string" ? normalizeU64(obj.issued_at_ms) : null;
  const expiresAtMs = typeof obj.expires_at_ms === "string" ? normalizeU64(obj.expires_at_ms) : null;
  if (
    issuedAtMs === null ||
    expiresAtMs === null ||
    expiresAtMs <= issuedAtMs ||
    expiresAtMs - issuedAtMs > BigInt(PQ_MAX_ENROLLMENT_POP_WINDOW_MS)
  ) {
    return { ok: false, reason: "invalid_pq_enrollment_pop_window" };
  }
  if (params.nowMs !== undefined) {
    const now = BigInt(Math.floor(params.nowMs));
    if (issuedAtMs > now + BigInt(PQ_MAX_CLOCK_SKEW_FUTURE_MS)) {
      return { ok: false, reason: "pq_enrollment_pop_future_dated" };
    }
    if (now >= expiresAtMs) {
      return { ok: false, reason: "pq_enrollment_pop_expired" };
    }
  }
  const classicalPk = decodeBase64UrlEdge(obj.classical_pk, PQ_P256_PUBLIC_KEY_BYTES);
  const mlDsaPk = decodeBase64UrlEdge(obj.ml_dsa_pk, PQ_ML_DSA_65_PUBLIC_KEY_BYTES);
  const challengeNonce = decodeBase64UrlEdge(obj.challenge_nonce);
  if (
    !classicalPk ||
    classicalPk[0] !== 0x04 ||
    !mlDsaPk ||
    !challengeNonce ||
    challengeNonce.byteLength < PQ_MIN_CHALLENGE_NONCE_BYTES ||
    challengeNonce.byteLength > PQ_MAX_CHALLENGE_NONCE_BYTES
  ) {
    return { ok: false, reason: "invalid_pq_enrollment_pop_bytes" };
  }

  const sigObj = obj.signature;
  if (
    !isPlainRecord(sigObj) ||
    !hasExactKeys(sigObj, ["suite", "classical_sig", "ml_dsa_sig"]) ||
    sigObj.suite !== "ecdsa-p256+ml-dsa-65"
  ) {
    return { ok: false, reason: "invalid_pq_enrollment_pop_signature_shape" };
  }
  const classicalSig = decodeBase64UrlEdge(sigObj.classical_sig, PQ_CLASSICAL_SIG_BYTES);
  const mlDsaSig = decodeBase64UrlEdge(sigObj.ml_dsa_sig, PQ_ML_DSA_65_SIGNATURE_BYTES);
  if (!classicalSig || !mlDsaSig) {
    return { ok: false, reason: "invalid_pq_enrollment_pop_signature_bytes" };
  }

  let preimage: Uint8Array<ArrayBuffer>;
  try {
    preimage = encodeFields([
      { kind: "utf8", value: PQ_ENROLLMENT_POP_DOMAIN_V2 },
      { kind: "utf8", value: "owner" },
      { kind: "utf8", value: "ecdsa-p256+ml-dsa-65" },
      { kind: "utf8", value: obj.owner_user_id },
      { kind: "utf8", value: obj.target_id },
      { kind: "utf8", value: obj.key_id },
      { kind: "bytes", value: classicalPk },
      { kind: "bytes", value: mlDsaPk },
      { kind: "bytes", value: challengeNonce },
      { kind: "u64", value: issuedAtMs },
      { kind: "u64", value: expiresAtMs },
    ]);
  } catch {
    return { ok: false, reason: "invalid_pq_enrollment_pop_encoding" };
  }

  try {
    const p256Key = await crypto.subtle.importKey(
      "raw",
      classicalPk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const p256Ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      p256Key,
      classicalSig,
      preimage,
    );
    const pqOk = await params.pqDsaBackend.verify(mlDsaSig, preimage, mlDsaPk);
    if (!p256Ok || !pqOk) {
      return { ok: false, reason: "invalid_pq_enrollment_pop_signature" };
    }
  } catch {
    return { ok: false, reason: "invalid_pq_enrollment_pop_signature" };
  }

  const { fingerprintSha384, sasFingerprint } = await computeHybridKeyFingerprintEdge({
    role: "owner",
    suite: "ecdsa-p256+ml-dsa-65",
    classicalPublicKey: classicalPk,
    mlDsa65PublicKey: mlDsaPk,
  });
  return {
    ok: true,
    hybridFingerprintSha384: fingerprintSha384,
    hybridSasFingerprint: sasFingerprint,
  };
}
