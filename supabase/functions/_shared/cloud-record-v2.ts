/**
 * Pure Web Standard PQC Slice D: Per-Workspace 256-Bit DEK Cloud Content Encryption
 * (`commonswarm-cloud-record-v2`) and Per-Object Encrypted Files (`commonswarm-cloud-file-v2`).
 *
 * Zero `npm:` or Node-only dependencies so Supabase Edge Functions (`allowRemoteModules: false`),
 * `npm run check:edge`, `tests/shell-wire-contract.test.ts`, and Node unit tests share one
 * hermetic implementation byte-for-byte compatible with `src/host/broker/pq-crypto.ts`.
 *
 * Security invariants:
 * - Application/KMS-isolated 256-bit symmetric KEK wraps random per-workspace 256-bit DEKs
 *   using HKDF-SHA-384 + AES-256-GCM bound to `(kek_id, workspace_id, key_version)`.
 *   Database roles receive NEITHER KEK NOR plaintext DEK.
 * - Per-record AES-256-GCM with fresh random 96-bit nonces, full 128-bit tags, strict per-key
 *   write counters enforced strictly below 2^32 (`CLOUD_DEK_HARD_MAX_WRITES = 2^30`), and exact
 *   canonical LP AAD:
 *   `commonswarm-cloud-record-v2, workspace_id, table, record_id, column, data_revision, key_version`.
 * - Per-object file encryption uses a random 256-bit file DEK wrapped under the workspace DEK,
 *   chunked AES-256-GCM with authenticated chunk indices, and an HMAC-SHA-384 authenticated
 *   manifest binding chunk order, total length, object/workspace identity, object kind
 *   (`original`, `preview`, `extracted_text`, `filename_meta`), and key version.
 * - Workspace membership and ACL checks execute STRICTLY BEFORE any DEK unwrap or decryption.
 * - Metadata hygiene strips plaintext full-text vectors and cached plaintext previews when
 *   ciphertext mode is active; optional per-workspace HMAC-SHA-384 blind index explicitly
 *   discloses equality and frequency leakage.
 * - All v2 ciphertext writes remain strictly dark/opt-in behind explicit flags; once cut over
 *   to `v2_ciphertext_only`, plaintext writes are permanently refused while rollback remains
 *   supported via previous ciphertext-capable readers and retained wrapped DEKs.
 */

/* ---------------- Constants & Closed Enums ---------------- */

export const CLOUD_RECORD_PROTOCOL_VERSION_V2 = 2 as const;
export const CLOUD_RECORD_DOMAIN_V2 = "commonswarm-cloud-record-v2" as const;
export const CLOUD_DEK_WRAP_DOMAIN_V2 = "commonswarm-cloud-dek-wrap-v2" as const;
export const CLOUD_DEK_WRAP_KDF_LABEL_V2 = "commonswarm-cloud-dek-wrap-key-v2" as const;
export const CLOUD_FILE_DEK_WRAP_DOMAIN_V2 = "commonswarm-cloud-file-dek-wrap-v2" as const;
export const CLOUD_FILE_DEK_WRAP_KDF_LABEL_V2 = "commonswarm-cloud-file-dek-wrap-key-v2" as const;
export const CLOUD_FILE_CHUNK_DOMAIN_V2 = "commonswarm-cloud-file-chunk-v2" as const;
export const CLOUD_FILE_MANIFEST_MAC_DOMAIN_V2 = "commonswarm-cloud-file-manifest-mac-v2" as const;
export const CLOUD_BLIND_INDEX_DOMAIN_V2 = "commonswarm-cloud-blind-index-v2" as const;

export const CLOUD_AEAD_ALG_V2 = "aes-256-gcm" as const;
export const CLOUD_DEK_WRAP_ALG_V2 = "hkdf-sha384-aes-256-gcm" as const;

export const CLOUD_AES_256_KEY_BYTES = 32 as const;
export const CLOUD_AES_256_NONCE_BYTES = 12 as const;
export const CLOUD_AES_256_TAG_BYTES = 16 as const;
export const CLOUD_SHA384_BYTES = 48 as const;

/** Hard ceiling strictly well below 2^32 AES-GCM random-nonce encryptions per workspace DEK. */
export const CLOUD_DEK_HARD_MAX_WRITES = 1n << 30n;
/** Default soft rotation threshold per workspace DEK. */
export const CLOUD_DEK_DEFAULT_ROTATION_THRESHOLD = 1n << 28n;

export const CLOUD_FILE_DEFAULT_CHUNK_BYTES = 64 * 1024;
export const CLOUD_FILE_MIN_CHUNK_BYTES = 1024;
export const CLOUD_FILE_MAX_CHUNK_BYTES = 4 * 1024 * 1024;
export const CLOUD_RECORD_DEFAULT_MAX_PLAINTEXT_BYTES = 1024 * 1024;
export const CLOUD_RECORD_MAX_FIELD_UTF8_BYTES = 512;

export const CLOUD_REDACTED_PLAINTEXT_SENTINEL = "[encrypted:v2]" as const;

export const CLOUD_BLIND_INDEX_LEAKAGE_DISCLOSURE =
  "Deterministic per-workspace HMAC-SHA-384 blind index leaks equality and value frequency within the same workspace and key_version; prefer authorized decrypt-and-search with bounded results whenever possible." as const;

export const CLOUD_COVERED_TABLES_V2 = Object.freeze([
  "swarm.signals",
  "swarm.memories",
  "swarm.memory_versions",
  "swarm.household_todos",
  "swarm.household_comments",
  "swarm.household_object_streams",
  "swarm.household_object_events",
  "swarm.household_todo_events",
  "swarm.files",
  "swarm.file_versions",
] as const);

export type CloudCoveredTableV2 = (typeof CLOUD_COVERED_TABLES_V2)[number];

export const CLOUD_FILE_OBJECT_KINDS_V2 = Object.freeze([
  "original",
  "preview",
  "extracted_text",
  "filename_meta",
] as const);

export type CloudFileObjectKindV2 = (typeof CLOUD_FILE_OBJECT_KINDS_V2)[number];

export const WORKSPACE_ENCRYPTION_MODES = Object.freeze([
  "v1_plaintext",
  "v2_dark_read",
  "v2_backfilling",
  "v2_ciphertext_only",
] as const);

export type WorkspaceEncryptionMode = (typeof WORKSPACE_ENCRYPTION_MODES)[number];

export type WorkspaceDekStatus = "active" | "decrypt_only" | "retired";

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
const textDecoder = new TextDecoder("utf-8", { fatal: true });

/* ---------------- Typed Errors ---------------- */

export type CloudRecordV2ErrorCode =
  | "invalid_encoding"
  | "invalid_field"
  | "invalid_envelope"
  | "oversize_input"
  | "kek_unavailable"
  | "dek_missing"
  | "dek_write_limit_exceeded"
  | "aad_mismatch"
  | "auth_failed"
  | "file_integrity_failed"
  | "unauthorized"
  | "plaintext_write_forbidden_after_cutover"
  | "backfill_parity_failed"
  | "crypto_unavailable";

export class CloudRecordV2Error extends Error {
  readonly code: CloudRecordV2ErrorCode;

  constructor(code: CloudRecordV2ErrorCode, message: string) {
    super(message);
    this.name = "CloudRecordV2Error";
    this.code = code;
  }
}

/* ---------------- Pure Byte, Encoding, LP, and Strict JSON Helpers ---------------- */

function toArrayBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  out.set(bytes);
  return out;
}

export function zeroCloudBytes(...buffers: ReadonlyArray<Uint8Array | null | undefined>): void {
  for (const buf of buffers) {
    if (buf) buf.fill(0);
  }
}

function isAllZeroBytes(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    acc |= bytes[i]!;
  }
  return acc === 0;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const b = bytes[i]!;
    out += HEX_CHARS[b >> 4]! + HEX_CHARS[b & 0x0f]!;
  }
  return out;
}

function assertWellFormedUnicode(text: string, fieldName: string): void {
  if (typeof text !== "string") {
    throw new CloudRecordV2Error("invalid_encoding", `${fieldName} must be a string.`);
  }
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= text.length) {
        throw new CloudRecordV2Error("invalid_encoding", `${fieldName} contains unpaired high surrogate.`);
      }
      const next = text.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw new CloudRecordV2Error("invalid_encoding", `${fieldName} contains unpaired high surrogate.`);
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new CloudRecordV2Error("invalid_encoding", `${fieldName} contains unpaired low surrogate.`);
    }
  }
}

function utf8Encode(text: string, fieldName = "string"): Uint8Array<ArrayBuffer> {
  assertWellFormedUnicode(text, fieldName);
  return toArrayBufferBytes(textEncoder.encode(text));
}

function requireNonEmptyBoundedUtf8(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new CloudRecordV2Error("invalid_field", `${fieldName} must be a non-empty string.`);
  }
  const encoded = utf8Encode(value, fieldName);
  if (encoded.byteLength > CLOUD_RECORD_MAX_FIELD_UTF8_BYTES) {
    throw new CloudRecordV2Error(
      "oversize_input",
      `${fieldName} exceeds maximum UTF-8 length of ${CLOUD_RECORD_MAX_FIELD_UTF8_BYTES} bytes.`,
    );
  }
  return value;
}

export function encodeCloudBase64Url(bytes: Uint8Array): string {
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

export function decodeCloudBase64Url(
  value: unknown,
  options?: { readonly exactBytes?: number; readonly minBytes?: number; readonly maxBytes?: number; readonly fieldName?: string },
): Uint8Array<ArrayBuffer> {
  const label = options?.fieldName ?? "base64url";
  if (typeof value !== "string") {
    throw new CloudRecordV2Error("invalid_encoding", `${label} must be a canonical unpadded base64url string.`);
  }
  const len = value.length;
  const rem = len % 4;
  if (rem === 1 || value.indexOf("=") !== -1) {
    throw new CloudRecordV2Error("invalid_encoding", `${label} is not canonical unpadded base64url.`);
  }
  const fullQuads = (len - rem) / 4;
  const extraBytes = rem === 0 ? 0 : rem === 2 ? 1 : 2;
  const decodedLen = fullQuads * 3 + extraBytes;
  if (options?.maxBytes !== undefined && decodedLen > options.maxBytes) {
    throw new CloudRecordV2Error("oversize_input", `${label} exceeds max byte length.`);
  }
  if (options?.exactBytes !== undefined && decodedLen !== options.exactBytes) {
    throw new CloudRecordV2Error("invalid_encoding", `${label} must decode to ${options.exactBytes} bytes.`);
  }
  if (options?.minBytes !== undefined && decodedLen < options.minBytes) {
    throw new CloudRecordV2Error("invalid_encoding", `${label} must decode to at least ${options.minBytes} bytes.`);
  }
  if (len === 0) return new Uint8Array(new ArrayBuffer(0));

  const out = new Uint8Array(new ArrayBuffer(decodedLen));
  let outIdx = 0;
  let inIdx = 0;
  for (let q = 0; q < fullQuads; q += 1) {
    const c0 = value.charCodeAt(inIdx++);
    const c1 = value.charCodeAt(inIdx++);
    const c2 = value.charCodeAt(inIdx++);
    const c3 = value.charCodeAt(inIdx++);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128 || c3 >= 128) {
      throw new CloudRecordV2Error("invalid_encoding", `${label} contains non-ASCII character.`);
    }
    const v0 = BASE64URL_DECODE_TABLE[c0]!;
    const v1 = BASE64URL_DECODE_TABLE[c1]!;
    const v2 = BASE64URL_DECODE_TABLE[c2]!;
    const v3 = BASE64URL_DECODE_TABLE[c3]!;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw new CloudRecordV2Error("invalid_encoding", `${label} contains invalid base64url character.`);
    }
    out[outIdx++] = (v0 << 2) | (v1 >> 4);
    out[outIdx++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
    out[outIdx++] = ((v2 & 0x03) << 6) | v3;
  }
  if (rem === 2) {
    const c0 = value.charCodeAt(inIdx++);
    const c1 = value.charCodeAt(inIdx++);
    if (c0 >= 128 || c1 >= 128) {
      throw new CloudRecordV2Error("invalid_encoding", `${label} contains non-ASCII character.`);
    }
    const v0 = BASE64URL_DECODE_TABLE[c0]!;
    const v1 = BASE64URL_DECODE_TABLE[c1]!;
    if (v0 < 0 || v1 < 0 || (v1 & 0x0f) !== 0) {
      throw new CloudRecordV2Error("invalid_encoding", `${label} has non-canonical trailing bits.`);
    }
    out[outIdx++] = (v0 << 2) | (v1 >> 4);
  } else if (rem === 3) {
    const c0 = value.charCodeAt(inIdx++);
    const c1 = value.charCodeAt(inIdx++);
    const c2 = value.charCodeAt(inIdx++);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128) {
      throw new CloudRecordV2Error("invalid_encoding", `${label} contains non-ASCII character.`);
    }
    const v0 = BASE64URL_DECODE_TABLE[c0]!;
    const v1 = BASE64URL_DECODE_TABLE[c1]!;
    const v2 = BASE64URL_DECODE_TABLE[c2]!;
    if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 0x03) !== 0) {
      throw new CloudRecordV2Error("invalid_encoding", `${label} has non-canonical trailing bits.`);
    }
    out[outIdx++] = (v0 << 2) | (v1 >> 4);
    out[outIdx++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
  }
  return out;
}

export type CloudU64Input = bigint | number | string;

export function normalizeCloudU64(value: CloudU64Input, fieldName = "u64"): bigint {
  if (typeof value === "bigint") {
    if (value < 0n || value > U64_MAX) {
      throw new CloudRecordV2Error("invalid_field", `${fieldName} is out of uint64 range.`);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new CloudRecordV2Error("invalid_field", `${fieldName} must be a non-negative safe integer.`);
    }
    return BigInt(value);
  }
  if (typeof value === "string") {
    if (!STRICT_U64_DECIMAL_RE.test(value)) {
      throw new CloudRecordV2Error("invalid_field", `${fieldName} must be a canonical uint64 decimal string.`);
    }
    const parsed = BigInt(value);
    if (parsed < 0n || parsed > U64_MAX) {
      throw new CloudRecordV2Error("invalid_field", `${fieldName} exceeds uint64 range.`);
    }
    return parsed;
  }
  throw new CloudRecordV2Error("invalid_field", `${fieldName} must be a uint64 value.`);
}

function encodeU64Be(value: CloudU64Input, fieldName: string): Uint8Array<ArrayBuffer> {
  const n = normalizeCloudU64(value, fieldName);
  const out = new Uint8Array(new ArrayBuffer(8));
  new DataView(out.buffer).setBigUint64(0, n, false);
  return out;
}

function encodeLp(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.byteLength > U32_MAX) {
    throw new CloudRecordV2Error("oversize_input", "LP field exceeds u32be maximum.");
  }
  const out = new Uint8Array(new ArrayBuffer(4 + bytes.byteLength));
  new DataView(out.buffer).setUint32(0, bytes.byteLength, false);
  out.set(bytes, 4);
  return out;
}

type LpField =
  | { readonly kind: "utf8"; readonly value: string }
  | { readonly kind: "bytes"; readonly value: Uint8Array }
  | { readonly kind: "u64"; readonly value: CloudU64Input };

function encodeLpFields(fields: readonly LpField[]): Uint8Array<ArrayBuffer> {
  const parts: Uint8Array<ArrayBuffer>[] = [];
  let total = 0;
  for (let i = 0; i < fields.length; i += 1) {
    const f = fields[i]!;
    const part =
      f.kind === "utf8"
        ? encodeLp(utf8Encode(f.value, `field[${i}]`))
        : f.kind === "bytes"
          ? encodeLp(f.value)
          : encodeLp(encodeU64Be(f.value, `field[${i}]`));
    parts.push(part);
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

function assertStrictObject(
  value: unknown,
  allowedKeys: ReadonlySet<string>,
  requiredKeys: ReadonlySet<string>,
): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new CloudRecordV2Error("invalid_envelope", "Expected a JSON object.");
  }
  const obj = value as Record<string, unknown>;
  for (const k of Object.keys(obj)) {
    if (!allowedKeys.has(k)) {
      throw new CloudRecordV2Error("invalid_envelope", `Unknown field "${k}".`);
    }
  }
  for (const req of requiredKeys) {
    if (!Object.prototype.hasOwnProperty.call(obj, req) || obj[req] === undefined) {
      throw new CloudRecordV2Error("invalid_envelope", `Missing required field "${req}".`);
    }
  }
  return obj;
}

/* ---------------- WebCrypto Primitives (SHA-384, HKDF-SHA-384, HMAC-SHA-384, AES-256-GCM) ---------------- */

function getSubtleCrypto(): Crypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle || typeof c.getRandomValues !== "function") {
    throw new CloudRecordV2Error("crypto_unavailable", "WebCrypto subtle/getRandomValues is unavailable.");
  }
  return c;
}

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const c = getSubtleCrypto();
  const out = new Uint8Array(new ArrayBuffer(length));
  if (length > 0) c.getRandomValues(out);
  return out;
}

async function sha384(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const c = getSubtleCrypto();
  const digest = await c.subtle.digest("SHA-384", toArrayBufferBytes(data));
  return new Uint8Array(digest);
}

/**
 * Shared profile KDF:
 * `K(label, th, ss, n) = HKDF-SHA-384(ss, salt=th, info=LP(UTF8(label)) || LP(th), length=n)`.
 */
async function deriveKeyK(
  label: string,
  transcriptHash: Uint8Array,
  ikm: Uint8Array,
  lengthBytes: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const c = getSubtleCrypto();
  const ikmCopy = toArrayBufferBytes(ikm);
  const saltCopy = toArrayBufferBytes(transcriptHash);
  const info = encodeLpFields([
    { kind: "utf8", value: label },
    { kind: "bytes", value: saltCopy },
  ]);
  try {
    const baseKey = await c.subtle.importKey("raw", ikmCopy, "HKDF", false, ["deriveBits"]);
    const bits = await c.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-384", salt: saltCopy, info },
      baseKey,
      lengthBytes * 8,
    );
    return new Uint8Array(bits);
  } finally {
    zeroCloudBytes(ikmCopy);
  }
}

async function hmacSha384(key: Uint8Array, data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const c = getSubtleCrypto();
  const keyCopy = toArrayBufferBytes(key);
  const dataCopy = toArrayBufferBytes(data);
  try {
    const hmacKey = await c.subtle.importKey(
      "raw",
      keyCopy,
      { name: "HMAC", hash: "SHA-384" },
      false,
      ["sign"],
    );
    const mac = await c.subtle.sign("HMAC", hmacKey, dataCopy);
    return new Uint8Array(mac);
  } finally {
    zeroCloudBytes(keyCopy);
  }
}

async function aes256GcmEncrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (key.byteLength !== CLOUD_AES_256_KEY_BYTES || nonce.byteLength !== CLOUD_AES_256_NONCE_BYTES) {
    throw new CloudRecordV2Error("invalid_field", "AES-256-GCM requires 32-byte key and 12-byte nonce.");
  }
  const c = getSubtleCrypto();
  const keyCopy = toArrayBufferBytes(key);
  const nonceCopy = toArrayBufferBytes(nonce);
  const plaintextCopy = toArrayBufferBytes(plaintext);
  const aadCopy = toArrayBufferBytes(aad);
  try {
    const aesKey = await c.subtle.importKey("raw", keyCopy, { name: "AES-GCM" }, false, ["encrypt"]);
    const encrypted = await c.subtle.encrypt(
      { name: "AES-GCM", iv: nonceCopy, additionalData: aadCopy, tagLength: CLOUD_AES_256_TAG_BYTES * 8 },
      aesKey,
      plaintextCopy,
    );
    return new Uint8Array(encrypted);
  } finally {
    zeroCloudBytes(keyCopy, plaintextCopy);
  }
}

async function aes256GcmDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (key.byteLength !== CLOUD_AES_256_KEY_BYTES || nonce.byteLength !== CLOUD_AES_256_NONCE_BYTES) {
    throw new CloudRecordV2Error("invalid_field", "AES-256-GCM requires 32-byte key and 12-byte nonce.");
  }
  if (ciphertext.byteLength < CLOUD_AES_256_TAG_BYTES) {
    throw new CloudRecordV2Error("auth_failed", "AES-256-GCM authentication failed.");
  }
  const c = getSubtleCrypto();
  const keyCopy = toArrayBufferBytes(key);
  const nonceCopy = toArrayBufferBytes(nonce);
  const ciphertextCopy = toArrayBufferBytes(ciphertext);
  const aadCopy = toArrayBufferBytes(aad);
  try {
    const aesKey = await c.subtle.importKey("raw", keyCopy, { name: "AES-GCM" }, false, ["decrypt"]);
    const decrypted = await c.subtle.decrypt(
      { name: "AES-GCM", iv: nonceCopy, additionalData: aadCopy, tagLength: CLOUD_AES_256_TAG_BYTES * 8 },
      aesKey,
      ciphertextCopy,
    );
    return new Uint8Array(decrypted);
  } catch {
    throw new CloudRecordV2Error("auth_failed", "AES-256-GCM authentication failed.");
  } finally {
    zeroCloudBytes(keyCopy);
  }
}

/* ---------------- Exact Canonical LP AAD Builders ---------------- */

export interface CloudRecordV2AadParams {
  readonly workspace_id: string;
  readonly table: string;
  readonly record_id: string;
  readonly column: string;
  readonly data_revision: CloudU64Input;
  readonly key_version: CloudU64Input;
}

/**
 * Exact canonical LP AAD for `commonswarm-cloud-record-v2` (byte-for-byte identical to
 * `buildCloudRecordV2Aad` in `src/host/broker/pq-crypto.ts`):
 * `commonswarm-cloud-record-v2, workspace_id, table, record_id, column, data_revision, key_version`.
 */
export function buildCloudRecordV2Aad(params: CloudRecordV2AadParams): Uint8Array<ArrayBuffer> {
  const workspaceId = requireNonEmptyBoundedUtf8(params.workspace_id, "workspace_id");
  const table = requireNonEmptyBoundedUtf8(params.table, "table");
  const recordId = requireNonEmptyBoundedUtf8(params.record_id, "record_id");
  const column = requireNonEmptyBoundedUtf8(params.column, "column");
  const dataRevision = normalizeCloudU64(params.data_revision, "data_revision");
  const keyVersion = normalizeCloudU64(params.key_version, "key_version");
  if (keyVersion < 1n) {
    throw new CloudRecordV2Error("invalid_field", "key_version must be >= 1.");
  }
  return encodeLpFields([
    { kind: "utf8", value: CLOUD_RECORD_DOMAIN_V2 },
    { kind: "utf8", value: workspaceId },
    { kind: "utf8", value: table },
    { kind: "utf8", value: recordId },
    { kind: "utf8", value: column },
    { kind: "u64", value: dataRevision },
    { kind: "u64", value: keyVersion },
  ]);
}

function buildWorkspaceDekWrapAad(params: {
  readonly kekId: string;
  readonly workspaceId: string;
  readonly keyVersion: bigint;
}): Uint8Array<ArrayBuffer> {
  if (params.keyVersion < 1n) {
    throw new CloudRecordV2Error("invalid_field", "keyVersion must be >= 1.");
  }
  return encodeLpFields([
    { kind: "utf8", value: CLOUD_DEK_WRAP_DOMAIN_V2 },
    { kind: "utf8", value: requireNonEmptyBoundedUtf8(params.kekId, "kekId") },
    { kind: "utf8", value: requireNonEmptyBoundedUtf8(params.workspaceId, "workspaceId") },
    { kind: "u64", value: params.keyVersion },
  ]);
}

/* ---------------- Application/KMS-Isolated 256-Bit Symmetric KEK Provider ---------------- */

export interface WrappedWorkspaceDekV2 {
  readonly workspace_id: string;
  readonly key_version: string;
  readonly kek_id: string;
  readonly wrap_alg: typeof CLOUD_DEK_WRAP_ALG_V2;
  readonly wrap_nonce: string;
  readonly wrapped_dek: string;
  readonly status: WorkspaceDekStatus;
  readonly write_count: string;
}

export interface CloudKekProvider {
  readonly kekId: string;
  wrapWorkspaceDek(params: {
    readonly workspaceId: string;
    readonly keyVersion: bigint;
    readonly dekBytes: Uint8Array;
  }): Promise<Omit<WrappedWorkspaceDekV2, "status" | "write_count">>;
  unwrapWorkspaceDek(params: {
    readonly workspaceId: string;
    readonly keyVersion: bigint;
    readonly wrapped: Pick<WrappedWorkspaceDekV2, "workspace_id" | "key_version" | "kek_id" | "wrap_alg" | "wrap_nonce" | "wrapped_dek">;
  }): Promise<Uint8Array<ArrayBuffer>>;
  destroy?(): void;
}

/**
 * Create an application/KMS-isolated 256-bit symmetric KEK provider.
 * Wraps and unwraps random 256-bit workspace DEKs using HKDF-SHA-384 + AES-256-GCM
 * with workspace and key_version wrapping context. Database roles never receive the KEK.
 */
export function createSymmetricCloudKekProvider(options: {
  readonly kekId: string;
  readonly kekBytes: Uint8Array;
}): CloudKekProvider {
  const kekId = requireNonEmptyBoundedUtf8(options.kekId, "kekId");
  if (!(options.kekBytes instanceof Uint8Array) || options.kekBytes.byteLength !== CLOUD_AES_256_KEY_BYTES) {
    throw new CloudRecordV2Error("kek_unavailable", "Master KEK must be exactly 32 bytes (256 bits).");
  }
  let masterKek: Uint8Array<ArrayBuffer> | null = toArrayBufferBytes(options.kekBytes);
  if (isAllZeroBytes(masterKek)) {
    zeroCloudBytes(masterKek);
    masterKek = null;
    throw new CloudRecordV2Error("kek_unavailable", "Master KEK must not be all-zero.");
  }

  const requireKek = (): Uint8Array<ArrayBuffer> => {
    if (!masterKek) {
      throw new CloudRecordV2Error("kek_unavailable", "Master KEK has been destroyed or is unavailable.");
    }
    return masterKek;
  };

  return {
    kekId,
    async wrapWorkspaceDek(params) {
      const kek = requireKek();
      const workspaceId = requireNonEmptyBoundedUtf8(params.workspaceId, "workspaceId");
      if (params.keyVersion < 1n) {
        throw new CloudRecordV2Error("invalid_field", "keyVersion must be >= 1.");
      }
      if (!(params.dekBytes instanceof Uint8Array) || params.dekBytes.byteLength !== CLOUD_AES_256_KEY_BYTES) {
        throw new CloudRecordV2Error("invalid_field", "Workspace DEK must be 32 bytes.");
      }
      const aad = buildWorkspaceDekWrapAad({ kekId, workspaceId, keyVersion: params.keyVersion });
      const th = await sha384(aad);
      const wrapKey = await deriveKeyK(CLOUD_DEK_WRAP_KDF_LABEL_V2, th, kek, CLOUD_AES_256_KEY_BYTES);
      const nonce = randomBytes(CLOUD_AES_256_NONCE_BYTES);
      const dekCopy = toArrayBufferBytes(params.dekBytes);
      try {
        const ct = await aes256GcmEncrypt(wrapKey, nonce, dekCopy, aad);
        return {
          workspace_id: workspaceId,
          key_version: params.keyVersion.toString(10),
          kek_id: kekId,
          wrap_alg: CLOUD_DEK_WRAP_ALG_V2,
          wrap_nonce: encodeCloudBase64Url(nonce),
          wrapped_dek: encodeCloudBase64Url(ct),
        };
      } finally {
        zeroCloudBytes(wrapKey, dekCopy);
      }
    },
    async unwrapWorkspaceDek(params) {
      const kek = requireKek();
      const workspaceId = requireNonEmptyBoundedUtf8(params.workspaceId, "workspaceId");
      if (params.keyVersion < 1n) {
        throw new CloudRecordV2Error("invalid_field", "keyVersion must be >= 1.");
      }
      const w = params.wrapped;
      if (
        w.workspace_id !== workspaceId ||
        w.key_version !== params.keyVersion.toString(10) ||
        w.kek_id !== kekId ||
        w.wrap_alg !== CLOUD_DEK_WRAP_ALG_V2
      ) {
        throw new CloudRecordV2Error("aad_mismatch", "Wrapped workspace DEK metadata mismatch.");
      }
      const nonce = decodeCloudBase64Url(w.wrap_nonce, {
        exactBytes: CLOUD_AES_256_NONCE_BYTES,
        fieldName: "wrap_nonce",
      });
      const ct = decodeCloudBase64Url(w.wrapped_dek, {
        exactBytes: CLOUD_AES_256_KEY_BYTES + CLOUD_AES_256_TAG_BYTES,
        fieldName: "wrapped_dek",
      });
      const aad = buildWorkspaceDekWrapAad({ kekId, workspaceId, keyVersion: params.keyVersion });
      const th = await sha384(aad);
      const wrapKey = await deriveKeyK(CLOUD_DEK_WRAP_KDF_LABEL_V2, th, kek, CLOUD_AES_256_KEY_BYTES);
      try {
        const dek = await aes256GcmDecrypt(wrapKey, nonce, ct, aad);
        if (dek.byteLength !== CLOUD_AES_256_KEY_BYTES || isAllZeroBytes(dek)) {
          zeroCloudBytes(dek);
          throw new CloudRecordV2Error("auth_failed", "Unwrapped workspace DEK is invalid.");
        }
        return dek;
      } finally {
        zeroCloudBytes(wrapKey);
      }
    },
    destroy() {
      if (masterKek) {
        zeroCloudBytes(masterKek);
        masterKek = null;
      }
    },
  };
}

export interface CloudKekRingEntry {
  readonly kekId: string;
  readonly kekBytes: Uint8Array;
  readonly status?: "active" | "decrypt_only";
}

export interface MultiKekRingCloudKekProviderOptions {
  readonly activeKekId: string;
  readonly entries: readonly CloudKekRingEntry[];
}

const CLOUD_KEK_RING_MAX_ENTRIES = 32;

/**
 * Versioned multi-KEK ring provider:
 * - Wraps new workspace DEKs strictly under `activeKekId`.
 * - Unwraps historical and active workspace DEKs strictly by the record's `wrapped.kek_id`,
 *   binding `(kek_id, workspace_id, key_version)` in HKDF-SHA-384 + AES-256-GCM AAD.
 * - Fails closed (`kek_unavailable` / `auth_failed`) on unknown/missing `kek_id`, tampered
 *   ciphertext/nonce, or after `destroy()` zeroes every KEK buffer in memory.
 */
export function createMultiKekRingCloudKekProvider(
  options: MultiKekRingCloudKekProviderOptions,
): CloudKekProvider {
  const activeKekId = requireNonEmptyBoundedUtf8(options.activeKekId, "activeKekId");
  if (!Array.isArray(options.entries) || options.entries.length < 1 || options.entries.length > CLOUD_KEK_RING_MAX_ENTRIES) {
    throw new CloudRecordV2Error(
      "kek_unavailable",
      `KEK ring must contain between 1 and ${CLOUD_KEK_RING_MAX_ENTRIES} entries.`,
    );
  }

  const ring = new Map<string, Uint8Array<ArrayBuffer>>();
  let destroyed = false;
  let activeFound = false;

  try {
    for (const entry of options.entries) {
      const entryId = requireNonEmptyBoundedUtf8(entry.kekId, "kekId");
      if (ring.has(entryId)) {
        throw new CloudRecordV2Error("kek_unavailable", `Duplicate kek_id "${entryId}" in KEK ring.`);
      }
      if (entry.status !== undefined && entry.status !== "active" && entry.status !== "decrypt_only") {
        throw new CloudRecordV2Error("kek_unavailable", `Invalid KEK ring status for "${entryId}".`);
      }
      if (entry.status === "active" && entryId !== activeKekId) {
        throw new CloudRecordV2Error(
          "kek_unavailable",
          `KEK ring entry "${entryId}" is marked active but activeKekId is "${activeKekId}".`,
        );
      }
      if (entryId === activeKekId) {
        if (entry.status === "decrypt_only") {
          throw new CloudRecordV2Error(
            "kek_unavailable",
            `Active kek_id "${activeKekId}" cannot have status decrypt_only.`,
          );
        }
        activeFound = true;
      }
      if (!(entry.kekBytes instanceof Uint8Array) || entry.kekBytes.byteLength !== CLOUD_AES_256_KEY_BYTES) {
        throw new CloudRecordV2Error("kek_unavailable", `KEK "${entryId}" must be exactly 32 bytes (256 bits).`);
      }
      const copy = toArrayBufferBytes(entry.kekBytes);
      if (isAllZeroBytes(copy)) {
        zeroCloudBytes(copy);
        throw new CloudRecordV2Error("kek_unavailable", `KEK "${entryId}" must not be all-zero.`);
      }
      ring.set(entryId, copy);
    }

    if (!activeFound) {
      throw new CloudRecordV2Error(
        "kek_unavailable",
        `Active kek_id "${activeKekId}" was not found in KEK ring.`,
      );
    }
  } catch (err) {
    for (const key of ring.values()) {
      zeroCloudBytes(key);
    }
    ring.clear();
    throw err;
  }

  const requireKekById = (kekId: string): Uint8Array<ArrayBuffer> => {
    if (destroyed) {
      throw new CloudRecordV2Error("kek_unavailable", "KEK ring has been destroyed or is unavailable.");
    }
    const key = ring.get(kekId);
    if (!key) {
      throw new CloudRecordV2Error("kek_unavailable", `Unknown or unavailable kek_id "${kekId}".`);
    }
    return key;
  };

  return {
    kekId: activeKekId,
    async wrapWorkspaceDek(params) {
      const kek = requireKekById(activeKekId);
      const workspaceId = requireNonEmptyBoundedUtf8(params.workspaceId, "workspaceId");
      if (params.keyVersion < 1n) {
        throw new CloudRecordV2Error("invalid_field", "keyVersion must be >= 1.");
      }
      if (!(params.dekBytes instanceof Uint8Array) || params.dekBytes.byteLength !== CLOUD_AES_256_KEY_BYTES) {
        throw new CloudRecordV2Error("invalid_field", "Workspace DEK must be 32 bytes.");
      }
      const aad = buildWorkspaceDekWrapAad({ kekId: activeKekId, workspaceId, keyVersion: params.keyVersion });
      const th = await sha384(aad);
      const wrapKey = await deriveKeyK(CLOUD_DEK_WRAP_KDF_LABEL_V2, th, kek, CLOUD_AES_256_KEY_BYTES);
      const nonce = randomBytes(CLOUD_AES_256_NONCE_BYTES);
      const dekCopy = toArrayBufferBytes(params.dekBytes);
      try {
        const ct = await aes256GcmEncrypt(wrapKey, nonce, dekCopy, aad);
        return {
          workspace_id: workspaceId,
          key_version: params.keyVersion.toString(10),
          kek_id: activeKekId,
          wrap_alg: CLOUD_DEK_WRAP_ALG_V2,
          wrap_nonce: encodeCloudBase64Url(nonce),
          wrapped_dek: encodeCloudBase64Url(ct),
        };
      } finally {
        zeroCloudBytes(wrapKey, dekCopy);
      }
    },
    async unwrapWorkspaceDek(params) {
      const workspaceId = requireNonEmptyBoundedUtf8(params.workspaceId, "workspaceId");
      if (params.keyVersion < 1n) {
        throw new CloudRecordV2Error("invalid_field", "keyVersion must be >= 1.");
      }
      const w = params.wrapped;
      if (
        w.workspace_id !== workspaceId ||
        w.key_version !== params.keyVersion.toString(10) ||
        w.wrap_alg !== CLOUD_DEK_WRAP_ALG_V2
      ) {
        throw new CloudRecordV2Error("aad_mismatch", "Wrapped workspace DEK metadata mismatch.");
      }
      const selectedKekId = requireNonEmptyBoundedUtf8(w.kek_id, "kek_id");
      const kek = requireKekById(selectedKekId);
      const nonce = decodeCloudBase64Url(w.wrap_nonce, {
        exactBytes: CLOUD_AES_256_NONCE_BYTES,
        fieldName: "wrap_nonce",
      });
      const ct = decodeCloudBase64Url(w.wrapped_dek, {
        exactBytes: CLOUD_AES_256_KEY_BYTES + CLOUD_AES_256_TAG_BYTES,
        fieldName: "wrapped_dek",
      });
      const aad = buildWorkspaceDekWrapAad({ kekId: selectedKekId, workspaceId, keyVersion: params.keyVersion });
      const th = await sha384(aad);
      const wrapKey = await deriveKeyK(CLOUD_DEK_WRAP_KDF_LABEL_V2, th, kek, CLOUD_AES_256_KEY_BYTES);
      try {
        const dek = await aes256GcmDecrypt(wrapKey, nonce, ct, aad);
        if (dek.byteLength !== CLOUD_AES_256_KEY_BYTES || isAllZeroBytes(dek)) {
          zeroCloudBytes(dek);
          throw new CloudRecordV2Error("auth_failed", "Unwrapped workspace DEK is invalid.");
        }
        return dek;
      } finally {
        zeroCloudBytes(wrapKey);
      }
    },
    destroy() {
      destroyed = true;
      for (const key of ring.values()) {
        zeroCloudBytes(key);
      }
      ring.clear();
    },
  };
}

export interface RemoteKmsCloudKekProviderOptions {
  readonly kmsUrl: string;
  readonly authToken: string;
  readonly activeKekId: string;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
  readonly allowInsecureLoopback?: boolean;
}

const CLOUD_KMS_DEFAULT_TIMEOUT_MS = 5_000;
const CLOUD_KMS_MAX_RESPONSE_BYTES = 16 * 1024;
const CLOUD_KMS_TOKEN_INVALID_RE = /[\s\u0000-\u001f\u007f]/;
const KMS_WRAP_RESPONSE_KEYS = new Set([
  "v",
  "kek_id",
  "workspace_id",
  "key_version",
  "wrap_alg",
  "wrap_nonce",
  "wrapped_dek",
]);
const KMS_UNWRAP_RESPONSE_KEYS = new Set([
  "v",
  "kek_id",
  "workspace_id",
  "key_version",
  "dek_b64url",
]);

function isCloudKmsLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "127.0.0.1" || lower === "localhost" || lower === "::1" || lower === "[::1]";
}

function normalizeRemoteKmsBaseUrl(rawUrl: string, allowInsecureLoopback: boolean): string {
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || trimmed.length > 2048) {
    throw new CloudRecordV2Error("kek_unavailable", "Invalid cloud KMS URL.");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new CloudRecordV2Error("kek_unavailable", "Malformed cloud KMS URL.");
  }
  if (parsed.username !== "" || parsed.password !== "" || parsed.search !== "" || parsed.hash !== "") {
    throw new CloudRecordV2Error("kek_unavailable", "Cloud KMS URL must not contain credentials, query, or fragment.");
  }
  const allowed =
    parsed.protocol === "https:" ||
    (parsed.protocol === "http:" && allowInsecureLoopback && isCloudKmsLoopbackHost(parsed.hostname));
  if (!allowed) {
    throw new CloudRecordV2Error("kek_unavailable", "Cloud KMS URL must use HTTPS.");
  }
  return parsed.toString().replace(/\/+$/u, "");
}

async function readBoundedKmsJson(response: Response): Promise<unknown> {
  if (!response.body) {
    const text = await response.text();
    if (textEncoder.encode(text).byteLength > CLOUD_KMS_MAX_RESPONSE_BYTES) {
      throw new CloudRecordV2Error("kek_unavailable", "Cloud KMS response exceeded size limit.");
    }
    try {
      return JSON.parse(text);
    } catch {
      throw new CloudRecordV2Error("kek_unavailable", "Cloud KMS returned invalid JSON.");
    }
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > CLOUD_KMS_MAX_RESPONSE_BYTES) {
        await reader.cancel();
        throw new CloudRecordV2Error("kek_unavailable", "Cloud KMS response exceeded size limit.");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(textDecoder.decode(merged));
  } catch {
    throw new CloudRecordV2Error("kek_unavailable", "Cloud KMS returned invalid JSON.");
  }
}

/**
 * Pluggable external KMS/HSM `CloudKekProvider` adapter.
 *
 * Security invariants:
 * - Zero raw KEK bytes ever enter Edge worker memory.
 * - Uses narrow authenticated POST RPC (`/wrap-dek` and `/unwrap-dek`) keyed strictly
 *   by `(kek_id, workspace_id, key_version)`.
 * - Enforces HTTPS (loopback HTTP allowed only when `allowInsecureLoopback` is set for tests),
 *   bounded response sizes, strict canonical base64url + exact byte lengths, and fail-closed
 *   refusal on HTTP error, timeout, tamper, or unexpected field echo.
 */
export function createRemoteKmsCloudKekProvider(
  options: RemoteKmsCloudKekProviderOptions,
): CloudKekProvider {
  const activeKekId = requireNonEmptyBoundedUtf8(options.activeKekId, "activeKekId");
  const baseUrl = normalizeRemoteKmsBaseUrl(options.kmsUrl, options.allowInsecureLoopback === true);
  const authToken = options.authToken.trim();
  if (authToken.length === 0 || CLOUD_KMS_TOKEN_INVALID_RE.test(authToken)) {
    throw new CloudRecordV2Error("kek_unavailable", "Invalid cloud KMS auth token.");
  }
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new CloudRecordV2Error("kek_unavailable", "Fetch implementation is unavailable for cloud KMS.");
  }
  const timeoutMs =
    typeof options.timeoutMs === "number" && Number.isSafeInteger(options.timeoutMs) && options.timeoutMs >= 100
      ? options.timeoutMs
      : CLOUD_KMS_DEFAULT_TIMEOUT_MS;
  let destroyed = false;

  async function callKms(path: "/wrap-dek" | "/unwrap-dek", payload: Record<string, unknown>): Promise<unknown> {
    if (destroyed) {
      throw new CloudRecordV2Error("kek_unavailable", "Cloud KMS provider has been destroyed.");
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchImpl(`${baseUrl}${path}`, {
        method: "POST",
        redirect: "error",
        headers: {
          authorization: `Bearer ${authToken}`,
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store",
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      if (response.redirected || (response.status >= 300 && response.status < 400)) {
        throw new CloudRecordV2Error("kek_unavailable", "Cloud KMS redirect refused.");
      }
      if (!response.ok) {
        if (path === "/unwrap-dek" && (response.status === 400 || response.status === 422)) {
          throw new CloudRecordV2Error("auth_failed", `Cloud KMS rejected wrapped DEK (HTTP ${response.status}).`);
        }
        throw new CloudRecordV2Error("kek_unavailable", `Cloud KMS request failed (HTTP ${response.status}).`);
      }
      return await readBoundedKmsJson(response);
    } catch (err) {
      if (err instanceof CloudRecordV2Error) throw err;
      throw new CloudRecordV2Error("kek_unavailable", "Cloud KMS request failed or timed out.");
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    kekId: activeKekId,
    async wrapWorkspaceDek(params) {
      const workspaceId = requireNonEmptyBoundedUtf8(params.workspaceId, "workspaceId");
      if (params.keyVersion < 1n) {
        throw new CloudRecordV2Error("invalid_field", "keyVersion must be >= 1.");
      }
      if (!(params.dekBytes instanceof Uint8Array) || params.dekBytes.byteLength !== CLOUD_AES_256_KEY_BYTES) {
        throw new CloudRecordV2Error("invalid_field", "Workspace DEK must be 32 bytes.");
      }
      const dekCopy = toArrayBufferBytes(params.dekBytes);
      try {
        const raw = await callKms("/wrap-dek", {
          v: CLOUD_RECORD_PROTOCOL_VERSION_V2,
          kek_id: activeKekId,
          workspace_id: workspaceId,
          key_version: params.keyVersion.toString(10),
          wrap_alg: CLOUD_DEK_WRAP_ALG_V2,
          dek_b64url: encodeCloudBase64Url(dekCopy),
        });
        const obj = assertStrictObject(raw, KMS_WRAP_RESPONSE_KEYS, KMS_WRAP_RESPONSE_KEYS);
        if (
          obj.v !== CLOUD_RECORD_PROTOCOL_VERSION_V2 ||
          obj.kek_id !== activeKekId ||
          obj.workspace_id !== workspaceId ||
          obj.key_version !== params.keyVersion.toString(10) ||
          obj.wrap_alg !== CLOUD_DEK_WRAP_ALG_V2
        ) {
          throw new CloudRecordV2Error("aad_mismatch", "Cloud KMS wrap response metadata mismatch.");
        }
        const nonce = decodeCloudBase64Url(obj.wrap_nonce, {
          exactBytes: CLOUD_AES_256_NONCE_BYTES,
          fieldName: "wrap_nonce",
        });
        const wrapped = decodeCloudBase64Url(obj.wrapped_dek, {
          exactBytes: CLOUD_AES_256_KEY_BYTES + CLOUD_AES_256_TAG_BYTES,
          fieldName: "wrapped_dek",
        });
        return {
          workspace_id: workspaceId,
          key_version: params.keyVersion.toString(10),
          kek_id: activeKekId,
          wrap_alg: CLOUD_DEK_WRAP_ALG_V2,
          wrap_nonce: encodeCloudBase64Url(nonce),
          wrapped_dek: encodeCloudBase64Url(wrapped),
        };
      } finally {
        zeroCloudBytes(dekCopy);
      }
    },
    async unwrapWorkspaceDek(params) {
      const workspaceId = requireNonEmptyBoundedUtf8(params.workspaceId, "workspaceId");
      if (params.keyVersion < 1n) {
        throw new CloudRecordV2Error("invalid_field", "keyVersion must be >= 1.");
      }
      const w = params.wrapped;
      if (
        w.workspace_id !== workspaceId ||
        w.key_version !== params.keyVersion.toString(10) ||
        w.wrap_alg !== CLOUD_DEK_WRAP_ALG_V2
      ) {
        throw new CloudRecordV2Error("aad_mismatch", "Wrapped workspace DEK metadata mismatch.");
      }
      const selectedKekId = requireNonEmptyBoundedUtf8(w.kek_id, "kek_id");
      decodeCloudBase64Url(w.wrap_nonce, {
        exactBytes: CLOUD_AES_256_NONCE_BYTES,
        fieldName: "wrap_nonce",
      });
      decodeCloudBase64Url(w.wrapped_dek, {
        exactBytes: CLOUD_AES_256_KEY_BYTES + CLOUD_AES_256_TAG_BYTES,
        fieldName: "wrapped_dek",
      });
      const raw = await callKms("/unwrap-dek", {
        v: CLOUD_RECORD_PROTOCOL_VERSION_V2,
        kek_id: selectedKekId,
        workspace_id: workspaceId,
        key_version: params.keyVersion.toString(10),
        wrap_alg: CLOUD_DEK_WRAP_ALG_V2,
        wrap_nonce: w.wrap_nonce,
        wrapped_dek: w.wrapped_dek,
      });
      const obj = assertStrictObject(raw, KMS_UNWRAP_RESPONSE_KEYS, KMS_UNWRAP_RESPONSE_KEYS);
      if (
        obj.v !== CLOUD_RECORD_PROTOCOL_VERSION_V2 ||
        obj.kek_id !== selectedKekId ||
        obj.workspace_id !== workspaceId ||
        obj.key_version !== params.keyVersion.toString(10)
      ) {
        throw new CloudRecordV2Error("aad_mismatch", "Cloud KMS unwrap response metadata mismatch.");
      }
      const dek = decodeCloudBase64Url(obj.dek_b64url, {
        exactBytes: CLOUD_AES_256_KEY_BYTES,
        fieldName: "dek_b64url",
      });
      if (isAllZeroBytes(dek)) {
        zeroCloudBytes(dek);
        throw new CloudRecordV2Error("auth_failed", "Cloud KMS returned invalid all-zero workspace DEK.");
      }
      return dek;
    },
    destroy() {
      destroyed = true;
    },
  };
}

/* ---------------- Per-Workspace Wrapped DEK Ring & Write-Counter Enforcement ---------------- */

export interface WrappedWorkspaceDekStore {
  getWrappedDek(workspaceId: string, keyVersion: bigint): Promise<WrappedWorkspaceDekV2 | null>;
  getActiveWrappedDek(workspaceId: string): Promise<WrappedWorkspaceDekV2 | null>;
  insertWrappedDek(record: WrappedWorkspaceDekV2): Promise<void>;
  markDekStatus(workspaceId: string, keyVersion: bigint, status: WorkspaceDekStatus): Promise<void>;
  /**
   * Atomically reserve `incrementBy` encryptions on `(workspaceId, keyVersion)` strictly while
   * `write_count + incrementBy <= hardMaxWrites`. Returns new write_count, or null if limit exceeded.
   */
  reserveWriteCount(params: {
    readonly workspaceId: string;
    readonly keyVersion: bigint;
    readonly incrementBy: bigint;
    readonly maxWritesAllowed: bigint;
  }): Promise<bigint | null>;
}

/**
 * In-memory `WrappedWorkspaceDekStore` storing ONLY wrapped DEK ciphertexts (never plaintext DEKs
 * or KEKs), useful for hermetic testing and simulated DB/backup dumps.
 */
export class InMemoryWrappedWorkspaceDekStore implements WrappedWorkspaceDekStore {
  private readonly rows = new Map<string, WrappedWorkspaceDekV2>();

  private key(workspaceId: string, keyVersion: bigint): string {
    return `${workspaceId}::${keyVersion.toString(10)}`;
  }

  async getWrappedDek(workspaceId: string, keyVersion: bigint): Promise<WrappedWorkspaceDekV2 | null> {
    return this.rows.get(this.key(workspaceId, keyVersion)) ?? null;
  }

  async getActiveWrappedDek(workspaceId: string): Promise<WrappedWorkspaceDekV2 | null> {
    let best: WrappedWorkspaceDekV2 | null = null;
    for (const row of this.rows.values()) {
      if (row.workspace_id === workspaceId && row.status === "active") {
        if (!best || BigInt(row.key_version) > BigInt(best.key_version)) {
          best = row;
        }
      }
    }
    return best;
  }

  async insertWrappedDek(record: WrappedWorkspaceDekV2): Promise<void> {
    const k = this.key(record.workspace_id, BigInt(record.key_version));
    if (this.rows.has(k)) {
      throw new CloudRecordV2Error("invalid_field", "Duplicate workspace DEK key_version.");
    }
    this.rows.set(k, { ...record });
  }

  async markDekStatus(workspaceId: string, keyVersion: bigint, status: WorkspaceDekStatus): Promise<void> {
    const k = this.key(workspaceId, keyVersion);
    const existing = this.rows.get(k);
    if (!existing) throw new CloudRecordV2Error("dek_missing", "Workspace DEK not found.");
    this.rows.set(k, { ...existing, status });
  }

  async reserveWriteCount(params: {
    readonly workspaceId: string;
    readonly keyVersion: bigint;
    readonly incrementBy: bigint;
    readonly maxWritesAllowed: bigint;
  }): Promise<bigint | null> {
    const k = this.key(params.workspaceId, params.keyVersion);
    const existing = this.rows.get(k);
    if (!existing || existing.status !== "active") return null;
    const current = BigInt(existing.write_count);
    const next = current + params.incrementBy;
    if (next > params.maxWritesAllowed || next >= CLOUD_DEK_HARD_MAX_WRITES) {
      return null;
    }
    this.rows.set(k, { ...existing, write_count: next.toString(10) });
    return next;
  }

  /** Export all stored rows for backup/DB-dump inspection tests. */
  snapshotAllRows(): readonly WrappedWorkspaceDekV2[] {
    return [...this.rows.values()].map((r) => ({ ...r }));
  }
}

export interface WorkspaceDekRingV2Options {
  readonly kekProvider: CloudKekProvider | null;
  readonly store: WrappedWorkspaceDekStore;
  readonly maxWritesPerKey?: CloudU64Input;
  readonly rotationThreshold?: CloudU64Input;
  readonly autoRotateOnThreshold?: boolean;
  /** Optional instrumentation hook for tests verifying zero unwrap calls on unauthorized access. */
  readonly onUnwrapDek?: (workspaceId: string, keyVersion: bigint) => void;
}

export class WorkspaceDekRingV2 {
  private readonly kekProvider: CloudKekProvider | null;
  private readonly store: WrappedWorkspaceDekStore;
  readonly maxWritesPerKey: bigint;
  readonly rotationThreshold: bigint;
  private readonly autoRotateOnThreshold: boolean;
  private readonly onUnwrapDek?: (workspaceId: string, keyVersion: bigint) => void;

  constructor(options: WorkspaceDekRingV2Options) {
    this.kekProvider = options.kekProvider;
    this.store = options.store;
    const maxWrites =
      options.maxWritesPerKey !== undefined
        ? normalizeCloudU64(options.maxWritesPerKey, "maxWritesPerKey")
        : CLOUD_DEK_HARD_MAX_WRITES - 1n;
    if (maxWrites < 1n || maxWrites >= CLOUD_DEK_HARD_MAX_WRITES) {
      throw new CloudRecordV2Error(
        "invalid_field",
        `maxWritesPerKey must be between 1 and ${(CLOUD_DEK_HARD_MAX_WRITES - 1n).toString(10)}.`,
      );
    }
    const rotThreshold =
      options.rotationThreshold !== undefined
        ? normalizeCloudU64(options.rotationThreshold, "rotationThreshold")
        : maxWrites < CLOUD_DEK_DEFAULT_ROTATION_THRESHOLD
          ? maxWrites
          : CLOUD_DEK_DEFAULT_ROTATION_THRESHOLD;
    if (rotThreshold < 1n || rotThreshold > maxWrites) {
      throw new CloudRecordV2Error("invalid_field", "rotationThreshold must be between 1 and maxWritesPerKey.");
    }
    this.maxWritesPerKey = maxWrites;
    this.rotationThreshold = rotThreshold;
    this.autoRotateOnThreshold = options.autoRotateOnThreshold === true;
    this.onUnwrapDek = options.onUnwrapDek;
  }

  private requireKekProvider(): CloudKekProvider {
    if (!this.kekProvider) {
      throw new CloudRecordV2Error("kek_unavailable", "Cloud KEK provider is not configured; failing closed.");
    }
    return this.kekProvider;
  }

  async provisionWorkspaceDek(workspaceId: string): Promise<WrappedWorkspaceDekV2> {
    const kekProvider = this.requireKekProvider();
    const ws = requireNonEmptyBoundedUtf8(workspaceId, "workspaceId");
    const existing = await this.store.getActiveWrappedDek(ws);
    if (existing) return existing;
    const dek = randomBytes(CLOUD_AES_256_KEY_BYTES);
    try {
      const wrappedBase = await kekProvider.wrapWorkspaceDek({
        workspaceId: ws,
        keyVersion: 1n,
        dekBytes: dek,
      });
      const record: WrappedWorkspaceDekV2 = {
        ...wrappedBase,
        status: "active",
        write_count: "0",
      };
      await this.store.insertWrappedDek(record);
      return record;
    } finally {
      zeroCloudBytes(dek);
    }
  }

  async rotateWorkspaceDek(workspaceId: string): Promise<WrappedWorkspaceDekV2> {
    const kekProvider = this.requireKekProvider();
    const ws = requireNonEmptyBoundedUtf8(workspaceId, "workspaceId");
    const current = await this.store.getActiveWrappedDek(ws);
    const nextVersion = current ? BigInt(current.key_version) + 1n : 1n;
    const dek = randomBytes(CLOUD_AES_256_KEY_BYTES);
    try {
      const wrappedBase = await kekProvider.wrapWorkspaceDek({
        workspaceId: ws,
        keyVersion: nextVersion,
        dekBytes: dek,
      });
      if (current) {
        await this.store.markDekStatus(ws, BigInt(current.key_version), "decrypt_only");
      }
      const record: WrappedWorkspaceDekV2 = {
        ...wrappedBase,
        status: "active",
        write_count: "0",
      };
      await this.store.insertWrappedDek(record);
      return record;
    } finally {
      zeroCloudBytes(dek);
    }
  }

  /**
   * Acquire an unwrapped active DEK for `incrementBy` write operations, strictly enforcing
   * the per-key write counter ceiling (< 2^32) before returning key material.
   * Caller MUST zero the returned `dek` in a `finally` block.
   */
  async acquireActiveDekForWrite(
    workspaceId: string,
    incrementBy: bigint = 1n,
  ): Promise<{ readonly keyVersion: bigint; readonly dek: Uint8Array<ArrayBuffer>; readonly writeCount: bigint; readonly needsRotation: boolean }> {
    const kekProvider = this.requireKekProvider();
    const ws = requireNonEmptyBoundedUtf8(workspaceId, "workspaceId");
    if (incrementBy < 1n) {
      throw new CloudRecordV2Error("invalid_field", "incrementBy must be >= 1.");
    }
    let active = await this.store.getActiveWrappedDek(ws);
    if (!active) {
      throw new CloudRecordV2Error("dek_missing", "No active workspace DEK provisioned; failing closed.");
    }
    let kv = BigInt(active.key_version);
    let reserved = await this.store.reserveWriteCount({
      workspaceId: ws,
      keyVersion: kv,
      incrementBy,
      maxWritesAllowed: this.maxWritesPerKey,
    });
    if (reserved === null && this.autoRotateOnThreshold) {
      active = await this.rotateWorkspaceDek(ws);
      kv = BigInt(active.key_version);
      reserved = await this.store.reserveWriteCount({
        workspaceId: ws,
        keyVersion: kv,
        incrementBy,
        maxWritesAllowed: this.maxWritesPerKey,
      });
    }
    if (reserved === null) {
      throw new CloudRecordV2Error(
        "dek_write_limit_exceeded",
        `Workspace DEK version ${kv.toString(10)} reached write limit (${this.maxWritesPerKey.toString(10)}); rotation required.`,
      );
    }
    this.onUnwrapDek?.(ws, kv);
    const dek = await kekProvider.unwrapWorkspaceDek({
      workspaceId: ws,
      keyVersion: kv,
      wrapped: active,
    });
    return {
      keyVersion: kv,
      dek,
      writeCount: reserved,
      needsRotation: reserved >= this.rotationThreshold,
    };
  }

  /**
   * Acquire an unwrapped workspace DEK by version for authorized decryption.
   * Caller MUST zero the returned `Uint8Array` in a `finally` block.
   */
  async acquireDekForDecrypt(workspaceId: string, keyVersion: bigint): Promise<Uint8Array<ArrayBuffer>> {
    const kekProvider = this.requireKekProvider();
    const ws = requireNonEmptyBoundedUtf8(workspaceId, "workspaceId");
    if (keyVersion < 1n) {
      throw new CloudRecordV2Error("invalid_field", "keyVersion must be >= 1.");
    }
    const wrapped = await this.store.getWrappedDek(ws, keyVersion);
    if (!wrapped) {
      throw new CloudRecordV2Error("dek_missing", "Requested workspace DEK version not found; failing closed.");
    }
    this.onUnwrapDek?.(ws, keyVersion);
    return await kekProvider.unwrapWorkspaceDek({
      workspaceId: ws,
      keyVersion,
      wrapped,
    });
  }
}

/* ---------------- Per-Record AES-256-GCM Envelope (`commonswarm-cloud-record-v2`) ---------------- */

export interface CloudRecordEnvelopeV2 {
  readonly v: typeof CLOUD_RECORD_PROTOCOL_VERSION_V2;
  readonly alg: typeof CLOUD_AEAD_ALG_V2;
  readonly key_version: string;
  readonly data_revision: string;
  readonly nonce: string;
  readonly ciphertext: string;
}

const CLOUD_RECORD_ENVELOPE_KEYS = new Set([
  "v",
  "alg",
  "key_version",
  "data_revision",
  "nonce",
  "ciphertext",
]);

export function validateCloudRecordEnvelopeV2(
  value: unknown,
  maxPlaintextBytes = CLOUD_RECORD_DEFAULT_MAX_PLAINTEXT_BYTES,
): CloudRecordEnvelopeV2 {
  const obj = assertStrictObject(value, CLOUD_RECORD_ENVELOPE_KEYS, CLOUD_RECORD_ENVELOPE_KEYS);
  if (obj.v !== CLOUD_RECORD_PROTOCOL_VERSION_V2) {
    throw new CloudRecordV2Error("invalid_envelope", "Cloud record envelope v must be 2.");
  }
  if (obj.alg !== CLOUD_AEAD_ALG_V2) {
    throw new CloudRecordV2Error("invalid_envelope", "Cloud record envelope alg must be aes-256-gcm.");
  }
  const kv = normalizeCloudU64(obj.key_version as CloudU64Input, "key_version");
  if (kv < 1n) {
    throw new CloudRecordV2Error("invalid_envelope", "Cloud record envelope key_version must be >= 1.");
  }
  const rev = normalizeCloudU64(obj.data_revision as CloudU64Input, "data_revision");
  decodeCloudBase64Url(obj.nonce, {
    exactBytes: CLOUD_AES_256_NONCE_BYTES,
    fieldName: "nonce",
  });
  decodeCloudBase64Url(obj.ciphertext, {
    minBytes: CLOUD_AES_256_TAG_BYTES,
    maxBytes: maxPlaintextBytes + CLOUD_AES_256_TAG_BYTES,
    fieldName: "ciphertext",
  });
  return {
    v: CLOUD_RECORD_PROTOCOL_VERSION_V2,
    alg: CLOUD_AEAD_ALG_V2,
    key_version: kv.toString(10),
    data_revision: rev.toString(10),
    nonce: obj.nonce as string,
    ciphertext: obj.ciphertext as string,
  };
}

export interface CloudRecordContextV2 {
  readonly workspace_id: string;
  readonly table: string;
  readonly record_id: string;
  readonly column: string;
  readonly data_revision: CloudU64Input;
}

/**
 * Encrypt raw bytes for one cloud record column using the workspace's active 256-bit DEK,
 * fresh random 96-bit nonce, strict write counter, and exact LP AAD.
 */
export async function encryptCloudRecordBytesV2(
  ring: WorkspaceDekRingV2,
  context: CloudRecordContextV2,
  plaintext: Uint8Array,
  maxPlaintextBytes = CLOUD_RECORD_DEFAULT_MAX_PLAINTEXT_BYTES,
): Promise<{ readonly envelope: CloudRecordEnvelopeV2; readonly needsRotation: boolean }> {
  if (!(plaintext instanceof Uint8Array)) {
    throw new CloudRecordV2Error("invalid_field", "Plaintext must be a Uint8Array.");
  }
  if (plaintext.byteLength > maxPlaintextBytes) {
    throw new CloudRecordV2Error("oversize_input", "Record plaintext exceeds maximum size.");
  }
  const dataRevision = normalizeCloudU64(context.data_revision, "data_revision");
  const acquired = await ring.acquireActiveDekForWrite(context.workspace_id, 1n);
  try {
    const aad = buildCloudRecordV2Aad({
      workspace_id: context.workspace_id,
      table: context.table,
      record_id: context.record_id,
      column: context.column,
      data_revision: dataRevision,
      key_version: acquired.keyVersion,
    });
    const nonce = randomBytes(CLOUD_AES_256_NONCE_BYTES);
    const ciphertext = await aes256GcmEncrypt(acquired.dek, nonce, plaintext, aad);
    return {
      envelope: {
        v: CLOUD_RECORD_PROTOCOL_VERSION_V2,
        alg: CLOUD_AEAD_ALG_V2,
        key_version: acquired.keyVersion.toString(10),
        data_revision: dataRevision.toString(10),
        nonce: encodeCloudBase64Url(nonce),
        ciphertext: encodeCloudBase64Url(ciphertext),
      },
      needsRotation: acquired.needsRotation,
    };
  } finally {
    zeroCloudBytes(acquired.dek);
  }
}

export async function encryptCloudRecordTextV2(
  ring: WorkspaceDekRingV2,
  context: CloudRecordContextV2,
  plaintextUtf8: string,
  maxPlaintextBytes = CLOUD_RECORD_DEFAULT_MAX_PLAINTEXT_BYTES,
): Promise<{ readonly envelope: CloudRecordEnvelopeV2; readonly needsRotation: boolean }> {
  const bytes = utf8Encode(plaintextUtf8, "plaintextUtf8");
  try {
    return await encryptCloudRecordBytesV2(ring, context, bytes, maxPlaintextBytes);
  } finally {
    zeroCloudBytes(bytes);
  }
}

/**
 * Decrypt a `CloudRecordEnvelopeV2` bound to exact expected `(workspace_id, table, record_id,
 * column, data_revision)`. Rejects any cross-workspace, cross-table, cross-record, cross-column,
 * revision, or key_version substitution.
 */
export async function decryptCloudRecordBytesV2(
  ring: WorkspaceDekRingV2,
  expectedContext: CloudRecordContextV2 & { readonly expected_key_version?: CloudU64Input },
  envelopeInput: unknown,
  options?: {
    readonly maxPlaintextBytes?: number;
    readonly onDecryptAttempt?: () => void;
  },
): Promise<Uint8Array<ArrayBuffer>> {
  const maxBytes = options?.maxPlaintextBytes ?? CLOUD_RECORD_DEFAULT_MAX_PLAINTEXT_BYTES;
  const envelope = validateCloudRecordEnvelopeV2(envelopeInput, maxBytes);
  const expectedRevision = normalizeCloudU64(expectedContext.data_revision, "data_revision");
  if (envelope.data_revision !== expectedRevision.toString(10)) {
    throw new CloudRecordV2Error("aad_mismatch", "Cloud record data_revision mismatch.");
  }
  const keyVersion = normalizeCloudU64(envelope.key_version, "key_version");
  if (expectedContext.expected_key_version !== undefined) {
    const expectedKv = normalizeCloudU64(expectedContext.expected_key_version, "expected_key_version");
    if (keyVersion !== expectedKv) {
      throw new CloudRecordV2Error("aad_mismatch", "Cloud record key_version mismatch.");
    }
  }
  const dek = await ring.acquireDekForDecrypt(expectedContext.workspace_id, keyVersion);
  try {
    const aad = buildCloudRecordV2Aad({
      workspace_id: expectedContext.workspace_id,
      table: expectedContext.table,
      record_id: expectedContext.record_id,
      column: expectedContext.column,
      data_revision: expectedRevision,
      key_version: keyVersion,
    });
    const nonce = decodeCloudBase64Url(envelope.nonce, {
      exactBytes: CLOUD_AES_256_NONCE_BYTES,
      fieldName: "nonce",
    });
    const ciphertext = decodeCloudBase64Url(envelope.ciphertext, {
      minBytes: CLOUD_AES_256_TAG_BYTES,
      maxBytes: maxBytes + CLOUD_AES_256_TAG_BYTES,
      fieldName: "ciphertext",
    });
    options?.onDecryptAttempt?.();
    return await aes256GcmDecrypt(dek, nonce, ciphertext, aad);
  } finally {
    zeroCloudBytes(dek);
  }
}

export async function decryptCloudRecordTextV2(
  ring: WorkspaceDekRingV2,
  expectedContext: CloudRecordContextV2 & { readonly expected_key_version?: CloudU64Input },
  envelopeInput: unknown,
  options?: { readonly maxPlaintextBytes?: number; readonly onDecryptAttempt?: () => void },
): Promise<string> {
  const bytes = await decryptCloudRecordBytesV2(ring, expectedContext, envelopeInput, options);
  try {
    return textDecoder.decode(bytes);
  } catch {
    throw new CloudRecordV2Error("auth_failed", "Decrypted cloud record is not valid UTF-8.");
  } finally {
    zeroCloudBytes(bytes);
  }
}

/* ---------------- Per-Object Encrypted Files (`commonswarm-cloud-file-v2`) ---------------- */

export interface CloudEncryptedFileChunkMetaV2 {
  readonly index: number;
  readonly nonce: string;
  readonly plaintext_bytes: number;
  readonly ciphertext_bytes: number;
  readonly ciphertext_sha384: string;
}

export interface CloudFileManifestV2 {
  readonly v: typeof CLOUD_RECORD_PROTOCOL_VERSION_V2;
  readonly alg: typeof CLOUD_AEAD_ALG_V2;
  readonly workspace_id: string;
  readonly file_id: string;
  readonly version_id: string;
  readonly object_kind: CloudFileObjectKindV2;
  readonly workspace_key_version: string;
  readonly file_dek_wrap_nonce: string;
  readonly wrapped_file_dek: string;
  readonly chunk_size: number;
  readonly chunk_count: number;
  readonly total_plaintext_bytes: number;
  readonly chunks: readonly CloudEncryptedFileChunkMetaV2[];
  readonly encrypted_filename?: CloudRecordEnvelopeV2;
  readonly manifest_mac_sha384: string;
}

export interface CloudFileIdentityV2 {
  readonly workspace_id: string;
  readonly file_id: string;
  readonly version_id: string;
  readonly object_kind: CloudFileObjectKindV2;
}

function assertValidFileObjectKind(kind: unknown): CloudFileObjectKindV2 {
  if (typeof kind !== "string" || !(CLOUD_FILE_OBJECT_KINDS_V2 as readonly string[]).includes(kind)) {
    throw new CloudRecordV2Error("invalid_field", `Unsupported file object_kind: ${String(kind)}.`);
  }
  return kind as CloudFileObjectKindV2;
}

function buildFileDekWrapAad(id: CloudFileIdentityV2, workspaceKeyVersion: bigint): Uint8Array<ArrayBuffer> {
  return encodeLpFields([
    { kind: "utf8", value: CLOUD_FILE_DEK_WRAP_DOMAIN_V2 },
    { kind: "utf8", value: requireNonEmptyBoundedUtf8(id.workspace_id, "workspace_id") },
    { kind: "utf8", value: requireNonEmptyBoundedUtf8(id.file_id, "file_id") },
    { kind: "utf8", value: requireNonEmptyBoundedUtf8(id.version_id, "version_id") },
    { kind: "utf8", value: assertValidFileObjectKind(id.object_kind) },
    { kind: "u64", value: workspaceKeyVersion },
  ]);
}

function buildFileChunkAad(params: {
  readonly id: CloudFileIdentityV2;
  readonly workspaceKeyVersion: bigint;
  readonly chunkIndex: number;
  readonly chunkCount: number;
  readonly chunkPlaintextBytes: number;
  readonly isFinal: boolean;
}): Uint8Array<ArrayBuffer> {
  return encodeLpFields([
    { kind: "utf8", value: CLOUD_FILE_CHUNK_DOMAIN_V2 },
    { kind: "utf8", value: params.id.workspace_id },
    { kind: "utf8", value: params.id.file_id },
    { kind: "utf8", value: params.id.version_id },
    { kind: "utf8", value: params.id.object_kind },
    { kind: "u64", value: params.workspaceKeyVersion },
    { kind: "u64", value: params.chunkIndex },
    { kind: "u64", value: params.chunkCount },
    { kind: "u64", value: params.chunkPlaintextBytes },
    { kind: "u64", value: params.isFinal ? 1 : 0 },
  ]);
}

function buildFileManifestMacInput(manifest: Omit<CloudFileManifestV2, "manifest_mac_sha384">): Uint8Array<ArrayBuffer> {
  const fields: LpField[] = [
    { kind: "utf8", value: CLOUD_FILE_MANIFEST_MAC_DOMAIN_V2 },
    { kind: "u64", value: manifest.v },
    { kind: "utf8", value: manifest.alg },
    { kind: "utf8", value: manifest.workspace_id },
    { kind: "utf8", value: manifest.file_id },
    { kind: "utf8", value: manifest.version_id },
    { kind: "utf8", value: manifest.object_kind },
    { kind: "u64", value: manifest.workspace_key_version },
    { kind: "utf8", value: manifest.file_dek_wrap_nonce },
    { kind: "utf8", value: manifest.wrapped_file_dek },
    { kind: "u64", value: manifest.chunk_size },
    { kind: "u64", value: manifest.chunk_count },
    { kind: "u64", value: manifest.total_plaintext_bytes },
  ];
  if (manifest.encrypted_filename) {
    const fn = validateCloudRecordEnvelopeV2(manifest.encrypted_filename);
    fields.push(
      { kind: "u64", value: 1 },
      { kind: "u64", value: fn.v },
      { kind: "utf8", value: fn.alg },
      { kind: "u64", value: fn.key_version },
      { kind: "u64", value: fn.data_revision },
      { kind: "utf8", value: fn.nonce },
      { kind: "utf8", value: fn.ciphertext },
    );
  } else {
    fields.push({ kind: "u64", value: 0 });
  }
  for (const chunk of manifest.chunks) {
    fields.push(
      { kind: "u64", value: chunk.index },
      { kind: "utf8", value: chunk.nonce },
      { kind: "u64", value: chunk.plaintext_bytes },
      { kind: "u64", value: chunk.ciphertext_bytes },
      { kind: "utf8", value: chunk.ciphertext_sha384 },
    );
  }
  return encodeLpFields(fields);
}

/**
 * Encrypt file bytes (original upload, derivative preview, or extracted text output) using
 * a fresh random per-object 256-bit file DEK wrapped under the workspace DEK, chunked
 * AES-256-GCM with authenticated chunk indices, and an authenticated manifest binding order,
 * total length, object/workspace identity, and version.
 */
export async function encryptCloudFileObjectV2(
  ring: WorkspaceDekRingV2,
  identity: CloudFileIdentityV2,
  plaintextBytes: Uint8Array,
  options?: {
    readonly chunkSize?: number;
    readonly filename?: string;
    readonly filenameDataRevision?: CloudU64Input;
  },
): Promise<{
  readonly manifest: CloudFileManifestV2;
  readonly encryptedChunks: readonly Uint8Array<ArrayBuffer>[];
  readonly needsRotation: boolean;
}> {
  const ws = requireNonEmptyBoundedUtf8(identity.workspace_id, "workspace_id");
  const fileId = requireNonEmptyBoundedUtf8(identity.file_id, "file_id");
  const versionId = requireNonEmptyBoundedUtf8(identity.version_id, "version_id");
  const objectKind = assertValidFileObjectKind(identity.object_kind);
  const normalizedId: CloudFileIdentityV2 = {
    workspace_id: ws,
    file_id: fileId,
    version_id: versionId,
    object_kind: objectKind,
  };

  const chunkSize = options?.chunkSize ?? CLOUD_FILE_DEFAULT_CHUNK_BYTES;
  if (!Number.isSafeInteger(chunkSize) || chunkSize < CLOUD_FILE_MIN_CHUNK_BYTES || chunkSize > CLOUD_FILE_MAX_CHUNK_BYTES) {
    throw new CloudRecordV2Error(
      "invalid_field",
      `chunkSize must be between ${CLOUD_FILE_MIN_CHUNK_BYTES} and ${CLOUD_FILE_MAX_CHUNK_BYTES}.`,
    );
  }
  if (!(plaintextBytes instanceof Uint8Array)) {
    throw new CloudRecordV2Error("invalid_field", "plaintextBytes must be a Uint8Array.");
  }

  // Reserve 1 write on workspace DEK for wrapping the random per-object file DEK (+1 if filename encrypted).
  const acquired = await ring.acquireActiveDekForWrite(ws, 1n);
  const fileDek = randomBytes(CLOUD_AES_256_KEY_BYTES);
  let fileDekWrapKey: Uint8Array<ArrayBuffer> | null = null;
  let manifestMacKey: Uint8Array<ArrayBuffer> | null = null;
  try {
    const wrapAad = buildFileDekWrapAad(normalizedId, acquired.keyVersion);
    const wrapTh = await sha384(wrapAad);
    fileDekWrapKey = await deriveKeyK(
      CLOUD_FILE_DEK_WRAP_KDF_LABEL_V2,
      wrapTh,
      acquired.dek,
      CLOUD_AES_256_KEY_BYTES,
    );
    const wrapNonce = randomBytes(CLOUD_AES_256_NONCE_BYTES);
    const wrappedFileDekCt = await aes256GcmEncrypt(fileDekWrapKey, wrapNonce, fileDek, wrapAad);

    let encryptedFilename: CloudRecordEnvelopeV2 | undefined;
    if (options?.filename !== undefined) {
      const fnResult = await encryptCloudRecordTextV2(
        ring,
        {
          workspace_id: ws,
          table: "swarm.files",
          record_id: fileId,
          column: "name",
          data_revision: options.filenameDataRevision ?? 0n,
        },
        options.filename,
      );
      encryptedFilename = fnResult.envelope;
    }

    const totalBytes = plaintextBytes.byteLength;
    const chunkCount = totalBytes === 0 ? 0 : Math.ceil(totalBytes / chunkSize);
    const chunksMeta: CloudEncryptedFileChunkMetaV2[] = [];
    const encryptedChunks: Uint8Array<ArrayBuffer>[] = [];

    for (let i = 0; i < chunkCount; i += 1) {
      const start = i * chunkSize;
      const end = Math.min(start + chunkSize, totalBytes);
      const slice = plaintextBytes.subarray(start, end);
      const nonce = randomBytes(CLOUD_AES_256_NONCE_BYTES);
      const chunkAad = buildFileChunkAad({
        id: normalizedId,
        workspaceKeyVersion: acquired.keyVersion,
        chunkIndex: i,
        chunkCount,
        chunkPlaintextBytes: slice.byteLength,
        isFinal: i === chunkCount - 1,
      });
      const ct = await aes256GcmEncrypt(fileDek, nonce, slice, chunkAad);
      const ctHash = await sha384(ct);
      chunksMeta.push({
        index: i,
        nonce: encodeCloudBase64Url(nonce),
        plaintext_bytes: slice.byteLength,
        ciphertext_bytes: ct.byteLength,
        ciphertext_sha384: bytesToHex(ctHash),
      });
      encryptedChunks.push(ct);
    }

    const manifestUnsigned: Omit<CloudFileManifestV2, "manifest_mac_sha384"> = {
      v: CLOUD_RECORD_PROTOCOL_VERSION_V2,
      alg: CLOUD_AEAD_ALG_V2,
      workspace_id: ws,
      file_id: fileId,
      version_id: versionId,
      object_kind: objectKind,
      workspace_key_version: acquired.keyVersion.toString(10),
      file_dek_wrap_nonce: encodeCloudBase64Url(wrapNonce),
      wrapped_file_dek: encodeCloudBase64Url(wrappedFileDekCt),
      chunk_size: chunkSize,
      chunk_count: chunkCount,
      total_plaintext_bytes: totalBytes,
      chunks: chunksMeta,
      ...(encryptedFilename ? { encrypted_filename: encryptedFilename } : {}),
    };

    const macInput = buildFileManifestMacInput(manifestUnsigned);
    manifestMacKey = await deriveKeyK(
      CLOUD_FILE_MANIFEST_MAC_DOMAIN_V2,
      wrapTh,
      fileDek,
      CLOUD_SHA384_BYTES,
    );
    const macBytes = await hmacSha384(manifestMacKey, macInput);
    const manifest: CloudFileManifestV2 = {
      ...manifestUnsigned,
      manifest_mac_sha384: bytesToHex(macBytes),
    };
    return {
      manifest,
      encryptedChunks,
      needsRotation: acquired.needsRotation,
    };
  } finally {
    zeroCloudBytes(acquired.dek, fileDek, fileDekWrapKey, manifestMacKey);
  }
}

/**
 * Verify and decrypt a chunked encrypted file object against its authenticated manifest
 * and expected `(workspace_id, file_id, version_id, object_kind)`.
 * Rejects chunk reordering, truncation, extension, length tampering, or cross-object/workspace substitution.
 */
export async function decryptCloudFileObjectV2(
  ring: WorkspaceDekRingV2,
  expectedIdentity: CloudFileIdentityV2,
  manifest: CloudFileManifestV2,
  encryptedChunks: readonly Uint8Array[],
  options?: {
    readonly filenameDataRevision?: CloudU64Input;
    readonly onDecryptAttempt?: () => void;
  },
): Promise<{
  readonly plaintextBytes: Uint8Array<ArrayBuffer>;
  readonly filename?: string;
}> {
  const ws = requireNonEmptyBoundedUtf8(expectedIdentity.workspace_id, "workspace_id");
  const fileId = requireNonEmptyBoundedUtf8(expectedIdentity.file_id, "file_id");
  const versionId = requireNonEmptyBoundedUtf8(expectedIdentity.version_id, "version_id");
  const objectKind = assertValidFileObjectKind(expectedIdentity.object_kind);
  const normalizedId: CloudFileIdentityV2 = {
    workspace_id: ws,
    file_id: fileId,
    version_id: versionId,
    object_kind: objectKind,
  };

  if (
    !manifest ||
    manifest.v !== CLOUD_RECORD_PROTOCOL_VERSION_V2 ||
    manifest.alg !== CLOUD_AEAD_ALG_V2 ||
    manifest.workspace_id !== ws ||
    manifest.file_id !== fileId ||
    manifest.version_id !== versionId ||
    manifest.object_kind !== objectKind
  ) {
    throw new CloudRecordV2Error("aad_mismatch", "Encrypted file manifest identity mismatch.");
  }
  if (
    !Number.isSafeInteger(manifest.chunk_count) ||
    manifest.chunk_count < 0 ||
    !Number.isSafeInteger(manifest.total_plaintext_bytes) ||
    manifest.total_plaintext_bytes < 0 ||
    manifest.total_plaintext_bytes > 128 * 1024 * 1024 ||
    !Array.isArray(manifest.chunks) ||
    manifest.chunks.length !== manifest.chunk_count ||
    encryptedChunks.length !== manifest.chunk_count
  ) {
    throw new CloudRecordV2Error("file_integrity_failed", "Encrypted file chunk count or length invalid.");
  }
  let declaredPlainSum = 0;
  for (let i = 0; i < manifest.chunks.length; i += 1) {
    const meta = manifest.chunks[i]!;
    if (
      !Number.isSafeInteger(meta.plaintext_bytes) ||
      meta.plaintext_bytes < 0 ||
      meta.plaintext_bytes > CLOUD_FILE_MAX_CHUNK_BYTES
    ) {
      throw new CloudRecordV2Error("file_integrity_failed", "Encrypted file chunk plaintext_bytes out of bounds.");
    }
    declaredPlainSum += meta.plaintext_bytes;
  }
  if (declaredPlainSum !== manifest.total_plaintext_bytes) {
    throw new CloudRecordV2Error("file_integrity_failed", "Encrypted file chunk sum does not match total_plaintext_bytes.");
  }

  const workspaceKeyVersion = normalizeCloudU64(manifest.workspace_key_version, "workspace_key_version");
  if (workspaceKeyVersion < 1n) {
    throw new CloudRecordV2Error("invalid_envelope", "Invalid workspace_key_version in file manifest.");
  }

  const workspaceDek = await ring.acquireDekForDecrypt(ws, workspaceKeyVersion);
  let fileDekWrapKey: Uint8Array<ArrayBuffer> | null = null;
  let fileDek: Uint8Array<ArrayBuffer> | null = null;
  let manifestMacKey: Uint8Array<ArrayBuffer> | null = null;

  try {
    const wrapAad = buildFileDekWrapAad(normalizedId, workspaceKeyVersion);
    const wrapTh = await sha384(wrapAad);
    fileDekWrapKey = await deriveKeyK(
      CLOUD_FILE_DEK_WRAP_KDF_LABEL_V2,
      wrapTh,
      workspaceDek,
      CLOUD_AES_256_KEY_BYTES,
    );
    const wrapNonce = decodeCloudBase64Url(manifest.file_dek_wrap_nonce, {
      exactBytes: CLOUD_AES_256_NONCE_BYTES,
      fieldName: "file_dek_wrap_nonce",
    });
    const wrappedFileDek = decodeCloudBase64Url(manifest.wrapped_file_dek, {
      exactBytes: CLOUD_AES_256_KEY_BYTES + CLOUD_AES_256_TAG_BYTES,
      fieldName: "wrapped_file_dek",
    });
    options?.onDecryptAttempt?.();
    fileDek = await aes256GcmDecrypt(fileDekWrapKey, wrapNonce, wrappedFileDek, wrapAad);

    // Verify authenticated manifest MAC BEFORE decrypting chunks.
    const { manifest_mac_sha384: suppliedMacHex, ...manifestUnsigned } = manifest;
    if (typeof suppliedMacHex !== "string" || !/^[0-9a-f]{96}$/.test(suppliedMacHex)) {
      throw new CloudRecordV2Error("file_integrity_failed", "Invalid file manifest MAC format.");
    }
    const macInput = buildFileManifestMacInput(manifestUnsigned);
    manifestMacKey = await deriveKeyK(
      CLOUD_FILE_MANIFEST_MAC_DOMAIN_V2,
      wrapTh,
      fileDek,
      CLOUD_SHA384_BYTES,
    );
    const expectedMacHex = bytesToHex(await hmacSha384(manifestMacKey, macInput));
    if (!constantTimeEqual(utf8Encode(expectedMacHex), utf8Encode(suppliedMacHex))) {
      throw new CloudRecordV2Error("file_integrity_failed", "Encrypted file manifest MAC verification failed.");
    }

    const output = new Uint8Array(new ArrayBuffer(manifest.total_plaintext_bytes));
    let offset = 0;

    for (let i = 0; i < manifest.chunk_count; i += 1) {
      const meta = manifest.chunks[i]!;
      const chunkCt = encryptedChunks[i]!;
      if (meta.index !== i) {
        throw new CloudRecordV2Error("file_integrity_failed", "Encrypted file chunk index out of order.");
      }
      if (chunkCt.byteLength !== meta.ciphertext_bytes) {
        throw new CloudRecordV2Error("file_integrity_failed", "Encrypted file chunk ciphertext length mismatch.");
      }
      const actualHashHex = bytesToHex(await sha384(chunkCt));
      if (!constantTimeEqual(utf8Encode(actualHashHex), utf8Encode(meta.ciphertext_sha384))) {
        throw new CloudRecordV2Error("file_integrity_failed", "Encrypted file chunk digest mismatch.");
      }
      const nonce = decodeCloudBase64Url(meta.nonce, {
        exactBytes: CLOUD_AES_256_NONCE_BYTES,
        fieldName: `chunks[${i}].nonce`,
      });
      const chunkAad = buildFileChunkAad({
        id: normalizedId,
        workspaceKeyVersion,
        chunkIndex: i,
        chunkCount: manifest.chunk_count,
        chunkPlaintextBytes: meta.plaintext_bytes,
        isFinal: i === manifest.chunk_count - 1,
      });
      const plainChunk = await aes256GcmDecrypt(fileDek, nonce, chunkCt, chunkAad);
      if (plainChunk.byteLength !== meta.plaintext_bytes) {
        zeroCloudBytes(plainChunk);
        throw new CloudRecordV2Error("file_integrity_failed", "Decrypted chunk length mismatch.");
      }
      if (offset + plainChunk.byteLength > output.byteLength) {
        zeroCloudBytes(plainChunk);
        throw new CloudRecordV2Error("file_integrity_failed", "Decrypted file exceeds declared total length.");
      }
      output.set(plainChunk, offset);
      offset += plainChunk.byteLength;
      zeroCloudBytes(plainChunk);
    }

    if (offset !== manifest.total_plaintext_bytes) {
      zeroCloudBytes(output);
      throw new CloudRecordV2Error("file_integrity_failed", "Decrypted file total length mismatch.");
    }

    let filename: string | undefined;
    if (manifest.encrypted_filename) {
      filename = await decryptCloudRecordTextV2(
        ring,
        {
          workspace_id: ws,
          table: "swarm.files",
          record_id: fileId,
          column: "name",
          data_revision: options?.filenameDataRevision ?? 0n,
        },
        manifest.encrypted_filename,
      );
    }

    return { plaintextBytes: output, ...(filename !== undefined ? { filename } : {}) };
  } finally {
    zeroCloudBytes(workspaceDek, fileDekWrapKey, fileDek, manifestMacKey);
  }
}

/* ---------------- Metadata Hygiene & Optional Per-Workspace HMAC-SHA-384 Blind Index ---------------- */

const PLAINTEXT_SEARCH_AND_PREVIEW_KEYS = new Set([
  "search_vector",
  "fts_vector",
  "tsv",
  "body_preview",
  "notes_preview",
  "preview_text",
  "extracted_text_preview",
  "snippet",
  "excerpt",
]);

/**
 * Remove or null plaintext full-text search vectors and cached plaintext previews when
 * ciphertext mode is active, retaining only routing IDs, ACL state, epochs, timestamps,
 * and bounded operational enums.
 */
export function stripPlaintextSearchAndPreviewMetadata<T extends Record<string, unknown>>(
  row: T,
  mode: "null" | "omit" = "null",
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(row)) {
    if (PLAINTEXT_SEARCH_AND_PREVIEW_KEYS.has(k)) {
      if (mode === "null") out[k] = null;
    } else {
      out[k] = v;
    }
  }
  return out;
}

export interface CloudBlindIndexV2Result {
  readonly index_hex: string;
  readonly key_version: string;
  readonly scope: string;
  readonly leakage_disclosure: typeof CLOUD_BLIND_INDEX_LEAKAGE_DISCLOSURE;
}

/**
 * Optional separately derived per-workspace `HMAC-SHA-384` blind index for exact equality lookup.
 *
 * SECURITY DISCLOSURE: Deterministic per-workspace blind indexes leak equality and value
 * frequency within the same `(workspace_id, key_version, scope)`. Prefer authorized
 * decrypt-and-search with bounded results whenever possible.
 */
export async function computeWorkspaceBlindIndexV2(
  ring: WorkspaceDekRingV2,
  params: {
    readonly workspaceId: string;
    readonly keyVersion: bigint;
    readonly scope: string;
    readonly normalizedValue: string;
  },
): Promise<CloudBlindIndexV2Result> {
  const ws = requireNonEmptyBoundedUtf8(params.workspaceId, "workspaceId");
  const scope = requireNonEmptyBoundedUtf8(params.scope, "scope");
  const dek = await ring.acquireDekForDecrypt(ws, params.keyVersion);
  let blindKey: Uint8Array<ArrayBuffer> | null = null;
  try {
    const context = encodeLpFields([
      { kind: "utf8", value: CLOUD_BLIND_INDEX_DOMAIN_V2 },
      { kind: "utf8", value: ws },
      { kind: "u64", value: params.keyVersion },
      { kind: "utf8", value: scope },
    ]);
    const th = await sha384(context);
    blindKey = await deriveKeyK(CLOUD_BLIND_INDEX_DOMAIN_V2, th, dek, CLOUD_SHA384_BYTES);
    const input = encodeLpFields([
      { kind: "utf8", value: scope },
      { kind: "utf8", value: params.normalizedValue },
    ]);
    const mac = await hmacSha384(blindKey, input);
    return {
      index_hex: bytesToHex(mac),
      key_version: params.keyVersion.toString(10),
      scope,
      leakage_disclosure: CLOUD_BLIND_INDEX_LEAKAGE_DISCLOSURE,
    };
  } finally {
    zeroCloudBytes(dek, blindKey);
  }
}

/* ---------------- Dark Feature Flags, ACL-Before-Decryption Gate & Version-Aware Reader ---------------- */

export const SWARM_CLOUD_ENCRYPTION_V2_READ_ENV = "SWARM_CLOUD_ENCRYPTION_V2_READ" as const;
export const SWARM_CLOUD_ENCRYPTION_V2_WRITE_ENV = "SWARM_CLOUD_ENCRYPTION_V2_WRITE" as const;
export const SWARM_CLOUD_KEK_ID_ENV = "SWARM_CLOUD_KEK_ID" as const;
export const SWARM_CLOUD_KEK_B64URL_ENV = "SWARM_CLOUD_KEK_B64URL" as const;
export const SWARM_CLOUD_KEK_RING_JSON_ENV = "SWARM_CLOUD_KEK_RING_JSON" as const;
export const SWARM_CLOUD_KMS_URL_ENV = "SWARM_CLOUD_KMS_URL" as const;
export const SWARM_CLOUD_KMS_AUTH_TOKEN_ENV = "SWARM_CLOUD_KMS_AUTH_TOKEN" as const;

export type CloudKekCustodyMode = "none" | "single_kek" | "kek_ring" | "kms";

export interface CloudEncryptionV2FeatureFlags {
  /** Transparent version-aware v1+v2 reader enabled (default false / dark). */
  readonly readV2Enabled: boolean;
  /** Opt-in dark ciphertext writes enabled (default false / dark). */
  readonly writeV2Enabled: boolean;
  readonly kekId: string | null;
  readonly custodyMode: CloudKekCustodyMode;
}

export interface ResolveCloudEncryptionV2EnvOptions {
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
  readonly allowInsecureLoopback?: boolean;
}

const KEK_RING_DOC_ALLOWED_KEYS = new Set(["v", "active_kek_id", "keks"]);
const KEK_RING_ENTRY_ALLOWED_KEYS = new Set(["kek_id", "kek_b64url", "status"]);
const KEK_RING_ENTRY_REQUIRED_KEYS = new Set(["kek_id", "kek_b64url"]);

function parseCloudKekRingJson(
  rawJson: string,
  expectedActiveKekId: string | null,
): { readonly activeKekId: string; readonly provider: CloudKekProvider } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new CloudRecordV2Error("kek_unavailable", "SWARM_CLOUD_KEK_RING_JSON is not valid JSON.");
  }
  const doc = assertStrictObject(parsed, KEK_RING_DOC_ALLOWED_KEYS, KEK_RING_DOC_ALLOWED_KEYS);
  if (doc.v !== CLOUD_RECORD_PROTOCOL_VERSION_V2) {
    throw new CloudRecordV2Error("kek_unavailable", "SWARM_CLOUD_KEK_RING_JSON version must be 2.");
  }
  const activeKekId = requireNonEmptyBoundedUtf8(doc.active_kek_id, "active_kek_id");
  if (expectedActiveKekId !== null && expectedActiveKekId !== activeKekId) {
    throw new CloudRecordV2Error(
      "kek_unavailable",
      "SWARM_CLOUD_KEK_ID does not match active_kek_id in SWARM_CLOUD_KEK_RING_JSON.",
    );
  }
  if (!Array.isArray(doc.keks) || doc.keks.length < 1 || doc.keks.length > CLOUD_KEK_RING_MAX_ENTRIES) {
    throw new CloudRecordV2Error("kek_unavailable", "SWARM_CLOUD_KEK_RING_JSON keks array is invalid.");
  }
  const decodedBuffers: Uint8Array[] = [];
  try {
    const entries: CloudKekRingEntry[] = [];
    for (const rawEntry of doc.keks) {
      const obj = assertStrictObject(rawEntry, KEK_RING_ENTRY_ALLOWED_KEYS, KEK_RING_ENTRY_REQUIRED_KEYS);
      const kekId = requireNonEmptyBoundedUtf8(obj.kek_id, "kek_id");
      const status = obj.status === undefined ? undefined : obj.status;
      if (status !== undefined && status !== "active" && status !== "decrypt_only") {
        throw new CloudRecordV2Error("kek_unavailable", `Invalid KEK ring entry status for "${kekId}".`);
      }
      const kekBytes = decodeCloudBase64Url(obj.kek_b64url, {
        exactBytes: CLOUD_AES_256_KEY_BYTES,
        fieldName: `SWARM_CLOUD_KEK_RING_JSON[${kekId}]`,
      });
      decodedBuffers.push(kekBytes);
      entries.push({ kekId, kekBytes, ...(status !== undefined ? { status } : {}) });
    }
    return {
      activeKekId,
      provider: createMultiKekRingCloudKekProvider({ activeKekId, entries }),
    };
  } finally {
    zeroCloudBytes(...decodedBuffers);
  }
}

export function resolveCloudEncryptionV2ConfigFromEnv(
  getEnv: (name: string) => string | undefined,
  options?: ResolveCloudEncryptionV2EnvOptions,
): {
  readonly flags: CloudEncryptionV2FeatureFlags;
  readonly kekProvider: CloudKekProvider | null;
} {
  const readV2Enabled = getEnv(SWARM_CLOUD_ENCRYPTION_V2_READ_ENV) === "1";
  const writeV2Enabled = getEnv(SWARM_CLOUD_ENCRYPTION_V2_WRITE_ENV) === "1";
  const envKekId = getEnv(SWARM_CLOUD_KEK_ID_ENV)?.trim() || null;
  const kekB64 = getEnv(SWARM_CLOUD_KEK_B64URL_ENV)?.trim() || null;
  const kekRingJson = getEnv(SWARM_CLOUD_KEK_RING_JSON_ENV)?.trim() || null;
  const kmsUrl = getEnv(SWARM_CLOUD_KMS_URL_ENV)?.trim() || null;
  const kmsAuthToken = getEnv(SWARM_CLOUD_KMS_AUTH_TOKEN_ENV)?.trim() || null;

  const hasKms = kmsUrl !== null || kmsAuthToken !== null;
  const hasRing = kekRingJson !== null;
  const hasSingle = kekB64 !== null;
  const configuredSources = (hasKms ? 1 : 0) + (hasRing ? 1 : 0) + (hasSingle ? 1 : 0);

  if (configuredSources > 1) {
    throw new CloudRecordV2Error(
      "kek_unavailable",
      "Conflicting cloud KEK custody configuration: configure exactly one of KMS, KEK ring, or single KEK.",
    );
  }

  if (hasKms) {
    if (!kmsUrl || !kmsAuthToken || !envKekId) {
      throw new CloudRecordV2Error(
        "kek_unavailable",
        "Cloud KMS custody requires SWARM_CLOUD_KMS_URL, SWARM_CLOUD_KMS_AUTH_TOKEN, and SWARM_CLOUD_KEK_ID.",
      );
    }
    const kekProvider = createRemoteKmsCloudKekProvider({
      kmsUrl,
      authToken: kmsAuthToken,
      activeKekId: envKekId,
      fetchImpl: options?.fetchImpl,
      timeoutMs: options?.timeoutMs,
      allowInsecureLoopback: options?.allowInsecureLoopback ?? (getEnv("SWARM_ENV") === "test"),
    });
    return {
      flags: { readV2Enabled, writeV2Enabled, kekId: envKekId, custodyMode: "kms" },
      kekProvider,
    };
  }

  if (hasRing) {
    const parsedRing = parseCloudKekRingJson(kekRingJson!, envKekId);
    return {
      flags: { readV2Enabled, writeV2Enabled, kekId: parsedRing.activeKekId, custodyMode: "kek_ring" },
      kekProvider: parsedRing.provider,
    };
  }

  if (hasSingle) {
    if (!envKekId) {
      throw new CloudRecordV2Error(
        "kek_unavailable",
        "SWARM_CLOUD_KEK_B64URL requires SWARM_CLOUD_KEK_ID.",
      );
    }
    const kekBytes = decodeCloudBase64Url(kekB64!, {
      exactBytes: CLOUD_AES_256_KEY_BYTES,
      fieldName: SWARM_CLOUD_KEK_B64URL_ENV,
    });
    try {
      const kekProvider = createSymmetricCloudKekProvider({ kekId: envKekId, kekBytes });
      return {
        flags: { readV2Enabled, writeV2Enabled, kekId: envKekId, custodyMode: "single_kek" },
        kekProvider,
      };
    } finally {
      zeroCloudBytes(kekBytes);
    }
  }

  return {
    flags: { readV2Enabled, writeV2Enabled, kekId: envKekId, custodyMode: "none" },
    kekProvider: null,
  };
}

/**
 * Enforce monotonic cutover invariant: once a workspace is in `v2_ciphertext_only`,
 * restoring plaintext writes (`v1`) is permanently forbidden.
 */
export function assertWorkspaceWriteVersionAllowed(
  workspaceMode: WorkspaceEncryptionMode,
  requestedEncryptionVersion: 1 | 2,
  globalWriteV2Enabled: boolean,
): void {
  if (workspaceMode === "v2_ciphertext_only" && requestedEncryptionVersion === 1) {
    throw new CloudRecordV2Error(
      "plaintext_write_forbidden_after_cutover",
      "Plaintext writes are permanently disabled after workspace v2 ciphertext cutover.",
    );
  }
  if (requestedEncryptionVersion === 2 && !globalWriteV2Enabled) {
    throw new CloudRecordV2Error(
      "invalid_field",
      "Cloud v2 ciphertext writes are dark and require explicit opt-in.",
    );
  }
}

export type WorkspaceAclAuthorizer = (params: {
  readonly workspaceId: string;
  readonly actorId: string;
  readonly action: "read" | "write";
  readonly table: string;
  readonly recordId: string;
}) => Promise<boolean> | boolean;

export interface VersionedCloudColumnRow {
  readonly workspace_id: string;
  readonly record_id: string;
  readonly content_encryption_version: 1 | 2;
  readonly content_data_revision: CloudU64Input;
  readonly plaintext_value: string | null;
  readonly ciphertext_envelope_v2: CloudRecordEnvelopeV2 | null;
}

/**
 * Authorized version-aware reader and writer enforcing workspace membership & ACL checks
 * STRICTLY BEFORE any DEK unwrap or decryption call.
 */
export class AuthorizedCloudContentServiceV2 {
  private readonly ring: WorkspaceDekRingV2;
  private readonly authorize: WorkspaceAclAuthorizer;
  private readonly onDecryptAttempt?: () => void;

  constructor(options: {
    readonly ring: WorkspaceDekRingV2;
    readonly authorize: WorkspaceAclAuthorizer;
    readonly onDecryptAttempt?: () => void;
  }) {
    this.ring = options.ring;
    this.authorize = options.authorize;
    this.onDecryptAttempt = options.onDecryptAttempt;
  }

  private async enforceAcl(params: {
    readonly workspaceId: string;
    readonly actorId: string;
    readonly action: "read" | "write";
    readonly table: string;
    readonly recordId: string;
  }): Promise<void> {
    let allowed = false;
    try {
      allowed = Boolean(await this.authorize(params));
    } catch {
      throw new CloudRecordV2Error("unauthorized", "Workspace ACL check failed before cryptographic operation.");
    }
    if (!allowed) {
      throw new CloudRecordV2Error("unauthorized", "Caller is not authorized for this workspace record.");
    }
  }

  /**
   * Transparently read a v1 plaintext or v2 ciphertext column ONLY after workspace ACL passes.
   */
  async readTextColumn(params: {
    readonly actorId: string;
    readonly table: string;
    readonly column: string;
    readonly row: VersionedCloudColumnRow;
  }): Promise<string> {
    await this.enforceAcl({
      workspaceId: params.row.workspace_id,
      actorId: params.actorId,
      action: "read",
      table: params.table,
      recordId: params.row.record_id,
    });

    if (params.row.content_encryption_version === 1) {
      if (typeof params.row.plaintext_value !== "string") {
        throw new CloudRecordV2Error("invalid_envelope", "v1 plaintext row is missing plaintext value.");
      }
      return params.row.plaintext_value;
    }

    if (params.row.content_encryption_version !== 2 || !params.row.ciphertext_envelope_v2) {
      throw new CloudRecordV2Error("invalid_envelope", "v2 encrypted row is missing ciphertext envelope.");
    }

    return await decryptCloudRecordTextV2(
      this.ring,
      {
        workspace_id: params.row.workspace_id,
        table: params.table,
        record_id: params.row.record_id,
        column: params.column,
        data_revision: params.row.content_data_revision,
      },
      params.row.ciphertext_envelope_v2,
      { onDecryptAttempt: this.onDecryptAttempt },
    );
  }

  /**
   * Authorized file object decrypt: enforces ACL strictly BEFORE unwrapping workspace/file DEKs.
   */
  async readFileObject(params: {
    readonly actorId: string;
    readonly identity: CloudFileIdentityV2;
    readonly manifest: CloudFileManifestV2;
    readonly encryptedChunks: readonly Uint8Array[];
    readonly filenameDataRevision?: CloudU64Input;
  }): Promise<{ readonly plaintextBytes: Uint8Array<ArrayBuffer>; readonly filename?: string }> {
    await this.enforceAcl({
      workspaceId: params.identity.workspace_id,
      actorId: params.actorId,
      action: "read",
      table: "swarm.file_versions",
      recordId: params.identity.version_id,
    });
    return await decryptCloudFileObjectV2(
      this.ring,
      params.identity,
      params.manifest,
      params.encryptedChunks,
      {
        filenameDataRevision: params.filenameDataRevision,
        onDecryptAttempt: this.onDecryptAttempt,
      },
    );
  }
}

/* ---------------- Resumable CAS Backfill Runner ---------------- */

export interface BackfillCandidateRowV1 {
  readonly workspace_id: string;
  readonly record_id: string;
  readonly content_encryption_version: 1 | 2;
  readonly content_data_revision: bigint;
  /** Map of column name -> plaintext string currently stored in v1 row. */
  readonly columns: Readonly<Record<string, string>>;
  /** Optional encrypted column envelopes already stored (if Stage 1 ran before). */
  readonly envelopes_v2?: Readonly<Record<string, CloudRecordEnvelopeV2>> | null;
  readonly plaintext_purged: boolean;
}

export interface BackfillTableAdapter {
  readonly table: string;
  listBatch(params: {
    readonly workspaceId: string;
    readonly afterRecordId: string | null;
    readonly limit: number;
  }): Promise<readonly BackfillCandidateRowV1[]>;
  /**
   * Compare-And-Swap Stage 1: attach v2 envelopes and bump `content_data_revision` to
   * `expectedDataRevision + 1` ONLY if the row still matches `(expectedVersion = 1, expectedDataRevision)`.
   */
  casAttachCiphertext(params: {
    readonly workspaceId: string;
    readonly recordId: string;
    readonly expectedDataRevision: bigint;
    readonly nextDataRevision: bigint;
    readonly envelopes: Readonly<Record<string, CloudRecordEnvelopeV2>>;
  }): Promise<{ readonly applied: boolean }>;
  /** Re-read the persisted row after CAS Stage 1 to verify decrypt/read parity. */
  readRowById(workspaceId: string, recordId: string): Promise<BackfillCandidateRowV1 | null>;
  /**
   * Compare-And-Swap Stage 2: purge plaintext copies (replace with redacted sentinel,
   * null cached previews / FTS vectors) ONLY after verified decrypt/read parity succeeds.
   */
  casPurgePlaintext(params: {
    readonly workspaceId: string;
    readonly recordId: string;
    readonly expectedDataRevision: bigint;
    readonly redactedSentinel: typeof CLOUD_REDACTED_PLAINTEXT_SENTINEL;
  }): Promise<{ readonly applied: boolean }>;
}

export interface CloudBackfillCursor {
  readonly afterRecordId: string | null;
  readonly batchesRun: number;
  readonly encryptedCount: number;
  readonly verifiedCount: number;
  readonly purgedCount: number;
  readonly skippedAlreadyPurgedCount: number;
  readonly conflictCount: number;
  readonly done: boolean;
}

/**
 * Resumable Compare-And-Swap backfill runner:
 * - Processes v1 rows in bounded batches with durable cursor state.
 * - Uses CAS conditioned on `(version = 1, expectedDataRevision)` so concurrent updates
 *   never get clobbered.
 * - Performs mandatory verified decrypt/read parity BEFORE purging plaintext copies.
 * - Idempotent across restarts and retries; never restores plaintext once purged.
 */
export async function runResumableCloudBackfillBatchV2(options: {
  readonly ring: WorkspaceDekRingV2;
  readonly workspaceId: string;
  readonly adapter: BackfillTableAdapter;
  readonly cursor?: Partial<CloudBackfillCursor>;
  readonly batchSize?: number;
}): Promise<CloudBackfillCursor> {
  const batchSize = options.batchSize ?? 50;
  let afterRecordId = options.cursor?.afterRecordId ?? null;
  let batchesRun = options.cursor?.batchesRun ?? 0;
  let encryptedCount = options.cursor?.encryptedCount ?? 0;
  let verifiedCount = options.cursor?.verifiedCount ?? 0;
  let purgedCount = options.cursor?.purgedCount ?? 0;
  let skippedAlreadyPurgedCount = options.cursor?.skippedAlreadyPurgedCount ?? 0;
  let conflictCount = options.cursor?.conflictCount ?? 0;

  const batch = await options.adapter.listBatch({
    workspaceId: options.workspaceId,
    afterRecordId,
    limit: batchSize,
  });
  batchesRun += 1;

  if (batch.length === 0) {
    return {
      afterRecordId,
      batchesRun,
      encryptedCount,
      verifiedCount,
      purgedCount,
      skippedAlreadyPurgedCount,
      conflictCount,
      done: true,
    };
  }

  for (const row of batch) {
    afterRecordId = row.record_id;
    if (row.workspace_id !== options.workspaceId) {
      throw new CloudRecordV2Error("aad_mismatch", "Backfill batch returned row from another workspace.");
    }
    if (row.content_encryption_version === 2 && row.plaintext_purged) {
      skippedAlreadyPurgedCount += 1;
      continue;
    }

    const originalColumns = { ...row.columns };
    let targetRevision = row.content_data_revision;

    // Stage 1: encrypt and CAS-attach ciphertext envelopes if still v1.
    if (row.content_encryption_version === 1) {
      const nextRevision = row.content_data_revision + 1n;
      const envelopes: Record<string, CloudRecordEnvelopeV2> = {};
      for (const [colName, plainVal] of Object.entries(originalColumns)) {
        const enc = await encryptCloudRecordTextV2(
          options.ring,
          {
            workspace_id: options.workspaceId,
            table: options.adapter.table,
            record_id: row.record_id,
            column: colName,
            data_revision: nextRevision,
          },
          plainVal,
        );
        envelopes[colName] = enc.envelope;
      }

      const cas = await options.adapter.casAttachCiphertext({
        workspaceId: options.workspaceId,
        recordId: row.record_id,
        expectedDataRevision: row.content_data_revision,
        nextDataRevision: nextRevision,
        envelopes,
      });
      if (!cas.applied) {
        conflictCount += 1;
        continue;
      }
      encryptedCount += 1;
      targetRevision = nextRevision;
    }

    // Stage 2: mandatory verified decrypt/read parity check BEFORE touching plaintext copy.
    const persisted = await options.adapter.readRowById(options.workspaceId, row.record_id);
    if (!persisted || persisted.content_encryption_version !== 2 || !persisted.envelopes_v2) {
      throw new CloudRecordV2Error(
        "backfill_parity_failed",
        `Persisted v2 ciphertext missing during backfill verification for ${row.record_id}.`,
      );
    }
    for (const [colName, expectedPlain] of Object.entries(originalColumns)) {
      const env = persisted.envelopes_v2[colName];
      if (!env) {
        throw new CloudRecordV2Error(
          "backfill_parity_failed",
          `Missing v2 envelope for column ${colName} during backfill verification.`,
        );
      }
      const decrypted = await decryptCloudRecordTextV2(
        options.ring,
        {
          workspace_id: options.workspaceId,
          table: options.adapter.table,
          record_id: row.record_id,
          column: colName,
          data_revision: persisted.content_data_revision,
        },
        env,
      );
      if (decrypted !== expectedPlain) {
        throw new CloudRecordV2Error(
          "backfill_parity_failed",
          `Decrypt parity mismatch for ${options.adapter.table}.${colName} (${row.record_id}); plaintext NOT purged.`,
        );
      }
    }
    verifiedCount += 1;

    // Stage 3: purge plaintext ONLY after 100% decrypt parity succeeded.
    const purgeRes = await options.adapter.casPurgePlaintext({
      workspaceId: options.workspaceId,
      recordId: row.record_id,
      expectedDataRevision: targetRevision,
      redactedSentinel: CLOUD_REDACTED_PLAINTEXT_SENTINEL,
    });
    if (!purgeRes.applied) {
      conflictCount += 1;
      continue;
    }
    purgedCount += 1;
  }

  return {
    afterRecordId,
    batchesRun,
    encryptedCount,
    verifiedCount,
    purgedCount,
    skippedAlreadyPurgedCount,
    conflictCount,
    done: batch.length < batchSize,
  };
}
