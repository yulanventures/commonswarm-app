/**
 * PQC Slice B: Dark Owner Relay End-to-End Session v2 (`cs-relay-v1` v2 encrypted record).
 *
 * Browser-safe shared protocol module (zero `node:*`, `Buffer`, or `localStorage` dependencies)
 * used by HostBroker (Node), Web (Vite), Desktop (Electron), Mobile (Hermes), and Edge (Deno).
 *
 * Security invariants:
 * - Distinct v2 wire frame types (`RelayHelloV2`, `RelayHelloAckV2`, `RelayRecordV2`) with
 *   separate strict v2 parsers, closed key sets, canonical unpadded base64url, decimal u64
 *   strings, and closed suite/version/direction/outer_type enums.
 * - Rejects duplicate JSON keys, unknown fields, malformed encodings, and oversize frames
 *   BEFORE any cryptographic operation or buffer allocation.
 * - Ephemeral X-Wing draft-11 handshake authenticated with Slice C hybrid signatures at both
 *   endpoints (`commonswarm-relay-pq-client-v2` and `commonswarm-relay-pq-server-v2`).
 * - Single-use challenge consumption (`session_id` and `client_random`), 5-second pending
 *   handshake deadline, bounded pending/active session capacity, 0-RTT and resumption disabled.
 * - Mandatory mutual encrypted Finished at `seq = 0` with exact 48-byte `th` plaintext before
 *   any application data is sent or accepted.
 * - Four disjoint HKDF-SHA-384 labels (`commonswarm-relay-v2/{c2s,s2c}/{key,nonce}`), 12-byte
 *   nonces `prefix(4B) || u64be(seq)`, exact `nextSeq` on ordered sockets, full LP AAD binding.
 * - Rekey/fresh session trigger on reconnect, 15 minutes, 2^20 records, or 1 GiB per direction
 *   (whichever comes first). Never reuses a nonce.
 * - 32 KiB plaintext chunk ceiling, serialized UTF-8 byte checks before enqueue against
 *   negotiated cap, hard 64 KiB frame cap, and hard 48 KiB payload cap, with cumulative stream
 *   and queue bounds checked before allocation.
 * - Fail-closed close and secret zeroing on seq gaps, duplicates, AEAD failures, AAD/routing
 *   mismatches, epoch changes, or live authority/revocation failures.
 */
import {
  PQ_AES_256_GCM_TAG_BYTES,
  PQ_ED25519_PUBLIC_KEY_BYTES,
  PQ_KEM_SUITES_V2,
  PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
  PQ_ML_DSA_65_SECRET_KEY_BYTES,
  PQ_P256_PUBLIC_KEY_BYTES,
  PQ_PROTOCOL_VERSION_V2,
  PQ_RELAY_DIRECTIONS_V2,
  PQ_RELAY_RANDOM_BYTES,
  PQ_RELAY_SESSION_ID_BYTES,
  PQ_SHA384_BYTES,
  PQ_XWING_CIPHERTEXT_BYTES,
  PQ_XWING_PUBLIC_KEY_BYTES,
  PQ_XWING_SECRET_KEY_BYTES,
  PqCryptoError,
  assertStrictObjectKeys,
  buildRelayClientHelloV2Preimage,
  buildRelayRecordV2Aad,
  buildRelayRecordV2Nonce,
  buildRelayServerHelloV2Preimage,
  computeRelayHandshakeV2TranscriptHash,
  deriveRelaySessionV2Keys,
  encodeHybridSignatureCarrierV2,
  formatStrictU64Decimal,
  isPqKemSuiteV2,
  isPqRelayDirectionV2,
  isPqSigSuiteAllowedForRolePolicy,
  isPqVersionV2,
  normalizePqU64,
  parseHybridSignatureCarrierV2Object,
  parseStrictJsonObject,
  parseStrictU64Decimal,
  pqAes256GcmDecrypt,
  pqAes256GcmEncrypt,
  pqAssertWellFormedUnicode,
  pqComputeHybridKeyFingerprint,
  pqConcatBytes,
  pqConstantTimeEqual,
  pqDecodeBase64Url,
  pqEncodeBase64Url,
  pqSignHybrid,
  pqToArrayBufferBytes,
  pqUtf8Encode,
  pqValidateXWingPublicKey,
  pqVerifyHybrid,
  pqZeroBytes,
  webCryptoPqProvider,
  xwingDecapsulate,
  xwingEncapsulate,
  xwingGenerateKeyPair,
  type PqCryptoProvider,
  type PqHybridPublicKey,
  type PqHybridSignature,
  type PqHybridSignatureCarrierV2,
  type PqKemSuiteV2,
  type PqRelayDirectionV2,
  type PqSigSuiteV2,
  type RelayClientHelloV2Params,
  type RelayServerHelloV2Params,
} from "./pq-crypto.js";

/* ---------------- Constants & Hard Spec Ceilings ---------------- */

export const RELAY_E2EE_V2_PROTOCOL_VERSION = PQ_PROTOCOL_VERSION_V2;
export const RELAY_E2EE_V2_DEFAULT_SUITE: PqKemSuiteV2 = PQ_KEM_SUITES_V2[0];
export const RELAY_E2EE_V2_CAPABILITY = "relay_e2ee_v2" as const;
export const RELAY_STOCK_CAPABILITY = "scoped_stock_v1" as const;

export const RELAY_E2EE_V2_HANDSHAKE_TIMEOUT_MS = 5_000 as const; // 5 s hard pending handshake ceiling
export const RELAY_E2EE_V2_MAX_SESSION_AGE_MS = 15 * 60 * 1000; // 15 minutes
export const RELAY_E2EE_V2_MAX_RECORDS_PER_DIRECTION = 1_048_576 as const; // 2^20 records
export const RELAY_E2EE_V2_MAX_BYTES_PER_DIRECTION = 1_073_741_824 as const; // 1 GiB (2^30 bytes)

export const RELAY_E2EE_V2_MAX_PLAINTEXT_CHUNK_BYTES = 32_768 as const; // 32 KiB plaintext chunk ceiling
export const RELAY_E2EE_V2_HARD_MAX_PAYLOAD_BYTES = 49_152 as const; // 48 KiB serialized ciphertext payload ceiling
export const RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES = 65_536 as const; // 64 KiB hard WebSocket frame ceiling
export const RELAY_E2EE_V2_MAX_CIPHERTEXT_DECODED_BYTES =
  RELAY_E2EE_V2_MAX_PLAINTEXT_CHUNK_BYTES + PQ_AES_256_GCM_TAG_BYTES; // 32,784 bytes
export const RELAY_E2EE_V2_MAX_CIPHERTEXT_B64U_BYTES = 43_712 as const; // ceil(32784 * 4 / 3)
export const RELAY_E2EE_V2_FINISHED_CIPHERTEXT_DECODED_BYTES =
  PQ_SHA384_BYTES + PQ_AES_256_GCM_TAG_BYTES; // 64 bytes
export const RELAY_E2EE_V2_MAX_DM_IMAGE_RAW_BYTES_PER_CHUNK = 24_000 as const; // 32,000 B base64 + JSON <= 32 KiB plaintext

export const RELAY_E2EE_V2_DEFAULT_MAX_REASSEMBLY_BYTES = 524_288 as const; // 512 KiB inbound snapshot/envelope cap
export const RELAY_E2EE_V2_DEFAULT_MAX_CONCURRENT_STREAMS = 8 as const;
export const RELAY_E2EE_V2_DEFAULT_MAX_CHUNKS_PER_STREAM = 320 as const;
export const RELAY_E2EE_V2_DEFAULT_MAX_PENDING_HANDSHAKES = 16 as const;
export const RELAY_E2EE_V2_DEFAULT_MAX_ACTIVE_SESSIONS = 128 as const;
export const RELAY_E2EE_V2_DEFAULT_CHALLENGE_CACHE_TTL_MS = 20 * 60 * 1000;
export const RELAY_E2EE_V2_DEFAULT_CHALLENGE_CACHE_MAX_ENTRIES = 4_096 as const;

export const PQ_RELAY_RECORD_OUTER_TYPES_V2 = Object.freeze(["finished", "app", "chunk"] as const);
export type PqRelayRecordOuterTypeV2 = (typeof PQ_RELAY_RECORD_OUTER_TYPES_V2)[number];

export const RELAY_V2_WIRE_FRAME_TYPES = Object.freeze([
  "RelayHelloV2",
  "RelayHelloAckV2",
  "RelayRecordV2",
] as const);
export type RelayV2WireFrameType = (typeof RELAY_V2_WIRE_FRAME_TYPES)[number];

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const SAFE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/u;
const SHA384_HEX_RE = /^[0-9a-f]{96}$/;
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

/* ---------------- Typed Errors ---------------- */

export type RelayE2eeV2ErrorCode =
  | "invalid_wire_frame"
  | "oversize_frame"
  | "oversize_payload"
  | "oversize_chunk"
  | "handshake_timeout"
  | "challenge_replayed"
  | "authority_rejected"
  | "pin_mismatch"
  | "routing_mismatch"
  | "pre_finished_record"
  | "finished_mismatch"
  | "seq_mismatch"
  | "direction_mismatch"
  | "aead_failed"
  | "rekey_required"
  | "session_closed"
  | "stream_limit_exceeded"
  | "reassembly_limit_exceeded"
  | "capacity_exceeded"
  | "protocol_downgrade_refused";

export class RelayE2eeV2Error extends Error {
  readonly code: RelayE2eeV2ErrorCode;
  readonly closeCode: number;

  constructor(code: RelayE2eeV2ErrorCode, message: string, closeCode = 1008) {
    super(message);
    this.name = "RelayE2eeV2Error";
    this.code = code;
    this.closeCode = closeCode;
  }
}

/* ---------------- Strict Wire Schemas ---------------- */

export interface RelayClientHelloV2WireFrame {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly type: "RelayHelloV2";
  readonly lane: "owner";
  readonly suite: PqKemSuiteV2;
  readonly owner_user_id: string;
  readonly workspace_id: string;
  readonly device_id: string;
  readonly device_generation: string;
  readonly control_key_epoch: string;
  readonly binding_id: string;
  readonly binding_epoch: string;
  readonly session_id: string;
  readonly client_key_id: string;
  readonly device_key_id: string;
  readonly client_random: string;
  readonly client_ephemeral_xwing_pk: string;
  readonly signature: PqHybridSignatureCarrierV2;
}

export interface RelayServerHelloV2WireFrame {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly type: "RelayHelloAckV2";
  readonly lane: "owner";
  readonly suite: PqKemSuiteV2;
  readonly device_id: string;
  readonly device_generation: string;
  readonly control_key_epoch: string;
  readonly binding_id: string;
  readonly binding_epoch: string;
  readonly session_id: string;
  readonly server_random: string;
  readonly kem_ct: string;
  readonly signature: PqHybridSignatureCarrierV2;
}

export interface RelayRecordV2WireFrame {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly type: "RelayRecordV2";
  readonly lane: "owner";
  readonly device_id: string;
  readonly device_generation: string;
  readonly control_key_epoch: string;
  readonly binding_id: string;
  readonly binding_epoch: string;
  readonly session_id: string;
  readonly direction: PqRelayDirectionV2;
  readonly seq: string;
  readonly outer_type: PqRelayRecordOuterTypeV2;
  readonly stream_id?: string;
  readonly chunk_index?: string;
  readonly chunk_total?: string;
  readonly ciphertext: string;
}

export type AnyRelayV2WireFrame =
  | RelayClientHelloV2WireFrame
  | RelayServerHelloV2WireFrame
  | RelayRecordV2WireFrame;

export interface RelayE2eeV2RoutingContext {
  readonly suite: PqKemSuiteV2;
  readonly owner_user_id: string;
  readonly workspace_id: string;
  readonly device_id: string;
  readonly device_generation: bigint;
  readonly control_key_epoch: bigint;
  readonly binding_id: string;
  readonly binding_epoch: bigint;
  readonly session_id: string;
  readonly session_id_bytes: Uint8Array<ArrayBuffer>;
  readonly client_key_id: string;
  readonly device_key_id: string;
}

export interface DecodedRelayClientHelloV2 {
  readonly wireFrame: RelayClientHelloV2WireFrame;
  readonly params: RelayClientHelloV2Params;
  readonly routing: RelayE2eeV2RoutingContext;
  readonly signature: PqHybridSignature;
}

export interface DecodedRelayServerHelloV2 {
  readonly wireFrame: RelayServerHelloV2WireFrame;
  readonly suite: PqKemSuiteV2;
  readonly device_id: string;
  readonly device_generation: bigint;
  readonly control_key_epoch: bigint;
  readonly binding_id: string;
  readonly binding_epoch: bigint;
  readonly session_id: string;
  readonly session_id_bytes: Uint8Array<ArrayBuffer>;
  readonly server_random: Uint8Array<ArrayBuffer>;
  readonly kem_ct: Uint8Array<ArrayBuffer>;
  readonly signature: PqHybridSignature;
}

export interface DecodedRelayRecordV2 {
  readonly wireFrame: RelayRecordV2WireFrame;
  readonly device_id: string;
  readonly device_generation: bigint;
  readonly control_key_epoch: bigint;
  readonly binding_id: string;
  readonly binding_epoch: bigint;
  readonly session_id: string;
  readonly session_id_bytes: Uint8Array<ArrayBuffer>;
  readonly direction: PqRelayDirectionV2;
  readonly seq: bigint;
  readonly outer_type: PqRelayRecordOuterTypeV2;
  readonly stream_id?: string;
  readonly chunk_index?: bigint;
  readonly chunk_total?: bigint;
  readonly ciphertext: Uint8Array<ArrayBuffer>;
  readonly serializedBytes: number;
}

const CLIENT_HELLO_V2_KEYS: ReadonlySet<string> = new Set([
  "v",
  "type",
  "lane",
  "suite",
  "owner_user_id",
  "workspace_id",
  "device_id",
  "device_generation",
  "control_key_epoch",
  "binding_id",
  "binding_epoch",
  "session_id",
  "client_key_id",
  "device_key_id",
  "client_random",
  "client_ephemeral_xwing_pk",
  "signature",
]);

const SERVER_HELLO_V2_KEYS: ReadonlySet<string> = new Set([
  "v",
  "type",
  "lane",
  "suite",
  "device_id",
  "device_generation",
  "control_key_epoch",
  "binding_id",
  "binding_epoch",
  "session_id",
  "server_random",
  "kem_ct",
  "signature",
]);

const RECORD_V2_REQUIRED_KEYS: ReadonlySet<string> = new Set([
  "v",
  "type",
  "lane",
  "device_id",
  "device_generation",
  "control_key_epoch",
  "binding_id",
  "binding_epoch",
  "session_id",
  "direction",
  "seq",
  "outer_type",
  "ciphertext",
]);

const RECORD_V2_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  ...RECORD_V2_REQUIRED_KEYS,
  "stream_id",
  "chunk_index",
  "chunk_total",
]);

/* ---------------- Limits & Validation Helpers ---------------- */

export interface RelayE2eeV2SessionLimits {
  readonly handshakeTimeoutMs: number;
  readonly maxSessionAgeMs: number;
  readonly maxRecordsPerDirection: number;
  readonly maxBytesPerDirection: number;
  readonly maxPlaintextChunkBytes: number;
  readonly maxPayloadBytes: number;
  readonly maxFrameBytes: number;
  readonly maxInboundReassemblyBytes: number;
  readonly maxConcurrentStreams: number;
  readonly maxChunksPerStream: number;
}

function clampPositiveInt(value: number | undefined, fallback: number, hardMax: number, min = 1): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < min) {
    throw new RelayE2eeV2Error("invalid_wire_frame", `Limit must be an integer >= ${min}.`);
  }
  return Math.min(value, hardMax);
}

/**
 * Resolve effective session limits, strictly clamping every negotiated or test limit so it
 * can NEVER exceed the specification's hard security ceilings.
 */
export function resolveRelayE2eeV2Limits(
  overrides?: Partial<RelayE2eeV2SessionLimits>,
): RelayE2eeV2SessionLimits {
  const maxFrameBytes = clampPositiveInt(
    overrides?.maxFrameBytes,
    RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
    RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
    1_024,
  );
  const maxPayloadCapFromFrame = Math.min(RELAY_E2EE_V2_HARD_MAX_PAYLOAD_BYTES, Math.max(512, maxFrameBytes - 512));
  const maxPayloadBytes = clampPositiveInt(
    overrides?.maxPayloadBytes,
    Math.min(RELAY_E2EE_V2_HARD_MAX_PAYLOAD_BYTES, maxPayloadCapFromFrame),
    maxPayloadCapFromFrame,
    128,
  );
  const maxPlaintextChunkBytes = clampPositiveInt(
    overrides?.maxPlaintextChunkBytes,
    RELAY_E2EE_V2_MAX_PLAINTEXT_CHUNK_BYTES,
    RELAY_E2EE_V2_MAX_PLAINTEXT_CHUNK_BYTES,
    64,
  );

  return Object.freeze({
    handshakeTimeoutMs: clampPositiveInt(
      overrides?.handshakeTimeoutMs,
      RELAY_E2EE_V2_HANDSHAKE_TIMEOUT_MS,
      RELAY_E2EE_V2_HANDSHAKE_TIMEOUT_MS,
      10,
    ),
    maxSessionAgeMs: clampPositiveInt(
      overrides?.maxSessionAgeMs,
      RELAY_E2EE_V2_MAX_SESSION_AGE_MS,
      RELAY_E2EE_V2_MAX_SESSION_AGE_MS,
      10,
    ),
    maxRecordsPerDirection: clampPositiveInt(
      overrides?.maxRecordsPerDirection,
      RELAY_E2EE_V2_MAX_RECORDS_PER_DIRECTION,
      RELAY_E2EE_V2_MAX_RECORDS_PER_DIRECTION,
      2,
    ),
    maxBytesPerDirection: clampPositiveInt(
      overrides?.maxBytesPerDirection,
      RELAY_E2EE_V2_MAX_BYTES_PER_DIRECTION,
      RELAY_E2EE_V2_MAX_BYTES_PER_DIRECTION,
      64,
    ),
    maxPlaintextChunkBytes,
    maxPayloadBytes,
    maxFrameBytes,
    maxInboundReassemblyBytes: clampPositiveInt(
      overrides?.maxInboundReassemblyBytes,
      RELAY_E2EE_V2_DEFAULT_MAX_REASSEMBLY_BYTES,
      10_485_760,
      1_024,
    ),
    maxConcurrentStreams: clampPositiveInt(
      overrides?.maxConcurrentStreams,
      RELAY_E2EE_V2_DEFAULT_MAX_CONCURRENT_STREAMS,
      64,
      1,
    ),
    maxChunksPerStream: clampPositiveInt(
      overrides?.maxChunksPerStream,
      RELAY_E2EE_V2_DEFAULT_MAX_CHUNKS_PER_STREAM,
      1_024,
      1,
    ),
  });
}

export type RelayRekeyTriggerReason =
  | "session_age_exceeded"
  | "record_limit_exceeded"
  | "byte_limit_exceeded";

export interface RelayRekeyThresholdCheckResult {
  readonly required: boolean;
  readonly reason?: RelayRekeyTriggerReason;
}

/**
 * Pure threshold evaluator for Section B rekey/fresh-session rules:
 * 15 minutes, 2^20 records, or 1 GiB per direction, whichever comes first.
 */
export function evaluateRelayE2eeV2RekeyThresholds(params: {
  readonly establishedAtMs: number;
  readonly nowMs: number;
  readonly directionRecords: number;
  readonly directionBytes: number;
  readonly nextRecords?: number;
  readonly nextBytes?: number;
  readonly limits?: RelayE2eeV2SessionLimits;
}): RelayRekeyThresholdCheckResult {
  const limits = params.limits ?? resolveRelayE2eeV2Limits();
  if (params.nowMs - params.establishedAtMs >= limits.maxSessionAgeMs) {
    return { required: true, reason: "session_age_exceeded" };
  }
  const addRecords = params.nextRecords ?? 0;
  if (params.directionRecords + addRecords > limits.maxRecordsPerDirection) {
    return { required: true, reason: "record_limit_exceeded" };
  }
  const addBytes = params.nextBytes ?? 0;
  if (params.directionBytes + addBytes > limits.maxBytesPerDirection) {
    return { required: true, reason: "byte_limit_exceeded" };
  }
  return { required: false };
}

export function isPqRelayRecordOuterTypeV2(value: unknown): value is PqRelayRecordOuterTypeV2 {
  return (
    typeof value === "string" &&
    (PQ_RELAY_RECORD_OUTER_TYPES_V2 as readonly string[]).includes(value)
  );
}

export type RelayOwnerFrameClassification =
  | "RelayHelloV2"
  | "RelayHelloAckV2"
  | "RelayRecordV2"
  | "v1"
  | "invalid";

const RELAY_V1_OWNER_TYPES: ReadonlySet<string> = new Set([
  "ThreadSnapshot",
  "ThreadDelta",
  "ChunkFrame",
  "ChunkAck",
  "OwnerCommand",
  "DesktopOwnerCommand",
  "CommandAck",
  "PendingRequestResolved",
  "hello",
  "hello_ack",
]);

/**
 * Strictly classify an owner-lane frame into its exact v2 wire type vs legacy v1 vs invalid.
 * Prevents schema mixing or version conflation.
 */
export function classifyRelayOwnerFrameV2(candidate: unknown): RelayOwnerFrameClassification {
  if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
    return "invalid";
  }
  const obj = candidate as Record<string, unknown>;
  const type = obj.type;
  if (typeof type !== "string") return "invalid";
  if (type === "RelayHelloV2" || type === "RelayHelloAckV2" || type === "RelayRecordV2") {
    return obj.v === PQ_PROTOCOL_VERSION_V2 && obj.lane === "owner" ? type : "invalid";
  }
  if (RELAY_V1_OWNER_TYPES.has(type)) {
    if ("v" in obj && obj.v !== undefined && obj.v !== 1) return "invalid";
    return "v1";
  }
  return "invalid";
}

function requireLowerUuid(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || !UUID_RE.test(value)) {
    throw new RelayE2eeV2Error("invalid_wire_frame", `${fieldName} must be a valid UUID.`);
  }
  return value.toLowerCase();
}

function requireWorkspaceIdField(value: unknown, bindingId: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new RelayE2eeV2Error("invalid_wire_frame", "workspace_id must be a non-empty string.");
  }
  pqAssertWellFormedUnicode(value, "workspace_id");
  if (value === "-") {
    if (bindingId !== "-") {
      throw new RelayE2eeV2Error(
        "invalid_wire_frame",
        "workspace_id '-' is only allowed for device-scoped binding_id '-'.",
      );
    }
    return "-";
  }
  if (!UUID_RE.test(value)) {
    throw new RelayE2eeV2Error("invalid_wire_frame", "workspace_id must be a valid UUID or '-'.");
  }
  return value.toLowerCase();
}

function requireBindingScope(
  rawBindingId: unknown,
  rawBindingEpoch: unknown,
): { readonly bindingId: string; readonly bindingEpoch: bigint } {
  if (typeof rawBindingId !== "string" || rawBindingId.length === 0) {
    throw new RelayE2eeV2Error("invalid_wire_frame", "binding_id must be a non-empty string.");
  }
  const bindingEpoch = parseU64Field(rawBindingEpoch, "binding_epoch");
  if (rawBindingId === "-") {
    if (bindingEpoch !== 0n) {
      throw new RelayE2eeV2Error("invalid_wire_frame", "Device-scoped binding_id '-' requires binding_epoch '0'.");
    }
    return { bindingId: "-", bindingEpoch: 0n };
  }
  if (!UUID_RE.test(rawBindingId)) {
    throw new RelayE2eeV2Error("invalid_wire_frame", "binding_id must be a valid UUID or '-'.");
  }
  if (bindingEpoch < 1n) {
    throw new RelayE2eeV2Error("invalid_wire_frame", "Binding-scoped binding_epoch must be >= '1'.");
  }
  return { bindingId: rawBindingId.toLowerCase(), bindingEpoch };
}

function parseU64Field(value: unknown, fieldName: string): bigint {
  try {
    return parseStrictU64Decimal(value, fieldName);
  } catch {
    throw new RelayE2eeV2Error("invalid_wire_frame", `${fieldName} must be a canonical decimal u64 string.`);
  }
}

function requirePositiveU64Field(value: unknown, fieldName: string): bigint {
  const n = parseU64Field(value, fieldName);
  if (n < 1n) {
    throw new RelayE2eeV2Error("invalid_wire_frame", `${fieldName} must be >= '1'.`);
  }
  return n;
}

function requireSafeIdField(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || !SAFE_ID_RE.test(value)) {
    throw new RelayE2eeV2Error("invalid_wire_frame", `${fieldName} must be a valid identifier.`);
  }
  pqAssertWellFormedUnicode(value, fieldName);
  return value;
}

function decodeExactB64uField(value: unknown, exactBytes: number, fieldName: string): Uint8Array<ArrayBuffer> {
  try {
    return pqDecodeBase64Url(value, { exactBytes, fieldName });
  } catch (err) {
    if (err instanceof PqCryptoError && err.code === "oversize_input") {
      throw new RelayE2eeV2Error("oversize_payload", err.message, 1009);
    }
    throw new RelayE2eeV2Error("invalid_wire_frame", `${fieldName} must be valid canonical base64url (${exactBytes}B).`);
  }
}

/**
 * Compute exact UTF-8 serialized byte length of a JSON wire frame and enforce the frame cap
 * BEFORE enqueueing or sending.
 */
export function serializeAndCheckRelayV2Frame(
  frame: AnyRelayV2WireFrame,
  maxFrameBytes: number = RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
): { readonly json: string; readonly bytes: number } {
  const effectiveCap = Math.min(maxFrameBytes, RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES);
  const json = JSON.stringify(frame);
  const bytes = pqUtf8Encode(json).byteLength;
  if (bytes > effectiveCap) {
    throw new RelayE2eeV2Error(
      "oversize_frame",
      `Serialized ${frame.type} (${bytes} bytes) exceeds frame cap (${effectiveCap} bytes).`,
      1009,
    );
  }
  return { json, bytes };
}

/* ---------------- Strict Wire Parsers (v2-only) ---------------- */

export function parseRelayClientHelloV2Object(
  candidate: unknown,
  options?: { readonly maxFrameBytes?: number },
): DecodedRelayClientHelloV2 {
  const maxFrameBytes = Math.min(
    options?.maxFrameBytes ?? RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
    RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
  );
  let obj: Record<string, unknown>;
  try {
    obj = assertStrictObjectKeys(candidate, CLIENT_HELLO_V2_KEYS, CLIENT_HELLO_V2_KEYS);
  } catch (err) {
    throw new RelayE2eeV2Error(
      "invalid_wire_frame",
      err instanceof Error ? err.message : "Invalid RelayHelloV2 object.",
    );
  }

  if (!isPqVersionV2(obj.v) || obj.type !== "RelayHelloV2" || obj.lane !== "owner") {
    throw new RelayE2eeV2Error("invalid_wire_frame", "Invalid RelayHelloV2 version, type, or lane.");
  }
  if (!isPqKemSuiteV2(obj.suite)) {
    throw new RelayE2eeV2Error("invalid_wire_frame", `Unsupported relay KEM suite: ${String(obj.suite)}`);
  }

  const ownerUserId = requireLowerUuid(obj.owner_user_id, "owner_user_id");
  const deviceId = requireLowerUuid(obj.device_id, "device_id");
  const deviceGeneration = requirePositiveU64Field(obj.device_generation, "device_generation");
  const controlKeyEpoch = requirePositiveU64Field(obj.control_key_epoch, "control_key_epoch");
  const { bindingId, bindingEpoch } = requireBindingScope(obj.binding_id, obj.binding_epoch);
  const workspaceId = requireWorkspaceIdField(obj.workspace_id, bindingId);
  const sessionIdBytes = decodeExactB64uField(obj.session_id, PQ_RELAY_SESSION_ID_BYTES, "session_id");
  const sessionId = pqEncodeBase64Url(sessionIdBytes);
  const clientKeyId = requireSafeIdField(obj.client_key_id, "client_key_id");
  const deviceKeyId = requireSafeIdField(obj.device_key_id, "device_key_id");
  const clientRandom = decodeExactB64uField(obj.client_random, PQ_RELAY_RANDOM_BYTES, "client_random");
  const clientEphemeralXwingPk = decodeExactB64uField(
    obj.client_ephemeral_xwing_pk,
    PQ_XWING_PUBLIC_KEY_BYTES,
    "client_ephemeral_xwing_pk",
  );
  if (!pqValidateXWingPublicKey(clientEphemeralXwingPk)) {
    throw new RelayE2eeV2Error(
      "invalid_wire_frame",
      "client_ephemeral_xwing_pk failed X-Wing public key validation.",
    );
  }

  let signature: PqHybridSignature;
  try {
    signature = parseHybridSignatureCarrierV2Object(obj.signature);
  } catch (err) {
    throw new RelayE2eeV2Error(
      "invalid_wire_frame",
      err instanceof Error ? err.message : "Invalid RelayHelloV2 signature carrier.",
    );
  }

  const wireFrame: RelayClientHelloV2WireFrame = Object.freeze({
    v: PQ_PROTOCOL_VERSION_V2,
    type: "RelayHelloV2",
    lane: "owner",
    suite: obj.suite,
    owner_user_id: ownerUserId,
    workspace_id: workspaceId,
    device_id: deviceId,
    device_generation: formatStrictU64Decimal(deviceGeneration, "device_generation"),
    control_key_epoch: formatStrictU64Decimal(controlKeyEpoch, "control_key_epoch"),
    binding_id: bindingId,
    binding_epoch: formatStrictU64Decimal(bindingEpoch, "binding_epoch"),
    session_id: sessionId,
    client_key_id: clientKeyId,
    device_key_id: deviceKeyId,
    client_random: pqEncodeBase64Url(clientRandom),
    client_ephemeral_xwing_pk: pqEncodeBase64Url(clientEphemeralXwingPk),
    signature: Object.freeze(encodeHybridSignatureCarrierV2(signature)),
  });

  serializeAndCheckRelayV2Frame(wireFrame, maxFrameBytes);

  const params: RelayClientHelloV2Params = {
    suite: obj.suite,
    owner_user_id: ownerUserId,
    workspace_id: workspaceId,
    device_id: deviceId,
    device_generation: deviceGeneration,
    control_key_epoch: controlKeyEpoch,
    binding_id: bindingId,
    binding_epoch: bindingEpoch,
    session_id: sessionIdBytes,
    client_key_id: clientKeyId,
    device_key_id: deviceKeyId,
    client_random: clientRandom,
    client_ephemeral_xwing_pk: clientEphemeralXwingPk,
  };

  return {
    wireFrame,
    params,
    routing: {
      suite: obj.suite,
      owner_user_id: ownerUserId,
      workspace_id: workspaceId,
      device_id: deviceId,
      device_generation: deviceGeneration,
      control_key_epoch: controlKeyEpoch,
      binding_id: bindingId,
      binding_epoch: bindingEpoch,
      session_id: sessionId,
      session_id_bytes: sessionIdBytes,
      client_key_id: clientKeyId,
      device_key_id: deviceKeyId,
    },
    signature,
  };
}

export function parseRelayClientHelloV2Json(
  rawJson: string,
  options?: { readonly maxFrameBytes?: number },
): DecodedRelayClientHelloV2 {
  const maxFrameBytes = Math.min(
    options?.maxFrameBytes ?? RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
    RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
  );
  let obj: Record<string, unknown>;
  try {
    obj = parseStrictJsonObject(rawJson, {
      maxBytes: maxFrameBytes,
      allowedKeys: CLIENT_HELLO_V2_KEYS,
      requiredKeys: CLIENT_HELLO_V2_KEYS,
      maxDepth: 3,
    });
  } catch (err) {
    if (err instanceof PqCryptoError && err.code === "oversize_input") {
      throw new RelayE2eeV2Error("oversize_frame", err.message, 1009);
    }
    throw new RelayE2eeV2Error(
      "invalid_wire_frame",
      err instanceof Error ? err.message : "Invalid RelayHelloV2 JSON.",
    );
  }
  return parseRelayClientHelloV2Object(obj, { maxFrameBytes });
}

export function parseRelayServerHelloV2Object(
  candidate: unknown,
  options?: { readonly maxFrameBytes?: number },
): DecodedRelayServerHelloV2 {
  const maxFrameBytes = Math.min(
    options?.maxFrameBytes ?? RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
    RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
  );
  let obj: Record<string, unknown>;
  try {
    obj = assertStrictObjectKeys(candidate, SERVER_HELLO_V2_KEYS, SERVER_HELLO_V2_KEYS);
  } catch (err) {
    throw new RelayE2eeV2Error(
      "invalid_wire_frame",
      err instanceof Error ? err.message : "Invalid RelayHelloAckV2 object.",
    );
  }

  if (!isPqVersionV2(obj.v) || obj.type !== "RelayHelloAckV2" || obj.lane !== "owner") {
    throw new RelayE2eeV2Error("invalid_wire_frame", "Invalid RelayHelloAckV2 version, type, or lane.");
  }
  if (!isPqKemSuiteV2(obj.suite)) {
    throw new RelayE2eeV2Error("invalid_wire_frame", `Unsupported relay KEM suite: ${String(obj.suite)}`);
  }

  const deviceId = requireLowerUuid(obj.device_id, "device_id");
  const deviceGeneration = requirePositiveU64Field(obj.device_generation, "device_generation");
  const controlKeyEpoch = requirePositiveU64Field(obj.control_key_epoch, "control_key_epoch");
  const { bindingId, bindingEpoch } = requireBindingScope(obj.binding_id, obj.binding_epoch);
  const sessionIdBytes = decodeExactB64uField(obj.session_id, PQ_RELAY_SESSION_ID_BYTES, "session_id");
  const sessionId = pqEncodeBase64Url(sessionIdBytes);
  const serverRandom = decodeExactB64uField(obj.server_random, PQ_RELAY_RANDOM_BYTES, "server_random");
  const kemCt = decodeExactB64uField(obj.kem_ct, PQ_XWING_CIPHERTEXT_BYTES, "kem_ct");

  let signature: PqHybridSignature;
  try {
    signature = parseHybridSignatureCarrierV2Object(obj.signature);
  } catch (err) {
    throw new RelayE2eeV2Error(
      "invalid_wire_frame",
      err instanceof Error ? err.message : "Invalid RelayHelloAckV2 signature carrier.",
    );
  }
  if (signature.suite !== "ed25519+ml-dsa-65") {
    throw new RelayE2eeV2Error("invalid_wire_frame", "Host RelayHelloAckV2 must use ed25519+ml-dsa-65.");
  }

  const wireFrame: RelayServerHelloV2WireFrame = Object.freeze({
    v: PQ_PROTOCOL_VERSION_V2,
    type: "RelayHelloAckV2",
    lane: "owner",
    suite: obj.suite,
    device_id: deviceId,
    device_generation: formatStrictU64Decimal(deviceGeneration, "device_generation"),
    control_key_epoch: formatStrictU64Decimal(controlKeyEpoch, "control_key_epoch"),
    binding_id: bindingId,
    binding_epoch: formatStrictU64Decimal(bindingEpoch, "binding_epoch"),
    session_id: sessionId,
    server_random: pqEncodeBase64Url(serverRandom),
    kem_ct: pqEncodeBase64Url(kemCt),
    signature: Object.freeze(encodeHybridSignatureCarrierV2(signature)),
  });

  serializeAndCheckRelayV2Frame(wireFrame, maxFrameBytes);

  return {
    wireFrame,
    suite: obj.suite,
    device_id: deviceId,
    device_generation: deviceGeneration,
    control_key_epoch: controlKeyEpoch,
    binding_id: bindingId,
    binding_epoch: bindingEpoch,
    session_id: sessionId,
    session_id_bytes: sessionIdBytes,
    server_random: serverRandom,
    kem_ct: kemCt,
    signature,
  };
}

export function parseRelayServerHelloV2Json(
  rawJson: string,
  options?: { readonly maxFrameBytes?: number },
): DecodedRelayServerHelloV2 {
  const maxFrameBytes = Math.min(
    options?.maxFrameBytes ?? RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
    RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
  );
  let obj: Record<string, unknown>;
  try {
    obj = parseStrictJsonObject(rawJson, {
      maxBytes: maxFrameBytes,
      allowedKeys: SERVER_HELLO_V2_KEYS,
      requiredKeys: SERVER_HELLO_V2_KEYS,
      maxDepth: 3,
    });
  } catch (err) {
    if (err instanceof PqCryptoError && err.code === "oversize_input") {
      throw new RelayE2eeV2Error("oversize_frame", err.message, 1009);
    }
    throw new RelayE2eeV2Error(
      "invalid_wire_frame",
      err instanceof Error ? err.message : "Invalid RelayHelloAckV2 JSON.",
    );
  }
  return parseRelayServerHelloV2Object(obj, { maxFrameBytes });
}

export function parseRelayRecordV2Object(
  candidate: unknown,
  options?: {
    readonly maxFrameBytes?: number;
    readonly maxPayloadBytes?: number;
    readonly maxPlaintextChunkBytes?: number;
    readonly maxChunksPerStream?: number;
  },
): DecodedRelayRecordV2 {
  const maxFrameBytes = Math.min(
    options?.maxFrameBytes ?? RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
    RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
  );
  const maxPayloadBytes = Math.min(
    options?.maxPayloadBytes ?? RELAY_E2EE_V2_HARD_MAX_PAYLOAD_BYTES,
    RELAY_E2EE_V2_HARD_MAX_PAYLOAD_BYTES,
  );
  const maxPlaintextChunkBytes = Math.min(
    options?.maxPlaintextChunkBytes ?? RELAY_E2EE_V2_MAX_PLAINTEXT_CHUNK_BYTES,
    RELAY_E2EE_V2_MAX_PLAINTEXT_CHUNK_BYTES,
  );
  const maxChunksPerStream = options?.maxChunksPerStream ?? RELAY_E2EE_V2_DEFAULT_MAX_CHUNKS_PER_STREAM;

  let obj: Record<string, unknown>;
  try {
    obj = assertStrictObjectKeys(candidate, RECORD_V2_ALLOWED_KEYS, RECORD_V2_REQUIRED_KEYS);
  } catch (err) {
    throw new RelayE2eeV2Error(
      "invalid_wire_frame",
      err instanceof Error ? err.message : "Invalid RelayRecordV2 object.",
    );
  }

  if (!isPqVersionV2(obj.v) || obj.type !== "RelayRecordV2" || obj.lane !== "owner") {
    throw new RelayE2eeV2Error("invalid_wire_frame", "Invalid RelayRecordV2 version, type, or lane.");
  }
  if (!isPqRelayDirectionV2(obj.direction)) {
    throw new RelayE2eeV2Error("direction_mismatch", `Invalid RelayRecordV2 direction: ${String(obj.direction)}`);
  }
  if (!isPqRelayRecordOuterTypeV2(obj.outer_type)) {
    throw new RelayE2eeV2Error("invalid_wire_frame", `Invalid RelayRecordV2 outer_type: ${String(obj.outer_type)}`);
  }

  const deviceId = requireLowerUuid(obj.device_id, "device_id");
  const deviceGeneration = requirePositiveU64Field(obj.device_generation, "device_generation");
  const controlKeyEpoch = requirePositiveU64Field(obj.control_key_epoch, "control_key_epoch");
  const { bindingId, bindingEpoch } = requireBindingScope(obj.binding_id, obj.binding_epoch);
  const sessionIdBytes = decodeExactB64uField(obj.session_id, PQ_RELAY_SESSION_ID_BYTES, "session_id");
  const sessionId = pqEncodeBase64Url(sessionIdBytes);
  const seq = parseU64Field(obj.seq, "seq");

  let streamId: string | undefined;
  let chunkIndex: bigint | undefined;
  let chunkTotal: bigint | undefined;

  if (obj.outer_type === "finished") {
    if (seq !== 0n) {
      throw new RelayE2eeV2Error("seq_mismatch", "Finished record must carry seq '0'.");
    }
    if (obj.stream_id !== undefined || obj.chunk_index !== undefined || obj.chunk_total !== undefined) {
      throw new RelayE2eeV2Error("invalid_wire_frame", "Finished record must not include stream or chunk fields.");
    }
  } else if (obj.outer_type === "app") {
    if (seq === 0n) {
      throw new RelayE2eeV2Error("seq_mismatch", "Application record cannot use reserved seq '0'.");
    }
    if (obj.chunk_index !== undefined || obj.chunk_total !== undefined) {
      throw new RelayE2eeV2Error("invalid_wire_frame", "Non-chunk app record must not include chunk fields.");
    }
    if (obj.stream_id !== undefined) {
      streamId = requireSafeIdField(obj.stream_id, "stream_id");
    }
  } else {
    // outer_type === "chunk"
    if (seq === 0n) {
      throw new RelayE2eeV2Error("seq_mismatch", "Chunk record cannot use reserved seq '0'.");
    }
    streamId = requireSafeIdField(obj.stream_id, "stream_id");
    chunkIndex = parseU64Field(obj.chunk_index, "chunk_index");
    chunkTotal = requirePositiveU64Field(obj.chunk_total, "chunk_total");
    if (chunkIndex >= chunkTotal) {
      throw new RelayE2eeV2Error("invalid_wire_frame", "chunk_index must be strictly less than chunk_total.");
    }
    if (chunkTotal > BigInt(maxChunksPerStream)) {
      throw new RelayE2eeV2Error(
        "stream_limit_exceeded",
        `chunk_total exceeds maximum allowed chunks per stream (${maxChunksPerStream}).`,
        1009,
      );
    }
  }

  // Enforce payload ceiling BEFORE decoding or allocating ciphertext bytes.
  if (typeof obj.ciphertext !== "string" || obj.ciphertext.length === 0) {
    throw new RelayE2eeV2Error("invalid_wire_frame", "ciphertext must be a non-empty canonical base64url string.");
  }
  const ciphertextUtf8Len = pqUtf8Encode(obj.ciphertext).byteLength;
  if (ciphertextUtf8Len > maxPayloadBytes) {
    throw new RelayE2eeV2Error(
      "oversize_payload",
      `RelayRecordV2 ciphertext (${ciphertextUtf8Len} bytes) exceeds payload cap (${maxPayloadBytes} bytes).`,
      1009,
    );
  }
  if (ciphertextUtf8Len > RELAY_E2EE_V2_MAX_CIPHERTEXT_B64U_BYTES) {
    throw new RelayE2eeV2Error(
      "oversize_chunk",
      `RelayRecordV2 ciphertext (${ciphertextUtf8Len} bytes) exceeds 32 KiB plaintext chunk ceiling.`,
      1009,
    );
  }

  const maxDecodedCiphertextBytes = maxPlaintextChunkBytes + PQ_AES_256_GCM_TAG_BYTES;
  let ciphertext: Uint8Array<ArrayBuffer>;
  try {
    ciphertext = pqDecodeBase64Url(obj.ciphertext, {
      minBytes: PQ_AES_256_GCM_TAG_BYTES,
      maxBytes: maxDecodedCiphertextBytes,
      ...(obj.outer_type === "finished" ? { exactBytes: RELAY_E2EE_V2_FINISHED_CIPHERTEXT_DECODED_BYTES } : {}),
      fieldName: "ciphertext",
    });
  } catch (err) {
    if (err instanceof PqCryptoError && err.code === "oversize_input") {
      throw new RelayE2eeV2Error("oversize_chunk", err.message, 1009);
    }
    throw new RelayE2eeV2Error(
      "invalid_wire_frame",
      err instanceof Error ? err.message : "Invalid RelayRecordV2 ciphertext.",
    );
  }

  const wireFrame: RelayRecordV2WireFrame = Object.freeze({
    v: PQ_PROTOCOL_VERSION_V2,
    type: "RelayRecordV2",
    lane: "owner",
    device_id: deviceId,
    device_generation: formatStrictU64Decimal(deviceGeneration, "device_generation"),
    control_key_epoch: formatStrictU64Decimal(controlKeyEpoch, "control_key_epoch"),
    binding_id: bindingId,
    binding_epoch: formatStrictU64Decimal(bindingEpoch, "binding_epoch"),
    session_id: sessionId,
    direction: obj.direction,
    seq: formatStrictU64Decimal(seq, "seq"),
    outer_type: obj.outer_type,
    ...(streamId !== undefined ? { stream_id: streamId } : {}),
    ...(chunkIndex !== undefined ? { chunk_index: formatStrictU64Decimal(chunkIndex, "chunk_index") } : {}),
    ...(chunkTotal !== undefined ? { chunk_total: formatStrictU64Decimal(chunkTotal, "chunk_total") } : {}),
    ciphertext: obj.ciphertext,
  });

  const { bytes: serializedBytes } = serializeAndCheckRelayV2Frame(wireFrame, maxFrameBytes);

  return {
    wireFrame,
    device_id: deviceId,
    device_generation: deviceGeneration,
    control_key_epoch: controlKeyEpoch,
    binding_id: bindingId,
    binding_epoch: bindingEpoch,
    session_id: sessionId,
    session_id_bytes: sessionIdBytes,
    direction: obj.direction,
    seq,
    outer_type: obj.outer_type,
    ...(streamId !== undefined ? { stream_id: streamId } : {}),
    ...(chunkIndex !== undefined ? { chunk_index: chunkIndex } : {}),
    ...(chunkTotal !== undefined ? { chunk_total: chunkTotal } : {}),
    ciphertext,
    serializedBytes,
  };
}

export function parseRelayRecordV2Json(
  rawJson: string,
  options?: {
    readonly maxFrameBytes?: number;
    readonly maxPayloadBytes?: number;
    readonly maxPlaintextChunkBytes?: number;
    readonly maxChunksPerStream?: number;
  },
): DecodedRelayRecordV2 {
  const maxFrameBytes = Math.min(
    options?.maxFrameBytes ?? RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
    RELAY_E2EE_V2_HARD_MAX_FRAME_BYTES,
  );
  let obj: Record<string, unknown>;
  try {
    obj = parseStrictJsonObject(rawJson, {
      maxBytes: maxFrameBytes,
      allowedKeys: RECORD_V2_ALLOWED_KEYS,
      requiredKeys: RECORD_V2_REQUIRED_KEYS,
      maxDepth: 2,
    });
  } catch (err) {
    if (err instanceof PqCryptoError && err.code === "oversize_input") {
      throw new RelayE2eeV2Error("oversize_frame", err.message, 1009);
    }
    throw new RelayE2eeV2Error(
      "invalid_wire_frame",
      err instanceof Error ? err.message : "Invalid RelayRecordV2 JSON.",
    );
  }
  return parseRelayRecordV2Object(obj, options);
}

/* ---------------- Inner Encrypted Owner Payload Envelope ---------------- */

export type RelayV2InnerOwnerMessage =
  | {
      readonly kind: "hello";
      readonly binding_id: string;
      readonly binding_epoch: number;
      readonly since_seq?: number;
      readonly request_snapshot?: boolean;
      readonly hello_id?: string;
      readonly thread_id?: string;
    }
  | {
      readonly kind: "hello_ack";
      readonly payload: Record<string, unknown>;
      readonly hello_id?: string;
    }
  | {
      readonly kind: "owner_command";
      readonly envelope: Record<string, unknown>;
      readonly desktop_owner_command?: boolean;
    }
  | {
      readonly kind: "command_ack";
      readonly payload: Record<string, unknown>;
    }
  | {
      readonly kind: "dm_image_chunk";
      readonly chunk: Record<string, unknown>;
      readonly request_id?: string;
    }
  | {
      readonly kind: "chunk_ack";
      readonly payload: Record<string, unknown>;
    }
  | {
      readonly kind: "owner_event";
      readonly wire_type: "ThreadSnapshot" | "ThreadDelta" | "PendingRequestResolved";
      readonly payload: Record<string, unknown>;
    }
  | {
      readonly kind: "stock_request" | "stock_response" | "stock_event";
      readonly payload: Record<string, unknown>;
    };

const INNER_OWNER_MESSAGE_KINDS: ReadonlySet<string> = new Set([
  "hello",
  "hello_ack",
  "owner_command",
  "command_ack",
  "dm_image_chunk",
  "chunk_ack",
  "owner_event",
  "stock_request",
  "stock_response",
  "stock_event",
]);

const INNER_OWNER_MESSAGE_ALLOWED_KEYS: ReadonlySet<string> = new Set([
  "kind",
  "binding_id",
  "binding_epoch",
  "since_seq",
  "request_snapshot",
  "hello_id",
  "thread_id",
  "payload",
  "envelope",
  "desktop_owner_command",
  "chunk",
  "request_id",
  "wire_type",
]);

const INNER_OWNER_MESSAGE_REQUIRED_KEYS: ReadonlySet<string> = new Set(["kind"]);

export function encodeRelayV2InnerOwnerMessage(message: RelayV2InnerOwnerMessage): Uint8Array<ArrayBuffer> {
  return pqUtf8Encode(JSON.stringify(message));
}

export function decodeRelayV2InnerOwnerMessage(plaintextBytes: Uint8Array): RelayV2InnerOwnerMessage {
  let rawJson: string;
  try {
    rawJson = utf8Decoder.decode(plaintextBytes);
  } catch {
    throw new RelayE2eeV2Error("invalid_wire_frame", "Decrypted RelayRecordV2 payload is not valid UTF-8.");
  }
  let parsed: Record<string, unknown>;
  try {
    parsed = parseStrictJsonObject(rawJson, {
      maxBytes: plaintextBytes.byteLength + 16,
      allowedKeys: INNER_OWNER_MESSAGE_ALLOWED_KEYS,
      requiredKeys: INNER_OWNER_MESSAGE_REQUIRED_KEYS,
      maxDepth: 32,
    });
  } catch (err) {
    throw new RelayE2eeV2Error(
      "invalid_wire_frame",
      err instanceof Error ? err.message : "Decrypted RelayRecordV2 payload is not valid JSON.",
    );
  }
  if (typeof parsed.kind !== "string" || !INNER_OWNER_MESSAGE_KINDS.has(parsed.kind)) {
    throw new RelayE2eeV2Error("invalid_wire_frame", `Unsupported inner owner message kind: ${String(parsed.kind)}`);
  }
  return parsed as unknown as RelayV2InnerOwnerMessage;
}

/* ---------------- Handshake Primitives (Client & Broker) ---------------- */

export type RelayE2eeV2OwnerHybridSigner = {
  readonly suite: PqSigSuiteV2;
  readonly clientKeyId: string;
} & (
  | {
      readonly signClassical: (message: Uint8Array) => Promise<Uint8Array> | Uint8Array;
      readonly mlDsa65SecretKey: Uint8Array;
    }
  | { readonly signHello: (hello: RelayClientHelloV2Params) => Promise<PqHybridSignature> }
);

export interface RelayE2eeV2HostHybridSigner {
  readonly deviceKeyId: string;
  readonly signClassical: (message: Uint8Array) => Promise<Uint8Array> | Uint8Array;
  readonly mlDsa65SecretKey: Uint8Array;
}

export interface RelayClientHandshakePendingState {
  readonly clientHello: RelayClientHelloV2Params;
  readonly routing: RelayE2eeV2RoutingContext;
  readonly wireFrame: RelayClientHelloV2WireFrame;
  readonly ephemeralSecretKey: Uint8Array<ArrayBuffer>;
  readonly createdAtMs: number;
  readonly limits: RelayE2eeV2SessionLimits;
  consumed: boolean;
}

/**
 * Create a fresh, signed `RelayHelloV2` with new 32-byte `session_id`, 32-byte `client_random`,
 * and ephemeral X-Wing draft-11 keypair. Captures all inputs BEFORE the first await.
 */
export async function createRelayClientHelloV2(
  params: {
    readonly suite?: PqKemSuiteV2;
    readonly owner_user_id: string;
    readonly workspace_id: string;
    readonly device_id: string;
    readonly device_generation: number | bigint | string;
    readonly control_key_epoch: number | bigint | string;
    readonly binding_id: string;
    readonly binding_epoch: number | bigint | string;
    readonly device_key_id: string;
    readonly signer: RelayE2eeV2OwnerHybridSigner;
    readonly limits?: Partial<RelayE2eeV2SessionLimits>;
    readonly nowMs?: number;
    readonly sessionIdOverrideForTest?: Uint8Array;
    readonly clientRandomOverrideForTest?: Uint8Array;
    readonly xwingSeedOverrideForTest?: Uint8Array;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<{
  readonly wireFrame: RelayClientHelloV2WireFrame;
  readonly serializedJson: string;
  readonly serializedBytes: number;
  readonly pendingState: RelayClientHandshakePendingState;
}> {
  // Capture inputs BEFORE the first await.
  const suite = params.suite ?? RELAY_E2EE_V2_DEFAULT_SUITE;
  if (!isPqKemSuiteV2(suite)) {
    throw new RelayE2eeV2Error("invalid_wire_frame", `Unsupported relay KEM suite: ${String(suite)}`);
  }
  const ownerUserId = requireLowerUuid(params.owner_user_id, "owner_user_id");
  const deviceId = requireLowerUuid(params.device_id, "device_id");
  const deviceGeneration = normalizePqU64(params.device_generation, "device_generation");
  if (deviceGeneration < 1n) {
    throw new RelayE2eeV2Error("invalid_wire_frame", "device_generation must be >= 1.");
  }
  const controlKeyEpoch = normalizePqU64(params.control_key_epoch, "control_key_epoch");
  if (controlKeyEpoch < 1n) {
    throw new RelayE2eeV2Error("invalid_wire_frame", "control_key_epoch must be >= 1.");
  }
  const bindingIdRaw = params.binding_id === "-" ? "-" : requireLowerUuid(params.binding_id, "binding_id");
  const bindingEpoch = normalizePqU64(params.binding_epoch, "binding_epoch");
  if (bindingIdRaw === "-" && bindingEpoch !== 0n) {
    throw new RelayE2eeV2Error("invalid_wire_frame", "Device-scoped binding_id '-' requires binding_epoch 0.");
  }
  if (bindingIdRaw !== "-" && bindingEpoch < 1n) {
    throw new RelayE2eeV2Error("invalid_wire_frame", "Binding-scoped binding_epoch must be >= 1.");
  }
  const workspaceId = requireWorkspaceIdField(params.workspace_id, bindingIdRaw);
  const clientKeyId = requireSafeIdField(params.signer.clientKeyId, "client_key_id");
  const deviceKeyId = requireSafeIdField(params.device_key_id, "device_key_id");
  const signerSuite = params.signer.suite;
  const signer = params.signer;
  const limits = resolveRelayE2eeV2Limits(params.limits);
  const createdAtMs = params.nowMs ?? Date.now();

  const sessionIdBytes = params.sessionIdOverrideForTest
    ? pqToArrayBufferBytes(params.sessionIdOverrideForTest)
    : provider.randomBytes(PQ_RELAY_SESSION_ID_BYTES);
  const clientRandomBytes = params.clientRandomOverrideForTest
    ? pqToArrayBufferBytes(params.clientRandomOverrideForTest)
    : provider.randomBytes(PQ_RELAY_RANDOM_BYTES);

  if (sessionIdBytes.byteLength !== PQ_RELAY_SESSION_ID_BYTES) {
    throw new RelayE2eeV2Error("invalid_wire_frame", "session_id must be exactly 32 bytes.");
  }
  if (clientRandomBytes.byteLength !== PQ_RELAY_RANDOM_BYTES) {
    throw new RelayE2eeV2Error("invalid_wire_frame", "client_random must be exactly 32 bytes.");
  }

  const ephemeral = xwingGenerateKeyPair({
    ...(params.xwingSeedOverrideForTest ? { seed: params.xwingSeedOverrideForTest } : {}),
    provider,
  });

  const clientHello: RelayClientHelloV2Params = {
    suite,
    owner_user_id: ownerUserId,
    workspace_id: workspaceId,
    device_id: deviceId,
    device_generation: deviceGeneration,
    control_key_epoch: controlKeyEpoch,
    binding_id: bindingIdRaw,
    binding_epoch: bindingEpoch,
    session_id: sessionIdBytes,
    client_key_id: clientKeyId,
    device_key_id: deviceKeyId,
    client_random: clientRandomBytes,
    client_ephemeral_xwing_pk: ephemeral.publicKey,
  };

  let mlDsaSkSnapshot: Uint8Array | undefined;
  try {
    let sig: PqHybridSignature;
    if ("signHello" in signer) {
      sig = await signer.signHello(clientHello);
    } else {
      mlDsaSkSnapshot = pqToArrayBufferBytes(signer.mlDsa65SecretKey);
      sig = await pqSignHybrid({
        suite: signerSuite, role: "owner", message: buildRelayClientHelloV2Preimage(clientHello),
        signClassical: signer.signClassical, mlDsa65SecretKey: mlDsaSkSnapshot,
      }, provider);
    }

    const sessionIdB64u = pqEncodeBase64Url(sessionIdBytes);
    const wireFrame: RelayClientHelloV2WireFrame = Object.freeze({
      v: PQ_PROTOCOL_VERSION_V2,
      type: "RelayHelloV2",
      lane: "owner",
      suite,
      owner_user_id: ownerUserId,
      workspace_id: workspaceId,
      device_id: deviceId,
      device_generation: formatStrictU64Decimal(deviceGeneration, "device_generation"),
      control_key_epoch: formatStrictU64Decimal(controlKeyEpoch, "control_key_epoch"),
      binding_id: bindingIdRaw,
      binding_epoch: formatStrictU64Decimal(bindingEpoch, "binding_epoch"),
      session_id: sessionIdB64u,
      client_key_id: clientKeyId,
      device_key_id: deviceKeyId,
      client_random: pqEncodeBase64Url(clientRandomBytes),
      client_ephemeral_xwing_pk: pqEncodeBase64Url(ephemeral.publicKey),
      signature: Object.freeze(encodeHybridSignatureCarrierV2(sig)),
    });

    const { json: serializedJson, bytes: serializedBytes } = serializeAndCheckRelayV2Frame(
      wireFrame,
      limits.maxFrameBytes,
    );

    return {
      wireFrame,
      serializedJson,
      serializedBytes,
      pendingState: {
        clientHello,
        routing: {
          suite,
          owner_user_id: ownerUserId,
          workspace_id: workspaceId,
          device_id: deviceId,
          device_generation: deviceGeneration,
          control_key_epoch: controlKeyEpoch,
          binding_id: bindingIdRaw,
          binding_epoch: bindingEpoch,
          session_id: sessionIdB64u,
          session_id_bytes: sessionIdBytes,
          client_key_id: clientKeyId,
          device_key_id: deviceKeyId,
        },
        wireFrame,
        ephemeralSecretKey: ephemeral.secretKey,
        createdAtMs,
        limits,
        consumed: false,
      },
    };
  } catch (err) {
    pqZeroBytes(ephemeral.secretKey);
    throw err;
  } finally {
    if (mlDsaSkSnapshot) pqZeroBytes(mlDsaSkSnapshot);
  }
}

export function destroyRelayClientPendingState(pending: RelayClientHandshakePendingState | null | undefined): void {
  if (!pending) return;
  pending.consumed = true;
  pqZeroBytes(pending.ephemeralSecretKey);
}

/**
 * Complete the client side of the v2 handshake after receiving `RelayHelloAckV2`.
 * Verifies exact routing match, 5-second handshake deadline, host hybrid signature against the
 * locally pinned host hybrid identity + SHA-384 fingerprint, decapsulates X-Wing, derives the
 * 4 directional session keys/nonce prefixes, zeroes ephemeral secret & shared secret, and returns
 * a `RelayE2eeV2Session` in `"awaiting_peer_finished"` state (requiring Server Finished `seq = 0`).
 */
export async function completeRelayServerHelloV2(
  params: {
    readonly pendingState: RelayClientHandshakePendingState;
    readonly rawServerHello: unknown;
    readonly pinnedHostPublicKey: PqHybridPublicKey;
    readonly expectedHostFingerprintSha384: string;
    readonly seenServerRandoms?: Set<string>;
    readonly nowMs?: () => number;
  },
  provider: PqCryptoProvider = webCryptoPqProvider,
): Promise<RelayE2eeV2Session> {
  const pending = params.pendingState;
  const nowFn = params.nowMs ?? (() => Date.now());
  const pinnedHostPk: PqHybridPublicKey = {
    suite: params.pinnedHostPublicKey.suite,
    classicalPublicKey: pqToArrayBufferBytes(params.pinnedHostPublicKey.classicalPublicKey),
    mlDsa65PublicKey: pqToArrayBufferBytes(params.pinnedHostPublicKey.mlDsa65PublicKey),
  };
  const expectedFp = params.expectedHostFingerprintSha384.trim().toLowerCase();

  if (pending.consumed) {
    throw new RelayE2eeV2Error("challenge_replayed", "Client handshake pending state was already consumed.");
  }
  pending.consumed = true;

  let sharedSecret: Uint8Array<ArrayBuffer> | null = null;
  try {
    if (nowFn() - pending.createdAtMs > pending.limits.handshakeTimeoutMs) {
      throw new RelayE2eeV2Error("handshake_timeout", "Relay E2EE v2 handshake exceeded 5-second deadline.");
    }
    if (!SHA384_HEX_RE.test(expectedFp)) {
      throw new RelayE2eeV2Error("pin_mismatch", "Pinned host SHA-384 hybrid fingerprint is malformed.");
    }
    if (pinnedHostPk.suite !== "ed25519+ml-dsa-65") {
      throw new RelayE2eeV2Error("pin_mismatch", "Host hybrid identity must use ed25519+ml-dsa-65.");
    }

    const decoded =
      typeof params.rawServerHello === "string"
        ? parseRelayServerHelloV2Json(params.rawServerHello, { maxFrameBytes: pending.limits.maxFrameBytes })
        : parseRelayServerHelloV2Object(params.rawServerHello, { maxFrameBytes: pending.limits.maxFrameBytes });

    // Bind every exposed routing field on RelayHelloAckV2 to the signed Client Hello.
    const r = pending.routing;
    if (
      decoded.suite !== r.suite ||
      decoded.device_id !== r.device_id ||
      decoded.device_generation !== r.device_generation ||
      decoded.control_key_epoch !== r.control_key_epoch ||
      decoded.binding_id !== r.binding_id ||
      decoded.binding_epoch !== r.binding_epoch ||
      decoded.session_id !== r.session_id ||
      !pqConstantTimeEqual(decoded.session_id_bytes, r.session_id_bytes)
    ) {
      throw new RelayE2eeV2Error(
        "routing_mismatch",
        "RelayHelloAckV2 routing fields do not match Client Hello.",
      );
    }

    const serverRandomB64u = decoded.wireFrame.server_random;
    if (params.seenServerRandoms) {
      if (params.seenServerRandoms.has(serverRandomB64u)) {
        throw new RelayE2eeV2Error("challenge_replayed", "Duplicate server_random rejected.");
      }
      params.seenServerRandoms.add(serverRandomB64u);
    }

    // Verify pinned host SHA-384 hybrid fingerprint before signature verification.
    const computedFp = await pqComputeHybridKeyFingerprint(
      {
        role: "host",
        suite: pinnedHostPk.suite,
        classicalPublicKey: pinnedHostPk.classicalPublicKey,
        mlDsa65PublicKey: pinnedHostPk.mlDsa65PublicKey,
      },
      provider,
    );
    if (!pqConstantTimeEqual(pqUtf8Encode(computedFp.fingerprintSha384), pqUtf8Encode(expectedFp))) {
      throw new RelayE2eeV2Error("pin_mismatch", "Pinned host hybrid key does not match expected SHA-384 fingerprint.");
    }

    const serverHelloParams: RelayServerHelloV2Params = {
      clientHello: pending.clientHello,
      server_random: decoded.server_random,
      kem_ct: decoded.kem_ct,
    };
    const serverPreimage = buildRelayServerHelloV2Preimage(serverHelloParams);
    const sigOk = await pqVerifyHybrid(
      {
        role: "host",
        pinnedPublicKey: pinnedHostPk,
        signature: decoded.signature,
        message: serverPreimage,
      },
      provider,
    );
    if (!sigOk) {
      throw new RelayE2eeV2Error("pin_mismatch", "Host hybrid signature on RelayHelloAckV2 failed verification.");
    }

    // Re-check 5-second handshake deadline after async verification.
    if (nowFn() - pending.createdAtMs > pending.limits.handshakeTimeoutMs) {
      throw new RelayE2eeV2Error("handshake_timeout", "Relay E2EE v2 handshake exceeded 5-second deadline.");
    }

    sharedSecret = xwingDecapsulate(decoded.kem_ct, pending.ephemeralSecretKey);
    const th = await computeRelayHandshakeV2TranscriptHash(serverHelloParams, provider);
    const keys = await deriveRelaySessionV2Keys(th, sharedSecret, provider);

    // Final deadline check right before constructing/returning session after all async crypto.
    if (nowFn() - pending.createdAtMs > pending.limits.handshakeTimeoutMs) {
      pqZeroBytes(keys.c2sKey, keys.s2cKey, keys.c2sNoncePrefix, keys.s2cNoncePrefix);
      throw new RelayE2eeV2Error("handshake_timeout", "Relay E2EE v2 handshake exceeded 5-second deadline.");
    }

    return new RelayE2eeV2Session({
      role: "client",
      routing: r,
      transcriptHash: th,
      keys,
      createdAtMs: pending.createdAtMs,
      limits: pending.limits,
      nowMs: nowFn,
      provider,
    });
  } finally {
    pqZeroBytes(pending.ephemeralSecretKey, sharedSecret);
  }
}

/* ---------------- Ordered Encrypted Session State Machine ---------------- */

interface ActiveInboundStreamV2 {
  readonly streamId: string;
  readonly chunkTotal: number;
  readonly parts: Map<number, Uint8Array<ArrayBuffer>>;
  receivedBytes: number;
}

export interface EncryptedRelayRecordOutput {
  readonly wireFrame: RelayRecordV2WireFrame;
  readonly serializedJson: string;
  readonly serializedBytes: number;
  readonly seq: bigint;
}

export type DecryptedRelayRecordResult =
  | { readonly kind: "finished"; readonly seq: 0n }
  | {
      readonly kind: "chunk_part";
      readonly seq: bigint;
      readonly streamId: string;
      readonly chunkIndex: number;
      readonly chunkTotal: number;
    }
  | {
      readonly kind: "app";
      readonly seq: bigint;
      readonly streamId?: string;
      readonly plaintextBytes: Uint8Array<ArrayBuffer>;
    };

export interface RelayE2eeV2SessionStats {
  readonly role: "client" | "broker";
  readonly sessionId: string;
  readonly established: boolean;
  readonly closed: boolean;
  readonly closeReason: string | null;
  readonly rekeyRequired: boolean;
  readonly rekeyReason: RelayRekeyTriggerReason | null;
  readonly nextSendSeq: bigint;
  readonly nextRecvSeq: bigint;
  readonly sentRecords: number;
  readonly receivedRecords: number;
  readonly sentBytes: number;
  readonly receivedBytes: number;
  readonly activeInboundStreams: number;
}

export class RelayE2eeV2Session {
  readonly role: "client" | "broker";
  readonly routing: RelayE2eeV2RoutingContext;
  readonly limits: RelayE2eeV2SessionLimits;
  readonly createdAtMs: number;

  private readonly provider: PqCryptoProvider;
  private readonly nowMs: () => number;
  private readonly transcriptHash: Uint8Array<ArrayBuffer>;
  private readonly sendDirection: PqRelayDirectionV2;
  private readonly recvDirection: PqRelayDirectionV2;
  private readonly sendKey: Uint8Array<ArrayBuffer>;
  private readonly recvKey: Uint8Array<ArrayBuffer>;
  private readonly sendNoncePrefix: Uint8Array<ArrayBuffer>;
  private readonly recvNoncePrefix: Uint8Array<ArrayBuffer>;

  private nextSendSeq = 0n;
  private nextRecvSeq = 0n;
  private localFinishedSent = false;
  private peerFinishedVerified = false;
  private establishedAtMs: number | null = null;
  private sentRecords = 0;
  private receivedRecords = 0;
  private sentBytes = 0;
  private receivedBytes = 0;
  private closed = false;
  private closeReason: string | null = null;
  private rekeyReason: RelayRekeyTriggerReason | null = null;

  private readonly inboundStreams = new Map<string, ActiveInboundStreamV2>();
  private sendChain: Promise<void> = Promise.resolve();
  private recvChain: Promise<void> = Promise.resolve();

  constructor(params: {
    readonly role: "client" | "broker";
    readonly routing: RelayE2eeV2RoutingContext;
    readonly transcriptHash: Uint8Array;
    readonly keys: {
      readonly c2sKey: Uint8Array;
      readonly s2cKey: Uint8Array;
      readonly c2sNoncePrefix: Uint8Array;
      readonly s2cNoncePrefix: Uint8Array;
    };
    readonly createdAtMs: number;
    readonly limits?: Partial<RelayE2eeV2SessionLimits>;
    readonly nowMs?: () => number;
    readonly provider?: PqCryptoProvider;
  }) {
    this.role = params.role;
    this.routing = params.routing;
    this.limits = resolveRelayE2eeV2Limits(params.limits);
    this.createdAtMs = params.createdAtMs;
    this.nowMs = params.nowMs ?? (() => Date.now());
    this.provider = params.provider ?? webCryptoPqProvider;
    this.transcriptHash = pqToArrayBufferBytes(params.transcriptHash);

    if (params.role === "client") {
      this.sendDirection = "c2s";
      this.recvDirection = "s2c";
      this.sendKey = pqToArrayBufferBytes(params.keys.c2sKey);
      this.recvKey = pqToArrayBufferBytes(params.keys.s2cKey);
      this.sendNoncePrefix = pqToArrayBufferBytes(params.keys.c2sNoncePrefix);
      this.recvNoncePrefix = pqToArrayBufferBytes(params.keys.s2cNoncePrefix);
    } else {
      this.sendDirection = "s2c";
      this.recvDirection = "c2s";
      this.sendKey = pqToArrayBufferBytes(params.keys.s2cKey);
      this.recvKey = pqToArrayBufferBytes(params.keys.c2sKey);
      this.sendNoncePrefix = pqToArrayBufferBytes(params.keys.s2cNoncePrefix);
      this.recvNoncePrefix = pqToArrayBufferBytes(params.keys.c2sNoncePrefix);
    }
  }

  get sessionId(): string {
    return this.routing.session_id;
  }

  get isClosed(): boolean {
    return this.closed;
  }

  get isEstablished(): boolean {
    return !this.closed && this.localFinishedSent && this.peerFinishedVerified;
  }

  get isLocalFinishedSent(): boolean {
    return this.localFinishedSent;
  }

  get isPeerFinishedVerified(): boolean {
    return this.peerFinishedVerified;
  }

  getTranscriptHashCopy(): Uint8Array<ArrayBuffer> {
    if (this.closed) {
      throw new RelayE2eeV2Error("session_closed", "Cannot read transcript hash of a closed session.");
    }
    return pqToArrayBufferBytes(this.transcriptHash);
  }

  getStats(): RelayE2eeV2SessionStats {
    const rekey = this.checkRekeyStatus();
    return {
      role: this.role,
      sessionId: this.routing.session_id,
      established: this.isEstablished,
      closed: this.closed,
      closeReason: this.closeReason,
      rekeyRequired: rekey.required,
      rekeyReason: rekey.reason ?? this.rekeyReason,
      nextSendSeq: this.nextSendSeq,
      nextRecvSeq: this.nextRecvSeq,
      sentRecords: this.sentRecords,
      receivedRecords: this.receivedRecords,
      sentBytes: this.sentBytes,
      receivedBytes: this.receivedBytes,
      activeInboundStreams: this.inboundStreams.size,
    };
  }

  checkRekeyStatus(nextSendRecords = 0, nextSendBytes = 0): RelayRekeyThresholdCheckResult {
    if (this.rekeyReason !== null) {
      return { required: true, reason: this.rekeyReason };
    }
    const baseTime = this.establishedAtMs ?? this.createdAtMs;
    const now = this.nowMs();
    const sendCheck = evaluateRelayE2eeV2RekeyThresholds({
      establishedAtMs: baseTime,
      nowMs: now,
      directionRecords: this.sentRecords,
      directionBytes: this.sentBytes,
      nextRecords: nextSendRecords,
      nextBytes: nextSendBytes,
      limits: this.limits,
    });
    if (sendCheck.required) return sendCheck;
    return evaluateRelayE2eeV2RekeyThresholds({
      establishedAtMs: baseTime,
      nowMs: now,
      directionRecords: this.receivedRecords,
      directionBytes: this.receivedBytes,
      limits: this.limits,
    });
  }

  /**
   * Fail-closed session termination: zeroes all directional keys, nonce prefixes, transcript hash,
   * and discards any buffered incomplete inbound chunk streams.
   */
  close(reason: string): void {
    if (this.closed) return;
    this.closed = true;
    this.closeReason = reason;
    pqZeroBytes(this.sendKey, this.recvKey, this.sendNoncePrefix, this.recvNoncePrefix, this.transcriptHash);
    for (const stream of this.inboundStreams.values()) {
      for (const part of stream.parts.values()) {
        pqZeroBytes(part);
      }
      stream.parts.clear();
    }
    this.inboundStreams.clear();
  }

  private runSerializedSend<T>(fn: () => Promise<T>): Promise<T> {
    const task = this.sendChain.then(fn, fn);
    this.sendChain = task.then(
      () => undefined,
      () => undefined,
    );
    return task;
  }

  private runSerializedRecv<T>(fn: () => Promise<T>): Promise<T> {
    const task = this.recvChain.then(fn, fn);
    this.recvChain = task.then(
      () => undefined,
      () => undefined,
    );
    return task;
  }

  /**
   * Encrypt the mandatory `seq = 0` Finished record whose plaintext is the exact 48-byte `th`.
   * May be called strictly once per session.
   */
  buildFinishedRecord(): Promise<EncryptedRelayRecordOutput> {
    return this.runSerializedSend(async () => {
      if (this.closed) {
        throw new RelayE2eeV2Error("session_closed", `Relay E2EE v2 session is closed (${this.closeReason ?? "closed"}).`);
      }
      if (this.localFinishedSent || this.nextSendSeq !== 0n) {
        this.close("finished_already_sent");
        throw new RelayE2eeV2Error("seq_mismatch", "Finished record seq=0 has already been sent.");
      }
      if (this.nowMs() - this.createdAtMs > this.limits.handshakeTimeoutMs) {
        this.close("handshake_timeout");
        throw new RelayE2eeV2Error("handshake_timeout", "Handshake exceeded 5-second deadline before Finished.");
      }

      // Reserve seq = 0n BEFORE any await so nonce 0 can never be reused.
      const seq = 0n;
      this.nextSendSeq = 1n;
      this.localFinishedSent = true;
      this.sentRecords += 1;
      this.sentBytes += PQ_SHA384_BYTES;

      const plaintext = pqToArrayBufferBytes(this.transcriptHash);
      const nonce = buildRelayRecordV2Nonce(this.sendNoncePrefix, seq);
      const aad = buildRelayRecordV2Aad({
        th: this.transcriptHash,
        session_id: this.routing.session_id_bytes,
        direction: this.sendDirection,
        seq,
        outer_type: "finished",
      });

      const ciphertextBytes = await pqAes256GcmEncrypt(
        {
          key: this.sendKey,
          nonce,
          plaintext,
          aad,
        },
        this.provider,
      );
      pqZeroBytes(plaintext);

      if (this.closed) {
        throw new RelayE2eeV2Error("session_closed", "Session closed while encrypting Finished record.");
      }

      const wireFrame: RelayRecordV2WireFrame = Object.freeze({
        v: PQ_PROTOCOL_VERSION_V2,
        type: "RelayRecordV2",
        lane: "owner",
        device_id: this.routing.device_id,
        device_generation: formatStrictU64Decimal(this.routing.device_generation, "device_generation"),
        control_key_epoch: formatStrictU64Decimal(this.routing.control_key_epoch, "control_key_epoch"),
        binding_id: this.routing.binding_id,
        binding_epoch: formatStrictU64Decimal(this.routing.binding_epoch, "binding_epoch"),
        session_id: this.routing.session_id,
        direction: this.sendDirection,
        seq: "0",
        outer_type: "finished",
        ciphertext: pqEncodeBase64Url(ciphertextBytes),
      });

      const { json: serializedJson, bytes: serializedBytes } = serializeAndCheckRelayV2Frame(
        wireFrame,
        this.limits.maxFrameBytes,
      );
      if (this.peerFinishedVerified && this.establishedAtMs === null) {
        this.establishedAtMs = this.nowMs();
      }
      return { wireFrame, serializedJson, serializedBytes, seq };
    });
  }

  /**
   * Encrypt an application payload (splitting into `<= 32 KiB` plaintext chunks when needed),
   * verifying serialized UTF-8 byte lengths BEFORE returning against negotiated, 64 KiB frame,
   * and 48 KiB payload caps. Refuses any send before mutual Finished or after rekey thresholds.
   */
  encryptApplicationPayload(
    plaintextInput: Uint8Array | string,
    options?: {
      readonly streamId?: string;
      readonly maxTotalPlaintextBytes?: number;
      readonly beforeEncrypt?: () => void;
    },
  ): Promise<readonly EncryptedRelayRecordOutput[]> {
    const plaintextCopy =
      typeof plaintextInput === "string"
        ? pqUtf8Encode(plaintextInput)
        : pqToArrayBufferBytes(plaintextInput);
    const streamIdOpt = options?.streamId;
    const maxTotalPlaintext = options?.maxTotalPlaintextBytes ?? this.limits.maxInboundReassemblyBytes;
    const beforeEncrypt = options?.beforeEncrypt;

    return this.runSerializedSend(async () => {
      try {
        if (this.closed) {
          throw new RelayE2eeV2Error(
            "session_closed",
            `Relay E2EE v2 session is closed (${this.closeReason ?? "closed"}).`,
          );
        }
        if (!this.localFinishedSent || !this.peerFinishedVerified) {
          throw new RelayE2eeV2Error(
            "pre_finished_record",
            "Cannot encrypt application data before mutual seq=0 Finished verification.",
          );
        }
        if (beforeEncrypt) {
          beforeEncrypt();
        }
        if (plaintextCopy.byteLength > maxTotalPlaintext) {
          throw new RelayE2eeV2Error(
            "oversize_payload",
            `Plaintext payload (${plaintextCopy.byteLength} bytes) exceeds cap (${maxTotalPlaintext} bytes).`,
            1009,
          );
        }

        const chunkLimit = this.limits.maxPlaintextChunkBytes;
        const needsChunking = plaintextCopy.byteLength > chunkLimit;
        const totalChunks = needsChunking ? Math.ceil(plaintextCopy.byteLength / chunkLimit) : 1;
        if (needsChunking && totalChunks > this.limits.maxChunksPerStream) {
          throw new RelayE2eeV2Error(
            "stream_limit_exceeded",
            `Payload requires ${totalChunks} chunks, exceeding limit (${this.limits.maxChunksPerStream}).`,
            1009,
          );
        }

        // Enforce rekey thresholds BEFORE reserving sequence numbers or encrypting.
        const rekey = this.checkRekeyStatus(totalChunks, plaintextCopy.byteLength);
        if (rekey.required) {
          this.rekeyReason = rekey.reason ?? "session_age_exceeded";
          this.close(`rekey_required:${this.rekeyReason}`);
          throw new RelayE2eeV2Error(
            "rekey_required",
            `Relay E2EE v2 session requires fresh rekey (${this.rekeyReason}).`,
          );
        }

        const outputs: EncryptedRelayRecordOutput[] = [];
        const resolvedStreamId = needsChunking
          ? requireSafeIdField(
              streamIdOpt ?? `s2-${pqEncodeBase64Url(this.provider.randomBytes(12))}`,
              "stream_id",
            )
          : streamIdOpt !== undefined
            ? requireSafeIdField(streamIdOpt, "stream_id")
            : undefined;

        for (let idx = 0; idx < totalChunks; idx += 1) {
          if (this.closed) {
            throw new RelayE2eeV2Error("session_closed", "Session closed during chunk encryption.");
          }
          if (beforeEncrypt) {
            beforeEncrypt();
          }
          const start = idx * chunkLimit;
          const end = Math.min(plaintextCopy.byteLength, start + chunkLimit);
          const slice = pqToArrayBufferBytes(plaintextCopy.subarray(start, end));

          // Reserve exact nextSendSeq BEFORE awaiting AEAD encryption so nonces are strictly unique.
          const seq = this.nextSendSeq;
          if (seq === 0n) {
            pqZeroBytes(slice);
            this.close("reserved_seq_zero");
            throw new RelayE2eeV2Error("seq_mismatch", "Application record cannot use seq=0.");
          }
          this.nextSendSeq = seq + 1n;
          this.sentRecords += 1;
          this.sentBytes += slice.byteLength;

          const outerType: PqRelayRecordOuterTypeV2 = needsChunking ? "chunk" : "app";
          const nonce = buildRelayRecordV2Nonce(this.sendNoncePrefix, seq);
          const aad = buildRelayRecordV2Aad({
            th: this.transcriptHash,
            session_id: this.routing.session_id_bytes,
            direction: this.sendDirection,
            seq,
            outer_type: outerType,
            ...(resolvedStreamId !== undefined ? { stream_id: resolvedStreamId } : {}),
            ...(needsChunking ? { chunk_index: idx, chunk_total: totalChunks } : {}),
          });

          const ciphertextBytes = await pqAes256GcmEncrypt(
            {
              key: this.sendKey,
              nonce,
              plaintext: slice,
              aad,
            },
            this.provider,
          );
          pqZeroBytes(slice);

          if (this.closed) {
            throw new RelayE2eeV2Error("session_closed", "Session closed while encrypting record.");
          }
          if (beforeEncrypt) {
            beforeEncrypt();
          }

          const ciphertextB64u = pqEncodeBase64Url(ciphertextBytes);
          const ciphertextB64uBytes = pqUtf8Encode(ciphertextB64u).byteLength;
          if (ciphertextB64uBytes > this.limits.maxPayloadBytes) {
            this.close("oversize_payload");
            throw new RelayE2eeV2Error(
              "oversize_payload",
              `Encrypted ciphertext (${ciphertextB64uBytes} bytes) exceeds payload cap (${this.limits.maxPayloadBytes} bytes).`,
              1009,
            );
          }

          const wireFrame: RelayRecordV2WireFrame = Object.freeze({
            v: PQ_PROTOCOL_VERSION_V2,
            type: "RelayRecordV2",
            lane: "owner",
            device_id: this.routing.device_id,
            device_generation: formatStrictU64Decimal(this.routing.device_generation, "device_generation"),
            control_key_epoch: formatStrictU64Decimal(this.routing.control_key_epoch, "control_key_epoch"),
            binding_id: this.routing.binding_id,
            binding_epoch: formatStrictU64Decimal(this.routing.binding_epoch, "binding_epoch"),
            session_id: this.routing.session_id,
            direction: this.sendDirection,
            seq: formatStrictU64Decimal(seq, "seq"),
            outer_type: outerType,
            ...(resolvedStreamId !== undefined ? { stream_id: resolvedStreamId } : {}),
            ...(needsChunking
              ? {
                  chunk_index: formatStrictU64Decimal(idx, "chunk_index"),
                  chunk_total: formatStrictU64Decimal(totalChunks, "chunk_total"),
                }
              : {}),
            ciphertext: ciphertextB64u,
          });

          const { json: serializedJson, bytes: serializedBytes } = serializeAndCheckRelayV2Frame(
            wireFrame,
            this.limits.maxFrameBytes,
          );

          outputs.push({ wireFrame, serializedJson, serializedBytes, seq });
        }

        return outputs;
      } finally {
        pqZeroBytes(plaintextCopy);
      }
    });
  }

  /**
   * Decrypt and verify an inbound `RelayRecordV2` in strict FIFO sequence order.
   * Fails closed (closing the session and zeroing all keys) on any seq gap, duplicate,
   * pre-Finished application record, AEAD/AAD failure, routing mismatch, cross-session
   * substitution, oversize record, rekey limit exceeded, or live authority check failure.
   */
  decryptRecord(
    rawRecord: unknown,
    options?: {
      readonly authorizeBeforeDecrypt?: () => void;
      readonly authorizeAfterDecrypt?: () => void;
    },
  ): Promise<DecryptedRelayRecordResult> {
    const authorizeBefore = options?.authorizeBeforeDecrypt;
    const authorizeAfter = options?.authorizeAfterDecrypt;

    return this.runSerializedRecv(async () => {
      const failClosed = (code: RelayE2eeV2ErrorCode, message: string, closeCode = 1008): never => {
        this.close(code);
        throw new RelayE2eeV2Error(code, message, closeCode);
      };

      if (this.closed) {
        throw new RelayE2eeV2Error(
          "session_closed",
          `Relay E2EE v2 session is closed (${this.closeReason ?? "closed"}).`,
        );
      }

      // Live authority check BEFORE parsing/allocating/decrypting!
      if (authorizeBefore) {
        try {
          authorizeBefore();
        } catch (err) {
          this.close("authority_rejected");
          if (err instanceof RelayE2eeV2Error) throw err;
          throw new RelayE2eeV2Error(
            "authority_rejected",
            err instanceof Error ? err.message : "Live authority check failed.",
            4403,
          );
        }
      }

      let decoded: DecodedRelayRecordV2;
      try {
        decoded =
          typeof rawRecord === "string"
            ? parseRelayRecordV2Json(rawRecord, {
                maxFrameBytes: this.limits.maxFrameBytes,
                maxPayloadBytes: this.limits.maxPayloadBytes,
                maxPlaintextChunkBytes: this.limits.maxPlaintextChunkBytes,
                maxChunksPerStream: this.limits.maxChunksPerStream,
              })
            : parseRelayRecordV2Object(rawRecord, {
                maxFrameBytes: this.limits.maxFrameBytes,
                maxPayloadBytes: this.limits.maxPayloadBytes,
                maxPlaintextChunkBytes: this.limits.maxPlaintextChunkBytes,
                maxChunksPerStream: this.limits.maxChunksPerStream,
              });
      } catch (err) {
        const code = err instanceof RelayE2eeV2Error ? err.code : "invalid_wire_frame";
        const closeCode = err instanceof RelayE2eeV2Error ? err.closeCode : 1008;
        return failClosed(code, err instanceof Error ? err.message : "Invalid RelayRecordV2.", closeCode);
      }

      // Verify exact routing & session binding BEFORE crypto.
      if (
        decoded.device_id !== this.routing.device_id ||
        decoded.device_generation !== this.routing.device_generation ||
        decoded.control_key_epoch !== this.routing.control_key_epoch ||
        decoded.binding_id !== this.routing.binding_id ||
        decoded.binding_epoch !== this.routing.binding_epoch ||
        decoded.session_id !== this.routing.session_id ||
        !pqConstantTimeEqual(decoded.session_id_bytes, this.routing.session_id_bytes)
      ) {
        return failClosed(
          "routing_mismatch",
          "Inbound RelayRecordV2 routing or session_id does not match active session.",
        );
      }

      if (decoded.direction !== this.recvDirection) {
        return failClosed(
          "direction_mismatch",
          `Inbound RelayRecordV2 direction "${decoded.direction}" does not match expected "${this.recvDirection}".`,
        );
      }

      // Enforce 5-second pending handshake deadline prior to peer Finished.
      if (!this.peerFinishedVerified) {
        if (this.nowMs() - this.createdAtMs > this.limits.handshakeTimeoutMs) {
          return failClosed("handshake_timeout", "Peer Finished exceeded 5-second handshake deadline.");
        }
        if (decoded.outer_type !== "finished" || decoded.seq !== 0n) {
          return failClosed(
            "pre_finished_record",
            "Rejected pre-Finished / 0-RTT application record before peer seq=0 Finished.",
          );
        }
      } else {
        if (decoded.outer_type === "finished" || decoded.seq === 0n) {
          return failClosed("seq_mismatch", "Duplicate Finished record or seq=0 after handshake completion.");
        }
      }

      // Exact nextSeq required on ordered socket (reject gaps and duplicates by closing).
      if (decoded.seq !== this.nextRecvSeq) {
        return failClosed(
          "seq_mismatch",
          `Expected inbound seq ${this.nextRecvSeq.toString()}, got ${decoded.seq.toString()}.`,
        );
      }

      const estimatedPlaintextBytes = Math.max(0, decoded.ciphertext.byteLength - PQ_AES_256_GCM_TAG_BYTES);
      const rekeyCheck = evaluateRelayE2eeV2RekeyThresholds({
        establishedAtMs: this.establishedAtMs ?? this.createdAtMs,
        nowMs: this.nowMs(),
        directionRecords: this.receivedRecords,
        directionBytes: this.receivedBytes,
        nextRecords: 1,
        nextBytes: estimatedPlaintextBytes,
        limits: this.limits,
      });
      if (rekeyCheck.required) {
        this.rekeyReason = rekeyCheck.reason ?? "session_age_exceeded";
        return failClosed(
          "rekey_required",
          `Inbound traffic exceeded session rekey threshold (${this.rekeyReason}).`,
        );
      }

      // Authorize & bound chunk streams BEFORE decryption/allocation!
      let existingStream: ActiveInboundStreamV2 | undefined;
      if (decoded.outer_type === "chunk") {
        const sid = decoded.stream_id!;
        const cIdx = Number(decoded.chunk_index!);
        const cTotal = Number(decoded.chunk_total!);
        existingStream = this.inboundStreams.get(sid);
        if (!existingStream) {
          if (this.inboundStreams.size >= this.limits.maxConcurrentStreams) {
            return failClosed(
              "stream_limit_exceeded",
              `Exceeded maximum concurrent encrypted chunk streams (${this.limits.maxConcurrentStreams}).`,
            );
          }
          if (estimatedPlaintextBytes > this.limits.maxInboundReassemblyBytes) {
            return failClosed(
              "reassembly_limit_exceeded",
              "Encrypted chunk exceeds inbound reassembly ceiling.",
              1009,
            );
          }
        } else {
          if (existingStream.chunkTotal !== cTotal) {
            return failClosed("invalid_wire_frame", "Conflicting chunk_total on encrypted stream.");
          }
          if (existingStream.parts.has(cIdx)) {
            return failClosed("seq_mismatch", "Duplicate chunk_index in encrypted stream.");
          }
          if (existingStream.receivedBytes + estimatedPlaintextBytes > this.limits.maxInboundReassemblyBytes) {
            return failClosed(
              "reassembly_limit_exceeded",
              `Encrypted chunk stream exceeded ${this.limits.maxInboundReassemblyBytes}-byte reassembly ceiling.`,
              1009,
            );
          }
        }
      }

      const nonce = buildRelayRecordV2Nonce(this.recvNoncePrefix, decoded.seq);
      const aad = buildRelayRecordV2Aad({
        th: this.transcriptHash,
        session_id: this.routing.session_id_bytes,
        direction: decoded.direction,
        seq: decoded.seq,
        outer_type: decoded.outer_type,
        ...(decoded.stream_id !== undefined ? { stream_id: decoded.stream_id } : {}),
        ...(decoded.chunk_index !== undefined && decoded.chunk_total !== undefined
          ? { chunk_index: decoded.chunk_index, chunk_total: decoded.chunk_total }
          : {}),
      });

      let plaintext: Uint8Array<ArrayBuffer>;
      try {
        plaintext = await pqAes256GcmDecrypt(
          {
            key: this.recvKey,
            nonce,
            ciphertext: decoded.ciphertext,
            aad,
          },
          this.provider,
        );
      } catch {
        return failClosed("aead_failed", "RelayRecordV2 AES-256-GCM authentication failed.");
      }

      if (this.closed) {
        pqZeroBytes(plaintext);
        throw new RelayE2eeV2Error("session_closed", "Session closed during decryption.");
      }

      // Post-decrypt live authority re-check (prevents TOCTOU delivery after revocation mid-await).
      if (authorizeAfter) {
        try {
          authorizeAfter();
        } catch (err) {
          pqZeroBytes(plaintext);
          this.close("authority_rejected");
          if (err instanceof RelayE2eeV2Error) throw err;
          throw new RelayE2eeV2Error(
            "authority_rejected",
            err instanceof Error ? err.message : "Live authority check failed after decrypt.",
            4403,
          );
        }
      }

      if (plaintext.byteLength > this.limits.maxPlaintextChunkBytes) {
        pqZeroBytes(plaintext);
        return failClosed("oversize_chunk", "Decrypted plaintext exceeds 32 KiB chunk ceiling.", 1009);
      }

      // Advance ordered receive counters after AEAD verification succeeds.
      this.nextRecvSeq = decoded.seq + 1n;
      this.receivedRecords += 1;
      this.receivedBytes += plaintext.byteLength;

      if (decoded.outer_type === "finished") {
        const matched =
          plaintext.byteLength === PQ_SHA384_BYTES && pqConstantTimeEqual(plaintext, this.transcriptHash);
        pqZeroBytes(plaintext);
        if (!matched) {
          return failClosed("finished_mismatch", "Peer Finished plaintext did not match transcript hash.");
        }
        this.peerFinishedVerified = true;
        if (this.localFinishedSent && this.establishedAtMs === null) {
          this.establishedAtMs = this.nowMs();
        }
        return { kind: "finished", seq: 0n };
      }

      if (decoded.outer_type === "app") {
        return {
          kind: "app",
          seq: decoded.seq,
          ...(decoded.stream_id !== undefined ? { streamId: decoded.stream_id } : {}),
          plaintextBytes: plaintext,
        };
      }

      // outer_type === "chunk"
      const streamId = decoded.stream_id!;
      const chunkIndex = Number(decoded.chunk_index!);
      const chunkTotal = Number(decoded.chunk_total!);
      let stream = this.inboundStreams.get(streamId);
      if (!stream) {
        stream = {
          streamId,
          chunkTotal,
          parts: new Map(),
          receivedBytes: 0,
        };
        this.inboundStreams.set(streamId, stream);
      }
      if (stream.receivedBytes + plaintext.byteLength > this.limits.maxInboundReassemblyBytes) {
        pqZeroBytes(plaintext);
        return failClosed(
          "reassembly_limit_exceeded",
          `Encrypted chunk stream exceeded ${this.limits.maxInboundReassemblyBytes}-byte reassembly ceiling.`,
          1009,
        );
      }
      stream.parts.set(chunkIndex, plaintext);
      stream.receivedBytes += plaintext.byteLength;

      if (stream.parts.size < stream.chunkTotal) {
        return {
          kind: "chunk_part",
          seq: decoded.seq,
          streamId,
          chunkIndex,
          chunkTotal,
        };
      }

      this.inboundStreams.delete(streamId);
      const ordered: Uint8Array<ArrayBuffer>[] = [];
      for (let i = 0; i < stream.chunkTotal; i += 1) {
        const part = stream.parts.get(i);
        if (!part) {
          return failClosed("invalid_wire_frame", `Missing chunk index ${i} during encrypted reassembly.`);
        }
        ordered.push(part);
      }
      const merged = pqConcatBytes(ordered);
      for (const part of ordered) {
        pqZeroBytes(part);
      }
      return {
        kind: "app",
        seq: decoded.seq,
        streamId,
        plaintextBytes: merged,
      };
    });
  }
}

/* ---------------- Broker-Side Multi-Session Manager ---------------- */

export interface VerifiedClientHelloAuthorityV2 {
  readonly pinnedOwnerPublicKey: PqHybridPublicKey;
  readonly expectedOwnerFingerprintSha384: string;
  readonly allowExistingEd25519OwnerProfile: boolean;
  readonly trustSource: "bridge" | "local_owner_ipc";
  /**
   * On whose word the client key was admitted: approved on this host, or trusted by the account.
   * This is not `trustSource`, which names the transport the hello arrived on.
   */
  readonly keyTrustSource?: "local_sas" | "account";
}

export interface BrokerRelayE2eeV2ManagedEntry {
  readonly session: RelayE2eeV2Session;
  readonly trustSource: "bridge" | "local_owner_ipc";
  readonly pinnedOwnerFingerprintSha384: string;
  /** How the client key was admitted when the session was installed. */
  readonly keyTrustSource?: "local_sas" | "account";
}

export interface BrokerRelayE2eeV2ClosedSession {
  readonly sessionId: string;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly reason: string;
}

export interface BrokerRelayE2eeV2ManagerOptions {
  readonly maxPendingHandshakes?: number;
  readonly maxActiveSessions?: number;
  readonly challengeCacheTtlMs?: number;
  readonly challengeCacheMaxEntries?: number;
  readonly limits?: Partial<RelayE2eeV2SessionLimits>;
  readonly nowMs?: () => number;
  readonly provider?: PqCryptoProvider;
  readonly onSessionsRemoved?: (closedList: ReadonlyArray<BrokerRelayE2eeV2ClosedSession>) => void;
}

interface InFlightHandshakeReservationV2 {
  readonly token: symbol;
  readonly sessionId: string;
  readonly clientRandom: string;
  readonly startedAtMs: number;
  cancelledReason: string | null;
}

export class BrokerRelayE2eeV2Manager {
  private readonly maxPendingHandshakes: number;
  private readonly maxActiveSessions: number;
  private readonly challengeCacheTtlMs: number;
  private readonly challengeCacheMaxEntries: number;
  private readonly limits: RelayE2eeV2SessionLimits;
  private readonly nowMs: () => number;
  private readonly provider: PqCryptoProvider;
  private readonly onSessionsRemoved: ((closedList: ReadonlyArray<BrokerRelayE2eeV2ClosedSession>) => void) | undefined;

  private readonly inFlightHandshakes = new Map<symbol, InFlightHandshakeReservationV2>();
  private readonly inFlightSessionIds = new Set<string>();
  private readonly inFlightClientRandoms = new Set<string>();
  private readonly pendingSessions = new Map<string, BrokerRelayE2eeV2ManagedEntry>();
  private readonly activeSessions = new Map<string, BrokerRelayE2eeV2ManagedEntry>();
  private readonly consumedSessionIds = new Map<string, number>();
  private readonly consumedClientRandoms = new Map<string, number>();

  constructor(options?: BrokerRelayE2eeV2ManagerOptions) {
    this.maxPendingHandshakes = clampPositiveInt(
      options?.maxPendingHandshakes,
      RELAY_E2EE_V2_DEFAULT_MAX_PENDING_HANDSHAKES,
      256,
      1,
    );
    this.maxActiveSessions = clampPositiveInt(
      options?.maxActiveSessions,
      RELAY_E2EE_V2_DEFAULT_MAX_ACTIVE_SESSIONS,
      4_096,
      1,
    );
    this.challengeCacheTtlMs = clampPositiveInt(
      options?.challengeCacheTtlMs,
      RELAY_E2EE_V2_DEFAULT_CHALLENGE_CACHE_TTL_MS,
      24 * 60 * 60 * 1000,
      1_000,
    );
    this.challengeCacheMaxEntries = clampPositiveInt(
      options?.challengeCacheMaxEntries,
      RELAY_E2EE_V2_DEFAULT_CHALLENGE_CACHE_MAX_ENTRIES,
      65_536,
      16,
    );
    this.limits = resolveRelayE2eeV2Limits(options?.limits);
    this.nowMs = options?.nowMs ?? (() => Date.now());
    this.provider = options?.provider ?? webCryptoPqProvider;
    this.onSessionsRemoved = options?.onSessionsRemoved;
  }

  private notifySessionsRemoved(
    removed: ReadonlyArray<{
      readonly sessionId: string;
      readonly bindingId: string;
      readonly bindingEpoch: number;
      readonly reason: string;
    }>,
  ): void {
    if (removed.length === 0 || !this.onSessionsRemoved) return;
    try {
      this.onSessionsRemoved(removed);
    } catch {
      // A notification failure must not abort sweeping or replace protocol errors.
    }
  }

  private purgeExpiredChallenges(now: number): void {
    for (const [k, exp] of this.consumedSessionIds) {
      if (now >= exp) this.consumedSessionIds.delete(k);
    }
    for (const [k, exp] of this.consumedClientRandoms) {
      if (now >= exp) this.consumedClientRandoms.delete(k);
    }
  }

  private consumeChallengeOnce(sessionId: string, clientRandom: string, now: number): void {
    this.purgeExpiredChallenges(now);
    if (this.consumedSessionIds.has(sessionId) || this.consumedClientRandoms.has(clientRandom)) {
      throw new RelayE2eeV2Error(
        "challenge_replayed",
        "RelayHelloV2 session_id or client_random has already been consumed.",
      );
    }
    if (
      this.consumedSessionIds.size >= this.challengeCacheMaxEntries ||
      this.consumedClientRandoms.size >= this.challengeCacheMaxEntries
    ) {
      throw new RelayE2eeV2Error(
        "capacity_exceeded",
        "Relay E2EE v2 single-use challenge cache capacity exceeded.",
        1008,
      );
    }
    const expiresAt = now + this.challengeCacheTtlMs;
    this.consumedSessionIds.set(sessionId, expiresAt);
    this.consumedClientRandoms.set(clientRandom, expiresAt);
  }

  /**
   * Sweep expired pending handshakes (>5s), rekey-exceeded active sessions, and optionally any
   * sessions failing a live authority predicate. Returns closed session descriptors.
   */
  sweep(
    isEntryStillAuthorized?: (entry: BrokerRelayE2eeV2ManagedEntry) => boolean,
  ): ReadonlyArray<{
    readonly sessionId: string;
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly reason: string;
  }> {
    const now = this.nowMs();
    this.purgeExpiredChallenges(now);
    const closedList: Array<{
      readonly sessionId: string;
      readonly bindingId: string;
      readonly bindingEpoch: number;
      readonly reason: string;
    }> = [];

    for (const reservation of this.inFlightHandshakes.values()) {
      if (reservation.cancelledReason === null && now - reservation.startedAtMs > this.limits.handshakeTimeoutMs) {
        reservation.cancelledReason = "handshake_timeout";
      }
    }

    for (const [sid, entry] of this.pendingSessions) {
      let reason: string | null = null;
      if (entry.session.isClosed) {
        reason = entry.session.getStats().closeReason ?? "closed";
      } else if (now - entry.session.createdAtMs > this.limits.handshakeTimeoutMs) {
        reason = "handshake_timeout";
      } else if (isEntryStillAuthorized && !isEntryStillAuthorized(entry)) {
        reason = "authority_rejected";
      }
      if (reason !== null) {
        entry.session.close(reason);
        this.pendingSessions.delete(sid);
        closedList.push({
          sessionId: sid,
          bindingId: entry.session.routing.binding_id,
          bindingEpoch: Number(entry.session.routing.binding_epoch),
          reason,
        });
      }
    }

    for (const [sid, entry] of this.activeSessions) {
      let reason: string | null = null;
      if (entry.session.isClosed) {
        reason = entry.session.getStats().closeReason ?? "closed";
      } else {
        const rekey = entry.session.checkRekeyStatus();
        if (rekey.required) {
          reason = `rekey_required:${rekey.reason ?? "session_age_exceeded"}`;
        } else if (isEntryStillAuthorized && !isEntryStillAuthorized(entry)) {
          reason = "authority_rejected";
        }
      }
      if (reason !== null) {
        entry.session.close(reason);
        this.activeSessions.delete(sid);
        closedList.push({
          sessionId: sid,
          bindingId: entry.session.routing.binding_id,
          bindingEpoch: Number(entry.session.routing.binding_epoch),
          reason,
        });
      }
    }

    return closedList;
  }

  getEntry(sessionId: string): BrokerRelayE2eeV2ManagedEntry | null {
    return this.activeSessions.get(sessionId) ?? this.pendingSessions.get(sessionId) ?? null;
  }

  getActiveEntriesForBinding(bindingId: string, bindingEpoch?: number): readonly BrokerRelayE2eeV2ManagedEntry[] {
    const normalized = bindingId === "-" ? "-" : bindingId.toLowerCase();
    const out: BrokerRelayE2eeV2ManagedEntry[] = [];
    for (const entry of this.activeSessions.values()) {
      if (entry.session.isClosed || !entry.session.isEstablished) continue;
      if (entry.session.routing.binding_id !== normalized) continue;
      if (bindingEpoch !== undefined && Number(entry.session.routing.binding_epoch) !== bindingEpoch) continue;
      out.push(entry);
    }
    return out;
  }

  hasActiveSessionForBinding(bindingId: string, bindingEpoch?: number): boolean {
    return this.getActiveEntriesForBinding(bindingId, bindingEpoch).length > 0;
  }

  hasActiveOrPendingSessionForBinding(bindingId: string, bindingEpoch?: number): boolean {
    const normalized = bindingId === "-" ? "-" : bindingId.toLowerCase();
    for (const map of [this.activeSessions, this.pendingSessions]) {
      for (const entry of map.values()) {
        if (entry.session.isClosed) continue;
        if (entry.session.routing.binding_id !== normalized) continue;
        if (bindingEpoch !== undefined && Number(entry.session.routing.binding_epoch) !== bindingEpoch) continue;
        return true;
      }
    }
    return false;
  }

  getStats(): {
    readonly inFlightCount: number;
    readonly pendingCount: number;
    readonly activeCount: number;
    readonly pendingSessionIds: readonly string[];
    readonly activeSessionIds: readonly string[];
  } {
    return {
      inFlightCount: this.inFlightHandshakes.size,
      pendingCount: this.pendingSessions.size,
      activeCount: this.activeSessions.size,
      pendingSessionIds: [...this.pendingSessions.keys()],
      activeSessionIds: [...this.activeSessions.keys()],
    };
  }

  closeSession(sessionId: string, reason: string): boolean {
    let cancelledInFlight = false;
    for (const reservation of this.inFlightHandshakes.values()) {
      if (reservation.sessionId === sessionId && reservation.cancelledReason === null) {
        reservation.cancelledReason = reason;
        cancelledInFlight = true;
      }
    }
    const pending = this.pendingSessions.get(sessionId);
    if (pending) {
      pending.session.close(reason);
      this.pendingSessions.delete(sessionId);
      return true;
    }
    const active = this.activeSessions.get(sessionId);
    if (active) {
      active.session.close(reason);
      this.activeSessions.delete(sessionId);
      return true;
    }
    return cancelledInFlight;
  }

  closeAll(reason: string): ReadonlyArray<{
    readonly sessionId: string;
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly reason: string;
  }> {
    for (const reservation of this.inFlightHandshakes.values()) {
      if (reservation.cancelledReason === null) {
        reservation.cancelledReason = reason;
      }
    }
    const closed: Array<{
      readonly sessionId: string;
      readonly bindingId: string;
      readonly bindingEpoch: number;
      readonly reason: string;
    }> = [];
    for (const [sid, entry] of this.pendingSessions) {
      entry.session.close(reason);
      closed.push({
        sessionId: sid,
        bindingId: entry.session.routing.binding_id,
        bindingEpoch: Number(entry.session.routing.binding_epoch),
        reason,
      });
    }
    this.pendingSessions.clear();
    for (const [sid, entry] of this.activeSessions) {
      entry.session.close(reason);
      closed.push({
        sessionId: sid,
        bindingId: entry.session.routing.binding_id,
        bindingEpoch: Number(entry.session.routing.binding_epoch),
        reason,
      });
    }
    this.activeSessions.clear();
    return closed;
  }

  /**
   * Process an inbound `RelayHelloV2` on the HostBroker side:
   * - Sweeps expired pending handshakes and synchronously reserves an in-flight slot against
   *   both pending and total session caps BEFORE any expensive verification or crypto.
   * - Strictly parses and validates wire schema and X-Wing PK.
   * - Verifies live authority and exact owner hybrid key pin BEFORE crypto, AFTER signature
   *   verification, AFTER key derivation, and IMMEDIATELY BEFORE installing the pending session
   *   and returning handshake frames (after Finished encryption, with zero remaining awaits).
   * - Consumes `(session_id, client_random)` strictly once and enforces the original 5-second
   *   handshake deadline across every async boundary.
   * - Releases the in-flight slot on every exit path and zeroes keys on any abort.
   */
  async acceptClientHelloV2(params: {
    readonly rawHello: unknown;
    readonly authorizeHello: (decoded: DecodedRelayClientHelloV2) => VerifiedClientHelloAuthorityV2;
    readonly hostSigner: RelayE2eeV2HostHybridSigner;
    readonly serverRandomOverrideForTest?: Uint8Array;
    readonly xwingEncapsSeedOverrideForTest?: Uint8Array;
  }): Promise<{
    readonly sessionId: string;
    readonly serverHello: RelayServerHelloV2WireFrame;
    readonly serverFinished: RelayRecordV2WireFrame;
    readonly entry: BrokerRelayE2eeV2ManagedEntry;
  }> {
    const swept = this.sweep();
    this.notifySessionsRemoved(swept);

    const totalPendingBefore = this.pendingSessions.size + this.inFlightHandshakes.size;
    if (totalPendingBefore >= this.maxPendingHandshakes) {
      throw new RelayE2eeV2Error(
        "capacity_exceeded",
        `Pending Relay E2EE v2 handshakes reached limit (${this.maxPendingHandshakes}).`,
      );
    }
    if (totalPendingBefore + this.activeSessions.size >= this.maxActiveSessions) {
      throw new RelayE2eeV2Error(
        "capacity_exceeded",
        `Active Relay E2EE v2 sessions reached limit (${this.maxActiveSessions}).`,
      );
    }

    const decoded =
      typeof params.rawHello === "string"
        ? parseRelayClientHelloV2Json(params.rawHello, { maxFrameBytes: this.limits.maxFrameBytes })
        : parseRelayClientHelloV2Object(params.rawHello, { maxFrameBytes: this.limits.maxFrameBytes });

    const startedAtMs = this.nowMs();
    this.purgeExpiredChallenges(startedAtMs);
    const sid = decoded.routing.session_id;
    const clientRandomStr = decoded.wireFrame.client_random;
    if (
      this.consumedSessionIds.has(sid) ||
      this.consumedClientRandoms.has(clientRandomStr) ||
      this.inFlightSessionIds.has(sid) ||
      this.inFlightClientRandoms.has(clientRandomStr) ||
      this.pendingSessions.has(sid) ||
      this.activeSessions.has(sid)
    ) {
      throw new RelayE2eeV2Error(
        "challenge_replayed",
        "RelayHelloV2 session_id or client_random has already been consumed or is in progress.",
      );
    }

    // Pre-crypto live authority check + exact pin snapshot.
    const initialAuth = params.authorizeHello(decoded);
    const pinnedOwnerPk: PqHybridPublicKey = {
      suite: initialAuth.pinnedOwnerPublicKey.suite,
      classicalPublicKey: pqToArrayBufferBytes(initialAuth.pinnedOwnerPublicKey.classicalPublicKey),
      mlDsa65PublicKey: pqToArrayBufferBytes(initialAuth.pinnedOwnerPublicKey.mlDsa65PublicKey),
    };
    const expectedOwnerFp = initialAuth.expectedOwnerFingerprintSha384.trim().toLowerCase();
    const allowEdOwner = initialAuth.allowExistingEd25519OwnerProfile;

    if (!isPqSigSuiteAllowedForRolePolicy("owner", decoded.signature.suite, {
      allowExistingEd25519OwnerProfile: allowEdOwner,
    })) {
      throw new RelayE2eeV2Error(
        "pin_mismatch",
        `Owner signature suite "${decoded.signature.suite}" is not permitted by role policy.`,
      );
    }
    if (decoded.signature.suite !== pinnedOwnerPk.suite) {
      throw new RelayE2eeV2Error("pin_mismatch", "Client Hello signature suite does not match pinned owner key.");
    }
    if (!SHA384_HEX_RE.test(expectedOwnerFp)) {
      throw new RelayE2eeV2Error("pin_mismatch", "Pinned owner SHA-384 hybrid fingerprint is malformed.");
    }

    const hostMlDsaSkCopy = pqToArrayBufferBytes(params.hostSigner.mlDsa65SecretKey);
    const signHostClassical = params.hostSigner.signClassical;
    const hostDeviceKeyId = params.hostSigner.deviceKeyId;
    if (decoded.routing.device_key_id !== hostDeviceKeyId) {
      pqZeroBytes(hostMlDsaSkCopy);
      throw new RelayE2eeV2Error("pin_mismatch", "Client Hello device_key_id does not match host hybrid identity.");
    }

    // Synchronously reserve capacity BEFORE any awaited verification, signing, KDF, or AEAD work.
    const reservation: InFlightHandshakeReservationV2 = {
      token: Symbol("relay-v2-inflight"),
      sessionId: sid,
      clientRandom: clientRandomStr,
      startedAtMs,
      cancelledReason: null,
    };
    this.inFlightHandshakes.set(reservation.token, reservation);
    this.inFlightSessionIds.add(sid);
    this.inFlightClientRandoms.add(clientRandomStr);

    const assertLivePinAndDeadline = (): VerifiedClientHelloAuthorityV2 => {
      if (reservation.cancelledReason !== null) {
        if (reservation.cancelledReason === "handshake_timeout") {
          throw new RelayE2eeV2Error("handshake_timeout", "RelayHelloV2 processing exceeded handshake deadline.");
        }
        throw new RelayE2eeV2Error(
          "session_closed",
          `RelayHelloV2 cancelled before installation (${reservation.cancelledReason}).`,
        );
      }
      if (this.nowMs() - startedAtMs > this.limits.handshakeTimeoutMs) {
        throw new RelayE2eeV2Error("handshake_timeout", "RelayHelloV2 processing exceeded handshake deadline.");
      }
      const liveAuth = params.authorizeHello(decoded);
      const liveFp = liveAuth.expectedOwnerFingerprintSha384.trim().toLowerCase();
      if (
        liveAuth.pinnedOwnerPublicKey.suite !== pinnedOwnerPk.suite ||
        liveAuth.allowExistingEd25519OwnerProfile !== allowEdOwner ||
        liveAuth.trustSource !== initialAuth.trustSource ||
        !pqConstantTimeEqual(liveAuth.pinnedOwnerPublicKey.classicalPublicKey, pinnedOwnerPk.classicalPublicKey) ||
        !pqConstantTimeEqual(liveAuth.pinnedOwnerPublicKey.mlDsa65PublicKey, pinnedOwnerPk.mlDsa65PublicKey) ||
        !pqConstantTimeEqual(pqUtf8Encode(liveFp), pqUtf8Encode(expectedOwnerFp))
      ) {
        throw new RelayE2eeV2Error(
          "pin_mismatch",
          "Owner key pin changed during RelayHelloV2 handshake.",
          4403,
        );
      }
      return liveAuth;
    };

    let xwingSharedSecret: Uint8Array<ArrayBuffer> | null = null;
    let session: RelayE2eeV2Session | null = null;
    let installed = false;
    try {
      const computedOwnerFp = await pqComputeHybridKeyFingerprint(
        {
          role: "owner",
          suite: pinnedOwnerPk.suite,
          classicalPublicKey: pinnedOwnerPk.classicalPublicKey,
          mlDsa65PublicKey: pinnedOwnerPk.mlDsa65PublicKey,
        },
        this.provider,
      );
      if (!pqConstantTimeEqual(pqUtf8Encode(computedOwnerFp.fingerprintSha384), pqUtf8Encode(expectedOwnerFp))) {
        throw new RelayE2eeV2Error("pin_mismatch", "Pinned owner hybrid key does not match SHA-384 fingerprint.");
      }

      const clientPreimage = buildRelayClientHelloV2Preimage(decoded.params);
      const clientSigOk = await pqVerifyHybrid(
        {
          role: "owner",
          pinnedPublicKey: pinnedOwnerPk,
          signature: decoded.signature,
          message: clientPreimage,
        },
        this.provider,
      );
      if (!clientSigOk) {
        throw new RelayE2eeV2Error("pin_mismatch", "Owner hybrid signature on RelayHelloV2 failed verification.");
      }

      // Post-verify live pin + original deadline check, then consume single-use challenge once.
      assertLivePinAndDeadline();
      this.consumeChallengeOnce(sid, clientRandomStr, this.nowMs());

      const serverRandom = params.serverRandomOverrideForTest
        ? pqToArrayBufferBytes(params.serverRandomOverrideForTest)
        : this.provider.randomBytes(PQ_RELAY_RANDOM_BYTES);
      if (serverRandom.byteLength !== PQ_RELAY_RANDOM_BYTES) {
        throw new RelayE2eeV2Error("invalid_wire_frame", "server_random must be exactly 32 bytes.");
      }

      const encaps = xwingEncapsulate(decoded.params.client_ephemeral_xwing_pk, {
        ...(params.xwingEncapsSeedOverrideForTest ? { seed: params.xwingEncapsSeedOverrideForTest } : {}),
        provider: this.provider,
      });
      xwingSharedSecret = encaps.sharedSecret;

      const serverHelloParams: RelayServerHelloV2Params = {
        clientHello: decoded.params,
        server_random: serverRandom,
        kem_ct: encaps.cipherText,
      };
      const serverPreimage = buildRelayServerHelloV2Preimage(serverHelloParams);
      const hostSig = await pqSignHybrid(
        {
          suite: "ed25519+ml-dsa-65",
          role: "host",
          message: serverPreimage,
          signClassical: signHostClassical,
          mlDsa65SecretKey: hostMlDsaSkCopy,
        },
        this.provider,
      );

      const th = await computeRelayHandshakeV2TranscriptHash(serverHelloParams, this.provider);
      const keys = await deriveRelaySessionV2Keys(th, xwingSharedSecret, this.provider);

      // Re-check live pin + original deadline after signing and KDF before constructing session.
      try {
        assertLivePinAndDeadline();
      } catch (err) {
        pqZeroBytes(keys.c2sKey, keys.s2cKey, keys.c2sNoncePrefix, keys.s2cNoncePrefix);
        throw err;
      }

      session = new RelayE2eeV2Session({
        role: "broker",
        routing: decoded.routing,
        transcriptHash: th,
        keys,
        createdAtMs: startedAtMs,
        limits: this.limits,
        nowMs: this.nowMs,
        provider: this.provider,
      });

      const finishedOut = await session.buildFinishedRecord();

      const serverHello: RelayServerHelloV2WireFrame = Object.freeze({
        v: PQ_PROTOCOL_VERSION_V2,
        type: "RelayHelloAckV2",
        lane: "owner",
        suite: decoded.routing.suite,
        device_id: decoded.routing.device_id,
        device_generation: formatStrictU64Decimal(decoded.routing.device_generation, "device_generation"),
        control_key_epoch: formatStrictU64Decimal(decoded.routing.control_key_epoch, "control_key_epoch"),
        binding_id: decoded.routing.binding_id,
        binding_epoch: formatStrictU64Decimal(decoded.routing.binding_epoch, "binding_epoch"),
        session_id: sid,
        server_random: pqEncodeBase64Url(serverRandom),
        kem_ct: pqEncodeBase64Url(encaps.cipherText),
        signature: Object.freeze(encodeHybridSignatureCarrierV2(hostSig)),
      });
      serializeAndCheckRelayV2Frame(serverHello, this.limits.maxFrameBytes);

      // Final synchronous gate IMMEDIATELY BEFORE installing pending session and returning frames
      // (after Finished encryption, with zero awaits remaining): verify original 5s deadline,
      // exact live pin/authority, and capacity invariants.
      const finalAuth = assertLivePinAndDeadline();
      const otherPending = this.pendingSessions.size + (this.inFlightHandshakes.size - 1);
      if (
        otherPending + 1 > this.maxPendingHandshakes ||
        otherPending + 1 + this.activeSessions.size > this.maxActiveSessions ||
        this.pendingSessions.has(sid) ||
        this.activeSessions.has(sid)
      ) {
        throw new RelayE2eeV2Error("capacity_exceeded", "Relay E2EE v2 session limit reached.");
      }

      const entry: BrokerRelayE2eeV2ManagedEntry = {
        session,
        trustSource: finalAuth.trustSource,
        pinnedOwnerFingerprintSha384: expectedOwnerFp,
        ...(finalAuth.keyTrustSource !== undefined ? { keyTrustSource: finalAuth.keyTrustSource } : {}),
      };
      this.inFlightHandshakes.delete(reservation.token);
      this.inFlightSessionIds.delete(sid);
      this.inFlightClientRandoms.delete(clientRandomStr);
      installed = true;
      this.pendingSessions.set(sid, entry);

      return {
        sessionId: sid,
        serverHello,
        serverFinished: finishedOut.wireFrame,
        entry,
      };
    } finally {
      pqZeroBytes(hostMlDsaSkCopy, xwingSharedSecret);
      if (!installed) {
        if (session && !session.isClosed) {
          session.close("handshake_aborted");
        }
        this.inFlightHandshakes.delete(reservation.token);
        this.inFlightSessionIds.delete(sid);
        this.inFlightClientRandoms.delete(clientRandomStr);
      }
    }
  }

  /**
   * Decrypt an inbound `RelayRecordV2` for a pending or active session.
   * Transitions a pending session to active strictly upon verified `seq = 0` Client Finished.
   * Fails closed and removes/destroys the session on any error or authority rejection.
   */
  async handleInboundRecordV2(params: {
    readonly rawRecord: unknown;
    readonly revalidateAuthority: (entry: BrokerRelayE2eeV2ManagedEntry) => void;
  }): Promise<{
    readonly entry: BrokerRelayE2eeV2ManagedEntry;
    readonly result: DecryptedRelayRecordResult;
  }> {
    const swept = this.sweep();
    this.notifySessionsRemoved(swept);

    // Pre-parse session_id strictly so unknown/cross-session records fail closed before lookup.
    const preParsed =
      typeof params.rawRecord === "string"
        ? parseRelayRecordV2Json(params.rawRecord, {
            maxFrameBytes: this.limits.maxFrameBytes,
            maxPayloadBytes: this.limits.maxPayloadBytes,
            maxPlaintextChunkBytes: this.limits.maxPlaintextChunkBytes,
            maxChunksPerStream: this.limits.maxChunksPerStream,
          })
        : parseRelayRecordV2Object(params.rawRecord, {
            maxFrameBytes: this.limits.maxFrameBytes,
            maxPayloadBytes: this.limits.maxPayloadBytes,
            maxPlaintextChunkBytes: this.limits.maxPlaintextChunkBytes,
            maxChunksPerStream: this.limits.maxChunksPerStream,
          });

    const sid = preParsed.session_id;
    const isPending = this.pendingSessions.has(sid);
    const entry = isPending ? this.pendingSessions.get(sid) : this.activeSessions.get(sid);
    if (!entry) {
      throw new RelayE2eeV2Error("session_closed", "Unknown or closed Relay E2EE v2 session.");
    }

    try {
      const result = await entry.session.decryptRecord(preParsed.wireFrame, {
        authorizeBeforeDecrypt: () => params.revalidateAuthority(entry),
        authorizeAfterDecrypt: () => params.revalidateAuthority(entry),
      });

      if (result.kind === "finished" && isPending) {
        this.pendingSessions.delete(sid);
        this.activeSessions.set(sid, entry);
      }

      return { entry, result };
    } catch (err) {
      const reason = err instanceof RelayE2eeV2Error ? err.code : "decrypt_failed";
      entry.session.close(reason);
      this.pendingSessions.delete(sid);
      this.activeSessions.delete(sid);
      this.notifySessionsRemoved([
        {
          sessionId: sid,
          bindingId: entry.session.routing.binding_id,
          bindingEpoch: Number(entry.session.routing.binding_epoch),
          reason,
        },
      ]);
      throw err;
    }
  }
}

/* ---------------- Re-exports for Convenience ---------------- */

export {
  PQ_RELAY_DIRECTIONS_V2,
  PQ_ML_DSA_65_SECRET_KEY_BYTES,
  PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
  PQ_ED25519_PUBLIC_KEY_BYTES,
  PQ_P256_PUBLIC_KEY_BYTES,
  PQ_XWING_PUBLIC_KEY_BYTES,
  PQ_XWING_SECRET_KEY_BYTES,
  PQ_XWING_CIPHERTEXT_BYTES,
};
