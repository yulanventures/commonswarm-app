/**
 * PQC Slice D: App-Owned 256-Bit Local Vault (`commonswarm-local-vault-v2`).
 *
 * Browser-safe core module (zero `node:*`, `Buffer`, or `localStorage` dependencies)
 * shared by HostBroker (Node), Desktop (Electron main), Mobile (Expo/Hermes), and Web.
 *
 * Security invariants:
 * - Generates a random 32-byte (256-bit) vault KEK per vault key version and wraps it
 *   behind a pluggable `VaultKeyHandle` performing wrap/unwrap internally with backup
 *   and sync explicitly disabled.
 * - Explicitly refuses weak wrapper-only storage (such as Electron `safeStorage` alone)
 *   and never reads OS Keychains directly, enumerates system credential stores, accesses
 *   browser profiles, or exposes secrets over renderer IPC.
 * - Where no approved app-owned non-synced platform key handle is available, requires a
 *   separately provisioned 256-bit high-entropy unlock key or disables persistence.
 * - Stays locked on any error and zeroes all in-memory KEK copies on error, `lock()`, or
 *   `destroy()`.
 * - Encrypts every record with AES-256-GCM, a fresh random 96-bit nonce, full 128-bit tag,
 *   per-KEK write-counter enforcement strictly below 2^32, and exact canonical LP AAD:
 *   `commonswarm-local-vault-v2, vault_id, schema, logical_slot, account_id, key_version`.
 * - Supports atomic in-process v1 -> v2 migration with mandatory verified decrypt readback
 *   before legacy removal, leaving legacy data intact on any error.
 */
import {
  PQ_AES_256_GCM_KEY_BYTES,
  PQ_AES_256_GCM_NONCE_BYTES,
  PQ_AES_256_GCM_TAG_BYTES,
  PQ_PROTOCOL_VERSION_V2,
  PqCryptoError,
  assertStrictObjectKeys,
  formatStrictU64Decimal,
  normalizePqU64,
  parseStrictJsonObject,
  parseStrictU64Decimal,
  pqAes256GcmDecrypt,
  pqAes256GcmEncrypt,
  pqAssertWellFormedUnicode,
  pqConstantTimeEqual,
  pqDecodeBase64Url,
  pqDeriveKeyK,
  pqEncodeBase64Url,
  pqEncodeFields,
  pqIsAllZeroBytes,
  pqSha384,
  pqToArrayBufferBytes,
  pqUtf8Encode,
  pqZeroBytes,
  webCryptoPqProvider,
  type PqCryptoProvider,
  type PqU64Input,
} from "./pq-crypto.js";

/* ---------------- Constants & Closed Enums ---------------- */

export const LOCAL_VAULT_V2_DOMAIN = "commonswarm-local-vault-v2" as const;
export const LOCAL_VAULT_KEK_WRAP_DOMAIN_V2 = "commonswarm-local-vault-kek-wrap-v2" as const;
export const LOCAL_VAULT_KEK_WRAP_KDF_LABEL_V2 = "commonswarm-local-vault-kek-wrap-key-v2" as const;

export const LOCAL_VAULT_V2_SUITE = "aes-256-gcm" as const;
export const LOCAL_VAULT_V2_KEK_BYTES = PQ_AES_256_GCM_KEY_BYTES;
export const LOCAL_VAULT_V2_NONCE_BYTES = PQ_AES_256_GCM_NONCE_BYTES;
export const LOCAL_VAULT_V2_TAG_BYTES = PQ_AES_256_GCM_TAG_BYTES;
export const LOCAL_VAULT_V2_UNLOCK_KEY_BYTES = 32 as const;

/** Hard ceiling strictly below 2^32 AES-GCM random-nonce encryptions per KEK version. */
export const LOCAL_VAULT_HARD_MAX_WRITES_PER_KEK = 1n << 30n;
/** Default write limit per KEK version before requiring rotation. */
export const LOCAL_VAULT_DEFAULT_MAX_WRITES_PER_KEK = 1n << 28n;

export const LOCAL_VAULT_DEFAULT_MAX_DOCUMENT_BYTES = 4 * 1024 * 1024;
export const LOCAL_VAULT_DEFAULT_MAX_RECORD_PLAINTEXT_BYTES = 256 * 1024;
export const LOCAL_VAULT_MAX_FIELD_UTF8_BYTES = 512;

export const LOCAL_VAULT_DEVICE_SCOPE_ACCOUNT_ID = "-" as const;

/**
 * Standardized logical record schemas supported by `LocalVaultV2`, including scoped slots
 * compatible with Slice 4c Gate 11 MCP OAuth connector tokens.
 */
export const LOCAL_VAULT_V2_SCHEMAS = Object.freeze({
  credentials: "commonswarm.credentials.v2",
  controlKey: "commonswarm.control_key.v2",
  brokerIdentitySeed: "commonswarm.broker.identity_seed.v2",
  engineData: "commonswarm.engine.data.v2",
  drafts: "commonswarm.drafts.v2",
  mcpOAuthTokens: "commonswarm.mcp.oauth_tokens.v2",
} as const);

export type LocalVaultV2Schema =
  (typeof LOCAL_VAULT_V2_SCHEMAS)[keyof typeof LOCAL_VAULT_V2_SCHEMAS];

export const LOCAL_VAULT_TRUST_CLASSES = Object.freeze([
  "app_owned_hardware_handle",
  "provisioned_unlock_key",
  "ephemeral_memory_only",
] as const);

export type VaultKeyHandleTrustClass = (typeof LOCAL_VAULT_TRUST_CLASSES)[number];

export const BROWSER_ORIGIN_COMPROMISE_WARNING =
  "Origin compromise remains an endpoint compromise; browser private material requires a reviewed native or user-unlocked vault, or ephemeral pairing." as const;

const textDecoder = new TextDecoder("utf-8", { fatal: true });

/* ---------------- Typed Errors ---------------- */

export type LocalVaultV2ErrorCode =
  | "vault_locked"
  | "persistence_disabled"
  | "weak_key_handle"
  | "invalid_unlock_key"
  | "invalid_field"
  | "invalid_envelope"
  | "aad_mismatch"
  | "auth_failed"
  | "kek_missing"
  | "kek_write_limit_reached"
  | "oversize_input"
  | "migration_failed"
  | "readback_verification_failed"
  | "secret_in_log_refused"
  | "ipc_secret_refused";

export class LocalVaultV2Error extends Error {
  readonly code: LocalVaultV2ErrorCode;

  constructor(code: LocalVaultV2ErrorCode, message: string) {
    super(message);
    this.name = "LocalVaultV2Error";
    this.code = code;
  }
}

/* ---------------- Strict Field Validation & Slot Helpers ---------------- */

function requireBoundedNonEmptyUtf8(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new LocalVaultV2Error("invalid_field", `${fieldName} must be a non-empty string.`);
  }
  try {
    pqAssertWellFormedUnicode(value, fieldName);
  } catch {
    throw new LocalVaultV2Error("invalid_field", `${fieldName} contains invalid Unicode.`);
  }
  if (pqUtf8Encode(value).byteLength > LOCAL_VAULT_MAX_FIELD_UTF8_BYTES) {
    throw new LocalVaultV2Error(
      "oversize_input",
      `${fieldName} exceeds maximum length of ${LOCAL_VAULT_MAX_FIELD_UTF8_BYTES} UTF-8 bytes.`,
    );
  }
  return value;
}

const MCP_CONNECTOR_ID_RE = /^[a-zA-Z0-9._:@/-]{1,160}$/;

/**
 * Build a scoped logical slot identifier for MCP OAuth connector tokens (Slice 4c Gate 11).
 */
export function buildMcpConnectorTokenSlot(connectorId: string, tokenKind = "oauth_bundle"): string {
  if (typeof connectorId !== "string" || !MCP_CONNECTOR_ID_RE.test(connectorId)) {
    throw new LocalVaultV2Error("invalid_field", "Invalid MCP connectorId for vault slot.");
  }
  if (typeof tokenKind !== "string" || !/^[a-z0-9_-]{1,64}$/.test(tokenKind)) {
    throw new LocalVaultV2Error("invalid_field", "Invalid MCP tokenKind for vault slot.");
  }
  return `mcp_connector:${connectorId}:${tokenKind}`;
}

/**
 * Compute an unambiguous, collision-free map key for `(schema, account_id, logical_slot)`.
 */
export function buildLocalVaultRecordKey(params: {
  readonly schema: string;
  readonly logical_slot: string;
  readonly account_id: string;
}): string {
  const schema = requireBoundedNonEmptyUtf8(params.schema, "schema");
  const logicalSlot = requireBoundedNonEmptyUtf8(params.logical_slot, "logical_slot");
  const accountId = requireBoundedNonEmptyUtf8(params.account_id, "account_id");
  const encoded = pqEncodeFields([
    { kind: "utf8", value: schema },
    { kind: "utf8", value: accountId },
    { kind: "utf8", value: logicalSlot },
  ]);
  return pqEncodeBase64Url(encoded);
}

/* ---------------- Exact Canonical LP AAD Builders ---------------- */

export interface LocalVaultV2AadParams {
  readonly vault_id: string;
  readonly schema: string;
  readonly logical_slot: string;
  readonly account_id: string;
  readonly key_version: PqU64Input;
}

/**
 * Exact canonical LP AAD for `commonswarm-local-vault-v2`:
 * `commonswarm-local-vault-v2, vault_id, schema, logical_slot, account_id, key_version`.
 */
export function buildLocalVaultV2Aad(params: LocalVaultV2AadParams): Uint8Array<ArrayBuffer> {
  const vaultId = requireBoundedNonEmptyUtf8(params.vault_id, "vault_id");
  const schema = requireBoundedNonEmptyUtf8(params.schema, "schema");
  const logicalSlot = requireBoundedNonEmptyUtf8(params.logical_slot, "logical_slot");
  const accountId = requireBoundedNonEmptyUtf8(params.account_id, "account_id");
  let keyVersion: bigint;
  try {
    keyVersion = normalizePqU64(params.key_version, "key_version");
  } catch {
    throw new LocalVaultV2Error("invalid_field", "key_version must be a valid uint64 >= 1.");
  }
  if (keyVersion < 1n) {
    throw new LocalVaultV2Error("invalid_field", "key_version must be >= 1.");
  }
  return pqEncodeFields([
    { kind: "utf8", value: LOCAL_VAULT_V2_DOMAIN },
    { kind: "utf8", value: vaultId },
    { kind: "utf8", value: schema },
    { kind: "utf8", value: logicalSlot },
    { kind: "utf8", value: accountId },
    { kind: "u64", value: keyVersion },
  ]);
}

export interface LocalVaultKekWrapContext {
  readonly vault_id: string;
  readonly key_version: bigint;
  readonly handle_id: string;
}

export function buildLocalVaultKekWrapAad(ctx: LocalVaultKekWrapContext): Uint8Array<ArrayBuffer> {
  const vaultId = requireBoundedNonEmptyUtf8(ctx.vault_id, "vault_id");
  const handleId = requireBoundedNonEmptyUtf8(ctx.handle_id, "handle_id");
  if (ctx.key_version < 1n) {
    throw new LocalVaultV2Error("invalid_field", "key_version must be >= 1.");
  }
  return pqEncodeFields([
    { kind: "utf8", value: LOCAL_VAULT_KEK_WRAP_DOMAIN_V2 },
    { kind: "utf8", value: vaultId },
    { kind: "u64", value: ctx.key_version },
    { kind: "utf8", value: handleId },
  ]);
}

/* ---------------- Pluggable VaultKeyHandle Contract ---------------- */

export interface WrappedVaultKekV2 {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly key_version: string;
  readonly handle_id: string;
  readonly trust_class: Exclude<VaultKeyHandleTrustClass, "ephemeral_memory_only">;
  readonly wrap_alg: string;
  readonly wrapped_kek: string;
}

export interface VaultKeyHandleCapabilities {
  readonly handleId: string;
  readonly trustClass: VaultKeyHandleTrustClass;
  /** Must be `true` for any persistent vault: OS cloud backup excluded. */
  readonly backupDisabled: boolean;
  /** Must be `true` for any persistent vault: cross-device keychain/cloud sync excluded. */
  readonly syncDisabled: boolean;
  /** Must be `true` for any persistent vault: wrap/unwrap executes internally inside handle boundary. */
  readonly performsInternalUnwrap: boolean;
  /** Explicit flag rejecting weak wrapper-only backends such as raw Electron safeStorage alone. */
  readonly isWeakWrapperOnly?: boolean;
  /** Whether persistence is permitted under this handle. */
  readonly persistenceAllowed: boolean;
}

export interface VaultKeyHandle {
  readonly capabilities: VaultKeyHandleCapabilities;
  isAvailable(): boolean | Promise<boolean>;
  wrapKek(kekBytes: Uint8Array, context: LocalVaultKekWrapContext): Promise<WrappedVaultKekV2>;
  unwrapKek(wrapped: WrappedVaultKekV2, context: LocalVaultKekWrapContext): Promise<Uint8Array<ArrayBuffer>>;
  lock?(): void;
  destroy?(): void;
}

/**
 * Enforce Section D key-handle invariants before allowing persistent vault operations.
 */
export async function assertApprovedPersistentVaultKeyHandle(handle: VaultKeyHandle | null | undefined): Promise<void> {
  if (!handle || !handle.capabilities) {
    throw new LocalVaultV2Error(
      "persistence_disabled",
      "No approved app-owned key handle or provisioned high-entropy unlock key is available; persistence is disabled.",
    );
  }
  const caps = handle.capabilities;
  if (!caps.persistenceAllowed || caps.trustClass === "ephemeral_memory_only") {
    throw new LocalVaultV2Error(
      "persistence_disabled",
      "Vault key handle does not permit persistent storage.",
    );
  }
  if (caps.isWeakWrapperOnly === true) {
    throw new LocalVaultV2Error(
      "weak_key_handle",
      "Refused weak wrapper-only storage backend for 256-bit vault KEK.",
    );
  }
  if (
    caps.trustClass !== "app_owned_hardware_handle" &&
    caps.trustClass !== "provisioned_unlock_key"
  ) {
    throw new LocalVaultV2Error(
      "weak_key_handle",
      `Unsupported persistent vault trust class: ${String(caps.trustClass)}.`,
    );
  }
  if (caps.backupDisabled !== true || caps.syncDisabled !== true) {
    throw new LocalVaultV2Error(
      "weak_key_handle",
      "Persistent vault key handle MUST disable OS backup and cross-device sync.",
    );
  }
  if (caps.performsInternalUnwrap !== true) {
    throw new LocalVaultV2Error(
      "weak_key_handle",
      "Persistent vault key handle MUST perform KEK unwrap internally.",
    );
  }
  requireBoundedNonEmptyUtf8(caps.handleId, "handleId");
  let available = false;
  try {
    available = Boolean(await handle.isAvailable());
  } catch {
    throw new LocalVaultV2Error("vault_locked", "Vault key handle availability check failed; vault remains locked.");
  }
  if (!available) {
    throw new LocalVaultV2Error("vault_locked", "Vault key handle is unavailable; vault remains locked.");
  }
}

/**
 * Validate a separately provisioned high-entropy 256-bit unlock key.
 * Rejects < 32 bytes, all-zero buffers, and degenerate low-diversity byte patterns.
 */
export function assertHighEntropyUnlockKey(unlockKey: Uint8Array): Uint8Array<ArrayBuffer> {
  if (!(unlockKey instanceof Uint8Array) || unlockKey.byteLength !== LOCAL_VAULT_V2_UNLOCK_KEY_BYTES) {
    throw new LocalVaultV2Error(
      "invalid_unlock_key",
      `Provisioned unlock key must be exactly ${LOCAL_VAULT_V2_UNLOCK_KEY_BYTES} bytes (256 bits).`,
    );
  }
  const copy = pqToArrayBufferBytes(unlockKey);
  if (pqIsAllZeroBytes(copy)) {
    pqZeroBytes(copy);
    throw new LocalVaultV2Error("invalid_unlock_key", "Provisioned unlock key must not be all-zero.");
  }
  const uniqueBytes = new Set<number>();
  for (let i = 0; i < copy.byteLength; i += 1) {
    uniqueBytes.add(copy[i]!);
  }
  if (uniqueBytes.size < 8) {
    pqZeroBytes(copy);
    throw new LocalVaultV2Error(
      "invalid_unlock_key",
      "Provisioned unlock key failed minimum byte-diversity entropy check.",
    );
  }
  return copy;
}

/**
 * Create a `VaultKeyHandle` backed by a separately provisioned 256-bit high-entropy unlock key.
 * Uses HKDF-SHA-384 + AES-256-GCM with LP wrap context AAD (`vault_id, key_version, handle_id`).
 * Call `lock()` or `destroy()` to zero the unlock key bytes in memory.
 */
export function createProvisionedUnlockKeyHandle(options: {
  readonly handleId: string;
  readonly unlockKey: Uint8Array;
  readonly provider?: PqCryptoProvider;
}): VaultKeyHandle {
  const handleId = requireBoundedNonEmptyUtf8(options.handleId, "handleId");
  const provider = options.provider ?? webCryptoPqProvider;
  let secretKey: Uint8Array<ArrayBuffer> | null = assertHighEntropyUnlockKey(options.unlockKey);

  const capabilities: VaultKeyHandleCapabilities = Object.freeze({
    handleId,
    trustClass: "provisioned_unlock_key",
    backupDisabled: true,
    syncDisabled: true,
    performsInternalUnwrap: true,
    isWeakWrapperOnly: false,
    persistenceAllowed: true,
  });

  const requireSecret = (): Uint8Array<ArrayBuffer> => {
    if (!secretKey) {
      throw new LocalVaultV2Error("vault_locked", "Provisioned unlock key handle is locked.");
    }
    return secretKey;
  };

  const lockAndZero = (): void => {
    if (secretKey) {
      pqZeroBytes(secretKey);
      secretKey = null;
    }
  };

  return {
    capabilities,
    isAvailable(): boolean {
      return secretKey !== null;
    },
    async wrapKek(kekBytes: Uint8Array, context: LocalVaultKekWrapContext): Promise<WrappedVaultKekV2> {
      const unlockSecret = requireSecret();
      if (!(kekBytes instanceof Uint8Array) || kekBytes.byteLength !== LOCAL_VAULT_V2_KEK_BYTES) {
        throw new LocalVaultV2Error("invalid_field", "Vault KEK must be 32 bytes.");
      }
      if (context.handle_id !== handleId) {
        throw new LocalVaultV2Error("aad_mismatch", "KEK wrap handle_id mismatch.");
      }
      const aad = buildLocalVaultKekWrapAad(context);
      const th = await pqSha384(aad, provider);
      const wrapKey = await pqDeriveKeyK(
        LOCAL_VAULT_KEK_WRAP_KDF_LABEL_V2,
        th,
        unlockSecret,
        PQ_AES_256_GCM_KEY_BYTES,
        provider,
      );
      const nonce = provider.randomBytes(LOCAL_VAULT_V2_NONCE_BYTES);
      const kekCopy = pqToArrayBufferBytes(kekBytes);
      try {
        const ct = await pqAes256GcmEncrypt(
          { key: wrapKey, nonce, plaintext: kekCopy, aad },
          provider,
        );
        const packed = new Uint8Array(new ArrayBuffer(nonce.byteLength + ct.byteLength));
        packed.set(nonce, 0);
        packed.set(ct, nonce.byteLength);
        return {
          v: PQ_PROTOCOL_VERSION_V2,
          key_version: formatStrictU64Decimal(context.key_version, "key_version"),
          handle_id: handleId,
          trust_class: "provisioned_unlock_key",
          wrap_alg: "hkdf-sha384-aes-256-gcm",
          wrapped_kek: pqEncodeBase64Url(packed),
        };
      } finally {
        pqZeroBytes(wrapKey, kekCopy);
      }
    },
    async unwrapKek(wrapped: WrappedVaultKekV2, context: LocalVaultKekWrapContext): Promise<Uint8Array<ArrayBuffer>> {
      const unlockSecret = requireSecret();
      if (
        wrapped.v !== PQ_PROTOCOL_VERSION_V2 ||
        wrapped.handle_id !== handleId ||
        context.handle_id !== handleId ||
        wrapped.trust_class !== "provisioned_unlock_key" ||
        wrapped.wrap_alg !== "hkdf-sha384-aes-256-gcm"
      ) {
        throw new LocalVaultV2Error("aad_mismatch", "Wrapped KEK metadata mismatch.");
      }
      const expectedVersion = formatStrictU64Decimal(context.key_version, "key_version");
      if (wrapped.key_version !== expectedVersion) {
        throw new LocalVaultV2Error("aad_mismatch", "Wrapped KEK key_version mismatch.");
      }
      const packed = pqDecodeBase64Url(wrapped.wrapped_kek, {
        exactBytes: LOCAL_VAULT_V2_NONCE_BYTES + LOCAL_VAULT_V2_KEK_BYTES + LOCAL_VAULT_V2_TAG_BYTES,
        fieldName: "wrapped_kek",
      });
      const nonce = packed.subarray(0, LOCAL_VAULT_V2_NONCE_BYTES);
      const ct = packed.subarray(LOCAL_VAULT_V2_NONCE_BYTES);
      const aad = buildLocalVaultKekWrapAad(context);
      const th = await pqSha384(aad, provider);
      const wrapKey = await pqDeriveKeyK(
        LOCAL_VAULT_KEK_WRAP_KDF_LABEL_V2,
        th,
        unlockSecret,
        PQ_AES_256_GCM_KEY_BYTES,
        provider,
      );
      try {
        const unwrapped = await pqAes256GcmDecrypt(
          { key: wrapKey, nonce, ciphertext: ct, aad },
          provider,
        );
        if (unwrapped.byteLength !== LOCAL_VAULT_V2_KEK_BYTES) {
          pqZeroBytes(unwrapped);
          throw new LocalVaultV2Error("auth_failed", "Unwrapped KEK length invalid.");
        }
        return unwrapped;
      } catch (err) {
        if (err instanceof LocalVaultV2Error) throw err;
        throw new LocalVaultV2Error("auth_failed", "Failed to unwrap vault KEK.");
      } finally {
        pqZeroBytes(wrapKey);
      }
    },
    lock: lockAndZero,
    destroy: lockAndZero,
  };
}

/**
 * Explicit fail-closed handle used when neither an approved app-owned native key handle
 * nor a separately provisioned high-entropy unlock key is available.
 */
export function createDisabledPersistenceHandle(reason = "Approved key handle unavailable"): VaultKeyHandle {
  const safeReason = typeof reason === "string" && reason.length > 0 ? reason : "Approved key handle unavailable";
  return {
    capabilities: Object.freeze({
      handleId: "disabled-persistence",
      trustClass: "ephemeral_memory_only",
      backupDisabled: true,
      syncDisabled: true,
      performsInternalUnwrap: false,
      isWeakWrapperOnly: false,
      persistenceAllowed: false,
    }),
    isAvailable(): boolean {
      return false;
    },
    async wrapKek(): Promise<WrappedVaultKekV2> {
      throw new LocalVaultV2Error("persistence_disabled", safeReason);
    },
    async unwrapKek(): Promise<Uint8Array<ArrayBuffer>> {
      throw new LocalVaultV2Error("persistence_disabled", safeReason);
    },
  };
}

/* ---------------- Strict Record & Document Schemas ---------------- */

export interface LocalVaultRecordV2 {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly suite: typeof LOCAL_VAULT_V2_SUITE;
  readonly vault_id: string;
  readonly schema: string;
  readonly logical_slot: string;
  readonly account_id: string;
  readonly key_version: string;
  readonly nonce: string;
  readonly ciphertext: string;
}

export interface LocalVaultDocumentV2 {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly vault_id: string;
  readonly active_key_version: string;
  readonly handle_id: string;
  readonly trust_class: Exclude<VaultKeyHandleTrustClass, "ephemeral_memory_only">;
  readonly wrapped_keks: Readonly<Record<string, WrappedVaultKekV2>>;
  readonly write_counters: Readonly<Record<string, string>>;
  readonly records: Readonly<Record<string, LocalVaultRecordV2>>;
}

const WRAPPED_KEK_ALLOWED_KEYS = new Set([
  "v",
  "key_version",
  "handle_id",
  "trust_class",
  "wrap_alg",
  "wrapped_kek",
]);

const RECORD_V2_ALLOWED_KEYS = new Set([
  "v",
  "suite",
  "vault_id",
  "schema",
  "logical_slot",
  "account_id",
  "key_version",
  "nonce",
  "ciphertext",
]);

const DOCUMENT_V2_ALLOWED_KEYS = new Set([
  "v",
  "vault_id",
  "active_key_version",
  "handle_id",
  "trust_class",
  "wrapped_keks",
  "write_counters",
  "records",
]);

function validateWrappedKekObject(value: unknown, expectedVersionKey?: string): WrappedVaultKekV2 {
  let obj: Record<string, unknown>;
  try {
    obj = assertStrictObjectKeys(value, WRAPPED_KEK_ALLOWED_KEYS, WRAPPED_KEK_ALLOWED_KEYS);
  } catch (err) {
    throw new LocalVaultV2Error(
      "invalid_envelope",
      err instanceof Error ? err.message : "Invalid wrapped_kek object.",
    );
  }
  if (obj.v !== PQ_PROTOCOL_VERSION_V2) {
    throw new LocalVaultV2Error("invalid_envelope", "wrapped_kek.v must be 2.");
  }
  let kv: bigint;
  try {
    kv = parseStrictU64Decimal(obj.key_version, "wrapped_kek.key_version");
  } catch {
    throw new LocalVaultV2Error("invalid_envelope", "Invalid wrapped_kek.key_version.");
  }
  if (kv < 1n) {
    throw new LocalVaultV2Error("invalid_envelope", "wrapped_kek.key_version must be >= 1.");
  }
  const canonicalKv = kv.toString(10);
  if (expectedVersionKey !== undefined && expectedVersionKey !== canonicalKv) {
    throw new LocalVaultV2Error("invalid_envelope", "wrapped_keks map key does not match key_version.");
  }
  const handleId = requireBoundedNonEmptyUtf8(obj.handle_id, "wrapped_kek.handle_id");
  const trustClass = obj.trust_class;
  if (trustClass !== "app_owned_hardware_handle" && trustClass !== "provisioned_unlock_key") {
    throw new LocalVaultV2Error("invalid_envelope", "Invalid wrapped_kek.trust_class.");
  }
  const wrapAlg = requireBoundedNonEmptyUtf8(obj.wrap_alg, "wrapped_kek.wrap_alg");
  if (typeof obj.wrapped_kek !== "string" || obj.wrapped_kek.length === 0) {
    throw new LocalVaultV2Error("invalid_envelope", "wrapped_kek payload must be a non-empty base64url string.");
  }
  try {
    pqDecodeBase64Url(obj.wrapped_kek, {
      minBytes: LOCAL_VAULT_V2_KEK_BYTES,
      maxBytes: 4096,
      fieldName: "wrapped_kek",
    });
  } catch {
    throw new LocalVaultV2Error("invalid_envelope", "wrapped_kek payload is not canonical unpadded base64url.");
  }
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    key_version: canonicalKv,
    handle_id: handleId,
    trust_class: trustClass,
    wrap_alg: wrapAlg,
    wrapped_kek: obj.wrapped_kek,
  };
}

export function validateLocalVaultRecordV2Object(
  value: unknown,
  maxRecordPlaintextBytes = LOCAL_VAULT_DEFAULT_MAX_RECORD_PLAINTEXT_BYTES,
): LocalVaultRecordV2 {
  let obj: Record<string, unknown>;
  try {
    obj = assertStrictObjectKeys(value, RECORD_V2_ALLOWED_KEYS, RECORD_V2_ALLOWED_KEYS);
  } catch (err) {
    throw new LocalVaultV2Error(
      "invalid_envelope",
      err instanceof Error ? err.message : "Invalid LocalVaultRecordV2 object.",
    );
  }
  if (obj.v !== PQ_PROTOCOL_VERSION_V2) {
    throw new LocalVaultV2Error("invalid_envelope", "Record v must be 2.");
  }
  if (obj.suite !== LOCAL_VAULT_V2_SUITE) {
    throw new LocalVaultV2Error("invalid_envelope", "Record suite must be aes-256-gcm.");
  }
  const vaultId = requireBoundedNonEmptyUtf8(obj.vault_id, "record.vault_id");
  const schema = requireBoundedNonEmptyUtf8(obj.schema, "record.schema");
  const logicalSlot = requireBoundedNonEmptyUtf8(obj.logical_slot, "record.logical_slot");
  const accountId = requireBoundedNonEmptyUtf8(obj.account_id, "record.account_id");
  let kv: bigint;
  try {
    kv = parseStrictU64Decimal(obj.key_version, "record.key_version");
  } catch {
    throw new LocalVaultV2Error("invalid_envelope", "Invalid record.key_version.");
  }
  if (kv < 1n) {
    throw new LocalVaultV2Error("invalid_envelope", "record.key_version must be >= 1.");
  }
  try {
    pqDecodeBase64Url(obj.nonce, {
      exactBytes: LOCAL_VAULT_V2_NONCE_BYTES,
      fieldName: "record.nonce",
    });
    pqDecodeBase64Url(obj.ciphertext, {
      minBytes: LOCAL_VAULT_V2_TAG_BYTES,
      maxBytes: maxRecordPlaintextBytes + LOCAL_VAULT_V2_TAG_BYTES,
      fieldName: "record.ciphertext",
    });
  } catch (err) {
    if (err instanceof PqCryptoError && err.code === "oversize_input") {
      throw new LocalVaultV2Error("oversize_input", err.message);
    }
    throw new LocalVaultV2Error("invalid_envelope", "Record nonce or ciphertext is not canonical base64url.");
  }
  return {
    v: PQ_PROTOCOL_VERSION_V2,
    suite: LOCAL_VAULT_V2_SUITE,
    vault_id: vaultId,
    schema,
    logical_slot: logicalSlot,
    account_id: accountId,
    key_version: kv.toString(10),
    nonce: obj.nonce as string,
    ciphertext: obj.ciphertext as string,
  };
}

/**
 * Strictly parse and validate a serialized `LocalVaultDocumentV2` JSON string BEFORE
 * performing any KEK unwrap or record decryption.
 */
export function parseLocalVaultDocumentV2(
  rawJson: string,
  options?: {
    readonly maxDocumentBytes?: number;
    readonly maxRecordPlaintextBytes?: number;
  },
): LocalVaultDocumentV2 {
  const maxDocBytes = options?.maxDocumentBytes ?? LOCAL_VAULT_DEFAULT_MAX_DOCUMENT_BYTES;
  const maxRecBytes = options?.maxRecordPlaintextBytes ?? LOCAL_VAULT_DEFAULT_MAX_RECORD_PLAINTEXT_BYTES;
  let obj: Record<string, unknown>;
  try {
    obj = parseStrictJsonObject(rawJson, {
      maxBytes: maxDocBytes,
      allowedKeys: DOCUMENT_V2_ALLOWED_KEYS,
      requiredKeys: DOCUMENT_V2_ALLOWED_KEYS,
      maxDepth: 6,
    });
  } catch (err) {
    if (err instanceof PqCryptoError && err.code === "oversize_input") {
      throw new LocalVaultV2Error("oversize_input", err.message);
    }
    throw new LocalVaultV2Error(
      "invalid_envelope",
      err instanceof Error ? err.message : "Invalid LocalVaultDocumentV2 JSON.",
    );
  }
  if (obj.v !== PQ_PROTOCOL_VERSION_V2) {
    throw new LocalVaultV2Error("invalid_envelope", "LocalVaultDocumentV2.v must be 2.");
  }
  const vaultId = requireBoundedNonEmptyUtf8(obj.vault_id, "vault_id");
  const handleId = requireBoundedNonEmptyUtf8(obj.handle_id, "handle_id");
  const trustClass = obj.trust_class;
  if (trustClass !== "app_owned_hardware_handle" && trustClass !== "provisioned_unlock_key") {
    throw new LocalVaultV2Error("invalid_envelope", "Invalid LocalVaultDocumentV2.trust_class.");
  }
  let activeKeyVersion: bigint;
  try {
    activeKeyVersion = parseStrictU64Decimal(obj.active_key_version, "active_key_version");
  } catch {
    throw new LocalVaultV2Error("invalid_envelope", "Invalid active_key_version.");
  }
  if (activeKeyVersion < 1n) {
    throw new LocalVaultV2Error("invalid_envelope", "active_key_version must be >= 1.");
  }

  if (!obj.wrapped_keks || typeof obj.wrapped_keks !== "object" || Array.isArray(obj.wrapped_keks)) {
    throw new LocalVaultV2Error("invalid_envelope", "wrapped_keks must be an object.");
  }
  const wrappedKeks: Record<string, WrappedVaultKekV2> = {};
  for (const [k, v] of Object.entries(obj.wrapped_keks as Record<string, unknown>)) {
    const validated = validateWrappedKekObject(v, k);
    if (validated.handle_id !== handleId || validated.trust_class !== trustClass) {
      throw new LocalVaultV2Error("invalid_envelope", "wrapped_kek handle_id or trust_class does not match document.");
    }
    wrappedKeks[k] = validated;
  }
  if (!Object.prototype.hasOwnProperty.call(wrappedKeks, activeKeyVersion.toString(10))) {
    throw new LocalVaultV2Error("kek_missing", "Active key_version is missing from wrapped_keks.");
  }

  if (!obj.write_counters || typeof obj.write_counters !== "object" || Array.isArray(obj.write_counters)) {
    throw new LocalVaultV2Error("invalid_envelope", "write_counters must be an object.");
  }
  const writeCounters: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj.write_counters as Record<string, unknown>)) {
    let kv: bigint;
    let count: bigint;
    try {
      kv = parseStrictU64Decimal(k, "write_counters key");
      count = parseStrictU64Decimal(v, "write_counters value");
    } catch {
      throw new LocalVaultV2Error("invalid_envelope", "Invalid write_counters entry.");
    }
    if (kv < 1n || count > LOCAL_VAULT_HARD_MAX_WRITES_PER_KEK) {
      throw new LocalVaultV2Error("invalid_envelope", "write_counters entry out of allowed bounds.");
    }
    writeCounters[kv.toString(10)] = count.toString(10);
  }

  if (!obj.records || typeof obj.records !== "object" || Array.isArray(obj.records)) {
    throw new LocalVaultV2Error("invalid_envelope", "records must be an object.");
  }
  const records: Record<string, LocalVaultRecordV2> = {};
  for (const [recKey, recVal] of Object.entries(obj.records as Record<string, unknown>)) {
    const rec = validateLocalVaultRecordV2Object(recVal, maxRecBytes);
    if (rec.vault_id !== vaultId) {
      throw new LocalVaultV2Error("aad_mismatch", "Record vault_id does not match document vault_id.");
    }
    const expectedKey = buildLocalVaultRecordKey({
      schema: rec.schema,
      logical_slot: rec.logical_slot,
      account_id: rec.account_id,
    });
    if (recKey !== expectedKey) {
      throw new LocalVaultV2Error("aad_mismatch", "Record map key does not match record slot identity.");
    }
    records[recKey] = rec;
  }

  return {
    v: PQ_PROTOCOL_VERSION_V2,
    vault_id: vaultId,
    active_key_version: activeKeyVersion.toString(10),
    handle_id: handleId,
    trust_class: trustClass,
    wrapped_keks: wrappedKeks,
    write_counters: writeCounters,
    records,
  };
}

/* ---------------- Core LocalVaultV2 Engine ---------------- */

export interface LocalVaultRecordSlot {
  readonly schema: string;
  readonly logical_slot: string;
  readonly account_id: string;
}

export interface LocalVaultV2Options {
  readonly vaultId: string;
  readonly keyHandle: VaultKeyHandle;
  readonly provider?: PqCryptoProvider;
  readonly maxWritesPerKek?: PqU64Input;
  readonly maxRecordPlaintextBytes?: number;
  readonly maxDocumentBytes?: number;
}

/**
 * 256-bit App-Owned Local Vault engine (`commonswarm-local-vault-v2`).
 *
 * Manages random 32-byte KEK generation, KEK wrap/unwrap through `VaultKeyHandle`,
 * per-record AES-256-GCM encryption with exact LP AAD, per-KEK write counters,
 * fail-closed locked state on any error, and in-memory KEK zeroization.
 */
export class LocalVaultV2 {
  readonly vaultId: string;
  private readonly keyHandle: VaultKeyHandle;
  private readonly provider: PqCryptoProvider;
  private readonly maxWritesPerKek: bigint;
  private readonly maxRecordPlaintextBytes: number;
  private readonly maxDocumentBytes: number;

  private locked = true;
  private activeKeyVersion: bigint = 1n;
  private readonly wrappedKeks = new Map<string, WrappedVaultKekV2>();
  private readonly unwrappedKeks = new Map<string, Uint8Array<ArrayBuffer>>();
  private readonly writeCounters = new Map<string, bigint>();
  private readonly records = new Map<string, LocalVaultRecordV2>();

  constructor(options: LocalVaultV2Options) {
    this.vaultId = requireBoundedNonEmptyUtf8(options.vaultId, "vaultId");
    this.keyHandle = options.keyHandle;
    this.provider = options.provider ?? webCryptoPqProvider;
    this.maxRecordPlaintextBytes =
      options.maxRecordPlaintextBytes ?? LOCAL_VAULT_DEFAULT_MAX_RECORD_PLAINTEXT_BYTES;
    this.maxDocumentBytes = options.maxDocumentBytes ?? LOCAL_VAULT_DEFAULT_MAX_DOCUMENT_BYTES;
    const requestedMax =
      options.maxWritesPerKek !== undefined
        ? normalizePqU64(options.maxWritesPerKek, "maxWritesPerKek")
        : LOCAL_VAULT_DEFAULT_MAX_WRITES_PER_KEK;
    if (requestedMax < 1n || requestedMax > LOCAL_VAULT_HARD_MAX_WRITES_PER_KEK) {
      throw new LocalVaultV2Error(
        "invalid_field",
        `maxWritesPerKek must be between 1 and ${LOCAL_VAULT_HARD_MAX_WRITES_PER_KEK.toString(10)}.`,
      );
    }
    this.maxWritesPerKek = requestedMax;
  }

  isLocked(): boolean {
    return this.locked;
  }

  getActiveKeyVersion(): bigint {
    return this.activeKeyVersion;
  }

  getWriteCount(keyVersion: bigint = this.activeKeyVersion): bigint {
    return this.writeCounters.get(keyVersion.toString(10)) ?? 0n;
  }

  /**
   * Lock the vault and immediately zero every unwrapped KEK in memory.
   */
  lock(): void {
    this.locked = true;
    for (const kek of this.unwrappedKeks.values()) {
      pqZeroBytes(kek);
    }
    this.unwrappedKeks.clear();
  }

  /**
   * Destroy the vault state in memory and lock the underlying key handle if supported.
   */
  destroy(): void {
    this.lock();
    this.keyHandle.lock?.();
  }

  /**
   * Initialize a brand-new empty vault by generating a fresh random 32-byte KEK
   * and wrapping it via the approved `VaultKeyHandle`.
   */
  async initializeNew(): Promise<void> {
    this.lock();
    try {
      await assertApprovedPersistentVaultKeyHandle(this.keyHandle);
      const kek = this.provider.randomBytes(LOCAL_VAULT_V2_KEK_BYTES);
      if (kek.byteLength !== LOCAL_VAULT_V2_KEK_BYTES || pqIsAllZeroBytes(kek)) {
        pqZeroBytes(kek);
        throw new LocalVaultV2Error("vault_locked", "RNG produced invalid 32-byte KEK.");
      }
      const keyVersion = 1n;
      const wrapped = await this.keyHandle.wrapKek(kek, {
        vault_id: this.vaultId,
        key_version: keyVersion,
        handle_id: this.keyHandle.capabilities.handleId,
      });
      validateWrappedKekObject(wrapped, "1");
      this.wrappedKeks.clear();
      this.writeCounters.clear();
      this.records.clear();
      this.activeKeyVersion = keyVersion;
      this.wrappedKeks.set("1", wrapped);
      this.unwrappedKeks.set("1", kek);
      this.writeCounters.set("1", 0n);
      this.locked = false;
    } catch (err) {
      this.lock();
      if (err instanceof LocalVaultV2Error) throw err;
      throw new LocalVaultV2Error("vault_locked", "Failed to initialize local vault v2; vault remains locked.");
    }
  }

  /**
   * Load and unlock an existing serialized `LocalVaultDocumentV2`.
   * Fails closed and leaves the vault locked on any schema, handle, or unwrap error.
   */
  async loadFromDocumentJson(rawJson: string): Promise<void> {
    this.lock();
    const stagedUnwrapped = new Map<string, Uint8Array<ArrayBuffer>>();
    try {
      await assertApprovedPersistentVaultKeyHandle(this.keyHandle);
      const doc = parseLocalVaultDocumentV2(rawJson, {
        maxDocumentBytes: this.maxDocumentBytes,
        maxRecordPlaintextBytes: this.maxRecordPlaintextBytes,
      });
      if (doc.vault_id !== this.vaultId) {
        throw new LocalVaultV2Error("aad_mismatch", "Serialized document vault_id does not match vault.");
      }
      if (doc.handle_id !== this.keyHandle.capabilities.handleId) {
        throw new LocalVaultV2Error("aad_mismatch", "Serialized document handle_id does not match key handle.");
      }
      if (doc.trust_class !== this.keyHandle.capabilities.trustClass) {
        throw new LocalVaultV2Error("weak_key_handle", "Serialized document trust_class does not match key handle.");
      }

      for (const [verStr, wrapped] of Object.entries(doc.wrapped_keks)) {
        const kv = parseStrictU64Decimal(verStr, "key_version");
        const kek = await this.keyHandle.unwrapKek(wrapped, {
          vault_id: this.vaultId,
          key_version: kv,
          handle_id: this.keyHandle.capabilities.handleId,
        });
        if (!(kek instanceof Uint8Array) || kek.byteLength !== LOCAL_VAULT_V2_KEK_BYTES || pqIsAllZeroBytes(kek)) {
          pqZeroBytes(kek);
          throw new LocalVaultV2Error("auth_failed", "Unwrapped KEK failed 32-byte validation.");
        }
        stagedUnwrapped.set(verStr, pqToArrayBufferBytes(kek));
        pqZeroBytes(kek);
      }

      this.wrappedKeks.clear();
      this.writeCounters.clear();
      this.records.clear();
      for (const [k, v] of Object.entries(doc.wrapped_keks)) {
        this.wrappedKeks.set(k, v);
      }
      for (const [k, v] of Object.entries(doc.write_counters)) {
        this.writeCounters.set(k, parseStrictU64Decimal(v, "write_counter"));
      }
      for (const [k, v] of Object.entries(doc.records)) {
        this.records.set(k, v);
      }
      for (const [k, v] of stagedUnwrapped.entries()) {
        this.unwrappedKeks.set(k, v);
      }
      this.activeKeyVersion = parseStrictU64Decimal(doc.active_key_version, "active_key_version");
      this.locked = false;
    } catch (err) {
      for (const k of stagedUnwrapped.values()) {
        pqZeroBytes(k);
      }
      this.lock();
      if (err instanceof LocalVaultV2Error) throw err;
      throw new LocalVaultV2Error("vault_locked", "Failed to unlock local vault v2; vault remains locked.");
    }
  }

  /**
   * Serialize the encrypted vault document (contains ZERO plaintext KEKs or record values).
   */
  exportDocument(): LocalVaultDocumentV2 {
    if (this.wrappedKeks.size === 0) {
      throw new LocalVaultV2Error("vault_locked", "Vault has not been initialized.");
    }
    const trustClass = this.keyHandle.capabilities.trustClass;
    if (trustClass !== "app_owned_hardware_handle" && trustClass !== "provisioned_unlock_key") {
      throw new LocalVaultV2Error("persistence_disabled", "Cannot export non-persistent vault.");
    }
    const wrappedKeksObj: Record<string, WrappedVaultKekV2> = {};
    for (const [k, v] of this.wrappedKeks.entries()) {
      wrappedKeksObj[k] = v;
    }
    const writeCountersObj: Record<string, string> = {};
    for (const [k, v] of this.writeCounters.entries()) {
      writeCountersObj[k] = v.toString(10);
    }
    const recordsObj: Record<string, LocalVaultRecordV2> = {};
    for (const [k, v] of this.records.entries()) {
      recordsObj[k] = v;
    }
    return {
      v: PQ_PROTOCOL_VERSION_V2,
      vault_id: this.vaultId,
      active_key_version: this.activeKeyVersion.toString(10),
      handle_id: this.keyHandle.capabilities.handleId,
      trust_class: trustClass,
      wrapped_keks: wrappedKeksObj,
      write_counters: writeCountersObj,
      records: recordsObj,
    };
  }

  exportDocumentJson(): string {
    const json = JSON.stringify(this.exportDocument());
    if (pqUtf8Encode(json).byteLength > this.maxDocumentBytes) {
      throw new LocalVaultV2Error(
        "oversize_input",
        `Serialized vault exceeds maximum document size of ${this.maxDocumentBytes} bytes.`,
      );
    }
    return json;
  }

  private async assertUnlockedAndHandleLive(): Promise<void> {
    if (this.locked) {
      throw new LocalVaultV2Error("vault_locked", "Vault is locked.");
    }
    try {
      await assertApprovedPersistentVaultKeyHandle(this.keyHandle);
    } catch (err) {
      this.lock();
      throw err;
    }
  }

  /**
   * Rotate the vault's active 256-bit KEK to `activeKeyVersion + 1`, retaining prior wrapped
   * KEK versions so existing records remain readable until re-encrypted.
   */
  async rotateKek(): Promise<bigint> {
    await this.assertUnlockedAndHandleLive();
    const nextVersion = this.activeKeyVersion + 1n;
    const nextKey = this.provider.randomBytes(LOCAL_VAULT_V2_KEK_BYTES);
    if (nextKey.byteLength !== LOCAL_VAULT_V2_KEK_BYTES || pqIsAllZeroBytes(nextKey)) {
      pqZeroBytes(nextKey);
      this.lock();
      throw new LocalVaultV2Error("vault_locked", "RNG produced invalid 32-byte KEK during rotation.");
    }
    try {
      const wrapped = await this.keyHandle.wrapKek(nextKey, {
        vault_id: this.vaultId,
        key_version: nextVersion,
        handle_id: this.keyHandle.capabilities.handleId,
      });
      const verStr = nextVersion.toString(10);
      validateWrappedKekObject(wrapped, verStr);
      this.wrappedKeks.set(verStr, wrapped);
      this.unwrappedKeks.set(verStr, nextKey);
      this.writeCounters.set(verStr, 0n);
      this.activeKeyVersion = nextVersion;
      return nextVersion;
    } catch (err) {
      pqZeroBytes(nextKey);
      this.lock();
      if (err instanceof LocalVaultV2Error) throw err;
      throw new LocalVaultV2Error("vault_locked", "KEK rotation failed; vault locked.");
    }
  }

  /**
   * Encrypt and store raw bytes under `(schema, logical_slot, account_id)` using AES-256-GCM,
   * a fresh random 96-bit nonce, and exact canonical LP AAD.
   */
  async setBytes(slot: LocalVaultRecordSlot, plaintext: Uint8Array): Promise<LocalVaultRecordV2> {
    await this.assertUnlockedAndHandleLive();
    if (!(plaintext instanceof Uint8Array)) {
      throw new LocalVaultV2Error("invalid_field", "Plaintext must be a Uint8Array.");
    }
    if (plaintext.byteLength > this.maxRecordPlaintextBytes) {
      throw new LocalVaultV2Error(
        "oversize_input",
        `Record plaintext exceeds maximum size of ${this.maxRecordPlaintextBytes} bytes.`,
      );
    }

    const verStr = this.activeKeyVersion.toString(10);
    const kek = this.unwrappedKeks.get(verStr);
    if (!kek) {
      this.lock();
      throw new LocalVaultV2Error("kek_missing", "Active KEK is unavailable; vault locked.");
    }
    const currentWrites = this.writeCounters.get(verStr) ?? 0n;
    if (currentWrites >= this.maxWritesPerKek) {
      throw new LocalVaultV2Error(
        "kek_write_limit_reached",
        "Active KEK write counter reached safety limit; rotate KEK before writing.",
      );
    }

    const schema = requireBoundedNonEmptyUtf8(slot.schema, "schema");
    const logicalSlot = requireBoundedNonEmptyUtf8(slot.logical_slot, "logical_slot");
    const accountId = requireBoundedNonEmptyUtf8(slot.account_id, "account_id");
    const aad = buildLocalVaultV2Aad({
      vault_id: this.vaultId,
      schema,
      logical_slot: logicalSlot,
      account_id: accountId,
      key_version: this.activeKeyVersion,
    });
    const nonce = this.provider.randomBytes(LOCAL_VAULT_V2_NONCE_BYTES);
    const plaintextCopy = pqToArrayBufferBytes(plaintext);
    try {
      // Reserve counter before encrypting so even concurrent attempts never under-count.
      this.writeCounters.set(verStr, currentWrites + 1n);
      const ciphertext = await pqAes256GcmEncrypt(
        { key: kek, nonce, plaintext: plaintextCopy, aad },
        this.provider,
      );
      const record: LocalVaultRecordV2 = {
        v: PQ_PROTOCOL_VERSION_V2,
        suite: LOCAL_VAULT_V2_SUITE,
        vault_id: this.vaultId,
        schema,
        logical_slot: logicalSlot,
        account_id: accountId,
        key_version: verStr,
        nonce: pqEncodeBase64Url(nonce),
        ciphertext: pqEncodeBase64Url(ciphertext),
      };
      const mapKey = buildLocalVaultRecordKey({
        schema,
        logical_slot: logicalSlot,
        account_id: accountId,
      });
      this.records.set(mapKey, record);
      return record;
    } finally {
      pqZeroBytes(plaintextCopy);
    }
  }

  /**
   * Decrypt a specific `LocalVaultRecordV2` against the caller-expected slot context.
   * Rejects any tampering or substitution of `vault_id`, `schema`, `logical_slot`,
   * `account_id`, or `key_version`.
   */
  async decryptRecordBytes(
    expectedSlot: LocalVaultRecordSlot & { readonly expectedKeyVersion?: PqU64Input },
    record: LocalVaultRecordV2,
  ): Promise<Uint8Array<ArrayBuffer>> {
    await this.assertUnlockedAndHandleLive();
    const validated = validateLocalVaultRecordV2Object(record, this.maxRecordPlaintextBytes);
    const schema = requireBoundedNonEmptyUtf8(expectedSlot.schema, "schema");
    const logicalSlot = requireBoundedNonEmptyUtf8(expectedSlot.logical_slot, "logical_slot");
    const accountId = requireBoundedNonEmptyUtf8(expectedSlot.account_id, "account_id");

    if (
      validated.vault_id !== this.vaultId ||
      validated.schema !== schema ||
      validated.logical_slot !== logicalSlot ||
      validated.account_id !== accountId
    ) {
      throw new LocalVaultV2Error("aad_mismatch", "Record metadata does not match expected vault slot.");
    }
    if (expectedSlot.expectedKeyVersion !== undefined) {
      const expectedKv = normalizePqU64(expectedSlot.expectedKeyVersion, "expectedKeyVersion").toString(10);
      if (validated.key_version !== expectedKv) {
        throw new LocalVaultV2Error("aad_mismatch", "Record key_version does not match expected key_version.");
      }
    }

    const kek = this.unwrappedKeks.get(validated.key_version);
    if (!kek) {
      throw new LocalVaultV2Error("kek_missing", `Vault KEK version ${validated.key_version} is not available.`);
    }

    const aad = buildLocalVaultV2Aad({
      vault_id: this.vaultId,
      schema,
      logical_slot: logicalSlot,
      account_id: accountId,
      key_version: validated.key_version,
    });
    const nonce = pqDecodeBase64Url(validated.nonce, {
      exactBytes: LOCAL_VAULT_V2_NONCE_BYTES,
      fieldName: "record.nonce",
    });
    const ciphertext = pqDecodeBase64Url(validated.ciphertext, {
      minBytes: LOCAL_VAULT_V2_TAG_BYTES,
      maxBytes: this.maxRecordPlaintextBytes + LOCAL_VAULT_V2_TAG_BYTES,
      fieldName: "record.ciphertext",
    });
    try {
      return await pqAes256GcmDecrypt(
        { key: kek, nonce, ciphertext, aad },
        this.provider,
      );
    } catch {
      throw new LocalVaultV2Error("auth_failed", "Local vault record authentication failed.");
    }
  }

  async getBytes(slot: LocalVaultRecordSlot): Promise<Uint8Array<ArrayBuffer> | null> {
    await this.assertUnlockedAndHandleLive();
    const mapKey = buildLocalVaultRecordKey(slot);
    const record = this.records.get(mapKey);
    if (!record) return null;
    return await this.decryptRecordBytes(slot, record);
  }

  async setString(slot: LocalVaultRecordSlot, value: string): Promise<LocalVaultRecordV2> {
    if (typeof value !== "string") {
      throw new LocalVaultV2Error("invalid_field", "Vault string value must be a string.");
    }
    const bytes = pqUtf8Encode(value);
    try {
      return await this.setBytes(slot, bytes);
    } finally {
      pqZeroBytes(bytes);
    }
  }

  async getString(slot: LocalVaultRecordSlot): Promise<string | null> {
    const bytes = await this.getBytes(slot);
    if (!bytes) return null;
    try {
      return textDecoder.decode(bytes);
    } catch {
      throw new LocalVaultV2Error("auth_failed", "Decrypted vault record is not valid UTF-8.");
    } finally {
      pqZeroBytes(bytes);
    }
  }

  async deleteRecord(slot: LocalVaultRecordSlot): Promise<boolean> {
    await this.assertUnlockedAndHandleLive();
    const mapKey = buildLocalVaultRecordKey(slot);
    return this.records.delete(mapKey);
  }

  listSlots(): readonly LocalVaultRecordSlot[] {
    const out: LocalVaultRecordSlot[] = [];
    for (const rec of this.records.values()) {
      out.push({
        schema: rec.schema,
        logical_slot: rec.logical_slot,
        account_id: rec.account_id,
      });
    }
    return out;
  }

  getRawRecord(slot: LocalVaultRecordSlot): LocalVaultRecordV2 | null {
    const mapKey = buildLocalVaultRecordKey(slot);
    return this.records.get(mapKey) ?? null;
  }
}

/* ---------------- Generic Atomic In-Process v1 -> v2 Migration ---------------- */

export interface LegacyV1MigrationEntry {
  readonly schema: string;
  readonly logical_slot: string;
  readonly account_id: string;
  readonly plaintext: Uint8Array;
}

export interface InProcessVaultMigrationResult {
  readonly migratedCount: number;
  readonly verifiedCount: number;
  readonly legacyRemoved: boolean;
}

/**
 * Atomic in-process v1 -> v2 migration state machine:
 * 1. Encrypts all legacy entries into a freshly initialized `LocalVaultV2`.
 * 2. Persists the serialized v2 document via `persistSerializedV2` (atomic write).
 * 3. Re-reads the persisted v2 document via `readBackSerializedV2` into a fresh `LocalVaultV2`
 *    instance and verifies exact byte-for-byte decrypt parity for EVERY migrated entry.
 * 4. Calls `removeLegacySource` ONLY after 100% readback verification succeeds.
 *    If any step fails, legacy data is left completely untouched.
 */
export async function migrateV1EntriesInProcess(options: {
  readonly vaultId: string;
  readonly keyHandle: VaultKeyHandle;
  readonly entries: readonly LegacyV1MigrationEntry[];
  readonly persistSerializedV2: (serializedJson: string) => Promise<void> | void;
  readonly readBackSerializedV2: () => Promise<string> | string;
  readonly removeLegacySource: () => Promise<void> | void;
  readonly provider?: PqCryptoProvider;
}): Promise<InProcessVaultMigrationResult> {
  const snapshots = options.entries.map((entry) => ({
    slot: {
      schema: requireBoundedNonEmptyUtf8(entry.schema, "schema"),
      logical_slot: requireBoundedNonEmptyUtf8(entry.logical_slot, "logical_slot"),
      account_id: requireBoundedNonEmptyUtf8(entry.account_id, "account_id"),
    },
    plaintext: pqToArrayBufferBytes(entry.plaintext),
  }));

  const writerVault = new LocalVaultV2({
    vaultId: options.vaultId,
    keyHandle: options.keyHandle,
    provider: options.provider,
  });
  const verifierVault = new LocalVaultV2({
    vaultId: options.vaultId,
    keyHandle: options.keyHandle,
    provider: options.provider,
  });

  try {
    await writerVault.initializeNew();
    for (const item of snapshots) {
      await writerVault.setBytes(item.slot, item.plaintext);
    }
    const serialized = writerVault.exportDocumentJson();

    // Persist atomically (caller writes temp file 0600 + fsync + rename).
    await options.persistSerializedV2(serialized);

    // Mandatory verified decrypt readback from persisted bytes BEFORE touching legacy source.
    const readBackRaw = await options.readBackSerializedV2();
    if (typeof readBackRaw !== "string" || readBackRaw.length === 0) {
      throw new LocalVaultV2Error(
        "readback_verification_failed",
        "Persisted v2 vault readback returned empty content; legacy source preserved.",
      );
    }
    await verifierVault.loadFromDocumentJson(readBackRaw);
    if (verifierVault.listSlots().length !== snapshots.length) {
      throw new LocalVaultV2Error(
        "readback_verification_failed",
        "Persisted v2 vault record count mismatch during readback; legacy source preserved.",
      );
    }
    for (const item of snapshots) {
      const decrypted = await verifierVault.getBytes(item.slot);
      if (!decrypted) {
        throw new LocalVaultV2Error(
          "readback_verification_failed",
          "Migrated record missing during v2 readback verification; legacy source preserved.",
        );
      }
      const equal = pqConstantTimeEqual(decrypted, item.plaintext);
      pqZeroBytes(decrypted);
      if (!equal) {
        throw new LocalVaultV2Error(
          "readback_verification_failed",
          "Migrated record plaintext mismatch during v2 readback verification; legacy source preserved.",
        );
      }
    }

    // Only remove legacy source AFTER verified decrypt readback succeeds.
    await options.removeLegacySource();
    return {
      migratedCount: snapshots.length,
      verifiedCount: snapshots.length,
      legacyRemoved: true,
    };
  } catch (err) {
    if (err instanceof LocalVaultV2Error) throw err;
    throw new LocalVaultV2Error(
      "migration_failed",
      "Atomic v1 -> v2 vault migration failed; legacy source preserved.",
    );
  } finally {
    writerVault.lock();
    verifierVault.lock();
    for (const item of snapshots) {
      pqZeroBytes(item.plaintext);
    }
  }
}

/* ---------------- Storage Inventory Manifest, Log Redaction & Browser Posture ---------------- */

export type LocalStorageSurfaceId =
  | "desktop_credentials"
  | "mobile_credentials"
  | "broker_identity_seeds"
  | "relay_and_agent_logs"
  | "engine_data_and_drafts"
  | "browser_storage";

export interface LocalStorageInventoryEntry {
  readonly surface: LocalStorageSurfaceId;
  readonly schema: LocalVaultV2Schema | "redacted_logs_only";
  readonly allowsPlaintextSecretsOnDisk: false;
  readonly allowsSystemCredentialEnumeration: false;
  readonly allowsBrowserProfileRead: false;
  readonly allowsRendererSecretIpc: false;
  readonly requiresAppOwnedNonSyncedHandleOrUnlockKey: boolean;
  readonly browserOriginCompromiseNotice?: string;
}

/**
 * Authoritative Section D local storage inventory covering Desktop credentials,
 * Mobile credentials, broker identity seeds, relay/agent logs, engine data & drafts,
 * and browser storage.
 */
export const LOCAL_STORAGE_INVENTORY_V2: readonly LocalStorageInventoryEntry[] = Object.freeze([
  Object.freeze({
    surface: "desktop_credentials",
    schema: LOCAL_VAULT_V2_SCHEMAS.credentials,
    allowsPlaintextSecretsOnDisk: false,
    allowsSystemCredentialEnumeration: false,
    allowsBrowserProfileRead: false,
    allowsRendererSecretIpc: false,
    requiresAppOwnedNonSyncedHandleOrUnlockKey: true,
  }),
  Object.freeze({
    surface: "mobile_credentials",
    schema: LOCAL_VAULT_V2_SCHEMAS.credentials,
    allowsPlaintextSecretsOnDisk: false,
    allowsSystemCredentialEnumeration: false,
    allowsBrowserProfileRead: false,
    allowsRendererSecretIpc: false,
    requiresAppOwnedNonSyncedHandleOrUnlockKey: true,
  }),
  Object.freeze({
    surface: "broker_identity_seeds",
    schema: LOCAL_VAULT_V2_SCHEMAS.brokerIdentitySeed,
    allowsPlaintextSecretsOnDisk: false,
    allowsSystemCredentialEnumeration: false,
    allowsBrowserProfileRead: false,
    allowsRendererSecretIpc: false,
    requiresAppOwnedNonSyncedHandleOrUnlockKey: true,
  }),
  Object.freeze({
    surface: "relay_and_agent_logs",
    schema: "redacted_logs_only",
    allowsPlaintextSecretsOnDisk: false,
    allowsSystemCredentialEnumeration: false,
    allowsBrowserProfileRead: false,
    allowsRendererSecretIpc: false,
    requiresAppOwnedNonSyncedHandleOrUnlockKey: false,
  }),
  Object.freeze({
    surface: "engine_data_and_drafts",
    schema: LOCAL_VAULT_V2_SCHEMAS.engineData,
    allowsPlaintextSecretsOnDisk: false,
    allowsSystemCredentialEnumeration: false,
    allowsBrowserProfileRead: false,
    allowsRendererSecretIpc: false,
    requiresAppOwnedNonSyncedHandleOrUnlockKey: true,
  }),
  Object.freeze({
    surface: "browser_storage",
    schema: LOCAL_VAULT_V2_SCHEMAS.credentials,
    allowsPlaintextSecretsOnDisk: false,
    allowsSystemCredentialEnumeration: false,
    allowsBrowserProfileRead: false,
    allowsRendererSecretIpc: false,
    requiresAppOwnedNonSyncedHandleOrUnlockKey: false,
    browserOriginCompromiseNotice: BROWSER_ORIGIN_COMPROMISE_WARNING,
  }),
]);

export interface StoragePostureAuditInput {
  readonly surface: LocalStorageSurfaceId;
  readonly usesPlaintextDiskFallback: boolean;
  readonly usesWeakSafeStorageOnlyWrapper: boolean;
  readonly readsSystemKeychainOrEnumeratesStore: boolean;
  readonly readsBrowserProfileFiles: boolean;
  readonly exposesSecretsOverRendererIpc: boolean;
  readonly backupDisabled: boolean;
  readonly syncDisabled: boolean;
}

export interface StoragePostureAuditResult {
  readonly ok: boolean;
  readonly violations: readonly string[];
}

export function auditLocalStoragePosture(input: StoragePostureAuditInput): StoragePostureAuditResult {
  const violations: string[] = [];
  if (input.usesPlaintextDiskFallback) {
    violations.push("plaintext_disk_fallback_forbidden");
  }
  if (input.usesWeakSafeStorageOnlyWrapper) {
    violations.push("weak_safestorage_only_wrapper_forbidden");
  }
  if (input.readsSystemKeychainOrEnumeratesStore) {
    violations.push("system_credential_store_access_forbidden");
  }
  if (input.readsBrowserProfileFiles) {
    violations.push("browser_profile_access_forbidden");
  }
  if (input.exposesSecretsOverRendererIpc) {
    violations.push("renderer_secret_ipc_forbidden");
  }
  if (input.surface !== "relay_and_agent_logs" && input.surface !== "browser_storage") {
    if (!input.backupDisabled) violations.push("backup_must_be_disabled");
    if (!input.syncDisabled) violations.push("sync_must_be_disabled");
  }
  return { ok: violations.length === 0, violations };
}

/** Patterns indicating secret material that must NEVER appear in relay/agent logs or IPC payloads. */
const SECRET_LOG_PATTERNS: readonly RegExp[] = Object.freeze([
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/i,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/,
  /\bsk-[A-Za-z0-9_-]{20,}\b/,
  /"(?:access_token|refresh_token|id_token|client_secret|private_key|privateKey|kek|dek|identity_seed|unlock_key|secret_key|ml_dsa_secret_key|xwing_secret_key)"\s*:\s*"[^"]{4,}"/i,
]);

const SENSITIVE_OBJECT_KEY_RE =
  /^(?:access_?token|refresh_?token|id_?token|client_?secret|private_?key|secret_?key|kek|dek|unlock_?key|identity_?seed|ml_dsa_?secret_?key|xwing_?secret_?key|authorization|password|passphrase|cookie)$/i;

/**
 * Fail-closed guard for relay and agent logs: throws `LocalVaultV2Error("secret_in_log_refused")`
 * if the log line contains credential/key/token patterns or any caller-supplied secret sentinels.
 */
export function assertNoSecretInLogText(
  logText: string,
  knownSecretSentinels: readonly string[] = [],
): void {
  if (typeof logText !== "string") return;
  for (const pattern of SECRET_LOG_PATTERNS) {
    if (pattern.test(logText)) {
      throw new LocalVaultV2Error(
        "secret_in_log_refused",
        "Refused log output containing unredacted secret or credential material.",
      );
    }
  }
  for (const sentinel of knownSecretSentinels) {
    if (typeof sentinel === "string" && sentinel.length >= 6 && logText.includes(sentinel)) {
      throw new LocalVaultV2Error(
        "secret_in_log_refused",
        "Refused log output containing secret sentinel value.",
      );
    }
  }
}

/**
 * Deeply redact secret-bearing keys from structured relay/agent log records before emission.
 */
export function redactSecretsFromLogRecord(value: unknown, depth = 0): unknown {
  if (depth > 8) return "[redacted:depth]";
  if (typeof value === "string") {
    let sanitized = value;
    for (const pattern of SECRET_LOG_PATTERNS) {
      sanitized = sanitized.replace(new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`), "[REDACTED]");
    }
    return sanitized;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactSecretsFromLogRecord(item, depth + 1));
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_OBJECT_KEY_RE.test(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = redactSecretsFromLogRecord(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

/**
 * Fail-closed IPC boundary guard ensuring no vault secret, KEK, or token crosses renderer IPC.
 */
export function assertNoVaultSecretInIpcPayload(
  payload: unknown,
  knownSecretSentinels: readonly string[] = [],
  depth = 0,
): void {
  if (depth > 8 || payload === null || payload === undefined) return;
  if (typeof payload === "string") {
    for (const sentinel of knownSecretSentinels) {
      if (typeof sentinel === "string" && sentinel.length >= 6 && payload.includes(sentinel)) {
        throw new LocalVaultV2Error("ipc_secret_refused", "Refused secret material in renderer IPC payload.");
      }
    }
    for (const pattern of SECRET_LOG_PATTERNS) {
      if (pattern.test(payload)) {
        throw new LocalVaultV2Error("ipc_secret_refused", "Refused credential pattern in renderer IPC payload.");
      }
    }
    return;
  }
  if (Array.isArray(payload)) {
    for (const item of payload) {
      assertNoVaultSecretInIpcPayload(item, knownSecretSentinels, depth + 1);
    }
    return;
  }
  if (typeof payload === "object") {
    for (const [k, v] of Object.entries(payload as Record<string, unknown>)) {
      if (SENSITIVE_OBJECT_KEY_RE.test(k) && v !== undefined && v !== null) {
        throw new LocalVaultV2Error("ipc_secret_refused", `Refused secret IPC key "${k}".`);
      }
      assertNoVaultSecretInIpcPayload(v, knownSecretSentinels, depth + 1);
    }
  }
}

/* ---------------- Ephemeral In-Memory Browser Vault Posture ---------------- */

/**
 * Ephemeral memory-only browser vault for private pairing/session material when no
 * user-unlocked vault is active. Never touches `localStorage`, `sessionStorage`, or IndexedDB.
 */
export class EphemeralBrowserVaultV2 {
  readonly originCompromiseWarning = BROWSER_ORIGIN_COMPROMISE_WARNING;
  private readonly entries = new Map<string, Uint8Array<ArrayBuffer>>();
  private destroyed = false;

  setBytes(slot: LocalVaultRecordSlot, value: Uint8Array): void {
    if (this.destroyed) {
      throw new LocalVaultV2Error("vault_locked", "Ephemeral browser vault has been destroyed.");
    }
    const key = buildLocalVaultRecordKey(slot);
    const prev = this.entries.get(key);
    if (prev) pqZeroBytes(prev);
    this.entries.set(key, pqToArrayBufferBytes(value));
  }

  getBytes(slot: LocalVaultRecordSlot): Uint8Array<ArrayBuffer> | null {
    if (this.destroyed) {
      throw new LocalVaultV2Error("vault_locked", "Ephemeral browser vault has been destroyed.");
    }
    const existing = this.entries.get(buildLocalVaultRecordKey(slot));
    return existing ? pqToArrayBufferBytes(existing) : null;
  }

  clear(): void {
    for (const buf of this.entries.values()) {
      pqZeroBytes(buf);
    }
    this.entries.clear();
  }

  destroy(): void {
    this.clear();
    this.destroyed = true;
  }
}
