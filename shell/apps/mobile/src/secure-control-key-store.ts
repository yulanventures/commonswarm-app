/**
 * Expo SecureStore-backed `ControlKeyStore` and mobile `SessionCryptoProvider` adapter
 * for `@commonswarm/session-client`.
 *
 * Security invariants:
 * - Persists `OwnerControlKey` metadata/sealed material, pinned host Ed25519 identities,
 *   and monotonic `client_seq` counters strictly through `MobileSecureCredentialStore`
 *   (`expo-secure-store` with mandatory `AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY`).
 * - NEVER touches `AsyncStorage`, `localStorage`, or SQLite; fails closed whenever the
 *   OS Keychain / Android Keystore is unavailable or degrades mid-session.
 * - Scopes every entry by `(origin, accountId)` and `keyId` / `deviceId`, and supports
 *   atomic `clearAccount(accountId)` / `clearScope(scope)` / `clearAllAccounts()` purges
 *   on account switch or sign-out (awaiting native `deleteItemAsync` flush).
 * - Zero `node:*` or `Buffer` imports so Expo iOS, Android, and Node unit tests share
 *   identical pure WebCrypto / injectable `SessionCryptoProvider` code.
 */
import {
  SessionClientError,
  computeKeyFingerprints,
  createWebCryptoOwnerControlKeySigner,
  encodeBase64Url,
  evaluateAccountPinCommit,
  mlDsa65GenerateKeyPair,
  pqDecodeBase64Url,
  pqEncodeBase64Url,
  resolveControlKeyScope,
  toArrayBufferBytes,
  webCryptoSessionProvider,
  type CommitAccountPinnedHostResult,
  type ControlKeyScope,
  type ControlKeyStore,
  type CreateControlKeyIfAbsentOptions,
  type CreateControlKeyIfAbsentResult,
  type GeneratedOwnerControlKey,
  type OwnerControlKeyClientKind,
  type OwnerControlKeyMetadata,
  type PinnedHostIdentity,
  type SessionClientErrorCode,
  type SessionCryptoProvider,
  type StockHybridKeyAdapter,
  type StoredControlKeyRecord,
} from "../../../packages/session-client/src/index.ts";
import {
  MobileSecureCredentialStore,
  MobileStorageSecurityError,
  type MobileSecureStorePort,
} from "./secure-storage.ts";

const CTRL_INDEX_KEY = "cs:ck:v1:idx";
const CTRL_MANIFEST_PREFIX = "cs:ck:v1:man:";
const CTRL_KEY_PREFIX = "cs:ck:v1:key:";
const CTRL_HOST_PREFIX = "cs:ck:v1:host:";
const CTRL_ACCOUNT_HOST_PREFIX = "cs:ck:v1:ahost:";
const CTRL_SEQ_PREFIX = "cs:ck:v1:seq:";
const CTRL_PENDING_NATIVE_DELETES_KEY = "cs:ck:v1:pnd";
const CTRL_MLDSA_META_PREFIX = "cs:ck:v1:pqm:";
const CTRL_MLDSA_PUB_CHUNK_PREFIX = "cs:ck:v1:pqp:";
const CTRL_MLDSA_CHUNK_PREFIX = "cs:ck:v1:pqc:";
const MLDSA_CHUNK_CHARS = 1400;
const MLDSA65_SECRET_KEY_BYTES = 4032;

export interface PersistedHybridMlDsaMeta {
  readonly version: 1;
  readonly loginId: string;
  readonly keyId: string;
  readonly publicKey: string;
  readonly chunkCount: number;
}

interface StoredHybridMlDsaMetaPayload {
  readonly version: 1;
  readonly loginId: string;
  readonly keyId: string;
  readonly pubChunkCount: number;
  readonly chunkCount: number;
}

export interface PendingNativeKeyDeleteRecord {
  readonly origin: string;
  readonly accountId: string;
  readonly keyId: string;
  readonly keyHandleRef: string;
}

interface OriginManifestEntry {
  activeKeyId: string | null;
  keyIds: string[];
  hybridKeyIds?: string[];
  nativeKeyRefs?: Record<string, string>;
  pinnedDeviceIds: string[];
  seqKeys: string[]; // `${deviceIdLower}::${keyId}`
}

interface AccountManifest {
  version: 1;
  origins: Record<string, OriginManifestEntry>;
}

interface PersistedControlKeyPayload {
  readonly version: 1;
  readonly origin: string;
  readonly accountId: string;
  readonly keyId: string;
  readonly metadata: OwnerControlKeyMetadata;
  readonly privateKeyJwk?: JsonWebKey;
  readonly privateKeyRef?: string;
}

/**
 * Optional custom codec for native hardware keystore / Secure Enclave integrations or tests
 * that store an opaque key reference string in `expo-secure-store`.
 */
export interface MobileControlKeyCodec {
  serializePrivateKey(privateKey: CryptoKey, metadata: OwnerControlKeyMetadata): Promise<string>;
  deserializePrivateKey(serialized: string, metadata: OwnerControlKeyMetadata): Promise<CryptoKey>;
}

/**
 * Full cryptographic algorithm suite required for CommonSwarm OwnerControlKey signing,
 * host Ed25519 identity verification, and E2EE `request_secret` sealed-box encryption.
 */
export const REQUIRED_MOBILE_CRYPTO_ALGORITHMS = Object.freeze([
  "SHA-256",
  "ECDSA-P256-sign",
  "Ed25519-verify",
  "X25519-deriveBits",
  "HKDF-SHA256",
  "AES-GCM-256",
] as const);

export type MobileCryptoAlgorithmId = (typeof REQUIRED_MOBILE_CRYPTO_ALGORITHMS)[number];

export interface MobileCryptoCapabilityReport {
  readonly available: boolean;
  readonly supported: readonly MobileCryptoAlgorithmId[];
  readonly missing: readonly MobileCryptoAlgorithmId[];
  readonly failures: Readonly<Partial<Record<MobileCryptoAlgorithmId, string>>>;
  readonly diagnostic: string | null;
}

/**
 * Hardware/Keychain non-extractable ECDSA P-256 key handle record managed by a native module
 * (iOS Secure Enclave / Keychain or Android StrongBox / Keystore). Private key bytes never
 * enter JS memory or JWK exports.
 */
export interface NativeKeyHandleRecord {
  readonly keyHandleRef: string;
  readonly keyId: string;
  readonly publicKeyRawP256: Uint8Array; // 65-byte uncompressed SEC1 (0x04 || X || Y)
  readonly hardwareBacked?: boolean;
}

/**
 * Injectable native hardware/Keychain non-extractable key-handle provider for Hermes / Expo
 * builds where ECDSA P-256 signing lives directly in OS Keychain / Secure Enclave / Keystore.
 */
export interface NativeKeyHandleProvider {
  readonly providerName: string;
  deriveKeyHandleRef?(scope: ControlKeyScope, keyId: string): string;
  generateNonExtractableP256Key(
    scope: ControlKeyScope,
    keyId: string,
  ): Promise<NativeKeyHandleRecord>;
  getNonExtractableP256Key(
    scope: ControlKeyScope,
    keyId: string,
    keyHandleRef: string,
  ): Promise<NativeKeyHandleRecord | null>;
  signP256(
    keyHandleRef: string,
    preimageBytes: Uint8Array,
  ): Promise<Uint8Array>; // 64-byte IEEE P1363 signature
  deleteKey(
    scope: ControlKeyScope,
    keyId: string,
    keyHandleRef: string,
  ): Promise<void>;
  verifyEd25519?(
    publicKeyBytes: Uint8Array,
    signatureBytes: Uint8Array,
    messageBytes: Uint8Array,
  ): Promise<boolean>;
}

const NATIVE_KEY_HANDLE_SYMBOL = Symbol.for("commonswarm.mobile.nativeKeyHandleRef");

interface BrandedNativeCryptoKey extends CryptoKey {
  readonly [NATIVE_KEY_HANDLE_SYMBOL]: string;
}

export function createNativeKeyHandleCryptoKey(keyHandleRef: string): CryptoKey {
  const handle = Object.freeze({
    type: "private" as const,
    extractable: false as const,
    algorithm: Object.freeze({ name: "ECDSA", namedCurve: "P-256" }),
    usages: Object.freeze(["sign" as const]),
    [NATIVE_KEY_HANDLE_SYMBOL]: keyHandleRef,
  });
  return handle as unknown as CryptoKey;
}

export function getNativeKeyHandleRef(privateKey: CryptoKey | null | undefined): string | null {
  if (!privateKey || typeof privateKey !== "object") return null;
  const ref = (privateKey as Partial<BrandedNativeCryptoKey>)[NATIVE_KEY_HANDLE_SYMBOL];
  return typeof ref === "string" && ref.length > 0 ? ref : null;
}

export const MOBILE_CRYPTO_UNAVAILABLE_CODE = "crypto_unavailable" as const;

export function createMobileCryptoUnavailableError(message: string): SessionClientError {
  return new SessionClientError(
    MOBILE_CRYPTO_UNAVAILABLE_CODE as unknown as SessionClientErrorCode,
    message,
  );
}

export function isMobileCryptoUnavailableError(err: unknown): err is SessionClientError {
  return err instanceof SessionClientError && (err.code as string) === MOBILE_CRYPTO_UNAVAILABLE_CODE;
}

export interface MobileSessionCryptoOptions {
  /** Inject a complete native or test `SessionCryptoProvider` override. */
  readonly provider?: SessionCryptoProvider;
  /** Inject a custom WebCrypto-compatible `Crypto` object (defaults to `globalThis.crypto`). */
  readonly crypto?: Crypto | null;
  /** Optional native hardware/Keychain non-extractable ECDSA P-256 signing handle provider. */
  readonly nativeKeyHandleProvider?: NativeKeyHandleProvider | null;
}

export interface SecureStoreControlKeyStoreOptions {
  readonly secureStore?: MobileSecureStorePort;
  readonly credentials?: MobileSecureCredentialStore;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly subtle?: SubtleCrypto | null;
  readonly keyCodec?: MobileControlKeyCodec;
  readonly nativeKeyHandleProvider?: NativeKeyHandleProvider | null;
  /**
   * When `true` (enforced by `createProductionMobileHost()`), enrollment, persistence,
   * and loading strictly require a `NativeKeyHandleProvider` backed by OS Keychain /
   * Secure Enclave / AndroidKeyStore and fail closed with `crypto_unavailable` rather
   * than generating or importing extractable JWK keys.
   */
  readonly requireNativeKeyHandle?: boolean;
}

function hasOwn(obj: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function normalizeOrigin(rawOrigin: string): string {
  const trimmed = rawOrigin.trim();
  if (!trimmed) {
    throw new MobileStorageSecurityError("invalid_storage_key", "ControlKeyScope origin must be non-empty.");
  }
  try {
    return new URL(trimmed).origin;
  } catch {
    return trimmed;
  }
}

function normalizeAccountId(rawAccountId: string): string {
  const trimmed = rawAccountId.trim();
  if (!trimmed) {
    throw new MobileStorageSecurityError("invalid_storage_key", "ControlKeyScope accountId/userId must be non-empty.");
  }
  return trimmed;
}

function normalizeDeviceId(rawDeviceId: string): string {
  const trimmed = rawDeviceId.trim().toLowerCase();
  if (!trimmed) {
    throw new MobileStorageSecurityError("invalid_storage_key", "Host deviceId must be non-empty.");
  }
  return trimmed;
}

function normalizeKeyId(rawKeyId: string): string {
  const trimmed = rawKeyId.trim();
  if (!trimmed) {
    throw new MobileStorageSecurityError("invalid_storage_key", "Control keyId must be non-empty.");
  }
  return trimmed;
}

function manifestStorageKey(accountId: string): string {
  return `${CTRL_MANIFEST_PREFIX}${accountId}`;
}

function controlKeyStorageKey(origin: string, accountId: string, keyId: string): string {
  return `${CTRL_KEY_PREFIX}${origin}:${accountId}:${keyId}`;
}

function pinnedHostStorageKey(origin: string, accountId: string, deviceIdLower: string): string {
  return `${CTRL_HOST_PREFIX}${origin}:${accountId}:${deviceIdLower}`;
}

function accountPinnedHostStorageKey(origin: string, accountId: string, deviceIdLower: string): string {
  return `${CTRL_ACCOUNT_HOST_PREFIX}${origin}:${accountId}:${deviceIdLower}`;
}

function seqStorageKey(origin: string, accountId: string, deviceIdLower: string, keyId: string): string {
  return `${CTRL_SEQ_PREFIX}${origin}:${accountId}:${deviceIdLower}:${keyId}`;
}

function memoryKeyCacheId(origin: string, accountId: string, keyId: string): string {
  return `${origin}::${accountId}::${keyId}`;
}

function seqQueueKey(origin: string, accountId: string, deviceIdLower: string, keyId: string): string {
  return `${origin}::${accountId}::${deviceIdLower}::${keyId}`;
}

function createEmptyManifest(): AccountManifest {
  return { version: 1, origins: Object.create(null) as Record<string, OriginManifestEntry> };
}

function createEmptyOriginEntry(): OriginManifestEntry {
  return { activeKeyId: null, keyIds: [], hybridKeyIds: [], nativeKeyRefs: Object.create(null) as Record<string, string>, pinnedDeviceIds: [], seqKeys: [] };
}

function parseOriginEntry(raw: unknown): OriginManifestEntry {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return createEmptyOriginEntry();
  }
  const obj = raw as Record<string, unknown>;
  const activeKeyId = typeof obj.activeKeyId === "string" && obj.activeKeyId.trim() ? obj.activeKeyId.trim() : null;
  const keyIds = Array.isArray(obj.keyIds)
    ? [...new Set(obj.keyIds.filter((v): v is string => typeof v === "string" && v.trim().length > 0))]
    : [];
  const hybridKeyIds = Array.isArray(obj.hybridKeyIds)
    ? [...new Set(obj.hybridKeyIds.filter((v): v is string => typeof v === "string" && v.trim().length > 0))]
    : [];
  const nativeKeyRefs: Record<string, string> = Object.create(null) as Record<string, string>;
  if (obj.nativeKeyRefs && typeof obj.nativeKeyRefs === "object" && !Array.isArray(obj.nativeKeyRefs)) {
    for (const [k, v] of Object.entries(obj.nativeKeyRefs as Record<string, unknown>)) {
      if (k.trim().length > 0 && typeof v === "string" && v.trim().length > 0) {
        nativeKeyRefs[k] = v.trim();
      }
    }
  }
  const pinnedDeviceIds = Array.isArray(obj.pinnedDeviceIds)
    ? [...new Set(obj.pinnedDeviceIds.filter((v): v is string => typeof v === "string" && v.trim().length > 0))]
    : [];
  const seqKeys = Array.isArray(obj.seqKeys)
    ? [...new Set(obj.seqKeys.filter((v): v is string => typeof v === "string" && v.trim().length > 0))]
    : [];
  return { activeKeyId, keyIds, hybridKeyIds, nativeKeyRefs, pinnedDeviceIds, seqKeys };
}

function parseAccountManifest(raw: string | null): AccountManifest | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const out = createEmptyManifest();
    const rawOrigins = parsed.origins;
    if (rawOrigins && typeof rawOrigins === "object" && !Array.isArray(rawOrigins)) {
      for (const [origin, entry] of Object.entries(rawOrigins as Record<string, unknown>)) {
        if (origin.trim().length > 0) {
          out.origins[origin] = parseOriginEntry(entry);
        }
      }
    }
    return out;
  } catch {
    return null;
  }
}

function serializeAccountManifest(manifest: AccountManifest): string {
  const plainOrigins: Record<string, OriginManifestEntry> = {};
  for (const origin of Object.keys(manifest.origins)) {
    const entry = manifest.origins[origin];
    if (!entry) continue;
    const refKeys = entry.nativeKeyRefs ? Object.keys(entry.nativeKeyRefs) : [];
    const hybridKeyIds = entry.hybridKeyIds ? [...new Set(entry.hybridKeyIds)] : [];
    if (
      entry.activeKeyId === null &&
      entry.keyIds.length === 0 &&
      hybridKeyIds.length === 0 &&
      refKeys.length === 0 &&
      entry.pinnedDeviceIds.length === 0 &&
      entry.seqKeys.length === 0
    ) {
      continue;
    }
    const cleanRefs: Record<string, string> = {};
    if (entry.nativeKeyRefs) {
      for (const k of refKeys) {
        const v = entry.nativeKeyRefs[k];
        if (typeof v === "string" && v.length > 0) cleanRefs[k] = v;
      }
    }
    plainOrigins[origin] = {
      activeKeyId: entry.activeKeyId,
      keyIds: [...new Set(entry.keyIds)],
      ...(hybridKeyIds.length > 0 ? { hybridKeyIds } : {}),
      ...(Object.keys(cleanRefs).length > 0 ? { nativeKeyRefs: cleanRefs } : {}),
      pinnedDeviceIds: [...new Set(entry.pinnedDeviceIds)],
      seqKeys: [...new Set(entry.seqKeys)],
    };
  }
  return JSON.stringify({ version: 1, origins: plainOrigins });
}

function isOriginEntryEmpty(entry: OriginManifestEntry): boolean {
  const refCount = entry.nativeKeyRefs ? Object.keys(entry.nativeKeyRefs).length : 0;
  const hybridCount = entry.hybridKeyIds?.length ?? 0;
  return (
    entry.activeKeyId === null &&
    entry.keyIds.length === 0 &&
    hybridCount === 0 &&
    refCount === 0 &&
    entry.pinnedDeviceIds.length === 0 &&
    entry.seqKeys.length === 0
  );
}

// RFC 8032 Section 7.1 Test Vector 1 (empty message) for functional Ed25519 verification probe.
const RFC8032_ED25519_TEST_PUB = new Uint8Array([
  0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
  0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
]);
const RFC8032_ED25519_TEST_SIG = new Uint8Array([
  0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
  0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
  0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
  0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
]);

/**
 * Shallow synchronous surface check for `crypto.subtle` + `crypto.getRandomValues`.
 * Prefer `probeMobileCryptoCapabilities()` / `isNativeWebCryptoAvailable()` to verify full
 * algorithm support on Hermes/React Native runtimes before enrolling keys or sealing secrets.
 */
export function hasMobileWebCrypto(cryptoObj: Crypto | null | undefined = globalThis.crypto): boolean {
  return Boolean(
    cryptoObj &&
      typeof cryptoObj.getRandomValues === "function" &&
      cryptoObj.subtle &&
      typeof cryptoObj.subtle.digest === "function" &&
      typeof cryptoObj.subtle.sign === "function",
  );
}

/**
 * Actively probe ALL 6 required cryptographic primitives (SHA-256, ECDSA P-256 sign,
 * Ed25519 verify, X25519 deriveBits, HKDF-SHA256, AES-GCM-256) and return an exact,
 * fail-closed diagnostic listing any algorithms missing on Hermes/React Native.
 */
export async function probeMobileCryptoCapabilities(
  cryptoObj: Crypto | null | undefined = globalThis.crypto,
): Promise<MobileCryptoCapabilityReport> {
  const failures: Partial<Record<MobileCryptoAlgorithmId, string>> = {};
  if (!hasMobileWebCrypto(cryptoObj)) {
    const reason = "Missing WebCrypto surface (crypto.getRandomValues or crypto.subtle).";
    for (const alg of REQUIRED_MOBILE_CRYPTO_ALGORITHMS) {
      failures[alg] = reason;
    }
    return Object.freeze({
      available: false,
      supported: Object.freeze([]),
      missing: Object.freeze([...REQUIRED_MOBILE_CRYPTO_ALGORITHMS]),
      failures: Object.freeze(failures),
      diagnostic: `Mobile WebCrypto unavailable on this runtime; missing all required algorithms (${REQUIRED_MOBILE_CRYPTO_ALGORITHMS.join(", ")}). Inject a native SessionCryptoProvider or NativeKeyHandleProvider.`,
    });
  }

  const subtle = cryptoObj!.subtle;
  const supported: MobileCryptoAlgorithmId[] = [];
  const missing: MobileCryptoAlgorithmId[] = [];

  const runProbe = async (alg: MobileCryptoAlgorithmId, fn: () => Promise<void>): Promise<void> => {
    try {
      await fn();
      supported.push(alg);
    } catch (err) {
      missing.push(alg);
      failures[alg] = err instanceof Error ? err.message : String(err);
    }
  };

  await runProbe("SHA-256", async () => {
    const digest = await subtle.digest("SHA-256", toArrayBufferBytes(new Uint8Array([1, 2, 3])));
    if (digest.byteLength !== 32) {
      throw new Error(`Expected 32-byte SHA-256 digest, got ${digest.byteLength}.`);
    }
  });

  await runProbe("ECDSA-P256-sign", async () => {
    const pair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    const rawPub = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
    if (rawPub.byteLength !== 65 || rawPub[0] !== 0x04) {
      throw new Error(`Expected 65-byte uncompressed SEC1 P-256 public key, got ${rawPub.byteLength}.`);
    }
    const sig = await subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      pair.privateKey,
      toArrayBufferBytes(new Uint8Array([1, 2, 3])),
    );
    if (sig.byteLength !== 64) {
      throw new Error(`Expected 64-byte IEEE P1363 ECDSA P-256 signature, got ${sig.byteLength}.`);
    }
  });

  await runProbe("Ed25519-verify", async () => {
    const pub = await subtle.importKey(
      "raw",
      toArrayBufferBytes(RFC8032_ED25519_TEST_PUB),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const verified = await subtle.verify(
      { name: "Ed25519" },
      pub,
      toArrayBufferBytes(RFC8032_ED25519_TEST_SIG),
      toArrayBufferBytes(new Uint8Array(0)),
    );
    if (!verified) {
      throw new Error("Ed25519 verification failed RFC 8032 test vector.");
    }
  });

  await runProbe("X25519-deriveBits", async () => {
    const pairA = (await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
    const pairB = (await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
    const pubBRaw = new Uint8Array(await subtle.exportKey("raw", pairB.publicKey));
    if (pubBRaw.byteLength !== 32) {
      throw new Error(`Expected 32-byte X25519 raw public key, got ${pubBRaw.byteLength}.`);
    }
    const importedPeer = await subtle.importKey("raw", toArrayBufferBytes(pubBRaw), { name: "X25519" }, false, []);
    const shared = await subtle.deriveBits(
      { name: "X25519", public: importedPeer } as EcdhKeyDeriveParams,
      pairA.privateKey,
      256,
    );
    if (shared.byteLength !== 32) {
      throw new Error(`Expected 32-byte X25519 shared secret, got ${shared.byteLength}.`);
    }
  });

  await runProbe("HKDF-SHA256", async () => {
    const baseKey = await subtle.importKey("raw", toArrayBufferBytes(new Uint8Array(32)), "HKDF", false, [
      "deriveBits",
    ]);
    const derived = await subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: toArrayBufferBytes(new Uint8Array(16)),
        info: toArrayBufferBytes(new Uint8Array([1, 2, 3])),
      },
      baseKey,
      256,
    );
    if (derived.byteLength !== 32) {
      throw new Error(`Expected 32-byte HKDF-SHA256 output, got ${derived.byteLength}.`);
    }
  });

  await runProbe("AES-GCM-256", async () => {
    const aesKey = await subtle.importKey("raw", toArrayBufferBytes(new Uint8Array(32)), { name: "AES-GCM" }, false, [
      "encrypt",
    ]);
    const encrypted = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toArrayBufferBytes(new Uint8Array(12)),
        additionalData: toArrayBufferBytes(new Uint8Array([1])),
        tagLength: 128,
      },
      aesKey,
      toArrayBufferBytes(new Uint8Array([1, 2, 3])),
    );
    if (encrypted.byteLength !== 19) {
      throw new Error(`Expected 19-byte AES-GCM-256 output, got ${encrypted.byteLength}.`);
    }
  });

  const available = missing.length === 0;
  const diagnostic = available
    ? null
    : `Mobile WebCrypto is missing required algorithms (${missing.join(", ")}). Failing closed: inject a native CryptoKit/Keychain SessionCryptoProvider or NativeKeyHandleProvider before enrolling keys or sealing secrets.`;

  return Object.freeze({
    available,
    supported: Object.freeze(supported),
    missing: Object.freeze(missing),
    failures: Object.freeze(failures),
    diagnostic,
  });
}

/**
 * Full async capability verification returning `true` ONLY when ALL 6 required algorithms
 * (`SHA-256`, `ECDSA-P256-sign`, `Ed25519-verify`, `X25519-deriveBits`, `HKDF-SHA256`,
 * `AES-GCM-256`) pass functional self-tests.
 */
export async function isNativeWebCryptoAvailable(
  cryptoObj: Crypto | null | undefined = globalThis.crypto,
): Promise<boolean> {
  const report = await probeMobileCryptoCapabilities(cryptoObj);
  return report.available;
}

function resolveSubtle(customSubtle?: SubtleCrypto | null): SubtleCrypto | null {
  if (customSubtle !== undefined) return customSubtle;
  const c = globalThis.crypto;
  return c && c.subtle ? c.subtle : null;
}

/**
 * Create a React Native / Expo-safe `SessionCryptoProvider` conforming to
 * `@commonswarm/session-client` with zero `node:*` or `Buffer` dependencies.
 *
 * Accepts either a full native `SessionCryptoProvider` (e.g. Secure Enclave / CryptoKit
 * bridge), a `NativeKeyHandleProvider` for non-extractable Keychain/Secure Enclave ECDSA P-256
 * signing, or a WebCrypto-compatible `Crypto` runtime, failing closed with a typed
 * `SessionClientError` if crypto primitives are missing.
 */
export function createMobileSessionCryptoProvider(
  options: MobileSessionCryptoOptions = {},
): SessionCryptoProvider {
  if (options.provider) {
    return options.provider;
  }

  const nativeHandleProvider = options.nativeKeyHandleProvider ?? null;
  const cryptoObj = options.crypto !== undefined ? options.crypto : globalThis.crypto;
  if (!options.crypto && !nativeHandleProvider && cryptoObj === globalThis.crypto) {
    return webCryptoSessionProvider;
  }

  const requireRandomSource = (): Crypto => {
    if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
      throw new SessionClientError(
        "invalid_crypto_key",
        "WebCrypto (crypto.subtle + getRandomValues) is unavailable in this mobile runtime.",
      );
    }
    return cryptoObj;
  };

  const requireSha256Subtle = (): SubtleCrypto => {
    if (!cryptoObj || !cryptoObj.subtle || typeof cryptoObj.subtle.digest !== "function") {
      throw new SessionClientError(
        "invalid_crypto_key",
        "WebCrypto (crypto.subtle + getRandomValues) is unavailable in this mobile runtime.",
      );
    }
    return cryptoObj.subtle;
  };

  const requireCrypto = (): Crypto => {
    if (!hasMobileWebCrypto(cryptoObj)) {
      throw new SessionClientError(
        "invalid_crypto_key",
        "WebCrypto (crypto.subtle + getRandomValues) is unavailable in this mobile runtime.",
      );
    }
    return cryptoObj!;
  };

  return Object.freeze({
    randomBytes(length: number): Uint8Array<ArrayBuffer> {
      const c = requireRandomSource();
      const out = new Uint8Array(new ArrayBuffer(length));
      c.getRandomValues(out);
      return out;
    },
    randomUuid(): string {
      const c = requireRandomSource();
      if (typeof c.randomUUID === "function") {
        return c.randomUUID();
      }
      const bytes = this.randomBytes(16);
      bytes[6] = (bytes[6]! & 0x0f) | 0x40;
      bytes[8] = (bytes[8]! & 0x3f) | 0x80;
      let hex = "";
      for (let i = 0; i < bytes.length; i += 1) {
        hex += bytes[i]!.toString(16).padStart(2, "0");
      }
      return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
    },
    async sha256(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
      const subtle = requireSha256Subtle();
      const digest = await subtle.digest("SHA-256", toArrayBufferBytes(data));
      return new Uint8Array(digest);
    },
    async generateOwnerControlKeyP256(
      keyId?: string,
      opts?: { readonly label?: string; readonly clientKind?: OwnerControlKeyClientKind; readonly now?: () => number },
    ): Promise<GeneratedOwnerControlKey> {
      const c = requireCrypto();
      const resolvedKeyId = keyId && keyId.trim().length > 0 ? keyId.trim() : this.randomUuid();
      const pair = await c.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign", "verify"],
      );
      const rawPubBuffer = await c.subtle.exportKey("raw", pair.publicKey);
      const rawPub = new Uint8Array(rawPubBuffer);
      if (rawPub.byteLength !== 65 || rawPub[0] !== 0x04) {
        throw new SessionClientError(
          "invalid_crypto_key",
          "Exported ECDSA P-256 public key must be 65-byte uncompressed SEC1.",
        );
      }
      const publicKeyP256 = encodeBase64Url(rawPub);
      const { fingerprintSha256, sasFingerprint } = await computeKeyFingerprints(rawPub, this);
      const createdAt = new Date((opts?.now ?? Date.now)()).toISOString();
      const metadata: OwnerControlKeyMetadata = Object.freeze({
        keyId: resolvedKeyId,
        algorithm: "ecdsa-p256",
        publicKeyP256,
        fingerprintSha256,
        sasFingerprint,
        ...(opts?.label !== undefined ? { label: opts.label } : {}),
        clientKind: opts?.clientKind ?? "mobile",
        createdAt,
      });
      const signer = createWebCryptoOwnerControlKeySigner(metadata, pair.privateKey, this);
      return { metadata, privateKey: pair.privateKey, publicKey: pair.publicKey, signer };
    },
    async signP256(privateKey: CryptoKey, data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
      const nativeRef = getNativeKeyHandleRef(privateKey);
      if (nativeRef !== null) {
        if (!nativeHandleProvider) {
          throw new SessionClientError(
            "invalid_crypto_key",
            "Native hardware key handle requires a configured NativeKeyHandleProvider to sign.",
          );
        }
        const sig = await nativeHandleProvider.signP256(nativeRef, data);
        if (sig.byteLength !== 64) {
          throw new SessionClientError(
            "invalid_crypto_key",
            `NativeKeyHandleProvider (${nativeHandleProvider.providerName}) returned ${sig.byteLength}-byte signature; expected 64-byte IEEE P1363.`,
          );
        }
        return toArrayBufferBytes(sig);
      }
      const c = requireCrypto();
      const sigBuffer = await c.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        privateKey,
        toArrayBufferBytes(data),
      );
      const sigBytes = new Uint8Array(sigBuffer);
      if (sigBytes.byteLength !== 64) {
        throw new SessionClientError(
          "invalid_crypto_key",
          `Expected 64-byte IEEE P1363 ECDSA P-256 signature, got ${sigBytes.byteLength} bytes.`,
        );
      }
      return sigBytes;
    },
    async verifyEd25519(
      publicKeyBytes: Uint8Array,
      signatureBytes: Uint8Array,
      messageBytes: Uint8Array,
    ): Promise<boolean> {
      if (publicKeyBytes.byteLength !== 32 || signatureBytes.byteLength !== 64) return false;
      if (nativeHandleProvider && typeof nativeHandleProvider.verifyEd25519 === "function") {
        try {
          return await nativeHandleProvider.verifyEd25519(
            publicKeyBytes,
            signatureBytes,
            messageBytes,
          );
        } catch {
          return false;
        }
      }
      const c = requireCrypto();
      try {
        const pubKey = await c.subtle.importKey(
          "raw",
          toArrayBufferBytes(publicKeyBytes),
          { name: "Ed25519" },
          false,
          ["verify"],
        );
        return await c.subtle.verify(
          { name: "Ed25519" },
          pubKey,
          toArrayBufferBytes(signatureBytes),
          toArrayBufferBytes(messageBytes),
        );
      } catch {
        return false;
      }
    },
    async generateEphemeralX25519(): Promise<{
      readonly privateKey: CryptoKey;
      readonly publicKeyRaw: Uint8Array<ArrayBuffer>;
    }> {
      const c = requireCrypto();
      const generated = (await c.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
      const rawPubBuffer = await c.subtle.exportKey("raw", generated.publicKey);
      const publicKeyRaw = new Uint8Array(rawPubBuffer);
      if (publicKeyRaw.byteLength !== 32) {
        throw new SessionClientError("invalid_crypto_key", "Exported X25519 public key must be 32 raw bytes.");
      }
      return { privateKey: generated.privateKey, publicKeyRaw };
    },
    async deriveX25519SharedSecret(
      privateKey: CryptoKey,
      peerPublicKeyRaw: Uint8Array,
    ): Promise<Uint8Array<ArrayBuffer>> {
      if (peerPublicKeyRaw.byteLength !== 32) {
        throw new SessionClientError("invalid_crypto_key", "Peer X25519 public key must be 32 raw bytes.");
      }
      const c = requireCrypto();
      const peerKey = await c.subtle.importKey(
        "raw",
        toArrayBufferBytes(peerPublicKeyRaw),
        { name: "X25519" },
        false,
        [],
      );
      const sharedBits = await c.subtle.deriveBits(
        { name: "X25519", public: peerKey } as EcdhKeyDeriveParams,
        privateKey,
        256,
      );
      return new Uint8Array(sharedBits);
    },
    async hkdfSha256(
      ikm: Uint8Array,
      salt: Uint8Array,
      info: Uint8Array,
      lengthBytes: number,
    ): Promise<Uint8Array<ArrayBuffer>> {
      const c = requireCrypto();
      const baseKey = await c.subtle.importKey("raw", toArrayBufferBytes(ikm), "HKDF", false, ["deriveBits"]);
      const derived = await c.subtle.deriveBits(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: toArrayBufferBytes(salt),
          info: toArrayBufferBytes(info),
        },
        baseKey,
        lengthBytes * 8,
      );
      return new Uint8Array(derived);
    },
    async aesGcmEncrypt(
      keyBytes: Uint8Array,
      nonce: Uint8Array,
      plaintext: Uint8Array,
      aad: Uint8Array,
    ): Promise<Uint8Array<ArrayBuffer>> {
      const c = requireCrypto();
      const aesKey = await c.subtle.importKey("raw", toArrayBufferBytes(keyBytes), { name: "AES-GCM" }, false, [
        "encrypt",
      ]);
      const encrypted = await c.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: toArrayBufferBytes(nonce),
          additionalData: toArrayBufferBytes(aad),
          tagLength: 128,
        },
        aesKey,
        toArrayBufferBytes(plaintext),
      );
      return new Uint8Array(encrypted);
    },
  });
}

/**
 * Expo SecureStore-backed `ControlKeyStore` enforcing `AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY`,
 * strict per-account / per-keyId isolation, fail-closed keystore checks, and clean
 * `clearAccount(accountId)` purge on account switch or sign-out.
 */
export class SecureStoreControlKeyStore implements ControlKeyStore {
  private readonly credentials: MobileSecureCredentialStore;
  private readonly cryptoProvider: SessionCryptoProvider;
  private readonly customSubtle: SubtleCrypto | null | undefined;
  private readonly keyCodec: MobileControlKeyCodec | null;
  private readonly nativeKeyHandleProvider: NativeKeyHandleProvider | null;
  private readonly requireNativeKeyHandle: boolean;
  private readonly cryptoKeyCache = new Map<string, StoredControlKeyRecord>();
  private readonly seqQueues = new Map<string, Promise<unknown>>();
  private readonly accountPinQueues = new Map<string, Promise<unknown>>();
  private readonly scopeMutationQueues = new Map<string, Promise<unknown>>();
  private readonly scopeClearGenerations = new Map<string, number>();
  private readonly accountClearGenerations = new Map<string, number>();
  private globalClearGeneration = 0;

  constructor(options: SecureStoreControlKeyStoreOptions) {
    if (options.credentials) {
      this.credentials = options.credentials;
    } else if (options.secureStore) {
      this.credentials = new MobileSecureCredentialStore(options.secureStore);
    } else {
      throw new MobileStorageSecurityError(
        "secure_store_unavailable",
        "SecureStoreControlKeyStore requires a MobileSecureStorePort or MobileSecureCredentialStore.",
      );
    }
    this.nativeKeyHandleProvider = options.nativeKeyHandleProvider ?? null;
    this.requireNativeKeyHandle = options.requireNativeKeyHandle === true;
    this.cryptoProvider =
      options.cryptoProvider ??
      createMobileSessionCryptoProvider({ nativeKeyHandleProvider: this.nativeKeyHandleProvider });
    this.customSubtle = options.subtle;
    this.keyCodec = options.keyCodec ?? null;
  }

  getCryptoProvider(): SessionCryptoProvider {
    return this.cryptoProvider;
  }

  getNativeKeyHandleProvider(): NativeKeyHandleProvider | null {
    return this.nativeKeyHandleProvider;
  }

  isNativeKeyHandleRequired(): boolean {
    return this.requireNativeKeyHandle;
  }

  async verifyAvailability(): Promise<void> {
    await this.credentials.verifyAvailability();
  }

  isAvailable(): boolean {
    return this.credentials.isAvailable();
  }

  clearInMemoryHandles(accountId?: string): void {
    if (!accountId) {
      this.cryptoKeyCache.clear();
      return;
    }
    const normalized = normalizeAccountId(accountId);
    const needle = `::${normalized}::`;
    for (const cacheKey of [...this.cryptoKeyCache.keys()]) {
      if (cacheKey.includes(needle)) {
        this.cryptoKeyCache.delete(cacheKey);
      }
    }
  }

  private scopeQueueKey(origin: string, accountId: string): string {
    return `${origin}::${accountId}`;
  }

  private captureClearGeneration(
    origin: string,
    accountId: string,
  ): { readonly global: number; readonly account: number; readonly scope: number } {
    const sKey = this.scopeQueueKey(origin, accountId);
    return {
      global: this.globalClearGeneration,
      account: this.accountClearGenerations.get(accountId) ?? 0,
      scope: this.scopeClearGenerations.get(sKey) ?? 0,
    };
  }

  private isClearGenerationCurrent(
    origin: string,
    accountId: string,
    snapshot: { readonly global: number; readonly account: number; readonly scope: number },
  ): boolean {
    const sKey = this.scopeQueueKey(origin, accountId);
    return (
      this.globalClearGeneration === snapshot.global &&
      (this.accountClearGenerations.get(accountId) ?? 0) === snapshot.account &&
      (this.scopeClearGenerations.get(sKey) ?? 0) === snapshot.scope
    );
  }

  private bumpScopeClearGeneration(origin: string, accountId: string): void {
    const sKey = this.scopeQueueKey(origin, accountId);
    this.scopeClearGenerations.set(sKey, (this.scopeClearGenerations.get(sKey) ?? 0) + 1);
  }

  private bumpAccountClearGeneration(accountId: string): void {
    this.accountClearGenerations.set(accountId, (this.accountClearGenerations.get(accountId) ?? 0) + 1);
  }

  private bumpGlobalClearGeneration(): void {
    this.globalClearGeneration += 1;
  }

  private activeQueueOriginsForAccount(accountId: string): string[] {
    const suffix = `::${accountId}`;
    const origins: string[] = [];
    for (const qKey of this.scopeMutationQueues.keys()) {
      if (qKey.endsWith(suffix)) {
        origins.push(qKey.slice(0, qKey.length - suffix.length));
      }
    }
    return origins;
  }

  private activeQueueAccounts(): string[] {
    const accounts: string[] = [];
    for (const qKey of this.scopeMutationQueues.keys()) {
      const sep = qKey.lastIndexOf("::");
      if (sep > 0) {
        accounts.push(qKey.slice(sep + 2));
      }
    }
    return accounts;
  }

  private enqueueScopeMutation<T>(
    origin: string,
    accountId: string,
    fn: () => Promise<T>,
  ): Promise<T> {
    const qKey = this.scopeQueueKey(origin, accountId);
    const prior = this.scopeMutationQueues.get(qKey) ?? Promise.resolve();
    const run = prior.catch(() => {}).then(fn);
    this.scopeMutationQueues.set(qKey, run);
    const cleanup = () => {
      if (this.scopeMutationQueues.get(qKey) === run) {
        this.scopeMutationQueues.delete(qKey);
      }
    };
    run.then(cleanup, cleanup);
    return run;
  }

  private readAccountIndex(): string[] {
    const raw = this.credentials.getItem(CTRL_INDEX_KEY);
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      return [...new Set(parsed.filter((v): v is string => typeof v === "string" && v.trim().length > 0))];
    } catch {
      return [];
    }
  }

  private writeAccountIndex(accounts: readonly string[]): void {
    const unique = [...new Set(accounts.filter((a) => a.trim().length > 0))];
    if (unique.length === 0) {
      if (this.credentials.getItem(CTRL_INDEX_KEY) !== null) {
        this.credentials.removeItem(CTRL_INDEX_KEY);
      }
      return;
    }
    this.credentials.setItem(CTRL_INDEX_KEY, JSON.stringify(unique));
  }

  private registerAccountInIndex(accountId: string): void {
    const current = this.readAccountIndex();
    if (!current.includes(accountId)) {
      current.push(accountId);
      this.writeAccountIndex(current);
    }
  }

  private unregisterAccountFromIndex(accountId: string): void {
    const current = this.readAccountIndex();
    if (!current.includes(accountId)) return;
    this.writeAccountIndex(current.filter((id) => id !== accountId));
  }

  private readManifest(accountId: string): AccountManifest | null {
    return parseAccountManifest(this.credentials.getItem(manifestStorageKey(accountId)));
  }

  private writeManifest(accountId: string, manifest: AccountManifest): void {
    const remainingOrigins = Object.keys(manifest.origins).filter(
      (o) => manifest.origins[o] && !isOriginEntryEmpty(manifest.origins[o]!),
    );
    if (remainingOrigins.length === 0) {
      if (this.credentials.getItem(manifestStorageKey(accountId)) !== null) {
        this.credentials.removeItem(manifestStorageKey(accountId));
      }
      this.unregisterAccountFromIndex(accountId);
      return;
    }
    this.credentials.setItem(manifestStorageKey(accountId), serializeAccountManifest(manifest));
    this.registerAccountInIndex(accountId);
  }

  private getOrCreateOriginEntry(manifest: AccountManifest, origin: string): OriginManifestEntry {
    if (!hasOwn(manifest.origins, origin) || !manifest.origins[origin]) {
      manifest.origins[origin] = createEmptyOriginEntry();
    }
    return manifest.origins[origin]!;
  }

  async getControlKey(scope: ControlKeyScope): Promise<StoredControlKeyRecord | null> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    // Always read through SecureStore first so mid-session keystore loss fails closed.
    const manifest = this.readManifest(accountId);
    const originEntry = manifest && hasOwn(manifest.origins, origin) ? manifest.origins[origin] : null;
    if (!originEntry || !originEntry.activeKeyId) {
      return null;
    }
    const keyId = originEntry.activeKeyId;
    const raw = this.credentials.getItem(controlKeyStorageKey(origin, accountId, keyId));
    const cacheId = memoryKeyCacheId(origin, accountId, keyId);
    if (!raw) {
      this.cryptoKeyCache.delete(cacheId);
      return null;
    }

    let persisted: PersistedControlKeyPayload;
    try {
      persisted = JSON.parse(raw) as PersistedControlKeyPayload;
    } catch {
      this.cryptoKeyCache.delete(cacheId);
      return null;
    }
    if (
      !persisted ||
      persisted.version !== 1 ||
      persisted.accountId !== accountId ||
      persisted.origin !== origin ||
      !persisted.metadata ||
      persisted.metadata.keyId !== keyId
    ) {
      this.cryptoKeyCache.delete(cacheId);
      return null;
    }

    if (this.requireNativeKeyHandle) {
      // Production strict mode NEVER imports legacy JWK-exported keys and strictly requires
      // a `privateKeyRef` backed by `NativeKeyHandleProvider`.
      if (persisted.privateKeyJwk !== undefined || typeof persisted.privateKeyRef !== "string" || persisted.privateKeyRef.length === 0) {
        this.cryptoKeyCache.delete(cacheId);
        return null;
      }
      if (!this.nativeKeyHandleProvider) {
        this.cryptoKeyCache.delete(cacheId);
        throw createMobileCryptoUnavailableError(
          "Production mobile control-key retrieval requires a native Keychain/Secure Enclave NativeKeyHandleProvider.",
        );
      }
      const cached = this.cryptoKeyCache.get(cacheId);
      if (
        cached &&
        cached.metadata.keyId === keyId &&
        getNativeKeyHandleRef(cached.privateKey) === persisted.privateKeyRef
      ) {
        return cached;
      }
      const nativeRec = await this.nativeKeyHandleProvider.getNonExtractableP256Key(
        { origin, userId: accountId },
        keyId,
        persisted.privateKeyRef,
      );
      if (
        !nativeRec ||
        nativeRec.keyHandleRef !== persisted.privateKeyRef ||
        nativeRec.publicKeyRawP256.byteLength !== 65 ||
        nativeRec.publicKeyRawP256[0] !== 0x04 ||
        encodeBase64Url(nativeRec.publicKeyRawP256) !== persisted.metadata.publicKeyP256
      ) {
        this.cryptoKeyCache.delete(cacheId);
        return null;
      }
      const privateKey = createNativeKeyHandleCryptoKey(nativeRec.keyHandleRef);
      const restored: StoredControlKeyRecord = Object.freeze({
        metadata: Object.freeze({ ...persisted.metadata }),
        privateKey,
      });
      this.cryptoKeyCache.set(cacheId, restored);
      return restored;
    }

    const cached = this.cryptoKeyCache.get(cacheId);
    if (cached && cached.metadata.keyId === keyId) {
      return cached;
    }

    if (this.nativeKeyHandleProvider && typeof persisted.privateKeyRef === "string") {
      const nativeRec = await this.nativeKeyHandleProvider.getNonExtractableP256Key(
        { origin, userId: accountId },
        keyId,
        persisted.privateKeyRef,
      );
      if (
        !nativeRec ||
        nativeRec.keyHandleRef !== persisted.privateKeyRef ||
        nativeRec.publicKeyRawP256.byteLength !== 65 ||
        nativeRec.publicKeyRawP256[0] !== 0x04 ||
        encodeBase64Url(nativeRec.publicKeyRawP256) !== persisted.metadata.publicKeyP256
      ) {
        this.cryptoKeyCache.delete(cacheId);
        return null;
      }
      const privateKey = createNativeKeyHandleCryptoKey(nativeRec.keyHandleRef);
      const restored: StoredControlKeyRecord = Object.freeze({
        metadata: Object.freeze({ ...persisted.metadata }),
        privateKey,
      });
      this.cryptoKeyCache.set(cacheId, restored);
      return restored;
    }

    if (this.keyCodec && typeof persisted.privateKeyRef === "string") {
      const privateKey = await this.keyCodec.deserializePrivateKey(persisted.privateKeyRef, persisted.metadata);
      const restored: StoredControlKeyRecord = Object.freeze({
        metadata: Object.freeze({ ...persisted.metadata }),
        privateKey,
      });
      this.cryptoKeyCache.set(cacheId, restored);
      return restored;
    }

    if (persisted.privateKeyJwk) {
      const subtle = resolveSubtle(this.customSubtle);
      if (!subtle) {
        throw new SessionClientError(
          "invalid_crypto_key",
          "WebCrypto SubtleCrypto is required to import persisted ECDSA P-256 OwnerControlKey.",
        );
      }
      // Always re-import as non-extractable in JS runtime memory.
      const privateKey = await subtle.importKey(
        "jwk",
        persisted.privateKeyJwk,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"],
      );
      const restored: StoredControlKeyRecord = Object.freeze({
        metadata: Object.freeze({ ...persisted.metadata }),
        privateKey,
      });
      this.cryptoKeyCache.set(cacheId, restored);
      return restored;
    }

    return null;
  }

  private async prepareControlKeyForPersistence(
    origin: string,
    accountId: string,
    keyId: string,
    record: StoredControlKeyRecord,
    nativeProviderOverride?: NativeKeyHandleProvider | null,
  ): Promise<{
    readonly privateKeyJwk?: JsonWebKey;
    readonly privateKeyRef?: string;
    readonly runtimePrivateKey: CryptoKey;
  }> {
    let privateKeyJwk: JsonWebKey | undefined;
    let privateKeyRef: string | undefined;
    let runtimePrivateKey: CryptoKey = record.privateKey;
    const effectiveNativeProvider = nativeProviderOverride ?? this.nativeKeyHandleProvider;

    const nativeHandleRef = getNativeKeyHandleRef(record.privateKey);
    if (this.requireNativeKeyHandle) {
      if (!effectiveNativeProvider) {
        throw createMobileCryptoUnavailableError(
          "Production mobile control-key storage requires a configured NativeKeyHandleProvider; refusing extractable JWK fallback.",
        );
      }
      if (nativeHandleRef === null) {
        throw createMobileCryptoUnavailableError(
          "Production mobile control-key storage requires a non-extractable native Keychain/Secure Enclave key handle; refusing extractable JWK export.",
        );
      }
      const verifiedNative = await effectiveNativeProvider.getNonExtractableP256Key(
        { origin, userId: accountId },
        keyId,
        nativeHandleRef,
      );
      if (
        !verifiedNative ||
        verifiedNative.keyHandleRef !== nativeHandleRef ||
        verifiedNative.publicKeyRawP256.byteLength !== 65 ||
        verifiedNative.publicKeyRawP256[0] !== 0x04 ||
        encodeBase64Url(verifiedNative.publicKeyRawP256) !== record.metadata.publicKeyP256
      ) {
        throw createMobileCryptoUnavailableError(
          "Native Keychain/Secure Enclave control key handle could not be verified before persisting.",
        );
      }
      privateKeyRef = nativeHandleRef;
    } else if (nativeHandleRef !== null) {
      if (!effectiveNativeProvider) {
        throw new SessionClientError(
          "invalid_crypto_key",
          "Cannot persist native hardware key handle without a configured NativeKeyHandleProvider.",
        );
      }
      privateKeyRef = nativeHandleRef;
    } else if (this.keyCodec) {
      privateKeyRef = await this.keyCodec.serializePrivateKey(record.privateKey, record.metadata);
    } else if (record.privateKey.extractable) {
      const subtle = resolveSubtle(this.customSubtle);
      if (subtle) {
        privateKeyJwk = await subtle.exportKey("jwk", record.privateKey);
        runtimePrivateKey = await subtle.importKey(
          "jwk",
          privateKeyJwk,
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["sign"],
        );
      }
    }

    return {
      ...(privateKeyJwk ? { privateKeyJwk } : {}),
      ...(privateKeyRef !== undefined ? { privateKeyRef } : {}),
      runtimePrivateKey,
    };
  }

  private async commitPreparedControlKeySerialized(
    origin: string,
    accountId: string,
    keyId: string,
    record: StoredControlKeyRecord,
    prepared: {
      readonly privateKeyJwk?: JsonWebKey;
      readonly privateKeyRef?: string;
      readonly runtimePrivateKey: CryptoKey;
    },
    startGen: { readonly global: number; readonly account: number; readonly scope: number },
  ): Promise<void> {
    if (!this.isClearGenerationCurrent(origin, accountId, startGen)) {
      await this.disposeHybridCandidateInner(
        origin,
        accountId,
        keyId,
        prepared.privateKeyRef ?? getNativeKeyHandleRef(record.privateKey),
        { removeControlKeySlot: false },
      ).catch(() => {});
      throw new SessionClientError(
        "invalid_crypto_key",
        "Control key write aborted by concurrent clear.",
      );
    }

    // Re-read the manifest fresh inside the serialized critical section after async verification.
    const existingManifest = this.readManifest(accountId) ?? createEmptyManifest();
    const originEntry = this.getOrCreateOriginEntry(existingManifest, origin);

    const payload: PersistedControlKeyPayload = {
      version: 1,
      origin,
      accountId,
      keyId,
      metadata: Object.freeze({ ...record.metadata, keyId }),
      ...(prepared.privateKeyJwk ? { privateKeyJwk: prepared.privateKeyJwk } : {}),
      ...(prepared.privateKeyRef !== undefined ? { privateKeyRef: prepared.privateKeyRef } : {}),
    };

    // Delete superseded control key material for the same (origin, accountId) so old keys never linger.
    const supersededKeyIds = originEntry.keyIds.filter((existingId) => existingId !== keyId);
    this.credentials.setItem(controlKeyStorageKey(origin, accountId, keyId), JSON.stringify(payload));
    if (!originEntry.nativeKeyRefs) {
      originEntry.nativeKeyRefs = Object.create(null) as Record<string, string>;
    }
    if (prepared.privateKeyRef !== undefined) {
      originEntry.nativeKeyRefs[keyId] = prepared.privateKeyRef;
    } else {
      delete originEntry.nativeKeyRefs[keyId];
    }

    const retainedSupersededKeyIds: string[] = [];
    const succeededSupersededKeyIds = new Set<string>();
    let rotationCleanupError: unknown = null;
    for (const oldKeyId of supersededKeyIds) {
      const sKey = controlKeyStorageKey(origin, accountId, oldKeyId);
      this.cryptoKeyCache.delete(memoryKeyCacheId(origin, accountId, oldKeyId));
      try {
        await this.deleteNativeHandleForStorageKey(
          { origin, userId: accountId },
          oldKeyId,
          sKey,
          originEntry.nativeKeyRefs?.[oldKeyId] ?? null,
        );
        this.credentials.removeItem(sKey);
        this.removeHybridMlDsaKey({ origin, userId: accountId }, oldKeyId, { skipManifestUpdate: true });
        succeededSupersededKeyIds.add(oldKeyId);
      } catch (err) {
        retainedSupersededKeyIds.push(oldKeyId);
        if (rotationCleanupError === null) {
          rotationCleanupError = err;
        }
      }
    }

    if (succeededSupersededKeyIds.size > 0) {
      await this.credentials.flushPendingDeletes();
    }

    if (!this.isClearGenerationCurrent(origin, accountId, startGen)) {
      await this.disposeHybridCandidateInner(
        origin,
        accountId,
        keyId,
        prepared.privateKeyRef ?? getNativeKeyHandleRef(record.privateKey),
        { removeControlKeySlot: true },
      ).catch(() => {});
      throw new SessionClientError(
        "invalid_crypto_key",
        "Control key write aborted by concurrent clear.",
      );
    }

    // Re-read the manifest fresh after all awaits so concurrently journaled hybridKeyIds,
    // nativeKeyRefs, pinnedDeviceIds, or seqKeys are never clobbered by a stale snapshot.
    const freshManifest = this.readManifest(accountId) ?? createEmptyManifest();
    const freshEntry = this.getOrCreateOriginEntry(freshManifest, origin);
    if (!freshEntry.nativeKeyRefs) {
      freshEntry.nativeKeyRefs = Object.create(null) as Record<string, string>;
    }
    if (prepared.privateKeyRef !== undefined) {
      freshEntry.nativeKeyRefs[keyId] = prepared.privateKeyRef;
    } else {
      delete freshEntry.nativeKeyRefs[keyId];
    }
    for (const wipedOldKeyId of succeededSupersededKeyIds) {
      delete freshEntry.nativeKeyRefs[wipedOldKeyId];
    }
    freshEntry.activeKeyId = keyId;
    freshEntry.keyIds = [
      ...new Set([
        keyId,
        ...retainedSupersededKeyIds,
        ...freshEntry.keyIds.filter((id) => !succeededSupersededKeyIds.has(id)),
      ]),
    ];
    if (freshEntry.hybridKeyIds && succeededSupersededKeyIds.size > 0) {
      freshEntry.hybridKeyIds = freshEntry.hybridKeyIds.filter(
        (id) => !succeededSupersededKeyIds.has(id),
      );
    }
    this.writeManifest(accountId, freshManifest);

    this.cryptoKeyCache.set(
      memoryKeyCacheId(origin, accountId, keyId),
      Object.freeze({
        metadata: payload.metadata,
        privateKey: prepared.runtimePrivateKey,
        ...(record.publicKey ? { publicKey: record.publicKey } : {}),
      }),
    );

    if (rotationCleanupError !== null) {
      throw rotationCleanupError;
    }
  }

  async putControlKey(scope: ControlKeyScope, record: StoredControlKeyRecord): Promise<void> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const keyId = normalizeKeyId(record.metadata.keyId);
    const startGen = this.captureClearGeneration(origin, accountId);

    // Fail closed before exporting/importing key material if keystore is unavailable.
    this.readManifest(accountId);
    const prepared = await this.prepareControlKeyForPersistence(origin, accountId, keyId, record);

    await this.enqueueScopeMutation(origin, accountId, () =>
      this.commitPreparedControlKeySerialized(origin, accountId, keyId, record, prepared, startGen),
    );
  }

  private readPendingNativeDeletes(): PendingNativeKeyDeleteRecord[] {
    const raw = this.credentials.getItem(CTRL_PENDING_NATIVE_DELETES_KEY);
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!Array.isArray(parsed)) return [];
      const out: PendingNativeKeyDeleteRecord[] = [];
      for (const item of parsed) {
        if (!item || typeof item !== "object") continue;
        const rec = item as Partial<PendingNativeKeyDeleteRecord>;
        if (
          typeof rec.origin === "string" &&
          rec.origin.trim().length > 0 &&
          typeof rec.accountId === "string" &&
          rec.accountId.trim().length > 0 &&
          typeof rec.keyId === "string" &&
          rec.keyId.trim().length > 0 &&
          typeof rec.keyHandleRef === "string" &&
          rec.keyHandleRef.trim().length > 0
        ) {
          out.push({
            origin: rec.origin.trim(),
            accountId: rec.accountId.trim(),
            keyId: rec.keyId.trim(),
            keyHandleRef: rec.keyHandleRef.trim(),
          });
        }
      }
      return out;
    } catch {
      return [];
    }
  }

  private writePendingNativeDeletes(records: readonly PendingNativeKeyDeleteRecord[]): void {
    if (records.length === 0) {
      if (this.credentials.getItem(CTRL_PENDING_NATIVE_DELETES_KEY) !== null) {
        this.credentials.removeItem(CTRL_PENDING_NATIVE_DELETES_KEY);
      }
      return;
    }
    this.credentials.setItem(CTRL_PENDING_NATIVE_DELETES_KEY, JSON.stringify(records));
  }

  private enqueuePendingNativeDelete(record: PendingNativeKeyDeleteRecord): void {
    const current = this.readPendingNativeDeletes();
    const exists = current.some(
      (item) =>
        item.origin === record.origin &&
        item.accountId === record.accountId &&
        item.keyId === record.keyId &&
        item.keyHandleRef === record.keyHandleRef,
    );
    if (!exists) {
      this.writePendingNativeDeletes([...current, record]);
    }
  }

  private removePendingNativeDelete(record: PendingNativeKeyDeleteRecord): void {
    const current = this.readPendingNativeDeletes();
    const next = current.filter(
      (item) =>
        !(
          item.origin === record.origin &&
          item.accountId === record.accountId &&
          item.keyId === record.keyId &&
          item.keyHandleRef === record.keyHandleRef
        ),
    );
    if (next.length !== current.length) {
      this.writePendingNativeDeletes(next);
    }
  }

  /** Inspect retained native-key cleanup records awaiting retry after a native deletion failure. */
  listPendingNativeDeletes(): readonly PendingNativeKeyDeleteRecord[] {
    return Object.freeze(this.readPendingNativeDeletes().map((rec) => Object.freeze({ ...rec })));
  }

  /**
   * Retry any retained native Keychain / AndroidKeyStore cleanup records (optionally scoped to
   * one account or `(origin, accountId)`). Removes each cleanup record and its stored reference
   * ONLY after `nativeKeyHandleProvider.deleteKey(...)` succeeds; propagates the first failure.
   */
  async flushPendingNativeDeletes(filter?: {
    readonly accountId?: string;
    readonly origin?: string;
    readonly exclude?: ReadonlySet<string>;
  }): Promise<void> {
    const pending = this.readPendingNativeDeletes();
    if (pending.length === 0) return;
    const filterAccount = filter?.accountId ? normalizeAccountId(filter.accountId) : null;
    const filterOrigin = filter?.origin ? normalizeOrigin(filter.origin) : null;
    const targets = pending.filter(
      (item) =>
        (filterAccount === null || item.accountId === filterAccount) &&
        (filterOrigin === null || item.origin === filterOrigin) &&
        (!filter?.exclude || !filter.exclude.has(`${item.origin}::${item.accountId}::${item.keyId}`)),
    );
    if (targets.length === 0) return;
    if (!this.nativeKeyHandleProvider) {
      throw createMobileCryptoUnavailableError(
        "Cannot complete pending native control-key deletion without a configured NativeKeyHandleProvider.",
      );
    }

    let firstError: unknown = null;
    let removedStorageAny = false;
    for (const item of targets) {
      try {
        await this.nativeKeyHandleProvider.deleteKey(
          { origin: item.origin, userId: item.accountId },
          item.keyId,
          item.keyHandleRef,
        );
        this.removePendingNativeDelete(item);
        const sKey = controlKeyStorageKey(item.origin, item.accountId, item.keyId);
        if (this.credentials.getItem(sKey) !== null) {
          this.credentials.removeItem(sKey);
          removedStorageAny = true;
        }
        if (
          this.removeHybridMlDsaKey(
            { origin: item.origin, userId: item.accountId },
            item.keyId,
            { skipManifestUpdate: true },
          )
        ) {
          removedStorageAny = true;
        }
        if (removedStorageAny) {
          await this.credentials.flushPendingDeletes();
        }
        const manifest = this.readManifest(item.accountId);
        const entry = manifest && hasOwn(manifest.origins, item.origin) ? manifest.origins[item.origin] : null;
        if (manifest && entry && entry.activeKeyId !== item.keyId) {
          entry.keyIds = entry.keyIds.filter((id) => id !== item.keyId);
          if (entry.hybridKeyIds) {
            entry.hybridKeyIds = entry.hybridKeyIds.filter((id) => id !== item.keyId);
          }
          if (entry.nativeKeyRefs) {
            delete entry.nativeKeyRefs[item.keyId];
          }
          if (isOriginEntryEmpty(entry)) {
            delete manifest.origins[item.origin];
          }
          this.writeManifest(item.accountId, manifest);
          removedStorageAny = true;
        }
      } catch (err) {
        if (firstError === null) firstError = err;
      }
    }

    if (removedStorageAny || this.readPendingNativeDeletes().length === 0) {
      await this.credentials.flushPendingDeletes();
    }
    if (firstError !== null) {
      throw firstError;
    }
  }

  /**
   * Resolve and delete the OS Keychain / AndroidKeyStore handle referenced by `storageKey`.
   *
   * Security invariant:
   * - Never swallows native deletion failures or discards the stored reference before deletion
   *   succeeds. Persists a durable `CTRL_PENDING_NATIVE_DELETES_KEY` cleanup record before calling
   *   `nativeKeyHandleProvider.deleteKey(...)` and removes it ONLY on success.
   * - Malformed JSON payloads fall back to `fallbackNativeRef` from the manifest; if neither
   *   yields a handle under `requireNativeKeyHandle`, fails closed with `storage_unavailable`
   *   instead of silently discarding the corrupted record.
   */
  private async deleteNativeHandleForStorageKey(
    scope: ControlKeyScope,
    keyId: string,
    storageKey: string,
    fallbackNativeRef: string | null = null,
  ): Promise<void> {
    if (!this.nativeKeyHandleProvider) {
      if (this.requireNativeKeyHandle) {
        const raw = this.credentials.getItem(storageKey);
        if (raw || fallbackNativeRef) {
          throw createMobileCryptoUnavailableError(
            "NativeKeyHandleProvider is required to delete persisted native control keys.",
          );
        }
      }
      return;
    }
    const raw = this.credentials.getItem(storageKey);
    let privateKeyRef: string | null = null;
    let parseFailed = false;
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as PersistedControlKeyPayload;
        if (typeof parsed?.privateKeyRef === "string" && parsed.privateKeyRef.length > 0) {
          privateKeyRef = parsed.privateKeyRef;
        }
      } catch {
        parseFailed = true;
      }
    }
    if (!privateKeyRef && typeof fallbackNativeRef === "string" && fallbackNativeRef.length > 0) {
      privateKeyRef = fallbackNativeRef;
    }
    if (!privateKeyRef) {
      if (parseFailed && this.requireNativeKeyHandle) {
        throw new SessionClientError(
          "storage_unavailable",
          `Stored control key record for ${keyId} is corrupted and has no recoverable native key handle reference.`,
        );
      }
      return;
    }

    const cleanupRecord: PendingNativeKeyDeleteRecord = {
      origin: scope.origin,
      accountId: scope.userId,
      keyId,
      keyHandleRef: privateKeyRef,
    };
    this.enqueuePendingNativeDelete(cleanupRecord);
    await this.nativeKeyHandleProvider.deleteKey(scope, keyId, privateKeyRef);
    this.removePendingNativeDelete(cleanupRecord);
  }

  async deleteControlKey(scope: ControlKeyScope): Promise<void> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const manifest = this.readManifest(accountId);
    let firstError: unknown = null;
    let removedAny = false;

    const attemptedKeys = new Set<string>();
    if (manifest && hasOwn(manifest.origins, origin) && manifest.origins[origin]) {
      const entry = manifest.origins[origin]!;
      const toDelete = new Set<string>(entry.keyIds);
      if (entry.activeKeyId) toDelete.add(entry.activeKeyId);
      if (entry.nativeKeyRefs) {
        for (const refKeyId of Object.keys(entry.nativeKeyRefs)) {
          toDelete.add(refKeyId);
        }
      }

      const retainedKeyIds: string[] = [];
      for (const keyId of toDelete) {
        attemptedKeys.add(`${origin}::${accountId}::${keyId}`);
        const sKey = controlKeyStorageKey(origin, accountId, keyId);
        this.cryptoKeyCache.delete(memoryKeyCacheId(origin, accountId, keyId));
        try {
          await this.deleteNativeHandleForStorageKey(
            { origin, userId: accountId },
            keyId,
            sKey,
            entry.nativeKeyRefs?.[keyId] ?? null,
          );
          this.credentials.removeItem(sKey);
          if (entry.nativeKeyRefs) {
            delete entry.nativeKeyRefs[keyId];
          }
          removedAny = true;
        } catch (err) {
          retainedKeyIds.push(keyId);
          if (firstError === null) firstError = err;
        }
      }

      entry.activeKeyId = null;
      entry.keyIds = retainedKeyIds;
      this.writeManifest(accountId, manifest);
    }

    try {
      await this.flushPendingNativeDeletes({ accountId, origin, exclude: attemptedKeys });
    } catch (err) {
      if (firstError === null) firstError = err;
    }

    if (removedAny) {
      await this.credentials.flushPendingDeletes();
    }
    if (firstError !== null) {
      throw firstError;
    }
  }

  async getPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<PinnedHostIdentity | null> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const deviceLower = normalizeDeviceId(deviceId);
    const raw = this.credentials.getItem(pinnedHostStorageKey(origin, accountId, deviceLower));
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as PinnedHostIdentity;
      if (!parsed || typeof parsed.deviceId !== "string" || typeof parsed.identityPubEd25519 !== "string") {
        return null;
      }
      return Object.freeze({ ...parsed });
    } catch {
      return null;
    }
  }

  async putPinnedHost(scope: ControlKeyScope, identity: PinnedHostIdentity): Promise<void> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const deviceLower = normalizeDeviceId(identity.deviceId);
    const manifest = this.readManifest(accountId) ?? createEmptyManifest();
    const entry = this.getOrCreateOriginEntry(manifest, origin);

    this.credentials.setItem(pinnedHostStorageKey(origin, accountId, deviceLower), JSON.stringify(identity));
    if (!entry.pinnedDeviceIds.includes(deviceLower)) {
      entry.pinnedDeviceIds.push(deviceLower);
    }
    this.writeManifest(accountId, manifest);
  }

  async listPinnedHosts(scope: ControlKeyScope): Promise<readonly PinnedHostIdentity[]> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const manifest = this.readManifest(accountId);
    const entry = manifest && hasOwn(manifest.origins, origin) ? manifest.origins[origin] : null;
    if (!entry || entry.pinnedDeviceIds.length === 0) {
      return Object.freeze([]);
    }
    const out: PinnedHostIdentity[] = [];
    for (const deviceLower of entry.pinnedDeviceIds) {
      const pinned = await this.getPinnedHost({ origin, userId: accountId }, deviceLower);
      if (pinned) out.push(pinned);
    }
    return Object.freeze(out);
  }

  async deletePinnedHost(scope: ControlKeyScope, deviceId: string): Promise<void> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const deviceLower = normalizeDeviceId(deviceId);
    const manifest = this.readManifest(accountId);
    const storageKey = pinnedHostStorageKey(origin, accountId, deviceLower);
    const existed = this.credentials.getItem(storageKey) !== null;
    if (existed) {
      this.credentials.removeItem(storageKey);
    }
    if (manifest && hasOwn(manifest.origins, origin) && manifest.origins[origin]) {
      const entry = manifest.origins[origin]!;
      entry.pinnedDeviceIds = entry.pinnedDeviceIds.filter((id) => id !== deviceLower);
      this.writeManifest(accountId, manifest);
    }
    if (existed) {
      await this.credentials.flushPendingDeletes();
    }
  }

  async createIfAbsent(
    scope: ControlKeyScope,
    candidate: StoredControlKeyRecord,
    options?: CreateControlKeyIfAbsentOptions,
  ): Promise<CreateControlKeyIfAbsentResult> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const keyId = normalizeKeyId(candidate.metadata.keyId);
    const startGen = this.captureClearGeneration(origin, accountId);

    // Run slow native handle verification BEFORE entering the serialized critical section
    // so concurrent clears or competing candidates never deadlock and are strictly linearizable.
    this.readManifest(accountId);
    const prepared = await this.prepareControlKeyForPersistence(origin, accountId, keyId, candidate);

    return this.enqueueScopeMutation(origin, accountId, async () => {
      if (!this.isClearGenerationCurrent(origin, accountId, startGen)) {
        await this.disposeHybridCandidateInner(
          origin,
          accountId,
          keyId,
          prepared.privateKeyRef ?? getNativeKeyHandleRef(candidate.privateKey),
          { removeControlKeySlot: false },
        ).catch(() => {});
        throw new SessionClientError(
          "invalid_crypto_key",
          "Control key creation aborted by concurrent clear.",
        );
      }

      const existing = await this.getControlKey({ origin, userId: accountId });
      if (!this.isClearGenerationCurrent(origin, accountId, startGen)) {
        await this.disposeHybridCandidateInner(
          origin,
          accountId,
          keyId,
          prepared.privateKeyRef ?? getNativeKeyHandleRef(candidate.privateKey),
          { removeControlKeySlot: false },
        ).catch(() => {});
        throw new SessionClientError(
          "invalid_crypto_key",
          "Control key creation aborted by concurrent clear.",
        );
      }

      if (existing !== null && !options?.shouldReplace?.(existing)) {
        if (keyId !== existing.metadata.keyId) {
          await this.disposeHybridCandidateInner(
            origin,
            accountId,
            keyId,
            prepared.privateKeyRef ?? getNativeKeyHandleRef(candidate.privateKey),
            { removeControlKeySlot: false },
          ).catch(() => {});
        }
        return { record: existing, created: false };
      }

      await this.commitPreparedControlKeySerialized(
        origin,
        accountId,
        keyId,
        candidate,
        prepared,
        startGen,
      );
      return { record: candidate, created: true };
    });
  }

  async getAccountPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<PinnedHostIdentity | null> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const deviceLower = normalizeDeviceId(deviceId);
    const raw = this.credentials.getItem(accountPinnedHostStorageKey(origin, accountId, deviceLower));
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as PinnedHostIdentity;
      if (!parsed || typeof parsed.deviceId !== "string" || typeof parsed.identityPubEd25519 !== "string") {
        return null;
      }
      return Object.freeze({ ...parsed, trustSource: "account" });
    } catch {
      return null;
    }
  }

  commitAccountPinnedHost(
    scope: ControlKeyScope,
    candidate: PinnedHostIdentity,
  ): Promise<CommitAccountPinnedHostResult> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const deviceLower = normalizeDeviceId(candidate.deviceId);
    const queueKey = `${origin}::${accountId}::${deviceLower}`;
    const prev = this.accountPinQueues.get(queueKey) ?? Promise.resolve();
    const run = prev
      .catch(() => {})
      .then(async (): Promise<CommitAccountPinnedHostResult> => {
        const [existingSasPin, existingAccountPin] = await Promise.all([
          this.getPinnedHost(scope, deviceLower),
          this.getAccountPinnedHost(scope, deviceLower),
        ]);
        const decision = evaluateAccountPinCommit({
          candidate,
          existingSasPin,
          existingAccountPin,
        });
        if (decision.action === "commit") {
          this.credentials.setItem(
            accountPinnedHostStorageKey(origin, accountId, deviceLower),
            JSON.stringify(decision.identity),
          );
          const manifest = this.readManifest(accountId) ?? createEmptyManifest();
          const entry = this.getOrCreateOriginEntry(manifest, origin);
          if (!entry.pinnedDeviceIds.includes(deviceLower)) {
            entry.pinnedDeviceIds.push(deviceLower);
            this.writeManifest(accountId, manifest);
          }
          return Object.freeze({ kind: "pinned", identity: decision.identity, changed: true });
        }
        if (decision.action === "noop") {
          return Object.freeze({ kind: "pinned", identity: decision.identity, changed: false });
        }
        if (decision.action === "identity_changed") {
          return Object.freeze({
            kind: "identity_changed",
            existingPin: decision.existingPin,
            reason: decision.reason,
          });
        }
        return Object.freeze({ kind: "refused", reason: decision.reason });
      });
    this.accountPinQueues.set(queueKey, run);
    void run.finally(() => {
      if (this.accountPinQueues.get(queueKey) === run) {
        this.accountPinQueues.delete(queueKey);
      }
    });
    return run;
  }

  async putAccountPinnedHost(scope: ControlKeyScope, identity: PinnedHostIdentity): Promise<void> {
    const res = await this.commitAccountPinnedHost(scope, identity);
    if (res.kind === "refused") {
      throw new SessionClientError(
        "protocol_downgrade_refused",
        `Refused stale account pin generation ${identity.deviceGeneration} (${res.reason}).`,
        403,
      );
    }
    if (res.kind === "identity_changed") {
      throw new SessionClientError(
        "pq_attestation_failed",
        `Refused conflicting account pin identity (${res.reason}).`,
        403,
      );
    }
  }

  async deleteAccountPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<void> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const deviceLower = normalizeDeviceId(deviceId);
    const storageKey = accountPinnedHostStorageKey(origin, accountId, deviceLower);
    if (this.credentials.getItem(storageKey) !== null) {
      this.credentials.removeItem(storageKey);
      await this.credentials.flushPendingDeletes();
    }
  }

  private async wipeOriginSerialized(
    origin: string,
    accountId: string,
    options: {
      readonly preservePins: boolean;
      readonly flushPendingInOrigin?: boolean;
      readonly attemptedKeysOut?: Set<string>;
    },
  ): Promise<void> {
    const prefix = `${origin}::${accountId}::`;
    for (const cacheKey of [...this.cryptoKeyCache.keys()]) {
      if (cacheKey.startsWith(prefix)) {
        this.cryptoKeyCache.delete(cacheKey);
      }
    }

    const manifest = this.readManifest(accountId);
    let deletedAny = false;
    let firstError: unknown = null;
    const attemptedKeys = options.attemptedKeysOut ?? new Set<string>();

    if (manifest && hasOwn(manifest.origins, origin) && manifest.origins[origin]) {
      const entry = manifest.origins[origin]!;
      const keyIds = new Set<string>(entry.keyIds);
      if (entry.activeKeyId) keyIds.add(entry.activeKeyId);
      if (entry.nativeKeyRefs) {
        for (const refKeyId of Object.keys(entry.nativeKeyRefs)) keyIds.add(refKeyId);
      }
      if (entry.hybridKeyIds) {
        for (const hKeyId of entry.hybridKeyIds) keyIds.add(hKeyId);
      }
      const hybridKeyIdsToWipe = new Set<string>(keyIds);

      const retainedKeyIds: string[] = [];
      const succeededKeyIds = new Set<string>();
      const failedNativeKeyIds = new Set<string>();
      for (const keyId of keyIds) {
        attemptedKeys.add(`${origin}::${accountId}::${keyId}`);
        const sKey = controlKeyStorageKey(origin, accountId, keyId);
        const fallbackRef =
          entry.nativeKeyRefs?.[keyId] ??
          this.nativeKeyHandleProvider?.deriveKeyHandleRef?.(
            { origin, userId: accountId },
            keyId,
          ) ??
          null;
        try {
          await this.deleteNativeHandleForStorageKey(
            { origin, userId: accountId },
            keyId,
            sKey,
            fallbackRef,
          );
          if (this.credentials.getItem(sKey) !== null) {
            this.credentials.removeItem(sKey);
            deletedAny = true;
          }
          succeededKeyIds.add(keyId);
        } catch (err) {
          retainedKeyIds.push(keyId);
          failedNativeKeyIds.add(keyId);
          if (firstError === null) firstError = err;
        }
      }

      for (const hKeyId of hybridKeyIdsToWipe) {
        if (
          this.removeHybridMlDsaKey({ origin, userId: accountId }, hKeyId, {
            skipManifestUpdate: true,
          })
        ) {
          deletedAny = true;
        }
      }

      const wipedPinnedDevices = new Set<string>();
      if (!options.preservePins) {
        for (const deviceLower of entry.pinnedDeviceIds) {
          this.credentials.removeItem(pinnedHostStorageKey(origin, accountId, deviceLower));
          this.credentials.removeItem(accountPinnedHostStorageKey(origin, accountId, deviceLower));
          wipedPinnedDevices.add(deviceLower);
          deletedAny = true;
        }
      }

      const wipedSeqKeys = new Set<string>();
      for (const seqComposite of entry.seqKeys) {
        const sepIdx = seqComposite.indexOf("::");
        if (sepIdx > 0) {
          const deviceLower = seqComposite.slice(0, sepIdx);
          const keyId = seqComposite.slice(sepIdx + 2);
          this.credentials.removeItem(seqStorageKey(origin, accountId, deviceLower, keyId));
          wipedSeqKeys.add(seqComposite);
          deletedAny = true;
        }
      }

      // Flush chunk & payload deletes BEFORE clearing hybridKeyIds from the manifest so a
      // crash or delete failure never orphans private ML-DSA-65 chunks undiscoverably.
      let chunksFlushedOk = true;
      if (deletedAny) {
        try {
          await this.credentials.flushPendingDeletes();
        } catch (err) {
          chunksFlushedOk = false;
          if (firstError === null) firstError = err;
        }
      }

      // Re-read the manifest fresh after all awaits and remove ONLY the specific IDs that
      // actually succeeded, preserving any concurrently added hybridKeyIds/nativeKeyRefs/pins/seqs.
      const wipedHybridKeyIds = new Set<string>(
        chunksFlushedOk ? [...hybridKeyIdsToWipe].filter((id) => !failedNativeKeyIds.has(id)) : [],
      );
      const freshManifest = this.readManifest(accountId);
      const freshEntry =
        freshManifest && hasOwn(freshManifest.origins, origin) ? freshManifest.origins[origin] : null;
      if (freshManifest && freshEntry) {
        if (freshEntry.activeKeyId && keyIds.has(freshEntry.activeKeyId)) {
          freshEntry.activeKeyId = null;
        }
        freshEntry.keyIds = [
          ...new Set([
            ...retainedKeyIds,
            ...freshEntry.keyIds.filter((id) => !succeededKeyIds.has(id)),
          ]),
        ];
        if (freshEntry.nativeKeyRefs) {
          for (const wipedKeyId of succeededKeyIds) {
            delete freshEntry.nativeKeyRefs[wipedKeyId];
          }
        }
        if (freshEntry.hybridKeyIds && wipedHybridKeyIds.size > 0) {
          freshEntry.hybridKeyIds = freshEntry.hybridKeyIds.filter((id) => !wipedHybridKeyIds.has(id));
        }
        if (!options.preservePins && wipedPinnedDevices.size > 0) {
          freshEntry.pinnedDeviceIds = freshEntry.pinnedDeviceIds.filter(
            (id) => !wipedPinnedDevices.has(id),
          );
        }
        if (wipedSeqKeys.size > 0) {
          freshEntry.seqKeys = freshEntry.seqKeys.filter((seq) => !wipedSeqKeys.has(seq));
        }
        if (isOriginEntryEmpty(freshEntry)) {
          delete freshManifest.origins[origin];
        }
        this.writeManifest(accountId, freshManifest);
      }
    }

    if (options.flushPendingInOrigin !== false) {
      try {
        await this.flushPendingNativeDeletes({ accountId, origin, exclude: attemptedKeys });
      } catch (err) {
        if (firstError === null) firstError = err;
      }
    }

    if (deletedAny) {
      try {
        await this.credentials.flushPendingDeletes();
      } catch (err) {
        if (firstError === null) firstError = err;
      }
    }
    if (firstError !== null) {
      throw firstError;
    }
  }

  async clearControlKeyState(scope: ControlKeyScope): Promise<void> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    // Synchronously invalidate any in-flight putControlKey / createIfAbsent before queueing.
    this.bumpScopeClearGeneration(origin, accountId);
    const prefix = `${origin}::${accountId}::`;
    for (const cacheKey of [...this.cryptoKeyCache.keys()]) {
      if (cacheKey.startsWith(prefix)) {
        this.cryptoKeyCache.delete(cacheKey);
      }
    }
    await this.enqueueScopeMutation(origin, accountId, () =>
      this.wipeOriginSerialized(origin, accountId, { preservePins: true }),
    );
  }

  nextClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const deviceLower = normalizeDeviceId(deviceId);
    const normalizedKeyId = normalizeKeyId(keyId);
    const qKey = seqQueueKey(origin, accountId, deviceLower, normalizedKeyId);

    const prior = this.seqQueues.get(qKey) ?? Promise.resolve();
    const run = prior
      .catch(() => {})
      .then(async () => {
        const sKey = seqStorageKey(origin, accountId, deviceLower, normalizedKeyId);
        const raw = this.credentials.getItem(sKey);
        const current = raw !== null ? Number.parseInt(raw, 10) : 0;
        const next = (Number.isSafeInteger(current) && current >= 0 ? current : 0) + 1;
        this.credentials.setItem(sKey, String(next));

        const manifest = this.readManifest(accountId) ?? createEmptyManifest();
        const entry = this.getOrCreateOriginEntry(manifest, origin);
        const seqComposite = `${deviceLower}::${normalizedKeyId}`;
        if (!entry.seqKeys.includes(seqComposite)) {
          entry.seqKeys.push(seqComposite);
          this.writeManifest(accountId, manifest);
        }
        return next;
      });

    this.seqQueues.set(qKey, run);
    void run.finally(() => {
      if (this.seqQueues.get(qKey) === run) {
        this.seqQueues.delete(qKey);
      }
    });
    return run;
  }

  async getLastClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const deviceLower = normalizeDeviceId(deviceId);
    const normalizedKeyId = normalizeKeyId(keyId);
    const raw = this.credentials.getItem(seqStorageKey(origin, accountId, deviceLower, normalizedKeyId));
    if (raw === null) return 0;
    const parsed = Number.parseInt(raw, 10);
    return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : 0;
  }

  private hybridMlDsaMetaKey(origin: string, accountId: string, keyId: string): string {
    return `${CTRL_MLDSA_META_PREFIX}${origin}|${accountId}|${keyId}`;
  }

  private hybridMlDsaPubChunkKey(origin: string, accountId: string, keyId: string, idx: number): string {
    return `${CTRL_MLDSA_PUB_CHUNK_PREFIX}${origin}|${accountId}|${keyId}|${idx}`;
  }

  private hybridMlDsaChunkKey(origin: string, accountId: string, keyId: string, idx: number): string {
    return `${CTRL_MLDSA_CHUNK_PREFIX}${origin}|${accountId}|${keyId}|${idx}`;
  }

  private readStoredHybridMlDsaPayload(
    origin: string,
    accountId: string,
    normalizedKeyId: string,
  ): StoredHybridMlDsaMetaPayload | null {
    const raw = this.credentials.getItem(this.hybridMlDsaMetaKey(origin, accountId, normalizedKeyId));
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as Partial<StoredHybridMlDsaMetaPayload>;
      if (
        parsed.version !== 1 ||
        typeof parsed.loginId !== "string" ||
        parsed.loginId.length === 0 ||
        parsed.keyId !== normalizedKeyId ||
        typeof parsed.pubChunkCount !== "number" ||
        !Number.isInteger(parsed.pubChunkCount) ||
        parsed.pubChunkCount < 1 ||
        parsed.pubChunkCount > 8 ||
        typeof parsed.chunkCount !== "number" ||
        !Number.isInteger(parsed.chunkCount) ||
        parsed.chunkCount < 1 ||
        parsed.chunkCount > 16
      ) {
        return null;
      }
      return parsed as StoredHybridMlDsaMetaPayload;
    } catch {
      return null;
    }
  }

  /**
   * Run the full mobile `OwnerControlKey` issuance lifecycle inside a single per-scope
   * serialization queue entry with pre-issuance clear-generation tracking, pre-creation
   * manifest journaling of `(keyId, expectedNativeRef)`, direct commit (no nested queue
   * deadlock), and fail-closed disposal on concurrent clear or error.
   */
  async enrollControlKeySerialized(
    scope: ControlKeyScope,
    options: {
      readonly keyId?: string;
      readonly label?: string;
      readonly now?: () => number;
      readonly cryptoProvider?: SessionCryptoProvider;
      readonly subtle?: SubtleCrypto | null;
      readonly keyCodec?: MobileControlKeyCodec;
      readonly nativeKeyHandleProvider?: NativeKeyHandleProvider;
      readonly requireNativeKeyHandle?: boolean;
    } = {},
  ): Promise<GeneratedOwnerControlKey> {
    const requireNative = options.requireNativeKeyHandle ?? this.requireNativeKeyHandle;
    const nativeProvider = options.nativeKeyHandleProvider ?? this.nativeKeyHandleProvider;
    if (requireNative && !nativeProvider) {
      throw createMobileCryptoUnavailableError(
        "Production mobile enrollment requires a native Keychain/Secure Enclave NativeKeyHandleProvider; refusing extractable JWK fallback.",
      );
    }

    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const normalizedScope: ControlKeyScope = { origin, userId: accountId };
    const startGen = this.captureClearGeneration(origin, accountId);

    const provider =
      options.cryptoProvider ??
      (nativeProvider
        ? createMobileSessionCryptoProvider({ nativeKeyHandleProvider: nativeProvider })
        : this.cryptoProvider);
    const subtle = resolveSubtle(options.subtle);

    const assertGenCurrent = () => {
      if (!this.isClearGenerationCurrent(origin, accountId, startGen)) {
        throw new SessionClientError(
          "invalid_crypto_key",
          "Control key enrollment aborted by concurrent clear.",
        );
      }
    };

    if (nativeProvider) {
      return this.enqueueScopeMutation(origin, accountId, async () => {
        assertGenCurrent();
        const resolvedKeyId =
          options.keyId && options.keyId.trim().length > 0
            ? normalizeKeyId(options.keyId)
            : provider.randomUuid();
        const expectedNativeRef =
          nativeProvider.deriveKeyHandleRef?.(normalizedScope, resolvedKeyId) ?? null;
        let createdNativeRef: string | null = expectedNativeRef;
        // Journal (keyId, expectedNativeRef) inside the serialized scope queue BEFORE
        // generating native Keychain material so no concurrent clear can erase the journal
        // while native creation is pending, and a crash at the native/JS boundary stays recoverable.
        this.journalHybridCandidate(normalizedScope, resolvedKeyId, expectedNativeRef);
        try {
          const nativeKey = await nativeProvider.generateNonExtractableP256Key(
            normalizedScope,
            resolvedKeyId,
          );
          createdNativeRef = nativeKey.keyHandleRef;
          this.journalHybridCandidate(normalizedScope, resolvedKeyId, createdNativeRef);
          assertGenCurrent();
          if (
            nativeKey.publicKeyRawP256.byteLength !== 65 ||
            nativeKey.publicKeyRawP256[0] !== 0x04
          ) {
            throw new SessionClientError(
              "invalid_crypto_key",
              `NativeKeyHandleProvider (${nativeProvider.providerName}) must return a 65-byte uncompressed SEC1 P-256 public key.`,
            );
          }
          const publicKeyP256 = encodeBase64Url(nativeKey.publicKeyRawP256);
          const { fingerprintSha256, sasFingerprint } = await computeKeyFingerprints(
            nativeKey.publicKeyRawP256,
            provider,
          );
          assertGenCurrent();
          const createdAt = new Date((options.now ?? Date.now)()).toISOString();
          const metadata: OwnerControlKeyMetadata = Object.freeze({
            keyId: resolvedKeyId,
            algorithm: "ecdsa-p256",
            publicKeyP256,
            fingerprintSha256,
            sasFingerprint,
            ...(options.label !== undefined ? { label: options.label } : {}),
            clientKind: "mobile",
            createdAt,
          });
          const privateHandle = createNativeKeyHandleCryptoKey(nativeKey.keyHandleRef);
          const publicKeyHandle =
            subtle && typeof subtle.importKey === "function"
              ? await subtle.importKey(
                  "raw",
                  toArrayBufferBytes(nativeKey.publicKeyRawP256),
                  { name: "ECDSA", namedCurve: "P-256" },
                  true,
                  ["verify"],
                )
              : (Object.freeze({
                  type: "public",
                  extractable: true,
                  algorithm: Object.freeze({ name: "ECDSA", namedCurve: "P-256" }),
                  usages: Object.freeze(["verify"]),
                }) as unknown as CryptoKey);
          assertGenCurrent();

          const record: StoredControlKeyRecord = {
            metadata,
            privateKey: privateHandle,
            publicKey: publicKeyHandle,
          };
          this.readManifest(accountId);
          const prepared = await this.prepareControlKeyForPersistence(
            origin,
            accountId,
            resolvedKeyId,
            record,
            nativeProvider,
          );
          await this.commitPreparedControlKeySerialized(
            origin,
            accountId,
            resolvedKeyId,
            record,
            prepared,
            startGen,
          );

          const stored = await this.getControlKey(normalizedScope);
          if (
            !stored ||
            stored.metadata.keyId !== resolvedKeyId ||
            stored.metadata.fingerprintSha256 !== metadata.fingerprintSha256 ||
            stored.privateKey.extractable !== false ||
            getNativeKeyHandleRef(stored.privateKey) !== nativeKey.keyHandleRef
          ) {
            throw new SessionClientError(
              "storage_unavailable",
              "Persisted native mobile OwnerControlKey could not be read back as a non-extractable handle.",
            );
          }
          const signer = createWebCryptoOwnerControlKeySigner(metadata, stored.privateKey, provider);
          return {
            metadata,
            privateKey: stored.privateKey,
            publicKey: publicKeyHandle,
            signer,
          };
        } catch (error) {
          await this.disposeHybridCandidateInner(
            origin,
            accountId,
            resolvedKeyId,
            createdNativeRef,
            { removeControlKeySlot: true, nativeProvider },
          ).catch(() => {});
          throw error;
        }
      });
    }

    const generateFallbackRecord = async (): Promise<StoredControlKeyRecord> => {
      if (!options.keyCodec && subtle) {
        const resolvedKeyId =
          options.keyId && options.keyId.trim().length > 0
            ? normalizeKeyId(options.keyId)
            : provider.randomUuid();
        const extractablePair = await subtle.generateKey(
          { name: "ECDSA", namedCurve: "P-256" },
          true,
          ["sign", "verify"],
        );
        const rawPub = new Uint8Array(await subtle.exportKey("raw", extractablePair.publicKey));
        if (rawPub.byteLength !== 65 || rawPub[0] !== 0x04) {
          throw new SessionClientError(
            "invalid_crypto_key",
            "Exported ECDSA P-256 public key must be 65-byte uncompressed SEC1.",
          );
        }
        const publicKeyP256 = encodeBase64Url(rawPub);
        const { fingerprintSha256, sasFingerprint } = await computeKeyFingerprints(rawPub, provider);
        const createdAt = new Date((options.now ?? Date.now)()).toISOString();
        const metadata: OwnerControlKeyMetadata = Object.freeze({
          keyId: resolvedKeyId,
          algorithm: "ecdsa-p256",
          publicKeyP256,
          fingerprintSha256,
          sasFingerprint,
          ...(options.label !== undefined ? { label: options.label } : {}),
          clientKind: "mobile",
          createdAt,
        });
        return {
          metadata,
          privateKey: extractablePair.privateKey,
          publicKey: extractablePair.publicKey,
        };
      }
      const generated = await provider.generateOwnerControlKeyP256(options.keyId, {
        label: options.label,
        clientKind: "mobile",
        now: options.now,
      });
      return {
        metadata: generated.metadata,
        privateKey: generated.privateKey,
        publicKey: generated.publicKey,
      };
    };

    const verifyFallbackReadback = async (
      record: StoredControlKeyRecord,
    ): Promise<GeneratedOwnerControlKey> => {
      const stored = await this.getControlKey(normalizedScope);
      if (
        !stored ||
        stored.metadata.keyId !== record.metadata.keyId ||
        stored.metadata.fingerprintSha256 !== record.metadata.fingerprintSha256 ||
        stored.privateKey.extractable !== false
      ) {
        throw new SessionClientError(
          "storage_unavailable",
          "Persisted mobile OwnerControlKey could not be read back as a non-extractable handle from SecureStore.",
        );
      }
      const signer = createWebCryptoOwnerControlKeySigner(
        record.metadata,
        stored.privateKey,
        provider,
      );
      return {
        metadata: record.metadata,
        privateKey: stored.privateKey,
        publicKey: record.publicKey!,
        signer,
      };
    };

    // Standard path (unpatched putControlKey): run the entire non-native fallback issuance inside
    // a single scope mutation queue entry anchored to pre-issuance `startGen`.
    if (this.putControlKey === SecureStoreControlKeyStore.prototype.putControlKey) {
      return this.enqueueScopeMutation(origin, accountId, async () => {
        assertGenCurrent();
        const record = await generateFallbackRecord();
        assertGenCurrent();
        const resolvedKeyId = normalizeKeyId(record.metadata.keyId);
        try {
          this.readManifest(accountId);
          const prepared = await this.prepareControlKeyForPersistence(
            origin,
            accountId,
            resolvedKeyId,
            record,
          );
          await this.commitPreparedControlKeySerialized(
            origin,
            accountId,
            resolvedKeyId,
            record,
            prepared,
            startGen,
          );
          return await verifyFallbackReadback(record);
        } catch (error) {
          await this.disposeHybridCandidateInner(origin, accountId, resolvedKeyId, null, {
            removeControlKeySlot: true,
          }).catch(() => {});
          throw error;
        }
      });
    }

    // Compatibility path for test harnesses that override `store.putControlKey`: keep clear-gen
    // fencing around the overridden call without nesting `enqueueScopeMutation`.
    assertGenCurrent();
    const record = await generateFallbackRecord();
    assertGenCurrent();
    await this.putControlKey(normalizedScope, record);
    if (!this.isClearGenerationCurrent(origin, accountId, startGen)) {
      await this.disposeHybridCandidate(normalizedScope, record.metadata.keyId, null, {
        removeControlKeySlot: true,
      }).catch(() => {});
      throw new SessionClientError(
        "invalid_crypto_key",
        "Control key enrollment aborted by concurrent clear.",
      );
    }
    return verifyFallbackReadback(record);
  }

  /**
   * Run the full hybrid (native P-256 + ML-DSA-65) candidate generation lifecycle inside a
   * single per-scope serialization queue entry: capture pre-issuance clear generation, journal
   * `(keyId, expectedNativeRef)` before native creation, await native key creation, update
   * journal if returned ref differs, re-check clear generation, write ML-DSA-65 chunks only
   * when current, and dispose directly (without nested queue deadlock) on drift or error.
   */
  async generateHybridCandidateSerialized(
    scope: ControlKeyScope,
    input: {
      readonly loginId: string;
      readonly clientKind: "mobile" | "web" | "desktop";
      readonly label?: string;
      readonly now?: () => number;
    },
  ): Promise<StoredControlKeyRecord> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const normalizedScope: ControlKeyScope = { origin, userId: accountId };
    const nativeProvider = this.nativeKeyHandleProvider;
    if (!nativeProvider && this.requireNativeKeyHandle) {
      throw createMobileCryptoUnavailableError(
        "Production mobile hybrid key generation requires a native Keychain/Secure Enclave NativeKeyHandleProvider.",
      );
    }

    const startGen = this.captureClearGeneration(origin, accountId);

    return this.enqueueScopeMutation(origin, accountId, async () => {
      const assertGenCurrent = () => {
        if (!this.isClearGenerationCurrent(origin, accountId, startGen)) {
          throw new SessionClientError(
            "invalid_crypto_key",
            "Hybrid key generation aborted by concurrent clear.",
          );
        }
      };

      assertGenCurrent();
      const keyId = this.cryptoProvider.randomUuid();
      const createdAt = new Date((input.now ?? Date.now)()).toISOString();
      const mlDsaPair = mlDsa65GenerateKeyPair();
      const expectedNativeRef =
        nativeProvider?.deriveKeyHandleRef?.(normalizedScope, keyId) ?? null;
      let createdNativeRef: string | null = expectedNativeRef;

      try {
        // Journal candidate keyId AND deterministic native handle ref inside the serialized
        // scope queue BEFORE generating native/hybrid key material so no concurrent clear
        // can remove the journal while creation is pending, and a crash at the native/JS
        // boundary stays recoverable on cold-start cleanup.
        this.journalHybridCandidate(normalizedScope, keyId, expectedNativeRef);

        let record: StoredControlKeyRecord;
        if (nativeProvider) {
          const nativeRec = await nativeProvider.generateNonExtractableP256Key(
            normalizedScope,
            keyId,
          );
          createdNativeRef = nativeRec.keyHandleRef;
          this.journalHybridCandidate(normalizedScope, keyId, createdNativeRef);
          assertGenCurrent();
          const publicKeyRaw = toArrayBufferBytes(nativeRec.publicKeyRawP256);
          if (publicKeyRaw.byteLength !== 65 || publicKeyRaw[0] !== 0x04) {
            throw new SessionClientError(
              "invalid_crypto_key",
              "Native control key module returned invalid uncompressed SEC1 P-256 public key.",
            );
          }
          const { fingerprintSha256, sasFingerprint } = await computeKeyFingerprints(
            publicKeyRaw,
            this.cryptoProvider,
          );
          assertGenCurrent();
          const metadata: OwnerControlKeyMetadata = Object.freeze({
            keyId,
            algorithm: "ecdsa-p256",
            publicKeyP256: encodeBase64Url(publicKeyRaw),
            fingerprintSha256,
            sasFingerprint,
            label: input.label ?? "Mobile",
            clientKind: input.clientKind,
            createdAt,
          });
          record = Object.freeze({
            metadata,
            privateKey: createNativeKeyHandleCryptoKey(nativeRec.keyHandleRef),
          });
        } else if (this.requireNativeKeyHandle) {
          throw createMobileCryptoUnavailableError(
            "Production mobile hybrid key generation requires a native Keychain/Secure Enclave NativeKeyHandleProvider.",
          );
        } else {
          const generated = await this.cryptoProvider.generateOwnerControlKeyP256(keyId, {
            label: input.label ?? "Mobile",
            clientKind: input.clientKind,
            now: input.now,
          });
          assertGenCurrent();
          record = Object.freeze({
            metadata: generated.metadata,
            privateKey: generated.privateKey,
            publicKey: generated.publicKey,
          });
        }

        assertGenCurrent();
        this.putHybridMlDsaKey(normalizedScope, keyId, {
          loginId: input.loginId,
          publicKey: pqEncodeBase64Url(mlDsaPair.publicKey),
          secretKey: mlDsaPair.secretKey,
        });
        return record;
      } catch (err) {
        await this.disposeHybridCandidateInner(origin, accountId, keyId, createdNativeRef, {
          removeControlKeySlot: false,
        }).catch(() => {});
        throw err;
      } finally {
        mlDsaPair.secretKey.fill(0);
      }
    });
  }

  /**
   * Journal a candidate hybrid `keyId` (and optional native Keychain handle ref) in the
   * persisted account manifest BEFORE generating or writing private key material so a crash
   * mid-write never strands private chunks or native handles undiscoverably.
   */
  journalHybridCandidate(
    scope: ControlKeyScope,
    keyId: string,
    nativeKeyRef?: string | null,
  ): void {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const normalizedKeyId = normalizeKeyId(keyId);
    const manifest = this.readManifest(accountId) ?? createEmptyManifest();
    const entry = this.getOrCreateOriginEntry(manifest, origin);
    let changed = false;
    if (!entry.hybridKeyIds) {
      entry.hybridKeyIds = [];
    }
    if (!entry.hybridKeyIds.includes(normalizedKeyId)) {
      entry.hybridKeyIds.push(normalizedKeyId);
      changed = true;
    }
    if (typeof nativeKeyRef === "string" && nativeKeyRef.trim().length > 0) {
      if (!entry.nativeKeyRefs) {
        entry.nativeKeyRefs = Object.create(null) as Record<string, string>;
      }
      if (entry.nativeKeyRefs[normalizedKeyId] !== nativeKeyRef.trim()) {
        entry.nativeKeyRefs[normalizedKeyId] = nativeKeyRef.trim();
        changed = true;
      }
    }
    if (changed) {
      this.writeManifest(accountId, manifest);
    }
  }

  putHybridMlDsaKey(
    scope: ControlKeyScope,
    keyId: string,
    input: {
      readonly loginId: string;
      readonly publicKey: string;
      readonly secretKey: Uint8Array;
    },
  ): void {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const normalizedKeyId = normalizeKeyId(keyId);
    if (input.secretKey.byteLength !== MLDSA65_SECRET_KEY_BYTES) {
      throw new SessionClientError(
        "invalid_crypto_key",
        `Expected ${MLDSA65_SECRET_KEY_BYTES}-byte ML-DSA-65 secret key.`,
      );
    }

    // Journal-before-write: persist keyId in manifest BEFORE writing any private chunks so
    // a crash mid-write leaves all partial chunks discoverable for cold-start cleanup.
    this.journalHybridCandidate({ origin, userId: accountId }, normalizedKeyId);

    const pubChunks: string[] = [];
    for (let i = 0; i < input.publicKey.length; i += MLDSA_CHUNK_CHARS) {
      pubChunks.push(input.publicKey.slice(i, i + MLDSA_CHUNK_CHARS));
    }
    const encoded = pqEncodeBase64Url(input.secretKey);
    const chunks: string[] = [];
    for (let i = 0; i < encoded.length; i += MLDSA_CHUNK_CHARS) {
      chunks.push(encoded.slice(i, i + MLDSA_CHUNK_CHARS));
    }
    const prior = this.readStoredHybridMlDsaPayload(origin, accountId, normalizedKeyId);
    for (let i = 0; i < pubChunks.length; i += 1) {
      this.credentials.setItem(
        this.hybridMlDsaPubChunkKey(origin, accountId, normalizedKeyId, i),
        pubChunks[i]!,
      );
    }
    if (prior && prior.pubChunkCount > pubChunks.length) {
      for (let i = pubChunks.length; i < prior.pubChunkCount; i += 1) {
        this.credentials.removeItem(this.hybridMlDsaPubChunkKey(origin, accountId, normalizedKeyId, i));
      }
    }
    for (let i = 0; i < chunks.length; i += 1) {
      this.credentials.setItem(
        this.hybridMlDsaChunkKey(origin, accountId, normalizedKeyId, i),
        chunks[i]!,
      );
    }
    if (prior && prior.chunkCount > chunks.length) {
      for (let i = chunks.length; i < prior.chunkCount; i += 1) {
        this.credentials.removeItem(this.hybridMlDsaChunkKey(origin, accountId, normalizedKeyId, i));
      }
    }
    const payload: StoredHybridMlDsaMetaPayload = {
      version: 1,
      loginId: input.loginId,
      keyId: normalizedKeyId,
      pubChunkCount: pubChunks.length,
      chunkCount: chunks.length,
    };
    this.credentials.setItem(
      this.hybridMlDsaMetaKey(origin, accountId, normalizedKeyId),
      JSON.stringify(payload),
    );
  }

  getHybridMlDsaMeta(scope: ControlKeyScope, keyId: string): PersistedHybridMlDsaMeta | null {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const normalizedKeyId = normalizeKeyId(keyId);
    const payload = this.readStoredHybridMlDsaPayload(origin, accountId, normalizedKeyId);
    if (!payload) return null;
    let publicKey = "";
    for (let i = 0; i < payload.pubChunkCount; i += 1) {
      const part = this.credentials.getItem(
        this.hybridMlDsaPubChunkKey(origin, accountId, normalizedKeyId, i),
      );
      if (part === null || part.length === 0) return null;
      publicKey += part;
    }
    return {
      version: 1,
      loginId: payload.loginId,
      keyId: payload.keyId,
      publicKey,
      chunkCount: payload.chunkCount,
    };
  }

  unsealHybridMlDsaSecret(
    scope: ControlKeyScope,
    keyId: string,
    expectedLoginId: string,
  ): Uint8Array {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const normalizedKeyId = normalizeKeyId(keyId);
    const meta = this.getHybridMlDsaMeta(scope, normalizedKeyId);
    if (!meta || meta.loginId !== expectedLoginId) {
      throw new SessionClientError("invalid_crypto_key", "Pair this client.");
    }
    let combined = "";
    for (let i = 0; i < meta.chunkCount; i += 1) {
      const chunk = this.credentials.getItem(
        this.hybridMlDsaChunkKey(origin, accountId, normalizedKeyId, i),
      );
      if (chunk === null || chunk.length === 0) {
        throw new SessionClientError(
          "storage_unavailable",
          "Stored hybrid ML-DSA-65 control key is incomplete in SecureStore.",
        );
      }
      combined += chunk;
    }
    return pqDecodeBase64Url(combined, { exactBytes: MLDSA65_SECRET_KEY_BYTES });
  }

  removeHybridMlDsaKey(
    scope: ControlKeyScope,
    keyId: string,
    options?: { readonly skipManifestUpdate?: boolean },
  ): boolean {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const normalizedKeyId = normalizeKeyId(keyId);
    const payload = this.readStoredHybridMlDsaPayload(origin, accountId, normalizedKeyId);
    let removedAny = false;
    // Always scan at least the full chunk upper bound so partial chunks written before a
    // crash (prior to meta creation) are discovered and deleted.
    const pubChunkCount = Math.max(payload?.pubChunkCount ?? 0, 8);
    for (let i = 0; i < pubChunkCount; i += 1) {
      const pKey = this.hybridMlDsaPubChunkKey(origin, accountId, normalizedKeyId, i);
      if (this.credentials.getItem(pKey) !== null) {
        this.credentials.removeItem(pKey);
        removedAny = true;
      }
    }
    const chunkCount = Math.max(payload?.chunkCount ?? 0, 16);
    for (let i = 0; i < chunkCount; i += 1) {
      const cKey = this.hybridMlDsaChunkKey(origin, accountId, normalizedKeyId, i);
      if (this.credentials.getItem(cKey) !== null) {
        this.credentials.removeItem(cKey);
        removedAny = true;
      }
    }
    const mKey = this.hybridMlDsaMetaKey(origin, accountId, normalizedKeyId);
    if (this.credentials.getItem(mKey) !== null) {
      this.credentials.removeItem(mKey);
      removedAny = true;
    }
    if (!options?.skipManifestUpdate) {
      const manifest = this.readManifest(accountId);
      const entry = manifest && hasOwn(manifest.origins, origin) ? manifest.origins[origin] : null;
      if (manifest && entry && entry.hybridKeyIds && entry.hybridKeyIds.includes(normalizedKeyId)) {
        entry.hybridKeyIds = entry.hybridKeyIds.filter((id) => id !== normalizedKeyId);
        if (isOriginEntryEmpty(entry)) {
          delete manifest.origins[origin];
        }
        this.writeManifest(accountId, manifest);
        removedAny = true;
      }
    }
    return removedAny;
  }

  private async disposeHybridCandidateInner(
    origin: string,
    accountId: string,
    normalizedKeyId: string,
    nativeKeyRef?: string | null,
    options?: {
      readonly removeControlKeySlot?: boolean;
      readonly nativeProvider?: NativeKeyHandleProvider | null;
    },
  ): Promise<void> {
    const effectiveNativeProvider = options?.nativeProvider ?? this.nativeKeyHandleProvider;
    this.cryptoKeyCache.delete(memoryKeyCacheId(origin, accountId, normalizedKeyId));
    const manifestBefore = this.readManifest(accountId);
    const entryBefore =
      manifestBefore && hasOwn(manifestBefore.origins, origin)
        ? manifestBefore.origins[origin]
        : null;
    const resolvedRef =
      (typeof nativeKeyRef === "string" && nativeKeyRef.trim().length > 0
        ? nativeKeyRef.trim()
        : null) ??
      entryBefore?.nativeKeyRefs?.[normalizedKeyId] ??
      effectiveNativeProvider?.deriveKeyHandleRef?.(
        { origin, userId: accountId },
        normalizedKeyId,
      ) ??
      null;

    let removedAny = this.removeHybridMlDsaKey(
      { origin, userId: accountId },
      normalizedKeyId,
      { skipManifestUpdate: true },
    );

    const sKey = controlKeyStorageKey(origin, accountId, normalizedKeyId);
    if (options?.removeControlKeySlot && this.credentials.getItem(sKey) !== null) {
      this.credentials.removeItem(sKey);
      removedAny = true;
    }

    if (removedAny) {
      // Flush chunk deletes BEFORE clearing hybridKeyIds from the manifest.
      await this.credentials.flushPendingDeletes();
    }

    if (resolvedRef && effectiveNativeProvider) {
      try {
        await effectiveNativeProvider.deleteKey(
          { origin, userId: accountId },
          normalizedKeyId,
          resolvedRef,
        );
        this.removePendingNativeDelete({
          origin,
          accountId,
          keyId: normalizedKeyId,
          keyHandleRef: resolvedRef,
        });
      } catch (err) {
        // Persist a retryable cleanup record AND keep keyId + nativeKeyRef in manifest so
        // restart / next flush completes cleanup cleanly.
        this.enqueuePendingNativeDelete({
          origin,
          accountId,
          keyId: normalizedKeyId,
          keyHandleRef: resolvedRef,
        });
        this.journalHybridCandidate({ origin, userId: accountId }, normalizedKeyId, resolvedRef);
        throw err;
      }
    }

    const manifest = this.readManifest(accountId);
    const entry = manifest && hasOwn(manifest.origins, origin) ? manifest.origins[origin] : null;
    if (manifest && entry) {
      let changed = false;
      if (options?.removeControlKeySlot && entry.activeKeyId === normalizedKeyId) {
        entry.activeKeyId = null;
        changed = true;
      }
      if (options?.removeControlKeySlot && entry.keyIds.includes(normalizedKeyId)) {
        entry.keyIds = entry.keyIds.filter((id) => id !== normalizedKeyId);
        changed = true;
      }
      if (entry.hybridKeyIds && entry.hybridKeyIds.includes(normalizedKeyId)) {
        entry.hybridKeyIds = entry.hybridKeyIds.filter((id) => id !== normalizedKeyId);
        changed = true;
      }
      if (entry.nativeKeyRefs && hasOwn(entry.nativeKeyRefs, normalizedKeyId)) {
        delete entry.nativeKeyRefs[normalizedKeyId];
        changed = true;
      }
      if (changed) {
        if (isOriginEntryEmpty(entry)) {
          delete manifest.origins[origin];
        }
        this.writeManifest(accountId, manifest);
      }
    }
  }

  /**
   * Clean up an unadopted, cancelled, or failed hybrid candidate (ML-DSA-65 chunks + native
   * P-256 handle, plus optional control-key slot if it matches `keyId`). On native deletion
   * failure, persists a retryable `PendingNativeKeyDeleteRecord` and retains manifest tracking.
   */
  async disposeHybridCandidate(
    scope: ControlKeyScope,
    keyId: string,
    nativeKeyRef?: string | null,
    options?: { readonly removeControlKeySlot?: boolean },
  ): Promise<void> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const normalizedKeyId = normalizeKeyId(keyId);
    await this.enqueueScopeMutation(origin, accountId, () =>
      this.disposeHybridCandidateInner(origin, accountId, normalizedKeyId, nativeKeyRef, options),
    );
  }

  async flushPendingDeletes(): Promise<void> {
    await this.credentials.flushPendingDeletes();
  }

  async clearScope(scope: ControlKeyScope): Promise<void> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    this.bumpScopeClearGeneration(origin, accountId);
    const prefix = `${origin}::${accountId}::`;
    for (const cacheKey of [...this.cryptoKeyCache.keys()]) {
      if (cacheKey.startsWith(prefix)) {
        this.cryptoKeyCache.delete(cacheKey);
      }
    }
    await this.enqueueScopeMutation(origin, accountId, () =>
      this.wipeOriginSerialized(origin, accountId, { preservePins: false }),
    );
  }

  /**
   * D5 private-key-only wipe across all origins for a single account (used by ordinary
   * `MobileHost.signOut` and `MobileHost.switchAccount`): erases private P-256 handles,
   * control key payloads, ML-DSA-65 chunks + `hybridKeyIds`, and `client_seq` counters
   * while preserving per-owner public SAS and `account_pinned_host` pins across return.
   */
  async clearAccountControlKeyState(accountId: string): Promise<void> {
    const normalizedAccount = normalizeAccountId(accountId);
    this.bumpAccountClearGeneration(normalizedAccount);
    this.clearInMemoryHandles(normalizedAccount);

    const manifest = this.readManifest(normalizedAccount);
    const origins = new Set<string>(manifest ? Object.keys(manifest.origins) : []);
    for (const activeOrigin of this.activeQueueOriginsForAccount(normalizedAccount)) {
      origins.add(activeOrigin);
    }
    for (const pending of this.readPendingNativeDeletes()) {
      if (pending.accountId === normalizedAccount) {
        origins.add(pending.origin);
      }
    }

    let firstError: unknown = null;
    const attemptedKeys = new Set<string>();
    for (const entryOrigin of origins) {
      try {
        await this.enqueueScopeMutation(entryOrigin, normalizedAccount, () =>
          this.wipeOriginSerialized(entryOrigin, normalizedAccount, {
            preservePins: true,
            flushPendingInOrigin: false,
            attemptedKeysOut: attemptedKeys,
          }),
        );
      } catch (err) {
        if (firstError === null) firstError = err;
      }
    }

    try {
      await this.flushPendingNativeDeletes({ accountId: normalizedAccount, exclude: attemptedKeys });
    } catch (err) {
      if (firstError === null) firstError = err;
    }

    const stillHasPending = this.readPendingNativeDeletes().some((rec) => rec.accountId === normalizedAccount);
    const stillHasManifest = this.readManifest(normalizedAccount) !== null;
    if (!stillHasPending && !stillHasManifest) {
      this.unregisterAccountFromIndex(normalizedAccount);
    }

    if (firstError !== null) {
      throw firstError;
    }
  }

  /**
   * Full trust reset for a single account: purges every SecureStore entry (control keys,
   * hybrid ML-DSA-65 chunks, pinned host identities, account-auto host pins, monotonic
   * `client_seq` counters, and manifest) and in-memory `CryptoKey` handle without touching
   * any other account's stored keys.
   */
  async clearAccount(accountId: string, origin?: string): Promise<void> {
    if (origin !== undefined) {
      await this.clearScope({ origin, userId: accountId });
      return;
    }
    const normalizedAccount = normalizeAccountId(accountId);
    this.bumpAccountClearGeneration(normalizedAccount);
    this.clearInMemoryHandles(normalizedAccount);

    const manifest = this.readManifest(normalizedAccount);
    const origins = new Set<string>(manifest ? Object.keys(manifest.origins) : []);
    for (const activeOrigin of this.activeQueueOriginsForAccount(normalizedAccount)) {
      origins.add(activeOrigin);
    }
    for (const pending of this.readPendingNativeDeletes()) {
      if (pending.accountId === normalizedAccount) {
        origins.add(pending.origin);
      }
    }

    let firstError: unknown = null;
    const attemptedKeys = new Set<string>();
    for (const entryOrigin of origins) {
      try {
        await this.enqueueScopeMutation(entryOrigin, normalizedAccount, () =>
          this.wipeOriginSerialized(entryOrigin, normalizedAccount, {
            preservePins: false,
            flushPendingInOrigin: false,
            attemptedKeysOut: attemptedKeys,
          }),
        );
      } catch (err) {
        if (firstError === null) firstError = err;
      }
    }

    try {
      await this.flushPendingNativeDeletes({ accountId: normalizedAccount, exclude: attemptedKeys });
    } catch (err) {
      if (firstError === null) firstError = err;
    }

    const stillHasPending = this.readPendingNativeDeletes().some((rec) => rec.accountId === normalizedAccount);
    const stillHasManifest = this.readManifest(normalizedAccount) !== null;
    if (!stillHasPending && !stillHasManifest) {
      this.unregisterAccountFromIndex(normalizedAccount);
    }

    if (firstError !== null) {
      throw firstError;
    }
  }

  /**
   * D5 private-key-only wipe across ALL accounts on this device (used by `MobileHost.signOutAll`):
   * erases private P-256 handles, control-key payloads, ML-DSA-65 chunks + `hybridKeyIds`, and
   * `client_seq` counters across every account while preserving owner-scoped public SAS and
   * `account_pinned_host` pins until an explicit trust reset (`clearAccount` / `clearAllAccounts`).
   */
  async clearAllControlKeyState(): Promise<void> {
    this.bumpGlobalClearGeneration();
    this.clearInMemoryHandles();
    const accounts = new Set<string>(this.readAccountIndex());
    for (const activeAccount of this.activeQueueAccounts()) {
      accounts.add(activeAccount);
    }
    for (const pending of this.readPendingNativeDeletes()) {
      accounts.add(pending.accountId);
    }
    if (accounts.size === 0) {
      return;
    }
    let firstError: unknown = null;
    for (const accountId of accounts) {
      try {
        await this.clearAccountControlKeyState(accountId);
      } catch (err) {
        if (firstError === null) firstError = err;
      }
    }
    if (
      firstError === null &&
      this.readAccountIndex().length === 0 &&
      this.readPendingNativeDeletes().length === 0 &&
      this.credentials.getItem(CTRL_INDEX_KEY) !== null
    ) {
      this.credentials.removeItem(CTRL_INDEX_KEY);
      await this.credentials.flushPendingDeletes();
    }
    if (firstError !== null) {
      throw firstError;
    }
  }

  /**
   * Full trust reset across every account (purges control keys, pinned hosts, and sequences).
   * Retains cleanup records and propagates the first native deletion failure if any account fails.
   */
  async clearAllAccounts(): Promise<void> {
    this.bumpGlobalClearGeneration();
    this.clearInMemoryHandles();
    const accounts = new Set<string>(this.readAccountIndex());
    for (const activeAccount of this.activeQueueAccounts()) {
      accounts.add(activeAccount);
    }
    for (const pending of this.readPendingNativeDeletes()) {
      accounts.add(pending.accountId);
    }
    if (accounts.size === 0) {
      return;
    }
    let firstError: unknown = null;
    for (const accountId of accounts) {
      try {
        await this.clearAccount(accountId);
      } catch (err) {
        if (firstError === null) firstError = err;
      }
    }
    if (
      firstError === null &&
      this.readAccountIndex().length === 0 &&
      this.readPendingNativeDeletes().length === 0 &&
      this.credentials.getItem(CTRL_INDEX_KEY) !== null
    ) {
      this.credentials.removeItem(CTRL_INDEX_KEY);
      await this.credentials.flushPendingDeletes();
    }
    if (firstError !== null) {
      throw firstError;
    }
  }

  /**
   * Generate a fresh ECDSA P-256 `OwnerControlKey` for this mobile device, seal it into
   * `expo-secure-store` (`AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY`), and cache ONLY a
   * non-extractable runtime `CryptoKey` handle in memory.
   */
  async enrollControlKey(
    scope: ControlKeyScope,
    options: {
      readonly keyId?: string;
      readonly label?: string;
      readonly now?: () => number;
    } = {},
  ): Promise<GeneratedOwnerControlKey> {
    return enrollMobileOwnerControlKey(this, scope, {
      ...options,
      cryptoProvider: this.cryptoProvider,
      subtle: this.customSubtle,
      keyCodec: this.keyCodec ?? undefined,
      nativeKeyHandleProvider: this.nativeKeyHandleProvider ?? undefined,
      requireNativeKeyHandle: this.requireNativeKeyHandle,
    });
  }
}

/**
 * Generate and store a persistent mobile `OwnerControlKey` (`ECDSA P-256`) inside
 * `SecureStoreControlKeyStore`, ensuring the runtime `CryptoKey` returned to JS is
 * non-extractable while the persisted material lives strictly in OS Keychain / Keystore
 * (or hardware-backed via `NativeKeyHandleProvider`).
 */
export async function enrollMobileOwnerControlKey(
  store: SecureStoreControlKeyStore,
  scope: ControlKeyScope,
  options: {
    readonly keyId?: string;
    readonly label?: string;
    readonly now?: () => number;
    readonly cryptoProvider?: SessionCryptoProvider;
    readonly subtle?: SubtleCrypto | null;
    readonly keyCodec?: MobileControlKeyCodec;
    readonly nativeKeyHandleProvider?: NativeKeyHandleProvider;
    readonly requireNativeKeyHandle?: boolean;
  } = {},
): Promise<GeneratedOwnerControlKey> {
  return store.enrollControlKeySerialized(scope, options);
}

/**
 * Create a Hermes-safe `StockHybridKeyAdapter` backed by `SecureStoreControlKeyStore`
 * (non-extractable native P-256 Keychain/Secure Enclave handle + chunked OS-Keychain
 * ML-DSA-65 secret key with zero `crypto.subtle` dependency).
 */
export function createMobileStockHybridKeyAdapter(
  store: SecureStoreControlKeyStore,
  apiUrl: string,
  options: { readonly label?: string; readonly now?: () => number } = {},
): StockHybridKeyAdapter {
  const scopeFor = (userId: string) => resolveControlKeyScope(apiUrl, userId);

  return {
    async generate(pinned, clientKind): Promise<StoredControlKeyRecord> {
      return store.generateHybridCandidateSerialized(scopeFor(pinned.userId), {
        loginId: pinned.loginId,
        clientKind,
        label: options.label,
        now: options.now,
      });
    },

    async disposeUnusedCandidate(pinned, candidate): Promise<void> {
      const keyScope = scopeFor(pinned.userId);
      const nativeRef = getNativeKeyHandleRef(candidate.privateKey);
      await store.disposeHybridCandidate(keyScope, candidate.metadata.keyId, nativeRef, {
        removeControlKeySlot: true,
      });
    },

    matchesLogin(pinned, record): boolean {
      const meta = store.getHybridMlDsaMeta(scopeFor(pinned.userId), record.metadata.keyId);
      return Boolean(meta && meta.loginId === pinned.loginId);
    },

    async getHybridPublicKey(pinned, record): Promise<string | null> {
      const meta = store.getHybridMlDsaMeta(scopeFor(pinned.userId), record.metadata.keyId);
      if (!meta || meta.loginId !== pinned.loginId) return null;
      return meta.publicKey;
    },

    async unsealMlDsaSecret(pinned, record): Promise<Uint8Array> {
      if (!pinned.isCurrent(pinned.workspaceId)) {
        throw new Error("Workspace changed.");
      }
      const secret = store.unsealHybridMlDsaSecret(
        scopeFor(pinned.userId),
        record.metadata.keyId,
        pinned.loginId,
      );
      if (!pinned.isCurrent(pinned.workspaceId)) {
        secret.fill(0);
        throw new Error("Workspace changed.");
      }
      return secret;
    },
  };
}
