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

export interface PendingNativeKeyDeleteRecord {
  readonly origin: string;
  readonly accountId: string;
  readonly keyId: string;
  readonly keyHandleRef: string;
}

interface OriginManifestEntry {
  activeKeyId: string | null;
  keyIds: string[];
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
  return { activeKeyId: null, keyIds: [], nativeKeyRefs: Object.create(null) as Record<string, string>, pinnedDeviceIds: [], seqKeys: [] };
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
  return { activeKeyId, keyIds, nativeKeyRefs, pinnedDeviceIds, seqKeys };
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
    if (
      entry.activeKeyId === null &&
      entry.keyIds.length === 0 &&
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
      ...(Object.keys(cleanRefs).length > 0 ? { nativeKeyRefs: cleanRefs } : {}),
      pinnedDeviceIds: [...new Set(entry.pinnedDeviceIds)],
      seqKeys: [...new Set(entry.seqKeys)],
    };
  }
  return JSON.stringify({ version: 1, origins: plainOrigins });
}

function isOriginEntryEmpty(entry: OriginManifestEntry): boolean {
  const refCount = entry.nativeKeyRefs ? Object.keys(entry.nativeKeyRefs).length : 0;
  return (
    entry.activeKeyId === null &&
    entry.keyIds.length === 0 &&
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

  async putControlKey(scope: ControlKeyScope, record: StoredControlKeyRecord): Promise<void> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const keyId = normalizeKeyId(record.metadata.keyId);

    // Fail closed before exporting/importing key material if keystore is unavailable.
    const existingManifest = this.readManifest(accountId) ?? createEmptyManifest();
    const originEntry = this.getOrCreateOriginEntry(existingManifest, origin);

    let privateKeyJwk: JsonWebKey | undefined;
    let privateKeyRef: string | undefined;
    let runtimePrivateKey: CryptoKey = record.privateKey;

    const nativeHandleRef = getNativeKeyHandleRef(record.privateKey);
    if (this.requireNativeKeyHandle) {
      if (!this.nativeKeyHandleProvider) {
        throw createMobileCryptoUnavailableError(
          "Production mobile control-key storage requires a configured NativeKeyHandleProvider; refusing extractable JWK fallback.",
        );
      }
      if (nativeHandleRef === null) {
        throw createMobileCryptoUnavailableError(
          "Production mobile control-key storage requires a non-extractable native Keychain/Secure Enclave key handle; refusing extractable JWK export.",
        );
      }
      const verifiedNative = await this.nativeKeyHandleProvider.getNonExtractableP256Key(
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
      if (!this.nativeKeyHandleProvider) {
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

    const payload: PersistedControlKeyPayload = {
      version: 1,
      origin,
      accountId,
      keyId,
      metadata: Object.freeze({ ...record.metadata, keyId }),
      ...(privateKeyJwk ? { privateKeyJwk } : {}),
      ...(privateKeyRef !== undefined ? { privateKeyRef } : {}),
    };

    // Delete superseded control key material for the same (origin, accountId) so old keys never linger.
    const supersededKeyIds = originEntry.keyIds.filter((existingId) => existingId !== keyId);
    this.credentials.setItem(controlKeyStorageKey(origin, accountId, keyId), JSON.stringify(payload));
    if (!originEntry.nativeKeyRefs) {
      originEntry.nativeKeyRefs = Object.create(null) as Record<string, string>;
    }
    if (privateKeyRef !== undefined) {
      originEntry.nativeKeyRefs[keyId] = privateKeyRef;
    } else {
      delete originEntry.nativeKeyRefs[keyId];
    }

    const retainedSupersededKeyIds: string[] = [];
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
        if (originEntry.nativeKeyRefs) {
          delete originEntry.nativeKeyRefs[oldKeyId];
        }
      } catch (err) {
        retainedSupersededKeyIds.push(oldKeyId);
        if (rotationCleanupError === null) {
          rotationCleanupError = err;
        }
      }
    }

    originEntry.activeKeyId = keyId;
    originEntry.keyIds = [keyId, ...retainedSupersededKeyIds];
    this.writeManifest(accountId, existingManifest);

    this.cryptoKeyCache.set(
      memoryKeyCacheId(origin, accountId, keyId),
      Object.freeze({
        metadata: payload.metadata,
        privateKey: runtimePrivateKey,
        ...(record.publicKey ? { publicKey: record.publicKey } : {}),
      }),
    );

    if (supersededKeyIds.length > retainedSupersededKeyIds.length) {
      await this.credentials.flushPendingDeletes();
    }
    if (rotationCleanupError !== null) {
      throw rotationCleanupError;
    }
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
        const manifest = this.readManifest(item.accountId);
        const entry = manifest && hasOwn(manifest.origins, item.origin) ? manifest.origins[item.origin] : null;
        if (manifest && entry && entry.activeKeyId !== item.keyId) {
          entry.keyIds = entry.keyIds.filter((id) => id !== item.keyId);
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
    const existing = await this.getControlKey(scope);
    if (existing !== null && !options?.shouldReplace?.(existing)) {
      return { record: existing, created: false };
    }
    await this.putControlKey(scope, candidate);
    return { record: candidate, created: true };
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

  async clearControlKeyState(scope: ControlKeyScope): Promise<void> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const prefix = `${origin}::${accountId}::`;
    for (const cacheKey of [...this.cryptoKeyCache.keys()]) {
      if (cacheKey.startsWith(prefix)) {
        this.cryptoKeyCache.delete(cacheKey);
      }
    }
    const manifest = this.readManifest(accountId);
    let deletedAny = false;
    let firstError: unknown = null;
    const attemptedKeys = new Set<string>();
    if (manifest && hasOwn(manifest.origins, origin) && manifest.origins[origin]) {
      const entry = manifest.origins[origin]!;
      const keyIds = new Set<string>(entry.keyIds);
      if (entry.activeKeyId) keyIds.add(entry.activeKeyId);
      if (entry.nativeKeyRefs) {
        for (const refKeyId of Object.keys(entry.nativeKeyRefs)) keyIds.add(refKeyId);
      }
      const retainedKeyIds: string[] = [];
      for (const keyId of keyIds) {
        attemptedKeys.add(`${origin}::${accountId}::${keyId}`);
        const sKey = controlKeyStorageKey(origin, accountId, keyId);
        try {
          await this.deleteNativeHandleForStorageKey(
            { origin, userId: accountId },
            keyId,
            sKey,
            entry.nativeKeyRefs?.[keyId] ?? null,
          );
          this.credentials.removeItem(sKey);
          if (entry.nativeKeyRefs) delete entry.nativeKeyRefs[keyId];
          deletedAny = true;
        } catch (err) {
          retainedKeyIds.push(keyId);
          if (firstError === null) firstError = err;
        }
      }
      for (const seqComposite of entry.seqKeys) {
        const sepIdx = seqComposite.indexOf("::");
        if (sepIdx > 0) {
          const deviceLower = seqComposite.slice(0, sepIdx);
          const keyId = seqComposite.slice(sepIdx + 2);
          this.credentials.removeItem(seqStorageKey(origin, accountId, deviceLower, keyId));
          deletedAny = true;
        }
      }
      entry.activeKeyId = null;
      entry.keyIds = retainedKeyIds;
      entry.seqKeys = [];
      if (isOriginEntryEmpty(entry)) {
        delete manifest.origins[origin];
      }
      this.writeManifest(accountId, manifest);
    }
    try {
      await this.flushPendingNativeDeletes({ accountId, origin, exclude: attemptedKeys });
    } catch (err) {
      if (firstError === null) firstError = err;
    }
    if (deletedAny) {
      await this.credentials.flushPendingDeletes();
    }
    if (firstError !== null) {
      throw firstError;
    }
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

  async clearScope(scope: ControlKeyScope): Promise<void> {
    const origin = normalizeOrigin(scope.origin);
    const accountId = normalizeAccountId(scope.userId);
    const prefix = `${origin}::${accountId}::`;
    for (const cacheKey of [...this.cryptoKeyCache.keys()]) {
      if (cacheKey.startsWith(prefix)) {
        this.cryptoKeyCache.delete(cacheKey);
      }
    }

    const manifest = this.readManifest(accountId);
    let deletedAny = false;
    let firstError: unknown = null;
    const attemptedKeys = new Set<string>();

    if (manifest && hasOwn(manifest.origins, origin) && manifest.origins[origin]) {
      const entry = manifest.origins[origin]!;
      const keyIds = new Set<string>(entry.keyIds);
      if (entry.activeKeyId) keyIds.add(entry.activeKeyId);
      if (entry.nativeKeyRefs) {
        for (const refKeyId of Object.keys(entry.nativeKeyRefs)) {
          keyIds.add(refKeyId);
        }
      }

      const retainedKeyIds: string[] = [];
      for (const keyId of keyIds) {
        attemptedKeys.add(`${origin}::${accountId}::${keyId}`);
        const sKey = controlKeyStorageKey(origin, accountId, keyId);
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
          deletedAny = true;
        } catch (err) {
          retainedKeyIds.push(keyId);
          if (firstError === null) firstError = err;
        }
      }

      for (const deviceLower of entry.pinnedDeviceIds) {
        this.credentials.removeItem(pinnedHostStorageKey(origin, accountId, deviceLower));
        deletedAny = true;
      }

      for (const seqComposite of entry.seqKeys) {
        const sepIdx = seqComposite.indexOf("::");
        if (sepIdx > 0) {
          const deviceLower = seqComposite.slice(0, sepIdx);
          const keyId = seqComposite.slice(sepIdx + 2);
          this.credentials.removeItem(seqStorageKey(origin, accountId, deviceLower, keyId));
          deletedAny = true;
        }
      }

      entry.activeKeyId = null;
      entry.keyIds = retainedKeyIds;
      entry.pinnedDeviceIds = [];
      entry.seqKeys = [];
      if (isOriginEntryEmpty(entry)) {
        delete manifest.origins[origin];
      }
      this.writeManifest(accountId, manifest);
    }

    try {
      await this.flushPendingNativeDeletes({ accountId, origin, exclude: attemptedKeys });
    } catch (err) {
      if (firstError === null) firstError = err;
    }

    if (deletedAny) {
      await this.credentials.flushPendingDeletes();
    }
    if (firstError !== null) {
      throw firstError;
    }
  }

  /**
   * Purge every SecureStore entry (control keys, pinned host identities, monotonic `client_seq`
   * counters, and manifest) and in-memory `CryptoKey` handle for a single account without
   * touching any other account's stored keys. Retains cleanup records and propagates native
   * Keychain / AndroidKeyStore deletion failures so sign-out never silently strands native keys.
   */
  async clearAccount(accountId: string, origin?: string): Promise<void> {
    if (origin !== undefined) {
      await this.clearScope({ origin, userId: accountId });
      return;
    }
    const normalizedAccount = normalizeAccountId(accountId);
    this.clearInMemoryHandles(normalizedAccount);

    const manifest = this.readManifest(normalizedAccount);
    let deletedAny = false;
    let firstError: unknown = null;
    const attemptedKeys = new Set<string>();

    if (manifest) {
      for (const entryOrigin of Object.keys(manifest.origins)) {
        const entry = manifest.origins[entryOrigin];
        if (!entry) continue;
        const keyIds = new Set<string>(entry.keyIds);
        if (entry.activeKeyId) keyIds.add(entry.activeKeyId);
        if (entry.nativeKeyRefs) {
          for (const refKeyId of Object.keys(entry.nativeKeyRefs)) {
            keyIds.add(refKeyId);
          }
        }

        const retainedKeyIds: string[] = [];
        for (const keyId of keyIds) {
          attemptedKeys.add(`${entryOrigin}::${normalizedAccount}::${keyId}`);
          const sKey = controlKeyStorageKey(entryOrigin, normalizedAccount, keyId);
          try {
            await this.deleteNativeHandleForStorageKey(
              { origin: entryOrigin, userId: normalizedAccount },
              keyId,
              sKey,
              entry.nativeKeyRefs?.[keyId] ?? null,
            );
            this.credentials.removeItem(sKey);
            if (entry.nativeKeyRefs) {
              delete entry.nativeKeyRefs[keyId];
            }
            deletedAny = true;
          } catch (err) {
            retainedKeyIds.push(keyId);
            if (firstError === null) firstError = err;
          }
        }
        for (const deviceLower of entry.pinnedDeviceIds) {
          this.credentials.removeItem(pinnedHostStorageKey(entryOrigin, normalizedAccount, deviceLower));
          deletedAny = true;
        }
        for (const seqComposite of entry.seqKeys) {
          const sepIdx = seqComposite.indexOf("::");
          if (sepIdx > 0) {
            const deviceLower = seqComposite.slice(0, sepIdx);
            const keyId = seqComposite.slice(sepIdx + 2);
            this.credentials.removeItem(seqStorageKey(entryOrigin, normalizedAccount, deviceLower, keyId));
            deletedAny = true;
          }
        }
        entry.activeKeyId = null;
        entry.keyIds = retainedKeyIds;
        entry.pinnedDeviceIds = [];
        entry.seqKeys = [];
        if (isOriginEntryEmpty(entry)) {
          delete manifest.origins[entryOrigin];
        }
      }

      if (Object.keys(manifest.origins).length === 0) {
        this.credentials.removeItem(manifestStorageKey(normalizedAccount));
        deletedAny = true;
      } else {
        this.writeManifest(normalizedAccount, manifest);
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

    if (deletedAny) {
      await this.credentials.flushPendingDeletes();
    }
    if (firstError !== null) {
      throw firstError;
    }
  }

  /**
   * Purge every account's control keys, pinned hosts, and sequences (used on sign-out-all).
   * Retains cleanup records and propagates the first native deletion failure if any account fails.
   */
  async clearAllAccounts(): Promise<void> {
    this.clearInMemoryHandles();
    const accounts = new Set<string>(this.readAccountIndex());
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
  const requireNative = options.requireNativeKeyHandle ?? store.isNativeKeyHandleRequired();
  const nativeProvider = options.nativeKeyHandleProvider ?? store.getNativeKeyHandleProvider();
  if (requireNative && !nativeProvider) {
    throw createMobileCryptoUnavailableError(
      "Production mobile enrollment requires a native Keychain/Secure Enclave NativeKeyHandleProvider; refusing extractable JWK fallback.",
    );
  }
  const provider =
    options.cryptoProvider ??
    (nativeProvider
      ? createMobileSessionCryptoProvider({ nativeKeyHandleProvider: nativeProvider })
      : store.getCryptoProvider());
  const subtle = resolveSubtle(options.subtle);

  if (nativeProvider) {
    const resolvedKeyId =
      options.keyId && options.keyId.trim().length > 0 ? options.keyId.trim() : provider.randomUuid();
    const nativeKey = await nativeProvider.generateNonExtractableP256Key(scope, resolvedKeyId);
    try {
      if (nativeKey.publicKeyRawP256.byteLength !== 65 || nativeKey.publicKeyRawP256[0] !== 0x04) {
        throw new SessionClientError(
          "invalid_crypto_key",
          `NativeKeyHandleProvider (${nativeProvider.providerName}) must return a 65-byte uncompressed SEC1 P-256 public key.`,
        );
      }
      const publicKeyP256 = encodeBase64Url(nativeKey.publicKeyRawP256);
      const { fingerprintSha256, sasFingerprint } = await computeKeyFingerprints(nativeKey.publicKeyRawP256, provider);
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
      await store.putControlKey(scope, {
        metadata,
        privateKey: privateHandle,
        publicKey: publicKeyHandle,
      });
      const stored = await store.getControlKey(scope);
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
      await nativeProvider.deleteKey(scope, resolvedKeyId, nativeKey.keyHandleRef).catch(() => {});
      throw error;
    }
  }

  if (!options.keyCodec && subtle) {
    const resolvedKeyId =
      options.keyId && options.keyId.trim().length > 0 ? options.keyId.trim() : provider.randomUuid();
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
    await store.putControlKey(scope, {
      metadata,
      privateKey: extractablePair.privateKey,
      publicKey: extractablePair.publicKey,
    });
    const stored = await store.getControlKey(scope);
    if (
      !stored ||
      stored.metadata.keyId !== resolvedKeyId ||
      stored.metadata.fingerprintSha256 !== metadata.fingerprintSha256 ||
      stored.privateKey.extractable !== false
    ) {
      throw new SessionClientError(
        "storage_unavailable",
        "Persisted mobile OwnerControlKey could not be read back as a non-extractable handle from SecureStore.",
      );
    }
    const nonExtractablePrivateKey = stored.privateKey;
    const signer = createWebCryptoOwnerControlKeySigner(metadata, nonExtractablePrivateKey, provider);
    return {
      metadata,
      privateKey: nonExtractablePrivateKey,
      publicKey: extractablePair.publicKey,
      signer,
    };
  }

  const generated = await provider.generateOwnerControlKeyP256(options.keyId, {
    label: options.label,
    clientKind: "mobile",
    now: options.now,
  });
  await store.putControlKey(scope, {
    metadata: generated.metadata,
    privateKey: generated.privateKey,
    publicKey: generated.publicKey,
  });
  const stored = await store.getControlKey(scope);
  if (
    !stored ||
    stored.metadata.keyId !== generated.metadata.keyId ||
    stored.metadata.fingerprintSha256 !== generated.metadata.fingerprintSha256 ||
    stored.privateKey.extractable !== false
  ) {
    throw new SessionClientError(
      "storage_unavailable",
      "Persisted mobile OwnerControlKey could not be read back as a non-extractable handle from SecureStore.",
    );
  }
  const signer = createWebCryptoOwnerControlKeySigner(generated.metadata, stored.privateKey, provider);
  return {
    metadata: generated.metadata,
    privateKey: stored.privateKey,
    publicKey: generated.publicKey,
    signer,
  };
}
