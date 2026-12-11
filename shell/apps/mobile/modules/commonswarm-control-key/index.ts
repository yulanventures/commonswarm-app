/**
 * TypeScript bridge for the local `CommonSwarmControlKey` Expo native module
 * (iOS Secure Enclave / Keychain and AndroidKeyStore StrongBox / TEE).
 *
 * Security invariants:
 * - Zero `node:*` or `Buffer` imports (runs identically in Hermes, Metro, and Node tests).
 * - Never crashes module import when the native binary module is absent (Node/Vitest/Expo Go);
 *   instead `createNativeControlKeyHandleProvider(null)` returns a fail-closed
 *   `NativeKeyHandleProvider` that rejects with `SessionClientError("crypto_unavailable", ...)`.
 * - Strictly validates deterministic scoped key tags (`com.commonswarm.controlkey.<sha256>`),
 *   65-byte uncompressed SEC1 (`0x04 || X || Y`) P-256 public keys, and 64-byte IEEE P1363
 *   ECDSA signatures (plus strict canonical ASN.1 DER -> IEEE P1363 conversion).
 */
import {
  PqCryptoError,
  SessionClientError,
  bytesToHex,
  decodeBase64,
  decodeBase64Url,
  encodeBase64,
  toArrayBufferBytes,
  utf8Encode,
  type ControlKeyScope,
  type PqCryptoProvider,
  type SessionClientErrorCode,
} from "../../../../packages/session-client/src/index.ts";
import type {
  NativeKeyHandleProvider,
  NativeKeyHandleRecord,
} from "../../src/secure-control-key-store.ts";

export const COMMONSWARM_CONTROL_KEY_MODULE_NAME = "CommonSwarmControlKey" as const;
export const CONTROL_KEY_TAG_PREFIX = "com.commonswarm.controlkey." as const;
export const CRYPTO_UNAVAILABLE_ERROR_CODE = "crypto_unavailable" as const;

const CONTROL_KEY_TAG_RE = /^com\.commonswarm\.controlkey\.[0-9a-f]{64}$/;

// NIST P-256 curve order n (big-endian 32 bytes).
const P256_ORDER_N = new Uint8Array([
  0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
  0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
]);

// FIPS 180-4 SHA-256 round constants.
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export interface CommonSwarmControlKeyNativeRecord {
  readonly keyHandleRef: string;
  readonly publicKeyP256: string; // 65-byte uncompressed SEC1 base64url
  readonly backedByHardware?: boolean;
}

export interface CommonSwarmControlKeyNativeModule {
  generateNonExtractableP256Key(tag: string): Promise<CommonSwarmControlKeyNativeRecord>;
  getNonExtractableP256Key(tag: string): Promise<CommonSwarmControlKeyNativeRecord | null>;
  signP256(tag: string, preimageBase64: string): Promise<string>;
  deleteKey(tag: string): Promise<boolean | void>;
  getRandomBytes?(count: number): string;
  verifyEd25519?(
    publicKeyBase64: string,
    signatureBase64: string,
    messageBase64: string,
  ): Promise<boolean>;
  sha384?(dataBase64: string): Promise<string>;
  hkdfSha384?(
    ikmBase64: string,
    saltBase64: string,
    infoBase64: string,
    lengthBytes: number,
  ): Promise<string>;
  aes256GcmEncrypt?(
    keyBase64: string,
    nonceBase64: string,
    plaintextBase64: string,
    aadBase64: string,
  ): Promise<string>;
  aes256GcmDecrypt?(
    keyBase64: string,
    nonceBase64: string,
    ciphertextBase64: string,
    aadBase64: string,
  ): Promise<string>;
  verifyP256?(
    publicKeyRaw65Base64: string,
    signatureP1363Base64: string,
    messageBase64: string,
  ): Promise<boolean>;
}

export type OptionalNativeModuleLoader = <T = unknown>(moduleName: string) => T | null;

export function createCryptoUnavailableError(message: string): SessionClientError {
  return new SessionClientError(
    CRYPTO_UNAVAILABLE_ERROR_CODE as unknown as SessionClientErrorCode,
    message,
  );
}

/**
 * Pure TypeScript FIPS 180-4 SHA-256 (zero Node/WebCrypto dependency) used to derive
 * deterministic scoped Keychain / AndroidKeyStore tags across Hermes and Node runtimes.
 */
export function sha256BytesSync(data: Uint8Array): Uint8Array<ArrayBuffer> {
  const len = data.byteLength;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(new ArrayBuffer(paddedLen));
  padded.set(data, 0);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  const bitLenHi = Math.floor(len / 0x20000000);
  const bitLenLo = (len * 8) >>> 0;
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const w15 = w[i - 15]!;
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const w2 = w[i - 2]!;
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(new ArrayBuffer(32));
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

function normalizeScopeOrigin(rawOrigin: string): string {
  const trimmed = rawOrigin.trim();
  if (!trimmed) {
    throw new SessionClientError("invalid_request", "ControlKeyScope origin must be non-empty.");
  }
  try {
    return new URL(trimmed).origin;
  } catch {
    return trimmed;
  }
}

function normalizeNonEmpty(value: string, fieldName: string): string {
  const trimmed = value.trim();
  if (!trimmed) {
    throw new SessionClientError("invalid_request", `${fieldName} must be non-empty.`);
  }
  return trimmed;
}

/**
 * Derive the deterministic scoped Keychain / AndroidKeyStore tag:
 * `com.commonswarm.controlkey.<sha256(origin|userId|keyId)>`.
 */
export function deriveControlKeyTag(scope: ControlKeyScope, keyId: string): string {
  const origin = normalizeScopeOrigin(scope.origin);
  const userId = normalizeNonEmpty(scope.userId, "ControlKeyScope userId");
  const normalizedKeyId = normalizeNonEmpty(keyId, "Control keyId");
  const digest = sha256BytesSync(utf8Encode(`${origin}|${userId}|${normalizedKeyId}`));
  return `${CONTROL_KEY_TAG_PREFIX}${bytesToHex(digest)}`;
}

export function isValidControlKeyTag(tag: unknown): tag is string {
  return typeof tag === "string" && CONTROL_KEY_TAG_RE.test(tag);
}

function isNonZeroBytes(bytes: Uint8Array, start = 0, end = bytes.byteLength): boolean {
  for (let i = start; i < end; i += 1) {
    if (bytes[i] !== 0) return true;
  }
  return false;
}

function isStrictlyLessThanOrderN(scalar: Uint8Array, offset: number): boolean {
  for (let i = 0; i < 32; i += 1) {
    const a = scalar[offset + i]!;
    const b = P256_ORDER_N[i]!;
    if (a < b) return true;
    if (a > b) return false;
  }
  return false;
}

function isValidP256Scalar(bytes: Uint8Array, offset: number): boolean {
  return isNonZeroBytes(bytes, offset, offset + 32) && isStrictlyLessThanOrderN(bytes, offset);
}

function parseDerInteger32(der: Uint8Array, state: { offset: number }): Uint8Array<ArrayBuffer> {
  const { offset } = state;
  if (offset + 2 > der.byteLength || der[offset] !== 0x02) {
    throw new SessionClientError("invalid_crypto_key", "Malformed DER ECDSA signature: expected INTEGER tag.");
  }
  const intLen = der[offset + 1]!;
  if (intLen <= 0 || intLen >= 0x80 || offset + 2 + intLen > der.byteLength) {
    throw new SessionClientError("invalid_crypto_key", "Malformed DER ECDSA signature: invalid INTEGER length.");
  }
  const start = offset + 2;
  const end = start + intLen;
  state.offset = end;

  const first = der[start]!;
  // Reject negative two's-complement ASN.1 INTEGERs.
  if ((first & 0x80) !== 0) {
    throw new SessionClientError("invalid_crypto_key", "Malformed DER ECDSA signature: negative INTEGER scalar.");
  }
  // Reject non-minimal leading 0x00 padding (canonical DER only prefixes 0x00 when the next byte has bit 7 set).
  if (intLen > 1 && first === 0x00 && (der[start + 1]! & 0x80) === 0) {
    throw new SessionClientError("invalid_crypto_key", "Malformed DER ECDSA signature: non-minimal INTEGER padding.");
  }

  const magStart = first === 0x00 ? start + 1 : start;
  const magLen = end - magStart;
  if (magLen < 1 || magLen > 32) {
    throw new SessionClientError(
      "invalid_crypto_key",
      `Malformed DER ECDSA signature: P-256 scalar magnitude ${magLen} bytes out of range [1, 32].`,
    );
  }

  const fixed = new Uint8Array(new ArrayBuffer(32));
  fixed.set(der.subarray(magStart, end), 32 - magLen);
  if (!isValidP256Scalar(fixed, 0)) {
    throw new SessionClientError("invalid_crypto_key", "Malformed DER ECDSA signature: scalar outside [1, n - 1].");
  }
  return fixed;
}

/**
 * Strictly convert a canonical ASN.1 DER `Ecdsa-Sig-Value` `(r, s)` signature into a
 * 64-byte IEEE P1363 signature (`32-byte big-endian r || 32-byte big-endian s`).
 *
 * Fails closed with `SessionClientError("invalid_crypto_key", ...)` on any truncated input,
 * trailing garbage, non-canonical DER length/padding, negative integer, or out-of-range scalar.
 */
export function derEcdsaSignatureToP1363(der: Uint8Array): Uint8Array<ArrayBuffer> {
  if (!(der instanceof Uint8Array) || der.byteLength < 8 || der[0] !== 0x30) {
    throw new SessionClientError("invalid_crypto_key", "Malformed DER ECDSA signature: expected SEQUENCE header.");
  }
  const seqLen = der[1]!;
  if (seqLen >= 0x80 || 2 + seqLen !== der.byteLength) {
    throw new SessionClientError(
      "invalid_crypto_key",
      "Malformed DER ECDSA signature: invalid SEQUENCE length or trailing bytes.",
    );
  }

  const state = { offset: 2 };
  const r = parseDerInteger32(der, state);
  const s = parseDerInteger32(der, state);
  if (state.offset !== der.byteLength) {
    throw new SessionClientError(
      "invalid_crypto_key",
      "Malformed DER ECDSA signature: unexpected trailing bytes inside SEQUENCE.",
    );
  }

  const out = new Uint8Array(new ArrayBuffer(64));
  out.set(r, 0);
  out.set(s, 32);
  return out;
}

export function isCommonSwarmControlKeyNativeModule(
  value: unknown,
): value is CommonSwarmControlKeyNativeModule {
  if (!value || typeof value !== "object") return false;
  const candidate = value as Partial<CommonSwarmControlKeyNativeModule>;
  return (
    typeof candidate.generateNonExtractableP256Key === "function" &&
    typeof candidate.getNonExtractableP256Key === "function" &&
    typeof candidate.signP256 === "function" &&
    typeof candidate.deleteKey === "function"
  );
}

/**
 * Safely resolve the optional `CommonSwarmControlKey` Expo native module without crashing
 * in Node/Vitest or environments where the native module is not compiled into the binary.
 */
export function loadOptionalCommonSwarmControlKeyModule(
  requireOptionalFn?: OptionalNativeModuleLoader | null,
): CommonSwarmControlKeyNativeModule | null {
  if (typeof requireOptionalFn === "function") {
    try {
      const loaded = requireOptionalFn<unknown>(COMMONSWARM_CONTROL_KEY_MODULE_NAME);
      if (isCommonSwarmControlKeyNativeModule(loaded)) {
        return loaded;
      }
      return null;
    } catch {
      return null;
    }
  }

  const expoGlobal = (globalThis as {
    expo?: { modules?: Record<string, unknown> };
  }).expo;
  const jsiModule = expoGlobal?.modules?.[COMMONSWARM_CONTROL_KEY_MODULE_NAME];
  if (isCommonSwarmControlKeyNativeModule(jsiModule)) {
    return jsiModule;
  }
  return null;
}

function validateNativePublicKeyP256(rawBase64Url: unknown, providerName: string): Uint8Array<ArrayBuffer> {
  if (typeof rawBase64Url !== "string" || rawBase64Url.length === 0) {
    throw new SessionClientError(
      "invalid_crypto_key",
      `${providerName} returned an empty or non-string P-256 public key.`,
    );
  }
  const decoded = decodeBase64Url(rawBase64Url);
  if (!decoded || decoded.byteLength !== 65 || decoded[0] !== 0x04) {
    throw new SessionClientError(
      "invalid_crypto_key",
      `${providerName} must return a canonical base64url 65-byte uncompressed SEC1 (0x04) P-256 public key.`,
    );
  }
  if (!isNonZeroBytes(decoded, 1, 33) || !isNonZeroBytes(decoded, 33, 65)) {
    throw new SessionClientError(
      "invalid_crypto_key",
      `${providerName} returned a degenerate zero-coordinate P-256 public key.`,
    );
  }
  return decoded;
}

function validateNativeRecord(
  raw: unknown,
  expectedTag: string,
  keyId: string,
  providerName: string,
): NativeKeyHandleRecord {
  if (!raw || typeof raw !== "object") {
    throw new SessionClientError("invalid_crypto_key", `${providerName} returned a malformed key record.`);
  }
  const rec = raw as Partial<CommonSwarmControlKeyNativeRecord>;
  if (typeof rec.keyHandleRef !== "string" || rec.keyHandleRef !== expectedTag) {
    throw new SessionClientError(
      "invalid_crypto_key",
      `${providerName} returned mismatched keyHandleRef (expected scoped tag).`,
    );
  }
  const publicKeyRawP256 = validateNativePublicKeyP256(rec.publicKeyP256, providerName);
  return Object.freeze({
    keyHandleRef: expectedTag,
    keyId,
    publicKeyRawP256,
    hardwareBacked: rec.backedByHardware === true,
  });
}

/**
 * Create a fail-closed `NativeKeyHandleProvider` used whenever the native
 * `CommonSwarmControlKey` binary module is unavailable (e.g. Expo Go, unbuilt dev binary,
 * or non-native runtime) so production builds NEVER fall back to extractable JWK export.
 */
export function createFailClosedNativeKeyHandleProvider(
  reason = "Native CommonSwarmControlKey module (iOS Keychain/Secure Enclave or AndroidKeyStore) is unavailable in this build. Rebuild the native app binary; refusing extractable JWK fallback.",
): NativeKeyHandleProvider {
  const fail = async (): Promise<never> => {
    throw createCryptoUnavailableError(reason);
  };
  return Object.freeze({
    providerName: `${COMMONSWARM_CONTROL_KEY_MODULE_NAME}(unavailable)`,
    generateNonExtractableP256Key: fail,
    getNonExtractableP256Key: fail,
    signP256: fail,
    deleteKey: fail,
  });
}

/**
 * Wrap the `CommonSwarmControlKey` Expo native module into a strict `NativeKeyHandleProvider`.
 *
 * - If `nativeModule` is `null` (or omitted and unavailable on the runtime), returns a
 *   fail-closed `NativeKeyHandleProvider` throwing `SessionClientError("crypto_unavailable", ...)`.
 * - Strictly validates scoped Keychain tags, 65-byte uncompressed SEC1 `0x04` public keys,
 *   and 64-byte IEEE P1363 signatures, failing closed on any malformed output.
 */
export function createNativeControlKeyHandleProvider(
  nativeModule?: CommonSwarmControlKeyNativeModule | null,
): NativeKeyHandleProvider {
  const resolved =
    nativeModule !== undefined ? nativeModule : loadOptionalCommonSwarmControlKeyModule();
  if (!isCommonSwarmControlKeyNativeModule(resolved)) {
    return createFailClosedNativeKeyHandleProvider();
  }

  const providerName = COMMONSWARM_CONTROL_KEY_MODULE_NAME;
  return Object.freeze({
    providerName,
    deriveKeyHandleRef(scope: ControlKeyScope, keyId: string): string {
      const normalizedKeyId = normalizeNonEmpty(keyId, "Control keyId");
      return deriveControlKeyTag(scope, normalizedKeyId);
    },
    async generateNonExtractableP256Key(
      scope: ControlKeyScope,
      keyId: string,
    ): Promise<NativeKeyHandleRecord> {
      const normalizedKeyId = normalizeNonEmpty(keyId, "Control keyId");
      const tag = deriveControlKeyTag(scope, normalizedKeyId);
      const raw = await resolved.generateNonExtractableP256Key(tag);
      return validateNativeRecord(raw, tag, normalizedKeyId, providerName);
    },
    async getNonExtractableP256Key(
      scope: ControlKeyScope,
      keyId: string,
      keyHandleRef: string,
    ): Promise<NativeKeyHandleRecord | null> {
      const normalizedKeyId = normalizeNonEmpty(keyId, "Control keyId");
      const expectedTag = deriveControlKeyTag(scope, normalizedKeyId);
      if (!isValidControlKeyTag(keyHandleRef) || keyHandleRef !== expectedTag) {
        return null;
      }
      const raw = await resolved.getNonExtractableP256Key(keyHandleRef);
      if (raw === null || raw === undefined) {
        return null;
      }
      return validateNativeRecord(raw, expectedTag, normalizedKeyId, providerName);
    },
    async signP256(keyHandleRef: string, preimageBytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
      if (!isValidControlKeyTag(keyHandleRef)) {
        throw new SessionClientError(
          "invalid_crypto_key",
          `${providerName} refused malformed keyHandleRef for signing.`,
        );
      }
      if (!(preimageBytes instanceof Uint8Array)) {
        throw new SessionClientError(
          "invalid_request",
          `${providerName} signP256 requires a Uint8Array preimage.`,
        );
      }
      const preimageBase64 = encodeBase64(preimageBytes);
      const rawSig = await resolved.signP256(keyHandleRef, preimageBase64);
      if (typeof rawSig !== "string" || rawSig.length === 0) {
        throw new SessionClientError(
          "invalid_crypto_key",
          `${providerName} returned an empty or non-string ECDSA signature.`,
        );
      }
      const decoded = decodeBase64Url(rawSig);
      if (!decoded || decoded.byteLength !== 64) {
        throw new SessionClientError(
          "invalid_crypto_key",
          `${providerName} returned invalid signature (expected canonical base64url 64-byte IEEE P1363).`,
        );
      }
      if (!isValidP256Scalar(decoded, 0) || !isValidP256Scalar(decoded, 32)) {
        throw new SessionClientError(
          "invalid_crypto_key",
          `${providerName} returned out-of-range ECDSA P-256 signature scalar.`,
        );
      }
      return toArrayBufferBytes(decoded);
    },
    async deleteKey(scope: ControlKeyScope, keyId: string, keyHandleRef: string): Promise<void> {
      const normalizedKeyId = normalizeNonEmpty(keyId, "Control keyId");
      const expectedTag = deriveControlKeyTag(scope, normalizedKeyId);
      if (!isValidControlKeyTag(keyHandleRef) || keyHandleRef !== expectedTag) {
        throw new SessionClientError(
          "invalid_crypto_key",
          `${providerName} refused deleteKey for mismatched or malformed keyHandleRef.`,
        );
      }
      await resolved.deleteKey(keyHandleRef);
    },
    ...(typeof resolved.verifyEd25519 === "function"
      ? {
          async verifyEd25519(
            publicKeyBytes: Uint8Array,
            signatureBytes: Uint8Array,
            messageBytes: Uint8Array,
          ): Promise<boolean> {
            if (publicKeyBytes.byteLength !== 32 || signatureBytes.byteLength !== 64) {
              return false;
            }
            const ok = await resolved.verifyEd25519!(
              encodeBase64(publicKeyBytes),
              encodeBase64(signatureBytes),
              encodeBase64(messageBytes),
            );
            return ok === true;
          },
        }
      : {}),
  });
}

const MAX_HKDF_SHA384_BYTES = 255 * 48;
const MAX_RANDOM_BYTES = 65536;

function decodeStrictNativeBase64(
  raw: unknown,
  label: string,
  expectedBytes?: number,
): Uint8Array<ArrayBuffer> {
  if (typeof raw !== "string") {
    throw new PqCryptoError("provider_unavailable", `${label} returned a non-string base64 result.`);
  }
  if (raw.length === 0) {
    if (expectedBytes !== undefined && expectedBytes !== 0) {
      throw new PqCryptoError(
        "invalid_length",
        `${label} returned empty output (expected ${expectedBytes} bytes).`,
      );
    }
    return new Uint8Array(new ArrayBuffer(0));
  }
  const decoded = decodeBase64(raw);
  if (!decoded) {
    throw new PqCryptoError("invalid_encoding", `${label} returned malformed base64 output.`);
  }
  if (expectedBytes !== undefined && decoded.byteLength !== expectedBytes) {
    throw new PqCryptoError(
      "invalid_length",
      `${label} returned ${decoded.byteLength} bytes (expected ${expectedBytes}).`,
    );
  }
  return toArrayBufferBytes(decoded);
}

export function hasNativePqCryptoPrimitives(
  mod: CommonSwarmControlKeyNativeModule | null | undefined,
): mod is Required<
  Pick<
    CommonSwarmControlKeyNativeModule,
    | "getRandomBytes"
    | "sha384"
    | "hkdfSha384"
    | "aes256GcmEncrypt"
    | "aes256GcmDecrypt"
    | "verifyEd25519"
    | "verifyP256"
  >
> &
  CommonSwarmControlKeyNativeModule {
  return Boolean(
    mod &&
      typeof mod.getRandomBytes === "function" &&
      typeof mod.sha384 === "function" &&
      typeof mod.hkdfSha384 === "function" &&
      typeof mod.aes256GcmEncrypt === "function" &&
      typeof mod.aes256GcmDecrypt === "function" &&
      typeof mod.verifyEd25519 === "function" &&
      typeof mod.verifyP256 === "function",
  );
}

/**
 * Create a Hermes-safe `PqCryptoProvider` backed strictly by the native `CommonSwarmControlKey`
 * Apple CryptoKit primitives (zero `globalThis.crypto.subtle` or `Math.random()` fallback).
 * Fails closed with `PqCryptoError("provider_unavailable", ...)` if any native primitive is absent.
 */
export function createMobilePqCryptoProvider(
  nativeModule?: CommonSwarmControlKeyNativeModule | null,
): PqCryptoProvider {
  const resolved =
    nativeModule !== undefined ? nativeModule : loadOptionalCommonSwarmControlKeyModule();
  if (!hasNativePqCryptoPrimitives(resolved)) {
    const unavailable = () => {
      throw new PqCryptoError(
        "provider_unavailable",
        "Native CommonSwarmControlKey CryptoKit PQ primitives are unavailable in this mobile build.",
      );
    };
    return Object.freeze({
      randomBytes: unavailable,
      sha384: async () => unavailable(),
      hkdfSha384: async () => unavailable(),
      aes256GcmEncrypt: async () => unavailable(),
      aes256GcmDecrypt: async () => unavailable(),
      verifyEd25519: async () => unavailable(),
      verifyP256: async () => unavailable(),
    });
  }

  return Object.freeze({
    randomBytes(length: number): Uint8Array<ArrayBuffer> {
      if (!Number.isInteger(length) || length < 0 || length > MAX_RANDOM_BYTES) {
        throw new PqCryptoError("invalid_length", `Invalid randomBytes length: ${String(length)}`);
      }
      if (length === 0) {
        return new Uint8Array(new ArrayBuffer(0));
      }
      return decodeStrictNativeBase64(resolved.getRandomBytes(length), "getRandomBytes", length);
    },

    async sha384(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
      const encoded = await resolved.sha384(encodeBase64(data));
      return decodeStrictNativeBase64(encoded, "sha384", 48);
    },

    async hkdfSha384(
      ikm: Uint8Array,
      salt: Uint8Array,
      info: Uint8Array,
      lengthBytes: number,
    ): Promise<Uint8Array<ArrayBuffer>> {
      if (
        !Number.isInteger(lengthBytes) ||
        lengthBytes < 1 ||
        lengthBytes > MAX_HKDF_SHA384_BYTES
      ) {
        throw new PqCryptoError(
          "invalid_length",
          `Invalid HKDF-SHA384 output length: ${String(lengthBytes)}`,
        );
      }
      if (ikm.byteLength === 0) {
        throw new PqCryptoError("invalid_length", "HKDF-SHA384 IKM must be non-empty.");
      }
      const encoded = await resolved.hkdfSha384(
        encodeBase64(ikm),
        encodeBase64(salt),
        encodeBase64(info),
        lengthBytes,
      );
      return decodeStrictNativeBase64(encoded, "hkdfSha384", lengthBytes);
    },

    async aes256GcmEncrypt(
      key: Uint8Array,
      nonce: Uint8Array,
      plaintext: Uint8Array,
      aad: Uint8Array,
    ): Promise<Uint8Array<ArrayBuffer>> {
      if (key.byteLength !== 32) {
        throw new PqCryptoError("invalid_length", "AES-256-GCM key must be exactly 32 bytes.");
      }
      if (nonce.byteLength !== 12) {
        throw new PqCryptoError("invalid_length", "AES-256-GCM nonce must be exactly 12 bytes.");
      }
      const encoded = await resolved.aes256GcmEncrypt(
        encodeBase64(key),
        encodeBase64(nonce),
        encodeBase64(plaintext),
        encodeBase64(aad),
      );
      return decodeStrictNativeBase64(encoded, "aes256GcmEncrypt", plaintext.byteLength + 16);
    },

    async aes256GcmDecrypt(
      key: Uint8Array,
      nonce: Uint8Array,
      ciphertext: Uint8Array,
      aad: Uint8Array,
    ): Promise<Uint8Array<ArrayBuffer>> {
      if (key.byteLength !== 32) {
        throw new PqCryptoError("invalid_length", "AES-256-GCM key must be exactly 32 bytes.");
      }
      if (nonce.byteLength !== 12) {
        throw new PqCryptoError("invalid_length", "AES-256-GCM nonce must be exactly 12 bytes.");
      }
      if (ciphertext.byteLength < 16) {
        throw new PqCryptoError(
          "invalid_length",
          "AES-256-GCM ciphertext must include a 16-byte authentication tag.",
        );
      }
      try {
        const encoded = await resolved.aes256GcmDecrypt(
          encodeBase64(key),
          encodeBase64(nonce),
          encodeBase64(ciphertext),
          encodeBase64(aad),
        );
        return decodeStrictNativeBase64(encoded, "aes256GcmDecrypt", ciphertext.byteLength - 16);
      } catch (err) {
        if (err instanceof PqCryptoError) throw err;
        throw new PqCryptoError(
          "aead_failed",
          err instanceof Error ? err.message : "AES-256-GCM decryption failed.",
        );
      }
    },

    async verifyEd25519(
      publicKey: Uint8Array,
      signature: Uint8Array,
      message: Uint8Array,
    ): Promise<boolean> {
      if (publicKey.byteLength !== 32 || signature.byteLength !== 64) {
        return false;
      }
      try {
        const ok = await resolved.verifyEd25519(
          encodeBase64(publicKey),
          encodeBase64(signature),
          encodeBase64(message),
        );
        return ok === true;
      } catch {
        return false;
      }
    },

    async verifyP256(
      publicKeyRaw65: Uint8Array,
      signatureP1363_64: Uint8Array,
      message: Uint8Array,
    ): Promise<boolean> {
      if (
        publicKeyRaw65.byteLength !== 65 ||
        publicKeyRaw65[0] !== 0x04 ||
        signatureP1363_64.byteLength !== 64
      ) {
        return false;
      }
      try {
        const ok = await resolved.verifyP256(
          encodeBase64(publicKeyRaw65),
          encodeBase64(signatureP1363_64),
          encodeBase64(message),
        );
        return ok === true;
      } catch {
        return false;
      }
    },
  });
}
