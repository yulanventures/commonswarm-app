/**
 * Pure WebCrypto primitives & local key/sequence stores for `@commonswarm/session-client`.
 *
 * Security invariants:
 * - Zero Node-only imports (`node:crypto`, `Buffer`) so Web, Electron Desktop, and Expo
 *   React Native share identical code (with injectable `SessionCryptoProvider` for native/hardware
 *   backends on iOS/Android).
 * - `OwnerControlKey` (`ECDSA P-256`, `extractable: false`) signs the exact 12-line canonical
 *   preimage (`commonswarm-owner-cmd-v1`) using 64-byte raw IEEE P1363 signatures matching
 *   `src/host/broker/crypto.ts` byte-for-byte.
 * - E2EE `request_secret` (`X25519 + HKDF-SHA256 + AES-256-GCM`) verifies the host's Ed25519
 *   X25519 attestation against the client's locally pinned host identity BEFORE generating
 *   ephemeral keys or encrypting, binds the exact 7-line AAD, and zeroes temporary secret buffers.
 * - Persists non-extractable `CryptoKey` handles, pinned host identities, and monotonic
 *   `client_seq` counters in IndexedDB (NEVER `localStorage`).
 */
import {
  DEVICE_SCOPED_COMMAND_KINDS,
  DUAL_SCOPED_COMMAND_KINDS,
  OWNER_COMMAND_MAX_WINDOW_MS,
  SessionClientError,
  isOwnerCommandKind,
  type DmImageMime,
  type OwnerControlKeyClientKind,
  type OwnerControlKeyMetadata,
  type PinnedHostIdentity,
  type SealedSecretBox,
  type SignedOwnerCommandEnvelope,
  type OutgoingOwnerCommand,
  type UnsignedOwnerCommandEnvelope,
} from "./types.ts";
import {
  PQ_PROTOCOL_FLOOR_HYBRID_V2,
  PQ_PROTOCOL_FLOOR_LEGACY,
  signOwnerCommandV2,
  webCryptoPqProvider,
  type OwnerCommandV2Carrier,
  type PqCryptoProvider,
  type PqHybridSignature,
  type PqProtocolFloor,
  type PqSigSuiteV2,
} from "./pq-crypto.ts";

export const DEVICE_X25519_ATTESTATION_DOMAIN = "commonswarm-device-x25519-v1" as const;
export const OWNER_COMMAND_PREIMAGE_DOMAIN = "commonswarm-owner-cmd-v1" as const;
export const SECRET_BOX_DOMAIN = "commonswarm-secret-box-v1" as const;

const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const BASE64_DECODE_TABLE = new Int16Array(128).fill(-1);
const BASE64URL_DECODE_TABLE = new Int16Array(128).fill(-1);
for (let i = 0; i < 64; i += 1) {
  BASE64_DECODE_TABLE[BASE64_ALPHABET.charCodeAt(i)] = i;
  BASE64URL_DECODE_TABLE[BASE64URL_ALPHABET.charCodeAt(i)] = i;
}

const HEX_CHARS = "0123456789abcdef";
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

/* ---------------- Pure Uint8Array / UTF-8 / Base64 / Hex Helpers ---------------- */

export function toArrayBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(bytes.byteLength);
  const out = new Uint8Array(buffer);
  out.set(bytes);
  return out;
}

export function utf8Encode(text: string): Uint8Array<ArrayBuffer> {
  const encoded = textEncoder.encode(text);
  return toArrayBufferBytes(encoded);
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function utf8ByteLength(text: string): number {
  return textEncoder.encode(text).byteLength;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const b = bytes[i]!;
    out += HEX_CHARS[b >> 4]! + HEX_CHARS[b & 0x0f]!;
  }
  return out;
}

export function zeroBytes(bytes: Uint8Array | null | undefined): void {
  if (bytes) {
    bytes.fill(0);
  }
}

export function encodeBase64Url(bytes: Uint8Array): string {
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

/**
 * Strictly decode canonical base64url (rejects padding, non-alphabet chars, invalid lengths,
 * and non-canonical trailing bits so two base64url strings never alias).
 */
export function decodeBase64Url(value: string): Uint8Array<ArrayBuffer> | null {
  if (typeof value !== "string") return null;
  const len = value.length;
  if (len === 0) return new Uint8Array(new ArrayBuffer(0));
  const rem = len % 4;
  if (rem === 1) return null;

  const fullQuads = (len - rem) / 4;
  const extraBytes = rem === 0 ? 0 : rem === 2 ? 1 : 2;
  const out = new Uint8Array(new ArrayBuffer(fullQuads * 3 + extraBytes));

  let outIdx = 0;
  let inIdx = 0;
  for (let q = 0; q < fullQuads; q += 1) {
    const c0 = value.charCodeAt(inIdx++);
    const c1 = value.charCodeAt(inIdx++);
    const c2 = value.charCodeAt(inIdx++);
    const c3 = value.charCodeAt(inIdx++);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128 || c3 >= 128) return null;
    const v0 = BASE64URL_DECODE_TABLE[c0]!;
    const v1 = BASE64URL_DECODE_TABLE[c1]!;
    const v2 = BASE64URL_DECODE_TABLE[c2]!;
    const v3 = BASE64URL_DECODE_TABLE[c3]!;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return null;
    out[outIdx++] = (v0 << 2) | (v1 >> 4);
    out[outIdx++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
    out[outIdx++] = ((v2 & 0x03) << 6) | v3;
  }

  if (rem === 2) {
    const c0 = value.charCodeAt(inIdx++);
    const c1 = value.charCodeAt(inIdx++);
    if (c0 >= 128 || c1 >= 128) return null;
    const v0 = BASE64URL_DECODE_TABLE[c0]!;
    const v1 = BASE64URL_DECODE_TABLE[c1]!;
    if (v0 < 0 || v1 < 0 || (v1 & 0x0f) !== 0) return null;
    out[outIdx++] = (v0 << 2) | (v1 >> 4);
  } else if (rem === 3) {
    const c0 = value.charCodeAt(inIdx++);
    const c1 = value.charCodeAt(inIdx++);
    const c2 = value.charCodeAt(inIdx++);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128) return null;
    const v0 = BASE64URL_DECODE_TABLE[c0]!;
    const v1 = BASE64URL_DECODE_TABLE[c1]!;
    const v2 = BASE64URL_DECODE_TABLE[c2]!;
    if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 0x03) !== 0) return null;
    out[outIdx++] = (v0 << 2) | (v1 >> 4);
    out[outIdx++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
  }

  return out;
}

export function encodeBase64(bytes: Uint8Array): string {
  const len = bytes.byteLength;
  if (len === 0) return "";
  let out = "";
  for (let i = 0; i < len; i += 3) {
    const b0 = bytes[i]!;
    const has1 = i + 1 < len;
    const has2 = i + 2 < len;
    const b1 = has1 ? bytes[i + 1]! : 0;
    const b2 = has2 ? bytes[i + 2]! : 0;
    out += BASE64_ALPHABET[b0 >> 2]!;
    out += BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]!;
    out += has1 ? BASE64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)]! : "=";
    out += has2 ? BASE64_ALPHABET[b2 & 0x3f]! : "=";
  }
  return out;
}

export function decodeBase64(value: string): Uint8Array<ArrayBuffer> | null {
  if (typeof value !== "string") return null;
  if (value.length === 0) return new Uint8Array(new ArrayBuffer(0));
  if (value.length % 4 !== 0) return null;

  let padding = 0;
  if (value.endsWith("==")) padding = 2;
  else if (value.endsWith("=")) padding = 1;

  const effectiveLen = value.length - padding;
  const totalBytes = (value.length / 4) * 3 - padding;
  const out = new Uint8Array(new ArrayBuffer(totalBytes));

  let outIdx = 0;
  let inIdx = 0;
  const fullQuads = padding === 0 ? value.length / 4 : value.length / 4 - 1;

  for (let q = 0; q < fullQuads; q += 1) {
    const c0 = value.charCodeAt(inIdx++);
    const c1 = value.charCodeAt(inIdx++);
    const c2 = value.charCodeAt(inIdx++);
    const c3 = value.charCodeAt(inIdx++);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128 || c3 >= 128) return null;
    const v0 = BASE64_DECODE_TABLE[c0]!;
    const v1 = BASE64_DECODE_TABLE[c1]!;
    const v2 = BASE64_DECODE_TABLE[c2]!;
    const v3 = BASE64_DECODE_TABLE[c3]!;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return null;
    out[outIdx++] = (v0 << 2) | (v1 >> 4);
    out[outIdx++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
    out[outIdx++] = ((v2 & 0x03) << 6) | v3;
  }

  if (padding === 2 && inIdx + 2 === effectiveLen) {
    const c0 = value.charCodeAt(inIdx++);
    const c1 = value.charCodeAt(inIdx++);
    if (c0 >= 128 || c1 >= 128) return null;
    const v0 = BASE64_DECODE_TABLE[c0]!;
    const v1 = BASE64_DECODE_TABLE[c1]!;
    if (v0 < 0 || v1 < 0 || (v1 & 0x0f) !== 0) return null;
    out[outIdx++] = (v0 << 2) | (v1 >> 4);
  } else if (padding === 1 && inIdx + 3 === effectiveLen) {
    const c0 = value.charCodeAt(inIdx++);
    const c1 = value.charCodeAt(inIdx++);
    const c2 = value.charCodeAt(inIdx++);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128) return null;
    const v0 = BASE64_DECODE_TABLE[c0]!;
    const v1 = BASE64_DECODE_TABLE[c1]!;
    const v2 = BASE64_DECODE_TABLE[c2]!;
    if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 0x03) !== 0) return null;
    out[outIdx++] = (v0 << 2) | (v1 >> 4);
    out[outIdx++] = ((v1 & 0x0f) << 4) | (v2 >> 2);
  } else if (padding !== 0) {
    return null;
  }

  return out;
}

export function concatBytes(parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/* ---------------- Injectable WebCrypto Provider ---------------- */

export interface OwnerControlKeySigner {
  readonly keyId: string;
  readonly algorithm: "ecdsa-p256";
  readonly publicKeyP256: string;
  readonly fingerprintSha256: string;
  readonly sasFingerprint: string;
  /** Sign UTF-8 preimage bytes and return a 64-byte IEEE P1363 `(r || s)` signature. */
  signP256(preimageBytes: Uint8Array): Promise<Uint8Array>;
}

export interface GeneratedOwnerControlKey {
  readonly metadata: OwnerControlKeyMetadata;
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey;
  readonly signer: OwnerControlKeySigner;
}

export interface SessionCryptoProvider {
  randomBytes(length: number): Uint8Array<ArrayBuffer>;
  randomUuid(): string;
  sha256(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>>;
  generateOwnerControlKeyP256(
    keyId?: string,
    options?: { readonly label?: string; readonly clientKind?: OwnerControlKeyClientKind; readonly now?: () => number },
  ): Promise<GeneratedOwnerControlKey>;
  signP256(privateKey: CryptoKey, data: Uint8Array): Promise<Uint8Array<ArrayBuffer>>;
  verifyEd25519(
    publicKeyBytes: Uint8Array,
    signatureBytes: Uint8Array,
    messageBytes: Uint8Array,
  ): Promise<boolean>;
  generateEphemeralX25519(): Promise<{
    readonly privateKey: CryptoKey;
    readonly publicKeyRaw: Uint8Array<ArrayBuffer>;
  }>;
  deriveX25519SharedSecret(
    privateKey: CryptoKey,
    peerPublicKeyRaw: Uint8Array,
  ): Promise<Uint8Array<ArrayBuffer>>;
  hkdfSha256(
    ikm: Uint8Array,
    salt: Uint8Array,
    info: Uint8Array,
    lengthBytes: number,
  ): Promise<Uint8Array<ArrayBuffer>>;
  aesGcmEncrypt(
    keyBytes: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array,
    aad: Uint8Array,
  ): Promise<Uint8Array<ArrayBuffer>>;
}

function getWebCrypto(): Crypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle || typeof c.getRandomValues !== "function") {
    throw new SessionClientError(
      "invalid_crypto_key",
      "Standard WebCrypto (globalThis.crypto.subtle) is not available in this runtime.",
    );
  }
  return c;
}

function formatUuidFromRandomBytes(bytes: Uint8Array): string {
  const b = new Uint8Array(bytes);
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const hex = bytesToHex(b);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/**
 * Format the first 16 bytes of a SHA-256 digest as 8 colon-separated 2-byte hex groups,
 * matching `src/host/broker/crypto.ts:computeKeyFingerprints` byte-for-byte.
 */
export function formatSasFingerprintFromDigest(digest: Uint8Array): string {
  const pairs: string[] = [];
  for (let i = 0; i < 8; i += 1) {
    pairs.push(bytesToHex(digest.subarray(i * 2, i * 2 + 2)));
  }
  return pairs.join(":");
}

export async function sha256Hex(
  data: string | Uint8Array,
  provider: SessionCryptoProvider = webCryptoSessionProvider,
): Promise<string> {
  const bytes = typeof data === "string" ? utf8Encode(data) : data;
  const digest = await provider.sha256(bytes);
  return bytesToHex(digest);
}

export async function computeKeyFingerprints(
  publicKeyBytes: Uint8Array,
  provider: SessionCryptoProvider = webCryptoSessionProvider,
): Promise<{ readonly fingerprintSha256: string; readonly sasFingerprint: string }> {
  const digest = await provider.sha256(publicKeyBytes);
  return {
    fingerprintSha256: bytesToHex(digest),
    sasFingerprint: formatSasFingerprintFromDigest(digest),
  };
}

export function createWebCryptoOwnerControlKeySigner(
  metadata: OwnerControlKeyMetadata,
  privateKey: CryptoKey,
  provider: SessionCryptoProvider = webCryptoSessionProvider,
): OwnerControlKeySigner {
  return Object.freeze({
    keyId: metadata.keyId,
    algorithm: "ecdsa-p256",
    publicKeyP256: metadata.publicKeyP256,
    fingerprintSha256: metadata.fingerprintSha256,
    sasFingerprint: metadata.sasFingerprint,
    signP256(preimageBytes: Uint8Array): Promise<Uint8Array> {
      return provider.signP256(privateKey, preimageBytes);
    },
  });
}

export const webCryptoSessionProvider: SessionCryptoProvider = Object.freeze({
  randomBytes(length: number): Uint8Array<ArrayBuffer> {
    const c = getWebCrypto();
    const out = new Uint8Array(new ArrayBuffer(length));
    c.getRandomValues(out);
    return out;
  },

  randomUuid(): string {
    const c = getWebCrypto();
    if (typeof c.randomUUID === "function") {
      return c.randomUUID();
    }
    return formatUuidFromRandomBytes(this.randomBytes(16));
  },

  async sha256(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
    const c = getWebCrypto();
    const digest = await c.subtle.digest("SHA-256", toArrayBufferBytes(data));
    return new Uint8Array(digest);
  },

  async generateOwnerControlKeyP256(
    keyId?: string,
    options?: { readonly label?: string; readonly clientKind?: OwnerControlKeyClientKind; readonly now?: () => number },
  ): Promise<GeneratedOwnerControlKey> {
    const c = getWebCrypto();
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
        "Exported ECDSA P-256 public key must be 65-byte uncompressed SEC1 (0x04 || X || Y).",
      );
    }
    const publicKeyP256 = encodeBase64Url(rawPub);
    const { fingerprintSha256, sasFingerprint } = await computeKeyFingerprints(rawPub, this);
    const createdAt = new Date((options?.now ?? Date.now)()).toISOString();
    const metadata: OwnerControlKeyMetadata = Object.freeze({
      keyId: resolvedKeyId,
      algorithm: "ecdsa-p256",
      publicKeyP256,
      fingerprintSha256,
      sasFingerprint,
      ...(options?.label !== undefined ? { label: options.label } : {}),
      ...(options?.clientKind !== undefined ? { clientKind: options.clientKind } : {}),
      createdAt,
    });
    const signer = createWebCryptoOwnerControlKeySigner(metadata, pair.privateKey, this);
    return {
      metadata,
      privateKey: pair.privateKey,
      publicKey: pair.publicKey,
      signer,
    };
  },

  async signP256(privateKey: CryptoKey, data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
    const c = getWebCrypto();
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
    if (publicKeyBytes.byteLength !== 32 || signatureBytes.byteLength !== 64) {
      return false;
    }
    const c = getWebCrypto();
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
    const c = getWebCrypto();
    const generated = await c.subtle.generateKey(
      { name: "X25519" },
      false,
      ["deriveBits"],
    );
    const pair = generated as CryptoKeyPair;
    if (!pair || !pair.privateKey || !pair.publicKey) {
      throw new SessionClientError("invalid_crypto_key", "WebCrypto X25519 key generation did not return a key pair.");
    }
    const rawPubBuffer = await c.subtle.exportKey("raw", pair.publicKey);
    const publicKeyRaw = new Uint8Array(rawPubBuffer);
    if (publicKeyRaw.byteLength !== 32) {
      throw new SessionClientError("invalid_crypto_key", "Exported X25519 public key must be 32 raw bytes.");
    }
    return { privateKey: pair.privateKey, publicKeyRaw };
  },

  async deriveX25519SharedSecret(
    privateKey: CryptoKey,
    peerPublicKeyRaw: Uint8Array,
  ): Promise<Uint8Array<ArrayBuffer>> {
    if (peerPublicKeyRaw.byteLength !== 32) {
      throw new SessionClientError("invalid_crypto_key", "Peer X25519 public key must be 32 raw bytes.");
    }
    const c = getWebCrypto();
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
    const c = getWebCrypto();
    const baseKey = await c.subtle.importKey(
      "raw",
      toArrayBufferBytes(ikm),
      "HKDF",
      false,
      ["deriveBits"],
    );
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
    const c = getWebCrypto();
    const aesKey = await c.subtle.importKey(
      "raw",
      toArrayBufferBytes(keyBytes),
      { name: "AES-GCM" },
      false,
      ["encrypt"],
    );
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

/* ---------------- OwnerControlKey (ECDSA P-256) ---------------- */

export async function generateOwnerControlKeyPair(
  keyId?: string,
  options?: {
    readonly label?: string;
    readonly clientKind?: OwnerControlKeyClientKind;
    readonly now?: () => number;
    readonly provider?: SessionCryptoProvider;
  },
): Promise<GeneratedOwnerControlKey> {
  const provider = options?.provider ?? webCryptoSessionProvider;
  return provider.generateOwnerControlKeyP256(keyId, {
    ...(options?.label === undefined ? {} : { label: options.label }),
    ...(options?.clientKind === undefined ? {} : { clientKind: options.clientKind }),
    ...(options?.now === undefined ? {} : { now: options.now }),
  });
}

/**
 * Exact 12-line canonical signature preimage matching `src/host/broker/crypto.ts:buildOwnerCommandPreimage`.
 */
export async function buildOwnerCommandPreimage(
  envelope: UnsignedOwnerCommandEnvelope,
  provider: SessionCryptoProvider = webCryptoSessionProvider,
): Promise<{ readonly preimage: string; readonly commandDigest: string }> {
  const commandDigest = await sha256Hex(utf8Encode(envelope.canonical_payload_utf8), provider);
  const preimage = [
    OWNER_COMMAND_PREIMAGE_DOMAIN,
    envelope.device_id,
    String(envelope.device_generation),
    envelope.binding_id,
    String(envelope.binding_epoch),
    envelope.key_id,
    String(envelope.client_seq),
    envelope.command_id,
    envelope.command_kind,
    String(envelope.issued_at_ms),
    String(envelope.expires_at_ms),
    commandDigest,
  ].join("\n");
  return { preimage, commandDigest };
}

export type OwnerCommandAuthorizer = OwnerControlKeySigner | { readonly signInDesktop: true; readonly keyId: string };

export async function prepareOwnerCommandEnvelope(
  envelope: UnsignedOwnerCommandEnvelope,
  signer: OwnerCommandAuthorizer,
  provider: SessionCryptoProvider,
): Promise<OutgoingOwnerCommand> {
  if ("signInDesktop" in signer) return { ...envelope, signInDesktop: true };
  return signOwnerCommandEnvelope(envelope, signer, provider);
}

export async function signOwnerCommandEnvelope(
  envelope: UnsignedOwnerCommandEnvelope,
  signer: OwnerControlKeySigner | { readonly keyId?: string; readonly privateKey: CryptoKey },
  provider: SessionCryptoProvider = webCryptoSessionProvider,
): Promise<SignedOwnerCommandEnvelope> {
  if (!isOwnerCommandKind(envelope.command_kind)) {
    throw new SessionClientError(
      "invalid_command_kind",
      `Unsupported owner command kind: ${String(envelope.command_kind)}`,
    );
  }
  if (
    !Number.isFinite(envelope.issued_at_ms) ||
    !Number.isFinite(envelope.expires_at_ms) ||
    envelope.expires_at_ms <= envelope.issued_at_ms ||
    envelope.expires_at_ms - envelope.issued_at_ms > OWNER_COMMAND_MAX_WINDOW_MS
  ) {
    throw new SessionClientError(
      "invalid_command_window",
      `Owner command expiry window must satisfy 0 < (expires_at_ms - issued_at_ms) <= ${OWNER_COMMAND_MAX_WINDOW_MS}.`,
    );
  }
  if (!Number.isSafeInteger(envelope.client_seq) || envelope.client_seq < 1) {
    throw new SessionClientError("invalid_request", "Owner command client_seq must be a positive safe integer.");
  }
  if (!Number.isSafeInteger(envelope.device_generation) || envelope.device_generation < 1) {
    throw new SessionClientError("invalid_request", "Owner command device_generation must be >= 1.");
  }
  const isDeviceScopedEnvelope = envelope.binding_id === "-" && envelope.binding_epoch === 0;
  const isBindingScopedEnvelope =
    Boolean(envelope.binding_id) &&
    envelope.binding_id !== "-" &&
    Number.isSafeInteger(envelope.binding_epoch) &&
    envelope.binding_epoch >= 1;

  if (DEVICE_SCOPED_COMMAND_KINDS.has(envelope.command_kind)) {
    if (!isDeviceScopedEnvelope) {
      throw new SessionClientError(
        "invalid_request",
        `Device-scoped command "${envelope.command_kind}" requires binding_id="-" and binding_epoch=0.`,
      );
    }
  } else if (DUAL_SCOPED_COMMAND_KINDS.has(envelope.command_kind)) {
    if (!isDeviceScopedEnvelope && !isBindingScopedEnvelope) {
      throw new SessionClientError(
        "invalid_request",
        `Command "${envelope.command_kind}" requires either device scope (binding_id="-", binding_epoch=0) or binding scope (binding_epoch >= 1).`,
      );
    }
  } else if (!isBindingScopedEnvelope) {
    throw new SessionClientError(
      "invalid_request",
      `Binding-scoped command "${envelope.command_kind}" requires a valid binding_id and binding_epoch >= 1.`,
    );
  }
  if (signer.keyId !== undefined && signer.keyId !== envelope.key_id) {
    throw new SessionClientError("invalid_crypto_key", "Signer keyId does not match envelope key_id.");
  }

  const { preimage } = await buildOwnerCommandPreimage(envelope, provider);
  const preimageBytes = utf8Encode(preimage);
  const sigBytes =
    "signP256" in signer
      ? await signer.signP256(preimageBytes)
      : await provider.signP256(signer.privateKey, preimageBytes);

  if (sigBytes.byteLength !== 64) {
    throw new SessionClientError(
      "invalid_crypto_key",
      `ECDSA P-256 signature must be 64 raw IEEE P1363 bytes (got ${sigBytes.byteLength}).`,
    );
  }

  return {
    ...envelope,
    signature: encodeBase64Url(sigBytes),
  };
}

/**
 * Dark v2 owner command signing helper using the canonical `commonswarm-owner-command-pq-v2`
 * preimage and hybrid signature (`ecdsa-p256+ml-dsa-65` by default; `ed25519+ml-dsa-65` ONLY
 * when `allowExistingEd25519OwnerProfile === true`).
 */
export async function signOwnerCommandV2Envelope(
  params: {
    readonly suite?: PqSigSuiteV2;
    readonly workspaceId: string;
    readonly deviceId: string;
    readonly deviceGeneration: number;
    readonly controlKeyEpoch: number;
    readonly keyId: string;
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly sessionId: string;
    readonly commandId: string;
    readonly clientSeq: number;
    readonly issuedAtMs: number;
    readonly expiresAtMs: number;
    readonly commandKind: UnsignedOwnerCommandEnvelope["command_kind"];
    readonly canonicalPayloadUtf8: string;
    readonly signClassical: (message: Uint8Array) => Promise<Uint8Array> | Uint8Array;
    readonly mlDsa65SecretKey: Uint8Array;
    readonly allowExistingEd25519OwnerProfile?: boolean;
  },
  pqProvider: PqCryptoProvider = webCryptoPqProvider,
): Promise<{
  readonly carrier: OwnerCommandV2Carrier;
  readonly signature: PqHybridSignature;
  readonly payloadHashHex: string;
}> {
  if (!isOwnerCommandKind(params.commandKind)) {
    throw new SessionClientError(
      "invalid_command_kind",
      `Unsupported owner command kind: ${String(params.commandKind)}`,
    );
  }
  if (
    !Number.isFinite(params.issuedAtMs) ||
    !Number.isFinite(params.expiresAtMs) ||
    params.expiresAtMs <= params.issuedAtMs ||
    params.expiresAtMs - params.issuedAtMs > OWNER_COMMAND_MAX_WINDOW_MS
  ) {
    throw new SessionClientError(
      "invalid_command_window",
      `Owner command expiry window must satisfy 0 < (expires_at_ms - issued_at_ms) <= ${OWNER_COMMAND_MAX_WINDOW_MS}.`,
    );
  }
  const isDeviceScoped = params.bindingId === "-" && params.bindingEpoch === 0;
  const isBindingScoped =
    Boolean(params.bindingId) &&
    params.bindingId !== "-" &&
    Number.isSafeInteger(params.bindingEpoch) &&
    params.bindingEpoch >= 1;
  if (DEVICE_SCOPED_COMMAND_KINDS.has(params.commandKind)) {
    if (!isDeviceScoped) {
      throw new SessionClientError(
        "invalid_request",
        `Device-scoped command "${params.commandKind}" requires binding_id="-" and binding_epoch=0.`,
      );
    }
  } else if (DUAL_SCOPED_COMMAND_KINDS.has(params.commandKind)) {
    if (!isDeviceScoped && !isBindingScoped) {
      throw new SessionClientError(
        "invalid_request",
        `Command "${params.commandKind}" requires device scope or binding scope.`,
      );
    }
  } else if (!isBindingScoped) {
    throw new SessionClientError(
      "invalid_request",
      `Binding-scoped command "${params.commandKind}" requires a valid binding_id and binding_epoch >= 1.`,
    );
  }

  const suite: PqSigSuiteV2 = params.suite ?? "ecdsa-p256+ml-dsa-65";
  const signed = await signOwnerCommandV2(
    {
      command: {
        suite,
        workspace_id: params.workspaceId,
        device_id: params.deviceId,
        device_generation: params.deviceGeneration,
        control_key_epoch: params.controlKeyEpoch,
        key_id: params.keyId,
        binding_id: params.bindingId,
        binding_epoch: params.bindingEpoch,
        session_id: params.sessionId,
        command_id: params.commandId,
        client_seq: params.clientSeq,
        issued_at_ms: params.issuedAtMs,
        expires_at_ms: params.expiresAtMs,
        command_kind: params.commandKind,
        payload_bytes: utf8Encode(params.canonicalPayloadUtf8),
      },
      signClassical: params.signClassical,
      mlDsa65SecretKey: params.mlDsa65SecretKey,
      allowExistingEd25519OwnerProfile: params.allowExistingEd25519OwnerProfile === true,
    },
    pqProvider,
  );
  return {
    carrier: signed.carrier,
    signature: signed.signature,
    payloadHashHex: signed.payloadHashHex,
  };
}

/* ---------------- Ed25519 Attestation + E2EE Sealed-Box request_secret ---------------- */

export function buildHostX25519AttestationMessage(
  deviceId: string,
  deviceGeneration: number,
  secretBoxPubX25519: string,
): string {
  return `${DEVICE_X25519_ATTESTATION_DOMAIN}\n${deviceId}\n${deviceGeneration}\n${secretBoxPubX25519}`;
}

/**
 * Verify a host's Ed25519 attestation over its X25519 secret-box public key against the client's
 * locally pinned Ed25519 host identity public key. Fails closed (`false`) on any mismatch or error.
 */
export async function verifyHostX25519Attestation(
  params: {
    readonly pinnedDeviceIdentityPubEd25519: string;
    readonly deviceId: string;
    readonly deviceGeneration: number;
    readonly secretBoxPubX25519: string;
    readonly secretBoxPubSig: string;
  },
  provider: SessionCryptoProvider = webCryptoSessionProvider,
): Promise<boolean> {
  try {
    if (
      !params.deviceId ||
      params.deviceId.trim().length === 0 ||
      !Number.isSafeInteger(params.deviceGeneration) ||
      params.deviceGeneration < 1
    ) {
      return false;
    }
    const edPubBytes = decodeBase64Url(params.pinnedDeviceIdentityPubEd25519);
    const x25519PubBytes = decodeBase64Url(params.secretBoxPubX25519);
    const sigBytes = decodeBase64Url(params.secretBoxPubSig);
    if (
      !edPubBytes ||
      edPubBytes.byteLength !== 32 ||
      !x25519PubBytes ||
      x25519PubBytes.byteLength !== 32 ||
      !sigBytes ||
      sigBytes.byteLength !== 64
    ) {
      return false;
    }
    const message = buildHostX25519AttestationMessage(
      params.deviceId,
      params.deviceGeneration,
      params.secretBoxPubX25519,
    );
    return await provider.verifyEd25519(edPubBytes, sigBytes, utf8Encode(message));
  } catch {
    return false;
  }
}

export interface SecretBoxAadParams {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly requestId: string;
  readonly keyId: string;
}

export function buildSecretBoxAad(params: SecretBoxAadParams): Uint8Array<ArrayBuffer> {
  return utf8Encode(
    [
      SECRET_BOX_DOMAIN,
      params.deviceId,
      String(params.deviceGeneration),
      params.bindingId,
      String(params.bindingEpoch),
      params.requestId,
      params.keyId,
    ].join("\n"),
  );
}

/**
 * Seal `request_secret` values end-to-end for `Host Broker` (`X25519 + HKDF-SHA256 + AES-256-GCM`).
 * Verifies Ed25519 X25519 attestation against the locally pinned host identity BEFORE generating
 * ephemeral keys or touching plaintext. Throws `SessionClientError("x25519_attestation_failed")`
 * if attestation fails.
 */
export async function sealSecretBoxForHost(
  params: {
    readonly pinnedDeviceIdentityPubEd25519: string;
    readonly brokerX25519Pub: string;
    readonly x25519AttestationSig: string;
    readonly deviceId: string;
    readonly deviceGeneration: number;
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly requestId: string;
    readonly keyId: string;
    readonly values: Readonly<Record<string, string>>;
  },
  provider: SessionCryptoProvider = webCryptoSessionProvider,
): Promise<SealedSecretBox> {
  const attested = await verifyHostX25519Attestation(
    {
      pinnedDeviceIdentityPubEd25519: params.pinnedDeviceIdentityPubEd25519,
      deviceId: params.deviceId,
      deviceGeneration: params.deviceGeneration,
      secretBoxPubX25519: params.brokerX25519Pub,
      secretBoxPubSig: params.x25519AttestationSig,
    },
    provider,
  );
  if (!attested) {
    throw new SessionClientError(
      "x25519_attestation_failed",
      "Host X25519 secret-box public key failed Ed25519 attestation against pinned host identity.",
      403,
    );
  }

  const validBindingScope =
    params.bindingId === "-"
      ? params.bindingEpoch === 0
      : Boolean(params.bindingId) && Number.isSafeInteger(params.bindingEpoch) && params.bindingEpoch >= 1;
  if (!validBindingScope || !params.requestId || !params.keyId) {
    throw new SessionClientError("invalid_request", "Missing required secret-box binding metadata.");
  }

  const brokerX25519Raw = decodeBase64Url(params.brokerX25519Pub);
  if (!brokerX25519Raw || brokerX25519Raw.byteLength !== 32) {
    throw new SessionClientError("invalid_crypto_key", "Host X25519 public key must be 32 raw bytes.");
  }

  const ephPair = await provider.generateEphemeralX25519();
  let sharedSecret: Uint8Array<ArrayBuffer> | null = null;
  let aesKeyBytes: Uint8Array<ArrayBuffer> | null = null;
  let plaintext: Uint8Array<ArrayBuffer> | null = null;

  try {
    sharedSecret = await provider.deriveX25519SharedSecret(ephPair.privateKey, brokerX25519Raw);
    const salt = provider.randomBytes(32);
    const nonce = provider.randomBytes(12);
    aesKeyBytes = await provider.hkdfSha256(sharedSecret, salt, utf8Encode(SECRET_BOX_DOMAIN), 32);
    plaintext = utf8Encode(JSON.stringify({ request_id: params.requestId, values: params.values }));
    const aad = buildSecretBoxAad({
      deviceId: params.deviceId,
      deviceGeneration: params.deviceGeneration,
      bindingId: params.bindingId,
      bindingEpoch: params.bindingEpoch,
      requestId: params.requestId,
      keyId: params.keyId,
    });
    const ciphertextWithTag = await provider.aesGcmEncrypt(aesKeyBytes, nonce, plaintext, aad);
    return {
      request_id: params.requestId,
      eph_pub: encodeBase64Url(ephPair.publicKeyRaw),
      salt: encodeBase64Url(salt),
      nonce: encodeBase64Url(nonce),
      ciphertext_with_tag: encodeBase64Url(ciphertextWithTag),
    };
  } finally {
    zeroBytes(sharedSecret);
    zeroBytes(aesKeyBytes);
    zeroBytes(plaintext);
  }
}

/* ---------------- Owner DM Image Magic-Byte Validation ---------------- */

/**
 * Validate Owner DM image magic bytes (`PNG`, `JPEG`, `GIF87a`/`GIF89a`, `WebP`).
 * Rejects SVG, HTML, text, and unrecognized formats.
 */
export function detectImageMimeFromMagicBytes(bytes: Uint8Array): DmImageMime | null {
  if (bytes.byteLength < 12) return null;
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return "image/png";
  }
  // JPEG: FF D8 FF
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }
  // GIF: "GIF87a" or "GIF89a"
  if (
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38 &&
    (bytes[4] === 0x37 || bytes[4] === 0x39) &&
    bytes[5] === 0x61
  ) {
    return "image/gif";
  }
  // WebP: "RIFF" .... "WEBP"
  if (
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "image/webp";
  }
  return null;
}

/* ---------------- Key, Pinned-Host, & Monotonic client_seq Persistence ---------------- */

export interface ControlKeyScope {
  readonly origin: string;
  readonly userId: string;
}

export interface StoredControlKeyRecord {
  readonly metadata: OwnerControlKeyMetadata;
  readonly privateKey: CryptoKey;
  readonly publicKey?: CryptoKey;
  readonly wrappedHybridKey?: {
    readonly wrappingKey: CryptoKey;
    readonly iv: Uint8Array<ArrayBuffer>;
    readonly ciphertext: ArrayBuffer;
    readonly publicKey: string;
    readonly loginId: string;
  };
}

export interface CreateControlKeyIfAbsentOptions {
  readonly shouldReplace?: (existing: StoredControlKeyRecord) => boolean;
}

export interface CreateControlKeyIfAbsentResult {
  readonly record: StoredControlKeyRecord;
  readonly created: boolean;
}

export type CommitAccountPinnedHostResult =
  | { readonly kind: "pinned"; readonly identity: PinnedHostIdentity; readonly changed: boolean }
  | {
      readonly kind: "identity_changed";
      readonly existingPin: PinnedHostIdentity;
      readonly reason: "same_generation_key_changed" | "higher_generation_key_changed";
    }
  | { readonly kind: "refused"; readonly reason: "lower_device_generation" };

export type AccountPinCommitDecision =
  | { readonly action: "commit"; readonly identity: PinnedHostIdentity }
  | { readonly action: "noop"; readonly identity: PinnedHostIdentity }
  | {
      readonly action: "identity_changed";
      readonly existingPin: PinnedHostIdentity;
      readonly reason: "same_generation_key_changed" | "higher_generation_key_changed";
    }
  | { readonly action: "refused"; readonly reason: "lower_device_generation" };

export interface ControlKeyStore {
  getControlKey(scope: ControlKeyScope): Promise<StoredControlKeyRecord | null>;
  putControlKey(scope: ControlKeyScope, record: StoredControlKeyRecord): Promise<void>;
  /**
   * Atomically adopt an existing control key for `scope` or persist `candidate` if absent
   * (or if `options.shouldReplace(existing)` returns true). Prevents duplicate registrations
   * when concurrent tabs race to enroll a key.
   */
  createIfAbsent?(
    scope: ControlKeyScope,
    candidate: StoredControlKeyRecord,
    options?: CreateControlKeyIfAbsentOptions,
  ): Promise<CreateControlKeyIfAbsentResult>;
  deleteControlKey(scope: ControlKeyScope): Promise<void>;

  getPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<PinnedHostIdentity | null>;
  putPinnedHost(scope: ControlKeyScope, identity: PinnedHostIdentity): Promise<void>;
  listPinnedHosts(scope: ControlKeyScope): Promise<readonly PinnedHostIdentity[]>;
  deletePinnedHost(scope: ControlKeyScope, deviceId: string): Promise<void>;

  /**
   * Separate store for directory-verified account-trust host pins read only by the stock relay
   * path, keeping legacy agent-DM and secret-reply v1/v2 floors isolated from account pins.
   */
  getAccountPinnedHost?(scope: ControlKeyScope, deviceId: string): Promise<PinnedHostIdentity | null>;
  putAccountPinnedHost?(scope: ControlKeyScope, identity: PinnedHostIdentity): Promise<void>;
  /**
   * Atomically compare `candidate` against BOTH `pinned_hosts` (SAS slot) and `account_pinned_hosts`
   * inside a single transaction/critical section, enforcing highest retained generation across both
   * slots, full hybrid signing + KEM tuple equality (`kemKeyId` + `xwingPk`), and SAS preservation.
   */
  commitAccountPinnedHost?(
    scope: ControlKeyScope,
    candidate: PinnedHostIdentity,
  ): Promise<CommitAccountPinnedHostResult>;
  listAccountPinnedHosts?(scope: ControlKeyScope): Promise<readonly PinnedHostIdentity[]>;
  deleteAccountPinnedHost?(scope: ControlKeyScope, deviceId: string): Promise<void>;

  /** Optional monotonic per-host protocol floor (1 = legacy, 2 = hybrid-PQ). */
  getHostProtocolFloor?(scope: ControlKeyScope, deviceId: string): Promise<PqProtocolFloor>;
  advanceHostProtocolFloor?(scope: ControlKeyScope, deviceId: string, nextFloor: PqProtocolFloor): Promise<PqProtocolFloor>;

  nextClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number>;
  getLastClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number>;

  /**
   * Erase private control keys and per-key sequence counters for `scope` while retaining
   * per-owner public host pins and monotonic protocol floors across sign-out (D5 TOFU continuity).
   */
  clearControlKeyState?(scope: ControlKeyScope): Promise<void>;
  clearScope(scope: ControlKeyScope): Promise<void>;
}

/**
 * Determine the effective protocol floor of a `PinnedHostIdentity` and validate that
 * a floor-2 pin carries verified hybrid-PQ v2 material (never a legacy v1 pin).
 */
export function resolvePinnedHostProtocolFloor(identity: PinnedHostIdentity): PqProtocolFloor {
  const declared = identity.protocolFloor;
  if (declared !== undefined && declared !== PQ_PROTOCOL_FLOOR_LEGACY && declared !== PQ_PROTOCOL_FLOOR_HYBRID_V2) {
    throw new SessionClientError(
      "invalid_request",
      `Invalid pinned host protocolFloor: ${String(declared)}.`,
      400,
    );
  }
  const hasValidPqV2 =
    identity.pqV2 !== undefined &&
    identity.pqV2.v === 2 &&
    identity.pqV2.suite === "ed25519+ml-dsa-65" &&
    identity.pqV2.identityClassicalPk.length > 0 &&
    identity.pqV2.identityMlDsa65Pk.length > 0 &&
    identity.pqV2.hybridFingerprintSha384.length === 96;

  if (declared === PQ_PROTOCOL_FLOOR_HYBRID_V2 || identity.pqV2 !== undefined) {
    if (!hasValidPqV2) {
      throw new SessionClientError(
        "pq_attestation_failed",
        "Cannot store a protocolFloor=2 host pin without verified hybrid-PQ v2 identity material.",
        403,
      );
    }
    if (declared === PQ_PROTOCOL_FLOOR_LEGACY) {
      throw new SessionClientError(
        "protocol_downgrade_refused",
        "Conflicting legacy protocolFloor=1 on a hybrid-PQ v2 host pin.",
        403,
      );
    }
    return PQ_PROTOCOL_FLOOR_HYBRID_V2;
  }
  return PQ_PROTOCOL_FLOOR_LEGACY;
}

function normalizePinnedHostForStorage(identity: PinnedHostIdentity, floor: PqProtocolFloor): PinnedHostIdentity {
  return {
    ...identity,
    protocolFloor: floor,
    legacyPin: floor === PQ_PROTOCOL_FLOOR_LEGACY,
  };
}

function constantTimeAsciiStringsEqual(left: string, right: string): boolean {
  const maxLen = Math.max(left.length, right.length);
  let diff = left.length ^ right.length;
  for (let i = 0; i < maxLen; i += 1) {
    const a = i < left.length ? left.charCodeAt(i) : 0;
    const b = i < right.length ? right.charCodeAt(i) : 0;
    diff |= a ^ b;
  }
  return diff === 0;
}

function normalizeAccountPinnedHostForStorage(identity: PinnedHostIdentity): PinnedHostIdentity {
  const floor = resolvePinnedHostProtocolFloor(identity);
  if (floor !== PQ_PROTOCOL_FLOOR_HYBRID_V2 || !identity.pqV2) {
    throw new SessionClientError(
      "pq_attestation_failed",
      "Account-trust host pins require verified hybrid-PQ v2 identity material.",
      403,
    );
  }
  if (
    !Number.isSafeInteger(identity.deviceGeneration) ||
    identity.deviceGeneration < 1 ||
    identity.pqV2.identityKeyId.trim().length === 0 ||
    identity.pqV2.kemKeyId.trim().length === 0 ||
    identity.pqV2.xwingPk.trim().length === 0
  ) {
    throw new SessionClientError(
      "pq_attestation_failed",
      "Account-trust host pins require non-empty device generation, identityKeyId, kemKeyId, and xwingPk.",
      403,
    );
  }
  return Object.freeze({
    ...identity,
    deviceId: identity.deviceId.trim().toLowerCase(),
    trustSource: "account" as const,
    protocolFloor: PQ_PROTOCOL_FLOOR_HYBRID_V2,
    legacyPin: false,
  });
}

/**
 * Full pinned host identity tuple comparison across classical signing key, hybrid PQ signing
 * key, suite, SHA-384 hybrid fingerprint, `identityKeyId`, AND attested KEM (`kemKeyId` + `xwingPk`).
 */
export function pinnedHostTupleMatches(
  existing: PinnedHostIdentity,
  candidate: PinnedHostIdentity,
): boolean {
  if (!constantTimeAsciiStringsEqual(existing.identityPubEd25519, candidate.identityPubEd25519)) {
    return false;
  }
  if (!existing.pqV2) {
    if (existing.protocolFloor === PQ_PROTOCOL_FLOOR_HYBRID_V2) {
      return false;
    }
    return true;
  }
  if (!candidate.pqV2) {
    return false;
  }
  return (
    existing.pqV2.v === candidate.pqV2.v &&
    existing.pqV2.suite === candidate.pqV2.suite &&
    constantTimeAsciiStringsEqual(existing.pqV2.identityClassicalPk, candidate.pqV2.identityClassicalPk) &&
    constantTimeAsciiStringsEqual(existing.pqV2.identityMlDsa65Pk, candidate.pqV2.identityMlDsa65Pk) &&
    constantTimeAsciiStringsEqual(existing.pqV2.identityKeyId, candidate.pqV2.identityKeyId) &&
    constantTimeAsciiStringsEqual(
      existing.pqV2.hybridFingerprintSha384.toLowerCase(),
      candidate.pqV2.hybridFingerprintSha384.toLowerCase(),
    ) &&
    constantTimeAsciiStringsEqual(existing.pqV2.kemKeyId, candidate.pqV2.kemKeyId) &&
    constantTimeAsciiStringsEqual(existing.pqV2.xwingPk, candidate.pqV2.xwingPk)
  );
}

/**
 * Pure TOFU state machine evaluated inside the atomic compare-and-commit boundary across BOTH
 * `pinned_hosts` (SAS slot) and `account_pinned_hosts`.
 *
 * Invariants enforced:
 * - Computes highest retained generation across BOTH SAS and account slots before any early return.
 * - Compares the full pinned tuple (signing keys + suite + `identityKeyId` + `kemKeyId` + `xwingPk`)
 *   against every retained pin at both same generation and higher generation.
 * - Never overwrites an existing SAS pin; commits only a compatible observation to `account_pinned_hosts`.
 */
export function evaluateAccountPinCommit(params: {
  readonly candidate: PinnedHostIdentity;
  readonly existingSasPin: PinnedHostIdentity | null;
  readonly existingAccountPin: PinnedHostIdentity | null;
}): AccountPinCommitDecision {
  const normalized = normalizeAccountPinnedHostForStorage(params.candidate);
  const effectiveSas =
    params.existingSasPin && params.existingSasPin.trustSource !== "account"
      ? params.existingSasPin
      : null;
  const effectiveAccount =
    params.existingAccountPin ??
    (params.existingSasPin?.trustSource === "account" ? params.existingSasPin : null);

  const highestRetainedGeneration = Math.max(
    effectiveSas?.deviceGeneration ?? 0,
    effectiveAccount?.deviceGeneration ?? 0,
  );
  if (highestRetainedGeneration > 0 && normalized.deviceGeneration < highestRetainedGeneration) {
    return Object.freeze({ action: "refused", reason: "lower_device_generation" });
  }

  if (effectiveSas && !pinnedHostTupleMatches(effectiveSas, normalized)) {
    return Object.freeze({
      action: "identity_changed",
      existingPin: effectiveSas,
      reason:
        normalized.deviceGeneration === effectiveSas.deviceGeneration
          ? "same_generation_key_changed"
          : "higher_generation_key_changed",
    });
  }

  if (effectiveAccount && !pinnedHostTupleMatches(effectiveAccount, normalized)) {
    return Object.freeze({
      action: "identity_changed",
      existingPin: effectiveAccount,
      reason:
        normalized.deviceGeneration === effectiveAccount.deviceGeneration
          ? "same_generation_key_changed"
          : "higher_generation_key_changed",
    });
  }

  if (
    effectiveAccount &&
    normalized.deviceGeneration === effectiveAccount.deviceGeneration &&
    effectiveAccount.protocolFloor === PQ_PROTOCOL_FLOOR_HYBRID_V2 &&
    effectiveAccount.pqV2
  ) {
    return Object.freeze({ action: "noop", identity: effectiveAccount });
  }

  if (
    !effectiveAccount &&
    effectiveSas &&
    normalized.deviceGeneration === effectiveSas.deviceGeneration &&
    effectiveSas.protocolFloor === PQ_PROTOCOL_FLOOR_HYBRID_V2 &&
    effectiveSas.pqV2
  ) {
    return Object.freeze({ action: "noop", identity: effectiveSas });
  }

  const identity: PinnedHostIdentity = Object.freeze({
    ...normalized,
    pinnedAt: effectiveAccount?.pinnedAt ?? normalized.pinnedAt,
  });
  return Object.freeze({ action: "commit", identity });
}

function scopeKey(scope: ControlKeyScope): string {
  return `${scope.origin}::${scope.userId.trim().toLowerCase()}`;
}

function pinnedHostKey(scope: ControlKeyScope, deviceId: string): string {
  return `${scopeKey(scope)}::${deviceId.toLowerCase()}`;
}

function seqKey(scope: ControlKeyScope, deviceId: string, keyId: string): string {
  return `${scopeKey(scope)}::${deviceId.toLowerCase()}::${keyId}`;
}

/**
 * In-memory `ControlKeyStore` for tests and ephemeral runtimes.
 */
export class MemoryControlKeyStore implements ControlKeyStore {
  private readonly controlKeys = new Map<string, StoredControlKeyRecord>();
  private readonly pinnedHosts = new Map<string, PinnedHostIdentity>();
  private readonly accountPinnedHosts = new Map<string, PinnedHostIdentity>();
  private readonly hostFloors = new Map<string, PqProtocolFloor>();
  private readonly seqs = new Map<string, number>();

  async getControlKey(scope: ControlKeyScope): Promise<StoredControlKeyRecord | null> {
    return this.controlKeys.get(scopeKey(scope)) ?? null;
  }

  async putControlKey(scope: ControlKeyScope, record: StoredControlKeyRecord): Promise<void> {
    this.controlKeys.set(scopeKey(scope), record);
  }

  async createIfAbsent(
    scope: ControlKeyScope,
    candidate: StoredControlKeyRecord,
    options?: CreateControlKeyIfAbsentOptions,
  ): Promise<CreateControlKeyIfAbsentResult> {
    const key = scopeKey(scope);
    const existing = this.controlKeys.get(key) ?? null;
    if (existing !== null && !options?.shouldReplace?.(existing)) {
      return { record: existing, created: false };
    }
    this.controlKeys.set(key, candidate);
    return { record: candidate, created: true };
  }

  async deleteControlKey(scope: ControlKeyScope): Promise<void> {
    this.controlKeys.delete(scopeKey(scope));
  }

  async getHostProtocolFloor(scope: ControlKeyScope, deviceId: string): Promise<PqProtocolFloor> {
    const key = pinnedHostKey(scope, deviceId);
    const storedFloor = this.hostFloors.get(key) ?? PQ_PROTOCOL_FLOOR_LEGACY;
    const existingPin = this.pinnedHosts.get(key);
    const pinFloor = existingPin?.protocolFloor === PQ_PROTOCOL_FLOOR_HYBRID_V2 || existingPin?.pqV2 !== undefined
      ? PQ_PROTOCOL_FLOOR_HYBRID_V2
      : PQ_PROTOCOL_FLOOR_LEGACY;
    return storedFloor >= pinFloor ? storedFloor : pinFloor;
  }

  async advanceHostProtocolFloor(
    scope: ControlKeyScope,
    deviceId: string,
    nextFloor: PqProtocolFloor,
  ): Promise<PqProtocolFloor> {
    if (nextFloor !== PQ_PROTOCOL_FLOOR_LEGACY && nextFloor !== PQ_PROTOCOL_FLOOR_HYBRID_V2) {
      throw new SessionClientError("invalid_request", `Invalid protocol floor: ${String(nextFloor)}.`, 400);
    }
    const current = await this.getHostProtocolFloor(scope, deviceId);
    if (nextFloor < current) {
      throw new SessionClientError(
        "protocol_downgrade_refused",
        `Refused downgrade of host "${deviceId}" protocol floor from v${current} to v${nextFloor}.`,
        403,
      );
    }
    const key = pinnedHostKey(scope, deviceId);
    this.hostFloors.set(key, nextFloor);
    return nextFloor;
  }

  async getPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<PinnedHostIdentity | null> {
    return this.pinnedHosts.get(pinnedHostKey(scope, deviceId)) ?? null;
  }

  async putPinnedHost(scope: ControlKeyScope, identity: PinnedHostIdentity): Promise<void> {
    const incomingFloor = resolvePinnedHostProtocolFloor(identity);
    const currentFloor = await this.getHostProtocolFloor(scope, identity.deviceId);
    if (incomingFloor < currentFloor) {
      throw new SessionClientError(
        "protocol_downgrade_refused",
        `Refused pinning legacy v${incomingFloor} identity for host "${identity.deviceId}" already pinned at floor v${currentFloor}.`,
        403,
      );
    }
    const key = pinnedHostKey(scope, identity.deviceId);
    this.hostFloors.set(key, incomingFloor);
    this.pinnedHosts.set(key, normalizePinnedHostForStorage(identity, incomingFloor));
  }

  async listPinnedHosts(scope: ControlKeyScope): Promise<readonly PinnedHostIdentity[]> {
    const prefix = `${scopeKey(scope)}::`;
    const out: PinnedHostIdentity[] = [];
    for (const [k, v] of this.pinnedHosts) {
      if (k.startsWith(prefix)) out.push(v);
    }
    return out;
  }

  async deletePinnedHost(scope: ControlKeyScope, deviceId: string): Promise<void> {
    this.pinnedHosts.delete(pinnedHostKey(scope, deviceId));
  }

  async getAccountPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<PinnedHostIdentity | null> {
    return this.accountPinnedHosts.get(pinnedHostKey(scope, deviceId)) ?? null;
  }

  async commitAccountPinnedHost(
    scope: ControlKeyScope,
    candidate: PinnedHostIdentity,
  ): Promise<CommitAccountPinnedHostResult> {
    const normalized = normalizeAccountPinnedHostForStorage(candidate);
    const key = pinnedHostKey(scope, normalized.deviceId);
    const existingSasPin = this.pinnedHosts.get(key) ?? null;
    const existingAccountPin = this.accountPinnedHosts.get(key) ?? null;
    const decision = evaluateAccountPinCommit({
      candidate: normalized,
      existingSasPin,
      existingAccountPin,
    });
    if (decision.action === "commit") {
      this.accountPinnedHosts.set(key, decision.identity);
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

  async listAccountPinnedHosts(scope: ControlKeyScope): Promise<readonly PinnedHostIdentity[]> {
    const prefix = `${scopeKey(scope)}::`;
    const out: PinnedHostIdentity[] = [];
    for (const [k, v] of this.accountPinnedHosts) {
      if (k.startsWith(prefix)) out.push(v);
    }
    return out;
  }

  async deleteAccountPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<void> {
    this.accountPinnedHosts.delete(pinnedHostKey(scope, deviceId));
  }

  async nextClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number> {
    const key = seqKey(scope, deviceId, keyId);
    const next = (this.seqs.get(key) ?? 0) + 1;
    this.seqs.set(key, next);
    return next;
  }

  async getLastClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number> {
    return this.seqs.get(seqKey(scope, deviceId, keyId)) ?? 0;
  }

  async clearControlKeyState(scope: ControlKeyScope): Promise<void> {
    const sKey = scopeKey(scope);
    const prefix = `${sKey}::`;
    this.controlKeys.delete(sKey);
    for (const key of [...this.seqs.keys()]) {
      if (key.startsWith(prefix)) this.seqs.delete(key);
    }
  }

  async clearScope(scope: ControlKeyScope): Promise<void> {
    const sKey = scopeKey(scope);
    const prefix = `${sKey}::`;
    this.controlKeys.delete(sKey);
    for (const key of [...this.pinnedHosts.keys()]) {
      if (key.startsWith(prefix)) this.pinnedHosts.delete(key);
    }
    for (const key of [...this.accountPinnedHosts.keys()]) {
      if (key.startsWith(prefix)) this.accountPinnedHosts.delete(key);
    }
    for (const key of [...this.hostFloors.keys()]) {
      if (key.startsWith(prefix)) this.hostFloors.delete(key);
    }
    for (const key of [...this.seqs.keys()]) {
      if (key.startsWith(prefix)) this.seqs.delete(key);
    }
  }
}

const IDB_STORE_CONTROL_KEYS = "control_keys";
const IDB_STORE_PINNED_HOSTS = "pinned_hosts";
const IDB_STORE_ACCOUNT_PINNED_HOSTS = "account_pinned_hosts";
const IDB_STORE_CLIENT_SEQS = "client_seqs";
const IDB_STORE_PROTOCOL_FLOORS = "protocol_floors";
const IDB_DB_VERSION = 3;

function idbRequestToPromise<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("IndexedDB request failed."));
  });
}

function idbTransactionComplete(tx: IDBTransaction): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("IndexedDB transaction failed."));
    tx.onabort = () => reject(tx.error ?? new Error("IndexedDB transaction aborted."));
  });
}

/**
 * Browser IndexedDB-backed `ControlKeyStore`.
 * Stores non-extractable `CryptoKey` handles directly via structured clone (NEVER `localStorage`),
 * pinned host identities keyed by `(origin, userId, deviceId)`, and atomic monotonic `client_seq`.
 */
export class IndexedDbControlKeyStore implements ControlKeyStore {
  private readonly dbName: string;
  private readonly factory: IDBFactory | null;
  private dbPromise: Promise<IDBDatabase> | null = null;
  private readonly seqQueues = new Map<string, Promise<unknown>>();
  private readonly accountPinQueues = new Map<string, Promise<unknown>>();

  constructor(options?: { readonly dbName?: string; readonly indexedDB?: IDBFactory | null }) {
    this.dbName = options?.dbName ?? "commonswarm-session-control-v1";
    this.factory = options?.indexedDB !== undefined ? options.indexedDB : (globalThis.indexedDB ?? null);
  }

  private openDb(): Promise<IDBDatabase> {
    if (!this.factory) {
      return Promise.reject(
        new SessionClientError("storage_unavailable", "IndexedDB is unavailable in this environment."),
      );
    }
    if (!this.dbPromise) {
      const factory = this.factory;
      this.dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
        const req = factory.open(this.dbName, IDB_DB_VERSION);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains(IDB_STORE_CONTROL_KEYS)) {
            db.createObjectStore(IDB_STORE_CONTROL_KEYS);
          }
          if (!db.objectStoreNames.contains(IDB_STORE_PINNED_HOSTS)) {
            db.createObjectStore(IDB_STORE_PINNED_HOSTS);
          }
          if (!db.objectStoreNames.contains(IDB_STORE_ACCOUNT_PINNED_HOSTS)) {
            db.createObjectStore(IDB_STORE_ACCOUNT_PINNED_HOSTS);
          }
          if (!db.objectStoreNames.contains(IDB_STORE_CLIENT_SEQS)) {
            db.createObjectStore(IDB_STORE_CLIENT_SEQS);
          }
          if (!db.objectStoreNames.contains(IDB_STORE_PROTOCOL_FLOORS)) {
            db.createObjectStore(IDB_STORE_PROTOCOL_FLOORS);
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => {
          this.dbPromise = null;
          reject(req.error ?? new SessionClientError("storage_unavailable", "Failed to open IndexedDB."));
        };
      });
    }
    return this.dbPromise;
  }

  async getControlKey(scope: ControlKeyScope): Promise<StoredControlKeyRecord | null> {
    const db = await this.openDb();
    const tx = db.transaction(IDB_STORE_CONTROL_KEYS, "readonly");
    const result = await idbRequestToPromise(
      tx.objectStore(IDB_STORE_CONTROL_KEYS).get(scopeKey(scope)) as IDBRequest<StoredControlKeyRecord | undefined>,
    );
    return result ?? null;
  }

  async putControlKey(scope: ControlKeyScope, record: StoredControlKeyRecord): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(IDB_STORE_CONTROL_KEYS, "readwrite");
    tx.objectStore(IDB_STORE_CONTROL_KEYS).put(record, scopeKey(scope));
    await idbTransactionComplete(tx);
  }

  async createIfAbsent(
    scope: ControlKeyScope,
    candidate: StoredControlKeyRecord,
    options?: CreateControlKeyIfAbsentOptions,
  ): Promise<CreateControlKeyIfAbsentResult> {
    const db = await this.openDb();
    const sKey = scopeKey(scope);
    return new Promise<CreateControlKeyIfAbsentResult>((resolve, reject) => {
      const tx = db.transaction(IDB_STORE_CONTROL_KEYS, "readwrite");
      const store = tx.objectStore(IDB_STORE_CONTROL_KEYS);
      let winner: StoredControlKeyRecord = candidate;
      let created = false;
      const getReq = store.get(sKey) as IDBRequest<StoredControlKeyRecord | undefined>;
      getReq.onsuccess = () => {
        const existing = getReq.result ?? null;
        if (existing !== null && !options?.shouldReplace?.(existing)) {
          winner = existing;
          created = false;
          return;
        }
        store.put(candidate, sKey);
        winner = candidate;
        created = true;
      };
      getReq.onerror = () => reject(getReq.error ?? new Error("IndexedDB createIfAbsent get failed."));
      tx.oncomplete = () => resolve({ record: winner, created });
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB createIfAbsent transaction failed."));
      tx.onabort = () => reject(tx.error ?? new Error("IndexedDB createIfAbsent transaction aborted."));
    });
  }

  async deleteControlKey(scope: ControlKeyScope): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(IDB_STORE_CONTROL_KEYS, "readwrite");
    tx.objectStore(IDB_STORE_CONTROL_KEYS).delete(scopeKey(scope));
    await idbTransactionComplete(tx);
  }

  async getHostProtocolFloor(scope: ControlKeyScope, deviceId: string): Promise<PqProtocolFloor> {
    const db = await this.openDb();
    const key = pinnedHostKey(scope, deviceId);
    const tx = db.transaction([IDB_STORE_PROTOCOL_FLOORS, IDB_STORE_PINNED_HOSTS], "readonly");
    const [storedFloor, existingPin] = await Promise.all([
      idbRequestToPromise(
        tx.objectStore(IDB_STORE_PROTOCOL_FLOORS).get(key) as IDBRequest<number | undefined>,
      ),
      idbRequestToPromise(
        tx.objectStore(IDB_STORE_PINNED_HOSTS).get(key) as IDBRequest<PinnedHostIdentity | undefined>,
      ),
    ]);
    const persistedFloor: PqProtocolFloor =
      storedFloor === PQ_PROTOCOL_FLOOR_HYBRID_V2 ? PQ_PROTOCOL_FLOOR_HYBRID_V2 : PQ_PROTOCOL_FLOOR_LEGACY;
    const pinFloor: PqProtocolFloor =
      existingPin?.protocolFloor === PQ_PROTOCOL_FLOOR_HYBRID_V2 || existingPin?.pqV2 !== undefined
        ? PQ_PROTOCOL_FLOOR_HYBRID_V2
        : PQ_PROTOCOL_FLOOR_LEGACY;
    return persistedFloor >= pinFloor ? persistedFloor : pinFloor;
  }

  async advanceHostProtocolFloor(
    scope: ControlKeyScope,
    deviceId: string,
    nextFloor: PqProtocolFloor,
  ): Promise<PqProtocolFloor> {
    if (nextFloor !== PQ_PROTOCOL_FLOOR_LEGACY && nextFloor !== PQ_PROTOCOL_FLOOR_HYBRID_V2) {
      throw new SessionClientError("invalid_request", `Invalid protocol floor: ${String(nextFloor)}.`, 400);
    }
    const current = await this.getHostProtocolFloor(scope, deviceId);
    if (nextFloor < current) {
      throw new SessionClientError(
        "protocol_downgrade_refused",
        `Refused downgrade of host "${deviceId}" protocol floor from v${current} to v${nextFloor}.`,
        403,
      );
    }
    const db = await this.openDb();
    const key = pinnedHostKey(scope, deviceId);
    const tx = db.transaction(IDB_STORE_PROTOCOL_FLOORS, "readwrite");
    tx.objectStore(IDB_STORE_PROTOCOL_FLOORS).put(nextFloor, key);
    await idbTransactionComplete(tx);
    return nextFloor;
  }

  async getPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<PinnedHostIdentity | null> {
    const db = await this.openDb();
    const tx = db.transaction(IDB_STORE_PINNED_HOSTS, "readonly");
    const result = await idbRequestToPromise(
      tx.objectStore(IDB_STORE_PINNED_HOSTS).get(pinnedHostKey(scope, deviceId)) as IDBRequest<
        PinnedHostIdentity | undefined
      >,
    );
    return result ?? null;
  }

  async putPinnedHost(scope: ControlKeyScope, identity: PinnedHostIdentity): Promise<void> {
    const incomingFloor = resolvePinnedHostProtocolFloor(identity);
    const currentFloor = await this.getHostProtocolFloor(scope, identity.deviceId);
    if (incomingFloor < currentFloor) {
      throw new SessionClientError(
        "protocol_downgrade_refused",
        `Refused pinning legacy v${incomingFloor} identity for host "${identity.deviceId}" already pinned at floor v${currentFloor}.`,
        403,
      );
    }
    const db = await this.openDb();
    const key = pinnedHostKey(scope, identity.deviceId);
    const tx = db.transaction([IDB_STORE_PINNED_HOSTS, IDB_STORE_PROTOCOL_FLOORS], "readwrite");
    tx.objectStore(IDB_STORE_PINNED_HOSTS).put(normalizePinnedHostForStorage(identity, incomingFloor), key);
    tx.objectStore(IDB_STORE_PROTOCOL_FLOORS).put(incomingFloor, key);
    await idbTransactionComplete(tx);
  }

  async listPinnedHosts(scope: ControlKeyScope): Promise<readonly PinnedHostIdentity[]> {
    const db = await this.openDb();
    const prefix = `${scopeKey(scope)}::`;
    const tx = db.transaction(IDB_STORE_PINNED_HOSTS, "readonly");
    const store = tx.objectStore(IDB_STORE_PINNED_HOSTS);
    const [keys, values] = await Promise.all([
      idbRequestToPromise(store.getAllKeys() as IDBRequest<IDBValidKey[]>),
      idbRequestToPromise(store.getAll() as IDBRequest<PinnedHostIdentity[]>),
    ]);
    const out: PinnedHostIdentity[] = [];
    for (let i = 0; i < keys.length; i += 1) {
      if (typeof keys[i] === "string" && (keys[i] as string).startsWith(prefix)) {
        out.push(values[i]!);
      }
    }
    return out;
  }

  async deletePinnedHost(scope: ControlKeyScope, deviceId: string): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(IDB_STORE_PINNED_HOSTS, "readwrite");
    tx.objectStore(IDB_STORE_PINNED_HOSTS).delete(pinnedHostKey(scope, deviceId));
    await idbTransactionComplete(tx);
  }

  async getAccountPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<PinnedHostIdentity | null> {
    const db = await this.openDb();
    const tx = db.transaction(IDB_STORE_ACCOUNT_PINNED_HOSTS, "readonly");
    const result = await idbRequestToPromise(
      tx.objectStore(IDB_STORE_ACCOUNT_PINNED_HOSTS).get(pinnedHostKey(scope, deviceId)) as IDBRequest<
        PinnedHostIdentity | undefined
      >,
    );
    return result ?? null;
  }

  commitAccountPinnedHost(
    scope: ControlKeyScope,
    candidate: PinnedHostIdentity,
  ): Promise<CommitAccountPinnedHostResult> {
    const normalized = normalizeAccountPinnedHostForStorage(candidate);
    const key = pinnedHostKey(scope, normalized.deviceId);
    const prev = this.accountPinQueues.get(key) ?? Promise.resolve();
    const run = prev
      .catch(() => {})
      .then(async (): Promise<CommitAccountPinnedHostResult> => {
        const db = await this.openDb();
        return new Promise<CommitAccountPinnedHostResult>((resolve, reject) => {
          const tx = db.transaction(
            [IDB_STORE_PINNED_HOSTS, IDB_STORE_ACCOUNT_PINNED_HOSTS],
            "readwrite",
          );
          const sasStore = tx.objectStore(IDB_STORE_PINNED_HOSTS);
          const accountStore = tx.objectStore(IDB_STORE_ACCOUNT_PINNED_HOSTS);
          let existingSasPin: PinnedHostIdentity | null = null;
          let existingAccountPin: PinnedHostIdentity | null = null;
          let readsDone = 0;
          let settled = false;
          let outcome: CommitAccountPinnedHostResult | null = null;
          let evalError: unknown = null;

          const maybeDecide = () => {
            readsDone += 1;
            if (readsDone < 2 || settled) return;
            try {
              const decision = evaluateAccountPinCommit({
                candidate: normalized,
                existingSasPin,
                existingAccountPin,
              });
              if (decision.action === "commit") {
                accountStore.put(decision.identity, key);
                outcome = Object.freeze({ kind: "pinned", identity: decision.identity, changed: true });
              } else if (decision.action === "noop") {
                outcome = Object.freeze({ kind: "pinned", identity: decision.identity, changed: false });
              } else if (decision.action === "identity_changed") {
                outcome = Object.freeze({
                  kind: "identity_changed",
                  existingPin: decision.existingPin,
                  reason: decision.reason,
                });
              } else {
                outcome = Object.freeze({ kind: "refused", reason: decision.reason });
              }
            } catch (err) {
              evalError = err;
              settled = true;
              try {
                tx.abort();
              } catch {
                // ignore abort errors if transaction already finished
              }
            }
          };

          const sasReq = sasStore.get(key) as IDBRequest<PinnedHostIdentity | undefined>;
          const accountReq = accountStore.get(key) as IDBRequest<PinnedHostIdentity | undefined>;
          sasReq.onsuccess = () => {
            existingSasPin = sasReq.result ?? null;
            maybeDecide();
          };
          accountReq.onsuccess = () => {
            existingAccountPin = accountReq.result ?? null;
            maybeDecide();
          };
          sasReq.onerror = () => {
            if (!settled) {
              settled = true;
              reject(sasReq.error ?? new Error("IndexedDB getPinnedHost failed inside account-pin commit."));
            }
          };
          accountReq.onerror = () => {
            if (!settled) {
              settled = true;
              reject(accountReq.error ?? new Error("IndexedDB getAccountPinnedHost failed inside account-pin commit."));
            }
          };
          tx.oncomplete = () => {
            if (settled) return;
            settled = true;
            if (!outcome) {
              reject(new Error("IndexedDB commitAccountPinnedHost completed without a decision."));
              return;
            }
            resolve(outcome);
          };
          tx.onerror = () => {
            if (settled) return;
            settled = true;
            reject(evalError ?? tx.error ?? new Error("IndexedDB commitAccountPinnedHost failed."));
          };
          tx.onabort = () => {
            if (settled) return;
            settled = true;
            reject(evalError ?? tx.error ?? new Error("IndexedDB commitAccountPinnedHost aborted."));
          };
        });
      });

    this.accountPinQueues.set(key, run);
    void run.finally(() => {
      if (this.accountPinQueues.get(key) === run) {
        this.accountPinQueues.delete(key);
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

  async listAccountPinnedHosts(scope: ControlKeyScope): Promise<readonly PinnedHostIdentity[]> {
    const db = await this.openDb();
    const prefix = `${scopeKey(scope)}::`;
    const tx = db.transaction(IDB_STORE_ACCOUNT_PINNED_HOSTS, "readonly");
    const store = tx.objectStore(IDB_STORE_ACCOUNT_PINNED_HOSTS);
    const [keys, values] = await Promise.all([
      idbRequestToPromise(store.getAllKeys() as IDBRequest<IDBValidKey[]>),
      idbRequestToPromise(store.getAll() as IDBRequest<PinnedHostIdentity[]>),
    ]);
    const out: PinnedHostIdentity[] = [];
    for (let i = 0; i < keys.length; i += 1) {
      if (typeof keys[i] === "string" && (keys[i] as string).startsWith(prefix)) {
        out.push(values[i]!);
      }
    }
    return out;
  }

  async deleteAccountPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(IDB_STORE_ACCOUNT_PINNED_HOSTS, "readwrite");
    tx.objectStore(IDB_STORE_ACCOUNT_PINNED_HOSTS).delete(pinnedHostKey(scope, deviceId));
    await idbTransactionComplete(tx);
  }

  nextClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number> {
    const key = seqKey(scope, deviceId, keyId);
    const prior = this.seqQueues.get(key) ?? Promise.resolve();
    const run = prior
      .catch(() => {})
      .then(async () => {
        const db = await this.openDb();
        return new Promise<number>((resolve, reject) => {
          const tx = db.transaction(IDB_STORE_CLIENT_SEQS, "readwrite");
          const store = tx.objectStore(IDB_STORE_CLIENT_SEQS);
          let nextValue = 1;
          const getReq = store.get(key) as IDBRequest<number | undefined>;
          getReq.onsuccess = () => {
            const current = getReq.result;
            nextValue =
              (typeof current === "number" && Number.isSafeInteger(current) && current >= 0 ? current : 0) + 1;
            store.put(nextValue, key);
          };
          getReq.onerror = () => reject(getReq.error ?? new Error("IndexedDB get failed."));
          tx.oncomplete = () => resolve(nextValue);
          tx.onerror = () => reject(tx.error ?? new Error("IndexedDB transaction failed."));
          tx.onabort = () => reject(tx.error ?? new Error("IndexedDB transaction aborted."));
        });
      });
    this.seqQueues.set(key, run);
    void run.finally(() => {
      if (this.seqQueues.get(key) === run) {
        this.seqQueues.delete(key);
      }
    });
    return run;
  }

  async getLastClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number> {
    const db = await this.openDb();
    const tx = db.transaction(IDB_STORE_CLIENT_SEQS, "readonly");
    const current = await idbRequestToPromise(
      tx.objectStore(IDB_STORE_CLIENT_SEQS).get(seqKey(scope, deviceId, keyId)) as IDBRequest<number | undefined>,
    );
    return typeof current === "number" && Number.isSafeInteger(current) && current >= 0 ? current : 0;
  }

  async clearControlKeyState(scope: ControlKeyScope): Promise<void> {
    const db = await this.openDb();
    const sKey = scopeKey(scope);
    const prefix = `${sKey}::`;
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction([IDB_STORE_CONTROL_KEYS, IDB_STORE_CLIENT_SEQS], "readwrite");
      tx.objectStore(IDB_STORE_CONTROL_KEYS).delete(sKey);

      const seqStore = tx.objectStore(IDB_STORE_CLIENT_SEQS);
      const seqKeysReq = seqStore.getAllKeys() as IDBRequest<IDBValidKey[]>;
      seqKeysReq.onsuccess = () => {
        for (const k of seqKeysReq.result) {
          if (typeof k === "string" && k.startsWith(prefix)) {
            seqStore.delete(k);
          }
        }
      };

      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB clearControlKeyState transaction failed."));
      tx.onabort = () => reject(tx.error ?? new Error("IndexedDB clearControlKeyState transaction aborted."));
    });
  }

  async clearScope(scope: ControlKeyScope): Promise<void> {
    const db = await this.openDb();
    const sKey = scopeKey(scope);
    const prefix = `${sKey}::`;
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(
        [
          IDB_STORE_CONTROL_KEYS,
          IDB_STORE_PINNED_HOSTS,
          IDB_STORE_ACCOUNT_PINNED_HOSTS,
          IDB_STORE_CLIENT_SEQS,
          IDB_STORE_PROTOCOL_FLOORS,
        ],
        "readwrite",
      );
      tx.objectStore(IDB_STORE_CONTROL_KEYS).delete(sKey);

      const pinnedStore = tx.objectStore(IDB_STORE_PINNED_HOSTS);
      const pinnedKeysReq = pinnedStore.getAllKeys() as IDBRequest<IDBValidKey[]>;
      pinnedKeysReq.onsuccess = () => {
        for (const k of pinnedKeysReq.result) {
          if (typeof k === "string" && k.startsWith(prefix)) {
            pinnedStore.delete(k);
          }
        }
      };

      const accountPinnedStore = tx.objectStore(IDB_STORE_ACCOUNT_PINNED_HOSTS);
      const accountPinnedKeysReq = accountPinnedStore.getAllKeys() as IDBRequest<IDBValidKey[]>;
      accountPinnedKeysReq.onsuccess = () => {
        for (const k of accountPinnedKeysReq.result) {
          if (typeof k === "string" && k.startsWith(prefix)) {
            accountPinnedStore.delete(k);
          }
        }
      };

      const floorStore = tx.objectStore(IDB_STORE_PROTOCOL_FLOORS);
      const floorKeysReq = floorStore.getAllKeys() as IDBRequest<IDBValidKey[]>;
      floorKeysReq.onsuccess = () => {
        for (const k of floorKeysReq.result) {
          if (typeof k === "string" && k.startsWith(prefix)) {
            floorStore.delete(k);
          }
        }
      };

      const seqStore = tx.objectStore(IDB_STORE_CLIENT_SEQS);
      const seqKeysReq = seqStore.getAllKeys() as IDBRequest<IDBValidKey[]>;
      seqKeysReq.onsuccess = () => {
        for (const k of seqKeysReq.result) {
          if (typeof k === "string" && k.startsWith(prefix)) {
            seqStore.delete(k);
          }
        }
      };

      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB clearScope transaction failed."));
      tx.onabort = () => reject(tx.error ?? new Error("IndexedDB clearScope transaction aborted."));
    });
  }

  async close(): Promise<void> {
    if (!this.dbPromise) return;
    const db = await this.dbPromise.catch(() => null);
    this.dbPromise = null;
    db?.close();
  }
}
