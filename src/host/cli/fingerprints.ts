/**
 * Byte-derived SHA-256 and Short Authentication String (SAS) fingerprints for
 * host Ed25519 identities and ECDSA P-256 owner control keys.
 *
 * Security invariant: NEVER trust a caller-supplied or cloud-supplied fingerprint
 * string. Always decode raw public key bytes (Ed25519 32-byte raw or P-256
 * 65-byte uncompressed SEC1 / DER SPKI -> 65-byte uncompressed SEC1) and derive
 * both full 64-hex SHA-256 and 8x4-hex-group SAS directly from those bytes.
 */
import { createPublicKey, timingSafeEqual } from "node:crypto";
import type { CloudOwnerControlKeyRecord } from "../../cloud/host-control-plane.js";
import {
  BrokerCryptoError,
  computeKeyFingerprints,
  decodeRawEd25519PublicKey,
  decodeRawP256PublicKey,
  encodeRawP256PublicKey,
} from "../broker/crypto.js";

export interface DerivedKeyFingerprint {
  readonly fingerprintSha256: string;
  readonly sasFingerprint: string;
  readonly canonicalPublicKey: string;
}

const SAS_RE = /^[0-9a-f]{4}(?::[0-9a-f]{4}){7}$/;

function decodeFlexibleBase64(input: string): Buffer | null {
  const trimmed = input.trim();
  if (trimmed.length === 0) return null;
  if (/^[A-Za-z0-9_-]+$/.test(trimmed)) {
    const buf = Buffer.from(trimmed, "base64url");
    if (buf.toString("base64url") === trimmed) return buf;
    return null;
  }
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed) && trimmed.length % 4 === 0) {
    const buf = Buffer.from(trimmed, "base64");
    if (buf.toString("base64") === trimmed) return buf;
    return null;
  }
  return null;
}

/**
 * Derive host identity fingerprints strictly from raw 32-byte Ed25519 public key bytes.
 */
export function deriveHostIdentityFingerprints(identityPubEd25519: string): DerivedKeyFingerprint {
  // Validates canonical 32-byte base64url Ed25519 public key.
  decodeRawEd25519PublicKey(identityPubEd25519);
  const rawBytes = Buffer.from(identityPubEd25519, "base64url");
  const { fingerprintSha256, sasFingerprint } = computeKeyFingerprints(rawBytes);
  return {
    fingerprintSha256,
    sasFingerprint,
    canonicalPublicKey: identityPubEd25519,
  };
}

/**
 * Derive ECDSA P-256 control-key fingerprints strictly from raw public key bytes.
 *
 * Accepts:
 * - Uncompressed 65-byte SEC1 (`0x04 || X(32) || Y(32)`) encoded as base64url or base64
 * - SubjectPublicKeyInfo (DER SPKI) encoded as PEM, base64, or base64url
 *
 * Normalizes every accepted form into canonical unpadded base64url 65-byte uncompressed
 * SEC1 before hashing so fingerprints match Host Broker, Postgres, Web, Desktop, and Mobile
 * byte-for-byte.
 */
export function deriveP256ControlKeyFingerprints(publicKeyP256: string): DerivedKeyFingerprint {
  const trimmed = publicKeyP256.trim();
  if (trimmed.length === 0) {
    throw new BrokerCryptoError("invalid_p256_pubkey", "P-256 public key is empty.", 400);
  }

  let canonicalPublicKey: string;
  if (trimmed.startsWith("-----BEGIN PUBLIC KEY-----")) {
    let keyObj;
    try {
      keyObj = createPublicKey({ key: trimmed, format: "pem", type: "spki" });
    } catch {
      throw new BrokerCryptoError("invalid_p256_pubkey", "Failed to parse PEM SPKI P-256 public key.", 400);
    }
    if (keyObj.asymmetricKeyType !== "ec" || keyObj.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
      throw new BrokerCryptoError("invalid_p256_pubkey", "SPKI key is not an ECDSA P-256 public key.", 400);
    }
    canonicalPublicKey = encodeRawP256PublicKey(keyObj);
  } else {
    const decoded = decodeFlexibleBase64(trimmed);
    if (!decoded) {
      throw new BrokerCryptoError("invalid_p256_pubkey", "P-256 public key must be valid base64url, base64, or PEM SPKI.", 400);
    }
    if (decoded.length === 65 && decoded[0] === 0x04) {
      const candidateB64u = decoded.toString("base64url");
      // Cryptographically validates the point lies on P-256.
      const keyObj = decodeRawP256PublicKey(candidateB64u);
      canonicalPublicKey = encodeRawP256PublicKey(keyObj);
    } else {
      // Try DER SubjectPublicKeyInfo (typically 91 bytes for uncompressed P-256).
      let keyObj;
      try {
        keyObj = createPublicKey({ key: decoded, format: "der", type: "spki" });
      } catch {
        throw new BrokerCryptoError(
          "invalid_p256_pubkey",
          "ECDSA P-256 public key must be 65-byte uncompressed SEC1 or DER SPKI.",
          400,
        );
      }
      if (keyObj.asymmetricKeyType !== "ec" || keyObj.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
        throw new BrokerCryptoError("invalid_p256_pubkey", "SPKI key is not an ECDSA P-256 public key.", 400);
      }
      canonicalPublicKey = encodeRawP256PublicKey(keyObj);
    }
  }

  const rawBytes = Buffer.from(canonicalPublicKey, "base64url");
  const { fingerprintSha256, sasFingerprint } = computeKeyFingerprints(rawBytes);
  return {
    fingerprintSha256,
    sasFingerprint,
    canonicalPublicKey,
  };
}

/**
 * Re-derive the fingerprint of a cloud-returned `owner_control_keys` record strictly
 * from its raw P-256 public key bytes. Throws if the cloud-reported fingerprint disagrees.
 */
export function verifyCloudControlKeyFingerprint(
  cloudKey: Pick<CloudOwnerControlKeyRecord, "key_id" | "public_key_p256" | "fingerprint_sha256">,
): DerivedKeyFingerprint {
  const derived = deriveP256ControlKeyFingerprints(cloudKey.public_key_p256);
  const reported = cloudKey.fingerprint_sha256.trim().toLowerCase();
  const a = Buffer.from(derived.fingerprintSha256, "utf8");
  const b = Buffer.from(reported, "utf8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    throw new BrokerCryptoError(
      "cloud_fingerprint_mismatch",
      `Control key ${cloudKey.key_id} cloud fingerprint does not match raw P-256 public key bytes; refusing untrusted key.`,
      403,
    );
  }
  return derived;
}

export function normalizeSasFingerprint(raw: string): string | null {
  const normalized = raw.trim().toLowerCase().replaceAll("-", ":").replace(/\s+/g, "");
  return SAS_RE.test(normalized) ? normalized : null;
}

export function sasFingerprintsEqual(left: string, right: string): boolean {
  const a = normalizeSasFingerprint(left);
  const b = normalizeSasFingerprint(right);
  if (a === null || b === null) return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
}

export function formatTwoWaySasComparison(params: {
  readonly hostLabel: string;
  readonly hostDeviceId: string;
  readonly hostSas: string;
  readonly hostSha256: string;
  readonly keyLabel: string;
  readonly keyId: string;
  readonly clientKind: string;
  readonly clientSas: string;
  readonly clientSha256: string;
}): string {
  const lines = [
    "Two-way SAS verification (confirm both match on your client device):",
    `  Host   (${params.hostLabel} · ${params.hostDeviceId}):`,
    `    SAS:    ${params.hostSas}`,
    `    SHA256: ${params.hostSha256}`,
    `  Client (${params.keyLabel} · ${params.clientKind} · ${params.keyId}):`,
    `    SAS:    ${params.clientSas}`,
    `    SHA256: ${params.clientSha256}`,
  ];
  return lines.join("\n");
}
