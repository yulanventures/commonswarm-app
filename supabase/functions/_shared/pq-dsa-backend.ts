/**
 * Production ML-DSA-65 backend for Supabase Edge Functions (`relay-auth` and `command`).
 *
 * Pinned to exact `npm:@noble/post-quantum@0.7.0/ml-dsa.js` via the Edge function import
 * maps and `deno.lock` integrity pins (matching root `package.json` / `package-lock.json`).
 *
 * Security invariants:
 * - Strict exact-size enforcement for ML-DSA-65 public keys (1952 bytes), secret keys
 *   (4032 bytes), and signatures (3309 bytes).
 * - Fails closed (`pq_dsa_backend_unavailable` / `false`) if the ML-DSA-65 implementation
 *   is missing, tampered, returns an invalid output length, or throws.
 * - Never exposes raw secret key bytes in error messages or logs.
 */
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
  PQ_ML_DSA_65_SECRET_KEY_BYTES,
  PQ_ML_DSA_65_SIGNATURE_BYTES,
  type PqDsa65Backend,
} from "./pq-authority.ts";

export const EDGE_PQ_DSA_PACKAGE_PIN = "@noble/post-quantum@0.7.0" as const;

export interface MlDsa65ImplementationLike {
  readonly sign?: (message: Uint8Array, secretKey: Uint8Array) => Uint8Array;
  readonly verify?: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean;
  readonly getPublicKey?: (secretKey: Uint8Array) => Uint8Array;
}

function copyBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  out.set(bytes);
  return out;
}

/**
 * Wrap an ML-DSA-65 implementation in a strict fail-closed `PqDsa65Backend`.
 * Rejects missing/tampered implementations, malformed key/signature sizes, and exceptions.
 */
export function createEdgePqDsa65Backend(
  impl: MlDsa65ImplementationLike | null | undefined = ml_dsa65,
): PqDsa65Backend {
  if (
    !impl ||
    typeof impl.sign !== "function" ||
    typeof impl.verify !== "function"
  ) {
    throw new Error("pq_dsa_backend_unavailable: ML-DSA-65 sign/verify implementation is unavailable.");
  }

  const signImpl = impl.sign;
  const verifyImpl = impl.verify;
  const getPublicKeyImpl = typeof impl.getPublicKey === "function" ? impl.getPublicKey : undefined;

  return Object.freeze({
    sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array<ArrayBuffer> {
      if (!(message instanceof Uint8Array)) {
        throw new Error("pq_dsa_backend_invalid_input: message must be a Uint8Array.");
      }
      if (!(secretKey instanceof Uint8Array) || secretKey.byteLength !== PQ_ML_DSA_65_SECRET_KEY_BYTES) {
        throw new Error("pq_dsa_backend_invalid_secret_key: ML-DSA-65 secret key must be 4032 bytes.");
      }
      const sig = signImpl(message, secretKey);
      if (!(sig instanceof Uint8Array) || sig.byteLength !== PQ_ML_DSA_65_SIGNATURE_BYTES) {
        throw new Error("pq_dsa_backend_unavailable: ML-DSA-65 sign produced an invalid signature size.");
      }
      return copyBytes(sig);
    },

    verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
      if (
        !(signature instanceof Uint8Array) ||
        signature.byteLength !== PQ_ML_DSA_65_SIGNATURE_BYTES ||
        !(message instanceof Uint8Array) ||
        !(publicKey instanceof Uint8Array) ||
        publicKey.byteLength !== PQ_ML_DSA_65_PUBLIC_KEY_BYTES
      ) {
        return false;
      }
      try {
        return verifyImpl(signature, message, publicKey) === true;
      } catch {
        return false;
      }
    },

    ...(getPublicKeyImpl
      ? {
          getPublicKey(secretKey: Uint8Array): Uint8Array<ArrayBuffer> {
            if (!(secretKey instanceof Uint8Array) || secretKey.byteLength !== PQ_ML_DSA_65_SECRET_KEY_BYTES) {
              throw new Error("pq_dsa_backend_invalid_secret_key: ML-DSA-65 secret key must be 4032 bytes.");
            }
            const pk = getPublicKeyImpl(secretKey);
            if (!(pk instanceof Uint8Array) || pk.byteLength !== PQ_ML_DSA_65_PUBLIC_KEY_BYTES) {
              throw new Error("pq_dsa_backend_unavailable: ML-DSA-65 getPublicKey produced an invalid public key size.");
            }
            return copyBytes(pk);
          },
        }
      : {}),
  });
}

let cachedDefaultBackend: PqDsa65Backend | null = null;

/**
 * Return the singleton production Edge ML-DSA-65 backend backed by pinned
 * `npm:@noble/post-quantum@0.7.0/ml-dsa.js`. Fails closed if unavailable.
 */
export function getEdgePqDsa65Backend(): PqDsa65Backend {
  if (cachedDefaultBackend === null) {
    cachedDefaultBackend = createEdgePqDsa65Backend(ml_dsa65);
  }
  return cachedDefaultBackend;
}
