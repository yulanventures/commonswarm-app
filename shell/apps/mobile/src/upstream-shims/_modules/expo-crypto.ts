/**
 * OS-CSPRNG-backed shim for `expo-crypto` using `globalThis.crypto` installed by
 * `installMobileCryptoPolyfill()` (backed by `CommonSwarmControlKey.getRandomBytes`).
 */
export enum CryptoDigestAlgorithm {
  SHA256 = "SHA-256",
  SHA384 = "SHA-384",
  SHA512 = "SHA-512",
}

export enum CryptoEncoding {
  HEX = "hex",
  BASE64 = "base64",
}

export function randomUUID(): string {
  return globalThis.crypto.randomUUID();
}

export function getRandomBytes(byteCount: number): Uint8Array {
  const bytes = new Uint8Array(byteCount);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export async function getRandomBytesAsync(byteCount: number): Promise<Uint8Array> {
  return getRandomBytes(byteCount);
}

export function getRandomValues<T extends ArrayBufferView<ArrayBuffer>>(array: T): T {
  return globalThis.crypto.getRandomValues(array);
}

export async function digest(
  algorithm: CryptoDigestAlgorithm | string,
  data: BufferSource,
): Promise<ArrayBuffer> {
  return globalThis.crypto.subtle.digest(algorithm, data);
}

export async function digestStringAsync(
  algorithm: CryptoDigestAlgorithm | string,
  data: string,
  options?: { readonly encoding?: CryptoEncoding | string },
): Promise<string> {
  const encoded = new TextEncoder().encode(data);
  const hashBuf = await globalThis.crypto.subtle.digest(algorithm, encoded);
  const bytes = new Uint8Array(hashBuf);
  if (options?.encoding === CryptoEncoding.BASE64) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 1) {
      bin += String.fromCharCode(bytes[i]!);
    }
    return btoa(bin);
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
