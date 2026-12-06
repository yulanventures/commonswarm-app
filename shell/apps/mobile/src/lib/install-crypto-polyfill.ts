/**
 * Installs OS-CSPRNG-backed WebCrypto primitives (`crypto.getRandomValues`,
 * `crypto.randomUUID`, and `crypto.subtle.digest("SHA-256", ...)`) on React Native
 * Hermes runtimes where WebCrypto is absent.
 *
 * Security invariants:
 * - Strictly backed by native `CommonSwarmControlKey.getRandomBytes`
 *   (`SecRandomCopyBytes` on iOS, `java.security.SecureRandom` on Android).
 * - NEVER falls back to `Math.random()`. Fails closed if native CSPRNG is absent.
 * - Preserves any existing WebCrypto implementation (e.g. Node or browser).
 */
import { requireOptionalNativeModule } from "expo";
import {
  COMMONSWARM_CONTROL_KEY_MODULE_NAME,
  sha256BytesSync,
} from "../../modules/commonswarm-control-key/index.ts";

interface NativeRandomBytesModule {
  getRandomBytes?: (count: number) => string;
}

const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function decodeBase64(encoded: string): Uint8Array {
  const clean = encoded.replace(/[\r\n\s]/g, "");
  let pad = 0;
  if (clean.endsWith("==")) pad = 2;
  else if (clean.endsWith("=")) pad = 1;
  const outLen = Math.floor((clean.length * 3) / 4) - pad;
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const a = BASE64_ALPHABET.indexOf(clean[i]!);
    const b = BASE64_ALPHABET.indexOf(clean[i + 1]!);
    const c = clean[i + 2] === "=" ? 0 : BASE64_ALPHABET.indexOf(clean[i + 2]!);
    const d = clean[i + 3] === "=" ? 0 : BASE64_ALPHABET.indexOf(clean[i + 3]!);
    if (a < 0 || b < 0 || c < 0 || d < 0) {
      throw new Error("Invalid base64 payload from native CSPRNG.");
    }
    const triple = (a << 18) | (b << 12) | (c << 6) | d;
    if (outIdx < outLen) out[outIdx++] = (triple >> 16) & 0xff;
    if (outIdx < outLen) out[outIdx++] = (triple >> 8) & 0xff;
    if (outIdx < outLen) out[outIdx++] = triple & 0xff;
  }
  return out;
}

function getNativeRandomBytes(count: number): Uint8Array {
  const mod = requireOptionalNativeModule<NativeRandomBytesModule>(
    COMMONSWARM_CONTROL_KEY_MODULE_NAME,
  );
  if (!mod || typeof mod.getRandomBytes !== "function") {
    throw new Error("OS CSPRNG (CommonSwarmControlKey.getRandomBytes) is unavailable.");
  }
  const bytes = decodeBase64(mod.getRandomBytes(count));
  if (bytes.byteLength !== count) {
    throw new Error("OS CSPRNG returned unexpected byte length.");
  }
  return bytes;
}

function toHex(byte: number): string {
  return byte.toString(16).padStart(2, "0");
}

function formatUuidV4(bytes: Uint8Array): string {
  const b = new Uint8Array(bytes);
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const hex = Array.from(b, toHex).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

export function installMobileCryptoPolyfill(): void {
  const g = globalThis as unknown as { crypto?: Record<string, unknown> };
  const existing = (g.crypto ?? {}) as Record<string, unknown>;
  const target: Record<string, unknown> = g.crypto ? existing : {};

  if (typeof target.getRandomValues !== "function") {
    target.getRandomValues = <T extends ArrayBufferView>(typedArray: T): T => {
      if (!typedArray || typeof typedArray.byteLength !== "number") {
        throw new TypeError("Expected an ArrayBufferView.");
      }
      if (typedArray.byteLength === 0) return typedArray;
      const random = getNativeRandomBytes(typedArray.byteLength);
      const view = new Uint8Array(typedArray.buffer, typedArray.byteOffset, typedArray.byteLength);
      view.set(random);
      return typedArray;
    };
  }

  if (typeof target.randomUUID !== "function") {
    target.randomUUID = (): string => {
      const bytes = new Uint8Array(16);
      (target.getRandomValues as (arr: Uint8Array) => Uint8Array)(bytes);
      return formatUuidV4(bytes);
    };
  }

  const existingSubtle = target.subtle as Record<string, unknown> | undefined;
  if (!existingSubtle || typeof existingSubtle.digest !== "function") {
    target.subtle = {
      ...(existingSubtle ?? {}),
      async digest(algorithm: string | { readonly name: string }, data: ArrayBuffer | ArrayBufferView): Promise<ArrayBuffer> {
        const algName = (typeof algorithm === "string" ? algorithm : algorithm?.name ?? "").toUpperCase();
        if (algName !== "SHA-256") {
          throw new Error(`Unsupported mobile subtle.digest algorithm: ${algName}`);
        }
        const bytes =
          data instanceof ArrayBuffer
            ? new Uint8Array(data)
            : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
        const digest = sha256BytesSync(bytes);
        const ab = new ArrayBuffer(digest.byteLength);
        new Uint8Array(ab).set(digest);
        return ab;
      },
    };
  }

  if (!g.crypto) {
    g.crypto = target;
  }

  // React Native Hermes Blob lacks `.text()` and `.arrayBuffer()`; polyfill both
  // via `FileReader` (`readAsText` and `readAsDataURL`) so WorkspaceController Brain
  // reading and Files inline text verification work identically on iOS and Android.
  if (typeof Blob !== "undefined" && Blob.prototype) {
    const proto = Blob.prototype as unknown as {
      text?: () => Promise<string>;
      arrayBuffer?: () => Promise<ArrayBuffer>;
    };
    if (typeof proto.text !== "function") {
      proto.text = function (this: Blob): Promise<string> {
        return new Promise<string>((resolve, reject) => {
          const reader = new FileReader();
          reader.onerror = () => reject(reader.error ?? new Error("Failed to read Blob as text."));
          reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
          reader.readAsText(this);
        });
      };
    }
    if (typeof proto.arrayBuffer !== "function") {
      proto.arrayBuffer = function (this: Blob): Promise<ArrayBuffer> {
        return new Promise<ArrayBuffer>((resolve, reject) => {
          const reader = new FileReader();
          reader.onerror = () =>
            reject(reader.error ?? new Error("Failed to read Blob as ArrayBuffer."));
          reader.onload = () => {
            if (typeof reader.result !== "string") {
              resolve(new ArrayBuffer(0));
              return;
            }
            const commaIdx = reader.result.indexOf(",");
            const b64 = commaIdx >= 0 ? reader.result.slice(commaIdx + 1) : reader.result;
            const bytes = decodeBase64(b64);
            const ab = new ArrayBuffer(bytes.byteLength);
            new Uint8Array(ab).set(bytes);
            resolve(ab);
          };
          reader.readAsDataURL(this);
        });
      };
    }
  }
}
