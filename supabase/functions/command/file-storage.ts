import { createHash } from "node:crypto";
import {
  FILE_BUCKET,
  isStagedStoragePath,
  type StagedAttachmentStorage,
} from "./file-artifacts.ts";

export interface SupabaseFileStorageConfig {
  supabaseUrl: string;
  serviceKey: string;
  fetchImpl?: typeof fetch;
}

/**
 * Storage adapter for workspace file artifacts and private staged channel attachments (§7).
 * Raw REST with the service role key: the bucket is service-role-only (★R12), so every signed
 * URL is minted here and nowhere else.
 *
 * Security invariants:
 * - `signUpload` always sends `x-upsert: false` (★R3) for exact-path, non-overwriting grants.
 * - `signDownload` hard-refuses any `staged/%` path before making any Storage API request.
 * - `verifyObject` checks metadata size and streams immutable bytes in O(1) memory, cancelling
 *   the stream without awaiting on overflow (including absent or understated Content-Length)
 *   while computing the authoritative server-side SHA-256 digest.
 * - `copyObject` only copies from `staged/%` into a non-staged live workspace path.
 */
export function createSupabaseFileStorage(
  config: SupabaseFileStorageConfig,
): StagedAttachmentStorage {
  const fetchFn = config.fetchImpl ?? fetch;
  const { serviceKey } = config;
  const headers = {
    authorization: `Bearer ${serviceKey}`,
    apikey: serviceKey,
    "content-type": "application/json",
  };
  const base = `${config.supabaseUrl}/storage/v1`;

  return {
    async signUpload(path) {
      // No upsert field: storage defaults to upsert OFF, which is load-bearing
      // (★R3) — a second PUT to a committed or staged path must be refused.
      const response = await fetchFn(
        `${base}/object/upload/sign/${FILE_BUCKET}/${path}`,
        {
          method: "POST",
          headers: { ...headers, "x-upsert": "false" },
          body: "{}",
        },
      );
      if (!response.ok) {
        throw new Error(`storage upload sign failed: ${response.status}`);
      }
      const data = await response.json() as { url?: string };
      if (typeof data.url !== "string") {
        throw new Error("storage upload sign returned no url");
      }
      const relative = `/storage/v1${data.url}`;
      const token =
        new URL(relative, "http://relative.invalid").searchParams.get("token") ??
          "";
      return { path: relative, token };
    },

    async objectSize(path) {
      /* NOT a HEAD reading content-length (hosted CDN compression strips content-length).
       * The info endpoint's JSON `size` comes from object metadata, not transport. */
      const response = await fetchFn(
        `${base}/object/info/authenticated/${FILE_BUCKET}/${path}`,
        { headers },
      );
      if (!response.ok) return null;
      const info = await response.json().catch(() => null);
      const size = info && typeof info.size === "number" ? info.size : Number.NaN;
      return Number.isFinite(size) && size >= 0 ? size : null;
    },

    async verifyObject(path, maxBytes) {
      // Check object metadata first so an absent or oversize object fails before streaming bytes.
      const infoResponse = await fetchFn(
        `${base}/object/info/authenticated/${FILE_BUCKET}/${path}`,
        { headers, signal: AbortSignal.timeout(5_000) },
      );
      if (!infoResponse.ok) return { ok: false, reason: "missing" };
      const info = await infoResponse.json().catch(() => null);
      const metaSize = info && typeof info.size === "number" ? info.size : Number.NaN;
      if (!Number.isFinite(metaSize) || metaSize < 0) {
        return { ok: false, reason: "missing" };
      }
      if (metaSize > maxBytes) {
        return { ok: false, reason: "too_large", measured: metaSize };
      }

      // Stream immutable object bytes in O(1) memory to enforce real byte cap and compute
      // the authoritative server-side SHA-256 before promotion.
      const downloadResponse = await fetchFn(
        `${base}/object/authenticated/${FILE_BUCKET}/${path}`,
        {
          headers: {
            authorization: `Bearer ${serviceKey}`,
            apikey: serviceKey,
            "accept-encoding": "identity",
          },
          signal: AbortSignal.timeout(15_000),
        },
      );
      if (!downloadResponse.ok) {
        void downloadResponse.body?.cancel().catch(() => {});
        return { ok: false, reason: "missing" };
      }
      const clHeader = downloadResponse.headers.get("content-length");
      if (clHeader !== null && clHeader.trim() !== "") {
        const declared = Number(clHeader);
        if (Number.isFinite(declared) && declared > maxBytes) {
          void downloadResponse.body?.cancel().catch(() => {});
          return { ok: false, reason: "too_large", measured: declared };
        }
      }
      const body = downloadResponse.body;
      if (!body) {
        return { ok: false, reason: "missing" };
      }
      const reader = body.getReader();
      const hasher = createHash("sha256");
      let received = 0;
      let cancelled = false;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;
          received += value.byteLength;
          if (received > maxBytes) {
            cancelled = true;
            // Invoke cancel without awaiting so a slow/hung producer cannot block overflow refusal.
            void reader.cancel().catch(() => {});
            return { ok: false, reason: "too_large", measured: received };
          }
          hasher.update(value);
        }
      } finally {
        if (!cancelled) {
          try {
            reader.releaseLock();
          } catch {
            // ignore lock release errors on already-closed streams
          }
        }
      }
      if (received !== metaSize) {
        return { ok: false, reason: "missing" };
      }
      return { ok: true, size: received, sha256: hasher.digest("hex") };
    },

    async copyObject(fromPath, toPath) {
      if (!isStagedStoragePath(fromPath) || isStagedStoragePath(toPath)) {
        throw new Error("invalid staged promotion copy paths");
      }
      const response = await fetchFn(`${base}/object/copy`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          bucketId: FILE_BUCKET,
          sourceKey: fromPath,
          destinationKey: toPath,
        }),
        signal: AbortSignal.timeout(10_000),
      });
      if (!response.ok) {
        throw new Error(`storage object copy failed: ${response.status}`);
      }
    },

    async removeObjects(paths) {
      const response = await fetchFn(`${base}/object/${FILE_BUCKET}`, {
        method: "DELETE",
        headers,
        body: JSON.stringify({ prefixes: paths }),
        signal: AbortSignal.timeout(3_000),
      });
      if (!response.ok && response.status !== 404) {
        throw new Error(`storage object delete failed: ${response.status}`);
      }
    },

    async putObjectBytes(path, bytes, contentType = "application/octet-stream") {
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      const response = await fetchFn(
        `${base}/object/${FILE_BUCKET}/${path}`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${serviceKey}`,
            apikey: serviceKey,
            "content-type": contentType,
            "x-upsert": "false",
          },
          body: copy,
          signal: AbortSignal.timeout(15_000),
        },
      );
      if (!response.ok) {
        throw new Error(`storage object put failed: ${response.status}`);
      }
    },

    async getObjectBytes(path) {
      const response = await fetchFn(
        `${base}/object/authenticated/${FILE_BUCKET}/${path}`,
        {
          headers: {
            authorization: `Bearer ${serviceKey}`,
            apikey: serviceKey,
            "accept-encoding": "identity",
          },
          signal: AbortSignal.timeout(15_000),
        },
      );
      if (response.status === 404 || response.status === 400) {
        return null;
      }
      if (!response.ok) {
        throw new Error(`storage object get failed: ${response.status}`);
      }
      return new Uint8Array(await response.arrayBuffer());
    },

    async signDownload(path, filename, expiresInSeconds) {
      // Storage-layer privacy boundary: never sign a download URL for an unpromoted staged path.
      if (isStagedStoragePath(path)) {
        throw new Error("refusing to sign download for staged object");
      }
      const response = await fetchFn(
        `${base}/object/sign/${FILE_BUCKET}/${path}`,
        {
          method: "POST",
          headers,
          body: JSON.stringify({ expiresIn: expiresInSeconds }),
        },
      );
      if (!response.ok) {
        throw new Error(`storage download sign failed: ${response.status}`);
      }
      const data = await response.json() as { signedURL?: string };
      if (typeof data.signedURL !== "string") {
        throw new Error("storage download sign returned no url");
      }
      // §5: always an attachment, never inline from our domain.
      return `/storage/v1${data.signedURL}&download=${
        encodeURIComponent(filename)
      }`;
    },
  };
}
