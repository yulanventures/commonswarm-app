import type { AttachmentMediaResult } from "../../../../packages/runtime/src/index.ts";

/**
 * Triggers a safe browser download for a workspace file or chat attachment:
 * - When `media.url` is present (validated same-origin `/storage/v1/` signed URL with `&download=...`),
 *   triggers native navigation download via `<a rel="noopener noreferrer">` with zero CORS fetch.
 * - Otherwise falls back to a short-lived object URL for `media.blob` (capture/mock transports).
 */
export function triggerAttachmentDownload(media: AttachmentMediaResult, filename: string): void {
  if (media.url) {
    const link = document.createElement("a");
    link.href = media.url;
    link.rel = "noopener noreferrer";
    document.body.appendChild(link);
    link.click();
    link.remove();
    return;
  }
  if (!media.blob) return;
  const objectUrl = URL.createObjectURL(media.blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = filename;
  link.rel = "noopener noreferrer";
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(objectUrl), 10_000);
}

/**
 * Resolves an `<img>` `src` string and cleanup callback for an inline raster preview.
 * Direct signed URLs require no object URL allocation or revocation; blob fallbacks always revoke.
 */
export function resolveAttachmentPreviewSrc(
  media: AttachmentMediaResult,
): { readonly src: string; readonly revoke: () => void } | null {
  if (media.url) {
    return { src: media.url, revoke: () => {} };
  }
  if (media.blob) {
    const objectUrl = URL.createObjectURL(media.blob);
    return { src: objectUrl, revoke: () => URL.revokeObjectURL(objectUrl) };
  }
  return null;
}
