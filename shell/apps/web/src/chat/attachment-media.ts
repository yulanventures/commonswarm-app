import { detectDesktopShellBridge } from "../desktop-bridge.ts";
import type { AttachmentMediaResult } from "../../../../packages/runtime/src/index.ts";

export function startDesktopAttachmentDownload(file: {
  readonly fileId: string;
  readonly versionN?: number | null;
  readonly filename: string;
}): Promise<boolean> | undefined {
  return detectDesktopShellBridge()?.saveAttachment?.(file);
}

/** Starts a browser download from media previously authorized for this workspace. */
export function triggerAttachmentDownload(media: AttachmentMediaResult, filename: string): void {
  const objectUrl = !media.url && media.blob ? URL.createObjectURL(media.blob) : null;
  const url = media.url ?? objectUrl;
  if (!url) return;
  const link = document.createElement("a");
  link.href = url;
  if (objectUrl) link.download = filename;
  link.rel = "noopener noreferrer";
  document.body.appendChild(link);
  link.click();
  link.remove();
  if (objectUrl) window.setTimeout(() => URL.revokeObjectURL(objectUrl), 10_000);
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
