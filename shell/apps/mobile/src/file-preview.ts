/**
 * Untrusted file classification and safe preview guard for CommonSwarm Mobile
 * (Milestone A3, blueprint §3.2).
 *
 * File bytes and declared content types from R2 remain untrusted (`FILE_CONTENT_WARNING`):
 * - ONLY safe raster images (PNG/JPEG/WebP/GIF with matching magic bytes when inspected)
 *   and plain text (`text/plain`, `text/markdown`) may render inline — NEVER HTML, SVG,
 *   XML, script, PDF, or executables.
 * - Any file whose bytes sniff as active HTML/SVG/XML/script is forced to OS share sheet
 *   even if its declared MIME type claims `image/png` or `text/plain`.
 * - Every other MIME type hands off to the OS share sheet with explicit `FILE_CONTENT_WARNING`.
 */
import { FILE_CONTENT_WARNING } from "../../../packages/contracts/src/index.ts";

export { FILE_CONTENT_WARNING };

export const SAFE_MOBILE_RASTER_MIME_TYPES = Object.freeze(
  new Set<string>(["image/png", "image/jpeg", "image/webp", "image/gif"]),
);

export const SAFE_MOBILE_TEXT_MIME_TYPES = Object.freeze(
  new Set<string>(["text/plain", "text/markdown"]),
);

export type MobileFilePreviewDecision =
  | {
      readonly mode: "inline-raster";
      readonly safeMimeType: string;
      readonly warning: typeof FILE_CONTENT_WARNING;
    }
  | {
      readonly mode: "inline-text";
      readonly safeMimeType: string;
      readonly warning: typeof FILE_CONTENT_WARNING;
    }
  | {
      readonly mode: "os-share-sheet";
      readonly reason: string;
      readonly warning: typeof FILE_CONTENT_WARNING;
    };

export interface MobileFilePreviewInput {
  readonly name: string;
  readonly declaredMimeType: string | null | undefined;
  readonly bytes?: Uint8Array | null;
  readonly downloadUrl?: string | null;
}

const UNSAFE_ACTIVE_MARKUP_RE = /^\s*(?:<!doctype\s+html|<html\b|<svg\b|<script\b|<\?xml\b|<iframe\b|<object\b|<embed\b)/i;

function normalizeMime(raw: string | null | undefined): string {
  if (!raw) return "";
  return raw.split(";")[0]!.trim().toLowerCase();
}

export function sniffUnsafeActiveContent(bytes: Uint8Array): boolean {
  const sample = new TextDecoder("utf-8", { fatal: false }).decode(bytes.subarray(0, 512));
  return UNSAFE_ACTIVE_MARKUP_RE.test(sample);
}

function matchesRasterMagic(mime: string, bytes: Uint8Array): boolean {
  if (bytes.length < 4) return false;
  switch (mime) {
    case "image/png":
      return (
        bytes.length >= 8 &&
        bytes[0] === 0x89 &&
        bytes[1] === 0x50 &&
        bytes[2] === 0x4e &&
        bytes[3] === 0x47 &&
        bytes[4] === 0x0d &&
        bytes[5] === 0x0a &&
        bytes[6] === 0x1a &&
        bytes[7] === 0x0a
      );
    case "image/jpeg":
      return bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
    case "image/gif":
      return (
        bytes.length >= 6 &&
        bytes[0] === 0x47 &&
        bytes[1] === 0x49 &&
        bytes[2] === 0x46 &&
        bytes[3] === 0x38 &&
        (bytes[4] === 0x37 || bytes[4] === 0x39) &&
        bytes[5] === 0x61
      );
    case "image/webp":
      return (
        bytes.length >= 12 &&
        bytes[0] === 0x52 &&
        bytes[1] === 0x49 &&
        bytes[2] === 0x46 &&
        bytes[3] === 0x46 &&
        bytes[8] === 0x57 &&
        bytes[9] === 0x45 &&
        bytes[10] === 0x42 &&
        bytes[11] === 0x50
      );
    default:
      return false;
  }
}

export function validateMobileDownloadUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Mobile file download URL is malformed.");
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
    throw new Error("Mobile file download URL must use https:// without embedded credentials.");
  }
  return parsed.toString();
}

export function classifyMobileFilePreview(input: MobileFilePreviewInput): MobileFilePreviewDecision {
  if (input.downloadUrl) {
    validateMobileDownloadUrl(input.downloadUrl);
  }
  const mime = normalizeMime(input.declaredMimeType);
  const lowerName = input.name.trim().toLowerCase();

  if (
    lowerName.endsWith(".svg") ||
    lowerName.endsWith(".svgz") ||
    lowerName.endsWith(".html") ||
    lowerName.endsWith(".htm") ||
    lowerName.endsWith(".xhtml") ||
    lowerName.endsWith(".js") ||
    lowerName.endsWith(".mjs")
  ) {
    return Object.freeze({
      mode: "os-share-sheet",
      reason: "active_content_extension",
      warning: FILE_CONTENT_WARNING,
    });
  }

  if (input.bytes && sniffUnsafeActiveContent(input.bytes)) {
    return Object.freeze({
      mode: "os-share-sheet",
      reason: "sniffed_active_markup",
      warning: FILE_CONTENT_WARNING,
    });
  }

  if (SAFE_MOBILE_RASTER_MIME_TYPES.has(mime)) {
    if (input.bytes && !matchesRasterMagic(mime, input.bytes)) {
      return Object.freeze({
        mode: "os-share-sheet",
        reason: "raster_magic_mismatch",
        warning: FILE_CONTENT_WARNING,
      });
    }
    return Object.freeze({
      mode: "inline-raster",
      safeMimeType: mime,
      warning: FILE_CONTENT_WARNING,
    });
  }

  if (SAFE_MOBILE_TEXT_MIME_TYPES.has(mime)) {
    return Object.freeze({
      mode: "inline-text",
      safeMimeType: mime,
      warning: FILE_CONTENT_WARNING,
    });
  }

  return Object.freeze({
    mode: "os-share-sheet",
    reason: "unsupported_or_untrusted_mime",
    warning: FILE_CONTENT_WARNING,
  });
}
