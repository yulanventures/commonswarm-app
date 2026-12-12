/**
 * Channel message file & image attachments: validation, clipboard filename normalization,
 * idempotent upload intents, safe storage path checking, and command builders.
 *
 * Security invariants (matching `supabase/functions/command/file-artifacts.ts` and
 * `supabase/migrations/20261202000003_channel_files_and_brain.sql`):
 * - Channel attachments (open, private, and `#general`) upload ONLY via `attachment_stage_create`
 *   into private staged storage (`staged/<workspace_id>/<upload_id>`) and are promoted atomically
 *   inside `post_signal` under the server's shared channel access fence.
 * - `#general` promotes attachments into Workspace base (`channel_id IS NULL`); open and private
 *   channels promote attachments scoped to that exact channel (`channel_id = channel.channel_id`).
 * - Direct messages, group DMs, and archived channels remain refused.
 * - Upload and download paths must be same-origin `/storage/v1/` paths (never arbitrary URLs).
 * - Inline image preview is limited strictly to PNG, JPEG, GIF, and WebP within 25 MiB (never SVG).
 * - Retry retains stable `uploadId` and `stageCommandId` per staged file while pending.
 */
import {
  CHAT_ATTACHMENT_MAX,
  CHAT_ATTACHMENT_MAX_BYTES,
  canPreviewChatAttachment,
  resolveSafeStorageUrl,
  type ActiveFeedTarget,
  type ChannelRecord,
} from "../../contracts/src/index.ts";
import { CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE } from "../../../../src/protocol/channel-scope.ts";

export { CHAT_ATTACHMENT_MAX, CHAT_ATTACHMENT_MAX_BYTES, CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE, resolveSafeStorageUrl };
/** Storage PUT/GET timeout (larger than JSON RPCs to tolerate multi-MB uploads on mobile). */
export const STORAGE_TRANSFER_TIMEOUT_MS = 60_000;

export const ARCHIVED_CHANNEL_ATTACHMENTS_REFUSAL = CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE;
export const DM_ATTACHMENTS_REFUSAL = "Attachments aren't available in direct messages.";
export const UNKNOWN_CHANNEL_ATTACHMENTS_REFUSAL =
  "Attachments aren't available here: CommonSwarm could not confirm this channel.";

export type FeedAttachmentEligibility =
  | { readonly enabled: true }
  | { readonly enabled: false; readonly reason: string };

/**
 * Single source of truth for composer attachment eligibility across UI and controller:
 * - Open channels, private channels, and `#general` (unarchived) are allowed.
 * - DMs, group DMs, unknown channels, and archived channels are refused.
 */
export function feedAttachmentEligibility(input: {
  readonly activeFeed: ActiveFeedTarget | null;
  readonly channels: readonly Pick<ChannelRecord, "channelId" | "archivedAt">[];
}): FeedAttachmentEligibility {
  const { activeFeed, channels } = input;
  if (!activeFeed || activeFeed.kind !== "channel") {
    return { enabled: false, reason: DM_ATTACHMENTS_REFUSAL };
  }
  const channel = channels.find((c) => c.channelId === activeFeed.channelId) ?? null;
  if (!channel) {
    return { enabled: false, reason: UNKNOWN_CHANNEL_ATTACHMENTS_REFUSAL };
  }
  if (channel.archivedAt !== null) {
    return { enabled: false, reason: ARCHIVED_CHANNEL_ATTACHMENTS_REFUSAL };
  }
  return { enabled: true };
}

/** Exact allowlist mirroring `site/src/lib/commonswarm.ts` & `supabase/functions/command/file-artifacts.ts`. */
export const CHAT_ATTACHMENT_CONTENT_TYPES: ReadonlyArray<readonly [extension: string, mime: string]> = [
  [".tar.gz", "application/gzip"],
  [".docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"],
  [".xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"],
  [".pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"],
  [".html", "text/html"],
  [".json", "application/json"],
  [".yaml", "application/yaml"],
  [".webp", "image/webp"],
  [".jpeg", "image/jpeg"],
  [".txt", "text/plain"],
  [".csv", "text/csv"],
  [".htm", "text/html"],
  [".yml", "application/yaml"],
  [".pdf", "application/pdf"],
  [".png", "image/png"],
  [".jpg", "image/jpeg"],
  [".gif", "image/gif"],
  [".svg", "image/svg+xml"],
  [".zip", "application/zip"],
  [".md", "text/markdown"],
];

export const CHAT_ATTACHMENT_ACCEPT = CHAT_ATTACHMENT_CONTENT_TYPES.map(([ext]) => ext).join(",");

/** Matches `FILE_NAME_RE` in `supabase/functions/command/file-artifacts.ts`. */
const SAFE_FILE_NAME_RE = /^(?![.\s])[^/\\\u0000-\u001f]{1,255}$/;

const IMAGE_EXT_FOR_MIME: Readonly<Record<string, string>> = {
  "image/png": ".png",
  "image/jpeg": ".jpg",
  "image/gif": ".gif",
  "image/webp": ".webp",
};

export interface ChatAttachmentRef {
  readonly fileId: string;
  readonly versionN: number;
}

export interface StagedChatAttachmentRef {
  readonly uploadId: string;
  readonly sha256: string;
}

export interface StagedChatAttachment {
  readonly id: string;
  readonly file: File;
  readonly name: string;
  readonly contentType: string;
  readonly sizeBytes: number;
  /** True only for safe inline-previewable raster images (PNG, JPEG, GIF, WebP <= 25 MiB). */
  readonly isImage: boolean;
  /** Stable upload ids retained across retries while this staged upload remains valid. */
  uploadId: string;
  stageCommandId: string;
  staged?: {
    readonly uploadId: string;
    readonly conversationId: string;
    readonly uploadPath: string;
  } | undefined;
  uploaded?: true | undefined;
  sha256?: string;
}

export function attachmentContentTypeForName(name: string): string | null {
  const lower = name.toLowerCase();
  return CHAT_ATTACHMENT_CONTENT_TYPES.find(([suffix]) => lower.endsWith(suffix))?.[1] ?? null;
}

/**
 * Normalizes a picked/dropped/pasted file's display name for server validation.
 * Clipboard screenshots often arrive with empty names or repeated `image.png`; we give them
 * a clean unique name derived from their MIME type while keeping ordinary filenames intact.
 */
export function normalizeAttachmentFileName(
  file: Pick<File, "name" | "type">,
  usedNames: ReadonlySet<string>,
  nowMs = Date.now(),
): string {
  const raw = (file.name ?? "").trim();
  const extFromMime = IMAGE_EXT_FOR_MIME[(file.type ?? "").toLowerCase()] ?? null;
  const isGenericPaste =
    !raw ||
    raw.toLowerCase() === "image.png" ||
    raw.toLowerCase() === "image.jpg" ||
    raw.toLowerCase() === "image.jpeg" ||
    raw.toLowerCase() === "image.webp" ||
    raw.toLowerCase() === "image.gif";

  if ((isGenericPaste && extFromMime) || (!raw && extFromMime)) {
    const stamp = new Date(nowMs).toISOString().replace(/[:.]/g, "-").slice(0, 19);
    const base = `pasted-image-${stamp}`;
    let candidate = `${base}${extFromMime}`;
    let suffix = 2;
    while (usedNames.has(candidate.toLowerCase())) {
      candidate = `${base}-${suffix}${extFromMime}`;
      suffix += 1;
    }
    return candidate;
  }

  return raw;
}

/** Validates a batch of files before staging them in the composer (fail-closed on the whole batch). */
export function prepareStagedAttachments(
  files: readonly File[],
  existing: readonly StagedChatAttachment[] = [],
  generateId: () => string = () => globalThis.crypto.randomUUID(),
  nowMs = Date.now(),
): StagedChatAttachment[] {
  if (existing.length + files.length > CHAT_ATTACHMENT_MAX) {
    throw new Error(`You can attach up to ${CHAT_ATTACHMENT_MAX} files to one message.`);
  }
  const usedNames = new Set(existing.map((item) => item.name.toLowerCase()));
  return files.map((file) => {
    const name = normalizeAttachmentFileName(file, usedNames, nowMs);
    if (file.size < 1) {
      throw new Error(`${name || "This file"} is empty.`);
    }
    if (file.size > CHAT_ATTACHMENT_MAX_BYTES) {
      throw new Error(
        `${name || "This file"} is larger than the ${CHAT_ATTACHMENT_MAX_BYTES / 1024 / 1024} MB file limit.`,
      );
    }
    if (!SAFE_FILE_NAME_RE.test(name)) {
      throw new Error("Each attached file needs a valid name of 1 to 255 characters.");
    }
    const contentType = attachmentContentTypeForName(name);
    if (contentType === null) {
      throw new Error(`${name} does not use a file type this workspace accepts.`);
    }
    usedNames.add(name.toLowerCase());
    const uploadId = generateId();
    return {
      id: uploadId,
      file,
      name,
      contentType,
      sizeBytes: file.size,
      isImage: canPreviewChatAttachment(contentType, file.size),
      uploadId,
      stageCommandId: generateId(),
    };
  });
}

export function attachmentStageCreateCommand(input: {
  readonly uploadId: string;
  readonly conversationId: string;
  readonly name: string;
  readonly declaredSizeBytes: number;
  readonly contentType: string;
}): Record<string, unknown> {
  return {
    kind: "attachment_stage_create",
    upload_id: input.uploadId.toLowerCase(),
    conversation_id: input.conversationId.toLowerCase(),
    name: input.name,
    declared_size_bytes: input.declaredSizeBytes,
    content_type: input.contentType,
  };
}

export function fileDownloadUrlCommand(input: {
  readonly fileId: string;
  readonly versionN?: number | null;
}): Record<string, unknown> {
  return {
    kind: "file_download_url",
    file_id: input.fileId,
    ...(input.versionN !== undefined && input.versionN !== null ? { version_n: input.versionN } : {}),
  };
}

export function formatAttachmentBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(bytes < 10 * 1024 ? 1 : 0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

/**
 * The command edge requires `body.length >= 1` even when files are attached.
 * When someone pastes/drops files and sends with no typed caption, supply a clean fallback.
 */
export function attachmentFallbackBody(attachments: readonly Pick<StagedChatAttachment, "name">[]): string {
  if (attachments.length === 0) return "";
  if (attachments.length === 1) return `Attached ${attachments[0]!.name}`;
  return `Attached ${attachments.length} files`;
}
