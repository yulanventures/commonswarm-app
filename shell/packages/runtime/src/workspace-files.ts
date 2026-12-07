/**
 * Workspace files: wire command builders (`file_version_create`, `file_version_commit`,
 * `file_tombstone`), client-side preflight validation, sorting/filtering, uploader resolution,
 * safe raster image preview gating, and plain-language refusal mapping.
 *
 * Security invariants (matching `supabase/functions/command/file-artifacts.ts` and
 * `supabase/migrations/20261004000004_household_retained_history.sql`):
 * - Every file command validates UUIDs, file names, declared sizes, and bare content types
 *   before sending so malformed payloads fail closed locally.
 * - Inline preview is restricted strictly to PNG, JPEG, GIF, and WebP within 25 MiB
 *   (`canPreviewChatAttachment`). SVG, HTML, PDF, and archive bytes are NEVER previewed inline.
 * - Uploaded bytes and downloaded bytes remain untrusted client declarations (`FILE_CONTENT_WARNING`).
 * - Never imports from `site/`.
 */
import {
  CHAT_ATTACHMENT_MAX_BYTES,
  canPreviewChatAttachment,
  type AgentSeatRecord,
  type ArtifactScopeProvenance,
  type WorkspaceFileRecord,
  type WorkspaceMemberRecord,
} from "../../contracts/src/index.ts";
import {
  CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE,
  SIGNAL_ATTACHMENT_SCOPE_MISMATCH_MESSAGE,
  attachmentScopeMatchesPlacement,
  parseOptionalChannelTarget,
} from "../../../../src/protocol/channel-scope.ts";
import { attachmentContentTypeForName } from "./chat-attachments.ts";

/** Exact UUID regex enforced by `supabase/functions/command/file-artifacts.ts`. */
const FILE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
/** General UUID shape for identifying unresolved legacy uploader IDs. */
const ANY_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Exact file name regex enforced by `supabase/functions/command/file-artifacts.ts`. */
export const SAFE_WORKSPACE_FILE_NAME_RE = /^(?![.\s])[^/\\\u0000-\u001f]{1,255}$/;
/** Exact lowercase SHA-256 regex enforced by `supabase/functions/command/file-artifacts.ts`. */
export const WORKSPACE_FILE_SHA256_RE = /^[0-9a-f]{64}$/;

export type WorkspaceFileUploadResult =
  | { readonly status: "uploaded"; readonly fileId: string; readonly versionN: number; readonly name: string }
  | { readonly status: "refused"; readonly message: string }
  | { readonly status: "cancelled" };

export type WorkspaceFileRemoveResult =
  | { readonly status: "removed"; readonly fileId: string; readonly restorableUntil: string | null }
  | { readonly status: "refused"; readonly message: string }
  | { readonly status: "cancelled" };

export type WorkspaceFileActionKind = "upload" | "download" | "preview" | "remove" | "refresh";

export type WorkspaceFileScopeFilter =
  | { readonly kind: "all" }
  | { readonly kind: "workspace" }
  | { readonly kind: "channel"; readonly channelId: string };

export function isValidArtifactChannelUuid(value: unknown): value is string {
  return typeof value === "string" && ANY_UUID_RE.test(value.trim());
}

/** True iff an artifact's provenance is strictly Workspace base (never contradictory or missing channelId). */
export function isWorkspaceScopedArtifact(
  item: Pick<ArtifactScopeProvenance, "scope" | "channelId">,
): boolean {
  return item.scope === "workspace" && item.channelId === null;
}

/** True iff an artifact's provenance is strictly channel-scoped with a valid channel UUID. */
export function isChannelScopedArtifact(
  item: Pick<ArtifactScopeProvenance, "scope" | "channelId">,
  expectedChannelId?: string,
): boolean {
  if (item.scope !== "channel" || !isValidArtifactChannelUuid(item.channelId)) return false;
  if (expectedChannelId === undefined) return true;
  return item.channelId.trim().toLowerCase() === expectedChannelId.trim().toLowerCase();
}

/**
 * Strictly validates and normalizes live scope provenance (`{ scope, channelId, channelSlug }`)
 * from a file, Brain Wiki doc, or structured memory row.
 *
 * Returns `null` (fail closed) on any contradictory or malformed scope fields:
 * - Explicit `scope: "channel"` requires a valid UUID `channel_id`.
 * - Explicit `scope: "workspace"` forbids non-null `channel_id` or `channel_slug`.
 * - Any unknown `scope`, non-UUID `channel_id`, or `channel_slug` without a valid `channel_id`
 *   is rejected rather than silently downgraded into Workspace scope.
 * - Preserves the Workspace fallback ONLY for the supported legacy shape where `scope` is
 *   omitted/null and both `channel_id` and `channel_slug` are absent/null.
 */
export function parseArtifactScopeProvenance(
  raw: Readonly<Record<string, unknown>>,
): ArtifactScopeProvenance | null {
  const rawScope = raw.scope;
  let declaredScope: "workspace" | "channel" | null = null;
  if (rawScope !== undefined && rawScope !== null) {
    if (rawScope === "workspace" || rawScope === "channel") {
      declaredScope = rawScope;
    } else {
      return null;
    }
  }

  const parseOptionalChannelId = (value: unknown): { readonly present: boolean; readonly id: string | null; readonly valid: boolean } => {
    if (value === undefined || value === null) return { present: false, id: null, valid: true };
    if (typeof value !== "string") return { present: true, id: null, valid: false };
    const trimmed = value.trim();
    if (!ANY_UUID_RE.test(trimmed)) return { present: true, id: null, valid: false };
    return { present: true, id: trimmed.toLowerCase(), valid: true };
  };

  const snakeId = parseOptionalChannelId(raw.channel_id);
  const camelId = parseOptionalChannelId(raw.channelId);
  if (!snakeId.valid || !camelId.valid) return null;
  if (snakeId.present && camelId.present && snakeId.id !== camelId.id) return null;
  const channelId = snakeId.id ?? camelId.id;

  const parseOptionalSlug = (value: unknown): { readonly present: boolean; readonly slug: string | null; readonly valid: boolean } => {
    if (value === undefined || value === null) return { present: false, slug: null, valid: true };
    if (typeof value !== "string") return { present: true, slug: null, valid: false };
    const trimmed = value.trim();
    if (trimmed.length === 0) return { present: true, slug: null, valid: false };
    return { present: true, slug: trimmed.toLowerCase(), valid: true };
  };

  const snakeSlug = parseOptionalSlug(raw.channel_slug);
  const camelSlug = parseOptionalSlug(raw.channelSlug);
  if (!snakeSlug.valid || !camelSlug.valid) return null;
  if (snakeSlug.present && camelSlug.present && snakeSlug.slug !== camelSlug.slug) return null;
  const channelSlug = snakeSlug.slug ?? camelSlug.slug;

  if (declaredScope === "channel") {
    if (channelId === null) return null;
    return { scope: "channel", channelId, channelSlug };
  }
  if (declaredScope === "workspace") {
    if (channelId !== null || channelSlug !== null) return null;
    return { scope: "workspace", channelId: null, channelSlug: null };
  }
  // Legacy shape (`scope` omitted/null): channel if valid UUID `channel_id` is present;
  // workspace ONLY when both `channel_id` and `channel_slug` are absent/null.
  if (channelId !== null) {
    return { scope: "channel", channelId, channelSlug };
  }
  if (channelSlug !== null) {
    return null;
  }
  return { scope: "workspace", channelId: null, channelSlug: null };
}

export function isWorkspaceFileUuid(value: unknown): value is string {
  return typeof value === "string" && FILE_UUID_RE.test(value);
}

/**
 * Validates one local file before reserving a workspace file version slot.
 * Derives the bare allowlisted MIME type from the filename extension (never trusting
 * OS-supplied `File.type` values that may omit types or attach `; charset=` parameters).
 */
export function validateWorkspaceUploadFile(
  file: Pick<File, "name" | "size">,
):
  | { readonly ok: true; readonly name: string; readonly contentType: string; readonly sizeBytes: number }
  | { readonly ok: false; readonly message: string } {
  const name = (file.name ?? "").trim();
  if (!name || !SAFE_WORKSPACE_FILE_NAME_RE.test(name)) {
    return {
      ok: false,
      message: "File names must be 1 to 255 characters and cannot start with a dot or space or contain slashes.",
    };
  }
  if (!Number.isSafeInteger(file.size) || file.size < 1) {
    return { ok: false, message: `${name} is empty.` };
  }
  if (file.size > CHAT_ATTACHMENT_MAX_BYTES) {
    return {
      ok: false,
      message: `${name} is larger than the ${CHAT_ATTACHMENT_MAX_BYTES / 1024 / 1024} MB file limit.`,
    };
  }
  const contentType = attachmentContentTypeForName(name);
  if (contentType === null) {
    return { ok: false, message: `${name} does not use a file type this workspace accepts.` };
  }
  return { ok: true, name, contentType, sizeBytes: file.size };
}

/** Exact `file_version_create` command for `/functions/v1/command`. */
export function fileVersionCreateCommand(input: {
  readonly fileId: string;
  readonly versionId: string;
  readonly name: string;
  readonly declaredSizeBytes: number;
  readonly contentType: string;
  readonly ifVersion?: number | null;
  readonly channelId?: string | null;
  readonly channel?: string | null;
}): Record<string, unknown> {
  if (!isWorkspaceFileUuid(input.fileId)) {
    throw new Error("file_version_create requires a valid file_id UUID.");
  }
  if (!isWorkspaceFileUuid(input.versionId)) {
    throw new Error("file_version_create requires a valid version_id UUID.");
  }
  if (typeof input.name !== "string" || !SAFE_WORKSPACE_FILE_NAME_RE.test(input.name)) {
    throw new Error("file_version_create requires a valid file name.");
  }
  if (
    typeof input.declaredSizeBytes !== "number" ||
    !Number.isSafeInteger(input.declaredSizeBytes) ||
    input.declaredSizeBytes < 1 ||
    input.declaredSizeBytes > CHAT_ATTACHMENT_MAX_BYTES
  ) {
    throw new Error("file_version_create requires a valid declared_size_bytes.");
  }
  const contentType = typeof input.contentType === "string" ? input.contentType.trim().toLowerCase() : "";
  if (!contentType || contentType.length > 255 || contentType.includes(";")) {
    throw new Error("file_version_create requires a bare content_type.");
  }
  if (
    input.ifVersion !== undefined &&
    input.ifVersion !== null &&
    (typeof input.ifVersion !== "number" || !Number.isSafeInteger(input.ifVersion) || input.ifVersion < 0)
  ) {
    throw new Error("file_version_create if_version must be a non-negative integer.");
  }
  const parsedChannel = parseOptionalChannelTarget({
    ...(input.channel !== undefined ? { channel: input.channel } : {}),
    ...(input.channelId !== undefined ? { channel_id: input.channelId } : {}),
  });
  if (!parsedChannel.ok) {
    throw new Error(`file_version_create ${parsedChannel.reason}.`);
  }
  return {
    kind: "file_version_create",
    file_id: input.fileId.toLowerCase(),
    version_id: input.versionId.toLowerCase(),
    name: input.name,
    declared_size_bytes: input.declaredSizeBytes,
    content_type: contentType,
    ...(input.ifVersion !== undefined && input.ifVersion !== null ? { if_version: input.ifVersion } : {}),
    ...(parsedChannel.target.channel_id !== null ? { channel_id: parsedChannel.target.channel_id } : {}),
    ...(parsedChannel.target.channel !== null ? { channel: parsedChannel.target.channel } : {}),
  };
}

/** Exact `file_version_commit` command for `/functions/v1/command`. */
export function fileVersionCommitCommand(input: {
  readonly fileId: string;
  readonly versionId: string;
  readonly sha256?: string | null;
  readonly plaintextBytesB64?: string;
}): Record<string, unknown> {
  if (!isWorkspaceFileUuid(input.fileId)) {
    throw new Error("file_version_commit requires a valid file_id UUID.");
  }
  if (!isWorkspaceFileUuid(input.versionId)) {
    throw new Error("file_version_commit requires a valid version_id UUID.");
  }
  const sha = input.sha256 === undefined || input.sha256 === null ? null : input.sha256.toLowerCase();
  if (sha !== null && !WORKSPACE_FILE_SHA256_RE.test(sha)) {
    throw new Error("file_version_commit sha256 must be 64 lowercase hex characters.");
  }
  return {
    kind: "file_version_commit",
    file_id: input.fileId.toLowerCase(),
    version_id: input.versionId.toLowerCase(),
    ...(sha !== null ? { sha256: sha } : {}),
    ...(input.plaintextBytesB64 !== undefined ? { plaintext_bytes_b64: input.plaintextBytesB64 } : {}),
  };
}

/** Exact `file_tombstone` command for `/functions/v1/command`. */
export function fileTombstoneCommand(fileId: string): Record<string, unknown> {
  if (!isWorkspaceFileUuid(fileId)) {
    throw new Error("file_tombstone requires a valid file_id UUID.");
  }
  return {
    kind: "file_tombstone",
    file_id: fileId.toLowerCase(),
  };
}

/**
 * Inline preview gate for workspace files.
 * Strictly limited to PNG, JPEG, GIF, and WebP within 25 MiB — never SVG, HTML, or PDF.
 */
export function canPreviewWorkspaceFile(
  file: Pick<WorkspaceFileRecord, "contentType" | "sizeBytes">,
): boolean {
  if (!Number.isFinite(file.sizeBytes) || file.sizeBytes <= 0) return false;
  return canPreviewChatAttachment(file.contentType.trim().toLowerCase(), file.sizeBytes);
}

function fileTimestampMs(iso: string | null): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : ms;
}

/** Sorts workspace files newest committed first, breaking ties by filename then fileId. */
export function sortWorkspaceFiles(files: readonly WorkspaceFileRecord[]): WorkspaceFileRecord[] {
  return [...files].sort((a, b) => {
    const aMs = fileTimestampMs(a.uploadedAt);
    const bMs = fileTimestampMs(b.uploadedAt);
    if (aMs !== null && bMs !== null && aMs !== bMs) return bMs - aMs;
    if (aMs !== null && bMs === null) return -1;
    if (aMs === null && bMs !== null) return 1;
    const byName = a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
    if (byName !== 0) return byName;
    return a.fileId.localeCompare(b.fileId);
  });
}

/** Filters workspace files by scope provenance (`all`, `workspace`, or one specific channel). */
export function filterWorkspaceFilesByScope(
  files: readonly WorkspaceFileRecord[],
  scopeFilter: WorkspaceFileScopeFilter,
): WorkspaceFileRecord[] {
  if (scopeFilter.kind === "all") {
    return files.filter((file) => isWorkspaceScopedArtifact(file) || isChannelScopedArtifact(file));
  }
  if (scopeFilter.kind === "workspace") {
    return files.filter(isWorkspaceScopedArtifact);
  }
  if (!isValidArtifactChannelUuid(scopeFilter.channelId)) return [];
  return files.filter((file) => isChannelScopedArtifact(file, scopeFilter.channelId));
}

/**
 * Selects files visible inside one channel view (`channelId` null for `#general`).
 * Never includes files from another channel or files with malformed provenance. In `"all"` mode,
 * channel-scoped files appear before inherited Workspace base files while preserving sort order
 * within each group.
 */
export function filesForChannelView(
  files: readonly WorkspaceFileRecord[],
  channelId: string | null,
  mode: "all" | "channel" | "workspace" = "all",
): WorkspaceFileRecord[] {
  const sorted = sortWorkspaceFiles(files);
  if (channelId === null) {
    return mode === "channel" ? [] : sorted.filter(isWorkspaceScopedArtifact);
  }
  if (!isValidArtifactChannelUuid(channelId)) {
    return mode === "channel" ? [] : sorted.filter(isWorkspaceScopedArtifact);
  }
  const inChannel = sorted.filter((file) => isChannelScopedArtifact(file, channelId));
  const inBase = sorted.filter(isWorkspaceScopedArtifact);
  if (mode === "channel") return inChannel;
  if (mode === "workspace") return inBase;
  return [...inChannel, ...inBase];
}

/**
 * Committed files eligible to attach to a signal placed in `placementChannelId` (`null` for
 * `#general`, or the exact channel UUID for open/private channels).
 *
 * Mirrors `attachmentScopeMatchesPlacement` (`src/protocol/channel-scope.ts`) while strictly
 * excluding files with malformed or contradictory scope provenance:
 * - Workspace-base files (`scope === "workspace"` and `channelId === null`) are eligible in every channel.
 * - Channel-scoped files (`scope === "channel"` and valid UUID `channelId === C`) are eligible
 *   ONLY in channel `C` — never in `#general` or another channel.
 * Combines exact channel files first, then workspace-base files, preserving sort order.
 */
export function eligibleAttachmentFilesForChannel(
  files: readonly WorkspaceFileRecord[],
  placementChannelId: string | null,
): WorkspaceFileRecord[] {
  const eligible = files.filter(
    (file) =>
      (file.currentVersion === undefined || file.currentVersion === null || file.currentVersion >= 1) &&
      (isWorkspaceScopedArtifact(file) || isChannelScopedArtifact(file)) &&
      attachmentScopeMatchesPlacement(file.channelId, placementChannelId),
  );
  return filesForChannelView(eligible, placementChannelId, "all");
}

/** Case-insensitive substring filter over filename, declared content type, and channel slug. */
export function filterWorkspaceFiles(
  files: readonly WorkspaceFileRecord[],
  query: string,
  scopeFilter: WorkspaceFileScopeFilter = { kind: "all" },
): WorkspaceFileRecord[] {
  const scoped = filterWorkspaceFilesByScope(files, scopeFilter);
  const needle = query.trim().toLowerCase();
  if (!needle) return scoped;
  return scoped.filter(
    (file) =>
      file.name.toLowerCase().includes(needle) ||
      file.contentType.toLowerCase().includes(needle) ||
      (file.channelSlug !== null && `#${file.channelSlug}`.toLowerCase().includes(needle)),
  );
}

/**
 * Resolves a workspace file's uploader identity against live members and agents.
 * Falls back cleanly to "Former member" / "Former agent" when a UUID is no longer listed,
 * and preserves pre-resolved display names when kind is absent.
 */
export function resolveWorkspaceFileUploader(
  file: Pick<WorkspaceFileRecord, "uploadedBy" | "uploadedByKind">,
  members: readonly WorkspaceMemberRecord[],
  agents: readonly AgentSeatRecord[],
): string | null {
  const raw = file.uploadedBy?.trim() ?? "";
  if (!raw) return null;
  const lower = raw.toLowerCase();
  if (file.uploadedByKind === "agent") {
    const agent = agents.find((entry) => entry.principalId.toLowerCase() === lower);
    return agent?.name ?? "Former agent";
  }
  if (file.uploadedByKind === "user") {
    const member = members.find((entry) => entry.userId.toLowerCase() === lower);
    return member?.displayName ?? "Former member";
  }
  const member = members.find((entry) => entry.userId.toLowerCase() === lower);
  if (member) return member.displayName;
  const agent = agents.find((entry) => entry.principalId.toLowerCase() === lower);
  if (agent) return agent.name;
  return ANY_UUID_RE.test(raw) ? "Former member" : raw;
}

/**
 * Formats a file's committed timestamp as a short scannable age paired with an exact tooltip.
 * Returns empty strings when the timestamp is missing or invalid.
 */
export function formatWorkspaceFileAge(
  iso: string | null,
  nowMs = Date.now(),
): { readonly relative: string; readonly absolute: string } {
  if (!iso) return { relative: "", absolute: "" };
  const date = new Date(iso);
  const ms = date.getTime();
  if (Number.isNaN(ms)) return { relative: "", absolute: "" };

  const absolute = new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);

  const deltaSeconds = Math.max(0, Math.round((nowMs - ms) / 1000));
  if (deltaSeconds < 45) return { relative: "just now", absolute };
  const minutes = Math.round(deltaSeconds / 60);
  if (minutes < 60) return { relative: `${minutes}m ago`, absolute };
  const hours = Math.round(minutes / 60);
  if (hours < 24) return { relative: `${hours}h ago`, absolute };
  const days = Math.round(hours / 24);
  if (days < 14) return { relative: `${days}d ago`, absolute };

  const sameYear = date.getUTCFullYear() === new Date(nowMs).getUTCFullYear();
  const relative = new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    ...(sameYear ? {} : { year: "numeric" }),
  }).format(date);
  return { relative, absolute };
}

/**
 * Middle-truncates very long file names while keeping the extension visible, using code-point
 * iteration so surrogate pairs and emoji are never split.
 */
export function truncateWorkspaceFileName(name: string, maxChars = 64): string {
  const chars = Array.from(name);
  if (chars.length <= maxChars || maxChars < 12) return name;
  const dotIdx = name.lastIndexOf(".");
  const ext = dotIdx > 0 && name.length - dotIdx <= 12 ? Array.from(name.slice(dotIdx)) : [];
  const keepEnd = Math.max(ext.length + 4, Math.floor((maxChars - 1) / 3));
  const keepStart = Math.max(4, maxChars - 1 - keepEnd);
  return `${chars.slice(0, keepStart).join("")}…${chars.slice(chars.length - keepEnd).join("")}`;
}

/** Maps file transport and command refusals to concise, honest user copy. */
export function fileActionErrorMessage(error: unknown, action: WorkspaceFileActionKind): string {
  const err = error as { code?: unknown; status?: unknown; reason?: unknown } | null;
  const code = typeof err?.code === "string" ? err.code : "";
  const status = typeof err?.status === "number" ? err.status : 0;

  if (code === "file_too_large" || code === "file_size_exceeds_declaration" || status === 413) {
    return "That file is larger than the 25 MB limit.";
  }
  if (code === "file_type_refused" || status === 415) {
    return "That file type is not accepted in this workspace.";
  }
  if (code === "workspace_quota_exceeded") {
    return "This workspace has reached its storage limit.";
  }
  if (code === "workspace_file_count") {
    return "This workspace has reached its file name limit.";
  }
  if (code === "file_version_cap" || code === "brain_version_in_flight_cap") {
    return "This file has reached its version limit.";
  }
  if (code === "file_tombstoned") {
    return action === "upload"
      ? "A removed file holds this name; restore it or pick another name."
      : "That file was removed.";
  }
  if (code === "channel_archived") {
    return CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE;
  }
  if (code === "channel_not_found") {
    return "That channel is no longer available.";
  }
  if (code === "signal_attachment_unavailable" || code === "signal_attachment_version_unavailable") {
    return "That file is not available in this workspace.";
  }
  if (code === "signal_attachment_scope_mismatch") {
    return SIGNAL_ATTACHMENT_SCOPE_MISMATCH_MESSAGE;
  }
  if (code === "file_version_precondition_failed") {
    return "This file changed before your save. Reload and try again.";
  }
  if (code === "file_not_found") {
    return "That file is no longer in this workspace.";
  }
  if (code === "household_managed" || code === "household_managed_file") {
    return "Managed by Lists & docs.";
  }
  if (code === "rate_limited" || status === 429) {
    return "Too many file requests right now. Try again shortly.";
  }
  if (code === "forbidden" || status === 403) {
    return action === "remove"
      ? "You don't have permission to remove this file."
      : "You don't have permission for that file.";
  }

  const errName = error instanceof Error ? error.name : "";
  const redactedReason =
    code === "request_timeout" || status === 408 || errName === "CloudRequestTimeoutError"
      ? "request timed out"
      : code === "auth_expired" || status === 401 || errName === "CloudAuthExpiredError"
        ? "sign in again"
        : code === "network_error" || error instanceof TypeError
          ? "connection failed"
          : code === "storage_download_failed" || code === "storage_upload_failed"
            ? status >= 400 && status <= 599
              ? `storage HTTP ${status}`
              : "storage transfer failed"
            : status >= 500 && status <= 599
              ? `server HTTP ${status}`
              : status >= 400 && status <= 499
                ? `HTTP ${status}`
                : null;

  switch (action) {
    case "upload":
      return redactedReason ? `File upload failed (${redactedReason}).` : "File upload failed.";
    case "download":
      return redactedReason ? `Download failed (${redactedReason}).` : "Download failed.";
    case "preview":
      return redactedReason ? `Preview could not load (${redactedReason}).` : "Preview could not load.";
    case "remove":
      return redactedReason ? `Could not remove that file (${redactedReason}).` : "Could not remove that file.";
    case "refresh":
      return redactedReason ? `Files did not refresh (${redactedReason}).` : "Files did not refresh.";
  }
}
