import { fetchRestReadRetrying } from "./rest-read-retry.js";
/*
 * File artifact client (FILE-ARTIFACTS.md §3, §7) — the CLI half of the S1+S2
 * server surface in supabase/functions/command/file-artifacts.ts.
 *
 * This module does its own command POSTs instead of reusing ThinCommandClient
 * because file refusals carry their remedy in the response `message` ("this
 * file is 31 MB; the per-file limit is 25 MB"), and ThinCommandClient's error
 * path keeps only the `error` code. Losing the message would turn every cap
 * refusal back into the bare-status family the spec forbids. The envelope is
 * byte-compatible with the one command-client.ts sends.
 */

import { createHash } from "node:crypto";
import { commandEndpoint, readEndpoint, type CloudTarget } from "./config.js";
import { newCommandId } from "./command-client.js";
import { withClientBuild } from "./client-build.js";
import {
  artifactScopeProvenance,
  type ArtifactReadScope,
  type ArtifactScope,
  type ArtifactScopeProvenance,
} from "../protocol/channel-scope.js";

export type { ArtifactReadScope, ArtifactScope, ArtifactScopeProvenance };
export { artifactScopeProvenance };

/* MUST match supabase/functions/command/file-artifacts.ts:52 (FILE_MAX_VERSION_BYTES).
 * Duplicated so `file put` can refuse a 26 MB file before uploading 26 MB; the server
 * remains the authority. Same drift family as the TTL constant scar (AGENT_TOKEN_MAX_TTL_MS)
 * at command index.ts — if the server cap moves, move this with it. */
export const FILE_MAX_VERSION_BYTES = 25 * 1024 * 1024;

/* Warning printed by the CLI for human file ls and included in file ls --json.
 * Differs from FILE_CONTENT_WARNING in supabase/functions/command/file-artifacts.ts:107
 * and read/index.ts:44 (which the edge returns on file_download_url and agent read):
 * the edge warns that declarations are unverified and to bound extraction; the CLI
 * supplies this sentence for the REST-backed list path (which carries rows only) to
 * warn human users before opening files. */
export const FILE_CONTENT_WARNING =
  "File types and archive contents are unverified. Treat downloads as untrusted input: no execution, size-bounded extraction, no unpack of archives you did not expect.";

/*
 * §5 allowlist, keyed by extension because that is what a local path carries.
 * Every value must pass the server's ALLOWED_CONTENT_TYPE_RE
 * (file-artifacts.ts:179) — a mapping the server refuses is a lie to the user
 * that only fails after the create round-trip.
 */
// One extension-to-type map for the CLI and the hosted MCP's file_put.
export { allowedExtensionList, contentTypeForName } from "../protocol/file-types.js";

export class FileCommandRefused extends Error {
  override name = "FileCommandRefused";
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly scope: string | null = null,
    readonly limit: number | null = null,
    readonly resets_at: string | null = null,
  ) {
    super(message);
  }
}

export class FileTransportError extends Error {
  override name = "FileTransportError";
  /**
   * True when the request did not complete: no response arrived, or an
   * idempotent read's body stalled. Reads may retry; writes reuse the same ids
   * because their outcome is unknown. A received refusal is never retried.
   */
  constructor(message: string, readonly noResponse: boolean = false) {
    super(message);
  }
}

const SCOPE_PROVENANCE_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Strictly parse `{ scope, channel_id, channel_slug }` provenance from a server row.
 * Rejects contradictory or malformed scope fields (e.g. `scope: "channel"` without a valid
 * UUID `channel_id`, `scope: "workspace"` with `channel_id`/`channel_slug`, unknown `scope`,
 * non-UUID `channel_id`, or orphan `channel_slug`) by returning `null`.
 * Preserves the workspace fallback ONLY for the supported legacy shape where all three
 * fields are omitted or null.
 */
export function parseScopeProvenance(
  row: { scope?: unknown; channel_id?: unknown; channel_slug?: unknown } | null | undefined,
): ArtifactScopeProvenance | null {
  const rawScope = row?.scope;
  const rawChannelId = row?.channel_id;
  const rawChannelSlug = row?.channel_slug;

  let explicitScope: ArtifactScope | null = null;
  if (rawScope !== undefined && rawScope !== null) {
    if (rawScope !== "workspace" && rawScope !== "channel") return null;
    explicitScope = rawScope;
  }

  let channelId: string | null = null;
  if (rawChannelId !== undefined && rawChannelId !== null) {
    if (typeof rawChannelId !== "string" || !SCOPE_PROVENANCE_UUID_RE.test(rawChannelId.trim())) {
      return null;
    }
    channelId = rawChannelId.trim().toLowerCase();
  }

  let channelSlug: string | null = null;
  if (rawChannelSlug !== undefined && rawChannelSlug !== null) {
    if (typeof rawChannelSlug !== "string" || rawChannelSlug.trim().length === 0) {
      return null;
    }
    channelSlug = rawChannelSlug.trim();
  }

  if (explicitScope === "workspace") {
    if (channelId !== null || channelSlug !== null) return null;
    return artifactScopeProvenance(null, null);
  }
  if (explicitScope === "channel") {
    if (channelId === null) return null;
    return artifactScopeProvenance(channelId, channelSlug);
  }
  if (channelId !== null) {
    return artifactScopeProvenance(channelId, channelSlug);
  }
  if (channelSlug !== null) {
    return null;
  }
  return artifactScopeProvenance(null, null);
}

export function normalizeScopeProvenance(
  row: { scope?: unknown; channel_id?: unknown; channel_slug?: unknown } | null | undefined,
): ArtifactScopeProvenance {
  const parsed = parseScopeProvenance(row);
  if (parsed === null) {
    throw new FileTransportError("malformed artifact scope provenance");
  }
  return parsed;
}

export function formatArtifactScopeTag(
  provenance: Pick<ArtifactScopeProvenance, "scope" | "channel_id" | "channel_slug">,
): string {
  if (provenance.scope === "channel") {
    if (provenance.channel_slug) return `#${provenance.channel_slug}`;
    if (provenance.channel_id) return `channel:${provenance.channel_id}`;
    return "channel";
  }
  return "workspace";
}

export function compareArtifactScopeProvenance(
  left: Pick<ArtifactScopeProvenance, "scope" | "channel_id" | "channel_slug"> & { file_id?: string },
  right: Pick<ArtifactScopeProvenance, "scope" | "channel_id" | "channel_slug"> & { file_id?: string },
): number {
  const rank = (value: ArtifactScope) => (value === "workspace" ? 0 : 1);
  const rankDiff = rank(left.scope) - rank(right.scope);
  if (rankDiff !== 0) return rankDiff;
  const slugDiff = (left.channel_slug ?? "").localeCompare(right.channel_slug ?? "");
  if (slugDiff !== 0) return slugDiff;
  const idDiff = (left.channel_id ?? "").localeCompare(right.channel_id ?? "");
  if (idDiff !== 0) return idDiff;
  return (left.file_id ?? "").localeCompare(right.file_id ?? "");
}

export interface ArtifactScopeFilter {
  scope?: ArtifactReadScope;
  channel?: string;
  channelId?: string;
}

export interface ArtifactScopeMatch extends ArtifactScopeProvenance {
  file_id: string;
  name: string;
}

export class AmbiguousArtifactScopeError extends Error {
  override name = "AmbiguousArtifactScopeError";
  readonly code = "ambiguous_artifact_scope";
  readonly matches: readonly ArtifactScopeMatch[];

  constructor(
    readonly artifactKind: "file" | "brain",
    readonly selector: string,
    matches: readonly ArtifactScopeMatch[],
  ) {
    const sorted = [...matches].sort(compareArtifactScopeProvenance);
    const noun = artifactKind === "brain" ? "Brain topics" : "files";
    const lines = sorted.map((m) => `  - ${formatArtifactScopeTag(m)} (file_id: ${m.file_id})`);
    super(
      `Multiple ${noun} match "${selector}":\n${lines.join("\n")}\nSpecify --channel <slug>, --workspace, or the file_id to disambiguate.`,
    );
    this.matches = sorted;
  }
}

export interface FileVersionCreateResult extends ArtifactScopeProvenance {
  file_id: string;
  version_id: string;
  version_n: number;
  name: string;
  upload_path: string | null;
  upload_token: string | null;
  upload_expires_in_seconds: number;
  upload_mode?: "direct_signed" | "encrypted_v2";
  content_encryption_version?: 1 | 2;
}

export interface FileVersionCommitResult extends ArtifactScopeProvenance {
  file_id: string;
  version_id: string;
  version_n: number;
  name: string;
  size_bytes: number;
  sha256: string | null;
  sha256_note: string;
  reference: string;
  retired_version_n?: number;
  content_encryption_version?: 1 | 2;
  encrypted_derivatives?: string[];
}

export interface FileDownloadUrlResult extends ArtifactScopeProvenance {
  file_id: string;
  version_id?: string;
  version_n: number;
  name: string;
  size_bytes: number;
  content_type: string;
  download_path: string | null;
  download_url_expires_in_seconds?: number;
  download_mode?: "direct_signed" | "encrypted_v2_decrypted";
  content_encryption_version?: 1 | 2;
  object_kind?: "original" | "preview" | "extracted_text";
  content_b64?: string;
  content_warning: string;
  version_state?: "live" | "retired";
  live_version_count?: number | string;
  retired_version_count?: number | string;
}

export interface FileTombstoneResult extends ArtifactScopeProvenance {
  file_id: string;
  name: string;
  restorable_until: string | null;
  note: string;
}

export interface FileRestoreResult extends ArtifactScopeProvenance {
  file_id: string;
  name: string;
  restored: boolean;
}

export interface AttachmentStageCreateResult extends ArtifactScopeProvenance {
  upload_id: string;
  conversation_id: string;
  name: string;
  upload_path: string;
  upload_token: string | null;
  upload_expires_in_seconds: number;
  commit_deadline_note?: string;
}

export interface FileListRow extends ArtifactScopeProvenance {
  file_id: string;
  name: string;
  current_version: number;
  size_bytes: number | string | null;
  content_type: string | null;
  sha256: string | null;
  created_by_kind: string;
  created_by: string;
  uploaded_by_kind: string | null;
  uploaded_by: string | null;
  created_at: string;
  committed_at: string | null;
  tombstoned_at: string | null;
  live_version_count?: number | string;
  retired_version_count?: number | string;
}

export function filterRowsByScope(
  rows: readonly FileListRow[],
  filter?: ArtifactScopeFilter,
): FileListRow[] {
  const normalized: FileListRow[] = [];
  for (const row of rows) {
    const provenance = parseScopeProvenance(row);
    if (provenance !== null) {
      normalized.push({ ...row, ...provenance });
    }
  }
  if (!filter) return normalized;
  const scope = filter.scope ?? "merged";
  const wantedChannel = filter.channel?.trim().toLowerCase() ?? null;
  const wantedChannelId = filter.channelId?.trim().toLowerCase() ?? null;
  return normalized.filter((row) => {
    if (scope === "workspace") return row.scope === "workspace";
    if (wantedChannelId !== null) {
      return row.scope === "channel" && row.channel_id?.toLowerCase() === wantedChannelId;
    }
    if (wantedChannel !== null) {
      return row.scope === "channel" && row.channel_slug?.toLowerCase() === wantedChannel;
    }
    if (scope === "channel") return row.scope === "channel";
    return true;
  });
}

export function resolveUniqueScopedFile(
  rows: readonly FileListRow[],
  targetFileName: string,
  options: {
    artifactKind: "file" | "brain";
    displaySelector?: string;
    filter?: ArtifactScopeFilter;
  },
): FileListRow | null {
  const lower = targetFileName.toLowerCase();
  const scoped = filterRowsByScope(rows, options.filter);
  const matches = scoped
    .filter((row) => row.name.toLowerCase() === lower)
    .sort(compareArtifactScopeProvenance);
  if (matches.length === 0) return null;
  if (matches.length === 1) return matches[0]!;
  throw new AmbiguousArtifactScopeError(
    options.artifactKind,
    options.displaySelector ?? targetFileName,
    matches.map((row) => ({
      file_id: row.file_id,
      name: row.name,
      scope: row.scope,
      channel_id: row.channel_id,
      channel_slug: row.channel_slug,
    })),
  );
}

const REQUEST_TIMEOUT_MS = 30_000;
const READ_RETRY_FLOOR_MS = 2_000;

type DeadlineTimer = ReturnType<typeof setTimeout>;

export interface ReadDeadlineOptions {
  signal?: AbortSignal;
  deadlineMs?: number;
  now?: () => number;
  schedule?: (callback: () => void, delayMs: number) => DeadlineTimer;
  cancel?: (timer: DeadlineTimer) => void;
}

export interface RetryBudgetOptions {
  deadlineMs?: number;
  timeoutMs?: number;
  retryFloorMs?: number;
  now?: () => number;
}

interface SendOptions {
  target: CloudTarget;
  workspaceId: string;
  credential: string;
  fetcher?: typeof fetch;
  commandId?: string;
}

async function sendFileCommand<T>(
  options: SendOptions,
  command: Record<string, unknown>,
): Promise<T> {
  const fetcher = options.fetcher ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetcher(commandEndpoint(options.target), {
      method: "POST",
      headers: {
        authorization: `Bearer ${options.credential}`,
        apikey: options.target.anonKey,
        "content-type": "application/json",
      },
      body: JSON.stringify(withClientBuild({
        command_id: options.commandId ?? newCommandId(),
        client_version: "0.1.0",
        workspace_id: options.workspaceId,
        stream: { kind: "workspace" },
        command,
      })),
      signal: controller.signal,
    });
  } catch (error) {
    if ((error as Error).name === "AbortError") {
      throw new FileTransportError("file command timed out", true);
    }
    throw new FileTransportError("file command failed before a response", true);
  } finally {
    clearTimeout(timer);
  }
  const body = await response.json().catch(() => null) as
    | Record<string, unknown>
    | null;
  if (!response.ok) {
    // File refusals carry {error, message}; auth-layer 403s are deliberately
    // uniform and carry neither, so the fallback stays a plain sentence.
    const code = typeof body?.error === "string" ? body.error : "http_error";
    const message = typeof body?.message === "string"
      ? body.message
      : `file command failed (HTTP ${response.status}) DEBUGBODY=${JSON.stringify(body).slice(0, 300)}`;
    const scope = typeof body?.scope === "string" ? body.scope : null;
    const limit = typeof body?.limit === "number" ? body.limit : null;
    const resets_at = typeof body?.resets_at === "string" ? body.resets_at : null;
    throw new FileCommandRefused(response.status, code, message, scope, limit, resets_at);
  }
  if (!body || typeof body !== "object") {
    throw new FileTransportError("file command returned a malformed response");
  }
  return body as T;
}

export async function fileVersionCreate(
  options: SendOptions,
  input: {
    fileId: string;
    versionId: string;
    name: string;
    declaredSizeBytes: number;
    contentType: string;
    ifVersion?: number | null;
    channel?: string | null;
    channelId?: string | null;
  },
): Promise<FileVersionCreateResult> {
  const ifVersion = input.ifVersion ?? null;
  const channel = input.channel ?? null;
  const channelId = input.channelId ?? null;
  const result = await sendFileCommand<FileVersionCreateResult>(options, {
    kind: "file_version_create",
    file_id: input.fileId,
    version_id: input.versionId,
    name: input.name,
    declared_size_bytes: input.declaredSizeBytes,
    content_type: input.contentType,
    /* The server validates an exact key set, so optional keys are sent only when
     * explicitly asked for. An unconditional workspace-base write is byte-identical
     * to what every earlier client sent. */
    ...(ifVersion === null ? {} : { if_version: ifVersion }),
    ...(channel === null ? {} : { channel }),
    ...(channelId === null ? {} : { channel_id: channelId }),
  });
  return { ...result, ...normalizeScopeProvenance(result) };
}

export async function fileVersionCommit(
  options: SendOptions,
  input: {
    fileId: string;
    versionId: string;
    sha256: string | null;
    plaintextBytes?: Uint8Array;
    previewBytes?: Uint8Array;
    extractedText?: string;
  },
): Promise<FileVersionCommitResult> {
  const result = await sendFileCommand<FileVersionCommitResult>(options, {
    kind: "file_version_commit",
    file_id: input.fileId,
    version_id: input.versionId,
    sha256: input.sha256,
    ...(input.plaintextBytes === undefined
      ? {}
      : { plaintext_bytes_b64: Buffer.from(input.plaintextBytes).toString("base64") }),
    ...(input.previewBytes === undefined
      ? {}
      : { preview_bytes_b64: Buffer.from(input.previewBytes).toString("base64") }),
    ...(input.extractedText === undefined
      ? {}
      : { extracted_text: input.extractedText }),
  });
  return { ...result, ...normalizeScopeProvenance(result) };
}

export async function fileDownloadUrl(
  options: SendOptions,
  input: {
    fileId: string;
    versionN: number | null;
    objectKind?: "original" | "preview" | "extracted_text";
  },
): Promise<FileDownloadUrlResult> {
  const result = await sendFileCommand<FileDownloadUrlResult>(options, {
    kind: "file_download_url",
    file_id: input.fileId,
    version_n: input.versionN,
    ...(input.objectKind === undefined ? {} : { object_kind: input.objectKind }),
  });
  return { ...result, ...normalizeScopeProvenance(result) };
}

export async function fileTombstone(
  options: SendOptions,
  input: { fileId: string },
): Promise<FileTombstoneResult> {
  const result = await sendFileCommand<FileTombstoneResult>(options, {
    kind: "file_tombstone",
    file_id: input.fileId,
  });
  return { ...result, ...normalizeScopeProvenance(result) };
}

export async function fileRestore(
  options: SendOptions,
  input: { fileId: string },
): Promise<FileRestoreResult> {
  const result = await sendFileCommand<FileRestoreResult>(options, {
    kind: "file_restore",
    file_id: input.fileId,
  });
  return { ...result, ...normalizeScopeProvenance(result) };
}

export async function attachmentStageCreate(
  options: SendOptions,
  input: {
    uploadId: string;
    conversationId: string;
    name: string;
    declaredSizeBytes: number;
    contentType: string;
  },
): Promise<AttachmentStageCreateResult> {
  const result = await sendFileCommand<AttachmentStageCreateResult>(options, {
    kind: "attachment_stage_create",
    upload_id: input.uploadId.toLowerCase(),
    conversation_id: input.conversationId.toLowerCase(),
    name: input.name,
    declared_size_bytes: input.declaredSizeBytes,
    content_type: input.contentType.toLowerCase(),
  });
  return { ...result, ...normalizeScopeProvenance(result) };
}

export function absoluteStorageUrl(target: CloudTarget, path: string): string {
  if (!path.startsWith("/")) {
    throw new FileTransportError(
      "the server returned a storage path that is not relative; refusing to compose a URL from it",
    );
  }
  return `${target.url}${path}`;
}

export async function putObject(
  target: CloudTarget,
  uploadPath: string,
  bytes: Uint8Array,
  contentType: string,
  fetcher: typeof fetch = fetch,
  allowExisting = false,
): Promise<"uploaded" | "already_exists"> {
  let response: Response;
  try {
    response = await fetcher(absoluteStorageUrl(target, uploadPath), {
      method: "PUT",
      headers: { "content-type": contentType },
      /* Node's Buffer types as Uint8Array<ArrayBufferLike>, which the DOM-lib
       * BodyInit rejects since TS 5.7; the runtime accepts it. */
      body: bytes as Uint8Array<ArrayBuffer>,
    });
  } catch {
    throw new FileTransportError("the upload PUT failed before a response", true);
  }
  if (!response.ok) {
    // Storage versions disagree on the HTTP status for an existing object.
    // This is only a fast path; a resumed upload lets commit check the object.
    if (allowExisting && (response.status === 409 || response.status === 400)) {
      const body = await response.json().catch(() => null) as { statusCode?: unknown; error?: unknown } | null;
      if ((response.status === 409 || body?.statusCode === "409") &&
          (body?.error === "Duplicate" || body?.error === "ResourceAlreadyExists")) return "already_exists";
    }
    throw new FileTransportError(
      allowExisting
        ? `the upload PUT was refused (HTTP ${response.status}). Retry with the same request id; the pending slot expires within three hours`
        : `the upload PUT was refused (HTTP ${response.status}). Nothing went live, and this attempt's pending slot expires on its own within three hours. Check cswarm file ls, then re-run cswarm file put — a re-run is a new upload attempt with fresh ids`,
    );
  }
  return "uploaded";
}

/**
 * One retry for incomplete requests. Writes set the flag only when no response
 * arrived and keep their same-id replay behavior. Reads also set it when the
 * response body stalls, and share one absolute budget across both attempts.
 */
export function onceRetried<T>(step: () => Promise<T>): Promise<T>;
export function onceRetried<T>(
  step: (attempt: ReadDeadlineOptions) => Promise<T>,
  budget: RetryBudgetOptions,
): Promise<T>;
export async function onceRetried<T>(
  step: (() => Promise<T>) | ((attempt: ReadDeadlineOptions) => Promise<T>),
  budget?: RetryBudgetOptions,
): Promise<T> {
  const now = budget?.now ?? Date.now;
  const deadlineMs = budget === undefined
    ? undefined
    : Math.min(
      budget.deadlineMs ?? Number.POSITIVE_INFINITY,
      now() + (budget.timeoutMs ?? REQUEST_TIMEOUT_MS),
    );
  const attempt = deadlineMs === undefined ? {} : { deadlineMs, now };
  const run = budget === undefined
    ? step as () => Promise<T>
    : () => (step as (options: ReadDeadlineOptions) => Promise<T>)(attempt);
  try {
    return await run();
  } catch (error) {
    if (error instanceof FileTransportError && error.noResponse) {
      if (
        deadlineMs !== undefined &&
        deadlineMs - now() < (budget?.retryFloorMs ?? READ_RETRY_FLOOR_MS)
      ) {
        throw error;
      }
      return await run();
    }
    throw error;
  }
}

export async function getObject(
  target: CloudTarget,
  downloadPath: string,
  fetcher: typeof fetch = fetch,
  options: ReadDeadlineOptions = {},
): Promise<Uint8Array> {
  let response: Response;
  let body: ArrayBuffer | null;
  try {
    ({ response, body } = await fetchWithDeadline(
      fetcher,
      absoluteStorageUrl(target, downloadPath),
      {},
      async (received) => received.ok ? await received.arrayBuffer() : null,
      options,
    ));
  } catch {
    throw new FileTransportError("the download did not complete", true);
  }
  if (!response.ok || body === null) {
    throw new FileTransportError(
      `the download was refused (HTTP ${response.status}); the signed URL lasts five minutes — request a fresh one with cswarm file get`,
    );
  }
  return new Uint8Array(body);
}

const CANONICAL_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * Resolves file bytes from a `file_download_url` grant:
 * - For v2 encrypted files (`download_mode: "encrypted_v2_decrypted"`), validates and
 *   decodes `content_b64` directly without issuing any raw storage GET.
 * - For v1 signed grants, downloads via `getObject(target, grant.download_path, ...)`.
 */
export async function downloadFileGrantBytes(
  target: CloudTarget,
  grant: Pick<FileDownloadUrlResult, "download_path" | "download_mode" | "content_b64">,
  fetcher: typeof fetch = fetch,
  options: ReadDeadlineOptions = {},
): Promise<Uint8Array> {
  if (
    grant.download_mode === "encrypted_v2_decrypted" ||
    (grant.download_path === null && typeof grant.content_b64 === "string")
  ) {
    if (typeof grant.content_b64 !== "string") {
      throw new FileTransportError("encrypted v2 download response is missing content_b64");
    }
    const maxEncodedLen = Math.ceil(FILE_MAX_VERSION_BYTES / 3) * 4;
    if (
      grant.content_b64.length > maxEncodedLen ||
      grant.content_b64.length % 4 !== 0 ||
      !CANONICAL_BASE64_RE.test(grant.content_b64)
    ) {
      throw new FileTransportError("encrypted v2 download response carried malformed content_b64");
    }
    const decoded = Buffer.from(grant.content_b64, "base64");
    if (decoded.byteLength > FILE_MAX_VERSION_BYTES) {
      throw new FileTransportError("encrypted v2 download exceeded the maximum file size");
    }
    return new Uint8Array(decoded.buffer, decoded.byteOffset, decoded.byteLength);
  }
  if (typeof grant.download_path !== "string" || grant.download_path.length === 0) {
    throw new FileTransportError("the server returned neither a download_path nor v2 content_b64");
  }
  return await getObject(target, grant.download_path, fetcher, options);
}

export class LocalFileExists extends Error {
  override name = "LocalFileExists";
}

type DestinationWriter = (
  path: string,
  bytes: Uint8Array,
  options: { flag: string },
) => void;

/**
 * The refusal is ATOMIC: without --force the write itself uses the `wx` flag,
 * so a file created between any earlier check and this write is refused by the
 * filesystem rather than truncated (review finding 1 — check-then-write raced).
 * The writer is injected so tests can pin the flag and the EEXIST mapping.
 */
export function writeDestination(
  destination: string,
  bytes: Uint8Array,
  force: boolean,
  writer: DestinationWriter,
): void {
  try {
    writer(destination, bytes, { flag: force ? "w" : "wx" });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      throw new LocalFileExists(
        `${destination} already exists locally; nothing was written. Pass --force to overwrite it, or --out <path> to write elsewhere`,
      );
    }
    throw error;
  }
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/* The deadline remains armed until the caller's body consumer finishes. Racing
 * the shared abort signal also bounds a fetcher or body stream that ignores the
 * signal itself; the public helpers normalize that failure to FileTransportError. */
async function fetchWithDeadline<T>(
  fetcher: typeof fetch,
  input: string,
  init: RequestInit,
  consume: (response: Response) => Promise<T>,
  options: ReadDeadlineOptions = {},
): Promise<{ response: Response; body: T }> {
  const now = options.now ?? Date.now;
  const remainingMs = options.deadlineMs === undefined
    ? REQUEST_TIMEOUT_MS
    : Math.max(0, Math.min(REQUEST_TIMEOUT_MS, options.deadlineMs - now()));
  const controller = new AbortController();
  const schedule: NonNullable<ReadDeadlineOptions["schedule"]> =
    options.schedule ?? ((callback, delayMs) => setTimeout(callback, delayMs));
  const cancel: NonNullable<ReadDeadlineOptions["cancel"]> =
    options.cancel ?? ((timer) => clearTimeout(timer));
  const signal = options.signal === undefined
    ? controller.signal
    : AbortSignal.any([options.signal, controller.signal]);
  let rejectAbort: ((reason: unknown) => void) | undefined;
  const aborted = new Promise<never>((_resolve, reject) => {
    rejectAbort = reject;
  });
  const onAbort = () => {
    rejectAbort?.(
      signal.reason instanceof Error
        ? signal.reason
        : new DOMException("The read was aborted", "AbortError"),
    );
  };
  if (signal.aborted) onAbort();
  else signal.addEventListener("abort", onAbort, { once: true });
  const timer = schedule(
    () => controller.abort(new DOMException("The read timed out", "AbortError")),
    remainingMs,
  );
  try {
    const response = await Promise.race([
      fetcher(input, { ...init, signal }),
      aborted,
    ]);
    const body = await Promise.race([consume(response), aborted]);
    return { response, body };
  } finally {
    cancel(timer);
    signal.removeEventListener("abort", onAbort);
  }
}

export type ExpectedManagementMode = "managed" | "unmanaged";

export interface ListFilesAsAgentOptions extends ReadDeadlineOptions, ArtifactScopeFilter {
  /** Ask the read edge to require live session proof (or confirm unmanaged) atomically with files. */
  requireSessionProof?: boolean;
  /** When set alongside requireSessionProof, require the response body to confirm managed_at in that direction. */
  expectedManagementMode?: ExpectedManagementMode;
}

export interface ListFilesAsHumanOptions extends ReadDeadlineOptions, ArtifactScopeFilter {}

export async function listFilesAsAgent(
  target: CloudTarget,
  credential: string,
  workspaceId: string,
  fetcher: typeof fetch = fetch,
  options: ListFilesAsAgentOptions = {},
): Promise<FileListRow[]> {
  let response: Response;
  let rawBody: string | null;
  const payload: Record<string, unknown> = {
    resource: "files",
    workspace_id: workspaceId,
    ...(options.requireSessionProof === true ? { require_session_proof: true } : {}),
    ...(options.scope !== undefined && options.scope !== "merged" ? { scope: options.scope } : {}),
    ...(options.channel !== undefined ? { channel: options.channel } : {}),
    ...(options.channelId !== undefined ? { channel_id: options.channelId } : {}),
  };
  try {
    ({ response, body: rawBody } = await fetchWithDeadline(
      fetcher,
      readEndpoint(target),
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${credential}`,
          apikey: target.anonKey,
          "content-type": "application/json",
        },
        body: JSON.stringify(payload),
        redirect: "error",
      },
      async (received) => received.ok ? await received.text() : await received.text().catch(() => null),
      options,
    ));
  } catch {
    throw new FileTransportError("the file list did not complete", true);
  }
  if (!response.ok) {
    let errBody: Record<string, unknown> | null = null;
    try {
      const parsed = rawBody === null ? null : JSON.parse(rawBody);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        errBody = parsed as Record<string, unknown>;
      }
    } catch {
      errBody = null;
    }
    const code = typeof errBody?.error === "string" ? errBody.error : "http_error";
    const message = typeof errBody?.error === "string" &&
        typeof errBody?.message === "string" &&
        errBody.message.length > 0
      ? errBody.message
      : `file list failed (HTTP ${response.status})`;
    throw new FileCommandRefused(response.status, code, message);
  }
  let body: { files?: unknown; managed_at?: unknown } | null = null;
  try {
    body = rawBody === null ? null : JSON.parse(rawBody) as { files?: unknown; managed_at?: unknown };
  } catch {
    body = null;
  }
  if (!body || !Array.isArray(body.files)) {
    throw new FileTransportError("file list returned a malformed response");
  }
  if (options.requireSessionProof === true && options.expectedManagementMode !== undefined) {
    if (options.expectedManagementMode === "unmanaged") {
      if (body.managed_at !== null) {
        throw new FileTransportError("file list did not confirm unmanaged seat");
      }
    } else if (
      typeof body.managed_at !== "string" ||
      body.managed_at.length === 0
    ) {
      throw new FileTransportError("file list did not confirm managed seat");
    }
  }
  return (body.files as FileListRow[]).flatMap((row) => {
    const provenance = parseScopeProvenance(row);
    return provenance === null ? [] : [{ ...row, ...provenance }];
  });
}

/**
 * Human list over the membership-gated swarm_read.files view — the read edge
 * function only accepts agent credentials, which is why members/status human
 * reads already go through REST the same way (workspaces.ts).
 */
export async function listFilesAsHuman(
  target: CloudTarget,
  accessToken: string,
  workspaceId: string,
  fetcher: typeof fetch = fetch,
  options: ListFilesAsHumanOptions = {},
): Promise<FileListRow[]> {
  const now = options.now ?? Date.now;
  const deadlineMs = Math.min(options.deadlineMs ?? Infinity, now() + REQUEST_TIMEOUT_MS);
  const restFetcher: typeof fetch = (input, init) => fetchRestReadRetrying(
    fetcher, input, init ?? {}, { deadlineMs, now },
  );
  const url = new URL("/rest/v1/files", target.url);
  url.searchParams.set("workspace_id", `eq.${workspaceId}`);
  if (options.scope === "workspace") {
    url.searchParams.set("channel_id", "is.null");
  } else if (options.channelId !== undefined) {
    url.searchParams.set("channel_id", `eq.${options.channelId.toLowerCase()}`);
  } else if (options.channel !== undefined) {
    url.searchParams.set("channel_slug", `eq.${options.channel.toLowerCase()}`);
  } else if (options.scope === "channel") {
    url.searchParams.set("channel_id", "not.is.null");
  }
  url.searchParams.set(
    "select",
    "file_id,name,current_version,size_bytes,content_type,sha256,created_by_kind,created_by,uploaded_by_kind,uploaded_by,created_at,committed_at,tombstoned_at,live_version_count,retired_version_count,channel_id,channel_slug,scope",
  );
  url.searchParams.set("order", "name.asc,channel_id.asc.nullsfirst,file_id.asc");
  let response: Response;
  let rawBody: string | null;
  try {
    ({ response, body: rawBody } = await fetchWithDeadline(
      restFetcher,
      url.toString(),
      {
        headers: {
          authorization: `Bearer ${accessToken}`,
          apikey: target.anonKey,
          "accept-profile": "swarm_read",
        },
      },
      async (received) => received.ok ? await received.text() : await received.text().catch(() => null),
      options,
    ));
  } catch {
    throw new FileTransportError("the file list did not complete", true);
  }
  if (!response.ok) {
    let errBody: Record<string, unknown> | null = null;
    try {
      const parsed = rawBody === null ? null : JSON.parse(rawBody);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        errBody = parsed as Record<string, unknown>;
      }
    } catch {
      errBody = null;
    }
    const code = typeof errBody?.error === "string" ? errBody.error : "http_error";
    const message = typeof errBody?.error === "string" &&
        typeof errBody?.message === "string" &&
        errBody.message.length > 0
      ? errBody.message
      : `file list failed (HTTP ${response.status})`;
    throw new FileCommandRefused(response.status, code, message);
  }
  let body: unknown = null;
  try {
    body = rawBody === null ? null : JSON.parse(rawBody);
  } catch {
    body = null;
  }
  if (!Array.isArray(body)) {
    throw new FileTransportError("file list returned a malformed response");
  }
  return (body as FileListRow[]).flatMap((row) => {
    const provenance = parseScopeProvenance(row);
    return provenance === null ? [] : [{ ...row, ...provenance }];
  });
}
