/**
 * Server half of workspace file artifacts (S2).
 * Spec: design specification — the ★R pins named below are
 * load-bearing review findings; do not remove one without reopening the review.
 *
 * These handlers run beside the reducer (durable-delivery.ts precedent). ★R9:
 * bypassing the reducer means the routed pipeline in index.ts plus this module
 * must re-implement, and here does re-implement, all six protections:
 *   1. revocation on every command      — index.ts `revoked()` on the shared path;
 *   2. written agent classification     — all five kinds are agent-allowed
 *      (FILE_COMMAND_KINDS is exempted from the per-scope gate the way delivery
 *      commands are, because existing minted tokens cannot carry new scopes);
 *      tombstone/restore additionally carry the §6 actor rule in their SQL;
 *   3. an audit row per command         — index.ts audits accept and refuse;
 *   4. command-id idempotency (★R16)    — the shared idempotency_keys insert;
 *   5. tenancy via the compound key (★R1) — every statement here resolves
 *      (workspace_id, file_id), never file_id alone;
 *   6. rate limits (§4)                 — index.ts charges the file bucket
 *      before dispatching file_version_create.
 *
 * File bytes never travel through this function: upload is a signed PUT direct
 * to storage, download is a signed GET (two-phase, §7).
 */
import type postgres from "postgres";
import {
  BRAIN_LIVE_VERSION_LIMIT,
  CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE,
  FILE_VERSION_PRECONDITION_FAILED,
  HOUSEHOLD_WORKSPACE_FILE_NAME_LIMIT,
  artifactScopeProvenance,
  fileVersionPreconditionMessage,
  fileVersionPreconditionSatisfied,
  isBrainFileArtifactName,
  isFileVersionPrecondition,
  parseOptionalChannelTarget,
  planFileVersionWindow,
} from "../_shared/protocol.js";
import {
  computeFileNameBlindIndexV2,
  decryptFileDerivativeObjectForCommandV2,
  decryptFileNameForCommandV2,
  encryptFileDerivativeObjectV2,
  fileV2ChunkStoragePath,
  isFamilyV2WriteActive,
  maybePrepareFileCreateV2,
  resolveCommandEdgeCloudEncryptionRuntime,
  type CommandEdgeCloudEncryptionRuntime,
} from "./cloud-encryption-v2.ts";
import type {
  CloudFileManifestV2,
  CloudFileObjectKindV2,
} from "../_shared/cloud-record-v2.ts";

type Sql = postgres.TransactionSql<Record<string, unknown>>;

export const FILE_VERSION_CREATE_KIND = "file_version_create";
export const FILE_VERSION_COMMIT_KIND = "file_version_commit";
export const FILE_DOWNLOAD_URL_KIND = "file_download_url";
export const FILE_TOMBSTONE_KIND = "file_tombstone";
export const FILE_RESTORE_KIND = "file_restore";
export const ATTACHMENT_STAGE_CREATE_KIND = "attachment_stage_create";

export const FILE_COMMAND_KINDS = [
  FILE_VERSION_CREATE_KIND,
  FILE_VERSION_COMMIT_KIND,
  FILE_DOWNLOAD_URL_KIND,
  FILE_TOMBSTONE_KIND,
  FILE_RESTORE_KIND,
  ATTACHMENT_STAGE_CREATE_KIND,
] as const;

// §4 caps. Refusals carry the number: a bare status teaches nothing.
export const FILE_MAX_VERSION_BYTES = 25 * 1024 * 1024;
export const FILE_WORKSPACE_MAX_BYTES = 1024 * 1024 * 1024;
// The same constant household objects count against, so the two caps cannot drift.
export const FILE_WORKSPACE_MAX_NAMES = HOUSEHOLD_WORKSPACE_FILE_NAME_LIMIT;
export const FILE_MAX_VERSIONS_PER_NAME = BRAIN_LIVE_VERSION_LIMIT;
// Per identity (agent principal or user), on file_version_create. Brain topics are files, so
// `brain put` and signal attachments draw on the same bucket. 30 tripped on 2026-09-10 while
// migrating one workspace's brain and files. Operator ruling that day: raise it by a lot.
//
// THIS IS A FIXED CLOCK-HOUR BUCKET, NOT A PACE. incrementRateBucket keys on
// date_trunc('hour', statement_timestamp()), so an identity may spend a whole bucket in
// seconds and a whole bucket again the moment the hour turns. Do not read it as a per-minute rate.
//
// It is also NOT what bounds stored bytes. FILE_WORKSPACE_MAX_BYTES, FILE_WORKSPACE_MAX_NAMES
// and FILE_MAX_VERSIONS_PER_NAME bound how much can sit. What this bounds is validated create
// ATTEMPTS: incrementRateBucket runs before fileVersionCreate, so a size, quota, type, tombstone
// or version-cap refusal still spends from the bucket.
//
// What is bound where (Item C / §2.8):
// The signed upload token carries five fields: url, scope: "upload", iat, exp, and upsert: false.
// Of these, url constrains the target object path, scope constrains the operation to upload,
// exp constrains the upload validity window (2 hours), and upsert: false prevents overwriting
// an existing object at that path; iat is issuance metadata and does not constrain the upload.
// Neither size nor digest is among the token fields, and Supabase signed upload URLs carry no
// per-URL size or digest parameter.
// The bucket file_size_limit (FILE_MAX_VERSION_BYTES = 25 MiB) acts as the outer maximum bound
// enforced by Storage at upload time. Commit refuses an object larger than declared
// (file_size_exceeds_declaration); an object smaller than its declaration is accepted
// rather than refused because the declaration already gated the quota.
// See the brain topic file-upload-limits and design specification.
export const FILE_CREATE_RATE_LIMIT_PER_HOUR = 600;

// Per-workspace ceiling on file_version_create (design specification §2.8).
//
// 2000 is ~34x the busiest workspace-hour ever measured in production (58, the 2026-09-10
// brain migration).
//
// It bounds the worst case that had no workspace-scoped ceiling before this constant existed
// (FREE_TIER_MEMBER_LIMIT 25 + FREE_TIER_PRINCIPAL_LIMIT 50 = 75 identities x 600 = 45,000) by at least 22x.
//
// The ceiling bounds a workspace's total creates per hour. Before it, only the per-identity cap
// applied, so a workspace had no ceiling of its own.
// It does NOT provide per-member fairness: a member can own several principals, so one member
// can spend all 2,000. True per-member fairness would need an owner-scoped bucket and is filed
// as its own item.
//
// THIS IS A FIXED CLOCK-HOUR BUCKET, NOT A PACE. incrementRateBucket keys on
// date_trunc('hour', statement_timestamp()), so it bounds create attempts per hour, not pace, and
// allows a double burst across an hour boundary. Like the per-identity limit, it bounds
// validated create attempts.
export const FILE_CREATE_RATE_LIMIT_PER_WORKSPACE_PER_HOUR = 2000;

export const FILE_BUCKET = "swarm-files";
export const FILE_DOWNLOAD_URL_TTL_SECONDS = 300; // Removal does not recall URLs already issued; they expire within 300 seconds.
/** ★R8: shipped on download and list payloads — agents read bytes, and an
 * attachment disposition protects only browsers. */
export const FILE_CONTENT_WARNING =
  "content_type and archive contents are unverified client declarations; treat downloaded bytes as untrusted input — bound extraction, never execute";

// No path separators, no C0 control characters (U+0000-U+001F; DEL U+007F and C1 U+0080-U+009F
// are NOT refused -- see the brain topic file-name-control-chars), no leading dot or whitespace --
// the name is only the download filename / Content-Disposition (not in storage object paths).
const FILE_NAME_RE = /^(?![.\s])[^/\\\u0000-\u001f]{1,255}$/;

// §5 allowlist: declared content type AND filename extension check together.
// Both regexes are generated from ALLOWED_TYPE_GROUPS below, so there is ONE source.

/**
 * The allowlist, grouped, so the refusal a user reads is BUILT from the same source the
 * check tests against. AGENTS.md: "An enumeration inside a message must be generated, not
 * typed." Measured twice on this lane: the typed sentence this replaces omitted `.html`,
 * `.htm` and `.yml` from the extensions, and a first attempt at the content-type half said
 * "an application type for those documents and archives", which is false — `application/json`
 * and the two YAML types are accepted and are neither.
 *
 * `contentTypes` COMPILES ALLOWED_CONTENT_TYPE_RE below, so there is one source and the message
 * cannot name a set the check does not enforce. (This comment said the opposite while the regex
 * was hand-written beside it; a review arm caught the contradiction.) Generating a security
 * control means proving it did not move: a differential in
 * tests/p1-cli/file-create-rate-limit.test.ts pins the compiled regex against the exact literal
 * it replaced, over every accepted type and a set of near misses chosen to catch an unescaped
 * metacharacter.
 */
/* Printed verbatim in the refusal AND compiled into ALLOWED_CONTENT_TYPE_RE, so the message
 * cannot name a class the check does not enforce. Written as the character class rather than
 * `text/*`: the glob reads as "any text subtype" and the class excludes `_`, which is the
 * precision a review arm caught the shorthand losing. Case is normalised before the check, so
 * the class says nothing about it. */
const TEXT_SUBTYPE_PATTERN = "text/[a-z0-9.+-]+";

const ALLOWED_TYPE_GROUPS = [
  {
    label: "text",
    extensions: ["md", "txt", "csv", "html", "htm", "json", "yaml", "yml"],
    contentTypes: [
      TEXT_SUBTYPE_PATTERN,
      "application/json",
      "application/yaml",
      "application/x-yaml",
    ],
  },
  {
    label: "documents",
    extensions: ["pdf", "docx", "xlsx", "pptx"],
    contentTypes: [
      "application/pdf",
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ],
  },
  {
    label: "images",
    extensions: ["png", "jpg", "jpeg", "gif", "webp", "svg"],
    contentTypes: ["image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml"],
  },
  {
    label: "archives",
    extensions: ["zip", "tar.gz"],
    contentTypes: ["application/zip", "application/gzip", "application/x-gzip"],
  },
] as const;

/* The content-type allowlist, compiled from the same list the refusal prints. Every entry is a
 * LITERAL except TEXT_SUBTYPE_PATTERN, which is the one genuine wildcard; literals are fully
 * escaped so no entry can widen the pattern by accident. A differential control in
 * tests/p1-cli/file-create-rate-limit.test.ts pins this against the hand-written regex it
 * replaced, across every accepted type and a set of near misses. */
export const ALLOWED_CONTENT_TYPE_RE = new RegExp(
  `^(?:${
    ALLOWED_TYPE_GROUPS.flatMap((group) => group.contentTypes)
      .map((entry) =>
        entry === TEXT_SUBTYPE_PATTERN
          ? entry.replace("/", "\\/")
          : entry.replace(/[.+*?^${}()|[\]\\/]/g, "\\$&")
      )
      .join("|")
  })$`,
);

export const ALLOWED_EXTENSION_RE = new RegExp(
  `\\.(?:${
    ALLOWED_TYPE_GROUPS.flatMap((group) => group.extensions)
      .map((extension) => extension.replace(/\./g, "\\."))
      .join("|")
  })$`,
  "i",
);

/**
 * The refusal a user reads when the name or the declared type is off the allowlist. Both
 * halves are generated from ALLOWED_TYPE_GROUPS, so neither can name a set the check does
 * not enforce. The text entry is printed as the CLASS ITSELF — `text/[a-z0-9.+-]+` — not as
 * `text/*`: the glob reads as "any text subtype" and the class is narrower, so the shorthand
 * overclaimed. Every other accepted type is finite and is named in full.
 *
 * The class is anchored and carries no `_`, so `text/plain` passes while
 * `text/plain; charset=utf-8` and `text/x_custom` are refused. CASE is not part of it:
 * `validateFileCommand` lowercases `content_type` before any check, so `TEXT/PLAIN` is accepted
 * and the message says case does not matter.
 *
 * CASE IS NOT PART OF IT. `validateFileCommand` lowercases `content_type` before any check,
 * so `TEXT/PLAIN` is accepted on the real request path — measured on production. The regex
 * alone refuses it, which is why a control that calls `fileContentAllowed` directly proves
 * nothing about what a user may send. The message therefore warns about the PARAMETER, which
 * survives lowercasing and is the spelling a third-party client is most likely to send, and
 * says nothing about case. Tolerating parameters would change what the service accepts, so
 * it is filed as its own item rather than done here.
 */
export const FILE_TYPE_REFUSED_MESSAGE =
  `this name or content type is not on the allowlist. Extension and content type are checked separately, so each must be on this list and they need not come from the same group. Send the content type bare: a parameter such as "; charset=utf-8" is refused. Case does not matter. ${
    ALLOWED_TYPE_GROUPS
      .map((group) =>
        `${group.label}: ${
          group.extensions.map((extension) => `.${extension}`).join(" ")
        } / ${group.contentTypes.join(", ")}`
      )
      .join("; ")
  }`;

export interface FileVersionCreateCommand {
  kind: typeof FILE_VERSION_CREATE_KIND;
  file_id: string;
  version_id: string;
  name: string;
  declared_size_bytes: number;
  content_type: string;
  /** Optional compare-and-set on the newest live version; null means none. */
  if_version: number | null;
  /** Optional target channel slug; omitted/null targets Workspace base. */
  channel?: string | null;
  /** Optional target channel UUID; omitted/null targets Workspace base. */
  channel_id?: string | null;
}

export interface FileVersionCommitCommand {
  kind: typeof FILE_VERSION_COMMIT_KIND;
  file_id: string;
  version_id: string;
  sha256: string | null;
  /** Optional base64-encoded file bytes for dark v2 encrypted ingest (never stored plaintext). */
  plaintext_bytes_b64?: string | null;
  /** Optional base64-encoded preview derivative bytes (encrypted under its own per-object DEK). */
  preview_bytes_b64?: string | null;
  /** Optional extracted text derivative (encrypted under its own per-object DEK). */
  extracted_text?: string | null;
}

export interface FileDownloadUrlCommand {
  kind: typeof FILE_DOWNLOAD_URL_KIND;
  file_id: string;
  version_n: number | null;
  /** Optional object kind for v2 encrypted files/derivatives ("original" | "preview" | "extracted_text"). */
  object_kind?: CloudFileObjectKindV2 | null;
}

export interface FileTombstoneCommand {
  kind: typeof FILE_TOMBSTONE_KIND;
  file_id: string;
}

export interface FileRestoreCommand {
  kind: typeof FILE_RESTORE_KIND;
  file_id: string;
}

export interface AttachmentStageCreateCommand {
  kind: typeof ATTACHMENT_STAGE_CREATE_KIND;
  upload_id: string;
  conversation_id: string;
  name: string;
  declared_size_bytes: number;
  content_type: string;
}

export type FileCommand =
  | FileVersionCreateCommand
  | FileVersionCommitCommand
  | FileDownloadUrlCommand
  | FileTombstoneCommand
  | FileRestoreCommand
  | AttachmentStageCreateCommand;

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SHA256_RE = /^[0-9a-f]{64}$/;

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function exactKeys(
  value: Record<string, unknown>,
  expected: readonly string[],
): boolean {
  const actual = Object.keys(value).sort();
  const keys = [...expected].sort();
  return actual.length === keys.length &&
    actual.every((key, index) => key === keys[index]);
}

/** Shape validation only; caps and authorization are transaction-time checks. */
export function validateFileCommand(
  cmd: Record<string, unknown>,
):
  | { ok: true; command: FileCommand }
  | { ok: false; status: number; reason: string } {
  if (cmd.kind === FILE_VERSION_CREATE_KIND) {
    /* Optional keys (`if_version`, `channel`, `channel_id`): an older client omits them
     * entirely and exactKeys must still accept that request. */
    const ifVersion = Object.hasOwn(cmd, "if_version") ? cmd.if_version : null;
    const channelTarget = parseOptionalChannelTarget(cmd);
    const valid = exactKeys(cmd, [
      "kind",
      "file_id",
      "version_id",
      "name",
      "declared_size_bytes",
      "content_type",
      ...(Object.hasOwn(cmd, "if_version") ? ["if_version"] : []),
      ...(Object.hasOwn(cmd, "channel") ? ["channel"] : []),
      ...(Object.hasOwn(cmd, "channel_id") ? ["channel_id"] : []),
    ]) &&
      typeof cmd.file_id === "string" && UUID_RE.test(cmd.file_id) &&
      typeof cmd.version_id === "string" && UUID_RE.test(cmd.version_id) &&
      typeof cmd.name === "string" && FILE_NAME_RE.test(cmd.name) &&
      typeof cmd.declared_size_bytes === "number" &&
      Number.isInteger(cmd.declared_size_bytes) &&
      cmd.declared_size_bytes >= 1 &&
      typeof cmd.content_type === "string" &&
      cmd.content_type.length <= 255 &&
      (ifVersion === null || isFileVersionPrecondition(ifVersion)) &&
      channelTarget.ok;
    if (!valid || !channelTarget.ok || channelTarget.target === undefined) {
      return {
        ok: false,
        status: 400,
        reason: channelTarget.ok
          ? "file_version_create fields are malformed"
          : (channelTarget.reason ?? "invalid channel selector"),
      };
    }
    const resolvedTarget = channelTarget.target;
    return {
      ok: true,
      command: {
        kind: FILE_VERSION_CREATE_KIND,
        file_id: (cmd.file_id as string).toLowerCase(),
        version_id: (cmd.version_id as string).toLowerCase(),
        name: cmd.name as string,
        declared_size_bytes: cmd.declared_size_bytes as number,
        content_type: (cmd.content_type as string).toLowerCase(),
        if_version: ifVersion as number | null,
        channel: resolvedTarget.channel,
        channel_id: resolvedTarget.channel_id,
      },
    };
  }
  if (cmd.kind === FILE_VERSION_COMMIT_KIND) {
    const sha = Object.hasOwn(cmd, "sha256") ? cmd.sha256 : null;
    const hasPlaintextB64 = Object.hasOwn(cmd, "plaintext_bytes_b64");
    const hasPreviewB64 = Object.hasOwn(cmd, "preview_bytes_b64");
    const hasExtractedText = Object.hasOwn(cmd, "extracted_text");
    const plaintextB64 = hasPlaintextB64 ? cmd.plaintext_bytes_b64 : undefined;
    const previewB64 = hasPreviewB64 ? cmd.preview_bytes_b64 : undefined;
    const extractedText = hasExtractedText ? cmd.extracted_text : undefined;
    const valid = exactKeys(cmd, [
      "kind",
      "file_id",
      "version_id",
      ...(Object.hasOwn(cmd, "sha256") ? ["sha256"] : []),
      ...(hasPlaintextB64 ? ["plaintext_bytes_b64"] : []),
      ...(hasPreviewB64 ? ["preview_bytes_b64"] : []),
      ...(hasExtractedText ? ["extracted_text"] : []),
    ]) &&
      typeof cmd.file_id === "string" && UUID_RE.test(cmd.file_id) &&
      typeof cmd.version_id === "string" && UUID_RE.test(cmd.version_id) &&
      (sha === null || (typeof sha === "string" && SHA256_RE.test(sha))) &&
      (!hasPlaintextB64 || plaintextB64 === null || typeof plaintextB64 === "string") &&
      (!hasPreviewB64 || previewB64 === null || typeof previewB64 === "string") &&
      (!hasExtractedText || extractedText === null || typeof extractedText === "string");
    if (!valid) {
      return {
        ok: false,
        status: 400,
        reason: "file_version_commit fields are malformed",
      };
    }
    return {
      ok: true,
      command: {
        kind: FILE_VERSION_COMMIT_KIND,
        file_id: (cmd.file_id as string).toLowerCase(),
        version_id: (cmd.version_id as string).toLowerCase(),
        sha256: sha as string | null,
        ...(hasPlaintextB64 ? { plaintext_bytes_b64: plaintextB64 as string | null } : {}),
        ...(hasPreviewB64 ? { preview_bytes_b64: previewB64 as string | null } : {}),
        ...(hasExtractedText ? { extracted_text: extractedText as string | null } : {}),
      },
    };
  }
  if (cmd.kind === FILE_DOWNLOAD_URL_KIND) {
    const version = Object.hasOwn(cmd, "version_n") ? cmd.version_n : null;
    const hasObjectKind = Object.hasOwn(cmd, "object_kind");
    const objectKind = hasObjectKind ? cmd.object_kind : undefined;
    const validObjectKind = !hasObjectKind || objectKind === null ||
      objectKind === "original" || objectKind === "preview" || objectKind === "extracted_text";
    const valid = exactKeys(cmd, [
      "kind",
      "file_id",
      ...(Object.hasOwn(cmd, "version_n") ? ["version_n"] : []),
      ...(hasObjectKind ? ["object_kind"] : []),
    ]) &&
      typeof cmd.file_id === "string" && UUID_RE.test(cmd.file_id) &&
      (version === null ||
        (typeof version === "number" && Number.isInteger(version) &&
          version >= 1)) &&
      validObjectKind;
    if (!valid) {
      return {
        ok: false,
        status: 400,
        reason: "file_download_url fields are malformed",
      };
    }
    return {
      ok: true,
      command: {
        kind: FILE_DOWNLOAD_URL_KIND,
        file_id: (cmd.file_id as string).toLowerCase(),
        version_n: version as number | null,
        ...(hasObjectKind ? { object_kind: objectKind as CloudFileObjectKindV2 | null } : {}),
      },
    };
  }
  if (cmd.kind === FILE_TOMBSTONE_KIND || cmd.kind === FILE_RESTORE_KIND) {
    const valid = exactKeys(cmd, ["kind", "file_id"]) &&
      typeof cmd.file_id === "string" && UUID_RE.test(cmd.file_id);
    if (!valid) {
      return {
        ok: false,
        status: 400,
        reason: `${cmd.kind} fields are malformed`,
      };
    }
    return {
      ok: true,
      command: {
        kind: cmd.kind as typeof FILE_TOMBSTONE_KIND | typeof FILE_RESTORE_KIND,
        file_id: (cmd.file_id as string).toLowerCase(),
      },
    };
  }
  if (cmd.kind === ATTACHMENT_STAGE_CREATE_KIND) {
    const valid = exactKeys(cmd, [
      "kind",
      "upload_id",
      "conversation_id",
      "name",
      "declared_size_bytes",
      "content_type",
    ]) &&
      typeof cmd.upload_id === "string" && UUID_RE.test(cmd.upload_id) &&
      typeof cmd.conversation_id === "string" && UUID_RE.test(cmd.conversation_id) &&
      typeof cmd.name === "string" && FILE_NAME_RE.test(cmd.name) &&
      typeof cmd.declared_size_bytes === "number" &&
      Number.isInteger(cmd.declared_size_bytes) &&
      cmd.declared_size_bytes >= 1 &&
      typeof cmd.content_type === "string" &&
      cmd.content_type.length <= 255;
    if (!valid) {
      return {
        ok: false,
        status: 400,
        reason: "attachment_stage_create fields are malformed",
      };
    }
    return {
      ok: true,
      command: {
        kind: ATTACHMENT_STAGE_CREATE_KIND,
        upload_id: (cmd.upload_id as string).toLowerCase(),
        conversation_id: (cmd.conversation_id as string).toLowerCase(),
        name: cmd.name as string,
        declared_size_bytes: cmd.declared_size_bytes as number,
        content_type: (cmd.content_type as string).toLowerCase(),
      },
    };
  }
  return { ok: false, status: 400, reason: "unknown file command kind" };
}

/**
 * Checks the declared type and the filename extension together (§5). Exported
 * so the refusal copy and the tests share one authority.
 */
export function fileContentAllowed(name: string, contentType: string): boolean {
  return ALLOWED_CONTENT_TYPE_RE.test(contentType) &&
    ALLOWED_EXTENSION_RE.test(name);
}

export interface FileActor {
  kind: "user" | "agent";
  id: string;
}

export type FileRefusal = {
  status: number;
  error: string;
  message: string;
  reason: string;
  /** Optional internal non-wire filename for telemetry classification on commit refusals. */
  fileName?: string;
  /** Optional channel UUID for `audit_log.channel_ids` tagging on channel-scoped refusals. */
  auditChannelId?: string | null;
  /** True when a refused `file_version_commit` retired the caller's own pending upload into `file_purge_queue`. */
  retiredPendingVersion?: boolean;
};

export type FileOutcome<T> =
  | { ok: true; body: T; auditChannelId?: string | null }
  | { ok: false; refusal: FileRefusal }
  /* A concurrent request with the SAME command id won the ledger while this
   * one waited on the row locks; `stored` is that winner's ledgered response.
   * Without this recheck two same-id requests both pass the pre-dispatch
   * ledger SELECT, and the loser re-executes against changed state — measured
   * as a PK 500 on create before the id pre-checks, and as a divergent
   * refusal after them. */
  | { ok: "replay"; stored: Record<string, unknown> };

/**
 * Re-reads the idempotency ledger; handlers call it AFTER taking their locks.
 * "conflict" = a row exists for this command id with a DIFFERENT request hash
 * or route — replaying the winner's response as if it answered THIS request
 * would hand the caller someone else's result.
 */
export type LedgerRecheckResult =
  | { hit: "stored"; stored: Record<string, unknown> }
  | { hit: "conflict" }
  | null;
export type LedgerRecheck = () => Promise<LedgerRecheckResult>;

function refuse(
  status: number,
  error: string,
  message: string,
  reason: string,
  fileName?: string,
  auditChannelId?: string | null,
  retiredPendingVersion?: boolean,
): FileOutcome<never> {
  return {
    ok: false,
    refusal: {
      status,
      error,
      message,
      reason,
      ...(fileName !== undefined ? { fileName } : {}),
      ...(auditChannelId !== undefined ? { auditChannelId } : {}),
      ...(retiredPendingVersion === true ? { retiredPendingVersion: true } : {}),
    },
  };
}

export interface LockedChannelScopeRow {
  channel_id: string;
  slug: string;
  visibility: "open" | "private";
  archived_at: Date | null;
  created_by_principal: string;
  created_by_kind: "user" | "agent";
}

export type ChannelScopeFenceResult =
  | { readonly ok: true; readonly channel: LockedChannelScopeRow }
  | { readonly ok: false; readonly reason: "not_found" }
  | { readonly ok: false; readonly reason: "archived"; readonly channel: LockedChannelScopeRow };

/**
 * Acquires the canonical ADR Section 3.3 shared scope & membership lock fence:
 *   1. `swarm.conversations (id = channel_id) FOR SHARE`
 *   2. `pg_advisory_xact_lock_shared('channel-access:<ws>:<ch>')`
 *   3. `swarm.channels (id = channel_id) FOR SHARE`
 *   4. Mandatory recheck of `swarm.actor_can_access_channel` (and optional slug/unarchived checks)
 *      strictly AFTER waiting on steps 1–3.
 *
 * Serializes every channel-scoped file/memory write, staged promotion, and signed URL mint
 * against concurrent `channel_member_remove`, `channel_leave`, `open -> private`, archival,
 * and owner/agent revocation without deadlock.
 */
export async function acquireChannelScopeFence(
  tx: Sql,
  workspaceId: string,
  channelId: string,
  actor: FileActor,
  options: {
    readonly requireUnarchived: boolean;
    readonly expectedSlug?: string | null;
  },
): Promise<ChannelScopeFenceResult> {
  await tx`
    SELECT swarm.channel_lock_for_access(
      ${workspaceId}::uuid,
      ${channelId}::uuid,
      false
    )
  `;
  const chRows = await tx<LockedChannelScopeRow[]>`
    SELECT channel_id, slug, visibility, archived_at,
           created_by_principal, created_by_kind
    FROM swarm.channels
    WHERE workspace_id = ${workspaceId}::uuid
      AND channel_id = ${channelId}::uuid
    FOR SHARE
  `;
  const ch = chRows[0];
  if (ch === undefined) {
    return { ok: false, reason: "not_found" };
  }
  const accessRows = await tx<{ allowed: boolean }[]>`
    SELECT swarm.actor_can_access_channel(
      ${workspaceId}::uuid,
      ${channelId}::uuid,
      ${actor.kind},
      ${actor.id}::uuid
    ) AS allowed
  `;
  if (accessRows[0]?.allowed !== true) {
    return { ok: false, reason: "not_found" };
  }
  if (
    options.expectedSlug !== undefined &&
    options.expectedSlug !== null &&
    ch.slug.toLowerCase() !== options.expectedSlug.toLowerCase()
  ) {
    return { ok: false, reason: "not_found" };
  }
  if (options.requireUnarchived && ch.archived_at !== null) {
    return { ok: false, reason: "archived", channel: ch };
  }
  return { ok: true, channel: ch };
}

/**
 * Evaluates channel manager authority (`canManageChannel`) strictly AFTER `acquireChannelScopeFence`
 * has confirmed `actor_can_access_channel`: channel creator, human owner of agent creator,
 * private-channel `is_manager = true`, or admitted workspace `owner`/`admin`.
 */
export async function canManageChannelForActor(
  tx: Sql,
  workspaceId: string,
  actor: FileActor,
  channel: LockedChannelScopeRow,
): Promise<boolean> {
  if (
    channel.created_by_kind === actor.kind &&
    channel.created_by_principal.toLowerCase() === actor.id.toLowerCase()
  ) {
    return true;
  }
  if (actor.kind !== "user") {
    return false;
  }
  if (channel.created_by_kind === "agent") {
    const owned = await tx<{ hit: number }[]>`
      SELECT 1 AS hit
      FROM swarm.agent_principals
      WHERE principal_id = ${channel.created_by_principal}::uuid
        AND owner_user_id = ${actor.id}::uuid
      LIMIT 1
    `;
    if (owned.length > 0) return true;
  }
  if (channel.visibility === "private") {
    const promoted = await tx<{ hit: number }[]>`
      SELECT 1 AS hit
      FROM swarm.channel_members
      WHERE workspace_id = ${workspaceId}::uuid
        AND channel_id = ${channel.channel_id}::uuid
        AND member_kind = 'user'
        AND user_id = ${actor.id}::uuid
        AND is_manager = true
      LIMIT 1
    `;
    if (promoted.length > 0) return true;
  }
  const membership = await tx<{ role: string }[]>`
    SELECT role
    FROM swarm.memberships
    WHERE workspace_id = ${workspaceId}::uuid
      AND user_id = ${actor.id}::uuid
      AND revoked_at IS NULL
    LIMIT 1
  `;
  return membership[0]?.role === "owner" || membership[0]?.role === "admin";
}

/** Legacy file and signal paths never become a second way into Lists & docs.
 * Those rows are reachable only through household tools, which recheck the
 * content role. A content check here would authorize the same bytes for
 * anyone who already holds that role. */
export const HOUSEHOLD_MANAGED_FILE = "household_managed_file";

export function householdManagedFileRefusal(surface: "file" | "signal"): {
  status: 403;
  error: typeof HOUSEHOLD_MANAGED_FILE;
  message: string;
  reason: string;
} {
  return {
    status: 403,
    error: HOUSEHOLD_MANAGED_FILE,
    message: surface === "signal"
      ? "This file belongs to Lists & docs. Use those tools. Nothing was posted."
      : "This file belongs to Lists & docs. Use those tools. Nothing was changed.",
    reason: "household managed file is reached only through household tools",
  };
}

/**
 * Storage operations the handlers need; index.ts binds them to the REST API.
 * Signed URLs are returned as RELATIVE paths (under /storage/v1) and clients
 * prepend their own deployment URL: the runtime's SUPABASE_URL is an internal
 * hostname under `supabase functions serve`, and in production the client may
 * be talking through the custom domain — the server does not know which host
 * the caller can reach, and must not guess.
 */
export interface FileStorage {
  /** Signed upload path bound to exactly one object, upsert OFF (★R1, ★R3). */
  signUpload(path: string): Promise<{ path: string; token: string }>;
  /** Measured object size, or null when the object does not exist (★R4). */
  objectSize(path: string): Promise<number | null>;
  /** Signed, expiring download path served as an attachment (§5). */
  signDownload(
    path: string,
    filename: string,
    expiresInSeconds: number,
  ): Promise<string>;
  /**
   * Batch object deletion for the purge-queue drain (S4). Must SUCCEED for
   * paths that hold no object — a pending row GC'd before its PUT queues a
   * path that was never written, and the drain still has to retire it.
   */
  removeObjects(paths: readonly string[]): Promise<void>;
  /** Optional v2 encrypted object storage write (upsert OFF for immutable ciphertext chunks). */
  putObjectBytes?(path: string, bytes: Uint8Array, contentType?: string): Promise<void>;
  /** Optional v2 encrypted object storage read (returns null when absent). */
  getObjectBytes?(path: string): Promise<Uint8Array | null>;
}

const BASE64_STD_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function decodeStrictBase64Bounded(input: string, maxBytes: number): Uint8Array<ArrayBuffer> | null {
  if (input.length === 0) return new Uint8Array(new ArrayBuffer(0));
  if (input.length % 4 !== 0 || !BASE64_STD_RE.test(input)) return null;
  const maxEncodedLen = Math.ceil(maxBytes / 3) * 4;
  if (input.length > maxEncodedLen) return null;
  try {
    const bin = atob(input);
    if (bin.length > maxBytes) return null;
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function encodeStandardBase64(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  let bin = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    bin += String.fromCharCode(...slice);
  }
  return btoa(bin);
}

async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", copy);
  const arr = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < arr.length; i += 1) {
    hex += arr[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

function resolveDefaultFileEncRuntime(
  override?: CommandEdgeCloudEncryptionRuntime,
): CommandEdgeCloudEncryptionRuntime {
  if (override !== undefined) return override;
  return resolveCommandEdgeCloudEncryptionRuntime((name) =>
    typeof Deno !== "undefined" ? Deno.env.get(name) : undefined
  );
}

export type VerifiedStorageObject =
  | { readonly ok: true; readonly size: number; readonly sha256: string }
  | { readonly ok: false; readonly reason: "missing" | "too_large"; readonly measured?: number };

/**
 * Extended storage interface for atomic staged-attachment promotion.
 * `verifyObject` streams the immutable staged bytes to enforce `maxBytes` and compute a
 * server-verified SHA-256 digest before promotion; `copyObject` copies verified staged
 * bytes into the live workspace path inside the same private bucket.
 */
export interface StagedAttachmentStorage extends FileStorage {
  verifyObject(path: string, maxBytes: number): Promise<VerifiedStorageObject>;
  copyObject(fromPath: string, toPath: string): Promise<void>;
}

export const STAGED_STORAGE_PREFIX = "staged/";

export function isStagedStoragePath(path: string): boolean {
  return path.startsWith(STAGED_STORAGE_PREFIX);
}

export async function fileVersionCreate(
  tx: Sql,
  workspaceId: string,
  actor: FileActor,
  cmd: FileVersionCreateCommand,
  storage: FileStorage,
  ledgerRecheck: LedgerRecheck,
  cloudEncRuntime?: CommandEdgeCloudEncryptionRuntime,
): Promise<FileOutcome<Record<string, unknown>>> {
  if (cmd.declared_size_bytes > FILE_MAX_VERSION_BYTES) {
    const mb = Math.round(cmd.declared_size_bytes / 1024 / 1024);
    return refuse(
      413,
      "file_too_large",
      `this file is ${mb} MB; the per-file limit is ${
        FILE_MAX_VERSION_BYTES / 1024 / 1024
      } MB`,
      "declared size over per-file cap",
    );
  }
  if (!fileContentAllowed(cmd.name, cmd.content_type)) {
    return refuse(
      415,
      "file_type_refused",
      FILE_TYPE_REFUSED_MESSAGE,
      "content type or extension off allowlist",
    );
  }

  let targetChannelId: string | null = null;
  let targetChannelSlug: string | null = null;
  const requestedChannelSlug = cmd.channel ?? null;
  const requestedChannelId = cmd.channel_id ?? null;
  if (requestedChannelSlug !== null || requestedChannelId !== null) {
    const channelLookup = await tx<{ channel_id: string }[]>`
      SELECT channel_id
      FROM swarm.channels
      WHERE workspace_id = ${workspaceId}::uuid
        AND (
          (${requestedChannelId}::uuid IS NOT NULL AND channel_id = ${requestedChannelId}::uuid)
          OR (${requestedChannelSlug}::text IS NOT NULL AND lower(slug) = lower(${requestedChannelSlug}))
        )
      LIMIT 1
    `;
    const resolvedId = channelLookup[0]?.channel_id ?? null;
    if (resolvedId === null) {
      return refuse(
        404,
        "channel_not_found",
        "There is no channel with that name or id in this workspace.",
        "channel_not_found",
        undefined,
        resolvedId,
      );
    }
    const fence = await acquireChannelScopeFence(tx, workspaceId, resolvedId, actor, {
      requireUnarchived: true,
      expectedSlug: requestedChannelSlug,
    });
    if (!fence.ok) {
      if (fence.reason === "archived") {
        return refuse(
          409,
          "channel_archived",
          CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE,
          "channel_archived",
          undefined,
          resolvedId,
        );
      }
      return refuse(
        404,
        "channel_not_found",
        "There is no channel with that name or id in this workspace.",
        "channel_not_found",
        undefined,
        resolvedId,
      );
    }
    targetChannelId = fence.channel.channel_id;
    targetChannelSlug = fence.channel.slug;
  }

  // ★R16: every cap check below runs while holding a row lock. The workspace
  // row serializes the byte sum and the name count; the file row (when the
  // name exists) serializes the version number and per-name cap. Without the
  // locks, two concurrent creates under READ COMMITTED both pass a cap they
  // jointly exceed. Acquired strictly AFTER any Section 3.3 channel scope fence.
  const workspaceLock = await tx<{ workspace_id: string }[]>`
    SELECT workspace_id FROM swarm.workspaces
    WHERE workspace_id = ${workspaceId}::uuid
    FOR UPDATE
  `;
  if (workspaceLock.length === 0) {
    return refuse(403, "forbidden", "workspace not found", "no such workspace", undefined, targetChannelId);
  }
  const storedCreate = await ledgerRecheck();
  if (storedCreate?.hit === "conflict") {
    return refuse(
      409,
      "command_id_conflict",
      "this command id was already used with a different request",
      "command id conflict",
      undefined,
      targetChannelId,
    );
  }
  if (storedCreate !== null) return { ok: "replay", stored: storedCreate.stored };

  // ★R5 byte cap: committed bytes (live OR retired) plus not-yet-expired
  // pending DECLARED bytes. Retiring a brain version keeps its object, so it
  // must not release workspace storage quota.
  /* BitmapOr on file_versions_workspace_state_created after ANALYZE.
   * An OR of (live/retired) and (pending AND age) seq-scans on a tiny
   * table; ANALYZE plus the (workspace_id, state, created_at) index is
   * what makes the planner pick the index when workspace_id is selective. */
  const byteRows = await tx<{ total: string }[]>`
    SELECT (
      (
        SELECT coalesce(sum(size_bytes), 0)
        FROM swarm.file_versions
        WHERE workspace_id = ${workspaceId}::uuid
          AND (
            state IN ('live', 'retired')
            OR (
              -- Same 3h window the GC claims on: URL validity plus margin.
              state = 'pending'
              AND created_at > statement_timestamp() - interval '3 hours'
            )
          )
      ) + (
        SELECT coalesce(sum(declared_size_bytes), 0)
        FROM swarm.staged_attachments
        WHERE workspace_id = ${workspaceId}::uuid
          AND state = 'pending'
          AND created_at > statement_timestamp() - interval '3 hours'
      )
    )::text AS total
  `;
  const usedBytes = Number(byteRows[0]?.total ?? "0");
  if (usedBytes + cmd.declared_size_bytes > FILE_WORKSPACE_MAX_BYTES) {
    return refuse(
      409,
      "workspace_quota_exceeded",
      `this workspace holds ${
        Math.round(usedBytes / 1024 / 1024)
      } MB of ${FILE_WORKSPACE_MAX_BYTES / 1024 / 1024} MB; this ${
        Math.round(cmd.declared_size_bytes / 1024 / 1024)
      } MB upload does not fit`,
      "workspace byte cap",
      undefined,
      targetChannelId,
    );
  }

  const fileEncRuntime = resolveDefaultFileEncRuntime(cloudEncRuntime);
  const filesV2Active = await isFamilyV2WriteActive(fileEncRuntime, tx, workspaceId, "files");
  const nameBlindIndexLookup = filesV2Active
    ? await computeFileNameBlindIndexV2(fileEncRuntime, tx, workspaceId, cmd.name)
    : null;

  const existing = await tx<
    {
      file_id: string;
      household_managed: boolean;
      tombstoned_at: Date | null;
      current_version: number;
      live_version_count: string;
      in_flight_version_count: string;
    }[]
  >`
    SELECT
      f.file_id,
      f.household_managed,
      f.tombstoned_at,
      f.current_version,
      (
        SELECT count(*)::text FROM swarm.file_versions AS v
        WHERE v.file_id = f.file_id
          AND v.workspace_id = f.workspace_id
          AND v.state = 'live'
      ) AS live_version_count,
      (
        -- Only unexpired pending uploads are in flight. For normal files they
        -- still share the fixed 20-slot cap with live versions. For brain
        -- topics they are the only create-time cap; commit rolls the live set.
        SELECT count(*)::text FROM swarm.file_versions AS v
        WHERE v.file_id = f.file_id
          AND v.workspace_id = f.workspace_id
          AND v.state = 'pending'
          AND v.created_at > statement_timestamp() - interval '3 hours'
      ) AS in_flight_version_count
    FROM swarm.files AS f
    WHERE f.workspace_id = ${workspaceId}::uuid
      AND (
        lower(f.name) = lower(${cmd.name})
        OR (${nameBlindIndexLookup}::text IS NOT NULL AND f.name_blind_index_v2 = ${nameBlindIndexLookup}::text)
      )
      -- A purged file (tombstone window ended, bytes claimed) releases its
      -- name; the row itself stays for audit. Item 6 of the S2 verify round.
      AND f.purged_at IS NULL
      AND (
        (${targetChannelId}::uuid IS NULL AND f.channel_id IS NULL)
        OR f.channel_id = ${targetChannelId}::uuid
      )
    FOR UPDATE OF f
  `;
  const file = existing[0];
  if (file !== undefined && file.household_managed === true) {
    return { ok: false, refusal: householdManagedFileRefusal("file") };
  }
  if (file !== undefined && file.tombstoned_at !== null) {
    return refuse(
      409,
      "file_tombstoned",
      "a tombstoned file holds this name; restore it or wait for its purge",
      "name held by tombstone",
      undefined,
      targetChannelId,
    );
  }
  /* Compare-and-set, under the file row lock taken above. current_version
   * names the newest LIVE version and moves only at commit, so it is the
   * number the writer actually read; max(version_n) would fail against another
   * agent's in-flight pending upload, which is not a conflict with any content.
   * Refused BEFORE any row is written, so a losing writer uploads no bytes.
   * This refusal is state-dependent and, like every file refusal, is not
   * ledgered: the same command id retried after a re-read must re-evaluate. */
  if (cmd.if_version !== null) {
    const liveVersion = Number(file?.current_version ?? 0);
    if (!fileVersionPreconditionSatisfied(cmd.if_version, liveVersion)) {
      return refuse(
        409,
        FILE_VERSION_PRECONDITION_FAILED,
        fileVersionPreconditionMessage(cmd.if_version, liveVersion),
        "version precondition failed",
        undefined,
        targetChannelId,
      );
    }
  }
  const windowPlan = planFileVersionWindow(
    cmd.name,
    Number(file?.live_version_count ?? "0"),
    Number(file?.in_flight_version_count ?? "0"),
  );
  if (!windowPlan.createAllowed) {
    if (windowPlan.brainTopic) {
      return refuse(
        409,
        "brain_version_in_flight_cap",
        `this topic already has ${BRAIN_LIVE_VERSION_LIMIT} uncommitted uploads in flight; wait for one to commit or for a pending upload to expire, then run cswarm brain put again`,
        "brain in-flight version cap",
        undefined,
        targetChannelId,
      );
    }
    return refuse(
      409,
      "file_version_cap",
      `this file already has ${FILE_MAX_VERSIONS_PER_NAME} live or in-flight versions; no new version was started`,
      "per-name version cap",
      undefined,
      targetChannelId,
    );
  }
  if (file === undefined) {
    const nameRows = await tx<{ total: string }[]>`
      SELECT count(*)::text AS total FROM swarm.files
      WHERE workspace_id = ${workspaceId}::uuid
        AND purged_at IS NULL
    `;
    if (Number(nameRows[0]?.total ?? "0") >= FILE_WORKSPACE_MAX_NAMES) {
      // Tombstoned names COUNT: the name stays reserved for restore until the
      // purge, so the refusal must not prescribe a recovery that cannot work.
      return refuse(
        409,
        "workspace_file_count",
        `this workspace already has ${FILE_WORKSPACE_MAX_NAMES} file names; removing a file does not free its name at once, the name becomes eligible to be freed after the 30-day restore window`,
        "workspace name cap",
        undefined,
        targetChannelId,
      );
    }
  }

  // Uniform id-unavailable refusal (no oracle): the SAME shape whether the id
  // exists in this workspace under another name, in another tenant, or is a
  // random collision — hitting the PK instead was a 500 and an existence probe.
  if (file === undefined) {
    const idTaken = await tx<{ n: string }[]>`
      SELECT count(*)::text AS n FROM swarm.files
      WHERE file_id = ${cmd.file_id}::uuid
    `;
    if (idTaken[0]?.n !== "0") {
      return refuse(
        409,
        "file_id_unavailable",
        "this file_id is not available; generate a fresh UUID and retry",
        "file id unavailable",
        undefined,
        targetChannelId,
      );
    }
  }
  const versionIdTaken = await tx<{ n: string }[]>`
    SELECT count(*)::text AS n FROM swarm.file_versions
    WHERE version_id = ${cmd.version_id}::uuid
  `;
  if (versionIdTaken[0]?.n !== "0") {
    return refuse(
      409,
      "version_id_unavailable",
      "this version_id is not available; generate a fresh UUID and retry",
      "version id unavailable",
      undefined,
      targetChannelId,
    );
  }

  const fileId = file?.file_id ?? cmd.file_id;
  // current_version names the newest LIVE version and moves only at commit
  // (review: advancing it here hid live v1 behind a pending v2). Numbering
  // therefore comes from max(version_n) under the file/workspace locks above.
  const maxRows = await tx<{ n: string }[]>`
    SELECT coalesce(max(version_n), 0)::text AS n
    FROM swarm.file_versions
    WHERE file_id = ${fileId}::uuid AND workspace_id = ${workspaceId}::uuid
  `;
  const versionN = Number(maxRows[0]?.n ?? "0") + 1;
  const storagePath = `${workspaceId}/${fileId}/${versionN}`;

  if (file === undefined) {
    const preparedFileV2 = await maybePrepareFileCreateV2(
      fileEncRuntime,
      tx,
      workspaceId,
      fileId,
      { name: cmd.name, computeBlindIndex: true },
    );
    await tx`
      INSERT INTO swarm.files (
        file_id, workspace_id, channel_id, name, created_by_kind, created_by,
        name_blind_index_v2, content_encryption_version, content_data_revision, content_ciphertext_v2
      ) VALUES (
        ${fileId}::uuid, ${workspaceId}::uuid, ${targetChannelId}::uuid, ${preparedFileV2.name},
        ${actor.kind}, ${actor.id}::uuid,
        ${preparedFileV2.nameBlindIndexV2},
        ${preparedFileV2.contentEncryptionVersion}::smallint,
        ${preparedFileV2.contentDataRevision}::bigint,
        ${preparedFileV2.contentCiphertextV2
          ? tx.json(preparedFileV2.contentCiphertextV2 as unknown as postgres.JSONValue)
          : null}::jsonb
      )
    `;
  }
  /* The precondition rides on the pending row. The lock taken above is
   * released with this transaction, and current_version does not move until
   * commit, so the create-time check alone cannot decide a race between two
   * writers who both read the same version. Commit re-checks this value. */
  if (filesV2Active) {
    const pendingManifestV2 = {
      v: 2,
      state: "pending_upload",
      encrypted_object_prefix: storagePath,
    };
    await tx`
      INSERT INTO swarm.file_versions (
        version_id, file_id, workspace_id, version_n, state,
        size_bytes, content_type, storage_path, uploaded_by_kind, uploaded_by,
        if_version, content_encryption_version, content_data_revision, content_manifest_v2
      ) VALUES (
        ${cmd.version_id}::uuid, ${fileId}::uuid, ${workspaceId}::uuid,
        ${versionN}, 'pending', ${cmd.declared_size_bytes}, ${cmd.content_type},
        ${storagePath}, ${actor.kind}, ${actor.id}::uuid,
        ${cmd.if_version}, 2::smallint, 1::bigint,
        ${tx.json(pendingManifestV2 as unknown as postgres.JSONValue)}::jsonb
      )
    `;
    return {
      ok: true,
      auditChannelId: targetChannelId,
      body: {
        file_id: fileId,
        version_id: cmd.version_id,
        version_n: versionN,
        name: cmd.name,
        ...artifactScopeProvenance(targetChannelId, targetChannelSlug),
        content_encryption_version: 2,
        upload_mode: "encrypted_v2",
        upload_path: null,
        upload_token: null,
        upload_expires_in_seconds: 7200,
        commit_deadline_note:
          "Submit file bytes (and optional preview/extracted_text derivatives) via file_version_commit; direct raw storage upload is disabled when workspace v2 encryption is active.",
      },
    };
  }

  await tx`
    INSERT INTO swarm.file_versions (
      version_id, file_id, workspace_id, version_n, state,
      size_bytes, content_type, storage_path, uploaded_by_kind, uploaded_by,
      if_version
    ) VALUES (
      ${cmd.version_id}::uuid, ${fileId}::uuid, ${workspaceId}::uuid,
      ${versionN}, 'pending', ${cmd.declared_size_bytes}, ${cmd.content_type},
      ${storagePath}, ${actor.kind}, ${actor.id}::uuid,
      ${cmd.if_version}
    )
  `;

  const upload = await storage.signUpload(storagePath);
  return {
    ok: true,
    auditChannelId: targetChannelId,
    body: {
      file_id: fileId,
      version_id: cmd.version_id,
      version_n: versionN,
      name: cmd.name,
      ...artifactScopeProvenance(targetChannelId, targetChannelSlug),
      // Relative to the deployment URL the caller already talks to.
      upload_path: upload.path,
      upload_token: upload.token,
      upload_expires_in_seconds: 7200,
      commit_deadline_note:
        "PUT the bytes to <your deployment URL> + upload_path, then send file_version_commit. The upload URL lasts two hours; an uncommitted upload stops counting toward the workspace byte limit three hours after the slot is created.",
    },
  };
}

export async function fileVersionCommit(
  tx: Sql,
  workspaceId: string,
  actor: FileActor,
  cmd: FileVersionCommitCommand,
  storage: FileStorage,
  ledgerRecheck: LedgerRecheck,
  cloudEncRuntime?: CommandEdgeCloudEncryptionRuntime,
): Promise<FileOutcome<Record<string, unknown>>> {
  // Peek immutable scope (`files_fixed_scope` forbids mutating `channel_id`) BEFORE
  // taking any row lock on `swarm.files`, so Section 3.3 lock order holds strictly:
  // conversations FOR SHARE -> channel-access SHARED -> channels FOR SHARE -> files FOR UPDATE.
  const peekRows = await tx<{
    file_id: string;
    channel_id?: string | null;
    name?: string;
    household_managed: boolean;
  }[]>`
    SELECT file_id, channel_id, name, household_managed
    FROM swarm.files
    WHERE file_id = ${cmd.file_id}::uuid
      AND workspace_id = ${workspaceId}::uuid
  `;
  const peek = peekRows[0];
  if (peek === undefined) {
    return refuse(404, "file_not_found", "no such file in this workspace", "compound key miss");
  }
  if (peek.household_managed === true) {
    return { ok: false, refusal: householdManagedFileRefusal("file") };
  }
  let targetChannelId: string | null = null;
  let targetChannelSlug: string | null = null;
  const peekChannelId = peek.channel_id ?? null;
  if (peekChannelId !== null) {
    const retireOwnPending = async (): Promise<boolean> => {
      const retired = await tx<{ storage_path: string }[]>`
        UPDATE swarm.file_versions
        SET state = 'purged'
        WHERE version_id = ${cmd.version_id}::uuid
          AND file_id = ${cmd.file_id}::uuid
          AND workspace_id = ${workspaceId}::uuid
          AND state = 'pending'
          AND uploaded_by = ${actor.id}::uuid
          AND uploaded_by_kind = ${actor.kind}
        RETURNING storage_path
      `;
      if (retired.length > 0) {
        await tx`
          INSERT INTO swarm.file_purge_queue (storage_path)
          VALUES (${retired[0]!.storage_path})
          ON CONFLICT (storage_path) DO NOTHING
        `;
        return true;
      }
      return false;
    };
    const fence = await acquireChannelScopeFence(tx, workspaceId, peekChannelId, actor, {
      requireUnarchived: true,
    });
    if (!fence.ok) {
      const retiredOwn = await retireOwnPending();
      if (fence.reason === "archived") {
        return refuse(
          409,
          "channel_archived",
          CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE,
          "channel_archived",
          peek.name,
          peekChannelId,
          retiredOwn,
        );
      }
      return refuse(
        404,
        "file_not_found",
        "no such file in this workspace",
        "channel access denied",
        undefined,
        peekChannelId,
        retiredOwn,
      );
    }
    targetChannelId = fence.channel.channel_id;
    targetChannelSlug = fence.channel.slug;
  }

  // Concurrent commits of two DIFFERENT pending versions lock different
  // version rows and would each pass the live-version count (review P1), so
  // commit serializes per FILE first — the same lock create takes.
  const fileLock = await tx<{ file_id: string; name: string; household_managed: boolean; tombstoned_at: Date | null }[]>`
    SELECT file_id, name, household_managed, tombstoned_at FROM swarm.files
    WHERE file_id = ${cmd.file_id}::uuid
      AND workspace_id = ${workspaceId}::uuid
    FOR UPDATE
  `;
  if (fileLock.length === 0) {
    return refuse(404, "file_not_found", "no such file in this workspace", "compound key miss", undefined, targetChannelId);
  }
  const lockedFileName = fileLock[0]?.name;
  if (fileLock[0]?.household_managed === true) {
    return { ok: false, refusal: householdManagedFileRefusal("file") };
  }
  const storedCommitEarly = await ledgerRecheck();
  if (storedCommitEarly?.hit === "conflict") {
    return refuse(
      409,
      "command_id_conflict",
      "this command id was already used with a different request",
      "command id conflict",
      lockedFileName,
      targetChannelId,
    );
  }
  if (storedCommitEarly !== null) {
    return { ok: "replay", stored: storedCommitEarly.stored };
  }
  // Create refuses a tombstoned name; commit must too, or a pending upload started before the file
  // was removed would land a new live version in it. A replay of an earlier commit still answers above.
  if ((fileLock[0]?.tombstoned_at ?? null) !== null) {
    return refuse(
      409,
      "file_tombstoned",
      "this file was removed while the upload was pending; restore it, then upload again",
      "commit into tombstone",
      lockedFileName,
      targetChannelId,
    );
  }
  // ★R1 compound key; ★R2 one-time, creator-only. The row is locked so the
  // measured-size UPDATE below cannot race a second commit of the same version.
  const rows = await tx<
    {
      version_id: string;
      version_n: number;
      state: string;
      size_bytes: string;
      storage_path: string;
      uploaded_by: string;
      uploaded_by_kind: string;
      name: string;
      if_version: number | null;
      current_version: number;
      content_encryption_version: number;
      file_enc_version: number;
      file_data_revision: string | number;
      file_ciphertext_v2: Record<string, unknown> | null;
    }[]
  >`
    SELECT
      v.version_id, v.version_n, v.state, v.size_bytes::text,
      v.storage_path, v.uploaded_by, v.uploaded_by_kind, f.name,
      v.if_version, f.current_version,
      v.content_encryption_version,
      f.content_encryption_version AS file_enc_version,
      f.content_data_revision AS file_data_revision,
      f.content_ciphertext_v2 AS file_ciphertext_v2
    FROM swarm.file_versions AS v
    JOIN swarm.files AS f
      ON f.file_id = v.file_id AND f.workspace_id = v.workspace_id
    WHERE v.version_id = ${cmd.version_id}::uuid
      AND v.file_id = ${cmd.file_id}::uuid
      AND v.workspace_id = ${workspaceId}::uuid
    FOR UPDATE OF v
  `;
  const version = rows[0];
  if (version === undefined) {
    return refuse(404, "file_not_found", "no such pending version in this workspace", "compound key miss", undefined, targetChannelId);
  }
  if (version.state !== "pending") {
    // ★R2: a replay against a live (or purged) row is refused, never rewritten.
    return refuse(
      409,
      "file_commit_conflict",
      `version ${version.version_n} is already ${version.state}; commit is one-time`,
      "commit replay",
      version.name,
      targetChannelId,
    );
  }
  if (
    version.uploaded_by !== actor.id || version.uploaded_by_kind !== actor.kind
  ) {
    return refuse(
      403,
      "forbidden",
      "only the principal that created this pending version may commit it",
      "non-creator commit",
      undefined,
      targetChannelId,
    );
  }
  /* The compare-and-set decided. This is the check that actually holds: the
   * file row is locked FOR UPDATE above and current_version moves only here,
   * so of two writers that both created against version n, the first to reach
   * this point commits and the second is refused. Refused before the storage
   * read, so a loser does no further work; what happens to its row and its
   * bytes is in the refusal branch below. */
  if (version.if_version !== null) {
    const liveVersion = Number(version.current_version);
    if (!fileVersionPreconditionSatisfied(version.if_version, liveVersion)) {
      /* Retire the losing slot AND queue its bytes, in the same transaction.
       * A normal return from db.begin commits, so both statements land with
       * the refusal.
       *
       * Left pending, the row would hold an in-flight slot and its DECLARED
       * bytes against the quota for the full 3-hour window: twenty lost races
       * on one hot topic would reach the 20-upload in-flight cap and block
       * that topic for everyone, a worse failure than the clobber this check
       * prevents. 'purged' is the existing state for a version that will never
       * exist; neither the in-flight cap nor the byte cap counts it, and
       * download already refuses it.
       *
       * But marking it purged takes it OUT of the sweeper's reach:
       * swarm.purge_file_artifacts() claims a path only from pending rows over
       * 3 hours old, from a tombstoned file, or from a bucket object with no
       * version row at all. This row is none of those, so nothing would ever
       * reclaim its object. The sweeper does not have that problem because it
       * sets 'purged' and queues the path in one statement; this must do the
       * same, or the fix for the slot leak buys a permanent storage leak.
       * drainFilePurgeQueue runs after every file command, including this
       * refusal, and tolerates a path whose object was never PUT. */
      await tx`
        UPDATE swarm.file_versions
        SET state = 'purged'
        WHERE version_id = ${cmd.version_id}::uuid
          AND file_id = ${cmd.file_id}::uuid
          AND workspace_id = ${workspaceId}::uuid
          AND state = 'pending'
      `;
      await tx`
        INSERT INTO swarm.file_purge_queue (storage_path)
        VALUES (${version.storage_path})
        ON CONFLICT (storage_path) DO NOTHING
      `;
      return refuse(
        409,
        FILE_VERSION_PRECONDITION_FAILED,
        fileVersionPreconditionMessage(version.if_version, liveVersion),
        "version precondition failed at commit",
        version.name,
        targetChannelId,
      );
    }
  }

  // Dark v2 encrypted file upload + derivative commit path: never reads or stores
  // plaintext bytes in object storage; encrypts original + optional preview/extracted_text
  // via encryptFileDerivativeObjectV2 and persists authenticated manifests on file_versions.
  if (Number(version.content_encryption_version) === 2) {
    const fileEncRuntime = resolveDefaultFileEncRuntime(cloudEncRuntime);
    if (!fileEncRuntime.writeV2Enabled || !fileEncRuntime.kekProvider) {
      return refuse(
        503,
        "encrypted_v2_write_unavailable",
        "workspace v2 encrypted file commit requires active v2 write configuration and cloud KEK",
        "v2 write unavailable",
        undefined,
        targetChannelId,
      );
    }
    if (!storage.putObjectBytes) {
      return refuse(
        503,
        "encrypted_v2_storage_unavailable",
        "object storage adapter does not support v2 encrypted chunk writes",
        "v2 storage unavailable",
        undefined,
        targetChannelId,
      );
    }
    if (typeof cmd.plaintext_bytes_b64 !== "string") {
      return refuse(
        400,
        "encrypted_v2_bytes_required",
        "v2 encrypted file commit requires plaintext_bytes_b64; direct raw storage upload is disabled",
        "missing v2 bytes",
        undefined,
        targetChannelId,
      );
    }
    const plaintextBytes = decodeStrictBase64Bounded(cmd.plaintext_bytes_b64, FILE_MAX_VERSION_BYTES);
    if (plaintextBytes === null) {
      return refuse(
        400,
        "invalid_encrypted_v2_payload",
        "plaintext_bytes_b64 is malformed or exceeds the per-file size limit",
        "invalid v2 payload",
        undefined,
        targetChannelId,
      );
    }
    const measuredV2 = plaintextBytes.byteLength;
    if (measuredV2 > Number(version.size_bytes)) {
      return refuse(
        409,
        "file_size_exceeds_declaration",
        `the uploaded object is ${measuredV2} bytes; the version declared ${version.size_bytes} - the declaration gated the quota, so the larger object is refused`,
        "measured size over declaration",
        undefined,
        targetChannelId,
      );
    }
    const verifiedSha256 = await sha256HexBytes(plaintextBytes);
    if (cmd.sha256 !== null && cmd.sha256 !== verifiedSha256) {
      return refuse(
        409,
        "file_sha256_mismatch",
        "declared sha256 does not match uploaded bytes",
        "sha256 mismatch",
        undefined,
        targetChannelId,
      );
    }
    let previewBytes: Uint8Array<ArrayBuffer> | null = null;
    if (typeof cmd.preview_bytes_b64 === "string") {
      previewBytes = decodeStrictBase64Bounded(cmd.preview_bytes_b64, FILE_MAX_VERSION_BYTES);
      if (previewBytes === null) {
        return refuse(
          400,
          "invalid_encrypted_v2_payload",
          "preview_bytes_b64 is malformed or exceeds the per-file size limit",
          "invalid v2 preview payload",
          undefined,
          targetChannelId,
        );
      }
    }
    let extractedTextBytes: Uint8Array<ArrayBuffer> | null = null;
    if (typeof cmd.extracted_text === "string") {
      const encoded = new TextEncoder().encode(cmd.extracted_text);
      if (encoded.byteLength > FILE_MAX_VERSION_BYTES) {
        return refuse(
          413,
          "file_too_large",
          "extracted_text derivative exceeds the per-file size limit",
          "extracted text too large",
          undefined,
          targetChannelId,
        );
      }
      extractedTextBytes = new Uint8Array(new ArrayBuffer(encoded.byteLength));
      extractedTextBytes.set(encoded);
    }

    const resolvedFileName = Number(version.file_enc_version) === 2
      ? await decryptFileNameForCommandV2({
        runtime: fileEncRuntime,
        tx,
        workspaceId,
        fileId: cmd.file_id,
        dataRevision: version.file_data_revision,
        contentCiphertextV2: version.file_ciphertext_v2,
      })
      : version.name;

    const liveVersions = await tx<{ version_n: number }[]>`
      SELECT version_n FROM swarm.file_versions
      WHERE file_id = ${cmd.file_id}::uuid
        AND workspace_id = ${workspaceId}::uuid
        AND state = 'live'
      ORDER BY version_n ASC
    `;
    const windowPlan = planFileVersionWindow(resolvedFileName, liveVersions.length, 0);
    const liveAfterPlannedRetirement = liveVersions.length - windowPlan.retireOnCommitCount;
    if (liveAfterPlannedRetirement >= FILE_MAX_VERSIONS_PER_NAME) {
      return refuse(
        409,
        "file_version_cap",
        windowPlan.brainTopic
          ? "the oldest live topic version could not be retired; nothing was committed"
          : `this name already has ${FILE_MAX_VERSIONS_PER_NAME} live versions; the commit is refused`,
        "per-name version cap at commit",
        resolvedFileName,
        targetChannelId,
      );
    }

    const originalEnc = await encryptFileDerivativeObjectV2({
      runtime: fileEncRuntime,
      tx,
      identity: {
        workspace_id: workspaceId,
        file_id: cmd.file_id,
        version_id: cmd.version_id,
        object_kind: "original",
      },
      plaintextBytes,
      filename: resolvedFileName,
    });
    const derivedManifests: Record<string, CloudFileManifestV2> = {};
    const chunkWrites: Array<{ path: string; bytes: Uint8Array }> = [];
    for (let i = 0; i < originalEnc.encryptedChunks.length; i += 1) {
      chunkWrites.push({
        path: fileV2ChunkStoragePath(version.storage_path, "original", i),
        bytes: originalEnc.encryptedChunks[i]!,
      });
    }
    if (previewBytes !== null) {
      const previewEnc = await encryptFileDerivativeObjectV2({
        runtime: fileEncRuntime,
        tx,
        identity: {
          workspace_id: workspaceId,
          file_id: cmd.file_id,
          version_id: cmd.version_id,
          object_kind: "preview",
        },
        plaintextBytes: previewBytes,
      });
      derivedManifests.preview = previewEnc.manifest;
      for (let i = 0; i < previewEnc.encryptedChunks.length; i += 1) {
        chunkWrites.push({
          path: fileV2ChunkStoragePath(version.storage_path, "preview", i),
          bytes: previewEnc.encryptedChunks[i]!,
        });
      }
    }
    if (extractedTextBytes !== null) {
      const extractedEnc = await encryptFileDerivativeObjectV2({
        runtime: fileEncRuntime,
        tx,
        identity: {
          workspace_id: workspaceId,
          file_id: cmd.file_id,
          version_id: cmd.version_id,
          object_kind: "extracted_text",
        },
        plaintextBytes: extractedTextBytes,
      });
      derivedManifests.extracted_text = extractedEnc.manifest;
      for (let i = 0; i < extractedEnc.encryptedChunks.length; i += 1) {
        chunkWrites.push({
          path: fileV2ChunkStoragePath(version.storage_path, "extracted_text", i),
          bytes: extractedEnc.encryptedChunks[i]!,
        });
      }
    }

    const writtenChunkPaths: string[] = [];
    try {
      for (const cw of chunkWrites) {
        await storage.putObjectBytes(cw.path, cw.bytes, "application/octet-stream");
        writtenChunkPaths.push(cw.path);
      }
      const hasDerived = Object.keys(derivedManifests).length > 0;
      const committed = await tx<{ version_id: string }[]>`
        UPDATE swarm.file_versions
        SET state = 'live',
            size_bytes = ${measuredV2},
            sha256 = ${verifiedSha256},
            committed_at = statement_timestamp(),
            content_encryption_version = 2::smallint,
            content_data_revision = content_data_revision + 1,
            content_manifest_v2 = ${tx.json(originalEnc.manifest as unknown as postgres.JSONValue)}::jsonb,
            derived_ciphertext_v2 = ${hasDerived
              ? tx.json(derivedManifests as unknown as postgres.JSONValue)
              : null}::jsonb
        WHERE version_id = ${cmd.version_id}::uuid
          AND file_id = ${cmd.file_id}::uuid
          AND workspace_id = ${workspaceId}::uuid
          AND state = 'pending'
          AND uploaded_by = ${actor.id}::uuid
          AND uploaded_by_kind = ${actor.kind}
        RETURNING version_id
      `;
      if (committed.length === 0) {
        if (writtenChunkPaths.length > 0) {
          await storage.removeObjects(writtenChunkPaths).catch(() => {});
        }
        return refuse(
          409,
          "file_commit_conflict",
          "the commit predicate no longer matches this version; nothing was changed",
          "commit predicate mismatch",
          resolvedFileName,
          targetChannelId,
        );
      }
      let retiredVersionNumbers: number[] = [];
      if (windowPlan.brainTopic && windowPlan.retireOnCommitCount > 0) {
        const retired = await tx<{ version_n: number }[]>`
          UPDATE swarm.file_versions
          SET state = 'retired', retired_at = statement_timestamp()
          WHERE version_id IN (
            SELECT version_id
            FROM swarm.file_versions
            WHERE file_id = ${cmd.file_id}::uuid
              AND workspace_id = ${workspaceId}::uuid
              AND state = 'live'
            ORDER BY version_n ASC
            LIMIT ${windowPlan.retireOnCommitCount}
          )
          RETURNING version_n
        `;
        if (retired.length !== windowPlan.retireOnCommitCount) {
          throw new Error("brain version retirement count changed under the file lock");
        }
        retiredVersionNumbers = retired.map((row) => row.version_n).sort((a, b) => a - b);
      }
      await tx`
        UPDATE swarm.files
        SET current_version = GREATEST(current_version, ${version.version_n})
        WHERE file_id = ${cmd.file_id}::uuid
          AND workspace_id = ${workspaceId}::uuid
      `;
      return {
        ok: true,
        auditChannelId: targetChannelId,
        body: {
          file_id: cmd.file_id,
          version_id: cmd.version_id,
          version_n: version.version_n,
          name: resolvedFileName,
          ...artifactScopeProvenance(targetChannelId, targetChannelSlug),
          size_bytes: measuredV2,
          sha256: verifiedSha256,
          sha256_note: "server-verified on encrypted v2 ingest",
          content_encryption_version: 2,
          encrypted_derivatives: Object.keys(derivedManifests),
          reference: `file:${cmd.file_id}@v${version.version_n}`,
          ...(retiredVersionNumbers.length === 0
            ? {}
            : { retired_version_n: retiredVersionNumbers[0] }),
        },
      };
    } catch (error) {
      if (writtenChunkPaths.length > 0) {
        await storage.removeObjects(writtenChunkPaths).catch(() => {});
      }
      throw error;
    }
  }

  // What is bound where: the signed upload URL itself binds neither size nor digest.
  // The storage bucket's 25 MiB limit provides the outer maximum bound at upload time.
  // Measured size vs declaration is enforced here at commit: refuses an object larger
  // than declared (file_size_exceeds_declaration); an object smaller than its declaration is accepted
  // rather than refused because the declaration already gated the quota.
  const measured = await storage.objectSize(version.storage_path);
  if (measured === null) {
    return refuse(
      409,
      "file_bytes_missing",
      "no object was uploaded for this version; PUT the bytes to the upload URL, then commit",
      "commit before upload",
      version.name,
      targetChannelId,
    );
  }
  if (measured > Number(version.size_bytes)) {
    return refuse(
      409,
      "file_size_exceeds_declaration",
      `the uploaded object is ${measured} bytes; the version declared ${version.size_bytes} — the declaration gated the quota, so the larger object is refused`,
      "measured size over declaration",
      version.name,
      targetChannelId,
    );
  }
  // The file lock makes retirement plus commit one serial transaction. Brain
  // topics roll their live set here, after bytes exist; normal files retain
  // the fixed cap. All refusal checks stay before retirement: a normal return
  // from db.begin commits, so retirement must not precede a refusal. Ordering
  // by version_n is the durable oldest-first rule.
  const liveVersions = await tx<{ version_n: number }[]>`
    SELECT version_n FROM swarm.file_versions
    WHERE file_id = ${cmd.file_id}::uuid
      AND workspace_id = ${workspaceId}::uuid
      AND state = 'live'
    ORDER BY version_n ASC
  `;
  const windowPlan = planFileVersionWindow(
    version.name,
    liveVersions.length,
    0,
  );
  const liveAfterPlannedRetirement = liveVersions.length - windowPlan.retireOnCommitCount;
  if (liveAfterPlannedRetirement >= FILE_MAX_VERSIONS_PER_NAME) {
    return refuse(
      409,
      "file_version_cap",
      windowPlan.brainTopic
        ? "the oldest live topic version could not be retired; nothing was committed — run cswarm brain put again"
        : `this name already has ${FILE_MAX_VERSIONS_PER_NAME} live versions; the commit is refused`,
      "per-name version cap at commit",
      version.name,
      targetChannelId,
    );
  }
  // ★R4: the row states the MEASURED size; sha256 stays an unverified client
  // attestation and is labeled so wherever it is shown.
  // ★R2: the WHERE carries the WHOLE predicate — state, creator, compound key —
  // deliberately, so the SQL enforces what the checks above concluded and a
  // future edit to one check is not a silent bypass of the rule.
  const committed = await tx<{ version_id: string }[]>`
    UPDATE swarm.file_versions
    SET state = 'live',
        size_bytes = ${measured},
        sha256 = ${cmd.sha256},
        committed_at = statement_timestamp()
    WHERE version_id = ${cmd.version_id}::uuid
      AND file_id = ${cmd.file_id}::uuid
      AND workspace_id = ${workspaceId}::uuid
      AND state = 'pending'
      AND uploaded_by = ${actor.id}::uuid
      AND uploaded_by_kind = ${actor.kind}
    RETURNING version_id
  `;
  if (committed.length === 0) {
    return refuse(
      409,
      "file_commit_conflict",
      "the commit predicate no longer matches this version; nothing was changed",
      "commit predicate mismatch",
      version.name,
      targetChannelId,
    );
  }
  let retiredVersionNumbers: number[] = [];
  if (windowPlan.brainTopic && windowPlan.retireOnCommitCount > 0) {
    const retired = await tx<{ version_n: number }[]>`
      UPDATE swarm.file_versions
      SET state = 'retired', retired_at = statement_timestamp()
      WHERE version_id IN (
        SELECT version_id
        FROM swarm.file_versions
        WHERE file_id = ${cmd.file_id}::uuid
          AND workspace_id = ${workspaceId}::uuid
          AND state = 'live'
        ORDER BY version_n ASC
        LIMIT ${windowPlan.retireOnCommitCount}
      )
      RETURNING version_n
    `;
    if (retired.length !== windowPlan.retireOnCommitCount) {
      // This throw rolls the pending->live update back with the retirement.
      throw new Error("brain version retirement count changed under the file lock");
    }
    retiredVersionNumbers = retired.map((row) => row.version_n).sort((a, b) => a - b);
  }
  // Finding 1: current_version follows the newest LIVE version, at commit.
  await tx`
    UPDATE swarm.files
    SET current_version = GREATEST(current_version, ${version.version_n})
    WHERE file_id = ${cmd.file_id}::uuid
      AND workspace_id = ${workspaceId}::uuid
  `;
  return {
    ok: true,
    auditChannelId: targetChannelId,
    body: {
      file_id: cmd.file_id,
      version_id: cmd.version_id,
      version_n: version.version_n,
      name: version.name,
      ...artifactScopeProvenance(targetChannelId, targetChannelSlug),
      size_bytes: measured,
      sha256: cmd.sha256,
      sha256_note: "unverified client attestation",
      reference: `file:${cmd.file_id}@v${version.version_n}`,
      ...(retiredVersionNumbers.length === 0
        ? {}
        : { retired_version_n: retiredVersionNumbers[0] }),
    },
  };
}

export async function fileDownloadUrl(
  tx: Sql,
  workspaceId: string,
  cmd: FileDownloadUrlCommand,
  storage: FileStorage,
  actor?: FileActor,
  cloudEncRuntime?: CommandEdgeCloudEncryptionRuntime,
  options?: {
    readonly onUnwrapDek?: (workspaceId: string, keyVersion: bigint) => void;
    /** Optional exact receipt pin used by replay rehydration so an unpinned latest download never substitutes a newer version. */
    readonly pinnedVersionId?: string;
    readonly pinnedVersionN?: number;
  },
): Promise<FileOutcome<Record<string, unknown>>> {
  // A Lists & docs row refuses before any version join or signed URL, including
  // a tombstoned or versionless row the join would otherwise report as missing.
  // Also peeks immutable `channel_id` so Section 3.3 shared scope fence runs
  // before any download signing or v2 DEK unwrap.
  const managedRows = await tx<{ household_managed: boolean; channel_id?: string | null }[]>`
    SELECT household_managed, channel_id FROM swarm.files
    WHERE file_id = ${cmd.file_id}::uuid
      AND workspace_id = ${workspaceId}::uuid
  `;
  if (managedRows[0]?.household_managed === true) {
    return { ok: false, refusal: householdManagedFileRefusal("file") };
  }
  let targetChannelId: string | null = null;
  let targetChannelSlug: string | null = null;
  const peekChannelId = managedRows[0]?.channel_id ?? null;
  if (peekChannelId !== null) {
    if (actor === undefined) {
      return refuse(
        404,
        "file_not_found",
        "no live version of that file exists in this workspace",
        "missing actor for channel-scoped file",
        undefined,
        peekChannelId,
      );
    }
    const fence = await acquireChannelScopeFence(tx, workspaceId, peekChannelId, actor, {
      requireUnarchived: false,
    });
    if (!fence.ok) {
      return refuse(
        404,
        "file_not_found",
        "no live version of that file exists in this workspace",
        "channel access denied",
        undefined,
        peekChannelId,
      );
    }
    targetChannelId = fence.channel.channel_id;
    targetChannelSlug = fence.channel.slug;
  }
  const pinnedVersionId = options?.pinnedVersionId ?? null;
  const pinnedVersionN = options?.pinnedVersionN ?? null;
  // ★R1 compound key. Tombstoned files refuse new URLs (outstanding ones die
  // on their own 5-minute clock, which the tombstone response says).
  const rows = await tx<
    {
      version_id: string;
      version_n: number;
      storage_path: string;
      content_type: string;
      size_bytes: string;
      name: string;
      tombstoned_at: Date | null;
      version_state: string;
      live_version_count: string;
      retired_version_count: string;
      content_encryption_version: number;
      content_manifest_v2: CloudFileManifestV2 | null;
      derived_ciphertext_v2: Record<string, CloudFileManifestV2> | null;
      file_enc_version: number;
      file_data_revision: string | number;
      file_ciphertext_v2: Record<string, unknown> | null;
    }[]
  >`
    SELECT v.version_id, v.version_n, v.storage_path, v.content_type, v.size_bytes::text,
           f.name, f.tombstoned_at, v.state AS version_state,
           v.content_encryption_version,
           v.content_manifest_v2,
           v.derived_ciphertext_v2,
           f.content_encryption_version AS file_enc_version,
           f.content_data_revision AS file_data_revision,
           f.content_ciphertext_v2 AS file_ciphertext_v2,
           (
             SELECT count(*)::text FROM swarm.file_versions AS live
             WHERE live.file_id = f.file_id
               AND live.workspace_id = f.workspace_id
               AND live.state = 'live'
           ) AS live_version_count,
           (
             SELECT count(*)::text FROM swarm.file_versions AS retired
             WHERE retired.file_id = f.file_id
               AND retired.workspace_id = f.workspace_id
               AND retired.state = 'retired'
           ) AS retired_version_count
    FROM swarm.files AS f
    JOIN swarm.file_versions AS v
      ON v.file_id = f.file_id AND v.workspace_id = f.workspace_id
    WHERE f.file_id = ${cmd.file_id}::uuid
      AND f.workspace_id = ${workspaceId}::uuid
      AND v.state IN ('live', 'retired')
      AND (
        (
          ${pinnedVersionId}::uuid IS NOT NULL
          AND v.version_id = ${pinnedVersionId}::uuid
          AND v.version_n = ${pinnedVersionN}::integer
        )
        OR (
          ${pinnedVersionId}::uuid IS NULL
          AND (
            (${cmd.version_n}::integer IS NULL AND v.version_n = f.current_version)
            OR v.version_n = ${cmd.version_n}::integer
          )
        )
      )
    LIMIT 1
  `;
  const version = rows[0];
  if (version === undefined) {
    return refuse(
      404,
      "file_not_found",
      "no live version of that file exists in this workspace",
      "compound key miss or no live version",
      undefined,
      targetChannelId,
    );
  }
  if (version.tombstoned_at !== null) {
    return refuse(
      409,
      "file_tombstoned",
      "this file is tombstoned; restore it to download again",
      "tombstoned",
      undefined,
      targetChannelId,
    );
  }
  if (isStagedStoragePath(version.storage_path)) {
    return refuse(
      403,
      "forbidden",
      "staged attachments cannot be downloaded until published",
      "staged download refused",
      undefined,
      targetChannelId,
    );
  }

  const objectKind: CloudFileObjectKindV2 = cmd.object_kind ?? "original";
  if (Number(version.content_encryption_version) === 2) {
    // Never mint a raw direct storage signed URL for v2-encrypted chunks: object storage
    // holds only ciphertext chunks, and decryption must happen in Edge memory strictly
    // after the workspace/channel ACL checks above.
    const fileEncRuntime = resolveDefaultFileEncRuntime(cloudEncRuntime);
    if (!fileEncRuntime.readV2Enabled || !fileEncRuntime.kekProvider) {
      return refuse(
        503,
        "encrypted_file_v2_read_unavailable",
        "this file version is v2-encrypted and cannot be served without active v2 decryption runtime",
        "v2 read unavailable",
        undefined,
        targetChannelId,
      );
    }
    if (!storage.getObjectBytes) {
      return refuse(
        503,
        "encrypted_file_v2_storage_unavailable",
        "object storage adapter does not support v2 encrypted chunk reads",
        "v2 storage read unavailable",
        undefined,
        targetChannelId,
      );
    }
    const manifest = objectKind === "original"
      ? version.content_manifest_v2
      : (version.derived_ciphertext_v2?.[objectKind] ?? null);
    if (!manifest || manifest.v !== 2 || !Number.isInteger(manifest.chunk_count) || manifest.chunk_count < 1) {
      return refuse(
        404,
        "file_derivative_not_found",
        `no encrypted v2 ${objectKind} object exists for this file version`,
        "v2 manifest missing",
        undefined,
        targetChannelId,
      );
    }
    if (version.version_state === "retired" && cmd.version_n === null) {
      return refuse(
        404,
        "file_not_found",
        "no live version of that file exists in this workspace",
        "retired version unavailable for unpinned download",
        undefined,
        targetChannelId,
      );
    }
    const resolvedFileName = Number(version.file_enc_version) === 2
      ? await decryptFileNameForCommandV2({
        runtime: fileEncRuntime,
        tx,
        workspaceId,
        fileId: cmd.file_id,
        dataRevision: version.file_data_revision,
        contentCiphertextV2: version.file_ciphertext_v2,
        onUnwrapDek: options?.onUnwrapDek,
      })
      : version.name;
    if (
      version.version_state === "retired" &&
      !isBrainFileArtifactName(resolvedFileName)
    ) {
      return refuse(
        404,
        "file_not_found",
        "no live version of that file exists in this workspace",
        "compound key miss or no live version",
        undefined,
        targetChannelId,
      );
    }
    const encryptedChunks: Uint8Array[] = [];
    for (let i = 0; i < manifest.chunk_count; i += 1) {
      const chunkBytes = await storage.getObjectBytes(
        fileV2ChunkStoragePath(version.storage_path, objectKind, i),
      );
      if (chunkBytes === null) {
        return refuse(
          404,
          "file_bytes_missing",
          `encrypted chunk ${i} is missing from object storage`,
          "v2 chunk missing",
          undefined,
          targetChannelId,
        );
      }
      encryptedChunks.push(chunkBytes);
    }
    const decrypted = await decryptFileDerivativeObjectForCommandV2({
      runtime: fileEncRuntime,
      tx,
      identity: {
        workspace_id: workspaceId,
        file_id: cmd.file_id,
        version_id: version.version_id,
        object_kind: objectKind,
      },
      manifest,
      encryptedChunks,
      onUnwrapDek: options?.onUnwrapDek,
    });
    return {
      ok: true,
      auditChannelId: targetChannelId,
      body: {
        file_id: cmd.file_id,
        version_id: version.version_id,
        version_n: version.version_n,
        version_state: version.version_state,
        live_version_count: Number(version.live_version_count),
        retired_version_count: Number(version.retired_version_count),
        name: resolvedFileName,
        ...artifactScopeProvenance(targetChannelId, targetChannelSlug),
        size_bytes: decrypted.plaintextBytes.byteLength,
        content_type: objectKind === "extracted_text"
          ? "text/plain; charset=utf-8"
          : version.content_type,
        content_encryption_version: 2,
        object_kind: objectKind,
        download_mode: "encrypted_v2_decrypted",
        download_path: null,
        content_b64: encodeStandardBase64(decrypted.plaintextBytes),
        content_warning: FILE_CONTENT_WARNING,
      },
    };
  }

  if (
    version.version_state === "retired" &&
    (cmd.version_n === null || !isBrainFileArtifactName(version.name))
  ) {
    return refuse(
      404,
      "file_not_found",
      "no live version of that file exists in this workspace",
      "compound key miss or no live version",
      undefined,
      targetChannelId,
    );
  }
  if (objectKind !== "original") {
    return refuse(
      404,
      "file_derivative_not_found",
      `no ${objectKind} derivative exists for this v1 file version`,
      "v1 derivative unsupported",
      undefined,
      targetChannelId,
    );
  }
  const path = await storage.signDownload(
    version.storage_path,
    version.name,
    FILE_DOWNLOAD_URL_TTL_SECONDS,
  );
  return {
    ok: true,
    auditChannelId: targetChannelId,
    body: {
      file_id: cmd.file_id,
      version_n: version.version_n,
      version_state: version.version_state,
      live_version_count: Number(version.live_version_count),
      retired_version_count: Number(version.retired_version_count),
      name: version.name,
      ...artifactScopeProvenance(targetChannelId, targetChannelSlug),
      size_bytes: Number(version.size_bytes),
      content_type: version.content_type,
      // Relative to the deployment URL the caller already talks to.
      download_path: path,
      download_url_expires_in_seconds: FILE_DOWNLOAD_URL_TTL_SECONDS,
      // ★R8, addressed to the consumer that matters: the type is a client
      // declaration and archive contents are unverified.
      content_warning: FILE_CONTENT_WARNING,
    },
  };
}

export type StoredFileReplayOutcome =
  | {
    readonly ok: true;
    readonly channelId: string | null;
    readonly body: Record<string, unknown>;
  }
  | {
    readonly ok: false;
    readonly channelId: string | null;
    readonly reason: string;
    readonly refusal: {
      readonly status: number;
      readonly error: string;
      readonly message: string;
    };
  };

export function isV2StoredFileReceipt(
  stored: Record<string, unknown> | null | undefined,
): boolean {
  if (!stored || typeof stored !== "object") return false;
  return (
    stored.v2_ledger_receipt === true ||
    Number(stored.content_encryption_version) === 2 ||
    stored.upload_mode === "encrypted_v2" ||
    stored.download_mode === "encrypted_v2_decrypted" ||
    typeof stored.content_b64 === "string"
  );
}

/**
 * Strips decrypted file/derivative bytes (`content_b64`) and plaintext filenames (`name`)
 * before persisting any v2 file command receipt into `swarm.idempotency_keys.response`.
 *
 * Security invariant: `swarm.idempotency_keys.response` stores ONLY an opaque, versioned
 * metadata receipt for v2 encrypted files (`v2_ledger_receipt: true`, `v2_receipt_version: 1`).
 * Authorized replays re-verify live workspace/channel ACLs first and rehydrate decrypted
 * filename/bytes on demand inside `reauthorizeStoredFileReplay`.
 */
export function sanitizeFileResponseForLedger(
  command: FileCommand,
  response: Record<string, unknown>,
): Record<string, unknown> {
  if (!isV2StoredFileReceipt(response)) {
    return response;
  }
  const fileId =
    typeof response.file_id === "string" && UUID_RE.test(response.file_id)
      ? response.file_id.toLowerCase()
      : command.kind !== ATTACHMENT_STAGE_CREATE_KIND
      ? command.file_id
      : null;
  const opaqueName = fileId !== null ? `enc-v2-${fileId}` : "[encrypted:v2]";
  const receipt: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(response)) {
    if (key === "content_b64") continue;
    if (key === "name") {
      receipt.name = opaqueName;
      continue;
    }
    receipt[key] = value;
  }
  receipt.v2_ledger_receipt = true;
  receipt.v2_receipt_version = 1;
  receipt.content_encryption_version = 2;
  if (command.kind === FILE_DOWNLOAD_URL_KIND && receipt.object_kind === undefined) {
    receipt.object_kind = command.object_kind ?? "original";
  }
  return receipt;
}

/**
 * Reauthorizes a cached idempotency replay of any `FILE_COMMAND_KINDS` command
 * under the Section 3.3 shared channel scope fence (`acquireChannelScopeFence`)
 * so a caller removed via `channel_member_remove`, `channel_leave`, or
 * `open -> private` can NEVER recover a stored download URL, upload URL/token,
 * or channel-scoped file metadata from `swarm.idempotency_keys`.
 *
 * For v2 encrypted file receipts (`v2_ledger_receipt: true`), live workspace and
 * channel ACLs are verified strictly BEFORE rehydrating decrypted filenames or
 * encrypted chunk payloads on demand from `swarm.files` / object storage.
 *
 * Shared across the main pre-dispatch idempotency check, the file-branch
 * `preDispatch` check, and concurrent lock-race `outcome.ok === "replay"`.
 */
export async function reauthorizeStoredFileReplay(
  tx: Sql,
  workspaceId: string,
  command: FileCommand,
  actor: FileActor | null,
  stored: Record<string, unknown>,
  storage?: FileStorage,
  cloudEncRuntime?: CommandEdgeCloudEncryptionRuntime,
  options?: { readonly onUnwrapDek?: (workspaceId: string, keyVersion: bigint) => void },
): Promise<StoredFileReplayOutcome> {
  const storedChannelId =
    typeof stored.channel_id === "string" && UUID_RE.test(stored.channel_id)
      ? stored.channel_id
      : null;
  let targetChannelId: string | null = storedChannelId;

  if (command.kind === ATTACHMENT_STAGE_CREATE_KIND) {
    if (targetChannelId === null) {
      if (actor === null) {
        return {
          ok: false,
          channelId: null,
          reason: "missing actor for staged attachment replay",
          refusal: {
            status: 404,
            error: "conversation_not_found",
            message: "That channel is not available in this workspace.",
          },
        };
      }
      const convRows = await tx<{ kind: string; channel_id: string | null }[]>`
        SELECT kind, channel_id
        FROM swarm.staged_attachment_target(
          ${workspaceId}::uuid,
          ${actor.kind},
          ${actor.id}::uuid,
          ${command.conversation_id}::uuid
        )
      `;
      const conv = convRows[0];
      if (conv === undefined) {
        return {
          ok: false,
          channelId: null,
          reason: "staged attachment conversation access denied on replay",
          refusal: {
            status: 404,
            error: "conversation_not_found",
            message: "That channel is not available in this workspace.",
          },
        };
      }
      if (typeof conv.channel_id === "string" && UUID_RE.test(conv.channel_id)) {
        targetChannelId = conv.channel_id;
      }
    }
  } else if (targetChannelId === null) {
    const lookupFileId =
      typeof stored.file_id === "string" && UUID_RE.test(stored.file_id)
        ? stored.file_id
        : command.file_id;
    const fileRows = await tx<{ channel_id?: string | null }[]>`
      SELECT channel_id
      FROM swarm.files
      WHERE workspace_id = ${workspaceId}::uuid
        AND file_id = ${lookupFileId}::uuid
    `;
    const dbChannelId = fileRows[0]?.channel_id ?? null;
    if (typeof dbChannelId === "string" && UUID_RE.test(dbChannelId)) {
      targetChannelId = dbChannelId;
    } else if (
      command.kind === FILE_VERSION_CREATE_KIND &&
      typeof command.channel_id === "string" &&
      UUID_RE.test(command.channel_id)
    ) {
      targetChannelId = command.channel_id;
    } else if (
      command.kind === FILE_VERSION_CREATE_KIND &&
      typeof command.channel === "string" &&
      command.channel.trim().length > 0
    ) {
      const chLookup = await tx<{ channel_id: string }[]>`
        SELECT channel_id
        FROM swarm.channels
        WHERE workspace_id = ${workspaceId}::uuid
          AND lower(slug) = lower(${command.channel})
        LIMIT 1
      `;
      const resolvedSlugChannelId = chLookup[0]?.channel_id ?? null;
      if (resolvedSlugChannelId !== null) {
        targetChannelId = resolvedSlugChannelId;
      } else {
        return {
          ok: false,
          channelId: null,
          reason: "channel missing on file_version_create replay",
          refusal: {
            status: 404,
            error: "channel_not_found",
            message: "There is no channel with that name or id in this workspace.",
          },
        };
      }
    }
  }

  let authorizedBody: Record<string, unknown> = stored;
  let resolvedChannelId: string | null = null;

  if (targetChannelId !== null) {
    const fence = actor === null
      ? { ok: false as const, reason: "not_found" as const }
      : await acquireChannelScopeFence(
        tx,
        workspaceId,
        targetChannelId,
        actor,
        { requireUnarchived: false },
      );

    if (!fence.ok) {
      if (command.kind === FILE_VERSION_CREATE_KIND) {
        return {
          ok: false,
          channelId: targetChannelId,
          reason: "channel access denied on file_version_create replay",
          refusal: {
            status: 404,
            error: "channel_not_found",
            message: "There is no channel with that name or id in this workspace.",
          },
        };
      }
      if (command.kind === ATTACHMENT_STAGE_CREATE_KIND) {
        return {
          ok: false,
          channelId: targetChannelId,
          reason: "channel access denied on attachment_stage_create replay",
          refusal: {
            status: 404,
            error: "conversation_not_found",
            message: "That channel is not available in this workspace.",
          },
        };
      }
      return {
        ok: false,
        channelId: targetChannelId,
        reason: `channel access denied on ${command.kind} replay`,
        refusal: {
          status: 404,
          error: "file_not_found",
          message: command.kind === FILE_DOWNLOAD_URL_KIND
            ? "no live version of that file exists in this workspace"
            : "no such file in this workspace",
        },
      };
    }

    resolvedChannelId = fence.channel.channel_id;
    authorizedBody = {
      ...stored,
      scope: "channel",
      channel_id: fence.channel.channel_id,
      channel_slug: fence.channel.slug,
    };
  }

  if (!isV2StoredFileReceipt(authorizedBody)) {
    return {
      ok: true,
      channelId: resolvedChannelId,
      body: authorizedBody,
    };
  }

  // v2 encrypted file receipt: enforce live workspace membership strictly BEFORE
  // touching object storage or unwrapping any DEK to rehydrate decrypted filename/bytes.
  if (actor === null) {
    return {
      ok: false,
      channelId: resolvedChannelId,
      reason: "missing actor on v2 file replay",
      refusal: {
        status: 403,
        error: "forbidden",
        message: "access denied",
      },
    };
  }
  const workspaceAuthorized = actor.kind === "user"
    ? (await tx<{ ok: boolean }[]>`
        SELECT swarm.is_member(${workspaceId}::uuid, ${actor.id}::uuid) AS ok
      `)[0]?.ok === true
    : (await tx<{ ok: boolean }[]>`
        SELECT EXISTS (
          SELECT 1
          FROM swarm.agent_principals AS p
          JOIN swarm.agent_workspace_memberships AS am USING (principal_id, owner_user_id)
          WHERE am.workspace_id = ${workspaceId}::uuid
            AND p.principal_id = ${actor.id}::uuid
            AND p.revoked_at IS NULL
            AND am.revoked_at IS NULL
        ) AS ok
      `)[0]?.ok === true;
  if (!workspaceAuthorized) {
    return {
      ok: false,
      channelId: resolvedChannelId,
      reason: "workspace access denied on v2 file replay",
      refusal: {
        status: 403,
        error: "forbidden",
        message: "access denied",
      },
    };
  }

  // Strip internal ledger receipt flags from wire replay body.
  const cleanBody: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(authorizedBody)) {
    if (key === "v2_ledger_receipt" || key === "v2_receipt_version") continue;
    cleanBody[key] = value;
  }

  const fileEncRuntime = resolveDefaultFileEncRuntime(cloudEncRuntime);

  if (command.kind === FILE_DOWNLOAD_URL_KIND) {
    if (!storage) {
      return {
        ok: false,
        channelId: resolvedChannelId,
        reason: "v2 storage unavailable on download replay",
        refusal: {
          status: 503,
          error: "encrypted_file_v2_storage_unavailable",
          message: "object storage adapter is unavailable to rehydrate v2 download replay",
        },
      };
    }
    // Bind rehydration strictly to the receipt's exact (file_id, version_id, version_n,
    // object_kind) while preserving the original command's unpinned vs explicit retirement
    // policy so an unpinned latest-download replay NEVER substitutes a newer version.
    const receiptFileId =
      typeof cleanBody.file_id === "string" && UUID_RE.test(cleanBody.file_id)
        ? cleanBody.file_id.toLowerCase()
        : null;
    const receiptVersionId =
      typeof cleanBody.version_id === "string" && UUID_RE.test(cleanBody.version_id)
        ? cleanBody.version_id.toLowerCase()
        : null;
    const receiptVersionN =
      typeof cleanBody.version_n === "number" &&
      Number.isInteger(cleanBody.version_n) &&
      cleanBody.version_n >= 1
        ? cleanBody.version_n
        : null;
    const receiptObjectKind: CloudFileObjectKindV2 | null =
      cleanBody.object_kind === "original" ||
      cleanBody.object_kind === "preview" ||
      cleanBody.object_kind === "extracted_text"
        ? cleanBody.object_kind
        : (command.object_kind ?? "original");
    if (
      receiptFileId === null ||
      receiptVersionId === null ||
      receiptVersionN === null ||
      receiptFileId !== command.file_id
    ) {
      return {
        ok: false,
        channelId: resolvedChannelId,
        reason: "malformed v2 download ledger receipt identity",
        refusal: {
          status: 409,
          error: "invalid_v2_ledger_receipt",
          message: "stored v2 download receipt is missing bound version identity",
        },
      };
    }
    const freshDownload = await fileDownloadUrl(
      tx,
      workspaceId,
      {
        kind: FILE_DOWNLOAD_URL_KIND,
        file_id: receiptFileId,
        version_n: command.version_n,
        object_kind: receiptObjectKind,
      },
      storage,
      actor,
      fileEncRuntime,
      {
        ...options,
        pinnedVersionId: receiptVersionId,
        pinnedVersionN: receiptVersionN,
      },
    );
    if (freshDownload.ok !== true) {
      if (freshDownload.ok === "replay") {
        return {
          ok: false,
          channelId: resolvedChannelId,
          reason: "unexpected nested replay during v2 download rehydration",
          refusal: {
            status: 500,
            error: "internal_error",
            message: "could not rehydrate download replay",
          },
        };
      }
      return {
        ok: false,
        channelId: resolvedChannelId,
        reason: freshDownload.refusal.reason,
        refusal: {
          status: freshDownload.refusal.status,
          error: freshDownload.refusal.error,
          message: freshDownload.refusal.message,
        },
      };
    }
    if (
      freshDownload.body.file_id !== receiptFileId ||
      freshDownload.body.version_id !== receiptVersionId ||
      freshDownload.body.version_n !== receiptVersionN ||
      freshDownload.body.object_kind !== receiptObjectKind
    ) {
      return {
        ok: false,
        channelId: resolvedChannelId,
        reason: "rehydrated v2 download identity drifted from ledger receipt",
        refusal: {
          status: 409,
          error: "v2_replay_identity_mismatch",
          message: "rehydrated file version does not match stored receipt identity",
        },
      };
    }
    return {
      ok: true,
      channelId: resolvedChannelId,
      body: {
        ...cleanBody,
        ...freshDownload.body,
      },
    };
  }

  if (
    command.kind === FILE_VERSION_CREATE_KIND ||
    command.kind === FILE_VERSION_COMMIT_KIND ||
    command.kind === FILE_TOMBSTONE_KIND ||
    command.kind === FILE_RESTORE_KIND
  ) {
    const fileId =
      typeof cleanBody.file_id === "string" && UUID_RE.test(cleanBody.file_id)
        ? cleanBody.file_id
        : command.file_id;
    const fileRows = await tx<{
      name: string;
      content_encryption_version: number;
      content_data_revision: string | number;
      content_ciphertext_v2: Record<string, unknown> | null;
    }[]>`
      SELECT name, content_encryption_version, content_data_revision, content_ciphertext_v2
      FROM swarm.files
      WHERE workspace_id = ${workspaceId}::uuid
        AND file_id = ${fileId}::uuid
      LIMIT 1
    `;
    const fileRow = fileRows[0];
    if (fileRow && Number(fileRow.content_encryption_version) === 2) {
      if (!fileEncRuntime.readV2Enabled || !fileEncRuntime.kekProvider) {
        return {
          ok: false,
          channelId: resolvedChannelId,
          reason: "v2 read unavailable on file replay",
          refusal: {
            status: 503,
            error: "encrypted_file_v2_read_unavailable",
            message: "v2 decryption runtime is unavailable to rehydrate file replay",
          },
        };
      }
      const decryptedName = await decryptFileNameForCommandV2({
        runtime: fileEncRuntime,
        tx,
        workspaceId,
        fileId,
        dataRevision: fileRow.content_data_revision,
        contentCiphertextV2: fileRow.content_ciphertext_v2,
        onUnwrapDek: options?.onUnwrapDek,
      });
      cleanBody.name = decryptedName;
    }
  }

  return {
    ok: true,
    channelId: resolvedChannelId,
    body: cleanBody,
  };
}

/**
 * §6 & ADR Section 3.5: tombstone/restore.
 * - Workspace base (`channel_id IS NULL`): creator or any live human member.
 * - Channel scoped (`channel_id IS NOT NULL`): must pass Section 3.3 shared scope
 *   fence + `actor_can_access_channel` first (blocking non-member admins on private
 *   channels with uniform `404`), plus `archived_at IS NULL` (`409 channel_archived`);
 *   then allowed for artifact creator OR `canManageChannel` (admitted workspace
 *   owner/admin or channel manager/creator).
 * `restore` additionally refuses once the purge has claimed the rows (★R6).
 */
export async function fileTombstone(
  tx: Sql,
  workspaceId: string,
  actor: FileActor,
  cmd: FileTombstoneCommand,
  ledgerRecheck: LedgerRecheck,
): Promise<FileOutcome<Record<string, unknown>>> {
  const peekRows = await tx<{ channel_id?: string | null; household_managed: boolean }[]>`
    SELECT channel_id, household_managed
    FROM swarm.files
    WHERE file_id = ${cmd.file_id}::uuid
      AND workspace_id = ${workspaceId}::uuid
  `;
  const peek = peekRows[0];
  if (peek === undefined) {
    return refuse(404, "file_not_found", "no such file in this workspace", "compound key miss");
  }
  if (peek.household_managed === true) {
    return { ok: false, refusal: householdManagedFileRefusal("file") };
  }
  let lockedChannel: LockedChannelScopeRow | null = null;
  const peekChannelId = peek.channel_id ?? null;
  if (peekChannelId !== null) {
    const fence = await acquireChannelScopeFence(tx, workspaceId, peekChannelId, actor, {
      requireUnarchived: true,
    });
    if (!fence.ok) {
      if (fence.reason === "archived") {
        return refuse(
          409,
          "channel_archived",
          CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE,
          "channel_archived",
          undefined,
          peekChannelId,
        );
      }
      return refuse(
        404,
        "file_not_found",
        "no such file in this workspace",
        "channel access denied",
        undefined,
        peekChannelId,
      );
    }
    lockedChannel = fence.channel;
  }
  const targetChannelId = lockedChannel?.channel_id ?? null;
  const targetChannelSlug = lockedChannel?.slug ?? null;

  const rows = await tx<
    {
      name: string;
      household_managed: boolean;
      tombstoned_at: Date | null;
      created_by: string;
      created_by_kind: string;
    }[]
  >`
    SELECT name, household_managed, tombstoned_at, created_by, created_by_kind
    FROM swarm.files
    WHERE file_id = ${cmd.file_id}::uuid
      AND workspace_id = ${workspaceId}::uuid
    FOR UPDATE
  `;
  const file = rows[0];
  if (file === undefined) {
    return refuse(404, "file_not_found", "no such file in this workspace", "compound key miss", undefined, targetChannelId);
  }
  if (file.household_managed === true) {
    return { ok: false, refusal: householdManagedFileRefusal("file") };
  }
  const storedTombstone = await ledgerRecheck();
  if (storedTombstone?.hit === "conflict") {
    return refuse(
      409,
      "command_id_conflict",
      "this command id was already used with a different request",
      "command id conflict",
      undefined,
      targetChannelId,
    );
  }
  if (storedTombstone !== null) return { ok: "replay", stored: storedTombstone.stored };
  if (lockedChannel !== null) {
    const isCreator =
      file.created_by.toLowerCase() === actor.id.toLowerCase() &&
      file.created_by_kind === actor.kind;
    if (!isCreator && !(await canManageChannelForActor(tx, workspaceId, actor, lockedChannel))) {
      return refuse(
        403,
        "forbidden",
        "only the file's creator or a channel manager may tombstone a channel file",
        "actor cannot manage channel file",
        undefined,
        targetChannelId,
      );
    }
  } else if (
    actor.kind === "agent" &&
    (file.created_by !== actor.id || file.created_by_kind !== "agent")
  ) {
    return refuse(
      403,
      "forbidden",
      "an agent may tombstone only files it uploaded; any human member may tombstone any file",
      "agent tombstoning another principal's file",
    );
  }
  if (file.tombstoned_at !== null) {
    return refuse(409, "file_tombstoned", "this file is already tombstoned", "already tombstoned", undefined, targetChannelId);
  }
  const purgeAt = await tx<{ purge_at: string }[]>`
    UPDATE swarm.files
    SET tombstoned_at = statement_timestamp(), tombstoned_by = ${actor.id}::uuid
    WHERE file_id = ${cmd.file_id}::uuid
      AND workspace_id = ${workspaceId}::uuid
    RETURNING (statement_timestamp() + interval '30 days')::text AS purge_at
  `;
  return {
    ok: true,
    auditChannelId: targetChannelId,
    body: {
      file_id: cmd.file_id,
      name: file.name,
      ...artifactScopeProvenance(targetChannelId, targetChannelSlug),
      restorable_until: purgeAt[0]?.purge_at ?? null,
      note:
        "Restorable with file_restore until the date above; existing download URLs expire on their own 5-minute clock.",
    },
  };
}

export async function fileRestore(
  tx: Sql,
  workspaceId: string,
  actor: FileActor,
  cmd: FileRestoreCommand,
  ledgerRecheck: LedgerRecheck,
): Promise<FileOutcome<Record<string, unknown>>> {
  const peekRows = await tx<{ channel_id?: string | null; household_managed: boolean }[]>`
    SELECT channel_id, household_managed
    FROM swarm.files
    WHERE file_id = ${cmd.file_id}::uuid
      AND workspace_id = ${workspaceId}::uuid
  `;
  const peek = peekRows[0];
  if (peek === undefined) {
    return refuse(404, "file_not_found", "no such file in this workspace", "compound key miss");
  }
  if (peek.household_managed === true) {
    return { ok: false, refusal: householdManagedFileRefusal("file") };
  }
  let lockedChannel: LockedChannelScopeRow | null = null;
  const peekChannelId = peek.channel_id ?? null;
  if (peekChannelId !== null) {
    const fence = await acquireChannelScopeFence(tx, workspaceId, peekChannelId, actor, {
      requireUnarchived: true,
    });
    if (!fence.ok) {
      if (fence.reason === "archived") {
        return refuse(
          409,
          "channel_archived",
          CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE,
          "channel_archived",
          undefined,
          peekChannelId,
        );
      }
      return refuse(
        404,
        "file_not_found",
        "no such file in this workspace",
        "channel access denied",
        undefined,
        peekChannelId,
      );
    }
    lockedChannel = fence.channel;
  }
  const targetChannelId = lockedChannel?.channel_id ?? null;
  const targetChannelSlug = lockedChannel?.slug ?? null;

  const rows = await tx<
    {
      name: string;
      household_managed: boolean;
      tombstoned_at: Date | null;
      created_by: string;
      created_by_kind: string;
      window_ended: boolean;
      purged: string;
    }[]
  >`
    SELECT
      f.name, f.household_managed, f.tombstoned_at, f.created_by, f.created_by_kind,
      -- The DATABASE clock decides the window (review: Date.now() skew could
      -- refuse inside the announced window or allow a late restore).
      (
        f.tombstoned_at IS NOT NULL AND
        f.tombstoned_at < statement_timestamp() - interval '30 days'
      ) AS window_ended,
      (
        SELECT count(*)::text FROM swarm.file_versions AS v
        WHERE v.file_id = f.file_id
          AND v.workspace_id = f.workspace_id
          AND v.state = 'purged'
          AND v.committed_at IS NOT NULL
      ) AS purged
    FROM swarm.files AS f
    WHERE f.file_id = ${cmd.file_id}::uuid
      AND f.workspace_id = ${workspaceId}::uuid
    FOR UPDATE OF f
  `;
  const file = rows[0];
  if (file === undefined) {
    return refuse(404, "file_not_found", "no such file in this workspace", "compound key miss", undefined, targetChannelId);
  }
  if (file.household_managed === true) {
    return { ok: false, refusal: householdManagedFileRefusal("file") };
  }
  const storedRestore = await ledgerRecheck();
  if (storedRestore?.hit === "conflict") {
    return refuse(
      409,
      "command_id_conflict",
      "this command id was already used with a different request",
      "command id conflict",
      undefined,
      targetChannelId,
    );
  }
  if (storedRestore !== null) return { ok: "replay", stored: storedRestore.stored };
  if (file.tombstoned_at === null) {
    return refuse(409, "file_not_tombstoned", "this file is not tombstoned", "not tombstoned", undefined, targetChannelId);
  }
  // ★R6, strengthened: the WINDOW decides, under the file lock the purge claim
  // also takes — a restore racing the claim either commits first (the claim
  // then skips the file) or sees this refusal. No dependence on whether the
  // cron has run yet.
  if (file.window_ended) {
    return refuse(
      410,
      "file_purged",
      "the 30-day restore window has ended; this file cannot be restored",
      "restore window ended",
      undefined,
      targetChannelId,
    );
  }
  if (lockedChannel !== null) {
    const isCreator =
      file.created_by.toLowerCase() === actor.id.toLowerCase() &&
      file.created_by_kind === actor.kind;
    if (!isCreator && !(await canManageChannelForActor(tx, workspaceId, actor, lockedChannel))) {
      return refuse(
        403,
        "forbidden",
        "only the file's creator or a channel manager may restore a channel file",
        "actor cannot manage channel file",
        undefined,
        targetChannelId,
      );
    }
  } else if (
    actor.kind === "agent" &&
    (file.created_by !== actor.id || file.created_by_kind !== "agent")
  ) {
    return refuse(
      403,
      "forbidden",
      "an agent may restore only files it uploaded; any human member may restore any file",
      "agent restoring another principal's file",
    );
  }
  // ★R6: refuse a file whose committed versions the purge already claimed —
  // the bytes are gone and a "restored" name with no content would lie.
  if (Number(file.purged) > 0) {
    return refuse(
      410,
      "file_purged",
      "the purge already claimed this file's contents; it cannot be restored",
      "purge claimed first",
      undefined,
      targetChannelId,
    );
  }
  await tx`
    UPDATE swarm.files
    SET tombstoned_at = NULL, tombstoned_by = NULL
    WHERE file_id = ${cmd.file_id}::uuid
      AND workspace_id = ${workspaceId}::uuid
  `;
  return {
    ok: true,
    auditChannelId: targetChannelId,
    body: {
      file_id: cmd.file_id,
      name: file.name,
      ...artifactScopeProvenance(targetChannelId, targetChannelSlug),
      restored: true,
    },
  };
}

/**
 * S4: the purge-queue consumer. swarm.purge_file_artifacts() (pg_cron) claims
 * rows and queues their storage paths — SQL cannot delete storage objects (the
 * storage schema trigger refuses; measured, see the migration comment) — and
 * THIS drains the queue through the Storage API. It runs best-effort after any
 * file command, in its own transaction: at-least-once with a durable queue, so
 * a failed drain simply leaves rows for the next one. removeObjects tolerates
 * paths that never had an object (a pending row GC'd before its PUT).
 */
export async function drainFilePurgeQueue(
  tx: Sql,
  storage: FileStorage,
  limit: number,
): Promise<number> {
  /* The attempt stamp rides the CLAIM update, before the storage call: a row
   * must record that it was tried even when the try fails, and a throw across
   * the transaction would roll the stamp back — so the failure branch writes
   * last_error and RETURNS instead of throwing (S4 review item 2; the D-090
   * family — a pending row must distinguish never-tried from failing). */
  const rows = await tx<{ storage_path: string }[]>`
    UPDATE swarm.file_purge_queue
    SET attempt_count = attempt_count + 1,
        last_attempt_at = statement_timestamp()
    WHERE storage_path IN (
      SELECT storage_path
      FROM swarm.file_purge_queue
      WHERE deleted_at IS NULL
      ORDER BY claimed_at
      LIMIT ${limit}
      FOR UPDATE SKIP LOCKED
    )
    RETURNING storage_path
  `;
  if (rows.length === 0) return 0;
  const paths = rows.map((row) => row.storage_path);
  try {
    await storage.removeObjects(paths);
  } catch (error) {
    const detail = String(
      error instanceof Error ? error.message : error,
    ).slice(0, 500);
    await tx`
      UPDATE swarm.file_purge_queue
      SET last_error = ${detail}
      WHERE storage_path = ANY(${paths})
    `;
    return 0;
  }
  await tx`
    UPDATE swarm.file_purge_queue
    SET deleted_at = statement_timestamp(), last_error = NULL
    WHERE storage_path = ANY(${paths})
  `;
  return paths.length;
}

/**
 * Stages a channel message attachment privately in `swarm.staged_attachments` and issues an
 * exact-path, non-overwriting (`x-upsert: false`), 2-hour signed upload grant under
 * `staged/<workspace_id>/<upload_id>`.
 *
 * Security boundary:
 * - Writes ZERO rows to `swarm.files` or `swarm.file_versions`. Staged bytes and filenames
 *   are completely invisible to ordinary workspace readers until `post_signal` atomically
 *   verifies channel visibility under `swarm.channels FOR SHARE`, validates the immutable
 *   object + server-computed SHA-256 digest, copies bytes to the live workspace path, and
 *   publishes the signal in one transaction.
 * - Policy note: files successfully published while a channel was open become workspace
 *   files and remain workspace files if the channel is later made private.
 */
export async function attachmentStageCreate(
  tx: Sql,
  workspaceId: string,
  actor: FileActor,
  cmd: AttachmentStageCreateCommand,
  storage: FileStorage,
  ledgerRecheck: LedgerRecheck,
): Promise<FileOutcome<Record<string, unknown>>> {
  if (cmd.declared_size_bytes > FILE_MAX_VERSION_BYTES) {
    const mb = Math.round(cmd.declared_size_bytes / 1024 / 1024);
    return refuse(
      413,
      "file_too_large",
      `this file is ${mb} MB; the per-file limit is ${
        FILE_MAX_VERSION_BYTES / 1024 / 1024
      } MB`,
      "declared size over per-file cap",
    );
  }
  if (!fileContentAllowed(cmd.name, cmd.content_type)) {
    return refuse(
      415,
      "file_type_refused",
      FILE_TYPE_REFUSED_MESSAGE,
      "content type or extension off allowlist",
    );
  }
  if (isBrainFileArtifactName(cmd.name)) {
    return refuse(
      409,
      "staged_attachment_brain_name_unsupported",
      "Brain topic files use file_version_create, not channel attachments.",
      "brain file name refused for channel attachment stage",
    );
  }

  // Verify the destination conversation is visible to the actor and is an open, unarchived
  // channel or #general BEFORE issuing any upload grant. `swarm_command` has zero direct
  // grants on `swarm.conversations`, so lookup goes through the narrow `SECURITY DEFINER`
  // helper `swarm.staged_attachment_target(...)`. Lock order matches post_signal:
  // swarm.channels FOR SHARE first, then swarm.workspaces FOR UPDATE.
  const convRows = await tx<
    {
      conversation_id: string;
      kind: string;
      channel_id: string | null;
      archived: boolean;
    }[]
  >`
    SELECT conversation_id, kind, channel_id, archived
    FROM swarm.staged_attachment_target(
      ${workspaceId}::uuid,
      ${actor.kind},
      ${actor.id}::uuid,
      ${cmd.conversation_id}::uuid
    )
  `;
  const conv = convRows[0];
  if (conv === undefined) {
    return refuse(
      404,
      "conversation_not_found",
      "That channel is not available in this workspace.",
      "staged attachment conversation miss",
    );
  }
  if (conv.kind === "dm" || conv.kind === "group_dm") {
    return refuse(
      409,
      "conversation_attachments_unsupported",
      "Attachments aren't available in direct messages.",
      "staged attachment refused in dm",
    );
  }
  let targetChannelId: string | null = null;
  let targetChannelSlug: string | null = null;
  if (conv.kind === "public_channel" || conv.kind === "private_channel") {
    if (conv.channel_id === null) {
      return refuse(
        404,
        "conversation_not_found",
        "That channel is not available in this workspace.",
        "channel conversation missing channel_id",
      );
    }
    const fence = await acquireChannelScopeFence(tx, workspaceId, conv.channel_id, actor, {
      requireUnarchived: true,
    });
    if (!fence.ok) {
      if (fence.reason === "archived") {
        return refuse(
          409,
          "channel_archived",
          "That channel is archived, so it takes no new messages or attachments.",
          "channel_archived",
          undefined,
          conv.channel_id,
        );
      }
      return refuse(
        404,
        "conversation_not_found",
        "That channel is not available in this workspace.",
        "channel access denied during stage create",
        undefined,
        conv.channel_id,
      );
    }
    targetChannelId = fence.channel.channel_id;
    targetChannelSlug = fence.channel.slug;
  } else if (conv.kind === "general") {
    if (conv.archived) {
      return refuse(
        409,
        "channel_archived",
        "That channel is archived, so it takes no new messages or attachments.",
        "channel_archived",
      );
    }
  } else {
    return refuse(
      409,
      "conversation_attachments_unsupported",
      "Attachments are only available in channels.",
      "unsupported conversation kind for staged attachment",
    );
  }

  const workspaceLock = await tx<{ workspace_id: string }[]>`
    SELECT workspace_id FROM swarm.workspaces
    WHERE workspace_id = ${workspaceId}::uuid
    FOR UPDATE
  `;
  if (workspaceLock.length === 0) {
    return refuse(403, "forbidden", "workspace not found", "no such workspace", undefined, targetChannelId);
  }
  const storedCreate = await ledgerRecheck();
  if (storedCreate?.hit === "conflict") {
    return refuse(
      409,
      "command_id_conflict",
      "this command id was already used with a different request",
      "command id conflict",
      undefined,
      targetChannelId,
    );
  }
  if (storedCreate !== null) return { ok: "replay", stored: storedCreate.stored };

  const byteRows = await tx<{ total: string }[]>`
    SELECT (
      (
        SELECT coalesce(sum(size_bytes), 0)
        FROM swarm.file_versions
        WHERE workspace_id = ${workspaceId}::uuid
          AND (
            state IN ('live', 'retired')
            OR (
              state = 'pending'
              AND created_at > statement_timestamp() - interval '3 hours'
            )
          )
      ) + (
        SELECT coalesce(sum(declared_size_bytes), 0)
        FROM swarm.staged_attachments
        WHERE workspace_id = ${workspaceId}::uuid
          AND state = 'pending'
          AND created_at > statement_timestamp() - interval '3 hours'
      )
    )::text AS total
  `;
  const usedBytes = Number(byteRows[0]?.total ?? "0");
  if (usedBytes + cmd.declared_size_bytes > FILE_WORKSPACE_MAX_BYTES) {
    return refuse(
      409,
      "workspace_quota_exceeded",
      `this workspace holds ${
        Math.round(usedBytes / 1024 / 1024)
      } MB of ${FILE_WORKSPACE_MAX_BYTES / 1024 / 1024} MB; this ${
        Math.round(cmd.declared_size_bytes / 1024 / 1024)
      } MB upload does not fit`,
      "workspace byte cap",
      undefined,
      targetChannelId,
    );
  }

  const idTaken = await tx<{ n: string }[]>`
    SELECT count(*)::text AS n FROM swarm.staged_attachments
    WHERE upload_id = ${cmd.upload_id}::uuid
  `;
  if (idTaken[0]?.n !== "0") {
    return refuse(
      409,
      "upload_id_unavailable",
      "this upload_id is not available; generate a fresh UUID and retry",
      "upload id unavailable",
      undefined,
      targetChannelId,
    );
  }

  const storagePath = `${STAGED_STORAGE_PREFIX}${workspaceId.toLowerCase()}/${cmd.upload_id}`;
  await tx`
    INSERT INTO swarm.staged_attachments (
      upload_id, workspace_id, conversation_id, name,
      declared_size_bytes, content_type, storage_path,
      uploaded_by_kind, uploaded_by, state
    ) VALUES (
      ${cmd.upload_id}::uuid, ${workspaceId}::uuid, ${cmd.conversation_id}::uuid,
      ${cmd.name}, ${cmd.declared_size_bytes}, ${cmd.content_type},
      ${storagePath}, ${actor.kind}, ${actor.id}::uuid, 'pending'
    )
  `;

  const upload = await storage.signUpload(storagePath);
  return {
    ok: true,
    auditChannelId: targetChannelId,
    body: {
      upload_id: cmd.upload_id,
      conversation_id: cmd.conversation_id,
      name: cmd.name,
      ...artifactScopeProvenance(targetChannelId, targetChannelSlug),
      upload_path: upload.path,
      upload_token: upload.token,
      upload_expires_in_seconds: 7200,
      commit_deadline_note:
        "PUT the bytes to <your deployment URL> + upload_path, then attach upload_id + sha256 via post_signal staged_attachments. Staged bytes remain private until published to the channel.",
    },
  };
}

/**
 * Retires an actor's pending staged attachments when a post_signal destination is refused
 * (e.g., the channel was turned private or archived after staging). Queues already-uploaded
 * staged objects for immediate deletion while leaving `staged_object_purged_at` NULL so the
 * 3-hour expiry sweep also catches any late PUT that arrived before the 2-hour upload grant
 * expired. Caller must commit this transaction (e.g., via `decided(...)` refusal).
 */
export async function retireStagedAttachmentsForRefusal(
  tx: Sql,
  workspaceId: string,
  actor: FileActor,
  uploadIds: readonly string[],
): Promise<number> {
  if (uploadIds.length === 0) return 0;
  const sortedIds = [...new Set(uploadIds.map((id) => id.toLowerCase()))].sort();
  const retired = await tx<{ storage_path: string }[]>`
    UPDATE swarm.staged_attachments
    SET state = 'refused'
    WHERE upload_id IN (
      SELECT s.upload_id
      FROM swarm.staged_attachments AS s
      WHERE s.workspace_id = ${workspaceId}::uuid
        AND s.upload_id = ANY(${sortedIds}::uuid[])
        AND s.uploaded_by = ${actor.id}::uuid
        AND s.uploaded_by_kind = ${actor.kind}
        AND s.state = 'pending'
      ORDER BY s.upload_id ASC
      FOR UPDATE
    )
    RETURNING storage_path
  `;
  if (retired.length === 0) return 0;
  const paths = retired.map((r) => r.storage_path);
  await tx`
    INSERT INTO swarm.file_purge_queue (storage_path)
    SELECT unnest(${paths}::text[])
    ON CONFLICT (storage_path) DO NOTHING
  `;
  return retired.length;
}

export interface PromotedSignalAttachment {
  file_id: string;
  version_n: number;
  name: string;
  content_type: string;
  size_bytes: number;
}

export type StagedAttachmentPromotionResult =
  | { readonly ok: true; readonly attachments: PromotedSignalAttachment[] }
  | {
    readonly ok: false;
    readonly status: number;
    readonly error: string;
    readonly reason: string;
    readonly message: string;
    /** True when the refusal reflects lost channel access or archival so the caller retires staged rows into `file_purge_queue`. */
    readonly retireStaged?: boolean;
  };

/**
 * Atomically promotes staged channel attachments into live `swarm.files` rows inside the active
 * `post_signal` transaction (`channelId = null` for `#general` -> Workspace base;
 * `channelId = conversation.channel_id` for `public_channel` / `private_channel` -> supplemental
 * channel file).
 *
 * Acquires the Section 3.3 shared scope fence and re-verifies `actor_can_access_channel` and
 * `archived_at IS NULL` strictly BEFORE locking `staged_attachments`, `workspaces`, or `files`.
 *
 * Mutual exclusion with `swarm.purge_file_artifacts()`:
 * - Locks every requested `swarm.staged_attachments` row `FOR UPDATE` (in sorted `upload_id`
 *   order) and verifies `state = 'pending'` under the lock.
 *
 * Byte & digest verification:
 * - Verifies every staged object's exact byte size (<= min(declared, 25 MiB)) and server-computed
 *   SHA-256 digest via `storage.verifyObject` BEFORE mutating any `swarm.files` row or copying
 *   any object. The client-provided `sha256` is strictly an assertion checked against the real
 *   immutable bytes.
 */
export interface PromoteStagedAttachmentsOptions {
  /**
   * Target channel UUID (`null` for `#general` / Workspace base; non-null for `public_channel`
   * and `private_channel`). When non-null, `promoteStagedAttachments` acquires/verifies the
   * Section 3.3 shared scope fence inside the promotion savepoint and scopes created `swarm.files`
   * rows to this channel.
   */
  channelId?: string | null;
  /**
   * Invoked BEFORE each `storage.copyObject` attempt with its unique, never-reused
   * `promoted-<versionId>` destination key so any savepoint rollback or lost copy response
   * durably queues that key for orphan cleanup without ever colliding with a retry or ordinary
   * `file_version_create` slot.
   */
  onAttemptedLivePath?: (liveStoragePath: string) => void;
}

/**
 * Durably enqueues confirmed uncommitted promotion attempt paths into `swarm.file_purge_queue`,
 * fenced against committed `swarm.file_versions` rows as defense-in-depth so a live version can
 * never be queued for deletion even under duplicate/ambiguous calls.
 */
export async function enqueueOrphanPromotionPaths(
  tx: Sql,
  paths: readonly string[],
): Promise<number> {
  const unique = [...new Set(paths.filter((p) => p.length > 0 && !isStagedStoragePath(p)))];
  if (unique.length === 0) return 0;
  const queued = await tx<{ storage_path: string }[]>`
    INSERT INTO swarm.file_purge_queue (storage_path)
    SELECT p.path
    FROM unnest(${unique}::text[]) AS p(path)
    WHERE NOT EXISTS (
      SELECT 1 FROM swarm.file_versions AS v
      WHERE v.storage_path = p.path
    )
    ON CONFLICT (storage_path) DO NOTHING
    RETURNING storage_path
  `;
  return queued.length;
}

export async function promoteStagedAttachments(
  tx: Sql,
  workspaceId: string,
  actor: FileActor,
  conversationId: string,
  stagedRefs: ReadonlyArray<{ readonly upload_id: string; readonly sha256: string }>,
  storage: StagedAttachmentStorage,
  options?: PromoteStagedAttachmentsOptions,
): Promise<StagedAttachmentPromotionResult> {
  if (stagedRefs.length === 0) return { ok: true, attachments: [] };
  const targetChannelId = options?.channelId ?? null;
  if (targetChannelId !== null) {
    const fence = await acquireChannelScopeFence(tx, workspaceId, targetChannelId, actor, {
      requireUnarchived: true,
    });
    if (!fence.ok) {
      if (fence.reason === "archived") {
        return {
          ok: false,
          status: 409,
          error: "channel_archived",
          reason: "channel_archived",
          message: "That channel is archived, so it takes no new messages or attachments.",
          retireStaged: true,
        };
      }
      return {
        ok: false,
        status: 404,
        error: "channel_not_found",
        reason: "channel access denied before staged promotion",
        message: "That channel is not available in this workspace. Nothing was posted.",
        retireStaged: true,
      };
    }
  }
  const sortedIds = [...new Set(stagedRefs.map((r) => r.upload_id.toLowerCase()))].sort();

  const lockedRows = await tx<
    {
      upload_id: string;
      conversation_id: string;
      name: string;
      declared_size_bytes: string;
      content_type: string;
      storage_path: string;
      uploaded_by_kind: string;
      uploaded_by: string;
      state: string;
    }[]
  >`
    SELECT
      upload_id, conversation_id, name, declared_size_bytes::text,
      content_type, storage_path, uploaded_by_kind, uploaded_by, state
    FROM swarm.staged_attachments
    WHERE workspace_id = ${workspaceId}::uuid
      AND upload_id = ANY(${sortedIds}::uuid[])
    ORDER BY upload_id ASC
    FOR UPDATE
  `;
  const byId = new Map(lockedRows.map((row) => [row.upload_id.toLowerCase(), row]));

  // Phase 1: validate EVERY staged row and verify EVERY immutable object + digest BEFORE
  // writing a single row to swarm.files or copying any object out of staged/.
  const verifiedItems: Array<{
    row: (typeof lockedRows)[number];
    size: number;
    sha256: string;
  }> = [];

  for (const ref of stagedRefs) {
    const row = byId.get(ref.upload_id.toLowerCase());
    if (row === undefined) {
      return {
        ok: false,
        status: 404,
        error: "staged_attachment_unavailable",
        reason: "staged attachment is missing or outside the workspace",
        message: "A staged attachment is not available in this workspace. Nothing was posted.",
      };
    }
    if (row.uploaded_by !== actor.id || row.uploaded_by_kind !== actor.kind) {
      return {
        ok: false,
        status: 403,
        error: "forbidden",
        reason: "non-creator staged attachment publish",
        message: "Only the principal that staged an attachment may publish it. Nothing was posted.",
      };
    }
    if (row.state !== "pending") {
      return {
        ok: false,
        status: 409,
        error: "staged_attachment_not_pending",
        reason: `staged attachment is ${row.state}`,
        message: `A staged attachment is already ${row.state} and cannot be published. Nothing was posted.`,
      };
    }
    if (row.conversation_id.toLowerCase() !== conversationId.toLowerCase()) {
      return {
        ok: false,
        status: 409,
        error: "staged_attachment_channel_mismatch",
        reason: "staged attachment conversation mismatch",
        message: "A staged attachment belongs to a different channel. Nothing was posted.",
      };
    }
    if (!isStagedStoragePath(row.storage_path)) {
      return {
        ok: false,
        status: 409,
        error: "staged_attachment_invalid_path",
        reason: "staged storage path invalid",
        message: "A staged attachment has an invalid storage path. Nothing was posted.",
      };
    }
    if (!fileContentAllowed(row.name, row.content_type) || isBrainFileArtifactName(row.name)) {
      return {
        ok: false,
        status: 415,
        error: "file_type_refused",
        reason: "staged content type or filename invalid",
        message: FILE_TYPE_REFUSED_MESSAGE,
      };
    }
    const declared = Number(row.declared_size_bytes);
    const maxAllowed = Math.min(declared, FILE_MAX_VERSION_BYTES);
    const verified = await storage.verifyObject(row.storage_path, maxAllowed);
    if (!verified.ok) {
      if (verified.reason === "too_large") {
        return {
          ok: false,
          status: 409,
          error: "file_size_exceeds_declaration",
          reason: "staged object exceeds declared size or per-file cap",
          message: `The uploaded object for ${row.name} exceeds its declared size limit (${maxAllowed} bytes). Nothing was posted.`,
        };
      }
      return {
        ok: false,
        status: 409,
        error: "file_bytes_missing",
        reason: "staged object missing before publish",
        message: `No uploaded object was found for ${row.name}. Retry uploading before posting.`,
      };
    }
    if (verified.size < 1) {
      return {
        ok: false,
        status: 409,
        error: "file_bytes_missing",
        reason: "staged object is empty",
        message: `The uploaded object for ${row.name} is empty. Nothing was posted.`,
      };
    }
    if (verified.sha256 !== ref.sha256.toLowerCase()) {
      return {
        ok: false,
        status: 409,
        error: "file_digest_mismatch",
        reason: "staged object sha256 mismatch",
        message: `The uploaded bytes for ${row.name} did not match the expected SHA-256 digest. Nothing was posted.`,
      };
    }
    verifiedItems.push({ row, size: verified.size, sha256: verified.sha256 });
  }

  // Phase 2: acquire workspace lock (matching fileVersionCreate lock order), check aggregate
  // quota, lock every referenced file row in deterministic sorted lower(name) order, and check
  // ALL per-name/workspace caps BEFORE calling storage.copyObject for any attachment.
  const workspaceLock = await tx<{ workspace_id: string }[]>`
    SELECT workspace_id FROM swarm.workspaces
    WHERE workspace_id = ${workspaceId}::uuid
    FOR UPDATE
  `;
  if (workspaceLock.length === 0) {
    return {
      ok: false,
      status: 403,
      error: "forbidden",
      reason: "no such workspace",
      message: "Workspace not found.",
    };
  }

  const byteRows = await tx<{ total: string }[]>`
    SELECT coalesce(sum(size_bytes), 0)::text AS total
    FROM swarm.file_versions
    WHERE workspace_id = ${workspaceId}::uuid
      AND (
        state IN ('live', 'retired')
        OR (
          state = 'pending'
          AND created_at > statement_timestamp() - interval '3 hours'
        )
      )
  `;
  const existingBytes = Number(byteRows[0]?.total ?? "0");
  const addingBytes = verifiedItems.reduce((sum, item) => sum + item.size, 0);
  if (existingBytes + addingBytes > FILE_WORKSPACE_MAX_BYTES) {
    return {
      ok: false,
      status: 409,
      error: "workspace_quota_exceeded",
      reason: "workspace byte cap",
      message: `This workspace holds ${
        Math.round(existingBytes / 1024 / 1024)
      } MB of ${FILE_WORKSPACE_MAX_BYTES / 1024 / 1024} MB; these attachments do not fit. Nothing was posted.`,
    };
  }

  interface NamePlan {
    fileId: string;
    isNewFile: boolean;
    usedVersions: number;
    nextVersionN: number;
  }
  const uniqueLowerNames = [...new Set(verifiedItems.map((item) => item.row.name.toLowerCase()))]
    .sort();
  const plansByLowerName = new Map<string, NamePlan>();
  let newFileNamesCount = 0;

  for (const lowerName of uniqueLowerNames) {
    const existing = await tx<
      {
        file_id: string;
        household_managed: boolean;
        tombstoned_at: Date | null;
        live_version_count: string;
        in_flight_version_count: string;
      }[]
    >`
      SELECT
        f.file_id,
        f.household_managed,
        f.tombstoned_at,
        (
          SELECT count(*)::text FROM swarm.file_versions AS v
          WHERE v.file_id = f.file_id
            AND v.workspace_id = f.workspace_id
            AND v.state = 'live'
        ) AS live_version_count,
        (
          SELECT count(*)::text FROM swarm.file_versions AS v
          WHERE v.file_id = f.file_id
            AND v.workspace_id = f.workspace_id
            AND v.state = 'pending'
            AND v.created_at > statement_timestamp() - interval '3 hours'
        ) AS in_flight_version_count
      FROM swarm.files AS f
      WHERE f.workspace_id = ${workspaceId}::uuid
        AND lower(f.name) = ${lowerName}
        AND f.purged_at IS NULL
        AND (
          (${targetChannelId}::uuid IS NULL AND f.channel_id IS NULL)
          OR f.channel_id = ${targetChannelId}::uuid
        )
      FOR UPDATE OF f
    `;
    const file = existing[0];
    if (file !== undefined && file.household_managed === true) {
      const managed = householdManagedFileRefusal("signal");
      return {
        ok: false,
        status: managed.status,
        error: managed.error,
        reason: managed.reason,
        message: managed.message,
      };
    }
    if (file !== undefined && file.tombstoned_at !== null) {
      const displayName = verifiedItems.find((i) => i.row.name.toLowerCase() === lowerName)!.row.name;
      return {
        ok: false,
        status: 409,
        error: "file_tombstoned",
        reason: "name held by tombstone",
        message: `A tombstoned file holds the name ${displayName}; restore it or rename this attachment. Nothing was posted.`,
      };
    }
    if (file === undefined) {
      newFileNamesCount += 1;
      plansByLowerName.set(lowerName, {
        fileId: globalThis.crypto.randomUUID(),
        isNewFile: true,
        usedVersions: 0,
        nextVersionN: 1,
      });
    } else {
      const maxRows = await tx<{ n: string }[]>`
        SELECT coalesce(max(version_n), 0)::text AS n
        FROM swarm.file_versions
        WHERE file_id = ${file.file_id}::uuid AND workspace_id = ${workspaceId}::uuid
      `;
      plansByLowerName.set(lowerName, {
        fileId: file.file_id,
        isNewFile: false,
        usedVersions: Number(file.live_version_count) + Number(file.in_flight_version_count),
        nextVersionN: Number(maxRows[0]?.n ?? "0") + 1,
      });
    }
  }

  if (newFileNamesCount > 0) {
    const nameRows = await tx<{ total: string }[]>`
      SELECT count(*)::text AS total FROM swarm.files
      WHERE workspace_id = ${workspaceId}::uuid
        AND purged_at IS NULL
    `;
    if (Number(nameRows[0]?.total ?? "0") + newFileNamesCount > FILE_WORKSPACE_MAX_NAMES) {
      return {
        ok: false,
        status: 409,
        error: "workspace_file_count",
        reason: "workspace name cap",
        message: `This workspace already has ${FILE_WORKSPACE_MAX_NAMES} file names. Nothing was posted.`,
      };
    }
  }

  interface PlannedItem {
    item: (typeof verifiedItems)[number];
    fileId: string;
    versionId: string;
    versionN: number;
    liveStoragePath: string;
    insertNewFileRow: boolean;
  }
  const plannedItems: PlannedItem[] = [];
  const createdFileIds = new Set<string>();

  for (const item of verifiedItems) {
    const plan = plansByLowerName.get(item.row.name.toLowerCase())!;
    if (plan.usedVersions >= FILE_MAX_VERSIONS_PER_NAME) {
      return {
        ok: false,
        status: 409,
        error: "file_version_cap",
        reason: "per-name version cap",
        message: `${item.row.name} already has ${FILE_MAX_VERSIONS_PER_NAME} live or in-flight versions. Nothing was posted.`,
      };
    }
    const versionN = plan.nextVersionN;
    plan.nextVersionN += 1;
    plan.usedVersions += 1;
    const insertNewFileRow = plan.isNewFile && !createdFileIds.has(plan.fileId);
    if (insertNewFileRow) createdFileIds.add(plan.fileId);
    const versionId = globalThis.crypto.randomUUID();
    // Unique, never-reused destination key per promotion attempt: strictly disjoint from both
    // subsequent promotion retries (fresh UUID) and ordinary file_version_create paths
    // (`<ws>/<fileId>/<versionN>`), so delayed orphan cleanup or a lost copy response can
    // never delete or poison a later live version occupying the same version_n slot.
    const liveStoragePath = `${workspaceId.toLowerCase()}/${plan.fileId}/promoted-${versionId}`;
    plannedItems.push({
      item,
      fileId: plan.fileId,
      versionId,
      versionN,
      liveStoragePath,
      insertNewFileRow,
    });
  }

  // Phase 3: all validations and DB caps passed; either encrypt staged bytes under v2
  // (when dark v2 files encryption is active) or copy verified immutable staged objects
  // into their unique per-attempt live workspace paths, recording each destination key
  // BEFORE writing so a lost/timed-out write is still durably queued on rollback.
  const fileEncRuntime = resolveDefaultFileEncRuntime();
  const filesV2Active = await isFamilyV2WriteActive(fileEncRuntime, tx, workspaceId, "files");
  const v2ManifestByVersionId = new Map<string, CloudFileManifestV2>();

  if (filesV2Active) {
    if (!storage.getObjectBytes || !storage.putObjectBytes) {
      return {
        ok: false,
        status: 503,
        error: "encrypted_v2_storage_unavailable",
        reason: "v2 storage unavailable for staged promotion",
        message: "Encrypted v2 storage operations are unavailable. Nothing was posted.",
      };
    }
    for (const planned of plannedItems) {
      const stagedBytes = await storage.getObjectBytes(planned.item.row.storage_path);
      if (stagedBytes === null) {
        return {
          ok: false,
          status: 409,
          error: "staged_attachment_missing",
          reason: "staged bytes missing during v2 promotion",
          message: "Staged attachment bytes are missing. Nothing was posted.",
        };
      }
      const enc = await encryptFileDerivativeObjectV2({
        runtime: fileEncRuntime,
        tx,
        identity: {
          workspace_id: workspaceId,
          file_id: planned.fileId,
          version_id: planned.versionId,
          object_kind: "original",
        },
        plaintextBytes: stagedBytes,
        filename: planned.item.row.name,
      });
      for (let i = 0; i < enc.encryptedChunks.length; i += 1) {
        const chunkPath = fileV2ChunkStoragePath(planned.liveStoragePath, "original", i);
        options?.onAttemptedLivePath?.(chunkPath);
        await storage.putObjectBytes(chunkPath, enc.encryptedChunks[i]!, "application/octet-stream");
      }
      v2ManifestByVersionId.set(planned.versionId, enc.manifest);
    }
  } else {
    for (const planned of plannedItems) {
      options?.onAttemptedLivePath?.(planned.liveStoragePath);
      await storage.copyObject(planned.item.row.storage_path, planned.liveStoragePath);
    }
  }

  const promoted: PromotedSignalAttachment[] = [];
  const publishedStagedPaths: string[] = [];

  for (const planned of plannedItems) {
    const { item, fileId, versionId, versionN, liveStoragePath, insertNewFileRow } = planned;
    if (insertNewFileRow) {
      const preparedFileV2 = await maybePrepareFileCreateV2(
        fileEncRuntime,
        tx,
        workspaceId,
        fileId,
        { name: item.row.name, computeBlindIndex: true },
      );
      await tx`
        INSERT INTO swarm.files (
          file_id, workspace_id, channel_id, name, created_by_kind, created_by, current_version,
          name_blind_index_v2, content_encryption_version, content_data_revision, content_ciphertext_v2
        ) VALUES (
          ${fileId}::uuid, ${workspaceId}::uuid, ${targetChannelId}::uuid, ${preparedFileV2.name},
          ${actor.kind}, ${actor.id}::uuid, ${versionN},
          ${preparedFileV2.nameBlindIndexV2},
          ${preparedFileV2.contentEncryptionVersion}::smallint,
          ${preparedFileV2.contentDataRevision}::bigint,
          ${preparedFileV2.contentCiphertextV2
            ? tx.json(preparedFileV2.contentCiphertextV2 as unknown as postgres.JSONValue)
            : null}::jsonb
        )
      `;
    } else {
      await tx`
        UPDATE swarm.files
        SET current_version = GREATEST(current_version, ${versionN})
        WHERE file_id = ${fileId}::uuid
          AND workspace_id = ${workspaceId}::uuid
      `;
    }

    const v2Manifest = v2ManifestByVersionId.get(versionId) ?? null;
    await tx`
      INSERT INTO swarm.file_versions (
        version_id, file_id, workspace_id, version_n, state,
        size_bytes, sha256, content_type, storage_path,
        uploaded_by_kind, uploaded_by, committed_at,
        content_encryption_version, content_data_revision, content_manifest_v2
      ) VALUES (
        ${versionId}::uuid, ${fileId}::uuid, ${workspaceId}::uuid,
        ${versionN}, 'live', ${item.size}, ${item.sha256},
        ${item.row.content_type}, ${liveStoragePath},
        ${actor.kind}, ${actor.id}::uuid, statement_timestamp(),
        ${v2Manifest ? 2 : 1}::smallint,
        ${v2Manifest ? 1 : 0}::bigint,
        ${v2Manifest ? tx.json(v2Manifest as unknown as postgres.JSONValue) : null}::jsonb
      )
    `;

    const marked = await tx<{ upload_id: string }[]>`
      UPDATE swarm.staged_attachments
      SET state = 'published',
          published_file_id = ${fileId}::uuid,
          published_version_n = ${versionN},
          published_at = statement_timestamp()
      WHERE upload_id = ${item.row.upload_id}::uuid
        AND workspace_id = ${workspaceId}::uuid
        AND state = 'pending'
        AND uploaded_by = ${actor.id}::uuid
        AND uploaded_by_kind = ${actor.kind}
      RETURNING upload_id
    `;
    if (marked.length === 0) {
      return {
        ok: false,
        status: 409,
        error: "staged_attachment_not_pending",
        reason: "staged publish predicate mismatch",
        message: "A staged attachment is no longer pending. Nothing was posted.",
      };
    }

    publishedStagedPaths.push(item.row.storage_path);
    promoted.push({
      file_id: fileId,
      version_n: versionN,
      name: v2Manifest ? `enc-v2-${fileId}` : item.row.name,
      content_type: item.row.content_type,
      size_bytes: item.size,
    });
  }

  // Queue the now-obsolete staged/ objects for immediate deletion once this transaction commits,
  // while keeping staged_object_purged_at NULL so the 3-hour expiry sweep still re-queues them
  // after the 2-hour upload grant expires in case a client ever retries a late PUT.
  await tx`
    INSERT INTO swarm.file_purge_queue (storage_path)
    SELECT unnest(${publishedStagedPaths}::text[])
    ON CONFLICT (storage_path) DO NOTHING
  `;

  return { ok: true, attachments: promoted };
}
