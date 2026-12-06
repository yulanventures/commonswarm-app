/**
 * CommonSwarm Host-Side "Continue on another machine" Thread Handoff Engine.
 *
 * Moves a thread (conversation transcript + unpushed git commits + staged/unstaged/untracked
 * working tree changes) between two owner-authorized CommonSwarm hosts over the multi-machine
 * relay with end-to-end encryption (X25519 + HKDF-SHA256 + AES-256-GCM) so the relay never
 * observes plaintext conversation content, diffs, or git bundles.
 *
 * Incorporates upstream `pingdotgg/t3code` (`d8e049f9`) safety fixes:
 * - #49968: Upstream-remote history trimming (`--not --remotes=<baseRemote>`)
 * - #49970: Interrupted-retry temp ref cleanup (pre-fetch undo + force fetch)
 * - #49982: Refused-retry fail-closed handling & forward-only CAS branch updates
 * - `d8e049f9`: Uncommitted-edit guards for tracked sibling repos and submodules
 */
import { execFile } from "node:child_process";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign,
  timingSafeEqual,
  verify,
  type webcrypto,
} from "node:crypto";

type JsonWebKey = webcrypto.JsonWebKey;
import { lstat, mkdtemp, readdir, readFile, readlink, realpath, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

/* ---------------- Protocol & Ceiling Constants ---------------- */

export const THREAD_HANDOFF_ENVELOPE_VERSION = 1 as const;
export const THREAD_HANDOFF_DOMAIN = "commonswarm-thread-handoff-v1";
export const THREAD_HANDOFF_SIGNATURE_DOMAIN = "commonswarm-thread-handoff-sig-v1";
export const THREAD_HANDOFF_DEVICE_X25519_ATTESTATION_DOMAIN = "commonswarm-device-x25519-v1";
export const THREAD_HANDOFF_REF_PREFIX = "refs/commonswarm/handoff";

export const DEFAULT_MAX_HANDOFF_BUNDLE_BYTES = 16 * 1024 * 1024;
export const HARD_MAX_HANDOFF_BUNDLE_BYTES = 50 * 1024 * 1024;
export const DEFAULT_MAX_HANDOFF_CONVERSATION_BYTES = 4 * 1024 * 1024;
export const HARD_MAX_HANDOFF_CONVERSATION_BYTES = 4 * 1024 * 1024;
export const DEFAULT_MAX_HANDOFF_CONVERSATION_MESSAGES = 2_000;
export const MAX_HANDOFF_MESSAGE_TEXT_CHARS = 200_000;
export const DEFAULT_MAX_HANDOFF_STAGED_PATCH_BYTES = 4 * 1024 * 1024;
export const HARD_MAX_HANDOFF_STAGED_PATCH_BYTES = 8 * 1024 * 1024;
export const DEFAULT_MAX_HANDOFF_UNTRACKED_FILES = 500;
export const HARD_MAX_HANDOFF_UNTRACKED_FILES = 2_000;
export const DEFAULT_HANDOFF_TTL_MS = 5 * 60_000;
export const MAX_HANDOFF_TTL_MS = 15 * 60_000;
export const MAX_HANDOFF_CLOCK_SKEW_MS = 30_000;

/** Hard upper bound on base64-encoded ciphertext accepted by `openThreadHandoffEnvelope`. */
export const HARD_MAX_HANDOFF_ENVELOPE_CIPHERTEXT_CHARS =
  Math.ceil(
    (HARD_MAX_HANDOFF_BUNDLE_BYTES * 4) / 3 +
      HARD_MAX_HANDOFF_CONVERSATION_BYTES +
      HARD_MAX_HANDOFF_STAGED_PATCH_BYTES +
      256 * 1024,
  ) * 2;

export const DEFAULT_HANDOFF_CONTINUATION_PROMPT =
  "This thread was moved here from another machine with its conversation, branch, and uncommitted work. Continue where it left off.";

const LFS_POINTER_MAX_BYTES = 1024;
const LFS_GREP_BATCH = 250;
const GIT_EXEC_MAX_BUFFER = 64 * 1024 * 1024;
const GIT_TIMEOUT_MS = 120_000;

const CONTROL_CHARS = /[\x00-\x1f\x7f]/;
const SAFE_HANDOFF_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$/;
const SAFE_OID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const SAFE_REMOTE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$/;
const WINDOWS_DRIVE_PREFIX_RE = /^[a-zA-Z]:/;

const HANDOFF_COMMIT_IDENTITY: Readonly<Record<string, string>> = Object.freeze({
  GIT_AUTHOR_NAME: "CommonSwarm Handoff",
  GIT_AUTHOR_EMAIL: "handoff@commonswarm.invalid",
  GIT_COMMITTER_NAME: "CommonSwarm Handoff",
  GIT_COMMITTER_EMAIL: "handoff@commonswarm.invalid",
});

const NON_INTERACTIVE_GIT_ENV: Readonly<Record<string, string>> = Object.freeze({
  GCM_INTERACTIVE: "never",
  GIT_ASKPASS: "",
  GIT_LFS_SKIP_SMUDGE: "1",
  GIT_TERMINAL_PROMPT: "0",
  SSH_ASKPASS: "",
  SSH_ASKPASS_REQUIRE: "never",
});

const NO_HOOKS_GIT_ARGS: readonly string[] = Object.freeze([
  "-c",
  "core.hooksPath=/dev/null",
  "-c",
  "submodule.recurse=false",
  "-c",
  "protocol.ext.allow=never",
  "-c",
  "core.fsmonitor=false",
]);

const HOOK_EVENT_DISABLES: readonly (readonly [string, string])[] = Object.freeze([
  ["hook.post-checkout.enabled", "false"],
  ["hook.reference-transaction.enabled", "false"],
  ["hook.post-merge.enabled", "false"],
  ["hook.post-rewrite.enabled", "false"],
  ["hook.post-index-change.enabled", "false"],
]);

/* ---------------- Error Type ---------------- */

export type ThreadHandoffErrorCode =
  | "not_a_repository"
  | "invalid_input"
  | "invalid_ref"
  | "unsafe_path"
  | "symlink_escape"
  | "dirty_tracked_repo"
  | "dirty_submodule"
  | "lfs_unsupported"
  | "too_large"
  | "unauthorized_host"
  | "invalid_attestation"
  | "invalid_source_signature"
  | "envelope_expired"
  | "integrity_mismatch"
  | "missing_base"
  | "branch_checked_out"
  | "branch_diverged"
  | "worktree_exists"
  | "rollback_incomplete"
  | "git_step_failed";

export class ThreadHandoffError extends Error {
  readonly code: ThreadHandoffErrorCode;
  readonly step?: string;

  constructor(code: ThreadHandoffErrorCode, message: string, options?: { readonly step?: string; readonly cause?: unknown }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "ThreadHandoffError";
    this.code = code;
    if (options?.step !== undefined) {
      this.step = options.step;
    }
  }
}

/* ---------------- Public Types ---------------- */

export interface HandoffConversationMessage {
  readonly role: "user" | "assistant";
  readonly text: string;
  readonly createdAt: string;
}

export interface HandoffSizeLimits {
  readonly maxBundleBytes?: number;
  readonly maxConversationBytes?: number;
  readonly maxConversationMessages?: number;
  readonly maxStagedPatchBytes?: number;
  readonly maxUntrackedFiles?: number;
}

export interface HandoffDevicePublicIdentity {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly ownerUserId: string;
  readonly workspaceIds?: readonly string[];
  readonly identityPubEd25519: string;
  readonly secretBoxPubX25519: string;
  readonly secretBoxPubSig: string;
  readonly revokedAt?: string | null;
}

/** Source host identity pin verified by the target host before decrypting or touching git. */
export interface HandoffAuthorizedSourcePin {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly ownerUserId: string;
  readonly workspaceIds: readonly string[];
  readonly identityPubEd25519: string;
  readonly revokedAt?: string | null;
}

/** Source host private signing identity (stays strictly on the source host). */
export interface HandoffSourceSigningIdentity {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly ownerUserId: string;
  readonly workspaceIds: readonly string[];
  readonly identityPrivEd25519Jwk: JsonWebKey;
  readonly revokedAt?: string | null;
}

/** Target host private decryption identity (stays strictly on the target host). */
export interface HandoffDevicePrivateIdentity {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly ownerUserId: string;
  readonly secretBoxPrivX25519Jwk: JsonWebKey;
}

export interface PackedThreadHandoffGit {
  readonly handoffId: string;
  readonly bundleBytes: Uint8Array;
  readonly bundleSha256: string;
  readonly branch: string | null;
  readonly tip: string;
  readonly snapshot: string;
  readonly baseRemoteName: string | null;
  readonly baseRemoteUrl: string | null;
  readonly stagedPatch: string | null;
  readonly stagedPatchSha256: string;
  readonly untrackedFileCount: number;
}

export interface ThreadHandoffPayload {
  readonly version: typeof THREAD_HANDOFF_ENVELOPE_VERSION;
  readonly handoffId: string;
  readonly workspaceId: string;
  readonly ownerUserId: string;
  readonly sourceDeviceId: string;
  readonly sourceThreadId: string;
  readonly title: string;
  readonly continuationPrompt: string;
  readonly conversation: readonly HandoffConversationMessage[];
  readonly git: {
    readonly branch: string | null;
    readonly tip: string;
    readonly snapshot: string;
    readonly baseRemoteName: string | null;
    readonly baseRemoteUrl: string | null;
    readonly bundleBase64: string;
    readonly bundleByteLength: number;
    readonly stagedPatch: string | null;
  };
}

/**
 * E2EE envelope carried across CommonSwarm's multi-machine host relay.
 * Contains zero plaintext conversation text, diffs, file paths, or git objects.
 */
export interface SealedThreadHandoffEnvelope {
  readonly version: typeof THREAD_HANDOFF_ENVELOPE_VERSION;
  readonly domain: typeof THREAD_HANDOFF_DOMAIN;
  readonly handoffId: string;
  readonly workspaceId: string;
  readonly ownerUserId: string;
  readonly sourceDeviceId: string;
  readonly sourceDeviceGeneration: number;
  readonly sourceThreadId: string;
  readonly targetDeviceId: string;
  readonly targetDeviceGeneration: number;
  readonly bundleSha256: string;
  readonly conversationSha256: string;
  readonly stagedPatchSha256: string;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
  readonly ephemeralPubX25519: string;
  readonly ivB64: string;
  readonly tagB64: string;
  readonly ciphertextB64: string;
  /** Ed25519 signature by the source host's identity key over the complete canonical envelope. */
  readonly sourceSignatureEd25519: string;
}

export interface AppliedThreadHandoffGit {
  readonly worktreePath: string;
  readonly branch: string | null;
  readonly tip: string;
  readonly snapshot: string;
  readonly undo: () => Promise<void>;
}

/* ---------------- Per-Repo Keyed Lock ---------------- */

const repoLocks = new Map<string, Promise<void>>();

async function withRepoLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const previous = repoLocks.get(key) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolveLock) => {
    release = resolveLock;
  });
  const chained = previous.then(() => current);
  repoLocks.set(key, chained);
  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (repoLocks.get(key) === chained) {
      repoLocks.delete(key);
    }
  }
}

/* ---------------- Validation & Sanitization Helpers ---------------- */

function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

function timingSafeHexEqual(left: string, right: string): boolean {
  if (left.length !== right.length) return false;
  const leftBuf = Buffer.from(left, "utf8");
  const rightBuf = Buffer.from(right, "utf8");
  if (leftBuf.length !== rightBuf.length) return false;
  return timingSafeEqual(leftBuf, rightBuf);
}

function clampLimit(requested: number | undefined, defaultMax: number, hardMax: number, name: string): number {
  const value = requested ?? defaultMax;
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new ThreadHandoffError("invalid_input", `${name} must be a positive integer.`);
  }
  return Math.min(value, hardMax);
}

function isGitMetadataSegment(segment: string): boolean {
  return segment.replace(/[. ]+$/, "").toLowerCase() === ".git";
}

export function handoffSnapshotRef(handoffId: string): string {
  validateHandoffId(handoffId);
  return `${THREAD_HANDOFF_REF_PREFIX}/${handoffId}/snapshot`;
}

export function validateHandoffId(handoffId: string): string {
  if (typeof handoffId !== "string" || !SAFE_HANDOFF_ID_RE.test(handoffId)) {
    throw new ThreadHandoffError(
      "invalid_input",
      "Invalid handoffId: must be 8-64 ASCII alphanumeric, underscore, or hyphen characters starting with alphanumeric.",
    );
  }
  return handoffId;
}

export function validateGitCommitOid(oid: string, label: string): string {
  if (typeof oid !== "string" || !SAFE_OID_RE.test(oid)) {
    throw new ThreadHandoffError("invalid_ref", `Invalid ${label} commit hash.`);
  }
  return oid;
}

export function validateGitBranchName(branch: string): string {
  if (typeof branch !== "string" || branch.length === 0 || branch.length > 255) {
    throw new ThreadHandoffError("invalid_ref", "Branch name must be 1-255 characters.");
  }
  if (branch.startsWith("-")) {
    throw new ThreadHandoffError("invalid_ref", "Branch name must not start with '-'.");
  }
  if (
    CONTROL_CHARS.test(branch) ||
    branch.includes(" ") ||
    branch.includes("\t") ||
    branch.includes("..") ||
    branch.includes("@{") ||
    branch.includes("\\") ||
    branch.includes("~") ||
    branch.includes("^") ||
    branch.includes(":") ||
    branch.includes("?") ||
    branch.includes("*") ||
    branch.includes("[") ||
    branch.startsWith("/") ||
    branch.endsWith("/") ||
    branch.endsWith(".") ||
    branch.endsWith(".lock") ||
    branch.includes("//") ||
    branch.includes("/.") ||
    branch === "@"
  ) {
    throw new ThreadHandoffError("invalid_ref", `Unsafe or invalid git branch name: ${branch}`);
  }
  const segments = branch.split("/");
  for (const segment of segments) {
    if (segment === "" || segment === "." || segment === ".." || segment.endsWith(".lock") || isGitMetadataSegment(segment)) {
      throw new ThreadHandoffError("invalid_ref", `Unsafe git branch segment in: ${branch}`);
    }
  }
  return branch;
}

export function validateRepoRelativePath(rawPath: string): string {
  if (typeof rawPath !== "string" || rawPath.length === 0) {
    throw new ThreadHandoffError("unsafe_path", "Repository path must be non-empty.");
  }
  if (CONTROL_CHARS.test(rawPath)) {
    throw new ThreadHandoffError("unsafe_path", "Repository path contains control characters.");
  }
  if (rawPath.startsWith("/") || rawPath.includes("\\") || WINDOWS_DRIVE_PREFIX_RE.test(rawPath)) {
    throw new ThreadHandoffError("unsafe_path", `Unsafe absolute or backslash path: ${rawPath}`);
  }
  const segments = rawPath.split("/");
  for (const segment of segments) {
    if (segment === "" || segment === "." || segment === "..") {
      throw new ThreadHandoffError("unsafe_path", `Path traversal segment rejected: ${rawPath}`);
    }
    if (isGitMetadataSegment(segment)) {
      throw new ThreadHandoffError("unsafe_path", `Git metadata path overwrite rejected: ${rawPath}`);
    }
  }
  return rawPath;
}

export function validateSymlinkTarget(entryPath: string, linkTarget: string): void {
  const safeEntry = validateRepoRelativePath(entryPath);
  if (typeof linkTarget !== "string" || linkTarget.length === 0) {
    throw new ThreadHandoffError("symlink_escape", `Empty symlink target at ${safeEntry}.`);
  }
  if (CONTROL_CHARS.test(linkTarget)) {
    throw new ThreadHandoffError("symlink_escape", `Symlink target at ${safeEntry} contains control characters.`);
  }
  if (
    linkTarget.startsWith("/") ||
    linkTarget.startsWith("\\") ||
    linkTarget.includes("\\") ||
    WINDOWS_DRIVE_PREFIX_RE.test(linkTarget)
  ) {
    throw new ThreadHandoffError("symlink_escape", `Absolute symlink target rejected at ${safeEntry}.`);
  }
  const parentDir = posix.dirname(safeEntry);
  const resolved = posix.normalize(parentDir === "." ? linkTarget : posix.join(parentDir, linkTarget));
  if (resolved === ".." || resolved.startsWith("../") || resolved.startsWith("/")) {
    throw new ThreadHandoffError("symlink_escape", `Symlink at ${safeEntry} escapes the worktree root.`);
  }
  for (const segment of resolved.split("/")) {
    if (segment === ".." || isGitMetadataSegment(segment)) {
      throw new ThreadHandoffError("symlink_escape", `Symlink at ${safeEntry} targets unsafe git metadata.`);
    }
  }
}

/**
 * Unquote a git C-quoted path header if present, then validate every path referenced by
 * a unified/binary git diff before applying it to the target index.
 */
function parseDiffHeaderPath(rawToken: string): string | null {
  const trimmed = rawToken.trim();
  if (trimmed === "/dev/null") return null;
  let value = trimmed;
  if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
    value = value.slice(1, -1).replace(/\\(["\\tnr])/g, (_m, ch: string) => {
      if (ch === "t") return "\t";
      if (ch === "n") return "\n";
      if (ch === "r") return "\r";
      return ch;
    });
  }
  if (value.startsWith("a/") || value.startsWith("b/")) {
    value = value.slice(2);
  }
  return value;
}

function extractDiffGitHeaderPaths(rest: string): readonly string[] {
  const paths: string[] = [];
  let cursor = 0;
  while (cursor < rest.length) {
    while (cursor < rest.length && rest[cursor] === " ") cursor += 1;
    if (cursor >= rest.length) break;
    if (rest[cursor] === '"') {
      let end = cursor + 1;
      while (end < rest.length) {
        if (rest[end] === "\\" && end + 1 < rest.length) {
          end += 2;
          continue;
        }
        if (rest[end] === '"') break;
        end += 1;
      }
      if (end >= rest.length || rest[end] !== '"') {
        throw new ThreadHandoffError("unsafe_path", "Malformed quoted path in patch header.");
      }
      const parsed = parseDiffHeaderPath(rest.slice(cursor, end + 1));
      if (parsed !== null) paths.push(parsed);
      cursor = end + 1;
    } else {
      let end = cursor;
      while (end < rest.length && rest[end] !== " ") end += 1;
      const parsed = parseDiffHeaderPath(rest.slice(cursor, end));
      if (parsed !== null) paths.push(parsed);
      cursor = end;
    }
  }
  return paths;
}

export function validateUnifiedPatchPaths(patchText: string, maxPatchBytes = DEFAULT_MAX_HANDOFF_STAGED_PATCH_BYTES): void {
  const byteLen = Buffer.byteLength(patchText, "utf8");
  if (byteLen > maxPatchBytes) {
    throw new ThreadHandoffError(
      "too_large",
      `Staged patch size (${byteLen} bytes) exceeds limit (${maxPatchBytes} bytes).`,
    );
  }
  const lines = patchText.split(/\r?\n/);
  for (const line of lines) {
    if (line.startsWith("--- ") || line.startsWith("+++ ")) {
      const candidate = parseDiffHeaderPath(line.slice(4));
      if (candidate !== null) {
        validateRepoRelativePath(candidate);
      }
      continue;
    }
    if (line.startsWith("rename from ") || line.startsWith("rename to ") || line.startsWith("copy from ") || line.startsWith("copy to ")) {
      const idx = line.indexOf(" ", line.indexOf(" ") + 1);
      const candidate = parseDiffHeaderPath(line.slice(idx + 1));
      if (candidate !== null) {
        validateRepoRelativePath(candidate);
      }
      continue;
    }
    if (line.startsWith("diff --git ")) {
      const rest = line.slice("diff --git ".length).trim();
      if (CONTROL_CHARS.test(rest)) {
        throw new ThreadHandoffError("unsafe_path", "Patch diff header contains control characters.");
      }
      const headerPaths = extractDiffGitHeaderPaths(rest);
      if (headerPaths.length === 0) {
        throw new ThreadHandoffError("unsafe_path", "Empty diff --git header rejected.");
      }
      for (const candidate of headerPaths) {
        validateRepoRelativePath(candidate);
      }
    }
  }
}

export async function validateWorktreeTargetPath(worktreesRoot: string, worktreePath: string): Promise<string> {
  if (!worktreesRoot || !worktreePath || CONTROL_CHARS.test(worktreesRoot) || CONTROL_CHARS.test(worktreePath)) {
    throw new ThreadHandoffError("unsafe_path", "Worktree paths must be non-empty and contain no control characters.");
  }
  if (worktreesRoot.startsWith("-") || worktreePath.startsWith("-")) {
    throw new ThreadHandoffError("unsafe_path", "Worktree paths must not start with '-'.");
  }
  const realRoot = await realpath(worktreesRoot).catch((cause) => {
    throw new ThreadHandoffError("unsafe_path", "Target worktrees root does not exist.", { cause });
  });
  const resolvedRoot = resolve(worktreesRoot);
  const resolvedTarget = resolve(worktreePath);
  const relFromInputRoot = relative(resolvedRoot, resolvedTarget);
  const isUnderInputRoot =
    relFromInputRoot !== "" &&
    relFromInputRoot !== "." &&
    relFromInputRoot !== ".." &&
    !relFromInputRoot.startsWith(`..${sep}`) &&
    !isAbsolute(relFromInputRoot);
  const canonicalTarget = isUnderInputRoot ? join(realRoot, relFromInputRoot) : resolvedTarget;
  const relFromRoot = relative(realRoot, canonicalTarget);
  if (
    relFromRoot === "" ||
    relFromRoot === "." ||
    relFromRoot === ".." ||
    relFromRoot.startsWith(`..${sep}`) ||
    isAbsolute(relFromRoot)
  ) {
    throw new ThreadHandoffError("unsafe_path", "Target worktree path escapes the allowed worktrees directory.");
  }
  // Walk existing path prefix segments to reject symlink traversal out of realRoot.
  let cursor = realRoot;
  const segments = relFromRoot.split(sep).filter((segment) => segment.length > 0);
  for (let i = 0; i < segments.length; i += 1) {
    const segment = segments[i]!;
    if (segment === "." || segment === ".." || isGitMetadataSegment(segment) || segment.startsWith("-")) {
      throw new ThreadHandoffError("unsafe_path", `Unsafe worktree path segment: ${segment}`);
    }
    cursor = join(cursor, segment);
    const info = await lstat(cursor).catch((err: NodeJS.ErrnoException) => (err.code === "ENOENT" ? null : Promise.reject(err)));
    if (info === null) {
      break;
    }
    if (info.isSymbolicLink()) {
      throw new ThreadHandoffError("symlink_escape", "Target worktree path traverses a symbolic link.");
    }
    if (i === segments.length - 1) {
      throw new ThreadHandoffError("worktree_exists", "A checkout already exists at the target worktree path.");
    }
    if (!info.isDirectory()) {
      throw new ThreadHandoffError("unsafe_path", "Target worktree parent path is not a directory.");
    }
  }
  // Final direct existence check on the exact canonical target.
  const targetExists = await lstat(canonicalTarget)
    .then(() => true)
    .catch((err: NodeJS.ErrnoException) => (err.code === "ENOENT" ? false : true));
  if (targetExists) {
    throw new ThreadHandoffError("worktree_exists", "A checkout already exists at the target worktree path.");
  }
  return canonicalTarget;
}

export function sanitizeHandoffConversation(
  messages: readonly HandoffConversationMessage[],
  limits?: Pick<HandoffSizeLimits, "maxConversationBytes" | "maxConversationMessages">,
): readonly HandoffConversationMessage[] {
  const maxBytes = clampLimit(
    limits?.maxConversationBytes,
    DEFAULT_MAX_HANDOFF_CONVERSATION_BYTES,
    HARD_MAX_HANDOFF_CONVERSATION_BYTES,
    "maxConversationBytes",
  );
  const maxMessages = clampLimit(
    limits?.maxConversationMessages,
    DEFAULT_MAX_HANDOFF_CONVERSATION_MESSAGES,
    DEFAULT_MAX_HANDOFF_CONVERSATION_MESSAGES,
    "maxConversationMessages",
  );
  if (!Array.isArray(messages)) {
    throw new ThreadHandoffError("invalid_input", "Conversation messages must be an array.");
  }
  if (messages.length > maxMessages) {
    throw new ThreadHandoffError(
      "too_large",
      `Conversation has ${messages.length} messages, over the ${maxMessages} message handoff limit.`,
    );
  }
  const normalized: HandoffConversationMessage[] = [];
  let bytes = 2; // JSON array brackets
  for (const message of messages) {
    if (!message || (message.role !== "user" && message.role !== "assistant")) {
      throw new ThreadHandoffError("invalid_input", "Each conversation message must have role 'user' or 'assistant'.");
    }
    if (typeof message.text !== "string" || typeof message.createdAt !== "string") {
      throw new ThreadHandoffError("invalid_input", "Each conversation message must have string text and createdAt.");
    }
    const trimmed = message.text.trim();
    if (trimmed.length === 0) continue;
    const entry: HandoffConversationMessage = {
      role: message.role,
      text: message.text.slice(0, MAX_HANDOFF_MESSAGE_TEXT_CHARS),
      createdAt: message.createdAt.slice(0, 64),
    };
    bytes += Buffer.byteLength(JSON.stringify(entry), "utf8") + 1;
    if (bytes > maxBytes) {
      throw new ThreadHandoffError(
        "too_large",
        `Conversation payload exceeds the ${maxBytes} byte handoff limit.`,
      );
    }
    normalized.push(entry);
  }
  return normalized;
}

/* ---------------- Device Attestation & E2EE Sealed Envelope ---------------- */

function decodeRawEd25519PublicKey(base64UrlPub: string) {
  const bytes = Buffer.from(base64UrlPub, "base64url");
  if (bytes.length !== 32 || bytes.toString("base64url") !== base64UrlPub) {
    throw new ThreadHandoffError("invalid_attestation", "Ed25519 public key must be 32 raw bytes (base64url).");
  }
  return createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: base64UrlPub },
    format: "jwk",
  });
}

function decodeRawX25519PublicKey(base64UrlPub: string) {
  const bytes = Buffer.from(base64UrlPub, "base64url");
  if (bytes.length !== 32 || bytes.toString("base64url") !== base64UrlPub) {
    throw new ThreadHandoffError("invalid_attestation", "X25519 public key must be 32 raw bytes (base64url).");
  }
  return createPublicKey({
    key: { kty: "OKP", crv: "X25519", x: base64UrlPub },
    format: "jwk",
  });
}

export function verifyHandoffDeviceX25519Attestation(device: Pick<
  HandoffDevicePublicIdentity,
  "deviceId" | "deviceGeneration" | "identityPubEd25519" | "secretBoxPubX25519" | "secretBoxPubSig"
>): boolean {
  try {
    if (!device.deviceId || !Number.isSafeInteger(device.deviceGeneration) || device.deviceGeneration < 1) {
      return false;
    }
    const edPub = decodeRawEd25519PublicKey(device.identityPubEd25519);
    decodeRawX25519PublicKey(device.secretBoxPubX25519);
    const sigBytes = Buffer.from(device.secretBoxPubSig, "base64url");
    if (sigBytes.length !== 64 || sigBytes.toString("base64url") !== device.secretBoxPubSig) {
      return false;
    }
    const message = `${THREAD_HANDOFF_DEVICE_X25519_ATTESTATION_DOMAIN}\n${device.deviceId}\n${device.deviceGeneration}\n${device.secretBoxPubX25519}`;
    return verify(null, Buffer.from(message, "utf8"), edPub, sigBytes);
  } catch {
    return false;
  }
}

function buildHandoffEnvelopeAad(fields: {
  readonly version: typeof THREAD_HANDOFF_ENVELOPE_VERSION;
  readonly handoffId: string;
  readonly workspaceId: string;
  readonly ownerUserId: string;
  readonly sourceDeviceId: string;
  readonly sourceDeviceGeneration: number;
  readonly sourceThreadId: string;
  readonly targetDeviceId: string;
  readonly targetDeviceGeneration: number;
  readonly bundleSha256: string;
  readonly conversationSha256: string;
  readonly stagedPatchSha256: string;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
}): Buffer {
  return Buffer.from(
    [
      THREAD_HANDOFF_DOMAIN,
      String(fields.version),
      fields.handoffId,
      fields.workspaceId.toLowerCase(),
      fields.ownerUserId.toLowerCase(),
      fields.sourceDeviceId.toLowerCase(),
      String(fields.sourceDeviceGeneration),
      fields.sourceThreadId,
      fields.targetDeviceId.toLowerCase(),
      String(fields.targetDeviceGeneration),
      fields.bundleSha256,
      fields.conversationSha256,
      fields.stagedPatchSha256,
      String(fields.issuedAtMs),
      String(fields.expiresAtMs),
    ].join("\n"),
    "utf8",
  );
}

function buildHandoffSignaturePreimage(
  envelope: Omit<SealedThreadHandoffEnvelope, "sourceSignatureEd25519">,
): Buffer {
  return Buffer.from(
    [
      THREAD_HANDOFF_SIGNATURE_DOMAIN,
      String(envelope.version),
      envelope.domain,
      envelope.handoffId,
      envelope.workspaceId.toLowerCase(),
      envelope.ownerUserId.toLowerCase(),
      envelope.sourceDeviceId.toLowerCase(),
      String(envelope.sourceDeviceGeneration),
      envelope.sourceThreadId,
      envelope.targetDeviceId.toLowerCase(),
      String(envelope.targetDeviceGeneration),
      envelope.bundleSha256,
      envelope.conversationSha256,
      envelope.stagedPatchSha256,
      String(envelope.issuedAtMs),
      String(envelope.expiresAtMs),
      envelope.ephemeralPubX25519,
      envelope.ivB64,
      envelope.tagB64,
      sha256Hex(envelope.ciphertextB64),
    ].join("\n"),
    "utf8",
  );
}

export function verifyThreadHandoffSourceSignature(input: {
  readonly envelope: SealedThreadHandoffEnvelope;
  readonly authorizedSourceDevices: readonly HandoffAuthorizedSourcePin[];
  readonly expectedWorkspaceId: string;
  readonly expectedOwnerUserId: string;
}): HandoffAuthorizedSourcePin {
  const { envelope, authorizedSourceDevices } = input;
  const expectedWorkspace = input.expectedWorkspaceId.trim().toLowerCase();
  const expectedOwner = input.expectedOwnerUserId.trim().toLowerCase();
  const claimedSourceId = envelope.sourceDeviceId.trim().toLowerCase();

  if (!Array.isArray(authorizedSourceDevices) || authorizedSourceDevices.length === 0) {
    throw new ThreadHandoffError(
      "unauthorized_host",
      "No authorized source host pins are available to authenticate this handoff.",
    );
  }
  const sourcePin = authorizedSourceDevices.find(
    (candidate) => candidate.deviceId.trim().toLowerCase() === claimedSourceId,
  );
  if (!sourcePin) {
    throw new ThreadHandoffError(
      "unauthorized_host",
      "Claimed source host is not in the authorized host directory.",
    );
  }
  if (sourcePin.revokedAt) {
    throw new ThreadHandoffError("unauthorized_host", "Source host is revoked.");
  }
  if (sourcePin.deviceGeneration !== envelope.sourceDeviceGeneration) {
    throw new ThreadHandoffError(
      "unauthorized_host",
      "Source host generation does not match live authorized pin.",
    );
  }
  if (sourcePin.ownerUserId.trim().toLowerCase() !== expectedOwner) {
    throw new ThreadHandoffError("unauthorized_host", "Source host pin owner does not match authorized owner.");
  }
  if (
    !Array.isArray(sourcePin.workspaceIds) ||
    !sourcePin.workspaceIds.some((id: string) => id.trim().toLowerCase() === expectedWorkspace)
  ) {
    throw new ThreadHandoffError("unauthorized_host", "Source host pin is not authorized for this workspace.");
  }
  if (typeof envelope.sourceSignatureEd25519 !== "string" || envelope.sourceSignatureEd25519.length === 0) {
    throw new ThreadHandoffError(
      "invalid_source_signature",
      "Missing required source host Ed25519 signature on handoff envelope.",
    );
  }
  const sigBytes = Buffer.from(envelope.sourceSignatureEd25519, "base64url");
  if (sigBytes.length !== 64 || sigBytes.toString("base64url") !== envelope.sourceSignatureEd25519) {
    throw new ThreadHandoffError("invalid_source_signature", "Malformed source host Ed25519 signature.");
  }
  let sourcePub;
  try {
    sourcePub = decodeRawEd25519PublicKey(sourcePin.identityPubEd25519);
  } catch (cause) {
    throw new ThreadHandoffError("invalid_source_signature", "Invalid pinned source host Ed25519 public key.", { cause });
  }
  const preimage = buildHandoffSignaturePreimage(envelope);
  const ok = verify(null, preimage, sourcePub, sigBytes);
  if (!ok) {
    throw new ThreadHandoffError(
      "invalid_source_signature",
      "Source host Ed25519 signature verification failed against live authorized pin.",
    );
  }
  return sourcePin;
}

export function sealThreadHandoffEnvelope(input: {
  readonly handoffId: string;
  readonly workspaceId: string;
  readonly ownerUserId: string;
  readonly sourceDevice: HandoffSourceSigningIdentity;
  readonly targetDevice: HandoffDevicePublicIdentity;
  readonly sourceThreadId: string;
  readonly title: string;
  readonly continuationPrompt?: string;
  readonly conversation: readonly HandoffConversationMessage[];
  readonly packedGit: PackedThreadHandoffGit;
  readonly limits?: HandoffSizeLimits;
  readonly nowMs?: number;
  readonly ttlMs?: number;
}): SealedThreadHandoffEnvelope {
  const handoffId = validateHandoffId(input.handoffId);
  const workspaceId = input.workspaceId.trim().toLowerCase();
  const ownerUserId = input.ownerUserId.trim().toLowerCase();
  if (!workspaceId || !ownerUserId || !input.sourceThreadId.trim()) {
    throw new ThreadHandoffError("invalid_input", "workspaceId, ownerUserId, and sourceThreadId are required.");
  }
  if (input.sourceDevice.revokedAt) {
    throw new ThreadHandoffError("unauthorized_host", "Source host device is revoked.");
  }
  if (input.targetDevice.revokedAt) {
    throw new ThreadHandoffError("unauthorized_host", "Target host device is revoked.");
  }
  if (input.sourceDevice.ownerUserId.trim().toLowerCase() !== ownerUserId) {
    throw new ThreadHandoffError("unauthorized_host", "Source host is not owned by this user.");
  }
  if (input.targetDevice.ownerUserId.trim().toLowerCase() !== ownerUserId) {
    throw new ThreadHandoffError("unauthorized_host", "Target host is not owned by this user.");
  }
  if (input.sourceDevice.deviceId.trim().toLowerCase() === input.targetDevice.deviceId.trim().toLowerCase()) {
    throw new ThreadHandoffError("unauthorized_host", "Target host must be a different machine from the source host.");
  }
  if (
    input.sourceDevice.workspaceIds &&
    !input.sourceDevice.workspaceIds.some((id) => id.trim().toLowerCase() === workspaceId)
  ) {
    throw new ThreadHandoffError("unauthorized_host", "Source host is not authorized for this workspace.");
  }
  if (
    input.targetDevice.workspaceIds &&
    !input.targetDevice.workspaceIds.some((id) => id.trim().toLowerCase() === workspaceId)
  ) {
    throw new ThreadHandoffError("unauthorized_host", "Target host is not authorized for this workspace.");
  }
  if (!verifyHandoffDeviceX25519Attestation(input.targetDevice)) {
    throw new ThreadHandoffError(
      "invalid_attestation",
      "Target host X25519 encryption key failed Ed25519 identity attestation.",
    );
  }

  const maxBundleBytes = clampLimit(
    input.limits?.maxBundleBytes,
    DEFAULT_MAX_HANDOFF_BUNDLE_BYTES,
    HARD_MAX_HANDOFF_BUNDLE_BYTES,
    "maxBundleBytes",
  );
  const maxStagedPatchBytes = clampLimit(
    input.limits?.maxStagedPatchBytes,
    DEFAULT_MAX_HANDOFF_STAGED_PATCH_BYTES,
    HARD_MAX_HANDOFF_STAGED_PATCH_BYTES,
    "maxStagedPatchBytes",
  );

  if (input.packedGit.bundleBytes.byteLength > maxBundleBytes) {
    throw new ThreadHandoffError(
      "too_large",
      `Git bundle (${input.packedGit.bundleBytes.byteLength} bytes) exceeds handoff limit (${maxBundleBytes} bytes).`,
    );
  }
  if (input.packedGit.branch !== null) {
    validateGitBranchName(input.packedGit.branch);
  }
  validateGitCommitOid(input.packedGit.tip, "tip");
  validateGitCommitOid(input.packedGit.snapshot, "snapshot");
  if (input.packedGit.stagedPatch !== null) {
    validateUnifiedPatchPaths(input.packedGit.stagedPatch, maxStagedPatchBytes);
  }

  const sanitizedConversation = sanitizeHandoffConversation(input.conversation, input.limits);
  const conversationJson = JSON.stringify(sanitizedConversation);
  const conversationSha256 = sha256Hex(conversationJson);
  const bundleSha256 = sha256Hex(input.packedGit.bundleBytes);
  const stagedPatchSha256 = sha256Hex(input.packedGit.stagedPatch ?? "");

  const nowMs = input.nowMs ?? Date.now();
  const ttlMs = Math.min(Math.max(10_000, input.ttlMs ?? DEFAULT_HANDOFF_TTL_MS), MAX_HANDOFF_TTL_MS);
  const issuedAtMs = nowMs;
  const expiresAtMs = nowMs + ttlMs;

  const payload: ThreadHandoffPayload = {
    version: THREAD_HANDOFF_ENVELOPE_VERSION,
    handoffId,
    workspaceId,
    ownerUserId,
    sourceDeviceId: input.sourceDevice.deviceId,
    sourceThreadId: input.sourceThreadId.trim(),
    title: input.title.trim().slice(0, 200) || "Continued thread",
    continuationPrompt: (input.continuationPrompt ?? DEFAULT_HANDOFF_CONTINUATION_PROMPT).slice(0, 4_000),
    conversation: sanitizedConversation,
    git: {
      branch: input.packedGit.branch,
      tip: input.packedGit.tip,
      snapshot: input.packedGit.snapshot,
      baseRemoteName: input.packedGit.baseRemoteName,
      baseRemoteUrl: input.packedGit.baseRemoteUrl,
      bundleBase64: Buffer.from(input.packedGit.bundleBytes).toString("base64"),
      bundleByteLength: input.packedGit.bundleBytes.byteLength,
      stagedPatch: input.packedGit.stagedPatch,
    },
  };

  const targetPub = decodeRawX25519PublicKey(input.targetDevice.secretBoxPubX25519);
  const ephemeral = generateKeyPairSync("x25519");
  const ephemeralPubJwk = ephemeral.publicKey.export({ format: "jwk" }) as { x: string };
  const sharedSecret = diffieHellman({ privateKey: ephemeral.privateKey, publicKey: targetPub });

  const aad = buildHandoffEnvelopeAad({
    version: THREAD_HANDOFF_ENVELOPE_VERSION,
    handoffId,
    workspaceId,
    ownerUserId,
    sourceDeviceId: input.sourceDevice.deviceId,
    sourceDeviceGeneration: input.sourceDevice.deviceGeneration,
    sourceThreadId: input.sourceThreadId.trim(),
    targetDeviceId: input.targetDevice.deviceId,
    targetDeviceGeneration: input.targetDevice.deviceGeneration,
    bundleSha256,
    conversationSha256,
    stagedPatchSha256,
    issuedAtMs,
    expiresAtMs,
  });

  const aesKey = Buffer.from(
    hkdfSync("sha256", sharedSecret, Buffer.from(THREAD_HANDOFF_DOMAIN, "utf8"), aad, 32),
  );
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", aesKey, iv);
  cipher.setAAD(aad);
  const plaintext = Buffer.from(JSON.stringify(payload), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  const unsignedEnvelope: Omit<SealedThreadHandoffEnvelope, "sourceSignatureEd25519"> = {
    version: THREAD_HANDOFF_ENVELOPE_VERSION,
    domain: THREAD_HANDOFF_DOMAIN,
    handoffId,
    workspaceId,
    ownerUserId,
    sourceDeviceId: input.sourceDevice.deviceId,
    sourceDeviceGeneration: input.sourceDevice.deviceGeneration,
    sourceThreadId: input.sourceThreadId.trim(),
    targetDeviceId: input.targetDevice.deviceId,
    targetDeviceGeneration: input.targetDevice.deviceGeneration,
    bundleSha256,
    conversationSha256,
    stagedPatchSha256,
    issuedAtMs,
    expiresAtMs,
    ephemeralPubX25519: ephemeralPubJwk.x,
    ivB64: iv.toString("base64"),
    tagB64: tag.toString("base64"),
    ciphertextB64: ciphertext.toString("base64"),
  };

  let sourcePrivKey;
  try {
    sourcePrivKey = createPrivateKey({ key: input.sourceDevice.identityPrivEd25519Jwk, format: "jwk" });
  } catch (cause) {
    throw new ThreadHandoffError(
      "invalid_source_signature",
      "Source host Ed25519 signing key is invalid.",
      { cause },
    );
  }
  const sourceSignatureEd25519 = sign(
    null,
    buildHandoffSignaturePreimage(unsignedEnvelope),
    sourcePrivKey,
  ).toString("base64url");

  return {
    ...unsignedEnvelope,
    sourceSignatureEd25519,
  };
}

export function openThreadHandoffEnvelope(input: {
  readonly envelope: SealedThreadHandoffEnvelope;
  readonly localDevice: HandoffDevicePrivateIdentity;
  readonly expectedWorkspaceId: string;
  readonly expectedOwnerUserId: string;
  readonly authorizedSourceDevices: readonly HandoffAuthorizedSourcePin[];
  readonly limits?: HandoffSizeLimits;
  readonly nowMs?: number;
}): {
  readonly payload: ThreadHandoffPayload;
  readonly bundleBytes: Uint8Array;
  readonly verifiedSourcePin: HandoffAuthorizedSourcePin;
} {
  const { envelope, localDevice } = input;
  if (!envelope || typeof envelope !== "object") {
    throw new ThreadHandoffError("invalid_input", "Handoff envelope is required.");
  }
  if (envelope.version !== THREAD_HANDOFF_ENVELOPE_VERSION || envelope.domain !== THREAD_HANDOFF_DOMAIN) {
    throw new ThreadHandoffError("invalid_input", "Unsupported handoff envelope version or domain.");
  }
  validateHandoffId(envelope.handoffId);

  const expectedWorkspace = input.expectedWorkspaceId.trim().toLowerCase();
  const expectedOwner = input.expectedOwnerUserId.trim().toLowerCase();
  if (envelope.workspaceId.trim().toLowerCase() !== expectedWorkspace) {
    throw new ThreadHandoffError("unauthorized_host", "Handoff envelope workspace does not match authorized workspace.");
  }
  if (
    envelope.ownerUserId.trim().toLowerCase() !== expectedOwner ||
    localDevice.ownerUserId.trim().toLowerCase() !== expectedOwner
  ) {
    throw new ThreadHandoffError("unauthorized_host", "Handoff envelope owner does not match local host owner.");
  }
  if (
    envelope.targetDeviceId.trim().toLowerCase() !== localDevice.deviceId.trim().toLowerCase() ||
    envelope.targetDeviceGeneration !== localDevice.deviceGeneration
  ) {
    throw new ThreadHandoffError("unauthorized_host", "Handoff envelope target device identity/generation mismatch.");
  }
  if (envelope.sourceDeviceId.trim().toLowerCase() === localDevice.deviceId.trim().toLowerCase()) {
    throw new ThreadHandoffError("unauthorized_host", "Source and target devices must be distinct.");
  }

  const nowMs = input.nowMs ?? Date.now();
  if (
    !Number.isSafeInteger(envelope.issuedAtMs) ||
    !Number.isSafeInteger(envelope.expiresAtMs) ||
    envelope.expiresAtMs <= envelope.issuedAtMs ||
    envelope.expiresAtMs - envelope.issuedAtMs > MAX_HANDOFF_TTL_MS
  ) {
    throw new ThreadHandoffError("envelope_expired", "Handoff envelope timestamp window is invalid.");
  }
  if (nowMs > envelope.expiresAtMs || envelope.issuedAtMs > nowMs + MAX_HANDOFF_CLOCK_SKEW_MS) {
    throw new ThreadHandoffError("envelope_expired", "Handoff envelope has expired or is not yet valid.");
  }
  if (
    typeof envelope.ciphertextB64 !== "string" ||
    envelope.ciphertextB64.length === 0 ||
    envelope.ciphertextB64.length > HARD_MAX_HANDOFF_ENVELOPE_CIPHERTEXT_CHARS
  ) {
    throw new ThreadHandoffError("too_large", "Handoff ciphertext exceeds maximum allowed envelope size.");
  }

  // Cryptographically authenticate the source host pin, generation, owner/workspace, and revocation
  // state over the complete canonical envelope BEFORE decrypting or touching git.
  const verifiedSourcePin = verifyThreadHandoffSourceSignature({
    envelope,
    authorizedSourceDevices: input.authorizedSourceDevices,
    expectedWorkspaceId: input.expectedWorkspaceId,
    expectedOwnerUserId: input.expectedOwnerUserId,
  });

  const iv = Buffer.from(envelope.ivB64, "base64");
  const tag = Buffer.from(envelope.tagB64, "base64");
  if (iv.length !== 12 || tag.length !== 16) {
    throw new ThreadHandoffError("integrity_mismatch", "Invalid AES-GCM IV or authentication tag length.");
  }

  const aad = buildHandoffEnvelopeAad({
    version: envelope.version,
    handoffId: envelope.handoffId,
    workspaceId: envelope.workspaceId,
    ownerUserId: envelope.ownerUserId,
    sourceDeviceId: envelope.sourceDeviceId,
    sourceDeviceGeneration: envelope.sourceDeviceGeneration,
    sourceThreadId: envelope.sourceThreadId,
    targetDeviceId: envelope.targetDeviceId,
    targetDeviceGeneration: envelope.targetDeviceGeneration,
    bundleSha256: envelope.bundleSha256,
    conversationSha256: envelope.conversationSha256,
    stagedPatchSha256: envelope.stagedPatchSha256,
    issuedAtMs: envelope.issuedAtMs,
    expiresAtMs: envelope.expiresAtMs,
  });

  let plaintext: Buffer;
  try {
    const ephPub = decodeRawX25519PublicKey(envelope.ephemeralPubX25519);
    const localPriv = createPrivateKey({ key: localDevice.secretBoxPrivX25519Jwk, format: "jwk" });
    const sharedSecret = diffieHellman({ privateKey: localPriv, publicKey: ephPub });
    const aesKey = Buffer.from(
      hkdfSync("sha256", sharedSecret, Buffer.from(THREAD_HANDOFF_DOMAIN, "utf8"), aad, 32),
    );
    const decipher = createDecipheriv("aes-256-gcm", aesKey, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([decipher.update(Buffer.from(envelope.ciphertextB64, "base64")), decipher.final()]);
  } catch (cause) {
    throw new ThreadHandoffError(
      "integrity_mismatch",
      "Failed to authenticate and decrypt handoff envelope.",
      { cause },
    );
  }

  let parsed: ThreadHandoffPayload;
  try {
    parsed = JSON.parse(plaintext.toString("utf8")) as ThreadHandoffPayload;
  } catch (cause) {
    throw new ThreadHandoffError("integrity_mismatch", "Decrypted handoff payload is not valid JSON.", { cause });
  }

  if (
    parsed.version !== THREAD_HANDOFF_ENVELOPE_VERSION ||
    parsed.handoffId !== envelope.handoffId ||
    parsed.workspaceId.toLowerCase() !== expectedWorkspace ||
    parsed.ownerUserId.toLowerCase() !== expectedOwner ||
    parsed.sourceDeviceId.toLowerCase() !== envelope.sourceDeviceId.toLowerCase() ||
    parsed.sourceThreadId !== envelope.sourceThreadId ||
    !parsed.git
  ) {
    throw new ThreadHandoffError("integrity_mismatch", "Decrypted handoff metadata does not match authenticated envelope header.");
  }

  const maxBundleBytes = clampLimit(
    input.limits?.maxBundleBytes,
    DEFAULT_MAX_HANDOFF_BUNDLE_BYTES,
    HARD_MAX_HANDOFF_BUNDLE_BYTES,
    "maxBundleBytes",
  );
  const maxStagedPatchBytes = clampLimit(
    input.limits?.maxStagedPatchBytes,
    DEFAULT_MAX_HANDOFF_STAGED_PATCH_BYTES,
    HARD_MAX_HANDOFF_STAGED_PATCH_BYTES,
    "maxStagedPatchBytes",
  );

  const sanitizedConversation = sanitizeHandoffConversation(parsed.conversation, input.limits);
  const actualConversationSha = sha256Hex(JSON.stringify(sanitizedConversation));
  if (!timingSafeHexEqual(actualConversationSha, envelope.conversationSha256)) {
    throw new ThreadHandoffError("integrity_mismatch", "Conversation digest mismatch.");
  }

  if (typeof parsed.git.bundleBase64 !== "string" || parsed.git.bundleBase64.length === 0) {
    throw new ThreadHandoffError("integrity_mismatch", "Missing git bundle payload.");
  }
  const bundleBytes = Buffer.from(parsed.git.bundleBase64, "base64");
  if (bundleBytes.byteLength === 0 || bundleBytes.byteLength !== parsed.git.bundleByteLength) {
    throw new ThreadHandoffError("integrity_mismatch", "Git bundle length mismatch.");
  }
  if (bundleBytes.byteLength > maxBundleBytes) {
    throw new ThreadHandoffError(
      "too_large",
      `Git bundle (${bundleBytes.byteLength} bytes) exceeds handoff limit (${maxBundleBytes} bytes).`,
    );
  }
  const actualBundleSha = sha256Hex(bundleBytes);
  if (!timingSafeHexEqual(actualBundleSha, envelope.bundleSha256)) {
    throw new ThreadHandoffError("integrity_mismatch", "Git bundle SHA-256 digest mismatch.");
  }

  const stagedPatch = parsed.git.stagedPatch ?? null;
  if (stagedPatch !== null) {
    if (typeof stagedPatch !== "string") {
      throw new ThreadHandoffError("integrity_mismatch", "Invalid staged patch payload.");
    }
    validateUnifiedPatchPaths(stagedPatch, maxStagedPatchBytes);
  }
  const actualPatchSha = sha256Hex(stagedPatch ?? "");
  if (!timingSafeHexEqual(actualPatchSha, envelope.stagedPatchSha256)) {
    throw new ThreadHandoffError("integrity_mismatch", "Staged patch SHA-256 digest mismatch.");
  }

  if (parsed.git.branch !== null) {
    validateGitBranchName(parsed.git.branch);
  }
  validateGitCommitOid(parsed.git.tip, "tip");
  validateGitCommitOid(parsed.git.snapshot, "snapshot");

  return {
    payload: {
      ...parsed,
      conversation: sanitizedConversation,
    },
    bundleBytes,
    verifiedSourcePin,
  };
}

/* ---------------- Git Subprocess Execution (Hooks Disabled, No Shell) ---------------- */

interface GitRunResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

function withGitConfigEntries(
  baseEnv: NodeJS.ProcessEnv,
  entries: readonly (readonly [string, string])[],
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, ...NON_INTERACTIVE_GIT_ENV, ...baseEnv };
  const existingCountRaw = env["GIT_CONFIG_COUNT"];
  let count = 0;
  if (existingCountRaw !== undefined && /^[0-9]+$/.test(existingCountRaw)) {
    count = Number(existingCountRaw);
  } else {
    delete env["GIT_CONFIG_COUNT"];
  }
  for (const [key, value] of entries) {
    env[`GIT_CONFIG_KEY_${count}`] = key;
    env[`GIT_CONFIG_VALUE_${count}`] = value;
    count += 1;
  }
  env["GIT_CONFIG_COUNT"] = String(count);
  return env;
}

async function runGit(
  cwd: string,
  args: readonly string[],
  options?: {
    readonly env?: NodeJS.ProcessEnv;
    readonly allowNonZeroExit?: boolean;
    readonly step?: string;
    readonly input?: string;
  },
): Promise<GitRunResult> {
  const step = options?.step ?? args.find((a) => !a.startsWith("-")) ?? "git";
  const env = options?.env ?? { ...process.env, ...NON_INTERACTIVE_GIT_ENV };
  try {
    const child = execFileAsync("git", [...args], {
      cwd,
      env,
      encoding: "utf8",
      maxBuffer: GIT_EXEC_MAX_BUFFER,
      timeout: GIT_TIMEOUT_MS,
      windowsHide: true,
    });
    if (options?.input !== undefined && child.child.stdin) {
      child.child.stdin.end(options.input, "utf8");
    }
    const { stdout, stderr } = await child;
    return { exitCode: 0, stdout, stderr };
  } catch (err) {
    const error = err as NodeJS.ErrnoException & {
      code?: number | string;
      stdout?: string;
      stderr?: string;
    };
    const exitCode = typeof error.code === "number" ? error.code : 1;
    if (options?.allowNonZeroExit) {
      return {
        exitCode,
        stdout: typeof error.stdout === "string" ? error.stdout : "",
        stderr: typeof error.stderr === "string" ? error.stderr : "",
      };
    }
    throw new ThreadHandoffError(
      "git_step_failed",
      `git ${step} failed.`,
      { step, cause: err },
    );
  }
}

async function readConfiguredHookDisables(cwd: string): Promise<readonly (readonly [string, string])[]> {
  const listed = await runGit(
    cwd,
    ["config", "--null", "--get-regexp", "^hook\\..+\\.(command|event|enabled)$"],
    {
      allowNonZeroExit: true,
      step: "config",
      env: { ...process.env, ...NON_INTERACTIVE_GIT_ENV, GIT_CONFIG: undefined },
    },
  );
  if (listed.exitCode === 1 && listed.stdout === "") {
    return [];
  }
  if (listed.exitCode !== 0) {
    throw new ThreadHandoffError("git_step_failed", "Could not read Git hook configuration.", { step: "config" });
  }
  const names = new Set<string>();
  for (const record of listed.stdout.split("\0")) {
    if (!record) continue;
    const nl = record.indexOf("\n");
    const key = nl === -1 ? record : record.slice(0, nl);
    const match = /^hook\.(.+)\.(command|event|enabled)$/.exec(key);
    if (!match?.[1]) {
      throw new ThreadHandoffError("git_step_failed", "Unexpected Git hook configuration key.", { step: "config" });
    }
    names.add(match[1]);
  }
  return [...names].map((name) => [`hook.${name}.enabled`, "false"] as const);
}

async function buildNoHooksEnv(cwd: string, extraEnv?: NodeJS.ProcessEnv): Promise<NodeJS.ProcessEnv> {
  const configured = await readConfiguredHookDisables(cwd);
  return withGitConfigEntries(extraEnv ?? {}, [
    ["core.hooksPath", "/dev/null"],
    ["submodule.recurse", "false"],
    ["protocol.ext.allow", "never"],
    ["core.fsmonitor", "false"],
    ...HOOK_EVENT_DISABLES,
    ...configured,
  ]);
}

async function requireNoLfsPointers(repoRoot: string, treeRev: string): Promise<void> {
  const listed = await runGit(repoRoot, ["ls-tree", "-r", "-l", "-z", "--full-tree", treeRev], {
    step: "ls-tree",
  });
  const candidates = new Set<string>();
  for (const entry of listed.stdout.split("\0")) {
    if (!entry) continue;
    const tab = entry.indexOf("\t");
    if (tab === -1) continue;
    const parts = entry.slice(0, tab).split(/ +/);
    const type = parts[1];
    const oid = parts[2];
    const size = Number(parts[3]);
    if (type === "blob" && oid && Number.isFinite(size) && size < LFS_POINTER_MAX_BYTES) {
      candidates.add(oid);
    }
  }
  const blobs = [...candidates];
  for (let start = 0; start < blobs.length; start += LFS_GREP_BATCH) {
    const res = await runGit(
      repoRoot,
      [
        "grep",
        "--quiet",
        "--all-match",
        "--extended-regexp",
        "-e",
        "^version https://(git-lfs[.]github[.]com|hawser[.]github[.]com)/spec/v1\r?$",
        "-e",
        "^oid sha256:[0-9a-f]{64}\r?$",
        "-e",
        "^size [0-9]+\r?$",
        ...blobs.slice(start, start + LFS_GREP_BATCH),
        "--",
      ],
      { allowNonZeroExit: true, step: "grep" },
    );
    if (res.exitCode !== 1) {
      throw new ThreadHandoffError(
        "lfs_unsupported",
        res.exitCode === 0
          ? "Thread moves do not support repositories with Git LFS pointer files."
          : "Could not verify repository for Git LFS pointer files.",
      );
    }
  }
}

interface TreeEntryRecord {
  readonly mode: string;
  readonly type: string;
  readonly oid: string;
  readonly entryPath: string;
}

async function listTreeEntries(repoRoot: string, rev: string): Promise<readonly TreeEntryRecord[]> {
  const res = await runGit(repoRoot, ["ls-tree", "-r", "-z", "--full-tree", rev], { step: "ls-tree" });
  const entries: TreeEntryRecord[] = [];
  for (const raw of res.stdout.split("\0")) {
    if (!raw) continue;
    const tab = raw.indexOf("\t");
    if (tab === -1) continue;
    const [mode, type, oid] = raw.slice(0, tab).split(" ");
    const entryPath = raw.slice(tab + 1);
    if (!mode || !type || !oid || !entryPath) continue;
    entries.push({ mode, type, oid, entryPath });
  }
  return entries;
}

/**
 * Inspect every tree entry in `rev` BEFORE checking out or updating branches:
 * - Reject path traversal (`..`), absolute/backslash paths, control chars, or `.git` segments
 * - Reject any symlink (`120000`) whose target escapes the worktree root or points into `.git`
 * - Reject any path traversing through a symlink parent directory
 */
async function verifyTreeEntriesAndSymlinks(repoRoot: string, rev: string): Promise<readonly TreeEntryRecord[]> {
  const entries = await listTreeEntries(repoRoot, rev);
  const symlinkPaths = new Set<string>();
  for (const entry of entries) {
    validateRepoRelativePath(entry.entryPath);
    if (entry.mode === "120000") {
      symlinkPaths.add(entry.entryPath);
      const targetRes = await runGit(repoRoot, ["cat-file", "-p", entry.oid], { step: "cat-file" });
      validateSymlinkTarget(entry.entryPath, targetRes.stdout);
    }
  }
  if (symlinkPaths.size > 0) {
    for (const entry of entries) {
      const parts = entry.entryPath.split("/");
      let prefix = "";
      for (let i = 0; i < parts.length - 1; i += 1) {
        prefix = prefix === "" ? parts[i]! : `${prefix}/${parts[i]!}`;
        if (symlinkPaths.has(prefix)) {
          throw new ThreadHandoffError(
            "symlink_escape",
            `Tree entry ${entry.entryPath} traverses through symlink ${prefix}.`,
          );
        }
      }
    }
  }
  return entries;
}

async function listIndexGitlinks(repoRoot: string): Promise<{
  readonly staged: ReadonlyMap<string, string>;
  readonly unmerged: readonly string[];
}> {
  const res = await runGit(repoRoot, ["ls-files", "--stage", "-z", "--full-name"], { step: "ls-files" });
  const staged = new Map<string, string>();
  const unmerged = new Set<string>();
  for (const entry of res.stdout.split("\0")) {
    if (!entry.startsWith("160000 ")) continue;
    const tab = entry.indexOf("\t");
    if (tab === -1) continue;
    const header = entry.slice(0, tab).split(" ");
    const sha = header[1];
    const stage = header[2];
    const entryPath = entry.slice(tab + 1);
    if (!sha || !entryPath) continue;
    if (stage !== "0") unmerged.add(entryPath);
    else staged.set(entryPath, sha);
  }
  return { staged, unmerged: [...unmerged].sort() };
}

async function readConfiguredRemote(repoRoot: string, branch: string | null): Promise<string | null> {
  if (branch === null) return null;
  const res = await runGit(repoRoot, ["config", "--get", `branch.${branch}.remote`], {
    allowNonZeroExit: true,
    step: "config",
  });
  const name = res.exitCode === 0 ? res.stdout.trim() : "";
  if (!name || !SAFE_REMOTE_NAME_RE.test(name)) return null;
  return name;
}

async function readRemoteUrl(repoRoot: string, remoteName: string): Promise<string | null> {
  if (!SAFE_REMOTE_NAME_RE.test(remoteName)) return null;
  const res = await runGit(repoRoot, ["remote", "get-url", "--", remoteName], {
    allowNonZeroExit: true,
    step: "remote",
  });
  const url = res.exitCode === 0 ? res.stdout.trim() : "";
  return url.length > 0 ? url : null;
}

async function readFirstBaseRemote(
  repoRoot: string,
  candidates: readonly (string | null)[],
): Promise<{ readonly name: string; readonly url: string } | null> {
  const seen = new Set<string>();
  for (const name of candidates) {
    if (!name || seen.has(name) || !SAFE_REMOTE_NAME_RE.test(name)) continue;
    seen.add(name);
    const url = await readRemoteUrl(repoRoot, name);
    if (url !== null) {
      return { name, url };
    }
  }
  return null;
}

async function requireCleanTrackedRepository(
  folder: { readonly path: string; readonly name: string },
  packedTopLevel: string,
): Promise<void> {
  const exists = await stat(folder.path)
    .then(() => true)
    .catch(() => false);
  if (!exists) return;
  const top = await runGit(folder.path, ["rev-parse", "--show-toplevel"], {
    allowNonZeroExit: true,
    step: "rev-parse",
  });
  if (top.exitCode !== 0) return;
  const resolvedFolderTop = await realpath(top.stdout.replace(/\r?\n$/, "")).catch(() => top.stdout.replace(/\r?\n$/, ""));
  if (resolvedFolderTop === packedTopLevel) return;
  const status = await runGit(
    folder.path,
    [
      "--no-optional-locks",
      "-c",
      "status.showStash=false",
      "status",
      "--porcelain=v2",
      "-z",
      "--ignore-submodules=none",
      "--untracked-files=normal",
    ],
    {
      env: { ...process.env, ...NON_INTERACTIVE_GIT_ENV, GIT_OPTIONAL_LOCKS: "0" },
      step: "status",
    },
  );
  if (status.stdout !== "") {
    throw new ThreadHandoffError(
      "dirty_tracked_repo",
      `Tracked repository ${folder.name} has uncommitted changes that a thread move would leave behind. Commit and push them there, then try again.`,
    );
  }
}

/* ---------------- Pack (Source Machine) ---------------- */

export async function packThreadHandoffGit(input: {
  readonly cwd: string;
  readonly handoffId: string;
  readonly trackedFolders?: readonly { readonly path: string; readonly name: string }[];
  readonly limits?: HandoffSizeLimits;
}): Promise<PackedThreadHandoffGit> {
  const handoffId = validateHandoffId(input.handoffId);
  if (!input.cwd || CONTROL_CHARS.test(input.cwd) || input.cwd.startsWith("-")) {
    throw new ThreadHandoffError("unsafe_path", "Source checkout path is invalid.");
  }
  const maxBundleBytes = clampLimit(
    input.limits?.maxBundleBytes,
    DEFAULT_MAX_HANDOFF_BUNDLE_BYTES,
    HARD_MAX_HANDOFF_BUNDLE_BYTES,
    "maxBundleBytes",
  );
  const maxStagedPatchBytes = clampLimit(
    input.limits?.maxStagedPatchBytes,
    DEFAULT_MAX_HANDOFF_STAGED_PATCH_BYTES,
    HARD_MAX_HANDOFF_STAGED_PATCH_BYTES,
    "maxStagedPatchBytes",
  );
  const maxUntrackedFiles = clampLimit(
    input.limits?.maxUntrackedFiles,
    DEFAULT_MAX_HANDOFF_UNTRACKED_FILES,
    HARD_MAX_HANDOFF_UNTRACKED_FILES,
    "maxUntrackedFiles",
  );

  const headCheck = await runGit(input.cwd, ["rev-parse", "--verify", "HEAD"], {
    allowNonZeroExit: true,
    step: "rev-parse",
  });
  if (headCheck.exitCode !== 0) {
    throw new ThreadHandoffError("not_a_repository", `${input.cwd} is not a git checkout with a commit.`);
  }

  const topLevelRaw = (await runGit(input.cwd, ["rev-parse", "--show-toplevel"], { step: "rev-parse" })).stdout.replace(
    /\r?\n$/,
    "",
  );
  const topLevel = await realpath(topLevelRaw);
  const tip = validateGitCommitOid(
    (await runGit(topLevel, ["rev-parse", "HEAD"], { step: "rev-parse" })).stdout.trim(),
    "tip",
  );

  // d8e049f9 guard: refuse when sibling tracked repos have uncommitted changes the bundle leaves behind.
  for (const folder of input.trackedFolders ?? []) {
    await requireCleanTrackedRepository(folder, topLevel);
  }

  await requireNoLfsPointers(topLevel, tip);

  const indexGitlinks = await listIndexGitlinks(topLevel);
  if (indexGitlinks.unmerged.length > 0) {
    throw new ThreadHandoffError(
      "dirty_submodule",
      `Submodule ${indexGitlinks.unmerged.join(", ")} has merge conflicts. Resolve them, then move again.`,
    );
  }

  // Enforce bounded untracked file count before snapshotting.
  const untrackedRes = await runGit(
    topLevel,
    ["ls-files", "--others", "--exclude-standard", "-z"],
    { step: "ls-files" },
  );
  const untrackedPaths = untrackedRes.stdout.split("\0").filter((entry) => entry.length > 0);
  if (untrackedPaths.length > maxUntrackedFiles) {
    throw new ThreadHandoffError(
      "too_large",
      `Checkout has ${untrackedPaths.length} untracked files, over the ${maxUntrackedFiles} file handoff limit.`,
    );
  }

  const branchRes = await runGit(topLevel, ["symbolic-ref", "--quiet", "HEAD"], {
    allowNonZeroExit: true,
    step: "symbolic-ref",
  });
  let branch: string | null = null;
  if (branchRes.exitCode === 0) {
    const rawRef = branchRes.stdout.trim();
    if (rawRef.startsWith("refs/heads/")) {
      branch = validateGitBranchName(rawRef.slice("refs/heads/".length));
    }
  }

  const gitDir = (
    await runGit(topLevel, ["rev-parse", "--path-format=absolute", "--git-dir"], { step: "rev-parse" })
  ).stdout.replace(/\r?\n$/, "");
  const packNoHooksEnv = await buildNoHooksEnv(topLevel);

  // Capture exact staged index diff (if any) without mutating the user's staging area.
  const stagedDiffRes = await runGit(
    topLevel,
    [
      ...NO_HOOKS_GIT_ARGS,
      "diff",
      "--cached",
      "--binary",
      "--full-index",
      "--no-ext-diff",
      "--no-textconv",
      "--no-renames",
    ],
    { env: packNoHooksEnv, step: "diff" },
  );
  const stagedPatch = stagedDiffRes.stdout.length > 0 ? stagedDiffRes.stdout : null;
  if (stagedPatch !== null) {
    validateUnifiedPatchPaths(stagedPatch, maxStagedPatchBytes);
  }

  // Snapshot the full working tree (staged + unstaged + untracked) using a private GIT_INDEX_FILE.
  const tempIndexPath = join(gitDir, `cs-handoff-index-${handoffId}`);
  const tempBundleDir = await mkdtemp(join(tmpdir(), "cs-handoff-pack-"));
  const snapshotRef = handoffSnapshotRef(handoffId);

  let snapshot = "";
  let createdSnapshotRef = false;
  try {
    const indexEnv: NodeJS.ProcessEnv = {
      ...packNoHooksEnv,
      ...HANDOFF_COMMIT_IDENTITY,
      GIT_INDEX_FILE: tempIndexPath,
    };
    await runGit(topLevel, [...NO_HOOKS_GIT_ARGS, "read-tree", "HEAD"], { env: indexEnv, step: "read-tree" });
    await runGit(topLevel, [...NO_HOOKS_GIT_ARGS, "add", "--all", "--", ":/"], { env: indexEnv, step: "add" });
    const tree = (await runGit(topLevel, [...NO_HOOKS_GIT_ARGS, "write-tree"], { env: indexEnv, step: "write-tree" })).stdout.trim();

    await requireNoLfsPointers(topLevel, tree);
    const snapshotEntries = await verifyTreeEntriesAndSymlinks(topLevel, tree);

    // Three-way gitlink/submodule check (d8e049f9): reject staged gitlink changes/removals or dirty submodules.
    const snapshotGitlinks = new Map<string, string>();
    for (const entry of snapshotEntries) {
      if (entry.mode === "160000") snapshotGitlinks.set(entry.entryPath, entry.oid);
    }
    if (snapshotGitlinks.size > 0 || indexGitlinks.staged.size > 0) {
      const tipEntries = await listTreeEntries(topLevel, tip);
      const tipGitlinks = new Map<string, string>();
      for (const entry of tipEntries) {
        if (entry.mode === "160000") tipGitlinks.set(entry.entryPath, entry.oid);
      }
      const allPaths = new Set([...tipGitlinks.keys(), ...indexGitlinks.staged.keys(), ...snapshotGitlinks.keys()]);
      for (const subPath of allPaths) {
        const tipSha = tipGitlinks.get(subPath);
        const stagedSha = indexGitlinks.staged.get(subPath);
        const snapshotSha = snapshotGitlinks.get(subPath);
        if (stagedSha !== tipSha && stagedSha !== snapshotSha) {
          throw new ThreadHandoffError(
            "dirty_submodule",
            stagedSha === undefined
              ? `Submodule ${subPath} is staged for removal while its directory remains. Remove it or commit the removal, then move again.`
              : `Submodule ${subPath} has a staged commit change differing from its working tree. Commit it or update the submodule, then move again.`,
          );
        }
        if (snapshotSha !== undefined) {
          const subDir = join(topLevel, ...subPath.split("/"));
          const subStatus = await runGit(
            subDir,
            ["--no-optional-locks", "status", "--porcelain=v2", "-z", "--ignore-submodules=none"],
            { allowNonZeroExit: true, env: { ...packNoHooksEnv, GIT_OPTIONAL_LOCKS: "0" }, step: "status" },
          );
          if (subStatus.exitCode === 0 && subStatus.stdout !== "") {
            throw new ThreadHandoffError(
              "dirty_submodule",
              `Submodule ${subPath} has uncommitted changes. Commit and push them in the submodule, then move again.`,
            );
          }
          if (subStatus.exitCode === 0) {
            const unpushedSub = await runGit(subDir, ["rev-list", "-n", "1", "HEAD", "--not", "--remotes"], {
              allowNonZeroExit: true,
              env: packNoHooksEnv,
              step: "rev-list",
            });
            if (unpushedSub.exitCode !== 0 || unpushedSub.stdout.trim() !== "") {
              throw new ThreadHandoffError(
                "dirty_submodule",
                `Submodule ${subPath} is on a local commit not present on any remote tracking branch. Push it first, then move again.`,
              );
            }
          }
        }
      }
    }

    snapshot = validateGitCommitOid(
      (
        await runGit(
          topLevel,
          [...NO_HOOKS_GIT_ARGS, "commit-tree", tree, "-p", tip, "-m", `CommonSwarm handoff ${handoffId}`],
          { env: indexEnv, step: "commit-tree" },
        )
      ).stdout.trim(),
      "snapshot",
    );

    await runGit(topLevel, [...NO_HOOKS_GIT_ARGS, "update-ref", snapshotRef, snapshot], {
      env: packNoHooksEnv,
      step: "update-ref",
    });
    createdSnapshotRef = true;

    // #49968 upstream-remote history trimming: exclude commits already on origin (or branch remote).
    const baseRemote = await readFirstBaseRemote(topLevel, [
      "origin",
      await readConfiguredRemote(topLevel, branch),
    ]);
    const bundlePath = join(tempBundleDir, `${handoffId}.bundle`);
    const bundleArgs = [
      ...NO_HOOKS_GIT_ARGS,
      "bundle",
      "create",
      bundlePath,
      snapshotRef,
      ...(baseRemote === null ? [] : ["--not", `--remotes=${baseRemote.name}`]),
    ];
    await runGit(topLevel, bundleArgs, { env: packNoHooksEnv, step: "bundle" });

    const bundleStat = await stat(bundlePath);
    if (bundleStat.size > maxBundleBytes) {
      throw new ThreadHandoffError(
        "too_large",
        `Unpushed git bundle is ${bundleStat.size} bytes, over the ${maxBundleBytes} byte handoff limit. Push the branch, then move again.`,
      );
    }
    const bundleBytes = new Uint8Array(await readFile(bundlePath));
    return {
      handoffId,
      bundleBytes,
      bundleSha256: sha256Hex(bundleBytes),
      branch,
      tip,
      snapshot,
      baseRemoteName: baseRemote?.name ?? null,
      baseRemoteUrl: baseRemote?.url ?? null,
      stagedPatch,
      stagedPatchSha256: sha256Hex(stagedPatch ?? ""),
      untrackedFileCount: untrackedPaths.length,
    };
  } finally {
    if (createdSnapshotRef) {
      await runGit(topLevel, [...NO_HOOKS_GIT_ARGS, "update-ref", "-d", snapshotRef], {
        allowNonZeroExit: true,
        env: packNoHooksEnv,
        step: "update-ref",
      }).catch(() => undefined);
    }
    await rm(tempIndexPath, { force: true }).catch(() => undefined);
    await rm(`${tempIndexPath}.lock`, { force: true }).catch(() => undefined);
    await rm(tempBundleDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

/* ---------------- Apply (Target Machine) ---------------- */

async function hashWorktreeContents(worktreeRoot: string): Promise<string> {
  const hash = createHash("sha256");
  const walk = async (dir: string, relPrefix: string): Promise<void> => {
    const entries = await readdir(dir);
    entries.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const name of entries) {
      const rel = relPrefix ? `${relPrefix}/${name}` : name;
      if (rel === ".git") continue;
      const fullPath = join(dir, name);
      const info = await lstat(fullPath);
      if (info.isDirectory()) {
        hash.update(`D\0${rel}\0`);
        await walk(fullPath, rel);
      } else if (info.isSymbolicLink()) {
        const target = await readlink(fullPath);
        hash.update(`L\0${rel}\0${target}\0`);
      } else if (info.isFile()) {
        const bytes = await readFile(fullPath);
        const fileDigest = createHash("sha256").update(bytes).digest("hex");
        hash.update(`F\0${rel}\0${(info.mode & 0o777).toString(8)}\0${fileDigest}\0`);
      } else {
        hash.update(`O\0${rel}\0${info.mode}\0`);
      }
    }
  };
  await walk(worktreeRoot, "");
  return hash.digest("hex");
}

async function readWorktreeGitDirPointer(worktreeRoot: string): Promise<{
  readonly gitFileDev: number | bigint;
  readonly gitFileIno: number | bigint;
  readonly gitDirTarget: string;
}> {
  const gitFilePath = join(worktreeRoot, ".git");
  const gitFileStat = await lstat(gitFilePath);
  if (!gitFileStat.isFile() || gitFileStat.isSymbolicLink()) {
    throw new Error("Worktree .git entry is not a regular file.");
  }
  const raw = (await readFile(gitFilePath, "utf8")).trim();
  const match = /^gitdir:\s*(.+)$/.exec(raw);
  if (!match?.[1]) {
    throw new Error("Worktree .git file does not contain a valid gitdir pointer.");
  }
  const resolvedTarget = resolve(worktreeRoot, match[1].trim());
  const canonicalTarget = await realpath(resolvedTarget).catch(() => resolvedTarget);
  return {
    gitFileDev: gitFileStat.dev,
    gitFileIno: gitFileStat.ino,
    gitDirTarget: canonicalTarget,
  };
}

export type ThreadHandoffGitRunner = (
  cwd: string,
  args: readonly string[],
  options?: {
    readonly env?: NodeJS.ProcessEnv;
    readonly allowNonZeroExit?: boolean;
    readonly step?: string;
    readonly input?: string;
  },
) => Promise<GitRunResult>;

export async function applyThreadHandoffGit(input: {
  readonly repoRoot: string;
  readonly worktreesRoot: string;
  readonly worktreePath: string;
  readonly handoffId: string;
  readonly bundleBytes: Uint8Array;
  readonly branch: string | null;
  readonly tip: string;
  readonly snapshot: string;
  readonly stagedPatch?: string | null;
  readonly limits?: HandoffSizeLimits;
  readonly gitRunner?: ThreadHandoffGitRunner;
}): Promise<AppliedThreadHandoffGit> {
  const execGit: ThreadHandoffGitRunner = input.gitRunner ?? runGit;
  const handoffId = validateHandoffId(input.handoffId);
  if (!input.repoRoot || CONTROL_CHARS.test(input.repoRoot) || input.repoRoot.startsWith("-")) {
    throw new ThreadHandoffError("unsafe_path", "Target repository root path is invalid.");
  }
  const tip = validateGitCommitOid(input.tip, "tip");
  const snapshot = validateGitCommitOid(input.snapshot, "snapshot");
  const requestedBranch = input.branch === null ? null : validateGitBranchName(input.branch);

  const maxBundleBytes = clampLimit(
    input.limits?.maxBundleBytes,
    DEFAULT_MAX_HANDOFF_BUNDLE_BYTES,
    HARD_MAX_HANDOFF_BUNDLE_BYTES,
    "maxBundleBytes",
  );
  const maxStagedPatchBytes = clampLimit(
    input.limits?.maxStagedPatchBytes,
    DEFAULT_MAX_HANDOFF_STAGED_PATCH_BYTES,
    HARD_MAX_HANDOFF_STAGED_PATCH_BYTES,
    "maxStagedPatchBytes",
  );
  if (input.bundleBytes.byteLength === 0 || input.bundleBytes.byteLength > maxBundleBytes) {
    throw new ThreadHandoffError(
      "too_large",
      `Git bundle size (${input.bundleBytes.byteLength} bytes) is empty or exceeds ${maxBundleBytes} bytes.`,
    );
  }
  const stagedPatch = input.stagedPatch ?? null;
  if (stagedPatch !== null) {
    validateUnifiedPatchPaths(stagedPatch, maxStagedPatchBytes);
  }

  const repoRoot = await realpath(
    (await runGit(input.repoRoot, ["rev-parse", "--show-toplevel"], { step: "rev-parse" })).stdout.replace(
      /\r?\n$/,
      "",
    ),
  );
  if (requestedBranch !== null) {
    const checkBranch = await runGit(repoRoot, ["check-ref-format", "--branch", requestedBranch], {
      allowNonZeroExit: true,
      step: "check-ref-format",
    });
    if (checkBranch.exitCode !== 0) {
      throw new ThreadHandoffError("invalid_ref", `Invalid git branch name: ${requestedBranch}`);
    }
  }
  const resolvedWorktreePath = await validateWorktreeTargetPath(input.worktreesRoot, input.worktreePath);
  const commonDir = await realpath(
    (
      await runGit(repoRoot, ["rev-parse", "--path-format=absolute", "--git-common-dir"], { step: "rev-parse" })
    ).stdout.replace(/\r?\n$/, ""),
  );

  const fetchedRef = handoffSnapshotRef(handoffId);
  interface UndoStep {
    readonly name: string;
    done: boolean;
    readonly run: () => Promise<void>;
  }
  const undoSteps: UndoStep[] = [];
  const runRollback = async (): Promise<void> => {
    const failures: string[] = [];
    for (let i = undoSteps.length - 1; i >= 0; i -= 1) {
      const step = undoSteps[i]!;
      if (step.done) continue;
      try {
        await step.run();
        step.done = true;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        failures.push(`${step.name}: ${msg}`);
      }
    }
    if (failures.length > 0) {
      throw new ThreadHandoffError(
        "rollback_incomplete",
        `Thread handoff rollback was incomplete (${failures.join("; ")}).`,
      );
    }
  };

  interface CreatedWorktreeIdentity {
    readonly dirDev: number | bigint;
    readonly dirIno: number | bigint;
    readonly gitFileDev: number | bigint;
    readonly gitFileIno: number | bigint;
    readonly gitDirTarget: string;
  }
  interface ExpectedWorktreeState {
    readonly head: string;
    readonly indexTree: string;
    readonly contentSha256: string;
  }
  let createdWorktreeIdentity: CreatedWorktreeIdentity | null = null;
  let expectedWorktreeState: ExpectedWorktreeState | null = null;

  const tempBundleDir = await mkdtemp(join(tmpdir(), "cs-handoff-apply-"));
  const bundlePath = join(tempBundleDir, `${handoffId}.bundle`);

  try {
    await writeFile(bundlePath, input.bundleBytes, { mode: 0o600 });
    const noHooksEnv = await buildNoHooksEnv(repoRoot);

    // Verify bundle prerequisites; if missing, fetch candidate remotes safely without hooks/submodules.
    let verified =
      (
        await runGit(repoRoot, [...NO_HOOKS_GIT_ARGS, "bundle", "verify", bundlePath], {
          allowNonZeroExit: true,
          env: noHooksEnv,
          step: "bundle",
        })
      ).exitCode === 0;

    if (!verified) {
      const remoteList = (await runGit(repoRoot, ["remote"], { step: "remote" })).stdout
        .split(/\r?\n/)
        .map((r) => r.trim())
        .filter((r) => SAFE_REMOTE_NAME_RE.test(r));
      const preferred = [await readConfiguredRemote(repoRoot, requestedBranch), "origin"];
      const candidates = [...new Set([...preferred.filter((r): r is string => r !== null), ...remoteList])].filter(
        (r) => remoteList.includes(r),
      );
      for (const remoteName of candidates) {
        await runGit(
          repoRoot,
          [...NO_HOOKS_GIT_ARGS, "fetch", "--quiet", "--no-recurse-submodules", "--", remoteName],
          { allowNonZeroExit: true, env: noHooksEnv, step: "fetch" },
        );
        verified =
          (
            await runGit(repoRoot, [...NO_HOOKS_GIT_ARGS, "bundle", "verify", bundlePath], {
              allowNonZeroExit: true,
              env: noHooksEnv,
              step: "bundle",
            })
          ).exitCode === 0;
        if (verified) break;
      }
      if (!verified) {
        throw new ThreadHandoffError(
          "missing_base",
          "Target repository lacks the base commits this handoff builds on, even after fetching. Push the branch on the source machine, then try again.",
        );
      }
    }

    // #49970 interrupted-retry ref cleanup: register delete undo BEFORE force-fetching the snapshot ref.
    const tempRefUndoStep: UndoStep = {
      name: `delete-temp-ref(${fetchedRef})`,
      done: false,
      run: async () => {
        const exists = await runGit(repoRoot, ["rev-parse", "--verify", "--quiet", fetchedRef], {
          allowNonZeroExit: true,
          env: noHooksEnv,
          step: "rev-parse",
        });
        if (exists.exitCode !== 0) return;
        const delRes = await runGit(repoRoot, [...NO_HOOKS_GIT_ARGS, "update-ref", "-d", fetchedRef], {
          allowNonZeroExit: true,
          env: noHooksEnv,
          step: "update-ref",
        });
        if (delRes.exitCode !== 0) {
          throw new Error(`git update-ref -d ${fetchedRef} failed (exit ${delRes.exitCode}): ${delRes.stderr.trim()}`);
        }
      },
    };
    undoSteps.push(tempRefUndoStep);

    await runGit(
      repoRoot,
      [
        ...NO_HOOKS_GIT_ARGS,
        "fetch",
        "--quiet",
        "--no-tags",
        "--no-recurse-submodules",
        bundlePath,
        `+${fetchedRef}:${fetchedRef}`,
      ],
      { env: noHooksEnv, step: "fetch" },
    );

    const fetchedOid = (await runGit(repoRoot, ["rev-parse", fetchedRef], { step: "rev-parse" })).stdout.trim();
    if (fetchedOid !== snapshot) {
      throw new ThreadHandoffError(
        "integrity_mismatch",
        "The fetched git bundle does not match the authenticated snapshot commit.",
      );
    }

    const lineage = (await runGit(repoRoot, ["rev-list", "--parents", "-n", "1", fetchedRef], { step: "rev-list" })).stdout.trim();
    if (lineage !== `${snapshot} ${tip}`) {
      throw new ThreadHandoffError(
        "integrity_mismatch",
        "The handoff snapshot commit is not a direct single-parent child of the declared tip commit.",
      );
    }

    // Validate LFS, path traversal, .git metadata overwrite, and symlink escapes BEFORE touching any branch or worktree.
    await requireNoLfsPointers(repoRoot, snapshot);
    const snapshotEntries = await verifyTreeEntriesAndSymlinks(repoRoot, snapshot);
    const snapshotHasFiles = snapshotEntries.length > 0;

    // #49982 refused-retry & forward-only CAS branch updates under per-repo lock.
    const checkedOutBranch = await withRepoLock(commonDir, async () => {
      let targetBranch = requestedBranch;
      if (targetBranch !== null) {
        const ref = `refs/heads/${targetBranch}`;
        const existing = await runGit(repoRoot, ["rev-parse", "--verify", "--quiet", ref], {
          allowNonZeroExit: true,
          step: "rev-parse",
        });
        if (existing.exitCode === 0) {
          const current = existing.stdout.trim();
          const worktrees = await runGit(repoRoot, ["worktree", "list", "--porcelain"], { step: "worktree" });
          const checkedOutElsewhere = worktrees.stdout
            .split(/\r?\n/)
            .some((line) => line === `branch ${ref}`);
          if (checkedOutElsewhere && current !== tip) {
            throw new ThreadHandoffError(
              "branch_checked_out",
              `${targetBranch} is checked out in another worktree at a different commit. Switch that checkout off it, then try again.`,
            );
          }
          if (current !== tip) {
            const isAncestor = await runGit(repoRoot, ["merge-base", "--is-ancestor", current, tip], {
              allowNonZeroExit: true,
              step: "merge-base",
            });
            if (isAncestor.exitCode !== 0) {
              throw new ThreadHandoffError(
                "branch_diverged",
                `${targetBranch} on the target machine has commits the handed-off work lacks. Reconcile the branches, then try again.`,
              );
            }
            await execGit(repoRoot, [...NO_HOOKS_GIT_ARGS, "update-ref", ref, tip, current], {
              env: noHooksEnv,
              step: "update-ref",
            });
            undoSteps.push({
              name: `restore-branch(${ref})`,
              done: false,
              run: async () => {
                const wtList = await execGit(repoRoot, ["worktree", "list", "--porcelain"], {
                  allowNonZeroExit: true,
                  env: noHooksEnv,
                  step: "worktree",
                });
                if (wtList.exitCode !== 0) {
                  throw new Error(
                    `Preserved branch ${ref} because git worktree list failed (exit ${wtList.exitCode}): ${wtList.stderr.trim() || "unknown error"}`,
                  );
                }
                if (wtList.stdout.split(/\r?\n/).some((line) => line === `branch ${ref}`)) {
                  throw new Error(`Preserved branch ${ref} because a worktree still has it checked out.`);
                }
                const restoreRes = await execGit(repoRoot, [...NO_HOOKS_GIT_ARGS, "update-ref", ref, current, tip], {
                  allowNonZeroExit: true,
                  env: noHooksEnv,
                  step: "update-ref",
                });
                if (restoreRes.exitCode !== 0) {
                  throw new Error(`git update-ref ${ref} restore failed (exit ${restoreRes.exitCode}): ${restoreRes.stderr.trim()}`);
                }
              },
            });
          }
          if (checkedOutElsewhere) {
            targetBranch = null;
          }
        } else {
          await execGit(repoRoot, [...NO_HOOKS_GIT_ARGS, "update-ref", ref, tip, ""], {
            env: noHooksEnv,
            step: "update-ref",
          });
          undoSteps.push({
            name: `delete-branch(${ref})`,
            done: false,
            run: async () => {
              const wtList = await execGit(repoRoot, ["worktree", "list", "--porcelain"], {
                allowNonZeroExit: true,
                env: noHooksEnv,
                step: "worktree",
              });
              if (wtList.exitCode !== 0) {
                throw new Error(
                  `Preserved branch ${ref} because git worktree list failed (exit ${wtList.exitCode}): ${wtList.stderr.trim() || "unknown error"}`,
                );
              }
              if (wtList.stdout.split(/\r?\n/).some((line) => line === `branch ${ref}`)) {
                throw new Error(`Preserved branch ${ref} because a worktree still has it checked out.`);
              }
              const deleteRes = await execGit(repoRoot, [...NO_HOOKS_GIT_ARGS, "update-ref", "-d", ref, tip], {
                allowNonZeroExit: true,
                env: noHooksEnv,
                step: "update-ref",
              });
              if (deleteRes.exitCode !== 0) {
                throw new Error(`git update-ref -d ${ref} failed (exit ${deleteRes.exitCode}): ${deleteRes.stderr.trim()}`);
              }
            },
          });
        }
      }

      // Re-verify target worktree path does not exist inside lock before registering identity-bound removal undo.
      const existsNow = await lstat(resolvedWorktreePath)
        .then(() => true)
        .catch((err: NodeJS.ErrnoException) => (err.code === "ENOENT" ? false : true));
      if (existsNow) {
        throw new ThreadHandoffError("worktree_exists", "A checkout already exists at the target worktree path.");
      }

      undoSteps.push({
        name: `remove-worktree(${resolvedWorktreePath})`,
        done: false,
        run: async () => {
          const currentDirStat = await lstat(resolvedWorktreePath).catch((err: NodeJS.ErrnoException) =>
            err.code === "ENOENT" ? null : Promise.reject(err),
          );
          if (currentDirStat === null) {
            const pruneRes = await execGit(repoRoot, [...NO_HOOKS_GIT_ARGS, "worktree", "prune"], {
              allowNonZeroExit: true,
              env: noHooksEnv,
              step: "worktree",
            });
            if (pruneRes.exitCode !== 0) {
              throw new Error(`git worktree prune failed (exit ${pruneRes.exitCode}): ${pruneRes.stderr.trim()}`);
            }
            return;
          }
          if (!currentDirStat.isDirectory() || currentDirStat.isSymbolicLink()) {
            throw new Error("Preserved target path because it is no longer a non-symlink directory.");
          }
          if (createdWorktreeIdentity === null || expectedWorktreeState === null) {
            throw new Error(
              "Preserved target path because verified worktree ownership and expected post-apply state were not established.",
            );
          }
          if (
            currentDirStat.dev !== createdWorktreeIdentity.dirDev ||
            currentDirStat.ino !== createdWorktreeIdentity.dirIno
          ) {
            throw new Error("Preserved target path because the created worktree directory was replaced.");
          }
          let currentPointer: Awaited<ReturnType<typeof readWorktreeGitDirPointer>>;
          try {
            currentPointer = await readWorktreeGitDirPointer(resolvedWorktreePath);
          } catch (err) {
            const reason = err instanceof Error ? err.message : String(err);
            throw new Error(`Preserved target path because .git link verification failed (${reason}).`);
          }
          if (
            currentPointer.gitFileDev !== createdWorktreeIdentity.gitFileDev ||
            currentPointer.gitFileIno !== createdWorktreeIdentity.gitFileIno ||
            currentPointer.gitDirTarget !== createdWorktreeIdentity.gitDirTarget
          ) {
            throw new Error("Preserved target path because the worktree .git pointer identity changed.");
          }

          const wtNoHooksEnv = await buildNoHooksEnv(resolvedWorktreePath);
          const headRes = await execGit(resolvedWorktreePath, [...NO_HOOKS_GIT_ARGS, "rev-parse", "HEAD"], {
            allowNonZeroExit: true,
            env: wtNoHooksEnv,
            step: "rev-parse",
          });
          if (headRes.exitCode !== 0 || headRes.stdout.trim() !== expectedWorktreeState.head) {
            throw new Error("Preserved target worktree because HEAD changed after handoff staging.");
          }
          const indexRes = await execGit(resolvedWorktreePath, [...NO_HOOKS_GIT_ARGS, "write-tree"], {
            allowNonZeroExit: true,
            env: wtNoHooksEnv,
            step: "write-tree",
          });
          if (indexRes.exitCode !== 0 || indexRes.stdout.trim() !== expectedWorktreeState.indexTree) {
            throw new Error("Preserved target worktree because staged index contents changed after handoff staging.");
          }
          const currentContentSha256 = await hashWorktreeContents(resolvedWorktreePath);
          if (currentContentSha256 !== expectedWorktreeState.contentSha256) {
            throw new Error("Preserved target worktree because working tree contents changed after handoff staging.");
          }

          const removeRes = await execGit(repoRoot, [...NO_HOOKS_GIT_ARGS, "worktree", "remove", "--force", resolvedWorktreePath], {
            allowNonZeroExit: true,
            env: noHooksEnv,
            step: "worktree",
          });
          if (removeRes.exitCode !== 0) {
            throw new Error(
              `git worktree remove failed (exit ${removeRes.exitCode}): ${removeRes.stderr.trim() || "unknown error"}`,
            );
          }
          const stillExists = await lstat(resolvedWorktreePath)
            .then(() => true)
            .catch((err: NodeJS.ErrnoException) => (err.code === "ENOENT" ? false : true));
          if (stillExists) {
            throw new Error("Worktree path still exists on disk after git worktree remove.");
          }
        },
      });

      const worktreeArgs =
        targetBranch === null
          ? [...NO_HOOKS_GIT_ARGS, "worktree", "add", "--no-checkout", "--detach", resolvedWorktreePath, tip]
          : [...NO_HOOKS_GIT_ARGS, "worktree", "add", "--no-checkout", resolvedWorktreePath, targetBranch];
      await execGit(repoRoot, worktreeArgs, { env: noHooksEnv, step: "worktree" });

      const dirStat = await lstat(resolvedWorktreePath);
      if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) {
        throw new ThreadHandoffError("git_step_failed", "Created worktree path is not a regular directory.");
      }
      const gitPointer = await readWorktreeGitDirPointer(resolvedWorktreePath);
      const expectedWorktreeAdminPrefix = `${resolve(commonDir, "worktrees")}${sep}`;
      if (!gitPointer.gitDirTarget.startsWith(expectedWorktreeAdminPrefix)) {
        throw new ThreadHandoffError("git_step_failed", "Created worktree .git pointer escapes repository worktrees admin dir.");
      }
      createdWorktreeIdentity = {
        dirDev: dirStat.dev,
        dirIno: dirStat.ino,
        gitFileDev: gitPointer.gitFileDev,
        gitFileIno: gitPointer.gitFileIno,
        gitDirTarget: gitPointer.gitDirTarget,
      };

      const actualHead = (await runGit(resolvedWorktreePath, ["rev-parse", "HEAD"], { step: "rev-parse" })).stdout.trim();
      if (actualHead !== tip) {
        throw new ThreadHandoffError("git_step_failed", "The branch moved while creating the handoff worktree.");
      }
      return targetBranch;
    });

    // Re-read hook disables in the newly created worktree before checking out files.
    const worktreeNoHooksEnv = await buildNoHooksEnv(resolvedWorktreePath);
    if (snapshotHasFiles) {
      await runGit(
        resolvedWorktreePath,
        [...NO_HOOKS_GIT_ARGS, "checkout", "--no-overlay", "--ignore-skip-worktree-bits", snapshot, "--", "."],
        { env: worktreeNoHooksEnv, step: "checkout" },
      );
    }

    // Reset the index back to `tip` so working tree edits and untracked files appear uncommitted.
    await runGit(
      resolvedWorktreePath,
      [
        ...NO_HOOKS_GIT_ARGS,
        ...(snapshotHasFiles ? [] : ["-c", "core.sparseCheckout=false"]),
        "reset",
        "--quiet",
        tip,
        "--",
        ".",
      ],
      { env: worktreeNoHooksEnv, step: "reset" },
    );

    // Restore exact staged index state (if any) without altering the working tree, then validate staged tree.
    if (stagedPatch !== null) {
      await runGit(
        resolvedWorktreePath,
        [...NO_HOOKS_GIT_ARGS, "apply", "--cached", "--binary", "--whitespace=nowarn", "-"],
        { env: worktreeNoHooksEnv, input: stagedPatch, step: "apply" },
      );
      const stagedTree = (
        await runGit(resolvedWorktreePath, [...NO_HOOKS_GIT_ARGS, "write-tree"], {
          env: worktreeNoHooksEnv,
          step: "write-tree",
        })
      ).stdout.trim();
      await verifyTreeEntriesAndSymlinks(resolvedWorktreePath, stagedTree);
    }

    // Capture exact post-apply worktree state fingerprint so rollback refuses to delete
    // user-edited or replaced directories after releasing the repo lock.
    const expectedIndexTree = (
      await runGit(resolvedWorktreePath, [...NO_HOOKS_GIT_ARGS, "write-tree"], {
        env: worktreeNoHooksEnv,
        step: "write-tree",
      })
    ).stdout.trim();
    const expectedContentSha256 = await hashWorktreeContents(resolvedWorktreePath);
    expectedWorktreeState = {
      head: tip,
      indexTree: expectedIndexTree,
      contentSha256: expectedContentSha256,
    };

    // Remove temp snapshot ref now that worktree restoration succeeded.
    const tempRefDel = await runGit(repoRoot, [...NO_HOOKS_GIT_ARGS, "update-ref", "-d", fetchedRef], {
      allowNonZeroExit: true,
      env: noHooksEnv,
      step: "update-ref",
    });
    if (tempRefDel.exitCode === 0) {
      tempRefUndoStep.done = true;
    }

    return {
      worktreePath: resolvedWorktreePath,
      branch: checkedOutBranch,
      tip,
      snapshot,
      undo: () => withRepoLock(commonDir, runRollback),
    };
  } catch (err) {
    let rollbackErr: unknown = null;
    try {
      await withRepoLock(commonDir, runRollback);
    } catch (undoErr) {
      rollbackErr = undoErr;
    }
    if (rollbackErr !== null) {
      const origMsg = err instanceof Error ? err.message : String(err);
      const rbMsg = rollbackErr instanceof Error ? rollbackErr.message : String(rollbackErr);
      throw new ThreadHandoffError(
        "rollback_incomplete",
        `Handoff apply failed (${origMsg}) and rollback was incomplete: ${rbMsg}`,
        { cause: { originalError: err, rollbackError: rollbackErr } },
      );
    }
    throw err;
  } finally {
    await rm(tempBundleDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

/* ---------------- End-to-End E2EE Machine-to-Machine Coordinator ---------------- */

export interface ExecuteThreadHandoffResult {
  readonly handoffId: string;
  readonly targetDeviceId: string;
  readonly targetThreadId: string;
  readonly worktreePath: string;
  readonly branch: string | null;
  readonly tip: string;
  readonly envelope: SealedThreadHandoffEnvelope;
}

/**
 * Derive a deterministic, path-safe worktree directory name under `worktreesRoot` for a handed-off thread.
 */
export function buildHandoffWorktreePath(
  worktreesRoot: string,
  repoName: string,
  branch: string | null,
  handoffId: string,
): string {
  validateHandoffId(handoffId);
  const rawRepo = repoName.replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^-+/, "");
  const safeRepo =
    !rawRepo || rawRepo === "." || rawRepo === ".." || isGitMetadataSegment(rawRepo) ? "repo" : rawRepo;
  const rawBranch =
    branch === null
      ? `handoff-${handoffId}`
      : branch
          .replace(/\//g, "-")
          .replace(/[^a-zA-Z0-9._-]+/g, "-")
          .replace(/^-+/, "")
          .slice(0, 64);
  const safeBranch =
    !rawBranch || rawBranch === "." || rawBranch === ".." || isGitMetadataSegment(rawBranch)
      ? `handoff-${handoffId}`
      : rawBranch;
  return join(worktreesRoot, safeRepo, `${safeBranch}-${handoffId.slice(0, 8)}`);
}

/**
 * Source-host-only entry point: packs git state + conversation, verifies target host attestation,
 * seals with target's public X25519 key, and signs the canonical envelope with source's private Ed25519 key.
 * Never receives or accesses the target host's private key.
 */
export async function packAndSealThreadHandoffOnSource(input: {
  readonly handoffId: string;
  readonly workspaceId: string;
  readonly ownerUserId: string;
  readonly sourceThreadId: string;
  readonly title: string;
  readonly continuationPrompt?: string;
  readonly conversation: readonly HandoffConversationMessage[];
  readonly sourceCwd: string;
  readonly sourceTrackedFolders?: readonly { readonly path: string; readonly name: string }[];
  readonly sourceDevice: HandoffSourceSigningIdentity;
  readonly targetDevicePublic: HandoffDevicePublicIdentity;
  readonly limits?: HandoffSizeLimits;
  readonly nowMs?: number;
  readonly ttlMs?: number;
}): Promise<{ readonly envelope: SealedThreadHandoffEnvelope; readonly packedGit: PackedThreadHandoffGit }> {
  const packedGit = await packThreadHandoffGit({
    cwd: input.sourceCwd,
    handoffId: input.handoffId,
    ...(input.sourceTrackedFolders ? { trackedFolders: input.sourceTrackedFolders } : {}),
    ...(input.limits ? { limits: input.limits } : {}),
  });

  const envelope = sealThreadHandoffEnvelope({
    handoffId: input.handoffId,
    workspaceId: input.workspaceId,
    ownerUserId: input.ownerUserId,
    sourceDevice: input.sourceDevice,
    targetDevice: input.targetDevicePublic,
    sourceThreadId: input.sourceThreadId,
    title: input.title,
    ...(input.continuationPrompt !== undefined ? { continuationPrompt: input.continuationPrompt } : {}),
    conversation: input.conversation,
    packedGit,
    ...(input.limits ? { limits: input.limits } : {}),
    ...(input.nowMs !== undefined ? { nowMs: input.nowMs } : {}),
    ...(input.ttlMs !== undefined ? { ttlMs: input.ttlMs } : {}),
  });

  return { envelope, packedGit };
}

/**
 * Target-host-only entry point: verifies source host Ed25519 signature against live authorized source pins,
 * decrypts using the target host's own private X25519 key (which never leaves the target host), applies git
 * state into a fresh isolated worktree, and invokes `importThread` with atomic rollback on any failure.
 */
export async function verifyAndApplyThreadHandoffOnTarget(input: {
  readonly envelope: SealedThreadHandoffEnvelope;
  readonly workspaceId: string;
  readonly ownerUserId: string;
  readonly targetDevicePrivate: HandoffDevicePrivateIdentity;
  readonly authorizedSourceDevices: readonly HandoffAuthorizedSourcePin[];
  readonly targetRepoRoot: string;
  readonly targetWorktreesRoot: string;
  readonly targetWorktreePath?: string;
  readonly limits?: HandoffSizeLimits;
  readonly nowMs?: number;
  readonly importThread: (imported: {
    readonly payload: ThreadHandoffPayload;
    readonly worktreePath: string;
    readonly branch: string | null;
    readonly tip: string;
  }) => Promise<{ readonly threadId: string }>;
}): Promise<ExecuteThreadHandoffResult> {
  const opened = openThreadHandoffEnvelope({
    envelope: input.envelope,
    localDevice: input.targetDevicePrivate,
    expectedWorkspaceId: input.workspaceId,
    expectedOwnerUserId: input.ownerUserId,
    authorizedSourceDevices: input.authorizedSourceDevices,
    ...(input.limits ? { limits: input.limits } : {}),
    ...(input.nowMs !== undefined ? { nowMs: input.nowMs } : {}),
  });

  const repoName = dirname(input.targetRepoRoot)
    ? input.targetRepoRoot.split(/[\\/]/).filter(Boolean).at(-1) ?? "repo"
    : "repo";
  const worktreePath =
    input.targetWorktreePath ??
    buildHandoffWorktreePath(
      input.targetWorktreesRoot,
      repoName,
      opened.payload.git.branch,
      opened.payload.handoffId,
    );

  const applied = await applyThreadHandoffGit({
    repoRoot: input.targetRepoRoot,
    worktreesRoot: input.targetWorktreesRoot,
    worktreePath,
    handoffId: opened.payload.handoffId,
    bundleBytes: opened.bundleBytes,
    branch: opened.payload.git.branch,
    tip: opened.payload.git.tip,
    snapshot: opened.payload.git.snapshot,
    stagedPatch: opened.payload.git.stagedPatch,
    ...(input.limits ? { limits: input.limits } : {}),
  });

  try {
    const imported = await input.importThread({
      payload: opened.payload,
      worktreePath: applied.worktreePath,
      branch: applied.branch,
      tip: applied.tip,
    });
    return {
      handoffId: opened.payload.handoffId,
      targetDeviceId: input.targetDevicePrivate.deviceId,
      targetThreadId: imported.threadId,
      worktreePath: applied.worktreePath,
      branch: applied.branch,
      tip: applied.tip,
      envelope: input.envelope,
    };
  } catch (err) {
    let rollbackErr: unknown = null;
    try {
      await applied.undo();
    } catch (undoErr) {
      rollbackErr = undoErr;
    }
    if (rollbackErr !== null) {
      const origMsg = err instanceof Error ? err.message : String(err);
      const rbMsg = rollbackErr instanceof Error ? rollbackErr.message : String(rollbackErr);
      throw new ThreadHandoffError(
        "rollback_incomplete",
        `Handoff import failed (${origMsg}) and rollback was incomplete: ${rbMsg}`,
        { cause: { originalError: err, rollbackError: rollbackErr } },
      );
    }
    throw err;
  }
}

/**
 * Full two-host E2EE thread handoff coordinator bridging `packAndSealThreadHandoffOnSource`
 * and `verifyAndApplyThreadHandoffOnTarget` across an opaque relay function.
 */
export async function executeThreadHandoff(input: {
  readonly handoffId: string;
  readonly workspaceId: string;
  readonly ownerUserId: string;
  readonly sourceThreadId: string;
  readonly title: string;
  readonly continuationPrompt?: string;
  readonly conversation: readonly HandoffConversationMessage[];
  readonly sourceCwd: string;
  readonly sourceTrackedFolders?: readonly { readonly path: string; readonly name: string }[];
  readonly sourceDevice: HandoffSourceSigningIdentity;
  readonly authorizedSourceDevices: readonly HandoffAuthorizedSourcePin[];
  readonly targetDevicePublic: HandoffDevicePublicIdentity;
  readonly targetDevicePrivate: HandoffDevicePrivateIdentity;
  readonly targetRepoRoot: string;
  readonly targetWorktreesRoot: string;
  readonly targetWorktreePath?: string;
  readonly limits?: HandoffSizeLimits;
  readonly nowMs?: number;
  readonly deliverSealedEnvelope?: (envelope: SealedThreadHandoffEnvelope) => Promise<SealedThreadHandoffEnvelope>;
  readonly importThread: (imported: {
    readonly payload: ThreadHandoffPayload;
    readonly worktreePath: string;
    readonly branch: string | null;
    readonly tip: string;
  }) => Promise<{ readonly threadId: string }>;
}): Promise<ExecuteThreadHandoffResult> {
  const { envelope: sealed } = await packAndSealThreadHandoffOnSource({
    handoffId: input.handoffId,
    workspaceId: input.workspaceId,
    ownerUserId: input.ownerUserId,
    sourceThreadId: input.sourceThreadId,
    title: input.title,
    ...(input.continuationPrompt !== undefined ? { continuationPrompt: input.continuationPrompt } : {}),
    conversation: input.conversation,
    sourceCwd: input.sourceCwd,
    ...(input.sourceTrackedFolders ? { sourceTrackedFolders: input.sourceTrackedFolders } : {}),
    sourceDevice: input.sourceDevice,
    targetDevicePublic: input.targetDevicePublic,
    ...(input.limits ? { limits: input.limits } : {}),
    ...(input.nowMs !== undefined ? { nowMs: input.nowMs } : {}),
  });

  const relayed = input.deliverSealedEnvelope ? await input.deliverSealedEnvelope(sealed) : sealed;

  return verifyAndApplyThreadHandoffOnTarget({
    envelope: relayed,
    workspaceId: input.workspaceId,
    ownerUserId: input.ownerUserId,
    targetDevicePrivate: input.targetDevicePrivate,
    authorizedSourceDevices: input.authorizedSourceDevices,
    targetRepoRoot: input.targetRepoRoot,
    targetWorktreesRoot: input.targetWorktreesRoot,
    ...(input.targetWorktreePath !== undefined ? { targetWorktreePath: input.targetWorktreePath } : {}),
    ...(input.limits ? { limits: input.limits } : {}),
    ...(input.nowMs !== undefined ? { nowMs: input.nowMs } : {}),
    importThread: input.importThread,
  });
}
