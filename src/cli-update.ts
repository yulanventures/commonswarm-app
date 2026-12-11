import { spawnSync, type SpawnSyncOptionsWithStringEncoding, type SpawnSyncReturns } from "node:child_process";
import { createHash, randomBytes, timingSafeEqual, verify as verifySignature } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
  writeSync,
  type Stats,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { CLI_BUILD_VERSION } from "./cloud/client-build.js";

/**
 * Security invariant: release source, npm package name, and npm registry are compile-time constants.
 * Never read CSWARM_REPO, CSWARM_BASE_URL, NPM_CONFIG_REGISTRY, or any user-supplied URL/repository override.
 */
export const PINNED_RELEASE_REPO = "yulanventures/commonswarm-app" as const;
export const PINNED_NPM_PACKAGE = "commonswarm" as const;
export const PINNED_NPM_REGISTRY = "https://registry.npmjs.org" as const;
export const PINNED_NPM_KEYS_URL = `${PINNED_NPM_REGISTRY}/-/npm/v1/keys` as const;
export const PINNED_GITHUB_API_LATEST_URL =
  `https://api.github.com/repos/${PINNED_RELEASE_REPO}/releases/latest` as const;
export const PINNED_RELEASE_DOWNLOAD_BASE =
  `https://github.com/${PINNED_RELEASE_REPO}/releases/download` as const;
export const RELEASE_ASSET_BINARY = "cswarm" as const;
export const RELEASE_ASSET_CHECKSUM = "cswarm.sha256" as const;

const STRICT_SEMVER_RE = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const GITHUB_TAG_SEMVER_RE = /^v?((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))$/;
const SHA256_LINE_RE = /^([0-9a-f]{64})(?:[ \t]+\*?(?:\.\/)?cswarm)?$/;
const NODE_SHEBANG_PREFIX = Buffer.from("#!/usr/bin/env node", "utf8");

const DEFAULT_API_TIMEOUT_MS = 15_000;
const DEFAULT_DOWNLOAD_TIMEOUT_MS = 60_000;
const DEFAULT_NPM_TIMEOUT_MS = 120_000;
const MAX_LATEST_JSON_BYTES = 256 * 1024;
const MAX_CHECKSUM_BYTES = 4 * 1024;
const MAX_BINARY_BYTES = 64 * 1024 * 1024;
const MAX_REDIRECTS = 5;

export type UpdateErrorCode =
  | "invalid_version"
  | "invalid_current_version"
  | "downgrade_refused"
  | "dev_checkout_refused"
  | "symlink_target_refused"
  | "symlink_directory_refused"
  | "invalid_target_path"
  | "invalid_target_directory"
  | "directory_not_owned"
  | "directory_world_writable"
  | "directory_group_writable"
  | "target_not_owned"
  | "target_world_writable"
  | "target_group_writable"
  | "untrusted_release_url"
  | "network_error"
  | "release_not_found"
  | "invalid_release_metadata"
  | "checksum_malformed"
  | "checksum_mismatch"
  | "provenance_verification_failed"
  | "concurrent_update_conflict"
  | "invalid_binary"
  | "npm_install_failed"
  | "replace_failed";

export class UpdateError extends Error {
  readonly code: UpdateErrorCode;

  constructor(code: UpdateErrorCode, message: string) {
    super(message);
    this.name = "UpdateError";
    this.code = code;
  }
}

export interface ParsedSemver {
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
  readonly raw: string;
}

export type InstallKind = "npm" | "standalone" | "dev";

export interface DetectedInstall {
  readonly kind: InstallKind;
  readonly targetPath: string;
  readonly resolvedPath: string;
  readonly isSymlink: boolean;
}

export interface SelfUpdateOptions {
  readonly check?: boolean;
  readonly version?: string;
  readonly allowDowngrade?: boolean;
}

export interface SelfUpdateResult {
  readonly ok: true;
  readonly status: "up_to_date" | "update_available" | "downgrade_available" | "updated";
  readonly current_version: string;
  readonly target_version: string;
  readonly update_available: boolean;
  readonly updated: boolean;
  readonly install_kind: InstallKind;
  readonly source_repo: typeof PINNED_RELEASE_REPO;
  readonly source_package: typeof PINNED_NPM_PACKAGE;
  readonly target_path: string;
  readonly sha256?: string;
  readonly command?: readonly string[];
}

export type UpdateFetch = (
  input: string,
  init?: RequestInit,
) => Promise<Response>;

export type UpdateSpawnSync = (
  file: string,
  args: readonly string[],
  options: SpawnSyncOptionsWithStringEncoding,
) => SpawnSyncReturns<string>;

export interface SelfUpdateDeps {
  readonly currentVersion?: string;
  readonly execScriptPath?: string;
  readonly fetchImpl?: UpdateFetch;
  readonly spawnSyncImpl?: UpdateSpawnSync;
  readonly platform?: NodeJS.Platform;
  readonly getuid?: () => number | null;
  readonly apiTimeoutMs?: number;
  readonly downloadTimeoutMs?: number;
  readonly npmTimeoutMs?: number;
  readonly lstatSyncImpl?: (path: string) => Stats;
  readonly readlinkSyncImpl?: (path: string) => string;
  readonly realpathSyncImpl?: (path: string) => string;
  readonly existsSyncImpl?: (path: string) => boolean;
  /**
   * Optional synchronous pre-commit fence invoked inside the exclusive update lock
   * immediately before atomic standalone rename or `npm install` dispatch.
   * Throwing aborts installation cleanly with zero filesystem mutation.
   */
  readonly beforeCommit?: () => void;
}

export function parseStrictSemver(value: string): ParsedSemver | null {
  if (typeof value !== "string" || !STRICT_SEMVER_RE.test(value)) {
    return null;
  }
  const parts = value.split(".");
  if (parts.length !== 3) return null;
  const major = Number(parts[0]);
  const minor = Number(parts[1]);
  const patch = Number(parts[2]);
  if (
    !Number.isSafeInteger(major) ||
    !Number.isSafeInteger(minor) ||
    !Number.isSafeInteger(patch)
  ) {
    return null;
  }
  return { major, minor, patch, raw: value };
}

export function assertStrictSemver(value: string, label = "--version"): ParsedSemver {
  const parsed = parseStrictSemver(value);
  if (parsed === null) {
    throw new UpdateError(
      "invalid_version",
      `${label} must be an exact semver string in x.y.z format (for example 0.1.112).`,
    );
  }
  return parsed;
}

export function compareSemver(left: string, right: string): -1 | 0 | 1 {
  const a = assertStrictSemver(left, "version");
  const b = assertStrictSemver(right, "version");
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  return 0;
}

const ALLOWED_RELEASE_BLOB_HOSTS = new Set([
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
]);

export function isAllowedReleaseHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return (
    lower === "github.com" ||
    lower === "api.github.com" ||
    lower === "registry.npmjs.org" ||
    ALLOWED_RELEASE_BLOB_HOSTS.has(lower)
  );
}

const PINNED_NPM_VERSION_PATH_RE =
  /^\/commonswarm\/(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const PINNED_NPM_TARBALL_PATH_RE =
  /^\/commonswarm\/-\/commonswarm-(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.tgz$/;

export function isAllowedReleaseUrl(parsed: URL): boolean {
  if (
    parsed.protocol !== "https:" ||
    parsed.port !== "" ||
    parsed.username ||
    parsed.password
  ) {
    return false;
  }
  const host = parsed.hostname.toLowerCase();
  if (host === "api.github.com") {
    return (
      parsed.pathname === `/repos/${PINNED_RELEASE_REPO}/releases/latest` &&
      parsed.search === "" &&
      parsed.hash === ""
    );
  }
  if (host === "github.com") {
    return (
      parsed.pathname.startsWith(`/${PINNED_RELEASE_REPO}/releases/download/`) &&
      parsed.search === "" &&
      parsed.hash === ""
    );
  }
  if (host === "registry.npmjs.org") {
    return (
      parsed.search === "" &&
      parsed.hash === "" &&
      (parsed.pathname === "/-/npm/v1/keys" ||
        PINNED_NPM_VERSION_PATH_RE.test(parsed.pathname) ||
        PINNED_NPM_TARBALL_PATH_RE.test(parsed.pathname))
    );
  }
  return ALLOWED_RELEASE_BLOB_HOSTS.has(host);
}

export function buildReleaseAssetUrls(version: string): {
  readonly tag: string;
  readonly binaryUrl: string;
  readonly checksumUrl: string;
} {
  const parsed = assertStrictSemver(version, "--version");
  const tag = `v${parsed.raw}`;
  const base = `${PINNED_RELEASE_DOWNLOAD_BASE}/${tag}`;
  const binaryUrl = `${base}/${RELEASE_ASSET_BINARY}`;
  const checksumUrl = `${base}/${RELEASE_ASSET_CHECKSUM}`;
  const expectedPrefix = `https://github.com/${PINNED_RELEASE_REPO}/releases/download/v${parsed.raw}/`;
  if (!binaryUrl.startsWith(expectedPrefix) || !checksumUrl.startsWith(expectedPrefix)) {
    throw new UpdateError("untrusted_release_url", "Constructed release asset URL failed pin check.");
  }
  return { tag, binaryUrl, checksumUrl };
}

export function parseSha256Checksum(content: string): string {
  const nonEmptyLines = content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (nonEmptyLines.length !== 1) {
    throw new UpdateError(
      "checksum_malformed",
      "The release checksum file is malformed. Nothing was installed.",
    );
  }
  const match = SHA256_LINE_RE.exec(nonEmptyLines[0]!);
  if (!match || !match[1]) {
    throw new UpdateError(
      "checksum_malformed",
      "The release checksum file is malformed. Nothing was installed.",
    );
  }
  return match[1];
}

export function verifySha256Digest(bytes: Buffer, expectedHex: string): string {
  if (!/^[0-9a-f]{64}$/.test(expectedHex)) {
    throw new UpdateError(
      "checksum_malformed",
      "The expected SHA-256 digest is malformed. Nothing was installed.",
    );
  }
  const actualHex = createHash("sha256").update(bytes).digest("hex");
  const expectedBuf = Buffer.from(expectedHex, "utf8");
  const actualBuf = Buffer.from(actualHex, "utf8");
  if (expectedBuf.length !== actualBuf.length || !timingSafeEqual(expectedBuf, actualBuf)) {
    throw new UpdateError(
      "checksum_mismatch",
      `SHA-256 checksum mismatch (expected ${expectedHex}, got ${actualHex}). Nothing was installed.`,
    );
  }
  return actualHex;
}

function pathSegments(filePath: string): string[] {
  return filePath.split(/[/\\]+/).filter((segment) => segment.length > 0);
}

function isNpmGlobalPath(resolvedPath: string): boolean {
  const segments = pathSegments(resolvedPath);
  for (let i = 0; i < segments.length - 1; i += 1) {
    if (segments[i] === "node_modules" && segments[i + 1] === PINNED_NPM_PACKAGE) {
      return true;
    }
  }
  return false;
}

function isDevCheckoutPath(
  resolvedPath: string,
  existsFn: (path: string) => boolean,
): boolean {
  const segments = pathSegments(resolvedPath);
  if (segments.length >= 2) {
    const parentName = segments[segments.length - 2];
    const baseName = segments[segments.length - 1];
    if (
      (parentName === "src" && baseName === "cli.ts") ||
      (parentName === "dist" && baseName === "cli.js")
    ) {
      return true;
    }
  }
  let dir = dirname(resolvedPath);
  for (let depth = 0; depth < 3; depth += 1) {
    if (
      existsFn(join(dir, "src", "cli.ts")) &&
      existsFn(join(dir, "package.json"))
    ) {
      return true;
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return false;
}

export function detectInstallKind(
  scriptPath: string,
  deps: Pick<SelfUpdateDeps, "lstatSyncImpl" | "realpathSyncImpl" | "existsSyncImpl"> = {},
): DetectedInstall {
  const lstatFn = deps.lstatSyncImpl ?? lstatSync;
  const realpathFn = deps.realpathSyncImpl ?? realpathSync;
  const existsFn = deps.existsSyncImpl ?? existsSync;

  const targetPath = isAbsolute(scriptPath) ? scriptPath : resolve(scriptPath);
  let isSymlink = false;
  try {
    isSymlink = lstatFn(targetPath).isSymbolicLink();
  } catch {
    isSymlink = false;
  }

  let resolvedPath = targetPath;
  try {
    resolvedPath = realpathFn(targetPath);
  } catch {
    resolvedPath = targetPath;
  }

  if (isDevCheckoutPath(resolvedPath, existsFn)) {
    return { kind: "dev", targetPath, resolvedPath, isSymlink };
  }
  if (isNpmGlobalPath(resolvedPath) || isNpmGlobalPath(targetPath)) {
    return { kind: "npm", targetPath, resolvedPath, isSymlink };
  }
  return { kind: "standalone", targetPath, resolvedPath, isSymlink };
}

function defaultGetUid(): number | null {
  return typeof process.getuid === "function" ? process.getuid() : null;
}

const MAX_ANCESTOR_SYMLINK_HOPS = 16;

function assertSafeDirectoryChain(
  dirPath: string,
  deps: Pick<SelfUpdateDeps, "lstatSyncImpl" | "readlinkSyncImpl" | "getuid"> = {},
): Stats {
  const lstatFn = deps.lstatSyncImpl ?? lstatSync;
  const readlinkFn = deps.readlinkSyncImpl ?? readlinkSync;
  const getUidFn = deps.getuid ?? defaultGetUid;

  let dirStat: Stats;
  try {
    dirStat = lstatFn(dirPath);
  } catch (error) {
    const detail = error instanceof Error ? error.message : "directory could not be inspected";
    throw new UpdateError(
      "invalid_target_directory",
      `Cannot inspect install directory ${dirPath}: ${detail}`,
    );
  }

  if (dirStat.isSymbolicLink()) {
    throw new UpdateError(
      "symlink_directory_refused",
      `Refusing to update inside symlink directory ${dirPath}.`,
    );
  }
  if (!dirStat.isDirectory()) {
    throw new UpdateError(
      "invalid_target_directory",
      `Install parent ${dirPath} is not a directory.`,
    );
  }

  const uid = getUidFn();
  if (uid !== null) {
    if (dirStat.uid !== uid) {
      throw new UpdateError(
        "directory_not_owned",
        `Refusing to write to ${dirPath}: directory is owned by uid ${dirStat.uid}, expected uid ${uid}.`,
      );
    }
    if ((dirStat.mode & 0o002) !== 0) {
      throw new UpdateError(
        "directory_world_writable",
        `Refusing to write to world-writable directory ${dirPath}.`,
      );
    }
    if ((dirStat.mode & 0o020) !== 0) {
      throw new UpdateError(
        "directory_group_writable",
        `Refusing to write to group-writable directory ${dirPath}.`,
      );
    }

    // Validate full canonical ancestor directory chain when using real filesystem stats.
    if (deps.lstatSyncImpl === undefined && process.platform !== "win32") {
      const rootStat = lstatFn("/");
      if (rootStat.isSymbolicLink() || !rootStat.isDirectory() || rootStat.uid !== 0 || (rootStat.mode & 0o022) !== 0) {
        throw new UpdateError(
          "directory_not_owned",
          "Filesystem root failed install directory ancestry check.",
        );
      }

      let remaining = dirPath.split("/").filter((seg) => seg.length > 0 && seg !== ".");
      if (remaining.some((seg) => seg === "..")) {
        throw new UpdateError(
          "invalid_target_directory",
          `Install directory path must not contain traversal segments: ${dirPath}`,
        );
      }
      let currentPath = "/";
      let symlinkHops = 0;

      while (remaining.length > 0) {
        const seg = remaining.shift()!;
        const isFinal = remaining.length === 0;
        const nextPath = currentPath === "/" ? `/${seg}` : `${currentPath}/${seg}`;
        let ancStat: Stats;
        try {
          ancStat = lstatFn(nextPath);
        } catch (error) {
          const detail = error instanceof Error ? error.message : "ancestor could not be inspected";
          throw new UpdateError(
            "invalid_target_directory",
            `Cannot inspect install ancestor ${nextPath}: ${detail}`,
          );
        }
        if (ancStat.isSymbolicLink()) {
          if (isFinal || ancStat.uid !== 0) {
            throw new UpdateError(
              "symlink_directory_refused",
              `Refusing to update beneath symlink ancestor ${nextPath}.`,
            );
          }
          symlinkHops += 1;
          if (symlinkHops > MAX_ANCESTOR_SYMLINK_HOPS) {
            throw new UpdateError(
              "symlink_directory_refused",
              `Install directory ancestry exceeded symlink hop limit: ${dirPath}`,
            );
          }
          const linkTarget = readlinkFn(nextPath);
          const resolvedAncestor = isAbsolute(linkTarget)
            ? resolve(linkTarget)
            : resolve(currentPath, linkTarget);
          const resolvedSegments = resolvedAncestor
            .split("/")
            .filter((part) => part.length > 0 && part !== ".");
          if (resolvedSegments.some((part) => part === "..")) {
            throw new UpdateError(
              "invalid_target_directory",
              `Invalid symlink resolution at ${nextPath}.`,
            );
          }
          remaining = [...resolvedSegments, ...remaining];
          currentPath = "/";
          continue;
        }
        if (!ancStat.isDirectory()) {
          throw new UpdateError(
            "invalid_target_directory",
            `Install ancestor ${nextPath} is not a directory.`,
          );
        }
        if (isFinal) {
          if (ancStat.uid !== uid) {
            throw new UpdateError(
              "directory_not_owned",
              `Refusing to write to ${nextPath}: directory is owned by uid ${ancStat.uid}, expected uid ${uid}.`,
            );
          }
          if ((ancStat.mode & 0o002) !== 0) {
            throw new UpdateError(
              "directory_world_writable",
              `Refusing to write to world-writable directory ${nextPath}.`,
            );
          }
          if ((ancStat.mode & 0o020) !== 0) {
            throw new UpdateError(
              "directory_group_writable",
              `Refusing to write to group-writable directory ${nextPath}.`,
            );
          }
        } else {
          if (ancStat.uid !== 0 && ancStat.uid !== uid) {
            throw new UpdateError(
              "directory_not_owned",
              `Refusing to update beneath untrusted ancestor ${nextPath} (uid=${ancStat.uid}).`,
            );
          }
          const isRootStickyTemp = ancStat.uid === 0 && (ancStat.mode & 0o1000) !== 0;
          if (!isRootStickyTemp) {
            if ((ancStat.mode & 0o002) !== 0) {
              throw new UpdateError(
                "directory_world_writable",
                `Refusing to update beneath world-writable ancestor ${nextPath}.`,
              );
            }
            if ((ancStat.mode & 0o020) !== 0) {
              throw new UpdateError(
                "directory_group_writable",
                `Refusing to update beneath group-writable ancestor ${nextPath}.`,
              );
            }
          }
        }
        currentPath = nextPath;
      }
    }
  }

  return dirStat;
}

export function assertSafeStandaloneTarget(
  targetPath: string,
  deps: Pick<SelfUpdateDeps, "lstatSyncImpl" | "readlinkSyncImpl" | "getuid"> = {},
): { readonly targetStat: Stats; readonly dirStat: Stats; readonly parentDir: string } {
  const lstatFn = deps.lstatSyncImpl ?? lstatSync;
  const getUidFn = deps.getuid ?? defaultGetUid;

  if (!targetPath || !isAbsolute(targetPath)) {
    throw new UpdateError(
      "invalid_target_path",
      "Standalone install path must be an absolute path.",
    );
  }

  let targetStat: Stats;
  try {
    targetStat = lstatFn(targetPath);
  } catch (error) {
    const detail = error instanceof Error ? error.message : "path could not be inspected";
    throw new UpdateError(
      "invalid_target_path",
      `Cannot inspect installed cswarm at ${targetPath}: ${detail}`,
    );
  }

  if (targetStat.isSymbolicLink()) {
    throw new UpdateError(
      "symlink_target_refused",
      `Refusing to replace symlink target ${targetPath}. Update the real binary directly.`,
    );
  }
  if (!targetStat.isFile()) {
    throw new UpdateError(
      "invalid_target_path",
      `Refusing to replace non-regular file at ${targetPath}.`,
    );
  }

  const parentDir = dirname(targetPath);
  const dirStat = assertSafeDirectoryChain(parentDir, deps);

  const uid = getUidFn();
  if (uid !== null) {
    if (targetStat.uid !== uid) {
      throw new UpdateError(
        "target_not_owned",
        `Refusing to replace ${targetPath}: file is owned by uid ${targetStat.uid}, expected uid ${uid}.`,
      );
    }
    if ((targetStat.mode & 0o002) !== 0) {
      throw new UpdateError(
        "target_world_writable",
        `Refusing to inspect or replace world-writable binary ${targetPath}.`,
      );
    }
    if ((targetStat.mode & 0o020) !== 0) {
      throw new UpdateError(
        "target_group_writable",
        `Refusing to inspect or replace group-writable binary ${targetPath}.`,
      );
    }
  }

  return { targetStat, dirStat, parentDir };
}

export interface InstalledBinarySnapshot {
  readonly dev: number;
  readonly ino: number;
  readonly size: number;
  readonly mode: number;
  readonly sha256: string;
}

export function captureInstalledBinarySnapshot(targetPath: string): InstalledBinarySnapshot {
  const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(targetPath, openFlags);
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw new UpdateError(
        "invalid_target_path",
        `Refusing to inspect non-regular file at ${targetPath}.`,
      );
    }
    const bytes = readFileSync(fd);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    return { dev: stat.dev, ino: stat.ino, size: stat.size, mode: stat.mode & 0o777, sha256 };
  } catch (error) {
    if (error instanceof UpdateError) throw error;
    const detail = error instanceof Error ? error.message : "snapshot failed";
    throw new UpdateError(
      "invalid_target_path",
      `Cannot read installed cswarm binary at ${targetPath}: ${detail}`,
    );
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close cleanup failure.
      }
    }
  }
}

function assertBinarySnapshotUnchanged(
  targetPath: string,
  expected: InstalledBinarySnapshot,
): void {
  const current = captureInstalledBinarySnapshot(targetPath);
  const expectedBuf = Buffer.from(expected.sha256, "utf8");
  const currentBuf = Buffer.from(current.sha256, "utf8");
  const digestMatches =
    expectedBuf.length === currentBuf.length && timingSafeEqual(expectedBuf, currentBuf);
  if (
    current.dev !== expected.dev ||
    current.ino !== expected.ino ||
    current.size !== expected.size ||
    current.mode !== expected.mode ||
    !digestMatches
  ) {
    throw new UpdateError(
      "concurrent_update_conflict",
      `Installed cswarm at ${targetPath} changed while the update was in progress. Re-run cswarm update.`,
    );
  }
}

function acquireExclusiveUpdateLock(parentDir: string): () => void {
  const lockPath = join(parentDir, ".cswarm.update.lock");
  const lockFlags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    (fsConstants.O_NOFOLLOW ?? 0);
  let lockFd: number | null = null;
  try {
    lockFd = openSync(lockPath, lockFlags, 0o600);
    writeSync(lockFd, `${process.pid}\n`);
    closeSync(lockFd);
    lockFd = null;
  } catch (error) {
    if (lockFd !== null) {
      try {
        closeSync(lockFd);
      } catch {
        // Ignore close cleanup failure.
      }
    }
    const code = (error as NodeJS.ErrnoException | null)?.code;
    if (code === "EEXIST") {
      throw new UpdateError(
        "concurrent_update_conflict",
        `Another cswarm update is already in progress (${lockPath}).`,
      );
    }
    const detail = error instanceof Error ? error.message : "could not acquire update lock";
    throw new UpdateError("replace_failed", `Could not lock ${parentDir} for update: ${detail}`);
  }
  return () => {
    try {
      unlinkSync(lockPath);
    } catch {
      // Ignore lock cleanup failure.
    }
  };
}

function assertInstalledVersionMatchesBaseline(options: {
  readonly installedVersion: string | null;
  readonly currentVersion: string;
  readonly targetVersion: string;
  readonly allowDowngrade: boolean;
  readonly targetLabel: string;
}): void {
  if (options.installedVersion === null) {
    throw new UpdateError(
      "concurrent_update_conflict",
      `Could not verify the installed version of ${options.targetLabel}. Refusing to overwrite.`,
    );
  }
  if (
    !options.allowDowngrade &&
    compareSemver(options.targetVersion, options.installedVersion) < 0
  ) {
    throw new UpdateError(
      "downgrade_refused",
      `Refusing to downgrade installed cswarm at ${options.targetLabel} from ${options.installedVersion} to ${options.targetVersion}. Pass --allow-downgrade to permit downgrading.`,
    );
  }
  if (options.installedVersion !== options.currentVersion) {
    throw new UpdateError(
      "concurrent_update_conflict",
      `Installed cswarm at ${options.targetLabel} is version ${options.installedVersion}, which differs from executing build ${options.currentVersion}. Re-run cswarm update.`,
    );
  }
}

const INSTALLED_VERSION_STDOUT_RE =
  /^cswarm[ \t]+((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))(?:[ \t]|$)/;

export function probeInstalledStandaloneVersion(targetPath: string): string | null {
  try {
    const stat = lstatSync(targetPath);
    if (stat.isSymbolicLink() || !stat.isFile()) return null;
    const uid = defaultGetUid();
    if (uid !== null && (stat.uid !== uid || (stat.mode & 0o022) !== 0)) {
      return null;
    }
  } catch {
    return null;
  }
  const probeEnv: NodeJS.ProcessEnv = {};
  if (process.env.PATH !== undefined) probeEnv.PATH = process.env.PATH;
  if (process.env.SYSTEMROOT !== undefined) probeEnv.SYSTEMROOT = process.env.SYSTEMROOT;
  if (process.env.COMSPEC !== undefined) probeEnv.COMSPEC = process.env.COMSPEC;
  const result = spawnSync(process.execPath, [targetPath, "--version"], {
    encoding: "utf8",
    shell: false,
    timeout: 5_000,
    stdio: ["ignore", "pipe", "pipe"],
    env: probeEnv,
  });
  if (result.error || result.status !== 0) {
    return null;
  }
  const firstLine = (result.stdout ?? "").trim().split(/\r?\n/, 1)[0]?.trim() ?? "";
  const match = INSTALLED_VERSION_STDOUT_RE.exec(firstLine);
  if (!match || !match[1]) {
    return null;
  }
  return parseStrictSemver(match[1])?.raw ?? null;
}

export interface NpmInstallLayout {
  readonly npmPrefix: string;
  readonly nodeModulesDir: string;
  readonly packageDir: string;
}

export function resolveNpmInstallLayout(
  resolvedScriptPath: string,
  platform: NodeJS.Platform = process.platform,
): NpmInstallLayout {
  if (!resolvedScriptPath || !isAbsolute(resolvedScriptPath)) {
    throw new UpdateError(
      "invalid_target_directory",
      `Cannot determine npm global prefix from non-absolute path ${resolvedScriptPath}.`,
    );
  }
  let current = dirname(resolvedScriptPath);
  let packageDir: string | null = null;
  while (true) {
    const parent = dirname(current);
    if (parent === current) break;
    if (basename(current) === PINNED_NPM_PACKAGE && basename(parent) === "node_modules") {
      packageDir = current;
      break;
    }
    current = parent;
  }
  if (packageDir === null) {
    throw new UpdateError(
      "invalid_target_directory",
      `Cannot locate ${PINNED_NPM_PACKAGE} inside node_modules for ${resolvedScriptPath}.`,
    );
  }
  const nodeModulesDir = dirname(packageDir);
  let npmPrefix: string;
  if (platform === "win32") {
    npmPrefix = dirname(nodeModulesDir);
  } else {
    const libDir = dirname(nodeModulesDir);
    if (basename(libDir) !== "lib") {
      throw new UpdateError(
        "invalid_target_directory",
        `Expected global npm layout <prefix>/lib/node_modules/${PINNED_NPM_PACKAGE}, got ${packageDir}.`,
      );
    }
    npmPrefix = dirname(libDir);
  }
  if (!npmPrefix || npmPrefix === "/" || !isAbsolute(npmPrefix)) {
    throw new UpdateError(
      "invalid_target_directory",
      `Resolved invalid npm global prefix ${npmPrefix} for ${resolvedScriptPath}.`,
    );
  }
  return { npmPrefix, nodeModulesDir, packageDir };
}

function readInstalledNpmPackageMetadata(
  packageDir: string,
): { readonly name: string; readonly version: string; readonly binPath: string | null } | null {
  const pkgJsonPath = join(packageDir, "package.json");
  const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(pkgJsonPath, openFlags);
    const stat = fstatSync(fd);
    if (!stat.isFile()) return null;
    const parsed = JSON.parse(readFileSync(fd, "utf8")) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const rec = parsed as Record<string, unknown>;
    if (rec.name !== PINNED_NPM_PACKAGE) return null;
    const ver = typeof rec.version === "string" ? parseStrictSemver(rec.version)?.raw ?? null : null;
    if (ver === null) return null;
    let binRel: string | null = null;
    if (typeof rec.bin === "string") {
      binRel = rec.bin;
    } else if (rec.bin && typeof rec.bin === "object" && !Array.isArray(rec.bin)) {
      const cswarmBin = (rec.bin as Record<string, unknown>).cswarm;
      if (typeof cswarmBin === "string") binRel = cswarmBin;
    }
    let binPath: string | null = null;
    if (binRel !== null && !isAbsolute(binRel)) {
      const candidate = resolve(packageDir, binRel);
      const prefix = packageDir.endsWith("/") ? packageDir : `${packageDir}/`;
      if (candidate.startsWith(prefix)) {
        binPath = candidate;
      }
    }
    return { name: PINNED_NPM_PACKAGE, version: ver, binPath };
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close cleanup failure.
      }
    }
  }
}

export interface StandaloneVersionGuard {
  readonly currentVersion: string;
  readonly targetVersion: string;
  readonly allowDowngrade: boolean;
}

export function replaceStandaloneBinaryAtomically(
  targetPath: string,
  bytes: Buffer,
  deps: Pick<SelfUpdateDeps, "lstatSyncImpl" | "readlinkSyncImpl" | "getuid" | "beforeCommit"> & {
    readonly expectedSnapshot?: InstalledBinarySnapshot;
    readonly versionGuard?: StandaloneVersionGuard;
  } = {},
): void {
  const { targetStat, parentDir } = assertSafeStandaloneTarget(targetPath, deps);
  // Strip group/world write bits and special bits; preserve owner read+execute bits.
  const mode = ((((targetStat.mode & 0o777) || 0o755) & ~0o022) | 0o500);
  const tempPath = join(
    parentDir,
    `.cswarm.update.${process.pid}.${randomBytes(8).toString("hex")}.tmp`,
  );
  const openFlags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    (fsConstants.O_NOFOLLOW ?? 0);

  let fd: number | null = null;
  let tempCreated = false;
  let preCommitError: unknown = null;
  const releaseLock = acquireExclusiveUpdateLock(parentDir);
  try {
    // Re-check target safety, snapshot, and installed binary version under the exclusive update lock.
    assertSafeStandaloneTarget(targetPath, deps);
    if (deps.expectedSnapshot) {
      assertBinarySnapshotUnchanged(targetPath, deps.expectedSnapshot);
    }
    if (deps.versionGuard && deps.lstatSyncImpl === undefined) {
      const preProbeSnapshot = deps.expectedSnapshot ?? captureInstalledBinarySnapshot(targetPath);
      const installedVersion = probeInstalledStandaloneVersion(targetPath);
      assertBinarySnapshotUnchanged(targetPath, preProbeSnapshot);
      assertInstalledVersionMatchesBaseline({
        installedVersion,
        currentVersion: deps.versionGuard.currentVersion,
        targetVersion: deps.versionGuard.targetVersion,
        allowDowngrade: deps.versionGuard.allowDowngrade,
        targetLabel: targetPath,
      });
    }

    fd = openSync(tempPath, openFlags, mode);
    tempCreated = true;
    let offset = 0;
    while (offset < bytes.length) {
      const written = writeSync(fd, bytes, offset, bytes.length - offset);
      if (written <= 0) {
        throw new Error("short write while staging update binary");
      }
      offset += written;
    }
    fchmodSync(fd, mode);
    fsyncSync(fd);
    closeSync(fd);
    fd = null;

    // Final check immediately before atomic rename while holding the lock.
    assertSafeStandaloneTarget(targetPath, deps);
    if (deps.expectedSnapshot) {
      assertBinarySnapshotUnchanged(targetPath, deps.expectedSnapshot);
    }
    if (deps.beforeCommit) {
      try {
        deps.beforeCommit();
      } catch (err) {
        preCommitError = err;
        throw err;
      }
    }
    renameSync(tempPath, targetPath);
    tempCreated = false;
  } catch (error) {
    if (preCommitError !== null && error === preCommitError) throw error;
    if (error instanceof UpdateError) throw error;
    const detail = error instanceof Error ? error.message : "atomic replace failed";
    throw new UpdateError(
      "replace_failed",
      `Failed to replace ${targetPath}: ${detail}`,
    );
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close cleanup failure.
      }
    }
    if (tempCreated) {
      try {
        unlinkSync(tempPath);
      } catch {
        // Ignore temp file cleanup failure.
      }
    }
    releaseLock();
  }
}

async function readBoundedBytes(response: Response, maxBytes: number): Promise<Buffer> {
  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    const declared = Number(contentLengthHeader.trim());
    if (declared > maxBytes) {
      throw new UpdateError(
        "network_error",
        `Release response exceeded maximum allowed size of ${maxBytes} bytes.`,
      );
    }
  }

  if (response.body) {
    const reader = response.body.getReader();
    const chunks: Buffer[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          throw new UpdateError(
            "network_error",
            `Release response exceeded maximum allowed size of ${maxBytes} bytes.`,
          );
        }
        chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
      }
    } finally {
      reader.releaseLock();
    }
    return Buffer.concat(chunks, total);
  }

  const raw = Buffer.from(await response.arrayBuffer());
  if (raw.byteLength > maxBytes) {
    throw new UpdateError(
      "network_error",
      `Release response exceeded maximum allowed size of ${maxBytes} bytes.`,
    );
  }
  return raw;
}

async function fetchPinnedHttps(
  initialUrl: string,
  options: {
    readonly accept?: string;
    readonly userAgent: string;
    readonly timeoutMs: number;
    readonly maxBytes: number;
  },
  fetchImpl: UpdateFetch,
): Promise<{ readonly status: number; readonly bytes: Buffer; readonly finalUrl: string }> {
  let currentUrl = initialUrl;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs);
  try {
    for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
      let parsed: URL;
      try {
        parsed = new URL(currentUrl);
      } catch {
        throw new UpdateError("untrusted_release_url", "Release URL is invalid.");
      }
      if (!isAllowedReleaseUrl(parsed)) {
        throw new UpdateError(
          "untrusted_release_url",
          `Refusing to fetch release data from untrusted URL ${parsed.origin}${parsed.pathname}.`,
        );
      }
      const headers: Record<string, string> = {
        "User-Agent": options.userAgent,
      };
      if (options.accept && parsed.hostname.toLowerCase() === "api.github.com") {
        headers.Accept = options.accept;
      }

      let response: Response;
      try {
        response = await fetchImpl(currentUrl, {
          method: "GET",
          redirect: "manual",
          headers,
          signal: controller.signal,
        });
      } catch (error) {
        if (controller.signal.aborted) {
          throw new UpdateError(
            "network_error",
            `Timed out fetching ${parsed.hostname} after ${options.timeoutMs}ms.`,
          );
        }
        const detail = error instanceof Error ? error.message : "network error";
        throw new UpdateError("network_error", `Request to ${parsed.hostname} failed: ${detail}`);
      }

      if (
        response.status === 301 ||
        response.status === 302 ||
        response.status === 303 ||
        response.status === 307 ||
        response.status === 308
      ) {
        if (hop === MAX_REDIRECTS) {
          throw new UpdateError("network_error", "Too many redirects while fetching release data.");
        }
        const location = response.headers.get("location");
        if (!location) {
          throw new UpdateError("network_error", "Redirect response missing Location header.");
        }
        let nextUrl: URL;
        try {
          nextUrl = new URL(location, parsed);
        } catch {
          throw new UpdateError("untrusted_release_url", "Release redirect target is invalid.");
        }
        if (!isAllowedReleaseUrl(nextUrl)) {
          throw new UpdateError(
            "untrusted_release_url",
            `Refusing release redirect to untrusted URL ${nextUrl.origin}${nextUrl.pathname}.`,
          );
        }
        currentUrl = nextUrl.toString();
        continue;
      }

      const bytes = await readBoundedBytes(response, options.maxBytes);
      return { status: response.status, bytes, finalUrl: currentUrl };
    }
    throw new UpdateError("network_error", "Too many redirects while fetching release data.");
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchLatestReleaseVersion(
  deps: Pick<SelfUpdateDeps, "fetchImpl" | "apiTimeoutMs" | "currentVersion"> = {},
): Promise<string> {
  const fetchImpl = deps.fetchImpl ?? (globalThis.fetch as UpdateFetch);
  const timeoutMs = deps.apiTimeoutMs ?? DEFAULT_API_TIMEOUT_MS;
  const userAgent = `cswarm/${deps.currentVersion ?? CLI_BUILD_VERSION}`;

  const response = await fetchPinnedHttps(
    PINNED_GITHUB_API_LATEST_URL,
    {
      accept: "application/vnd.github+json",
      userAgent,
      timeoutMs,
      maxBytes: MAX_LATEST_JSON_BYTES,
    },
    fetchImpl,
  );

  if (response.status === 404) {
    throw new UpdateError(
      "release_not_found",
      `No published release was found in ${PINNED_RELEASE_REPO}.`,
    );
  }
  if (response.status < 200 || response.status >= 300) {
    const rateNote =
      response.status === 403 || response.status === 429
        ? " GitHub API rate limit may have been reached; pass --version <x.y.z> to install a specific release."
        : "";
    throw new UpdateError(
      "network_error",
      `Failed to check latest release from ${PINNED_RELEASE_REPO} (HTTP ${response.status}).${rateNote}`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(response.bytes.toString("utf8"));
  } catch {
    throw new UpdateError(
      "invalid_release_metadata",
      "GitHub releases API returned invalid JSON.",
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new UpdateError(
      "invalid_release_metadata",
      "GitHub releases API returned an unexpected payload.",
    );
  }
  const tagName = (parsed as Record<string, unknown>).tag_name;
  if (typeof tagName !== "string") {
    throw new UpdateError(
      "invalid_release_metadata",
      "GitHub releases API response did not include tag_name.",
    );
  }
  const match = GITHUB_TAG_SEMVER_RE.exec(tagName.trim());
  if (!match || !match[1]) {
    throw new UpdateError(
      "invalid_release_metadata",
      `Latest release tag "${tagName}" is not a valid semver version.`,
    );
  }
  return assertStrictSemver(match[1], "latest release version").raw;
}

function npmCommandName(platform: NodeJS.Platform): string {
  return platform === "win32" ? "npm.cmd" : "npm";
}

function sanitizedNpmEnv(
  npmPrefix: string,
  sourceEnv: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(sourceEnv)) {
    if (value === undefined) continue;
    if (/^npm_config_/i.test(key)) continue;
    out[key] = value;
  }
  out.npm_config_registry = PINNED_NPM_REGISTRY;
  out.npm_config_prefix = npmPrefix;
  return out;
}

interface VerifiedNpmPackageArtifact {
  readonly tarballBytes: Buffer;
  readonly integrity: string;
  readonly sha256: string;
}

async function fetchAndVerifyPinnedNpmPackage(
  targetVersion: string,
  deps: Pick<SelfUpdateDeps, "fetchImpl" | "apiTimeoutMs" | "downloadTimeoutMs" | "currentVersion">,
): Promise<VerifiedNpmPackageArtifact> {
  const parsed = assertStrictSemver(targetVersion, "--version");
  const fetchImpl = deps.fetchImpl ?? (globalThis.fetch as UpdateFetch);
  const apiTimeoutMs = deps.apiTimeoutMs ?? DEFAULT_API_TIMEOUT_MS;
  const downloadTimeoutMs = deps.downloadTimeoutMs ?? DEFAULT_DOWNLOAD_TIMEOUT_MS;
  const userAgent = `cswarm/${deps.currentVersion ?? CLI_BUILD_VERSION}`;

  const metadataUrl = `${PINNED_NPM_REGISTRY}/${PINNED_NPM_PACKAGE}/${parsed.raw}`;
  const expectedTarballUrl = `${PINNED_NPM_REGISTRY}/${PINNED_NPM_PACKAGE}/-/${PINNED_NPM_PACKAGE}-${parsed.raw}.tgz`;

  const [metaResp, keysResp] = await Promise.all([
    fetchPinnedHttps(
      metadataUrl,
      { userAgent, timeoutMs: apiTimeoutMs, maxBytes: MAX_LATEST_JSON_BYTES },
      fetchImpl,
    ),
    fetchPinnedHttps(
      PINNED_NPM_KEYS_URL,
      { userAgent, timeoutMs: apiTimeoutMs, maxBytes: MAX_LATEST_JSON_BYTES },
      fetchImpl,
    ),
  ]);

  if (metaResp.status === 404) {
    throw new UpdateError(
      "release_not_found",
      `Package ${PINNED_NPM_PACKAGE}@${parsed.raw} was not found on ${PINNED_NPM_REGISTRY} (HTTP 404).`,
    );
  }
  if (metaResp.status < 200 || metaResp.status >= 300) {
    throw new UpdateError(
      "network_error",
      `Failed to fetch npm package metadata for ${PINNED_NPM_PACKAGE}@${parsed.raw} (HTTP ${metaResp.status}).`,
    );
  }
  if (keysResp.status < 200 || keysResp.status >= 300) {
    throw new UpdateError(
      "provenance_verification_failed",
      `Failed to fetch npm registry signing keys from ${PINNED_NPM_REGISTRY} (HTTP ${keysResp.status}).`,
    );
  }

  let meta: Record<string, unknown>;
  let keysPayload: Record<string, unknown>;
  try {
    const rawMeta = JSON.parse(metaResp.bytes.toString("utf8"));
    const rawKeys = JSON.parse(keysResp.bytes.toString("utf8"));
    if (!rawMeta || typeof rawMeta !== "object" || Array.isArray(rawMeta)) {
      throw new Error("metadata payload is not an object");
    }
    if (!rawKeys || typeof rawKeys !== "object" || Array.isArray(rawKeys)) {
      throw new Error("keys payload is not an object");
    }
    meta = rawMeta as Record<string, unknown>;
    keysPayload = rawKeys as Record<string, unknown>;
  } catch {
    throw new UpdateError(
      "invalid_release_metadata",
      "npm registry returned invalid JSON metadata or signing keys.",
    );
  }

  if (meta.name !== PINNED_NPM_PACKAGE || meta.version !== parsed.raw) {
    throw new UpdateError(
      "invalid_release_metadata",
      `npm metadata mismatch (expected ${PINNED_NPM_PACKAGE}@${parsed.raw}).`,
    );
  }
  for (const depField of ["dependencies", "optionalDependencies", "peerDependencies"] as const) {
    const depsObj = meta[depField];
    if (depsObj !== undefined && depsObj !== null) {
      if (typeof depsObj !== "object" || Array.isArray(depsObj) || Object.keys(depsObj).length > 0) {
        throw new UpdateError(
          "provenance_verification_failed",
          `Refusing npm package ${PINNED_NPM_PACKAGE}@${parsed.raw}: unexpected ${depField} declared.`,
        );
      }
    }
  }

  const dist = meta.dist;
  if (!dist || typeof dist !== "object" || Array.isArray(dist)) {
    throw new UpdateError("invalid_release_metadata", "npm metadata is missing dist object.");
  }
  const distRec = dist as Record<string, unknown>;
  if (distRec.tarball !== expectedTarballUrl) {
    throw new UpdateError(
      "untrusted_release_url",
      `Refusing npm tarball outside pinned path ${expectedTarballUrl}.`,
    );
  }
  const integrity = distRec.integrity;
  if (typeof integrity !== "string" || !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(integrity)) {
    throw new UpdateError(
      "checksum_malformed",
      "npm metadata is missing a valid sha512 integrity digest.",
    );
  }
  const shasum = distRec.shasum;
  if (typeof shasum !== "string" || !/^[0-9a-f]{40}$/.test(shasum)) {
    throw new UpdateError(
      "checksum_malformed",
      "npm metadata is missing a valid sha1 shasum.",
    );
  }

  const signatures = Array.isArray(distRec.signatures) ? distRec.signatures : [];
  const keys = Array.isArray(keysPayload.keys) ? keysPayload.keys : [];
  const signedPayload = Buffer.from(`${PINNED_NPM_PACKAGE}@${parsed.raw}:${integrity}`, "utf8");
  const nowMs = Date.now();
  let verifiedSignature = false;
  for (const rawSig of signatures) {
    if (!rawSig || typeof rawSig !== "object" || Array.isArray(rawSig)) continue;
    const sigRec = rawSig as Record<string, unknown>;
    if (typeof sigRec.keyid !== "string" || typeof sigRec.sig !== "string") continue;
    const keyEntry = keys.find(
      (k): k is Record<string, unknown> =>
        Boolean(k && typeof k === "object" && !Array.isArray(k) && (k as Record<string, unknown>).keyid === sigRec.keyid),
    );
    if (!keyEntry || typeof keyEntry.key !== "string") continue;
    if (typeof keyEntry.expires === "string") {
      const expMs = Date.parse(keyEntry.expires);
      if (!Number.isFinite(expMs) || expMs <= nowMs) continue;
    }
    const keyDer = Buffer.from(keyEntry.key, "base64");
    const expectedKeyId = `SHA256:${createHash("sha256").update(keyDer).digest("base64").replace(/=+$/, "")}`;
    if (sigRec.keyid.replace(/=+$/, "") !== expectedKeyId) continue;
    const pem = `-----BEGIN PUBLIC KEY-----\n${keyEntry.key}\n-----END PUBLIC KEY-----`;
    try {
      if (verifySignature("sha256", signedPayload, pem, Buffer.from(sigRec.sig, "base64"))) {
        verifiedSignature = true;
        break;
      }
    } catch {
      continue;
    }
  }
  if (!verifiedSignature) {
    throw new UpdateError(
      "provenance_verification_failed",
      `Refusing npm package ${PINNED_NPM_PACKAGE}@${parsed.raw}: registry signature verification failed.`,
    );
  }

  const tarballResp = await fetchPinnedHttps(
    expectedTarballUrl,
    { userAgent, timeoutMs: downloadTimeoutMs, maxBytes: MAX_BINARY_BYTES },
    fetchImpl,
  );
  if (tarballResp.status < 200 || tarballResp.status >= 300) {
    throw new UpdateError(
      "network_error",
      `Failed to download npm tarball for ${PINNED_NPM_PACKAGE}@${parsed.raw} (HTTP ${tarballResp.status}).`,
    );
  }

  const actualSri = `sha512-${createHash("sha512").update(tarballResp.bytes).digest("base64")}`;
  const expectedSriBuf = Buffer.from(integrity, "utf8");
  const actualSriBuf = Buffer.from(actualSri, "utf8");
  if (expectedSriBuf.length !== actualSriBuf.length || !timingSafeEqual(expectedSriBuf, actualSriBuf)) {
    throw new UpdateError(
      "checksum_mismatch",
      `npm tarball integrity mismatch for ${PINNED_NPM_PACKAGE}@${parsed.raw}. Nothing was installed.`,
    );
  }

  const actualSha1 = createHash("sha1").update(tarballResp.bytes).digest("hex");
  const expectedSha1Buf = Buffer.from(shasum, "utf8");
  const actualSha1Buf = Buffer.from(actualSha1, "utf8");
  if (expectedSha1Buf.length !== actualSha1Buf.length || !timingSafeEqual(expectedSha1Buf, actualSha1Buf)) {
    throw new UpdateError(
      "checksum_mismatch",
      `npm tarball shasum mismatch for ${PINNED_NPM_PACKAGE}@${parsed.raw}. Nothing was installed.`,
    );
  }

  const sha256 = createHash("sha256").update(tarballResp.bytes).digest("hex");
  return { tarballBytes: tarballResp.bytes, integrity, sha256 };
}

async function runNpmGlobalUpdate(
  targetVersion: string,
  resolvedScriptPath: string,
  currentVersion: string,
  allowDowngrade: boolean,
  expectedSnapshot: InstalledBinarySnapshot | undefined,
  deps: Pick<
    SelfUpdateDeps,
    | "spawnSyncImpl"
    | "platform"
    | "npmTimeoutMs"
    | "fetchImpl"
    | "apiTimeoutMs"
    | "downloadTimeoutMs"
    | "currentVersion"
    | "lstatSyncImpl"
    | "readlinkSyncImpl"
    | "getuid"
    | "beforeCommit"
  >,
): Promise<{ readonly command: readonly string[]; readonly sha256: string }> {
  const parsed = assertStrictSemver(targetVersion, "--version");
  const platform = deps.platform ?? process.platform;
  const layout = resolveNpmInstallLayout(resolvedScriptPath, platform);
  assertSafeDirectoryChain(layout.nodeModulesDir, deps);
  assertSafeDirectoryChain(layout.packageDir, deps);

  const artifact = await fetchAndVerifyPinnedNpmPackage(parsed.raw, deps);
  const spawnFn = deps.spawnSyncImpl ?? spawnSync;
  const timeoutMs = deps.npmTimeoutMs ?? DEFAULT_NPM_TIMEOUT_MS;
  const npmBin = npmCommandName(platform);

  const stageDir = mkdtempSync(join(tmpdir(), "cswarm-npm-update-"));
  chmodSync(stageDir, 0o700);
  const tarballPath = join(stageDir, `${PINNED_NPM_PACKAGE}-${parsed.raw}.tgz`);
  const userNpmrcPath = join(stageDir, "user.npmrc");
  const globalNpmrcPath = join(stageDir, "global.npmrc");
  const releaseLock = acquireExclusiveUpdateLock(layout.nodeModulesDir);
  try {
    assertSafeDirectoryChain(layout.nodeModulesDir, deps);
    assertSafeDirectoryChain(layout.packageDir, deps);
    if (expectedSnapshot) {
      assertBinarySnapshotUnchanged(resolvedScriptPath, expectedSnapshot);
    }
    if (deps.lstatSyncImpl === undefined) {
      const beforeMeta = readInstalledNpmPackageMetadata(layout.packageDir);
      assertInstalledVersionMatchesBaseline({
        installedVersion: beforeMeta?.version ?? null,
        currentVersion,
        targetVersion: parsed.raw,
        allowDowngrade,
        targetLabel: layout.packageDir,
      });
    }

    const pinnedNpmrc = `registry=${PINNED_NPM_REGISTRY}\nignore-scripts=true\n`;
    writeFileSync(tarballPath, artifact.tarballBytes, { mode: 0o600 });
    writeFileSync(userNpmrcPath, pinnedNpmrc, { mode: 0o600 });
    writeFileSync(globalNpmrcPath, pinnedNpmrc, { mode: 0o600 });

    const argv = [
      "install",
      "-g",
      `--prefix=${layout.npmPrefix}`,
      `--registry=${PINNED_NPM_REGISTRY}`,
      `--userconfig=${userNpmrcPath}`,
      `--globalconfig=${globalNpmrcPath}`,
      "--ignore-scripts",
      "--offline",
      tarballPath,
    ] as const;

    // Final pre-commit authority/policy fence inside the exclusive lock immediately before npm dispatch.
    deps.beforeCommit?.();

    const result = spawnFn(npmBin, [...argv], {
      encoding: "utf8",
      shell: false,
      timeout: timeoutMs,
      env: sanitizedNpmEnv(layout.npmPrefix),
    });

    if (result.error) {
      throw new UpdateError(
        "npm_install_failed",
        `Failed to run ${npmBin} install -g ${PINNED_NPM_PACKAGE}@${parsed.raw}: ${result.error.message}`,
      );
    }
    if (result.status !== 0) {
      const stderr = (result.stderr ?? "").trim();
      const stdout = (result.stdout ?? "").trim();
      const detail = (stderr || stdout).slice(0, 400);
      throw new UpdateError(
        "npm_install_failed",
        `${npmBin} install -g ${PINNED_NPM_PACKAGE}@${parsed.raw} exited with status ${result.status ?? "unknown"}${detail ? `: ${detail}` : ""}`,
      );
    }

    // Verify the exact invoked prefix now contains the requested package version.
    if (deps.lstatSyncImpl === undefined) {
      assertSafeDirectoryChain(layout.nodeModulesDir, deps);
      assertSafeDirectoryChain(layout.packageDir, deps);
      const afterMeta = readInstalledNpmPackageMetadata(layout.packageDir);
      if (!afterMeta || afterMeta.version !== parsed.raw) {
        throw new UpdateError(
          "npm_install_failed",
          `npm install exited 0, but ${layout.packageDir} reports version ${afterMeta?.version ?? "missing"} instead of ${parsed.raw}.`,
        );
      }
      const verifyBin = afterMeta.binPath ?? resolvedScriptPath;
      let binStat: Stats;
      try {
        binStat = lstatSync(verifyBin);
      } catch {
        throw new UpdateError(
          "npm_install_failed",
          `npm install exited 0, but expected executable ${verifyBin} is missing in prefix ${layout.npmPrefix}.`,
        );
      }
      if (binStat.isSymbolicLink() || !binStat.isFile()) {
        throw new UpdateError(
          "npm_install_failed",
          `npm install produced an invalid executable entry at ${verifyBin}.`,
        );
      }
    }

    return { command: [npmBin, ...argv], sha256: artifact.sha256 };
  } finally {
    releaseLock();
    rmSync(stageDir, { recursive: true, force: true });
  }
}

async function runStandaloneUpdate(
  targetVersion: string,
  targetPath: string,
  currentVersion: string,
  allowDowngrade: boolean,
  expectedSnapshot: InstalledBinarySnapshot | undefined,
  deps: Pick<
    SelfUpdateDeps,
    "fetchImpl" | "apiTimeoutMs" | "downloadTimeoutMs" | "currentVersion" | "lstatSyncImpl" | "readlinkSyncImpl" | "getuid" | "beforeCommit"
  >,
): Promise<string> {
  const fetchImpl = deps.fetchImpl ?? (globalThis.fetch as UpdateFetch);
  const apiTimeoutMs = deps.apiTimeoutMs ?? DEFAULT_API_TIMEOUT_MS;
  const downloadTimeoutMs = deps.downloadTimeoutMs ?? DEFAULT_DOWNLOAD_TIMEOUT_MS;
  const userAgent = `cswarm/${deps.currentVersion ?? CLI_BUILD_VERSION}`;
  const { tag, checksumUrl, binaryUrl } = buildReleaseAssetUrls(targetVersion);

  const checksumResponse = await fetchPinnedHttps(
    checksumUrl,
    { userAgent, timeoutMs: apiTimeoutMs, maxBytes: MAX_CHECKSUM_BYTES },
    fetchImpl,
  );
  if (checksumResponse.status === 404) {
    throw new UpdateError(
      "release_not_found",
      `Release ${tag} checksum asset was not found in ${PINNED_RELEASE_REPO} (HTTP 404).`,
    );
  }
  if (checksumResponse.status < 200 || checksumResponse.status >= 300) {
    throw new UpdateError(
      "network_error",
      `Could not download release checksum for ${tag} (HTTP ${checksumResponse.status}). Nothing was installed.`,
    );
  }
  const expectedSha256 = parseSha256Checksum(checksumResponse.bytes.toString("utf8"));

  const binaryResponse = await fetchPinnedHttps(
    binaryUrl,
    { userAgent, timeoutMs: downloadTimeoutMs, maxBytes: MAX_BINARY_BYTES },
    fetchImpl,
  );
  if (binaryResponse.status === 404) {
    throw new UpdateError(
      "release_not_found",
      `Release ${tag} binary asset was not found in ${PINNED_RELEASE_REPO} (HTTP 404).`,
    );
  }
  if (binaryResponse.status < 200 || binaryResponse.status >= 300) {
    throw new UpdateError(
      "network_error",
      `Could not download release binary for ${tag} (HTTP ${binaryResponse.status}). Nothing was installed.`,
    );
  }

  const verifiedSha256 = verifySha256Digest(binaryResponse.bytes, expectedSha256);

  if (
    binaryResponse.bytes.length < NODE_SHEBANG_PREFIX.length ||
    !binaryResponse.bytes.subarray(0, NODE_SHEBANG_PREFIX.length).equals(NODE_SHEBANG_PREFIX)
  ) {
    throw new UpdateError(
      "invalid_binary",
      `Downloaded cswarm ${tag} asset is missing the expected Node.js shebang. Nothing was installed.`,
    );
  }

  replaceStandaloneBinaryAtomically(targetPath, binaryResponse.bytes, {
    lstatSyncImpl: deps.lstatSyncImpl,
    readlinkSyncImpl: deps.readlinkSyncImpl,
    getuid: deps.getuid,
    beforeCommit: deps.beforeCommit,
    expectedSnapshot,
    versionGuard: {
      currentVersion,
      targetVersion,
      allowDowngrade,
    },
  });
  return verifiedSha256;
}

export async function runSelfUpdate(
  options: SelfUpdateOptions = {},
  deps: SelfUpdateDeps = {},
): Promise<SelfUpdateResult> {
  const checkOnly = options.check === true;
  const allowDowngrade = options.allowDowngrade === true;
  const explicitVersion =
    options.version !== undefined ? assertStrictSemver(options.version, "--version").raw : undefined;

  const currentVersionRaw = deps.currentVersion ?? CLI_BUILD_VERSION;
  const currentParsed = parseStrictSemver(currentVersionRaw);
  if (currentParsed === null) {
    throw new UpdateError(
      "invalid_current_version",
      `Current cswarm version "${currentVersionRaw}" is not a valid semver string.`,
    );
  }
  const currentVersion = currentParsed.raw;

  if (
    explicitVersion !== undefined &&
    compareSemver(explicitVersion, currentVersion) < 0 &&
    !allowDowngrade
  ) {
    throw new UpdateError(
      "downgrade_refused",
      `Refusing to downgrade cswarm from ${currentVersion} to ${explicitVersion}. Pass --allow-downgrade to permit downgrading.`,
    );
  }

  const scriptPath = deps.execScriptPath ?? process.argv[1] ?? "";
  const install = detectInstallKind(scriptPath, {
    lstatSyncImpl: deps.lstatSyncImpl,
    realpathSyncImpl: deps.realpathSyncImpl,
    existsSyncImpl: deps.existsSyncImpl,
  });

  let initialSnapshot: InstalledBinarySnapshot | undefined;
  let preflightInstalledVersion: string | null | undefined;
  if (!checkOnly) {
    if (install.kind === "dev") {
      throw new UpdateError(
        "dev_checkout_refused",
        `Refusing to self-update a development checkout (${install.resolvedPath}). Pull and rebuild from git instead.`,
      );
    }
    if (install.kind === "standalone") {
      assertSafeStandaloneTarget(install.targetPath, {
        lstatSyncImpl: deps.lstatSyncImpl,
        readlinkSyncImpl: deps.readlinkSyncImpl,
        getuid: deps.getuid,
      });
      if (deps.lstatSyncImpl === undefined) {
        initialSnapshot = captureInstalledBinarySnapshot(install.targetPath);
        preflightInstalledVersion = probeInstalledStandaloneVersion(install.targetPath);
        assertBinarySnapshotUnchanged(install.targetPath, initialSnapshot);
      }
    } else if (install.kind === "npm" && deps.lstatSyncImpl === undefined) {
      const platform = deps.platform ?? process.platform;
      const layout = resolveNpmInstallLayout(install.resolvedPath, platform);
      assertSafeDirectoryChain(layout.nodeModulesDir, deps);
      assertSafeDirectoryChain(layout.packageDir, deps);
      initialSnapshot = captureInstalledBinarySnapshot(install.resolvedPath);
      preflightInstalledVersion = readInstalledNpmPackageMetadata(layout.packageDir)?.version ?? null;
    }
  }

  const targetVersion =
    explicitVersion ??
    (await fetchLatestReleaseVersion({
      fetchImpl: deps.fetchImpl,
      apiTimeoutMs: deps.apiTimeoutMs,
      currentVersion,
    }));

  if (!checkOnly && preflightInstalledVersion !== undefined) {
    assertInstalledVersionMatchesBaseline({
      installedVersion: preflightInstalledVersion,
      currentVersion,
      targetVersion,
      allowDowngrade,
      targetLabel: install.kind === "npm" ? install.resolvedPath : install.targetPath,
    });
  }

  const cmp = compareSemver(targetVersion, currentVersion);
  if (cmp === 0) {
    return {
      ok: true,
      status: "up_to_date",
      current_version: currentVersion,
      target_version: targetVersion,
      update_available: false,
      updated: false,
      install_kind: install.kind,
      source_repo: PINNED_RELEASE_REPO,
      source_package: PINNED_NPM_PACKAGE,
      target_path: install.targetPath,
    };
  }

  if (cmp < 0 && !allowDowngrade) {
    if (checkOnly && explicitVersion === undefined) {
      return {
        ok: true,
        status: "up_to_date",
        current_version: currentVersion,
        target_version: targetVersion,
        update_available: false,
        updated: false,
        install_kind: install.kind,
        source_repo: PINNED_RELEASE_REPO,
        source_package: PINNED_NPM_PACKAGE,
        target_path: install.targetPath,
      };
    }
    throw new UpdateError(
      "downgrade_refused",
      `Refusing to downgrade cswarm from ${currentVersion} to ${targetVersion}. Pass --allow-downgrade to permit downgrading.`,
    );
  }

  if (checkOnly) {
    return {
      ok: true,
      status: cmp < 0 ? "downgrade_available" : "update_available",
      current_version: currentVersion,
      target_version: targetVersion,
      update_available: true,
      updated: false,
      install_kind: install.kind,
      source_repo: PINNED_RELEASE_REPO,
      source_package: PINNED_NPM_PACKAGE,
      target_path: install.targetPath,
    };
  }

  if (install.kind === "npm") {
    const npmResult = await runNpmGlobalUpdate(
      targetVersion,
      install.resolvedPath,
      currentVersion,
      allowDowngrade,
      initialSnapshot,
      {
        spawnSyncImpl: deps.spawnSyncImpl,
        platform: deps.platform,
        npmTimeoutMs: deps.npmTimeoutMs,
        fetchImpl: deps.fetchImpl,
        apiTimeoutMs: deps.apiTimeoutMs,
        downloadTimeoutMs: deps.downloadTimeoutMs,
        currentVersion,
        lstatSyncImpl: deps.lstatSyncImpl,
        readlinkSyncImpl: deps.readlinkSyncImpl,
        getuid: deps.getuid,
        beforeCommit: deps.beforeCommit,
      },
    );
    return {
      ok: true,
      status: "updated",
      current_version: currentVersion,
      target_version: targetVersion,
      update_available: true,
      updated: true,
      install_kind: install.kind,
      source_repo: PINNED_RELEASE_REPO,
      source_package: PINNED_NPM_PACKAGE,
      target_path: install.targetPath,
      sha256: npmResult.sha256,
      command: npmResult.command,
    };
  }

  const sha256 = await runStandaloneUpdate(
    targetVersion,
    install.targetPath,
    currentVersion,
    allowDowngrade,
    initialSnapshot,
    {
      fetchImpl: deps.fetchImpl,
      apiTimeoutMs: deps.apiTimeoutMs,
      downloadTimeoutMs: deps.downloadTimeoutMs,
      currentVersion,
      lstatSyncImpl: deps.lstatSyncImpl,
      readlinkSyncImpl: deps.readlinkSyncImpl,
      getuid: deps.getuid,
      beforeCommit: deps.beforeCommit,
    },
  );

  return {
    ok: true,
    status: "updated",
    current_version: currentVersion,
    target_version: targetVersion,
    update_available: true,
    updated: true,
    install_kind: install.kind,
    source_repo: PINNED_RELEASE_REPO,
    source_package: PINNED_NPM_PACKAGE,
    target_path: install.targetPath,
    sha256,
  };
}

export function formatUpdateResult(result: SelfUpdateResult): string {
  if (result.status === "up_to_date") {
    if (compareSemver(result.target_version, result.current_version) < 0) {
      return `cswarm ${result.current_version} is newer than latest published release ${result.target_version}.`;
    }
    return `cswarm ${result.current_version} is already up to date.`;
  }
  if (result.status === "update_available") {
    return `Update available: cswarm ${result.current_version} -> ${result.target_version} (${result.install_kind}, source ${result.source_repo}). Run cswarm update to install.`;
  }
  if (result.status === "downgrade_available") {
    return `Downgrade selected: cswarm ${result.current_version} -> ${result.target_version} (${result.install_kind}, source ${result.source_repo}). Run cswarm update --version ${result.target_version} --allow-downgrade to install.`;
  }
  if (result.install_kind === "npm") {
    return `Updated cswarm ${result.current_version} -> ${result.target_version} via npm (${result.source_package}@${result.target_version}).`;
  }
  return `Updated cswarm ${result.current_version} -> ${result.target_version} at ${result.target_path} (sha256 ${result.sha256 ?? "verified"}).`;
}
