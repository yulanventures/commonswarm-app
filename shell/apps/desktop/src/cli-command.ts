/**
 * Desktop-managed `cswarm` CLI-in-PATH installer, uninstaller, and shell profile helper.
 *
 * Security invariants:
 * - `supported` is true only when a verified bundled `cswarm` executable exists in Desktop
 *   resources (or an explicit test override), is a regular non-symlink file owned by the
 *   current user or root, is neither group- nor world-writable (`(mode & 0o022) === 0`),
 *   and passes SHA-256 verification against `cli-artifact-manifest.json` when packaged.
 * - Installs ONLY into `~/.local/bin/cswarm` or `~/bin/cswarm` after validating the full
 *   canonical ancestry chain from `/` down to `~` and the target directory.
 * - Writes a `0755` wrapper script marked with `CSWARM_LAUNCHER_MARKER`; never overwrites
 *   a foreign `cswarm` file, reports `shadowedBy` if another `cswarm` runs first on PATH,
 *   and refuses `uninstall` on any foreign binary.
 * - `addToPath` edits ONLY the user's own login shell profile on explicit IPC invocation,
 *   refuses symlinked/non-owned/group- or world-writable directories and rc files, rejects
 *   when already on PATH, and adds at most one clearly marked block idempotently.
 */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  accessSync,
  closeSync,
  constants as fsConstants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmdirSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { homedir, userInfo } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import type { DesktopCliCommandState } from "../../../packages/upstream-orchestration/src/generated/contracts/ipc.ts";
import { DesktopIpcSecurityError } from "./ipc-guard.ts";

export const CSWARM_LAUNCHER_MARKER = "Written by CommonSwarm Desktop: runs the bundled cswarm CLI.";
export const CSWARM_PATH_MARKER = "# Added by CommonSwarm Desktop";
export const CLI_ARTIFACT_MANIFEST_FILENAME = "cli-artifact-manifest.json";

const MAX_ANCESTOR_SYMLINK_HOPS = 16;
const MAX_LAUNCHER_BYTES = 16 * 1024;
const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_BUNDLED_CLI_BYTES = 64 * 1024 * 1024;
const MAX_PROFILE_BYTES = 1024 * 1024;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SAFE_PATH_SEGMENT_RE = /^[\w./-]+$/;
const NODE_SHEBANG_PREFIX = Buffer.from("#!/usr/bin/env node", "utf8");

export class DesktopCliCommandError extends DesktopIpcSecurityError {
  constructor(code: string, message: string, status?: number) {
    super(code, message, status);
    this.name = "DesktopCliCommandError";
  }
}

export interface CliCommandStatLike {
  readonly uid: number;
  readonly mode: number;
  readonly size: number;
  isSymbolicLink(): boolean;
  isDirectory(): boolean;
  isFile(): boolean;
}

export interface DesktopCliCommandPort {
  getState(): Promise<DesktopCliCommandState>;
  install(): Promise<DesktopCliCommandState>;
  uninstall(): Promise<DesktopCliCommandState>;
  addToPath(): Promise<DesktopCliCommandState>;
}

export interface DesktopCliCommandOptions {
  readonly cliDir?: string | null;
  readonly bundledCliPath?: string | null;
  readonly isPackaged?: boolean;
  readonly platform?: NodeJS.Platform;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
  readonly getuid?: () => number;
  readonly getLoginShell?: () => string | undefined;
  readonly lstatFn?: (path: string) => CliCommandStatLike;
  readonly readlinkFn?: (path: string) => string;
  readonly accessFn?: (path: string, mode: number) => void;
  readonly onLockAcquiredFn?: (lockPath: string) => void | Promise<void>;
  readonly beforeCommitReplaceFn?: (targetPath: string) => void;
  readonly afterQuarantineFn?: (targetPath: string) => void;
  readonly beforeRestoreDisplacedFn?: (targetPath: string, quarantinedPath: string) => void;
  readonly beforeUnlinkFn?: (targetPath: string) => void;
}

interface VerifiedBundledCli {
  readonly canonicalDir: string;
  readonly canonicalPath: string;
  readonly sha256: string;
}

interface ShellProfileSetup {
  readonly displayFile: string;
  readonly targetPath: string;
  readonly parentBaseDir: string;
  readonly parentDirsToCreate: readonly string[];
  readonly line: string;
}

function shellQuote(value: string): string {
  return `'${value.replaceAll("'", `'"'"'`)}'`;
}

function stripTrailingSlashes(value: string): string {
  if (value === "/") return "/";
  return value.replace(/\/+$/, "");
}

type ParsedPathEntry =
  | { readonly kind: "dir"; readonly path: string }
  | { readonly kind: "ambiguous"; readonly label: string };

function parsePathEntries(rawPath: string | undefined): ParsedPathEntry[] {
  if (typeof rawPath !== "string" || rawPath.length === 0) return [];
  return rawPath.split(":").map((entry) => {
    if (entry.length === 0) {
      return { kind: "ambiguous", label: "<empty PATH entry>" };
    }
    if (CONTROL_CHARS_RE.test(entry) || !isAbsolute(entry)) {
      return { kind: "ambiguous", label: entry };
    }
    return { kind: "dir", path: entry };
  });
}

function readRegularFileNoFollow(
  filePath: string,
  maxBytes: number,
  uid: number,
  options: {
    readonly allowRootOwner: boolean;
    readonly checkFdUid: boolean;
    readonly label: string;
  },
): Buffer {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(filePath, flags);
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new DesktopCliCommandError("invalid_file", `${options.label} must be a regular file.`, 403);
    }
    if (options.checkFdUid) {
      const ownerOk = options.allowRootOwner ? (st.uid === uid || st.uid === 0) : st.uid === uid;
      if (!ownerOk) {
        throw new DesktopCliCommandError("untrusted_owner", `${options.label} is not owned by a trusted user.`, 403);
      }
    }
    if ((st.mode & 0o022) !== 0) {
      throw new DesktopCliCommandError("insecure_mode", `${options.label} must not be group- or world-writable.`, 403);
    }
    if (st.size > maxBytes) {
      throw new DesktopCliCommandError("file_too_large", `${options.label} exceeds size limit.`, 400);
    }
    return readFileSync(fd);
  } catch (err) {
    if (err instanceof DesktopCliCommandError) throw err;
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ELOOP") {
      throw new DesktopCliCommandError("symlink_refused", `${options.label} must not be a symlink.`, 403);
    }
    throw err;
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }
}

export function renderCswarmLauncherScript(canonicalCliPath: string): string {
  if (!isAbsolute(canonicalCliPath) || CONTROL_CHARS_RE.test(canonicalCliPath)) {
    throw new DesktopCliCommandError("invalid_cli_path", "Bundled cswarm path must be a clean absolute path.", 400);
  }
  return [
    "#!/bin/sh",
    `# ${CSWARM_LAUNCHER_MARKER}`,
    "set -eu",
    `target=${shellQuote(canonicalCliPath)}`,
    'if [ ! -x "$target" ]; then',
    '  echo "CommonSwarm Desktop has moved or been removed. Open CommonSwarm to update the cswarm command." >&2',
    "  exit 127",
    "fi",
    'exec "$target" "$@"',
    "",
  ].join("\n");
}

function parseOurLauncherTarget(content: string): { readonly isOurs: true; readonly target: string } | { readonly isOurs: false } {
  const prefix = `#!/bin/sh\n# ${CSWARM_LAUNCHER_MARKER}\n`;
  if (!content.startsWith(prefix)) {
    return { isOurs: false };
  }
  const match = content.match(/^target='((?:[^']|'"'"')*)'$/m);
  if (!match) {
    return { isOurs: false };
  }
  const unquoted = match[1]!.replaceAll(`'"'"'`, "'");
  if (!isAbsolute(unquoted) || CONTROL_CHARS_RE.test(unquoted)) {
    return { isOurs: false };
  }
  let expected: string;
  try {
    expected = renderCswarmLauncherScript(unquoted);
  } catch {
    return { isOurs: false };
  }
  return content === expected ? { isOurs: true, target: unquoted } : { isOurs: false };
}

export class DesktopCliCommandManager implements DesktopCliCommandPort {
  private readonly options: DesktopCliCommandOptions;
  private mutationQueue: Promise<unknown> = Promise.resolve();

  constructor(options: DesktopCliCommandOptions = {}) {
    this.options = options;
  }

  private get platform(): NodeJS.Platform {
    return this.options.platform ?? process.platform;
  }

  private get env(): Readonly<Record<string, string | undefined>> {
    return this.options.env ?? process.env;
  }

  private get uid(): number {
    if (typeof this.options.getuid === "function") {
      return this.options.getuid();
    }
    if (typeof process.getuid === "function") {
      return process.getuid();
    }
    throw new DesktopCliCommandError("unsupported_platform", "POSIX user identity is unavailable.", 400);
  }

  private get lstat(): (path: string) => CliCommandStatLike {
    return this.options.lstatFn ?? lstatSync;
  }

  private get readlink(): (path: string) => string {
    return this.options.readlinkFn ?? readlinkSync;
  }

  private get access(): (path: string, mode: number) => void {
    return this.options.accessFn ?? accessSync;
  }

  private get checkFdUid(): boolean {
    return this.options.lstatFn === undefined;
  }

  private get rawHome(): string {
    const candidate = this.options.homeDir ?? this.env.HOME ?? homedir();
    return stripTrailingSlashes(candidate);
  }

  private enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.mutationQueue.then(fn, fn);
    this.mutationQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private verifyTrustedDirectoryChain(
    rawDir: string,
    label: string,
    options: { readonly requireCurrentUserOwner: boolean },
  ): string {
    if (!isAbsolute(rawDir) || CONTROL_CHARS_RE.test(rawDir)) {
      throw new DesktopCliCommandError("invalid_path", `${label} must be a clean absolute path.`, 400);
    }
    const rawSegments = rawDir.split("/").filter((seg) => seg.length > 0 && seg !== ".");
    if (rawSegments.length < 1 || rawSegments.some((seg) => seg === "..")) {
      throw new DesktopCliCommandError("invalid_path", `${label} must not contain traversal segments.`, 400);
    }
    const uid = this.uid;
    const rootStat = this.lstat("/");
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory() || rootStat.uid !== 0 || (rootStat.mode & 0o022) !== 0) {
      throw new DesktopCliCommandError("untrusted_owner", `Filesystem root failed ancestry trust check for ${label}.`, 403);
    }

    let remaining = [...rawSegments];
    let currentPath = "/";
    let symlinkHops = 0;

    while (remaining.length > 0) {
      const segment = remaining.shift()!;
      const isFinal = remaining.length === 0;
      const nextPath = currentPath === "/" ? `/${segment}` : join(currentPath, segment);
      let st: CliCommandStatLike;
      try {
        st = this.lstat(nextPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
          throw new DesktopCliCommandError("missing_directory", `${label} directory does not exist.`, 404);
        }
        throw err;
      }

      if (st.isSymbolicLink()) {
        if (isFinal) {
          throw new DesktopCliCommandError("symlink_refused", `${label} must not be a symlink.`, 403);
        }
        if (st.uid !== 0) {
          throw new DesktopCliCommandError("symlink_refused", `${label} ancestor symlink must be root-owned.`, 403);
        }
        symlinkHops += 1;
        if (symlinkHops > MAX_ANCESTOR_SYMLINK_HOPS) {
          throw new DesktopCliCommandError("symlink_refused", `${label} exceeded ancestor symlink hop limit.`, 403);
        }
        const target = this.readlink(nextPath);
        if (!target || CONTROL_CHARS_RE.test(target)) {
          throw new DesktopCliCommandError("symlink_refused", `Invalid ancestor symlink target for ${label}.`, 403);
        }
        const resolvedAncestor = isAbsolute(target) ? resolve(target) : resolve(currentPath, target);
        const resolvedSegments = resolvedAncestor.split("/").filter((seg) => seg.length > 0 && seg !== ".");
        if (resolvedSegments.some((seg) => seg === "..")) {
          throw new DesktopCliCommandError("invalid_path", `Invalid symlink resolution for ${label}.`, 403);
        }
        remaining = [...resolvedSegments, ...remaining];
        currentPath = "/";
        continue;
      }

      if (!st.isDirectory()) {
        throw new DesktopCliCommandError("invalid_directory", `${label} ancestor must be a directory.`, 403);
      }

      if (isFinal && options.requireCurrentUserOwner) {
        if (st.uid !== uid) {
          throw new DesktopCliCommandError("untrusted_owner", `${label} must be owned by the current user.`, 403);
        }
        if ((st.mode & 0o022) !== 0) {
          throw new DesktopCliCommandError("insecure_mode", `${label} must not be group- or world-writable.`, 403);
        }
      } else {
        if (st.uid !== 0 && st.uid !== uid) {
          throw new DesktopCliCommandError("untrusted_owner", `${label} ancestor must be owned by root or current user.`, 403);
        }
        if ((st.mode & 0o022) !== 0) {
          const isRootStickyHigher = !isFinal && st.uid === 0 && (st.mode & 0o1000) !== 0;
          if (!isRootStickyHigher) {
            throw new DesktopCliCommandError("insecure_mode", `${label} must not be group- or world-writable.`, 403);
          }
        }
      }

      currentPath = nextPath;
    }

    return currentPath;
  }

  private verifyTrustedSubdirChain(
    canonicalBase: string,
    subSegments: readonly string[],
    label: string,
    createIfMissing: boolean,
  ): string | null {
    const uid = this.uid;
    let current = canonicalBase;
    for (const seg of subSegments) {
      if (!seg || seg === "." || seg === ".." || CONTROL_CHARS_RE.test(seg) || seg.includes("/")) {
        throw new DesktopCliCommandError("invalid_path", `Unsafe subdirectory segment for ${label}.`, 400);
      }
      const next = join(current, seg);
      let st: CliCommandStatLike | null = null;
      try {
        st = this.lstat(next);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") throw err;
      }
      if (st === null) {
        if (!createIfMissing) return null;
        mkdirSync(next, { mode: 0o755 });
        st = this.lstat(next);
      }
      if (st.isSymbolicLink()) {
        throw new DesktopCliCommandError("symlink_refused", `${label} directory must not be a symlink.`, 403);
      }
      if (!st.isDirectory()) {
        throw new DesktopCliCommandError("invalid_directory", `${label} path must be a directory.`, 403);
      }
      if (st.uid !== uid) {
        throw new DesktopCliCommandError("untrusted_owner", `${label} directory must be owned by the current user.`, 403);
      }
      if ((st.mode & 0o022) !== 0) {
        throw new DesktopCliCommandError("insecure_mode", `${label} directory must not be group- or world-writable.`, 403);
      }
      current = next;
    }
    return current;
  }

  private verifyBundledCli(): VerifiedBundledCli | null {
    if (this.platform === "win32") return null;

    const rawCliDir = typeof this.options.cliDir === "string" ? this.options.cliDir.trim() : "";
    const rawCliPath = typeof this.options.bundledCliPath === "string" ? this.options.bundledCliPath.trim() : "";
    if (!rawCliDir && !rawCliPath) return null;

    const targetDir = rawCliDir || dirname(rawCliPath);
    const cliBasename = rawCliDir ? "cswarm" : basename(rawCliPath);
    if (cliBasename !== "cswarm") return null;

    const uid = this.uid;
    let canonicalDir: string;
    try {
      canonicalDir = this.verifyTrustedDirectoryChain(targetDir, "Bundled CLI directory", {
        requireCurrentUserOwner: false,
      });
    } catch {
      return null;
    }

    const canonicalPath = join(canonicalDir, cliBasename);
    let cliStat: CliCommandStatLike;
    try {
      cliStat = this.lstat(canonicalPath);
    } catch {
      return null;
    }
    if (cliStat.isSymbolicLink() || !cliStat.isFile()) return null;
    if (cliStat.uid !== 0 && cliStat.uid !== uid) return null;
    if ((cliStat.mode & 0o022) !== 0) return null;
    if (cliStat.size <= 0 || cliStat.size > MAX_BUNDLED_CLI_BYTES) return null;

    try {
      this.access(canonicalPath, fsConstants.X_OK);
    } catch {
      return null;
    }

    let cliBytes: Buffer;
    try {
      cliBytes = readRegularFileNoFollow(canonicalPath, MAX_BUNDLED_CLI_BYTES, uid, {
        allowRootOwner: true,
        checkFdUid: this.checkFdUid,
        label: "Bundled cswarm executable",
      });
    } catch {
      return null;
    }

    if (
      cliBytes.length < NODE_SHEBANG_PREFIX.length ||
      !cliBytes.subarray(0, NODE_SHEBANG_PREFIX.length).equals(NODE_SHEBANG_PREFIX)
    ) {
      return null;
    }

    const actualSha = createHash("sha256").update(cliBytes).digest("hex");
    const manifestPath = join(canonicalDir, CLI_ARTIFACT_MANIFEST_FILENAME);
    let manifestStat: CliCommandStatLike | null = null;
    try {
      manifestStat = this.lstat(manifestPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") return null;
    }

    const requireManifest = this.options.isPackaged === true || (rawCliDir.length > 0 && rawCliPath.length === 0);
    if (manifestStat === null) {
      if (requireManifest) return null;
      return { canonicalDir, canonicalPath, sha256: actualSha };
    }

    if (manifestStat.isSymbolicLink() || !manifestStat.isFile()) return null;
    if (manifestStat.uid !== 0 && manifestStat.uid !== uid) return null;
    if ((manifestStat.mode & 0o022) !== 0) return null;

    let manifestRaw: unknown;
    try {
      const buf = readRegularFileNoFollow(manifestPath, MAX_MANIFEST_BYTES, uid, {
        allowRootOwner: true,
        checkFdUid: this.checkFdUid,
        label: "Bundled CLI manifest",
      });
      manifestRaw = JSON.parse(buf.toString("utf8"));
    } catch {
      return null;
    }

    if (!manifestRaw || typeof manifestRaw !== "object" || Array.isArray(manifestRaw)) return null;
    const manifest = manifestRaw as Record<string, unknown>;
    if (manifest.schemaVersion !== 1) return null;
    const files = manifest.files;
    if (!files || typeof files !== "object" || Array.isArray(files)) return null;
    const expectedSha = (files as Record<string, unknown>).cswarm;
    if (typeof expectedSha !== "string" || !SHA256_HEX_RE.test(expectedSha)) return null;
    if (typeof manifest.sha256 === "string" && manifest.sha256 !== expectedSha) return null;

    if (!timingSafeEqual(Buffer.from(actualSha, "utf8"), Buffer.from(expectedSha, "utf8"))) {
      return null;
    }

    return { canonicalDir, canonicalPath, sha256: actualSha };
  }

  private inspectCandidateFile(
    candidatePath: string,
  ):
    | { readonly kind: "missing" }
    | {
        readonly kind: "ours";
        readonly target: string;
        readonly dev: number;
        readonly ino: number;
        readonly size: number;
        readonly mtimeMs: number;
      }
    | { readonly kind: "foreign" } {
    const uid = this.uid;
    let st: CliCommandStatLike;
    try {
      st = this.lstat(candidatePath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        return { kind: "missing" };
      }
      return { kind: "foreign" };
    }
    if (st.isSymbolicLink() || !st.isFile()) return { kind: "foreign" };
    if (st.uid !== uid || (st.mode & 0o022) !== 0) return { kind: "foreign" };
    if (st.size > MAX_LAUNCHER_BYTES) return { kind: "foreign" };

    const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
    let fd: number | null = null;
    try {
      fd = openSync(candidatePath, flags);
      const fdStat = fstatSync(fd);
      if (!fdStat.isFile()) return { kind: "foreign" };
      if (this.checkFdUid && fdStat.uid !== uid) return { kind: "foreign" };
      if ((fdStat.mode & 0o022) !== 0) return { kind: "foreign" };
      if (fdStat.size > MAX_LAUNCHER_BYTES) return { kind: "foreign" };
      const text = readFileSync(fd).toString("utf8");
      const parsed = parseOurLauncherTarget(text);
      return parsed.isOurs
        ? {
            kind: "ours",
            target: parsed.target,
            dev: fdStat.dev,
            ino: fdStat.ino,
            size: fdStat.size,
            mtimeMs: fdStat.mtimeMs,
          }
        : { kind: "foreign" };
    } catch {
      return { kind: "foreign" };
    } finally {
      if (fd !== null) {
        try {
          closeSync(fd);
        } catch {
          // ignore close failure
        }
      }
    }
  }

  private async withDirLock<T>(dir: string, fn: () => Promise<T> | T): Promise<T> {
    const lockPath = join(dir, ".cswarm.cli.lock");
    const flags = fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
    let lockFd: number | null = null;
    let acquired = false;
    try {
      try {
        lockFd = openSync(lockPath, flags, 0o600);
        acquired = true;
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
          throw new DesktopCliCommandError("cli_busy", "Another cswarm CLI installation operation is in progress.", 409);
        }
        throw err;
      }
      writeSync(lockFd, `${process.pid}\n`, undefined, "utf8");
      fsyncSync(lockFd);
      await this.options.onLockAcquiredFn?.(lockPath);
      return await fn();
    } finally {
      if (acquired && lockFd !== null) {
        try {
          const fdStat = fstatSync(lockFd);
          const pathStat = lstatSync(lockPath);
          if (pathStat.dev === fdStat.dev && pathStat.ino === fdStat.ino) {
            unlinkSync(lockPath);
          }
        } catch {
          // ignore
        }
      }
      if (lockFd !== null) {
        try {
          closeSync(lockFd);
        } catch {
          // ignore
        }
      }
    }
  }

  private quarantineTarget(
    targetDir: string,
    targetPath: string,
  ): { readonly qDir: string; readonly qPath: string; readonly token: string } | null {
    const token = `${process.pid}.${randomBytes(8).toString("hex")}`;
    const qDir = join(targetDir, `.cswarm.quarantine.${token}`);
    mkdirSync(qDir, { mode: 0o700 });
    const qPath = join(qDir, "cswarm");
    try {
      renameSync(targetPath, qPath);
    } catch (err) {
      try {
        rmdirSync(qDir);
      } catch {
        // ignore
      }
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        return null;
      }
      throw err;
    }
    return { qDir, qPath, token };
  }

  private cleanupQuarantine(q: { readonly qDir: string; readonly qPath: string }): void {
    try {
      unlinkSync(q.qPath);
    } catch {
      // ignore
    }
    try {
      rmdirSync(q.qDir);
    } catch {
      // ignore
    }
  }

  private restoreDisplacedForeign(
    targetDir: string,
    targetPath: string,
    q: { readonly qDir: string; readonly qPath: string; readonly token: string },
  ): { readonly restored: boolean; readonly preservedPath: string } {
    this.options.beforeRestoreDisplacedFn?.(targetPath, q.qPath);
    let restored = false;
    try {
      const st = lstatSync(q.qPath);
      if (st.isFile()) {
        linkSync(q.qPath, targetPath);
        restored = true;
      } else if (st.isSymbolicLink()) {
        const linkTarget = readlinkSync(q.qPath);
        symlinkSync(linkTarget, targetPath);
        restored = true;
      }
    } catch {
      restored = false;
    }
    if (restored) {
      this.cleanupQuarantine(q);
      return { restored: true, preservedPath: targetPath };
    }
    const preservedDir = join(targetDir, `.cswarm.preserved.${q.token}`);
    try {
      renameSync(q.qDir, preservedDir);
      return { restored: false, preservedPath: join(preservedDir, "cswarm") };
    } catch {
      return { restored: false, preservedPath: q.qPath };
    }
  }

  private sameDirectory(entry: string, canonicalDir: string): boolean {
    const cleanEntry = stripTrailingSlashes(entry);
    const cleanTarget = stripTrailingSlashes(canonicalDir);
    if (cleanEntry === cleanTarget) return true;
    try {
      return stripTrailingSlashes(realpathSync(cleanEntry)) === cleanTarget;
    } catch {
      return false;
    }
  }

  private isDirectoryOnPath(canonicalDir: string): boolean {
    for (const entry of parsePathEntries(this.env.PATH)) {
      if (entry.kind === "ambiguous") return false;
      if (this.sameDirectory(entry.path, canonicalDir)) return true;
    }
    return false;
  }

  private isExecutableRegularFile(candidatePath: string): boolean {
    try {
      const st = statSync(candidatePath);
      if (!st.isFile()) return false;
      this.access(candidatePath, fsConstants.X_OK);
      return true;
    } catch {
      return false;
    }
  }

  private inspectPathResolution(
    expectedFiles: readonly string[],
    targetDirs: readonly string[] = [],
  ):
    | { readonly kind: "clear" }
    | { readonly kind: "ours"; readonly matchedPath: string }
    | { readonly kind: "shadowed"; readonly path: string }
    | { readonly kind: "ambiguous"; readonly label: string } {
    for (const entry of parsePathEntries(this.env.PATH)) {
      if (entry.kind === "ambiguous") {
        return { kind: "ambiguous", label: entry.label };
      }
      const candidate = join(entry.path, "cswarm");
      if (this.isExecutableRegularFile(candidate)) {
        if (expectedFiles.some((expected) => this.isSameRealFile(candidate, expected))) {
          return { kind: "ours", matchedPath: candidate };
        }
        return { kind: "shadowed", path: candidate };
      }
      if (targetDirs.some((dir) => this.sameDirectory(entry.path, dir))) {
        return { kind: "clear" };
      }
    }
    return { kind: "clear" };
  }

  private isSameRealFile(left: string, right: string): boolean {
    if (left === right) return true;
    try {
      return realpathSync(left) === realpathSync(right);
    } catch {
      return false;
    }
  }

  private findInstalledLauncher(
    canonicalHome: string,
    bundled: VerifiedBundledCli,
  ): {
    readonly installedPath: string | null;
    readonly ourOtherPath: string | null;
  } {
    const candidateSpecs: ReadonlyArray<readonly string[]> = [
      [".local", "bin"],
      ["bin"],
    ];
    let ourOtherPath: string | null = null;

    for (const segments of candidateSpecs) {
      let dir: string | null;
      try {
        dir = this.verifyTrustedSubdirChain(canonicalHome, segments, "CLI bin", false);
      } catch {
        continue;
      }
      if (!dir) continue;
      const candidate = join(dir, "cswarm");
      const inspected = this.inspectCandidateFile(candidate);
      if (inspected.kind === "ours") {
        if (inspected.target === bundled.canonicalPath) {
          return { installedPath: candidate, ourOtherPath };
        }
        if (ourOtherPath === null) {
          ourOtherPath = candidate;
        }
      }
    }

    return { installedPath: null, ourOtherPath };
  }

  private resolveShellProfile(
    canonicalHome: string,
    installedDir: string,
    options: { readonly strict: boolean },
  ): ShellProfileSetup | null {
    if (this.platform === "win32") return null;
    const prefix = `${canonicalHome}/`;
    if (!installedDir.startsWith(prefix)) return null;
    const relDir = installedDir.slice(canonicalHome.length);
    if (relDir !== "/.local/bin" && relDir !== "/bin") return null;
    if (!SAFE_PATH_SEGMENT_RE.test(relDir)) return null;

    let rawShell = this.env.SHELL?.trim();
    if (!rawShell) {
      try {
        rawShell = this.options.getLoginShell ? this.options.getLoginShell() : userInfo().shell ?? undefined;
      } catch {
        rawShell = undefined;
      }
    }
    const shellName = rawShell?.split("/").pop()?.trim() || "";
    const exportLine = `export PATH="$PATH:$HOME${relDir}"`;

    if (shellName === "fish") {
      const rawXdg = this.env.XDG_CONFIG_HOME?.trim();
      if (rawXdg) {
        if (!isAbsolute(rawXdg) || CONTROL_CHARS_RE.test(rawXdg) || !SAFE_PATH_SEGMENT_RE.test(rawXdg)) {
          if (options.strict) {
            throw new DesktopCliCommandError("invalid_path", "XDG_CONFIG_HOME must be a clean absolute path.", 400);
          }
          return null;
        }
        const canonicalXdg = this.verifyTrustedDirectoryChain(rawXdg, "XDG config directory", {
          requireCurrentUserOwner: true,
        });
        return {
          displayFile: `${canonicalXdg}/fish/config.fish`,
          targetPath: join(canonicalXdg, "fish", "config.fish"),
          parentBaseDir: canonicalXdg,
          parentDirsToCreate: ["fish"],
          line: `fish_add_path --append --path $HOME${relDir}`,
        };
      }
      return {
        displayFile: "~/.config/fish/config.fish",
        targetPath: join(canonicalHome, ".config", "fish", "config.fish"),
        parentBaseDir: canonicalHome,
        parentDirsToCreate: [".config", "fish"],
        line: `fish_add_path --append --path $HOME${relDir}`,
      };
    }

    if (shellName === "zsh") {
      const rawZdotdir = this.env.ZDOTDIR?.trim();
      if (rawZdotdir) {
        if (!isAbsolute(rawZdotdir) || CONTROL_CHARS_RE.test(rawZdotdir) || !SAFE_PATH_SEGMENT_RE.test(rawZdotdir)) {
          if (options.strict) {
            throw new DesktopCliCommandError("invalid_path", "ZDOTDIR must be a clean absolute path.", 400);
          }
          return null;
        }
        const canonicalZdotdir = this.verifyTrustedDirectoryChain(rawZdotdir, "ZDOTDIR", {
          requireCurrentUserOwner: true,
        });
        return {
          displayFile: `${canonicalZdotdir}/.zshrc`,
          targetPath: join(canonicalZdotdir, ".zshrc"),
          parentBaseDir: canonicalZdotdir,
          parentDirsToCreate: [],
          line: exportLine,
        };
      }
      return {
        displayFile: "~/.zshrc",
        targetPath: join(canonicalHome, ".zshrc"),
        parentBaseDir: canonicalHome,
        parentDirsToCreate: [],
        line: exportLine,
      };
    }

    if (shellName === "bash") {
      if (this.platform === "darwin") {
        return {
          displayFile: "~/.profile",
          targetPath: join(canonicalHome, ".profile"),
          parentBaseDir: canonicalHome,
          parentDirsToCreate: [],
          line: exportLine,
        };
      }
      return {
        displayFile: "~/.bashrc",
        targetPath: join(canonicalHome, ".bashrc"),
        parentBaseDir: canonicalHome,
        parentDirsToCreate: [],
        line: exportLine,
      };
    }

    if (shellName === "sh" || shellName === "dash" || shellName === "ash" || shellName === "ksh") {
      return {
        displayFile: "~/.profile",
        targetPath: join(canonicalHome, ".profile"),
        parentBaseDir: canonicalHome,
        parentDirsToCreate: [],
        line: exportLine,
      };
    }

    return null;
  }

  private hasProfileLine(profilePath: string, line: string): boolean {
    const uid = this.uid;
    let st: CliCommandStatLike;
    try {
      st = this.lstat(profilePath);
    } catch {
      return false;
    }
    if (st.isSymbolicLink() || !st.isFile()) return false;
    if (st.uid !== uid || (st.mode & 0o022) !== 0 || st.size > MAX_PROFILE_BYTES) return false;
    try {
      const content = readRegularFileNoFollow(profilePath, MAX_PROFILE_BYTES, uid, {
        allowRootOwner: false,
        checkFdUid: this.checkFdUid,
        label: "Shell profile",
      }).toString("utf8");
      return content.split(/\r?\n/).some((entry) => entry.trim() === line);
    } catch {
      return false;
    }
  }

  private computeState(): DesktopCliCommandState {
    const bundled = this.verifyBundledCli();
    if (!bundled) {
      return {
        supported: false,
        installedPath: null,
        onPath: false,
        launcherPath: null,
      };
    }

    let canonicalHome: string;
    try {
      canonicalHome = this.verifyTrustedDirectoryChain(this.rawHome, "User home directory", {
        requireCurrentUserOwner: true,
      });
    } catch {
      return {
        supported: true,
        installedPath: null,
        onPath: false,
        launcherPath: bundled.canonicalPath,
      };
    }

    const { installedPath, ourOtherPath } = this.findInstalledLauncher(canonicalHome, bundled);
    const expectedFiles = [
      ...(installedPath ? [installedPath] : []),
      bundled.canonicalPath,
    ];
    const resolution = this.inspectPathResolution(
      expectedFiles,
      installedPath ? [dirname(installedPath)] : [],
    );
    let onPath = false;
    let shadowedBy: string | undefined;

    if (resolution.kind === "ours") {
      onPath = true;
    } else if (resolution.kind === "ambiguous") {
      shadowedBy = `ambiguous PATH entry (${resolution.label})`;
    } else if (resolution.kind === "shadowed") {
      const matchesOtherOurs = ourOtherPath !== null && this.isSameRealFile(resolution.path, ourOtherPath);
      if (!matchesOtherOurs) {
        shadowedBy = resolution.path;
      }
    }

    let pathSetup: { readonly file: string; readonly added: boolean } | undefined;
    if (installedPath !== null && !onPath && !shadowedBy) {
      const installedDir = dirname(installedPath);
      if (!this.isDirectoryOnPath(installedDir)) {
        try {
          const setup = this.resolveShellProfile(canonicalHome, installedDir, { strict: false });
          if (setup) {
            pathSetup = {
              file: setup.displayFile,
              added: this.hasProfileLine(setup.targetPath, setup.line),
            };
          }
        } catch {
          // Do not offer automated PATH edits when shell config directory fails trust checks.
        }
      }
    }

    return {
      supported: true,
      installedPath,
      onPath,
      launcherPath: bundled.canonicalPath,
      ...(shadowedBy ? { shadowedBy } : {}),
      ...(pathSetup ? { pathSetup } : {}),
    };
  }

  async getState(): Promise<DesktopCliCommandState> {
    return this.computeState();
  }

  async install(): Promise<DesktopCliCommandState> {
    return this.enqueue(async () => {
      const bundled = this.verifyBundledCli();
      if (!bundled) {
        throw new DesktopCliCommandError(
          "cli_unsupported",
          "The bundled cswarm command is unavailable in this Desktop build.",
          400,
        );
      }

      const canonicalHome = this.verifyTrustedDirectoryChain(this.rawHome, "User home directory", {
        requireCurrentUserOwner: true,
      });

      const { installedPath, ourOtherPath } = this.findInstalledLauncher(canonicalHome, bundled);
      const existingOurs = installedPath ?? ourOtherPath;

      const localBin = join(canonicalHome, ".local", "bin");
      const homeBin = join(canonicalHome, "bin");
      const localOnPath = this.isDirectoryOnPath(localBin);
      const homeOnPath = this.isDirectoryOnPath(homeBin);

      let chosenSegments: readonly string[];
      if (existingOurs !== null) {
        chosenSegments = dirname(existingOurs) === homeBin ? ["bin"] : [".local", "bin"];
      } else if (homeOnPath && !localOnPath) {
        chosenSegments = ["bin"];
      } else {
        chosenSegments = [".local", "bin"];
      }

      const targetDir = this.verifyTrustedSubdirChain(canonicalHome, chosenSegments, "CLI install", true)!;
      const targetPath = join(targetDir, "cswarm");

      const pathResolution = this.inspectPathResolution(
        [...(existingOurs ? [existingOurs] : []), bundled.canonicalPath],
        [targetDir],
      );
      if (pathResolution.kind === "ambiguous") {
        throw new DesktopCliCommandError(
          "ambiguous_path",
          `PATH contains an ambiguous entry (${pathResolution.label}) before CommonSwarm's cswarm location.`,
          409,
        );
      }
      if (pathResolution.kind === "shadowed") {
        throw new DesktopCliCommandError(
          "shadowed",
          `Another cswarm at ${pathResolution.path} runs first in a new terminal. Remove it before installing CommonSwarm's cswarm command.`,
          409,
        );
      }

      await this.withDirLock(targetDir, () => {
        const existing = this.inspectCandidateFile(targetPath);
        if (existing.kind === "foreign") {
          throw new DesktopCliCommandError(
            "foreign_cli_present",
            `Another cswarm already exists at ${targetPath}. Refusing to overwrite it.`,
            409,
          );
        }

        const script = renderCswarmLauncherScript(bundled.canonicalPath);
        const tmpPath = join(targetDir, `.cswarm.tmp.${process.pid}.${randomBytes(8).toString("hex")}`);
        const flags = fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
        let fd: number | null = null;
        try {
          fd = openSync(tmpPath, flags, 0o755);
          writeSync(fd, script, undefined, "utf8");
          fchmodSync(fd, 0o755);
          fsyncSync(fd);
          closeSync(fd);
          fd = null;

          this.options.beforeCommitReplaceFn?.(targetPath);

          if (existing.kind === "ours") {
            const q = this.quarantineTarget(targetDir, targetPath);
            if (q !== null) {
              const quarantined = this.inspectCandidateFile(q.qPath);
              if (
                quarantined.kind !== "ours" ||
                quarantined.dev !== existing.dev ||
                quarantined.ino !== existing.ino ||
                quarantined.size !== existing.size ||
                quarantined.mtimeMs !== existing.mtimeMs
              ) {
                const outcome = this.restoreDisplacedForeign(targetDir, targetPath, q);
                throw new DesktopCliCommandError(
                  "foreign_cli_present",
                  outcome.restored
                    ? `cswarm at ${targetPath} changed concurrently; foreign content restored to ${outcome.preservedPath}.`
                    : `cswarm at ${targetPath} changed concurrently; displaced foreign content preserved at ${outcome.preservedPath}.`,
                  409,
                );
              }
            }
            this.options.afterQuarantineFn?.(targetPath);
            try {
              linkSync(tmpPath, targetPath);
            } catch (err) {
              if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
                if (q !== null) this.cleanupQuarantine(q);
                throw new DesktopCliCommandError(
                  "foreign_cli_present",
                  `Another cswarm appeared at ${targetPath}. Refusing to overwrite it.`,
                  409,
                );
              }
              if (q !== null) {
                try {
                  linkSync(q.qPath, targetPath);
                  this.cleanupQuarantine(q);
                } catch {
                  // keep quarantined copy intact if restore fails
                }
              }
              throw err;
            }
            unlinkSync(tmpPath);
            if (q !== null) this.cleanupQuarantine(q);
          } else {
            try {
              linkSync(tmpPath, targetPath);
            } catch (err) {
              if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
                throw new DesktopCliCommandError(
                  "foreign_cli_present",
                  `Another cswarm appeared at ${targetPath}. Refusing to overwrite it.`,
                  409,
                );
              }
              throw err;
            }
            unlinkSync(tmpPath);
          }
        } catch (err) {
          if (fd !== null) {
            try {
              closeSync(fd);
            } catch {
              // ignore
            }
          }
          try {
            unlinkSync(tmpPath);
          } catch {
            // ignore
          }
          throw err;
        }
      });

      return this.computeState();
    });
  }

  async uninstall(): Promise<DesktopCliCommandState> {
    return this.enqueue(async () => {
      if (this.platform === "win32") {
        throw new DesktopCliCommandError("cli_unsupported", "The cswarm command is unsupported on this platform.", 400);
      }

      const canonicalHome = this.verifyTrustedDirectoryChain(this.rawHome, "User home directory", {
        requireCurrentUserOwner: true,
      });

      const candidateSpecs: ReadonlyArray<readonly string[]> = [
        [".local", "bin"],
        ["bin"],
      ];
      let removedAny = false;
      let foreignFoundAt: string | null = null;

      for (const segments of candidateSpecs) {
        const dir = this.verifyTrustedSubdirChain(canonicalHome, segments, "CLI bin", false);
        if (!dir) continue;
        const candidate = join(dir, "cswarm");
        await this.withDirLock(dir, () => {
          const inspected = this.inspectCandidateFile(candidate);
          if (inspected.kind === "ours") {
            this.options.beforeUnlinkFn?.(candidate);
            const q = this.quarantineTarget(dir, candidate);
            if (q !== null) {
              const quarantined = this.inspectCandidateFile(q.qPath);
              if (
                quarantined.kind !== "ours" ||
                quarantined.dev !== inspected.dev ||
                quarantined.ino !== inspected.ino ||
                quarantined.size !== inspected.size ||
                quarantined.mtimeMs !== inspected.mtimeMs
              ) {
                const outcome = this.restoreDisplacedForeign(dir, candidate, q);
                throw new DesktopCliCommandError(
                  "foreign_cli_present",
                  outcome.restored
                    ? `cswarm at ${candidate} changed concurrently; foreign content restored to ${outcome.preservedPath}.`
                    : `cswarm at ${candidate} changed concurrently; displaced foreign content preserved at ${outcome.preservedPath}.`,
                  409,
                );
              }
              this.cleanupQuarantine(q);
              removedAny = true;
            }
          } else if (inspected.kind === "foreign") {
            foreignFoundAt = foreignFoundAt ?? candidate;
          }
        });
      }

      if (!removedAny && foreignFoundAt !== null) {
        throw new DesktopCliCommandError(
          "foreign_cli_present",
          `Refusing to remove foreign cswarm at ${foreignFoundAt}.`,
          409,
        );
      }

      return this.computeState();
    });
  }

  async addToPath(): Promise<DesktopCliCommandState> {
    return this.enqueue(async () => {
      const bundled = this.verifyBundledCli();
      if (!bundled) {
        throw new DesktopCliCommandError(
          "cli_unsupported",
          "The bundled cswarm command is unavailable in this Desktop build.",
          400,
        );
      }

      const canonicalHome = this.verifyTrustedDirectoryChain(this.rawHome, "User home directory", {
        requireCurrentUserOwner: true,
      });

      const { installedPath } = this.findInstalledLauncher(canonicalHome, bundled);
      if (installedPath === null) {
        throw new DesktopCliCommandError("not_installed", "Install the cswarm command first.", 400);
      }

      const installedDir = dirname(installedPath);
      const pathResolution = this.inspectPathResolution([installedPath, bundled.canonicalPath], [installedDir]);
      if (pathResolution.kind === "ours") {
        throw new DesktopCliCommandError("already_on_path", "The cswarm command is already on PATH.", 409);
      }
      if (pathResolution.kind === "ambiguous") {
        throw new DesktopCliCommandError(
          "ambiguous_path",
          `PATH contains an ambiguous entry (${pathResolution.label}) before CommonSwarm's cswarm location.`,
          409,
        );
      }
      if (pathResolution.kind === "shadowed") {
        throw new DesktopCliCommandError(
          "shadowed",
          `Another cswarm at ${pathResolution.path} runs first; CommonSwarm leaves your PATH unchanged.`,
          409,
        );
      }
      if (this.isDirectoryOnPath(installedDir)) {
        throw new DesktopCliCommandError("already_on_path", "The cswarm folder is already on PATH.", 409);
      }

      const setup = this.resolveShellProfile(canonicalHome, installedDir, { strict: true });
      if (!setup) {
        throw new DesktopCliCommandError(
          "unsupported_shell",
          "CommonSwarm cannot automatically update PATH for this shell.",
          400,
        );
      }

      if (setup.parentDirsToCreate.length > 0) {
        this.verifyTrustedSubdirChain(setup.parentBaseDir, setup.parentDirsToCreate, "Shell config", true);
      } else {
        this.verifyTrustedDirectoryChain(setup.parentBaseDir, "Shell config directory", {
          requireCurrentUserOwner: true,
        });
      }

      const uid = this.uid;
      let existingContent = "";
      let fileExists = false;
      try {
        const st = this.lstat(setup.targetPath);
        if (st.isSymbolicLink()) {
          throw new DesktopCliCommandError("symlink_refused", `Refusing to edit symlinked shell profile ${setup.displayFile}.`, 403);
        }
        if (!st.isFile()) {
          throw new DesktopCliCommandError("invalid_file", `Shell profile ${setup.displayFile} must be a regular file.`, 403);
        }
        if (st.uid !== uid) {
          throw new DesktopCliCommandError("untrusted_owner", `Shell profile ${setup.displayFile} must be owned by the current user.`, 403);
        }
        if ((st.mode & 0o022) !== 0) {
          throw new DesktopCliCommandError("insecure_mode", `Shell profile ${setup.displayFile} must not be group- or world-writable.`, 403);
        }
        if (st.size > MAX_PROFILE_BYTES) {
          throw new DesktopCliCommandError("file_too_large", `Shell profile ${setup.displayFile} is too large to edit safely.`, 400);
        }
        existingContent = readRegularFileNoFollow(setup.targetPath, MAX_PROFILE_BYTES, uid, {
          allowRootOwner: false,
          checkFdUid: this.checkFdUid,
          label: `Shell profile ${setup.displayFile}`,
        }).toString("utf8");
        fileExists = true;
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
          throw err;
        }
      }

      if (fileExists && existingContent.split(/\r?\n/).some((line) => line.trim() === setup.line)) {
        return this.computeState();
      }

      const leadingNewline = existingContent.length > 0 && !existingContent.endsWith("\n") ? "\n" : "";
      const separatorNewline = existingContent.length > 0 ? "\n" : "";
      const block = `${leadingNewline}${separatorNewline}${CSWARM_PATH_MARKER}\n${setup.line}\n`;

      const appendFlags =
        fsConstants.O_WRONLY | fsConstants.O_APPEND | fsConstants.O_CREAT | (fsConstants.O_NOFOLLOW ?? 0);
      let fd: number | null = null;
      try {
        fd = openSync(setup.targetPath, appendFlags, 0o644);
        const st = fstatSync(fd);
        if (!st.isFile()) {
          throw new DesktopCliCommandError("invalid_file", `Shell profile ${setup.displayFile} must be a regular file.`, 403);
        }
        if (this.checkFdUid && st.uid !== uid) {
          throw new DesktopCliCommandError("untrusted_owner", `Shell profile ${setup.displayFile} must be owned by the current user.`, 403);
        }
        if ((st.mode & 0o022) !== 0) {
          throw new DesktopCliCommandError("insecure_mode", `Shell profile ${setup.displayFile} must not be group- or world-writable.`, 403);
        }
        if (st.size > MAX_PROFILE_BYTES) {
          throw new DesktopCliCommandError("file_too_large", `Shell profile ${setup.displayFile} is too large to edit safely.`, 400);
        }
        writeSync(fd, block, undefined, "utf8");
        fsyncSync(fd);
      } catch (err) {
        if (err instanceof DesktopCliCommandError) throw err;
        if ((err as NodeJS.ErrnoException)?.code === "ELOOP") {
          throw new DesktopCliCommandError("symlink_refused", `Refusing to edit symlinked shell profile ${setup.displayFile}.`, 403);
        }
        throw err;
      } finally {
        if (fd !== null) {
          try {
            closeSync(fd);
          } catch {
            // ignore
          }
        }
      }

      return this.computeState();
    });
  }
}
