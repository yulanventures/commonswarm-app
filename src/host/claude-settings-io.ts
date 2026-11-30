/**
 * Directory-descriptor (dir_fd) pinned Claude settings I/O.
 *
 * Eliminates parent-directory pathname TOCTOU across Claude settings read and
 * atomic write by opening the trusted base directory with O_DIRECTORY |
 * O_NOFOLLOW, walking relative segments strictly via dir_fd, and keeping the
 * target parent_fd pinned across the entire read-transform-write transaction.
 *
 * Uses the absolute system python3 resolver from claude-peer-auth.ts (never
 * PATH) and fails closed if system python3 is unavailable.
 */
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { createInterface } from "node:readline";
import {
  checkClaudePeerAuthHelper,
  type ClaudePeerAuthProbeOptions,
} from "../cloud/claude-peer-auth.js";

export const CLAUDE_SETTINGS_IO_TIMEOUT_MS = 10_000;

export interface ClaudeSettingsIoTarget {
  baseDir: string;
  relativeDirSegments: readonly string[];
  fileName: string;
  displayPath: string;
}

export interface TransactClaudeSettingsOptions {
  beforeCommit?: () => void | Promise<void>;
  timeoutMs?: number;
  peerAuthOptions?: ClaudePeerAuthProbeOptions;
}

export interface ReadClaudeSettingsOptions {
  refuseSymlink?: boolean;
  timeoutMs?: number;
  peerAuthOptions?: ClaudePeerAuthProbeOptions;
}

const PYTHON_SETTINGS_TX_SCRIPT = `
import errno
import json
import os
import stat
import sys

MAX_BYTES = 4 * 1024 * 1024

def reply(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()

def fail(code, message):
    reply({"ok": False, "code": code, "message": message})
    sys.exit(0)

def valid_segment(name):
    return (
        isinstance(name, str)
        and len(name) > 0
        and name not in (".", "..")
        and "/" not in name
        and "\\x00" not in name
    )

def classify_dir_open_error(exc, path, dir_fd=None):
    if exc.errno == errno.ELOOP:
        return "symlink_dir"
    if exc.errno == errno.ENOTDIR:
        # On macOS (Darwin), open(..., O_DIRECTORY | O_NOFOLLOW) on a symlink
        # returns ENOTDIR rather than ELOOP. Disambiguate via lstat on the same
        # directory descriptor without following symlinks.
        try:
            st = os.lstat(path) if dir_fd is None else os.lstat(path, dir_fd=dir_fd)
            if stat.S_ISLNK(st.st_mode):
                return "symlink_dir"
        except OSError:
            pass
        return "not_dir"
    return None

def read_utf8_line():
    raw = sys.stdin.buffer.readline()
    if not raw:
        return ""
    return raw.decode("utf-8")

def main():
    raw_req = read_utf8_line()
    if not raw_req:
        fail("protocol", "missing request")
    req = json.loads(raw_req)
    base_dir = req.get("base_dir")
    relative_segments = req.get("relative_segments", [])
    file_name = req.get("file_name")
    display_path = req.get("display_path", "")
    parent_display = os.path.dirname(display_path) or display_path
    mode = req.get("mode")
    tmp_name = req.get("tmp_name")

    if not isinstance(base_dir, str) or not os.path.isabs(base_dir) or "\\x00" in base_dir:
        fail("invalid_request", f"Invalid Claude settings base directory: {base_dir}")
    if not isinstance(relative_segments, list) or not all(valid_segment(s) for s in relative_segments):
        fail("invalid_request", f"Invalid Claude settings directory segments for {display_path}")
    if not valid_segment(file_name):
        fail("invalid_request", f"Invalid Claude settings filename: {file_name}")
    if mode not in ("read", "write"):
        fail("invalid_request", f"Invalid mode: {mode}")
    if mode == "write" and not valid_segment(tmp_name):
        fail("invalid_request", f"Invalid temp filename: {tmp_name}")

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    cur_fd = None
    try:
        try:
            cur_fd = os.open(base_dir, dir_flags)
        except OSError as exc:
            kind = classify_dir_open_error(exc, base_dir)
            if kind == "symlink_dir":
                fail("symlink_dir", f"Refusing to use Claude settings directory through a symlink: {base_dir}")
            if kind == "not_dir":
                fail("not_dir", f"Claude settings parent path is not a directory: {base_dir}")
            if exc.errno == errno.ENOENT and mode == "read":
                reply({"ok": True, "exists": False, "content": None})
                return
            fail("open_base", f"Could not open Claude settings base directory {base_dir}: {exc.strerror}")

        for seg in relative_segments:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    if mode == "read":
                        reply({"ok": True, "exists": False, "content": None})
                        return
                    try:
                        os.mkdir(seg, 0o700, dir_fd=cur_fd)
                    except FileExistsError:
                        pass
                    except OSError as mk_exc:
                        fail("mkdir", f"Could not create Claude settings directory {parent_display}: {mk_exc.strerror}")
                    try:
                        next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                    except OSError as open_exc:
                        kind = classify_dir_open_error(open_exc, seg, dir_fd=cur_fd)
                        if kind == "symlink_dir":
                            fail("symlink_dir", f"Refusing to use Claude settings directory through a symlink: {parent_display}")
                        if kind == "not_dir":
                            fail("not_dir", f"Claude settings parent path is not a directory: {parent_display}")
                        fail("open_dir", f"Could not open Claude settings directory {parent_display}: {open_exc.strerror}")
                else:
                    kind = classify_dir_open_error(exc, seg, dir_fd=cur_fd)
                    if kind == "symlink_dir":
                        fail("symlink_dir", f"Refusing to use Claude settings directory through a symlink: {parent_display}")
                    if kind == "not_dir":
                        fail("not_dir", f"Claude settings parent path is not a directory: {parent_display}")
                    fail("open_dir", f"Could not open Claude settings directory {parent_display}: {exc.strerror}")
            os.close(cur_fd)
            cur_fd = next_fd

        parent_fd = cur_fd

        try:
            lst = os.lstat(file_name, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                lst = None
            else:
                fail("stat", f"Could not inspect Claude settings file {display_path}: {exc.strerror}")

        if lst is not None:
            if stat.S_ISLNK(lst.st_mode):
                fail("symlink_file", f"Refusing to read or write Claude settings through a symlink: {display_path}")
            if not stat.S_ISREG(lst.st_mode):
                fail("not_file", f"Claude settings target must be a regular file: {display_path}")
            if lst.st_nlink > 1:
                fail("hard_link", f"Refusing to modify hard-linked Claude settings file: {display_path}")

        exists = False
        content = None
        open_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        file_fd = None
        try:
            file_fd = os.open(file_name, open_flags, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                file_fd = None
            elif exc.errno == errno.ELOOP:
                fail("symlink_file", f"Refusing to read or write Claude settings through a symlink: {display_path}")
            else:
                fail("open_file", f"Could not open Claude settings file {display_path}: {exc.strerror}")

        if file_fd is not None:
            try:
                fst = os.fstat(file_fd)
                if not stat.S_ISREG(fst.st_mode):
                    fail("not_file", f"Claude settings target must be a regular file: {display_path}")
                if fst.st_nlink > 1:
                    fail("hard_link", f"Refusing to modify hard-linked Claude settings file: {display_path}")
                chunks = []
                total = 0
                while True:
                    chunk = os.read(file_fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_BYTES:
                        fail("too_large", f"Claude settings file exceeds size limit: {display_path}")
                    chunks.append(chunk)
                try:
                    content = b"".join(chunks).decode("utf-8")
                except UnicodeDecodeError:
                    fail("invalid_utf8", f"Claude settings file is not valid UTF-8: {display_path}")
                exists = True
            finally:
                os.close(file_fd)

        reply({"ok": True, "exists": exists, "content": content})

        if mode == "read":
            return

        raw_commit = read_utf8_line()
        if not raw_commit:
            return
        commit_req = json.loads(raw_commit)
        if commit_req.get("action") != "commit":
            return
        payload = commit_req.get("content")
        if not isinstance(payload, str):
            fail("invalid_request", "commit content must be a string")
        data = payload.encode("utf-8")

        tmp_created = False
        tmp_fd = None
        try:
            tmp_fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=parent_fd,
            )
            tmp_created = True
            view = memoryview(data)
            written = 0
            while written < len(data):
                n = os.write(tmp_fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                written += n
            os.fsync(tmp_fd)
            os.close(tmp_fd)
            tmp_fd = None

            try:
                cur_target = os.lstat(file_name, dir_fd=parent_fd)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    cur_target = None
                else:
                    fail("stat", f"Could not inspect Claude settings file {display_path}: {exc.strerror}")
            if cur_target is not None:
                if stat.S_ISLNK(cur_target.st_mode):
                    fail("symlink_file", f"Refusing to read or write Claude settings through a symlink: {display_path}")
                if not stat.S_ISREG(cur_target.st_mode):
                    fail("not_file", f"Claude settings target must be a regular file: {display_path}")
                if cur_target.st_nlink > 1:
                    fail("hard_link", f"Refusing to modify hard-linked Claude settings file: {display_path}")

            os.rename(tmp_name, file_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            tmp_created = False
            try:
                os.fsync(parent_fd)
            except OSError as sync_exc:
                if sync_exc.errno not in (errno.EINVAL, errno.EROFS, errno.EBADF):
                    raise
            reply({"ok": True, "committed": True})
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                fail("symlink_file", f"Refusing to read or write Claude settings through a symlink: {display_path}")
            fail("write", f"Could not write Claude settings file {display_path}: {exc.strerror}")
        finally:
            if tmp_fd is not None:
                try:
                    os.close(tmp_fd)
                except OSError:
                    pass
            if tmp_created:
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
    finally:
        if cur_fd is not None:
            try:
                os.close(cur_fd)
            except OSError:
                pass

if __name__ == "__main__":
    main()
`;

interface HelperReply {
  ok: boolean;
  code?: string;
  message?: string;
  exists?: boolean;
  content?: string | null;
  committed?: boolean;
}

export class ClaudeSettingsIoError extends Error {
  override name = "ClaudeSettingsIoError";
  constructor(readonly code: string, message: string) {
    super(message);
  }
}

export function claudeSettingsIoTarget(
  filePath: string,
  projectRoot: string | null,
): ClaudeSettingsIoTarget {
  const absoluteFile = resolve(filePath);
  const fileName = basename(absoluteFile);
  const parentDir = dirname(absoluteFile);
  if (projectRoot !== null) {
    const baseDir = resolve(projectRoot);
    const rel = relative(baseDir, parentDir);
    if (rel === "" || (!rel.startsWith("..") && !isAbsolute(rel))) {
      const segments = rel === "" ? [] : rel.split(sep).filter(Boolean);
      return {
        baseDir,
        relativeDirSegments: segments,
        fileName,
        displayPath: absoluteFile,
      };
    }
    throw new ClaudeSettingsIoError(
      "outside_root",
      `Refusing to access Claude settings outside project root ${baseDir}: ${parentDir}`,
    );
  }
  // User scope: always traverse at least the leaf settings directory via dir_fd
  // with O_NOFOLLOW so a symlinked CLAUDE_CONFIG_DIR or ~/.claude is refused,
  // and walk upward if intermediate directories do not exist yet.
  const segments: string[] = [];
  let cursor = parentDir;
  while (cursor !== dirname(cursor)) {
    const leaf = basename(cursor);
    const nextParent = dirname(cursor);
    segments.unshift(leaf);
    cursor = nextParent;
    if (existsSync(cursor)) break;
  }
  return {
    baseDir: cursor,
    relativeDirSegments: segments,
    fileName,
    displayPath: absoluteFile,
  };
}

function resolveSystemPython3(peerAuthOptions?: ClaudePeerAuthProbeOptions): string {
  const availability = checkClaudePeerAuthHelper(peerAuthOptions);
  if (!availability.available) {
    throw new ClaudeSettingsIoError(
      "python_unavailable",
      `Refusing Claude settings I/O: system python3 helper is unavailable (${availability.reason}).`,
    );
  }
  return availability.pythonPath;
}

function isolatedSettingsHelperEnv(): NodeJS.ProcessEnv {
  // Never inherit PATH, PYTHONPATH, PYTHONSTARTUP, HOME, or workspace environment variables.
  return { LC_ALL: "C" };
}

function parseSettingsObject(raw: string, displayPath: string): Record<string, unknown> {
  const value = JSON.parse(raw) as unknown;
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`Claude settings must contain a JSON object: ${displayPath}`);
  }
  return value as Record<string, unknown>;
}

async function runSettingsTransaction(
  target: ClaudeSettingsIoTarget,
  mode: "read" | "write",
  timeoutMs: number,
  peerAuthOptions?: ClaudePeerAuthProbeOptions,
  onRead?: (
    exists: boolean,
    content: string | null,
  ) => Promise<{ commit: true; payload: string } | { commit: false }>,
): Promise<{ exists: boolean; content: string | null }> {
  const pythonPath = resolveSystemPython3(peerAuthOptions);
  // Launch the verified absolute system interpreter in isolated mode (-I) with site
  // startup disabled (-S), bytecode disabled (-B), minimal scrubbed env, and safe cwd ("/")
  // so project files and inherited PATH/PYTHON* variables can never execute during imports.
  const child = spawn(pythonPath, ["-I", "-S", "-B", "-c", PYTHON_SETTINGS_TX_SCRIPT], {
    cwd: "/",
    stdio: ["pipe", "pipe", "pipe"],
    env: isolatedSettingsHelperEnv(),
  });
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk: string) => {
    if (stderr.length < 4096) stderr += chunk;
  });

  const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const lines: string[] = [];
  let waitingResolve: ((line: string | null) => void) | null = null;
  let closed = false;

  rl.on("line", (line) => {
    if (waitingResolve !== null) {
      const resolveNext = waitingResolve;
      waitingResolve = null;
      resolveNext(line);
    } else {
      lines.push(line);
    }
  });
  rl.on("close", () => {
    closed = true;
    if (waitingResolve !== null) {
      const resolveNext = waitingResolve;
      waitingResolve = null;
      resolveNext(null);
    }
  });

  const nextLine = (): Promise<string | null> => {
    if (lines.length > 0) return Promise.resolve(lines.shift()!);
    if (closed) return Promise.resolve(null);
    return new Promise((resolveLine) => {
      waitingResolve = resolveLine;
    });
  };

  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    child.kill("SIGKILL");
  }, timeoutMs);

  const exitPromise = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(
    (resolveExit, rejectExit) => {
      child.on("error", (err) => {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          rejectExit(new ClaudeSettingsIoError(
            "python_unavailable",
            "Refusing Claude settings I/O: system python3 helper is unavailable (python3 missing).",
          ));
          return;
        }
        rejectExit(err);
      });
      child.on("close", (code, signal) => resolveExit({ code, signal }));
    },
  );

  try {
    const tmpName = mode === "write"
      ? `.${target.fileName}.tmp.${process.pid}.${randomUUID()}`
      : null;
    child.stdin.write(
      `${JSON.stringify({
        base_dir: target.baseDir,
        relative_segments: [...target.relativeDirSegments],
        file_name: target.fileName,
        display_path: target.displayPath,
        mode,
        ...(tmpName === null ? {} : { tmp_name: tmpName }),
      })}\n`,
    );

    const readLine = await nextLine();
    if (timedOut) {
      throw new ClaudeSettingsIoError(
        "timeout",
        `Timed out accessing Claude settings file: ${target.displayPath}`,
      );
    }
    if (readLine === null) {
      await exitPromise;
      throw new ClaudeSettingsIoError(
        "helper_failed",
        `Claude settings I/O helper exited unexpectedly${stderr ? `: ${stderr.trim()}` : ""}`,
      );
    }
    const readReply = JSON.parse(readLine) as HelperReply;
    if (!readReply.ok) {
      throw new ClaudeSettingsIoError(
        readReply.code ?? "io_error",
        readReply.message ?? `Could not access Claude settings file: ${target.displayPath}`,
      );
    }

    const exists = readReply.exists === true;
    const content = typeof readReply.content === "string" ? readReply.content : null;

    if (mode === "write" && onRead !== undefined) {
      let decision: { commit: true; payload: string } | { commit: false };
      try {
        decision = await onRead(exists, content);
      } catch (error) {
        try {
          child.stdin.write(`${JSON.stringify({ action: "abort" })}\n`);
          child.stdin.end();
        } catch {
          // Best-effort abort signal.
        }
        throw error;
      }
      if (!decision.commit) {
        child.stdin.write(`${JSON.stringify({ action: "abort" })}\n`);
        child.stdin.end();
      } else {
        child.stdin.write(
          `${JSON.stringify({ action: "commit", content: decision.payload })}\n`,
        );
        child.stdin.end();
        const commitLine = await nextLine();
        if (timedOut) {
          throw new ClaudeSettingsIoError(
            "timeout",
            `Timed out writing Claude settings file: ${target.displayPath}`,
          );
        }
        if (commitLine === null) {
          await exitPromise;
          throw new ClaudeSettingsIoError(
            "helper_failed",
            `Claude settings I/O helper exited before commit${stderr ? `: ${stderr.trim()}` : ""}`,
          );
        }
        const commitReply = JSON.parse(commitLine) as HelperReply;
        if (!commitReply.ok || commitReply.committed !== true) {
          throw new ClaudeSettingsIoError(
            commitReply.code ?? "write_failed",
            commitReply.message ?? `Could not write Claude settings file: ${target.displayPath}`,
          );
        }
      }
    } else {
      child.stdin.end();
    }

    const exit = await exitPromise;
    if (timedOut) {
      throw new ClaudeSettingsIoError(
        "timeout",
        `Timed out accessing Claude settings file: ${target.displayPath}`,
      );
    }
    if (exit.code !== 0) {
      throw new ClaudeSettingsIoError(
        "helper_failed",
        `Claude settings I/O helper failed with exit code ${exit.code}${stderr ? `: ${stderr.trim()}` : ""}`,
      );
    }
    return { exists, content };
  } finally {
    clearTimeout(timer);
    rl.close();
    if (child.exitCode === null && child.signalCode === null) {
      child.kill("SIGKILL");
    }
  }
}

export async function readClaudeSettingsFile(
  target: ClaudeSettingsIoTarget,
  options: ReadClaudeSettingsOptions = {},
): Promise<Record<string, unknown>> {
  const timeoutMs = options.timeoutMs ?? CLAUDE_SETTINGS_IO_TIMEOUT_MS;
  try {
    const { exists, content } = await runSettingsTransaction(
      target,
      "read",
      timeoutMs,
      options.peerAuthOptions,
    );
    if (!exists || content === null) return {};
    return parseSettingsObject(content, target.displayPath);
  } catch (error) {
    if (
      !options.refuseSymlink &&
      error instanceof ClaudeSettingsIoError &&
      (error.code === "symlink_dir" ||
        error.code === "symlink_file" ||
        error.code === "not_dir" ||
        error.code === "not_file" ||
        error.code === "hard_link")
    ) {
      return {};
    }
    throw error;
  }
}

export async function transactClaudeSettingsFile(
  target: ClaudeSettingsIoTarget,
  transform: (
    current: Record<string, unknown>,
  ) => Record<string, unknown> | Promise<Record<string, unknown>>,
  options: TransactClaudeSettingsOptions = {},
): Promise<Record<string, unknown>> {
  const timeoutMs = options.timeoutMs ?? CLAUDE_SETTINGS_IO_TIMEOUT_MS;
  let committed: Record<string, unknown> = {};
  await runSettingsTransaction(
    target,
    "write",
    timeoutMs,
    options.peerAuthOptions,
    async (exists, content) => {
      const current = exists && content !== null
        ? parseSettingsObject(content, target.displayPath)
        : {};
      const updated = await transform(current);
      if (options.beforeCommit !== undefined) {
        await options.beforeCommit();
      }
      committed = updated;
      return { commit: true, payload: `${JSON.stringify(updated, null, 2)}\n` };
    },
  );
  return committed;
}
