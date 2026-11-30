/**
 * OS-sandboxed local terminal session manager for the `cswarm` daemon (Phase B2, blueprint §5 & §7).
 *
 * Security boundaries (security review B2 OS-enforced sandbox & kernel-backed reaping gate):
 * - Explicitly opt-in (`allowTerminal: true`); disabled by default (`terminal_disabled`).
 * - Kernel-backed filesystem, network, AND descendant PID-namespace containment/reaping is
 *   REQUIRED on every launch; unsupported platforms or missing sandbox binaries FAIL CLOSED
 *   (`sandbox_unavailable`, `isEnabled() === false`, `capabilities.supportsTerminal === false`):
 *     - Linux (`linux`): `bwrap` (bubblewrap) with `--unshare-all --die-with-parent
 *       --new-session` mounting only read-only system runtime dirs and read-write
 *       `matchedWorkspaceRoot` inside an isolated kernel PID/mount/IPC/UTS/network namespace
 *       so the kernel atomically reaps every descendant (even detached with closed pipes) on exit.
 *     - macOS (`darwin`), Windows (`win32`), and Linux without `bwrap`: FAIL CLOSED
 *       (`sandbox_unavailable`) because macOS Seatbelt does not provide kernel-backed PID-namespace
 *       descendant containment/reaping.
 * - Every session `cwd` MUST resolve strictly inside registered workspace roots.
 * - Spawns an allowlisted POSIX shell inside the OS sandbox (`shell: false`) with a strictly
 *   scrubbed environment and isolated POSIX process group (`detached: true`).
 * - Capacity (`maxTerminalSessions`) is checked AND reserved synchronously AFTER async
 *   `confinePathInsideRoots()` and retained until the sandbox container has BOTH exited and
 *   closed stdio (so descendants are reaped before any capacity slot is released).
 * - Sessions are strictly scoped to `(workspaceId, sessionId)` (zero cross-workspace access).
 * - Bounded input (`<= 16 KiB`, no NUL bytes), bounded output ring buffer (`128 KiB`),
 *   OSC/DCS escape stripping, and secret redaction on polled chunks.
 */
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import {
  DaemonSecurityError,
  confinePathInsideRoots,
  isPathConfinedInside,
  redactDaemonSecret,
} from "./auth.js";
import type {
  LocalTerminalPollResult,
  LocalTerminalSessionSummary,
} from "./types.js";

const DEFAULT_MAX_TERMINAL_SESSIONS = 4;
const MAX_RETAINED_CLOSED_SESSIONS = 64;
const MAX_TERMINAL_INPUT_BYTES = 16 * 1024;
const MAX_TERMINAL_BUFFER_BYTES = 128 * 1024;
export const TERMINAL_KILL_GRACE_MS = 1_500;
const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

const ALLOWED_DEFAULT_SHELLS = new Set(["/bin/sh", "/bin/bash", "/bin/zsh"]);
// Strip OSC (e.g. clipboard/window-title hijacking) and DCS control sequences while keeping readable output.
const UNSAFE_TERMINAL_SEQ_RE = /\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)|\u001bP[^\u001b]*\u001b\\/g;

export type OsTerminalSandboxKind = "linux-bwrap";

export interface OsTerminalSandboxSpec {
  readonly kind: OsTerminalSandboxKind;
  readonly command: string;
  readonly args: readonly string[];
}

interface ManagedTerminalSession {
  readonly sessionId: string;
  readonly workspaceId: string;
  readonly cwd: string;
  readonly createdAt: string;
  readonly child: ChildProcessWithoutNullStreams;
  readonly exitPromise: Promise<void>;
  readonly chunks: Array<{ readonly seq: number; readonly stream: "stdout" | "stderr"; readonly text: string }>;
  bufferBytes: number;
  nextSeq: number;
  closed: boolean;
  exitCode: number | null;
  truncated: boolean;
  closing: boolean;
  killTimer: ReturnType<typeof setTimeout> | null;
}

export interface LocalTerminalManagerOptions {
  readonly enabled: boolean;
  readonly canonicalWorkspaceRoots: readonly string[];
  readonly maxSessions?: number;
  readonly shellExecutable?: string;
  /** Optional platform override for fail-closed sandbox testing (defaults to `process.platform`). */
  readonly platform?: NodeJS.Platform;
  /** Optional Linux `bwrap` binary override for testing (ignored on non-Linux platforms, which always fail closed). */
  readonly sandboxExecutable?: string | null;
  readonly daemonSecretToRedact?: string;
  readonly now?: () => Date;
}

export function buildSanitizedTerminalEnv(baseEnv: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(baseEnv)) {
    if (v === undefined) continue;
    const upper = k.toUpperCase();
    if (
      upper === "NODE_OPTIONS" ||
      upper === "LD_PRELOAD" ||
      upper === "LD_LIBRARY_PATH" ||
      upper === "BASH_ENV" ||
      upper === "ENV" ||
      upper === "ZDOTDIR" ||
      upper === "CDPATH" ||
      upper === "IFS" ||
      upper.startsWith("DYLD_") ||
      upper.startsWith("CSWARM_") ||
      upper.startsWith("SUPABASE_") ||
      upper.startsWith("AUTH_") ||
      upper.startsWith("AWS_") ||
      upper.startsWith("GITHUB_") ||
      upper.startsWith("GH_") ||
      upper.startsWith("OPENAI_") ||
      upper.startsWith("ANTHROPIC_") ||
      upper.startsWith("GEMINI_") ||
      upper.startsWith("GOOGLE_") ||
      upper.endsWith("_TOKEN") ||
      upper.endsWith("_SECRET") ||
      upper.endsWith("_KEY") ||
      upper.endsWith("_PASSWORD") ||
      upper.includes("CREDENTIAL")
    ) {
      continue;
    }
    out[k] = v;
  }
  out.TERM = "xterm-256color";
  out.PAGER = "cat";
  return out;
}

function assertSafeSandboxPath(value: string, label: string): string {
  if (!value.startsWith("/") || /[\x00-\x1f\x7f]/.test(value)) {
    throw new DaemonSecurityError("invalid_sandbox_path", `${label} contains characters unsafe for OS sandbox policy.`, 400);
  }
  return value;
}

export function detectOsTerminalSandboxBinary(options: {
  readonly platform?: NodeJS.Platform;
  readonly sandboxExecutable?: string | null;
} = {}): { readonly kind: OsTerminalSandboxKind; readonly executable: string } | null {
  const platform = options.platform ?? process.platform;
  if (platform !== "linux") {
    // macOS (no kernel PID namespace in Seatbelt), win32, and other platforms fail closed
    // until a kernel-backed filesystem + descendant-reaping sandbox is available.
    return null;
  }
  if (options.sandboxExecutable === null) {
    return null;
  }

  const candidates = options.sandboxExecutable !== undefined
    ? [options.sandboxExecutable]
    : ["/usr/bin/bwrap", "/bin/bwrap"];
  for (const candidate of candidates) {
    if (candidate.startsWith("/") && !/[\x00-\x1f\x7f]/.test(candidate) && existsSync(candidate)) {
      return { kind: "linux-bwrap", executable: candidate };
    }
  }
  return null;
}

export function buildOsTerminalSandboxCommand(input: {
  readonly platform?: NodeJS.Platform;
  readonly sandboxExecutable?: string | null;
  readonly workspaceRoot: string;
  readonly cwd: string;
  readonly shellExecutable: string;
}): OsTerminalSandboxSpec {
  const platform = input.platform ?? process.platform;
  const detected = detectOsTerminalSandboxBinary({
    platform,
    sandboxExecutable: input.sandboxExecutable,
  });
  if (!detected) {
    throw new DaemonSecurityError(
      "sandbox_unavailable",
      `Kernel-backed terminal sandbox with descendant reaping is unavailable on platform ${platform}; refusing unsandboxed shell.`,
      501,
    );
  }

  const ws = assertSafeSandboxPath(input.workspaceRoot, "workspaceRoot");
  const cwd = assertSafeSandboxPath(input.cwd, "cwd");
  const sh = assertSafeSandboxPath(input.shellExecutable, "shellExecutable");

  const bwrapArgs: string[] = [
    "--unshare-all",
    "--die-with-parent",
    "--new-session",
    "--ro-bind", "/usr", "/usr",
    "--ro-bind", "/bin", "/bin",
    "--ro-bind-try", "/lib", "/lib",
    "--ro-bind-try", "/lib64", "/lib64",
    "--proc", "/proc",
    "--dev", "/dev",
    "--tmpfs", "/tmp",
    "--bind", ws, ws,
    "--chdir", cwd,
    "--",
    sh,
  ];
  return {
    kind: "linux-bwrap",
    command: detected.executable,
    args: bwrapArgs,
  };
}

function resolveTerminalShell(override?: string): string {
  if (override !== undefined) {
    if (!override.startsWith("/") || /[\x00-\x1f\x7f]/.test(override) || !existsSync(override)) {
      throw new DaemonSecurityError("invalid_shell", "Configured terminal shell executable is invalid.", 400);
    }
    return override;
  }
  for (const candidate of ["/bin/sh", "/bin/zsh", "/bin/bash"]) {
    if (ALLOWED_DEFAULT_SHELLS.has(candidate) && existsSync(candidate)) {
      return candidate;
    }
  }
  throw new DaemonSecurityError("shell_unavailable", "No allowlisted POSIX shell is available on this host.", 500);
}

export class LocalTerminalManager {
  private readonly enabled: boolean;
  private readonly canonicalWorkspaceRoots: readonly string[];
  private readonly maxSessions: number;
  private readonly shellExecutable?: string;
  private readonly platform: NodeJS.Platform;
  private readonly sandboxExecutable?: string | null;
  private readonly daemonSecretToRedact?: string;
  private readonly now: () => Date;

  private readonly sessions = new Map<string, ManagedTerminalSession>();
  private readonly inFlightSessions = new Set<string>();

  constructor(options: LocalTerminalManagerOptions) {
    this.enabled = options.enabled;
    this.canonicalWorkspaceRoots = options.canonicalWorkspaceRoots;
    const cap = options.maxSessions ?? DEFAULT_MAX_TERMINAL_SESSIONS;
    if (!Number.isInteger(cap) || cap < 1 || cap > 16) {
      throw new DaemonSecurityError("invalid_config", "maxSessions must be an integer in 1..16.", 400);
    }
    this.maxSessions = cap;
    this.shellExecutable = options.shellExecutable;
    this.platform = options.platform ?? process.platform;
    this.sandboxExecutable = options.sandboxExecutable;
    this.daemonSecretToRedact = options.daemonSecretToRedact;
    this.now = options.now ?? (() => new Date());
  }

  isEnabled(): boolean {
    if (!this.enabled || this.canonicalWorkspaceRoots.length === 0) return false;
    return (
      detectOsTerminalSandboxBinary({
        platform: this.platform,
        sandboxExecutable: this.sandboxExecutable,
      }) !== null
    );
  }

  getActiveSessionCount(): number {
    return this.inFlightSessions.size;
  }

  private assertEnabled(): void {
    if (!this.enabled) {
      throw new DaemonSecurityError(
        "terminal_disabled",
        "Local terminal sessions are disabled on this daemon (start with --allow-terminal to opt in).",
        403,
      );
    }
    if (
      detectOsTerminalSandboxBinary({
        platform: this.platform,
        sandboxExecutable: this.sandboxExecutable,
      }) === null
    ) {
      throw new DaemonSecurityError(
        "sandbox_unavailable",
        `Kernel-backed terminal sandbox with descendant reaping is unavailable on platform ${this.platform}; refusing unsandboxed shell.`,
        501,
      );
    }
  }

  async openSession(input: {
    readonly workspaceId: string;
    readonly cwd: string;
  }): Promise<LocalTerminalSessionSummary> {
    this.assertEnabled();
    if (!ID_RE.test(input.workspaceId)) {
      throw new DaemonSecurityError("invalid_params", "workspaceId must be a valid identifier.", 400);
    }

    const confinedCwd = await confinePathInsideRoots(input.cwd, this.canonicalWorkspaceRoots);
    const matchedRoot = this.canonicalWorkspaceRoots
      .filter((root) => isPathConfinedInside(confinedCwd, root))
      .sort((a, b) => b.length - a.length)[0];
    if (!matchedRoot) {
      throw new DaemonSecurityError("cwd_outside_workspace_root", "cwd is outside registered workspace roots.", 403);
    }
    const shellBin = resolveTerminalShell(this.shellExecutable);
    const sandboxSpec = buildOsTerminalSandboxCommand({
      platform: this.platform,
      sandboxExecutable: this.sandboxExecutable,
      workspaceRoot: matchedRoot,
      cwd: confinedCwd,
      shellExecutable: shellBin,
    });

    // Check AND reserve capacity synchronously AFTER async path validation (zero await gap).
    if (this.inFlightSessions.size >= this.maxSessions) {
      throw new DaemonSecurityError(
        "terminal_capacity_exceeded",
        `Maximum concurrent terminal sessions (${this.maxSessions}) reached.`,
        429,
      );
    }

    const sessionId = `term_${randomUUID()}`;
    this.inFlightSessions.add(sessionId);

    let child: ChildProcessWithoutNullStreams;
    try {
      child = spawn(sandboxSpec.command, [...sandboxSpec.args], {
        cwd: confinedCwd,
        env: buildSanitizedTerminalEnv(),
        stdio: ["pipe", "pipe", "pipe"],
        detached: true,
      });
    } catch (error) {
      this.inFlightSessions.delete(sessionId);
      throw new DaemonSecurityError(
        "terminal_spawn_failed",
        redactDaemonSecret(error instanceof Error ? error.message : String(error), this.daemonSecretToRedact),
        500,
      );
    }

    let resolveExit!: () => void;
    const exitPromise = new Promise<void>((resolve) => {
      resolveExit = resolve;
    });

    const session: ManagedTerminalSession = {
      sessionId,
      workspaceId: input.workspaceId,
      cwd: confinedCwd,
      createdAt: this.now().toISOString(),
      child,
      exitPromise,
      chunks: [],
      bufferBytes: 0,
      nextSeq: 1,
      closed: false,
      exitCode: null,
      truncated: false,
      closing: false,
      killTimer: null,
    };

    const appendChunk = (stream: "stdout" | "stderr", buf: Buffer | string) => {
      const rawText = typeof buf === "string" ? buf : buf.toString("utf8");
      const safeText = redactDaemonSecret(
        rawText.replace(UNSAFE_TERMINAL_SEQ_RE, ""),
        this.daemonSecretToRedact,
      );
      const bytes = Buffer.byteLength(safeText, "utf8");
      session.chunks.push({ seq: session.nextSeq++, stream, text: safeText });
      session.bufferBytes += bytes;
      while (session.bufferBytes > MAX_TERMINAL_BUFFER_BYTES && session.chunks.length > 1) {
        const dropped = session.chunks.shift()!;
        session.bufferBytes -= Buffer.byteLength(dropped.text, "utf8");
        session.truncated = true;
      }
    };

    let processExited = false;
    let stdioClosed = false;
    let recordedCode: number | null = null;

    const finalize = () => {
      if (session.closed) return;
      session.closed = true;
      session.exitCode = recordedCode;
      if (session.killTimer !== null) {
        clearTimeout(session.killTimer);
        session.killTimer = null;
      }
      // Release capacity ONLY once the sandbox container has exited AND stdio has closed
      // (so the Linux PID namespace has reaped every descendant).
      this.inFlightSessions.delete(sessionId);
      resolveExit();
      this.pruneClosedSessions();
    };

    child.stdin.on("error", () => {
      // Prevent uncaught EPIPE if the child exits concurrently with a stdin write.
    });
    child.stdout.on("data", (chunk: Buffer) => appendChunk("stdout", chunk));
    child.stderr.on("data", (chunk: Buffer) => appendChunk("stderr", chunk));
    child.once("error", (err) => {
      appendChunk("stderr", `terminal error: ${err.message}\n`);
      if (child.pid === undefined) {
        finalize();
      }
    });
    child.once("exit", (code) => {
      processExited = true;
      recordedCode = typeof code === "number" ? code : null;
      if (stdioClosed) {
        finalize();
      } else {
        // Container exited while a descendant kept a pipe open: force-terminate its process group.
        this.terminateSessionTree(session);
      }
    });
    child.once("close", (code) => {
      stdioClosed = true;
      if (recordedCode === null && typeof code === "number") {
        recordedCode = code;
      }
      if (processExited) {
        finalize();
      }
    });

    this.sessions.set(sessionId, session);
    return Object.freeze({
      sessionId: session.sessionId,
      workspaceId: session.workspaceId,
      cwd: session.cwd,
      createdAt: session.createdAt,
      closed: session.closed,
      exitCode: session.exitCode,
    });
  }

  private pruneClosedSessions(): void {
    if (this.sessions.size <= MAX_RETAINED_CLOSED_SESSIONS) return;
    for (const [id, session] of this.sessions.entries()) {
      if (this.sessions.size <= MAX_RETAINED_CLOSED_SESSIONS) break;
      if (session.closed) {
        session.chunks.length = 0;
        session.bufferBytes = 0;
        this.sessions.delete(id);
      }
    }
  }

  private requireWorkspaceSession(workspaceId: string, sessionId: string): ManagedTerminalSession {
    this.assertEnabled();
    if (!ID_RE.test(workspaceId) || !ID_RE.test(sessionId)) {
      throw new DaemonSecurityError("invalid_params", "workspaceId and sessionId must be valid identifiers.", 400);
    }
    const session = this.sessions.get(sessionId);
    if (!session || session.workspaceId !== workspaceId) {
      throw new DaemonSecurityError("terminal_not_found", "Terminal session not found in this workspace.", 404);
    }
    return session;
  }

  writeInput(input: {
    readonly workspaceId: string;
    readonly sessionId: string;
    readonly data: string;
  }): { readonly writtenBytes: number } {
    const session = this.requireWorkspaceSession(input.workspaceId, input.sessionId);
    if (session.closed || session.closing) {
      throw new DaemonSecurityError("terminal_closed", "Terminal session is already closed.", 409);
    }
    if (typeof input.data !== "string" || input.data.includes("\0")) {
      throw new DaemonSecurityError("invalid_terminal_input", "Terminal input must be a string without NUL bytes.", 400);
    }
    const bytes = Buffer.byteLength(input.data, "utf8");
    if (bytes > MAX_TERMINAL_INPUT_BYTES) {
      throw new DaemonSecurityError("input_too_large", "Terminal input exceeds 16 KiB limit.", 400);
    }
    session.child.stdin.write(input.data, "utf8");
    return Object.freeze({ writtenBytes: bytes });
  }

  pollOutput(input: {
    readonly workspaceId: string;
    readonly sessionId: string;
    readonly afterCursor?: number;
  }): LocalTerminalPollResult {
    const session = this.requireWorkspaceSession(input.workspaceId, input.sessionId);
    const after = typeof input.afterCursor === "number" && Number.isSafeInteger(input.afterCursor) && input.afterCursor >= 0
      ? input.afterCursor
      : 0;
    const matched = session.chunks.filter((c) => c.seq > after);
    const nextCursor = matched.length > 0 ? matched[matched.length - 1]!.seq : Math.max(after, session.nextSeq - 1);
    return Object.freeze({
      sessionId: session.sessionId,
      cursor: nextCursor,
      chunks: Object.freeze(matched),
      closed: session.closed,
      exitCode: session.exitCode,
      truncated: session.truncated,
    });
  }

  private signalSessionTree(child: ChildProcessWithoutNullStreams, sig: NodeJS.Signals): void {
    const pid = child.pid;
    if (typeof pid === "number" && pid > 0) {
      try {
        process.kill(-pid, sig);
        return;
      } catch {
        // Fall back to direct child kill if process group already exited.
      }
    }
    try {
      child.kill(sig);
    } catch {
      // Process already exited.
    }
  }

  private terminateSessionTree(session: ManagedTerminalSession): void {
    if (session.closed) return;
    if (!session.closing) {
      session.closing = true;
      try {
        session.child.stdin.end();
      } catch {
        // Ignore already-ended stdin.
      }
    }
    this.signalSessionTree(session.child, "SIGTERM");
    if (session.killTimer === null) {
      const timer = setTimeout(() => {
        session.killTimer = null;
        if (!session.closed) {
          this.signalSessionTree(session.child, "SIGKILL");
        }
      }, TERMINAL_KILL_GRACE_MS);
      timer.unref?.();
      session.killTimer = timer;
    }
  }

  async closeSession(input: {
    readonly workspaceId: string;
    readonly sessionId: string;
  }): Promise<LocalTerminalSessionSummary> {
    const session = this.requireWorkspaceSession(input.workspaceId, input.sessionId);
    if (!session.closed) {
      this.terminateSessionTree(session);
      await session.exitPromise;
    }

    return Object.freeze({
      sessionId: session.sessionId,
      workspaceId: session.workspaceId,
      cwd: session.cwd,
      createdAt: session.createdAt,
      closed: session.closed,
      exitCode: session.exitCode,
    });
  }

  async closeAllSessions(): Promise<void> {
    const active = [...this.sessions.values()].filter((s) => !s.closed);
    await Promise.allSettled(
      active.map((s) =>
        this.closeSession({
          workspaceId: s.workspaceId,
          sessionId: s.sessionId,
        }),
      ),
    );
  }
}
