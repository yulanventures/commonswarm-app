/**
 * Authenticated local `cswarm` daemon server (Phase B1, blueprint §5, §5.1, §7, & §8 Criterion #4).
 *
 * Supports two owner-protected local transports:
 *   1. Owner-only Unix domain socket (`0600` socket inside `0700` daemonHome, default on POSIX)
 *   2. Loopback-only HTTP (`http://127.0.0.1:<port>/rpc`, rejecting all non-127.0.0.1 binds)
 *
 * BOTH transports enforce per-instance `0600` Bearer token auth (constant-time comparison),
 * strict Host/Origin/Sec-Fetch-Site/Content-Type checks, 256 KiB body cap, strict allowlisted
 * JSON-RPC 2.0 methods (zero arbitrary shell `exec`), workspace-root cwd confinement, and
 * single-instance live-PID lock ownership.
 */
import { randomUUID } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { chmod, lstat, open, realpath, unlink } from "node:fs/promises";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import {
  DaemonSecurityError,
  MAX_DAEMON_METADATA_BYTES,
  MAX_DAEMON_RPC_BODY_BYTES,
  ensureDaemonHome,
  isPidAlive,
  mintDaemonToken,
  readOwnedSecretFile,
  redactDaemonSecret,
  validateAllowedOrigins,
  validateLocalHttpRequestSecurity,
  writeAtomicOwnerFile,
} from "./auth.js";
import { readLocalDiff } from "./diffs.js";
import {
  createProductionLocalRunExecutor,
  type LocalProviderExecutables,
} from "./executor.js";
import {
  LocalProviderBridge,
  type LocalRunExecutor,
  type T3BindingConfig,
} from "./provider-bridge.js";
import { LocalTerminalManager, detectOsTerminalSandboxBinary } from "./terminal.js";
import {
  createLocalWorktree,
  listLocalWorktrees,
  removeLocalWorktree,
} from "./worktrees.js";
import {
  LOCAL_DAEMON_METHODS,
  type JsonRpcErrorEnvelope,
  type JsonRpcResponseEnvelope,
  type LocalCloudDelegate,
  type LocalDaemonCapabilities,
  type LocalDaemonHealthResult,
  type LocalDaemonMethod,
  type LocalDaemonRuntimeMetadata,
  type LocalDaemonTransportKind,
  type LocalPinnedContextClaim,
  type LocalProviderInfo,
} from "./types.js";
import type { VerifyT3RuntimeInput } from "../cloud/native-wake-t3.js";

export interface LocalDaemonServerOptions {
  readonly daemonHome: string;
  readonly transport?: LocalDaemonTransportKind;
  /** Only valid when transport === "loopback"; defaults to 0 (ephemeral port). */
  readonly port?: number;
  /** Optional bind host; ONLY "127.0.0.1" is permitted for loopback transport. */
  readonly host?: string;
  readonly workspaceRoots?: readonly string[];
  readonly allowedOrigins?: readonly string[];
  readonly providers?: readonly LocalProviderInfo[];
  readonly providerExecutables?: LocalProviderExecutables;
  readonly executor?: LocalRunExecutor;
  readonly maxActiveRuns?: number;
  /** Opt-in flag enabling OS-sandboxed local terminal sessions (false by default). */
  readonly allowTerminal?: boolean;
  readonly maxTerminalSessions?: number;
  readonly terminalShellExecutable?: string;
  readonly terminalPlatform?: NodeJS.Platform;
  readonly terminalSandboxExecutable?: string | null;
  readonly t3Binding?: T3BindingConfig | null;
  readonly verifyT3Options?: Omit<VerifyT3RuntimeInput, "t3Home" | "projectId" | "threadId" | "authTokenFile">;
  readonly cloudDelegate?: LocalCloudDelegate | null;
  readonly capabilities?: Partial<LocalDaemonCapabilities>;
  readonly now?: () => Date;
}

const RUNTIME_FILENAME = "daemon-runtime.json";
const TOKEN_FILENAME = "daemon.token";
const LOCK_FILENAME = "daemon.lock";
const SOCKET_FILENAME = "daemon.sock";
const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const RESOURCE_RE = /^[a-z0-9_]{1,64}$/;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function assertNoForbiddenKeys(value: unknown, depth = 0): void {
  if (depth > 16 || value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) assertNoForbiddenKeys(item, depth + 1);
    return;
  }
  for (const key of Object.keys(value as Record<string, unknown>)) {
    if (FORBIDDEN_JSON_KEYS.has(key)) {
      throw new DaemonSecurityError("invalid_params", `Forbidden key in RPC payload: ${key}.`, 400);
    }
    assertNoForbiddenKeys((value as Record<string, unknown>)[key], depth + 1);
  }
}

function parsePinnedContext(raw: unknown): LocalPinnedContextClaim {
  if (!isPlainRecord(raw)) {
    throw new DaemonSecurityError("invalid_params", "context must be an object.", 400);
  }
  if (typeof raw.userId !== "string" || !ID_RE.test(raw.userId)) {
    throw new DaemonSecurityError("invalid_params", "context.userId is invalid.", 400);
  }
  if (typeof raw.loginId !== "string" || !ID_RE.test(raw.loginId)) {
    throw new DaemonSecurityError("invalid_params", "context.loginId is invalid.", 400);
  }
  if (raw.workspaceId !== null && (typeof raw.workspaceId !== "string" || !ID_RE.test(raw.workspaceId))) {
    throw new DaemonSecurityError("invalid_params", "context.workspaceId must be a valid id or null.", 400);
  }
  if (typeof raw.viewGeneration !== "number" || !Number.isSafeInteger(raw.viewGeneration) || raw.viewGeneration < 0) {
    throw new DaemonSecurityError("invalid_params", "context.viewGeneration must be a non-negative integer.", 400);
  }
  return {
    userId: raw.userId,
    loginId: raw.loginId,
    workspaceId: raw.workspaceId,
    viewGeneration: raw.viewGeneration,
  };
}

function readBoundedJsonBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    req.on("data", (chunk: Buffer | string) => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      total += buf.byteLength;
      if (total > maxBytes) {
        req.pause();
        fail(new DaemonSecurityError("payload_too_large", "RPC request body exceeds 256 KiB limit.", 413));
        return;
      }
      chunks.push(buf);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", (err) => fail(err));
  });
}

function writeJsonResponse(
  res: ServerResponse,
  status: number,
  body: unknown,
  validatedOrigin: string | null,
): void {
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    Connection: "close",
  };
  if (validatedOrigin !== null) {
    headers["Access-Control-Allow-Origin"] = validatedOrigin;
    headers["Vary"] = "Origin";
  }
  const payload = JSON.stringify(body);
  res.writeHead(status, headers);
  res.end(payload);
}

export class LocalDaemonServer {
  private readonly options: LocalDaemonServerOptions;
  private readonly allowedOrigins: ReadonlySet<string>;
  private readonly now: () => Date;
  private readonly daemonId = `daemon_${randomUUID()}`;
  private readonly token = mintDaemonToken();

  private canonicalDaemonHome: string | null = null;
  private canonicalWorkspaceRoots: string[] = [];
  private bridge: LocalProviderBridge | null = null;
  private terminals: LocalTerminalManager | null = null;
  private server: Server | null = null;
  private metadata: LocalDaemonRuntimeMetadata | null = null;
  private expectedHost: string | null = null;
  private closed = false;

  constructor(options: LocalDaemonServerOptions) {
    if (options.host !== undefined && options.host !== "127.0.0.1") {
      throw new DaemonSecurityError("insecure_bind_host", "Local daemon loopback transport may ONLY bind 127.0.0.1.", 400);
    }
    this.options = options;
    this.allowedOrigins = validateAllowedOrigins(options.allowedOrigins);
    this.now = options.now ?? (() => new Date());
  }

  getRuntimeMetadata(): LocalDaemonRuntimeMetadata {
    if (!this.metadata) {
      throw new DaemonSecurityError("daemon_not_started", "Local daemon has not been started.", 500);
    }
    return this.metadata;
  }

  getTokenForInProcessTest(): string {
    return this.token;
  }

  getCapabilities(): LocalDaemonCapabilities {
    const custom = this.options.capabilities ?? {};
    const hasRoots = this.canonicalWorkspaceRoots.length > 0;
    const terminalReady = this.terminals
      ? this.terminals.isEnabled()
      : Boolean(this.options.allowTerminal) &&
        hasRoots &&
        detectOsTerminalSandboxBinary({
          platform: this.options.terminalPlatform,
          sandboxExecutable: this.options.terminalSandboxExecutable,
        }) !== null;
    return Object.freeze({
      supportsCloudWorkspaces: custom.supportsCloudWorkspaces ?? Boolean(this.options.cloudDelegate),
      supportsRealtimeSignals: custom.supportsRealtimeSignals ?? false,
      supportsLocalWorktrees: custom.supportsLocalWorktrees ?? hasRoots,
      supportsInlineDiffs: custom.supportsInlineDiffs ?? hasRoots,
      supportsTerminal: custom.supportsTerminal ?? terminalReady,
      supportsAcpProviders: custom.supportsAcpProviders ?? true,
    });
  }

  async start(): Promise<LocalDaemonRuntimeMetadata> {
    if (this.server) {
      return this.getRuntimeMetadata();
    }
    this.closed = false;
    const daemonHome = await ensureDaemonHome(this.options.daemonHome);
    this.canonicalDaemonHome = daemonHome;

    // Resolve and canonicalize registered workspace roots.
    const roots: string[] = [];
    for (const root of this.options.workspaceRoots ?? []) {
      const resolved = await realpath(root).catch(() => null);
      if (!resolved) {
        throw new DaemonSecurityError("invalid_workspace_root", `Workspace root does not exist: ${root}.`, 400);
      }
      const st = await lstat(resolved).catch(() => null);
      if (!st || !st.isDirectory()) {
        throw new DaemonSecurityError("invalid_workspace_root", `Workspace root is not a directory: ${root}.`, 400);
      }
      roots.push(resolved);
    }
    this.canonicalWorkspaceRoots = roots;

    const transport: LocalDaemonTransportKind =
      this.options.transport ?? (process.platform === "win32" ? "loopback" : "unix");
    if (transport === "unix" && process.platform === "win32") {
      throw new DaemonSecurityError("unsupported_transport", "Unix socket transport is unavailable on win32; use loopback.", 400);
    }

    await this.acquireSingleInstanceLock(daemonHome);

    const executor =
      this.options.executor ??
      createProductionLocalRunExecutor({
        executables: this.options.providerExecutables,
        t3Binding: this.options.t3Binding,
        verifyT3Options: this.options.verifyT3Options,
      });

    this.bridge = new LocalProviderBridge({
      canonicalWorkspaceRoots: this.canonicalWorkspaceRoots,
      providers: this.options.providers,
      executor,
      maxActiveRuns: this.options.maxActiveRuns,
      t3Binding: this.options.t3Binding,
      verifyT3Options: this.options.verifyT3Options,
      now: this.now,
    });

    this.terminals = new LocalTerminalManager({
      enabled: Boolean(this.options.allowTerminal),
      canonicalWorkspaceRoots: this.canonicalWorkspaceRoots,
      maxSessions: this.options.maxTerminalSessions,
      shellExecutable: this.options.terminalShellExecutable,
      platform: this.options.terminalPlatform,
      sandboxExecutable: this.options.terminalSandboxExecutable,
      daemonSecretToRedact: this.token,
      now: this.now,
    });

    const tokenFile = join(daemonHome, TOKEN_FILENAME);
    const runtimeFile = join(daemonHome, RUNTIME_FILENAME);
    const socketPath = join(daemonHome, SOCKET_FILENAME);

    try {
      // Write per-instance 0600 bearer token BEFORE exposing the socket or runtime metadata.
      await writeAtomicOwnerFile(tokenFile, `${this.token}\n`, 0o600);

      const server = createServer((req, res) => {
        void this.handleHttpRequest(req, res);
      });
      this.server = server;

      let endpoint: string;
      let boundPort: number | undefined;
      if (transport === "unix") {
        await unlink(socketPath).catch(() => {});
        await new Promise<void>((resolve, reject) => {
          server.once("error", reject);
          server.listen(socketPath, () => {
            server.off("error", reject);
            resolve();
          });
        });
        if (process.platform !== "win32") {
          await chmod(socketPath, 0o600);
        }
        this.expectedHost = null;
        endpoint = socketPath;
      } else {
        const requestedPort = this.options.port ?? 0;
        if (!Number.isInteger(requestedPort) || requestedPort < 0 || requestedPort > 65535) {
          throw new DaemonSecurityError("invalid_port", "Loopback port must be 0 or an integer in 1..65535.", 400);
        }
        await new Promise<void>((resolve, reject) => {
          server.once("error", reject);
          server.listen(requestedPort, "127.0.0.1", () => {
            server.off("error", reject);
            resolve();
          });
        });
        const addr = server.address() as AddressInfo | null;
        if (!addr || addr.address !== "127.0.0.1" || !addr.port) {
          throw new DaemonSecurityError("bind_failed", "Failed to bind local daemon strictly to 127.0.0.1.", 500);
        }
        boundPort = addr.port;
        this.expectedHost = `127.0.0.1:${boundPort}`;
        endpoint = `http://127.0.0.1:${boundPort}/rpc`;
      }

      const metadata: LocalDaemonRuntimeMetadata = Object.freeze({
        version: 1,
        daemonId: this.daemonId,
        pid: process.pid,
        transport,
        endpoint,
        ...(boundPort !== undefined ? { host: "127.0.0.1" as const, port: boundPort } : {}),
        tokenFile,
        startedAt: this.now().toISOString(),
        allowedOrigins: [...this.allowedOrigins],
      });
      this.metadata = metadata;
      await writeAtomicOwnerFile(runtimeFile, `${JSON.stringify(metadata, null, 2)}\n`, 0o600);
      return metadata;
    } catch (error) {
      await this.close().catch(() => {});
      throw error;
    }
  }

  private async acquireSingleInstanceLock(daemonHome: string): Promise<void> {
    const lockPath = join(daemonHome, LOCK_FILENAME);
    const payload = JSON.stringify({
      daemonId: this.daemonId,
      pid: process.pid,
      startedAt: this.now().toISOString(),
    });
    const flags =
      fsConstants.O_CREAT |
      fsConstants.O_EXCL |
      fsConstants.O_WRONLY |
      (fsConstants.O_NOFOLLOW ?? 0);

    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const handle = await open(lockPath, flags, 0o600);
        try {
          await handle.writeFile(payload, "utf8");
          await handle.sync();
        } finally {
          await handle.close();
        }
        if (process.platform !== "win32") {
          await chmod(lockPath, 0o600);
        }
        return;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
          throw error;
        }
        const existingRaw = await readOwnedSecretFile(lockPath, MAX_DAEMON_METADATA_BYTES, "daemon.lock").catch(() => null);
        if (existingRaw) {
          try {
            const parsed = JSON.parse(existingRaw) as { pid?: unknown };
            if (typeof parsed.pid === "number" && isPidAlive(parsed.pid)) {
              throw new DaemonSecurityError(
                "daemon_already_running",
                `Another local cswarm daemon (pid ${parsed.pid}) is already running in this daemon home.`,
                409,
              );
            }
          } catch (inner) {
            if (inner instanceof DaemonSecurityError) throw inner;
          }
        }
        // Stale lock from a dead process — remove once and retry exclusive create.
        await unlink(lockPath).catch(() => {});
        await unlink(join(daemonHome, SOCKET_FILENAME)).catch(() => {});
      }
    }
    throw new DaemonSecurityError("daemon_lock_contention", "Could not acquire local daemon lock.", 409);
  }

  private async handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    let validatedOrigin: string | null = null;
    try {
      const security = validateLocalHttpRequestSecurity({
        req,
        expectedHost: this.expectedHost,
        allowedOrigins: this.allowedOrigins,
        expectedToken: this.token,
      });
      validatedOrigin = security.origin;
    } catch (error) {
      const secErr = error instanceof DaemonSecurityError
        ? error
        : new DaemonSecurityError("unauthorized", "Request rejected.", 403);
      const envelope: JsonRpcErrorEnvelope = {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32001,
          errorCode: secErr.code,
          message: redactDaemonSecret(secErr.message, this.token),
        },
      };
      writeJsonResponse(res, secErr.httpStatus, envelope, null);
      return;
    }

    let rawBody: string;
    try {
      rawBody = await readBoundedJsonBody(req, MAX_DAEMON_RPC_BODY_BYTES);
    } catch (error) {
      const secErr = error instanceof DaemonSecurityError
        ? error
        : new DaemonSecurityError("invalid_request", "Failed to read request body.", 400);
      writeJsonResponse(
        res,
        secErr.httpStatus,
        {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32600,
            errorCode: secErr.code,
            message: redactDaemonSecret(secErr.message, this.token),
          },
        } satisfies JsonRpcErrorEnvelope,
        validatedOrigin,
      );
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      writeJsonResponse(
        res,
        400,
        {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32700,
            errorCode: "parse_error",
            message: "Invalid JSON-RPC payload.",
          },
        } satisfies JsonRpcErrorEnvelope,
        validatedOrigin,
      );
      return;
    }

    if (
      !isPlainRecord(parsed) ||
      parsed.jsonrpc !== "2.0" ||
      (typeof parsed.id !== "string" && typeof parsed.id !== "number") ||
      typeof parsed.method !== "string"
    ) {
      writeJsonResponse(
        res,
        400,
        {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32600,
            errorCode: "invalid_request",
            message: "Malformed JSON-RPC 2.0 request envelope.",
          },
        } satisfies JsonRpcErrorEnvelope,
        validatedOrigin,
      );
      return;
    }

    const requestId = parsed.id;
    const method = parsed.method;
    const params = parsed.params === undefined ? {} : parsed.params;

    if (!LOCAL_DAEMON_METHODS.has(method)) {
      writeJsonResponse(
        res,
        200,
        {
          jsonrpc: "2.0",
          id: requestId,
          error: {
            code: -32601,
            errorCode: "method_not_found",
            message: `Unsupported daemon RPC method: ${method}.`,
          },
        } satisfies JsonRpcErrorEnvelope,
        validatedOrigin,
      );
      return;
    }

    if (!isPlainRecord(params)) {
      writeJsonResponse(
        res,
        200,
        {
          jsonrpc: "2.0",
          id: requestId,
          error: {
            code: -32602,
            errorCode: "invalid_params",
            message: "RPC params must be a JSON object.",
          },
        } satisfies JsonRpcErrorEnvelope,
        validatedOrigin,
      );
      return;
    }

    try {
      assertNoForbiddenKeys(params);
      const result = await this.dispatchMethod(method as LocalDaemonMethod, params);
      const response: JsonRpcResponseEnvelope = {
        jsonrpc: "2.0",
        id: requestId,
        result,
      };
      writeJsonResponse(res, 200, response, validatedOrigin);
    } catch (error) {
      const code = error instanceof DaemonSecurityError ? -32002 : -32603;
      const errorCode = error instanceof DaemonSecurityError ? error.code : "internal_error";
      const message = error instanceof Error ? redactDaemonSecret(error.message, this.token) : "Internal daemon error.";
      writeJsonResponse(
        res,
        200,
        {
          jsonrpc: "2.0",
          id: requestId,
          error: {
            code,
            errorCode,
            message,
          },
        } satisfies JsonRpcErrorEnvelope,
        validatedOrigin,
      );
    }
  }

  private async dispatchMethod(method: LocalDaemonMethod, params: Record<string, unknown>): Promise<unknown> {
    const bridge = this.bridge;
    const meta = this.metadata;
    if (!bridge || !meta) {
      throw new DaemonSecurityError("daemon_not_started", "Daemon is not initialized.", 500);
    }

    switch (method) {
      case "daemon.health": {
        const result: LocalDaemonHealthResult = {
          status: "ok",
          daemonId: meta.daemonId,
          pid: meta.pid,
          transport: meta.transport,
          startedAt: meta.startedAt,
          activeRunCount: bridge.getActiveRunCount(),
          capabilities: this.getCapabilities(),
        };
        return result;
      }

      case "daemon.capabilities":
        return this.getCapabilities();

      case "daemon.providers.list":
        return { providers: bridge.listProviders() };

      case "daemon.runs.list": {
        if (typeof params.workspaceId !== "string") {
          throw new DaemonSecurityError("invalid_params", "workspaceId is required.", 400);
        }
        const threadId = typeof params.threadId === "string" ? params.threadId : undefined;
        return {
          runs: bridge.listRuns({
            workspaceId: params.workspaceId,
            ...(threadId !== undefined ? { threadId } : {}),
          }),
        };
      }

      case "daemon.runs.start": {
        if (
          typeof params.workspaceId !== "string" ||
          typeof params.threadId !== "string" ||
          typeof params.provider !== "string" ||
          typeof params.cwd !== "string" ||
          typeof params.prompt !== "string"
        ) {
          throw new DaemonSecurityError(
            "invalid_params",
            "workspaceId, threadId, provider, cwd, and prompt are required.",
            400,
          );
        }
        const run = await bridge.startRun({
          workspaceId: params.workspaceId,
          threadId: params.threadId,
          provider: params.provider,
          cwd: params.cwd,
          prompt: params.prompt,
        });
        return { run };
      }

      case "daemon.runs.cancel": {
        if (typeof params.workspaceId !== "string" || typeof params.runId !== "string") {
          throw new DaemonSecurityError("invalid_params", "workspaceId and runId are required.", 400);
        }
        return {
          run: bridge.cancelRun({
            workspaceId: params.workspaceId,
            runId: params.runId,
          }),
        };
      }

      case "daemon.worktrees.list": {
        if (typeof params.repoRoot !== "string" || params.repoRoot.length === 0) {
          throw new DaemonSecurityError("invalid_params", "repoRoot is required.", 400);
        }
        return {
          worktrees: await listLocalWorktrees(params.repoRoot, this.canonicalWorkspaceRoots),
        };
      }

      case "daemon.worktrees.create": {
        if (
          typeof params.repoRoot !== "string" ||
          typeof params.worktreePath !== "string" ||
          typeof params.branch !== "string"
        ) {
          throw new DaemonSecurityError("invalid_params", "repoRoot, worktreePath, and branch are required.", 400);
        }
        if (params.baseRef !== undefined && typeof params.baseRef !== "string") {
          throw new DaemonSecurityError("invalid_params", "baseRef must be a string.", 400);
        }
        return {
          worktree: await createLocalWorktree({
            repoRoot: params.repoRoot,
            worktreePath: params.worktreePath,
            branch: params.branch,
            ...(params.baseRef !== undefined ? { baseRef: params.baseRef } : {}),
            canonicalWorkspaceRoots: this.canonicalWorkspaceRoots,
          }),
        };
      }

      case "daemon.worktrees.remove": {
        if (typeof params.repoRoot !== "string" || typeof params.worktreePath !== "string") {
          throw new DaemonSecurityError("invalid_params", "repoRoot and worktreePath are required.", 400);
        }
        if (params.force !== undefined && typeof params.force !== "boolean") {
          throw new DaemonSecurityError("invalid_params", "force must be a boolean.", 400);
        }
        return removeLocalWorktree({
          repoRoot: params.repoRoot,
          worktreePath: params.worktreePath,
          ...(params.force !== undefined ? { force: params.force } : {}),
          canonicalWorkspaceRoots: this.canonicalWorkspaceRoots,
        });
      }

      case "daemon.diffs.read": {
        if (typeof params.cwd !== "string" || params.cwd.length === 0) {
          throw new DaemonSecurityError("invalid_params", "cwd is required.", 400);
        }
        if (params.baseRef !== undefined && typeof params.baseRef !== "string") {
          throw new DaemonSecurityError("invalid_params", "baseRef must be a string.", 400);
        }
        let paths: readonly string[] | undefined;
        if (params.paths !== undefined) {
          if (!Array.isArray(params.paths) || !params.paths.every((p) => typeof p === "string")) {
            throw new DaemonSecurityError("invalid_params", "paths must be an array of strings.", 400);
          }
          paths = params.paths as string[];
        }
        if (params.maxBytes !== undefined && (typeof params.maxBytes !== "number" || !Number.isSafeInteger(params.maxBytes))) {
          throw new DaemonSecurityError("invalid_params", "maxBytes must be an integer.", 400);
        }
        return readLocalDiff({
          cwd: params.cwd,
          ...(params.baseRef !== undefined ? { baseRef: params.baseRef } : {}),
          ...(paths !== undefined ? { paths } : {}),
          ...(params.maxBytes !== undefined ? { maxBytes: params.maxBytes } : {}),
          canonicalWorkspaceRoots: this.canonicalWorkspaceRoots,
        });
      }

      case "daemon.terminal.open": {
        const terminals = this.terminals;
        if (!terminals) {
          throw new DaemonSecurityError("terminal_disabled", "Local terminal manager is unavailable.", 403);
        }
        if (typeof params.workspaceId !== "string" || typeof params.cwd !== "string") {
          throw new DaemonSecurityError("invalid_params", "workspaceId and cwd are required.", 400);
        }
        return {
          session: await terminals.openSession({
            workspaceId: params.workspaceId,
            cwd: params.cwd,
          }),
        };
      }

      case "daemon.terminal.write": {
        const terminals = this.terminals;
        if (!terminals) {
          throw new DaemonSecurityError("terminal_disabled", "Local terminal manager is unavailable.", 403);
        }
        if (
          typeof params.workspaceId !== "string" ||
          typeof params.sessionId !== "string" ||
          typeof params.data !== "string"
        ) {
          throw new DaemonSecurityError("invalid_params", "workspaceId, sessionId, and data are required.", 400);
        }
        return terminals.writeInput({
          workspaceId: params.workspaceId,
          sessionId: params.sessionId,
          data: params.data,
        });
      }

      case "daemon.terminal.poll": {
        const terminals = this.terminals;
        if (!terminals) {
          throw new DaemonSecurityError("terminal_disabled", "Local terminal manager is unavailable.", 403);
        }
        if (typeof params.workspaceId !== "string" || typeof params.sessionId !== "string") {
          throw new DaemonSecurityError("invalid_params", "workspaceId and sessionId are required.", 400);
        }
        if (
          params.afterCursor !== undefined &&
          (typeof params.afterCursor !== "number" || !Number.isSafeInteger(params.afterCursor) || params.afterCursor < 0)
        ) {
          throw new DaemonSecurityError("invalid_params", "afterCursor must be a non-negative integer.", 400);
        }
        return terminals.pollOutput({
          workspaceId: params.workspaceId,
          sessionId: params.sessionId,
          ...(params.afterCursor !== undefined ? { afterCursor: params.afterCursor } : {}),
        });
      }

      case "daemon.terminal.close": {
        const terminals = this.terminals;
        if (!terminals) {
          throw new DaemonSecurityError("terminal_disabled", "Local terminal manager is unavailable.", 403);
        }
        if (typeof params.workspaceId !== "string" || typeof params.sessionId !== "string") {
          throw new DaemonSecurityError("invalid_params", "workspaceId and sessionId are required.", 400);
        }
        return {
          session: await terminals.closeSession({
            workspaceId: params.workspaceId,
            sessionId: params.sessionId,
          }),
        };
      }

      case "daemon.t3.status":
        return bridge.getT3Status();

      case "daemon.cloud.read": {
        if (!this.options.cloudDelegate) {
          throw new DaemonSecurityError("cloud_delegate_unavailable", "Cloud delegate is not attached to this daemon.", 501);
        }
        const context = parsePinnedContext(params.context);
        if (typeof params.resource !== "string" || !RESOURCE_RE.test(params.resource)) {
          throw new DaemonSecurityError("invalid_params", "resource must be a valid identifier.", 400);
        }
        let workspaceId: string | undefined;
        if (params.workspaceId !== undefined) {
          if (typeof params.workspaceId !== "string" || !ID_RE.test(params.workspaceId)) {
            throw new DaemonSecurityError("invalid_params", "workspaceId is invalid.", 400);
          }
          if (context.workspaceId !== null && context.workspaceId !== params.workspaceId) {
            throw new DaemonSecurityError("stale_context", "workspaceId does not match pinned context.", 403);
          }
          workspaceId = params.workspaceId;
        }
        const payload = params.payload !== undefined
          ? (isPlainRecord(params.payload) ? params.payload : (() => { throw new DaemonSecurityError("invalid_params", "payload must be an object.", 400); })())
          : undefined;
        return this.options.cloudDelegate.read(context, {
          resource: params.resource,
          ...(workspaceId !== undefined ? { workspaceId } : {}),
          ...(payload !== undefined ? { payload } : {}),
        });
      }

      case "daemon.cloud.command": {
        if (!this.options.cloudDelegate) {
          throw new DaemonSecurityError("cloud_delegate_unavailable", "Cloud delegate is not attached to this daemon.", 501);
        }
        const context = parsePinnedContext(params.context);
        if (typeof params.commandId !== "string" || !ID_RE.test(params.commandId)) {
          throw new DaemonSecurityError("invalid_params", "commandId is invalid.", 400);
        }
        if (typeof params.workspaceId !== "string" || !ID_RE.test(params.workspaceId)) {
          throw new DaemonSecurityError("invalid_params", "workspaceId is invalid.", 400);
        }
        const scope = params.scope === "account" ? "account" : params.scope === undefined || params.scope === "workspace"
          ? "workspace"
          : (() => { throw new DaemonSecurityError("invalid_params", "scope must be workspace or account.", 400); })();
        if (scope === "workspace" && context.workspaceId !== params.workspaceId) {
          throw new DaemonSecurityError("stale_context", "Command workspaceId does not match pinned active workspace.", 403);
        }
        if (!isPlainRecord(params.command) || typeof params.command.kind !== "string" || params.command.kind.length === 0) {
          throw new DaemonSecurityError("invalid_params", "command must be an object with a non-empty kind.", 400);
        }
        return this.options.cloudDelegate.command(context, {
          commandId: params.commandId,
          workspaceId: params.workspaceId,
          scope,
          command: params.command,
        });
      }
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;

    this.bridge?.cancelAllRuns();
    await Promise.allSettled([
      this.bridge?.waitForAllRunsToSettle() ?? Promise.resolve(),
      this.terminals?.closeAllSessions() ?? Promise.resolve(),
    ]);

    const server = this.server;
    this.server = null;
    if (server) {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeIdleConnections?.();
        server.closeAllConnections?.();
      });
    }

    const daemonHome = this.canonicalDaemonHome;
    if (daemonHome) {
      const lockPath = join(daemonHome, LOCK_FILENAME);
      let ownsLock = false;
      const lockRaw = await readOwnedSecretFile(lockPath, MAX_DAEMON_METADATA_BYTES, "daemon.lock").catch(() => null);
      if (lockRaw) {
        try {
          const parsed = JSON.parse(lockRaw) as { daemonId?: unknown };
          ownsLock = parsed.daemonId === this.daemonId;
        } catch {
          ownsLock = false;
        }
      }
      if (ownsLock) {
        await unlink(join(daemonHome, RUNTIME_FILENAME)).catch(() => {});
        await unlink(join(daemonHome, TOKEN_FILENAME)).catch(() => {});
        await unlink(join(daemonHome, SOCKET_FILENAME)).catch(() => {});
        await unlink(lockPath).catch(() => {});
      }
    }
  }
}
