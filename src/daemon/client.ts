/**
 * Authenticated local `cswarm` daemon client & runtime verifier (Phase B1, blueprint §5.1 & §8 Criterion #4).
 *
 * Verifies owned non-symlink daemonHome (`0700`), `daemon-runtime.json` (`O_NOFOLLOW`, `0600`),
 * live daemon PID, confined Unix socket (`0600`, non-symlink) OR exact loopback `127.0.0.1` URL,
 * and confined `0600` per-instance bearer token file before sending any RPC.
 */
import { lstat, realpath } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { join } from "node:path";
import {
  DaemonSecurityError,
  MAX_DAEMON_METADATA_BYTES,
  MIN_DAEMON_TOKEN_CHARS,
  assertOwnedNonSymlinkDir,
  isPathConfinedInside,
  isPidAlive,
  readOwnedSecretFile,
  redactDaemonSecret,
} from "./auth.js";
import type {
  JsonRpcResponseEnvelope,
  LocalDaemonCapabilities,
  LocalDaemonHealthResult,
  LocalDaemonMethod,
  LocalDaemonRuntimeMetadata,
  LocalDiffSnapshot,
  LocalExecutionRunRecord,
  LocalPinnedContextClaim,
  LocalProviderInfo,
  LocalT3StatusResult,
  LocalTerminalPollResult,
  LocalTerminalSessionSummary,
  LocalWorktreeRecord,
} from "./types.js";

export const DAEMON_RPC_TIMEOUT_MS = 10_000;
const MAX_DAEMON_RESPONSE_BYTES = 1024 * 1024;
const MAX_TOKEN_FILE_BYTES = 4 * 1024;

export interface VerifiedLocalDaemonConnection {
  readonly daemonHome: string;
  readonly metadata: LocalDaemonRuntimeMetadata;
  readonly token: string;
}

export class LocalDaemonRpcError extends Error {
  readonly code: string;
  readonly rpcCode: number;

  constructor(code: string, message: string, rpcCode = -32000) {
    super(message);
    this.name = "LocalDaemonRpcError";
    this.code = code;
    this.rpcCode = rpcCode;
  }
}

export async function verifyDaemonRuntime(daemonHome: string): Promise<VerifiedLocalDaemonConnection> {
  const canonicalHome = await assertOwnedNonSymlinkDir(daemonHome, "daemonHome");
  const runtimePath = join(canonicalHome, "daemon-runtime.json");
  const rawMeta = await readOwnedSecretFile(runtimePath, MAX_DAEMON_METADATA_BYTES, "daemon-runtime.json");

  let parsed: Partial<LocalDaemonRuntimeMetadata>;
  try {
    parsed = JSON.parse(rawMeta) as Partial<LocalDaemonRuntimeMetadata>;
  } catch {
    throw new DaemonSecurityError("invalid_runtime_metadata", "daemon-runtime.json is malformed JSON.", 403);
  }

  if (
    parsed.version !== 1 ||
    typeof parsed.daemonId !== "string" ||
    parsed.daemonId.length === 0 ||
    typeof parsed.pid !== "number" ||
    !Number.isSafeInteger(parsed.pid) ||
    parsed.pid < 1 ||
    (parsed.transport !== "unix" && parsed.transport !== "loopback") ||
    typeof parsed.endpoint !== "string" ||
    typeof parsed.tokenFile !== "string" ||
    typeof parsed.startedAt !== "string"
  ) {
    throw new DaemonSecurityError("invalid_runtime_metadata", "daemon-runtime.json failed schema validation.", 403);
  }

  if (!isPidAlive(parsed.pid)) {
    throw new DaemonSecurityError("daemon_not_running", `Local daemon pid ${parsed.pid} is not alive.`, 503);
  }

  if (parsed.transport === "unix") {
    const sockStat = await lstat(parsed.endpoint).catch(() => null);
    if (!sockStat || sockStat.isSymbolicLink() || !sockStat.isSocket()) {
      throw new DaemonSecurityError("invalid_socket", "Daemon Unix socket does not exist or is a symlink.", 403);
    }
    if (process.getuid && sockStat.uid !== process.getuid()) {
      throw new DaemonSecurityError("untrusted_owner", "Daemon Unix socket is not owned by the current user.", 403);
    }
    if (process.platform !== "win32" && (sockStat.mode & 0o077) !== 0) {
      throw new DaemonSecurityError("insecure_permissions", "Daemon Unix socket must have 0600 permissions.", 403);
    }
    const canonicalSock = await realpath(parsed.endpoint);
    if (!isPathConfinedInside(canonicalSock, canonicalHome)) {
      throw new DaemonSecurityError("socket_outside_home", "Daemon Unix socket escapes daemonHome.", 403);
    }
  } else {
    let url: URL;
    try {
      url = new URL(parsed.endpoint);
    } catch {
      throw new DaemonSecurityError("invalid_endpoint", "Loopback daemon endpoint URL is malformed.", 403);
    }
    if (
      url.protocol !== "http:" ||
      url.hostname !== "127.0.0.1" ||
      url.pathname !== "/rpc" ||
      url.username ||
      url.password ||
      !url.port ||
      parsed.port !== Number(url.port)
    ) {
      throw new DaemonSecurityError("invalid_endpoint", "Loopback daemon endpoint must be http://127.0.0.1:<port>/rpc.", 403);
    }
  }

  const canonicalTokenPath = await realpath(parsed.tokenFile).catch(() => null);
  if (!canonicalTokenPath || !isPathConfinedInside(canonicalTokenPath, canonicalHome)) {
    throw new DaemonSecurityError("token_outside_home", "Daemon token file escapes daemonHome.", 403);
  }
  const token = (await readOwnedSecretFile(parsed.tokenFile, MAX_TOKEN_FILE_BYTES, "daemon.token")).trim();
  if (token.length < MIN_DAEMON_TOKEN_CHARS || /[\x00-\x20\x7f]/.test(token)) {
    throw new DaemonSecurityError("invalid_token", "Daemon bearer token failed length/character policy.", 403);
  }

  const metadata: LocalDaemonRuntimeMetadata = Object.freeze({
    version: 1,
    daemonId: parsed.daemonId,
    pid: parsed.pid,
    transport: parsed.transport,
    endpoint: parsed.endpoint,
    ...(parsed.host ? { host: parsed.host } : {}),
    ...(parsed.port !== undefined ? { port: parsed.port } : {}),
    tokenFile: parsed.tokenFile,
    startedAt: parsed.startedAt,
    allowedOrigins: Array.isArray(parsed.allowedOrigins) ? parsed.allowedOrigins : [],
  });

  return {
    daemonHome: canonicalHome,
    metadata,
    token,
  };
}

export class LocalDaemonClient {
  private readonly metadata: LocalDaemonRuntimeMetadata;
  private readonly token: string;
  private readonly origin?: string;
  private readonly requestTimeoutMs: number;
  private nextId = 1;

  constructor(options: {
    readonly metadata: LocalDaemonRuntimeMetadata;
    readonly token: string;
    readonly origin?: string;
    readonly requestTimeoutMs?: number;
  }) {
    if (options.token.length < MIN_DAEMON_TOKEN_CHARS) {
      throw new DaemonSecurityError("invalid_token", "Daemon client requires a valid per-instance bearer token.", 401);
    }
    this.metadata = options.metadata;
    this.token = options.token;
    this.origin = options.origin;
    this.requestTimeoutMs = options.requestTimeoutMs ?? DAEMON_RPC_TIMEOUT_MS;
  }

  static async connectFromHome(
    daemonHome: string,
    options: { readonly origin?: string; readonly requestTimeoutMs?: number } = {},
  ): Promise<LocalDaemonClient> {
    const verified = await verifyDaemonRuntime(daemonHome);
    return new LocalDaemonClient({
      metadata: verified.metadata,
      token: verified.token,
      origin: options.origin,
      requestTimeoutMs: options.requestTimeoutMs,
    });
  }

  async call<T = Record<string, unknown>>(
    method: LocalDaemonMethod,
    params: Record<string, unknown> = {},
    signal?: AbortSignal,
  ): Promise<T> {
    const id = this.nextId++;
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id,
      method,
      params,
    });
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "Content-Length": String(Buffer.byteLength(body, "utf8")),
      Authorization: `Bearer ${this.token}`,
      ...(this.origin ? { Origin: this.origin } : {}),
    };

    const rawResponse = await new Promise<{ status: number; text: string }>((resolve, reject) => {
      const reqOpts =
        this.metadata.transport === "unix"
          ? {
              socketPath: this.metadata.endpoint,
              path: "/rpc",
              method: "POST",
              headers: {
                ...headers,
                Host: "localhost",
              },
              timeout: this.requestTimeoutMs,
            }
          : {
              hostname: "127.0.0.1",
              port: this.metadata.port!,
              path: "/rpc",
              method: "POST",
              headers: {
                ...headers,
                Host: `127.0.0.1:${this.metadata.port!}`,
              },
              timeout: this.requestTimeoutMs,
            };

      const req = httpRequest(reqOpts, (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer | string) => {
          const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
          total += buf.byteLength;
          if (total > MAX_DAEMON_RESPONSE_BYTES) {
            res.destroy();
            reject(new LocalDaemonRpcError("response_too_large", "Daemon RPC response exceeded 1 MiB cap."));
            return;
          }
          chunks.push(buf);
        });
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            text: Buffer.concat(chunks).toString("utf8"),
          });
        });
        res.on("error", (err) => {
          reject(new LocalDaemonRpcError("transport_error", redactDaemonSecret(err.message, this.token)));
        });
      });

      const onAbort = () => {
        req.destroy(new Error("RPC request aborted."));
      };
      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
        req.once("close", () => signal.removeEventListener("abort", onAbort));
      }

      req.on("timeout", () => {
        req.destroy(new Error("Local daemon RPC timed out."));
      });
      req.on("error", (err) => {
        reject(new LocalDaemonRpcError("transport_error", redactDaemonSecret(err.message, this.token)));
      });
      req.end(body);
    });

    let envelope: JsonRpcResponseEnvelope<T>;
    try {
      envelope = JSON.parse(rawResponse.text) as JsonRpcResponseEnvelope<T>;
    } catch {
      throw new LocalDaemonRpcError(
        `http_${rawResponse.status}`,
        redactDaemonSecret(`Unexpected non-JSON daemon response (HTTP ${rawResponse.status}).`, this.token),
      );
    }

    if ("error" in envelope) {
      throw new LocalDaemonRpcError(
        envelope.error.errorCode,
        redactDaemonSecret(envelope.error.message, this.token),
        envelope.error.code,
      );
    }
    if (rawResponse.status < 200 || rawResponse.status >= 300) {
      throw new LocalDaemonRpcError(`http_${rawResponse.status}`, `Daemon RPC failed with HTTP ${rawResponse.status}.`);
    }
    return envelope.result;
  }

  health(signal?: AbortSignal): Promise<LocalDaemonHealthResult> {
    return this.call<LocalDaemonHealthResult>("daemon.health", {}, signal);
  }

  capabilities(signal?: AbortSignal): Promise<LocalDaemonCapabilities> {
    return this.call<LocalDaemonCapabilities>("daemon.capabilities", {}, signal);
  }

  async listProviders(signal?: AbortSignal): Promise<readonly LocalProviderInfo[]> {
    const res = await this.call<{ providers: LocalProviderInfo[] }>("daemon.providers.list", {}, signal);
    return res.providers;
  }

  async listRuns(
    input: { readonly workspaceId: string; readonly threadId?: string },
    signal?: AbortSignal,
  ): Promise<readonly LocalExecutionRunRecord[]> {
    const res = await this.call<{ runs: LocalExecutionRunRecord[] }>(
      "daemon.runs.list",
      {
        workspaceId: input.workspaceId,
        ...(input.threadId ? { threadId: input.threadId } : {}),
      },
      signal,
    );
    return res.runs;
  }

  async startRun(
    input: {
      readonly workspaceId: string;
      readonly threadId: string;
      readonly provider: string;
      readonly cwd: string;
      readonly prompt: string;
    },
    signal?: AbortSignal,
  ): Promise<LocalExecutionRunRecord> {
    const res = await this.call<{ run: LocalExecutionRunRecord }>("daemon.runs.start", input, signal);
    return res.run;
  }

  async cancelRun(
    input: { readonly workspaceId: string; readonly runId: string },
    signal?: AbortSignal,
  ): Promise<LocalExecutionRunRecord> {
    const res = await this.call<{ run: LocalExecutionRunRecord }>("daemon.runs.cancel", input, signal);
    return res.run;
  }

  async listWorktrees(
    input: { readonly repoRoot: string },
    signal?: AbortSignal,
  ): Promise<readonly LocalWorktreeRecord[]> {
    const res = await this.call<{ worktrees: LocalWorktreeRecord[] }>("daemon.worktrees.list", input, signal);
    return res.worktrees;
  }

  async createWorktree(
    input: {
      readonly repoRoot: string;
      readonly worktreePath: string;
      readonly branch: string;
      readonly baseRef?: string;
    },
    signal?: AbortSignal,
  ): Promise<LocalWorktreeRecord> {
    const res = await this.call<{ worktree: LocalWorktreeRecord }>(
      "daemon.worktrees.create",
      {
        repoRoot: input.repoRoot,
        worktreePath: input.worktreePath,
        branch: input.branch,
        ...(input.baseRef !== undefined ? { baseRef: input.baseRef } : {}),
      },
      signal,
    );
    return res.worktree;
  }

  removeWorktree(
    input: {
      readonly repoRoot: string;
      readonly worktreePath: string;
      readonly force?: boolean;
    },
    signal?: AbortSignal,
  ): Promise<{ readonly removed: true; readonly path: string }> {
    return this.call<{ readonly removed: true; readonly path: string }>(
      "daemon.worktrees.remove",
      {
        repoRoot: input.repoRoot,
        worktreePath: input.worktreePath,
        ...(input.force !== undefined ? { force: input.force } : {}),
      },
      signal,
    );
  }

  readDiff(
    input: {
      readonly cwd: string;
      readonly baseRef?: string;
      readonly paths?: readonly string[];
      readonly maxBytes?: number;
    },
    signal?: AbortSignal,
  ): Promise<LocalDiffSnapshot> {
    return this.call<LocalDiffSnapshot>(
      "daemon.diffs.read",
      {
        cwd: input.cwd,
        ...(input.baseRef !== undefined ? { baseRef: input.baseRef } : {}),
        ...(input.paths !== undefined ? { paths: [...input.paths] } : {}),
        ...(input.maxBytes !== undefined ? { maxBytes: input.maxBytes } : {}),
      },
      signal,
    );
  }

  async openTerminal(
    input: { readonly workspaceId: string; readonly cwd: string },
    signal?: AbortSignal,
  ): Promise<LocalTerminalSessionSummary> {
    const res = await this.call<{ session: LocalTerminalSessionSummary }>("daemon.terminal.open", input, signal);
    return res.session;
  }

  writeTerminal(
    input: { readonly workspaceId: string; readonly sessionId: string; readonly data: string },
    signal?: AbortSignal,
  ): Promise<{ readonly writtenBytes: number }> {
    return this.call<{ readonly writtenBytes: number }>("daemon.terminal.write", input, signal);
  }

  pollTerminal(
    input: { readonly workspaceId: string; readonly sessionId: string; readonly afterCursor?: number },
    signal?: AbortSignal,
  ): Promise<LocalTerminalPollResult> {
    return this.call<LocalTerminalPollResult>(
      "daemon.terminal.poll",
      {
        workspaceId: input.workspaceId,
        sessionId: input.sessionId,
        ...(input.afterCursor !== undefined ? { afterCursor: input.afterCursor } : {}),
      },
      signal,
    );
  }

  async closeTerminal(
    input: { readonly workspaceId: string; readonly sessionId: string },
    signal?: AbortSignal,
  ): Promise<LocalTerminalSessionSummary> {
    const res = await this.call<{ session: LocalTerminalSessionSummary }>("daemon.terminal.close", input, signal);
    return res.session;
  }

  getT3Status(signal?: AbortSignal): Promise<LocalT3StatusResult> {
    return this.call<LocalT3StatusResult>("daemon.t3.status", {}, signal);
  }

  cloudRead<T = Record<string, unknown>>(
    context: LocalPinnedContextClaim,
    request: {
      readonly resource: string;
      readonly workspaceId?: string;
      readonly payload?: Readonly<Record<string, unknown>>;
    },
    signal?: AbortSignal,
  ): Promise<T> {
    return this.call<T>(
      "daemon.cloud.read",
      {
        context,
        resource: request.resource,
        ...(request.workspaceId ? { workspaceId: request.workspaceId } : {}),
        ...(request.payload ? { payload: request.payload } : {}),
      },
      signal,
    );
  }

  cloudCommand<T = Record<string, unknown>>(
    context: LocalPinnedContextClaim,
    request: {
      readonly commandId: string;
      readonly workspaceId: string;
      readonly scope?: "workspace" | "account";
      readonly command: Readonly<Record<string, unknown>>;
    },
    signal?: AbortSignal,
  ): Promise<T> {
    return this.call<T>(
      "daemon.cloud.command",
      {
        context,
        commandId: request.commandId,
        workspaceId: request.workspaceId,
        ...(request.scope ? { scope: request.scope } : {}),
        command: request.command,
      },
      signal,
    );
  }
}
