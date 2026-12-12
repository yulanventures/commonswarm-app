/**
 * First-class security-hardened `--provider t3` native wake adapter and standalone
 * `cswarm receive serve` bridge for T3 Code threads (Phase B1, blueprint §5.1).
 *
 * Pinned T3 Code client/server contract (`pingdotgg/t3code` @ `9c5dea3b06f06f9882537fff85c97566fbf15892`):
 *   - `apps/server/src/serverRuntimeState.ts`: `<t3_home>/userdata/server-runtime.json`
 *     persists `{ version: 1, pid, host?, port, origin, startedAt, ... }`.
 *   - `apps/server/src/mcp/McpHttpServer.ts` + `apps/server/src/auth/EnvironmentAuth.ts`:
 *     `POST http://127.0.0.1:<port>/mcp` (Streamable HTTP MCP JSON-RPC 2.0) REQUIRES
 *     `Authorization: Bearer <token>` on EVERY request (returns `401 invalid_mcp_credential`
 *     on missing/wrong/expired credentials; rejects any `Origin` header with `403`; zero
 *     unauthenticated loopback fallback). Scoped MCP bearer tokens are minted via
 *     `t3 auth session issue --base-dir <t3_home> --subject mcp-client --scope orchestration:read --scope orchestration:operate --token-only`
 *     (or T3 MCP OAuth) and stored in an owner-only `0600` file (`--t3-auth-token-file` or
 *     `<t3_home>/userdata/rpc-token`).
 *   - `apps/server/src/mcp/AcpMcpStdioBridge.ts` + `packages/contracts/src/orchestratorMcp.ts`:
 *     Session lifecycle is `initialize` (protocol `2025-06-18`) -> `notifications/initialized` ->
 *     `tools/call` `t3_environment_read` -> `tools/call` `t3_thread_list` ->
 *     `tools/call` `t3_thread_send` (`mode: "queue"`) -> `DELETE /mcp`.
 *
 * Security & operational invariants:
 *   1. Fixed wake prompt ONLY (`assertFixedNativeWakePrompt`): message bodies, senders,
 *      subjects, and channel names never enter the wake prompt.
 *   2. Direct authenticated loopback `/mcp` HTTP client — ZERO unauthenticated fallback,
 *      ZERO `Origin` header, `redirect: "error"`, strict `http://127.0.0.1:<port>/mcp`,
 *      bounded response reading, and bearer token redaction from all errors/diagnostics.
 *   3. Exact pre-send runtime, credential, and identity verification:
 *      - owned non-symlink `<t3_home>` and `<t3_home>/userdata`
 *      - `server-runtime.json` opened atomically with `O_NOFOLLOW`: `host` omitted or
 *        `"127.0.0.1"`, valid TCP `port`, exact loopback `origin === "http://127.0.0.1:<port>"`,
 *        live PID (`process.kill(pid, 0)`)
 *      - exact `<t3_home>/userdata/environment-id` (`O_NOFOLLOW`)
 *      - owner-only `0600` non-symlink bearer token file (`O_NOFOLLOW`, `>= 16` non-control
 *        chars; runtime-declared `authTokenFile` confined inside `<t3_home>`)
 *      - authenticated `t3_environment_read` confirming exact `environmentId`
 *      - authenticated `t3_thread_list` confirming exact `(threadId, projectId)` match
 *        before any `t3_thread_send`.
 *   4. Positive wake-lease admission & generation fencing verified at all 3 gates (before
 *      opening the send gate, immediately before `t3_thread_send`, and after send before
 *      reporting success); file-locked `revoke()` never clobbers a replacement lease.
 *   5. Read-only unread recovery (`readAgentSignalPage` — never ACKs or observes deliveries
 *      on the agent's behalf), distinguishing `unread` vs `empty` vs `unavailable`.
 */
import { AgentQuarantine } from "./agent-quarantine.js";
import { randomUUID } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { lstat, open, realpath, unlink } from "node:fs/promises";
import { dirname, isAbsolute, join, sep } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { createWakeSubscriber, type WakeHandle } from "../listener/wake.js";
import { assertProfileIdentity } from "./agent-check.js";
import {
  AgentSetupError,
  openProfileCredential,
  privatePath,
  profileScopeKey,
  profileSessionContext,
  profileTarget,
} from "./agent-profile.js";
import {
  isValidT3Identifier,
  readReceiveBinding,
  receiveStatus,
  updateReceiveBinding,
} from "./agent-receive.js";
import { ThinCommandClient } from "./command-client.js";
import {
  assertFixedNativeWakePrompt,
  NativeWakeBridge,
  wakeSignalReader,
  resolveAuthorizedWakeBinding,
  type NativeWakeAdapter,
} from "./native-wake.js";
import {
  RenewalReauthorisationRequired,
  RenewalRevoked,
  RenewalSuspended,
} from "./renewal.js";
import { AgentSessionClient } from "./session-client.js";
import { AgentSessionManager } from "./session-manager.js";
import { sessionProofOf, type SessionContextDocument } from "./session-context.js";
import { bindSessionProof } from "./session-proof.js";
import {
  compareSignalCursor,
  readAgentSignalDirectory,
  readAgentSignalPage,
  signalReachesAgent,
  type SignalCursor,
} from "./signals.js";
import {
  FileLockTimeoutError,
  readSecureJsonFileIfPresent,
  withFileLock,
  writeSecureJsonFile,
} from "./storage.js";

const T3_WAKE_HEARTBEAT_MS = 5_000;
const T3_WAKE_POLL_MS = 30_000;
const T3_RPC_TIMEOUT_MS = 12_000;
const T3_MCP_PROTOCOL_VERSION = "2025-06-18";
const MAX_RUNTIME_JSON_BYTES = 64 * 1024;
const MAX_SMALL_FILE_BYTES = 4 * 1024;
const MAX_MCP_RESPONSE_BYTES = 512 * 1024;
const MAX_THREAD_LIST_PAGES = 20;
const MIN_RPC_TOKEN_CHARS = 16;

export interface T3BearerTokenAuth {
  readonly kind: "bearer_token_file";
  readonly tokenFilePath: string;
  readonly token: string;
}

export interface VerifiedT3RuntimeMetadata {
  readonly t3Home: string;
  readonly host: "127.0.0.1";
  readonly port: number;
  readonly origin: string;
  readonly mcpEndpoint: string;
  readonly pid: number;
  readonly environmentId: string;
  readonly projectId: string;
  readonly threadId: string;
  readonly auth: T3BearerTokenAuth;
}

export interface VerifiedT3Runtime {
  readonly t3Home: string;
  readonly host: "127.0.0.1";
  readonly port: number;
  readonly origin: string;
  readonly mcpEndpoint: string;
  readonly pid: number;
  readonly environmentId: string;
  readonly projectId: string;
  readonly threadId: string;
  readonly tokenFilePath: string;
}

function redactSecret(text: string, secret: string): string {
  const safe = secret && text.includes(secret) ? text.replaceAll(secret, "[REDACTED]") : text;
  return safe.slice(0, 240);
}

function defaultIsPidAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid < 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

async function assertOwnedNonSymlinkDir(dirPath: string, code: string, label: string): Promise<string> {
  if (!isAbsolute(dirPath) || /[\x00-\x1f\x7f]/.test(dirPath)) {
    throw new AgentSetupError(code, `${label} must be an absolute path without control characters.`);
  }
  const info = await lstat(dirPath).catch(() => null);
  if (!info || !info.isDirectory() || info.isSymbolicLink()) {
    throw new AgentSetupError(code, `${label} must be an existing non-symlink directory.`);
  }
  if (process.getuid && info.uid !== process.getuid()) {
    throw new AgentSetupError(code, `${label} must be owned by the current user.`);
  }
  return realpath(dirPath);
}

async function assertPathInsideResolvedDir(
  resolvedRoot: string,
  candidatePath: string,
  code: string,
  label: string,
): Promise<void> {
  if (!isAbsolute(candidatePath) || /[\x00-\x1f\x7f]/.test(candidatePath)) {
    throw new AgentSetupError(code, `${label} must be an absolute path without control characters.`);
  }
  const resolvedParent = await assertOwnedNonSymlinkDir(dirname(candidatePath), code, `${label} parent directory`);
  const prefix = resolvedRoot.endsWith(sep) ? resolvedRoot : `${resolvedRoot}${sep}`;
  if (resolvedParent !== resolvedRoot && !resolvedParent.startsWith(prefix)) {
    throw new AgentSetupError(code, `${label} must reside inside the pinned T3 home directory.`);
  }
}

/**
 * Atomically open a regular file with `O_NOFOLLOW` (no lstat->open TOCTOU),
 * verify ownership, optional `0600` permissions, and read bounded UTF-8 text.
 */
async function readOwnedRegularFileBounded(
  filePath: string,
  maxBytes: number,
  options: { requirePrivateMode?: boolean; code: string; label: string },
): Promise<string> {
  if (!isAbsolute(filePath) || /[\x00-\x1f\x7f]/.test(filePath)) {
    throw new AgentSetupError(options.code, `${options.label} must be an absolute path without control characters.`);
  }
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let handle: Awaited<ReturnType<typeof open>>;
  try {
    handle = await open(filePath, flags);
  } catch (error) {
    const err = error as NodeJS.ErrnoException;
    if (err.code === "ELOOP") {
      throw new AgentSetupError(options.code, `${options.label} must not be a symbolic link.`);
    }
    throw new AgentSetupError(options.code, `${options.label} must be an existing owned non-symlink regular file.`);
  }
  try {
    const st = await handle.stat();
    if (!st.isFile()) {
      throw new AgentSetupError(options.code, `${options.label} must be a regular file.`);
    }
    if (process.getuid && st.uid !== process.getuid()) {
      throw new AgentSetupError(options.code, `${options.label} must be owned by the current user.`);
    }
    if (options.requirePrivateMode && process.platform !== "win32" && (st.mode & 0o077) !== 0) {
      throw new AgentSetupError(
        options.code,
        `${options.label} must be owner-only (mode 0600); group/world permissions are refused.`,
      );
    }
    if (st.size > maxBytes) {
      throw new AgentSetupError(options.code, `${options.label} exceeds maximum size (${maxBytes} bytes).`);
    }
    const buf = Buffer.alloc(maxBytes + 1);
    let offset = 0;
    while (offset < buf.length) {
      const { bytesRead } = await handle.read(buf, offset, buf.length - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
      if (offset > maxBytes) {
        throw new AgentSetupError(options.code, `${options.label} exceeds maximum size (${maxBytes} bytes).`);
      }
    }
    return buf.subarray(0, offset).toString("utf8");
  } finally {
    await handle.close();
  }
}

async function readAndValidateRpcTokenFile(tokenPath: string): Promise<string> {
  await assertOwnedNonSymlinkDir(dirname(tokenPath), "t3_local_auth_insecure", "T3 MCP bearer token directory");
  const raw = await readOwnedRegularFileBounded(tokenPath, MAX_SMALL_FILE_BYTES, {
    requirePrivateMode: true,
    code: "t3_local_auth_insecure",
    label: "T3 MCP bearer token file",
  });
  const token = raw.trim();
  if (token.length < MIN_RPC_TOKEN_CHARS || /[\x00-\x20\x7f]/.test(token)) {
    throw new AgentSetupError(
      "t3_local_auth_insecure",
      "T3 MCP bearer token file must contain a single non-whitespace, non-control token of at least 16 characters.",
    );
  }
  return token;
}

/**
 * Load and validate the owner-only `0600` bearer token used to authenticate
 * `POST http://127.0.0.1:<port>/mcp` requests against the running T3 server.
 * Fails closed (`t3_local_auth_missing` / `t3_local_auth_insecure`) with zero
 * unauthenticated fallback.
 */
export async function verifyT3LocalRpcAuth(input: {
  resolvedHome?: string;
  userdataDir: string;
  explicitTokenFile?: string;
  runtimeTokenFile?: unknown;
}): Promise<T3BearerTokenAuth> {
  const containmentRoot = input.resolvedHome ?? dirname(input.userdataDir);

  if (input.explicitTokenFile !== undefined) {
    const token = await readAndValidateRpcTokenFile(input.explicitTokenFile);
    return { kind: "bearer_token_file", tokenFilePath: input.explicitTokenFile, token };
  }

  if (input.runtimeTokenFile !== undefined && input.runtimeTokenFile !== null) {
    if (typeof input.runtimeTokenFile !== "string" || input.runtimeTokenFile.trim().length === 0) {
      throw new AgentSetupError("t3_local_auth_insecure", "T3 server-runtime.json authTokenFile must be a non-empty path.");
    }
    const declaredTokenFile = input.runtimeTokenFile.trim();
    await assertPathInsideResolvedDir(
      containmentRoot,
      declaredTokenFile,
      "t3_local_auth_insecure",
      "T3 MCP bearer token file",
    );
    const token = await readAndValidateRpcTokenFile(declaredTokenFile);
    return { kind: "bearer_token_file", tokenFilePath: declaredTokenFile, token };
  }

  const defaultTokenFile = join(input.userdataDir, "rpc-token");
  const defaultTokenExists = await lstat(defaultTokenFile).catch(() => null);
  if (defaultTokenExists !== null) {
    const token = await readAndValidateRpcTokenFile(defaultTokenFile);
    return { kind: "bearer_token_file", tokenFilePath: defaultTokenFile, token };
  }

  throw new AgentSetupError(
    "t3_local_auth_missing",
    "T3 local wake requires an owner-only 0600 MCP bearer token file (--t3-auth-token-file or <t3_home>/userdata/rpc-token).",
  );
}

/**
 * Verify local runtime metadata on disk (`<t3_home>`, `userdata`, `server-runtime.json`,
 * loopback `127.0.0.1` + exact origin, live PID, `environment-id`, and `0600` bearer token).
 */
export async function verifyT3LocalRuntimeMetadata(input: {
  t3Home: string;
  projectId: string;
  threadId: string;
  authTokenFile?: string;
  isPidAlive?: (pid: number) => boolean;
}): Promise<VerifiedT3RuntimeMetadata> {
  if (!isValidT3Identifier(input.projectId) || !isValidT3Identifier(input.threadId)) {
    throw new AgentSetupError("t3_target_invalid", "Invalid T3 project or thread identifier.");
  }

  const resolvedHome = await assertOwnedNonSymlinkDir(input.t3Home, "t3_home_unsafe", "T3 home directory");
  const userdataDir = await assertOwnedNonSymlinkDir(
    join(resolvedHome, "userdata"),
    "t3_userdata_unsafe",
    "T3 userdata directory",
  );

  // 1. Verify server-runtime.json (strict loopback 127.0.0.1 + exact origin + live PID).
  const runtimeRaw = await readOwnedRegularFileBounded(
    join(userdataDir, "server-runtime.json"),
    MAX_RUNTIME_JSON_BYTES,
    { code: "t3_runtime_invalid", label: "T3 server-runtime.json" },
  );
  let runtime: Record<string, unknown>;
  try {
    const parsed = JSON.parse(runtimeRaw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("not an object");
    }
    runtime = parsed as Record<string, unknown>;
  } catch {
    throw new AgentSetupError("t3_runtime_invalid", "T3 server-runtime.json is malformed JSON.");
  }

  const host = runtime.host;
  const port = runtime.port;
  const pid = runtime.pid;
  // serverRuntimeState.ts omits `host` on default loopback; when present it must be strictly 127.0.0.1.
  if (host !== undefined && host !== "127.0.0.1") {
    throw new AgentSetupError("t3_runtime_not_loopback", "T3 server-runtime.json host must be strictly 127.0.0.1.");
  }
  if (typeof port !== "number" || !Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new AgentSetupError("t3_runtime_invalid", "T3 server-runtime.json port must be a valid TCP port.");
  }
  const expectedOrigin = `http://127.0.0.1:${port}`;
  if (typeof runtime.origin !== "string") {
    throw new AgentSetupError(
      "t3_runtime_origin_mismatch",
      `T3 server-runtime.json origin must be ${expectedOrigin}.`,
    );
  }
  for (const field of ["origin", "url"] as const) {
    const val = runtime[field];
    if (val !== undefined) {
      if (typeof val !== "string") {
        throw new AgentSetupError("t3_runtime_origin_mismatch", `T3 server-runtime.json ${field} must be a string.`);
      }
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(val);
      } catch {
        throw new AgentSetupError("t3_runtime_origin_mismatch", `T3 server-runtime.json ${field} is not a valid URL.`);
      }
      if (
        parsedUrl.protocol !== "http:" ||
        parsedUrl.hostname !== "127.0.0.1" ||
        parsedUrl.port !== String(port) ||
        parsedUrl.origin !== expectedOrigin ||
        (parsedUrl.pathname !== "/" && parsedUrl.pathname !== "") ||
        parsedUrl.search !== "" ||
        parsedUrl.hash !== ""
      ) {
        throw new AgentSetupError(
          "t3_runtime_origin_mismatch",
          `T3 server-runtime.json ${field} must match exact loopback origin ${expectedOrigin}.`,
        );
      }
    }
  }
  if (typeof pid !== "number" || !Number.isSafeInteger(pid) || pid < 1) {
    throw new AgentSetupError("t3_runtime_invalid", "T3 server-runtime.json pid must be a positive integer.");
  }
  const pidCheck = input.isPidAlive ?? defaultIsPidAlive;
  if (!pidCheck(pid)) {
    throw new AgentSetupError("t3_runtime_pid_dead", `T3 server PID ${pid} is not running.`);
  }

  // 2. Verify exact environment-id file.
  const envIdRaw = await readOwnedRegularFileBounded(
    join(userdataDir, "environment-id"),
    MAX_SMALL_FILE_BYTES,
    { code: "t3_environment_id_invalid", label: "T3 environment-id" },
  );
  const environmentId = envIdRaw.trim();
  if (environmentId.length === 0 || /[\x00-\x1f\x7f]/.test(environmentId)) {
    throw new AgentSetupError("t3_environment_id_invalid", "T3 environment-id is empty or contains control characters.");
  }

  // 3. Load and validate owner-only 0600 bearer token file.
  const auth = await verifyT3LocalRpcAuth({
    resolvedHome,
    userdataDir,
    explicitTokenFile: input.authTokenFile,
    runtimeTokenFile: runtime.authTokenFile,
  });

  return {
    t3Home: resolvedHome,
    host: "127.0.0.1",
    port,
    origin: expectedOrigin,
    mcpEndpoint: `${expectedOrigin}/mcp`,
    pid,
    environmentId,
    projectId: input.projectId,
    threadId: input.threadId,
    auth,
  };
}

interface JsonRpcEnvelope {
  readonly jsonrpc?: unknown;
  readonly id?: unknown;
  readonly method?: unknown;
  readonly result?: unknown;
  readonly error?: unknown;
}

async function readResponseTextBounded(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        throw new AgentSetupError("t3_rpc_response_too_large", "T3 MCP response exceeded size limit.");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString("utf8");
}

function parseMcpResponseEnvelopes(contentType: string, rawText: string): JsonRpcEnvelope[] {
  const trimmed = rawText.trim();
  if (trimmed.length === 0) return [];
  const lowerType = contentType.toLowerCase();
  if (lowerType.includes("text/event-stream")) {
    const envelopes: JsonRpcEnvelope[] = [];
    let dataLines: string[] = [];
    const flush = () => {
      if (dataLines.length === 0) return;
      const payload = dataLines.join("\n").trim();
      dataLines = [];
      if (!payload) return;
      const parsed = JSON.parse(payload) as unknown;
      if (Array.isArray(parsed)) {
        for (const entry of parsed) {
          if (entry && typeof entry === "object" && !Array.isArray(entry)) {
            envelopes.push(entry as JsonRpcEnvelope);
          }
        }
      } else if (parsed && typeof parsed === "object") {
        envelopes.push(parsed as JsonRpcEnvelope);
      }
    };
    for (const line of rawText.split(/\r?\n/)) {
      if (line.length === 0) {
        flush();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    flush();
    return envelopes;
  }
  const parsed = JSON.parse(trimmed) as unknown;
  if (Array.isArray(parsed)) {
    return parsed.filter(
      (entry): entry is JsonRpcEnvelope => Boolean(entry && typeof entry === "object" && !Array.isArray(entry)),
    );
  }
  if (parsed && typeof parsed === "object") {
    return [parsed as JsonRpcEnvelope];
  }
  throw new Error("unexpected MCP JSON payload");
}

/**
 * Direct authenticated Streamable HTTP MCP client for T3 Code's local `/mcp`
 * endpoint (`pingdotgg/t3code` @ `9c5dea3b06f06f9882537fff85c97566fbf15892`).
 * Sends `Authorization: Bearer <token>` on EVERY request (never sends `Origin`,
 * refuses redirects, never falls back to unauthenticated requests).
 */
export class T3McpHttpSession {
  private readonly endpoint: string;
  private readonly token: string;
  private readonly fetcher: typeof fetch;
  private readonly timeoutMs: number;
  private sessionId: string | null = null;
  private protocolVersion: string | null = null;
  private nextId = 1;
  private closed = false;

  constructor(options: {
    endpoint: string;
    token: string;
    fetcher?: typeof fetch;
    timeoutMs?: number;
  }) {
    const parsed = new URL(options.endpoint);
    if (
      parsed.protocol !== "http:" ||
      parsed.hostname !== "127.0.0.1" ||
      parsed.pathname !== "/mcp" ||
      parsed.search !== "" ||
      parsed.hash !== ""
    ) {
      throw new AgentSetupError("t3_runtime_origin_mismatch", "T3 MCP endpoint must be strictly http://127.0.0.1:<port>/mcp.");
    }
    this.endpoint = parsed.href;
    this.token = options.token;
    this.fetcher = options.fetcher ?? fetch;
    this.timeoutMs = options.timeoutMs ?? T3_RPC_TIMEOUT_MS;
  }

  private buildHeaders(includeJsonContentType: boolean): Record<string, string> {
    return {
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${this.token}`,
      ...(includeJsonContentType ? { "content-type": "application/json" } : {}),
      ...(this.sessionId !== null ? { "mcp-session-id": this.sessionId } : {}),
      ...(this.protocolVersion !== null ? { "mcp-protocol-version": this.protocolVersion } : {}),
    };
  }

  private requestSignal(signal?: AbortSignal): AbortSignal {
    const timeout = AbortSignal.timeout(this.timeoutMs);
    return signal ? AbortSignal.any([signal, timeout]) : timeout;
  }

  private async post(message: unknown, signal?: AbortSignal): Promise<JsonRpcEnvelope[]> {
    let response: Response;
    try {
      response = await this.fetcher(this.endpoint, {
        method: "POST",
        headers: this.buildHeaders(true),
        body: JSON.stringify(message),
        redirect: "error",
        signal: this.requestSignal(signal),
      });
    } catch (error) {
      const detail = error instanceof Error ? redactSecret(error.message, this.token) : "T3 MCP transport error.";
      throw new AgentSetupError("t3_rpc_unreachable", detail);
    }

    const returnedSession = response.headers.get("mcp-session-id");
    if (returnedSession) {
      this.sessionId = returnedSession;
    }

    if (response.status === 401) {
      await response.body?.cancel().catch(() => {});
      throw new AgentSetupError(
        "t3_rpc_unauthorized",
        "T3 Code MCP endpoint rejected the bearer credential (HTTP 401).",
      );
    }
    if (response.status === 403) {
      await response.body?.cancel().catch(() => {});
      throw new AgentSetupError(
        "t3_rpc_forbidden",
        "T3 Code MCP endpoint refused access (HTTP 403).",
      );
    }
    if (!response.ok) {
      const rawErr = await readResponseTextBounded(response, 8 * 1024).catch(() => "");
      throw new AgentSetupError(
        "t3_rpc_http_error",
        redactSecret(`T3 Code MCP endpoint returned HTTP ${response.status}${rawErr ? `: ${rawErr}` : ""}`, this.token),
      );
    }

    if (response.status === 202) {
      await response.body?.cancel().catch(() => {});
      return [];
    }

    const rawText = await readResponseTextBounded(response, MAX_MCP_RESPONSE_BYTES);
    let envelopes: JsonRpcEnvelope[];
    try {
      envelopes = parseMcpResponseEnvelopes(response.headers.get("content-type") ?? "application/json", rawText);
    } catch {
      throw new AgentSetupError("t3_rpc_invalid_response", "T3 Code MCP endpoint returned malformed JSON/SSE payload.");
    }
    for (const env of envelopes) {
      const res = env.result;
      if (res && typeof res === "object" && !Array.isArray(res)) {
        const pv = (res as Record<string, unknown>).protocolVersion;
        if (typeof pv === "string" && pv.length > 0) {
          this.protocolVersion = pv;
        }
      }
    }
    return envelopes;
  }

  private async rpc(method: string, params: unknown, signal?: AbortSignal): Promise<unknown> {
    const id = `cswarm-t3-${this.nextId++}`;
    const envelopes = await this.post({ jsonrpc: "2.0", id, method, params }, signal);
    const match = envelopes.find((env) => env.id === id);
    if (!match) {
      throw new AgentSetupError("t3_rpc_invalid_response", `T3 Code MCP ${method} returned no matching JSON-RPC response.`);
    }
    if (match.error !== undefined) {
      const msg =
        match.error && typeof match.error === "object" && typeof (match.error as Record<string, unknown>).message === "string"
          ? ((match.error as Record<string, unknown>).message as string)
          : "JSON-RPC error";
      throw new AgentSetupError("t3_rpc_error", redactSecret(`T3 Code MCP ${method} failed: ${msg}`, this.token));
    }
    return match.result;
  }

  async initialize(signal?: AbortSignal): Promise<void> {
    await this.rpc(
      "initialize",
      {
        protocolVersion: T3_MCP_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: "cswarm-t3-wake", version: "1.0.0" },
      },
      signal,
    );
    await this.post({ jsonrpc: "2.0", method: "notifications/initialized" }, signal);
  }

  async callTool(
    name: string,
    args: Readonly<Record<string, unknown>>,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    const raw = await this.rpc("tools/call", { name, arguments: args }, signal);
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new AgentSetupError("t3_rpc_invalid_response", `T3 Code MCP tool ${name} returned invalid result.`);
    }
    const result = raw as {
      isError?: unknown;
      structuredContent?: unknown;
      content?: unknown;
    };
    if (result.isError === true) {
      let detail = `T3 Code MCP tool ${name} returned an error.`;
      if (Array.isArray(result.content)) {
        const textPart = result.content.find(
          (part): part is { text: string } =>
            Boolean(part && typeof part === "object" && typeof (part as Record<string, unknown>).text === "string"),
        );
        if (textPart) {
          detail = textPart.text;
        }
      }
      throw new AgentSetupError("t3_rpc_tool_error", redactSecret(detail, this.token));
    }
    if (result.structuredContent && typeof result.structuredContent === "object" && !Array.isArray(result.structuredContent)) {
      return result.structuredContent as Record<string, unknown>;
    }
    if (Array.isArray(result.content)) {
      const textPart = result.content.find(
        (part): part is { text: string } =>
          Boolean(part && typeof part === "object" && typeof (part as Record<string, unknown>).text === "string"),
      );
      if (textPart) {
        try {
          const parsed = JSON.parse(textPart.text) as unknown;
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            return parsed as Record<string, unknown>;
          }
        } catch {
          // Fall through to invalid response error.
        }
      }
    }
    throw new AgentSetupError("t3_rpc_invalid_response", `T3 Code MCP tool ${name} returned no structured payload.`);
  }

  async close(): Promise<void> {
    if (this.closed || this.sessionId === null) {
      this.closed = true;
      return;
    }
    this.closed = true;
    try {
      const res = await this.fetcher(this.endpoint, {
        method: "DELETE",
        headers: this.buildHeaders(false),
        redirect: "error",
        signal: AbortSignal.timeout(2_000),
      });
      await res.body?.cancel().catch(() => {});
    } catch {
      // Best-effort session close on teardown.
    }
  }
}

export async function verifyServerIdentityAndThread(
  session: T3McpHttpSession,
  meta: VerifiedT3RuntimeMetadata,
  signal?: AbortSignal,
): Promise<void> {
  // 1. Confirm server environmentId matches <t3_home>/userdata/environment-id.
  const envResult = await session.callTool("t3_environment_read", { environmentId: meta.environmentId }, signal);
  const serverEnvId = typeof envResult.environmentId === "string" ? envResult.environmentId.trim() : null;
  if (serverEnvId !== meta.environmentId) {
    throw new AgentSetupError(
      "t3_environment_id_mismatch",
      "T3 server environmentId did not match <t3_home>/userdata/environment-id.",
    );
  }

  // 2. Page t3_thread_list for exact (projectId, threadId) match within this environment.
  let cursor: number | undefined;
  for (let pageIndex = 0; pageIndex < MAX_THREAD_LIST_PAGES; pageIndex += 1) {
    const listArgs: Record<string, unknown> = {
      environmentId: meta.environmentId,
      projectId: meta.projectId,
      limit: 100,
      ...(cursor !== undefined ? { cursor } : {}),
    };
    const listResult = await session.callTool("t3_thread_list", listArgs, signal);
    const resultProjectId = typeof listResult.projectId === "string" ? listResult.projectId : null;
    if (resultProjectId !== null && resultProjectId !== meta.projectId) {
      throw new AgentSetupError(
        "t3_thread_identity_mismatch",
        "t3_thread_list returned a different projectId than requested.",
      );
    }
    const threads = Array.isArray(listResult.threads) ? listResult.threads : [];
    const matched = threads.some((item) => {
      if (!item || typeof item !== "object" || Array.isArray(item)) return false;
      const row = item as Record<string, unknown>;
      const rowThreadId = typeof row.threadId === "string" ? row.threadId : null;
      const rowProjectId = typeof row.projectId === "string" ? row.projectId : null;
      return rowThreadId === meta.threadId && rowProjectId === meta.projectId;
    });
    if (matched) return;
    const nextCursor = listResult.nextCursor;
    if (typeof nextCursor === "number" && Number.isSafeInteger(nextCursor) && nextCursor >= 0) {
      cursor = nextCursor;
    } else {
      break;
    }
  }

  throw new AgentSetupError(
    "t3_thread_identity_mismatch",
    "Authenticated t3_thread_list did not confirm an exact (threadId, projectId, environmentId) match.",
  );
}

export interface VerifyT3RuntimeInput {
  t3Home: string;
  projectId: string;
  threadId: string;
  authTokenFile?: string;
  fetcher?: typeof fetch;
  isPidAlive?: (pid: number) => boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
}

/**
 * Full authenticated runtime, loopback, PID, environment-id, `0600` bearer token,
 * `t3_environment_read`, and `t3_thread_list` verification over `POST http://127.0.0.1:<port>/mcp`.
 */
export async function verifyT3RuntimeBinding(input: VerifyT3RuntimeInput): Promise<VerifiedT3Runtime> {
  const meta = await verifyT3LocalRuntimeMetadata({
    t3Home: input.t3Home,
    projectId: input.projectId,
    threadId: input.threadId,
    authTokenFile: input.authTokenFile,
    isPidAlive: input.isPidAlive,
  });

  const session = new T3McpHttpSession({
    endpoint: meta.mcpEndpoint,
    token: meta.auth.token,
    fetcher: input.fetcher,
    timeoutMs: input.timeoutMs,
  });
  try {
    await session.initialize(input.signal);
    await verifyServerIdentityAndThread(session, meta, input.signal);
  } finally {
    await session.close();
  }

  return Object.freeze({
    t3Home: meta.t3Home,
    host: meta.host,
    port: meta.port,
    origin: meta.origin,
    mcpEndpoint: meta.mcpEndpoint,
    pid: meta.pid,
    environmentId: meta.environmentId,
    projectId: meta.projectId,
    threadId: meta.threadId,
    tokenFilePath: meta.auth.tokenFilePath,
  });
}

export interface WakeLeaseRecord {
  readonly version: 1;
  readonly pid: number;
  readonly runtime_id: string;
  readonly workspace_id: string;
  readonly principal_id: string;
  readonly generation: number;
  readonly acquired_at: string;
}

export function wakeLeasePath(profilePath: string, workspaceId: string, principalId: string): string {
  return join(dirname(privatePath(profilePath)), `wake-lease-${workspaceId}-${principalId}.lock`);
}

/**
 * Positive wake-lease admission & generation guard (blueprint §5.1.4).
 * Re-verifies lease ownership at all three gates: before opening the send gate,
 * immediately before `t3_thread_send`, and before clearing pending state.
 */
export class WakeLeaseGuard {
  readonly path: string;
  readonly workspaceId: string;
  readonly principalId: string;
  readonly pid: number;
  readonly runtimeId: string;
  private generation = 0;
  private admitted = false;

  constructor(options: {
    profilePath: string;
    workspaceId: string;
    principalId: string;
    pid?: number;
    runtimeId?: string;
  }) {
    this.path = wakeLeasePath(options.profilePath, options.workspaceId, options.principalId);
    this.workspaceId = options.workspaceId;
    this.principalId = options.principalId;
    this.pid = options.pid ?? process.pid;
    this.runtimeId = options.runtimeId ?? randomUUID();
  }

  private lockName(): string {
    return `wake-lease-op-${profileScopeKey(`${this.workspaceId}:${this.principalId}`)}`;
  }

  private matchesOnDisk(raw: string): WakeLeaseRecord | null {
    try {
      const parsed = JSON.parse(raw) as Partial<WakeLeaseRecord>;
      if (
        parsed.version === 1 &&
        parsed.pid === this.pid &&
        parsed.runtime_id === this.runtimeId &&
        parsed.workspace_id === this.workspaceId &&
        parsed.principal_id === this.principalId &&
        parsed.generation === this.generation
      ) {
        return parsed as WakeLeaseRecord;
      }
    } catch {
      // Corrupt or replaced lease fails closed.
    }
    return null;
  }

  isAdmitted(): boolean {
    return this.admitted;
  }

  getGeneration(): number {
    return this.generation;
  }

  async acquire(now = Date.now): Promise<WakeLeaseRecord> {
    const dir = dirname(this.path);
    return withFileLock(dir, this.lockName(), async () => {
      let prevGen = 0;
      const existingRaw = await readSecureJsonFileIfPresent(this.path, MAX_SMALL_FILE_BYTES).catch(() => null);
      if (existingRaw) {
        try {
          const parsed = JSON.parse(existingRaw) as Partial<WakeLeaseRecord>;
          if (typeof parsed.generation === "number" && Number.isSafeInteger(parsed.generation) && parsed.generation >= 0) {
            prevGen = parsed.generation;
          }
        } catch {
          // Corrupt lease file resets cleanly on acquire.
        }
      }
      this.generation = prevGen + 1;
      const record: WakeLeaseRecord = {
        version: 1,
        pid: this.pid,
        runtime_id: this.runtimeId,
        workspace_id: this.workspaceId,
        principal_id: this.principalId,
        generation: this.generation,
        acquired_at: new Date(now()).toISOString(),
      };
      await writeSecureJsonFile(this.path, JSON.stringify(record));
      this.admitted = true;
      return record;
    }, { timeoutMs: 2_000 });
  }

  async verifyOwned(): Promise<{ ok: true; record: WakeLeaseRecord } | { ok: false; code: string; detail: string }> {
    if (!this.admitted || this.generation < 1) {
      return { ok: false, code: "wake_lease_revoked", detail: "Wake lease admission is closed." };
    }
    const raw = await readSecureJsonFileIfPresent(this.path, MAX_SMALL_FILE_BYTES).catch(() => null);
    if (!raw) {
      this.admitted = false;
      return { ok: false, code: "wake_lease_missing", detail: "Wake lease lock file is missing." };
    }
    const matched = this.matchesOnDisk(raw);
    if (matched) {
      return { ok: true, record: matched };
    }
    this.admitted = false;
    return {
      ok: false,
      code: "notify_replaced",
      detail: "Wake lease ownership was replaced by another runtime or PID.",
    };
  }

  async revoke(): Promise<void> {
    const wasGeneration = this.generation;
    this.admitted = false;
    if (wasGeneration < 1) return;
    const dir = dirname(this.path);
    await withFileLock(dir, this.lockName(), async () => {
      const raw = await readSecureJsonFileIfPresent(this.path, MAX_SMALL_FILE_BYTES).catch(() => null);
      if (raw !== null && this.matchesOnDisk(raw) !== null) {
        await unlink(this.path).catch(() => {});
      }
    }, { timeoutMs: 2_000 }).catch(() => {});
  }
}

export interface T3WakeAdapterOptions {
  t3Home: string;
  projectId: string;
  threadId: string;
  authTokenFile?: string;
  fetcher?: typeof fetch;
  isPidAlive?: (pid: number) => boolean;
  leaseGuard?: WakeLeaseGuard;
  timeoutMs?: number;
}

/**
 * security-hardened NativeWakeAdapter that authenticates to the local T3 Code
 * server's `/mcp` endpoint with a `0600` bearer token, verifies exact server
 * `(environmentId, projectId, threadId)`, and queues a fixed-text wake via
 * `t3_thread_send` (`mode: "queue"`). Zero unauthenticated fallback.
 */
export class T3WakeAdapter implements NativeWakeAdapter {
  readonly route = "t3-thread" as const;
  private readonly t3Home: string;
  private readonly projectId: string;
  private readonly threadId: string;
  private readonly authTokenFile?: string;
  private readonly fetcher?: typeof fetch;
  private readonly isPidAlive?: (pid: number) => boolean;
  private readonly leaseGuard?: WakeLeaseGuard;
  private readonly timeoutMs: number;

  constructor(options: T3WakeAdapterOptions) {
    this.t3Home = options.t3Home;
    this.projectId = options.projectId;
    this.threadId = options.threadId;
    this.authTokenFile = options.authTokenFile;
    this.fetcher = options.fetcher;
    this.isPidAlive = options.isPidAlive;
    this.leaseGuard = options.leaseGuard;
    this.timeoutMs = options.timeoutMs ?? T3_RPC_TIMEOUT_MS;
  }

  async isReadyToWake(): Promise<{ ready: true } | { ready: false; reason: string }> {
    // Gate 1: Verify positive wake-lease admission BEFORE opening the send gate.
    if (this.leaseGuard) {
      const owned = await this.leaseGuard.verifyOwned();
      if (!owned.ok) {
        return { ready: false, reason: owned.code };
      }
    }
    return { ready: true };
  }

  async sendWake(input: {
    hostSessionId: string;
    prompt: string;
    batch: number;
    cwd: string;
    signal?: AbortSignal;
  }): Promise<{ ok: true } | { ok: false; code: string; detail: string }> {
    try {
      assertFixedNativeWakePrompt(input.prompt);
    } catch (error) {
      return {
        ok: false,
        code: "wake_prompt_unsafe",
        detail: error instanceof Error ? error.message : "Unsafe wake prompt refused.",
      };
    }

    // Gate 1b: Re-verify lease admission before reading runtime state or opening MCP session.
    if (this.leaseGuard) {
      const ownedBeforeVerify = await this.leaseGuard.verifyOwned();
      if (!ownedBeforeVerify.ok) return ownedBeforeVerify;
    }

    let meta: VerifiedT3RuntimeMetadata;
    try {
      meta = await verifyT3LocalRuntimeMetadata({
        t3Home: this.t3Home,
        projectId: this.projectId,
        threadId: this.threadId,
        authTokenFile: this.authTokenFile,
        isPidAlive: this.isPidAlive,
      });
    } catch (error) {
      if (error instanceof AgentSetupError) {
        return { ok: false, code: error.code, detail: error.message };
      }
      return {
        ok: false,
        code: "t3_runtime_verify_failed",
        detail: error instanceof Error ? error.message.slice(0, 240) : "T3 runtime verification failed.",
      };
    }

    const session = new T3McpHttpSession({
      endpoint: meta.mcpEndpoint,
      token: meta.auth.token,
      fetcher: this.fetcher,
      timeoutMs: this.timeoutMs,
    });

    try {
      await session.initialize(input.signal);
      await verifyServerIdentityAndThread(session, meta, input.signal);

      // Gate 2: Re-verify positive lease admission immediately before `t3_thread_send`.
      if (this.leaseGuard) {
        const ownedBeforeSend = await this.leaseGuard.verifyOwned();
        if (!ownedBeforeSend.ok) return ownedBeforeSend;
      }

      await session.callTool(
        "t3_thread_send",
        {
          environmentId: meta.environmentId,
          threadId: meta.threadId,
          message: input.prompt,
          mode: "queue",
        },
        input.signal,
      );
    } catch (error) {
      if (error instanceof AgentSetupError) {
        return { ok: false, code: error.code, detail: redactSecret(error.message, meta.auth.token) };
      }
      return {
        ok: false,
        code: "t3_thread_send_failed",
        detail: error instanceof Error ? redactSecret(error.message, meta.auth.token) : "T3 thread send failed.",
      };
    } finally {
      await session.close();
    }

    // Gate 3: Re-verify positive lease admission before clearing pending / reporting success.
    if (this.leaseGuard) {
      const ownedAfterSend = await this.leaseGuard.verifyOwned();
      if (!ownedAfterSend.ok) return ownedAfterSend;
    }

    return { ok: true };
  }
}

export type ReadOnlyUnreadProbeResult =
  | { status: "unread"; newest: SignalCursor; wakeTopic: string | null }
  | { status: "empty"; wakeTopic: string | null }
  | { status: "unavailable"; reason: string };

/**
 * Strictly read-only unread probe (never ACKs or observes deliveries on the agent's behalf).
 * Distinguishes `unread` vs `empty` vs `unavailable` explicitly.
 */
export async function probeReadOnlyUnread(input: {
  target: ReturnType<typeof profileTarget>;
  token: string;
  workspaceId: string;
  principalId: string;
  cursor: SignalCursor | null;
  onArrival?: (row: import("./command-client.js").SignalRecord) => Promise<void>;
  fetcher: typeof fetch;
  signal?: AbortSignal;
  deadlineMs: number;
}): Promise<ReadOnlyUnreadProbeResult> {
  try {
    const page = await readAgentSignalPage(
      input.target,
      { kind: "agent", token: input.token },
      {
        workspaceId: input.workspaceId,
        inbox: true,
        ascending: input.cursor !== null,
        limit: 20,
        ...(input.cursor !== null ? { after: input.cursor } : {}),
        includeStale: false,
      },
      {
        fetcher: input.fetcher,
        ...(input.signal ? { signal: input.signal } : {}),
        deadlineMs: input.deadlineMs,
      },
      { quarantineInvalidRelation: true },
    );
    const wakeTopic = page.wake?.topic ?? null;
    const reachable = page.signals.filter(
      (row) => row.workspace_id === input.workspaceId && signalReachesAgent(row, input.principalId),
    );
    const unseen = reachable.filter((row) =>
      input.cursor === null
        ? true
        : compareSignalCursor({ id: row.id, created_at: row.created_at }, input.cursor) > 0,
    );
    if (unseen.length === 0) {
      return { status: "empty", wakeTopic };
    }
    const quarantine = new AgentQuarantine(input.target.profileId, input.workspaceId, input.principalId);
    for (const row of unseen) {
      if (await quarantine.admit(row)) await input.onArrival?.(row);
    }
    const newest = unseen.reduce((best, item) =>
      compareSignalCursor({ id: item.id, created_at: item.created_at }, { id: best.id, created_at: best.created_at }) > 0
        ? item
        : best,
    );
    return {
      status: "unread",
      newest: { id: newest.id, created_at: newest.created_at },
      wakeTopic,
    };
  } catch (error) {
    return {
      status: "unavailable",
      reason: error instanceof Error ? error.message.slice(0, 200) : "unread_probe_failed",
    };
  }
}

function t3CanaryBody(nonce: string): string {
  return `CommonSwarm wake test ${nonce}. Confirm receipt in this session. No reply or other work is needed.`;
}

async function readCheckCursor(profilePath: string): Promise<SignalCursor | null> {
  const raw = await readSecureJsonFileIfPresent(join(dirname(profilePath), "check.json"), 16 * 1024 * 1024).catch(() => null);
  if (raw === null) return null;
  try {
    const parsed = JSON.parse(raw) as { cursor?: unknown };
    if (
      parsed &&
      parsed.cursor &&
      typeof parsed.cursor === "object" &&
      typeof (parsed.cursor as Record<string, unknown>).id === "string" &&
      typeof (parsed.cursor as Record<string, unknown>).created_at === "string"
    ) {
      return {
        id: (parsed.cursor as { id: string }).id,
        created_at: (parsed.cursor as { created_at: string }).created_at,
      };
    }
  } catch {
    // Ignore unreadable check cursor.
  }
  return null;
}

export interface ServeT3WakeBridgeOptions {
  profilePath: string;
  hostSessionId: string;
  t3Fetcher?: typeof fetch;
  adapter?: NativeWakeAdapter;
  debounceMs?: number;
  minIntervalMs?: number;
  retryAfterMs?: number;
  pollMs?: number;
  heartbeatMs?: number;
  fetcher?: typeof fetch;
  wake?: WakeHandle;
  now?: () => number;
  signal?: AbortSignal;
  /** Test seam invoked inside a heartbeat touch before updating the receive binding. */
  beforeHeartbeat?: () => Promise<void> | void;
}

/**
 * Long-lived bridge for `cswarm receive serve --profile P --host-session-id <id>`
 * on a `--provider t3` seat. Uses read-only inbox arrival detection, positive wake-lease
 * fencing, authenticated local `/mcp` bearer RPC, and signal-safe shutdown.
 */
export async function serveT3WakeBridge(options: ServeT3WakeBridgeOptions): Promise<void> {
  const profilePath = privatePath(options.profilePath);
  const host = options.hostSessionId;
  const initialAuth = await resolveAuthorizedWakeBinding({
    profilePath,
    hostSessionId: host,
    expectedProvider: "t3",
  });
  if (!initialAuth.ok) {
    throw new AgentSetupError(initialAuth.code, initialAuth.detail);
  }
  const profile = initialAuth.profile;
  const initial = initialAuth.binding;
  if (!initial.t3_home || !initial.t3_project_id || !initial.t3_thread_id) {
    throw new AgentSetupError(
      "t3_target_required",
      "T3 wake binding is missing t3_home, t3_project_id, or t3_thread_id. Re-run cswarm receive configure --provider t3 --mode wake.",
    );
  }
  if (receiveStatus(initial).channel_running) {
    throw new AgentSetupError(
      "channel_already_running",
      "This session already has a live wake bridge. Keep one receiver.",
    );
  }

  const now = options.now ?? Date.now;
  const pollMs = options.pollMs ?? T3_WAKE_POLL_MS;
  const heartbeatMs = options.heartbeatMs ?? T3_WAKE_HEARTBEAT_MS;
  const runtimeId = randomUUID();
  const abort = new AbortController();
  const externalAbort = () => abort.abort();
  if (options.signal) {
    if (options.signal.aborted) abort.abort();
    else options.signal.addEventListener("abort", externalAbort, { once: true });
  }

  const baseFetch = options.fetcher ?? fetch;
  let manager: AgentSessionManager | null = null;
  const target = profileTarget(profile);
  const managed = await profileSessionContext(profile, host);
  const context: SessionContextDocument | null = managed?.context ?? null;
  const authenticatedFetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const proof = manager?.currentProof() ?? (context ? sessionProofOf(context) : null);
    return bindSessionProof(baseFetch, proof)(input, {
      ...init,
      redirect: "error",
      signal: init?.signal ? AbortSignal.any([init.signal, abort.signal]) : abort.signal,
    });
  }) as typeof fetch;

  const credential = await openProfileCredential(profile, authenticatedFetch);
  const firstToken = await credential.bearer();
  assertProfileIdentity(
    profile,
    await readAgentSignalDirectory(target, firstToken, profile.workspace_id, {
      fetcher: authenticatedFetch,
      signal: abort.signal,
      deadlineMs: now() + 10_000,
    }),
  );
  if (context) {
    manager = new AgentSessionManager({
      client: new AgentSessionClient({ target, fetcher: authenticatedFetch }),
      credential: () => credential.bearer(),
      workspaceId: profile.workspace_id,
      context,
      contextPath: managed!.path,
    });
  }

  const sender = new ThinCommandClient(target, authenticatedFetch, { signalRequestTimeoutMs: 10_000 });
  const leaseGuard = new WakeLeaseGuard({
    profilePath,
    workspaceId: profile.workspace_id,
    principalId: profile.principal_id,
    runtimeId,
  });
  await leaseGuard.acquire(now);

  const adapter = options.adapter ?? new T3WakeAdapter({
    t3Home: initial.t3_home,
    projectId: initial.t3_project_id,
    threadId: initial.t3_thread_id,
    ...(initial.t3_auth_token_file ? { authTokenFile: initial.t3_auth_token_file } : {}),
    ...(options.t3Fetcher ? { fetcher: options.t3Fetcher } : {}),
    leaseGuard,
  });

  const bridge = new NativeWakeBridge({
    readTrigger: wakeSignalReader(target, credential, authenticatedFetch),
    profilePath,
    hostSessionId: host,
    cwd: initial.cwd,
    adapter,
    expectedProvider: "t3",
    expectedSeat: {
      workspaceId: profile.workspace_id,
      principalId: profile.principal_id,
    },
    ...(options.debounceMs !== undefined ? { debounceMs: options.debounceMs } : {}),
    ...(options.minIntervalMs !== undefined ? { minIntervalMs: options.minIntervalMs } : {}),
    ...(options.retryAfterMs !== undefined ? { retryAfterMs: options.retryAfterMs } : {}),
    now,
  });

  const wake: WakeHandle = options.wake ?? createWakeSubscriber({ target });
  let stopped = false;
  let lastPoll = 0;
  let lastErrorCode: string | null = null;
  let heartbeat: ReturnType<typeof setInterval> | undefined;
  let cursor: SignalCursor | null = await readCheckCursor(profilePath);

  if (cursor === null) {
    const baseline = await probeReadOnlyUnread({
      target,
      token: firstToken,
      workspaceId: profile.workspace_id,
      principalId: profile.principal_id,
      cursor: null,
      fetcher: authenticatedFetch,
      signal: abort.signal,
      deadlineMs: now() + 10_000,
    });
    if (baseline.status === "unread") {
      cursor = baseline.newest;
    }
    if (baseline.status !== "unavailable" && baseline.wakeTopic) {
      wake.setTopic(baseline.wakeTopic);
    }
    lastPoll = now();
    wake.noteClaim(lastPoll);
  }

  const stop = () => {
    stopped = true;
    abort.abort();
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);

  await withFileLock(dirname(profilePath), `channel-start-${profileScopeKey(host)}`, async () => {
    const binding = await readReceiveBinding(profilePath, host);
    if (binding && receiveStatus(binding, now()).channel_running) {
      await leaseGuard.revoke();
      throw new AgentSetupError("channel_already_running", "This session already has a live wake bridge.");
    }
    await updateReceiveBinding(profilePath, host, (current) => ({
      ...current,
      channel_instance_id: runtimeId,
      channel_pid: process.pid,
      channel_heartbeat_at: new Date(now()).toISOString(),
      wake_verified_at: null,
      canary: current.canary ? { ...current.canary, emitted_while_idle: false, received_at: null } : null,
    }));
  }, { timeoutMs: 2_000 });

  let inFlightTouch: Promise<void> | null = null;
  const awaitInFlightTouch = async (): Promise<void> => {
    await inFlightTouch?.catch(() => undefined);
  };
  const bindingStillOwned = async (): Promise<boolean> => {
    const owned = await leaseGuard.verifyOwned();
    if (!owned.ok) return false;
    const current = await readReceiveBinding(profilePath, host).catch(() => null);
    return (
      current !== null &&
      current.requested_mode === "wake" &&
      current.provider === "t3" &&
      current.channel_instance_id === runtimeId
    );
  };
  const touch = (): Promise<void> => {
    if (stopped || abort.signal.aborted) return inFlightTouch ?? Promise.resolve();
    if (inFlightTouch !== null) return inFlightTouch;
    const run = (async () => {
      try {
        const owned = await leaseGuard.verifyOwned();
        if (!owned.ok) {
          stop();
          return;
        }
        if (bridge.isDispatching()) {
          if (!(await bindingStillOwned())) {
            stop();
          }
          return;
        }
        if (options.beforeHeartbeat !== undefined) {
          await options.beforeHeartbeat();
        }
        await updateReceiveBinding(profilePath, host, (current) => {
          if (
            stopped ||
            abort.signal.aborted ||
            current.requested_mode !== "wake" ||
            current.provider !== "t3" ||
            current.channel_instance_id !== runtimeId
          ) {
            stop();
            return current;
          }
          return {
            ...current,
            channel_pid: process.pid,
            channel_heartbeat_at: new Date(now()).toISOString(),
          };
        });
      } catch (error) {
        if (error instanceof FileLockTimeoutError) {
          if (!(await bindingStillOwned())) {
            stop();
          }
          return;
        }
        stop();
      }
    })();
    let tracked: Promise<void> | null = null;
    tracked = run.finally(() => {
      if (inFlightTouch === tracked) inFlightTouch = null;
    });
    inFlightTouch = tracked;
    return tracked;
  };

  try {
    heartbeat = setInterval(() => {
      void touch();
    }, heartbeatMs);
    heartbeat.unref?.();
    manager?.start();

    while (!stopped && !abort.signal.aborted) {
      if (manager && manager.dispatchState() !== "running") {
        await leaseGuard.revoke();
        throw new AgentSetupError(
          "channel_session_expired",
          "The managed session stopped. Renew or restart that same session before enabling wake again.",
        );
      }

      const owned = await leaseGuard.verifyOwned();
      if (!owned.ok) {
        stop();
        break;
      }

      const liveAuth = await resolveAuthorizedWakeBinding({
        profilePath,
        hostSessionId: host,
        expectedProvider: "t3",
        expectedSeat: {
          workspaceId: profile.workspace_id,
          principalId: profile.principal_id,
        },
      });
      if (!liveAuth.ok || liveAuth.binding.channel_instance_id !== runtimeId) {
        break;
      }
      const binding = liveAuth.binding;

      try {
        const token = await credential.bearer();

        if (binding.canary && binding.canary.signal_id === null) {
          const result = await sender.sendSignal({
            workspaceId: profile.workspace_id,
            credential: token,
            commandId: `canary_${binding.canary.nonce.replace(/-/g, "")}`,
            command: {
              kind: "post_signal",
              signal_kind: "note",
              body: t3CanaryBody(binding.canary.nonce),
              to_user_id: null,
              to_agent_principal_id: profile.principal_id,
              in_reply_to: null,
              about: null,
              until_ms: 5 * 60_000,
            },
            signal: abort.signal,
          });
          if (result.response.status !== "accepted") {
            throw new AgentSetupError("canary_refused", "The service did not accept the wake test.");
          }
          const canaryId = result.response.signal?.id;
          if (!canaryId) {
            throw new AgentSetupError("canary_outcome_unknown", "The service did not name the accepted wake test.");
          }
          await updateReceiveBinding(profilePath, host, (current) =>
            current.canary?.nonce === binding.canary?.nonce
              ? { ...current, canary: { ...current.canary!, signal_id: canaryId, emitted_while_idle: true } }
              : current,
          );
          lastPoll = 0;
        }

        if (now() - lastPoll >= pollMs) {
          const checkCursor = await readCheckCursor(profilePath);
          if (checkCursor && (!cursor || compareSignalCursor(checkCursor, cursor) > 0)) {
            cursor = checkCursor;
          }
          const probe = await probeReadOnlyUnread({
            target,
            token,
            workspaceId: profile.workspace_id,
            principalId: profile.principal_id,
            cursor,
            onArrival: row => bridge.notifyArrival(row),
            fetcher: authenticatedFetch,
            signal: abort.signal,
            deadlineMs: now() + 10_000,
          });
          lastPoll = now();
          wake.noteClaim(lastPoll);
          if (probe.status === "unread") {
            cursor = probe.newest;
            if (probe.wakeTopic) wake.setTopic(probe.wakeTopic);
          } else if (probe.status === "empty" && probe.wakeTopic) {
            wake.setTopic(probe.wakeTopic);
          }
        }

        const decision = await bridge.tick(abort.signal);
        if (decision.action === "binding_inactive") {
          break;
        }
        if (
          decision.action === "error" &&
          (decision.code === "notify_replaced" ||
            decision.code === "wake_lease_revoked" ||
            decision.code === "wake_lease_missing")
        ) {
          stop();
          break;
        }
        if (decision.action === "sent" || decision.action === "error") {
          await awaitInFlightTouch();
          await touch();
        }
        if (decision.action === "error" && decision.code !== lastErrorCode) {
          process.stderr.write(`CommonSwarm t3 wake: ${decision.code}: ${decision.detail}\n`);
          lastErrorCode = decision.code;
        } else if (decision.action === "sent") {
          lastErrorCode = null;
        }

        const waitUntil = Math.min(lastPoll + pollMs, now() + 250);
        const reason = await wake.next({ until: waitUntil, signal: abort.signal });
        if (reason === "wake" && wake.canClaimOnWake(now())) {
          wake.noteWakeClaim(now());
          lastPoll = 0;
        }
      } catch (error) {
        if (abort.signal.aborted) break;
        if (
          error instanceof RenewalReauthorisationRequired ||
          error instanceof RenewalRevoked ||
          error instanceof RenewalSuspended
        ) {
          await leaseGuard.revoke();
          throw error;
        }
        const code = error instanceof AgentSetupError ? error.code : "t3_wake_poll_failed";
        if (code !== lastErrorCode) {
          process.stderr.write(`CommonSwarm t3 wake: ${code}. Check cswarm receive status.\n`);
          lastErrorCode = code;
        }
        await delay(2_000, undefined, { signal: abort.signal }).catch(() => undefined);
      }
    }
  } catch (error) {
    if (!abort.signal.aborted) throw error;
  } finally {
    stop();
    if (options.signal) options.signal.removeEventListener("abort", externalAbort);
    if (heartbeat) clearInterval(heartbeat);
    manager?.stopTimers();
    await wake.close().catch(() => undefined);
    await awaitInFlightTouch();
    await leaseGuard.revoke().catch(() => undefined);
    await updateReceiveBinding(profilePath, host, (current) =>
      current.channel_instance_id === runtimeId
        ? { ...current, channel_pid: null, channel_heartbeat_at: null, wake_verified_at: null }
        : current,
    ).catch(() => undefined);
    process.off("SIGTERM", stop);
    process.off("SIGINT", stop);
  }
}
