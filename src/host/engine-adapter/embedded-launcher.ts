/**
 * Zero-sudo bundled `commonswarm-engine` launcher, cryptographic listener readiness
 * proof, least-privilege RFC 8693 token exchange, and pinned manifest verifier.
 *
 * Security invariants:
 * - Engine state lives strictly inside an isolated `0700` directory (never `~/.t3`),
 *   with a verified non-symlink `0600` `userdata/settings.json` whose
 *   `enableProviderUpdateChecks` value is driven by the host profile/policy
 *   (defaulting fail-closed to `false` and locked unless enabled by profile/policy).
 * - Engine binds strictly to `127.0.0.1:<port>` using `ELECTRON_RUN_AS_NODE=1` and a
 *   scrubbed environment (`buildScrubbedEngineEnv`, `T3CODE_OTEL_SDK_DISABLED=1`).
 * - Per-boot 256-bit `desktopReadinessSecret` and `desktopBootstrapToken` are passed
 *   exclusively over inherited pipe FD 3 (`--bootstrap-fd 3`) — never in `argv`, `env`,
 *   or on disk.
 * - Before transmitting `desktopBootstrapToken`, the launcher executes a fresh random
 *   HMAC-SHA256 challenge-response against `/.well-known/t3/desktop-readiness` with
 *   `redirect: "error"`, cryptographically binding the listener on `127.0.0.1:<port>`
 *   to the exact spawned child process.
 * - Token exchange (`POST /oauth/token`, `redirect: "error"`) requests and verifies
 *   strictly `orchestration:read orchestration:operate` scopes (refusing `access:write`
 *   or any unexpected scope) and immediately discards the bootstrap credential.
 */
import { type ChildProcess, spawn } from "node:child_process";
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import {
  Agent as HttpAgent,
  type IncomingHttpHeaders,
  request as httpRequest,
} from "node:http";
import { createConnection, createServer, type Socket } from "node:net";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import type { Writable } from "node:stream";
import { setTimeout as delay } from "node:timers/promises";
import { assertIsolatedEngineHome, buildScrubbedEngineEnv } from "../parity-env.js";

export const EMBEDDED_ENGINE_REQUIRED_SCOPES = Object.freeze([
  "orchestration:read",
  "orchestration:operate",
] as const);

export const DESKTOP_READINESS_PROOF_PATH = "/.well-known/t3/desktop-readiness";
export const DESKTOP_READINESS_CHALLENGE_PARAM = "challenge";
export const DESKTOP_BOOTSTRAP_TOKEN_WINDOW_MS = 12 * 60 * 60 * 1000;
export const ENGINE_OAUTH_TOKEN_PATH = "/oauth/token";
export const DEFAULT_ENGINE_REQUEST_TIMEOUT_MS = 5_000;
export const MAX_READINESS_RESPONSE_BYTES = 16 * 1024;
export const MAX_TOKEN_EXCHANGE_RESPONSE_BYTES = 64 * 1024;

const TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
const BOOTSTRAP_SUBJECT_TOKEN_TYPE = "urn:t3:params:oauth:token-type:environment-bootstrap";
const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
export const PINNED_ENGINE_UPSTREAM_REPOSITORY = "pingdotgg/t3code";

export class EmbeddedEngineError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "EmbeddedEngineError";
    this.code = code;
  }
}

export function deriveDesktopBootstrapToken(secret: string, nowMs = Date.now()): string {
  const windowIdx = Math.floor(nowMs / DESKTOP_BOOTSTRAP_TOKEN_WINDOW_MS);
  return createHmac("sha256", Buffer.from(secret, "utf8"))
    .update(`t3-desktop-bootstrap:${windowIdx}`, "utf8")
    .digest("hex");
}

export function deriveDesktopReadinessProof(secret: string, challenge: string): string {
  return createHmac("sha256", Buffer.from(secret, "utf8"))
    .update(`t3-desktop-readiness:${challenge}`, "utf8")
    .digest("hex");
}

export function verifyDesktopReadinessProof(
  secret: string,
  challenge: string,
  observedProof: string,
): boolean {
  const trimmed = observedProof.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(trimmed)) return false;
  const expected = deriveDesktopReadinessProof(secret, challenge);
  const expectedBuf = Buffer.from(expected, "utf8");
  const observedBuf = Buffer.from(trimmed, "utf8");
  if (expectedBuf.length !== observedBuf.length) return false;
  return timingSafeEqual(expectedBuf, observedBuf);
}

function assertCleanNonSymlinkDir(dirPath: string, label: string): void {
  const st = lstatSync(dirPath);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new EmbeddedEngineError(
      "symlink_refused",
      `${label} must be a real non-symlink directory: ${dirPath}`,
    );
  }
  if (process.platform !== "win32") {
    chmodSync(dirPath, 0o700);
  }
}

function atomicWritePrivate0600(targetPath: string, content: string): void {
  const parent = resolve(targetPath, "..");
  const tmpPath = join(parent, `.tmp.${process.pid}.${randomBytes(6).toString("hex")}`);
  const flags =
    fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(tmpPath, flags, 0o600);
    writeFileSync(fd, content, "utf8");
    closeSync(fd);
    fd = null;
    if (process.platform !== "win32") {
      chmodSync(tmpPath, 0o600);
    }
    renameSync(tmpPath, targetPath);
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
}

export interface PrepareIsolatedEngineHomeOptions {
  /** Policy/profile value for `enableProviderUpdateChecks`. Defaults fail-closed to `false`. */
  readonly enableProviderUpdateChecks?: boolean;
}

/**
 * Prepare isolated `0700` engine state directory and enforce non-symlink `0600`
 * `userdata/settings.json` with the policy-driven `enableProviderUpdateChecks` setting
 * (defaulting fail-closed to `false`).
 */
export function prepareIsolatedEngineHome(
  engineHome: string,
  userHome?: string,
  defaultWorktreesDirectory?: string,
  options?: PrepareIsolatedEngineHomeOptions,
): {
  readonly engineHome: string;
  readonly settingsPath: string;
} {
  const safeHome = assertIsolatedEngineHome(engineHome, userHome);
  mkdirSync(safeHome, { recursive: true, mode: 0o700 });
  assertCleanNonSymlinkDir(safeHome, "Engine home");

  const userdataDir = join(safeHome, "userdata");
  mkdirSync(userdataDir, { recursive: true, mode: 0o700 });
  assertCleanNonSymlinkDir(userdataDir, "Engine userdata directory");

  const settingsPath = join(userdataDir, "settings.json");
  let existing: Record<string, unknown> | null = null;
  try {
    const fd = openSync(settingsPath, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) {
        throw new EmbeddedEngineError(
          "invalid_engine_settings",
          "Engine userdata/settings.json must be a regular non-symlink file.",
        );
      }
      if (process.getuid && st.uid !== process.getuid()) {
        throw new EmbeddedEngineError(
          "untrusted_engine_settings_owner",
          "Engine userdata/settings.json must be owned by the current user.",
        );
      }
      if (st.size > 1_048_576) {
        throw new EmbeddedEngineError(
          "invalid_engine_settings",
          "Engine userdata/settings.json exceeds size cap.",
        );
      }
      const buf = Buffer.alloc(st.size);
      let off = 0;
      while (off < st.size) {
        const n = readSync(fd, buf, off, st.size - off, off);
        if (n === 0) break;
        off += n;
      }
      const parsed: unknown = JSON.parse(buf.subarray(0, off).toString("utf8"));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new EmbeddedEngineError(
          "invalid_engine_settings",
          "Engine userdata/settings.json must contain a JSON object.",
        );
      }
      existing = parsed as Record<string, unknown>;
    } finally {
      closeSync(fd);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ELOOP") {
      throw new EmbeddedEngineError(
        "symlink_refused",
        "Engine userdata/settings.json must not be a symlink.",
      );
    }
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
      if (err instanceof EmbeddedEngineError) throw err;
      throw new EmbeddedEngineError(
        "invalid_engine_settings",
        `Failed to read engine userdata/settings.json: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  const targetProviderUpdateChecks = options?.enableProviderUpdateChecks === true;
  const setWorktreesDirectory = defaultWorktreesDirectory && !existing?.worktreesDirectory;
  if (
    existing === null ||
    existing.enableProviderUpdateChecks !== targetProviderUpdateChecks ||
    setWorktreesDirectory
  ) {
    const next = {
      ...existing,
      enableProviderUpdateChecks: targetProviderUpdateChecks,
      ...(setWorktreesDirectory ? { worktreesDirectory: defaultWorktreesDirectory } : {}),
    };
    atomicWritePrivate0600(settingsPath, `${JSON.stringify(next, null, 2)}\n`);
  } else if (process.platform !== "win32") {
    chmodSync(settingsPath, 0o600);
  }

  return { engineHome: safeHome, settingsPath };
}

export async function allocateLoopbackPort(): Promise<number> {
  return await new Promise<number>((resolvePort, rejectPort) => {
    const server = createServer();
    server.unref();
    server.once("error", rejectPort);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string" || !Number.isInteger(addr.port) || addr.port <= 0) {
        server.close(() => rejectPort(new EmbeddedEngineError("port_alloc_failed", "Could not allocate loopback port.")));
        return;
      }
      const port = addr.port;
      server.close((closeErr) => {
        if (closeErr) rejectPort(closeErr);
        else resolvePort(port);
      });
    });
  });
}

export interface VerifyEngineReadinessOptions {
  readonly port: number;
  readonly readinessSecret: string;
  readonly timeoutMs?: number;
  readonly requestTimeoutMs?: number;
  readonly pollIntervalMs?: number;
  readonly maxResponseBytes?: number;
  readonly fetchFn?: typeof fetch;
  readonly isChildAlive?: () => boolean;
}

function isRedirectFetchError(err: unknown): boolean {
  let current: unknown = err;
  for (let depth = 0; depth < 4 && current !== null && current !== undefined; depth += 1) {
    const msg = current instanceof Error ? current.message : String(current);
    if (/redirect/i.test(msg)) return true;
    if (typeof current === "object" && "cause" in current) {
      current = (current as { cause?: unknown }).cause;
    } else {
      break;
    }
  }
  return false;
}

function isTimeoutOrAbortError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const name = (err as { name?: unknown }).name;
  return name === "AbortError" || name === "TimeoutError";
}

export async function readBoundedResponseText(res: Response, maxBytes: number): Promise<string> {
  const contentLengthHeader = res.headers?.get?.("content-length");
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      try {
        await res.body?.cancel();
      } catch {
        // ignore
      }
      throw new EmbeddedEngineError(
        "engine_response_too_large",
        `Engine response Content-Length (${declared}) exceeded ${maxBytes} byte cap.`,
      );
    }
  }
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel("response_too_large").catch(() => undefined);
            throw new EmbeddedEngineError(
              "engine_response_too_large",
              `Engine response body exceeded ${maxBytes} byte cap.`,
            );
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    return Buffer.concat(chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength))).toString("utf8");
  }
  const text = await res.text();
  if (Buffer.byteLength(text, "utf8") > maxBytes) {
    throw new EmbeddedEngineError(
      "engine_response_too_large",
      `Engine response body exceeded ${maxBytes} byte cap.`,
    );
  }
  return text;
}

interface BoundedHttp1Result {
  readonly statusCode: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: string;
  readonly socket: Socket | null;
}

function sendBoundedHttp1Request(options: {
  readonly agent: HttpAgent;
  readonly port: number;
  readonly method: "GET" | "POST";
  readonly path: string;
  readonly headers: Record<string, string>;
  readonly body?: string;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
}): Promise<BoundedHttp1Result> {
  return new Promise<BoundedHttp1Result>((resolveRes, rejectRes) => {
    let settled = false;
    let activeSocket: Socket | null = null;
    const finishErr = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rejectRes(err);
    };
    const finishOk = (result: BoundedHttp1Result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolveRes(result);
    };

    const req = httpRequest(
      {
        host: "127.0.0.1",
        port: options.port,
        method: options.method,
        path: options.path,
        agent: options.agent,
        headers: options.headers,
      },
      (res) => {
        activeSocket = res.socket ?? req.socket ?? null;
        const statusCode = res.statusCode ?? 0;
        const clHeader = res.headers["content-length"];
        if (typeof clHeader === "string") {
          const declared = Number(clHeader);
          if (Number.isFinite(declared) && declared > options.maxResponseBytes) {
            finishErr(
              new EmbeddedEngineError(
                "engine_response_too_large",
                `Engine response Content-Length (${declared}) exceeded ${options.maxResponseBytes} byte cap.`,
              ),
            );
            res.destroy();
            req.destroy();
            return;
          }
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer | string) => {
          const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
          total += buf.byteLength;
          if (total > options.maxResponseBytes) {
            finishErr(
              new EmbeddedEngineError(
                "engine_response_too_large",
                `Engine response body exceeded ${options.maxResponseBytes} byte cap.`,
              ),
            );
            res.destroy();
            req.destroy();
            return;
          }
          chunks.push(buf);
        });
        res.on("end", () => {
          finishOk({
            statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
            socket: activeSocket,
          });
        });
        res.on("aborted", () => {
          finishErr(new EmbeddedEngineError("engine_connection_aborted", "Engine closed response mid-stream."));
        });
        res.on("error", (err) => {
          finishErr(err);
        });
      },
    );

    const timer = setTimeout(() => {
      req.destroy(
        new EmbeddedEngineError(
          "engine_request_timeout",
          `Engine ${options.method} ${options.path} timed out after ${options.timeoutMs}ms.`,
        ),
      );
    }, Math.max(50, options.timeoutMs));
    timer.unref?.();

    req.on("socket", (sock) => {
      activeSocket = sock;
    });
    req.on("error", (err) => {
      finishErr(err instanceof Error ? err : new Error(String(err)));
    });
    if (options.body !== undefined) {
      req.end(options.body, "utf8");
    } else {
      req.end();
    }
  });
}

function validateExchangedTokenResponseText(
  rawBody: string,
  requiredSet: ReadonlySet<string>,
  expectedTokenType = "Bearer",
): ExchangedEngineTokenResult {
  let body: unknown;
  try {
    body = JSON.parse(rawBody);
  } catch {
    throw new EmbeddedEngineError("engine_token_exchange_invalid", "Engine token exchange returned invalid JSON.");
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new EmbeddedEngineError("engine_token_exchange_invalid", "Engine token exchange returned non-object payload.");
  }
  const rec = body as Record<string, unknown>;
  const accessToken = typeof rec.access_token === "string" ? rec.access_token.trim() : "";
  const tokenType = typeof rec.token_type === "string" ? rec.token_type : "";
  const issuedType = typeof rec.issued_token_type === "string" ? rec.issued_token_type : "";
  const expiresIn = typeof rec.expires_in === "number" ? rec.expires_in : NaN;
  const scopeRaw = typeof rec.scope === "string" ? rec.scope.trim() : "";

  if (accessToken.length < 16) {
    throw new EmbeddedEngineError("engine_token_exchange_invalid", "Engine token exchange returned invalid access_token.");
  }
  if (tokenType !== expectedTokenType || issuedType !== ACCESS_TOKEN_TYPE) {
    throw new EmbeddedEngineError(
      "engine_token_exchange_invalid",
      `Unexpected token_type (${tokenType}) or issued_token_type (${issuedType}).`,
    );
  }
  if (!Number.isFinite(expiresIn) || expiresIn <= 0) {
    throw new EmbeddedEngineError("engine_token_exchange_invalid", "Engine token exchange returned invalid expires_in.");
  }

  const grantedScopes = scopeRaw.split(/\s+/).filter((s) => s.length > 0);
  const grantedSet = new Set(grantedScopes);
  if (grantedSet.has("access:write")) {
    throw new EmbeddedEngineError(
      "forbidden_engine_scope",
      "Engine granted forbidden access:write scope; refusing session.",
    );
  }
  if (grantedSet.size !== requiredSet.size || [...requiredSet].some((s) => !grantedSet.has(s))) {
    throw new EmbeddedEngineError(
      "engine_scope_mismatch",
      `Engine granted unexpected scope set "${scopeRaw}".`,
    );
  }

  return {
    accessToken,
    expiresInSec: expiresIn,
    scopes: Object.freeze([...grantedSet]),
  };
}

/**
 * Cryptographically prove that the listener at `127.0.0.1:<port>` holds the exact
 * per-boot `readinessSecret` handed to our spawned child over FD 3.
 * Refuses HTTP redirects (`redirect: "error"`), enforces request timeout and body cap,
 * and never sends credentials.
 */
export async function verifyEngineReadinessChallenge(
  options: VerifyEngineReadinessOptions,
): Promise<{ readonly verified: true; readonly attempts: number }> {
  const port = options.port;
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new EmbeddedEngineError("invalid_port", `Engine port must be an unprivileged TCP port (got ${String(port)}).`);
  }
  if (typeof options.readinessSecret !== "string" || options.readinessSecret.length < 32) {
    throw new EmbeddedEngineError("invalid_readiness_secret", "Engine readiness secret must be at least 32 characters.");
  }
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 20_000;
  const requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_ENGINE_REQUEST_TIMEOUT_MS;
  const maxResponseBytes = options.maxResponseBytes ?? MAX_READINESS_RESPONSE_BYTES;
  const pollIntervalMs = options.pollIntervalMs ?? 150;
  const deadline = Date.now() + Math.max(0, timeoutMs);
  let attempts = 0;
  let lastError = "listener not reachable";

  for (;;) {
    if (options.isChildAlive && !options.isChildAlive()) {
      throw new EmbeddedEngineError(
        "engine_exited_before_ready",
        "Bundled engine exited before passing cryptographic readiness proof.",
      );
    }
    attempts += 1;
    const challenge = randomBytes(16).toString("hex");
    const url = `http://127.0.0.1:${port}${DESKTOP_READINESS_PROOF_PATH}?${DESKTOP_READINESS_CHALLENGE_PARAM}=${challenge}`;
    const remainingMs = Math.max(50, deadline - Date.now());
    const perReqMs = Math.min(requestTimeoutMs, remainingMs);
    try {
      const res = await fetchFn(url, {
        method: "GET",
        redirect: "error",
        cache: "no-store",
        headers: { Accept: "text/plain" },
        signal: AbortSignal.timeout(perReqMs),
      });
      if (res.status >= 300 && res.status < 400) {
        throw new EmbeddedEngineError(
          "engine_redirect_refused",
          `Refused HTTP redirect (${res.status}) during engine readiness challenge.`,
        );
      }
      if (res.status === 200) {
        const body = await readBoundedResponseText(res, maxResponseBytes);
        if (verifyDesktopReadinessProof(options.readinessSecret, challenge, body)) {
          return { verified: true, attempts };
        }
        throw new EmbeddedEngineError(
          "engine_readiness_proof_mismatch",
          "Loopback listener failed cryptographic readiness proof; refusing to send bootstrap credentials.",
        );
      }
      if (res.status === 404) {
        throw new EmbeddedEngineError(
          "engine_readiness_proof_unavailable",
          "Loopback listener did not expose desktop readiness proof; refusing to send bootstrap credentials.",
        );
      }
      lastError = `unexpected status ${res.status}`;
    } catch (err) {
      if (err instanceof EmbeddedEngineError) throw err;
      const msg = err instanceof Error ? err.message : String(err);
      if (isRedirectFetchError(err)) {
        throw new EmbeddedEngineError(
          "engine_redirect_refused",
          "Refused HTTP redirect during engine readiness challenge.",
        );
      }
      lastError = isTimeoutOrAbortError(err) ? `request timed out (${perReqMs}ms)` : msg;
    }

    if (Date.now() >= deadline) {
      throw new EmbeddedEngineError(
        "engine_readiness_timeout",
        `Timed out waiting for bundled engine cryptographic readiness proof (${lastError}).`,
      );
    }
    await delay(Math.min(pollIntervalMs, Math.max(10, deadline - Date.now())));
  }
}

export interface ExchangeBootstrapTokenOptions {
  readonly port: number;
  readonly bootstrapToken?: string;
  readonly bootstrapSecret?: string;
  readonly nowMs?: number;
  readonly requiredScopes?: readonly string[];
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly fetchFn?: typeof fetch;
}

export interface ExchangedEngineTokenResult {
  readonly accessToken: string;
  readonly expiresInSec: number;
  readonly scopes: readonly string[];
  readonly readinessAttempts?: number;
  readonly connectionBound?: boolean;
}

/**
 * Exchange the per-boot FD-3 bootstrap credential for a least-privilege Bearer token
 * strictly scoped to `orchestration:read orchestration:operate`. Refuses redirects,
 * bounds request timeout and response size, rejects `access:write`, and rejects any
 * granted scope mismatch.
 */
export async function exchangeDesktopBootstrapForScopedToken(
  options: ExchangeBootstrapTokenOptions,
): Promise<ExchangedEngineTokenResult> {
  const port = options.port;
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new EmbeddedEngineError("invalid_port", `Invalid engine port: ${String(port)}`);
  }
  let subjectToken: string;
  if (typeof options.bootstrapSecret === "string" && options.bootstrapSecret.length >= 32) {
    subjectToken = deriveDesktopBootstrapToken(options.bootstrapSecret, options.nowMs ?? Date.now());
  } else if (typeof options.bootstrapToken === "string" && options.bootstrapToken.length >= 32) {
    subjectToken = options.bootstrapToken;
  } else {
    throw new EmbeddedEngineError(
      "invalid_bootstrap_token",
      "Bootstrap secret or token must be at least 32 characters.",
    );
  }
  const requiredScopes = options.requiredScopes ?? EMBEDDED_ENGINE_REQUIRED_SCOPES;
  const requiredSet = new Set(requiredScopes);
  if (requiredSet.has("access:write") || requiredSet.size === 0) {
    throw new EmbeddedEngineError("forbidden_engine_scope", "Embedded host broker must never request access:write.");
  }

  const form = new URLSearchParams({
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: BOOTSTRAP_SUBJECT_TOKEN_TYPE,
    requested_token_type: ACCESS_TOKEN_TYPE,
    scope: [...requiredSet].join(" "),
    client_label: "commonswarm-desktop-broker",
    client_device_type: "desktop",
  });

  const timeoutMs = options.timeoutMs ?? DEFAULT_ENGINE_REQUEST_TIMEOUT_MS;
  const maxResponseBytes = options.maxResponseBytes ?? MAX_TOKEN_EXCHANGE_RESPONSE_BYTES;
  const fetchFn = options.fetchFn ?? fetch;
  let res: Response;
  try {
    res = await fetchFn(`http://127.0.0.1:${port}${ENGINE_OAUTH_TOKEN_PATH}`, {
      method: "POST",
      redirect: "error",
      cache: "no-store",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: form.toString(),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    if (err instanceof EmbeddedEngineError) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    if (isRedirectFetchError(err)) {
      throw new EmbeddedEngineError("engine_redirect_refused", "Refused HTTP redirect during engine token exchange.");
    }
    if (isTimeoutOrAbortError(err)) {
      throw new EmbeddedEngineError(
        "engine_request_timeout",
        `Engine token exchange timed out after ${timeoutMs}ms.`,
      );
    }
    throw new EmbeddedEngineError("engine_token_exchange_failed", `Engine token exchange failed: ${msg}`);
  }

  if (res.status >= 300 && res.status < 400) {
    throw new EmbeddedEngineError(
      "engine_redirect_refused",
      `Refused HTTP redirect (${res.status}) during engine token exchange.`,
    );
  }
  if (res.status !== 200) {
    throw new EmbeddedEngineError(
      "engine_token_exchange_rejected",
      `Engine token exchange rejected with HTTP ${res.status}.`,
    );
  }

  const rawBody = await readBoundedResponseText(res, maxResponseBytes);
  return validateExchangedTokenResponseText(rawBody, requiredSet);
}

export interface VerifyReadinessAndExchangeOptions {
  /** ES256 proof for a separate main-process DPoP session. */
  readonly dpopProof?: string;
  readonly port: number;
  readonly readinessSecret: string;
  readonly bootstrapSecret?: string;
  readonly bootstrapToken?: string;
  readonly nowMs?: number;
  readonly requiredScopes?: readonly string[];
  readonly timeoutMs?: number;
  readonly requestTimeoutMs?: number;
  readonly pollIntervalMs?: number;
  readonly maxReadinessBytes?: number;
  readonly maxTokenResponseBytes?: number;
  readonly isChildAlive?: () => boolean;
}

/**
 * Cryptographically prove child listener identity AND execute the RFC 8693 bootstrap
 * token exchange over the EXACT SAME already-established TCP connection (HTTP/1.1
 * keep-alive with strict `maxConnections === 1`). Eliminates any port-replacement
 * window between readiness verification and transmitting the bootstrap credential,
 * while bounding both request timeouts and response body sizes.
 */
export async function verifyReadinessAndExchangeOnSingleConnection(
  options: VerifyReadinessAndExchangeOptions,
): Promise<ExchangedEngineTokenResult> {
  const port = options.port;
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new EmbeddedEngineError("invalid_port", `Engine port must be an unprivileged TCP port (got ${String(port)}).`);
  }
  if (typeof options.readinessSecret !== "string" || options.readinessSecret.length < 32) {
    throw new EmbeddedEngineError("invalid_readiness_secret", "Engine readiness secret must be at least 32 characters.");
  }
  let subjectToken: string;
  if (typeof options.bootstrapSecret === "string" && options.bootstrapSecret.length >= 32) {
    subjectToken = deriveDesktopBootstrapToken(options.bootstrapSecret, options.nowMs ?? Date.now());
  } else if (typeof options.bootstrapToken === "string" && options.bootstrapToken.length >= 32) {
    subjectToken = options.bootstrapToken;
  } else {
    throw new EmbeddedEngineError(
      "invalid_bootstrap_token",
      "Bootstrap secret or token must be at least 32 characters.",
    );
  }
  const requiredScopes = options.requiredScopes ?? EMBEDDED_ENGINE_REQUIRED_SCOPES;
  const requiredSet = new Set(requiredScopes);
  if (requiredSet.has("access:write") || requiredSet.size === 0) {
    throw new EmbeddedEngineError("forbidden_engine_scope", "Embedded host broker must never request access:write.");
  }

  const timeoutMs = options.timeoutMs ?? 20_000;
  const requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_ENGINE_REQUEST_TIMEOUT_MS;
  const pollIntervalMs = options.pollIntervalMs ?? 150;
  const maxReadinessBytes = options.maxReadinessBytes ?? MAX_READINESS_RESPONSE_BYTES;
  const maxTokenBytes = options.maxTokenResponseBytes ?? MAX_TOKEN_EXCHANGE_RESPONSE_BYTES;
  const deadline = Date.now() + Math.max(0, timeoutMs);
  let attempts = 0;
  let lastError = "listener not reachable";

  for (;;) {
    if (options.isChildAlive && !options.isChildAlive()) {
      throw new EmbeddedEngineError(
        "engine_exited_before_ready",
        "Bundled engine exited before passing cryptographic readiness proof.",
      );
    }
    attempts += 1;
    const challenge = randomBytes(16).toString("hex");
    const readinessPath = `${DESKTOP_READINESS_PROOF_PATH}?${DESKTOP_READINESS_CHALLENGE_PARAM}=${challenge}`;

    let connectionsOpened = 0;
    let pinnedSocket: Socket | null = null;
    const agent = new HttpAgent({
      keepAlive: true,
      maxSockets: 1,
      maxFreeSockets: 1,
      keepAliveMsecs: 30_000,
    });
    agent.createConnection = () => {
      if (connectionsOpened >= 1) {
        throw new EmbeddedEngineError(
          "engine_connection_rebind_refused",
          "Refused to open a second TCP connection for token exchange after readiness proof.",
        );
      }
      connectionsOpened += 1;
      const sock = createConnection({ host: "127.0.0.1", port });
      pinnedSocket = sock;
      return sock;
    };

    try {
      const remainingBeforeReady = Math.max(50, deadline - Date.now());
      const readinessRes = await sendBoundedHttp1Request({
        agent,
        port,
        method: "GET",
        path: readinessPath,
        headers: {
          Host: `127.0.0.1:${port}`,
          Accept: "text/plain",
          Connection: "keep-alive",
        },
        timeoutMs: Math.min(requestTimeoutMs, remainingBeforeReady),
        maxResponseBytes: maxReadinessBytes,
      });

      if (readinessRes.statusCode >= 300 && readinessRes.statusCode < 400) {
        throw new EmbeddedEngineError(
          "engine_redirect_refused",
          `Refused HTTP redirect (${readinessRes.statusCode}) during engine readiness challenge.`,
        );
      }
      if (readinessRes.statusCode === 404) {
        throw new EmbeddedEngineError(
          "engine_readiness_proof_unavailable",
          "Loopback listener did not expose desktop readiness proof; refusing to send bootstrap credentials.",
        );
      }
      if (readinessRes.statusCode === 200) {
        if (!verifyDesktopReadinessProof(options.readinessSecret, challenge, readinessRes.body)) {
          throw new EmbeddedEngineError(
            "engine_readiness_proof_mismatch",
            "Loopback listener failed cryptographic readiness proof; refusing to send bootstrap credentials.",
          );
        }
        const connHeader = String(readinessRes.headers.connection ?? "").toLowerCase();
        if (
          connHeader.includes("close") ||
          !pinnedSocket ||
          (pinnedSocket as Socket).destroyed ||
          !(pinnedSocket as Socket).writable
        ) {
          throw new EmbeddedEngineError(
            "engine_connection_not_reusable",
            "Listener closed connection after readiness proof; refusing to reconnect for bootstrap token exchange.",
          );
        }

        // Send token exchange strictly on the exact same open TCP socket (connectionsOpened === 1).
        const formBody = new URLSearchParams({
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          subject_token: subjectToken,
          subject_token_type: BOOTSTRAP_SUBJECT_TOKEN_TYPE,
          requested_token_type: ACCESS_TOKEN_TYPE,
          scope: [...requiredSet].join(" "),
          client_label: "commonswarm-desktop-broker",
          client_device_type: "desktop",
        }).toString();

        const remainingBeforeExchange = Math.max(50, deadline - Date.now());
        const tokenRes = await sendBoundedHttp1Request({
          agent,
          port,
          method: "POST",
          path: ENGINE_OAUTH_TOKEN_PATH,
          headers: {
            Host: `127.0.0.1:${port}`,
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": String(Buffer.byteLength(formBody, "utf8")),
            Accept: "application/json",
            ...(options.dpopProof ? { DPoP: options.dpopProof } : {}),
            Connection: "close",
          },
          body: formBody,
          timeoutMs: Math.min(requestTimeoutMs, remainingBeforeExchange),
          maxResponseBytes: maxTokenBytes,
        });

        if (connectionsOpened !== 1 || tokenRes.socket !== pinnedSocket) {
          throw new EmbeddedEngineError(
            "engine_connection_rebind_refused",
            "Token exchange did not execute on the exact TCP socket that proved readiness.",
          );
        }
        if (tokenRes.statusCode >= 300 && tokenRes.statusCode < 400) {
          throw new EmbeddedEngineError(
            "engine_redirect_refused",
            `Refused HTTP redirect (${tokenRes.statusCode}) during engine token exchange.`,
          );
        }
        if (tokenRes.statusCode !== 200) {
          throw new EmbeddedEngineError(
            "engine_token_exchange_rejected",
            `Engine token exchange rejected with HTTP ${tokenRes.statusCode}.`,
          );
        }
        const validated = validateExchangedTokenResponseText(tokenRes.body, requiredSet, options.dpopProof ? "DPoP" : "Bearer");
        return {
          ...validated,
          readinessAttempts: attempts,
          connectionBound: true,
        };
      }

      lastError = `unexpected status ${readinessRes.statusCode}`;
    } catch (err) {
      if (err instanceof EmbeddedEngineError) {
        // Retry only transient per-request readiness timeouts while overall startup budget remains;
        // fail closed immediately on every cryptographic, redirect, oversize, or rebind error!
        if (err.code !== "engine_request_timeout" || Date.now() >= deadline) {
          throw err;
        }
        lastError = err.message;
      } else {
        lastError = err instanceof Error ? err.message : String(err);
      }
    } finally {
      agent.destroy();
    }

    if (Date.now() >= deadline) {
      throw new EmbeddedEngineError(
        "engine_readiness_timeout",
        `Timed out waiting for bundled engine cryptographic readiness proof (${lastError}).`,
      );
    }
    await delay(Math.min(pollIntervalMs, Math.max(10, deadline - Date.now())));
  }
}

export interface ProviderMcpIssuancePipeConfig {
  readonly endpoint: string;
  readonly authToken: string;
}

export interface SpawnBundledEngineOptions {
  readonly workspaceDir?: string;
  readonly nodeExecPath: string;
  readonly engineEntryPath: string;
  readonly defaultWorktreesDirectory?: string;
  readonly engineHome: string;
  readonly port: number;
  readonly readinessSecret: string;
  readonly bootstrapSecret?: string;
  readonly bootstrapToken?: string;
  readonly providerMcpIssuance?: ProviderMcpIssuancePipeConfig;
  /**
   * Policy/profile setting for `enableProviderUpdateChecks` in `userdata/settings.json`.
   * Defaults fail-closed to `false` unless explicitly enabled (e.g. Desktop embedded profile).
   */
  readonly enableProviderUpdateChecks?: boolean;
  /**
   * Lock `enableProviderUpdateChecks` to `false` inside the engine process via
   * `COMMONSWARM_LOCK_PROVIDER_UPDATE_CHECKS=1`. Defaults to `!enableProviderUpdateChecks`.
   */
  readonly lockProviderUpdateChecks?: boolean;
  /** Optional app-owned version-scoped 0700 V8 compile cache dir passed as NODE_COMPILE_CACHE. */
  readonly compileCacheDir?: string;
  readonly nowMs?: number;
  readonly parentEnv?: NodeJS.ProcessEnv | Record<string, string | undefined>;
  readonly userHome?: string;
  readonly runAsNode?: boolean;
  readonly spawnFn?: typeof spawn;
  readonly stderrSink?: (chunk: Buffer) => void;
}

export interface BundledEngineSpawnSpec {
  readonly command: string;
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string>>;
  readonly bootstrapEnvelopeJson: string;
  readonly providerMcpIssuanceJson?: string;
}

const PROVIDER_MCP_ISSUANCE_ENDPOINT_RE = /^http:\/\/127\.0\.0\.1:(\d{1,5})\/internal\/provider-mcp\/issue$/;
const PROVIDER_MCP_ISSUANCE_TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;

export function buildBundledEngineSpawnSpec(options: Omit<SpawnBundledEngineOptions, "spawnFn" | "stderrSink">): BundledEngineSpawnSpec {
  if (!isAbsolute(options.engineEntryPath) || /[\x00-\x1f\x7f]/.test(options.engineEntryPath)) {
    throw new EmbeddedEngineError("invalid_engine_entry", "Engine entry path must be a clean absolute path.");
  }
  const parentEnv = options.parentEnv ?? process.env;
  const parentForcedLock =
    parentEnv.COMMONSWARM_LOCK_PROVIDER_UPDATE_CHECKS === "1" ||
    parentEnv.COMMONSWARM_HARDENED_HEADLESS === "1";
  const requestedEnableUpdateChecks = options.enableProviderUpdateChecks === true;
  const lockProviderUpdateChecks =
    parentForcedLock || (options.lockProviderUpdateChecks ?? !requestedEnableUpdateChecks);
  const effectiveEnableUpdateChecks = lockProviderUpdateChecks ? false : requestedEnableUpdateChecks;
  const { engineHome } = prepareIsolatedEngineHome(
    options.engineHome,
    options.userHome,
    options.defaultWorktreesDirectory,
    { enableProviderUpdateChecks: effectiveEnableUpdateChecks },
  );
  if (!Number.isInteger(options.port) || options.port < 1024 || options.port > 65535) {
    throw new EmbeddedEngineError("invalid_port", `Invalid engine port: ${String(options.port)}`);
  }
  if (options.readinessSecret.length < 32) {
    throw new EmbeddedEngineError("invalid_bootstrap_secret", "Readiness secret must be at least 32 characters.");
  }
  const bootstrapSecret = options.bootstrapSecret;
  if (bootstrapSecret !== undefined && bootstrapSecret.length < 32) {
    throw new EmbeddedEngineError("invalid_bootstrap_secret", "Bootstrap secret must be at least 32 characters.");
  }
  const bootstrapToken =
    options.bootstrapToken ??
    (bootstrapSecret ? deriveDesktopBootstrapToken(bootstrapSecret, options.nowMs ?? Date.now()) : "");
  if (bootstrapToken.length < 32) {
    throw new EmbeddedEngineError("invalid_bootstrap_secret", "Bootstrap token or secret must be at least 32 characters.");
  }
  if (
    options.readinessSecret === bootstrapToken ||
    (bootstrapSecret !== undefined && options.readinessSecret === bootstrapSecret)
  ) {
    throw new EmbeddedEngineError(
      "reused_bootstrap_secret",
      "Readiness secret must be distinct from the bootstrap credential.",
    );
  }

  let providerMcpIssuanceJson: string | undefined;
  if (options.providerMcpIssuance) {
    const endpoint = options.providerMcpIssuance.endpoint.trim();
    const authToken = options.providerMcpIssuance.authToken.trim();
    const epMatch = PROVIDER_MCP_ISSUANCE_ENDPOINT_RE.exec(endpoint);
    const epPort = epMatch ? Number(epMatch[1]) : NaN;
    if (!epMatch || !Number.isInteger(epPort) || epPort < 1024 || epPort > 65535) {
      throw new EmbeddedEngineError(
        "invalid_provider_mcp_issuance",
        "Provider MCP issuance endpoint must be a loopback /internal/provider-mcp/issue URL.",
      );
    }
    if (!PROVIDER_MCP_ISSUANCE_TOKEN_RE.test(authToken)) {
      throw new EmbeddedEngineError(
        "invalid_provider_mcp_issuance",
        "Provider MCP issuance authToken must be 32-128 base64url characters.",
      );
    }
    if (
      authToken === options.readinessSecret ||
      authToken === bootstrapToken ||
      (bootstrapSecret !== undefined && authToken === bootstrapSecret)
    ) {
      throw new EmbeddedEngineError(
        "reused_bootstrap_secret",
        "Provider MCP issuance authToken must be distinct from readiness and bootstrap credentials.",
      );
    }
    providerMcpIssuanceJson = JSON.stringify({ endpoint, authToken });
  }

  const scrubbed = buildScrubbedEngineEnv(parentEnv, {
    engineHome,
    ...(options.userHome ? { userHome: options.userHome } : {}),
    lockProviderUpdateChecks,
  });
  if (options.runAsNode !== false) {
    scrubbed.ELECTRON_RUN_AS_NODE = "1";
  }
  if (options.compileCacheDir) {
    const cacheDir = options.compileCacheDir.trim();
    if (isAbsolute(cacheDir) && !/[\x00-\x1f\x7f]/.test(cacheDir)) {
      try {
        const st = lstatSync(cacheDir);
        if (!st.isSymbolicLink() && st.isDirectory()) {
          scrubbed.NODE_COMPILE_CACHE = cacheDir;
        }
      } catch {
        // Clean fail-open fallback if compile cache dir is missing or inaccessible.
      }
    }
  }

  const args = [
    options.engineEntryPath,
    ...(options.workspaceDir ? ["--auto-bootstrap-project-from-cwd"] : []),
    "--mode",
    "desktop",
    "--no-browser",
    "--host",
    "127.0.0.1",
    "--port",
    String(options.port),
    "--base-dir",
    engineHome,
    "--bootstrap-fd",
    "3",
  ];

  // Matches upstream `packages/contracts/src/desktopBootstrap.ts` (`DesktopBackendBootstrap`).
  const bootstrapEnvelopeJson = JSON.stringify({
    mode: "desktop",
    noBrowser: true,
    host: "127.0.0.1",
    port: options.port,
    t3Home: engineHome,
    desktopBootstrapToken: bootstrapToken,
    ...(bootstrapSecret ? { desktopBootstrapSecret: bootstrapSecret } : {}),
    desktopReadinessSecret: options.readinessSecret,
    tailscaleServeEnabled: false,
    tailscaleServePort: 443,
  });

  return {
    command: options.nodeExecPath,
    args,
    env: Object.freeze(scrubbed),
    bootstrapEnvelopeJson,
    ...(providerMcpIssuanceJson ? { providerMcpIssuanceJson } : {}),
  };
}

/**
 * Spawn the bundled `commonswarm-engine` child process and deliver its per-boot
 * readiness + bootstrap secrets exclusively through inherited pipe FD 3 (and optional
 * host MCP gateway issuance credentials exclusively through inherited pipe FD 4).
 */
export function spawnBundledEngine(options: SpawnBundledEngineOptions): {
  readonly child: ChildProcess;
  readonly spec: BundledEngineSpawnSpec;
} {
  const entryStat = lstatSync(options.engineEntryPath);
  if (entryStat.isSymbolicLink() || !entryStat.isFile()) {
    throw new EmbeddedEngineError(
      "invalid_engine_entry",
      `Engine entry must be a regular non-symlink file: ${options.engineEntryPath}`,
    );
  }
  const spec = buildBundledEngineSpawnSpec(options);
  const spawnFn = options.spawnFn ?? spawn;
  const stdio: Array<"ignore" | "pipe"> = spec.providerMcpIssuanceJson
    ? ["ignore", "ignore", "pipe", "pipe", "pipe"]
    : ["ignore", "ignore", "pipe", "pipe"];
  const child = spawnFn(spec.command, [...spec.args], {
    env: { ...spec.env },
    cwd: options.workspaceDir,
    stdio,
  });
  const sink = options.stderrSink;
  child.stderr?.on("data", (chunk: Buffer) => {
    try {
      sink?.(chunk);
    } catch {
      // Keep the pipe flowing even when the consumer fails.
    }
  });
  const fd3 = child.stdio[3] as Writable | null | undefined;
  if (!fd3 || typeof fd3.end !== "function") {
    try {
      child.kill("SIGKILL");
    } catch {
      // ignore
    }
    throw new EmbeddedEngineError(
      "bootstrap_pipe_unavailable",
      "Engine child process did not expose inherited bootstrap pipe FD 3.",
    );
  }
  fd3.on("error", () => {
    // Handled via child exit / readiness verification.
  });
  fd3.end(`${spec.bootstrapEnvelopeJson}\n`, "utf8");
  if (spec.providerMcpIssuanceJson) {
    const fd4 = child.stdio[4] as Writable | null | undefined;
    if (!fd4 || typeof fd4.end !== "function") {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
      throw new EmbeddedEngineError(
        "provider_mcp_pipe_unavailable",
        "Engine child process did not expose inherited provider MCP issuance pipe FD 4.",
      );
    }
    fd4.on("error", () => {
      // Handled via child exit / readiness verification.
    });
    fd4.end(`${spec.providerMcpIssuanceJson}\n`, "utf8");
  }
  return { child, spec };
}

export interface VerifiedEngineManifest {
  readonly providerOverlaySha256?: string;
  readonly pinnedCommit: string;
  readonly upstreamRepository: string;
  readonly artifactSha256: string;
  readonly entryPath: string;
  readonly manifestPath: string;
  readonly verifiedFileCount: number;
}

const FORBIDDEN_ENGINE_FILE_RE = /(?:^\.env(?:\.|$)|\.(?:p12|pfx|key|pem|mobileprovision|map)$)/i;

function isConfinedInside(candidate: string, root: string): boolean {
  return candidate === root || candidate.startsWith(`${root}${sep}`);
}

/**
 * Verify a bundled or staged `commonswarm-engine` directory against the pinned
 * `engine-pin.json` contract (`pingdotgg/t3code`, MIT, pinned commit) and SHA-256
 * digests recorded in `engine-artifact-manifest.json`.
 */
export function verifyBundledEngineDirectory(options: {
  readonly engineDir: string;
  readonly expectedPinnedCommit?: string;
  readonly expectedUpstreamRepository?: string;
  readonly allowMissingSourceMaps?: boolean;
  readonly forbidExtraFiles?: boolean;
}): VerifiedEngineManifest {
  if (!isAbsolute(options.engineDir) || /[\x00-\x1f\x7f]/.test(options.engineDir)) {
    throw new EmbeddedEngineError("invalid_engine_dir", "Engine directory must be a clean absolute path.");
  }
  const canonicalRoot = realpathSync(options.engineDir);
  const manifestPath = join(canonicalRoot, "engine-artifact-manifest.json");
  const manifestStat = lstatSync(manifestPath);
  if (manifestStat.isSymbolicLink() || !manifestStat.isFile()) {
    throw new EmbeddedEngineError("invalid_engine_manifest", "engine-artifact-manifest.json must be a regular file.");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(manifestPath, "utf8"));
  } catch {
    throw new EmbeddedEngineError("invalid_engine_manifest", "engine-artifact-manifest.json is not valid JSON.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new EmbeddedEngineError("invalid_engine_manifest", "engine-artifact-manifest.json must be a JSON object.");
  }
  const manifest = parsed as Record<string, unknown>;
  if (manifest.schemaVersion !== 1) {
    throw new EmbeddedEngineError("invalid_engine_manifest", "Unsupported engine manifest schemaVersion.");
  }
  const pinnedCommit = typeof manifest.pinnedCommit === "string" ? manifest.pinnedCommit.trim() : "";
  const upstreamRepository = typeof manifest.upstreamRepository === "string" ? manifest.upstreamRepository.trim() : "";
  const artifactSha256 = typeof manifest.artifactSha256 === "string" ? manifest.artifactSha256.trim() : "";
  if (!/^[0-9a-f]{40}$/.test(pinnedCommit)) {
    throw new EmbeddedEngineError("invalid_engine_manifest", "Engine manifest pinnedCommit must be a 40-hex commit SHA.");
  }
  if (!/^[0-9a-f]{64}$/.test(artifactSha256)) {
    throw new EmbeddedEngineError("invalid_engine_manifest", "Engine manifest artifactSha256 must be a 64-hex SHA-256.");
  }
  if (options.expectedPinnedCommit && pinnedCommit !== options.expectedPinnedCommit) {
    throw new EmbeddedEngineError(
      "engine_pin_mismatch",
      `Engine manifest commit ${pinnedCommit} does not match pinned commit ${options.expectedPinnedCommit}.`,
    );
  }
  const expectedRepo = options.expectedUpstreamRepository ?? PINNED_ENGINE_UPSTREAM_REPOSITORY;
  if (expectedRepo && upstreamRepository !== expectedRepo) {
    throw new EmbeddedEngineError(
      "engine_repo_mismatch",
      `Engine manifest repository ${upstreamRepository} does not match pinned ${expectedRepo}.`,
    );
  }
  if (manifest.listenHost !== "127.0.0.1") {
    throw new EmbeddedEngineError("invalid_engine_manifest", "Engine manifest must pin listenHost to 127.0.0.1.");
  }

  const filesObj = manifest.files;
  if (!filesObj || typeof filesObj !== "object" || Array.isArray(filesObj)) {
    throw new EmbeddedEngineError("invalid_engine_manifest", "Engine manifest missing files digest map.");
  }
  const filesMap = filesObj as Record<string, unknown>;
  if (typeof filesMap["bundle/bin.mjs"] !== "string") {
    throw new EmbeddedEngineError("invalid_engine_manifest", "Engine manifest must include bundle/bin.mjs.");
  }

  let verifiedFileCount = 0;
  const allowedRelPaths = new Set<string>(["engine-artifact-manifest.json"]);
  for (const [relPath, expectedSha] of Object.entries(filesMap)) {
    if (typeof expectedSha !== "string" || !/^[0-9a-f]{64}$/.test(expectedSha)) {
      throw new EmbeddedEngineError("invalid_engine_manifest", `Invalid digest for engine file: ${relPath}`);
    }
    if (relPath.startsWith("/") || relPath.includes("..") || relPath.includes("\\")) {
      throw new EmbeddedEngineError("invalid_engine_manifest", `Unsafe relative path in engine manifest: ${relPath}`);
    }
    const baseName = relPath.split("/").pop() ?? relPath;
    const isSourceMap = baseName.endsWith(".map");
    if (isSourceMap && options.allowMissingSourceMaps !== false) {
      const candidate = resolve(canonicalRoot, relPath);
      try {
        lstatSync(candidate);
        throw new EmbeddedEngineError("forbidden_engine_sourcemap", `Source map must be stripped from bundled engine: ${relPath}`);
      } catch (err) {
        if (err instanceof EmbeddedEngineError) throw err;
        if ((err as NodeJS.ErrnoException)?.code === "ENOENT") continue;
        throw err;
      }
    }
    if (FORBIDDEN_ENGINE_FILE_RE.test(baseName)) {
      throw new EmbeddedEngineError("forbidden_engine_file", `Forbidden file in engine manifest: ${relPath}`);
    }
    const fullPath = resolve(canonicalRoot, relPath);
    if (!isConfinedInside(fullPath, canonicalRoot)) {
      throw new EmbeddedEngineError("engine_path_escape", `Engine file escapes root: ${relPath}`);
    }
    const st = lstatSync(fullPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new EmbeddedEngineError("invalid_engine_file", `Engine file must be a regular non-symlink file: ${relPath}`);
    }
    const resolved = realpathSync(fullPath);
    if (!isConfinedInside(resolved, canonicalRoot)) {
      throw new EmbeddedEngineError("engine_path_escape", `Engine file realpath escapes root: ${relPath}`);
    }
    const actualSha = createHash("sha256").update(readFileSync(fullPath)).digest("hex");
    if (actualSha !== expectedSha) {
      throw new EmbeddedEngineError(
        "engine_digest_mismatch",
        `Engine file SHA-256 mismatch for ${relPath}.`,
      );
    }
    allowedRelPaths.add(relPath);
    verifiedFileCount += 1;
  }

  if (options.forbidExtraFiles !== false) {
    const walkVerify = (dir: string): void => {
      for (const entry of readdirSync(dir)) {
        const full = join(dir, entry);
        const rel = relative(canonicalRoot, full).replaceAll("\\", "/");
        const st = lstatSync(full);
        if (st.isSymbolicLink()) {
          throw new EmbeddedEngineError("invalid_engine_file", `Symlink forbidden inside bundled engine: ${rel}`);
        }
        if (st.isDirectory()) {
          walkVerify(full);
          continue;
        }
        if (!allowedRelPaths.has(rel)) {
          throw new EmbeddedEngineError(
            "unexpected_engine_file",
            `Unmanifested file inside bundled engine directory: ${rel}`,
          );
        }
      }
    };
    walkVerify(canonicalRoot);
  }

  const entryPath = join(canonicalRoot, "bundle", "bin.mjs");
  const relEntry = relative(canonicalRoot, realpathSync(entryPath)).replaceAll("\\", "/");
  if (relEntry !== "bundle/bin.mjs") {
    throw new EmbeddedEngineError("invalid_engine_entry", "Engine entry bundle/bin.mjs must resolve inside engineDir.");
  }

  const receiptPath = "bundle/provider-mcp-build.json";
  const overlay = allowedRelPaths.has(receiptPath)
    ? JSON.parse(readFileSync(join(canonicalRoot, receiptPath), "utf8")).overlaySha256 : null;
  return {
    ...(typeof overlay === "string" ? { providerOverlaySha256: overlay } : {}),
    pinnedCommit,
    upstreamRepository,
    artifactSha256,
    entryPath,
    manifestPath,
    verifiedFileCount,
  };
}
