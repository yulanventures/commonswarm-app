import { closeSync, fstatSync, readSync } from "node:fs";
import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";

type Dispatch = (request: IncomingMessage, response: ServerResponse) => void;

export interface HostProviderMcpIssuanceConfig {
  readonly endpoint: string;
  readonly authToken: string;
}

const HOST_MCP_ISSUANCE_ENDPOINT_RE = /^http:\/\/127\.0\.0\.1:(\d{1,5})\/internal\/provider-mcp\/issue$/;
const HOST_MCP_ISSUANCE_TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;
const PROVIDER_MCP_ENDPOINT_RE = /^http:\/\/127\.0\.0\.1:(\d{1,5})\/mcp$/;
const PROVIDER_MCP_AUTH_HEADER_RE = /^Bearer ([A-Za-z0-9_-]{43})$/;
const MAX_FD_ISSUANCE_BYTES = 16 * 1024;
const MAX_ISSUANCE_RESPONSE_BYTES = 16 * 1024;

let cachedFdIssuanceLoaded = false;
let cachedFdIssuanceConfig: HostProviderMcpIssuanceConfig | null = null;

export function parseHostProviderMcpIssuanceJson(raw: string): HostProviderMcpIssuanceConfig {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Invalid host provider MCP issuance JSON payload.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Host provider MCP issuance payload must be a JSON object.");
  }
  const rec = parsed as Record<string, unknown>;
  const endpoint = typeof rec.endpoint === "string" ? rec.endpoint.trim() : "";
  const authToken = typeof rec.authToken === "string" ? rec.authToken.trim() : "";
  const endpointMatch = HOST_MCP_ISSUANCE_ENDPOINT_RE.exec(endpoint);
  const port = endpointMatch ? Number(endpointMatch[1]) : NaN;
  if (!endpointMatch || !Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error("Host provider MCP issuance endpoint must be a loopback /internal/provider-mcp/issue URL.");
  }
  if (!HOST_MCP_ISSUANCE_TOKEN_RE.test(authToken)) {
    throw new Error("Host provider MCP issuance authToken is invalid.");
  }
  return Object.freeze({ endpoint, authToken });
}

/**
 * Consume the per-boot host provider MCP issuance configuration delivered over
 * private inherited pipe FD 4 (never argv, env, or disk). Returns `null` when
 * FD 4 is not attached (standalone engine mode).
 */
export function readHostProviderMcpIssuanceConfigFromFd(fd = 4): HostProviderMcpIssuanceConfig | null {
  if (fd === 4 && cachedFdIssuanceLoaded) {
    return cachedFdIssuanceConfig;
  }
  let opened = false;
  try {
    const st = fstatSync(fd);
    if (!st.isFIFO() && !st.isSocket() && !st.isFile()) {
      if (fd === 4) cachedFdIssuanceLoaded = true;
      return null;
    }
    opened = true;
    const chunks: Buffer[] = [];
    let total = 0;
    const scratch = Buffer.allocUnsafe(4096);
    for (;;) {
      let bytesRead = 0;
      try {
        bytesRead = readSync(fd, scratch, 0, scratch.length, null);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === "EAGAIN" || code === "EINTR") continue;
        throw err;
      }
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > MAX_FD_ISSUANCE_BYTES) {
        throw new Error("Host provider MCP issuance pipe exceeded 16 KiB limit.");
      }
      chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));
    }
    const raw = Buffer.concat(chunks).toString("utf8").trim();
    if (!raw) {
      if (fd === 4) cachedFdIssuanceLoaded = true;
      return null;
    }
    const config = parseHostProviderMcpIssuanceJson(raw);
    if (fd === 4) {
      cachedFdIssuanceConfig = config;
      cachedFdIssuanceLoaded = true;
    }
    return config;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "EBADF" || code === "ENOENT" || code === "ENXIO") {
      if (fd === 4) cachedFdIssuanceLoaded = true;
      return null;
    }
    throw err;
  } finally {
    if (opened) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors after draining the pipe.
      }
    }
  }
}

function sendLoopbackHostIssuanceRequest(options: {
  readonly port: number;
  readonly path: string;
  readonly authToken: string;
  readonly payload: Record<string, unknown>;
  readonly timeoutMs?: number;
}): Promise<{ readonly statusCode: number; readonly body: string }> {
  const body = JSON.stringify(options.payload);
  const timeoutMs = options.timeoutMs ?? 5_000;
  return new Promise((resolveRes, rejectRes) => {
    let settled = false;
    const finishOk = (value: { readonly statusCode: number; readonly body: string }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolveRes(value);
    };
    const finishErr = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rejectRes(err);
    };
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port: options.port,
        method: "POST",
        path: options.path,
        headers: {
          host: `127.0.0.1:${options.port}`,
          authorization: `Bearer ${options.authToken}`,
          "content-type": "application/json",
          "content-length": String(Buffer.byteLength(body, "utf8")),
          accept: "application/json",
          connection: "close",
        },
      },
      (res) => {
        const statusCode = res.statusCode ?? 0;
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer | string) => {
          const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
          total += buf.byteLength;
          if (total > MAX_ISSUANCE_RESPONSE_BYTES) {
            res.destroy();
            req.destroy();
            finishErr(new Error("Host provider MCP issuance response exceeded size cap."));
            return;
          }
          chunks.push(buf);
        });
        res.on("end", () => finishOk({ statusCode, body: Buffer.concat(chunks).toString("utf8") }));
        res.on("error", (err) => finishErr(err));
      },
    );
    const timer = setTimeout(() => {
      req.destroy(new Error(`Host provider MCP issuance request timed out after ${timeoutMs}ms.`));
    }, Math.max(50, timeoutMs));
    timer.unref?.();
    req.on("error", (err) => finishErr(err instanceof Error ? err : new Error(String(err))));
    req.end(body, "utf8");
  });
}

export interface PackagedProviderMcpSessionIssuer {
  readonly isHostManaged: boolean;
  readonly issue: (request: {
    readonly threadId: string;
    readonly providerSessionId: string;
    readonly providerInstanceId: string;
    readonly fallbackAuthorizationHeader: string;
  }) => Promise<{ readonly endpoint: string; readonly authorizationHeader: string; readonly channelWakeOnly?: true } | null>;
  readonly revoke: (input: {
    readonly threadId?: string;
    readonly providerSessionId?: string;
    readonly all?: boolean;
  }) => Promise<void>;
}

/**
 * Detect whether the current engine process was launched in managed Desktop mode
 * (`--mode desktop`, `--bootstrap-fd`, or `ELECTRON_RUN_AS_NODE=1`).
 */
export function isManagedDesktopEngineLaunch(
  argv: readonly string[] = process.argv,
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? "";
    if (arg === "--bootstrap-fd" || arg.startsWith("--bootstrap-fd=")) return true;
    if (arg === "--mode=desktop") return true;
    if (arg === "--mode" && argv[i + 1] === "desktop") return true;
  }
  return env.ELECTRON_RUN_AS_NODE === "1";
}

/**
 * Normal packaged-engine provider MCP credential issuer used by `McpSessionRegistry.providerLayer`.
 * Fails closed by default (`requireHostIssuer: true`) and ALWAYS requires the host issuer on
 * managed Desktop launches: if FD 4 is unavailable, empty, or malformed, credential issuance is
 * denied with zero fallback credentials. Standalone fallback is permitted ONLY when explicitly
 * opted in via `allowStandaloneFallback: true` outside managed Desktop mode.
 */
export function createPackagedProviderMcpSessionIssuer(options: {
  readonly fallbackEndpoint: string;
  readonly issuanceConfig?: HostProviderMcpIssuanceConfig | null;
  readonly fd?: number;
  readonly timeoutMs?: number;
  readonly requireHostIssuer?: boolean;
  readonly allowStandaloneFallback?: boolean;
  readonly argv?: readonly string[];
  readonly env?: Readonly<Record<string, string | undefined>>;
}): PackagedProviderMcpSessionIssuer {
  const managedLaunch = isManagedDesktopEngineLaunch(options.argv, options.env);
  const requireHostIssuer =
    managedLaunch || options.requireHostIssuer === true || options.allowStandaloneFallback !== true;

  let config: HostProviderMcpIssuanceConfig | null = null;
  let configError: string | null = null;
  try {
    config =
      options.issuanceConfig !== undefined
        ? options.issuanceConfig
        : readHostProviderMcpIssuanceConfigFromFd(options.fd ?? 4);
  } catch (err) {
    configError = err instanceof Error ? err.message : String(err);
  }

  if (!config) {
    if (requireHostIssuer) {
      const reason =
        configError ??
        "Host MCP gateway issuance pipe (FD 4) is unavailable or empty; refusing fallback provider credentials.";
      return {
        isHostManaged: true,
        issue: async () => {
          throw new Error(reason);
        },
        revoke: async () => {},
      };
    }
    return {
      isHostManaged: false,
      issue: async (request) => ({
        endpoint: options.fallbackEndpoint,
        authorizationHeader: request.fallbackAuthorizationHeader,
      }),
      revoke: async () => {},
    };
  }
  const validated = parseHostProviderMcpIssuanceJson(JSON.stringify(config));
  const port = Number(new URL(validated.endpoint).port);

  return {
    isHostManaged: true,
    issue: async (request) => {
      const res = await sendLoopbackHostIssuanceRequest({
        port,
        path: "/internal/provider-mcp/issue",
        authToken: validated.authToken,
        payload: {
          threadId: request.threadId,
          providerSessionId: request.providerSessionId,
          providerInstanceId: request.providerInstanceId,
        },
        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      });
      if (res.statusCode !== 200) {
        let reason = `HTTP ${res.statusCode}`;
        try {
          const parsedErr = JSON.parse(res.body) as { error?: string; message?: string };
          if (typeof parsedErr.error === "string" && parsedErr.error) {
            reason = `${parsedErr.error}${parsedErr.message ? `: ${parsedErr.message}` : ""}`;
          }
        } catch {
          // ignore non-JSON error body
        }
        throw new Error(`Host MCP gateway refused provider credential issuance (${reason}).`);
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(res.body);
      } catch {
        throw new Error("Host MCP gateway returned invalid JSON for provider credential issuance.");
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Host MCP gateway returned non-object provider credential payload.");
      }
      const rec = parsed as Record<string, unknown>;
      if (rec.disposition === "owner_private" && Object.keys(rec).length === 1) return null;
      const endpoint = typeof rec.endpoint === "string" ? rec.endpoint.trim() : "";
      const authorizationHeader =
        typeof rec.authorizationHeader === "string" ? rec.authorizationHeader.trim() : "";
      const epMatch = PROVIDER_MCP_ENDPOINT_RE.exec(endpoint);
      const epPort = epMatch ? Number(epMatch[1]) : NaN;
      if (!epMatch || !Number.isInteger(epPort) || epPort < 1024 || epPort > 65535) {
        throw new Error("Host MCP gateway returned invalid provider MCP endpoint.");
      }
      if (!PROVIDER_MCP_AUTH_HEADER_RE.test(authorizationHeader)) {
        throw new Error("Host MCP gateway returned invalid provider MCP authorization header.");
      }
      return { endpoint, authorizationHeader, ...(rec.channelWakeOnly === true ? { channelWakeOnly: true as const } : {}) };
    },
    revoke: async (input) => {
      try {
        await sendLoopbackHostIssuanceRequest({
          port,
          path: "/internal/provider-mcp/revoke",
          authToken: validated.authToken,
          payload: {
            ...(input.threadId ? { threadId: input.threadId } : {}),
            ...(input.providerSessionId ? { providerSessionId: input.providerSessionId } : {}),
            ...(input.all ? { all: true } : {}),
          },
          ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        });
      } catch {
        // Best-effort engine-initiated revocation when host is already shutting down.
      }
    },
  };
}

export const PROVIDER_MCP_DIRECT_TOOLS_HEADER = "t3-direct-tools";

/**
 * Validate the `t3-direct-tools` presentation-selector header.
 * Only a single-valued `"1"` enables direct-only presentation filtering;
 * any other value or multi-valued header is stripped.
 */
export function parseValidatedDirectToolsHeader(
  value: string | readonly string[] | undefined,
): "1" | undefined {
  if (typeof value === "string") {
    return value.trim() === "1" ? "1" : undefined;
  }
  if (Array.isArray(value) && value.length === 1 && typeof value[0] === "string") {
    return value[0].trim() === "1" ? "1" : undefined;
  }
  return undefined;
}

// Preserve the native MCP transport, including streaming and tool discovery headers.
// The Engine must never interpret peer-supplied proxy, cookie or routing headers.
const mcpHeaders = new Set([
  "host", "authorization", "accept", "content-type", "content-length", "transfer-encoding",
  "mcp-session-id", "mcp-protocol-version", "mcp-method", "mcp-name", "last-event-id",
  "t3-tool-exposure", "t3-mode-limit",
]);

const DENIED_PROVIDER_MANAGEMENT_METHOD_PREFIXES = [
  "mcp.connector.",
  "mcp.server.",
  "mcp.oauth.",
  "mcp.grant.",
  "mcp.gateway.manage",
  "mcp.admin.",
  "server.",
  "settings.",
  "host.policy.",
  "orchestration.updateSettings",
  "orchestration.set",
] as const;

export function isDeniedProviderMcpManagementMethod(method: string): boolean {
  const normalized = method.trim().toLowerCase();
  if (!normalized) return false;
  return DENIED_PROVIDER_MANAGEMENT_METHOD_PREFIXES.some((prefix) =>
    normalized.startsWith(prefix.toLowerCase()),
  );
}

/**
 * Validate browser-facing and local management HTTP requests (Gate 2):
 * - Rejects non-loopback remote peers (LAN, relay, external tunnels).
 * - Rejects proxy / relay / upstream-tunnel forwarding headers.
 * - Requires exact loopback `Host` header (`127.0.0.1:<port>`).
 * - On browser-facing routes (when `Origin` is present), allows ONLY exact
 *   loopback or approved CommonSwarm app origins.
 */
export function validateLocalOwnerManagementHttpRequest(input: {
  readonly remoteAddress?: string | null;
  readonly localPort: number;
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
  readonly allowedOrigins?: readonly string[];
}): { readonly ok: true } | { readonly ok: false; readonly status: number; readonly reason: string } {
  const remote = (input.remoteAddress ?? "").trim();
  if (remote !== "127.0.0.1" && remote !== "::ffff:127.0.0.1") {
    return { ok: false, status: 403, reason: "non_loopback_ingress_rejected" };
  }
  const normalized: Record<string, readonly string[]> = {};
  for (const [rawKey, rawVal] of Object.entries(input.headers)) {
    const key = rawKey.toLowerCase();
    if (rawVal === undefined) continue;
    normalized[key] = Array.isArray(rawVal) ? rawVal : [rawVal];
  }
  for (const key of Object.keys(normalized)) {
    if (
      key === "forwarded" ||
      key.startsWith("x-forwarded-") ||
      key === "cf-connecting-ip" ||
      key === "true-client-ip" ||
      key.startsWith("x-commonswarm-relay") ||
      key.startsWith("x-t3-") ||
      key === "t3-connect-session"
    ) {
      return { ok: false, status: 403, reason: `forbidden_ingress_header:${key}` };
    }
  }
  const expectedHost = `127.0.0.1:${input.localPort}`;
  const hostValues = normalized.host;
  if (!hostValues || hostValues.length !== 1 || hostValues[0] !== expectedHost) {
    return { ok: false, status: 403, reason: "invalid_host_header" };
  }
  const originValues = normalized.origin;
  if (originValues && originValues.length > 0) {
    if (originValues.length !== 1) {
      return { ok: false, status: 403, reason: "duplicate_origin_header" };
    }
    const origin = originValues[0] ?? "";
    const allowed = new Set<string>([
      `http://127.0.0.1:${input.localPort}`,
      ...(input.allowedOrigins ?? []),
    ]);
    if (!allowed.has(origin)) {
      return { ok: false, status: 403, reason: "invalid_origin_header" };
    }
  }
  return { ok: true };
}

export async function startProviderMcpTransport(
  validSession: (token: string) => Promise<boolean>,
  dispatch: Dispatch,
) {
  const server = createServer(async (request, response) => {
    function reject(status: number) {
      response.writeHead(status, { connection: "close", "cache-control": "no-store" }).end();
    }
    if (request.url !== "/mcp") return reject(404);
    if (!["POST", "GET", "DELETE"].includes(request.method ?? "")) return reject(405);
    const headers = request.headersDistinct;
    const authority = "127.0.0.1:" + request.socket.localPort;
    const forwarded = Object.keys(headers).some(name => name === "forwarded" || name.startsWith("x-forwarded-"));
    if (headers.host?.length !== 1 || headers.host[0] !== authority || headers.origin || forwarded) {
      return reject(403);
    }
    const bearer = headers.authorization;
    const token = bearer?.length === 1 && /^Bearer ([A-Za-z0-9_-]{43})$/i.exec(bearer[0] ?? "")?.[1];
    if (!token) return reject(401);
    const declaredMethods = headers["mcp-method"] ?? [];
    if (declaredMethods.some((m) => isDeniedProviderMcpManagementMethod(m))) {
      return reject(403);
    }
    try {
      if (!(await validSession(token))) return reject(401);
      if (request.destroyed || response.destroyed) return;
      const normalized = request.headers;
      const rawHeaders: string[] = [];
      for (const [name, values] of Object.entries(headers)) {
        if (name === "x-commonswarm-provider-only") {
          delete normalized[name];
          delete headers[name];
          continue;
        }
        if (name === PROVIDER_MCP_DIRECT_TOOLS_HEADER) {
          const directSelector = parseValidatedDirectToolsHeader(values);
          if (directSelector) {
            normalized[name] = directSelector;
            headers[name] = [directSelector];
            rawHeaders.push(name, directSelector);
          } else {
            delete normalized[name];
            delete headers[name];
          }
          continue;
        }
        if (mcpHeaders.has(name)) {
          for (const value of values ?? []) rawHeaders.push(name, value);
        } else {
          delete normalized[name];
          delete headers[name];
        }
      }
      // The second registry check in the native MCP handler must also fail on revocation.
      // Mark this dispatch so it cannot fall through to the external OAuth authenticator.
      normalized["x-commonswarm-provider-only"] = "1";
      headers["x-commonswarm-provider-only"] = ["1"];
      rawHeaders.push("x-commonswarm-provider-only", "1");
      request.rawHeaders = rawHeaders;
      dispatch(request, response);
    } catch {
      if (response.headersSent) response.destroy();
      else reject(503);
    }
  });
  // Node never hands CONNECT or upgrades to the Engine's websocket handlers.
  server.on("connect", (_request, socket) => socket.destroy());
  server.on("upgrade", (_request, socket) => socket.destroy());
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
  const { port } = server.address() as AddressInfo;
  return {
    endpoint: `http://127.0.0.1:${port}/mcp`,
    unref: () => {
      server.unref();
    },
    close: () => new Promise<void>((resolve, reject) => {
      server.close(error => error ? reject(error) : resolve());
      server.closeAllConnections();
    }),
  };
}
