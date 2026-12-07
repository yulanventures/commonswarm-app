import type { VerifiedMcpToken } from "./auth.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import { McpTokenError } from "./auth.ts";
// @ts-ignore TS5097: the Deno edge graph requires the real .ts path.
import { FILE_GET_IMAGE_MAX_BYTES, HOSTED_TOOL_TABLE, HostedToolImage, HostedToolInputError, hostedToolName, readPendingBrainTouch, type HostedToolExecutor, validateHostedToolArguments } from "./tools.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import { scheduleBrainTouch, type EmitBrainTouchInput } from "../_shared/brain-telemetry.ts";

// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import { HostedToolFailure, hostedToolError } from "./tool-errors.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import { HOSTED_MEMORY_TOOLS_ENABLED } from "./memory-release.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import { hostedMcpInstructions } from "../../../src/protocol/brain-instructions.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import { provenanceForms, type ReadProvenance } from "../../../src/protocol/read-provenance.ts";

export const PROTECTED_RESOURCE_METADATA_PATH =
  "/.well-known/oauth-protected-resource/mcp";
export const RESOURCE_METADATA_URL =
  `https://mcp.commonswarm.com${PROTECTED_RESOURCE_METADATA_PATH}`;
export const WWW_AUTHENTICATE =
  `Bearer resource_metadata="${RESOURCE_METADATA_URL}"`;
// Keep versions oldest to newest for initialize fallback. The 2025-11-25
// initialize/tools/list shapes are compatible, but its tool input-error semantics
// differ from our legacy JSON-RPC validation errors. Negotiate down until those
// semantics are implemented rather than advertising that revision.
export const SUPPORTED_PROTOCOL_VERSIONS = ["2025-03-26", "2025-06-18"] as const;
const LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[SUPPORTED_PROTOCOL_VERSIONS.length - 1];

const INTERNAL_METADATA_PATH = `/mcp${PROTECTED_RESOURCE_METADATA_PATH}`;
const REQUEST_NODE_LIMIT = 1_000;
const REQUEST_DEPTH_LIMIT = 32;
const REQUEST_PARAM_KEYS = {
  "tools/list": ["cursor", "_meta"],
  "tools/call": ["name", "arguments", "_meta"],
} as const;

export interface McpProtocolLimits {
  maxBodyBytes: number;
  maxResponseBytes: number;
  requestTimeoutMs: number;
  maxConcurrentRequests: number;
}

export interface McpProtocolOptions {
  issuer: string;
  resource: string;
  publicEnabled: boolean;
  allowedOrigins: ReadonlySet<string>;
  limits: McpProtocolLimits;
  verifyToken: (token: string, signal: AbortSignal) => Promise<VerifiedMcpToken>;
  executeTool: HostedToolExecutor;
}

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number;
  method: string;
  params?: unknown;
}

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function requestParams(value: unknown, acceptedKeys?: readonly string[]): Record<string, unknown> | null {
  const params = value === undefined ? {} : record(value);
  // JSON.parse has already restricted values to JSON. Metadata is opaque and
  // never becomes tool arguments, authorization context, or log content.
  if (params === null || (Object.hasOwn(params, "_meta") && record(params._meta) === null) ||
      (acceptedKeys !== undefined && Object.keys(params).some((key) => !acceptedKeys.includes(key)))) {
    return null;
  }
  return params;
}

function json(status: number, value: unknown, extra: HeadersInit = {}): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...Object.fromEntries(new Headers(extra)),
    },
  });
}

function rpcError(id: string | number | null, code: number, message: string) {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

function boundedJsonTree(value: unknown): boolean {
  let nodes = 0;
  const pending: Array<{ value: unknown; depth: number }> = [{ value, depth: 0 }];
  while (pending.length > 0) {
    const next = pending.pop()!;
    nodes += 1;
    if (nodes > REQUEST_NODE_LIMIT || next.depth > REQUEST_DEPTH_LIMIT) return false;
    if (Array.isArray(next.value)) {
      for (const item of next.value) pending.push({ value: item, depth: next.depth + 1 });
    } else {
      const row = record(next.value);
      if (row !== null) {
        for (const item of Object.values(row)) pending.push({ value: item, depth: next.depth + 1 });
      }
    }
  }
  return true;
}

async function readBody(request: Request, maximum: number, signal: AbortSignal): Promise<string> {
  const announced = request.headers.get("content-length");
  if (announced !== null && (!/^\d+$/u.test(announced) || Number(announced) > maximum)) {
    throw new RangeError("body_too_large");
  }
  if (request.body === null) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  const abort = () => void reader.cancel(signal.reason).catch(() => undefined);
  signal.addEventListener("abort", abort, { once: true });
  try {
    while (true) {
      if (signal.aborted) throw signal.reason;
      const next = await reader.read();
      if (next.done) break;
      length += next.value.byteLength;
      if (length > maximum) throw new RangeError("body_too_large");
      chunks.push(next.value);
    }
  } finally {
    signal.removeEventListener("abort", abort);
    reader.releaseLock();
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new SyntaxError("invalid_utf8");
  }
}

function parsedRpc(value: unknown): JsonRpcRequest | null {
  // tools/list validates its own params so non-objects receive -32602.
  const row = record(value);
  if (row === null || row.jsonrpc !== "2.0" || typeof row.method !== "string" ||
      row.method.length < 1 || row.method.length > 128 ||
      Object.keys(row).some((key) => !["jsonrpc", "id", "method", "params"].includes(key)) ||
      (row.id !== undefined &&
        !(typeof row.id === "string" && row.id.length <= 256) &&
        !(typeof row.id === "number" && Number.isSafeInteger(row.id))) ||
      (row.params !== undefined && record(row.params) === null && row.method !== "tools/list")) return null;
  return row as unknown as JsonRpcRequest;
}

function bearer(request: Request): string | null {
  const value = request.headers.get("authorization");
  if (value === null) return null;
  const match = /^Bearer ([A-Za-z0-9._-]+)$/u.exec(value);
  return match?.[1] ?? null;
}

function requestSignal(request: Request, timeoutMs: number): {
  signal: AbortSignal;
  close: () => void;
} {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("request_timeout")), timeoutMs);
  const abort = () => controller.abort(request.signal.reason);
  if (request.signal.aborted) abort();
  else request.signal.addEventListener("abort", abort, { once: true });
  return {
    signal: controller.signal,
    close: () => {
      clearTimeout(timer);
      request.signal.removeEventListener("abort", abort);
    },
  };
}

async function beforeAbort<T>(operation: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) throw signal.reason;
  return await new Promise<T>((resolve, reject) => {
    const abort = () => {
      signal.removeEventListener("abort", abort);
      reject(signal.reason);
    };
    signal.addEventListener("abort", abort, { once: true });
    operation.then(
      (value) => {
        signal.removeEventListener("abort", abort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener("abort", abort);
        reject(error);
      },
    );
  });
}

export function protectedResourceMetadata(issuer: string, resource: string) {
  return {
    resource,
    authorization_servers: [issuer],
    bearer_methods_supported: ["header"],
    // Resource scopes only; offline_access stays in authorization-server metadata.
    scopes_supported: ["mcp"],
    resource_name: "CommonSwarm hosted MCP",
  };
}

export function createMcpProtocolHandler(options: McpProtocolOptions) {
  let concurrent = 0;
  return async function handleRequest(request: Request): Promise<Response> {
    const pathname = new URL(request.url).pathname;
    let method: string | null = null;
    const logFailure = (error_code: string | number) => {
      if (pathname === "/mcp") {
        console.error(JSON.stringify({ event: "request_failed", error_code, method }));
      }
    };
    const failed = (
      status: number,
      value: { error: string; feature?: string; message?: string } | ReturnType<typeof rpcError>,
      extra: HeadersInit = {},
    ) => {
      logFailure(typeof value.error === "string" ? value.error : value.error.code);
      return json(status, value, extra);
    };
    const metadata = pathname === PROTECTED_RESOURCE_METADATA_PATH ||
      pathname === INTERNAL_METADATA_PATH;
    if ((pathname === "/mcp" || metadata) && !options.publicEnabled) {
      return failed(503, {
        error: "feature_disabled",
        feature: "hosted_mcp",
        message: "Hosted MCP is not available yet.",
      });
    }
    if (metadata) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return failed(405, { error: "method_not_allowed" }, { allow: "GET, HEAD" });
      }
      const response = json(200, protectedResourceMetadata(options.issuer, options.resource));
      return request.method === "HEAD"
        ? new Response(null, { status: response.status, headers: response.headers })
        : response;
    }
    if (pathname !== "/mcp") return failed(404, { error: "not_found" });
    if (request.method !== "POST") {
      return failed(405, { error: "method_not_allowed" }, { allow: "POST" });
    }
    const origin = request.headers.get("origin");
    if (origin !== null && !options.allowedOrigins.has(origin)) {
      return failed(403, { error: "origin_not_allowed" });
    }
    if (concurrent >= options.limits.maxConcurrentRequests) {
      return failed(429, { error: "too_many_requests", message: "Too many concurrent requests. Retry in 1 second." }, { "retry-after": "1" });
    }
    const token = bearer(request);
    if (token === null) {
      return failed(401, { error: "unauthorized" }, { "www-authenticate": WWW_AUTHENTICATE });
    }
    concurrent += 1;
    const lifetime = requestSignal(request, options.limits.requestTimeoutMs);
    let toolOperation: Promise<Record<string, unknown> | HostedToolImage> | null = null;
    let toolSettled = false;
    let responseLimit = options.limits.maxResponseBytes;
    let pendingTelemetry: EmitBrainTouchInput | null = null;
    try {
      let verified: VerifiedMcpToken;
      try {
        verified = await beforeAbort(options.verifyToken(token, lifetime.signal), lifetime.signal);
      } catch (error) {
        if (error instanceof McpTokenError && error.code === "insufficient_scope") {
          return failed(403, { error: "insufficient_scope" }, {
            "www-authenticate": `${WWW_AUTHENTICATE}, error="insufficient_scope", scope="mcp"`,
          });
        }
        return failed(401, { error: "unauthorized" }, { "www-authenticate": WWW_AUTHENTICATE });
      }
      if (!request.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
        return failed(415, { error: "unsupported_media_type" });
      }
      let value: unknown;
      try {
        const source = await readBody(request, options.limits.maxBodyBytes, lifetime.signal);
        value = JSON.parse(source);
      } catch (error) {
        if (error instanceof RangeError) return failed(413, { error: "request_too_large" });
        if (lifetime.signal.aborted) return failed(504, { error: "request_timeout", message: "The request timed out. Retry with the same request_id; if it repeats, contact support@commonswarm.com." });
        return failed(400, rpcError(null, -32700, "Parse error"));
      }
      if (!boundedJsonTree(value)) return failed(400, rpcError(null, -32600, "Invalid Request"));
      const message = parsedRpc(value);
      if (message === null) return failed(400, rpcError(null, -32600, "Invalid Request"));
      // Never log an arbitrary client-supplied method that might contain secrets.
      method = ["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"].includes(message.method)
        ? message.method
        : "unknown";
      const protocolHeader = request.headers.get("mcp-protocol-version");
      // The initialize body negotiates the version; the header is for subsequent
      // requests and cannot veto that negotiation, even if a client sends it early.
      if (message.method !== "initialize" && protocolHeader !== null &&
          !SUPPORTED_PROTOCOL_VERSIONS.includes(protocolHeader as typeof SUPPORTED_PROTOCOL_VERSIONS[number])) {
        return failed(400, rpcError(message.id ?? null, -32600, "Unsupported protocol version"));
      }
      if (message.method === "notifications/initialized") {
        return new Response(null, { status: 202, headers: { "cache-control": "no-store" } });
      }
      if (message.id === undefined) return new Response(null, { status: 202, headers: { "cache-control": "no-store" } });
      let result: unknown;
      if (message.method === "initialize") {
        const params = requestParams(message.params);
        if (params === null) {
          return failed(400, rpcError(message.id, -32602, "Invalid params"));
        }
        const requested = params.protocolVersion;
        if (typeof requested !== "string") {
          return failed(400, rpcError(message.id, -32602, "Unsupported protocol version"));
        }
        result = {
          protocolVersion: SUPPORTED_PROTOCOL_VERSIONS.includes(requested as typeof SUPPORTED_PROTOCOL_VERSIONS[number])
            ? requested
            : LATEST_PROTOCOL_VERSION,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "commonswarm", version: "1.0.0" },
          instructions: hostedMcpInstructions(HOSTED_MEMORY_TOOLS_ENABLED),
        };
      } else if (message.method === "ping") {
        if (requestParams(message.params) === null) {
          return failed(400, rpcError(message.id, -32602, "Invalid params"));
        }
        result = {};
      } else if (message.method === "tools/list") {
        const params = requestParams(message.params, REQUEST_PARAM_KEYS["tools/list"]);
        if (params === null || (params.cursor !== undefined && typeof params.cursor !== "string")) {
          return failed(400, rpcError(message.id, -32602, "Invalid params"));
        }
        // Pagination is not implemented: every valid cursor receives the full list.
        result = { tools: HOSTED_TOOL_TABLE };
      } else if (message.method === "tools/call") {
        const params = requestParams(message.params, REQUEST_PARAM_KEYS["tools/call"]);
        if (params === null || typeof params.name !== "string" || !hostedToolName(params.name)) {
          return failed(400, rpcError(message.id, -32602,
            `Invalid tools/call params. Send name (${HOSTED_TOOL_TABLE.map((tool) => tool.name).join(", ")}) and arguments as a JSON object.`));
        }
        try {
          const args = validateHostedToolArguments(params.name, params.arguments === undefined ? {} : params.arguments);
          toolOperation = options.executeTool({
            name: params.name,
            arguments: args,
            token: verified,
            signal: lifetime.signal,
          });
          void toolOperation.then(
            () => { toolSettled = true; },
            () => { toolSettled = true; },
          );
          const output = await beforeAbort(toolOperation, lifetime.signal);
          pendingTelemetry = readPendingBrainTouch(output);
          if (output instanceof HostedToolImage) {
            // The JSON keeps the ordinary budget; only the picture may use the image allowance.
            const text = { type: "text", text: JSON.stringify(withinResponseLimit(message.id, output.output, options.limits.maxResponseBytes)) };
            if (new TextEncoder().encode(JSON.stringify({ jsonrpc: "2.0", id: message.id, result: { content: [text] } })).byteLength > options.limits.maxResponseBytes) {
              return failed(500, rpcError(message.id, -32603, "Response exceeds limit"));
            }
            result = { content: [text, { type: "image", data: output.image.data, mimeType: output.image.mimeType }] };
            responseLimit = options.limits.maxResponseBytes + IMAGE_RESPONSE_ALLOWANCE_BYTES;
          } else {
            result = { content: [{ type: "text", text: JSON.stringify(withinResponseLimit(message.id, output, options.limits.maxResponseBytes)) }] };
          }
        } catch (error) {
          pendingTelemetry = null;
          if (lifetime.signal.aborted) return failed(504, { error: "request_timeout", message: "The request timed out. Retry with the same request_id; if it repeats, contact support@commonswarm.com." });
          if (error instanceof HostedToolInputError) {
            return failed(400, rpcError(message.id, -32602, error.message));
          }
          const failure = hostedToolError(error, params.name);
          const code = failure.error;
          logFailure("tool_failed");
          result = {
            isError: true,
            content: [{ type: "text", text: JSON.stringify(failure) }],
            // Emit mcp/www_authenticate (`error="invalid_token"`) ONLY when the OAuth grant itself
            // is no longer valid (`hosted_grant_forbidden` or explicit `requiresReauth` on a dead
            // grant). Seat-level and endpoint-level denials on a live OAuth grant must not ask the
            // client to discard its valid token and reconnect. Transport JWT failures keep their
            // existing HTTP 401 challenge above.
            ...(code === "hosted_grant_forbidden" || (error instanceof HostedToolFailure && error.requiresReauth)
              ? { _meta: { "mcp/www_authenticate": [
                `${WWW_AUTHENTICATE}, error="invalid_token", error_description="Authorization is no longer valid. Reconnect your account."`,
              ] } }
              : {}),
          };
          pendingTelemetry = readPendingBrainTouch(error);
        }
      } else {
        return failed(200, rpcError(message.id, -32601, "Method not found"));
      }
      const envelope = { jsonrpc: "2.0", id: message.id, result };
      const encoded = JSON.stringify(envelope);
      if (new TextEncoder().encode(encoded).byteLength > responseLimit) {
        return failed(500, rpcError(message.id, -32603, "Response exceeds limit"));
      }
      // Schedule pending read telemetry (successes and admitted refusals) only
      // after the tool settled before the timeout and the final response
      // envelope fit within responseLimit.
      if (pendingTelemetry !== null && !lifetime.signal.aborted) {
        scheduleBrainTouch(pendingTelemetry);
      }
      return new Response(encoded, {
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store",
        },
      });
    } catch {
      return lifetime.signal.aborted
        ? failed(504, { error: "request_timeout", message: "The request timed out. Retry with the same request_id; if it repeats, contact support@commonswarm.com." })
        : failed(500, { error: "internal_error" });
    } finally {
      lifetime.close();
      if (toolOperation !== null && !toolSettled) {
        // A timed-out database operation may not observe AbortSignal. Keep its
        // concurrency slot until it really settles instead of admitting work
        // behind a success-shaped timeout response.
        void toolOperation.then(
          () => { concurrent -= 1; },
          () => { concurrent -= 1; },
        );
      } else {
        concurrent -= 1;
      }
    }
  };
}

/** Base64 of the largest picture file_get returns, on top of the ordinary response budget. */
const IMAGE_RESPONSE_ALLOWANCE_BYTES = Math.ceil(FILE_GET_IMAGE_MAX_BYTES / 3) * 4;

/** Read provenance is optional: shrink it, then drop it, before it alone would
 * push a tool result over the response limit. Other output is never changed. */
function withinResponseLimit(id: unknown, output: unknown, maxResponseBytes: number): unknown {
  if (!output || typeof output !== "object" || Array.isArray(output) || !("provenance" in output)) return output;
  const { provenance, ...rest } = output as Record<string, unknown> & { provenance: ReadProvenance };
  const fits = (value: unknown) => new TextEncoder().encode(JSON.stringify({ jsonrpc: "2.0", id,
    result: { content: [{ type: "text", text: JSON.stringify(value) }] } })).byteLength <= maxResponseBytes;
  for (const form of provenanceForms(provenance)) {
    const candidate = { ...rest, provenance: form };
    if (fits(candidate)) return candidate;
  }
  return rest;
}
