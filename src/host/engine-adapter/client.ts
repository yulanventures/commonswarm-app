/**
 * `@commonswarm/engine-adapter` — Single Host Adapter around pinned unedited `commonswarm-engine`
 * (`pingdotgg/t3code` commit `59b5f58107b99e21811c008d1add5dafee677fb4`).
 *
 * Security invariants:
 * - Constant RPC allowlist & forbidden namespace fence tested in CI; refuses forbidden/unlisted
 *   RPCs before any transport I/O.
 * - Default granted scopes are `["orchestration:read", "orchestration:operate"]`; never requests
 *   or accepts `access:write`; `providers:manage` is only enabled when explicitly permitted locally.
 * - Enforces loopback-only IPv4 (`127.0.0.1`) Engine URL; refuses wildcard, IPv6, `localhost`, or
 *   credential/query smuggling on the configured base endpoint.
 * - Speaks native Effect RPC JSON framing over WebSocket (`/ws?orchestrationProtocol=2`) with
 *   `Authorization: Bearer <token>` upgrade authentication, stream `Ack` flow control, and explicit
 *   `Interrupt` cancellation handles.
 * - Forces `{ acceptBoundedSnapshot: true, acceptCompactIds: false, acceptDedupedBodies: false }`
 *   on `orchestration.subscribeThread` so `HostBroker` inspects and redacts every self-contained
 *   native `OrchestrationV2` frame cleanly before Bridge egress.
 */
import { connectAuthenticatedEngine, requestStockEngine } from "../broker/stock-engine-transport.js";
import type { StockEngineLease } from "../broker/stock-engine-bridge.js";
import { randomUUID } from "node:crypto";
import {
  type AgentStatusBeacon,
  type ChatAttachmentRef,
  type EngineScope,
  type EngineSessionRestartResult,
  type RunState,
  type RuntimeMode,
  isRunState,
  isRuntimeMode,
} from "./types.js";

// Built-in selections from contracts/model.ts in the pinned server. The Node
// host is packaged independently of the browser's Effect contract mirror.
const DEFAULT_MODELS: ReadonlyMap<string, string> = new Map([
  ["codex", "gpt-6-astra"], ["claudeAgent", "claude-opus-5-5"], ["antigravity", "antigravity-default"],
  ["cursor", "auto"], ["opencode", "openai/gpt-5"],
]);

function resolveProviderModel(provider: string, model?: string): string {
  if (model && model !== "default") return model;
  return DEFAULT_MODELS.get(provider) ?? "default";
}

export const ENGINE_ORCHESTRATION_PROTOCOL_VERSION = "2" as const;
export const ENGINE_ORCHESTRATION_PROTOCOL_QUERY_PARAM = "orchestrationProtocol" as const;
export const ENGINE_ORCHESTRATION_PROTOCOL_HEADER = "x-t3-orchestration-protocol" as const;

/** Constant RPC allowlist for standard `orchestration:read` + `orchestration:operate` broker sessions. */
export const ENGINE_RPC_ALLOWLIST: Readonly<Record<string, EngineScope>> = Object.freeze({
  "server.probe": "orchestration:read",
  "orchestration.subscribeShell": "orchestration:read",
  "orchestration.subscribeThread": "orchestration:read",
  "orchestration.subscribeCommandOutput": "orchestration:read",
  "orchestration.getThreadProjection": "orchestration:read",
  "orchestration.getThreadHistoryPage": "orchestration:read",
  "orchestration.getTurnDiff": "orchestration:read",
  "orchestration.getFullThreadDiff": "orchestration:read",
  "orchestration.getTurnItem": "orchestration:read",
  "orchestration.getArchivedShellSnapshot": "orchestration:read",
  "orchestration.getThreadFamily": "orchestration:read",
  "orchestration.getWorktreeThreadIds": "orchestration:read",
  "orchestration.getOlderSettledThreads": "orchestration:read",
  "orchestration.searchThreads": "orchestration:read",
  "orchestration.searchThread": "orchestration:read",
  "scheduledTasks.subscribe": "orchestration:read",
  "vcs.listRefs": "orchestration:read",
  "orchestration.dispatchCommand": "orchestration:operate",
  "orchestration.forceStopThread": "orchestration:operate",
  "orchestration.launchThread": "orchestration:operate",
  "orchestration.stopWorkflow": "orchestration:operate",
  "secrets.answerRequest": "orchestration:operate",
  "assets.persistChatAttachments": "orchestration:operate",
  "attachments.createUploadUrl": "orchestration:operate",
  "vcs.createWorktree": "source-control:write",
  "scheduledTasks.upsert": "orchestration:operate",
  "scheduledTasks.setEnabled": "orchestration:operate",
  "scheduledTasks.delete": "orchestration:operate",
  "scheduledTasks.runNow": "orchestration:operate",
});

/** Policy-gated RPCs refused by default unless explicitly permitted by local policy & scope. */
export const ENGINE_POLICY_GATED_RPCS: Readonly<Record<string, EngineScope>> = Object.freeze({
  "server.getConfig": "orchestration:read",
  "server.refreshProviders": "orchestration:read",
  "server.updateProvider": "providers:manage",
});

/** RPCs that are unconditionally forbidden across all broker profiles. */
export const ENGINE_FORBIDDEN_RPCS: ReadonlySet<string> = Object.freeze(
  new Set([
    "auth.issuePairing",
    "auth.issueSession",
    "auth.createGuestLink",
    "auth.subscribeAccess",
    "guestShare.create",
    "terminal.open",
    "terminal.attach",
    "terminal.observe",
    "terminal.write",
    "terminal.resize",
    "terminal.clear",
    "terminal.close",
    "terminal.subscribeMetadata",
    "server.updateSettings",
    "server.updateServer",
    "server.updateServerWithProgress",
    "server.commitDesktopUpdate",
    "server.signalProcess",
    "peerLinks.pairClient",
    "peerLinks.pairLink",
    "peerLinks.link",
    "peerLinks.unlink",
    "peerLinks.list",
    "peerLinks.names",
    "peerLinks.answerRequest",
    "peerLinks.subscribeThread",
    "peerLinks.threadHistoryPage",
    "peerLinks.threadItem",
    "cloud.getRelayClientStatus",
    "cloud.installRelayClient",
  ]),
);

/** RPC namespaces unconditionally forbidden across all broker profiles (defense-in-depth). */
export const ENGINE_FORBIDDEN_RPC_PREFIXES: readonly string[] = Object.freeze([
  "auth.",
  "guestShare.",
  "terminal.",
  "peerLinks.",
  "server.updateServer",
  "cloud.",
]);

export type EngineErrorOutcome = "definite_rejected" | "ambiguous";

export class EngineAdapterError extends Error {
  readonly code: string;
  readonly httpStatus: number;
  /**
   * Whether the Engine definitely did NOT apply the command (`definite_rejected`, e.g. pre-send
   * validation/connect failure or an explicit Engine `Exit(Failure, Fail)`), or whether the
   * request was sent and the outcome is unknown (`ambiguous`, e.g. timeout, socket close,
   * defect, or interrupt). Defaults to `"ambiguous"` (fail-closed).
   */
  readonly outcome: EngineErrorOutcome;

  constructor(code: string, message: string, httpStatus = 403, outcome: EngineErrorOutcome = "ambiguous") {
    super(message);
    this.name = "EngineAdapterError";
    this.code = code;
    this.httpStatus = httpStatus;
    this.outcome = outcome;
  }
}

export interface EngineRpcGateOptions {
  readonly grantedScopes: ReadonlySet<EngineScope>;
  readonly allowRemoteProviderManage?: boolean;
  readonly allowLocalOwnerMetaRpc?: boolean;
}

/**
 * Fail-closed RPC allowlist and scope verifier.
 * Throws `EngineAdapterError` if the RPC is forbidden, unlisted, or exceeds granted scopes/policy.
 */
export function assertEngineRpcAllowed(method: string, options: EngineRpcGateOptions): void {
  if (typeof method !== "string" || method.trim() !== method || method.length === 0) {
    throw new EngineAdapterError("invalid_rpc_method", "Engine RPC method must be a non-empty string.", 400);
  }
  if (
    ENGINE_FORBIDDEN_RPCS.has(method) ||
    ENGINE_FORBIDDEN_RPC_PREFIXES.some((prefix) => method.startsWith(prefix))
  ) {
    throw new EngineAdapterError("rpc_forbidden", `Engine RPC "${method}" is unconditionally forbidden.`, 403);
  }

  const standardScope = ENGINE_RPC_ALLOWLIST[method];
  if (standardScope !== undefined) {
    if (!options.grantedScopes.has(standardScope)) {
      throw new EngineAdapterError(
        "engine_scope_denied",
        `Engine RPC "${method}" requires scope "${standardScope}".`,
        403,
      );
    }
    return;
  }

  const gatedScope = ENGINE_POLICY_GATED_RPCS[method];
  if (gatedScope !== undefined) {
    if (method === "server.updateProvider") {
      if (!options.allowRemoteProviderManage || !options.grantedScopes.has("providers:manage")) {
        throw new EngineAdapterError(
          "provider_manage_denied",
          `Engine RPC "${method}" requires local allow_remote_provider_manage and providers:manage scope.`,
          403,
        );
      }
      return;
    }
    if (!options.allowLocalOwnerMetaRpc || !options.grantedScopes.has(gatedScope)) {
      throw new EngineAdapterError(
        "rpc_policy_gated",
        `Engine RPC "${method}" is blocked by default policy gate.`,
        403,
      );
    }
    return;
  }

  throw new EngineAdapterError("rpc_not_allowlisted", `Engine RPC "${method}" is not on the adapter allowlist.`, 403);
}

/**
 * Validate that an Engine endpoint targets strictly IPv4 loopback (`127.0.0.1:<port>`).
 * Refuses non-loopback hosts, IPv6, `localhost` hostname ambiguity, or query strings.
 */
export function assertLoopbackEngineEndpoint(endpointUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(endpointUrl);
  } catch {
    throw new EngineAdapterError("invalid_engine_url", `Malformed Engine URL: ${endpointUrl}`, 400);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "ws:") {
    throw new EngineAdapterError(
      "invalid_engine_protocol",
      `Engine loopback endpoint must use http:// or ws:// (got ${parsed.protocol}).`,
      403,
    );
  }
  if (parsed.hostname !== "127.0.0.1") {
    throw new EngineAdapterError(
      "non_loopback_engine_forbidden",
      `Engine endpoint must bind strictly to IPv4 127.0.0.1 (got ${parsed.hostname}).`,
      403,
    );
  }
  const port = Number(parsed.port);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new EngineAdapterError(
      "invalid_engine_port",
      `Engine endpoint must specify an explicit unprivileged TCP port (got ${parsed.port || "none"}).`,
      400,
    );
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new EngineAdapterError(
      "invalid_engine_url",
      "Engine endpoint must not contain credentials, query strings, or fragments.",
      400,
    );
  }
  return parsed;
}

/** Minimal WebSocket surface satisfied by Node's native WebSocket and deterministic test doubles. */
export interface EngineWebSocketLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { readonly data: unknown }) => void): void;
  addEventListener(type: "close", listener: (event: { readonly code?: number; readonly reason?: string }) => void): void;
  addEventListener(type: "error", listener: (event: unknown) => void): void;
}

export interface EngineWebSocketConnectOptions {
  readonly headers: Readonly<Record<string, string>>;
}

export type EngineWebSocketFactory = (
  url: string,
  options: EngineWebSocketConnectOptions,
) => EngineWebSocketLike;

export interface EngineSubscriptionHandlers {
  readonly onItem: (item: unknown) => void;
  readonly onError?: (error: Error) => void;
  readonly onEnd?: () => void;
}

export type EngineUnsubscribeHandle = () => Promise<void> | void;

export interface EngineTransport {
  call<TResult = unknown>(method: string, params: Record<string, unknown>, beforeDispatch?: () => void): Promise<TResult>;
  subscribe?(
    method: string,
    params: Record<string, unknown>,
    handlers: EngineSubscriptionHandlers,
    beforeDispatch?: () => void,
  ): Promise<EngineUnsubscribeHandle>;
  close?(): Promise<void> | void;
}

export interface EffectRpcRequestMessage {
  readonly _tag: "Request";
  readonly id: string;
  readonly tag: string;
  readonly payload: unknown;
  readonly headers: ReadonlyArray<readonly [string, string]>;
}

export interface EffectRpcAckMessage {
  readonly _tag: "Ack";
  readonly requestId: string;
}

export interface EffectRpcInterruptMessage {
  readonly _tag: "Interrupt";
  readonly requestId: string;
}

export interface EffectRpcPingMessage {
  readonly _tag: "Ping";
}

export type EffectRpcClientMessage =
  | EffectRpcRequestMessage
  | EffectRpcAckMessage
  | EffectRpcInterruptMessage
  | EffectRpcPingMessage;

interface EffectRpcFailureCause {
  readonly _tag?: string;
  readonly error?: unknown;
  readonly defect?: unknown;
  readonly fiberId?: number | null;
}

interface EffectRpcExitEncoded {
  readonly _tag: "Success" | "Failure";
  readonly value?: unknown;
  readonly cause?: ReadonlyArray<EffectRpcFailureCause>;
}

interface EffectRpcServerMessage {
  readonly _tag?: string;
  readonly requestId?: string | number;
  readonly values?: ReadonlyArray<unknown>;
  readonly exit?: EffectRpcExitEncoded;
  readonly defect?: unknown;
  readonly error?: unknown;
}

function defaultEngineWebSocketFactory(
  url: string,
  options: EngineWebSocketConnectOptions,
): EngineWebSocketLike {
  const WebSocketCtor = WebSocket as unknown as new (
    url: string,
    init: { readonly headers: Readonly<Record<string, string>> },
  ) => EngineWebSocketLike;
  return new WebSocketCtor(url, { headers: options.headers });
}

function extractEffectExitError(method: string, exit: EffectRpcExitEncoded): EngineAdapterError {
  const causes = Array.isArray(exit.cause) ? exit.cause : [];
  for (const cause of causes) {
    if (cause?._tag === "Fail" && cause.error !== undefined) {
      const errObj =
        cause.error && typeof cause.error === "object" && !Array.isArray(cause.error)
          ? (cause.error as Record<string, unknown>)
          : null;
      const code =
        typeof errObj?.code === "string"
          ? errObj.code
          : typeof errObj?.reason === "string"
            ? errObj.reason
            : typeof errObj?._tag === "string"
              ? errObj._tag
              : "engine_rpc_error";
      const message =
        typeof errObj?.message === "string"
          ? errObj.message
          : typeof cause.error === "string"
            ? cause.error
            : `Engine RPC "${method}" failed (${code}).`;
       const httpStatus =
        code === "EnvironmentAuthorizationError" || code === "insufficient_scope"
          ? 403
          : code === "not_found"
            ? 404
            : 502;
      return new EngineAdapterError(code, message, httpStatus, "definite_rejected");
    }
    if (cause?._tag === "Die") {
      const defectMsg =
        cause.defect && typeof cause.defect === "object" && "message" in (cause.defect as Record<string, unknown>)
          ? String((cause.defect as Record<string, unknown>).message)
          : typeof cause.defect === "string"
            ? cause.defect
            : `Engine RPC "${method}" exited with a defect.`;
      return new EngineAdapterError("engine_rpc_defect", defectMsg, 502, "ambiguous");
    }
    if (cause?._tag === "Interrupt") {
      return new EngineAdapterError("engine_rpc_interrupted", `Engine RPC "${method}" was interrupted.`, 503, "ambiguous");
    }
  }
  return new EngineAdapterError("engine_rpc_error", `Engine RPC "${method}" failed.`, 502, "ambiguous");
}

export interface LoopbackWsEffectRpcTransportOptions {
  readonly endpointUrl: string;
  readonly sessionToken: string;
  readonly grantedScopes?: readonly EngineScope[];
  readonly webSocketFactory?: EngineWebSocketFactory;
  readonly authenticatedLease?: StockEngineLease;
  readonly connectTimeoutMs?: number;
  readonly requestTimeoutMs?: number;
}

interface PendingRpcCall {
  readonly method: string;
  readonly resolve: (value: unknown) => void;
  readonly reject: (error: Error) => void;
  readonly timer: ReturnType<typeof setTimeout> | null;
}

interface ActiveRpcStream {
  readonly id: string;
  readonly method: string;
  readonly handlers: EngineSubscriptionHandlers;
  cancelled: boolean;
}

/**
 * Loopback-only (`127.0.0.1`) WebSocket Effect RPC transport targeting the pinned unedited
 * `commonswarm-engine` server at `ws://127.0.0.1:<port>/ws?orchestrationProtocol=2`.
 */
export class LoopbackWsEffectRpcTransport implements EngineTransport {
  readonly wsUrl: string;
  readonly grantedScopes: ReadonlySet<EngineScope>;

  private readonly sessionToken: string;
  private readonly webSocketFactory: EngineWebSocketFactory;
  private readonly authenticatedLease: StockEngineLease | undefined;
  private readonly connectTimeoutMs: number;
  private readonly requestTimeoutMs: number;

  private ws: EngineWebSocketLike | null = null;
  private connectPromise: Promise<EngineWebSocketLike> | null = null;
  private nextRequestId = 0;
  private closed = false;

  private readonly pendingCalls = new Map<string, PendingRpcCall>();
  private readonly activeStreams = new Map<string, ActiveRpcStream>();

  constructor(options: LoopbackWsEffectRpcTransportOptions) {
    const base = assertLoopbackEngineEndpoint(options.endpointUrl);
    if (typeof options.sessionToken !== "string" || options.sessionToken.trim().length < 16) {
      throw new EngineAdapterError("missing_engine_session", "Broker engine session token is required.", 401);
    }
    const scopes = options.grantedScopes ?? ["orchestration:read", "orchestration:operate"];
    for (const scope of scopes) {
      if ((scope as string) === "access:write") {
        throw new EngineAdapterError(
          "forbidden_engine_scope",
          "Host Broker must never hold access:write scope.",
          403,
        );
      }
    }
    this.grantedScopes = new Set(scopes);

    const wsTarget = new URL(base.toString());
    wsTarget.protocol = "ws:";
    wsTarget.pathname = "/ws";
    wsTarget.searchParams.set(ENGINE_ORCHESTRATION_PROTOCOL_QUERY_PARAM, ENGINE_ORCHESTRATION_PROTOCOL_VERSION);
    this.wsUrl = wsTarget.toString();

    this.sessionToken = options.sessionToken.trim();
    this.webSocketFactory = options.webSocketFactory ?? defaultEngineWebSocketFactory;
    this.authenticatedLease = options.authenticatedLease;
    if (this.authenticatedLease && this.authenticatedLease.port !== Number(base.port)) {
      throw new EngineAdapterError("invalid_engine_session", "Engine lease endpoint changed.", 403);
    }
    this.connectTimeoutMs = options.connectTimeoutMs ?? 5_000;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 30_000;
  }

  private async ensureConnected(): Promise<EngineWebSocketLike> {
    if (this.closed) {
      throw new EngineAdapterError("engine_transport_closed", "Engine WebSocket transport is closed.", 503);
    }
    if (this.ws && this.ws.readyState === 1) {
      return this.ws;
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }

    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.sessionToken}`,
      [ENGINE_ORCHESTRATION_PROTOCOL_HEADER]: ENGINE_ORCHESTRATION_PROTOCOL_VERSION,
    };

    const opening = this.authenticatedLease
      ? connectAuthenticatedEngine(this.authenticatedLease, AbortSignal.timeout(this.connectTimeoutMs), async () => {
          if (this.closed) throw new Error("Engine transport is closed.");
        }) as Promise<EngineWebSocketLike>
      : Promise.resolve().then(() => this.webSocketFactory(this.wsUrl, { headers }));
    const connecting = opening.then(ws => new Promise<EngineWebSocketLike>((resolveConn, rejectConn) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        this.connectPromise = null;
        try {
          ws.close(1000, "connect_timeout");
        } catch {
          // ignore
        }
        rejectConn(new EngineAdapterError("engine_connect_timeout", "Timed out connecting to Engine WS RPC.", 504));
      }, this.connectTimeoutMs);
      timer.unref?.();

      const clearTimer = () => clearTimeout(timer);

      ws.addEventListener("open", () => {
        if (settled) return;
        if (this.closed) {
          settled = true;
          clearTimer();
          this.connectPromise = null;
          try {
            ws.close(1000, "transport_closed");
          } catch {
            // ignore
          }
          rejectConn(new EngineAdapterError("engine_transport_closed", "Engine WebSocket transport closed.", 503));
          return;
        }
        settled = true;
        clearTimer();
        this.ws = ws;
        this.connectPromise = null;
        resolveConn(ws);
      });

      ws.addEventListener("message", (event) => {
        this.handleRawMessage(event.data);
      });

      ws.addEventListener("close", (event) => {
      const reason = `Engine WebSocket closed (${event.code ?? 1006}${event.reason ? `: ${event.reason}` : ""}).`;
      const err = new EngineAdapterError("engine_ws_closed", reason, 503, "ambiguous");
        if (!settled) {
          settled = true;
          clearTimer();
          this.connectPromise = null;
          rejectConn(err);
        }
        if (this.ws === ws) {
          this.ws = null;
          this.failAllInFlight(err);
        }
      });

      ws.addEventListener("error", () => {
        const err = new EngineAdapterError("engine_ws_error", "Engine WebSocket transport error.", 502);
        if (!settled) {
          settled = true;
          clearTimer();
          this.connectPromise = null;
          rejectConn(err);
        }
      });
    }));
    this.connectPromise = connecting;
    void connecting.catch(() => {
      if (this.connectPromise === connecting) this.connectPromise = null;
    });

    return connecting;
  }

  private sendMessage(ws: EngineWebSocketLike, msg: EffectRpcClientMessage): void {
    ws.send(JSON.stringify(msg));
  }

  private failAllInFlight(err: Error): void {
    for (const [id, pending] of this.pendingCalls.entries()) {
      if (pending.timer) clearTimeout(pending.timer);
      this.pendingCalls.delete(id);
      pending.reject(err);
    }
    for (const [id, stream] of this.activeStreams.entries()) {
      this.activeStreams.delete(id);
      if (!stream.cancelled) {
        stream.cancelled = true;
        try {
          stream.handlers.onError?.(err);
        } catch {
          // isolate handler errors
        }
        try {
          stream.handlers.onEnd?.();
        } catch {
          // isolate handler errors
        }
      }
    }
  }

  private handleRawMessage(rawData: unknown): void {
    const text =
      typeof rawData === "string"
        ? rawData
        : rawData instanceof Uint8Array
          ? Buffer.from(rawData).toString("utf8")
          : rawData instanceof ArrayBuffer
            ? Buffer.from(rawData).toString("utf8")
            : String(rawData ?? "");

    let decoded: unknown;
    try {
      decoded = JSON.parse(text);
    } catch {
      return;
    }
    const messages: unknown[] = Array.isArray(decoded) ? decoded : [decoded];
    for (const entry of messages) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      this.handleRpcMessage(entry as EffectRpcServerMessage);
    }
  }

  private handleRpcMessage(msg: EffectRpcServerMessage): void {
    const reqId = msg.requestId !== undefined ? String(msg.requestId) : undefined;
    switch (msg._tag) {
      case "Pong":
        return;

      case "Chunk": {
        if (reqId === undefined) return;
        const stream = this.activeStreams.get(reqId);
        if (!stream || stream.cancelled) return;
        const values = Array.isArray(msg.values) ? msg.values : [];
        for (const item of values) {
          if (stream.cancelled) break;
          try {
            stream.handlers.onItem(item);
          } catch (err) {
            stream.handlers.onError?.(err instanceof Error ? err : new Error(String(err)));
          }
        }
        if (!stream.cancelled && this.ws && this.ws.readyState === 1) {
          try {
            this.sendMessage(this.ws, { _tag: "Ack", requestId: reqId });
          } catch {
            // Socket close handler will clean up active streams.
          }
        }
        return;
      }

      case "Exit": {
        if (reqId === undefined) return;
        const pending = this.pendingCalls.get(reqId);
        if (pending) {
          if (pending.timer) clearTimeout(pending.timer);
          this.pendingCalls.delete(reqId);
          if (msg.exit?._tag === "Success") {
            pending.resolve(msg.exit.value);
          } else {
            pending.reject(extractEffectExitError(pending.method, msg.exit ?? { _tag: "Failure" }));
          }
          return;
        }
        const stream = this.activeStreams.get(reqId);
        if (stream) {
          this.activeStreams.delete(reqId);
          if (!stream.cancelled) {
            stream.cancelled = true;
            if (msg.exit?._tag === "Failure") {
              stream.handlers.onError?.(extractEffectExitError(stream.method, msg.exit));
            }
            stream.handlers.onEnd?.();
          }
        }
        return;
      }

      case "Defect": {
        const defectText =
          typeof msg.defect === "string"
            ? msg.defect
            : msg.defect && typeof msg.defect === "object" && "message" in (msg.defect as Record<string, unknown>)
              ? String((msg.defect as Record<string, unknown>).message)
              : "Engine RPC protocol defect.";
        this.failAllInFlight(new EngineAdapterError("engine_rpc_defect", defectText, 502));
        return;
      }

      default:
        return;
    }
  }

  async call<TResult = unknown>(method: string, params: Record<string, unknown>, beforeDispatch?: () => void): Promise<TResult> {
    // The CommonSwarm wire method is stable; this pin serves bounded history over HTTP.
    if (method === "orchestration.getThreadHistoryPage") {
      if (this.closed || !this.grantedScopes.has("orchestration:read")) {
        throw new EngineAdapterError("engine_read_unavailable", "Engine history read is unavailable.", 403);
      }
      if (typeof params.threadId !== "string" || !params.threadId.trim() || ["..", "."].includes(params.threadId) ||
          typeof params.cursor !== "string" || !params.cursor.trim()) {
        throw new EngineAdapterError("invalid_history_request", "Thread and cursor are required.", 400);
      }
      const url = new URL(this.wsUrl);
      url.protocol = "http:";
      url.pathname = `/api/orchestration/threads/${encodeURIComponent(params.threadId)}/history`;
      url.search = "";
      url.searchParams.set("cursor", params.cursor);
      const res = this.authenticatedLease
        ? await requestStockEngine(this.authenticatedLease, url.pathname + url.search, "GET",
            AbortSignal.timeout(this.requestTimeoutMs || 30_000), async () => {
              if (this.closed) throw new Error("Engine transport is closed.");
              beforeDispatch?.();
            })
        : await (async () => {
          beforeDispatch?.();
          return fetch(url, {
        headers: { Authorization: `Bearer ${this.sessionToken}`, [ENGINE_ORCHESTRATION_PROTOCOL_HEADER]: ENGINE_ORCHESTRATION_PROTOCOL_VERSION },
        redirect: "error",
        ...(this.requestTimeoutMs > 0 ? { signal: AbortSignal.timeout(this.requestTimeoutMs) } : {}),
          });
        })();
      if (!res.ok) {
        await res.body?.cancel();
        throw new EngineAdapterError("engine_history_read_failed", `Engine history read returned HTTP ${res.status}.`, res.status);
      }
      return await res.json() as TResult;
    }
    const ws = await this.ensureConnected();
    beforeDispatch?.();
    const id = String(++this.nextRequestId);

    return new Promise<TResult>((resolveCall, rejectCall) => {
      const timer =
        this.requestTimeoutMs > 0
          ? setTimeout(() => {
              if (this.pendingCalls.delete(id)) {
                if (this.ws && this.ws.readyState === 1) {
                  try {
                    this.sendMessage(this.ws, { _tag: "Interrupt", requestId: id });
                  } catch {
                    // ignore
                  }
                }
                rejectCall(new EngineAdapterError("engine_rpc_timeout", `Engine RPC "${method}" timed out.`, 504, "ambiguous"));
              }
            }, this.requestTimeoutMs)
          : null;
      timer?.unref?.();

      this.pendingCalls.set(id, {
        method,
        resolve: (value) => resolveCall(value as TResult),
        reject: rejectCall,
        timer,
      });

      try {
        this.sendMessage(ws, {
          _tag: "Request",
          id,
          tag: method,
          payload: params,
          headers: [],
        });
      } catch (err) {
        if (timer) clearTimeout(timer);
        this.pendingCalls.delete(id);
        rejectCall(
          err instanceof Error
            ? new EngineAdapterError("engine_ws_send_failed", err.message, 502, "definite_rejected")
            : new EngineAdapterError("engine_ws_send_failed", String(err), 502, "definite_rejected"),
        );
      }
    });
  }

  async subscribe(
    method: string,
    params: Record<string, unknown>,
    handlers: EngineSubscriptionHandlers,
    beforeDispatch?: () => void,
  ): Promise<EngineUnsubscribeHandle> {
    const ws = await this.ensureConnected();
    if (this.closed) {
      throw new EngineAdapterError("engine_transport_closed", "Engine WebSocket transport is closed.", 502, "definite_rejected");
    }
    beforeDispatch?.();
    const id = String(++this.nextRequestId);
    const stream: ActiveRpcStream = {
      id,
      method,
      handlers,
      cancelled: false,
    };
    this.activeStreams.set(id, stream);

    try {
      this.sendMessage(ws, {
        _tag: "Request",
        id,
        tag: method,
        payload: params,
        headers: [],
      });
    } catch (err) {
      this.activeStreams.delete(id);
      stream.cancelled = true;
      throw err instanceof Error
        ? new EngineAdapterError("engine_ws_send_failed", err.message, 502)
        : new EngineAdapterError("engine_ws_send_failed", String(err), 502);
    }

    return async () => {
      if (stream.cancelled) return;
      stream.cancelled = true;
      this.activeStreams.delete(id);
      if (this.ws && this.ws.readyState === 1) {
        try {
          this.sendMessage(this.ws, { _tag: "Interrupt", requestId: id });
        } catch {
          // Best-effort interrupt if socket already closing.
        }
      }
    };
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    const ws = this.ws;
    if (ws && ws.readyState === 1) {
      for (const stream of this.activeStreams.values()) {
        if (!stream.cancelled) {
          stream.cancelled = true;
          try {
            this.sendMessage(ws, { _tag: "Interrupt", requestId: stream.id });
          } catch {
            // ignore
          }
        }
      }
    }
    this.failAllInFlight(new EngineAdapterError("engine_transport_closed", "Engine WebSocket transport closed.", 503));
    this.ws = null;
    this.connectPromise = null;
    if (ws) {
      try {
        ws.close(1000, "adapter_closed");
      } catch {
        // ignore
      }
    }
  }
}

/* ---------------- Pinned `31d0c2fb` Native OrchestrationV2 Helpers & Workspace Beacon ---------------- */

/**
 * Map pinned `31d0c2fb` upstream `OrchestrationV2ShellThreadStatus` / `OrchestrationV2RunStatus`
 * (and optional blocking `pendingRuntimeRequest`) to the closed 5-value Workspace `RunState`.
 */
export function mapUpstreamRunStatusToRunState(
  status: unknown,
  pendingRuntimeRequest?: unknown,
): RunState {
  if (
    pendingRuntimeRequest &&
    typeof pendingRuntimeRequest === "object" &&
    !Array.isArray(pendingRuntimeRequest) &&
    (pendingRuntimeRequest as Record<string, unknown>).blocking !== false
  ) {
    return "waiting";
  }
  switch (status) {
    case "waiting":
      return "waiting";
    case "queued":
    case "preparing":
    case "starting":
    case "running":
      return "working";
    case "failed":
      return "error";
    case "idle":
    case "completed":
    case "cancelled":
    case "interrupted":
    case "rolled_back":
      return "ready";
    default:
      return isRunState(status) ? status : "ready";
  }
}

/**
 * Project the exact closed 6-key Workspace-lane status beacon.
 */
export function projectWorkspaceBeacon(params: {
  readonly workspaceId: string;
  readonly principalId: string;
  readonly bindingEpoch: number;
  readonly state: RunState;
  readonly updatedAt: string;
}): AgentStatusBeacon {
  if (!isRunState(params.state)) {
    throw new EngineAdapterError("invalid_run_state", `Invalid workspace run state: ${String(params.state)}`, 400);
  }
  return {
    type: "agent_status_beacon",
    workspace_id: params.workspaceId,
    principal_id: params.principalId,
    binding_epoch: params.bindingEpoch,
    state: params.state,
    updated_at: params.updatedAt,
  };
}

/* ---------------- Typed Command Translation Helpers ---------------- */

export type UpstreamApprovalDecision = "accept" | "acceptForSession" | "acceptAlways" | "decline" | "cancel";

export function mapApprovalDecisionToUpstream(decision: string): UpstreamApprovalDecision | undefined {
  switch (decision) {
    case "accept":
    case "accept_once":
    case "approve":
      return "accept";
    case "acceptForSession":
    case "accept_for_session":
      return "acceptForSession";
    case "acceptAlways":
    case "accept_always":
    case "approve_always":
      return "acceptAlways";
    case "decline":
    case "deny":
    case "reject":
      return "decline";
    case "cancel":
      return "cancel";
    case "answer":
      return undefined;
    default:
      throw new EngineAdapterError("invalid_approval_decision", `Unsupported approval decision: ${decision}`, 400);
  }
}

export function sanitizeChatAttachmentId(rawId: string): string {
  const cleaned = rawId.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 128);
  return cleaned.length > 0 ? cleaned : `att_${randomUUID().replace(/-/g, "")}`;
}

function extensionForImageMime(mime: string): string {
  switch (mime) {
    case "image/png":
      return "png";
    case "image/jpeg":
      return "jpg";
    case "image/webp":
      return "webp";
    case "image/gif":
      return "gif";
    default:
      return "bin";
  }
}

export interface NativeStreamCallbacks {
  readonly onItem?: (item: Record<string, unknown>) => void;
  readonly onError?: (error: Error) => void;
  readonly onEnd?: () => void;
}

export interface SubscribeShellOptions {
  readonly afterSequence?: number;
  readonly omitIdleSubagents?: boolean;
  readonly omitOlderSettled?: boolean;
  readonly requestCompletionMarker?: boolean;
}

export interface SubscribeThreadOptions {
  readonly afterSequence?: number;
  readonly requestCompletionMarker?: boolean;
  readonly acceptDeferredWork?: boolean;
}

export interface EngineAdapterOptions {
  readonly transport: EngineTransport;
  readonly grantedScopes?: readonly EngineScope[];
  readonly allowRemoteProviderManage?: boolean;
  readonly allowLocalOwnerMetaRpc?: boolean;
}

export class EngineAdapter {
  private readonly transport: EngineTransport;
  private readonly grantedScopes: Set<EngineScope>;
  private allowRemoteProviderManage: boolean;
  private allowLocalOwnerMetaRpc: boolean;

  constructor(options: EngineAdapterOptions) {
    this.transport = options.transport;
    const scopes = options.grantedScopes ?? ["orchestration:read", "orchestration:operate"];
    for (const scope of scopes) {
      if ((scope as string) === "access:write") {
        throw new EngineAdapterError(
          "forbidden_engine_scope",
          "Host Broker must never hold access:write scope.",
          403,
        );
      }
    }
    this.grantedScopes = new Set(scopes);
    this.allowRemoteProviderManage = options.allowRemoteProviderManage === true;
    this.allowLocalOwnerMetaRpc = options.allowLocalOwnerMetaRpc === true;
  }

  /** Rotate only the worktree grant after a successful broker lease exchange. */
  setWorktreeAccess(granted: boolean): void {
    if (granted) this.grantedScopes.add("source-control:write");
    else this.grantedScopes.delete("source-control:write");
  }

  setPolicyGates(gates: { readonly allowRemoteProviderManage?: boolean; readonly allowLocalOwnerMetaRpc?: boolean }): void {
    if (gates.allowRemoteProviderManage !== undefined) {
      this.allowRemoteProviderManage = gates.allowRemoteProviderManage;
    }
    if (gates.allowLocalOwnerMetaRpc !== undefined) {
      this.allowLocalOwnerMetaRpc = gates.allowLocalOwnerMetaRpc;
    }
  }

  async readProjectProviderSnapshot(projectId: string, authorize: (root: string) => readonly string[]) {
    if (!this.grantedScopes.has("orchestration:read")) {
      throw new EngineAdapterError("engine_scope_denied", "Reading project providers requires orchestration:read.", 403);
    }
    const { readProjectProviderSnapshot } = await import("./project-provider-config.js");
    return readProjectProviderSnapshot(this.transport, projectId, authorize, true);
  }

  async readLocalProviderUsage(projectId: string, authorize: (root: string) => readonly string[]) {
    if (!this.grantedScopes.has("orchestration:read")) {
      throw new EngineAdapterError("engine_scope_denied", "Reading provider usage requires orchestration:read.", 403);
    }
    const { readLocalProviderUsage } = await import("./project-provider-config.js");
    return readLocalProviderUsage(this.transport, projectId, authorize);
  }

  async subscribeProjectProviders(
    projectId: string, authorize: (root: string) => readonly string[],
    onSnapshot: (snapshot: import("./project-provider-types.js").ProjectProviderSnapshot) => void,
    onClose: (error: Error) => void,
  ): Promise<EngineUnsubscribeHandle> {
    if (!this.grantedScopes.has("orchestration:read")) {
      throw new EngineAdapterError("engine_scope_denied", "Reading project providers requires orchestration:read.", 403);
    }
    const { subscribeProjectProviders } = await import("./project-provider-config.js");
    return subscribeProjectProviders(this.transport, projectId, authorize, onSnapshot, onClose);
  }

  /** Execute an allowlisted Engine RPC after enforcing constant allowlist + scope ceilings. */
  async invokeRpc<TResult = unknown>(method: string, params: Record<string, unknown> = {},
    beforeDispatch?: () => void): Promise<TResult> {
    assertEngineRpcAllowed(method, {
      grantedScopes: this.grantedScopes,
      allowRemoteProviderManage: this.allowRemoteProviderManage,
      allowLocalOwnerMetaRpc: this.allowLocalOwnerMetaRpc,
    });
    beforeDispatch?.();
    return this.transport.call<TResult>(method, params, beforeDispatch);
  }

  async probe(): Promise<{ readonly serverTime?: string }> {
    return this.invokeRpc<{ readonly serverTime?: string }>("server.probe", {});
  }

  /**
   * Open a cancellable native Effect RPC stream (`orchestration.subscribeShell`).
   * Never enables `httpSnapshotFallback` so Broker inspects and redacts every shell snapshot on-wire.
   */
  async subscribeShell(
    callbacks?: NativeStreamCallbacks,
    options?: SubscribeShellOptions,
  ): Promise<EngineUnsubscribeHandle> {
    assertEngineRpcAllowed("orchestration.subscribeShell", {
      grantedScopes: this.grantedScopes,
      allowRemoteProviderManage: this.allowRemoteProviderManage,
      allowLocalOwnerMetaRpc: this.allowLocalOwnerMetaRpc,
    });
    const payload: Record<string, unknown> = {
      ...(options?.afterSequence !== undefined ? { afterSequence: options.afterSequence } : {}),
      ...(options?.omitIdleSubagents !== undefined ? { omitIdleSubagents: options.omitIdleSubagents } : {}),
      ...(options?.omitOlderSettled !== undefined ? { omitOlderSettled: options.omitOlderSettled } : {}),
      requestCompletionMarker: options?.requestCompletionMarker ?? true,
    };
    if (this.transport.subscribe) {
      return this.transport.subscribe("orchestration.subscribeShell", payload, {
        onItem: (raw) => {
          if (raw && typeof raw === "object" && !Array.isArray(raw)) {
            callbacks?.onItem?.(raw as Record<string, unknown>);
          }
        },
        onError: callbacks?.onError,
        onEnd: callbacks?.onEnd,
      });
    }
    await this.transport.call("orchestration.subscribeShell", payload);
    return () => {};
  }

  /**
   * Open a cancellable native Effect RPC stream (`scheduledTasks.subscribe`).
   * Broker sanitizes and redacts every emitted snapshot before Owner-lane egress.
   */
  async subscribeScheduledTasks(callbacks?: NativeStreamCallbacks): Promise<EngineUnsubscribeHandle> {
    assertEngineRpcAllowed("scheduledTasks.subscribe", {
      grantedScopes: this.grantedScopes,
      allowRemoteProviderManage: this.allowRemoteProviderManage,
      allowLocalOwnerMetaRpc: this.allowLocalOwnerMetaRpc,
    });
    const payload: Record<string, unknown> = {};
    if (this.transport.subscribe) {
      return this.transport.subscribe("scheduledTasks.subscribe", payload, {
        onItem: (raw) => {
          if (raw && typeof raw === "object" && !Array.isArray(raw)) {
            callbacks?.onItem?.(raw as Record<string, unknown>);
          }
        },
        onError: callbacks?.onError,
        onEnd: callbacks?.onEnd,
      });
    }
    const result = await this.transport.call("scheduledTasks.subscribe", payload);
    if (result && typeof result === "object" && !Array.isArray(result)) {
      callbacks?.onItem?.(result as Record<string, unknown>);
    }
    return () => {};
  }

  /**
   * Open a cancellable native Effect RPC stream (`orchestration.subscribeThread`).
   *
   * Security invariant: unconditionally enforces `{ acceptBoundedSnapshot: true,
   * acceptCompactIds: false, acceptDedupedBodies: false }` on the wire payload so `HostBroker`
   * always receives self-contained JSON to inspect and redact before Bridge egress.
   */
  async subscribeThread(
    engineThreadId: string,
    callbacks?: NativeStreamCallbacks,
    options?: SubscribeThreadOptions,
  ): Promise<EngineUnsubscribeHandle> {
    assertEngineRpcAllowed("orchestration.subscribeThread", {
      grantedScopes: this.grantedScopes,
      allowRemoteProviderManage: this.allowRemoteProviderManage,
      allowLocalOwnerMetaRpc: this.allowLocalOwnerMetaRpc,
    });
    const payload: Record<string, unknown> = {
      threadId: engineThreadId,
      acceptBoundedSnapshot: true,
      acceptCompactIds: false,
      acceptDedupedBodies: false,
      ...(options?.afterSequence !== undefined ? { afterSequence: options.afterSequence } : {}),
      ...(options?.requestCompletionMarker !== undefined
        ? { requestCompletionMarker: options.requestCompletionMarker }
        : {}),
      ...(options?.acceptDeferredWork !== undefined ? { acceptDeferredWork: options.acceptDeferredWork } : {}),
    };
    if (this.transport.subscribe) {
      return this.transport.subscribe("orchestration.subscribeThread", payload, {
        onItem: (raw) => {
          if (raw && typeof raw === "object" && !Array.isArray(raw)) {
            callbacks?.onItem?.(raw as Record<string, unknown>);
          }
        },
        onError: callbacks?.onError,
        onEnd: callbacks?.onEnd,
      });
    }
    await this.transport.call("orchestration.subscribeThread", payload);
    return () => {};
  }

  /** Open a cancellable native command-output tail stream (`orchestration.subscribeCommandOutput`). */
  async subscribeCommandOutput(
    engineThreadId: string,
    itemId: string,
    callbacks?: NativeStreamCallbacks,
  ): Promise<EngineUnsubscribeHandle> {
    assertEngineRpcAllowed("orchestration.subscribeCommandOutput", {
      grantedScopes: this.grantedScopes,
      allowRemoteProviderManage: this.allowRemoteProviderManage,
      allowLocalOwnerMetaRpc: this.allowLocalOwnerMetaRpc,
    });
    const payload: Record<string, unknown> = {
      threadId: engineThreadId,
      itemId,
    };
    if (this.transport.subscribe) {
      return this.transport.subscribe("orchestration.subscribeCommandOutput", payload, {
        onItem: (raw) => {
          if (raw && typeof raw === "object" && !Array.isArray(raw)) {
            callbacks?.onItem?.(raw as Record<string, unknown>);
          }
        },
        onError: callbacks?.onError,
        onEnd: callbacks?.onEnd,
      });
    }
    await this.transport.call("orchestration.subscribeCommandOutput", payload);
    return () => {};
  }

  /** Fetch the raw native upstream `OrchestrationV2ThreadProjection` directly. */
  async getThreadProjection(engineThreadId: string): Promise<Record<string, unknown>> {
    const raw = await this.invokeRpc<unknown>("orchestration.getThreadProjection", { threadId: engineThreadId });
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new EngineAdapterError("invalid_thread_projection", "Engine returned malformed thread projection.", 502);
    }
    return raw as Record<string, unknown>;
  }

  async getTurnDiff(params: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.invokeRpc<Record<string, unknown>>("orchestration.getTurnDiff", params);
  }

  async getFullThreadDiff(params: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.invokeRpc<Record<string, unknown>>("orchestration.getFullThreadDiff", params);
  }

  async getTurnItem(params: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.invokeRpc<Record<string, unknown>>("orchestration.getTurnItem", params);
  }

  /** Dispatch a pre-validated, policy-clamped native `OrchestrationV2Command`. */
  async dispatchCommand(command: Record<string, unknown>, beforeDispatch?: () => void): Promise<Record<string, unknown>> {
    // The broker accepts signed owner commands. Attribute these at the trusted
    // boundary even when an older shell omitted the pin's creation fields.
    if (["thread.create", "thread.fork", "thread.merge_back", "message.dispatch"].includes(String(command.type))) {
      command = { ...command, createdBy: "user", creationSource: "web" };
    }
    return this.invokeRpc<Record<string, unknown>>("orchestration.dispatchCommand", command, beforeDispatch);
  }

  /**
   * Translate CommonSwarm turn commands to exact pinned `31d0c2fb` discriminated
   * `OrchestrationV2Command` payloads via `orchestration.dispatchCommand`.
   */
  async dispatchTurn(
    params: {
      readonly engineThreadId: string;
      readonly commandId: string;
      readonly kind: "turn.start" | "turn.steer" | "turn.interrupt" | "turn.queue.cancel";
      readonly text?: string;
      readonly messageId?: string;
      readonly attachments?: readonly ChatAttachmentRef[];
      readonly runtimeMode: RuntimeMode;
      readonly allowAcceptAlways: boolean;
      readonly provenance: "owner" | "teammate";
      readonly approvalRecipientUserId: string;
      readonly senderPrincipalId?: string;
      readonly queueId?: string;
      readonly targetRunId?: string;
      readonly reason?: string;
      readonly freshContext?: boolean;
    },
    beforeDispatch?: () => void,
    afterRuntimeModeSet?: () => Promise<void> | void,
  ): Promise<Record<string, unknown>> {
    if (params.kind === "turn.start" || params.kind === "turn.steer") {
      // Synchronize thread runtimeMode ceiling before dispatching the turn so the engine never
      // executes above Host Broker's clamped runtimeMode.
      await this.invokeRpc(
        "orchestration.dispatchCommand",
        {
          type: "thread.runtime-mode.set",
          commandId: `${params.commandId}:runtime-mode`,
          threadId: params.engineThreadId,
          runtimeMode: params.runtimeMode,
        },
        beforeDispatch,
      );
      await afterRuntimeModeSet?.();

      const attachments = (params.attachments ?? []).map((att) => ({
        type: att.type,
        id: sanitizeChatAttachmentId(att.id),
        name: att.name,
        mimeType: att.mimeType,
        sizeBytes: att.sizeBytes,
      }));

      const messageCommand: Record<string, unknown> = {
        type: "message.dispatch",
        // The pin authenticates WebSocket command clients as user. Broker-delivered
        // teammate turns are marked as server sourced in the native timeline.
        createdBy: "user",
        creationSource: params.provenance === "owner" ? "web" : "server",
        commandId: params.commandId,
        threadId: params.engineThreadId,
        messageId: params.messageId ?? `msg-${params.commandId}`,
        text: params.text ?? "",
        attachments,
        dispatchMode:
          params.kind === "turn.steer" && params.targetRunId
            ? { type: "steer_active", targetRunId: params.targetRunId }
            : { type: "start_immediately" },
        ...(params.kind === "turn.steer" ? { deliveryIntent: "steer" } : {}),
        ...(params.freshContext ? { freshContext: true } : {}),
      };
      return this.invokeRpc<Record<string, unknown>>(
        "orchestration.dispatchCommand",
        messageCommand,
        beforeDispatch,
      );
    }

    if (params.kind === "turn.interrupt") {
      if (params.targetRunId) {
        return this.invokeRpc<Record<string, unknown>>(
          "orchestration.dispatchCommand",
          {
            type: "run.interrupt",
            commandId: params.commandId,
            threadId: params.engineThreadId,
            runId: params.targetRunId,
            ...(params.reason ? { reason: params.reason } : {}),
          },
          beforeDispatch,
        );
      }
      return this.invokeRpc<Record<string, unknown>>(
        "orchestration.dispatchCommand",
        {
          type: "thread.stop",
          commandId: params.commandId,
          threadId: params.engineThreadId,
          ...(params.reason ? { reason: params.reason } : {}),
        },
        beforeDispatch,
      );
    }

    // turn.queue.cancel -> upstream queued-run.cancel
    if (!params.queueId) {
      throw new EngineAdapterError("missing_queue_id", "turn.queue.cancel requires queueId (runId).", 400);
    }
    return this.invokeRpc<Record<string, unknown>>(
      "orchestration.dispatchCommand",
      {
        type: "queued-run.cancel",
        commandId: params.commandId,
        threadId: params.engineThreadId,
        runId: params.queueId,
      },
      beforeDispatch,
    );
  }

  /**
   * Translate `subagent.stop` to pinned `31d0c2fb` `{ type: "subagent.stop", commandId, threadId, runId, subagentId }`.
   */
  async stopSubagent(params: {
    readonly engineThreadId: string;
    readonly commandId: string;
    readonly runId: string;
    readonly subagentId: string;
  }): Promise<Record<string, unknown>> {
    if (!params.runId || !params.subagentId) {
      throw new EngineAdapterError("invalid_subagent_stop", "subagent.stop requires runId and subagentId.", 400);
    }
    return this.invokeRpc<Record<string, unknown>>("orchestration.dispatchCommand", {
      type: "subagent.stop",
      commandId: params.commandId,
      threadId: params.engineThreadId,
      runId: params.runId,
      subagentId: params.subagentId,
    });
  }

  /**
   * Request terminal teardown of an active thread's provider process (`orchestration.forceStopThread`).
   */
  async forceStopThread(
    engineThreadId: string,
    options: { readonly runId?: string | null } = {},
  ): Promise<{
    readonly outcome?: string;
    readonly sharedWithThreadIds?: readonly string[];
    readonly sessionId?: string;
  }> {
    return this.invokeRpc<{
      readonly outcome?: string;
      readonly sharedWithThreadIds?: readonly string[];
      readonly sessionId?: string;
    }>("orchestration.forceStopThread", {
      threadId: engineThreadId,
      ...(options.runId ? { runId: options.runId } : {}),
    });
  }

  /**
   * Verify empirically from an `OrchestrationV2ThreadProjection` whether a thread has reached
   * terminal provider teardown (zero active provider sessions, zero newer non-terminal runs).
   */
  async verifyThreadProviderTeardown(params: {
    readonly engineThreadId: string;
    readonly forceStopOutcome?: string;
    readonly sharedWithThreadIds?: readonly string[];
    readonly preRunIds?: ReadonlySet<string>;
  }): Promise<{
    readonly terminal: boolean;
    readonly forceStopOutcome: "killed" | "released" | "releasing" | "shared" | "unknown";
    readonly activeSessionIds: readonly string[];
    readonly allSessionIds: readonly string[];
    readonly activeRunIds: readonly string[];
    readonly newerRunIds: readonly string[];
    readonly runtimeMode: RuntimeMode | null;
    readonly projection: Record<string, unknown> | null;
  }> {
    const rawOutcome = params.forceStopOutcome;
    const forceStopOutcome: "killed" | "released" | "releasing" | "shared" | "unknown" =
      rawOutcome === "killed" ||
      rawOutcome === "released" ||
      rawOutcome === "releasing" ||
      rawOutcome === "shared"
        ? rawOutcome
        : "unknown";
    const shared =
      forceStopOutcome === "shared" ||
      (Array.isArray(params.sharedWithThreadIds) && params.sharedWithThreadIds.length > 0);
    if (shared || (forceStopOutcome !== "killed" && forceStopOutcome !== "released")) {
      return {
        terminal: false,
        forceStopOutcome,
        activeSessionIds: [],
        allSessionIds: [],
        activeRunIds: [],
        newerRunIds: [],
        runtimeMode: null,
        projection: null,
      };
    }

    const projection = await this.getThreadProjection(params.engineThreadId);
    const threadObj =
      projection.thread && typeof projection.thread === "object" && !Array.isArray(projection.thread)
        ? (projection.thread as Record<string, unknown>)
        : null;
    const rawMode = threadObj?.runtimeMode;
    const runtimeMode = isRuntimeMode(rawMode) ? rawMode : null;

    const TERMINAL_SESSION_STATUSES = new Set([
      "stopped",
      "closed",
      "ended",
      "terminated",
      "detached",
      "exited",
      "failed",
      "errored",
      "completed",
      "cancelled",
      "canceled",
    ]);
    const TERMINAL_RUN_STATUSES = new Set([
      "completed",
      "succeeded",
      "failed",
      "cancelled",
      "canceled",
      "stopped",
      "interrupted",
      "errored",
      "rolled_back",
      "done",
    ]);

    const hasProviderSessionsArray = Array.isArray(projection.providerSessions);
    const hasRunsArray = Array.isArray(projection.runs);
    const providerSessions = hasProviderSessionsArray ? (projection.providerSessions as unknown[]) : [];
    const runs = hasRunsArray ? (projection.runs as unknown[]) : [];

    const allSessionIds: string[] = [];
    const activeSessionIds: string[] = [];
    for (const rawSession of providerSessions) {
      if (!rawSession || typeof rawSession !== "object" || Array.isArray(rawSession)) continue;
      const rec = rawSession as Record<string, unknown>;
      const sid =
        typeof rec.id === "string" && rec.id.length > 0
          ? rec.id
          : typeof rec.providerSessionId === "string" && rec.providerSessionId.length > 0
            ? rec.providerSessionId
            : "";
      if (sid) allSessionIds.push(sid);
      const status = String(rec.status ?? "").trim().toLowerCase();
      const hasEndedMarker =
        Boolean(rec.endedAt) || Boolean(rec.stoppedAt) || Boolean(rec.detachedAt) || Boolean(rec.closedAt);
      const isTerminalSession = (status.length > 0 && TERMINAL_SESSION_STATUSES.has(status)) || hasEndedMarker;
      if (!isTerminalSession) {
        activeSessionIds.push(sid || "(unnamed-active-session)");
      }
    }

    const activeRunIds: string[] = [];
    const newerRunIds: string[] = [];
    for (const rawRun of runs) {
      if (!rawRun || typeof rawRun !== "object" || Array.isArray(rawRun)) continue;
      const rec = rawRun as Record<string, unknown>;
      const rid = typeof rec.id === "string" && rec.id.length > 0 ? rec.id : "";
      const status = String(rec.status ?? "").trim().toLowerCase();
      const isTerminalRun = status.length > 0 && TERMINAL_RUN_STATUSES.has(status);
      if (!isTerminalRun) {
        activeRunIds.push(rid || "(unnamed-active-run)");
        if (params.preRunIds && rid && !params.preRunIds.has(rid)) {
          newerRunIds.push(rid);
        }
      }
    }

    // Upstream 31d0c2fb `released` means the session was torn down OR handed to a newer run.
    // Fail closed unless the projection explicitly includes `providerSessions` and `runs` AND
    // confirms zero active provider sessions and zero active/newer runs.
    const verifiedReleased =
      forceStopOutcome === "released" &&
      hasProviderSessionsArray &&
      hasRunsArray &&
      activeSessionIds.length === 0 &&
      activeRunIds.length === 0 &&
      newerRunIds.length === 0;
    const verifiedKilled =
      forceStopOutcome === "killed" && activeSessionIds.length === 0 && activeRunIds.length === 0;

    return {
      terminal: verifiedKilled || verifiedReleased,
      forceStopOutcome,
      activeSessionIds,
      allSessionIds,
      activeRunIds,
      newerRunIds,
      runtimeMode,
      projection,
    };
  }

  /**
   * P4 elevated-session & prior-approval restart barrier using pinned `31d0c2fb` primitives:
   * 1. Snapshot pre-stop runs/providerSessions via `orchestration.getThreadProjection`.
   * 2. `orchestration.forceStopThread` (fails closed on `"releasing"`, `"shared"`, non-empty
   *    `sharedWithThreadIds`, or `"released"` where an active provider session / newer run remains).
   * 3. Optional `provider-session.detach` for every prior attached provider session ID.
   * 4. `thread.runtime-mode.set` to clamp the thread to `params.runtimeMode` (`"approval-required"`).
   * 5. `orchestration.getThreadProjection` to confirm `projection.thread.runtimeMode === params.runtimeMode`
   *    AND zero active provider sessions / zero active runs.
   *
   * Never synthesizes a fake sessionId when upstream omits one.
   */
  async restartThreadSession(params: {
    readonly engineThreadId: string;
    readonly runtimeMode: RuntimeMode;
    readonly clearApprovals: boolean;
    readonly providerSessionId?: string | null;
  }): Promise<EngineSessionRestartResult> {
    const commandId = `restart-${randomUUID()}`;
    const preRunIds = new Set<string>();
    const priorSessionIds = new Set<string>();
    let latestRunId: string | null = null;
    if (params.providerSessionId) {
      priorSessionIds.add(params.providerSessionId);
    }
    try {
      const preProjection = await this.getThreadProjection(params.engineThreadId);
      if (Array.isArray(preProjection.runs)) {
        for (const rawRun of preProjection.runs) {
          if (rawRun && typeof rawRun === "object" && !Array.isArray(rawRun)) {
            const rid = (rawRun as Record<string, unknown>).id;
            if (typeof rid === "string" && rid.length > 0) {
              preRunIds.add(rid);
              latestRunId = rid;
            }
          }
        }
      }
      if (Array.isArray(preProjection.providerSessions)) {
        for (const rawSession of preProjection.providerSessions) {
          if (rawSession && typeof rawSession === "object" && !Array.isArray(rawSession)) {
            const rec = rawSession as Record<string, unknown>;
            const sid =
              typeof rec.id === "string" && rec.id.length > 0
                ? rec.id
                : typeof rec.providerSessionId === "string" && rec.providerSessionId.length > 0
                  ? rec.providerSessionId
                  : "";
            if (sid) priorSessionIds.add(sid);
          }
        }
      }
    } catch {
      // Pre-stop snapshot may be unavailable on fresh threads; post-stop verification still enforces fail-closed.
    }

    const forceStopResult = await this.forceStopThread(params.engineThreadId, {
      ...(latestRunId ? { runId: latestRunId } : {}),
    });

    const rawOutcome = forceStopResult?.outcome;
    const normalizedOutcome: "killed" | "released" | "releasing" | "shared" | "unknown" =
      rawOutcome === "killed" ||
      rawOutcome === "released" ||
      rawOutcome === "releasing" ||
      rawOutcome === "shared"
        ? rawOutcome
        : "unknown";
    const shared =
      normalizedOutcome === "shared" ||
      (Array.isArray(forceStopResult?.sharedWithThreadIds) && forceStopResult.sharedWithThreadIds.length > 0);
    if ((normalizedOutcome !== "killed" && normalizedOutcome !== "released") || shared) {
      return {
        sessionId: null,
        forceStopOutcome: normalizedOutcome,
        terminalTeardownVerified: false,
        priorSessionIds: [...priorSessionIds],
        remainingActiveSessionIds: [],
        effectiveRuntimeMode: "full-access",
        priorApprovalsCleared: false,
      };
    }

    // Verify teardown before changing runtime mode so a handed-over `"released"` session fails closed.
    const postStopCheck = await this.verifyThreadProviderTeardown({
      engineThreadId: params.engineThreadId,
      forceStopOutcome: normalizedOutcome,
      sharedWithThreadIds: forceStopResult?.sharedWithThreadIds,
      preRunIds,
    });
    for (const sid of postStopCheck.allSessionIds) {
      priorSessionIds.add(sid);
    }
    if (!postStopCheck.terminal) {
      return {
        sessionId: null,
        forceStopOutcome: normalizedOutcome,
        terminalTeardownVerified: false,
        priorSessionIds: [...priorSessionIds],
        remainingActiveSessionIds: postStopCheck.activeSessionIds,
        effectiveRuntimeMode: postStopCheck.runtimeMode ?? "full-access",
        priorApprovalsCleared: false,
      };
    }

    if (params.providerSessionId) {
      await this.invokeRpc("orchestration.dispatchCommand", {
        type: "provider-session.detach",
        commandId: `${commandId}:detach`,
        threadId: params.engineThreadId,
        providerSessionId: params.providerSessionId,
        reason: "session_downgrade_restart",
      });
    }

    await this.invokeRpc("orchestration.dispatchCommand", {
      type: "thread.runtime-mode.set",
      commandId: `${commandId}:mode`,
      threadId: params.engineThreadId,
      runtimeMode: params.runtimeMode,
    });

    const verifiedPostMode = await this.verifyThreadProviderTeardown({
      engineThreadId: params.engineThreadId,
      forceStopOutcome: normalizedOutcome,
      sharedWithThreadIds: forceStopResult?.sharedWithThreadIds,
      preRunIds,
    });
    if (!verifiedPostMode.runtimeMode) {
      return {
        sessionId: null,
        forceStopOutcome: normalizedOutcome,
        terminalTeardownVerified: false,
        priorSessionIds: [...priorSessionIds],
        remainingActiveSessionIds: verifiedPostMode.activeSessionIds,
        effectiveRuntimeMode: "full-access",
        priorApprovalsCleared: false,
      };
    }
    const verifiedMode: RuntimeMode = verifiedPostMode.runtimeMode;
    const terminalVerified = verifiedPostMode.terminal && !shared;
    const cleared = params.clearApprovals
      ? verifiedMode === params.runtimeMode && terminalVerified
      : verifiedMode === params.runtimeMode;

    const explicitSessionId =
      typeof forceStopResult?.sessionId === "string" && forceStopResult.sessionId.trim().length > 0
        ? forceStopResult.sessionId.trim()
        : null;

    return {
      sessionId: explicitSessionId,
      forceStopOutcome: normalizedOutcome,
      terminalTeardownVerified: terminalVerified,
      priorSessionIds: [...priorSessionIds],
      remainingActiveSessionIds: verifiedPostMode.activeSessionIds,
      effectiveRuntimeMode: verifiedMode,
      priorApprovalsCleared: cleared,
    };
  }

  /**
   * Translate `runtimeRequest.respond` -> pinned `31d0c2fb` `{ type: "runtime-request.respond", ... }`.
   */
  async respondRuntimeRequest(params: {
    readonly engineThreadId: string;
    readonly commandId?: string;
    readonly requestId: string;
    readonly decision: string;
    readonly feedback?: string;
    readonly answers?: Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    const upstreamDecision = mapApprovalDecisionToUpstream(params.decision);
    return this.invokeRpc<Record<string, unknown>>("orchestration.dispatchCommand", {
      type: "runtime-request.respond",
      commandId: params.commandId ?? `rtreq-${randomUUID()}`,
      threadId: params.engineThreadId,
      requestId: params.requestId,
      ...(upstreamDecision !== undefined ? { decision: upstreamDecision } : {}),
      ...(params.feedback !== undefined ? { feedback: params.feedback } : {}),
      ...(params.answers !== undefined ? { answers: params.answers } : {}),
    });
  }

  /**
   * Translate `secretRequest.respond` -> pinned `31d0c2fb` `secrets.answerRequest` RPC.
   */
  async fulfillSecretRequest(params: {
    readonly engineThreadId: string;
    readonly requestId: string;
    readonly values: Record<string, string>;
    readonly hasExplicitFields?: boolean;
    readonly decline?: boolean;
  }): Promise<Record<string, unknown>> {
    let answer: Record<string, unknown>;
    if (params.decline) {
      answer = { type: "decline" };
    } else if (params.hasExplicitFields === false) {
      const single =
        params.values.secret ??
        params.values.value ??
        Object.values(params.values)[0] ??
        "";
      if (!single.trim()) {
        throw new EngineAdapterError("empty_secret_value", "Secret value must be a non-empty string.", 400);
      }
      answer = { type: "save", secret: single };
    } else {
      answer = { type: "save", values: params.values };
    }

    return this.invokeRpc<Record<string, unknown>>("secrets.answerRequest", {
      threadId: params.engineThreadId,
      turnItemId: params.requestId,
      answer,
    });
  }

  /**
   * Translate `provider.switch` -> pinned `31d0c2fb` `provider.switch`, `thread.runtime-mode.set`,
   * and optional `thread.interaction-mode.set` preserving `interactionMode`.
   */
  async switchProvider(params: {
    readonly engineThreadId: string;
    readonly commandId?: string;
    readonly provider: string;
    readonly model: string;
    readonly runtimeMode: RuntimeMode;
    readonly interactionMode?: string;
    readonly options?: Record<string, unknown> | ReadonlyArray<{ readonly id: string; readonly value: unknown }>;
  }): Promise<Record<string, unknown>> {
    const commandId = params.commandId ?? `switch-${randomUUID()}`;
    const model = resolveProviderModel(params.provider, params.model);
    const modelSelection: Record<string, unknown> = {
      instanceId: params.provider,
      model,
      ...(params.options !== undefined ? { options: params.options } : {}),
    };
    const switchRes = await this.invokeRpc<Record<string, unknown>>("orchestration.dispatchCommand", {
      type: "provider.switch",
      commandId,
      threadId: params.engineThreadId,
      modelSelection,
    });
    await this.invokeRpc("orchestration.dispatchCommand", {
      type: "thread.runtime-mode.set",
      commandId: `${commandId}:runtime-mode`,
      threadId: params.engineThreadId,
      runtimeMode: params.runtimeMode,
    });
    if (params.interactionMode !== undefined) {
      await this.invokeRpc("orchestration.dispatchCommand", {
        type: "thread.interaction-mode.set",
        commandId: `${commandId}:interaction-mode`,
        threadId: params.engineThreadId,
        interactionMode: params.interactionMode,
      });
    }
    return {
      ...switchRes,
      provider: params.provider,
      model,
      runtimeMode: params.runtimeMode,
      ...(params.interactionMode !== undefined ? { interactionMode: params.interactionMode } : {}),
    };
  }

  async launchThread(params: {
    readonly threadId?: string;
    readonly commandId?: string;
    readonly projectId?: string;
    readonly title?: string;
    readonly cwd: string;
    readonly provider: string;
    readonly model?: string;
    readonly runtimeMode: RuntimeMode;
    readonly interactionMode?: string;
    readonly prompt?: string;
    readonly options?: Record<string, unknown> | ReadonlyArray<{ readonly id: string; readonly value: unknown }>;
    readonly workspaceStrategy?:
      | { readonly type: "root"; readonly branch?: string }
      | { readonly type: "existing_worktree"; readonly worktreePath: string; readonly branch?: string }
      | {
          readonly type: "worktree";
          readonly branch?: string;
          readonly baseRef?: string;
          readonly startFromOrigin?: boolean;
          readonly repositories?: ReadonlyArray<{ readonly path: string }>;
        };
  }, beforeDispatch?: () => void): Promise<Record<string, unknown>> {
    const commandId = params.commandId ?? `launch-${randomUUID()}`;
    const workspaceStrategy = params.workspaceStrategy ?? {
      type: "existing_worktree" as const,
      worktreePath: params.cwd,
    };
    return this.invokeRpc<Record<string, unknown>>("orchestration.launchThread", {
      commandId,
      ...(params.threadId ? { threadId: params.threadId } : {}),
      projectId: params.projectId ?? params.cwd,
      title: params.title ?? "New thread",
      modelSelection: {
        instanceId: params.provider,
        model: resolveProviderModel(params.provider, params.model),
        ...(params.options ? { options: params.options } : {}),
      },
      runtimeMode: params.runtimeMode,
      interactionMode: params.interactionMode ?? "default",
      workspaceStrategy,
      ...(params.prompt !== undefined
        ? {
            initialMessage: {
              messageId: `msg-${commandId}`,
              text: params.prompt,
              attachments: [],
            },
          }
        : {}),
    }, beforeDispatch);
  }

  async createWorktree(params: {
    readonly repoPath: string;
    readonly branch: string;
    readonly baseRef?: string;
  }): Promise<Record<string, unknown>> {
    return this.invokeRpc<Record<string, unknown>>("vcs.createWorktree", {
      cwd: params.repoPath,
      refName: params.baseRef ?? "HEAD",
      newRefName: params.branch,
      path: null,
    });
  }

  async upsertSchedule(params: Record<string, unknown>, beforeDispatch?: () => void): Promise<Record<string, unknown>> {
    return this.invokeRpc<Record<string, unknown>>("scheduledTasks.upsert", params, beforeDispatch);
  }

  async toggleSchedule(params: Record<string, unknown>, beforeDispatch?: () => void): Promise<Record<string, unknown>> {
    return this.invokeRpc<Record<string, unknown>>("scheduledTasks.setEnabled", params, beforeDispatch);
  }

  async deleteSchedule(params: Record<string, unknown>, beforeDispatch?: () => void): Promise<Record<string, unknown>> {
    return this.invokeRpc<Record<string, unknown>>("scheduledTasks.delete", params, beforeDispatch);
  }

  async runScheduleNow(params: Record<string, unknown>, beforeDispatch?: () => void): Promise<Record<string, unknown>> {
    return this.invokeRpc<Record<string, unknown>>("scheduledTasks.runNow", params, beforeDispatch);
  }

  /**
   * Persist a magic-byte verified Owner DM image into Engine private attachment storage via
   * pinned `31d0c2fb` `assets.persistChatAttachments` and return the verified `ChatAttachmentRef`.
   */
  async uploadAttachment(params: {
    readonly engineThreadId: string;
    readonly uploadId: string;
    readonly mime: string;
    readonly sizeBytes: number;
    readonly dataBase64: string;
    readonly fileName?: string;
  }): Promise<ChatAttachmentRef> {
    const attachmentId = sanitizeChatAttachmentId(params.uploadId);
    const name = params.fileName?.trim() || `${attachmentId}.${extensionForImageMime(params.mime)}`;
    const result = await this.invokeRpc<{ readonly attachments?: readonly ChatAttachmentRef[] }>(
      "assets.persistChatAttachments",
      {
        threadId: params.engineThreadId,
        messageId: `upload-${attachmentId}`,
        attachments: [
          {
            id: attachmentId,
            type: "image",
            name,
            mimeType: params.mime,
            sizeBytes: params.sizeBytes,
            dataUrl: `data:${params.mime};base64,${params.dataBase64}`,
          },
        ],
      },
    );
    const persisted = Array.isArray(result?.attachments) ? result.attachments[0] : undefined;
    if (
      persisted &&
      typeof persisted.id === "string" &&
      typeof persisted.name === "string" &&
      typeof persisted.mimeType === "string" &&
      typeof persisted.sizeBytes === "number"
    ) {
      return {
        type: persisted.type === "file" ? "file" : "image",
        id: persisted.id,
        name: persisted.name,
        mimeType: persisted.mimeType,
        sizeBytes: persisted.sizeBytes,
      };
    }
    return {
      type: "image",
      id: attachmentId,
      name,
      mimeType: params.mime,
      sizeBytes: params.sizeBytes,
    };
  }

  async close(): Promise<void> {
    await this.transport.close?.();
  }
}
