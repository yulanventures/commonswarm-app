/**
 * Lightweight, zero-dependency Supabase Realtime Phoenix V1 WebSocket client for `/app`.
 *
 * Subscribes strictly to the signed-in member's own private topic:
 *   `realtime:cswarm-member:<workspace_id>:<user_id>` (`private: true`, broadcast event `"signal"`).
 *
 * Security invariants:
 * - Never places the user's Bearer JWT (`accessToken`) in the WebSocket URL query string; sends
 *   only the public `apikey` + `vsn=1.0.0` on connect and delivers `access_token` inside `phx_join`.
 * - Validates `workspaceId` and `userId` as strict UUIDs before forming the topic name.
 * - Uses `wss:` for `https:` origins and permits `ws:` only for loopback `http:` origins.
 * - Once `unsubscribe()` or `disconnect()` runs, sends at most one bearer-free `phx_leave` and
 *   suppresses every subsequent callback and outbound frame.
 */
import type { SubscriptionHandle, WorkspaceSignalEvent } from "../../contracts/src/index.ts";
import type { RealtimeChannelPort } from "./cloud-adapter.ts";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DEFAULT_HEARTBEAT_MS = 25_000;
const DEFAULT_JOIN_TIMEOUT_MS = 15_000;
const DEFAULT_TOKEN_REFRESH_LEAD_MS = 25_000;
const DEFAULT_TOKEN_REFRESH_FALLBACK_MS = 45 * 60_000;
const DEFAULT_TOKEN_REFRESH_RETRY_MS = 10_000;
const MIN_TOKEN_REFRESH_MS = 50;
const MAX_TIMEOUT_MS = 2_147_483_647;
const AUTH_ERROR_RE = /unauthorized|invalid.?jwt|jwt.?expired|token.?expired|forbidden|401|403/i;

export const REALTIME_REASON_CODES = [
  "auth_expired",
  "context_changed",
  "disconnected",
  "heartbeat_timeout",
  "join_error",
  "join_timeout",
  "phx_close",
  "phx_error",
  "realtime_disconnect",
  "replaced",
  "socket_close",
  "socket_close_abnormal",
  "socket_close_normal",
  "socket_close_policy",
  "socket_disconnect",
  "socket_error",
  "system_resume",
  "token_refresh_failed",
  "unsubscribed",
] as const;

export type RealtimeReasonCode = (typeof REALTIME_REASON_CODES)[number];

export const REALTIME_REASON_CODE_SET: ReadonlySet<string> = new Set(REALTIME_REASON_CODES);

export function normalizeRealtimeReason(
  raw: unknown,
  fallback: RealtimeReasonCode = "realtime_disconnect",
): RealtimeReasonCode {
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (REALTIME_REASON_CODE_SET.has(trimmed)) {
      return trimmed as RealtimeReasonCode;
    }
  }
  return fallback;
}

function classifySocketCloseCode(code: number | undefined): RealtimeReasonCode {
  if (code === 1000) return "socket_close_normal";
  if (code === 1006 || code === undefined) return "socket_close_abnormal";
  if (code === 1008) return "socket_close_policy";
  return "socket_close";
}

export interface RealtimeWebSocketLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { readonly data: unknown }) => void): void;
  addEventListener(type: "error", listener: () => void): void;
  addEventListener(type: "close", listener: (event: { readonly code?: number; readonly reason?: string }) => void): void;
}

export type RealtimeWebSocketConstructor = new (url: string) => RealtimeWebSocketLike;

export interface SupabaseMemberRealtimeClientOptions {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly heartbeatMs?: number;
  readonly joinTimeoutMs?: number;
  readonly tokenRefreshLeadMs?: number;
  readonly tokenRefreshFallbackMs?: number;
  readonly tokenRefreshRetryMs?: number;
  readonly now?: () => number;
  readonly webSocketCtor?: RealtimeWebSocketConstructor;
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "127.0.0.1" || lower === "localhost" || lower === "[::1]" || lower === "::1";
}

export function buildRealtimeWebSocketUrl(apiUrl: string, anonKey: string): string {
  const parsed = new URL(apiUrl);
  if (parsed.protocol === "https:") {
    parsed.protocol = "wss:";
  } else if (parsed.protocol === "http:" && isLoopbackHost(parsed.hostname)) {
    parsed.protocol = "ws:";
  } else {
    throw new Error(`Refusing insecure realtime origin: ${parsed.protocol}//${parsed.host}`);
  }
  const basePath = parsed.pathname.replace(/\/+$/, "");
  parsed.pathname = `${basePath}/realtime/v1/websocket`;
  parsed.search = "";
  parsed.hash = "";
  parsed.searchParams.set("apikey", anonKey);
  parsed.searchParams.set("vsn", "1.0.0");
  return parsed.toString();
}

export function memberRealtimeTopic(workspaceId: string, userId: string): string {
  if (!UUID_RE.test(workspaceId) || !UUID_RE.test(userId)) {
    throw new Error("Realtime member topic requires valid workspace and user UUIDs.");
  }
  return `realtime:cswarm-member:${workspaceId.toLowerCase()}:${userId.toLowerCase()}`;
}

function parseJwtExpiryMs(token: string): number | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const rawPayload = parts[1];
  if (!rawPayload) return null;
  try {
    const base64 = rawPayload.replaceAll("-", "+").replaceAll("_", "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    const decoded = typeof atob === "function" ? atob(padded) : null;
    if (!decoded) return null;
    const parsed = JSON.parse(decoded) as { exp?: unknown };
    if (typeof parsed.exp === "number" && Number.isFinite(parsed.exp) && parsed.exp > 0) {
      return Math.floor(parsed.exp * 1000);
    }
    return null;
  } catch {
    return null;
  }
}

interface ParsedPhoenixFrame {
  readonly topic: string;
  readonly event: string;
  readonly ref: string | null;
  readonly payload: Record<string, unknown>;
}

function parsePhoenixFrame(raw: unknown): ParsedPhoenixFrame | null {
  if (typeof raw !== "string" || raw.length === 0) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (Array.isArray(parsed) && parsed.length >= 5) {
    const ref = typeof parsed[1] === "string" ? parsed[1] : null;
    const topic = typeof parsed[2] === "string" ? parsed[2] : "";
    const event = typeof parsed[3] === "string" ? parsed[3] : "";
    const payload =
      parsed[4] && typeof parsed[4] === "object" && !Array.isArray(parsed[4])
        ? (parsed[4] as Record<string, unknown>)
        : {};
    return topic && event ? { topic, event, ref, payload } : null;
  }
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    const rec = parsed as Record<string, unknown>;
    const ref = typeof rec.ref === "string" ? rec.ref : null;
    const topic = typeof rec.topic === "string" ? rec.topic : "";
    const event = typeof rec.event === "string" ? rec.event : "";
    const payload =
      rec.payload && typeof rec.payload === "object" && !Array.isArray(rec.payload)
        ? (rec.payload as Record<string, unknown>)
        : {};
    return topic && event ? { topic, event, ref, payload } : null;
  }
  return null;
}

function extractReplyErrorReason(payload: Record<string, unknown>): string {
  const response = payload.response;
  if (response && typeof response === "object" && !Array.isArray(response)) {
    const rec = response as Record<string, unknown>;
    if (typeof rec.reason === "string" && rec.reason.trim().length > 0) return rec.reason.trim();
    if (typeof rec.message === "string" && rec.message.trim().length > 0) return rec.message.trim();
  }
  if (typeof payload.reason === "string" && payload.reason.trim().length > 0) return payload.reason.trim();
  return "channel_join_error";
}

export class SupabaseMemberRealtimeClient implements RealtimeChannelPort {
  private readonly wsUrl: string;
  private readonly heartbeatMs: number;
  private readonly joinTimeoutMs: number;
  private readonly tokenRefreshLeadMs: number;
  private readonly tokenRefreshFallbackMs: number;
  private readonly tokenRefreshRetryMs: number;
  private readonly now: () => number;
  private readonly webSocketCtor: RealtimeWebSocketConstructor;
  private activeTeardown: ((reason?: RealtimeReasonCode) => void) | null = null;

  constructor(options: SupabaseMemberRealtimeClientOptions) {
    this.wsUrl = buildRealtimeWebSocketUrl(options.apiUrl, options.anonKey);
    this.heartbeatMs = options.heartbeatMs ?? DEFAULT_HEARTBEAT_MS;
    this.joinTimeoutMs = options.joinTimeoutMs ?? DEFAULT_JOIN_TIMEOUT_MS;
    this.tokenRefreshLeadMs = options.tokenRefreshLeadMs ?? DEFAULT_TOKEN_REFRESH_LEAD_MS;
    this.tokenRefreshFallbackMs = options.tokenRefreshFallbackMs ?? DEFAULT_TOKEN_REFRESH_FALLBACK_MS;
    this.tokenRefreshRetryMs = options.tokenRefreshRetryMs ?? DEFAULT_TOKEN_REFRESH_RETRY_MS;
    this.now = options.now ?? (() => Date.now());
    const ctor = options.webSocketCtor ?? (globalThis.WebSocket as unknown as RealtimeWebSocketConstructor | undefined);
    if (typeof ctor !== "function") {
      throw new Error("WebSocket is not available in this environment.");
    }
    this.webSocketCtor = ctor;
  }

  async subscribeWorkspace(input: {
    accessToken: string;
    getAccessToken?: () => Promise<string>;
    workspaceId: string;
    userId: string;
    signal?: AbortSignal;
    onSubscribed?(): void;
    onSignal(event: WorkspaceSignalEvent): void;
    onDisconnect(reason: string): void;
    onAuthExpired(reason: string): void;
  }): Promise<SubscriptionHandle> {
    if (input.signal?.aborted) {
      return { unsubscribe() {} };
    }
    this.activeTeardown?.("replaced");
    const topic = memberRealtimeTopic(input.workspaceId, input.userId);
    const workspaceId = input.workspaceId.toLowerCase();
    const ws = new this.webSocketCtor(this.wsUrl);
    let currentAccessToken = input.accessToken;
    let closed = false;
    let joined = false;
    let refSeq = 0;
    const joinRef = "1";
    let pendingHeartbeatRef: string | null = null;
    let heartbeatTimer: ReturnType<typeof setInterval> | null = null;
    let joinTimer: ReturnType<typeof setTimeout> | null = null;
    let tokenRefreshTimer: ReturnType<typeof setTimeout> | null = null;

    const clearHeartbeat = (): void => {
      if (heartbeatTimer !== null) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
      pendingHeartbeatRef = null;
    };

    const clearJoinTimer = (): void => {
      if (joinTimer !== null) {
        clearTimeout(joinTimer);
        joinTimer = null;
      }
    };

    const clearTokenRefreshTimer = (): void => {
      if (tokenRefreshTimer !== null) {
        clearTimeout(tokenRefreshTimer);
        tokenRefreshTimer = null;
      }
    };

    const safeSend = (frame: Record<string, unknown>): void => {
      if (closed || ws.readyState !== 1) return;
      try {
        ws.send(JSON.stringify(frame));
      } catch {
        // Socket may have transitioned to CLOSING/CLOSED.
      }
    };

    const onSignalAbort = (): void => {
      teardown("replaced");
    };

    const teardown = (reason: RealtimeReasonCode = "unsubscribed"): void => {
      if (closed) return;
      closed = true;
      input.signal?.removeEventListener("abort", onSignalAbort);
      clearHeartbeat();
      clearJoinTimer();
      clearTokenRefreshTimer();
      if (this.activeTeardown === teardown) {
        this.activeTeardown = null;
      }
      if (joined && ws.readyState === 1) {
        try {
          refSeq += 1;
          ws.send(
            JSON.stringify({
              topic,
              event: "phx_leave",
              payload: {},
              ref: String(refSeq),
              join_ref: joinRef,
            }),
          );
        } catch {
          // Best-effort bearer-free phx_leave.
        }
      }
      try {
        const safeCloseReason = normalizeRealtimeReason(reason, "disconnected");
        ws.close(1000, safeCloseReason);
      } catch {
        try {
          ws.close();
        } catch {
          // Ignore already-closed socket errors.
        }
      }
    };

    if (input.signal) {
      if (input.signal.aborted) {
        teardown("replaced");
        return { unsubscribe() {} };
      }
      input.signal.addEventListener("abort", onSignalAbort, { once: true });
    }

    const scheduleTokenRefresh = (overrideDelayMs?: number): void => {
      clearTokenRefreshTimer();
      if (closed || !joined || !input.getAccessToken) return;
      let delayMs: number;
      if (overrideDelayMs !== undefined) {
        delayMs = Math.max(1, Math.min(MAX_TIMEOUT_MS, Math.floor(overrideDelayMs)));
      } else {
        const expMs = parseJwtExpiryMs(currentAccessToken);
        if (expMs !== null) {
          delayMs = Math.max(
            MIN_TOKEN_REFRESH_MS,
            Math.min(MAX_TIMEOUT_MS, expMs - this.now() - this.tokenRefreshLeadMs),
          );
        } else {
          delayMs = Math.max(1, Math.min(MAX_TIMEOUT_MS, this.tokenRefreshFallbackMs));
        }
      }
      tokenRefreshTimer = setTimeout(() => {
        tokenRefreshTimer = null;
        if (closed || !joined || !input.getAccessToken) return;
        void (async () => {
          try {
            const fresh = await input.getAccessToken!();
            if (closed || !joined) return;
            if (typeof fresh === "string" && fresh.length > 0 && fresh !== currentAccessToken) {
              currentAccessToken = fresh;
              refSeq += 1;
              safeSend({
                topic,
                event: "access_token",
                payload: { access_token: fresh },
                ref: String(refSeq),
                join_ref: joinRef,
              });
              scheduleTokenRefresh();
            } else {
              scheduleTokenRefresh(this.tokenRefreshRetryMs);
            }
          } catch (err) {
            if (closed) return;
            const errName = err instanceof Error ? err.name : "";
            if (errName === "StaleContextError") {
              teardown("context_changed");
              return;
            }
            if (errName === "CloudAuthExpiredError" || errName === "ShellAuthError") {
              teardown("auth_expired");
              input.onAuthExpired("auth_expired");
              return;
            }
            const expMs = parseJwtExpiryMs(currentAccessToken);
            if (expMs !== null && this.now() >= expMs) {
              teardown("token_refresh_failed");
              input.onDisconnect("token_refresh_failed");
              return;
            }
            scheduleTokenRefresh(this.tokenRefreshRetryMs);
          }
        })();
      }, delayMs);
    };

    this.activeTeardown = teardown;

    if (this.joinTimeoutMs > 0) {
      joinTimer = setTimeout(() => {
        joinTimer = null;
        if (closed || joined) return;
        teardown("join_timeout");
        input.onDisconnect("join_timeout");
      }, this.joinTimeoutMs);
    }

    ws.addEventListener("open", () => {
      if (closed) return;
      refSeq += 1;
      safeSend({
        topic,
        event: "phx_join",
        payload: {
          config: {
            broadcast: { ack: false, self: false },
            presence: { key: "", enabled: false },
            postgres_changes: [],
            private: true,
          },
          access_token: currentAccessToken,
        },
        ref: String(refSeq),
        join_ref: joinRef,
      });
      if (this.heartbeatMs > 0) {
        heartbeatTimer = setInterval(() => {
          if (closed || ws.readyState !== 1) return;
          if (pendingHeartbeatRef !== null) {
            teardown("heartbeat_timeout");
            input.onDisconnect("heartbeat_timeout");
            return;
          }
          refSeq += 1;
          pendingHeartbeatRef = String(refSeq);
          safeSend({
            topic: "phoenix",
            event: "heartbeat",
            payload: {},
            ref: pendingHeartbeatRef,
          });
        }, this.heartbeatMs);
      }
    });

    ws.addEventListener("message", (event) => {
      if (closed) return;
      const frame = parsePhoenixFrame(event.data);
      if (!frame) return;

      if (frame.topic === "phoenix" && frame.event === "phx_reply") {
        if (frame.ref === null || frame.ref === pendingHeartbeatRef) {
          pendingHeartbeatRef = null;
        }
        return;
      }

      if (frame.topic !== topic) return;

      if (frame.event === "phx_reply") {
        if (frame.payload.status === "ok") {
          if (!joined && (frame.ref === null || frame.ref === joinRef)) {
            joined = true;
            clearJoinTimer();
            scheduleTokenRefresh();
            input.onSubscribed?.();
          }
          return;
        }
        if (frame.payload.status === "error") {
          const rawReason = extractReplyErrorReason(frame.payload);
          if (AUTH_ERROR_RE.test(rawReason)) {
            teardown("auth_expired");
            input.onAuthExpired("auth_expired");
          } else {
            teardown("join_error");
            input.onDisconnect("join_error");
          }
          return;
        }
      }

      if (frame.event === "broadcast" && frame.payload.event === "signal") {
        input.onSignal({
          id: "",
          workspaceId,
          conversationId: null,
          threadRootId: null,
          kind: "signal",
          createdAt: new Date(this.now()).toISOString(),
        });
        return;
      }

      if (frame.event === "phx_close" || frame.event === "phx_error") {
        teardown(frame.event);
        input.onDisconnect(frame.event);
      }
    });

    ws.addEventListener("error", () => {
      if (closed) return;
      teardown("socket_error");
      input.onDisconnect("socket_error");
    });

    ws.addEventListener("close", (event) => {
      if (closed) return;
      const reason = classifySocketCloseCode(event.code);
      teardown(reason);
      input.onDisconnect(reason);
    });

    return {
      unsubscribe() {
        teardown("unsubscribed");
      },
    };
  }

  async disconnect(reason = "disconnected"): Promise<void> {
    this.activeTeardown?.(normalizeRealtimeReason(reason, "disconnected"));
  }
}
