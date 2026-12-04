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
const AUTH_ERROR_RE = /unauthorized|invalid.?jwt|jwt.?expired|token.?expired|forbidden|401|403/i;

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

interface ParsedPhoenixFrame {
  readonly topic: string;
  readonly event: string;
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
    const topic = typeof parsed[2] === "string" ? parsed[2] : "";
    const event = typeof parsed[3] === "string" ? parsed[3] : "";
    const payload =
      parsed[4] && typeof parsed[4] === "object" && !Array.isArray(parsed[4])
        ? (parsed[4] as Record<string, unknown>)
        : {};
    return topic && event ? { topic, event, payload } : null;
  }
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    const rec = parsed as Record<string, unknown>;
    const topic = typeof rec.topic === "string" ? rec.topic : "";
    const event = typeof rec.event === "string" ? rec.event : "";
    const payload =
      rec.payload && typeof rec.payload === "object" && !Array.isArray(rec.payload)
        ? (rec.payload as Record<string, unknown>)
        : {};
    return topic && event ? { topic, event, payload } : null;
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
  private readonly webSocketCtor: RealtimeWebSocketConstructor;
  private activeTeardown: ((reason?: string) => void) | null = null;

  constructor(options: SupabaseMemberRealtimeClientOptions) {
    this.wsUrl = buildRealtimeWebSocketUrl(options.apiUrl, options.anonKey);
    this.heartbeatMs = options.heartbeatMs ?? DEFAULT_HEARTBEAT_MS;
    const ctor = options.webSocketCtor ?? (globalThis.WebSocket as unknown as RealtimeWebSocketConstructor | undefined);
    if (typeof ctor !== "function") {
      throw new Error("WebSocket is not available in this environment.");
    }
    this.webSocketCtor = ctor;
  }

  async subscribeWorkspace(input: {
    accessToken: string;
    workspaceId: string;
    userId: string;
    onSignal(event: WorkspaceSignalEvent): void;
    onDisconnect(reason: string): void;
    onAuthExpired(reason: string): void;
  }): Promise<SubscriptionHandle> {
    this.activeTeardown?.("replaced");
    const topic = memberRealtimeTopic(input.workspaceId, input.userId);
    const workspaceId = input.workspaceId.toLowerCase();
    const ws = new this.webSocketCtor(this.wsUrl);
    let closed = false;
    let joined = false;
    let refSeq = 0;
    const joinRef = "1";
    let heartbeatTimer: ReturnType<typeof setInterval> | null = null;

    const clearHeartbeat = (): void => {
      if (heartbeatTimer !== null) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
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

    const teardown = (reason = "unsubscribed"): void => {
      if (closed) return;
      closed = true;
      clearHeartbeat();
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
        ws.close(1000, reason);
      } catch {
        // Ignore already-closed socket errors.
      }
    };

    this.activeTeardown = teardown;

    ws.addEventListener("open", () => {
      if (closed) return;
      refSeq += 1;
      safeSend({
        topic,
        event: "phx_join",
        payload: {
          config: {
            broadcast: { ack: false, self: false },
            presence: { key: "" },
            private: true,
          },
          access_token: input.accessToken,
        },
        ref: String(refSeq),
        join_ref: joinRef,
      });
      if (this.heartbeatMs > 0) {
        heartbeatTimer = setInterval(() => {
          if (closed || ws.readyState !== 1) return;
          refSeq += 1;
          safeSend({
            topic: "phoenix",
            event: "heartbeat",
            payload: {},
            ref: String(refSeq),
          });
        }, this.heartbeatMs);
      }
    });

    ws.addEventListener("message", (event) => {
      if (closed) return;
      const frame = parsePhoenixFrame(event.data);
      if (!frame || frame.topic !== topic) return;

      if (frame.event === "phx_reply") {
        if (frame.payload.status === "ok") {
          joined = true;
          return;
        }
        if (frame.payload.status === "error") {
          const reason = extractReplyErrorReason(frame.payload);
          teardown(reason);
          if (AUTH_ERROR_RE.test(reason)) {
            input.onAuthExpired(reason);
          } else {
            input.onDisconnect(reason);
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
          createdAt: new Date().toISOString(),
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
      const reason = event.reason && event.reason.trim().length > 0 ? event.reason.trim() : `close_${event.code ?? 1006}`;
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
    this.activeTeardown?.(reason);
  }
}
