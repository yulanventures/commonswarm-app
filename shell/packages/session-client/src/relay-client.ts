/**
 * `RelaySessionClient` — Browser/Desktop/Mobile `cs-relay-v1` WebSocket + `relay-auth` transport.
 *
 * Security & framing invariants:
 * - Strictly accepts `PinnedAccountContext` and verifies `pinned.isCurrent(expectedWorkspaceId)`
 *   BEFORE every `relay-auth` HTTP call, WebSocket connect, `reauth`, and outbound command/chunk
 *   send (and again after async awaits). On staleness or `dispose()`, closes sockets, cancels
 *   timers, wipes in-memory tickets, and rejects pending calls with `stale_context`.
 * - Enforces `wss://.../relay/v1` (zero query strings, zero embedded credentials), bounded 5s /
 *   4 KiB first-frame `{ type: "auth", protocol: "cs-relay-v1", ticket }`, periodic 45s `reauth`,
 *   and bounded exponential backoff + jitter reconnect.
 * - Enforces `<= 64 KiB` WebSocket frame ceiling, `<= 48 KiB` base64 chunking (`<= 36_864` raw
 *   bytes/chunk), `<= 512 KiB` inbound snapshot reassembly with `ChunkAck`, and `<= 4` unacked
 *   chunks sliding window for Owner DM image uploads (`<= 10 MiB`, magic-byte verified).
 * - Strictly validates Workspace-lane `AgentStatusBeacon` frames (exact 6 keys, 5-value enum)
 *   and drops/counts invalid frames.
 */
import type { PinnedAccountContext } from "../../contracts/src/auth.ts";
import {
  concatBytes,
  decodeBase64,
  detectImageMimeFromMagicBytes,
  encodeBase64,
  sha256Hex,
  utf8ByteLength,
  utf8Decode,
  webCryptoSessionProvider,
  type SessionCryptoProvider,
} from "./crypto.ts";
import {
  ALLOWED_DM_IMAGE_MIMES,
  DEFAULT_REAUTH_INTERVAL_MS,
  DEFAULT_RECONNECT_BASE_MS,
  DEFAULT_RECONNECT_MAX_MS,
  DESKTOP_MAIN_AUTH_SENTINEL,
  MAX_DM_IMAGE_BYTES,
  MAX_FIRST_AUTH_FRAME_BYTES,
  MAX_INBOUND_REASSEMBLY_BYTES,
  MAX_LOGICAL_CHUNK_BYTES,
  MAX_RAW_BYTES_PER_DM_IMAGE_CHUNK,
  MAX_UNACKED_CHUNKS,
  MAX_WS_FRAME_BYTES,
  RELAY_CLOSE_AUTH_FAILED,
  RELAY_CLOSE_FENCED,
  RELAY_CLOSE_FORBIDDEN,
  RELAY_CLOSE_NORMAL,
  RELAY_PROTOCOL,
  SessionClientError,
  UNAUTH_HANDSHAKE_TIMEOUT_MS,
  WORKSPACE_BEACON_ALLOWED_KEYS,
  isRunState,
  type AgentStatusBeacon,
  type DmImageMime,
  type OrchestrationV2CommandOutputWireFrame,
  type OrchestrationV2SchedulesWireFrame,
  type OrchestrationV2ShellWireFrame,
  type OrchestrationV2ThreadWireFrame,
  type OwnerRelayTicketResponse,
  type PendingRequestResolved,
  type RelayTicketResponse,
  type OutgoingOwnerCommand,
  type ThreadDelta,
  type ThreadSnapshot,
  type WorkspaceStatusRelayTicketResponse,
} from "./types.ts";
import {
  pqZeroBytes,
  webCryptoPqProvider,
  type OwnerCommandV2Carrier,
} from "./pq-crypto.ts";
import {
  RELAY_E2EE_V2_CAPABILITY,
  RELAY_STOCK_CAPABILITY,
  RELAY_E2EE_V2_MAX_DM_IMAGE_RAW_BYTES_PER_CHUNK,
  RelayE2eeV2Error,
  completeRelayServerHelloV2,
  createRelayClientHelloV2,
  decodeRelayV2InnerOwnerMessage,
  destroyRelayClientPendingState,
  encodeRelayV2InnerOwnerMessage,
  type RelayClientHandshakePendingState,
  type RelayE2eeV2ClientConfig,
  type RelayE2eeV2Session,
  type RelayE2eeV2SessionStats,
  type RelayV2InnerOwnerMessage,
} from "./relay-e2ee-v2.ts";

const SAFE_STREAM_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/u;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/u;
const MAX_CONCURRENT_INBOUND_STREAMS = 8;
const DEFAULT_COMMAND_TIMEOUT_MS = 15_000;
const DEFAULT_CHUNK_ACK_TIMEOUT_MS = 15_000;

/** Minimal WebSocket surface satisfied by Browser, Node 22+, Expo RN, and test doubles. */
export interface RelayWebSocketLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { readonly data: unknown }) => void): void;
  addEventListener(type: "close", listener: (event: { readonly code?: number; readonly reason?: string }) => void): void;
  addEventListener(type: "error", listener: (event: unknown) => void): void;
}

export interface RelayWebSocketFactoryContext {
  readonly lane: RelayLaneTarget["lane"];
  readonly deviceId?: string;
  readonly deviceGeneration?: number;
  readonly bindingId?: string;
  readonly bindingEpoch?: number;
  readonly stockControlKeyEpoch?: number;
  readonly workspaceId?: string;
  /**
   * When true, asks a Desktop transport factory to attempt ONLY the local Host Broker UDS
   * fast path (`owner.sock`) without opening a remote Cloud Relay WebSocket.
   */
  readonly localOnly?: boolean;
}

export type RelayWebSocketFactory = ((
  url: string,
  context?: RelayWebSocketFactoryContext,
) => RelayWebSocketLike) & {
  /** True when the factory supports direct local Host Broker UDS connections without a cloud ticket. */
  readonly supportsLocalBrokerDirect?: boolean;
};

export interface LocalBrokerDirectTarget {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly bindingId: string;
  readonly bindingEpoch: number;
}

export type RelayLaneTarget =
  | { readonly lane: "owner"; readonly bindingId: string; readonly deviceId?: undefined }
  | { readonly lane: "owner"; readonly deviceId: string; readonly bindingId?: undefined }
  | { readonly lane: "workspace_status"; readonly workspaceId: string };

export type RelayClientConnectionState =
  | "idle"
  | "connecting"
  | "authenticating"
  | "connected"
  | "reconnecting"
  | "closed"
  | "disposed";

export interface CommandAckResult {
  readonly ok: true;
  readonly commandId: string;
  readonly ack: Readonly<Record<string, unknown>>;
  readonly idempotent?: boolean;
}

export interface HelloAckMetadata {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly helloId?: string;
}

export interface HelloSentDetail {
  readonly helloId: string;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly sinceSeq: number;
}

export interface ProtocolDiagnosticEvent {
  readonly code: string;
  readonly message: string;
  readonly commandId?: string;
  readonly serverCode?: string;
}

export interface OwnerDmImageUploadResult {
  readonly uploadId: string;
  readonly mime: DmImageMime;
  readonly totalBytes: number;
  readonly sha256Total: string;
  readonly totalChunks: number;
}

export interface RelayClientStats {
  readonly state: RelayClientConnectionState;
  readonly reconnectAttempts: number;
  readonly droppedInvalidBeacons: number;
  readonly sentChunks: number;
  readonly ackedChunks: number;
  readonly peakUnackedChunks: number;
}

export interface RelaySessionClientOptions {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly relayUrl?: string;
  readonly target: RelayLaneTarget;
  readonly pinned: PinnedAccountContext;
  readonly expectedWorkspaceId?: string | null;
  readonly getAccessToken: (pinned: PinnedAccountContext) => Promise<string>;
  readonly fetchFn?: typeof globalThis.fetch;
  readonly webSocketFactory?: RelayWebSocketFactory;
  readonly localBrokerTarget?: LocalBrokerDirectTarget;
  readonly preferLocalDirect?: boolean;
  /**
   * When true, Electron main mints and injects `relay-auth` tickets strictly inside the main
   * process so zero Supabase access tokens or relay tickets ever cross IPC into the renderer.
   */
  readonly mainProcessAuth?: boolean;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly allowInsecureLoopbackForTests?: boolean;
  readonly authTimeoutMs?: number;
  readonly reauthIntervalMs?: number;
  readonly reauthJitterMs?: number;
  readonly commandTimeoutMs?: number;
  readonly chunkAckTimeoutMs?: number;
  readonly maxInboundReassemblyBytes?: number;
  readonly autoReconnect?: boolean;
  readonly reconnectOnFenced?: boolean;
  readonly reconnectBaseMs?: number;
  readonly reconnectMaxMs?: number;
  readonly sendHelloOnConnect?: boolean;
  readonly getHelloSinceSeq?: () => number;
  readonly nowMs?: () => number;
  readonly random?: () => number;
  readonly onStateChange?: (
    state: RelayClientConnectionState,
    detail?: { readonly code?: string; readonly closeCode?: number; readonly reason?: string },
  ) => void;
  readonly onHelloSent?: (detail: HelloSentDetail) => void;
  readonly onHelloAck?: (payload: Readonly<Record<string, unknown>>, meta: HelloAckMetadata) => void;
  readonly onThreadSnapshot?: (snapshot: ThreadSnapshot) => void;
  readonly onThreadDelta?: (delta: ThreadDelta) => void;
  readonly onOrchestrationShellFrame?: (frame: OrchestrationV2ShellWireFrame) => void;
  readonly onOrchestrationThreadFrame?: (frame: OrchestrationV2ThreadWireFrame) => void;
  readonly onOrchestrationCommandOutput?: (frame: OrchestrationV2CommandOutputWireFrame) => void;
  readonly onOrchestrationSchedulesFrame?: (frame: OrchestrationV2SchedulesWireFrame) => void;
  readonly onPendingRequestResolved?: (resolved: PendingRequestResolved) => void;
  readonly onWorkspaceBeacon?: (beacon: AgentStatusBeacon) => void;
  readonly onDeliveryError?: (error: {
    readonly error: string;
    readonly device_id?: string;
    readonly binding_id?: string;
  }) => void;
  readonly onFenced?: (detail: { readonly closeCode: number; readonly reason: string }) => void;
  readonly onProtocolDiagnostic?: (diagnostic: ProtocolDiagnosticEvent) => void;
  readonly onError?: (error: SessionClientError) => void;
  /**
   * Optional dark opt-in Relay E2EE v2 session configuration (Owner lane only).
   * When omitted, `RelaySessionClient` runs existing v1 framing with zero behavior change.
   */
  readonly relayE2eeV2?: RelayE2eeV2ClientConfig;
  readonly onStockMessage?: (kind: "stock_response" | "stock_event", payload: Record<string, unknown>) => void;
  readonly stockControlKeyEpoch?: number;
  readonly checkStockTicket?: (ticket: OwnerRelayTicketResponse) => boolean;
}

/**
 * Strict closed-schema validation for Workspace-lane `AgentStatusBeacon` frames (exact 6 keys,
 * 5-value `RunState` enum, positive `binding_epoch`, valid RFC3339 `updated_at`).
 */
export function validateAgentStatusBeacon(raw: unknown): AgentStatusBeacon | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const keys = Object.getOwnPropertyNames(obj);
  if (keys.length !== WORKSPACE_BEACON_ALLOWED_KEYS.length) return null;
  for (const key of keys) {
    if (!(WORKSPACE_BEACON_ALLOWED_KEYS as readonly string[]).includes(key)) return null;
  }
  if (obj.type !== "agent_status_beacon") return null;
  if (typeof obj.workspace_id !== "string" || obj.workspace_id.trim().length === 0) return null;
  if (typeof obj.principal_id !== "string" || obj.principal_id.trim().length === 0) return null;
  if (typeof obj.binding_epoch !== "number" || !Number.isSafeInteger(obj.binding_epoch) || obj.binding_epoch < 1) {
    return null;
  }
  if (!isRunState(obj.state)) return null;
  if (
    typeof obj.updated_at !== "string" ||
    !RFC3339_RE.test(obj.updated_at) ||
    Number.isNaN(Date.parse(obj.updated_at))
  ) {
    return null;
  }
  return {
    type: "agent_status_beacon",
    workspace_id: obj.workspace_id,
    principal_id: obj.principal_id,
    binding_epoch: obj.binding_epoch,
    state: obj.state,
    updated_at: obj.updated_at,
  };
}

/**
 * Explicit deployment mapping from API origin (`https://...`) to trusted Cloud Relay
 * WebSocket origin(s) (`wss://...`). A `relayUrl` override must match either the derived
 * deployment relay origin (`wss://<api.host>`) or an entry in this explicit mapping so a
 * freshly minted ES256 Viewer Ticket is never sent to an arbitrary third-party host.
 */
export const TRUSTED_DEPLOYMENT_RELAY_ORIGINS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  "https://api.commonswarm.com": Object.freeze(["wss://api.commonswarm.com"]),
});

export function deriveRelayUrlFromApiUrl(apiUrl: string, allowInsecureLoopbackForTests = false): string {
  let parsed: URL;
  try {
    parsed = new URL(apiUrl);
  } catch {
    throw new SessionClientError("invalid_relay_url", `Invalid apiUrl: ${apiUrl}`);
  }
  const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
  const protocol =
    parsed.protocol === "https:"
      ? "wss:"
      : allowInsecureLoopbackForTests && parsed.protocol === "http:" && isLoopback
        ? "ws:"
        : null;
  if (!protocol) {
    throw new SessionClientError(
      "invalid_relay_url",
      `Refused insecure relay origin derived from ${parsed.protocol}//${parsed.host}.`,
    );
  }
  return assertSafeRelayUrl(`${protocol}//${parsed.host}/relay/v1`, allowInsecureLoopbackForTests).toString();
}

export function assertSafeRelayUrl(rawUrl: string, allowInsecureLoopbackForTests = false): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SessionClientError("invalid_relay_url", `Malformed relay URL: ${rawUrl}`);
  }
  const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
  if (parsed.protocol !== "wss:" && !(allowInsecureLoopbackForTests && parsed.protocol === "ws:" && isLoopback)) {
    throw new SessionClientError(
      "invalid_relay_url",
      `Relay WebSocket URL must use wss:// (got ${parsed.protocol}//${parsed.hostname}).`,
    );
  }
  if (parsed.search.length > 0 || parsed.hash.length > 0) {
    throw new SessionClientError(
      "invalid_relay_url",
      "Relay WebSocket URL must not include query strings or hash fragments.",
    );
  }
  if (parsed.username || parsed.password) {
    throw new SessionClientError("invalid_relay_url", "Relay WebSocket URL must not include embedded credentials.");
  }
  if (parsed.pathname !== "/relay/v1") {
    throw new SessionClientError(
      "invalid_relay_url",
      `Relay WebSocket URL path must be /relay/v1 (got ${parsed.pathname}).`,
    );
  }
  return parsed;
}

/**
 * Validate a `relayUrl` override against the configured deployment `apiUrl`.
 * Rejects any off-origin WebSocket URL whose `${protocol}//${host}` does not match the
 * derived relay origin for `apiUrl` or an explicitly trusted deployment mapping (with
 * same-host loopback port overrides permitted only when both URLs are loopback and
 * `allowInsecureLoopbackForTests === true`).
 */
export function assertSafeRelayUrlForApiOrigin(
  rawRelayUrl: string,
  apiUrl: string,
  allowInsecureLoopbackForTests = false,
): URL {
  const apiOrigin = normalizeApiOrigin(apiUrl, allowInsecureLoopbackForTests);
  const apiParsed = new URL(apiOrigin);
  const relayParsed = assertSafeRelayUrl(rawRelayUrl, allowInsecureLoopbackForTests);
  const derivedParsed = new URL(deriveRelayUrlFromApiUrl(apiOrigin, allowInsecureLoopbackForTests));

  const relayOrigin = `${relayParsed.protocol}//${relayParsed.host}`;
  const derivedOrigin = `${derivedParsed.protocol}//${derivedParsed.host}`;
  if (relayOrigin === derivedOrigin) {
    return relayParsed;
  }

  const trustedOrigins = Object.prototype.hasOwnProperty.call(TRUSTED_DEPLOYMENT_RELAY_ORIGINS, apiOrigin)
    ? TRUSTED_DEPLOYMENT_RELAY_ORIGINS[apiOrigin]
    : undefined;
  if (trustedOrigins && trustedOrigins.includes(relayOrigin)) {
    return relayParsed;
  }

  const expectedLoopbackProtocol = apiParsed.protocol === "https:" ? "wss:" : "ws:";
  const isApiLoopback = apiParsed.hostname === "127.0.0.1" || apiParsed.hostname === "localhost";
  const sameLoopbackTestHost =
    allowInsecureLoopbackForTests &&
    isApiLoopback &&
    relayParsed.hostname === apiParsed.hostname &&
    relayParsed.protocol === expectedLoopbackProtocol;
  if (sameLoopbackTestHost) {
    return relayParsed;
  }

  throw new SessionClientError(
    "invalid_relay_url",
    `Refused off-origin relayUrl (${relayOrigin}) for apiUrl (${apiOrigin}).`,
  );
}

export function computeRelayReconnectDelayMs(
  attempt: number,
  baseMs = DEFAULT_RECONNECT_BASE_MS,
  maxMs = DEFAULT_RECONNECT_MAX_MS,
  random: () => number = Math.random,
): number {
  const exp = Math.min(maxMs, baseMs * Math.pow(2, Math.max(0, attempt - 1)));
  const jitter = 0.5 + Math.max(0, Math.min(1, random())) * 0.5;
  return Math.max(10, Math.round(exp * jitter));
}

function defaultWebSocketFactory(url: string): RelayWebSocketLike {
  if (typeof globalThis.WebSocket !== "function") {
    throw new SessionClientError("unavailable", "WebSocket global is unavailable; provide webSocketFactory.");
  }
  return new globalThis.WebSocket(url) as unknown as RelayWebSocketLike;
}

function normalizeApiOrigin(apiUrl: string, allowInsecureLoopbackForTests: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(apiUrl);
  } catch {
    throw new SessionClientError("invalid_request", `Malformed apiUrl: ${apiUrl}`);
  }
  const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
  if (parsed.protocol !== "https:" && !(allowInsecureLoopbackForTests && parsed.protocol === "http:" && isLoopback)) {
    throw new SessionClientError("invalid_request", `apiUrl must use https:// (got ${parsed.protocol}).`);
  }
  if (parsed.search.length > 0 || parsed.hash.length > 0 || parsed.username || parsed.password) {
    throw new SessionClientError("invalid_request", "apiUrl must not contain query strings, fragments, or credentials.");
  }
  return parsed.origin;
}

function parseRelayAuthError(status: number, body: Record<string, unknown> | null): SessionClientError {
  const serverErr = typeof body?.error === "string" ? body.error : null;
  if (status === 401) {
    return new SessionClientError("unauthenticated", serverErr ?? "Authentication required for relay ticket.", 401);
  }
  if (status === 403) {
    return new SessionClientError("forbidden", serverErr ?? "Forbidden for requested relay lane.", 403);
  }
  if (status === 404) {
    return new SessionClientError("not_found", serverErr ?? "Requested relay target was not found.", 404);
  }
  if (status === 503) {
    return new SessionClientError("unavailable", serverErr ?? "Relay authentication service unavailable.", 503);
  }
  if (status === 400) {
    return new SessionClientError("invalid_request", serverErr ?? "Invalid relay ticket request.", 400);
  }
  return new SessionClientError("unavailable", serverErr ?? `Relay ticket request failed with HTTP ${status}.`, status);
}

function validateTicketResponse(raw: unknown, target: RelayLaneTarget): RelayTicketResponse {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new SessionClientError("unavailable", "Malformed relay-auth response body.");
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.ticket !== "string" || obj.ticket.length === 0) {
    throw new SessionClientError("unavailable", "relay-auth response missing ticket.");
  }
  if (obj.role !== "viewer" || obj.lane !== target.lane) {
    throw new SessionClientError("unavailable", "relay-auth response role or lane mismatch.");
  }
  const expiresAt = typeof obj.expires_at === "string" ? obj.expires_at : new Date(Date.now() + 60_000).toISOString();
  const ttlSeconds =
    typeof obj.ttl_seconds === "number" && Number.isFinite(obj.ttl_seconds) && obj.ttl_seconds > 0
      ? obj.ttl_seconds
      : 60;

  if (target.lane === "owner") {
    if (
      typeof obj.device_id !== "string" ||
      typeof obj.device_generation !== "number" ||
      !Number.isSafeInteger(obj.device_generation) ||
      obj.device_generation < 1 ||
      typeof obj.binding_id !== "string" ||
      typeof obj.binding_epoch !== "number" ||
      !Number.isSafeInteger(obj.binding_epoch) ||
      obj.binding_epoch < 0 ||
      typeof obj.control_key_epoch !== "number" ||
      !Number.isSafeInteger(obj.control_key_epoch) ||
      obj.control_key_epoch < 1
    ) {
      throw new SessionClientError("unavailable", "relay-auth owner ticket response missing required binding claims.");
    }
    const resp: OwnerRelayTicketResponse = {
      ticket: obj.ticket,
      role: "viewer",
      lane: "owner",
      device_id: obj.device_id.toLowerCase(),
      device_generation: obj.device_generation,
      binding_id: obj.binding_id === "-" ? "-" : obj.binding_id.toLowerCase(),
      binding_epoch: obj.binding_epoch,
      control_key_epoch: obj.control_key_epoch,
      expires_at: expiresAt,
      ttl_seconds: ttlSeconds,
    };
    return resp;
  }

  if (typeof obj.workspace_id !== "string" || obj.workspace_id.trim().length === 0) {
    throw new SessionClientError("unavailable", "relay-auth workspace ticket response missing workspace_id.");
  }
  const resp: WorkspaceStatusRelayTicketResponse = {
    ticket: obj.ticket,
    role: "viewer",
    lane: "workspace_status",
    workspace_id: obj.workspace_id.toLowerCase(),
    expires_at: expiresAt,
    ttl_seconds: ttlSeconds,
  };
  return resp;
}

interface PendingCommandEntry {
  readonly commandId: string;
  readonly resolve: (result: CommandAckResult) => void;
  readonly reject: (err: SessionClientError) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

interface ActiveInboundChunkStream {
  readonly streamId: string;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly chunkTotal: number;
  readonly parts: Map<number, Uint8Array>;
  receivedBytes: number;
}

interface OutboundChunkWaiter {
  readonly chunkIndex: number;
  readonly resolve: () => void;
  readonly reject: (err: SessionClientError) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

export class RelaySessionClient {
  readonly relayUrl: string;
  readonly target: RelayLaneTarget;

  private readonly apiOrigin: string;
  private readonly anonKey: string;
  private readonly pinned: PinnedAccountContext;
  private readonly expectedWorkspaceId: string | null | undefined;
  private readonly getAccessToken: (pinned: PinnedAccountContext) => Promise<string>;
  private readonly fetchFn: typeof globalThis.fetch;
  private readonly webSocketFactory: RelayWebSocketFactory;
  private readonly localBrokerTarget: LocalBrokerDirectTarget | null;
  private readonly preferLocalDirect: boolean;
  private readonly mainProcessAuth: boolean;
  private readonly cryptoProvider: SessionCryptoProvider;
  private readonly authTimeoutMs: number;
  private readonly reauthIntervalMs: number;
  private readonly reauthJitterMs: number;
  private readonly commandTimeoutMs: number;
  private readonly chunkAckTimeoutMs: number;
  private readonly maxInboundReassemblyBytes: number;
  private readonly autoReconnect: boolean;
  private readonly reconnectOnFenced: boolean;
  private readonly reconnectBaseMs: number;
  private readonly reconnectMaxMs: number;
  private readonly sendHelloOnConnect: boolean;
  private readonly getHelloSinceSeq: (() => number) | undefined;
  private readonly nowMs: () => number;
  private readonly random: () => number;
  private readonly allowInsecureLoopbackForTests: boolean;
  private readonly relayE2eeV2: RelayE2eeV2ClientConfig | null;
  private readonly stockControlKeyEpoch: number;
  private readonly checkStockTicket: RelaySessionClientOptions["checkStockTicket"];
  private readonly callbacks: {
    [K in
    | "onStateChange"
    | "onHelloSent"
    | "onHelloAck"
    | "onThreadSnapshot"
    | "onThreadDelta"
    | "onOrchestrationShellFrame"
    | "onOrchestrationThreadFrame"
    | "onOrchestrationCommandOutput"
    | "onOrchestrationSchedulesFrame"
    | "onPendingRequestResolved"
    | "onWorkspaceBeacon"
    | "onDeliveryError"
    | "onFenced"
    | "onProtocolDiagnostic"
    | "onError"
    | "onStockMessage"]: RelaySessionClientOptions[K];
  };

  private state: RelayClientConnectionState = "idle";
  private disposed = false;
  private ws: RelayWebSocketLike | null = null;
  private activeTicket: RelayTicketResponse | null = null;
  private localDirectActive = false;
  private authTimer: ReturnType<typeof setTimeout> | null = null;
  private reauthTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pendingAuthResolve: (() => void) | null = null;
  private pendingAuthReject: ((err: SessionClientError) => void) | null = null;
  private reconnectAttempts = 0;
  private droppedInvalidBeacons = 0;
  private sentChunks = 0;
  private ackedChunks = 0;
  private peakUnackedChunks = 0;
  private activeAbortController: AbortController | null = null;

  private readonly pendingCommands = new Map<string, PendingCommandEntry>();
  private readonly inboundStreams = new Map<string, ActiveInboundChunkStream>();
  private readonly outboundChunkWaiters = new Map<string, Map<number, OutboundChunkWaiter>>();
  private v2PendingHandshake: RelayClientHandshakePendingState | null = null;
  private v2Session: RelayE2eeV2Session | null = null;
  private v2HandshakeTimer: ReturnType<typeof setTimeout> | null = null;
  private v2RekeyResolve: ((sessionId: string) => void) | null = null;
  private v2RekeyReject: ((err: SessionClientError) => void) | null = null;
  private readonly v2SeenServerRandoms = new Set<string>();
  private v2InboundChain: Promise<void> = Promise.resolve();
  private v2SendChain: Promise<void> = Promise.resolve();

  constructor(options: RelaySessionClientOptions) {
    const allowLoopback = options.allowInsecureLoopbackForTests === true;
    this.allowInsecureLoopbackForTests = allowLoopback;
    this.apiOrigin = normalizeApiOrigin(options.apiUrl, allowLoopback);
    this.anonKey = options.anonKey;
    this.relayUrl = options.relayUrl
      ? assertSafeRelayUrlForApiOrigin(options.relayUrl, this.apiOrigin, allowLoopback).toString()
      : deriveRelayUrlFromApiUrl(this.apiOrigin, allowLoopback);
    this.target = options.target;
    this.pinned = options.pinned;
    this.expectedWorkspaceId =
      options.expectedWorkspaceId !== undefined
        ? options.expectedWorkspaceId
        : options.target.lane === "workspace_status"
          ? options.target.workspaceId
          : options.pinned.workspaceId !== null
            ? options.pinned.workspaceId
            : undefined;
    this.getAccessToken = options.getAccessToken;
    this.fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);
    this.webSocketFactory = options.webSocketFactory ?? defaultWebSocketFactory;
    this.localBrokerTarget = options.localBrokerTarget
      ? Object.freeze({
          deviceId: options.localBrokerTarget.deviceId.toLowerCase(),
          deviceGeneration: options.localBrokerTarget.deviceGeneration,
          bindingId: options.localBrokerTarget.bindingId === "-" ? "-" : options.localBrokerTarget.bindingId.toLowerCase(),
          bindingEpoch: options.localBrokerTarget.bindingEpoch,
        })
      : null;
    this.preferLocalDirect =
      options.preferLocalDirect ?? this.webSocketFactory.supportsLocalBrokerDirect === true;
    this.mainProcessAuth = options.mainProcessAuth === true;
    this.cryptoProvider = options.cryptoProvider ?? webCryptoSessionProvider;
    this.authTimeoutMs = options.authTimeoutMs ?? UNAUTH_HANDSHAKE_TIMEOUT_MS;
    this.reauthIntervalMs = options.reauthIntervalMs ?? DEFAULT_REAUTH_INTERVAL_MS;
    this.reauthJitterMs = Math.max(0, options.reauthJitterMs ?? 0);
    this.commandTimeoutMs = options.commandTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS;
    this.chunkAckTimeoutMs = options.chunkAckTimeoutMs ?? DEFAULT_CHUNK_ACK_TIMEOUT_MS;
    this.maxInboundReassemblyBytes = options.maxInboundReassemblyBytes ?? MAX_INBOUND_REASSEMBLY_BYTES;
    this.autoReconnect = options.autoReconnect ?? true;
    this.reconnectOnFenced = options.reconnectOnFenced ?? true;
    this.reconnectBaseMs = options.reconnectBaseMs ?? DEFAULT_RECONNECT_BASE_MS;
    this.reconnectMaxMs = options.reconnectMaxMs ?? DEFAULT_RECONNECT_MAX_MS;
    this.sendHelloOnConnect = !options.onStockMessage &&
      (options.sendHelloOnConnect ?? (options.target.lane === "owner"));
    this.getHelloSinceSeq = options.getHelloSinceSeq;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.random = options.random ?? Math.random;
    this.relayE2eeV2 = options.target.lane === "owner" ? (options.relayE2eeV2 ?? null) : null;
    this.stockControlKeyEpoch = options.stockControlKeyEpoch ?? 1;
    this.checkStockTicket = options.checkStockTicket;
    this.callbacks = {
      onStateChange: options.onStateChange,
      onHelloSent: options.onHelloSent,
      onHelloAck: options.onHelloAck,
      onThreadSnapshot: options.onThreadSnapshot,
      onThreadDelta: options.onThreadDelta,
      onOrchestrationShellFrame: options.onOrchestrationShellFrame,
      onOrchestrationThreadFrame: options.onOrchestrationThreadFrame,
      onOrchestrationCommandOutput: options.onOrchestrationCommandOutput,
      onOrchestrationSchedulesFrame: options.onOrchestrationSchedulesFrame,
      onPendingRequestResolved: options.onPendingRequestResolved,
      onWorkspaceBeacon: options.onWorkspaceBeacon,
      onDeliveryError: options.onDeliveryError,
      onFenced: options.onFenced,
      onProtocolDiagnostic: options.onProtocolDiagnostic,
      onError: options.onError,
      onStockMessage: options.onStockMessage,
    };
  }

  getState(): RelayClientConnectionState {
    return this.state;
  }

  getActiveTicket(): RelayTicketResponse | null {
    return this.activeTicket;
  }

  getRelayE2eeV2SessionStats(): RelayE2eeV2SessionStats | null {
    return this.v2Session ? this.v2Session.getStats() : null;
  }

  private clearV2HandshakeTimer(): void {
    if (this.v2HandshakeTimer !== null) {
      clearTimeout(this.v2HandshakeTimer);
      this.v2HandshakeTimer = null;
    }
  }

  private clearV2Session(reason: string): void {
    this.clearV2HandshakeTimer();
    if (this.v2PendingHandshake) {
      destroyRelayClientPendingState(this.v2PendingHandshake);
      this.v2PendingHandshake = null;
    }
    if (this.v2Session) {
      this.v2Session.close(reason);
      this.v2Session = null;
    }
    this.v2SendChain = Promise.resolve();
    if (this.v2RekeyReject) {
      const rejectRekey = this.v2RekeyReject;
      this.v2RekeyResolve = null;
      this.v2RekeyReject = null;
      rejectRekey(new SessionClientError("transport_closed", `Relay E2EE v2 rekey aborted (${reason}).`));
    }
  }

  private assertV2LiveAuthority(): void {
    if (!this.isContextCurrent()) {
      throw new RelayE2eeV2Error("authority_rejected", "PinnedAccountContext is no longer current.", 4403);
    }
    if (this.relayE2eeV2?.checkLiveAuthority && !this.relayE2eeV2.checkLiveAuthority()) {
      throw new RelayE2eeV2Error("authority_rejected", "Live owner authority check failed.", 4403);
    }
    if (this.checkStockTicket && (this.activeTicket?.lane !== "owner" || !this.checkStockTicket(this.activeTicket))) {
      throw new RelayE2eeV2Error("authority_rejected", "The scoped relay ticket changed.", 4403);
    }
  }

  private closeWebSocketSafely(
    socket: RelayWebSocketLike,
    code?: number,
    reason?: string,
  ): void {
    const safeReason = typeof reason === "string" ? reason.slice(0, 120) : undefined;
    try {
      if (code !== undefined) {
        socket.close(code, safeReason);
      } else {
        socket.close();
      }
      return;
    } catch {
      // Browser WebSocket.close() throws InvalidAccessError for codes outside 1000 and 3000-4999
      // (notably 1008 and 1009). Always fall back so fail-closed errors never leave zombie sockets.
    }
    try {
      const fallbackCode = code === 1008 || code === 1009 ? 4408 : RELAY_CLOSE_NORMAL;
      socket.close(fallbackCode, safeReason);
      return;
    } catch {
      // ignore and fall through to parameterless close
    }
    try {
      socket.close();
    } catch {
      // ignore
    }
  }

  private failClosedV2(err: unknown, wsOverride?: RelayWebSocketLike | null): void {
    const closeCode = err instanceof RelayE2eeV2Error ? err.closeCode : 1008;
    const reason = err instanceof RelayE2eeV2Error ? err.code : "relay_e2ee_v2_failed";
    const message = err instanceof Error ? err.message : "Relay E2EE v2 session failed closed.";
    const clientCode =
      reason === "handshake_timeout"
        ? "auth_timeout"
        : reason === "authority_rejected" || reason === "pin_mismatch"
          ? "forbidden"
          : "auth_failed";
    const sessionErr = new SessionClientError(clientCode, message);
    this.clearV2Session(reason);
    const socket = wsOverride ?? this.ws;
    if (this.pendingAuthReject) {
      const rejectAuth = this.pendingAuthReject;
      this.pendingAuthResolve = null;
      this.pendingAuthReject = null;
      rejectAuth(sessionErr);
    } else {
      this.callbacks.onError?.(sessionErr);
    }
    if (socket) {
      if (this.ws === socket) {
        this.ws = null;
        this.clearTimers();
        this.activeTicket = null;
        this.localDirectActive = false;
        this.rejectPendingWork(sessionErr);
        this.setState("closed", { code: clientCode, closeCode, reason });
      }
      this.closeWebSocketSafely(socket, closeCode, reason);
    }
  }

  private async startV2Handshake(ws: RelayWebSocketLike): Promise<void> {
    const cfg = this.relayE2eeV2;
    const ticket = this.activeTicket;
    if (!cfg || !ticket || ticket.lane !== "owner" || this.ws !== ws) {
      return;
    }
    try {
      this.assertV2LiveAuthority();
      const pqProvider = cfg.pqProvider ?? webCryptoPqProvider;
      const { serializedJson, pendingState } = await createRelayClientHelloV2(
        {
          owner_user_id: this.pinned.userId,
          workspace_id: cfg.workspaceId,
          device_id: ticket.device_id,
          device_generation: ticket.device_generation,
          control_key_epoch: ticket.control_key_epoch,
          binding_id: ticket.binding_id,
          binding_epoch: ticket.binding_epoch,
          device_key_id: cfg.deviceKeyId,
          signer: cfg.ownerSigner,
          ...(cfg.limits ? { limits: cfg.limits } : {}),
          nowMs: this.nowMs(),
        },
        pqProvider,
      );
      if (this.ws !== ws || this.disposed) {
        destroyRelayClientPendingState(pendingState);
        return;
      }
      this.assertV2LiveAuthority();
      if (this.v2PendingHandshake) {
        destroyRelayClientPendingState(this.v2PendingHandshake);
      }
      this.v2PendingHandshake = pendingState;
      this.clearV2HandshakeTimer();
      this.v2HandshakeTimer = setTimeout(() => {
        if (this.ws === ws && this.v2PendingHandshake === pendingState && (!this.v2Session || !this.v2Session.isEstablished)) {
          this.failClosedV2(
            new RelayE2eeV2Error("handshake_timeout", "Relay E2EE v2 handshake exceeded 5-second deadline."),
            ws,
          );
        }
      }, pendingState.limits.handshakeTimeoutMs);
      ws.send(serializedJson);
    } catch (err) {
      this.failClosedV2(err, ws);
    }
  }

  /**
   * Establish a fresh Relay E2EE v2 session with new ephemeral X-Wing keys on the active socket
   * and recover state via a fresh encrypted snapshot (zero old-session ring replay).
   */
  async rekeyRelayE2eeV2Session(): Promise<string> {
    this.assertContextCurrent();
    if (!this.relayE2eeV2) {
      throw new SessionClientError("invalid_request", "Relay E2EE v2 is not enabled on this client.");
    }
    if (!this.ws || this.state !== "connected") {
      throw new SessionClientError("transport_closed", "Cannot rekey Relay E2EE v2 while disconnected.");
    }
    const ws = this.ws;
    this.clearV2Session("rekey_initiated");
    return new Promise<string>((resolve, reject) => {
      this.v2RekeyResolve = resolve;
      this.v2RekeyReject = reject;
      void this.startV2Handshake(ws);
    });
  }

  private sendV2EncryptedInner(inner: RelayV2InnerOwnerMessage): Promise<void> {
    const expectedSession = this.v2Session;
    const expectedWs = this.ws;
    const run = () => this.sendV2EncryptedInnerLocked(inner, expectedSession, expectedWs);
    const next = this.v2SendChain.then(run, run);
    this.v2SendChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private async sendV2EncryptedInnerLocked(
    inner: RelayV2InnerOwnerMessage,
    expectedSession: RelayE2eeV2Session | null,
    expectedWs: RelayWebSocketLike | null,
  ): Promise<void> {
    this.assertContextCurrent();
    if (!this.relayE2eeV2) {
      throw new SessionClientError("invalid_request", "Relay E2EE v2 is not enabled.");
    }
    if (
      !expectedWs ||
      !expectedSession ||
      this.ws !== expectedWs ||
      this.v2Session !== expectedSession ||
      this.state !== "connected" ||
      !expectedSession.isEstablished
    ) {
      throw new SessionClientError("transport_closed", "Relay E2EE v2 session is not established.");
    }
    const ws = expectedWs;
    const session = expectedSession;
    const plaintext = encodeRelayV2InnerOwnerMessage(inner);
    let records;
    try {
      records = await session.encryptApplicationPayload(plaintext, {
        beforeEncrypt: () => {
          if (this.ws !== ws || this.v2Session !== session || session.isClosed) {
            throw new SessionClientError("transport_closed", "Relay E2EE v2 session was replaced before encrypt.");
          }
          this.assertV2LiveAuthority();
        },
      });
    } catch (err) {
      if (this.ws !== ws || this.v2Session !== session) {
        throw new SessionClientError("transport_closed", "Relay E2EE v2 session was replaced before encrypt completed.");
      }
      if (err instanceof RelayE2eeV2Error && err.code === "rekey_required") {
        const stats = session.getStats();
        const reason = stats.rekeyReason ?? "session_age_exceeded";
        this.relayE2eeV2.onRekeyRequired?.({ sessionId: session.sessionId, reason });
        if (this.ws === ws && this.v2Session === session) {
          this.clearV2Session(`rekey_required:${reason}`);
        }
        throw new SessionClientError(
          "transport_closed",
          `Relay E2EE v2 session requires fresh rekey (${reason}).`,
        );
      }
      if (err instanceof RelayE2eeV2Error) {
        this.failClosedV2(err, ws);
        throw new SessionClientError(
          err.code === "oversize_frame" || err.code === "oversize_payload" || err.code === "oversize_chunk"
            ? "frame_too_large"
            : "forbidden",
          err.message,
        );
      }
      throw err;
    } finally {
      pqZeroBytes(plaintext);
    }

    this.assertContextCurrent();
    if (this.ws !== ws || this.v2Session !== session || session.isClosed) {
      throw new SessionClientError("transport_closed", "Relay E2EE v2 session closed before send.");
    }
    this.assertV2LiveAuthority();
    for (const rec of records) {
      ws.send(rec.serializedJson);
    }
  }

  async sendStockRequest(payload: Record<string, unknown>): Promise<void> {
    if (!this.callbacks.onStockMessage || this.localDirectActive ||
        this.activeTicket?.lane !== "owner" || this.activeTicket.binding_id === "-") {
      throw new SessionClientError("invalid_request", "Scoped stock requires a bound relay session.");
    }
    await this.sendV2EncryptedInner({ kind: "stock_request", payload });
  }

  getStats(): RelayClientStats {
    return {
      state: this.state,
      reconnectAttempts: this.reconnectAttempts,
      droppedInvalidBeacons: this.droppedInvalidBeacons,
      sentChunks: this.sentChunks,
      ackedChunks: this.ackedChunks,
      peakUnackedChunks: this.peakUnackedChunks,
    };
  }

  private setState(
    next: RelayClientConnectionState,
    detail?: { readonly code?: string; readonly closeCode?: number; readonly reason?: string },
  ): void {
    if (this.state === next && !detail) return;
    this.state = next;
    try {
      this.callbacks.onStateChange?.(next, detail);
    } catch {
      // Isolate listener errors from transport state transitions.
    }
  }

  private isContextCurrent(): boolean {
    if (this.disposed) return false;
    return this.pinned.isCurrent(this.expectedWorkspaceId);
  }

  /**
   * Synchronously verify `PinnedAccountContext` is still current; if stale, immediately tear down
   * the socket, timers, tickets, and pending calls and return `false`.
   */
  checkContextOrDispose(): boolean {
    if (this.disposed) return false;
    if (!this.pinned.isCurrent(this.expectedWorkspaceId)) {
      this.teardownImmediate("stale_context", "PinnedAccountContext is no longer current.");
      return false;
    }
    return true;
  }

  /**
   * Verify `PinnedAccountContext` is still current. If stale, immediately close socket,
   * cancel timers, wipe tickets, reject pending work, and throw `SessionClientError("stale_context")`.
   */
  assertContextCurrent(): void {
    if (!this.checkContextOrDispose()) {
      throw new SessionClientError("stale_context", "PinnedAccountContext is no longer current.");
    }
  }

  private clearTimers(): void {
    if (this.authTimer !== null) {
      clearTimeout(this.authTimer);
      this.authTimer = null;
    }
    if (this.reauthTimer !== null) {
      clearTimeout(this.reauthTimer);
      this.reauthTimer = null;
    }
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private rejectPendingWork(error: SessionClientError): void {
    if (this.pendingAuthReject) {
      const rejectAuth = this.pendingAuthReject;
      this.pendingAuthResolve = null;
      this.pendingAuthReject = null;
      rejectAuth(error);
    }
    for (const [id, entry] of this.pendingCommands) {
      clearTimeout(entry.timer);
      this.pendingCommands.delete(id);
      entry.reject(error);
    }
    for (const [streamId, waiters] of this.outboundChunkWaiters) {
      for (const waiter of waiters.values()) {
        clearTimeout(waiter.timer);
        waiter.reject(error);
      }
      this.outboundChunkWaiters.delete(streamId);
    }
    this.inboundStreams.clear();
  }

  private teardownImmediate(code: "stale_context" | "disposed", message: string): void {
    this.disposed = true;
    this.clearTimers();
    this.clearV2Session(code);
    this.activeAbortController?.abort();
    this.activeAbortController = null;
    this.activeTicket = null;
    const socket = this.ws;
    this.ws = null;
    if (socket) {
      try {
        socket.close(RELAY_CLOSE_NORMAL, code);
      } catch {
        // Ignore close errors during teardown.
      }
    }
    const err = new SessionClientError(code, message);
    this.rejectPendingWork(err);
    this.setState("disposed", { code });
  }

  dispose(): void {
    if (this.disposed) return;
    const code = this.pinned.isCurrent(this.expectedWorkspaceId) ? "disposed" : "stale_context";
    this.teardownImmediate(
      code,
      code === "stale_context" ? "PinnedAccountContext became stale." : "RelaySessionClient disposed.",
    );
  }

  /**
   * Cleanly disconnect the active socket and cancel pending reconnect/reauth timers without
   * permanently disposing the client, allowing a subsequent `connect()` call on demand.
   */
  disconnect(reason = "idle_disconnect"): void {
    if (this.disposed) return;
    this.clearTimers();
    this.clearV2Session(reason);
    this.activeAbortController?.abort();
    this.activeAbortController = null;
    this.activeTicket = null;
    const socket = this.ws;
    this.ws = null;
    if (socket) {
      try {
        socket.close(RELAY_CLOSE_NORMAL, reason);
      } catch {
        // Ignore close errors during idle disconnect.
      }
    }
    this.rejectPendingWork(new SessionClientError("transport_closed", `Relay socket disconnected (${reason}).`));
    this.setState("closed", { code: "transport_closed", closeCode: RELAY_CLOSE_NORMAL, reason });
  }

  /**
   * Mint a fresh 60-second ES256 Relay Ticket from `POST ${apiUrl}/functions/v1/relay-auth`.
   * Re-verifies `PinnedAccountContext` before and after async work; zero query strings; `cache: "no-store"`.
   */
  async mintRelayTicket(signal?: AbortSignal): Promise<RelayTicketResponse> {
    this.assertContextCurrent();

    const accessToken = await this.getAccessToken(this.pinned);
    this.assertContextCurrent();

    if (!accessToken || accessToken.trim().length === 0) {
      throw new SessionClientError("unauthenticated", "Missing access token for relay-auth.", 401);
    }

    const endpoint = `${this.apiOrigin}/functions/v1/relay-auth`;
    const parsedUrl = new URL(endpoint);
    if (parsedUrl.search.length > 0 || parsedUrl.hash.length > 0) {
      throw new SessionClientError("invalid_request", "relay-auth URL must not include query strings.");
    }

    const body =
      this.target.lane === "owner"
        ? this.target.bindingId !== undefined
          ? { lane: "owner", binding_id: this.target.bindingId }
          : { lane: "owner", device_id: this.target.deviceId }
        : { lane: "workspace_status", workspace_id: this.target.workspaceId };

    const abortController = new AbortController();
    this.activeAbortController = abortController;
    const onExternalAbort = () => abortController.abort();
    signal?.addEventListener("abort", onExternalAbort, { once: true });

    let response: Response;
    try {
      response = await this.fetchFn(endpoint, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          apikey: this.anonKey,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(body),
        cache: "no-store",
        signal: abortController.signal,
      });
    } catch (err) {
      this.assertContextCurrent();
      throw new SessionClientError(
        "network_error",
        err instanceof Error ? err.message : "Network error requesting relay ticket.",
      );
    } finally {
      signal?.removeEventListener("abort", onExternalAbort);
      if (this.activeAbortController === abortController) {
        this.activeAbortController = null;
      }
    }

    this.assertContextCurrent();

    let jsonBody: Record<string, unknown> | null = null;
    try {
      const parsed = (await response.json()) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        jsonBody = parsed as Record<string, unknown>;
      }
    } catch {
      jsonBody = null;
    }

    this.assertContextCurrent();

    if (!response.ok) {
      throw parseRelayAuthError(response.status, jsonBody);
    }

    return validateTicketResponse(jsonBody, this.target);
  }

  /**
   * Connect to the local Host Broker UDS fast path (when Desktop local-direct is available for
   * an Owner lane target, even if Cloud API ticket minting is unreachable), otherwise mint a
   * Cloud Relay ticket, open `cs-relay-v1`, and await `auth_ok`.
   */
  async connect(): Promise<RelayTicketResponse> {
    this.assertContextCurrent();
    if (this.state === "connected" && this.ws && this.activeTicket) {
      return this.activeTicket;
    }
    this.clearTimers();
    this.localDirectActive = false;
    this.setState("connecting");

    if (this.target.lane === "owner" && this.preferLocalDirect && this.localBrokerTarget) {
      const localTicket: OwnerRelayTicketResponse = {
        ticket: "local_broker_uds",
        role: "viewer",
        lane: "owner",
        device_id: this.localBrokerTarget.deviceId,
        device_generation: this.localBrokerTarget.deviceGeneration,
        binding_id: this.localBrokerTarget.bindingId,
        binding_epoch: this.localBrokerTarget.bindingEpoch,
        control_key_epoch: 1,
        expires_at: new Date(this.nowMs() + 60_000).toISOString(),
        ttl_seconds: 60,
      };
      this.activeTicket = localTicket;
      try {
        await this.openAndAuthenticateSocket(localTicket, { localOnly: true });
        this.localDirectActive = true;
        return localTicket;
      } catch (err) {
        this.localDirectActive = false;
        this.activeTicket = null;
        if (err instanceof SessionClientError && (err.code === "stale_context" || err.code === "disposed")) {
          throw err;
        }
        // Local Host Broker UDS is unavailable or targets another host; fall back to Cloud Relay.
        this.assertContextCurrent();
        this.setState("connecting");
      }
    }

    const ticketResponse: RelayTicketResponse = this.mainProcessAuth
      ? this.target.lane === "owner"
        ? {
            ticket: DESKTOP_MAIN_AUTH_SENTINEL,
            role: "viewer",
            lane: "owner",
            device_id: this.localBrokerTarget?.deviceId ?? this.target.deviceId ?? "",
            device_generation: this.localBrokerTarget?.deviceGeneration ?? 1,
            binding_id: this.localBrokerTarget?.bindingId ?? this.target.bindingId ?? "-",
            binding_epoch: this.localBrokerTarget?.bindingEpoch ?? (this.target.bindingId ? 1 : 0),
            control_key_epoch: this.stockControlKeyEpoch,
            expires_at: new Date(this.nowMs() + 60_000).toISOString(),
            ttl_seconds: 60,
          }
        : {
            ticket: DESKTOP_MAIN_AUTH_SENTINEL,
            role: "viewer",
            lane: "workspace_status",
            workspace_id: this.target.workspaceId.toLowerCase(),
            expires_at: new Date(this.nowMs() + 60_000).toISOString(),
            ttl_seconds: 60,
          }
      : await this.mintRelayTicket();
    this.assertContextCurrent();
    this.activeTicket = ticketResponse;

    await this.openAndAuthenticateSocket(ticketResponse);
    return ticketResponse;
  }

  private openAndAuthenticateSocket(
    ticketResponse: RelayTicketResponse,
    opts?: { readonly localOnly?: boolean },
  ): Promise<void> {
    this.assertContextCurrent();
    assertSafeRelayUrlForApiOrigin(this.relayUrl, this.apiOrigin, this.allowInsecureLoopbackForTests);
    const localOnly = opts?.localOnly === true;
    if (this.ws) {
      this.clearV2Session("replacing_socket");
      try {
        this.ws.close(RELAY_CLOSE_NORMAL, "replacing_socket");
      } catch {
        // ignore
      }
      this.ws = null;
    }

    const factoryContext: RelayWebSocketFactoryContext =
      ticketResponse.lane === "owner"
        ? {
            lane: "owner",
            deviceId: ticketResponse.device_id,
            deviceGeneration: ticketResponse.device_generation,
            bindingId: ticketResponse.binding_id,
            bindingEpoch: ticketResponse.binding_epoch,
            ...(this.mainProcessAuth && this.checkStockTicket
              ? { stockControlKeyEpoch: this.stockControlKeyEpoch } : {}),
            ...(localOnly ? { localOnly: true } : {}),
          }
        : {
            lane: "workspace_status",
            workspaceId: ticketResponse.workspace_id,
          };
    const ws = this.webSocketFactory(this.relayUrl, factoryContext);
    this.ws = ws;
    this.setState("authenticating");

    return new Promise<void>((resolve, reject) => {
      let settled = false;
      const resolveOnce = () => {
        if (settled) return;
        settled = true;
        this.pendingAuthResolve = null;
        this.pendingAuthReject = null;
        if (this.authTimer !== null) {
          clearTimeout(this.authTimer);
          this.authTimer = null;
        }
        resolve();
      };
      const rejectOnce = (err: SessionClientError) => {
        if (settled) return;
        settled = true;
        this.pendingAuthResolve = null;
        this.pendingAuthReject = null;
        if (this.authTimer !== null) {
          clearTimeout(this.authTimer);
          this.authTimer = null;
        }
        reject(err);
      };

      this.pendingAuthResolve = resolveOnce;
      this.pendingAuthReject = rejectOnce;

      this.authTimer = setTimeout(() => {
        if (this.ws === ws && !settled) {
          rejectOnce(new SessionClientError("auth_timeout", "Relay authentication handshake timed out after 5s."));
          try {
            ws.close(RELAY_CLOSE_AUTH_FAILED, "auth_timeout");
          } catch {
            // ignore
          }
        }
      }, this.authTimeoutMs);

      ws.addEventListener("open", () => {
        if (this.ws !== ws) {
          try {
            ws.close(RELAY_CLOSE_NORMAL, "superseded");
          } catch {
            // ignore
          }
          return;
        }
        if (!this.isContextCurrent()) {
          this.teardownImmediate("stale_context", "PinnedAccountContext became stale before auth frame send.");
          return;
        }
        const authFrame = JSON.stringify({
          type: "auth",
          protocol: RELAY_PROTOCOL,
          ticket: ticketResponse.ticket,
        });
        if (utf8ByteLength(authFrame) > MAX_FIRST_AUTH_FRAME_BYTES) {
          const err = new SessionClientError("frame_too_large", "First-frame auth exceeds 4 KiB ceiling.");
          this.closeWebSocketSafely(ws, 1009, "auth_frame_too_large");
          rejectOnce(err);
          return;
        }
        try {
          ws.send(authFrame);
        } catch (err) {
          rejectOnce(
            new SessionClientError(
              "network_error",
              err instanceof Error ? err.message : "Failed to send relay auth frame.",
            ),
          );
        }
      });

      ws.addEventListener("message", (event) => {
        if (this.ws !== ws) return;
        if (!this.isContextCurrent()) {
          this.teardownImmediate("stale_context", "PinnedAccountContext became stale while receiving relay frame.");
          return;
        }
        this.handleRawMessage(event.data);
      });

      ws.addEventListener("close", (event) => {
        if (this.ws !== ws) return;
        this.ws = null;
        this.clearTimers();
        this.clearV2Session("transport_closed");
        this.activeTicket = null;
        this.localDirectActive = false;
        const closeCode = typeof event.code === "number" ? event.code : 1006;
        const reason = typeof event.reason === "string" ? event.reason : "";

        if (this.disposed) {
          rejectOnce(new SessionClientError("disposed", "Relay socket closed during disposal."));
          return;
        }
        if (!this.isContextCurrent()) {
          this.teardownImmediate("stale_context", "PinnedAccountContext became stale on socket close.");
          return;
        }

        const closeErrorCode =
          closeCode === RELAY_CLOSE_FORBIDDEN
            ? "forbidden"
            : closeCode === RELAY_CLOSE_FENCED
              ? "fenced"
              : closeCode === RELAY_CLOSE_AUTH_FAILED
                ? "auth_failed"
                : "transport_closed";
        const closeErr = new SessionClientError(
          closeErrorCode,
          `Relay closed (${closeCode}${reason ? `: ${reason}` : ""}).`,
        );

        if (!settled) {
          rejectOnce(closeErr);
          if (localOnly) {
            // Silent local-direct probe failure: caller falls back to Cloud Relay without error/reconnect side effects.
            return;
          }
        }
        this.rejectPendingWork(closeErr);

        if (closeCode === RELAY_CLOSE_FORBIDDEN) {
          this.setState("closed", { code: "forbidden", closeCode, reason });
          this.callbacks.onError?.(closeErr);
          return;
        }

        if (closeCode === RELAY_CLOSE_FENCED) {
          this.callbacks.onFenced?.({ closeCode, reason });
          if (!this.autoReconnect || !this.reconnectOnFenced) {
            this.setState("closed", { code: "fenced", closeCode, reason });
            return;
          }
          this.scheduleReconnect(closeCode, reason);
          return;
        }

        if (this.autoReconnect && closeCode !== RELAY_CLOSE_NORMAL) {
          this.scheduleReconnect(closeCode, reason);
        } else {
          this.setState("closed", { code: closeErrorCode, closeCode, reason });
        }
      });

      ws.addEventListener("error", () => {
        if (this.ws !== ws) return;
        const err = new SessionClientError("network_error", "Relay WebSocket transport error.");
        if (!settled) {
          rejectOnce(err);
          if (localOnly) {
            return;
          }
        }
        this.callbacks.onError?.(err);
      });
    });
  }

  private scheduleReauth(): void {
    if (this.reauthTimer !== null) {
      clearTimeout(this.reauthTimer);
      this.reauthTimer = null;
    }
    if (this.disposed || this.reauthIntervalMs <= 0) return;
    const clampedRandom = Math.max(0, Math.min(1, this.random()));
    const jitterOffsetMs =
      this.reauthJitterMs > 0 ? Math.round(clampedRandom * Math.min(this.reauthJitterMs, this.reauthIntervalMs * 0.5)) : 0;
    const delayMs = Math.max(10, this.reauthIntervalMs - jitterOffsetMs);
    this.reauthTimer = setTimeout(() => {
      void this.reauthNow().catch((err) => {
        if (err instanceof SessionClientError) {
          this.callbacks.onError?.(err);
        }
      });
    }, delayMs);
  }

  /**
   * Immediately mint a fresh Relay Ticket under live `PinnedAccountContext` and send
   * `{ type: "reauth", ticket }` over the active connection.
   */
  async reauthNow(): Promise<RelayTicketResponse> {
    this.assertContextCurrent();
    if (!this.ws || this.state !== "connected") {
      throw new SessionClientError("transport_closed", "Cannot reauth when relay socket is not connected.");
    }
    const ws = this.ws;
    if (this.localDirectActive && this.activeTicket && this.activeTicket.lane === "owner") {
      const refreshedLocal: OwnerRelayTicketResponse = {
        ...this.activeTicket,
        expires_at: new Date(this.nowMs() + 60_000).toISOString(),
      };
      const reauthFrame = JSON.stringify({
        type: "reauth",
        ticket: refreshedLocal.ticket,
      });
      this.activeTicket = refreshedLocal;
      ws.send(reauthFrame);
      this.scheduleReauth();
      return refreshedLocal;
    }
    if (this.mainProcessAuth && this.activeTicket) {
      const refreshedMainAuth: RelayTicketResponse = {
        ...this.activeTicket,
        ticket: DESKTOP_MAIN_AUTH_SENTINEL,
        expires_at: new Date(this.nowMs() + 60_000).toISOString(),
      };
      const reauthFrame = JSON.stringify({
        type: "reauth",
        ticket: DESKTOP_MAIN_AUTH_SENTINEL,
      });
      this.activeTicket = refreshedMainAuth;
      ws.send(reauthFrame);
      this.scheduleReauth();
      return refreshedMainAuth;
    }
    let freshTicket: RelayTicketResponse;
    try {
      freshTicket = await this.mintRelayTicket();
    } catch (err) {
      if (
        err instanceof SessionClientError &&
        (err.code === "unauthenticated" || err.code === "forbidden" || err.code === "not_found")
      ) {
        this.clearTimers();
        this.activeTicket = null;
        if (this.ws === ws) {
          this.ws = null;
          try {
            ws.close(err.code === "forbidden" ? RELAY_CLOSE_FORBIDDEN : RELAY_CLOSE_AUTH_FAILED, err.code);
          } catch {
            // ignore
          }
        }
        this.setState("closed", { code: err.code });
      }
      throw err;
    }

    this.assertContextCurrent();
    if (this.ws !== ws || this.state !== "connected") {
      throw new SessionClientError("transport_closed", "Relay socket closed during ticket renewal.");
    }

    if (this.checkStockTicket && (freshTicket.lane !== "owner" || !this.checkStockTicket(freshTicket))) {
      this.failClosedV2(new RelayE2eeV2Error("authority_rejected", "The scoped relay ticket changed.", 4403), ws);
      throw new SessionClientError("forbidden", "The scoped relay ticket changed.");
    }
    const reauthFrame = JSON.stringify({
      type: "reauth",
      ticket: freshTicket.ticket,
    });
    if (utf8ByteLength(reauthFrame) > MAX_WS_FRAME_BYTES) {
      throw new SessionClientError("frame_too_large", "Reauth frame exceeds 64 KiB cap.");
    }
    this.activeTicket = freshTicket;
    ws.send(reauthFrame);
    this.scheduleReauth();
    return freshTicket;
  }

  private scheduleReconnect(closeCode?: number, reason?: string): void {
    if (this.disposed || !this.autoReconnect) return;
    if (!this.isContextCurrent()) {
      this.teardownImmediate("stale_context", "PinnedAccountContext became stale before reconnect.");
      return;
    }
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.reconnectAttempts += 1;
    const delayMs = computeRelayReconnectDelayMs(
      this.reconnectAttempts,
      this.reconnectBaseMs,
      this.reconnectMaxMs,
      this.random,
    );
    this.setState("reconnecting", { ...(closeCode === undefined ? {} : { closeCode }), ...(reason === undefined ? {} : { reason }) });
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.disposed) return;
      if (!this.isContextCurrent()) {
        this.teardownImmediate("stale_context", "PinnedAccountContext became stale during reconnect backoff.");
        return;
      }
      void this.connect().catch((err) => {
        if (this.disposed) return;
        if (err instanceof SessionClientError) {
          this.callbacks.onError?.(err);
          if (
            err.code === "stale_context" ||
            err.code === "forbidden" ||
            err.code === "not_found" ||
            err.code === "unauthenticated"
          ) {
            this.setState("closed", { code: err.code });
            return;
          }
        }
        this.scheduleReconnect();
      });
    }, delayMs);
  }

  private sendRawFrame(frameObj: Record<string, unknown>): void {
    this.assertContextCurrent();
    if (!this.ws || this.state !== "connected") {
      throw new SessionClientError("transport_closed", "Relay WebSocket is not connected.");
    }
    const serialized = JSON.stringify(frameObj);
    if (utf8ByteLength(serialized) > MAX_WS_FRAME_BYTES) {
      throw new SessionClientError(
        "frame_too_large",
        `Outbound frame exceeds hard ${MAX_WS_FRAME_BYTES}-byte WebSocket frame limit.`,
      );
    }
    this.ws.send(serialized);
  }

  /**
   * Send a binding-scoped or device-scoped `hello` carrying a fresh correlated `hello_id` plus
   * `(binding_id, binding_epoch, since_seq)` (and optional `thread_id` / `request_snapshot`)
   * to elicit live host evidence (`hello_ack` / shell or thread snapshot) or resynchronize.
   */
  sendHello(
    sinceSeq?: number,
    opts?: { readonly threadId?: string; readonly requestSnapshot?: boolean },
  ): string | null {
    this.assertContextCurrent();
    if (this.target.lane !== "owner" || !this.activeTicket || this.activeTicket.lane !== "owner") {
      return null;
    }
    if (!this.ws || this.state !== "connected") {
      throw new SessionClientError("transport_closed", "Relay WebSocket is not connected.");
    }
    const rawSeq = sinceSeq !== undefined ? sinceSeq : (this.getHelloSinceSeq?.() ?? 0);
    const resolvedSinceSeq = Number.isSafeInteger(rawSeq) && rawSeq >= 0 ? rawSeq : 0;
    const helloId = this.cryptoProvider.randomUuid();
    this.callbacks.onHelloSent?.({
      helloId,
      bindingId: this.activeTicket.binding_id,
      bindingEpoch: this.activeTicket.binding_epoch,
      sinceSeq: resolvedSinceSeq,
    });
    if (this.relayE2eeV2) {
      const ticket = this.activeTicket;
      void this.sendV2EncryptedInner({
        kind: "hello",
        binding_id: ticket.binding_id,
        binding_epoch: ticket.binding_epoch,
        since_seq: resolvedSinceSeq,
        request_snapshot: opts?.requestSnapshot ?? true,
        hello_id: helloId,
        ...(opts?.threadId ? { thread_id: opts.threadId } : {}),
      }).catch((err) => {
        if (err instanceof SessionClientError) {
          this.callbacks.onError?.(err);
        }
      });
      return helloId;
    }
    this.sendRawFrame({
      type: "hello",
      lane: "owner",
      device_id: this.activeTicket.device_id,
      device_generation: this.activeTicket.device_generation,
      binding_id: this.activeTicket.binding_id,
      binding_epoch: this.activeTicket.binding_epoch,
      seq: resolvedSinceSeq,
      hello_id: helloId,
      request_id: helloId,
      payload: {
        binding_id: this.activeTicket.binding_id,
        binding_epoch: this.activeTicket.binding_epoch,
        since_seq: resolvedSinceSeq,
        hello_id: helloId,
        request_id: helloId,
        ...(opts?.threadId ? { thread_id: opts.threadId } : {}),
        ...(opts?.requestSnapshot ? { request_snapshot: true } : {}),
      },
    });
    return helloId;
  }

  private sendHelloFrame(): void {
    this.sendHello();
  }

  private sendChunkAck(streamId: string, chunkIndex: number): void {
    if (!this.activeTicket || this.activeTicket.lane !== "owner") return;
    if (!this.ws || this.state !== "connected" || !this.isContextCurrent()) return;
    this.sendRawFrame({
      type: "ChunkAck",
      lane: "owner",
      device_id: this.activeTicket.device_id,
      device_generation: this.activeTicket.device_generation,
      binding_id: this.activeTicket.binding_id,
      binding_epoch: this.activeTicket.binding_epoch,
      payload: {
        stream_id: streamId,
        chunk_index: chunkIndex,
      },
    });
  }

  /**
   * Send a cryptographically signed `OwnerCommand` over the Owner lane and await `CommandAck`.
   */
  async sendOwnerCommand(
    signedEnvelope: OutgoingOwnerCommand | OwnerCommandV2Carrier,
    options?: { readonly timeoutMs?: number },
  ): Promise<CommandAckResult> {
    this.assertContextCurrent();
    if (this.target.lane !== "owner" || !this.activeTicket || this.activeTicket.lane !== "owner") {
      throw new SessionClientError("forbidden", "OwnerCommand is permitted only on an authenticated owner lane.");
    }
    if (!this.ws || this.state !== "connected") {
      throw new SessionClientError("transport_closed", "Cannot send OwnerCommand while relay is disconnected.");
    }

    const signInDesktop = "signInDesktop" in signedEnvelope;
    if (signInDesktop && !this.localDirectActive) {
      throw new SessionClientError("forbidden", "The installation key requires a direct local host connection.");
    }
    const commandId = signedEnvelope.command_id;
    const timeoutMs = options?.timeoutMs ?? this.commandTimeoutMs;

    if (this.relayE2eeV2) {
      return new Promise<CommandAckResult>((resolve, reject) => {
        const timer = setTimeout(() => {
          if (this.pendingCommands.delete(commandId)) {
            reject(new SessionClientError("command_timeout", `OwnerCommand "${commandId}" timed out.`));
          }
        }, timeoutMs);

        this.pendingCommands.set(commandId, {
          commandId,
          resolve,
          reject,
          timer,
        });

        void this.sendV2EncryptedInner({
          kind: "owner_command",
          envelope: signedEnvelope as unknown as Record<string, unknown>,
          ...(signInDesktop ? { desktop_owner_command: true } : {}),
        }).catch((err) => {
          if (this.pendingCommands.delete(commandId)) {
            clearTimeout(timer);
            reject(
              err instanceof SessionClientError
                ? err
                : new SessionClientError("network_error", err instanceof Error ? err.message : "Failed to send encrypted command."),
            );
          }
        });
      });
    }

    const frame = {
      type: signInDesktop ? "DesktopOwnerCommand" : "OwnerCommand",
      lane: "owner",
      device_id: signedEnvelope.device_id,
      device_generation: signedEnvelope.device_generation,
      binding_id: signedEnvelope.binding_id,
      binding_epoch: signedEnvelope.binding_epoch,
      payload: signedEnvelope,
    };
    const serialized = JSON.stringify(frame);
    if (utf8ByteLength(serialized) > MAX_WS_FRAME_BYTES) {
      throw new SessionClientError("frame_too_large", "Signed OwnerCommand exceeds 64 KiB WebSocket frame cap.");
    }

    return new Promise<CommandAckResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pendingCommands.delete(commandId)) {
          reject(new SessionClientError("command_timeout", `OwnerCommand "${commandId}" timed out.`));
        }
      }, timeoutMs);

      this.pendingCommands.set(commandId, {
        commandId,
        resolve,
        reject,
        timer,
      });

      try {
        this.assertContextCurrent();
        this.ws!.send(serialized);
      } catch (err) {
        clearTimeout(timer);
        this.pendingCommands.delete(commandId);
        reject(
          err instanceof SessionClientError
            ? err
            : new SessionClientError("network_error", err instanceof Error ? err.message : "Failed to send command."),
        );
      }
    });
  }

  /**
   * Upload an Owner DM image (`<= 10 MiB`, magic-byte verified `PNG|JPEG|WebP|GIF`) directly to
   * host private storage via signed `attachment.upload.init` followed by `<= 48 KiB` base64
   * `ChunkFrame` packets under a strict `<= 4` unacked chunk sliding window.
   */
  async uploadOwnerDmImage(params: {
    readonly bytes: Uint8Array;
    readonly uploadId?: string;
    readonly fileName?: string;
    readonly signInitCommand: (
      payload: Readonly<{
        readonly upload_id: string;
        readonly mime: DmImageMime;
        readonly total_bytes: number;
        readonly sha256_total: string;
        readonly file_name?: string;
      }>,
    ) => Promise<OutgoingOwnerCommand | OwnerCommandV2Carrier>;
    readonly chunkAckTimeoutMs?: number;
  }): Promise<OwnerDmImageUploadResult> {
    this.assertContextCurrent();
    if (this.target.lane !== "owner" || !this.activeTicket || this.activeTicket.lane !== "owner") {
      throw new SessionClientError("forbidden", "Owner DM image upload requires an authenticated owner lane.");
    }
    if (params.bytes.byteLength <= 0 || params.bytes.byteLength > MAX_DM_IMAGE_BYTES) {
      throw new SessionClientError(
        "dm_image_too_large",
        `Owner DM image (${params.bytes.byteLength} bytes) exceeds 10 MiB limit.`,
        413,
      );
    }
    const detectedMime = detectImageMimeFromMagicBytes(params.bytes);
    if (!detectedMime || !ALLOWED_DM_IMAGE_MIMES.has(detectedMime)) {
      throw new SessionClientError(
        "invalid_dm_image_mime",
        "Owner DM image failed magic-byte validation (allowed: PNG, JPEG, WebP, GIF).",
        400,
      );
    }

    const sha256Total = await sha256Hex(params.bytes, this.cryptoProvider);
    this.assertContextCurrent();
    const uploadId = params.uploadId ?? this.cryptoProvider.randomUuid();

    const initPayload = {
      upload_id: uploadId,
      mime: detectedMime,
      total_bytes: params.bytes.byteLength,
      sha256_total: sha256Total,
      ...(params.fileName ? { file_name: params.fileName } : {}),
    };
    const signedInit = await params.signInitCommand(initPayload);
    this.assertContextCurrent();
    await this.sendOwnerCommand(signedInit);
    this.assertContextCurrent();

    const ticket = this.activeTicket;
    if (!ticket || ticket.lane !== "owner" || !this.ws || this.state !== "connected") {
      throw new SessionClientError("transport_closed", "Relay closed before image chunk streaming began.");
    }

    const rawChunkCap = this.relayE2eeV2
      ? RELAY_E2EE_V2_MAX_DM_IMAGE_RAW_BYTES_PER_CHUNK
      : MAX_RAW_BYTES_PER_DM_IMAGE_CHUNK;
    const totalChunks = Math.max(1, Math.ceil(params.bytes.byteLength / rawChunkCap));
    const ackTimeoutMs = params.chunkAckTimeoutMs ?? this.chunkAckTimeoutMs;
    const waiters = new Map<number, OutboundChunkWaiter>();
    this.outboundChunkWaiters.set(uploadId, waiters);

    let nextIndex = 0;
    let ackedCount = 0;
    let abortedError: SessionClientError | null = null;

    try {
      await new Promise<void>((resolveAll, rejectAll) => {
        const failAll = (err: SessionClientError) => {
          if (abortedError) return;
          abortedError = err;
          for (const w of waiters.values()) {
            clearTimeout(w.timer);
          }
          waiters.clear();
          this.outboundChunkWaiters.delete(uploadId);
          rejectAll(err);
        };

        const pump = () => {
          if (abortedError) return;
          if (ackedCount >= totalChunks) {
            this.outboundChunkWaiters.delete(uploadId);
            resolveAll();
            return;
          }

          while (nextIndex < totalChunks && waiters.size < MAX_UNACKED_CHUNKS) {
            if (!this.isContextCurrent()) {
              this.teardownImmediate("stale_context", "PinnedAccountContext became stale during image upload.");
              failAll(new SessionClientError("stale_context", "PinnedAccountContext became stale during image upload."));
              return;
            }
            if (!this.ws || this.state !== "connected") {
              failAll(new SessionClientError("transport_closed", "Relay disconnected during image upload."));
              return;
            }

            const chunkIndex = nextIndex;
            nextIndex += 1;
            const start = chunkIndex * rawChunkCap;
            const end = Math.min(params.bytes.byteLength, start + rawChunkCap);
            const slice = params.bytes.subarray(start, end);
            const payloadBase64 = encodeBase64(slice);

            const timer = setTimeout(() => {
              waiters.delete(chunkIndex);
              failAll(
                new SessionClientError("command_timeout", `ChunkAck timed out for stream ${uploadId}#${chunkIndex}.`),
              );
            }, ackTimeoutMs);

            waiters.set(chunkIndex, {
              chunkIndex,
              resolve: () => {
                clearTimeout(timer);
                waiters.delete(chunkIndex);
                ackedCount += 1;
                this.ackedChunks += 1;
                pump();
              },
              reject: (err) => {
                clearTimeout(timer);
                waiters.delete(chunkIndex);
                failAll(err);
              },
              timer,
            });

            if (waiters.size > this.peakUnackedChunks) {
              this.peakUnackedChunks = waiters.size;
            }

            if (this.relayE2eeV2) {
              this.sentChunks += 1;
              void this.sendV2EncryptedInner({
                kind: "dm_image_chunk",
                request_id: uploadId,
                chunk: {
                  type: "chunk_frame",
                  chunk_id: uploadId,
                  binding_id: ticket.binding_id,
                  binding_epoch: ticket.binding_epoch,
                  payload_kind: "dm_image_upload",
                  chunk_index: chunkIndex,
                  total_chunks: totalChunks,
                  total_bytes: params.bytes.byteLength,
                  total_sha256: sha256Total,
                  data_base64: payloadBase64,
                },
              }).catch((err) => {
                failAll(
                  err instanceof SessionClientError
                    ? err
                    : new SessionClientError(
                        "network_error",
                        err instanceof Error ? err.message : "Failed to send encrypted upload chunk.",
                      ),
                );
              });
              continue;
            }

            const dmImageChunk = {
              type: "dm_image_chunk" as const,
              upload_id: uploadId,
              stream_id: uploadId,
              binding_id: ticket.binding_id,
              binding_epoch: ticket.binding_epoch,
              chunk_index: chunkIndex,
              total_chunks: totalChunks,
              total_bytes: params.bytes.byteLength,
              total_sha256: sha256Total,
              payload_b64: payloadBase64,
            };
            const serializedChunkPayload = JSON.stringify(dmImageChunk);
            if (utf8ByteLength(serializedChunkPayload) > MAX_LOGICAL_CHUNK_BYTES) {
              failAll(
                new SessionClientError("chunk_limit_exceeded", "Encoded dm_image_chunk exceeds 48 KiB ceiling."),
              );
              return;
            }

            const frame = {
              type: "ChunkFrame",
              lane: "owner",
              device_id: ticket.device_id,
              device_generation: ticket.device_generation,
              binding_id: ticket.binding_id,
              binding_epoch: ticket.binding_epoch,
              stream_id: uploadId,
              chunk_index: chunkIndex,
              chunk_total: totalChunks,
              encoding: "dm_image_chunk",
              payload: serializedChunkPayload,
            };
            const serialized = JSON.stringify(frame);
            if (utf8ByteLength(serialized) > MAX_WS_FRAME_BYTES) {
              failAll(new SessionClientError("frame_too_large", "ChunkFrame exceeds 64 KiB WebSocket frame cap."));
              return;
            }

            try {
              this.ws.send(serialized);
              this.sentChunks += 1;
            } catch (err) {
              failAll(
                new SessionClientError(
                  "network_error",
                  err instanceof Error ? err.message : "Failed to send upload ChunkFrame.",
                ),
              );
              return;
            }
          }
        };

        pump();
      });
    } finally {
      const leftover = this.outboundChunkWaiters.get(uploadId);
      if (leftover) {
        for (const w of leftover.values()) clearTimeout(w.timer);
        this.outboundChunkWaiters.delete(uploadId);
      }
    }

    return {
      uploadId,
      mime: detectedMime,
      totalBytes: params.bytes.byteLength,
      sha256Total,
      totalChunks,
    };
  }

  /* ---------------- Inbound Frame Handling ---------------- */

  private handleRawMessage(rawData: unknown): void {
    let text: string;
    if (typeof rawData === "string") {
      text = rawData;
    } else if (rawData instanceof Uint8Array) {
      try {
        text = utf8Decode(rawData);
      } catch {
        return;
      }
    } else if (rawData instanceof ArrayBuffer) {
      try {
        text = utf8Decode(new Uint8Array(rawData));
      } catch {
        return;
      }
    } else {
      return;
    }

    if (utf8ByteLength(text) > MAX_WS_FRAME_BYTES) {
      const err = new SessionClientError("frame_too_large", "Inbound relay frame exceeded 64 KiB cap.");
      this.callbacks.onError?.(err);
      if (this.ws) this.closeWebSocketSafely(this.ws, 1009, "frame_too_large");
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
    const msg = parsed as Record<string, unknown>;
    const type = msg.type;
    if (typeof type !== "string") return;

    if (type === "auth_ok") {
      if (this.state === "authenticating") {
        if (this.relayE2eeV2 && this.target.lane === "owner") {
          if (
            (Array.isArray(msg.capabilities) && !msg.capabilities.includes(RELAY_E2EE_V2_CAPABILITY)) ||
            (this.callbacks.onStockMessage &&
              (!Array.isArray(msg.capabilities) || !msg.capabilities.includes(RELAY_STOCK_CAPABILITY)))
          ) {
            this.failClosedV2(
              new RelayE2eeV2Error(
                "protocol_downgrade_refused",
                "Relay does not advertise relay_e2ee_v2 capability; refusing plaintext downgrade.",
              ),
              this.ws,
            );
            return;
          }
          if (this.ws) {
            void this.startV2Handshake(this.ws);
          }
          return;
        }
        this.reconnectAttempts = 0;
        this.setState("connected");
        this.scheduleReauth();
        if (this.sendHelloOnConnect && this.target.lane === "owner") {
          try {
            this.sendHelloFrame();
          } catch {
            // Best-effort hello after auth_ok.
          }
        }
        this.pendingAuthResolve?.();
      }
      return;
    }

    if (type === "reauth_ok" || type === "pong" || type === "ping") {
      return;
    }

    if (type === "error") {
      const code = typeof msg.code === "string" ? msg.code : "relay_error";
      const err = new SessionClientError(
        code === "forbidden" ? "forbidden" : "command_rejected",
        `Relay error: ${code}`,
      );
      if (this.state === "authenticating" && this.pendingAuthReject) {
        this.clearV2Session(`relay_error:${code}`);
        this.pendingAuthReject(new SessionClientError("auth_failed", `Relay auth error: ${code}`));
      } else {
        this.callbacks.onError?.(err);
      }
      return;
    }

    if (this.target.lane === "workspace_status") {
      if (type === "agent_status_beacon") {
        const beacon = validateAgentStatusBeacon(msg);
        if (!beacon || beacon.workspace_id.toLowerCase() !== this.target.workspaceId.toLowerCase()) {
          this.droppedInvalidBeacons += 1;
          return;
        }
        this.callbacks.onWorkspaceBeacon?.(beacon);
      } else {
        this.droppedInvalidBeacons += 1;
      }
      return;
    }

    // Owner lane frames below.
    if (type === "delivery_error") {
      const errKind = typeof msg.error === "string" ? msg.error : "host_offline";
      this.callbacks.onDeliveryError?.({
        error: errKind,
        ...(typeof msg.device_id === "string" ? { device_id: msg.device_id } : {}),
        ...(typeof msg.binding_id === "string" ? { binding_id: msg.binding_id } : {}),
      });
      const mappedCode = errKind === "binding_offline" ? "binding_offline" : "host_offline";
      const deliveryErr = new SessionClientError(mappedCode, `Relay delivery failed: ${errKind}`);
      if (this.relayE2eeV2 && this.state === "authenticating" && this.pendingAuthReject) {
        this.clearV2Session(mappedCode);
        const rejectAuth = this.pendingAuthReject;
        this.pendingAuthResolve = null;
        this.pendingAuthReject = null;
        rejectAuth(deliveryErr);
      }
      for (const [id, entry] of this.pendingCommands) {
        clearTimeout(entry.timer);
        this.pendingCommands.delete(id);
        entry.reject(deliveryErr);
      }
      for (const [streamId, waiters] of this.outboundChunkWaiters) {
        for (const w of waiters.values()) {
          w.reject(deliveryErr);
        }
        this.outboundChunkWaiters.delete(streamId);
      }
      return;
    }

    if (msg.lane !== "owner") return;
    const ticket = this.activeTicket;
    if (!ticket || ticket.lane !== "owner") return;

    if (this.relayE2eeV2) {
      if (type === "RelayHelloAckV2" || type === "RelayRecordV2") {
        const currentWs = this.ws;
        if (!currentWs) return;
        this.enqueueV2InboundFrame(currentWs, type, text);
        return;
      }
      // When Relay E2EE v2 is active, NEVER process plaintext v1 owner frames.
      // Ignore any stale pre-handshake v1 ring-buffer replay; fail closed on post-handshake downgrade.
      if (this.v2Session?.isEstablished) {
        this.failClosedV2(
          new RelayE2eeV2Error(
            "protocol_downgrade_refused",
            `Refused plaintext v1 owner frame "${type}" on an established Relay E2EE v2 session.`,
          ),
          this.ws,
        );
      }
      return;
    }

    if (type === "RelayHelloAckV2" || type === "RelayRecordV2") {
      return;
    }

    if (
      typeof msg.device_id !== "string" ||
      msg.device_id.toLowerCase() !== ticket.device_id ||
      msg.device_generation !== ticket.device_generation ||
      typeof msg.binding_id !== "string" ||
      msg.binding_id.toLowerCase() !== ticket.binding_id ||
      msg.binding_epoch !== ticket.binding_epoch
    ) {
      return;
    }

    switch (type) {
      case "hello_ack": {
        const payloadObj =
          msg.payload && typeof msg.payload === "object" && !Array.isArray(msg.payload)
            ? (msg.payload as Record<string, unknown>)
            : {};
        const helloId =
          typeof msg.hello_id === "string" && msg.hello_id.length > 0
            ? msg.hello_id
            : typeof payloadObj.hello_id === "string" && payloadObj.hello_id.length > 0
              ? payloadObj.hello_id
              : typeof msg.request_id === "string" && msg.request_id.length > 0
                ? msg.request_id
                : typeof payloadObj.request_id === "string" && payloadObj.request_id.length > 0
                  ? payloadObj.request_id
                  : undefined;
        const meta: HelloAckMetadata = {
          deviceId: msg.device_id.toLowerCase(),
          deviceGeneration: msg.device_generation as number,
          bindingId: msg.binding_id.toLowerCase(),
          bindingEpoch: msg.binding_epoch as number,
          ...(helloId !== undefined ? { helloId } : {}),
        };
        this.callbacks.onHelloAck?.(payloadObj, meta);
        return;
      }
      case "ThreadSnapshot": {
        if (msg.payload && typeof msg.payload === "object" && !Array.isArray(msg.payload)) {
          this.dispatchInboundOwnerPayload(msg.payload as Record<string, unknown>, "snapshot");
        }
        return;
      }
      case "ThreadDelta": {
        if (msg.payload && typeof msg.payload === "object" && !Array.isArray(msg.payload)) {
          this.dispatchInboundOwnerPayload(msg.payload as Record<string, unknown>, "delta");
        }
        return;
      }
      case "PendingRequestResolved": {
        if (msg.payload && typeof msg.payload === "object" && !Array.isArray(msg.payload)) {
          this.callbacks.onPendingRequestResolved?.(msg.payload as PendingRequestResolved);
        }
        return;
      }
      case "CommandAck": {
        this.handleInboundCommandAck(msg.payload);
        return;
      }
      case "ChunkAck": {
        this.handleInboundChunkAck(msg.payload);
        return;
      }
      case "ChunkFrame": {
        this.handleInboundChunkFrame(msg);
        return;
      }
      default:
        return;
    }
  }

  private handleInboundCommandAck(rawPayload: unknown): void {
    if (!rawPayload || typeof rawPayload !== "object" || Array.isArray(rawPayload)) {
      const diagMsg = "Received malformed CommandAck payload.";
      this.callbacks.onProtocolDiagnostic?.({ code: "malformed_command_ack", message: diagMsg });
      this.callbacks.onError?.(new SessionClientError("protocol_diagnostic", diagMsg));
      return;
    }
    const payload = rawPayload as Record<string, unknown>;
    const ackObj =
      payload.ack && typeof payload.ack === "object" && !Array.isArray(payload.ack)
        ? (payload.ack as Record<string, unknown>)
        : null;
    const errObj =
      payload.error && typeof payload.error === "object" && !Array.isArray(payload.error)
        ? (payload.error as Record<string, unknown>)
        : null;

    // Strictly correlate owner commands by explicit signed `command_id` (zero singleton guessing!).
    const signedCommandIds: string[] = [];
    if (typeof payload.command_id === "string" && payload.command_id.length > 0) {
      signedCommandIds.push(payload.command_id);
    }
    if (typeof ackObj?.command_id === "string" && ackObj.command_id.length > 0) {
      signedCommandIds.push(ackObj.command_id);
    }
    if (typeof errObj?.command_id === "string" && errObj.command_id.length > 0) {
      signedCommandIds.push(errObj.command_id);
    }

    let matchedKey: string | null = null;
    for (const candidate of signedCommandIds) {
      if (this.pendingCommands.has(candidate)) {
        matchedKey = candidate;
        break;
      }
    }

    if (matchedKey === null) {
      if (payload.ok === false) {
        const chunkStreamIds: string[] = [];
        if (typeof payload.upload_id === "string" && payload.upload_id.length > 0) {
          chunkStreamIds.push(payload.upload_id);
        }
        if (typeof payload.stream_id === "string" && payload.stream_id.length > 0) {
          chunkStreamIds.push(payload.stream_id);
        }
        if (typeof payload.request_id === "string" && payload.request_id.length > 0) {
          chunkStreamIds.push(payload.request_id);
        }
        const serverCode = typeof errObj?.code === "string" ? errObj.code : undefined;
        const httpStatus = typeof errObj?.httpStatus === "number" ? errObj.httpStatus : undefined;
        const errMsg =
          typeof errObj?.message === "string"
            ? errObj.message
            : serverCode ?? "Host Broker rejected chunk upload.";
        for (const streamCandidate of chunkStreamIds) {
          const waiters = this.outboundChunkWaiters.get(streamCandidate);
          if (waiters) {
            const rejectErr = new SessionClientError("command_rejected", errMsg, httpStatus, serverCode);
            for (const waiter of waiters.values()) {
              waiter.reject(rejectErr);
            }
            this.outboundChunkWaiters.delete(streamCandidate);
            return;
          }
        }
        const reportedCommandId = signedCommandIds[0];
        const diagMsg = reportedCommandId
          ? `Uncorrelated CommandAck rejection for command_id "${reportedCommandId}": ${errMsg}`
          : `Uncorrelated CommandAck rejection without matching command_id: ${errMsg}`;
        this.callbacks.onProtocolDiagnostic?.({
          code: "uncorrelated_command_ack",
          message: diagMsg,
          ...(reportedCommandId ? { commandId: reportedCommandId } : {}),
          ...(serverCode ? { serverCode } : {}),
        });
        this.callbacks.onError?.(new SessionClientError("protocol_diagnostic", diagMsg, httpStatus, serverCode));
      } else if (signedCommandIds.length === 0) {
        const diagMsg = "Received CommandAck without signed command_id; ignored.";
        this.callbacks.onProtocolDiagnostic?.({ code: "uncorrelated_command_ack", message: diagMsg });
      }
      return;
    }

    const entry = this.pendingCommands.get(matchedKey);
    if (!entry) return;
    clearTimeout(entry.timer);
    this.pendingCommands.delete(matchedKey);

    if (payload.ok === true) {
      const idempotent =
        payload.idempotent === true ||
        ackObj?.idempotent === true ||
        payload.already_completed === true ||
        ackObj?.already_completed === true;
      entry.resolve({
        ok: true,
        commandId: entry.commandId,
        ack: ackObj ?? payload,
        ...(idempotent ? { idempotent: true } : {}),
      });
      return;
    }

    const serverCode = typeof errObj?.code === "string" ? errObj.code : undefined;
    const errMsg =
      typeof errObj?.message === "string"
        ? errObj.message
        : serverCode ?? "Host Broker rejected owner command.";
    const httpStatus = typeof errObj?.httpStatus === "number" ? errObj.httpStatus : undefined;
    entry.reject(new SessionClientError("command_rejected", errMsg, httpStatus, serverCode));
  }

  private handleInboundChunkAck(rawPayload: unknown): void {
    if (!rawPayload || typeof rawPayload !== "object" || Array.isArray(rawPayload)) return;
    const payload = rawPayload as Record<string, unknown>;
    const streamId = typeof payload.stream_id === "string" ? payload.stream_id : null;
    if (!streamId) return;
    const waiters = this.outboundChunkWaiters.get(streamId);
    if (!waiters || waiters.size === 0) return;

    const chunkIndex =
      typeof payload.chunk_index === "number" && Number.isSafeInteger(payload.chunk_index)
        ? payload.chunk_index
        : null;

    if (chunkIndex !== null) {
      const waiter = waiters.get(chunkIndex);
      if (waiter) {
        waiter.resolve();
      }
      return;
    }
    const first = waiters.values().next().value;
    if (first) {
      first.resolve();
    }
  }

  private handleInboundChunkFrame(msg: Record<string, unknown>): void {
    const streamId = typeof msg.stream_id === "string" ? msg.stream_id : "";
    const chunkIndex = msg.chunk_index;
    const chunkTotal = msg.chunk_total;
    const encoding = msg.encoding;
    const payload = msg.payload;

    if (
      !SAFE_STREAM_ID_RE.test(streamId) ||
      typeof chunkIndex !== "number" ||
      !Number.isSafeInteger(chunkIndex) ||
      chunkIndex < 0 ||
      typeof chunkTotal !== "number" ||
      !Number.isSafeInteger(chunkTotal) ||
      chunkTotal < 1 ||
      chunkIndex >= chunkTotal ||
      (encoding !== undefined && encoding !== "base64") ||
      typeof payload !== "string"
    ) {
      this.callbacks.onError?.(new SessionClientError("invalid_chunk", "Malformed inbound ChunkFrame."));
      return;
    }

    if (utf8ByteLength(payload) > MAX_LOGICAL_CHUNK_BYTES) {
      this.inboundStreams.delete(streamId);
      this.callbacks.onError?.(
        new SessionClientError("chunk_limit_exceeded", "Inbound ChunkFrame payload exceeds 48 KiB ceiling."),
      );
      return;
    }

    const decoded = decodeBase64(payload);
    if (decoded === null) {
      this.inboundStreams.delete(streamId);
      this.callbacks.onError?.(new SessionClientError("invalid_chunk", "Inbound ChunkFrame contains invalid base64."));
      return;
    }

    let stream = this.inboundStreams.get(streamId);
    if (!stream) {
      if (this.inboundStreams.size >= MAX_CONCURRENT_INBOUND_STREAMS) {
        this.callbacks.onError?.(
          new SessionClientError("chunk_limit_exceeded", "Too many concurrent inbound chunk streams."),
        );
        return;
      }
      stream = {
        streamId,
        bindingId: String(msg.binding_id),
        bindingEpoch: Number(msg.binding_epoch),
        chunkTotal,
        parts: new Map(),
        receivedBytes: 0,
      };
      this.inboundStreams.set(streamId, stream);
    } else if (
      stream.chunkTotal !== chunkTotal ||
      stream.bindingId !== String(msg.binding_id) ||
      stream.bindingEpoch !== Number(msg.binding_epoch)
    ) {
      this.inboundStreams.delete(streamId);
      this.callbacks.onError?.(new SessionClientError("invalid_chunk", "Conflicting inbound ChunkFrame metadata."));
      return;
    }

    if (!stream.parts.has(chunkIndex)) {
      if (stream.receivedBytes + decoded.byteLength > this.maxInboundReassemblyBytes) {
        this.inboundStreams.delete(streamId);
        this.callbacks.onError?.(
          new SessionClientError(
            "chunk_limit_exceeded",
            `Inbound chunk stream exceeded ${this.maxInboundReassemblyBytes}-byte reassembly ceiling.`,
          ),
        );
        return;
      }
      stream.parts.set(chunkIndex, decoded);
      stream.receivedBytes += decoded.byteLength;
    }

    // Acknowledge every accepted chunk promptly so producer sliding window advances.
    this.sendChunkAck(streamId, chunkIndex);

    if (stream.parts.size < stream.chunkTotal) {
      return;
    }

    this.inboundStreams.delete(streamId);
    const ordered: Uint8Array[] = [];
    for (let i = 0; i < stream.chunkTotal; i += 1) {
      const part = stream.parts.get(i);
      if (!part) return;
      ordered.push(part);
    }
    const merged = concatBytes(ordered);
    let inner: unknown;
    try {
      inner = JSON.parse(utf8Decode(merged));
    } catch {
      this.callbacks.onError?.(new SessionClientError("invalid_chunk", "Reassembled chunk payload is not valid JSON."));
      return;
    }
    if (!inner || typeof inner !== "object" || Array.isArray(inner)) return;
    this.dispatchInboundOwnerPayload(inner as Record<string, unknown>, "chunk");
  }

  private dispatchInboundOwnerPayload(
    envelope: Record<string, unknown>,
    source: "snapshot" | "delta" | "chunk",
  ): void {
    const ticket = this.activeTicket;
    if (!ticket || ticket.lane !== "owner") return;

    // Defense-in-depth inner scope fencing (prevents cross-binding payload smuggling inside
    // ChunkFrame or outer ThreadSnapshot/ThreadDelta wrappers).
    if (
      typeof envelope.binding_id === "string" &&
      envelope.binding_id.toLowerCase() !== ticket.binding_id
    ) {
      return;
    }
    if (
      typeof envelope.binding_epoch === "number" &&
      envelope.binding_epoch !== ticket.binding_epoch
    ) {
      return;
    }

    const innerType = envelope.type;
    if (innerType === "CommandAck" && source === "chunk") {
      this.handleInboundCommandAck(envelope.payload);
      return;
    }
    if (innerType === "orchestration_v2_shell_item") {
      if (ticket.binding_id !== "-" || ticket.binding_epoch !== 0) {
        return;
      }
      this.callbacks.onOrchestrationShellFrame?.(envelope as unknown as OrchestrationV2ShellWireFrame);
      return;
    }
    if (innerType === "orchestration_v2_schedules_snapshot") {
      if (ticket.binding_id !== "-" || ticket.binding_epoch !== 0) {
        return;
      }
      this.callbacks.onOrchestrationSchedulesFrame?.(
        envelope as unknown as OrchestrationV2SchedulesWireFrame,
      );
      return;
    }
    if (innerType === "orchestration_v2_thread_item") {
      const threadFrame = envelope as unknown as OrchestrationV2ThreadWireFrame;
      if (this.callbacks.onOrchestrationThreadFrame) {
        this.callbacks.onOrchestrationThreadFrame(threadFrame);
      } else {
        const itemKind =
          envelope.item && typeof envelope.item === "object" && !Array.isArray(envelope.item)
            ? (envelope.item as Record<string, unknown>).kind
            : undefined;
        if (itemKind === "snapshot" || source === "snapshot") {
          this.callbacks.onThreadSnapshot?.(envelope as unknown as ThreadSnapshot);
        } else {
          this.callbacks.onThreadDelta?.(envelope as unknown as ThreadDelta);
        }
      }
      return;
    }
    if (innerType === "orchestration_v2_command_output") {
      this.callbacks.onOrchestrationCommandOutput?.(
        envelope as unknown as OrchestrationV2CommandOutputWireFrame,
      );
      return;
    }
    if (innerType === "pending_request_resolved") {
      this.callbacks.onPendingRequestResolved?.(envelope as unknown as PendingRequestResolved);
      return;
    }
    if (innerType === "thread_snapshot" || source === "snapshot") {
      this.callbacks.onThreadSnapshot?.(envelope as unknown as ThreadSnapshot);
      return;
    }
    if (innerType === "thread_delta" || source === "delta") {
      this.callbacks.onThreadDelta?.(envelope as unknown as ThreadDelta);
    }
  }

  private enqueueV2InboundFrame(
    ws: RelayWebSocketLike,
    type: "RelayHelloAckV2" | "RelayRecordV2",
    rawText: string,
  ): void {
    this.v2InboundChain = this.v2InboundChain
      .then(() => this.processV2InboundFrame(ws, type, rawText))
      .catch(() => undefined);
  }

  private async processV2InboundFrame(
    ws: RelayWebSocketLike,
    type: "RelayHelloAckV2" | "RelayRecordV2",
    rawText: string,
  ): Promise<void> {
    if (this.disposed || this.ws !== ws || !this.relayE2eeV2) return;
    const cfg = this.relayE2eeV2;
    const ticket = this.activeTicket;
    if (!ticket || ticket.lane !== "owner") return;

    try {
      this.assertV2LiveAuthority();

      if (type === "RelayHelloAckV2") {
        const pending = this.v2PendingHandshake;
        if (!pending) {
          throw new RelayE2eeV2Error("invalid_wire_frame", "Unexpected RelayHelloAckV2 without pending handshake.");
        }
        const pqProvider = cfg.pqProvider ?? webCryptoPqProvider;
        const session = await completeRelayServerHelloV2(
          {
            pendingState: pending,
            rawServerHello: rawText,
            pinnedHostPublicKey: cfg.pinnedHostPublicKey,
            expectedHostFingerprintSha384: cfg.expectedHostFingerprintSha384,
            seenServerRandoms: this.v2SeenServerRandoms,
            nowMs: this.nowMs,
          },
          pqProvider,
        );
        if (this.ws !== ws || this.disposed) {
          session.close("socket_replaced");
          return;
        }
        this.assertV2LiveAuthority();
        this.v2PendingHandshake = null;
        this.v2Session = session;
        return;
      }

      // type === "RelayRecordV2"
      const session = this.v2Session;
      if (!session) {
        throw new RelayE2eeV2Error(
          "pre_finished_record",
          "Received RelayRecordV2 before RelayHelloAckV2 completed.",
        );
      }
      const decrypted = await session.decryptRecord(rawText, {
        authorizeBeforeDecrypt: () => this.assertV2LiveAuthority(),
        authorizeAfterDecrypt: () => this.assertV2LiveAuthority(),
      });
      if (this.ws !== ws || this.disposed || this.v2Session !== session) {
        if (decrypted.kind === "app") pqZeroBytes(decrypted.plaintextBytes);
        return;
      }

      if (decrypted.kind === "finished") {
        this.clearV2HandshakeTimer();
        const clientFinished = await session.buildFinishedRecord();
        if (this.ws !== ws || this.disposed || this.v2Session !== session) {
          return;
        }
        this.assertV2LiveAuthority();
        ws.send(clientFinished.serializedJson);

        const isRekey = this.v2RekeyResolve !== null;
        if (this.state === "authenticating") {
          this.reconnectAttempts = 0;
          this.setState("connected");
          this.scheduleReauth();
        }
        cfg.onSessionEstablished?.({
          sessionId: session.sessionId,
          deviceId: ticket.device_id,
          bindingId: ticket.binding_id,
        });
        if (!this.callbacks.onStockMessage && (this.sendHelloOnConnect || isRekey)) {
          try {
            // Always request a fresh encrypted snapshot after connect, reconnect, or rekey
            // (zero old-session ring replay).
            this.sendHello(undefined, { requestSnapshot: true });
          } catch {
            // Best-effort encrypted hello after mutual Finished.
          }
        }
        if (this.pendingAuthResolve) {
          const resolveAuth = this.pendingAuthResolve;
          this.pendingAuthResolve = null;
          this.pendingAuthReject = null;
          resolveAuth();
        }
        if (this.v2RekeyResolve) {
          const resolveRekey = this.v2RekeyResolve;
          this.v2RekeyResolve = null;
          this.v2RekeyReject = null;
          resolveRekey(session.sessionId);
        }
        return;
      }

      if (decrypted.kind === "chunk_part") {
        return;
      }

      let inner: RelayV2InnerOwnerMessage;
      try {
        inner = decodeRelayV2InnerOwnerMessage(decrypted.plaintextBytes);
      } finally {
        pqZeroBytes(decrypted.plaintextBytes);
      }

      this.assertV2LiveAuthority();
      if (this.ws !== ws || this.disposed || this.v2Session !== session) return;

      switch (inner.kind) {
        case "stock_response":
        case "stock_event": {
          this.callbacks.onStockMessage?.(inner.kind, inner.payload);
          return;
        }
        case "hello_ack": {
          const payloadObj =
            inner.payload && typeof inner.payload === "object" && !Array.isArray(inner.payload)
              ? inner.payload
              : {};
          const helloId =
            typeof inner.hello_id === "string" && inner.hello_id.length > 0
              ? inner.hello_id
              : typeof payloadObj.hello_id === "string" && payloadObj.hello_id.length > 0
                ? payloadObj.hello_id
                : typeof payloadObj.request_id === "string" && payloadObj.request_id.length > 0
                  ? payloadObj.request_id
                  : undefined;
          this.callbacks.onHelloAck?.(payloadObj, {
            deviceId: ticket.device_id,
            deviceGeneration: ticket.device_generation,
            bindingId: ticket.binding_id,
            bindingEpoch: ticket.binding_epoch,
            ...(helloId !== undefined ? { helloId } : {}),
          });
          return;
        }
        case "command_ack": {
          this.handleInboundCommandAck(inner.payload);
          return;
        }
        case "chunk_ack": {
          this.handleInboundChunkAck(inner.payload);
          return;
        }
        case "owner_event": {
          const payloadObj =
            inner.payload && typeof inner.payload === "object" && !Array.isArray(inner.payload)
              ? inner.payload
              : null;
          if (!payloadObj) return;
          if (inner.wire_type === "PendingRequestResolved") {
            this.callbacks.onPendingRequestResolved?.(payloadObj as unknown as PendingRequestResolved);
            return;
          }
          this.dispatchInboundOwnerPayload(
            payloadObj,
            inner.wire_type === "ThreadSnapshot" ? "snapshot" : "delta",
          );
          return;
        }
        default:
          return;
      }
    } catch (err) {
      if (err instanceof RelayE2eeV2Error && err.code === "rekey_required" && this.v2Session) {
        const stats = this.v2Session.getStats();
        cfg.onRekeyRequired?.({
          sessionId: this.v2Session.sessionId,
          reason: stats.rekeyReason ?? "session_age_exceeded",
        });
      }
      this.failClosedV2(err, ws);
    }
  }
}
