/**
 * Untrusted network-facing Host Bridge (`cswarm-bridge`).
 *
 * Security invariants:
 * - Zero engine access, zero `device_ed25519` private key, zero `broker_x25519` private key,
 *   and zero filesystem access to `T3CODE_HOME` or Broker's `0700` state dir.
 * - Connects outbound WSS to `wss://.../relay/v1` (strictly no query strings, no cookies,
 *   no browser Origin), authenticates natively via the bounded `Authorization: Bearer <ticket>`
 *   HTTP upgrade header (supporting 12+ active bindings & multiple control keys within the 16 KiB
 *   upgrade cap), waits for `auth_ok` before transitioning to `connected` and draining queues,
 *   and renews 60-second ES256 Producer Relay Tickets every ~45 seconds via `{ type: "reauth", ticket }`.
 * - Enforces `<= 64 KiB` frame ceiling, `<= 48 KiB` base64 chunking, `<= 4` unacked chunk
 *   sliding window deduplicated by `(stream_id, chunk_index)` across multiple viewers, and
 *   `256 KiB` bounded per-connection send queue.
 * - Independently validates Workspace-lane `AgentStatusBeacon` frames (exact 6 keys, 5-value enum)
 *   before egress (defense-in-depth triple validation).
 * - Forwards E2EE `secretRequest.respond` envelopes completely opaque between Relay and Broker,
 *   always preserving the signed `command_id` on every `CommandAck` (success or rejection).
 */
import { randomUUID } from "node:crypto";
import { HostBrokerError, type BrokerOutboundEvent, type ViewerHelloResult } from "../broker/broker.js";
import {
  delegatedRelaySessionMatches,
  parseDelegatedRelaySession,
  type DelegatedRelaySession,
} from "../broker/delegated-lead.js";
import {
  MAX_HOST_CONTROL_KEY_MATERIAL_IDS,
  type SignedHostAccountIdentityPublication,
  type SignedHostControlKeysRequest,
  type SignedHostTicketRequest,
} from "../broker/crypto.js";
import { BrokerIpcClient } from "../broker/ipc.js";
import { RELAY_STOCK_CAPABILITY } from "../broker/relay-e2ee-v2.js";
import type { ChatAttachmentRef } from "../engine-adapter/types.js";
import {
  BoundedSendQueue,
  type DelegatedQueueMeta,
  type DmImageChunkInput,
  FramingLimitError,
  MAX_AUTH_HEADER_BYTES,
  MAX_WS_FRAME_BYTES,
  UNAUTH_HANDSHAKE_DEADLINE_MS,
  assertWsFrameWithinLimit,
  encodeChunkedFrames,
  validateWorkspaceBeaconFrame,
} from "./framing.js";

export const RELAY_PROTOCOL_VERSION = "cs-relay-v1" as const;
export const DEFAULT_REAUTH_INTERVAL_MS = 45_000;
export const DEFAULT_HEARTBEAT_INTERVAL_MS = 25_000;
export const DEFAULT_RECONNECT_BASE_MS = 500;
export const DEFAULT_RECONNECT_MAX_MS = 30_000;

// WebSocket clients (including Electron's undici) cannot send protocol codes 1008/1009.
// Use the same application code as the session client. 4409 is reserved for fencing.
function closeForFrameLimit(ws: RelayWebSocketLike | null, reason: string): void {
  if (!ws || ws.readyState >= 2) return;
  try {
    ws.close(4408, reason);
  } catch {
    // A transport rejecting the reason must not take down the bridge's IPC listener.
    try { ws.close(); } catch { /* already closing */ }
  }
}

export type BridgeConnectionState =
  | "stopped"
  | "disconnected"
  | "connecting"
  | "authenticating"
  | "connected"
  | "reconnecting";

export interface BridgeStatus {
  readonly state: BridgeConnectionState;
  readonly relayUrl: string;
  readonly reconnectAttempts: number;
  readonly lastConnectedAt: string | null;
  readonly lastError: string | null;
  readonly queuedBytes: number;
  readonly unackedChunks: number;
  readonly ticketExpiresAtSec: number | null;
  readonly droppedInvalidBeacons: number;
}

/** Minimal WebSocket surface satisfied by Node's native WebSocket and deterministic test doubles. */
export interface RelayWebSocketLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { readonly data: unknown }) => void): void;
  addEventListener(type: "close", listener: (event: { readonly code?: number; readonly reason?: string }) => void): void;
  addEventListener(type: "error", listener: (event: unknown) => void): void;
}

export interface RelayWebSocketConnectOptions {
  readonly headers?: Readonly<Record<string, string>>;
}

export type RelayWebSocketFactory = (
  url: string,
  options?: RelayWebSocketConnectOptions,
) => RelayWebSocketLike;

export type ProducerTicketFetcher = (signedRequest: SignedHostTicketRequest) => Promise<string>;

/**
 * Posts a broker-signed `POST /host/control-keys` request and returns the `keys` array of the
 * response as received. The bridge does not interpret it: the broker verifies every key against
 * its signed ticket and drops what does not match.
 */
export type HostControlKeysFetcher = (signedRequest: SignedHostControlKeysRequest) => Promise<unknown>;

/** Posts a broker-signed `POST /host/account-identity` publication. */
export type HostAccountIdentityPublisher = (signedRequest: SignedHostAccountIdentityPublication) => Promise<unknown>;

/** Most `POST /host/control-keys` round trips after one ticket: 32 pins at 8 keys a request. */
const MAX_CONTROL_KEY_COURIER_ROUNDS = 4;
const ACCOUNT_IDENTITY_PUBLISH_RETRY_BASE_MS = 30_000;
const ACCOUNT_IDENTITY_PUBLISH_RETRY_MAX_MS = 15 * 60_000;

export interface BrokerBridgeTransport {
  connect(): Promise<void>;
  close(): void;
  onEvent(listener: (event: BrokerOutboundEvent) => void): () => void;
  call<TResult = unknown>(method: string, params?: Record<string, unknown>): Promise<TResult>;
}

export interface RelayBridgeOptions {
  readonly relayUrl: string;
  readonly broker: BrokerBridgeTransport | string;
  readonly fetchProducerTicket: ProducerTicketFetcher;
  /** Optional courier for account trusted control key bytes. Without it no key bytes are fetched. */
  readonly fetchHostControlKeys?: HostControlKeysFetcher;
  /** Optional courier for the host's signed account identity. Without it nothing is published. */
  readonly publishHostAccountIdentity?: HostAccountIdentityPublisher;
  readonly webSocketFactory?: RelayWebSocketFactory;
  readonly allowInsecureLocalhostWsForTests?: boolean;
  readonly authTimeoutMs?: number;
  readonly reauthIntervalMs?: number;
  readonly reconnectBaseMs?: number;
  readonly reconnectMaxMs?: number;
  readonly maxQueueBytes?: number;
  readonly maxUnackedChunks?: number;
  readonly nowMs?: () => number;
  readonly random?: () => number;
  /** Test-only hook for P7(f) witness simulating a compromised Bridge dropping fence frames. */
  readonly dropFenceFramesForTest?: boolean;
}

export function assertSafeRelayUrl(rawUrl: string, allowInsecureLocalhostWs = false): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new FramingLimitError("invalid_relay_url", `Malformed relay URL: ${rawUrl}`, 1008);
  }
  const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
  if (parsed.protocol !== "wss:" && !(allowInsecureLocalhostWs && parsed.protocol === "ws:" && isLoopback)) {
    throw new FramingLimitError(
      "insecure_relay_url",
      `Relay URL must use wss:// (got ${parsed.protocol}//${parsed.hostname}).`,
      1008,
    );
  }
  if (parsed.search.length > 0 || parsed.hash.length > 0) {
    throw new FramingLimitError(
      "relay_url_query_forbidden",
      "Relay URL must not carry query strings or fragments.",
      1008,
    );
  }
  if (parsed.username || parsed.password) {
    throw new FramingLimitError("relay_url_credentials_forbidden", "Relay URL must not carry embedded credentials.", 1008);
  }
  if (parsed.pathname !== "/relay/v1" && !parsed.pathname.startsWith("/relay/v1/")) {
    throw new FramingLimitError(
      "invalid_relay_path",
      `Relay URL path must target /relay/v1 (got ${parsed.pathname}).`,
      1008,
    );
  }
  return parsed;
}

export function computeReconnectDelayMs(
  attempt: number,
  baseMs = DEFAULT_RECONNECT_BASE_MS,
  maxMs = DEFAULT_RECONNECT_MAX_MS,
  random: () => number = Math.random,
): number {
  const exp = Math.min(maxMs, baseMs * Math.pow(2, Math.max(0, attempt - 1)));
  const jitter = 0.5 + random() * 0.5;
  return Math.max(10, Math.round(exp * jitter));
}

function defaultWebSocketFactory(
  url: string,
  options?: RelayWebSocketConnectOptions,
): RelayWebSocketLike {
  const WebSocketCtor = WebSocket as unknown as new (
    url: string,
    init?: { readonly headers?: Readonly<Record<string, string>> },
  ) => RelayWebSocketLike;
  return options?.headers ? new WebSocketCtor(url, { headers: options.headers }) : new WebSocketCtor(url);
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function hasForbiddenJsonKeys(obj: Record<string, unknown>): boolean {
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_JSON_KEYS.has(key)) return true;
  }
  return false;
}

function parseDmImageChunkPayload(params: {
  readonly rawPayload: string;
  readonly outerStreamId: string;
  readonly outerBindingId: string;
  readonly outerBindingEpoch: number;
  readonly outerChunkIndex: number;
  readonly outerChunkTotal: number;
}): { readonly ok: true; readonly chunk: DmImageChunkInput } | { readonly ok: false; readonly code: string; readonly message: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(params.rawPayload);
  } catch {
    return { ok: false, code: "invalid_dm_image_chunk", message: "Malformed dm_image_chunk JSON payload." };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, code: "invalid_dm_image_chunk", message: "dm_image_chunk payload must be a JSON object." };
  }
  const inner = parsed as Record<string, unknown>;
  if (hasForbiddenJsonKeys(inner)) {
    return { ok: false, code: "invalid_dm_image_chunk", message: "dm_image_chunk payload contains forbidden keys." };
  }
  if (inner.type !== "dm_image_chunk") {
    return { ok: false, code: "invalid_dm_image_chunk", message: "Expected inner type 'dm_image_chunk'." };
  }
  if (typeof inner.upload_id !== "string" || inner.upload_id.length === 0 || inner.upload_id !== params.outerStreamId) {
    return { ok: false, code: "invalid_dm_image_chunk", message: "dm_image_chunk upload_id is missing or mismatches stream_id." };
  }
  if (inner.stream_id !== undefined && inner.stream_id !== params.outerStreamId) {
    return { ok: false, code: "invalid_dm_image_chunk", message: "dm_image_chunk stream_id mismatches outer stream_id." };
  }
  if (
    typeof inner.binding_id !== "string" ||
    inner.binding_id.toLowerCase() !== params.outerBindingId.toLowerCase()
  ) {
    return { ok: false, code: "invalid_dm_image_chunk", message: "dm_image_chunk binding_id mismatches outer frame." };
  }
  if (
    typeof inner.binding_epoch !== "number" ||
    !Number.isSafeInteger(inner.binding_epoch) ||
    inner.binding_epoch !== params.outerBindingEpoch
  ) {
    return { ok: false, code: "invalid_dm_image_chunk", message: "dm_image_chunk binding_epoch mismatches outer frame." };
  }
  if (
    typeof inner.chunk_index !== "number" ||
    !Number.isSafeInteger(inner.chunk_index) ||
    inner.chunk_index !== params.outerChunkIndex
  ) {
    return { ok: false, code: "invalid_dm_image_chunk", message: "dm_image_chunk chunk_index mismatches outer frame." };
  }
  if (
    typeof inner.total_chunks !== "number" ||
    !Number.isSafeInteger(inner.total_chunks) ||
    inner.total_chunks !== params.outerChunkTotal
  ) {
    return { ok: false, code: "invalid_dm_image_chunk", message: "dm_image_chunk total_chunks mismatches outer frame." };
  }
  if (
    typeof inner.total_bytes !== "number" ||
    !Number.isSafeInteger(inner.total_bytes) ||
    inner.total_bytes <= 0
  ) {
    return { ok: false, code: "invalid_dm_image_chunk", message: "dm_image_chunk total_bytes must be a positive integer." };
  }
  if (typeof inner.total_sha256 !== "string" || !SHA256_HEX_RE.test(inner.total_sha256)) {
    return { ok: false, code: "invalid_dm_image_chunk", message: "dm_image_chunk total_sha256 must be 64 lowercase hex chars." };
  }
  if (
    typeof inner.payload_b64 !== "string" ||
    inner.payload_b64.length === 0 ||
    !STRICT_BASE64_RE.test(inner.payload_b64)
  ) {
    return { ok: false, code: "invalid_dm_image_chunk", message: "dm_image_chunk payload_b64 must be non-empty valid base64." };
  }

  return {
    ok: true,
    chunk: {
      type: "chunk_frame",
      chunk_id: params.outerStreamId,
      binding_id: params.outerBindingId,
      binding_epoch: params.outerBindingEpoch,
      payload_kind: "dm_image_upload",
      chunk_index: params.outerChunkIndex,
      total_chunks: params.outerChunkTotal,
      total_bytes: inner.total_bytes,
      total_sha256: inner.total_sha256,
      data_base64: inner.payload_b64,
    },
  };
}

interface PendingOutboundChunk {
  readonly frame: string;
  readonly chunkKey: string;
  readonly delegated?: DelegatedQueueMeta;
}

interface RemoteDelegatedSession {
  readonly relay: DelegatedRelaySession;
  ready: boolean;
  expiresAtMs: number;
  verifiedUntilMs: number;
  expiryTimer?: NodeJS.Timeout;
}

export class RelayBridge {
  private readonly relayUrl: string;
  private readonly broker: BrokerBridgeTransport;
  private readonly fetchProducerTicket: ProducerTicketFetcher;
  private readonly fetchHostControlKeys: HostControlKeysFetcher | null;
  private readonly publishHostAccountIdentity: HostAccountIdentityPublisher | null;
  private controlKeyCourierInFlight: Promise<void> | null = null;
  private controlKeyCourierAgain = false;
  private accountIdentityPublishPending = true;
  private accountIdentityPublishInFlight: Promise<void> | null = null;
  private accountIdentityPublishFailures = 0;
  private accountIdentityPublishNotBeforeMs = 0;
  private readonly webSocketFactory: RelayWebSocketFactory;
  private readonly authTimeoutMs: number;
  private readonly reauthIntervalMs: number;
  private readonly reconnectBaseMs: number;
  private readonly reconnectMaxMs: number;
  private readonly nowMs: () => number;
  private readonly random: () => number;
  private readonly dropFenceFramesForTest: boolean;
  private readonly sendQueue: BoundedSendQueue;
  private readonly pendingChunks: PendingOutboundChunk[] = [];
  private readonly delegatedSendQueue: BoundedSendQueue;
  private readonly remoteDelegatedSessions = new Map<string, RemoteDelegatedSession>();
  private readonly pendingDelegatedChunks: PendingOutboundChunk[] = [];
  private readonly maxPendingChunks = 320; // > 10 MiB at 36 KiB raw per chunk
  private readonly fencedDelegatedSessionIds = new Set<string>();
  private readonly maxFencedDelegatedSessions = 2048;
  private readonly v2InboundChains = new Map<string, Promise<void>>();
  private readonly v2InboundCounts = new Map<string, number>();
  private readonly relayV2Sessions = new Set<string>();
  private stockRelayNegotiated = false;
  private readonly closedV2Sessions = new Set<string>();
  private readonly maxClosedV2Sessions = 2048;

  private state: BridgeConnectionState = "stopped";
  private ws: RelayWebSocketLike | null = null;
  private unsubBroker: (() => void) | null = null;
  private authTimer: ReturnType<typeof setTimeout> | null = null;
  private reauthTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pendingAuthResolve: (() => void) | null = null;
  private reconnectAttempts = 0;
  private lastConnectedAt: string | null = null;
  private lastError: string | null = null;
  private ticketExpiresAtSec: number | null = null;
  private producerControlKeyEpoch: number | null = null;
  private delegatedEpochChangePending = false;
  private deviceId: string | null = null;
  private deviceGeneration = 1;
  private droppedInvalidBeacons = 0;
  private stopped = true;

  constructor(options: RelayBridgeOptions) {
    this.relayUrl = assertSafeRelayUrl(options.relayUrl, options.allowInsecureLocalhostWsForTests === true).toString();
    this.broker = typeof options.broker === "string" ? new BrokerIpcClient(options.broker) : options.broker;
    this.fetchProducerTicket = options.fetchProducerTicket;
    this.fetchHostControlKeys = options.fetchHostControlKeys ?? null;
    this.publishHostAccountIdentity = options.publishHostAccountIdentity ?? null;
    this.webSocketFactory = options.webSocketFactory ?? defaultWebSocketFactory;
    this.authTimeoutMs = options.authTimeoutMs ?? UNAUTH_HANDSHAKE_DEADLINE_MS;
    this.reauthIntervalMs = options.reauthIntervalMs ?? DEFAULT_REAUTH_INTERVAL_MS;
    this.reconnectBaseMs = options.reconnectBaseMs ?? DEFAULT_RECONNECT_BASE_MS;
    this.reconnectMaxMs = options.reconnectMaxMs ?? DEFAULT_RECONNECT_MAX_MS;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.random = options.random ?? Math.random;
    this.dropFenceFramesForTest = options.dropFenceFramesForTest === true;
    this.sendQueue = new BoundedSendQueue({
      maxQueueBytes: options.maxQueueBytes,
      maxUnackedChunks: options.maxUnackedChunks,
    });
    this.delegatedSendQueue = new BoundedSendQueue({
      maxQueueBytes: options.maxQueueBytes,
      maxUnackedChunks: options.maxUnackedChunks,
    });
  }

  getStatus(): BridgeStatus {
    return {
      state: this.state,
      relayUrl: this.relayUrl,
      reconnectAttempts: this.reconnectAttempts,
      lastConnectedAt: this.lastConnectedAt,
      lastError: this.lastError,
      queuedBytes: this.sendQueue.queuedBytes + this.delegatedSendQueue.queuedBytes,
      unackedChunks: this.sendQueue.unackedChunks + this.delegatedSendQueue.unackedChunks,
      ticketExpiresAtSec: this.ticketExpiresAtSec,
      droppedInvalidBeacons: this.droppedInvalidBeacons,
    };
  }

  async start(): Promise<void> {
    if (!this.stopped) return;
    this.stopped = false;
    this.state = "connecting";
    await this.broker.connect();
    this.unsubBroker = this.broker.onEvent((event) => {
      this.handleBrokerOutboundEvent(event);
    });
    await this.connectOnce();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.state = "stopped";
    this.clearTimers();
    this.pendingAuthResolve?.();
    this.pendingAuthResolve = null;
    this.unsubBroker?.();
    this.unsubBroker = null;
    const ws = this.ws;
    this.ws = null;
    if (ws) {
      if (ws.readyState === 0 || ws.readyState === 1 || ws.readyState === 2) {
        await new Promise<void>((resolveClose) => {
          let finished = false;
          const finish = () => {
            if (!finished) {
              finished = true;
              clearTimeout(timer);
              resolveClose();
            }
          };
          const timer = setTimeout(finish, 250);
          timer.unref?.();
          try {
            ws.addEventListener("close", finish);
            ws.close(1000, "bridge_stopped");
          } catch {
            finish();
          }
        });
      }
    }
    this.sendQueue.clear();
    this.pendingChunks.length = 0;
    this.delegatedSendQueue.clear();
    this.pendingDelegatedChunks.length = 0;
    this.v2InboundChains.clear();
    this.v2InboundCounts.clear();
    this.closedV2Sessions.clear();
    this.stockRelayNegotiated = false;
    const sessions = [...this.relayV2Sessions];
    this.relayV2Sessions.clear();
    await Promise.allSettled(sessions.map(session_id =>
      this.broker.call("relay_v2_close", { session_id, reason: "producer_stopped" }),
    ));
    await this.closeRemoteDelegatedSessions();
    this.broker.close();
  }

  private clearTimers(): void {
    if (this.authTimer) {
      clearTimeout(this.authTimer);
      this.authTimer = null;
    }
    if (this.reauthTimer) {
      clearTimeout(this.reauthTimer);
      this.reauthTimer = null;
    }
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private async fetchAndInstallProducerTicket(): Promise<string> {
    const signedRequest = await this.broker.call<SignedHostTicketRequest>("get_signed_ticket_request", {
      ttl_sec: 10,
    });
    this.deviceId = signedRequest.device_id;
    this.deviceGeneration = signedRequest.device_generation;
    const ticket = await this.fetchProducerTicket(signedRequest);
    const verified = await this.broker.call<{
      readonly expiresAtSec: number;
      readonly controlKeyEpoch: number;
    }>("submit_producer_ticket", {
      ticket,
    });
    if (this.producerControlKeyEpoch !== verified.controlKeyEpoch) {
      this.purgeDelegatedQueues(() => true);
      this.delegatedEpochChangePending = this.state === "connected";
      this.producerControlKeyEpoch = verified.controlKeyEpoch;
      void this.closeRemoteDelegatedSessions();
    }
    this.ticketExpiresAtSec = verified.expiresAtSec;
    // Courier work follows every installed ticket. Neither call can affect the ticket or the
    // socket: the broker decides what it asks for and what it keeps.
    void this.courierControlKeys();
    void this.publishAccountIdentityIfPending();
    return ticket;
  }

  /**
   * Fetch public bytes of control keys for the broker. The broker names the keys (from its own
   * verified ticket) and signs the request; this side only carries the request out and the
   * response back, at most 8 keys a frame. A bridge that lies here gains nothing: the broker
   * recomputes each fingerprint and compares it with the pin in the signed ticket.
   */
  private courierControlKeys(): Promise<void> {
    if (!this.fetchHostControlKeys || this.stopped) return Promise.resolve();
    if (this.controlKeyCourierInFlight) {
      this.controlKeyCourierAgain = true;
      return this.controlKeyCourierInFlight;
    }
    const fetchKeys = this.fetchHostControlKeys;
    const run = (async () => {
      do {
        this.controlKeyCourierAgain = false;
        for (let round = 0; round < MAX_CONTROL_KEY_COURIER_ROUNDS && !this.stopped; round += 1) {
          const signed = await this.broker.call<{ readonly request: SignedHostControlKeysRequest | null }>(
            "get_signed_control_keys_request",
            { ttl_sec: 10 },
          );
          if (!signed || !signed.request) break;
          const keys = await fetchKeys(signed.request);
          const frame = Array.isArray(keys) ? keys.slice(0, MAX_HOST_CONTROL_KEY_MATERIAL_IDS) : [];
          const result = await this.broker.call<{ readonly cached: number }>("submit_control_key_material", {
            keys: frame,
          });
          // Nothing kept means another round would ask for the same keys again.
          if (!result || !(result.cached > 0)) break;
        }
      } while (this.controlKeyCourierAgain && !this.stopped);
    })()
      .catch(() => undefined)
      .finally(() => {
        this.controlKeyCourierInFlight = null;
      });
    this.controlKeyCourierInFlight = run;
    return run;
  }

  /**
   * Publish the host's signed account identity. It is owed once after this bridge starts and
   * again whenever the broker asks (after an identity rotation or a pairing mode change). A
   * failed attempt stays owed and is retried after later tickets with a growing pause.
   */
  private publishAccountIdentityIfPending(): Promise<void> {
    if (!this.publishHostAccountIdentity || !this.accountIdentityPublishPending || this.stopped) {
      return Promise.resolve();
    }
    if (this.accountIdentityPublishInFlight) return this.accountIdentityPublishInFlight;
    if (this.nowMs() < this.accountIdentityPublishNotBeforeMs) return Promise.resolve();
    const publish = this.publishHostAccountIdentity;
    const run = (async () => {
      // Cleared before the attempt so a request that arrives meanwhile is not lost.
      this.accountIdentityPublishPending = false;
      try {
        const signed = await this.broker.call<SignedHostAccountIdentityPublication>(
          "get_signed_account_identity_publication",
          { ttl_sec: 10 },
        );
        await publish(signed);
        this.accountIdentityPublishFailures = 0;
        this.accountIdentityPublishNotBeforeMs = 0;
      } catch {
        this.accountIdentityPublishPending = true;
        this.accountIdentityPublishFailures += 1;
        this.accountIdentityPublishNotBeforeMs =
          this.nowMs() +
          Math.min(
            ACCOUNT_IDENTITY_PUBLISH_RETRY_MAX_MS,
            ACCOUNT_IDENTITY_PUBLISH_RETRY_BASE_MS * 2 ** Math.min(10, this.accountIdentityPublishFailures - 1),
          );
      }
    })().finally(() => {
      this.accountIdentityPublishInFlight = null;
    });
    this.accountIdentityPublishInFlight = run;
    return run;
  }

  private async connectOnce(): Promise<void> {
    if (this.stopped) return;
    this.state = "connecting";
    let ticket: string;
    try {
      ticket = await this.fetchAndInstallProducerTicket();
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : String(err);
      this.scheduleReconnect();
      return;
    }

    const authHeader = `Bearer ${ticket}`;
    if (Buffer.byteLength(authHeader, "utf8") > MAX_AUTH_HEADER_BYTES) {
      this.lastError = `Producer Authorization header exceeds ${MAX_AUTH_HEADER_BYTES}-byte ceiling.`;
      this.scheduleReconnect();
      return;
    }

    const ws = this.webSocketFactory(this.relayUrl, {
      headers: {
        Authorization: authHeader,
      },
    });
    this.ws = ws;

    await new Promise<void>((resolveConn) => {
      let settled = false;
      const done = () => {
        if (!settled) {
          settled = true;
          if (this.authTimer) {
            clearTimeout(this.authTimer);
            this.authTimer = null;
          }
          if (this.pendingAuthResolve === done) {
            this.pendingAuthResolve = null;
          }
          resolveConn();
        }
      };

      this.pendingAuthResolve = done;

      ws.addEventListener("open", () => {
        if (this.stopped || this.ws !== ws) {
          ws.close(1000);
          done();
          return;
        }
        // Native Authorization: Bearer upgrade is verified during HTTP handshake;
        // wait for `auth_ok` from host-relay before transitioning to `connected` and draining queues.
        this.state = "authenticating";
        if (this.authTimeoutMs > 0) {
          this.authTimer = setTimeout(() => {
            if (this.ws === ws && this.state === "authenticating") {
              this.lastError = "Relay auth_ok handshake timed out.";
              try {
                ws.close(4401, "auth_timeout");
              } catch {
                // ignore
              }
              done();
            }
          }, this.authTimeoutMs);
          this.authTimer.unref?.();
        }
      });

      ws.addEventListener("message", (event) => {
        if (this.ws !== ws) return;
        void this.handleRelayMessage(event.data, ws);
      });

      ws.addEventListener("close", (event) => {
        if (this.ws === ws) {
          this.ws = null;
          this.clearTimers();
          this.sendQueue.clear();
          this.pendingChunks.length = 0;
          this.delegatedSendQueue.clear();
          this.pendingDelegatedChunks.length = 0;
          this.v2InboundChains.clear();
          this.v2InboundCounts.clear();
          this.stockRelayNegotiated = false;
          const sessions = [...this.relayV2Sessions];
          this.relayV2Sessions.clear();
          for (const session_id of sessions) {
            void this.broker.call("relay_v2_close", { session_id, reason: "producer_disconnected" }).catch(() => {});
          }
          this.closedV2Sessions.clear();
          void this.closeRemoteDelegatedSessions();
          if (!this.stopped) {
            this.lastError = `Relay closed (${event.code ?? 1006}${event.reason ? `: ${event.reason}` : ""})`;
            this.state = "disconnected";
            this.scheduleReconnect();
          }
        }
        done();
      });

      ws.addEventListener("error", () => {
        this.lastError = "Relay WebSocket transport error.";
        done();
      });
    });
  }

  private scheduleReauth(): void {
    if (this.reauthTimer) clearTimeout(this.reauthTimer);
    if (this.stopped || this.reauthIntervalMs <= 0) return;
    this.reauthTimer = setTimeout(() => {
      void this.renewTicket();
    }, this.reauthIntervalMs);
    this.reauthTimer.unref?.();
  }

  /** Public trigger for in-process callers (e.g., local-IPC `binding.bind`) to install a fresh signed Producer Ticket. */
  async refreshProducerTicketNow(): Promise<void> {
    await this.refreshProducerTicketBestEffort();
  }

  /**
   * Fetch and install a fresh signed Producer Relay Ticket before dispatching a `binding.bind`
   * command so `HostBroker` verifies the exact live cloud binding tuple and active control keys.
   * Transient refresh errors do not drop the WS; `HostBroker` fails closed with structured 503/403.
   */
  private async refreshProducerTicketBestEffort(): Promise<void> {
    if (this.stopped) return;
    try {
      const ticket = await this.fetchAndInstallProducerTicket();
      if (this.ws && this.state === "connected" && this.ws.readyState === 1) {
        const reauthFrame = JSON.stringify({ type: "reauth", ticket });
        assertWsFrameWithinLimit(reauthFrame);
        this.ws.send(reauthFrame);
        this.scheduleReauth();
      }
    } catch {
      // Let HostBroker enforce freshness & cloud-binding verification fail-closed.
    }
  }

  /** Manually or periodically renew the Producer Relay Ticket (`{ type: "reauth", ticket }`). */
  async renewTicket(): Promise<boolean> {
    if (this.stopped || !this.ws || this.state !== "connected") return false;
    try {
      const ticket = await this.fetchAndInstallProducerTicket();
      const reauthFrame = JSON.stringify({ type: "reauth", ticket });
      assertWsFrameWithinLimit(reauthFrame);
      this.ws.send(reauthFrame);
      this.scheduleReauth();
      return true;
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : String(err);
      this.ws?.close(4401, "reauth_failed");
      return false;
    }
  }

  private scheduleReconnect(): void {
    if (this.stopped) return;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectAttempts += 1;
    this.state = "reconnecting";
    const delayMs = computeReconnectDelayMs(
      this.reconnectAttempts,
      this.reconnectBaseMs,
      this.reconnectMaxMs,
      this.random,
    );
    this.reconnectTimer = setTimeout(() => {
      void this.connectOnce();
    }, delayMs);
    this.reconnectTimer.unref?.();
  }

  private isDelegatedMetaSendable(meta: DelegatedQueueMeta): boolean {
    const remote = meta.connectionId && this.remoteDelegatedSessions.get(meta.connectionId);
    return (
      (!meta.connectionId || (!!remote && this.nowMs() < Math.min(remote.expiresAtMs, remote.verifiedUntilMs))) &&
      !this.fencedDelegatedSessionIds.has(meta.sessionId) &&
      Number.isFinite(meta.verifiedUntilMs) &&
      this.nowMs() < meta.verifiedUntilMs
    );
  }

  private purgeDelegatedQueues(predicate: (meta: DelegatedQueueMeta) => boolean): void {
    for (let i = this.pendingDelegatedChunks.length - 1; i >= 0; i -= 1) {
      const entry = this.pendingDelegatedChunks[i]!;
      if (entry.delegated && predicate(entry.delegated)) {
        this.pendingDelegatedChunks.splice(i, 1);
      }
    }
    this.delegatedSendQueue.purgeDelegated(predicate);
  }

  private async closeRemoteDelegatedSession(session: RemoteDelegatedSession): Promise<void> {
    if (this.remoteDelegatedSessions.get(session.relay.connection_id) !== session) return;
    this.remoteDelegatedSessions.delete(session.relay.connection_id);
    clearTimeout(session.expiryTimer);
    this.purgeDelegatedQueues((meta) => meta.connectionId === session.relay.connection_id);
    await this.broker.call("close_delegated_lead_session", { relay: session.relay }).catch(() => {});
  }

  private async closeRemoteDelegatedSessions(): Promise<void> {
    await Promise.all([...this.remoteDelegatedSessions.values()].map((session) => this.closeRemoteDelegatedSession(session)));
  }

  private scheduleRemoteDelegatedExpiry(session: RemoteDelegatedSession): void {
    clearTimeout(session.expiryTimer);
    const deadlineMs = Math.min(session.expiresAtMs, session.verifiedUntilMs);
    session.expiryTimer = setTimeout(() => {
      if (this.nowMs() < deadlineMs) {
        this.scheduleRemoteDelegatedExpiry(session);
      } else {
        void this.closeRemoteDelegatedSession(session);
      }
    }, Math.max(0, deadlineMs - this.nowMs()));
    session.expiryTimer.unref();
  }

  private async handleDelegatedRelayRequest(msg: Record<string, unknown>, ws: RelayWebSocketLike): Promise<void> {
    const relay = parseDelegatedRelaySession(msg);
    if (!relay || this.ws !== ws || this.state !== "connected" ||
        relay.device_id !== this.deviceId || relay.device_generation !== this.deviceGeneration ||
        relay.control_key_epoch !== this.producerControlKeyEpoch) return;

    const current = this.remoteDelegatedSessions.get(relay.connection_id);
    if (msg.type === "close_delegated_session") {
      if (current && delegatedRelaySessionMatches(relay, current.relay)) await this.closeRemoteDelegatedSession(current);
      return;
    }
    if (this.delegatedEpochChangePending || this.fencedDelegatedSessionIds.has(relay.session_id)) return;
    if (msg.type === "reauth_delegated_session") {
      if (current?.ready && delegatedRelaySessionMatches(relay, current.relay) &&
          this.nowMs() < current.expiresAtMs && typeof msg.expires_at_ms === "number" &&
          Number.isSafeInteger(msg.expires_at_ms) && this.nowMs() < msg.expires_at_ms) {
        current.expiresAtMs = msg.expires_at_ms;
        this.scheduleRemoteDelegatedExpiry(current);
        this.purgeDelegatedQueues((meta) => !this.isDelegatedMetaSendable(meta));
      }
      return;
    }

    const deadlineMs = msg.deadline_ms;
    if (typeof deadlineMs !== "number" || !Number.isSafeInteger(deadlineMs) || this.nowMs() >= deadlineMs) return;
    let reply: Record<string, unknown>;
    let session: RemoteDelegatedSession;
    if (msg.type === "open_delegated_session") {
      if (current || typeof msg.expires_at_ms !== "number" || !Number.isSafeInteger(msg.expires_at_ms) ||
          deadlineMs > msg.expires_at_ms || typeof msg.key_id !== "string" ||
          typeof msg.key_fingerprint_sha256 !== "string") return;
      session = { relay, ready: false, expiresAtMs: msg.expires_at_ms, verifiedUntilMs: deadlineMs };
      this.remoteDelegatedSessions.set(relay.connection_id, session);
      this.scheduleRemoteDelegatedExpiry(session);
      reply = { type: "DelegatedSessionResult" };
      try {
        const result = await this.broker.call<{ verified_until: string }>("open_delegated_lead_session", {
          relay, key_id: msg.key_id, key_fingerprint_sha256: msg.key_fingerprint_sha256, deadline_ms: deadlineMs,
        });
        if (this.remoteDelegatedSessions.get(relay.connection_id) !== session) {
          await this.broker.call("close_delegated_lead_session", { relay }).catch(() => {});
          return;
        }
        session.verifiedUntilMs = Date.parse(result.verified_until);
        this.scheduleRemoteDelegatedExpiry(session);
        reply.verified_until_ms = session.verifiedUntilMs;
        session.ready = true;
      } catch (error) {
        reply.code = error instanceof HostBrokerError ? error.code : "delegated_session_failed";
      }
    } else {
      if (!current?.ready || !delegatedRelaySessionMatches(relay, current.relay) ||
          deadlineMs > current.expiresAtMs || !msg.envelope || typeof msg.envelope !== "object" ||
          Array.isArray(msg.envelope)) return;
      session = current;
      const envelope = msg.envelope as Record<string, unknown>;
      if (typeof envelope.command_id !== "string" || envelope.session_id !== relay.session_id ||
          envelope.device_id !== relay.device_id || envelope.device_generation !== relay.device_generation ||
          envelope.workspace_id !== relay.workspace_id || envelope.grant_id !== relay.grant_id ||
          envelope.grant_epoch !== relay.grant_epoch || envelope.lead_principal_id !== relay.lead_principal_id ||
          envelope.control_key_epoch !== relay.control_key_epoch) return;
      reply = { type: "DelegatedCommandResult", command_id: envelope.command_id };
      try {
        reply.payload = await this.broker.call("dispatch_delegated_lead_command", {
          relay, envelope, deadline_ms: deadlineMs,
        });
      } catch (error) {
        reply.code = error instanceof HostBrokerError ? error.code : "delegated_command_failed";
      }
    }
    if (this.ws !== ws || this.remoteDelegatedSessions.get(relay.connection_id) !== session ||
        this.nowMs() >= Math.min(deadlineMs, session.expiresAtMs)) return;
    if (typeof reply.code === "string" && !/^[a-z0-9_]{1,80}$/u.test(reply.code)) {
      reply.code = "delegated_request_failed";
    }
    const address = { lane: "delegated_lead", ...relay };
    let serialized = JSON.stringify({ ...reply, ...address });
    if (Buffer.byteLength(serialized, "utf8") > MAX_WS_FRAME_BYTES) {
      serialized = JSON.stringify({ ...address, type: reply.type, command_id: reply.command_id, code: "result_too_large" });
    }
    this.enqueueAndDrain(serialized, false, undefined, {
      sessionId: relay.session_id, connectionId: relay.connection_id, verifiedUntilMs: Math.min(deadlineMs, session.expiresAtMs),
    });
    if (msg.type === "open_delegated_session" && !session.ready) await this.closeRemoteDelegatedSession(session);
  }

  private recordFencedDelegatedSessionIds(sessionIds: readonly string[]): void {
    const newlyFenced = new Set<string>();
    for (const sid of sessionIds) {
      if (typeof sid !== "string" || sid.length === 0) continue;
      newlyFenced.add(sid);
      if (this.fencedDelegatedSessionIds.has(sid)) {
        this.fencedDelegatedSessionIds.delete(sid);
      } else if (this.fencedDelegatedSessionIds.size >= this.maxFencedDelegatedSessions) {
        const oldest = this.fencedDelegatedSessionIds.values().next().value;
        if (oldest !== undefined) {
          this.fencedDelegatedSessionIds.delete(oldest);
        }
      }
      this.fencedDelegatedSessionIds.add(sid);
    }
    if (newlyFenced.size > 0) {
      this.purgeDelegatedQueues((meta) => newlyFenced.has(meta.sessionId));
    }
  }

  /**
   * Forward an outbound Broker event to `host-relay` while enforcing:
   * - Workspace-lane closed-schema triple validation (drops any frame with extra keys or invalid state)
   * - Delegated-lead lane isolation preserving session/grant ownership and local fence cutoff
   * - Hard `<= 64 KiB` WS frame cap (auto-chunks oversize Owner/Delegated snapshots into `<= 48 KiB` chunks)
   * - Bounded `256 KiB` send queue and `<= 4` unacked chunks sliding window keyed by `(stream_id, chunk_index)`
   */
  handleBrokerOutboundEvent(event: BrokerOutboundEvent): void {
    if (event.lane === "control") {
      if (event.frame.type === "refresh_producer_ticket") {
        void this.refreshProducerTicketNow();
        return;
      }
      if (event.frame.type === "fetch_control_keys") {
        void this.courierControlKeys();
        return;
      }
      if (event.frame.type === "publish_account_identity") {
        // The broker asked, so publish now whatever an earlier failure scheduled.
        this.accountIdentityPublishPending = true;
        this.accountIdentityPublishNotBeforeMs = 0;
        void this.publishAccountIdentityIfPending();
        return;
      }
      if (event.frame.type === "relay_v2_session_closed") {
        const sid = event.frame.session_id;
        if (this.closedV2Sessions.size >= this.maxClosedV2Sessions) {
          const oldest = this.closedV2Sessions.values().next().value;
          if (oldest !== undefined) this.closedV2Sessions.delete(oldest);
        }
        this.closedV2Sessions.add(sid);
        this.v2InboundChains.delete(sid);
        this.sendQueue.purgeV2Session(sid);
        this.relayV2Sessions.delete(sid);
        if (event.frame.close_viewer && this.stockRelayNegotiated && this.state === "connected") {
          this.enqueueAndDrain(JSON.stringify({ type: "relay_v2_retire", session_id: sid }), false);
        }
        return;
      }
      if (event.frame.type === "fence_delegated_grant") {
        this.recordFencedDelegatedSessionIds(event.frame.session_ids);
        for (const session of this.remoteDelegatedSessions.values()) {
          if (session.relay.grant_id === event.frame.grant_id &&
              event.frame.session_ids.includes(session.relay.session_id)) {
            void this.closeRemoteDelegatedSession(session);
          }
        }
      }
      if (this.dropFenceFramesForTest) {
        return;
      }
      if (event.frame.type === "fence_delegated_grant") {
        const serialized = JSON.stringify({
          type: "fence_delegated_grant",
          grant_id: event.frame.grant_id,
          session_ids: event.frame.session_ids,
          reason: event.frame.reason,
        });
        if (this.state === "connected" && this.ws?.readyState === 1) {
          // A chunk waiting on a viewer ACK must never hold up a grant fence.
          assertWsFrameWithinLimit(serialized);
          this.ws.send(serialized);
        } else {
          this.enqueueAndDrain(serialized, false);
        }
        this.pumpPendingChunks();
        this.drainSendQueue();
        return;
      }
      // Exact cs-relay-v1 flat `fence_binding` schema accepted by `services/host-relay`.
      const serialized = JSON.stringify({
        type: "fence_binding",
        binding_id: event.frame.binding_id,
        binding_epoch: event.frame.binding_epoch,
        reason: event.frame.reason,
      });
      this.enqueueAndDrain(serialized, false);
      return;
    }

    if (event.lane === "workspace_status") {
      const validated = validateWorkspaceBeaconFrame(event.frame);
      if (!validated) {
        this.droppedInvalidBeacons += 1;
        return;
      }
      // Exact 6-key flat `agent_status_beacon` accepted by `services/host-relay`.
      const serialized = JSON.stringify(validated);
      this.enqueueAndDrain(serialized, false);
      return;
    }

    if (event.lane === "owner_v2") {
      const sid = event.frame.session_id;
      if (this.closedV2Sessions.has(sid)) {
        return;
      }
      const serialized = JSON.stringify(event.frame.wire_frame);
      if (Buffer.byteLength(serialized, "utf8") > MAX_WS_FRAME_BYTES) {
        return;
      }
      this.enqueueAndDrain(serialized, false, undefined, undefined, sid);
      return;
    }

    const deviceId = this.deviceId ?? "00000000-0000-0000-0000-000000000000";

    if (event.lane === "delegated_lead") {
      const controlKeyEpoch = this.producerControlKeyEpoch;
      if (!controlKeyEpoch || this.delegatedEpochChangePending) return;
      const remote = event.frame.connection_id ? this.remoteDelegatedSessions.get(event.frame.connection_id) : undefined;
      if (event.frame.connection_id) {
        const frameAddress = parseDelegatedRelaySession({ device_id: deviceId, device_generation: this.deviceGeneration, ...event.frame });
        if (!remote?.ready || !frameAddress || !delegatedRelaySessionMatches(remote.relay, frameAddress) ||
            remote.relay.control_key_epoch !== controlKeyEpoch ||
            this.nowMs() >= Math.min(remote.verifiedUntilMs, remote.expiresAtMs)) return;
        if (event.frame.verified_until_ms > remote.verifiedUntilMs) {
          remote.verifiedUntilMs = event.frame.verified_until_ms;
          this.scheduleRemoteDelegatedExpiry(remote);
        }
      }
      const delegatedMeta: DelegatedQueueMeta = {
        sessionId: event.frame.session_id,
        connectionId: event.frame.connection_id,
        verifiedUntilMs: Math.min(event.frame.verified_until_ms, remote?.expiresAtMs ?? Infinity),
      };
      // Drop any frame for a fenced or lease-expired delegated session before serializing/queuing.
      if (!this.isDelegatedMetaSendable(delegatedMeta)) {
        return;
      }
      const direct = JSON.stringify({
        type: "DelegatedThreadDelta",
        lane: "delegated_lead",
        device_id: deviceId,
        device_generation: this.deviceGeneration,
        control_key_epoch: controlKeyEpoch,
        connection_id: event.frame.connection_id,
        session_id: event.frame.session_id,
        grant_id: event.frame.grant_id,
        grant_epoch: event.frame.grant_epoch,
        workspace_id: event.frame.workspace_id,
        lead_principal_id: event.frame.lead_principal_id,
        binding_id: event.frame.binding_id,
        binding_epoch: event.frame.binding_epoch,
        thread_id: event.frame.thread_id,
        verified_until_ms: event.frame.verified_until_ms,
        payload: event.frame,
      });
      if (Buffer.byteLength(direct, "utf8") <= MAX_WS_FRAME_BYTES) {
        this.enqueueAndDrain(direct, false, undefined, delegatedMeta);
        return;
      }
      this.enqueueChunkedDelegatedPayload({
        deviceId,
        deviceGeneration: this.deviceGeneration,
        controlKeyEpoch,
        connectionId: event.frame.connection_id,
        queueDeadlineMs: delegatedMeta.verifiedUntilMs,
        sessionId: event.frame.session_id,
        grantId: event.frame.grant_id,
        grantEpoch: event.frame.grant_epoch,
        workspaceId: event.frame.workspace_id,
        leadPrincipalId: event.frame.lead_principal_id,
        bindingId: event.frame.binding_id,
        bindingEpoch: event.frame.binding_epoch,
        threadId: event.frame.thread_id,
        verifiedUntilMs: event.frame.verified_until_ms,
        innerJson: JSON.stringify(event.frame),
      });
      return;
    }

    if (event.frame.type === "hello_ack") {
      const helloId =
        typeof event.frame.hello_id === "string" && event.frame.hello_id.length > 0
          ? event.frame.hello_id
          : undefined;
      const helloAckWire = JSON.stringify({
        type: "hello_ack",
        lane: "owner",
        device_id: deviceId,
        device_generation: this.deviceGeneration,
        binding_id: event.frame.binding_id,
        binding_epoch: event.frame.binding_epoch,
        ...(helloId !== undefined ? { hello_id: helloId, request_id: helloId } : {}),
        payload: {
          binding_id: event.frame.binding_id,
          binding_epoch: event.frame.binding_epoch,
          ...(event.frame.native_thread_session ? { native_thread_session: true } : {}),
          engine_seq: event.frame.engine_seq,
          broker_time_ms: event.frame.broker_time_ms,
          timestamp: event.frame.timestamp,
          ...(helloId !== undefined ? { hello_id: helloId, request_id: helloId } : {}),
        },
      });
      this.enqueueAndDrain(helloAckWire, false);
      return;
    }

    // Owner lane: exact `cs-relay-v1` envelope (`ThreadSnapshot` | `ThreadDelta` | `PendingRequestResolved`)
    // if <= 64 KiB, else split into `<= 48 KiB` base64 `ChunkFrame` packets.
    const isNativeSnapshot =
      event.frame.type === "orchestration_v2_schedules_snapshot" ||
      ((event.frame.type === "orchestration_v2_shell_item" ||
        event.frame.type === "orchestration_v2_thread_item") &&
        event.frame.item.kind === "snapshot");
    const wireType =
      event.frame.type === "pending_request_resolved"
        ? "PendingRequestResolved"
        : isNativeSnapshot
          ? "ThreadSnapshot"
          : "ThreadDelta";
    const direct = JSON.stringify({
      type: wireType,
      lane: "owner",
      device_id: deviceId,
      device_generation: this.deviceGeneration,
      binding_id: event.frame.binding_id,
      binding_epoch: event.frame.binding_epoch,
      payload: event.frame,
    });
    const directBytes = Buffer.byteLength(direct, "utf8");
    // Installing a producer ticket starts all the broker's subscriptions before auth_ok.
    // Keep a frame of room for beacons and control traffic. Excess initial snapshots use
    // the same bounded, acknowledged stream as a snapshot larger than a single frame.
    const deferSnapshot = isNativeSnapshot && this.state !== "connected" &&
      this.sendQueue.queuedBytes + directBytes + MAX_WS_FRAME_BYTES > this.sendQueue.maxQueueBytes;
    if (directBytes <= MAX_WS_FRAME_BYTES && !deferSnapshot) {
      this.enqueueAndDrain(direct, false);
      return;
    }

    this.enqueueChunkedOwnerPayload({
      deviceId,
      deviceGeneration: this.deviceGeneration,
      bindingId: event.frame.binding_id,
      bindingEpoch: event.frame.binding_epoch,
      payloadKind: isNativeSnapshot ? "thread_snapshot" : "owner_envelope",
      innerJson: JSON.stringify(event.frame),
    });
  }

  private enqueueChunkedOwnerPayload(params: {
    readonly deviceId: string;
    readonly deviceGeneration: number;
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly payloadKind: "thread_snapshot" | "owner_envelope";
    readonly innerJson: string;
  }): void {
    const streamId = randomUUID();
    let chunks: ReturnType<typeof encodeChunkedFrames>;
    try {
      chunks = encodeChunkedFrames({
        chunkId: streamId,
        bindingId: params.bindingId,
        bindingEpoch: params.bindingEpoch,
        payloadKind: params.payloadKind,
        data: params.innerJson,
      });
    } catch (error) {
      if (!(error instanceof FramingLimitError)) throw error;
      this.lastError = error.message;
      closeForFrameLimit(this.ws, error.code);
      return;
    }
    if (this.pendingChunks.length + chunks.length > this.maxPendingChunks) {
      this.lastError = "Pending chunk stream ceiling exceeded.";
      closeForFrameLimit(this.ws, "backpressure_chunk_stream_full");
      return;
    }
    for (const chunk of chunks) {
      const serialized = JSON.stringify({
        type: "ChunkFrame",
        lane: "owner",
        device_id: params.deviceId,
        device_generation: params.deviceGeneration,
        binding_id: params.bindingId,
        binding_epoch: params.bindingEpoch,
        stream_id: chunk.chunk_id,
        chunk_index: chunk.chunk_index,
        chunk_total: chunk.total_chunks,
        encoding: "base64",
        payload: chunk.data_base64,
      });
      assertWsFrameWithinLimit(serialized);
      this.pendingChunks.push({
        frame: serialized,
        chunkKey: `${chunk.chunk_id}:${chunk.chunk_index}`,
      });
    }
    this.pumpPendingChunks();
  }

  private enqueueChunkedDelegatedPayload(params: {
    readonly deviceId: string;
    readonly deviceGeneration: number;
    readonly controlKeyEpoch: number;
    readonly connectionId?: string;
    readonly queueDeadlineMs: number;
    readonly sessionId: string;
    readonly grantId: string;
    readonly grantEpoch: number;
    readonly workspaceId: string;
    readonly leadPrincipalId: string;
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly threadId: string;
    readonly verifiedUntilMs: number;
    readonly innerJson: string;
  }): void {
    const delegatedMeta: DelegatedQueueMeta = {
      sessionId: params.sessionId,
      connectionId: params.connectionId,
      verifiedUntilMs: params.queueDeadlineMs,
    };
    if (!this.isDelegatedMetaSendable(delegatedMeta)) {
      return;
    }
    const streamId = randomUUID();
    const chunks = encodeChunkedFrames({
      chunkId: streamId,
      bindingId: params.bindingId,
      bindingEpoch: params.bindingEpoch,
      payloadKind: "owner_envelope",
      data: params.innerJson,
    });
    if (this.pendingDelegatedChunks.length + chunks.length > this.maxPendingChunks) {
      this.lastError = "Pending delegated chunk stream ceiling exceeded.";
      return;
    }
    for (const chunk of chunks) {
      const serialized = JSON.stringify({
        type: "ChunkFrame",
        lane: "delegated_lead",
        device_id: params.deviceId,
        device_generation: params.deviceGeneration,
        control_key_epoch: params.controlKeyEpoch,
        connection_id: params.connectionId,
        session_id: params.sessionId,
        grant_id: params.grantId,
        grant_epoch: params.grantEpoch,
        workspace_id: params.workspaceId,
        lead_principal_id: params.leadPrincipalId,
        binding_id: params.bindingId,
        binding_epoch: params.bindingEpoch,
        thread_id: params.threadId,
        verified_until_ms: params.verifiedUntilMs,
        stream_id: chunk.chunk_id,
        chunk_index: chunk.chunk_index,
        chunk_total: chunk.total_chunks,
        encoding: "base64",
        payload: chunk.data_base64,
      });
      assertWsFrameWithinLimit(serialized);
      this.pendingDelegatedChunks.push({
        frame: serialized,
        chunkKey: `${chunk.chunk_id}:${chunk.chunk_index}`,
        delegated: delegatedMeta,
      });
    }
    this.pumpPendingChunks();
  }

  private pumpPendingChunks(): void {
    // Chunks consume window slots only on dequeue. Before auth they would fill the
    // entire send queue without consuming a single slot, starving the next binding.
    if (this.state !== "connected" || this.ws?.readyState !== 1) return;
    this.pumpChunkQueue(this.pendingChunks, this.sendQueue);
    this.pumpChunkQueue(this.pendingDelegatedChunks, this.delegatedSendQueue);
  }

  private pumpChunkQueue(chunks: PendingOutboundChunk[], queue: BoundedSendQueue): void {
    while (chunks.length > 0 && queue.unackedChunks < queue.maxUnackedChunks) {
      const next = chunks[0]!;
      if (next.delegated && !this.isDelegatedMetaSendable(next.delegated)) {
        chunks.shift();
        continue;
      }
      const nextBytes = Buffer.byteLength(next.frame, "utf8");
      if (queue.queuedBytes + nextBytes > queue.maxQueueBytes) {
        break;
      }
      chunks.shift();
      this.enqueueAndDrain(next.frame, true, next.chunkKey, next.delegated);
    }
  }

  private enqueueAndDrain(
    frame: string,
    isChunk: boolean,
    chunkKey?: string,
    delegated?: DelegatedQueueMeta,
    v2SessionId?: string,
  ): void {
    if (delegated && !this.isDelegatedMetaSendable(delegated)) {
      return;
    }
    if (v2SessionId !== undefined && this.closedV2Sessions.has(v2SessionId)) {
      return;
    }
    try {
      const queue = delegated ? this.delegatedSendQueue : this.sendQueue;
      queue.enqueue(frame, isChunk, chunkKey, delegated, v2SessionId);
      this.drainSendQueue();
    } catch (err) {
      if (err instanceof FramingLimitError) {
        this.lastError = err.message;
        if (!delegated) closeForFrameLimit(this.ws, err.code);
      } else {
        throw err;
      }
    }
  }

  private drainSendQueue(): void {
    this.purgeDelegatedQueues((meta) => !this.isDelegatedMetaSendable(meta));
    if (!this.ws || this.state !== "connected" || this.ws.readyState !== 1) return;
    for (const queue of [this.sendQueue, this.delegatedSendQueue]) {
      while (true) {
        const next = queue.dequeueNextChecked((meta) => this.isDelegatedMetaSendable(meta));
        if (!next) break;
        assertWsFrameWithinLimit(next);
        this.ws.send(next);
      }
    }
  }

  private async handleDmImageChunkUpload(params: {
    readonly chunk: DmImageChunkInput;
    readonly deviceId: string;
    readonly deviceGeneration: number;
    readonly requestId?: string;
  }): Promise<void> {
    const { chunk, deviceId, deviceGeneration } = params;
    const streamId = chunk?.chunk_id ?? "";
    const reqId = params.requestId ?? (streamId || undefined);
    try {
      const result = await this.broker.call<{
        readonly complete: boolean;
        readonly verifiedMime?: string;
        readonly attachment?: ChatAttachmentRef;
      }>("upload_dm_image_chunk", { chunk });
      this.enqueueAndDrain(
        JSON.stringify({
          type: "ChunkAck",
          lane: "owner",
          device_id: deviceId,
          device_generation: deviceGeneration,
          binding_id: chunk?.binding_id ?? "-",
          binding_epoch: chunk?.binding_epoch ?? 0,
          payload: {
            ...(reqId !== undefined ? { request_id: reqId } : {}),
            stream_id: streamId,
            chunk_index: chunk?.chunk_index,
            complete: result.complete,
            ...(result.attachment !== undefined ? { attachment: result.attachment } : {}),
          },
        }),
        false,
      );
    } catch (err) {
      const code = (err as { code?: string }).code ?? "upload_rejected";
      const httpStatus = (err as { httpStatus?: number }).httpStatus ?? 403;
      this.emitUploadRejectedAck({
        deviceId,
        deviceGeneration,
        bindingId: chunk?.binding_id ?? "-",
        bindingEpoch: chunk?.binding_epoch ?? 0,
        streamId,
        requestId: reqId,
        code,
        httpStatus,
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private emitUploadRejectedAck(params: {
    readonly deviceId: string;
    readonly deviceGeneration: number;
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly streamId: string;
    readonly requestId?: string;
    readonly code: string;
    readonly httpStatus: number;
    readonly message: string;
  }): void {
    const { deviceId, deviceGeneration, bindingId, bindingEpoch, streamId, code, httpStatus, message } = params;
    const reqId = params.requestId ?? (streamId || undefined);
    this.enqueueAndDrain(
      JSON.stringify({
        type: "CommandAck",
        lane: "owner",
        device_id: deviceId,
        device_generation: deviceGeneration,
        binding_id: bindingId,
        binding_epoch: bindingEpoch,
        payload: {
          ...(streamId ? { command_id: streamId, upload_id: streamId, stream_id: streamId } : {}),
          ...(reqId !== undefined ? { request_id: reqId } : {}),
          ok: false,
          error: { code, httpStatus, message },
        },
      }),
      false,
    );
  }

  private async handleRelayMessage(rawData: unknown, sourceWs: RelayWebSocketLike): Promise<void> {
    const text =
      typeof rawData === "string"
        ? rawData
        : rawData instanceof Uint8Array
          ? Buffer.from(rawData).toString("utf8")
          : rawData instanceof ArrayBuffer
            ? Buffer.from(rawData).toString("utf8")
            : String(rawData ?? "");

    try {
      assertWsFrameWithinLimit(text);
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : "Frame exceeded 64 KiB.";
      closeForFrameLimit(sourceWs, "frame_too_large");
      return;
    }

    let msg: Record<string, unknown>;
    try {
      const parsed = JSON.parse(text) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
      msg = parsed as Record<string, unknown>;
    } catch {
      return;
    }

    if (msg.lane === "delegated_lead") {
      switch (msg.type) {
        case "open_delegated_session":
        case "close_delegated_session":
        case "reauth_delegated_session":
        case "DelegatedCommand":
          await this.handleDelegatedRelayRequest(msg, sourceWs);
          return;
        case "ChunkAck": {
          const relay = parseDelegatedRelaySession(msg);
          if (msg.connection_id !== undefined) {
            const session = relay && this.remoteDelegatedSessions.get(relay.connection_id);
            if (!relay || !session?.ready || !delegatedRelaySessionMatches(relay, session.relay)) return;
          }
          if (typeof msg.stream_id === "string" && Number.isSafeInteger(msg.chunk_index) &&
              this.delegatedSendQueue.ackChunk(`${msg.stream_id}:${msg.chunk_index}`,
                (meta) => !!meta && meta.connectionId === msg.connection_id)) {
            this.pumpPendingChunks();
            this.drainSendQueue();
          }
          return;
        }
        default:
          return;
      }
    }

    switch (msg.type) {
      case "auth_ok": {
        if (this.ws === sourceWs && (this.state === "authenticating" || this.state === "connecting")) {
          if (this.authTimer) {
            clearTimeout(this.authTimer);
            this.authTimer = null;
          }
          this.state = "connected";
          this.stockRelayNegotiated = Array.isArray(msg.capabilities) && msg.capabilities.includes(RELAY_STOCK_CAPABILITY);
          this.delegatedEpochChangePending = false;
          this.reconnectAttempts = 0;
          this.lastConnectedAt = new Date(this.nowMs()).toISOString();
          this.lastError = null;
          this.scheduleReauth();
          this.drainSendQueue();
          this.pumpPendingChunks();
          this.pendingAuthResolve?.();
        }
        return;
      }
      case "reauth_ok": {
        this.delegatedEpochChangePending = false;
        return;
      }
      case "pong":
      case "fence_ack": {
        return;
      }
      case "ping": {
        this.enqueueAndDrain(JSON.stringify({ type: "pong" }), false);
        return;
      }
      case "relay_v2_peer_closed": {
        const sid = typeof msg.session_id === "string" ? msg.session_id : "";
        if (this.stockRelayNegotiated && this.relayV2Sessions.delete(sid)) {
          await this.broker.call("relay_v2_close", { session_id: sid, reason: "peer_closed" }).catch(() => {});
        }
        return;
      }
      case "RelayHelloV2": {
        const sid = typeof msg.session_id === "string" ? msg.session_id : "";
        if (!sid) return;
        const prev = this.v2InboundChains.get(sid) ?? Promise.resolve();
        const next = prev
          .then(async () => {
            if (this.ws !== sourceWs || this.state !== "connected") return;
            try {
              const accepted = await this.broker.call<{
                readonly session_id: string;
                readonly server_hello: Record<string, unknown>;
                readonly server_finished: Record<string, unknown>;
              }>("relay_v2_hello", { frame: msg });
              if (this.ws !== sourceWs || this.state !== "connected" || this.closedV2Sessions.has(sid)) {
                await this.broker.call("relay_v2_close", { session_id: sid, reason: "producer_disconnected" }).catch(() => {});
                return;
              }
              this.relayV2Sessions.add(sid);
              const helloJson = JSON.stringify(accepted.server_hello);
              const finJson = JSON.stringify(accepted.server_finished);
              assertWsFrameWithinLimit(helloJson);
              assertWsFrameWithinLimit(finJson);
              this.enqueueAndDrain(helloJson, false, undefined, undefined, accepted.session_id);
              this.enqueueAndDrain(finJson, false, undefined, undefined, accepted.session_id);
            } catch {
              // Unauthorized or invalid RelayHelloV2 fails closed silently without leaking host state.
            }
          })
          .finally(() => {
            if (this.v2InboundChains.get(sid) === next) {
              this.v2InboundChains.delete(sid);
            }
          });
        this.v2InboundChains.set(sid, next);
        return;
      }
      case "RelayRecordV2": {
        const sid = typeof msg.session_id === "string" ? msg.session_id : "";
        if (!this.relayV2Sessions.has(sid) || this.closedV2Sessions.has(sid)) return;
        const queued = this.v2InboundCounts.get(sid) ?? 0;
        if (queued >= 32) {
          await this.broker.call("relay_v2_close", { session_id: sid, reason: "relay_queue_full" }).catch(() => {});
          return;
        }
        this.v2InboundCounts.set(sid, queued + 1);
        const prev = this.v2InboundChains.get(sid) ?? Promise.resolve();
        const next = prev
          .then(async () => {
            if (this.ws !== sourceWs || this.state !== "connected" || this.closedV2Sessions.has(sid)) return;
            try {
              await this.broker.call("relay_v2_record", { frame: msg, stock_relay: this.stockRelayNegotiated });
            } catch {
              // Fail-closed: Broker already closed the v2 session and emitted relay_v2_session_closed.
              this.sendQueue.purgeV2Session(sid);
            }
          })
          .finally(() => {
            if (this.ws === sourceWs) {
              const count = this.v2InboundCounts.get(sid) ?? 0;
              if (count <= 1) this.v2InboundCounts.delete(sid);
              else this.v2InboundCounts.set(sid, count - 1);
            }
            if (this.v2InboundChains.get(sid) === next) {
              this.v2InboundChains.delete(sid);
            }
          });
        this.v2InboundChains.set(sid, next);
        return;
      }
      case "hello": {
        const bindingId = typeof msg.binding_id === "string" ? msg.binding_id : "";
        const bindingEpoch =
          typeof msg.binding_epoch === "number"
            ? msg.binding_epoch
            : bindingId === "-"
              ? 0
              : 1;
        if (!bindingId) return;
        const payloadObj =
          msg.payload && typeof msg.payload === "object" && !Array.isArray(msg.payload)
            ? (msg.payload as Record<string, unknown>)
            : null;
        const sinceSeq =
          typeof payloadObj?.since_seq === "number"
            ? payloadObj.since_seq
            : typeof payloadObj?.last_engine_seq === "number"
              ? payloadObj.last_engine_seq
              : typeof msg.seq === "number"
                ? msg.seq
                : undefined;
        const requestSnapshot = payloadObj?.request_snapshot === true;
        const helloId =
          typeof msg.hello_id === "string" && msg.hello_id.length > 0
            ? msg.hello_id
            : typeof payloadObj?.hello_id === "string" && payloadObj.hello_id.length > 0
              ? payloadObj.hello_id
              : typeof msg.request_id === "string" && msg.request_id.length > 0
                ? msg.request_id
                : typeof payloadObj?.request_id === "string" && payloadObj.request_id.length > 0
                  ? payloadObj.request_id
                  : undefined;
        const threadId =
          typeof payloadObj?.thread_id === "string" && payloadObj.thread_id.length > 0
            ? payloadObj.thread_id
            : undefined;
        const deviceId =
          typeof msg.device_id === "string"
            ? msg.device_id
            : this.deviceId ?? "00000000-0000-0000-0000-000000000000";
        const deviceGeneration =
          typeof msg.device_generation === "number" ? msg.device_generation : this.deviceGeneration;
        try {
          const res = await this.broker.call<ViewerHelloResult>("hello", {
            binding_id: bindingId,
            binding_epoch: bindingEpoch,
            ...(sinceSeq !== undefined ? { since_seq: sinceSeq } : {}),
            ...(requestSnapshot ? { request_snapshot: true } : {}),
            ...(helloId !== undefined ? { hello_id: helloId } : {}),
            ...(threadId !== undefined ? { thread_id: threadId } : {}),
          });
          if (!res.hello_ack_emitted) {
            const ackHelloId = res.hello_id ?? helloId;
            this.enqueueAndDrain(
              JSON.stringify({
                type: "hello_ack",
                lane: "owner",
                device_id: deviceId,
                device_generation: deviceGeneration,
                binding_id: res.binding_id,
                binding_epoch: res.binding_epoch,
                ...(ackHelloId !== undefined ? { hello_id: ackHelloId, request_id: ackHelloId } : {}),
                payload: {
                  binding_id: res.binding_id,
                  binding_epoch: res.binding_epoch,
                  engine_seq: res.engine_seq,
                  broker_time_ms: res.broker_time_ms,
                  timestamp: res.timestamp,
                  ...(ackHelloId !== undefined ? { hello_id: ackHelloId, request_id: ackHelloId } : {}),
                },
              }),
              false,
            );
          }
        } catch {
          // Unauthorized or stale-epoch hello is rejected silently without leaking host state.
        }
        return;
      }
      case "ChunkAck":
      case "chunk_ack": {
        const payloadObj =
          msg.payload && typeof msg.payload === "object" && !Array.isArray(msg.payload)
            ? (msg.payload as Record<string, unknown>)
            : null;
        const streamId =
          typeof payloadObj?.stream_id === "string"
            ? payloadObj.stream_id
            : typeof msg.stream_id === "string"
              ? msg.stream_id
              : "";
        const chunkIndex =
          typeof payloadObj?.chunk_index === "number"
            ? payloadObj.chunk_index
            : typeof msg.chunk_index === "number"
              ? msg.chunk_index
              : -1;
        if (!streamId || !Number.isSafeInteger(chunkIndex) || chunkIndex < 0) {
          return;
        }
        const released = this.sendQueue.ackChunk(`${streamId}:${chunkIndex}`);
        if (released) {
          this.pumpPendingChunks();
          this.drainSendQueue();
        }
        return;
      }
      case "OwnerCommand":
      case "owner_command": {
        const isWireEnvelope = msg.type === "OwnerCommand";
        const payloadObj =
          isWireEnvelope && msg.payload && typeof msg.payload === "object" && !Array.isArray(msg.payload)
            ? (msg.payload as Record<string, unknown>)
            : null;
        const envelope = isWireEnvelope
          ? (payloadObj && "envelope" in payloadObj ? payloadObj.envelope : msg.payload)
          : msg.envelope;
        const envelopeObj =
          envelope && typeof envelope === "object" && !Array.isArray(envelope)
            ? (envelope as Record<string, unknown>)
            : null;
        // ALWAYS preserve the exact signed `command_id` for correlation — never invent a random ID!
        const signedCommandId =
          typeof envelopeObj?.command_id === "string" && envelopeObj.command_id.length > 0
            ? envelopeObj.command_id
            : typeof payloadObj?.command_id === "string" && payloadObj.command_id.length > 0
              ? payloadObj.command_id
              : typeof msg.command_id === "string" && msg.command_id.length > 0
                ? msg.command_id
                : undefined;
        const reqId =
          signedCommandId ??
          (typeof msg.request_id === "string" && msg.request_id.length > 0
            ? msg.request_id
            : typeof payloadObj?.request_id === "string" && payloadObj.request_id.length > 0
              ? payloadObj.request_id
              : undefined);
        const replyBindingId =
          typeof msg.binding_id === "string"
            ? msg.binding_id
            : typeof envelopeObj?.binding_id === "string"
              ? envelopeObj.binding_id
              : "-";
        const replyBindingEpoch =
          typeof msg.binding_epoch === "number"
            ? msg.binding_epoch
            : typeof envelopeObj?.binding_epoch === "number"
              ? envelopeObj.binding_epoch
              : replyBindingId === "-"
                ? 0
                : 1;
        const deviceId =
          typeof msg.device_id === "string"
            ? msg.device_id
            : this.deviceId ?? "00000000-0000-0000-0000-000000000000";
        const deviceGeneration = typeof msg.device_generation === "number" ? msg.device_generation : this.deviceGeneration;
        try {
          if (envelopeObj?.command_kind === "binding.bind") {
            await this.refreshProducerTicketBestEffort();
          }
          // Forward completely opaque to Host Broker (Bridge never decrypts secretRequest.respond).
          const ack = await this.broker.call<Record<string, unknown>>("dispatch_owner_command", {
            envelope,
          });
          const resolvedCommandId =
            signedCommandId ??
            (typeof ack?.command_id === "string" && ack.command_id.length > 0 ? ack.command_id : undefined);
          const commandAckEnvelope = {
            type: "CommandAck",
            lane: "owner",
            device_id: deviceId,
            device_generation: deviceGeneration,
            binding_id: replyBindingId,
            binding_epoch: replyBindingEpoch,
            payload: {
              ...(resolvedCommandId !== undefined ? { command_id: resolvedCommandId } : {}),
              ...(reqId !== undefined ? { request_id: reqId } : resolvedCommandId !== undefined ? { request_id: resolvedCommandId } : {}),
              ok: true,
              ack,
            },
          };
          const serializedAck = JSON.stringify(commandAckEnvelope);
          if (Buffer.byteLength(serializedAck, "utf8") <= MAX_WS_FRAME_BYTES) {
            this.enqueueAndDrain(serializedAck, false);
          } else {
            this.enqueueChunkedOwnerPayload({
              deviceId,
              deviceGeneration,
              bindingId: replyBindingId,
              bindingEpoch: replyBindingEpoch,
              payloadKind: "owner_envelope",
              innerJson: serializedAck,
            });
          }
        } catch (err) {
          const code = (err as { code?: string }).code ?? "broker_rejected";
          const httpStatus = (err as { httpStatus?: number }).httpStatus ?? 403;
          this.enqueueAndDrain(
            JSON.stringify({
              type: "CommandAck",
              lane: "owner",
              device_id: deviceId,
              device_generation: deviceGeneration,
              binding_id: replyBindingId,
              binding_epoch: replyBindingEpoch,
              payload: {
                ...(signedCommandId !== undefined ? { command_id: signedCommandId } : {}),
                ...(reqId !== undefined ? { request_id: reqId } : {}),
                ok: false,
                error: { code, httpStatus, message: err instanceof Error ? err.message : String(err) },
              },
            }),
            false,
          );
        }
        return;
      }
      case "teammate_turn": {
        const turnObj =
          msg.turn && typeof msg.turn === "object" && !Array.isArray(msg.turn)
            ? (msg.turn as Record<string, unknown>)
            : null;
        const commandId = typeof turnObj?.command_id === "string" ? turnObj.command_id : undefined;
        const reqId = typeof msg.request_id === "string" ? msg.request_id : commandId;
        try {
          const ack = await this.broker.call<Record<string, unknown>>("dispatch_teammate_turn", {
            turn: msg.turn,
          });
          this.enqueueAndDrain(
            JSON.stringify({
              type: "command_ack",
              ...(commandId !== undefined ? { command_id: commandId } : {}),
              ...(reqId !== undefined ? { request_id: reqId } : {}),
              ok: true,
              ack,
            }),
            false,
          );
        } catch (err) {
          const code = (err as { code?: string }).code ?? "broker_rejected";
          const httpStatus = (err as { httpStatus?: number }).httpStatus ?? 403;
          this.enqueueAndDrain(
            JSON.stringify({
              type: "command_ack",
              ...(commandId !== undefined ? { command_id: commandId } : {}),
              ...(reqId !== undefined ? { request_id: reqId } : {}),
              ok: false,
              error: { code, httpStatus, message: err instanceof Error ? err.message : String(err) },
            }),
            false,
          );
        }
        return;
      }
      case "ChunkFrame": {
        const rawKind = typeof msg.kind === "string" ? msg.kind : typeof msg.payload_kind === "string" ? msg.payload_kind : undefined;
        if (rawKind !== undefined && rawKind !== "dm_image" && rawKind !== "dm_image_upload") {
          return;
        }
        const streamId = typeof msg.stream_id === "string" ? msg.stream_id : "";
        const chunkIndex = typeof msg.chunk_index === "number" ? msg.chunk_index : -1;
        const chunkTotal = typeof msg.chunk_total === "number" ? msg.chunk_total : -1;
        const bindingId = typeof msg.binding_id === "string" ? msg.binding_id : "";
        const bindingEpoch = typeof msg.binding_epoch === "number" ? msg.binding_epoch : 0;
        const encoding = typeof msg.encoding === "string" ? msg.encoding : undefined;
        const payloadData = typeof msg.payload === "string" ? msg.payload : null;
        const deviceId =
          typeof msg.device_id === "string"
            ? msg.device_id
            : this.deviceId ?? "00000000-0000-0000-0000-000000000000";
        const deviceGeneration =
          typeof msg.device_generation === "number" ? msg.device_generation : this.deviceGeneration;
        if (!streamId || !bindingId) {
          return;
        }
        if (
          !Number.isSafeInteger(chunkIndex) ||
          chunkIndex < 0 ||
          !Number.isSafeInteger(chunkTotal) ||
          chunkTotal < 1 ||
          chunkIndex >= chunkTotal ||
          payloadData === null
        ) {
          this.emitUploadRejectedAck({
            deviceId,
            deviceGeneration,
            bindingId,
            bindingEpoch,
            streamId,
            requestId: streamId,
            code: "invalid_dm_image_chunk",
            httpStatus: 400,
            message: "Invalid outer ChunkFrame indices or payload.",
          });
          return;
        }

        const isWrappedDmImageChunk =
          encoding === "dm_image_chunk" ||
          (encoding !== "base64" && payloadData.trimStart().startsWith("{"));

        let chunk: DmImageChunkInput;
        if (isWrappedDmImageChunk) {
          const parsed = parseDmImageChunkPayload({
            rawPayload: payloadData,
            outerStreamId: streamId,
            outerBindingId: bindingId,
            outerBindingEpoch: bindingEpoch,
            outerChunkIndex: chunkIndex,
            outerChunkTotal: chunkTotal,
          });
          if (!parsed.ok) {
            this.emitUploadRejectedAck({
              deviceId,
              deviceGeneration,
              bindingId,
              bindingEpoch,
              streamId,
              requestId: streamId,
              code: parsed.code,
              httpStatus: 400,
              message: parsed.message,
            });
            return;
          }
          chunk = parsed.chunk;
        } else if (encoding !== undefined && encoding !== "base64") {
          this.emitUploadRejectedAck({
            deviceId,
            deviceGeneration,
            bindingId,
            bindingEpoch,
            streamId,
            requestId: streamId,
            code: "invalid_dm_image_chunk",
            httpStatus: 400,
            message: `Unsupported ChunkFrame encoding: ${encoding}`,
          });
          return;
        } else {
          // Backwards-compatible raw base64 ChunkFrame (optional top-level total_bytes/total_sha256).
          chunk = {
            type: "ChunkFrame",
            chunk_id: streamId,
            binding_id: bindingId,
            binding_epoch: bindingEpoch,
            payload_kind: "dm_image",
            chunk_index: chunkIndex,
            total_chunks: chunkTotal,
            ...(typeof msg.total_bytes === "number" ? { total_bytes: msg.total_bytes } : {}),
            ...(typeof msg.total_sha256 === "string" ? { total_sha256: msg.total_sha256 } : {}),
            data_base64: payloadData,
          };
        }

        await this.handleDmImageChunkUpload({
          chunk,
          deviceId,
          deviceGeneration,
          requestId: streamId,
        });
        return;
      }
      case "dm_image_chunk": {
        const chunk = msg.chunk as DmImageChunkInput;
        const deviceId =
          typeof msg.device_id === "string"
            ? msg.device_id
            : this.deviceId ?? "00000000-0000-0000-0000-000000000000";
        const deviceGeneration =
          typeof msg.device_generation === "number" ? msg.device_generation : this.deviceGeneration;
        const reqId =
          typeof msg.request_id === "string" && msg.request_id.length > 0
            ? msg.request_id
            : chunk?.chunk_id;
        await this.handleDmImageChunkUpload({
          chunk,
          deviceId,
          deviceGeneration,
          requestId: reqId,
        });
        return;
      }
      default:
        // Ignore unrecognized control frames rather than crashing or escalating.
        return;
    }
  }
}
