/**
 * Relay/Bridge frame budgets, `<= 64 KiB` frame enforcement, `<= 48 KiB` chunking & sliding
 * window queues, Workspace-lane strict 6-key beacon validator, and Owner DM image magic-byte check.
 */
import { createHash } from "node:crypto";
import { type AgentStatusBeacon, isRunState } from "../engine-adapter/types.js";

export const MAX_WS_FRAME_BYTES = 65_536; // 64 KiB hard WS maxPayload
export const MAX_LOGICAL_CHUNK_BYTES = 49_152; // 48 KiB max encoded chunk payload inside 64 KiB frame
export const MAX_RAW_BYTES_PER_BASE64_CHUNK = 36_864; // 36 KiB raw -> 49,152 B base64 (exact 48 KiB encoded)
export const MAX_UNACKED_CHUNKS = 4; // <= ~198 KiB in flight, strictly below 256 KiB per-conn queue
export const MAX_PER_CONN_QUEUE_BYTES = 262_144; // 256 KiB per-connection queue ceiling
export const MAX_GLOBAL_QUEUE_BYTES = 33_554_432; // 32 MiB relay global queue ceiling
export const MAX_DM_IMAGE_BYTES = 10_485_760; // 10 MiB Owner DM image upload ceiling
export const MAX_FIRST_AUTH_FRAME_BYTES = 4_096; // 4 KiB browser first-frame auth cap
export const MAX_AUTH_HEADER_BYTES = 16_384; // 16 KiB native Authorization: Bearer upgrade cap
export const UNAUTH_HANDSHAKE_DEADLINE_MS = 5_000;

export const ALLOWED_DM_IMAGE_MIMES: ReadonlySet<string> = Object.freeze(
  new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]),
);

export const WORKSPACE_BEACON_ALLOWED_KEYS: readonly string[] = Object.freeze([
  "type",
  "workspace_id",
  "principal_id",
  "binding_epoch",
  "state",
  "updated_at",
]);

export class FramingLimitError extends Error {
  readonly code: string;
  readonly wsCloseCode: number;

  constructor(code: string, message: string, wsCloseCode = 1009) {
    super(message);
    this.name = "FramingLimitError";
    this.code = code;
    this.wsCloseCode = wsCloseCode;
  }
}

/**
 * Enforce the `64 KiB` (`65,536` byte) single-frame ceiling before parsing or sending.
 */
export function assertWsFrameWithinLimit(frame: string | Uint8Array): number {
  const bytes = typeof frame === "string" ? Buffer.byteLength(frame, "utf8") : frame.byteLength;
  if (bytes > MAX_WS_FRAME_BYTES) {
    throw new FramingLimitError(
      "frame_too_large",
      `WebSocket frame (${bytes} bytes) exceeds hard ${MAX_WS_FRAME_BYTES}-byte limit.`,
      1009,
    );
  }
  return bytes;
}

/**
 * Strict closed-schema validation for Workspace-lane `AgentStatusBeacon` frames.
 * Rejects unknown/extra keys, non-enum states, invalid binding_epoch, or malformed fields.
 */
export function validateWorkspaceBeaconFrame(raw: unknown): AgentStatusBeacon | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== WORKSPACE_BEACON_ALLOWED_KEYS.length) return null;
  for (const key of keys) {
    if (!WORKSPACE_BEACON_ALLOWED_KEYS.includes(key)) return null;
  }
  if (obj.type !== "agent_status_beacon") return null;
  if (typeof obj.workspace_id !== "string" || obj.workspace_id.trim().length === 0) return null;
  if (typeof obj.principal_id !== "string" || obj.principal_id.trim().length === 0) return null;
  if (typeof obj.binding_epoch !== "number" || !Number.isSafeInteger(obj.binding_epoch) || obj.binding_epoch < 1) {
    return null;
  }
  if (!isRunState(obj.state)) return null;
  if (typeof obj.updated_at !== "string" || Number.isNaN(Date.parse(obj.updated_at))) return null;

  return {
    type: "agent_status_beacon",
    workspace_id: obj.workspace_id,
    principal_id: obj.principal_id,
    binding_epoch: obj.binding_epoch,
    state: obj.state,
    updated_at: obj.updated_at,
  };
}

export interface ChunkFrame {
  readonly type: "chunk_frame";
  readonly chunk_id: string;
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly payload_kind: "thread_snapshot" | "dm_image_upload" | "owner_envelope";
  readonly chunk_index: number;
  readonly total_chunks: number;
  readonly total_bytes: number;
  readonly total_sha256: string;
  readonly data_base64: string;
}

/**
 * Inbound DM image chunk shape accepted by Host Broker.
 * Supports both full `ChunkFrame` (`dm_image_chunk`) and wire `cs-relay-v1` `ChunkFrame`
 * where `total_bytes` / `total_sha256` come authoritatively from signed `attachment.upload.init`.
 */
export interface DmImageChunkInput {
  readonly type?: "chunk_frame" | "ChunkFrame";
  readonly chunk_id: string;
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly payload_kind?: ChunkFrame["payload_kind"] | "dm_image";
  readonly chunk_index: number;
  readonly total_chunks: number;
  readonly total_bytes?: number;
  readonly total_sha256?: string;
  readonly data_base64: string;
}

/**
 * Split a binary or UTF-8 payload into `ChunkFrame` objects whose base64 chunk payload is
 * `<= 48 KiB` (`49,152` bytes) and whose full JSON serialized frame is strictly `<= 64 KiB`.
 */
export function encodeChunkedFrames(params: {
  readonly chunkId: string;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly payloadKind: ChunkFrame["payload_kind"];
  readonly data: Uint8Array | string;
  readonly maxTotalBytes?: number;
}): readonly ChunkFrame[] {
  const raw = typeof params.data === "string" ? Buffer.from(params.data, "utf8") : Buffer.from(params.data);
  const maxTotal = params.maxTotalBytes ?? MAX_DM_IMAGE_BYTES;
  if (raw.byteLength > maxTotal) {
    throw new FramingLimitError(
      "payload_exceeds_ceiling",
      `Payload (${raw.byteLength} bytes) exceeds maximum ceiling (${maxTotal} bytes).`,
      1009,
    );
  }
  const totalSha256 = createHash("sha256").update(raw).digest("hex");
  const totalChunks = Math.max(1, Math.ceil(raw.byteLength / MAX_RAW_BYTES_PER_BASE64_CHUNK));
  const frames: ChunkFrame[] = [];

  for (let i = 0; i < totalChunks; i += 1) {
    const start = i * MAX_RAW_BYTES_PER_BASE64_CHUNK;
    const slice = raw.subarray(start, Math.min(raw.byteLength, start + MAX_RAW_BYTES_PER_BASE64_CHUNK));
    const dataBase64 = slice.toString("base64");
    if (Buffer.byteLength(dataBase64, "utf8") > MAX_LOGICAL_CHUNK_BYTES) {
      throw new FramingLimitError("chunk_payload_too_large", "Encoded chunk payload exceeds 48 KiB.", 1009);
    }
    const frame: ChunkFrame = {
      type: "chunk_frame",
      chunk_id: params.chunkId,
      binding_id: params.bindingId,
      binding_epoch: params.bindingEpoch,
      payload_kind: params.payloadKind,
      chunk_index: i,
      total_chunks: totalChunks,
      total_bytes: raw.byteLength,
      total_sha256: totalSha256,
      data_base64: dataBase64,
    };
    assertWsFrameWithinLimit(JSON.stringify(frame));
    frames.push(frame);
  }
  return frames;
}

interface ActiveReassembly {
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly payloadKind: ChunkFrame["payload_kind"];
  readonly totalChunks: number;
  readonly totalBytes: number;
  readonly totalSha256: string;
  readonly parts: Map<number, Buffer>;
  receivedBytes: number;
}

/**
 * Bounded chunk reassembler with SHA-256 digest verification and strict total byte caps.
 */
export class ChunkReassembler {
  private readonly active = new Map<string, ActiveReassembly>();
  private readonly maxConcurrentStreams: number;
  private readonly maxTotalBytes: number;

  constructor(options?: { readonly maxConcurrentStreams?: number; readonly maxTotalBytes?: number }) {
    this.maxConcurrentStreams = options?.maxConcurrentStreams ?? 8;
    this.maxTotalBytes = options?.maxTotalBytes ?? MAX_DM_IMAGE_BYTES;
  }

  push(frame: ChunkFrame): { readonly complete: false } | { readonly complete: true; readonly data: Buffer } {
    assertWsFrameWithinLimit(JSON.stringify(frame));
    if (Buffer.byteLength(frame.data_base64, "utf8") > MAX_LOGICAL_CHUNK_BYTES) {
      throw new FramingLimitError("chunk_payload_too_large", "Chunk data exceeds 48 KiB logical limit.", 1009);
    }
    if (
      !Number.isInteger(frame.total_chunks) ||
      frame.total_chunks < 1 ||
      !Number.isInteger(frame.chunk_index) ||
      frame.chunk_index < 0 ||
      frame.chunk_index >= frame.total_chunks
    ) {
      throw new FramingLimitError("invalid_chunk_index", "Chunk index/count out of range.", 1008);
    }
    if (!Number.isInteger(frame.total_bytes) || frame.total_bytes < 0 || frame.total_bytes > this.maxTotalBytes) {
      throw new FramingLimitError("payload_exceeds_ceiling", "Declared chunked total_bytes exceeds ceiling.", 1009);
    }
    if (!/^[0-9a-f]{64}$/.test(frame.total_sha256)) {
      throw new FramingLimitError("invalid_chunk_digest", "Chunk total_sha256 must be 64 lowercase hex chars.", 1008);
    }

    const chunkBuf = Buffer.from(frame.data_base64, "base64");
    let state = this.active.get(frame.chunk_id);
    if (!state) {
      if (this.active.size >= this.maxConcurrentStreams) {
        throw new FramingLimitError("too_many_chunk_streams", "Concurrent chunk reassembly limit exceeded.", 1008);
      }
      state = {
        bindingId: frame.binding_id,
        bindingEpoch: frame.binding_epoch,
        payloadKind: frame.payload_kind,
        totalChunks: frame.total_chunks,
        totalBytes: frame.total_bytes,
        totalSha256: frame.total_sha256,
        parts: new Map(),
        receivedBytes: 0,
      };
      this.active.set(frame.chunk_id, state);
    } else {
      if (
        state.bindingId !== frame.binding_id ||
        state.bindingEpoch !== frame.binding_epoch ||
        state.totalChunks !== frame.total_chunks ||
        state.totalBytes !== frame.total_bytes ||
        state.totalSha256 !== frame.total_sha256
      ) {
        this.active.delete(frame.chunk_id);
        throw new FramingLimitError("chunk_metadata_mismatch", "Conflicting chunk stream metadata.", 1008);
      }
    }

    if (!state.parts.has(frame.chunk_index)) {
      if (state.receivedBytes + chunkBuf.byteLength > state.totalBytes) {
        this.active.delete(frame.chunk_id);
        throw new FramingLimitError("chunk_overflow", "Received chunk bytes exceed declared total_bytes.", 1009);
      }
      state.parts.set(frame.chunk_index, chunkBuf);
      state.receivedBytes += chunkBuf.byteLength;
    }

    if (state.parts.size < state.totalChunks) {
      return { complete: false };
    }

    this.active.delete(frame.chunk_id);
    const ordered: Buffer[] = [];
    for (let i = 0; i < state.totalChunks; i += 1) {
      const part = state.parts.get(i);
      if (!part) {
        throw new FramingLimitError("chunk_missing", `Missing chunk index ${i}.`, 1008);
      }
      ordered.push(part);
    }
    const merged = Buffer.concat(ordered);
    if (merged.byteLength !== state.totalBytes) {
      throw new FramingLimitError("chunk_size_mismatch", "Reassembled size does not match total_bytes.", 1008);
    }
    const actualSha = createHash("sha256").update(merged).digest("hex");
    if (actualSha !== state.totalSha256) {
      throw new FramingLimitError("chunk_sha256_mismatch", "Reassembled payload SHA-256 mismatch.", 1008);
    }
    return { complete: true, data: merged };
  }

  clearBinding(bindingId: string): void {
    for (const [chunkId, state] of this.active.entries()) {
      if (state.bindingId === bindingId) {
        this.active.delete(chunkId);
      }
    }
  }
}

export interface DelegatedQueueMeta {
  readonly sessionId: string;
  readonly connectionId?: string;
  readonly verifiedUntilMs: number;
}

/**
 * Bounded per-connection send queue enforcing the `256 KiB` queue ceiling and `<= 4` unacked
 * chunk sliding window keyed by `(stream_id, chunk_index)` so duplicate ACKs across multiple
 * viewers can never double-release window slots. Fails closed with close code `1008`
 * (backpressure) rather than buffering unbounded memory.
 */
export class BoundedSendQueue {
  private readonly items: Array<{
    readonly frame: string;
    readonly bytes: number;
    readonly isChunk: boolean;
    readonly chunkKey?: string;
    readonly delegated?: DelegatedQueueMeta;
    readonly v2SessionId?: string;
  }> = [];
  private queuedBytesCount = 0;
  private readonly inFlightChunks = new Map<string, DelegatedQueueMeta | undefined>();
  private unkeyedInFlightChunks = 0;
  readonly maxQueueBytes: number;
  readonly maxUnackedChunks: number;

  constructor(options?: { readonly maxQueueBytes?: number; readonly maxUnackedChunks?: number }) {
    this.maxQueueBytes = options?.maxQueueBytes ?? MAX_PER_CONN_QUEUE_BYTES;
    this.maxUnackedChunks = options?.maxUnackedChunks ?? MAX_UNACKED_CHUNKS;
  }

  get queuedBytes(): number {
    return this.queuedBytesCount;
  }

  get length(): number {
    return this.items.length;
  }

  get unackedChunks(): number {
    return this.inFlightChunks.size + this.unkeyedInFlightChunks;
  }

  hasInFlightChunk(chunkKey: string): boolean {
    return this.inFlightChunks.has(chunkKey);
  }

  enqueue(
    frame: string,
    isChunk = false,
    chunkKey?: string,
    delegated?: DelegatedQueueMeta,
    v2SessionId?: string,
  ): void {
    const bytes = assertWsFrameWithinLimit(frame);
    if (this.queuedBytesCount + bytes > this.maxQueueBytes) {
      throw new FramingLimitError(
        "backpressure_queue_full",
        `Per-connection queue budget (${this.maxQueueBytes} bytes) exceeded.`,
        1008,
      );
    }
    this.items.push({
      frame,
      bytes,
      isChunk,
      ...(chunkKey !== undefined ? { chunkKey } : {}),
      ...(delegated !== undefined ? { delegated } : {}),
      ...(v2SessionId !== undefined ? { v2SessionId } : {}),
    });
    this.queuedBytesCount += bytes;
  }

  /**
   * Reclaim queued bytes for a closed or revoked Relay E2EE v2 session before transmit.
   */
  purgeV2Session(sessionId: string): number {
    let removed = 0;
    for (let i = this.items.length - 1; i >= 0; i -= 1) {
      const item = this.items[i]!;
      if (item.v2SessionId === sessionId) {
        this.items.splice(i, 1);
        this.queuedBytesCount -= item.bytes;
        removed += 1;
      }
    }
    return removed;
  }

  /**
   * Reclaim queued bytes and in-flight window slots for fenced or expired delegated entries.
   */
  purgeDelegated(predicate: (meta: DelegatedQueueMeta) => boolean): number {
    let removed = 0;
    for (let i = this.items.length - 1; i >= 0; i -= 1) {
      const item = this.items[i]!;
      if (item.delegated !== undefined && predicate(item.delegated)) {
        this.items.splice(i, 1);
        this.queuedBytesCount -= item.bytes;
        removed += 1;
      }
    }
    for (const [chunkKey, delegated] of this.inFlightChunks) {
      if (delegated && predicate(delegated)) this.inFlightChunks.delete(chunkKey);
    }
    return removed;
  }

  canSendNext(): boolean {
    const next = this.items[0];
    if (!next) return false;
    if (next.isChunk && this.unackedChunks >= this.maxUnackedChunks) return false;
    return true;
  }

  dequeueNext(): string | null {
    return this.dequeueNextChecked();
  }

  /**
   * Dequeue the next sendable frame, dropping any queued delegated entries that fail
   * `allowDelegated` right before final transmit without consuming chunk window slots.
   */
  dequeueNextChecked(allowDelegated?: (meta: DelegatedQueueMeta) => boolean): string | null {
    while (this.items.length > 0) {
      const head = this.items[0]!;
      if (head.delegated !== undefined && allowDelegated && !allowDelegated(head.delegated)) {
        this.items.shift();
        this.queuedBytesCount -= head.bytes;
        continue;
      }
      if (head.isChunk && this.unackedChunks >= this.maxUnackedChunks) {
        return null;
      }
      const item = this.items.shift()!;
      this.queuedBytesCount -= item.bytes;
      if (item.isChunk) {
        if (item.chunkKey !== undefined) {
          this.inFlightChunks.set(item.chunkKey, item.delegated);
        } else {
          this.unkeyedInFlightChunks += 1;
        }
      }
      return item.frame;
    }
    return null;
  }

  /**
   * Release one sliding-window slot for an acknowledged in-flight chunk.
   * When `chunkKey` (`${stream_id}:${chunk_index}`) is supplied, only releases if that exact
   * chunk is currently in-flight — duplicate ACKs from multiple viewers return `false` and
   * never double-release window capacity.
   */
  ackChunk(chunkKey?: string, matches?: (meta: DelegatedQueueMeta | undefined) => boolean): boolean {
    if (chunkKey !== undefined) {
      if (matches && !matches(this.inFlightChunks.get(chunkKey))) return false;
      return this.inFlightChunks.delete(chunkKey);
    }
    if (this.unkeyedInFlightChunks > 0) {
      this.unkeyedInFlightChunks -= 1;
      return true;
    }
    return false;
  }

  clear(): void {
    this.items.length = 0;
    this.queuedBytesCount = 0;
    this.inFlightChunks.clear();
    this.unkeyedInFlightChunks = 0;
  }
}

/**
 * Verify Owner DM image magic bytes against allowed MIME types (`image/{png,jpeg,webp,gif}`).
 * Returns the detected MIME type or null if unrecognized/spoofed.
 */
export function detectImageMimeFromMagicBytes(buf: Uint8Array): "image/png" | "image/jpeg" | "image/webp" | "image/gif" | null {
  if (buf.byteLength < 12) return null;
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return "image/png";
  }
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }
  // GIF: "GIF87a" or "GIF89a"
  if (
    buf[0] === 0x47 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x38 &&
    (buf[4] === 0x37 || buf[4] === 0x39) &&
    buf[5] === 0x61
  ) {
    return "image/gif";
  }
  // WebP: "RIFF" .... "WEBP"
  if (
    buf[0] === 0x52 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x46 &&
    buf[8] === 0x57 &&
    buf[9] === 0x45 &&
    buf[10] === 0x42 &&
    buf[11] === 0x50
  ) {
    return "image/webp";
  }
  return null;
}
