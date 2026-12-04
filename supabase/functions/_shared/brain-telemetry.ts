/**
 * Allowlisted, content-free brain telemetry helper.
 *
 * Pure Deno and Node compatible (Web Crypto only). Emits one compact JSON line
 * with strictly 7 allowlisted keys. Never logs query text, subjects, statements,
 * evidence URLs, file names, topic slugs, raw UUIDs, or error prose.
 */

export const BRAIN_TOUCH_TOOLS = [
  "memory_search",
  "memory_get",
  "memory_save",
  "memory_forget",
  "brain_get",
  "brain_put",
] as const;

export type BrainTouchTool = typeof BRAIN_TOUCH_TOOLS[number];

export const BRAIN_TOUCH_TRANSPORTS = ["hosted", "cli", "stdio"] as const;

export type BrainTouchTransport = typeof BRAIN_TOUCH_TRANSPORTS[number];

export const BRAIN_TOUCH_OUTCOMES = ["ok", "empty", "conflict", "refused"] as const;

export type BrainTouchOutcome = typeof BRAIN_TOUCH_OUTCOMES[number];

export const BRAIN_TRANSPORT_HEADER = "x-cswarm-transport";
export const TELEMETRY_PEPPER_ENV = "SWARM_TELEMETRY_PEPPER";
export const MIN_TELEMETRY_KEY_CHARS = 16;

export const READ_BEFORE_WRITE_MAX_ENTRIES = 2048;
export const READ_BEFORE_WRITE_TTL_MS = 30 * 60 * 1000;
export const MAX_IN_FLIGHT_TELEMETRY = 32;

export interface BrainTouchEvent {
  readonly event: "brain_touch";
  readonly tool: BrainTouchTool;
  readonly transport: BrainTouchTransport;
  readonly outcome: BrainTouchOutcome;
  readonly read_before_write: boolean | null;
  readonly workspace_hash: string;
  readonly seat_hash: string;
}

const TOOL_SET: ReadonlySet<string> = new Set(BRAIN_TOUCH_TOOLS);
const TRANSPORT_SET: ReadonlySet<string> = new Set(BRAIN_TOUCH_TRANSPORTS);
const OUTCOME_SET: ReadonlySet<string> = new Set(BRAIN_TOUCH_OUTCOMES);
const READ_TOOL_SET: ReadonlySet<string> = new Set([
  "memory_search",
  "memory_get",
  "brain_get",
]);
const WRITE_TOOL_SET: ReadonlySet<string> = new Set([
  "memory_save",
  "memory_forget",
  "brain_put",
]);

const HEX_16_RE = /^[0-9a-f]{16}$/;
const BRAIN_FILE_NAME_RE = /^brain--[a-z0-9][a-z0-9._-]*\.md$/i;
const UTF8_ENCODER = new TextEncoder();

export function isBrainTouchTool(value: unknown): value is BrainTouchTool {
  return typeof value === "string" && TOOL_SET.has(value);
}

export function isBrainTouchTransport(value: unknown): value is BrainTouchTransport {
  return typeof value === "string" && TRANSPORT_SET.has(value);
}

export function isBrainTouchOutcome(value: unknown): value is BrainTouchOutcome {
  return typeof value === "string" && OUTCOME_SET.has(value);
}

export function isBrainReadTool(tool: BrainTouchTool): boolean {
  return READ_TOOL_SET.has(tool);
}

export function isBrainWriteTool(tool: BrainTouchTool): boolean {
  return WRITE_TOOL_SET.has(tool);
}

/** Matches reserved Brain wiki filenames (`brain--<topic>.md`) without logging the name. */
export function isBrainFileName(name: unknown): boolean {
  return typeof name === "string" && name.length <= 255 && BRAIN_FILE_NAME_RE.test(name);
}

/**
 * Maps a self-reported non-hosted request header onto the closed `"cli" | "stdio"`
 * allowlist. This tag is strictly a client telemetry claim and must never be used
 * for authority decisions.
 */
export function resolveNonHostedTransport(
  headers: { get(name: string): string | null } | null | undefined,
): "cli" | "stdio" {
  try {
    const value = headers?.get(BRAIN_TRANSPORT_HEADER);
    return typeof value === "string" && value.trim().toLowerCase() === "stdio"
      ? "stdio"
      : "cli";
  } catch {
    return "cli";
  }
}

/**
 * Returns true when `key` has at least `MIN_TELEMETRY_KEY_CHARS` non-whitespace
 * characters. Empty, whitespace-only, and short keys are rejected.
 */
export function isValidTelemetryKey(key: unknown): key is string {
  return typeof key === "string" && key.replace(/\s+/g, "").length >= MIN_TELEMETRY_KEY_CHARS;
}

function defaultTelemetryKey(): string | null {
  const denoEnv = (globalThis as {
    Deno?: { env?: { get?: (name: string) => string | undefined } };
  }).Deno?.env;
  if (typeof denoEnv?.get === "function") {
    try {
      const value = denoEnv.get(TELEMETRY_PEPPER_ENV);
      return isValidTelemetryKey(value) ? value : null;
    } catch {
      return null;
    }
  }
  const procEnv = (globalThis as {
    process?: { env?: Record<string, string | undefined> };
  }).process?.env;
  const value = procEnv?.[TELEMETRY_PEPPER_ENV];
  return isValidTelemetryKey(value) ? value : null;
}

function resolveTelemetryKey(explicitKey: string | undefined): string | null {
  if (explicitKey !== undefined) {
    return isValidTelemetryKey(explicitKey) ? explicitKey : null;
  }
  return defaultTelemetryKey();
}

const HMAC_KEY_CACHE_MAX = 8;
const hmacKeyCache = new Map<string, Promise<CryptoKey>>();

function importTelemetryHmacKey(rawKey: string): Promise<CryptoKey> {
  const cached = hmacKeyCache.get(rawKey);
  if (cached !== undefined) return cached;
  const pending = crypto.subtle.importKey(
    "raw",
    UTF8_ENCODER.encode(rawKey),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  ).catch((error) => {
    hmacKeyCache.delete(rawKey);
    throw error;
  });
  hmacKeyCache.set(rawKey, pending);
  while (hmacKeyCache.size > HMAC_KEY_CACHE_MAX) {
    const oldest = hmacKeyCache.keys().next().value;
    if (oldest === undefined) break;
    hmacKeyCache.delete(oldest);
  }
  return pending;
}

/**
 * Computes a 16-character lowercase hex HMAC-SHA-256 prefix over a domain-separated
 * message (`commonswarm:brain_touch:v1:${domain}:${normalizedId}`). Returns null when
 * no valid secret key is available; never falls back to an unkeyed digest.
 */
export async function opaqueTelemetryHash(
  domain: "ws" | "seat",
  id: string,
  key?: string,
): Promise<string | null> {
  if (domain !== "ws" && domain !== "seat") {
    throw new RangeError("Invalid telemetry hash domain");
  }
  const normalizedId = id.trim().toLowerCase();
  if (normalizedId === "") return null;
  const resolvedKey = resolveTelemetryKey(key);
  if (resolvedKey === null) return null;
  const message = `commonswarm:brain_touch:v1:${domain}:${normalizedId}`;
  const cryptoKey = await importTelemetryHmacKey(resolvedKey);
  const signature = await crypto.subtle.sign("HMAC", cryptoKey, UTF8_ENCODER.encode(message));
  const bytes = new Uint8Array(signature, 0, 8);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export interface ReadBeforeWriteTrackerOptions {
  readonly maxEntries?: number;
  readonly ttlMs?: number;
}

/**
 * Bounded in-memory tracker mapping `${workspace_hash}:${seat_hash}` to the
 * timestamp of the most recent admitted non-refused brain or memory read.
 */
export class ReadBeforeWriteTracker {
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly entries = new Map<string, number>();

  constructor(options: ReadBeforeWriteTrackerOptions = {}) {
    const maxEntries = options.maxEntries ?? READ_BEFORE_WRITE_MAX_ENTRIES;
    const ttlMs = options.ttlMs ?? READ_BEFORE_WRITE_TTL_MS;
    this.maxEntries = Number.isSafeInteger(maxEntries) && maxEntries >= 1
      ? maxEntries
      : READ_BEFORE_WRITE_MAX_ENTRIES;
    this.ttlMs = Number.isFinite(ttlMs) && ttlMs >= 0
      ? ttlMs
      : READ_BEFORE_WRITE_TTL_MS;
  }

  get size(): number {
    return this.entries.size;
  }

  clear(): void {
    this.entries.clear();
  }

  recordRead(workspaceHash: string, seatHash: string, nowMs = Date.now()): void {
    if (!HEX_16_RE.test(workspaceHash) || !HEX_16_RE.test(seatHash)) return;
    if (!Number.isFinite(nowMs)) return;
    const key = `${workspaceHash}:${seatHash}`;
    // Re-insert so Map iteration order keeps oldest entries at the front.
    this.entries.delete(key);
    this.entries.set(key, nowMs);
    while (this.entries.size > this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      this.entries.delete(oldestKey);
    }
  }

  hasRecentRead(workspaceHash: string, seatHash: string, nowMs = Date.now()): boolean {
    if (!HEX_16_RE.test(workspaceHash) || !HEX_16_RE.test(seatHash)) return false;
    if (!Number.isFinite(nowMs)) return false;
    const key = `${workspaceHash}:${seatHash}`;
    const recordedAt = this.entries.get(key);
    if (recordedAt === undefined) return false;
    if (nowMs - recordedAt > this.ttlMs) {
      this.entries.delete(key);
      return false;
    }
    return true;
  }
}

export const defaultReadBeforeWriteTracker = new ReadBeforeWriteTracker();

export interface BuildBrainTouchEventInput {
  readonly tool: string;
  readonly transport: string;
  readonly outcome: string;
  readonly readBeforeWrite: boolean | null;
  readonly workspaceHash: string;
  readonly seatHash: string;
}

/**
 * Validates every field against closed allowlists and returns a fresh 7-key
 * object literal, or null if any field is invalid. Never spreads caller objects.
 *
 * Read tools require `read_before_write: null`. Write tools allow `boolean | null`
 * (`null` marks cross-worker or cold-isolate unknown history).
 */
export function buildBrainTouchEvent(
  input: BuildBrainTouchEventInput,
): BrainTouchEvent | null {
  if (!isBrainTouchTool(input.tool)) return null;
  if (!isBrainTouchTransport(input.transport)) return null;
  if (!isBrainTouchOutcome(input.outcome)) return null;
  if (typeof input.workspaceHash !== "string" || !HEX_16_RE.test(input.workspaceHash)) {
    return null;
  }
  if (typeof input.seatHash !== "string" || !HEX_16_RE.test(input.seatHash)) {
    return null;
  }
  let readBeforeWrite: boolean | null;
  if (READ_TOOL_SET.has(input.tool)) {
    if (input.readBeforeWrite !== null) return null;
    readBeforeWrite = null;
  } else {
    if (input.readBeforeWrite !== null && typeof input.readBeforeWrite !== "boolean") {
      return null;
    }
    readBeforeWrite = input.readBeforeWrite;
  }
  return {
    event: "brain_touch",
    tool: input.tool,
    transport: input.transport,
    outcome: input.outcome,
    read_before_write: readBeforeWrite,
    workspace_hash: input.workspaceHash,
    seat_hash: input.seatHash,
  };
}

export type TelemetryHashFn = (
  domain: "ws" | "seat",
  id: string,
  key: string,
) => Promise<string | null>;

export interface EmitBrainTouchInput {
  readonly tool: string;
  readonly transport: string;
  readonly outcome: string;
  readonly workspaceId: string;
  readonly seatId: string;
  /** Explicit HMAC key for tests; falls back to SWARM_TELEMETRY_PEPPER when omitted. */
  readonly key?: string;
  /**
   * For write tools: `null` records unknown in-worker history (e.g. isolated `command`
   * worker); `"tracker"` (default) queries the bounded in-worker tracker, returning
   * `true` on a positive in-isolate hit and `null` (unknown) on a miss; an explicit
   * boolean overrides directly. Ignored for read tools (always `null`).
   */
  readonly readBeforeWrite?: boolean | null | "tracker";
  readonly nowMs?: number;
  readonly tracker?: ReadBeforeWriteTracker;
  readonly sink?: (line: string) => void | Promise<void>;
  readonly hashFn?: TelemetryHashFn;
}

/**
 * Computes keyed HMAC-SHA-256 hashes for workspace and seat identifiers, updates or
 * checks the bounded read-before-write tracker, and emits one compact JSON line.
 * Skips silently when the key is missing/invalid. Never throws.
 */
export async function emitBrainTouch(
  input: EmitBrainTouchInput,
): Promise<BrainTouchEvent | null> {
  try {
    if (!isBrainTouchTool(input.tool)) return null;
    if (!isBrainTouchTransport(input.transport)) return null;
    if (!isBrainTouchOutcome(input.outcome)) return null;
    if (typeof input.workspaceId !== "string" || input.workspaceId.trim() === "") {
      return null;
    }
    if (typeof input.seatId !== "string" || input.seatId.trim() === "") {
      return null;
    }
    const resolvedKey = resolveTelemetryKey(input.key);
    if (resolvedKey === null) return null;

    const hash = input.hashFn ?? opaqueTelemetryHash;
    const workspaceHash = await hash("ws", input.workspaceId, resolvedKey);
    const seatHash = await hash("seat", input.seatId, resolvedKey);
    if (workspaceHash === null || seatHash === null) return null;

    const tracker = input.tracker ?? defaultReadBeforeWriteTracker;
    const nowMs = input.nowMs ?? Date.now();

    let readBeforeWrite: boolean | null;
    if (READ_TOOL_SET.has(input.tool)) {
      if (input.outcome === "ok" || input.outcome === "empty") {
        tracker.recordRead(workspaceHash, seatHash, nowMs);
      }
      readBeforeWrite = null;
    } else if (input.readBeforeWrite === null) {
      readBeforeWrite = null;
    } else if (typeof input.readBeforeWrite === "boolean") {
      readBeforeWrite = input.readBeforeWrite;
    } else {
      // Positive in-isolate hit -> true; miss -> null (unknown, never falsely
      // false across isolate retirement or separate read workers).
      readBeforeWrite = tracker.hasRecentRead(workspaceHash, seatHash, nowMs) ? true : null;
    }

    const payload = buildBrainTouchEvent({
      tool: input.tool,
      transport: input.transport,
      outcome: input.outcome,
      readBeforeWrite,
      workspaceHash,
      seatHash,
    });
    if (payload === null) return null;

    const line = JSON.stringify(payload);
    const sink = input.sink ?? ((msg: string) => console.info(msg));
    try {
      const result = sink(line);
      if (result && typeof (result as Promise<unknown>).catch === "function") {
        void (result as Promise<unknown>).catch(() => {});
      }
    } catch {
      // Telemetry sinks must never fail the caller.
    }
    return payload;
  } catch {
    return null;
  }
}

let inFlightTelemetry = 0;

/**
 * Bounded fire-and-forget telemetry scheduler. Returns synchronously with zero
 * `await` on the caller's response path so a stalled or throwing sink or hasher
 * can never delay, time out, or alter a response or hold a concurrency slot.
 */
export function scheduleBrainTouch(input: EmitBrainTouchInput): void {
  try {
    if (inFlightTelemetry >= MAX_IN_FLIGHT_TELEMETRY) return;
    if (!isBrainTouchTool(input.tool)) return;
    if (!isBrainTouchTransport(input.transport)) return;
    if (!isBrainTouchOutcome(input.outcome)) return;
    if (typeof input.workspaceId !== "string" || input.workspaceId.trim() === "") return;
    if (typeof input.seatId !== "string" || input.seatId.trim() === "") return;
    if (resolveTelemetryKey(input.key) === null) return;

    inFlightTelemetry += 1;
    queueMicrotask(() => {
      void emitBrainTouch(input).finally(() => {
        inFlightTelemetry = Math.max(0, inFlightTelemetry - 1);
      });
    });
  } catch {
    // Telemetry scheduling must never throw on the request path.
  }
}
