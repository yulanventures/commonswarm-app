import {
  sameStockBinding,
  STOCK_ID,
  STOCK_THREAD_ID,
  stockRecord,
  type StockBinding,
} from "../../../../src/host/broker/stock-scope.js";
import { stockEngineLeaseSignal } from "../../../../src/host/broker/stock-engine-lease.js";
import { assertTrustedIpcSender } from "./ipc-guard.ts";
import {
  StockEngineBridge,
  type StockAccountContext,
  type StockCaller,
  type StockEngineLease,
  type StockSocketEvent,
  type StockWindow,
} from "./stock-engine-bridge.ts";

export const STOCK_BRIDGE_POOL_MAX_SEATS = 16;
export const STOCK_BRIDGE_FOREGROUND_MONITOR_MS = 500;
export const STOCK_BRIDGE_BACKGROUND_MONITOR_MS = 5_000;
export const STOCK_BRIDGE_AUTHORITY_CACHE_TTL_MS = 2_000;
// Idle slots (no request and no engine reply for STOCK_MONITOR_ACTIVE_WINDOW_MS) re-read cloud
// authority this rarely. Watched seats still drop at once on a pushed revocation, and every
// request or reply batch re-authorizes before it passes.
export const STOCK_BRIDGE_IDLE_MONITOR_MS = 30_000;
export const STOCK_BRIDGE_IDLE_BACKGROUND_MONITOR_MS = 120_000;

export type StockBridgeMethod =
  | "register"
  | "release"
  | "http"
  | "cancel"
  | "open"
  | "send"
  | "closeFromRenderer"
  | "stockStream";

export interface StockBridgePoolOptions
  extends Omit<ConstructorParameters<typeof StockEngineBridge>[0], "monitorIntervalMs"> {
  readonly maxSeats?: number;
  readonly foregroundMonitorIntervalMs?: number;
  readonly backgroundMonitorIntervalMs?: number;
  readonly idleMonitorIntervalMs?: number;
  readonly idleBackgroundMonitorIntervalMs?: number;
  readonly authorityCacheTtlMs?: number;
  readonly onInvalidateAuthorityCache?: () => void;
}

interface PooledSlot {
  readonly key: string;
  readonly kind: "seat" | "host";
  readonly contextKey: string;
  readonly seatId: string;
  readonly threadId: string;
  readonly bridge: StockEngineBridge;
  reference: string | null;
  environmentId: string | null;
  admitted: boolean;
  activatingForeground: boolean;
  admittedScope: StockBinding | null;
  readonly resolvedScopeByAttempt: Map<number, StockBinding | null>;
  activeAttempt: number;
  attemptSeq: number;
  lastUsedAt: number;
  lastUsedSeq: number;
  abortCleanup?: () => void;
}

interface CachedAuthorityEntry {
  readonly generation: number;
  readonly contextKey: string;
  readonly loginId: string;
  readonly workspaceId: string;
  readonly viewGeneration: number;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly bindingId: string;
  readonly epoch: number;
  readonly lease: StockEngineLease;
  readonly scope: StockBinding;
  readonly cachedAtMs: number;
}

interface InFlightAuthorityRead {
  readonly generation: number;
  readonly contextKey: string;
  readonly lease: StockEngineLease;
  readonly stop: AbortController;
  readonly promise: Promise<StockBinding | null>;
}

const bindingSnapshotTimestamps = new WeakMap<StockBinding, number>();

/**
 * Stamps a resolved `StockBinding` with the exact `cachedAtMs` timestamp of the cloud snapshot
 * that produced it. Stored out-of-band in a WeakMap so it never alters binding equality or wire
 * serialization while preventing concurrent snapshot refreshes from extending an older binding's TTL.
 */
export function recordStockBindingSnapshotTimestamp(binding: StockBinding, cachedAtMs: number): StockBinding {
  if (typeof cachedAtMs === "number" && Number.isFinite(cachedAtMs)) {
    bindingSnapshotTimestamps.set(binding, cachedAtMs);
  }
  return binding;
}

export function readStockBindingSnapshotTimestamp(binding: StockBinding): number | null {
  const ts = bindingSnapshotTimestamps.get(binding);
  return typeof ts === "number" && Number.isFinite(ts) ? ts : null;
}

function reject(): never {
  throw new Error("The scoped engine request is unavailable.");
}

function contextKeyFor(context: StockAccountContext | null): string | null {
  if (!context || !context.workspaceId || !context.isCurrent(context.workspaceId)) return null;
  return JSON.stringify([context.loginId, context.workspaceId, context.viewGeneration]);
}

function slotKeyFor(context: StockAccountContext, threadId: string): string {
  return JSON.stringify([context.loginId, context.workspaceId, context.viewGeneration, "seat", threadId]);
}

function hostSlotKeyFor(context: StockAccountContext): string {
  return JSON.stringify([context.loginId, context.workspaceId, context.viewGeneration, "host"]);
}

function awaitWithAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T | null> {
  if (signal.aborted) return Promise.resolve(null);
  return new Promise<T | null>((resolve) => {
    let settled = false;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      resolve(null);
    };
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      () => {
        if (settled) return;
        settled = true;
        signal.removeEventListener("abort", onAbort);
        resolve(null);
      },
    );
  });
}

function sameAuthorityPin(entry: CachedAuthorityEntry, context: StockAccountContext, expected: StockBinding): boolean {
  return (
    entry.loginId === context.loginId &&
    entry.workspaceId === context.workspaceId &&
    entry.viewGeneration === context.viewGeneration &&
    entry.deviceId === expected.deviceId &&
    entry.deviceGeneration === expected.deviceGeneration &&
    entry.bindingId === expected.bindingId &&
    entry.epoch === expected.epoch &&
    sameStockBinding(entry.scope, expected)
  );
}

/**
 * Desktop main-process pool of scoped local-owner `StockEngineBridge` instances.
 *
 * Each pooled slot wraps an unmodified `StockEngineBridge` pinned to one
 * `(loginId, workspaceId, viewGeneration, threadId)` seat, capped at 16 concurrent slots
 * with LRU eviction of inactive seats. The foreground seat ticks at 500ms and exclusively
 * owns `connectorAuthorization()`; background seats tick at 5,000ms.
 */
export class StockBridgePool {
  private readonly slots = new Map<string, PooledSlot>();
  private readonly byReference = new Map<string, PooledSlot>();
  private readonly authorityCache = new Map<string, CachedAuthorityEntry>();
  private readonly authorityInFlight = new Map<string, InFlightAuthorityRead>();
  private readonly maxSeats: number;
  private readonly foregroundMonitorIntervalMs: number;
  private readonly backgroundMonitorIntervalMs: number;
  private readonly idleMonitorIntervalMs: number;
  private readonly idleBackgroundMonitorIntervalMs: number;
  private readonly authorityCacheTtlMs: number;
  private readonly now: () => number;

  private foregroundKey: string | null = null;
  private foregroundSeq = 0;
  private foregroundTenureSeq = 0;
  private foregroundTenureStop: AbortController | null = null;
  private activeContextKey: string | null = null;
  private activeLease: StockEngineLease | null = null;
  private leaseWatchStop: AbortController | null = null;
  private poolEpoch = 0;
  private authorityCacheGeneration = 0;
  private touchSeq = 0;

  constructor(private readonly options: StockBridgePoolOptions) {
    this.now = options.now ?? Date.now;
    this.maxSeats = Math.min(
      STOCK_BRIDGE_POOL_MAX_SEATS,
      Math.max(1, Math.floor(options.maxSeats ?? STOCK_BRIDGE_POOL_MAX_SEATS)),
    );
    this.foregroundMonitorIntervalMs = Math.min(
      STOCK_BRIDGE_BACKGROUND_MONITOR_MS,
      Math.max(50, Math.floor(options.foregroundMonitorIntervalMs ?? STOCK_BRIDGE_FOREGROUND_MONITOR_MS)),
    );
    this.backgroundMonitorIntervalMs = Math.min(
      STOCK_BRIDGE_BACKGROUND_MONITOR_MS,
      Math.max(50, Math.floor(options.backgroundMonitorIntervalMs ?? STOCK_BRIDGE_BACKGROUND_MONITOR_MS)),
    );
    // Idle never re-reads faster than the active interval, and never slower than two minutes.
    this.idleMonitorIntervalMs = Math.min(
      STOCK_BRIDGE_IDLE_BACKGROUND_MONITOR_MS,
      Math.max(this.foregroundMonitorIntervalMs, Math.floor(options.idleMonitorIntervalMs ?? STOCK_BRIDGE_IDLE_MONITOR_MS)),
    );
    this.idleBackgroundMonitorIntervalMs = Math.min(
      STOCK_BRIDGE_IDLE_BACKGROUND_MONITOR_MS,
      Math.max(
        this.backgroundMonitorIntervalMs,
        Math.floor(options.idleBackgroundMonitorIntervalMs ?? STOCK_BRIDGE_IDLE_BACKGROUND_MONITOR_MS),
      ),
    );
    this.authorityCacheTtlMs = Math.min(
      STOCK_BRIDGE_AUTHORITY_CACHE_TTL_MS,
      Math.max(0, Math.floor(options.authorityCacheTtlMs ?? STOCK_BRIDGE_AUTHORITY_CACHE_TTL_MS)),
    );
  }

  get size(): number {
    return this.slots.size;
  }

  get foregroundReference(): string | null {
    if (!this.foregroundKey) return null;
    const slot = this.slots.get(this.foregroundKey);
    return slot?.admitted ? slot.reference : null;
  }

  hasReference(reference: string): boolean {
    const slot = this.byReference.get(reference);
    return Boolean(slot?.admitted);
  }

  invalidateAuthorityCache(): void {
    this.authorityCacheGeneration += 1;
    this.authorityCache.clear();
    for (const flight of this.authorityInFlight.values()) {
      flight.stop.abort();
    }
    this.authorityInFlight.clear();
    this.options.onInvalidateAuthorityCache?.();
  }

  private assertSender(event: StockCaller): StockWindow {
    const window = this.options.getWindow();
    if (!window || event.sender !== window) return reject();
    assertTrustedIpcSender(event, window.mainFrame, this.options.origins);
    return window;
  }

  private watchActiveLease(lease: StockEngineLease | null): void {
    if (this.activeLease === lease) return;
    this.leaseWatchStop?.abort();
    this.leaseWatchStop = null;
    this.activeLease = lease;
    if (!lease) return;
    const stop = new AbortController();
    this.leaseWatchStop = stop;
    const leaseSignal = stockEngineLeaseSignal(lease);
    if (leaseSignal.aborted) {
      this.clearAll(false);
      return;
    }
    leaseSignal.addEventListener(
      "abort",
      () => {
        if (this.activeLease !== lease) return;
        const nextContextKey = contextKeyFor(this.options.getContext());
        const sameContext = Boolean(nextContextKey && nextContextKey === this.activeContextKey);
        this.clearAll(sameContext);
      },
      { once: true, signal: stop.signal },
    );
  }

  private syncContextAndLease(): {
    readonly context: StockAccountContext | null;
    readonly contextKey: string | null;
    readonly lease: StockEngineLease | null;
  } {
    const context = this.options.getContext();
    const nextContextKey = contextKeyFor(context);
    const nextLease = this.options.getLease();

    if (this.activeContextKey !== null && nextContextKey !== this.activeContextKey) {
      this.clearAll(false);
      return { context, contextKey: nextContextKey, lease: nextLease };
    }

    if (this.activeLease !== null) {
      const leaseExpired =
        nextLease !== this.activeLease ||
        stockEngineLeaseSignal(this.activeLease).aborted ||
        this.activeLease.expiresAt <= this.now();
      if (leaseExpired) {
        const sameContext = Boolean(nextContextKey && nextContextKey === this.activeContextKey);
        this.clearAll(sameContext && nextLease !== null);
        return { context, contextKey: nextContextKey, lease: nextLease };
      }
    }

    return { context, contextKey: nextContextKey, lease: nextLease };
  }

  private setForegroundSlot(nextKey: string | null): void {
    if (
      nextKey !== null &&
      this.foregroundKey === nextKey &&
      this.foregroundTenureStop !== null &&
      !this.foregroundTenureStop.signal.aborted
    ) {
      return;
    }
    this.foregroundTenureStop?.abort();
    this.foregroundTenureStop = null;
    this.foregroundTenureSeq += 1;
    this.foregroundKey = nextKey;
    if (nextKey !== null) {
      this.foregroundTenureStop = new AbortController();
    }
  }

  private resolveEffectiveCachedAtMs(resolved: StockBinding, readStartedAtMs: number): number {
    const exactSource = readStockBindingSnapshotTimestamp(resolved);
    if (exactSource !== null) {
      return Math.min(readStartedAtMs, exactSource);
    }
    return readStartedAtMs;
  }

  private detachSlot(slot: PooledSlot): void {
    if (this.slots.get(slot.key) === slot) {
      this.slots.delete(slot.key);
    }
    if (slot.reference && this.byReference.get(slot.reference) === slot) {
      this.byReference.delete(slot.reference);
    }
    if (this.foregroundKey === slot.key) {
      this.foregroundSeq += 1;
      this.setForegroundSlot(null);
    }
    slot.abortCleanup?.();
    slot.abortCleanup = undefined;
    slot.admitted = false;
    slot.admittedScope = null;
    slot.reference = null;
    slot.environmentId = null;
    this.authorityCache.delete(slot.key);
    const inFlight = this.authorityInFlight.get(slot.key);
    if (inFlight) {
      this.authorityInFlight.delete(slot.key);
      inFlight.stop.abort();
    }
    if (this.slots.size === 0) {
      this.activeContextKey = null;
      this.watchActiveLease(null);
    }
  }

  private evictSlot(slot: PooledSlot, reconnect: boolean): void {
    this.detachSlot(slot);
    slot.bridge.clear(reconnect);
  }

  private seatSlotCount(): number {
    let count = 0;
    for (const slot of this.slots.values()) {
      if (slot.kind === "seat") count += 1;
    }
    return count;
  }

  private findLruEvictionCandidate(allowEvictForeground: boolean): PooledSlot | null {
    let candidate: PooledSlot | null = null;
    for (const slot of this.slots.values()) {
      if (slot.kind !== "seat") continue;
      if (!allowEvictForeground && slot.key === this.foregroundKey) continue;
      if (!candidate || slot.lastUsedSeq < candidate.lastUsedSeq) {
        candidate = slot;
      }
    }
    return candidate;
  }

  private async resolveBindingForSlot(
    slot: PooledSlot,
    context: StockAccountContext,
    threadId: string,
    signal: AbortSignal,
    options?: { readonly bypassCache?: boolean },
  ): Promise<StockBinding | null> {
    if (signal.aborted || !context.workspaceId || !context.isCurrent(context.workspaceId)) {
      return null;
    }

    // Initial admission, post-watch confirmation, and all mutating operations always bypass BOTH
    // the per-slot pool cache and the workspace cloud cache so no stale membership can admit a seat.
    const attempt = slot.activeAttempt;
    if (options?.bypassCache === true || !slot.admitted || !slot.admittedScope || this.authorityCacheTtlMs <= 0) {
      const live = await this.options.resolveBinding(context, threadId, signal, { bypassCache: true });
      if (!live) {
        this.authorityCache.delete(slot.key);
      }
      if (attempt > 0 && attempt === slot.activeAttempt) {
        slot.resolvedScopeByAttempt.set(attempt, live);
      }
      return live;
    }

    const lease = this.options.getLease();
    if (!lease || stockEngineLeaseSignal(lease).aborted || lease.expiresAt <= this.now()) {
      return null;
    }

    const expectedScope = slot.admittedScope;
    const cached = this.authorityCache.get(slot.key);
    if (
      cached &&
      cached.generation === this.authorityCacheGeneration &&
      cached.contextKey === slot.contextKey &&
      cached.lease === lease &&
      sameAuthorityPin(cached, context, expectedScope)
    ) {
      const age = this.now() - cached.cachedAtMs;
      if (age >= 0 && age < this.authorityCacheTtlMs) {
        return cached.scope;
      }
      this.authorityCache.delete(slot.key);
    }

    let flight = this.authorityInFlight.get(slot.key);
    if (
      !flight ||
      flight.generation !== this.authorityCacheGeneration ||
      flight.contextKey !== slot.contextKey ||
      flight.lease !== lease ||
      flight.stop.signal.aborted
    ) {
      const generation = this.authorityCacheGeneration;
      const readStartedAtMs = this.now();
      const stop = new AbortController();
      const flightSignal = AbortSignal.any([stop.signal, AbortSignal.timeout(10_000)]);
      const started: InFlightAuthorityRead = {
        generation,
        contextKey: slot.contextKey,
        lease,
        stop,
        promise: (async () => {
          try {
            const resolved = await this.options.resolveBinding(context, threadId, flightSignal);
            if (
              !resolved ||
              stop.signal.aborted ||
              generation !== this.authorityCacheGeneration ||
              !context.workspaceId ||
              !context.isCurrent(context.workspaceId) ||
              this.options.getLease() !== lease ||
              !slot.admitted ||
              !slot.admittedScope ||
              !sameStockBinding(resolved, slot.admittedScope)
            ) {
              this.authorityCache.delete(slot.key);
              return null;
            }
            const effectiveCachedAtMs = this.resolveEffectiveCachedAtMs(resolved, readStartedAtMs);
            const effectiveAge = this.now() - effectiveCachedAtMs;
            if (effectiveAge >= 0 && effectiveAge < this.authorityCacheTtlMs) {
              this.authorityCache.set(slot.key, {
                generation,
                contextKey: slot.contextKey,
                loginId: context.loginId,
                workspaceId: context.workspaceId,
                viewGeneration: context.viewGeneration,
                deviceId: resolved.deviceId,
                deviceGeneration: resolved.deviceGeneration,
                bindingId: resolved.bindingId,
                epoch: resolved.epoch,
                lease,
                scope: resolved,
                cachedAtMs: effectiveCachedAtMs,
              });
            } else {
              this.authorityCache.delete(slot.key);
            }
            return resolved;
          } catch {
            this.authorityCache.delete(slot.key);
            return null;
          } finally {
            if (this.authorityInFlight.get(slot.key)?.stop === stop) {
              this.authorityInFlight.delete(slot.key);
            }
          }
        })(),
      };
      this.authorityInFlight.set(slot.key, started);
      flight = started;
    }

    const waitSignal = AbortSignal.any([signal, flight.stop.signal]);
    const result = await awaitWithAbort(flight.promise, waitSignal);
    if (
      !result ||
      signal.aborted ||
      flight.stop.signal.aborted ||
      flight.generation !== this.authorityCacheGeneration ||
      !context.workspaceId ||
      !context.isCurrent(context.workspaceId) ||
      this.options.getLease() !== lease ||
      !slot.admitted ||
      !slot.admittedScope ||
      !sameStockBinding(result, slot.admittedScope)
    ) {
      return null;
    }
    return result;
  }

  private createSlot(
    kind: "seat" | "host",
    contextKey: string,
    slotKey: string,
    seatId: string,
    threadId: string,
  ): PooledSlot {
    const slot: PooledSlot = {
      key: slotKey,
      kind,
      contextKey,
      seatId,
      threadId,
      bridge: null as unknown as StockEngineBridge,
      reference: null,
      environmentId: null,
      admitted: false,
      activatingForeground: false,
      admittedScope: null,
      resolvedScopeByAttempt: new Map(),
      activeAttempt: 0,
      attemptSeq: 0,
      lastUsedAt: this.now(),
      lastUsedSeq: ++this.touchSeq,
    };

    const bridge = new StockEngineBridge({
      ...this.options,
      monitorIntervalMs: () =>
        slot.kind === "host" || this.foregroundKey === slot.key || slot.activatingForeground
          ? this.foregroundMonitorIntervalMs
          : this.backgroundMonitorIntervalMs,
      idleMonitorIntervalMs: () =>
        slot.kind === "host" || this.foregroundKey === slot.key || slot.activatingForeground
          ? this.idleMonitorIntervalMs
          : this.idleBackgroundMonitorIntervalMs,
      resolveBinding: (context, thread, signal, opts) =>
        this.resolveBindingForSlot(slot, context, thread, signal, opts),
      watchBinding: this.options.watchBinding
        ? (scope, signal, revoked) =>
            this.options.watchBinding!(scope, signal, () => {
              this.invalidateAuthorityCache();
              this.detachSlot(slot);
              revoked();
            })
        : undefined,
      send: (target: StockWindow, event: StockSocketEvent) => {
        if (event.kind === "reset" && slot.reference && event.id === slot.reference) {
          this.detachSlot(slot);
        }
        this.options.send(target, event);
      },
    });
    (slot as { bridge: StockEngineBridge }).bridge = bridge;
    return slot;
  }

  async invoke(method: StockBridgeMethod, event: StockCaller, payload: unknown) {
    try {
      return { ok: true as const, data: await this[method](event, payload) };
    } catch {
      return {
        ok: false as const,
        error: {
          code: "stock_unavailable",
          message: "The scoped engine request is unavailable.",
        },
      };
    }
  }

  async register(event: StockCaller, raw: unknown): Promise<{
    reference: string; environmentId: string; previewKey?: string; channelWakeOnly?: true;
  }> {
    this.assertSender(event);
    const input = stockRecord(raw);
    if (!input) return reject();
    const keys = Object.keys(input);
    const isHostRequest = keys.length === 1 && input.scope === "host";
    let seatId = "";
    let threadId = "";
    let foreground = true;
    if (isHostRequest) {
      if (!this.options.resolveHostBinding) return reject();
    } else {
      if (keys.length < 2 || keys.length > 3) return reject();
      for (const key of keys) {
        if (key !== "seatId" && key !== "threadId" && key !== "foreground") return reject();
      }
      if (
        typeof input.seatId !== "string" ||
        !STOCK_ID.test(input.seatId) ||
        typeof input.threadId !== "string" ||
        !STOCK_THREAD_ID.test(input.threadId)
      ) {
        return reject();
      }
      if (input.foreground !== undefined && typeof input.foreground !== "boolean") {
        return reject();
      }
      seatId = input.seatId;
      threadId = input.threadId;
      foreground = input.foreground !== false;
    }

    const { context, contextKey } = this.syncContextAndLease();
    if (!context || !contextKey) return reject();

    const slotKey = isHostRequest ? hostSlotKeyFor(context) : slotKeyFor(context, threadId);
    const poolEpoch = this.poolEpoch;

    let slot = this.slots.get(slotKey);
    if (slot && !isHostRequest && slot.seatId !== seatId) {
      this.evictSlot(slot, false);
      slot = undefined;
    }

    if (!slot) {
      if (!isHostRequest && this.seatSlotCount() >= this.maxSeats) {
        const victim = this.findLruEvictionCandidate(foreground && this.maxSeats === 1);
        if (!victim) return reject();
        this.evictSlot(victim, false);
      }
      slot = this.createSlot(isHostRequest ? "host" : "seat", contextKey, slotKey, seatId, threadId);
      this.slots.set(slotKey, slot);
      if (this.activeContextKey === null) {
        this.activeContextKey = contextKey;
      }
    }

    slot.lastUsedAt = this.now();
    slot.lastUsedSeq = ++this.touchSeq;
    const attempt = ++slot.attemptSeq;
    slot.activeAttempt = attempt;
    slot.resolvedScopeByAttempt.delete(attempt);
    const preAuthGen = this.authorityCacheGeneration;
    const admissionStartedAtMs = this.now();
    const requestedForegroundSeq = foreground ? ++this.foregroundSeq : 0;
    if (foreground) {
      slot.activatingForeground = true;
      // Immediately end any prior foreground slot's connector tenure once a different
      // foreground slot (seat or host) is requested.
      if (this.foregroundKey !== null && this.foregroundKey !== slotKey) {
        this.setForegroundSlot(null);
      }
    }

    try {
      const registered = await slot.bridge.register(
        event,
        isHostRequest ? { scope: "host" } : { seatId, threadId },
      );
      const liveLease = this.options.getLease();
      const currentContextKey = contextKeyFor(this.options.getContext());
      const slotSignal = slot.bridge.registrationSignal();
      if (
        attempt !== slot.attemptSeq ||
        poolEpoch !== this.poolEpoch ||
        this.slots.get(slotKey) !== slot ||
        currentContextKey !== contextKey ||
        !liveLease ||
        slotSignal.aborted
      ) {
        slot.resolvedScopeByAttempt.delete(attempt);
        if (attempt === slot.attemptSeq) {
          slot.activatingForeground = false;
          slot.bridge.clear(false);
          this.detachSlot(slot);
        }
        return reject();
      }

      if (this.activeLease !== null && this.activeLease !== liveLease) {
        // Lease rotated during admission; keep pool fenced to one lease.
        slot.resolvedScopeByAttempt.delete(attempt);
        this.clearAll(false);
        return reject();
      }
      this.activeContextKey = contextKey;
      this.watchActiveLease(liveLease);

      const previousRef = slot.reference;
      if (previousRef && previousRef !== registered.reference && this.byReference.get(previousRef) === slot) {
        this.byReference.delete(previousRef);
      }
      slot.reference = registered.reference;
      slot.environmentId = registered.environmentId;
      slot.admitted = true;
      const attemptScope = slot.resolvedScopeByAttempt.get(attempt) ?? null;
      slot.resolvedScopeByAttempt.delete(attempt);
      if (!isHostRequest && attemptScope) {
        slot.admittedScope = attemptScope;
        if (
          this.authorityCacheTtlMs > 0 &&
          preAuthGen === this.authorityCacheGeneration &&
          context.workspaceId
        ) {
          const effectiveCachedAtMs = this.resolveEffectiveCachedAtMs(slot.admittedScope, admissionStartedAtMs);
          const effectiveAge = this.now() - effectiveCachedAtMs;
          if (effectiveAge >= 0 && effectiveAge < this.authorityCacheTtlMs) {
            this.authorityCache.set(slot.key, {
              generation: this.authorityCacheGeneration,
              contextKey: slot.contextKey,
              loginId: context.loginId,
              workspaceId: context.workspaceId,
              viewGeneration: context.viewGeneration,
              deviceId: slot.admittedScope.deviceId,
              deviceGeneration: slot.admittedScope.deviceGeneration,
              bindingId: slot.admittedScope.bindingId,
              epoch: slot.admittedScope.epoch,
              lease: liveLease,
              scope: slot.admittedScope,
              cachedAtMs: effectiveCachedAtMs,
            });
          } else {
            this.authorityCache.delete(slot.key);
          }
        }
      }
      this.byReference.set(registered.reference, slot);
      slot.abortCleanup?.();
      const onSlotAbort = () => {
        if (this.slots.get(slotKey) === slot) {
          this.detachSlot(slot);
        }
      };
      slotSignal.addEventListener("abort", onSlotAbort, { once: true });
      slot.abortCleanup = () => slotSignal.removeEventListener("abort", onSlotAbort);

      // Fence foreground claim with pool-wide monotonic foregroundSeq so an earlier overlapping
      // promotion A can never steal foreground back after B has been requested.
      if (foreground && slot.activatingForeground && requestedForegroundSeq === this.foregroundSeq) {
        this.setForegroundSlot(slot.admittedScope?.channelWakeOnly ? null : slotKey);
      }
      slot.activatingForeground = false;
      slot.lastUsedAt = this.now();
      slot.lastUsedSeq = ++this.touchSeq;
      return slot.admittedScope?.channelWakeOnly ? { ...registered, channelWakeOnly: true } : registered;
    } catch {
      slot.resolvedScopeByAttempt.delete(attempt);
      if (slot.attemptSeq === attempt) {
        slot.activatingForeground = false;
        if (!slot.admitted && this.slots.get(slotKey) === slot) {
          this.detachSlot(slot);
        }
      }
      return reject();
    }
  }

  private resolveSlotByReference(event: StockCaller, raw: unknown): PooledSlot {
    this.assertSender(event);
    const { contextKey } = this.syncContextAndLease();
    const input = stockRecord(raw);
    const reference = input?.reference;
    if (!contextKey || typeof reference !== "string" || !reference) return reject();
    const slot = this.byReference.get(reference);
    if (!slot || !slot.admitted || slot.contextKey !== contextKey) return reject();
    slot.lastUsedAt = this.now();
    slot.lastUsedSeq = ++this.touchSeq;
    return slot;
  }

  release(event: StockCaller, raw: unknown): void {
    const slot = this.resolveSlotByReference(event, raw);
    const input = stockRecord(raw);
    if (input && "foregroundOnly" in input) {
      if (input.foregroundOnly !== true || Object.keys(input).length !== 2 || slot.kind !== "seat") {
        return reject();
      }
      // The sidebar still owns the admission. End connector access immediately, including
      // an in-flight promotion of this seat, without cancelling a newer seat's claim.
      if (this.foregroundKey === slot.key) {
        this.foregroundSeq += 1;
        this.setForegroundSlot(null);
      }
      slot.activatingForeground = false;
      return;
    }
    slot.bridge.release(event, raw);
    this.detachSlot(slot);
  }

  async http(event: StockCaller, raw: unknown) {
    const slot = this.resolveSlotByReference(event, raw);
    return slot.bridge.http(event, raw);
  }

  cancel(event: StockCaller, raw: unknown): void {
    const slot = this.resolveSlotByReference(event, raw);
    slot.bridge.cancel(event, raw);
  }

  async open(event: StockCaller, raw: unknown) {
    const slot = this.resolveSlotByReference(event, raw);
    return slot.bridge.open(event, raw);
  }

  async send(event: StockCaller, raw: unknown): Promise<void> {
    const slot = this.resolveSlotByReference(event, raw);
    return slot.bridge.send(event, raw);
  }

  closeFromRenderer(event: StockCaller, raw: unknown): void {
    const slot = this.resolveSlotByReference(event, raw);
    slot.bridge.closeFromRenderer(event, raw);
  }

  stockStream(event: StockCaller, raw: unknown) {
    return this.resolveSlotByReference(event, raw).bridge.stockStream(event, raw);
  }

  connectorAuthorization() {
    this.syncContextAndLease();
    const slotKey = this.foregroundKey;
    const slot = slotKey ? this.slots.get(slotKey) : undefined;
    const tenureStop = this.foregroundTenureStop;
    const tenureSeq = this.foregroundTenureSeq;
    if (!slot || !slot.admitted || slot.kind !== "seat" || !tenureStop || tenureStop.signal.aborted || !slotKey) {
      return {
        signal: AbortSignal.abort(),
        verify: async (): Promise<void> => reject(),
      };
    }
    const base = slot.bridge.connectorAuthorization();
    const signal = AbortSignal.any([base.signal, tenureStop.signal]);
    const stillForeground = () =>
      !signal.aborted &&
      !tenureStop.signal.aborted &&
      this.foregroundTenureSeq === tenureSeq &&
      this.foregroundKey === slotKey &&
      this.slots.get(slotKey) === slot &&
      slot.admitted;
    return {
      signal,
      verify: async (context: StockAccountContext, write: boolean, cwd?: string): Promise<void> => {
        this.syncContextAndLease();
        if (!stillForeground()) return reject();
        const pending = base.verify(context, write, cwd);
        await new Promise<void>((resolve, rejectPromise) => {
          if (signal.aborted) {
            void pending.catch(() => {});
            rejectPromise(new Error("The scoped engine request is unavailable."));
            return;
          }
          let settled = false;
          const onAbort = () => {
            if (settled) return;
            settled = true;
            void pending.catch(() => {});
            rejectPromise(new Error("The scoped engine request is unavailable."));
          };
          signal.addEventListener("abort", onAbort, { once: true });
          pending.then(
            () => {
              if (settled) return;
              settled = true;
              signal.removeEventListener("abort", onAbort);
              resolve();
            },
            (err) => {
              if (settled) return;
              settled = true;
              signal.removeEventListener("abort", onAbort);
              rejectPromise(err);
            },
          );
        });
        this.syncContextAndLease();
        if (!stillForeground()) return reject();
      },
    };
  }

  allowsResourceRequest(
    url: string,
    sender: unknown,
    frame: unknown,
    options?: { readonly allowSubFrame?: boolean },
  ): boolean {
    this.syncContextAndLease();
    for (const slot of this.slots.values()) {
      if (slot.admitted && slot.bridge.allowsResourceRequest(url, sender, frame, options)) {
        return true;
      }
    }
    return false;
  }

  async readResource(request: Request): Promise<Response> {
    this.syncContextAndLease();
    for (const slot of this.slots.values()) {
      if (!slot.admitted) continue;
      const response = await slot.bridge.readResource(request);
      if (response.status !== 404) return response;
    }
    return new Response(null, { status: 404, headers: { "cache-control": "no-store" } });
  }

  async uploadResource(request: Request): Promise<Response> {
    this.syncContextAndLease();
    for (const slot of this.slots.values()) {
      if (!slot.admitted) continue;
      const response = await slot.bridge.uploadResource(request);
      if (response.status !== 404) return response;
    }
    return new Response(null, {
      status: 404,
      headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
    });
  }

  handleChange(): void {
    this.syncContextAndLease();
    for (const slot of [...this.slots.values()]) {
      slot.bridge.handleChange();
      if (slot.admitted && slot.bridge.registrationSignal().aborted) {
        this.detachSlot(slot);
      }
    }
  }

  clearAll(reconnect = false): void {
    this.poolEpoch += 1;
    this.foregroundSeq += 1;
    this.invalidateAuthorityCache();
    this.setForegroundSlot(null);
    this.activeContextKey = null;
    this.leaseWatchStop?.abort();
    this.leaseWatchStop = null;
    this.activeLease = null;
    const existing = [...this.slots.values()];
    this.slots.clear();
    this.byReference.clear();
    for (const slot of existing) {
      slot.abortCleanup?.();
      slot.abortCleanup = undefined;
      slot.admitted = false;
      slot.admittedScope = null;
      slot.reference = null;
      slot.environmentId = null;
      slot.bridge.clear(reconnect);
    }
  }

  clear(reconnect = false): void {
    this.clearAll(reconnect);
  }
}
