/**
 * Transport-agnostic connection and reconnect lifecycle manager for CommonSwarm Shell.
 *
 * Works identically against Phase A's CloudTransportAdapter, Phase B's LocalDaemonAdapter,
 * and deterministic test doubles while enforcing PinnedAccountContext fencing across every
 * disconnect, reconnect, read, command, and account/workspace switch.
 */
import type {
  ConnectionStatus,
  ConnectionStatusEvent,
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  PinnedAccountContext,
  SubscriptionHandle,
  TransportCommandRequest,
  TransportReadRequest,
  WorkspaceSignalEvent,
} from "../../contracts/src/index.ts";

export interface TimerSchedulerPort {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

const defaultScheduler: TimerSchedulerPort = {
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (handle) => globalThis.clearTimeout(handle as ReturnType<typeof setTimeout>),
};

export interface ShellConnectionManagerOptions {
  readonly transport: EnvironmentTransportPort;
  readonly baseReconnectDelayMs?: number;
  readonly maxReconnectDelayMs?: number;
  readonly maxReconnectAttempts?: number;
  readonly scheduler?: TimerSchedulerPort;
  readonly now?: () => number;
}

export class StaleContextError extends Error {
  constructor(message = "Operation aborted because account or workspace context changed.") {
    super(message);
    this.name = "StaleContextError";
  }
}

function stableKeyPart(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableKeyPart).join(",")}]`;
  const rec = value as Record<string, unknown>;
  const keys = Object.keys(rec)
    .filter((k) => rec[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableKeyPart(rec[k])}`).join(",")}}`;
}

interface InFlightReadEntry {
  readonly promise: Promise<unknown>;
  readonly controller: AbortController;
  readonly connectionGeneration: number;
  readonly scopeGeneration: number;
  readonly connectionEpoch: number;
  waiters: number;
  authExpiredError: unknown;
}

interface CachedReadEntry {
  readonly value: unknown;
  readonly fetchedAtMs: number;
  readonly connectionGeneration: number;
  readonly scopeGeneration: number;
  readonly connectionEpoch: number;
}

interface ActiveReadScope {
  readonly loginId: string;
  readonly userId: string;
  readonly workspaceId: string | null;
  readonly viewGeneration: number;
}

const MAX_CACHED_READS = 48;

/** Resources that intentionally race concurrent reads (e.g. explicit overview refresh tests). */
const NON_COALESCED_READ_RESOURCES = new Set<string>(["home_overview"]);

export class ShellConnectionManager {
  private readonly transport: EnvironmentTransportPort;
  private readonly baseReconnectDelayMs: number;
  private readonly maxReconnectDelayMs: number;
  private readonly maxReconnectAttempts: number;
  private readonly scheduler: TimerSchedulerPort;
  private readonly now: () => number;

  private readonly statusListeners = new Set<(event: ConnectionStatusEvent) => void>();
  private readonly inFlightReads = new Map<string, InFlightReadEntry>();
  private readonly uncoalescedControllers = new Set<AbortController>();
  private readonly cachedReads = new Map<string, CachedReadEntry>();
  private status: ConnectionStatus = "disconnected";
  private reconnectAttempt = 0;
  private reconnectTimer: unknown = null;
  private activeSub: SubscriptionHandle | null = null;
  private activeAbort: AbortController | null = null;
  private activePinned: PinnedAccountContext | null = null;
  private activeWorkspaceId: string | null = null;
  private activeOnSignal: ((event: WorkspaceSignalEvent) => void) | null = null;
  private activeOnSubscribed: (() => void) | null = null;
  private lastReadScope: ActiveReadScope | null = null;
  private connectionEpoch = 0;
  private subscriptionSeq = 0;
  private connectionGeneration = 0;
  private scopeGeneration = 0;

  constructor(options: ShellConnectionManagerOptions) {
    this.transport = options.transport;
    this.baseReconnectDelayMs = options.baseReconnectDelayMs ?? 500;
    this.maxReconnectDelayMs = options.maxReconnectDelayMs ?? 15_000;
    this.maxReconnectAttempts = options.maxReconnectAttempts ?? 10;
    this.scheduler = options.scheduler ?? defaultScheduler;
    this.now = options.now ?? (() => Date.now());
  }

  getCapabilities(): EnvironmentCapabilities {
    return this.transport.getCapabilities();
  }

  getStatus(): ConnectionStatus {
    return this.status;
  }

  onStatusChange(listener: (event: ConnectionStatusEvent) => void): () => void {
    this.statusListeners.add(listener);
    return () => {
      this.statusListeners.delete(listener);
    };
  }

  private setStatus(status: ConnectionStatus, attempt: number, reason?: string): void {
    this.status = status;
    const event: ConnectionStatusEvent = {
      status,
      attempt,
      ...(reason ? { reason } : {}),
      atMs: this.now(),
    };
    for (const listener of this.statusListeners) {
      try {
        listener(event);
      } catch {
        // Isolate subscriber errors.
      }
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      this.scheduler.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private failClosedOnAuthError(reason: string): void {
    this.connectionEpoch += 1;
    this.invalidateReadCache(true);
    this.lastReadScope = null;
    this.teardownActiveSubscription();
    this.activePinned = null;
    this.activeWorkspaceId = null;
    this.activeOnSignal = null;
    this.activeOnSubscribed = null;
    this.setStatus("auth_expired", this.reconnectAttempt, reason);
  }

  /**
   * Synchronously clears all cached reads and detaches (or aborts) in-flight read coalescing
   * entries while advancing `connectionGeneration` (and `scopeGeneration` when aborting) so
   * older in-flight reads completing later can never populate the cache or serve a newer scope.
   */
  invalidateReadCache(abortInFlight = false): void {
    this.connectionGeneration += 1;
    if (abortInFlight) {
      this.scopeGeneration += 1;
      const staleError = new StaleContextError("Read aborted because connection scope or auth state changed.");
      for (const entry of this.inFlightReads.values()) {
        try {
          entry.controller.abort(staleError);
        } catch {
          // Best-effort abort.
        }
      }
      for (const controller of this.uncoalescedControllers) {
        try {
          controller.abort(staleError);
        } catch {
          // Best-effort abort.
        }
      }
      this.uncoalescedControllers.clear();
    }
    this.inFlightReads.clear();
    this.cachedReads.clear();
  }

  private syncReadScope(pinned: PinnedAccountContext, workspaceId: string | undefined): void {
    const normalizedWs = workspaceId ? workspaceId.toLowerCase() : null;
    const prev = this.lastReadScope;
    if (prev) {
      const accountOrViewChanged =
        prev.loginId !== pinned.loginId ||
        prev.userId !== pinned.userId ||
        prev.viewGeneration !== pinned.viewGeneration;
      const workspaceChanged =
        normalizedWs !== null &&
        prev.workspaceId !== null &&
        prev.workspaceId !== normalizedWs;
      if (accountOrViewChanged || workspaceChanged) {
        this.invalidateReadCache(true);
        this.lastReadScope = {
          loginId: pinned.loginId,
          userId: pinned.userId,
          workspaceId: normalizedWs,
          viewGeneration: pinned.viewGeneration,
        };
        return;
      }
    }
    this.lastReadScope = {
      loginId: pinned.loginId,
      userId: pinned.userId,
      workspaceId: normalizedWs ?? prev?.workspaceId ?? null,
      viewGeneration: pinned.viewGeneration,
    };
  }

  private matchesLastReadScope(pinned: PinnedAccountContext, workspaceId: string | undefined): boolean {
    const scope = this.lastReadScope;
    if (!scope) return false;
    if (
      scope.loginId !== pinned.loginId ||
      scope.userId !== pinned.userId ||
      scope.viewGeneration !== pinned.viewGeneration
    ) {
      return false;
    }
    const normalizedWs = workspaceId ? workspaceId.toLowerCase() : null;
    if (normalizedWs !== null && scope.workspaceId !== normalizedWs) {
      return false;
    }
    return true;
  }

  private isScopeContextCurrent(
    pinned: PinnedAccountContext,
    expectedWorkspace: string | undefined,
    startScopeGeneration: number,
    startConnectionEpoch: number,
  ): boolean {
    return (
      pinned.isCurrent(expectedWorkspace) &&
      this.scopeGeneration === startScopeGeneration &&
      this.connectionEpoch === startConnectionEpoch &&
      this.matchesLastReadScope(pinned, expectedWorkspace)
    );
  }

  private isReadContextCurrent(
    pinned: PinnedAccountContext,
    expectedWorkspace: string | undefined,
    startScopeGeneration: number,
    startConnectionGeneration: number,
    startConnectionEpoch: number,
  ): boolean {
    return (
      this.isScopeContextCurrent(pinned, expectedWorkspace, startScopeGeneration, startConnectionEpoch) &&
      this.connectionGeneration === startConnectionGeneration
    );
  }

  private readCacheKey(
    pinned: PinnedAccountContext,
    request: TransportReadRequest,
    connectionGeneration: number,
  ): string {
    const normalizedWorkspaceId = (request.workspaceId ?? "").toLowerCase();
    return `${connectionGeneration}::${JSON.stringify([
      pinned.loginId,
      pinned.userId,
      normalizedWorkspaceId,
      pinned.viewGeneration,
      request.resource,
    ])}::${stableKeyPart(request.payload ?? null)}`;
  }

  /**
   * Short-TTL LRU cached read strictly keyed by
   * `(loginId, userId, workspaceId, viewGeneration, resource, canonicalPayload)` and fenced by
   * `connectionGeneration` / `scopeGeneration`. Cleared synchronously on every `command()`,
   * `disconnect()`, `auth_expired`, account switch, workspace switch, and `viewGeneration` bump.
   */
  async readCached<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: TransportReadRequest,
    maxAgeMs: number,
    signal?: AbortSignal,
  ): Promise<T> {
    if (!pinned.isCurrent(request.workspaceId)) {
      throw new StaleContextError("Read refused: PinnedAccountContext is stale.");
    }
    if (signal?.aborted) {
      throw signal.reason ?? new Error("Aborted");
    }
    this.syncReadScope(pinned, request.workspaceId);
    const startConnectionGeneration = this.connectionGeneration;
    const startScopeGeneration = this.scopeGeneration;
    const startConnectionEpoch = this.connectionEpoch;
    const fetchStartedAtMs = this.now();
    const key = this.readCacheKey(pinned, request, startConnectionGeneration);
    if (maxAgeMs > 0) {
      const cached = this.cachedReads.get(key);
      if (
        cached &&
        cached.connectionGeneration === this.connectionGeneration &&
        cached.scopeGeneration === this.scopeGeneration &&
        cached.connectionEpoch === this.connectionEpoch
      ) {
        const ageMs = this.now() - cached.fetchedAtMs;
        if (ageMs >= 0 && ageMs <= maxAgeMs) {
          this.cachedReads.delete(key);
          this.cachedReads.set(key, cached);
          return cached.value as T;
        }
        this.cachedReads.delete(key);
      }
    }
    const result = await this.read<T>(pinned, request, signal);
    if (
      !this.isReadContextCurrent(
        pinned,
        request.workspaceId,
        startScopeGeneration,
        startConnectionGeneration,
        startConnectionEpoch,
      )
    ) {
      throw new StaleContextError("Cached read result discarded: connection or account context changed in flight.");
    }
    if (maxAgeMs > 0) {
      if (this.cachedReads.has(key)) {
        this.cachedReads.delete(key);
      } else if (this.cachedReads.size >= MAX_CACHED_READS) {
        const oldest = this.cachedReads.keys().next().value;
        if (oldest !== undefined) this.cachedReads.delete(oldest);
      }
      this.cachedReads.set(key, {
        value: result,
        fetchedAtMs: fetchStartedAtMs,
        connectionGeneration: startConnectionGeneration,
        scopeGeneration: startScopeGeneration,
        connectionEpoch: startConnectionEpoch,
      });
    }
    return result;
  }

  private teardownActiveSubscription(): void {
    this.subscriptionSeq += 1;
    this.clearReconnectTimer();
    if (this.activeSub) {
      try {
        this.activeSub.unsubscribe();
      } catch {
        // Best-effort unsubscribe.
      }
      this.activeSub = null;
    }
    if (this.activeAbort) {
      this.activeAbort.abort();
      this.activeAbort = null;
    }
  }

  async connectWorkspace(
    pinned: PinnedAccountContext,
    workspaceId: string,
    onSignal: (event: WorkspaceSignalEvent) => void,
    options?: { readonly onSubscribed?: () => void },
  ): Promise<void> {
    if (!pinned.isCurrent(workspaceId)) {
      throw new StaleContextError("Cannot connect workspace with a stale PinnedAccountContext.");
    }
    const normalizedWs = workspaceId.toLowerCase();
    const prevScope = this.lastReadScope;
    const scopeChanged =
      (prevScope !== null &&
        (prevScope.loginId !== pinned.loginId ||
          prevScope.userId !== pinned.userId ||
          prevScope.viewGeneration !== pinned.viewGeneration ||
          (prevScope.workspaceId !== null && prevScope.workspaceId !== normalizedWs))) ||
      (this.activePinned !== null &&
        (this.activePinned.loginId !== pinned.loginId ||
          this.activePinned.userId !== pinned.userId ||
          this.activePinned.viewGeneration !== pinned.viewGeneration)) ||
      (this.activeWorkspaceId !== null && this.activeWorkspaceId.toLowerCase() !== normalizedWs);
    this.invalidateReadCache(scopeChanged);
    this.lastReadScope = {
      loginId: pinned.loginId,
      userId: pinned.userId,
      workspaceId: normalizedWs,
      viewGeneration: pinned.viewGeneration,
    };
    this.teardownActiveSubscription();
    this.connectionEpoch += 1;
    const epoch = this.connectionEpoch;
    this.activePinned = pinned;
    this.activeWorkspaceId = workspaceId;
    this.activeOnSignal = onSignal;
    this.activeOnSubscribed = options?.onSubscribed ?? null;
    this.reconnectAttempt = 0;

    await this.establish(epoch, pinned, workspaceId, onSignal, false, this.activeOnSubscribed);
  }

  /**
   * Immediately tear down any stale or half-open Realtime channel for the active workspace and
   * re-establish it with a fresh token (e.g. after system sleep/wake, network online, or tab resume).
   * Never bypasses terminal `auth_expired` recovery or stale-context fences.
   */
  reconnectIfActive(reason = "resume"): void {
    if (this.status === "auth_expired") return;
    const pinned = this.activePinned;
    const workspaceId = this.activeWorkspaceId;
    const onSignal = this.activeOnSignal;
    const onSubscribed = this.activeOnSubscribed;
    if (!pinned || !workspaceId || !onSignal) return;
    if (!pinned.isCurrent(workspaceId)) {
      this.teardownActiveSubscription();
      this.activePinned = null;
      this.activeWorkspaceId = null;
      this.activeOnSignal = null;
      this.activeOnSubscribed = null;
      this.setStatus("disconnected", 0, "context_changed");
      return;
    }
    this.teardownActiveSubscription();
    this.reconnectAttempt = 0;
    const epoch = this.connectionEpoch;
    this.setStatus("reconnecting", 0, reason);
    void this.establish(epoch, pinned, workspaceId, onSignal, true, onSubscribed);
  }

  private async establish(
    epoch: number,
    pinned: PinnedAccountContext,
    workspaceId: string,
    onSignal: (event: WorkspaceSignalEvent) => void,
    isReconnect: boolean,
    onSubscribed: (() => void) | null = null,
  ): Promise<void> {
    if (epoch !== this.connectionEpoch || !pinned.isCurrent(workspaceId)) {
      return;
    }
    this.subscriptionSeq += 1;
    const subSeq = this.subscriptionSeq;
    this.setStatus(isReconnect ? "reconnecting" : "connecting", this.reconnectAttempt);
    this.activeAbort?.abort();
    const attemptAbort = new AbortController();
    this.activeAbort = attemptAbort;

    try {
      await this.transport.connect(pinned);
      if (epoch !== this.connectionEpoch || subSeq !== this.subscriptionSeq) {
        return;
      }
      if (!pinned.isCurrent(workspaceId)) {
        await this.transport.disconnect("context_changed").catch(() => {});
        return;
      }
      const handle = await this.transport.subscribeWorkspaceSignals(pinned, workspaceId, {
        signal: attemptAbort.signal,
        onSubscribed: () => {
          if (epoch !== this.connectionEpoch || subSeq !== this.subscriptionSeq || !pinned.isCurrent(workspaceId)) {
            return;
          }
          this.reconnectAttempt = 0;
          onSubscribed?.();
        },
        onSignal: (event) => {
          // Strict F-05 fence: never deliver signals after epoch/subscription/account/workspace change.
          if (epoch !== this.connectionEpoch || subSeq !== this.subscriptionSeq || !pinned.isCurrent(workspaceId)) {
            return;
          }
          if (event.workspaceId !== workspaceId) return;
          this.reconnectAttempt = 0;
          onSignal(event);
        },
        onDisconnect: (reason) => {
          if (epoch !== this.connectionEpoch || subSeq !== this.subscriptionSeq) return;
          if (!pinned.isCurrent(workspaceId)) {
            this.teardownActiveSubscription();
            this.setStatus("disconnected", 0, "context_changed");
            return;
          }
          if (reason === "system_resume") {
            this.reconnectIfActive("system_resume");
            return;
          }
          this.scheduleReconnect(epoch, reason);
        },
        onAuthExpired: (reason) => {
          if (epoch !== this.connectionEpoch || subSeq !== this.subscriptionSeq || !pinned.isCurrent(workspaceId)) {
            return;
          }
          // Fail closed immediately on terminal auth expiry: zero retry loop.
          this.failClosedOnAuthError(reason);
        },
      });
      if (epoch !== this.connectionEpoch || subSeq !== this.subscriptionSeq || !pinned.isCurrent(workspaceId)) {
        handle.unsubscribe();
        return;
      }
      this.activeSub = handle;
      if (!isReconnect) {
        this.reconnectAttempt = 0;
      }
      this.setStatus("connected", 0);
    } catch (error) {
      if (epoch !== this.connectionEpoch || subSeq !== this.subscriptionSeq) return;
      if (!pinned.isCurrent(workspaceId)) {
        this.teardownActiveSubscription();
        this.setStatus("disconnected", 0, "context_changed");
        return;
      }
      const errName = error instanceof Error ? error.name : "";
      if (errName === "CloudAuthExpiredError" || errName === "ShellAuthError") {
        this.failClosedOnAuthError(error instanceof Error ? error.message : String(error));
        return;
      }
      this.scheduleReconnect(epoch, error instanceof Error ? error.message : String(error));
    }
  }

  private scheduleReconnect(epoch: number, reason: string): void {
    this.teardownActiveSubscription();
    if (epoch !== this.connectionEpoch || !this.activePinned || !this.activeWorkspaceId || !this.activeOnSignal) {
      return;
    }
    if (!this.activePinned.isCurrent(this.activeWorkspaceId)) {
      this.setStatus("disconnected", 0, "context_changed");
      return;
    }
    if (this.reconnectAttempt >= this.maxReconnectAttempts) {
      this.setStatus("error", this.reconnectAttempt, `max_reconnect_attempts_exceeded:${reason}`);
      return;
    }
    this.reconnectAttempt += 1;
    const delayMs = Math.min(
      this.maxReconnectDelayMs,
      this.baseReconnectDelayMs * Math.pow(2, this.reconnectAttempt - 1),
    );
    this.setStatus("reconnecting", this.reconnectAttempt, reason);
    const pinned = this.activePinned;
    const workspaceId = this.activeWorkspaceId;
    const onSignal = this.activeOnSignal;
    const onSubscribed = this.activeOnSubscribed;

    this.reconnectTimer = this.scheduler.setTimeout(() => {
      this.reconnectTimer = null;
      void this.establish(epoch, pinned, workspaceId, onSignal, true, onSubscribed);
    }, delayMs);
  }

  async read<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: TransportReadRequest,
    signal?: AbortSignal,
    options?: { readonly bypassSingleFlight?: boolean },
  ): Promise<T> {
    if (!pinned.isCurrent(request.workspaceId)) {
      throw new StaleContextError("Read refused: PinnedAccountContext is stale.");
    }
    if (signal?.aborted) {
      throw signal.reason ?? new Error("Aborted");
    }
    this.syncReadScope(pinned, request.workspaceId);
    const startConnectionGeneration = this.connectionGeneration;
    const startScopeGeneration = this.scopeGeneration;
    const startConnectionEpoch = this.connectionEpoch;

    const canCoalesce =
      options?.bypassSingleFlight !== true &&
      !NON_COALESCED_READ_RESOURCES.has(request.resource);
    if (!canCoalesce) {
      const localController = new AbortController();
      this.uncoalescedControllers.add(localController);
      const onOuterAbort = () => {
        localController.abort(signal?.reason ?? new Error("Aborted"));
      };
      if (signal) {
        if (signal.aborted) {
          this.uncoalescedControllers.delete(localController);
          throw signal.reason ?? new Error("Aborted");
        }
        signal.addEventListener("abort", onOuterAbort, { once: true });
      }
      try {
        const result = await this.transport.read<T>(pinned, request, localController.signal);
        if (
          !this.isReadContextCurrent(
            pinned,
            request.workspaceId,
            startScopeGeneration,
            startConnectionGeneration,
            startConnectionEpoch,
          )
        ) {
          throw new StaleContextError("Read result discarded: connection or account context changed in flight.");
        }
        return result;
      } catch (err) {
        if (err instanceof StaleContextError) {
          throw err;
        }
        const stillCurrent = this.isReadContextCurrent(
          pinned,
          request.workspaceId,
          startScopeGeneration,
          startConnectionGeneration,
          startConnectionEpoch,
        );
        if (!stillCurrent) {
          throw new StaleContextError("Read result discarded: connection or account context changed in flight.");
        }
        const errName = err instanceof Error ? err.name : "";
        if (errName === "CloudAuthExpiredError" || errName === "ShellAuthError") {
          this.failClosedOnAuthError(err instanceof Error ? err.message : String(err));
        }
        throw err;
      } finally {
        this.uncoalescedControllers.delete(localController);
        if (signal) {
          signal.removeEventListener("abort", onOuterAbort);
        }
      }
    }

    // Single-flight deduplication strictly keyed by account, user, workspace, view generation,
    // resource, canonical payload, and connectionGeneration.
    const key = this.readCacheKey(pinned, request, startConnectionGeneration);
    let entry = this.inFlightReads.get(key);
    if (
      !entry ||
      entry.connectionGeneration !== startConnectionGeneration ||
      entry.scopeGeneration !== startScopeGeneration ||
      entry.connectionEpoch !== startConnectionEpoch
    ) {
      const controller = new AbortController();
      const created: InFlightReadEntry = {
        controller,
        connectionGeneration: startConnectionGeneration,
        scopeGeneration: startScopeGeneration,
        connectionEpoch: startConnectionEpoch,
        waiters: 0,
        authExpiredError: null,
        promise: Promise.resolve(),
      };
      const sharedPromise = this.transport
        .read<T>(pinned, request, controller.signal)
        .finally(() => {
          if (this.inFlightReads.get(key) === created) {
            this.inFlightReads.delete(key);
          }
        });
      // Prevent unhandled rejection if every joined caller aborts independently before settlement.
      void sharedPromise.catch(() => {});
      Object.assign(created, { promise: sharedPromise });
      entry = created;
      this.inFlightReads.set(key, entry);
    }

    entry.waiters += 1;
    let released = false;
    const releaseWaiter = (shouldAbortIfLast: boolean) => {
      if (released) return;
      released = true;
      entry!.waiters -= 1;
      if (shouldAbortIfLast && entry!.waiters <= 0) {
        if (this.inFlightReads.get(key) === entry) {
          this.inFlightReads.delete(key);
        }
        entry!.controller.abort(signal?.reason);
      }
    };

    try {
      const result = (await (signal
        ? new Promise<unknown>((resolvePromise, rejectPromise) => {
            const onAbort = () => {
              releaseWaiter(true);
              rejectPromise(signal.reason ?? new Error("Aborted"));
            };
            if (signal.aborted) {
              onAbort();
              return;
            }
            signal.addEventListener("abort", onAbort, { once: true });
            entry!.promise.then(
              (value) => {
                signal.removeEventListener("abort", onAbort);
                resolvePromise(value);
              },
              (err) => {
                signal.removeEventListener("abort", onAbort);
                rejectPromise(err);
              },
            );
          })
        : entry.promise)) as T;
      releaseWaiter(false);
      if (
        !this.isReadContextCurrent(
          pinned,
          request.workspaceId,
          startScopeGeneration,
          startConnectionGeneration,
          startConnectionEpoch,
        )
      ) {
        throw new StaleContextError("Read result discarded: connection or account context changed in flight.");
      }
      return result;
    } catch (err) {
      releaseWaiter(false);
      if (err instanceof StaleContextError) {
        throw err;
      }
      const errName = err instanceof Error ? err.name : "";
      const isAuthErr = errName === "CloudAuthExpiredError" || errName === "ShellAuthError";
      if (isAuthErr && entry.authExpiredError === err && pinned.isCurrent(request.workspaceId)) {
        throw err;
      }
      const stillCurrent = this.isReadContextCurrent(
        pinned,
        request.workspaceId,
        startScopeGeneration,
        startConnectionGeneration,
        startConnectionEpoch,
      );
      if (!stillCurrent) {
        throw new StaleContextError("Read result discarded: connection or account context changed in flight.");
      }
      if (isAuthErr) {
        entry.authExpiredError = err;
        this.failClosedOnAuthError(err instanceof Error ? err.message : String(err));
      }
      throw err;
    }
  }

  async command<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: TransportCommandRequest,
    signal?: AbortSignal,
  ): Promise<T> {
    const expectedWorkspace = request.scope === "account" ? undefined : request.workspaceId;
    if (!pinned.isCurrent(expectedWorkspace)) {
      throw new StaleContextError("Command refused: PinnedAccountContext is stale.");
    }
    this.syncReadScope(pinned, expectedWorkspace);
    const startScopeGeneration = this.scopeGeneration;
    const startConnectionEpoch = this.connectionEpoch;
    // Synchronously invalidate cached reads and detach pre-mutation in-flight reads so
    // post-mutation reads never join or populate from an older request, and any pre-command
    // in-flight reads reject with StaleContextError on settlement.
    this.invalidateReadCache(false);
    try {
      const result = await this.transport.command<T>(pinned, request, signal);
      if (
        !this.isScopeContextCurrent(
          pinned,
          expectedWorkspace,
          startScopeGeneration,
          startConnectionEpoch,
        )
      ) {
        throw new StaleContextError("Command result discarded: PinnedAccountContext changed in flight.");
      }
      this.invalidateReadCache(false);
      return result;
    } catch (err) {
      if (err instanceof StaleContextError) {
        throw err;
      }
      if (
        !this.isScopeContextCurrent(
          pinned,
          expectedWorkspace,
          startScopeGeneration,
          startConnectionEpoch,
        )
      ) {
        throw new StaleContextError("Command result discarded: PinnedAccountContext changed in flight.");
      }
      const errName = err instanceof Error ? err.name : "";
      if (errName === "CloudAuthExpiredError" || errName === "ShellAuthError") {
        this.failClosedOnAuthError(err instanceof Error ? err.message : String(err));
      }
      throw err;
    }
  }

  async uploadStorageBytes(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly uploadPath: string;
      readonly contentType: string;
      readonly body: Blob;
    },
    signal?: AbortSignal,
  ): Promise<{ readonly ok: boolean; readonly status: number }> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new StaleContextError("Storage upload refused: PinnedAccountContext is stale.");
    }
    if (!this.transport.uploadStorageBytes) {
      throw new Error("This transport does not support file uploads.");
    }
    try {
      const result = await this.transport.uploadStorageBytes(pinned, input, signal);
      if (!pinned.isCurrent(input.workspaceId)) {
        throw new StaleContextError("Storage upload discarded: PinnedAccountContext changed in flight.");
      }
      return result;
    } catch (err) {
      if (!pinned.isCurrent(input.workspaceId)) {
        throw new StaleContextError("Storage upload discarded: PinnedAccountContext changed in flight.");
      }
      throw err;
    }
  }

  async downloadStorageBytes(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly downloadPath: string;
      readonly maxBytes?: number;
    },
    signal?: AbortSignal,
  ): Promise<Blob> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new StaleContextError("Storage download refused: PinnedAccountContext is stale.");
    }
    if (!this.transport.downloadStorageBytes) {
      throw new Error("This transport does not support file downloads.");
    }
    try {
      const blob = await this.transport.downloadStorageBytes(pinned, input, signal);
      if (!pinned.isCurrent(input.workspaceId)) {
        throw new StaleContextError("Storage download discarded: PinnedAccountContext changed in flight.");
      }
      return blob;
    } catch (err) {
      if (!pinned.isCurrent(input.workspaceId)) {
        throw new StaleContextError("Storage download discarded: PinnedAccountContext changed in flight.");
      }
      throw err;
    }
  }

  /** True when the underlying transport can resolve validated same-origin `/storage/v1/` URLs directly. */
  supportsStorageUrlResolution(): boolean {
    return typeof this.transport.resolveStorageUrl === "function";
  }

  /**
   * Resolves a server-issued `/storage/v1/` path against the transport's trusted API origin,
   * or returns `null` when the transport does not expose direct storage URL resolution.
   */
  resolveStorageUrl(storagePath: string): string | null {
    return this.transport.resolveStorageUrl ? this.transport.resolveStorageUrl(storagePath) : null;
  }

  async disconnect(reason = "manual_disconnect"): Promise<void> {
    this.connectionEpoch += 1;
    const epoch = this.connectionEpoch;
    this.invalidateReadCache(true);
    this.lastReadScope = null;
    this.teardownActiveSubscription();
    this.activePinned = null;
    this.activeWorkspaceId = null;
    this.activeOnSignal = null;
    this.activeOnSubscribed = null;
    this.reconnectAttempt = 0;
    await this.transport.disconnect(reason);
    if (epoch === this.connectionEpoch) {
      this.setStatus("disconnected", 0, reason);
    }
  }
}
