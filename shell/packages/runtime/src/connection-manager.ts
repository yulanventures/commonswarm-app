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

export class ShellConnectionManager {
  private readonly transport: EnvironmentTransportPort;
  private readonly baseReconnectDelayMs: number;
  private readonly maxReconnectDelayMs: number;
  private readonly maxReconnectAttempts: number;
  private readonly scheduler: TimerSchedulerPort;
  private readonly now: () => number;

  private readonly statusListeners = new Set<(event: ConnectionStatusEvent) => void>();
  private status: ConnectionStatus = "disconnected";
  private reconnectAttempt = 0;
  private reconnectTimer: unknown = null;
  private activeSub: SubscriptionHandle | null = null;
  private activeAbort: AbortController | null = null;
  private activePinned: PinnedAccountContext | null = null;
  private activeWorkspaceId: string | null = null;
  private activeOnSignal: ((event: WorkspaceSignalEvent) => void) | null = null;
  private connectionEpoch = 0;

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

  private teardownActiveSubscription(): void {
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
  ): Promise<void> {
    if (!pinned.isCurrent(workspaceId)) {
      throw new StaleContextError("Cannot connect workspace with a stale PinnedAccountContext.");
    }
    this.teardownActiveSubscription();
    this.connectionEpoch += 1;
    const epoch = this.connectionEpoch;
    this.activePinned = pinned;
    this.activeWorkspaceId = workspaceId;
    this.activeOnSignal = onSignal;
    this.reconnectAttempt = 0;

    await this.establish(epoch, pinned, workspaceId, onSignal, false);
  }

  private async establish(
    epoch: number,
    pinned: PinnedAccountContext,
    workspaceId: string,
    onSignal: (event: WorkspaceSignalEvent) => void,
    isReconnect: boolean,
  ): Promise<void> {
    if (epoch !== this.connectionEpoch || !pinned.isCurrent(workspaceId)) {
      return;
    }
    this.setStatus(isReconnect ? "reconnecting" : "connecting", this.reconnectAttempt);
    this.activeAbort = new AbortController();

    try {
      await this.transport.connect(pinned);
      if (epoch !== this.connectionEpoch || !pinned.isCurrent(workspaceId)) {
        await this.transport.disconnect("context_changed").catch(() => {});
        return;
      }
      const handle = await this.transport.subscribeWorkspaceSignals(pinned, workspaceId, {
        onSignal: (event) => {
          // Strict F-05 fence: never deliver signals after epoch/account/workspace change.
          if (epoch !== this.connectionEpoch || !pinned.isCurrent(workspaceId)) return;
          if (event.workspaceId !== workspaceId) return;
          onSignal(event);
        },
        onDisconnect: (reason) => {
          if (epoch !== this.connectionEpoch) return;
          if (!pinned.isCurrent(workspaceId)) {
            this.teardownActiveSubscription();
            this.setStatus("disconnected", 0, "context_changed");
            return;
          }
          this.scheduleReconnect(epoch, reason);
        },
        onAuthExpired: (reason) => {
          if (epoch !== this.connectionEpoch) return;
          // Fail closed immediately on terminal auth expiry — zero retry loop.
          this.teardownActiveSubscription();
          this.setStatus("auth_expired", this.reconnectAttempt, reason);
        },
      });
      if (epoch !== this.connectionEpoch || !pinned.isCurrent(workspaceId)) {
        handle.unsubscribe();
        return;
      }
      this.activeSub = handle;
      this.reconnectAttempt = 0;
      this.setStatus("connected", 0);
    } catch (error) {
      if (epoch !== this.connectionEpoch) return;
      const errName = error instanceof Error ? error.name : "";
      if (errName === "CloudAuthExpiredError" || errName === "ShellAuthError") {
        this.teardownActiveSubscription();
        this.setStatus("auth_expired", this.reconnectAttempt, error instanceof Error ? error.message : String(error));
        return;
      }
      if (!pinned.isCurrent(workspaceId)) {
        this.teardownActiveSubscription();
        this.setStatus("disconnected", 0, "context_changed");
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

    this.reconnectTimer = this.scheduler.setTimeout(() => {
      this.reconnectTimer = null;
      void this.establish(epoch, pinned, workspaceId, onSignal, true);
    }, delayMs);
  }

  async read<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: TransportReadRequest,
    signal?: AbortSignal,
  ): Promise<T> {
    if (!pinned.isCurrent(request.workspaceId)) {
      throw new StaleContextError("Read refused: PinnedAccountContext is stale.");
    }
    try {
      const result = await this.transport.read<T>(pinned, request, signal);
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new StaleContextError("Read result discarded: PinnedAccountContext changed in flight.");
      }
      return result;
    } catch (err) {
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new StaleContextError("Read result discarded: PinnedAccountContext changed in flight.");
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
    try {
      const result = await this.transport.command<T>(pinned, request, signal);
      if (!pinned.isCurrent(expectedWorkspace)) {
        throw new StaleContextError("Command result discarded: PinnedAccountContext changed in flight.");
      }
      return result;
    } catch (err) {
      if (!pinned.isCurrent(expectedWorkspace)) {
        throw new StaleContextError("Command result discarded: PinnedAccountContext changed in flight.");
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
    this.teardownActiveSubscription();
    this.activePinned = null;
    this.activeWorkspaceId = null;
    this.activeOnSignal = null;
    this.reconnectAttempt = 0;
    await this.transport.disconnect(reason);
    if (epoch === this.connectionEpoch) {
      this.setStatus("disconnected", 0, reason);
    }
  }
}
