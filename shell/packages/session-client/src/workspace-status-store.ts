/**
 * Stage 2 `WorkspaceStatusBeaconStore` (`useSyncExternalStore`-compatible).
 *
 * Connects to `lane: "workspace_status"` under `PinnedAccountContext`, validates every inbound
 * frame against the strict closed 6-key `AgentStatusBeacon` schema (dropping and counting invalid
 * frames), and expires beacons past the 60-second TTL so stale status always falls back cleanly.
 */
import type { PinnedAccountContext } from "../../runtime/src/account-manager.ts";
import {
  RelaySessionClient,
  validateAgentStatusBeacon,
  type RelayWebSocketFactory,
} from "./relay-client.ts";
import {
  SessionClientError,
  WORKSPACE_BEACON_TTL_MS,
  type AgentStatusBeacon,
} from "./types.ts";

const MAX_BEACON_FUTURE_SKEW_MS = 10_000;

export interface StoredWorkspaceBeaconEntry {
  readonly beacon: AgentStatusBeacon;
  readonly receivedAtMs: number;
  readonly updatedAtMs: number;
}

export interface WorkspaceStatusBeaconStoreState {
  readonly workspaceId: string;
  readonly connected: boolean;
  readonly beacons: Readonly<Record<string, AgentStatusBeacon>>;
  readonly droppedInvalidBeacons: number;
  readonly lastError: { readonly code: string; readonly message: string } | null;
}

export interface WorkspaceStatusBeaconStoreOptions {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly relayUrl?: string;
  readonly workspaceId: string;
  readonly pinned: PinnedAccountContext;
  readonly getAccessToken: (pinned: PinnedAccountContext) => Promise<string>;
  readonly fetchFn?: typeof globalThis.fetch;
  readonly webSocketFactory?: RelayWebSocketFactory;
  readonly mainProcessAuth?: boolean;
  readonly allowInsecureLoopbackForTests?: boolean;
  readonly authTimeoutMs?: number;
  readonly reauthIntervalMs?: number;
  readonly autoReconnect?: boolean;
  readonly reconnectBaseMs?: number;
  readonly reconnectMaxMs?: number;
  readonly beaconTtlMs?: number;
  readonly nowMs?: () => number;
  readonly random?: () => number;
}

/**
 * Verify that an `AgentStatusBeacon` matches the strict closed 6-key schema AND is fresh
 * within `ttlMs` (default 60s) relative to `nowMs`.
 */
export function isAgentStatusBeaconFresh(
  beacon: unknown,
  nowMs: number,
  ttlMs: number = WORKSPACE_BEACON_TTL_MS,
): beacon is AgentStatusBeacon {
  const validated = validateAgentStatusBeacon(beacon);
  if (!validated) return false;
  if (!Number.isFinite(nowMs)) return false;
  const updatedAtMs = Date.parse(validated.updated_at);
  if (!Number.isFinite(updatedAtMs)) return false;
  if (updatedAtMs > nowMs + MAX_BEACON_FUTURE_SKEW_MS) return false;
  return nowMs - updatedAtMs <= ttlMs;
}

function beaconEntryKey(workspaceId: string, principalId: string): string {
  return `${workspaceId.toLowerCase()}:${principalId.toLowerCase()}`;
}

export class WorkspaceStatusBeaconStore {
  readonly workspaceId: string;

  private readonly pinned: PinnedAccountContext;
  private readonly beaconTtlMs: number;
  private readonly nowMs: () => number;
  private readonly listeners = new Set<() => void>();
  private readonly entries = new Map<string, StoredWorkspaceBeaconEntry>();
  private readonly relayClient: RelaySessionClient;

  private state: WorkspaceStatusBeaconStoreState;
  private localDroppedInvalidBeacons = 0;
  private disposed = false;

  constructor(options: WorkspaceStatusBeaconStoreOptions) {
    this.workspaceId = options.workspaceId.toLowerCase();
    this.pinned = options.pinned;
    this.beaconTtlMs = options.beaconTtlMs ?? WORKSPACE_BEACON_TTL_MS;
    this.nowMs = options.nowMs ?? (() => Date.now());

    this.state = Object.freeze({
      workspaceId: this.workspaceId,
      connected: false,
      beacons: Object.freeze({}),
      droppedInvalidBeacons: 0,
      lastError: null,
    });

    this.relayClient = new RelaySessionClient({
      apiUrl: options.apiUrl,
      anonKey: options.anonKey,
      ...(options.relayUrl !== undefined ? { relayUrl: options.relayUrl } : {}),
      target: { lane: "workspace_status", workspaceId: this.workspaceId },
      pinned: options.pinned,
      expectedWorkspaceId: this.workspaceId,
      getAccessToken: options.getAccessToken,
      ...(options.fetchFn !== undefined ? { fetchFn: options.fetchFn } : {}),
      ...(options.webSocketFactory !== undefined ? { webSocketFactory: options.webSocketFactory } : {}),
      ...(options.mainProcessAuth !== undefined ? { mainProcessAuth: options.mainProcessAuth } : {}),
      ...(options.allowInsecureLoopbackForTests !== undefined ? { allowInsecureLoopbackForTests: options.allowInsecureLoopbackForTests } : {}),
      ...(options.authTimeoutMs !== undefined ? { authTimeoutMs: options.authTimeoutMs } : {}),
      ...(options.reauthIntervalMs !== undefined ? { reauthIntervalMs: options.reauthIntervalMs } : {}),
      ...(options.autoReconnect !== undefined ? { autoReconnect: options.autoReconnect } : {}),
      ...(options.reconnectBaseMs !== undefined ? { reconnectBaseMs: options.reconnectBaseMs } : {}),
      ...(options.reconnectMaxMs !== undefined ? { reconnectMaxMs: options.reconnectMaxMs } : {}),
      sendHelloOnConnect: false,
      nowMs: this.nowMs,
      ...(options.random !== undefined ? { random: options.random } : {}),
      onStateChange: (nextState) => {
        if (this.disposed) return;
        this.publishState({ connected: nextState === "connected" });
      },
      onWorkspaceBeacon: (beacon) => {
        this.ingestBeacon(beacon, this.nowMs());
      },
      onError: (err) => {
        if (this.disposed) return;
        this.publishState({ lastError: { code: err.code, message: err.message } });
      },
    });
  }

  /** `useSyncExternalStore` subscribe contract. */
  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  /** `useSyncExternalStore` snapshot contract. */
  getSnapshot = (): WorkspaceStatusBeaconStoreState => {
    return this.state;
  };

  getRelayClient(): RelaySessionClient {
    return this.relayClient;
  }

  getDroppedInvalidBeacons(): number {
    return this.localDroppedInvalidBeacons + this.relayClient.getStats().droppedInvalidBeacons;
  }

  private emit(): void {
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // Isolate listener errors from store state updates.
      }
    }
  }

  private buildBeaconsRecord(): Readonly<Record<string, AgentStatusBeacon>> {
    const record: Record<string, AgentStatusBeacon> = {};
    for (const [key, entry] of this.entries) {
      record[key] = entry.beacon;
    }
    return Object.freeze(record);
  }

  private publishState(patch?: Partial<WorkspaceStatusBeaconStoreState>): void {
    this.state = Object.freeze({
      ...this.state,
      ...patch,
      beacons: this.buildBeaconsRecord(),
      droppedInvalidBeacons: this.getDroppedInvalidBeacons(),
    });
    this.emit();
  }

  async connect(): Promise<void> {
    if (this.disposed || !this.pinned.isCurrent(this.workspaceId)) {
      this.dispose();
      throw new SessionClientError("stale_context", "PinnedAccountContext is no longer current.");
    }
    await this.relayClient.connect();
  }

  /**
   * Validate and store an inbound `AgentStatusBeacon` frame. Rejects malformed frames,
   * extra keys, non-enum states, cross-workspace beacons, and older-epoch replays.
   */
  ingestBeacon(raw: unknown, nowMs = this.nowMs()): boolean {
    if (this.disposed || !this.pinned.isCurrent(this.workspaceId)) {
      this.dispose();
      return false;
    }
    const beacon = validateAgentStatusBeacon(raw);
    if (!beacon || beacon.workspace_id.toLowerCase() !== this.workspaceId) {
      this.localDroppedInvalidBeacons += 1;
      this.publishState();
      return false;
    }
    const updatedAtMs = Date.parse(beacon.updated_at);
    if (!Number.isFinite(updatedAtMs) || updatedAtMs > nowMs + MAX_BEACON_FUTURE_SKEW_MS) {
      this.localDroppedInvalidBeacons += 1;
      this.publishState();
      return false;
    }

    const key = beaconEntryKey(beacon.workspace_id, beacon.principal_id);
    const existing = this.entries.get(key);
    if (existing) {
      if (beacon.binding_epoch < existing.beacon.binding_epoch) {
        return false;
      }
      if (beacon.binding_epoch === existing.beacon.binding_epoch && updatedAtMs < existing.updatedAtMs) {
        return false;
      }
    }

    this.entries.set(key, {
      beacon,
      receivedAtMs: nowMs,
      updatedAtMs,
    });
    this.publishState({ lastError: null });
    return true;
  }

  /**
   * Read the latest fresh Stage 2 `AgentStatusBeacon` for `(workspaceId, principalId)`.
   * Returns `null` when absent or stale past the 60-second TTL.
   */
  getBeacon(workspaceId: string, principalId: string, nowMs = this.nowMs()): AgentStatusBeacon | null {
    if (this.disposed) return null;
    if (workspaceId.toLowerCase() !== this.workspaceId) return null;
    const key = beaconEntryKey(workspaceId, principalId);
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (nowMs - entry.receivedAtMs > this.beaconTtlMs) {
      return null;
    }
    if (!isAgentStatusBeaconFresh(entry.beacon, nowMs, this.beaconTtlMs)) {
      return null;
    }
    return entry.beacon;
  }

  /**
   * Prune expired beacons past `beaconTtlMs` from memory.
   */
  pruneStale(nowMs = this.nowMs()): number {
    let pruned = 0;
    for (const [key, entry] of this.entries) {
      if (
        nowMs - entry.receivedAtMs > this.beaconTtlMs ||
        !isAgentStatusBeaconFresh(entry.beacon, nowMs, this.beaconTtlMs)
      ) {
        this.entries.delete(key);
        pruned += 1;
      }
    }
    if (pruned > 0) {
      this.publishState();
    }
    return pruned;
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.relayClient.dispose();
    this.entries.clear();
    this.listeners.clear();
  }
}
