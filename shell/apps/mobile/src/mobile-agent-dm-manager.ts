/**
 * `MobileAgentDmManager` — PinnedAccountContext-fenced lifecycle manager for native
 * mobile Agent DM sessions (`AgentThreadStore`), local cancellable offline turn queues,
 * and bidirectional `Waiting on you` engine prompt mirroring.
 *
 * Security invariants:
 * - Every binding lookup, host pin check, relay connection, and offline queue drain is
 *   fenced by `PinnedAccountContext.isCurrent(workspaceId)`.
 * - Switching accounts, switching workspaces, signing out, or destroying `MobileHost`
 *   calls `disposeAll()` synchronously, closing every relay WebSocket and wiping all
 *   in-memory transcripts, offline queues, and store snapshots immediately.
 * - Teammate DMs, group DMs, unbound agents, and another owner's agent seats resolve
 *   strictly to `async_fallback` with ZERO `AgentThreadStore` creation and ZERO relay traffic.
 */
import type {
  AgentSeatRecord,
  ConversationRecord,
  PinnedAccountContext,
} from "../../../packages/contracts/src/index.ts";
import {
  AgentThreadStore,
  HostDeviceShellStore,
  SessionClientError,
  WorkspaceStatusBeaconStore,
  collectOwnerWaitingMirrorItems,
  fetchOwnerHostDirectoryResult,
  type AgentStatusBeacon,
  type AgentThreadBindingDescriptor,
  type AgentThreadStoreState,
  type ApprovalDecision,
  type CommandAckResult,
  type ControlKeyStore,
  type HostDeviceDescriptor,
  type OfflineQueuedOwnerTurn,
  type OwnerHostDirectory,
  type OwnerHostDirectoryFetchResult,
  type OwnerWaitingMirrorItem,
  type PendingSecret,
  type PinnedHostIdentity,
  type RelayWebSocketFactory,
  type SendTurnOptions,
  type SendTurnResult,
  type SessionCryptoProvider,
} from "../../../packages/session-client/src/index.ts";
import {
  formatHostSasBadge,
  resolveMobileDmRoute,
  submitMobileSecretRequest,
  type HostSasVerificationBadge,
  type MobileDmRouteResolution,
} from "./agent-dm-model.ts";
import { createMobileSessionCryptoProvider } from "./secure-control-key-store.ts";

export const DEFAULT_MOBILE_MAX_ACTIVE_SESSIONS = 4;

export interface ResolvedMobileAgentBinding {
  readonly binding: AgentThreadBindingDescriptor | null;
  readonly device: HostDeviceDescriptor | null;
}

export interface MobileAgentBindingResolver {
  resolveForAgent(
    pinned: PinnedAccountContext,
    principalId: string,
    workspaceId: string,
    options?: { readonly forceRefresh?: boolean },
  ): Promise<ResolvedMobileAgentBinding>;
  listForWorkspace?(
    pinned: PinnedAccountContext,
    workspaceId: string,
    options?: { readonly forceRefresh?: boolean },
  ): Promise<readonly ResolvedMobileAgentBinding[]>;
  invalidate?(): void;
}

export interface ProductionMobileBindingResolverOptions {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly getAccessToken: (pinned: PinnedAccountContext, signal?: AbortSignal) => Promise<string>;
  readonly fetchFn?: typeof globalThis.fetch;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly cacheTtlMs?: number;
  readonly nowMs?: () => number;
}

/**
 * Production mobile `MobileAgentBindingResolver` backed by the shared
 * `fetchOwnerHostDirectoryResult` RPC loader (`swarm_read.my_host_devices` +
 * `swarm_read.my_agent_thread_bindings`) under `PinnedAccountContext` fencing.
 * Preserves the last authoritative directory across transient 5xx/network errors
 * and clears cached bindings immediately on auth loss or context switch.
 */
export function createProductionMobileBindingResolver(
  options: ProductionMobileBindingResolverOptions,
): MobileAgentBindingResolver & {
  getLastResult(): OwnerHostDirectoryFetchResult | null;
} {
  const nowMs = options.nowMs ?? (() => Date.now());
  const cacheTtlMs = Math.max(0, options.cacheTtlMs ?? 5_000);
  let cachedContextKey: string | null = null;
  let cachedDirectory: OwnerHostDirectory | null = null;
  let cachedAtMs = 0;
  let lastResult: OwnerHostDirectoryFetchResult | null = null;
  let inflight: Promise<OwnerHostDirectory | null> | null = null;
  let inflightKey: string | null = null;

  const contextKeyFor = (pinned: PinnedAccountContext, workspaceId: string): string =>
    `${pinned.loginId}:${pinned.userId}:${workspaceId}:${pinned.viewGeneration}`;

  const clearCache = (): void => {
    cachedContextKey = null;
    cachedDirectory = null;
    cachedAtMs = 0;
  };

  const loadDirectory = async (
    pinned: PinnedAccountContext,
    workspaceId: string,
    forceRefresh = false,
  ): Promise<OwnerHostDirectory | null> => {
    if (!pinned.isCurrent(workspaceId)) {
      clearCache();
      lastResult = { kind: "stale_context" };
      return null;
    }
    const key = contextKeyFor(pinned, workspaceId);
    if (cachedContextKey !== key) {
      clearCache();
    }
    if (!forceRefresh && cachedDirectory && nowMs() - cachedAtMs <= cacheTtlMs) {
      return cachedDirectory;
    }
    if (!forceRefresh && inflight && inflightKey === key) {
      return inflight;
    }

    const request = (async (): Promise<OwnerHostDirectory | null> => {
      const result = await fetchOwnerHostDirectoryResult({
        apiUrl: options.apiUrl,
        anonKey: options.anonKey,
        pinned,
        expectedWorkspaceId: workspaceId,
        getAccessToken: options.getAccessToken,
        fetchFn: options.fetchFn,
        cryptoProvider: options.cryptoProvider,
      });
      if (!pinned.isCurrent(workspaceId)) {
        clearCache();
        lastResult = { kind: "stale_context" };
        return null;
      }
      lastResult = result;
      if (result.kind === "ok") {
        cachedContextKey = key;
        cachedDirectory = result.directory;
        cachedAtMs = nowMs();
        return result.directory;
      }
      if (result.kind === "transient_error") {
        // Never collapse a transient 5xx/network outage into an empty list!
        return cachedContextKey === key ? cachedDirectory : null;
      }
      if (result.kind === "unauthenticated" || result.kind === "stale_context" || result.kind === "unsupported") {
        clearCache();
        return null;
      }
      return null;
    })().finally(() => {
      if (inflight === request) {
        inflight = null;
        inflightKey = null;
      }
    });

    inflight = request;
    inflightKey = key;
    return request;
  };

  return {
    getLastResult(): OwnerHostDirectoryFetchResult | null {
      return lastResult;
    },
    invalidate(): void {
      clearCache();
    },
    async resolveForAgent(
      pinned: PinnedAccountContext,
      principalId: string,
      workspaceId: string,
      opts?: { readonly forceRefresh?: boolean },
    ): Promise<ResolvedMobileAgentBinding> {
      const dir = await loadDirectory(pinned, workspaceId, opts?.forceRefresh === true);
      if (!dir || !pinned.isCurrent(workspaceId)) {
        return { binding: null, device: null };
      }
      const normPrincipal = principalId.trim().toLowerCase();
      const normWorkspace = workspaceId.trim().toLowerCase();
      const normOwner = pinned.userId.trim().toLowerCase();
      const binding =
        dir.bindings.find(
          (b) =>
            b.principalId.toLowerCase() === normPrincipal &&
            b.primaryWorkspaceId.toLowerCase() === normWorkspace &&
            b.ownerUserId.toLowerCase() === normOwner &&
            !b.revokedAt,
        ) ?? null;
      if (!binding) {
        return { binding: null, device: null };
      }
      const device =
        dir.devices.find(
          (d) =>
            d.deviceId.toLowerCase() === binding.deviceId.toLowerCase() &&
            d.ownerUserId.toLowerCase() === normOwner &&
            !d.revokedAt,
        ) ?? null;
      return { binding, device };
    },
    async listForWorkspace(
      pinned: PinnedAccountContext,
      workspaceId: string,
      opts?: { readonly forceRefresh?: boolean },
    ): Promise<readonly ResolvedMobileAgentBinding[]> {
      const dir = await loadDirectory(pinned, workspaceId, opts?.forceRefresh === true);
      if (!dir || !pinned.isCurrent(workspaceId)) {
        return Object.freeze([]);
      }
      const normWorkspace = workspaceId.trim().toLowerCase();
      const normOwner = pinned.userId.trim().toLowerCase();
      const byDevice = new Map<string, HostDeviceDescriptor>();
      for (const dev of dir.devices) {
        if (dev.ownerUserId.toLowerCase() === normOwner && !dev.revokedAt) {
          byDevice.set(dev.deviceId.toLowerCase(), dev);
        }
      }
      const out: ResolvedMobileAgentBinding[] = [];
      for (const b of dir.bindings) {
        if (
          b.primaryWorkspaceId.toLowerCase() === normWorkspace &&
          b.ownerUserId.toLowerCase() === normOwner &&
          !b.revokedAt
        ) {
          out.push(
            Object.freeze({
              binding: b,
              device: byDevice.get(b.deviceId.toLowerCase()) ?? null,
            }),
          );
        }
      }
      return Object.freeze(out);
    },
  };
}

export interface MobileAgentDmSession {
  readonly conversationId: string;
  readonly conversation: ConversationRecord;
  readonly pinned: PinnedAccountContext;
  readonly workspaceId: string;
  readonly route: MobileDmRouteResolution;
  readonly binding: AgentThreadBindingDescriptor | null;
  readonly device: HostDeviceDescriptor | null;
  readonly pinnedHost: PinnedHostIdentity | null;
  readonly hostSasBadge: HostSasVerificationBadge;
  readonly store: AgentThreadStore | null;
  readonly hostShellStore: HostDeviceShellStore | null;
  readonly localOfflineQueue: readonly OfflineQueuedOwnerTurn[];
}

export interface MobileAgentDmManagerSnapshot {
  readonly activeConversationId: string | null;
  readonly activeSession: MobileAgentDmSession | null;
  readonly waitingItems: readonly OwnerWaitingMirrorItem[];
  readonly sessionCount: number;
  readonly statusBeacons: Readonly<Record<string, AgentStatusBeacon>>;
}

export interface MobileAgentDmManagerOptions {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly relayUrl?: string;
  readonly getPinnedContext: () => PinnedAccountContext | null;
  readonly getAccessToken: (pinned: PinnedAccountContext) => Promise<string>;
  readonly controlKeyStore: ControlKeyStore;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly bindingResolver?: MobileAgentBindingResolver;
  readonly fetchFn?: typeof globalThis.fetch;
  readonly webSocketFactory?: RelayWebSocketFactory;
  readonly allowInsecureLoopbackForTests?: boolean;
  readonly autoReconnect?: boolean;
  readonly maxActiveSessions?: number;
  readonly nowMs?: () => number;
}

interface InternalSessionRecord {
  readonly conversationId: string;
  conversation: ConversationRecord;
  readonly pinned: PinnedAccountContext;
  readonly workspaceId: string;
  readonly binding: AgentThreadBindingDescriptor | null;
  readonly device: HostDeviceDescriptor | null;
  readonly roster: readonly AgentSeatRecord[] | undefined;
  pinnedHost: PinnedHostIdentity | null;
  route: MobileDmRouteResolution;
  readonly store: AgentThreadStore | null;
  unsubStore: (() => void) | null;
  localOfflineQueue: readonly OfflineQueuedOwnerTurn[];
  drainingLocalPromise: Promise<number> | null;
  lastAccessedAtMs: number;
  snapshot: MobileAgentDmSession;
}

interface InternalHostShellEntry {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly workspaceId: string;
  readonly store: HostDeviceShellStore;
  unsub: (() => void) | null;
}

function normalizeScopeOrigin(apiUrl: string): string {
  try {
    return new URL(apiUrl).origin;
  } catch {
    return apiUrl;
  }
}

export class MobileAgentDmManager {
  private readonly apiUrl: string;
  private readonly origin: string;
  private readonly anonKey: string;
  private readonly relayUrl: string | undefined;
  private readonly getPinnedContext: () => PinnedAccountContext | null;
  private readonly getAccessToken: (pinned: PinnedAccountContext) => Promise<string>;
  private readonly controlKeyStore: ControlKeyStore;
  private readonly cryptoProvider: SessionCryptoProvider;
  private bindingResolver: MobileAgentBindingResolver | null;
  private readonly fetchFn: typeof globalThis.fetch | undefined;
  private readonly webSocketFactory: RelayWebSocketFactory | undefined;
  private readonly allowInsecureLoopbackForTests: boolean | undefined;
  private readonly autoReconnect: boolean | undefined;
  private readonly maxActiveSessions: number;
  private readonly nowMs: () => number;

  private readonly sessions = new Map<string, InternalSessionRecord>();
  private readonly hostShells = new Map<string, InternalHostShellEntry>();
  private readonly listeners = new Set<() => void>();
  private beaconStore: WorkspaceStatusBeaconStore | null = null;
  private beaconContextKey: string | null = null;
  private unsubBeacons: (() => void) | null = null;
  private activeConversationId: string | null = null;
  private accessTick = 0;
  private epoch = 0;
  private snapshot: MobileAgentDmManagerSnapshot = Object.freeze({
    activeConversationId: null,
    activeSession: null,
    waitingItems: Object.freeze([]),
    sessionCount: 0,
    statusBeacons: Object.freeze({}),
  });

  constructor(options: MobileAgentDmManagerOptions) {
    this.apiUrl = options.apiUrl;
    this.origin = normalizeScopeOrigin(options.apiUrl);
    this.anonKey = options.anonKey;
    this.relayUrl = options.relayUrl;
    this.getPinnedContext = options.getPinnedContext;
    this.getAccessToken = options.getAccessToken;
    this.controlKeyStore = options.controlKeyStore;
    this.cryptoProvider = options.cryptoProvider ?? createMobileSessionCryptoProvider();
    this.bindingResolver = options.bindingResolver ?? null;
    this.fetchFn = options.fetchFn;
    this.webSocketFactory = options.webSocketFactory;
    this.allowInsecureLoopbackForTests = options.allowInsecureLoopbackForTests;
    this.autoReconnect = options.autoReconnect;
    this.maxActiveSessions = Math.max(1, options.maxActiveSessions ?? DEFAULT_MOBILE_MAX_ACTIVE_SESSIONS);
    this.nowMs = options.nowMs ?? (() => Date.now());
  }

  setBindingResolver(resolver: MobileAgentBindingResolver | null): void {
    this.bindingResolver = resolver;
  }

  getBindingResolver(): MobileAgentBindingResolver | null {
    return this.bindingResolver;
  }

  getWorkspaceBeaconStore(): WorkspaceStatusBeaconStore | null {
    return this.beaconStore;
  }

  getStatusBeacon(principalId: string): AgentStatusBeacon | null {
    if (!this.beaconStore) return null;
    return this.beaconStore.getBeacon(this.beaconStore.workspaceId, principalId);
  }

  /**
   * Connect (or reuse) the single workspace-scoped Stage 2 `WorkspaceStatusBeaconStore` for the
   * active `(account, workspaceId)` under `PinnedAccountContext`, or tear it down immediately
   * if there is no active workspace or the context changed.
   */
  syncWorkspaceBeacons(pinnedOverride?: PinnedAccountContext | null): WorkspaceStatusBeaconStore | null {
    const pinned = pinnedOverride !== undefined ? pinnedOverride : this.getPinnedContext();
    if (!pinned || !pinned.workspaceId || !pinned.isCurrent(pinned.workspaceId)) {
      this.disposeWorkspaceBeacons();
      return null;
    }
    const workspaceId = pinned.workspaceId;
    const nextKey = `${pinned.loginId}:${pinned.userId}:${workspaceId}:${pinned.viewGeneration}`;
    if (this.beaconStore && this.beaconContextKey === nextKey) {
      return this.beaconStore;
    }

    this.disposeWorkspaceBeacons(false);
    const nextBeaconStore = new WorkspaceStatusBeaconStore({
      apiUrl: this.apiUrl,
      anonKey: this.anonKey,
      relayUrl: this.relayUrl,
      workspaceId,
      pinned,
      getAccessToken: this.getAccessToken,
      fetchFn: this.fetchFn,
      webSocketFactory: this.webSocketFactory,
      allowInsecureLoopbackForTests: this.allowInsecureLoopbackForTests,
      autoReconnect: this.autoReconnect,
      nowMs: this.nowMs,
    });
    this.beaconStore = nextBeaconStore;
    this.beaconContextKey = nextKey;
    const myEpoch = this.epoch;
    this.unsubBeacons = nextBeaconStore.subscribe(() => {
      if (this.epoch !== myEpoch || this.beaconStore !== nextBeaconStore) {
        return;
      }
      if (!pinned.isCurrent(workspaceId)) {
        this.disposeAll();
        return;
      }
      this.rebuildSnapshot();
    });
    this.rebuildSnapshot();
    void nextBeaconStore.connect().catch(() => {
      // Non-fatal: Stage 1 overview status continues to work when relay is unavailable.
    });
    return nextBeaconStore;
  }

  disposeWorkspaceBeacons(emitSnapshot = true): void {
    const hadStore = this.beaconStore !== null;
    this.unsubBeacons?.();
    this.unsubBeacons = null;
    this.beaconStore?.dispose();
    this.beaconStore = null;
    this.beaconContextKey = null;
    if (emitSnapshot && hadStore) {
      this.rebuildSnapshot();
    }
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  getSnapshot = (): MobileAgentDmManagerSnapshot => {
    return this.snapshot;
  };

  getSession(conversationId: string): MobileAgentDmSession | null {
    return this.sessions.get(conversationId)?.snapshot ?? null;
  }

  getSessionByBindingId(bindingId: string): MobileAgentDmSession | null {
    const target = bindingId.trim().toLowerCase();
    for (const entry of this.sessions.values()) {
      if (entry.binding && entry.binding.bindingId.trim().toLowerCase() === target) {
        return entry.snapshot;
      }
    }
    return null;
  }

  getPendingWaitingItems(): readonly OwnerWaitingMirrorItem[] {
    return this.snapshot.waitingItems;
  }

  getHostShellStore(deviceId: string): HostDeviceShellStore | null {
    return this.hostShells.get(deviceId.trim().toLowerCase())?.store ?? null;
  }

  listOpenHostShellDeviceIds(): readonly string[] {
    return Object.freeze([...this.hostShells.keys()]);
  }

  acquireHostShell(device: HostDeviceDescriptor, workspaceId: string): HostDeviceShellStore | null {
    const pinned = this.getPinnedContext();
    if (!pinned || !pinned.isCurrent(workspaceId)) return null;
    const store = this.ensureHostShellStore(pinned, workspaceId, device, this.epoch);
    if (!store) return null;
    const snap = store.getSnapshot();
    if (!snap.connected && snap.mode !== "live_owner") {
      void store.connect().catch(() => {});
    }
    return store;
  }

  releaseHostShell(deviceId: string): void {
    const key = deviceId.trim().toLowerCase();
    const entry = this.hostShells.get(key);
    if (!entry) return;
    const stillUsedBySession = [...this.sessions.values()].some(
      (s) => s.binding?.deviceId.toLowerCase() === key,
    );
    if (stillUsedBySession) return;
    entry.unsub?.();
    entry.store.dispose();
    this.hostShells.delete(key);
  }

  private ensureHostShellStore(
    pinned: PinnedAccountContext,
    workspaceId: string,
    device: HostDeviceDescriptor | null,
    myEpoch: number,
  ): HostDeviceShellStore | null {
    if (!device || device.revokedAt) return null;
    const key = device.deviceId.trim().toLowerCase();
    const existing = this.hostShells.get(key);
    if (
      existing &&
      existing.workspaceId === workspaceId &&
      existing.deviceGeneration === device.deviceGeneration
    ) {
      const bindingsForHost = [...this.sessions.values()]
        .map((s) => s.binding)
        .filter((b): b is AgentThreadBindingDescriptor => b !== null && b.deviceId.toLowerCase() === key);
      existing.store.updateDevice(device);
      existing.store.updateSeatBindings(bindingsForHost);
      return existing.store;
    }
    if (existing) {
      existing.unsub?.();
      existing.store.dispose();
      this.hostShells.delete(key);
    }

    const bindingsForHost = [...this.sessions.values()]
      .map((s) => s.binding)
      .filter((b): b is AgentThreadBindingDescriptor => b !== null && b.deviceId.toLowerCase() === key);

    const store = new HostDeviceShellStore({
      apiUrl: this.apiUrl,
      anonKey: this.anonKey,
      relayUrl: this.relayUrl,
      pinned,
      expectedWorkspaceId: workspaceId,
      device,
      seatBindings: bindingsForHost,
      getAccessToken: this.getAccessToken,
      controlKeyStore: this.controlKeyStore,
      cryptoProvider: this.cryptoProvider,
      fetchFn: this.fetchFn,
      webSocketFactory: this.webSocketFactory,
      allowInsecureLoopbackForTests: this.allowInsecureLoopbackForTests,
      autoReconnect: this.autoReconnect,
      nowMs: this.nowMs,
    });

    const unsub = store.subscribe(() => {
      if (this.epoch !== myEpoch || !pinned.isCurrent(workspaceId)) {
        this.disposeAll();
        return;
      }
      this.rebuildSnapshot();
    });

    this.hostShells.set(key, {
      deviceId: key,
      deviceGeneration: device.deviceGeneration,
      workspaceId,
      store,
      unsub,
    });
    return store;
  }

  private pruneOrphanedHostShells(): void {
    const referencedDeviceIds = new Set<string>();
    for (const session of this.sessions.values()) {
      if (session.store && session.device) {
        referencedDeviceIds.add(session.device.deviceId.trim().toLowerCase());
      }
    }
    for (const [devKey, entry] of [...this.hostShells.entries()]) {
      if (!referencedDeviceIds.has(devKey) && entry.store.getSnapshot().offlineQueue.length === 0) {
        entry.unsub?.();
        entry.unsub = null;
        entry.store.dispose();
        this.hostShells.delete(devKey);
      }
    }
  }

  private buildSessionView(entry: InternalSessionRecord): MobileAgentDmSession {
    const storeState: AgentThreadStoreState | null = entry.store ? entry.store.getSnapshot() : null;
    const device = storeState?.device ?? entry.device;
    const route = resolveMobileDmRoute({
      conversation: entry.conversation,
      activeUserId: entry.pinned.userId,
      roster: entry.roster,
      binding: storeState?.binding ?? entry.binding,
      device,
      storeState,
    });
    entry.route = route;
    const hostShellStore =
      route.showOwnerControls && entry.store && device
        ? this.hostShells.get(device.deviceId.trim().toLowerCase())?.store ?? null
        : null;
    return Object.freeze({
      conversationId: entry.conversationId,
      conversation: entry.conversation,
      pinned: entry.pinned,
      workspaceId: entry.workspaceId,
      route,
      binding: storeState?.binding ?? entry.binding,
      device,
      pinnedHost: entry.pinnedHost,
      hostSasBadge: formatHostSasBadge(entry.pinnedHost, device),
      store: entry.store,
      hostShellStore,
      localOfflineQueue: entry.localOfflineQueue,
    });
  }

  private nextAccessStamp(): number {
    this.accessTick += 1;
    return this.nowMs() * 1000 + (this.accessTick % 1000);
  }

  private pruneIdleSessions(excludeConversationId?: string): void {
    const boundEntries: InternalSessionRecord[] = [];
    for (const entry of this.sessions.values()) {
      if (entry.store !== null) {
        boundEntries.push(entry);
      }
    }
    if (boundEntries.length <= this.maxActiveSessions) {
      return;
    }

    // Sort oldest-accessed first so we evict LRU idle background sessions first.
    boundEntries.sort((a, b) => a.lastAccessedAtMs - b.lastAccessedAtMs);
    let remaining = boundEntries.length;
    for (const candidate of boundEntries) {
      if (remaining <= this.maxActiveSessions) break;
      if (
        candidate.conversationId === this.activeConversationId ||
        candidate.conversationId === excludeConversationId
      ) {
        continue;
      }
      if (
        candidate.localOfflineQueue.length > 0 ||
        (candidate.store && candidate.store.getSnapshot().offlineQueue.length > 0) ||
        (candidate.store && candidate.store.getPendingWaitingItems().length > 0)
      ) {
        continue;
      }
      candidate.unsubStore?.();
      candidate.unsubStore = null;
      candidate.store?.dispose();
      this.sessions.delete(candidate.conversationId);
      remaining -= 1;
    }
    this.pruneOrphanedHostShells();
  }

  private rebuildSnapshot(): void {
    const stores: AgentThreadStore[] = [];
    for (const entry of this.sessions.values()) {
      entry.snapshot = this.buildSessionView(entry);
      if (entry.store && entry.route.showOwnerControls) {
        stores.push(entry.store);
      }
    }
    const waitingItems = collectOwnerWaitingMirrorItems([
      ...stores,
      ...[...this.hostShells.values()].map((shellEntry) => shellEntry.store),
    ]);
    const activeSession =
      this.activeConversationId !== null ? this.sessions.get(this.activeConversationId)?.snapshot ?? null : null;
    const rawBeacons = this.beaconStore ? this.beaconStore.getSnapshot().beacons : null;
    const statusBeaconsByPrincipal: Record<string, AgentStatusBeacon> = {};
    if (this.beaconStore && rawBeacons) {
      for (const beacon of Object.values(rawBeacons)) {
        const fresh = this.beaconStore.getBeacon(this.beaconStore.workspaceId, beacon.principal_id);
        if (fresh) {
          statusBeaconsByPrincipal[fresh.principal_id.toLowerCase()] = fresh;
        }
      }
    }
    const statusBeacons = Object.freeze(statusBeaconsByPrincipal);

    this.snapshot = Object.freeze({
      activeConversationId: this.activeConversationId,
      activeSession,
      waitingItems,
      sessionCount: this.sessions.size,
      statusBeacons,
    });

    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // Isolate listener failures.
      }
    }
  }

  closeActiveConversation(): void {
    if (this.activeConversationId === null) return;
    this.activeConversationId = null;
    this.rebuildSnapshot();
  }

  /**
   * Open (or focus an already open) mobile DM conversation under the active `PinnedAccountContext`.
   * - Teammate/group/unbound/non-owner DMs resolve cleanly to `async_fallback` with zero relay traffic.
   * - Owned bound agents connect an `AgentThreadStore` wired to `SecureStoreControlKeyStore`.
   */
  async openConversation(
    conversation: ConversationRecord,
    options: {
      readonly roster?: readonly AgentSeatRecord[];
      readonly awaitConnect?: boolean;
    } = {},
  ): Promise<MobileAgentDmSession | null> {
    const pinned = this.getPinnedContext();
    if (!pinned || !pinned.workspaceId) {
      this.disposeAll();
      return null;
    }
    const workspaceId = pinned.workspaceId;
    const myEpoch = this.epoch;

    // If an existing session belongs to a stale context, tear everything down immediately.
    for (const existing of this.sessions.values()) {
      if (!existing.pinned.isCurrent(existing.workspaceId) || existing.workspaceId !== workspaceId) {
        this.disposeAll();
        break;
      }
    }

    const existing = this.sessions.get(conversation.conversationId);
    if (existing && existing.pinned.isCurrent(workspaceId)) {
      // Rebuild the cached route when peer metadata disappears or returns.
      if (
        conversation.kind === "dm" &&
        ((!conversation.peerAgentId?.trim() && !conversation.peerUserId?.trim()) ||
          existing.route.fallbackReason === "unidentified_peer")
      ) {
        existing.conversation = conversation;
      }
      const canUpgradeCachedFallback =
        existing.store === null &&
        conversation.kind === "dm" &&
        Boolean(conversation.peerAgentId?.trim()) &&
        existing.route.fallbackReason !== "not_owner" &&
        this.bindingResolver !== null;

      if (!canUpgradeCachedFallback) {
        existing.lastAccessedAtMs = this.nextAccessStamp();
        this.activeConversationId = conversation.conversationId;
        this.rebuildSnapshot();
        return existing.snapshot;
      }
      // Cached async_fallback on an owned/potentially-bound agent DM: re-check bindingResolver
      // below so newly enrolled or reconciled host bindings immediately upgrade out of fallback!
    }

    this.activeConversationId = conversation.conversationId;
    this.rebuildSnapshot();

    // Fast-path: human DM, group DM, or a roster seat owned by someone else NEVER touches relay or binding lookup.
    const preliminaryRoute = resolveMobileDmRoute({
      conversation,
      activeUserId: pinned.userId,
      roster: options.roster,
      binding: null,
      device: null,
    });
    const skipLookup =
      conversation.kind !== "dm" ||
      !conversation.peerAgentId?.trim() ||
      preliminaryRoute.fallbackReason === "not_owner";

    let resolved: ResolvedMobileAgentBinding = { binding: null, device: null };
    if (!skipLookup && this.bindingResolver && conversation.peerAgentId) {
      try {
        resolved = await this.bindingResolver.resolveForAgent(pinned, conversation.peerAgentId, workspaceId, {
          forceRefresh: existing !== undefined && existing.store === null,
        });
      } catch {
        resolved = { binding: null, device: null };
      }
      if (this.epoch !== myEpoch || !pinned.isCurrent(workspaceId)) {
        return null;
      }
    }

    const route = resolveMobileDmRoute({
      conversation,
      activeUserId: pinned.userId,
      roster: options.roster,
      binding: resolved.binding,
      device: resolved.device,
    });

    if (!route.showOwnerControls || !resolved.binding) {
      const fallbackEntry: InternalSessionRecord = {
        conversationId: conversation.conversationId,
        conversation,
        pinned,
        workspaceId,
        binding: null,
        device: null,
        roster: options.roster,
        pinnedHost: null,
        route,
        store: null,
        unsubStore: null,
        localOfflineQueue: Object.freeze([]),
        drainingLocalPromise: null,
        lastAccessedAtMs: this.nextAccessStamp(),
        snapshot: null as unknown as MobileAgentDmSession,
      };
      fallbackEntry.snapshot = this.buildSessionView(fallbackEntry);
      this.sessions.set(conversation.conversationId, fallbackEntry);
      this.rebuildSnapshot();
      return fallbackEntry.snapshot;
    }

    let pinnedHost: PinnedHostIdentity | null = null;
    try {
      pinnedHost = await this.controlKeyStore.getPinnedHost(
        { origin: this.origin, userId: pinned.userId },
        resolved.binding.deviceId,
      );
    } catch {
      pinnedHost = null;
    }

    if (this.epoch !== myEpoch || !pinned.isCurrent(workspaceId)) {
      return null;
    }

    const store = new AgentThreadStore({
      apiUrl: this.apiUrl,
      anonKey: this.anonKey,
      relayUrl: this.relayUrl,
      pinned,
      expectedWorkspaceId: workspaceId,
      binding: resolved.binding,
      device: resolved.device,
      getAccessToken: this.getAccessToken,
      controlKeyStore: this.controlKeyStore,
      cryptoProvider: this.cryptoProvider,
      fetchFn: this.fetchFn,
      webSocketFactory: this.webSocketFactory,
      allowInsecureLoopbackForTests: this.allowInsecureLoopbackForTests,
      autoReconnect: this.autoReconnect,
      nowMs: this.nowMs,
    });

    const entry: InternalSessionRecord = {
      conversationId: conversation.conversationId,
      conversation,
      pinned,
      workspaceId,
      binding: resolved.binding,
      device: resolved.device,
      roster: options.roster,
      pinnedHost,
      route,
      store,
      unsubStore: null,
      localOfflineQueue: Object.freeze([]),
      drainingLocalPromise: null,
      lastAccessedAtMs: this.nextAccessStamp(),
      snapshot: null as unknown as MobileAgentDmSession,
    };
    entry.snapshot = this.buildSessionView(entry);

    entry.unsubStore = store.subscribe(() => {
      if (this.epoch !== myEpoch || !pinned.isCurrent(workspaceId)) {
        this.disposeAll();
        return;
      }
      const nextState = store.getSnapshot();
      this.rebuildSnapshot();
      if (
        nextState.mode === "live_owner" &&
        nextState.connected &&
        nextState.hostOnline &&
        entry.localOfflineQueue.length > 0
      ) {
        void this.drainLocalOfflineQueue(conversation.conversationId);
      }
    });

    this.sessions.set(conversation.conversationId, entry);
    if (resolved.device) {
      this.ensureHostShellStore(pinned, workspaceId, resolved.device, myEpoch);
    }
    this.pruneIdleSessions(conversation.conversationId);
    this.rebuildSnapshot();

    // `new_thread_placement` bindings use the device-level HostDeviceShellStore rather than a
    // seat-scoped inbox relay lane, so emit zero seat relay traffic when `shouldConnectRelay` is false.
    if (!route.shouldConnectRelay) {
      return this.sessions.get(conversation.conversationId)?.snapshot ?? null;
    }

    const connectPromise = store.connect().catch((err: unknown) => {
      if (err instanceof SessionClientError && (err.code === "stale_context" || err.code === "disposed")) {
        return store.getSnapshot();
      }
      throw err;
    });

    if (options.awaitConnect !== false) {
      await connectPromise;
      if (this.epoch !== myEpoch || !pinned.isCurrent(workspaceId)) {
        return null;
      }
      this.rebuildSnapshot();
    }

    return this.sessions.get(conversation.conversationId)?.snapshot ?? null;
  }

  /**
   * Reload pinned host Ed25519 identity from `SecureStoreControlKeyStore` for an open conversation
   * (for example, right after pinning a host identity during enrollment).
   */
  async refreshPinnedHost(conversationId: string): Promise<PinnedHostIdentity | null> {
    const entry = this.sessions.get(conversationId);
    if (!entry || !entry.binding || !entry.pinned.isCurrent(entry.workspaceId)) {
      return null;
    }
    const myEpoch = this.epoch;
    let pinnedHost: PinnedHostIdentity | null = null;
    try {
      pinnedHost = await this.controlKeyStore.getPinnedHost(
        { origin: this.origin, userId: entry.pinned.userId },
        entry.binding.deviceId,
      );
    } catch {
      pinnedHost = null;
    }
    if (this.epoch !== myEpoch || !entry.pinned.isCurrent(entry.workspaceId)) {
      return null;
    }
    entry.pinnedHost = pinnedHost;
    this.rebuildSnapshot();
    return pinnedHost;
  }

  /** Re-read locally pinned host identities across all open owner sessions. */
  async refreshAllPinnedHosts(): Promise<void> {
    const ids = [...this.sessions.keys()];
    await Promise.all(ids.map((conversationId) => this.refreshPinnedHost(conversationId)));
  }

  /**
   * Send a turn when `live_owner`, or enqueue into the cancellable local offline queue with a
   * stable `commandId` (UUID) when `offline_bound` / `connecting`. Drains once on reconnect.
   */
  async submitTurn(
    conversationId: string,
    text: string,
    opts?: SendTurnOptions,
  ): Promise<SendTurnResult> {
    const entry = this.sessions.get(conversationId);
    if (!entry || !entry.store || !entry.route.showOwnerControls) {
      throw new SessionClientError("forbidden", "Owner lane is unavailable for this conversation.", 403);
    }
    if (!entry.pinned.isCurrent(entry.workspaceId)) {
      this.disposeAll();
      throw new SessionClientError("stale_context", "Account or workspace context is no longer current.");
    }

    const snap = entry.store.getSnapshot();
    if (snap.mode === "async_fallback") {
      throw new SessionClientError("forbidden", "Live owner lane unavailable; use Async DM.", 403);
    }

    const commandId = opts?.commandId ?? this.cryptoProvider.randomUuid();
    const isLive = snap.mode === "live_owner" && snap.connected && snap.hostOnline;

    if (!isLive) {
      if (!entry.localOfflineQueue.some((q) => q.commandId === commandId)) {
        entry.localOfflineQueue = Object.freeze([
          ...entry.localOfflineQueue,
          Object.freeze({
            commandId,
            text,
            ...(opts?.runtimeMode ? { runtimeMode: opts.runtimeMode } : {}),
            ...(opts?.attachments ? { attachments: Object.freeze([...opts.attachments]) } : {}),
            queuedAt: new Date(this.nowMs()).toISOString(),
          }),
        ]);
        this.rebuildSnapshot();
      }
      return { commandId, queuedOffline: true };
    }

    return entry.store.sendTurn(text, { ...opts, commandId });
  }

  /**
   * Cancel a locally queued offline turn BEFORE host reconnect so it is never transmitted.
   */
  cancelLocalOfflineTurn(conversationId: string, commandId: string): boolean {
    const entry = this.sessions.get(conversationId);
    if (!entry) return false;
    const before = entry.localOfflineQueue.length;
    const next = entry.localOfflineQueue.filter((item) => item.commandId !== commandId);
    if (next.length === before) return false;
    entry.localOfflineQueue = Object.freeze(next);
    this.rebuildSnapshot();
    return true;
  }

  /**
   * Drain locally queued offline turns once in FIFO order when the bound host reconnects.
   * Serialized per session so concurrent reconnect callbacks never transmit duplicates.
   */
  drainLocalOfflineQueue(conversationId: string): Promise<number> {
    const entry = this.sessions.get(conversationId);
    if (!entry || !entry.store) return Promise.resolve(0);
    if (entry.drainingLocalPromise) return entry.drainingLocalPromise;

    const myEpoch = this.epoch;
    const run = (async (): Promise<number> => {
      let drained = 0;
      while (
        this.epoch === myEpoch &&
        entry.pinned.isCurrent(entry.workspaceId) &&
        entry.store &&
        entry.localOfflineQueue.length > 0
      ) {
        const snap = entry.store.getSnapshot();
        if (snap.mode !== "live_owner" || !snap.connected || !snap.hostOnline) {
          break;
        }
        const next = entry.localOfflineQueue[0]!;
        try {
          const res = await entry.store.sendTurn(next.text, {
            commandId: next.commandId,
            runtimeMode: next.runtimeMode,
            attachments: next.attachments,
          });
          entry.localOfflineQueue = Object.freeze(
            entry.localOfflineQueue.filter((q) => q.commandId !== next.commandId),
          );
          this.rebuildSnapshot();
          if (res.queuedOffline) {
            // Host dropped mid-drain; store.offlineQueue now owns this commandId.
            break;
          }
          drained += 1;
        } catch (err) {
          if (
            err instanceof SessionClientError &&
            (err.code === "host_offline" ||
              err.code === "binding_offline" ||
              err.code === "transport_closed" ||
              err.code === "stale_context" ||
              err.code === "disposed")
          ) {
            break;
          }
          throw err;
        }
      }
      return drained;
    })().finally(() => {
      entry.drainingLocalPromise = null;
    });

    entry.drainingLocalPromise = run;
    return run;
  }

  /* ---------------- Bidirectional Waiting Surface Actions ---------------- */

  private parseHostBindingTarget(
    bindingId: string,
  ): { readonly store: HostDeviceShellStore; readonly threadId: string } | null {
    if (!bindingId.startsWith("host:")) return null;
    const rest = bindingId.slice("host:".length);
    const sep = rest.indexOf(":");
    if (sep <= 0 || sep >= rest.length - 1) return null;
    const deviceId = rest.slice(0, sep).trim().toLowerCase();
    const threadId = rest.slice(sep + 1).trim();
    if (!deviceId || !threadId) return null;
    const shell = this.hostShells.get(deviceId)?.store ?? null;
    if (!shell) return null;
    return { store: shell, threadId };
  }

  async respondWaitingApproval(
    bindingId: string,
    requestId: string,
    decision: ApprovalDecision,
  ): Promise<CommandAckResult> {
    const hostTarget = this.parseHostBindingTarget(bindingId);
    if (hostTarget) {
      return hostTarget.store.respondApproval(requestId, decision, hostTarget.threadId);
    }
    const session = this.getSessionByBindingId(bindingId);
    if (!session || !session.store) {
      throw new SessionClientError("not_found", "No active owner session for this approval request.", 404);
    }
    return session.store.respondApproval(requestId, decision);
  }

  async respondWaitingUserInput(
    bindingId: string,
    requestId: string,
    answers: Readonly<Record<string, unknown>>,
  ): Promise<CommandAckResult> {
    const hostTarget = this.parseHostBindingTarget(bindingId);
    if (hostTarget) {
      return hostTarget.store.respondUserInput(requestId, answers, hostTarget.threadId);
    }
    const session = this.getSessionByBindingId(bindingId);
    if (!session || !session.store) {
      throw new SessionClientError("not_found", "No active owner session for this input prompt.", 404);
    }
    return session.store.respondUserInput(requestId, answers);
  }

  async respondWaitingSecretRequest(input: {
    readonly bindingId: string;
    readonly secret: PendingSecret;
    readonly draftValues: Readonly<Record<string, string>>;
    readonly clearDraft: () => void;
  }): Promise<CommandAckResult> {
    const hostTarget = this.parseHostBindingTarget(input.bindingId);
    if (hostTarget) {
      try {
        return await hostTarget.store.respondSecretRequest(
          input.secret.requestId,
          input.draftValues,
          hostTarget.threadId,
        );
      } finally {
        input.clearDraft();
      }
    }
    const session = this.getSessionByBindingId(input.bindingId);
    if (!session || !session.store) {
      input.clearDraft();
      throw new SessionClientError("not_found", "No active owner session for this secret request.", 404);
    }
    return submitMobileSecretRequest({
      store: session.store,
      secret: input.secret,
      draftValues: input.draftValues,
      pinnedHost: session.pinnedHost,
      device: session.device,
      clearDraft: input.clearDraft,
    });
  }

  /**
   * Immediately close all active relay sockets (both Agent DM owner lanes and workspace status
   * beacons), dispose every in-memory `AgentThreadStore`, clear all local offline queues, and
   * wipe all session snapshots.
   */
  disposeAll(): void {
    this.epoch += 1;
    this.disposeWorkspaceBeacons(false);
    this.bindingResolver?.invalidate?.();
    for (const entry of this.sessions.values()) {
      entry.unsubStore?.();
      entry.unsubStore = null;
      entry.store?.dispose();
      entry.localOfflineQueue = Object.freeze([]);
    }
    this.sessions.clear();
    for (const shellEntry of this.hostShells.values()) {
      shellEntry.unsub?.();
      shellEntry.unsub = null;
      shellEntry.store.dispose();
    }
    this.hostShells.clear();
    this.activeConversationId = null;
    this.rebuildSnapshot();
  }
}
