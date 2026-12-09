/**
 * Shared `OwnerSessionRegistry` (`useSyncExternalStore`-compatible) for Web & Desktop.
 *
 * Owns one `AgentThreadStore` per active owner binding in the open workspace so `<AgentThreadView>`
 * and `<WaitingView>` read and mutate the exact same underlying store:
 * - Resolving an approval, `ask_question`, or E2EE `request_secret` in either view dispatches
 *   through the same `AgentThreadStore` and clears it atomically in both views on resolution.
 * - Keyed and fenced by `PinnedAccountContext`: switching workspace, switching account, or signing
 *   out disposes every open relay socket and wipes registry state immediately.
 */
import type { PinnedAccountContext } from "../../../../packages/contracts/src/index.ts";
import {
  AgentThreadStore,
  HostDeviceShellStore,
  IndexedDbControlKeyStore,
  MemoryControlKeyStore,
  SessionClientError,
  collectOwnerWaitingMirrorItems,
  fetchOwnerControlKeysResult,
  pinHostDeviceIdentity,
  registerClientControlKey,
  resolveControlKeyScope,
  revokeClientControlKey,
  revokeOwnerHostDevice,
  unpinHostDeviceIdentity,
  type AgentThreadBindingDescriptor,
  type AgentThreadStoreOptions,
  type ApprovalDecision,
  type ControlKeyStore,
  type HostDeviceDescriptor,
  type HostDeviceShellStoreOptions,
  type OwnerControlKeyClientKind,
  type OwnerAccountCommandPort,
  type OwnerControlKeyMetadata,
  type OwnerControlKeySigner,
  type OwnerControlKeysFetchResult,
  type OwnerWaitingMirrorItem,
  type PinnedHostIdentity,
  type RegisterClientControlKeyResult,
  type RelayWebSocketFactory,
  type RevokeClientControlKeyResult,
  type RevokeOwnerHostDeviceResult,
  type SessionCryptoProvider,
} from "../../../../packages/session-client/src/index.ts";
import {
  EMPTY_OWNER_HOST_DIRECTORY,
  type OwnerHostDirectory,
  type OwnerHostDirectoryFetchResult,
} from "./host-directory.ts";
import { resolveHostDevicePresence, isHostPresenceLive } from "./model.ts";

export const DEFAULT_MAX_ACTIVE_OWNER_SOCKETS = 4;
export const DEFAULT_OWNER_REAUTH_JITTER_MS = 4_000;

export interface OwnerSessionRegistrySnapshot {
  readonly devices: readonly HostDeviceDescriptor[];
  readonly bindings: readonly AgentThreadBindingDescriptor[];
  readonly hostFingerprints: Readonly<Record<string, string>>;
  /** Locally pinned Ed25519 SAS fingerprints from `ControlKeyStore` matching active deviceGeneration. */
  readonly pinnedHostFingerprints: Readonly<Record<string, string>>;
  /** Enrolled local ECDSA P-256 OwnerControlKey metadata for this client + account, or null if unpaired. */
  readonly localControlKey: OwnerControlKeyMetadata | null;
  /** True once the initial local ControlKeyStore read has settled. */
  readonly localControlKeyLoaded: boolean;
  /**
   * The client key this registry signs remote-host commands with. On Desktop this is the stored
   * WebCrypto key, distinct from the local installation key shown as `localControlKey`.
   */
  readonly remoteControlKey: OwnerControlKeyMetadata | null;
  readonly waitingItems: readonly OwnerWaitingMirrorItem[];
  /** True once any directory answer (authoritative or verified local facts) has been applied. */
  readonly directoryLoaded: boolean;
  /** True when the most recent directory refresh failed transiently and cached stores were retained. */
  readonly directoryStale: boolean;
  readonly directoryError: string | null;
  /** Every active binding the viewer owns across workspaces (Settings agent counts, Remove impact). */
  readonly accountBindings: readonly AgentThreadBindingDescriptor[];
}

export interface OwnerSessionRegistryOptions {
  readonly prepareProvider?: HostDeviceShellStoreOptions["prepareProvider"];
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly relayUrl?: string;
  readonly workspaceId: string;
  readonly pinned: PinnedAccountContext;
  readonly getAccessToken: (pinned: PinnedAccountContext) => Promise<string>;
  /**
   * Account-scoped command port for control-key registration and revocation. Desktop routes these
   * through the main process so the renderer never needs a login credential.
   */
  readonly accountCommand?: OwnerAccountCommandPort;
  readonly controlKeyStore?: ControlKeyStore;
  readonly installationKey?: OwnerControlKeyMetadata | null;
  readonly localDeviceId?: string | null;
  readonly mainProcessAuth?: boolean;
  readonly signer?: OwnerControlKeySigner;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly fetchFn?: typeof globalThis.fetch;
  readonly webSocketFactory?: RelayWebSocketFactory;
  readonly allowInsecureLoopbackForTests?: boolean;
  /**
   * Default `false`: bindings stay lazy until `acquireActiveBinding(bindingId)` is called,
   * preventing eager multi-socket bursts against the relay handshake cap.
   */
  readonly autoConnectBindings?: boolean;
  /**
   * Default `false`: when `true`, connects one device-scoped `HostDeviceShellStore` per active
   * paired host (once a local control key or injected signer is available) so host-wide pending
   * requests across unopened sibling, worktree, forked, subagent, and scheduled threads surface
   * immediately in `Waiting on you`.
   */
  readonly autoConnectHostShells?: boolean;
  /** Maximum concurrent connected transcript sockets before LRU idle eviction (default: 4). */
  readonly maxActiveSockets?: number;
  /** Bounded early-renewal jitter in ms for background ticket reauth (default: 4000ms). */
  readonly reauthJitterMs?: number;
  readonly random?: () => number;
  readonly nowMs?: () => number;
}

export function createBrowserControlKeyStore(): ControlKeyStore {
  if (typeof globalThis.indexedDB !== "undefined") {
    return new IndexedDbControlKeyStore();
  }
  return new MemoryControlKeyStore();
}

export function parseHostWaitingBindingId(
  bindingId: string,
): { readonly deviceId: string; readonly threadId: string } | null {
  if (!bindingId.startsWith("host:")) return null;
  const rest = bindingId.slice("host:".length);
  const sep = rest.indexOf(":");
  if (sep <= 0 || sep >= rest.length - 1) return null;
  const deviceId = rest.slice(0, sep).trim();
  const threadId = rest.slice(sep + 1).trim();
  if (!deviceId || !threadId) return null;
  return { deviceId, threadId };
}

function sameHostIdentity(a: HostDeviceDescriptor, b: HostDeviceDescriptor): boolean {
  return (
    a.deviceId.toLowerCase() === b.deviceId.toLowerCase() &&
    a.deviceGeneration === b.deviceGeneration &&
    a.identityPubEd25519 === b.identityPubEd25519
  );
}

/**
 * Overlay verified local facts onto a retained directory. Matching rows (same device, generation
 * and identity key) take the local label and capabilities; local bindings for that host are added
 * when absent. Nothing is removed: absence from local facts says nothing about remote hosts.
 */
export function mergeLocalFacts(retained: OwnerHostDirectory, local: OwnerHostDirectory): OwnerHostDirectory {
  const localDevices = local.devices.filter((d) => !d.revokedAt);
  const devices = retained.devices.map((device) => {
    const match = localDevices.find((candidate) => sameHostIdentity(candidate, device));
    if (!match) return device;
    return Object.freeze({
      ...device,
      label: match.label || device.label,
      ...(match.capabilities ? { capabilities: { ...(device.capabilities ?? {}), ...match.capabilities } } : {}),
    });
  });
  const retainedIds = new Set(retained.devices.map((d) => d.deviceId.toLowerCase()));
  for (const device of localDevices) {
    if (!retainedIds.has(device.deviceId.toLowerCase())) devices.push(device);
  }
  const verifiedLocal = new Set(
    devices
      .filter((d) => localDevices.some((candidate) => sameHostIdentity(candidate, d)))
      .map((d) => d.deviceId.toLowerCase()),
  );
  const bindingIds = new Set(retained.bindings.map((b) => b.bindingId.toLowerCase()));
  const bindings = [
    ...retained.bindings,
    ...local.bindings.filter(
      (b) => verifiedLocal.has(b.deviceId.toLowerCase()) && !bindingIds.has(b.bindingId.toLowerCase()),
    ),
  ];
  return Object.freeze({
    devices: Object.freeze(devices),
    bindings: Object.freeze(bindings),
    hostFingerprints: Object.freeze({ ...retained.hostFingerprints, ...local.hostFingerprints }),
  });
}

interface ManagedBindingEntry {
  readonly store: AgentThreadStore;
  readonly unsub: () => void;
  lastAccessedAtMs: number;
  activeRefCount: number;
}

interface ManagedHostShellEntry {
  readonly store: HostDeviceShellStore;
  readonly unsub: () => void;
  lastAccessedAtMs: number;
  activeRefCount: number;
}

export class OwnerSessionRegistry {
  readonly workspaceId: string;

  private readonly options: OwnerSessionRegistryOptions;
  private readonly signer: HostDeviceShellStoreOptions["signer"];
  private readonly localDeviceIdLower: string | null;
  private readonly controlKeyStore: ControlKeyStore;
  private readonly maxActiveSockets: number;
  private readonly reauthJitterMs: number;
  private readonly nowMs: () => number;
  private readonly stores = new Map<string, ManagedBindingEntry>();
  private readonly hostShells = new Map<string, ManagedHostShellEntry>();
  private readonly listeners = new Set<() => void>();

  private devices: readonly HostDeviceDescriptor[] = Object.freeze([]);
  private bindings: readonly AgentThreadBindingDescriptor[] = Object.freeze([]);
  private hostFingerprints: Readonly<Record<string, string>> = Object.freeze({});
  private pinnedHostFingerprints: Readonly<Record<string, string>> = Object.freeze({});
  private rosterPrincipalIds = new Set<string>();
  private lastDirectory: OwnerHostDirectory | null = null;
  private localControlKey: OwnerControlKeyMetadata | null = null;
  private remoteControlKey: OwnerControlKeyMetadata | null = null;
  private localControlKeyLoaded = false;
  private directoryLoaded = false;
  private accountBindings: readonly AgentThreadBindingDescriptor[] = Object.freeze([]);
  private directoryStale = false;
  private directoryError: string | null = null;
  private latestDirectorySeq = 0;
  private accessTick = 0;
  private snapshot: OwnerSessionRegistrySnapshot;
  private disposed = false;

  constructor(options: OwnerSessionRegistryOptions) {
    this.workspaceId = options.workspaceId.toLowerCase();
    this.options = options;
    this.signer = options.installationKey === undefined ? options.signer :
      options.installationKey && { keyId: options.installationKey.keyId, signInDesktop: true };
    this.localDeviceIdLower = typeof options.localDeviceId === "string" && options.localDeviceId.trim().length > 0
      ? options.localDeviceId.trim().toLowerCase()
      : null;
    this.controlKeyStore = options.controlKeyStore ?? createBrowserControlKeyStore();
    this.maxActiveSockets = Math.max(1, options.maxActiveSockets ?? DEFAULT_MAX_ACTIVE_OWNER_SOCKETS);
    this.reauthJitterMs = Math.max(0, options.reauthJitterMs ?? DEFAULT_OWNER_REAUTH_JITTER_MS);
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.snapshot = Object.freeze({
      devices: this.devices,
      bindings: this.bindings,
      hostFingerprints: this.hostFingerprints,
      pinnedHostFingerprints: this.pinnedHostFingerprints,
      localControlKey: this.localControlKey,
      localControlKeyLoaded: this.localControlKeyLoaded,
      remoteControlKey: this.remoteControlKey,
      waitingItems: Object.freeze([]),
      directoryLoaded: false,
      directoryStale: false,
      directoryError: null,
      accountBindings: this.accountBindings,
    });
    void this.refreshLocalSecurityState();
  }

  /** `useSyncExternalStore` subscribe contract. */
  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  /** `useSyncExternalStore` snapshot contract. */
  getSnapshot = (): OwnerSessionRegistrySnapshot => {
    return this.snapshot;
  };

  private nextAccessStamp(): number {
    this.accessTick += 1;
    return this.nowMs() * 1000 + (this.accessTick % 1000);
  }

  private emit(): void {
    const waitingItems = collectOwnerWaitingMirrorItems([
      ...[...this.stores.values()].map((entry) => entry.store),
      ...[...this.hostShells.values()].map((entry) => entry.store),
    ]);
    this.snapshot = Object.freeze({
      devices: this.devices,
      bindings: this.bindings,
      hostFingerprints: this.hostFingerprints,
      pinnedHostFingerprints: this.pinnedHostFingerprints,
      localControlKey: this.localControlKey,
      localControlKeyLoaded: this.localControlKeyLoaded,
      remoteControlKey: this.remoteControlKey,
      waitingItems,
      directoryLoaded: this.directoryLoaded,
      directoryStale: this.directoryStale,
      directoryError: this.directoryError,
      accountBindings: this.accountBindings,
    });
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // Isolate listener failures.
      }
    }
  }

  private isStoreSocketLive(store: { getRelayClient(): { getState(): string } | null }): boolean {
    const relayState = store.getRelayClient()?.getState();
    return (
      relayState === "connecting" ||
      relayState === "authenticating" ||
      relayState === "connected" ||
      relayState === "reconnecting"
    );
  }

  getActiveSocketCount(): number {
    if (this.disposed) return 0;
    let count = 0;
    for (const entry of this.stores.values()) {
      if (this.isStoreSocketLive(entry.store)) {
        count += 1;
      }
    }
    return count;
  }

  getActiveHostShellCount(): number {
    if (this.disposed) return 0;
    let count = 0;
    for (const entry of this.hostShells.values()) {
      if (this.isStoreSocketLive(entry.store)) {
        count += 1;
      }
    }
    return count;
  }

  getHostShellStore(deviceId: string): HostDeviceShellStore | null {
    if (this.disposed) return null;
    return this.hostShells.get(deviceId.toLowerCase())?.store ?? null;
  }

  getAllHostShellStores(): readonly HostDeviceShellStore[] {
    if (this.disposed) return Object.freeze([]);
    return Object.freeze([...this.hostShells.values()].map((e) => e.store));
  }

  private canAutoConnectHostShells(): boolean {
    return (
      !this.disposed &&
      this.options.autoConnectHostShells === true &&
      (this.localControlKey !== null || this.signer != null) &&
      this.options.pinned.isCurrent(this.workspaceId)
    );
  }

  private ensureAutoConnectedHostShells(): void {
    if (!this.canAutoConnectHostShells()) return;
    let createdAny = false;
    for (const device of this.devices) {
      if (device.revokedAt) continue;
      const key = device.deviceId.toLowerCase();
      let entry = this.hostShells.get(key);
      if (!entry) {
        const store = this.createHostShellStore(device);
        const unsub = store.subscribe(() => {
          if (!this.disposed) this.emit();
        });
        entry = {
          store,
          unsub,
          lastAccessedAtMs: this.nextAccessStamp(),
          activeRefCount: 0,
        };
        this.hostShells.set(key, entry);
        createdAny = true;
      }
      if (!this.isStoreSocketLive(entry.store)) {
        void entry.store.connect().catch(() => {
          // Store records offline_bound truthfully in reactive state.
        });
      }
    }
    if (createdAny) {
      this.emit();
    }
  }

  /**
   * Lazily create & connect the device-scoped `HostDeviceShellStore` (`binding_id: "-"`,
   * `binding_epoch: 0`) for an enrolled host so `<AgentThreadView>` can switch across all
   * sibling, worktree, forked, subagent, and scheduled threads on that host.
   */
  acquireHostShell(deviceId: string): HostDeviceShellStore | null {
    if (this.disposed || !this.options.pinned.isCurrent(this.workspaceId)) {
      this.dispose();
      return null;
    }
    const key = deviceId.toLowerCase();
    const device = this.devices.find((d) => d.deviceId.toLowerCase() === key && !d.revokedAt) ?? null;
    if (!device) return null;

    let entry = this.hostShells.get(key);
    if (!entry) {
      const store = this.createHostShellStore(device);
      const unsub = store.subscribe(() => {
        if (!this.disposed) this.emit();
      });
      entry = {
        store,
        unsub,
        lastAccessedAtMs: this.nextAccessStamp(),
        activeRefCount: 0,
      };
      this.hostShells.set(key, entry);
      this.emit();
    }

    entry.activeRefCount += 1;
    entry.lastAccessedAtMs = this.nextAccessStamp();
    if (!this.isStoreSocketLive(entry.store)) {
      void entry.store.connect().catch(() => {
        // Store truthfully records offline_bound in reactive state.
      });
    }
    return entry.store;
  }

  releaseHostShell(deviceId: string): void {
    if (this.disposed) return;
    const key = deviceId.toLowerCase();
    const entry = this.hostShells.get(key);
    if (!entry) return;
    entry.activeRefCount = Math.max(0, entry.activeRefCount - 1);
    entry.lastAccessedAtMs = this.nextAccessStamp();
    if (
      !this.canAutoConnectHostShells() &&
      entry.activeRefCount === 0 &&
      entry.store.getSnapshot().offlineQueue.length === 0 &&
      entry.store.getPendingWaitingItems().length === 0
    ) {
      entry.store.disconnect("host_shell_idle");
    }
  }

  /**
   * LRU-disconnect inactive background binding sockets exceeding `maxActiveSockets` while
   * keeping stores with open views (`activeRefCount > 0`), pending local `offlineQueue` turns,
   * or open `Waiting on you` items connected.
   */
  private enforceActiveSocketBudget(excludeBindingKey?: string): void {
    const liveEntries: Array<{ readonly key: string; readonly entry: ManagedBindingEntry }> = [];
    for (const [key, entry] of this.stores.entries()) {
      if (this.isStoreSocketLive(entry.store)) {
        liveEntries.push({ key, entry });
      }
    }
    if (liveEntries.length <= this.maxActiveSockets) {
      return;
    }

    liveEntries.sort((a, b) => a.entry.lastAccessedAtMs - b.entry.lastAccessedAtMs);
    let activeCount = liveEntries.length;
    for (const { key, entry } of liveEntries) {
      if (activeCount <= this.maxActiveSockets) break;
      if (key === excludeBindingKey || entry.activeRefCount > 0) continue;
      const snap = entry.store.getSnapshot();
      if (snap.offlineQueue.length > 0 || entry.store.getPendingWaitingItems().length > 0) {
        continue;
      }
      entry.store.disconnect("socket_budget_lru");
      activeCount -= 1;
    }
  }

  /**
   * Connect a binding's transcript WebSocket on demand when opened by the user, tracking LRU
   * recency and enforcing the bounded active-socket budget.
   */
  acquireActiveBinding(bindingId: string): AgentThreadStore | null {
    if (this.disposed || !this.options.pinned.isCurrent(this.workspaceId)) {
      this.dispose();
      return null;
    }
    const key = bindingId.toLowerCase();
    const entry = this.stores.get(key);
    if (!entry) return null;

    entry.activeRefCount += 1;
    entry.lastAccessedAtMs = this.nextAccessStamp();

    if (!this.isStoreSocketLive(entry.store)) {
      this.enforceActiveSocketBudget(key);
      void entry.store.connect().catch(() => {
        // Store truthfully records offline_bound / async_fallback in reactive state.
      });
    }
    this.enforceActiveSocketBudget(key);
    return entry.store;
  }

  /**
   * Release an active UI reference on a binding (e.g. when navigating away from its Agent DM).
   */
  releaseActiveBinding(bindingId: string): void {
    if (this.disposed) return;
    const key = bindingId.toLowerCase();
    const entry = this.stores.get(key);
    if (!entry) return;
    entry.activeRefCount = Math.max(0, entry.activeRefCount - 1);
    entry.lastAccessedAtMs = this.nextAccessStamp();
    this.enforceActiveSocketBudget();
  }

  /**
   * Apply a structured directory fetch outcome:
   * - Optional monotonic `requestSeq` fences out-of-order in-flight directory responses so an older
   *   response can NEVER overwrite a newer one or resurrect a removed binding.
   * - `ok`: authoritatively reconciles bindings/devices and clears `directoryStale`.
   * - `transient_error`: sets `directoryStale: true` and RETAINS all existing `AgentThreadStore`
   *   instances and their in-memory queued turns (NEVER disposes stores on 5xx/network outage!).
   * - `unsupported`: clears `directoryStale` and reconciles empty directory.
   * - `unauthenticated`: disposes all stores and clears bindings/devices immediately.
   * - `stale_context`: disposes the registry immediately.
   */
  applyDirectoryResult(result: OwnerHostDirectoryFetchResult, requestSeq?: number): boolean {
    if (this.disposed || !this.options.pinned.isCurrent(this.workspaceId)) {
      this.dispose();
      return false;
    }
    if (requestSeq !== undefined) {
      if (requestSeq < this.latestDirectorySeq) {
        return false;
      }
      this.latestDirectorySeq = requestSeq;
    }

    switch (result.kind) {
      case "ok": {
        this.directoryStale = false;
        this.directoryError = null;
        this.syncDirectory(result.directory);
        return true;
      }
      case "transient_error": {
        this.directoryStale = true;
        this.directoryError = result.message;
        if (result.localFacts) {
          // Never drop retained remote rows on a cloud outage; merge verified local facts only.
          this.syncDirectory(
            this.lastDirectory ? mergeLocalFacts(this.lastDirectory, result.localFacts) : result.localFacts,
          );
          return true;
        }
        this.emit();
        return true;
      }
      case "unsupported": {
        this.directoryStale = false;
        this.directoryError = null;
        this.syncDirectory(EMPTY_OWNER_HOST_DIRECTORY);
        return true;
      }
      case "unauthenticated": {
        this.directoryStale = false;
        this.directoryError = result.message ?? "Authentication required.";
        for (const entry of this.stores.values()) {
          entry.unsub();
          entry.store.dispose();
        }
        this.stores.clear();
        for (const shellEntry of this.hostShells.values()) {
          shellEntry.unsub();
          shellEntry.store.dispose();
        }
        this.hostShells.clear();
        this.devices = Object.freeze([]);
        this.bindings = Object.freeze([]);
        this.hostFingerprints = Object.freeze({});
        this.pinnedHostFingerprints = Object.freeze({});
        this.lastDirectory = null;
        this.rosterPrincipalIds.clear();
        this.localControlKey = null;
        this.remoteControlKey = null;
        this.localControlKeyLoaded = false;
        this.directoryLoaded = false;
        this.accountBindings = Object.freeze([]);
        this.emit();
        return true;
      }
      case "stale_context": {
        this.dispose();
        return true;
      }
    }
  }

  /**
   * Re-read the local ECDSA P-256 OwnerControlKey and locally pinned host Ed25519 SAS
   * fingerprints from `ControlKeyStore`, updating reactive snapshots atomically.
   */
  async refreshLocalSecurityState(
    devices: readonly HostDeviceDescriptor[] = this.devices,
  ): Promise<void> {
    if (this.disposed || !this.options.pinned.isCurrent(this.workspaceId)) return;
    const scope = resolveControlKeyScope(this.options.apiUrl, this.options.pinned.userId);
    let nextLocalKey: OwnerControlKeyMetadata | null = null;
    let nextRemoteKey: OwnerControlKeyMetadata | null = null;
    try {
      const storedKey = (await this.controlKeyStore.getControlKey(scope))?.metadata ?? null;
      nextRemoteKey = storedKey;
      nextLocalKey = this.options.installationKey === undefined
        ? storedKey
        : this.options.installationKey ?? storedKey;
    } catch {
      nextLocalKey = this.options.installationKey ?? null;
    }
    if (this.disposed || !this.options.pinned.isCurrent(this.workspaceId)) return;

    const nextPinned: Record<string, string> = {};
    for (const device of devices) {
      if (this.disposed || !this.options.pinned.isCurrent(this.workspaceId)) return;
      try {
        const pinned = await this.controlKeyStore.getPinnedHost(scope, device.deviceId);
        if (
          pinned &&
          pinned.deviceGeneration === device.deviceGeneration &&
          pinned.identityPubEd25519 === device.identityPubEd25519
        ) {
          nextPinned[device.deviceId.toLowerCase()] = pinned.identitySasFingerprint;
        }
      } catch {
        // Fail closed when local pin cannot be read.
      }
    }
    if (this.disposed || !this.options.pinned.isCurrent(this.workspaceId)) return;
    this.localControlKey = nextLocalKey;
    this.remoteControlKey = nextRemoteKey;
    this.localControlKeyLoaded = true;
    this.pinnedHostFingerprints = Object.freeze(nextPinned);
    this.emit();
    this.ensureAutoConnectedHostShells();
  }

  /**
   * Updates the authoritative set of active agent principal IDs in this workspace's roster
   * so owned host-bound agents explicitly granted access to a second workspace via
   * `add_agent_to_workspace` resolve their live host thread cleanly without leaking agents
   * that are not members of this workspace.
   */
  setRosterPrincipalIds(principalIds: readonly string[]): void {
    if (this.disposed || !this.options.pinned.isCurrent(this.workspaceId)) return;
    const next = new Set(principalIds.map((id) => id.trim().toLowerCase()).filter(Boolean));
    if (next.size === this.rosterPrincipalIds.size && [...next].every((id) => this.rosterPrincipalIds.has(id))) {
      return;
    }
    this.rosterPrincipalIds = next;
    if (this.lastDirectory) {
      this.syncDirectory(this.lastDirectory);
    }
  }

  /**
   * Immediately evict a removed agent's bindings and dispose its live `AgentThreadStore`
   * instances before the next cloud host-directory round trip completes, so sidebar status
   * and Agents views drop stale "Connected to host" state on the same tick.
   */
  evictPrincipal(principalId: string): void {
    if (this.disposed) return;
    const key = principalId.trim().toLowerCase();
    if (!key) return;
    let changed = this.rosterPrincipalIds.delete(key);
    const nextBindings = this.bindings.filter((b) => b.principalId.trim().toLowerCase() !== key);
    if (nextBindings.length !== this.bindings.length) {
      changed = true;
      const keptBindingIds = new Set(nextBindings.map((b) => b.bindingId.toLowerCase()));
      for (const [id, entry] of [...this.stores.entries()]) {
        if (!keptBindingIds.has(id)) {
          entry.unsub();
          entry.store.dispose();
          this.stores.delete(id);
        }
      }
      this.bindings = Object.freeze(nextBindings);
    }
    if (this.lastDirectory) {
      const prunedDirBindings = this.lastDirectory.bindings.filter(
        (b) => b.principalId.trim().toLowerCase() !== key,
      );
      if (prunedDirBindings.length !== this.lastDirectory.bindings.length) {
        this.lastDirectory = {
          ...this.lastDirectory,
          bindings: prunedDirBindings,
        };
      }
    }
    if (changed) {
      this.emit();
    }
  }

  /**
   * Reconcile the owner's host devices and active workspace bindings, disposing stores for revoked
   * or removed bindings and creating/updating stores for live workspace bindings.
   */
  syncDirectory(directory: OwnerHostDirectory): void {
    if (this.disposed || !this.options.pinned.isCurrent(this.workspaceId)) {
      this.dispose();
      return;
    }

    this.lastDirectory = directory;
    this.directoryLoaded = true;
    const viewerUserId = this.options.pinned.userId.trim().toLowerCase();
    const activeDevices = directory.devices.filter((d) => !d.revokedAt);
    this.accountBindings = Object.freeze(
      directory.bindings.filter((b) => !b.revokedAt && b.ownerUserId.toLowerCase() === viewerUserId),
    );
    const workspaceBindings = directory.bindings.filter(
      (b) =>
        !b.revokedAt &&
        b.ownerUserId.toLowerCase() === viewerUserId &&
        (b.primaryWorkspaceId.toLowerCase() === this.workspaceId ||
          this.rosterPrincipalIds.has(b.principalId.toLowerCase())),
    );
    const deviceById = new Map(activeDevices.map((d) => [d.deviceId.toLowerCase(), d]));
    const activeBindingIds = new Set(workspaceBindings.map((b) => b.bindingId.toLowerCase()));

    // Dispose stores for bindings that were revoked or moved away.
    for (const [id, entry] of [...this.stores.entries()]) {
      if (!activeBindingIds.has(id)) {
        entry.unsub();
        entry.store.dispose();
        this.stores.delete(id);
      }
    }

    this.devices = Object.freeze(activeDevices);
    this.bindings = Object.freeze(workspaceBindings);
    this.hostFingerprints = Object.freeze({ ...directory.hostFingerprints });

    for (const binding of workspaceBindings) {
      const key = binding.bindingId.toLowerCase();
      const existing = this.stores.get(key);
      let preservedActiveRefCount = 0;
      if (existing) {
        // If binding epoch or device generation changed, recreate cleanly to fence stale state.
        const currentBinding = existing.store.getSnapshot().binding;
        if (
          currentBinding &&
          (currentBinding.bindingEpoch !== binding.bindingEpoch ||
            currentBinding.deviceId.toLowerCase() !== binding.deviceId.toLowerCase() ||
            currentBinding.deviceGeneration !== binding.deviceGeneration)
        ) {
          preservedActiveRefCount = existing.activeRefCount;
          existing.unsub();
          existing.store.dispose();
          this.stores.delete(key);
        } else {
          continue;
        }
      }

      const device = deviceById.get(binding.deviceId.toLowerCase()) ?? null;
      const store = this.createStore(binding, device);
      const unsub = store.subscribe(() => {
        if (!this.disposed) this.emit();
      });
      const entry: ManagedBindingEntry = {
        store,
        unsub,
        lastAccessedAtMs: preservedActiveRefCount > 0 ? this.nextAccessStamp() : 0,
        activeRefCount: preservedActiveRefCount,
      };
      this.stores.set(key, entry);

      // Default is lazy (`autoConnectBindings === true` opts into eager connect).
      // Recreated actively-viewed bindings reconnect immediately on epoch/generation roll.
      if (this.options.autoConnectBindings === true || preservedActiveRefCount > 0) {
        void store.connect().catch(() => {
          // Store records offline_bound / async_fallback truthfully in state.
        });
      }
    }

    // Dispose host shell stores for revoked/removed devices and reconcile active ones.
    for (const [devKey, shellEntry] of [...this.hostShells.entries()]) {
      const nextDevice = deviceById.get(devKey);
      if (!nextDevice) {
        shellEntry.unsub();
        shellEntry.store.dispose();
        this.hostShells.delete(devKey);
        continue;
      }
      const prevDevice = shellEntry.store.getSnapshot().device;
      if (prevDevice.deviceGeneration !== nextDevice.deviceGeneration) {
        const preservedRefs = shellEntry.activeRefCount;
        const preservedThreadId = shellEntry.store.getSnapshot().activeThreadId;
        shellEntry.unsub();
        shellEntry.store.dispose();
        this.hostShells.delete(devKey);
        if (preservedRefs > 0 || this.canAutoConnectHostShells()) {
          const recreated = this.createHostShellStore(nextDevice, preservedThreadId);
          const unsub = recreated.subscribe(() => {
            if (!this.disposed) this.emit();
          });
          this.hostShells.set(devKey, {
            store: recreated,
            unsub,
            lastAccessedAtMs: this.nextAccessStamp(),
            activeRefCount: preservedRefs,
          });
          void recreated.connect().catch(() => undefined);
        }
      } else {
        shellEntry.store.updateDevice(nextDevice);
        shellEntry.store.updateSeatBindings(workspaceBindings);
      }
    }

    this.ensureAutoConnectedHostShells();
    this.emit();
    void this.refreshLocalSecurityState(activeDevices);
  }

  private signerForDevice(deviceId: string): HostDeviceShellStoreOptions["signer"] {
    if (this.options.installationKey !== undefined) {
      if (this.localDeviceIdLower && deviceId.trim().toLowerCase() === this.localDeviceIdLower) {
        return this.signer;
      }
      return this.options.signer;
    }
    return this.signer;
  }

  private createHostShellStore(
    device: HostDeviceDescriptor,
    initialThreadId?: string | null,
  ): HostDeviceShellStore {
    const deviceSigner = this.signerForDevice(device.deviceId);
    const shellOptions: HostDeviceShellStoreOptions = {
      ...(this.options.prepareProvider ? { prepareProvider: this.options.prepareProvider } : {}),
      apiUrl: this.options.apiUrl,
      anonKey: this.options.anonKey,
      ...(this.options.relayUrl ? { relayUrl: this.options.relayUrl } : {}),
      pinned: this.options.pinned,
      expectedWorkspaceId: this.workspaceId,
      device,
      seatBindings: this.bindings,
      ...(initialThreadId !== undefined ? { initialThreadId } : {}),
      getAccessToken: this.options.getAccessToken,
      controlKeyStore: this.controlKeyStore,
      ...(deviceSigner !== undefined ? { signer: deviceSigner } : {}),
      ...(this.options.cryptoProvider ? { cryptoProvider: this.options.cryptoProvider } : {}),
      ...(this.options.fetchFn ? { fetchFn: this.options.fetchFn } : {}),
      ...(this.options.webSocketFactory ? { webSocketFactory: this.options.webSocketFactory } : {}),
      ...(this.options.mainProcessAuth ? { mainProcessAuth: true } : {}),
      ...(this.options.allowInsecureLoopbackForTests ? { allowInsecureLoopbackForTests: true } : {}),
      reauthJitterMs: this.reauthJitterMs,
      ...(this.options.random ? { random: this.options.random } : {}),
      nowMs: this.nowMs,
    };
    return new HostDeviceShellStore(shellOptions);
  }

  private createStore(
    binding: AgentThreadBindingDescriptor,
    device: HostDeviceDescriptor | null,
  ): AgentThreadStore {
    const deviceSigner = this.signerForDevice(device?.deviceId ?? binding.deviceId);
    const storeOptions: AgentThreadStoreOptions = {
      negotiateNativeComposer: true,
      apiUrl: this.options.apiUrl,
      anonKey: this.options.anonKey,
      ...(this.options.relayUrl ? { relayUrl: this.options.relayUrl } : {}),
      pinned: this.options.pinned,
      expectedWorkspaceId: this.workspaceId,
      binding,
      device,
      getAccessToken: this.options.getAccessToken,
      controlKeyStore: this.controlKeyStore,
      ...(deviceSigner !== undefined ? { signer: deviceSigner } : {}),
      ...(this.options.cryptoProvider ? { cryptoProvider: this.options.cryptoProvider } : {}),
      ...(this.options.fetchFn ? { fetchFn: this.options.fetchFn } : {}),
      ...(this.options.webSocketFactory ? { webSocketFactory: this.options.webSocketFactory } : {}),
      ...(this.options.mainProcessAuth ? { mainProcessAuth: true } : {}),
      ...(this.options.allowInsecureLoopbackForTests ? { allowInsecureLoopbackForTests: true } : {}),
      reauthJitterMs: this.reauthJitterMs,
      ...(this.options.random ? { random: this.options.random } : {}),
      nowMs: this.nowMs,
    };
    return new AgentThreadStore(storeOptions);
  }

  getStore(bindingId: string): AgentThreadStore | null {
    if (this.disposed) return null;
    return this.stores.get(bindingId.toLowerCase())?.store ?? null;
  }

  getStoreForPrincipal(principalId: string): AgentThreadStore | null {
    if (this.disposed) return null;
    const normalized = principalId.toLowerCase();
    const binding = this.bindings.find((b) => b.principalId.toLowerCase() === normalized);
    if (!binding) return null;
    return this.getStore(binding.bindingId);
  }

  getAllStores(): readonly AgentThreadStore[] {
    if (this.disposed) return Object.freeze([]);
    return Object.freeze([...this.stores.values()].map((e) => e.store));
  }

  async respondApproval(bindingId: string, requestId: string, decision: ApprovalDecision): Promise<void> {
    const parsedHost = parseHostWaitingBindingId(bindingId);
    if (parsedHost) {
      const hostShell = this.getHostShellStore(parsedHost.deviceId);
      if (!hostShell) throw new Error("Host session is no longer active.");
      await hostShell.respondApproval(requestId, decision, parsedHost.threadId);
      return;
    }
    const store = this.getStore(bindingId);
    if (store) {
      const snap = store.getSnapshot();
      if (snap.connected && snap.hostOnline) {
        await store.respondApproval(requestId, decision);
        if (snap.binding) {
          this.getHostShellStore(snap.binding.deviceId)?.notifyRequestResolved(
            requestId,
            snap.activeThreadId ?? snap.binding.inboxThreadId ?? snap.binding.engineThreadId ?? undefined,
          );
        }
        return;
      }
      if (snap.binding) {
        const hostShell = this.getHostShellStore(snap.binding.deviceId);
        const fallbackThreadId =
          snap.activeThreadId ?? snap.binding.inboxThreadId ?? snap.binding.engineThreadId;
        if (hostShell && fallbackThreadId && hostShell.getSnapshot().hostOnline) {
          await hostShell.respondApproval(requestId, decision, fallbackThreadId);
          return;
        }
      }
      await store.respondApproval(requestId, decision);
      return;
    }
    throw new Error("Agent session is no longer active.");
  }

  async respondUserInput(
    bindingId: string,
    requestId: string,
    answers: Readonly<Record<string, unknown>>,
  ): Promise<void> {
    const parsedHost = parseHostWaitingBindingId(bindingId);
    if (parsedHost) {
      const hostShell = this.getHostShellStore(parsedHost.deviceId);
      if (!hostShell) throw new Error("Host session is no longer active.");
      await hostShell.respondUserInput(requestId, answers, parsedHost.threadId);
      return;
    }
    const store = this.getStore(bindingId);
    if (store) {
      const snap = store.getSnapshot();
      if (snap.connected && snap.hostOnline) {
        await store.respondUserInput(requestId, answers);
        if (snap.binding) {
          this.getHostShellStore(snap.binding.deviceId)?.notifyRequestResolved(
            requestId,
            snap.activeThreadId ?? snap.binding.inboxThreadId ?? snap.binding.engineThreadId ?? undefined,
          );
        }
        return;
      }
      if (snap.binding) {
        const hostShell = this.getHostShellStore(snap.binding.deviceId);
        const fallbackThreadId =
          snap.activeThreadId ?? snap.binding.inboxThreadId ?? snap.binding.engineThreadId;
        if (hostShell && fallbackThreadId && hostShell.getSnapshot().hostOnline) {
          await hostShell.respondUserInput(requestId, answers, fallbackThreadId);
          return;
        }
      }
      await store.respondUserInput(requestId, answers);
      return;
    }
    throw new Error("Agent session is no longer active.");
  }

  async respondSecretRequest(
    bindingId: string,
    requestId: string,
    values: Readonly<Record<string, string>>,
  ): Promise<void> {
    const parsedHost = parseHostWaitingBindingId(bindingId);
    if (parsedHost) {
      const hostShell = this.getHostShellStore(parsedHost.deviceId);
      if (!hostShell) throw new Error("Host session is no longer active.");
      await hostShell.respondSecretRequest(requestId, values, parsedHost.threadId);
      return;
    }
    const store = this.getStore(bindingId);
    if (store) {
      const snap = store.getSnapshot();
      if (snap.connected && snap.hostOnline) {
        await store.respondSecretRequest(requestId, values);
        if (snap.binding) {
          this.getHostShellStore(snap.binding.deviceId)?.notifyRequestResolved(
            requestId,
            snap.activeThreadId ?? snap.binding.inboxThreadId ?? snap.binding.engineThreadId ?? undefined,
          );
        }
        return;
      }
      if (snap.binding) {
        const hostShell = this.getHostShellStore(snap.binding.deviceId);
        const fallbackThreadId =
          snap.activeThreadId ?? snap.binding.inboxThreadId ?? snap.binding.engineThreadId;
        if (hostShell && fallbackThreadId && hostShell.getSnapshot().hostOnline) {
          await hostShell.respondSecretRequest(requestId, values, fallbackThreadId);
          return;
        }
      }
      await store.respondSecretRequest(requestId, values);
      return;
    }
    throw new Error("Agent session is no longer active.");
  }

  async fetchCloudControlKeys(signal?: AbortSignal): Promise<OwnerControlKeysFetchResult> {
    if (this.disposed || !this.options.pinned.isCurrent(this.workspaceId)) {
      return { kind: "stale_context" };
    }
    return fetchOwnerControlKeysResult({
      apiUrl: this.options.apiUrl,
      anonKey: this.options.anonKey,
      pinned: this.options.pinned,
      expectedWorkspaceId: this.workspaceId,
      getAccessToken: this.options.getAccessToken,
      ...(this.options.fetchFn ? { fetchFn: this.options.fetchFn } : {}),
      ...(this.options.cryptoProvider ? { cryptoProvider: this.options.cryptoProvider } : {}),
      ...(signal ? { signal } : {}),
    });
  }

  async enrollLocalControlKey(opts: {
    readonly clientKind: OwnerControlKeyClientKind;
    readonly label: string;
    readonly rotate?: boolean;
    readonly revokePrevious?: boolean;
    readonly signal?: AbortSignal;
  }): Promise<RegisterClientControlKeyResult> {
    if (this.disposed) {
      throw new SessionClientError("disposed", "Session registry has been disposed.", 409);
    }
    const result = await registerClientControlKey({
      apiUrl: this.options.apiUrl,
      anonKey: this.options.anonKey,
      pinned: this.options.pinned,
      expectedWorkspaceId: this.workspaceId,
      getAccessToken: this.options.getAccessToken,
      ...(this.options.accountCommand ? { accountCommand: this.options.accountCommand } : {}),
      controlKeyStore: this.controlKeyStore,
      clientKind: opts.clientKind,
      label: opts.label,
      ...(opts.rotate !== undefined ? { rotate: opts.rotate } : {}),
      ...(opts.revokePrevious !== undefined ? { revokePrevious: opts.revokePrevious } : {}),
      ...(this.options.fetchFn ? { fetchFn: this.options.fetchFn } : {}),
      ...(this.options.cryptoProvider ? { cryptoProvider: this.options.cryptoProvider } : {}),
      nowMs: this.nowMs,
      ...(opts.signal ? { signal: opts.signal } : {}),
    });
    await this.refreshLocalSecurityState();
    this.reconnectRemoteHostShells();
    return result;
  }

  /**
   * Restart remote host shells that are not live so they retry with the client key now in the
   * store. The local host keeps its installation-key signer and is left alone.
   */
  reconnectRemoteHostShells(): void {
    if (this.disposed || !this.options.pinned.isCurrent(this.workspaceId)) return;
    for (const [deviceKey, entry] of this.hostShells) {
      if (this.localDeviceIdLower && deviceKey === this.localDeviceIdLower) continue;
      if (entry.store.getSnapshot().mode === "live_owner") continue;
      entry.store.disconnect("control_key_changed");
      void entry.store.connect().catch(() => undefined);
    }
    this.ensureAutoConnectedHostShells();
  }

  async revokeControlKey(keyId: string, signal?: AbortSignal): Promise<RevokeClientControlKeyResult> {
    if (this.disposed) {
      throw new SessionClientError("disposed", "Session registry has been disposed.", 409);
    }
    const result = await revokeClientControlKey({
      apiUrl: this.options.apiUrl,
      anonKey: this.options.anonKey,
      pinned: this.options.pinned,
      expectedWorkspaceId: this.workspaceId,
      getAccessToken: this.options.getAccessToken,
      ...(this.options.accountCommand ? { accountCommand: this.options.accountCommand } : {}),
      controlKeyStore: this.controlKeyStore,
      keyId,
      ...(this.options.fetchFn ? { fetchFn: this.options.fetchFn } : {}),
      ...(this.options.cryptoProvider ? { cryptoProvider: this.options.cryptoProvider } : {}),
      ...(signal ? { signal } : {}),
    });
    await this.refreshLocalSecurityState();
    return result;
  }

  /**
   * Permanently remove one of the owner's other hosts. Refused for this Mac and for any host that
   * is Online or Connecting at the moment of the call, so a stale confirmation cannot remove a live
   * machine. On success the row and its bindings leave the registry at once.
   */
  async removeHostDevice(deviceId: string, signal?: AbortSignal): Promise<RevokeOwnerHostDeviceResult> {
    if (this.disposed || !this.options.pinned.isCurrent(this.workspaceId)) {
      throw new SessionClientError("stale_context", "Session registry is no longer current.", 409);
    }
    const key = deviceId.trim().toLowerCase();
    if (this.localDeviceIdLower && key === this.localDeviceIdLower) {
      throw new SessionClientError("invalid_request", "This Mac cannot be removed here.", 400);
    }
    if (this.directoryStale || !this.lastDirectory) {
      throw new SessionClientError(
        "invalid_request",
        "Host status is stale or unknown. Refresh hosts before removing.",
        409,
      );
    }
    const device = this.devices.find((d) => d.deviceId.toLowerCase() === key && !d.revokedAt) ?? null;
    if (!device) {
      throw new SessionClientError("not_found", "Host is not in the current directory.", 404);
    }
    const presence = resolveHostDevicePresence({
      device,
      nowMs: this.nowMs(),
      shell: this.hostShells.get(key)?.store.getSnapshot() ?? null,
      loaded: Boolean(this.lastDirectory),
      stale: this.directoryStale,
    });
    if (isHostPresenceLive(presence.kind)) {
      throw new SessionClientError("invalid_request", "Host is online.", 409);
    }
    const result = await revokeOwnerHostDevice({
      apiUrl: this.options.apiUrl,
      anonKey: this.options.anonKey,
      pinned: this.options.pinned,
      expectedWorkspaceId: this.workspaceId,
      getAccessToken: this.options.getAccessToken,
      ...(this.options.accountCommand ? { accountCommand: this.options.accountCommand } : {}),
      deviceId: key,
      ...(this.options.fetchFn ? { fetchFn: this.options.fetchFn } : {}),
      ...(this.options.cryptoProvider ? { cryptoProvider: this.options.cryptoProvider } : {}),
      ...(signal ? { signal } : {}),
    });
    if (!this.disposed && this.lastDirectory && this.options.pinned.isCurrent(this.workspaceId)) {
      this.syncDirectory({
        devices: this.lastDirectory.devices.filter((d) => d.deviceId.toLowerCase() !== key),
        bindings: this.lastDirectory.bindings.filter((b) => b.deviceId.toLowerCase() !== key),
        hostFingerprints: this.lastDirectory.hostFingerprints,
      });
    }
    return result;
  }

  async pinHost(deviceId: string, expectedSasFingerprint: string): Promise<PinnedHostIdentity> {
    if (this.disposed) {
      throw new SessionClientError("disposed", "Session registry has been disposed.", 409);
    }
    const normalizedId = deviceId.trim().toLowerCase();
    const device = this.devices.find((d) => d.deviceId.toLowerCase() === normalizedId && !d.revokedAt) ?? null;
    if (!device) {
      throw new SessionClientError("not_found", "Host device is not active in the current directory.", 404);
    }
    const identity = await pinHostDeviceIdentity({
      apiUrl: this.options.apiUrl,
      pinned: this.options.pinned,
      expectedWorkspaceId: this.workspaceId,
      device,
      controlKeyStore: this.controlKeyStore,
      expectedSasFingerprint,
      ...(this.options.cryptoProvider ? { cryptoProvider: this.options.cryptoProvider } : {}),
      nowMs: this.nowMs,
    });
    await this.refreshLocalSecurityState();
    return identity;
  }

  async unpinHost(deviceId: string): Promise<void> {
    if (this.disposed) {
      throw new SessionClientError("disposed", "Session registry has been disposed.", 409);
    }
    await unpinHostDeviceIdentity({
      apiUrl: this.options.apiUrl,
      pinned: this.options.pinned,
      expectedWorkspaceId: this.workspaceId,
      deviceId,
      controlKeyStore: this.controlKeyStore,
    });
    await this.refreshLocalSecurityState();
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    for (const entry of this.stores.values()) {
      entry.unsub();
      entry.store.dispose();
    }
    this.stores.clear();
    for (const shellEntry of this.hostShells.values()) {
      shellEntry.unsub();
      shellEntry.store.dispose();
    }
    this.hostShells.clear();
    this.devices = Object.freeze([]);
    this.bindings = Object.freeze([]);
    this.hostFingerprints = Object.freeze({});
    this.pinnedHostFingerprints = Object.freeze({});
    this.lastDirectory = null;
    this.rosterPrincipalIds.clear();
    this.localControlKey = null;
    this.remoteControlKey = null;
    this.localControlKeyLoaded = false;
    this.directoryLoaded = false;
    this.accountBindings = Object.freeze([]);
    this.directoryStale = false;
    this.directoryError = null;
    this.snapshot = Object.freeze({
      devices: this.devices,
      bindings: this.bindings,
      hostFingerprints: this.hostFingerprints,
      pinnedHostFingerprints: this.pinnedHostFingerprints,
      localControlKey: this.localControlKey,
      localControlKeyLoaded: this.localControlKeyLoaded,
      remoteControlKey: this.remoteControlKey,
      waitingItems: Object.freeze([]),
      directoryLoaded: false,
      directoryStale: false,
      directoryError: null,
      accountBindings: this.accountBindings,
    });
    this.listeners.clear();
  }
}
