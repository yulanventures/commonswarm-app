import type { PinnedAccountContext } from "../../contracts/src/auth.ts";
import { remoteStockEnvironmentId } from "../../contracts/src/stock-scope.ts";
import type { RelayE2eeV2ClientConfig } from "./relay-e2ee-v2.ts";
import {
  StockRelayConnection,
  StockRelayUnsupportedBindingError,
  type StockRelayOptions,
} from "./stock-relay.ts";
import type { AgentThreadBindingDescriptor, HostDeviceDescriptor } from "./types.ts";

export const CONNECTING_POLL_DELAY = 5_000;
export const STEADY_POLL_DELAY = 30_000;
export const HIDDEN_POLL_DELAY = 120_000;
export const TRANSIENT_ERROR_BASE_DELAY = 15_000;
export const TRANSIENT_ERROR_MAX_DELAY = 60_000;
const WAKE_MIN_GAP_MS = 2_000;
const PRESENCE_WINDOW = 90_000;
const NO_ENVIRONMENTS: readonly RemoteStockEnvironment[] = [];

export function nextStockDirectoryPollDelayMs(input: {
  readonly entries: readonly RemoteStockEnvironment[];
  readonly hidden: boolean;
  readonly consecutiveFailures: number;
}): number {
  if (input.hidden) {
    return HIDDEN_POLL_DELAY;
  }
  if (input.consecutiveFailures > 0) {
    const step = Math.min(4, input.consecutiveFailures - 1);
    return Math.min(TRANSIENT_ERROR_MAX_DELAY, TRANSIENT_ERROR_BASE_DELAY * 2 ** step);
  }
  if (input.entries.some((entry) => entry.presence === "connecting")) {
    return CONNECTING_POLL_DELAY;
  }
  return STEADY_POLL_DELAY;
}

export type StockRelayPairingKind =
  | "ready"
  | "pending"
  | "host_update_required"
  | "manual_pairing_required"
  | "identity_changed"
  | "key_revoked"
  | "sign_in_required"
  | "device_limit";

export type StockRelayPairingResult =
  | {
      readonly kind: "ready";
      readonly config: RelayE2eeV2ClientConfig;
      readonly trustSource: "account" | "sas";
    }
  | { readonly kind: "pending" }
  | { readonly kind: "host_update_required" }
  | { readonly kind: "manual_pairing_required" }
  | { readonly kind: "identity_changed"; readonly reason?: string }
  | { readonly kind: "key_revoked" }
  | { readonly kind: "sign_in_required" }
  | { readonly kind: "device_limit" };

export function normalizeStockRelayPairingResult(
  raw: StockRelayPairingResult | RelayE2eeV2ClientConfig | null | undefined,
): StockRelayPairingResult {
  if (!raw) return { kind: "manual_pairing_required" };
  if ("kind" in raw) return raw;
  return { kind: "ready", config: raw, trustSource: "sas" };
}

type ConnectionOptions = Omit<StockRelayOptions, "target" | "pinned" | "onClosed" | "onRotate">;

export type StockRelayPairing = (
  host: HostDeviceDescriptor,
  pinned: PinnedAccountContext,
) => Promise<StockRelayPairingResult | RelayE2eeV2ClientConfig | null>;

export interface RemoteHostUpdateAck {
  readonly ok: true;
  readonly commandId: string;
  readonly fromVersion: string;
  readonly targetVersion: string;
  readonly restartScheduled: boolean;
  readonly restartMode?: string;
}

export interface StockHostTarget {
  readonly host: HostDeviceDescriptor;
  readonly binding: AgentThreadBindingDescriptor;
  readonly options: ConnectionOptions;
  readonly sendHostUpdate?: (targetVersion: string) => Promise<RemoteHostUpdateAck>;
}

export interface RemoteStockEnvironment {
  readonly id: string;
  readonly label: string;
  readonly hostId: string;
  readonly seatId: string;
  readonly threadId: string;
  readonly httpOrigin: string;
  readonly socketUrl: string;
  readonly marker: string;
  readonly cacheEpoch: number;
  readonly lastSeenAt: string | null;
  readonly presence: "connecting" | "offline" | "connected";
}

export interface RemoteConnection {
  readonly pinned: PinnedAccountContext;
  readonly environment: RemoteStockEnvironment;
  readonly relay: StockRelayConnection;
  readonly target: StockHostTarget;
  readonly registration: ReturnType<StockRelayConnection["connect"]>;
  readonly assets: Map<
    string,
    { readonly url: string; readonly blob: Blob; readonly timer: ReturnType<typeof setTimeout> }
  >;
}

export interface SubscribeStockDirectoryOptions {
  /** Runs after publishing this scope's rows, including an empty list, or a failed read. */
  readonly onRefreshSettled?: () => void;
  readonly isHidden?: () => boolean;
  readonly nowMs?: () => number;
  readonly onWake?: (trigger: () => void) => () => void;
}

function revokeAssetUrl(url: string): void {
  if (typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
    URL.revokeObjectURL(url);
  }
}

export function createStockRemoteRegistry() {
  const directoryRefreshListeners = new Set<() => void>();
  let active: PinnedAccountContext | undefined;
  const connections = new Map<string, RemoteConnection>();
  const replacements = new Map<string, StockRelayConnection>();
  let entries: readonly RemoteStockEnvironment[] = NO_ENVIRONMENTS;
  const observers = new Set<() => void>();
  const targets = new Map<string, StockHostTarget>();
  const hostUpdateHandlers = new Map<
    string,
    (targetVersion: string) => Promise<RemoteHostUpdateAck>
  >();
  const cacheEpochById = new Map<string, number>();
  const unsupportedRemoteIds = new Set<string>();

  function publish(list: readonly RemoteStockEnvironment[]) {
    entries = list;
    for (const observe of observers) observe();
  }

  function requestStockDirectoryRefresh(): void {
    for (const trigger of directoryRefreshListeners) trigger();
  }

  function releaseRemoteStock(pinned?: PinnedAccountContext) {
    if (pinned && active !== pinned) return;
    active = undefined;
    targets.clear();
    hostUpdateHandlers.clear();
    cacheEpochById.clear();
    unsupportedRemoteIds.clear();
    for (const replacement of replacements.values()) replacement.dispose();
    replacements.clear();
    for (const connection of connections.values()) connection.relay.dispose();
    connections.clear();
    publish(NO_ENVIRONMENTS);
  }

  function remoteStockEnvironments(): readonly RemoteStockEnvironment[] {
    return active?.isCurrent(active.workspaceId) ? entries : NO_ENVIRONMENTS;
  }

  /** Only an explicit broker denial for this live binding makes it channel-only. */
  function isChannelWakeOnlyEnvironment(environmentId: string): boolean {
    return Boolean(
      active?.isCurrent(active.workspaceId) &&
      targets.has(environmentId) &&
      unsupportedRemoteIds.has(environmentId),
    );
  }

  function observeRemoteStock(notify: () => void): () => void {
    observers.add(notify);
    return () => {
      observers.delete(notify);
    };
  }

  function getRemoteStockHostUpdateTarget(environmentId: string): {
    readonly host: HostDeviceDescriptor;
    readonly sendHostUpdate: (targetVersion: string) => Promise<RemoteHostUpdateAck>;
  } | null {
    if (!active || !active.isCurrent(active.workspaceId)) return null;
    const target = targets.get(environmentId);
    const sendHostUpdate = hostUpdateHandlers.get(environmentId);
    if (!target || !sendHostUpdate) return null;
    if (
      target.host.revokedAt ||
      target.host.ownerUserId.toLowerCase() !== active.userId.toLowerCase()
    ) {
      return null;
    }
    return {
      host: target.host,
      sendHostUpdate,
    };
  }

  function live(connection: RemoteConnection): boolean {
    return (
      active === connection.pinned &&
      active.isCurrent(active.workspaceId) &&
      connections.get(connection.environment.id) === connection &&
      targets.get(connection.environment.id) === connection.target
    );
  }

  function hasLiveRemoteConnection(environmentId: string): boolean {
    const connection = connections.get(environmentId);
    return Boolean(connection && live(connection));
  }

  function start(
    environment: RemoteStockEnvironment,
    previous?: RemoteConnection,
  ): RemoteConnection {
    const pinned = active;
    const target = targets.get(environment.id);
    if (!pinned || !pinned.isCurrent(pinned.workspaceId) || !target) {
      throw new Error("Stock scope changed.");
    }
    const { host, binding, options } = target;
    const assets: RemoteConnection["assets"] = new Map();
    const relay = new StockRelayConnection({
      ...options,
      pinned,
      target: {
        deviceId: host.deviceId,
        deviceGeneration: host.deviceGeneration,
        controlKeyEpoch: host.controlKeyEpoch,
        bindingId: binding.bindingId,
        bindingEpoch: binding.bindingEpoch,
      },
      onRotate: () => {
        if (live(connection)) start(connection.environment, connection);
      },
      onClosed: () => {
        for (const asset of assets.values()) {
          clearTimeout(asset.timer);
          revokeAssetUrl(asset.url);
        }
        assets.clear();
        if (replacements.get(environment.id) === relay) replacements.delete(environment.id);
        if (connections.get(environment.id)?.relay !== relay) return;
        connections.delete(environment.id);
        // Only bump cacheEpoch and publish offline when this target is still the active target
        // for environment.id (never roll forward a brand-new replaced target's epoch=0).
        if (active === pinned && targets.get(environment.id) === target) {
          const nextEpoch = (cacheEpochById.get(environment.id) ?? environment.cacheEpoch) + 1;
          cacheEpochById.set(environment.id, nextEpoch);
          publish(
            entries.map((entry) =>
              entry.id === environment.id
                ? {
                    ...entry,
                    presence: "offline",
                    cacheEpoch: nextEpoch,
                  }
                : entry,
            ),
          );
        }
      },
    });
    const registration = relay.connect();
    const connection: RemoteConnection = { pinned, environment, target, relay, registration, assets };
    if (previous) replacements.set(environment.id, relay);
    else connections.set(environment.id, connection);
    void registration.then(
      (result) => {
        if (result.environmentId !== environment.id) return relay.dispose();
        if (previous) {
          if (!live(previous) || replacements.get(environment.id) !== relay) return relay.dispose();
          replacements.delete(environment.id);
          connections.set(environment.id, connection);
          previous.relay.dispose();
        }
        if (!live(connection)) return relay.dispose();
        const liveEpoch = cacheEpochById.get(environment.id);
        publish(
          entries.map((entry) =>
            entry.id === environment.id
              ? {
                  ...entry,
                  presence: "connected",
                  ...(liveEpoch !== undefined ? { cacheEpoch: liveEpoch } : {}),
                }
              : entry,
          ),
        );
      },
      (error) => {
        relay.dispose();
        if (
          error instanceof StockRelayUnsupportedBindingError &&
          active === pinned &&
          targets.get(environment.id) === target
        ) {
          unsupportedRemoteIds.add(environment.id);
          if (entries.some((entry) => entry.id === environment.id)) {
            publish(entries.filter((entry) => entry.id !== environment.id));
          }
        }
      },
    );
    return connection;
  }

  function dropStockAsset(connection: RemoteConnection, path: string): void {
    const asset = connection.assets.get(path);
    if (!asset) return;
    clearTimeout(asset.timer);
    revokeAssetUrl(asset.url);
    connection.assets.delete(path);
  }

  function rememberStockAsset(
    connection: RemoteConnection,
    path: string,
    blob: Blob,
    expiresAt: number,
  ): void {
    if (typeof URL === "undefined" || typeof URL.createObjectURL !== "function") return;
    if (!live(connection) || connection.assets.has(path) || expiresAt <= Date.now()) return;
    if (connection.assets.size >= 16) {
      const oldest = connection.assets.keys().next().value;
      if (oldest) dropStockAsset(connection, oldest);
    }
    connection.assets.set(path, {
      url: URL.createObjectURL(blob),
      blob,
      timer: setTimeout(
        () => dropStockAsset(connection, path),
        Math.min(60_000, expiresAt - Date.now()),
      ),
    });
  }

  function scopedStockAssetUrl(httpBaseUrl: string, relativeUrl: string): string | null | undefined {
    const environment = remoteStockEnvironments().find(
      (entry) => entry.httpOrigin === httpBaseUrl.replace(/\/$/, ""),
    );
    if (!environment) {
      return /^https:\/\/stock-[a-f0-9-]+\.stock\.invalid\/?$/.test(httpBaseUrl)
        ? null
        : undefined;
    }
    const connection = connections.get(environment.id);
    return connection && live(connection) ? (connection.assets.get(relativeUrl)?.url ?? null) : null;
  }

  function openRemoteStock(environment: RemoteStockEnvironment): RemoteConnection {
    const current = connections.get(environment.id);
    if (current && live(current)) return current;
    return start(environment);
  }

  function isRemoteStockCurrent(connection: RemoteConnection): boolean {
    return live(connection);
  }

  function updateRemoteStock(
    pinned: PinnedAccountContext,
    available: readonly StockHostTarget[],
  ): void {
    if (!pinned.workspaceId || !pinned.isCurrent(pinned.workspaceId)) return;
    if (active !== pinned) {
      releaseRemoteStock();
      active = pinned;
    }
    const next = new Map<string, StockHostTarget>();
    const nextUpdateHandlers = new Map<
      string,
      (targetVersion: string) => Promise<RemoteHostUpdateAck>
    >();
    const pendingRows: Array<{
      readonly id: string;
      readonly unchanged: boolean;
      readonly target: StockHostTarget;
    }> = [];
    for (const target of available) {
      const { host, binding } = target;
      if (
        host.ownerUserId !== pinned.userId ||
        binding.ownerUserId !== pinned.userId ||
        binding.primaryWorkspaceId !== pinned.workspaceId ||
        binding.deviceId !== host.deviceId ||
        host.revokedAt ||
        binding.revokedAt ||
        binding.channelWakeOnly === true ||
        binding.deviceGeneration !== host.deviceGeneration ||
        !binding.engineThreadId
      ) {
        continue;
      }
      const id = remoteStockEnvironmentId(binding.bindingId, binding.bindingEpoch, host.deviceGeneration);
      if (next.has(id)) continue;
      const prior = targets.get(id);
      const unchanged = Boolean(
        prior &&
          prior.binding.bindingId === binding.bindingId &&
          prior.binding.bindingEpoch === binding.bindingEpoch &&
          prior.host.deviceGeneration === host.deviceGeneration &&
          prior.host.controlKeyEpoch === host.controlKeyEpoch &&
          prior.options.relayE2eeV2.expectedHostFingerprintSha384 ===
            target.options.relayE2eeV2.expectedHostFingerprintSha384 &&
          prior.options.relayE2eeV2.ownerSigner.clientKeyId ===
            target.options.relayE2eeV2.ownerSigner.clientKeyId,
      );
      if (!unchanged) {
        unsupportedRemoteIds.delete(id);
        cacheEpochById.set(id, 0);
      } else if (!cacheEpochById.has(id)) {
        cacheEpochById.set(id, 0);
      }
      // Retain exact prior StockHostTarget object identity on unchanged polls so live(connection)
      // stays true and healthy connected relays are never disposed during directory refreshes.
      const nextTarget = unchanged ? prior! : target;
      next.set(id, nextTarget);
      if (target.sendHostUpdate) {
        nextUpdateHandlers.set(id, target.sendHostUpdate);
      }
      if (!unsupportedRemoteIds.has(id)) {
        pendingRows.push({ id, unchanged, target });
      }
    }
    targets.clear();
    for (const [id, target] of next) targets.set(id, target);
    hostUpdateHandlers.clear();
    for (const [id, handler] of nextUpdateHandlers) hostUpdateHandlers.set(id, handler);
    for (const id of [...cacheEpochById.keys()]) {
      if (!next.has(id)) cacheEpochById.delete(id);
    }
    // Dispose stale connections BEFORE building published rows so any real close updates
    // entries/cacheEpochById first and publish(rows) can never roll back a bumped cacheEpoch.
    for (const connection of [...connections.values()]) {
      if (!live(connection)) {
        replacements.get(connection.environment.id)?.dispose();
        connection.relay.dispose();
      }
    }
    const now = Date.now();
    const rows: RemoteStockEnvironment[] = pendingRows.map(({ id, unchanged, target }) => {
      const { host, binding } = target;
      const authority = `${id}.stock.invalid`;
      const old = entries.find((entry) => entry.id === id);
      const heartbeat = host.lastSeenAt ? Date.parse(host.lastSeenAt) : NaN;
      const recent = Number.isFinite(heartbeat) && now - heartbeat < PRESENCE_WINDOW;
      const hasConnectedLive = Boolean(
        unchanged && old?.presence === "connected" && hasLiveRemoteConnection(id),
      );
      const presence = hasConnectedLive
        ? "connected"
        : recent && !(unchanged && old?.presence === "offline" && old.lastSeenAt === host.lastSeenAt)
          ? "connecting"
          : "offline";
      return {
        id,
        label: host.label,
        hostId: host.deviceId,
        seatId: binding.principalId,
        threadId: binding.engineThreadId!,
        httpOrigin: `https://${authority}`,
        socketUrl: `wss://${authority}/ws`,
        marker: unchanged && old ? old.marker : `commonswarm-host-managed:${crypto.randomUUID()}`,
        cacheEpoch: unchanged ? (cacheEpochById.get(id) ?? old?.cacheEpoch ?? 0) : 0,
        lastSeenAt: host.lastSeenAt,
        presence,
      };
    });
    publish(rows);
  }

  function subscribeStockDirectory(
    pinned: PinnedAccountContext,
    refresh: (signal: AbortSignal) => Promise<readonly StockHostTarget[] | undefined>,
    options?: SubscribeStockDirectoryOptions,
  ): () => void {
    const stop = new AbortController();
    const nowMs = options?.nowMs ?? (() => Date.now());
    const isHidden =
      options?.isHidden ??
      (() => typeof document !== "undefined" && document.visibilityState === "hidden");
    let timer: ReturnType<typeof setTimeout> | undefined;
    let lastAvailable: readonly StockHostTarget[] | undefined;
    let consecutiveFailures = 0;
    let inFlight = false;
    let pendingWake = false;
    let lastCompletedAt = 0;

    const scheduleNext = () => {
      if (stop.signal.aborted || !pinned.isCurrent(pinned.workspaceId)) return;
      if (timer !== undefined) clearTimeout(timer);
      const delayMs = nextStockDirectoryPollDelayMs({
        entries,
        hidden: isHidden(),
        consecutiveFailures,
      });
      timer = setTimeout(() => {
        timer = undefined;
        void tick();
      }, delayMs);
    };

    const tick = async () => {
      if (stop.signal.aborted || !pinned.isCurrent(pinned.workspaceId)) {
        releaseRemoteStock(pinned);
        return;
      }
      if (inFlight) {
        pendingWake = true;
        return;
      }
      inFlight = true;
      pendingWake = false;
      let succeeded = false;
      try {
        const result = await refresh(stop.signal);
        if (result !== undefined) {
          lastAvailable = result;
          succeeded = true;
        }
      } catch {
        // Preserve the last cloud directory across a transient failed refresh.
      } finally {
        inFlight = false;
        lastCompletedAt = nowMs();
      }
      if (!stop.signal.aborted && pinned.isCurrent(pinned.workspaceId)) {
        consecutiveFailures = succeeded ? 0 : consecutiveFailures + 1;
        if (lastAvailable) updateRemoteStock(pinned, lastAvailable);
        options?.onRefreshSettled?.();
        if (pendingWake) {
          pendingWake = false;
          void tick();
        } else {
          scheduleNext();
        }
      } else {
        releaseRemoteStock(pinned);
      }
    };

    const wake = (force = false) => {
      if (stop.signal.aborted || !pinned.isCurrent(pinned.workspaceId)) return;
      if (!force && isHidden()) return;
      if (!force && nowMs() - lastCompletedAt < WAKE_MIN_GAP_MS) {
        scheduleNext();
        return;
      }
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      void tick();
    };

    const onVisibilityChange = () => {
      if (isHidden()) {
        scheduleNext();
      } else {
        wake(false);
      }
    };
    const onWindowFocus = () => wake(false);
    const onWindowOnline = () => wake(true);
    const onManualRefresh = () => wake(true);

    directoryRefreshListeners.add(onManualRefresh);
    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener("focus", onWindowFocus);
      window.addEventListener("online", onWindowOnline);
    }
    const unwakeCustom = options?.onWake?.(() => wake(true));

    void tick();
    return () => {
      stop.abort();
      if (timer !== undefined) clearTimeout(timer);
      directoryRefreshListeners.delete(onManualRefresh);
      if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
      if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
        window.removeEventListener("focus", onWindowFocus);
        window.removeEventListener("online", onWindowOnline);
      }
      unwakeCustom?.();
      releaseRemoteStock(pinned);
    };
  }

  return {
    requestStockDirectoryRefresh,
    releaseRemoteStock,
    remoteStockEnvironments,
    isChannelWakeOnlyEnvironment,
    observeRemoteStock,
    getRemoteStockHostUpdateTarget,
    hasLiveRemoteConnection,
    rememberStockAsset,
    scopedStockAssetUrl,
    openRemoteStock,
    isRemoteStockCurrent,
    updateRemoteStock,
    subscribeStockDirectory,
  };
}

export type StockRemoteRegistry = ReturnType<typeof createStockRemoteRegistry>;

const defaultStockRemoteRegistry = createStockRemoteRegistry();

export const requestStockDirectoryRefresh = defaultStockRemoteRegistry.requestStockDirectoryRefresh;
export const releaseRemoteStock = defaultStockRemoteRegistry.releaseRemoteStock;
export const remoteStockEnvironments = defaultStockRemoteRegistry.remoteStockEnvironments;
export const isChannelWakeOnlyEnvironment = defaultStockRemoteRegistry.isChannelWakeOnlyEnvironment;
export const observeRemoteStock = defaultStockRemoteRegistry.observeRemoteStock;
export const getRemoteStockHostUpdateTarget =
  defaultStockRemoteRegistry.getRemoteStockHostUpdateTarget;
export const hasLiveRemoteConnection = defaultStockRemoteRegistry.hasLiveRemoteConnection;
export const rememberStockAsset = defaultStockRemoteRegistry.rememberStockAsset;
export const scopedStockAssetUrl = defaultStockRemoteRegistry.scopedStockAssetUrl;
export const openRemoteStock = defaultStockRemoteRegistry.openRemoteStock;
export const isRemoteStockCurrent = defaultStockRemoteRegistry.isRemoteStockCurrent;
export const updateRemoteStock = defaultStockRemoteRegistry.updateRemoteStock;
export const subscribeStockDirectory = defaultStockRemoteRegistry.subscribeStockDirectory;
