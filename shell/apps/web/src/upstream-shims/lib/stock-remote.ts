import type { PinnedAccountContext } from "../../../../../packages/contracts/src/auth.ts";
import type { AgentThreadBindingDescriptor, HostDeviceDescriptor } from "../../../../../packages/session-client/src/types.ts";
import { StockRelayConnection, type StockRelayOptions } from "../../../../../packages/session-client/src/stock-relay.ts";
import type { RelayE2eeV2ClientConfig } from "../../../../../packages/session-client/src/relay-e2ee-v2.ts";
import { remoteStockEnvironmentId } from "../../../../../packages/contracts/src/stock-scope.ts";

const PROBE_DELAY = 2_000;
const PRESENCE_WINDOW = 90_000;
const OFFLINE_RETRY = 10_000;
const NO_ENVIRONMENTS: readonly RemoteStockEnvironment[] = [];

type ConnectionOptions = Omit<StockRelayOptions, "target" | "pinned" | "onClosed" | "onRotate">;
export type StockRelayPairing = (host: HostDeviceDescriptor, pinned: PinnedAccountContext) => Promise<RelayE2eeV2ClientConfig | null>;

export interface StockHostTarget {
  readonly host: HostDeviceDescriptor;
  readonly binding: AgentThreadBindingDescriptor;
  readonly options: ConnectionOptions;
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
  readonly lastSeenAt: string | null;
  readonly presence: "connecting" | "offline" | "connected";
}

export interface RemoteConnection {
  readonly pinned: PinnedAccountContext;
  readonly environment: RemoteStockEnvironment;
  readonly relay: StockRelayConnection;
  readonly target: StockHostTarget;
  readonly registration: ReturnType<StockRelayConnection["connect"]>;
  readonly assets: Map<string, { readonly url: string; readonly blob: Blob; readonly timer: ReturnType<typeof setTimeout> }>;
}

let active: PinnedAccountContext | undefined;
const connections = new Map<string, RemoteConnection>();
const replacements = new Map<string, StockRelayConnection>();
let entries = NO_ENVIRONMENTS;
const observers = new Set<() => void>();
const targets = new Map<string, StockHostTarget>();

function publish(list: readonly RemoteStockEnvironment[]) {
  entries = list;
  for (const observe of observers) observe();
}

export function releaseRemoteStock(pinned?: PinnedAccountContext) {
  if (pinned && active !== pinned) return;
  active = undefined;
  targets.clear();
  for (const replacement of replacements.values()) replacement.dispose();
  replacements.clear();
  for (const connection of connections.values()) connection.relay.dispose();
  connections.clear();
  publish(NO_ENVIRONMENTS);
}

export function remoteStockEnvironments(): readonly RemoteStockEnvironment[] {
  return active?.isCurrent(active.workspaceId) ? entries : NO_ENVIRONMENTS;
}

export function observeRemoteStock(notify: () => void): () => void {
  observers.add(notify);
  return () => { observers.delete(notify); };
}

function live(connection: RemoteConnection): boolean {
  return active === connection.pinned && active.isCurrent(active.workspaceId) &&
    connections.get(connection.environment.id) === connection && targets.get(connection.environment.hostId) === connection.target;
}

function start(environment: RemoteStockEnvironment, previous?: RemoteConnection): RemoteConnection {
  const pinned = active;
  const target = targets.get(environment.hostId);
  if (!pinned || !pinned.isCurrent(pinned.workspaceId) || !target) throw new Error("Stock scope changed.");
  const { host, binding, options } = target;
  const assets: RemoteConnection["assets"] = new Map();
  const relay = new StockRelayConnection({
    ...options, pinned,
    target: {
      deviceId: host.deviceId, deviceGeneration: host.deviceGeneration, controlKeyEpoch: host.controlKeyEpoch,
      bindingId: binding.bindingId, bindingEpoch: binding.bindingEpoch,
    },
    onRotate: () => {
      if (live(connection)) start(connection.environment, connection);
    },
    onClosed: () => {
      for (const asset of assets.values()) {
        clearTimeout(asset.timer);
        URL.revokeObjectURL(asset.url);
      }
      assets.clear();
      if (replacements.get(environment.id) === relay) replacements.delete(environment.id);
      if (connections.get(environment.id)?.relay !== relay) return;
      connections.delete(environment.id);
      if (active === pinned) publish(entries.map(entry => entry.id === environment.id ? {
        ...entry, presence: "offline", marker: `commonswarm-host-managed:${crypto.randomUUID()}`,
      } : entry));
    },
  });
  const registration = relay.connect();
  const connection = { pinned, environment, target, relay, registration, assets };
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
      publish(entries.map(entry => entry.id === environment.id ? { ...entry, presence: "connected" } : entry));
    },
    () => relay.dispose(),
  );
  return connection;
}

export function rememberStockAsset(connection: RemoteConnection, path: string, blob: Blob, expiresAt: number): void {
  if (!live(connection) || connection.assets.has(path) || expiresAt <= Date.now()) return;
  if (connection.assets.size >= 16) {
    const oldest = connection.assets.keys().next().value;
    if (oldest) dropStockAsset(connection, oldest);
  }
  connection.assets.set(path, {
    url: URL.createObjectURL(blob), blob,
    timer: setTimeout(() => dropStockAsset(connection, path), Math.min(60_000, expiresAt - Date.now())),
  });
}

function dropStockAsset(connection: RemoteConnection, path: string): void {
  const asset = connection.assets.get(path);
  if (!asset) return;
  clearTimeout(asset.timer);
  URL.revokeObjectURL(asset.url);
  connection.assets.delete(path);
}

export function scopedStockAssetUrl(httpBaseUrl: string, relativeUrl: string): string | null | undefined {
  const environment = remoteStockEnvironments().find(entry => entry.httpOrigin === httpBaseUrl.replace(/\/$/, ""));
  if (!environment) return /^https:\/\/stock-[a-f0-9-]+\.stock\.invalid\/?$/.test(httpBaseUrl) ? null : undefined;
  const connection = connections.get(environment.id);
  return connection && live(connection) ? connection.assets.get(relativeUrl)?.url ?? null : null;
}

export function openRemoteStock(environment: RemoteStockEnvironment): RemoteConnection {
  const current = connections.get(environment.id);
  if (current && live(current)) return current;
  return start(environment);
}

export function isRemoteStockCurrent(connection: RemoteConnection): boolean {
  return live(connection);
}

export function updateRemoteStock(pinned: PinnedAccountContext, available: readonly StockHostTarget[]): void {
  if (!pinned.workspaceId || !pinned.isCurrent(pinned.workspaceId)) return;
  if (active !== pinned) {
    releaseRemoteStock();
    active = pinned;
  }
  const next = new Map<string, StockHostTarget>();
  const now = Date.now();
  const rows = available.flatMap((target): RemoteStockEnvironment[] => {
    const { host, binding } = target;
    if (next.has(host.deviceId) || host.ownerUserId !== pinned.userId || binding.ownerUserId !== pinned.userId ||
        binding.primaryWorkspaceId !== pinned.workspaceId || binding.deviceId !== host.deviceId || host.revokedAt ||
        binding.revokedAt || binding.deviceGeneration !== host.deviceGeneration || !binding.engineThreadId) return [];
    const prior = targets.get(host.deviceId);
    const unchanged = prior?.binding.bindingId === binding.bindingId &&
      prior.binding.bindingEpoch === binding.bindingEpoch && prior.host.deviceGeneration === host.deviceGeneration &&
      prior.host.controlKeyEpoch === host.controlKeyEpoch &&
      prior.options.relayE2eeV2.expectedHostFingerprintSha384 === target.options.relayE2eeV2.expectedHostFingerprintSha384 &&
      prior.options.relayE2eeV2.ownerSigner.clientKeyId === target.options.relayE2eeV2.ownerSigner.clientKeyId;
    next.set(host.deviceId, unchanged ? prior : target);
    const id = remoteStockEnvironmentId(binding.bindingId, binding.bindingEpoch, host.deviceGeneration);
    const authority = `${id}.stock.invalid`;
    const old = entries.find(entry => entry.id === id);
    const heartbeat = host.lastSeenAt ? Date.parse(host.lastSeenAt) : NaN;
    const recent = Number.isFinite(heartbeat) && now - heartbeat < PRESENCE_WINDOW;
    const presence = unchanged && old?.presence === "connected" ? "connected" :
      recent && !(unchanged && old?.presence === "offline" && old.lastSeenAt === host.lastSeenAt)
        ? "connecting" : "offline";
    return [{
      id, label: host.label, hostId: host.deviceId, seatId: binding.principalId, threadId: binding.engineThreadId,
      httpOrigin: `https://${authority}`, socketUrl: `wss://${authority}/ws`,
      marker: unchanged && old ? old.marker : `commonswarm-host-managed:${crypto.randomUUID()}`,
      lastSeenAt: host.lastSeenAt, presence,
    }];
  });
  targets.clear();
  for (const [id, target] of next) targets.set(id, target);
  for (const connection of connections.values()) if (!live(connection)) {
    replacements.get(connection.environment.id)?.dispose();
    connection.relay.dispose();
  }
  publish(rows);
}

export function subscribeStockDirectory(
  pinned: PinnedAccountContext,
  refresh: (signal: AbortSignal) => Promise<readonly StockHostTarget[] | undefined>,
): () => void {
  const stop = new AbortController();
  let timer: ReturnType<typeof setTimeout>;
  let lastAvailable: readonly StockHostTarget[] | undefined;
  const tick = async () => {
    try {
      lastAvailable = await refresh(stop.signal) ?? lastAvailable;
    } catch {
      // Preserve the last cloud directory across a transient failed refresh.
    }
    if (!stop.signal.aborted && pinned.isCurrent(pinned.workspaceId)) {
      if (lastAvailable) updateRemoteStock(pinned, lastAvailable);
      timer = setTimeout(() => void tick(), entries.some(entry => entry.presence === "offline") ? OFFLINE_RETRY : PROBE_DELAY);
    } else {
      releaseRemoteStock(pinned);
    }
  };
  void tick();
  return () => {
    stop.abort();
    clearTimeout(timer);
    releaseRemoteStock(pinned);
  };
}
