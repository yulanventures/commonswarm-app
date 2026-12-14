/**
 * Pure owner host directory presenter for Web and Desktop sidebars.
 *
 * Exposes the owner's authorized host devices and ALL active workspace agent
 * bindings (including multiple agents on the same host and unpaired hosts)
 * without opening any relay connection or bypassing E2EE pairing.
 */
import { remoteStockEnvironmentId } from "../../../../packages/contracts/src/stock-scope.ts";
import type {
  AgentThreadBindingDescriptor,
  HostDeviceDescriptor,
} from "../../../../packages/session-client/src/types.ts";
import type { RelayE2eeV2ClientConfig } from "../../../../packages/session-client/src/relay-e2ee-v2.ts";
import type { StockRelayPairingKind } from "../upstream-shims/lib/stock-remote.ts";

export const OWNER_HOST_PRESENCE_WINDOW_MS = 90_000;

export type OwnerHostPresenceKind =
  | "online"
  | "connecting"
  | "offline"
  | "not_paired"
  | "host_update_required"
  | "identity_changed"
  | "sign_in_required"
  | "device_limit"
  | "key_revoked";

/** A host with a hybrid identity that has published no account identity: an update may not change that. */
export const HOST_IDENTITY_PENDING_LABEL = "Waiting for host";

export function presenceLabelForOwnerHostKind(kind: OwnerHostPresenceKind): string {
  switch (kind) {
    case "online":
      return "Online";
    case "connecting":
      return "Connecting";
    case "offline":
      return "Offline";
    case "host_update_required":
      return "Update host";
    case "not_paired":
      return "Pair host";
    case "identity_changed":
      return "Identity changed";
    case "sign_in_required":
      return "Verification needed";
    case "device_limit":
      return "Device limit";
    case "key_revoked":
      return "Revoked";
  }
}

export function presenceKindForPairingState(state: StockRelayPairingKind | undefined): OwnerHostPresenceKind {
  switch (state) {
    case "pending":
      return "connecting";
    case "host_update_required":
      return "host_update_required";
    case "identity_changed":
      return "identity_changed";
    case "sign_in_required":
      return "sign_in_required";
    case "device_limit":
      return "device_limit";
    case "key_revoked":
      return "key_revoked";
    case "manual_pairing_required":
    default:
      return "not_paired";
  }
}

export type OwnerHostTrustSource = "local" | "account" | "sas" | null;

export type OwnerControlKeyStatusKind =
  | "ready"
  | "sign_in_required"
  | "key_revoked"
  | "device_limit"
  | "manual_pairing_required"
  | "stale_context"
  | null;

export interface OwnerHostEntry {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly label: string;
  readonly isLocalMac: boolean;
  readonly paired: boolean;
  readonly online: boolean;
  readonly lastSeenAt: string | null;
  readonly pairingMode: "account_auto" | "manual_sas" | null;
  readonly trustSource: OwnerHostTrustSource;
  readonly presenceKind: OwnerHostPresenceKind;
  readonly presenceLabel: string;
  /**
   * Only read for `host_update_required`. True when the directory proves the host build is too
   * old to connect by account: it carries no hybrid identity at all. False when it carries one
   * and has published no account identity, which a current build can also do, so the row must
   * not tell the person to update. Absent means the caller did not say, and reads as proven.
   */
  readonly updateProven?: boolean;
  /** Agents bound to this host in the active workspace only. */
  readonly bindings: readonly AgentThreadBindingDescriptor[];
}

export interface OwnerHostBindingEntry {
  readonly host: OwnerHostEntry;
  readonly binding: AgentThreadBindingDescriptor;
}

export interface OwnerHostDirectorySnapshot {
  readonly scopeKey: string | null;
  readonly workspaceId: string | null;
  readonly directoryLoaded: boolean;
  readonly keyStatusKind: OwnerControlKeyStatusKind;
  readonly hosts: readonly OwnerHostEntry[];
  readonly bindingsByPrincipalId: ReadonlyMap<string, OwnerHostBindingEntry>;
}

export const EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT: OwnerHostDirectorySnapshot = Object.freeze({
  scopeKey: null,
  workspaceId: null,
  directoryLoaded: false,
  keyStatusKind: null,
  hosts: Object.freeze([]),
  bindingsByPrincipalId: new Map(),
});

export function formatOwnerDirectoryScopeKey(
  loginId: string | null | undefined,
  workspaceId: string | null | undefined,
  viewGeneration: number | null | undefined,
): string {
  if (!loginId || !workspaceId || viewGeneration == null) return "";
  return JSON.stringify([loginId, workspaceId, viewGeneration]);
}

export interface BuildOwnerHostDirectoryInput {
  readonly scopeKey?: string | null;
  readonly ownerUserId: string;
  readonly workspaceId: string;
  readonly devices: readonly HostDeviceDescriptor[];
  readonly bindings: readonly AgentThreadBindingDescriptor[];
  readonly localDeviceId?: string | null;
  readonly localDeviceRunning?: boolean;
  readonly pairedConfigsByDeviceId: ReadonlyMap<string, RelayE2eeV2ClientConfig>;
  readonly pairingStatesByDeviceId?: ReadonlyMap<string, StockRelayPairingKind>;
  readonly trustSourcesByDeviceId?: ReadonlyMap<string, "account" | "sas">;
  readonly keyStatusKind?: OwnerControlKeyStatusKind;
  readonly nowMs?: number;
}

export interface BuiltOwnerHostDirectory {
  readonly snapshot: OwnerHostDirectorySnapshot;
  readonly pairedTargets: readonly {
    readonly host: HostDeviceDescriptor;
    readonly binding: AgentThreadBindingDescriptor;
    readonly config: RelayE2eeV2ClientConfig;
  }[];
}

export function isMatchingRelayConfig(
  host: HostDeviceDescriptor,
  workspaceId: string,
  config: RelayE2eeV2ClientConfig | null | undefined,
): config is RelayE2eeV2ClientConfig {
  if (!config || config.workspaceId !== workspaceId) return false;
  if (
    host.pqV2 &&
    (config.deviceKeyId !== host.pqV2.identityKeyId ||
      config.expectedHostFingerprintSha384 !== host.pqV2.hybridFingerprintSha384)
  ) {
    return false;
  }
  if (
    host.accountIdentity &&
    (config.deviceKeyId !== host.accountIdentity.identityKeyId ||
      config.expectedHostFingerprintSha384.toLowerCase() !==
        host.accountIdentity.hybridFingerprintSha384.toLowerCase())
  ) {
    return false;
  }
  return true;
}

/**
 * Deterministic disambiguation for devices sharing the same trimmed label:
 * keeps unique labels as-is and appends ` (2)`, ` (3)`, ... in stable order.
 */
export function disambiguateHostDeviceLabels(
  devices: readonly HostDeviceDescriptor[],
): ReadonlyMap<string, string> {
  const ordered = [...devices].sort((a, b) => {
    const aTime = a.createdAt ?? "";
    const bTime = b.createdAt ?? "";
    if (aTime !== bTime) return aTime.localeCompare(bTime);
    return a.deviceId.localeCompare(b.deviceId);
  });
  const counts = new Map<string, number>();
  for (const device of ordered) {
    const key = device.label.trim().toLowerCase();
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  const seen = new Map<string, number>();
  const labels = new Map<string, string>();
  for (const device of ordered) {
    const base = device.label.trim();
    const key = base.toLowerCase();
    const index = (seen.get(key) ?? 0) + 1;
    seen.set(key, index);
    labels.set(device.deviceId, (counts.get(key) ?? 0) > 1 && index > 1 ? `${base} (${index})` : base);
  }
  return labels;
}

export function buildOwnerHostDirectory(input: BuildOwnerHostDirectoryInput): BuiltOwnerHostDirectory {
  const nowMs = input.nowMs ?? Date.now();
  const normalizedOwner = input.ownerUserId.toLowerCase();
  const normalizedWorkspace = input.workspaceId.toLowerCase();
  const activeDevices = input.devices.filter(
    (device) => !device.revokedAt && device.ownerUserId.toLowerCase() === normalizedOwner,
  );
  const disambiguatedLabels = disambiguateHostDeviceLabels(activeDevices);
  const hosts: OwnerHostEntry[] = [];
  const bindingsByPrincipalId = new Map<string, OwnerHostBindingEntry>();
  const pairedTargets: Array<{
    readonly host: HostDeviceDescriptor;
    readonly binding: AgentThreadBindingDescriptor;
    readonly config: RelayE2eeV2ClientConfig;
  }> = [];

  for (const device of activeDevices) {
    const isLocalMac = device.deviceId.toLowerCase() === input.localDeviceId?.toLowerCase();
    const rawConfig = isLocalMac ? undefined : input.pairedConfigsByDeviceId.get(device.deviceId);
    const validConfig = !isLocalMac && isMatchingRelayConfig(device, input.workspaceId, rawConfig) ? rawConfig : null;
    const paired = isLocalMac || validConfig !== null;
    const heartbeatMs = device.lastSeenAt ? Date.parse(device.lastSeenAt) : NaN;
    const recentHeartbeat = Number.isFinite(heartbeatMs) && nowMs - heartbeatMs < OWNER_HOST_PRESENCE_WINDOW_MS;
    const online = isLocalMac ? Boolean(input.localDeviceRunning) : recentHeartbeat;
    const pairingState = isLocalMac ? undefined : input.pairingStatesByDeviceId?.get(device.deviceId);
    const presenceKind: OwnerHostPresenceKind = isLocalMac
      ? online
        ? "online"
        : "offline"
      : !paired
        ? presenceKindForPairingState(pairingState)
        : online
          ? "online"
          : "offline";
    const updateProven = !device.pqV2;
    const presenceLabel =
      presenceKind === "host_update_required" && !updateProven
        ? HOST_IDENTITY_PENDING_LABEL
        : presenceLabelForOwnerHostKind(presenceKind);

    // Include ALL non-revoked bindings on this host for the active workspace.
    const hostBindings = input.bindings.filter(
      (row) =>
        !row.revokedAt &&
        row.ownerUserId.toLowerCase() === normalizedOwner &&
        row.deviceId === device.deviceId &&
        row.deviceGeneration === device.deviceGeneration &&
        row.primaryWorkspaceId.toLowerCase() === normalizedWorkspace,
    );

    const displayLabel = disambiguatedLabels.get(device.deviceId) ?? device.label;
    const pairingMode = device.accountIdentity?.pairingMode ?? null;
    const trustSource: OwnerHostTrustSource = isLocalMac
      ? "local"
      : validConfig !== null
        ? (input.trustSourcesByDeviceId?.get(device.deviceId) ?? "sas")
        : null;
    const hostEntry: OwnerHostEntry = {
      deviceId: device.deviceId,
      deviceGeneration: device.deviceGeneration,
      label: displayLabel,
      isLocalMac,
      paired,
      online,
      lastSeenAt: device.lastSeenAt,
      pairingMode,
      trustSource,
      presenceKind,
      presenceLabel,
      ...(presenceKind === "host_update_required" ? { updateProven } : {}),
      bindings: hostBindings,
    };
    hosts.push(hostEntry);

    for (const binding of hostBindings) {
      const principalKey = binding.principalId.toLowerCase();
      const existing = bindingsByPrincipalId.get(principalKey);
      if (!existing || binding.bindingEpoch > existing.binding.bindingEpoch) {
        bindingsByPrincipalId.set(principalKey, { host: hostEntry, binding });
      }
      if (!isLocalMac && validConfig && binding.engineThreadId && !binding.channelWakeOnly) {
        pairedTargets.push({
          host: displayLabel === device.label ? device : { ...device, label: displayLabel },
          binding,
          config: validConfig,
        });
      }
    }
  }

  return {
    snapshot: {
      scopeKey: input.scopeKey ?? null,
      workspaceId: input.workspaceId,
      directoryLoaded: true,
      keyStatusKind: input.keyStatusKind ?? null,
      hosts,
      bindingsByPrincipalId,
    },
    pairedTargets,
  };
}

export interface RemoteStockCandidate {
  readonly id: string;
  readonly hostId: string;
  readonly seatId: string;
  readonly threadId: string;
  readonly presence: "connecting" | "connected" | "offline";
}

export type RemoteStockNavigationDecision =
  | { readonly kind: "stock"; readonly environmentId: string; readonly threadId: string }
  | { readonly kind: "hosts_settings" }
  | { readonly kind: "none" };

/** The host cannot be reached until something changes that Settings > Hosts & devices shows. */
export function hostNeedsSettingsAttention(host: Pick<OwnerHostEntry, "paired" | "presenceKind">): boolean {
  return (
    !host.paired &&
    host.presenceKind !== "online" &&
    host.presenceKind !== "connecting" &&
    host.presenceKind !== "offline"
  );
}

/**
 * The host has a hybrid identity and has published no account identity yet. Only the host can
 * change that, so nothing here asks the person to act.
 */
export function hostAwaitsIdentity(host: Pick<OwnerHostEntry, "presenceKind" | "updateProven">): boolean {
  return host.presenceKind === "host_update_required" && host.updateProven === false;
}

/**
 * Hosts that need the person and run an agent of this workspace. The count sits on the Settings
 * row of the navigation column. A host with no agent here is not counted: it is somebody
 * else's business in this workspace, and it still shows in Settings > Hosts & devices.
 */
export function countHostsNeedingAttention(snapshot: OwnerHostDirectorySnapshot, scopeKey: string): number {
  if (!scopeKey || snapshot.scopeKey !== scopeKey || !snapshot.directoryLoaded) return 0;
  return snapshot.hosts.filter(
    (host) =>
      !host.isLocalMac &&
      host.bindings.some((binding) => !binding.revokedAt) &&
      hostNeedsSettingsAttention(host) &&
      !hostAwaitsIdentity(host),
  ).length;
}

function isPairedRemoteStockBindingAdmitted(input: {
  readonly scopeKey: string;
  readonly hostDirectory: OwnerHostDirectorySnapshot;
  readonly entry: RemoteStockCandidate | null | undefined;
}): boolean {
  const { scopeKey, hostDirectory, entry } = input;
  if (!entry) return false;
  if (!scopeKey || hostDirectory.scopeKey !== scopeKey || !hostDirectory.directoryLoaded) {
    return false;
  }
  const hostIdKey = entry.hostId.toLowerCase();
  const seatIdKey = entry.seatId.toLowerCase();
  const host = hostDirectory.hosts.find((candidate) => candidate.deviceId.toLowerCase() === hostIdKey);
  if (!host || host.isLocalMac || !host.paired) return false;
  if (host.presenceKind !== "online" && host.presenceKind !== "offline") return false;
  return host.bindings.some(
    (binding) =>
      !binding.revokedAt &&
      !binding.channelWakeOnly &&
      binding.principalId.toLowerCase() === seatIdKey &&
      binding.engineThreadId === entry.threadId &&
      binding.deviceGeneration === host.deviceGeneration &&
      entry.id === remoteStockEnvironmentId(binding.bindingId, binding.bindingEpoch, host.deviceGeneration),
  );
}

/**
 * Admit remote stock thread navigation ONLY when:
 * 1. `hostDirectory` is loaded and matches the active `(loginId, workspaceId, viewGeneration)` scope,
 * 2. the entry's host is currently paired (not `connecting`, `identity_changed`, or any attention state),
 * 3. the host has an active non-revoked, non-channelWakeOnly directory binding matching `(seatId, threadId)`, and
 * 4. the remote transport itself is `"connected"`.
 */
export function canNavigateToRemoteStockEntry(input: {
  readonly scopeKey: string;
  readonly hostDirectory: OwnerHostDirectorySnapshot;
  readonly entry: RemoteStockCandidate | null | undefined;
}): boolean {
  if (!input.entry || input.entry.presence !== "connected") return false;
  return isPairedRemoteStockBindingAdmitted(input);
}

/**
 * Admit keeping an already-mounted remote stock thread open across transient transport reconnects
 * (`connecting` or `offline` presence) ONLY while the active scope, paired host trust, and
 * non-revoked, non-channelWakeOnly directory binding remain valid. Fails closed immediately on
 * scope change, unpairing, `identity_changed`, `key_revoked`, attention states, or binding revocation.
 */
export function canKeepActiveRemoteStockRoute(input: {
  readonly scopeKey: string;
  readonly hostDirectory: OwnerHostDirectorySnapshot;
  readonly entry: RemoteStockCandidate | null | undefined;
}): boolean {
  return isPairedRemoteStockBindingAdmitted(input);
}

/**
 * Resolve click navigation for a host-bound agent's row.
 * Never routes `connecting`, `identity_changed`, unpaired, offline, or stale-scope rows into stock.
 */
export function resolveRemoteRowNavigation(input: {
  readonly scopeKey: string;
  readonly hostDirectory: OwnerHostDirectorySnapshot;
  readonly entry: RemoteStockCandidate;
}): RemoteStockNavigationDecision {
  if (canNavigateToRemoteStockEntry(input)) {
    return { kind: "stock", environmentId: input.entry.id, threadId: input.entry.threadId };
  }
  const { scopeKey, hostDirectory, entry } = input;
  if (scopeKey && hostDirectory.scopeKey === scopeKey && hostDirectory.directoryLoaded) {
    const host = hostDirectory.hosts.find(
      (candidate) => candidate.deviceId.toLowerCase() === entry.hostId.toLowerCase(),
    );
    if (host && hostNeedsSettingsAttention(host)) {
      return { kind: "hosts_settings" };
    }
  }
  return { kind: "none" };
}

interface ThreadPlacement {
  readonly threadId: string;
  readonly hostId: string;
  readonly remoteId?: string;
}

/** Never redirect a clicked thread to a newer placement of the same channel identity. */
export function agentThreadBinding(
  directory: OwnerHostDirectorySnapshot,
  principalId: string,
  placement?: ThreadPlacement,
): OwnerHostBindingEntry | undefined {
  const key = principalId.toLowerCase();
  if (!placement) return directory.bindingsByPrincipalId.get(key);
  const host = directory.hosts.find((row) => row.deviceId === placement.hostId);
  if (!host) return undefined;
  const binding = host.bindings.find((row) => !row.revokedAt &&
    row.principalId.toLowerCase() === key && row.engineThreadId === placement.threadId &&
    (host.isLocalMac ? !placement.remoteId :
      placement.remoteId === remoteStockEnvironmentId(row.bindingId, row.bindingEpoch, host.deviceGeneration)));
  return binding && { host, binding };
}

/** Retain the same assignment while a computer starts or a browser verifies the account.
 * Local placements also have an epoch, even though they have no remote environment ID. */
export function agentAssignment(entry: OwnerHostBindingEntry | undefined): string | null {
  if (!entry || entry.binding.revokedAt || entry.binding.channelWakeOnly ||
      !entry.binding.engineThreadId || entry.binding.deviceGeneration !== entry.host.deviceGeneration ||
      entry.binding.deviceId !== entry.host.deviceId) return null;
  return remoteStockEnvironmentId(entry.binding.bindingId, entry.binding.bindingEpoch, entry.host.deviceGeneration);
}

/**
 * Resolve remote navigation for the direct-agent shortcut (`handleOpenDirectAgent`).
 * Checks current scope-matched directory trust BEFORE inspecting cached remote transports.
 */
export function resolveDirectAgentRemoteNavigation(input: {
  readonly scopeKey: string;
  readonly hostDirectory: OwnerHostDirectorySnapshot;
  readonly remote: readonly RemoteStockCandidate[];
  readonly principalId: string;
  readonly placement?: ThreadPlacement;
}): RemoteStockNavigationDecision {
  const { scopeKey, hostDirectory, remote, principalId } = input;
  if (!scopeKey || hostDirectory.scopeKey !== scopeKey || !hostDirectory.directoryLoaded) {
    return { kind: "none" };
  }
  const key = principalId.toLowerCase();
  const bindingEntry = agentThreadBinding(hostDirectory, key, input.placement);
  if (!bindingEntry || bindingEntry.host.isLocalMac) {
    return { kind: "none" };
  }
  const { host, binding } = bindingEntry;
  if (!host.paired) {
    return hostNeedsSettingsAttention(host) ? { kind: "hosts_settings" } : { kind: "none" };
  }
  if (!binding.engineThreadId) {
    return { kind: "none" };
  }
  const hostIdKey = host.deviceId.toLowerCase();
  const matchedRemote = remote.find(
    (entry) =>
      entry.hostId.toLowerCase() === hostIdKey &&
      entry.seatId.toLowerCase() === key &&
      entry.threadId === binding.engineThreadId &&
      canNavigateToRemoteStockEntry({ scopeKey, hostDirectory, entry }),
  );
  if (matchedRemote) {
    return { kind: "stock", environmentId: matchedRemote.id, threadId: matchedRemote.threadId };
  }
  return { kind: "none" };
}

/**
 * Finds a paired, online remote stock entry that is currently connecting for `principalId` in the
 * active scope so direct-agent clicks can wait for the tunnel instead of falling through to DMs.
 * Never admits navigation directly; callers must still gate navigation with `canNavigateToRemoteStockEntry`.
 */
export function findConnectingRemoteStockCandidate<T extends RemoteStockCandidate>(input: {
  readonly scopeKey: string;
  readonly hostDirectory: OwnerHostDirectorySnapshot;
  readonly remote: readonly T[];
  readonly principalId: string;
  readonly placement?: ThreadPlacement;
}): T | null {
  const { scopeKey, hostDirectory, remote, principalId } = input;
  if (!scopeKey || hostDirectory.scopeKey !== scopeKey || !hostDirectory.directoryLoaded) {
    return null;
  }
  const key = principalId.toLowerCase();
  const bindingEntry = agentThreadBinding(hostDirectory, key, input.placement);
  if (!bindingEntry || bindingEntry.host.isLocalMac) {
    return null;
  }
  const { host, binding } = bindingEntry;
  if (!host.paired || host.presenceKind !== "online" || binding.revokedAt || binding.channelWakeOnly || !binding.engineThreadId) {
    return null;
  }
  const expectedEnvId = remoteStockEnvironmentId(binding.bindingId, binding.bindingEpoch, host.deviceGeneration);
  const hostIdKey = host.deviceId.toLowerCase();
  return (
    remote.find(
      (entry) =>
        entry.presence === "connecting" &&
        entry.id === expectedEnvId &&
        entry.hostId.toLowerCase() === hostIdKey &&
        entry.seatId.toLowerCase() === key &&
        entry.threadId === binding.engineThreadId,
    ) ?? null
  );
}
