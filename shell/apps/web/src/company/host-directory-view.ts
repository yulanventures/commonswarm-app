/**
 * Pure owner host directory presenter for Web and Desktop sidebars.
 *
 * Exposes the owner's authorized host devices and ALL active workspace agent
 * bindings (including multiple agents on the same host and unpaired hosts)
 * without opening any relay connection or bypassing E2EE pairing.
 */
import type {
  AgentThreadBindingDescriptor,
  HostDeviceDescriptor,
} from "../../../../packages/session-client/src/types.ts";
import type { RelayE2eeV2ClientConfig } from "../../../../packages/session-client/src/relay-e2ee-v2.ts";

export const OWNER_HOST_PRESENCE_WINDOW_MS = 90_000;

export type OwnerHostPresenceKind = "online" | "connecting" | "offline" | "not_paired";

export interface OwnerHostEntry {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly label: string;
  readonly isLocalMac: boolean;
  readonly paired: boolean;
  readonly online: boolean;
  readonly lastSeenAt: string | null;
  readonly presenceKind: OwnerHostPresenceKind;
  readonly presenceLabel: string;
  readonly bindings: readonly AgentThreadBindingDescriptor[];
}

export interface OwnerHostBindingEntry {
  readonly host: OwnerHostEntry;
  readonly binding: AgentThreadBindingDescriptor;
}

export interface OwnerHostDirectorySnapshot {
  readonly scopeKey: string | null;
  readonly workspaceId: string | null;
  readonly hosts: readonly OwnerHostEntry[];
  readonly bindingsByPrincipalId: ReadonlyMap<string, OwnerHostBindingEntry>;
}

export const EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT: OwnerHostDirectorySnapshot = Object.freeze({
  scopeKey: null,
  workspaceId: null,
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
    const isLocalMac = Boolean(input.localDeviceId && device.deviceId === input.localDeviceId);
    const rawConfig = isLocalMac ? undefined : input.pairedConfigsByDeviceId.get(device.deviceId);
    const validConfig = !isLocalMac && isMatchingRelayConfig(device, input.workspaceId, rawConfig) ? rawConfig : null;
    const paired = isLocalMac || validConfig !== null;
    const heartbeatMs = device.lastSeenAt ? Date.parse(device.lastSeenAt) : NaN;
    const recentHeartbeat = Number.isFinite(heartbeatMs) && nowMs - heartbeatMs < OWNER_HOST_PRESENCE_WINDOW_MS;
    const online = isLocalMac ? Boolean(input.localDeviceRunning) : recentHeartbeat;
    const presenceKind: OwnerHostPresenceKind = isLocalMac
      ? online
        ? "online"
        : "offline"
      : !paired
        ? "not_paired"
        : online
          ? "online"
          : "offline";
    const presenceLabel =
      presenceKind === "online"
        ? "Online"
        : presenceKind === "not_paired"
          ? "Pair host"
          : "Offline";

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
    const hostEntry: OwnerHostEntry = {
      deviceId: device.deviceId,
      deviceGeneration: device.deviceGeneration,
      label: displayLabel,
      isLocalMac,
      paired,
      online,
      lastSeenAt: device.lastSeenAt,
      presenceKind,
      presenceLabel,
      bindings: hostBindings,
    };
    hosts.push(hostEntry);

    for (const binding of hostBindings) {
      const principalKey = binding.principalId.toLowerCase();
      const existing = bindingsByPrincipalId.get(principalKey);
      if (!existing || binding.bindingEpoch > existing.binding.bindingEpoch) {
        bindingsByPrincipalId.set(principalKey, { host: hostEntry, binding });
      }
      if (!isLocalMac && validConfig && binding.engineThreadId) {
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
      hosts,
      bindingsByPrincipalId,
    },
    pairedTargets,
  };
}
