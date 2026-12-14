/**
 * Pure, strictly sanitized telemetry model for Settings > Debug.
 *
 * Security invariants:
 * - Never includes tokens, cookies, credentials, keys, SAS fingerprints, user IDs, emails,
 *   message bodies, attachment names, or local filesystem paths.
 * - Synchronously fences all account/workspace/host data to the active `(loginId, workspaceId, viewGeneration)` scope.
 * - Redacts `foreign_owner` (and any non-owned local host) to state + hostProfile only.
 * - Re-sanitizes every diagnostic log entry through `sanitizeDiagnosticEntry`.
 */
import {
  sanitizeDiagnosticEntry,
  sanitizeDiagnosticText,
  type DesktopDebugLogSnapshot,
  type DiagnosticLogEntry,
} from "../../../../packages/contracts/src/index.ts";
import type { DesktopLocalHostStatusSnapshot } from "../agents/desktop-onboarding.ts";
import type { DesktopLocalHostingState } from "../desktop-bridge.ts";
import type { RemoteStockEnvironment } from "../upstream-shims/lib/stock-remote.ts";
import type {
  OwnerControlKeyStatusKind,
  OwnerHostDirectorySnapshot,
  OwnerHostPresenceKind,
  OwnerHostTrustSource,
} from "./host-directory-view.ts";
import { formatShortOpaqueId } from "./hosts-settings-model.ts";

export const MAX_DEBUG_VISIBLE_ENTRIES = 50;

export interface DebugLocalHostTelemetry {
  readonly state: DesktopLocalHostingState | "error" | "starting";
  readonly hostProfile: "embedded" | "hardened" | "external";
  readonly ownedByThisAccount: boolean;
  readonly shortDeviceId: string | null;
  readonly deviceGeneration: number | null;
  readonly pairingMode: "account_auto" | "manual_sas" | null;
  readonly engineReady: boolean | null;
  readonly brokerReady: boolean | null;
  readonly relayReady: boolean | null;
}

export interface DebugHostTelemetryRow {
  readonly deviceId: string;
  readonly shortDeviceId: string;
  readonly label: string;
  readonly deviceGeneration: number;
  readonly isLocalMac: boolean;
  readonly presenceKind: OwnerHostPresenceKind;
  readonly pairingMode: "account_auto" | "manual_sas" | "legacy";
  readonly trustSource: OwnerHostTrustSource | "none";
  readonly relayPresence: "connected" | "connecting" | "offline" | "none";
  readonly boundAgentCount: number;
  readonly lastSeenAt: string | null;
}

export interface DebugSettingsView {
  readonly runtime: "desktop" | "web";
  readonly appVersion: string;
  readonly platform: string | null;
  readonly arch: string | null;
  readonly directoryLoaded: boolean;
  readonly keyStatusLabel: string;
  readonly localHost: DebugLocalHostTelemetry | null;
  readonly hosts: readonly DebugHostTelemetryRow[];
  readonly entries: readonly DiagnosticLogEntry[];
}

export interface BuildDebugSettingsViewInput {
  readonly scopeKey: string;
  readonly currentUserId?: string | null;
  readonly isDesktop: boolean;
  readonly desktopLogSnapshot: DesktopDebugLogSnapshot | null;
  readonly localHostStatus: {
    readonly scopeKey: string;
    readonly status: DesktopLocalHostStatusSnapshot | null;
  } | null;
  readonly hostDirectory: OwnerHostDirectorySnapshot;
  readonly remoteEnvironments: readonly RemoteStockEnvironment[];
  readonly rendererEntries: readonly DiagnosticLogEntry[];
}

function formatKeyStatusLabel(kind: OwnerControlKeyStatusKind): string {
  switch (kind) {
    case "ready":
      return "Ready";
    case "sign_in_required":
      return "Fresh sign-in required";
    case "key_revoked":
      return "Key revoked";
    case "device_limit":
      return "Device limit reached";
    case "manual_pairing_required":
      return "Manual pairing only";
    case "stale_context":
      return "Refreshing";
    default:
      return "Not checked";
  }
}

function isServerAccountAutoActiveForLocalHost(
  status: DesktopLocalHostStatusSnapshot,
  scopedDirectory: OwnerHostDirectorySnapshot | null,
): boolean {
  if (!scopedDirectory?.directoryLoaded || scopedDirectory.keyStatusKind === "manual_pairing_required") {
    return false;
  }
  const deviceId = (status.hosting?.deviceId ?? status.deviceId)?.toLowerCase() ?? null;
  const deviceGeneration = status.hosting?.deviceGeneration ?? status.deviceGeneration;
  if (!deviceId || deviceGeneration == null) return false;
  const dirHost = scopedDirectory.hosts.find(
    (host) =>
      host.deviceId.toLowerCase() === deviceId &&
      host.deviceGeneration === deviceGeneration,
  );
  return Boolean(dirHost && dirHost.pairingMode !== null);
}

function buildLocalHostTelemetry(
  status: DesktopLocalHostStatusSnapshot | null,
  currentUserId: string | null | undefined,
  scopedDirectory: OwnerHostDirectorySnapshot | null,
): DebugLocalHostTelemetry | null {
  if (!status) return null;
  if (status.hosting) {
    const h = status.hosting;
    // Strict non-leakage for another account's host or unowned/ambiguous state.
    if (!h.ownedByThisAccount || h.state === "foreign_owner" || h.state === "ambiguous_state") {
      return {
        state: h.state,
        hostProfile: h.hostProfile,
        ownedByThisAccount: false,
        shortDeviceId: null,
        deviceGeneration: null,
        pairingMode: null,
        engineReady: null,
        brokerReady: null,
        relayReady: null,
      };
    }
    const serverActive = isServerAccountAutoActiveForLocalHost(status, scopedDirectory);
    const effectivePairingMode =
      h.pairingMode === null
        ? null
        : serverActive
          ? h.pairingMode
          : "manual_sas";
    return {
      state: h.state === "stopped" && h.hostProfile === "embedded" &&
        (status.state === "error" || status.state === "starting") ? status.state : h.state,
      hostProfile: h.hostProfile,
      ownedByThisAccount: true,
      shortDeviceId: formatShortOpaqueId(h.deviceId),
      deviceGeneration: h.deviceGeneration,
      pairingMode: effectivePairingMode,
      engineReady: status.engineReady,
      brokerReady: status.brokerReady,
      relayReady: status.relayReady,
    };
  }

  // Legacy snapshots without `hosting` require affirmative ownership match against currentUserId.
  const normalizedCurrent =
    typeof currentUserId === "string" && currentUserId.trim().length > 0
      ? currentUserId.trim().toLowerCase()
      : null;
  const normalizedOwner =
    typeof status.ownerUserId === "string" && status.ownerUserId.trim().length > 0
      ? status.ownerUserId.trim().toLowerCase()
      : null;
  const owned =
    normalizedCurrent !== null &&
    normalizedOwner !== null &&
    normalizedCurrent === normalizedOwner;
  const knownForeignOwner =
    normalizedCurrent !== null &&
    normalizedOwner !== null &&
    normalizedCurrent !== normalizedOwner;

  return {
    state: knownForeignOwner
      ? "foreign_owner"
      : status.state === "running"
        ? "running"
        : status.state === "needs_setup" || status.state === "idle"
          ? "uninitialized"
          : "stopped",
    hostProfile: status.mode,
    ownedByThisAccount: owned,
    shortDeviceId: owned ? formatShortOpaqueId(status.deviceId) : null,
    deviceGeneration: owned ? status.deviceGeneration : null,
    pairingMode: null,
    engineReady: owned ? status.engineReady : null,
    brokerReady: owned ? status.brokerReady : null,
    relayReady: owned ? status.relayReady : null,
  };
}

function aggregateRelayPresenceForHost(
  deviceId: string,
  remotes: readonly RemoteStockEnvironment[],
): "connected" | "connecting" | "offline" | "none" {
  let seenConnecting = false;
  let seenOffline = false;
  for (const env of remotes) {
    if (env.hostId !== deviceId) continue;
    if (env.presence === "connected") return "connected";
    if (env.presence === "connecting") seenConnecting = true;
    if (env.presence === "offline") seenOffline = true;
  }
  if (seenConnecting) return "connecting";
  if (seenOffline) return "offline";
  return "none";
}

export function buildDebugSettingsView(input: BuildDebugSettingsViewInput): DebugSettingsView {
  const scopeMatchesDirectory =
    Boolean(input.scopeKey) && input.hostDirectory.scopeKey === input.scopeKey;
  const scopedDirectory = scopeMatchesDirectory ? input.hostDirectory : null;
  const scopedLocalStatus =
    input.scopeKey && input.localHostStatus?.scopeKey === input.scopeKey
      ? input.localHostStatus.status
      : null;

  const hosts: DebugHostTelemetryRow[] = scopedDirectory
    ? scopedDirectory.hosts.map((host) => ({
        deviceId: host.deviceId,
        shortDeviceId: formatShortOpaqueId(host.deviceId) ?? "unknown",
        label: sanitizeDiagnosticText(host.label, 80) || "Host",
        deviceGeneration: host.deviceGeneration,
        isLocalMac: host.isLocalMac,
        presenceKind: host.presenceKind,
        pairingMode: host.pairingMode ?? "legacy",
        trustSource: host.trustSource ?? "none",
        relayPresence: host.isLocalMac
          ? "none"
          : aggregateRelayPresenceForHost(host.deviceId, input.remoteEnvironments),
        boundAgentCount: host.bindings.length,
        lastSeenAt: host.lastSeenAt,
      }))
    : [];

  const combinedEntries: DiagnosticLogEntry[] = [
    ...(input.desktopLogSnapshot?.entries ?? []),
    ...input.rendererEntries,
  ]
    .map((entry) => sanitizeDiagnosticEntry(entry))
    .sort((a, b) => b.timestamp.localeCompare(a.timestamp))
    .slice(0, MAX_DEBUG_VISIBLE_ENTRIES);

  const rawVersion = input.desktopLogSnapshot?.appVersion ?? scopedLocalStatus?.appVersion ?? null;
  const safeVersion =
    typeof rawVersion === "string" && /^[A-Za-z0-9._+-]{1,48}$/.test(rawVersion.trim())
      ? rawVersion.trim()
      : input.isDesktop
        ? "desktop"
        : "web";

  return {
    runtime: input.isDesktop ? "desktop" : "web",
    appVersion: safeVersion,
    platform: input.desktopLogSnapshot?.platform ?? null,
    arch: input.desktopLogSnapshot?.arch ?? null,
    directoryLoaded: Boolean(scopedDirectory?.directoryLoaded),
    keyStatusLabel: formatKeyStatusLabel(scopedDirectory?.keyStatusKind ?? null),
    localHost: input.isDesktop ? buildLocalHostTelemetry(scopedLocalStatus, input.currentUserId, scopedDirectory) : null,
    hosts,
    entries: combinedEntries,
  };
}
