/**
 * Pure presentation models for Settings > Hosts & devices and Control keys.
 *
 * Security invariants:
 * - `foreign_owner` never exposes deviceId, deviceGeneration, pairingMode, fingerprint, or actions.
 * - Host removal is enabled ONLY when the host directory is freshly loaded for the active scope.
 *   The directory lists the signed-in owner's devices alone, and the server checks the owner
 *   again. An online host can be removed: a duplicate enrollment is online by nature. Removal
 *   revokes the device and every agent binding on it for good, so the caller must confirm it
 *   with `presentHostRemovalConfirm`.
 * - Manual pairing is surfaced only for `manual_pairing_required` (`not_paired`) or fail-closed
 *   `identity_changed` verification, never forced onto `account_auto` hosts.
 */
import { localHostStartFailure, type DesktopLocalHostStatusSnapshot } from "../agents/desktop-onboarding.ts";
import type { DesktopLocalHostingState, DesktopLocalHostingStatus } from "../desktop-bridge.ts";
import type { StatusTone } from "../kit/index.ts";
import {
  HOST_IDENTITY_PENDING_LABEL,
  type OwnerHostEntry,
  type OwnerHostPresenceKind,
} from "./host-directory-view.ts";

export function formatShortOpaqueId(id: string | null | undefined): string | null {
  if (typeof id !== "string") return null;
  const trimmed = id.trim().toLowerCase();
  if (!trimmed) return null;
  return trimmed.slice(0, 8);
}

/**
 * Return the local installation control key ID ONLY when the local host snapshot
 * is affirmatively owned by the active account. Legacy snapshots without `hosting`
 * require a non-empty case-insensitive match between `currentUserId` and `status.ownerUserId`.
 */
export function selectOwnedInstallationKeyId(
  status: DesktopLocalHostStatusSnapshot | null | undefined,
  currentUserId?: string | null,
): string | null {
  if (!status) return null;
  const rawKeyId = status.installationKey?.keyId;
  if (typeof rawKeyId !== "string") return null;
  const keyId = rawKeyId.trim();
  if (!keyId) return null;
  if (status.hosting) {
    if (
      status.hosting.ownedByThisAccount === true &&
      status.hosting.state !== "foreign_owner" &&
      status.hosting.state !== "ambiguous_state"
    ) {
      return keyId;
    }
    return null;
  }
  const normalizedCurrent =
    typeof currentUserId === "string" && currentUserId.trim().length > 0
      ? currentUserId.trim().toLowerCase()
      : null;
  const normalizedOwner =
    typeof status.ownerUserId === "string" && status.ownerUserId.trim().length > 0
      ? status.ownerUserId.trim().toLowerCase()
      : null;
  if (normalizedCurrent !== null && normalizedOwner !== null && normalizedCurrent === normalizedOwner) {
    return keyId;
  }
  return null;
}

export interface LocalHostingCardView {
  readonly state: DesktopLocalHostingState;
  readonly hostProfile: "embedded" | "hardened" | "external";
  readonly ownedByThisAccount: boolean;
  readonly badgeLabel: string;
  readonly badgeTone: StatusTone;
  readonly message: string | null;
  readonly shortDeviceId: string | null;
  readonly deviceGeneration: number | null;
  /** Effective pairing mode in force (`manual_sas` while server-side `account_auto` is off). */
  readonly pairingMode: "account_auto" | "manual_sas" | null;
  /** Stored local preference from `policy.json` (preserved untouched while server `account_auto` is off). */
  readonly configuredPairingMode: "account_auto" | "manual_sas" | null;
  readonly serverAccountAutoActive: boolean;
  readonly showPairingModeRow: boolean;
  readonly canStop: boolean;
  readonly canResume: boolean;
  readonly canSetup: boolean;
  readonly setupFreshIdentity: boolean;
  readonly setupLabel: string | null;
  readonly canTogglePairingMode: boolean;
  readonly canShowLocalManualPair: boolean;
  readonly canRefresh: boolean;
}

export interface PresentLocalHostingCardOptions {
  readonly serverAccountAutoActive?: boolean;
}

function presentFromHostingStatus(
  hosting: DesktopLocalHostingStatus,
  serverAccountAutoActive: boolean,
): LocalHostingCardView {
  const isEmbedded = hosting.hostProfile === "embedded";
  const own = hosting.ownedByThisAccount;
  const shortDeviceId = own ? formatShortOpaqueId(hosting.deviceId) : null;
  const deviceGeneration = own ? hosting.deviceGeneration : null;

  switch (hosting.state) {
    case "foreign_owner":
      return {
        state: "foreign_owner",
        hostProfile: hosting.hostProfile,
        ownedByThisAccount: false,
        badgeLabel: "Another account",
        badgeTone: "idle",
        message: "Managed by another account on this Mac.",
        shortDeviceId: null,
        deviceGeneration: null,
        pairingMode: null,
        configuredPairingMode: null,
        serverAccountAutoActive: false,
        showPairingModeRow: false,
        canStop: false,
        canResume: false,
        canSetup: false,
        setupFreshIdentity: false,
        setupLabel: null,
        canTogglePairingMode: false,
        canShowLocalManualPair: false,
        canRefresh: false,
      };
    case "ambiguous_state":
      return {
        state: "ambiguous_state",
        hostProfile: hosting.hostProfile,
        ownedByThisAccount: false,
        badgeLabel: "Needs attention",
        badgeTone: "needs-you",
        message: "Local host state could not be verified.",
        shortDeviceId: null,
        deviceGeneration: null,
        pairingMode: null,
        configuredPairingMode: null,
        serverAccountAutoActive: false,
        showPairingModeRow: false,
        canStop: false,
        canResume: false,
        canSetup: false,
        setupFreshIdentity: false,
        setupLabel: null,
        canTogglePairingMode: false,
        canShowLocalManualPair: false,
        canRefresh: true,
      };
    case "running":
      if (isEmbedded && own) {
        const effectivePairingMode: "account_auto" | "manual_sas" | null =
          hosting.pairingMode === null
            ? null
            : serverAccountAutoActive
              ? hosting.pairingMode
              : "manual_sas";
        return {
          state: "running",
          hostProfile: hosting.hostProfile,
          ownedByThisAccount: true,
          badgeLabel: "Online",
          badgeTone: "working",
          message: null,
          shortDeviceId,
          deviceGeneration,
          pairingMode: effectivePairingMode,
          configuredPairingMode: hosting.pairingMode,
          serverAccountAutoActive,
          showPairingModeRow: effectivePairingMode !== null,
          canStop: true,
          canResume: false,
          canSetup: false,
          setupFreshIdentity: false,
          setupLabel: null,
          canTogglePairingMode: serverAccountAutoActive && effectivePairingMode !== null,
          canShowLocalManualPair: true,
          canRefresh: false,
        };
      }
      return {
        state: "running",
        hostProfile: hosting.hostProfile,
        ownedByThisAccount: own,
        badgeLabel: "Online",
        badgeTone: "working",
        message:
          hosting.hostProfile === "hardened"
            ? "Managed by a hardened CLI host."
            : "Managed by an external CLI host.",
        shortDeviceId,
        deviceGeneration,
        pairingMode: own
          ? hosting.pairingMode === null
            ? null
            : serverAccountAutoActive
              ? hosting.pairingMode
              : "manual_sas"
          : null,
        configuredPairingMode: own ? hosting.pairingMode : null,
        serverAccountAutoActive: own && serverAccountAutoActive,
        showPairingModeRow: false,
        canStop: false,
        canResume: false,
        canSetup: false,
        setupFreshIdentity: false,
        setupLabel: null,
        canTogglePairingMode: false,
        canShowLocalManualPair: false,
        canRefresh: false,
      };
    case "stopped_by_owner":
      return {
        state: "stopped_by_owner",
        hostProfile: hosting.hostProfile,
        ownedByThisAccount: own,
        badgeLabel: "Stopped",
        badgeTone: "idle",
        message: "Hosting is paused on this Mac.",
        shortDeviceId,
        deviceGeneration,
        pairingMode: null,
        configuredPairingMode: null,
        serverAccountAutoActive: false,
        showPairingModeRow: false,
        canStop: false,
        canResume: isEmbedded && own,
        canSetup: false,
        setupFreshIdentity: false,
        setupLabel: null,
        canTogglePairingMode: false,
        canShowLocalManualPair: false,
        canRefresh: false,
      };
    case "stopped":
      return {
        state: "stopped",
        hostProfile: hosting.hostProfile,
        ownedByThisAccount: own,
        badgeLabel: isEmbedded && own ? "Waiting" : "Stopped",
        badgeTone: "idle",
        message: !isEmbedded
          ? hosting.hostProfile === "hardened"
            ? "Hardened CLI host is stopped."
            : "External CLI host is stopped."
          : "Waiting for cloud confirmation before starting.",
        shortDeviceId,
        deviceGeneration,
        pairingMode: null,
        configuredPairingMode: null,
        serverAccountAutoActive: false,
        showPairingModeRow: false,
        canStop: false,
        canResume: false,
        canSetup: false,
        setupFreshIdentity: false,
        setupLabel: null,
        canTogglePairingMode: false,
        canShowLocalManualPair: false,
        canRefresh: true,
      };
    case "revoked":
      return {
        state: "revoked",
        hostProfile: hosting.hostProfile,
        ownedByThisAccount: own,
        badgeLabel: "Removed",
        badgeTone: "needs-you",
        message: "This Mac was removed from your account.",
        shortDeviceId,
        deviceGeneration,
        pairingMode: null,
        configuredPairingMode: null,
        serverAccountAutoActive: false,
        showPairingModeRow: false,
        canStop: false,
        canResume: false,
        canSetup: isEmbedded,
        setupFreshIdentity: true,
        setupLabel: "Connect this Mac",
        canTogglePairingMode: false,
        canShowLocalManualPair: false,
        canRefresh: false,
      };
    case "uninitialized":
      return {
        state: "uninitialized",
        hostProfile: hosting.hostProfile,
        ownedByThisAccount: false,
        badgeLabel: "Not set up",
        badgeTone: "idle",
        message: null,
        shortDeviceId: null,
        deviceGeneration: null,
        pairingMode: null,
        configuredPairingMode: null,
        serverAccountAutoActive: false,
        showPairingModeRow: false,
        canStop: false,
        canResume: false,
        canSetup: isEmbedded,
        setupFreshIdentity: false,
        setupLabel: "Set up local host",
        canTogglePairingMode: false,
        canShowLocalManualPair: false,
        canRefresh: false,
      };
  }
}

export function presentLocalHostingCard(
  status: DesktopLocalHostStatusSnapshot | null | undefined,
  currentUserId?: string | null,
  options?: PresentLocalHostingCardOptions,
): LocalHostingCardView | null {
  if (!status) return null;
  const serverAccountAutoActive = options?.serverAccountAutoActive === true;
  if (status.hosting) {
    const card = presentFromHostingStatus(status.hosting, serverAccountAutoActive);
    const failure = localHostStartFailure(status);
    if (failure) {
      return { ...card, badgeLabel: "Offline", badgeTone: "needs-you", message: failure, canResume: true };
    }
    if (card.state === "stopped" && card.ownedByThisAccount && card.hostProfile === "embedded" && status.state === "starting") {
      return { ...card, badgeLabel: "Starting", message: null };
    }
    return card;
  }
  const isEmbedded = status.mode === "embedded";
  const normalizedCurrent =
    typeof currentUserId === "string" && currentUserId.trim().length > 0
      ? currentUserId.trim().toLowerCase()
      : null;
  const normalizedOwner =
    typeof status.ownerUserId === "string" && status.ownerUserId.trim().length > 0
      ? status.ownerUserId.trim().toLowerCase()
      : null;
  // Legacy snapshots without `hosting` must prove ownership against the current account;
  // any foreign or unverified snapshot fails closed to state + hostProfile with zero actions.
  const affirmativelyOwned =
    normalizedCurrent !== null &&
    normalizedOwner !== null &&
    normalizedCurrent === normalizedOwner;
  const knownForeignOwner =
    normalizedCurrent !== null &&
    normalizedOwner !== null &&
    normalizedCurrent !== normalizedOwner;

  if (knownForeignOwner) {
    return {
      state: "foreign_owner",
      hostProfile: status.mode,
      ownedByThisAccount: false,
      badgeLabel: "Another account",
      badgeTone: "idle",
      message: "Signed in as a different account on this Mac.",
      shortDeviceId: null,
      deviceGeneration: null,
      pairingMode: null,
      configuredPairingMode: null,
      serverAccountAutoActive: false,
      showPairingModeRow: false,
      canStop: false,
      canResume: false,
      canSetup: false,
      setupFreshIdentity: false,
      setupLabel: null,
      canTogglePairingMode: false,
      canShowLocalManualPair: false,
      canRefresh: false,
    };
  }

  if (status.state === "running") {
    return {
      state: "running",
      hostProfile: status.mode,
      ownedByThisAccount: affirmativelyOwned,
      badgeLabel: "Online",
      badgeTone: "working",
      message: null,
      shortDeviceId: affirmativelyOwned ? formatShortOpaqueId(status.deviceId) : null,
      deviceGeneration: affirmativelyOwned ? status.deviceGeneration : null,
      pairingMode: null,
      configuredPairingMode: null,
      serverAccountAutoActive: false,
      showPairingModeRow: false,
      canStop: false,
      canResume: false,
      canSetup: false,
      setupFreshIdentity: false,
      setupLabel: null,
      canTogglePairingMode: false,
      canShowLocalManualPair: isEmbedded && affirmativelyOwned,
      canRefresh: false,
    };
  }
  if (status.state === "needs_setup" || status.state === "idle") {
    const canSetupLegacy =
      isEmbedded && normalizedOwner === null && status.deviceId === null && normalizedCurrent !== null;
    return {
      state: "uninitialized",
      hostProfile: status.mode,
      ownedByThisAccount: false,
      badgeLabel: "Not set up",
      badgeTone: "idle",
      message: null,
      shortDeviceId: null,
      deviceGeneration: null,
      pairingMode: null,
      configuredPairingMode: null,
      serverAccountAutoActive: false,
      showPairingModeRow: false,
      canStop: false,
      canResume: false,
      canSetup: canSetupLegacy,
      setupFreshIdentity: canSetupLegacy && status.enrollmentRevoked === true,
      setupLabel: canSetupLegacy
        ? status.enrollmentRevoked
          ? "Connect this Mac"
          : "Set up local host"
        : null,
      canTogglePairingMode: false,
      canShowLocalManualPair: false,
      canRefresh: false,
    };
  }
  return {
    state: "stopped",
    hostProfile: status.mode,
    ownedByThisAccount: affirmativelyOwned,
    badgeLabel: status.state === "starting" ? "Starting" : "Stopped",
    badgeTone: affirmativelyOwned && status.state === "error" ? "needs-you" : "idle",
    message: affirmativelyOwned && status.state === "error" ? (status.errorMessage || "Local host could not start.") : null,
    shortDeviceId: affirmativelyOwned ? formatShortOpaqueId(status.deviceId) : null,
    deviceGeneration: affirmativelyOwned ? status.deviceGeneration : null,
    pairingMode: null,
    configuredPairingMode: null,
    serverAccountAutoActive: false,
    showPairingModeRow: false,
    canStop: false,
    canResume: false,
    canSetup: false,
    setupFreshIdentity: false,
    setupLabel: null,
    canTogglePairingMode: false,
    canShowLocalManualPair: false,
    canRefresh: affirmativelyOwned,
  };
}

export type LocalOwnerActionKind = "stop" | "resume" | "pairing_mode" | "setup";

export function mapLocalOwnerActionError(
  error: { readonly code?: string; readonly message?: string } | null | undefined,
  action: LocalOwnerActionKind,
): { readonly message: string | null; readonly cancelled: boolean } {
  const code = typeof error?.code === "string" ? error.code.trim().toLowerCase() : "";
  if (code === "confirmation_declined") {
    return { message: null, cancelled: true };
  }
  if (code === "local_host_unconfirmed") {
    return {
      message: "Hosting could not be confirmed offline. Reconnect and try again.",
      cancelled: false,
    };
  }
  if (code === "local_host_busy") {
    return {
      message: "This Mac's host is busy. Try again in a moment.",
      cancelled: false,
    };
  }
  if (code === "not_local_owner") {
    return {
      message: "Sign in as the owner of this Mac's host.",
      cancelled: false,
    };
  }
  if (code === "local_host_unavailable") {
    if (action === "resume") {
      return { message: "This Mac's host cannot be resumed.", cancelled: false };
    }
    if (action === "pairing_mode") {
      return { message: "Start this Mac's host before changing connection mode.", cancelled: false };
    }
    return { message: "This Mac's host is not available for this action.", cancelled: false };
  }
  switch (action) {
    case "stop":
      return { message: "Could not stop hosting on this Mac.", cancelled: false };
    case "resume":
      return { message: "Could not resume hosting on this Mac.", cancelled: false };
    case "pairing_mode":
      return { message: "Could not update the connection mode.", cancelled: false };
    case "setup":
      return { message: "Could not set up the local host.", cancelled: false };
  }
}

export type OwnerHostRowActionKind =
  | "none"
  | "pair"
  | "pair_manual_warning"
  | "verify_client"
  | "control_keys";

export interface OwnerHostRowView {
  readonly deviceId: string;
  readonly shortDeviceId: string | null;
  readonly deviceGeneration: number;
  readonly label: string;
  readonly isLocalMac: boolean;
  readonly badgeLabel: string;
  readonly badgeTone: StatusTone;
  readonly pairingModeLabel: string | null;
  readonly agentCount: number;
  readonly presenceKind: OwnerHostPresenceKind;
  readonly actionKind: OwnerHostRowActionKind;
  readonly note: string | null;
  readonly canRemove: boolean;
}

export function presentOwnerHostRow(
  host: OwnerHostEntry,
  options: {
    readonly directoryLoaded: boolean;
    readonly remotePresence?: "connected" | "connecting" | "offline" | null;
  },
): OwnerHostRowView {
  let effectiveKind: OwnerHostPresenceKind = host.presenceKind;
  if (!host.isLocalMac && host.paired && options.remotePresence) {
    if (options.remotePresence === "connected") effectiveKind = "online";
    else if (options.remotePresence === "connecting") effectiveKind = "connecting";
    else if (options.remotePresence === "offline") effectiveKind = "offline";
  }

  let badgeLabel = host.presenceLabel;
  let badgeTone: StatusTone = "idle";
  let actionKind: OwnerHostRowActionKind = "none";
  let note: string | null = null;

  switch (effectiveKind) {
    case "online":
      badgeLabel = "Online";
      badgeTone = "working";
      break;
    case "connecting":
      badgeLabel = "Connecting";
      badgeTone = "idle";
      break;
    case "offline":
      badgeLabel = "Offline";
      badgeTone = "idle";
      break;
    case "not_paired":
      badgeLabel = "Manual pairing";
      badgeTone = "needs-you";
      actionKind = "pair";
      break;
    case "host_update_required":
      if (host.updateProven === false) {
        // The host has a hybrid identity and has published no account identity. A current build
        // does that too, so "Update host" would be a guess.
        badgeLabel = HOST_IDENTITY_PENDING_LABEL;
        badgeTone = "idle";
        note = "Waiting for CommonSwarm to finish connecting.";
      } else {
        badgeLabel = "Update host";
        badgeTone = "needs-you";
        note = `Update CommonSwarm on ${host.label}.`;
      }
      break;
    case "identity_changed":
      badgeLabel = "Identity changed";
      badgeTone = "needs-you";
      actionKind = "pair_manual_warning";
      note = "Host key changed. Verify this machine before pairing.";
      break;
    case "sign_in_required":
      // Account verification belongs to the viewing client. A ticket heartbeat
      // is evidence of recent contact, not proof of a working connection.
      badgeLabel = host.online ? "Recently active" : "Offline";
      actionKind = "verify_client";
      if (!host.online) note = `Open CommonSwarm on ${host.label}.`;
      break;
    case "device_limit":
      badgeLabel = "Device limit";
      badgeTone = "needs-you";
      actionKind = "control_keys";
      note = "Revoke an unused control key to connect this device.";
      break;
    case "key_revoked":
      badgeLabel = "Key revoked";
      badgeTone = "needs-you";
      actionKind = "control_keys";
      note = "Access from this device was revoked.";
      break;
  }

  const pairingModeLabel =
    host.pairingMode === "account_auto"
      ? "Automatic"
      : host.pairingMode === "manual_sas"
        ? "Manual code"
        : null;

  return {
    deviceId: host.deviceId,
    shortDeviceId: formatShortOpaqueId(host.deviceId),
    deviceGeneration: host.deviceGeneration,
    label: host.label,
    isLocalMac: host.isLocalMac,
    badgeLabel,
    badgeTone,
    pairingModeLabel,
    agentCount: host.bindings.length,
    presenceKind: effectiveKind,
    actionKind,
    note,
    canRemove: Boolean(options.directoryLoaded),
  };
}

export interface HostRemovalConfirmView {
  readonly title: string;
  readonly detail: string;
  readonly confirmLabel: string;
}

function joinNames(names: readonly string[]): string {
  if (names.length <= 1) return names[0] ?? "";
  if (names.length === 2) return `${names[0]} and ${names[1]}`;
  return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/**
 * The question asked before a host is removed. Removal revokes the device and every agent
 * binding on it and cannot be undone, so the question says so and names who is affected.
 * `agentNames` are the agents bound to the host in the active workspace, the only ones the
 * directory lists; an agent bound to it from another workspace loses it as well and is
 * mentioned without a name. `agentCount` covers bound agents whose name is not known here.
 */
export function presentHostRemovalConfirm(input: {
  readonly hostLabel: string;
  readonly agentNames: readonly string[];
  readonly agentCount: number;
}): HostRemovalConfirmView {
  const names = input.agentNames.map((name) => name.trim()).filter(Boolean);
  const count = Math.max(input.agentCount, names.length);
  const unnamed = count - names.length;
  let who: string;
  if (count === 0) {
    who = "Any agent bound to it in another workspace loses it.";
  } else {
    const shown = names.slice(0, 3);
    const rest = unnamed + (names.length - shown.length);
    const subject =
      shown.length === 0
        ? `${count} ${count === 1 ? "agent" : "agents"} here`
        : rest > 0
          ? `${shown.join(", ")} and ${rest} more`
          : joinNames(shown);
    const verb = count === 1 ? "loses" : "lose";
    who = `${subject} ${verb} this host, and so does any agent bound to it in another workspace.`;
  }
  return {
    title: `Remove ${input.hostLabel}?`,
    detail: `This is permanent. ${who}`,
    confirmLabel: "Remove host",
  };
}

export function isRecoverableSidebarHostPresence(kind: OwnerHostPresenceKind): boolean {
  return (
    kind === "host_update_required" ||
    kind === "identity_changed" ||
    kind === "sign_in_required" ||
    kind === "device_limit" ||
    kind === "key_revoked"
  );
}
