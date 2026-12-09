/**
 * CommonSwarm host-directory target selection & request contracts for
 * "Continue on another machine" thread handoff.
 *
 * Strictly enforces owner + workspace + device attestation/pinning checks before
 * exposing any peer host as a handoff destination.
 */
import type {
  AgentThreadBindingDescriptor,
  HostDeviceDescriptor,
  HostDeviceShellStoreState,
  HostProjectSummary,
} from "../../../../packages/session-client/src/index.ts";
import type {
  ThreadHandoffStage,
  ThreadHandoffTargetOptionLike,
} from "../../../../packages/upstream-orchestration/src/index.ts";
import {
  hostPairedFact,
  resolveHostDevicePresence,
  sanitizeDisplayText,
  type HostDevicePresence,
  type LocalHostRuntimePresence,
} from "./model.ts";
import type { HostBindingStatusInput } from "../../../../packages/runtime/src/index.ts";
import { formatHostRowMeta, hostDisplayLabel, resolveHostDisplayLabels } from "./host-row-format.ts";

export interface HandoffProjectChoice {
  readonly projectId: string;
  readonly title: string;
  readonly workspaceRoot: string | null;
}

export interface HandoffTargetHostOption extends ThreadHandoffTargetOptionLike {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly label: string;
  readonly sasFingerprint: string | null;
  readonly online: boolean;
  /** Shared host state (Connecting, Online, Offline, Not verified) from `resolveHostDevicePresence`. */
  readonly presence: HostDevicePresence;
  /** Non-secret row meta from the shared formatter (platform, added date, last seen). */
  readonly meta: string;
  readonly pinned: boolean;
  readonly attested: boolean;
  readonly eligible: boolean;
  readonly reason: string | null;
  readonly projectId: string | null;
  readonly projectSelectionRequired: boolean;
  readonly projectChoices: readonly HandoffProjectChoice[];
}

export interface AgentHostLocation {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly label: string;
  readonly online: boolean;
  /** Shared host state; the pill and sidebar render this instead of a two-state boolean. */
  readonly presence: HostDevicePresence;
  readonly isLocalMac: boolean;
  readonly sasFingerprint: string | null;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly ownedByViewer: true;
}

export interface ThreadHandoffRebindRequest {
  readonly bindingId: string;
  readonly expectedBindingEpoch: number;
  readonly principalId: string;
  readonly engineEnvId?: string;
}

export interface ThreadHandoffStartRequest {
  readonly handoffId: string;
  readonly workspaceId: string;
  readonly sourceDeviceId: string;
  readonly sourceThreadId: string;
  readonly targetDeviceId: string;
  readonly targetDeviceGeneration: number;
  readonly targetLabel: string;
  readonly targetProjectId: string | null;
  readonly rebindAgentSeat?: ThreadHandoffRebindRequest | null;
  readonly onStage?: (stage: ThreadHandoffStage) => void;
}

export interface ThreadHandoffReboundBinding {
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly engineProjectId: string;
  readonly engineThreadId: string;
}

export interface ThreadHandoffCompletion {
  readonly targetDeviceId: string;
  readonly targetThreadId: string;
  readonly worktreePath?: string | null;
  readonly branch?: string | null;
  readonly reboundBinding?: ThreadHandoffReboundBinding | null;
  readonly rebindWarning?: string | null;
}

export interface SelectHandoffTargetHostsInput {
  readonly devices: readonly HostDeviceDescriptor[];
  readonly viewerUserId: string | null | undefined;
  readonly sourceDeviceId: string | null | undefined;
  readonly pinnedHostFingerprints?: Readonly<Record<string, string>>;
  readonly hostShellStatesByDeviceId?: Readonly<Record<string, HostDeviceShellStoreState | null | undefined>>;
  readonly sourceProjectTitle?: string | null;
  readonly sourceRepoName?: string | null;
  readonly requirePinnedIdentity?: boolean;
  /** False until the host directory has loaded; every row reads Connecting until then. */
  readonly directoryLoaded?: boolean;
  /** True when rows are retained from an earlier directory answer; stale rows are never eligible. */
  readonly directoryStale?: boolean;
  readonly nowMs?: number;
}

function normalizeId(value: string | null | undefined): string {
  return value ? value.trim().toLowerCase() : "";
}

function isHostKeyAttested(device: HostDeviceDescriptor): boolean {
  return (
    device.identityPubEd25519.trim().length > 0 &&
    device.secretBoxPubX25519.trim().length > 0 &&
    device.secretBoxPubSig.trim().length > 0
  );
}

function basenameOfPath(inputPath: string): string {
  const parts = inputPath.replace(/\\/g, "/").split("/").filter(Boolean);
  return (parts.at(-1) ?? "").toLowerCase();
}

function matchTargetProjects(
  projects: readonly HostProjectSummary[],
  sourceRepoName: string | null | undefined,
  sourceProjectTitle: string | null | undefined,
): {
  readonly projectId: string | null;
  readonly projectSelectionRequired: boolean;
  readonly projectChoices: readonly HandoffProjectChoice[];
} {
  const choices: HandoffProjectChoice[] = projects.map((project) => ({
    projectId: project.projectId,
    title: sanitizeDisplayText(project.title),
    workspaceRoot: project.workspaceRoot,
  }));
  if (choices.length === 0) {
    return { projectId: null, projectSelectionRequired: false, projectChoices: Object.freeze([]) };
  }
  const wantedRepo = normalizeId(sourceRepoName);
  const wantedTitle = normalizeId(sourceProjectTitle);
  if (wantedRepo || wantedTitle) {
    const matched = choices.filter((choice) => {
      const rootBase = choice.workspaceRoot ? basenameOfPath(choice.workspaceRoot) : "";
      const titleNorm = normalizeId(choice.title);
      return (wantedRepo !== "" && rootBase === wantedRepo) || (wantedTitle !== "" && titleNorm === wantedTitle);
    });
    if (matched.length === 1) {
      return {
        projectId: matched[0]!.projectId,
        projectSelectionRequired: false,
        projectChoices: Object.freeze(matched),
      };
    }
    if (matched.length > 1) {
      return {
        projectId: null,
        projectSelectionRequired: true,
        projectChoices: Object.freeze(matched),
      };
    }
  }
  if (choices.length === 1) {
    return {
      projectId: choices[0]!.projectId,
      projectSelectionRequired: false,
      projectChoices: Object.freeze(choices),
    };
  }
  return {
    projectId: null,
    projectSelectionRequired: true,
    projectChoices: Object.freeze(choices),
  };
}

/**
 * Derive eligible peer host destinations from CommonSwarm's workspace host directory.
 *
 * Security invariants:
 * - Never includes the current source machine.
 * - Never includes revoked hosts.
 * - Strictly requires `device.ownerUserId === viewerUserId` (fail closed when viewer is unknown).
 * - Marks hosts lacking attested X25519 E2EE keys or required identity pins as ineligible.
 * - Marks offline hosts as ineligible so handoffs cannot dispatch blindly to unreachable machines.
 */
export function selectHandoffTargetHosts(
  input: SelectHandoffTargetHostsInput,
): readonly HandoffTargetHostOption[] {
  const viewer = normalizeId(input.viewerUserId);
  const source = normalizeId(input.sourceDeviceId);
  if (!viewer) {
    return Object.freeze([]);
  }
  const requirePinned = input.requirePinnedIdentity ?? true;
  const pinnedMap = input.pinnedHostFingerprints ?? {};
  const shells = input.hostShellStatesByDeviceId ?? {};
  const nowMs = input.nowMs ?? Date.now();
  const displayLabels = resolveHostDisplayLabels(input.devices);

  const options: HandoffTargetHostOption[] = [];
  for (const device of input.devices) {
    if (device.revokedAt) continue;
    const deviceKey = normalizeId(device.deviceId);
    if (!deviceKey || deviceKey === source) continue;
    if (normalizeId(device.ownerUserId) !== viewer) continue;

    const attested = isHostKeyAttested(device);
    const sasFingerprint = pinnedMap[deviceKey] ?? pinnedMap[device.deviceId] ?? null;
    const pinned = sasFingerprint !== null && sasFingerprint.trim().length > 0;
    const shell = shells[deviceKey] ?? shells[device.deviceId] ?? null;
    const presence = resolveHostDevicePresence({
      device,
      nowMs,
      shell,
      loaded: input.directoryLoaded ?? true,
      stale: input.directoryStale ?? false,
      ...(requirePinned ? { verified: pinned } : {}),
    });
    const online = presence.kind === "online";

    let reason: string | null = null;
    let projectId: string | null = null;
    let projectSelectionRequired = false;
    let projectChoices: readonly HandoffProjectChoice[] = Object.freeze([]);

    if (!attested) {
      reason = "Encryption key not attested";
    } else if (requirePinned && !pinned) {
      reason = "Not verified";
    } else if (presence.kind === "checking") {
      reason = "Connecting";
    } else if (!online) {
      reason = "Host offline";
    } else if (shell && shell.projects.length > 0) {
      const matched = matchTargetProjects(shell.projects, input.sourceRepoName, input.sourceProjectTitle);
      projectId = matched.projectId;
      projectSelectionRequired = matched.projectSelectionRequired;
      projectChoices = matched.projectChoices;
      if (projectSelectionRequired) {
        reason = "Choose a destination project";
      }
    }

    const eligible = reason === null || projectSelectionRequired;
    options.push(
      Object.freeze({
        deviceId: device.deviceId,
        deviceGeneration: device.deviceGeneration,
        label: hostDisplayLabel(device, displayLabels),
        sasFingerprint,
        online,
        presence,
        meta: formatHostRowMeta({ device, presence, nowMs }),
        pinned,
        attested,
        eligible,
        reason,
        projectId,
        projectSelectionRequired,
        projectChoices,
      }),
    );
  }

  options.sort((a, b) => {
    if (a.eligible !== b.eligible) return a.eligible ? -1 : 1;
    return a.label.localeCompare(b.label);
  });
  return Object.freeze(options);
}

export function createThreadHandoffId(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return `hf_${globalThis.crypto.randomUUID().replaceAll("-", "").slice(0, 24)}`;
  }
  return `hf_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 12)}`;
}

/**
 * Resolves the host computer where an owner-bound workspace agent currently executes.
 *
 * Security invariant: strictly owner-only. Returns `null` when the viewer is signed out,
 * when the agent is unbound/revoked, or when the binding/device belongs to another user.
 */
export function resolveAgentHostLocation(input: {
  readonly principalId: string | null | undefined;
  readonly viewerUserId: string | null | undefined;
  readonly workspaceId: string | null | undefined;
  readonly bindings: readonly AgentThreadBindingDescriptor[];
  readonly devices: readonly HostDeviceDescriptor[];
  readonly pinnedHostFingerprints?: Readonly<Record<string, string>>;
  /** Whether this client holds a registered key for remote hosts; `null` while unknown. */
  readonly hasClientKey?: boolean | null;
  readonly hostShellStatesByDeviceId?: Readonly<Record<string, HostDeviceShellStoreState | null | undefined>>;
  readonly localHostDeviceId?: string | null;
  /** When true (only when caller verified principalId is in the active workspace roster), resolves shared-workspace bindings. */
  readonly allowSharedWorkspaceBindings?: boolean;
  readonly nowMs?: number;
  /** False until the host directory (and, on Desktop, local status) has loaded. */
  readonly directoryLoaded?: boolean;
  readonly directoryStale?: boolean;
  /** Local runtime readiness for this Mac's embedded host, when known. */
  readonly localRuntime?: LocalHostRuntimePresence | null;
}): AgentHostLocation | null {
  const viewer = normalizeId(input.viewerUserId);
  const principal = normalizeId(input.principalId);
  const workspace = normalizeId(input.workspaceId);
  if (!viewer || !principal || !workspace) return null;

  const primaryBinding =
    input.bindings.find(
      (candidate) =>
        !candidate.revokedAt &&
        normalizeId(candidate.principalId) === principal &&
        normalizeId(candidate.primaryWorkspaceId) === workspace &&
        normalizeId(candidate.ownerUserId) === viewer,
    ) ?? null;
  const binding =
    primaryBinding ??
    (input.allowSharedWorkspaceBindings
      ? (input.bindings.find(
          (candidate) =>
            !candidate.revokedAt &&
            normalizeId(candidate.principalId) === principal &&
            normalizeId(candidate.ownerUserId) === viewer,
        ) ?? null)
      : null);
  if (!binding) return null;

  const deviceKey = normalizeId(binding.deviceId);
  const device =
    input.devices.find(
      (candidate) =>
        !candidate.revokedAt &&
        normalizeId(candidate.deviceId) === deviceKey &&
        candidate.deviceGeneration === binding.deviceGeneration &&
        normalizeId(candidate.ownerUserId) === viewer,
    ) ?? null;
  if (!device) return null;

  const shell =
    input.hostShellStatesByDeviceId?.[deviceKey] ??
    input.hostShellStatesByDeviceId?.[device.deviceId] ??
    null;
  const localKey = normalizeId(input.localHostDeviceId);
  const isLocalMac = Boolean(localKey && localKey === deviceKey);
  const presenceInput = {
    device,
    nowMs: input.nowMs ?? Date.now(),
    shell,
    loaded: input.directoryLoaded ?? true,
    stale: input.directoryStale ?? false,
    isLocalHost: isLocalMac,
    localRuntime: isLocalMac ? (input.localRuntime ?? null) : null,
  };
  // Reachability ignores pairing and verification; the shown presence surfaces both for remote hosts.
  const reachability = resolveHostDevicePresence(presenceInput);
  const online = reachability.reachable;
  const sasFingerprint =
    input.pinnedHostFingerprints?.[deviceKey] ??
    input.pinnedHostFingerprints?.[device.deviceId] ??
    null;
  const paired = isLocalMac ? undefined : hostPairedFact({ hasClientKey: input.hasClientKey ?? null, shell });
  const verified = isLocalMac || input.pinnedHostFingerprints === undefined ? undefined : sasFingerprint !== null;
  const presence =
    paired === undefined && verified === undefined
      ? reachability
      : resolveHostDevicePresence({
          ...presenceInput,
          ...(paired !== undefined ? { paired } : {}),
          ...(verified !== undefined ? { verified } : {}),
        });

  return Object.freeze({
    deviceId: device.deviceId,
    deviceGeneration: device.deviceGeneration,
    label: hostDisplayLabel(device, resolveHostDisplayLabels(input.devices)),
    online,
    presence,
    isLocalMac,
    sasFingerprint,
    bindingId: binding.bindingId,
    bindingEpoch: binding.bindingEpoch,
    ownedByViewer: true,
  });
}

/** A host-bound seat shows its host's presence, never the cloud wake key state. */
export function hostBindingStatusOf(location: AgentHostLocation | null): HostBindingStatusInput | null {
  if (!location) return null;
  const { kind, detail } = location.presence;
  return {
    state: kind === "local_only" ? "online" : kind,
    hostLabel: location.label,
    lastSeenAgo: detail?.startsWith("last seen ") ? detail.slice("last seen ".length) : null,
  };
}
