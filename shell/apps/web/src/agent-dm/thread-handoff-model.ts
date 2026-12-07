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
import { sanitizeDisplayText } from "./model.ts";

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
    const online = shell ? shell.hostOnline : Boolean(device.lastSeenAt);

    let reason: string | null = null;
    let projectId: string | null = null;
    let projectSelectionRequired = false;
    let projectChoices: readonly HandoffProjectChoice[] = Object.freeze([]);

    if (!attested) {
      reason = "Encryption key not attested";
    } else if (requirePinned && !pinned) {
      reason = "Verify host fingerprint in Settings first";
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
        label: sanitizeDisplayText(device.label) || "Host",
        sasFingerprint,
        online,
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
  readonly hostShellStatesByDeviceId?: Readonly<Record<string, HostDeviceShellStoreState | null | undefined>>;
  readonly localHostDeviceId?: string | null;
  /** When true (only when caller verified principalId is in the active workspace roster), resolves shared-workspace bindings. */
  readonly allowSharedWorkspaceBindings?: boolean;
  readonly nowMs?: number;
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
  const online = shell ? shell.hostOnline : Boolean(device.lastSeenAt);
  const sasFingerprint =
    input.pinnedHostFingerprints?.[deviceKey] ??
    input.pinnedHostFingerprints?.[device.deviceId] ??
    null;
  const localKey = normalizeId(input.localHostDeviceId);

  return Object.freeze({
    deviceId: device.deviceId,
    deviceGeneration: device.deviceGeneration,
    label: sanitizeDisplayText(device.label) || "Host",
    online,
    isLocalMac: Boolean(localKey && localKey === deviceKey),
    sasFingerprint,
    bindingId: binding.bindingId,
    bindingEpoch: binding.bindingEpoch,
    ownedByViewer: true,
  });
}
