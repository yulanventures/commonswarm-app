/**
 * Production Web & Desktop client coordinator for "Continue on another machine".
 *
 * Bridges two owner-authorized `HostDeviceShellStore` connections over CommonSwarm's
 * E2EE multi-machine host relay:
 * 1. Owner-signed `thread.handoff.pack` on Source Host returns ONLY an opaque
 *    source-signed E2EE envelope sealed for Target Host's attested X25519 key.
 * 2. Client verifies routing header agreement (never seeing plaintext or private keys).
 * 3. Owner-signed `thread.handoff.apply` on Target Host verifies Source Host's Ed25519
 *    signature against Target Host's authoritative peer pins, decrypts on Target Host,
 *    restores the git worktree + staged/unstaged/untracked state, and launches the thread.
 */
import {
  SessionClientError,
  computeHostSasFingerprint,
  verifyHostX25519Attestation,
  type HostDeviceDescriptor,
  type HostDeviceShellStore,
} from "../../../../packages/session-client/src/index.ts";
import type {
  ThreadHandoffCompletion,
  ThreadHandoffStartRequest,
} from "./thread-handoff-model.ts";

export type HandoffShellPort = Pick<
  HostDeviceShellStore,
  "packThreadHandoff" | "applyThreadHandoff" | "connect" | "getSnapshot"
>;

export interface ExecuteClientThreadHandoffOverRelayInput {
  readonly request: ThreadHandoffStartRequest;
  readonly devices: readonly HostDeviceDescriptor[];
  readonly pinnedHostFingerprints: Readonly<Record<string, string>>;
  readonly viewerUserId: string | null;
  readonly acquireHostShell: (deviceId: string) => HandoffShellPort | null;
}

function normalizeId(value: string | null | undefined): string {
  return value ? value.trim().toLowerCase() : "";
}

async function ensureHostShellConnected(shell: HandoffShellPort, label: string): Promise<void> {
  const snap = shell.getSnapshot();
  if (snap.connected && snap.hostOnline) return;
  await shell.connect();
  const after = shell.getSnapshot();
  if (!after.connected || !after.hostOnline) {
    throw new SessionClientError("host_offline", `${label} is offline and cannot complete the handoff.`, 503);
  }
}

export async function executeClientThreadHandoffOverRelay(
  input: ExecuteClientThreadHandoffOverRelayInput,
): Promise<ThreadHandoffCompletion> {
  const { request, devices, pinnedHostFingerprints, acquireHostShell } = input;
  const viewer = normalizeId(input.viewerUserId);
  if (!viewer) {
    throw new SessionClientError("unauthenticated", "Sign in as the host owner to move threads between machines.", 403);
  }
  const sourceKey = normalizeId(request.sourceDeviceId);
  const targetKey = normalizeId(request.targetDeviceId);
  if (!sourceKey || !targetKey || sourceKey === targetKey) {
    throw new SessionClientError("invalid_request", "Source and destination machines must be distinct.", 400);
  }

  const sourceDevice =
    devices.find((d) => !d.revokedAt && normalizeId(d.deviceId) === sourceKey && normalizeId(d.ownerUserId) === viewer) ??
    null;
  const targetDevice =
    devices.find(
      (d) =>
        !d.revokedAt &&
        normalizeId(d.deviceId) === targetKey &&
        d.deviceGeneration === request.targetDeviceGeneration &&
        normalizeId(d.ownerUserId) === viewer,
    ) ?? null;

  if (!sourceDevice || !targetDevice) {
    throw new SessionClientError("forbidden", "Source or destination host is not an active owner host.", 403);
  }
  if (!targetDevice.identityPubEd25519 || !targetDevice.secretBoxPubX25519 || !targetDevice.secretBoxPubSig) {
    throw new SessionClientError("x25519_attestation_failed", "Destination host is missing an attested encryption key.", 403);
  }
  const targetPin = pinnedHostFingerprints[targetKey] ?? pinnedHostFingerprints[targetDevice.deviceId] ?? "";
  if (!targetPin.trim()) {
    throw new SessionClientError(
      "missing_pinned_host",
      "Verify the destination host fingerprint in Settings before moving threads to it.",
      403,
    );
  }
  const actualTargetSas = await computeHostSasFingerprint(targetDevice.identityPubEd25519);
  if (!actualTargetSas || actualTargetSas.trim().toLowerCase() !== targetPin.trim().toLowerCase()) {
    throw new SessionClientError(
      "sas_mismatch",
      "Destination host identity fingerprint does not match the verified pin. Re-verify the host in Settings before moving threads.",
      403,
    );
  }
  const targetAttestationOk = await verifyHostX25519Attestation({
    pinnedDeviceIdentityPubEd25519: targetDevice.identityPubEd25519,
    deviceId: targetDevice.deviceId,
    deviceGeneration: targetDevice.deviceGeneration,
    secretBoxPubX25519: targetDevice.secretBoxPubX25519,
    secretBoxPubSig: targetDevice.secretBoxPubSig,
  });
  if (!targetAttestationOk) {
    throw new SessionClientError(
      "x25519_attestation_failed",
      "Destination host encryption key attestation failed verification against its pinned identity key.",
      403,
    );
  }

  const sourceShell = acquireHostShell(sourceDevice.deviceId);
  const targetShell = acquireHostShell(targetDevice.deviceId);
  if (!sourceShell || !targetShell) {
    throw new SessionClientError("host_offline", "Could not acquire host relay sessions for both machines.", 503);
  }

  request.onStage?.("packing");
  await ensureHostShellConnected(sourceShell, sourceDevice.label || "Source host");
  const packed = await sourceShell.packThreadHandoff({
    handoffId: request.handoffId,
    threadId: request.sourceThreadId,
    targetDevice,
  });

  // Verify opaque routing header agreement without ever accessing plaintext or private keys.
  const env = packed.envelope;
  if (
    env.handoffId !== request.handoffId ||
    normalizeId(String(env.sourceDeviceId ?? "")) !== sourceKey ||
    normalizeId(String(env.targetDeviceId ?? "")) !== targetKey ||
    normalizeId(String(env.workspaceId ?? "")) !== normalizeId(request.workspaceId) ||
    typeof env.sourceSignatureEd25519 !== "string" ||
    env.sourceSignatureEd25519.length === 0
  ) {
    throw new SessionClientError("command_rejected", "Sealed handoff envelope failed header validation.", 403);
  }

  request.onStage?.("transferring");
  await ensureHostShellConnected(targetShell, targetDevice.label || "Target host");

  request.onStage?.("applying");
  const applied = await targetShell.applyThreadHandoff({
    envelope: env,
    projectId: request.targetProjectId,
  });

  return {
    targetDeviceId: targetDevice.deviceId,
    targetThreadId: applied.threadId,
    worktreePath: applied.worktreePath,
    branch: applied.branch,
  };
}
