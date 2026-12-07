/**
 * Production Web & Desktop client coordinator for "Continue on another machine" and
 * durable owner-scoped agent-seat moves between enrolled computers.
 *
 * Bridges two owner-authorized `HostDeviceShellStore` connections over CommonSwarm's
 * E2EE multi-machine host relay:
 * 1. Owner-signed `thread.handoff.pack` on Source Host returns ONLY an opaque
 *    source-signed E2EE envelope sealed for Target Host's attested X25519 key.
 * 2. Client verifies routing header agreement (never seeing plaintext or private keys).
 * 3. Owner-signed `thread.handoff.apply` on Target Host verifies Source Host's Ed25519
 *    signature against Target Host's authoritative peer pins, decrypts on Target Host,
 *    restores the git worktree + staged/unstaged/untracked state, launches the thread,
 *    and mints a single-use `launch_auth_token`.
 * 4. When moving an owned agent seat, persists a bounded owner-scoped journal record
 *    BEFORE and AFTER each cloud/host mutation so renderer restarts, context switches,
 *    ambiguous acknowledgements, and token expiry converge cleanly without a second
 *    import or unintended epoch advance.
 */
import type { PinnedAccountContext } from "../../../../packages/contracts/src/index.ts";
import {
  SessionClientError,
  computeHostSasFingerprint,
  deleteAgentMoveRecord,
  getAgentMoveRecord,
  isAgentMoveLaunchAuthExpired,
  listAgentMoveRecords,
  upsertAgentMoveRecord,
  verifyHostX25519Attestation,
  type AgentMoveJournalRecord,
  type AgentMoveJournalScope,
  type AgentMoveStorage,
  type AgentThreadBindingDescriptor,
  type HostDeviceDescriptor,
  type HostDeviceShellStore,
} from "../../../../packages/session-client/src/index.ts";
import type {
  ThreadHandoffCompletion,
  ThreadHandoffReboundBinding,
  ThreadHandoffStartRequest,
} from "./thread-handoff-model.ts";

export type HandoffShellPort = Pick<
  HostDeviceShellStore,
  "packThreadHandoff" | "applyThreadHandoff" | "connect" | "getSnapshot"
> &
  Partial<Pick<HostDeviceShellStore, "bindLaunchedThread" | "getThreadHandoffApplyStatus">>;

export interface MoveCloudAgentBindingInput {
  readonly commandId: string;
  readonly bindingId: string;
  readonly expectedBindingEpoch: number;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly engineEnvId: string;
  readonly engineProjectId: string;
  readonly engineThreadId: string;
}

export interface UnbindCloudAgentBindingInput {
  readonly commandId: string;
  readonly bindingId: string;
  readonly expectedBindingEpoch: number;
}

export interface AgentMoveJournalConfig {
  readonly storage: AgentMoveStorage;
  readonly originHash: string;
  readonly nowMs?: () => number;
}

export interface ExecuteClientThreadHandoffOverRelayInput {
  readonly request: ThreadHandoffStartRequest;
  readonly devices: readonly HostDeviceDescriptor[];
  readonly pinnedHostFingerprints: Readonly<Record<string, string>>;
  readonly viewerUserId: string | null;
  readonly acquireHostShell: (deviceId: string) => HandoffShellPort | null;
  readonly pinContext?: () => PinnedAccountContext | null;
  readonly moveJournal?: AgentMoveJournalConfig | null;
  readonly fetchCurrentCloudBinding?: (
    bindingId: string,
    pinned: PinnedAccountContext | null,
  ) => Promise<AgentThreadBindingDescriptor | null>;
  readonly moveCloudBinding?: (
    input: MoveCloudAgentBindingInput,
    pinned: PinnedAccountContext | null,
  ) => Promise<{ readonly bindingEpoch: number; readonly engineProjectId?: string }>;
  readonly onAfterRebind?: (pinned: PinnedAccountContext | null) => Promise<void>;
  readonly rebindRetryDelayMs?: number;
}

export interface ReconcilePendingAgentMoveInput {
  readonly handoffId: string;
  readonly devices: readonly HostDeviceDescriptor[];
  readonly pinnedHostFingerprints: Readonly<Record<string, string>>;
  readonly viewerUserId: string | null;
  readonly acquireHostShell: (deviceId: string) => HandoffShellPort | null;
  readonly pinContext?: () => PinnedAccountContext | null;
  readonly moveJournal: AgentMoveJournalConfig;
  readonly fetchCurrentCloudBinding?: (
    bindingId: string,
    pinned: PinnedAccountContext | null,
  ) => Promise<AgentThreadBindingDescriptor | null>;
  readonly moveCloudBinding: (
    input: MoveCloudAgentBindingInput,
    pinned: PinnedAccountContext | null,
  ) => Promise<{ readonly bindingEpoch: number; readonly engineProjectId?: string }>;
  readonly onAfterRebind?: (pinned: PinnedAccountContext | null) => Promise<void>;
  readonly rebindRetryDelayMs?: number;
}

export interface CleanupAbandonedAgentMoveInput {
  readonly handoffId: string;
  readonly viewerUserId: string | null;
  readonly pinContext?: () => PinnedAccountContext | null;
  readonly moveJournal: AgentMoveJournalConfig;
  readonly fetchCurrentCloudBinding: (
    bindingId: string,
    pinned: PinnedAccountContext | null,
  ) => Promise<AgentThreadBindingDescriptor | null>;
  readonly unbindCloudBinding?: (
    input: UnbindCloudAgentBindingInput,
    pinned: PinnedAccountContext | null,
  ) => Promise<void>;
  readonly onAfterRebind?: (pinned: PinnedAccountContext | null) => Promise<void>;
}

export interface CleanupAbandonedAgentMoveResult {
  readonly handoffId: string;
  readonly cloudUnbound: boolean;
  readonly alreadyClean: boolean;
}

function normalizeId(value: string | null | undefined): string {
  return value ? value.trim().toLowerCase() : "";
}

function readErrorMeta(err: unknown): {
  readonly status: number | null;
  readonly code: string;
  readonly serverCode: string;
  readonly message: string;
} {
  if (!err || typeof err !== "object") {
    return { status: null, code: "", serverCode: "", message: String(err ?? "") };
  }
  const rec = err as {
    readonly status?: unknown;
    readonly httpStatus?: unknown;
    readonly code?: unknown;
    readonly serverCode?: unknown;
    readonly message?: unknown;
  };
  const status =
    typeof rec.httpStatus === "number"
      ? rec.httpStatus
      : typeof rec.status === "number"
        ? rec.status
        : null;
  return {
    status,
    code: typeof rec.code === "string" ? rec.code.trim().toLowerCase() : "",
    serverCode: typeof rec.serverCode === "string" ? rec.serverCode.trim().toLowerCase() : "",
    message: typeof rec.message === "string" ? rec.message : "",
  };
}

function isRetryableBindError(err: unknown): boolean {
  const meta = readErrorMeta(err);
  return (
    meta.status === 503 ||
    meta.code === "producer_ticket_stale" ||
    meta.code === "producer_ticket_expired" ||
    meta.code === "worktree_preparing" ||
    meta.code === "live_cloud_binding_unverified" ||
    meta.serverCode === "producer_ticket_stale" ||
    meta.serverCode === "producer_ticket_expired" ||
    meta.serverCode === "worktree_preparing" ||
    meta.serverCode === "live_cloud_binding_unverified"
  );
}

function isLaunchAuthExpiredError(err: unknown): boolean {
  const meta = readErrorMeta(err);
  return (
    meta.code === "launch_auth_invalid_or_expired" ||
    meta.serverCode === "launch_auth_invalid_or_expired" ||
    meta.serverCode === "launch_auth_expired" ||
    /launch_auth_invalid_or_expired|launch authorization is missing or expired/i.test(meta.message)
  );
}

function isCloudBindingEpochConflictError(err: unknown): boolean {
  const meta = readErrorMeta(err);
  return (
    meta.status === 409 ||
    meta.code === "binding_epoch_mismatch" ||
    meta.serverCode === "binding_epoch_mismatch" ||
    /binding_epoch|epoch mismatch|conflict/i.test(meta.message)
  );
}

function isAlreadyUnboundError(err: unknown): boolean {
  const meta = readErrorMeta(err);
  return (
    meta.status === 404 ||
    meta.code === "not_found" ||
    meta.serverCode === "not_found" ||
    meta.serverCode === "binding_not_found" ||
    meta.serverCode === "binding_revoked" ||
    /not found|already unbound|already revoked/i.test(meta.message)
  );
}

function isDefinitiveApplyRejection(err: unknown): boolean {
  const meta = readErrorMeta(err);
  if (
    meta.code === "stale_context" ||
    meta.code === "transport_closed" ||
    meta.code === "command_timeout" ||
    meta.code === "network_error" ||
    meta.code === "host_offline" ||
    meta.serverCode === "command_outcome_unknown" ||
    meta.serverCode === "command_in_flight"
  ) {
    return false;
  }
  return meta.status !== null && meta.status >= 400 && meta.status < 500;
}

function deriveDeterministicUuidFromHandoff(handoffId: string, salt: string): string {
  // Stable RFC 4122 v4-formatted UUID derived deterministically from handoffId + salt
  // so retries reuse the exact same idempotent command_id.
  const src = `${handoffId}:${salt}`;
  const bytes = new Uint8Array(16);
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < src.length; i += 1) {
    const ch = src.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b) >>> 0;
  }
  for (let i = 0; i < 16; i += 1) {
    h1 = Math.imul(h1 ^ (i + 17), 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (h1 >>> 8), 0x85ebca6b) >>> 0;
    bytes[i] = (h1 ^ h2) & 0xff;
  }
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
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

async function verifyPinnedAttestedTargetHost(input: {
  readonly devices: readonly HostDeviceDescriptor[];
  readonly pinnedHostFingerprints: Readonly<Record<string, string>>;
  readonly viewer: string;
  readonly targetDeviceId: string;
  readonly targetDeviceGeneration: number;
}): Promise<HostDeviceDescriptor> {
  const targetKey = normalizeId(input.targetDeviceId);
  const targetDevice =
    input.devices.find(
      (d) =>
        !d.revokedAt &&
        normalizeId(d.deviceId) === targetKey &&
        d.deviceGeneration === input.targetDeviceGeneration &&
        normalizeId(d.ownerUserId) === input.viewer,
    ) ?? null;

  if (!targetDevice) {
    throw new SessionClientError("forbidden", "Destination host is not an active owner host.", 403);
  }
  if (!targetDevice.identityPubEd25519 || !targetDevice.secretBoxPubX25519 || !targetDevice.secretBoxPubSig) {
    throw new SessionClientError(
      "x25519_attestation_failed",
      "Destination host is missing an attested encryption key.",
      403,
    );
  }
  const targetPin =
    input.pinnedHostFingerprints[targetKey] ?? input.pinnedHostFingerprints[targetDevice.deviceId] ?? "";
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
  return targetDevice;
}

function bindingMatchesTarget(
  binding: AgentThreadBindingDescriptor,
  record: AgentMoveJournalRecord,
): boolean {
  return (
    !binding.revokedAt &&
    normalizeId(binding.bindingId) === normalizeId(record.bindingId) &&
    normalizeId(binding.deviceId) === normalizeId(record.targetDeviceId) &&
    binding.deviceGeneration === record.targetDeviceGeneration &&
    binding.engineThreadId === record.targetThreadId &&
    binding.bindingEpoch > record.expectedBindingEpoch
  );
}

interface FinalizeAppliedAgentMoveInput {
  readonly initialRecord: AgentMoveJournalRecord;
  readonly targetDevice: HostDeviceDescriptor;
  readonly targetShell: HandoffShellPort;
  readonly pinned: PinnedAccountContext | null;
  readonly assertStillPinned: () => void;
  readonly journalScope: AgentMoveJournalScope | null;
  readonly moveJournal: AgentMoveJournalConfig | null;
  readonly fetchCurrentCloudBinding?: (
    bindingId: string,
    pinned: PinnedAccountContext | null,
  ) => Promise<AgentThreadBindingDescriptor | null>;
  readonly moveCloudBinding: (
    input: MoveCloudAgentBindingInput,
    pinned: PinnedAccountContext | null,
  ) => Promise<{ readonly bindingEpoch: number; readonly engineProjectId?: string }>;
  readonly onAfterRebind?: (pinned: PinnedAccountContext | null) => Promise<void>;
  readonly rebindRetryDelayMs?: number;
}

async function finalizeAppliedAgentMove(
  input: FinalizeAppliedAgentMoveInput,
): Promise<ThreadHandoffCompletion> {
  const {
    targetDevice,
    targetShell,
    pinned,
    assertStillPinned,
    journalScope,
    moveJournal,
  } = input;
  const nowFn = moveJournal?.nowMs ?? Date.now;
  let record = input.initialRecord;

  const persist = (patch: Partial<AgentMoveJournalRecord>): AgentMoveJournalRecord => {
    const next: AgentMoveJournalRecord = Object.freeze({
      ...record,
      ...patch,
      updatedAtMs: nowFn(),
    });
    record = next;
    if (moveJournal && journalScope) {
      upsertAgentMoveRecord(moveJournal.storage, journalScope, next, next.updatedAtMs);
    }
    return next;
  };

  const removeRecord = () => {
    if (moveJournal && journalScope) {
      deleteAgentMoveRecord(moveJournal.storage, journalScope, record.handoffId, nowFn());
    }
  };

  const recordErrorIfPinned = (err: unknown) => {
    if (pinned && !pinned.isCurrent(record.workspaceId)) return;
    const msg = err instanceof Error ? err.message : String(err);
    persist({ lastError: msg });
  };

  if (record.stage === "expired") {
    throw new SessionClientError(
      "command_rejected",
      record.lastError ?? "Destination host authorization expired before activation completed.",
      403,
      "launch_auth_expired",
    );
  }

  const targetThreadId = record.targetThreadId ?? "";
  const resolvedProjectId = record.resolvedProjectId ?? record.targetProjectId ?? "";
  if (!targetThreadId || !resolvedProjectId) {
    throw new SessionClientError(
      "invalid_request",
      "Pending agent move record is missing destination thread or project metadata.",
      400,
    );
  }

  if (typeof targetShell.bindLaunchedThread !== "function") {
    throw new SessionClientError(
      "unavailable",
      "Destination host session does not support agent seat binding.",
      503,
      "rebind_incomplete",
    );
  }

  // Phase A: Commit (or reconcile an ambiguous prior) cloud seat move.
  if (!record.cloudMoved || record.movedBindingEpoch === null) {
    assertStillPinned();
    let reconciledFromCloud = false;
    if (record.cloudMoveAttempted && input.fetchCurrentCloudBinding) {
      const liveBinding = await input.fetchCurrentCloudBinding(record.bindingId, pinned);
      assertStillPinned();
      if (liveBinding && bindingMatchesTarget(liveBinding, record)) {
        persist({
          cloudMoved: true,
          movedBindingEpoch: liveBinding.bindingEpoch,
          resolvedProjectId: liveBinding.engineProjectId || resolvedProjectId,
          stage: "binding_target",
          lastError: null,
        });
        reconciledFromCloud = true;
      } else if (
        liveBinding &&
        (Boolean(liveBinding.revokedAt) || liveBinding.bindingEpoch > record.expectedBindingEpoch)
      ) {
        removeRecord();
        throw new SessionClientError(
          "command_rejected",
          "Agent binding changed externally before the move completed.",
          409,
        );
      }
    }

    if (!reconciledFromCloud) {
      persist({ cloudMoveAttempted: true, stage: "moving_cloud", lastError: null });
      assertStillPinned();
      try {
        const moved = await input.moveCloudBinding(
          {
            commandId: record.moveCommandId,
            bindingId: record.bindingId,
            expectedBindingEpoch: record.expectedBindingEpoch,
            deviceId: targetDevice.deviceId,
            deviceGeneration: targetDevice.deviceGeneration,
            engineEnvId: record.engineEnvId || "local",
            engineProjectId: resolvedProjectId,
            engineThreadId: targetThreadId,
          },
          pinned,
        );
        assertStillPinned();
        persist({
          cloudMoved: true,
          movedBindingEpoch: moved.bindingEpoch,
          resolvedProjectId: moved.engineProjectId ?? resolvedProjectId,
          stage: "binding_target",
          lastError: null,
        });
      } catch (err) {
        if (err instanceof SessionClientError && err.code === "stale_context") {
          throw err;
        }
        if (isCloudBindingEpochConflictError(err) && input.fetchCurrentCloudBinding) {
          assertStillPinned();
          const liveBinding = await input.fetchCurrentCloudBinding(record.bindingId, pinned);
          assertStillPinned();
          if (liveBinding && bindingMatchesTarget(liveBinding, record)) {
            persist({
              cloudMoved: true,
              movedBindingEpoch: liveBinding.bindingEpoch,
              resolvedProjectId: liveBinding.engineProjectId || resolvedProjectId,
              stage: "binding_target",
              lastError: null,
            });
          } else {
            recordErrorIfPinned(err);
            throw err;
          }
        } else {
          recordErrorIfPinned(err);
          throw err;
        }
      }
    }
  }

  // Phase B: Activate local binding on Target Host with exact persisted bindCommandId.
  assertStillPinned();
  const movedEpoch = record.movedBindingEpoch!;
  const finalProjectId = record.resolvedProjectId ?? resolvedProjectId;

  // If bindLaunchedThread was NEVER attempted and the short-lived launch_auth_token already
  // expired, fail closed into explicit "expired" state rather than looping forever.
  // When targetBindAttempted IS true, we MUST still replay bindCommandId first because:
  //   1) If Target Host already committed bindCommandId and the reply was lost, HostBroker
  //      replays the cached completion receipt (ok: true) for up to 24h.
  //   2) If Target Host reserved bindCommandId before a crash, HostBroker permits expired
  //      tokens for the reserving command_id.
  if (!record.targetBindAttempted && isAgentMoveLaunchAuthExpired(record.launchAuthExpiresAt, nowFn())) {
    const expiredMessage =
      "Destination host authorization expired before activation completed. Clean up or retry the move.";
    persist({
      stage: "expired",
      launchAuthToken: null,
      lastError: expiredMessage,
    });
    throw new SessionClientError("command_rejected", expiredMessage, 403, "launch_auth_expired");
  }

  if (!record.launchAuthToken) {
    const missingMessage = "Destination host authorization token is missing; clean up or retry the move.";
    persist({
      stage: "expired",
      launchAuthToken: null,
      lastError: missingMessage,
    });
    throw new SessionClientError("command_rejected", missingMessage, 403, "launch_auth_expired");
  }

  try {
    await ensureHostShellConnected(targetShell, targetDevice.label || "Target host");
  } catch (err) {
    recordErrorIfPinned(err);
    throw err;
  }

  persist({ targetBindAttempted: true, stage: "binding_target", lastError: null });

  const maxAttempts = 4;
  const retryDelayMs = input.rebindRetryDelayMs ?? 350;
  let lastBindErr: unknown = null;
  let boundOk = false;

  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    assertStillPinned();
    try {
      await targetShell.bindLaunchedThread({
        commandId: record.bindCommandId,
        launchAuthToken: record.launchAuthToken,
        bindingId: record.bindingId,
        bindingEpoch: movedEpoch,
        workspaceId: record.workspaceId,
        principalId: record.principalId,
        engineThreadId: targetThreadId,
        engineProjectId: finalProjectId,
        engineEnvId: record.engineEnvId || "local",
        inboundPolicy: "owner_only",
      });
      boundOk = true;
      break;
    } catch (err) {
      lastBindErr = err;
      if (isLaunchAuthExpiredError(err)) {
        const expiredMessage =
          "Destination host authorization expired before activation completed. Clean up or retry the move.";
        if (!pinned || pinned.isCurrent(record.workspaceId)) {
          persist({
            stage: "expired",
            launchAuthToken: null,
            lastError: expiredMessage,
          });
        }
        throw new SessionClientError("command_rejected", expiredMessage, 403, "launch_auth_expired");
      }
      if (!isRetryableBindError(err) || attempt === maxAttempts - 1) {
        break;
      }
      await new Promise((resolveDelay) => setTimeout(resolveDelay, retryDelayMs));
      assertStillPinned();
    }
  }

  if (!boundOk) {
    const detail = lastBindErr instanceof Error ? lastBindErr.message : "Destination host did not confirm binding.";
    const incompleteErr = new SessionClientError(
      "unavailable",
      `Cloud seat moved to ${targetDevice.label}, but destination host activation failed: ${detail}`,
      503,
      "rebind_incomplete",
    );
    recordErrorIfPinned(incompleteErr);
    throw incompleteErr;
  }

  // Converged durably end-to-end: clear journal entry before refreshing directory.
  removeRecord();
  assertStillPinned();
  await input.onAfterRebind?.(pinned);

  const reboundBinding: ThreadHandoffReboundBinding = {
    bindingId: record.bindingId,
    bindingEpoch: movedEpoch,
    deviceId: targetDevice.deviceId,
    deviceGeneration: targetDevice.deviceGeneration,
    engineProjectId: finalProjectId,
    engineThreadId: targetThreadId,
  };

  return {
    targetDeviceId: targetDevice.deviceId,
    targetThreadId,
    worktreePath: record.worktreePath,
    branch: record.branch,
    reboundBinding,
    rebindWarning: null,
  };
}

export async function executeClientThreadHandoffOverRelay(
  input: ExecuteClientThreadHandoffOverRelayInput,
): Promise<ThreadHandoffCompletion> {
  const { request, devices, pinnedHostFingerprints, acquireHostShell } = input;
  const viewer = normalizeId(input.viewerUserId);
  if (!viewer) {
    throw new SessionClientError("unauthenticated", "Sign in as the host owner to move threads between machines.", 403);
  }
  const pinned = input.pinContext ? input.pinContext() : null;
  if (input.pinContext && (!pinned || normalizeId(pinned.userId) !== viewer || !pinned.isCurrent(request.workspaceId))) {
    throw new SessionClientError("stale_context", "Account or workspace changed before starting handoff.", 409);
  }
  const assertStillPinned = () => {
    if (pinned && !pinned.isCurrent(request.workspaceId)) {
      throw new SessionClientError("stale_context", "Account or workspace changed while moving the agent.", 409);
    }
  };
  const sourceKey = normalizeId(request.sourceDeviceId);
  const targetKey = normalizeId(request.targetDeviceId);
  if (!sourceKey || !targetKey || sourceKey === targetKey) {
    throw new SessionClientError("invalid_request", "Source and destination machines must be distinct.", 400);
  }

  const sourceDevice =
    devices.find((d) => !d.revokedAt && normalizeId(d.deviceId) === sourceKey && normalizeId(d.ownerUserId) === viewer) ??
    null;
  if (!sourceDevice) {
    throw new SessionClientError("forbidden", "Source or destination host is not an active owner host.", 403);
  }

  const targetDevice = await verifyPinnedAttestedTargetHost({
    devices,
    pinnedHostFingerprints,
    viewer,
    targetDeviceId: request.targetDeviceId,
    targetDeviceGeneration: request.targetDeviceGeneration,
  });

  const sourceShell = acquireHostShell(sourceDevice.deviceId);
  const targetShell = acquireHostShell(targetDevice.deviceId);
  if (!sourceShell || !targetShell) {
    throw new SessionClientError("host_offline", "Could not acquire host relay sessions for both machines.", 503);
  }

  const rebindReq = request.rebindAgentSeat ?? null;
  const moveJournal = input.moveJournal ?? null;
  const journalScope: AgentMoveJournalScope | null = moveJournal
    ? { originHash: moveJournal.originHash, userId: viewer }
    : null;
  const nowFn = moveJournal?.nowMs ?? Date.now;

  // Prevent starting a second competing move while an existing move for the same seat is
  // applying (outcome unknown), committed in cloud, awaiting target activation, or expired.
  if (rebindReq && moveJournal && journalScope) {
    const existingForSeat = listAgentMoveRecords(moveJournal.storage, journalScope, {
      workspaceId: request.workspaceId,
      bindingId: rebindReq.bindingId,
      nowMs: nowFn,
    }).find(
      (rec) =>
        rec.stage === "applying" ||
        rec.stage === "moving_cloud" ||
        rec.stage === "binding_target" ||
        rec.stage === "expired",
    );
    if (existingForSeat) {
      throw new SessionClientError(
        "command_rejected",
        `A move for this agent to ${existingForSeat.targetLabel} is already pending reconciliation or cleanup.`,
        409,
      );
    }
  }

  const applyCommandId = deriveDeterministicUuidFromHandoff(request.handoffId, "thread.handoff.apply");
  const moveCommandId = deriveDeterministicUuidFromHandoff(request.handoffId, "move_agent_thread_binding");
  const bindCommandId = deriveDeterministicUuidFromHandoff(request.handoffId, "binding.bind");
  const cleanupCommandId = deriveDeterministicUuidFromHandoff(request.handoffId, "unbind_agent_thread");

  let journalRecord: AgentMoveJournalRecord | null = null;
  if (rebindReq && moveJournal && journalScope) {
    const now = nowFn();
    journalRecord = Object.freeze({
      version: 1,
      handoffId: request.handoffId,
      userId: viewer,
      workspaceId: normalizeId(request.workspaceId),
      principalId: normalizeId(rebindReq.principalId),
      bindingId: normalizeId(rebindReq.bindingId),
      expectedBindingEpoch: rebindReq.expectedBindingEpoch,
      sourceDeviceId: sourceDevice.deviceId,
      sourceDeviceGeneration: sourceDevice.deviceGeneration,
      sourceThreadId: request.sourceThreadId,
      targetDeviceId: targetDevice.deviceId,
      targetDeviceGeneration: targetDevice.deviceGeneration,
      targetLabel: targetDevice.label || request.targetLabel,
      targetProjectId: request.targetProjectId,
      engineEnvId: rebindReq.engineEnvId?.trim() || "local",
      applyCommandId,
      moveCommandId,
      bindCommandId,
      cleanupCommandId,
      stage: "packing",
      targetThreadId: null,
      resolvedProjectId: null,
      worktreePath: null,
      branch: null,
      launchAuthToken: null,
      launchAuthExpiresAt: null,
      movedBindingEpoch: null,
      applyOutcomeUnknown: false,
      cloudMoveAttempted: false,
      cloudMoved: false,
      targetBindAttempted: false,
      lastError: null,
      createdAtMs: now,
      updatedAtMs: now,
    });
    upsertAgentMoveRecord(moveJournal.storage, journalScope, journalRecord, now);
  }

  const updatePreMoveJournal = (patch: Partial<AgentMoveJournalRecord>) => {
    if (!journalRecord || !moveJournal || !journalScope) return;
    const now = nowFn();
    journalRecord = Object.freeze({
      ...journalRecord,
      ...patch,
      updatedAtMs: now,
    });
    upsertAgentMoveRecord(moveJournal.storage, journalScope, journalRecord, now);
  };

  const dropPreMoveJournal = () => {
    if (!journalRecord || !moveJournal || !journalScope) return;
    deleteAgentMoveRecord(moveJournal.storage, journalScope, journalRecord.handoffId, nowFn());
    journalRecord = null;
  };

  let env: Awaited<ReturnType<HandoffShellPort["packThreadHandoff"]>>["envelope"];
  try {
    request.onStage?.("packing");
    assertStillPinned();
    await ensureHostShellConnected(sourceShell, sourceDevice.label || "Source host");
    assertStillPinned();
    const packed = await sourceShell.packThreadHandoff({
      handoffId: request.handoffId,
      threadId: request.sourceThreadId,
      targetDevice,
    });
    assertStillPinned();

    // Verify opaque routing header agreement without ever accessing plaintext or private keys.
    env = packed.envelope;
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
    assertStillPinned();
    await ensureHostShellConnected(targetShell, targetDevice.label || "Target host");
    assertStillPinned();
  } catch (err) {
    // Target apply was never dispatched: safe to drop the untouched packing journal record.
    dropPreMoveJournal();
    throw err;
  }

  let applied: Awaited<ReturnType<HandoffShellPort["applyThreadHandoff"]>>;
  try {
    request.onStage?.("applying");
    assertStillPinned();
    updatePreMoveJournal({ stage: "applying", applyOutcomeUnknown: true, lastError: null });
    applied = await targetShell.applyThreadHandoff({
      commandId: applyCommandId,
      envelope: env,
      projectId: request.targetProjectId,
    });
    assertStillPinned();
  } catch (err) {
    if (isDefinitiveApplyRejection(err)) {
      // Target Host definitively rejected apply before importing: safe to clear journal.
      dropPreMoveJournal();
    } else if (!pinned || pinned.isCurrent(request.workspaceId)) {
      // Ambiguous / lost-reply / network / timeout error: retain stage="applying" so
      // restart reconciliation resolves the exact applyCommandId receipt without double import.
      updatePreMoveJournal({
        stage: "applying",
        applyOutcomeUnknown: true,
        lastError: err instanceof Error ? err.message : String(err),
      });
    }
    throw err;
  }

  if (!rebindReq) {
    return {
      targetDeviceId: targetDevice.deviceId,
      targetThreadId: applied.threadId,
      worktreePath: applied.worktreePath,
      branch: applied.branch,
      reboundBinding: null,
      rebindWarning: null,
    };
  }

  const resolvedProjectId = applied.projectId ?? request.targetProjectId ?? "";
  if (!input.moveCloudBinding || typeof targetShell.bindLaunchedThread !== "function") {
    dropPreMoveJournal();
    return {
      targetDeviceId: targetDevice.deviceId,
      targetThreadId: applied.threadId,
      worktreePath: applied.worktreePath,
      branch: applied.branch,
      reboundBinding: null,
      rebindWarning:
        "Conversation copied to the destination computer, but this session could not rebind the agent seat automatically.",
    };
  }

  if (!applied.launchAuthToken || !resolvedProjectId) {
    dropPreMoveJournal();
    return {
      targetDeviceId: targetDevice.deviceId,
      targetThreadId: applied.threadId,
      worktreePath: applied.worktreePath,
      branch: applied.branch,
      reboundBinding: null,
      rebindWarning:
        "Conversation copied to the destination computer, but the destination host needs an update before the agent seat can be rebound.",
    };
  }

  const now = nowFn();
  const readyRecord: AgentMoveJournalRecord = Object.freeze({
    ...(journalRecord ?? {
      version: 1 as const,
      handoffId: request.handoffId,
      userId: viewer,
      workspaceId: normalizeId(request.workspaceId),
      principalId: normalizeId(rebindReq.principalId),
      bindingId: normalizeId(rebindReq.bindingId),
      expectedBindingEpoch: rebindReq.expectedBindingEpoch,
      sourceDeviceId: sourceDevice.deviceId,
      sourceDeviceGeneration: sourceDevice.deviceGeneration,
      sourceThreadId: request.sourceThreadId,
      targetDeviceId: targetDevice.deviceId,
      targetDeviceGeneration: targetDevice.deviceGeneration,
      targetLabel: targetDevice.label || request.targetLabel,
      targetProjectId: request.targetProjectId,
      engineEnvId: rebindReq.engineEnvId?.trim() || "local",
      applyCommandId,
      moveCommandId,
      bindCommandId,
      cleanupCommandId,
      cloudMoveAttempted: false,
      cloudMoved: false,
      targetBindAttempted: false,
      movedBindingEpoch: null,
      lastError: null,
      createdAtMs: now,
    }),
    stage: "moving_cloud",
    targetThreadId: applied.threadId,
    resolvedProjectId,
    worktreePath: applied.worktreePath,
    branch: applied.branch,
    launchAuthToken: applied.launchAuthToken,
    launchAuthExpiresAt: applied.launchAuthExpiresAt,
    applyOutcomeUnknown: false,
    updatedAtMs: now,
  });

  if (moveJournal && journalScope) {
    upsertAgentMoveRecord(moveJournal.storage, journalScope, readyRecord, now);
  }

  return finalizeAppliedAgentMove({
    initialRecord: readyRecord,
    targetDevice,
    targetShell,
    pinned,
    assertStillPinned,
    journalScope,
    moveJournal,
    fetchCurrentCloudBinding: input.fetchCurrentCloudBinding,
    moveCloudBinding: input.moveCloudBinding,
    onAfterRebind: input.onAfterRebind,
    rebindRetryDelayMs: input.rebindRetryDelayMs,
  });
}

/**
 * Resumes and reconciles a persisted owner-scoped pending agent-seat move after a renderer
 * restart, account/workspace switch, exhausted transient retries, or lost acknowledgement.
 *
 * Guarantees:
 * - Never performs a second `packThreadHandoff` or `applyThreadHandoff` import.
 * - Never advances `binding_epoch` again if cloud already moved to `(targetDevice, targetThread)`.
 * - Replays the exact persisted `bindCommandId` on Target Host so lost bind replies converge.
 * - Transitions genuinely expired authorizations to `"expired"` cleanly without infinite retries.
 */
export async function reconcilePendingAgentMove(
  input: ReconcilePendingAgentMoveInput,
): Promise<ThreadHandoffCompletion> {
  const viewer = normalizeId(input.viewerUserId);
  if (!viewer) {
    throw new SessionClientError("unauthenticated", "Sign in as the host owner to reconcile pending moves.", 403);
  }
  const nowFn = input.moveJournal.nowMs ?? Date.now;
  const journalScope: AgentMoveJournalScope = {
    originHash: input.moveJournal.originHash,
    userId: viewer,
  };
  const record = getAgentMoveRecord(input.moveJournal.storage, journalScope, input.handoffId, nowFn);
  if (!record) {
    throw new SessionClientError("not_found", "Pending agent move record was not found.", 404);
  }

  const pinned = input.pinContext ? input.pinContext() : null;
  if (input.pinContext && (!pinned || normalizeId(pinned.userId) !== viewer || !pinned.isCurrent(record.workspaceId))) {
    throw new SessionClientError("stale_context", "Account or workspace changed before reconciling pending move.", 409);
  }
  const assertStillPinned = () => {
    if (pinned && !pinned.isCurrent(record.workspaceId)) {
      throw new SessionClientError("stale_context", "Account or workspace changed while reconciling pending move.", 409);
    }
  };

  if (record.stage === "packing") {
    // Interrupted before target apply was ever dispatched: safe to clear without side effects.
    deleteAgentMoveRecord(input.moveJournal.storage, journalScope, record.handoffId, nowFn());
    throw new SessionClientError(
      "command_rejected",
      "Pending move was interrupted before transfer; start a fresh move to retry.",
      409,
    );
  }

  if (record.stage === "expired") {
    throw new SessionClientError(
      "command_rejected",
      record.lastError ?? "Destination host authorization expired before activation completed.",
      403,
      "launch_auth_expired",
    );
  }

  const targetDevice = await verifyPinnedAttestedTargetHost({
    devices: input.devices,
    pinnedHostFingerprints: input.pinnedHostFingerprints,
    viewer,
    targetDeviceId: record.targetDeviceId,
    targetDeviceGeneration: record.targetDeviceGeneration,
  });

  const targetShell = input.acquireHostShell(targetDevice.deviceId);
  if (!targetShell) {
    throw new SessionClientError("host_offline", "Could not acquire destination host relay session.", 503);
  }

  let activeRecord = record;
  if (activeRecord.stage === "applying") {
    if (typeof targetShell.getThreadHandoffApplyStatus !== "function") {
      throw new SessionClientError(
        "unavailable",
        "Destination host session does not support handoff receipt reconciliation.",
        503,
      );
    }
    assertStillPinned();
    await ensureHostShellConnected(targetShell, targetDevice.label || "Target host");
    assertStillPinned();
    const applyStatus = await targetShell.getThreadHandoffApplyStatus({
      applyCommandId: activeRecord.applyCommandId,
      handoffId: activeRecord.handoffId,
      sourceDeviceId: activeRecord.sourceDeviceId,
      sourceDeviceGeneration: activeRecord.sourceDeviceGeneration,
    });
    assertStillPinned();

    if (applyStatus.status === "not_found" || applyStatus.status === "failed") {
      deleteAgentMoveRecord(input.moveJournal.storage, journalScope, activeRecord.handoffId, nowFn());
      throw new SessionClientError(
        "command_rejected",
        applyStatus.status === "failed"
          ? applyStatus.message
          : "Previous transfer did not reach the destination computer; start a fresh move to retry.",
        409,
      );
    }
    if (applyStatus.status !== "completed") {
      throw new SessionClientError(
        "unavailable",
        applyStatus.status === "in_flight"
          ? "Destination computer is still finishing the previous transfer."
          : "Destination transfer outcome is ambiguous; wait or check the destination host.",
        503,
      );
    }

    const resolvedProjectId = applyStatus.projectId ?? activeRecord.targetProjectId ?? "";
    if (!applyStatus.launchAuthToken || !resolvedProjectId) {
      deleteAgentMoveRecord(input.moveJournal.storage, journalScope, activeRecord.handoffId, nowFn());
      return {
        targetDeviceId: targetDevice.deviceId,
        targetThreadId: applyStatus.threadId,
        worktreePath: applyStatus.worktreePath,
        branch: applyStatus.branch,
        reboundBinding: null,
        rebindWarning:
          "Conversation copied to the destination computer, but the destination host needs an update before the agent seat can be rebound.",
      };
    }

    const now = nowFn();
    activeRecord = Object.freeze({
      ...activeRecord,
      stage: "moving_cloud",
      targetThreadId: applyStatus.threadId,
      resolvedProjectId,
      worktreePath: applyStatus.worktreePath,
      branch: applyStatus.branch,
      launchAuthToken: applyStatus.launchAuthToken,
      launchAuthExpiresAt: applyStatus.launchAuthExpiresAt,
      applyOutcomeUnknown: false,
      lastError: null,
      updatedAtMs: now,
    });
    upsertAgentMoveRecord(input.moveJournal.storage, journalScope, activeRecord, now);
  }

  return finalizeAppliedAgentMove({
    initialRecord: activeRecord,
    targetDevice,
    targetShell,
    pinned,
    assertStillPinned,
    journalScope,
    moveJournal: input.moveJournal,
    fetchCurrentCloudBinding: input.fetchCurrentCloudBinding,
    moveCloudBinding: input.moveCloudBinding,
    onAfterRebind: input.onAfterRebind,
    rebindRetryDelayMs: input.rebindRetryDelayMs,
  });
}

/**
 * Cleans up an expired or owner-abandoned pending agent move via owner-authorized
 * `unbind_agent_thread` (using the persisted deterministic `cleanupCommandId`), then
 * removes the journal record.
 */
export async function cleanupAbandonedAgentMove(
  input: CleanupAbandonedAgentMoveInput,
): Promise<CleanupAbandonedAgentMoveResult> {
  const viewer = normalizeId(input.viewerUserId);
  if (!viewer) {
    throw new SessionClientError("unauthenticated", "Sign in as the host owner to clean up pending moves.", 403);
  }
  const nowFn = input.moveJournal.nowMs ?? Date.now;
  const journalScope: AgentMoveJournalScope = {
    originHash: input.moveJournal.originHash,
    userId: viewer,
  };
  const record = getAgentMoveRecord(input.moveJournal.storage, journalScope, input.handoffId, nowFn);
  if (!record) {
    return { handoffId: input.handoffId, cloudUnbound: false, alreadyClean: true };
  }

  const pinned = input.pinContext ? input.pinContext() : null;
  if (input.pinContext && (!pinned || normalizeId(pinned.userId) !== viewer || !pinned.isCurrent(record.workspaceId))) {
    throw new SessionClientError("stale_context", "Account or workspace changed before cleaning up pending move.", 409);
  }

  let cloudUnbound = false;
  if ((record.cloudMoved || record.cloudMoveAttempted) && input.unbindCloudBinding) {
    const liveBinding = await input.fetchCurrentCloudBinding(record.bindingId, pinned);
    if (pinned && !pinned.isCurrent(record.workspaceId)) {
      throw new SessionClientError("stale_context", "Account or workspace changed before cleaning up pending move.", 409);
    }

    // Strict safety gate: ONLY unbind when live cloud state matches the exact moved target
    // `(targetDeviceId, targetDeviceGeneration, targetThreadId)` and exact moved epoch
    // (`> expectedBindingEpoch`, and `=== movedBindingEpoch` when known). NEVER fall back
    // to `record.expectedBindingEpoch`, which could remove the still-valid source binding!
    const exactMovedTargetMatched =
      liveBinding !== null &&
      bindingMatchesTarget(liveBinding, record) &&
      (record.movedBindingEpoch === null || liveBinding.bindingEpoch === record.movedBindingEpoch);

    if (exactMovedTargetMatched) {
      try {
        await input.unbindCloudBinding(
          {
            commandId: record.cleanupCommandId,
            bindingId: record.bindingId,
            expectedBindingEpoch: liveBinding.bindingEpoch,
          },
          pinned,
        );
        if (pinned && !pinned.isCurrent(record.workspaceId)) {
          throw new SessionClientError("stale_context", "Account or workspace changed during move cleanup.", 409);
        }
        cloudUnbound = true;
      } catch (err) {
        if (err instanceof SessionClientError && err.code === "stale_context") {
          throw err;
        }
        if (!isAlreadyUnboundError(err)) {
          if (!pinned || pinned.isCurrent(record.workspaceId)) {
            upsertAgentMoveRecord(
              input.moveJournal.storage,
              journalScope,
              Object.freeze({
                ...record,
                lastError: err instanceof Error ? err.message : String(err),
              }),
              nowFn(),
            );
          }
          throw err;
        }
      }
    }
  }

  deleteAgentMoveRecord(input.moveJournal.storage, journalScope, record.handoffId, nowFn());
  if (!pinned || pinned.isCurrent(record.workspaceId)) {
    await input.onAfterRebind?.(pinned);
  }
  return { handoffId: record.handoffId, cloudUnbound, alreadyClean: !cloudUnbound };
}
