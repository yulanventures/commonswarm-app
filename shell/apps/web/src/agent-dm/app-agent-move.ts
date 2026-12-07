/**
 * Production App entry-point service for durable owner-scoped agent-seat moves,
 * startup/reconnect reconciliation (covering `applying`, `moving_cloud`, and `binding_target`),
 * and owner-triggered post-commit expired move cleanup (`unbind_agent_thread`).
 *
 * Zero React/DOM or alias dependencies so `App.tsx` and automated tests exercise the exact
 * same production orchestration and context-fencing code path.
 */
import type { PinnedAccountContext } from "../../../../packages/contracts/src/index.ts";
import {
  listAgentMoveRecords,
  type AgentMoveJournalRecord,
  type AgentMoveStorage,
  type AgentThreadBindingDescriptor,
  type HostDeviceDescriptor,
} from "../../../../packages/session-client/src/index.ts";
import {
  cleanupAbandonedAgentMove,
  executeClientThreadHandoffOverRelay,
  reconcilePendingAgentMove,
  type CleanupAbandonedAgentMoveResult,
  type HandoffShellPort,
  type MoveCloudAgentBindingInput,
  type UnbindCloudAgentBindingInput,
} from "./thread-handoff-coordinator.ts";
import type { ThreadHandoffCompletion, ThreadHandoffStartRequest } from "./thread-handoff-model.ts";

export interface AppAgentMoveCommandPort {
  command<T = unknown>(
    pinned: PinnedAccountContext,
    input: {
      readonly commandId: string;
      readonly workspaceId: string;
      readonly scope?: "workspace" | "account";
      readonly command: Readonly<Record<string, unknown>>;
    },
  ): Promise<T>;
}

export interface CreateAppAgentMoveServiceInput {
  readonly viewerUserId: string | null;
  readonly workspaceId: string | null;
  readonly originHash: string;
  readonly storage: AgentMoveStorage;
  readonly devices: readonly HostDeviceDescriptor[];
  readonly pinnedHostFingerprints: Readonly<Record<string, string>>;
  readonly commandPort: AppAgentMoveCommandPort;
  readonly pinContext: () => PinnedAccountContext | null;
  readonly acquireHostShell: (deviceId: string) => HandoffShellPort | null;
  readonly getHostShellOnline?: (deviceId: string) => boolean | null;
  readonly refreshDirectoryAndReadBinding: (
    workspaceId: string,
    bindingId: string,
    pinned: PinnedAccountContext | null,
  ) => Promise<AgentThreadBindingDescriptor | null>;
  readonly onAfterMutation?: (workspaceId: string, pinned: PinnedAccountContext | null) => Promise<void>;
  readonly onJournalChange?: () => void;
  readonly inFlightSet?: Set<string>;
  readonly executeHandoff?: typeof executeClientThreadHandoffOverRelay;
  readonly nowMs?: () => number;
  readonly rebindRetryDelayMs?: number;
}

export interface AppAgentMoveService {
  readonly startMove: (request: ThreadHandoffStartRequest) => Promise<ThreadHandoffCompletion>;
  readonly listReconcilableMoves: () => readonly AgentMoveJournalRecord[];
  readonly listExpiredMoves: () => readonly AgentMoveJournalRecord[];
  readonly reconcilePendingMoves: () => Promise<readonly { readonly handoffId: string; readonly ok: boolean; readonly error?: unknown }[]>;
  readonly cleanupExpiredMove: (handoffId: string) => Promise<CleanupAbandonedAgentMoveResult>;
}

export function createAppAgentMoveService(input: CreateAppAgentMoveServiceInput): AppAgentMoveService {
  const inFlight = input.inFlightSet ?? new Set<string>();
  const nowFn = input.nowMs ?? Date.now;

  const moveCloudBinding = async (
    workspaceId: string,
    moveInput: MoveCloudAgentBindingInput,
    pinned: PinnedAccountContext | null,
  ): Promise<{ readonly bindingEpoch: number; readonly engineProjectId?: string }> => {
    if (!pinned || !pinned.isCurrent(workspaceId)) {
      throw new Error("Account or workspace changed before moving the agent seat.");
    }
    const res = await input.commandPort.command<Record<string, unknown>>(pinned, {
      commandId: moveInput.commandId,
      workspaceId: "account",
      scope: "account",
      command: {
        kind: "move_agent_thread_binding",
        binding_id: moveInput.bindingId,
        expected_binding_epoch: moveInput.expectedBindingEpoch,
        device_id: moveInput.deviceId,
        device_generation: moveInput.deviceGeneration,
        engine_env_id: moveInput.engineEnvId,
        engine_project_id: moveInput.engineProjectId,
        engine_thread_id: moveInput.engineThreadId,
      },
    });
    const bindingRec =
      res && typeof res.binding === "object" && res.binding !== null
        ? (res.binding as Record<string, unknown>)
        : null;
    const nextEpoch =
      bindingRec && typeof bindingRec.binding_epoch === "number"
        ? bindingRec.binding_epoch
        : moveInput.expectedBindingEpoch + 1;
    const nextProjectId =
      bindingRec && typeof bindingRec.engine_project_id === "string"
        ? bindingRec.engine_project_id
        : moveInput.engineProjectId;
    return { bindingEpoch: nextEpoch, engineProjectId: nextProjectId };
  };

  const unbindCloudBinding = async (
    workspaceId: string,
    unbindInput: UnbindCloudAgentBindingInput,
    pinned: PinnedAccountContext | null,
  ): Promise<void> => {
    if (!pinned || !pinned.isCurrent(workspaceId)) {
      throw new Error("Account or workspace changed before cleaning up the pending move.");
    }
    await input.commandPort.command(pinned, {
      commandId: unbindInput.commandId,
      workspaceId: "account",
      scope: "account",
      command: {
        kind: "unbind_agent_thread",
        binding_id: unbindInput.bindingId,
        expected_binding_epoch: unbindInput.expectedBindingEpoch,
      },
    });
  };

  const journalConfig = {
    storage: input.storage,
    originHash: input.originHash,
    nowMs: nowFn,
  };

  const listAllForWorkspace = (): readonly AgentMoveJournalRecord[] => {
    if (!input.viewerUserId || !input.workspaceId) return Object.freeze([]);
    return listAgentMoveRecords(
      input.storage,
      { originHash: input.originHash, userId: input.viewerUserId },
      { workspaceId: input.workspaceId, nowMs: nowFn },
    );
  };

  const listReconcilableMoves = (): readonly AgentMoveJournalRecord[] =>
    Object.freeze(
      listAllForWorkspace().filter(
        (rec) =>
          rec.stage === "applying" ||
          rec.stage === "moving_cloud" ||
          rec.stage === "binding_target",
      ),
    );

  const listExpiredMoves = (): readonly AgentMoveJournalRecord[] =>
    Object.freeze(listAllForWorkspace().filter((rec) => rec.stage === "expired"));

  const startMove = async (request: ThreadHandoffStartRequest): Promise<ThreadHandoffCompletion> => {
    const runHandoff = input.executeHandoff ?? executeClientThreadHandoffOverRelay;
    try {
      return await runHandoff({
        request,
        devices: input.devices,
        pinnedHostFingerprints: input.pinnedHostFingerprints,
        viewerUserId: input.viewerUserId,
        acquireHostShell: input.acquireHostShell,
        pinContext: input.pinContext,
        moveJournal: journalConfig,
        fetchCurrentCloudBinding: (bindingId, pinned) =>
          input.refreshDirectoryAndReadBinding(request.workspaceId, bindingId, pinned),
        moveCloudBinding: (moveInput, pinned) =>
          moveCloudBinding(request.workspaceId, moveInput, pinned),
        onAfterRebind: async (pinned) => {
          await input.onAfterMutation?.(request.workspaceId, pinned);
        },
        rebindRetryDelayMs: input.rebindRetryDelayMs,
      });
    } finally {
      input.onJournalChange?.();
    }
  };

  const reconcilePendingMoves = async () => {
    const viewerUserId = input.viewerUserId;
    const workspaceId = input.workspaceId;
    if (!viewerUserId || !workspaceId) return Object.freeze([]);

    const candidates = listReconcilableMoves();
    const outcomes: Array<{ readonly handoffId: string; readonly ok: boolean; readonly error?: unknown }> = [];

    for (const rec of candidates) {
      const targetKey = rec.targetDeviceId.trim().toLowerCase();
      const targetDevice = input.devices.find(
        (d) =>
          !d.revokedAt &&
          d.deviceId.trim().toLowerCase() === targetKey &&
          d.deviceGeneration === rec.targetDeviceGeneration,
      );
      const hasPin = Boolean(
        input.pinnedHostFingerprints[targetKey] ??
          input.pinnedHostFingerprints[rec.targetDeviceId],
      );
      const online = input.getHostShellOnline?.(rec.targetDeviceId) ?? null;
      if (!targetDevice || !hasPin || online === false) continue;
      if (inFlight.has(rec.handoffId)) continue;
      inFlight.add(rec.handoffId);
      try {
        await reconcilePendingAgentMove({
          handoffId: rec.handoffId,
          devices: input.devices,
          pinnedHostFingerprints: input.pinnedHostFingerprints,
          viewerUserId,
          acquireHostShell: input.acquireHostShell,
          pinContext: input.pinContext,
          moveJournal: journalConfig,
          fetchCurrentCloudBinding: (bindingId, pinned) =>
            input.refreshDirectoryAndReadBinding(rec.workspaceId, bindingId, pinned),
          moveCloudBinding: (moveInput, pinned) =>
            moveCloudBinding(rec.workspaceId, moveInput, pinned),
          onAfterRebind: async (pinned) => {
            await input.onAfterMutation?.(rec.workspaceId, pinned);
          },
          rebindRetryDelayMs: input.rebindRetryDelayMs,
        });
        outcomes.push({ handoffId: rec.handoffId, ok: true });
      } catch (err) {
        outcomes.push({ handoffId: rec.handoffId, ok: false, error: err });
      } finally {
        inFlight.delete(rec.handoffId);
        input.onJournalChange?.();
      }
    }

    return Object.freeze(outcomes);
  };

  const cleanupExpiredMove = async (handoffId: string): Promise<CleanupAbandonedAgentMoveResult> => {
    const workspaceId = input.workspaceId ?? "";
    try {
      return await cleanupAbandonedAgentMove({
        handoffId,
        viewerUserId: input.viewerUserId,
        pinContext: input.pinContext,
        moveJournal: journalConfig,
        fetchCurrentCloudBinding: (bindingId, pinned) =>
          input.refreshDirectoryAndReadBinding(workspaceId, bindingId, pinned),
        unbindCloudBinding: (unbindInput, pinned) =>
          unbindCloudBinding(workspaceId, unbindInput, pinned),
        onAfterRebind: async (pinned) => {
          await input.onAfterMutation?.(workspaceId, pinned);
        },
      });
    } finally {
      input.onJournalChange?.();
    }
  };

  return Object.freeze({
    startMove,
    listReconcilableMoves,
    listExpiredMoves,
    reconcilePendingMoves,
    cleanupExpiredMove,
  });
}
