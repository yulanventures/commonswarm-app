/**
 * Pure client-runtime state and selection helpers for "Continue on another machine"
 * thread handoff, matching upstream `d8e049f9` (`packages/client-runtime/src/state/peerLinks.ts`
 * and `apps/web/src/components/chat/ThreadHandoffBanner.tsx`) without hosted relay or third-party auth deps.
 */

export type ThreadHandoffStage =
  | "packing"
  | "transferring"
  | "applying";

export type ThreadHandoffClientState =
  | { readonly state: "idle" }
  | {
      readonly state: "departing";
      readonly handoffId: string;
      readonly targetDeviceId: string;
      readonly targetLabel: string;
      readonly stage: ThreadHandoffStage;
    }
  | {
      readonly state: "departed";
      readonly handoffId: string;
      readonly targetDeviceId: string;
      readonly targetLabel: string;
      readonly targetThreadId: string;
      readonly worktreePath?: string | null;
      readonly branch?: string | null;
    }
  | {
      readonly state: "failed";
      readonly handoffId: string;
      readonly targetDeviceId: string;
      readonly targetLabel: string;
      readonly lastError: string;
    };

export interface ThreadHandoffTargetOptionLike {
  readonly deviceId: string;
  readonly reason: string | null;
  readonly projectSelectionRequired?: boolean;
}

export const IDLE_THREAD_HANDOFF_STATE: ThreadHandoffClientState = Object.freeze({ state: "idle" });

/** A thread can start a handoff unless one is currently departing or already departed. */
export function threadCanStartHandoff(
  handoff: ThreadHandoffClientState | null | undefined,
): boolean {
  return handoff == null || handoff.state === "idle" || handoff.state === "failed";
}

/** The source copy blocks composer sends once the handoff is departing or departed. */
export function threadHandoffClosesComposer(
  handoff: ThreadHandoffClientState | null | undefined,
): handoff is Extract<ThreadHandoffClientState, { readonly state: "departing" | "departed" }> {
  return handoff?.state === "departing" || handoff?.state === "departed";
}

/** Human-readable composer lock reason while a thread is moving away, or null when unlocked. */
export function threadHandoffSendBlockReason(
  handoff: ThreadHandoffClientState | null | undefined,
): string | null {
  if (!threadHandoffClosesComposer(handoff)) return null;
  return handoff.state === "departing"
    ? `Moving to ${handoff.targetLabel}`
    : `Continues on ${handoff.targetLabel}`;
}

/**
 * Default selected target machine before the user picks: `preferred` while it is eligible,
 * else the sole eligible machine; multiple eligible machines with no preference start blank.
 */
export function defaultHandoffTarget<Option extends ThreadHandoffTargetOptionLike>(
  options: readonly Option[],
  preferred: string | null | undefined,
): Option | undefined {
  const movable = options.filter(
    (option) => option.reason === null || option.projectSelectionRequired === true,
  );
  const normalizedPreferred = preferred?.trim().toLowerCase() ?? "";
  if (normalizedPreferred) {
    const match = movable.find((option) => option.deviceId.trim().toLowerCase() === normalizedPreferred);
    if (match) return match;
  }
  return movable.length === 1 ? movable[0] : undefined;
}

export type ThreadHandoffAction =
  | {
      readonly type: "start";
      readonly handoffId: string;
      readonly targetDeviceId: string;
      readonly targetLabel: string;
      readonly stage?: ThreadHandoffStage;
    }
  | {
      readonly type: "stage";
      readonly handoffId: string;
      readonly stage: ThreadHandoffStage;
    }
  | {
      readonly type: "succeed";
      readonly handoffId: string;
      readonly targetThreadId: string;
      readonly worktreePath?: string | null;
      readonly branch?: string | null;
    }
  | {
      readonly type: "fail";
      readonly handoffId: string;
      readonly lastError: string;
    }
  | { readonly type: "dismiss" }
  | { readonly type: "reset" };

/** Pure deterministic state machine for client-side thread handoff lifecycle. */
export function reduceThreadHandoffClientState(
  current: ThreadHandoffClientState,
  action: ThreadHandoffAction,
): ThreadHandoffClientState {
  switch (action.type) {
    case "start": {
      if (!threadCanStartHandoff(current)) return current;
      return Object.freeze({
        state: "departing",
        handoffId: action.handoffId,
        targetDeviceId: action.targetDeviceId,
        targetLabel: action.targetLabel,
        stage: action.stage ?? "packing",
      });
    }
    case "stage": {
      if (current.state !== "departing" || current.handoffId !== action.handoffId) return current;
      return Object.freeze({ ...current, stage: action.stage });
    }
    case "succeed": {
      if (current.state !== "departing" || current.handoffId !== action.handoffId) return current;
      return Object.freeze({
        state: "departed",
        handoffId: current.handoffId,
        targetDeviceId: current.targetDeviceId,
        targetLabel: current.targetLabel,
        targetThreadId: action.targetThreadId,
        ...(action.worktreePath !== undefined ? { worktreePath: action.worktreePath } : {}),
        ...(action.branch !== undefined ? { branch: action.branch } : {}),
      });
    }
    case "fail": {
      if (current.state !== "departing" || current.handoffId !== action.handoffId) return current;
      return Object.freeze({
        state: "failed",
        handoffId: current.handoffId,
        targetDeviceId: current.targetDeviceId,
        targetLabel: current.targetLabel,
        lastError: action.lastError,
      });
    }
    case "dismiss": {
      return current.state === "failed" ? IDLE_THREAD_HANDOFF_STATE : current;
    }
    case "reset": {
      return IDLE_THREAD_HANDOFF_STATE;
    }
  }
}
