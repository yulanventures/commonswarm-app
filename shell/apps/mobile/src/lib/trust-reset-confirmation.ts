/**
 * "Forget trusted hosts" confirmation, bound to the account context it was opened in.
 *
 * The confirmation captures the `PinnedAccountContext` (login, user, workspace, view generation
 * and sign-out generation) when the prompt opens. Acceptance re-checks that exact context and
 * clears only the captured user; any drift in between (account switch, workspace switch,
 * sign-out, or a same-user re-login, which mints a new login and bumps the view generation)
 * discards the confirmation without touching trust state.
 *
 * Zero `react-native`, zero `node:*`, zero `Buffer`.
 */
import type { PinnedAccountContext } from "../../../../packages/contracts/src/index.ts";

export interface TrustResetConfirmation {
  readonly context: PinnedAccountContext;
}

export function openTrustResetConfirmation(
  pinned: PinnedAccountContext | null,
): TrustResetConfirmation | null {
  if (!pinned || !pinned.isCurrent(pinned.workspaceId)) return null;
  return Object.freeze({ context: pinned });
}

export function isTrustResetConfirmationCurrent(
  confirmation: TrustResetConfirmation | null,
): confirmation is TrustResetConfirmation {
  return confirmation !== null && confirmation.context.isCurrent(confirmation.context.workspaceId);
}

/**
 * Runs `clearAccount` for the captured user only if the captured context is still current.
 * The check and the call happen in the same synchronous step, with no await in between.
 */
export async function acceptTrustResetConfirmation(
  confirmation: TrustResetConfirmation | null,
  clearAccount: (userId: string) => Promise<void>,
): Promise<"cleared" | "discarded"> {
  if (!isTrustResetConfirmationCurrent(confirmation)) return "discarded";
  await clearAccount(confirmation.context.userId);
  return "cleared";
}
