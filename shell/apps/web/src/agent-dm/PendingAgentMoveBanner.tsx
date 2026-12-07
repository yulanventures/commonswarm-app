import { AlertTriangleIcon } from "lucide-react";
import { useState } from "react";
import type { AgentMoveJournalRecord } from "../../../../packages/session-client/src/index.ts";
import { Button } from "../kit/index.ts";
import { sanitizeDisplayText } from "./model.ts";

export interface PendingAgentMoveBannerProps {
  readonly expiredMoves: readonly AgentMoveJournalRecord[];
  readonly agentNameForPrincipal?: (principalId: string) => string | null;
  readonly onCleanup: (handoffId: string) => Promise<void>;
}

/**
 * Owner-visible recovery banner for agent moves whose destination authorization expired
 * after cloud commit. Lets the owner cleanly unbind the pending destination seat once
 * verified against live cloud binding state.
 */
export function PendingAgentMoveBanner({
  expiredMoves,
  agentNameForPrincipal,
  onCleanup,
}: PendingAgentMoveBannerProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [errorText, setErrorText] = useState<string | null>(null);

  if (expiredMoves.length === 0) return null;

  const handleCleanup = async (handoffId: string) => {
    if (busyId) return;
    setBusyId(handoffId);
    setErrorText(null);
    try {
      await onCleanup(handoffId);
    } catch (err) {
      setErrorText(err instanceof Error ? sanitizeDisplayText(err.message) : "Could not clean up pending move.");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div
      role="alert"
      data-slot="pending-agent-move-banner"
      className="flex flex-col gap-2 border-b border-border/70 bg-muted/40 px-4 py-2.5 text-xs text-ink"
    >
      {expiredMoves.map((rec) => {
        const agentName = agentNameForPrincipal?.(rec.principalId);
        const label = agentName ? sanitizeDisplayText(agentName) : "Agent";
        const target = sanitizeDisplayText(rec.targetLabel);
        const isBusy = busyId === rec.handoffId;
        return (
          <div
            key={rec.handoffId}
            data-expired-agent-move={rec.handoffId}
            className="flex flex-wrap items-center justify-between gap-2"
          >
            <div className="flex min-w-0 items-center gap-2">
              <AlertTriangleIcon className="size-3.5 shrink-0 text-needs-you" aria-hidden="true" />
              <span className="min-w-0">
                {label} move to {target} expired before activation completed.
              </span>
            </div>
            <Button
              tone="secondary"
              size="xs"
              type="button"
              disabled={busyId !== null}
              data-agent-move-cleanup={rec.handoffId}
              onClick={() => void handleCleanup(rec.handoffId)}
            >
              {isBusy ? "Cleaning up…" : "Clean up pending move"}
            </Button>
          </div>
        );
      })}
      {errorText ? (
        <p className="text-xs text-needs-you" data-slot="pending-agent-move-error">
          {errorText}
        </p>
      ) : null}
    </div>
  );
}
