/**
 * Minimal type-only shim for upstream `packages/client-runtime/src/state/models.ts`.
 * Supplies `EnvironmentThreadShell` and `PendingSubagentRequest` shapes needed by
 * verbatim mirrored `threadSettled.ts` without dragging in upstream environment stores.
 */
import type { OrchestrationV2ThreadShell } from "../../../generated/contracts/index.ts";

export type PendingSubagentRequest = "approval" | "user_input";

export interface ThreadRunSummaryLike {
  readonly runId?: string | null;
  readonly turnId?: unknown;
  readonly assistantMessageId?: unknown;
  readonly status?: string;
  readonly state?: string;
  readonly requestedAt?: string | null;
  readonly startedAt?: string | null;
  readonly completedAt?: string | null;
}

export interface EnvironmentThreadShell {
  readonly source: Pick<OrchestrationV2ThreadShell, "pendingRuntimeRequest">;
  readonly latestRun: ThreadRunSummaryLike | null;
}
