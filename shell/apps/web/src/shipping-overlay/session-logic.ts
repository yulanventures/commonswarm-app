/**
 * Minimal CommonSwarm stand-in for upstream `session-logic.ts`.
 * Supplies `TaskListPlan` for verbatim mirrored `ThreadDetailsTasks.tsx`.
 */
import type { OrchestrationV2PlanStep } from "../../../../packages/upstream-orchestration/src/index.ts";

export interface TaskListPlan {
  readonly steps: readonly OrchestrationV2PlanStep[];
}
