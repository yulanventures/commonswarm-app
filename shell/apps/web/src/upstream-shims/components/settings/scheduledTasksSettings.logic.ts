import {
  moveDraftToThread as stockMoveDraftToThread,
  type DraftState,
} from "~upstream/components/settings/scheduledTasksSettings.logic";

export * from "~upstream/components/settings/scheduledTasksSettings.logic";

export function moveDraftToThread(
  draft: DraftState,
  thread: Parameters<typeof stockMoveDraftToThread>[1],
): DraftState {
  const next = stockMoveDraftToThread(draft, thread);
  return next.workspaceMode === "root"
    ? next
    : { ...next, workspaceMode: "root", baseRef: "", existingWorktreePath: "" };
}
