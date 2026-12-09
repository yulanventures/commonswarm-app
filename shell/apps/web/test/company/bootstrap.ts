import { SEED_STATE, SEED_DM_SIGNALS } from "../../src/capture/seed.ts";
import type { WorkspaceControllerState } from "../../../../packages/runtime/src/index.ts";
import type { ActiveFeedTarget } from "../../../../packages/contracts/src/index.ts";

let state = SEED_STATE;
const listeners = new Set<() => void>();
function patch(next: Partial<WorkspaceControllerState>) {
  state = { ...state, ...next };
  for (const notify of listeners) notify();
}

export const resolveWebOAuthCallbackUrl = () => location.href;

export async function bootstrapWebShell() {
  return {
    status: "ready",
    runtime: {
      accounts: { switchAccount: async () => {} },
      signOutAccount: async () => patch({ activeAccount: null, accounts: [] }),
      controller: {
        getState: () => state,
        subscribe: (notify: () => void) => {
          listeners.add(notify);
          return () => listeners.delete(notify);
        },
        setSection: (section: WorkspaceControllerState["section"]) => patch({ section }),
        selectWorkspace: (activeWorkspaceId: string) =>
          patch({
            activeWorkspaceId,
            files: SEED_STATE.files.map((file) => ({ ...file, name: "Other workspace file" })),
          }),
        selectFeed: (activeFeed: ActiveFeedTarget) =>
          patch({
            activeFeed,
            signals: activeFeed.kind === "channel" ? SEED_STATE.signals : SEED_DM_SIGNALS,
          }),
        refreshFiles: async () => {
          document.body.dataset.filesRefreshed = "true";
        },
        refreshBrainMemories: async () => {
          document.body.dataset.memoriesRefreshed = "true";
        },
        refreshWaiting: async () => {},
        refreshOverview: async () => {},
        markActiveRead: async () => {},
      },
    },
  };
}
