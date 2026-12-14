import { createContext, useCallback, useContext, useMemo, useSyncExternalStore, type ReactNode } from "react";
import type {
  ComposerDraftStore,
  WorkspaceController,
  WorkspaceControllerState,
} from "../../../../packages/runtime/src/index.ts";

import type { WebShellRuntime } from "../bootstrap.ts";
import { formatOwnerDirectoryScopeKey } from "./host-directory-view.ts";

export interface CompanyRuntime extends Pick<WebShellRuntime,
  "takeVerifiedSelection" |
  "accounts" | "connection" | "controlKeyStore" | "desktopAuth" | "signOutAccount" | "config" | "stockRelayPairing" | "stockPairing" | "sessionWebSocketFactory" | "listPendingControlKeyRevocations" | "retryPendingControlKeyRevocations"> {
  readonly controller: WorkspaceController;
  readonly drafts: ComposerDraftStore;
}

interface CompanyWorkspaceValue {
  readonly runtime: CompanyRuntime;
  readonly state: WorkspaceControllerState;
}

const WorkspaceContext = createContext<CompanyWorkspaceValue | null>(null);

export function CompanyWorkspace({
  runtime,
  state,
  children,
}: CompanyWorkspaceValue & { readonly children: ReactNode }) {
  const value = useMemo(() => ({ runtime, state }), [runtime, state]);
  return <WorkspaceContext.Provider value={value}>{children}</WorkspaceContext.Provider>;
}

export function useCompanyWorkspace() {
  const workspace = useContext(WorkspaceContext);
  if (!workspace) throw new Error("Company surface requires an active workspace.");
  return workspace;
}

export function useCompanyContextScopeKey(): string {
  const { runtime, state } = useCompanyWorkspace();
  const loginId = state.activeAccount?.loginId ?? null;
  const workspaceId = state.activeWorkspaceId ?? null;
  const subscribeAccounts = useCallback(
    (notify: () => void) => runtime.accounts.onChange?.(notify) ?? (() => {}),
    [runtime],
  );
  const readViewGeneration = useCallback(() => {
    const pinned = runtime.accounts.pinContext?.();
    if (pinned) {
      if (pinned.loginId !== loginId || pinned.workspaceId !== workspaceId) return null;
      return pinned.viewGeneration;
    }
    if (typeof runtime.accounts.getViewGeneration === "function") {
      return runtime.accounts.getViewGeneration();
    }
    return loginId && workspaceId ? 0 : null;
  }, [runtime, loginId, workspaceId]);
  const viewGeneration = useSyncExternalStore(subscribeAccounts, readViewGeneration, readViewGeneration);
  return formatOwnerDirectoryScopeKey(loginId, workspaceId, viewGeneration);
}

export function useFileActions() {
  const {
    runtime: { controller },
  } = useCompanyWorkspace();
  return useMemo(
    () => ({
      loadAttachment: (...args: Parameters<WorkspaceController["loadAttachmentMedia"]>) =>
        controller.loadAttachmentMedia(...args),
      uploadWorkspaceFile: (...args: Parameters<WorkspaceController["uploadWorkspaceFile"]>) =>
        controller.uploadWorkspaceFile(...args),
      removeWorkspaceFile: (id: string) => controller.tombstoneWorkspaceFile(id),
      refreshFiles: async (filter?: Parameters<WorkspaceController["refreshFiles"]>[0]) => {
        await controller.refreshFiles(filter);
      },
      refreshBrainMemories: (options?: Parameters<WorkspaceController["refreshBrainMemories"]>[0]) =>
        controller.refreshBrainMemories(options),
      closeBrainPage: () => controller.closeBrainPage(),
      saveBrainTopic: (...args: Parameters<WorkspaceController["saveBrainTopic"]>) =>
        controller.saveBrainTopic(...args),
    }),
    [controller],
  );
}
