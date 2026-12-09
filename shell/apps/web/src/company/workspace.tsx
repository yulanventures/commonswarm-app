import { createContext, useContext, useMemo, type ReactNode } from "react";
import type {
  ComposerDraftStore,
  WorkspaceController,
  WorkspaceControllerState,
} from "../../../../packages/runtime/src/index.ts";

import type { WebShellRuntime } from "../bootstrap.ts";

export interface CompanyRuntime extends Pick<WebShellRuntime,
  "accounts" | "connection" | "desktopAuth" | "signOutAccount" | "config" | "stockRelayPairing" | "stockPairing" | "sessionWebSocketFactory"> {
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
      refreshFiles: async () => {
        await controller.refreshFiles();
      },
      refreshBrainMemories: () => controller.refreshBrainMemories(),
      closeBrainPage: () => controller.closeBrainPage(),
      saveBrainTopic: (...args: Parameters<WorkspaceController["saveBrainTopic"]>) =>
        controller.saveBrainTopic(...args),
    }),
    [controller],
  );
}
