import { useEffect, type ComponentProps } from "react";
import { FilesView } from "../files/FilesView.tsx";
import { StageNotice } from "../shell/AuthScreen.tsx";
import { useCompanyWorkspace, useFileActions } from "./workspace.tsx";

export function CompanyFiles(
  props: Pick<ComponentProps<typeof FilesView>, "uploadOpenerRef" | "onUploadingChange">,
) {
  const { runtime, state } = useCompanyWorkspace();
  const { refreshFiles, loadAttachment, uploadWorkspaceFile, removeWorkspaceFile } = useFileActions();
  useEffect(() => {
    if (!state.listsLoaded || !state.activeWorkspaceId) return;
    void refreshFiles({ maxAgeMs: 15_000 }).catch(() => {});
  }, [state.listsLoaded, state.activeWorkspaceId, refreshFiles]);
  if (!state.listsLoaded) return null;
  if (state.failedReads.includes("files")) {
    return (
      <StageNotice
        title="Files did not load"
        action={{ label: "Try again", onSelect: () => void runtime.controller.retryFailedReads() }}
      />
    );
  }
  return (
    <FilesView
      {...props}
      files={state.files}
      channels={state.channels}
      members={state.failedReads.includes("members") ? [] : state.members}
      agents={state.failedReads.includes("roster") ? [] : state.roster}
      onRefresh={refreshFiles}
      onLoadFileBlob={loadAttachment}
      onUploadFile={uploadWorkspaceFile}
      onRemoveFile={removeWorkspaceFile}
    />
  );
}
