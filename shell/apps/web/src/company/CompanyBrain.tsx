import { useEffect, type ComponentProps } from "react";
import { BrainView } from "../components/BrainView.tsx";
import { StageNotice } from "../shell/AuthScreen.tsx";
import { useCompanyWorkspace, useFileActions } from "./workspace.tsx";

export function CompanyBrain(props: Pick<ComponentProps<typeof BrainView>, "newPageOpenerRef">) {
  const { runtime, state } = useCompanyWorkspace();
  const { refreshFiles, refreshBrainMemories, saveBrainTopic, closeBrainPage } = useFileActions();
  useEffect(() => {
    if (!state.listsLoaded || !state.activeWorkspaceId) return;
    void refreshFiles().catch(() => {});
    void refreshBrainMemories().catch(() => {});
  }, [state.listsLoaded, state.activeWorkspaceId, refreshFiles, refreshBrainMemories]);
  if (!state.listsLoaded) return null;
  if (state.failedReads.includes("files")) {
    return (
      <StageNotice
        title="Brain did not load"
        action={{ label: "Try again", onSelect: () => void runtime.controller.retryFailedReads() }}
      />
    );
  }
  return (
    <BrainView
      {...props}
      topics={state.brainTopics}
      activePage={state.activeBrainPage}
      memories={state.brainMemories}
      channels={state.channels}
      members={state.failedReads.includes("members") ? [] : state.members}
      agents={state.failedReads.includes("roster") ? [] : state.roster}
      onRefresh={async () => {
        await Promise.all([refreshFiles(), refreshBrainMemories()]);
      }}
      onOpenTopic={(target) => runtime.controller.openBrainTopic(target)}
      onClosePage={closeBrainPage}
      onSaveTopic={saveBrainTopic}
    />
  );
}
