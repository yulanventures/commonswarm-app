import { useCallback } from "react";
import { ChatView, type ChatViewProps } from "../chat/ChatView.tsx";
import { useCompanyWorkspace, useFileActions } from "./workspace.tsx";

export function CompanyChat(
  props: Pick<
    ChatViewProps,
    | "channelPaneTab"
    | "onSelectChannelPaneTab"
    | "channelWaiting"
    | "agentStatusFor"
    | "agentStatusActionFor"
    | "onOpenBrainTopic"
  >,
) {
  const { runtime, state } = useCompanyWorkspace();
  const {
    loadAttachment,
    uploadWorkspaceFile,
    removeWorkspaceFile,
    refreshFiles,
    refreshBrainMemories,
    closeBrainPage,
    saveBrainTopic,
  } = useFileActions();
  const readNewest = useCallback(() => {
    if (document.visibilityState === "visible") void runtime.controller.markActiveRead();
  }, [runtime]);
  const loadChannelAccess = useCallback(
    (channelId: string) => runtime.controller.loadChannelAccess(channelId),
    [runtime],
  );
  const admitChannelMembers = useCallback(
    (channelId: string, members: readonly { readonly kind: "user" | "agent"; readonly id: string }[]) =>
      runtime.controller.admitChannelMembers(channelId, members),
    [runtime],
  );
  const removeChannelMember = useCallback(
    (channelId: string, member: { readonly kind: "user" | "agent"; readonly id: string }) =>
      runtime.controller.removeChannelMember(channelId, member),
    [runtime],
  );
  const toggleReaction = useCallback(
    (signalId: string, emoji: string) => runtime.controller.toggleReaction(signalId, emoji),
    [runtime],
  );

  return (
    <ChatView
      {...props}
      activeFeed={state.activeFeed}
      channels={state.channels}
      conversations={state.conversations}
      signals={state.signals}
      nextCursor={state.signalsNextCursor}
      activeThreadRootId={state.activeThreadRootId}
      brainTopics={state.brainTopics}
      activeBrainPage={state.activeBrainPage}
      brainMemories={state.brainMemories}
      files={state.failedReads.includes("files") ? [] : state.files}
      channelMembersByChannel={state.channelMembersByChannel}
      channelMembersLoaded={state.channelMembersLoaded}
      members={state.members}
      agents={state.roster}
      viewerUserId={state.activeAccount?.userId ?? null}
      loginId={state.activeAccount?.loginId ?? null}
      workspaceId={state.activeWorkspaceId}
      draftStore={runtime.drafts}
      // Read means seen: the tab is showing and the reader is at the newest message.
      onReadNewest={readNewest}
      onLoadMore={() => {
        if (state.activeFeed && state.signalsNextCursor) {
          void runtime.controller.selectFeed(state.activeFeed, state.signalsNextCursor);
        }
      }}
      onPostSignal={async (input) => {
        // False means nothing was sent. An accepted message resolves true even when it
        // cannot be shown yet, so it is never offered for sending twice.
        const sent = await runtime.controller.postSignal(input);
        if (!sent) throw new Error("Message was not sent.");
      }}
      onLoadAttachment={loadAttachment}
      onLoadFileBlob={loadAttachment}
      onRefreshFiles={refreshFiles}
      onUploadFile={uploadWorkspaceFile}
      onRemoveFile={removeWorkspaceFile}
      onToggleReaction={toggleReaction}
      onSelectThread={(id) => runtime.controller.setActiveThreadRoot(id)}
      onCloseBrainPage={closeBrainPage}
      onSaveBrainTopic={saveBrainTopic}
      onRefreshBrainMemories={refreshBrainMemories}
      onLoadChannelAccess={loadChannelAccess}
      onAdmitChannelMembers={admitChannelMembers}
      onRemoveChannelMember={removeChannelMember}
    />
  );
}
