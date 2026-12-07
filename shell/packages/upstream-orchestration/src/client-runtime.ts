/**
 * Pure mirrored upstream `packages/client-runtime` and `packages/shared` helpers
 * (pinned via `shell/UPSTREAM_PIN.json` and `shell/UPSTREAM_MIRROR.json`).
 *
 * Zero third-party auth SDKs, zero hosted upstream relay, zero hosted i18n network calls. Runs identically
 * across Web (Vite), Desktop (Electron/Node), CLI/tsx, and Mobile (Expo/Hermes).
 */

// Work-log, command labels, tool presentation, item detail, and user-input formatting
export * from "./generated/client-runtime/work-log/commandLabel.ts";
export * from "./generated/client-runtime/work-log/scrollAnchor.ts";
export * from "./generated/client-runtime/work-log/t3ToolSentences.ts";
export * from "./generated/client-runtime/work-log/toolPresentation.ts";
export * from "./generated/client-runtime/work-log/itemDetail.ts";
export * from "./generated/client-runtime/work-log/userInput.ts";
export * from "./generated/client-runtime/t3ToolSummary.ts";
export * from "./generated/client-runtime/contractLabels.ts";
export * from "./generated/client-runtime/userMessage.ts";
export * from "./generated/shared/commandOutput.ts";
export * from "./generated/shared/toolActivity.ts";
export * from "./generated/shared/toolOutput.ts";
export * from "./generated/shared/t3McpToolPresentation.ts";
export * from "./generated/shared/turnFoldReplies.ts";

// Diff ordering, git patch paths, review guides, and file previews
export * from "./generated/client-runtime/diffFileOrder.ts";
export * from "./generated/shared/gitPatchPath.ts";
export * from "./generated/client-runtime/filePreview.ts";
export * from "./generated/shared/filePreview.ts";
export * from "./generated/client-runtime/reviewGuideTour.ts";

// Pull requests & issues
export * from "./generated/client-runtime/pullRequestActivityFilter.ts";
export * from "./generated/client-runtime/pullRequestChecks.ts";
export * from "./generated/client-runtime/pullRequestDiffFold.ts";
export * from "./generated/client-runtime/pullRequestEditing.ts";
export * from "./generated/client-runtime/pullRequestList.ts";
export * from "./generated/client-runtime/pullRequestProjectFilter.ts";
export * from "./generated/client-runtime/pullRequestQuery.ts";
export * from "./generated/client-runtime/pullRequestReactions.ts";
export * from "./generated/client-runtime/pullRequestReply.ts";
export * from "./generated/client-runtime/pullRequestReviewDrafts.ts";
export * from "./generated/client-runtime/pullRequestReviewers.ts";
export * from "./generated/client-runtime/pullRequestSelection.ts";
export * from "./generated/client-runtime/pullRequestStack.ts";
export * from "./generated/client-runtime/issuePresentation.ts";
export * from "./generated/client-runtime/issueSelection.ts";

// Composer search/mentions, queued runs, schedules, subagents, workflows, and utilities
export * from "./generated/client-runtime/modelSearch.ts";
export * from "./generated/client-runtime/composerModelMentions.ts";
export * from "./generated/client-runtime/queuedRunEdit.ts";
export * from "./generated/client-runtime/scheduledTaskTimeZone.ts";
export * from "./generated/client-runtime/scheduledTaskWebhook.ts";
export * from "./generated/client-runtime/scheduledTaskWorktree.ts";
export * from "./generated/client-runtime/state/subagentRuntime.ts";
export * from "./generated/client-runtime/workflows.ts";
export * from "./generated/client-runtime/savedViews.ts";
export * from "./generated/client-runtime/listFormat.ts";
export * from "./generated/client-runtime/markdownImages.ts";
export * from "./generated/shared/threadLinks.ts";
export * from "./generated/shared/orchestrationTimingCopy.ts";

// Terminal state/labels, git/VCS ref helpers, media path actions, and scoped thread/project keys
export * from "./generated/client-runtime/environment/scoped.ts";
export * from "./generated/client-runtime/mediaActions.ts";
export * from "./generated/client-runtime/mediaReference.ts";
export * from "./generated/client-runtime/state/terminalOutput.ts";
export * from "./generated/client-runtime/state/terminalSession.ts";
export * from "./generated/client-runtime/state/vcsRef.ts";
export * from "./generated/shared/changedFileKind.ts";
export * from "./generated/shared/git.ts";
export * from "./generated/shared/pinOrderKey.ts";
export { terminalNumber } from "./generated/shared/terminalLabels.ts";
export * from "./generated/shared/terminalLabelsCopy.ts";

// Chat text direction, diff counts, work-log clock, and usage/limits helpers
export * from "./generated/client-runtime/diffCount.ts";
export * from "./generated/client-runtime/clock.ts";
export * from "./generated/shared/textDirection.ts";
export * from "./generated/shared/hostClassification.ts";
export * from "./generated/shared/usageMerge.ts";
export * from "./generated/shared/usageFormat.ts";
export * from "./generated/shared/usageLimits.ts";
export {
  cursorUsageWindowDetails as formatCursorUsageWindowDetails,
  collectExternalUsageLinks as formatExternalUsageLinks,
  limitsNotice,
  collectLimitNotices,
  resetCreditChoices,
  formatResetsIn,
} from "./generated/shared/usageLimitsCopy.ts";

// Mobile + shared thread UX: item support, pending user input, history auto-load, undo, paste, upload, provider badges, MCP app helpers
export * from "./generated/client-runtime/textPaste.ts";
export * from "./generated/client-runtime/uploadProgress.ts";
export * from "./generated/client-runtime/state/itemSupport.ts";
export * from "./generated/client-runtime/state/pendingUserInput.ts";
export * from "./generated/client-runtime/state/providerInstanceDisplay.ts";
export * from "./generated/client-runtime/state/threadHistoryAutoLoad.ts";
export * from "./generated/client-runtime/state/threadRetention.ts";
export {
  cancelledOnDevice,
  executeThreadUndo,
  planThreadUndo,
  restoresAfterDeviceCancel,
  type ThreadUndoPlan,
  type ThreadUndoStep,
} from "./generated/client-runtime/state/threadUndo.ts";
export {
  MCP_APP_DEFAULT_HEIGHT,
  MCP_APP_MAX_HEIGHT,
  clampMcpAppHeight,
  mcpAppContentSecurityPolicy,
  mcpAppFileName,
  mcpAppReferencesEqual,
  readMcpAppCsp,
  readMcpAppPermissions,
  readMcpAppReference,
  type McpAppCsp,
  type McpAppPermissions,
  type McpAppReference,
} from "./generated/shared/mcpApp.ts";

// Mobile 2.5 shared row layout, reconnect environments, and connectivity service
export * from "./generated/client-runtime/threadRowLayout.ts";
export * from "./generated/client-runtime/state/threadListEnvironments.ts";
export * as Connectivity from "./generated/client-runtime/connection/connectivity.ts";
export type { NetworkStatus } from "./generated/client-runtime/connection/model.ts";
export {
  Atom as UpstreamAtom,
  AtomRegistry as UpstreamAtomRegistry,
} from "effect/reactivity";
