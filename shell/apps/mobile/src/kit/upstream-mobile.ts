/**
 * Mobile fork-boundary barrel exposing verbatim mirrored upstream `apps/mobile/src/` modules
 * (pinned via `shell/UPSTREAM_PIN.json` and `shell/UPSTREAM_MIRROR.json`) alongside shared
 * `@commonswarm/upstream-orchestration` client-runtime helpers.
 *
 * CommonSwarm Mobile screens and components import mirrored upstream helpers through this kit
 * so every upstream dependency stays explicit, audited, and zero-bloat across Expo/Metro Hermes.
 */

// Verbatim mirrored upstream `apps/mobile/src/` modules
export * from "../../upstream/src/features/devices/shakeDetector.ts";
export * from "../../upstream/src/features/diffs/nativeReviewDiffTypes.ts";
export * from "../upstream-generated/features/diffs/nativeReviewDiffSource.ts";
export * from "../upstream-shims/features/diffs/nativeReviewDiffTrace.ts";
export * from "../../upstream/src/features/home/fab-scroll.ts";
export * from "../../upstream/src/features/home/swipe-row-activation.ts";
export * from "../../upstream/src/features/home/thread-dismissal.ts";
export * from "../../upstream/src/features/terminal/terminalPreferences.ts";
export * from "../../upstream/src/features/threads/compactEditorInsets.ts";
export * from "../../upstream/src/features/threads/customSnoozeDate.ts";
export * from "../../upstream/src/features/threads/markdownImageSize.ts";
export * from "../../upstream/src/features/threads/pendingUserInputLayout.ts";
export * from "../../upstream/src/features/threads/projectThreadCreationValidation.ts";
export * from "../../upstream/src/features/threads/thread-route-state.ts";
export * from "../../upstream/src/features/threads/thread-title-rename.ts";
export * from "../../upstream/src/features/threads/threadDragGap.ts";
export * from "../../upstream/src/features/threads/threadFeedEndFollow.ts";
export * from "../../upstream/src/lib/androidControlSizing.ts";
export * from "../../upstream/src/lib/androidNavigationStyle.ts";
export * from "../../upstream/src/lib/appearancePreferences.ts";
export * from "../../upstream/src/lib/base64.ts";
export * from "../../upstream/src/lib/coalescedRun.ts";
export * from "../../upstream/src/lib/composerAttachmentFiles.ts";
export * from "../../upstream/src/lib/composerEnterBehavior.ts";
export * from "../../upstream/src/lib/device-type.ts";
export * from "../../upstream/src/lib/foreground-handoff.ts";
export * from "../../upstream/src/lib/layout.ts";
export * from "../../upstream/src/lib/layoutMetrics.ts";
export * from "../../upstream/src/lib/menu-placement.ts";
export * from "../../upstream/src/lib/reserved-regions.ts";
export * from "../../upstream/src/lib/typography.ts";
export * from "../../upstream/src/state/composerDraftOperations.ts";
export * from "../../upstream/src/state/new-task-draft-key.ts";
export * from "../../upstream/src/state/queued-edit-draft-key.ts";
export * from "../../upstream/src/state/thread-git-target.ts";

// Generated (workspace-rewritten, zero-exemption) upstream mobile modules
export * from "../upstream-generated/connection/network-state.ts";
export * from "../upstream-generated/features/threads/mcpAppSizing.ts";
export * from "../upstream-generated/features/threads/thread-settings-sheet-state.ts";
export type {
  ModelOption,
  ProviderGroup,
  ProviderUpdateRequired,
} from "../upstream-shims/lib/modelOptions.ts";

// Shared `@commonswarm/upstream-orchestration` thread handoff, MCP connectors, and client-runtime helpers
export {
  IDLE_THREAD_HANDOFF_STATE,
  MCP_CONNECTOR_PRESETS,
  defaultHandoffTarget,
  formatMcpToolDisplay,
  reduceThreadHandoffClientState,
  threadCanStartHandoff,
  threadHandoffClosesComposer,
  threadHandoffSendBlockReason,
  validateMcpConnectorDraft,
  validateStrictRemoteHttpsOrigin,
  type McpConnectorDraftInput,
  type McpConnectorDraftValidation,
  type McpConnectorPresetItem,
  type McpConnectorToolView,
  type McpConnectorView,
  type McpSignInNoticeView,
  type McpToolGrantMode,
  type ThreadHandoffAction,
  type ThreadHandoffClientState,
  type ThreadHandoffStage,
  type ThreadHandoffTargetOptionLike,
} from "../../../../packages/upstream-orchestration/src/index.ts";

export {
  Connectivity,
  DEFAULT_SIDEBAR_ROW_LAYOUT,
  EMPTY_V2_ITEM_SUPPORT,
  INITIAL_THREAD_HISTORY_AUTO_LOAD_STATE,
  MCP_APP_DEFAULT_HEIGHT,
  MCP_APP_MAX_HEIGHT,
  MOBILE_DEFAULT_STORED_LAYOUT,
  PASTED_TEXT_ATTACHMENT_THRESHOLD_BYTES,
  SIDEBAR_ROW_ITEMS,
  THREAD_SNAPSHOT_IDLE_TTL_MS,
  UpstreamAtom,
  UpstreamAtomRegistry,
  buildPendingUserInputAnswers,
  clampMcpAppHeight,
  collectComposerModelMentions,
  commandDisplayText,
  commandHighlightLanguage,
  commandProgramName,
  createThreadListEnvironmentsAtom,
  findSidebarRowToken,
  formatComposerModelMention,
  insertSidebarRowSpacer,
  isDefaultSidebarRowLayout,
  moveSidebarRowToken,
  orderDiffFilesForReview,
  pastedTextDisposition,
  planThreadUndo,
  providerInstanceInitials,
  rankComposerModelMentions,
  rankModelPickerSearch,
  resolvePendingUserInputAnswer,
  resolveProviderInstanceDisplayName,
  resolveSidebarRowLayout,
  resolveSidebarRowLines,
  resolveThreadHistoryPrefetchDistance,
  resolveV2ItemSupport,
  scoreModelPickerSearch,
  setSidebarRowLineKept,
  setSidebarRowTokenForm,
  sidebarRowItemForms,
  storedSidebarRowLayout,
  togglePendingUserInputOptionSelection,
  transitionThreadHistoryAutoLoad,
  wholeUploadPercent,
  withoutSidebarRowItem,
  type ComposerModelMentionOccurrence,
  type ModelPickerSearchableModel,
  type NetworkStatus,
  type PendingUserInputDraftAnswer,
  type SidebarRowCollapsibleLine,
  type SidebarRowItemForm,
  type SidebarRowItemId,
  type SidebarRowLayout,
  type SidebarRowLine,
  type SidebarRowToken,
  type SidebarRowVisibleLine,
  type StoredSidebarRowLayout,
  type ThreadHistoryAutoLoadState,
  type ThreadListProvider,
  type ThreadUndoPlan,
  type V2ItemSupport,
} from "../../../../packages/upstream-orchestration/src/client-runtime.ts";
