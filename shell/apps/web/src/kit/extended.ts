/**
 * Extended mirrored upstream kit exports kept outside the core barrel so initial route
 * bundles do not eagerly pull diff, pull-request, usage, or editor modules.
 */
export {
  CommandDialog,
  CommandDialogPopup,
  CommandFooter,
  CommandPanel,
} from "~/components/ui/command";
export { RightPanelResizeHandle } from "~/components/preview/RightPanelResizeHandle";
export { McpServerIcon } from "~/components/McpServerIcon";
export { ComposerTextDirectionExtension } from "~/composer-text-direction";
export { COMPOSER_UNDO_GROUP_DELAY, groupUndoByChangeKind, type ComposerChangeKind } from "~/composer-undo-grouping";
export { ComposerControl, ComposerControlIcon } from "~/components/chat/ComposerControl";
export {
  DiffFileHeaderSkeleton,
  DiffPanelLoadingState,
  DiffPanelShell,
  type DiffPanelMode,
} from "~/components/DiffPanelShell";
export {
  DiffWorkerPoolProvider,
  useDiffWorkerPool,
  useDiffWorkerPoolReady,
} from "~/components/DiffWorkerPoolProvider";
export {
  DIFF_VIEW_UNSAFE_CSS,
  StyledDiffCodeView,
  type StyledDiffCodeViewOptions,
} from "~/components/diffs/StyledDiffCodeView";
export { DiffStatLabel } from "~/components/chat/DiffStatLabel";
export { DiffFilePathCopyButton } from "~/components/DiffFilePathCopyButton";
export { DiffFileStatus } from "~/components/diffs/DiffFileStatus";
export { DiffFileLoadingBoundary } from "~/components/diffs/DiffFileLoadingBoundary";
export { useHideTestFiles } from "~/components/diffs/useHideTestFiles";
export { useCodeViewFileReveal } from "~/components/diffs/useCodeViewFileReveal";
export { useCodeViewScrollRestore } from "~/components/diffs/useCodeViewScrollRestore";
export {
  getDiffLineStat,
  getRenderablePatch,
  type DiffLineStat,
  type RenderablePatch,
} from "~/lib/diffRendering";
export { FileExplorerPane } from "~/components/files/FileExplorerPane";
export { PanelTabCloseButton } from "~/components/ui/panel-tab-close-button";
export { RefreshIcon } from "~/components/ui/refresh-icon";
export { observeResize } from "~/lib/observeResize";
export { useLocalStorage } from "~/hooks/useLocalStorage";
export {
  createTerminalInputWriter,
  terminalInputWriter,
} from "~/components/terminal/terminalInputWriter";
export {
  closingTerminalIds,
  holdTerminalIdWhileClosing,
} from "~/components/terminal/closingTerminals";
export {
  extractTerminalLinks,
  isTerminalUrl,
  resolveTerminalLinkTarget,
  type TerminalLinkMatch,
} from "~/terminal-links";
export {
  WorkLogBlock,
  WorkLogList,
  WorkLogButton,
  WorkLogRow,
  WorkLogDetails,
} from "~/components/chat/WorkLog";
export { ThreadDetailsSection } from "~/components/chat/ThreadDetailsSection";
export { ThreadDetailsTasks } from "~/components/chat/ThreadDetailsTasks";
export { useTallEnoughToFold } from "~/components/chat/useTallEnoughToFold";
export { MessageCopyButton } from "~/components/chat/MessageCopyButton";
export { MarkdownFindContext, findRevealRef } from "~/components/chat/markdownFindContext";
export {
  extractCodeBlock,
  extractFenceTitle,
  extractPreCodeMeta,
  highlighterLanguageOf,
  isClosedCodeFence,
} from "~/components/chat/MarkdownCodeBlock.logic";
export { rehypeTextDirection } from "~/components/chat/markdownTextDirection";
export { subagentGroupTiming } from "~/components/chat/TimelineV2EventRow.logic";
export { formatWorkingTimerNow } from "~/components/chat/TimelineWorkGroupRows.logic";
export {
  resolveThreadDetailsLimits,
  resolveThreadHttpQuotas,
  nextPoolReset,
  poolSources,
  type ThreadDetailsLimits,
} from "~/components/chat/ThreadDetailsUsage.logic";
export { isEditableFocused } from "~/lib/editableFocus";
export {
  shortcutModifierStore,
  useShortcutModifierState,
  shortcutModifierStateAfterKeyboardEvent,
  type ShortcutModifierState,
} from "~/shortcutModifierState";
export {
  textDirection,
  markdownProseDirection,
  hasRightToLeftLetter,
  type TextDirection,
} from "~/textDirection";
export { formatWorkspaceRelativePath } from "~/filePathDisplay";
export {
  shouldOpenMarkdownFileLinkInEditor,
  rewriteMarkdownFileUriHref,
  isLocalEditorFileHref,
  resolveInlineCodeFileLinkMeta,
  resolveMarkdownFileLinkMeta,
  type MarkdownFileLinkMeta,
} from "~/markdown-links";
export {
  PullRequestGlyph,
  PULL_REQUEST_STATE_PRESENTATION,
  type PullRequestGlyphIcon,
  type PullRequestStatePresentation,
} from "~/components/pullRequest/pullRequestIcons";
export { ChangeBreakdownGrid } from "~/components/pullRequest/ChangeBreakdownGrid";
export { PullRequestBaseBranch } from "~/components/pullRequest/PullRequestBaseBranch";
export { isLineInFileDiff, getFileViewedRange } from "~/components/pullRequest/pullRequestDiff.logic";
export {
  toFileViewedStates,
  isStaleViewedState,
  isFileViewed,
  countViewedFiles,
  settleFileViewedOverlay,
  revertFileViewedOverlay,
  toFileViewedBatch,
  type FileViewedStates,
  type FileViewedOverlay,
  type FileViewedPress,
} from "~/components/pullRequest/pullRequestFilesViewed.logic";
export { excerptLoader } from "~/components/pullRequest/guide/GuideExcerpt.logic";
export { GuideRail } from "~/components/pullRequest/guide/GuideRail";
export { GuideProseContext, GuideProse } from "~/components/pullRequest/guide/GuideProse";
export { GuideNoteMarker, GuideNotes } from "~/components/pullRequest/guide/GuideNotes";
export {
  matchesIssueFilterQuery,
  issueFilterLabelChoices,
  issueFilterAssigneeChoices,
  type IssueLabelChoice,
  type IssueAssigneeChoice,
} from "~/components/issue/IssueListFilterPickers.logic";
export { UsageShareBar, type ShareSegment } from "~/components/usage/UsageShareBar";
export {
  breakdownHourLabel,
  sortModelsByTokens,
  modelShare,
  cacheHitRate,
  costPerMillionTokens,
  costTypeSegments,
  tokenTypeSegments,
  speedCostSegments,
} from "~/components/usage/usageBreakdown";
export { describePreviewError } from "~/components/preview/errorCodeMessages";
export { PREVIEW_ERROR_CODE_MESSAGES, PREVIEW_RECENT_URL_LIMIT } from "~/components/preview/previewConstants";
export { fitDeviceFrame } from "~/components/device/deviceFrameLayout";
