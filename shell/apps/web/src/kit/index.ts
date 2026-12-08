/**
 * CommonSwarm component kit: the single import surface for app code.
 *
 * Primitives come from the mirrored upstream UI kit and are re-exported here, either as they
 * are or wrapped with style.md tones and sizes. App code never imports `~/components/ui/*`
 * directly, so swapping or re-syncing a primitive touches this folder only.
 */
export { KitProvider } from "./provider.tsx";
export { Button, type ButtonProps, type ButtonSize, type ButtonTone } from "./button.tsx";
export { Field, Input, type FieldProps, type InputProps } from "./input.tsx";
export {
  CARD_TARGET_CLASS,
  Card,
  CardAction,
  CardContent,
  CardFooter,
  CardHeader,
  CardMeta,
  CardTitle,
  type CardProps,
} from "./card.tsx";
export {
  AVATAR_HUES,
  Avatar,
  avatarHueFor,
  type AvatarCutout,
  type AvatarHue,
  type AvatarProps,
  type AvatarStatus,
} from "./avatar.tsx";
export {
  AgentStatusInline,
  AgentStatusMark,
  CountBadge,
  LiveCount,
  StatusPill,
  type CountTone,
  type StatusTone,
} from "./badge.tsx";
export { NavList, NavRow, NavSection, type NavRowProps } from "./nav.tsx";
export {
  AlertDialog,
  AlertDialogClose,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogPopup,
  AlertDialogTitle,
} from "~/components/ui/alert-dialog";
export {
  ANCHORED_COPY_TOAST_TIMEOUT_MS,
  showAnchoredCopyErrorToast,
} from "~/components/ui/anchoredCopyToast";
export { anchoredToastManager } from "~/components/ui/toast";
export {
  CommandDialog,
  CommandDialogPopup,
  CommandFooter,
  CommandPanel,
} from "~/components/ui/command";
export { RightPanelResizeHandle } from "~/components/preview/RightPanelResizeHandle";
export { McpServerIcon } from "~/components/McpServerIcon";
export {
  Dialog,
  DialogClose,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  DialogTrigger,
} from "~/components/ui/dialog";
export { Radio, RadioGroup } from "~/components/ui/radio-group";
export {
  Menu,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuRadioGroup,
  MenuRadioItem,
  MenuSeparator,
  MenuSub,
  MenuSubTrigger,
  MenuShortcut,
  MenuTrigger,
} from "~/components/ui/menu";
export {
  Popover,
  PopoverClose,
  PopoverTrigger,
} from "~/components/ui/popover";
export {
  MenuPopup,
  MenuSubPopup,
  PopoverPopup,
  VIEWPORT_COLLISION_AVOIDANCE,
  type MenuPopupProps,
  type MenuSubPopupProps,
  type PopoverPopupProps,
} from "./overlays.tsx";
export { Tooltip, TooltipPopup, TooltipProvider, TooltipTrigger } from "~/components/ui/tooltip";
export { Collapsible, CollapsiblePanel, CollapsibleTrigger } from "~/components/ui/collapsible";
export { Kbd, KbdGroup } from "~/components/ui/kbd";
export {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarInset,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  SidebarProvider,
  SidebarRail,
  SidebarTrigger,
  useSidebar,
} from "~/components/ui/sidebar";
export { readStoredWidth } from "./stored-width.ts";
export { DetailPane, type DetailPaneMobileMode, type DetailPaneProps } from "./detail-pane.tsx";
export {
  DETAIL_PANE_DEFAULT_WIDTH,
  DETAIL_PANE_DESKTOP_BREAKPOINT,
  DETAIL_PANE_MAX_WIDTH,
  DETAIL_PANE_MIN_WIDTH,
  DETAIL_PANE_SIBLING_MIN_WIDTH,
  DETAIL_PANE_WIDTH_STEP,
  clampDetailPaneWidth,
  clearDetailPaneWidth,
  detailPaneBounds,
  keyedDetailPaneWidth,
  parseStoredDetailPaneWidth,
  readDetailPaneWidth,
  resolveDetailPaneConfig,
  storeDetailPaneWidth,
  type DetailPaneBounds,
  type DetailPaneWidthConfig,
  type ResolvedDetailPaneConfig,
} from "./detail-pane-width.ts";
// Chat pieces mirrored from upstream.
export { ComposerTextDirectionExtension } from "~/composer-text-direction";
export { COMPOSER_UNDO_GROUP_DELAY, groupUndoByChangeKind, type ComposerChangeKind } from "~/composer-undo-grouping";
export { ComposerControl, ComposerControlIcon } from "~/components/chat/ComposerControl";
export { ComposerSurface, composerMainSurfaceClassName } from "./composer-surface.tsx";
export { TimelineSystemDivider } from "~/components/chat/TimelineSystemDivider";
export { splitMarkdownBlocks } from "~/components/chat/markdownStreamBlocks";
export { createUpwardScrollDetector } from "~/components/chat/timelineScrollTarget";
export { cn, isMacPlatform } from "~/lib/utils";
export { Spinner } from "~/components/ui/spinner";
export { SharedTooltipProvider, SharedTooltipTrigger } from "~/components/ui/shared-tooltip";
export { ScrollArea } from "~/components/ui/scroll-area";
export { SettingsGroup } from "~/components/settings/SettingsGroup";
export {
  Select,
  SelectGroup,
  SelectGroupLabel,
  SelectItem,
  SelectPopup,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from "~/components/ui/select";
export { PickerRowContent } from "~/components/ui/picker-row-content";
export { Textarea, type TextareaProps } from "~/components/ui/textarea";
export { Switch } from "~/components/ui/switch";
export { Button as NativeButton } from "~/components/ui/button";
// Diffs, files explorer, terminal, and utility pieces mirrored from upstream.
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
export { MiddleTruncate } from "~/components/ui/middle-truncate";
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
// Chat/markdown, work-log, timeline, pull request, review guide, issue, and usage primitives mirrored from upstream.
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
export { MarkdownTable } from "~/components/chat/MarkdownTable";
export { MarkdownDetails } from "~/components/chat/MarkdownDetails";
export { MarkdownFindContext, findRevealRef } from "~/components/chat/markdownFindContext";
export {
  extractCodeBlock,
  extractFenceLanguage,
  extractFenceTitle,
  extractPreCodeMeta,
  highlighterLanguageOf,
  isClosedCodeFence,
  nodeToPlainText,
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
