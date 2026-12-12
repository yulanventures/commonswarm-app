/**
 * CommonSwarm component kit: the single import surface for app code.
 *
 * Primitives come from the mirrored upstream UI kit and are re-exported here, either as they
 * are or wrapped with style.md tones and sizes. App code never imports `~/components/ui/*`
 * directly, so swapping or re-syncing a primitive touches this folder only.
 */
export { BellIcon, WrenchIcon } from "lucide-react";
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
export { NavList, NavRow, NavSection, type NavMenuRequest, type NavRowProps } from "./nav.tsx";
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
  MenuCheckboxItem,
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
  SidebarMenu,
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
// Chat primitives mirrored from upstream (heavier feature exports live in ./extended.ts).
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
export { MiddleTruncate } from "~/components/ui/middle-truncate";
export { MarkdownTable } from "~/components/chat/MarkdownTable";
export { MarkdownDetails } from "~/components/chat/MarkdownDetails";
export { extractFenceLanguage, nodeToPlainText } from "~/components/chat/MarkdownCodeBlock.logic";
