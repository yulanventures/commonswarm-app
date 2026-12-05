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
  Dialog,
  DialogClose,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  DialogTrigger,
} from "~/components/ui/dialog";
export {
  Menu,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuPopup,
  MenuRadioGroup,
  MenuRadioItem,
  MenuSeparator,
  MenuSub,
  MenuSubPopup,
  MenuSubTrigger,
  MenuShortcut,
  MenuTrigger,
} from "~/components/ui/menu";
export {
  Popover,
  PopoverClose,
  PopoverPopup,
  PopoverTrigger,
} from "~/components/ui/popover";
export { Tooltip, TooltipPopup, TooltipProvider, TooltipTrigger } from "~/components/ui/tooltip";
export { Collapsible, CollapsiblePanel, CollapsibleTrigger } from "~/components/ui/collapsible";
export { Kbd, KbdGroup } from "~/components/ui/kbd";
export {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarInset,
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
export { Switch } from "~/components/ui/switch";
export { Button as NativeButton } from "~/components/ui/button";
