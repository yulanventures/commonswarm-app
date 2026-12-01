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
export { AVATAR_HUES, Avatar, avatarHueFor, type AvatarHue, type AvatarProps, type AvatarStatus } from "./avatar.tsx";
export { CountBadge, LiveCount, StatusPill, type CountTone, type StatusTone } from "./badge.tsx";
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
  MenuShortcut,
  MenuTrigger,
} from "~/components/ui/menu";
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
// Chat pieces mirrored from upstream.
export { ComposerSurface } from "~/components/chat/ComposerSurface";
export { TimelineSystemDivider } from "~/components/chat/TimelineSystemDivider";
export { splitMarkdownBlocks } from "~/components/chat/markdownStreamBlocks";
export { createUpwardScrollDetector } from "~/components/chat/timelineScrollTarget";
export { cn } from "~/lib/utils";
