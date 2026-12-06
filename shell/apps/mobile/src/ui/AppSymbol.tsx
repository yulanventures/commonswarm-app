import React from "react";
import { Platform, type StyleProp, type ViewStyle } from "react-native";
import { SymbolView, type SFSymbol } from "expo-symbols";
import IconActivity from "@tabler/icons-react-native/IconActivity";
import IconAlertTriangle from "@tabler/icons-react-native/IconAlertTriangle";
import IconArrowBackUp from "@tabler/icons-react-native/IconArrowBackUp";
import IconArrowUp from "@tabler/icons-react-native/IconArrowUp";
import IconBell from "@tabler/icons-react-native/IconBell";
import IconBolt from "@tabler/icons-react-native/IconBolt";
import IconBook2 from "@tabler/icons-react-native/IconBook2";
import IconCalendarTime from "@tabler/icons-react-native/IconCalendarTime";
import IconCheck from "@tabler/icons-react-native/IconCheck";
import IconChevronDown from "@tabler/icons-react-native/IconChevronDown";
import IconChevronLeft from "@tabler/icons-react-native/IconChevronLeft";
import IconChevronRight from "@tabler/icons-react-native/IconChevronRight";
import IconCircleCheck from "@tabler/icons-react-native/IconCircleCheck";
import IconClock from "@tabler/icons-react-native/IconClock";
import IconCopy from "@tabler/icons-react-native/IconCopy";
import IconCpu from "@tabler/icons-react-native/IconCpu";
import IconDots from "@tabler/icons-react-native/IconDots";
import IconExternalLink from "@tabler/icons-react-native/IconExternalLink";
import IconFile from "@tabler/icons-react-native/IconFile";
import IconFileCode from "@tabler/icons-react-native/IconFileCode";
import IconFileDiff from "@tabler/icons-react-native/IconFileDiff";
import IconFileText from "@tabler/icons-react-native/IconFileText";
import IconFolder from "@tabler/icons-react-native/IconFolder";
import IconGauge from "@tabler/icons-react-native/IconGauge";
import IconGitBranch from "@tabler/icons-react-native/IconGitBranch";
import IconGitMerge from "@tabler/icons-react-native/IconGitMerge";
import IconGitPullRequest from "@tabler/icons-react-native/IconGitPullRequest";
import IconHash from "@tabler/icons-react-native/IconHash";
import IconInbox from "@tabler/icons-react-native/IconInbox";
import IconKey from "@tabler/icons-react-native/IconKey";
import IconLayoutGrid from "@tabler/icons-react-native/IconLayoutGrid";
import IconListCheck from "@tabler/icons-react-native/IconListCheck";
import IconLock from "@tabler/icons-react-native/IconLock";
import IconLogout from "@tabler/icons-react-native/IconLogout";
import IconMessage from "@tabler/icons-react-native/IconMessage";
import IconMessages from "@tabler/icons-react-native/IconMessages";
import IconMoon from "@tabler/icons-react-native/IconMoon";
import IconPencil from "@tabler/icons-react-native/IconPencil";
import IconPhoto from "@tabler/icons-react-native/IconPhoto";
import IconPlayerPause from "@tabler/icons-react-native/IconPlayerPause";
import IconPlayerPlay from "@tabler/icons-react-native/IconPlayerPlay";
import IconPlayerStop from "@tabler/icons-react-native/IconPlayerStop";
import IconPlus from "@tabler/icons-react-native/IconPlus";
import IconRefresh from "@tabler/icons-react-native/IconRefresh";
import IconRobot from "@tabler/icons-react-native/IconRobot";
import IconSearch from "@tabler/icons-react-native/IconSearch";
import IconServer from "@tabler/icons-react-native/IconServer";
import IconSettings from "@tabler/icons-react-native/IconSettings";
import IconShieldCheck from "@tabler/icons-react-native/IconShieldCheck";
import IconShieldLock from "@tabler/icons-react-native/IconShieldLock";
import IconSparkles from "@tabler/icons-react-native/IconSparkles";
import IconSun from "@tabler/icons-react-native/IconSun";
import IconTerminal2 from "@tabler/icons-react-native/IconTerminal2";
import IconTrash from "@tabler/icons-react-native/IconTrash";
import IconUnlink from "@tabler/icons-react-native/IconUnlink";
import IconUser from "@tabler/icons-react-native/IconUser";
import IconUsers from "@tabler/icons-react-native/IconUsers";
import IconX from "@tabler/icons-react-native/IconX";

export type AppSymbolId =
  | "channels"
  | "messages"
  | "waiting"
  | "brain"
  | "files"
  | "roster"
  | "more"
  | "settings"
  | "lock"
  | "plus"
  | "search"
  | "send"
  | "reply"
  | "chevronRight"
  | "chevronDown"
  | "check"
  | "checkCircle"
  | "close"
  | "warning"
  | "copy"
  | "externalLink"
  | "image"
  | "document"
  | "code"
  | "file"
  | "folder"
  | "agent"
  | "user"
  | "host"
  | "key"
  | "shield"
  | "refresh"
  | "sun"
  | "moon"
  | "signOut"
  | "bell"
  | "dots"
  | "workspace"
  | "terminal"
  | "gitBranch"
  | "gitPullRequest"
  | "diff"
  | "stop"
  | "play"
  | "sparkles"
  | "listCheck"
  | "edit"
  | "chevronLeft"
  | "bolt"
  | "shieldLock"
  | "gauge"
  | "clock"
  | "schedule"
  | "pause"
  | "trash"
  | "gitMerge"
  | "unlink"
  | "activity";

const IOS_SF_SYMBOLS: Readonly<Record<AppSymbolId, SFSymbol>> = {
  channels: "number",
  messages: "bubble.left.and.bubble.right",
  waiting: "tray.and.arrow.down",
  brain: "book.closed",
  files: "doc.on.doc",
  roster: "cpu",
  more: "square.grid.2x2",
  settings: "gearshape",
  lock: "lock.fill",
  plus: "plus",
  search: "magnifyingglass",
  send: "arrow.up",
  reply: "arrowshape.turn.up.left",
  chevronRight: "chevron.right",
  chevronDown: "chevron.down",
  check: "checkmark",
  checkCircle: "checkmark.circle",
  close: "xmark",
  warning: "exclamationmark.triangle",
  copy: "doc.on.clipboard",
  externalLink: "arrow.up.right.square",
  image: "photo",
  document: "doc.text",
  code: "chevron.left.forwardslash.chevron.right",
  file: "doc",
  folder: "folder",
  agent: "cpu",
  user: "person",
  host: "desktopcomputer",
  key: "key",
  shield: "checkmark.shield",
  refresh: "arrow.clockwise",
  sun: "sun.max",
  moon: "moon",
  signOut: "rectangle.portrait.and.arrow.right",
  bell: "bell",
  dots: "ellipsis",
  workspace: "building.2",
  terminal: "terminal",
  gitBranch: "arrow.triangle.branch",
  gitPullRequest: "arrow.triangle.pull",
  diff: "doc.text.magnifyingglass",
  stop: "stop.fill",
  play: "play.fill",
  sparkles: "wand.and.stars",
  listCheck: "checklist",
  edit: "pencil",
  chevronLeft: "chevron.left",
  bolt: "bolt.fill",
  shieldLock: "lock.shield",
  gauge: "gauge.with.dots.needle.67percent",
  clock: "clock",
  schedule: "calendar.badge.clock",
  pause: "pause.fill",
  trash: "trash",
  gitMerge: "arrow.triangle.merge",
  unlink: "link.badge.plus",
  activity: "waveform.path.ecg",
};

const IOS_SF_SYMBOLS_FILLED: Partial<Readonly<Record<AppSymbolId, SFSymbol>>> = {
  messages: "bubble.left.and.bubble.right.fill",
  waiting: "tray.and.arrow.down.fill",
  brain: "book.closed.fill",
  files: "doc.on.doc.fill",
  more: "square.grid.2x2.fill",
  settings: "gearshape.fill",
  checkCircle: "checkmark.circle.fill",
};

const TABLER_ICONS = {
  channels: IconHash,
  messages: IconMessages,
  waiting: IconInbox,
  brain: IconBook2,
  files: IconFile,
  roster: IconCpu,
  more: IconLayoutGrid,
  settings: IconSettings,
  lock: IconLock,
  plus: IconPlus,
  search: IconSearch,
  send: IconArrowUp,
  reply: IconArrowBackUp,
  chevronRight: IconChevronRight,
  chevronDown: IconChevronDown,
  check: IconCheck,
  checkCircle: IconCircleCheck,
  close: IconX,
  warning: IconAlertTriangle,
  copy: IconCopy,
  externalLink: IconExternalLink,
  image: IconPhoto,
  document: IconFileText,
  code: IconFileCode,
  file: IconFile,
  folder: IconFolder,
  agent: IconRobot,
  user: IconUser,
  host: IconServer,
  key: IconKey,
  shield: IconShieldCheck,
  refresh: IconRefresh,
  sun: IconSun,
  moon: IconMoon,
  signOut: IconLogout,
  bell: IconBell,
  dots: IconDots,
  workspace: IconUsers,
  terminal: IconTerminal2,
  gitBranch: IconGitBranch,
  gitPullRequest: IconGitPullRequest,
  diff: IconFileDiff,
  stop: IconPlayerStop,
  play: IconPlayerPlay,
  sparkles: IconSparkles,
  listCheck: IconListCheck,
  edit: IconPencil,
  chevronLeft: IconChevronLeft,
  bolt: IconBolt,
  shieldLock: IconShieldLock,
  gauge: IconGauge,
  clock: IconClock,
  schedule: IconCalendarTime,
  pause: IconPlayerPause,
  trash: IconTrash,
  gitMerge: IconGitMerge,
  unlink: IconUnlink,
  activity: IconActivity,
} as const;

export interface AppSymbolProps {
  readonly name: AppSymbolId;
  readonly size?: number;
  readonly color: string;
  readonly filled?: boolean;
  readonly style?: StyleProp<ViewStyle>;
  readonly accessibilityLabel?: string;
}

export function AppSymbol({
  name,
  size = 18,
  color,
  filled = false,
  style,
  accessibilityLabel,
}: AppSymbolProps): React.ReactElement {
  if (Platform.OS === "ios") {
    const sfName = (filled ? IOS_SF_SYMBOLS_FILLED[name] : undefined) ?? IOS_SF_SYMBOLS[name];
    return (
      <SymbolView
        name={sfName}
        size={size}
        tintColor={color}
        weight="medium"
        type="monochrome"
        style={[{ width: size, height: size }, style]}
        accessibilityLabel={accessibilityLabel}
      />
    );
  }
  const Icon = TABLER_ICONS[name] ?? IconMessage;
  return (
    <Icon
      size={size}
      color={color}
      strokeWidth={1.85}
      style={style}
      accessibilityLabel={accessibilityLabel}
    />
  );
}
