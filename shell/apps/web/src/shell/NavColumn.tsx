import {
  BookOpenIcon,
  BotIcon,
  CircleDotIcon,
  FolderIcon,
  HashIcon,
  LaptopIcon,
  LockIcon,
  MonitorIcon,
  PlusIcon,
  SearchIcon,
  UserPlusIcon,
} from "lucide-react";
import { useState } from "react";
import type {
  ActiveFeedTarget,
  AgentSeatRecord,
  ChannelRecord,
  ConnectionStatus,
  ConversationRecord,
  ShellWorkspaceSection,
} from "../../../../packages/contracts/src/index.ts";
import {
  resolveSidebarDirectMessages,
  type AgentStatusIndicator,
  type SidebarDirectMessageItem,
} from "../../../../packages/runtime/src/index.ts";
import {
  AgentStatusInline,
  Avatar,
  Button,
  CountBadge,
  Kbd,
  LiveCount,
  MiddleTruncate,
  NavList,
  NavRow,
  NavSection,
  SidebarContent,
  SidebarFooter,
  StatusPill,
  useSidebar,
} from "../kit/index.ts";
import type { ShellActions } from "./actions.ts";
import { CreateChannelDialog } from "./CreateChannelDialog.tsx";

export interface NavColumnProps {
  readonly workspaceName: string;
  readonly section: ShellWorkspaceSection;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly roster?: readonly AgentSeatRecord[];
  readonly activeFeed: ActiveFeedTarget | null;
  readonly directAgentId?: string | null;
  readonly waitingCount: number;
  readonly invitationCount: number;
  /** Agents working right now, shown live on the Agents row. */
  readonly workingAgentCount: number;
  /** Live agent status resolver for 1:1 agent DMs in the sidebar. */
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  /** Host computer location resolver for owned agents in the sidebar. */
  readonly agentHostFor?: (principalId: string) => {
    readonly label: string;
    readonly online: boolean;
    readonly isLocalMac?: boolean;
  } | null;
  /** Returns a click handler jumping to an agent's active live thread, or null to open the DM directly. */
  readonly agentStatusActionFor?: (principalId: string) => (() => void) | null;
  /** Opens (or creates) a direct conversation/thread with any active workspace agent. */
  readonly onOpenDirectAgent?: (principalId: string) => void;
  readonly connectionStatus: ConnectionStatus;
  readonly actions: ShellActions;
  /** When true (macOS integrated top bar), AppShell renders the unified sidebar header above rail + nav. */
  readonly hideHeader?: boolean;
}

const DESTINATIONS: ReadonlyArray<{
  readonly section: ShellWorkspaceSection;
  readonly label: string;
  readonly icon: typeof BotIcon;
}> = [
  { section: "todos", label: "Waiting on you", icon: CircleDotIcon },
  { section: "roster", label: "Agents", icon: BotIcon },
  { section: "brain", label: "Brain", icon: BookOpenIcon },
  { section: "files", label: "Files", icon: FolderIcon },
  { section: "invitations", label: "Invitations", icon: UserPlusIcon },
];

export function NavColumn(props: NavColumnProps) {
  const {
    workspaceName,
    section,
    channels,
    conversations,
    roster = [],
    activeFeed,
    directAgentId = null,
    waitingCount,
    invitationCount,
    workingAgentCount,
    agentStatusFor,
    agentHostFor,
    agentStatusActionFor,
    onOpenDirectAgent,
    connectionStatus,
    actions,
    hideHeader = false,
  } = props;
  const { isMobile, setOpenMobile } = useSidebar();
  const [creatingChannel, setCreatingChannel] = useState(false);

  // Picking a place on a phone closes the drawer so the place is visible.
  const go = (run: () => void) => () => {
    run();
    if (isMobile) setOpenMobile(false);
  };
  const reconnecting = connectionStatus === "reconnecting" || connectionStatus === "connecting";
  const offline = connectionStatus === "disconnected" || connectionStatus === "error" || connectionStatus === "auth_expired";

  const dmGroups = resolveSidebarDirectMessages({
    roster,
    conversations,
    activeFeed,
    ...(agentStatusFor ? { agentStatusFor } : {}),
  });
  const showDmSubgroups = dmGroups.unread.length > 0 && dmGroups.other.length > 0;
  const normalizedDirectAgentId = directAgentId?.toLowerCase() ?? null;

  const renderDmRow = (item: SidebarDirectMessageItem) => {
    const matchesConversation =
      section === "channels" &&
      !normalizedDirectAgentId &&
      activeFeed?.kind === "conversation" &&
      item.conversationId !== null &&
      activeFeed.conversationId === item.conversationId;
    const matchesDirectAgent =
      section === "channels" &&
      normalizedDirectAgentId !== null &&
      item.principalId !== null &&
      item.principalId.toLowerCase() === normalizedDirectAgentId;
    const active = matchesConversation || matchesDirectAgent;
    const liveThreadAction =
      item.principalId && item.status?.inlineLabel
        ? (agentStatusActionFor?.(item.principalId) ?? null)
        : null;
    const hostLocation = item.principalId ? (agentHostFor?.(item.principalId) ?? null) : null;
    const HostGlyph = hostLocation?.isLocalMac ? LaptopIcon : MonitorIcon;

    return (
      <NavRow
        key={item.key}
        active={active}
        unread={item.unreadCount > 0}
        leading={
          <Avatar
            id={item.principalId ?? item.conversationId ?? item.key}
            name={item.title}
            size="xs"
            shape={item.principalId ? "tile" : "round"}
            status={item.status}
            cutout="sidebar"
          />
        }
        subtitle={
          hostLocation ? (
            <span
              data-slot="sidebar-agent-host"
              data-agent-host-label={hostLocation.label}
              data-online={hostLocation.online ? "true" : "false"}
              className="flex min-w-0 items-center gap-1 text-[11px] font-normal text-ink-muted"
            >
              <HostGlyph className="size-2.5 shrink-0 opacity-75" aria-hidden="true" />
              <MiddleTruncate value={hostLocation.label} />
            </span>
          ) : undefined
        }
        trailing={
          item.unreadCount > 0 ? (
            <CountBadge count={item.unreadCount} label={`${item.unreadCount} unread`} />
          ) : item.status?.inlineLabel ? (
            <AgentStatusInline status={item.status} />
          ) : null
        }
        onClick={go(() => {
          if (liveThreadAction) {
            liveThreadAction();
            return;
          }
          if (item.principalId && onOpenDirectAgent) {
            onOpenDirectAgent(item.principalId);
            return;
          }
          if (item.conversationId) {
            actions.selectSection("channels");
            actions.selectFeed({ kind: "conversation", conversationId: item.conversationId });
          }
        })}
      >
        {item.title}
      </NavRow>
    );
  };

  return (
    <div data-slot="nav-column" className="flex min-w-0 flex-1 flex-col">
      {hideHeader ? null : (
        <header className="flex h-header shrink-0 items-center justify-between gap-2 border-hairline border-b pr-3 pl-4">
          <h1 className="min-w-0 truncate font-semibold text-ink text-sm tracking-tight">{workspaceName}</h1>
          <Button tone="quiet" size="xs" aria-label="Search" onClick={actions.openPalette} className="gap-1.5 px-1.5">
            <SearchIcon />
            <Kbd>⌘K</Kbd>
          </Button>
        </header>
      )}

      <SidebarContent>
        <NavList label="Workspace" className="pb-3">
          <NavSection>
            {DESTINATIONS.map(({ section: target, label, icon: Icon }) => (
              <NavRow
                key={target}
                active={section === target}
                leading={<Icon className="size-4" />}
                trailing={
                  target === "todos" ? (
                    <CountBadge count={waitingCount} tone="needs-you" label={`${waitingCount} waiting on you`} />
                  ) : target === "roster" ? (
                    <LiveCount count={workingAgentCount} label={`${workingAgentCount} working`} />
                  ) : target === "invitations" ? (
                    <CountBadge count={invitationCount} label={`${invitationCount} pending`} />
                  ) : undefined
                }
                onClick={go(() => actions.selectSection(target))}
              >
                {label}
              </NavRow>
            ))}
          </NavSection>

          <NavSection
            title="Channels"
            action={
              <Button tone="quiet" size="xs" iconOnly aria-label="New channel" onClick={() => setCreatingChannel(true)}>
                <PlusIcon />
              </Button>
            }
          >
            {channels.map((channel) => {
              const active = section === "channels" && activeFeed?.kind === "channel" && activeFeed.channelId === channel.channelId;
              const Glyph = channel.isPrivate ? LockIcon : HashIcon;
              return (
                <NavRow
                  key={channel.channelId}
                  active={active}
                  unread={channel.unreadCount > 0}
                  leading={<Glyph className="size-3.5" />}
                  trailing={<CountBadge count={channel.unreadCount} label={`${channel.unreadCount} unread`} />}
                  onClick={go(() => {
                    actions.selectSection("channels");
                    actions.selectFeed({ kind: "channel", channelId: channel.channelId });
                  })}
                >
                  {channel.name}
                </NavRow>
              );
            })}
          </NavSection>

          {dmGroups.total > 0 ? (
            <NavSection title="Direct messages">
              {showDmSubgroups ? (
                <>
                  <div data-slot="nav-subgroup-title" className="px-2 pt-1 pb-0.5 font-medium text-2xs text-ink-muted">
                    Unread
                  </div>
                  {dmGroups.unread.map(renderDmRow)}
                  <div data-slot="nav-subgroup-title" className="px-2 pt-2.5 pb-0.5 font-medium text-2xs text-ink-muted">
                    All
                  </div>
                  {dmGroups.other.map(renderDmRow)}
                </>
              ) : (
                <>
                  {dmGroups.unread.map(renderDmRow)}
                  {dmGroups.other.map(renderDmRow)}
                </>
              )}
            </NavSection>
          ) : null}
        </NavList>
      </SidebarContent>

      {reconnecting || offline ? (
        <SidebarFooter className="border-hairline border-t px-3 py-2.5">
          <StatusPill tone={offline ? "needs-you" : "idle"} role="status" className="self-start">
            {offline ? "Offline" : "Reconnecting"}
          </StatusPill>
        </SidebarFooter>
      ) : null}

      <CreateChannelDialog open={creatingChannel} onOpenChange={setCreatingChannel} onCreate={actions.createChannel} />
    </div>
  );
}
