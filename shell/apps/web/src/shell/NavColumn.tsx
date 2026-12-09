import {
  BookOpenIcon,
  BotIcon,
  CircleDotIcon,
  FolderIcon,
  GitBranchIcon,
  HashIcon,
  LaptopIcon,
  LayersIcon,
  LockIcon,
  MonitorIcon,
  PlusIcon,
  SearchIcon,
  UserPlusIcon,
} from "lucide-react";
import { useState, type ReactNode } from "react";
import type {
  ActiveFeedTarget,
  AgentSeatRecord,
  ChannelRecord,
  ConnectionStatus,
  ConversationRecord,
  ShellWorkspaceSection,
  WorkspaceMemberRecord,
} from "../../../../packages/contracts/src/index.ts";
import {
  resolveSidebarDirectMessages,
  type AgentStatusIndicator,
  type SidebarAgentRowDetail,
  type SidebarDirectMessageItem,
} from "../../../../packages/runtime/src/index.ts";
import {
  AgentStatusInline,
  Avatar,
  Button,
  CountBadge,
  Kbd,
  LiveCount,
  Menu,
  MenuItem,
  MenuPopup,
  MenuTrigger,
  MiddleTruncate,
  NavList,
  NavRow,
  NavSection,
  SidebarContent,
  SidebarFooter,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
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
  readonly members?: readonly WorkspaceMemberRecord[];
  readonly viewerUserId?: string | null;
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
    readonly presence?: { readonly kind: string; readonly label: string };
    readonly isLocalMac?: boolean;
  } | null;
  /** Rich per-agent metadata resolver (thread vs MCP vs external, host, model, branch, sub-threads, shared workspaces). */
  readonly agentDetailFor?: (principalId: string) => SidebarAgentRowDetail | null;
  /** Returns a click handler jumping to an agent's active live thread, or null to open the DM directly. */
  readonly agentStatusActionFor?: (principalId: string) => (() => void) | null;
  /** Opens (or creates) a direct conversation/thread with any active workspace agent. */
  readonly onOpenDirectAgent?: (principalId: string) => void;
  /** Opens (or creates) a 1:1 direct conversation with a human workspace member. */
  readonly onOpenDirectPerson?: (userId: string) => void;
  /** Navigates directly to a specific live host sub-thread for an owned thread agent. */
  readonly onOpenAgentSubThread?: (deviceId: string, threadId: string) => void;
  /** Launches or connects a new agent into the active workspace. */
  readonly onAddNewAgent?: () => void;
  /** Opens the viewer's own existing agents from other workspaces to grant access here. */
  readonly onAddExistingAgent?: () => void;
  /** Opens the workspace person-invitation flow. */
  readonly onInvitePerson?: () => void;
  readonly connectionStatus: ConnectionStatus;
  readonly actions: ShellActions;
  /** When true (macOS integrated top bar), AppShell renders the unified sidebar header above rail + nav. */
  readonly hideHeader?: boolean;
  /** Hide the Invitations destination when the host router does not expose it. */
  readonly hideInvitations?: boolean;
  /** Additional primary navigation items (for example Usage and Settings in the stock shell). */
  readonly extraNavItems?: ReadonlyArray<{
    readonly key: string;
    readonly label: string;
    readonly active: boolean;
    readonly icon: ReactNode;
    readonly onSelect: () => void;
  }>;
  /** Optional section listing local and remote stock agent threads. */
  readonly stockThreadsSection?: ReactNode;
  /** Optional content rendered in the sidebar footer (for example the desktop update pill). */
  readonly footerExtra?: ReactNode;
  /** When true, actions.selectFeed navigates directly to the channel or DM route without calling selectSection first. */
  readonly selectFeedOwnsNavigation?: boolean;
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
    members = [],
    viewerUserId = null,
    activeFeed,
    directAgentId = null,
    waitingCount,
    invitationCount,
    workingAgentCount,
    agentStatusFor,
    agentHostFor,
    agentDetailFor,
    agentStatusActionFor,
    onOpenDirectAgent,
    onOpenDirectPerson,
    onOpenAgentSubThread,
    onAddNewAgent,
    onAddExistingAgent,
    onInvitePerson,
    connectionStatus,
    actions,
    hideHeader = false,
    hideInvitations = false,
    extraNavItems,
    stockThreadsSection,
    footerExtra,
    selectFeedOwnsNavigation = false,
  } = props;
  const { isMobile, setOpenMobile } = useSidebar();
  const [creatingChannel, setCreatingChannel] = useState(false);
  const visibleChannels = channels.filter((channel) => !channel.archivedAt);
  const visibleDestinations = hideInvitations
    ? DESTINATIONS.filter((destination) => destination.section !== "invitations")
    : DESTINATIONS;

  // Picking a place on a phone closes the drawer so the place is visible.
  const go = (run: () => void) => () => {
    run();
    if (isMobile) setOpenMobile(false);
  };
  const reconnecting = connectionStatus === "reconnecting" || connectionStatus === "connecting";
  const offline = connectionStatus === "disconnected" || connectionStatus === "error" || connectionStatus === "auth_expired";

  const dmGroups = resolveSidebarDirectMessages({
    roster,
    members,
    viewerUserId,
    conversations,
    activeFeed,
    ...(agentStatusFor ? { agentStatusFor } : {}),
    ...(agentDetailFor ? { agentDetailFor } : {}),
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

    const fallbackHost = item.principalId ? (agentHostFor?.(item.principalId) ?? null) : null;
    const detail = item.agentDetail;
    const isAgent = item.entityKind === "agent";
    const hostLabel = detail?.hostLabel ?? fallbackHost?.label ?? null;
    // Every host reads Connecting until a definite answer; never default to Offline.
    const hostPresenceKind = detail?.hostLabel
      ? (detail.hostPresenceKind ?? (detail.hostOnline ? "online" : "checking"))
      : (fallbackHost?.presence?.kind ?? (fallbackHost?.online ? "online" : "checking"));
    const hostPresenceLabel = detail?.hostLabel
      ? (detail.hostPresenceLabel ?? (detail.hostOnline ? "Online" : "Connecting"))
      : (fallbackHost?.presence?.label ?? (fallbackHost?.online ? "Online" : "Connecting"));
    const hostOnline = hostPresenceKind === "online" || hostPresenceKind === "local_only";
    const isLocalMac = detail?.hostLabel ? (detail.isLocalMac ?? false) : (fallbackHost?.isLocalMac ?? false);
    const effectiveAgentKind = detail?.agentKind ?? (hostLabel ? "thread" : item.transport === "hosted_mcp" ? "mcp" : "external");
    const HostGlyph = isLocalMac ? LaptopIcon : MonitorIcon;
    const sharedWorkspaceCount = detail?.sharedWorkspaceCount ?? 0;
    const secondaryMeta = detail?.branchLabel ?? detail?.modelLabel ?? item.model ?? detail?.threadTitle ?? null;
    const subThreads =
      isAgent && effectiveAgentKind === "thread" && onOpenAgentSubThread && detail?.subThreads && detail.subThreads.length > 1
        ? detail.subThreads.slice(0, 4)
        : null;

    const subtitle = isAgent ? (
      <span
        data-slot="sidebar-agent-detail"
        data-agent-kind={effectiveAgentKind}
        className="flex min-w-0 items-center gap-1.5 text-[11px] font-normal text-ink-muted"
      >
        {effectiveAgentKind === "thread" && hostLabel ? (
          <span
            data-slot="sidebar-agent-host"
            data-agent-host-label={hostLabel}
            data-online={hostOnline ? "true" : "false"}
            data-host-presence={hostPresenceKind}
            title={`${hostLabel} (${hostPresenceLabel})`}
            className="flex min-w-0 items-center gap-1"
          >
            <HostGlyph className="size-2.5 shrink-0 opacity-75" aria-hidden="true" />
            <MiddleTruncate value={hostLabel} />
          </span>
        ) : (
          <span
            data-slot="sidebar-agent-kind-badge"
            data-agent-kind={effectiveAgentKind}
            className="shrink-0 rounded bg-subtle px-1 text-[10px] font-medium text-ink-muted"
          >
            {effectiveAgentKind === "mcp" ? "MCP" : "External"}
          </span>
        )}
        {secondaryMeta ? (
          <span
            data-slot="sidebar-agent-meta"
            title={secondaryMeta}
            className="flex min-w-0 items-center gap-0.5 truncate opacity-80"
          >
            {detail?.branchLabel ? <GitBranchIcon className="size-2.5 shrink-0 opacity-70" aria-hidden="true" /> : null}
            <MiddleTruncate value={secondaryMeta} />
          </span>
        ) : null}
        {sharedWorkspaceCount > 1 ? (
          <span
            data-slot="sidebar-agent-shared"
            title={`Shared across ${sharedWorkspaceCount} workspaces`}
            className="shrink-0 rounded bg-subtle px-1 text-[10px] text-ink-muted"
          >
            {sharedWorkspaceCount} ws
          </span>
        ) : null}
      </span>
    ) : undefined;

    const subItems = subThreads ? (
      <SidebarMenuSub data-slot="sidebar-agent-subthreads" className="mx-3 my-0.5 px-2">
        {subThreads.map((sub) => (
          <SidebarMenuSubItem key={sub.threadId}>
            <SidebarMenuSubButton
              size="sm"
              render={<button type="button" />}
              data-slot="sidebar-agent-subthread"
              data-thread-id={sub.threadId}
              className="h-6 w-full text-ink-muted hover:text-ink"
              onClick={go(() => onOpenAgentSubThread!(sub.deviceId, sub.threadId))}
            >
              <MiddleTruncate value={sub.title} />
              {sub.branch ? (
                <span className="ml-auto shrink-0 truncate text-[10px] text-ink-muted opacity-75">
                  {sub.branch}
                </span>
              ) : null}
            </SidebarMenuSubButton>
          </SidebarMenuSubItem>
        ))}
      </SidebarMenuSub>
    ) : undefined;

    return (
      <NavRow
        key={item.key}
        active={active}
        unread={item.unreadCount > 0}
        data-entity-kind={item.entityKind}
        data-agent-kind={isAgent ? effectiveAgentKind : undefined}
        leading={
          <Avatar
            id={item.principalId ?? item.userId ?? item.conversationId ?? item.key}
            name={item.title}
            size="xs"
            shape={isAgent ? "tile" : "round"}
            status={isAgent ? item.status : null}
            cutout="sidebar"
          />
        }
        subtitle={subtitle}
        subItems={subItems}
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
            if (!selectFeedOwnsNavigation) actions.selectSection("channels");
            actions.selectFeed({ kind: "conversation", conversationId: item.conversationId });
            return;
          }
          if (item.userId && onOpenDirectPerson) {
            onOpenDirectPerson(item.userId);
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
            {visibleDestinations.map(({ section: target, label, icon: Icon }) => (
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
            {extraNavItems?.map((item) => (
              <NavRow
                key={item.key}
                active={item.active}
                leading={item.icon}
                onClick={go(item.onSelect)}
              >
                {item.label}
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
            {visibleChannels.map((channel) => {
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
                    if (!selectFeedOwnsNavigation) actions.selectSection("channels");
                    actions.selectFeed({ kind: "channel", channelId: channel.channelId });
                  })}
                >
                  {channel.name}
                </NavRow>
              );
            })}
          </NavSection>

          <NavSection
            title="Agents and People"
            action={
              <Menu>
                <MenuTrigger
                  render={
                    <Button
                      tone="quiet"
                      size="xs"
                      iconOnly
                      aria-label="Add agent or person"
                      data-agents-people-add-trigger=""
                    />
                  }
                >
                  <PlusIcon />
                </MenuTrigger>
                <MenuPopup align="end" side="bottom" className="min-w-48">
                  <MenuItem
                    data-agents-people-add="new-agent"
                    onClick={go(() => {
                      if (onAddNewAgent) {
                        onAddNewAgent();
                      } else {
                        actions.selectSection("roster");
                      }
                    })}
                  >
                    <BotIcon className="size-3.5" aria-hidden="true" />
                    New agent
                  </MenuItem>
                  <MenuItem
                    data-agents-people-add="existing-agent"
                    onClick={go(() => {
                      if (onAddExistingAgent) {
                        onAddExistingAgent();
                      } else {
                        actions.selectSection("roster");
                      }
                    })}
                  >
                    <LayersIcon className="size-3.5" aria-hidden="true" />
                    Add existing agent
                  </MenuItem>
                  <MenuItem
                    data-agents-people-add="invite-person"
                    onClick={go(() => {
                      if (onInvitePerson) {
                        onInvitePerson();
                      } else {
                        actions.selectSection("invitations");
                      }
                    })}
                  >
                    <UserPlusIcon className="size-3.5" aria-hidden="true" />
                    Invite a person
                  </MenuItem>
                </MenuPopup>
              </Menu>
            }
          >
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
          {stockThreadsSection}
        </NavList>
      </SidebarContent>

      {reconnecting || offline || footerExtra ? (
        <SidebarFooter className="border-hairline border-t px-3 py-2 empty:hidden">
          {reconnecting || offline ? (
            <StatusPill tone={offline ? "needs-you" : "idle"} role="status" className="self-start">
              {offline ? "Offline" : "Reconnecting"}
            </StatusPill>
          ) : null}
          {footerExtra}
        </SidebarFooter>
      ) : null}

      <CreateChannelDialog open={creatingChannel} onOpenChange={setCreatingChannel} onCreate={actions.createChannel} />
    </div>
  );
}
