import {
  BookOpenIcon,
  BotIcon,
  CircleDotIcon,
  FolderIcon,
  GitBranchIcon,
  HashIcon,
  LaptopIcon,
  LayersIcon,
  ListFilterIcon,
  LockIcon,
  MonitorIcon,
  PlusIcon,
  RotateCcwIcon,
  SearchIcon,
  UserPlusIcon,
  XIcon,
} from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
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
  collectSidebarHostOptions,
  DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER,
  filterSidebarDirectMessages,
  formatSidebarFilterSummary,
  isSidebarFilterActive,
  resolveEffectiveSidebarFilter,
  resolveSidebarDirectMessages,
  type AgentStatusIndicator,
  type SidebarAgentsPeopleFilter,
  type SidebarAgentRowDetail,
  type SidebarDirectMessageItem,
  type SidebarHostFilterOption,
  type SidebarKindFilter,
  type SidebarRuntimeFilter,
} from "../../../../packages/runtime/src/index.ts";
import {
  AgentStatusInline,
  Avatar,
  Button,
  CountBadge,
  Kbd,
  LiveCount,
  Menu,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuPopup,
  MenuRadioGroup,
  MenuRadioItem,
  MenuSeparator,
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
import { SwarmMark } from "./swarm-mark.tsx";

export interface NavColumnProps {
  /** Synchronous scope key (loginId, workspaceId, viewGeneration) fencing transient sidebar filter state. */
  readonly scopeKey?: string;
  readonly workspaceId?: string | null;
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
    readonly deviceId?: string | null;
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
  /** Additional host filter options surfaced in the Agents and People filter menu. */
  readonly hostFilterOptions?: readonly SidebarHostFilterOption[];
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
    scopeKey,
    workspaceId = null,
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
    hostFilterOptions,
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
  const effectiveScopeKey = scopeKey ?? workspaceId ?? "";
  const [storedFilter, setStoredFilter] = useState<{
    readonly scopeKey: string;
    readonly filter: SidebarAgentsPeopleFilter;
  }>(() => ({ scopeKey: effectiveScopeKey, filter: DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER }));
  const scopedFilter =
    storedFilter.scopeKey === effectiveScopeKey
      ? storedFilter.filter
      : DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER;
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
  const availableHosts = useMemo(
    () => collectSidebarHostOptions(dmGroups, agentHostFor, hostFilterOptions),
    [dmGroups, agentHostFor, hostFilterOptions],
  );
  const effectiveFilter = useMemo(
    () => resolveEffectiveSidebarFilter(scopedFilter, availableHosts),
    [scopedFilter, availableHosts],
  );
  const filterActive = isSidebarFilterActive(effectiveFilter);
  const filteredDmGroups = useMemo(
    () => filterSidebarDirectMessages(dmGroups, effectiveFilter, agentHostFor, availableHosts),
    [dmGroups, effectiveFilter, agentHostFor, availableHosts],
  );
  const filterSummary = useMemo(
    () => (filterActive ? formatSidebarFilterSummary(effectiveFilter, availableHosts) : ""),
    [availableHosts, effectiveFilter, filterActive],
  );
  const runtimeFilterValue =
    effectiveFilter.runtimeFilter.kind === "host"
      ? `host:${effectiveFilter.runtimeFilter.hostId}`
      : effectiveFilter.runtimeFilter.kind;
  const setKindFilter = (nextKind: SidebarKindFilter) => {
    setStoredFilter((prev) => {
      const base =
        prev.scopeKey === effectiveScopeKey
          ? resolveEffectiveSidebarFilter(prev.filter, availableHosts)
          : DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER;
      return {
        scopeKey: effectiveScopeKey,
        filter: {
          kindFilter: nextKind,
          runtimeFilter: nextKind === "people" ? { kind: "all" } : base.runtimeFilter,
        },
      };
    });
  };
  const setRuntimeFilter = (rawValue: string) => {
    const nextRuntime: SidebarRuntimeFilter =
      rawValue === "mcp"
        ? { kind: "mcp" }
        : rawValue === "external"
          ? { kind: "external" }
          : rawValue.startsWith("host:")
            ? { kind: "host", hostId: rawValue.slice("host:".length) }
            : { kind: "all" };
    setStoredFilter((prev) => {
      const base =
        prev.scopeKey === effectiveScopeKey
          ? resolveEffectiveSidebarFilter(prev.filter, availableHosts)
          : DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER;
      return {
        scopeKey: effectiveScopeKey,
        filter: {
          kindFilter: nextRuntime.kind !== "all" && base.kindFilter === "people" ? "all" : base.kindFilter,
          runtimeFilter: nextRuntime,
        },
      };
    });
  };
  const resetAgentsPeopleFilter = () =>
    setStoredFilter({ scopeKey: effectiveScopeKey, filter: DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER });
  const showDmSubgroups = filteredDmGroups.unread.length > 0 && filteredDmGroups.other.length > 0;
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
    const hostUnpaired = hostPresenceKind === "not_paired" || hostPresenceKind === "not_verified";
    const isLocalMac = detail?.hostLabel ? (detail.isLocalMac ?? false) : (fallbackHost?.isLocalMac ?? false);
    const effectiveAgentKind = detail?.agentKind ?? (hostLabel ? "thread" : item.transport === "hosted_mcp" ? "mcp" : "external");
    const HostGlyph = isLocalMac ? LaptopIcon : MonitorIcon;
    const sharedWorkspaceCount = detail?.sharedWorkspaceCount ?? 0;
    const secondaryMeta = detail?.branchLabel ?? detail?.modelLabel ?? item.model ?? detail?.threadTitle ?? null;
    const liveThreadAction =
      item.principalId && (item.status?.inlineLabel || hostUnpaired)
        ? (agentStatusActionFor?.(item.principalId) ?? null)
        : null;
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
            <span
              data-slot="sidebar-agent-host-presence"
              className={
                hostUnpaired
                  ? "shrink-0 rounded bg-needs-you-surface px-1 font-medium text-[10px] text-needs-you-ink"
                  : hostOnline
                    ? "shrink-0 text-[10px] text-ready-ink"
                    : "shrink-0 text-[10px] text-ink-muted opacity-80"
              }
            >
              {hostPresenceLabel}
            </span>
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
          if (liveThreadAction && item.unreadCount === 0) {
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
          <h1 data-workspace-title="" className="min-w-0 truncate font-semibold text-ink text-sm tracking-tight">{workspaceName}</h1>
          <Button tone="quiet" size="xs" aria-label="Search" onClick={actions.openPalette} className="shrink-0 gap-1.5 px-1.5">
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
              <div className="flex items-center gap-0.5">
                <Menu>
                  <MenuTrigger
                    render={
                      <Button
                        tone="quiet"
                        size="xs"
                        iconOnly
                        aria-label="Filter agents and people"
                        data-agents-people-filter-trigger=""
                        data-filter-active={filterActive ? "true" : undefined}
                        className={filterActive ? "relative text-ink" : "relative"}
                      />
                    }
                  >
                    <ListFilterIcon />
                    {filterActive ? (
                      <span
                        data-slot="agents-people-filter-dot"
                        aria-hidden="true"
                        className="absolute top-1 right-1 size-1.5 rounded-full bg-brand"
                      />
                    ) : null}
                  </MenuTrigger>
                  <MenuPopup align="end" side="bottom" className="min-w-52" data-agents-people-filter-menu="">
                    <MenuGroup>
                      <MenuGroupLabel>Show</MenuGroupLabel>
                      <MenuRadioGroup
                        value={effectiveFilter.kindFilter}
                        onValueChange={(value) => setKindFilter(String(value) as SidebarKindFilter)}
                      >
                        <MenuRadioItem value="all" data-filter-kind="all">All</MenuRadioItem>
                        <MenuRadioItem value="unread" data-filter-kind="unread">Unread</MenuRadioItem>
                        <MenuRadioItem value="agents" data-filter-kind="agents">Agents</MenuRadioItem>
                        <MenuRadioItem value="people" data-filter-kind="people">People</MenuRadioItem>
                      </MenuRadioGroup>
                    </MenuGroup>
                    <MenuSeparator />
                    <MenuGroup>
                      <MenuGroupLabel>Host & runtime</MenuGroupLabel>
                      <MenuRadioGroup
                        value={runtimeFilterValue}
                        onValueChange={(value) => setRuntimeFilter(String(value))}
                      >
                        <MenuRadioItem value="all" data-filter-runtime="all">All hosts</MenuRadioItem>
                        {availableHosts.map((host) => {
                          const Icon = host.isLocalMac ? LaptopIcon : MonitorIcon;
                          return (
                            <MenuRadioItem
                              key={host.id}
                              value={`host:${host.id}`}
                              data-filter-runtime={`host:${host.id}`}
                              data-filter-host-label={host.label}
                            >
                              <span className="flex min-w-0 items-center gap-2">
                                <Icon className="size-3.5 shrink-0" aria-hidden="true" />
                                <span className="truncate">{host.label}</span>
                              </span>
                            </MenuRadioItem>
                          );
                        })}
                        <MenuRadioItem value="mcp" data-filter-runtime="mcp">MCP</MenuRadioItem>
                        <MenuRadioItem value="external" data-filter-runtime="external">External</MenuRadioItem>
                      </MenuRadioGroup>
                    </MenuGroup>
                    {filterActive ? (
                      <>
                        <MenuSeparator />
                        <MenuItem data-agents-people-filter-reset="" onClick={resetAgentsPeopleFilter}>
                          <RotateCcwIcon className="size-3.5" aria-hidden="true" />
                          Reset filter
                        </MenuItem>
                      </>
                    ) : null}
                  </MenuPopup>
                </Menu>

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
              </div>
            }
          >
            {filterActive ? (
              <div
                data-slot="agents-people-filter-bar"
                className="flex items-center justify-between gap-1.5 px-2 pt-0.5 pb-1 text-[11px] text-ink-muted"
              >
                <button
                  type="button"
                  onClick={resetAgentsPeopleFilter}
                  aria-label="Clear filter"
                  className="inline-flex min-w-0 items-center gap-1 rounded-pill bg-subtle px-2 py-0.5 font-medium text-[11px] text-ink transition hover:bg-active"
                >
                  <span className="truncate">{filterSummary}</span>
                  <XIcon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
                </button>
                <span data-slot="agents-people-filter-count" className="shrink-0 tabular-nums">
                  {filteredDmGroups.total}
                </span>
              </div>
            ) : null}
            {filterActive && filteredDmGroups.total === 0 ? (
              <div
                data-slot="agents-people-filter-empty"
                className="flex items-center justify-between gap-2 px-2 py-2 text-ink-muted text-xs"
              >
                <span>No matches</span>
                <button
                  type="button"
                  onClick={resetAgentsPeopleFilter}
                  className="font-medium text-ink transition hover:underline"
                >
                  Reset
                </button>
              </div>
            ) : showDmSubgroups ? (
              <>
                <div data-slot="nav-subgroup-title" className="px-2 pt-1 pb-0.5 font-medium text-2xs text-ink-muted">
                  Unread
                </div>
                {filteredDmGroups.unread.map(renderDmRow)}
                <div data-slot="nav-subgroup-title" className="px-2 pt-2.5 pb-0.5 font-medium text-2xs text-ink-muted">
                  All
                </div>
                {filteredDmGroups.other.map(renderDmRow)}
              </>
            ) : (
              <>
                {filteredDmGroups.unread.map(renderDmRow)}
                {filteredDmGroups.other.map(renderDmRow)}
              </>
            )}
          </NavSection>
          {stockThreadsSection}
        </NavList>
      </SidebarContent>

      <SidebarFooter className="min-h-12 flex-row items-center justify-between gap-2 border-hairline border-t px-3 py-2">
        <div className="flex min-w-0 items-center gap-2">
          <span
            data-slot="sidebar-brand-mark"
            title="CommonSwarm"
            aria-label="CommonSwarm"
            className="inline-flex shrink-0 items-center justify-center text-ink-muted/70"
          >
            <SwarmMark monochrome className="size-4" />
          </span>
          {reconnecting || offline ? (
            <StatusPill tone={offline ? "needs-you" : "idle"} role="status">
              {offline ? "Offline" : "Reconnecting"}
            </StatusPill>
          ) : null}
        </div>
        {footerExtra ? <div className="flex shrink-0 items-center">{footerExtra}</div> : null}
      </SidebarFooter>

      <CreateChannelDialog open={creatingChannel} onOpenChange={setCreatingChannel} onCreate={actions.createChannel} />
    </div>
  );
}
