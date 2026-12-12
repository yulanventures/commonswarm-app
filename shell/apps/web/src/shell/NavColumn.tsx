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
  StarIcon,
  UserPlusIcon,
  XIcon,
} from "lucide-react";
import { useMemo, useRef, useState, type ReactElement, type ReactNode } from "react";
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
  canManageChannelForViewer,
  collectSidebarHostOptions,
  DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER,
  filterSidebarDirectMessages,
  formatSidebarFilterSummary,
  isSidebarFilterActive,
  mayManageAgent,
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
  SidebarMenu,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  StatusPill,
  anchoredToastManager,
  useSidebar,
  type NavMenuRequest,
} from "../kit/index.ts";
import type { ShellActions } from "./actions.ts";
import { copyTextToClipboard } from "./clipboard.ts";
import { CreateChannelDialog } from "./CreateChannelDialog.tsx";
import {
  agentMenu,
  channelMenu,
  destinationMenu,
  groupMenu,
  navAgentLink,
  navDestinationLink,
  personMenu,
  NAV_DESTINATION_PATHS,
  type NavDestinationKey,
  type NavMenuActionId,
  type NavMenuItem,
  type NavMenuPlace,
} from "./nav-menus.ts";
import { NavConfirmDialog, NavRenameDialog, type NavConfirmRequest, type NavRenameRequest } from "./NavRowDialogs.tsx";
import { SwarmMark } from "./swarm-mark.tsx";

/** What an agent row's hover card says. Every field is what the row already knows. */
export interface NavAgentCard {
  readonly title: string;
  readonly hostLabel: string | null;
  readonly isLocalMac: boolean;
  readonly providerKind: string | null;
  readonly providerLabel: string | null;
  readonly modelLabel: string | null;
  readonly status: AgentStatusIndicator | null;
}

/** Slots handed to the mounted upstream thread sidebar so all four sections share one scroll column. */
export interface NavThreadSidebarSlots {
  readonly header: ReactNode;
  readonly prelude: ReactNode;
  readonly agentsSectionHeader: ReactNode;
  readonly agentsFilterBar?: ReactNode;
  readonly postlude: ReactNode;
  readonly footerLeft: ReactNode;
  readonly footerRight?: ReactNode;
  readonly wrapScrollContent?: (inner: ReactNode) => ReactNode;
  readonly hasUpstreamThreads: boolean;
  readonly hideUpstreamThreads?: boolean;
}

/**
 * The engine's own pieces, handed in by the shell that has them. The navigation column draws
 * without them: no menu, no provider mark and no hover card, and nothing in their place.
 */
export interface NavColumnParts {
  /** Show the engine's context menu (native on Desktop) and resolve with the picked id. */
  readonly showMenu?: (items: readonly NavMenuItem[], place: NavMenuPlace) => Promise<NavMenuActionId | null>;
  /** The engine's provider mark for one of its provider drivers. */
  readonly providerIcon?: (provider: { readonly kind: string; readonly label: string }) => ReactNode;
  /** Put the engine's thread hover card on an agent row. Must render `row`. */
  readonly agentHoverCard?: (card: NavAgentCard, row: ReactElement) => ReactElement;
  /** Mount the upstream thread sidebar whole with CommonSwarm prelude/postlude/chrome slots. */
  readonly renderThreadSidebar?: (slots: NavThreadSidebarSlots) => ReactNode;
}

/** The server's rule for an agent's name is 1 to 80 characters. */
const AGENT_NAME_MAX = 80;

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
  /** Rich per-agent metadata resolver (thread vs MCP vs external, host, provider, model, branch, sub-threads, shared workspaces). */
  readonly agentDetailFor?: (principalId: string) => SidebarAgentRowDetail | null;
  /** Returns where an agent's row goes while its host needs the person (Hosts settings), or null to open the agent. */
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
    /**
     * Things behind this destination that need the person, counted on its row. While there are
     * any, the row opens `onSelect` here instead, the place where they are fixed.
     */
    readonly attention?: { readonly count: number; readonly label: string; readonly onSelect?: () => void };
  }>;
  /** The engine's own menu, provider mark and hover card, from the shell that has them. */
  readonly parts?: NavColumnParts;
  /** Optional content rendered in the sidebar footer (for example the desktop update pill). */
  readonly footerExtra?: ReactNode;
  /** Additional host filter options surfaced in the Agents filter menu. */
  readonly hostFilterOptions?: readonly SidebarHostFilterOption[];
  /** Lowercase principal IDs already rendered by the mounted upstream thread sidebar (prevents duplicates). */
  readonly excludedAgentPrincipalIds?: ReadonlySet<string>;
  /** True when the mounted upstream thread sidebar currently has visible threads. */
  readonly hasUpstreamThreads?: boolean;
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
    parts,
    footerExtra,
    excludedAgentPrincipalIds,
    hasUpstreamThreads = false,
    selectFeedOwnsNavigation = false,
  } = props;
  const { isMobile, setOpenMobile } = useSidebar();
  const [creatingIn, setCreatingIn] = useState<string | null>(null);
  const effectiveScopeKey = scopeKey ?? workspaceId ?? "";
  const scopeRef = useRef(effectiveScopeKey);
  scopeRef.current = effectiveScopeKey;
  // A rename or a question opened in one account or workspace never answers in another.
  const [renaming, setRenamingState] = useState<{ readonly scopeKey: string; readonly request: NavRenameRequest } | null>(null);
  const [confirming, setConfirmingState] = useState<{ readonly scopeKey: string; readonly request: NavConfirmRequest } | null>(null);
  const activeRenaming = renaming?.scopeKey === effectiveScopeKey ? renaming.request : null;
  const activeConfirming = confirming?.scopeKey === effectiveScopeKey ? confirming.request : null;
  const setRenaming = (request: NavRenameRequest | null) =>
    setRenamingState(request ? { scopeKey: effectiveScopeKey, request } : null);
  const setConfirming = (request: NavConfirmRequest | null) =>
    setConfirmingState(request ? { scopeKey: effectiveScopeKey, request } : null);
  const rosterById = useMemo(() => new Map(roster.map((agent) => [agent.principalId.toLowerCase(), agent])), [roster]);
  const memberById = useMemo(() => new Map(members.map((member) => [member.userId.toLowerCase(), member])), [members]);
  const [storedFilter, setStoredFilter] = useState<{
    readonly scopeKey: string;
    readonly filter: SidebarAgentsPeopleFilter;
  }>(() => ({ scopeKey: effectiveScopeKey, filter: DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER }));
  const scopedFilter =
    storedFilter.scopeKey === effectiveScopeKey
      ? storedFilter.filter
      : DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER;
  const visibleChannels = useMemo(
    () => channels.filter((channel) => !channel.archivedAt),
    [channels],
  );
  const visibleDestinations = useMemo(
    () =>
      hideInvitations
        ? DESTINATIONS.filter((destination) => destination.section !== "invitations")
        : DESTINATIONS,
    [hideInvitations],
  );

  // Picking a place on a phone closes the drawer so the place is visible.
  const go = (run: () => void) => () => {
    run();
    if (isMobile) setOpenMobile(false);
  };
  const reconnecting = connectionStatus === "reconnecting" || connectionStatus === "connecting";
  const offline = connectionStatus === "disconnected" || connectionStatus === "error" || connectionStatus === "auth_expired";

  const dmGroups = useMemo(
    () =>
      resolveSidebarDirectMessages({
        roster,
        members,
        viewerUserId,
        conversations,
        activeFeed,
        ...(agentStatusFor ? { agentStatusFor } : {}),
        ...(agentDetailFor ? { agentDetailFor } : {}),
      }),
    [roster, members, viewerUserId, conversations, activeFeed, agentStatusFor, agentDetailFor],
  );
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
  const normalizedDirectAgentId = directAgentId?.toLowerCase() ?? null;

  // ---- Row menus ----------------------------------------------------------------------------
  const report = (anchor: HTMLElement | null, title: string, type: "error" | "info" = "error") =>
    anchoredToastManager.add({ type, title, ...(anchor?.isConnected ? { positionerProps: { anchor } } : {}) });
  const failure = (error: unknown) => (error instanceof Error && error.message ? error.message : "That did not work.");
  /** Run a menu action whose refusal the person must hear about. */
  const attempt = (anchor: HTMLElement, run: () => Promise<void> | void) => {
    void Promise.resolve()
      .then(run)
      .catch((error: unknown) => report(anchor, failure(error)));
  };
  const copy = (anchor: HTMLElement, text: string, what: string) => {
    void copyTextToClipboard(text).then((copied) =>
      report(anchor, copied ? `Copied ${what}` : `Could not copy ${what}`, copied ? "info" : "error"),
    );
  };
  /** A row's menu handler, or nothing when the shell has no menu to show. */
  const menuFor = (items: readonly NavMenuItem[], run: (picked: NavMenuActionId, anchor: HTMLElement) => void) =>
    parts?.showMenu && items.length > 0
      ? (request: NavMenuRequest) => {
          const scope = effectiveScopeKey;
          void parts.showMenu!(items, { position: request.position, source: request.source })
            .then((picked) => {
              // A menu left open across an account or workspace switch answers for nothing.
              if (picked && scopeRef.current === scope) run(picked, request.anchor);
            })
            .catch(() => {});
        }
      : undefined;

  const openChannel = (channel: ChannelRecord) => {
    if (!selectFeedOwnsNavigation) actions.selectSection("channels");
    actions.selectFeed({ kind: "channel", channelId: channel.channelId });
  };
  const viewerRole = viewerUserId ? (members.find((member) => member.userId === viewerUserId)?.role ?? null) : null;
  const channelMenuFor = (channel: ChannelRecord) => {
    const starred = channel.starred === true;
    const items = channelMenu({
      isGeneral: channel.isGeneral,
      isPrivate: channel.isPrivate,
      starred,
      unreadCount: channel.unreadCount,
      // Promoted managers of a private channel are not listed here, so they are not offered it.
      canManage: canManageChannelForViewer({ channel, viewerUserId, viewerRole, roster, channelMembers: [] }),
      can: {
        star: Boolean(actions.setChannelStarred),
        markRead: Boolean(actions.markRead),
        rename: Boolean(actions.renameChannel),
        leave: Boolean(actions.leaveChannel),
        archive: Boolean(actions.archiveChannel),
      },
    });
    return menuFor(items, (picked, anchor) => {
      switch (picked) {
        case "open":
          return go(() => openChannel(channel))();
        case "star":
        case "unstar":
          return attempt(anchor, () => actions.setChannelStarred?.(channel.channelId, picked === "star"));
        case "mark-read":
          return attempt(anchor, () => actions.markRead?.([channel.conversationId]));
        case "rename":
          return setRenaming({
            key: `channel:${channel.channelId}:${Date.now()}`,
            title: `Rename #${channel.name}`,
            label: "Name",
            action: "Rename",
            initial: channel.name,
            onRename: async (name) => {
              await actions.renameChannel?.(channel.channelId, name);
            },
          });
        case "copy-name":
          return copy(anchor, channel.name, "name");
        case "copy-id":
          return copy(anchor, channel.channelId, "channel ID");
        case "leave":
          return setConfirming({
            key: `leave:${channel.channelId}:${Date.now()}`,
            title: `Leave #${channel.name}?`,
            detail: "You stop seeing this channel until someone adds you again.",
            action: "Leave channel",
            onConfirm: async () => {
              await actions.leaveChannel?.(channel.channelId);
            },
          });
        case "archive":
          return setConfirming({
            key: `archive:${channel.channelId}:${Date.now()}`,
            title: `Archive #${channel.name}?`,
            detail: "It closes for everyone in this workspace.",
            action: "Archive channel",
            onConfirm: async () => {
              await actions.archiveChannel?.(channel.channelId);
            },
          });
        default:
          return undefined;
      }
    });
  };

  const openDmItem = (item: SidebarDirectMessageItem) => {
    if (item.principalId && onOpenDirectAgent) return onOpenDirectAgent(item.principalId);
    if (item.conversationId) {
      if (!selectFeedOwnsNavigation) actions.selectSection("channels");
      return actions.selectFeed({ kind: "conversation", conversationId: item.conversationId });
    }
    if (item.userId && onOpenDirectPerson) onOpenDirectPerson(item.userId);
  };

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
    /** A seat on this workspace's roster, as opposed to a leftover conversation with a removed one. */
    const seat = item.kind === "agent" && item.principalId ? (rosterById.get(item.principalId.toLowerCase()) ?? null) : null;
    const hostLabel = detail?.hostLabel ?? fallbackHost?.label ?? null;
    const hostId = detail?.hostId ?? fallbackHost?.deviceId ?? null;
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
    const hostBound = isAgent && effectiveAgentKind === "thread" && Boolean(hostLabel);
    const HostGlyph = isLocalMac ? LaptopIcon : MonitorIcon;
    const sharedWorkspaceCount = detail?.sharedWorkspaceCount ?? 0;
    const modelLabel = detail?.modelLabel ?? item.model ?? null;
    const secondaryMeta = detail?.branchLabel ?? modelLabel ?? detail?.threadTitle ?? null;
    const provider =
      isAgent && detail?.providerKind
        ? { kind: detail.providerKind, label: detail.providerLabel ?? detail.providerKind }
        : null;
    const providerMark = provider && parts?.providerIcon ? parts.providerIcon(provider) : null;
    // The host needs the person: the row's status says so and the row opens where it is fixed.
    const statusAction = item.principalId ? (agentStatusActionFor?.(item.principalId) ?? null) : null;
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
        {providerMark || secondaryMeta ? (
          <span
            data-slot="sidebar-agent-meta"
            data-provider={provider?.kind}
            title={secondaryMeta ?? provider?.label}
            className="flex min-w-0 items-center gap-1 opacity-80"
          >
            {providerMark ? (
              <span data-slot="sidebar-agent-provider" className="flex shrink-0 items-center">
                {providerMark}
              </span>
            ) : null}
            {detail?.branchLabel ? <GitBranchIcon className="size-2.5 shrink-0 opacity-70" aria-hidden="true" /> : null}
            {secondaryMeta ? <MiddleTruncate value={secondaryMeta} /> : null}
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

    const canMarkRead = Boolean(actions.markRead);
    const markRead = (anchor: HTMLElement) => attempt(anchor, () => actions.markRead?.(item.unreadConversationIds));
    const filteredToHost =
      hostId !== null && effectiveFilter.runtimeFilter.kind === "host" && effectiveFilter.runtimeFilter.hostId === hostId;
    const onMenu = seat
      ? menuFor(
          agentMenu({
            unreadCount: item.unreadCount,
            hostBound,
            hostLabel,
            threadId: detail?.threadId ?? null,
            mayManage: mayManageAgent(seat, members, viewerUserId),
            filteredToHost,
            can: {
              openDm: Boolean(actions.openAgentDirectMessage),
              markRead: canMarkRead,
              rename: Boolean(actions.renameAgent),
              filterHost: hostId !== null && availableHosts.some((host) => host.id === hostId),
              settings: true,
              remove: Boolean(actions.removeAgent),
            },
          }),
          (picked, anchor) => {
            switch (picked) {
              case "open":
                return go(() => openDmItem(item))();
              case "open-dm":
                return go(() => actions.openAgentDirectMessage?.(seat.principalId))();
              case "mark-read":
                return markRead(anchor);
              case "rename":
                return setRenaming({
                  key: `agent:${seat.principalId}:${Date.now()}`,
                  title: `Rename ${seat.name}`,
                  label: "Name",
                  action: "Rename",
                  initial: seat.name,
                  maxLength: AGENT_NAME_MAX,
                  onRename: async (name) => {
                    await actions.renameAgent?.(seat.principalId, name);
                  },
                });
              case "filter-host":
                return hostId ? setRuntimeFilter(`host:${hostId}`) : undefined;
              case "copy-link": {
                const location = typeof window === "undefined" ? null : window.location;
                const link = navAgentLink(seat.principalId, location, import.meta.env.BASE_URL);
                return link ? copy(anchor, link, "agent link") : undefined;
              }
              case "copy-name":
                return copy(anchor, seat.name, "name");
              case "copy-id":
                return copy(anchor, seat.principalId, "agent ID");
              case "copy-thread-id":
                return detail?.threadId ? copy(anchor, detail.threadId, "thread ID") : undefined;
              case "settings":
                return go(() => actions.selectSection("roster"))();
              case "remove":
                return actions.removeAgent?.(seat.principalId, anchor);
              default:
                return undefined;
            }
          },
        )
      : item.entityKind === "person" && item.kind === "person"
        ? menuFor(
            personMenu({
              unreadCount: item.unreadCount,
              email: item.userId ? (memberById.get(item.userId.toLowerCase())?.email ?? null) : null,
              userId: item.userId,
              can: { markRead: canMarkRead },
            }),
            (picked, anchor) => {
              const email = item.userId ? (memberById.get(item.userId.toLowerCase())?.email ?? null) : null;
              switch (picked) {
                case "open":
                  return go(() => openDmItem(item))();
                case "mark-read":
                  return markRead(anchor);
                case "copy-email":
                  return email ? copy(anchor, email, "email") : undefined;
                case "copy-id":
                  return item.userId ? copy(anchor, item.userId, "user ID") : undefined;
                default:
                  return undefined;
              }
            },
          )
        : menuFor(groupMenu({ unreadCount: item.unreadCount, can: { markRead: canMarkRead } }), (picked, anchor) => {
            switch (picked) {
              case "open":
                return go(() => openDmItem(item))();
              case "mark-read":
                return markRead(anchor);
              case "copy-id":
                return item.conversationId ? copy(anchor, item.conversationId, "conversation ID") : undefined;
              default:
                return undefined;
            }
          });

    const card: NavAgentCard | null =
      seat && parts?.agentHoverCard
        ? {
            title: detail?.threadTitle ?? seat.name,
            hostLabel: hostBound ? hostLabel : null,
            isLocalMac,
            providerKind: provider?.kind ?? null,
            providerLabel: provider?.label ?? null,
            modelLabel,
            status: item.status,
          }
        : null;
    // A status that needs the person stays beside the unread count; a calm one yields to it.
    const showStatus = Boolean(item.status?.inlineLabel) && (item.unreadCount === 0 || item.status?.tone === "needs-you");

    return (
      <NavRow
        key={item.key}
        active={active}
        unread={item.unreadCount > 0}
        data-entity-kind={item.entityKind}
        data-agent-kind={isAgent ? effectiveAgentKind : undefined}
        data-agent-status={isAgent ? (item.status?.kind ?? undefined) : undefined}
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
          <>
            {showStatus ? <AgentStatusInline status={item.status} plain /> : null}
            <CountBadge count={item.unreadCount} label={`${item.unreadCount} unread`} />
          </>
        }
        {...(onMenu ? { onMenu } : {})}
        {...(card ? { wrap: (row: ReactElement) => parts!.agentHoverCard!(card, row) } : {})}
        onPointerEnter={
          item.conversationId
            ? () => actions.prefetchFeed?.({ kind: "conversation", conversationId: item.conversationId! })
            : undefined
        }
        onFocus={
          item.conversationId
            ? () => actions.prefetchFeed?.({ kind: "conversation", conversationId: item.conversationId! })
            : undefined
        }
        onClick={go(() => {
          if (statusAction && item.unreadCount === 0) return statusAction();
          openDmItem(item);
        })}
      >
        {item.title}
      </NavRow>
    );
  };

  const isAgentItem = (item: SidebarDirectMessageItem) => item.entityKind === "agent";
  const filteredItems = [...filteredDmGroups.unread, ...filteredDmGroups.other];
  const agentItems = filteredItems.filter(isAgentItem);
  const cloudAgentItems =
    excludedAgentPrincipalIds && excludedAgentPrincipalIds.size > 0
      ? agentItems.filter(
          (item) => !item.principalId || !excludedAgentPrincipalIds.has(item.principalId.toLowerCase()),
        )
      : agentItems;
  const peopleItems = filteredItems.filter((item) => !isAgentItem(item));
  const hideUpstreamThreads =
    effectiveFilter.runtimeFilter.kind === "mcp" || effectiveFilter.runtimeFilter.kind === "external";

  const destinationMenuFor = (key: string, open: () => void) => {
    // Only a destination with an address of its own can be linked to.
    const path = key in NAV_DESTINATION_PATHS ? NAV_DESTINATION_PATHS[key as NavDestinationKey] : null;
    return menuFor(destinationMenu({ canCopyLink: path !== null }), (picked, anchor) => {
      if (picked === "open") return go(open)();
      if (picked === "copy-link" && path !== null) {
        const location = typeof window === "undefined" ? null : window.location;
        copy(anchor, navDestinationLink(path, location, import.meta.env.BASE_URL), "link");
      }
    });
  };

  const headerNode = hideHeader ? null : (
    <header className="flex h-header shrink-0 items-center justify-between gap-2 border-hairline border-b pr-3 pl-4">
      <h1 data-workspace-title="" className="min-w-0 truncate font-semibold text-ink text-sm tracking-tight">{workspaceName}</h1>
      <Button tone="quiet" size="xs" aria-label="Search" onClick={actions.openPalette} className="shrink-0 gap-1.5 px-1.5">
        <SearchIcon />
        <Kbd>⌘K</Kbd>
      </Button>
    </header>
  );

  const destinationsAndChannels = (
    <>
      <NavSection>
        {visibleDestinations.map(({ section: target, label, icon: Icon }) => {
          const onMenu = destinationMenuFor(target, () => actions.selectSection(target));
          return (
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
              {...(onMenu ? { onMenu } : {})}
              onPointerEnter={() => actions.prefetchSection?.(target)}
              onFocus={() => actions.prefetchSection?.(target)}
              onClick={go(() => actions.selectSection(target))}
            >
              {label}
            </NavRow>
          );
        })}
        {extraNavItems?.map((item) => {
          const onMenu = destinationMenuFor(item.key, item.onSelect);
          return (
            <NavRow
              key={item.key}
              active={item.active}
              leading={item.icon}
              data-nav-destination={item.key}
              data-nav-attention={item.attention && item.attention.count > 0 ? item.attention.count : undefined}
              trailing={
                item.attention ? (
                  <CountBadge count={item.attention.count} tone="needs-you" label={item.attention.label} />
                ) : undefined
              }
              {...(onMenu ? { onMenu } : {})}
              onPointerEnter={
                item.key === "settings" ? () => actions.prefetchSection?.("settings") : undefined
              }
              onFocus={
                item.key === "settings" ? () => actions.prefetchSection?.("settings") : undefined
              }
              onClick={go(item.attention && item.attention.count > 0 && item.attention.onSelect ? item.attention.onSelect : item.onSelect)}
            >
              {item.label}
            </NavRow>
          );
        })}
      </NavSection>

      <NavSection
        title="Channels"
        action={
          <Button tone="quiet" size="xs" iconOnly data-create-channel-trigger="" aria-label="New channel" onClick={() => setCreatingIn(effectiveScopeKey)}>
            <PlusIcon />
          </Button>
        }
      >
        {visibleChannels.map((channel) => {
          const active =
            normalizedDirectAgentId === null &&
            section === "channels" &&
            activeFeed?.kind === "channel" &&
            activeFeed.channelId === channel.channelId;
          const Glyph = channel.isPrivate ? LockIcon : HashIcon;
          const onMenu = channelMenuFor(channel);
          return (
            <NavRow
              key={channel.channelId}
              active={active}
              unread={channel.unreadCount > 0}
              data-channel-id={channel.channelId}
              data-starred={channel.starred ? "" : undefined}
              leading={<Glyph className="size-3.5" />}
              trailing={
                <>
                  {channel.starred ? (
                    <StarIcon data-slot="channel-star" aria-label="Starred" className="size-3 shrink-0 fill-current text-ink-muted" />
                  ) : null}
                  <CountBadge count={channel.unreadCount} label={`${channel.unreadCount} unread`} />
                </>
              }
              {...(onMenu ? { onMenu } : {})}
              onPointerEnter={() => actions.prefetchFeed?.({ kind: "channel", channelId: channel.channelId })}
              onFocus={() => actions.prefetchFeed?.({ kind: "channel", channelId: channel.channelId })}
              onClick={go(() => openChannel(channel))}
            >
              {channel.name}
            </NavRow>
          );
        })}
      </NavSection>
    </>
  );

  const agentsActionControls = (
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
              aria-label="Add agent"
              data-agents-add-trigger=""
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
        </MenuPopup>
      </Menu>
    </div>
  );

  const agentsFilterBarNode = filterActive ? (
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
  ) : null;

  const peopleSectionNode = filterActive && peopleItems.length === 0 ? null : (
    <NavSection
      title="People"
      action={
        <Button
          tone="quiet"
          size="xs"
          iconOnly
          aria-label="Invite a person"
          data-people-invite-trigger=""
          onClick={go(() => {
            if (onInvitePerson) {
              onInvitePerson();
            } else {
              actions.selectSection("invitations");
            }
          })}
        >
          <UserPlusIcon />
        </Button>
      }
    >
      {peopleItems.map(renderDmRow)}
    </NavSection>
  );

  const footerLeftNode = (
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
  );

  const showFilterEmpty =
    filterActive && filteredDmGroups.total === 0 && (!hasUpstreamThreads || hideUpstreamThreads);

  const postludeNode = (
    <>
      {showFilterEmpty ? (
        <div
          data-slot="agents-people-filter-empty"
          className="flex items-center justify-between gap-2 px-4 py-2 text-ink-muted text-xs"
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
      ) : cloudAgentItems.length > 0 ? (
        <section data-slot="nav-cloud-agents" className="flex flex-col px-2">
          <SidebarMenu className="gap-px">{cloudAgentItems.map(renderDmRow)}</SidebarMenu>
        </section>
      ) : null}
      {peopleSectionNode}
    </>
  );

  return (
    <div data-slot="nav-column" className="flex min-w-0 flex-1 flex-col">
      {headerNode}

      {parts?.renderThreadSidebar ? (
        parts.renderThreadSidebar({
          header: null,
          prelude: destinationsAndChannels,
          agentsSectionHeader: (
            <header className="flex h-row-sm items-center justify-between pr-0.5 pl-2">
              <h2 className="font-medium text-ink-muted text-xs tracking-label">Agents</h2>
              {agentsActionControls}
            </header>
          ),
          agentsFilterBar: agentsFilterBarNode,
          postlude: postludeNode,
          footerLeft: footerLeftNode,
          footerRight: footerExtra,
          wrapScrollContent: (inner) => (
            <NavList label="Workspace" className="pb-3">
              {inner}
            </NavList>
          ),
          hasUpstreamThreads,
          hideUpstreamThreads,
        })
      ) : (
        <>
          <SidebarContent>
            <NavList label="Workspace" className="pb-3">
              {destinationsAndChannels}

              <NavSection title="Agents" action={agentsActionControls}>
                {agentsFilterBarNode}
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
                ) : (
                  cloudAgentItems.map(renderDmRow)
                )}
              </NavSection>

              {peopleSectionNode}
            </NavList>
          </SidebarContent>

          <SidebarFooter className="min-h-12 flex-row items-center justify-between gap-2 border-hairline border-t px-3 py-2">
            {footerLeftNode}
            {footerExtra ? <div className="flex shrink-0 items-center">{footerExtra}</div> : null}
          </SidebarFooter>
        </>
      )}

      <CreateChannelDialog key={effectiveScopeKey} agents={roster} open={creatingIn === effectiveScopeKey}
        onOpenChange={(open) => setCreatingIn(open ? effectiveScopeKey : null)}
        onCreate={async (name, ids) => {
          await actions.createChannel(name, ids);
          if (isMobile && scopeRef.current === effectiveScopeKey) setOpenMobile(false);
        }} />
      <NavRenameDialog request={activeRenaming} onClose={() => setRenaming(null)} />
      <NavConfirmDialog request={activeConfirming} onClose={() => setConfirming(null)} />
    </div>
  );
}
