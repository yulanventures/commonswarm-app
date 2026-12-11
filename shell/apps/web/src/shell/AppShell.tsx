import { HashIcon, LockIcon, SearchIcon } from "lucide-react";
import { useState, type CSSProperties, type ReactNode } from "react";
import {
  computeWaitingCount,
  workingAgentCount,
  type AgentStatusIndicator,
  type SidebarAgentRowDetail,
  type SidebarHostFilterOption,
  type WorkspaceControllerState,
  type WorkspaceOverview,
} from "../../../../packages/runtime/src/index.ts";
import {
  AgentStatusInline,
  Avatar,
  Button,
  Sidebar,
  SidebarInset,
  SidebarProvider,
  SidebarRail,
  SidebarTrigger,
  TooltipProvider,
  readStoredWidth,
  useSidebar,
} from "../kit/index.ts";
import { SECTION_TITLES, type ShellActions } from "./actions.ts";
import { hasMacOSInset } from "./macos-inset.ts";
import { NavColumn, type NavColumnProps } from "./NavColumn.tsx";
import { PhoneTabBar } from "./PhoneTabBar.tsx";
import { WorkspaceRail } from "./WorkspaceRail.tsx";

export interface AppShellProps {
  readonly state: WorkspaceControllerState;
  readonly actions: ShellActions;
  /** Invitations waiting for the signed-in person. */
  readonly invitationCount: number;
  /** Live owner engine requests mirrored into Waiting on you. */
  readonly extraWaitingCount?: number;
  /** Bound owner agent opened directly from AgentsView without an existing cloud DM row. */
  readonly directAgent?: { readonly principalId: string; readonly name: string } | null;
  /** Fresh, workspace-matched overview for live sections, or null when stale/off-section/failed. */
  readonly liveOverview?: WorkspaceOverview | null;
  /** Live agent status resolver for sidebar DM rows and DM stage header. */
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  /** Host computer location resolver for owned agents in sidebar DM rows. */
  readonly agentHostFor?: (principalId: string) => {
    readonly deviceId?: string | null;
    readonly label: string;
    readonly online: boolean;
    readonly presence?: { readonly kind: string; readonly label: string };
    readonly isLocalMac?: boolean;
  } | null;
  /** Rich per-agent metadata resolver for "Agents and People" rows. */
  readonly agentDetailFor?: (principalId: string) => SidebarAgentRowDetail | null;
  /** Returns a click handler jumping straight to an agent's active live thread, or null. */
  readonly agentStatusActionFor?: (principalId: string) => (() => void) | null;
  /** Opens (or creates) a direct conversation/thread with any active workspace agent. */
  readonly onOpenDirectAgent?: (principalId: string) => void;
  /** Opens (or creates) a direct conversation with a human workspace member. */
  readonly onOpenDirectPerson?: (userId: string) => void;
  /** Navigates directly to a specific live host sub-thread for an owned thread agent. */
  readonly onOpenAgentSubThread?: (deviceId: string, threadId: string) => void;
  /** Launches or connects a new agent into the active workspace. */
  readonly onAddNewAgent?: () => void;
  /** Opens the viewer's own existing agents from other workspaces to grant access here. */
  readonly onAddExistingAgent?: () => void;
  /** Opens the workspace person-invitation flow. */
  readonly onInvitePerson?: () => void;
  /** Prominent metadata chip shown right beside the stage title (e.g. owned agent host location). */
  readonly stageMeta?: ReactNode;
  /** Controls at the right end of the stage header. */
  readonly channelLead?: ReactNode;
  readonly headerActions?: ReactNode;
  /** A second pane to the right of the stage, for local execution. */
  readonly aside?: ReactNode;
  /** Hide the Invitations destination when the router does not expose it. */
  readonly hideInvitations?: boolean;
  /** Additional primary navigation items in the sidebar. */
  readonly extraNavItems?: NavColumnProps["extraNavItems"];
  /** The engine's own menu, provider mark and hover card for navigation rows. */
  readonly navParts?: NavColumnProps["parts"];
  /** Optional footer slot content (for example the desktop update pill). */
  readonly footerExtra?: ReactNode;
  /** When true, children supply their own SidebarInset (stock thread views and route modals). */
  readonly rawStage?: boolean;
  /** Controls whether the left sidebar renders (false only on full-bleed welcome flows). */
  readonly showSidebar?: boolean;
  /** Synchronous scope key (loginId, workspaceId, viewGeneration) fencing transient sidebar state. */
  readonly scopeKey?: string;
  /** Optional extra host machine filter choices (for example online hosts before DMs exist). */
  readonly hostFilterOptions?: readonly SidebarHostFilterOption[];
  /** Lowercase principal IDs already rendered by the mounted upstream thread sidebar. */
  readonly excludedAgentPrincipalIds?: ReadonlySet<string>;
  /** True when the mounted upstream thread sidebar has visible threads. */
  readonly hasUpstreamThreads?: boolean;
  /** When true, actions.selectFeed navigates directly to the channel or DM route. */
  readonly selectFeedOwnsNavigation?: boolean;
  readonly children: ReactNode;
}

/**
 * style.md sidebar width (rail plus navigation column). The upstream sidebar reads its width from
 * this custom property on its wrapper and rewrites it there while the user drags the resize handle,
 * so it has to start as an element style. (Never pass `data-slot` to an upstream primitive: the
 * primitives find each other by it, and overriding it on this wrapper silently disabled resizing.) React applies it through the CSS object model, which
 * `style-src 'self'` permits.
 */
const SHELL_GEOMETRY = {
  "--sidebar-width": "var(--cs-spacing-sidebar)",
  "--panel-animation-duration": "var(--cs-duration-dialog)",
} as CSSProperties;

const SIDEBAR_WIDTH_KEY = "commonswarm:shell:v1:sidebar-width";
const SIDEBAR_RESIZE = { minWidth: 296, maxWidth: 480, storageKey: SIDEBAR_WIDTH_KEY } as const;
const SIDEBAR_OPEN_KEY = "commonswarm:shell:v1:sidebar-open";

function placeTitle(
  state: WorkspaceControllerState,
  agentStatusFor?: (principalId: string) => AgentStatusIndicator | null,
  directAgent?: { readonly principalId: string; readonly name: string } | null,
): { readonly glyph: ReactNode; readonly title: string; readonly agentStatus: AgentStatusIndicator | null } {
  if (state.section !== "channels") return { glyph: null, title: SECTION_TITLES[state.section], agentStatus: null };
  if (directAgent) {
    const status = agentStatusFor?.(directAgent.principalId) ?? null;
    return {
      glyph: (
        <Avatar id={directAgent.principalId} name={directAgent.name} size="sm" shape="tile" status={status} cutout="ground" />
      ),
      title: directAgent.name,
      agentStatus: status,
    };
  }
  const feed = state.activeFeed;
  if (feed?.kind === "channel") {
    const channel = state.channels.find((c) => c.channelId === feed.channelId);
    const Glyph = channel?.isPrivate ? LockIcon : HashIcon;
    return { glyph: <Glyph className="size-4 text-ink-muted" aria-hidden="true" />, title: channel?.name ?? "channel", agentStatus: null };
  }
  if (feed?.kind === "conversation") {
    const conversation = state.conversations.find((c) => c.conversationId === feed.conversationId);
    const peerAgentId = conversation?.peerAgentId ?? null;
    const peerUserId = conversation?.peerUserId ?? null;
    const status = peerAgentId ? (agentStatusFor?.(peerAgentId) ?? null) : null;
    return {
      glyph: peerAgentId ? (
        <Avatar id={peerAgentId} name={conversation?.title ?? "Agent"} size="sm" shape="tile" status={status} cutout="ground" />
      ) : peerUserId ? (
        <Avatar id={peerUserId} name={conversation?.title ?? "Person"} size="sm" shape="round" cutout="ground" />
      ) : null,
      title: conversation?.title ?? "Direct message",
      agentStatus: status,
    };
  }
  return { glyph: null, title: SECTION_TITLES.channels, agentStatus: null };
}

function AppStageHeader(props: {
  readonly place: { readonly glyph: ReactNode; readonly title: string; readonly agentStatus: AgentStatusIndicator | null };
  readonly stageMeta?: ReactNode;
  readonly channelLead?: ReactNode;
  readonly headerActions?: ReactNode;
  readonly macosInset: boolean;
}) {
  const { place, stageMeta, channelLead, headerActions, macosInset } = props;
  const { open, isMobile } = useSidebar();
  const sidebarCollapsedOnDesktop = macosInset && !isMobile && !open;

  return (
    <header
      data-slot="stage-header"
      data-sidebar-collapsed={sidebarCollapsedOnDesktop ? "true" : undefined}
      className="flex h-header shrink-0 items-center gap-2 border-hairline border-b px-3 md:px-pad-header"
    >
      <SidebarTrigger
        className={sidebarCollapsedOnDesktop ? "-ml-1 text-ink-secondary" : "-ml-1 text-ink-secondary md:hidden"}
        aria-label="Open navigation"
      />
      {/* Focusable from code, so a page can move focus here when the control that had it is gone. */}
      <h2 tabIndex={-1} data-stage-title="" className="flex min-w-0 items-center gap-2 font-semibold text-ink text-lg tracking-tight md:text-sm">
        {place.glyph}
        <span className="truncate">{place.title}</span>
        <AgentStatusInline status={place.agentStatus} />
      </h2>
      {stageMeta}
      {channelLead}
      {headerActions ? (
        <div data-slot="stage-header-actions" className="ml-auto flex items-center gap-1.5">
          {headerActions}
        </div>
      ) : null}
    </header>
  );
}

/**
 * App frame: workspace rail and navigation column inside one upstream sidebar, then the stage.
 * The upstream sidebar supplies resize, collapse and the phone drawer; the rail, the channel
 * and direct-message lists and the phone tab bar are CommonSwarm's multiplayer layer.
 */
export function AppShell({ state, actions, invitationCount, extraWaitingCount = 0, directAgent = null, liveOverview = null, agentStatusFor, agentHostFor, agentDetailFor, agentStatusActionFor, scopeKey, hostFilterOptions, excludedAgentPrincipalIds, hasUpstreamThreads = false, onOpenDirectAgent, onOpenDirectPerson, onOpenAgentSubThread, onAddNewAgent, onAddExistingAgent, onInvitePerson, stageMeta, channelLead, headerActions, aside, hideInvitations = false, extraNavItems, navParts, footerExtra, rawStage = false, showSidebar = true, selectFeedOwnsNavigation = false, children }: AppShellProps) {
  const macosInset = hasMacOSInset();
  // Restore the width the person last dragged to; the upstream sidebar only writes it.
  const [geometry] = useState<CSSProperties>(() => {
    const stored = readStoredWidth(SIDEBAR_WIDTH_KEY, SIDEBAR_RESIZE);
    return {
      ...SHELL_GEOMETRY,
      ...(stored === null ? {} : { "--sidebar-width": `${stored}px` }),
      ...(macosInset ? { "--workspace-controls-left": "78px" } : {}),
    } as CSSProperties;
  });
  const account = state.activeAccount;
  if (!account) return null;

  const workspace = state.workspaces.find((w) => w.workspaceId === state.activeWorkspaceId) ?? null;
  const waitingCount =
    extraWaitingCount +
    computeWaitingCount({
      waitingAsksLoaded: state.waitingAsksLoaded,
      waitingAsksTotal: state.waitingAsksTotal,
      waitingAsksCount: state.waitingAsks.length,
      waitingTodosLoaded: state.waitingTodosLoaded,
      waitingTodosTotal: state.waitingTodosTotal,
      waitingTodosCount: state.waitingTodos.length,
      overview: state.overview,
      todos: state.todos,
      viewerUserId: account.userId,
    });
  const liveWorkingAgents = agentStatusFor
    ? state.roster.filter((agent) => agentStatusFor(agent.principalId)?.kind === "working").length
    : workingAgentCount(state.roster, liveOverview);
  const place = placeTitle(state, agentStatusFor, directAgent);

  return (
    <TooltipProvider>
      <SidebarProvider
        storageKey={SIDEBAR_OPEN_KEY}
        data-app-shell=""
        data-panel-animations="true"
        className="h-dvh min-h-0 overflow-hidden"
        style={geometry}
      >
        {showSidebar ? (
        <Sidebar
          aria-label="Navigation"
          data-app-sidebar=""
          collapsible="offcanvas"
          resizable={SIDEBAR_RESIZE}
        >
          {macosInset ? (
            <header
              data-slot="desktop-sidebar-header"
              className="flex h-header shrink-0 items-center gap-2 border-hairline border-b pr-2.5"
            >
              <SidebarTrigger className="size-6 shrink-0 text-ink-secondary" aria-label="Toggle sidebar" />
              <h1
                data-workspace-title=""
                className="min-w-0 flex-1 truncate font-semibold text-ink text-sm tracking-tight"
              >
                {workspace?.name ?? "CommonSwarm"}
              </h1>
              <Button
                tone="quiet"
                size="xs"
                iconOnly
                aria-label="Search"
                title="Search (⌘K)"
                onClick={actions.openPalette}
                className="shrink-0"
              >
                <SearchIcon />
              </Button>
            </header>
          ) : null}
          <div className="flex min-h-0 flex-1">
            <WorkspaceRail
              workspaces={state.workspaces}
              activeWorkspaceId={state.activeWorkspaceId}
              accounts={state.accounts}
              activeAccount={account}
              actions={actions}
            />
            <NavColumn
              scopeKey={scopeKey ?? JSON.stringify([account.loginId, state.activeWorkspaceId ?? null])}
              workspaceId={state.activeWorkspaceId}
              workspaceName={workspace?.name ?? "CommonSwarm"}
              hideHeader={macosInset}
              hideInvitations={hideInvitations}
              extraNavItems={extraNavItems}
              {...(navParts ? { parts: navParts } : {})}
              footerExtra={footerExtra}
              selectFeedOwnsNavigation={selectFeedOwnsNavigation}
              section={state.section}
              channels={state.channels}
              conversations={state.conversations}
              roster={state.roster}
              members={state.members}
              viewerUserId={account.userId}
              activeFeed={state.activeFeed}
              directAgentId={directAgent?.principalId ?? null}
              waitingCount={waitingCount}
              invitationCount={invitationCount}
              // A count is shown only while overview or Stage 2 live beacons are fresh.
              workingAgentCount={liveWorkingAgents}
              {...(agentStatusFor ? { agentStatusFor } : {})}
              {...(agentHostFor ? { agentHostFor } : {})}
              {...(agentDetailFor ? { agentDetailFor } : {})}
              {...(agentStatusActionFor ? { agentStatusActionFor } : {})}
              {...(hostFilterOptions ? { hostFilterOptions } : {})}
              {...(excludedAgentPrincipalIds ? { excludedAgentPrincipalIds } : {})}
              hasUpstreamThreads={hasUpstreamThreads}
              {...(onOpenDirectAgent ? { onOpenDirectAgent } : {})}
              {...(onOpenDirectPerson ? { onOpenDirectPerson } : {})}
              {...(onOpenAgentSubThread ? { onOpenAgentSubThread } : {})}
              {...(onAddNewAgent ? { onAddNewAgent } : {})}
              {...(onAddExistingAgent ? { onAddExistingAgent } : {})}
              {...(onInvitePerson ? { onInvitePerson } : {})}
              connectionStatus={state.connectionStatus}
              actions={actions}
            />
          </div>
          <SidebarRail />
        </Sidebar>
        ) : null}

        {rawStage ? (
          children
        ) : (
        <SidebarInset className="h-dvh min-h-0 min-w-0 flex-1 overflow-hidden">
          <AppStageHeader
            place={place}
            stageMeta={stageMeta}
            channelLead={channelLead}
            headerActions={headerActions}
            macosInset={macosInset}
          />

          <div className="relative flex min-h-0 min-w-0 flex-1 overflow-hidden">
            <div data-slot="stage-body" className="cs-legacy flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
              {state.error ? (
                <div role="alert" data-slot="stage-alert" className="border-approval-border border-b bg-needs-you-surface px-pad-header py-2 text-needs-you-ink text-row">
                  {state.error}
                </div>
              ) : null}
              {children}
            </div>
            {aside}
          </div>

          <PhoneTabBar section={state.section} waitingCount={waitingCount} onSelect={actions.selectSection} />
        </SidebarInset>
        )}
      </SidebarProvider>
    </TooltipProvider>
  );
}
