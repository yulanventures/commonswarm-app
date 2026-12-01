import { HashIcon, LockIcon } from "lucide-react";
import { useState, type CSSProperties, type ReactNode } from "react";
import { sectionKeepsOverviewLive, workingAgentCount, type WorkspaceControllerState } from "../../../../packages/runtime/src/index.ts";
import {
  Sidebar,
  SidebarInset,
  SidebarProvider,
  SidebarRail,
  SidebarTrigger,
  TooltipProvider,
  readStoredWidth,
} from "../kit/index.ts";
import { SECTION_TITLES, type ShellActions } from "./actions.ts";
import { NavColumn } from "./NavColumn.tsx";
import { PhoneTabBar } from "./PhoneTabBar.tsx";
import { WorkspaceRail } from "./WorkspaceRail.tsx";

export interface AppShellProps {
  readonly state: WorkspaceControllerState;
  readonly actions: ShellActions;
  /** Invitations waiting for the signed-in person. */
  readonly invitationCount: number;
  /** Controls at the right end of the stage header. */
  readonly headerActions?: ReactNode;
  /** A second pane to the right of the stage, for local execution. */
  readonly aside?: ReactNode;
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

function placeTitle(state: WorkspaceControllerState): { readonly glyph: ReactNode; readonly title: string } {
  if (state.section !== "channels") return { glyph: null, title: SECTION_TITLES[state.section] };
  const feed = state.activeFeed;
  if (feed?.kind === "channel") {
    const channel = state.channels.find((c) => c.channelId === feed.channelId);
    const Glyph = channel?.isPrivate ? LockIcon : HashIcon;
    return { glyph: <Glyph className="size-4 text-ink-muted" aria-hidden="true" />, title: channel?.name ?? "channel" };
  }
  if (feed?.kind === "conversation") {
    const conversation = state.conversations.find((c) => c.conversationId === feed.conversationId);
    return { glyph: null, title: conversation?.title ?? "Direct message" };
  }
  return { glyph: null, title: SECTION_TITLES.channels };
}

/**
 * App frame: workspace rail and navigation column inside one upstream sidebar, then the stage.
 * The upstream sidebar supplies resize, collapse and the phone drawer; the rail, the channel
 * and direct-message lists and the phone tab bar are CommonSwarm's multiplayer layer.
 */
export function AppShell({ state, actions, invitationCount, headerActions, aside, children }: AppShellProps) {
  // Restore the width the person last dragged to; the upstream sidebar only writes it.
  const [geometry] = useState<CSSProperties>(() => {
    const stored = readStoredWidth(SIDEBAR_WIDTH_KEY, SIDEBAR_RESIZE);
    return stored === null ? SHELL_GEOMETRY : ({ ...SHELL_GEOMETRY, "--sidebar-width": `${stored}px` } as CSSProperties);
  });
  const account = state.activeAccount;
  if (!account) return null;

  const workspace = state.workspaces.find((w) => w.workspaceId === state.activeWorkspaceId) ?? null;
  const waitingCount = state.todos.filter((t) => t.state === "open" && (t.kind === "approval" || t.offer !== null)).length;
  const place = placeTitle(state);

  return (
    <TooltipProvider>
      <SidebarProvider
        storageKey={SIDEBAR_OPEN_KEY}
        data-app-shell=""
        data-panel-animations="true"
        className="h-svh min-h-0"
        style={geometry}
      >
        <Sidebar
          aria-label="Navigation"
          collapsible="offcanvas"
          resizable={SIDEBAR_RESIZE}
        >
          <div className="flex min-h-0 flex-1">
            <WorkspaceRail
              workspaces={state.workspaces}
              activeWorkspaceId={state.activeWorkspaceId}
              accounts={state.accounts}
              activeAccount={account}
              actions={actions}
            />
            <NavColumn
              workspaceName={workspace?.name ?? "CommonSwarm"}
              section={state.section}
              channels={state.channels}
              conversations={state.conversations}
              activeFeed={state.activeFeed}
              waitingCount={waitingCount}
              invitationCount={invitationCount}
              // A count is shown only where it is kept fresh. Elsewhere the overview was read
              // when the workspace loaded and may be long out of date, so no number is shown.
              workingAgentCount={sectionKeepsOverviewLive(state.section) ? workingAgentCount(state.roster, state.overview) : 0}
              connectionStatus={state.connectionStatus}
              actions={actions}
            />
          </div>
          <SidebarRail />
        </Sidebar>

        <SidebarInset className="h-svh min-h-0">
          <header
            data-slot="stage-header"
            className="flex h-header shrink-0 items-center gap-2 border-hairline border-b px-3 md:px-pad-header"
          >
            <SidebarTrigger className="-ml-1 text-ink-secondary md:hidden" aria-label="Open navigation" />
            {/* Focusable from code, so a page can move focus here when the control that had it is gone. */}
            <h2 tabIndex={-1} data-stage-title="" className="flex min-w-0 items-center gap-1.5 font-semibold text-ink text-lg tracking-tight md:text-sm">
              {place.glyph}
              <span className="truncate">{place.title}</span>
            </h2>
            {headerActions ? <div className="ml-auto flex items-center gap-1.5">{headerActions}</div> : null}
          </header>

          <div className="flex min-h-0 flex-1">
            <div data-slot="stage-body" className="cs-legacy flex min-h-0 min-w-0 flex-1 flex-col">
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
      </SidebarProvider>
    </TooltipProvider>
  );
}
