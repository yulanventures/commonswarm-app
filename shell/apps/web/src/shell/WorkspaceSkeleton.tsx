import {
  BarChart3Icon,
  BookOpenIcon,
  BotIcon,
  CircleDotIcon,
  FolderIcon,
  HashIcon,
  PanelLeftIcon,
  SearchIcon,
  SettingsIcon,
} from "lucide-react";
import type { CSSProperties } from "react";
import type {
  ShellAccountRecord,
  WorkspaceSummary,
} from "../../../../packages/contracts/src/index.ts";
import { Avatar, Kbd } from "../kit/index.ts";
import { hasMacOSInset } from "./macos-inset.ts";
import { StageNotice } from "./AuthScreen.tsx";
import { SwarmMark } from "./swarm-mark.tsx";

const STATIC_NAV_DESTINATIONS = [
  { key: "todos", label: "Waiting on you", icon: CircleDotIcon },
  { key: "roster", label: "Agents", icon: BotIcon },
  { key: "brain", label: "Brain", icon: BookOpenIcon },
  { key: "files", label: "Files", icon: FolderIcon },
  { key: "usage", label: "Usage", icon: BarChart3Icon },
  { key: "settings", label: "Settings", icon: SettingsIcon },
] as const;

const CHANNEL_SKELETON_WIDTHS = ["w-24", "w-28", "w-20", "w-32"] as const;

const AGENT_SKELETON_ROWS = [
  { nameWidth: "w-24", metaWidth: "w-20" },
  { nameWidth: "w-28", metaWidth: "w-16" },
  { nameWidth: "w-20", metaWidth: "w-24" },
  { nameWidth: "w-24", metaWidth: "w-16" },
] as const;

const MESSAGE_SKELETON_ROWS = [
  { authorWidth: "w-24", line1: "w-[74%]", line2: "w-[48%]" },
  { authorWidth: "w-28", line1: "w-[62%]", line2: null },
  { authorWidth: "w-20", line1: "w-[82%]", line2: "w-[56%]" },
  { authorWidth: "w-24", line1: "w-[52%]", line2: null },
] as const;

export interface WorkspaceSkeletonFrameProps {
  readonly workspaces?: readonly WorkspaceSummary[];
  readonly activeWorkspaceId?: string | null;
  readonly account?: ShellAccountRecord | null;
  readonly onSelectWorkspace?: (workspaceId: string) => void;
  readonly notice?: {
    readonly title: string;
    readonly action?: { readonly label: string; readonly onSelect: () => void };
  };
}

export function StageFeedSkeleton() {
  return (
    <div
      data-slot="stage-feed-skeleton"
      aria-busy="true"
      aria-label="Loading conversation"
      className="flex min-h-0 flex-1 flex-col bg-ground"
    >
      <div className="min-h-0 flex-1 overflow-hidden px-4 py-5 md:px-pad-header">
        <div className="flex max-w-message-max flex-col gap-5">
          {MESSAGE_SKELETON_ROWS.map((row, index) => (
            <div key={index} className="flex items-start gap-3">
              <div className="cs-skeleton size-8 shrink-0 rounded-row" />
              <div className="flex min-w-0 flex-1 flex-col gap-2 pt-0.5">
                <div className="flex items-center gap-2">
                  <div className={`cs-skeleton h-3 rounded-sm ${row.authorWidth}`} />
                  <div className="cs-skeleton h-2.5 w-10 rounded-sm opacity-75" />
                </div>
                <div className={`cs-skeleton h-3.5 rounded-sm ${row.line1}`} />
                {row.line2 ? <div className={`cs-skeleton h-3.5 rounded-sm ${row.line2}`} /> : null}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Steady composer frame so real content streams in with zero layout jump. */}
      <div className="shrink-0 px-4 pt-2 pb-4 md:px-pad-header">
        <div className="flex h-[86px] max-w-message-max flex-col justify-between rounded-composer border border-control-border bg-raised px-3.5 py-3">
          <div className="cs-skeleton h-3.5 w-40 rounded-sm opacity-70" />
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <div className="cs-skeleton size-6 rounded-row opacity-70" />
              <div className="cs-skeleton size-6 rounded-row opacity-70" />
            </div>
            <div className="cs-skeleton size-7 rounded-row opacity-80" />
          </div>
        </div>
      </div>
    </div>
  );
}

/**
 * Instant CommonSwarm app frame rendered during initial bootstrap and workspace switches.
 * Matches AppShell pixel geometry (WorkspaceRail, macOS hiddenInset header, static navigation
 * destinations, skeleton lists, stage header, and composer frame) so nothing flashes blank.
 */
export function WorkspaceSkeletonFrame({
  workspaces = [],
  activeWorkspaceId = null,
  account = null,
  onSelectWorkspace,
  notice,
}: WorkspaceSkeletonFrameProps) {
  const macosInset = hasMacOSInset();
  const activeWorkspace = workspaces.find((workspace) => workspace.workspaceId === activeWorkspaceId) ?? null;
  const frameStyle = {
    ...(macosInset ? { "--workspace-controls-left": "78px" } : {}),
  } as CSSProperties;

  return (
    <div
      data-slot="workspace-skeleton-shell"
      data-app-shell=""
      aria-busy={notice ? undefined : "true"}
      aria-label={notice ? notice.title : "Loading workspace"}
      style={frameStyle}
      className="flex h-dvh min-h-0 w-full overflow-hidden bg-ground text-ink"
    >
      {/* Left sidebar matching AppShell's WorkspaceRail + NavColumn width. */}
      <aside
        aria-label="Navigation"
        className="hidden h-full w-sidebar shrink-0 flex-col border-hairline border-r bg-raised md:flex"
      >
        {macosInset ? (
          <header
            data-slot="desktop-sidebar-header"
            className="flex h-header shrink-0 items-center gap-2 border-hairline border-b pr-2.5"
          >
            <span className="flex size-6 shrink-0 items-center justify-center rounded-row text-ink-secondary" aria-hidden="true">
              <PanelLeftIcon className="size-4" />
            </span>
            {activeWorkspace ? (
              <h1
                data-workspace-title=""
                className="min-w-0 flex-1 truncate font-semibold text-ink text-sm tracking-tight"
              >
                {activeWorkspace.name}
              </h1>
            ) : (
              <div className="min-w-0 flex-1">
                <div className="cs-skeleton h-3.5 w-24 rounded-sm" />
              </div>
            )}
            <span className="flex size-6 shrink-0 items-center justify-center rounded-row text-ink-muted" aria-hidden="true">
              <SearchIcon className="size-3.5" />
            </span>
          </header>
        ) : null}

        <div className="flex min-h-0 flex-1">
          {/* WorkspaceRail column */}
          <div
            data-slot="workspace-rail"
            className="flex w-rail shrink-0 flex-col items-center border-hairline border-r bg-raised pt-2.5 pb-3"
          >
            <div className="flex flex-1 flex-col items-center gap-2">
              {workspaces.length > 0
                ? workspaces.map((workspace) => {
                    const selected = workspace.workspaceId === activeWorkspaceId;
                    return (
                      <button
                        key={workspace.workspaceId}
                        type="button"
                        disabled={!onSelectWorkspace}
                        onClick={() => onSelectWorkspace?.(workspace.workspaceId)}
                        title={workspace.name}
                        className={`relative flex size-9 items-center justify-center rounded-panel transition ${
                          selected ? "ring-1 ring-border-strong ring-offset-2 ring-offset-raised" : "opacity-80 hover:opacity-100"
                        }`}
                      >
                        <Avatar id={workspace.workspaceId} name={workspace.name} size="md" shape="tile" />
                      </button>
                    );
                  })
                : [0, 1, 2].map((index) => (
                    <div
                      key={index}
                      data-slot="workspace-rail-skeleton-tile"
                      className="cs-skeleton size-9 rounded-panel"
                    />
                  ))}
            </div>
            <div className="mt-auto flex flex-col items-center gap-2 pb-1">
              {account ? (
                <Avatar id={account.userId} name={account.label} size="sm" shape="round" />
              ) : (
                <div className="cs-skeleton size-7 rounded-full" />
              )}
            </div>
          </div>

          {/* NavColumn */}
          <div data-slot="nav-column" className="flex min-w-0 flex-1 flex-col bg-raised">
            {macosInset ? null : (
              <header className="flex h-header shrink-0 items-center justify-between gap-2 border-hairline border-b pr-3 pl-4">
                {activeWorkspace ? (
                  <h1
                    data-workspace-title=""
                    className="min-w-0 truncate font-semibold text-ink text-sm tracking-tight"
                  >
                    {activeWorkspace.name}
                  </h1>
                ) : (
                  <div className="cs-skeleton h-3.5 w-24 rounded-sm" />
                )}
                <span className="flex h-6 shrink-0 items-center gap-1.5 rounded-row px-1.5 text-ink-muted" aria-hidden="true">
                  <SearchIcon className="size-3.5" />
                  <Kbd>⌘K</Kbd>
                </span>
              </header>
            )}

            <div className="min-h-0 flex-1 overflow-hidden pb-3">
              {/* Instant static destinations */}
              <section data-slot="nav-section" className="flex flex-col px-2 pt-2">
                <div className="flex flex-col gap-px">
                  {STATIC_NAV_DESTINATIONS.map(({ key, label, icon: Icon }) => (
                    <div
                      key={key}
                      className="flex h-row-md items-center gap-2 rounded-row px-2 text-ink-secondary text-row"
                    >
                      <span className="flex size-[18px] shrink-0 items-center justify-center text-ink-muted">
                        <Icon className="size-4" aria-hidden="true" />
                      </span>
                      <span className="truncate">{label}</span>
                    </div>
                  ))}
                </div>
              </section>

              {/* Channels skeleton section */}
              <section data-slot="nav-section" className="flex flex-col px-2 pt-3">
                <header className="flex h-row-sm items-center justify-between pr-0.5 pl-2">
                  <h2 className="font-medium text-ink-muted text-xs tracking-label">Channels</h2>
                </header>
                <div data-slot="nav-channels-skeleton" className="flex flex-col gap-1 px-2 pt-1">
                  {CHANNEL_SKELETON_WIDTHS.map((width, index) => (
                    <div key={index} className="flex h-row-md items-center gap-2">
                      <HashIcon className="size-3.5 shrink-0 text-ink-muted opacity-40" aria-hidden="true" />
                      <div className={`cs-skeleton h-3 rounded-sm ${width}`} />
                    </div>
                  ))}
                </div>
              </section>

              {/* Agents and People skeleton section */}
              <section data-slot="nav-section" className="flex flex-col px-2 pt-3">
                <header className="flex h-row-sm items-center justify-between pr-0.5 pl-2">
                  <h2 className="font-medium text-ink-muted text-xs tracking-label">Agents and People</h2>
                </header>
                <div data-slot="nav-agents-skeleton" className="flex flex-col gap-1.5 px-2 pt-1">
                  {AGENT_SKELETON_ROWS.map((row, index) => (
                    <div key={index} className="flex items-center gap-2 py-1">
                      <div className="cs-skeleton size-5 shrink-0 rounded-sm" />
                      <div className="flex min-w-0 flex-1 flex-col gap-1">
                        <div className={`cs-skeleton h-3 rounded-sm ${row.nameWidth}`} />
                        <div className={`cs-skeleton h-2.5 rounded-sm opacity-75 ${row.metaWidth}`} />
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            </div>
            <footer className="flex min-h-12 shrink-0 items-center border-hairline border-t px-3 py-2">
              <span
                data-slot="sidebar-brand-mark"
                aria-hidden="true"
                className="inline-flex shrink-0 items-center justify-center text-ink-muted/70"
              >
                <SwarmMark monochrome className="size-4" />
              </span>
            </footer>
          </div>
        </div>
      </aside>

      {/* Main stage matching AppShell's SidebarInset geometry. */}
      <main className="flex min-h-0 min-w-0 flex-1 flex-col bg-ground">
        <header
          data-slot="stage-header"
          className="flex h-header shrink-0 items-center gap-2 border-hairline border-b px-3 md:px-pad-header"
        >
          {notice ? (
            <span className="font-semibold text-ink text-sm tracking-tight">
              {activeWorkspace?.name ?? "CommonSwarm"}
            </span>
          ) : (
            <>
              <HashIcon className="size-4 text-ink-muted opacity-40" aria-hidden="true" />
              <div className="cs-skeleton h-3.5 w-28 rounded-sm" />
            </>
          )}
        </header>

        {notice ? (
          <StageNotice title={notice.title} action={notice.action} />
        ) : (
          <StageFeedSkeleton />
        )}
      </main>
    </div>
  );
}
