import { BarChart3Icon, LaptopIcon, MonitorIcon, SettingsIcon } from "lucide-react";
import { useEffect, useLayoutEffect, useMemo, useState, useSyncExternalStore, type ComponentProps } from "react";
import { useLocation, useNavigate } from "@tanstack/react-router";
import { EnvironmentId, ThreadId } from "@stock/contracts";
import {
  CompanyLayout,
  useCompanyAuthError,
  useCompanyScopeKey,
  useCompanyWorkspace,
  useLocalSeatThreads,
  useStockRemoteDirectory,
  type LocalSeatThread,
} from "#company";
import type { AppSidebarLayout as StockLayout } from "~upstream/components/AppSidebarLayout";
import { dispatchCommandPalette } from "~/commandPaletteStore";
import { SidebarUpdatePill } from "~/components/sidebar/SidebarUpdatePill";
import { appAtomRegistry } from "~/rpc/atomRegistry";
import { environmentThreadShells } from "~/state/threads";
import type { ActiveFeedTarget, ShellWorkspaceSection } from "../../../../../packages/contracts/src/index.ts";
import { NavRow, NavSection, StatusPill } from "../../kit/index.ts";
import { AppShell } from "../../shell/AppShell.tsx";
import type { ShellActions } from "../../shell/actions.ts";
import {
  readStockEnvironment, releaseStockSeat, selectStockSeat, subscribeStockEnvironment,
} from "../lib/stock-ipc";
import { setStockDraftScope } from "../lib/stock-drafts";
import { observeRemoteStock, remoteStockEnvironments } from "../lib/stock-remote";

function useBoundThreads(environmentId: string | undefined) {
  const atom = environmentId ? environmentThreadShells.environmentThreadsAtom(EnvironmentId.make(environmentId)) : null;
  return useSyncExternalStore(
    (notify) => atom ? appAtomRegistry.subscribe(atom, notify) : () => {},
    () => atom ? appAtomRegistry.get(atom) : undefined,
  );
}

function DesktopUpdateControl() {
  return <ul className="m-0 flex list-none items-center p-0 empty:hidden"><SidebarUpdatePill /></ul>;
}

function routeSectionForPathname(pathname: string, fallback: ShellWorkspaceSection): ShellWorkspaceSection {
  if (pathname === "/company/todos") return "todos";
  if (pathname === "/company/roster") return "roster";
  if (pathname === "/company/brain") return "brain";
  if (pathname === "/company/files") return "files";
  if (pathname === "/company/channels" || pathname === "/company/dms") return "channels";
  if (pathname === "/settings" || pathname.startsWith("/settings/")) return "settings";
  return fallback;
}

function CompanyShellFrame(props: ComponentProps<typeof StockLayout>) {
  const { runtime, state } = useCompanyWorkspace();
  const setAuthError = useCompanyAuthError();
  const seats = useLocalSeatThreads();
  const navigate = useNavigate();
  const environmentId = useSyncExternalStore(subscribeStockEnvironment, readStockEnvironment);
  const threads = useBoundThreads(environmentId);
  const [selection, setSelection] = useState<LocalSeatThread>();
  const [failed, setFailed] = useState(false);
  const remote = useSyncExternalStore(observeRemoteStock, remoteStockEnvironments);
  const pathname = useLocation({ select: (location) => location.pathname });
  const [, routeEnvironment, routeThread] = pathname.split("/");
  const remoteMatch = remote.find((host) => host.id === routeEnvironment && host.threadId === routeThread);
  const matchingLocalThread = Boolean(environmentId && routeEnvironment === environmentId && routeThread);
  const matchingThread = matchingLocalThread || Boolean(remoteMatch);
  const isSettingsRoute = pathname === "/settings" || pathname.startsWith("/settings/");
  const isUsageRoute = pathname === "/usage";
  const showPage = pathname.startsWith("/company/") || isSettingsRoute || isUsageRoute || matchingThread;
  const draftScope = useCompanyScopeKey(remoteMatch?.id ?? environmentId);

  useStockRemoteDirectory();
  useEffect(() => () => releaseStockSeat(), []);
  useEffect(() => {
    if (!selection || !environmentId) return;
    void navigate({
      to: "/$environmentId/$threadId",
      params: { environmentId: EnvironmentId.make(environmentId), threadId: ThreadId.make(selection.threadId) },
    });
  }, [environmentId, navigate, selection]);
  useEffect(() => {
    if (!selection || seats.some((seat) => seat.seatId === selection.seatId && seat.threadId === selection.threadId)) return;
    setSelection(undefined);
    releaseStockSeat();
  }, [seats, selection]);
  useLayoutEffect(() => {
    setStockDraftScope(draftScope);
    return () => setStockDraftScope(undefined);
  }, [draftScope, remoteMatch?.marker]);
  useEffect(() => {
    if (!showPage) void navigate({ to: "/company/channels", replace: true });
  }, [navigate, showPage]);

  const clearStockSeatSelection = () => {
    setSelection(undefined);
    setFailed(false);
    releaseStockSeat();
  };

  const selectLocalSeat = (seat: LocalSeatThread | undefined) => {
    setSelection(seat);
    setFailed(false);
    releaseStockSeat();
    if (seat) void selectStockSeat(seat.seatId, seat.threadId).then((ok) => setFailed(!ok));
  };

  const selectRemoteHost = (hostId: string, threadId: string) => {
    clearStockSeatSelection();
    void navigate({
      to: "/$environmentId/$threadId",
      params: { environmentId: EnvironmentId.make(hostId), threadId: ThreadId.make(threadId) },
    });
  };

  const actions = useMemo<ShellActions>(() => ({
    selectWorkspace: (workspaceId: string) => {
      clearStockSeatSelection();
      void runtime.controller.selectWorkspace(workspaceId);
    },
    selectSection: (section: ShellWorkspaceSection) => {
      clearStockSeatSelection();
      if (section === "settings") {
        void navigate({ to: "/settings/workspace" });
        return;
      }
      const routeMap: Record<Exclude<ShellWorkspaceSection, "settings">, "/company/channels" | "/company/todos" | "/company/roster" | "/company/brain" | "/company/files"> = {
        channels: "/company/channels",
        todos: "/company/todos",
        roster: "/company/roster",
        brain: "/company/brain",
        files: "/company/files",
        invitations: "/company/roster",
      };
      void navigate({ to: routeMap[section] });
    },
    selectFeed: (target: ActiveFeedTarget) => {
      clearStockSeatSelection();
      void runtime.controller.selectFeed(target);
      void navigate({ to: target.kind === "conversation" ? "/company/dms" : "/company/channels" });
    },
    switchAccount: (loginId: string) => {
      clearStockSeatSelection();
      void runtime.accounts.switchAccount(loginId);
    },
    signOut: () => {
      const loginId = state.activeAccount?.loginId;
      if (!loginId) return;
      clearStockSeatSelection();
      void runtime.signOutAccount?.(loginId).catch((error: unknown) =>
        setAuthError(error instanceof Error ? error.message : String(error)),
      );
    },
    openPalette: () => {
      dispatchCommandPalette({ _tag: "SetOpen", open: true });
    },
    createChannel: async (name: string) => {
      const created = await runtime.controller.createChannel?.({ name });
      if (created) {
        clearStockSeatSelection();
        void runtime.controller.selectFeed({ kind: "channel", channelId: created.channelId });
        void navigate({ to: "/company/channels" });
      }
    },
    openWorkspaceSettings: (workspaceId: string) => {
      clearStockSeatSelection();
      if (workspaceId !== state.activeWorkspaceId) {
        void runtime.controller.selectWorkspace(workspaceId);
      }
      void navigate({ to: "/settings/workspace" });
    },
    openUsage: () => {
      void navigate({ to: "/usage" });
    },
    renameWorkspace: async (workspaceId: string, name: string, expectedLoginId?: string) => {
      await runtime.controller.renameWorkspace?.(workspaceId, name, expectedLoginId ? { expectedLoginId } : {});
    },
    archiveWorkspace: async (workspaceId: string, expectedLoginId?: string) => {
      await runtime.controller.archiveWorkspace?.(workspaceId, expectedLoginId ? { expectedLoginId } : {});
    },
  }), [navigate, runtime, setAuthError, state.activeAccount?.loginId, state.activeWorkspaceId]);

  const handleOpenDirectAgent = (principalId: string) => {
    clearStockSeatSelection();
    const existing = state.conversations.find((conversation) => conversation.peerAgentId === principalId);
    if (existing) {
      void runtime.controller.selectFeed({ kind: "conversation", conversationId: existing.conversationId });
      void navigate({ to: "/company/dms" });
      return;
    }
    if (runtime.controller.openAgentDirectMessage) {
      void runtime.controller.openAgentDirectMessage(principalId).then(() => {
        void navigate({ to: "/company/dms" });
      });
      return;
    }
    void navigate({ to: "/company/dms" });
  };

  const handleOpenDirectPerson = (userId: string) => {
    clearStockSeatSelection();
    const existing = state.conversations.find((conversation) => conversation.peerUserId === userId);
    if (existing) {
      void runtime.controller.selectFeed({ kind: "conversation", conversationId: existing.conversationId });
      void navigate({ to: "/company/dms" });
      return;
    }
    if (runtime.controller.openUserDirectMessage) {
      void runtime.controller.openUserDirectMessage(userId).then(() => {
        void navigate({ to: "/company/dms" });
      });
      return;
    }
    void navigate({ to: "/company/dms" });
  };

  const extraNavItems = useMemo(() => [
    {
      key: "usage",
      label: "Usage",
      active: isUsageRoute,
      icon: <BarChart3Icon className="size-4" />,
      onSelect: () => {
        void navigate({ to: "/usage" });
      },
    },
    {
      key: "settings",
      label: "Settings",
      active: isSettingsRoute,
      icon: <SettingsIcon className="size-4" />,
      onSelect: () => {
        void navigate({ to: "/settings/workspace" });
      },
    },
  ], [isSettingsRoute, isUsageRoute, navigate]);

  const stockThreadsSection = seats.length > 0 || remote.length > 0 || failed ? (
    <NavSection title="Agent threads">
      {seats.map((seat) => {
        const title = threads?.find((thread) => thread.id === seat.threadId)?.title ?? seat.label;
        const active = Boolean(
          matchingLocalThread && routeThread === seat.threadId && selection?.seatId === seat.seatId,
        );
        return (
          <NavRow
            key={`local:${seat.seatId}:${seat.threadId}`}
            active={active}
            leading={<LaptopIcon className="size-3.5" />}
            onClick={() => selectLocalSeat(seat)}
          >
            {title}
          </NavRow>
        );
      })}
      {remote.map((host) => {
        const active = Boolean(remoteMatch && remoteMatch.id === host.id);
        return (
          <NavRow
            key={`remote:${host.id}:${host.threadId}`}
            active={active}
            leading={<MonitorIcon className="size-3.5" />}
            trailing={
              host.presence === "connecting" ? (
                <StatusPill tone="idle" role="status">Connecting</StatusPill>
              ) : host.presence === "offline" ? (
                <StatusPill tone="needs-you" role="status">Offline</StatusPill>
              ) : null
            }
            onClick={() => selectRemoteHost(host.id, host.threadId)}
          >
            {host.label}
          </NavRow>
        );
      })}
      {failed ? (
        <div role="status" className="px-2 py-1 text-xs text-needs-you-ink">
          Local thread unavailable
        </div>
      ) : null}
    </NavSection>
  ) : null;

  const effectiveSection = routeSectionForPathname(pathname, state.section);
  const shellState = useMemo(
    () => (state.section === effectiveSection ? state : { ...state, section: effectiveSection }),
    [effectiveSection, state],
  );
  const liveOverview =
    state.failedReads.includes("overview") || state.overview?.workspaceId !== state.activeWorkspaceId
      ? null
      : state.overview;
  const rawStage = isSettingsRoute || isUsageRoute || matchingThread;
  const showSidebar = pathname !== "/welcome";
  const stageContent = showPage && (!remoteMatch || remoteMatch.presence === "connected") ? props.children : null;

  return (
    <AppShell
      state={shellState}
      actions={actions}
      invitationCount={0}
      liveOverview={liveOverview}
      hideInvitations
      extraNavItems={extraNavItems}
      stockThreadsSection={stockThreadsSection}
      footerExtra={<DesktopUpdateControl />}
      onOpenDirectAgent={handleOpenDirectAgent}
      onOpenDirectPerson={handleOpenDirectPerson}
      rawStage={rawStage}
      showSidebar={showSidebar}
      selectFeedOwnsNavigation
    >
      {stageContent}
    </AppShell>
  );
}

export function AppSidebarLayout(props: ComponentProps<typeof StockLayout>) {
  return (
    <CompanyLayout
      desktopLayout
      updateControl={<DesktopUpdateControl />}
    >
      <CompanyShellFrame {...props} />
    </CompanyLayout>
  );
}
