import { BarChart3Icon, LaptopIcon, MonitorIcon, SettingsIcon } from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useMemo, useState, useSyncExternalStore, type ComponentProps } from "react";
import { useLocation, useNavigate } from "@tanstack/react-router";
import { EnvironmentId, ThreadId } from "@stock/contracts";
import {
  CompanyLayout,
  CompanyShellActionsProvider,
  useCompanyAuthError,
  useCompanyContextScopeKey,
  useCompanyScopeKey,
  useCompanyWorkspace,
  useLocalSeatThreads,
  useStockRemoteDirectory,
  type CompanyShellDialogActions,
  type LocalSeatThread,
} from "#company";
import type { AppSidebarLayout as StockLayout } from "~upstream/components/AppSidebarLayout";
import { dispatchCommandPalette } from "~/commandPaletteStore";
import { SidebarUpdatePill } from "~/components/sidebar/SidebarUpdatePill";
import { appAtomRegistry } from "~/rpc/atomRegistry";
import { environmentThreadShells } from "~/state/threads";
import type { ActiveFeedTarget, ShellWorkspaceSection } from "../../../../../packages/contracts/src/index.ts";
import {
  agentStatusIndicator,
  type AgentStatusIndicator,
  type HostBindingStatusInput,
  type SidebarAgentRowDetail,
  type SidebarHostFilterOption,
} from "../../../../../packages/runtime/src/index.ts";
import { AddAgentDialog } from "../../agents/AddAgentDialog.tsx";
import { LocalHostSetupDialog } from "../../agents/LocalHostSetupDialog.tsx";
import { NewNativeAgentDialog } from "../../agents/NewNativeAgentDialog.tsx";
import {
  detectDesktopOnboardingBridge,
  type DesktopLocalHostStatusSnapshot,
  type LaunchNativeAgentResult,
} from "../../agents/desktop-onboarding.ts";
import { InvitePersonDialog } from "../../invitations/InvitePersonDialog.tsx";
import { Button, NavRow, NavSection, StatusPill } from "../../kit/index.ts";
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

const NON_THREAD_ROUTE_PREFIXES = new Set(["company", "settings", "projects", "draft", "threads", "linked"]);

function decodeThreadRoutePathname(pathname: string): {
  readonly environmentId?: string;
  readonly threadId?: string;
} {
  const parts = pathname.replace(/\/$/, "").split("/");
  if (parts.length !== 3 || parts[0] !== "" || !parts[1] || !parts[2]) return {};
  if (NON_THREAD_ROUTE_PREFIXES.has(parts[1])) return {};
  try {
    const environmentId = decodeURIComponent(parts[1]);
    const threadId = decodeURIComponent(parts[2]);
    if (!environmentId || !threadId || /[\0/\\]/.test(environmentId) || /[\0/\\]/.test(threadId)) {
      return {};
    }
    return { environmentId, threadId };
  } catch {
    return {};
  }
}

function CompanyShellFrame(props: ComponentProps<typeof StockLayout>) {
  const { runtime, state } = useCompanyWorkspace();
  const setAuthError = useCompanyAuthError();
  const [directoryRefreshVersion, setDirectoryRefreshVersion] = useState(0);
  const [pendingLaunchedSeat, setPendingLaunchedSeat] = useState<{
    readonly scopeKey: string;
    readonly seat: LocalSeatThread;
  } | null>(null);
  const fetchedSeats = useLocalSeatThreads(directoryRefreshVersion);
  const navigate = useNavigate();
  const environmentId = useSyncExternalStore(subscribeStockEnvironment, readStockEnvironment);
  const threads = useBoundThreads(environmentId);
  const [selection, setSelection] = useState<LocalSeatThread>();
  const [failed, setFailed] = useState(false);
  const remote = useSyncExternalStore(observeRemoteStock, remoteStockEnvironments);
  const pathname = useLocation({ select: (location) => location.pathname });
  const { environmentId: routeEnvironment, threadId: routeThread } = useMemo(
    () => decodeThreadRoutePathname(pathname),
    [pathname],
  );
  const remoteMatch = remote.find((host) => host.id === routeEnvironment && host.threadId === routeThread);
  const matchingLocalThread = Boolean(environmentId && routeEnvironment === environmentId && routeThread);
  const matchingThread = matchingLocalThread || Boolean(remoteMatch);
  const isSettingsRoute = pathname === "/settings" || pathname.startsWith("/settings/");
  const isUsageRoute = pathname === "/usage";
  const showPage = pathname.startsWith("/company/") || isSettingsRoute || isUsageRoute || matchingThread;
  const draftScope = useCompanyScopeKey(remoteMatch?.id ?? environmentId);
  const contextScopeKey = useCompanyContextScopeKey();
  const hostDirectory = useStockRemoteDirectory(directoryRefreshVersion);
  const desktopBridge = useMemo(() => detectDesktopOnboardingBridge(), []);
  const [localHostStatus, setLocalHostStatus] = useState<DesktopLocalHostStatusSnapshot | null>(null);

  // Synchronously fence dialog states by (loginId, workspaceId, viewGeneration).
  const [dialogState, setDialogState] = useState<{
    readonly scopeKey: string;
    readonly addAgentMode: "all" | "existing" | null;
    readonly newNativeAgentOpen: boolean;
    readonly localHostSetupOpen: boolean;
    readonly openNewAgentAfterSetup: boolean;
    readonly invitePersonOpen: boolean;
  }>({
    scopeKey: contextScopeKey,
    addAgentMode: null,
    newNativeAgentOpen: false,
    localHostSetupOpen: false,
    openNewAgentAfterSetup: false,
    invitePersonOpen: false,
  });
  const activeDialogs = dialogState.scopeKey === contextScopeKey
    ? dialogState
    : {
        scopeKey: contextScopeKey,
        addAgentMode: null,
        newNativeAgentOpen: false,
        localHostSetupOpen: false,
        openNewAgentAfterSetup: false,
        invitePersonOpen: false,
      };

  const seats = useMemo<readonly LocalSeatThread[]>(() => {
    if (!pendingLaunchedSeat || pendingLaunchedSeat.scopeKey !== contextScopeKey) {
      return fetchedSeats;
    }
    const alreadyPresent = fetchedSeats.some(
      (seat) =>
        seat.seatId === pendingLaunchedSeat.seat.seatId &&
        seat.threadId === pendingLaunchedSeat.seat.threadId,
    );
    return alreadyPresent ? fetchedSeats : [...fetchedSeats, pendingLaunchedSeat.seat];
  }, [contextScopeKey, fetchedSeats, pendingLaunchedSeat]);

  useEffect(() => {
    if (!desktopBridge) {
      setLocalHostStatus(null);
      return;
    }
    const pinned = runtime.accounts.pinContext();
    let active = true;
    const context = pinned
      ? { loginId: pinned.loginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration }
      : undefined;
    void desktopBridge
      .getLocalHostStatus(context ? { context } : undefined)
      .then((res) => {
        if (active && res.ok) setLocalHostStatus(res.data);
      })
      .catch(() => {});
    const unsubscribe = desktopBridge.onLocalHostStatusChanged((status) => {
      if (active) setLocalHostStatus(status);
    });
    return () => {
      active = false;
      unsubscribe();
    };
  }, [desktopBridge, runtime, contextScopeKey]);

  useEffect(() => {
    if (
      pendingLaunchedSeat &&
      pendingLaunchedSeat.scopeKey === contextScopeKey &&
      fetchedSeats.some(
        (seat) =>
          seat.seatId === pendingLaunchedSeat.seat.seatId &&
          seat.threadId === pendingLaunchedSeat.seat.threadId,
      )
    ) {
      setPendingLaunchedSeat(null);
    }
  }, [contextScopeKey, fetchedSeats, pendingLaunchedSeat]);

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

  const clearStockSeatSelection = useCallback(() => {
    setSelection(undefined);
    setFailed(false);
    releaseStockSeat();
  }, []);

  const selectLocalSeat = useCallback((seat: LocalSeatThread | undefined) => {
    setSelection(seat);
    setFailed(false);
    releaseStockSeat();
    if (seat) void selectStockSeat(seat.seatId, seat.threadId).then((ok) => setFailed(!ok));
  }, []);

  const selectRemoteHost = useCallback((hostId: string, threadId: string) => {
    clearStockSeatSelection();
    void navigate({
      to: "/$environmentId/$threadId",
      params: { environmentId: EnvironmentId.make(hostId), threadId: ThreadId.make(threadId) },
    });
  }, [clearStockSeatSelection, navigate]);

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

  const openHostsSettings = useCallback(() => {
    setSelection(undefined);
    setFailed(false);
    releaseStockSeat();
    void navigate({ to: "/settings/hosts" });
  }, [navigate]);

  const rosterByPrincipalId = useMemo(
    () => new Map(state.roster.map((seat) => [seat.principalId.toLowerCase(), seat])),
    [state.roster],
  );

  const localSeatByPrincipalId = useMemo(
    () => new Map(seats.map((seat) => [seat.seatId.toLowerCase(), seat])),
    [seats],
  );

  const liveOverview =
    state.failedReads.includes("overview") || state.overview?.workspaceId !== state.activeWorkspaceId
      ? null
      : state.overview;

  const resolveHostPresenceForPrincipal = useCallback(
    (principalId: string) => {
      const key = principalId.toLowerCase();
      const directoryEntry = hostDirectory.bindingsByPrincipalId.get(key);
      if (directoryEntry) {
        const { host } = directoryEntry;
        if (host.isLocalMac) {
          return {
            deviceId: host.deviceId,
            label: host.label,
            isLocalMac: true,
            paired: true,
            online: host.online,
            presenceKind: host.online ? ("online" as const) : ("offline" as const),
            presenceLabel: host.online ? "Online" : "Offline",
          };
        }
        if (!host.paired) {
          return {
            deviceId: host.deviceId,
            label: host.label,
            isLocalMac: false,
            paired: false,
            online: false,
            presenceKind: "not_paired" as const,
            presenceLabel: "Pair host",
          };
        }
        const remoteEntry =
          remote.find((entry) => entry.hostId === host.deviceId && entry.seatId.toLowerCase() === key) ??
          remote.find((entry) => entry.hostId === host.deviceId);
        if (remoteEntry?.presence === "connected") {
          return {
            deviceId: host.deviceId,
            label: host.label,
            isLocalMac: false,
            paired: true,
            online: true,
            presenceKind: "online" as const,
            presenceLabel: "Online",
          };
        }
        if (remoteEntry?.presence === "connecting") {
          return {
            deviceId: host.deviceId,
            label: host.label,
            isLocalMac: false,
            paired: true,
            online: false,
            presenceKind: "connecting" as const,
            presenceLabel: "Connecting",
          };
        }
        if (remoteEntry?.presence === "offline") {
          return {
            deviceId: host.deviceId,
            label: host.label,
            isLocalMac: false,
            paired: true,
            online: false,
            presenceKind: "offline" as const,
            presenceLabel: "Offline",
          };
        }
        return {
          deviceId: host.deviceId,
          label: host.label,
          isLocalMac: false,
          paired: true,
          online: host.online,
          presenceKind: host.online ? ("online" as const) : ("offline" as const),
          presenceLabel: host.online ? "Online" : "Offline",
        };
      }
      if (localSeatByPrincipalId.has(key)) {
        return {
          deviceId: "local",
          label: "This Mac",
          isLocalMac: true,
          paired: true,
          online: true,
          presenceKind: "online" as const,
          presenceLabel: "Online",
        };
      }
      return null;
    },
    [hostDirectory.bindingsByPrincipalId, localSeatByPrincipalId, remote],
  );

  const agentHostFor = useCallback(
    (principalId: string) => {
      const resolved = resolveHostPresenceForPrincipal(principalId);
      if (!resolved) return null;
      return {
        deviceId: resolved.deviceId,
        label: resolved.label,
        online: resolved.online,
        presence: { kind: resolved.presenceKind, label: resolved.presenceLabel },
        isLocalMac: resolved.isLocalMac,
      };
    },
    [resolveHostPresenceForPrincipal],
  );

  const agentDetailFor = useCallback(
    (principalId: string): SidebarAgentRowDetail | null => {
      const resolved = resolveHostPresenceForPrincipal(principalId);
      if (!resolved) return null;
      const seat = rosterByPrincipalId.get(principalId.toLowerCase());
      return {
        agentKind: "thread",
        hostId: resolved.deviceId,
        hostLabel: resolved.label,
        hostOnline: resolved.online,
        hostPresenceKind: resolved.presenceKind,
        hostPresenceLabel: resolved.presenceLabel,
        isLocalMac: resolved.isLocalMac,
        modelLabel: seat?.model ?? null,
      };
    },
    [resolveHostPresenceForPrincipal, rosterByPrincipalId],
  );

  const agentStatusFor = useCallback(
    (principalId: string): AgentStatusIndicator | null => {
      const resolved = resolveHostPresenceForPrincipal(principalId);
      const hostBinding: HostBindingStatusInput | null = resolved
        ? {
            state:
              resolved.presenceKind === "not_paired"
                ? "not_paired"
                : resolved.presenceKind === "connecting"
                  ? "checking"
                  : resolved.online
                    ? "online"
                    : "offline",
            hostLabel: resolved.label,
          }
        : null;
      const indicator = agentStatusIndicator(liveOverview, principalId, Date.now(), {}, undefined, null, undefined, hostBinding);
      if (indicator) return indicator;
      if (resolved?.presenceKind === "not_paired") {
        return {
          kind: "not_listening",
          tone: "offline",
          shape: "ring",
          pulse: false,
          attention: false,
          inlineLabel: null,
          detail: `${resolved.label} is not paired`,
          action: "pair",
        };
      }
      return null;
    },
    [liveOverview, resolveHostPresenceForPrincipal],
  );

  const agentStatusActionFor = useCallback(
    (principalId: string): (() => void) | null => {
      const resolved = resolveHostPresenceForPrincipal(principalId);
      if (resolved?.presenceKind === "not_paired") {
        return openHostsSettings;
      }
      return null;
    },
    [openHostsSettings, resolveHostPresenceForPrincipal],
  );

  const hostFilterOptions = useMemo<readonly SidebarHostFilterOption[]>(
    () =>
      hostDirectory.hosts
        .filter((host) => host.bindings.length > 0 || host.online)
        .map((host) => ({ id: host.deviceId, label: host.label, isLocalMac: host.isLocalMac })),
    [hostDirectory.hosts],
  );

  const unpairedHosts = useMemo(
    () => hostDirectory.hosts.filter((host) => !host.isLocalMac && !host.paired && (host.online || host.bindings.length > 0)),
    [hostDirectory.hosts],
  );

  const activeDmPeerAgentId =
    state.activeFeed?.kind === "conversation"
      ? (state.conversations.find((conversation) => conversation.conversationId === state.activeFeed?.conversationId)?.peerAgentId ?? null)
      : null;
  const activeDmUnpairedHost = activeDmPeerAgentId ? resolveHostPresenceForPrincipal(activeDmPeerAgentId) : null;
  const stageMeta =
    activeDmUnpairedHost?.presenceKind === "not_paired" ? (
      <Button
        tone="quiet"
        size="xs"
        data-stage-pair-host=""
        onClick={openHostsSettings}
        className="text-needs-you-ink"
      >
        Pair {activeDmUnpairedHost.label}
      </Button>
    ) : undefined;

  const stockThreadsSection = seats.length > 0 || remote.length > 0 || unpairedHosts.length > 0 || failed ? (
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
        const seatName = rosterByPrincipalId.get(host.seatId.toLowerCase())?.name ?? null;
        const rowTitle = seatName ?? host.label;
        const active = Boolean(remoteMatch && remoteMatch.id === host.id && remoteMatch.threadId === host.threadId);
        return (
          <NavRow
            key={`remote:${host.id}:${host.threadId}`}
            active={active}
            data-slot="remote-thread-row"
            data-remote-host-id={host.hostId}
            data-remote-seat-id={host.seatId}
            leading={<MonitorIcon className="size-3.5" />}
            subtitle={
              seatName ? (
                <span className="truncate text-[11px] font-normal text-ink-muted">{host.label}</span>
              ) : undefined
            }
            trailing={
              host.presence === "connecting" ? (
                <StatusPill tone="idle" role="status">Connecting</StatusPill>
              ) : host.presence === "offline" ? (
                <StatusPill tone="needs-you" role="status">Offline</StatusPill>
              ) : null
            }
            onClick={() => selectRemoteHost(host.id, host.threadId)}
          >
            {rowTitle}
          </NavRow>
        );
      })}
      {unpairedHosts.map((host) => {
        const boundNames = host.bindings
          .map((binding) => rosterByPrincipalId.get(binding.principalId.toLowerCase())?.name)
          .filter((name): name is string => Boolean(name));
        const subtitleText = boundNames.length > 0
          ? boundNames.join(", ")
          : host.online
            ? "Online"
            : "Offline";
        return (
          <NavRow
            key={`unpaired:${host.deviceId}`}
            data-slot="unpaired-host-row"
            data-device-id={host.deviceId}
            leading={<MonitorIcon className="size-3.5" />}
            subtitle={<span className="truncate text-[11px] font-normal text-ink-muted">{subtitleText}</span>}
            trailing={<StatusPill tone="needs-you">Pair</StatusPill>}
            onClick={openHostsSettings}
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

  const handleOpenDirectAgent = useCallback(
    (principalId: string) => {
      const key = principalId.toLowerCase();
      const localSeat = localSeatByPrincipalId.get(key);
      if (localSeat) {
        selectLocalSeat(localSeat);
        return;
      }
      const remoteEntry = remote.find((entry) => entry.seatId.toLowerCase() === key);
      if (remoteEntry) {
        selectRemoteHost(remoteEntry.id, remoteEntry.threadId);
        return;
      }
      const resolvedHost = resolveHostPresenceForPrincipal(principalId);
      if (resolvedHost?.presenceKind === "not_paired") {
        openHostsSettings();
        return;
      }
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
    },
    [
      clearStockSeatSelection,
      localSeatByPrincipalId,
      navigate,
      openHostsSettings,
      remote,
      resolveHostPresenceForPrincipal,
      runtime,
      selectLocalSeat,
      selectRemoteHost,
      state.conversations,
    ],
  );

  const openNewAgentDialog = useCallback(() => {
    if (desktopBridge) {
      const needsLocalSetup = Boolean(
        localHostStatus?.mode === "embedded" &&
          localHostStatus.engineBundled &&
          localHostStatus.state !== "running",
      );
      if (needsLocalSetup) {
        setDialogState({
          scopeKey: contextScopeKey,
          addAgentMode: null,
          newNativeAgentOpen: false,
          localHostSetupOpen: true,
          openNewAgentAfterSetup: true,
          invitePersonOpen: false,
        });
        return;
      }
      setDialogState({
        scopeKey: contextScopeKey,
        addAgentMode: null,
        newNativeAgentOpen: true,
        localHostSetupOpen: false,
        openNewAgentAfterSetup: false,
        invitePersonOpen: false,
      });
      return;
    }
    setDialogState({
      scopeKey: contextScopeKey,
      addAgentMode: "all",
      newNativeAgentOpen: false,
      localHostSetupOpen: false,
      openNewAgentAfterSetup: false,
      invitePersonOpen: false,
    });
  }, [contextScopeKey, desktopBridge, localHostStatus]);

  const openExistingAgentDialog = useCallback(() => {
    setDialogState({
      scopeKey: contextScopeKey,
      addAgentMode: "existing",
      newNativeAgentOpen: false,
      localHostSetupOpen: false,
      openNewAgentAfterSetup: false,
      invitePersonOpen: false,
    });
  }, [contextScopeKey]);

  const openInvitePersonDialog = useCallback(() => {
    setDialogState({
      scopeKey: contextScopeKey,
      addAgentMode: null,
      newNativeAgentOpen: false,
      localHostSetupOpen: false,
      openNewAgentAfterSetup: false,
      invitePersonOpen: true,
    });
  }, [contextScopeKey]);

  const handleNativeAgentLaunched = useCallback(
    async (launched: LaunchNativeAgentResult) => {
      setDirectoryRefreshVersion((v) => v + 1);
      if (launched.engineThreadId) {
        const nextSeat: LocalSeatThread = {
          seatId: launched.principalId,
          threadId: launched.engineThreadId,
          label: launched.name,
        };
        setPendingLaunchedSeat({ scopeKey: contextScopeKey, seat: nextSeat });
        selectLocalSeat(nextSeat);
      }
      await runtime.controller.refreshPeople().catch(() => {});
    },
    [contextScopeKey, runtime, selectLocalSeat],
  );

  const shellDialogActions = useMemo<CompanyShellDialogActions>(
    () => ({
      openNewAgent: openNewAgentDialog,
      openExistingAgent: openExistingAgentDialog,
      openInvitePerson: openInvitePersonDialog,
      openDirectAgent: handleOpenDirectAgent,
    }),
    [handleOpenDirectAgent, openExistingAgentDialog, openInvitePersonDialog, openNewAgentDialog],
  );

  const activeNativeDirectAgent = useMemo(() => {
    if (matchingLocalThread && selection) {
      const seat = rosterByPrincipalId.get(selection.seatId.toLowerCase());
      return { principalId: selection.seatId, name: seat?.name ?? selection.label };
    }
    if (remoteMatch) {
      const seat = rosterByPrincipalId.get(remoteMatch.seatId.toLowerCase());
      return { principalId: remoteMatch.seatId, name: seat?.name ?? remoteMatch.label };
    }
    return null;
  }, [matchingLocalThread, remoteMatch, rosterByPrincipalId, selection]);

  const activeWorkspaceName =
    state.workspaces.find((workspace) => workspace.workspaceId === state.activeWorkspaceId)?.name ?? null;
  const activeAgentNames = useMemo(() => state.roster.map((seat) => seat.name), [state.roster]);

  const effectiveSection = routeSectionForPathname(pathname, state.section);
  const shellState = useMemo(
    () => (state.section === effectiveSection ? state : { ...state, section: effectiveSection }),
    [effectiveSection, state],
  );
  const rawStage = isSettingsRoute || isUsageRoute || matchingThread;
  const showSidebar = pathname !== "/welcome";
  const stageContent = showPage && (!remoteMatch || remoteMatch.presence === "connected") ? props.children : null;

  return (
    <CompanyShellActionsProvider value={shellDialogActions}>
      <AppShell
        state={shellState}
        actions={actions}
        invitationCount={0}
        directAgent={activeNativeDirectAgent}
        liveOverview={liveOverview}
        scopeKey={contextScopeKey}
        agentStatusFor={agentStatusFor}
        agentHostFor={agentHostFor}
        agentDetailFor={agentDetailFor}
        agentStatusActionFor={agentStatusActionFor}
        hostFilterOptions={hostFilterOptions}
        stageMeta={stageMeta}
        hideInvitations
        extraNavItems={extraNavItems}
        stockThreadsSection={stockThreadsSection}
        footerExtra={<DesktopUpdateControl />}
        onOpenDirectAgent={handleOpenDirectAgent}
        onOpenDirectPerson={handleOpenDirectPerson}
        onAddNewAgent={openNewAgentDialog}
        onAddExistingAgent={openExistingAgentDialog}
        onInvitePerson={openInvitePersonDialog}
        rawStage={rawStage}
        showSidebar={showSidebar}
        selectFeedOwnsNavigation
      >
        {stageContent}
      </AppShell>

      {desktopBridge ? (
        <>
          <LocalHostSetupDialog
            open={activeDialogs.localHostSetupOpen}
            status={localHostStatus}
            bridge={desktopBridge}
            apiUrl={runtime.config.apiUrl}
            pinActiveContext={() => runtime.accounts.pinContext()}
            controlKeyStore={runtime.controlKeyStore ?? null}
            onRefreshDirectory={async () => {
              setDirectoryRefreshVersion((v) => v + 1);
            }}
            onSetupComplete={() => {
              setDirectoryRefreshVersion((v) => v + 1);
              if (activeDialogs.openNewAgentAfterSetup) {
                setDialogState({
                  scopeKey: contextScopeKey,
                  addAgentMode: null,
                  newNativeAgentOpen: true,
                  localHostSetupOpen: false,
                  openNewAgentAfterSetup: false,
                  invitePersonOpen: false,
                });
              }
            }}
            onClose={() =>
              setDialogState((prev) => ({
                ...prev,
                scopeKey: contextScopeKey,
                localHostSetupOpen: false,
                openNewAgentAfterSetup: false,
              }))
            }
          />
          <NewNativeAgentDialog
            open={activeDialogs.newNativeAgentOpen}
            bridge={desktopBridge}
            hostStatus={localHostStatus}
            pinActiveContext={() => runtime.accounts.pinContext()}
            workspaceId={state.activeWorkspaceId}
            workspaceName={activeWorkspaceName}
            onLaunched={handleNativeAgentLaunched}
            onConnectExternal={() =>
              setDialogState({
                scopeKey: contextScopeKey,
                addAgentMode: "all",
                newNativeAgentOpen: false,
                localHostSetupOpen: false,
                openNewAgentAfterSetup: false,
                invitePersonOpen: false,
              })
            }
            onClose={() =>
              setDialogState((prev) => ({
                ...prev,
                scopeKey: contextScopeKey,
                newNativeAgentOpen: false,
              }))
            }
          />
        </>
      ) : null}

      <AddAgentDialog
        open={activeDialogs.addAgentMode !== null}
        mode={activeDialogs.addAgentMode ?? "all"}
        onClose={() =>
          setDialogState((prev) => ({
            ...prev,
            scopeKey: contextScopeKey,
            addAgentMode: null,
          }))
        }
        onBegin={() => runtime.controller.beginAgentAdd()}
        onAdded={async () => {
          setDirectoryRefreshVersion((v) => v + 1);
          await runtime.controller.refreshPeople();
        }}
        onBeginConnect={() => runtime.controller.beginAgentConnect()}
        workspaceId={state.activeWorkspaceId}
        workspaceName={activeWorkspaceName}
        email={state.activeAccount?.email ?? null}
        agentNames={activeAgentNames}
        opensAppLinks={!desktopBridge}
        onLaunchNewAgent={desktopBridge ? openNewAgentDialog : undefined}
      />

      <InvitePersonDialog
        open={activeDialogs.invitePersonOpen}
        workspaceName={activeWorkspaceName}
        onInvite={(email) => runtime.controller.inviteMember(email)}
        onClose={() =>
          setDialogState((prev) => ({
            ...prev,
            scopeKey: contextScopeKey,
            invitePersonOpen: false,
          }))
        }
      />
    </CompanyShellActionsProvider>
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
