import { BarChart3Icon, CircleDotIcon, GitPullRequestIcon, LockKeyholeIcon, SettingsIcon, WorkflowIcon } from "lucide-react";
import { lazy, Suspense, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore, type ComponentProps } from "react";
import { useLocation, useNavigate } from "@tanstack/react-router";
import { EnvironmentId, ThreadId } from "@stock/contracts";
import { threadRuntimeCanArchive } from "@stock/client-runtime/state/models";
import {
  CompanyLayout,
  CompanyShellActionsProvider,
  OwnerHostDirectoryProvider,
  preloadCompanySurface,
  useCompanyAuthError,
  useCompanyContextScopeKey,
  CompanyWorkspace,
  useCompanyWorkspace,
  useLocalSeatThreads,
  useStockRemoteDirectory,
  type CompanySettingsSectionId,
  type CompanyShellDialogActions,
  type LocalSeatThread,
} from "#company";
import { StockProviderIcon } from "../lib/StockProviderIcon";
import { LazyCommandPalette } from "./LazyCommandPalette";
import type { AppSidebarLayout as StockLayout } from "~upstream/components/AppSidebarLayout";
import { readThreadShell as stockReadThreadShell } from "~upstream/state/entities";
import { threadEnvironment } from "~upstream/state/threads";
import { readIssueListPreferences } from "~upstream/components/issue/issueListPreferences";
import { readPullRequestListPreferences } from "~upstream/components/pullRequest/pullRequestListPreferences";
import { useOrchestrationCommand as stockUseOrchestrationCommand } from "~upstream/state/use-orchestration-command";
import { dispatchCommandPalette } from "~/commandPaletteStore";
import { resolveThreadStatusPill } from "~/components/Sidebar.logic";
import { SidebarUpdatePill } from "~/components/sidebar/SidebarUpdatePill";
import { toastManager } from "~/components/ui/toast";
import { appAtomRegistry } from "~/rpc/atomRegistry";
import { environmentPresentations } from "~/state/presentation";
import { environmentThreadShells } from "~/state/threads";
import { remoteStockEnvironmentId } from "../../../../../packages/contracts/src/stock-scope.ts";
import type { ActiveFeedTarget, ShellWorkspaceSection } from "../../../../../packages/contracts/src/index.ts";
import {
  agentHostStatusIndicator,
  agentStatusIndicator,
  agentThreadStatusIndicator,
  agentThreadUnavailableIndicator,
  agentThreadWorkStateFromEngineLabel,
  isPeopleConversation,
  renameRefusal,
  type AgentRemovalQuestion,
  type AgentStatusIndicator,
  type HostBindingStatusInput,
} from "../../../../../packages/runtime/src/index.ts";
import { AgentChannelPicker } from "../../agents/AgentChannelPicker.tsx";
import { readChannelPermissions, type ChannelPicker } from "../../agents/agent-channels.ts";
import { threadChannelMenu } from "../lib/agent-channel-menu.ts";
import { useAgentRemoval } from "../../agents/AgentRemoval.tsx";
import {
  detectDesktopOnboardingBridge,
  readScopedLocalHost,
  type DesktopLocalHostStatusSnapshot,
  type LaunchNativeAgentResult,
} from "../../agents/desktop-onboarding.ts";

const LazyLocalHostSetupDialog = lazy(() =>
  import("../../agents/LocalHostSetupDialog.tsx").then((m) => ({ default: m.LocalHostSetupDialog })),
);
const LazyAgentConnectionDialog = lazy(() =>
  import("../../company/AgentConnectionDialog.tsx").then((m) => ({ default: m.AgentConnectionDialog })),
);
const LazyNewNativeAgentDialog = lazy(() =>
  import("../../agents/NewNativeAgentDialog.tsx").then((m) => ({ default: m.NewNativeAgentDialog })),
);
const LazyInvitePersonDialog = lazy(() =>
  import("../../invitations/InvitePersonDialog.tsx").then((m) => ({ default: m.InvitePersonDialog })),
);
import {
  EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT,
  agentAssignment,
  agentThreadBinding,
  canKeepActiveRemoteStockRoute,
  canNavigateToRemoteStockEntry,
  countHostsNeedingAttention,
  findConnectingRemoteStockCandidate,
  formatOwnerDirectoryScopeKey,
  isPairedRemoteStockBindingAdmitted,
  resolveDirectAgentRemoteNavigation,
} from "../../company/host-directory-view.ts";
import { ChannelHeaderActions, ChannelToolsProvider, useChannelTools } from "../../company/ChannelTools.tsx";
import { channelViewerRole, createChannelAccess } from "../../company/channel-access.ts";
import { ChannelAgentProvider, type ChannelAgentResolver } from "../../shell/ChannelAgents.tsx";
import { ChannelLeadControl } from "../../shell/ChannelLeadControl.tsx";
import { AppShell } from "../../shell/AppShell.tsx";
import type { ShellActions } from "../../shell/actions.ts";
import {
  isArchivePlacementStillValid,
  resolveAllLivePlacementsForPrincipal,
  resolveArchivePlacement,
  type ExplicitArchiveThreadRef,
  type ResolvedArchivePlacement,
} from "../../shell/agent-archive-placement.ts";
import { copyTextToClipboard } from "../../shell/clipboard.ts";
import { navAgentLink } from "../../shell/nav-menus.ts";
import {
  EMPTY_STOCK_SEAT_STAGE,
  reduceStockSeatStage,
  isStockSourceControlRoute,
  routeKeepsStockRegistration,
  sameStockSeat,
  type StockSeatIntent,
  type StockSeatStage,
} from "../../shell/stock-seat-stage.ts";
import {
  isStockSettingsRoutePath,
  isStockUsageRoutePath,
  MAX_LOCAL_POOLED_SEATS,
  readLocalStockBindings,
  readLocalStockEnvironments,
  readStockRegistration,
  releaseAllLocalStockSeats,
  releaseStockSeat,
  selectStockSeat,
  subscribeStockEnvironment,
  syncLocalStockSeats,
  syncStockHostFallback,
} from "../lib/stock-ipc";
import { setStockDraftScope } from "../lib/stock-drafts";
import { STOCK_NAV_PARTS, showStockMenu } from "../lib/stock-nav";
import { isChannelWakeOnlyEnvironment, observeRemoteStock, openRemoteStock, remoteStockEnvironments, STEADY_POLL_DELAY } from "../lib/stock-remote";
import {
  registerCommonSwarmNewAgentHandler,
  registerCommonSwarmThreadMenuHandler,
  registerCommonSwarmThreadRenameHandler,
  StaleRenameScopeError,
  type ChannelMenuFactory,
  type CommonSwarmThreadActionMenuId,
  type CommonSwarmThreadRenameResult,
} from "../lib/stock-sidebar-bridge";
import { ownerThreadCandidates, remoteThreadSelection, threadPlacementKey, threadsAwaitingShell, workspaceAgentThreads, type AgentThread } from "../../shell/agent-threads.ts";

// Every thread of every environment that is enabled right now: the local ones and each
// connected host. Nothing is opened to read them.
const subscribeThreadShells = (notify: () => void) =>
  appAtomRegistry.subscribe(environmentThreadShells.threadShellsAtom, notify);
const readThreadShells = () => appAtomRegistry.get(environmentThreadShells.threadShellsAtom);
const subscribeServerConfigs = (notify: () => void) =>
  appAtomRegistry.subscribe(environmentPresentations.serverConfigsAtom, notify);
const readServerConfigs = () => appAtomRegistry.get(environmentPresentations.serverConfigsAtom);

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
  const [removingSeatHoldState, setRemovingSeatHoldState] = useState<{
    readonly scopeKey: string;
    readonly seat: LocalSeatThread;
  } | null>(null);
  const stockUpdateThreadMetadata = stockUseOrchestrationCommand(threadEnvironment.updateMetadata, {
    reportFailure: false,
  });
  const stockArchiveThread = stockUseOrchestrationCommand(threadEnvironment.archive, {
    reportFailure: false,
  });
  const stockUpdateThreadMetadataRef = useRef(stockUpdateThreadMetadata);
  stockUpdateThreadMetadataRef.current = stockUpdateThreadMetadata;
  const stockArchiveThreadRef = useRef(stockArchiveThread);
  stockArchiveThreadRef.current = stockArchiveThread;
  const removalArchiveTargetsRef = useRef(
    new Map<
      string,
      {
        readonly scopeKey: string;
        readonly placement: ResolvedArchivePlacement;
        archived: boolean;
      }
    >(),
  );
  const { seats: fetchedSeats, loaded: localSeatsLoaded } = useLocalSeatThreads(directoryRefreshVersion);
  const contextScopeKey = useCompanyContextScopeKey();
  const navigate = useNavigate();
  const stockRegistration = useSyncExternalStore(subscribeStockEnvironment, readStockRegistration);
  const localStockBindings = useSyncExternalStore(subscribeStockEnvironment, readLocalStockBindings);
  const localStockEnvironments = useSyncExternalStore(
    subscribeStockEnvironment,
    readLocalStockEnvironments,
  );
  // The thread on stage and the registration that is alive are two things: Settings and Usage
  // take the thread off the stage and keep the registration their pages read.
  // Bound synchronously to contextScopeKey so account, workspace, and viewGeneration switches
  // can never render, match, or navigate with a retained seat from a previous scope.
  const [scopedStage, setScopedStage] = useState<{
    readonly scopeKey: string;
    readonly stage: StockSeatStage<LocalSeatThread>;
    readonly registrationFailed: boolean;
  }>(() => ({
    scopeKey: contextScopeKey,
    stage: EMPTY_STOCK_SEAT_STAGE,
    registrationFailed: false,
  }));
  const stageStateRef = useRef<{
    readonly scopeKey: string;
    readonly stage: StockSeatStage<LocalSeatThread>;
  }>({ scopeKey: contextScopeKey, stage: EMPTY_STOCK_SEAT_STAGE });
  const contextScopeKeyRef = useRef(contextScopeKey);
  contextScopeKeyRef.current = contextScopeKey;
  const selectionSeqRef = useRef(0);
  const conversationSeq = useRef(0);
  const requestedSeat = useRef<{ scope: string; from: string; seat: LocalSeatThread } | null>(null);
  const stage: StockSeatStage<LocalSeatThread> =
    contextScopeKey && scopedStage.scopeKey === contextScopeKey
      ? scopedStage.stage
      : EMPTY_STOCK_SEAT_STAGE;
  // A channel identity may have a different, working thread on another computer.
  const failedSeat = scopedStage.registrationFailed ? stage.live : null;
  const liveRegistration =
    contextScopeKey &&
    stockRegistration &&
    stockRegistration.scopeKey === contextScopeKey &&
    stage.live &&
    sameStockSeat(stockRegistration, stage.live)
      ? stockRegistration
      : null;
  const stagedRegistration =
    liveRegistration &&
    stage.staged &&
    sameStockSeat(liveRegistration, stage.staged)
      ? liveRegistration
      : null;
  const remote = useSyncExternalStore(observeRemoteStock, remoteStockEnvironments);
  const threadShells = useSyncExternalStore(subscribeThreadShells, readThreadShells);
  const liveThreadByKey = useMemo(
    () => new Map(threadShells.map((thread) => [`${thread.environmentId}\n${thread.id}`, thread])),
    [threadShells],
  );
  const serverConfigs = useSyncExternalStore(subscribeServerConfigs, readServerConfigs);
  const pathname = useLocation({ select: (location) => location.pathname });
  const { environmentId: routeEnvironment, threadId: routeThread } = useMemo(
    () => decodeThreadRoutePathname(pathname),
    [pathname],
  );
  const { snapshot: rawHostDirectory, pending: directoryPending } = useStockRemoteDirectory(directoryRefreshVersion);
  const hostDirectory =
    contextScopeKey && rawHostDirectory.scopeKey === contextScopeKey && rawHostDirectory.directoryLoaded
      ? rawHostDirectory
      : EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT;
  const mountedRemoteThreadRef = useRef<{
    readonly scopeKey: string;
    readonly environmentId: string;
    readonly threadId: string;
  } | null>(null);
  // The directory and a warm relay may briefly outlive a roster update. Drop
  // access in this render, before the asynchronous registry refresh finishes.
  const ownedThreads = useMemo(
    () => ownerThreadCandidates(state.roster, state.activeAccount?.userId ?? null),
    [state.roster, state.activeAccount?.userId],
  );
  const rawRemoteMatch = remote.find((host) =>
    host.id === routeEnvironment && host.threadId === routeThread && ownedThreads.has(host.seatId.toLowerCase()));
  const previouslyMountedRemote = Boolean(
    contextScopeKey &&
    routeEnvironment &&
    routeThread &&
    mountedRemoteThreadRef.current &&
    mountedRemoteThreadRef.current.scopeKey === contextScopeKey &&
    mountedRemoteThreadRef.current.environmentId === routeEnvironment &&
    mountedRemoteThreadRef.current.threadId === routeThread,
  );
  const remoteMatch =
    rawRemoteMatch &&
    (canNavigateToRemoteStockEntry({
      scopeKey: contextScopeKey,
      hostDirectory,
      entry: rawRemoteMatch,
    }) ||
      (previouslyMountedRemote &&
        canKeepActiveRemoteStockRoute({
          scopeKey: contextScopeKey,
          hostDirectory,
          entry: rawRemoteMatch,
        })))
      ? rawRemoteMatch
      : undefined;
  useLayoutEffect(() => {
    if (contextScopeKey && remoteMatch && routeEnvironment && routeThread) {
      mountedRemoteThreadRef.current = {
        scopeKey: contextScopeKey,
        environmentId: routeEnvironment,
        threadId: routeThread,
      };
    } else {
      mountedRemoteThreadRef.current = null;
    }
  }, [contextScopeKey, remoteMatch, routeEnvironment, routeThread]);
  const rawSeats = useMemo<readonly LocalSeatThread[]>(() => {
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
  const seatsKey = useMemo(
    () => JSON.stringify(rawSeats.map((seat) => [seat.seatId, seat.threadId, seat.deviceId, seat.assignment, seat.label, Boolean(seat.channelWakeOnly)])),
    [rawSeats],
  );
  const seats = useMemo<readonly LocalSeatThread[]>(() => rawSeats, [seatsKey]);
  const pooledLocalMatch = useMemo(() => {
    if (!contextScopeKey || !routeEnvironment || !routeThread) return null;
    const entry = localStockEnvironments.find(
      (candidate) =>
        candidate.kind === "seat" &&
        candidate.scopeKey === contextScopeKey &&
        candidate.environmentId === routeEnvironment &&
        candidate.threadId === routeThread,
    );
    if (!entry) return null;
    const seat = seats.find((candidate) => sameStockSeat(candidate, entry));
    return seat ? { entry, seat } : null;
  }, [contextScopeKey, localStockEnvironments, routeEnvironment, routeThread, seats]);
  const matchingLocalThread = Boolean(
    (stagedRegistration &&
      stage.staged &&
      routeEnvironment === stagedRegistration.environmentId &&
      routeThread === stage.staged.threadId) ||
    pooledLocalMatch,
  );
  const matchingThread = matchingLocalThread || Boolean(remoteMatch);
  const desktopBridge = useMemo(() => detectDesktopOnboardingBridge(), []);
  const isSettingsRoute = pathname === "/settings" || pathname.startsWith("/settings/");
  const isUsageRoute = pathname === "/usage";
  const isWorkflowsRoute = Boolean(desktopBridge) && (pathname === "/workflows" || pathname.startsWith("/workflows/"));
  // Both source-control pages read the connected environments. Their shortcuts
  // belong to this workspace's capable local registrations, not the selected row.
  const localSupports = (capability: "pullRequests" | "issues") =>
    Boolean(contextScopeKey) && localStockEnvironments.some((entry) =>
      entry.kind === "seat" && entry.scopeKey === contextScopeKey &&
      seats.some((seat) => !seat.channelWakeOnly && sameStockSeat(seat, entry)) &&
      serverConfigs.get(EnvironmentId.make(entry.environmentId))?.environment.capabilities[capability] === true);
  const localPullRequests = localSupports("pullRequests");
  const localIssues = localSupports("issues");
  const isPullRequestsRoute = pathname === "/pull-requests" || pathname.startsWith("/pull-requests/");
  const isIssuesRoute = pathname === "/issues" || pathname.startsWith("/issues/");
  const isLocalSourceControlRoute = isStockSourceControlRoute(pathname) &&
    ((isPullRequestsRoute && localPullRequests) || (isIssuesRoute && localIssues));
  const showPage = pathname.startsWith("/company/") || isSettingsRoute || isUsageRoute || isWorkflowsRoute ||
    isLocalSourceControlRoute || matchingThread;
  // Route identity wins over the previous selection during an in-pool switch.
  const draftScope = JSON.stringify([
    contextScopeKey,
    matchingThread ? routeEnvironment : null,
    remoteMatch?.marker ?? pooledLocalMatch?.entry.marker ?? null,
  ]);
  const [localHostState, setLocalHostState] = useState<{
    readonly scopeKey: string;
    readonly status: DesktopLocalHostStatusSnapshot | null;
  }>({ scopeKey: contextScopeKey, status: null });
  const localHostStatus = localHostState.scopeKey === contextScopeKey ? localHostState.status : null;
  const localStockEnvironmentsRef = useRef(localStockEnvironments);
  localStockEnvironmentsRef.current = localStockEnvironments;
  const remoteRef = useRef(remote);
  remoteRef.current = remote;
  const hostDirectoryRef = useRef(hostDirectory);
  hostDirectoryRef.current = hostDirectory;
  const localDeviceIdRef = useRef<string | null>(localHostStatus?.deviceId ?? null);
  localDeviceIdRef.current = localHostStatus?.deviceId ?? null;

  const [pendingAgentState, setPendingAgent] = useState<{
    readonly scopeKey: string;
    readonly originPathname: string;
    readonly thread: AgentThread;
    readonly assignment: string;
    readonly showConnection: boolean;
  } | null>(null);
  const pendingAgent = pendingAgentState?.scopeKey === contextScopeKey ? pendingAgentState : null;

  // Synchronously fence dialog states by (loginId, workspaceId, viewGeneration).
  const [dialogState, setDialogState] = useState<{
    readonly scopeKey: string;
    readonly newNativeAgentOpen: boolean;
    readonly localHostSetupOpen: boolean;
    readonly openNewAgentAfterSetup: boolean;
    readonly invitePersonOpen: boolean;
  }>({
    scopeKey: contextScopeKey,
    newNativeAgentOpen: false,
    localHostSetupOpen: false,
    openNewAgentAfterSetup: false,
    invitePersonOpen: false,
  });
  const activeDialogs = dialogState.scopeKey === contextScopeKey
    ? dialogState
    : {
        scopeKey: contextScopeKey,
        newNativeAgentOpen: false,
        localHostSetupOpen: false,
        openNewAgentAfterSetup: false,
        invitePersonOpen: false,
      };

  useEffect(() => {
    if (!desktopBridge || !contextScopeKey) {
      setLocalHostState({ scopeKey: contextScopeKey, status: null });
      return;
    }
    const pinned = runtime.accounts.pinContext();
    if (!pinned?.workspaceId) {
      setLocalHostState({ scopeKey: contextScopeKey, status: null });
      return;
    }
    const workspaceId = pinned.workspaceId;
    let active = true;
    let revision = 0;
    const read = async () => {
      const current = ++revision;
      const status = await readScopedLocalHost(desktopBridge, runtime.desktopAuth, pinned, () => active && current === revision);
      if (status !== undefined && active && current === revision && pinned.isCurrent(workspaceId)) {
        setLocalHostState({ scopeKey: contextScopeKey, status });
      }
    };
    const refresh = () => {
      void read().catch(() => {
        if (active && pinned.isCurrent(workspaceId)) {
          setLocalHostState({ scopeKey: contextScopeKey, status: null });
        }
      });
    };
    refresh();
    const unsubscribe = desktopBridge.onLocalHostStatusChanged(refresh);
    return () => {
      active = false;
      unsubscribe();
    };
  }, [desktopBridge, runtime, contextScopeKey, directoryRefreshVersion]);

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

  const applySeatIntent = useCallback((intent: StockSeatIntent<LocalSeatThread>) => {
    const scopeKey = contextScopeKeyRef.current;
    const effectiveIntent: StockSeatIntent<LocalSeatThread> =
      !scopeKey && intent.kind !== "leave" ? { kind: "leave" } : intent;
    const scopeChanged = stageStateRef.current.scopeKey !== scopeKey;
    const baseStage = scopeChanged ? EMPTY_STOCK_SEAT_STAGE : stageStateRef.current.stage;
    const rawStep = reduceStockSeatStage(baseStage, effectiveIntent);
    const step =
      scopeChanged && stageStateRef.current.stage.live !== null && !rawStep.release
        ? { ...rawStep, release: true }
        : rawStep;
    if (scopeChanged || step.stage !== stageStateRef.current.stage) {
      stageStateRef.current = { scopeKey, stage: step.stage };
      setScopedStage((current) => ({
        scopeKey,
        stage: step.stage,
        registrationFailed: !scopeChanged && !step.release && !step.register &&
          current.scopeKey === scopeKey && current.registrationFailed,
      }));
    } else if (step.release || step.register) {
      setScopedStage((current) =>
        current.scopeKey === scopeKey && !current.registrationFailed
          ? current
          : { scopeKey, stage: step.stage, registrationFailed: false },
      );
    }
    if (step.release) selectionSeqRef.current += 1;
    if (step.release) releaseStockSeat();
    const seat = step.register;
    if (seat) {
      const requestSeq = ++selectionSeqRef.current;
      const requestScopeKey = scopeKey;
      void selectStockSeat(seat.seatId, seat.threadId, requestScopeKey).then((ok) => {
        if (
          selectionSeqRef.current !== requestSeq ||
          contextScopeKeyRef.current !== requestScopeKey ||
          stageStateRef.current.scopeKey !== requestScopeKey ||
          !sameStockSeat(stageStateRef.current.stage.live, seat)
        ) {
          return;
        }
        if (!ok) requestedSeat.current = null;
        setScopedStage((current) =>
          current.scopeKey === requestScopeKey && sameStockSeat(current.stage.live, seat)
            ? { ...current, registrationFailed: !ok }
            : current,
        );
      });
    }
  }, []);

  useEffect(() => () => releaseStockSeat(), []);
  useEffect(() => () => releaseAllLocalStockSeats(), []);
  const heldRemovingSeat =
    removingSeatHoldState && removingSeatHoldState.scopeKey === contextScopeKey
      ? removingSeatHoldState.seat
      : null;
  const pooledBaseSeats = useMemo(() => {
    if (!heldRemovingSeat) return seats;
    if (seats.some((seat) => sameStockSeat(seat, heldRemovingSeat))) return seats;
    return [...seats, heldRemovingSeat];
  }, [heldRemovingSeat, seats]);
  const pooledBaseSeatsRef = useRef(pooledBaseSeats);
  pooledBaseSeatsRef.current = pooledBaseSeats;
  // Selection changes connector authority, not membership of the writable pool.
  // A read-only channel seat can only be registered explicitly, never by the list.
  const backgroundPoolSeats = useMemo(
    () => pooledBaseSeats.filter((seat) => !seat.channelWakeOnly),
    [pooledBaseSeats],
  );
  // Only an out-of-pool selection displaces the last slot. An ordinary
  // click must not retry every unavailable thread in the workspace.
  const reserveForegroundSlot = Boolean(stage.live && backgroundPoolSeats.length >= MAX_LOCAL_POOLED_SEATS &&
    !backgroundPoolSeats.slice(0, MAX_LOCAL_POOLED_SEATS).some((seat) => sameStockSeat(seat, stage.live)));
  const [settledPool, setSettledPool] = useState<{
    readonly scopeKey: string;
    readonly seats: readonly LocalSeatThread[];
  } | null>(null);
  useEffect(() => {
    if (!contextScopeKey) {
      releaseAllLocalStockSeats();
      return;
    }
    let current = true;
    const settled = () => {
      if (current && backgroundPoolSeats.length) {
        setSettledPool({ scopeKey: contextScopeKey, seats: backgroundPoolSeats });
      }
    };
    void syncLocalStockSeats(backgroundPoolSeats, contextScopeKey).then(settled, settled);
    return () => { current = false; };
  }, [backgroundPoolSeats, contextScopeKey, reserveForegroundSlot]);
  // T3 navigates first for an already mounted thread. A foreground flag update
  // must not re-open the old route while leaving it for a channel or another agent.
  const routedSeat = pooledLocalMatch?.seat;
  useEffect(() => {
    const pending = requestedSeat.current;
    if (pending && (pending.scope !== contextScopeKey || pending.from !== pathname)) {
      requestedSeat.current = null;
    }
    if (!routedSeat || requestedSeat.current) return;
    if (stageStateRef.current.scopeKey === contextScopeKey &&
        sameStockSeat(stageStateRef.current.stage.staged, routedSeat)) return;
    applySeatIntent({ kind: "open", seat: routedSeat });
  }, [applySeatIntent, contextScopeKey, pathname, routedSeat]);

  // Only a direct request from a seat row, launch or deep link needs us to
  // navigate after admission. A fresh snapshot by itself never changes routes.
  useEffect(() => {
    const pending = requestedSeat.current;
    if (!pending || pending.scope !== contextScopeKey || pending.from !== pathname ||
        !stage.staged || !stagedRegistration || !sameStockSeat(pending.seat, stage.staged)) return;
    requestedSeat.current = null;
    void navigate({
      to: "/$environmentId/$threadId",
      params: {
        environmentId: EnvironmentId.make(stagedRegistration.environmentId),
        threadId: ThreadId.make(stage.staged.threadId),
      },
    });
  }, [contextScopeKey, navigate, pathname, stage.staged, stagedRegistration]);
  // The registration ends with the seat it is for.
  useEffect(() => {
    applySeatIntent({ kind: "seats", seats: pooledBaseSeats });
  }, [applySeatIntent, pooledBaseSeats]);
  // Another account, workspace, or viewGeneration, however it was reached, is not this registration's to follow.
  const seatScopeRef = useRef(contextScopeKey);
  useLayoutEffect(() => {
    if (seatScopeRef.current === contextScopeKey) return;
    seatScopeRef.current = contextScopeKey;
    mountedRemoteThreadRef.current = null;
    requestedSeat.current = null;
    setPendingLaunchedSeat(null);
    setPendingAgent(null);
    setRemovingSeatHoldState(null);
    removalArchiveTargetsRef.current.clear();
    releaseAllLocalStockSeats();
    applySeatIntent({ kind: "leave" });
  }, [applySeatIntent, contextScopeKey]);
  // Settings or Usage reached some other way (the palette, a link) also takes the thread off
  // the stage. Keyed by the route alone, so opening a seat from Settings is not undone.
  // If a read-only channelWakeOnly seat was foregrounded, release it on stock settings routes and
  // /usage so the writable host fallback scope can take over Settings and Usage immediately.
  useEffect(() => {
    const hostFallbackRoute = isStockSettingsRoutePath(pathname) || isStockUsageRoutePath(pathname);
    if (
      routeKeepsStockRegistration(pathname) &&
      stageStateRef.current.scopeKey === contextScopeKey &&
      (stageStateRef.current.stage.staged || stageStateRef.current.stage.live)
    ) {
      if (hostFallbackRoute && stageStateRef.current.stage.live?.channelWakeOnly === true) {
        applySeatIntent({ kind: "leave" });
      } else if (stageStateRef.current.stage.staged) {
        applySeatIntent({ kind: "park" });
      }
    }
    if (hostFallbackRoute) {
      syncStockHostFallback();
    }
  }, [applySeatIntent, contextScopeKey, pathname]);
  // Host-scoped /workflows requires no foreground seat so syncStockHostFallback admits the
  // local-owner host scope cleanly (never relayed).
  useEffect(() => {
    if (!desktopBridge || !contextScopeKey || !isWorkflowsRoute) return;
    if (
      stageStateRef.current.scopeKey === contextScopeKey &&
      (stageStateRef.current.stage.staged || stageStateRef.current.stage.live)
    ) {
      setPendingAgent(null);
      applySeatIntent({ kind: "leave" });
    }
    syncStockHostFallback();
  }, [applySeatIntent, contextScopeKey, desktopBridge, isWorkflowsRoute]);
  useLayoutEffect(() => {
    setStockDraftScope(draftScope, contextScopeKey || undefined);
  }, [draftScope, contextScopeKey]);
  useLayoutEffect(() => () => setStockDraftScope(undefined, undefined), []);
  // A published remote row still needs its first relay registration. A local one needs
  // the binding read and the pool for that exact set of seats. Neither admits a route.
  const localPending = desktopBridge && (!localSeatsLoaded ||
    ((settledPool?.scopeKey !== contextScopeKey || settledPool.seats !== backgroundPoolSeats) &&
      backgroundPoolSeats.some((seat) => seat.threadId === routeThread)));
  const threadPending = Boolean(routeEnvironment && routeThread &&
    (!contextScopeKey || directoryPending || rawRemoteMatch?.presence === "connecting" || localPending));
  useEffect(() => {
    if (showPage) return;
    const redirect = () => void navigate({ to: "/company/channels", replace: true });
    if (!threadPending) return redirect();
    // A mismatched account pin or stalled Desktop IPC has no terminal notification.
    // Allow a full directory poll interval before abandoning an unresolved link.
    const timer = window.setTimeout(redirect, STEADY_POLL_DELAY);
    return () => window.clearTimeout(timer);
  }, [navigate, pathname, showPage, threadPending]);

  const clearStockSeatSelection = useCallback(() => {
    conversationSeq.current++;
    requestedSeat.current = null;
    setPendingAgent(null);
    applySeatIntent({ kind: "leave" });
  }, [applySeatIntent]);

  /** Settings and Usage: off the stage, registration kept. */
  const parkStockSeat = useCallback(() => {
    conversationSeq.current++;
    requestedSeat.current = null;
    setPendingAgent(null);
    applySeatIntent({ kind: "park" });
  }, [applySeatIntent]);

  const selectLocalSeat = useCallback((seat: LocalSeatThread) => {
    if (!contextScopeKey || contextScopeKeyRef.current !== contextScopeKey) return;
    conversationSeq.current++;
    setPendingAgent(null);
    requestedSeat.current = { scope: contextScopeKey, from: pathname, seat };
    applySeatIntent({ kind: "open", seat });
  }, [applySeatIntent, contextScopeKey, pathname]);

  // Browser history and direct links bypass the sidebar click handlers.
  useEffect(() => {
    if (requestedSeat.current || routeKeepsStockRegistration(pathname)) return;
    if ((pathname.startsWith("/company/") || remoteMatch) && stageStateRef.current.stage.live) {
      applySeatIntent({ kind: "leave" });
    }
  }, [applySeatIntent, pathname, remoteMatch]);

  const selectRemoteHost = useCallback((hostId: string, threadId: string) => {
    setPendingAgent(null);
    const candidate = remote.find((entry) =>
      entry.id === hostId && entry.threadId === threadId && ownedThreads.has(entry.seatId.toLowerCase()));
    if (!canNavigateToRemoteStockEntry({ scopeKey: contextScopeKey, hostDirectory, entry: candidate })) {
      return;
    }
    clearStockSeatSelection();
    void navigate({
      to: "/$environmentId/$threadId",
      params: { environmentId: EnvironmentId.make(hostId), threadId: ThreadId.make(threadId) },
    });
  }, [clearStockSeatSelection, contextScopeKey, hostDirectory, navigate, ownedThreads, remote]);

  const archiveBoundThreadAfterRemoval = useCallback(
    async (placement: ResolvedArchivePlacement, expectedScopeKey: string): Promise<void> => {
      if (
        !isArchivePlacementStillValid(placement, {
          scopeKey: contextScopeKeyRef.current,
          expectedScopeKey,
          localDeviceId: localDeviceIdRef.current,
          localSeats: pooledBaseSeatsRef.current,
          localEnvironments: localStockEnvironmentsRef.current,
          remoteEnvironments: remoteRef.current,
          hostDirectory: hostDirectoryRef.current,
        })
      ) {
        return;
      }
      const envId = EnvironmentId.make(placement.environmentId);
      const threadId = ThreadId.make(placement.threadId);
      const shell = stockReadThreadShell({ environmentId: envId, threadId });
      if (!shell || shell.archivedAt !== null || !threadRuntimeCanArchive(shell.runtime)) {
        return;
      }
      await stockArchiveThreadRef
        .current({
          environmentId: envId,
          input: { threadId },
        })
        .catch(() => {});
    },
    [],
  );

  const archiveRemovedAgentThread = useCallback(
    async (principalId: string): Promise<void> => {
      const record = removalArchiveTargetsRef.current.get(principalId);
      if (!record) return;
      removalArchiveTargetsRef.current.delete(principalId);
      if (record.archived || !record.scopeKey || contextScopeKeyRef.current !== record.scopeKey) {
        return;
      }
      record.archived = true;
      await archiveBoundThreadAfterRemoval(record.placement, record.scopeKey);
    },
    [archiveBoundThreadAfterRemoval],
  );

  const beginCompositeAgentRemoval = useCallback(
    (
      principalId: string,
      targetThreadRef: ExplicitArchiveThreadRef | null = null,
    ): AgentRemovalQuestion => {
      const openingScope = contextScopeKey;
      const base = runtime.controller.beginAgentRemoval(principalId);
      const placement = openingScope
        ? resolveArchivePlacement({
            scopeKey: openingScope,
            principalId,
            targetThreadRef,
            localDeviceId: localDeviceIdRef.current,
            localSeats: seats,
            localEnvironments: localStockEnvironmentsRef.current,
            remoteEnvironments: remoteRef.current,
            hostDirectory: hostDirectoryRef.current,
          })
        : null;
      const heldLocalSeat =
        placement?.kind === "local"
          ? (seats.find(
              (seat) =>
                seat.seatId.toLowerCase() === principalId.toLowerCase() &&
                seat.threadId === placement.threadId,
            ) ?? null)
          : null;
      const archiveRecord =
        openingScope && placement
          ? { scopeKey: openingScope, placement, archived: false }
          : null;
      if (archiveRecord) {
        removalArchiveTargetsRef.current.set(principalId, archiveRecord);
      } else {
        removalArchiveTargetsRef.current.delete(principalId);
      }
      return {
        principalId: base.principalId,
        isCurrent: () => base.isCurrent() && (!openingScope || contextScopeKeyRef.current === openingScope),
        readScope: () => base.readScope(),
        outcome: () => base.outcome(),
        remove: async (scope) => {
          if (heldLocalSeat && openingScope && contextScopeKeyRef.current === openingScope) {
            setRemovingSeatHoldState({ scopeKey: openingScope, seat: heldLocalSeat });
          }
          try {
            await base.remove(scope);
            if (
              archiveRecord &&
              !archiveRecord.archived &&
              base.isCurrent() &&
              contextScopeKeyRef.current === openingScope
            ) {
              archiveRecord.archived = true;
              removalArchiveTargetsRef.current.delete(principalId);
              await archiveBoundThreadAfterRemoval(archiveRecord.placement, openingScope);
            }
          } finally {
            setRemovingSeatHoldState((current) =>
              current &&
              heldLocalSeat &&
              current.scopeKey === openingScope &&
              current.seat.seatId === heldLocalSeat.seatId &&
              current.seat.threadId === heldLocalSeat.threadId
                ? null
                : current,
            );
          }
        },
      };
    },
    [archiveBoundThreadAfterRemoval, contextScopeKey, runtime, seats],
  );

  const renameAgentWithEngineSync = useCallback(
    async (principalId: string, name: string): Promise<void> => {
      const openingScope = contextScopeKey;
      const trimmed = name.trim();
      const pinned = runtime.accounts.pinContext();
      if (!openingScope || !trimmed || !pinned?.workspaceId) return;
      if (runtime.controller.getState().activeWorkspaceId !== pinned.workspaceId) return;
      await runtime.controller.renameAgent(principalId, trimmed);
      if (
        contextScopeKeyRef.current !== openingScope ||
        !pinned.isCurrent(pinned.workspaceId)
      ) {
        return;
      }
      const acceptedName =
        runtime.controller.getState().roster.find((row) => row.principalId === principalId)?.name?.trim() ||
        trimmed;
      if (!acceptedName) return;
      const placements = resolveAllLivePlacementsForPrincipal({
        scopeKey: openingScope,
        principalId,
        localEnvironments: localStockEnvironmentsRef.current,
        remoteEnvironments: remoteRef.current,
        hostDirectory: hostDirectoryRef.current,
      });
      for (const target of placements) {
        if (contextScopeKeyRef.current !== openingScope || !pinned.isCurrent(pinned.workspaceId)) {
          return;
        }
        const envId = EnvironmentId.make(target.environmentId);
        const threadId = ThreadId.make(target.threadId);
        const shell = stockReadThreadShell({ environmentId: envId, threadId });
        if (!shell || shell.title === acceptedName) continue;
        await stockUpdateThreadMetadataRef
          .current({
            environmentId: envId,
            input: { threadId, title: acceptedName },
          })
          .catch(() => {});
      }
    },
    [contextScopeKey, runtime],
  );

  // The same removal question the Agents page asks, opened from an agent row's menu.
  const removalFallbackFocus = useRef<HTMLElement | null>(null);
  const reloadPeople = useCallback(() => runtime.controller.refreshPeople(), [runtime]);
  const agentRemoval = useAgentRemoval({
    roster: state.roster,
    onReload: reloadPeople,
    onRemoved: ({ agent }) => archiveRemovedAgentThread(agent.principalId),
    fallbackFocus: removalFallbackFocus,
  });
  const agentRemovalRef = useRef(agentRemoval);
  agentRemovalRef.current = agentRemoval;
  const activeWorkspaceName =
    state.workspaces.find((workspace) => workspace.workspaceId === state.activeWorkspaceId)?.name ?? null;
  const askAgentRemoval = useCallback(
    (
      agent: (typeof state.roster)[number],
      opener: HTMLElement | null,
      targetThreadRef: ExplicitArchiveThreadRef | null = null,
    ) => {
      const removal = agentRemovalRef.current;
      removal.returnFocus.current = opener;
      removal.ask(
        beginCompositeAgentRemoval(agent.principalId, targetThreadRef),
        activeWorkspaceName,
        agent,
      );
    },
    [activeWorkspaceName, beginCompositeAgentRemoval],
  );

  const currentPath = useRef(pathname);
  useLayoutEffect(() => {
    currentPath.current = pathname;
    return () => { conversationSeq.current++; };
  }, [pathname]);
  const handleOpenDirectPerson = useCallback((id: string) => {
    const pinned = runtime.accounts.pinContext();
    if (!contextScopeKey || contextScopeKeyRef.current !== contextScopeKey || !pinned?.workspaceId ||
        !pinned.isCurrent(pinned.workspaceId)) return;
    clearStockSeatSelection();
    const existing = runtime.controller.getState().conversations.find((dm) =>
      dm.kind === "dm" && dm.peerUserId?.toLowerCase() === id.toLowerCase(),
    );
    if (existing) {
      void runtime.controller.selectFeed({ kind: "conversation", conversationId: existing.conversationId });
      void navigate({ to: "/company/dms" });
      return;
    }
    const seq = conversationSeq.current;
    const origin = currentPath.current;
    const isCurrent = () => seq === conversationSeq.current && currentPath.current === origin &&
      contextScopeKeyRef.current === contextScopeKey && pinned.isCurrent(pinned.workspaceId);
    const open = runtime.controller.openUserDirectMessage(id);
    if (!open) return;
    void open.then((conversationId) => {
      if (conversationId && isCurrent()) void navigate({ to: "/company/dms" });
    }).catch(() => {
      if (isCurrent()) toastManager.add({ type: "error", title: "Could not open conversation" });
    });
  }, [clearStockSeatSelection, contextScopeKey, navigate, runtime]);

  const channelAccess = useMemo(
    () => createChannelAccess(runtime.controller, runtime.accounts.pinContext()),
    [runtime, contextScopeKey],
  );
  const actions = useMemo<ShellActions>(() => ({
    selectWorkspace: (workspaceId: string) => {
      clearStockSeatSelection();
      void runtime.controller.selectWorkspace(workspaceId);
    },
    selectSection: (section: ShellWorkspaceSection) => {
      if (section === "settings") {
        parkStockSeat();
        void navigate({ to: "/settings/workspace" });
        return;
      }
      clearStockSeatSelection();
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
    prefetchSection: (section: ShellWorkspaceSection) => {
      preloadCompanySurface(section === "invitations" ? "roster" : section);
      void runtime.controller.prefetchSection?.(section);
    },
    prefetchFeed: (target: ActiveFeedTarget) => {
      void runtime.controller.prefetchFeed?.(target);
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
    createChannel: async (name, agentIds = []) => {
      const pinned = runtime.accounts.pinContext();
      if (!pinned?.workspaceId || !pinned.isCurrent(state.activeWorkspaceId)) throw new Error("Workspace changed.");
      const created = await runtime.controller.createChannel({ name });
      if (!created) throw new Error("Could not confirm channel creation.");
      // A failed admission must never retry an already committed channel creation.
      const added = !agentIds.length || await channelAccess.admit(
        created.channelId, agentIds.map((id) => ({ kind: "agent", id })),
      ).then((result) => result.ok, () => false);
      if (!pinned.isCurrent(pinned.workspaceId)) return;
      if (!added) toastManager.add({ type: "error", title: "Channel created. Could not add agents." });
      clearStockSeatSelection();
      void runtime.controller.selectFeed({ kind: "channel", channelId: created.channelId });
      void navigate({ to: "/company/channels" });
    },
    openWorkspaceSettings: (workspaceId: string) => {
      if (workspaceId !== state.activeWorkspaceId) {
        clearStockSeatSelection();
        void runtime.controller.selectWorkspace(workspaceId);
      } else {
        parkStockSeat();
      }
      void navigate({ to: "/settings/workspace" });
    },
    openUsage: () => {
      parkStockSeat();
      void navigate({ to: "/usage" });
    },
    renameWorkspace: async (workspaceId: string, name: string, expectedLoginId?: string) => {
      await runtime.controller.renameWorkspace?.(workspaceId, name, expectedLoginId ? { expectedLoginId } : {});
    },
    archiveWorkspace: async (workspaceId: string, expectedLoginId?: string) => {
      await runtime.controller.archiveWorkspace?.(workspaceId, expectedLoginId ? { expectedLoginId } : {});
    },
    setChannelStarred: (channelId: string, starred: boolean) => runtime.controller.setChannelStarred(channelId, starred),
    markRead: (conversationIds: readonly string[]) => runtime.controller.markConversationsRead(conversationIds),
    renameChannel: (channelId: string, name: string) => runtime.controller.renameChannel(channelId, name),
    leaveChannel: (channelId: string) => runtime.controller.leaveChannel(channelId),
    archiveChannel: (channelId: string) => runtime.controller.archiveChannel(channelId),
    renameAgent: (principalId: string, name: string) => renameAgentWithEngineSync(principalId, name),
    removeAgent: (
      principalId: string,
      opener: HTMLElement | null,
      targetThreadRef?: ExplicitArchiveThreadRef | null,
    ) => {
      const agent = state.roster.find((seat) => seat.principalId === principalId);
      if (agent) askAgentRemoval(agent, opener, targetThreadRef ?? null);
    },
  }), [
    askAgentRemoval,
    channelAccess,
    clearStockSeatSelection,
    navigate,
    parkStockSeat,
    renameAgentWithEngineSync,
    runtime,
    setAuthError,
    state.activeAccount?.loginId,
    state.activeWorkspaceId,
    state.conversations,
    state.roster,
  ]);

  const openSettingsSection = useCallback(
    (section: CompanySettingsSectionId) => {
      parkStockSeat();
      const target:
        | "/settings/workspace"
        | "/settings/accounts"
        | "/settings/hosts"
        | "/settings/control-keys"
        | "/settings/debug" =
        section === "workspace"
          ? "/settings/workspace"
          : section === "accounts"
            ? "/settings/accounts"
            : section === "control-keys"
              ? "/settings/control-keys"
              : section === "debug"
                ? "/settings/debug"
                : "/settings/hosts";
      void navigate({ to: target });
    },
    [navigate, parkStockSeat],
  );

  const openHostsSettings = useCallback(() => {
    openSettingsSection("hosts");
  }, [openSettingsSection]);

  // Hosts that need the person are a number on Settings, never rows of their own.
  const hostsNeedingAttention = countHostsNeedingAttention(hostDirectory, contextScopeKey);
  const extraNavItems = useMemo(() => [
    ...(localPullRequests ? [{
      key: "pull-requests",
      label: "Pull requests",
      active: isPullRequestsRoute,
      icon: <GitPullRequestIcon className="size-4" />,
      onSelect: () => {
        parkStockSeat();
        void navigate({ to: "/pull-requests", search: readPullRequestListPreferences() });
      },
    }] : []),
    ...(localIssues ? [{
      key: "issues",
      label: "Issues",
      active: isIssuesRoute,
      icon: <CircleDotIcon className="size-4" />,
      onSelect: () => {
        parkStockSeat();
        void navigate({ to: "/issues", search: readIssueListPreferences() });
      },
    }] : []),
    ...(desktopBridge
      ? [
          {
            key: "workflows",
            label: "Workflows",
            active: isWorkflowsRoute,
            icon: <WorkflowIcon className="size-4" />,
            onSelect: () => {
              clearStockSeatSelection();
              void navigate({ to: "/workflows" });
            },
          },
        ]
      : []),
    {
      key: "usage",
      label: "Usage",
      active: isUsageRoute,
      icon: <BarChart3Icon className="size-4" />,
      onSelect: () => {
        parkStockSeat();
        void navigate({ to: "/usage" });
      },
    },
    {
      key: "settings",
      label: "Settings",
      active: isSettingsRoute,
      icon: <SettingsIcon className="size-4" />,
      onSelect: () => {
        parkStockSeat();
        void navigate({ to: "/settings/workspace" });
      },
      attention: {
        count: hostsNeedingAttention,
        label: hostsNeedingAttention === 1 ? "1 host needs you" : `${hostsNeedingAttention} hosts need you`,
        onSelect: openHostsSettings,
      },
    },
  ], [
    clearStockSeatSelection,
    desktopBridge,
    hostsNeedingAttention,
    isIssuesRoute,
    isPullRequestsRoute,
    isSettingsRoute,
    isUsageRoute,
    isWorkflowsRoute,
    localIssues,
    localPullRequests,
    navigate,
    openHostsSettings,
    parkStockSeat,
  ]);

  const rosterByPrincipalId = useMemo(
    () => new Map(state.roster.map((seat) => [seat.principalId.toLowerCase(), seat])),
    [state.roster],
  );

  const agentThreads = useMemo(() => workspaceAgentThreads({
    scopeKey: contextScopeKey,
    viewerId: state.activeAccount?.userId ?? null,
    roster: state.roster,
    local: seats,
    registrations: localStockBindings,
    directory: hostDirectory,
    remote,
    isChannelOnly: isChannelWakeOnlyEnvironment,
  }), [contextScopeKey, state.activeAccount?.userId, state.roster, seats, localStockBindings, hostDirectory, remote]);

  const localSeatFor = useCallback((thread: AgentThread) =>
    !thread.remoteId ? seats.find((seat) => seat.seatId.toLowerCase() === thread.principalId.toLowerCase() &&
      seat.threadId === thread.threadId && (!seat.deviceId || seat.deviceId === thread.hostId)) : undefined, [seats]);

  const liveOverview =
    state.failedReads.includes("overview") || state.overview?.workspaceId !== state.activeWorkspaceId
      ? null
      : state.overview;

  const resolveHostPresenceForPrincipal = useCallback(
    (principalId: string, placement?: AgentThread) => {
      const key = principalId.toLowerCase();
      const thread = placement ?? agentThreads.byPrincipalId.get(key);
      if (!thread) return null;
      const directoryEntry = agentThreadBinding(hostDirectory, key, thread);
      const local = localSeatFor(thread);
      const localFailure = Boolean(failedSeat && local && sameStockSeat(failedSeat, local) &&
        failedSeat.deviceId === local.deviceId && failedSeat.assignment === local.assignment &&
        (!directoryEntry || agentAssignment(directoryEntry) === local.assignment));
      if (directoryEntry) {
        const { host } = directoryEntry;
        if (host.isLocalMac) {
          return {
            deviceId: host.deviceId,
            label: host.label,
            isLocalMac: true,
            paired: true,
            online: host.online,
            threadUnavailable: host.online && localFailure,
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
            online: host.online,
            presenceKind: host.presenceKind,
            presenceLabel: host.presenceLabel,
            awaitsIdentity: host.presenceKind === "identity_pending",
          };
        }
        const { binding } = directoryEntry;
        const environmentId = remoteStockEnvironmentId(binding.bindingId, binding.bindingEpoch, host.deviceGeneration);
        const remoteEntry = remote.find((entry) =>
          entry.id === environmentId && entry.hostId === host.deviceId &&
          entry.seatId.toLowerCase() === key && entry.threadId === binding.engineThreadId);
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
          const computerOnline = agentThreads.remotePresenceByHost.get(host.deviceId) === "connected";
          return {
            deviceId: host.deviceId,
            label: host.label,
            isLocalMac: false,
            paired: true,
            online: computerOnline,
            presenceKind: computerOnline ? ("online" as const) : ("offline" as const),
            presenceLabel: computerOnline ? "Online" : "Offline",
            threadUnavailable: computerOnline,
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
      if (local) {
        return {
          deviceId: "local",
          threadUnavailable: localFailure,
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
    [hostDirectory, agentThreads, failedSeat, localSeatFor, remote],
  );

  const liveThreadFor = useCallback((principalId: string) => {
    const placement = agentThreads.byPrincipalId.get(principalId.toLowerCase());
    if (!placement) return null;
    for (const [environmentId, candidate] of agentThreads.environments) {
      if (candidate !== placement) continue;
      const thread = liveThreadByKey.get(environmentId + "\n" + placement.threadId);
      if (thread) return { environmentId, thread };
    }
    return null;
  }, [agentThreads, liveThreadByKey]);

  const agentStatusFor = useCallback(
    (principalId: string): AgentStatusIndicator | null => {
      const resolved = resolveHostPresenceForPrincipal(principalId);
      if (resolved && pendingAgent?.thread.principalId === principalId && !pendingAgent.showConnection) {
        return agentThreadStatusIndicator("connecting", resolved?.label);
      }
      // A host that cannot be reached comes first: nothing else about the agent can be true.
      if (
        resolved &&
        resolved.presenceKind !== "online" &&
        resolved.presenceKind !== "connecting" &&
        resolved.presenceKind !== "offline"
      ) {
        return agentHostStatusIndicator({
          hostLabel: resolved.label,
          presenceLabel: resolved.presenceLabel,
          needsPerson: !("awaitsIdentity" in resolved && resolved.awaitsIdentity),
        });
      }
      if (resolved?.threadUnavailable) {
        return agentThreadUnavailableIndicator(resolved.label);
      }
      // Then what its thread is doing, as the engine says it, wherever that thread is live.
      const live = liveThreadFor(principalId);
      if (live) {
        const work = agentThreadWorkStateFromEngineLabel(resolveThreadStatusPill({ thread: live.thread })?.label);
        if (work) return agentThreadStatusIndicator(work, resolved?.label);
      }
      const hostBinding: HostBindingStatusInput | null = resolved
        ? {
            state: resolved.presenceKind === "connecting" ? "checking" : resolved.online ? "online" : "offline",
            hostLabel: resolved.label,
          }
        : null;
      return agentStatusIndicator(liveOverview, principalId, Date.now(), {}, undefined, null, undefined, hostBinding);
    },
    [liveOverview, liveThreadFor, pendingAgent, resolveHostPresenceForPrincipal],
  );

  const handleOpenDirectAgent = useCallback(
    (target: AgentThread, retry?: NonNullable<typeof pendingAgent>) => {
      if (!contextScopeKey || contextScopeKeyRef.current !== contextScopeKey) return;
      const { principalId, remoteId } = target;
      const thread = agentThreads.placements.get(threadPlacementKey(target));
      // A delayed response cannot follow a reassignment, epoch change or another computer.
      if (!thread || thread.principalId !== principalId || thread.remoteId !== remoteId || thread.channelOnly) {
        setPendingAgent(null);
        return;
      }
      const placement = agentThreadBinding(hostDirectory, principalId, thread);
      const assignment = agentAssignment(placement);
      if (retry && retry.assignment !== assignment) {
        setPendingAgent(null);
        return;
      }
      const localSeat = localSeatFor(thread);
      if (localSeat && !localSeat.channelWakeOnly && (!retry || localSeat.assignment === assignment) &&
          (!placement || (placement.host.online && !placement.binding.channelWakeOnly))) {
        selectLocalSeat(localSeat);
        return;
      }
      if (!placement || !assignment) {
        setPendingAgent(null);
        return;
      }
      const selection = { scopeKey: contextScopeKey, hostDirectory, remote, principalId, placement: thread };
      const decision = resolveDirectAgentRemoteNavigation(selection);
      if (decision.kind === "stock") {
        selectRemoteHost(decision.environmentId, decision.threadId);
        return;
      }
      const kind = placement.host.presenceKind;
      if (decision.kind === "hosts_settings" && kind !== "sign_in_required") {
        if (!retry) openHostsSettings();
        setPendingAgent(null);
        return;
      }
      const discovering = directoryPending || (!remoteId && desktopBridge && !localSeatsLoaded);
      const connecting = findConnectingRemoteStockCandidate(selection);
      const waiting = discovering || connecting || kind === "connecting";
      if (!retry) {
        conversationSeq.current++;
        requestedSeat.current = null;
        setPendingAgent({
          scopeKey: contextScopeKey, originPathname: pathname, thread, assignment, showConnection: !waiting,
        });
      } else if (!waiting && !retry.showConnection) {
        setPendingAgent({ ...retry, showConnection: true });
      }
      if (connecting) {
        try { openRemoteStock(connecting); } catch {
          setPendingAgent((current) => current && !current.showConnection ? { ...current, showConnection: true } : current);
        }
      }
    },
    [contextScopeKey, desktopBridge, directoryPending, hostDirectory, localSeatFor, localSeatsLoaded,
      agentThreads, openHostsSettings, pathname, remote, selectLocalSeat, selectRemoteHost],
  );

  useEffect(() => {
    if (!pendingAgent) return;
    if (pendingAgent.originPathname !== pathname) {
      setPendingAgent(null);
      return;
    }
    handleOpenDirectAgent(pendingAgent.thread, pendingAgent);
  }, [handleOpenDirectAgent, pathname, pendingAgent]);
  useEffect(() => {
    if (!pendingAgent || pendingAgent.showConnection) return;
    const timeout = window.setTimeout(() => {
      setPendingAgent((current) => current === pendingAgent ? { ...current, showConnection: true } : current);
    }, STEADY_POLL_DELAY);
    return () => window.clearTimeout(timeout);
  }, [pendingAgent]);

  // A web redirect reloads the tab. Bind its one-time selection to this first
  // workspace and page. Never interpret saved text as a route or an authority.
  const returnedSelection = useRef<{ key: string; path: string; scope: string } | null>(null);
  useEffect(() => {
    if (!contextScopeKey || !state.activeAccount || !state.activeWorkspaceId) return;
    const key = runtime.takeVerifiedSelection?.(state.activeAccount.loginId, state.activeWorkspaceId);
    if (key) returnedSelection.current = { key, path: pathname, scope: contextScopeKey };
    const saved = returnedSelection.current;
    if (!saved) return;
    if (saved.scope !== contextScopeKey || saved.path !== pathname || pendingAgent) {
      returnedSelection.current = null;
      return;
    }
    if (!hostDirectory.directoryLoaded) return;
    returnedSelection.current = null;
    const target = [...agentThreads.placements.values()].find((thread) =>
      thread.remoteId && !thread.channelOnly && remoteThreadSelection(thread) === saved.key);
    if (target) handleOpenDirectAgent(target);
  }, [runtime, contextScopeKey, pathname, pendingAgent, hostDirectory.directoryLoaded, agentThreads,
    state.activeAccount, state.activeWorkspaceId, handleOpenDirectAgent]);

  const channelAgentFor = useCallback<ChannelAgentResolver>((id) => {
    const key = id.toLowerCase();
    const tone = agentStatusFor(id)?.tone ?? null;
    const thread = agentThreads.byPrincipalId.get(key);
    if (!contextScopeKey || !thread) {
      return { tone, host: null, openThread: null };
    }
    const label = thread.hostLabel;
    const host = label && !/[\/\\\x00-\x1f]/.test(label) ? label : null;
    if (thread.channelOnly) return { tone, host, openThread: null };
    const seat = localSeatFor(thread);
    const selection = { scopeKey: contextScopeKey, hostDirectory, remote, principalId: id, placement: thread };
    const computer = agentThreadBinding(hostDirectory, id, thread)?.host;
    const canOpen = (seat && !seat.channelWakeOnly) || computer?.isLocalMac ||
      computer?.presenceKind === "sign_in_required" || computer?.presenceKind === "offline" ||
      computer?.presenceKind === "identity_pending" ||
      resolveHostPresenceForPrincipal(id, thread)?.threadUnavailable ||
      resolveDirectAgentRemoteNavigation(selection).kind === "stock" || findConnectingRemoteStockCandidate(selection);
    const openThread = canOpen && !liveThreadFor(id)?.thread.archivedAt ? () => handleOpenDirectAgent(thread) : null;
    return { tone, host, openThread };
  }, [agentStatusFor, agentThreads, contextScopeKey, hostDirectory, liveThreadFor, localSeatFor, remote,
    handleOpenDirectAgent, resolveHostPresenceForPrincipal]);

  const openNewAgentDialog = useCallback(() => {
    if (desktopBridge) {
      const hostingState = localHostStatus?.hosting?.state;
      if (
        hostingState === "stopped_by_owner" ||
        hostingState === "foreign_owner" ||
        hostingState === "ambiguous_state"
      ) {
        openHostsSettings();
        return;
      }
      const needsLocalSetup = Boolean(
        localHostStatus?.mode === "embedded" &&
          localHostStatus.engineBundled &&
          localHostStatus.state !== "running",
      );
      if (needsLocalSetup) {
        setDialogState({
          scopeKey: contextScopeKey,
          newNativeAgentOpen: false,
          localHostSetupOpen: true,
          openNewAgentAfterSetup: true,
          invitePersonOpen: false,
        });
        return;
      }
      setDialogState({
        scopeKey: contextScopeKey,
        newNativeAgentOpen: true,
        localHostSetupOpen: false,
        openNewAgentAfterSetup: false,
        invitePersonOpen: false,
      });
      return;
    }
  }, [contextScopeKey, desktopBridge, localHostStatus, openHostsSettings]);

  const openInvitePersonDialog = useCallback(() => {
    setDialogState({
      scopeKey: contextScopeKey,
      newNativeAgentOpen: false,
      localHostSetupOpen: false,
      openNewAgentAfterSetup: false,
      invitePersonOpen: true,
    });
  }, [contextScopeKey]);

  const handleNativeAgentLaunched = useCallback(
    async (launched: LaunchNativeAgentResult) => {
      setDirectoryRefreshVersion((v) => v + 1);
      if (launched.engineThreadId && contextScopeKey && contextScopeKeyRef.current === contextScopeKey) {
        const nextSeat: LocalSeatThread = {
          seatId: launched.principalId,
          threadId: launched.engineThreadId,
          label: launched.name,
        };
        setPendingLaunchedSeat({ scopeKey: contextScopeKey, seat: nextSeat });
        selectLocalSeat(nextSeat);
      }
      void runtime.controller.refreshPeople().catch(() => {});
    },
    [contextScopeKey, runtime, selectLocalSeat],
  );

  const refreshOwnerDirectory = useCallback(() => {
    setDirectoryRefreshVersion((v) => v + 1);
  }, []);

  const ownerDirectoryValue = useMemo(
    () => ({
      snapshot: hostDirectory,
      remotePresenceByHost: agentThreads.remotePresenceByHost,
      refresh: refreshOwnerDirectory,
      pending: directoryPending,
    }),
    [hostDirectory, agentThreads.remotePresenceByHost, refreshOwnerDirectory, directoryPending],
  );

  const shellDialogActions = useMemo<CompanyShellDialogActions>(
    () => ({
      ...(desktopBridge ? { openNewAgent: openNewAgentDialog } : {}),
      openInvitePerson: openInvitePersonDialog,
      agentStatusFor,
      openThreadFor: (id) => channelAgentFor(id).openThread,
      channelOnly: (id) => agentThreads.byPrincipalId.get(id.toLowerCase())?.channelOnly === true,
      openSettingsSection,
      renameAgent: renameAgentWithEngineSync,
      beginAgentRemoval: beginCompositeAgentRemoval,
      archiveRemovedAgentThread,
      showMenu: showStockMenu,
    }),
    [
      archiveRemovedAgentThread,
      beginCompositeAgentRemoval,
      agentStatusFor,
      channelAgentFor,
      agentThreads,
      desktopBridge,
      openInvitePersonDialog,
      openNewAgentDialog,
      openSettingsSection,
      renameAgentWithEngineSync,
    ],
  );

  const activeNativeDirectAgent = useMemo(() => {
    if (matchingLocalThread) {
      const activeSeat = pooledLocalMatch?.seat ?? stage.staged ?? null;
      if (activeSeat) {
        const seat = rosterByPrincipalId.get(activeSeat.seatId.toLowerCase());
        return { principalId: activeSeat.seatId, name: seat?.name ?? activeSeat.label };
      }
    }
    if (remoteMatch) {
      const seat = rosterByPrincipalId.get(remoteMatch.seatId.toLowerCase());
      return { principalId: remoteMatch.seatId, name: seat?.name ?? remoteMatch.label };
    }
    return null;
  }, [matchingLocalThread, pooledLocalMatch, remoteMatch, rosterByPrincipalId, stage.staged]);

  const pendingPlacement = pendingAgent?.showConnection && pendingAgent.originPathname === pathname
    ? agentThreads.placements.get(threadPlacementKey(pendingAgent.thread)) : null;
  const connection = pendingPlacement && !pendingPlacement.channelOnly &&
    pendingPlacement.principalId === pendingAgent?.thread.principalId &&
    pendingPlacement.remoteId === pendingAgent.thread.remoteId
    ? agentThreadBinding(hostDirectory, pendingPlacement.principalId, pendingPlacement) : null;
  const connectionAgent = connection && agentAssignment(connection) === pendingAgent?.assignment
    ? rosterByPrincipalId.get(connection.binding.principalId.toLowerCase()) : null;
  const computerConnected = Boolean(connection &&
    agentThreads.remotePresenceByHost.get(connection.host.deviceId) === "connected");
  // A directory refresh can leave the same failed registration offline until
  // the next heartbeat. A deliberate retry can reopen just this exact relay.
  const retryEntry = computerConnected && connectionAgent && pendingPlacement
    ? remote.find((entry) => entry.presence === "offline" && entry.id === pendingPlacement.remoteId &&
        entry.hostId === pendingPlacement.hostId && entry.threadId === pendingPlacement.threadId &&
        entry.seatId.toLowerCase() === pendingPlacement.principalId.toLowerCase() &&
        isPairedRemoteStockBindingAdmitted({ scopeKey: contextScopeKey, hostDirectory, entry }))
    : null;
  const retryThread = retryEntry ? async () => {
    if (contextScopeKeyRef.current !== contextScopeKey || hostDirectoryRef.current !== hostDirectory ||
        !remoteStockEnvironments().includes(retryEntry)) {
      refreshOwnerDirectory();
      return;
    }
    await openRemoteStock(retryEntry).registration;
  } : undefined;
  const pendingThreads = threadsAwaitingShell(agentThreads, (environmentId, threadId) =>
    liveThreadByKey.has(`${environmentId}\n${threadId}`),
  ).map((thread) => {
    const agent = rosterByPrincipalId.get(thread.principalId.toLowerCase());
    if (!agent) return null;
    const computer = resolveHostPresenceForPrincipal(thread.principalId, thread);
    const waiting = pendingAgent && !pendingAgent.showConnection && threadPlacementKey(pendingAgent.thread) === threadPlacementKey(thread);
    const presence = waiting ? "connecting" : computer?.presenceKind ?? "connecting";
    const active = activeNativeDirectAgent?.principalId === thread.principalId && routeThread === thread.threadId &&
      (thread.remoteId ? routeEnvironment === thread.remoteId : matchingLocalThread);
    const label = presence === "sign_in_required" ? computer?.online ? null : "Offline" :
      computer?.threadUnavailable ? "Unavailable" :
      waiting || presence === "connecting" ? "Connecting" : presence === "online" ? null : computer?.presenceLabel;
    return (
      <li key={threadPlacementKey(thread)} className="list-none">
        <button type="button" data-pending-thread="" aria-current={active ? "page" : undefined}
          className="flex w-full min-w-0 flex-col gap-0.5 rounded-row px-2 py-1.5 text-left text-sm hover:bg-subtle aria-[current=page]:bg-active"
          onClick={() => handleOpenDirectAgent(thread)}>
          <span className="flex w-full min-w-0 items-baseline justify-between gap-2">
            <span className="truncate font-medium">{agent.name}</span>
            {label ? <span className="shrink-0 text-xs text-ink-muted">{label}</span> :
              presence === "sign_in_required" && <LockKeyholeIcon className="size-3.5 shrink-0 self-center text-ink-muted"
                role="img" aria-label={runtime.desktopAuth ? "Verify this Mac" : "Verify this browser"} />}
          </span>
          <span data-slot="sidebar-agent-host" data-agent-host-label={thread.hostLabel}
            data-host-presence={presence} className="truncate text-xs text-ink-muted">{thread.hostLabel}</span>
        </button>
      </li>
    );
  });

  const resolvePrincipalIdForThreadRef = useCallback(
    (ref: { readonly environmentId: string; readonly threadId: string }): string | null => {
      const placement = agentThreads.environments.get(ref.environmentId);
      return placement?.threadId === ref.threadId ? placement.principalId : null;
    },
    [agentThreads.environments],
  );

  useEffect(() => registerCommonSwarmNewAgentHandler(openNewAgentDialog), [openNewAgentDialog]);

  const [channelPicker, setChannelPicker] = useState<ChannelPicker | null>(null);
  const resolveThreadRef = useRef(resolvePrincipalIdForThreadRef);
  resolveThreadRef.current = resolvePrincipalIdForThreadRef;
  const channelMenuFor = useRef<ChannelMenuFactory>(() => null);
  channelMenuFor.current = (ref) => {
    const principalId = resolvePrincipalIdForThreadRef(ref);
    const pinned = runtime.accounts.pinContext();
    if (!principalId || !pinned?.workspaceId ||
        formatOwnerDirectoryScopeKey(pinned.loginId, pinned.workspaceId, pinned.viewGeneration) !== contextScopeKey) return null;
    const { controller } = runtime;
    const agent = controller.getState().roster.find((seat) => seat.principalId === principalId);
    if (!agent || agent.ownerUserId !== pinned.userId || agent.transport !== "local" || agent.isThreadAgent === false) return null;
    const hostLabel = agentThreads.environments.get(ref.environmentId)?.hostLabel;
    const isCurrent = () => {
      const live = controller.getState();
      return contextScopeKeyRef.current === contextScopeKey && pinned.isCurrent(pinned.workspaceId) &&
        live.activeAccount?.loginId === pinned.loginId && live.activeAccount.userId === pinned.userId &&
        live.activeWorkspaceId === pinned.workspaceId && resolveThreadRef.current(ref) === principalId &&
        live.roster.some((seat) => seat.principalId === principalId && seat.ownerUserId === agent.ownerUserId &&
          seat.name === agent.name && seat.transport === "local" && seat.isThreadAgent !== false);
    };
    if (!isCurrent()) return null;
    return threadChannelMenu({
      principalId, controller, isCurrent,
      readPermissions: () => readChannelPermissions(runtime.connection, pinned, controller.getState()),
      label: hostLabel ? `${agent.name} · ${hostLabel}` : agent.name,
      open: (channelId) => actions.selectFeed({ kind: "channel", channelId }),
    }, setChannelPicker, (title) => toastManager.add({ type: "error", title }));
  };

  const threadMenuActionImplRef = useRef<
    (
      action: CommonSwarmThreadActionMenuId,
      threadRef: { readonly environmentId: string; readonly threadId: string },
    ) => void
  >(() => {});
  threadMenuActionImplRef.current = (action, threadRef) => {
    const principalId = resolvePrincipalIdForThreadRef(threadRef);
    if (!principalId) return;
    if (action === "cs-agent-settings") {
      clearStockSeatSelection();
      void navigate({ to: "/company/roster", search: { agent: principalId } });
      return;
    }
    if (action === "cs-copy-agent-link") {
      const location = typeof window === "undefined" ? null : window.location;
      const link = navAgentLink(principalId, location, import.meta.env.BASE_URL);
      if (!link) return;
      void copyTextToClipboard(link).then((copied) => {
        toastManager.add({
          type: copied ? "info" : "error",
          title: copied ? "Copied agent link" : "Could not copy agent link",
        });
      });
      return;
    }
    if (action === "cs-remove-agent") {
      actions.removeAgent?.(principalId, null, threadRef);
    }
  };

  const threadRenameImplRef = useRef<
    (
      threadRef: { readonly environmentId: string; readonly threadId: string },
      nextName: string,
      registeredScope: string,
    ) => Promise<CommonSwarmThreadRenameResult>
  >(async () => {
    throw new StaleRenameScopeError();
  });
  threadRenameImplRef.current = async (threadRef, nextName, registeredScope) => {
    if (!registeredScope || contextScopeKeyRef.current !== registeredScope) {
      throw new StaleRenameScopeError();
    }
    const pinned = runtime.accounts.pinContext();
    const activeWorkspaceId = runtime.controller.getState().activeWorkspaceId;
    if (!pinned?.workspaceId || !activeWorkspaceId || pinned.workspaceId !== activeWorkspaceId) {
      throw new StaleRenameScopeError();
    }
    const principalId = resolvePrincipalIdForThreadRef(threadRef);
    if (!principalId) {
      const shell = stockReadThreadShell({
        environmentId: EnvironmentId.make(threadRef.environmentId),
        threadId: ThreadId.make(threadRef.threadId),
      });
      if (shell?.lineage.relationshipToParent === "subagent") {
        return { kind: "passthrough_subagent" };
      }
      throw new Error("This agent is no longer available in the active workspace.");
    }
    const trimmed = nextName.trim();
    if (!trimmed) {
      throw new Error("Agent name cannot be empty.");
    }
    try {
      await runtime.controller.renameAgent(principalId, trimmed);
    } catch (error) {
      if (contextScopeKeyRef.current !== registeredScope || !pinned.isCurrent(pinned.workspaceId)) {
        throw new StaleRenameScopeError();
      }
      throw new Error(renameRefusal(error).message);
    }
    if (
      contextScopeKeyRef.current !== registeredScope ||
      !pinned.isCurrent(pinned.workspaceId) ||
      resolvePrincipalIdForThreadRef(threadRef) !== principalId
    ) {
      throw new StaleRenameScopeError();
    }
    const accepted =
      runtime.controller.getState().roster.find((row) => row.principalId === principalId)?.name?.trim() ||
      trimmed;
    return { kind: "accepted", name: accepted };
  };

  useLayoutEffect(() => {
    const registeredScope = contextScopeKey;
    if (!registeredScope) {
      const cleanupMenu = registerCommonSwarmThreadMenuHandler(null, "");
      const cleanupRename = registerCommonSwarmThreadRenameHandler(null, "");
      return () => {
        cleanupMenu();
        cleanupRename();
      };
    }
    const cleanupMenu = registerCommonSwarmThreadMenuHandler(
      (action: CommonSwarmThreadActionMenuId, threadRef, openingScopeKey) => {
        if (
          !registeredScope ||
          openingScopeKey !== registeredScope ||
          contextScopeKeyRef.current !== registeredScope
        ) {
          return;
        }
        threadMenuActionImplRef.current(action, threadRef);
      },
      registeredScope,
      (ref) => channelMenuFor.current(ref),
    );
    const cleanupRename = registerCommonSwarmThreadRenameHandler(
      async (threadRef, nextName, openingScopeKey) => {
        if (
          !registeredScope ||
          openingScopeKey !== registeredScope ||
          contextScopeKeyRef.current !== registeredScope
        ) {
          throw new StaleRenameScopeError();
        }
        return threadRenameImplRef.current(threadRef, nextName, registeredScope);
      },
      registeredScope,
    );
    return () => {
      cleanupMenu();
      cleanupRename();
    };
  }, [contextScopeKey]);

  const effectiveSection = matchingThread ? "channels" : routeSectionForPathname(pathname, state.section);
  const conversations = useMemo(
    () => state.conversations.filter((dm) => isPeopleConversation(dm, state.activeAccount?.userId)),
    [state.conversations, state.activeAccount?.userId],
  );
  const shellState = useMemo(
    () => ({ ...state, section: effectiveSection, roster: agentThreads.roster, conversations }),
    [effectiveSection, state, agentThreads.roster, conversations],
  );
  const feed = state.activeFeed;
  const activeChannel = pathname === "/company/channels" && contextScopeKey && feed?.kind === "channel"
    ? state.channels.find((channel) => channel.channelId === feed.channelId)
    : null;
  const channelScope = activeChannel ? JSON.stringify([contextScopeKey, activeChannel.channelId]) : null;
  const channelTools = useChannelTools(channelScope, channelAccess);
  const rawStage = isSettingsRoute || isUsageRoute || isWorkflowsRoute || isLocalSourceControlRoute || matchingThread;
  const showSidebar = pathname !== "/welcome";
  const stageContent = showPage && (!remoteMatch || remoteMatch.presence === "connected") ? props.children : null;

  return (
    <OwnerHostDirectoryProvider value={ownerDirectoryValue}>
      <CompanyShellActionsProvider value={shellDialogActions}>
      <CompanyWorkspace runtime={runtime} state={shellState}>
      <ChannelAgentProvider value={channelAgentFor}>
      <ChannelToolsProvider value={channelTools}>
      <LazyCommandPalette threads={agentThreads}>
      <AppShell
        channelLead={activeChannel && <ChannelLeadControl key={channelScope} channel={activeChannel}
          state={shellState} access={channelAccess} viewerRole={channelViewerRole(state)} />}
        headerActions={activeChannel && <ChannelHeaderActions key={channelScope} channel={activeChannel} state={shellState} controller={runtime.controller} />}
        state={shellState}
        actions={actions}
        invitationCount={0}
        directAgent={activeNativeDirectAgent}
        liveOverview={liveOverview}
        scopeKey={contextScopeKey}
        agentStatusFor={agentStatusFor}
        agentThreads={agentThreads}
        pendingThreads={pendingThreads}
        hideInvitations
        extraNavItems={extraNavItems}
        navParts={STOCK_NAV_PARTS}
        footerExtra={<DesktopUpdateControl />}
        onOpenDirectPerson={handleOpenDirectPerson}
        {...(desktopBridge ? { onAddNewAgent: openNewAgentDialog } : {})}
        onInvitePerson={openInvitePersonDialog}
        rawStage={rawStage}
        showSidebar={showSidebar}
        selectFeedOwnsNavigation
      >
        {stageContent}
      </AppShell>
      </LazyCommandPalette>
      </ChannelToolsProvider>
      </ChannelAgentProvider>
      </CompanyWorkspace>

      {connection && connectionAgent && pendingAgent && (
        <Suspense fallback={null}>
          <LazyAgentConnectionDialog
            key={pendingAgent.assignment}
            target={{ name: connectionAgent.name, host: connection.host, localStatus: localHostStatus,
              computerConnected, ...(retryThread ? { retryThread } : {}),
              bridge: desktopBridge, selection: remoteThreadSelection(pendingAgent.thread) }}
            onRefresh={refreshOwnerDirectory}
            refreshing={directoryPending}
            onClose={() => setPendingAgent(null)}
          />
        </Suspense>
      )}
      {desktopBridge && activeDialogs.localHostSetupOpen ? (
        <Suspense fallback={null}>
          <LazyLocalHostSetupDialog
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
        </Suspense>
      ) : null}

      {desktopBridge && activeDialogs.newNativeAgentOpen ? (
        <Suspense fallback={null}>
          <LazyNewNativeAgentDialog
            providerIcon={StockProviderIcon}
            open={activeDialogs.newNativeAgentOpen}
            bridge={desktopBridge}
            hostStatus={localHostStatus}
            runtime={runtime}
            contextScopeKey={contextScopeKey}
            workspaceId={state.activeWorkspaceId}
            workspaceName={activeWorkspaceName}
            onLaunched={handleNativeAgentLaunched}
            onClose={() =>
              setDialogState((prev) => ({
                ...prev,
                scopeKey: contextScopeKey,
                newNativeAgentOpen: false,
              }))
            }
          />
        </Suspense>
      ) : null}

      {channelPicker?.session.isCurrent() && (
        <AgentChannelPicker picker={channelPicker} onClose={() => setChannelPicker(null)} />
      )}
      {agentRemoval.dialog}

      {activeDialogs.invitePersonOpen ? (
        <Suspense fallback={null}>
          <LazyInvitePersonDialog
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
        </Suspense>
      ) : null}
      </CompanyShellActionsProvider>
    </OwnerHostDirectoryProvider>
  );
}

export function AppSidebarLayout(props: ComponentProps<typeof StockLayout>) {
  const navigate = useNavigate();
  const threadRoute = useLocation({
    select: (location) => Boolean(decodeThreadRoutePathname(location.pathname).threadId),
  });
  const redirect = useCallback(() => {
    void navigate({ to: "/company/channels", replace: true });
  }, [navigate]);
  return (
    <CompanyLayout
      desktopLayout
      onScopeUnavailable={threadRoute ? redirect : undefined}
      updateControl={<DesktopUpdateControl />}
    >
      <CompanyShellFrame {...props} />
    </CompanyLayout>
  );
}
