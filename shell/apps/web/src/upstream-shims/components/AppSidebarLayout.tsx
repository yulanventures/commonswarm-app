import { BarChart3Icon, CircleDotIcon, GitPullRequestIcon, SettingsIcon, WorkflowIcon } from "lucide-react";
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
  useCompanyScopeKey,
  useCompanyWorkspace,
  useLocalSeatThreads,
  useStockRemoteDirectory,
  type CompanySettingsSectionId,
  type CompanyShellDialogActions,
  type LocalSeatThread,
} from "#company";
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
import type { ActiveFeedTarget, ShellWorkspaceSection } from "../../../../../packages/contracts/src/index.ts";
import {
  agentHostStatusIndicator,
  agentStatusIndicator,
  agentThreadStatusIndicator,
  agentThreadUnavailableIndicator,
  agentThreadWorkStateFromEngineLabel,
  renameRefusal,
  type AgentRemovalQuestion,
  type AgentStatusIndicator,
  type HostBindingStatusInput,
  type SidebarAgentRowDetail,
  type SidebarHostFilterOption,
} from "../../../../../packages/runtime/src/index.ts";
import { AgentChannelPicker } from "../../agents/AgentChannelPicker.tsx";
import { readChannelPermissions, type ChannelPicker } from "../../agents/agent-channels.ts";
import { threadChannelMenu } from "../lib/agent-channel-menu.ts";
import { useAgentRemoval } from "../../agents/AgentRemoval.tsx";
import {
  detectDesktopOnboardingBridge,
  type DesktopLocalHostStatusSnapshot,
  type LaunchNativeAgentResult,
} from "../../agents/desktop-onboarding.ts";

const LazyAddAgentDialog = lazy(() =>
  import("../../agents/AddAgentDialog.tsx").then((m) => ({ default: m.AddAgentDialog })),
);
const LazyLocalHostSetupDialog = lazy(() =>
  import("../../agents/LocalHostSetupDialog.tsx").then((m) => ({ default: m.LocalHostSetupDialog })),
);
const LazyNewNativeAgentDialog = lazy(() =>
  import("../../agents/NewNativeAgentDialog.tsx").then((m) => ({ default: m.NewNativeAgentDialog })),
);
const LazyInvitePersonDialog = lazy(() =>
  import("../../invitations/InvitePersonDialog.tsx").then((m) => ({ default: m.InvitePersonDialog })),
);
import {
  EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT,
  canKeepActiveRemoteStockRoute,
  canNavigateToRemoteStockEntry,
  countHostsNeedingAttention,
  findConnectingRemoteStockCandidate,
  formatOwnerDirectoryScopeKey,
  hostAwaitsIdentity,
  resolveDirectAgentRemoteNavigation,
} from "../../company/host-directory-view.ts";
import { Button } from "../../kit/index.ts";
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
import { observeRemoteStock, openRemoteStock, remoteStockEnvironments, STEADY_POLL_DELAY } from "../lib/stock-remote";
import {
  registerCommonSwarmNewAgentHandler,
  registerCommonSwarmThreadMenuHandler,
  registerCommonSwarmThreadRenameHandler,
  StaleRenameScopeError,
  type ChannelMenuFactory,
  type CommonSwarmThreadActionMenuId,
  type CommonSwarmThreadRenameResult,
} from "../lib/stock-sidebar-bridge";
import { filterThreadPinningShells } from "../state/entities";

// Every thread of every environment that is enabled right now: the local ones and each
// connected host. Nothing is opened to read them.
const subscribeThreadShells = (notify: () => void) =>
  appAtomRegistry.subscribe(environmentThreadShells.threadShellsAtom, notify);
const readThreadShells = () => appAtomRegistry.get(environmentThreadShells.threadShellsAtom);
const subscribeProviders = (notify: () => void) =>
  appAtomRegistry.subscribe(environmentPresentations.providersByEnvironmentAtom, notify);
const readProviders = () => appAtomRegistry.get(environmentPresentations.providersByEnvironmentAtom);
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
    readonly failedSeatId: string | null;
  }>(() => ({
    scopeKey: contextScopeKey,
    stage: EMPTY_STOCK_SEAT_STAGE,
    failedSeatId: null,
  }));
  const stageStateRef = useRef<{
    readonly scopeKey: string;
    readonly stage: StockSeatStage<LocalSeatThread>;
  }>({ scopeKey: contextScopeKey, stage: EMPTY_STOCK_SEAT_STAGE });
  const contextScopeKeyRef = useRef(contextScopeKey);
  contextScopeKeyRef.current = contextScopeKey;
  const selectionSeqRef = useRef(0);
  const stage: StockSeatStage<LocalSeatThread> =
    contextScopeKey && scopedStage.scopeKey === contextScopeKey
      ? scopedStage.stage
      : EMPTY_STOCK_SEAT_STAGE;
  /** The local seat whose thread could not be opened on this computer. */
  const failedSeatId: string | null =
    contextScopeKey && scopedStage.scopeKey === contextScopeKey
      ? scopedStage.failedSeatId
      : null;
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
  const environmentId = liveRegistration?.environmentId;
  const remote = useSyncExternalStore(observeRemoteStock, remoteStockEnvironments);
  const threadShells = useSyncExternalStore(subscribeThreadShells, readThreadShells);
  const liveThreadByKey = useMemo(
    () => new Map(threadShells.map((thread) => [`${thread.environmentId}\n${thread.id}`, thread])),
    [threadShells],
  );
  const providersByEnvironment = useSyncExternalStore(subscribeProviders, readProviders);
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
  const rawRemoteMatch = remote.find((host) => host.id === routeEnvironment && host.threadId === routeThread);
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
    () => JSON.stringify(rawSeats.map((seat) => [seat.seatId, seat.threadId, seat.label, Boolean(seat.channelWakeOnly)])),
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
  // Pull requests and issues read through the live local registration, so they show only with one.
  const localCapabilities = environmentId
    ? serverConfigs.get(EnvironmentId.make(environmentId))?.environment.capabilities
    : undefined;
  const localPullRequests = localCapabilities?.pullRequests === true;
  const localIssues = localCapabilities?.issues === true;
  const isPullRequestsRoute = pathname === "/pull-requests" || pathname.startsWith("/pull-requests/");
  const isIssuesRoute = pathname === "/issues" || pathname.startsWith("/issues/");
  const isLocalSourceControlRoute = isStockSourceControlRoute(pathname) && Boolean(liveRegistration);
  const showPage = pathname.startsWith("/company/") || isSettingsRoute || isUsageRoute || isWorkflowsRoute ||
    isLocalSourceControlRoute || matchingThread;
  const draftScope = useCompanyScopeKey(
    remoteMatch?.id ??
      (matchingLocalThread
        ? (stagedRegistration?.environmentId ?? pooledLocalMatch?.entry.environmentId)
        : undefined),
  );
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

  const [pendingRemoteSelectionState, setPendingRemoteSelection] = useState<{
    readonly scopeKey: string;
    readonly originPathname: string;
    readonly environmentId: string;
    readonly threadId: string;
    readonly principalId: string;
  } | null>(null);
  const pendingRemoteSelection =
    pendingRemoteSelectionState && pendingRemoteSelectionState.scopeKey === contextScopeKey
      ? pendingRemoteSelectionState
      : null;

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
    const context = {
      loginId: pinned.loginId,
      workspaceId,
      viewGeneration: pinned.viewGeneration,
    };
    let active = true;
    let revision = 0;
    const read = async () => {
      const current = ++revision;
      await runtime.desktopAuth?.waitForPendingSync();
      if (!active || !pinned.isCurrent(workspaceId)) return;
      const res = await desktopBridge.getLocalHostStatus({ context });
      if (active && current === revision && pinned.isCurrent(workspaceId)) {
        setLocalHostState({ scopeKey: contextScopeKey, status: res.ok ? res.data : null });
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
        failedSeatId:
          scopeChanged || step.release || step.register
            ? null
            : current.scopeKey === scopeKey
              ? current.failedSeatId
              : null,
      }));
    } else if (step.release || step.register) {
      setScopedStage((current) =>
        current.scopeKey === scopeKey && current.failedSeatId === null
          ? current
          : { scopeKey, stage: step.stage, failedSeatId: null },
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
        setScopedStage((current) =>
          current.scopeKey === requestScopeKey && sameStockSeat(current.stage.live, seat)
            ? { ...current, failedSeatId: ok ? null : seat.seatId }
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
  // Keep up to 16 writable local bound seats pooled for live sidebar status, icons, and triage.
  // Exclude channelWakeOnly read-only seats so they never populate background "Local" environments
  // that hijack Settings -> Providers with limited permissions, and exclude the active foreground
  // seat (owned by selectStockSeat; stock-ipc preserves foregroundKey).
  const backgroundPoolSeats = useMemo(
    () =>
      pooledBaseSeats.filter(
        (seat) =>
          seat.channelWakeOnly !== true &&
          (!stage.live || !sameStockSeat(seat, stage.live)),
      ),
    [pooledBaseSeats, stage.live],
  );
  const backgroundPoolKey = useMemo(
    () => JSON.stringify(backgroundPoolSeats.map((seat) => [seat.seatId, seat.threadId, seat.label])),
    [backgroundPoolSeats],
  );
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
  }, [backgroundPoolKey, backgroundPoolSeats, contextScopeKey]);
  // Promoting a pooled local seat opened directly through the upstream sidebar keeps foreground semantics.
  useEffect(() => {
    if (!pooledLocalMatch) return;
    if (
      stageStateRef.current.scopeKey === contextScopeKey &&
      sameStockSeat(stageStateRef.current.stage.staged, pooledLocalMatch.seat)
    ) {
      return;
    }
    applySeatIntent({ kind: "open", seat: pooledLocalMatch.seat });
  }, [applySeatIntent, contextScopeKey, pooledLocalMatch]);
  // Navigation follows the current scope's staged seat and matched registration only: a
  // registration that comes back while on Settings or Usage, or after a scope switch, pulls nobody.
  useEffect(() => {
    if (!contextScopeKey || !stage.staged || !stagedRegistration) return;
    void navigate({
      to: "/$environmentId/$threadId",
      params: {
        environmentId: EnvironmentId.make(stagedRegistration.environmentId),
        threadId: ThreadId.make(stage.staged.threadId),
      },
    });
  }, [contextScopeKey, navigate, stage.staged, stagedRegistration]);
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
    setPendingLaunchedSeat(null);
    setPendingRemoteSelection(null);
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
      setPendingRemoteSelection(null);
      applySeatIntent({ kind: "leave" });
    }
    syncStockHostFallback();
  }, [applySeatIntent, contextScopeKey, desktopBridge, isWorkflowsRoute]);
  useLayoutEffect(() => {
    setStockDraftScope(draftScope);
    return () => setStockDraftScope(undefined);
  }, [draftScope, remoteMatch?.marker]);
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
    setPendingRemoteSelection(null);
    applySeatIntent({ kind: "leave" });
  }, [applySeatIntent]);

  /** Settings and Usage: off the stage, registration kept. */
  const parkStockSeat = useCallback(() => {
    setPendingRemoteSelection(null);
    applySeatIntent({ kind: "park" });
  }, [applySeatIntent]);

  const selectLocalSeat = useCallback((seat: LocalSeatThread) => {
    setPendingRemoteSelection(null);
    applySeatIntent({ kind: "open", seat });
  }, [applySeatIntent]);

  const selectRemoteHost = useCallback((hostId: string, threadId: string) => {
    setPendingRemoteSelection(null);
    const candidate = remote.find((entry) => entry.id === hostId && entry.threadId === threadId);
    if (!canNavigateToRemoteStockEntry({ scopeKey: contextScopeKey, hostDirectory, entry: candidate })) {
      return;
    }
    clearStockSeatSelection();
    void navigate({
      to: "/$environmentId/$threadId",
      params: { environmentId: EnvironmentId.make(hostId), threadId: ThreadId.make(threadId) },
    });
  }, [clearStockSeatSelection, contextScopeKey, hostDirectory, navigate, remote]);

  useEffect(() => {
    if (!pendingRemoteSelection || !contextScopeKey) return;
    if (pathname !== pendingRemoteSelection.originPathname) {
      setPendingRemoteSelection(null);
      return;
    }
    const candidate = remote.find(
      (entry) =>
        entry.id === pendingRemoteSelection.environmentId &&
        entry.threadId === pendingRemoteSelection.threadId,
    );
    if (canNavigateToRemoteStockEntry({ scopeKey: contextScopeKey, hostDirectory, entry: candidate })) {
      selectRemoteHost(pendingRemoteSelection.environmentId, pendingRemoteSelection.threadId);
      return;
    }
    const stillConnecting = findConnectingRemoteStockCandidate({
      scopeKey: contextScopeKey,
      hostDirectory,
      remote,
      principalId: pendingRemoteSelection.principalId,
    });
    if (!stillConnecting || stillConnecting.id !== pendingRemoteSelection.environmentId) {
      setPendingRemoteSelection(null);
    }
  }, [contextScopeKey, hostDirectory, pathname, pendingRemoteSelection, remote, selectRemoteHost]);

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
    openAgentDirectMessage: (principalId: string) => {
      clearStockSeatSelection();
      const existing = state.conversations.find((conversation) => conversation.peerAgentId === principalId);
      if (existing) {
        void runtime.controller.selectFeed({ kind: "conversation", conversationId: existing.conversationId });
        void navigate({ to: "/company/dms" });
        return;
      }
      void (runtime.controller.openAgentDirectMessage?.(principalId) ?? Promise.resolve()).then(() => {
        void navigate({ to: "/company/dms" });
      });
    },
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
            presenceKind: host.presenceKind,
            presenceLabel: host.presenceLabel,
            awaitsIdentity: hostAwaitsIdentity(host),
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

  /** The agent's bound thread in an environment that is live right now, or null. */
  const liveThreadFor = useCallback(
    (principalId: string) => {
      const key = principalId.toLowerCase();
      const localSeat = localSeatByPrincipalId.get(key);
      if (localSeat) {
        const localEnv =
          (liveRegistration && sameStockSeat(liveRegistration, localSeat) ? liveRegistration : null) ??
          localStockEnvironments.find(
            (entry) =>
              entry.kind === "seat" &&
              entry.scopeKey === contextScopeKey &&
              sameStockSeat(entry, localSeat),
          ) ??
          null;
        if (!localEnv) return null;
        const thread = liveThreadByKey.get(`${localEnv.environmentId}\n${localSeat.threadId}`);
        return thread ? { environmentId: localEnv.environmentId, thread } : null;
      }
      // The same fence that admits navigation: this scope's directory, a paired host, a live binding.
      const entry = remote.find(
        (candidate) =>
          candidate.seatId.toLowerCase() === key &&
          canNavigateToRemoteStockEntry({ scopeKey: contextScopeKey, hostDirectory, entry: candidate }),
      );
      if (!entry) return null;
      const thread = liveThreadByKey.get(`${entry.id}\n${entry.threadId}`);
      return thread ? { environmentId: entry.id, thread } : null;
    },
    [contextScopeKey, hostDirectory, liveRegistration, liveThreadByKey, localSeatByPrincipalId, localStockEnvironments, remote],
  );

  const agentDetailFor = useCallback(
    (principalId: string): SidebarAgentRowDetail | null => {
      const key = principalId.toLowerCase();
      const seat = rosterByPrincipalId.get(key);
      const live = liveThreadFor(principalId);
      // The live thread says which provider runs it. Without one, the roster's model text may
      // name it (the row resolver reads that).
      const liveInstanceId = live ? (live.thread.runtime?.providerInstanceId ?? live.thread.modelSelection.instanceId) : null;
      const liveProvider = live
        ? (providersByEnvironment.get(EnvironmentId.make(live.environmentId))?.find((provider) => provider.instanceId === liveInstanceId) ?? null)
        : null;
      const liveModel = live?.thread.modelSelection.model ?? null;
      const modelLabel =
        (liveModel ? (liveProvider?.models.find((model) => model.slug === liveModel)?.name ?? liveModel) : null) ??
        seat?.model ??
        null;
      const resolved = resolveHostPresenceForPrincipal(principalId);
      if (!resolved) return null;
      return {
        agentKind: "thread",
        hostId: resolved.deviceId,
        hostLabel: resolved.label,
        hostOnline: resolved.online,
        hostPresenceKind: resolved.presenceKind,
        hostPresenceLabel: resolved.presenceLabel,
        isLocalMac: resolved.isLocalMac,
        modelLabel,
        threadId:
          live?.thread.id ??
          localSeatByPrincipalId.get(key)?.threadId ??
          hostDirectory.bindingsByPrincipalId.get(key)?.binding.engineThreadId ??
          null,
        ...(live ? { threadTitle: live.thread.title, branchLabel: live.thread.branch } : {}),
        ...(liveProvider
          ? {
              providerKind: String(liveProvider.driver),
              providerLabel: liveProvider.displayName ?? live?.thread.runtime?.providerName ?? String(liveProvider.driver),
            }
          : {}),
      };
    },
    [hostDirectory.bindingsByPrincipalId, liveThreadFor, localSeatByPrincipalId, providersByEnvironment, resolveHostPresenceForPrincipal, rosterByPrincipalId],
  );

  const agentStatusFor = useCallback(
    (principalId: string): AgentStatusIndicator | null => {
      const resolved = resolveHostPresenceForPrincipal(principalId);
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
      if (failedSeatId !== null && failedSeatId.toLowerCase() === principalId.toLowerCase()) {
        return agentThreadUnavailableIndicator(resolved?.label);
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
    [failedSeatId, liveOverview, liveThreadFor, resolveHostPresenceForPrincipal],
  );

  const channelAgentFor = useCallback<ChannelAgentResolver>((id) => {
    const key = id.toLowerCase();
    const tone = agentStatusFor(id)?.tone ?? null;
    const agent = rosterByPrincipalId.get(key);
    if (!contextScopeKey || !agent || agent.ownerUserId !== state.activeAccount?.userId) {
      return { tone, host: null, openThread: null };
    }
    const label = resolveHostPresenceForPrincipal(id)?.label;
    const host = label && !/[\/\\\x00-\x1f]/.test(label) ? label : null;
    const seat = localSeatByPrincipalId.get(key);
    const decision = resolveDirectAgentRemoteNavigation({
      scopeKey: contextScopeKey, hostDirectory, remote, principalId: id,
    });
    const open = seat && !seat.channelWakeOnly ? () => selectLocalSeat(seat)
      : decision.kind === "stock" ? () => selectRemoteHost(decision.environmentId, decision.threadId) : null;
    const openThread = open && !liveThreadFor(id)?.thread.archivedAt ? () => {
      if (contextScopeKeyRef.current === contextScopeKey) open();
    } : null;
    return { tone, host, openThread };
  }, [agentStatusFor, contextScopeKey, hostDirectory, liveThreadFor, localSeatByPrincipalId, remote,
    resolveHostPresenceForPrincipal, rosterByPrincipalId, selectLocalSeat, selectRemoteHost, state.activeAccount?.userId]);

  const agentStatusActionFor = useCallback(
    (principalId: string): (() => void) | null => {
      const resolved = resolveHostPresenceForPrincipal(principalId);
      if (
        resolved &&
        resolved.presenceKind !== "online" &&
        resolved.presenceKind !== "connecting" &&
        resolved.presenceKind !== "offline"
      ) {
        return openHostsSettings;
      }
      return null;
    },
    [openHostsSettings, resolveHostPresenceForPrincipal],
  );

  const hostFilterOptions = useMemo<readonly SidebarHostFilterOption[]>(
    () =>
      hostDirectory.hosts
        // A host with no agent in this workspace has nothing to filter here.
        .filter((host) => host.bindings.some((binding) => !binding.revokedAt))
        .map((host) => ({ id: host.deviceId, label: host.label, isLocalMac: host.isLocalMac })),
    [hostDirectory.hosts],
  );

  const activeDmPeerAgentId =
    state.activeFeed?.kind === "conversation"
      ? (state.conversations.find((conversation) => conversation.conversationId === state.activeFeed?.conversationId)?.peerAgentId ?? null)
      : null;
  const activeDmHost = activeDmPeerAgentId ? resolveHostPresenceForPrincipal(activeDmPeerAgentId) : null;
  const stageMeta =
    activeDmHost?.presenceKind === "not_paired" ? (
      <Button
        tone="quiet"
        size="xs"
        data-stage-pair-host=""
        onClick={openHostsSettings}
        className="text-needs-you-ink"
      >
        Pair {activeDmHost.label}
      </Button>
    ) : activeDmHost &&
        activeDmHost.presenceKind !== "online" &&
        activeDmHost.presenceKind !== "connecting" &&
        activeDmHost.presenceKind !== "offline" ? (
      <Button
        tone="quiet"
        size="xs"
        data-stage-host-attention=""
        onClick={openHostsSettings}
        className="text-needs-you-ink"
      >
        {activeDmHost.presenceLabel}
      </Button>
    ) : undefined;

  const handleOpenDirectAgent = useCallback(
    (principalId: string) => {
      const key = principalId.toLowerCase();
      const localSeat = localSeatByPrincipalId.get(key);
      if (localSeat) {
        selectLocalSeat(localSeat);
        return;
      }
      const remoteDecision = resolveDirectAgentRemoteNavigation({
        scopeKey: contextScopeKey,
        hostDirectory,
        remote,
        principalId,
      });
      if (remoteDecision.kind === "stock") {
        selectRemoteHost(remoteDecision.environmentId, remoteDecision.threadId);
        return;
      }
      if (remoteDecision.kind === "hosts_settings") {
        setPendingRemoteSelection(null);
        openHostsSettings();
        return;
      }
      const connectingRemote = findConnectingRemoteStockCandidate({
        scopeKey: contextScopeKey,
        hostDirectory,
        remote,
        principalId,
      });
      if (connectingRemote) {
        applySeatIntent({ kind: "leave" });
        setPendingRemoteSelection({
          scopeKey: contextScopeKey,
          originPathname: pathname,
          environmentId: connectingRemote.id,
          threadId: connectingRemote.threadId,
          principalId,
        });
        try {
          openRemoteStock(connectingRemote);
        } catch {
          setPendingRemoteSelection(null);
        }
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
      applySeatIntent,
      clearStockSeatSelection,
      contextScopeKey,
      hostDirectory,
      localSeatByPrincipalId,
      navigate,
      openHostsSettings,
      pathname,
      remote,
      runtime,
      selectLocalSeat,
      selectRemoteHost,
      state.conversations,
    ],
  );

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
  }, [contextScopeKey, desktopBridge, localHostStatus, openHostsSettings]);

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
      refresh: refreshOwnerDirectory,
    }),
    [hostDirectory, refreshOwnerDirectory],
  );

  const shellDialogActions = useMemo<CompanyShellDialogActions>(
    () => ({
      openNewAgent: openNewAgentDialog,
      openExistingAgent: openExistingAgentDialog,
      openInvitePerson: openInvitePersonDialog,
      openDirectAgent: handleOpenDirectAgent,
      openSettingsSection,
      renameAgent: renameAgentWithEngineSync,
      beginAgentRemoval: beginCompositeAgentRemoval,
      archiveRemovedAgentThread,
      showMenu: showStockMenu,
    }),
    [
      archiveRemovedAgentThread,
      beginCompositeAgentRemoval,
      handleOpenDirectAgent,
      openExistingAgentDialog,
      openInvitePersonDialog,
      openNewAgentDialog,
      openSettingsSection,
      renameAgentWithEngineSync,
    ],
  );

  const activeNativeDirectAgent = useMemo(() => {
    if (matchingLocalThread) {
      const activeSeat = stage.staged ?? pooledLocalMatch?.seat ?? null;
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

  const upstreamThreadShells = useMemo(
    () => filterThreadPinningShells(threadShells, serverConfigs),
    [serverConfigs, threadShells],
  );
  const upstreamThreadByKey = useMemo(
    () => new Map(upstreamThreadShells.map((thread) => [`${thread.environmentId}\n${thread.id}`, thread])),
    [upstreamThreadShells],
  );
  const upstreamAgentPrincipalIds = useMemo(() => {
    const ids = new Set<string>();
    if (!contextScopeKey) return ids;
    for (const entry of localStockEnvironments) {
      if (
        entry.kind === "seat" &&
        entry.scopeKey === contextScopeKey &&
        upstreamThreadByKey.has(`${entry.environmentId}\n${entry.threadId}`)
      ) {
        ids.add(entry.seatId.toLowerCase());
      }
    }
    for (const entry of remote) {
      if (
        canNavigateToRemoteStockEntry({ scopeKey: contextScopeKey, hostDirectory, entry }) &&
        upstreamThreadByKey.has(`${entry.id}\n${entry.threadId}`)
      ) {
        ids.add(entry.seatId.toLowerCase());
      }
    }
    return ids;
  }, [contextScopeKey, hostDirectory, localStockEnvironments, remote, upstreamThreadByKey]);
  const hasUpstreamThreads = useMemo(
    () => upstreamThreadShells.some((thread) => thread.archivedAt === null),
    [upstreamThreadShells],
  );

  const resolvePrincipalIdForThreadRef = useCallback(
    (ref: { readonly environmentId: string; readonly threadId: string }): string | null => {
      if (!contextScopeKey) return null;
      const local = localStockEnvironments.find(
        (entry) =>
          entry.kind === "seat" &&
          entry.scopeKey === contextScopeKey &&
          entry.environmentId === ref.environmentId &&
          entry.threadId === ref.threadId,
      );
      if (local) return local.seatId;
      const remoteEntry = remote.find(
        (entry) =>
          entry.id === ref.environmentId &&
          entry.threadId === ref.threadId &&
          canNavigateToRemoteStockEntry({ scopeKey: contextScopeKey, hostDirectory, entry }),
      );
      if (remoteEntry) return remoteEntry.seatId;
      return null;
    },
    [contextScopeKey, hostDirectory, localStockEnvironments, remote],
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
    if (!agent || agent.transport !== "local") return null;
    const owner = agent.ownerUserId === pinned.userId;
    const placement = remote.find((entry) => entry.id === ref.environmentId && entry.threadId === ref.threadId);
    if (!placement && seats.some((seat) =>
      seat.seatId === principalId && seat.threadId === ref.threadId && seat.channelWakeOnly)) return null;
    const host = hostDirectory.hosts.find((entry) =>
      placement ? entry.deviceId === placement.hostId : entry.isLocalMac);
    const hostLabel = owner ? host?.label ?? (placement ? null : "This Mac") : null;
    const isCurrent = () => {
      const live = controller.getState();
      return contextScopeKeyRef.current === contextScopeKey && pinned.isCurrent(pinned.workspaceId) &&
        live.activeAccount?.loginId === pinned.loginId && live.activeAccount.userId === pinned.userId &&
        live.activeWorkspaceId === pinned.workspaceId && resolveThreadRef.current(ref) === principalId &&
        live.roster.some((seat) => seat.principalId === principalId && seat.ownerUserId === agent.ownerUserId &&
          seat.name === agent.name && seat.transport === "local");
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
    if (action === "cs-agent-settings") {
      actions.selectSection("roster");
      return;
    }
    const principalId = resolvePrincipalIdForThreadRef(threadRef);
    if (!principalId) return;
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
    if (action === "cs-open-dm") {
      actions.openAgentDirectMessage?.(principalId);
    } else if (action === "cs-remove-agent") {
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

  const activeAgentNames = useMemo(() => state.roster.map((seat) => seat.name), [state.roster]);

  const effectiveSection = routeSectionForPathname(pathname, state.section);
  const shellState = useMemo(
    () => (state.section === effectiveSection ? state : { ...state, section: effectiveSection }),
    [effectiveSection, state],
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
      <ChannelAgentProvider value={channelAgentFor}>
      <ChannelToolsProvider value={channelTools}>
      <AppShell
        channelLead={activeChannel && <ChannelLeadControl key={channelScope} channel={activeChannel}
          state={state} access={channelAccess} viewerRole={channelViewerRole(state)} />}
        headerActions={activeChannel && <ChannelHeaderActions key={channelScope} channel={activeChannel} state={state} controller={runtime.controller} />}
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
        excludedAgentPrincipalIds={upstreamAgentPrincipalIds}
        hasUpstreamThreads={hasUpstreamThreads}
        stageMeta={stageMeta}
        hideInvitations
        extraNavItems={extraNavItems}
        navParts={STOCK_NAV_PARTS}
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
      </ChannelToolsProvider>
      </ChannelAgentProvider>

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
        </Suspense>
      ) : null}

      {desktopBridge && activeDialogs.newNativeAgentOpen ? (
        <Suspense fallback={null}>
          <LazyNewNativeAgentDialog
            open={activeDialogs.newNativeAgentOpen}
            bridge={desktopBridge}
            hostStatus={localHostStatus}
            runtime={runtime}
            contextScopeKey={contextScopeKey}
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
        </Suspense>
      ) : null}

      {activeDialogs.addAgentMode !== null ? (
        <Suspense fallback={null}>
          <LazyAddAgentDialog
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
