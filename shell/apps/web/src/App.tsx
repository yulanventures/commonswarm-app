import { parseOwnerControlKeyRow, resolveControlKeyScope, type AgentThreadStoreState } from "../../../packages/session-client/src/index.ts";
import { BookOpenIcon, CircleDotIcon, FileTextIcon, UsersIcon } from "lucide-react";
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import type { ShellAuthProvider } from "../../../packages/contracts/src/index.ts";
import {
  EMPTY_SCOPED_WORKSPACE_OVERLAY,
  accountAgentFromRow,
  buildPersistableWorkspaceView,
  classifySidebarAgentKind,
  computeWaitingCount,
  canManageChannelForViewer,
  canRenameWorkspace,
  isOverviewFresh,
  listsAccessOffer,
  listsRefusalTitle,
  readScopedWorkspaceOverlay,
  resolveInitialWorkspaceId,
  resolveNextCommittedOverlay,
  sectionKeepsOverviewLive,
  waitingForChannelView,
  workspaceViewContextKey,
  type PendingWorkspaceOverlayRestore,
  type ScopedWorkspaceOverlay,
  type SidebarAgentRowDetail,
  type SidebarAgentSubThread,
  type WorkspaceControllerState,
  type WorkspaceListName,
} from "../../../packages/runtime/src/index.ts";
import {
  MemoryRemoteAgentLaunchStorage,
  WorkspaceStatusBeaconStore,
  cleanupAbandonedRemoteAgentLaunch,
  executeOrResumeRemoteAgentLaunch,
  listRemoteAgentLaunchRecords,
  type ApprovalDecision,
  type HostDeviceShellStore,
  type HostDeviceShellStoreState,
  type HostThreadSummary,
  type RemoteAgentLaunchRecord,
} from "../../../packages/session-client/src/index.ts";
import {
  LaunchHostThreadDialog,
  type LaunchAndBindAgentSubmitInput,
} from "./agent-dm/LaunchHostThreadDialog.tsx";
import {
  AgentHostBadge,
  EMPTY_OWNER_HOST_DIRECTORY,
  OwnerSessionRegistry,
  PendingAgentMoveBanner,
  createAppAgentMoveService,
  executeClientThreadHandoffOverRelay,
  fetchOwnerHostDirectoryResult,
  fetchDesktopLocalDirectory,
  formatProviderReadiness,
  mergeOwnerWaitingItems,
  resolveAgentDmRoute,
  hostBindingStatusOf,
  resolveAgentHostLocation,
  resolveAgentLiveStatusTarget,
  resolveAgentStatusForWorkspace,
  resolveBindingForHostThread,
  resolveHostDevicePresence,
  selectHandoffTargetHosts,
  selectHostThreadsForAgentBinding,
  type OwnerSessionRegistrySnapshot,
  type ProviderReadinessInfo,
} from "./agent-dm/index.ts";
import { createBrowserRemoteAgentLaunchStorage, resolveWebOAuthCallbackUrl, type WebShellBootstrapResult, type WebShellRuntime } from "./bootstrap.ts";
import type { ChannelContextTab, ChannelWaitingPaneData } from "./chat/ChannelContextPane.tsx";
import { ChatView } from "./chat/ChatView.tsx";
import { pruneRememberedTimelineScroll } from "./chat/Timeline.tsx";
import { BrainView, type BrainTopicOpenTarget } from "./components/BrainView.tsx";
import { CommandPalette } from "./palette/CommandPalette.tsx";
import { FilesView } from "./files/FilesView.tsx";
import { InvitationsView } from "./invitations/InvitationsView.tsx";
import { LocalExecutionPane, hasAnyLocalExecutionCapability } from "./components/LocalExecutionPane.tsx";
import { AddAgentDialog } from "./agents/AddAgentDialog.tsx";
import type { LocalAcpAgentKind } from "./agents/acp-onboarding.ts";
import {
  detectDesktopOnboardingBridge,
  localHostDiagnostic,
  localProjectActions,
  shouldAutoOpenLocalHostOnboarding,
  type DesktopLocalHostStatusSnapshot,
} from "./agents/desktop-onboarding.ts";
import { LocalHostSetupDialog } from "./agents/LocalHostSetupDialog.tsx";
import { AgentsView } from "./agents/AgentsView.tsx";
import { supportsProjectProviders } from "./agents/desktop-onboarding.ts";
import { SettingsView, renameActiveSettingsWorkspace } from "./settings/SettingsView.tsx";
import type { ConnectorsSectionProps } from "./settings/ConnectorsSection.tsx";
import type { SettingsFocusSection } from "./settings/connector-focus.ts";
import type { HostPairingControls } from "./settings/HostPairingSection.tsx";
import { countAgentsByDevice } from "./agent-dm/host-row-format.ts";

import type {
  McpConnectorDraftInput,
  McpConnectorPresetItem,
  McpConnectorView,
  McpToolGrantMode,
} from "../../../packages/upstream-orchestration/src/index.ts";
import { ListsAccessDialog } from "./components/ListsAccessDialog.tsx";
import { WaitingView } from "./waiting/WaitingView.tsx";
import { Button, KitProvider } from "./kit/index.ts";
import { UpdateNotice } from "./shell/UpdateNotice.tsx";
import { AppUpdatesProvider, ProviderUsageTarget, useHasAppUpdatesProvider } from "./shell/AppUpdatesContext.tsx";
import type { ShellActions } from "./shell/actions.ts";
import { ChannelLeadControl } from "./shell/ChannelLeadControl.tsx";
import { AppShell } from "./shell/AppShell.tsx";
import { AuthScreen, StageNotice, SystemNotice } from "./shell/AuthScreen.tsx";

const UUID_TEXT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;


/** How often the open channel or direct message is checked for new messages. */
const FEED_POLL_MS = 5000;

const EMPTY_REGISTRY_SNAPSHOT: OwnerSessionRegistrySnapshot = Object.freeze({
  devices: EMPTY_OWNER_HOST_DIRECTORY.devices,
  bindings: EMPTY_OWNER_HOST_DIRECTORY.bindings,
  hostFingerprints: EMPTY_OWNER_HOST_DIRECTORY.hostFingerprints,
  pinnedHostFingerprints: Object.freeze({}),
  localControlKey: null,
  localControlKeyLoaded: false,
  remoteControlKey: null,
  waitingItems: Object.freeze([]),
  directoryLoaded: false,
  directoryStale: false,
  directoryError: null,
  accountBindings: EMPTY_OWNER_HOST_DIRECTORY.bindings,
});

const NOOP_SUBSCRIBE = () => () => {};
const NULL_SNAPSHOT = () => null;
const EMPTY_REGISTRY_GET = () => EMPTY_REGISTRY_SNAPSHOT;

export interface AppProps {
  readonly bootstrap: WebShellBootstrapResult;
}

const AgentThreadView = lazy(() => import("./agent-dm/AgentThreadView.tsx").then(module => ({ default: module.AgentThreadView })));

export function App({ bootstrap }: AppProps) {
  const runtime = bootstrap.status === "ready" ? bootstrap.runtime : null;
  const [authError, setAuthError] = useState<string | null>(runtime?.authCallbackError ?? null);
  const [desktopOAuthPending, setDesktopOAuthPending] = useState<{
    readonly provider: ShellAuthProvider;
    readonly callbackMode: string;
  } | null>(null);

  const subscribeController = useCallback(
    (onStoreChange: () => void) => (runtime ? runtime.controller.subscribe(onStoreChange) : () => {}),
    [runtime],
  );
  const getControllerState = useCallback(() => (runtime ? runtime.controller.getState() : null), [runtime]);
  const state = useSyncExternalStore(subscribeController, getControllerState);

  useEffect(() => {
    pruneRememberedTimelineScroll(new Set((state?.accounts ?? []).map((account) => account.loginId)));
  }, [state?.accounts]);

  useEffect(() => {
    if (state?.activeAccount) {
      setDesktopOAuthPending(null);
    }
  }, [state?.activeAccount?.loginId]);

  if (bootstrap.status === "blocked_frame") {
    return <SystemNotice message="Framing is blocked. Open CommonSwarm directly in a top-level browser tab." />;
  }
  if (!runtime || !state) {
    return <SystemNotice message="Missing PUBLIC_SUPABASE_URL or PUBLIC_SUPABASE_ANON_KEY." />;
  }

  function startOAuth(provider: ShellAuthProvider) {
    setAuthError(null);
    const purpose = state!.activeAccount ? "add-account" : "signed-out";
    if (runtime!.desktopAuth) {
      void runtime!.desktopAuth
        .beginOAuthSignIn({ provider, purpose })
        .then(({ callbackMode }) => {
          setDesktopOAuthPending({ provider, callbackMode });
        })
        .catch((err) => {
          setDesktopOAuthPending(null);
          setAuthError(err instanceof Error ? err.message : String(err));
        });
      return;
    }
    try {
      const callbackUrl = resolveWebOAuthCallbackUrl();
      const { authorizeUrl } = runtime!.accounts.beginOAuthSignIn({
        provider,
        purpose,
        callbackUrl,
      });
      window.location.assign(authorizeUrl);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : String(err));
    }
  }

  async function completeManualDesktopCallback(callbackUrl: string): Promise<void> {
    if (!runtime!.desktopAuth) return;
    setAuthError(null);
    try {
      await runtime!.desktopAuth.completeManualCallback(callbackUrl);
      setDesktopOAuthPending(null);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      setAuthError(message);
      throw err;
    }
  }

  return (
    <KitProvider>
      <AppUpdatesProvider>
        {state.activeAccount ? (
          <SignedInApp
            runtime={runtime}
            state={state}
            onReauthenticate={() => startOAuth("github")}
            onAddAccount={startOAuth}
            onSignOutError={setAuthError}
          />
        ) : (
          <AuthScreen
            error={authError}
            onSignIn={startOAuth}
            desktopOAuthPending={desktopOAuthPending}
            onSubmitManualCallback={runtime.desktopAuth ? completeManualDesktopCallback : undefined}
          />
        )}
        <UpdateNotice />
      </AppUpdatesProvider>
    </KitProvider>
  );
}

export interface SignedInAppProps {
  readonly runtime: WebShellRuntime;
  readonly state: WorkspaceControllerState;
  readonly onReauthenticate: () => void;
  readonly onAddAccount?: (provider: ShellAuthProvider) => void;
  readonly onSignOutError?: (error: string | null) => void;
}

/** The signed-in shell. Exported so the capture harness can mount it on seeded state. */
export function SignedInApp(props: SignedInAppProps) {
  const hasUpdatesProvider = useHasAppUpdatesProvider();
  if (!hasUpdatesProvider) {
    return (
      <AppUpdatesProvider>
        <SignedInAppInner {...props} />
      </AppUpdatesProvider>
    );
  }
  return <SignedInAppInner {...props} />;
}

function SignedInAppInner({ runtime, state, onReauthenticate, onAddAccount, onSignOutError }: SignedInAppProps) {
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [signOutError, setSignOutError] = useState<string | null>(null);
  // One shared clock tick (piggybacked onto FEED_POLL_MS) so live agent indicators stay truthful
  // against the clock across channels, threads, sidebar DMs, and Waiting on you.
  const [statusClockTick, setStatusClockTick] = useState(0);

  useEffect(() => {
    pruneRememberedTimelineScroll(new Set(state.accounts.map((account) => account.loginId)));
  }, [state.accounts]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        // A question that is open is answered first. The palette does not open over another
        // dialog: from there it would be a way to leave a request that is still out.
        const questionOpen = [...document.querySelectorAll('[role="dialog"], [role="alertdialog"]')].some((dialog) => dialog.getClientRects().length > 0);
        setPaletteOpen((open) => (open ? false : !questionOpen));
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const sectionRef = useRef(state.section);
  sectionRef.current = state.section;

  // The signed-in account and the open workspace, as one key. Anything a person can leave open
  // on a page (a question, a half-typed name) belongs to one such pair and to no other.
  const activeContextKey = workspaceViewContextKey(
    state.activeAccount?.loginId,
    state.activeWorkspaceId,
  );
  const contextKey = activeContextKey ?? "";
  const activeContextKeyRef = useRef<string | null>(activeContextKey);
  activeContextKeyRef.current = activeContextKey;
  const activeWorkspaceIdRef = useRef<string | null>(state.activeWorkspaceId);
  activeWorkspaceIdRef.current = state.activeWorkspaceId;

  const [overlayState, setOverlayState] = useState<ScopedWorkspaceOverlay>(
    EMPTY_SCOPED_WORKSPACE_OVERLAY,
  );
  const scopedOverlay = readScopedWorkspaceOverlay(overlayState, activeContextKey);
  const directAgentId = scopedOverlay.directAgentId;
  const channelPaneTab = scopedOverlay.channelPaneTab;

  const [addAgentInitialAcpKind, setAddAgentInitialAcpKind] = useState<LocalAcpAgentKind | null>(null);
  const [beaconStore, setBeaconStore] = useState<WorkspaceStatusBeaconStore | null>(null);
  const [sessionRegistry, setSessionRegistry] = useState<OwnerSessionRegistry | null>(null);
  const refreshHostDirectoryRef = useRef<(() => Promise<void>) | null>(null);
  const initialLoginIdRef = useRef<string | null>(state.activeAccount?.loginId ?? null);
  const autoRestoredLoginRef = useRef<string | null>(null);
  const pendingWorkspaceRestoreRef = useRef<PendingWorkspaceOverlayRestore | null>(null);

  const setScopedDirectAgentId = useCallback((nextAgentId: string | null) => {
    const key = activeContextKeyRef.current;
    pendingWorkspaceRestoreRef.current = null;
    if (!key) {
      setOverlayState(EMPTY_SCOPED_WORKSPACE_OVERLAY);
      return;
    }
    setOverlayState((current) => ({
      contextKey: key,
      directAgentId: nextAgentId,
      channelPaneTab: nextAgentId
        ? null
        : current.contextKey === key
          ? current.channelPaneTab
          : null,
    }));
  }, []);

  const setScopedChannelPaneTab = useCallback(
    (
      next:
        | ChannelContextTab
        | null
        | ((current: ChannelContextTab | null) => ChannelContextTab | null),
    ) => {
      const key = activeContextKeyRef.current;
      pendingWorkspaceRestoreRef.current = null;
      if (!key) {
        setOverlayState(EMPTY_SCOPED_WORKSPACE_OVERLAY);
        return;
      }
      setOverlayState((current) => {
        const currentTab = current.contextKey === key ? current.channelPaneTab : null;
        const resolvedTab = typeof next === "function" ? next(currentTab) : next;
        return {
          contextKey: key,
          directAgentId: resolvedTab
            ? null
            : current.contextKey === key
              ? current.directAgentId
              : null,
          channelPaneTab: resolvedTab,
        };
      });
    },
    [],
  );

  useEffect(() => {
    setPaletteOpen(false);
    setAddAgentInitialAcpKind(null);
  }, [activeContextKey]);

  // Reload workspaces whenever the active account changes in-session (account switch or sign-out promotion).
  useEffect(() => {
    const loginId = state.activeAccount?.loginId ?? null;
    if (!loginId || !runtime.lastView) return;
    if (loginId === initialLoginIdRef.current) return;
    initialLoginIdRef.current = loginId;
    if (!state.activeWorkspaceId && !state.loading && state.workspaces.length === 0 && !state.authRecoveryRequired) {
      void runtime.controller.loadAccountOverview();
    }
  }, [
    runtime,
    state.activeAccount?.loginId,
    state.activeWorkspaceId,
    state.loading,
    state.workspaces.length,
    state.authRecoveryRequired,
  ]);

  // Auto-open the signed-in account's last-used workspace & last-viewed UI on load/reload or account switch.
  useEffect(() => {
    const loginId = state.activeAccount?.loginId ?? null;
    if (!loginId) {
      autoRestoredLoginRef.current = null;
      pendingWorkspaceRestoreRef.current = null;
      return;
    }
    if (state.activeWorkspaceId || state.loading || state.workspaces.length === 0) return;
    if (autoRestoredLoginRef.current === loginId) return;
    autoRestoredLoginRef.current = loginId;

    const remembered = runtime.lastView?.getAccountView(loginId) ?? null;
    const targetWorkspaceId = resolveInitialWorkspaceId(
      state.workspaces,
      remembered?.lastWorkspaceId ?? null,
    );
    if (!targetWorkspaceId) return;

    const wsView = runtime.lastView?.getWorkspaceView(loginId, targetWorkspaceId) ?? null;
    pendingWorkspaceRestoreRef.current = wsView
      ? {
          contextKey: `${loginId}:${targetWorkspaceId}`,
          directAgentId: wsView.section === "channels" ? wsView.directAgentId : null,
          channelPaneTab: wsView.section === "channels" ? wsView.channelPaneTab : null,
        }
      : null;
    void runtime.controller.selectWorkspace(targetWorkspaceId, {
      preferredFeed: wsView?.activeFeed ?? null,
      preferredSection: wsView?.section ?? null,
    });
  }, [
    runtime,
    state.activeAccount?.loginId,
    state.activeWorkspaceId,
    state.loading,
    state.workspaces,
  ]);

  // Commit the destination context's restored or reset overlay once workspace lists hydrate.
  // Because `overlayState` is keyed by `activeContextKey`, persistence stays gated off during
  // this commit until the destination overlay has actually committed on the next render.
  useEffect(() => {
    const plan = resolveNextCommittedOverlay({
      activeContextKey,
      listsLoaded: state.listsLoaded,
      currentOverlay: overlayState,
      pendingRestore: pendingWorkspaceRestoreRef.current,
      section: state.section,
      activeFeed: state.activeFeed,
      roster: state.roster,
      channels: state.channels,
    });
    if (!plan) return;
    if (plan.consumePendingRestore) {
      pendingWorkspaceRestoreRef.current = null;
    }
    setOverlayState(plan.nextOverlay);
  }, [
    activeContextKey,
    overlayState,
    state.listsLoaded,
    state.section,
    state.roster,
    state.activeFeed,
    state.channels,
  ]);

  // Persist last-used workspace & last-viewed UI strictly per signed-in account,
  // deferred until the destination context's overlay state has committed.
  useEffect(() => {
    if (!runtime.lastView) return;
    const loginId = state.activeAccount?.loginId ?? null;
    const workspaceId = state.activeWorkspaceId;
    const patch = buildPersistableWorkspaceView({
      loginId,
      workspaceId,
      listsLoaded: state.listsLoaded,
      overlay: overlayState,
      pendingRestoreContextKey: pendingWorkspaceRestoreRef.current?.contextKey ?? null,
      section: state.section,
      activeFeed: state.activeFeed,
    });
    if (!patch || !loginId || !workspaceId) return;
    runtime.lastView.rememberWorkspaceView(loginId, workspaceId, patch);
  }, [
    runtime.lastView,
    overlayState,
    state.activeAccount?.loginId,
    state.activeWorkspaceId,
    state.listsLoaded,
    state.section,
    state.activeFeed,
  ]);

  useEffect(() => {
    if (state.activeFeed?.kind !== "channel") {
      setOverlayState((current) =>
        activeContextKey &&
        current.contextKey === activeContextKey &&
        current.channelPaneTab !== null
          ? { ...current, channelPaneTab: null }
          : current,
      );
    }
  }, [activeContextKey, state.activeFeed?.kind]);

  const [localHostStatus, setLocalHostStatus] = useState<DesktopLocalHostStatusSnapshot | null>(null);
  const embeddedInstallation = Boolean(runtime.desktopAuth && (!localHostStatus || localHostStatus.mode === "embedded"));
  const installationKey = localHostStatus?.state === "running" && localHostStatus.ownerUserId === state.activeAccount?.userId
    ? localHostStatus.installationKey : null;
  const desktopOnboardingBridge = useMemo(() => detectDesktopOnboardingBridge(), []);
  const embeddedDeviceId = installationKey ? localHostStatus?.deviceId : null;
  // Stage 2 WorkspaceStatusBeaconStore + OwnerSessionRegistry lifecycle:
  // strictly keyed and fenced by PinnedAccountContext and torn down immediately on workspace
  // switch, account switch, or sign-out.
  useEffect(() => {
    const workspaceId = state.activeWorkspaceId;
    const config = runtime.config;
    if (!workspaceId || !config || !state.activeAccount) {
      setBeaconStore(null);
      setSessionRegistry(null);
      return;
    }
    const pinned = runtime.accounts.pinContext();
    if (!pinned || !pinned.isCurrent(workspaceId)) {
      setBeaconStore(null);
      setSessionRegistry(null);
      return;
    }

    const allowInsecureLoopbackForTests = Boolean((import.meta.env as Record<string, unknown>).DEV);
    const getAccessToken = (ctx: typeof pinned) => runtime.accounts.getValidAccessToken(ctx);

    const nextBeaconStore = new WorkspaceStatusBeaconStore({
      apiUrl: config.apiUrl,
      anonKey: config.anonKey,
      workspaceId,
      pinned,
      getAccessToken,
      ...(runtime.desktopAuth ? { mainProcessAuth: true } : {}),
      ...(runtime.sessionWebSocketFactory ? { webSocketFactory: runtime.sessionWebSocketFactory } : {}),
      allowInsecureLoopbackForTests,
    });
    const enableLocalProvider = desktopOnboardingBridge?.enableLocalProvider;
    const nextRegistry = new OwnerSessionRegistry({
      ...(enableLocalProvider && embeddedDeviceId ? {
        prepareProvider: async (deviceId: string, projectId: string, provider: string) => {
          if (deviceId !== embeddedDeviceId) return;
          const result = await enableLocalProvider({
            context: { loginId: pinned.loginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration },
            deviceId, projectId, provider,
          });
          if (!result.ok) throw new Error(result.error.message);
        },
      } : {}),
      ...(embeddedInstallation ? { installationKey: installationKey ?? null } : {}),
      ...(embeddedDeviceId ? { localDeviceId: embeddedDeviceId } : {}),
      ...(runtime.desktopAuth ? {
        mainProcessAuth: true,
        // Main holds the login; the renderer sends account-scoped commands fenced on this exact context.
        accountCommand: (command: Readonly<Record<string, unknown>>, opts: { readonly commandId: string; readonly signal?: AbortSignal }) =>
          runtime.connection.command<Record<string, unknown>>(
            pinned,
            { commandId: opts.commandId, workspaceId: "account", scope: "account", command },
            opts.signal,
          ),
      } : {}),
      apiUrl: config.apiUrl,
      anonKey: config.anonKey,
      workspaceId,
      pinned,
      getAccessToken,
      ...(runtime.controlKeyStore ? { controlKeyStore: runtime.controlKeyStore } : {}),
      ...(runtime.sessionWebSocketFactory ? { webSocketFactory: runtime.sessionWebSocketFactory } : {}),
      allowInsecureLoopbackForTests,
      autoConnectBindings: false,
      autoConnectHostShells: true,
    });

    setBeaconStore(nextBeaconStore);
    setSessionRegistry(nextRegistry);

    const abortController = new AbortController();
    const teardownOnStale = () => {
      if (!pinned.isCurrent(workspaceId)) {
        abortController.abort();
        nextBeaconStore?.dispose();
        nextRegistry.dispose();
      }
    };
    const unsubscribeAccount =
      typeof runtime.accounts.onChange === "function"
        ? runtime.accounts.onChange(teardownOnStale)
        : () => {};

    void nextBeaconStore?.connect().catch(() => {
      // Stage 1 home_overview fallback remains active whenever the relay is unreachable.
    });

    // Monotonic request sequence fences directory refreshes so an older in-flight response
    // can NEVER overwrite a newer one or resurrect a removed binding.
    let refreshSeq = 0;
    let latestAppliedSeq = 0;

    const refreshHostDirectory = async () => {
      if (!pinned.isCurrent(workspaceId) || abortController.signal.aborted) return;
      const seq = ++refreshSeq;
      await runtime.desktopAuth?.waitForPendingSync();
      if (!pinned.isCurrent(workspaceId) || abortController.signal.aborted) return;
      const keyStore = runtime.controlKeyStore;
      const fetchDirectory: typeof fetchOwnerHostDirectoryResult = runtime.desktopAuth && keyStore
        ? (params) => fetchDesktopLocalDirectory(params, keyStore)
        : fetchOwnerHostDirectoryResult;
      await fetchDirectory({
        apiUrl: config.apiUrl,
        anonKey: config.anonKey,
        pinned,
        expectedWorkspaceId: workspaceId,
        getAccessToken: (ctx, signal) => runtime.accounts.getValidAccessToken(ctx, { signal }),
        ...(runtime.desktopAuth
          ? {
              readOwnerDirectoryRpc: (rpcName, ctx, signal) =>
                runtime.connection.read<Record<string, unknown>>(ctx, { resource: rpcName }, signal),
            }
          : {}),
        signal: abortController.signal,
      }).then((result) => {
        if (
          seq !== refreshSeq ||
          seq < latestAppliedSeq ||
          !pinned.isCurrent(workspaceId) ||
          abortController.signal.aborted
        ) {
          return;
        }
        latestAppliedSeq = seq;
        nextRegistry.applyDirectoryResult(result, seq);
      });
    };

    refreshHostDirectoryRef.current = refreshHostDirectory;
    refreshHostDirectory();
    const onVisibility = () => {
      if (document.visibilityState === "visible") refreshHostDirectory();
    };
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      if (refreshHostDirectoryRef.current === refreshHostDirectory) {
        refreshHostDirectoryRef.current = null;
      }
      document.removeEventListener("visibilitychange", onVisibility);
      unsubscribeAccount();
      abortController.abort();
      nextBeaconStore?.dispose();
      nextRegistry.dispose();
      setBeaconStore((current) => (current === nextBeaconStore ? null : current));
      setSessionRegistry((current) => (current === nextRegistry ? null : current));
    };
  }, [runtime, state.activeAccount?.loginId, state.activeAccount?.userId, state.activeWorkspaceId, embeddedInstallation, installationKey?.keyId, embeddedDeviceId, desktopOnboardingBridge]);

  const beaconSnapshot = useSyncExternalStore(
    beaconStore ? beaconStore.subscribe : NOOP_SUBSCRIBE,
    beaconStore ? beaconStore.getSnapshot : NULL_SNAPSHOT,
  );
  const registrySnapshot = useSyncExternalStore(
    sessionRegistry ? sessionRegistry.subscribe : NOOP_SUBSCRIBE,
    sessionRegistry ? sessionRegistry.getSnapshot : EMPTY_REGISTRY_GET,
  );
  // Each stay on a page, counted: it moves on with every change of account, workspace or
  // section. "Add an agent" remembers the stay it was opened in, so leaving and coming back,
  // even to the same account and workspace, does not bring it back by itself.
  const stay = useRef({ place: "", n: 0 });
  const place = `${contextKey}:${state.section}`;
  if (stay.current.place !== place) stay.current = { place, n: stay.current.n + 1 };
  const [addAgentDialog, setAddAgentDialog] = useState<{
    readonly stayN: number;
    readonly mode: "all" | "existing";
  } | null>(null);
  const [ownedWorkspaceCounts, setOwnedWorkspaceCounts] = useState<Readonly<Record<string, number>>>({});
  const ownedWorkspaceCountsSeqRef = useRef(0);
  const [localHostSetupOpen, setLocalHostSetupOpen] = useState(false);
  const [settingsFocus, setSettingsFocus] = useState<{
    readonly section: SettingsFocusSection;
    readonly connector?: string | null;
    readonly nonce: number;
  } | null>(null);
  const [localProviderReadinessById, setLocalProviderReadinessById] = useState<Readonly<Record<string, ProviderReadinessInfo>>>({});
  const [localHostSetupDismissed, setLocalHostSetupDismissed] = useState(false);
  const remoteLaunchStorage = useMemo(
    () =>
      (runtime.accounts.sharedPersistenceAvailable ? createBrowserRemoteAgentLaunchStorage() : null) ??
      new MemoryRemoteAgentLaunchStorage(),
    [runtime.accounts.sharedPersistenceAvailable],
  );
  const [launchJournalVersion, setLaunchJournalVersion] = useState(0);
  const [moveJournalVersion, setMoveJournalVersion] = useState(0);
  const [handoffOpenNonce, setHandoffOpenNonce] = useState(0);
  const reconcilingAgentMovesRef = useRef<Set<string>>(new Set());
  const [launchDialogState, setLaunchDialogState] = useState<{
    readonly open: boolean;
    readonly deviceId: string | null;
    readonly defaultBindAsAgent: boolean;
    readonly contextKey: string | null;
  }>({ open: false, deviceId: null, defaultBindAsAgent: true, contextKey: null });
  const [launchDialogStore, setLaunchDialogStore] = useState<HostDeviceShellStore | null>(null);

  // Close the unified launch dialog whenever account or workspace switches.
  useEffect(() => {
    setLaunchDialogState({ open: false, deviceId: null, defaultBindAsAgent: true, contextKey: null });
  }, [contextKey]);

  const refreshLocalHostStatus = useCallback(async () => {
    if (!desktopOnboardingBridge) return;
    const pinned = runtime.accounts.pinContext();
    await runtime.desktopAuth?.waitForPendingSync();
    if (pinned && !pinned.isCurrent()) return;
    const res = pinned
      ? await desktopOnboardingBridge.getLocalHostStatus({
          context: {
            loginId: pinned.loginId,
            workspaceId: pinned.workspaceId,
            viewGeneration: pinned.viewGeneration,
          },
        })
      : await desktopOnboardingBridge.getLocalHostStatus();
    if (!res.ok) return;
    if (pinned && !pinned.isCurrent()) return;
    setLocalHostStatus(res.data);
  }, [desktopOnboardingBridge, runtime.accounts, runtime.desktopAuth]);

  const openLocalAgent = async () => {
    const pinned = runtime.accounts.pinContext();
    if (!pinned || !runtime.config || !runtime.controlKeyStore || !desktopOnboardingBridge) return;
    await runtime.desktopAuth?.waitForPendingSync();
    if (!pinned.isCurrent()) return;
    const status = await desktopOnboardingBridge.getLocalHostStatus({ context: {
      loginId: pinned.loginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration,
    } });
    if (!pinned.isCurrent() || !status.ok) return;
    const host = status.data;
    const id = host.deviceId;
    if (host.state === "running" && id && host.ownerUserId === pinned.userId) {
      const scope = resolveControlKeyScope(runtime.config.apiUrl, pinned.userId);
      const pin = await runtime.controlKeyStore.getPinnedHost(scope, id);
      if (!pinned.isCurrent()) return;
      if (host.installationKey && pin &&
          pin.deviceGeneration === host.deviceGeneration && pin.identityPubEd25519 === host.identityPubEd25519) {
        setLaunchDialogState({ open: true, deviceId: id, defaultBindAsAgent: true, contextKey });
        void refreshHostDirectoryRef.current?.();
        return;
      }
    }
    setLocalHostSetupOpen(true);
  };

  useEffect(() => {
    if (!desktopOnboardingBridge) return;
    let active = true;
    const unsub = desktopOnboardingBridge.onLocalHostStatusChanged((next) => {
      if (!active) return;
      // Preserve base lifecycle immediately while clearing unfenced pairing metadata until
      // the account-fenced query confirms ownership for the current account generation.
      setLocalHostStatus(next);
      if (next.state === "running") {
        void refreshLocalHostStatus();
      }
    });
    const unsubSetup = desktopOnboardingBridge.onSetupLocalHostRequested?.(() => {
      if (!active) return;
      setLocalHostSetupDismissed(false);
      setLocalHostSetupOpen(true);
    });
    return () => {
      active = false;
      unsub();
      unsubSetup?.();
    };
  }, [desktopOnboardingBridge, refreshLocalHostStatus]);

  useEffect(() => {
    if (!desktopOnboardingBridge) return;
    // Clear previous account's pairing metadata synchronously on account change before re-querying.
    setLocalHostStatus((prev) =>
      prev
        ? {
            ...prev,
            identityPubEd25519: null,
            identitySasFingerprint: null,
            approvedControlKeyIds: [],
            maxRuntimeMode: null,
            installationKey: null,
          }
        : prev,
    );
    void refreshLocalHostStatus();
  }, [
    desktopOnboardingBridge,
    refreshLocalHostStatus,
    state.activeAccount?.loginId,
    state.activeAccount?.userId,
    state.activeWorkspaceId,
  ]);

  useEffect(() => {
    if (
      desktopOnboardingBridge &&
      state.activeAccount &&
      state.activeWorkspaceId &&
      shouldAutoOpenLocalHostOnboarding(localHostStatus, localHostSetupDismissed)
    ) {
      setLocalHostSetupOpen(true);
    }
  }, [
    desktopOnboardingBridge,
    state.activeAccount,
    state.activeWorkspaceId,
    localHostStatus,
    localHostSetupDismissed,
  ]);
  const fileUploadOpenerRef = useRef<(() => void) | null>(null);
  const brainNewPageOpenerRef = useRef<(() => void) | null>(null);
  const [fileUploading, setFileUploading] = useState(false);
  /** Lists & docs access, opened during this stay: what was offered and whether the person was the owner then. */
  const [listsAccessAt, setListsAccessAt] = useState<{ readonly n: number; readonly offer: "confirm" | "turn-on"; readonly owner: boolean } | null>(null);
  // The person's role here, from the members list. Not known until that list has been read.
  const viewerRole = state.failedReads.includes("members") ? undefined : state.members.find((member) => member.userId === state.activeAccount?.userId && member.revokedAt === null)?.role;
  const openWorkspace = state.workspaces.find((workspace) => workspace.workspaceId === state.activeWorkspaceId);
  // Non-admins can manage channels they created or where they were promoted. These permissions
  // are otherwise loaded only when the channel is opened.
  const launchViewerRole = viewerRole ?? openWorkspace?.role;
  useEffect(() => {
    if (!launchDialogState.open || !state.listsLoaded || launchViewerRole !== "member") return;
    const { channels, channelMembersLoaded } = runtime.controller.getState();
    for (const channel of channels) {
      if (!channel.isGeneral && !channel.archivedAt && !channelMembersLoaded[channel.channelId]) {
        void runtime.controller.loadChannelAccess(channel.channelId).catch(() => {});
      }
    }
  }, [launchDialogState.open, state.listsLoaded, launchViewerRole, runtime.controller]);

  const listsOffer = listsAccessOffer(state.todosRefusal, viewerRole === undefined ? null : viewerRole === "owner", Boolean(openWorkspace?.archivedAt));
  /**
   * After Lists & docs access is confirmed, focus goes to the page's title: the notice whose
   * button opened the dialog is gone. It is placed once both have happened, the list shown and the
   * dialog fully closed (until then the dialog keeps focus inside it).
   */
  const focusTodos = useRef({ wanted: false, dialogClosed: false });
  const todosShown = state.section === "todos" && !state.failedReads.includes("todos");
  const placeTodosFocus = useCallback(() => {
    const want = focusTodos.current;
    const title = document.querySelector<HTMLElement>("[data-stage-title]");
    if (!want.wanted || !want.dialogClosed || !title) return;
    focusTodos.current = { wanted: false, dialogClosed: false };
    title.focus();
  }, []);
  useEffect(() => {
    if (todosShown) placeTodosFocus();
  }, [todosShown, placeTodosFocus]);

  // Sections showing live agent statuses read the overview when opened and when the tab comes
  // back, without waiting for the timer below. Visibility return also ticks the freshness clock
  // synchronously so aged-out overview data expires before the async refresh finishes.
  useEffect(() => {
    const onVisibilityChange = () => {
      if (document.visibilityState !== "visible") return;
      setStatusClockTick((n) => n + 1);
      void runtime.controller.refreshConversations();
      if (!sectionKeepsOverviewLive(sectionRef.current)) return;
      void runtime.controller.refreshPeople();
      void runtime.controller.refreshOverview();
    };
    if (sectionKeepsOverviewLive(state.section) && document.visibilityState === "visible") {
      setStatusClockTick((n) => n + 1);
      void runtime.controller.refreshPeople();
      void runtime.controller.refreshOverview();
    }
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => document.removeEventListener("visibilitychange", onVisibilityChange);
  }, [runtime, state.section]);

  // Waiting on you refreshes when opened and when returning to a visible tab.
  useEffect(() => {
    if (state.section !== "todos") return;
    const read = () => {
      if (document.visibilityState !== "visible") return;
      void runtime.controller.refreshWaiting({ ifIdle: true });
    };
    read();
    document.addEventListener("visibilitychange", read);
    return () => document.removeEventListener("visibilitychange", read);
  }, [runtime, state.section]);

  // Structured Brain memories load lazily when the Brain section opens (keeps SWARM_BRAIN_MEMORY posture unchanged).
  useEffect(() => {
    if (state.section !== "brain" || !state.activeWorkspaceId || !state.listsLoaded) return;
    void runtime.controller.refreshBrainMemories();
  }, [runtime, state.section, state.activeWorkspaceId, state.listsLoaded]);

  // Member-topic realtime wakes refresh conversations and the active place immediately; this timer
  // stays on as a bounded reconcile fallback while the tab is visible.
  useEffect(() => {
    let ticks = 0;
    let invitationsInFlight = false;
    const timer = window.setInterval(() => {
      if (document.visibilityState !== "visible") return;
      ticks += 1;
      setStatusClockTick((n) => n + 1);
      void runtime.controller.refreshActiveFeed();
      if (ticks % 6 === 0) {
        void runtime.controller.refreshConversations();
        void runtime.controller.refreshWaiting({ ifIdle: true });
        // People and agents are read again, so someone who just joined can be mentioned; and a
        // list that failed at load is tried again here, so it heals by itself.
        // What the agents are doing is a heavier read, asked for only while its page is open.
        // The page is asked about now, at the moment of the request, and never again later.
        if (sectionKeepsOverviewLive(sectionRef.current)) void runtime.controller.refreshOverview({ ifIdle: true });
        // The retry of lists that failed never asks for the overview: it runs after the people
        // have been read, by which time the person may have left the Agents page or hidden the
        // tab. A failed overview heals through its own read above.
        void runtime.controller.refreshPeople({ ifIdle: true }).then(() => runtime.controller.retryFailedReads({ except: ["overview"], ifIdle: true }));
        // The invitations waiting, for the navigation's count. Not while their page is open:
        // reading the list again would close a review in progress.
        if (sectionRef.current !== "invitations" && !invitationsInFlight && !runtime.invitations.getView().busy) {
          invitationsInFlight = true;
          void runtime.invitations.load().finally(() => {
            invitationsInFlight = false;
          });
        }
      }
    }, FEED_POLL_MS);
    return () => window.clearInterval(timer);
  }, [runtime]);

  const actions = useMemo<ShellActions>(
    () => ({
      selectWorkspace: (workspaceId) => {
        if (activeWorkspaceIdRef.current?.toLowerCase() === workspaceId.toLowerCase()) {
          setScopedDirectAgentId(null);
        }
        const loginId = runtime.accounts.getActiveAccount()?.loginId ?? null;
        if (loginId) {
          autoRestoredLoginRef.current = loginId;
          runtime.lastView?.rememberWorkspace(loginId, workspaceId);
        }
        const wsView = loginId ? (runtime.lastView?.getWorkspaceView(loginId, workspaceId) ?? null) : null;
        pendingWorkspaceRestoreRef.current =
          loginId && wsView
            ? {
                contextKey: `${loginId}:${workspaceId}`,
                directAgentId: wsView.section === "channels" ? wsView.directAgentId : null,
                channelPaneTab: wsView.section === "channels" ? wsView.channelPaneTab : null,
              }
            : null;
        void runtime.controller.selectWorkspace(workspaceId, {
          preferredFeed: wsView?.activeFeed ?? null,
          preferredSection: wsView?.section ?? null,
        });
      },
      selectSection: (section) => {
        pendingWorkspaceRestoreRef.current = null;
        if (section !== "channels") setScopedDirectAgentId(null);
        if (section === "settings") setSettingsFocus(null);
        runtime.controller.setSection(section);
      },
      selectFeed: (target) => {
        pendingWorkspaceRestoreRef.current = null;
        setScopedDirectAgentId(null);
        if (target.kind !== "channel") {
          setScopedChannelPaneTab(null);
        }
        void runtime.controller.selectFeed(target);
      },
      switchAccount: (loginId) => {
        pendingWorkspaceRestoreRef.current = null;
        autoRestoredLoginRef.current = null;
        void runtime.accounts.switchAccount(loginId);
      },
      signOut: () => {
        pendingWorkspaceRestoreRef.current = null;
        const active = runtime.accounts.getActiveAccount();
        if (!active) return;
        setSignOutError(null);
        onSignOutError?.(null);
        const runSignOut = runtime.signOutAccount
          ? runtime.signOutAccount(active.loginId)
          : runtime.accounts.signOut(active.loginId).then(() => undefined);
        void runSignOut.catch((err: unknown) => {
          const message = err instanceof Error ? err.message : "Could not finish signing out cleanly.";
          onSignOutError?.(message);
          setSignOutError(message);
        });
      },
      openPalette: () => setPaletteOpen(true),
      createChannel: async (name) => {
        await runtime.controller.createChannel({ name });
      },
      openWorkspaceSettings: (workspaceId) => {
        pendingWorkspaceRestoreRef.current = null;
        setScopedDirectAgentId(null);
        setSettingsFocus((current) => ({ section: "workspace", nonce: (current?.nonce ?? 0) + 1 }));
        const loginId = runtime.accounts.getActiveAccount()?.loginId ?? null;
        if (loginId) {
          autoRestoredLoginRef.current = loginId;
          runtime.lastView?.rememberWorkspace(loginId, workspaceId);
        }
        if (activeWorkspaceIdRef.current?.toLowerCase() === workspaceId.toLowerCase()) {
          runtime.controller.setSection("settings");
          return;
        }
        void runtime.controller.selectWorkspace(workspaceId, {
          preferredSection: "settings",
        });
      },
      renameWorkspace: async (workspaceId, name, expectedLoginId) => {
        await runtime.controller.renameWorkspace(workspaceId, name, { expectedLoginId });
      },
      archiveWorkspace: async (workspaceId, expectedLoginId) => {
        const loginId = expectedLoginId ?? runtime.accounts.getActiveAccount()?.loginId ?? null;
        const result = await runtime.controller.archiveWorkspace(workspaceId, { expectedLoginId: loginId });
        if (
          result &&
          runtime.accounts.getActiveAccount()?.loginId === result.loginId &&
          runtime.accounts.getActiveWorkspaceId() === result.nextWorkspaceId &&
          runtime.accounts.getViewGeneration() === result.destinationViewGeneration
        ) {
          autoRestoredLoginRef.current = result.loginId;
          runtime.lastView?.rememberWorkspace(result.loginId, result.nextWorkspaceId);
        }
      },
    }),
    [runtime, onSignOutError, setScopedDirectAgentId, setScopedChannelPaneTab],
  );

  // A list that failed to load says so, with one way to try again. An empty list would say "none".
  const retryLoad = {
    label: "Try again",
    onSelect: () => void runtime.controller.retryFailedReads(),
  };
  const didNotLoad = (list: WorkspaceListName) => state.failedReads.includes(list);

  // Invitations to the signed-in person. Their count is the navigation's badge.
  const getInvitationCount = useCallback(() => runtime.invitations.getView().invitations.length, [runtime]);
  const invitationCount = useSyncExternalStore(runtime.invitations.subscribe, getInvitationCount);
  const refreshWorkspaces = useCallback(() => void runtime.controller.refreshWorkspaces(), [runtime]);
  const readNewest = useCallback(() => {
    if (document.visibilityState === "visible") void runtime.controller.markActiveRead();
  }, [runtime]);
  const loadAttachment = useCallback(
    (
      attachment: {
        readonly fileId: string;
        readonly versionN?: number | null;
        readonly sizeBytes?: number;
        readonly purpose?: "preview" | "download";
        readonly forceFresh?: boolean;
      },
      signal?: AbortSignal,
    ) => runtime.controller.loadAttachmentMedia(attachment, signal),
    [runtime],
  );
  const uploadWorkspaceFile = useCallback(
    (
      file: File,
      options?: { readonly channelId?: string | null; readonly onProgress?: (status: string) => void },
    ) => runtime.controller.uploadWorkspaceFile(file, options),
    [runtime],
  );
  const removeWorkspaceFile = useCallback(
    (fileId: string) => runtime.controller.tombstoneWorkspaceFile(fileId),
    [runtime],
  );
  const refreshFiles = useCallback(async () => {
    await runtime.controller.refreshFiles();
  }, [runtime]);
  const refreshBrainMemories = useCallback(() => runtime.controller.refreshBrainMemories(), [runtime]);

  // Refresh files (and Brain memories) lazily whenever navigating to top-level Brain or Files.
  useEffect(() => {
    if (!state.listsLoaded || !state.activeWorkspaceId) return;
    if (state.section === "files") {
      void refreshFiles().catch(() => {});
    } else if (state.section === "brain") {
      void refreshFiles().catch(() => {});
      void refreshBrainMemories().catch(() => {});
    }
  }, [state.section, state.listsLoaded, state.activeWorkspaceId, refreshFiles, refreshBrainMemories]);
  const loadChannelAccess = useCallback(
    (channelId: string) => runtime.controller.loadChannelAccess(channelId),
    [runtime],
  );
  const admitChannelMembers = useCallback(
    (channelId: string, members: readonly { readonly kind: "user" | "agent"; readonly id: string }[]) =>
      runtime.controller.admitChannelMembers(channelId, members),
    [runtime],
  );
  const removeChannelMember = useCallback(
    (channelId: string, member: { readonly kind: "user" | "agent"; readonly id: string }) =>
      runtime.controller.removeChannelMember(channelId, member),
    [runtime],
  );
  const closeBrainPage = useCallback(() => runtime.controller.closeBrainPage(), [runtime]);
  const saveBrainTopic = useCallback(
    (input: {
      readonly fileId?: string | null;
      readonly topic: string;
      readonly title?: string;
      readonly body: string;
      readonly channelId?: string | null;
      readonly ifVersion?: number | null;
    }) => runtime.controller.saveBrainTopic(input),
    [runtime],
  );
  const openBrainTopicFromOutsideChannel = useCallback(
    (topic: string) => {
      runtime.controller.setSection("brain");
      void runtime.controller.openBrainTopic({ topic, channelId: null });
    },
    [runtime],
  );
  const toggleReaction = useCallback(
    (signalId: string, emoji: string) => runtime.controller.toggleReaction(signalId, emoji),
    [runtime],
  );

  // Live agent statuses combine Stage 2 live `AgentStatusBeacon` frames (<= 60s TTL) with Stage 1
  // `home_overview` fallback whenever beacons are absent, stale, or unavailable.
  const matchingOverview =
    state.overview &&
    state.activeWorkspaceId &&
    state.overview.workspaceId.toLowerCase() === state.activeWorkspaceId.toLowerCase()
      ? state.overview
      : null;
  const overviewFailed = didNotLoad("overview");
  const statusNow = useMemo(
    () => Date.now(),
    [statusClockTick, state.section, matchingOverview, beaconSnapshot],
  );
  useEffect(() => {
    beaconStore?.pruneStale(statusNow);
  }, [beaconStore, statusNow]);
  const liveOverview =
    sectionKeepsOverviewLive(state.section) && !overviewFailed && isOverviewFresh(matchingOverview, statusNow)
      ? matchingOverview
      : null;
  const activeRosterPrincipalIds = useMemo(
    () =>
      !state.listsLoaded || didNotLoad("roster")
        ? null
        : new Set(state.roster.map((agent) => agent.principalId.trim().toLowerCase())),
    [state.listsLoaded, state.roster, state.failedReads],
  );
  const ownerRunStates = useMemo(() => {
    const byPrincipal = new Map<string, AgentThreadStoreState["runState"]>();
    const ownerId = state.activeAccount?.userId.toLowerCase();
    if (!ownerId || !sessionRegistry || sessionRegistry.workspaceId !== state.activeWorkspaceId?.toLowerCase()) return byPrincipal;
    for (const store of sessionRegistry.getAllHostShellStores()) {
      const shell = store.getSnapshot();
      if (shell.device.ownerUserId.toLowerCase() !== ownerId || !shell.connected || !shell.hostOnline || !shell.shellSnapshot) continue;
      for (const thread of shell.threads) {
        const key = thread.boundPrincipalId?.toLowerCase();
        if (key && (!activeRosterPrincipalIds || activeRosterPrincipalIds.has(key))) {
          byPrincipal.set(key, thread.runState);
        }
      }
    }
    for (const store of sessionRegistry.getAllStores()) {
      const snapshot = store.getSnapshot();
      const key = snapshot.binding?.principalId.toLowerCase();
      if (key && snapshot.mode === "live_owner" && snapshot.connected && snapshot.hostOnline &&
          snapshot.binding?.ownerUserId.toLowerCase() === ownerId &&
          (!activeRosterPrincipalIds || activeRosterPrincipalIds.has(key))) {
        byPrincipal.set(key, snapshot.runState);
      }
    }
    return byPrincipal;
  }, [sessionRegistry, registrySnapshot, state.activeWorkspaceId, state.activeAccount?.userId, activeRosterPrincipalIds]);
  const hostShellStatesByDeviceId = useMemo(
    () =>
      sessionRegistry
        ? Object.fromEntries(
            sessionRegistry
              .getAllHostShellStores()
              .map((shell) => [shell.getSnapshot().device.deviceId.toLowerCase(), shell.getSnapshot()]),
          )
        : undefined,
    [sessionRegistry, registrySnapshot],
  );

  const rosterPrincipalIds = useMemo(
    () => new Set((didNotLoad("roster") ? [] : state.roster).map((agent) => agent.principalId.toLowerCase())),
    [state.roster, state.failedReads],
  );

  // Remote hosts verify commands with this client's registered key; unknown until the store loads.
  const hasRemoteClientKey = registrySnapshot.localControlKeyLoaded ? registrySnapshot.remoteControlKey !== null : null;
  // Hosts read Connecting until the directory and (on Desktop) this Mac's local status have answered.
  const hostPresenceLoaded = registrySnapshot.directoryLoaded && (!desktopOnboardingBridge || localHostStatus !== null);
  const localHostRuntime = useMemo(
    () =>
      localHostStatus?.mode === "embedded"
        ? {
            state: localHostStatus.state,
            brokerReady: localHostStatus.brokerReady,
            engineReady: localHostStatus.engineReady,
            relayReady: localHostStatus.relayReady,
          }
        : null,
    [localHostStatus],
  );

  const agentHostFor = useCallback(
    (principalId: string) =>
      resolveAgentHostLocation({
        principalId,
        viewerUserId: state.activeAccount?.userId ?? null,
        workspaceId: state.activeWorkspaceId,
        bindings: registrySnapshot.bindings,
        devices: registrySnapshot.devices,
        pinnedHostFingerprints: registrySnapshot.pinnedHostFingerprints,
        hostShellStatesByDeviceId,
        localHostDeviceId: embeddedDeviceId ?? null,
        allowSharedWorkspaceBindings: rosterPrincipalIds.has(principalId.trim().toLowerCase()),
        directoryLoaded: hostPresenceLoaded,
        directoryStale: registrySnapshot.directoryStale,
        localRuntime: localHostRuntime,
        hasClientKey: hasRemoteClientKey,
        nowMs: statusNow,
      }),
    [
      state.activeAccount?.userId,
      state.activeWorkspaceId,
      registrySnapshot.bindings,
      registrySnapshot.devices,
      registrySnapshot.pinnedHostFingerprints,
      registrySnapshot.directoryStale,
      hostShellStatesByDeviceId,
      embeddedDeviceId,
      rosterPrincipalIds,
      hostPresenceLoaded,
      localHostRuntime,
      hasRemoteClientKey,
      statusNow,
    ],
  );

  const agentStatusFor = useCallback(
    (principalId: string) => {
      if (activeRosterPrincipalIds && !activeRosterPrincipalIds.has(principalId.trim().toLowerCase())) {
        return null;
      }
      return resolveAgentStatusForWorkspace({
        workspaceId: state.activeWorkspaceId,
        liveOverview,
        beaconStore,
        principalId,
        nowMs: statusNow,
        ownerRunState: ownerRunStates.get(principalId.toLowerCase()),
        hostBinding: hostBindingStatusOf(agentHostFor(principalId)),
      });
    },
    [state.activeWorkspaceId, liveOverview, beaconStore, beaconSnapshot, statusNow, ownerRunStates, activeRosterPrincipalIds, agentHostFor],
  );

  // Keep OwnerSessionRegistry strictly synced with the active workspace's authoritative roster
  // so explicitly shared owned host-bound agents activate live threads without cross-workspace leaks.
  useEffect(() => {
    if (!sessionRegistry) return;
    const ids = didNotLoad("roster") ? [] : state.roster.map((agent) => agent.principalId);
    sessionRegistry.setRosterPrincipalIds(ids);
  }, [sessionRegistry, state.roster, state.failedReads]);

  const rosterPrincipalIdsKey = useMemo(
    () =>
      didNotLoad("roster")
        ? ""
        : state.roster
            .map((agent) => agent.principalId.toLowerCase())
            .sort()
            .join(","),
    [state.roster, state.failedReads],
  );

  const refreshOwnedWorkspaceCounts = useCallback(async () => {
    const workspaceId = state.activeWorkspaceId;
    const pinned = runtime.accounts.pinContext();
    if (!pinned || !workspaceId || !pinned.isCurrent(workspaceId)) return;
    const seq = ++ownedWorkspaceCountsSeqRef.current;
    try {
      const res = await runtime.connection.read<Record<string, unknown>>(pinned, { resource: "account_agents" });
      if (seq !== ownedWorkspaceCountsSeqRef.current || !pinned.isCurrent(workspaceId)) return;
      if (!Array.isArray(res.agents)) return;
      const counts: Record<string, number> = {};
      for (const row of res.agents) {
        const agent = accountAgentFromRow(row);
        if (!agent) continue;
        const activeCount = agent.workspaces.filter((w) => w.revokedAt === null && w.archivedAt === null).length;
        counts[agent.id.toLowerCase()] = activeCount;
      }
      setOwnedWorkspaceCounts(counts);
    } catch {
      // Non-fatal metadata enrichment; sidebar rows still render cleanly without counts.
    }
  }, [runtime.accounts, runtime.connection, state.activeWorkspaceId]);

  useEffect(() => {
    ownedWorkspaceCountsSeqRef.current += 1;
    setOwnedWorkspaceCounts({});
    if (!state.activeAccount || !state.activeWorkspaceId) return;
    void refreshOwnedWorkspaceCounts();
  }, [contextKey, state.activeAccount?.userId, state.activeWorkspaceId, rosterPrincipalIdsKey, refreshOwnedWorkspaceCounts]);

  const openDirectPerson = useCallback(
    (userId: string) => {
      pendingWorkspaceRestoreRef.current = null;
      setScopedDirectAgentId(null);
      setScopedChannelPaneTab(null);
      runtime.controller.setSection("channels");
      void runtime.controller.openUserDirectMessage(userId);
    },
    [runtime, setScopedDirectAgentId, setScopedChannelPaneTab],
  );

  const openOwnerAgentDm = useCallback(
    (principalId: string) => {
      pendingWorkspaceRestoreRef.current = null;
      const normalized = principalId.toLowerCase();
      const existingDm = state.conversations.find(
        (conv) => conv.kind === "dm" && conv.peerAgentId?.toLowerCase() === normalized,
      );
      if (existingDm) {
        setScopedDirectAgentId(null);
        setScopedChannelPaneTab(null);
        runtime.controller.setSection("channels");
        void runtime.controller.selectFeed({
          kind: "conversation",
          conversationId: existingDm.conversationId,
        });
        return;
      }
      const viewerId = state.activeAccount?.userId.trim().toLowerCase() ?? null;
      const hasOwnerBinding =
        viewerId !== null &&
        registrySnapshot.bindings.some(
          (b) =>
            !b.revokedAt &&
            b.ownerUserId.toLowerCase() === viewerId &&
            b.principalId.toLowerCase() === normalized,
        );
      if (hasOwnerBinding) {
        setScopedDirectAgentId(principalId);
        runtime.controller.setSection("channels");
        return;
      }
      setScopedDirectAgentId(null);
      setScopedChannelPaneTab(null);
      runtime.controller.setSection("channels");
      void runtime.controller.openAgentDirectMessage(principalId);
    },
    [runtime, state.conversations, registrySnapshot.bindings, setScopedDirectAgentId, setScopedChannelPaneTab],
  );

  const getHostShellStore = useCallback(
    (deviceId: string) => sessionRegistry?.getHostShellStore(deviceId) ?? null,
    [sessionRegistry],
  );
  const acquireHostShell = useCallback(
    (deviceId: string) => sessionRegistry?.acquireHostShell(deviceId) ?? null,
    [sessionRegistry],
  );
  const releaseHostShell = useCallback(
    (deviceId: string) => {
      sessionRegistry?.releaseHostShell(deviceId);
    },
    [sessionRegistry],
  );

  // Acquire & connect the selected host device shell store while the unified launch dialog is open.
  const launchDialogTargetDevice = useMemo(() => {
    if (!launchDialogState.open) return null;
    const requested = launchDialogState.deviceId?.toLowerCase() ?? "";
    return (
      (requested ? registrySnapshot.devices.find((d) => d.deviceId.toLowerCase() === requested) : registrySnapshot.devices[0]) ??
      null
    );
  }, [launchDialogState.open, launchDialogState.deviceId, registrySnapshot.devices]);

  useEffect(() => {
    if (!launchDialogState.open || !launchDialogTargetDevice || !sessionRegistry) {
      setLaunchDialogStore(null);
      return;
    }
    const devId = launchDialogTargetDevice.deviceId;
    const acquired = sessionRegistry.acquireHostShell(devId);
    setLaunchDialogStore(acquired);
    if (acquired && acquired.getRelayClient().getState() === "idle") {
      void acquired.connect().catch(() => {});
    }
    return () => {
      sessionRegistry.releaseHostShell(devId);
    };
  }, [launchDialogState.open, launchDialogTargetDevice?.deviceId, sessionRegistry]);

  const launchDialogShellState = useSyncExternalStore(
    launchDialogStore ? launchDialogStore.subscribe : NOOP_SUBSCRIBE,
    launchDialogStore ? launchDialogStore.getSnapshot : (NULL_SNAPSHOT as () => HostDeviceShellStoreState | null),
  );

  const pendingLaunchesByDevice = useMemo(() => {
    const userId = state.activeAccount?.userId ?? null;
    const workspaceId = state.activeWorkspaceId ?? null;
    const counts: Record<string, number> = {};
    if (!userId || !workspaceId) return counts;
    for (const dev of registrySnapshot.devices) {
      const list = listRemoteAgentLaunchRecords(
        remoteLaunchStorage,
        { originHash: runtime.accounts.originHash, userId, deviceId: dev.deviceId },
        { workspaceId },
      );
      if (list.length > 0) {
        counts[dev.deviceId.toLowerCase()] = list.length;
      }
    }
    return counts;
  }, [
    launchJournalVersion,
    remoteLaunchStorage,
    runtime.accounts.originHash,
    state.activeAccount?.userId,
    state.activeWorkspaceId,
    registrySnapshot.devices,
  ]);

  const launchDialogPendingLaunches = useMemo((): readonly RemoteAgentLaunchRecord[] => {
    const userId = state.activeAccount?.userId ?? null;
    const workspaceId = state.activeWorkspaceId ?? null;
    const devId = launchDialogTargetDevice?.deviceId ?? null;
    if (!launchDialogState.open || !userId || !workspaceId || !devId) return [];
    return listRemoteAgentLaunchRecords(
      remoteLaunchStorage,
      { originHash: runtime.accounts.originHash, userId, deviceId: devId },
      { workspaceId },
    );
  }, [
    launchDialogState.open,
    launchJournalVersion,
    remoteLaunchStorage,
    runtime.accounts.originHash,
    state.activeAccount?.userId,
    state.activeWorkspaceId,
    launchDialogTargetDevice?.deviceId,
  ]);

  const handleConfigureLocalHostRuntimeLimit = useCallback(async () => {
    if (!desktopOnboardingBridge?.configureLocalHostRuntimeLimit) return null;
    const pinned = runtime.accounts.pinContext();
    if (!pinned) {
      throw new Error("Sign in as the owner of this host.");
    }
    const res = await desktopOnboardingBridge.configureLocalHostRuntimeLimit();
    if (!pinned.isCurrent()) {
      throw new Error("Account changed while updating the local host limit.");
    }
    if (!res.ok) {
      throw new Error(res.error.message);
    }
    await refreshLocalHostStatus();
    await refreshHostDirectoryRef.current?.();
    await sessionRegistry?.refreshLocalSecurityState();
    return res.data.maxRuntimeMode;
  }, [desktopOnboardingBridge, runtime.accounts, refreshLocalHostStatus, sessionRegistry]);

  const localDialogDevice = localHostStatus?.mode === "embedded" && localHostStatus.state === "running" &&
    localHostStatus.ownerUserId?.toLowerCase() === state.activeAccount?.userId?.toLowerCase() &&
    localHostStatus.deviceId?.toLowerCase() === launchDialogTargetDevice?.deviceId?.toLowerCase()
    ? launchDialogTargetDevice : null;
  useEffect(() => {
    if (!launchDialogState.open || !localDialogDevice || !desktopOnboardingBridge?.detectLocalProviders) {
      return;
    }
    let active = true;
    void desktopOnboardingBridge
      .detectLocalProviders()
      .then((res) => {
        if (!active || !res.ok) return;
        const map: Record<string, ProviderReadinessInfo> = {};
        for (const p of res.data.providers) {
          const readiness = formatProviderReadiness({ installed: p.installed });
          if (!readiness) continue;
          const engineKey = p.engineProvider.trim().toLowerCase();
          const idKey = p.id.trim().toLowerCase();
          if (engineKey) map[engineKey] = readiness;
          if (idKey) map[idKey] = readiness;
        }
        setLocalProviderReadinessById(map);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [launchDialogState.open, localDialogDevice, desktopOnboardingBridge]);
  const handleLaunchAndBindAgent = useCallback(
    async (input: LaunchAndBindAgentSubmitInput) => {
      const pinned = runtime.accounts.pinContext();
      const workspaceId = state.activeWorkspaceId;
      const targetDevice = launchDialogTargetDevice;
      const store = launchDialogStore;
      if (!pinned || !workspaceId || !pinned.isCurrent(workspaceId) || !targetDevice || !store) {
        throw new Error("Select an online host and workspace first.");
      }
      try {
        const result = await executeOrResumeRemoteAgentLaunch({
          storage: remoteLaunchStorage,
          originHash: runtime.accounts.originHash,
          pinned,
          workspaceId,
          deviceId: targetDevice.deviceId,
          deviceGeneration: targetDevice.deviceGeneration,
          hostPort: store,
          commandPort: runtime.connection,
          agentName: input.agentName,
          channelIds: input.channelIds,
          projectId: input.projectId,
          cwd: input.cwd,
          workspaceStrategy: input.workspaceStrategy,
          title: input.title,
          prompt: input.prompt,
          provider: input.provider,
          model: input.model,
          runtimeMode: input.runtimeMode,
        });
        setLaunchJournalVersion((v) => v + 1);
        await runtime.controller.refreshPeople();
        refreshHostDirectoryRef.current?.();
        if (sectionKeepsOverviewLive(sectionRef.current)) {
          void runtime.controller.refreshOverview();
        }
        openOwnerAgentDm(result.principalId);
      } catch (err) {
        setLaunchJournalVersion((v) => v + 1);
        throw err;
      }
    },
    [
      runtime.accounts,
      runtime.connection,
      runtime.controller,
      state.activeWorkspaceId,
      launchDialogTargetDevice,
      launchDialogStore,
      remoteLaunchStorage,
      openOwnerAgentDm,
    ],
  );

  const handleResumePendingLaunch = useCallback(
    async (record: RemoteAgentLaunchRecord, finishWithoutRemainingChannels = false) => {
      const pinned = runtime.accounts.pinContext();
      const workspaceId = state.activeWorkspaceId;
      const targetDevice = launchDialogTargetDevice;
      const store = launchDialogStore;
      if (!pinned || !workspaceId || !pinned.isCurrent(workspaceId) || !targetDevice || !store) {
        throw new Error("Select an online host and workspace first.");
      }
      try {
        const result = await executeOrResumeRemoteAgentLaunch({
          storage: remoteLaunchStorage,
          originHash: runtime.accounts.originHash,
          pinned,
          workspaceId,
          deviceId: targetDevice.deviceId,
          deviceGeneration: targetDevice.deviceGeneration,
          hostPort: store,
          commandPort: runtime.connection,
          resumeOperationId: record.operationId,
          finishWithoutRemainingChannels,
        });
        setLaunchJournalVersion((v) => v + 1);
        await runtime.controller.refreshPeople();
        refreshHostDirectoryRef.current?.();
        if (sectionKeepsOverviewLive(sectionRef.current)) {
          void runtime.controller.refreshOverview();
        }
        openOwnerAgentDm(result.principalId);
      } catch (err) {
        setLaunchJournalVersion((v) => v + 1);
        throw err;
      }
    },
    [
      runtime.accounts,
      runtime.connection,
      runtime.controller,
      state.activeWorkspaceId,
      launchDialogTargetDevice,
      launchDialogStore,
      remoteLaunchStorage,
      openOwnerAgentDm,
    ],
  );

  const handleCleanupPendingLaunch = useCallback(
    async (record: RemoteAgentLaunchRecord) => {
      const pinned = runtime.accounts.pinContext();
      const workspaceId = state.activeWorkspaceId;
      if (!pinned || !workspaceId || !pinned.isCurrent(workspaceId)) {
        throw new Error("Sign in and select a workspace first.");
      }
      try {
        await cleanupAbandonedRemoteAgentLaunch({
          storage: remoteLaunchStorage,
          originHash: runtime.accounts.originHash,
          pinned,
          workspaceId,
          deviceId: record.deviceId,
          operationId: record.operationId,
          commandPort: runtime.connection,
        });
        setLaunchJournalVersion((v) => v + 1);
        refreshHostDirectoryRef.current?.();
      } catch (err) {
        setLaunchJournalVersion((v) => v + 1);
        throw err;
      }
    },
    [runtime.accounts, runtime.connection, state.activeWorkspaceId, remoteLaunchStorage],
  );
  const [pendingHostThreadTarget, setPendingHostThreadTarget] = useState<{
    readonly contextKey: string;
    readonly deviceId: string;
    readonly threadId: string;
  } | null>(null);

  const openHostScheduleThread = useCallback(
    (deviceId: string, threadId: string) => {
      if (!sessionRegistry) return;
      const store = sessionRegistry.acquireHostShell(deviceId);
      if (store) {
        void store.selectThread(threadId).catch(() => {});
      }
      setPendingHostThreadTarget({ contextKey, deviceId: deviceId.toLowerCase(), threadId });
      const matchedBinding = resolveBindingForHostThread({
        deviceId,
        threadId,
        bindings: registrySnapshot.bindings,
        threads: store?.getSnapshot().threads ?? [],
      });
      if (matchedBinding) {
        openOwnerAgentDm(matchedBinding.principalId);
      }
    },
    [sessionRegistry, contextKey, registrySnapshot.bindings, openOwnerAgentDm],
  );

  const agentStatusActionFor = useCallback(
    (principalId: string): (() => void) | null => {
      const hostThreadsByDevice = new Map<string, readonly HostThreadSummary[]>();
      if (sessionRegistry) {
        for (const shell of sessionRegistry.getAllHostShellStores()) {
          const snap = shell.getSnapshot();
          hostThreadsByDevice.set(snap.device.deviceId.toLowerCase(), snap.threads);
        }
      }
      const target = resolveAgentLiveStatusTarget({
        principalId,
        viewerUserId: state.activeAccount?.userId ?? null,
        workspaceId: state.activeWorkspaceId,
        roster: didNotLoad("roster") ? [] : state.roster,
        conversations: state.conversations,
        bindings: registrySnapshot.bindings,
        hostThreadsByDevice,
        allowSharedWorkspaceBindings: true,
      });
      if (!target) return null;
      return () => {
        if (target.kind === "host_thread") {
          openHostScheduleThread(target.deviceId, target.threadId);
        } else if (target.kind === "agent_dm") {
          openOwnerAgentDm(target.principalId);
        } else {
          setScopedDirectAgentId(null);
          setScopedChannelPaneTab(null);
          runtime.controller.setSection("channels");
          void runtime.controller.selectFeed({
            kind: "conversation",
            conversationId: target.conversationId,
          });
        }
      };
    },
    [
      sessionRegistry,
      registrySnapshot,
      state.activeAccount?.userId,
      state.activeWorkspaceId,
      state.roster,
      state.conversations,
      state.failedReads,
      openHostScheduleThread,
      openOwnerAgentDm,
      runtime,
      setScopedDirectAgentId,
      setScopedChannelPaneTab,
    ],
  );

  const ownerWaitingItems = useMemo(
    () =>
      mergeOwnerWaitingItems({
        sources: sessionRegistry
          ? [...sessionRegistry.getAllStores(), ...sessionRegistry.getAllHostShellStores()]
          : [],
        viewerUserId: state.activeAccount?.userId ?? null,
        workspaceId: state.activeWorkspaceId,
        roster: didNotLoad("roster") ? [] : state.roster,
        devices: registrySnapshot.devices,
        hostFingerprints: registrySnapshot.pinnedHostFingerprints,
      }),
    [
      sessionRegistry,
      registrySnapshot,
      state.activeAccount?.userId,
      state.activeWorkspaceId,
      state.roster,
      state.failedReads,
    ],
  );

  const handleRespondOwnerApproval = useCallback(
    async (bindingId: string, requestId: string, decision: ApprovalDecision) => {
      if (!sessionRegistry) throw new Error("Agent session is unavailable.");
      await sessionRegistry.respondApproval(bindingId, requestId, decision);
    },
    [sessionRegistry],
  );

  const handleRespondOwnerUserInput = useCallback(
    async (bindingId: string, requestId: string, answers: Readonly<Record<string, unknown>>) => {
      if (!sessionRegistry) throw new Error("Agent session is unavailable.");
      await sessionRegistry.respondUserInput(bindingId, requestId, answers);
    },
    [sessionRegistry],
  );

  const handleRespondOwnerSecret = useCallback(
    async (bindingId: string, requestId: string, values: Readonly<Record<string, string>>) => {
      if (!sessionRegistry) throw new Error("Agent session is unavailable.");
      await sessionRegistry.respondSecretRequest(bindingId, requestId, values);
    },
    [sessionRegistry],
  );

  const agentDmRoute = useMemo(
    () =>
      resolveAgentDmRoute({
        activeFeed: state.activeFeed,
        directAgentId,
        conversations: state.conversations,
        roster: state.roster,
        viewerUserId: state.activeAccount?.userId ?? null,
        workspaceId: state.activeWorkspaceId,
        bindings: registrySnapshot.bindings,
        devices: registrySnapshot.devices,
        allowSharedWorkspaceBindings: true,
      }),
    [
      state.activeFeed,
      directAgentId,
      state.conversations,
      state.roster,
      state.activeAccount?.userId,
      state.activeWorkspaceId,
      registrySnapshot.bindings,
      registrySnapshot.devices,
    ],
  );

  const activeOwnerBindingId =
    agentDmRoute.kind === "owner_bound" ? agentDmRoute.binding.bindingId : null;
  const activeOwnerDeviceId =
    agentDmRoute.kind === "owner_bound" ? agentDmRoute.binding.deviceId : null;

  useEffect(() => {
    if (!sessionRegistry || !activeOwnerBindingId) return;
    sessionRegistry.acquireActiveBinding(activeOwnerBindingId);
    return () => {
      sessionRegistry.releaseActiveBinding(activeOwnerBindingId);
    };
  }, [sessionRegistry, activeOwnerBindingId]);

  useEffect(() => {
    if (!sessionRegistry || !activeOwnerDeviceId) return;
    sessionRegistry.acquireHostShell(activeOwnerDeviceId);
    return () => {
      sessionRegistry.releaseHostShell(activeOwnerDeviceId);
    };
  }, [sessionRegistry, activeOwnerDeviceId]);

  const boundAgentStore =
    agentDmRoute.kind === "owner_bound" && sessionRegistry
      ? sessionRegistry.getStore(agentDmRoute.binding.bindingId)
      : null;
  const activeHostShellStore =
    agentDmRoute.kind === "owner_bound" && sessionRegistry
      ? sessionRegistry.getHostShellStore(agentDmRoute.binding.deviceId)
      : null;

  const directAgentHeader =
    directAgentId && agentDmRoute.kind === "owner_bound"
      ? { principalId: agentDmRoute.agent.principalId, name: agentDmRoute.agent.name }
      : null;

  // Outside a specific channel (DMs, Waiting, AgentThreadView), Brain links resolve Workspace base topics only.
  const workspaceBaseBrainTopics = useMemo(
    () => state.brainTopics.filter((topic) => topic.scope === "workspace" && topic.channelId === null),
    [state.brainTopics],
  );

  const activeChannelFeed = state.activeFeed?.kind === "channel" ? state.activeFeed : null;
  const activeChannel =
    state.section === "channels" && !directAgentId && activeChannelFeed !== null
      ? (state.channels.find((channel) => channel.channelId === activeChannelFeed.channelId) ?? null)
      : null;

  const activeChannelWaitingCount = useMemo(
    () =>
      activeChannel
        ? waitingForChannelView(activeChannel, state.waitingAsks, state.waitingTodos).count
        : 0,
    [activeChannel, state.waitingAsks, state.waitingTodos],
  );

  const workspaceWaitingCount =
    computeWaitingCount({
      waitingAsksLoaded: state.waitingAsksLoaded,
      waitingAsksTotal: state.waitingAsksTotal,
      waitingAsksCount: state.waitingAsks.length,
      waitingTodosLoaded: state.waitingTodosLoaded,
      waitingTodosTotal: state.waitingTodosTotal,
      waitingTodosCount: state.waitingTodos.length,
      overview: liveOverview,
      todos: state.todos,
      viewerUserId: state.activeAccount?.userId ?? null,
    }) + ownerWaitingItems.length;

  const channelWaitingData = useMemo<ChannelWaitingPaneData>(
    () => ({
      waitingAsks: state.waitingAsks,
      waitingAskChoices: state.waitingAskChoices,
      waitingTodos: state.waitingTodos,
      todos: state.todos,
      waitingLoaded: state.waitingAsksLoaded || state.waitingTodosLoaded,
      waitingFailed: state.waitingAsksFailed || state.waitingTodosFailed,
      workspaceWaitingCount,
      channels: state.channels,
      conversations: state.conversations,
      viewerRole: viewerRole ?? null,
      agentStatusFor,
      agentStatusActionFor,
      onOpenFeed: (target) => {
        setScopedDirectAgentId(null);
        if (target.kind !== "channel") {
          setScopedChannelPaneTab(null);
        }
        runtime.controller.setSection("channels");
        void runtime.controller.selectFeed(target);
      },
      onOpenWaitingQueue: () => {
        setScopedChannelPaneTab(null);
        setScopedDirectAgentId(null);
        runtime.controller.setSection("todos");
      },
      onOpenTodoDetail: async (todoId) => {
        setScopedChannelPaneTab(null);
        setScopedDirectAgentId(null);
        runtime.controller.setSection("todos");
        await runtime.controller.readTodoDetail(todoId);
      },
      onRetryWaiting: () => runtime.controller.refreshWaiting(),
      onAnswerChoice: (signalId, multi, submission) =>
        runtime.controller.answerChoice(signalId, multi, submission),
      onAnswerPlainAsk: (signalId, bodyText) =>
        runtime.controller.answerPlainAsk(signalId, bodyText),
      onReadForAssignment: (todoId) => runtime.controller.readTodoDetail(todoId, false),
      onAssignTodo: (todo, input) => runtime.controller.assignTodo(todo, input),
      onDecideApprovalEntry: (entry, decision, note) =>
        runtime.controller.decideApprovalEntry(entry, decision, note),
      onAnswerOfferEntry: (entry, answer, fromDetail) =>
        runtime.controller.answerOfferEntry(entry, answer, { fromDetail }),
      onMarkWaitingTodoDone: (entry) => runtime.controller.markWaitingTodoDone(entry),
    }),
    [
      state.waitingAsks,
      state.waitingAskChoices,
      state.waitingTodos,
      state.todos,
      state.waitingAsksLoaded,
      state.waitingTodosLoaded,
      state.waitingAsksFailed,
      state.waitingTodosFailed,
      workspaceWaitingCount,
      state.channels,
      state.conversations,
      viewerRole,
      agentStatusFor,
      agentStatusActionFor,
      runtime,
      setScopedDirectAgentId,
      setScopedChannelPaneTab,
    ],
  );

  const toggleChannelPaneTab = useCallback(
    (tab: ChannelContextTab) => {
      setScopedChannelPaneTab((current) => {
        if (current === tab) return null;
        runtime.controller.setActiveThreadRoot(null);
        return tab;
      });
    },
    [runtime, setScopedChannelPaneTab],
  );

  const handleChatOpenBrainTopic = useCallback(
    (target: BrainTopicOpenTarget) => {
      if (state.activeFeed?.kind !== "channel") {
        runtime.controller.setSection("brain");
      }
      return runtime.controller.openBrainTopic(target);
    },
    [runtime, state.activeFeed?.kind],
  );

  const chatView = (
    <ChatView
      key={contextKey}
      activeFeed={state.activeFeed}
      channels={state.channels}
      conversations={state.conversations}
      signals={state.signals}
      nextCursor={state.signalsNextCursor}
      activeThreadRootId={state.activeThreadRootId}
      brainTopics={state.brainTopics}
      activeBrainPage={state.activeBrainPage}
      brainMemories={state.brainMemories}
      files={didNotLoad("files") ? [] : state.files}
      channelMembersByChannel={state.channelMembersByChannel}
      channelMembersLoaded={state.channelMembersLoaded}
      channelPaneTab={channelPaneTab}
      onSelectChannelPaneTab={setScopedChannelPaneTab}
      channelWaiting={channelWaitingData}
      members={state.members}
      agents={state.roster}
      viewerUserId={state.activeAccount?.userId ?? null}
      loginId={state.activeAccount?.loginId ?? null}
      workspaceId={state.activeWorkspaceId}
      draftStore={runtime.drafts}
      // Read means seen: the tab is showing and the reader is at the newest message.
      onReadNewest={readNewest}
      onLoadMore={() => {
        if (state.activeFeed && state.signalsNextCursor) {
          void runtime.controller.selectFeed(state.activeFeed, state.signalsNextCursor);
        }
      }}
      onPostSignal={async (input) => {
        // False means nothing was sent. An accepted message resolves true even when it
        // cannot be shown yet, so it is never offered for sending twice.
        const sent = await runtime.controller.postSignal(input);
        if (!sent) throw new Error("Message was not sent.");
      }}
      onLoadAttachment={loadAttachment}
      onLoadFileBlob={loadAttachment}
      onRefreshFiles={refreshFiles}
      onUploadFile={uploadWorkspaceFile}
      onRemoveFile={removeWorkspaceFile}
      onToggleReaction={toggleReaction}
      agentStatusFor={agentStatusFor}
      agentStatusActionFor={agentStatusActionFor}
      onSelectThread={(id) => runtime.controller.setActiveThreadRoot(id)}
      onOpenBrainTopic={handleChatOpenBrainTopic}
      onCloseBrainPage={closeBrainPage}
      onSaveBrainTopic={saveBrainTopic}
      onRefreshBrainMemories={refreshBrainMemories}
      onLoadChannelAccess={loadChannelAccess}
      onAdmitChannelMembers={admitChannelMembers}
      onRemoveChannelMember={removeChannelMember}
    />
  );

  const [hostVerifyFocus, setHostVerifyFocus] = useState<{ readonly deviceId: string; readonly nonce: number } | null>(null);
  const openHostPairing = useCallback((deviceId?: unknown) => {
    setScopedDirectAgentId(null);
    setSettingsFocus(null);
    // Callers may pass a click event; only a host device id string selects a row to verify.
    setHostVerifyFocus((current) =>
      typeof deviceId === "string" && UUID_TEXT_RE.test(deviceId)
        ? { deviceId: deviceId.toLowerCase(), nonce: (current?.nonce ?? 0) + 1 }
        : null,
    );
    runtime.controller.setSection("settings");
  }, [runtime, setScopedDirectAgentId]);

  const openConnector = useCallback(
    (connector: string) => {
      setScopedDirectAgentId(null);
      setSettingsFocus((current) => ({ section: "connectors", connector, nonce: (current?.nonce ?? 0) + 1 }));
      runtime.controller.setSection("settings");
    },
    [runtime, setScopedDirectAgentId],
  );

  const isDesktopShell = typeof window !== "undefined" && "commonswarmDesktop" in window;
  const hasLocalControlKey = !registrySnapshot.localControlKeyLoaded || registrySnapshot.localControlKey !== null;

  const providerContext = runtime.accounts.pinContext();
  const localSettingsDevice = registrySnapshot.devices.find(device =>
    device.deviceId === embeddedDeviceId && device.deviceGeneration === localHostStatus?.deviceGeneration);
  const projectActions = localProjectActions(desktopOnboardingBridge, providerContext, localSettingsDevice);
  const settingsStore = localSettingsDevice && sessionRegistry?.getHostShellStore(localSettingsDevice.deviceId);
  const localProjectId = useSyncExternalStore(settingsStore?.subscribe ?? NOOP_SUBSCRIBE,
    () => settingsStore?.getSnapshot().projects[0]?.projectId);
  const usageLogin = providerContext?.loginId;
  const usageWorkspace = providerContext?.workspaceId;
  const usageGeneration = providerContext?.viewGeneration;
  const deviceGeneration = localSettingsDevice?.deviceGeneration;
  const pairedOwner = localHostStatus?.state === "running" && localHostStatus?.mode === "embedded" &&
    localHostStatus.ownerUserId === state.activeAccount?.userId && usageWorkspace === state.activeWorkspaceId;
  const usageTarget = useMemo(() => pairedOwner && usageLogin && usageWorkspace && usageGeneration !== undefined &&
    embeddedDeviceId && deviceGeneration && localProjectId ? {
      context: { loginId: usageLogin, workspaceId: usageWorkspace, viewGeneration: usageGeneration },
      deviceId: embeddedDeviceId, deviceGeneration, projectId: localProjectId,
    } : null, [pairedOwner, usageLogin, usageWorkspace, usageGeneration, embeddedDeviceId, deviceGeneration, localProjectId]);
  const probeSettingsHost = useCallback(async () => {
    if (!settingsStore) throw new Error("Local host is unavailable.");
    const { ack } = await settingsStore.readOrchestration("server.probe");
    const result = ack.result as { serverTime?: unknown } | undefined;
    return typeof result?.serverTime === "string" ? { serverTime: result.serverTime } : {};
  }, [settingsStore]);
  const providerSettings = settingsStore && providerContext?.workspaceId && providerContext.isCurrent(state.activeWorkspaceId) &&
    supportsProjectProviders(desktopOnboardingBridge) && localSettingsDevice && localHostStatus?.mode === "embedded"
    ? {
      bridge: desktopOnboardingBridge, probeHost: probeSettingsHost,
      context: { loginId: providerContext.loginId, workspaceId: providerContext.workspaceId, viewGeneration: providerContext.viewGeneration },
      deviceId: localSettingsDevice.deviceId, deviceGeneration: localSettingsDevice.deviceGeneration, deviceLabel: localSettingsDevice.label,
      projects: settingsStore.getSnapshot().projects,
    } : undefined;
  const [hostConnectors, setHostConnectors] = useState<readonly McpConnectorView[]>([]);
  const hasDesktopMcpIpc =
    desktopOnboardingBridge !== null &&
    typeof desktopOnboardingBridge.mcpListConnectors === "function" &&
    typeof desktopOnboardingBridge.mcpUpsertRemote === "function" &&
    typeof desktopOnboardingBridge.mcpUpsertStdio === "function" &&
    typeof desktopOnboardingBridge.mcpSetEnabled === "function" &&
    typeof desktopOnboardingBridge.mcpRemoveConnector === "function" &&
    typeof desktopOnboardingBridge.mcpSetToolGrant === "function" &&
    typeof desktopOnboardingBridge.mcpStartSignIn === "function" &&
    typeof desktopOnboardingBridge.mcpRevokeSignIn === "function";

  const refreshHostConnectors = useCallback(async () => {
    if (!hasDesktopMcpIpc || !desktopOnboardingBridge?.mcpListConnectors) {
      setHostConnectors([]);
      return;
    }
    const pinned = runtime.accounts.pinContext();
    if (!pinned || !pinned.workspaceId) {
      setHostConnectors([]);
      return;
    }
    const res = await desktopOnboardingBridge.mcpListConnectors({
      context: {
        loginId: pinned.loginId,
        workspaceId: pinned.workspaceId,
        viewGeneration: pinned.viewGeneration,
      },
    });
    if (!pinned.isCurrent(pinned.workspaceId)) return;
    if (res.ok) {
      setHostConnectors(res.data.connectors);
    } else {
      setHostConnectors([]);
    }
  }, [desktopOnboardingBridge, hasDesktopMcpIpc, runtime.accounts]);

  useEffect(() => {
    if (!hasDesktopMcpIpc || !state.activeAccount || !state.activeWorkspaceId) {
      setHostConnectors([]);
      return;
    }
    void refreshHostConnectors();
  }, [hasDesktopMcpIpc, state.activeAccount?.loginId, state.activeWorkspaceId, refreshHostConnectors]);

  const isLocalDesktopOwnerForConnectors =
    hasDesktopMcpIpc &&
    state.activeAccount?.userId !== undefined &&
    localHostStatus !== null &&
    localHostStatus.state === "running" &&
    localHostStatus.ownerUserId !== null &&
    localHostStatus.ownerUserId.toLowerCase() === state.activeAccount.userId.toLowerCase() &&
    typeof localHostStatus.deviceId === "string" &&
    localHostStatus.deviceId.length > 0 &&
    typeof localHostStatus.deviceGeneration === "number" &&
    localHostStatus.deviceGeneration >= 1;

  const connectorsControls = useMemo<ConnectorsSectionProps | null>(() => {
    if (!hasDesktopMcpIpc || !desktopOnboardingBridge || !state.activeAccount || !state.activeWorkspaceId) {
      return null;
    }
    const requireClaim = () => {
      const pinned = runtime.accounts.pinContext();
      if (!pinned || !pinned.workspaceId) {
        throw new Error("Select an active signed-in workspace first.");
      }
      return {
        pinned,
        context: {
          loginId: pinned.loginId,
          workspaceId: pinned.workspaceId,
          viewGeneration: pinned.viewGeneration,
        },
      };
    };
    const unwrapIpc = <T,>(
      res: { readonly ok: true; readonly data: T } | { readonly ok: false; readonly error: { readonly message: string } },
    ): T => {
      if (!res.ok) throw new Error(res.error.message);
      return res.data;
    };
    return {
      connectors: hostConnectors,
      isLocalDesktopOwner: isLocalDesktopOwnerForConnectors,
      onAddPreset: async (preset: McpConnectorPresetItem) => {
        const { context } = requireClaim();
        unwrapIpc(
          await desktopOnboardingBridge.mcpUpsertRemote!({
            context,
            name: preset.name,
            label: preset.label,
            endpointUrl: preset.endpointUrl,
            issuer: preset.issuer,
            resource: preset.resource,
            scopes: preset.defaultScopes,
            presetId: preset.presetId,
          }),
        );
        await refreshHostConnectors();
      },
      onAddCustom: async (draft: McpConnectorDraftInput) => {
        const { context } = requireClaim();
        if (draft.transport === "https") {
          unwrapIpc(
            await desktopOnboardingBridge.mcpUpsertRemote!({
              context,
              name: draft.name.trim(),
              label: (draft.label ?? draft.name).trim(),
              endpointUrl: draft.endpointUrl?.trim() ?? "",
              issuer: (draft.issuer ?? draft.endpointUrl ?? "").trim(),
              resource: (draft.resource ?? draft.endpointUrl ?? "").trim(),
              scopes: (draft.scopesText ?? "").split(/\s+/).filter(Boolean),
            }),
          );
        } else {
          const argv = (draft.argvText ?? "")
            .split("\n")
            .map((line) => line.trim())
            .filter(Boolean);
          const env: Record<string, string> = {};
          for (const entry of draft.envEntries ?? []) {
            if (entry.name.trim()) env[entry.name.trim()] = entry.value;
          }
          unwrapIpc(
            await desktopOnboardingBridge.mcpUpsertStdio!({
              context,
              name: draft.name.trim(),
              label: (draft.label ?? draft.name).trim(),
              executablePath: draft.executablePath?.trim() ?? "",
              argv,
              cwd: draft.cwd?.trim() ?? "",
              env,
            }),
          );
        }
        await refreshHostConnectors();
      },
      onToggleConnector: async (connectorId: string, enabled: boolean) => {
        const { context } = requireClaim();
        unwrapIpc(
          await desktopOnboardingBridge.mcpSetEnabled!({
            context,
            connectorId,
            enabled,
          }),
        );
        await refreshHostConnectors();
      },
      onStartSignIn: async (connectorId: string) => {
        const { context } = requireClaim();
        unwrapIpc(
          await desktopOnboardingBridge.mcpStartSignIn!({
            context,
            connectorId,
          }),
        );
        await refreshHostConnectors();
      },
      onRevokeSignIn: async (connectorId: string) => {
        const { context } = requireClaim();
        unwrapIpc(
          await desktopOnboardingBridge.mcpRevokeSignIn!({
            context,
            connectorId,
          }),
        );
        await refreshHostConnectors();
      },
      onRemoveConnector: async (connectorId: string) => {
        const { context } = requireClaim();
        unwrapIpc(
          await desktopOnboardingBridge.mcpRemoveConnector!({
            context,
            connectorId,
          }),
        );
        await refreshHostConnectors();
      },
      onSetToolGrant: async (connectorId: string, toolName: string, mode: McpToolGrantMode) => {
        const { context } = requireClaim();
        unwrapIpc(
          await desktopOnboardingBridge.mcpSetToolGrant!({
            context,
            connectorId,
            toolName,
            mode,
          }),
        );
        await refreshHostConnectors();
      },
    };
  }, [
    hasDesktopMcpIpc,
    desktopOnboardingBridge,
    state.activeAccount,
    state.activeWorkspaceId,
    hostConnectors,
    isLocalDesktopOwnerForConnectors,
    runtime.accounts,
    refreshHostConnectors,
  ]);


  const hostPairingControls = useMemo<HostPairingControls | null>(() => {
    if (!sessionRegistry) return null;
    const clientKind = isDesktopShell ? "desktop" : "web";
    const activeUserId = state.activeAccount?.userId?.toLowerCase() ?? null;
    const localHostReady =
      desktopOnboardingBridge !== null &&
      activeUserId !== null &&
      localHostStatus !== null &&
      localHostStatus.state === "running" &&
      localHostStatus.ownerUserId?.toLowerCase() === activeUserId &&
      typeof localHostStatus.deviceId === "string" &&
      localHostStatus.deviceId.length > 0 &&
      typeof localHostStatus.deviceGeneration === "number" &&
      localHostStatus.deviceGeneration >= 1 &&
      typeof localHostStatus.identityPubEd25519 === "string" &&
      localHostStatus.identityPubEd25519.length > 0 &&
      typeof localHostStatus.identitySasFingerprint === "string" &&
      localHostStatus.identitySasFingerprint.length > 0;
    const localHostPairing = localHostReady
      ? {
          deviceId: localHostStatus.deviceId!,
          deviceGeneration: localHostStatus.deviceGeneration!,
          identityPubEd25519: localHostStatus.identityPubEd25519!,
          identitySasFingerprint: localHostStatus.identitySasFingerprint!,
          approvedControlKeyIds: localHostStatus.approvedControlKeyIds ?? [],
          ...(localHostStatus.mode === "embedded"
            ? {
                maxRuntimeMode: localHostStatus.maxRuntimeMode ?? null,
                localRuntime: {
                  state: localHostStatus.state,
                  brokerReady: localHostStatus.brokerReady,
                  engineReady: localHostStatus.engineReady,
                  relayReady: localHostStatus.relayReady,
                },
                ...(desktopOnboardingBridge.configureLocalHostRuntimeLimit
                  ? { onConfigureRuntimeLimit: handleConfigureLocalHostRuntimeLimit }
                  : {}),
              }
            : {}),
          onApproveKeyOnLocalHost: async (key: {
            readonly keyId: string;
            readonly publicKeyP256: string;
            readonly label: string;
            readonly clientKind: "web" | "desktop" | "mobile" | "cli";
          }) => {
            const pinned = runtime.accounts.pinContext();
            if (!pinned) {
              throw new Error("Sign in first.");
            }
            const res = await desktopOnboardingBridge!.pairLocalHost({
              context: {
                loginId: pinned.loginId,
                workspaceId: pinned.workspaceId,
                viewGeneration: pinned.viewGeneration,
              },
              expectedDeviceId: localHostStatus.deviceId!,
              expectedDeviceGeneration: localHostStatus.deviceGeneration!,
              expectedIdentityPubEd25519: localHostStatus.identityPubEd25519!,
              keyId: key.keyId,
              publicKeyP256: key.publicKeyP256,
              label: key.label,
              clientKind: key.clientKind,
            });
            if (!pinned.isCurrent()) {
              throw new Error("Account changed during key approval.");
            }
            if (!res.ok) {
              throw new Error(res.error.message);
            }
            await refreshLocalHostStatus();
            await sessionRegistry.refreshLocalSecurityState();
          },
        }
      : null;

    return {
      clientKind,
      defaultLabel: isDesktopShell ? "CommonSwarm Desktop" : "Web browser",
      localControlKey: registrySnapshot.localControlKey,
      localControlKeyLoaded: registrySnapshot.localControlKeyLoaded,
      devices: registrySnapshot.devices,
      pinnedHostFingerprints: registrySnapshot.pinnedHostFingerprints,
      localHostPairing,
      ...(desktopOnboardingBridge && localHostStatus?.mode === "embedded" ? {
        onSetupEmbeddedHost: () => setLocalHostSetupOpen(true),
      } : {}),
      onLoadCloudKeys: async () => {
        if (!runtime.desktopAuth) return sessionRegistry.fetchCloudControlKeys();
        const pinned = runtime.accounts.pinContext();
        if (!pinned) return { kind: "stale_context" };
        const result = await runtime.connection.read(pinned, { resource: "my_owner_control_keys" });
        const rows = Array.isArray(result.keys) ? result.keys : [];
        const keys = await Promise.all(rows.map((row) => parseOwnerControlKeyRow(row)));
        if (!pinned.isCurrent()) return { kind: "stale_context" };
        return { kind: "ok", keys: keys.filter((key) => key !== null).filter((key) => key.userId === pinned.userId) };
      },
      onEnrollControlKey: (opts) =>
        sessionRegistry.enrollLocalControlKey({
          clientKind,
          label: opts.label,
          ...(opts.rotate !== undefined ? { rotate: opts.rotate } : {}),
          ...(opts.revokePrevious !== undefined ? { revokePrevious: opts.revokePrevious } : {}),
        }),
      onRevokeControlKey: async (keyId) => {
        const result = await sessionRegistry.revokeControlKey(keyId);
        if (!runtime.desktopAuth) return result;
        await refreshLocalHostStatus();
        return { ...result, clearedLocalKey: result.clearedLocalKey || keyId === installationKey?.keyId };
      },
      onPinHost: (deviceId, expectedSas) => sessionRegistry.pinHost(deviceId, expectedSas),
      onUnpinHost: (deviceId) => sessionRegistry.unpinHost(deviceId),
      ...(isDesktopShell
        ? {
            remoteControlKey: registrySnapshot.remoteControlKey,
            onEnrollRemoteClient: () =>
              sessionRegistry.enrollLocalControlKey({ clientKind, label: "CommonSwarm Desktop (remote)" }),
          }
        : {}),
      ...(hostShellStatesByDeviceId ? { hostShellStatesByDeviceId } : {}),
      directoryLoaded: registrySnapshot.directoryLoaded,
      directoryStale: registrySnapshot.directoryStale,
      agentCountsByDeviceId: countAgentsByDevice(registrySnapshot.accountBindings),
      onRemoveHost: async (deviceId) => {
        try {
          await sessionRegistry.removeHostDevice(deviceId);
        } finally {
          // A lost answer is not proof either way; read the directory again.
          await refreshHostDirectoryRef.current?.();
        }
      },
      ...(desktopOnboardingBridge?.renameLocalHost && localHostReady
        ? {
            onRenameLocalHost: async (label: string) => {
              const pinned = runtime.accounts.pinContext();
              if (!pinned) throw new Error("Sign in first.");
              const res = await desktopOnboardingBridge.renameLocalHost!({
                context: { loginId: pinned.loginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration },
                label,
              });
              if (!pinned.isCurrent()) throw new Error("Account changed during rename.");
              if (!res.ok) {
                if (res.error.code === "device_revoked") await refreshLocalHostStatus();
                throw new Error(res.error.message);
              }
              await refreshHostDirectoryRef.current?.();
            },
          }
        : {}),
      localHostRemoved: localHostStatus?.enrollmentRevoked === true,
      verifyFocus: hostVerifyFocus,
      hasRemoteClientKey,
    };
  }, [
    hostShellStatesByDeviceId,
    hostVerifyFocus,
    hasRemoteClientKey,
    registrySnapshot.remoteControlKey,
    registrySnapshot.directoryLoaded,
    registrySnapshot.directoryStale,
    registrySnapshot.accountBindings,
    sessionRegistry,
    isDesktopShell,
    desktopOnboardingBridge,
    localHostStatus,
    state.activeAccount?.userId,
    runtime.accounts,
    refreshLocalHostStatus,
    handleConfigureLocalHostRuntimeLimit,
    registrySnapshot.localControlKey,
    registrySnapshot.localControlKeyLoaded,
    registrySnapshot.devices,
    registrySnapshot.pinnedHostFingerprints,
  ]);



  const agentDetailFor = useCallback(
    (principalId: string): SidebarAgentRowDetail | null => {
      const normPrincipal = principalId.trim().toLowerCase();
      if (!normPrincipal || didNotLoad("roster")) return null;
      const seat = state.roster.find((agent) => agent.principalId.toLowerCase() === normPrincipal) ?? null;
      if (!seat) return null;

      const viewerId = state.activeAccount?.userId.trim().toLowerCase() ?? null;
      const isOwner = Boolean(viewerId && seat.ownerUserId.toLowerCase() === viewerId);
      const sharedWorkspaceCount = isOwner ? (ownedWorkspaceCounts[normPrincipal] ?? 0) : 0;
      const hostLocation = agentHostFor(seat.principalId);
      const agentKind = classifySidebarAgentKind(seat, Boolean(hostLocation));

      if (!hostLocation || agentKind !== "thread") {
        return {
          agentKind,
          modelLabel: seat.model,
          ...(sharedWorkspaceCount > 1 ? { sharedWorkspaceCount } : {}),
        };
      }

      const binding =
        registrySnapshot.bindings.find(
          (b) => !b.revokedAt && b.bindingId.toLowerCase() === hostLocation.bindingId.toLowerCase(),
        ) ?? null;
      const storeSnap = sessionRegistry?.getStore(hostLocation.bindingId)?.getSnapshot() ?? null;
      const shellSnap = hostShellStatesByDeviceId?.[hostLocation.deviceId.toLowerCase()] ?? null;
      const matchingThreads = binding
        ? selectHostThreadsForAgentBinding({
            binding,
            threads: shellSnap?.threads ?? [],
          })
        : [];
      const rankedThreads = [...matchingThreads].sort((a, b) => {
        if (a.hasPendingRequest !== b.hasPendingRequest) return a.hasPendingRequest ? -1 : 1;
        const aWork = a.runState === "working" ? 1 : 0;
        const bWork = b.runState === "working" ? 1 : 0;
        if (aWork !== bWork) return bWork - aWork;
        return (b.updatedAt ?? "").localeCompare(a.updatedAt ?? "");
      });
      const primaryThread = rankedThreads[0] ?? null;
      const subThreads: SidebarAgentSubThread[] = rankedThreads.slice(0, 4).map((thread) => ({
        threadId: thread.threadId,
        deviceId: hostLocation.deviceId,
        title: thread.title || "Thread",
        branch: thread.branch ?? null,
        runState: thread.runState,
      }));
      const modelLabel =
        (storeSnap?.mode === "live_owner" ? storeSnap.modelSelection?.model : null) ??
        primaryThread?.modelSelection?.model ??
        seat.model;

      return {
        agentKind: "thread",
        hostLabel: hostLocation.label,
        hostOnline: hostLocation.online,
        hostPresenceKind: hostLocation.presence.kind,
        hostPresenceLabel: hostLocation.presence.label,
        isLocalMac: hostLocation.isLocalMac,
        modelLabel,
        branchLabel: primaryThread?.branch ?? null,
        threadTitle: primaryThread?.title ?? null,
        ...(sharedWorkspaceCount > 1 ? { sharedWorkspaceCount } : {}),
        ...(subThreads.length > 0 ? { subThreads } : {}),
      };
    },
    [
      state.roster,
      state.failedReads,
      state.activeAccount?.userId,
      ownedWorkspaceCounts,
      agentHostFor,
      registrySnapshot.bindings,
      sessionRegistry,
      hostShellStatesByDeviceId,
    ],
  );

  const handleSidebarNewAgent = useCallback(() => {
    const viewerId = state.activeAccount?.userId.trim().toLowerCase() ?? null;
    const ownedHosts = viewerId
      ? registrySnapshot.devices.filter(
          (device) => !device.revokedAt && device.ownerUserId.toLowerCase() === viewerId,
        )
      : [];
    if (ownedHosts.length > 0) {
      const localHost = embeddedDeviceId
        ? ownedHosts.find((d) => d.deviceId.toLowerCase() === embeddedDeviceId.toLowerCase()) ?? null
        : null;
      const onlineHost = ownedHosts.find((d) =>
        resolveHostDevicePresence({
          device: d,
          nowMs: Date.now(),
          shell: hostShellStatesByDeviceId?.[d.deviceId.toLowerCase()] ?? null,
          stale: registrySnapshot.directoryStale,
        }).kind === "online");
      const chosen = localHost ?? onlineHost ?? ownedHosts[0]!;
      setLaunchDialogState({ open: true, deviceId: chosen.deviceId, defaultBindAsAgent: true, contextKey });
      void refreshHostDirectoryRef.current?.();
      return;
    }
    if (
      desktopOnboardingBridge &&
      localHostStatus?.mode === "embedded" &&
      localHostStatus.engineBundled &&
      !localHostDiagnostic(localHostStatus)
    ) {
      void openLocalAgent();
      return;
    }
    setAddAgentDialog({ stayN: stay.current.n, mode: "all" });
  }, [
    state.activeAccount?.userId,
    registrySnapshot.devices,
    registrySnapshot.directoryStale,
    embeddedDeviceId,
    hostShellStatesByDeviceId,
    contextKey,
    desktopOnboardingBridge,
    localHostStatus,
  ]);

  const handleSidebarExistingAgent = useCallback(() => {
    setAddAgentDialog({ stayN: stay.current.n, mode: "existing" });
  }, []);

  const handleSidebarInvitePerson = useCallback(() => {
    actions.selectSection("invitations");
  }, [actions]);

  const activeStageHostLocation = useMemo(() => {
    if (state.section !== "channels" || agentDmRoute.kind !== "owner_bound") return null;
    return agentHostFor(agentDmRoute.agent.principalId);
  }, [state.section, agentDmRoute, agentHostFor]);

  const activeStageCanMoveHost = useMemo(() => {
    if (!activeStageHostLocation) return false;
    const targets = selectHandoffTargetHosts({
      devices: registrySnapshot.devices,
      viewerUserId: state.activeAccount?.userId ?? null,
      sourceDeviceId: activeStageHostLocation.deviceId,
      pinnedHostFingerprints: registrySnapshot.pinnedHostFingerprints,
      hostShellStatesByDeviceId,
      directoryLoaded: registrySnapshot.directoryLoaded,
      directoryStale: registrySnapshot.directoryStale,
    });
    return targets.length > 0;
  }, [
    activeStageHostLocation,
    registrySnapshot.devices,
    registrySnapshot.pinnedHostFingerprints,
    registrySnapshot.directoryLoaded,
    registrySnapshot.directoryStale,
    state.activeAccount?.userId,
    hostShellStatesByDeviceId,
  ]);

  const activeStageHostMeta = activeStageHostLocation ? (
    <AgentHostBadge
      location={activeStageHostLocation}
      canMove={activeStageCanMoveHost}
      onMoveToAnotherComputer={
        activeStageCanMoveHost ? () => setHandoffOpenNonce((n) => n + 1) : null
      }
      onOpenPairing={openHostPairing}
    />
  ) : null;

  const fetchCurrentCloudBindingForMove = useCallback(
    async (
      workspaceId: string,
      bindingId: string,
      pinned: ReturnType<typeof runtime.accounts.pinContext>,
    ) => {
      if (!pinned || !pinned.isCurrent(workspaceId) || !sessionRegistry) return null;
      await refreshHostDirectoryRef.current?.();
      if (!pinned.isCurrent(workspaceId)) return null;
      const targetKey = bindingId.trim().toLowerCase();
      return (
        sessionRegistry
          .getSnapshot()
          .bindings.find((b) => b.bindingId.trim().toLowerCase() === targetKey) ?? null
      );
    },
    [sessionRegistry],
  );

  const onlineHostDeviceIdsKey = useMemo(() => {
    if (!hostShellStatesByDeviceId) return "";
    return Object.entries(hostShellStatesByDeviceId)
      .filter(([, snap]) => Boolean(snap?.hostOnline))
      .map(([id]) => id)
      .sort()
      .join(",");
  }, [hostShellStatesByDeviceId]);

  const appAgentMoveService = useMemo(
    () =>
      sessionRegistry
        ? createAppAgentMoveService({
            viewerUserId: state.activeAccount?.userId ?? null,
            workspaceId: state.activeWorkspaceId,
            originHash: runtime.accounts.originHash,
            storage: remoteLaunchStorage,
            devices: registrySnapshot.devices,
            pinnedHostFingerprints: registrySnapshot.pinnedHostFingerprints,
            commandPort: runtime.connection,
            pinContext: () => runtime.accounts.pinContext(),
            acquireHostShell: (deviceId) => sessionRegistry.acquireHostShell(deviceId),
            getHostShellOnline: (deviceId) =>
              sessionRegistry.getHostShellStore(deviceId)?.getSnapshot().hostOnline ?? null,
            refreshDirectoryAndReadBinding: fetchCurrentCloudBindingForMove,
            onAfterMutation: async (workspaceId, pinned) => {
              if (!pinned || !pinned.isCurrent(workspaceId)) return;
              await refreshHostDirectoryRef.current?.();
              if (!pinned.isCurrent(workspaceId)) return;
              await sessionRegistry.refreshLocalSecurityState();
            },
            onJournalChange: () => setMoveJournalVersion((v) => v + 1),
            inFlightSet: reconcilingAgentMovesRef.current,
            executeHandoff: executeClientThreadHandoffOverRelay,
          })
        : null,
    [
      sessionRegistry,
      state.activeAccount?.userId,
      state.activeWorkspaceId,
      runtime.accounts,
      runtime.connection,
      remoteLaunchStorage,
      registrySnapshot.devices,
      registrySnapshot.pinnedHostFingerprints,
      fetchCurrentCloudBindingForMove,
    ],
  );

  // Automatic durable reconciliation on startup / host reconnect for pending agent-seat
  // moves in `applying`, `moving_cloud`, or `binding_target`.
  useEffect(() => {
    if (!appAgentMoveService) return;
    void appAgentMoveService.reconcilePendingMoves();
  }, [appAgentMoveService, onlineHostDeviceIdsKey]);

  const expiredAgentMoves = useMemo(
    () => (appAgentMoveService ? appAgentMoveService.listExpiredMoves() : []),
    [appAgentMoveService, moveJournalVersion],
  );

  const localExecution = runtime.localExecution ?? null;
  const showLocalExecutionPane = Boolean(
    localExecution && state.activeWorkspaceId && hasAnyLocalExecutionCapability(localExecution.getCapabilities()),
  );

  return (
    <ProviderUsageTarget.Provider value={usageTarget}>
      <AppShell
        state={state}
        actions={actions}
        invitationCount={invitationCount}
        extraWaitingCount={ownerWaitingItems.length}
        directAgent={directAgentHeader}
        liveOverview={liveOverview}
        agentStatusFor={agentStatusFor}
        agentHostFor={agentHostFor}
        agentDetailFor={agentDetailFor}
        agentStatusActionFor={agentStatusActionFor}
        onOpenDirectAgent={openOwnerAgentDm}
        onOpenDirectPerson={openDirectPerson}
        onOpenAgentSubThread={openHostScheduleThread}
        onAddNewAgent={handleSidebarNewAgent}
        onAddExistingAgent={handleSidebarExistingAgent}
        onInvitePerson={handleSidebarInvitePerson}
        stageMeta={activeStageHostMeta}
        channelLead={activeChannel && <ChannelLeadControl key={contextKey + activeChannel.channelId} channel={activeChannel}
          controller={runtime.controller} state={state} viewerRole={viewerRole} />}
        headerActions={
          // Offered once the workspace's lists have been read, with or without agents in it.
          state.section === "channels" && activeChannel && state.activeWorkspaceId ? (
            <div data-slot="channel-header-actions">
              <Button
                tone={channelPaneTab === "waiting" ? "secondary" : "quiet"}
                size="xs"
                aria-label={
                  activeChannelWaitingCount > 0
                    ? `Channel waiting, ${activeChannelWaitingCount}`
                    : "Channel waiting"
                }
                aria-pressed={channelPaneTab === "waiting"}
                data-channel-open-waiting=""
                onClick={() => toggleChannelPaneTab("waiting")}
              >
                <CircleDotIcon className="size-3.5" aria-hidden="true" />
                <span data-slot="channel-header-label">Waiting</span>
                {activeChannelWaitingCount > 0 ? (
                  <span data-slot="channel-waiting-count">{activeChannelWaitingCount}</span>
                ) : null}
              </Button>
              <Button
                tone={channelPaneTab === "files" ? "secondary" : "quiet"}
                size="xs"
                aria-label="Channel files"
                aria-pressed={channelPaneTab === "files"}
                data-channel-open-files=""
                onClick={() => toggleChannelPaneTab("files")}
              >
                <FileTextIcon className="size-3.5" aria-hidden="true" />
                <span data-slot="channel-header-label">Files</span>
              </Button>
              <Button
                tone={channelPaneTab === "brain" ? "secondary" : "quiet"}
                size="xs"
                aria-label="Channel Brain"
                aria-pressed={channelPaneTab === "brain"}
                data-channel-open-brain=""
                onClick={() => toggleChannelPaneTab("brain")}
              >
                <BookOpenIcon className="size-3.5" aria-hidden="true" />
                <span data-slot="channel-header-label">Brain</span>
              </Button>
              {!activeChannel.isGeneral ? (
                <Button
                  tone={channelPaneTab === "access" ? "secondary" : "quiet"}
                  size="xs"
                  aria-label={activeChannel.isPrivate ? "Channel members" : "Channel agents"}
                  aria-pressed={channelPaneTab === "access"}
                  data-channel-open-access=""
                  onClick={() => toggleChannelPaneTab("access")}
                >
                  <UsersIcon className="size-3.5" aria-hidden="true" />
                  <span data-slot="channel-header-label">{activeChannel.isPrivate ? "Members" : "Agents"}</span>
                </Button>
              ) : null}
            </div>
          ) : state.section === "roster" && state.listsLoaded && state.activeWorkspaceId ? (
            <div data-slot="roster-header-actions">
              {desktopOnboardingBridge && localHostStatus?.mode === "embedded" && localHostStatus.engineBundled && !localHostDiagnostic(localHostStatus) ? (
                <Button
                  tone="primary"
                  size="sm"
                  data-local-host-setup-open=""
                  disabled={!sessionRegistry || localHostStatus.state === "starting" || localHostStatus.state === "stopping"}
                  onClick={() => void openLocalAgent()}
                >
                  {localHostStatus.state === "running" ? "New local agent" : "Set up this Mac"}
                </Button>
              ) : null}
              <Button tone="secondary" size="sm" data-add-agent-open="" onClick={() => setAddAgentDialog({ stayN: stay.current.n, mode: "all" })}>
                Add existing agent
              </Button>
            </div>
          ) : state.section === "files" && state.listsLoaded && state.activeWorkspaceId && !didNotLoad("files") ? (
            <Button
              tone="secondary"
              size="sm"
              data-file-upload-open=""
              disabled={fileUploading}
              onClick={() => fileUploadOpenerRef.current?.()}
            >
              {fileUploading ? "Uploading…" : "Upload file"}
            </Button>
          ) : state.section === "brain" && state.listsLoaded && state.activeWorkspaceId && !didNotLoad("files") ? (
            <Button
              tone="secondary"
              size="sm"
              data-brain-new-open=""
              onClick={() => brainNewPageOpenerRef.current?.()}
            >
              New page
            </Button>
          ) : undefined
        }
        aside={
          showLocalExecutionPane && localExecution && state.activeWorkspaceId ? (
            <LocalExecutionPane
              workspaceId={state.activeWorkspaceId}
              activeThreadId={state.activeThreadRootId}
              localExecution={localExecution}
              pinContext={() => runtime.accounts.pinContext()}
            />
          ) : null
        }
      >
        {signOutError ? (
          <p role="alert" data-slot="settings-error">
            {signOutError}
          </p>
        ) : null}

        {appAgentMoveService && expiredAgentMoves.length > 0 ? (
          <PendingAgentMoveBanner
            expiredMoves={expiredAgentMoves}
            agentNameForPrincipal={(principalId) =>
              state.roster.find((a) => a.principalId.toLowerCase() === principalId.toLowerCase())?.name ?? null
            }
            onCleanup={async (handoffId) => {
              await appAgentMoveService.cleanupExpiredMove(handoffId);
            }}
          />
        ) : null}

        {state.workspaces.length === 0 &&
        !state.activeWorkspaceId &&
        !state.loading &&
        state.section !== "settings" &&
        state.section !== "invitations" ? (
          <StageNotice title="No workspaces" />
        ) : state.section === "channels" ? (
          agentDmRoute.kind === "owner_bound" && boundAgentStore ? (
            <Suspense fallback={<p role="status">Opening thread…</p>}>
              <AgentThreadView
                key={`${contextKey}:${agentDmRoute.binding.bindingId}:${agentDmRoute.binding.bindingEpoch}`}
                store={boundAgentStore}
                hostShellStore={activeHostShellStore}
                agent={agentDmRoute.agent}
                device={agentDmRoute.device}
                hostSasFingerprint={
                  registrySnapshot.pinnedHostFingerprints[agentDmRoute.binding.deviceId.toLowerCase()] ?? null
                }
                hasLocalControlKey={hasLocalControlKey}
                onOpenPairing={openHostPairing}
                onOpenConnector={connectorsControls ? openConnector : null}
                brainTopics={workspaceBaseBrainTopics}
                onOpenBrainTopic={openBrainTopicFromOutsideChannel}
                requestedHostThreadId={
                  pendingHostThreadTarget &&
                  pendingHostThreadTarget.contextKey === contextKey &&
                  pendingHostThreadTarget.deviceId === agentDmRoute.binding.deviceId.toLowerCase()
                    ? pendingHostThreadTarget.threadId
                    : null
                }
                onConsumeRequestedHostThread={() => setPendingHostThreadTarget(null)}
                localExecution={localExecution}
                localHostDeviceId={embeddedDeviceId ?? null}
                workspaceId={state.activeWorkspaceId}
                pinContext={() => runtime.accounts.pinContext()}
                peerDevices={registrySnapshot.devices}
                pinnedHostFingerprints={registrySnapshot.pinnedHostFingerprints}
                viewerUserId={state.activeAccount?.userId ?? null}
                hostShellStatesByDeviceId={hostShellStatesByDeviceId}
                openHandoffRequestNonce={handoffOpenNonce}
                onHandoffThread={
                  appAgentMoveService
                    ? (request) => appAgentMoveService.startMove(request)
                    : null
                }
                onOpenHandedOffThread={({ deviceId, threadId }) => openHostScheduleThread(deviceId, threadId)}
                asyncFallback={chatView}
              />
            </Suspense>
          ) : (
            chatView
          )
        ) : null}

        {state.section === "brain" && state.listsLoaded && didNotLoad("files") ? (
          <StageNotice title="Brain did not load" action={retryLoad} />
        ) : null}
        {state.section === "brain" && state.listsLoaded && !didNotLoad("files") ? (
          <BrainView
            key={contextKey}
            topics={state.brainTopics}
            activePage={state.activeBrainPage}
            memories={state.brainMemories}
            channels={state.channels}
            members={didNotLoad("members") ? [] : state.members}
            agents={didNotLoad("roster") ? [] : state.roster}
            onRefresh={async () => {
              await Promise.all([refreshFiles(), refreshBrainMemories()]);
            }}
            onOpenTopic={(target) => runtime.controller.openBrainTopic(target)}
            onClosePage={closeBrainPage}
            onSaveTopic={saveBrainTopic}
            newPageOpenerRef={brainNewPageOpenerRef}
          />
        ) : null}

        {/* Who is here is the roster; what each is doing is the overview. A roster that did not
            load is said; an overview that did not load leaves the rows saying so one by one. */}
        {state.section === "roster" && state.listsLoaded && didNotLoad("roster") ? <StageNotice title="Agents did not load" action={retryLoad} /> : null}
        {/* Until the open workspace's lists have been read, its roster is empty because nobody
            has asked yet. "No agents here yet" would be a claim, so the page shows nothing. */}
        {state.section === "roster" && state.listsLoaded && !didNotLoad("roster") ? (
          <AgentsView
            // One page per signed-in account and workspace. A rename half typed or a removal
            // question left open does not carry over to another account or another workspace.
            key={contextKey}
            roster={state.roster}
            members={didNotLoad("members") ? null : state.members}
            overview={liveOverview}
            viewerUserId={state.activeAccount?.userId ?? null}
            statusFailed={overviewFailed}
            onRetryStatus={retryLoad.onSelect}
            onRenameAgent={(id, name) => runtime.controller.renameAgent(id, name)}
            onReload={() => runtime.controller.refreshPeople()}
            workspaceName={state.workspaces.find((workspace) => workspace.workspaceId === state.activeWorkspaceId)?.name ?? null}
            onBeginRemoval={(id) => {
              const question = runtime.controller.beginAgentRemoval(id);
              const targetRegistry = sessionRegistry;
              const initiatingContextKey = activeContextKeyRef.current;
              const targetLower = id.trim().toLowerCase();
              return {
                ...question,
                remove: async (scope) => {
                  // Its direct view and live session go at once, with its rows. A question that
                  // is over touches nothing: it will send nothing either.
                  if (question.isCurrent()) {
                    setOverlayState((current) =>
                      current.contextKey === initiatingContextKey &&
                      current.directAgentId?.trim().toLowerCase() === targetLower
                        ? { ...current, directAgentId: null }
                        : current,
                    );
                    targetRegistry?.evictPrincipal(id);
                  }
                  try {
                    await question.remove(scope);
                  } catch (error) {
                    // Its rows are back. Its host binding comes back with the directory.
                    if (question.isCurrent()) void refreshHostDirectoryRef.current?.();
                    throw error;
                  }
                  if (!question.isCurrent()) return;
                  void refreshHostDirectoryRef.current?.();
                  void refreshOwnedWorkspaceCounts();
                },
              };
            }}
            localHost={localHostStatus}
            onConnectLocalHost={sessionRegistry ? () => void openLocalAgent() : undefined}
            localProjects={projectActions}
            hostDevices={registrySnapshot.devices}
            agentBindings={registrySnapshot.bindings}
            hostFingerprints={registrySnapshot.hostFingerprints}
            pinnedHostFingerprints={registrySnapshot.pinnedHostFingerprints}
            hasLocalControlKey={hasLocalControlKey}
            onOpenPairing={openHostPairing}
            agentStatusFor={agentStatusFor}
            agentStatusActionFor={agentStatusActionFor}
            onOpenAgentDm={openOwnerAgentDm}
            onAddAcpAgent={(kind) => {
              setAddAgentInitialAcpKind(kind);
              setAddAgentDialog({ stayN: stay.current.n, mode: "all" });
            }}
            getHostShellStore={sessionRegistry ? getHostShellStore : undefined}
            acquireHostShell={sessionRegistry ? acquireHostShell : undefined}
            releaseHostShell={sessionRegistry ? releaseHostShell : undefined}
            onOpenHostThread={sessionRegistry ? openHostScheduleThread : undefined}
            onLaunchAgentOnHost={
              sessionRegistry
                ? (deviceId) => {
                    setLaunchDialogState({ open: true, deviceId, defaultBindAsAgent: true, contextKey });
                  }
                : undefined
            }
            pendingLaunchesByDevice={pendingLaunchesByDevice}
          />
        ) : null}

        {state.section === "todos" &&
        didNotLoad("todos") &&
        ownerWaitingItems.length === 0 &&
        state.waitingAsks.length === 0 &&
        !state.waitingAsksFailed ? (
          // The server refusing is an answer, so the page says what it is. Anything else is an
          // outage, and the page offers to try again. When no open questions sit above it, the
          // refusal or failure stays the sole stage notice (preserving focus and capture behavior).
          state.todosRefusal ? (
            <StageNotice
              title={listsRefusalTitle(state.todosRefusal)}
              action={
                listsOffer
                  ? {
                      label: listsOffer === "turn-on" ? "Turn on Lists & docs" : "Confirm my access",
                      onSelect: () => setListsAccessAt({ n: stay.current.n, offer: listsOffer, owner: viewerRole === "owner" }),
                    }
                  : undefined
              }
            />
          ) : (
            <StageNotice title="To-dos did not load" action={retryLoad} />
          )
        ) : null}
        {state.section === "todos" &&
        (!didNotLoad("todos") || ownerWaitingItems.length > 0 || state.waitingAsks.length > 0 || state.waitingAsksFailed) ? (
          <WaitingView
            key={contextKey}
            waitingAsks={state.waitingAsks}
            waitingAsksTotal={state.waitingAsksTotal}
            waitingAsksLoaded={state.waitingAsksLoaded}
            waitingAsksFailed={state.waitingAsksFailed}
            waitingAskChoices={state.waitingAskChoices}
            waitingTodos={state.waitingTodos}
            waitingTodosTotal={state.waitingTodosTotal}
            waitingTodosLoaded={state.waitingTodosLoaded}
            waitingTodosFailed={state.waitingTodosFailed}
            todos={state.todos}
            todosLoaded={state.listsLoaded}
            todosFailed={didNotLoad("todos")}
            listsNoticeTitle={didNotLoad("todos") && state.todosRefusal ? listsRefusalTitle(state.todosRefusal) : null}
            listsNoticeAction={
              didNotLoad("todos") && state.todosRefusal && listsOffer
                ? {
                    label: listsOffer === "turn-on" ? "Turn on Lists & docs" : "Confirm my access",
                    onSelect: () => setListsAccessAt({ n: stay.current.n, offer: listsOffer, owner: viewerRole === "owner" }),
                  }
                : undefined
            }
            activeDetail={state.activeTodoDetail}
            activeComments={state.activeTodoComments}
            members={state.members}
            agents={didNotLoad("roster") ? [] : state.roster}
            channels={state.channels}
            conversations={state.conversations}
            brainTopics={workspaceBaseBrainTopics}
            viewerUserId={state.activeAccount?.userId ?? null}
            viewerRole={viewerRole ?? null}
            agentStatusFor={agentStatusFor}
            agentStatusActionFor={agentStatusActionFor}
            ownerWaitingItems={ownerWaitingItems}
            onRespondOwnerApproval={handleRespondOwnerApproval}
            onRespondOwnerUserInput={handleRespondOwnerUserInput}
            onRespondOwnerSecret={handleRespondOwnerSecret}
            onOpenOwnerAgentDm={openOwnerAgentDm}
            onOpenHostThread={sessionRegistry ? openHostScheduleThread : undefined}
            onOpenPairing={openHostPairing}
            onOpenFeed={(target) => {
              setScopedDirectAgentId(null);
              if (target.kind !== "channel") {
                setScopedChannelPaneTab(null);
              }
              runtime.controller.setSection("channels");
              void runtime.controller.selectFeed(target);
            }}
            onOpenBrainTopic={openBrainTopicFromOutsideChannel}
            onRetryWaiting={() => runtime.controller.refreshWaiting()}
            onRetryTodos={() => runtime.controller.retryFailedReads({ except: ["overview"] })}
            onAnswerChoice={(signalId, multi, submission) =>
              runtime.controller.answerChoice(signalId, multi, submission)
            }
            onAnswerPlainAsk={(signalId, bodyText) =>
              runtime.controller.answerPlainAsk(signalId, bodyText)
            }
            onReadForAssignment={(todoId) => runtime.controller.readTodoDetail(todoId, false)}
            onReadDetail={async (todoId) => {
              await runtime.controller.readTodoDetail(todoId);
            }}
            onCloseDetail={() => runtime.controller.closeTodoDetail()}
            onCreateTodo={(input) =>
              runtime.controller.createTodo({
                title: input.title,
                ...(input.notes ? { notes: input.notes } : {}),
                ...(input.kind ? { kind: input.kind } : {}),
                ...(input.assignTo ? { assignTo: input.assignTo } : {}),
                ...(input.placement ? { placement: input.placement } : {}),
              })
            }
            onAssignTodo={(todo, input) => runtime.controller.assignTodo(todo, input)}
            onStartTodo={(todo) => runtime.controller.startTodo(todo)}
            onSetState={(todo, nextState) => runtime.controller.setTodoState(todo, nextState)}
            onDecideApproval={(todo, decision, note) =>
              runtime.controller.decideApproval(todo, decision, note)
            }
            onDecideApprovalEntry={(entry, decision, note) =>
              runtime.controller.decideApprovalEntry(entry, decision, note)
            }
            onAnswerOffer={(todo, answer, fromDetail) =>
              runtime.controller.answerOffer(todo, answer, { fromDetail })
            }
            onAnswerOfferEntry={(entry, answer, fromDetail) =>
              runtime.controller.answerOfferEntry(entry, answer, { fromDetail })
            }
            onMarkWaitingTodoDone={(entry) => runtime.controller.markWaitingTodoDone(entry)}
          />
        ) : null}

        {state.section === "files" && state.listsLoaded && didNotLoad("files") ? <StageNotice title="Files did not load" action={retryLoad} /> : null}
        {state.section === "files" && state.listsLoaded && !didNotLoad("files") ? (
          <FilesView
            key={contextKey}
            files={state.files}
            channels={state.channels}
            members={didNotLoad("members") ? [] : state.members}
            agents={didNotLoad("roster") ? [] : state.roster}
            onRefresh={refreshFiles}
            onLoadFileBlob={loadAttachment}
            onUploadFile={uploadWorkspaceFile}
            onRemoveFile={removeWorkspaceFile}
            uploadOpenerRef={fileUploadOpenerRef}
            onUploadingChange={setFileUploading}
          />
        ) : null}

        {state.section === "invitations" ? (
          <InvitationsView
            // What the page remembers (an open review, a join just made) belongs to one account.
            key={state.activeAccount?.loginId ?? "signed-out"}
            review={runtime.invitations}
            canInvite={state.activeWorkspaceId !== null}
            onInviteMember={(email) => runtime.controller.inviteMember(email)}
            onJoined={refreshWorkspaces}
            onOpenWorkspace={(workspaceId) => void runtime.controller.openWorkspace(workspaceId)}
          />
        ) : null}

        {state.section === "settings" ? (
          <SettingsView
            key={state.activeAccount?.loginId ?? "signed-out"}
            accounts={state.accounts}
            activeAccount={state.activeAccount}
            onSwitchAccount={async (loginId) => {
              await runtime.accounts.switchAccount(loginId);
            }}
            onSignOutAccount={async (loginId) => {
              setSignOutError(null);
              onSignOutError?.(null);
              try {
                if (runtime.signOutAccount) {
                  await runtime.signOutAccount(loginId);
                } else {
                  await runtime.accounts.signOut(loginId);
                }
              } catch (err) {
                const message = err instanceof Error ? err.message : "Could not finish signing out cleanly.";
                onSignOutError?.(message);
                throw err;
              }
            }}
            onSignOutAll={async () => {
              setSignOutError(null);
              onSignOutError?.(null);
              try {
                if (runtime.signOutAllAccounts) {
                  await runtime.signOutAllAccounts();
                } else {
                  await runtime.accounts.signOutAll();
                }
              } catch (err) {
                const message = err instanceof Error ? err.message : "Could not finish signing out cleanly.";
                onSignOutError?.(message);
                throw err;
              }
            }}
            {...(onAddAccount ? { onAddAccount } : {})}
            workspaceSettings={
              openWorkspace && state.activeAccount
                ? {
                    loginId: state.activeAccount.loginId,
                    viewGeneration: runtime.accounts.getViewGeneration(),
                    workspace: openWorkspace,
                    canRename: canRenameWorkspace(openWorkspace),
                    onRename: (name, expected) =>
                      renameActiveSettingsWorkspace({
                        expected,
                        name,
                        pinContext: () => runtime.accounts.pinContext(),
                        getActiveWorkspaceId: () => runtime.controller.getState().activeWorkspaceId,
                        renameWorkspace: (workspaceId, nextName, options) =>
                          runtime.controller.renameWorkspace(workspaceId, nextName, options),
                      }),
                  }
                : null
            }
            focusSection={settingsFocus?.section ?? null}
            focusConnector={settingsFocus?.connector ?? null}
            focusNonce={settingsFocus?.nonce ?? 0}
            providerSettings={providerSettings}
            connectors={connectorsControls}
            hostPairing={hostPairingControls}
          />
        ) : null}
      </AppShell>

      {/* Open only during the stay it was opened in. A change of account, workspace or section
          closes it for good, and closed it keeps nothing. */}
      {/* Open only during the stay it was opened in, like Add agent. */}
      <ListsAccessDialog
        open={listsAccessAt !== null && listsAccessAt.n === stay.current.n && state.section === "todos"}
        offer={listsAccessAt?.offer ?? "confirm"}
        owner={listsAccessAt?.owner ?? false}
        onClose={() => setListsAccessAt(null)}
        onBegin={() => runtime.controller.beginListsAccess()}
        onClosedConfirmed={() => {
          focusTodos.current = { ...focusTodos.current, dialogClosed: true };
          placeTodosFocus();
        }}
        onConfirmed={() => {
          focusTodos.current = { wanted: true, dialogClosed: false };
          // The to-do list is read again. What agents are doing is read only on the Agents page.
          return runtime.controller.retryFailedReads({ except: ["overview"] });
        }}
      />

      {desktopOnboardingBridge && runtime.config ? (
        <LocalHostSetupDialog
          open={localHostSetupOpen && Boolean(state.activeAccount) && Boolean(state.activeWorkspaceId)}
          onClose={() => {
            setLocalHostSetupOpen(false);
            setLocalHostSetupDismissed(true);
          }}
          status={localHostStatus}
          bridge={desktopOnboardingBridge}
          apiUrl={runtime.config.apiUrl}
          pinActiveContext={() => runtime.accounts.pinContext()}
          controlKeyStore={runtime.controlKeyStore ?? null}
          onRefreshDirectory={async () => {
            await refreshLocalHostStatus();
            await refreshHostDirectoryRef.current?.();
            await sessionRegistry?.refreshLocalSecurityState();
          }}
          onSetupComplete={(deviceId) => {
            setLaunchDialogState({ open: true, deviceId, defaultBindAsAgent: true, contextKey });
          }}
        />
      ) : null}

      {sessionRegistry ? (
        <LaunchHostThreadDialog
          onPickProject={projectActions && projectActions.deviceId === localDialogDevice?.deviceId ? projectActions.pick : undefined}
          localHostMaxRuntimeMode={localDialogDevice ? (localHostStatus?.maxRuntimeMode ?? null) : null}
          onConfigureLocalHostRuntimeLimit={
            localDialogDevice && desktopOnboardingBridge?.configureLocalHostRuntimeLimit
              ? handleConfigureLocalHostRuntimeLimit
              : undefined
          }
          providerReadinessById={localDialogDevice ? localProviderReadinessById : undefined}
          workspaceName={openWorkspace?.name ?? state.activeWorkspaceId ?? ""}
          channels={state.channels.filter((channel) => canManageChannelForViewer({
            channel, viewerUserId: state.activeAccount?.userId ?? null, viewerRole: launchViewerRole,
            roster: state.roster, channelMembers: state.channelMembersByChannel[channel.channelId] ?? [],
          }))}
          open={launchDialogState.open && launchDialogState.contextKey === contextKey && Boolean(state.activeAccount) && Boolean(state.activeWorkspaceId)}
          onOpenChange={(next) => {
            if (!next) {
              setLaunchDialogState((prev) => ({ ...prev, open: false }));
            }
          }}
          hostShellStore={launchDialogStore}
          hostShellState={launchDialogShellState}
          device={launchDialogTargetDevice}
          targetDeviceId={launchDialogState.deviceId}
          devices={registrySnapshot.devices}
          onSelectDeviceId={(nextDeviceId) => {
            setLaunchDialogState((prev) => ({ ...prev, deviceId: nextDeviceId }));
          }}
          defaultBindAsAgent={launchDialogState.defaultBindAsAgent}
          onLaunchAndBindAgent={handleLaunchAndBindAgent}
          pendingLaunches={launchDialogPendingLaunches}
          onResumePendingLaunch={handleResumePendingLaunch}
          onCleanupPendingLaunch={handleCleanupPendingLaunch}
          onLaunched={(threadId) => {
            if (launchDialogTargetDevice) {
              openHostScheduleThread(launchDialogTargetDevice.deviceId, threadId);
            }
          }}
        />
      ) : null}

      <AddAgentDialog
        open={addAgentDialog !== null && addAgentDialog.stayN === stay.current.n}
        mode={addAgentDialog?.mode ?? "all"}
        onLaunchNewAgent={handleSidebarNewAgent}
        onClose={() => {
          setAddAgentDialog(null);
          setAddAgentInitialAcpKind(null);
        }}
        onBegin={() => runtime.controller.beginAgentAdd()}
        // The new agent is listed, and then said what it is doing: without that second read
        // its row would say "Status unavailable" until the timer came round.
        onAdded={() =>
          runtime.controller.refreshPeople().then(() => {
            void refreshHostDirectoryRef.current?.();
            void refreshOwnedWorkspaceCounts();
            if (sectionKeepsOverviewLive(sectionRef.current)) void runtime.controller.refreshOverview();
          })
        }
        onBeginConnect={() => runtime.controller.beginAgentConnect()}
        workspaceId={state.activeWorkspaceId}
        workspaceName={state.workspaces.find((workspace) => workspace.workspaceId === state.activeWorkspaceId)?.name ?? null}
        email={state.activeAccount?.email ?? null}
        agentNames={state.roster.map((agent) => agent.name)}
        // The desktop shell opens https addresses only; an app link is shown there as text to copy.
        opensAppLinks={!("commonswarmDesktop" in window)}
        initialAcpKind={addAgentInitialAcpKind}
      />

      <CommandPalette
        open={paletteOpen}
        workspaces={state.workspaces}
        activeWorkspaceId={state.activeWorkspaceId}
        section={state.section}
        activeFeed={state.activeFeed}
        channels={state.channels}
        conversations={state.conversations}
        roster={didNotLoad("roster") ? [] : state.roster}
        files={didNotLoad("files") ? [] : state.files}
        todos={didNotLoad("todos") ? [] : state.todos}
        agentStatusFor={agentStatusFor}
        onClose={() => setPaletteOpen(false)}
        onSelectWorkspace={actions.selectWorkspace}
        onSelectSection={actions.selectSection}
        onSelectFeed={actions.selectFeed}
        onOpenTodo={(todoId) => void runtime.controller.readTodoDetail(todoId)}
      />
    </ProviderUsageTarget.Provider>
  );
}
