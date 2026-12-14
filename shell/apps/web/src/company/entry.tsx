import {
  createContext,
  lazy,
  Suspense,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactElement,
  type ReactNode,
} from "react";
import { computeWaitingCount, StaleContextError, workspaceViewContextKey } from "../../../../packages/runtime/src/index.ts";
import { remoteStockEnvironmentId } from "../../../../packages/contracts/src/stock-scope.ts";
import type { WebShellRuntime } from "../bootstrap.ts";
import { KitProvider, TooltipProvider } from "../kit/index.ts";
import { useWorkspaceSession } from "./session.ts";
import { useCompanyPaletteGroups as usePaletteGroups } from "./palette.ts";
import { useCompanyPaletteRegistration } from "./palette-source.ts";
import { ownerThreadCandidates } from "../shell/agent-threads.ts";
import { reconcileLocalThreadBindings } from "./local-thread-bindings.ts";
import { AuthScreen, StageNotice, SystemNotice } from "../shell/AuthScreen.tsx";
import { StageFeedSkeleton, WorkspaceSkeletonFrame } from "../shell/WorkspaceSkeleton.tsx";
import { CompanyWorkspace, useCompanyContextScopeKey, useCompanyWorkspace } from "./workspace.tsx";
import { prepareCompanyLocationBoot, startCompanyBootstrap } from "./bootstrap-singleton.ts";
import { CompanyChat } from "./CompanyChat.tsx";
import { WorkspaceOnboarding } from "./WorkspaceOnboarding.tsx";
import type { ActiveFeedTarget } from "../../../../packages/contracts/src/index.ts";
import { detectDesktopOnboardingBridge, readScopedLocalHost } from "../agents/desktop-onboarding.ts";
import { fetchOwnerHostDirectoryResult, parseAgentThreadBindingRow } from "../../../../packages/session-client/src/host-directory.ts";
import type { AgentThreadBindingDescriptor } from "../../../../packages/session-client/src/types.ts";
import type { RelayE2eeV2ClientConfig } from "../../../../packages/session-client/src/relay-e2ee-v2.ts";
import {
  normalizeStockRelayPairingResult,
  subscribeStockDirectory,
  type StockRelayPairingKind,
} from "../upstream-shims/lib/stock-remote.ts";
import { setStockContextScopeKey } from "../upstream-shims/lib/stock-ipc.ts";
import type { createStockAutoPairingCoordinator } from "./stock-pairing.ts";
import {
  buildOwnerHostDirectory,
  EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT,
  formatOwnerDirectoryScopeKey,
  type OwnerControlKeyStatusKind,
  type OwnerHostBindingEntry,
  type OwnerHostDirectorySnapshot,
  type OwnerHostEntry,
  type OwnerHostPresenceKind,
  type OwnerHostTrustSource,
} from "./host-directory-view.ts";
import type { CompanySettingsSectionId } from "./host-directory-context.tsx";
import { channelViewerRole } from "./channel-access.ts";
import { channelAskContext, useChannelPane } from "./ChannelTools.tsx";

const loadCompanyBrain = () => import("./CompanyBrain.tsx");
const loadCompanyFiles = () => import("./CompanyFiles.tsx");
const loadCompanyRoster = () => import("./CompanyRoster.tsx");
const loadCompanyTodos = () => import("./CompanyTodos.tsx");
const loadCompanySettings = () => import("./CompanySettings.tsx");
const loadCompanyConnectors = () => import("./CompanyConnectors.tsx");

const LazyCompanyBrain = lazy(() => loadCompanyBrain().then((m) => ({ default: m.CompanyBrain })));
const LazyCompanyFiles = lazy(() => loadCompanyFiles().then((m) => ({ default: m.CompanyFiles })));
const LazyCompanyRoster = lazy(() => loadCompanyRoster().then((m) => ({ default: m.CompanyRoster })));
const LazyCompanyTodos = lazy(() => loadCompanyTodos().then((m) => ({ default: m.CompanyTodos })));
const LazyCompanySettingsPage = lazy(() => loadCompanySettings().then((m) => ({ default: m.CompanySettingsPage })));
const LazyCompanyConnectors = lazy(() => loadCompanyConnectors().then((m) => ({ default: m.CompanyConnectors })));

export function warmupCompanyBootstrap(): void {
  void startCompanyBootstrap().catch(() => {});
}

export function preloadCompanySurface(surface: CompanySurface | "settings"): void {
  switch (surface) {
    case "channels":
    case "dms":
      break;
    case "brain":
      void loadCompanyBrain();
      break;
    case "files":
      void loadCompanyFiles();
      break;
    case "roster":
      void loadCompanyRoster();
      break;
    case "todos":
      void loadCompanyTodos();
      break;
    case "settings":
      void loadCompanySettings();
      break;
  }
}

export function prepareCompanyLocation(): void {
  prepareCompanyLocationBoot();
}

export type CompanySurface = "channels" | "dms" | "todos" | "files" | "brain" | "roster";

const DesktopCompanyContext = createContext(false);
const CompanyAuthErrorContext = createContext<(message: string | null) => void>(() => {});

export {
  CompanyShellActionsProvider,
  OwnerHostDirectoryProvider,
  useCompanyShellActions,
  useOptionalOwnerHostDirectory,
  type CompanySettingsSectionId,
  type CompanyShellDialogActions,
  type OwnerHostDirectoryContextValue,
} from "./host-directory-context.tsx";

export function useDesktopCompanyLayout(): boolean {
  return useContext(DesktopCompanyContext);
}

export function useCompanyAuthError(): (message: string | null) => void {
  return useContext(CompanyAuthErrorContext);
}

export { CompanyWorkspace, useCompanyContextScopeKey, useCompanyWorkspace };
export {
  buildOwnerHostDirectory,
  disambiguateHostDeviceLabels,
  EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT,
  formatOwnerDirectoryScopeKey,
  type OwnerControlKeyStatusKind,
  type OwnerHostBindingEntry,
  type OwnerHostDirectorySnapshot,
  type OwnerHostEntry,
  type OwnerHostPresenceKind,
  type OwnerHostTrustSource,
} from "./host-directory-view.ts";

export function CompanyLayout({ children, desktopNavigation, desktopLayout, updateControl, onScopeUnavailable }: {
  readonly children: ReactNode;
  readonly desktopNavigation?: ReactNode;
  readonly desktopLayout?: boolean;
  readonly onScopeUnavailable?: (() => void) | undefined;
  readonly updateControl?: ReactNode;
}): ReactElement {
  const [runtime, setRuntime] = useState<WebShellRuntime | null>(null);
  const [errorNotice, setErrorNotice] = useState<string | null>(null);
  useEffect(() => {
    let current = true;
    void startCompanyBootstrap().then(
      (result) => {
        if (!current) return;
        if (result.status === "ready") setRuntime(result.runtime);
        else
          setErrorNotice(
            result.status === "blocked_frame"
              ? "Open CommonSwarm in its own window."
              : "Workspace connection is not configured.",
          );
      },
      () => {
        if (current) setErrorNotice("Workspace connection failed.");
      },
    );
    return () => {
      current = false;
    };
  }, []);
  return runtime ? (
    <ConnectedWorkspace
      runtime={runtime}
      onScopeUnavailable={onScopeUnavailable}
      desktopLayout={Boolean(desktopLayout || desktopNavigation)}
      desktopNavigation={desktopNavigation}
      updateControl={updateControl}
    >
      {children}
    </ConnectedWorkspace>
  ) : (
    <KitProvider>
      {errorNotice ? <SystemNotice message={errorNotice} /> : <WorkspaceSkeletonFrame />}
    </KitProvider>
  );
}

function ConnectedWorkspace({ runtime, children, desktopLayout, desktopNavigation, updateControl, onScopeUnavailable }: {
  runtime: WebShellRuntime;
  children: ReactNode;
  desktopLayout: boolean;
  onScopeUnavailable: (() => void) | undefined;
  desktopNavigation?: ReactNode;
  updateControl?: ReactNode;
}) {
  const { state, signInProps, setAuthError } = useWorkspaceSession(runtime);
  useCompanyPaletteRegistration(state?.activeAccount && !state.authRecoveryRequired ? runtime.controller : null);
  const key = workspaceViewContextKey(state?.activeAccount?.loginId, state?.activeWorkspaceId);
  const activeLoginId = state?.activeAccount?.loginId;
  const computeStockScopeKey = useCallback((): string => {
    if (!activeLoginId || !state || state.authRecoveryRequired || !state.activeWorkspaceId || !state.listsLoaded) {
      return "";
    }
    const activeWsId = state.activeWorkspaceId;
    const pinned = runtime.accounts.pinContext?.();
    if (pinned) {
      if (pinned.loginId !== activeLoginId || pinned.workspaceId !== activeWsId) return "";
      return formatOwnerDirectoryScopeKey(activeLoginId, activeWsId, pinned.viewGeneration);
    }
    const vg = typeof runtime.accounts.getViewGeneration === "function" ? runtime.accounts.getViewGeneration() : 0;
    return formatOwnerDirectoryScopeKey(activeLoginId, activeWsId, vg);
  }, [runtime, activeLoginId, state?.authRecoveryRequired, state?.activeWorkspaceId, state?.listsLoaded]);
  setStockContextScopeKey(computeStockScopeKey());
  useEffect(() => {
    setStockContextScopeKey(computeStockScopeKey());
    const unsub = runtime.accounts.onChange?.(() => {
      const pinned = runtime.accounts.pinContext?.();
      if (!pinned || !pinned.workspaceId) {
        setStockContextScopeKey("");
        return;
      }
      setStockContextScopeKey(formatOwnerDirectoryScopeKey(pinned.loginId, pinned.workspaceId, pinned.viewGeneration));
    });
    return () => unsub?.();
  }, [runtime, computeStockScopeKey]);
  // Reattaching an account observer must never tear down the entire seat pool.
  useEffect(() => () => setStockContextScopeKey(""), [runtime]);
  const initialSelection = useRef<string | null>(null);
  const loginId = state?.activeAccount?.loginId;
  const workspaceId = state?.activeWorkspaceId ?? state?.workspaces[0]?.workspaceId;
  // The shell frame never mounts on the sign-in, onboarding or workspace error screens.
  const scopeUnavailable = !state?.activeAccount || state.authRecoveryRequired ||
    (!state.loading && (!workspaceId || (!state.listsLoaded && Boolean(state.error))));
  useEffect(() => {
    if (scopeUnavailable) onScopeUnavailable?.();
  }, [onScopeUnavailable, scopeUnavailable]);
  useEffect(() => {
    const current = runtime.controller.getState();
    if (
      !loginId ||
      !workspaceId ||
      current.loading ||
      current.listsLoaded ||
      current.authRecoveryRequired ||
      current.error
    )
      return;
    const target = workspaceViewContextKey(loginId, workspaceId);
    if (initialSelection.current === target) return;
    initialSelection.current = target;
    void runtime.controller.selectWorkspace(workspaceId);
  }, [runtime, loginId, workspaceId, state?.loading, state?.listsLoaded]);
  useEffect(() => {
    if (!loginId || !state?.activeWorkspaceId || !state.listsLoaded || state.authRecoveryRequired) return;
    const timer = window.setTimeout(() => {
      void runtime.controller.warmWorkspaceNavigation?.();
    }, 150);
    return () => window.clearTimeout(timer);
  }, [runtime, loginId, state?.activeWorkspaceId, state?.listsLoaded, state?.authRecoveryRequired]);
  if (!state?.activeAccount || state.authRecoveryRequired) {
    return (
      <KitProvider>
        <AuthScreen {...signInProps} updateControl={updateControl} />
      </KitProvider>
    );
  }
  if (!key || !state.listsLoaded) {
    const notice = state.error
      ? {
          title: state.error,
          action: {
            label: "Try again",
            onSelect: () =>
              void (workspaceId
                ? runtime.controller.selectWorkspace(workspaceId)
                : runtime.controller.loadAccountOverview()),
          },
        }
      : undefined;
    return (
      <KitProvider>
        <TooltipProvider>
          {!notice && !state.loading && !workspaceId ? (
            <WorkspaceOnboarding key={loginId} runtime={runtime} />
          ) : (
            <WorkspaceSkeletonFrame
              workspaces={state.workspaces}
              activeWorkspaceId={state.activeWorkspaceId ?? workspaceId ?? null}
              account={state.activeAccount}
              onSelectWorkspace={(nextWorkspaceId) => void runtime.controller.selectWorkspace(nextWorkspaceId)}
              notice={notice}
            />
          )}
        </TooltipProvider>
      </KitProvider>
    );
  }
  return (
    <KitProvider>
      <TooltipProvider>
        <CompanyAuthErrorContext.Provider value={setAuthError}>
          <CompanyWorkspace key={key} runtime={runtime} state={state}>
            <DesktopCompanyContext.Provider value={desktopLayout}>
              {desktopNavigation}
              {children}
            </DesktopCompanyContext.Provider>
          </CompanyWorkspace>
        </CompanyAuthErrorContext.Provider>
      </TooltipProvider>
    </KitProvider>
  );
}

export type LocalSeatThread = {
  readonly deviceId?: string;
  readonly assignment?: string;
  readonly seatId: string;
  readonly threadId: string;
  readonly label: string;
  readonly channelWakeOnly?: boolean;
};

export function useCompanyScopeKey(environmentId: string | undefined): string {
  const { state } = useCompanyWorkspace();
  return JSON.stringify([state.activeAccount?.loginId ?? null, state.activeWorkspaceId, environmentId ?? null]);
}

export function useStockRemoteDirectory(refreshVersion = 0): {
  readonly pending: boolean;
  readonly snapshot: OwnerHostDirectorySnapshot;
} {
  const { runtime, state } = useCompanyWorkspace();
  const loginId = state.activeAccount?.loginId ?? null;
  const workspaceId = state.activeWorkspaceId ?? null;
  const scopeKey = useCompanyContextScopeKey();
  const [directory, setDirectory] = useState<{
    scopeKey: string;
    refreshVersion: number;
    snapshot: OwnerHostDirectorySnapshot;
  } | null>(null);
  // Stopping the subscription also releases its live relays. Wake it in place for a
  // same-scope refresh, and tag each read with the version it actually started for.
  // Refresh membership in place. A rename, message or route change leaves all
  // subscriptions intact. Revoked and unbound agents must not request tickets.
  const ownerKey = useMemo(() => JSON.stringify([...ownerThreadCandidates(
    state.roster, state.activeAccount?.userId ?? null,
  )].sort()), [state.roster, state.activeAccount?.userId]);
  const requestedOwners = useRef(ownerKey);
  const requestedVersion = useRef(refreshVersion);
  const wake = useRef<(() => void) | null>(null);
  useEffect(() => {
    requestedVersion.current = refreshVersion;
    requestedOwners.current = ownerKey;
    if (!scopeKey) {
      setDirectory(null);
      return;
    }
    let snapshot = EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT;
    let readVersion = refreshVersion;
    const publish = () => setDirectory({ scopeKey, refreshVersion: readVersion, snapshot });
    const pinned = runtime.accounts.pinContext?.();
    if (
      !loginId || !workspaceId || !runtime.connection || !pinned ||
      pinned.loginId !== loginId ||
      pinned.workspaceId !== workspaceId ||
      formatOwnerDirectoryScopeKey(pinned.loginId, pinned.workspaceId, pinned.viewGeneration) !== scopeKey
    ) {
      wake.current = () => {
        readVersion = requestedVersion.current;
        publish();
      };
      publish();
      return () => { wake.current = null; };
    }
    const pairing = runtime.stockRelayPairing;
    const stockPairing = runtime.stockPairing;
    const useAutoPairing = Boolean(stockPairing && pairing === stockPairing.resolve);
    let autoCoordinatorPromise: Promise<ReturnType<typeof createStockAutoPairingCoordinator>> | null = null;
    const getAutoCoordinator = (): Promise<ReturnType<typeof createStockAutoPairingCoordinator>> | null => {
      if (!useAutoPairing || !stockPairing) return null;
      autoCoordinatorPromise ??= import("./stock-pairing.ts")
        .then(({ createStockAutoPairingCoordinator }) =>
          createStockAutoPairingCoordinator(stockPairing, {
            clientKind: runtime.desktopAuth ? "desktop" : "web",
          }),
        )
        .catch((error: unknown) => {
          autoCoordinatorPromise = null;
          throw error;
        });
      return autoCoordinatorPromise;
    };
    const desktop = detectDesktopOnboardingBridge();
    let disposed = false;
    let retriedPendingRevocations = false;
    const clear = () => {
      snapshot = EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT;
      if (!disposed) publish();
    };
    const stop = subscribeStockDirectory(pinned, async (signal) => {
      const explicitRefresh = readVersion !== requestedVersion.current;
      if (explicitRefresh) {
        readVersion = requestedVersion.current;
        // Preserve the fresh pairing and revocation attempts of a new subscription.
        autoCoordinatorPromise = null;
        retriedPendingRevocations = false;
      }
      try {
        if (
          !retriedPendingRevocations &&
          runtime.retryPendingControlKeyRevocations &&
          (runtime.listPendingControlKeyRevocations?.(pinned.userId).length ?? 0) > 0
        ) {
          retriedPendingRevocations = true;
          void runtime.retryPendingControlKeyRevocations(pinned, { signal }).catch(() => {
            retriedPendingRevocations = false;
          });
        }
        const [result, local] = await Promise.all([
          fetchOwnerHostDirectoryResult({
            apiUrl: runtime.config.apiUrl,
            anonKey: runtime.config.anonKey,
            pinned,
            signal,
            getAccessToken: (context, abort) => runtime.accounts.getValidAccessToken(context, { signal: abort }),
            readOwnerDirectoryRpc: (resource, context, abort) =>
              runtime.connection.read<Record<string, unknown>>(context, { resource }, abort),
          }),
          desktop ? readScopedLocalHost(desktop, runtime.desktopAuth, pinned, () => !disposed && !signal.aborted) : null,
        ]);
        if (disposed || signal.aborted || !pinned.isCurrent(workspaceId)) {
          clear();
          return [];
        }
        if (result.kind !== "ok") {
          if (result.kind === "transient_error" && !explicitRefresh) return undefined;
          snapshot = EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT;
          return [];
        }
        // An IPC refusal says nothing about which computer this is. Never infer a
        // remote registration for every computer from a failed local lookup.
        if (desktop && !local) return undefined;
        const localId = (local?.hosting
          ? local.hosting.ownedByThisAccount ? local.hosting.deviceId : null
          : local?.deviceId)?.toLowerCase();
        if (local?.hosting?.ownedByThisAccount && !localId) return undefined;
        const localRunning = local?.state === "running" && (!local.hosting || local.hosting.state === "running");
        let pairedConfigsByDeviceId = new Map<string, RelayE2eeV2ClientConfig>();
        let pairingStatesByDeviceId = new Map<string, StockRelayPairingKind>();
        const trustSourcesByDeviceId = new Map<string, "account" | "sas">();
        let keyStatusKind: OwnerControlKeyStatusKind = null;
        if (useAutoPairing && stockPairing) {
          const remoteDevices = result.directory.devices.filter((host) => host.deviceId.toLowerCase() !== localId);
          if (!remoteDevices.length) {
            // Enroll during the fresh sign-in window, even if the second computer
            // has not been installed yet. Local navigation needn't wait for it.
            void getAutoCoordinator()?.then((coordinator) => {
              if (!disposed && !signal.aborted && pinned.isCurrent(workspaceId)) {
                return coordinator.sync([], pinned, { localDeviceId: localId ?? null, signal });
              }
            }).catch(() => {});
          } else {
            const autoCoordinator = await getAutoCoordinator();
            if (autoCoordinator) {
              const synced = await autoCoordinator.sync(remoteDevices, pinned, {
                localDeviceId: localId ?? null,
                signal,
              });
              pairedConfigsByDeviceId = new Map(synced.pairedConfigsByDeviceId);
              pairingStatesByDeviceId = new Map(synced.pairingStatesByDeviceId);
              keyStatusKind = synced.keyStatus?.kind ?? null;
              for (const [deviceId, resolved] of synced.resolvedByDeviceId) {
                if (resolved.kind === "ready") {
                  trustSourcesByDeviceId.set(deviceId, resolved.trustSource);
                }
              }
            }
          }
        } else if (pairing) {
          const resolvedEntries = await Promise.all(
            result.directory.devices.map(async (host) => {
              if (host.deviceId.toLowerCase() === localId) return null;
              const raw = await pairing(host, pinned).catch(() => null);
              return [host.deviceId, normalizeStockRelayPairingResult(raw)] as const;
            }),
          );
          for (const entry of resolvedEntries) {
            if (!entry) continue;
            pairingStatesByDeviceId.set(entry[0], entry[1].kind);
            if (entry[1].kind === "ready") {
              pairedConfigsByDeviceId.set(entry[0], entry[1].config);
              trustSourcesByDeviceId.set(entry[0], entry[1].trustSource);
            }
          }
        }
        if (disposed || signal.aborted || !pinned.isCurrent(workspaceId)) {
          clear();
          return [];
        }
        const current = runtime.controller.getState();
        if (current.activeWorkspaceId !== workspaceId || current.activeAccount?.loginId !== pinned.loginId) {
          clear();
          return [];
        }
        const owners = ownerThreadCandidates(current.roster, pinned.userId);
        const built = buildOwnerHostDirectory({
          scopeKey,
          ownerUserId: pinned.userId,
          workspaceId,
          devices: result.directory.devices,
          bindings: result.directory.bindings.filter((binding) => owners.has(binding.principalId.toLowerCase())),
          localDeviceId: localId,
          localDeviceRunning: localRunning,
          pairedConfigsByDeviceId,
          pairingStatesByDeviceId,
          trustSourcesByDeviceId,
          keyStatusKind,
        });
        // Publish the snapshot only after the registry has applied the corresponding targets.
        snapshot = built.snapshot;
        return built.pairedTargets.map(({ host, binding, config }) => ({
          host,
          binding,
          options: {
            apiUrl: runtime.config.apiUrl,
            anonKey: runtime.config.anonKey,
            relayE2eeV2: config,
            getAccessToken: (context: typeof pinned) => runtime.accounts.getValidAccessToken(context),
            ...(runtime.sessionWebSocketFactory
              ? { mainProcessAuth: true, webSocketFactory: runtime.sessionWebSocketFactory }
              : {}),
          },
          ...(stockPairing
            ? {
                sendHostUpdate: (targetVersion: string) =>
                  stockPairing.sendHostUpdate({
                    pinned,
                    host,
                    targetVersion,
                    getAccessToken: (context: typeof pinned) => runtime.accounts.getValidAccessToken(context),
                    ...(runtime.sessionWebSocketFactory
                      ? { mainProcessAuth: true, webSocketFactory: runtime.sessionWebSocketFactory }
                      : {}),
                  }),
              }
            : {}),
        }));
      } catch (error) {
        if (explicitRefresh) {
          snapshot = EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT;
          return [];
        }
        throw error;
      }
    }, {
      onRefreshSettled: publish,
      onWake(trigger) {
        wake.current = trigger;
        return () => { wake.current = null; };
      },
    });
    const unwatchLocal = desktop?.onLocalHostStatusChanged(() => {
      if (!disposed && pinned.isCurrent(workspaceId)) wake.current?.();
    });
    const unwatch = runtime.accounts.onChange(() => {
      if (!pinned.isCurrent(pinned.workspaceId)) {
        clear();
        stop();
      }
    });
    return () => {
      disposed = true;
      unwatchLocal?.();
      unwatch();
      stop();
    };
  }, [runtime, loginId, workspaceId, scopeKey]);
  useEffect(() => {
    if (requestedVersion.current === refreshVersion && requestedOwners.current === ownerKey) return;
    requestedVersion.current = refreshVersion;
    requestedOwners.current = ownerKey;
    wake.current?.();
  }, [refreshVersion, ownerKey]);
  const sameScope = directory?.scopeKey === scopeKey;
  return {
    pending: Boolean(scopeKey && (!sameScope || directory.refreshVersion !== refreshVersion)),
    snapshot: sameScope && directory.snapshot.workspaceId === workspaceId
      ? directory.snapshot
      : EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT,
  };
}

export function useLocalSeatThreads(refreshVersion = 0): {
  readonly seats: readonly LocalSeatThread[];
  readonly loaded: boolean;
} {
  const { runtime, state } = useCompanyWorkspace();
  const loginId = state.activeAccount?.loginId ?? null;
  const activeWorkspaceId = state.activeWorkspaceId ?? null;
  const scopeKey = useCompanyContextScopeKey();
  const [scopedBindings, setScopedBindings] = useState<{
    readonly scopeKey: string;
    readonly bindings: readonly AgentThreadBindingDescriptor[];
  }>({ scopeKey: "", bindings: [] });
  useEffect(() => {
    if (!scopeKey || !loginId || !activeWorkspaceId) {
      setScopedBindings({ scopeKey: "", bindings: [] });
      return;
    }
    const bridge = detectDesktopOnboardingBridge();
    const pinned = bridge && runtime.accounts.pinContext();
    if (!bridge || !pinned?.workspaceId ||
        formatOwnerDirectoryScopeKey(pinned.loginId, pinned.workspaceId, pinned.viewGeneration) !== scopeKey) {
      setScopedBindings({ scopeKey, bindings: [] });
      return;
    }
    const workspaceId = pinned.workspaceId;
    const stop = new AbortController();
    let read = 0;
    let retry: number | undefined;
    const refresh = async (retryOnce = true) => {
      window.clearTimeout(retry);
      const serial = ++read;
      try {
        await runtime.desktopAuth?.waitForPendingSync();
        if (stop.signal.aborted || !pinned.isCurrent(workspaceId)) return;
        const [device, cloud] = await Promise.all([
          readScopedLocalHost(bridge, runtime.desktopAuth, pinned, () => !stop.signal.aborted && serial === read),
          runtime.connection.read<Record<string, unknown>>(pinned, { resource: "my_agent_thread_bindings" }, stop.signal)
            .catch((error: unknown) => {
              // A concurrent command invalidates in-flight reads even in the same view.
              if (error instanceof StaleContextError && runtime.connection.getStatus() !== "auth_expired") return undefined;
              throw error;
            }),
        ]);
        if (stop.signal.aborted || serial !== read || !pinned.isCurrent(workspaceId)) return;
        const incomplete = device === undefined || cloud === undefined;
        if (incomplete && retryOnce) retry = window.setTimeout(() => void refresh(false), 350);
        const rows = cloud === undefined ? undefined : Array.isArray(cloud.bindings)
          ? cloud.bindings.map(parseAgentThreadBindingRow).filter((row) => row !== null) : [];
        setScopedBindings((current) => {
          const sameView = current.scopeKey === scopeKey;
          if (!sameView && incomplete && retryOnce) return current;
          return {
            scopeKey,
            bindings: reconcileLocalThreadBindings(sameView ? current.bindings : [], device, rows, pinned.userId, workspaceId),
          };
        });
      } catch {
        if (!stop.signal.aborted && serial === read && pinned.isCurrent(workspaceId)) {
          setScopedBindings({ scopeKey, bindings: [] });
        }
      }
    };
    void refresh();
    const unsubscribe = bridge.onLocalHostStatusChanged(() => void refresh());
    return () => { window.clearTimeout(retry); stop.abort(); unsubscribe(); };
  }, [runtime, loginId, activeWorkspaceId, scopeKey, refreshVersion]);
  const loaded = scopedBindings.scopeKey === scopeKey;
  const bindings = scopeKey && loaded ? scopedBindings.bindings : [];
  const seats = useMemo(() => {
    if (bindings.length === 0 || state.roster.length === 0) return [];
    const owners = ownerThreadCandidates(state.roster, state.activeAccount?.userId ?? null);
    const rosterById = new Map(state.roster.map((row) => [row.principalId.toLowerCase(), row.name]));
    return bindings.flatMap((binding) => {
      const key = binding.principalId.toLowerCase();
      const label = owners.has(key) && rosterById.get(key);
      return label && binding.engineThreadId ? [{
        label,
        deviceId: binding.deviceId,
        assignment: remoteStockEnvironmentId(binding.bindingId, binding.bindingEpoch, binding.deviceGeneration),
        seatId: binding.principalId,
        threadId: binding.engineThreadId,
        ...(binding.channelWakeOnly === true ? { channelWakeOnly: true } : {}),
      }] : [];
    });
  }, [bindings, state.roster, state.activeAccount?.userId]);
  return { seats, loaded };
}

export function CompanyPage({
  surface,
  navigate,
  linkedAgentId = null,
}: {
  readonly linkedAgentId?: string | null;
  readonly surface: CompanySurface;
  readonly navigate: (surface: CompanySurface) => void;
}): ReactElement {
  const {
    runtime: { controller },
    state,
  } = useCompanyWorkspace();
  useEffect(() => {
    const section = surface === "dms" ? "channels" : surface;
    if (controller.getState().section !== section) controller.setSection(section);
    if (surface === "roster") void controller.refreshOverview({ maxAgeMs: 15_000 });
    if (surface === "todos") void controller.refreshWaiting({ maxAgeMs: 15_000 });
  }, [controller, surface]);
  switch (surface) {
    case "channels":
    case "dms":
      return <CompanyFeed key={surface} direct={surface === "dms"} navigate={navigate} />;
    case "brain":
      return (
        <Suspense fallback={<StageFeedSkeleton />}>
          <LazyCompanyBrain />
        </Suspense>
      );
    case "files":
      return (
        <Suspense fallback={<StageFeedSkeleton />}>
          <LazyCompanyFiles />
        </Suspense>
      );
    case "roster":
      return (
        <Suspense fallback={<StageFeedSkeleton />}>
          <LazyCompanyRoster
            linkedAgentId={linkedAgentId}
            overview={
              state.failedReads.includes("overview") || state.overview?.workspaceId !== state.activeWorkspaceId
                ? null
                : state.overview
            }
          />
        </Suspense>
      );
    case "todos":
      return (
        <Suspense fallback={<StageFeedSkeleton />}>
          <LazyCompanyTodos
            onOpenFeed={(target) => {
              void controller.selectFeed(target);
              navigate(target.kind === "channel" ? "channels" : "dms");
            }}
            onOpenBrainTopic={(topic) => {
              void controller.openBrainTopic({ topic, channelId: null });
              navigate("brain");
            }}
          />
        </Suspense>
      );
  }
}

function CompanyFeed({ direct, navigate }: { direct: boolean; navigate: (surface: CompanySurface) => void }) {
  const {
    state,
    runtime: { controller },
  } = useCompanyWorkspace();
  const pane = useChannelPane();
  useEffect(() => {
    if (!direct && pane.tab === "waiting") void controller.refreshWaiting({ ifIdle: true, maxAgeMs: 15_000 });
  }, [controller, direct, pane.tab]);
  const choices = direct
    ? state.conversations.map((dm) => ({ id: dm.conversationId, label: dm.title }))
    : state.channels
        .filter((channel) => !channel.archivedAt)
        .map((channel) => ({ id: channel.channelId, label: channel.name }));
  const feed = state.activeFeed;
  const selected =
    direct && feed?.kind === "conversation" && choices.some((choice) => choice.id === feed.conversationId)
      ? feed.conversationId
      : !direct && feed?.kind === "channel"
        ? feed.channelId
        : "";
  const select = useCallback(
    (id: string) => {
      const target: ActiveFeedTarget = direct
        ? { kind: "conversation", conversationId: id }
        : { kind: "channel", channelId: id };
      void controller.selectFeed(target);
    },
    [controller, direct],
  );
  const first = choices[0]?.id;
  const unavailableDirect = direct && feed?.kind === "conversation" && !selected;
  const activeFeedIsNull = state.activeFeed === null;
  useEffect(() => {
    const liveFeed = controller.getState().activeFeed;
    const liveSelected =
      direct && liveFeed?.kind === "conversation"
        ? liveFeed.conversationId
        : !direct && liveFeed?.kind === "channel"
          ? liveFeed.channelId
          : "";
    if (!liveSelected && first) select(first);
  }, [controller, direct, first, activeFeedIsNull, select]);
  async function reply(send: () => ReturnType<typeof controller.answerPlainAsk>) {
    const source = state.channels.find((row) => row.channelId === selected);
    const refused = { ok: false as const, message: "Channel access could not be verified." };
    if (!source) return refused;
    try {
      if (!source.isGeneral) await pane.access.validate(selected, "read");
    } catch {
      return refused;
    }
    const current = controller.getState().activeFeed;
    return current?.kind === "channel" && current.channelId === selected ? send() : refused;
  }
  return selected ? (
    <CompanyChat
      access={pane.access}
      channelPaneTab={direct ? null : pane.tab}
      onSelectChannelPaneTab={pane.selectTab}
      channelWaiting={!direct && pane.tab ? {
        askContext: (ask) => channelAskContext(state, ask),
        waitingAsks: state.waitingAsks,
        waitingAskChoices: state.waitingAskChoices,
        waitingTodos: state.waitingTodos,
        todos: state.todos,
        waitingLoaded: state.waitingAsksLoaded || state.waitingTodosLoaded,
        waitingFailed: state.waitingAsksFailed || state.waitingTodosFailed,
        workspaceWaitingCount: computeWaitingCount({
          waitingAsksLoaded: state.waitingAsksLoaded,
          waitingAsksTotal: state.waitingAsksTotal,
          waitingAsksCount: state.waitingAsks.length,
          waitingTodosLoaded: state.waitingTodosLoaded,
          waitingTodosTotal: state.waitingTodosTotal,
          waitingTodosCount: state.waitingTodos.length,
          overview: state.overview,
          todos: state.todos,
          viewerUserId: state.activeAccount?.userId ?? null,
        }),
        channels: state.channels,
        conversations: state.conversations,
        viewerRole: channelViewerRole(state) ?? null,
        onOpenFeed: (target) => {
          pane.selectTab(null);
          void controller.selectFeed(target);
          navigate(target.kind === "channel" ? "channels" : "dms");
        },
        onOpenWaitingQueue: () => navigate("todos"),
        onOpenTodoDetail: async (todoId) => {
          navigate("todos");
          await controller.readTodoDetail(todoId);
        },
        onRetryWaiting: () => controller.refreshWaiting(),
        onAnswerChoice: (id, multi, answer) => reply(() => controller.answerChoice(id, multi, answer)),
        onAnswerPlainAsk: (id, text) => reply(() => controller.answerPlainAsk(id, text)),
        onReadForAssignment: (id) => controller.readTodoDetail(id, false),
        onAssignTodo: (todo, input) => controller.assignTodo(todo, input),
        onDecideApprovalEntry: (entry, decision, note) => controller.decideApprovalEntry(entry, decision, note),
        onAnswerOfferEntry: (entry, answer, fromDetail) => controller.answerOfferEntry(entry, answer, { fromDetail }),
        onMarkWaitingTodoDone: (entry) => controller.markWaitingTodoDone(entry),
      } : null}
      onOpenBrainTopic={(target) => {
        if (direct) navigate("brain");
        return controller.openBrainTopic(target);
      }}
    />
  ) : unavailableDirect && !state.loading ? (
    <StageNotice title="Conversation unavailable" />
  ) : state.loading || (first && !selected) ? (
    <StageFeedSkeleton />
  ) : (
    <StageNotice title={direct ? "No direct messages" : "No channels"} />
  );
}

export function CompanySettingsPage({ section }: { readonly section: CompanySettingsSectionId }): ReactElement {
  return (
    <Suspense fallback={<StageFeedSkeleton />}>
      <LazyCompanySettingsPage section={section} />
    </Suspense>
  );
}

export function CompanyConnectors({ connector }: { readonly connector: string | undefined }): ReactElement {
  return (
    <Suspense fallback={<StageFeedSkeleton />}>
      <LazyCompanyConnectors connector={connector} />
    </Suspense>
  );
}


export type CompanyPaletteRoute = `/company/${CompanySurface}` | "/settings";

export interface CompanyPaletteEntry {
  readonly value: string;
  readonly title: string;
  readonly searchTerms: readonly string[];
  readonly description?: string;
  readonly icon: "BookOpen" | "Bot" | "CheckSquare" | "File" | "Hash" | "Lock" | "MessageSquare" | "Settings" | "User" | "Users";
  readonly run: () => Promise<void>;
}

export interface CompanyPaletteGroup {
  readonly value: string;
  readonly label: string;
  readonly items: readonly CompanyPaletteEntry[];
}

export function useCompanyPaletteGroups(navigate: (path: CompanyPaletteRoute) => Promise<void>): readonly CompanyPaletteGroup[] {
  return usePaletteGroups(navigate);
}
