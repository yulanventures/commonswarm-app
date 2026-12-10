import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactElement, type ReactNode } from "react";
import { workspaceViewContextKey } from "../../../../packages/runtime/src/index.ts";
import { bootstrapWebShell, type WebShellRuntime } from "../bootstrap.ts";
import { KitProvider, TooltipProvider } from "../kit/index.ts";
import { useWorkspaceSession } from "./session.ts";
import { useCompanyPaletteGroups as usePaletteGroups } from "./palette.ts";
import { useCompanyPaletteRegistration } from "./palette-source.ts";
import { AuthScreen, StageNotice, SystemNotice } from "../shell/AuthScreen.tsx";
import { StageFeedSkeleton, WorkspaceSkeletonFrame } from "../shell/WorkspaceSkeleton.tsx";
import { CompanyWorkspace, useCompanyContextScopeKey, useCompanyWorkspace } from "./workspace.tsx";
import { prepareCompanyLocation as prepareLocation, takeCompanyCallback } from "./callback.ts";
import { CompanyChat } from "./CompanyChat.tsx";
import { CompanyBrain } from "./CompanyBrain.tsx";
import { CompanyFiles } from "./CompanyFiles.tsx";
import { CompanyRoster } from "./CompanyRoster.tsx";
import { CompanyTodos } from "./CompanyTodos.tsx";
import type { ActiveFeedTarget } from "../../../../packages/contracts/src/index.ts";
import { detectDesktopOnboardingBridge } from "../agents/desktop-onboarding.ts";
import { fetchOwnerHostDirectoryResult, parseAgentThreadBindingRow } from "../../../../packages/session-client/src/host-directory.ts";
import type { RelayE2eeV2ClientConfig } from "../../../../packages/session-client/src/relay-e2ee-v2.ts";
import {
  normalizeStockRelayPairingResult,
  subscribeStockDirectory,
  type StockRelayPairingKind,
} from "../upstream-shims/lib/stock-remote.ts";
import { createStockAutoPairingCoordinator } from "./stock-pairing.ts";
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
import type { ChannelContextTab } from "../chat/ChannelContextPane.tsx";

export function prepareCompanyLocation(): void {
  prepareLocation();
}

export type CompanySurface = "channels" | "dms" | "todos" | "files" | "brain" | "roster";

// A single account manager owns storage listeners and the active desktop session across route visits.
let bootstrap: ReturnType<typeof bootstrapWebShell> | undefined;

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

export { useCompanyContextScopeKey, useCompanyWorkspace };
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

export function CompanyLayout({ children, desktopNavigation, desktopLayout, updateControl }: {
  readonly children: ReactNode;
  readonly desktopNavigation?: ReactNode;
  readonly desktopLayout?: boolean;
  readonly updateControl?: ReactNode;
}): ReactElement {
  const [runtime, setRuntime] = useState<WebShellRuntime | null>(null);
  const [errorNotice, setErrorNotice] = useState<string | null>(null);
  useEffect(() => {
    let current = true;
    bootstrap ??= bootstrapWebShell({ capturedCallbackUrl: takeCompanyCallback() }).catch(
      (error: unknown) => {
        bootstrap = undefined;
        throw error;
      },
    );
    void bootstrap.then(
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

function ConnectedWorkspace({ runtime, children, desktopLayout, desktopNavigation, updateControl }: {
  runtime: WebShellRuntime;
  children: ReactNode;
  desktopLayout: boolean;
  desktopNavigation?: ReactNode;
  updateControl?: ReactNode;
}) {
  const { state, signInProps, setAuthError } = useWorkspaceSession(runtime);
  useCompanyPaletteRegistration(state?.activeAccount && !state.authRecoveryRequired ? runtime.controller : null);
  const key = workspaceViewContextKey(state?.activeAccount?.loginId, state?.activeWorkspaceId);
  const initialSelection = useRef<string | null>(null);
  const loginId = state?.activeAccount?.loginId;
  const workspaceId = state?.activeWorkspaceId ?? state?.workspaces[0]?.workspaceId;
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
      : !state.loading && state.workspaces.length === 0
        ? { title: "No workspaces" }
        : undefined;
    return (
      <KitProvider>
        <TooltipProvider>
          <WorkspaceSkeletonFrame
            workspaces={state.workspaces}
            activeWorkspaceId={state.activeWorkspaceId ?? workspaceId ?? null}
            account={state.activeAccount}
            onSelectWorkspace={(nextWorkspaceId) => void runtime.controller.selectWorkspace(nextWorkspaceId)}
            notice={notice}
          />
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

export type LocalSeatThread = { readonly seatId: string; readonly threadId: string; readonly label: string };

export function useCompanyScopeKey(environmentId: string | undefined): string {
  const { state } = useCompanyWorkspace();
  return JSON.stringify([state.activeAccount?.loginId ?? null, state.activeWorkspaceId, environmentId ?? null]);
}

export function useStockRemoteDirectory(refreshVersion = 0): OwnerHostDirectorySnapshot {
  const { runtime, state } = useCompanyWorkspace();
  const loginId = state.activeAccount?.loginId ?? null;
  const workspaceId = state.activeWorkspaceId ?? null;
  const scopeKey = useCompanyContextScopeKey();
  const [snapshot, setSnapshot] = useState<OwnerHostDirectorySnapshot>(EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT);
  useEffect(() => {
    setSnapshot(EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT);
    if (!loginId || !workspaceId || !scopeKey || !runtime.accounts.pinContext || !runtime.connection) return;
    const pinned = runtime.accounts.pinContext();
    if (
      !pinned ||
      pinned.loginId !== loginId ||
      pinned.workspaceId !== workspaceId ||
      formatOwnerDirectoryScopeKey(pinned.loginId, pinned.workspaceId, pinned.viewGeneration) !== scopeKey
    ) {
      return;
    }
    const pairing = runtime.stockRelayPairing;
    const stockPairing = runtime.stockPairing;
    const useAutoPairing = Boolean(stockPairing && pairing === stockPairing.resolve);
    const autoCoordinator = useAutoPairing && stockPairing
      ? createStockAutoPairingCoordinator(stockPairing, {
          clientKind: runtime.desktopAuth ? "desktop" : "web",
        })
      : null;
    const desktop = detectDesktopOnboardingBridge();
    let disposed = false;
    let retriedPendingRevocations = false;
    const clear = () => {
      if (!disposed) setSnapshot(EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT);
    };
    const stop = subscribeStockDirectory(pinned, async (signal) => {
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
        desktop
          ?.getLocalHostStatus({
            context: { loginId: pinned.loginId, workspaceId: pinned.workspaceId!, viewGeneration: pinned.viewGeneration },
          })
          .catch(() => undefined),
      ]);
      if (disposed || signal.aborted || !pinned.isCurrent(workspaceId)) {
        clear();
        return [];
      }
      if (result.kind !== "ok") {
        if (result.kind === "transient_error") return undefined;
        clear();
        return [];
      }
      const localId = local?.ok ? local.data.deviceId : undefined;
      const localRunning = Boolean(local?.ok && local.data.state === "running");
      let pairedConfigsByDeviceId = new Map<string, RelayE2eeV2ClientConfig>();
      let pairingStatesByDeviceId = new Map<string, StockRelayPairingKind>();
      const trustSourcesByDeviceId = new Map<string, "account" | "sas">();
      let keyStatusKind: OwnerControlKeyStatusKind = null;
      if (autoCoordinator) {
        const synced = await autoCoordinator.sync(result.directory.devices, pinned, {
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
      } else if (pairing) {
        const resolvedEntries = await Promise.all(
          result.directory.devices.map(async (host) => {
            if (host.deviceId === localId) return null;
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
      const built = buildOwnerHostDirectory({
        scopeKey,
        ownerUserId: pinned.userId,
        workspaceId,
        devices: result.directory.devices,
        bindings: result.directory.bindings,
        localDeviceId: localId,
        localDeviceRunning: localRunning,
        pairedConfigsByDeviceId,
        pairingStatesByDeviceId,
        trustSourcesByDeviceId,
        keyStatusKind,
      });
      setSnapshot(built.snapshot);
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
      }));
    });
    const unwatch = runtime.accounts.onChange(() => {
      if (!pinned.isCurrent(pinned.workspaceId)) {
        clear();
        stop();
      }
    });
    return () => {
      disposed = true;
      unwatch();
      stop();
    };
  }, [runtime, loginId, workspaceId, scopeKey, refreshVersion]);
  return scopeKey && snapshot.scopeKey === scopeKey && snapshot.workspaceId === workspaceId
    ? snapshot
    : EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT;
}

export function useLocalSeatThreads(refreshVersion = 0): readonly LocalSeatThread[] {
  const { runtime, state } = useCompanyWorkspace();
  const [bindings, setBindings] = useState<readonly Omit<LocalSeatThread, "label">[]>([]);
  useEffect(() => {
    const bridge = detectDesktopOnboardingBridge();
    const pinned = bridge && runtime.accounts.pinContext();
    if (!bridge || !pinned?.workspaceId) return;
    const workspaceId = pinned.workspaceId;
    const stop = new AbortController();
    let read = 0;
    const refresh = async () => {
      const serial = ++read;
      const context = { loginId: pinned.loginId, workspaceId, viewGeneration: pinned.viewGeneration };
      try {
        await runtime.desktopAuth?.waitForPendingSync();
        if (stop.signal.aborted || !pinned.isCurrent(workspaceId)) return;
        const [local, cloud] = await Promise.all([
          bridge.getLocalHostStatus({ context }),
          runtime.connection.read<Record<string, unknown>>(pinned, { resource: "my_agent_thread_bindings" }, stop.signal),
        ]);
        if (stop.signal.aborted || serial !== read || !pinned.isCurrent(workspaceId)) return;
        const device = local.ok ? local.data : null;
        if (device?.state !== "running") return;
        setBindings(Array.isArray(cloud.bindings) ? cloud.bindings.flatMap((raw) => {
          const binding = parseAgentThreadBindingRow(raw);
          return binding?.engineThreadId && binding.deviceId === device.deviceId &&
            binding.deviceGeneration === device.deviceGeneration && binding.primaryWorkspaceId === workspaceId
            ? [{ seatId: binding.principalId, threadId: binding.engineThreadId }] : [];
        }) : []);
      } catch {
        if (!stop.signal.aborted && serial === read) setBindings([]);
      }
    };
    void refresh();
    const unsubscribe = bridge.onLocalHostStatusChanged(() => void refresh());
    return () => { stop.abort(); unsubscribe(); };
  }, [runtime, state.roster, refreshVersion]);
  return bindings.flatMap((binding) => {
    const seat = state.roster.find((row) => row.principalId === binding.seatId);
    return seat ? [{ ...binding, label: seat.name }] : [];
  });
}

export function CompanyPage({
  surface,
  navigate,
}: {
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
    if (surface === "roster") void controller.refreshOverview();
    if (surface === "todos") void controller.refreshWaiting();
  }, [controller, surface]);
  switch (surface) {
    case "channels":
    case "dms":
      return <CompanyFeed key={surface} direct={surface === "dms"} navigate={navigate} />;
    case "brain":
      return <CompanyBrain />;
    case "files":
      return <CompanyFiles />;
    case "roster":
      return (
        <CompanyRoster
          overview={
            state.failedReads.includes("overview") || state.overview?.workspaceId !== state.activeWorkspaceId
              ? null
              : state.overview
          }
        />
      );
    case "todos":
      return (
        <CompanyTodos
          onOpenFeed={(target) => {
            void controller.selectFeed(target);
            navigate(target.kind === "channel" ? "channels" : "dms");
          }}
          onOpenBrainTopic={(topic) => {
            void controller.openBrainTopic({ topic, channelId: null });
            navigate("brain");
          }}
        />
      );
  }
}

function CompanyFeed({ direct, navigate }: { direct: boolean; navigate: (surface: CompanySurface) => void }) {
  const {
    state,
    runtime: { controller },
  } = useCompanyWorkspace();
  const [tab, setTab] = useState<ChannelContextTab | null>(null);
  const choices = direct
    ? state.conversations.map((dm) => ({ id: dm.conversationId, label: dm.title }))
    : state.channels
        .filter((channel) => !channel.archivedAt)
        .map((channel) => ({ id: channel.channelId, label: channel.name }));
  const feed = state.activeFeed;
  const selected =
    direct && feed?.kind === "conversation"
      ? feed.conversationId
      : !direct && feed?.kind === "channel"
        ? feed.channelId
        : "";
  const select = useCallback(
    (id: string) => {
      const target: ActiveFeedTarget = direct
        ? { kind: "conversation", conversationId: id }
        : { kind: "channel", channelId: id };
      setTab(null);
      void controller.selectFeed(target);
    },
    [controller, direct],
  );
  const first = choices[0]?.id;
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
  return selected ? (
    <CompanyChat
      channelPaneTab={tab}
      onSelectChannelPaneTab={setTab}
      onOpenBrainTopic={(target) => {
        if (direct) navigate("brain");
        return controller.openBrainTopic(target);
      }}
    />
  ) : state.loading || (first && !selected) ? (
    <StageFeedSkeleton />
  ) : (
    <StageNotice title={direct ? "No direct messages" : "No channels"} />
  );
}

export { CompanySettingsPage } from "./CompanySettings.tsx";
export { CompanyConnectors } from "./CompanyConnectors.tsx";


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
