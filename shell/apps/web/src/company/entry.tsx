import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactElement, type ReactNode } from "react";
import { workspaceViewContextKey } from "../../../../packages/runtime/src/index.ts";
import { bootstrapWebShell, type WebShellRuntime } from "../bootstrap.ts";
import { KitProvider, TooltipProvider } from "../kit/index.ts";
import { useWorkspaceSession } from "./session.ts";
import { useCompanyPaletteGroups as usePaletteGroups } from "./palette.ts";
import { useCompanyPaletteRegistration } from "./palette-source.ts";
import { AuthScreen, StageNotice } from "../shell/AuthScreen.tsx";
import { CompanyWorkspace, useCompanyWorkspace } from "./workspace.tsx";
import { prepareCompanyLocation as prepareLocation, takeCompanyCallback } from "./callback.ts";
import { CompanyChat } from "./CompanyChat.tsx";
import { CompanyBrain } from "./CompanyBrain.tsx";
import { CompanyFiles } from "./CompanyFiles.tsx";
import { CompanyRoster } from "./CompanyRoster.tsx";
import { CompanyTodos } from "./CompanyTodos.tsx";
import type { ActiveFeedTarget } from "../../../../packages/contracts/src/index.ts";
import { detectDesktopOnboardingBridge } from "../agents/desktop-onboarding.ts";
import { fetchOwnerHostDirectoryResult, parseAgentThreadBindingRow } from "../../../../packages/session-client/src/host-directory.ts";
import { subscribeStockDirectory } from "../upstream-shims/lib/stock-remote.ts";
import type { ChannelContextTab } from "../chat/ChannelContextPane.tsx";

export function prepareCompanyLocation(): void {
  prepareLocation();
}

export type CompanySurface = "channels" | "dms" | "todos" | "files" | "brain" | "roster";

// A single account manager owns storage listeners and the active desktop session across route visits.
let bootstrap: ReturnType<typeof bootstrapWebShell> | undefined;

const DesktopCompanyContext = createContext(false);

export function useDesktopCompanyLayout(): boolean {
  return useContext(DesktopCompanyContext);
}

export function CompanyLayout({ children, desktopNavigation, updateControl }: {
  readonly children: ReactNode;
  readonly desktopNavigation?: ReactNode;
  readonly updateControl?: ReactNode;
}): ReactElement {
  const [runtime, setRuntime] = useState<WebShellRuntime | null>(null);
  const [notice, setNotice] = useState("Loading workspace…");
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
          setNotice(
            result.status === "blocked_frame"
              ? "Open CommonSwarm in its own window."
              : "Workspace connection is not configured.",
          );
      },
      () => {
        if (current) setNotice("Workspace connection failed.");
      },
    );
    return () => {
      current = false;
    };
  }, []);
  return runtime ? (
    <ConnectedWorkspace runtime={runtime} desktopNavigation={desktopNavigation} updateControl={updateControl}>{children}</ConnectedWorkspace>
  ) : (
    <StageNotice title={notice} />
  );
}

function ConnectedWorkspace({ runtime, children, desktopNavigation, updateControl }: {
  runtime: WebShellRuntime;
  children: ReactNode;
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
  return (
    <KitProvider>
      <TooltipProvider>
        <main className={desktopNavigation ? "company-stock-shell flex min-h-0 min-w-0 flex-1 flex-col" : "flex min-h-0 min-w-0 flex-1 flex-col"}>
          <div className={desktopNavigation ? "flex flex-wrap items-center gap-2 px-4 py-2" : "contents"}>
          {desktopNavigation && (
            <>
              <select aria-label="Account" value={state.activeAccount.loginId}
                onChange={(event) => void runtime.accounts.switchAccount(event.target.value)}>
                {state.accounts.map((account) => (
                  <option key={account.loginId} value={account.loginId}>{account.email ?? account.userId}</option>
                ))}
              </select>
              <button type="button" onClick={() => void runtime.signOutAccount?.(state.activeAccount!.loginId)
                .catch((error: unknown) => setAuthError(error instanceof Error ? error.message : String(error)))}>
                Sign out
              </button>
            </>
          )}
          <select
            aria-label="Workspace"
            value={state.activeWorkspaceId ?? ""}
            onChange={(event) => void runtime.controller.selectWorkspace(event.target.value)}
          >
            <option disabled value="">
              Select a workspace
            </option>
            {state.workspaces.map((workspace) => (
              <option key={workspace.workspaceId} value={workspace.workspaceId}>
                {workspace.name}
              </option>
            ))}
          </select>
          </div>
          {key && state.listsLoaded ? (
            <CompanyWorkspace key={key} runtime={runtime} state={state}>
              <DesktopCompanyContext.Provider value={Boolean(desktopNavigation)}>
                {desktopNavigation}
                {children}
              </DesktopCompanyContext.Provider>
            </CompanyWorkspace>
          ) : (
            <StageNotice
              title={
                state.error ??
                (state.loading
                  ? "Loading workspace…"
                  : state.workspaces.length
                    ? "Select a workspace"
                    : "No workspaces")
              }
              action={
                state.error
                  ? {
                      label: "Try again",
                      onSelect: () =>
                        void (workspaceId
                          ? runtime.controller.selectWorkspace(workspaceId)
                          : runtime.controller.loadAccountOverview()),
                    }
                  : undefined
              }
            />
          )}
        </main>
      </TooltipProvider>
    </KitProvider>
  );
}

export type LocalSeatThread = { readonly seatId: string; readonly threadId: string; readonly label: string };

export function useCompanyScopeKey(environmentId: string | undefined): string {
  const { state } = useCompanyWorkspace();
  return JSON.stringify([state.activeAccount?.loginId ?? null, state.activeWorkspaceId, environmentId ?? null]);
}

export function useStockRemoteDirectory(): void {
  const { runtime, state } = useCompanyWorkspace();
  const loginId = state.activeAccount?.loginId ?? null;
  const workspaceId = state.activeWorkspaceId ?? null;
  useEffect(() => {
    const pairing = runtime.stockRelayPairing;
    if (!pairing || !loginId || !workspaceId) return;
    const pinned = runtime.accounts.pinContext();
    if (!pinned || pinned.loginId !== loginId || pinned.workspaceId !== workspaceId) return;
    const desktop = detectDesktopOnboardingBridge();
    const stop = subscribeStockDirectory(pinned, async (signal) => {
      const [result, local] = await Promise.all([
        fetchOwnerHostDirectoryResult({
          apiUrl: runtime.config.apiUrl, anonKey: runtime.config.anonKey, pinned, signal,
          getAccessToken: (context, abort) => runtime.accounts.getValidAccessToken(context, { signal: abort }),
          readOwnerDirectoryRpc: (resource, context, abort) =>
            runtime.connection.read<Record<string, unknown>>(context, { resource }, abort),
        }),
        desktop?.getLocalHostStatus({
          context: { loginId: pinned.loginId, workspaceId: pinned.workspaceId!, viewGeneration: pinned.viewGeneration },
        }).catch(() => undefined),
      ]);
      if (result.kind !== "ok") return result.kind === "transient_error" ? undefined : [];
      if (runtime.stockPairing?.resolve === pairing && !await runtime.stockPairing.isActive(pinned, signal)) return [];
      const localId = local?.ok ? local.data.deviceId : undefined;
      const candidates = await Promise.all(result.directory.devices.map(async (host) => {
        if (host.deviceId === localId) return null;
        const binding = result.directory.bindings.find(row => row.deviceId === host.deviceId &&
          row.deviceGeneration === host.deviceGeneration && row.primaryWorkspaceId === pinned.workspaceId && row.engineThreadId);
        if (!binding) return null;
        const config = await pairing(host, pinned).catch(() => null);
        if (!config || config.workspaceId !== pinned.workspaceId || (host.pqV2 &&
            (config.deviceKeyId !== host.pqV2.identityKeyId ||
            config.expectedHostFingerprintSha384 !== host.pqV2.hybridFingerprintSha384))) return null;
        return { host, binding, options: {
          apiUrl: runtime.config.apiUrl, anonKey: runtime.config.anonKey, relayE2eeV2: config,
          getAccessToken: (context: typeof pinned) => runtime.accounts.getValidAccessToken(context),
          ...(runtime.sessionWebSocketFactory ? { mainProcessAuth: true, webSocketFactory: runtime.sessionWebSocketFactory } : {}),
        } };
      }));
      return candidates.filter(candidate => candidate !== null);
    });
    const unwatch = runtime.accounts.onChange(() => { if (!pinned.isCurrent(pinned.workspaceId)) stop(); });
    return () => { unwatch(); stop(); };
  }, [runtime, loginId, workspaceId]);
}

export function useLocalSeatThreads(): readonly LocalSeatThread[] {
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
  }, [runtime, state.roster]);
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
  useEffect(() => {
    if (!selected && first) select(first);
  }, [selected, first, select]);
  return (
    <>
      {choices.length > 0 && (
        <select
          aria-label={direct ? "Direct message" : "Channel"}
          value={selected}
          onChange={(event) => select(event.target.value)}
        >
          {choices.map((choice) => (
            <option key={choice.id} value={choice.id}>
              {choice.label}
            </option>
          ))}
        </select>
      )}
      {selected ? (
        <CompanyChat
          channelPaneTab={tab}
          onSelectChannelPaneTab={setTab}
          onOpenBrainTopic={(target) => {
            if (direct) navigate("brain");
            return controller.openBrainTopic(target);
          }}
        />
      ) : (
        <StageNotice title={direct ? "No direct messages" : "No channels"} />
      )}
    </>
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
