import { useCallback, useEffect, useState } from "react";
import type {
  DesktopOnboardingBridgeLike,
  LocalProviderAuthStateInfo,
  LocalProviderInstallStateInfo,
  LocalProviderSummaryInfo,
} from "../agents/desktop-onboarding.ts";
import type { WebShellRuntime } from "../bootstrap.ts";
import { formatOwnerDirectoryScopeKey } from "./host-directory-view.ts";

interface ScopedLocalProvidersState {
  readonly scopeKey: string;
  readonly providers: readonly LocalProviderSummaryInfo[];
  readonly loading: boolean;
  readonly busyId: string | null;
  readonly error: string | null;
  readonly authById: Record<string, LocalProviderAuthStateInfo>;
  readonly installById: Record<string, LocalProviderInstallStateInfo>;
  readonly fieldDrafts: Record<string, Record<string, string>>;
  readonly binaryDrafts: Record<string, string>;
  readonly confirmLogoutId: string | null;
}

function emptyScopedState(scopeKey: string): ScopedLocalProvidersState {
  return {
    scopeKey,
    providers: [],
    loading: false,
    busyId: null,
    error: null,
    authById: {},
    installById: {},
    fieldDrafts: {},
    binaryDrafts: {},
    confirmLogoutId: null,
  };
}

// A targeted refresh can still return the whole catalog. Only the requested row is fresh.
function mergeProvider(
  providers: readonly LocalProviderSummaryInfo[],
  instanceId: string,
  provider: LocalProviderSummaryInfo | undefined,
): readonly LocalProviderSummaryInfo[] {
  if (!provider) return providers.filter((row) => row.instanceId !== instanceId);
  if (!providers.some((row) => row.instanceId === instanceId)) return [...providers, provider];
  return providers.map((row) => row.instanceId === instanceId ? provider : row);
}

export function useLocalProviderSetup(
  bridge: DesktopOnboardingBridgeLike | null,
  runtime: Pick<WebShellRuntime, "accounts" | "desktopAuth">,
  scopeKey: string,
  { refreshOnMount = false } = {},
) {
  const [scoped, setScoped] = useState<ScopedLocalProvidersState>(() => ({
    ...emptyScopedState(scopeKey), loading: refreshOnMount,
  }));

  // Synchronously fence rendered state to the active (loginId, workspaceId, viewGeneration) scope so
  // switching accounts or workspaces never paints the prior account's providers, auth URLs, or secrets.
  const view = scoped.scopeKey === scopeKey ? scoped : emptyScopedState(scopeKey);
  const { authById, installById, fieldDrafts } = view;

  const updateScoped = useCallback(
    (updater: (prev: ScopedLocalProvidersState) => ScopedLocalProvidersState) => {
      setScoped((prev) => prev.scopeKey === scopeKey ? updater(prev) : prev);
    },
    [scopeKey],
  );

  const pin = useCallback(() => {
    const pinned = runtime.accounts.pinContext();
    if (!pinned?.workspaceId) return null;
    const pinnedScopeKey = formatOwnerDirectoryScopeKey(pinned.loginId, pinned.workspaceId, pinned.viewGeneration);
    if (pinnedScopeKey !== scopeKey) return null;
    return {
      pinned,
      context: {
        loginId: pinned.loginId,
        workspaceId: pinned.workspaceId,
        viewGeneration: pinned.viewGeneration,
      },
    };
  }, [runtime, scopeKey]);

  const loadProviders = useCallback(
    async (refresh = false, instanceId?: string) => {
      if (!bridge?.listLocalProviders) return;
      const scope = pin();
      if (!scope) return;
      updateScoped((prev) => ({ ...prev, loading: true, error: null }));
      try {
        await runtime.desktopAuth?.waitForPendingSync();
        if (!scope.pinned.isCurrent()) return;
        const result = await bridge.listLocalProviders({
          context: scope.context,
          refresh,
          ...(instanceId !== undefined ? { instanceId } : {}),
        });
        if (!scope.pinned.isCurrent()) return;
        if (result.ok) {
          updateScoped((prev) => ({
            ...prev,
            providers: instanceId === undefined
              ? result.data.providers
              : mergeProvider(prev.providers, instanceId, result.data.providers.find((row) => row.instanceId === instanceId)),
            loading: false,
          }));
        } else {
          updateScoped((prev) => ({ ...prev, error: result.error.message, loading: false }));
        }
      } catch (err) {
        if (!scope.pinned.isCurrent()) return;
        updateScoped((prev) => ({
          ...prev,
          error: err instanceof Error ? err.message : "Could not load local providers.",
          loading: false,
        }));
      }
    },
    [bridge, pin, runtime, updateScoped],
  );

  useEffect(() => {
    setScoped({ ...emptyScopedState(scopeKey), loading: refreshOnMount });
    if (!refreshOnMount) {
      void loadProviders();
      return;
    }
    // Skip a discarded opening (including React's development effect replay).
    let open = true;
    void Promise.resolve().then(() => {
      if (open) void loadProviders(true);
    });
    return () => { open = false; };
  }, [scopeKey, loadProviders, refreshOnMount]);

  useEffect(() => {
    if (!bridge?.onLocalProviderAuth || !bridge?.onLocalProviderInstall) return;
    const stopAuth = bridge.onLocalProviderAuth((event) => {
      if (!pin()) return;
      updateScoped((prev) => {
        const nextDrafts = event.phase === "succeeded" ? { ...prev.fieldDrafts } : prev.fieldDrafts;
        if (event.phase === "succeeded") {
          delete nextDrafts[event.instanceId];
        }
        return {
          ...prev,
          authById: { ...prev.authById, [event.instanceId]: event },
          fieldDrafts: nextDrafts,
        };
      });
      if (event.phase === "succeeded") {
        void loadProviders(true);
      }
    });
    const stopInstall = bridge.onLocalProviderInstall((event) => {
      if (!pin()) return;
      updateScoped((prev) => ({
        ...prev,
        installById: { ...prev.installById, [event.instanceId]: event },
      }));
      if (event.phase === "installed") {
        // Desktop already refreshes this instance before the next list read.
        void loadProviders();
      }
    });
    return () => {
      stopAuth();
      stopInstall();
    };
  }, [bridge, loadProviders, pin, updateScoped]);

  const runProviderAction = async (
    scope: NonNullable<ReturnType<typeof pin>>,
    instanceId: string,
    fn: () => Promise<void>,
  ) => {
    updateScoped((prev) => ({ ...prev, busyId: instanceId, error: null }));
    try {
      await fn();
    } catch (err) {
      if (!scope.pinned.isCurrent()) return;
      updateScoped((prev) => ({
        ...prev,
        error: err instanceof Error ? err.message : "Provider action failed.",
      }));
    } finally {
      if (scope.pinned.isCurrent()) {
        updateScoped((prev) => ({
          ...prev,
          busyId: prev.busyId === instanceId ? null : prev.busyId,
        }));
      }
    }
  };

  const configure = (instanceId: string, enabled: boolean, binaryPath?: string | null) => {
    const scope = pin();
    if (!scope || !bridge?.configureLocalProvider) return;
    void runProviderAction(scope, instanceId, async () => {
      const res = await bridge.configureLocalProvider!({
        context: scope.context,
        instanceId,
        enabled,
        ...(binaryPath !== undefined ? { binaryPath } : {}),
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped((prev) => ({
        ...prev,
        providers: mergeProvider(prev.providers, instanceId, res.data.provider),
        binaryDrafts: binaryPath === null ? { ...prev.binaryDrafts, [instanceId]: "" } : prev.binaryDrafts,
      }));
    });
  };

  const toggleEnabled = (provider: LocalProviderSummaryInfo) => configure(provider.instanceId, !provider.enabled);
  const enableProvider = (instanceId: string) => configure(instanceId, true);
  const saveBinaryPath = (provider: LocalProviderSummaryInfo, path: string | null) =>
    configure(provider.instanceId, true, path);

  const startAuth = (provider: LocalProviderSummaryInfo) => {
    const scope = pin();
    if (!scope || !bridge?.startLocalProviderAuth) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.startLocalProviderAuth!({
        context: scope.context,
        instanceId: provider.instanceId,
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped((prev) => ({
        ...prev,
        authById: { ...prev.authById, [provider.instanceId]: res.data.auth },
      }));
    });
  };

  const cancelAuth = (provider: LocalProviderSummaryInfo) => {
    const scope = pin();
    const active = authById[provider.instanceId];
    if (!scope || !bridge?.cancelLocalProviderAuth || !active?.flowId) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.cancelLocalProviderAuth!({
        context: scope.context,
        instanceId: provider.instanceId,
        flowId: active.flowId!,
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped((prev) => {
        const nextAuth = { ...prev.authById };
        delete nextAuth[provider.instanceId];
        const nextDrafts = { ...prev.fieldDrafts };
        delete nextDrafts[provider.instanceId];
        return { ...prev, authById: nextAuth, fieldDrafts: nextDrafts };
      });
    });
  };

  const submitCredentials = (provider: LocalProviderSummaryInfo) => {
    const scope = pin();
    const active = authById[provider.instanceId];
    if (
      !scope ||
      !bridge?.respondLocalProviderAuth ||
      !active?.flowId ||
      active.interaction?.type !== "credentials"
    ) {
      return;
    }
    const values = fieldDrafts[provider.instanceId] ?? {};
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.respondLocalProviderAuth!({
        context: scope.context,
        instanceId: provider.instanceId,
        flowId: active.flowId!,
        interactionId: active.interaction!.id,
        response: { type: "credentials", values },
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped((prev) => {
        const nextDrafts = { ...prev.fieldDrafts };
        delete nextDrafts[provider.instanceId];
        return {
          ...prev,
          authById: { ...prev.authById, [provider.instanceId]: res.data.auth },
          fieldDrafts: nextDrafts,
        };
      });
    });
  };

  const openSignInUrl = (provider: LocalProviderSummaryInfo, url: string) => {
    const active = authById[provider.instanceId];
    const scope = pin();
    if (!scope || !bridge) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      if (
        bridge.respondLocalProviderAuth &&
        active?.flowId &&
        active.interaction?.type === "browser" &&
        active.interaction.requiresConsent
      ) {
        const consent = await bridge.respondLocalProviderAuth({
          context: scope.context,
          instanceId: provider.instanceId,
          flowId: active.flowId,
          interactionId: active.interaction.id,
          response: { type: "browser", action: "accept" },
        });
        if (!scope.pinned.isCurrent()) return;
        if (!consent.ok) throw new Error(consent.error.message);
      }
      if (!scope.pinned.isCurrent()) return;
      if (bridge.openExternal) {
        const opened = await bridge.openExternal(url);
        if (!scope.pinned.isCurrent()) return;
        if (!opened.ok) throw new Error(opened.error.message);
      }
    });
  };

  const confirmLogout = (provider: LocalProviderSummaryInfo) => {
    const scope = pin();
    if (!scope || !bridge?.logoutLocalProviderAuth) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.logoutLocalProviderAuth!({
        context: scope.context,
        instanceId: provider.instanceId,
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped((prev) => ({
        ...prev,
        confirmLogoutId: null,
        providers: res.data.provider
          ? mergeProvider(prev.providers, provider.instanceId, res.data.provider)
          : prev.providers,
      }));
    });
  };

  const startInstall = (provider: LocalProviderSummaryInfo) => {
    const scope = pin();
    if (!scope || !bridge?.startLocalProviderInstall) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.startLocalProviderInstall!({
        context: scope.context,
        instanceId: provider.instanceId,
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped((prev) => ({
        ...prev,
        installById: { ...prev.installById, [provider.instanceId]: res.data.install },
      }));
    });
  };

  const cancelInstall = (provider: LocalProviderSummaryInfo) => {
    const scope = pin();
    const active = installById[provider.instanceId];
    if (!scope || !bridge?.cancelLocalProviderInstall || !active?.operationId) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.cancelLocalProviderInstall!({
        context: scope.context,
        instanceId: provider.instanceId,
        operationId: active.operationId!,
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped((prev) => {
        const next = { ...prev.installById };
        delete next[provider.instanceId];
        return { ...prev, installById: next };
      });
    });
  };

  const setConfirmLogoutId = (confirmLogoutId: string | null) =>
    updateScoped((prev) => ({ ...prev, confirmLogoutId }));

  const setBinaryDraft = (instanceId: string, value: string) =>
    updateScoped((prev) => ({ ...prev, binaryDrafts: { ...prev.binaryDrafts, [instanceId]: value } }));

  const setFieldDraft = (instanceId: string, name: string, value: string) =>
    updateScoped((prev) => ({
      ...prev,
      fieldDrafts: {
        ...prev.fieldDrafts,
        [instanceId]: { ...prev.fieldDrafts[instanceId], [name]: value },
      },
    }));

  return {
    ...view,
    loadProviders,
    toggleEnabled,
    enableProvider,
    setBinaryDraft,
    saveBinaryPath,
    startInstall,
    cancelInstall,
    startAuth,
    cancelAuth,
    openSignInUrl,
    setFieldDraft,
    submitCredentials,
    setConfirmLogoutId,
    confirmLogout,
  };
}
