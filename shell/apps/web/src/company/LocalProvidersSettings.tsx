import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  detectDesktopOnboardingBridge,
  type LocalProviderAuthStateInfo,
  type LocalProviderInstallStateInfo,
  type LocalProviderSummaryInfo,
} from "../agents/desktop-onboarding.ts";
import { formatOwnerDirectoryScopeKey } from "./host-directory-view.ts";
import { useCompanyContextScopeKey, useCompanyWorkspace } from "./workspace.tsx";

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

function statusLabel(provider: LocalProviderSummaryInfo): string {
  if (!provider.enabled) return "Disabled";
  if (!provider.installed) return "Not installed";
  if (provider.auth.status === "authenticated") return "Signed in";
  if (provider.auth.status === "unauthenticated") return "Sign-in required";
  return "Ready to sign in";
}

function isAuthActive(auth: LocalProviderAuthStateInfo | undefined): boolean {
  return auth?.phase === "starting" || auth?.phase === "waiting" || auth?.phase === "verifying";
}

function isInstallActive(install: LocalProviderInstallStateInfo | undefined): boolean {
  return (
    install?.phase === "downloading" ||
    install?.phase === "extracting" ||
    install?.phase === "verifying"
  );
}

export function LocalProvidersSettings() {
  const { runtime } = useCompanyWorkspace();
  const scopeKey = useCompanyContextScopeKey();
  const bridge = detectDesktopOnboardingBridge();
  const [scoped, setScoped] = useState<ScopedLocalProvidersState>(() => emptyScopedState(scopeKey));

  // Synchronously fence rendered state to the active (loginId, workspaceId, viewGeneration) scope so
  // switching accounts or workspaces never paints the prior account's providers, auth URLs, or secrets.
  const view = scoped.scopeKey === scopeKey ? scoped : emptyScopedState(scopeKey);
  const {
    providers,
    loading,
    busyId,
    error,
    authById,
    installById,
    fieldDrafts,
    binaryDrafts,
    confirmLogoutId,
  } = view;

  const updateScoped = useCallback(
    (expectedScopeKey: string, updater: (prev: ScopedLocalProvidersState) => ScopedLocalProvidersState) => {
      setScoped((prev) => {
        const base = prev.scopeKey === expectedScopeKey ? prev : emptyScopedState(expectedScopeKey);
        return updater(base);
      });
    },
    [],
  );

  const pin = useCallback(() => {
    const pinned = runtime.accounts.pinContext();
    if (!pinned?.workspaceId) return null;
    const pinnedScopeKey = formatOwnerDirectoryScopeKey(pinned.loginId, pinned.workspaceId, pinned.viewGeneration);
    return {
      pinned,
      scopeKey: pinnedScopeKey,
      context: {
        loginId: pinned.loginId,
        workspaceId: pinned.workspaceId,
        viewGeneration: pinned.viewGeneration,
      },
    };
  }, [runtime]);

  const loadProviders = useCallback(
    async (refresh = false) => {
      if (!bridge?.listLocalProviders) return;
      const scope = pin();
      if (!scope) return;
      updateScoped(scope.scopeKey, (prev) => ({ ...prev, loading: true, error: null }));
      try {
        await runtime.desktopAuth?.waitForPendingSync();
        if (!scope.pinned.isCurrent()) return;
        const result = await bridge.listLocalProviders({ context: scope.context, refresh });
        if (!scope.pinned.isCurrent()) return;
        if (result.ok) {
          updateScoped(scope.scopeKey, (prev) => ({ ...prev, providers: result.data.providers, loading: false }));
        } else {
          updateScoped(scope.scopeKey, (prev) => ({ ...prev, error: result.error.message, loading: false }));
        }
      } catch (err) {
        if (!scope.pinned.isCurrent()) return;
        updateScoped(scope.scopeKey, (prev) => ({
          ...prev,
          error: err instanceof Error ? err.message : "Could not load local providers.",
          loading: false,
        }));
      }
    },
    [bridge, pin, runtime, updateScoped],
  );

  useEffect(() => {
    setScoped(emptyScopedState(scopeKey));
    void loadProviders(false);
  }, [scopeKey, loadProviders]);

  useEffect(() => {
    if (!bridge?.onLocalProviderAuth || !bridge?.onLocalProviderInstall) return;
    const isScopeActive = () => {
      const current = runtime.accounts.pinContext();
      if (!current?.workspaceId) return false;
      return formatOwnerDirectoryScopeKey(current.loginId, current.workspaceId, current.viewGeneration) === scopeKey;
    };
    const stopAuth = bridge.onLocalProviderAuth((event) => {
      if (!isScopeActive()) return;
      updateScoped(scopeKey, (prev) => {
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
      if (!isScopeActive()) return;
      updateScoped(scopeKey, (prev) => ({
        ...prev,
        installById: { ...prev.installById, [event.instanceId]: event },
      }));
      if (event.phase === "installed") {
        void loadProviders(true);
      }
    });
    return () => {
      stopAuth();
      stopInstall();
    };
  }, [bridge, loadProviders, runtime, scopeKey, updateScoped]);

  if (!bridge?.listLocalProviders) {
    return (
      <section className="min-h-0 flex-1 overflow-auto p-6">
        <h1 className="mb-4 text-xl font-semibold">Providers</h1>
        <p className="text-sm text-muted-foreground">Local provider setup is available in CommonSwarm Desktop.</p>
      </section>
    );
  }

  const runProviderAction = async (
    scope: NonNullable<ReturnType<typeof pin>>,
    instanceId: string,
    fn: () => Promise<void>,
  ) => {
    updateScoped(scope.scopeKey, (prev) => ({ ...prev, busyId: instanceId, error: null }));
    try {
      await fn();
    } catch (err) {
      if (!scope.pinned.isCurrent()) return;
      updateScoped(scope.scopeKey, (prev) => ({
        ...prev,
        error: err instanceof Error ? err.message : "Provider action failed.",
      }));
    } finally {
      if (scope.pinned.isCurrent()) {
        updateScoped(scope.scopeKey, (prev) => ({
          ...prev,
          busyId: prev.busyId === instanceId ? null : prev.busyId,
        }));
      }
    }
  };

  const toggleEnabled = (provider: LocalProviderSummaryInfo) => {
    const scope = pin();
    if (!scope || !bridge.configureLocalProvider) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.configureLocalProvider!({
        context: scope.context,
        instanceId: provider.instanceId,
        enabled: !provider.enabled,
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped(scope.scopeKey, (prev) => ({
        ...prev,
        providers: prev.providers.map((row) => (row.instanceId === provider.instanceId ? res.data.provider : row)),
      }));
    });
  };

  const saveBinaryPath = (provider: LocalProviderSummaryInfo, nextPath: string | null) => {
    const scope = pin();
    if (!scope || !bridge.configureLocalProvider) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.configureLocalProvider!({
        context: scope.context,
        instanceId: provider.instanceId,
        enabled: true,
        binaryPath: nextPath,
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped(scope.scopeKey, (prev) => ({
        ...prev,
        providers: prev.providers.map((row) => (row.instanceId === provider.instanceId ? res.data.provider : row)),
        binaryDrafts: nextPath === null ? { ...prev.binaryDrafts, [provider.instanceId]: "" } : prev.binaryDrafts,
      }));
    });
  };

  const startAuth = (provider: LocalProviderSummaryInfo) => {
    const scope = pin();
    if (!scope || !bridge.startLocalProviderAuth) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.startLocalProviderAuth!({
        context: scope.context,
        instanceId: provider.instanceId,
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped(scope.scopeKey, (prev) => ({
        ...prev,
        authById: { ...prev.authById, [provider.instanceId]: res.data.auth },
      }));
    });
  };

  const cancelAuth = (provider: LocalProviderSummaryInfo) => {
    const scope = pin();
    const active = authById[provider.instanceId];
    if (!scope || !bridge.cancelLocalProviderAuth || !active?.flowId) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.cancelLocalProviderAuth!({
        context: scope.context,
        instanceId: provider.instanceId,
        flowId: active.flowId!,
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped(scope.scopeKey, (prev) => {
        const nextAuth = { ...prev.authById };
        delete nextAuth[provider.instanceId];
        const nextDrafts = { ...prev.fieldDrafts };
        delete nextDrafts[provider.instanceId];
        return { ...prev, authById: nextAuth, fieldDrafts: nextDrafts };
      });
    });
  };

  const submitCredentials = (event: FormEvent, provider: LocalProviderSummaryInfo) => {
    event.preventDefault();
    const scope = pin();
    const active = authById[provider.instanceId];
    if (
      !scope ||
      !bridge.respondLocalProviderAuth ||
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
      updateScoped(scope.scopeKey, (prev) => {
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
    if (!scope) return;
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
    if (!scope || !bridge.logoutLocalProviderAuth) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.logoutLocalProviderAuth!({
        context: scope.context,
        instanceId: provider.instanceId,
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped(scope.scopeKey, (prev) => ({
        ...prev,
        confirmLogoutId: null,
        providers: res.data.provider
          ? prev.providers.map((row) => (row.instanceId === provider.instanceId ? res.data.provider! : row))
          : prev.providers,
      }));
    });
  };

  const startInstall = (provider: LocalProviderSummaryInfo) => {
    const scope = pin();
    if (!scope || !bridge.startLocalProviderInstall) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.startLocalProviderInstall!({
        context: scope.context,
        instanceId: provider.instanceId,
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped(scope.scopeKey, (prev) => ({
        ...prev,
        installById: { ...prev.installById, [provider.instanceId]: res.data.install },
      }));
    });
  };

  const cancelInstall = (provider: LocalProviderSummaryInfo) => {
    const scope = pin();
    const active = installById[provider.instanceId];
    if (!scope || !bridge.cancelLocalProviderInstall || !active?.operationId) return;
    void runProviderAction(scope, provider.instanceId, async () => {
      const res = await bridge.cancelLocalProviderInstall!({
        context: scope.context,
        instanceId: provider.instanceId,
        operationId: active.operationId!,
      });
      if (!scope.pinned.isCurrent()) return;
      if (!res.ok) throw new Error(res.error.message);
      updateScoped(scope.scopeKey, (prev) => {
        const next = { ...prev.installById };
        delete next[provider.instanceId];
        return { ...prev, installById: next };
      });
    });
  };

  return (
    <section className="min-h-0 flex-1 overflow-auto p-6">
      <div className="mb-4 flex items-center justify-between gap-3">
        <h1 className="text-xl font-semibold">Providers</h1>
        <button
          type="button"
          className="rounded border px-3 py-1 text-sm"
          disabled={loading}
          onClick={() => void loadProviders(true)}
        >
          {loading ? "Refreshing..." : "Refresh"}
        </button>
      </div>
      {error && (
        <p role="alert" className="mb-4 text-sm text-destructive">
          {error}
        </p>
      )}
      <div className="space-y-3">
        {providers.map((provider) => {
          const auth = authById[provider.instanceId];
          const install = installById[provider.instanceId];
          const busy = busyId === provider.instanceId;
          const authActive = isAuthActive(auth);
          const installActive = isInstallActive(install);
          const signInUrl =
            auth?.interaction?.type === "browser" || auth?.interaction?.type === "deviceCode"
              ? auth.interaction.url ?? auth.authorizationUrl
              : auth?.authorizationUrl ?? null;

          return (
            <div key={provider.instanceId} className="rounded-lg border p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-medium">{provider.displayName}</span>
                    <span className="text-xs text-muted-foreground">{statusLabel(provider)}</span>
                    {provider.models.length > 0 && (
                      <span className="text-xs text-muted-foreground">
                        {provider.models.length} {provider.models.length === 1 ? "model" : "models"}
                      </span>
                    )}
                  </div>
                  {provider.message && (
                    <p className="mt-1 text-xs text-muted-foreground">{provider.message}</p>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    className="rounded border px-2.5 py-1 text-xs"
                    disabled={busy || authActive || installActive}
                    onClick={() => toggleEnabled(provider)}
                  >
                    {provider.enabled ? "Disable" : "Enable"}
                  </button>
                  {provider.enabled && provider.setup.canInstall && !provider.hasCustomBinaryPath && (
                    installActive ? (
                      <button
                        type="button"
                        className="rounded border px-2.5 py-1 text-xs"
                        disabled={busy || !install?.operationId}
                        onClick={() => cancelInstall(provider)}
                      >
                        Cancel install
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="rounded border px-2.5 py-1 text-xs"
                        disabled={busy || authActive}
                        onClick={() => startInstall(provider)}
                      >
                        {provider.installed ? "Install managed runtime" : "Install"}
                      </button>
                    )
                  )}
                  {provider.enabled && provider.installed && provider.setup.canAuthenticate && (
                    authActive ? (
                      <button
                        type="button"
                        className="rounded border px-2.5 py-1 text-xs"
                        disabled={busy || !auth?.flowId}
                        onClick={() => cancelAuth(provider)}
                      >
                        Cancel sign-in
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="rounded border px-2.5 py-1 text-xs"
                        disabled={busy || installActive}
                        onClick={() => startAuth(provider)}
                      >
                        {provider.auth.status === "authenticated" ? "Change account" : "Sign in"}
                      </button>
                    )
                  )}
                  {provider.enabled && provider.auth.status === "authenticated" && provider.auth.canLogout && !authActive && (
                    confirmLogoutId === provider.instanceId ? (
                      <>
                        <button
                          type="button"
                          className="rounded border px-2.5 py-1 text-xs"
                          disabled={busy}
                          onClick={() => confirmLogout(provider)}
                        >
                          Confirm sign out
                        </button>
                        <button
                          type="button"
                          className="rounded border px-2.5 py-1 text-xs"
                          disabled={busy}
                          onClick={() => updateScoped(scopeKey, (prev) => ({ ...prev, confirmLogoutId: null }))}
                        >
                          Cancel
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="rounded border px-2.5 py-1 text-xs"
                        disabled={busy}
                        onClick={() => updateScoped(scopeKey, (prev) => ({ ...prev, confirmLogoutId: provider.instanceId }))}
                      >
                        Sign out
                      </button>
                    )
                  )}
                </div>
              </div>

              {installActive && install && (
                <p className="mt-2 text-xs text-muted-foreground">
                  {install.message ?? install.phase}
                  {install.downloadedBytes !== null && install.totalBytes
                    ? ` (${Math.round((install.downloadedBytes / install.totalBytes) * 100)}%)`
                    : ""}
                </p>
              )}

              {auth && (authActive || auth.phase === "failed") && (
                <div className="mt-3 space-y-2 border-t pt-3 text-xs">
                  {auth.message && <p>{auth.message}</p>}
                  {signInUrl && (
                    <button
                      type="button"
                      className="rounded border px-2.5 py-1"
                      disabled={busy}
                      onClick={() => openSignInUrl(provider, signInUrl)}
                    >
                      Open browser
                    </button>
                  )}
                  {auth.interaction?.type === "deviceCode" && (
                    <p>
                      Code: <code className="font-mono">{auth.interaction.userCode}</code>
                    </p>
                  )}
                  {auth.interaction?.type === "credentials" && (
                    <form onSubmit={(e) => submitCredentials(e, provider)} className="flex flex-wrap items-end gap-2">
                      {auth.interaction.fields.map((field) => (
                        <label key={field.name} className="flex flex-col gap-1">
                          <span>{field.label}</span>
                          <input
                            type={field.secret ? "password" : "text"}
                            className="rounded border px-2 py-1"
                            value={fieldDrafts[provider.instanceId]?.[field.name] ?? ""}
                            onChange={(e) =>
                              updateScoped(scopeKey, (prev) => ({
                                ...prev,
                                fieldDrafts: {
                                  ...prev.fieldDrafts,
                                  [provider.instanceId]: {
                                    ...(prev.fieldDrafts[provider.instanceId] ?? {}),
                                    [field.name]: e.target.value,
                                  },
                                },
                              }))
                            }
                            required
                          />
                        </label>
                      ))}
                      <button type="submit" className="rounded border px-2.5 py-1" disabled={busy}>
                        Submit
                      </button>
                    </form>
                  )}
                </div>
              )}

              {provider.models.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {provider.models.slice(0, 8).map((model) => (
                    <span key={model.slug} className="rounded bg-muted px-2 py-0.5 font-mono text-[11px]">
                      {model.slug}
                    </span>
                  ))}
                  {provider.models.length > 8 && (
                    <span className="text-[11px] text-muted-foreground">+{provider.models.length - 8}</span>
                  )}
                </div>
              )}

              <details className="mt-3 text-xs">
                <summary className="cursor-pointer text-muted-foreground">
                  {provider.hasCustomBinaryPath ? "Custom binary path (configured)" : "Custom binary path"}
                </summary>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    className="min-w-64 flex-1 rounded border px-2 py-1 font-mono text-xs"
                    placeholder="/path/to/binary"
                    value={binaryDrafts[provider.instanceId] ?? ""}
                    onChange={(e) =>
                      updateScoped(scopeKey, (prev) => ({
                        ...prev,
                        binaryDrafts: { ...prev.binaryDrafts, [provider.instanceId]: e.target.value },
                      }))
                    }
                  />
                  <button
                    type="button"
                    className="rounded border px-2.5 py-1"
                    disabled={busy || !(binaryDrafts[provider.instanceId] ?? "").trim()}
                    onClick={() => saveBinaryPath(provider, (binaryDrafts[provider.instanceId] ?? "").trim())}
                  >
                    Save path
                  </button>
                  {provider.hasCustomBinaryPath && (
                    <button
                      type="button"
                      className="rounded border px-2.5 py-1"
                      disabled={busy}
                      onClick={() => saveBinaryPath(provider, null)}
                    >
                      Clear
                    </button>
                  )}
                </div>
              </details>
            </div>
          );
        })}
      </div>
    </section>
  );
}
