import {
  detectDesktopOnboardingBridge,
  type LocalProviderAuthStateInfo,
  type LocalProviderInstallStateInfo,
  type LocalProviderSummaryInfo,
} from "../agents/desktop-onboarding.ts";
import { useLocalProviderSetup } from "./useLocalProviderSetup.ts";
import { useCompanyContextScopeKey, useCompanyWorkspace } from "./workspace.tsx";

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
  const {
    providers, loading, busyId, error, authById, installById, fieldDrafts, binaryDrafts, confirmLogoutId,
    loadProviders, toggleEnabled, setBinaryDraft, saveBinaryPath, startInstall, cancelInstall,
    startAuth, cancelAuth, openSignInUrl, setFieldDraft, submitCredentials, setConfirmLogoutId, confirmLogout,
  } = useLocalProviderSetup(bridge, runtime, scopeKey);

  if (!bridge?.listLocalProviders) {
    return (
      <section className="min-h-0 flex-1 overflow-auto p-6">
        <h1 className="mb-4 text-xl font-semibold">Providers</h1>
        <p className="text-sm text-muted-foreground">Local provider setup is available in CommonSwarm Desktop.</p>
      </section>
    );
  }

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
          // Managed Codex also accepts a manual callback, but its localhost listener still works.
          const pasteOnly = auth?.instanceId === "claudeAgent" && auth.phase === "waiting" &&
            auth.interaction?.type === "browser" && auth.interaction.acceptsCallback;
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
                          onClick={() => setConfirmLogoutId(null)}
                        >
                          Cancel
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="rounded border px-2.5 py-1 text-xs"
                        disabled={busy}
                        onClick={() => setConfirmLogoutId(provider.instanceId)}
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
                  {pasteOnly ? <p>This sign-in can’t be finished in the app yet.</p> : auth.message && <p>{auth.message}</p>}
                  {!pasteOnly && signInUrl && (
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
                    <form onSubmit={(e) => { e.preventDefault(); submitCredentials(provider); }} className="flex flex-wrap items-end gap-2">
                      {auth.interaction.fields.map((field) => (
                        <label key={field.name} className="flex flex-col gap-1">
                          <span>{field.label}</span>
                          <input
                            type={field.secret ? "password" : "text"}
                            className="rounded border px-2 py-1"
                            value={fieldDrafts[provider.instanceId]?.[field.name] ?? ""}
                            onChange={(e) => setFieldDraft(provider.instanceId, field.name, e.target.value)}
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
                    onChange={(e) => setBinaryDraft(provider.instanceId, e.target.value)}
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
