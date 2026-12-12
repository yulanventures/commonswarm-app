import { NewNativeAgentDialog } from "../agents/NewNativeAgentDialog.tsx";
import type {
  DesktopOnboardingBridgeLike,
  LocalProviderAuthStateInfo,
  LocalProviderInstallStateInfo,
  LocalProviderSummaryInfo,
} from "../agents/desktop-onboarding.ts";
import type { WebShellRuntime } from "../bootstrap.ts";
import { formatOwnerDirectoryScopeKey } from "../company/host-directory-view.ts";

function summary(instanceId: string, installed: boolean, signedIn: boolean): LocalProviderSummaryInfo {
  return {
    instanceId, driver: instanceId, displayName: instanceId === "codex" ? "Codex" : "Claude Code",
    enabled: true, installed, availability: "available", checkedAt: "2026-12-01T12:00:00.000Z",
    version: null, status: signedIn ? "ready" : "warning", message: null, hasCustomBinaryPath: false,
    auth: { status: signedIn ? "authenticated" : "unauthenticated", type: null, canLogout: signedIn },
    setup: { canInstall: true, canAuthenticate: true },
    models: [{ slug: "default", name: "Default", isDefault: true }],
  };
}

export function captureNewAgent(state: string, runtime: WebShellRuntime) {
  const pinned = { loginId: "local", workspaceId: "workspace", viewGeneration: 1, userId: "owner", isCurrent: () => true };
  runtime.accounts.pinContext = () => pinned;
  // The capture origin is HTTP. Desktop supplies randomUUID in its secure context.
  let sequence = 0;
  if (!crypto.randomUUID) Object.assign(crypto, { randomUUID: () => `capture-${++sequence}` });

  let codexReady = ["codex-ready", "more-open", "not-ready-error"].includes(state);
  let claudeReady = false;
  let installListener: ((event: LocalProviderInstallStateInfo) => void) | undefined;
  const download: LocalProviderInstallStateInfo = {
    instanceId: "codex", operationId: "install", phase: "downloading", downloadedBytes: 42, totalBytes: 100,
    version: null, installedVersion: null, canRemove: false, message: "Downloading.",
  };
  const lists: Parameters<NonNullable<DesktopOnboardingBridgeLike["listLocalProviders"]>>[0][] = [];
  const launches: Parameters<DesktopOnboardingBridgeLike["launchNativeAgent"]>[0][] = [];
  Object.assign(window, {
    __captureNewAgent: {
      lists, launches,
      finishInstall() {
        codexReady = true;
        installListener?.({ ...download, phase: "installed", message: "Installed." });
      },
    },
  });
  let authListener: ((event: LocalProviderAuthStateInfo) => void) | undefined;
  const auth: LocalProviderAuthStateInfo = {
    instanceId: "claudeAgent", phase: "waiting", flowId: "flow", expiresAt: null,
    authorizationUrl: null, message: "Finish signing in.",
    interaction: state === "api-key"
      ? { type: "credentials", id: "key", fields: [{ name: "key", label: "API key", secret: true }] }
      : { type: "browser", id: "browser", url: "https://example.invalid/", requiresConsent: false, acceptsCallback: false },
  };
  const completeAuth = () => {
    claudeReady = true;
    const succeeded = { ...auth, phase: "succeeded" as const, interaction: null };
    authListener?.(succeeded);
    return succeeded;
  };
  const bridge: Partial<DesktopOnboardingBridgeLike> = {
    async listLocalProviders(input) {
      lists.push(input);
      if (state === "checking") return new Promise<never>(() => {});
      if (state === "fallback") return { ok: false, error: { code: "local_owner_required", message: "Local owner required." } };
      if (state === "not-ready-error" && input.instanceId === "codex") codexReady = false;
      return { ok: true, data: { providers: [
        summary("codex", codexReady || state === "not-ready-error", codexReady),
        summary("claudeAgent", true, claudeReady),
      ] } };
    },
    async detectLocalProviders() {
      return { ok: true, data: { providers: [
        { id: "codex", engineProvider: "codex", label: "Codex", installed: false },
        { id: "claude", engineProvider: "claudeAgent", label: "Claude Code", installed: true },
      ] } };
    },
    async startLocalProviderInstall() { return { ok: true, data: { install: download } }; },
    async startLocalProviderAuth() { return { ok: true, data: { auth } }; },
    async cancelLocalProviderAuth() { return { ok: true, data: { cancelled: true } }; },
    async cancelLocalProviderInstall() { return { ok: true, data: { cancelled: true } }; },
    async respondLocalProviderAuth() { return { ok: true, data: { auth: completeAuth() } }; },
    async openExternal() {
      completeAuth();
      return { ok: true, data: { opened: true } };
    },
    onLocalProviderAuth(listener) { authListener = listener; return () => { authListener = undefined; }; },
    onLocalProviderInstall(listener) { installListener = listener; return () => { installListener = undefined; }; },
    async pickLocalProject() { return { ok: true, data: { projectId: "project", workspaceRoot: "/work/Website" } }; },
    async launchNativeAgent(input) {
      launches.push(input);
      return { ok: false, error: { code: "provider_not_ready", message: "Sign in to Codex in Settings → Local providers." } };
    },
  };
  return (
    <NewNativeAgentDialog open runtime={runtime} bridge={bridge as DesktopOnboardingBridgeLike}
      contextScopeKey={formatOwnerDirectoryScopeKey(pinned.loginId, pinned.workspaceId, pinned.viewGeneration)}
      workspaceId={pinned.workspaceId} workspaceName="Northwind"
      hostStatus={{
        mode: "embedded", state: "running", deviceId: "mac", deviceGeneration: 1, ownerUserId: pinned.userId,
        engineBundled: true, bundledEngineSha256: null, appVersion: "1", engineReady: true, brokerReady: true,
        relayReady: true, upgradeApplied: false, errorCode: null, errorMessage: null,
      }}
      onClose={() => {}} onLaunched={() => {}} onConnectExternal={() => {}} />
  );
}
