/**
 * Browser-safe Desktop local-host onboarding bridge contract and helpers.
 * Zero `node:*` imports; strictly guarded by Desktop preload IPC channels.
 */
import type { HostVersions, classifyVersionSkew } from "../company/background-host-model.js";
import type { ProjectProviderBridge } from "../../../../packages/contracts/src/project-providers.ts";
import type { PinnedAccountContext } from "../../../../packages/contracts/src/index.ts";
import {
  computeKeyFingerprints,
  decodeBase64Url,
  resolveControlKeyScope,
  type ControlKeyStore,
  type OwnerControlKeyMetadata,
  type PinnedHostIdentity,
  type RuntimeMode,
} from "../../../../packages/session-client/src/index.ts";
import type {
  McpConnectorView,
  McpToolGrantMode,
} from "../../../../packages/upstream-orchestration/src/index.ts";
import type { DesktopDebugLogSnapshot } from "../../../../packages/contracts/src/index.ts";
import type { DesktopAuthController, DesktopAuthoritativeClaim, DesktopLocalHostingStatus } from "../desktop-bridge.ts";

export interface SeatToolsRow extends SeatToggle {
  readonly wake: boolean | null;
}

export interface SeatToggle {
  readonly principalId: string;
  readonly enabled: boolean;
}

export interface DesktopLocalHostStatusSnapshot {
  readonly installationKey?: OwnerControlKeyMetadata | null;
  readonly hosting?: DesktopLocalHostingStatus;
  readonly mode: "embedded" | "hardened" | "external";
  readonly state: "idle" | "starting" | "running" | "needs_setup" | "stopping" | "stopped" | "error";
  readonly engineBundled: boolean;
  readonly bundledEngineSha256: string | null;
  readonly runningVersions?: HostVersions | null;
  readonly versionSkew?: ReturnType<typeof classifyVersionSkew> | null;
  readonly appVersion: string;
  readonly deviceId: string | null;
  readonly deviceGeneration: number | null;
  readonly ownerUserId: string | null;
  readonly engineReady: boolean;
  readonly brokerReady: boolean;
  readonly relayReady: boolean;
  readonly upgradeApplied: boolean;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
  readonly identityPubEd25519?: string | null;
  readonly identitySasFingerprint?: string | null;
  readonly approvedControlKeyIds?: readonly string[];
  readonly maxRuntimeMode?: RuntimeMode | null;
  readonly enrollmentRevoked?: boolean;
}

export interface ConfigureLocalHostRuntimeLimitResult {
  readonly changed: boolean;
  readonly previousMaxRuntimeMode: RuntimeMode;
  readonly maxRuntimeMode: RuntimeMode;
}

export function isRuntimeModePolicyError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code = (err as { readonly code?: unknown }).code;
  if (code === "runtime_mode_exceeds_policy") return true;
  const message = (err as { readonly message?: unknown }).message;
  return typeof message === "string" && /this host allows up to/i.test(message);
}

export interface DetectedLocalProviderInfo {
  readonly id: string;
  readonly label: string;
  readonly engineProvider: string;
  readonly installed: boolean;
}

export interface LocalHostSetupResult {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly label: string;
  readonly ownerUserId: string;
  readonly identityPubEd25519: string;
  readonly identitySasFingerprint: string;
  readonly secretBoxPubX25519: string;
  readonly secretBoxPubSig: string;
  readonly status: DesktopLocalHostStatusSnapshot;
}

export interface LocalHostPairResult {
  readonly paired: true;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly identityPubEd25519: string;
  readonly identitySasFingerprint: string;
  readonly approvedKeyId: string;
}

export interface LaunchNativeAgentResult {
  readonly operationId: string;
  readonly principalId: string;
  readonly name: string;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly provider: string;
  readonly projectId?: string;
  readonly engineThreadId?: string | null;
  readonly workspaceRoot?: string;
}

export type DesktopOnboardingIpcResult<T> =
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly error: { readonly code: string; readonly message: string } };

export interface LocalProviderModelInfo {
  readonly slug: string;
  readonly name: string;
  readonly isDefault: boolean;
}

export interface LocalProviderSummaryInfo {
  readonly instanceId: string;
  readonly driver: string;
  readonly displayName: string;
  readonly enabled: boolean;
  readonly installed: boolean;
  readonly availability?: "available" | "unavailable";
  readonly checkedAt: string | null;
  readonly version: string | null;
  readonly status: "ready" | "warning" | "error" | "disabled" | "unknown";
  readonly message: string | null;
  readonly hasCustomBinaryPath: boolean;
  readonly auth: {
    readonly status: "authenticated" | "unauthenticated" | "unknown";
    readonly type: string | null;
    readonly canLogout: boolean;
  };
  readonly setup: {
    readonly canAuthenticate: boolean;
    readonly canInstall: boolean;
  };
  readonly models: readonly LocalProviderModelInfo[];
}

export type LocalProviderAuthInteractionInfo =
  | {
      readonly type: "credentials";
      readonly id: string;
      readonly fields: readonly { readonly name: string; readonly label: string; readonly secret: boolean }[];
    }
  | {
      readonly type: "browser";
      readonly id: string;
      readonly url: string | null;
      readonly requiresConsent: boolean;
      readonly acceptsCallback: boolean;
    }
  | {
      readonly type: "deviceCode";
      readonly id: string;
      readonly url: string | null;
      readonly userCode: string;
    }
  | {
      readonly type: "unsupported_terminal";
      readonly id: string;
    };

export interface LocalProviderAuthStateInfo {
  readonly instanceId: string;
  readonly phase: "idle" | "starting" | "waiting" | "verifying" | "succeeded" | "failed" | "cancelled";
  readonly flowId: string | null;
  readonly authorizationUrl: string | null;
  readonly expiresAt: string | null;
  readonly message: string | null;
  readonly methods?: readonly { readonly id: string; readonly type: "agent" | "credentials" }[];
  readonly interaction: LocalProviderAuthInteractionInfo | null;
}

export interface LocalProviderInstallStateInfo {
  readonly instanceId: string;
  readonly phase: "idle" | "downloading" | "extracting" | "verifying" | "installed" | "failed" | "cancelled";
  readonly operationId: string | null;
  readonly version: string | null;
  readonly installedVersion: string | null;
  readonly downloadedBytes: number | null;
  readonly totalBytes: number | null;
  readonly canRemove: boolean;
  readonly message: string | null;
}

export interface DesktopOnboardingBridgeLike extends Partial<ProjectProviderBridge> {
  openExternal?(url: string): Promise<DesktopOnboardingIpcResult<{ readonly opened: boolean }>>;
  getLocalHostStatus(input?: {
    readonly context?: DesktopAuthoritativeClaim;
  }): Promise<DesktopOnboardingIpcResult<DesktopLocalHostStatusSnapshot>>;
  pairStockClient?(input: { context: DesktopAuthoritativeClaim; proof?: string; sas?: string }): Promise<DesktopOnboardingIpcResult<unknown>>;
  configureLocalHostRuntimeLimit?(): Promise<DesktopOnboardingIpcResult<ConfigureLocalHostRuntimeLimitResult>>;
  setLocalPairingMode?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly pairingMode: "account_auto" | "manual_sas";
  }): Promise<DesktopOnboardingIpcResult<DesktopLocalHostingStatus>>;
  stopHostingOnThisMac?(input: {
    readonly context: DesktopAuthoritativeClaim;
  }): Promise<DesktopOnboardingIpcResult<DesktopLocalHostingStatus>>;
  resumeHostingOnThisMac?(input: {
    readonly context: DesktopAuthoritativeClaim;
  }): Promise<DesktopOnboardingIpcResult<DesktopLocalHostingStatus>>;
  getDebugLog?(): Promise<DesktopOnboardingIpcResult<DesktopDebugLogSnapshot>>;
  onLocalHostStatusChanged(listener: (status: DesktopLocalHostStatusSnapshot) => void): () => void;
  onSetupLocalHostRequested?(
    listener: (event: { readonly source: string; readonly requestedAt: string }) => void,
  ): () => void;
  listSeatTools?(input: { context: DesktopAuthoritativeClaim }): Promise<DesktopOnboardingIpcResult<{ rows: readonly SeatToolsRow[] }>>;
  setOwnerWake?(input: SeatToggle & { context: DesktopAuthoritativeClaim }): Promise<DesktopOnboardingIpcResult<{ enabled: boolean }>>;
  setSeatTools?(input: SeatToggle & { context: DesktopAuthoritativeClaim }): Promise<DesktopOnboardingIpcResult<{ enabled: boolean }>>;
  enableLocalProvider?(input: { context: DesktopAuthoritativeClaim; deviceId: string; projectId: string; provider: string }): Promise<DesktopOnboardingIpcResult<{ configured: boolean }>>;
  detectLocalProviders(): Promise<
    DesktopOnboardingIpcResult<{ readonly providers: readonly DetectedLocalProviderInfo[] }>
  >;
  listLocalProviders?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly refresh?: boolean;
    readonly instanceId?: string;
  }): Promise<DesktopOnboardingIpcResult<{ readonly providers: readonly LocalProviderSummaryInfo[] }>>;
  configureLocalProvider?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly instanceId: string;
    readonly enabled: boolean;
    readonly binaryPath?: string | null;
  }): Promise<DesktopOnboardingIpcResult<{ readonly provider: LocalProviderSummaryInfo }>>;
  startLocalProviderAuth?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly instanceId: string;
    readonly methodId?: string;
  }): Promise<DesktopOnboardingIpcResult<{ readonly auth: LocalProviderAuthStateInfo }>>;
  respondLocalProviderAuth?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly instanceId: string;
    readonly flowId: string;
    readonly interactionId: string;
    readonly response:
      | { readonly type: "credentials"; readonly values: Readonly<Record<string, string>> }
      | { readonly type: "browser"; readonly action: "accept" | "decline" };
  }): Promise<DesktopOnboardingIpcResult<{ readonly auth: LocalProviderAuthStateInfo }>>;
  cancelLocalProviderAuth?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly instanceId: string;
    readonly flowId: string;
  }): Promise<DesktopOnboardingIpcResult<{ readonly cancelled: boolean }>>;
  logoutLocalProviderAuth?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly instanceId: string;
  }): Promise<DesktopOnboardingIpcResult<{ readonly provider: LocalProviderSummaryInfo | null }>>;
  startLocalProviderInstall?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly instanceId: string;
  }): Promise<DesktopOnboardingIpcResult<{ readonly install: LocalProviderInstallStateInfo }>>;
  cancelLocalProviderInstall?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly instanceId: string;
    readonly operationId: string;
  }): Promise<DesktopOnboardingIpcResult<{ readonly cancelled: boolean }>>;
  onLocalProviderAuth?(listener: (event: LocalProviderAuthStateInfo) => void): () => void;
  onLocalProviderInstall?(listener: (event: LocalProviderInstallStateInfo) => void): () => void;
  closeLocalProject?(input: { context: DesktopAuthoritativeClaim; deviceId: string; deviceGeneration: number; projectId: string }): Promise<DesktopOnboardingIpcResult<null>>;
  pickLocalProject?(input: { context: DesktopAuthoritativeClaim; deviceId: string; deviceGeneration: number }): Promise<DesktopOnboardingIpcResult<{ projectId: string; workspaceRoot: string } | null>>;
  setupLocalHost(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly label?: string;
    readonly freshIdentity?: true;
  }): Promise<DesktopOnboardingIpcResult<LocalHostSetupResult & { pair: LocalHostPairResult }>>;
  renameLocalHost?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly label: string;
  }): Promise<DesktopOnboardingIpcResult<{ readonly label: string }>>;
  pairLocalHost(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly expectedDeviceId: string;
    readonly expectedDeviceGeneration: number;
    readonly expectedIdentityPubEd25519: string;
    readonly keyId: string;
    readonly publicKeyP256: string;
    readonly label: string;
    readonly clientKind: "web" | "desktop" | "mobile" | "cli";
  }): Promise<DesktopOnboardingIpcResult<LocalHostPairResult>>;
  launchNativeAgent(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly operationId?: string;
    readonly workspaceId: string;
    readonly name: string;
    readonly provider: string;
    readonly cwd?: string;
    readonly model?: string;
    readonly effort?: "low" | "medium" | "high" | "xhigh";
    readonly runtimeMode?: RuntimeMode;
  }): Promise<DesktopOnboardingIpcResult<LaunchNativeAgentResult>>;
  mcpListConnectors?(input: {
    readonly context: DesktopAuthoritativeClaim;
  }): Promise<DesktopOnboardingIpcResult<{ readonly connectors: readonly McpConnectorView[] }>>;
  mcpUpsertRemote?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly connectorId?: string;
    readonly name: string;
    readonly label?: string;
    readonly endpointUrl: string;
    readonly issuer: string;
    readonly resource?: string;
    readonly scopes?: readonly string[];
    readonly presetId?: string;
  }): Promise<DesktopOnboardingIpcResult<{ readonly connector: McpConnectorView }>>;
  mcpUpsertStdio?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly connectorId?: string;
    readonly name: string;
    readonly label?: string;
    readonly executablePath: string;
    readonly executableSha256?: string;
    readonly argv: readonly string[];
    readonly cwd: string;
    readonly env?: Readonly<Record<string, string>>;
  }): Promise<DesktopOnboardingIpcResult<{ readonly connector: McpConnectorView }>>;
  mcpSetEnabled?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly connectorId: string;
    readonly enabled: boolean;
  }): Promise<DesktopOnboardingIpcResult<{ readonly connector: McpConnectorView }>>;
  mcpRemoveConnector?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly connectorId: string;
  }): Promise<DesktopOnboardingIpcResult<{ readonly removed: boolean }>>;
  mcpSetToolGrant?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly connectorId: string;
    readonly toolName: string;
    readonly mode: McpToolGrantMode;
  }): Promise<DesktopOnboardingIpcResult<{ readonly connector: McpConnectorView }>>;
  mcpApproveToolCall?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly connectorId: string;
    readonly toolName: string;
    readonly arguments: Record<string, unknown>;
    readonly ttlMs?: number;
  }): Promise<DesktopOnboardingIpcResult<{ readonly approvalId: string; readonly expiresAtMs: number }>>;
  mcpStartSignIn?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly connectorId: string;
    readonly authorizationEndpoint?: string;
    readonly tokenEndpoint?: string;
    readonly clientId?: string;
    readonly scopes?: readonly string[];
  }): Promise<DesktopOnboardingIpcResult<{
    readonly started: true;
    readonly connectorId: string;
    readonly connectorLabel: string;
    readonly issuer: string;
    readonly resource: string;
    readonly scopes: readonly string[];
    readonly redirectUri: string;
    readonly stateExpiresAtMs: number;
    readonly launchTarget: "system_browser";
  }>>;
  mcpRevokeSignIn?(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly connectorId: string;
  }): Promise<DesktopOnboardingIpcResult<{ readonly revoked: boolean; readonly connector: McpConnectorView | null }>>;
}

export function detectDesktopOnboardingBridge(
  win: unknown = typeof window !== "undefined" ? window : undefined,
): DesktopOnboardingBridgeLike | null {
  if (!win || typeof win !== "object") return null;
  const candidate = (win as Record<string, unknown>).commonswarmDesktop;
  if (!candidate || typeof candidate !== "object") return null;
  const b = candidate as Record<string, unknown>;
  if (
    typeof b.getLocalHostStatus !== "function" ||
    typeof b.onLocalHostStatusChanged !== "function" ||
    typeof b.detectLocalProviders !== "function" ||
    typeof b.setupLocalHost !== "function" ||
    typeof b.pairLocalHost !== "function" ||
    typeof b.launchNativeAgent !== "function"
  ) {
    return null;
  }
  return candidate as DesktopOnboardingBridgeLike;
}

/** Workspace changes are optimistic in the renderer. Wait for main to catch up
 * and retry once under the original account and view. A missed read (undefined)
 * is distinct from a refusal or a superseded view (null). */
export async function readScopedLocalHost(
  bridge: Pick<DesktopOnboardingBridgeLike, "getLocalHostStatus">,
  auth: Pick<DesktopAuthController, "waitForPendingSync"> | undefined,
  pinned: PinnedAccountContext,
  active: () => boolean,
): Promise<DesktopLocalHostStatusSnapshot | null | undefined> {
  const { loginId, workspaceId, viewGeneration } = pinned;
  const current = () => active() && pinned.isCurrent(workspaceId);
  for (let attempt = 0; attempt < 2; attempt++) {
    await auth?.waitForPendingSync();
    if (!current()) return null;
    const result = await bridge.getLocalHostStatus({ context: { loginId, workspaceId, viewGeneration } }).catch(() => null);
    if (!current()) return null;
    if (result?.ok) return result.data;
    if (result && result.error?.code !== "stale_context") return null;
  }
  return undefined;
}

export function selectDefaultInstalledProvider(
  providers: readonly DetectedLocalProviderInfo[],
): string | null {
  const installed = providers.find((p) => p.installed);
  return installed ? installed.engineProvider : null;
}

export function shouldAutoOpenLocalHostOnboarding(
  status: DesktopLocalHostStatusSnapshot | null,
  dismissed: boolean,
): boolean {
  if (dismissed || !status) return false;
  return status.mode === "embedded" && status.engineBundled && status.state === "needs_setup";
}

/**
 * Pins the verified local host Ed25519 identity + attested X25519 secret-box key
 * into `controlKeyStore` after main-process direct local pairing succeeds.
 */
export async function pinVerifiedLocalHostIdentity(params: {
  readonly apiUrl: string;
  readonly pinned: PinnedAccountContext;
  readonly controlKeyStore: ControlKeyStore;
  readonly setup: LocalHostSetupResult;
  readonly pair: LocalHostPairResult;
}): Promise<PinnedHostIdentity> {
  if (!params.pinned.isCurrent()) {
    throw new Error("Account changed during setup.");
  }
  if (
    params.pair.deviceId.toLowerCase() !== params.setup.deviceId.toLowerCase() ||
    params.pair.deviceGeneration !== params.setup.deviceGeneration ||
    params.pair.identityPubEd25519 !== params.setup.identityPubEd25519
  ) {
    throw new Error("Paired host identity does not match local host setup.");
  }
  const ed25519Bytes = decodeBase64Url(params.setup.identityPubEd25519);
  if (!ed25519Bytes || ed25519Bytes.byteLength !== 32) {
    throw new Error("Invalid local host Ed25519 public key.");
  }
  const { fingerprintSha256, sasFingerprint } = await computeKeyFingerprints(ed25519Bytes);
  if (
    params.setup.identitySasFingerprint !== sasFingerprint ||
    params.pair.identitySasFingerprint !== sasFingerprint
  ) {
    throw new Error("Local host SAS fingerprint does not match byte-derived Ed25519 key.");
  }
  if (!params.pinned.isCurrent()) {
    throw new Error("Account changed during setup.");
  }
  const identity: PinnedHostIdentity = Object.freeze({
    deviceId: params.setup.deviceId.toLowerCase(),
    deviceGeneration: params.setup.deviceGeneration,
    identityPubEd25519: params.setup.identityPubEd25519,
    identityFingerprintSha256: fingerprintSha256,
    identitySasFingerprint: sasFingerprint,
    pinnedAt: new Date().toISOString(),
    secretBoxPubX25519: params.setup.secretBoxPubX25519,
    secretBoxPubSig: params.setup.secretBoxPubSig,
  });
  const scope = resolveControlKeyScope(params.apiUrl, params.pinned.userId);
  await params.controlKeyStore.putPinnedHost(scope, identity);
  return identity;
}


export function supportsProjectProviders(bridge: DesktopOnboardingBridgeLike | null): bridge is DesktopOnboardingBridgeLike & ProjectProviderBridge {
  return Boolean(bridge && typeof bridge.openProjectProviders === "function" && typeof bridge.closeProjectProviders === "function"
    && typeof bridge.setProjectProvider === "function" && typeof bridge.onProjectProviders === "function");
}

/** A failed worker on an existing, owned installation needs a retry, never a new pairing. */
export function localHostStartFailure(status: DesktopLocalHostStatusSnapshot): string | null {
  const host = status.hosting;
  if (status.mode !== "embedded" || status.state !== "error" || status.enrollmentRevoked ||
      host?.hostProfile !== "embedded" || host.state !== "stopped" || !host.ownedByThisAccount) return null;
  return status.errorCode === "embedded_bridge_start_failed"
    ? "This Mac couldn't start its relay connection."
    : "This Mac couldn't start hosting agents.";
}

export function localHostDiagnostic(status: DesktopLocalHostStatusSnapshot): string | null {
  if (status.hosting) {
    switch (status.hosting.state) {
      case "running":
        return status.mode === "embedded" && status.hosting.ownedByThisAccount && !status.installationKey
          ? "Connect this installation to use the local host."
          : null;
      case "stopped_by_owner":
        return "Hosting is stopped on this Mac.";
      case "stopped":
        if (status.state === "starting") return "Starting this Mac…";
        return localHostStartFailure(status) ?? "Waiting for cloud confirmation before starting.";
      case "revoked":
        return "This Mac was removed from your account.";
      case "foreign_owner":
        return "This Mac's host belongs to another account.";
      case "ambiguous_state":
        return "Local host state could not be verified.";
      case "uninitialized":
        return status.mode === "embedded" ? "Set up this Mac to run local agents." : null;
    }
  }
  if (status.mode !== "embedded") return null;
  switch (status.state) {
    case "starting": return "The local host is starting.";
    case "stopping": return "The local host is stopping.";
    case "needs_setup": return "Set up this Mac to run local agents.";
    case "idle":
    case "stopped": return "The local host is stopped.";
    case "error": return status.errorMessage || "The local host could not start.";
    case "running": return status.installationKey ? null : "Pair this installation to use the local host.";
  }
}

export function localProjectActions(
  bridge: DesktopOnboardingBridgeLike | null,
  pinned: PinnedAccountContext | null,
  device?: { deviceId: string; deviceGeneration: number },
) {
  if (!device || !pinned?.workspaceId || !bridge?.pickLocalProject) return undefined;
  const target = {
    context: { loginId: pinned.loginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration },
    deviceId: device.deviceId, deviceGeneration: device.deviceGeneration,
  };
  const checked = async <T>(send: () => Promise<DesktopOnboardingIpcResult<T>>) => {
    if (!pinned.isCurrent()) throw new Error("Workspace changed.");
    const result = await send();
    if (!pinned.isCurrent()) throw new Error("Workspace changed.");
    if (!result.ok) throw new Error(result.error.message);
    return result.data;
  };
  return {
    deviceId: device.deviceId,
    pick: () => checked(() => bridge.pickLocalProject!(target)),
    close: bridge.closeLocalProject
      ? (projectId: string) => checked(() => bridge.closeLocalProject!({ ...target, projectId }))
      : undefined,
  };
}
