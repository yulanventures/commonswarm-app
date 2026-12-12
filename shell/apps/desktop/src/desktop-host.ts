import {
  isAdmittedHostScopedStockBinding, isHostScopedStockBinding, sameStockBinding, stockRecord, type StockBinding,
} from "../../../packages/contracts/src/stock-scope.js";
import type { HostBroker } from "../../../../src/host/broker/broker.js";
/**
 * Main-process authoritative DesktopHost for CommonSwarm Desktop (Milestone A2).
 *
 * Owns ALL credentials, OAuth flows, account/workspace authority, and cloud transport
 * exclusively inside the Electron main process:
 * - Credentials encrypted via `EncryptedDesktopCredentialStore` (Electron `safeStorage`;
 *   fails closed on unavailable or `basic_text` backends).
 * - Every IPC invocation passes `assertTrustedIpcSender` (top-level `mainFrame` + exact
 *   trusted origin), strict payload schema validation, and authoritative
 *   `(loginId, workspaceId, viewGeneration)` comparison before touching network/state.
 * - Responses and errors pass through `stripSecretsFromIpcResponse` / `sanitizeIpcError`
 *   so refresh tokens, access tokens, and JWTs NEVER cross renderer IPC.
 * - Sign-out and sign-out-all wipe credential slots, stop active loopback listeners,
 *   disconnect transport, and clear the Electron HTTP/storage cache partition.
 */
import { DesktopHostDrain } from "./host-drain.js";
import { DesktopChannelWake } from "./channel-wake.js";
import { ChannelWakeMcp } from "./channel-wake-mcp.js";
import { cloudTarget } from "../../../../src/cloud/config.js";
import type { BrokerProviderUsageSnapshot } from "../../../../src/host/engine-adapter/provider-usage-types.js";
import type { ProjectProviderEvent } from "../../../packages/contracts/src/project-providers.ts";
import { assertDesktopProviderEnrollment, authorizeDesktopProviderProject } from "../../../../src/host/broker/desktop-provider-access.js";
import { BrokerIpcClient } from "../../../../src/host/broker/ipc.js";
import { setProjectProviderOverride } from "../../../../src/host/engine-adapter/project-provider-config.js";
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { realpathSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import type { ProviderMcpIssuancePipeConfig } from "../../../../src/host/engine-adapter/embedded-launcher.js";
import { validateLocalOwnerManagementHttpRequest } from "../../../../src/host/provider-mcp/transport.js";
import {
  HostMcpGatewayService,
  type DestinationPolicy,
  type McpConnectorConfig,
  type McpManagementActor,
  type McpScopeBinding,
  type PinnedHttpsTransportFn,
  type ScopedProviderSession,
} from "../../../../src/host/mcp-gateway/index.js";
import type {
  McpConnectorView,
  McpToolGrantMode,
} from "../../../packages/upstream-orchestration/src/index.ts";
import { openLocalProject, readLocalEngineProjects, readLocalEngineShell, type EngineProject } from "../../../../src/host/engine-adapter/local-project.js";
import { enableLocalProjectProvider, type LocalProviderSettingsSnapshot } from "../../../../src/host/engine-adapter/local-provider-settings.js";
import type { EngineTransport } from "../../../../src/host/engine-adapter/client.js";
import { stockEngineLeaseSignal } from "../../../../src/host/broker/stock-engine-lease.js";
import { effectiveWorkspaceRoots, hostPolicyAllowedAcpAgents, readPrivateBrokerJsonSync, resolveAllowedWorkspacePath, validateHostPolicy } from "../../../../src/host/broker/policy.js";
import {
  readHostEnrollmentFile,
  readHostIdentityFile,
  resolveHostStatePaths,
} from "../../../../src/host/cli/state.js";
import type { BrokerOwnerStatusResult } from "../../../../src/host/cli/owner-ipc.js";
import { inspectDesktopProjectFolder, readDesktopProjectFolder, rememberDesktopProjectFolder } from "../../../../src/host/broker/desktop-project-folders.js";
import { InstallationControlKeys } from "./installation-control-key.js";
import {
  ALLOWED_DIAGNOSTIC_COMMAND_KINDS,
  ALLOWED_DIAGNOSTIC_READ_RESOURCES,
  ALLOWED_DIAGNOSTIC_STOCK_METHODS,
  CHAT_ATTACHMENT_MAX_BYTES,
  DiagnosticLogBuffer,
  SIGN_IN_ATTEMPT_TTL_MS,
  formatDiagnosticLogText,
  resolveSafeStorageUrl,
  validatePublicShellConfig,
  type DesktopDebugLogSnapshot,
  type DiagnosticCategory,
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type ExclusiveLockPort,
  type GoTrueAuthPort,
  type KeyValueStoragePort,
  type PinnedAccountContext,
  type PublicShellConfig,
  type ShellAccountRecord,
  type ShellSignOutResult,
  type SubscriptionHandle,
  type ValidatePublicShellConfigOptions,
  type WorkspaceSignalEvent,
} from "../../../packages/contracts/src/index.ts";
import {
  CloudTransportAdapter,
  CloudTransportError,
  DirectGoTrueAuth,
  SupabaseMemberRealtimeClient,
  normalizeRealtimeReason,
  type RealtimeChannelPort,
  type RealtimeReasonCode,
  type RealtimeWebSocketConstructor,
} from "../../../packages/cloud-transport/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  createInProcessLockPort,
} from "../../../packages/runtime/src/index.ts";
import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_CUSTOM_CALLBACK_URL,
  DESKTOP_IPC_CHANNELS,
  type DesktopIpcChannel,
} from "./constants.ts";
import {
  readStockBindingSnapshotTimestamp,
  recordStockBindingSnapshotTimestamp,
} from "./stock-bridge-pool.ts";
import {
  DesktopIpcSecurityError,
  assertAuthoritativeState,
  assertPinnedContextCurrent,
  assertStrictPayloadObject,
  assertTrustedIpcSender,
  parseAuthoritativeClaim,
  parseBeginOAuthPayload,
  parseCommandPayload,
  parseCompleteManualCallbackPayload,
  parseDownloadStoragePayload,
  parseHostGetStatusPayload,
  parseHostSetPairingModePayload,
  parseLocalOwnerActionPayload,
  parseHostLaunchNativeAgentPayload,
  parseHostPairLocalPayload,
  parseHostRenameLocalPayload,
  parseHostSetupLocalPayload,
  parseReadPayload,
  parseRealtimeSubscribePayload,
  parseRealtimeUnsubscribePayload,
  parseSessionClosePayload,
  parseSessionOpenPayload,
  parseSessionSendPayload,
  parseUploadStoragePayload,
  sanitizeIpcError,
  stripSecretsFromIpcResponse,
  type DesktopAuthoritativeClaim,
  type IpcEventLike,
  type IpcFrameLike,
  type SanitizedIpcError,
} from "./ipc-guard.ts";
import {
  resolvePreferredCallbackMode,
  startEphemeralLoopbackCallbackServer,
  validateExternalAuthorizeUrl,
  type EphemeralLoopbackHandle,
} from "./oauth-loopback.ts";
import {
  DesktopPrefsStore,
  EncryptedDesktopCredentialStore,
  type DesktopUiPrefs,
  type ElectronSafeStoragePort,
} from "./credential-vault.ts";
import {
  DesktopLocalVaultV2StorageAdapter,
  type DesktopAppKeyHandlePort,
} from "./vault-v2.ts";
import {
  DesktopPreviewManager,
  type DesktopPreviewManagerOptions,
  type PreviewBounds,
  type PreviewDnsResolver,
} from "./upstream-shims/preview/Manager.ts";
import { LOCAL_VAULT_V2_SCHEMAS } from "../../../../src/host/broker/local-vault-v2.js";
import {
  DesktopSessionTransportManager,
  type DesktopRemoteWebSocketFactory,
  type DesktopSessionEvent,
  type DesktopSessionOpenRequest,
} from "./session-transport.ts";
import {
  DESKTOP_MAIN_AUTH_SENTINEL,
  MAX_FIRST_AUTH_FRAME_BYTES,
} from "../../../packages/session-client/src/types.ts";
import { deriveHostIdentityFingerprints } from "../../../../src/host/cli/fingerprints.js";
import { isRuntimeMode, minRuntimeMode, type RuntimeMode } from "../../../../src/host/engine-adapter/types.js";
import type {
  DesktopLocalHostMode,
  DesktopLocalHostStatus,
  DesktopLocalHostingState,
  DesktopLocalHostingStatus,
  EmbeddedHostSupervisor,
} from "./embedded-host.ts";
import {
  AUTO_ENROLL_AUTHORITY_TTL_MS,
  classifyLocalInstall,
  discardAutoEnrollJournal,
  InstallationBusyError,
  confirmHostActiveWithCloud,
  hostDirectoryConfirmation,
  runAutoEnroll,
  takeNewlyAdmittedAccountDevices,
  withInstallationLock,
  type AutoEnrollOutcome,
} from "./auto-enroll.ts";
import {
  clearHostingChoiceForFreshIdentity,
  clearStoppedByOwnerChoice,
  hasColdStartClearance,
  hostingBlockFor,
  recordHostRevocation,
  retryPendingHostRevocation,
  writeHostingChoice,
} from "./hosting-choice.ts";
import { readAccountControlKeyCacheSync } from "../../../../src/host/broker/control-key-authority.js";
import {
  callAuthenticatedOwnerSocket,
  closePooledOwnerSocket,
  invalidateDetectedLocalProvidersCache,
  type BrokerOwnerIpcPort,
  type ConfigureEmbeddedRuntimeLimitOptions,
  type ConfigureEmbeddedRuntimeLimitResult,
  type ConfirmLocalHostActionFn,
  type DetectedLocalProvider,
  configureEmbeddedRuntimeLimit,
  defaultBrokerOwnerIpcPort,
  detectInstalledLocalProviders,
  launchNativeLocalAgent,
  pairLocalHostControlKey,
  isDeviceRevokedError,
  readDefaultComputerName,
  renameEmbeddedLocalHost,
  resolveDistinctHostLabel,
  setupEmbeddedLocalHost,
  syncGenericEmbeddedHostLabelIfNeeded,
} from "./local-host-onboarding.ts";
import {
  DesktopLocalProviderAuthManager,
} from "./local-provider-auth.ts";
import { createStockProviderSetupPort } from "./stock-provider-setup-port.js";
import { createStockOwnerRpcPort } from "./stock-owner-rpc-port.js";
import { createStockPeerLinkPort } from "./stock-peer-link-port.js";
import type {
  StockOwnerRpcPort, StockPeerLinkPort, StockProviderSetupPort,
} from "../../../../src/host/broker/stock-engine-bridge.js";
import { stockOwnerRpcAdmits } from "../../../../src/host/broker/stock-provider-setup.js";
import type {
  LocalProviderAuthState,
  LocalProviderInstallState,
} from "../../../../src/host/engine-adapter/local-provider-auth.js";
import { isAllowedExternalUrl } from "./window-security.ts";
import {
  DESKTOP_DOWNLOAD_PAGE_URL,
  DESKTOP_GITHUB_RELEASES_WEB_URL,
  DesktopAutoUpdaterController,
  isAllowedDesktopUpdateUrl,
  normalizeDesktopVersion,
  readBundledEngineSummary,
  type DesktopAppInfo,
  type DesktopCliReleaseInfo,
  type DesktopUpdateCheckResult,
  type ElectronAutoUpdaterPort,
} from "./desktop-updates.ts";
import type { DesktopUpdateActionResult, DesktopUpdateState } from "./desktop-updates.ts";

declare const __COSWARM_VERSION__: string;

export interface DesktopAuthStateSnapshot {
  readonly accounts: readonly ShellAccountRecord[];
  readonly activeAccount: ShellAccountRecord | null;
  readonly activeWorkspaceId: string | null;
  readonly viewGeneration: number;
}

export interface DesktopSignOutIpcData extends DesktopAuthStateSnapshot {
  readonly signOutResult: ShellSignOutResult;
}

export interface DesktopSignOutAllIpcData extends DesktopAuthStateSnapshot {
  readonly signOutAllResult: {
    readonly allSignOutGen: number;
    readonly clearedLoginIds: readonly string[];
  };
}

export type DesktopIpcResult<T = unknown> =
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly error: SanitizedIpcError };

export type DesktopRealtimeEvent =
  | {
      readonly subscriptionId: string;
      readonly loginId: string;
      readonly workspaceId: string;
      readonly viewGeneration: number;
      readonly kind: "subscribed";
    }
  | {
      readonly subscriptionId: string;
      readonly loginId: string;
      readonly workspaceId: string;
      readonly viewGeneration: number;
      readonly kind: "signal";
      readonly event: WorkspaceSignalEvent;
    }
  | {
      readonly subscriptionId: string;
      readonly loginId: string;
      readonly workspaceId: string;
      readonly viewGeneration: number;
      readonly kind: "disconnect";
      readonly reason: RealtimeReasonCode;
    }
  | {
      readonly subscriptionId: string;
      readonly loginId: string;
      readonly workspaceId: string;
      readonly viewGeneration: number;
      readonly kind: "auth_expired";
      readonly reason: RealtimeReasonCode;
    }
  | {
      readonly subscriptionId: "*";
      readonly loginId: string;
      readonly workspaceId: string;
      readonly viewGeneration: number;
      readonly kind: "system_resume";
      readonly reason: "system_resume";
    };

function sanitizeRealtimeReason(
  raw: unknown,
  fallback: RealtimeReasonCode = "realtime_disconnect",
): RealtimeReasonCode {
  return normalizeRealtimeReason(raw, fallback);
}

function parseOptionalPreviewBounds(raw: unknown): PreviewBounds | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new DesktopIpcSecurityError("invalid_payload", "Preview bounds must be an object.");
  }
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (key !== "x" && key !== "y" && key !== "width" && key !== "height") {
      throw new DesktopIpcSecurityError("unknown_field", `Unexpected field in preview bounds: ${key}.`);
    }
  }
  const x = obj.x;
  const y = obj.y;
  const width = obj.width;
  const height = obj.height;
  if (
    typeof x !== "number" ||
    typeof y !== "number" ||
    typeof width !== "number" ||
    typeof height !== "number" ||
    !Number.isFinite(x) ||
    !Number.isFinite(y) ||
    !Number.isFinite(width) ||
    !Number.isFinite(height) ||
    x < 0 ||
    y < 0 ||
    width < 0 ||
    height < 0 ||
    width > 8192 ||
    height > 8192
  ) {
    throw new DesktopIpcSecurityError("invalid_payload", "Preview bounds values must be valid finite dimensions.");
  }
  return { x: Math.floor(x), y: Math.floor(y), width: Math.floor(width), height: Math.floor(height) };
}

export interface DesktopHostVaultV2Options {
  readonly enabled: boolean;
  readonly appKeyHandle?: DesktopAppKeyHandlePort | null;
  readonly provisionedUnlockKey?: Uint8Array | null;
  readonly provisionedHandleId?: string;
  readonly vaultId?: string;
  readonly fileName?: string;
  readonly installationKeyFileName?: string;
  readonly migrateLegacyV1?: boolean;
}

export interface DesktopHostVaultV2Status {
  readonly enabled: boolean;
  readonly locked: boolean;
  readonly migratedCredentialsFromV1: boolean;
  readonly migratedInstallationKeysFromV1: boolean;
  readonly activeKeyVersion: string | null;
}

export interface DesktopHostOptions {
  readonly config: { apiUrl?: unknown; anonKey?: unknown; mcpOrigin?: unknown };
  readonly configOptions?: ValidatePublicShellConfigOptions;
  readonly safeStorage: ElectronSafeStoragePort;
  readonly vaultV2?: DesktopHostVaultV2Options;
  readonly dataDir: string;
  readonly platform?: NodeJS.Platform;
  readonly arch?: string;
  readonly appVersion?: string;
  readonly engineDir?: string | null;
  readonly checkUpdatesFn?: () => Promise<DesktopUpdateCheckResult>;
  readonly updateFetchFn?: typeof fetch;
  readonly trustedOrigins?: readonly string[];
  readonly claimedHttpsCallbackUrl?: string | null;
  readonly allowLoopbackCallback?: boolean;
  readonly getMainFrame: () => IpcFrameLike | null;
  readonly openExternal: (url: string) => Promise<void> | void;
  readonly clearCachePartition?: () => Promise<void> | void;
  readonly onStateChanged?: (snapshot: DesktopAuthStateSnapshot) => void;
  readonly onProjectProviders?: (event: ProjectProviderEvent) => void;
  readonly onLocalProviderAuth?: (event: LocalProviderAuthState) => void;
  readonly onLocalProviderInstall?: (event: LocalProviderInstallState) => void;
  readonly onRealtimeEvent?: (event: DesktopRealtimeEvent) => void;
  readonly onSessionEvent?: (event: DesktopSessionEvent) => void;
  readonly onLocalHostStatusChanged?: (status: DesktopLocalHostStatus) => void;
  readonly localBrokerSocketPath?: string | null;
  readonly localBrokerTrustedUid?: number | null;
  readonly embeddedHost?: EmbeddedHostSupervisor | null;
  readonly autoStartEmbeddedHost?: boolean;
  /**
   * Shows the one fixed notice that a new device on the owner's account reached this Mac's host.
   * Takes no text: nothing about the device, account or host can be put into it.
   */
  readonly notifyNewAccountDevice?: () => void;
  readonly newAccountDevicePollMs?: number;
  readonly onboardingBrokerIpc?: BrokerOwnerIpcPort;
  readonly detectLocalProvidersFn?: () => readonly DetectedLocalProvider[];
  readonly pickProjectDirectory?: () => Promise<string | null>;
  readonly confirmLocalHostAction?: ConfirmLocalHostActionFn;
  readonly chooseLocalHostRuntimeLimit?: (current: RuntimeMode) => Promise<RuntimeMode | undefined>;
  readonly updateEmbeddedRuntimeLimitPolicy?: ConfigureEmbeddedRuntimeLimitOptions["updatePolicy"];
  readonly remoteSessionWebSocketFactory?: DesktopRemoteWebSocketFactory;
  readonly relayAuthFetchFn?: typeof fetch;
  readonly relayAuthTimeoutMs?: number;
  readonly useBearerAuthHeaderOnUpgrade?: boolean;
  readonly allowInsecureLoopbackRelayForTests?: boolean;
  readonly goTrue?: GoTrueAuthPort;
  readonly transport?: EnvironmentTransportPort;
  readonly realtime?: RealtimeChannelPort;
  readonly realtimeWebSocketCtor?: RealtimeWebSocketConstructor;
  readonly locks?: ExclusiveLockPort;
  readonly now?: () => number;
  readonly mcpGatewayAllowedWorkspaceRoots?: readonly string[];
  readonly mcpGatewayDestinationPolicy?: DestinationPolicy;
  readonly mcpGatewayTransport?: PinnedHttpsTransportFn;
  readonly mcpGatewaySandboxBinaryOverride?: string;
  readonly previewDnsResolver?: PreviewDnsResolver | null;
  readonly createPreviewGuestView?: DesktopPreviewManagerOptions["createGuestView"];
  readonly isPackaged?: boolean;
  readonly runningUnderArm64Translation?: boolean;
  readonly disableAutoUpdate?: boolean;
  readonly autoUpdater?: ElectronAutoUpdaterPort | null;
  readonly prepareForUpdateInstall?: () => Promise<void>;
  readonly onUpdateStateChanged?: (state: DesktopUpdateState) => void;
  readonly updateStartupDelayMs?: number;
  readonly updatePollIntervalMs?: number;
  readonly allowTestUpdateDownloadUrl?: (url: string) => boolean;
}

const DESKTOP_STORAGE_GRANT_PREFIX = "/storage/v1/desktop-grant/";
const HOST_LABEL_SYNC_INTERVAL_MS = 5 * 60 * 1000;
const MAX_DESKTOP_STORAGE_GRANTS = 512;
const DEFAULT_DOWNLOAD_GRANT_TTL_SEC = 600;
const MIN_DOWNLOAD_GRANT_TTL_SEC = 60;
const MAX_DOWNLOAD_GRANT_TTL_SEC = 3600;
const DEFAULT_UPLOAD_GRANT_TTL_SEC = 7200;
const MAX_RELAY_AUTH_RESPONSE_BYTES = 16_384;
const DEFAULT_RELAY_AUTH_TIMEOUT_MS = 15_000;
const STOCK_BINDING_CLOUD_CACHE_TTL_MS = 2_000;
const STOCK_SETTINGS_READ_CACHE_TTL_MS = 2_000;
const LOCAL_HOST_STATUS_CACHE_TTL_MS = 3_000;
const LOCAL_ENGINE_LAUNCH_META_TTL_MS = 15_000;
const POOLED_OWNER_ENGINE_IDLE_MS = 15_000;
const MAX_INLINE_DOWNLOAD_B64_CHARS = Math.ceil(CHAT_ATTACHMENT_MAX_BYTES / 3) * 4;

/**
 * Reads a `relay-auth` response body under a single end-to-end deadline and strict byte cap,
 * initiating non-blocking stream cancellation on timeout or byte overrun so a stalled cancel
 * promise can never wedge session-open or reauth capacity. Fails closed if no readable stream
 * body is present (never buffers unboundedly via `response.text()`).
 */
async function readBoundedRelayAuthResponseText(
  response: Response,
  maxBytes: number,
  signal: AbortSignal,
): Promise<string> {
  const cancelBodyDetached = () => {
    try {
      void response.body?.cancel().catch(() => {});
    } catch {
      // Ignore synchronous stream-lock cancel errors.
    }
  };

  const declaredLength = response.headers?.get("content-length");
  if (declaredLength !== null && declaredLength !== undefined && /^\d+$/.test(declaredLength.trim())) {
    const parsedLen = Number(declaredLength.trim());
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      cancelBodyDetached();
      throw new DesktopIpcSecurityError(
        "relay_auth_response_too_large",
        "relay-auth response exceeded maximum size.",
        502,
      );
    }
  }

  if (!response.body || typeof response.body.getReader !== "function") {
    throw new DesktopIpcSecurityError(
      "relay_auth_unreadable_body",
      "relay-auth response did not provide a readable stream.",
      502,
    );
  }

  const reader = response.body.getReader();
  const cancelReaderDetached = () => {
    try {
      void reader.cancel().catch(() => {});
    } catch {
      // Ignore synchronous reader cancel errors.
    }
  };

  let aborted = signal.aborted;
  let rejectOnAbort: ((err: Error) => void) | null = null;
  const abortPromise = new Promise<never>((_resolve, reject) => {
    rejectOnAbort = reject;
  });
  // Prevent unhandled rejection if abort fires after the final read settles.
  abortPromise.catch(() => {});
  const onAbort = () => {
    aborted = true;
    cancelReaderDetached();
    rejectOnAbort?.(
      new DesktopIpcSecurityError("relay_auth_timeout", "relay-auth request timed out or was cancelled.", 504),
    );
  };
  if (aborted) {
    cancelReaderDetached();
    throw new DesktopIpcSecurityError("relay_auth_timeout", "relay-auth request timed out or was cancelled.", 504);
  }
  signal.addEventListener("abort", onAbort, { once: true });
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const result = await Promise.race([reader.read(), abortPromise]);
      if (aborted || signal.aborted) {
        cancelReaderDetached();
        throw new DesktopIpcSecurityError(
          "relay_auth_timeout",
          "relay-auth request timed out or was cancelled.",
          504,
        );
      }
      if (result.done) break;
      const value = result.value;
      if (value && value.byteLength > 0) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          cancelReaderDetached();
          throw new DesktopIpcSecurityError(
            "relay_auth_response_too_large",
            "relay-auth response exceeded maximum size.",
            502,
          );
        }
        chunks.push(value);
      }
    }
    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(combined);
  } finally {
    signal.removeEventListener("abort", onAbort);
    try {
      reader.releaseLock();
    } catch {
      // Ignore if reader is already closed/cancelled.
    }
  }
}
const STORAGE_GRANT_COMMAND_KINDS = new Set([
  "file_download_url",
  "file_version_create",
  "attachment_stage_create",
]);

interface DesktopStorageGrant {
  readonly kind: "download" | "upload";
  readonly loginId: string;
  readonly workspaceId: string;
  readonly realPath: string;
  readonly expiresAtMs: number;
}

/** The installed host identity's public tuple as one comparable key, or null when unreadable. */
function installedHostTupleKey(stateDir: string): string | null {
  try {
    const identity = readHostIdentityFile(resolveHostStatePaths(stateDir));
    if (!identity) return null;
    return JSON.stringify([
      identity.deviceId.toLowerCase(), identity.deviceGeneration, identity.identityPubEd25519,
      identity.secretBoxPubX25519, identity.secretBoxPubSig,
    ]);
  } catch {
    return null;
  }
}

export class DesktopHost {
  readonly config: PublicShellConfig;
  readonly trustedOrigins: ReadonlySet<string>;
  readonly accounts: ShellAccountManager;
  readonly connection: ShellConnectionManager;
  private readonly transport: EnvironmentTransportPort;
  private readonly onRealtimeEvent: ((event: DesktopRealtimeEvent) => void) | null;
  private realtimeSubEpoch = 0;
  private realtimeSubscribeAbort: AbortController | null = null;
  private lastRealtimeScopeKey = "";
  private activeRealtime: {
    readonly subscriptionId: string;
    readonly epoch: number;
    readonly pinned: PinnedAccountContext;
    readonly workspaceId: string;
    readonly handle: SubscriptionHandle;
  } | null = null;
  private destroyed = false;
  readonly sessionTransport: DesktopSessionTransportManager;
  readonly embeddedHost: EmbeddedHostSupervisor | null;
  private readonly localProviderAuth: DesktopLocalProviderAuthManager;
  /** Provider setup for the stock bridge: the local owner gate around `localProviderAuth`. */
  readonly stockProviderSetup: StockProviderSetupPort;
  /** Owner settings writes for the stock bridge (trackers, source control, MCP, ACP), on owner sessions. */
  readonly stockOwnerRpc: StockOwnerRpcPort;
  /** Peer link management for the stock bridge, on the owner's own engine session. */
  readonly stockPeerLinks: StockPeerLinkPort;
  readonly credentials: KeyValueStoragePort & { wipeAll(): void };
  readonly prefs: DesktopPrefsStore;
  readonly mcpGateway: HostMcpGatewayService;
  readonly previewPanel: DesktopPreviewManager;
  private readonly credentialsVaultV2: DesktopLocalVaultV2StorageAdapter | null;
  private readonly installationKeysVaultV2: DesktopLocalVaultV2StorageAdapter | null;

  private readonly autoStartEmbeddedHost: boolean;
  private readonly onboardingBrokerIpc: BrokerOwnerIpcPort | undefined;
  private readonly detectLocalProvidersFn: () => readonly DetectedLocalProvider[];
  private readonly installationKeys: InstallationControlKeys;
  private readonly pickProjectDirectory: DesktopHostOptions["pickProjectDirectory"];
  private readonly confirmLocalHostAction: ConfirmLocalHostActionFn;
  private stockPairing: { readonly context: PinnedAccountContext; readonly token: string } | undefined;
  private readonly chooseLocalHostRuntimeLimit: ((current: RuntimeMode) => Promise<RuntimeMode | undefined>) | null;
  private readonly updateEmbeddedRuntimeLimitPolicy: ConfigureEmbeddedRuntimeLimitOptions["updatePolicy"] | undefined;
  private readonly onLocalHostStatusChanged: ((status: DesktopLocalHostStatus) => void) | null;
  private activeConfigureRuntimeLimit: {
    readonly loginId: string;
    readonly userId: string;
    readonly viewGeneration: number;
    readonly socketPath: string;
    readonly ownerAuthToken: string;
    readonly promise: Promise<ConfigureEmbeddedRuntimeLimitResult>;
  } | null = null;
  private readonly getMainFrame: () => IpcFrameLike | null;
  private readonly openExternal: (url: string) => Promise<void> | void;
  private readonly clearCachePartition: (() => Promise<void> | void) | null;
  private readonly onStateChanged: ((snapshot: DesktopAuthStateSnapshot) => void) | null;
  private readonly claimedHttpsCallbackUrl: string | null;
  private readonly allowLoopbackCallback: boolean;
  private readonly appVersion: string;
  private readonly platform: NodeJS.Platform;
  private readonly arch: string;
  private readonly engineDir: string | null;
  readonly updater: DesktopAutoUpdaterController;
  readonly drain: DesktopHostDrain;
  readonly debugLog: DiagnosticLogBuffer;
  private activeLoopback: {
    readonly handle: EphemeralLoopbackHandle;
    attemptId: string | null;
  } | null = null;
  private activeMcpOAuthLoopback: {
    readonly handle: EphemeralLoopbackHandle;
    readonly connectorId: string;
  } | null = null;
  private providerMcpIssuanceBridge: {
    readonly endpoint: string;
    readonly authToken: string;
    readonly close: () => Promise<void>;
  } | null = null;
  private readonly authorizedThreadBindings = new Map<
    string,
    {
      readonly ownerUserId: string;
      readonly deviceId: string;
      readonly deviceGeneration: number;
      readonly workspaceId: string;
      readonly bindingId?: string;
      readonly bindingEpoch?: number;
    }
  >();
  private readonly nowMs: () => number;
  private lastStockDenial: { readonly key: string; readonly at: number } | undefined;
  private stockBindingCloudCacheGeneration = 0;
  private stockBindingCloudRequestSeq = 0;
  private readonly stockBindingCloudPublishedHighWater = new Map<string, number>();
  private stockBindingCloudCache: {
    readonly key: string;
    readonly generation: number;
    readonly publishedSeq: number;
    readonly cachedAtMs: number;
    readonly members: readonly unknown[];
    readonly agents: readonly unknown[];
    readonly bindings: readonly unknown[];
    readonly refreshedMissingBindings: Set<string>;
  } | null = null;
  private stockBindingCloudInFlight: {
    readonly key: string;
    readonly generation: number;
    readonly stop: AbortController;
    readonly promise: Promise<{
      readonly members: readonly unknown[];
      readonly agents: readonly unknown[];
      readonly bindings: readonly unknown[];
      readonly generation: number;
      readonly publishedSeq: number;
      readonly cachedAtMs: number;
    } | null>;
  } | null = null;
  private readonly stockHostMembersPublishedHighWater = new Map<string, number>();
  private stockHostMembersCache: {
    readonly key: string;
    readonly generation: number;
    readonly publishedSeq: number;
    readonly cachedAtMs: number;
    readonly members: readonly unknown[];
  } | null = null;
  private stockHostMembersInFlight: {
    readonly key: string;
    readonly generation: number;
    readonly stop: AbortController;
    readonly promise: Promise<{
      readonly members: readonly unknown[];
      readonly generation: number;
      readonly publishedSeq: number;
      readonly cachedAtMs: number;
    } | null>;
  } | null = null;
  /** Read-only (`write === false`) stock settings authority cache & single-flight map. */
  private stockSettingsCacheGeneration = 0;
  private readonly stockSettingsReadCache = new Map<
    string,
    {
      readonly generation: number;
      readonly access: Awaited<ReturnType<HostBroker["authorizeStockSettings"]>>;
      readonly cachedAtMs: number;
    }
  >();
  private readonly stockSettingsReadInFlight = new Map<
    string,
    {
      readonly generation: number;
      readonly stop: AbortController;
      readonly promise: Promise<Awaited<ReturnType<HostBroker["authorizeStockSettings"]>>>;
      waiters: number;
    }
  >();
  /** Short-TTL (<=3s) fenced cache for authorized local host status reads. */
  private localHostStatusCacheGeneration = 0;
  private readonly localHostStatusCache = new Map<
    string,
    {
      readonly generation: number;
      readonly status: DesktopLocalHostStatus;
      readonly fetchedAtMs: number;
    }
  >();
  private readonly localHostStatusInFlight = new Map<
    string,
    {
      readonly generation: number;
      readonly promise: Promise<DesktopLocalHostStatus>;
    }
  >();
  /** Origins whose Edge command function returned 400 / invalid_request for `create_and_bind_agent_thread`. */
  private readonly atomicCreateAndBindUnsupportedOrigins = new Set<string>();
  /** Boot-fenced reusable owner engine transports keyed by `(ownerAuthToken, leaseGeneration, scopes)`. */
  private readonly pooledOwnerEngineSessions = new Map<
    string,
    {
      readonly key: string;
      readonly transport: EngineTransport;
      readonly close: () => Promise<void>;
      readonly abortCleanup: (() => void) | null;
      idleTimer: ReturnType<typeof setTimeout> | null;
      queue: Promise<unknown>;
      closed: boolean;
    }
  >();
  /** Boot-fenced read-only cache of opened local projects, enabled project providers, and default models. */
  private localEngineLaunchMetaGeneration = 0;
  private localEngineLaunchMetaCache: {
    readonly generation: number;
    readonly bootKey: string;
    readonly fetchedAtMs: number;
    readonly projectsByRoot: Map<string, EngineProject>;
    readonly enabledProjectProviders: Set<string>;
    readonly defaultModelsByProvider: Map<string, string>;
  } | null = null;
  private localEngineLaunchWarmInFlight: {
    readonly generation: number;
    readonly bootKey: string;
    readonly promise: Promise<void>;
  } | null = null;
  private lastObservedEmbeddedOwnerToken: string | null = null;
  private readonly relayAuthFetchFn: typeof fetch;
  private readonly relayAuthTimeoutMs: number;
  private readonly storageGrants = new Map<string, DesktopStorageGrant>();
  /** Last label and removal check per login and device; repeats after `HOST_LABEL_SYNC_INTERVAL_MS`. */
  private readonly genericHostLabelSyncAttemptedFor = new Map<string, number>();
  /** Set only from an explicit server `device_revoked` answer for this Mac, scoped to one login. */
  private localEnrollmentRevoked: { readonly loginId: string; readonly deviceId: string } | null = null;
  /**
   * Record of a completed interactive primary sign-in in this app. Only `handleNativeOAuthCallback`
   * writes it. Restore, token refresh, navigation and renderer IPC have no path to it.
   */
  private hostEnrollAuthority: { readonly loginId: string; readonly userId: string; readonly mintedAtMs: number } | null = null;
  private hostAutomationActive = false;
  private hostAutomationRerun = false;
  private hostAutomationDone: Promise<void> = Promise.resolve();
  private readonly notifyNewAccountDevice: (() => void) | null;
  private newAccountDeviceTimer: ReturnType<typeof setInterval> | null = null;
  /** One pending retry of host automation after the cloud could not be asked about this host. */
  private hostAutomationRetryTimer: ReturnType<typeof setTimeout> | null = null;
  private hostAutomationRetryCount = 0;
  /** The installed identity last asked about after the cloud did not vouch for the running one. */
  private unconfirmedHostTuple: string | null = null;
  private readonly mcpSessionId: string;
  private providerSession?: {
    id: string; abort: AbortController; deviceId: string; deviceGeneration: number;
    projectId: string; keyId: string | null; root: string | null; pinned: PinnedAccountContext;
  };
  private readonly onProjectProviders: DesktopHostOptions["onProjectProviders"];
  private readonly channelWake?: DesktopChannelWake;
  private readonly channelWakeMcp?: ChannelWakeMcp;
  private readonly unsubAccounts: () => void;
  private readonly unsubEmbeddedHostStatus: (() => void) | null = null;

  constructor(options: DesktopHostOptions) {
    this.config = validatePublicShellConfig(options.config, options.configOptions);
    this.trustedOrigins = new Set(options.trustedOrigins ?? [DESKTOP_APP_ORIGIN]);
    this.nowMs = options.now ?? (() => Date.now());
    this.relayAuthFetchFn = options.relayAuthFetchFn ?? globalThis.fetch.bind(globalThis);
    this.relayAuthTimeoutMs =
      typeof options.relayAuthTimeoutMs === "number" &&
      Number.isFinite(options.relayAuthTimeoutMs) &&
      options.relayAuthTimeoutMs >= 50
        ? Math.floor(options.relayAuthTimeoutMs)
        : DEFAULT_RELAY_AUTH_TIMEOUT_MS;
    this.onProjectProviders = options.onProjectProviders;
    this.getMainFrame = options.getMainFrame;
    this.openExternal = options.openExternal;
    this.clearCachePartition = options.clearCachePartition ?? null;
    this.onStateChanged = options.onStateChanged ?? null;
    this.onRealtimeEvent = options.onRealtimeEvent ?? null;
    this.claimedHttpsCallbackUrl = options.claimedHttpsCallbackUrl ?? null;
    this.allowLoopbackCallback = options.allowLoopbackCallback ?? true;
    this.embeddedHost = options.embeddedHost ?? null;
    this.localProviderAuth = new DesktopLocalProviderAuthManager({
      getHost: () => this.embeddedHost,
      onAuthEvent: (event) => options.onLocalProviderAuth?.(event),
      onInstallEvent: (event) => options.onLocalProviderInstall?.(event),
      ...(options.now ? { now: options.now } : {}),
    });
    this.stockProviderSetup = createStockProviderSetupPort({
      manager: this.localProviderAuth,
      authorizeSettings: (pinned, scope, write, signal) => this.authorizeStockSettings(pinned, scope, write, signal),
    });
    this.stockOwnerRpc = createStockOwnerRpcPort({
      openTransport: (scopes) => {
        const host = this.embeddedHost;
        if (!host || typeof host.openLocalOwnerEngineTransport !== "function") {
          return Promise.reject(new Error("Local engine is unavailable."));
        }
        return host.openLocalOwnerEngineTransport(scopes);
      },
      authorizeSettings: async (pinned, scope, write, signal) => ({
        token: this.embeddedHost?.getOwnerAuthToken() ?? null,
        access: await this.authorizeStockSettings(pinned, scope, write, signal),
      }),
      admits: (input, admitted) => stockOwnerRpcAdmits(input, admitted.access),
      assertLive: (pinned, scope, admitted) => this.assertStockOwnerSettingsLive(pinned, scope, admitted.access, admitted.token),
    });
    this.stockPeerLinks = createStockPeerLinkPort({
      openTransport: (scopes) => {
        const host = this.embeddedHost;
        if (!host || typeof host.openLocalOwnerEngineTransport !== "function") {
          return Promise.reject(new Error("Local engine is unavailable."));
        }
        return host.openLocalOwnerEngineTransport(scopes);
      },
      authorizeSettings: async (pinned, scope, write, signal) => ({
        token: this.embeddedHost?.getOwnerAuthToken() ?? null,
        access: await this.authorizeStockSettings(pinned, scope, write, signal),
      }),
      assertLive: (pinned, scope, admitted) => this.assertStockPeerLinksLive(pinned, scope, admitted.access, admitted.token),
    });
    this.platform = options.platform ?? process.platform;
    this.arch = options.arch?.trim() || process.arch;
    this.engineDir = options.engineDir ?? null;
    this.appVersion = normalizeDesktopVersion(
      options.appVersion ??
        this.embeddedHost?.appVersion ??
        (typeof __COSWARM_VERSION__ === "string" ? __COSWARM_VERSION__ : "0.0.0"),
    );
    this.debugLog = new DiagnosticLogBuffer({
      source: "main",
      capacity: 100,
      ...(options.now ? { nowIso: () => new Date(options.now!()).toISOString() } : {}),
    });
    this.drain = new DesktopHostDrain(this.embeddedHost);
    this.updater = new DesktopAutoUpdaterController({
      drain: this.drain,
      currentVersion: this.appVersion,
      platform: this.platform,
      arch: this.arch,
      isPackaged: options.isPackaged === true,
      runningUnderArm64Translation: options.runningUnderArm64Translation === true,
      dataDir: options.dataDir,
      disableAutoUpdate: options.disableAutoUpdate === true,
      autoUpdater: options.autoUpdater ?? null,
      ...(options.updateFetchFn ? { fetchFn: options.updateFetchFn } : {}),
      ...(options.checkUpdatesFn ? { checkUpdatesFn: options.checkUpdatesFn } : {}),
      prepareForInstall:
        options.prepareForUpdateInstall ??
        (async () => {
          await this.destroy({ forUpdateInstall: true });
        }),
      onStateChanged: (state) => {
        if (state.status === "error" || state.errorContext !== null) {
          this.debugLog.record({
            level: "error",
            category: "updater",
            action: "updater:state",
            code: state.errorContext ?? "update_error",
          });
        }
        options.onUpdateStateChanged?.(state);
      },
      ...(options.updateStartupDelayMs !== undefined ? { startupDelayMs: options.updateStartupDelayMs } : {}),
      ...(options.updatePollIntervalMs !== undefined ? { pollIntervalMs: options.updatePollIntervalMs } : {}),
      ...(options.allowTestUpdateDownloadUrl ? { allowTestDownloadUrl: options.allowTestUpdateDownloadUrl } : {}),
    });
    this.autoStartEmbeddedHost = options.autoStartEmbeddedHost ?? true;
    this.notifyNewAccountDevice = options.notifyNewAccountDevice ?? null;
    this.onboardingBrokerIpc = options.onboardingBrokerIpc;
    this.detectLocalProvidersFn = options.detectLocalProvidersFn ?? (() => detectInstalledLocalProviders());
    // Fail closed if no main-process confirmation dialog is wired.
    this.pickProjectDirectory = options.pickProjectDirectory;
    this.confirmLocalHostAction = options.confirmLocalHostAction ?? (async () => false);
    this.chooseLocalHostRuntimeLimit = options.chooseLocalHostRuntimeLimit ?? null;
    this.updateEmbeddedRuntimeLimitPolicy = options.updateEmbeddedRuntimeLimitPolicy;
    this.onLocalHostStatusChanged = options.onLocalHostStatusChanged ?? null;
    this.previewPanel = new DesktopPreviewManager({
      dnsResolver: options.previewDnsResolver,
      createGuestView: options.createPreviewGuestView,
      nowMs: options.now,
    });
    // Opt-in PQC Slice D 256-bit local vault v2 for both credentials and installation keys.
    // Remains strictly locked until `initializeVaultV2()` unlocks/migrates with an approved
    // non-synced app key handle or separately provisioned 256-bit high-entropy unlock key.
    if (options.vaultV2?.enabled) {
      this.credentialsVaultV2 = new DesktopLocalVaultV2StorageAdapter({
        dataDir: options.dataDir,
        vaultId: options.vaultV2.vaultId ?? "commonswarm-desktop-credentials-v2",
        schema: LOCAL_VAULT_V2_SCHEMAS.credentials,
        fileName: options.vaultV2.fileName ?? "credentials.vault.v2.json",
        legacyFileName: "credentials.vault.json",
        appKeyHandle: options.vaultV2.appKeyHandle,
        provisionedUnlockKey: options.vaultV2.provisionedUnlockKey,
        provisionedHandleId: options.vaultV2.provisionedHandleId,
        legacySafeStorage: options.safeStorage,
        platform: options.platform,
        migrateLegacyV1: options.vaultV2.migrateLegacyV1,
      });
      this.installationKeysVaultV2 = new DesktopLocalVaultV2StorageAdapter({
        dataDir: options.dataDir,
        vaultId: `${options.vaultV2.vaultId ?? "commonswarm-desktop-credentials-v2"}:installation`,
        schema: LOCAL_VAULT_V2_SCHEMAS.controlKey,
        fileName: options.vaultV2.installationKeyFileName ?? "installation-control.vault.v2.json",
        legacyFileName: "installation-control.vault.json",
        appKeyHandle: options.vaultV2.appKeyHandle,
        provisionedUnlockKey: options.vaultV2.provisionedUnlockKey,
        provisionedHandleId: options.vaultV2.provisionedHandleId,
        legacySafeStorage: options.safeStorage,
        platform: options.platform,
        migrateLegacyV1: options.vaultV2.migrateLegacyV1,
      });
      this.credentials = this.credentialsVaultV2;
      this.installationKeys = new InstallationControlKeys(this.installationKeysVaultV2, this.config.apiUrl);
    } else {
      this.credentialsVaultV2 = null;
      this.installationKeysVaultV2 = null;
      // Fails closed immediately if safeStorage is unavailable or weak (e.g. Linux basic_text).
      this.credentials = new EncryptedDesktopCredentialStore({
        safeStorage: options.safeStorage,
        dataDir: options.dataDir,
        platform: options.platform,
      });
      this.installationKeys = new InstallationControlKeys(new EncryptedDesktopCredentialStore({
        safeStorage: options.safeStorage,
        dataDir: options.dataDir,
        platform: options.platform,
        fileName: "installation-control.vault.json",
      }), this.config.apiUrl);
    }
    this.prefs = new DesktopPrefsStore(options.dataDir);
    this.mcpSessionId = `desktop_mcp_${randomUUID().replaceAll("-", "")}`;

    const mcpMasterStore = new EncryptedDesktopCredentialStore({
      safeStorage: options.safeStorage,
      dataDir: options.dataDir,
      platform: options.platform,
      fileName: "mcp-gateway-master.vault.json",
    });
    const storedMasterB64 = mcpMasterStore.getItem("mcp_gateway_master_key_v1");
    let mcpMasterKey: Buffer;
    if (storedMasterB64) {
      const decoded = Buffer.from(storedMasterB64, "base64url");
      if (decoded.byteLength !== 32) {
        mcpMasterKey = randomBytes(32);
        mcpMasterStore.setItem("mcp_gateway_master_key_v1", mcpMasterKey.toString("base64url"));
      } else {
        mcpMasterKey = decoded;
      }
    } else {
      mcpMasterKey = randomBytes(32);
      mcpMasterStore.setItem("mcp_gateway_master_key_v1", mcpMasterKey.toString("base64url"));
    }

    this.mcpGateway = new HostMcpGatewayService({
      stateDir: join(options.dataDir, "mcp-gateway"),
      vaultMasterKey: mcpMasterKey,
      // Default strictly to NO roots (never options.dataDir); derive approved roots from
      // current host-owner workspace policy and explicitly exclude all private state dirs.
      allowedWorkspaceRoots: options.mcpGatewayAllowedWorkspaceRoots
        ? [...options.mcpGatewayAllowedWorkspaceRoots]
        : [],
      allowedWorkspaceRootsResolver: () => this.resolveApprovedMcpWorkspaceRoots(),
      excludedPrivateRoots: [
        options.dataDir,
        join(options.dataDir, "mcp-gateway"),
        ...(this.embeddedHost?.stateDir ? [this.embeddedHost.stateDir] : []),
      ],
      verifyLiveProviderSessionAuthority: (session) => this.verifyLiveProviderMcpSessionAuthority(session),
      ...(options.mcpGatewayDestinationPolicy ? { destinationPolicy: options.mcpGatewayDestinationPolicy } : {}),
      ...(options.mcpGatewayTransport ? { transport: options.mcpGatewayTransport } : {}),
      ...(options.now ? { nowMs: options.now } : {}),
      platform: this.platform,
      ...(options.mcpGatewaySandboxBinaryOverride ? { sandboxBinaryOverride: options.mcpGatewaySandboxBinaryOverride } : {}),
    });

    const staticCallbacks: string[] = [DESKTOP_CUSTOM_CALLBACK_URL];
    if (this.claimedHttpsCallbackUrl) {
      staticCallbacks.push(this.claimedHttpsCallbackUrl);
    }

    const goTrue =
      options.goTrue ??
      new DirectGoTrueAuth({
        config: this.config,
        configOptions: options.configOptions,
      });

    this.accounts = new ShellAccountManager({
      config: this.config,
      configOptions: options.configOptions,
      goTrue,
      storage: this.credentials,
      locks: options.locks ?? createInProcessLockPort(),
      registeredCallbackUrls: staticCallbacks,
      now: options.now,
    });

    let defaultRealtime: RealtimeChannelPort | undefined = options.realtime;
    if (!defaultRealtime && !options.transport) {
      const wsCtor =
        options.realtimeWebSocketCtor ??
        (typeof globalThis.WebSocket === "function"
          ? (globalThis.WebSocket as unknown as RealtimeWebSocketConstructor)
          : undefined);
      if (wsCtor) {
        try {
          defaultRealtime = new SupabaseMemberRealtimeClient({
            apiUrl: this.config.apiUrl,
            anonKey: this.config.anonKey,
            ...(options.now ? { now: options.now } : {}),
            webSocketCtor: wsCtor,
          });
        } catch {
          defaultRealtime = undefined;
        }
      }
    }

    const transport =
      options.transport ??
      new CloudTransportAdapter({
        config: this.config,
        configOptions: options.configOptions,
        getAccessToken: (pinned, signal) => this.accounts.getValidAccessToken(pinned, { signal }),
        ...(defaultRealtime ? { realtime: defaultRealtime } : {}),
      });
    this.transport = transport;
    this.connection = new ShellConnectionManager({ transport });
    this.sessionTransport = new DesktopSessionTransportManager({
      config: this.config,
      allowInsecureLoopbackForTests:
        options.allowInsecureLoopbackRelayForTests ?? Boolean(options.configOptions?.allowLoopbackHttp),
      localBrokerSocketPath: options.localBrokerSocketPath,
      ...(this.embeddedHost && options.localBrokerSocketPath === undefined
        ? {
            installationKeys: this.installationKeys,
            getEmbeddedOwnerToken: (owner, device, generation) => {
              const status = this.embeddedHost?.getStatus();
              return status?.ownerUserId === owner && status.deviceId === device && status.deviceGeneration === generation
                ? this.embeddedHost?.getOwnerAuthToken() ?? null : null;
            },
            localBrokerSocketPathResolver: () => this.embeddedHost?.getVerifiedOwnerSocketPath() ?? null,
          }
        : {}),
      localBrokerTrustedUid: options.localBrokerTrustedUid,
      remoteWebSocketFactory: options.remoteSessionWebSocketFactory,
      enableRelayE2eeV2: true,
      mintRelayTicket: (pinned, request, signal) => this.mintRelayTicketInMain(pinned, request, signal),
      useBearerAuthHeaderOnUpgrade: options.useBearerAuthHeaderOnUpgrade,
      onSessionEvent: (event) => {
        if (event.kind === "error") {
          this.debugLog.record({
            level: "error",
            category: "relay",
            action: "session:error",
            code: "session_error",
          });
        } else if (event.kind === "close" && event.code !== 1000) {
          this.debugLog.record({
            level: "warn",
            category: "relay",
            action: "session:close",
            code: typeof event.code === "number" ? `ws_${event.code}` : "session_closed",
          });
        }
        options.onSessionEvent?.(event);
      },
      nowMs: options.now,
    });
    if (this.embeddedHost?.getWakeStateDir) {
      this.channelWake = new DesktopChannelWake(this.embeddedHost, this.accounts, this.connection,
        cloudTarget(this.config.apiUrl, this.config.anonKey), this.confirmLocalHostAction);
      this.channelWakeMcp = new ChannelWakeMcp(this.channelWake, this.embeddedHost,
        owner => this.accounts.getAccounts().find(row => row.userId === owner)?.loginId);
    }
    this.unsubAccounts = this.accounts.onChange(() => {
      const nextRealtimeScope = this.currentRealtimeScopeKey();
      if (nextRealtimeScope !== this.lastRealtimeScopeKey) {
        this.lastRealtimeScopeKey = nextRealtimeScope;
        this.teardownActiveRealtime();
      }
      this.invalidateStockBindingAuthorityCache();
      this.channelWake?.refreshInBackground();
      this.closeProviderSession();
      void this.localProviderAuth.reset();
      this.detachDepartedAccount();
      this.scheduleHostAutomation();
      void this.fenceMcpGatewayOnContextChange().catch(() => {});
      this.onStateChanged?.(this.getAuthStateSnapshot());
    });
    if (this.embeddedHost && typeof this.embeddedHost.setProviderMcpIssuer === "function") {
      this.embeddedHost.setProviderMcpIssuer(() => this.ensureProviderMcpIssuanceBridge());
    }
    if (this.embeddedHost && typeof this.embeddedHost.addStatusListener === "function") {
      this.lastObservedEmbeddedOwnerToken =
        typeof this.embeddedHost.getOwnerAuthToken === "function" ? this.embeddedHost.getOwnerAuthToken() : null;
      this.unsubEmbeddedHostStatus = this.embeddedHost.addStatusListener((status) => {
        const liveToken =
          this.embeddedHost && typeof this.embeddedHost.getOwnerAuthToken === "function"
            ? this.embeddedHost.getOwnerAuthToken()
            : null;
        const tokenChanged = liveToken !== this.lastObservedEmbeddedOwnerToken;
        this.lastObservedEmbeddedOwnerToken = liveToken;
        this.invalidateStockBindingAuthorityCache();
        if (status?.state !== "running" || tokenChanged) {
          closePooledOwnerSocket();
          invalidateDetectedLocalProvidersCache();
        }
        this.channelWake?.refreshInBackground();
        if (status?.state === "error") {
          this.debugLog.record({
            level: "error",
            category: "host",
            action: "embedded_host:error",
            code: status.errorCode ?? "host_error",
          });
        }
        void this.fenceMcpGatewayOnContextChange().catch(() => {});
        this.reportNewAccountDevices();
        // A start was refused or the running identity changed, for example after a key rotation.
        // Ask the cloud about the installed identity now instead of leaving
        // the host down until the next launch. Automation that gets no confirmation starts
        // nothing, so this cannot repeat itself.
        if (status?.state === "stopped" && status.errorCode === "revocation_unconfirmed") {
          this.unconfirmedHostTuple = installedHostTupleKey(this.embeddedHost!.stateDir);
          this.scheduleHostAutomation();
        }
      });
    }
    if (this.embeddedHost) {
      const host = this.embeddedHost;
      // The host can outlive its owner's sign-in. Another account's directory says nothing about it.
      host.setRunningHostConfirmation?.(async (identity) => {
        const pinned = this.accounts.pinContext();
        if (!pinned || pinned.userId.toLowerCase() !== identity.ownerUserId) return "unavailable";
        const directory = await this.connection.read(pinned, { resource: "my_host_devices" }, AbortSignal.timeout(10_000));
        if (this.destroyed || !pinned.isCurrent() || !Array.isArray(directory.devices)) return "unavailable";
        return hostDirectoryConfirmation(directory.devices, identity, identity.ownerUserId);
      });
      this.newAccountDeviceTimer = setInterval(
        () => {
          void host.recheckRunningIdentity?.().catch(() => undefined);
          this.retryUnconfirmedHostOnIdentityChange(host);
          this.reportNewAccountDevices();
        },
        Math.max(1_000, options.newAccountDevicePollMs ?? 15_000),
      );
      this.newAccountDeviceTimer.unref?.();
    }
  }

  /** Authority and pending owner work never outlive the account they were created for. */
  private detachDepartedAccount(): void {
    const active = this.accounts.getActiveAccount();
    if (this.hostEnrollAuthority && active?.loginId !== this.hostEnrollAuthority.loginId) {
      this.hostEnrollAuthority = null;
    }
    if (this.stockPairing && !this.stockPairing.context.isCurrent()) {
      this.stockPairing = undefined;
    }
    if (this.localEnrollmentRevoked && active?.loginId !== this.localEnrollmentRevoked.loginId) {
      this.localEnrollmentRevoked = null;
    }
  }

  private hasHostEnrollAuthority(loginId: string, userId: string): boolean {
    const authority = this.hostEnrollAuthority;
    if (!authority || authority.loginId !== loginId || authority.userId.toLowerCase() !== userId.toLowerCase()) {
      return false;
    }
    const age = this.nowMs() - authority.mintedAtMs;
    if (age < 0 || age > AUTO_ENROLL_AUTHORITY_TTL_MS) {
      this.hostEnrollAuthority = null;
      return false;
    }
    return true;
  }

  private currentHostMode(): DesktopLocalHostMode | null {
    const host = this.embeddedHost;
    if (!host) return null;
    return typeof host.resolveCurrentMode === "function" ? host.resolveCurrentMode() : host.getStatus().mode;
  }

  /**
   * A key rotation lists its new generation in the cloud before it rewrites this disk, so the
   * check after an unconfirmed stop can see only the old tuple. Ask once more, through the normal
   * clearance path, each time the installed identity changes. Never twice for the same tuple.
   */
  private retryUnconfirmedHostOnIdentityChange(host: EmbeddedHostSupervisor): void {
    const status = host.getStatus();
    if (status.state !== "stopped" || status.errorCode !== "revocation_unconfirmed") {
      this.unconfirmedHostTuple = null;
      return;
    }
    const tuple = installedHostTupleKey(host.stateDir);
    if (!tuple || tuple === this.unconfirmedHostTuple) return;
    this.unconfirmedHostTuple = tuple;
    this.scheduleHostAutomation();
  }

  /**
   * Bring this Mac's host in line with the signed-in account: start a host that account already
   * owns, or enroll a clean install when a completed interactive sign-in permits it. One run at a
   * time; a change that arrives during a run causes exactly one more.
   */
  private scheduleHostAutomation(): void {
    if (!this.embeddedHost || !this.autoStartEmbeddedHost) return;
    if (this.hostAutomationActive) {
      this.hostAutomationRerun = true;
      return;
    }
    this.hostAutomationActive = true;
    this.hostAutomationDone = (async () => {
      try {
        do {
          this.hostAutomationRerun = false;
          await this.runHostAutomationOnce().catch(() => undefined);
        } while (this.hostAutomationRerun);
      } finally {
        this.hostAutomationActive = false;
      }
    })();
  }

  /** Resolves when no host automation run is in flight. For shutdown and tests. */
  async whenHostAutomationIdle(): Promise<void> {
    while (this.hostAutomationActive) await this.hostAutomationDone;
  }

  private async runHostAutomationOnce(): Promise<AutoEnrollOutcome | null> {
    const host = this.embeddedHost;
    const pinned = this.accounts.pinContext();
    const mode = this.currentHostMode();
    if (!host || !pinned || mode !== "embedded") return null;
    // Cheap read first, so the common no-op cases never take the installation lock. The real
    // decision is made again under the lock.
    retryPendingHostRevocation(host.stateDir);
    const glance = classifyLocalInstall(host.stateDir);
    const userId = pinned.userId.toLowerCase();
    if (glance.block.blocked || glance.state.kind === "ambiguous") return null;
    if (glance.state.kind === "fresh" && !this.hasHostEnrollAuthority(pinned.loginId, pinned.userId)) return null;
    if (glance.state.kind !== "fresh" && glance.state.ownerUserId !== userId) return null;
    if (glance.state.kind === "returning" && !glance.state.staleJournal && host.getStatus().state === "running") {
      return null;
    }
    const brokerIpc = this.onboardingBrokerIpc ?? defaultBrokerOwnerIpcPort;
    const outcome = await runAutoEnroll({
      stateDir: host.stateDir,
      mode,
      appVersion: this.appVersion,
      apiUrl: this.config.apiUrl,
      defaultRelayUrl: host.defaultRelayUrl ?? null,
      userId: pinned.userId,
      isCurrent: () => pinned.isCurrent(),
      hasAuthority: () => pinned.isCurrent() && this.hasHostEnrollAuthority(pinned.loginId, pinned.userId),
      transport: {
        command: (input) => this.connection.command(pinned, input),
        read: (input) => this.connection.read(pinned, input),
      },
      host,
      getBrokerStatus: (socketPath) => brokerIpc.getStatus(socketPath),
      resolveLabel: () => resolveDistinctHostLabel({
        existingLabel: undefined,
        existingLabelSource: null,
        computerName: readDefaultComputerName(),
      }),
      nowMs: this.nowMs,
    });
    if (outcome.kind === "enrolled" || (outcome.kind === "skipped" && outcome.reason === "sign_in_required")) {
      // Spent, or the server no longer accepts this sign-in as fresh.
      if (this.hostEnrollAuthority?.loginId === pinned.loginId) this.hostEnrollAuthority = null;
    }
    // A host on disk does not start before the cloud confirmed it in this process. When the
    // cloud could not be reached for that question, ask again later instead of waiting for the
    // next account change. Only for a host that is already enrolled: an enrollment that is still
    // pending is never sent again by a timer.
    if (glance.state.kind === "returning" && outcome.kind === "skipped" && outcome.reason === "cloud_unavailable") {
      if (!this.hostAutomationRetryTimer) {
        const delayMs = Math.min(300_000, 5_000 * 2 ** Math.min(this.hostAutomationRetryCount, 6));
        this.hostAutomationRetryCount += 1;
        this.hostAutomationRetryTimer = setTimeout(() => {
          this.hostAutomationRetryTimer = null;
          this.scheduleHostAutomation();
        }, delayMs);
        this.hostAutomationRetryTimer.unref?.();
      }
    } else {
      this.hostAutomationRetryCount = 0;
    }
    if (outcome.kind !== "skipped") {
      this.debugLog.record({ level: "info", category: "host", action: `auto_host:${outcome.kind}`, code: outcome.started ? "started" : "not_started" });
    }
    this.onLocalHostStatusChanged?.(this.getLocalHostStatus());
    return outcome;
  }

  private isLocalOwnerHostMode(
    host: Pick<EmbeddedHostSupervisor, "isLocalOwnerAttached"> | null | undefined,
    mode: DesktopLocalHostStatus["mode"],
  ): boolean {
    if (!host) return false;
    if (mode === "embedded") return true;
    return mode === "external" && host.isLocalOwnerAttached?.() === true;
  }

  private effectiveLocalHostStateDir(
    host: Pick<EmbeddedHostSupervisor, "stateDir" | "getEffectiveStateDir">,
  ): string {
    return host.getEffectiveStateDir?.() ?? host.stateDir;
  }

  /** One fixed notice per new account trusted key the running embedded host has taken in. */
  private reportNewAccountDevices(): void {
    const host = this.embeddedHost;
    if (!host || !this.notifyNewAccountDevice) return;
    try {
      const status = host.getStatus();
      if (!this.isLocalOwnerHostMode(host, status.mode) || status.state !== "running" || !status.deviceId) return;
      const stateDir = this.effectiveLocalHostStateDir(host);
      const admitted = readAccountControlKeyCacheSync(stateDir, new Date(this.nowMs()).toISOString())
        .map((material) => material.key_id);
      if (takeNewlyAdmittedAccountDevices(stateDir, status.deviceId, admitted) > 0) {
        this.notifyNewAccountDevice();
      }
    } catch {
      // A notice that cannot be recorded is not shown; it is tried again on the next pass.
    }
  }

  private closePooledOwnerEngineSessionEntry(entry: {
    readonly key: string;
    readonly close: () => Promise<void>;
    readonly abortCleanup: (() => void) | null;
    idleTimer: ReturnType<typeof setTimeout> | null;
    closed: boolean;
  }): void {
    if (this.pooledOwnerEngineSessions.get(entry.key) === entry) {
      this.pooledOwnerEngineSessions.delete(entry.key);
    }
    if (entry.idleTimer) {
      clearTimeout(entry.idleTimer);
      entry.idleTimer = null;
    }
    entry.abortCleanup?.();
    if (entry.closed) return;
    entry.closed = true;
    void entry.close().catch(() => {});
  }

  private closePooledOwnerEngineSessions(): void {
    const entries = [...this.pooledOwnerEngineSessions.values()];
    this.pooledOwnerEngineSessions.clear();
    for (const entry of entries) {
      this.closePooledOwnerEngineSessionEntry(entry);
    }
  }

  private invalidateStockSettingsReadCache(): void {
    this.stockSettingsCacheGeneration += 1;
    this.stockSettingsReadCache.clear();
    const flights = [...this.stockSettingsReadInFlight.values()];
    this.stockSettingsReadInFlight.clear();
    for (const flight of flights) {
      flight.stop.abort();
    }
  }

  private invalidateLocalHostStatusCache(): void {
    this.localHostStatusCacheGeneration += 1;
    this.localHostStatusCache.clear();
    this.localHostStatusInFlight.clear();
  }

  private invalidateLocalEngineLaunchMetaCache(): void {
    this.localEngineLaunchMetaGeneration += 1;
    this.localEngineLaunchMetaCache = null;
    this.localEngineLaunchWarmInFlight = null;
  }

  private async withPooledOwnerEngineTransport<T>(
    host: EmbeddedHostSupervisor,
    scopes: readonly ("orchestration:read" | "orchestration:operate" | "settings:write" | "providers:manage")[],
    action: (transport: EngineTransport) => Promise<T>,
  ): Promise<T> {
    if (typeof host.openLocalOwnerEngineTransport !== "function") {
      return host.withOwnerEngineTransport(scopes, action);
    }
    const ownerAuth = host.getOwnerAuthToken();
    const lease = typeof host.getStockEngineLease === "function" ? host.getStockEngineLease() : null;
    if (!ownerAuth) {
      return host.withOwnerEngineTransport(scopes, action);
    }
    if (lease && stockEngineLeaseSignal(lease).aborted) {
      this.closePooledOwnerEngineSessions();
      throw new DesktopIpcSecurityError("local_host_unavailable", "Local engine restarted. Try again.");
    }
    const scopeKey = [...new Set(scopes)].sort().join(",");
    const leaseGeneration = lease
      ? `${lease.generation}:${lease.port}:${lease.engineEnvironmentId ?? ""}`
      : "no-lease";
    const bootPrefix = `${ownerAuth}\0${leaseGeneration}\0`;
    const key = `${bootPrefix}${scopeKey}`;

    // Synchronously close and evict any pooled sessions from a different owner token or lease generation.
    for (const [existingKey, existing] of [...this.pooledOwnerEngineSessions.entries()]) {
      if (!existingKey.startsWith(bootPrefix)) {
        this.closePooledOwnerEngineSessionEntry(existing);
      }
    }

    let entry = this.pooledOwnerEngineSessions.get(key);
    if (!entry || entry.closed) {
      const opened = await host.openLocalOwnerEngineTransport(scopes);
      const liveLease = typeof host.getStockEngineLease === "function" ? host.getStockEngineLease() : null;
      const liveLeaseGeneration = liveLease
        ? `${liveLease.generation}:${liveLease.port}:${liveLease.engineEnvironmentId ?? ""}`
        : "no-lease";
      if (
        host.getOwnerAuthToken() !== ownerAuth ||
        liveLeaseGeneration !== leaseGeneration ||
        (lease && stockEngineLeaseSignal(lease).aborted) ||
        (liveLease && stockEngineLeaseSignal(liveLease).aborted)
      ) {
        await opened.close().catch(() => {});
        throw new DesktopIpcSecurityError("local_host_unavailable", "Local host restarted. Try again.");
      }
      const created: {
        readonly key: string;
        readonly transport: EngineTransport;
        readonly close: () => Promise<void>;
        abortCleanup: (() => void) | null;
        idleTimer: ReturnType<typeof setTimeout> | null;
        queue: Promise<unknown>;
        closed: boolean;
      } = {
        key,
        transport: opened.transport,
        close: opened.close,
        abortCleanup: null,
        idleTimer: null,
        queue: Promise.resolve(),
        closed: false,
      };
      if (lease) {
        const leaseSignal = stockEngineLeaseSignal(lease);
        const onLeaseAbort = () => {
          this.closePooledOwnerEngineSessionEntry(created);
        };
        leaseSignal.addEventListener("abort", onLeaseAbort, { once: true });
        created.abortCleanup = () => leaseSignal.removeEventListener("abort", onLeaseAbort);
      }
      entry = created;
      this.pooledOwnerEngineSessions.set(key, entry);
    }

    const activeEntry = entry;
    const run = async (): Promise<T> => {
      if (activeEntry.idleTimer) {
        clearTimeout(activeEntry.idleTimer);
        activeEntry.idleTimer = null;
      }
      const liveLease = typeof host.getStockEngineLease === "function" ? host.getStockEngineLease() : null;
      const liveLeaseGeneration = liveLease
        ? `${liveLease.generation}:${liveLease.port}:${liveLease.engineEnvironmentId ?? ""}`
        : "no-lease";
      if (
        activeEntry.closed ||
        host.getOwnerAuthToken() !== ownerAuth ||
        liveLeaseGeneration !== leaseGeneration ||
        (lease && stockEngineLeaseSignal(lease).aborted)
      ) {
        this.closePooledOwnerEngineSessionEntry(activeEntry);
        throw new DesktopIpcSecurityError("local_host_unavailable", "Local host restarted. Try again.");
      }
      try {
        const result = await action(activeEntry.transport);
        if (!activeEntry.closed && this.pooledOwnerEngineSessions.get(key) === activeEntry) {
          activeEntry.idleTimer = setTimeout(() => {
            if (this.pooledOwnerEngineSessions.get(key) === activeEntry) {
              this.closePooledOwnerEngineSessionEntry(activeEntry);
            }
          }, POOLED_OWNER_ENGINE_IDLE_MS);
          activeEntry.idleTimer.unref?.();
        }
        return result;
      } catch (err) {
        this.closePooledOwnerEngineSessionEntry(activeEntry);
        throw err;
      }
    };

    const next = activeEntry.queue.then(run, run);
    activeEntry.queue = next.catch(() => {});
    return next;
  }

  private warmLocalEngineLaunchMeta(host: EmbeddedHostSupervisor, pinned: PinnedAccountContext): void {
    if (typeof host.openLocalOwnerEngineTransport !== "function") return;
    if (!pinned.isCurrent(pinned.workspaceId)) return;
    const ownerAuth = host.getOwnerAuthToken();
    const status = host.getStatus();
    if (
      !ownerAuth ||
      status.state !== "running" ||
      !this.isLocalOwnerHostMode(host, status.mode) ||
      (status.ownerUserId ?? "").toLowerCase() !== pinned.userId.toLowerCase()
    ) {
      return;
    }
    const lease = typeof host.getStockEngineLease === "function" ? host.getStockEngineLease() : null;
    if (lease && stockEngineLeaseSignal(lease).aborted) return;
    const bootKey = `${ownerAuth}\0${lease ? `${lease.generation}:${lease.port}:${lease.engineEnvironmentId ?? ""}` : "no-lease"}`;
    const warmGeneration = this.localEngineLaunchMetaGeneration;
    if (
      this.localEngineLaunchMetaCache &&
      this.localEngineLaunchMetaCache.generation === warmGeneration &&
      this.localEngineLaunchMetaCache.bootKey === bootKey
    ) {
      const age = this.nowMs() - this.localEngineLaunchMetaCache.fetchedAtMs;
      if (age >= 0 && age < LOCAL_ENGINE_LAUNCH_META_TTL_MS) {
        return;
      }
    }
    if (
      this.localEngineLaunchWarmInFlight &&
      this.localEngineLaunchWarmInFlight.generation === warmGeneration &&
      this.localEngineLaunchWarmInFlight.bootKey === bootKey
    ) {
      return;
    }

    const fetchStartedAtMs = this.nowMs();
    const work = this.withPooledOwnerEngineTransport(
      host,
      ["orchestration:read"],
      async (transport) => {
        if (
          warmGeneration !== this.localEngineLaunchMetaGeneration ||
          !pinned.isCurrent(pinned.workspaceId) ||
          host.getOwnerAuthToken() !== ownerAuth
        ) {
          return;
        }
        const [shell, settings, config] = await Promise.all([
          readLocalEngineShell(transport),
          transport.call<LocalProviderSettingsSnapshot>("server.getSettings", {}).catch(() => null),
          transport.call<Record<string, unknown>>("server.getConfig", {}).catch(() => null),
        ]);
        if (
          warmGeneration !== this.localEngineLaunchMetaGeneration ||
          !pinned.isCurrent(pinned.workspaceId) ||
          host.getOwnerAuthToken() !== ownerAuth ||
          (lease && stockEngineLeaseSignal(lease).aborted)
        ) {
          return;
        }
        const projectsByRoot = new Map<string, EngineProject>();
        for (const project of shell.projects) {
          if (project?.id && project.workspaceRoot) {
            projectsByRoot.set(project.workspaceRoot, project);
          }
        }
        const defaultModelsByProvider = new Map<string, string>();
        const providers = Array.isArray(config?.providers) ? config.providers : [];
        const knownProviderIds = new Set<string>(["codex", "claudeAgent"]);
        for (const raw of providers) {
          const rec = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : null;
          const id = typeof rec?.instanceId === "string" ? rec.instanceId : typeof rec?.driver === "string" ? rec.driver : "";
          if (!id) continue;
          knownProviderIds.add(id);
          const models = Array.isArray(rec?.models) ? (rec.models as unknown[]) : [];
          const preferred =
            models.find((m) => m && typeof m === "object" && (m as Record<string, unknown>).isDefault === true) ?? models[0];
          const slug =
            preferred && typeof preferred === "object" && typeof (preferred as Record<string, unknown>).slug === "string"
              ? (preferred as Record<string, string>).slug
              : "";
          if (slug) defaultModelsByProvider.set(id, slug);
        }
        const enabledProjectProviders = new Set<string>();
        if (settings) {
          for (const project of projectsByRoot.values()) {
            const projSettings = settings.projectSettingsOverrides?.[project.id] ?? {};
            for (const provider of knownProviderIds) {
              const instance = settings.providerInstances?.[provider];
              const override = projSettings.providerInstances?.[provider]?.enabled;
              const enabledByDefault = provider === "codex" || provider === "claudeAgent";
              const enabled =
                instance?.enabled !== false &&
                instance?.config?.enabled !== false &&
                (instance?.enabled === true || instance?.config?.enabled === true || enabledByDefault);
              if (override !== false && Boolean(override ?? enabled)) {
                enabledProjectProviders.add(`${project.id}:${provider}`);
              }
            }
          }
        }
        const age = this.nowMs() - fetchStartedAtMs;
        if (age >= 0 && age < LOCAL_ENGINE_LAUNCH_META_TTL_MS) {
          this.localEngineLaunchMetaCache = {
            generation: warmGeneration,
            bootKey,
            fetchedAtMs: fetchStartedAtMs,
            projectsByRoot,
            enabledProjectProviders,
            defaultModelsByProvider,
          };
        }
      },
    )
      .catch(() => {})
      .finally(() => {
        if (
          this.localEngineLaunchWarmInFlight?.generation === warmGeneration &&
          this.localEngineLaunchWarmInFlight?.bootKey === bootKey
        ) {
          this.localEngineLaunchWarmInFlight = null;
        }
      });
    this.localEngineLaunchWarmInFlight = { generation: warmGeneration, bootKey, promise: work };
  }

  /**
   * Synchronously clears the workspace-pinned stock binding cloud authority cache,
   * read-only settings authority cache, local host status cache, engine launch metadata cache,
   * provider list cache, and pooled owner engine sessions, aborting in-flight shared reads.
   */
  invalidateStockBindingAuthorityCache(): void {
    this.stockBindingCloudCacheGeneration += 1;
    this.stockBindingCloudPublishedHighWater.clear();
    this.stockBindingCloudCache = null;
    const inFlight = this.stockBindingCloudInFlight;
    this.stockBindingCloudInFlight = null;
    inFlight?.stop.abort();
    this.stockHostMembersPublishedHighWater.clear();
    this.stockHostMembersCache = null;
    const hostMembersInFlight = this.stockHostMembersInFlight;
    this.stockHostMembersInFlight = null;
    hostMembersInFlight?.stop.abort();
    this.invalidateStockSettingsReadCache();
    this.invalidateLocalHostStatusCache();
    this.invalidateLocalEngineLaunchMetaCache();
    this.localProviderAuth.invalidateProviderListCache();
    this.closePooledOwnerEngineSessions();
  }

  async watchStockBinding(scope: StockBinding, signal: AbortSignal, revoked: () => void): Promise<void> {
    if (isHostScopedStockBinding(scope)) throw new Error("Stock binding is unavailable.");
    const socket = this.embeddedHost?.getVerifiedOwnerSocketPath();
    const token = this.embeddedHost?.getOwnerAuthToken();
    if (!socket || !token || signal.aborted) throw new Error("Stock binding is unavailable.");
    const onRevoked = () => {
      this.invalidateStockBindingAuthorityCache();
      revoked();
    };
    const client = new BrokerIpcClient(socket, {
      authField: "owner_auth_token", authToken: token, onDisconnect: onRevoked,
    });
    const close = () => client.close();
    signal.addEventListener("abort", close, { once: true });
    const deadline = setTimeout(() => { close(); onRevoked(); }, 1_500);
    deadline.unref();
    try {
      await client.connect();
      if (signal.aborted) throw new Error();
      await client.call("watch_stock_binding", {
        thread_id: scope.threadId, binding_id: scope.bindingId, binding_epoch: scope.epoch,
      });
    } catch {
      signal.removeEventListener("abort", close);
      close();
      throw new Error("Stock binding is unavailable.");
    } finally {
      clearTimeout(deadline);
    }
  }

  // Notes which scoped engine request the bridge refused and why, for Settings > Debug. Only a name on the
  // closed diagnostic allowlist and a closed reason code are kept. A repeat within five seconds is skipped.
  recordStockDenial(method: string, reasonCode: string): void {
    const name = typeof method === "string" ? method.toLowerCase() : "";
    const action = `stock:${ALLOWED_DIAGNOSTIC_STOCK_METHODS.has(name) ? name : "other"}`;
    const code = `stock_${reasonCode}`;
    const key = `${action} ${code}`;
    const now = this.nowMs();
    if (this.lastStockDenial?.key === key && now - this.lastStockDenial.at >= 0 &&
        now - this.lastStockDenial.at < 5_000) return;
    this.lastStockDenial = { key, at: now };
    this.debugLog.record({ level: "warn", category: "host", action, code });
  }

  async dispatchStockCommand(scope: StockBinding, command: Record<string, unknown>, signal: AbortSignal) {
    if (isHostScopedStockBinding(scope)) throw new Error("Stock binding is unavailable.");
    const socket = this.embeddedHost?.getVerifiedOwnerSocketPath();
    const token = this.embeddedHost?.getOwnerAuthToken();
    if (!socket || !token || !scope.canWrite || scope.role === "viewer" || !scope.keyId) {
      throw new Error("Stock binding is unavailable.");
    }
    // A write into a side chat names it apart; `thread_id` stays the bound thread, whose binding
    // the broker checks first.
    const target = typeof command.threadId === "string" && command.threadId !== scope.threadId ? command.threadId : null;
    return callAuthenticatedOwnerSocket<{ sequence: number }>(socket, token, "dispatch_stock_command", {
      thread_id: scope.threadId, workspace_id: scope.workspaceId,
      binding_id: scope.bindingId, binding_epoch: scope.epoch, key_id: scope.keyId, command,
      ...(target ? { target_thread_id: target } : {}),
    }, 9_000, signal);
  }

  async listStockSideChats(scope: StockBinding, signal: AbortSignal): Promise<readonly string[]> {
    if (isHostScopedStockBinding(scope) || !scope.localOwner) return [];
    const socket = this.embeddedHost?.getVerifiedOwnerSocketPath();
    const token = this.embeddedHost?.getOwnerAuthToken();
    if (!socket || !token || !scope.canWrite || scope.role === "viewer" || !scope.keyId) return [];
    const result = await callAuthenticatedOwnerSocket<{ thread_ids?: unknown }>(socket, token, "list_stock_side_chats", {
      thread_id: scope.threadId, workspace_id: scope.workspaceId,
      binding_id: scope.bindingId, binding_epoch: scope.epoch, key_id: scope.keyId,
    }, 9_000, signal);
    return Array.isArray(result?.thread_ids)
      ? result.thread_ids.filter((value): value is string => typeof value === "string")
      : [];
  }

  async authorizeStockSettings(
    pinned: PinnedAccountContext, scope: StockBinding, write: boolean, signal: AbortSignal,
  ): Promise<{
    readonly workspaceRoot?: string; readonly allowedProviders: readonly string[]; readonly projectSettingsAllowed?: boolean;
    readonly allowedAcpAgents: readonly string[];
  }> {
    const host = this.embeddedHost;
    const socket = host?.getVerifiedOwnerSocketPath();
    const token = host?.getOwnerAuthToken();
    if (!host || !socket || !token || !scope.keyId ||
        (write && (!scope.canWrite || scope.role === "viewer"))) throw new Error("Stock settings are unavailable.");
    if (isHostScopedStockBinding(scope)) {
      if (!isAdmittedHostScopedStockBinding(scope)) throw new Error("Stock settings are unavailable.");
      const assertHostCurrent = () => {
        signal.throwIfAborted();
        if (!pinned.isCurrent(scope.workspaceId) || this.embeddedHost !== host ||
            host.getVerifiedOwnerSocketPath() !== socket ||
            host.getOwnerAuthToken() !== token) throw new Error("Stock settings authority changed.");
      };
      const live = await this.resolveStockHostBinding(pinned, signal, { bypassCache: write });
      assertHostCurrent();
      if (!live || !sameStockBinding(scope, live)) throw new Error("Stock settings authority changed.");
      const paths = assertDesktopProviderEnrollment(this.effectiveLocalHostStateDir(host), {
        ownerUserId: scope.ownerId, deviceId: scope.deviceId, deviceGeneration: scope.deviceGeneration, keyId: scope.keyId,
      });
      const policy = validateHostPolicy(readPrivateBrokerJsonSync(paths.policyPath));
      if (JSON.stringify(policy.allowed_providers) !== JSON.stringify(live.allowedProviders)) {
        throw new Error("Stock settings authority changed.");
      }
      return {
        allowedProviders: [...policy.allowed_providers], projectSettingsAllowed: false,
        allowedAcpAgents: [...hostPolicyAllowedAcpAgents(policy)],
      };
    }
    const assertCurrent = () => {
      signal.throwIfAborted();
      if (!pinned.isCurrent(scope.workspaceId) || this.embeddedHost !== host ||
          host.getVerifiedOwnerSocketPath() !== socket ||
          host.getOwnerAuthToken() !== token) throw new Error("Stock settings authority changed.");
    };
    const verifyLocalPolicy = (access: Awaited<ReturnType<HostBroker["authorizeStockSettings"]>>) => {
      const local = authorizeDesktopProviderProject(this.effectiveLocalHostStateDir(host), {
        ownerUserId: scope.ownerId, deviceId: scope.deviceId, deviceGeneration: scope.deviceGeneration, keyId: scope.keyId!,
      }, scope.projectId, access.workspaceRoot, scope.seatId);
      if (local.workspaceRoot !== access.workspaceRoot ||
          JSON.stringify(local.allowedProviders) !== JSON.stringify(access.allowedProviders)) {
        throw new Error("Stock settings authority changed.");
      }
      // The ACP allowlist is read from this device's own policy on every path, cached or not.
      return { ...access, allowedAcpAgents: [...local.allowedAcpAgents] };
    };

    // Write checks ALWAYS bypass cache and NEVER share an in-flight read-only check.
    if (write) {
      assertCurrent();
      const cloud = await this.resolveStockBinding(pinned, scope.threadId, signal, { bypassCloudCache: true });
      assertCurrent();
      if (!cloud || !sameStockBinding(scope, cloud)) throw new Error("Stock settings authority changed.");
      const access = await callAuthenticatedOwnerSocket<Awaited<ReturnType<HostBroker["authorizeStockSettings"]>>>(
        socket, token, "authorize_stock_settings", {
          thread_id: scope.threadId, workspace_id: scope.workspaceId, binding_id: scope.bindingId,
          binding_epoch: scope.epoch, key_id: scope.keyId, write: true,
        }, 9_000, signal,
      );
      assertCurrent();
      return verifyLocalPolicy(access);
    }

    assertCurrent();
    const generation = this.stockSettingsCacheGeneration;
    const cacheKey = JSON.stringify([
      pinned.loginId,
      pinned.userId,
      scope.workspaceId,
      pinned.viewGeneration,
      token,
      scope.threadId,
      scope.bindingId,
      scope.epoch,
      scope.keyId,
      generation,
    ]);

    const cached = this.stockSettingsReadCache.get(cacheKey);
    if (cached && cached.generation === this.stockSettingsCacheGeneration) {
      const age = this.nowMs() - cached.cachedAtMs;
      if (age >= 0 && age < STOCK_SETTINGS_READ_CACHE_TTL_MS) {
        const cloud = await this.resolveStockBinding(pinned, scope.threadId, signal, { bypassCloudCache: false });
        assertCurrent();
        if (
          generation !== this.stockSettingsCacheGeneration ||
          !cloud ||
          !sameStockBinding(scope, cloud)
        ) {
          this.stockSettingsReadCache.delete(cacheKey);
          throw new Error("Stock settings authority changed.");
        }
        const ageAfter = this.nowMs() - cached.cachedAtMs;
        if (ageAfter >= 0 && ageAfter < STOCK_SETTINGS_READ_CACHE_TTL_MS) {
          return verifyLocalPolicy(cached.access);
        }
        this.stockSettingsReadCache.delete(cacheKey);
      } else {
        this.stockSettingsReadCache.delete(cacheKey);
      }
    }

    let flight = this.stockSettingsReadInFlight.get(cacheKey);
    if (
      !flight ||
      flight.generation !== this.stockSettingsCacheGeneration ||
      flight.stop.signal.aborted
    ) {
      const fetchStartedAtMs = this.nowMs();
      const stop = new AbortController();
      const flightSignal = AbortSignal.any([stop.signal, AbortSignal.timeout(9_000)]);
      const started = {
        generation,
        stop,
        waiters: 0,
        promise: (async () => {
          try {
            const assertFlightCurrent = () => {
              if (
                stop.signal.aborted ||
                generation !== this.stockSettingsCacheGeneration ||
                !pinned.isCurrent(scope.workspaceId) ||
                this.embeddedHost !== host ||
                host.getVerifiedOwnerSocketPath() !== socket ||
                host.getOwnerAuthToken() !== token
              ) {
                throw new Error("Stock settings authority changed.");
              }
            };
            assertFlightCurrent();
            const cloud = await this.resolveStockBinding(pinned, scope.threadId, flightSignal, { bypassCloudCache: false });
            assertFlightCurrent();
            if (!cloud || !sameStockBinding(scope, cloud)) {
              throw new Error("Stock settings authority changed.");
            }
            const access = await callAuthenticatedOwnerSocket<Awaited<ReturnType<HostBroker["authorizeStockSettings"]>>>(
              socket, token, "authorize_stock_settings", {
                thread_id: scope.threadId, workspace_id: scope.workspaceId, binding_id: scope.bindingId,
                binding_epoch: scope.epoch, key_id: scope.keyId, write: false,
              }, 9_000, flightSignal,
            );
            assertFlightCurrent();
            const verifiedAccess = verifyLocalPolicy(access);
            const sourceSnapshotMs = readStockBindingSnapshotTimestamp(cloud);
            const effectiveCachedAtMs =
              sourceSnapshotMs !== null ? Math.min(fetchStartedAtMs, sourceSnapshotMs) : fetchStartedAtMs;
            const effectiveAge = this.nowMs() - effectiveCachedAtMs;
            if (
              !stop.signal.aborted &&
              generation === this.stockSettingsCacheGeneration &&
              effectiveAge >= 0 &&
              effectiveAge < STOCK_SETTINGS_READ_CACHE_TTL_MS
            ) {
              if (this.stockSettingsReadCache.size >= 64) {
                const oldest = this.stockSettingsReadCache.keys().next().value;
                if (oldest !== undefined) this.stockSettingsReadCache.delete(oldest);
              }
              this.stockSettingsReadCache.set(cacheKey, {
                generation,
                access: verifiedAccess,
                cachedAtMs: effectiveCachedAtMs,
              });
            }
            return verifiedAccess;
          } finally {
            if (this.stockSettingsReadInFlight.get(cacheKey)?.stop === stop) {
              this.stockSettingsReadInFlight.delete(cacheKey);
            }
          }
        })(),
      };
      // Prevent unhandled rejections if every caller aborts before the shared flight settles.
      void started.promise.catch(() => {});
      this.stockSettingsReadInFlight.set(cacheKey, started);
      flight = started;
    }

    const activeFlight = flight;
    activeFlight.waiters += 1;
    let releasedWaiter = false;
    const releaseWaiter = (abortIfLast: boolean) => {
      if (releasedWaiter) return;
      releasedWaiter = true;
      activeFlight.waiters = Math.max(0, activeFlight.waiters - 1);
      if (abortIfLast && activeFlight.waiters === 0) {
        if (this.stockSettingsReadInFlight.get(cacheKey) === activeFlight) {
          this.stockSettingsReadInFlight.delete(cacheKey);
        }
        activeFlight.stop.abort();
      }
    };
    let access: Awaited<ReturnType<HostBroker["authorizeStockSettings"]>>;
    try {
      access = await new Promise<Awaited<ReturnType<HostBroker["authorizeStockSettings"]>>>((resolveWait, rejectWait) => {
        if (signal.aborted) {
          releaseWaiter(true);
          rejectWait(signal.reason ?? new Error("Aborted"));
          return;
        }
        if (activeFlight.stop.signal.aborted || activeFlight.generation !== this.stockSettingsCacheGeneration) {
          releaseWaiter(false);
          rejectWait(new Error("Stock settings authority changed."));
          return;
        }
        let settled = false;
        const cleanup = () => {
          signal.removeEventListener("abort", onCallerAbort);
          activeFlight.stop.signal.removeEventListener("abort", onInvalidated);
        };
        const onCallerAbort = () => {
          if (settled) return;
          settled = true;
          cleanup();
          releaseWaiter(true);
          rejectWait(signal.reason ?? new Error("Aborted"));
        };
        const onInvalidated = () => {
          if (settled) return;
          settled = true;
          cleanup();
          releaseWaiter(false);
          rejectWait(new Error("Stock settings authority changed."));
        };
        signal.addEventListener("abort", onCallerAbort, { once: true });
        activeFlight.stop.signal.addEventListener("abort", onInvalidated, { once: true });
        activeFlight.promise.then(
          (value) => {
            if (settled) return;
            settled = true;
            cleanup();
            releaseWaiter(false);
            resolveWait(value);
          },
          (err) => {
            if (settled) return;
            settled = true;
            cleanup();
            releaseWaiter(false);
            rejectWait(err);
          },
        );
      });
    } catch (err) {
      releaseWaiter(false);
      throw err;
    }
    assertCurrent();
    if (activeFlight.stop.signal.aborted || activeFlight.generation !== this.stockSettingsCacheGeneration) {
      throw new Error("Stock settings authority changed.");
    }
    return verifyLocalPolicy(access);
  }

  async writeStockSchedule(
    pinned: PinnedAccountContext, scope: StockBinding, method: string, input: Record<string, unknown>, signal: AbortSignal,
  ) {
    this.invalidateStockSettingsReadCache();
    if (isHostScopedStockBinding(scope)) throw new Error("Stock schedule is unavailable.");
    const socket = this.embeddedHost?.getVerifiedOwnerSocketPath();
    const token = this.embeddedHost?.getOwnerAuthToken();
    const requiresLocalOwner =
      method === "scheduledTasks.runNow" ||
      ((method === "scheduledTasks.setEnabled" || method === "scheduledTasks.upsert") && input.enabled === true);
    if (!socket || !token || !scope.keyId || !scope.canWrite || scope.role === "viewer" ||
        (requiresLocalOwner && !scope.localOwner)) {
      throw new Error("Stock schedule is unavailable.");
    }
    await this.authorizeStockSettings(pinned, scope, true, signal);
    signal.throwIfAborted();
    if (!pinned.isCurrent(scope.workspaceId) ||
        this.embeddedHost?.getVerifiedOwnerSocketPath() !== socket || this.embeddedHost?.getOwnerAuthToken() !== token) {
      throw new Error("Stock schedule authority changed.");
    }
    const result = await callAuthenticatedOwnerSocket<Record<string, unknown>>(socket, token, "dispatch_stock_schedule", {
      thread_id: scope.threadId, workspace_id: scope.workspaceId, binding_id: scope.bindingId,
      binding_epoch: scope.epoch, key_id: scope.keyId, method, input,
    }, 9_000, signal);
    this.invalidateStockSettingsReadCache();
    await this.authorizeStockSettings(pinned, scope, true, signal);
    return result;
  }

  async stockPreviewFence(pinned: PinnedAccountContext, scope: StockBinding, signal: AbortSignal) {
    const token = this.embeddedHost?.getOwnerAuthToken() ?? null;
    const access = await this.authorizeStockSettings(pinned, scope, true, signal);
    return () => {
      signal.throwIfAborted();
      this.assertStockOwnerSettingsLive(pinned, scope, access, token);
    };
  }

  /**
   * The owner settings port's send fence: synchronous, so it runs at the moment the request
   * leaves. The pinned account, the owner token and the device's live local policy must still
   * match the access the last authorization admitted: the project's workspace root and provider
   * allowlist for a project binding, the host policy's provider allowlist for the host binding,
   * and the ACP agent allowlist for both.
   */
  private assertStockOwnerSettingsLive(
    pinned: PinnedAccountContext, scope: StockBinding,
    access: {
      readonly workspaceRoot?: string; readonly allowedProviders: readonly string[];
      readonly allowedAcpAgents: readonly string[];
    },
    token: string | null,
  ): void {
    const changed = () => new Error("Stock settings authority changed.");
    const host = this.embeddedHost;
    if (!host || !token || !scope.keyId || !pinned.isCurrent(scope.workspaceId) ||
        host.getOwnerAuthToken() !== token || !host.getVerifiedOwnerSocketPath()) {
      throw changed();
    }
    const identity = {
      ownerUserId: scope.ownerId, deviceId: scope.deviceId, deviceGeneration: scope.deviceGeneration, keyId: scope.keyId,
    };
    const stateDir = this.effectiveLocalHostStateDir(host);
    let live: { readonly workspaceRoot?: string; readonly allowedProviders: readonly string[]; readonly allowedAcpAgents: readonly string[] };
    if (isHostScopedStockBinding(scope)) {
      if (!isAdmittedHostScopedStockBinding(scope) || access.workspaceRoot !== undefined) throw changed();
      const paths = assertDesktopProviderEnrollment(stateDir, identity);
      const policy = validateHostPolicy(readPrivateBrokerJsonSync(paths.policyPath));
      live = { allowedProviders: policy.allowed_providers, allowedAcpAgents: hostPolicyAllowedAcpAgents(policy) };
    } else {
      if (!access.workspaceRoot) throw changed();
      live = authorizeDesktopProviderProject(stateDir, identity, scope.projectId, access.workspaceRoot, scope.seatId);
      if (live.workspaceRoot !== access.workspaceRoot) throw changed();
    }
    if (JSON.stringify(live.allowedProviders) !== JSON.stringify(access.allowedProviders) ||
        JSON.stringify(live.allowedAcpAgents) !== JSON.stringify(access.allowedAcpAgents)) {
      throw changed();
    }
  }

  /**
   * The peer link port's send fence. A seat binding uses the owner settings fence; the admitted
   * host scope re-reads the device enrollment and its provider policy synchronously, so a revoked
   * device or a changed policy stops the request before it leaves.
   */
  private assertStockPeerLinksLive(
    pinned: PinnedAccountContext, scope: StockBinding,
    access: {
      readonly workspaceRoot?: string; readonly allowedProviders: readonly string[];
      readonly allowedAcpAgents: readonly string[];
    },
    token: string | null,
  ): void {
    if (!isHostScopedStockBinding(scope)) {
      this.assertStockOwnerSettingsLive(pinned, scope, access, token);
      return;
    }
    const host = this.embeddedHost;
    if (!host || !token || !scope.keyId || !isAdmittedHostScopedStockBinding(scope) ||
        !pinned.isCurrent(scope.workspaceId) || host.getOwnerAuthToken() !== token) {
      throw new Error("Stock settings authority changed.");
    }
    const paths = assertDesktopProviderEnrollment(this.effectiveLocalHostStateDir(host), {
      ownerUserId: scope.ownerId, deviceId: scope.deviceId, deviceGeneration: scope.deviceGeneration, keyId: scope.keyId,
    });
    const policy = validateHostPolicy(readPrivateBrokerJsonSync(paths.policyPath));
    if (JSON.stringify(policy.allowed_providers) !== JSON.stringify(access.allowedProviders)) {
      throw new Error("Stock settings authority changed.");
    }
  }

  async writeStockProviderOverride(
    pinned: PinnedAccountContext, scope: StockBinding, provider: string, enabled: boolean | null, signal: AbortSignal,
  ) {
    this.invalidateStockSettingsReadCache();
    this.invalidateLocalEngineLaunchMetaCache();
    if (isHostScopedStockBinding(scope)) throw new Error("Stock settings are unavailable.");
    const host = this.embeddedHost;
    const keyId = scope.keyId;
    const token = host?.getOwnerAuthToken();
    if (!host || !token || !keyId) throw new Error("Stock settings are unavailable.");
    const admitted = await this.authorizeStockSettings(pinned, scope, true, signal);
    if (!admitted.projectSettingsAllowed || !admitted.workspaceRoot) throw new Error("Project settings are shared by another workspace.");
    const authorize = (root: string) => {
      signal.throwIfAborted();
      if (!pinned.isCurrent(scope.workspaceId) || host.getOwnerAuthToken() !== token) throw new Error("Stock settings authority changed.");
      const live = authorizeDesktopProviderProject(this.effectiveLocalHostStateDir(host), {
        ownerUserId: scope.ownerId, deviceId: scope.deviceId, deviceGeneration: scope.deviceGeneration, keyId,
      }, scope.projectId, root, scope.seatId);
      if (live.workspaceRoot !== admitted.workspaceRoot ||
          JSON.stringify(live.allowedProviders) !== JSON.stringify(admitted.allowedProviders)) {
        throw new Error("Stock settings authority changed.");
      }
      return live.allowedProviders;
    };
    await host.withOwnerEngineTransport(["orchestration:read", "settings:write"], transport =>
      setProjectProviderOverride(transport, scope.projectId, provider, enabled, authorize, async () => {
        const live = await this.authorizeStockSettings(pinned, scope, true, signal);
        if (!live.projectSettingsAllowed || !live.workspaceRoot) throw new Error("Stock settings authority changed.");
        authorize(live.workspaceRoot);
      }));
    this.invalidateStockSettingsReadCache();
    this.invalidateLocalEngineLaunchMetaCache();
    const live = await this.authorizeStockSettings(pinned, scope, true, signal);
    if (!live.projectSettingsAllowed || !live.workspaceRoot) throw new Error("Stock settings authority changed.");
    authorize(live.workspaceRoot);
  }

  private stockBindingCloudHighWaterKey(generation: number, cacheKey: string): string {
    return `${generation}:${cacheKey}`;
  }

  private readStockBindingCloudHighWater(generation: number, cacheKey: string): number {
    return this.stockBindingCloudPublishedHighWater.get(this.stockBindingCloudHighWaterKey(generation, cacheKey)) ?? 0;
  }

  private recordStockBindingCloudHighWater(generation: number, cacheKey: string, publishedSeq: number): void {
    const key = this.stockBindingCloudHighWaterKey(generation, cacheKey);
    const current = this.stockBindingCloudPublishedHighWater.get(key) ?? 0;
    if (publishedSeq > current) {
      this.stockBindingCloudPublishedHighWater.set(key, publishedSeq);
    }
  }

  private readFreshStockBindingCloudCache(
    generation: number,
    cacheKey: string,
    minPublishedSeq: number,
  ): NonNullable<DesktopHost["stockBindingCloudCache"]> | null {
    const cached = this.stockBindingCloudCache;
    if (
      !cached ||
      cached.generation !== generation ||
      cached.key !== cacheKey ||
      cached.publishedSeq < minPublishedSeq
    ) {
      return null;
    }
    const age = this.nowMs() - cached.cachedAtMs;
    if (age < 0 || age >= STOCK_BINDING_CLOUD_CACHE_TTL_MS) {
      this.stockBindingCloudCache = null;
      return null;
    }
    return cached;
  }

  private async readStockBindingCloudSnapshot(
    pinned: PinnedAccountContext,
    workspaceId: string,
    verified: { readonly ownerUserId: string; readonly deviceId: string; readonly deviceGeneration: number },
    token: string,
    signal: AbortSignal,
    bypassCache: boolean,
  ): Promise<{
    readonly members: readonly unknown[];
    readonly agents: readonly unknown[];
    readonly bindings: readonly unknown[];
    readonly generation: number;
    readonly cacheKey: string;
    readonly publishedSeq: number;
    readonly cachedAtMs: number;
    readonly fromCache: boolean;
    readonly cacheEntry: DesktopHost["stockBindingCloudCache"];
  } | null> {
    if (signal.aborted || !pinned.isCurrent(workspaceId) || this.embeddedHost?.getOwnerAuthToken() !== token) {
      return null;
    }

    const cacheKey = JSON.stringify([
      pinned.loginId,
      pinned.userId,
      workspaceId,
      pinned.viewGeneration,
      verified.deviceId,
      verified.deviceGeneration,
      token,
    ]);

    if (!bypassCache) {
      const generation = this.stockBindingCloudCacheGeneration;
      const highWater = this.readStockBindingCloudHighWater(generation, cacheKey);
      const cached = this.readFreshStockBindingCloudCache(generation, cacheKey, highWater);
      if (cached) {
        return {
          members: cached.members,
          agents: cached.agents,
          bindings: cached.bindings,
          generation: cached.generation,
          cacheKey,
          publishedSeq: cached.publishedSeq,
          cachedAtMs: cached.cachedAtMs,
          fromCache: true,
          cacheEntry: cached,
        };
      }
    }

    let flight = !bypassCache ? this.stockBindingCloudInFlight : null;
    if (
      !flight ||
      flight.key !== cacheKey ||
      flight.generation !== this.stockBindingCloudCacheGeneration ||
      flight.stop.signal.aborted
    ) {
      const generation = this.stockBindingCloudCacheGeneration;
      const requestSeq = ++this.stockBindingCloudRequestSeq;
      const fetchStartedAtMs = this.nowMs();
      const stop = new AbortController();
      const flightSignal = AbortSignal.any([stop.signal, AbortSignal.timeout(10_000)]);
      const startedFlight = {
        key: cacheKey,
        generation,
        stop,
        promise: (async () => {
          try {
            const readOpts = bypassCache ? { bypassSingleFlight: true } : undefined;
            const [membership, roster, cloud] = await Promise.all([
              this.connection.read(pinned, { resource: "members", workspaceId }, flightSignal, readOpts),
              this.connection.read(
                pinned,
                { resource: "roster", workspaceId, payload: { ownerUserId: pinned.userId } },
                flightSignal,
                readOpts,
              ),
              this.connection.read(pinned, { resource: "my_agent_thread_bindings" }, flightSignal, readOpts),
            ]);
            if (
              stop.signal.aborted ||
              generation !== this.stockBindingCloudCacheGeneration ||
              !pinned.isCurrent(workspaceId) ||
              this.embeddedHost?.getOwnerAuthToken() !== token
            ) {
              return null;
            }
            const members = membership.members;
            const agents = roster.agents;
            const bindings = cloud.bindings;
            if (!Array.isArray(members) || !Array.isArray(agents) || !Array.isArray(bindings)) {
              return null;
            }
            const highWater = this.readStockBindingCloudHighWater(generation, cacheKey);
            if (requestSeq <= highWater) {
              // A strictly newer cloud read already published authoritative state for this scope;
              // never publish stale arrays, and either adopt a valid unexpired cache entry or fail closed.
              const existing = this.readFreshStockBindingCloudCache(generation, cacheKey, highWater);
              if (!existing) {
                return null;
              }
              return {
                members: existing.members,
                agents: existing.agents,
                bindings: existing.bindings,
                generation: existing.generation,
                publishedSeq: existing.publishedSeq,
                cachedAtMs: existing.cachedAtMs,
              };
            }
            this.recordStockBindingCloudHighWater(generation, cacheKey, requestSeq);
            this.stockBindingCloudCache = {
              key: cacheKey,
              generation,
              publishedSeq: requestSeq,
              cachedAtMs: fetchStartedAtMs,
              members,
              agents,
              bindings,
              refreshedMissingBindings: new Set(),
            };
            return {
              members,
              agents,
              bindings,
              generation,
              publishedSeq: requestSeq,
              cachedAtMs: fetchStartedAtMs,
            };
          } catch {
            return null;
          } finally {
            if (this.stockBindingCloudInFlight?.stop === stop) {
              this.stockBindingCloudInFlight = null;
            }
          }
        })(),
      };
      if (!bypassCache) {
        this.stockBindingCloudInFlight = startedFlight;
      }
      flight = startedFlight;
    }

    const waitSignal = AbortSignal.any([signal, flight.stop.signal]);
    const result = await new Promise<{
      readonly members: readonly unknown[];
      readonly agents: readonly unknown[];
      readonly bindings: readonly unknown[];
      readonly generation: number;
      readonly publishedSeq: number;
      readonly cachedAtMs: number;
    } | null>((resolve) => {
      if (waitSignal.aborted) {
        resolve(null);
        return;
      }
      let settled = false;
      const onAbort = () => {
        if (settled) return;
        settled = true;
        resolve(null);
      };
      waitSignal.addEventListener("abort", onAbort, { once: true });
      flight.promise.then(
        (value) => {
          if (settled) return;
          settled = true;
          waitSignal.removeEventListener("abort", onAbort);
          resolve(value);
        },
        () => {
          if (settled) return;
          settled = true;
          waitSignal.removeEventListener("abort", onAbort);
          resolve(null);
        },
      );
    });

    if (
      !result ||
      signal.aborted ||
      result.generation !== this.stockBindingCloudCacheGeneration ||
      !pinned.isCurrent(workspaceId) ||
      this.embeddedHost?.getOwnerAuthToken() !== token
    ) {
      return null;
    }
    const highWaterAfterWait = this.readStockBindingCloudHighWater(result.generation, cacheKey);
    if (highWaterAfterWait > result.publishedSeq) {
      const latestAfterWait = this.readFreshStockBindingCloudCache(
        result.generation,
        cacheKey,
        highWaterAfterWait,
      );
      if (!latestAfterWait) {
        return null;
      }
      return {
        members: latestAfterWait.members,
        agents: latestAfterWait.agents,
        bindings: latestAfterWait.bindings,
        generation: latestAfterWait.generation,
        cacheKey,
        publishedSeq: latestAfterWait.publishedSeq,
        cachedAtMs: latestAfterWait.cachedAtMs,
        fromCache: false,
        cacheEntry: latestAfterWait,
      };
    }
    const currentCache =
      this.stockBindingCloudCache &&
      this.stockBindingCloudCache.generation === result.generation &&
      this.stockBindingCloudCache.key === cacheKey &&
      this.stockBindingCloudCache.publishedSeq === result.publishedSeq
        ? this.stockBindingCloudCache
        : null;
    return {
      members: result.members,
      agents: result.agents,
      bindings: result.bindings,
      generation: result.generation,
      cacheKey,
      publishedSeq: result.publishedSeq,
      cachedAtMs: result.cachedAtMs,
      fromCache: false,
      cacheEntry: currentCache,
    };
  }

  async resolveStockBinding(
    pinned: PinnedAccountContext,
    threadId: string,
    signal: AbortSignal,
    options?: { readonly bypassCloudCache?: boolean },
  ): Promise<StockBinding | null> {
    const workspaceId = pinned.workspaceId;
    const verified = this.resolveVerifiedHostIdentity(pinned.userId);
    const socket = this.embeddedHost?.getVerifiedOwnerSocketPath();
    const token = this.embeddedHost?.getOwnerAuthToken();
    if (!workspaceId || !verified || !socket || !token || !pinned.isCurrent(workspaceId) || signal.aborted) return null;

    const [binding, brokerStatus] = await Promise.all([
      callAuthenticatedOwnerSocket<ReturnType<HostBroker["resolveStockBinding"]>>(
        socket, token, "resolve_stock_binding", { thread_id: threadId }, 1_500, signal,
      ),
      callAuthenticatedOwnerSocket<BrokerOwnerStatusResult>(
        socket, token, "status", {}, 1_500, signal,
      ),
    ]);
    if (!binding || binding.owner_user_id !== verified.ownerUserId ||
        binding.device_id !== verified.deviceId || binding.device_generation !== verified.deviceGeneration ||
        binding.workspace_id !== workspaceId || binding.engine_thread_id !== threadId) return null;
    const installationKey = this.installationKeys.approvedMetadata(pinned.userId, brokerStatus);

    const evaluateSnapshot = (snapshot: {
      readonly members: readonly unknown[];
      readonly agents: readonly unknown[];
      readonly bindings: readonly unknown[];
    }) => {
      const member = snapshot.members.map(stockRecord).find((row) => row?.user_id === pinned.userId && !row.revoked_at);
      const seat = snapshot.agents.map(stockRecord).find((row) => row?.principal_id === binding.principal_id &&
        row.owner_user_id === pinned.userId && row.transport === "local" && !row.revoked_at);
      const cloudBinding = snapshot.bindings.map(stockRecord).some((row) =>
        row?.binding_id === binding.binding_id && row.binding_epoch === binding.binding_epoch &&
        row.primary_workspace_id === workspaceId && row.principal_id === binding.principal_id &&
        row.owner_user_id === pinned.userId && row.device_id === binding.device_id &&
        row.device_generation === binding.device_generation && row.engine_env_id === binding.engine_env_id &&
        row.engine_project_id === binding.engine_project_id && row.engine_thread_id === threadId && !row.revoked_at,
      );
      const role = member?.role;
      return { seat, cloudBinding, role };
    };

    const bypassCache = options?.bypassCloudCache === true;
    let cloudSnapshot = await this.readStockBindingCloudSnapshot(pinned, workspaceId, verified, token, signal, bypassCache);
    if (!cloudSnapshot) return null;
    let verdict = evaluateSnapshot(cloudSnapshot);
    if (
      cloudSnapshot.fromCache &&
      (!verdict.cloudBinding || !verdict.seat) &&
      cloudSnapshot.cacheEntry
    ) {
      const missingKey = `${binding.binding_id}:${binding.binding_epoch}`;
      if (!cloudSnapshot.cacheEntry.refreshedMissingBindings.has(missingKey)) {
        cloudSnapshot.cacheEntry.refreshedMissingBindings.add(missingKey);
        cloudSnapshot = await this.readStockBindingCloudSnapshot(pinned, workspaceId, verified, token, signal, true);
        if (!cloudSnapshot) return null;
        verdict = evaluateSnapshot(cloudSnapshot);
      }
    }
    const { seat, cloudBinding, role } = verdict;
    if (!cloudBinding || !seat || (role !== "owner" && role !== "admin" && role !== "member" && role !== "viewer") ||
        signal.aborted || !pinned.isCurrent(workspaceId) || this.embeddedHost?.getOwnerAuthToken() !== token) {
      if (bypassCache && (!cloudBinding || !seat || (role !== "owner" && role !== "admin" && role !== "member" && role !== "viewer"))) {
        this.invalidateStockBindingAuthorityCache();
      }
      return null;
    }

    // The binding could have changed while cloud membership was resolving.
    const confirmed = await callAuthenticatedOwnerSocket<typeof binding>(
      socket, token, "resolve_stock_binding", { thread_id: threadId }, 1_500, signal,
    );
    if (signal.aborted || !pinned.isCurrent(workspaceId) || this.embeddedHost?.getOwnerAuthToken() !== token ||
        cloudSnapshot.generation !== this.stockBindingCloudCacheGeneration ||
        JSON.stringify(confirmed) !== JSON.stringify(binding)) return null;
    let effectiveRole: "owner" | "admin" | "member" | "viewer" = role;
    let effectiveCachedAtMs = cloudSnapshot.cachedAtMs;
    const highWaterAtConfirm = this.readStockBindingCloudHighWater(cloudSnapshot.generation, cloudSnapshot.cacheKey);
    if (highWaterAtConfirm > cloudSnapshot.publishedSeq) {
      const latestCache = this.readFreshStockBindingCloudCache(
        cloudSnapshot.generation,
        cloudSnapshot.cacheKey,
        highWaterAtConfirm,
      );
      if (!latestCache) {
        return null;
      }
      const latestVerdict = evaluateSnapshot(latestCache);
      if (
        !latestVerdict.cloudBinding ||
        !latestVerdict.seat ||
        (latestVerdict.role !== "owner" &&
          latestVerdict.role !== "admin" &&
          latestVerdict.role !== "member" &&
          latestVerdict.role !== "viewer")
      ) {
        return null;
      }
      effectiveRole = latestVerdict.role;
      effectiveCachedAtMs = latestCache.cachedAtMs;
    }
    if (binding.local_owner === true && effectiveRole !== "viewer" && Boolean(installationKey?.keyId) && this.embeddedHost) {
      this.warmLocalEngineLaunchMeta(this.embeddedHost, pinned);
    }
    return recordStockBindingSnapshotTimestamp({
      ownerId: verified.ownerUserId, deviceId: verified.deviceId, deviceGeneration: verified.deviceGeneration,
      workspaceId, seatId: binding.principal_id, bindingId: binding.binding_id, epoch: binding.binding_epoch,
      engineId: binding.engine_env_id, projectId: binding.engine_project_id, threadId, role: effectiveRole,
      runtimeCeiling: binding.runtime_ceiling,
      canWrite: binding.can_write && effectiveRole !== "viewer" && Boolean(installationKey?.keyId),
      allowTerminal: binding.allow_terminal === true && effectiveRole !== "viewer" && Boolean(installationKey?.keyId),
      allowAcceptAlways: binding.allow_accept_always === true,
      localOwner: binding.local_owner === true && effectiveRole !== "viewer" && Boolean(installationKey?.keyId),
      ...(typeof binding.workspace_root === "string" && binding.workspace_root ? { workspaceRoot: binding.workspace_root } : {}),
      ...(Array.isArray(binding.allowed_providers) && binding.allowed_providers.length
        ? { allowedProviders: [...binding.allowed_providers] } : {}),
      ...(installationKey?.keyId ? { keyId: installationKey.keyId } : {}),
      provider: binding.provider,
    }, effectiveCachedAtMs);
  }

  private readStockHostMembersHighWater(generation: number, cacheKey: string): number {
    return this.stockHostMembersPublishedHighWater.get(this.stockBindingCloudHighWaterKey(generation, cacheKey)) ?? 0;
  }

  private recordStockHostMembersHighWater(generation: number, cacheKey: string, publishedSeq: number): void {
    const key = this.stockBindingCloudHighWaterKey(generation, cacheKey);
    const current = this.stockHostMembersPublishedHighWater.get(key) ?? 0;
    if (publishedSeq > current) {
      this.stockHostMembersPublishedHighWater.set(key, publishedSeq);
    }
  }

  private readFreshStockHostMembersCache(
    generation: number,
    cacheKey: string,
    minPublishedSeq: number,
  ): NonNullable<DesktopHost["stockHostMembersCache"]> | null {
    const cached = this.stockHostMembersCache;
    if (
      !cached ||
      cached.generation !== generation ||
      cached.key !== cacheKey ||
      cached.publishedSeq < minPublishedSeq
    ) {
      return null;
    }
    const age = this.nowMs() - cached.cachedAtMs;
    if (age < 0 || age >= STOCK_BINDING_CLOUD_CACHE_TTL_MS) {
      this.stockHostMembersCache = null;
      return null;
    }
    return cached;
  }

  private async readStockHostMembersSnapshot(
    pinned: PinnedAccountContext,
    workspaceId: string,
    verified: { readonly ownerUserId: string; readonly deviceId: string; readonly deviceGeneration: number },
    token: string,
    signal: AbortSignal,
    bypassCache: boolean,
  ): Promise<{
    readonly members: readonly unknown[];
    readonly generation: number;
    readonly cacheKey: string;
    readonly publishedSeq: number;
    readonly cachedAtMs: number;
  } | null> {
    if (signal.aborted || !pinned.isCurrent(workspaceId) || this.embeddedHost?.getOwnerAuthToken() !== token) {
      return null;
    }

    const cacheKey = JSON.stringify([
      pinned.loginId,
      pinned.userId,
      workspaceId,
      pinned.viewGeneration,
      verified.deviceId,
      verified.deviceGeneration,
      token,
    ]);

    if (!bypassCache) {
      const generation = this.stockBindingCloudCacheGeneration;
      const highWater = this.readStockHostMembersHighWater(generation, cacheKey);
      const cached = this.readFreshStockHostMembersCache(generation, cacheKey, highWater);
      if (cached) {
        return {
          members: cached.members,
          generation: cached.generation,
          cacheKey,
          publishedSeq: cached.publishedSeq,
          cachedAtMs: cached.cachedAtMs,
        };
      }
    }

    let flight = !bypassCache ? this.stockHostMembersInFlight : null;
    if (
      !flight ||
      flight.key !== cacheKey ||
      flight.generation !== this.stockBindingCloudCacheGeneration ||
      flight.stop.signal.aborted
    ) {
      const generation = this.stockBindingCloudCacheGeneration;
      const requestSeq = ++this.stockBindingCloudRequestSeq;
      const fetchStartedAtMs = this.nowMs();
      const stop = new AbortController();
      const flightSignal = AbortSignal.any([stop.signal, AbortSignal.timeout(10_000)]);
      const startedFlight = {
        key: cacheKey,
        generation,
        stop,
        promise: (async () => {
          try {
            const readOpts = bypassCache ? { bypassSingleFlight: true } : undefined;
            const membership = await this.connection.read(
              pinned,
              { resource: "members", workspaceId },
              flightSignal,
              readOpts,
            );
            if (
              stop.signal.aborted ||
              generation !== this.stockBindingCloudCacheGeneration ||
              !pinned.isCurrent(workspaceId) ||
              this.embeddedHost?.getOwnerAuthToken() !== token
            ) {
              return null;
            }
            const members = membership.members;
            if (!Array.isArray(members)) {
              return null;
            }
            const highWater = this.readStockHostMembersHighWater(generation, cacheKey);
            if (requestSeq <= highWater) {
              const existing = this.readFreshStockHostMembersCache(generation, cacheKey, highWater);
              if (!existing) {
                return null;
              }
              return {
                members: existing.members,
                generation: existing.generation,
                publishedSeq: existing.publishedSeq,
                cachedAtMs: existing.cachedAtMs,
              };
            }
            this.recordStockHostMembersHighWater(generation, cacheKey, requestSeq);
            this.stockHostMembersCache = {
              key: cacheKey,
              generation,
              publishedSeq: requestSeq,
              cachedAtMs: fetchStartedAtMs,
              members,
            };
            return {
              members,
              generation,
              publishedSeq: requestSeq,
              cachedAtMs: fetchStartedAtMs,
            };
          } catch {
            return null;
          } finally {
            if (this.stockHostMembersInFlight?.stop === stop) {
              this.stockHostMembersInFlight = null;
            }
          }
        })(),
      };
      if (!bypassCache) {
        this.stockHostMembersInFlight = startedFlight;
      }
      flight = startedFlight;
    }

    const waitSignal = AbortSignal.any([signal, flight.stop.signal]);
    const result = await new Promise<{
      readonly members: readonly unknown[];
      readonly generation: number;
      readonly publishedSeq: number;
      readonly cachedAtMs: number;
    } | null>((resolve) => {
      if (waitSignal.aborted) {
        resolve(null);
        return;
      }
      let settled = false;
      const onAbort = () => {
        if (settled) return;
        settled = true;
        resolve(null);
      };
      waitSignal.addEventListener("abort", onAbort, { once: true });
      flight.promise.then(
        (value) => {
          if (settled) return;
          settled = true;
          waitSignal.removeEventListener("abort", onAbort);
          resolve(value);
        },
        () => {
          if (settled) return;
          settled = true;
          waitSignal.removeEventListener("abort", onAbort);
          resolve(null);
        },
      );
    });
    if (
      !result ||
      signal.aborted ||
      flight.stop.signal.aborted ||
      result.generation !== this.stockBindingCloudCacheGeneration ||
      !pinned.isCurrent(workspaceId) ||
      this.embeddedHost?.getOwnerAuthToken() !== token
    ) {
      return null;
    }
    const currentHighWater = this.readStockHostMembersHighWater(result.generation, cacheKey);
    if (result.publishedSeq < currentHighWater) {
      const existing = this.readFreshStockHostMembersCache(result.generation, cacheKey, currentHighWater);
      if (!existing) {
        return null;
      }
      return {
        members: existing.members,
        generation: existing.generation,
        cacheKey,
        publishedSeq: existing.publishedSeq,
        cachedAtMs: existing.cachedAtMs,
      };
    }
    return {
      members: result.members,
      generation: result.generation,
      cacheKey,
      publishedSeq: result.publishedSeq,
      cachedAtMs: result.cachedAtMs,
    };
  }

  async resolveStockHostBinding(
    pinned: PinnedAccountContext,
    signal: AbortSignal,
    options?: { readonly bypassCache?: boolean },
  ): Promise<StockBinding | null> {
    const workspaceId = pinned.workspaceId;
    if (!workspaceId || !pinned.isCurrent(workspaceId) || signal.aborted) return null;
    const host = this.embeddedHost;
    const status = this.readEmbeddedHostStatus();
    const verified = this.resolveVerifiedHostIdentity(pinned.userId);
    const socket = host?.getVerifiedOwnerSocketPath();
    const token = host?.getOwnerAuthToken();
    const isAllowedLocalHostMode = (mode: string): boolean =>
      mode === "embedded" || (mode === "external" && host?.isLocalOwnerAttached?.() === true);
    if (
      !host ||
      !status ||
      status.state !== "running" ||
      !isAllowedLocalHostMode(status.mode) ||
      !verified ||
      !socket ||
      !token
    ) {
      return null;
    }
    const bypassCache = options?.bypassCache !== false;
    let brokerStatus: BrokerOwnerStatusResult;
    let membersSnapshot: Awaited<ReturnType<DesktopHost["readStockHostMembersSnapshot"]>>;
    try {
      [brokerStatus, membersSnapshot] = await Promise.all([
        callAuthenticatedOwnerSocket<BrokerOwnerStatusResult>(
          socket, token, "status", {}, 1_500, signal,
        ),
        this.readStockHostMembersSnapshot(pinned, workspaceId, verified, token, signal, bypassCache),
      ]);
    } catch {
      return null;
    }
    if (
      !membersSnapshot ||
      signal.aborted ||
      !pinned.isCurrent(workspaceId) ||
      this.embeddedHost !== host ||
      host.getVerifiedOwnerSocketPath() !== socket ||
      host.getOwnerAuthToken() !== token
    ) {
      return null;
    }
    const isOwnerMember = (rows: readonly unknown[]): boolean =>
      rows.map(stockRecord).find((row) => row?.user_id === pinned.userId && !row.revoked_at)?.role === "owner";
    if (!isOwnerMember(membersSnapshot.members)) return null;
    let effectiveCachedAtMs = membersSnapshot.cachedAtMs;
    const latestHighWater = this.readStockHostMembersHighWater(membersSnapshot.generation, membersSnapshot.cacheKey);
    if (membersSnapshot.generation !== this.stockBindingCloudCacheGeneration) {
      return null;
    }
    if (membersSnapshot.publishedSeq < latestHighWater) {
      const latestCache = this.readFreshStockHostMembersCache(
        membersSnapshot.generation,
        membersSnapshot.cacheKey,
        latestHighWater,
      );
      if (!latestCache || !isOwnerMember(latestCache.members)) {
        return null;
      }
      effectiveCachedAtMs = latestCache.cachedAtMs;
    }
    const liveStatus = this.readEmbeddedHostStatus();
    const verifiedAfter = this.resolveVerifiedHostIdentity(pinned.userId);
    if (
      !liveStatus ||
      liveStatus.state !== "running" ||
      !isAllowedLocalHostMode(liveStatus.mode) ||
      !verifiedAfter ||
      verifiedAfter.ownerUserId !== verified.ownerUserId ||
      verifiedAfter.deviceId !== verified.deviceId ||
      verifiedAfter.deviceGeneration !== verified.deviceGeneration ||
      brokerStatus.owner_user_id?.trim().toLowerCase() !== verifiedAfter.ownerUserId ||
      brokerStatus.device_id?.trim().toLowerCase() !== verifiedAfter.deviceId ||
      brokerStatus.device_generation !== verifiedAfter.deviceGeneration
    ) {
      return null;
    }
    const installationKey = this.installationKeys.approvedMetadata(pinned.userId, brokerStatus);
    if (!installationKey?.keyId) return null;
    try {
      const paths = assertDesktopProviderEnrollment(verifiedAfter.stateDir, {
        ownerUserId: verifiedAfter.ownerUserId,
        deviceId: verifiedAfter.deviceId,
        deviceGeneration: verifiedAfter.deviceGeneration,
        keyId: installationKey.keyId,
      });
      const policy = validateHostPolicy(readPrivateBrokerJsonSync(paths.policyPath));
      if (
        signal.aborted ||
        !pinned.isCurrent(workspaceId) ||
        host.getOwnerAuthToken() !== token ||
        membersSnapshot.generation !== this.stockBindingCloudCacheGeneration
      ) {
        return null;
      }
      const postHighWater = this.readStockHostMembersHighWater(membersSnapshot.generation, membersSnapshot.cacheKey);
      if (membersSnapshot.publishedSeq < postHighWater) {
        const latestCache = this.readFreshStockHostMembersCache(
          membersSnapshot.generation,
          membersSnapshot.cacheKey,
          postHighWater,
        );
        if (!latestCache || !isOwnerMember(latestCache.members)) {
          return null;
        }
        effectiveCachedAtMs = latestCache.cachedAtMs;
      }
      return recordStockBindingSnapshotTimestamp({
        kind: "host",
        ownerId: verifiedAfter.ownerUserId,
        workspaceId,
        seatId: "",
        projectId: "",
        threadId: "",
        engineId: "local",
        deviceId: verifiedAfter.deviceId,
        deviceGeneration: verifiedAfter.deviceGeneration,
        bindingId: "",
        epoch: 0,
        role: "owner",
        canWrite: true,
        localOwner: true,
        keyId: installationKey.keyId,
        allowedProviders: [...policy.allowed_providers],
      }, effectiveCachedAtMs);
    } catch {
      return null;
    }
  }

  private readEmbeddedHostStatus(): DesktopLocalHostStatus | null {
    if (!this.embeddedHost || typeof this.embeddedHost.getStatus !== "function") {
      return null;
    }
    return this.embeddedHost.getStatus();
  }

  /**
   * Verify live local host owner, deviceId, and deviceGeneration against BOTH the
   * running supervisor status AND the persisted host identity/enrollment files on disk.
   * Never synthesizes fallback identities or generations; returns `null` (fail-closed)
   * on missing owner, unavailable/stopped status, or stale/mismatched generation.
   */
  private resolveVerifiedHostIdentity(expectedOwnerUserId: string): {
    readonly stateDir: string;
    readonly ownerUserId: string;
    readonly deviceId: string;
    readonly deviceGeneration: number;
  } | null {
    const host = this.embeddedHost;
    const stateDir = host ? this.effectiveLocalHostStateDir(host) : undefined;
    if (!stateDir) return null;
    const status = this.readEmbeddedHostStatus();
    if (!status || status.state !== "running") return null;
    const expectedOwner = expectedOwnerUserId.trim().toLowerCase();
    const statusOwner = typeof status.ownerUserId === "string" ? status.ownerUserId.trim().toLowerCase() : "";
    const statusDeviceId = typeof status.deviceId === "string" ? status.deviceId.trim().toLowerCase() : "";
    const statusGen = status.deviceGeneration;
    if (
      !expectedOwner ||
      !statusOwner ||
      statusOwner !== expectedOwner ||
      !statusDeviceId ||
      typeof statusGen !== "number" ||
      !Number.isSafeInteger(statusGen) ||
      statusGen < 1
    ) {
      return null;
    }
    try {
      const paths = resolveHostStatePaths(stateDir);
      const identity = readHostIdentityFile(paths);
      const enrollment = readHostEnrollmentFile(paths);
      if (!identity || !enrollment) return null;
      if (
        enrollment.owner_user_id.trim().toLowerCase() !== expectedOwner ||
        identity.deviceId.trim().toLowerCase() !== statusDeviceId ||
        enrollment.device_id.trim().toLowerCase() !== statusDeviceId ||
        identity.deviceGeneration !== statusGen ||
        enrollment.device_generation !== statusGen
      ) {
        return null;
      }
    } catch {
      return null;
    }
    return {
      stateDir,
      ownerUserId: statusOwner,
      deviceId: statusDeviceId,
      deviceGeneration: statusGen,
    };
  }

  /**
   * Derive approved stdio workspace roots strictly from the current host-owner's
   * validated `policy.json` (`allowed_workspace_roots`), returning `[]` whenever
   * owner, running host status, deviceId, or deviceGeneration is unverified or stale.
   */
  private resolveApprovedMcpWorkspaceRoots(): readonly string[] {
    const active = this.accounts.getActiveAccount();
    if (!active) return [];
    const verified = this.resolveVerifiedHostIdentity(active.userId);
    if (!verified) return [];
    try {
      const policy = validateHostPolicy(
        readPrivateBrokerJsonSync(resolveHostStatePaths(verified.stateDir).policyPath),
      );
      return [...policy.allowed_workspace_roots];
    } catch {
      return [];
    }
  }

  /**
   * Start (or return) the loopback-only authenticated provider MCP issuance bridge
   * passed to the packaged `commonswarm-engine` over private inherited pipe FD 4.
   * Every provider launched by the packaged engine obtains its scoped MCP endpoint
   * and Bearer token directly from THIS `DesktopHost.mcpGateway` policy instance.
   */
  async ensureProviderMcpIssuanceBridge(): Promise<ProviderMcpIssuancePipeConfig> {
    if (this.providerMcpIssuanceBridge) {
      return {
        endpoint: this.providerMcpIssuanceBridge.endpoint,
        authToken: this.providerMcpIssuanceBridge.authToken,
      };
    }
    const authToken = randomBytes(32).toString("base64url");
    const expectedAuthBuf = Buffer.from(`Bearer ${authToken}`, "utf8");
    const server = createHttpServer(async (req, res) => {
      const sendJson = (status: number, body: unknown) => {
        if (res.writableEnded || res.destroyed) return;
        res.writeHead(status, {
          "content-type": "application/json",
          "cache-control": "no-store",
          connection: "close",
        });
        res.end(JSON.stringify(body));
      };
      const localPort = (server.address() as AddressInfo | null)?.port ?? 0;
      const ingressCheck = validateLocalOwnerManagementHttpRequest({
        remoteAddress: req.socket.remoteAddress,
        localPort,
        headers: req.headers,
      });
      if (!ingressCheck.ok || req.headers.origin !== undefined) {
        sendJson(403, { error: "forbidden_ingress" });
        return;
      }
      if (req.method !== "POST") {
        sendJson(405, { error: "method_not_allowed" });
        return;
      }
      const rawAuth = req.headersDistinct.authorization;
      const suppliedAuth = rawAuth && rawAuth.length === 1 ? rawAuth[0] ?? "" : "";
      const suppliedBuf = Buffer.from(suppliedAuth, "utf8");
      if (
        suppliedBuf.length !== expectedAuthBuf.length ||
        !timingSafeEqual(suppliedBuf, expectedAuthBuf)
      ) {
        sendJson(401, { error: "unauthorized" });
        return;
      }
      if (
        req.url !== "/internal/provider-mcp/issue" &&
        req.url !== "/internal/provider-mcp/revoke"
      ) {
        sendJson(404, { error: "not_found" });
        return;
      }

      const MAX_BODY = 16 * 1024;
      let rawBody: string;
      try {
        rawBody = await new Promise<string>((resolveBody, rejectBody) => {
          const chunks: Buffer[] = [];
          let total = 0;
          req.on("data", (chunk: Buffer) => {
            total += chunk.byteLength;
            if (total > MAX_BODY) {
              req.destroy();
              rejectBody(new Error("payload_too_large"));
              return;
            }
            chunks.push(chunk);
          });
          req.on("error", rejectBody);
          req.on("end", () => resolveBody(Buffer.concat(chunks).toString("utf8")));
        });
      } catch {
        sendJson(413, { error: "payload_too_large" });
        return;
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(rawBody || "{}");
      } catch {
        sendJson(400, { error: "invalid_json" });
        return;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        sendJson(400, { error: "invalid_payload" });
        return;
      }
      const payload = parsed as Record<string, unknown>;

      if (req.url === "/internal/provider-mcp/revoke") {
        const threadId = typeof payload.threadId === "string" && payload.threadId.trim()
          ? payload.threadId.trim()
          : undefined;
        const providerSessionId =
          typeof payload.providerSessionId === "string" && payload.providerSessionId.trim()
            ? payload.providerSessionId.trim()
            : undefined;
        const all = payload.all === true;
        const revoked = this.mcpGateway.revokeProviderTokensByMatch({
          ...(threadId ? { threadId } : {}),
          ...(providerSessionId ? { providerSessionId } : {}),
          ...(all ? { all: true } : {}),
        });
        const wakeRevoked = this.channelWakeMcp?.revoke(threadId, providerSessionId, all) ?? 0;
        sendJson(200, { ok: true, revoked: revoked + wakeRevoked });
        return;
      }

      const threadId = typeof payload.threadId === "string" ? payload.threadId.trim() : "";
      const providerSessionId =
        typeof payload.providerSessionId === "string" && payload.providerSessionId.trim()
          ? payload.providerSessionId.trim()
          : undefined;
      if (!threadId || threadId.length > 256) {
        sendJson(400, { error: "invalid_thread_id" });
        return;
      }
      try {
        const wake = await this.channelWakeMcp?.issue(threadId, providerSessionId);
        if (wake) {
          sendJson(200, { channelWakeOnly: true, endpoint: wake.endpoint, authorizationHeader: `Bearer ${wake.token}`, expiresAtMs: wake.expiresAtMs });
          return;
        }
        const pinned = this.accounts.pinContext();
        if (!pinned) {
          sendJson(403, { error: "host_identity_unverified", message: "Active owner account required." });
          return;
        }
        const issued = await this.issueScopedProviderMcpSession(pinned, threadId, {
          ...(providerSessionId ? { providerSessionId } : {}),
        });
        sendJson(200, issued === null ? { disposition: "owner_private" } : {
          endpoint: issued.endpoint,
          authorizationHeader: `Bearer ${issued.token}`,
          expiresAtMs: issued.expiresAtMs,
        });
      } catch (err) {
        const code = err instanceof DesktopIpcSecurityError ? err.code : "issuance_denied";
        const message = err instanceof Error ? err.message : "Provider credential issuance denied.";
        sendJson(403, { error: code, message });
      }
    });
    server.on("connect", (_req, sock) => sock.destroy());
    server.on("upgrade", (_req, sock) => sock.destroy());
    await new Promise<void>((resolveListen, rejectListen) => {
      server.once("error", rejectListen);
      server.listen(0, "127.0.0.1", () => {
        server.off("error", rejectListen);
        resolveListen();
      });
    });
    server.unref();
    const { port } = server.address() as AddressInfo;
    const endpoint = `http://127.0.0.1:${port}/internal/provider-mcp/issue`;
    this.providerMcpIssuanceBridge = {
      endpoint,
      authToken,
      close: () =>
        new Promise<void>((resolveClose, rejectClose) => {
          server.close((err) => (err ? rejectClose(err) : resolveClose()));
          server.closeAllConnections();
        }),
    };
    return { endpoint, authToken };
  }

  private async stopProviderMcpIssuanceBridge(): Promise<void> {
    const active = this.providerMcpIssuanceBridge;
    this.providerMcpIssuanceBridge = null;
    if (active) {
      await active.close();
    }
  }

  /**
   * Bind an authorized provider thread to its exact verified `(ownerUserId, deviceId,
   * deviceGeneration, workspaceId)` scope (plus optional `bindingId`/`bindingEpoch`) at
   * launch time. Issuance ALWAYS still verifies against the live broker over authenticated
   * owner IPC so quarantined, unfinalized, or fenced bindings are never authorized.
   */
  bindAuthorizedProviderThread(
    pinned: PinnedAccountContext,
    threadId: string,
    options?: { readonly workspaceId?: string; readonly bindingId?: string; readonly bindingEpoch?: number },
  ): McpScopeBinding {
    const normalizedThreadId = threadId.trim();
    if (!normalizedThreadId || normalizedThreadId.length > 256) {
      throw new DesktopIpcSecurityError("invalid_payload", "A valid threadId is required for provider thread binding.");
    }
    const targetWorkspaceId = (options?.workspaceId ?? pinned.workspaceId ?? "").trim();
    if (!targetWorkspaceId) {
      throw new DesktopIpcSecurityError("invalid_payload", "A workspaceId is required for provider thread binding.");
    }
    assertPinnedContextCurrent(pinned, targetWorkspaceId);
    const verified = this.resolveVerifiedHostIdentity(pinned.userId);
    if (!verified) {
      throw new DesktopIpcSecurityError(
        "host_identity_unverified",
        "Local host owner, device, and generation must be verified before binding a provider thread.",
      );
    }
    const normalizedWorkspaceId = targetWorkspaceId.toLowerCase();
    const normalizedBindingId = options?.bindingId?.trim().toLowerCase() || undefined;
    const bindingEpoch =
      typeof options?.bindingEpoch === "number" && Number.isSafeInteger(options.bindingEpoch) && options.bindingEpoch >= 1
        ? options.bindingEpoch
        : undefined;
    const existing = this.authorizedThreadBindings.get(normalizedThreadId);
    if (
      existing &&
      (existing.ownerUserId !== verified.ownerUserId ||
        existing.deviceId !== verified.deviceId ||
        existing.deviceGeneration !== verified.deviceGeneration ||
        existing.workspaceId !== normalizedWorkspaceId ||
        existing.bindingId !== normalizedBindingId ||
        existing.bindingEpoch !== bindingEpoch)
    ) {
      this.mcpGateway.revokeProviderTokensByMatch({ threadId: normalizedThreadId });
    }
    const binding = {
      ownerUserId: verified.ownerUserId,
      deviceId: verified.deviceId,
      deviceGeneration: verified.deviceGeneration,
      workspaceId: normalizedWorkspaceId,
      ...(normalizedBindingId ? { bindingId: normalizedBindingId } : {}),
      ...(bindingEpoch !== undefined ? { bindingEpoch } : {}),
    };
    this.authorizedThreadBindings.set(normalizedThreadId, binding);
    return {
      ownerUserId: binding.ownerUserId,
      deviceId: binding.deviceId,
      deviceGeneration: binding.deviceGeneration,
      workspaceId: binding.workspaceId,
    };
  }

  unbindAuthorizedProviderThread(threadId: string): boolean {
    const normalizedThreadId = threadId.trim();
    if (!normalizedThreadId) return false;
    const removed = this.authorizedThreadBindings.delete(normalizedThreadId);
    this.mcpGateway.revokeProviderTokensByMatch({ threadId: normalizedThreadId });
    void this.previewPanel.teardownThread(normalizedThreadId, "thread_unbound").catch(() => {});
    return removed;
  }

  /**
   * Resolve and verify the exact committed, unfenced live binding for `threadId` via
   * authenticated local broker owner IPC (`resolve_live_thread_binding` over verified
   * `owner.sock` with per-boot `owner_auth_token`). Never trusts raw `bindings.json`
   * (which can contain quarantined unfinalized rows from an interrupted bind).
   */
  private async resolveAuthorizedThreadScope(
    threadId: string,
    verified: {
      readonly stateDir: string;
      readonly ownerUserId: string;
      readonly deviceId: string;
      readonly deviceGeneration: number;
    },
    expectedTransport?: {
      readonly socketPath: string;
      readonly ownerAuthToken: string | null;
    },
  ): Promise<{
    readonly scope: McpScopeBinding;
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly socketPath: string;
    readonly ownerAuthToken: string | null;
  } | null> {
    const normalizedThreadId = threadId.trim();
    if (!normalizedThreadId) {
      throw new DesktopIpcSecurityError("thread_binding_missing", "Provider threadId is required.");
    }
    const memBinding = this.authorizedThreadBindings.get(normalizedThreadId);
    if (memBinding) {
      if (
        memBinding.ownerUserId !== verified.ownerUserId ||
        memBinding.deviceId !== verified.deviceId ||
        memBinding.deviceGeneration !== verified.deviceGeneration
      ) {
        throw new DesktopIpcSecurityError(
          "thread_binding_mismatch",
          "Authorized thread binding does not match the current verified owner, device, or generation.",
        );
      }
    }

    const host = this.embeddedHost;
    const socketPath =
      host && typeof host.getVerifiedOwnerSocketPath === "function"
        ? host.getVerifiedOwnerSocketPath()
        : null;
    const ownerAuthToken =
      host && typeof host.getOwnerAuthToken === "function"
        ? host.getOwnerAuthToken()
        : null;
    const status = this.readEmbeddedHostStatus();
    if (!socketPath || (status?.mode === "embedded" && !ownerAuthToken)) {
      throw new DesktopIpcSecurityError(
        "broker_unavailable",
        "Verified local broker owner IPC is unavailable; refusing provider credential issuance.",
      );
    }
    if (
      expectedTransport &&
      (socketPath !== expectedTransport.socketPath || ownerAuthToken !== expectedTransport.ownerAuthToken)
    ) {
      throw new DesktopIpcSecurityError(
        "host_identity_changed",
        "Local broker owner IPC transport changed before provider credential issuance.",
      );
    }

    const brokerIpc = this.onboardingBrokerIpc ?? defaultBrokerOwnerIpcPort;
    if (typeof brokerIpc.resolveLiveThreadBinding !== "function") {
      throw new DesktopIpcSecurityError(
        "broker_unavailable",
        "Local broker owner IPC does not support live thread binding verification.",
      );
    }

    let resolution;
    try {
      resolution = await brokerIpc.resolveLiveThreadBinding(socketPath, ownerAuthToken, normalizedThreadId);
    } catch {
      throw new DesktopIpcSecurityError(
        "broker_unavailable",
        "Failed to verify live committed thread binding over authenticated local broker IPC.",
      );
    }

    const brokerOwner = typeof resolution?.owner_user_id === "string" ? resolution.owner_user_id.trim().toLowerCase() : "";
    const brokerDeviceId = typeof resolution?.device_id === "string" ? resolution.device_id.trim().toLowerCase() : "";
    const brokerGen = resolution?.device_generation;
    if (
      !brokerOwner ||
      brokerOwner !== verified.ownerUserId ||
      !brokerDeviceId ||
      brokerDeviceId !== verified.deviceId ||
      typeof brokerGen !== "number" ||
      !Number.isSafeInteger(brokerGen) ||
      brokerGen !== verified.deviceGeneration
    ) {
      throw new DesktopIpcSecurityError(
        "thread_binding_mismatch",
        "Live broker owner, device, or generation does not match verified Desktop host identity.",
      );
    }

    const liveBinding = resolution.binding;
    if (liveBinding && (resolution.private_thread !== undefined || resolution.error_code !== undefined)) {
      throw new DesktopIpcSecurityError("thread_binding_ambiguous", "Broker returned conflicting thread authority.");
    }
    if (!liveBinding) {
      const privateThread = resolution.private_thread;
      if (!memBinding && resolution.binding === null && resolution.error_code === undefined &&
          privateThread?.engine_thread_id === normalizedThreadId &&
          typeof privateThread.project_id === "string" && privateThread.project_id.trim() &&
          typeof privateThread.canonical_root === "string" && privateThread.canonical_root.trim()) {
        return null;
      }
      const code = resolution.error_code ?? "thread_binding_missing";
      throw new DesktopIpcSecurityError(
        code,
        `Live broker refused provider thread binding (${code}); refusing credential issuance.`,
      );
    }

    const bindingId = typeof liveBinding.binding_id === "string" ? liveBinding.binding_id.trim().toLowerCase() : "";
    const bindingEpoch = liveBinding.binding_epoch;
    const liveWorkspaceId = typeof liveBinding.workspace_id === "string" ? liveBinding.workspace_id.trim().toLowerCase() : "";
    const liveThreadId = typeof liveBinding.engine_thread_id === "string" ? liveBinding.engine_thread_id.trim() : "";
    if (
      !bindingId ||
      typeof bindingEpoch !== "number" ||
      !Number.isSafeInteger(bindingEpoch) ||
      bindingEpoch < 1 ||
      !liveWorkspaceId ||
      liveThreadId !== normalizedThreadId
    ) {
      throw new DesktopIpcSecurityError(
        "thread_binding_mismatch",
        "Live broker returned an invalid thread binding identity or epoch.",
      );
    }

    if (memBinding) {
      if (
        memBinding.workspaceId !== liveWorkspaceId ||
        (memBinding.bindingId !== undefined && memBinding.bindingId !== bindingId) ||
        (memBinding.bindingEpoch !== undefined && memBinding.bindingEpoch !== bindingEpoch)
      ) {
        throw new DesktopIpcSecurityError(
          "thread_binding_mismatch",
          "Authorized desktop thread launch binding disagrees with live broker binding identity or epoch.",
        );
      }
    }

    return {
      scope: {
        ownerUserId: verified.ownerUserId,
        deviceId: verified.deviceId,
        deviceGeneration: verified.deviceGeneration,
        workspaceId: liveWorkspaceId,
      },
      bindingId,
      bindingEpoch,
      socketPath,
      ownerAuthToken,
    };
  }

  /**
   * Live broker binding-authority check invoked by `HostMcpGatewayService` before
   * `tools/list`, before `tools/call`, and again after async upstream/stdio work
   * before releasing results. Enforces exact `(ownerUserId, deviceId, deviceGeneration,
   * workspaceId, bindingId, bindingEpoch)` continuity against authenticated `owner.sock` IPC.
   */
  private async verifyLiveProviderMcpSessionAuthority(session: ScopedProviderSession): Promise<boolean> {
    if (
      !session.bindingId ||
      typeof session.bindingEpoch !== "number" ||
      !Number.isSafeInteger(session.bindingEpoch) ||
      session.bindingEpoch < 1 ||
      !session.threadId.trim()
    ) {
      return false;
    }
    const active = this.accounts.getActiveAccount();
    const activeWorkspaceId = this.accounts.getActiveWorkspaceId()?.trim().toLowerCase() ?? "";
    if (
      !active ||
      active.userId.trim().toLowerCase() !== session.scope.ownerUserId ||
      !activeWorkspaceId ||
      activeWorkspaceId !== session.scope.workspaceId
    ) {
      return false;
    }
    const verified = this.resolveVerifiedHostIdentity(active.userId);
    if (
      !verified ||
      verified.ownerUserId !== session.scope.ownerUserId ||
      verified.deviceId !== session.scope.deviceId ||
      verified.deviceGeneration !== session.scope.deviceGeneration
    ) {
      return false;
    }
    try {
      const live = await this.resolveAuthorizedThreadScope(session.threadId, verified);
      return (
        live !== null && live.scope.ownerUserId === session.scope.ownerUserId &&
        live.scope.deviceId === session.scope.deviceId &&
        live.scope.deviceGeneration === session.scope.deviceGeneration &&
        live.scope.workspaceId === session.scope.workspaceId &&
        live.bindingId === session.bindingId &&
        live.bindingEpoch === session.bindingEpoch
      );
    } catch {
      return false;
    }
  }

  /**
   * Issue a live scoped provider MCP session bound to the thread's live committed,
   * unfenced broker binding `(ownerUserId, deviceId, deviceGeneration, workspaceId,
   * bindingId, bindingEpoch)` and pointing at THIS `DesktopHost.mcpGateway`'s trusted
   * `startProviderMcpTransport` endpoint. Verifies via authenticated broker IPC BOTH
   * before and after bridge startup before minting any token.
   */
  async issueScopedProviderMcpSession(
    pinned: PinnedAccountContext,
    threadId: string,
    options?: number | { readonly ttlMs?: number; readonly providerSessionId?: string },
  ): Promise<{
    readonly endpoint: string;
    readonly token: string;
    readonly scope: McpScopeBinding;
    readonly threadId: string;
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly expiresAtMs: number;
  } | null> {
    assertPinnedContextCurrent(pinned);
    const activeWorkspaceId = pinned.workspaceId?.trim().toLowerCase();
    const before = this.resolveVerifiedHostIdentity(pinned.userId);
    if (!before) {
      throw new DesktopIpcSecurityError(
        "host_identity_unverified",
        "Local host owner, device, and generation must be verified before issuing provider MCP credentials.",
      );
    }
    const beforeResolved = await this.resolveAuthorizedThreadScope(threadId, before);
    assertPinnedContextCurrent(pinned);
    if (beforeResolved === null) {
      const current = this.resolveVerifiedHostIdentity(pinned.userId);
      if (!current || current.ownerUserId !== before.ownerUserId || current.deviceId !== before.deviceId ||
          current.deviceGeneration !== before.deviceGeneration) {
        throw new DesktopIpcSecurityError("host_identity_changed", "Local host identity changed during private thread verification.");
      }
      return null;
    }
    if (beforeResolved.scope.workspaceId !== activeWorkspaceId) {
      throw new DesktopIpcSecurityError(
        "thread_workspace_mismatch",
        "Provider thread is bound to a different workspace than the active Desktop workspace.",
      );
    }

    const { endpoint } = await this.mcpGateway.startTrustedProviderMcpBridge();
    // Recheck pinned context, live device identity/generation, and live committed broker binding
    // (including exact bindingId & bindingEpoch) AFTER async bridge startup.
    assertPinnedContextCurrent(pinned);
    const after = this.resolveVerifiedHostIdentity(pinned.userId);
    if (
      !after ||
      after.ownerUserId !== before.ownerUserId ||
      after.deviceId !== before.deviceId ||
      after.deviceGeneration !== before.deviceGeneration
    ) {
      await this.fenceMcpGatewayOnContextChange();
      throw new DesktopIpcSecurityError(
        "host_identity_changed",
        "Local host owner, device, or generation changed before provider MCP credential issuance.",
      );
    }
    const afterResolved = await this.resolveAuthorizedThreadScope(threadId, after, {
      socketPath: beforeResolved.socketPath,
      ownerAuthToken: beforeResolved.ownerAuthToken,
    });
    assertPinnedContextCurrent(pinned);
    if (
      !afterResolved || afterResolved.scope.workspaceId !== beforeResolved.scope.workspaceId ||
      afterResolved.scope.workspaceId !== activeWorkspaceId ||
      afterResolved.bindingId !== beforeResolved.bindingId ||
      afterResolved.bindingEpoch !== beforeResolved.bindingEpoch
    ) {
      await this.fenceMcpGatewayOnContextChange();
      throw new DesktopIpcSecurityError(
        "thread_binding_changed",
        "Live committed provider thread binding or epoch changed before provider MCP credential issuance.",
      );
    }
    const ttlMs = typeof options === "number" ? options : options?.ttlMs;
    const providerSessionId = typeof options === "object" ? options.providerSessionId : undefined;
    this.mcpGateway.setActiveContextScope(afterResolved.scope);
    const session = this.mcpGateway.issueScopedProviderToken({
      scope: afterResolved.scope,
      threadId: threadId.trim(),
      bindingId: afterResolved.bindingId,
      bindingEpoch: afterResolved.bindingEpoch,
      ...(providerSessionId ? { providerSessionId } : {}),
      ...(ttlMs !== undefined ? { ttlMs } : {}),
    });
    return {
      endpoint,
      token: session.token,
      scope: session.scope,
      threadId: session.threadId,
      bindingId: afterResolved.bindingId,
      bindingEpoch: afterResolved.bindingEpoch,
      expiresAtMs: session.expiresAtMs,
    };
  }

  private resolveMcpScope(pinned: PinnedAccountContext): McpScopeBinding {
    if (!pinned.workspaceId) {
      throw new DesktopIpcSecurityError("invalid_payload", "Select a workspace before managing connectors.");
    }
    const verified = this.resolveVerifiedHostIdentity(pinned.userId);
    if (!verified) {
      throw new DesktopIpcSecurityError(
        "host_identity_unverified",
        "Local host owner, device, and generation must be verified before managing connectors.",
      );
    }
    return {
      ownerUserId: verified.ownerUserId,
      deviceId: verified.deviceId,
      deviceGeneration: verified.deviceGeneration,
      workspaceId: pinned.workspaceId,
    };
  }

  private buildLocalMcpActor(
    pinned: PinnedAccountContext,
    options: { readonly trustedOwnerInteraction?: boolean; readonly localNativeOwnerConfirmed?: boolean } = {},
  ): McpManagementActor {
    const scope = this.resolveMcpScope(pinned);
    return {
      kind: "local_owner",
      trustSource: "local_owner_ipc",
      ownerUserId: scope.ownerUserId,
      deviceId: scope.deviceId,
      deviceGeneration: scope.deviceGeneration,
      workspaceId: scope.workspaceId,
      sessionId: this.mcpSessionId,
      trustedOwnerInteraction: Boolean(options.trustedOwnerInteraction),
      localNativeOwnerConfirmed: Boolean(options.localNativeOwnerConfirmed),
    };
  }

  private projectMcpConnectorView(scope: McpScopeBinding, connector: McpConnectorConfig, stock = false): McpConnectorView {
    const tokenSummary =
      connector.transport === "https"
        ? this.mcpGateway.vault.getSummary(scope, connector.connectorId)
        : null;
    const discovered = this.mcpGateway.policyEngine.getDiscoveredTools(connector.connectorId);
    const tools = discovered.map((tool) => {
      const grant = this.mcpGateway.policyEngine.getToolGrant(scope, connector.connectorId, tool.toolName);
      const effectiveGrant: McpToolGrantMode =
        grant && grant.revokedAtMs === undefined && grant.schemaRevision === tool.schemaRevision
          ? grant.state
          : "denied";
      return {
        toolName: tool.toolName,
        title: stock ? tool.toolName : tool.title,
        description: stock ? "" : tool.description,
        schemaRevision: tool.schemaRevision,
        sensitiveEffect: tool.sensitiveEffect,
        grant: effectiveGrant,
      };
    });
    if (connector.transport === "https") {
      return {
        connectorId: connector.connectorId,
        name: connector.name,
        label: connector.label,
        transport: "https",
        ...(stock ? { endpointUrl: new URL(connector.endpointUrl).origin } : {
          endpointUrl: connector.endpointUrl, issuer: connector.issuer, resource: connector.resource,
        }),
        enabled: connector.enabled,
        authenticated: Boolean(tokenSummary?.authenticated),
        scopes: connector.scopes,
        tools,
      };
    }
    return {
      connectorId: connector.connectorId,
      name: connector.name,
      label: connector.label,
      transport: "stdio",
      ...(stock ? {} : { executablePath: connector.executablePath, cwd: connector.cwd }),
      enabled: connector.enabled,
      authenticated: true,
      scopes: [],
      tools,
    };
  }

  private resolveConnectorOAuthEndpoints(
    connector: Extract<McpConnectorConfig, { transport: "https" }>,
    overrides: { readonly authorizationEndpoint?: string; readonly tokenEndpoint?: string; readonly clientId?: string },
  ): { readonly authorizationEndpoint: string; readonly tokenEndpoint: string; readonly clientId: string } {
    const presetEndpoints: Record<string, { auth: string; token: string; clientId: string }> = {
      github: {
        auth: "https://github.com/login/oauth/authorize",
        token: "https://github.com/login/oauth/access_token",
        clientId: "commonswarm-desktop-github",
      },
      linear: {
        auth: "https://linear.app/oauth/authorize",
        token: "https://linear.app/oauth/token",
        clientId: "commonswarm-desktop-linear",
      },
    };
    const presetMatch = connector.presetId ? presetEndpoints[connector.presetId] : undefined;
    const baseIssuer = connector.issuer.replace(/\/+$/, "");
    return {
      authorizationEndpoint: overrides.authorizationEndpoint?.trim() || presetMatch?.auth || `${baseIssuer}/authorize`,
      tokenEndpoint: overrides.tokenEndpoint?.trim() || presetMatch?.token || `${baseIssuer}/token`,
      clientId: overrides.clientId?.trim() || connector.clientId || presetMatch?.clientId || `commonswarm-desktop-${connector.name}`,
    };
  }

  private async closeActiveMcpOAuthLoopback(): Promise<void> {
    const active = this.activeMcpOAuthLoopback;
    this.activeMcpOAuthLoopback = null;
    if (active) {
      await active.handle.close();
    }
  }

  private async fenceMcpGatewayOnContextChange(): Promise<void> {
    const active = this.accounts.getActiveAccount();
    const activeWorkspaceId = this.accounts.getActiveWorkspaceId();
    const verified = active && activeWorkspaceId ? this.resolveVerifiedHostIdentity(active.userId) : null;
    if (active && activeWorkspaceId && verified) {
      this.mcpGateway.setActiveContextScope({
        ownerUserId: verified.ownerUserId,
        deviceId: verified.deviceId,
        deviceGeneration: verified.deviceGeneration,
        workspaceId: activeWorkspaceId,
      });
    } else {
      // Signed out, no workspace selected, or host identity unverified: fence every active scope immediately.
      this.mcpGateway.setActiveContextScope({
        ownerUserId: "__unverified__",
        deviceId: "__none__",
        deviceGeneration: 1,
        workspaceId: "__none__",
      });
    }
    await Promise.all([
      this.previewPanel.teardownAll("context_changed"),
      this.closeActiveMcpOAuthLoopback(),
    ]);
  }

  private closeProviderSession() {
    const session = this.providerSession;
    if (!session) return;
    this.providerSession = undefined;
    session.abort.abort();
    this.onProjectProviders?.({ sessionId: session.id, closed: true });
  }

  private localProviderTarget(req: Record<string, unknown>) {
    const context = parseAuthoritativeClaim(req.context);
    const pinned = assertAuthoritativeState(this.accounts, context);
    const host = this.embeddedHost;
    const { projectId, deviceId, deviceGeneration } = req;
    if (!context.workspaceId || typeof projectId !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,255}$/.test(projectId) ||
        projectId in Object.prototype || typeof deviceId !== "string" || typeof deviceGeneration !== "number" ||
        !Number.isSafeInteger(deviceGeneration) || deviceGeneration < 1) {
      throw new DesktopIpcSecurityError("invalid_payload", "Select a paired host and project.");
    }
    const token = host?.getOwnerAuthToken();
    if (!host || !token) throw new Error("Select your paired local host first.");
    const verify = async () => {
      const status = await this.getAuthorizedLocalHostStatus(context);
      assertPinnedContextCurrent(pinned);
      if (!this.isLocalOwnerHostMode(host, status.mode) || status.state !== "running" || !status.installationKey ||
          status.ownerUserId !== pinned.userId || status.deviceId !== deviceId || status.deviceGeneration !== deviceGeneration ||
          host.getOwnerAuthToken() !== token) throw new Error("Local host authorization changed.");
      assertDesktopProviderEnrollment(this.effectiveLocalHostStateDir(host),
        { ownerUserId: pinned.userId, deviceId, deviceGeneration, keyId: status.installationKey.keyId });
      return status.installationKey;
    };
    return { projectId, deviceId, deviceGeneration, context, pinned, host, token, verify };
  }

  private async readProviderUsage(raw: unknown) {
    const req = assertStrictPayloadObject(raw, new Set(["context", "deviceId", "deviceGeneration", "projectId"]), "provider usage");
    const { projectId, deviceId, deviceGeneration, pinned, host, token, verify } = this.localProviderTarget(req);
    const key = await verify();
    const socket = host.getVerifiedOwnerSocketPath();
    if (!socket) throw new Error("Local host is unavailable.");
    const client = new BrokerIpcClient(socket, { authField: "owner_auth_token", authToken: token });
    try {
      await client.connect();
      const deadline = setTimeout(() => client.close(), 10_000);
      try {
        const owner = { ownerUserId: pinned.userId, deviceId, deviceGeneration, keyId: key.keyId };
        const snapshot = await client.call<BrokerProviderUsageSnapshot>("read_local_provider_usage", { ...owner, projectId });
        if ((await verify()).keyId !== key.keyId || socket !== host.getVerifiedOwnerSocketPath()) throw new Error("Local pairing changed.");
        const access = authorizeDesktopProviderProject(this.effectiveLocalHostStateDir(host), owner, projectId, snapshot.workspaceRoot);
        return snapshot.providers.map(({ instanceId, ...row }) => {
          if (!access.allowedProviders.includes(row.driver) || !access.allowedProviders.includes(instanceId)) throw new Error("Provider access changed.");
          return row;
        });
      } finally { clearTimeout(deadline); }
    } finally { client.close(); }
  }

  private async projectProviderRequest(raw: unknown, open: boolean): Promise<void> {
    const keys = ["context", "deviceId", "deviceGeneration", "projectId", "sessionId", ...(open ? [] : ["provider", "enabled"])];
    const req = assertStrictPayloadObject(raw, new Set(keys), "project provider settings");
    const { projectId, deviceId, deviceGeneration, context, pinned, host, token, verify } = this.localProviderTarget(req);
    const { sessionId, provider, enabled } = req;
    if (typeof sessionId !== "string" || !/^[a-f0-9-]{36}$/i.test(sessionId)) throw new Error("Invalid config session.");
    if (!open) {
      if (typeof provider !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(provider) ||
          provider in Object.prototype || !(typeof enabled === "boolean" || enabled === null)) {
        throw new DesktopIpcSecurityError("invalid_payload", "Select a provider and its project override.");
      }
      const session = this.providerSession;
      const assertView = () => {
        assertPinnedContextCurrent(pinned);
        if (!session || session !== this.providerSession || session.abort.signal.aborted || session.id !== sessionId ||
            session.deviceId !== deviceId || session.deviceGeneration !== deviceGeneration || session.projectId !== projectId ||
            !session.root || !session.keyId || session.pinned.loginId !== context.loginId ||
            !session.pinned.isCurrent(context.workspaceId) || host.getOwnerAuthToken() !== token) {
          throw new DesktopIpcSecurityError("provider_session_denied", "Open this project's provider settings again.");
        }
        return session;
      };
      assertView();
      const key = await verify();
      assertView();
      const authorize = (root: string) => {
        const live = assertView();
        if (live.keyId !== key.keyId) throw new Error("The installation key changed.");
        const access = authorizeDesktopProviderProject(this.effectiveLocalHostStateDir(host),
          { ownerUserId: pinned.userId, deviceId, deviceGeneration, keyId: key.keyId }, projectId, root);
        if (live.root !== access.workspaceRoot) throw new Error("The authorized host project changed.");
        return access.allowedProviders;
      };
      await host.withOwnerEngineTransport(["orchestration:read", "settings:write"],
        transport => setProjectProviderOverride(transport, projectId, provider, enabled, authorize));
      assertView();
      return;
    }
    this.closeProviderSession();
    const abort = new AbortController();
    const session: NonNullable<typeof this.providerSession> = {
      id: sessionId, abort, deviceId, deviceGeneration, projectId, pinned, keyId: null, root: null,
    };
    this.providerSession = session;
    try {
      const key = await verify();
      abort.signal.throwIfAborted();
      session.keyId = key.keyId;
      const socket = host.getVerifiedOwnerSocketPath();
      if (!socket) throw new Error("Local host socket is unavailable.");
      const client = new BrokerIpcClient(socket, {
        authField: "owner_auth_token", authToken: token,
        onProjectProviders: snapshot => {
          if (abort.signal.aborted) return;
          if (!pinned.isCurrent(context.workspaceId) || host.getOwnerAuthToken() !== token) {
            this.closeProviderSession();
            return;
          }
          try {
            // The policy, enrollment or folder may have changed in flight.
            const access = authorizeDesktopProviderProject(this.effectiveLocalHostStateDir(host),
              { ownerUserId: pinned.userId, deviceId, deviceGeneration, keyId: key.keyId }, projectId, snapshot.workspaceRoot);
            if ((session.root !== null && session.root !== access.workspaceRoot) ||
                snapshot.providers.some(row => !access.allowedProviders.includes(row.driver) || !access.allowedProviders.includes(row.instanceId))) {
              this.closeProviderSession();
              return;
            }
            session.root = access.workspaceRoot;
            this.onProjectProviders?.({ sessionId, snapshot: { ...snapshot, workspaceRoot: access.workspaceRoot } });
          } catch {
            this.closeProviderSession();
          }
        },
        onDisconnect: () => { if (!abort.signal.aborted) this.closeProviderSession(); },
      });
      abort.signal.addEventListener("abort", () => client.close(), { once: true });
      await client.connect();
      if (abort.signal.aborted) {
        client.close();
        return;
      }
      await client.call("subscribe_project_providers", {
        projectId, deviceId, deviceGeneration, ownerUserId: pinned.userId, keyId: key.keyId,
      });
      abort.signal.throwIfAborted();
      assertPinnedContextCurrent(pinned);
    } catch (error) {
      if (!abort.signal.aborted) this.closeProviderSession();
      throw error;
    }
  }

  async initialize(): Promise<DesktopAuthStateSnapshot> {
    await this.accounts.restorePersistedAccount();
    await this.mcpGateway.startTrustedProviderMcpBridge();
    if (this.embeddedHost && this.autoStartEmbeddedHost) {
      await this.embeddedHost.start();
      // Restore carries no enrollment authority: this can only finish what an earlier interactive
      // sign-in already had the server accept.
      this.scheduleHostAutomation();
    }
    return this.getAuthStateSnapshot();
  }

  getLocalHostStatus(): DesktopLocalHostStatus {
    if (this.embeddedHost) {
      const status = this.embeddedHost.getStatus();
      return this.isLocalEnrollmentRevoked(status.deviceId)
        ? Object.freeze({ ...status, enrollmentRevoked: true })
        : status;
    }
    return Object.freeze({
      mode: "external",
      state: "idle",
      engineBundled: false,
      bundledEngineSha256: null,
      appVersion: "0.0.0",
      deviceId: null,
      deviceGeneration: null,
      ownerUserId: null,
      engineReady: false,
      brokerReady: false,
      relayReady: false,
      upgradeApplied: false,
      errorCode: null,
      errorMessage: null,
      identityPubEd25519: null,
      identitySasFingerprint: null,
      approvedControlKeyIds: Object.freeze([]),
      maxRuntimeMode: null,
    });
  }

  private isLocalEnrollmentRevoked(deviceId: string | null): boolean {
    const active = this.accounts.getActiveAccount();
    if (!active) return false;
    const revoked = this.localEnrollmentRevoked;
    if (revoked && active.loginId === revoked.loginId && (!deviceId || deviceId.toLowerCase() === revoked.deviceId)) {
      return true;
    }
    // The durable record, so a removal the server confirmed is still known after a restart.
    if (!this.embeddedHost) return false;
    try {
      const snapshot = classifyLocalInstall(this.embeddedHost.stateDir);
      return snapshot.block.blocked && snapshot.block.code === "host_revoked" &&
        snapshot.state.kind === "returning" &&
        snapshot.state.ownerUserId === active.userId.toLowerCase() &&
        (!deviceId || deviceId.toLowerCase() === snapshot.state.identity.deviceId.toLowerCase());
    } catch {
      return false;
    }
  }

  /**
   * The server confirmed that `deviceId` was removed. Removal outranks everything recorded
   * locally: it replaces a `stopped_by_owner` choice, it is fenced in memory before the disk is
   * touched, and the host is stopped whether or not the record could be written. A record that
   * could not be written is tried again on every later check.
   */
  private markLocalEnrollmentRevoked(loginId: string, deviceId: string): void {
    const revokedDeviceId = deviceId.toLowerCase();
    this.localEnrollmentRevoked = { loginId, deviceId: revokedDeviceId };
    const host = this.embeddedHost;
    const active = this.accounts.getActiveAccount();
    if (host && active?.loginId === loginId) {
      // The removal applies when the identity installed now is the removed one. State that
      // cannot be read is treated as that identity: the fence is the safe side.
      let installedDeviceId: string | null | undefined;
      let enrolledOwner: string | null | undefined;
      try {
        const paths = resolveHostStatePaths(host.stateDir);
        installedDeviceId = readHostIdentityFile(paths)?.deviceId.toLowerCase() ?? null;
        enrolledOwner = readHostEnrollmentFile(paths)?.owner_user_id?.toLowerCase() ?? null;
      } catch {
        installedDeviceId = undefined;
        enrolledOwner = undefined;
      }
      const sameIdentity = installedDeviceId === undefined || installedDeviceId === revokedDeviceId;
      const sameOwner = enrolledOwner === undefined || enrolledOwner === null || enrolledOwner === active.userId.toLowerCase();
      if (sameIdentity && sameOwner) {
        try {
          // The identity is fenced from here on even when the write fails.
          recordHostRevocation(host.stateDir, {
            ownerUserId: active.userId,
            deviceId: revokedDeviceId,
            nowMs: this.nowMs(),
          });
        } catch {
          // Nothing could be recorded. The mark above holds for this run, and the stop still runs.
        } finally {
          // The server removed this identity. It stays down until the owner sets this Mac up again.
          void host.stop().catch(() => undefined);
        }
      }
    }
    this.onLocalHostStatusChanged?.(this.getLocalHostStatus());
  }

  /** Hosting state for the pinned account, from a closed set of values. */
  private async readLocalHostingStatus(
    pinned: PinnedAccountContext,
    base: DesktopLocalHostStatus,
  ): Promise<DesktopLocalHostingStatus> {
    const host = this.embeddedHost;
    const hostProfile = (host ? this.currentHostMode() : null) ?? "external";
    const only = (
      state: DesktopLocalHostingState,
      own?: { readonly deviceId: string; readonly deviceGeneration: number },
    ): DesktopLocalHostingStatus =>
      Object.freeze({
        state,
        hostProfile,
        ownedByThisAccount: own !== undefined,
        deviceId: own?.deviceId.toLowerCase() ?? null,
        deviceGeneration: own?.deviceGeneration ?? null,
        pairingMode: null,
        pairingModeExplicit: null,
      });
    if (!host) return only("uninitialized");
    const isVerifiedExternal = hostProfile === "external" && base.mode === "external" && host.isLocalOwnerAttached?.() === true;
    if ((hostProfile !== "embedded" || base.mode !== "embedded") && !isVerifiedExternal) {
      // A hardened or unattached external host is not managed here; nothing about its owner is known.
      return only(base.state === "running" ? "running" : "stopped");
    }
    const effectiveStateDir = this.effectiveLocalHostStateDir(host);
    const userId = pinned.userId.toLowerCase();
    retryPendingHostRevocation(effectiveStateDir);
    let snapshot: ReturnType<typeof classifyLocalInstall>;
    try {
      snapshot = classifyLocalInstall(effectiveStateDir);
    } catch {
      return only("ambiguous_state");
    }
    if (snapshot.state.kind === "ambiguous") return only("ambiguous_state");
    if (snapshot.state.kind === "fresh") {
      return only(snapshot.block.blocked ? "ambiguous_state" : "uninitialized");
    }
    // Another account's host, running or not, stopped or not, is one undifferentiated state.
    if (snapshot.state.ownerUserId !== userId) return only("foreign_owner");
    if (snapshot.state.kind === "pending") return only("uninitialized");
    const own = {
      deviceId: snapshot.state.identity.deviceId,
      deviceGeneration: snapshot.state.identity.deviceGeneration,
    };
    if (snapshot.block.blocked) {
      if (snapshot.block.code === "stopped_by_owner") return only("stopped_by_owner", own);
      return snapshot.block.code === "host_revoked" ? only("revoked", own) : only("ambiguous_state");
    }
    if (this.isLocalEnrollmentRevoked(own.deviceId)) return only("revoked", own);
    const socket = base.state === "running" ? host.getVerifiedOwnerSocketPath() : null;
    if (!socket) return only("stopped", own);
    try {
      const broker = await (this.onboardingBrokerIpc ?? defaultBrokerOwnerIpcPort).getStatus(socket);
      if (
        (broker.owner_user_id ?? "").toLowerCase() !== userId ||
        broker.device_id.toLowerCase() !== own.deviceId.toLowerCase() ||
        host.getVerifiedOwnerSocketPath() !== socket
      ) {
        return only("stopped", own);
      }
      const raw = broker as { readonly pairing_mode?: unknown; readonly pairing_mode_explicit?: unknown };
      return Object.freeze({
        ...only("running", own),
        pairingMode: raw.pairing_mode === "account_auto" || raw.pairing_mode === "manual_sas" ? raw.pairing_mode : null,
        pairingModeExplicit: typeof raw.pairing_mode_explicit === "boolean" ? raw.pairing_mode_explicit : null,
      });
    } catch {
      return only("stopped", own);
    }
  }

  /**
   * Run a local owner action as the only writer of this Mac's host installation. `commit` runs
   * after the install was read under the lock and found to be a complete enrollment owned by the
   * calling account, and after the caller's account context was checked again.
   */
  private async withVerifiedLocalOwner<T>(
    pinned: PinnedAccountContext,
    commit: (host: EmbeddedHostSupervisor, snapshot: ReturnType<typeof classifyLocalInstall>, deviceId: string) => Promise<T>,
  ): Promise<T> {
    const host = this.embeddedHost;
    if (!host || this.currentHostMode() !== "embedded") {
      throw new DesktopIpcSecurityError("local_host_unavailable", "This Mac's host is not managed by this app.", 409);
    }
    try {
      return await withInstallationLock(host.stateDir, async () => {
        assertPinnedContextCurrent(pinned);
        const snapshot = classifyLocalInstall(host.stateDir);
        if (snapshot.state.kind !== "returning" || snapshot.state.ownerUserId !== pinned.userId.toLowerCase()) {
          throw new DesktopIpcSecurityError("not_local_owner", "Sign in as the owner of this Mac's host.", 403);
        }
        return await commit(host, snapshot, snapshot.state.identity.deviceId.toLowerCase());
      });
    } catch (error) {
      if (error instanceof InstallationBusyError) {
        throw new DesktopIpcSecurityError("local_host_busy", "This Mac's host is being changed. Try again.", 409);
      }
      throw error;
    }
  }

  async stopHostingOnThisMac(pinned: PinnedAccountContext): Promise<DesktopLocalHostingStatus> {
    await this.withVerifiedLocalOwner(pinned, async (host, snapshot, deviceId) => {
      if (snapshot.block.blocked && snapshot.block.code !== "stopped_by_owner") {
        throw new DesktopIpcSecurityError("local_host_unavailable", "This Mac's host cannot be stopped from here.", 409);
      }
      assertPinnedContextCurrent(pinned);
      // The choice is durable before the processes go down, so a crash in between stays stopped.
      writeHostingChoice(host.stateDir, {
        choice: "stopped_by_owner",
        ownerUserId: pinned.userId,
        deviceId,
        nowMs: this.nowMs(),
      });
      this.sessionTransport.closeAll("hosting_stopped");
      this.closeProviderSession();
      await this.localProviderAuth.reset();
      this.stockPairing = undefined;
      await host.stop();
    });
    const base = this.getLocalHostStatus();
    this.onLocalHostStatusChanged?.(base);
    return this.readLocalHostingStatus(pinned, base);
  }

  async resumeHostingOnThisMac(pinned: PinnedAccountContext): Promise<DesktopLocalHostingStatus> {
    await this.withVerifiedLocalOwner(pinned, async (_host, snapshot) => {
      if (!snapshot.block.blocked) return;
      if (snapshot.block.code !== "stopped_by_owner") {
        throw new DesktopIpcSecurityError("local_host_unavailable", "This Mac's host cannot be resumed.", 409);
      }
    });
    // The owner answers outside the installation lock; everything is checked again after.
    const approved = await this.confirmLocalHostAction({ kind: "resume_hosting" });
    assertPinnedContextCurrent(pinned);
    if (!approved) {
      throw new DesktopIpcSecurityError("confirmation_declined", "Hosting was not resumed.", 403);
    }
    // A recorded stop says nothing about a removal, least of all one an earlier process heard and
    // could not write. Every Resume asks the cloud, outside the installation lock. Without its
    // answer that this identity is an active host, the stop stays recorded and nothing starts.
    const resumeHost = this.embeddedHost;
    if (resumeHost) {
      const confirmation = await confirmHostActiveWithCloud({
        stateDir: resumeHost.stateDir,
        apiUrl: this.config.apiUrl,
        userId: pinned.userId,
        read: (input) => this.connection.read(pinned, input),
        isCurrent: () => pinned.isCurrent(),
        nowMs: this.nowMs,
      });
      assertPinnedContextCurrent(pinned);
      if (confirmation === "unavailable") {
        throw new DesktopIpcSecurityError("local_host_unconfirmed", "Hosting could not be confirmed. Try again when online.", 503);
      }
      if (confirmation !== "active") {
        throw new DesktopIpcSecurityError("local_host_unavailable", "This Mac's host cannot be resumed.", 409);
      }
    }
    await this.withVerifiedLocalOwner(pinned, async (host, snapshot, deviceId) => {
      if (snapshot.block.blocked && snapshot.block.code !== "stopped_by_owner") {
        throw new DesktopIpcSecurityError("local_host_unavailable", "This Mac's host cannot be resumed.", 409);
      }
      assertPinnedContextCurrent(pinned);
      // Read again at the last moment: a removal confirmed since the snapshot blocks the resume.
      const blockNow = hostingBlockFor(host.stateDir, deviceId);
      if (blockNow.blocked && blockNow.code !== "stopped_by_owner") {
        throw new DesktopIpcSecurityError("local_host_unavailable", "This Mac's host cannot be resumed.", 409);
      }
      // Removes a recorded stop only. It refuses a removed identity, so a stop is the only
      // thing a resume can ever clear.
      // The confirmation must be for the identity installed now, or the stop stays recorded.
      if (!hasColdStartClearance(host.stateDir, this.config.apiUrl)) {
        throw new DesktopIpcSecurityError("local_host_unavailable", "This Mac's host cannot be resumed.", 409);
      }
      if (blockNow.blocked) clearStoppedByOwnerChoice(host.stateDir);
      await host.start();
    });
    const base = this.getLocalHostStatus();
    this.onLocalHostStatusChanged?.(base);
    return this.readLocalHostingStatus(pinned, base);
  }

  async setLocalPairingMode(
    pinned: PinnedAccountContext,
    pairingMode: "account_auto" | "manual_sas",
  ): Promise<DesktopLocalHostingStatus> {
    const brokerIpc = this.onboardingBrokerIpc ?? defaultBrokerOwnerIpcPort;
    const setMode = brokerIpc.setPairingMode ?? defaultBrokerOwnerIpcPort.setPairingMode!;
    const verifyRunningOwner = async (host: EmbeddedHostSupervisor, deviceId: string) => {
      const socket = host.getVerifiedOwnerSocketPath();
      const token = host.getOwnerAuthToken();
      if (host.getStatus().state !== "running" || !socket || !token) {
        throw new DesktopIpcSecurityError("local_host_unavailable", "Start this Mac's host first.", 409);
      }
      const broker = await brokerIpc.getStatus(socket);
      assertPinnedContextCurrent(pinned);
      if (
        (broker.owner_user_id ?? "").toLowerCase() !== pinned.userId.toLowerCase() ||
        broker.device_id.toLowerCase() !== deviceId ||
        host.getVerifiedOwnerSocketPath() !== socket ||
        host.getOwnerAuthToken() !== token
      ) {
        throw new DesktopIpcSecurityError("not_local_owner", "Sign in as the owner of this Mac's host.", 403);
      }
      return { socket, token };
    };
    if (pairingMode === "account_auto") {
      // Loosening needs the owner at this Mac. Tightening never waits for anything.
      await this.withVerifiedLocalOwner(pinned, async (host, _snapshot, deviceId) => {
        await verifyRunningOwner(host, deviceId);
      });
      const approved = await this.confirmLocalHostAction({ kind: "allow_account_devices" });
      assertPinnedContextCurrent(pinned);
      if (!approved) {
        throw new DesktopIpcSecurityError("confirmation_declined", "Pairing mode was not changed.", 403);
      }
    }
    await this.withVerifiedLocalOwner(pinned, async (host, snapshot, deviceId) => {
      if (snapshot.block.blocked) {
        throw new DesktopIpcSecurityError("local_host_unavailable", "Start this Mac's host first.", 409);
      }
      const { socket, token } = await verifyRunningOwner(host, deviceId);
      // The broker commits the policy and, when leaving account trust, closes every session that
      // was admitted on it before this call returns.
      await setMode(socket, token, pairingMode);
      if (pairingMode === "manual_sas") {
        this.sessionTransport.closeAll("pairing_mode_changed");
        this.stockPairing = undefined;
      }
    });
    assertPinnedContextCurrent(pinned);
    return this.readLocalHostingStatus(pinned, this.getLocalHostStatus());
  }

  /**
   * Account-generation-fenced local host status query for `host:getStatus`.
   * Only discloses local host identity SAS and approved control key IDs when the
   * caller supplies a current authoritative account claim AND verified `owner.sock`
   * confirms the running host belongs to that exact account before and after await.
   */
  async getAuthorizedLocalHostStatus(context?: DesktopAuthoritativeClaim): Promise<DesktopLocalHostStatus> {
    if (!context) {
      return this.getLocalHostStatus();
    }
    for (let attempt = 0; attempt < 2; attempt++) {
      const bare = this.getLocalHostStatus();
      const pinned = assertAuthoritativeState(this.accounts, context);
      const token = this.embeddedHost?.getOwnerAuthToken() ?? "";
      const initialSocket = this.embeddedHost?.getVerifiedOwnerSocketPath() ?? "";
      const statusCacheKey = JSON.stringify([
        pinned.loginId,
        pinned.userId,
        pinned.workspaceId ?? "",
        pinned.viewGeneration,
        token,
        initialSocket,
        bare.mode,
        bare.state,
        bare.ownerUserId ?? "",
        bare.deviceId ?? "",
        bare.deviceGeneration ?? "",
        this.embeddedHost ? this.effectiveLocalHostStateDir(this.embeddedHost) : "",
      ]);
      // Only use short-TTL status cache when not running under a custom injected test broker IPC port.
      const allowStatusCache = !this.onboardingBrokerIpc && bare.state === "running";
      if (allowStatusCache) {
        const cached = this.localHostStatusCache.get(statusCacheKey);
        if (cached && cached.generation === this.localHostStatusCacheGeneration) {
          const age = this.nowMs() - cached.fetchedAtMs;
          if (age >= 0 && age < LOCAL_HOST_STATUS_CACHE_TTL_MS) {
            assertPinnedContextCurrent(pinned);
            return cached.status;
          }
          this.localHostStatusCache.delete(statusCacheKey);
        }
        const inFlight = this.localHostStatusInFlight.get(statusCacheKey);
        if (inFlight && inFlight.generation === this.localHostStatusCacheGeneration) {
          const sharedStatus = await inFlight.promise;
          assertPinnedContextCurrent(pinned);
          if (inFlight.generation === this.localHostStatusCacheGeneration) {
            return sharedStatus;
          }
          // Mid-flight invalidation superseded the shared lookup; restart the entire scoped lookup.
          continue;
        }
      }
      const generation = this.localHostStatusCacheGeneration;
      const fetchStartedAtMs = this.nowMs();
      const compute = async (): Promise<DesktopLocalHostStatus> => {
        const hosting = await this.readLocalHostingStatus(pinned, bare);
        assertPinnedContextCurrent(pinned);
        const base: DesktopLocalHostStatus = Object.freeze({ ...bare, hosting });
        if (!this.embeddedHost || base.state !== "running") {
          return base;
        }
        const verifiedSocket = this.embeddedHost.getVerifiedOwnerSocketPath();
        if (!verifiedSocket) {
          return base;
        }
        const brokerIpc = this.onboardingBrokerIpc ?? defaultBrokerOwnerIpcPort;
        let brokerStatus;
        try {
          brokerStatus = await brokerIpc.getStatus(verifiedSocket);
        } catch {
          assertPinnedContextCurrent(pinned);
          return base;
        }
        assertPinnedContextCurrent(pinned);
        if (this.embeddedHost.getVerifiedOwnerSocketPath() !== verifiedSocket) {
          return base;
        }
        if ((brokerStatus.owner_user_id ?? "").toLowerCase() !== pinned.userId.toLowerCase()) {
          return base;
        }
        if (typeof brokerStatus.identity_pubkey_ed25519 !== "string" || brokerStatus.identity_pubkey_ed25519.length === 0) {
          return base;
        }
        let hostSas: string | null = null;
        try {
          hostSas = deriveHostIdentityFingerprints(brokerStatus.identity_pubkey_ed25519).sasFingerprint;
        } catch {
          return base;
        }
        const approvedControlKeyIds = Object.freeze(
          (Array.isArray(brokerStatus.trusted_control_keys) ? brokerStatus.trusted_control_keys : [])
            .filter((entry) => entry && typeof entry.key_id === "string" && !entry.revoked_at)
            .map((entry) => entry.key_id.toLowerCase()),
        );
        const result = Object.freeze({
          ...base,
          deviceId: brokerStatus.device_id.toLowerCase(),
          deviceGeneration: brokerStatus.device_generation,
          ownerUserId: (brokerStatus.owner_user_id ?? pinned.userId).toLowerCase(),
          identityPubEd25519: brokerStatus.identity_pubkey_ed25519,
          identitySasFingerprint: hostSas,
          approvedControlKeyIds,
          maxRuntimeMode: isRuntimeMode(brokerStatus.policy?.max_runtime_mode)
            ? brokerStatus.policy.max_runtime_mode
            : null,
          installationKey: this.installationKeys.approvedMetadata(pinned.userId, brokerStatus),
        });
        const age = this.nowMs() - fetchStartedAtMs;
        if (
          allowStatusCache &&
          generation === this.localHostStatusCacheGeneration &&
          pinned.isCurrent() &&
          this.embeddedHost.getOwnerAuthToken() === token &&
          this.embeddedHost.getVerifiedOwnerSocketPath() === initialSocket &&
          age >= 0 &&
          age < LOCAL_HOST_STATUS_CACHE_TTL_MS
        ) {
          this.localHostStatusCache.set(statusCacheKey, {
            generation,
            status: result,
            fetchedAtMs: fetchStartedAtMs,
          });
        }
        return result;
      };
      let status: DesktopLocalHostStatus;
      if (!allowStatusCache) {
        status = await compute();
      } else {
        const promise = compute().finally(() => {
          if (this.localHostStatusInFlight.get(statusCacheKey)?.promise === promise) {
            this.localHostStatusInFlight.delete(statusCacheKey);
          }
        });
        this.localHostStatusInFlight.set(statusCacheKey, { generation, promise });
        status = await promise;
      }
      assertPinnedContextCurrent(pinned);
      if (generation === this.localHostStatusCacheGeneration) {
        return status;
      }
      // Mid-flight invalidation occurred; loop once to restart the entire scoped lookup with fresh bare/context.
    }
    throw new DesktopIpcSecurityError(
      "local_host_status_changed",
      "Local host status changed while loading. Try again.",
      409,
    );
  }

  /**
   * Opens the trusted main-process native OS dialog to update the embedded local host's
   * `max_runtime_mode`. Parameterless and single-flight so a renderer can never supply
   * a target mode, bypass human confirmation, stack concurrent OS dialogs, or join
   * another account/host session's in-flight dialog.
   */
  async configureLocalHostRuntimeLimit(): Promise<ConfigureEmbeddedRuntimeLimitResult> {
    if (!this.embeddedHost || this.embeddedHost.getStatus().mode !== "embedded") {
      throw new DesktopIpcSecurityError("local_host_unavailable", "Start the embedded host first.");
    }
    if (!this.chooseLocalHostRuntimeLimit) {
      throw new DesktopIpcSecurityError(
        "local_host_unavailable",
        "The system runtime limit dialog is unavailable.",
      );
    }
    const pinned = this.accounts.pinContext();
    if (!pinned) {
      throw new DesktopIpcSecurityError("unauthenticated", "Sign in as the owner of this host.");
    }
    const socketPath = this.embeddedHost.getVerifiedOwnerSocketPath();
    const ownerAuthToken = this.embeddedHost.getOwnerAuthToken();
    if (!socketPath || !ownerAuthToken) {
      throw new DesktopIpcSecurityError("local_host_unavailable", "Start the embedded host first.");
    }

    const assertCallerAndHostStillCurrent = () => {
      if (
        !pinned.isCurrent() ||
        !this.embeddedHost ||
        this.embeddedHost.getStatus().mode !== "embedded" ||
        this.embeddedHost.getVerifiedOwnerSocketPath() !== socketPath ||
        this.embeddedHost.getOwnerAuthToken() !== ownerAuthToken
      ) {
        throw new DesktopIpcSecurityError(
          "stale_context",
          "The account or host changed. Open the setting again.",
        );
      }
    };

    const active = this.activeConfigureRuntimeLimit;
    if (active) {
      if (
        active.loginId !== pinned.loginId ||
        active.userId.toLowerCase() !== pinned.userId.toLowerCase() ||
        active.viewGeneration !== pinned.viewGeneration ||
        active.socketPath !== socketPath ||
        active.ownerAuthToken !== ownerAuthToken
      ) {
        throw new DesktopIpcSecurityError(
          "stale_context",
          "A runtime limit dialog is already open for another account or host session.",
        );
      }
      const joined = await active.promise;
      assertCallerAndHostStillCurrent();
      return joined;
    }

    const run = (async (): Promise<ConfigureEmbeddedRuntimeLimitResult> => {
      const result = await configureEmbeddedRuntimeLimit(
        this.embeddedHost!,
        pinned.userId,
        () => pinned.isCurrent(),
        this.chooseLocalHostRuntimeLimit!,
        {
          ...(this.onboardingBrokerIpc ? { brokerIpc: this.onboardingBrokerIpc } : {}),
          ...(this.updateEmbeddedRuntimeLimitPolicy
            ? { updatePolicy: this.updateEmbeddedRuntimeLimitPolicy }
            : {}),
        },
      );
      assertCallerAndHostStillCurrent();
      if (result.changed) {
        this.onLocalHostStatusChanged?.(this.getLocalHostStatus());
      }
      return Object.freeze(result);
    })();
    const entry = {
      loginId: pinned.loginId,
      userId: pinned.userId,
      viewGeneration: pinned.viewGeneration,
      socketPath,
      ownerAuthToken,
      promise: run,
    };
    this.activeConfigureRuntimeLimit = entry;
    try {
      return await run;
    } finally {
      if (this.activeConfigureRuntimeLimit === entry) {
        this.activeConfigureRuntimeLimit = null;
      }
    }
  }

  getAuthStateSnapshot(): DesktopAuthStateSnapshot {
    return Object.freeze({
      accounts: this.accounts.getAccounts(),
      activeAccount: this.accounts.getActiveAccount(),
      activeWorkspaceId: this.accounts.getActiveWorkspaceId(),
      viewGeneration: this.accounts.getViewGeneration(),
    });
  }

  getAppInfo(): DesktopAppInfo {
    const manifestFromSupervisor = this.embeddedHost?.getBundledEngineManifest() ?? null;
    const manifestFromDisk = manifestFromSupervisor ? null : readBundledEngineSummary(this.engineDir);
    const engineManifest = manifestFromSupervisor ?? manifestFromDisk;
    const hostStatus = this.embeddedHost ? this.embeddedHost.getStatus() : null;
    const appVersion =
      this.appVersion !== "0.0.0"
        ? this.appVersion
        : normalizeDesktopVersion(hostStatus?.appVersion ?? "0.0.0");
    return Object.freeze({
      appVersion,
      engineBundled: Boolean(engineManifest || hostStatus?.engineBundled),
      engineCommit: engineManifest?.pinnedCommit ?? null,
      engineSha256: engineManifest?.artifactSha256 ?? hostStatus?.bundledEngineSha256 ?? null,
      platform: this.platform,
      arch: this.arch,
      releasesUrl: DESKTOP_GITHUB_RELEASES_WEB_URL,
      downloadPageUrl: DESKTOP_DOWNLOAD_PAGE_URL,
    });
  }

  getUpdateState(): DesktopUpdateState {
    return this.updater.getState();
  }

  startAutoUpdater(): void {
    this.updater.startBackgroundPolling();
  }

  async checkForUpdates(): Promise<DesktopUpdateCheckResult> {
    return await this.updater.checkForUpdates();
  }

  async getLatestCliRelease(): Promise<DesktopCliReleaseInfo | null> {
    return await this.updater.getLatestCliRelease();
  }

  async downloadUpdate(): Promise<DesktopUpdateActionResult> {
    const state = this.getUpdateState();
    if (state.enabled && state.status === "available" && state.availableVersion && !state.canAutoInstall) {
      if (!isAllowedDesktopUpdateUrl(state.downloadUrl)) {
        throw new DesktopIpcSecurityError("invalid_update_url", "The update installer URL is unavailable.");
      }
      await this.openExternal(state.downloadUrl);
      return { accepted: false, completed: false, state };
    }
    return await this.updater.downloadUpdate();
  }

  async installUpdate(expectedVersion?: string): Promise<DesktopUpdateActionResult> {
    return await this.updater.installUpdate(expectedVersion);
  }

  private async closeActiveLoopback(): Promise<void> {
    if (this.activeLoopback) {
      const { handle } = this.activeLoopback;
      this.activeLoopback = null;
      await handle.close();
    }
  }

  private async closeLoopbackIfMatches(target: EphemeralLoopbackHandle | null): Promise<void> {
    if (!target) return;
    if (this.activeLoopback?.handle === target) {
      this.activeLoopback = null;
      await target.close();
    }
  }

  /**
   * Handle an incoming native callback URL (claimed HTTPS, ephemeral loopback, or
   * `commonswarm://auth/callback`) strictly inside the main process.
   *
   * Loopback cleanup is tied to the exact initiating listener and attempt:
   * - Rejected, unconsumed manual callbacks (e.g. typo in state/endpoint) preserve the live
   *   loopback listener so the user's pending browser redirect still completes.
   * - A delayed exchange never closes a replacement listener started concurrently.
   */
  async handleNativeOAuthCallback(
    rawCallbackUrl: string,
    options: {
      readonly fromLoopback?: boolean;
      readonly loopbackHandle?: EphemeralLoopbackHandle;
    } = {},
  ): Promise<{ account: ShellAccountRecord }> {
    const loopbackEntry = options.loopbackHandle
      ? this.activeLoopback?.handle === options.loopbackHandle
        ? this.activeLoopback
        : { handle: options.loopbackHandle, attemptId: null }
      : this.activeLoopback;
    const attemptBefore = this.accounts.getOutstandingOAuthAttemptMeta();

    let succeeded = false;
    try {
      const res = await this.accounts.completeOAuthCallback({ rawCallbackUrl });
      succeeded = true;
      // The one place enrollment authority is created: an interactive primary sign-in that just
      // completed in this app, for the account that is now active.
      const signedIn = this.accounts.getActiveAccount();
      if (signedIn && signedIn.loginId === res.account.loginId && signedIn.userId === res.account.userId) {
        this.hostEnrollAuthority = {
          loginId: signedIn.loginId,
          userId: signedIn.userId,
          mintedAtMs: this.nowMs(),
        };
        this.scheduleHostAutomation();
      }
      return { account: res.account };
    } finally {
      if (options.fromLoopback) {
        // Loopback server closes itself immediately after sending the HTTP response.
        // Only clear activeLoopback if this exact listener is still the active one.
        if (loopbackEntry && this.activeLoopback?.handle === loopbackEntry.handle) {
          this.activeLoopback = null;
        }
      } else if (loopbackEntry) {
        const attemptAfter = this.accounts.getOutstandingOAuthAttemptMeta();
        const sameAttemptStillPending =
          !succeeded &&
          attemptBefore !== null &&
          attemptAfter !== null &&
          attemptAfter.attemptId === attemptBefore.attemptId &&
          attemptAfter.callbackUrl === loopbackEntry.handle.callbackUrl;
        const listenerStillOwned =
          this.activeLoopback?.handle === loopbackEntry.handle &&
          (loopbackEntry.attemptId === null ||
            attemptBefore === null ||
            loopbackEntry.attemptId === attemptBefore.attemptId);

        if (!sameAttemptStillPending && listenerStillOwned) {
          await this.closeLoopbackIfMatches(loopbackEntry.handle);
        }
      }
    }
  }

  /**
   * Single guarded IPC dispatcher for ALL Desktop IPC channels.
   * Validates senderFrame === mainFrame, trusted origin, strict payload schema,
   * authoritative main-owned state, and scrubs all secrets from responses and errors.
   */
  async handleIpc(
    channel: DesktopIpcChannel,
    event: IpcEventLike,
    rawPayload?: unknown,
    stockConnectors?: {
      readonly signal: AbortSignal;
      readonly verify: (context: PinnedAccountContext, write: boolean, cwd?: string) => Promise<void>;
    },
  ): Promise<DesktopIpcResult> {
    try {
      assertTrustedIpcSender(event, this.getMainFrame(), this.trustedOrigins);

      switch (channel) {
        case DESKTOP_IPC_CHANNELS.AUTH_GET_STATE: {
          if (rawPayload !== undefined) {
            assertStrictPayloadObject(rawPayload, new Set(), "auth:getState");
          }
          return { ok: true, data: stripSecretsFromIpcResponse(this.getAuthStateSnapshot()) };
        }

        case DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH: {
          const { provider, purpose } = parseBeginOAuthPayload(rawPayload);
          await this.closeActiveLoopback();
          const strategy = resolvePreferredCallbackMode({
            claimedHttpsCallbackUrl: this.claimedHttpsCallbackUrl,
            allowLoopback: this.allowLoopbackCallback,
          });
          let callbackUrl: string;
          let startedLoopback: { readonly handle: EphemeralLoopbackHandle; attemptId: string | null } | null = null;
          if (strategy.mode === "loopback") {
            let handle!: EphemeralLoopbackHandle;
            handle = await startEphemeralLoopbackCallbackServer({
              timeoutMs: SIGN_IN_ATTEMPT_TTL_MS,
              onCallbackUrl: async (url) => {
                await this.handleNativeOAuthCallback(url, { fromLoopback: true, loopbackHandle: handle });
              },
            });
            startedLoopback = { handle, attemptId: null };
            this.activeLoopback = startedLoopback;
            this.accounts.setEphemeralLoopbackCallback(handle.callbackUrl);
            callbackUrl = handle.callbackUrl;
          } else {
            this.accounts.setEphemeralLoopbackCallback(null);
            callbackUrl = strategy.staticCallbackUrl!;
          }

          try {
            const { attempt, authorizeUrl } = this.accounts.beginOAuthSignIn({
              provider,
              purpose,
              callbackUrl,
            });
            if (startedLoopback) {
              startedLoopback.attemptId = attempt.attemptId;
            }
            const safeAuthUrl = validateExternalAuthorizeUrl(authorizeUrl, this.config);
            await this.openExternal(safeAuthUrl);
          } catch (err) {
            if (startedLoopback) {
              await this.closeLoopbackIfMatches(startedLoopback.handle);
            }
            throw err;
          }
          return {
            ok: true,
            data: Object.freeze({
              started: true,
              callbackMode: strategy.mode,
            }),
          };
        }

        case DESKTOP_IPC_CHANNELS.AUTH_COMPLETE_MANUAL_CALLBACK: {
          const { callbackUrl } = parseCompleteManualCallbackPayload(rawPayload);
          await this.handleNativeOAuthCallback(callbackUrl);
          return { ok: true, data: stripSecretsFromIpcResponse(this.getAuthStateSnapshot()) };
        }

        case DESKTOP_IPC_CHANNELS.AUTH_SWITCH_ACCOUNT: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "targetLoginId"]), "auth:switchAccount");
          const claim = parseAuthoritativeClaim(obj.context);
          const pinned = assertAuthoritativeState(this.accounts, claim);
          if (typeof obj.targetLoginId !== "string" || obj.targetLoginId.length === 0) {
            throw new DesktopIpcSecurityError("invalid_payload", "targetLoginId is required.");
          }
          this.teardownActiveRealtime();
          this.sessionTransport.closeAll("account_switch");
          await this.connection.disconnect("account_switch");
          assertPinnedContextCurrent(pinned);
          await this.accounts.switchAccount(obj.targetLoginId, { expectedContext: pinned });
          await this.fenceMcpGatewayOnContextChange();
          return { ok: true, data: stripSecretsFromIpcResponse(this.getAuthStateSnapshot()) };
        }

        case DESKTOP_IPC_CHANNELS.AUTH_SIGN_OUT: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "targetLoginId"]), "auth:signOut");
          const claim = parseAuthoritativeClaim(obj.context);
          const pinned = assertAuthoritativeState(this.accounts, claim);
          const targetLoginId = typeof obj.targetLoginId === "string" && obj.targetLoginId.length > 0
            ? obj.targetLoginId
            : claim.loginId;
          this.teardownActiveRealtime();
          this.sessionTransport.closeAll("sign_out");
          await this.connection.disconnect("sign_out");
          assertPinnedContextCurrent(pinned);
          this.invalidateStockBindingAuthorityCache();
          const signOutResult = await this.accounts.signOut(targetLoginId, { expectedContext: pinned });
          this.invalidateStockBindingAuthorityCache();
          for (const [tid, binding] of this.authorizedThreadBindings.entries()) {
            if (binding.ownerUserId === pinned.userId.trim().toLowerCase()) {
              this.authorizedThreadBindings.delete(tid);
              this.mcpGateway.revokeProviderTokensByMatch({ threadId: tid });
            }
          }
          this.revokeStorageGrantsForLogin(targetLoginId);
          await this.fenceMcpGatewayOnContextChange();
          await this.clearCachePartition?.();
          return {
            ok: true,
            data: stripSecretsFromIpcResponse({
              ...this.getAuthStateSnapshot(),
              signOutResult: {
                loginId: signOutResult.loginId,
                scope: signOutResult.scope,
                localCleared: signOutResult.localCleared,
                remoteRevoked: signOutResult.remoteRevoked,
                nextActiveLoginId: signOutResult.nextActiveLoginId,
              },
            }),
          };
        }

        case DESKTOP_IPC_CHANNELS.AUTH_SIGN_OUT_ALL: {
          let pinned: PinnedAccountContext | null = null;
          if (rawPayload !== undefined) {
            const obj = assertStrictPayloadObject(rawPayload, new Set(["context"]), "auth:signOutAll");
            if (obj.context !== undefined) {
              pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(obj.context));
            }
          }
          this.teardownActiveRealtime();
          this.sessionTransport.closeAll("sign_out_all");
          await this.closeActiveLoopback();
          await this.connection.disconnect("sign_out_all");
          if (pinned) {
            assertPinnedContextCurrent(pinned);
          }
          this.invalidateStockBindingAuthorityCache();
          closePooledOwnerSocket();
          invalidateDetectedLocalProvidersCache();
          const signOutAllResult = await this.accounts.signOutAll(pinned ? { expectedContext: pinned } : undefined);
          this.invalidateStockBindingAuthorityCache();
          closePooledOwnerSocket();
          this.authorizedThreadBindings.clear();
          this.storageGrants.clear();
          this.mcpGateway.revokeProviderTokensByMatch({ all: true });
          await this.fenceMcpGatewayOnContextChange();
          await this.clearCachePartition?.();
          return {
            ok: true,
            data: stripSecretsFromIpcResponse({
              ...this.getAuthStateSnapshot(),
              signOutAllResult: {
                allSignOutGen: signOutAllResult.allSignOutGen,
                clearedLoginIds: [...signOutAllResult.clearedLoginIds],
              },
            }),
          };
        }

        case DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "workspaceId"]), "workspace:setActive");
          const claim = parseAuthoritativeClaim(obj.context);
          const pinned = assertAuthoritativeState(this.accounts, claim);
          if (obj.workspaceId !== null && (typeof obj.workspaceId !== "string" || obj.workspaceId.length === 0)) {
            throw new DesktopIpcSecurityError("invalid_payload", "workspaceId must be a non-empty string or null.");
          }
          this.teardownActiveRealtime();
          this.sessionTransport.closeAll("workspace_switch");
          await this.connection.disconnect("workspace_switch");
          assertPinnedContextCurrent(pinned);
          this.accounts.setActiveWorkspace(obj.workspaceId, { expectedContext: pinned });
          await this.fenceMcpGatewayOnContextChange();
          return { ok: true, data: stripSecretsFromIpcResponse(this.getAuthStateSnapshot()) };
        }

        case DESKTOP_IPC_CHANNELS.TRANSPORT_CAPABILITIES: {
          const caps: EnvironmentCapabilities = this.connection.getCapabilities();
          return { ok: true, data: caps };
        }

        case DESKTOP_IPC_CHANNELS.TRANSPORT_READ: {
          const req = parseReadPayload(rawPayload);
          const pinned = assertAuthoritativeState(this.accounts, req.context, req.workspaceId);
          const data = await this.connection.read(pinned, {
            resource: req.resource,
            ...(req.workspaceId ? { workspaceId: req.workspaceId } : {}),
            ...(req.payload ? { payload: req.payload } : {}),
          });
          assertPinnedContextCurrent(pinned, req.workspaceId);
          return { ok: true, data: stripSecretsFromIpcResponse(data) };
        }

        case DESKTOP_IPC_CHANNELS.TRANSPORT_COMMAND: {
          const req = parseCommandPayload(rawPayload);
          const commandKind = typeof req.command.kind === "string" ? req.command.kind : "";
          const isStorageGrantCommand = STORAGE_GRANT_COMMAND_KINDS.has(commandKind);
          if (isStorageGrantCommand && (req.scope === "account" || !req.workspaceId)) {
            throw new DesktopIpcSecurityError(
              "invalid_payload",
              "Storage commands require active workspace scope.",
              400,
            );
          }
          const expectedWorkspace = isStorageGrantCommand
            ? req.workspaceId
            : req.scope === "account"
              ? undefined
              : req.workspaceId;
          const pinned = assertAuthoritativeState(this.accounts, req.context, expectedWorkspace);
          const data = await this.connection.command(pinned, {
            commandId: req.commandId,
            workspaceId: req.workspaceId,
            ...(req.scope ? { scope: req.scope } : {}),
            command: req.command,
          });
          if (isStorageGrantCommand) {
            assertPinnedContextCurrent(pinned, req.workspaceId);
          }
          if (commandKind === "revoke_owner_control_key" && typeof req.command.key_id === "string") {
            this.installationKeys.forgetRevokedKey(pinned.userId, req.command.key_id);
          }
          const sanitizedData = isStorageGrantCommand
            ? this.replaceCommandStoragePathsWithGrants(
                commandKind,
                pinned,
                req.workspaceId,
                data,
              )
            : data;
          return { ok: true, data: stripSecretsFromIpcResponse(sanitizedData) };
        }

        case DESKTOP_IPC_CHANNELS.TRANSPORT_UPLOAD_STORAGE: {
          const req = parseUploadStoragePayload(rawPayload, this.config.apiUrl);
          const pinned = assertAuthoritativeState(this.accounts, req.context, req.workspaceId);
          const resolvedUploadPath = this.resolveAuthorizedStoragePath(
            "upload",
            pinned.loginId,
            req.workspaceId,
            req.uploadPath,
          );
          const body = new Blob([new Uint8Array(req.bytes)], { type: req.contentType });
          const res = await this.connection.uploadStorageBytes(pinned, {
            workspaceId: req.workspaceId,
            uploadPath: resolvedUploadPath,
            contentType: req.contentType,
            body,
          });
          assertPinnedContextCurrent(pinned, req.workspaceId);
          return {
            ok: true,
            data: {
              ok: Boolean(res.ok),
              status: Number(res.status),
            },
          };
        }

        case DESKTOP_IPC_CHANNELS.TRANSPORT_DOWNLOAD_STORAGE: {
          const req = parseDownloadStoragePayload(rawPayload, this.config.apiUrl);
          const pinned = assertAuthoritativeState(this.accounts, req.context, req.workspaceId);
          const resolvedDownloadPath = this.resolveAuthorizedStoragePath(
            "download",
            pinned.loginId,
            req.workspaceId,
            req.downloadPath,
          );
          const blob = await this.connection.downloadStorageBytes(pinned, {
            workspaceId: req.workspaceId,
            downloadPath: resolvedDownloadPath,
            maxBytes: req.maxBytes,
          });
          assertPinnedContextCurrent(pinned, req.workspaceId);
          if (blob.size > req.maxBytes) {
            throw new DesktopIpcSecurityError("file_too_large", "Attachment exceeds maximum allowed size.", 413);
          }
          const bytes = new Uint8Array(await blob.arrayBuffer());
          assertPinnedContextCurrent(pinned, req.workspaceId);
          return {
            ok: true,
            data: {
              bytes,
              contentType: typeof blob.type === "string" ? blob.type.slice(0, 256) : "",
            },
          };
        }

        case DESKTOP_IPC_CHANNELS.REALTIME_SUBSCRIBE: {
          if (this.destroyed) {
            throw new DesktopIpcSecurityError("host_destroyed", "Desktop host is shutting down.", 503);
          }
          const req = parseRealtimeSubscribePayload(rawPayload);
          const pinned = assertAuthoritativeState(this.accounts, req.context, req.workspaceId);
          this.lastRealtimeScopeKey = this.currentRealtimeScopeKey();
          this.teardownActiveRealtime();
          const myEpoch = this.realtimeSubEpoch;
          const attemptAbort = new AbortController();
          this.realtimeSubscribeAbort = attemptAbort;
          const subscriptionId = `rt_${randomUUID().replaceAll("-", "")}`;
          let terminalEventEmitted = false;
          const isLive = (): boolean =>
            !this.destroyed &&
            !attemptAbort.signal.aborted &&
            this.realtimeSubEpoch === myEpoch &&
            pinned.isCurrent(req.workspaceId);

          let handle: SubscriptionHandle;
          try {
            handle = await this.transport.subscribeWorkspaceSignals(pinned, req.workspaceId, {
              signal: attemptAbort.signal,
              onSubscribed: () => {
                if (!isLive()) return;
                this.emitRealtimeEvent({
                  subscriptionId,
                  loginId: pinned.loginId,
                  workspaceId: req.workspaceId,
                  viewGeneration: pinned.viewGeneration,
                  kind: "subscribed",
                });
              },
              onSignal: (event) => {
                if (!isLive() || event.workspaceId !== req.workspaceId) return;
                const safeSignal: WorkspaceSignalEvent = {
                  id: typeof event.id === "string" ? event.id.slice(0, 128) : "",
                  workspaceId: req.workspaceId,
                  conversationId: typeof event.conversationId === "string" ? event.conversationId.slice(0, 128) : null,
                  threadRootId: typeof event.threadRootId === "string" ? event.threadRootId.slice(0, 128) : null,
                  kind: typeof event.kind === "string" ? event.kind.slice(0, 64) : "signal",
                  createdAt:
                    typeof event.createdAt === "string"
                      ? event.createdAt.slice(0, 64)
                      : new Date(this.nowMs()).toISOString(),
                };
                this.emitRealtimeEvent({
                  subscriptionId,
                  loginId: pinned.loginId,
                  workspaceId: req.workspaceId,
                  viewGeneration: pinned.viewGeneration,
                  kind: "signal",
                  event: safeSignal,
                });
              },
              onDisconnect: (reason) => {
                if (!isLive()) return;
                terminalEventEmitted = true;
                this.teardownRealtimeEpoch(myEpoch);
                this.emitRealtimeEvent({
                  subscriptionId,
                  loginId: pinned.loginId,
                  workspaceId: req.workspaceId,
                  viewGeneration: pinned.viewGeneration,
                  kind: "disconnect",
                  reason: sanitizeRealtimeReason(reason, "socket_disconnect"),
                });
              },
              onAuthExpired: (reason) => {
                if (!isLive()) return;
                terminalEventEmitted = true;
                this.teardownRealtimeEpoch(myEpoch);
                this.emitRealtimeEvent({
                  subscriptionId,
                  loginId: pinned.loginId,
                  workspaceId: req.workspaceId,
                  viewGeneration: pinned.viewGeneration,
                  kind: "auth_expired",
                  reason: sanitizeRealtimeReason(reason, "auth_expired"),
                });
              },
            });
          } catch (error) {
            if (!isLive()) {
              throw new DesktopIpcSecurityError(
                "stale_context",
                "Account or workspace context changed while subscribing to realtime signals.",
                409,
              );
            }
            throw error;
          }

          if (terminalEventEmitted) {
            try {
              handle.unsubscribe();
            } catch {
              // Best-effort cleanup after synchronous terminal event.
            }
            return { ok: true, data: { subscriptionId } };
          }
          if (!isLive()) {
            try {
              handle.unsubscribe();
            } catch {
              // Best-effort cleanup on stale context.
            }
            throw new DesktopIpcSecurityError(
              "stale_context",
              "Account or workspace context changed while subscribing to realtime signals.",
              409,
            );
          }
          this.activeRealtime = {
            subscriptionId,
            epoch: myEpoch,
            pinned,
            workspaceId: req.workspaceId,
            handle,
          };
          return { ok: true, data: { subscriptionId } };
        }

        case DESKTOP_IPC_CHANNELS.REALTIME_UNSUBSCRIBE: {
          const req = parseRealtimeUnsubscribePayload(rawPayload);
          if (this.activeRealtime?.subscriptionId === req.subscriptionId) {
            this.teardownActiveRealtime();
            return { ok: true, data: { unsubscribed: true } };
          }
          return { ok: true, data: { unsubscribed: false } };
        }

        case DESKTOP_IPC_CHANNELS.SESSION_DISCOVER_LOCAL: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "pins"]), "session:discover-local");
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(obj.context));
          if (!Array.isArray(obj.pins) || obj.pins.length > 256) {
            throw new DesktopIpcSecurityError("invalid_payload", "Expected up to 256 locally pinned host identities.");
          }
          const host = await this.sessionTransport.discoverLocalHost(pinned, obj.pins);
          assertPinnedContextCurrent(pinned);
          const allowed = host?.providers;
          const providers = allowed && this.detectLocalProvidersFn()
            .filter((p) => p.installed && allowed.includes(p.engineProvider))
            .map((p) => p.engineProvider);
          let localLabel: string | undefined;
          if (host) {
            const existingEnrollment = this.embeddedHost
              ? readHostEnrollmentFile(resolveHostStatePaths(this.embeddedHost.stateDir))
              : null;
            localLabel = resolveDistinctHostLabel({
              existingLabel: existingEnrollment?.label,
              existingLabelSource: existingEnrollment?.label_source ?? null,
              computerName: readDefaultComputerName(),
            });
            // Runs for every label source: a user label is kept, but the same check notices removal.
            if (this.embeddedHost && existingEnrollment) {
              const syncKey = `${pinned.loginId}:${host.deviceId.toLowerCase()}`;
              const lastAttempt = this.genericHostLabelSyncAttemptedFor.get(syncKey);
              const nowMs = this.nowMs();
              if (lastAttempt === undefined || nowMs - lastAttempt >= HOST_LABEL_SYNC_INTERVAL_MS) {
                this.genericHostLabelSyncAttemptedFor.set(syncKey, nowMs);
                void syncGenericEmbeddedHostLabelIfNeeded({
                  stateDir: this.embeddedHost.stateDir,
                  userId: pinned.userId,
                  appVersion: this.appVersion,
                  transport: {
                    command: (commandReq) => this.connection.command(pinned, commandReq),
                    read: (readReq) => this.connection.read(pinned, readReq),
                  },
                  assertCurrent: () => assertPinnedContextCurrent(pinned),
                  nowMs: this.nowMs,
                }).then((result) => {
                  if (result.revoked) {
                    assertPinnedContextCurrent(pinned);
                    this.markLocalEnrollmentRevoked(pinned.loginId, existingEnrollment.device_id);
                  }
                }).catch(() => {
                  // Best effort; the next discover after the interval tries again.
                });
              }
            }
          }
          return {
            ok: true,
            data: host && {
              ...host,
              ...(localLabel ? { label: localLabel } : {}),
              ...(providers ? { providers } : {}),
            },
          };
        }

        case DESKTOP_IPC_CHANNELS.SESSION_OPEN: {
          const req = parseSessionOpenPayload(rawPayload);
          if (req.lane === "workspace_status" && !req.workspaceId) {
            throw new DesktopIpcSecurityError(
              "invalid_payload",
              "Workspace status session requires an active workspaceId.",
              400,
            );
          }
          const expectedWorkspace = req.lane === "workspace_status" ? req.workspaceId : req.workspaceId ?? undefined;
          const pinned = assertAuthoritativeState(this.accounts, req.context, expectedWorkspace);
          const opened = await this.sessionTransport.openSession(pinned, {
            lane: req.lane,
            ...(req.relayUrl ? { relayUrl: req.relayUrl } : {}),
            ...(req.deviceId ? { deviceId: req.deviceId } : {}),
            ...(req.deviceGeneration !== undefined ? { deviceGeneration: req.deviceGeneration } : {}),
            ...(req.bindingId ? { bindingId: req.bindingId } : {}),
            ...(req.bindingEpoch !== undefined ? { bindingEpoch: req.bindingEpoch } : {}),
            ...(req.workspaceId ? { workspaceId: req.workspaceId } : {}),
            ...(req.localOnly !== undefined ? { localOnly: req.localOnly } : {}),
            ...(req.stockControlKeyEpoch !== undefined ? { stockControlKeyEpoch: req.stockControlKeyEpoch } : {}),
          });
          return { ok: true, data: opened };
        }

        case DESKTOP_IPC_CHANNELS.SESSION_SEND: {
          const req = parseSessionSendPayload(rawPayload);
          const pinned = assertAuthoritativeState(this.accounts, req.context);
          await this.sessionTransport.sendSessionFrame(pinned, req.sessionId, req.frameJson);
          return { ok: true, data: { sent: true } };
        }

        case DESKTOP_IPC_CHANNELS.SESSION_CLOSE: {
          const req = parseSessionClosePayload(rawPayload);
          if (req.context !== undefined) {
            assertAuthoritativeState(this.accounts, req.context);
          }
          const closed = this.sessionTransport.closeSession(req.sessionId, req.code, req.reason);
          return { ok: true, data: { closed } };
        }

        case DESKTOP_IPC_CHANNELS.HOST_GET_STATUS: {
          const req = parseHostGetStatusPayload(rawPayload);
          const status = await this.getAuthorizedLocalHostStatus(req.context);
          return { ok: true, data: stripSecretsFromIpcResponse(status) };
        }

        case DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING: {
          const req = parseLocalOwnerActionPayload(rawPayload, "host:stopHosting");
          const pinned = assertAuthoritativeState(this.accounts, req.context);
          this.invalidateStockBindingAuthorityCache();
          closePooledOwnerSocket();
          const data = await this.stopHostingOnThisMac(pinned);
          this.invalidateStockBindingAuthorityCache();
          return { ok: true, data };
        }

        case DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING: {
          const req = parseLocalOwnerActionPayload(rawPayload, "host:resumeHosting");
          const pinned = assertAuthoritativeState(this.accounts, req.context);
          this.invalidateStockBindingAuthorityCache();
          const data = await this.resumeHostingOnThisMac(pinned);
          this.invalidateStockBindingAuthorityCache();
          return { ok: true, data };
        }

        case DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE: {
          const req = parseHostSetPairingModePayload(rawPayload);
          const pinned = assertAuthoritativeState(this.accounts, req.context);
          this.invalidateStockBindingAuthorityCache();
          const data = await this.setLocalPairingMode(pinned, req.pairingMode);
          this.invalidateStockBindingAuthorityCache();
          return { ok: true, data };
        }

        case DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT: {
          if (rawPayload !== undefined) {
            assertStrictPayloadObject(rawPayload, new Set(), "host:configureRuntimeLimit");
          }
          const result = await this.configureLocalHostRuntimeLimit();
          this.invalidateStockBindingAuthorityCache();
          return { ok: true, data: stripSecretsFromIpcResponse(result) };
        }

        case DESKTOP_IPC_CHANNELS.HOST_READ_PROVIDER_USAGE:
          try {
            return { ok: true, data: await this.readProviderUsage(rawPayload) };
          } catch {
            throw new DesktopIpcSecurityError("provider_usage_unavailable", "Local provider information is unavailable.");
          }

        case DESKTOP_IPC_CHANNELS.HOST_OPEN_PROJECT_PROVIDERS:
        case DESKTOP_IPC_CHANNELS.HOST_SET_PROJECT_PROVIDER: {
          await this.projectProviderRequest(rawPayload, channel === DESKTOP_IPC_CHANNELS.HOST_OPEN_PROJECT_PROVIDERS);
          return { ok: true, data: null };
        }

        case DESKTOP_IPC_CHANNELS.HOST_CLOSE_PROJECT_PROVIDERS: {
          const req = assertStrictPayloadObject(rawPayload, new Set(["sessionId"]), "close project provider settings");
          if (this.providerSession && this.providerSession.id === req.sessionId) this.closeProviderSession();
          return { ok: true, data: null };
        }

        case DESKTOP_IPC_CHANNELS.HOST_ENABLE_PROVIDER: {
          const req = assertStrictPayloadObject(rawPayload, new Set(["context", "deviceId", "provider", "projectId"]), "host:enableProvider");
          const context = parseAuthoritativeClaim(req.context);
          const pinned = assertAuthoritativeState(this.accounts, context);
          const host = this.embeddedHost;
          const status = await this.getAuthorizedLocalHostStatus(context);
          assertPinnedContextCurrent(pinned);
          if (!host || !this.isLocalOwnerHostMode(host, status.mode) || status.state !== "running" || !status.installationKey ||
              !status.deviceId || status.deviceId !== req.deviceId || status.ownerUserId !== pinned.userId || !context.workspaceId) {
            throw new DesktopIpcSecurityError("local_host_unavailable", "Select your paired local host first.");
          }
          const { provider, projectId } = req;
          if (typeof provider !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(provider) ||
              typeof projectId !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,255}$/.test(projectId) ||
              projectId in Object.prototype) {
            throw new DesktopIpcSecurityError("invalid_payload", "Select a valid provider and project.");
          }
          // Custom instances can use an explicit executable outside the discovery
          // path. Let the broker and engine decide whether they can launch.
          if (!this.detectLocalProvidersFn().some(p => p.installed && p.engineProvider === provider)) {
            return { ok: true, data: { configured: false } };
          }
          const token = host.getOwnerAuthToken();
          const enableProviderStateDir = this.effectiveLocalHostStateDir(host);
          const assertCurrent = (workspaceRoot?: string) => {
            assertPinnedContextCurrent(pinned);
            if (!token || host.getOwnerAuthToken() !== token) throw new Error("Local host restarted. Try again.");
            const policy = validateHostPolicy(readPrivateBrokerJsonSync(resolveHostStatePaths(enableProviderStateDir).policyPath));
            if (workspaceRoot) {
              const grant = readDesktopProjectFolder(enableProviderStateDir, {
                ownerUserId: pinned.userId, deviceId: status.deviceId!, deviceGeneration: status.deviceGeneration!,
              }, projectId);
              const roots = effectiveWorkspaceRoots(policy, join(realpathSync(enableProviderStateDir), "Workspace"));
              resolveAllowedWorkspacePath({
                candidatePath: workspaceRoot,
                devicePolicy: { ...policy, allowed_workspace_roots:
                  !policy.allowed_workspace_roots.length && roots.length && grant ? [grant] : roots },
              });
            }
            if (!policy.allowed_providers.includes(provider)) {
              throw new DesktopIpcSecurityError("provider_not_allowed", "This provider is disabled by host policy.");
            }
          };
          assertCurrent();
          await host.withOwnerEngineTransport(["orchestration:read", "settings:write"], async transport => {
            assertCurrent();
            await enableLocalProjectProvider(transport, projectId, provider, assertCurrent);
          });
          this.invalidateStockSettingsReadCache();
          this.invalidateLocalEngineLaunchMetaCache();
          return { ok: true, data: { configured: true } };
        }

        case DESKTOP_IPC_CHANNELS.HOST_DETECT_PROVIDERS: {
          if (rawPayload !== undefined) {
            assertStrictPayloadObject(rawPayload, new Set(), "host:detectProviders");
          }
          return {
            ok: true,
            data: stripSecretsFromIpcResponse({ providers: this.detectLocalProvidersFn() }),
          };
        }

        case DESKTOP_IPC_CHANNELS.HOST_LIST_LOCAL_PROVIDERS: {
          const req = assertStrictPayloadObject(rawPayload, new Set(["context", "refresh", "instanceId"]), "host:listLocalProviders");
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(req.context));
          if (!this.resolveVerifiedHostIdentity(pinned.userId)) {
            throw new DesktopIpcSecurityError("local_owner_required", "Local provider settings require your running local host.");
          }
          if (req.refresh !== undefined && typeof req.refresh !== "boolean") {
            throw new DesktopIpcSecurityError("invalid_payload", "refresh must be a boolean.");
          }
          if (req.instanceId !== undefined && typeof req.instanceId !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "instanceId must be a string.");
          }
          const data = await this.localProviderAuth.listProviders(pinned, {
            ...(req.refresh !== undefined ? { refresh: req.refresh } : {}),
            ...(req.instanceId !== undefined ? { instanceId: req.instanceId } : {}),
          });
          return { ok: true, data: stripSecretsFromIpcResponse(data) };
        }

        case DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_LOCAL_PROVIDER: {
          const req = assertStrictPayloadObject(rawPayload, new Set(["context", "instanceId", "enabled", "binaryPath"]), "host:configureLocalProvider");
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(req.context));
          if (!this.resolveVerifiedHostIdentity(pinned.userId)) {
            throw new DesktopIpcSecurityError("local_owner_required", "Local provider settings require your running local host.");
          }
          if (typeof req.instanceId !== "string" || typeof req.enabled !== "boolean") {
            throw new DesktopIpcSecurityError("invalid_payload", "instanceId and enabled are required.");
          }
          if (req.binaryPath !== undefined && req.binaryPath !== null && typeof req.binaryPath !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "binaryPath must be a string or null.");
          }
          const data = await this.localProviderAuth.configureProvider(pinned, {
            instanceId: req.instanceId,
            enabled: req.enabled,
            ...(req.binaryPath !== undefined ? { binaryPath: req.binaryPath } : {}),
          });
          this.invalidateLocalEngineLaunchMetaCache();
          invalidateDetectedLocalProvidersCache();
          return { ok: true, data: stripSecretsFromIpcResponse(data) };
        }

        case DESKTOP_IPC_CHANNELS.HOST_START_LOCAL_PROVIDER_AUTH: {
          const req = assertStrictPayloadObject(rawPayload, new Set(["context", "instanceId", "methodId"]), "host:startLocalProviderAuth");
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(req.context));
          if (!this.resolveVerifiedHostIdentity(pinned.userId)) {
            throw new DesktopIpcSecurityError("local_owner_required", "Local provider sign-in requires your running local host.");
          }
          if (typeof req.instanceId !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "instanceId is required.");
          }
          if (req.methodId !== undefined && typeof req.methodId !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "methodId must be a string.");
          }
          const data = await this.localProviderAuth.startAuth(pinned, {
            instanceId: req.instanceId,
            ...(req.methodId !== undefined ? { methodId: req.methodId } : {}),
          });
          return { ok: true, data: stripSecretsFromIpcResponse(data) };
        }

        case DESKTOP_IPC_CHANNELS.HOST_RESPOND_LOCAL_PROVIDER_AUTH: {
          const req = assertStrictPayloadObject(rawPayload, new Set(["context", "instanceId", "flowId", "interactionId", "response"]), "host:respondLocalProviderAuth");
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(req.context));
          if (!this.resolveVerifiedHostIdentity(pinned.userId)) {
            throw new DesktopIpcSecurityError("local_owner_required", "Local provider sign-in requires your running local host.");
          }
          if (
            typeof req.instanceId !== "string" ||
            typeof req.flowId !== "string" ||
            req.flowId.length === 0 ||
            req.flowId.length > 128 ||
            typeof req.interactionId !== "string" ||
            req.interactionId.length === 0 ||
            req.interactionId.length > 128
          ) {
            throw new DesktopIpcSecurityError("invalid_payload", "Valid instanceId, flowId, and interactionId are required.");
          }
          const data = await this.localProviderAuth.respondAuth(pinned, {
            instanceId: req.instanceId,
            flowId: req.flowId,
            interactionId: req.interactionId,
            response: req.response,
          });
          return { ok: true, data: stripSecretsFromIpcResponse(data) };
        }

        case DESKTOP_IPC_CHANNELS.HOST_CANCEL_LOCAL_PROVIDER_AUTH: {
          const req = assertStrictPayloadObject(rawPayload, new Set(["context", "instanceId", "flowId"]), "host:cancelLocalProviderAuth");
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(req.context));
          if (!this.resolveVerifiedHostIdentity(pinned.userId)) {
            throw new DesktopIpcSecurityError("local_owner_required", "Local provider sign-in requires your running local host.");
          }
          if (typeof req.instanceId !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "instanceId is required.");
          }
          if (typeof req.flowId !== "string" || req.flowId.trim().length === 0 || req.flowId.length > 128) {
            throw new DesktopIpcSecurityError("invalid_payload", "flowId is required.");
          }
          const data = await this.localProviderAuth.cancelAuth(pinned, {
            instanceId: req.instanceId,
            flowId: req.flowId.trim(),
          });
          return { ok: true, data: stripSecretsFromIpcResponse(data) };
        }

        case DESKTOP_IPC_CHANNELS.HOST_LOGOUT_LOCAL_PROVIDER_AUTH: {
          const req = assertStrictPayloadObject(rawPayload, new Set(["context", "instanceId"]), "host:logoutLocalProviderAuth");
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(req.context));
          if (!this.resolveVerifiedHostIdentity(pinned.userId)) {
            throw new DesktopIpcSecurityError("local_owner_required", "Local provider sign-out requires your running local host.");
          }
          if (typeof req.instanceId !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "instanceId is required.");
          }
          const data = await this.localProviderAuth.logoutAuth(pinned, {
            instanceId: req.instanceId,
          });
          return { ok: true, data: stripSecretsFromIpcResponse(data) };
        }

        case DESKTOP_IPC_CHANNELS.HOST_START_LOCAL_PROVIDER_INSTALL: {
          const req = assertStrictPayloadObject(rawPayload, new Set(["context", "instanceId"]), "host:startLocalProviderInstall");
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(req.context));
          if (!this.resolveVerifiedHostIdentity(pinned.userId)) {
            throw new DesktopIpcSecurityError("local_owner_required", "Local provider installation requires your running local host.");
          }
          if (typeof req.instanceId !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "instanceId is required.");
          }
          const data = await this.localProviderAuth.startInstall(pinned, {
            instanceId: req.instanceId,
          });
          return { ok: true, data: stripSecretsFromIpcResponse(data) };
        }

        case DESKTOP_IPC_CHANNELS.HOST_CANCEL_LOCAL_PROVIDER_INSTALL: {
          const req = assertStrictPayloadObject(rawPayload, new Set(["context", "instanceId", "operationId"]), "host:cancelLocalProviderInstall");
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(req.context));
          if (!this.resolveVerifiedHostIdentity(pinned.userId)) {
            throw new DesktopIpcSecurityError("local_owner_required", "Local provider installation requires your running local host.");
          }
          if (typeof req.instanceId !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "instanceId is required.");
          }
          if (typeof req.operationId !== "string" || req.operationId.trim().length === 0 || req.operationId.length > 128) {
            throw new DesktopIpcSecurityError("invalid_payload", "operationId is required.");
          }
          const data = await this.localProviderAuth.cancelInstall(pinned, {
            instanceId: req.instanceId,
            operationId: req.operationId.trim(),
          });
          return { ok: true, data: stripSecretsFromIpcResponse(data) };
        }

        case DESKTOP_IPC_CHANNELS.HOST_CLOSE_PROJECT: {
          const req = assertStrictPayloadObject(rawPayload, new Set(["context", "deviceId", "deviceGeneration", "projectId"]), "host:closeProject");
          const context = parseAuthoritativeClaim(req.context);
          const pinned = assertAuthoritativeState(this.accounts, context);
          const host = this.embeddedHost;
          const token = host?.getOwnerAuthToken();
          const status = await this.getAuthorizedLocalHostStatus(context);
          const { deviceId, deviceGeneration, installationKey } = status;
          if (!host || !token || !context.workspaceId || !this.isLocalOwnerHostMode(host, status.mode) || status.state !== "running" ||
              !installationKey || !deviceId || !deviceGeneration || status.ownerUserId !== pinned.userId ||
              deviceId !== req.deviceId || deviceGeneration !== req.deviceGeneration || typeof req.projectId !== "string") {
            throw new DesktopIpcSecurityError("local_host_unavailable", "Select your paired local host first.");
          }
          const projectId = req.projectId;
          const owner = { ownerUserId: pinned.userId, deviceId, deviceGeneration, keyId: installationKey.keyId };
          const effectiveStateDir = this.effectiveLocalHostStateDir(host);
          await host.withOwnerEngineTransport(["orchestration:read", "orchestration:operate"], async transport => {
            const projects = await readLocalEngineProjects(transport);
            const project = projects.find(p => p.id === projectId);
            if (!project) throw new Error("This project is no longer available.");
            assertPinnedContextCurrent(pinned);
            if (host.getOwnerAuthToken() !== token) throw new Error("Local host restarted. Try again.");
            authorizeDesktopProviderProject(effectiveStateDir, owner, projectId, project.workspaceRoot);
            await transport.call("projects.mutate", { type: "project.update", commandId: randomUUID(), projectId, archived: true });
          });
          this.invalidateLocalEngineLaunchMetaCache();
          return { ok: true, data: null };
        }

        case DESKTOP_IPC_CHANNELS.HOST_PICK_PROJECT: {
          const req = assertStrictPayloadObject(rawPayload, new Set(["context", "deviceId", "deviceGeneration"]), "host:pickProject");
          const context = parseAuthoritativeClaim(req.context);
          const pinned = assertAuthoritativeState(this.accounts, context);
          const host = this.embeddedHost;
          const status = await this.getAuthorizedLocalHostStatus(context);
          assertPinnedContextCurrent(pinned);
          if (!host || !this.pickProjectDirectory || !context.workspaceId || !this.isLocalOwnerHostMode(host, status.mode) ||
              status.state !== "running" || !status.installationKey || !status.deviceId ||
              !status.deviceGeneration || status.deviceGeneration !== req.deviceGeneration || status.ownerUserId !== pinned.userId || status.deviceId !== req.deviceId) {
            throw new DesktopIpcSecurityError("local_host_unavailable", "Select your paired local host first.");
          }
          const token = host.getOwnerAuthToken();
          if (!token) throw new DesktopIpcSecurityError("local_host_unavailable", "Local host is unavailable.");
          const effectiveStateDir = this.effectiveLocalHostStateDir(host);
          const owner = { ownerUserId: pinned.userId, deviceId: status.deviceId, deviceGeneration: status.deviceGeneration,
            keyId: status.installationKey.keyId };
          assertDesktopProviderEnrollment(effectiveStateDir, owner);
          const selected = await this.pickProjectDirectory();
          const assertCurrent = () => {
            assertPinnedContextCurrent(pinned);
            if (host.getOwnerAuthToken() !== token) throw new Error("Local host restarted. Pick the folder again.");
            assertDesktopProviderEnrollment(effectiveStateDir, owner);
          };
          assertCurrent();
          if (!selected) return { ok: true, data: null };
          const folder = inspectDesktopProjectFolder(effectiveStateDir, selected);
          const policyPath = resolveHostStatePaths(effectiveStateDir).policyPath;
          const assertFolderAllowed = () => {
            assertCurrent();
            const current = inspectDesktopProjectFolder(effectiveStateDir, folder.root);
            if (current.root !== folder.root || current.dev !== folder.dev || current.ino !== folder.ino) {
              throw new Error("The selected directory changed. Pick the folder again.");
            }
            const policy = validateHostPolicy(readPrivateBrokerJsonSync(policyPath));
            if (policy.allowed_workspace_roots.length > 0) {
              resolveAllowedWorkspacePath({ candidatePath: folder.root, devicePolicy: policy });
            }
          };
          assertFolderAllowed();
          const created = await host.withOwnerEngineTransport(["orchestration:read", "orchestration:operate"],
            (transport) => openLocalProject(transport, folder.root, assertFolderAllowed));
          if (!created?.id || created.workspaceRoot !== folder.root) throw new Error("Engine could not confirm the project folder.");
          assertFolderAllowed();
          rememberDesktopProjectFolder(effectiveStateDir, {
            ownerUserId: pinned.userId, deviceId: status.deviceId, deviceGeneration: status.deviceGeneration,
          }, created.id, folder);
          return { ok: true, data: { projectId: created.id, workspaceRoot: folder.root } };
        }

        case DESKTOP_IPC_CHANNELS.HOST_RENAME_LOCAL: {
          const req = parseHostRenameLocalPayload(rawPayload);
          const pinned = assertAuthoritativeState(this.accounts, req.context);
          if (!this.embeddedHost) {
            throw new DesktopIpcSecurityError("local_host_unavailable", "Embedded host runtime is not configured.");
          }
          const stateDir = this.embeddedHost.stateDir;
          try {
            const renamed = await renameEmbeddedLocalHost({
              stateDir,
              userId: pinned.userId,
              appVersion: this.appVersion,
              label: req.label,
              transport: { command: (input) => this.connection.command(pinned, input) },
              assertCurrent: () => assertPinnedContextCurrent(pinned),
              nowMs: this.nowMs,
            });
            assertPinnedContextCurrent(pinned);
            return { ok: true, data: { label: renamed.label } };
          } catch (error) {
            if (isDeviceRevokedError(error)) {
              assertPinnedContextCurrent(pinned);
              const enrolled = readHostEnrollmentFile(resolveHostStatePaths(stateDir));
              if (enrolled) this.markLocalEnrollmentRevoked(pinned.loginId, enrolled.device_id);
            }
            throw error;
          }
        }

        case DESKTOP_IPC_CHANNELS.HOST_SETUP_LOCAL: {
          const req = parseHostSetupLocalPayload(rawPayload);
          const pinned = assertAuthoritativeState(this.accounts, req.context);
          if (!this.embeddedHost) {
            throw new DesktopIpcSecurityError("local_host_unavailable", "Embedded host runtime is not configured.");
          }
          const account = this.accounts.getActiveAccount();
          if (req.freshIdentity && !this.isLocalEnrollmentRevoked(null)) {
            throw new DesktopIpcSecurityError("invalid_payload", "This Mac's host is not removed.", 409);
          }
          const setupHost = this.embeddedHost;
          const setupChoice = classifyLocalInstall(setupHost.stateDir);
          if (setupChoice.block.blocked && setupChoice.block.code !== "host_revoked") {
            // Setup is not the way back from Stop hosting on this Mac. Resume is.
            throw new DesktopIpcSecurityError(setupChoice.block.code, "Hosting is stopped on this Mac.", 409);
          }
          const runSetup = () => setupEmbeddedLocalHost({
            accountLabel: account?.email || account?.label,
            pairDesktop: true,
            confirmAction: this.confirmLocalHostAction,
            ...(req.label ? { label: req.label } : {}),
            ...(req.freshIdentity ? { freshIdentity: true } : {}),
            userId: pinned.userId,
            apiUrl: this.config.apiUrl,
            embeddedHost: setupHost,
            transport: {
              command: (input) => this.connection.command(pinned, input),
              read: (input) => this.connection.read(pinned, input),
            },
            assertCurrent: () => assertPinnedContextCurrent(pinned),
            ...(this.onboardingBrokerIpc ? { brokerIpc: this.onboardingBrokerIpc } : {}),
          });
          let result: Awaited<ReturnType<typeof runSetup>>;
          try {
            result = await withInstallationLock(setupHost.stateDir, async () => {
              assertPinnedContextCurrent(pinned);
              const done = await runSetup();
              // An explicit setup supersedes an unattended enrollment that never finished, and
              // starts this Mac again after a removal.
              discardAutoEnrollJournal(setupHost.stateDir);
              if (req.freshIdentity) clearHostingChoiceForFreshIdentity(setupHost.stateDir);
              return done;
            });
          } catch (error) {
            if (error instanceof InstallationBusyError) {
              throw new DesktopIpcSecurityError("local_host_busy", "This Mac's host is being changed. Try again.", 409);
            }
            if (isDeviceRevokedError(error)) {
              assertPinnedContextCurrent(pinned);
              const enrolled = readHostEnrollmentFile(resolveHostStatePaths(setupHost.stateDir));
              if (enrolled) this.markLocalEnrollmentRevoked(pinned.loginId, enrolled.device_id);
            }
            throw error;
          }
          assertPinnedContextCurrent(pinned);
          // Only a setup that made a fresh identity ends a removal. Setting up the removed
          // identity again does not.
          if (req.freshIdentity && this.localEnrollmentRevoked?.loginId === pinned.loginId) {
            this.localEnrollmentRevoked = null;
          }
          let key = this.installationKeys.getOrCreate(pinned.userId);
          const register = () => this.connection.command(pinned, {
            commandId: randomUUID(), workspaceId: "account", scope: "account",
            command: {
              kind: "register_owner_control_key", key_id: key.keyId, client_kind: "desktop",
              label: key.label, public_key_p256: key.publicKeyP256, fingerprint_sha256: key.fingerprintSha256,
            },
          });
          try {
            await register();
          } catch (error) {
            if (!(error instanceof CloudTransportError && error.status === 409 && error.code === "control_key_revoked")) throw error;
            assertPinnedContextCurrent(pinned);
            this.installationKeys.forgetRevokedKey(pinned.userId, key.keyId);
            key = this.installationKeys.getOrCreate(pinned.userId);
            await register();
          }
          assertPinnedContextCurrent(pinned);
          const pair = await pairLocalHostControlKey({
            userId: pinned.userId,
            expectedDeviceId: result.deviceId,
            expectedDeviceGeneration: result.deviceGeneration,
            expectedIdentityPubEd25519: result.identityPubEd25519,
            keyId: key.keyId,
            publicKeyP256: key.publicKeyP256,
            label: "CommonSwarm Desktop",
            clientKind: "desktop",
            // This native setup invocation already confirmed this Mac and main's own key.
            confirmAction: async (request) => request.kind === "pair_local_host" &&
              request.deviceId === result.deviceId && request.deviceGeneration === result.deviceGeneration &&
              request.hostSasFingerprint === result.identitySasFingerprint && request.userId === pinned.userId &&
              request.clientKindAuthoritative && request.clientKind === "desktop" &&
              request.keyId === key.keyId && request.keyFingerprintSha256 === key.fingerprintSha256,
            embeddedHost: this.embeddedHost,
            transport: {
              command: (input) => this.connection.command(pinned, input),
              read: (input) => this.connection.read(pinned, input),
            },
            assertCurrent: () => assertPinnedContextCurrent(pinned),
            ...(this.onboardingBrokerIpc ? { brokerIpc: this.onboardingBrokerIpc } : {}),
          });
          assertPinnedContextCurrent(pinned);
          this.installationKeys.rememberPairing(pinned.userId, pair.approvedKeyId, {
            deviceId: pair.deviceId, deviceGeneration: pair.deviceGeneration, identityPubEd25519: pair.identityPubEd25519,
          });
          return { ok: true, data: stripSecretsFromIpcResponse({ ...result, pair }) };
        }

        case DESKTOP_IPC_CHANNELS.HOST_STOCK_PAIRING: {
          const request = assertStrictPayloadObject(rawPayload, new Set(["context", "proof", "sas"]), "host:stockPairing");
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(request.context));
          const host = this.embeddedHost;
          const status = host?.getStatus();
          const socket = host?.getVerifiedOwnerSocketPath();
          const token = host?.getOwnerAuthToken();
          const deny = () => new DesktopIpcSecurityError("stock_pairing_unavailable", "The local host pairing is unavailable.", 403);
          if (!host || !status || status.ownerUserId !== pinned.userId || !socket || !token || !pinned.workspaceId) throw deny();
          const workspace = pinned.workspaceId;
          if (request.proof === undefined && request.sas === undefined) {
            const data = await callAuthenticatedOwnerSocket(socket, token, "start_stock_pairing", {});
            assertPinnedContextCurrent(pinned, workspace);
            if (host.getOwnerAuthToken() !== token) throw deny();
            this.stockPairing = { context: pinned, token };
            return { ok: true, data: stripSecretsFromIpcResponse(data) };
          }
          const pairing = this.stockPairing;
          if (typeof request.proof !== "string" || request.proof.length > 16_384 ||
              typeof request.sas !== "string" || !/^(?:[a-f0-9]{4}:){7}[a-f0-9]{4}$/.test(request.sas) ||
              !pairing || pairing.token !== token || !pairing.context.isCurrent(workspace)) throw deny();
          let proof: unknown;
          try { proof = JSON.parse(request.proof); } catch { throw deny(); }
          const keyId = stockRecord(proof)?.key_id;
          if (typeof keyId !== "string" || !/^[a-f0-9-]{36}$/.test(keyId)) throw deny();
          const approved = await this.confirmLocalHostAction({ kind: "pair_stock_client", clientSas: request.sas });
          assertPinnedContextCurrent(pinned, workspace);
          if (!approved || this.stockPairing !== pairing || host.getOwnerAuthToken() !== token) throw deny();
          await callAuthenticatedOwnerSocket(socket, token, "complete_stock_pairing", {
            key_id: keyId, sas: request.sas, proof: request.proof,
          });
          assertPinnedContextCurrent(pinned, workspace);
          if (this.stockPairing === pairing) this.stockPairing = undefined;
          return { ok: true, data: { approved: true } };
        }

        case DESKTOP_IPC_CHANNELS.HOST_PAIR_LOCAL: {
          const req = parseHostPairLocalPayload(rawPayload);
          const pinned = assertAuthoritativeState(this.accounts, req.context);
          if (!this.embeddedHost) {
            throw new DesktopIpcSecurityError("local_host_unavailable", "Local host runtime is not configured.");
          }
          const result = await pairLocalHostControlKey({
            confirmAction: this.confirmLocalHostAction,
            userId: pinned.userId,
            expectedDeviceId: req.expectedDeviceId,
            expectedDeviceGeneration: req.expectedDeviceGeneration,
            expectedIdentityPubEd25519: req.expectedIdentityPubEd25519,
            keyId: req.keyId,
            publicKeyP256: req.publicKeyP256,
            label: req.label,
            clientKind: req.clientKind,
            embeddedHost: this.embeddedHost,
            transport: {
              command: (input) => this.connection.command(pinned, input),
              read: (input) => this.connection.read(pinned, input),
            },
            assertCurrent: () => assertPinnedContextCurrent(pinned),
            ...(this.onboardingBrokerIpc ? { brokerIpc: this.onboardingBrokerIpc } : {}),
          });
          return { ok: true, data: stripSecretsFromIpcResponse(result) };
        }

        case DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT: {
          const req = parseHostLaunchNativeAgentPayload(rawPayload);
          const pinned = assertAuthoritativeState(this.accounts, req.context, req.workspaceId);
          const host = this.embeddedHost;
          if (!host) {
            throw new DesktopIpcSecurityError("local_host_unavailable", "Local host runtime is not configured.");
          }
          const embeddedStatus = host.getStatus();
          const defaultModelByProvider: Readonly<Record<string, string>> = {
            codex: "gpt-6-astra",
            claudeAgent: "claude-opus-5-5",
            antigravity: "antigravity-default",
            cursor: "auto",
            muse: "default",
            grok: "default",
            fx: "default",
            kiro: "default",
            pi: "default",
            opencode: "openai/gpt-5",
          };
          const canLaunchEngineThread =
            this.isLocalOwnerHostMode(host, embeddedStatus.mode) &&
            embeddedStatus.state === "running" &&
            typeof host.withOwnerEngineTransport === "function";
          const launchHostStateDir = this.effectiveLocalHostStateDir(host);
          const defaultEmbeddedWorkspace = canLaunchEngineThread
            ? (() => {
                try {
                  return join(realpathSync(launchHostStateDir), "Workspace");
                } catch {
                  return undefined;
                }
              })()
            : undefined;
          const requestedCwd = req.cwd ?? defaultEmbeddedWorkspace;
          const result = await launchNativeLocalAgent({
            confirmAction: this.confirmLocalHostAction,
            ...(req.operationId ? { operationId: req.operationId } : {}),
            userId: pinned.userId,
            workspaceId: req.workspaceId,
            name: req.name,
            provider: req.provider,
            ...(requestedCwd ? { cwd: requestedCwd } : {}),
            ...(req.model ? { model: req.model } : {}),
            ...(req.effort ? { effort: req.effort } : {}),
            ...(req.runtimeMode ? { runtimeMode: req.runtimeMode } : {}),
            preferAtomicCloudBind: !this.atomicCreateAndBindUnsupportedOrigins.has(this.config.apiUrl),
            onAtomicCloudBindUnsupported: () => {
              this.atomicCreateAndBindUnsupportedOrigins.add(this.config.apiUrl);
            },
            ...(canLaunchEngineThread
              ? {
                  launchEngineThread: async (input) => {
                    const ownerAuth = host.getOwnerAuthToken();
                    if (!ownerAuth) {
                      throw new DesktopIpcSecurityError("local_host_unavailable", "Local host is unavailable.");
                    }
                    const hasEngineLeaseCheck = typeof host.getStockEngineLease === "function";
                    const initialLease = hasEngineLeaseCheck ? host.getStockEngineLease() : null;
                    if (hasEngineLeaseCheck && !initialLease) {
                      throw new DesktopIpcSecurityError("local_host_unavailable", "Local engine is unavailable.");
                    }
                    const initialBoot = initialLease
                      ? {
                          generation: initialLease.generation,
                          engineEnvironmentId: initialLease.engineEnvironmentId,
                          port: initialLease.port,
                        }
                      : null;
                    const bootKey = `${ownerAuth}\0${initialBoot ? `${initialBoot.generation}:${initialBoot.port}:${initialBoot.engineEnvironmentId ?? ""}` : "no-lease"}`;
                    const canonicalState = realpathSync(launchHostStateDir);
                    const embeddedWorkspace = join(canonicalState, "Workspace");
                    const isEmbeddedWorkspace = realpathSync(input.cwd) === embeddedWorkspace;
                    const folder = isEmbeddedWorkspace ? null : inspectDesktopProjectFolder(launchHostStateDir, input.cwd);
                    const targetRoot = folder ? folder.root : embeddedWorkspace;
                    const policyPath = resolveHostStatePaths(launchHostStateDir).policyPath;
                    const assertLaunchAllowed = () => {
                      assertPinnedContextCurrent(pinned, req.workspaceId);
                      if (host.getOwnerAuthToken() !== ownerAuth) {
                        throw new DesktopIpcSecurityError("local_host_unavailable", "Local host restarted. Try again.");
                      }
                      if (hasEngineLeaseCheck) {
                        const liveLease = host.getStockEngineLease();
                        if (
                          !liveLease ||
                          !initialBoot ||
                          liveLease.generation !== initialBoot.generation ||
                          liveLease.engineEnvironmentId !== initialBoot.engineEnvironmentId ||
                          liveLease.port !== initialBoot.port
                        ) {
                          throw new DesktopIpcSecurityError("local_host_unavailable", "Local engine restarted. Try again.");
                        }
                      }
                      const liveStatus = host.getStatus();
                      if (
                        !this.isLocalOwnerHostMode(host, liveStatus.mode) ||
                        liveStatus.state !== "running" ||
                        (liveStatus.ownerUserId ?? "").toLowerCase() !== pinned.userId.toLowerCase() ||
                        (liveStatus.deviceId ?? "").toLowerCase() !== input.deviceId.toLowerCase() ||
                        liveStatus.deviceGeneration !== input.deviceGeneration
                      ) {
                        throw new DesktopIpcSecurityError("local_host_unavailable", "Local host state changed. Try again.");
                      }
                      if (folder) {
                        const current = inspectDesktopProjectFolder(launchHostStateDir, folder.root);
                        if (current.root !== folder.root || current.dev !== folder.dev || current.ino !== folder.ino) {
                          throw new DesktopIpcSecurityError("invalid_cwd", "The selected folder changed.");
                        }
                      }
                      const policy = validateHostPolicy(readPrivateBrokerJsonSync(policyPath));
                      if (!folder || policy.allowed_workspace_roots.length > 0) {
                        resolveAllowedWorkspacePath({ candidatePath: targetRoot, devicePolicy: {
                          ...policy, allowed_workspace_roots: effectiveWorkspaceRoots(policy, embeddedWorkspace),
                        } });
                      }
                      if (!policy.allowed_providers.includes(input.provider)) {
                        throw new DesktopIpcSecurityError("provider_not_allowed", "This provider is disabled by host policy.");
                      }
                      return policy;
                    };
                    assertLaunchAllowed();

                    const launched = await this.withPooledOwnerEngineTransport(
                      host,
                      ["orchestration:read", "orchestration:operate", "settings:write"],
                      async (transport) => {
                        assertLaunchAllowed();
                        const metaGeneration = this.localEngineLaunchMetaGeneration;
                        const canUseBootMetaCache =
                          !input.existingThreadId &&
                          !input.expectedProjectId &&
                          typeof host.openLocalOwnerEngineTransport === "function" &&
                          this.localEngineLaunchMetaCache !== null &&
                          this.localEngineLaunchMetaCache.generation === metaGeneration &&
                          this.localEngineLaunchMetaCache.bootKey === bootKey &&
                          this.nowMs() - this.localEngineLaunchMetaCache.fetchedAtMs >= 0 &&
                          this.nowMs() - this.localEngineLaunchMetaCache.fetchedAtMs < LOCAL_ENGINE_LAUNCH_META_TTL_MS;
                        const cachedMeta = canUseBootMetaCache ? this.localEngineLaunchMetaCache : null;
                        const cachedProject = cachedMeta?.projectsByRoot.get(targetRoot) ?? null;
                        const cachedProviderEnabled = Boolean(
                          cachedProject &&
                            cachedProject.workspaceRoot === targetRoot &&
                            cachedMeta?.enabledProjectProviders.has(`${cachedProject.id}:${input.provider}`),
                        );
                        const cachedModel = input.model ?? cachedMeta?.defaultModelsByProvider.get(input.provider) ?? null;

                        let project: EngineProject;
                        let resolvedModel = input.model;
                        if (cachedProject && cachedProviderEnabled && cachedModel) {
                          project = cachedProject;
                          resolvedModel = cachedModel;
                          if (folder) {
                            rememberDesktopProjectFolder(
                              launchHostStateDir,
                              {
                                ownerUserId: pinned.userId,
                                deviceId: input.deviceId,
                                deviceGeneration: input.deviceGeneration,
                              },
                              project.id,
                              folder,
                            );
                          }
                        } else {
                          const metaFetchStartedAtMs = this.nowMs();
                          const [shell, prefetchedSettings, prefetchedConfig] = await Promise.all([
                            readLocalEngineShell(transport),
                            input.existingThreadId
                              ? Promise.resolve<LocalProviderSettingsSnapshot | null>(null)
                              : transport.call<LocalProviderSettingsSnapshot>("server.getSettings", {}).catch(() => null),
                            !input.existingThreadId && !input.model
                              ? transport.call<Record<string, unknown>>("server.getConfig", {}).catch(() => null)
                              : Promise.resolve<Record<string, unknown> | null>(null),
                          ]);
                          assertLaunchAllowed();
                          project = await openLocalProject(transport, targetRoot, assertLaunchAllowed, shell.projects);
                          if (!project?.id || project.workspaceRoot !== targetRoot) {
                            throw new DesktopIpcSecurityError("local_host_unavailable", "Engine could not open the project folder.");
                          }
                          assertLaunchAllowed();
                          if (folder) {
                            rememberDesktopProjectFolder(
                              launchHostStateDir,
                              {
                                ownerUserId: pinned.userId,
                                deviceId: input.deviceId,
                                deviceGeneration: input.deviceGeneration,
                              },
                              project.id,
                              folder,
                            );
                          }
                          // Crash-safe retry reconciliation: if a previous attempt committed this
                          // pre-persisted threadId before losing the reply or crashing, verify its
                          // authoritative engine runtimeMode against the live host policy ceiling
                          // and reuse it instead of dispatching a second thread creation.
                          if (input.existingThreadId && input.existingThreadId !== input.engineThreadId) {
                            throw new DesktopIpcSecurityError(
                              "local_host_unavailable",
                              "Journaled engine thread identity does not match the launch record.",
                            );
                          }
                          if (input.expectedProjectId && project.id !== input.expectedProjectId) {
                            throw new DesktopIpcSecurityError(
                              "local_host_unavailable",
                              "Existing engine project identity does not match the launch record.",
                            );
                          }
                          const existingThread = shell.threads.find((thread) => thread.id === input.engineThreadId);
                          if (existingThread) {
                            if (existingThread.projectId !== project.id || existingThread.deletedAt) {
                              throw new DesktopIpcSecurityError(
                                "local_host_unavailable",
                                "Existing engine thread identity does not match the selected project.",
                              );
                            }
                            const livePolicy = assertLaunchAllowed();
                            if (
                              typeof existingThread.runtimeMode !== "string" ||
                              !isRuntimeMode(existingThread.runtimeMode)
                            ) {
                              throw new DesktopIpcSecurityError(
                                "runtime_mode_unavailable",
                                "Existing engine thread runtime mode is missing or invalid; refusing to bind.",
                              );
                            }
                            const existingMode = existingThread.runtimeMode;
                            if (minRuntimeMode(existingMode, livePolicy.max_runtime_mode) !== existingMode) {
                              throw new DesktopIpcSecurityError(
                                "runtime_mode_exceeds_policy",
                                `Existing engine thread runs in "${existingMode}" mode, which exceeds the current host policy ceiling ("${livePolicy.max_runtime_mode}").`,
                              );
                            }
                            return {
                              projectId: project.id,
                              threadId: existingThread.id,
                              workspaceRoot: targetRoot,
                              runtimeMode: existingMode,
                            };
                          }
                          if (input.existingThreadId) {
                            throw new DesktopIpcSecurityError(
                              "local_host_unavailable",
                              "Previously committed engine thread is no longer available; refusing duplicate launch.",
                            );
                          }
                          await enableLocalProjectProvider(
                            transport,
                            project.id,
                            input.provider,
                            (workspaceRoot) => {
                              if (workspaceRoot !== targetRoot) {
                                throw new DesktopIpcSecurityError("invalid_cwd", "Engine project folder changed.");
                              }
                              assertLaunchAllowed();
                            },
                            { project, settings: prefetchedSettings },
                          );
                          assertLaunchAllowed();
                          if (!resolvedModel) {
                            const toRecord = (value: unknown): Record<string, unknown> | null =>
                              value && typeof value === "object" ? (value as Record<string, unknown>) : null;
                            const cfg = prefetchedConfig;
                            const providers = Array.isArray(cfg?.providers) ? cfg.providers : [];
                            const matched = toRecord(
                              providers.find((p) => {
                                const rec = toRecord(p);
                                return rec?.instanceId === input.provider || rec?.driver === input.provider;
                              }),
                            );
                            const models = Array.isArray(matched?.models) ? (matched.models as unknown[]) : [];
                            const preferred = toRecord(models.find((m) => toRecord(m)?.isDefault === true) ?? models[0]);
                            const preferredSlug = typeof preferred?.slug === "string" ? preferred.slug : "";
                            resolvedModel = preferredSlug || defaultModelByProvider[input.provider] || "default";
                          }
                          if (
                            typeof host.openLocalOwnerEngineTransport === "function" &&
                            metaGeneration === this.localEngineLaunchMetaGeneration &&
                            this.nowMs() - metaFetchStartedAtMs >= 0 &&
                            this.nowMs() - metaFetchStartedAtMs < LOCAL_ENGINE_LAUNCH_META_TTL_MS
                          ) {
                            const existingMeta =
                              this.localEngineLaunchMetaCache?.generation === metaGeneration &&
                              this.localEngineLaunchMetaCache.bootKey === bootKey
                                ? this.localEngineLaunchMetaCache
                                : null;
                            const nextMeta = existingMeta
                              ? existingMeta
                              : {
                                  generation: metaGeneration,
                                  bootKey,
                                  fetchedAtMs: metaFetchStartedAtMs,
                                  projectsByRoot: new Map<string, EngineProject>(),
                                  enabledProjectProviders: new Set<string>(),
                                  defaultModelsByProvider: new Map<string, string>(),
                                };
                            nextMeta.projectsByRoot.set(targetRoot, project);
                            nextMeta.enabledProjectProviders.add(`${project.id}:${input.provider}`);
                            if (resolvedModel && !input.model) {
                              nextMeta.defaultModelsByProvider.set(input.provider, resolvedModel);
                            }
                            this.localEngineLaunchMetaCache = {
                              ...nextMeta,
                              fetchedAtMs: Math.min(nextMeta.fetchedAtMs, metaFetchStartedAtMs),
                            };
                          }
                        }

                        const modelSelection = {
                          instanceId: input.provider,
                          model: resolvedModel!,
                          ...(input.effort ? { options: [{ id: "reasoningEffort", value: input.effort }] } : {}),
                        };
                        // Revalidate pinned account/workspace/boot/folder/provider and derive
                        // runtimeMode from the live policy ceiling immediately before dispatch.
                        const livePolicy = assertLaunchAllowed();
                        const liveEffectiveMode = minRuntimeMode(input.runtimeMode ?? "auto", livePolicy.max_runtime_mode);
                        const created = await transport.call<{ readonly threadId: string }>(
                          "orchestration.launchThread",
                          {
                            commandId: input.engineLaunchCommandId,
                            threadId: input.engineThreadId,
                            projectId: project.id,
                            title: input.name,
                            modelSelection,
                            runtimeMode: liveEffectiveMode,
                            interactionMode: "default",
                            workspaceStrategy: { type: "root" },
                          },
                        );
                        assertLaunchAllowed();
                        if (!created?.threadId || created.threadId !== input.engineThreadId) {
                          throw new DesktopIpcSecurityError("local_host_unavailable", "Engine did not confirm the requested threadId.");
                        }
                        return {
                          projectId: project.id,
                          threadId: created.threadId,
                          workspaceRoot: targetRoot,
                          runtimeMode: liveEffectiveMode,
                        };
                      },
                    );
                    return launched;
                  },
                }
              : {}),
            embeddedHost: host,
            transport: {
              command: (input) => this.connection.command(pinned, input),
              read: (input) => this.connection.read(pinned, input),
            },
            assertCurrent: () => assertPinnedContextCurrent(pinned, req.workspaceId),
            ...(this.onboardingBrokerIpc ? { brokerIpc: this.onboardingBrokerIpc } : {}),
          });
          return { ok: true, data: stripSecretsFromIpcResponse(result) };
        }

        case DESKTOP_IPC_CHANNELS.MCP_LIST_CONNECTORS: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context"]), "mcp:listConnectors");
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(obj.context));
          await stockConnectors?.verify(pinned, false);
          const scope = this.resolveMcpScope(pinned);
          this.mcpGateway.setActiveContextScope(scope);
          const actor = this.buildLocalMcpActor(pinned);
          const connectors = this.mcpGateway
            .listConnectors(actor)
            .map((entry) => this.projectMcpConnectorView(scope, entry.connector, Boolean(stockConnectors)));
          return { ok: true, data: stripSecretsFromIpcResponse({ connectors }) };
        }

        case DESKTOP_IPC_CHANNELS.MCP_UPSERT_REMOTE: {
          const obj = assertStrictPayloadObject(
            rawPayload,
            new Set(["context", "connectorId", "name", "label", "endpointUrl", "issuer", "resource", "scopes", "presetId"]),
            "mcp:upsertRemote",
          );
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(obj.context));
          await stockConnectors?.verify(pinned, true);
          const scope = this.resolveMcpScope(pinned);
          this.mcpGateway.setActiveContextScope(scope);
          if (typeof obj.name !== "string" || typeof obj.endpointUrl !== "string" || typeof obj.issuer !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "name, endpointUrl, and issuer are required strings.");
          }
          const scopes = Array.isArray(obj.scopes) ? obj.scopes.filter((s): s is string => typeof s === "string") : [];
          const actor = this.buildLocalMcpActor(pinned);
          const created = this.mcpGateway.upsertRemoteConnector(actor, {
            ...(typeof obj.connectorId === "string" && obj.connectorId.trim() ? { connectorId: obj.connectorId.trim() } : {}),
            name: obj.name,
            ...(typeof obj.label === "string" ? { label: obj.label } : {}),
            endpointUrl: obj.endpointUrl,
            issuer: obj.issuer,
            ...(typeof obj.resource === "string" && obj.resource.trim() ? { resource: obj.resource.trim() } : {}),
            scopes,
            ...(typeof obj.presetId === "string" && obj.presetId.trim() ? { presetId: obj.presetId.trim() } : {}),
          });
          return {
            ok: true,
            data: stripSecretsFromIpcResponse({ connector: this.projectMcpConnectorView(scope, created, Boolean(stockConnectors)) }),
          };
        }

        case DESKTOP_IPC_CHANNELS.MCP_UPSERT_STDIO: {
          const obj = assertStrictPayloadObject(
            rawPayload,
            new Set(["context", "connectorId", "name", "label", "executablePath", "executableSha256", "argv", "cwd", "env"]),
            "mcp:upsertStdio",
          );
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(obj.context));
          await stockConnectors?.verify(pinned, true);
          const scope = this.resolveMcpScope(pinned);
          this.mcpGateway.setActiveContextScope(scope);
          if (typeof obj.name !== "string" || typeof obj.executablePath !== "string" || typeof obj.cwd !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "name, executablePath, and cwd are required strings.");
          }
          const argv = Array.isArray(obj.argv) ? obj.argv.filter((a): a is string => typeof a === "string") : [];
          const env: Record<string, string> = {};
          if (obj.env && typeof obj.env === "object" && !Array.isArray(obj.env)) {
            for (const [k, v] of Object.entries(obj.env as Record<string, unknown>)) {
              if (typeof v === "string") env[k] = v;
            }
          }
          await stockConnectors?.verify(pinned, true, obj.cwd);
          // Gate 12: Require real native main-process OS confirmation before saving any local stdio connector.
          const confirmed = await this.confirmLocalHostAction({
            kind: "mcp_stdio_connector",
            action: "add_or_update",
            userId: pinned.userId,
            workspaceId: scope.workspaceId,
            name: obj.name.trim(),
            executablePath: obj.executablePath.trim(),
            argv,
            cwd: obj.cwd.trim(),
          });
          await stockConnectors?.verify(pinned, true, obj.cwd);
          assertPinnedContextCurrent(pinned);
          const actor = this.buildLocalMcpActor(pinned, { localNativeOwnerConfirmed: confirmed });
          const created = this.mcpGateway.upsertStdioConnector(actor, {
            ...(typeof obj.connectorId === "string" && obj.connectorId.trim() ? { connectorId: obj.connectorId.trim() } : {}),
            name: obj.name,
            ...(typeof obj.label === "string" ? { label: obj.label } : {}),
            executablePath: obj.executablePath,
            ...(typeof obj.executableSha256 === "string" && obj.executableSha256.trim()
              ? { executableSha256: obj.executableSha256.trim() }
              : {}),
            argv,
            cwd: obj.cwd,
            env,
          });
          return {
            ok: true,
            data: stripSecretsFromIpcResponse({ connector: this.projectMcpConnectorView(scope, created, Boolean(stockConnectors)) }),
          };
        }

        case DESKTOP_IPC_CHANNELS.MCP_SET_ENABLED: {
          const obj = assertStrictPayloadObject(
            rawPayload,
            new Set(["context", "connectorId", "enabled"]),
            "mcp:setEnabled",
          );
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(obj.context));
          await stockConnectors?.verify(pinned, true);
          const scope = this.resolveMcpScope(pinned);
          this.mcpGateway.setActiveContextScope(scope);
          if (typeof obj.connectorId !== "string" || typeof obj.enabled !== "boolean") {
            throw new DesktopIpcSecurityError("invalid_payload", "connectorId and boolean enabled are required.");
          }
          const existing = this.mcpGateway
            .listConnectors(this.buildLocalMcpActor(pinned))
            .find((c) => c.connector.connectorId === obj.connectorId)?.connector;
          let confirmedStdio = false;
          if (existing?.transport === "stdio" && obj.enabled) {
            confirmedStdio = await this.confirmLocalHostAction({
              kind: "mcp_stdio_connector",
              action: "enable",
              userId: pinned.userId,
              workspaceId: scope.workspaceId,
              name: existing.name,
              executablePath: existing.executablePath,
              argv: existing.argv,
              cwd: existing.cwd,
            });
            await stockConnectors?.verify(pinned, true, existing.cwd);
            assertPinnedContextCurrent(pinned);
          }
          const actor = this.buildLocalMcpActor(pinned, { localNativeOwnerConfirmed: confirmedStdio });
          const updated = this.mcpGateway.setConnectorEnabled(actor, obj.connectorId, obj.enabled);
          return {
            ok: true,
            data: stripSecretsFromIpcResponse({ connector: this.projectMcpConnectorView(scope, updated, Boolean(stockConnectors)) }),
          };
        }

        case DESKTOP_IPC_CHANNELS.MCP_REMOVE_CONNECTOR: {
          const obj = assertStrictPayloadObject(
            rawPayload,
            new Set(["context", "connectorId"]),
            "mcp:removeConnector",
          );
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(obj.context));
          await stockConnectors?.verify(pinned, true);
          const scope = this.resolveMcpScope(pinned);
          this.mcpGateway.setActiveContextScope(scope);
          if (typeof obj.connectorId !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "connectorId is required.");
          }
          const existing = this.mcpGateway
            .listConnectors(this.buildLocalMcpActor(pinned))
            .find((c) => c.connector.connectorId === obj.connectorId)?.connector;
          let confirmedStdio = false;
          if (existing?.transport === "stdio") {
            confirmedStdio = await this.confirmLocalHostAction({
              kind: "mcp_stdio_connector",
              action: "remove",
              userId: pinned.userId,
              workspaceId: scope.workspaceId,
              name: existing.name,
              executablePath: existing.executablePath,
              argv: existing.argv,
              cwd: existing.cwd,
            });
            await stockConnectors?.verify(pinned, true);
            assertPinnedContextCurrent(pinned);
          }
          if (this.activeMcpOAuthLoopback?.connectorId === obj.connectorId) {
            await this.closeActiveMcpOAuthLoopback();
            await stockConnectors?.verify(pinned, true);
          }
          const actor = this.buildLocalMcpActor(pinned, { localNativeOwnerConfirmed: confirmedStdio });
          const removed = this.mcpGateway.removeConnector(actor, obj.connectorId);
          return { ok: true, data: { removed } };
        }

        case DESKTOP_IPC_CHANNELS.MCP_SET_TOOL_GRANT: {
          const obj = assertStrictPayloadObject(
            rawPayload,
            new Set(["context", "connectorId", "toolName", "mode"]),
            "mcp:setToolGrant",
          );
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(obj.context));
          await stockConnectors?.verify(pinned, true);
          const scope = this.resolveMcpScope(pinned);
          this.mcpGateway.setActiveContextScope(scope);
          if (
            typeof obj.connectorId !== "string" ||
            typeof obj.toolName !== "string" ||
            (obj.mode !== "denied" && obj.mode !== "ask" && obj.mode !== "allowed")
          ) {
            throw new DesktopIpcSecurityError("invalid_payload", "connectorId, toolName, and valid grant mode are required.");
          }
          const existing = this.mcpGateway
            .listConnectors(this.buildLocalMcpActor(pinned))
            .find((c) => c.connector.connectorId === obj.connectorId)?.connector;
          let confirmedStdio = false;
          if (existing?.transport === "stdio" && obj.mode !== "denied") {
            confirmedStdio = await this.confirmLocalHostAction({
              kind: "mcp_stdio_connector",
              action: "enable",
              userId: pinned.userId,
              workspaceId: scope.workspaceId,
              name: existing.name,
              executablePath: existing.executablePath,
              argv: existing.argv,
              cwd: existing.cwd,
            });
            await stockConnectors?.verify(pinned, true, existing.cwd);
            assertPinnedContextCurrent(pinned);
          }
          const actor = this.buildLocalMcpActor(pinned, { localNativeOwnerConfirmed: confirmedStdio });
          this.mcpGateway.setToolGrant(actor, obj.connectorId, obj.toolName, obj.mode);
          const refreshed = this.mcpGateway
            .listConnectors(this.buildLocalMcpActor(pinned))
            .find((c) => c.connector.connectorId === obj.connectorId)?.connector;
          if (!refreshed) {
            throw new DesktopIpcSecurityError("connector_not_found", "Connector not found after grant update.");
          }
          return {
            ok: true,
            data: stripSecretsFromIpcResponse({ connector: this.projectMcpConnectorView(scope, refreshed, Boolean(stockConnectors)) }),
          };
        }

        case DESKTOP_IPC_CHANNELS.MCP_APPROVE_TOOL_CALL: {
          const obj = assertStrictPayloadObject(
            rawPayload,
            new Set(["context", "connectorId", "toolName", "arguments", "ttlMs"]),
            "mcp:approveToolCall",
          );
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(obj.context));
          await stockConnectors?.verify(pinned, true);
          const scope = this.resolveMcpScope(pinned);
          this.mcpGateway.setActiveContextScope(scope);
          if (typeof obj.connectorId !== "string" || typeof obj.toolName !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "connectorId and toolName are required.");
          }
          if (!obj.arguments || typeof obj.arguments !== "object" || Array.isArray(obj.arguments)) {
            throw new DesktopIpcSecurityError("invalid_payload", "arguments must be a JSON object.");
          }
          const existing = this.mcpGateway
            .listConnectors(this.buildLocalMcpActor(pinned))
            .find((c) => c.connector.connectorId === obj.connectorId)?.connector;
          let confirmedStdio = false;
          if (existing?.transport === "stdio") {
            confirmedStdio = await this.confirmLocalHostAction({
              kind: "mcp_stdio_connector",
              action: "enable",
              userId: pinned.userId,
              workspaceId: scope.workspaceId,
              name: existing.name,
              executablePath: existing.executablePath,
              argv: existing.argv,
              cwd: existing.cwd,
            });
            await stockConnectors?.verify(pinned, true, existing.cwd);
            assertPinnedContextCurrent(pinned);
          }
          const actor = this.buildLocalMcpActor(pinned, { localNativeOwnerConfirmed: confirmedStdio });
          const approval = this.mcpGateway.approveToolCall(actor, {
            connectorId: obj.connectorId,
            toolName: obj.toolName,
            arguments: obj.arguments as Record<string, unknown>,
            ...(typeof obj.ttlMs === "number" && Number.isFinite(obj.ttlMs) ? { ttlMs: obj.ttlMs } : {}),
          });
          return {
            ok: true,
            data: stripSecretsFromIpcResponse({
              approvalId: approval.approvalId,
              expiresAtMs: approval.expiresAtMs,
            }),
          };
        }

        case DESKTOP_IPC_CHANNELS.MCP_START_SIGN_IN: {
          const obj = assertStrictPayloadObject(
            rawPayload,
            new Set(["context", "connectorId", "authorizationEndpoint", "tokenEndpoint", "clientId", "scopes"]),
            "mcp:startSignIn",
          );
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(obj.context));
          await stockConnectors?.verify(pinned, true);
          const scope = this.resolveMcpScope(pinned);
          this.mcpGateway.setActiveContextScope(scope);
          if (typeof obj.connectorId !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "connectorId is required.");
          }
          const listed = this.mcpGateway
            .listConnectors(this.buildLocalMcpActor(pinned))
            .find((c) => c.connector.connectorId === obj.connectorId)?.connector;
          if (!listed || listed.transport !== "https") {
            throw new DesktopIpcSecurityError("connector_not_found", "Remote HTTPS connector not found.");
          }
          const endpoints = this.resolveConnectorOAuthEndpoints(listed, {
            ...(typeof obj.authorizationEndpoint === "string" ? { authorizationEndpoint: obj.authorizationEndpoint } : {}),
            ...(typeof obj.tokenEndpoint === "string" ? { tokenEndpoint: obj.tokenEndpoint } : {}),
            ...(typeof obj.clientId === "string" ? { clientId: obj.clientId } : {}),
          });
          const scopes = Array.isArray(obj.scopes)
            ? obj.scopes.filter((s): s is string => typeof s === "string")
            : listed.scopes;

          await this.closeActiveMcpOAuthLoopback();
          let loopbackHandle: EphemeralLoopbackHandle | null = null;
          loopbackHandle = await startEphemeralLoopbackCallbackServer({
            timeoutMs: SIGN_IN_ATTEMPT_TTL_MS,
            onCallbackUrl: async (rawCallbackUrl) => {
              const parsed = new URL(rawCallbackUrl);
              const code = parsed.searchParams.get("code") ?? "";
              const state = parsed.searchParams.get("state") ?? "";
              const iss = parsed.searchParams.get("iss") ?? undefined;
              const liveActive = this.accounts.getActiveAccount();
              const liveWorkspaceId = this.accounts.getActiveWorkspaceId();
              if (!liveActive || !liveWorkspaceId) {
                throw new Error("No active signed-in workspace for OAuth callback.");
              }
              const liveVerified = this.resolveVerifiedHostIdentity(liveActive.userId);
              if (!liveVerified) {
                throw new Error("Local host identity is not verified for OAuth callback.");
              }
              const liveScope: McpScopeBinding = {
                ownerUserId: liveVerified.ownerUserId,
                deviceId: liveVerified.deviceId,
                deviceGeneration: liveVerified.deviceGeneration,
                workspaceId: liveWorkspaceId,
              };
              await stockConnectors?.verify(pinned, true);
              assertPinnedContextCurrent(pinned);
              await this.mcpGateway.completeOAuthCallback({
                state,
                code,
                redirectUri: loopbackHandle!.callbackUrl,
                ...(iss ? { iss } : {}),
                activeScope: liveScope,
                activeSessionId: this.mcpSessionId,
                ...(stockConnectors ? {
                  signal: stockConnectors.signal,
                  beforePersist: () => stockConnectors.verify(pinned, true),
                } : {}),
              });
              if (this.activeMcpOAuthLoopback?.handle === loopbackHandle) {
                this.activeMcpOAuthLoopback = null;
              }
            },
          });
          this.activeMcpOAuthLoopback = { handle: loopbackHandle, connectorId: listed.connectorId };

          try {
            await stockConnectors?.verify(pinned, true);
            assertPinnedContextCurrent(pinned);
            const actor = this.buildLocalMcpActor(pinned, { trustedOwnerInteraction: true });
            const card = this.mcpGateway.startOAuthSignIn(actor, {
              connectorId: listed.connectorId,
              authorizationEndpoint: endpoints.authorizationEndpoint,
              tokenEndpoint: endpoints.tokenEndpoint,
              clientId: endpoints.clientId,
              redirectUri: loopbackHandle.callbackUrl,
              scopes,
            });
            await this.openExternal(card.authorizationUrl);
            await stockConnectors?.verify(pinned, true);
            return {
              ok: true,
              data: stripSecretsFromIpcResponse({
                started: true as const,
                connectorId: card.connectorId,
                connectorLabel: card.connectorLabel,
                issuer: stockConnectors ? new URL(card.issuer).origin : card.issuer,
                resource: stockConnectors ? new URL(card.resource).origin : card.resource,
                scopes: card.scopes,
                redirectUri: stockConnectors ? "" : card.redirectUri,
                stateExpiresAtMs: card.stateExpiresAtMs,
                launchTarget: card.launchTarget,
              }),
            };
          } catch (err) {
            await this.closeActiveMcpOAuthLoopback();
            throw err;
          }
        }

        case DESKTOP_IPC_CHANNELS.MCP_REVOKE_SIGN_IN: {
          const obj = assertStrictPayloadObject(
            rawPayload,
            new Set(["context", "connectorId"]),
            "mcp:revokeSignIn",
          );
          const pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(obj.context));
          await stockConnectors?.verify(pinned, true);
          const scope = this.resolveMcpScope(pinned);
          this.mcpGateway.setActiveContextScope(scope);
          if (typeof obj.connectorId !== "string") {
            throw new DesktopIpcSecurityError("invalid_payload", "connectorId is required.");
          }
          if (this.activeMcpOAuthLoopback?.connectorId === obj.connectorId) {
            await this.closeActiveMcpOAuthLoopback();
          }
          const actor = this.buildLocalMcpActor(pinned);
          const revoked = this.mcpGateway.revokeConnectorTokens(actor, obj.connectorId);
          let updatedView: McpConnectorView | null = null;
          const existing = this.mcpGateway
            .listConnectors(actor)
            .find((c) => c.connector.connectorId === obj.connectorId)?.connector;
          if (existing) {
            const disabled = this.mcpGateway.setConnectorEnabled(actor, obj.connectorId, false);
            updatedView = this.projectMcpConnectorView(scope, disabled, Boolean(stockConnectors));
          }
          return {
            ok: true,
            data: stripSecretsFromIpcResponse({ revoked, connector: updatedView }),
          };
        }

        case DESKTOP_IPC_CHANNELS.PREVIEW_LIST: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "threadId"]), "preview:list");
          const claim = parseAuthoritativeClaim(obj.context);
          const pinned = assertAuthoritativeState(this.accounts, claim);
          const threadId =
            obj.threadId !== undefined
              ? (() => {
                  if (typeof obj.threadId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(obj.threadId.trim())) {
                    throw new DesktopIpcSecurityError("invalid_payload", "preview:list threadId is invalid.");
                  }
                  return obj.threadId.trim();
                })()
              : undefined;
          const tabs = this.previewPanel.listTabs(
            { loginId: pinned.loginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration },
            threadId,
          );
          return { ok: true, data: stripSecretsFromIpcResponse({ tabs }) };
        }

        case DESKTOP_IPC_CHANNELS.PREVIEW_OPEN: {
          const obj = assertStrictPayloadObject(
            rawPayload,
            new Set(["context", "threadId", "url", "title", "bounds"]),
            "preview:open",
          );
          const claim = parseAuthoritativeClaim(obj.context);
          const pinned = assertAuthoritativeState(this.accounts, claim);
          if (typeof obj.threadId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(obj.threadId.trim())) {
            throw new DesktopIpcSecurityError("invalid_payload", "preview:open requires a valid threadId.");
          }
          if (typeof obj.url !== "string" || !obj.url.trim()) {
            throw new DesktopIpcSecurityError("invalid_payload", "preview:open requires a url.");
          }
          const title = typeof obj.title === "string" ? obj.title : undefined;
          const bounds = parseOptionalPreviewBounds(obj.bounds);
          const scope = {
            loginId: pinned.loginId,
            workspaceId: pinned.workspaceId,
            viewGeneration: pinned.viewGeneration,
          };
          const tab = await this.previewPanel.openTab({
            scope,
            threadId: obj.threadId.trim(),
            url: obj.url,
            ...(title ? { title } : {}),
            ...(bounds ? { bounds } : {}),
          });
          if (!pinned.isCurrent()) {
            await this.previewPanel.closeTab({ scope, tabId: tab.tabId }).catch(() => {});
            throw new DesktopIpcSecurityError("stale_context", "Active account or workspace changed while opening preview.");
          }
          return { ok: true, data: stripSecretsFromIpcResponse({ tab }) };
        }

        case DESKTOP_IPC_CHANNELS.PREVIEW_NAVIGATE: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "tabId", "url"]), "preview:navigate");
          const claim = parseAuthoritativeClaim(obj.context);
          const pinned = assertAuthoritativeState(this.accounts, claim);
          if (typeof obj.tabId !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(obj.tabId)) {
            throw new DesktopIpcSecurityError("invalid_payload", "preview:navigate requires a valid tabId.");
          }
          if (typeof obj.url !== "string" || !obj.url.trim()) {
            throw new DesktopIpcSecurityError("invalid_payload", "preview:navigate requires a url.");
          }
          const scope = {
            loginId: pinned.loginId,
            workspaceId: pinned.workspaceId,
            viewGeneration: pinned.viewGeneration,
          };
          const tab = await this.previewPanel.navigateTab({ scope, tabId: obj.tabId, url: obj.url });
          if (!pinned.isCurrent()) {
            await this.previewPanel.closeTab({ scope, tabId: tab.tabId }).catch(() => {});
            throw new DesktopIpcSecurityError("stale_context", "Active account or workspace changed during navigation.");
          }
          return { ok: true, data: stripSecretsFromIpcResponse({ tab }) };
        }

        case DESKTOP_IPC_CHANNELS.PREVIEW_RELOAD: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "tabId"]), "preview:reload");
          const claim = parseAuthoritativeClaim(obj.context);
          const pinned = assertAuthoritativeState(this.accounts, claim);
          if (typeof obj.tabId !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(obj.tabId)) {
            throw new DesktopIpcSecurityError("invalid_payload", "preview:reload requires a valid tabId.");
          }
          const tab = this.previewPanel.reloadTab({
            scope: { loginId: pinned.loginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration },
            tabId: obj.tabId,
          });
          return { ok: true, data: stripSecretsFromIpcResponse({ tab }) };
        }

        case DESKTOP_IPC_CHANNELS.PREVIEW_SET_BOUNDS: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "tabId", "bounds"]), "preview:setBounds");
          const claim = parseAuthoritativeClaim(obj.context);
          const pinned = assertAuthoritativeState(this.accounts, claim);
          if (typeof obj.tabId !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(obj.tabId)) {
            throw new DesktopIpcSecurityError("invalid_payload", "preview:setBounds requires a valid tabId.");
          }
          const bounds = parseOptionalPreviewBounds(obj.bounds);
          if (!bounds) {
            throw new DesktopIpcSecurityError("invalid_payload", "preview:setBounds requires valid numeric bounds.");
          }
          const tab = this.previewPanel.setTabBounds({
            scope: { loginId: pinned.loginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration },
            tabId: obj.tabId,
            bounds,
          });
          return { ok: true, data: stripSecretsFromIpcResponse({ tab }) };
        }

        case DESKTOP_IPC_CHANNELS.PREVIEW_CLOSE: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "tabId"]), "preview:close");
          const claim = parseAuthoritativeClaim(obj.context);
          const pinned = assertAuthoritativeState(this.accounts, claim);
          if (typeof obj.tabId !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(obj.tabId)) {
            throw new DesktopIpcSecurityError("invalid_payload", "preview:close requires a valid tabId.");
          }
          const closed = await this.previewPanel.closeTab({
            scope: { loginId: pinned.loginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration },
            tabId: obj.tabId,
          });
          return { ok: true, data: { closed } };
        }

        case DESKTOP_IPC_CHANNELS.PREVIEW_CLOSE_THREAD: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "threadId"]), "preview:closeThread");
          const claim = parseAuthoritativeClaim(obj.context);
          assertAuthoritativeState(this.accounts, claim);
          if (typeof obj.threadId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(obj.threadId.trim())) {
            throw new DesktopIpcSecurityError("invalid_payload", "preview:closeThread requires a valid threadId.");
          }
          const closedCount = await this.previewPanel.teardownThread(obj.threadId.trim(), "thread_closed");
          return { ok: true, data: { closedCount } };
        }

        case DESKTOP_IPC_CHANNELS.PREFS_GET: {
          const prefs: DesktopUiPrefs = this.prefs.read();
          return { ok: true, data: prefs };
        }

        case DESKTOP_IPC_CHANNELS.PREFS_SET: {
          const obj = assertStrictPayloadObject(
            rawPayload,
            new Set(["theme", "windowBounds", "linuxPasswordStore"]),
            "prefs:set",
          );
          const saved = this.prefs.write(obj);
          return { ok: true, data: saved };
        }

        case DESKTOP_IPC_CHANNELS.SHELL_OPEN_EXTERNAL: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["url"]), "shell:openExternal");
          if (typeof obj.url !== "string" || !isAllowedExternalUrl(obj.url)) {
            throw new DesktopIpcSecurityError("invalid_external_url", "Only https:// URLs without credentials may open externally.");
          }
          await this.openExternal(obj.url);
          return { ok: true, data: { opened: true } };
        }

        case DESKTOP_IPC_CHANNELS.APP_GET_INFO: {
          if (rawPayload !== undefined) {
            assertStrictPayloadObject(rawPayload, new Set(), "app:getInfo");
          }
          return { ok: true, data: stripSecretsFromIpcResponse(this.getAppInfo()) };
        }

        case DESKTOP_IPC_CHANNELS.APP_GET_LATEST_CLI_RELEASE: {
          if (rawPayload !== undefined) {
            assertStrictPayloadObject(rawPayload, new Set(), "app:getLatestCliRelease");
          }
          const release = await this.getLatestCliRelease();
          return { ok: true, data: release ? stripSecretsFromIpcResponse(release) : null };
        }

        case DESKTOP_IPC_CHANNELS.APP_GET_DEBUG_LOG: {
          if (rawPayload !== undefined) {
            assertStrictPayloadObject(rawPayload, new Set(), "app:getDebugLog");
          }
          return { ok: true, data: stripSecretsFromIpcResponse(this.getDebugLogSnapshot()) };
        }

        default: {
          throw new DesktopIpcSecurityError("unknown_channel", "Unsupported IPC channel.");
        }
      }
    } catch (error) {
      const sanitized = sanitizeIpcError(error);
      this.recordIpcDiagnosticFailure(channel, rawPayload, sanitized);
      return { ok: false, error: sanitized };
    }
  }

  getDebugLogSnapshot(): DesktopDebugLogSnapshot {
    return {
      runtime: "desktop",
      appVersion: this.appVersion,
      platform: this.platform,
      arch: this.arch,
      entries: this.debugLog.snapshot(),
    };
  }

  formatDebugLogText(): string {
    const snap = this.getDebugLogSnapshot();
    return formatDiagnosticLogText({
      runtime: snap.runtime,
      appVersion: snap.appVersion,
      platform: snap.platform,
      arch: snap.arch,
      entries: snap.entries,
    });
  }

  private recordIpcDiagnosticFailure(
    channel: DesktopIpcChannel,
    rawPayload: unknown,
    sanitized: SanitizedIpcError,
  ): void {
    const knownChannels = Object.values(DESKTOP_IPC_CHANNELS) as readonly string[];
    const isKnownChannel = knownChannels.includes(channel);
    let category: DiagnosticCategory = "ipc";
    if (
      channel === DESKTOP_IPC_CHANNELS.TRANSPORT_UPLOAD_STORAGE ||
      channel === DESKTOP_IPC_CHANNELS.TRANSPORT_DOWNLOAD_STORAGE
    ) {
      category = "storage";
    } else if (
      channel === DESKTOP_IPC_CHANNELS.TRANSPORT_READ ||
      channel === DESKTOP_IPC_CHANNELS.TRANSPORT_COMMAND
    ) {
      category = "transport";
    } else if (isKnownChannel && channel.startsWith("commonswarm:host:")) {
      category = "host";
    } else if (isKnownChannel && channel.startsWith("commonswarm:session:")) {
      category = "relay";
    } else if (isKnownChannel && channel.startsWith("commonswarm:auth:")) {
      category = "auth";
    } else if (isKnownChannel && channel.startsWith("commonswarm:app:")) {
      category = "updater";
    }
    let action = isKnownChannel ? channel.slice("commonswarm:".length).toLowerCase() : "unknown_channel";
    const rejectedAtBoundary =
      sanitized.code === "untrusted_sender" ||
      sanitized.code === "untrusted_frame" ||
      sanitized.code === "untrusted_origin" ||
      sanitized.code === "invalid_payload" ||
      sanitized.code === "unknown_field" ||
      sanitized.code === "forbidden_credential_field" ||
      sanitized.code === "payload_too_large" ||
      sanitized.code === "unknown_channel";
    if (!rejectedAtBoundary && rawPayload && typeof rawPayload === "object" && !Array.isArray(rawPayload)) {
      const payloadObj = rawPayload as Record<string, unknown>;
      if (
        channel === DESKTOP_IPC_CHANNELS.TRANSPORT_READ &&
        typeof payloadObj.resource === "string" &&
        ALLOWED_DIAGNOSTIC_READ_RESOURCES.has(payloadObj.resource)
      ) {
        action = `transport:read:${payloadObj.resource}`;
      } else if (
        channel === DESKTOP_IPC_CHANNELS.TRANSPORT_COMMAND &&
        payloadObj.command &&
        typeof payloadObj.command === "object" &&
        !Array.isArray(payloadObj.command)
      ) {
        const kind = (payloadObj.command as Record<string, unknown>).kind;
        if (typeof kind === "string" && ALLOWED_DIAGNOSTIC_COMMAND_KINDS.has(kind)) {
          action = `transport:command:${kind}`;
        }
      }
    }
    this.debugLog.record({
      level: "error",
      category,
      action,
      code: sanitized.code,
      status: sanitized.status,
    });
  }

  /**
   * Mints a short-lived ES256 Relay Ticket strictly inside Electron main so neither Supabase
   * access tokens nor relay tickets ever cross IPC into the renderer process.
   */
  private async mintRelayTicketInMain(
    pinned: PinnedAccountContext,
    request: DesktopSessionOpenRequest,
    signal?: AbortSignal,
  ): Promise<string> {
    const expectedWorkspace =
      request.lane === "workspace_status" ? request.workspaceId : pinned.workspaceId ?? undefined;
    assertPinnedContextCurrent(pinned, expectedWorkspace);

    const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
    let body: Record<string, string>;
    let expectedBindingId: string | null = null;
    let expectedDeviceId: string | null = null;
    let expectedStatusWorkspaceId: string | null = null;

    if (request.lane === "workspace_status") {
      if (
        typeof request.workspaceId !== "string" ||
        !uuidRe.test(request.workspaceId) ||
        !pinned.workspaceId ||
        request.workspaceId.toLowerCase() !== pinned.workspaceId.toLowerCase()
      ) {
        throw new DesktopIpcSecurityError(
          "invalid_payload",
          "Workspace status relay auth requires the active workspace.",
          400,
        );
      }
      expectedStatusWorkspaceId = request.workspaceId.toLowerCase();
      body = { lane: "workspace_status", workspace_id: expectedStatusWorkspaceId };
    } else if (
      typeof request.bindingId === "string" &&
      request.bindingId !== "-" &&
      uuidRe.test(request.bindingId)
    ) {
      expectedBindingId = request.bindingId.toLowerCase();
      body = { lane: "owner", binding_id: expectedBindingId };
    } else if (typeof request.deviceId === "string" && uuidRe.test(request.deviceId)) {
      expectedDeviceId = request.deviceId.toLowerCase();
      body = { lane: "owner", device_id: expectedDeviceId };
    } else {
      throw new DesktopIpcSecurityError(
        "invalid_payload",
        "Owner relay auth requires a valid bindingId or deviceId.",
        400,
      );
    }

    const accessToken = await this.accounts.getValidAccessToken(pinned, { signal });
    assertPinnedContextCurrent(pinned, expectedWorkspace);
    if (!accessToken || accessToken.trim().length === 0) {
      throw new DesktopIpcSecurityError("unauthenticated", "Sign in to connect to the relay.", 401);
    }

    const endpoint = new URL("/functions/v1/relay-auth", this.config.apiUrl);
    if (endpoint.search.length > 0 || endpoint.hash.length > 0) {
      throw new DesktopIpcSecurityError("invalid_request", "relay-auth URL must not include query strings.", 400);
    }

    const timeoutController = new AbortController();
    const timeoutId = setTimeout(() => timeoutController.abort(), this.relayAuthTimeoutMs);
    const combinedSignal = signal
      ? AbortSignal.any([signal, timeoutController.signal])
      : timeoutController.signal;

    let jsonBody: Record<string, unknown> | null = null;
    try {
      let response: Response;
      try {
        response = await this.relayAuthFetchFn(endpoint.toString(), {
          method: "POST",
          redirect: "error",
          headers: {
            Authorization: `Bearer ${accessToken}`,
            apikey: this.config.anonKey,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(body),
          cache: "no-store",
          signal: combinedSignal,
        });
      } catch {
        assertPinnedContextCurrent(pinned, expectedWorkspace);
        throw new DesktopIpcSecurityError("network_error", "Failed to contact relay-auth.", 502);
      }

      assertPinnedContextCurrent(pinned, expectedWorkspace);

      if (
        response.type === "opaqueredirect" ||
        response.redirected ||
        (response.status >= 300 && response.status < 400)
      ) {
        try {
          void response.body?.cancel().catch(() => {});
        } catch {
          // Ignore synchronous cancel error.
        }
        throw new DesktopIpcSecurityError("relay_auth_redirect_blocked", "relay-auth redirects are forbidden.", 502);
      }

      if (!response.ok) {
        try {
          void response.body?.cancel().catch(() => {});
        } catch {
          // Ignore synchronous cancel error.
        }
        if (response.status === 401) {
          throw new DesktopIpcSecurityError("unauthenticated", "Relay authentication failed (401).", 401);
        }
        if (response.status === 403) {
          throw new DesktopIpcSecurityError("forbidden", "Relay access denied (403).", 403);
        }
        if (response.status === 404) {
          throw new DesktopIpcSecurityError("not_found", "Relay target was not found (404).", 404);
        }
        throw new DesktopIpcSecurityError(
          "relay_auth_failed",
          `Relay authentication failed (HTTP ${response.status}).`,
          response.status >= 400 && response.status < 600 ? response.status : 502,
        );
      }

      const rawText = await readBoundedRelayAuthResponseText(
        response,
        MAX_RELAY_AUTH_RESPONSE_BYTES,
        combinedSignal,
      );
      assertPinnedContextCurrent(pinned, expectedWorkspace);

      try {
        const parsed = JSON.parse(rawText) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          jsonBody = parsed as Record<string, unknown>;
        }
      } catch {
        jsonBody = null;
      }
    } finally {
      clearTimeout(timeoutId);
    }

    assertPinnedContextCurrent(pinned, expectedWorkspace);

    const ticket = typeof jsonBody?.ticket === "string" ? jsonBody.ticket : "";
    const lane = jsonBody?.lane;
    if (
      !ticket ||
      ticket === DESKTOP_MAIN_AUTH_SENTINEL ||
      Buffer.byteLength(ticket, "utf8") > MAX_FIRST_AUTH_FRAME_BYTES - 128 ||
      lane !== request.lane
    ) {
      throw new DesktopIpcSecurityError("auth_failed", "relay-auth returned an invalid ticket payload.", 502);
    }

    if (expectedStatusWorkspaceId) {
      const returnedWorkspace =
        typeof jsonBody?.workspace_id === "string" ? jsonBody.workspace_id.toLowerCase() : "";
      if (returnedWorkspace !== expectedStatusWorkspaceId) {
        throw new DesktopIpcSecurityError("auth_failed", "relay-auth workspace_id mismatch.", 502);
      }
    } else if (expectedBindingId) {
      const returnedBinding =
        typeof jsonBody?.binding_id === "string" ? jsonBody.binding_id.toLowerCase() : "";
      if (returnedBinding !== expectedBindingId ||
          (request.stockControlKeyEpoch !== undefined && (
            jsonBody?.device_id !== request.deviceId || jsonBody?.device_generation !== request.deviceGeneration ||
            jsonBody?.binding_epoch !== request.bindingEpoch || jsonBody?.control_key_epoch !== request.stockControlKeyEpoch
          ))) {
        throw new DesktopIpcSecurityError("auth_failed", "relay-auth binding_id mismatch.", 502);
      }
    } else if (expectedDeviceId) {
      const returnedDevice =
        typeof jsonBody?.device_id === "string" ? jsonBody.device_id.toLowerCase() : "";
      if (returnedDevice !== expectedDeviceId) {
        throw new DesktopIpcSecurityError("auth_failed", "relay-auth device_id mismatch.", 502);
      }
    }

    return ticket;
  }

  private pruneExpiredStorageGrants(now = this.nowMs()): void {
    for (const [handle, grant] of this.storageGrants.entries()) {
      if (grant.expiresAtMs <= now) {
        this.storageGrants.delete(handle);
      }
    }
  }

  private revokeStorageGrantsForLogin(loginId: string): void {
    for (const [handle, grant] of this.storageGrants.entries()) {
      if (grant.loginId === loginId) {
        this.storageGrants.delete(handle);
      }
    }
  }

  private issueStorageGrant(
    kind: "download" | "upload",
    loginId: string,
    workspaceId: string,
    realPath: string,
    ttlSeconds: number,
  ): string {
    try {
      resolveSafeStorageUrl(this.config.apiUrl, realPath);
    } catch {
      throw new DesktopIpcSecurityError(
        "unsafe_storage_path",
        `CommonSwarm did not receive a safe ${kind} path.`,
        502,
      );
    }
    const now = this.nowMs();
    this.pruneExpiredStorageGrants(now);
    while (this.storageGrants.size >= MAX_DESKTOP_STORAGE_GRANTS) {
      const oldest = this.storageGrants.keys().next().value;
      if (oldest === undefined) break;
      this.storageGrants.delete(oldest);
    }
    const handle = `${DESKTOP_STORAGE_GRANT_PREFIX}${kind}/${randomUUID()}`;
    this.storageGrants.set(handle, {
      kind,
      loginId,
      workspaceId,
      realPath,
      expiresAtMs: now + ttlSeconds * 1000,
    });
    return handle;
  }

  private replaceCommandStoragePathsWithGrants(
    commandKind: string,
    pinned: PinnedAccountContext,
    workspaceId: string,
    data: unknown,
  ): unknown {
    assertPinnedContextCurrent(pinned, workspaceId);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new DesktopIpcSecurityError(
        "invalid_storage_response",
        "CommonSwarm did not receive a valid storage response.",
        502,
      );
    }
    const record = data as Record<string, unknown>;
    if (commandKind === "file_download_url") {
      const hasInlineMode = record.download_mode === "encrypted_v2_decrypted";
      const hasInlineContent = record.content_b64 !== undefined && record.content_b64 !== null;
      if (hasInlineMode || hasInlineContent) {
        if (
          record.download_path !== null ||
          typeof record.content_b64 !== "string" ||
          record.content_b64.length > MAX_INLINE_DOWNLOAD_B64_CHARS
        ) {
          throw new DesktopIpcSecurityError(
            "invalid_storage_response",
            "CommonSwarm did not receive a valid inline download response.",
            502,
          );
        }
        return record;
      }
      if (
        typeof record.download_path !== "string" ||
        !record.download_path.startsWith("/storage/v1/") ||
        record.download_path.startsWith(DESKTOP_STORAGE_GRANT_PREFIX)
      ) {
        throw new DesktopIpcSecurityError(
          "unsafe_storage_path",
          "CommonSwarm did not receive a safe download path.",
          502,
        );
      }
      const rawTtl = record.download_url_expires_in_seconds;
      const ttlSeconds =
        typeof rawTtl === "number" && Number.isFinite(rawTtl) && rawTtl > 0
          ? Math.min(MAX_DOWNLOAD_GRANT_TTL_SEC, Math.max(MIN_DOWNLOAD_GRANT_TTL_SEC, Math.floor(rawTtl)))
          : DEFAULT_DOWNLOAD_GRANT_TTL_SEC;
      const handle = this.issueStorageGrant("download", pinned.loginId, workspaceId, record.download_path, ttlSeconds);
      return { ...record, download_path: handle };
    }
    if (commandKind === "file_version_create" || commandKind === "attachment_stage_create") {
      if (record.upload_mode === "encrypted_v2") {
        if (record.upload_path !== null && record.upload_path !== undefined) {
          throw new DesktopIpcSecurityError(
            "invalid_storage_response",
            "CommonSwarm did not receive a valid inline upload response.",
            502,
          );
        }
        const next: Record<string, unknown> = { ...record };
        delete next.upload_token;
        return next;
      }
      if (
        typeof record.upload_path !== "string" ||
        !record.upload_path.startsWith("/storage/v1/") ||
        record.upload_path.startsWith(DESKTOP_STORAGE_GRANT_PREFIX)
      ) {
        throw new DesktopIpcSecurityError(
          "unsafe_storage_path",
          "CommonSwarm did not receive a safe upload path.",
          502,
        );
      }
      const handle = this.issueStorageGrant(
        "upload",
        pinned.loginId,
        workspaceId,
        record.upload_path,
        DEFAULT_UPLOAD_GRANT_TTL_SEC,
      );
      const next: Record<string, unknown> = { ...record, upload_path: handle };
      delete next.upload_token;
      return next;
    }
    return data;
  }

  private resolveAuthorizedStoragePath(
    kind: "download" | "upload",
    loginId: string,
    workspaceId: string,
    requestedPath: string,
  ): string {
    if (!requestedPath.startsWith(DESKTOP_STORAGE_GRANT_PREFIX)) {
      throw new DesktopIpcSecurityError(
        "storage_grant_invalid",
        "Storage transfer requires an authorized desktop storage grant.",
        403,
      );
    }
    const now = this.nowMs();
    const grant = this.storageGrants.get(requestedPath);
    if (!grant) {
      throw new DesktopIpcSecurityError("storage_grant_invalid", "Storage transfer grant is invalid or expired.", 403);
    }
    if (grant.expiresAtMs <= now) {
      this.storageGrants.delete(requestedPath);
      throw new DesktopIpcSecurityError("storage_grant_invalid", "Storage transfer grant is invalid or expired.", 403);
    }
    if (grant.kind !== kind || grant.loginId !== loginId || grant.workspaceId !== workspaceId) {
      throw new DesktopIpcSecurityError("storage_grant_invalid", "Storage transfer grant is invalid or expired.", 403);
    }
    return grant.realPath;
  }

  getVaultV2Status(): DesktopHostVaultV2Status {
    if (!this.credentialsVaultV2 || !this.installationKeysVaultV2) {
      return {
        enabled: false,
        locked: false,
        migratedCredentialsFromV1: false,
        migratedInstallationKeysFromV1: false,
        activeKeyVersion: null,
      };
    }
    const locked = this.credentialsVaultV2.isLocked() || this.installationKeysVaultV2.isLocked();
    return {
      enabled: true,
      locked,
      migratedCredentialsFromV1: this.credentialsVaultV2.wasMigratedFromV1(),
      migratedInstallationKeysFromV1: this.installationKeysVaultV2.wasMigratedFromV1(),
      activeKeyVersion: locked ? null : this.credentialsVaultV2.getActiveKeyVersion().toString(10),
    };
  }

  /**
   * Startup/migration and restart unlock entrypoint for opt-in `DesktopLocalVaultV2`.
   * Migrates legacy v1 vaults atomically in-process with verified readback before legacy
   * removal; remains strictly locked on missing, weak, or unavailable key handles.
   */
  async initializeVaultV2(): Promise<DesktopHostVaultV2Status> {
    if (!this.credentialsVaultV2 || !this.installationKeysVaultV2) {
      return this.getVaultV2Status();
    }
    try {
      await this.credentialsVaultV2.initializeOrMigrate();
      await this.installationKeysVaultV2.initializeOrMigrate();
      return this.getVaultV2Status();
    } catch (err) {
      this.credentialsVaultV2.lock();
      this.installationKeysVaultV2.lock();
      throw err;
    }
  }

  async flushVaultV2(): Promise<void> {
    await this.credentialsVaultV2?.flushPendingWrites();
    await this.installationKeysVaultV2?.flushPendingWrites();
  }

  private currentRealtimeScopeKey(): string {
    const active = this.accounts.getActiveAccount();
    return `${active?.loginId ?? ""}|${this.accounts.getActiveWorkspaceId() ?? ""}|${this.accounts.getViewGeneration()}`;
  }

  private emitRealtimeEvent(event: DesktopRealtimeEvent): void {
    if (this.destroyed || !this.onRealtimeEvent) return;
    try {
      this.onRealtimeEvent(event);
    } catch {
      // Isolate event sink errors.
    }
  }

  private teardownRealtimeEpoch(epoch: number): void {
    if (this.realtimeSubEpoch === epoch) {
      this.teardownActiveRealtime();
    }
  }

  private teardownActiveRealtime(): void {
    this.realtimeSubEpoch += 1;
    const pendingAbort = this.realtimeSubscribeAbort;
    this.realtimeSubscribeAbort = null;
    if (pendingAbort) {
      try {
        pendingAbort.abort();
      } catch {
        // Best-effort abort of in-flight realtime subscribe.
      }
    }
    const current = this.activeRealtime;
    this.activeRealtime = null;
    if (!current) return;
    try {
      current.handle.unsubscribe();
    } catch {
      // Best-effort realtime teardown.
    }
  }

  /**
   * Synchronously tear down any active main-process Realtime subscription (e.g. on
   * top-level window navigation, window destruction, or shutdown).
   */
  teardownRealtimeSubscriptions(): void {
    this.teardownActiveRealtime();
  }

  /**
   * Called on OS power resume (`powerMonitor` `"resume"`). Tears down any half-open
   * main-process Realtime socket and notifies the renderer to re-establish with a fresh
   * JWT and catch up missed channel signals.
   */
  handleSystemResume(): void {
    if (this.destroyed) return;
    const current = this.activeRealtime;
    if (current) {
      const stillCurrent = current.pinned.isCurrent(current.workspaceId);
      this.teardownActiveRealtime();
      if (stillCurrent) {
        this.emitRealtimeEvent({
          subscriptionId: current.subscriptionId,
          loginId: current.pinned.loginId,
          workspaceId: current.workspaceId,
          viewGeneration: current.pinned.viewGeneration,
          kind: "disconnect",
          reason: "system_resume",
        });
      }
      return;
    }
    // Even if the renderer previously exhausted reconnect attempts while asleep (`status: "error"`),
    // notify it so `ShellConnectionManager.reconnectIfActive("system_resume")` can recover.
    this.teardownActiveRealtime();
    const pinned = this.accounts.pinContext();
    if (!pinned || !pinned.workspaceId) return;
    this.emitRealtimeEvent({
      subscriptionId: "*",
      loginId: pinned.loginId,
      workspaceId: pinned.workspaceId,
      viewGeneration: pinned.viewGeneration,
      kind: "system_resume",
      reason: "system_resume",
    });
  }

  async destroy(options?: { readonly forUpdateInstall?: boolean }): Promise<void> {
    this.destroyed = true;
    this.teardownActiveRealtime();
    this.invalidateStockBindingAuthorityCache();
    closePooledOwnerSocket();
    invalidateDetectedLocalProvidersCache();
    if (options?.forUpdateInstall) {
      this.updater.stopBackgroundPolling();
    } else {
      await this.updater.destroy();
    }
    this.channelWake?.stop();
    await this.channelWakeMcp?.close();
    this.unsubAccounts();
    this.unsubEmbeddedHostStatus?.();
    if (this.newAccountDeviceTimer) clearInterval(this.newAccountDeviceTimer);
    this.embeddedHost?.setRunningHostConfirmation?.(null);
    if (this.hostAutomationRetryTimer) clearTimeout(this.hostAutomationRetryTimer);
    this.hostAutomationRetryTimer = null;
    this.hostEnrollAuthority = null;
    await this.whenHostAutomationIdle();
    this.authorizedThreadBindings.clear();
    this.storageGrants.clear();
    this.closeProviderSession();
    await this.localProviderAuth.reset();
    this.sessionTransport.closeAll("desktop_shutdown");
    await this.closeActiveLoopback();
    await this.fenceMcpGatewayOnContextChange();
    await this.stopProviderMcpIssuanceBridge();
    await this.mcpGateway.stopTrustedProviderMcpBridge();
    await this.connection.disconnect("desktop_shutdown");
    await this.embeddedHost?.stop();
    this.accounts.destroy();
    await this.credentialsVaultV2?.destroy();
    await this.installationKeysVaultV2?.destroy();
  }
}
