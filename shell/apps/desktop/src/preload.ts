import { createStockDesktopApi } from "./upstream-shims/stock-preload.ts";
import { desktopAuthConfiguration } from "./upstream-shims/app/DesktopClerk.ts";
import { desktopBranding } from "./upstream-shims/app/DesktopAppIdentity.ts";
import { customFrontendEnabled } from "./upstream-shims/app/DesktopCustomFrontend.ts";
import { ATTACHMENT_DOWNLOAD_CHANNEL, type DesktopAttachmentRequest } from "./upstream-shims/download-channels.ts";
import { DESKTOP_STOCK_CHANNELS, DESKTOP_STOCK_EVENT } from "./constants.ts";
import type { ProviderUsageBridge, ProjectProviderBridge, ProjectProviderEvent, ProjectProviderResult } from "../../../packages/contracts/src/project-providers.ts";
/**
 * Minimal sandboxed Electron preload bridge (`contextIsolation: true`, `sandbox: true`,
 * `nodeIntegration: false`).
 *
 * Exposes ONLY narrow typed IPC methods on `window.commonswarmDesktop` — NEVER exposes
 * raw `ipcRenderer`, Node APIs, or credential material.
 */
import {
  CHAT_ATTACHMENT_MAX_BYTES,
  resolveSafeStorageUrl,
  type DesktopDebugLogSnapshot,
  type EnvironmentCapabilities,
  type ShellAuthProvider,
  type ShellSignInPurpose,
} from "../../../packages/contracts/src/index.ts";
import type {
  McpConnectorView,
  McpToolGrantMode,
} from "../../../packages/upstream-orchestration/src/index.ts";
import { DESKTOP_EVENT_CHANNELS, DESKTOP_IPC_CHANNELS } from "./constants.ts";
import type {
  DesktopAuthStateSnapshot,
  DesktopIpcResult,
  DesktopSignOutAllIpcData,
  DesktopSignOutIpcData,
} from "./desktop-host.ts";
import type { DesktopAuthoritativeClaim } from "./ipc-guard.ts";
import type { DesktopUiPrefs } from "./safe-storage.ts";
import type { DesktopLocalHostStatus } from "./embedded-host.ts";
import type { DesktopAppInfo, DesktopUpdateCheckResult } from "./desktop-updates.ts";
import type { DesktopUpdateActionResult, DesktopUpdateState } from "./desktop-update-machine.ts";
import type {
  ConfigureEmbeddedRuntimeLimitResult,
  DetectedLocalProvider,
  LaunchNativeLocalAgentResult,
  PairLocalHostControlKeyResult,
  SetupEmbeddedLocalHostResult,
} from "./local-host-onboarding.ts";
import type {
  DesktopSessionEvent,
  DesktopSessionOpenRequest,
  DesktopSessionOpenResult,
} from "./session-transport.ts";
import type { PreviewBounds, PreviewTabSummary } from "./preview-panel.ts";
import type {
  AttachedDeviceSession,
  SimulatorDeviceSummary,
  SimulatorPlatform,
} from "./device-panel.ts";
import type { DesktopPermissionsSnapshot, MacOsPermissionKind } from "./macos-permissions.ts";
import type { DesktopWindowChromeState } from "./window-chrome.ts";

export interface ElectronPreloadBindings {
  webFrame?: { getZoomFactor(): number };
  contextBridge: {
    exposeInMainWorld(apiKey: string, api: unknown): void;
  };
  ipcRenderer: {
    invoke(channel: string, ...args: unknown[]): Promise<unknown>;
    on(channel: string, listener: (_event: unknown, data: unknown) => void): void;
    removeListener(channel: string, listener: (_event: unknown, data: unknown) => void): void;
  };
}

export interface CommonSwarmDesktopBridge extends ProjectProviderBridge, ProviderUsageBridge {
  saveAttachment(input: DesktopAttachmentRequest): Promise<boolean>;
  getAuthState(): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  beginOAuthSignIn(input: {
    provider: ShellAuthProvider;
    purpose: ShellSignInPurpose;
  }): Promise<DesktopIpcResult<{ started: boolean; callbackMode: string }>>;
  completeManualOAuthCallback(input: {
    callbackUrl: string;
  }): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  switchAccount(input: {
    context: DesktopAuthoritativeClaim;
    targetLoginId: string;
  }): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  signOut(input: {
    context: DesktopAuthoritativeClaim;
    targetLoginId?: string;
  }): Promise<DesktopIpcResult<DesktopSignOutIpcData>>;
  signOutAll(input?: {
    context?: DesktopAuthoritativeClaim;
  }): Promise<DesktopIpcResult<DesktopSignOutAllIpcData>>;
  setActiveWorkspace(input: {
    context: DesktopAuthoritativeClaim;
    workspaceId: string | null;
  }): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  getCapabilities(): Promise<DesktopIpcResult<EnvironmentCapabilities>>;
  read<T = Record<string, unknown>>(input: {
    context: DesktopAuthoritativeClaim;
    resource: string;
    workspaceId?: string;
    payload?: Readonly<Record<string, unknown>>;
  }): Promise<DesktopIpcResult<T>>;
  command<T = Record<string, unknown>>(input: {
    context: DesktopAuthoritativeClaim;
    commandId: string;
    workspaceId: string;
    scope?: "workspace" | "account";
    command: Readonly<Record<string, unknown>>;
  }): Promise<DesktopIpcResult<T>>;
  uploadStorage(input: {
    context: DesktopAuthoritativeClaim;
    workspaceId: string;
    uploadPath: string;
    contentType: string;
    bytes: Uint8Array | ArrayBuffer;
  }): Promise<DesktopIpcResult<{ readonly ok: boolean; readonly status: number }>>;
  downloadStorage(input: {
    context: DesktopAuthoritativeClaim;
    workspaceId: string;
    downloadPath: string;
    maxBytes?: number;
  }): Promise<DesktopIpcResult<{ readonly bytes: Uint8Array; readonly contentType: string }>>;
  discoverLocalHost(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly pins: readonly Pick<import("../../../packages/session-client/src/types.ts").PinnedHostIdentity,
      "deviceId" | "deviceGeneration" | "identityPubEd25519">[];
  }): Promise<DesktopIpcResult<import("./local-discovery-types.ts").DiscoveredLocalHost | null>>;
  openSessionSocket(input: {
    context: DesktopAuthoritativeClaim;
  } & DesktopSessionOpenRequest): Promise<DesktopIpcResult<DesktopSessionOpenResult>>;
  sendSessionFrame(input: {
    context: DesktopAuthoritativeClaim;
    sessionId: string;
    frameJson: string;
  }): Promise<DesktopIpcResult<{ sent: boolean }>>;
  closeSessionSocket(input: {
    context?: DesktopAuthoritativeClaim;
    sessionId: string;
    code?: number;
    reason?: string;
  }): Promise<DesktopIpcResult<{ closed: boolean }>>;
  onSessionEvent(listener: (event: DesktopSessionEvent) => void): () => void;
  getLocalHostStatus(input?: {
    readonly context?: DesktopAuthoritativeClaim;
  }): Promise<DesktopIpcResult<DesktopLocalHostStatus>>;
  pairStockClient(input: { context: DesktopAuthoritativeClaim; proof?: string; sas?: string }): Promise<DesktopIpcResult<unknown>>;
  configureLocalHostRuntimeLimit(): Promise<DesktopIpcResult<ConfigureEmbeddedRuntimeLimitResult>>;
  onLocalHostStatusChanged(listener: (status: DesktopLocalHostStatus) => void): () => void;
  enableLocalProvider(input: { context: DesktopAuthoritativeClaim; deviceId: string; projectId: string; provider: string }): Promise<DesktopIpcResult<{ configured: boolean }>>;
  detectLocalProviders(): Promise<DesktopIpcResult<{ readonly providers: readonly DetectedLocalProvider[] }>>;
  closeLocalProject(input: { context: DesktopAuthoritativeClaim; deviceId: string; deviceGeneration: number; projectId: string }): Promise<DesktopIpcResult<null>>;
  pickLocalProject(input: { context: DesktopAuthoritativeClaim; deviceId: string; deviceGeneration: number }): Promise<DesktopIpcResult<{ projectId: string; workspaceRoot: string } | null>>;
  setupLocalHost(input: {
    context: DesktopAuthoritativeClaim;
    label?: string;
    freshIdentity?: true;
  }): Promise<DesktopIpcResult<SetupEmbeddedLocalHostResult & { pair: PairLocalHostControlKeyResult }>>;
  renameLocalHost(input: {
    context: DesktopAuthoritativeClaim;
    label: string;
  }): Promise<DesktopIpcResult<{ readonly label: string }>>;
  pairLocalHost(input: {
    context: DesktopAuthoritativeClaim;
    expectedDeviceId: string;
    expectedDeviceGeneration: number;
    expectedIdentityPubEd25519: string;
    keyId: string;
    publicKeyP256: string;
    label: string;
    clientKind: "web" | "desktop" | "mobile" | "cli";
  }): Promise<DesktopIpcResult<PairLocalHostControlKeyResult>>;
  launchNativeAgent(input: {
    context: DesktopAuthoritativeClaim;
    operationId?: string;
    workspaceId: string;
    name: string;
    provider: string;
    cwd?: string;
  }): Promise<DesktopIpcResult<LaunchNativeLocalAgentResult>>;
  mcpListConnectors(input: {
    context: DesktopAuthoritativeClaim;
  }): Promise<DesktopIpcResult<{ readonly connectors: readonly McpConnectorView[] }>>;
  mcpUpsertRemote(input: {
    context: DesktopAuthoritativeClaim;
    connectorId?: string;
    name: string;
    label?: string;
    endpointUrl: string;
    issuer: string;
    resource?: string;
    scopes?: readonly string[];
    presetId?: string;
  }): Promise<DesktopIpcResult<{ readonly connector: McpConnectorView }>>;
  mcpUpsertStdio(input: {
    context: DesktopAuthoritativeClaim;
    connectorId?: string;
    name: string;
    label?: string;
    executablePath: string;
    executableSha256?: string;
    argv: readonly string[];
    cwd: string;
    env?: Readonly<Record<string, string>>;
  }): Promise<DesktopIpcResult<{ readonly connector: McpConnectorView }>>;
  mcpSetEnabled(input: {
    context: DesktopAuthoritativeClaim;
    connectorId: string;
    enabled: boolean;
  }): Promise<DesktopIpcResult<{ readonly connector: McpConnectorView }>>;
  mcpRemoveConnector(input: {
    context: DesktopAuthoritativeClaim;
    connectorId: string;
  }): Promise<DesktopIpcResult<{ readonly removed: boolean }>>;
  mcpSetToolGrant(input: {
    context: DesktopAuthoritativeClaim;
    connectorId: string;
    toolName: string;
    mode: McpToolGrantMode;
  }): Promise<DesktopIpcResult<{ readonly connector: McpConnectorView }>>;
  mcpApproveToolCall(input: {
    context: DesktopAuthoritativeClaim;
    connectorId: string;
    toolName: string;
    arguments: Record<string, unknown>;
    ttlMs?: number;
  }): Promise<DesktopIpcResult<{ readonly approvalId: string; readonly expiresAtMs: number }>>;
  mcpStartSignIn(input: {
    context: DesktopAuthoritativeClaim;
    connectorId: string;
    authorizationEndpoint?: string;
    tokenEndpoint?: string;
    clientId?: string;
    scopes?: readonly string[];
  }): Promise<DesktopIpcResult<{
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
  mcpRevokeSignIn(input: {
    context: DesktopAuthoritativeClaim;
    connectorId: string;
  }): Promise<DesktopIpcResult<{ readonly revoked: boolean; readonly connector: McpConnectorView | null }>>;
  previewListTabs(input: {
    context: DesktopAuthoritativeClaim;
    threadId?: string;
  }): Promise<DesktopIpcResult<{ readonly tabs: readonly PreviewTabSummary[] }>>;
  previewOpenTab(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
    url: string;
    title?: string;
    bounds?: PreviewBounds;
  }): Promise<DesktopIpcResult<{ readonly tab: PreviewTabSummary }>>;
  previewNavigateTab(input: {
    context: DesktopAuthoritativeClaim;
    tabId: string;
    url: string;
  }): Promise<DesktopIpcResult<{ readonly tab: PreviewTabSummary }>>;
  previewReloadTab(input: {
    context: DesktopAuthoritativeClaim;
    tabId: string;
  }): Promise<DesktopIpcResult<{ readonly tab: PreviewTabSummary }>>;
  previewSetBounds(input: {
    context: DesktopAuthoritativeClaim;
    tabId: string;
    bounds: PreviewBounds;
  }): Promise<DesktopIpcResult<{ readonly tab: PreviewTabSummary }>>;
  previewCloseTab(input: {
    context: DesktopAuthoritativeClaim;
    tabId: string;
  }): Promise<DesktopIpcResult<{ readonly closed: boolean }>>;
  previewCloseThread(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
  }): Promise<DesktopIpcResult<{ readonly closedCount: number }>>;
  deviceList(input: {
    context: DesktopAuthoritativeClaim;
    threadId?: string;
  }): Promise<DesktopIpcResult<{
    readonly devices: readonly SimulatorDeviceSummary[];
    readonly sessions: readonly AttachedDeviceSession[];
  }>>;
  deviceOpen(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
    deviceId: string;
    platform: SimulatorPlatform;
    name?: string;
    userInitiated: true;
  }): Promise<DesktopIpcResult<{ readonly session: AttachedDeviceSession }>>;
  deviceOpenUrl(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
    deviceId: string;
    platform: SimulatorPlatform;
    url: string;
    userInitiated: true;
  }): Promise<DesktopIpcResult<{ readonly opened: true; readonly url: string }>>;
  deviceScreenshot(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
    deviceId: string;
    platform: SimulatorPlatform;
    userInitiated: true;
  }): Promise<DesktopIpcResult<{ readonly mimeType: "image/png"; readonly dataUrl: string; readonly byteLength: number }>>;
  deviceClose(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
    sessionId?: string;
    deviceId?: string;
    platform?: SimulatorPlatform;
    shutdown?: boolean;
    userInitiated?: boolean;
  }): Promise<DesktopIpcResult<{ readonly closed: boolean; readonly shutdownExecuted: boolean }>>;
  deviceCloseThread(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
  }): Promise<DesktopIpcResult<{ readonly closedCount: number }>>;
  getPermissionsStatus(): Promise<DesktopIpcResult<DesktopPermissionsSnapshot>>;
  requestPermission(input: {
    kind: MacOsPermissionKind;
  }): Promise<DesktopIpcResult<{ readonly granted: boolean; readonly snapshot: DesktopPermissionsSnapshot }>>;
  openPermissionSettings(input: {
    kind: MacOsPermissionKind;
  }): Promise<DesktopIpcResult<{ readonly opened: boolean; readonly url: string | null }>>;
  getPrefs(): Promise<DesktopIpcResult<DesktopUiPrefs>>;
  setPrefs(patch: Partial<DesktopUiPrefs>): Promise<DesktopIpcResult<DesktopUiPrefs>>;
  openExternal(url: string): Promise<DesktopIpcResult<{ opened: boolean }>>;
  getAppInfo(): Promise<DesktopIpcResult<DesktopAppInfo>>;
  getDebugLog(): Promise<DesktopIpcResult<DesktopDebugLogSnapshot>>;
  checkForUpdates(): Promise<DesktopIpcResult<DesktopUpdateCheckResult>>;
  getUpdateState(): Promise<DesktopIpcResult<DesktopUpdateState>>;
  downloadUpdate(): Promise<DesktopIpcResult<DesktopUpdateActionResult>>;
  installUpdate(input?: {
    readonly expectedVersion?: string;
  }): Promise<DesktopIpcResult<DesktopUpdateActionResult>>;
  openUpdateUrl(url: string): Promise<DesktopIpcResult<{ opened: boolean }>>;
  getWindowChrome(): Promise<DesktopIpcResult<DesktopWindowChromeState>>;
  onCheckForUpdatesRequested(listener: (event: { readonly source: string; readonly requestedAt: string }) => void): () => void;
  onCopyDebugLogRequested(listener: (event: { readonly source: string; readonly requestedAt: string }) => void): () => void;
  onSetupLocalHostRequested(listener: (event: { readonly source: string; readonly requestedAt: string }) => void): () => void;
  onUpdateStateChanged(listener: (state: DesktopUpdateState) => void): () => void;
  onWindowChromeChanged(listener: (state: DesktopWindowChromeState) => void): () => void;
  onStateChanged(listener: (snapshot: DesktopAuthStateSnapshot) => void): () => void;
}

const PRELOAD_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const PRELOAD_MAX_STORAGE_PATH_LEN = 4096;
const PRELOAD_MAX_CONTENT_TYPE_LEN = 256;
const PRELOAD_FORBIDDEN_CREDENTIAL_KEYS = new Set([
  "accessToken",
  "access_token",
  "refreshToken",
  "refresh_token",
  "providerToken",
  "provider_token",
  "providerRefreshToken",
  "provider_refresh_token",
  "authorization",
  "pkceVerifier",
  "code_verifier",
]);

function preloadFail<T>(code: string, message: string, status?: number): DesktopIpcResult<T> {
  return {
    ok: false,
    error: Object.freeze({
      code,
      message,
      ...(status !== undefined ? { status } : {}),
    }),
  };
}

function validatePreloadContext(raw: unknown): DesktopAuthoritativeClaim | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== 3) return null;
  for (const key of keys) {
    if (key !== "loginId" && key !== "workspaceId" && key !== "viewGeneration") return null;
  }
  if (typeof obj.loginId !== "string" || !PRELOAD_ID_RE.test(obj.loginId)) return null;
  if (obj.workspaceId !== null && (typeof obj.workspaceId !== "string" || !PRELOAD_ID_RE.test(obj.workspaceId))) {
    return null;
  }
  if (
    typeof obj.viewGeneration !== "number" ||
    !Number.isSafeInteger(obj.viewGeneration) ||
    obj.viewGeneration < 0
  ) {
    return null;
  }
  return {
    loginId: obj.loginId,
    workspaceId: obj.workspaceId,
    viewGeneration: obj.viewGeneration,
  };
}

function normalizePreloadUploadStorageInput(input: unknown):
  | {
      readonly ok: true;
      readonly payload: {
        readonly context: DesktopAuthoritativeClaim;
        readonly workspaceId: string;
        readonly uploadPath: string;
        readonly contentType: string;
        readonly bytes: Uint8Array;
      };
    }
  | { readonly ok: false; readonly result: DesktopIpcResult<{ readonly ok: boolean; readonly status: number }> } {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, result: preloadFail("invalid_payload", "transport:uploadStorage payload must be an object.", 400) };
  }
  const obj = input as Record<string, unknown>;
  const allowed = new Set(["context", "workspaceId", "uploadPath", "contentType", "bytes"]);
  for (const key of Object.keys(obj)) {
    if (PRELOAD_FORBIDDEN_CREDENTIAL_KEYS.has(key)) {
      return {
        ok: false,
        result: preloadFail("forbidden_credential_field", `Credentials are forbidden in IPC payloads (${key}).`, 400),
      };
    }
    if (!allowed.has(key)) {
      return {
        ok: false,
        result: preloadFail("unknown_field", `Unexpected field in transport:uploadStorage payload: ${key}.`, 400),
      };
    }
  }
  const context = validatePreloadContext(obj.context);
  if (!context) {
    return { ok: false, result: preloadFail("invalid_payload", "transport:uploadStorage context is invalid.", 400) };
  }
  if (typeof obj.workspaceId !== "string" || !PRELOAD_ID_RE.test(obj.workspaceId)) {
    return {
      ok: false,
      result: preloadFail("invalid_payload", "transport:uploadStorage workspaceId must be a valid identifier.", 400),
    };
  }
  if (
    typeof obj.uploadPath !== "string" ||
    obj.uploadPath.length === 0 ||
    obj.uploadPath.length > PRELOAD_MAX_STORAGE_PATH_LEN
  ) {
    return {
      ok: false,
      result: preloadFail("unsafe_storage_path", "CommonSwarm did not receive a safe upload path.", 400),
    };
  }
  try {
    resolveSafeStorageUrl("https://storage.local", obj.uploadPath);
  } catch {
    return {
      ok: false,
      result: preloadFail("unsafe_storage_path", "CommonSwarm did not receive a safe upload path.", 400),
    };
  }
  if (
    typeof obj.contentType !== "string" ||
    obj.contentType.trim().length === 0 ||
    obj.contentType.length > PRELOAD_MAX_CONTENT_TYPE_LEN ||
    /[\u0000-\u001f\u007f]/.test(obj.contentType)
  ) {
    return {
      ok: false,
      result: preloadFail("invalid_payload", "transport:uploadStorage contentType must be a valid media type.", 400),
    };
  }
  const isUint8 =
    obj.bytes instanceof Uint8Array ||
    (ArrayBuffer.isView(obj.bytes) && Object.prototype.toString.call(obj.bytes) === "[object Uint8Array]");
  const isArrayBuf =
    obj.bytes instanceof ArrayBuffer ||
    Object.prototype.toString.call(obj.bytes) === "[object ArrayBuffer]";
  let normalizedBytes: Uint8Array;
  if (isUint8) {
    const view = obj.bytes as Uint8Array;
    if (
      view.byteLength > CHAT_ATTACHMENT_MAX_BYTES ||
      view.buffer.byteLength > CHAT_ATTACHMENT_MAX_BYTES
    ) {
      return {
        ok: false,
        result: preloadFail("file_too_large", "Attachment exceeds maximum allowed size (25 MB).", 413),
      };
    }
    normalizedBytes = new Uint8Array(view.byteLength);
    normalizedBytes.set(view);
  } else if (isArrayBuf) {
    const buf = obj.bytes as ArrayBuffer;
    if (buf.byteLength > CHAT_ATTACHMENT_MAX_BYTES) {
      return {
        ok: false,
        result: preloadFail("file_too_large", "Attachment exceeds maximum allowed size (25 MB).", 413),
      };
    }
    const src = new Uint8Array(buf);
    normalizedBytes = new Uint8Array(src.byteLength);
    normalizedBytes.set(src);
  } else {
    return {
      ok: false,
      result: preloadFail("invalid_payload", "transport:uploadStorage bytes must be a Uint8Array or ArrayBuffer.", 400),
    };
  }
  return {
    ok: true,
    payload: {
      context,
      workspaceId: obj.workspaceId,
      uploadPath: obj.uploadPath,
      contentType: obj.contentType.trim(),
      bytes: normalizedBytes,
    },
  };
}

function normalizePreloadDownloadStorageInput(input: unknown):
  | {
      readonly ok: true;
      readonly payload: {
        readonly context: DesktopAuthoritativeClaim;
        readonly workspaceId: string;
        readonly downloadPath: string;
        readonly maxBytes?: number;
      };
    }
  | { readonly ok: false; readonly result: DesktopIpcResult<{ readonly bytes: Uint8Array; readonly contentType: string }> } {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, result: preloadFail("invalid_payload", "transport:downloadStorage payload must be an object.", 400) };
  }
  const obj = input as Record<string, unknown>;
  const allowed = new Set(["context", "workspaceId", "downloadPath", "maxBytes"]);
  for (const key of Object.keys(obj)) {
    if (PRELOAD_FORBIDDEN_CREDENTIAL_KEYS.has(key)) {
      return {
        ok: false,
        result: preloadFail("forbidden_credential_field", `Credentials are forbidden in IPC payloads (${key}).`, 400),
      };
    }
    if (!allowed.has(key)) {
      return {
        ok: false,
        result: preloadFail("unknown_field", `Unexpected field in transport:downloadStorage payload: ${key}.`, 400),
      };
    }
  }
  const context = validatePreloadContext(obj.context);
  if (!context) {
    return { ok: false, result: preloadFail("invalid_payload", "transport:downloadStorage context is invalid.", 400) };
  }
  if (typeof obj.workspaceId !== "string" || !PRELOAD_ID_RE.test(obj.workspaceId)) {
    return {
      ok: false,
      result: preloadFail("invalid_payload", "transport:downloadStorage workspaceId must be a valid identifier.", 400),
    };
  }
  if (
    typeof obj.downloadPath !== "string" ||
    obj.downloadPath.length === 0 ||
    obj.downloadPath.length > PRELOAD_MAX_STORAGE_PATH_LEN
  ) {
    return {
      ok: false,
      result: preloadFail("unsafe_storage_path", "CommonSwarm did not receive a safe download path.", 400),
    };
  }
  try {
    resolveSafeStorageUrl("https://storage.local", obj.downloadPath);
  } catch {
    return {
      ok: false,
      result: preloadFail("unsafe_storage_path", "CommonSwarm did not receive a safe download path.", 400),
    };
  }
  let maxBytes: number | undefined;
  if (obj.maxBytes !== undefined) {
    if (
      typeof obj.maxBytes !== "number" ||
      !Number.isSafeInteger(obj.maxBytes) ||
      obj.maxBytes < 1 ||
      obj.maxBytes > CHAT_ATTACHMENT_MAX_BYTES
    ) {
      return {
        ok: false,
        result: preloadFail(
          "invalid_payload",
          `transport:downloadStorage maxBytes must be between 1 and ${CHAT_ATTACHMENT_MAX_BYTES}.`,
          400,
        ),
      };
    }
    maxBytes = obj.maxBytes;
  }
  return {
    ok: true,
    payload: {
      context,
      workspaceId: obj.workspaceId,
      downloadPath: obj.downloadPath,
      ...(maxBytes !== undefined ? { maxBytes } : {}),
    },
  };
}

export function createStockPreloadApi(ipc: ElectronPreloadBindings["ipcRenderer"]) {
  return Object.freeze({
    register: (input: unknown) => ipc.invoke(DESKTOP_STOCK_CHANNELS.register, input),
    release: (input: unknown) => ipc.invoke(DESKTOP_STOCK_CHANNELS.release, input),
    http: (input: unknown) => ipc.invoke(DESKTOP_STOCK_CHANNELS.http, input),
    cancel: (input: unknown) => ipc.invoke(DESKTOP_STOCK_CHANNELS.cancel, input),
    open: (input: unknown) => ipc.invoke(DESKTOP_STOCK_CHANNELS.open, input),
    send: (input: unknown) => ipc.invoke(DESKTOP_STOCK_CHANNELS.send, input),
    close: (input: unknown) => ipc.invoke(DESKTOP_STOCK_CHANNELS.closeFromRenderer, input),
    onEvent: (listener: (data: unknown) => void) => {
      const forward = (_event: unknown, data: unknown) => listener(data);
      ipc.on(DESKTOP_STOCK_EVENT, forward);
      return () => ipc.removeListener(DESKTOP_STOCK_EVENT, forward);
    },
  });
}

export function createDesktopPreloadApi(ipcRenderer: ElectronPreloadBindings["ipcRenderer"]): CommonSwarmDesktopBridge {
  const api: CommonSwarmDesktopBridge = {
    saveAttachment: (input) => {
      if (!globalThis.navigator?.userActivation?.isActive) return Promise.resolve(false);
      return ipcRenderer.invoke(ATTACHMENT_DOWNLOAD_CHANNEL, input) as Promise<boolean>;
    },
    getAuthState: () => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.AUTH_GET_STATE) as Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>,
    beginOAuthSignIn: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH, input) as Promise<DesktopIpcResult<{ started: boolean; callbackMode: string }>>,
    completeManualOAuthCallback: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.AUTH_COMPLETE_MANUAL_CALLBACK, input) as Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>,
    switchAccount: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.AUTH_SWITCH_ACCOUNT, input) as Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>,
    signOut: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.AUTH_SIGN_OUT, input) as Promise<DesktopIpcResult<DesktopSignOutIpcData>>,
    signOutAll: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.AUTH_SIGN_OUT_ALL, input) as Promise<DesktopIpcResult<DesktopSignOutAllIpcData>>,
    setActiveWorkspace: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, input) as Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>,
    getCapabilities: () =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.TRANSPORT_CAPABILITIES) as Promise<DesktopIpcResult<EnvironmentCapabilities>>,
    read: <T = Record<string, unknown>>(input: {
      context: DesktopAuthoritativeClaim;
      resource: string;
      workspaceId?: string;
      payload?: Readonly<Record<string, unknown>>;
    }) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.TRANSPORT_READ, input) as Promise<DesktopIpcResult<T>>,
    command: <T = Record<string, unknown>>(input: {
      context: DesktopAuthoritativeClaim;
      commandId: string;
      workspaceId: string;
      scope?: "workspace" | "account";
      command: Readonly<Record<string, unknown>>;
    }) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.TRANSPORT_COMMAND, input) as Promise<DesktopIpcResult<T>>,
    uploadStorage: (input) => {
      const checked = normalizePreloadUploadStorageInput(input);
      if (!checked.ok) return Promise.resolve(checked.result);
      return ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.TRANSPORT_UPLOAD_STORAGE, checked.payload) as Promise<
        DesktopIpcResult<{ readonly ok: boolean; readonly status: number }>
      >;
    },
    downloadStorage: (input) => {
      const checked = normalizePreloadDownloadStorageInput(input);
      if (!checked.ok) return Promise.resolve(checked.result);
      return ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.TRANSPORT_DOWNLOAD_STORAGE, checked.payload) as Promise<
        DesktopIpcResult<{ readonly bytes: Uint8Array; readonly contentType: string }>
      >;
    },
    discoverLocalHost: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.SESSION_DISCOVER_LOCAL, input) as ReturnType<CommonSwarmDesktopBridge["discoverLocalHost"]>,
    openSessionSocket: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.SESSION_OPEN, input) as Promise<DesktopIpcResult<DesktopSessionOpenResult>>,
    sendSessionFrame: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.SESSION_SEND, input) as Promise<DesktopIpcResult<{ sent: boolean }>>,
    closeSessionSocket: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.SESSION_CLOSE, input) as Promise<DesktopIpcResult<{ closed: boolean }>>,
    onSessionEvent: (listener) => {
      const wrapped = (_event: unknown, data: unknown) => {
        listener(data as DesktopSessionEvent);
      };
      ipcRenderer.on(DESKTOP_EVENT_CHANNELS.SESSION_EVENT, wrapped);
      return () => ipcRenderer.removeListener(DESKTOP_EVENT_CHANNELS.SESSION_EVENT, wrapped);
    },
    getLocalHostStatus: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_GET_STATUS, input) as Promise<DesktopIpcResult<DesktopLocalHostStatus>>,
    pairStockClient: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_STOCK_PAIRING, input) as ReturnType<CommonSwarmDesktopBridge["pairStockClient"]>,
    configureLocalHostRuntimeLimit: () =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT) as Promise<DesktopIpcResult<ConfigureEmbeddedRuntimeLimitResult>>,
    onLocalHostStatusChanged: (listener) => {
      const wrapped = (_event: unknown, data: unknown) => {
        listener(data as DesktopLocalHostStatus);
      };
      ipcRenderer.on(DESKTOP_EVENT_CHANNELS.HOST_STATUS_CHANGED, wrapped);
      return () => ipcRenderer.removeListener(DESKTOP_EVENT_CHANNELS.HOST_STATUS_CHANGED, wrapped);
    },
    readProviderUsage: (input) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_READ_PROVIDER_USAGE, input) as ReturnType<ProviderUsageBridge["readProviderUsage"]>,
    openProjectProviders: (input) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_OPEN_PROJECT_PROVIDERS, input) as Promise<ProjectProviderResult>,
    closeProjectProviders: (input) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_CLOSE_PROJECT_PROVIDERS, input) as Promise<ProjectProviderResult>,
    setProjectProvider: (input) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_SET_PROJECT_PROVIDER, input) as Promise<ProjectProviderResult>,
    onProjectProviders: (listener) => {
      const wrapped = (_event: unknown, data: unknown) => listener(data as ProjectProviderEvent);
      ipcRenderer.on(DESKTOP_EVENT_CHANNELS.PROJECT_PROVIDERS, wrapped);
      return () => ipcRenderer.removeListener(DESKTOP_EVENT_CHANNELS.PROJECT_PROVIDERS, wrapped);
    },
    enableLocalProvider: (input) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_ENABLE_PROVIDER, input) as ReturnType<CommonSwarmDesktopBridge["enableLocalProvider"]>,
    detectLocalProviders: () =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_DETECT_PROVIDERS) as Promise<
        DesktopIpcResult<{ readonly providers: readonly DetectedLocalProvider[] }>
      >,
    closeLocalProject: (input) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_CLOSE_PROJECT, input) as ReturnType<CommonSwarmDesktopBridge["closeLocalProject"]>,
    pickLocalProject: (input) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_PICK_PROJECT, input) as ReturnType<CommonSwarmDesktopBridge["pickLocalProject"]>,
    setupLocalHost: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_SETUP_LOCAL, input) as Promise<
        DesktopIpcResult<SetupEmbeddedLocalHostResult & { pair: PairLocalHostControlKeyResult }>
      >,
    renameLocalHost: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_RENAME_LOCAL, input) as Promise<
        DesktopIpcResult<{ readonly label: string }>
      >,
    pairLocalHost: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_PAIR_LOCAL, input) as Promise<
        DesktopIpcResult<PairLocalHostControlKeyResult>
      >,
    launchNativeAgent: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT, input) as Promise<
        DesktopIpcResult<LaunchNativeLocalAgentResult>
      >,
    mcpListConnectors: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.MCP_LIST_CONNECTORS, input) as ReturnType<
        CommonSwarmDesktopBridge["mcpListConnectors"]
      >,
    mcpUpsertRemote: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.MCP_UPSERT_REMOTE, input) as ReturnType<
        CommonSwarmDesktopBridge["mcpUpsertRemote"]
      >,
    mcpUpsertStdio: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.MCP_UPSERT_STDIO, input) as ReturnType<
        CommonSwarmDesktopBridge["mcpUpsertStdio"]
      >,
    mcpSetEnabled: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.MCP_SET_ENABLED, input) as ReturnType<
        CommonSwarmDesktopBridge["mcpSetEnabled"]
      >,
    mcpRemoveConnector: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.MCP_REMOVE_CONNECTOR, input) as ReturnType<
        CommonSwarmDesktopBridge["mcpRemoveConnector"]
      >,
    mcpSetToolGrant: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.MCP_SET_TOOL_GRANT, input) as ReturnType<
        CommonSwarmDesktopBridge["mcpSetToolGrant"]
      >,
    mcpApproveToolCall: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.MCP_APPROVE_TOOL_CALL, input) as ReturnType<
        CommonSwarmDesktopBridge["mcpApproveToolCall"]
      >,
    mcpStartSignIn: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.MCP_START_SIGN_IN, input) as ReturnType<
        CommonSwarmDesktopBridge["mcpStartSignIn"]
      >,
    mcpRevokeSignIn: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.MCP_REVOKE_SIGN_IN, input) as ReturnType<
        CommonSwarmDesktopBridge["mcpRevokeSignIn"]
      >,
    previewListTabs: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PREVIEW_LIST, input) as ReturnType<
        CommonSwarmDesktopBridge["previewListTabs"]
      >,
    previewOpenTab: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PREVIEW_OPEN, input) as ReturnType<
        CommonSwarmDesktopBridge["previewOpenTab"]
      >,
    previewNavigateTab: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PREVIEW_NAVIGATE, input) as ReturnType<
        CommonSwarmDesktopBridge["previewNavigateTab"]
      >,
    previewReloadTab: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PREVIEW_RELOAD, input) as ReturnType<
        CommonSwarmDesktopBridge["previewReloadTab"]
      >,
    previewSetBounds: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PREVIEW_SET_BOUNDS, input) as ReturnType<
        CommonSwarmDesktopBridge["previewSetBounds"]
      >,
    previewCloseTab: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PREVIEW_CLOSE, input) as ReturnType<
        CommonSwarmDesktopBridge["previewCloseTab"]
      >,
    previewCloseThread: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PREVIEW_CLOSE_THREAD, input) as ReturnType<
        CommonSwarmDesktopBridge["previewCloseThread"]
      >,
    deviceList: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.DEVICE_LIST, input) as ReturnType<
        CommonSwarmDesktopBridge["deviceList"]
      >,
    deviceOpen: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.DEVICE_OPEN, input) as ReturnType<
        CommonSwarmDesktopBridge["deviceOpen"]
      >,
    deviceOpenUrl: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.DEVICE_OPEN_URL, input) as ReturnType<
        CommonSwarmDesktopBridge["deviceOpenUrl"]
      >,
    deviceScreenshot: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.DEVICE_SCREENSHOT, input) as ReturnType<
        CommonSwarmDesktopBridge["deviceScreenshot"]
      >,
    deviceClose: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.DEVICE_CLOSE, input) as ReturnType<
        CommonSwarmDesktopBridge["deviceClose"]
      >,
    deviceCloseThread: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.DEVICE_CLOSE_THREAD, input) as ReturnType<
        CommonSwarmDesktopBridge["deviceCloseThread"]
      >,
    getPermissionsStatus: () =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PERMISSIONS_GET_STATUS) as ReturnType<
        CommonSwarmDesktopBridge["getPermissionsStatus"]
      >,
    requestPermission: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PERMISSIONS_REQUEST, input) as ReturnType<
        CommonSwarmDesktopBridge["requestPermission"]
      >,
    openPermissionSettings: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PERMISSIONS_OPEN_SETTINGS, input) as ReturnType<
        CommonSwarmDesktopBridge["openPermissionSettings"]
      >,
    getPrefs: () => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PREFS_GET) as Promise<DesktopIpcResult<DesktopUiPrefs>>,
    setPrefs: (patch) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.PREFS_SET, patch) as Promise<DesktopIpcResult<DesktopUiPrefs>>,
    openExternal: (url) => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.SHELL_OPEN_EXTERNAL, { url }) as Promise<DesktopIpcResult<{ opened: boolean }>>,
    getAppInfo: () => ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.APP_GET_INFO) as Promise<DesktopIpcResult<DesktopAppInfo>>,
    getDebugLog: () =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.APP_GET_DEBUG_LOG) as Promise<DesktopIpcResult<DesktopDebugLogSnapshot>>,
    checkForUpdates: () =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.APP_CHECK_UPDATES) as Promise<DesktopIpcResult<DesktopUpdateCheckResult>>,
    getUpdateState: () =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.APP_GET_UPDATE_STATE) as Promise<DesktopIpcResult<DesktopUpdateState>>,
    downloadUpdate: () =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.APP_DOWNLOAD_UPDATE) as Promise<DesktopIpcResult<DesktopUpdateActionResult>>,
    installUpdate: (input) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.APP_INSTALL_UPDATE, input) as Promise<DesktopIpcResult<DesktopUpdateActionResult>>,
    openUpdateUrl: (url) =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.APP_OPEN_UPDATE_URL, { url }) as Promise<DesktopIpcResult<{ opened: boolean }>>,
    getWindowChrome: () =>
      ipcRenderer.invoke(DESKTOP_IPC_CHANNELS.WINDOW_GET_CHROME) as Promise<DesktopIpcResult<DesktopWindowChromeState>>,
    onCheckForUpdatesRequested: (listener) => {
      const wrapped = (_event: unknown, data: unknown) => {
        listener(data as { readonly source: string; readonly requestedAt: string });
      };
      ipcRenderer.on(DESKTOP_EVENT_CHANNELS.CHECK_UPDATES_REQUESTED, wrapped);
      return () => ipcRenderer.removeListener(DESKTOP_EVENT_CHANNELS.CHECK_UPDATES_REQUESTED, wrapped);
    },
    onCopyDebugLogRequested: (listener) => {
      const wrapped = (_event: unknown, data: unknown) => {
        listener(data as { readonly source: string; readonly requestedAt: string });
      };
      ipcRenderer.on(DESKTOP_EVENT_CHANNELS.COPY_DEBUG_LOG_REQUESTED, wrapped);
      return () => ipcRenderer.removeListener(DESKTOP_EVENT_CHANNELS.COPY_DEBUG_LOG_REQUESTED, wrapped);
    },
    onSetupLocalHostRequested: (listener) => {
      const wrapped = (_event: unknown, data: unknown) => {
        listener(data as { readonly source: string; readonly requestedAt: string });
      };
      ipcRenderer.on(DESKTOP_EVENT_CHANNELS.SETUP_LOCAL_HOST_REQUESTED, wrapped);
      return () => ipcRenderer.removeListener(DESKTOP_EVENT_CHANNELS.SETUP_LOCAL_HOST_REQUESTED, wrapped);
    },
    onUpdateStateChanged: (listener) => {
      const wrapped = (_event: unknown, data: unknown) => {
        listener(data as DesktopUpdateState);
      };
      ipcRenderer.on(DESKTOP_EVENT_CHANNELS.UPDATE_STATE_CHANGED, wrapped);
      return () => ipcRenderer.removeListener(DESKTOP_EVENT_CHANNELS.UPDATE_STATE_CHANGED, wrapped);
    },
    onWindowChromeChanged: (listener) => {
      const wrapped = (_event: unknown, data: unknown) => {
        listener(data as DesktopWindowChromeState);
      };
      ipcRenderer.on(DESKTOP_EVENT_CHANNELS.WINDOW_CHROME_CHANGED, wrapped);
      return () => ipcRenderer.removeListener(DESKTOP_EVENT_CHANNELS.WINDOW_CHROME_CHANGED, wrapped);
    },
    onStateChanged: (listener) => {
      const wrapped = (_event: unknown, data: unknown) => {
        listener(data as DesktopAuthStateSnapshot);
      };
      ipcRenderer.on(DESKTOP_EVENT_CHANNELS.STATE_CHANGED, wrapped);
      return () => ipcRenderer.removeListener(DESKTOP_EVENT_CHANNELS.STATE_CHANGED, wrapped);
    },
  };
  return Object.freeze(api);
}

export function exposeDesktopPreloadBridge(electron: ElectronPreloadBindings): void {
  electron.contextBridge.exposeInMainWorld("commonswarmDesktop", createDesktopPreloadApi(electron.ipcRenderer));
  electron.contextBridge.exposeInMainWorld("commonswarmStock", createStockPreloadApi(electron.ipcRenderer));
  electron.contextBridge.exposeInMainWorld("desktopBridge", createStockDesktopApi(electron.ipcRenderer, {
    ...desktopAuthConfiguration,
    branding: desktopBranding,
    customFrontendEnabled,
    platform: process.platform,
    languages: globalThis.navigator?.languages ?? [],
    getZoomFactor: () => electron.webFrame?.getZoomFactor() ?? 1,
  }));
}
