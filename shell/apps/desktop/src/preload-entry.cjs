/**
 * Sandboxed Electron CommonJS preload entrypoint (`contextIsolation: true`, `sandbox: true`,
 * `nodeIntegration: false`). Mirrors `src/preload.ts` and `src/constants.ts` channel allowlists.
 * NEVER exposes raw `ipcRenderer`, Node APIs, or credential material.
 */
"use strict";

const CHANNELS = Object.freeze({
  AUTH_GET_STATE: "commonswarm:auth:getState",
  AUTH_BEGIN_OAUTH: "commonswarm:auth:beginOAuth",
  AUTH_COMPLETE_MANUAL_CALLBACK: "commonswarm:auth:completeManualCallback",
  AUTH_SWITCH_ACCOUNT: "commonswarm:auth:switchAccount",
  AUTH_SIGN_OUT: "commonswarm:auth:signOut",
  AUTH_SIGN_OUT_ALL: "commonswarm:auth:signOutAll",
  WORKSPACE_SET_ACTIVE: "commonswarm:workspace:setActive",
  TRANSPORT_CAPABILITIES: "commonswarm:transport:capabilities",
  TRANSPORT_READ: "commonswarm:transport:read",
  TRANSPORT_COMMAND: "commonswarm:transport:command",
  TRANSPORT_UPLOAD_STORAGE: "commonswarm:transport:uploadStorage",
  TRANSPORT_DOWNLOAD_STORAGE: "commonswarm:transport:downloadStorage",
  SESSION_DISCOVER_LOCAL: "commonswarm:session:discover-local",
  SESSION_OPEN: "commonswarm:session:open",
  SESSION_SEND: "commonswarm:session:send",
  SESSION_CLOSE: "commonswarm:session:close",
  HOST_GET_STATUS: "commonswarm:host:getStatus",
  HOST_CONFIGURE_RUNTIME_LIMIT: "commonswarm:host:configureRuntimeLimit",
  HOST_READ_PROVIDER_USAGE: "commonswarm:host:readProviderUsage",
  HOST_OPEN_PROJECT_PROVIDERS: "commonswarm:host:openProjectProviders",
  HOST_CLOSE_PROJECT_PROVIDERS: "commonswarm:host:closeProjectProviders",
  HOST_SET_PROJECT_PROVIDER: "commonswarm:host:setProjectProvider",
  HOST_ENABLE_PROVIDER: "commonswarm:host:enableProvider",
  HOST_DETECT_PROVIDERS: "commonswarm:host:detectProviders",
  HOST_CLOSE_PROJECT: "commonswarm:host:closeProject",
  HOST_PICK_PROJECT: "commonswarm:host:pickProject",
  HOST_SETUP_LOCAL: "commonswarm:host:setupLocal",
  HOST_RENAME_LOCAL: "commonswarm:host:renameLocal",
  HOST_STOCK_PAIRING: "commonswarm:host:stockPairing",
  HOST_PAIR_LOCAL: "commonswarm:host:pairLocal",
  HOST_LAUNCH_NATIVE_AGENT: "commonswarm:host:launchNativeAgent",
  MCP_LIST_CONNECTORS: "commonswarm:mcp:listConnectors",
  MCP_UPSERT_REMOTE: "commonswarm:mcp:upsertRemote",
  MCP_UPSERT_STDIO: "commonswarm:mcp:upsertStdio",
  MCP_SET_ENABLED: "commonswarm:mcp:setEnabled",
  MCP_REMOVE_CONNECTOR: "commonswarm:mcp:removeConnector",
  MCP_SET_TOOL_GRANT: "commonswarm:mcp:setToolGrant",
  MCP_APPROVE_TOOL_CALL: "commonswarm:mcp:approveToolCall",
  MCP_START_SIGN_IN: "commonswarm:mcp:startSignIn",
  MCP_REVOKE_SIGN_IN: "commonswarm:mcp:revokeSignIn",
  PREVIEW_LIST: "commonswarm:preview:list",
  PREVIEW_OPEN: "commonswarm:preview:open",
  PREVIEW_NAVIGATE: "commonswarm:preview:navigate",
  PREVIEW_RELOAD: "commonswarm:preview:reload",
  PREVIEW_SET_BOUNDS: "commonswarm:preview:setBounds",
  PREVIEW_CLOSE: "commonswarm:preview:close",
  PREVIEW_CLOSE_THREAD: "commonswarm:preview:closeThread",
  DEVICE_LIST: "commonswarm:device:list",
  DEVICE_OPEN: "commonswarm:device:open",
  DEVICE_OPEN_URL: "commonswarm:device:openUrl",
  DEVICE_SCREENSHOT: "commonswarm:device:screenshot",
  DEVICE_CLOSE: "commonswarm:device:close",
  DEVICE_CLOSE_THREAD: "commonswarm:device:closeThread",
  PERMISSIONS_GET_STATUS: "commonswarm:permissions:getStatus",
  PERMISSIONS_REQUEST: "commonswarm:permissions:request",
  PERMISSIONS_OPEN_SETTINGS: "commonswarm:permissions:openSettings",
  PREFS_GET: "commonswarm:prefs:get",
  PREFS_SET: "commonswarm:prefs:set",
  SHELL_OPEN_EXTERNAL: "commonswarm:shell:openExternal",
  APP_GET_INFO: "commonswarm:app:getInfo",
  APP_GET_DEBUG_LOG: "commonswarm:app:getDebugLog",
  APP_CHECK_UPDATES: "commonswarm:app:checkUpdates",
  APP_GET_UPDATE_STATE: "commonswarm:app:getUpdateState",
  APP_DOWNLOAD_UPDATE: "commonswarm:app:downloadUpdate",
  APP_INSTALL_UPDATE: "commonswarm:app:installUpdate",
  APP_OPEN_UPDATE_URL: "commonswarm:app:openUpdateUrl",
  WINDOW_GET_CHROME: "commonswarm:window:getChrome",
});

const STATE_CHANGED_EVENT = "commonswarm:event:stateChanged";
const SESSION_EVENT = "commonswarm:event:sessionEvent";
const HOST_STATUS_CHANGED_EVENT = "commonswarm:event:hostStatusChanged";
const CHECK_UPDATES_REQUESTED_EVENT = "commonswarm:event:checkUpdatesRequested";
const COPY_DEBUG_LOG_REQUESTED_EVENT = "commonswarm:event:copyDebugLogRequested";
const SETUP_LOCAL_HOST_REQUESTED_EVENT = "commonswarm:event:setupLocalHostRequested";
const UPDATE_STATE_CHANGED_EVENT = "commonswarm:event:updateStateChanged";
const WINDOW_CHROME_CHANGED_EVENT = "commonswarm:event:windowChromeChanged";

const MAX_STORAGE_BYTES = 25 * 1024 * 1024;
const MAX_STORAGE_PATH_LEN = 4096;
const MAX_CONTENT_TYPE_LEN = 256;
const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const FORBIDDEN_CREDENTIAL_KEYS = new Set([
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

function preloadError(code, message, status) {
  const err = status !== undefined ? { code, message, status } : { code, message };
  return { ok: false, error: Object.freeze(err) };
}

function isSafeStoragePath(storagePath) {
  if (
    typeof storagePath !== "string" ||
    storagePath.length === 0 ||
    storagePath.length > MAX_STORAGE_PATH_LEN ||
    !storagePath.startsWith("/storage/v1/") ||
    storagePath.startsWith("//") ||
    storagePath.includes("\\") ||
    /[\u0000-\u001f\u007f]/.test(storagePath)
  ) {
    return false;
  }
  try {
    const base = new URL("https://storage.local/");
    const resolved = new URL(storagePath, base);
    const lowerPath = resolved.pathname.toLowerCase();
    return (
      resolved.origin === base.origin &&
      resolved.pathname.startsWith("/storage/v1/") &&
      !lowerPath.includes("%2e") &&
      !lowerPath.includes("%5c")
    );
  } catch {
    return false;
  }
}

function validatePreloadContext(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const keys = Object.keys(raw);
  if (keys.length !== 3) return null;
  for (const key of keys) {
    if (key !== "loginId" && key !== "workspaceId" && key !== "viewGeneration") return null;
  }
  if (typeof raw.loginId !== "string" || !ID_RE.test(raw.loginId)) return null;
  if (raw.workspaceId !== null && (typeof raw.workspaceId !== "string" || !ID_RE.test(raw.workspaceId))) {
    return null;
  }
  if (
    typeof raw.viewGeneration !== "number" ||
    !Number.isSafeInteger(raw.viewGeneration) ||
    raw.viewGeneration < 0
  ) {
    return null;
  }
  return {
    loginId: raw.loginId,
    workspaceId: raw.workspaceId,
    viewGeneration: raw.viewGeneration,
  };
}

function normalizeUploadStorageInput(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, result: preloadError("invalid_payload", "transport:uploadStorage payload must be an object.", 400) };
  }
  const allowed = new Set(["context", "workspaceId", "uploadPath", "contentType", "bytes"]);
  for (const key of Object.keys(input)) {
    if (FORBIDDEN_CREDENTIAL_KEYS.has(key)) {
      return {
        ok: false,
        result: preloadError("forbidden_credential_field", `Credentials are forbidden in IPC payloads (${key}).`, 400),
      };
    }
    if (!allowed.has(key)) {
      return {
        ok: false,
        result: preloadError("unknown_field", `Unexpected field in transport:uploadStorage payload: ${key}.`, 400),
      };
    }
  }
  const context = validatePreloadContext(input.context);
  if (!context) {
    return { ok: false, result: preloadError("invalid_payload", "transport:uploadStorage context is invalid.", 400) };
  }
  if (typeof input.workspaceId !== "string" || !ID_RE.test(input.workspaceId)) {
    return {
      ok: false,
      result: preloadError("invalid_payload", "transport:uploadStorage workspaceId must be a valid identifier.", 400),
    };
  }
  if (!isSafeStoragePath(input.uploadPath)) {
    return {
      ok: false,
      result: preloadError("unsafe_storage_path", "CommonSwarm did not receive a safe upload path.", 400),
    };
  }
  if (
    typeof input.contentType !== "string" ||
    input.contentType.trim().length === 0 ||
    input.contentType.length > MAX_CONTENT_TYPE_LEN ||
    /[\u0000-\u001f\u007f]/.test(input.contentType)
  ) {
    return {
      ok: false,
      result: preloadError("invalid_payload", "transport:uploadStorage contentType must be a valid media type.", 400),
    };
  }
  const isUint8 =
    input.bytes instanceof Uint8Array ||
    (ArrayBuffer.isView(input.bytes) && Object.prototype.toString.call(input.bytes) === "[object Uint8Array]");
  const isArrayBuf =
    input.bytes instanceof ArrayBuffer ||
    Object.prototype.toString.call(input.bytes) === "[object ArrayBuffer]";
  let normalizedBytes;
  if (isUint8) {
    if (
      input.bytes.byteLength > MAX_STORAGE_BYTES ||
      input.bytes.buffer.byteLength > MAX_STORAGE_BYTES
    ) {
      return {
        ok: false,
        result: preloadError("file_too_large", "Attachment exceeds maximum allowed size (25 MB).", 413),
      };
    }
    normalizedBytes = new Uint8Array(input.bytes.byteLength);
    normalizedBytes.set(input.bytes);
  } else if (isArrayBuf) {
    if (input.bytes.byteLength > MAX_STORAGE_BYTES) {
      return {
        ok: false,
        result: preloadError("file_too_large", "Attachment exceeds maximum allowed size (25 MB).", 413),
      };
    }
    const src = new Uint8Array(input.bytes);
    normalizedBytes = new Uint8Array(src.byteLength);
    normalizedBytes.set(src);
  } else {
    return {
      ok: false,
      result: preloadError("invalid_payload", "transport:uploadStorage bytes must be a Uint8Array or ArrayBuffer.", 400),
    };
  }
  return {
    ok: true,
    payload: {
      context,
      workspaceId: input.workspaceId,
      uploadPath: input.uploadPath,
      contentType: input.contentType.trim(),
      bytes: normalizedBytes,
    },
  };
}

function normalizeDownloadStorageInput(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, result: preloadError("invalid_payload", "transport:downloadStorage payload must be an object.", 400) };
  }
  const allowed = new Set(["context", "workspaceId", "downloadPath", "maxBytes"]);
  for (const key of Object.keys(input)) {
    if (FORBIDDEN_CREDENTIAL_KEYS.has(key)) {
      return {
        ok: false,
        result: preloadError("forbidden_credential_field", `Credentials are forbidden in IPC payloads (${key}).`, 400),
      };
    }
    if (!allowed.has(key)) {
      return {
        ok: false,
        result: preloadError("unknown_field", `Unexpected field in transport:downloadStorage payload: ${key}.`, 400),
      };
    }
  }
  const context = validatePreloadContext(input.context);
  if (!context) {
    return { ok: false, result: preloadError("invalid_payload", "transport:downloadStorage context is invalid.", 400) };
  }
  if (typeof input.workspaceId !== "string" || !ID_RE.test(input.workspaceId)) {
    return {
      ok: false,
      result: preloadError("invalid_payload", "transport:downloadStorage workspaceId must be a valid identifier.", 400),
    };
  }
  if (!isSafeStoragePath(input.downloadPath)) {
    return {
      ok: false,
      result: preloadError("unsafe_storage_path", "CommonSwarm did not receive a safe download path.", 400),
    };
  }
  let maxBytes;
  if (input.maxBytes !== undefined) {
    if (
      typeof input.maxBytes !== "number" ||
      !Number.isSafeInteger(input.maxBytes) ||
      input.maxBytes < 1 ||
      input.maxBytes > MAX_STORAGE_BYTES
    ) {
      return {
        ok: false,
        result: preloadError(
          "invalid_payload",
          `transport:downloadStorage maxBytes must be between 1 and ${MAX_STORAGE_BYTES}.`,
          400,
        ),
      };
    }
    maxBytes = input.maxBytes;
  }
  const payload = {
    context,
    workspaceId: input.workspaceId,
    downloadPath: input.downloadPath,
  };
  if (maxBytes !== undefined) {
    payload.maxBytes = maxBytes;
  }
  return { ok: true, payload };
}

function buildBridge(ipcRenderer) {
  return Object.freeze({
    saveAttachment: (input) => {
      if (!globalThis.navigator?.userActivation?.isActive) return Promise.resolve(false);
      return ipcRenderer.invoke("commonswarm:download:save", input);
    },
    getAuthState: () => ipcRenderer.invoke(CHANNELS.AUTH_GET_STATE),
    beginOAuthSignIn: (input) => ipcRenderer.invoke(CHANNELS.AUTH_BEGIN_OAUTH, input),
    completeManualOAuthCallback: (input) => ipcRenderer.invoke(CHANNELS.AUTH_COMPLETE_MANUAL_CALLBACK, input),
    switchAccount: (input) => ipcRenderer.invoke(CHANNELS.AUTH_SWITCH_ACCOUNT, input),
    signOut: (input) => ipcRenderer.invoke(CHANNELS.AUTH_SIGN_OUT, input),
    signOutAll: (input) => ipcRenderer.invoke(CHANNELS.AUTH_SIGN_OUT_ALL, input),
    setActiveWorkspace: (input) => ipcRenderer.invoke(CHANNELS.WORKSPACE_SET_ACTIVE, input),
    getCapabilities: () => ipcRenderer.invoke(CHANNELS.TRANSPORT_CAPABILITIES),
    read: (input) => ipcRenderer.invoke(CHANNELS.TRANSPORT_READ, input),
    command: (input) => ipcRenderer.invoke(CHANNELS.TRANSPORT_COMMAND, input),
    uploadStorage: (input) => {
      const checked = normalizeUploadStorageInput(input);
      if (!checked.ok) return Promise.resolve(checked.result);
      return ipcRenderer.invoke(CHANNELS.TRANSPORT_UPLOAD_STORAGE, checked.payload);
    },
    downloadStorage: (input) => {
      const checked = normalizeDownloadStorageInput(input);
      if (!checked.ok) return Promise.resolve(checked.result);
      return ipcRenderer.invoke(CHANNELS.TRANSPORT_DOWNLOAD_STORAGE, checked.payload);
    },
    discoverLocalHost: (input) => ipcRenderer.invoke(CHANNELS.SESSION_DISCOVER_LOCAL, input),
    openSessionSocket: (input) => ipcRenderer.invoke(CHANNELS.SESSION_OPEN, input),
    sendSessionFrame: (input) => ipcRenderer.invoke(CHANNELS.SESSION_SEND, input),
    closeSessionSocket: (input) => ipcRenderer.invoke(CHANNELS.SESSION_CLOSE, input),
    onSessionEvent: (listener) => {
      const wrapped = (_event, data) => {
        listener(data);
      };
      ipcRenderer.on(SESSION_EVENT, wrapped);
      return () => ipcRenderer.removeListener(SESSION_EVENT, wrapped);
    },
    getLocalHostStatus: (input) => ipcRenderer.invoke(CHANNELS.HOST_GET_STATUS, input),
    configureLocalHostRuntimeLimit: () => ipcRenderer.invoke(CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT),
    onLocalHostStatusChanged: (listener) => {
      const wrapped = (_event, data) => {
        listener(data);
      };
      ipcRenderer.on(HOST_STATUS_CHANGED_EVENT, wrapped);
      return () => ipcRenderer.removeListener(HOST_STATUS_CHANGED_EVENT, wrapped);
    },
    readProviderUsage: (input) => ipcRenderer.invoke(CHANNELS.HOST_READ_PROVIDER_USAGE, input),
    openProjectProviders: (input) => ipcRenderer.invoke(CHANNELS.HOST_OPEN_PROJECT_PROVIDERS, input),
    closeProjectProviders: (input) => ipcRenderer.invoke(CHANNELS.HOST_CLOSE_PROJECT_PROVIDERS, input),
    setProjectProvider: (input) => ipcRenderer.invoke(CHANNELS.HOST_SET_PROJECT_PROVIDER, input),
    onProjectProviders: (listener) => {
      const wrapped = (_event, data) => listener(data);
      ipcRenderer.on("commonswarm:event:projectProviders", wrapped);
      return () => ipcRenderer.removeListener("commonswarm:event:projectProviders", wrapped);
    },
    enableLocalProvider: (input) => ipcRenderer.invoke(CHANNELS.HOST_ENABLE_PROVIDER, input),
    detectLocalProviders: () => ipcRenderer.invoke(CHANNELS.HOST_DETECT_PROVIDERS),
    closeLocalProject: (input) => ipcRenderer.invoke(CHANNELS.HOST_CLOSE_PROJECT, input),
    pickLocalProject: (input) => ipcRenderer.invoke(CHANNELS.HOST_PICK_PROJECT, input),
    setupLocalHost: (input) => ipcRenderer.invoke(CHANNELS.HOST_SETUP_LOCAL, input),
    renameLocalHost: (input) => ipcRenderer.invoke(CHANNELS.HOST_RENAME_LOCAL, input),
    pairStockClient: (input) => ipcRenderer.invoke(CHANNELS.HOST_STOCK_PAIRING, input),
    pairLocalHost: (input) => ipcRenderer.invoke(CHANNELS.HOST_PAIR_LOCAL, input),
    launchNativeAgent: (input) => ipcRenderer.invoke(CHANNELS.HOST_LAUNCH_NATIVE_AGENT, input),
    mcpListConnectors: (input) => ipcRenderer.invoke(CHANNELS.MCP_LIST_CONNECTORS, input),
    mcpUpsertRemote: (input) => ipcRenderer.invoke(CHANNELS.MCP_UPSERT_REMOTE, input),
    mcpUpsertStdio: (input) => ipcRenderer.invoke(CHANNELS.MCP_UPSERT_STDIO, input),
    mcpSetEnabled: (input) => ipcRenderer.invoke(CHANNELS.MCP_SET_ENABLED, input),
    mcpRemoveConnector: (input) => ipcRenderer.invoke(CHANNELS.MCP_REMOVE_CONNECTOR, input),
    mcpSetToolGrant: (input) => ipcRenderer.invoke(CHANNELS.MCP_SET_TOOL_GRANT, input),
    mcpApproveToolCall: (input) => ipcRenderer.invoke(CHANNELS.MCP_APPROVE_TOOL_CALL, input),
    mcpStartSignIn: (input) => ipcRenderer.invoke(CHANNELS.MCP_START_SIGN_IN, input),
    mcpRevokeSignIn: (input) => ipcRenderer.invoke(CHANNELS.MCP_REVOKE_SIGN_IN, input),
    previewListTabs: (input) => ipcRenderer.invoke(CHANNELS.PREVIEW_LIST, input),
    previewOpenTab: (input) => ipcRenderer.invoke(CHANNELS.PREVIEW_OPEN, input),
    previewNavigateTab: (input) => ipcRenderer.invoke(CHANNELS.PREVIEW_NAVIGATE, input),
    previewReloadTab: (input) => ipcRenderer.invoke(CHANNELS.PREVIEW_RELOAD, input),
    previewSetBounds: (input) => ipcRenderer.invoke(CHANNELS.PREVIEW_SET_BOUNDS, input),
    previewCloseTab: (input) => ipcRenderer.invoke(CHANNELS.PREVIEW_CLOSE, input),
    previewCloseThread: (input) => ipcRenderer.invoke(CHANNELS.PREVIEW_CLOSE_THREAD, input),
    deviceList: (input) => ipcRenderer.invoke(CHANNELS.DEVICE_LIST, input),
    deviceOpen: (input) => ipcRenderer.invoke(CHANNELS.DEVICE_OPEN, input),
    deviceOpenUrl: (input) => ipcRenderer.invoke(CHANNELS.DEVICE_OPEN_URL, input),
    deviceScreenshot: (input) => ipcRenderer.invoke(CHANNELS.DEVICE_SCREENSHOT, input),
    deviceClose: (input) => ipcRenderer.invoke(CHANNELS.DEVICE_CLOSE, input),
    deviceCloseThread: (input) => ipcRenderer.invoke(CHANNELS.DEVICE_CLOSE_THREAD, input),
    getPermissionsStatus: () => ipcRenderer.invoke(CHANNELS.PERMISSIONS_GET_STATUS),
    requestPermission: (input) => ipcRenderer.invoke(CHANNELS.PERMISSIONS_REQUEST, input),
    openPermissionSettings: (input) => ipcRenderer.invoke(CHANNELS.PERMISSIONS_OPEN_SETTINGS, input),
    getPrefs: () => ipcRenderer.invoke(CHANNELS.PREFS_GET),
    setPrefs: (patch) => ipcRenderer.invoke(CHANNELS.PREFS_SET, patch),
    openExternal: (url) => ipcRenderer.invoke(CHANNELS.SHELL_OPEN_EXTERNAL, { url }),
    getAppInfo: () => ipcRenderer.invoke(CHANNELS.APP_GET_INFO),
    getDebugLog: () => ipcRenderer.invoke(CHANNELS.APP_GET_DEBUG_LOG),
    checkForUpdates: () => ipcRenderer.invoke(CHANNELS.APP_CHECK_UPDATES),
    getUpdateState: () => ipcRenderer.invoke(CHANNELS.APP_GET_UPDATE_STATE),
    downloadUpdate: () => ipcRenderer.invoke(CHANNELS.APP_DOWNLOAD_UPDATE),
    installUpdate: (input) => ipcRenderer.invoke(CHANNELS.APP_INSTALL_UPDATE, input),
    openUpdateUrl: (url) => ipcRenderer.invoke(CHANNELS.APP_OPEN_UPDATE_URL, { url }),
    getWindowChrome: () => ipcRenderer.invoke(CHANNELS.WINDOW_GET_CHROME),
    onCheckForUpdatesRequested: (listener) => {
      const wrapped = (_event, data) => {
        listener(data);
      };
      ipcRenderer.on(CHECK_UPDATES_REQUESTED_EVENT, wrapped);
      return () => ipcRenderer.removeListener(CHECK_UPDATES_REQUESTED_EVENT, wrapped);
    },
    onCopyDebugLogRequested: (listener) => {
      const wrapped = (_event, data) => {
        listener(data);
      };
      ipcRenderer.on(COPY_DEBUG_LOG_REQUESTED_EVENT, wrapped);
      return () => ipcRenderer.removeListener(COPY_DEBUG_LOG_REQUESTED_EVENT, wrapped);
    },
    onSetupLocalHostRequested: (listener) => {
      const wrapped = (_event, data) => {
        listener(data);
      };
      ipcRenderer.on(SETUP_LOCAL_HOST_REQUESTED_EVENT, wrapped);
      return () => ipcRenderer.removeListener(SETUP_LOCAL_HOST_REQUESTED_EVENT, wrapped);
    },
    onUpdateStateChanged: (listener) => {
      const wrapped = (_event, data) => {
        listener(data);
      };
      ipcRenderer.on(UPDATE_STATE_CHANGED_EVENT, wrapped);
      return () => ipcRenderer.removeListener(UPDATE_STATE_CHANGED_EVENT, wrapped);
    },
    onWindowChromeChanged: (listener) => {
      const wrapped = (_event, data) => {
        listener(data);
      };
      ipcRenderer.on(WINDOW_CHROME_CHANGED_EVENT, wrapped);
      return () => ipcRenderer.removeListener(WINDOW_CHROME_CHANGED_EVENT, wrapped);
    },
    onStateChanged: (listener) => {
      const wrapped = (_event, data) => {
        listener(data);
      };
      ipcRenderer.on(STATE_CHANGED_EVENT, wrapped);
      return () => ipcRenderer.removeListener(STATE_CHANGED_EVENT, wrapped);
    },
  });
}

function buildStockBridge(ipc) {
  return Object.freeze({
    register: (input) => ipc.invoke("commonswarm:stock:register", input),
    release: (input) => ipc.invoke("commonswarm:stock:release", input),
    http: (input) => ipc.invoke("commonswarm:stock:http", input),
    cancel: (input) => ipc.invoke("commonswarm:stock:cancel", input),
    open: (input) => ipc.invoke("commonswarm:stock:open", input),
    send: (input) => ipc.invoke("commonswarm:stock:send", input),
    close: (input) => ipc.invoke("commonswarm:stock:close", input),
    onEvent: (listener) => {
      const forward = (_event, data) => listener(data);
      ipc.on("commonswarm:event:stockSocket", forward);
      return () => ipc.removeListener("commonswarm:event:stockSocket", forward);
    },
  });
}

if (typeof process !== "undefined" && process.versions && process.versions.electron) {
  const { contextBridge, ipcRenderer, webFrame } = require("electron");
  const { createStockDesktopApi } = require("./upstream-shims/stock-preload.ts");
  const { desktopAuthConfiguration } = require("./upstream-shims/app/DesktopClerk.ts");
  const { desktopBranding } = require("./upstream-shims/app/DesktopAppIdentity.ts");
  const { customFrontendEnabled } = require("./upstream-shims/app/DesktopCustomFrontend.ts");
  contextBridge.exposeInMainWorld("commonswarmDesktop", buildBridge(ipcRenderer));
  contextBridge.exposeInMainWorld("commonswarmStock", buildStockBridge(ipcRenderer));
  contextBridge.exposeInMainWorld("desktopBridge", createStockDesktopApi(ipcRenderer, {
    ...desktopAuthConfiguration,
    branding: desktopBranding,
    customFrontendEnabled,
    platform: process.platform,
    languages: globalThis.navigator?.languages ?? [],
    getZoomFactor: () => webFrame.getZoomFactor(),
  }));
}

module.exports = {
  CHANNELS,
  STATE_CHANGED_EVENT,
  SESSION_EVENT,
  HOST_STATUS_CHANGED_EVENT,
  CHECK_UPDATES_REQUESTED_EVENT,
  COPY_DEBUG_LOG_REQUESTED_EVENT,
  SETUP_LOCAL_HOST_REQUESTED_EVENT,
  UPDATE_STATE_CHANGED_EVENT,
  WINDOW_CHROME_CHANGED_EVENT,
  buildBridge,
  buildStockBridge,
};
