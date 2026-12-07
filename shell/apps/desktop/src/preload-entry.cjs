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
const UPDATE_STATE_CHANGED_EVENT = "commonswarm:event:updateStateChanged";
const WINDOW_CHROME_CHANGED_EVENT = "commonswarm:event:windowChromeChanged";

function buildBridge(ipcRenderer) {
  return Object.freeze({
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

if (typeof process !== "undefined" && process.versions && process.versions.electron) {
  const { contextBridge, ipcRenderer } = require("electron");
  contextBridge.exposeInMainWorld("commonswarmDesktop", buildBridge(ipcRenderer));
}

module.exports = {
  CHANNELS,
  STATE_CHANGED_EVENT,
  SESSION_EVENT,
  HOST_STATUS_CHANGED_EVENT,
  CHECK_UPDATES_REQUESTED_EVENT,
  UPDATE_STATE_CHANGED_EVENT,
  WINDOW_CHROME_CHANGED_EVENT,
  buildBridge,
};
