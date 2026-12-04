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
  PREFS_GET: "commonswarm:prefs:get",
  PREFS_SET: "commonswarm:prefs:set",
  SHELL_OPEN_EXTERNAL: "commonswarm:shell:openExternal",
});

const STATE_CHANGED_EVENT = "commonswarm:event:stateChanged";
const SESSION_EVENT = "commonswarm:event:sessionEvent";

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
    getPrefs: () => ipcRenderer.invoke(CHANNELS.PREFS_GET),
    setPrefs: (patch) => ipcRenderer.invoke(CHANNELS.PREFS_SET, patch),
    openExternal: (url) => ipcRenderer.invoke(CHANNELS.SHELL_OPEN_EXTERNAL, { url }),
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

module.exports = { CHANNELS, STATE_CHANGED_EVENT, SESSION_EVENT, buildBridge };
