/**
 * Constants and strict IPC channel allowlist for CommonSwarm Desktop (Milestone A2).
 * Zero arbitrary exec IPC; zero upstream identifiers or domains.
 */

export const CANCEL_UPDATE_WAIT = "commonswarm:update:cancelWait";
export const DESKTOP_APP_ID = "com.commonswarm.desktop";
export const DESKTOP_CUSTOM_SCHEME = "commonswarm";
export const DESKTOP_CUSTOM_CALLBACK_URL = `${DESKTOP_CUSTOM_SCHEME}://auth/callback`;
export const DESKTOP_CLAIMED_HTTPS_CALLBACK_URL = "https://commonswarm.com/auth/desktop/callback";
export const DESKTOP_RELEASES_URL = "https://commonswarm.com/releases/desktop";
export const DESKTOP_APP_ORIGIN = "app://commonswarm";

/**
 * Exhaustive allowlist of IPC channels exposed between sandboxed preload and main process.
 * Refresh tokens and access tokens NEVER cross any channel in either direction.
 */
export const DESKTOP_IPC_CHANNELS = Object.freeze({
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
  REALTIME_SUBSCRIBE: "commonswarm:realtime:subscribe",
  REALTIME_UNSUBSCRIBE: "commonswarm:realtime:unsubscribe",
  SESSION_DISCOVER_LOCAL: "commonswarm:session:discover-local",
  SESSION_OPEN: "commonswarm:session:open",
  SESSION_SEND: "commonswarm:session:send",
  SESSION_CLOSE: "commonswarm:session:close",
  HOST_GET_STATUS: "commonswarm:host:getStatus",
  HOST_CONFIGURE_RUNTIME_LIMIT: "commonswarm:host:configureRuntimeLimit",
  HOST_SET_PAIRING_MODE: "commonswarm:host:setPairingMode",
  HOST_STOP_HOSTING: "commonswarm:host:stopHosting",
  HOST_RESUME_HOSTING: "commonswarm:host:resumeHosting",
  HOST_READ_PROVIDER_USAGE: "commonswarm:host:readProviderUsage",
  HOST_OPEN_PROJECT_PROVIDERS: "commonswarm:host:openProjectProviders",
  HOST_CLOSE_PROJECT_PROVIDERS: "commonswarm:host:closeProjectProviders",
  HOST_SET_PROJECT_PROVIDER: "commonswarm:host:setProjectProvider",
  HOST_ENABLE_PROVIDER: "commonswarm:host:enableProvider",
  HOST_DETECT_PROVIDERS: "commonswarm:host:detectProviders",
  HOST_LIST_LOCAL_PROVIDERS: "commonswarm:host:listLocalProviders",
  HOST_CONFIGURE_LOCAL_PROVIDER: "commonswarm:host:configureLocalProvider",
  HOST_START_LOCAL_PROVIDER_AUTH: "commonswarm:host:startLocalProviderAuth",
  HOST_RESPOND_LOCAL_PROVIDER_AUTH: "commonswarm:host:respondLocalProviderAuth",
  HOST_CANCEL_LOCAL_PROVIDER_AUTH: "commonswarm:host:cancelLocalProviderAuth",
  HOST_LOGOUT_LOCAL_PROVIDER_AUTH: "commonswarm:host:logoutLocalProviderAuth",
  HOST_START_LOCAL_PROVIDER_INSTALL: "commonswarm:host:startLocalProviderInstall",
  HOST_CANCEL_LOCAL_PROVIDER_INSTALL: "commonswarm:host:cancelLocalProviderInstall",
  HOST_CLOSE_PROJECT: "commonswarm:host:closeProject",
  HOST_PICK_PROJECT: "commonswarm:host:pickProject",
  HOST_SETUP_LOCAL: "commonswarm:host:setupLocal",
  HOST_RENAME_LOCAL: "commonswarm:host:renameLocal",
  HOST_STOCK_PAIRING: "commonswarm:host:stockPairing",
  HOST_PAIR_LOCAL: "commonswarm:host:pairLocal",
  HOST_LIST_SEAT_TOOLS: "commonswarm:host:listSeatTools",
  HOST_SET_SEAT_TOOLS: "commonswarm:host:setSeatTools",
  HOST_SET_OWNER_WAKE: "commonswarm:host:setOwnerWake",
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
  PREFS_GET: "commonswarm:prefs:get",
  PREFS_SET: "commonswarm:prefs:set",
  SHELL_OPEN_EXTERNAL: "commonswarm:shell:openExternal",
  APP_GET_INFO: "commonswarm:app:getInfo",
  APP_GET_LATEST_CLI_RELEASE: "commonswarm:app:getLatestCliRelease",
  APP_GET_DEBUG_LOG: "commonswarm:app:getDebugLog",
} as const);

export type DesktopIpcChannel = (typeof DESKTOP_IPC_CHANNELS)[keyof typeof DESKTOP_IPC_CHANNELS];

export const DESKTOP_EVENT_CHANNELS = Object.freeze({
  STATE_CHANGED: "commonswarm:event:stateChanged",
  CONNECTION_STATUS: "commonswarm:event:connectionStatus",
  REALTIME_EVENT: "commonswarm:event:realtime",
  SESSION_EVENT: "commonswarm:event:sessionEvent",
  PROJECT_PROVIDERS: "commonswarm:event:projectProviders",
  LOCAL_PROVIDER_AUTH: "commonswarm:event:localProviderAuth",
  LOCAL_PROVIDER_INSTALL: "commonswarm:event:localProviderInstall",
  HOST_STATUS_CHANGED: "commonswarm:event:hostStatusChanged",
  COPY_DEBUG_LOG_REQUESTED: "commonswarm:event:copyDebugLogRequested",
  SETUP_LOCAL_HOST_REQUESTED: "commonswarm:event:setupLocalHostRequested",
} as const);

export const DESKTOP_STOCK_CHANNELS = {
  register: "commonswarm:stock:register",
  release: "commonswarm:stock:release",
  http: "commonswarm:stock:http",
  cancel: "commonswarm:stock:cancel",
  open: "commonswarm:stock:open",
  send: "commonswarm:stock:send",
  closeFromRenderer: "commonswarm:stock:close",
  stockStream: "commonswarm:stock:stream",
} as const;

export const DESKTOP_STOCK_EVENT = "commonswarm:event:stockSocket";
