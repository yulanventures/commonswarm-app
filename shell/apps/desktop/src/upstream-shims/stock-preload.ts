import type { DesktopAppBranding, DesktopBridge, DesktopPreviewBridge } from "../../../../packages/upstream-orchestration/src/generated/contracts/ipc.ts";
import { CANCEL_UPDATE_WAIT } from "../constants.js";
import * as channels from "../../upstream/src/ipc/channels.ts";
import type { ElectronPreloadBindings } from "../preload.ts";

const unavailable = async () => { throw new Error("This capability is unavailable in CommonSwarm Desktop."); };
const ignore = async () => {};
const empty = async () => [];
const none = async () => null;
const no = async () => false;
const unsubscribe = () => () => {};

export function createStockDesktopApi(ipc: ElectronPreloadBindings["ipcRenderer"], metadata: {
  readonly customFrontendEnabled: boolean;
  readonly config: null;
  readonly branding: DesktopAppBranding;
  readonly relayTelemetryEnabled: boolean;
  readonly platform: string;
  readonly languages: readonly string[];
  getZoomFactor(): number;
}): DesktopBridge {
  const invoke = <Result>(channel: string) => (...args: unknown[]) => ipc.invoke(channel, ...args) as Promise<Result>;
  const on = <Value>(channel: string) => (listener: (value: Value) => void) => {
    const receive = (_event: unknown, value: unknown) => listener(value as Value);
    ipc.on(channel, receive);
    return () => ipc.removeListener(channel, receive);
  };
  let fullscreen = false;
  ipc.on(channels.WINDOW_FULLSCREEN_STATE_CHANNEL, (_event, value) => { fullscreen = value === true; });
  const preview = Object.freeze<DesktopPreviewBridge>({
    setForwardedShortcuts: ignore,
    createTab: unavailable,
    closeTab: ignore,
    registerWebview: unavailable,
    navigate: unavailable,
    goBack: unavailable,
    goForward: unavailable,
    refresh: unavailable,
    stopLoading: ignore,
    zoomIn: unavailable,
    zoomOut: unavailable,
    resetZoom: unavailable,
    setZoomFactor: unavailable,
    hardReload: unavailable,
    setColorScheme: unavailable,
    setAudioMuted: unavailable,
    findInPage: unavailable,
    stopFindInPage: ignore,
    setShown: ignore,
    setCaptureDrawn: ignore,
    openDevTools: unavailable,
    clearCookies: unavailable,
    clearCache: unavailable,
    getPreviewConfig: unavailable,
    onTunnelAccessRequest: unsubscribe,
    resolveTunnelAccess: unavailable,
    forwardPort: unavailable,
    stopPortForward: unavailable,
    listPortForwards: empty,
    sharesLoopback: no,
    onPortForwards: unsubscribe,
    listBrowserImportSources: empty,
    importBrowserCookies: unavailable,
    setAnnotationTheme: ignore,
    setAnnotationSendEnabled: ignore,
    annotationVoice: Object.freeze({ onEvent: unsubscribe, update: ignore }),
    pickElement: unavailable,
    cancelPickElement: ignore,
    captureScreenshot: unavailable,
    revealArtifact: unavailable,
    copyArtifactToClipboard: unavailable,
    readArtifact: unavailable,
    pictureInPicture: Object.freeze({ open: unavailable, close: ignore }),
    recording: Object.freeze({ onInput: unsubscribe, startScreencast: unavailable, stopScreencast: ignore, save: unavailable }),
    onStateChange: unsubscribe,
    onPointerEvent: unsubscribe,
    onOpenLink: unsubscribe,
    onFindResult: unsubscribe,
  });
  return Object.freeze<DesktopBridge & { cancelUpdateWait(): Promise<boolean> }>({
    isCustomFrontend: () => metadata.customFrontendEnabled,
    connectConfig: metadata.config,
    getAppBranding: () => metadata.branding,
    getRelayTelemetryEnabled: () => metadata.relayTelemetryEnabled,
    getPathForFile: () => "",
    getClientPlatform: () => metadata.platform,
    setNotificationBadge: ignore,
    onNotificationBadgeClear: unsubscribe,
    onTrackpadScrollBegin: unsubscribe,
    onTrackpadScrollEnd: unsubscribe,
    revealWindow: invoke(channels.REVEAL_WINDOW_CHANNEL),
    allowThreadPopout: unavailable,
    revealThreadPopout: ignore,
    getSystemLocale: () => metadata.languages[0] ?? null,
    getPreferredSystemLanguages: () => metadata.languages,
    getLocalEnvironmentBootstraps: () => [],
    getLocalEnvironmentEnabled: () => false,
    setLocalEnvironmentEnabled: unavailable,
    getLocalEnvironmentBearerToken: unavailable,
    getClientSettings: none,
    setClientSettings: unavailable,
    getConnectionCatalog: none,
    setConnectionCatalog: no,
    discoverSshHosts: empty,
    resolveSshHost: unavailable,
    requestSnapShotPermissions: unavailable,
    getSnapShotState: unavailable,
    setupSnapShot: unavailable,
    previewSnapShotConfig: none,
    applySnapShotConfig: unavailable,
    checkSnapShotShortcut: unavailable,
    setSnapShotShortcutSuppressed: ignore,
    listPendingSnapShots: empty,
    readSnapShot: unavailable,
    setSnapShotAnimationDestination: ignore,
    dismissSnapShotAnimation: ignore,
    acknowledgeSnapShot: ignore,
    ensureSshEnvironment: unavailable,
    releaseSshTunnelClaim: ignore,
    disconnectSshEnvironment: unavailable,
    fetchSshEnvironmentDescriptor: unavailable,
    bootstrapSshBearerSession: unavailable,
    fetchSshSessionState: unavailable,
    onSshPasswordPrompt: unsubscribe,
    onSshPasswordPromptSettled: unsubscribe,
    resolveSshPasswordPrompt: unavailable,
    getServerExposureState: unavailable,
    setServerExposureMode: unavailable,
    setTailscaleServeEnabled: unavailable,
    getAdvertisedEndpoints: empty,
    getWslState: unavailable,
    setWslBackendEnabled: unavailable,
    setWslDistro: unavailable,
    setWslOnly: unavailable,
    pickFolder: invoke(channels.PICK_FOLDER_CHANNEL),
    toLocalBackendPath: none,
    pickProjectFavicon: none,
    pickThemeFiles: none,
    setTheme: ignore,
    // One object, so the main process reads the whole request strictly.
    showContextMenu: <T extends string>(items: unknown, position?: unknown, source?: unknown) =>
      ipc.invoke(channels.CONTEXT_MENU_CHANNEL, {
        items,
        ...(position === undefined ? {} : { position }),
        ...(source === undefined ? {} : { source }),
      }) as Promise<T | null>,
    receiveProviderAuthCallback: unavailable,
    cancelProviderAuthCallback: ignore,
    startFileDrag: no,
    openExternal: invoke(channels.OPEN_EXTERNAL_CHANNEL),
    readMedia: none,
    writeClipboardPng: unavailable,
    openSystemSettings: no,
    checkSystemPermission: no,
    probeRemoteEditors: empty,
    pasteAsText: unavailable,
    onMenuAction: on(channels.MENU_ACTION_CHANNEL),
    onSnapShotEvent: unsubscribe,
    onQuitShortcut: unsubscribe,
    getWindowFullscreenState: () => fullscreen,
    onWindowFullscreenStateChange: on(channels.WINDOW_FULLSCREEN_STATE_CHANNEL),
    getWindowZoomFactor: () => metadata.getZoomFactor(),
    getUpdateState: invoke(channels.UPDATE_GET_STATE_CHANNEL),
    setUpdateChannel: invoke(channels.UPDATE_SET_CHANNEL_CHANNEL),
    checkForUpdate: invoke(channels.UPDATE_CHECK_CHANNEL),
    downloadUpdate: invoke(channels.UPDATE_DOWNLOAD_CHANNEL),
    cancelUpdateWait: invoke(CANCEL_UPDATE_WAIT),
    installUpdate: invoke(channels.UPDATE_INSTALL_CHANNEL),
    onUpdateState: on(channels.UPDATE_STATE_CHANNEL),
    cliCommand: Object.freeze({
      getState: invoke(channels.CLI_COMMAND_GET_STATE_CHANNEL),
      install: invoke(channels.CLI_COMMAND_INSTALL_CHANNEL),
      uninstall: invoke(channels.CLI_COMMAND_UNINSTALL_CHANNEL),
      addToPath: invoke(channels.CLI_COMMAND_ADD_TO_PATH_CHANNEL),
    }),
    webLinks: Object.freeze({ setReady: ignore, onOpen: unsubscribe }),
    appActivation: Object.freeze({ setReady: ignore, complete: ignore, onRequest: unsubscribe }),
    preview,
  });
}
