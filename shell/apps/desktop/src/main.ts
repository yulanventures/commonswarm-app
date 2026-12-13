import { StockBridgePool } from "./stock-bridge-pool.ts";
import type { StockWindow } from "./stock-engine-bridge.ts";
/**
 * Electron main process bootstrap wiring `DesktopHost`, single-instance protocol handling
 * (`commonswarm://auth/callback`), hardened BrowserWindow, CSP headers, and quarantined
 * downloads. All Electron runtime APIs are injected cleanly so the bootstrap is fully
 * testable and zero Electron binary download is needed during CI unit verification.
 */
import { join } from "node:path";
import {
  DESKTOP_APP_ID,
  DESKTOP_APP_ORIGIN,
  DESKTOP_CUSTOM_SCHEME,
  DESKTOP_EVENT_CHANNELS,
  DESKTOP_IPC_CHANNELS,
  DESKTOP_STOCK_CHANNELS,
  DESKTOP_STOCK_EVENT,
  type DesktopIpcChannel,
} from "./constants.ts";
import { DesktopHost, type DesktopHostOptions } from "./upstream-shims/app/DesktopApp.ts";
import type { DesktopRealtimeEvent } from "./desktop-host.ts";
import { DesktopCliCommandManager, type DesktopCliCommandPort } from "./cli-command.ts";
import type { ElectronAutoUpdaterPort } from "./upstream-shims/updates/DesktopUpdates.ts";
import type { DesktopUpdateState } from "./desktop-updates.ts";
import {
  EmbeddedHostSupervisor,
  type DesktopLocalHostStatus,
  type EmbeddedHostSupervisorOptions,
} from "./embedded-host.ts";
import {
  formatLocalHostConfirmationDialog,
  formatRuntimeLimitDialogOptions,
  resolveRuntimeLimitDialogSelection,
} from "./local-host-onboarding.ts";
import {
  installDesktopApplicationMenu,
  type ElectronMenuLike,
} from "./upstream-shims/window/DesktopApplicationMenu.ts";
import type { DesktopPreviewManagerOptions } from "./upstream-shims/preview/Manager.ts";
import { ATTACHMENT_DOWNLOAD_CHANNEL } from "./upstream-shims/download-channels.ts";
import { desktopBranding } from "./upstream-shims/app/DesktopAppIdentity.ts";
import { desktopFolderDialogTitle } from "./upstream-shims/i18n/messages.ts";
import { showDesktopContextMenu } from "./context-menu.ts";
import { STOCK_FULLSCREEN_EVENT, STOCK_UPDATE_EVENT, registerStockDesktopBridge, stockUpdateState } from "./upstream-shims/stock-desktop.ts";
import { DOWNLOAD_WARNING, ShellDownloads } from "./upstream-shims/downloads.ts";
import { assertShellIpcSender, assertTrustedIpcSender, DesktopIpcSecurityError, sanitizeIpcError, type IpcEventLike, type IpcFrameLike } from "./ipc-guard.ts";
import {
  deriveHttpAppPathPrefix,
  isAllowedExternalUrl,
  installSessionCspHeaders,
  handleQuarantinedDownload,
  type DownloadItemLike,
  type SessionHeadersReceiverLike,
  type WindowSecurityWebContentsLike,
} from "./window-security.ts";
import {
  desktopWindowOptions,
  createHardenedWebPreferences,
  installNavigationGuards,
  resolveTrafficLightPosition,
} from "./upstream-shims/window/DesktopWindow.ts";

export interface ElectronAppRuntimeLike {
  app: {
    getName?(): string;
    setName?(name: string): void;
    setAppUserModelId?(id: string): void;
    setAsDefaultProtocolClient(scheme: string): boolean;
    requestSingleInstanceLock(): boolean;
    getPath(name: "userData" | "downloads"): string;
    getVersion?(): string;
    readonly isPackaged?: boolean;
    readonly runningUnderARM64Translation?: boolean;
    quit(): void;
    relaunch?(): void;
    exit?(code: number): void;
    on(event: "open-url", listener: (event: { preventDefault(): void }, url: string) => void): void;
    on(event: "second-instance", listener: (_event: unknown, argv: string[]) => void): void;
    on(event: "activate" | "window-all-closed", listener: () => void): void;
    on(event: "before-quit", listener: (event?: { preventDefault?(): void }) => void): void;
  };
  autoUpdater?: ElectronAutoUpdaterPort | null;
  menu?: ElectronMenuLike;
  platform?: NodeJS.Platform;
  arch?: string;
  ipcMain: {
    handle(channel: string, listener: (event: IpcEventLike, ...payload: unknown[]) => Promise<unknown>): void;
  };
  powerMonitor?: {
    on(event: "resume" | "suspend", listener: () => void): void;
    removeListener?(event: "resume" | "suspend", listener: () => void): void;
  };
  shell: {
    openExternal(url: string): Promise<void>;
  };
  clipboard?: {
    writeText(text: string): void;
  };
  /** Shows a native notification. Absent where the platform has none. */
  showNotification?(options: { readonly title: string; readonly body: string }): void;
  dialog: {
    showOpenDialog?(options: { title: string; properties: ["openDirectory"] }): Promise<{ canceled: boolean; filePaths: string[] }>;
    showMessageBox?(options: {
      readonly type?: "none" | "info" | "error" | "question" | "warning";
      readonly title?: string;
      readonly message: string;
      readonly detail?: string;
      readonly buttons: string[];
      readonly defaultId?: number;
      readonly cancelId?: number;
      readonly noLink?: boolean;
    }): Promise<{ readonly response: number }>;
  };
  safeStorage: DesktopHostOptions["safeStorage"];
  createPreviewGuestView?: DesktopPreviewManagerOptions["createGuestView"];
  session: SessionHeadersReceiverLike & {
    clearStorageData(): Promise<void>;
    clearCache(): Promise<void>;
    on(event: "will-download", listener: (event: { preventDefault(): void }, item: DownloadItemLike, source: unknown) => void): void;
  };
  createBrowserWindow(options: {
    width: number;
    height: number;
    minWidth?: number;
    minHeight?: number;
    backgroundColor?: string;
    titleBarStyle?: "hiddenInset";
    trafficLightPosition?: { readonly x: number; readonly y: number };
    webPreferences: ReturnType<typeof createHardenedWebPreferences>;
  }): {
    webContents: WindowSecurityWebContentsLike & {
      readonly mainFrame: IpcFrameLike;
      send(channel: string, data: unknown): void;
      downloadURL?(url: string): void;
      getZoomFactor?(): number;
      on?(event: "zoom-changed", listener: () => void): void;
    };
    loadURL(url: string): Promise<void>;
    show?(): void;
    hide?(): void;
    focus(): void;
    isDestroyed?(): boolean;
    isMinimized?(): boolean;
    restore?(): void;
    isFullScreen?(): boolean;
    setFullScreen?(fullScreen: boolean): void;
    setWindowButtonPosition?(position: { readonly x: number; readonly y: number }): void;
    on?(event: "enter-full-screen" | "leave-full-screen", listener: () => void): void;
    on?(event: "close", listener: (event: { preventDefault(): void }) => void): void;
  };
}

export interface DesktopApplicationOptions {
  readonly electron: ElectronAppRuntimeLike;
  readonly config: DesktopHostOptions["config"];
  readonly configOptions?: DesktopHostOptions["configOptions"];
  readonly appUrl?: string;
  readonly preloadPath: string;
  readonly claimedHttpsCallbackUrl?: string | null;
  readonly appVersion?: string;
  readonly engineDir?: string | null;
  readonly cliDir?: string | null;
  readonly cliCommand?: DesktopCliCommandPort;
  readonly updateFetchFn?: typeof fetch;
  readonly disableAutoUpdate?: boolean;
  readonly embeddedHost?: EmbeddedHostSupervisor | null;
  readonly embeddedHostOptions?: Omit<
    EmbeddedHostSupervisorOptions,
    "stateDir" | "apiUrl" | "anonKey" | "appVersion" | "onStatusChanged"
  > & {
    readonly stateDir?: string;
    readonly appVersion?: string;
  };
  /**
   * Strictly dark/opt-in PQC Slice D/E1 app-owned 256-bit local vault v2 configuration.
   * When omitted or `enabled !== true`, Desktop remains on legacy v1 storage with zero
   * behavior change. When enabled, `start()` runs `host.initializeVaultV2()` BEFORE
   * `host.initialize()` and fails closed (leaving the vault locked and legacy secrets
   * intact) if the key handle is missing/weak or migration readback fails.
   */
  readonly vaultV2?: DesktopHostOptions["vaultV2"];
}

export interface DesktopMainHandle {
  readonly host: DesktopHost;
  readonly stockBridge: StockBridgePool;
  readonly downloads: ShellDownloads;
  start(): Promise<{ host: DesktopHost }>;
}

export function createDesktopMain(options: DesktopApplicationOptions): DesktopMainHandle {
  const { electron } = options;
  if (!electron.app.requestSingleInstanceLock()) {
    electron.app.quit();
    throw new Error("Another CommonSwarm Desktop instance is already running.");
  }

  electron.app.setName?.(desktopBranding.baseName);
  electron.app.setAppUserModelId?.(DESKTOP_APP_ID);
  electron.app.setAsDefaultProtocolClient(DESKTOP_CUSTOM_SCHEME);

  const appUrl = options.appUrl ?? `${DESKTOP_APP_ORIGIN}/index.html`;
  if (electron.app.isPackaged && (new URL(appUrl).protocol !== "app:" || new URL(appUrl).host !== "commonswarm")) {
    throw new Error("Packaged Desktop requires the bundled shell.");
  }
  const appOrigin = new URL(appUrl).protocol === "app:" ? DESKTOP_APP_ORIGIN : new URL(appUrl).origin;
  const navOptions = { appPathPrefix: deriveHttpAppPathPrefix(appUrl) };
  let stockWindow: StockWindow | null = null;
  let mainWindow: ReturnType<ElectronAppRuntimeLike["createBrowserWindow"]> | null = null;
  // Undefined until startup creates the first window. Menus can wait for a replacement to load.
  let windowLoad: Promise<void> | undefined;
  let downloadWindow: ReturnType<ElectronAppRuntimeLike["createBrowserWindow"]>["webContents"] | null = null;
  let stockView = "";
  let pushStateToRenderer: ((data: unknown) => void) | null = null;
  let pushProjectProviders: ((data: unknown) => void) | null = null;
  let pushLocalProviderAuth: ((data: unknown) => void) | null = null;
  let pushLocalProviderInstall: ((data: unknown) => void) | null = null;
  let pushRealtimeEventToRenderer: ((data: DesktopRealtimeEvent) => void) | null = null;
  let pushSessionEventToRenderer: ((data: unknown) => void) | null = null;
  let pushHostStatusToRenderer: ((data: DesktopLocalHostStatus) => void) | null = null;
  let pushUpdateStateToRenderer: ((state: DesktopUpdateState) => void) | null = null;
  let requestCopyDebugLogInRenderer: (() => void) | null = null;
  let refreshDesktopApplicationMenu: (() => void) | null = null;
  const resolvedPlatform = electron.platform ?? process.platform;
  let restartOnInstallFailure = false;
  // Cancels a hide still waiting for the main window to leave fullscreen.
  let cancelPendingHide: (() => void) | null = null;
  let shutdownStarted = false;
  let shutdownCompleted = false;

  const resolvedAppVersion =
    options.appVersion ?? options.embeddedHostOptions?.appVersion ?? electron.app.getVersion?.();
  const resolvedEngineDir =
    options.engineDir !== undefined
      ? options.engineDir
      : (options.embeddedHostOptions?.engineDir ?? null);

  const userDataDir = electron.app.getPath("userData");
  const downloadsDir = electron.app.getPath("downloads");
  const embeddedHost =
    options.embeddedHost !== undefined
      ? options.embeddedHost
      : options.embeddedHostOptions
        ? new EmbeddedHostSupervisor({
            ...options.embeddedHostOptions,
            stateDir:
              options.embeddedHostOptions.stateDir ??
              (options.embeddedHostOptions.env?.CS_HOST_STATE_DIR?.trim() || join(userDataDir, "host")),
            appVersion: resolvedAppVersion ?? "0.0.0",
            apiUrl: typeof options.config.apiUrl === "string" ? options.config.apiUrl : "https://api.commonswarm.com",
            ...(typeof options.config.anonKey === "string" ? { anonKey: options.config.anonKey } : {}),
            onStatusChanged: (status) => {
              pushHostStatusToRenderer?.(status);
              refreshDesktopApplicationMenu?.();
            },
          })
        : null;

  const pickFolder = async () => {
    if (!electron.dialog.showOpenDialog) throw new Error("The system folder picker is unavailable.");
    const result = await electron.dialog.showOpenDialog({ title: desktopFolderDialogTitle, properties: ["openDirectory"] });
    return result.canceled ? null : result.filePaths[0] ?? null;
  };
  async function checkForUpdatesFromMenu(): Promise<void> {
    const dialog = electron.dialog.showMessageBox;
    if (!host.getUpdateState().enabled) {
      await dialog?.({ type: "info", message: "Updates are disabled.", buttons: ["OK"] });
      return;
    }
    const check = await host.checkForUpdates();
    const state = host.getUpdateState();
    if (state.status === "available") {
      const choice = await dialog?.({
        type: "info",
        message: `CommonSwarm ${state.availableVersion} is available.`,
        buttons: ["Later", "Download"],
        defaultId: 0,
        cancelId: 0,
      });
      if (choice?.response === 1) {
        const current = host.getUpdateState();
        if (current.status === "available" && current.availableVersion === state.availableVersion) {
          await host.downloadUpdate();
        }
      }
    } else if (check.status === "up_to_date" && state.status === "up-to-date") {
      await dialog?.({ type: "info", message: "CommonSwarm is up to date.", buttons: ["OK"] });
    } else if (check.status === "error") {
      await dialog?.({ type: "warning", message: "Could not check for updates.", buttons: ["OK"] });
    }
  }

  async function restartAfterInstallFailure(detail: string) {
    try {
      await electron.dialog.showMessageBox?.({
        type: "error",
        message: "Couldn't install the update.",
        detail,
        buttons: ["Restart CommonSwarm"],
      });
    } catch {
      // Even if the native dialog fails, the torn-down host needs a fresh process.
    }
    electron.app.relaunch?.();
    electron.app.exit?.(0);
  }

  const vaultV2Enabled = options.vaultV2?.enabled === true;
  const host = new DesktopHost({
    config: options.config,
    configOptions: options.configOptions,
    safeStorage: electron.safeStorage,
    ...(vaultV2Enabled && options.vaultV2 ? { vaultV2: options.vaultV2 } : {}),
    ...(electron.createPreviewGuestView ? { createPreviewGuestView: electron.createPreviewGuestView } : {}),
    dataDir: join(userDataDir, "commonswarm-shell-v1"),
    platform: electron.platform,
    arch: electron.arch,
    isPackaged: electron.app.isPackaged === true,
    runningUnderArm64Translation: electron.app.runningUnderARM64Translation === true,
    disableAutoUpdate: options.disableAutoUpdate === true,
    autoUpdater: electron.autoUpdater ?? null,
    prepareForUpdateInstall: async () => {
      if (shutdownStarted) return;
      shutdownStarted = true;
      restartOnInstallFailure = true;
      try {
        await teardownHost({ forUpdateInstall: true });
      } finally {
        shutdownCompleted = true;
      }
    },
    onUpdateStateChanged: (state) => {
      if (restartOnInstallFailure && state.errorContext === "install") {
        restartOnInstallFailure = false;
        void restartAfterInstallFailure(state.message ?? "Could not install update.");
      }
      pushUpdateStateToRenderer?.(state);
    },
    ...(resolvedAppVersion ? { appVersion: resolvedAppVersion } : {}),
    engineDir: resolvedEngineDir,
    ...(options.updateFetchFn ? { updateFetchFn: options.updateFetchFn } : {}),
    trustedOrigins: [appOrigin],
    claimedHttpsCallbackUrl: options.claimedHttpsCallbackUrl,
    embeddedHost,
    pickProjectDirectory: pickFolder,
    confirmLocalHostAction: async (request) => {
      if (typeof electron.dialog.showMessageBox !== "function") {
        return false;
      }
      const formatted = formatLocalHostConfirmationDialog(request);
      const notice = request.kind === "channel_exposure_notice";
      const outcome = await electron.dialog.showMessageBox({
        type: notice ? "info" : "question",
        title: formatted.title,
        message: formatted.message,
        detail: formatted.detail,
        buttons: notice ? [formatted.confirmButtonLabel] : ["Cancel", formatted.confirmButtonLabel],
        defaultId: 0,
        cancelId: 0,
        noLink: true,
      });
      return outcome?.response === 1;
    },
    chooseLocalHostRuntimeLimit: async (current) => {
      if (typeof electron.dialog.showMessageBox !== "function") {
        throw new Error("The system runtime limit dialog is unavailable.");
      }
      const choice = await electron.dialog.showMessageBox(formatRuntimeLimitDialogOptions(current));
      return resolveRuntimeLimitDialogSelection(choice?.response ?? 0);
    },
    notifyNewAccountDevice: () => {
      // Fixed text. Nothing about the device, the account or this Mac's host goes into it.
      electron.showNotification?.({
        title: "New device connected",
        body: "A device signed in to your account can now use this Mac. Review devices in Settings.",
      });
    },
    onLocalHostStatusChanged: (status) => {
      pushHostStatusToRenderer?.(status);
      refreshDesktopApplicationMenu?.();
    },
    getMainFrame: () => stockWindow?.mainFrame ?? null,
    openExternal: (url) => electron.shell.openExternal(url),
    clearCachePartition: async () => {
      await Promise.allSettled([
        electron.session.clearStorageData(),
        electron.session.clearCache(),
      ]);
    },
    onStateChanged: (snapshot) => {
      const view = JSON.stringify([snapshot.activeAccount?.loginId, snapshot.activeWorkspaceId, snapshot.viewGeneration]);
      if (view !== stockView) {
        stockView = view;
        host.invalidateStockBindingAuthorityCache();
        stockBridge.clearAll();
        downloads.clear();
        if (stockWindow && !mainWindow?.isDestroyed?.()) {
          try {
            const frame = stockWindow.mainFrame;
            assertTrustedIpcSender({ senderFrame: frame }, frame, host.trustedOrigins);
            stockWindow.send(DESKTOP_STOCK_EVENT, { id: "*", kind: "reset" });
          } catch { /* The app frame navigated or closed. */ }
        }
      }
      pushStateToRenderer?.(snapshot);
    },
    onProjectProviders: (event) => pushProjectProviders?.(event),
    onLocalProviderAuth: (event) => pushLocalProviderAuth?.(event),
    onLocalProviderInstall: (event) => pushLocalProviderInstall?.(event),
    onRealtimeEvent: (event) => {
      pushRealtimeEventToRenderer?.(event);
    },
    onSessionEvent: (event) => {
      pushSessionEventToRenderer?.(event);
    },
  });

  const stockBridge = new StockBridgePool({
    getWindow: () => stockWindow,
    origins: host.trustedOrigins,
    getContext: () => host.accounts.pinContext(),
    resolveBinding: (context, thread, signal, options) =>
      host.resolveStockBinding(context, thread, signal, options?.bypassCache ? { bypassCloudCache: true } : undefined),
    resolveHostBinding: (context, signal, options) => host.resolveStockHostBinding(context, signal, options),
    getLease: () => embeddedHost?.getStockEngineLease?.() ?? null,
    dispatchCommand: (scope, command, signal) => host.dispatchStockCommand(scope, command, signal),
    listSideChats: (scope, signal) => host.listStockSideChats(scope, signal),
    authorizeSettings: (context, scope, write, signal) => host.authorizeStockSettings(context, scope, write, signal),
    writeSchedule: (context, scope, method, input, signal) => host.writeStockSchedule(context, scope, method, input, signal),
    writeProviderOverride: (context, scope, provider, enabled, signal) =>
      host.writeStockProviderOverride(context, scope, provider, enabled, signal),
    openPreviewExternal: async (url) => {
      if (!isAllowedExternalUrl(url)) throw new Error("Preview link refused.");
      await electron.shell.openExternal(url);
    },
    previewFence: (context, scope, signal) => host.stockPreviewFence(context, scope, signal),
    providerSetup: host.stockProviderSetup,
    ownerRpc: host.stockOwnerRpc,
    peerLinks: host.stockPeerLinks,
    acquireLease: () => embeddedHost?.acquireStockEngineLease?.() ?? Promise.resolve(null),
    watchBinding: (scope, signal, revoked) => host.watchStockBinding(scope, signal, revoked),
    onInvalidateAuthorityCache: () => host.invalidateStockBindingAuthorityCache(),
    onDenied: (method, reasonCode) => host.recordStockDenial(method, reasonCode),
    send: (target, event) => target.send(DESKTOP_STOCK_EVENT, event),
  });
  const stopWatchingStockHost = embeddedHost?.addStatusListener?.(() => {
    host.invalidateStockBindingAuthorityCache();
    stockBridge.handleChange();
  });
  const downloads = new ShellDownloads(host.connection, host.config.apiUrl);
  let shellGeneration = 0;
  electron.ipcMain.handle(ATTACHMENT_DOWNLOAD_CHANNEL, async (event, ...args) => {
    try {
      const window = downloadWindow;
      assertShellIpcSender(event, window, host.trustedOrigins);
      if (args.length !== 1) return false;
      const context = host.accounts.pinContext();
      if (!context) return false;
      const generation = shellGeneration;
      return await downloads.save(window!, context, args[0], () => downloadWindow === window && shellGeneration === generation, async () => {
        if (resolvedPlatform === "darwin") return true;
        const response = await electron.dialog.showMessageBox?.({
          type: "warning",
          message: DOWNLOAD_WARNING,
          buttons: ["Cancel", "Continue"],
          defaultId: 0,
          cancelId: 0,
        });
        return response?.response === 1;
      });
    } catch (error) {
      const safe = sanitizeIpcError(error instanceof DesktopIpcSecurityError
        ? error
        : new DesktopIpcSecurityError("download_failed", "Could not prepare the attachment download."));
      throw new DesktopIpcSecurityError(safe.code, safe.message, safe.status);
    }
  });
  for (const [method, channel] of Object.entries(DESKTOP_STOCK_CHANNELS)) {
    electron.ipcMain.handle(channel, (event, payload) =>
      stockBridge.invoke(method as keyof typeof DESKTOP_STOCK_CHANNELS, event, payload));
  }

  installSessionCspHeaders(electron.session, host.config, host.trustedOrigins, navOptions);
  electron.session.on("will-download", (event, item, source) => {
    try {
      assertShellIpcSender({ sender: source, senderFrame: stockWindow?.mainFrame }, stockWindow, host.trustedOrigins);
      const chain = item.getURLChain();
      if (stockWindow && chain.length === 1 && chain[0]?.startsWith("app://commonswarm/api/preview-stream/scoped/") &&
          stockBridge.allowsResourceRequest(chain[0], source, stockWindow.mainFrame) && chain[0].includes("/download/")) {
        handleQuarantinedDownload(item, downloadsDir, item.getFilename());
        return;
      }
      if (downloadWindow && downloads.accept(downloadWindow, item, downloadsDir)) return;
    } catch {
      // The window closed, navigated, or was never the download source.
    }
    event.preventDefault();
  });

  for (const channel of Object.values(DESKTOP_IPC_CHANNELS) as DesktopIpcChannel[]) {
    electron.ipcMain.handle(channel, async (event, payload) => {
      try {
        assertShellIpcSender(event, stockWindow, host.trustedOrigins);
      } catch (error) {
        return { ok: false, error: sanitizeIpcError(error) };
      }
      return host.handleIpc(channel, event, payload, stockBridge.connectorAuthorization());
    });
  }

  const cliCommand =
    options.cliCommand ??
    new DesktopCliCommandManager({
      cliDir: options.cliDir ?? null,
      isPackaged: electron.app.isPackaged === true,
      platform: resolvedPlatform,
    });

  registerStockDesktopBridge({
    handle: (channel, handler) => electron.ipcMain.handle(channel, handler),
    getShell: () => stockWindow,
    origins: host.trustedOrigins,
    dispatch: (channel, event, payload) => host.handleIpc(channel, event, payload, stockBridge.connectorAuthorization()),
    updater: host,
    cancelUpdate: () => host.drain.cancelUpdate(),
    cliCommand,
    revealWindow,
    pickFolder,
    showContextMenu: async (request) => {
      const target = mainWindow;
      const menu = electron.menu;
      if (!target || !menu) return null;
      return showDesktopContextMenu(menu, request, { window: target, zoomFactor: target.webContents.getZoomFactor?.() ?? 1 });
    },
  });

  const matchesAllowedDeepLink = (rawUrl: string): boolean => {
    try {
      const parsed = new URL(rawUrl);
      if (
        parsed.protocol === `${DESKTOP_CUSTOM_SCHEME}:` &&
        parsed.host === "auth" &&
        parsed.pathname === "/callback"
      ) {
        return true;
      }
      if (options.claimedHttpsCallbackUrl) {
        const expected = new URL(options.claimedHttpsCallbackUrl);
        return parsed.origin === expected.origin && parsed.pathname === expected.pathname;
      }
      return false;
    } catch {
      return false;
    }
  };

  const handleDeepLink = (rawUrl: string) => {
    if (matchesAllowedDeepLink(rawUrl)) {
      void host.handleNativeOAuthCallback(rawUrl).catch(() => {});
    }
  };

  electron.app.on("open-url", (event, url) => {
    event.preventDefault();
    handleDeepLink(url);
  });

  electron.app.on("second-instance", (_event, argv) => {
    if (resolvedPlatform === "darwin") revealWindow();
    const deepLink = argv.find((arg) => arg.startsWith(`${DESKTOP_CUSTOM_SCHEME}://`));
    if (deepLink) handleDeepLink(deepLink);
  });

  if (resolvedPlatform === "darwin") {
    electron.app.on("activate", revealWindow);
  }
  electron.app.on("window-all-closed", () => {
    if (resolvedPlatform !== "darwin") electron.app.quit();
  });

  const onPowerResume = () => {
    host.handleSystemResume();
  };
  electron.powerMonitor?.on("resume", onPowerResume);

  async function teardownHost(options?: { forUpdateInstall: true }) {
    electron.powerMonitor?.removeListener?.("resume", onPowerResume);
    host.teardownRealtimeSubscriptions();
    host.invalidateStockBindingAuthorityCache();
    stockBridge.clearAll();
    stopWatchingStockHost?.();
    await host.destroy(options);
  }

  electron.app.on("before-quit", (event) => {
    if (shutdownCompleted) return;
    if (event && typeof event.preventDefault === "function") {
      event.preventDefault();
    }
    if (shutdownStarted) return;
    void host.drain.quit(async waiting => {
      const choice = await electron.dialog.showMessageBox?.({
        type: "question",
        message: "An agent is still working.",
        buttons: waiting ? ["Keep waiting", "Quit now"] : ["Keep open", "Quit when finished"],
        defaultId: 0,
        cancelId: 0,
        noLink: true,
      });
      return choice?.response === 1;
    }, async () => {
      shutdownStarted = true;
      try {
        await teardownHost();
      } finally {
        shutdownCompleted = true;
        if (event?.preventDefault) electron.app.quit();
      }
    }).catch(() => {
      if (!shutdownStarted) console.warn("Could not confirm host idle. Keeping Desktop open.");
    });
  });

  function revealWindow() {
    // Ignore activation before host initialization and after a committed quit.
    if (!windowLoad || shutdownStarted) return;
    if (mainWindow?.isDestroyed?.()) clearWindow();
    const win = mainWindow ?? createWindow();
    cancelPendingHide?.();
    if (win.isMinimized?.()) win.restore?.();
    win.show?.();
    win.focus();
  }

  async function requestSetupLocalHostInRenderer() {
    revealWindow();
    const win = mainWindow;
    try {
      await windowLoad;
    } catch {
      // Navigation was interrupted before the renderer could receive the request.
      return;
    }
    if (!win || win !== mainWindow || win.isDestroyed?.() || shutdownStarted) return;
    win.webContents.send(DESKTOP_EVENT_CHANNELS.SETUP_LOCAL_HOST_REQUESTED, {
      source: "menu",
      requestedAt: new Date().toISOString(),
    });
  }

  function clearWindow() {
    mainWindow = null;
    cancelPendingHide = null;
    stockWindow = null;
    downloadWindow = null;
    pushStateToRenderer = null;
    pushProjectProviders = null;
    pushLocalProviderAuth = null;
    pushLocalProviderInstall = null;
    pushRealtimeEventToRenderer = null;
    pushSessionEventToRenderer = null;
    pushHostStatusToRenderer = null;
    pushUpdateStateToRenderer = null;
    requestCopyDebugLogInRenderer = null;
    host.teardownRealtimeSubscriptions();
    shellGeneration += 1;
    downloads.clear();
    stockBridge.clearAll();
    void host.previewPanel.teardownAll("shell_destroyed");
  }

  function createWindow() {
    const savedPrefs = host.prefs.read();
    const win = electron.createBrowserWindow({
      width: savedPrefs.windowBounds?.width ?? 1280,
      height: savedPrefs.windowBounds?.height ?? 840,
      ...desktopWindowOptions(resolvedPlatform),
      webPreferences: createHardenedWebPreferences(options.preloadPath),
    });
    mainWindow = win;
    stockWindow = win.webContents;
    const isLive = () => win === mainWindow && !win.isDestroyed?.();
    let hideTimer: ReturnType<typeof setTimeout> | undefined;
    cancelPendingHide = () => {
      clearTimeout(hideTimer);
      hideTimer = undefined;
    };
    const finishHide = () => {
      if (!hideTimer) return;
      clearTimeout(hideTimer);
      hideTimer = undefined;
      if (!shutdownStarted && isLive()) win.hide?.();
    };
    if (resolvedPlatform === "darwin") {
      win.on?.("close", (event) => {
        // A close during a drain still belongs to the owner. Only a committed quit may close.
        if (shutdownStarted) return;
        event.preventDefault();
        if (hideTimer) return;
        if (win.isFullScreen?.()) {
          // Hiding a native fullscreen window would leave an empty Space behind.
          hideTimer = setTimeout(finishHide, 1000);
          win.setFullScreen?.(false);
        } else {
          win.hide?.();
        }
      });
    }
    downloadWindow = win.webContents;
    const onWindowEvent = win.webContents.on as ((event: string, listener: (...args: unknown[]) => void) => void) | undefined;
    onWindowEvent?.call(win.webContents, "did-start-navigation", (_event, details, inPlace, isMainFrame) => {
      if (win !== mainWindow) return;
      const navigation = typeof details === "object" && details !== null ?
        details as { isMainFrame?: boolean; isSameDocument?: boolean } : null;
      if (navigation?.isMainFrame === true && navigation.isSameDocument !== true ||
          isMainFrame === true && inPlace !== true) {
        host.teardownRealtimeSubscriptions();
        stockBridge.clearAll();
        shellGeneration += 1;
        downloads.clear();
        void host.previewPanel.teardownAll("shell_navigation");
      }
    });
    onWindowEvent?.call(win.webContents, "destroyed", () => {
      if (win === mainWindow) clearWindow();
    });
    // A renderer that dies on every load is left alone after three reloads in a minute.
    const reloads: number[] = [];
    onWindowEvent?.call(win.webContents, "render-process-gone", () => {
      if (shutdownStarted || !isLive()) return;
      const now = Date.now();
      while (reloads.length && now - reloads[0]! >= 60_000) reloads.shift();
      if (reloads.length >= 3) return;
      reloads.push(now);
      loadShell();
    });
    let windowFullScreen = win.isFullScreen?.() === true;
    const syncTrafficLights = () => {
      if (resolvedPlatform !== "darwin" || !isLive() || windowFullScreen) return;
      const zoom = typeof win.webContents.getZoomFactor === "function" ? win.webContents.getZoomFactor() : 1;
      win.setWindowButtonPosition?.(resolveTrafficLightPosition(zoom));
    };
    const pushWindowChrome = () => {
      if (!isLive()) return;
      win.webContents.send(STOCK_FULLSCREEN_EVENT, windowFullScreen);
    };
    win.on?.("enter-full-screen", () => {
      windowFullScreen = true;
      pushWindowChrome();
    });
    win.on?.("leave-full-screen", () => {
      windowFullScreen = false;
      finishHide();
      syncTrafficLights();
      pushWindowChrome();
    });
    win.webContents.on?.("zoom-changed", () => {
      syncTrafficLights();
    });
    let lastActiveLoginId = host.getAuthStateSnapshot().activeAccount?.loginId ?? null;
    pushStateToRenderer = (data) => {
      if (!isLive()) return;
      win.webContents.send(DESKTOP_EVENT_CHANNELS.STATE_CHANGED, data);
      const nextLoginId =
        (data as { activeAccount?: { loginId?: string | null } | null } | null)?.activeAccount?.loginId ?? null;
      if (nextLoginId && nextLoginId !== lastActiveLoginId) {
        win.focus();
      }
      lastActiveLoginId = nextLoginId;
    };
    pushProjectProviders = (data) => {
      if (isLive()) win.webContents.send(DESKTOP_EVENT_CHANNELS.PROJECT_PROVIDERS, data);
    };
    pushLocalProviderAuth = (data) => {
      if (isLive()) win.webContents.send(DESKTOP_EVENT_CHANNELS.LOCAL_PROVIDER_AUTH, data);
    };
    pushLocalProviderInstall = (data) => {
      if (isLive()) win.webContents.send(DESKTOP_EVENT_CHANNELS.LOCAL_PROVIDER_INSTALL, data);
    };
    pushRealtimeEventToRenderer = (data) => {
      if (!isLive()) return;
      try {
        assertTrustedIpcSender({ senderFrame: win.webContents.mainFrame }, win.webContents.mainFrame, host.trustedOrigins);
        win.webContents.send(DESKTOP_EVENT_CHANNELS.REALTIME_EVENT, data);
      } catch {
        // The window navigated to an untrusted origin or closed.
      }
    };
    pushSessionEventToRenderer = (data) => {
      if (isLive()) win.webContents.send(DESKTOP_EVENT_CHANNELS.SESSION_EVENT, data);
    };
    pushHostStatusToRenderer = (data) => {
      if (isLive()) win.webContents.send(DESKTOP_EVENT_CHANNELS.HOST_STATUS_CHANGED, data);
    };
    pushUpdateStateToRenderer = (state) => {
      if (isLive()) {
        win.webContents.send(STOCK_UPDATE_EVENT, stockUpdateState(state));
      }
    };
    requestCopyDebugLogInRenderer = () => {
      // Immediately copy the sanitized main-process log as a baseline even if renderer is busy,
      // and notify the active window so it can overwrite with the merged main + renderer log.
      try {
        electron.clipboard?.writeText(host.formatDebugLogText());
      } catch {
        // Best-effort clipboard copy if system clipboard is unavailable.
      }
      if (!isLive()) return;
      win.webContents.send(DESKTOP_EVENT_CHANNELS.COPY_DEBUG_LOG_REQUESTED, {
        source: "menu",
        requestedAt: new Date().toISOString(),
      });
    };

    let menuHasRuntimeLimit: boolean | null = null;
    refreshDesktopApplicationMenu = () => {
      const hasRuntimeLimit = embeddedHost?.getStatus().mode === "embedded";
      if (menuHasRuntimeLimit !== null && menuHasRuntimeLimit === hasRuntimeLimit) {
        return;
      }
      menuHasRuntimeLimit = hasRuntimeLimit;
      installDesktopApplicationMenu(electron.menu, {
        platform: resolvedPlatform,
        ...(hasRuntimeLimit
          ? {
              onConfigureHostRuntimeLimit: async () => {
                const status = embeddedHost?.getStatus();
                const readyForPolicy =
                  status?.mode === "embedded" &&
                  status.state === "running" &&
                  Boolean(embeddedHost?.getVerifiedOwnerSocketPath()) &&
                  Boolean(embeddedHost?.getOwnerAuthToken());
                if (!readyForPolicy) {
                  await requestSetupLocalHostInRenderer();
                  return;
                }
                if (!electron.dialog.showMessageBox) return;
                try {
                  await host.configureLocalHostRuntimeLimit();
                } catch (error) {
                  const code =
                    error && typeof error === "object" && "code" in error
                      ? (error as { readonly code?: unknown }).code
                      : null;
                  if (code === "local_host_unavailable") {
                    await requestSetupLocalHostInRenderer();
                    return;
                  }
                  await electron.dialog.showMessageBox({
                    type: "error",
                    title: "This Mac Runtime Limit",
                    message: error instanceof Error ? error.message : "Could not update the local host limit.",
                    buttons: ["OK"],
                  });
                }
              },
            }
          : {}),
        onCheckForUpdates: () => {
          revealWindow();
          void checkForUpdatesFromMenu().catch(() => {});
        },
        onCopyDebugLog: () => {
          requestCopyDebugLogInRenderer?.();
        },
      });
    };
    refreshDesktopApplicationMenu();

    installNavigationGuards(win.webContents, host.trustedOrigins, navOptions);
    function loadShell() {
      windowLoad = win.loadURL(appUrl).then(pushWindowChrome);
      // Recovery loads can be interrupted by another navigation with no caller awaiting them.
      void windowLoad.catch(() => {});
    }
    loadShell();
    return win;
  }

  return {
    host,
    stockBridge,
    downloads,
    async start(): Promise<{ host: DesktopHost }> {
      if (vaultV2Enabled) {
        await host.initializeVaultV2();
      }
      await host.initialize();

      createWindow();
      await windowLoad;
      host.startAutoUpdater();

      return { host };
    },
  };
}

export async function startDesktopApplication(
  options: DesktopApplicationOptions,
): Promise<{ host: DesktopHost }> {
  const main = createDesktopMain(options);
  return await main.start();
}
