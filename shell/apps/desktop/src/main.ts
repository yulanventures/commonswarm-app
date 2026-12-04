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
  type DesktopIpcChannel,
} from "./constants.ts";
import { DesktopHost, type DesktopHostOptions } from "./desktop-host.ts";
import type { IpcEventLike, IpcFrameLike } from "./ipc-guard.ts";
import {
  createHardenedWebPreferences,
  deriveHttpAppPathPrefix,
  handleQuarantinedDownload,
  installNavigationGuards,
  installSessionCspHeaders,
  type DownloadItemLike,
  type SessionHeadersReceiverLike,
  type WindowSecurityWebContentsLike,
} from "./window-security.ts";

export interface ElectronAppRuntimeLike {
  app: {
    setAppUserModelId?(id: string): void;
    setAsDefaultProtocolClient(scheme: string): boolean;
    requestSingleInstanceLock(): boolean;
    getPath(name: "userData"): string;
    quit(): void;
    on(event: "open-url", listener: (event: { preventDefault(): void }, url: string) => void): void;
    on(event: "second-instance", listener: (_event: unknown, argv: string[]) => void): void;
    on(event: "before-quit", listener: () => void): void;
  };
  ipcMain: {
    handle(channel: string, listener: (event: IpcEventLike, payload?: unknown) => Promise<unknown>): void;
  };
  shell: {
    openExternal(url: string): Promise<void>;
  };
  dialog: {
    showSaveDialog(options: { title: string; defaultPath: string; message: string }): Promise<{ canceled: boolean; filePath?: string }>;
  };
  safeStorage: DesktopHostOptions["safeStorage"];
  session: SessionHeadersReceiverLike & {
    clearStorageData(): Promise<void>;
    clearCache(): Promise<void>;
    on(event: "will-download", listener: (_event: unknown, item: DownloadItemLike) => void): void;
  };
  createBrowserWindow(options: {
    width: number;
    height: number;
    webPreferences: ReturnType<typeof createHardenedWebPreferences>;
  }): {
    webContents: WindowSecurityWebContentsLike & {
      readonly mainFrame: IpcFrameLike;
      send(channel: string, data: unknown): void;
    };
    loadURL(url: string): Promise<void>;
    focus(): void;
  };
}

export async function startDesktopApplication(options: {
  readonly electron: ElectronAppRuntimeLike;
  readonly config: DesktopHostOptions["config"];
  readonly configOptions?: DesktopHostOptions["configOptions"];
  readonly appUrl?: string;
  readonly preloadPath: string;
  readonly claimedHttpsCallbackUrl?: string | null;
}): Promise<{ host: DesktopHost }> {
  const { electron } = options;
  if (!electron.app.requestSingleInstanceLock()) {
    electron.app.quit();
    throw new Error("Another CommonSwarm Desktop instance is already running.");
  }

  electron.app.setAppUserModelId?.(DESKTOP_APP_ID);
  electron.app.setAsDefaultProtocolClient(DESKTOP_CUSTOM_SCHEME);

  const appUrl = options.appUrl ?? `${DESKTOP_APP_ORIGIN}/index.html`;
  const appOrigin = new URL(appUrl).protocol === "app:" ? DESKTOP_APP_ORIGIN : new URL(appUrl).origin;
  const navOptions = { appPathPrefix: deriveHttpAppPathPrefix(appUrl) };
  let mainFrame: IpcFrameLike | null = null;
  let pushStateToRenderer: ((data: unknown) => void) | null = null;
  let pushSessionEventToRenderer: ((data: unknown) => void) | null = null;

  const host = new DesktopHost({
    config: options.config,
    configOptions: options.configOptions,
    safeStorage: electron.safeStorage,
    dataDir: join(electron.app.getPath("userData"), "commonswarm-shell-v1"),
    trustedOrigins: [appOrigin],
    claimedHttpsCallbackUrl: options.claimedHttpsCallbackUrl,
    getMainFrame: () => mainFrame,
    openExternal: (url) => electron.shell.openExternal(url),
    clearCachePartition: async () => {
      await Promise.allSettled([
        electron.session.clearStorageData(),
        electron.session.clearCache(),
      ]);
    },
    onStateChanged: (snapshot) => {
      pushStateToRenderer?.(snapshot);
    },
    onSessionEvent: (event) => {
      pushSessionEventToRenderer?.(event);
    },
  });

  installSessionCspHeaders(electron.session, host.config, host.trustedOrigins, navOptions);
  electron.session.on("will-download", (_event, item) => {
    void handleQuarantinedDownload(item, (opts) => electron.dialog.showSaveDialog(opts));
  });

  for (const channel of Object.values(DESKTOP_IPC_CHANNELS) as DesktopIpcChannel[]) {
    electron.ipcMain.handle(channel, (event, payload) => host.handleIpc(channel, event, payload));
  }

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
    const deepLink = argv.find((arg) => arg.startsWith(`${DESKTOP_CUSTOM_SCHEME}://`));
    if (deepLink) handleDeepLink(deepLink);
  });

  electron.app.on("before-quit", () => {
    void host.destroy();
  });

  await host.initialize();

  const savedPrefs = host.prefs.read();
  const win = electron.createBrowserWindow({
    width: savedPrefs.windowBounds?.width ?? 1280,
    height: savedPrefs.windowBounds?.height ?? 840,
    webPreferences: createHardenedWebPreferences(options.preloadPath),
  });
  let lastActiveLoginId = host.getAuthStateSnapshot().activeAccount?.loginId ?? null;
  mainFrame = win.webContents.mainFrame;
  pushStateToRenderer = (data) => {
    win.webContents.send(DESKTOP_EVENT_CHANNELS.STATE_CHANGED, data);
    const nextLoginId =
      (data as { activeAccount?: { loginId?: string | null } | null } | null)?.activeAccount?.loginId ?? null;
    if (nextLoginId && nextLoginId !== lastActiveLoginId) {
      win.focus();
    }
    lastActiveLoginId = nextLoginId;
  };
  pushSessionEventToRenderer = (data) => win.webContents.send(DESKTOP_EVENT_CHANNELS.SESSION_EVENT, data);

  installNavigationGuards(win.webContents, host.trustedOrigins, navOptions);
  await win.loadURL(appUrl);

  return { host };
}
