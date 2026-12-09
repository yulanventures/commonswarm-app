import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_EVENT_CHANNELS,
  DESKTOP_IPC_CHANNELS,
} from "../apps/desktop/src/constants.ts";
import { startDesktopApplication, type ElectronAppRuntimeLike } from "../apps/desktop/src/main.ts";
import { createDesktopPreloadApi } from "../apps/desktop/src/preload.ts";
import type { DownloadItemLike } from "../apps/desktop/src/window-security.ts";
import { FILE_CONTENT_WARNING } from "../packages/contracts/src/index.ts";
import {
  DESKTOP_MIN_WINDOW_HEIGHT,
  DESKTOP_MIN_WINDOW_WIDTH,
  DESKTOP_WINDOW_BG_DARK,
  DESKTOP_WINDOW_BG_LIGHT,
  buildDesktopWindowChromeOptions,
  createDesktopWindowChromeState,
  resolveDesktopTitleBarStyle,
  resolveTrafficLightPosition,
  resolveWindowBackgroundColor,
} from "../apps/desktop/src/window-chrome.ts";
import {
  MACOS_INSET_CHROME_ATTR,
  applyDesktopChromeAttributes,
  resolveDesktopChromeFromSnapshot,
  resolveInitialDesktopChrome,
} from "../apps/web/src/shell/desktop-chrome.ts";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const REPO_ROOT = resolve(SHELL_ROOT, "..");
const API_URL = "https://api.commonswarm.com";
const ANON_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.signature";

function createFakeSafeStorage() {
  return {
    isEncryptionAvailable: () => true,
    encryptString: (plain: string) => Buffer.from(`enc:${plain}`, "utf8"),
    decryptString: (buf: Buffer) => buf.toString("utf8").replace(/^enc:/, ""),
  };
}

test("window-chrome: macOS hiddenInset options, zoom-aware traffic-light centering, and non-macOS defaults", () => {
  assert.equal(resolveWindowBackgroundColor(true), DESKTOP_WINDOW_BG_DARK);
  assert.equal(resolveWindowBackgroundColor(false), DESKTOP_WINDOW_BG_LIGHT);
  assert.equal(resolveDesktopTitleBarStyle("darwin"), "hiddenInset");
  assert.equal(resolveDesktopTitleBarStyle("linux"), "default");
  assert.equal(resolveDesktopTitleBarStyle("win32"), "default");

  assert.deepEqual(resolveTrafficLightPosition(1), { x: 16, y: 21 });
  assert.deepEqual(resolveTrafficLightPosition(1.25), { x: 16, y: 28 });
  assert.deepEqual(resolveTrafficLightPosition(0.75), { x: 16, y: 14 });
  assert.deepEqual(resolveTrafficLightPosition(Number.NaN), { x: 16, y: 21 });
  assert.deepEqual(resolveTrafficLightPosition(0), { x: 16, y: 21 });

  const macDark = buildDesktopWindowChromeOptions({ platform: "darwin", shouldUseDarkColors: true });
  assert.deepEqual(macDark, {
    minWidth: DESKTOP_MIN_WINDOW_WIDTH,
    minHeight: DESKTOP_MIN_WINDOW_HEIGHT,
    backgroundColor: "#000000",
    titleBarStyle: "hiddenInset",
    trafficLightPosition: { x: 16, y: 21 },
  });

  const linuxDark = buildDesktopWindowChromeOptions({ platform: "linux", shouldUseDarkColors: true });
  assert.equal(linuxDark.backgroundColor, "#000000");
  assert.equal("titleBarStyle" in linuxDark, false);
  assert.equal("trafficLightPosition" in linuxDark, false);

  assert.deepEqual(createDesktopWindowChromeState({ platform: "darwin", isFullScreen: true }), {
    platform: "darwin",
    titleBarStyle: "hiddenInset",
    isFullScreen: true,
  });
});

test("main.ts + DesktopHost: passes hiddenInset chrome, preserves hardened webPreferences, gates WINDOW_GET_CHROME, and tracks fullscreen + zoom", async (t) => {
  const userDataDir = mkdtempSync(join(tmpdir(), "cs-desktop-chrome-main-"));
  t.after(() => rmSync(userDataDir, { recursive: true, force: true }));

  let capturedWinOpts: Record<string, unknown> | null = null;
  const winListeners = new Map<string, Array<() => void>>();
  const webListeners = new Map<string, Array<() => void>>();
  const buttonPositions: Array<{ readonly x: number; readonly y: number }> = [];
  const sentEvents: Array<{ channel: string; data: unknown }> = [];
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  let zoomFactor = 1;
  const sessionListeners = new Map<string, (event: unknown, item: DownloadItemLike) => void>();

  const electron: ElectronAppRuntimeLike = {
    app: {
      getName: () => "CommonSwarm",
      setAsDefaultProtocolClient: () => true,
      requestSingleInstanceLock: () => true,
      getPath: () => userDataDir,
      getVersion: () => "0.3.13",
      isPackaged: true,
      quit: () => {},
      on: () => {},
    },
    platform: "darwin",
    arch: "arm64",
    ipcMain: { handle: () => {} },
    shell: { openExternal: async () => {} },
    dialog: {},
    safeStorage: createFakeSafeStorage(),
    session: {
      webRequest: { onHeadersReceived: () => {} },
      clearStorageData: async () => {},
      clearCache: async () => {},
      on: (event, listener) => {
        sessionListeners.set(event, listener);
      },
    },
    createBrowserWindow: (opts) => {
      capturedWinOpts = opts as unknown as Record<string, unknown>;
      return {
        webContents: {
          mainFrame,
          on: (event: string, listener: (...args: any[]) => void) => {
            const list = webListeners.get(event) ?? [];
            list.push(() => listener());
            webListeners.set(event, list);
          },
          setWindowOpenHandler: () => {},
          send: (channel, data) => {
            sentEvents.push({ channel, data });
          },
          getZoomFactor: () => zoomFactor,
        },
        loadURL: async () => {},
        show: () => {},
        focus: () => {},
        isDestroyed: () => false,
        isFullScreen: () => false,
        setWindowButtonPosition: (pos) => {
          buttonPositions.push(pos);
        },
        on: (event, listener) => {
          const list = winListeners.get(event) ?? [];
          list.push(listener);
          winListeners.set(event, list);
        },
      };
    },
  };

  const { host } = await startDesktopApplication({
    electron,
    config: { apiUrl: API_URL, anonKey: ANON_KEY, mcpOrigin: "https://mcp.commonswarm.com" },
    preloadPath: "/tmp/preload-entry.cjs",
    disableAutoUpdate: true,
  });
  t.after(() => host.destroy());

  // The `will-download` listener sets the save options before it returns, so Electron shows
  // its one save dialog and no second one.
  const saveOptions: Array<{ title: string; message: string }> = [];
  const listened: unknown = sessionListeners.get("will-download")!(
    {},
    { setSaveDialogOptions: (options) => void saveOptions.push(options) },
  );
  assert.equal(listened, undefined);
  assert.deepEqual(saveOptions, [{ title: "Save downloaded file", message: FILE_CONTENT_WARNING }]);

  // 1. BrowserWindow options carry macOS hiddenInset + dark background + hardened webPreferences
  assert.ok(capturedWinOpts);
  assert.equal(capturedWinOpts.titleBarStyle, "hiddenInset");
  assert.deepEqual(capturedWinOpts.trafficLightPosition, { x: 16, y: 21 });
  assert.equal(capturedWinOpts.backgroundColor, "#000000");
  const webPrefs = capturedWinOpts.webPreferences as Record<string, unknown>;
  assert.equal(webPrefs.nodeIntegration, false);
  assert.equal(webPrefs.contextIsolation, true);
  assert.equal(webPrefs.sandbox, true);

  // 2. WINDOW_GET_CHROME IPC enforces trusted sender and strict empty payload
  const initialChrome = await host.handleIpc(DESKTOP_IPC_CHANNELS.WINDOW_GET_CHROME, { senderFrame: mainFrame });
  assert.equal(initialChrome.ok, true);
  assert.deepEqual(initialChrome.data, {
    platform: "darwin",
    titleBarStyle: "hiddenInset",
    isFullScreen: false,
  });

  const rejectedExtraPayload = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.WINDOW_GET_CHROME,
    { senderFrame: mainFrame },
    { unexpected: true },
  );
  assert.equal(rejectedExtraPayload.ok, false);

  const rejectedUntrusted = await host.handleIpc(DESKTOP_IPC_CHANNELS.WINDOW_GET_CHROME, {
    senderFrame: { url: "https://evil.example/" },
  });
  assert.equal(rejectedUntrusted.ok, false);

  // 3. Zoom change while windowed re-centers traffic lights
  zoomFactor = 1.25;
  for (const fn of webListeners.get("zoom-changed") ?? []) fn();
  assert.deepEqual(buttonPositions, [{ x: 16, y: 28 }]);

  // 4. Entering fullscreen emits WINDOW_CHROME_CHANGED(isFullScreen: true) and suppresses button move on zoom
  for (const fn of winListeners.get("enter-full-screen") ?? []) fn();
  const fsChrome = await host.handleIpc(DESKTOP_IPC_CHANNELS.WINDOW_GET_CHROME, { senderFrame: mainFrame });
  assert.equal(fsChrome.ok, true);
  assert.deepEqual(fsChrome.data, {
    platform: "darwin",
    titleBarStyle: "hiddenInset",
    isFullScreen: true,
  });
  assert.ok(
    sentEvents.some(
      (evt) =>
        evt.channel === DESKTOP_EVENT_CHANNELS.WINDOW_CHROME_CHANGED &&
        (evt.data as { isFullScreen?: boolean }).isFullScreen === true,
    ),
  );

  zoomFactor = 1.5;
  for (const fn of webListeners.get("zoom-changed") ?? []) fn();
  assert.equal(buttonPositions.length, 1, "traffic lights must not reposition while fullscreen");

  // 5. Leaving fullscreen re-syncs traffic lights for current zoom and emits isFullScreen: false
  for (const fn of winListeners.get("leave-full-screen") ?? []) fn();
  assert.deepEqual(buttonPositions[buttonPositions.length - 1], { x: 16, y: 35 });
  assert.ok(
    sentEvents.some(
      (evt) =>
        evt.channel === DESKTOP_EVENT_CHANNELS.WINDOW_CHROME_CHANGED &&
        (evt.data as { isFullScreen?: boolean }).isFullScreen === false,
    ),
  );
});

test("preload lockstep + renderer desktop-chrome helper preserve zero web regression", () => {
  const req = createRequire(import.meta.url);
  const cjsPreload = req(join(SHELL_ROOT, "apps/desktop/src/preload-entry.cjs")) as {
    buildBridge: (ipc: unknown) => Record<string, unknown>;
  };
  const fakeIpc = {
    invoke: async () => ({ ok: true }),
    on: () => {},
    removeListener: () => {},
  };
  const tsApiKeys = Object.keys(createDesktopPreloadApi(fakeIpc)).sort();
  const cjsApiKeys = Object.keys(cjsPreload.buildBridge(fakeIpc)).sort();
  assert.deepEqual(cjsApiKeys, tsApiKeys);
  assert.ok(tsApiKeys.includes("getWindowChrome"));
  assert.ok(tsApiKeys.includes("onWindowChromeChanged"));

  // Web browser (no bridge, no attribute) -> inactive and attributes removed
  assert.deepEqual(resolveInitialDesktopChrome({ win: {}, nav: { platform: "MacIntel" }, doc: null }), {
    active: false,
    isFullScreen: false,
  });
  const attrs = new Map<string, string>();
  const mockRoot = {
    setAttribute: (k: string, v: string) => {
      attrs.set(k, v);
    },
    removeAttribute: (k: string) => {
      attrs.delete(k);
    },
  };
  applyDesktopChromeAttributes({ active: true, isFullScreen: false }, mockRoot);
  assert.equal(attrs.get("data-desktop-chrome"), MACOS_INSET_CHROME_ATTR);
  assert.equal(attrs.get("data-desktop-fullscreen"), "false");

  applyDesktopChromeAttributes({ active: true, isFullScreen: true }, mockRoot);
  assert.equal(attrs.get("data-desktop-fullscreen"), "true");

  applyDesktopChromeAttributes({ active: false, isFullScreen: false }, mockRoot);
  assert.equal(attrs.has("data-desktop-chrome"), false);
  assert.equal(attrs.has("data-desktop-fullscreen"), false);

  // macOS Desktop bridge activates synchronously; Linux/Windows stay inactive
  assert.deepEqual(
    resolveInitialDesktopChrome({
      win: { commonswarmDesktop: { getWindowChrome: async () => ({ ok: true }) } },
      nav: { platform: "MacIntel" },
      doc: null,
    }),
    { active: true, isFullScreen: false },
  );
  assert.deepEqual(
    resolveDesktopChromeFromSnapshot({ platform: "linux", titleBarStyle: "default", isFullScreen: false }),
    { active: false, isFullScreen: false },
  );
});

test("canonical Mac app icon (.icns), synced web/site icons, and scoped macOS chrome CSS match published homepage brand", () => {
  const icnsPath = join(SHELL_ROOT, "apps/desktop/packaging/icon.icns");
  const icnsBytes = readFileSync(icnsPath);
  assert.equal(icnsBytes.subarray(0, 4).toString("ascii"), "icns");
  assert.ok(statSync(icnsPath).size > 10_000, "icon.icns should contain multi-resolution iconset images");

  const canonicalPath = "M22.6 8.15a9.7 9.7 0 1 0 0 15.7";
  const sitePublicDir = join(REPO_ROOT, "site/public");
  const iconRelPaths = [
    "shell/apps/web/public/favicon.svg",
    // The public OSS desktop mirror intentionally omits site/.
    ...(existsSync(sitePublicDir)
      ? [
          "site/public/favicon.svg",
          "site/public/brand/app-icon.svg",
          "site/public/brand/mark.svg",
        ]
      : []),
  ];
  for (const relPath of iconRelPaths) {
    const svg = readFileSync(join(REPO_ROOT, relPath), "utf8");
    assert.ok(svg.includes(canonicalPath), `${relPath} must use canonical junction-C path`);
    assert.match(svg, /#d6f25c/i, `${relPath} must use Alloy lime #d6f25c`);
    assert.match(svg, /#fafafa/i, `${relPath} must use #fafafa white stroke`);
    assert.doesNotMatch(svg, /#E45B36|#F8F7F3|#2C2C42/i, `${relPath} must not contain stale pre-Alloy icon colors`);
  }

  const themeCss = readFileSync(join(SHELL_ROOT, "apps/web/src/styles/theme.css"), "utf8");
  assert.match(themeCss, /:root\[data-desktop-chrome="macos-inset"\]/);
  assert.match(themeCss, /:root\[data-desktop-chrome="macos-inset"\]\[data-theme="light"\]/);
  assert.match(themeCss, /:root\[data-desktop-chrome="macos-inset"\]\[data-desktop-fullscreen="true"\]/);
  assert.match(themeCss, /-webkit-app-region:\s*drag/);
  assert.match(themeCss, /-webkit-app-region:\s*no-drag/);
});
