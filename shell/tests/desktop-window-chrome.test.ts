import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  DESKTOP_APP_ORIGIN,
} from "../apps/desktop/src/constants.ts";
import { startDesktopApplication, type ElectronAppRuntimeLike } from "../apps/desktop/src/main.ts";
import { STOCK_FULLSCREEN_EVENT } from "../apps/desktop/src/upstream-shims/stock-desktop.ts";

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

test("Desktop window uses stock fullscreen events, inset chrome and hardened preferences", async (t) => {
  const userDataDir = mkdtempSync(join(tmpdir(), "cs-desktop-chrome-main-"));
  t.after(() => rmSync(userDataDir, { recursive: true, force: true }));

  let capturedWinOpts: Record<string, unknown> | null = null;
  const winListeners = new Map<string, Array<() => void>>();
  const webListeners = new Map<string, Array<() => void>>();
  const buttonPositions: Array<{ readonly x: number; readonly y: number }> = [];
  const sentEvents: Array<{ channel: string; data: unknown }> = [];
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  let zoomFactor = 1;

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
      on: () => {},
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

  // 1. BrowserWindow options carry macOS hiddenInset + dark background + hardened webPreferences
  assert.ok(capturedWinOpts);
  assert.equal(capturedWinOpts.titleBarStyle, "hiddenInset");
  assert.deepEqual(capturedWinOpts.trafficLightPosition, { x: 16, y: 19 });
  assert.equal(capturedWinOpts.backgroundColor, "#000000");
  const webPrefs = capturedWinOpts.webPreferences as Record<string, unknown>;
  assert.equal(webPrefs.nodeIntegration, false);
  assert.equal(webPrefs.contextIsolation, true);
  assert.equal(webPrefs.sandbox, true);

  // 3. Zoom change while windowed re-centers traffic lights
  zoomFactor = 1.25;
  for (const fn of webListeners.get("zoom-changed") ?? []) fn();
  assert.deepEqual(buttonPositions, [{ x: 16, y: 26 }]);

  // 4. Entering fullscreen emits WINDOW_CHROME_CHANGED(isFullScreen: true) and suppresses button move on zoom
  for (const fn of winListeners.get("enter-full-screen") ?? []) fn();
  assert.ok(sentEvents.some((event) => event.channel === STOCK_FULLSCREEN_EVENT && event.data === true));

  zoomFactor = 1.5;
  for (const fn of webListeners.get("zoom-changed") ?? []) fn();
  assert.equal(buttonPositions.length, 1, "traffic lights must not reposition while fullscreen");

  // 5. Leaving fullscreen re-syncs traffic lights for current zoom and emits isFullScreen: false
  for (const fn of winListeners.get("leave-full-screen") ?? []) fn();
  assert.deepEqual(buttonPositions[buttonPositions.length - 1], { x: 16, y: 32 });
  assert.ok(sentEvents.some((event) => event.channel === STOCK_FULLSCREEN_EVENT && event.data === false));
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
