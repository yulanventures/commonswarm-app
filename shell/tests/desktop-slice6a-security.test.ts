import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { DESKTOP_APP_ORIGIN, DESKTOP_IPC_CHANNELS } from "../apps/desktop/src/constants.ts";
import { createDesktopMain, type ElectronAppRuntimeLike } from "../apps/desktop/src/main.ts";
import { exposeDesktopPreloadBridge } from "../apps/desktop/src/preload.ts";
import { ATTACHMENT_DOWNLOAD_CHANNEL } from "../apps/desktop/src/upstream-shims/download-channels.ts";
import type { DownloadItemLike } from "../apps/desktop/src/window-security.ts";
import { FILE_CONTENT_WARNING } from "../packages/contracts/src/index.ts";
import type { DesktopBridge } from "../packages/upstream-orchestration/src/generated/contracts/ipc.ts";
import { auditDesktopRuntimeFiles } from "../apps/desktop/scripts/runtime-imports.mjs";

test("Desktop bridges track the current shell and reject guests, subframes and foreign documents", async (t) => {
  const folder = mkdtempSync(join(tmpdir(), "cs-stock-desktop-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const handlers = new Map<string, Parameters<ElectronAppRuntimeLike["ipcMain"]["handle"]>[1]>();
  const downloadHandlers: Array<Parameters<ElectronAppRuntimeLike["session"]["on"]>[1]> = [];
  const listeners = new Map<string, (...args: unknown[]) => void>();
  let downloadedUrl: string | null = null;
  let focused = 0;
  const shell = {
    mainFrame: { url: DESKTOP_APP_ORIGIN + "/index.html" },
    on: (event: string, listener: (...args: unknown[]) => void) => { listeners.set(event, listener); },
    setWindowOpenHandler: () => {},
    send: () => {},
    downloadURL: (url: string) => { downloadedUrl = url; },
  };
  const app = createDesktopMain({
    electron: {
      app: {
        isPackaged: true,
        setAsDefaultProtocolClient: () => true,
        requestSingleInstanceLock: () => true,
        getPath: () => folder,
        quit: () => {},
        on: () => {},
      },
      platform: "darwin",
      ipcMain: { handle: (name, fn) => { handlers.set(name, fn); } },
      shell: { openExternal: async () => {} },
      dialog: {},
      safeStorage: {
        isEncryptionAvailable: () => true,
        encryptString: (value) => Buffer.from(value),
        decryptString: (value) => value.toString(),
      },
      session: {
        webRequest: { onHeadersReceived: () => {} },
        clearStorageData: async () => {},
        clearCache: async () => {},
        on: (_name, fn) => { downloadHandlers.push(fn); },
      },
      createBrowserWindow: () => ({
        webContents: shell,
        loadURL: async () => {},
        focus: () => { focused += 1; },
      }),
    },
    config: { apiUrl: "https://api.commonswarm.com", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.fixture" },
    preloadPath: "/fixture-preload.cjs",
    disableAutoUpdate: true,
  });
  await app.start();
  t.after(() => app.host.destroy());

  let sender: unknown = shell;
  let frame = shell.mainFrame;
  const exposed = new Map<string, unknown>();
  exposeDesktopPreloadBridge({
    contextBridge: { exposeInMainWorld: (key, bridge) => exposed.set(key, bridge) },
    ipcRenderer: {
      invoke: (name, ...args) => handlers.get(name)!({ sender, senderFrame: frame }, ...args),
      on: () => {},
      removeListener: () => {},
    },
  });
  const bridge = exposed.get("desktopBridge") as DesktopBridge;
  assert.ok(exposed.get("commonswarmDesktop"));
  assert.ok(exposed.get("commonswarmStock"));
  assert.equal(bridge.getAppBranding()?.displayName, "CommonSwarm");
  assert.equal(bridge.connectConfig, null);
  assert.equal(bridge.isCustomFrontend?.(), false);
  assert.equal(bridge.getRelayTelemetryEnabled(), false);
  assert.equal((await bridge.getUpdateState()).channel, "latest");

  const previous = shell.mainFrame;
  shell.mainFrame = { url: DESKTOP_APP_ORIGIN + "/reloaded" };
  await assert.rejects(() => bridge.revealWindow(), { code: "untrusted_frame" });
  frame = shell.mainFrame;
  sender = {};
  await assert.rejects(() => bridge.revealWindow(), { code: "untrusted_sender" });
  sender = shell;
  frame.url = "https://foreign.example";
  await assert.rejects(() => bridge.revealWindow(), { code: "untrusted_origin" });
  frame.url = previous.url;
  await assert.rejects(() => bridge.getLocalEnvironmentBearerToken(), /unavailable/);
  await assert.rejects(() => bridge.preview.registerWebview("guest", 1), /unavailable/);
  await assert.rejects(() => bridge.setUpdateChannel("nightly"), { code: "invalid_payload" });
  await bridge.revealWindow();
  assert.equal(focused, 1);

  const legacy = handlers.get(DESKTOP_IPC_CHANNELS.AUTH_GET_STATE)!;
  const forged = await legacy({ sender: {}, senderFrame: frame }) as { ok: boolean; error: { code: string } };
  assert.equal(forged.error.code, "untrusted_sender");
  assert.equal(forged.ok, false);

  const workspaceId = "11111111-1111-4111-8111-111111111111";
  const fileId = "22222222-2222-4222-8222-222222222222";
  let current = true;
  app.host.accounts.pinContext = () => ({
    loginId: "login", userId: "user", workspaceId, viewGeneration: 1, isCurrent: () => current,
  });
  app.host.connection.command = async (_context, request) => {
    assert.equal(request.workspaceId, workspaceId);
    assert.deepEqual(request.command, { kind: "file_download_url", file_id: fileId, version_n: 1 });
    return { download_path: null, content_b64: Buffer.from("file body").toString("base64") } as never;
  };
  const save = handlers.get(ATTACHMENT_DOWNLOAD_CHANNEL)!;
  const payload = { fileId, versionN: 1, filename: "../unsafe/CON.txt" };
  await assert.rejects(() => save({ sender: {}, senderFrame: frame }, payload), { code: "untrusted_sender" });
  await assert.rejects(() => save({ sender: shell, senderFrame: frame }, { ...payload, url: "https://foreign.example" }), { code: "unknown_field" });
  assert.equal(await save({ sender: shell, senderFrame: frame }, payload), true);
  assert.ok(downloadedUrl);
  const url = downloadedUrl! as string;
  const response = app.downloads.read(url, "GET");
  assert.equal(await response.text(), "file body");
  assert.equal(app.downloads.read(url, "GET").status, 404);

  assert.equal(downloadHandlers.length, 1);
  let stops = 0;
  const event = { preventDefault: () => { stops += 1; } };
  const options: unknown[] = [];
  const item: DownloadItemLike = {
    getFilename: () => "original.txt",
    getURLChain: () => [url],
    setSaveDialogOptions: (settings) => { options.push(settings); },
  };
  downloadHandlers[0]!(event, item, {});
  assert.equal(stops, 1);
  assert.deepEqual(options, []);
  downloadHandlers[0]!(event, item, shell);
  assert.deepEqual(options, [{
    title: "Save downloaded file", message: FILE_CONTENT_WARNING, defaultPath: join(folder, "_CON.txt"),
  }]);
  downloadHandlers[0]!(event, item, shell);
  assert.equal(stops, 2);

  assert.equal(await save({ sender: shell, senderFrame: frame }, payload), true);
  const stale = downloadedUrl! as string;
  current = false;
  listeners.get("did-start-navigation")?.({}, { isMainFrame: true, isSameDocument: false });
  assert.equal(app.downloads.read(stale, "GET").status, 404);
});

test("runtime audit rejects a bundled denied dependency and destination", () => {
  const file = "dist/electron-main.js";
  const deniedDependency = ["@clerk", "electron"].join("/");
  const deniedUrl = ["https://", "relay.", "t3", ".codes"].join("");
  const result = auditDesktopRuntimeFiles(new Set([file, `node_modules/${deniedDependency}/package.json`]), new Map([
    [file, `export { useAuth } from ${JSON.stringify(deniedDependency)}; fetch(${JSON.stringify(deniedUrl)});`],
  ]));
  assert.equal(result.ok, false);
  assert.ok(result.violations.some((line) => line.includes("forbidden_runtime_import")));
  assert.ok(result.violations.some((line) => line.includes("denied upstream service URL")));
});
