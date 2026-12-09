import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { build } from "esbuild";
import { desktopOverlay } from "../apps/desktop/scripts/upstream-overlay.mjs";
import { launchElectronDesktop } from "../apps/desktop/src/electron-entry.ts";
import { gitBlobSha, loadMirrorManifest, localPathFor, verifyMirror } from "../scripts/upstream-mirror.mjs";
import { DESKTOP_APP_ORIGIN, DESKTOP_IPC_CHANNELS } from "../apps/desktop/src/constants.ts";
import { createDesktopMain, type ElectronAppRuntimeLike } from "../apps/desktop/src/main.ts";
import { exposeDesktopPreloadBridge, type CommonSwarmDesktopBridge } from "../apps/desktop/src/preload.ts";
import { ATTACHMENT_DOWNLOAD_CHANNEL } from "../apps/desktop/src/upstream-shims/download-channels.ts";
import type { DownloadItemLike } from "../apps/desktop/src/window-security.ts";
import { FILE_CONTENT_WARNING } from "../packages/contracts/src/index.ts";
import type { DesktopBridge } from "../packages/upstream-orchestration/src/generated/contracts/ipc.ts";
import { auditDesktopRuntimeFiles } from "../apps/desktop/scripts/runtime-imports.mjs";

test("Desktop bridges track the current shell and reject guests, subframes and foreign documents", async (t) => {
  const folder = realpathSync(mkdtempSync(join(tmpdir(), "cs-stock-desktop-")));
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
  const command = app.host.connection.command;
  app.host.connection.command = async () => {
    throw Object.assign(new Error("ENOENT: /var/tmp/fixture-private/attachment"), { code: "ENOENT" });
  };
  await assert.rejects(() => save({ sender: shell, senderFrame: frame }, payload), {
    code: "download_failed",
    message: "Could not prepare the attachment download.",
  });
  assert.equal(downloadedUrl, null);
  app.host.connection.command = command;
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

test("Desktop static audit detects upstream destinations in URL expressions", async (t) => {
  const file = "dist/electron-main.js";
  const host = ["relay", "t3", "codes"].join(".");
  const scheme = ["t3", "code://"].join("");
  for (const [name, expression] of [
    ["bare scheme", JSON.stringify(scheme)],
    ["concatenated literals", '"https://" + ' + JSON.stringify(host)],
    ["literal template substitution", '`https://${' + JSON.stringify(host) + '}/api`'],
    ["interpolated port", '`https://' + host + ':${port}/api`'],
    ["interpolated port on a Desktop-only host", '`https://cdn.' + ["gtx", "dev"].join(".") + ':${port}/api`'],
  ] as const) {
    await t.test(name, () => {
      const result = auditDesktopRuntimeFiles(new Set([file]), new Map([[file, `fetch(${expression});`]]));
      assert.ok(result.violations.some(line => line.includes("denied upstream service URL")));
    });
  }
});

test("Desktop overlay screens the raw source before it can rewrite a denied release URL", async (t) => {
  const folder = realpathSync(mkdtempSync(join(tmpdir(), "cs-desktop-overlay-")));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const manifest = loadMirrorManifest(join(import.meta.dirname, ".."));
  const upstreamPath = "apps/desktop/src/ipc/channels.ts";
  const upstreamUrl = "https://github.com/" + ["pingdotgg", ["t3", "code"].join(""), "releases"].join("/");
  const placeholderUrl = "https://github.com/yulanventures/REPLACE_ME/releases";
  const allowedUrl = "https://github.com/yulanventures/commonswarm-app/releases";
  const local = join(folder, localPathFor(manifest, upstreamPath));
  const contents = (url: string) => Buffer.from(`export const releaseUrl = ${JSON.stringify(url)};\n`);
  const clean = contents(placeholderUrl);
  const denied = contents(upstreamUrl);
  mkdirSync(dirname(local), { recursive: true });
  writeFileSync(local, clean);
  writeFileSync(join(folder, "UPSTREAM_PIN.json"), JSON.stringify(manifest));
  manifest.mirrored = { [upstreamPath]: gitBlobSha(clean) };
  manifest.shimmed = {};
  manifest.wrapped = {};
  manifest.moduleShims = {};
  manifest.brandRewrites = { [upstreamPath]: [{ from: "REPLACE_ME", to: "commonswarm-app" }] };
  writeFileSync(join(folder, "UPSTREAM_MIRROR.json"), JSON.stringify(manifest));

  const cleanOverlay = desktopOverlay(folder);
  const cleanOptions = { bundle: true, write: false, format: "esm" as const, logLevel: "silent" as const, plugins: [cleanOverlay] };
  const builtClean = (await build({ ...cleanOptions, entryPoints: [local] })).outputFiles[0]!.text;
  assert.match(builtClean, /commonswarm-app/);
  assert.doesNotMatch(builtClean, /REPLACE_ME/);

  // Now arm a brand rewrite that would hide the denied upstream URL if rewrites ran before source screening.
  // Both plugin initialization (verifyMirror) and esbuild onLoad must reject raw source before rewriting.
  writeFileSync(local, denied);
  manifest.mirrored = { [upstreamPath]: gitBlobSha(denied) };
  manifest.brandRewrites = { [upstreamPath]: [{ from: upstreamUrl, to: allowedUrl }] };
  writeFileSync(join(folder, "UPSTREAM_MIRROR.json"), JSON.stringify(manifest));
  assert.throws(() => desktopOverlay(folder), /denied upstream service URL/);
  await assert.rejects(build({ ...cleanOptions, entryPoints: [local] }), /denied upstream service URL/);

  const deniedImport = ["@clerk", "electron"].join("/");
  await assert.rejects(build({
    ...cleanOptions,
    stdin: { contents: `import ${JSON.stringify(deniedImport)};`, resolveDir: folder },
    external: [deniedImport],
  }), /Denied Desktop dependency/);

  writeFileSync(local, clean);
  manifest.mirrored = { [upstreamPath]: gitBlobSha(clean) };
  const bucketD = "apps/desktop/src/preview/Manager.ts";
  const forbidden = join(folder, localPathFor(manifest, bucketD));
  mkdirSync(dirname(forbidden), { recursive: true });
  writeFileSync(forbidden, clean);
  manifest.mirrored[bucketD] = gitBlobSha(clean);
  writeFileSync(join(folder, "UPSTREAM_MIRROR.json"), JSON.stringify(manifest));
  assert.ok(verifyMirror(folder).problems.includes(`denied file in mirror manifest: ${bucketD}`));
});

test("Desktop default-session requests and startup configuration share the static destination deny policy", async (t) => {
  const folder = realpathSync(mkdtempSync(join(tmpdir(), "cs-desktop-destinations-")));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const anon = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.fixture";
  const url = (...parts: string[]) => "https://" + parts.join(".");
  const denied = [
    url("relay", "t3", "codes"),
    url("api", "t3", "tools"),
    url("a", "clerk", "com"),
    url("a", "clerk", "accounts", "dev"),
    url("cdn", "gtx", "dev"),
    url("a", "posthog", "com") + "./events",
    "https://github.com/" + ["pingdotgg", ["t3", "code"].join(""), "releases"].join("/"),
    "https://api.github.com/" + ["repos", "pingdotgg", ["t3", "code"].join(""), "releases"].join("/"),
  ];
  for (const destination of denied) {
    const staticAudit = auditDesktopRuntimeFiles(new Set(["dist/electron-main.js"]), new Map([
      ["dist/electron-main.js", `fetch(${JSON.stringify(destination)});`],
    ]));
    assert.ok(staticAudit.violations.some((line) => line.includes("denied upstream service URL")), destination);
    await assert.rejects(launchElectronDesktop({
      env: { PUBLIC_SUPABASE_ANON_KEY: anon, CS_DESKTOP_RELAY_URL: destination },
      loadElectron: async () => { throw new Error("Reached Electron with a denied destination"); },
    }), /Desktop configuration points to an unavailable service/);
  }

  type RequestFilter = (input: { url: string; method: string }, reply: (decision: { cancel: boolean }) => void) => void;
  let filter: RequestFilter | undefined;
  await launchElectronDesktop({
    env: { PUBLIC_SUPABASE_ANON_KEY: anon, CS_DESKTOP_DISABLE_AUTO_UPDATE: "1" },
    disableEmbeddedHost: true,
    loadElectron: async () => ({
      app: {
        whenReady: async () => {},
        setAsDefaultProtocolClient: () => true,
        requestSingleInstanceLock: () => true,
        getPath: () => folder,
        on: () => {},
        quit: () => {},
      },
      BrowserWindow: class {
        webContents = { mainFrame: { url: DESKTOP_APP_ORIGIN }, on: () => {}, setWindowOpenHandler: () => {}, send: () => {} };
        loadURL = async () => {};
        focus = () => {};
      },
      ipcMain: { handle: () => {} },
      protocol: { registerSchemesAsPrivileged: () => {}, handle: () => {} },
      shell: { openExternal: async () => {} },
      dialog: {},
      safeStorage: { isEncryptionAvailable: () => true, encryptString: Buffer.from, decryptString: String },
      session: { defaultSession: {
        on: () => {},
        clearStorageData: async () => {},
        clearCache: async () => {},
        webRequest: {
          onBeforeRequest: (_options, listener) => { filter = listener; },
          onHeadersReceived: () => {},
        },
      } },
    }),
  });
  assert.ok(filter);
  for (const destination of denied) {
    let result;
    filter({ url: destination, method: "GET" }, (decision) => { result = decision; });
    assert.deepEqual(result, { cancel: true }, destination);
  }
  let result;
  filter({ url: "https://api.commonswarm.com", method: "GET" }, (decision) => { result = decision; });
  assert.deepEqual(result, { cancel: false });
});

test("Preload only invokes attachment saving during user activation", async (t) => {
  const original = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  t.after(() => {
    if (original) Object.defineProperty(globalThis, "navigator", original);
    else Reflect.deleteProperty(globalThis, "navigator");
  });
  const activation = { isActive: false };
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { userActivation: activation } });
  const calls: Array<[string, unknown]> = [];
  let bridge: CommonSwarmDesktopBridge | undefined;
  exposeDesktopPreloadBridge({
    contextBridge: { exposeInMainWorld: (name, api) => {
      if (name === "commonswarmDesktop") bridge = api as CommonSwarmDesktopBridge;
    } },
    ipcRenderer: {
      invoke: async (name, input) => { calls.push([name, input]); return true; },
      on: () => {},
      removeListener: () => {},
    },
  });
  const request = { fileId: "22222222-2222-4222-8222-222222222222", filename: "fixture.txt" };
  assert.equal(await bridge!.saveAttachment(request), false);
  assert.deepEqual(calls, []);
  activation.isActive = true;
  assert.equal(await bridge!.saveAttachment(request), true);
  assert.deepEqual(calls, [[ATTACHMENT_DOWNLOAD_CHANNEL, request]]);
});
