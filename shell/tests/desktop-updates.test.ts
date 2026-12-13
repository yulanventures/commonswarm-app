import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import {
  CANCEL_UPDATE_WAIT,
  DESKTOP_APP_ORIGIN,
  DESKTOP_IPC_CHANNELS,
  DESKTOP_EVENT_CHANNELS,
} from "../apps/desktop/src/constants.ts";
import {
  buildDesktopApplicationMenuTemplate,
  type DesktopMenuItemTemplate,
} from "../apps/desktop/src/upstream-shims/window/DesktopApplicationMenu.ts";
import * as channel from "../apps/desktop/upstream/src/ipc/channels.ts";
import { DesktopHostDrain } from "../apps/desktop/src/host-drain.ts";
import type { EmbeddedHostSupervisor } from "../apps/desktop/src/embedded-host.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import {
  DESKTOP_DOWNLOAD_PAGE_URL,
  DESKTOP_GITHUB_RELEASES_API_URL,
  DESKTOP_GITHUB_RELEASES_WEB_URL,
  DESKTOP_SIGNING_REQUIRED_MESSAGE,
  DESKTOP_UPDATE_INSTALL_RECORD_FILE,
  DesktopAutoUpdaterController,
  checkDesktopUpdates,
  compareSemver,
  expectedMacDmgAssetName,
  expectedMacZipAssetName,
  isAllowedDesktopDownloadRedirectUrl,
  isAllowedDesktopSha256SumsUrl,
  isAllowedDesktopUpdateUrl,
  isAllowedDesktopZipUrl,
  isCodeSignatureUpdateError,
  parseAssetSha256Digest,
  parseCodesignOutput,
  parseDesktopReleaseTag,
  parseSha256SumsText,
  readBundledEngineSummary,
  resolveEffectiveTargetArch,
  resolveMacAppBundlePath,
  type ElectronAutoUpdaterPort,
  type DesktopUpdateState,
} from "../apps/desktop/src/desktop-updates.ts";
import { createDesktopMain, startDesktopApplication, type ElectronAppRuntimeLike } from "../apps/desktop/src/main.ts";
import type { IpcFrameLike } from "../apps/desktop/src/ipc-guard.ts";
import type { ElectronSafeStoragePort } from "../apps/desktop/src/credential-vault.ts";
function fakeJwt(payload: Record<string, unknown>): string {
  const h = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${h}.${p}.sig`;
}

const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });
const API_URL = "https://api.commonswarm.com";

function createFakeSafeStorage(): ElectronSafeStoragePort {
  return {
    isEncryptionAvailable: () => true,
    getSelectedStorageBackend: () => "gnome_libsecret",
    encryptString: (plainText: string) => Buffer.from(plainText, "utf8"),
    decryptString: (encrypted: Buffer) => encrypted.toString("utf8"),
  };
}

function makeJsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

test("desktop-updates: semver parsing, desktop-v* tag filtering, and architecture asset naming", () => {
  assert.equal(parseDesktopReleaseTag("desktop-v0.3.5"), "0.3.5");
  assert.equal(parseDesktopReleaseTag("desktop-v1.12.0"), "1.12.0");
  assert.equal(parseDesktopReleaseTag("v0.1.112"), null);
  assert.equal(parseDesktopReleaseTag("desktop-v0.3.6-rc.1"), null);
  assert.equal(parseDesktopReleaseTag("desktop-v01.2.3"), null);
  assert.equal(parseDesktopReleaseTag(""), null);

  assert.equal(compareSemver("0.3.5", "0.3.6"), -1);
  assert.equal(compareSemver("0.3.5", "0.3.5"), 0);
  assert.equal(compareSemver("0.3.10", "0.3.9"), 1);
  assert.equal(compareSemver("0.4.0", "0.3.99"), 1);
  assert.equal(compareSemver("1.0.0", "0.9.9"), 1);
  assert.equal(compareSemver("bad", "0.3.5"), null);

  assert.equal(expectedMacDmgAssetName("0.3.6", "arm64"), "CommonSwarm-0.3.6-arm64.dmg");
  assert.equal(expectedMacDmgAssetName("0.3.6", "x64"), "CommonSwarm-0.3.6.dmg");
  assert.equal(expectedMacDmgAssetName("0.3.6", "ia32"), null);
});

test("desktop-updates: fails closed on non-release URLs", () => {
  const allowed = [
    "https://commonswarm.com/download",
    "https://github.com/yulanventures/commonswarm-app/releases",
    "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.5",
    "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.6-arm64.dmg",
    "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.6.dmg",
  ];
  for (const url of allowed) {
    assert.equal(isAllowedDesktopUpdateUrl(url), true, `main should allow ${url}`);
  }

  const forbidden = [
    "",
    " https://commonswarm.com/download",
    "https://commonswarm.com/download ",
    "http://commonswarm.com/download",
    "https://commonswarm.com/download?next=https://evil.example",
    "https://commonswarm.com/download#frag",
    "https://commonswarm.com/other",
    "https://user:pass@commonswarm.com/download",
    "https://commonswarm.com:8443/download",
    "https://evil.example/CommonSwarm-0.3.6-arm64.dmg",
    "https://github.com/other/commonswarm-app/releases/tag/desktop-v0.3.6",
    "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.5-arm64.dmg",
    "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/payload.pkg",
    "https://github.com/yulanventures/commonswarm-app/releases/tag/v0.1.112",
    "https://github.com/yulanventures/commonswarm-app/releases/tag/../other",
    "https://github.com/yulanventures/commonswarm-app/releases/tag/%2e%2e/other",
    "javascript:alert(1)",
    "file:///Applications/CommonSwarm.app",
    "commonswarm://auth/callback",
  ];
  for (const url of forbidden) {
    assert.equal(isAllowedDesktopUpdateUrl(url), false, `main must reject ${url}`);
  }
});

test("checkDesktopUpdates: queries pinned GitHub API with zero secrets, ignores CLI/draft/prerelease tags, and matches arch DMG", async () => {
  const seenRequests: Array<{ url: string; init: RequestInit | undefined }> = [];
  const sampleReleases = [
    {
      tag_name: "v0.1.115",
      draft: false,
      prerelease: false,
      html_url: "https://github.com/yulanventures/commonswarm-app/releases/tag/v0.1.115",
      assets: [],
    },
    {
      tag_name: "desktop-v0.9.0",
      draft: true,
      prerelease: false,
      html_url: "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.9.0",
      assets: [],
    },
    {
      tag_name: "desktop-v0.8.0",
      draft: false,
      prerelease: true,
      html_url: "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.8.0",
      assets: [],
    },
    {
      tag_name: "desktop-v0.3.5",
      draft: false,
      prerelease: false,
      html_url: "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.5",
      assets: [],
    },
    {
      tag_name: "desktop-v0.3.6",
      draft: false,
      prerelease: false,
      html_url: "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.6",
      assets: [
        {
          name: "CommonSwarm-0.3.6-arm64.dmg",
          browser_download_url:
            "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.6-arm64.dmg",
        },
        {
          name: "CommonSwarm-0.3.6.dmg",
          browser_download_url:
            "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.6.dmg",
        },
      ],
    },
  ];

  const fakeFetch: typeof fetch = async (input, init) => {
    seenRequests.push({ url: String(input), init });
    return makeJsonResponse(sampleReleases);
  };

  const armResult = await checkDesktopUpdates({
    currentVersion: "0.3.5",
    arch: "arm64",
    fetchFn: fakeFetch,
  });
  assert.equal(seenRequests.length, 1);
  assert.equal(seenRequests[0]!.url, DESKTOP_GITHUB_RELEASES_API_URL);
  assert.equal(seenRequests[0]!.init?.redirect, "error");
  assert.equal(seenRequests[0]!.init?.credentials, "omit");
  const reqHeaders = new Headers(seenRequests[0]!.init?.headers);
  assert.equal(reqHeaders.get("authorization"), null);
  assert.equal(reqHeaders.get("cookie"), null);
  assert.equal(reqHeaders.get("accept"), "application/vnd.github+json");

  assert.equal(armResult.status, "update_available");
  assert.equal(armResult.currentVersion, "0.3.5");
  assert.equal(armResult.latestVersion, "0.3.6");
  assert.equal(armResult.releaseTag, "desktop-v0.3.6");
  assert.equal(armResult.assetName, "CommonSwarm-0.3.6-arm64.dmg");
  assert.equal(
    armResult.downloadUrl,
    "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.6-arm64.dmg",
  );

  const x64Result = await checkDesktopUpdates({
    currentVersion: "0.3.5",
    arch: "x64",
    fetchFn: fakeFetch,
  });
  assert.equal(x64Result.status, "update_available");
  assert.equal(x64Result.assetName, "CommonSwarm-0.3.6.dmg");
  assert.equal(
    x64Result.downloadUrl,
    "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.6.dmg",
  );

  const upToDate = await checkDesktopUpdates({
    currentVersion: "0.3.6",
    arch: "arm64",
    fetchFn: fakeFetch,
  });
  assert.equal(upToDate.status, "up_to_date");
  assert.equal(upToDate.latestVersion, "0.3.6");
});

test("checkDesktopUpdates: fails closed on spoofed asset URLs, oversized responses, and rate limits", async () => {
  // Spoofed asset URL & spoofed html_url must NEVER pass through
  const spoofedRes = await checkDesktopUpdates({
    currentVersion: "0.3.5",
    arch: "arm64",
    fetchFn: async () =>
      makeJsonResponse([
        {
          tag_name: "desktop-v0.3.6",
          draft: false,
          prerelease: false,
          html_url: "https://evil.example/fake-release",
          assets: [
            {
              name: "CommonSwarm-0.3.6-arm64.dmg",
              browser_download_url: "https://evil.example/CommonSwarm-0.3.6-arm64.dmg",
            },
          ],
        },
      ]),
  });
  assert.equal(spoofedRes.status, "update_available");
  assert.equal(spoofedRes.assetName, null);
  assert.equal(
    spoofedRes.releaseUrl,
    "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.6",
  );
  assert.equal(
    spoofedRes.downloadUrl,
    "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.6",
  );
  assert.equal(isAllowedDesktopUpdateUrl(spoofedRes.downloadUrl), true);

  // Oversized response body fails closed
  const bigBody = "a".repeat(4096);
  const oversizedRes = await checkDesktopUpdates({
    currentVersion: "0.3.5",
    arch: "arm64",
    maxResponseBytes: 512,
    fetchFn: async () => new Response(bigBody, { status: 200 }),
  });
  assert.equal(oversizedRes.status, "error");
  assert.equal(oversizedRes.downloadUrl, DESKTOP_DOWNLOAD_PAGE_URL);
  assert.equal(oversizedRes.releaseUrl, DESKTOP_GITHUB_RELEASES_WEB_URL);

  // Rate limit returns calm sanitized error
  const rateLimited = await checkDesktopUpdates({
    currentVersion: "0.3.5",
    arch: "arm64",
    fetchFn: async () => new Response("rate limit", { status: 403 }),
  });
  assert.equal(rateLimited.status, "error");
  assert.match(rateLimited.errorMessage ?? "", /rate limited/i);
});

test("readBundledEngineSummary: reads valid manifest and refuses symlinks", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "cs-engine-summary-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const validCommit = "31d0c2fb51335ffd52a1d36fb2c1c6f3e4d404ea";
  const validSha = "a".repeat(64);
  writeFileSync(
    join(dir, "engine-artifact-manifest.json"),
    JSON.stringify({
      schemaVersion: 1,
      pinnedCommit: validCommit,
      artifactSha256: validSha,
    }),
    "utf8",
  );
  const summary = readBundledEngineSummary(dir);
  assert.deepEqual(summary, { pinnedCommit: validCommit, artifactSha256: validSha });

  // Symlink manifest must be refused (O_NOFOLLOW)
  const symDir = mkdtempSync(join(tmpdir(), "cs-engine-summary-sym-"));
  t.after(() => rmSync(symDir, { recursive: true, force: true }));
  symlinkSync(join(dir, "engine-artifact-manifest.json"), join(symDir, "engine-artifact-manifest.json"));
  assert.equal(readBundledEngineSummary(symDir), null);

  // Symlinked engine directory itself must be refused
  const symParent = mkdtempSync(join(tmpdir(), "cs-engine-summary-parent-"));
  t.after(() => rmSync(symParent, { recursive: true, force: true }));
  const linkedEngineDir = join(symParent, "engine-link");
  symlinkSync(dir, linkedEngineDir);
  assert.equal(readBundledEngineSummary(linkedEngineDir), null);
});

test("Desktop host info reports the verified engine and release checks coalesce", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-desktop-updates-ipc-"));
  const engineDir = mkdtempSync(join(tmpdir(), "cs-desktop-updates-engine-"));
  t.after(() => {
    rmSync(dataDir, { recursive: true, force: true });
    rmSync(engineDir, { recursive: true, force: true });
  });

  const commit = "31d0c2fb51335ffd52a1d36fb2c1c6f3e4d404ea";
  writeFileSync(
    join(engineDir, "engine-artifact-manifest.json"),
    JSON.stringify({ schemaVersion: 1, pinnedCommit: commit, artifactSha256: "b".repeat(64) }),
    "utf8",
  );

  const mainFrame: IpcFrameLike = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const untrustedFrame: IpcFrameLike = { url: "https://evil.example/index.html" };
  const openedExternal: string[] = [];
  let fetchCount = 0;

  const host = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY, mcpOrigin: "https://mcp.commonswarm.com" },
    safeStorage: createFakeSafeStorage(),
    dataDir,
    appVersion: "0.3.5",
    platform: "darwin",
    arch: "arm64",
    engineDir,
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      openedExternal.push(url);
    },
    updateFetchFn: async () => {
      fetchCount += 1;
      await new Promise((r) => setTimeout(r, 25));
      return makeJsonResponse([
        {
          tag_name: "desktop-v0.3.6",
          draft: false,
          prerelease: false,
          html_url: "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.6",
          assets: [
            {
              name: "CommonSwarm-0.3.6-arm64.dmg",
              browser_download_url:
                "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.6-arm64.dmg",
            },
          ],
        },
      ]);
    },
  });
  t.after(() => host.destroy());

  // App info remains restricted to the shell frame.
  const forged = await host.handleIpc(DESKTOP_IPC_CHANNELS.APP_GET_INFO, { senderFrame: untrustedFrame });
  assert.equal(forged.ok, false);
  assert.equal(forged.error.code, "untrusted_frame");

  // APP_GET_INFO returns version + bundled engine commit
  const infoRes = await host.handleIpc(DESKTOP_IPC_CHANNELS.APP_GET_INFO, { senderFrame: mainFrame });
  assert.equal(infoRes.ok, true);
  assert.equal((infoRes.data as { appVersion: string }).appVersion, "0.3.5");
  assert.equal((infoRes.data as { engineBundled: boolean }).engineBundled, true);
  assert.equal((infoRes.data as { engineCommit: string }).engineCommit, commit);
  assert.equal((infoRes.data as { arch: string }).arch, "arm64");

  const [first, second] = await Promise.all([host.checkForUpdates(), host.checkForUpdates()]);
  assert.equal(fetchCount, 1);
  assert.equal(first.status, "update_available");
  assert.deepEqual(first, second);

  const fallback = await host.downloadUpdate();
  assert.equal(fallback.completed, false);
  assert.deepEqual(openedExternal, [
    "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.6-arm64.dmg",
  ]);
});

test("macOS and Linux application menus include Check for Updates…", () => {
  const darwinTemplate = buildDesktopApplicationMenuTemplate({
    platform: "darwin",
    onCheckForUpdates: () => {},
  });
  const appSubmenu = darwinTemplate[0]?.submenu ?? [];
  assert.equal(darwinTemplate[0]?.label, "CommonSwarm");
  assert.ok(appSubmenu.some((item) => item.label === "Check for Updates…"));
  assert.ok(darwinTemplate.some((item) => item.role === "editMenu"));
  assert.ok(darwinTemplate.some((item) => item.role === "viewMenu"));
  assert.ok(darwinTemplate.some((item) => item.role === "windowMenu"));

  const linuxTemplate = buildDesktopApplicationMenuTemplate({
    platform: "linux",
    onCheckForUpdates: () => {},
  });
  const helpSubmenu = linuxTemplate.find((item) => item.role === "help")?.submenu ?? [];
  assert.ok(helpSubmenu.some((item) => item.label === "Check for Updates…"));
});

test("the update menu honors Download after a poll confirms the displayed version", async (t) => {
  const userDataDir = mkdtempSync(join(tmpdir(), "cs-desktop-menu-main-"));
  t.after(() => rmSync(userDataDir, { recursive: true, force: true }));

  let installedTemplate: readonly DesktopMenuItemTemplate[] = [];
  const sentEvents: Array<{ channel: string; data: unknown }> = [];
  let focusCalls = 0;
  let showCalls = 0;
  const opened: string[] = [];
  let releaseVersion = "0.3.6";

  const electron: ElectronAppRuntimeLike = {
    app: {
      getName: () => "CommonSwarm",
      setAsDefaultProtocolClient: () => true,
      requestSingleInstanceLock: () => true,
      getPath: () => userDataDir,
      getVersion: () => "0.3.5",
      quit: () => {},
      on: () => {},
    },
    menu: {
      buildFromTemplate: (tpl) => {
        installedTemplate = tpl;
        return tpl;
      },
      setApplicationMenu: () => {},
    },
    platform: "darwin",
    arch: "arm64",
    ipcMain: { handle: () => {} },
    shell: { openExternal: async url => { opened.push(url); } },
    dialog: {},
    safeStorage: createFakeSafeStorage(),
    session: {
      webRequest: { onHeadersReceived: () => {} },
      clearStorageData: async () => {},
      clearCache: async () => {},
      on: () => {},
    },
    createBrowserWindow: () => ({
      webContents: {
        mainFrame: { url: `${DESKTOP_APP_ORIGIN}/index.html` },
        on: () => {},
        setWindowOpenHandler: () => {},
        send: (channel, data) => {
          sentEvents.push({ channel, data });
        },
      },
      loadURL: async () => {},
      show: () => {
        showCalls += 1;
      },
      focus: () => {
        focusCalls += 1;
      },
    }),
  };

  const { host } = await startDesktopApplication({
    electron,
    config: { apiUrl: API_URL, anonKey: ANON_KEY, mcpOrigin: "https://mcp.commonswarm.com" },
    preloadPath: "/tmp/preload-entry.cjs",
    updateFetchFn: async () => makeJsonResponse([{ tag_name: `desktop-v${releaseVersion}`, assets: [] }]),
  });
  t.after(() => host.destroy());

  const checkItem = installedTemplate[0]?.submenu?.find((item) => item.label === "Check for Updates…");
  assert.ok(checkItem?.click, "Check for Updates… menu item must be clickable");
  for (const polledVersion of ["0.3.6", "0.3.7"]) {
    let prompt: string | undefined;
    electron.dialog.showMessageBox = async ({ message }) => {
      prompt = message;
      releaseVersion = polledVersion;
      await host.checkForUpdates();
      return { response: 1 };
    };
    opened.length = 0;
    checkItem.click();
    await new Promise<void>(resolve => setImmediate(resolve));
    assert.equal(prompt, "CommonSwarm 0.3.6 is available.");
    assert.equal(host.getUpdateState().availableVersion, polledVersion);
    assert.deepEqual(opened, polledVersion === "0.3.6"
      ? ["https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.6"]
      : []);
  }

  assert.equal(showCalls, 2);
  assert.equal(focusCalls, 2);
  assert.ok(sentEvents.some((event) => event.channel === channel.UPDATE_STATE_CHANNEL &&
    (event.data as DesktopUpdateState).status === "checking"));
});

function createFakeSquirrelAutoUpdater(options: {
  readonly onCheck?: (feedUrl: string, emitter: EventEmitter) => void;
  readonly onQuitAndInstall?: (emitter: EventEmitter) => void;
} = {}): ElectronAutoUpdaterPort & {
  readonly emitter: EventEmitter;
  readonly feedUrls: string[];
  checkCount: number;
  quitAndInstallCount: number;
} {
  const emitter = new EventEmitter();
  const feedUrls: string[] = [];
  const port = {
    emitter,
    feedUrls,
    checkCount: 0,
    quitAndInstallCount: 0,
    setFeedURL({ url }: { readonly url: string }) {
      feedUrls.push(url);
    },
    checkForUpdates() {
      port.checkCount += 1;
      const latestUrl = feedUrls[feedUrls.length - 1] ?? "";
      options.onCheck?.(latestUrl, emitter);
    },
    quitAndInstall() {
      port.quitAndInstallCount += 1;
      options.onQuitAndInstall?.(emitter);
    },
    on(event: string, listener: (...args: any[]) => void) {
      emitter.on(event, listener);
    },
    removeListener(event: string, listener: (...args: any[]) => void) {
      emitter.removeListener(event, listener);
    },
  };
  return port;
}

function sendRawHttp(url: string, options: { method?: string; host?: string } = {}): Promise<{ status: number; body: Buffer; headers: Record<string, string | string[] | undefined> }> {
  const parsed = new URL(url);
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: `${parsed.pathname}${parsed.search}`,
        method: options.method ?? "GET",
        headers: options.host ? { host: options.host } : undefined,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () =>
          resolveReq({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks),
            headers: res.headers,
          }),
        );
      },
    );
    req.on("error", rejectReq);
    req.end();
  });
}

test("desktop-updates: strict .zip, SHA256SUMS.txt, redirect allowlists, and checksum parsing", () => {
  assert.equal(expectedMacZipAssetName("0.3.13", "arm64"), "CommonSwarm-0.3.13-arm64-mac.zip");
  assert.equal(expectedMacZipAssetName("0.3.13", "x64"), "CommonSwarm-0.3.13-mac.zip");
  assert.equal(expectedMacZipAssetName("bad", "arm64"), null);

  assert.equal(
    isAllowedDesktopZipUrl(
      "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/CommonSwarm-0.3.13-arm64-mac.zip",
    ),
    true,
  );
  assert.equal(
    isAllowedDesktopZipUrl(
      "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/CommonSwarm-0.3.13-mac.zip",
    ),
    true,
  );
  assert.equal(
    isAllowedDesktopZipUrl(
      "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/CommonSwarm-0.3.12-arm64-mac.zip",
    ),
    false,
  );
  assert.equal(isAllowedDesktopZipUrl("https://evil.example/CommonSwarm-0.3.13-arm64-mac.zip"), false);
  assert.equal(
    isAllowedDesktopSha256SumsUrl(
      "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/SHA256SUMS.txt",
    ),
    true,
  );
  assert.equal(
    isAllowedDesktopSha256SumsUrl(
      "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/other.txt",
    ),
    false,
  );

  assert.equal(
    isAllowedDesktopDownloadRedirectUrl(
      "https://objects.githubusercontent.com/github-production-release-asset-123/asset?X-Amz-Signature=abc",
    ),
    true,
  );
  assert.equal(
    isAllowedDesktopDownloadRedirectUrl(
      "https://release-assets.githubusercontent.com/github-production-release-asset-123/asset?token=xyz",
    ),
    true,
  );
  assert.equal(isAllowedDesktopDownloadRedirectUrl("http://objects.githubusercontent.com/asset"), false);
  assert.equal(isAllowedDesktopDownloadRedirectUrl("https://evil.example/asset.zip"), false);
  assert.equal(isAllowedDesktopDownloadRedirectUrl("https://github.com/other/repo/releases/download/v1/a.zip"), false);

  assert.equal(parseAssetSha256Digest(`sha256:${"A".repeat(64)}`), "a".repeat(64));
  assert.equal(parseAssetSha256Digest("sha512:deadbeef"), null);

  const sums = parseSha256SumsText(
    `${"1".repeat(64)}  CommonSwarm-0.3.13-arm64-mac.zip\n${"2".repeat(64)} *CommonSwarm-0.3.13-mac.zip\n${"3".repeat(64)}  ../escape.zip\n`,
  );
  assert.equal(sums.get("CommonSwarm-0.3.13-arm64-mac.zip"), "1".repeat(64));
  assert.equal(sums.get("CommonSwarm-0.3.13-mac.zip"), "2".repeat(64));
  assert.equal(sums.has("../escape.zip"), false);
});

test("DesktopAutoUpdaterController: end-to-end check, SHA-256 verified zip download, gated loopback Squirrel handoff, install marker, and startup recovery", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-e2e-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));

  const zipBytes = Buffer.from("PK\x03\x04commonswarm-signed-app-bundle-payload-0.3.13", "utf8");
  const zipSha256 = createHash("sha256").update(zipBytes).digest("hex");
  const zipAssetName = "CommonSwarm-0.3.13-arm64-mac.zip";
  const zipDownloadUrl = `https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/${zipAssetName}`;
  const sumsUrl = "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/SHA256SUMS.txt";
  const cdnRedirectUrl = "https://objects.githubusercontent.com/github-production-release-asset/0.3.13-arm64-mac.zip?sig=ok";

  const fakeFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url === DESKTOP_GITHUB_RELEASES_API_URL) {
      return makeJsonResponse([
        {
          tag_name: "desktop-v0.3.13",
          draft: false,
          prerelease: false,
          html_url: "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.13",
          assets: [
            {
              name: "CommonSwarm-0.3.13-arm64.dmg",
              browser_download_url:
                "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/CommonSwarm-0.3.13-arm64.dmg",
            },
            {
              name: zipAssetName,
              browser_download_url: zipDownloadUrl,
              digest: `sha256:${zipSha256}`,
              size: zipBytes.byteLength,
            },
            {
              name: "SHA256SUMS.txt",
              browser_download_url: sumsUrl,
            },
          ],
        },
      ]);
    }
    if (url === sumsUrl) {
      return new Response(`${zipSha256}  ${zipAssetName}\n`, { status: 200 });
    }
    if (url === zipDownloadUrl) {
      return new Response(null, { status: 302, headers: { location: cdnRedirectUrl } });
    }
    if (url === cdnRedirectUrl) {
      const half = Math.floor(zipBytes.byteLength / 2);
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(zipBytes.subarray(0, half));
          controller.enqueue(zipBytes.subarray(half));
          controller.close();
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { "content-length": String(zipBytes.byteLength) },
      });
    }
    return new Response("not found", { status: 404 });
  };

  let loopbackChecked = false;
  let loopbackFeedUrl = "";
  const squirrel = createFakeSquirrelAutoUpdater({
    onCheck: (feedUrl, emitter) => {
      loopbackFeedUrl = feedUrl;
      void (async () => {
        const parsed = new URL(feedUrl);
        // 1. Wrong token rejected with 404
        const badToken = await sendRawHttp(`${parsed.origin}/wrong-token/feed.json`);
        assert.equal(badToken.status, 404);
        // 2. Wrong method rejected with 405
        const badMethod = await sendRawHttp(feedUrl, { method: "POST" });
        assert.equal(badMethod.status, 405);
        // 3. Wrong Host rejected with 403
        const badHost = await sendRawHttp(feedUrl, { host: "evil.example" });
        assert.equal(badHost.status, 403);
        // 4. Valid Squirrel GET fetches feed.json and verified zip bytes
        const feedRes = await sendRawHttp(feedUrl);
        assert.equal(feedRes.status, 200);
        assert.equal(feedRes.headers["cache-control"], "no-store");
        const feedJson = JSON.parse(feedRes.body.toString("utf8")) as { url: string };
        const zipRes = await sendRawHttp(feedJson.url);
        assert.equal(zipRes.status, 200);
        assert.deepEqual(zipRes.body, zipBytes);
        loopbackChecked = true;
        emitter.emit("update-downloaded");
      })();
    },
  });

  const seenStates: DesktopUpdateState[] = [];
  const callOrder: string[] = [];
  const controller = new DesktopAutoUpdaterController({
    currentVersion: "0.3.12",
    platform: "darwin",
    arch: "arm64",
    isPackaged: true,
    dataDir,
    autoUpdater: squirrel,
    fetchFn: fakeFetch,
    prepareForInstall: async () => {
      callOrder.push("prepareForInstall");
    },
    onStateChanged: (next) => seenStates.push(next),
  });
  t.after(() => controller.destroy());

  const checkRes = await controller.checkForUpdates();
  assert.equal(checkRes.status, "update_available");
  assert.equal(controller.getState().status, "available");
  assert.equal(controller.getState().canAutoInstall, true);

  const dlRes = await controller.downloadUpdate();
  assert.equal(dlRes.accepted, true);
  assert.equal(dlRes.completed, true);
  assert.equal(loopbackChecked, true);
  assert.equal(dlRes.state.status, "downloaded");
  assert.equal(dlRes.state.downloadedVersion, "0.3.13");
  assert.equal(dlRes.state.downloadPercent, 100);
  assert.ok(seenStates.some((s) => s.status === "downloading"));

  // Loopback server must already be closed and temp zip cleaned up
  await assert.rejects(() => sendRawHttp(loopbackFeedUrl));
  const leftoverZips = existsSync(join(dataDir, "updates"))
    ? readdirSync(join(dataDir, "updates")).filter((f) => f.endsWith(".zip"))
    : [];
  assert.deepEqual(leftoverZips, []);

  // Mismatched expectedVersion is refused without quitting
  const wrongVersionInstall = await controller.installUpdate("0.3.99");
  assert.equal(wrongVersionInstall.accepted, false);
  assert.equal(squirrel.quitAndInstallCount, 0);

  // Valid install writes install marker, runs prepareForInstall BEFORE quitAndInstall
  const origQuit = squirrel.quitAndInstall.bind(squirrel);
  squirrel.quitAndInstall = () => {
    callOrder.push("quitAndInstall");
    origQuit();
  };
  const installRes = await controller.installUpdate("0.3.13");
  assert.equal(installRes.accepted, true);
  assert.equal(installRes.completed, true);
  assert.deepEqual(callOrder, ["prepareForInstall", "quitAndInstall"]);

  const markerPath = join(dataDir, DESKTOP_UPDATE_INSTALL_RECORD_FILE);
  assert.equal(existsSync(markerPath), true);
  assert.deepEqual(JSON.parse(readFileSync(markerPath, "utf8")), {
    fromVersion: "0.3.12",
    targetVersion: "0.3.13",
  });

  // Next launch still on 0.3.12 detects notAppliedVersion and clears marker
  const relaunchedOld = new DesktopAutoUpdaterController({
    currentVersion: "0.3.12",
    platform: "darwin",
    arch: "arm64",
    isPackaged: true,
    dataDir,
    autoUpdater: createFakeSquirrelAutoUpdater(),
    fetchFn: fakeFetch,
  });
  t.after(() => relaunchedOld.destroy());
  assert.equal(relaunchedOld.getState().notAppliedVersion, "0.3.13");
  assert.equal(existsSync(markerPath), false);
});

test("DesktopAutoUpdaterController: fails closed on missing/mismatched SHA-256, evil redirect, oversized zip, and late install error", async (t) => {
  const zipAssetName = "CommonSwarm-0.3.13-arm64-mac.zip";
  const zipDownloadUrl = `https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/${zipAssetName}`;
  const sumsUrl = "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/SHA256SUMS.txt";

  // 1. Missing checksum -> canAutoInstall is false and downloadUpdate refuses
  {
    const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-nochecksum-"));
    t.after(() => rmSync(dataDir, { recursive: true, force: true }));
    const squirrel = createFakeSquirrelAutoUpdater();
    const controller = new DesktopAutoUpdaterController({
      currentVersion: "0.3.12",
      platform: "darwin",
      arch: "arm64",
      isPackaged: true,
      dataDir,
      autoUpdater: squirrel,
      fetchFn: async () =>
        makeJsonResponse([
          {
            tag_name: "desktop-v0.3.13",
            draft: false,
            prerelease: false,
            assets: [{ name: zipAssetName, browser_download_url: zipDownloadUrl }],
          },
        ]),
    });
    t.after(() => controller.destroy());
    await controller.checkForUpdates();
    assert.equal(controller.getState().canAutoInstall, false);
    const dl = await controller.downloadUpdate();
    assert.equal(dl.accepted, false);
    assert.equal(squirrel.checkCount, 0);
  }

  // 2. Corrupt zip bytes (SHA-256 mismatch) fails closed and deletes staged file
  {
    const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-badsha-"));
    t.after(() => rmSync(dataDir, { recursive: true, force: true }));
    const squirrel = createFakeSquirrelAutoUpdater();
    const controller = new DesktopAutoUpdaterController({
      currentVersion: "0.3.12",
      platform: "darwin",
      arch: "arm64",
      isPackaged: true,
      dataDir,
      autoUpdater: squirrel,
      fetchFn: async (input) => {
        const url = String(input);
        if (url === DESKTOP_GITHUB_RELEASES_API_URL) {
          return makeJsonResponse([
            {
              tag_name: "desktop-v0.3.13",
              draft: false,
              prerelease: false,
              assets: [
                {
                  name: zipAssetName,
                  browser_download_url: zipDownloadUrl,
                  digest: `sha256:${"a".repeat(64)}`,
                },
              ],
            },
          ]);
        }
        return new Response(Buffer.from("tampered-bytes"), { status: 200 });
      },
    });
    t.after(() => controller.destroy());
    await controller.checkForUpdates();
    const dl = await controller.downloadUpdate();
    assert.equal(dl.accepted, true);
    assert.equal(dl.completed, false);
    assert.equal(dl.state.status, "available");
    assert.equal(dl.state.errorContext, "download");
    assert.match(dl.state.message ?? "", /SHA-256/i);
    assert.equal(squirrel.checkCount, 0);
    assert.deepEqual(readdirSync(join(dataDir, "updates")), []);
  }

  // 3. Disagreement between asset.digest and SHA256SUMS.txt fails closed
  {
    const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-disagree-"));
    t.after(() => rmSync(dataDir, { recursive: true, force: true }));
    const squirrel = createFakeSquirrelAutoUpdater();
    const controller = new DesktopAutoUpdaterController({
      currentVersion: "0.3.12",
      platform: "darwin",
      arch: "arm64",
      isPackaged: true,
      dataDir,
      autoUpdater: squirrel,
      fetchFn: async (input) => {
        const url = String(input);
        if (url === DESKTOP_GITHUB_RELEASES_API_URL) {
          return makeJsonResponse([
            {
              tag_name: "desktop-v0.3.13",
              draft: false,
              prerelease: false,
              assets: [
                { name: zipAssetName, browser_download_url: zipDownloadUrl, digest: `sha256:${"a".repeat(64)}` },
                { name: "SHA256SUMS.txt", browser_download_url: sumsUrl },
              ],
            },
          ]);
        }
        if (url === sumsUrl) {
          return new Response(`${"b".repeat(64)}  ${zipAssetName}\n`, { status: 200 });
        }
        return new Response("should not download", { status: 200 });
      },
    });
    t.after(() => controller.destroy());
    await controller.checkForUpdates();
    const dl = await controller.downloadUpdate();
    assert.equal(dl.completed, false);
    assert.match(dl.state.message ?? "", /mismatch/i);
    assert.equal(squirrel.checkCount, 0);
  }

  // 4. Redirect to evil host fails closed
  {
    const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-evilredir-"));
    t.after(() => rmSync(dataDir, { recursive: true, force: true }));
    const squirrel = createFakeSquirrelAutoUpdater();
    const controller = new DesktopAutoUpdaterController({
      currentVersion: "0.3.12",
      platform: "darwin",
      arch: "arm64",
      isPackaged: true,
      dataDir,
      autoUpdater: squirrel,
      fetchFn: async (input) => {
        const url = String(input);
        if (url === DESKTOP_GITHUB_RELEASES_API_URL) {
          return makeJsonResponse([
            {
              tag_name: "desktop-v0.3.13",
              draft: false,
              prerelease: false,
              assets: [
                { name: zipAssetName, browser_download_url: zipDownloadUrl, digest: `sha256:${"a".repeat(64)}` },
              ],
            },
          ]);
        }
        return new Response(null, { status: 302, headers: { location: "https://evil.example/payload.zip" } });
      },
    });
    t.after(() => controller.destroy());
    await controller.checkForUpdates();
    const dl = await controller.downloadUpdate();
    assert.equal(dl.completed, false);
    assert.match(dl.state.message ?? "", /allowlist/i);
    assert.equal(squirrel.checkCount, 0);
  }

  // 5. Oversized zip fails closed
  {
    const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-oversize-"));
    t.after(() => rmSync(dataDir, { recursive: true, force: true }));
    const bigBuf = Buffer.alloc(1024, 0x41);
    const bigSha = createHash("sha256").update(bigBuf).digest("hex");
    const squirrel = createFakeSquirrelAutoUpdater();
    const controller = new DesktopAutoUpdaterController({
      currentVersion: "0.3.12",
      platform: "darwin",
      arch: "arm64",
      isPackaged: true,
      dataDir,
      maxZipBytes: 256,
      autoUpdater: squirrel,
      fetchFn: async (input) => {
        const url = String(input);
        if (url === DESKTOP_GITHUB_RELEASES_API_URL) {
          return makeJsonResponse([
            {
              tag_name: "desktop-v0.3.13",
              draft: false,
              prerelease: false,
              assets: [{ name: zipAssetName, browser_download_url: zipDownloadUrl, digest: `sha256:${bigSha}` }],
            },
          ]);
        }
        return new Response(bigBuf, { status: 200 });
      },
    });
    t.after(() => controller.destroy());
    await controller.checkForUpdates();
    const dl = await controller.downloadUpdate();
    assert.equal(dl.completed, false);
    assert.match(dl.state.message ?? "", /maximum allowed size/i);
    assert.equal(squirrel.checkCount, 0);
  }

  // 6. Late Squirrel error after quitAndInstall surfaces install error & cleans marker
  {
    const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-lateerr-"));
    t.after(() => rmSync(dataDir, { recursive: true, force: true }));
    const zipBytes = Buffer.from("PK\x03\x04valid-bytes", "utf8");
    const zipSha = createHash("sha256").update(zipBytes).digest("hex");
    const squirrel = createFakeSquirrelAutoUpdater({
      onCheck: (_feedUrl, emitter) => {
        queueMicrotask(() => emitter.emit("update-downloaded"));
      },
      onQuitAndInstall: (emitter) => {
        queueMicrotask(() => emitter.emit("error", new Error("macOS blocked restart")));
      },
    });
    const controller = new DesktopAutoUpdaterController({
      currentVersion: "0.3.12",
      platform: "darwin",
      arch: "arm64",
      isPackaged: true,
      dataDir,
      autoUpdater: squirrel,
      fetchFn: async (input) => {
        if (String(input) === DESKTOP_GITHUB_RELEASES_API_URL) {
          return makeJsonResponse([
            {
              tag_name: "desktop-v0.3.13",
              draft: false,
              prerelease: false,
              assets: [{ name: zipAssetName, browser_download_url: zipDownloadUrl, digest: `sha256:${zipSha}` }],
            },
          ]);
        }
        return new Response(zipBytes, { status: 200 });
      },
    });
    t.after(() => controller.destroy());
    await controller.checkForUpdates();
    const dl = await controller.downloadUpdate();
    assert.equal(dl.completed, true);
    await controller.installUpdate("0.3.13");
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(controller.getState().status, "downloaded");
    assert.equal(controller.getState().errorContext, "install");
    assert.match(controller.getState().message ?? "", /blocked restart/i);
    assert.equal(existsSync(join(dataDir, DESKTOP_UPDATE_INSTALL_RECORD_FILE)), false);
  }
});

function desktopRuntime(t: TestContext, platform: NodeJS.Platform) {
  const userDataDir = mkdtempSync(join(tmpdir(), "cs-main-"));
  t.after(() => rmSync(userDataDir, { recursive: true, force: true }));
  const appEvents = new EventEmitter();
  let menu: readonly DesktopMenuItemTemplate[] = [];
  const actions: string[] = [];
  const handlers = new Map<string, Parameters<ElectronAppRuntimeLike["ipcMain"]["handle"]>[1]>();
  const sentEvents: Array<{ channel: string; data: unknown }> = [];
  let latest: ReturnType<typeof createWindow>;
  const current = () => latest;
  function createWindow() {
    const events = new EventEmitter();
    const web = new EventEmitter();
    const urls: string[] = [];
    const win = {
      events, web, urls,
      destroyed: false,
      minimized: false,
      fullScreen: false,
      webContents: {
        mainFrame: { url: `${DESKTOP_APP_ORIGIN}/index.html` },
        on: web.on.bind(web),
        setWindowOpenHandler: () => {},
        send: (channel: string, data: unknown) => {
          assert.ok(!win.destroyed, "send after destruction");
          sentEvents.push({ channel, data });
        },
      },
      loadURL: async (url: string) => {
        urls.push(url);
        web.emit("did-start-navigation", {}, { isMainFrame: true, isSameDocument: false });
      },
      on: events.on.bind(events),
      isDestroyed: () => win.destroyed,
      isMinimized: () => win.minimized,
      restore: () => { win.minimized = false; actions.push("restore"); },
      isFullScreen: () => win.fullScreen,
      setFullScreen: (value: boolean) => { actions.push(`fullscreen:${value}`); },
      hide: () => { actions.push("hide"); },
      show: () => { actions.push("show"); },
      focus: () => { actions.push("focus"); },
    };
    actions.push("create");
    latest = win;
    return win;
  }
  const electronRuntime: ElectronAppRuntimeLike = {
    app: {
      getName: () => "CommonSwarm",
      getVersion: () => "0.3.12",
      isPackaged: true,
      runningUnderARM64Translation: false,
      setAsDefaultProtocolClient: () => true,
      requestSingleInstanceLock: () => true,
      getPath: () => userDataDir,
      quit: () => { actions.push("quit"); },
      relaunch: () => { actions.push("relaunch"); },
      exit: code => { actions.push(`exit:${code}`); },
      on: appEvents.on.bind(appEvents),
    },
    platform,
    arch: "arm64",
    ipcMain: {
      handle: (channel, listener) => {
        handlers.set(channel, listener);
      },
    },
    shell: { openExternal: async () => {} },
    dialog: {},
    safeStorage: createFakeSafeStorage(),
    session: {
      webRequest: { onHeadersReceived: () => {} },
      clearStorageData: async () => {},
      clearCache: async () => {},
      on: () => {},
    },
    menu: {
      buildFromTemplate: template => { menu = template; return template; },
      setApplicationMenu: () => {},
    },
    createBrowserWindow: createWindow,
  };

  const clickMenu = (label: string) => {
    const item = menu[0]?.submenu?.find(item => item.label === label);
    assert.ok(item?.click);
    return item.click();
  };
  const invoke = async (name: string, ...args: unknown[]) => {
    const fn = handlers.get(name);
    assert.ok(fn, `missing handler for ${name}`);
    const sender = current().webContents;
    return await fn({ sender, senderFrame: sender.mainFrame }, ...args) as any;
  };

  function prevented(emitter: EventEmitter, event: string) {
    let cancelled = false;
    emitter.emit(event, { preventDefault() { cancelled = true; } });
    return cancelled;
  }
  return {
    electronRuntime, appEvents, actions, userDataDir, invoke, sentEvents, current, clickMenu,
    beforeQuit: () => prevented(appEvents, "before-quit"),
    close: () => prevented(current().events, "close"),
  };
}

async function startWindow(t: TestContext, platform: NodeJS.Platform = "darwin") {
  const runtime = desktopRuntime(t, platform);
  const fixture = drainFixture();
  const main = createDesktopMain({
    electron: runtime.electronRuntime,
    embeddedHost: fixture.host,
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    preloadPath: "/tmp/preload-entry.cjs",
    disableAutoUpdate: true,
  });
  runtime.appEvents.emit("activate");
  assert.deepEqual(runtime.actions, [], "activation before initialization must wait for startup");
  const initialize = t.mock.method(main.host, "initialize");
  const destroy = t.mock.method(main.host, "destroy");
  await main.start();
  t.after(async () => {
    fixture.finish();
    if (!destroy.mock.callCount()) await main.host.destroy();
  });
  return { ...runtime, main, fixture, initialize, destroy };
}

test("Mac Close hides without teardown and Dock activation reuses the window and host", async t => {
  const { main, close, appEvents, actions, initialize, destroy } = await startWindow(t);
  const teardown = t.mock.method(main.host, "teardownRealtimeSubscriptions");
  const clear = t.mock.method(main.stockBridge, "clearAll");
  assert.equal(close(), true);
  assert.deepEqual(actions, ["create", "hide"]);
  appEvents.emit("window-all-closed");
  appEvents.emit("activate");
  assert.deepEqual(actions, ["create", "hide", "show", "focus"]);
  assert.equal(initialize.mock.callCount(), 1);
  assert.equal(destroy.mock.callCount(), 0);
  assert.equal(teardown.mock.callCount(), 0);
  assert.equal(clear.mock.callCount(), 0);
});

test("Mac fullscreen close waits for leave-full-screen and hides just once", async t => {
  const { current, close, actions } = await startWindow(t);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const win = current();
  win.fullScreen = true;
  assert.equal(close(), true);
  assert.equal(close(), true);
  assert.deepEqual(actions, ["create", "fullscreen:false"]);
  win.fullScreen = false;
  win.events.emit("leave-full-screen");
  assert.deepEqual(actions, ["create", "fullscreen:false", "hide"]);
  t.mock.timers.tick(1000);
  assert.equal(actions.length, 3);
});

test("Mac fullscreen close falls back after one second and ignores a late leave", async t => {
  const { current, close, actions } = await startWindow(t);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  current().fullScreen = true;
  close();
  t.mock.timers.tick(999);
  assert.deepEqual(actions, ["create", "fullscreen:false"]);
  t.mock.timers.tick(1);
  assert.deepEqual(actions, ["create", "fullscreen:false", "hide"]);
  current().events.emit("leave-full-screen");
  assert.equal(actions.length, 3);
});

test("Mac Dock during a fullscreen close keeps the window shown", async t => {
  const { current, close, actions, appEvents } = await startWindow(t);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const win = current();
  win.fullScreen = true;
  close();
  appEvents.emit("activate");
  win.fullScreen = false;
  win.events.emit("leave-full-screen");
  t.mock.timers.tick(1000);
  assert.deepEqual(actions, ["create", "fullscreen:false", "show", "focus"]);
  assert.equal(close(), true);
  assert.equal(actions.at(-1), "hide");
});

test("Mac quit during fullscreen exit allows close and suppresses hide, reload and reveal", async t => {
  const { current, close, actions, fixture, beforeQuit, appEvents, clickMenu, sentEvents } = await startWindow(t);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  current().fullScreen = true;
  close();
  fixture.finish();
  assert.equal(beforeQuit(), true);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(close(), false);
  current().web.emit("render-process-gone");
  appEvents.emit("activate");
  t.mock.timers.tick(1000);
  assert.deepEqual(actions, ["create", "fullscreen:false", "quit"]);
  assert.equal(current().urls.length, 1);
  sentEvents.length = 0;
  await clickMenu("Local Host Runtime Limit…");
  assert.deepEqual(sentEvents, []);
});

test("Mac Dock restores a minimized window before showing and focusing it", async t => {
  const { current, appEvents, actions } = await startWindow(t);
  current().minimized = true;
  appEvents.emit("activate");
  assert.deepEqual(actions, ["create", "restore", "show", "focus"]);
});

test("Renderer loss reloads the shell in place with normal navigation teardown", async t => {
  const { main, current, actions, destroy } = await startWindow(t);
  const teardown = t.mock.method(main.host, "teardownRealtimeSubscriptions");
  const clear = t.mock.method(main.stockBridge, "clearAll");
  current().web.emit("render-process-gone");
  assert.deepEqual(current().urls, Array(2).fill(`${DESKTOP_APP_ORIGIN}/index.html`));
  assert.deepEqual(actions, ["create"]);
  assert.equal(teardown.mock.callCount(), 1);
  assert.equal(clear.mock.callCount(), 1);
  assert.equal(destroy.mock.callCount(), 0);
});

test("Renderer loss stops reloading after three crashes in one minute", async t => {
  const { current, actions } = await startWindow(t);
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  for (let i = 0; i < 4; i++) current().web.emit("render-process-gone");
  assert.equal(current().urls.length, 4);
  t.mock.timers.tick(60_000);
  current().web.emit("render-process-gone");
  assert.equal(current().urls.length, 5);
  assert.deepEqual(actions, ["create"]);
});

function pushDesktopEvents(host: DesktopHost) {
  host["onStateChanged"]!({
    ...host.getAuthStateSnapshot(),
    activeAccount: {
      userId: "test", loginId: "new-login", label: "test", email: null, addedAt: "", lastUsedAt: "",
    },
  });
  host.sessionTransport["onSessionEvent"]!({ sessionId: "test", kind: "message", data: "hello" });
  host["onLocalHostStatusChanged"]!(host.getLocalHostStatus());
}

test("Mac Dock replaces destroyed contents once and ignores late events from the old window", async t => {
  const { main, appEvents, current, close, actions, initialize, sentEvents, invoke } = await startWindow(t);
  const old = current();
  old.web.emit("destroyed");
  appEvents.emit("activate");
  appEvents.emit("activate");
  assert.deepEqual(actions, ["create", "create", "show", "focus", "show", "focus"]);
  assert.equal(initialize.mock.callCount(), 1);
  assert.deepEqual(current().urls, [`${DESKTOP_APP_ORIGIN}/index.html`]);
  assert.equal(current().web.listenerCount("will-navigate"), 1);
  assert.equal(close(), true);
  assert.equal(actions.at(-1), "hide");
  const clear = t.mock.method(main.stockBridge, "clearAll");
  old.web.emit("destroyed");
  old.web.emit("did-start-navigation", {}, { isMainFrame: true });
  old.web.emit("render-process-gone");
  assert.equal(clear.mock.callCount(), 0);
  assert.equal(old.urls.length, 1);
  await invoke(channel.UPDATE_GET_STATE_CHANNEL);
  sentEvents.length = 0;
  pushDesktopEvents(main.host);
  assert.deepEqual(sentEvents.slice(-3).map(event => event.channel), [
    DESKTOP_EVENT_CHANNELS.STATE_CHANGED, DESKTOP_EVENT_CHANNELS.SESSION_EVENT, DESKTOP_EVENT_CHANNELS.HOST_STATUS_CHANGED,
  ]);
  assert.equal(actions.at(-1), "focus");
});

test("Destroyed window skips pushes and is replaced before the destroyed event", async t => {
  const { main, current, sentEvents, appEvents, actions, close } = await startWindow(t);
  const old = current();
  old.fullScreen = true;
  close();
  old.destroyed = true;
  const send = t.mock.method(old.webContents, "send");
  pushDesktopEvents(main.host);
  old.web.emit("render-process-gone");
  assert.equal(send.mock.callCount(), 0);
  assert.equal(old.urls.length, 1);
  assert.deepEqual(actions, ["create", "fullscreen:false"]);
  appEvents.emit("second-instance", {}, []);
  old.events.emit("leave-full-screen");
  old.web.emit("destroyed");
  assert.deepEqual(actions, ["create", "fullscreen:false", "create", "show", "focus"]);
  sentEvents.length = 0;
  pushDesktopEvents(main.host);
  assert.equal(sentEvents.at(-1)?.channel, DESKTOP_EVENT_CHANNELS.HOST_STATUS_CHANGED);
});

test("Mac update and local host menus reveal replacement windows and deliver setup after load", async t => {
  const { current, actions, clickMenu, sentEvents } = await startWindow(t);
  current().web.emit("destroyed");
  clickMenu("Check for Updates…");
  current().minimized = true;
  await clickMenu("Local Host Runtime Limit…");
  assert.deepEqual(actions, ["create", "create", "show", "focus", "restore", "show", "focus"]);
  current().web.emit("destroyed");
  await clickMenu("Local Host Runtime Limit…");
  assert.deepEqual(actions.slice(-3), ["create", "show", "focus"]);
  assert.equal(sentEvents.at(-1)?.channel, DESKTOP_EVENT_CHANNELS.SETUP_LOCAL_HOST_REQUESTED);
});

test("Local host setup ignores a window lost while its shell loads", async t => {
  const { current, clickMenu, appEvents, sentEvents } = await startWindow(t);
  const setup = clickMenu("Local Host Runtime Limit…");
  current().web.emit("destroyed");
  appEvents.emit("activate");
  await setup;
  const retry = clickMenu("Local Host Runtime Limit…");
  current().destroyed = true;
  await retry;
  assert.ok(!sentEvents.some(event => event.channel === DESKTOP_EVENT_CHANNELS.SETUP_LOCAL_HOST_REQUESTED));
});

test("Mac second launch reveals the same window with or without a deep link", async t => {
  const { main, close, appEvents, actions, initialize } = await startWindow(t);
  const callback = t.mock.method(main.host, "handleNativeOAuthCallback", async () => { throw new Error("fixture"); });
  const link = "commonswarm://auth/callback?code=fixture";
  close();
  appEvents.emit("second-instance", {}, ["CommonSwarm"]);
  close();
  appEvents.emit("second-instance", {}, ["CommonSwarm", link]);
  assert.deepEqual(actions, ["create", "hide", "show", "focus", "hide", "show", "focus"]);
  assert.equal(initialize.mock.callCount(), 1);
  assert.deepEqual(callback.mock.calls.map(call => call.arguments), [[link]]);
});

test("Mac Keep open preserves visibility and restores hide on close", async t => {
  const { electronRuntime, close, beforeQuit, actions, destroy, fixture } = await startWindow(t);
  electronRuntime.dialog.showMessageBox = async () => ({ response: 0 });
  assert.equal(beforeQuit(), true);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(fixture.calls, ["drain_status", "close"]);
  assert.equal(destroy.mock.callCount(), 0);
  assert.deepEqual(actions, ["create"]);
  assert.equal(close(), true);
  assert.deepEqual(actions, ["create", "hide"]);
});

test("Mac Cmd+Q drains a hidden window and quits without revealing it", async t => {
  const { close, beforeQuit, actions, destroy, fixture } = await startWindow(t);
  assert.equal(close(), true);
  fixture.finish();
  assert.equal(beforeQuit(), true);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(fixture.calls, ["drain_status", "begin_drain", "drain_status", "stop", "close"]);
  assert.equal(destroy.mock.callCount(), 1);
  assert.deepEqual(actions, ["create", "hide", "quit"]);
  assert.equal(beforeQuit(), false);
  assert.equal(close(), false);
});

test("Mac close during a Cmd+Q drain hides the window, and only the final quit closes it", async t => {
  const { electronRuntime, close, beforeQuit, actions, destroy, fixture } = await startWindow(t);
  const choices = [1, 0, 1];
  electronRuntime.dialog.showMessageBox = async () => ({ response: choices.shift()! });
  assert.equal(beforeQuit(), true);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(fixture.calls, ["drain_status", "begin_drain", "drain_status"]);
  // Electron sends no close while before-quit is prevented, so a close here is the owner's and must not destroy the window.
  assert.equal(close(), true);
  assert.equal(beforeQuit(), true);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(actions, ["create", "hide"]);
  assert.equal(destroy.mock.callCount(), 0);
  assert.equal(close(), true);
  assert.equal(beforeQuit(), true);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(destroy.mock.callCount(), 1);
  assert.deepEqual(fixture.calls.slice(-2), ["stop", "close"]);
  assert.deepEqual(actions, ["create", "hide", "hide", "quit"]);
  assert.equal(beforeQuit(), false);
  assert.equal(close(), false);
});

for (const platform of ["linux", "win32"] as const) {
  test(`${platform} allows close and quits when all windows close`, async t => {
    const { appEvents, actions, close } = await startWindow(t, platform);
    appEvents.emit("activate");
    appEvents.emit("second-instance", {}, ["CommonSwarm"]);
    assert.equal(close(), false);
    appEvents.emit("window-all-closed");
    assert.deepEqual(actions, ["create", "quit"]);
  });
}

test("Stock bridge downloads and installs verified updates and unblocks before-quit", t => installVerifiedUpdate(t, false));
test("Cmd+Q → Quit now while finishing a turn installs the verified update", t => installVerifiedUpdate(t, true));

async function downloadVerifiedUpdate(t: TestContext) {
  const runtime = desktopRuntime(t, "darwin");
  const { electronRuntime, invoke, sentEvents } = runtime;
  const zipBytes = Buffer.from("PK\x03\x04main-ipc-zip", "utf8");
  const zipSha = createHash("sha256").update(zipBytes).digest("hex");
  const zipAssetName = "CommonSwarm-0.3.13-arm64-mac.zip";
  const zipDownloadUrl = `https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/${zipAssetName}`;

  const squirrel = createFakeSquirrelAutoUpdater({
    onCheck: (_feedUrl, emitter) => {
      queueMicrotask(() => emitter.emit("update-downloaded"));
    },
  });
  electronRuntime.autoUpdater = squirrel;

  const fixture = drainFixture();
  const { host } = await startDesktopApplication({
    electron: electronRuntime,
    embeddedHost: fixture.host,
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    preloadPath: "/tmp/preload-entry.cjs",
    disableAutoUpdate: false,
    updateFetchFn: async (input) => {
      if (String(input) === DESKTOP_GITHUB_RELEASES_API_URL) {
        return makeJsonResponse([
          {
            tag_name: "desktop-v0.3.13",
            draft: false,
            prerelease: false,
            assets: [{ name: zipAssetName, browser_download_url: zipDownloadUrl, digest: `sha256:${zipSha}` }],
          },
        ]);
      }
      return new Response(zipBytes, { status: 200 });
    },
  });
  t.after(() => host.destroy());

  await assert.rejects(invoke(channel.UPDATE_GET_STATE_CHANNEL, { extra: 1 }), { code: "invalid_payload" });
  await assert.rejects(invoke(channel.UPDATE_DOWNLOAD_CHANNEL, { extra: 1 }), { code: "invalid_payload" });
  await assert.rejects(invoke(channel.UPDATE_INSTALL_CHANNEL, "not-a-semver"), { code: "invalid_update_version" });

  const initial = await invoke(channel.UPDATE_GET_STATE_CHANNEL);
  assert.equal(initial.channel, "latest");
  assert.equal(initial.currentVersion, "0.3.12");
  assert.equal(initial.nativeUpdaterSupported, undefined);

  await invoke(channel.UPDATE_CHECK_CHANNEL);
  const downloaded = await invoke(channel.UPDATE_DOWNLOAD_CHANNEL);
  assert.equal(downloaded.completed, true);
  assert.equal(downloaded.state.status, "downloaded");
  assert.ok(sentEvents.some((event) => event.channel === channel.UPDATE_STATE_CHANNEL));

  return { ...runtime, host, squirrel, fixture };
}

for (const failure of ["destroy", "quitAndInstall", "late error", "error and throw"] as const) {
  test(`Update install failure after teardown restarts once: ${failure}`, async t => {
    const { host, fixture, squirrel, beforeQuit, electronRuntime, invoke, actions } = await downloadVerifiedUpdate(t);
    fixture.finish();
    const prompts: unknown[] = [];
    let restart!: () => void;
    const prompt = new Promise<void>(resolve => { restart = resolve; });
    electronRuntime.dialog.showMessageBox = async options => {
      prompts.push(options);
      await prompt;
      return { response: 0 };
    };
    const error = new Error("Failed\nhttps://example.com/private Bearer secret");
    if (failure === "destroy") {
      const destroy = host.destroy.bind(host);
      t.mock.method(host, "destroy", async (options: Parameters<typeof destroy>[0]) => {
        await destroy(options);
        throw error;
      }, { times: 1 });
    } else if (failure !== "late error") {
      squirrel.quitAndInstall = () => {
        if (failure === "error and throw") squirrel.emitter.emit("error", error);
        throw error;
      };
    }
    const result = await invoke(channel.UPDATE_INSTALL_CHANNEL, "0.3.13");
    assert.equal(result.completed, failure === "late error");
    assert.ok(fixture.calls.includes("stop"));
    if (failure === "late error") {
      host.updater["onStateChanged"]!(host.getUpdateState());
      assert.deepEqual(prompts, []);
      squirrel.emitter.emit("error", new Error("Code signature at URL file:///tmp/app did not pass validation"));
    }
    const state = host.getUpdateState();
    assert.equal(state.errorContext, "install");
    assert.equal(state.message, failure === "late error" ? DESKTOP_SIGNING_REQUIRED_MESSAGE : "Failed [url] [redacted]");
    assert.deepEqual(prompts, [{
      type: "error", message: "Couldn't install the update.", detail: state.message, buttons: ["Restart CommonSwarm"],
    }]);
    assert.deepEqual(actions, ["create"]);
    assert.equal(beforeQuit(), false);
    restart();
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(actions, ["create", "relaunch", "exit:0"]);
  });
}

test("Update install failure before teardown stays in the running UI", async t => {
  const { fixture, host, invoke, close, electronRuntime, actions } = await downloadVerifiedUpdate(t);
  const dialog = t.mock.fn(async () => ({ response: 0 }));
  electronRuntime.dialog.showMessageBox = dialog;
  fixture.refuse("ipc_method_forbidden");
  const result = await invoke(channel.UPDATE_INSTALL_CHANNEL, "0.3.13");
  assert.equal(result.completed, false);
  assert.equal(host.getUpdateState().errorContext, "install");
  assert.equal(dialog.mock.callCount(), 0);
  assert.equal(fixture.calls.includes("stop"), false);
  assert.equal(close(), true);
  assert.deepEqual(actions, ["create", "hide"]);
});

async function installVerifiedUpdate(t: TestContext, quitNow: boolean) {
  const { electronRuntime, userDataDir, beforeQuit, close, invoke, host, squirrel, fixture } = await downloadVerifiedUpdate(t);
  let closePrevented: boolean | undefined;
  let beforeQuitPrevented: boolean | undefined;
  const install = squirrel.quitAndInstall.bind(squirrel);
  squirrel.quitAndInstall = () => {
    install();
    // Squirrel closes the window before Electron sends before-quit.
    closePrevented = close();
    beforeQuitPrevented = beforeQuit();
  };

  const prompts: unknown[] = [];
  const question = { type: "question", message: "An agent is still working.", defaultId: 0, cancelId: 0, noLink: true };
  electronRuntime.dialog.showMessageBox = async options => {
    prompts.push(options);
    return { response: prompts.length === 1 ? 0 : 1 };
  };
  assert.equal(beforeQuit(), true);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(prompts, [{ ...question, buttons: ["Keep open", "Quit when finished"] }]);
  assert.deepEqual(fixture.calls.splice(0), ["drain_status", "close"]);

  const cancelled = invoke(channel.UPDATE_INSTALL_CHANNEL, "0.3.13");
  await new Promise(resolve => setImmediate(resolve));
  assert.equal((await invoke(channel.UPDATE_GET_STATE_CHANNEL)).installPhase, "finishing_turn");
  assert.equal(squirrel.quitAndInstallCount, 0);
  assert.deepEqual(fixture.calls, ["begin_drain", "drain_status"]);
  assert.equal(await invoke(CANCEL_UPDATE_WAIT), true);
  assert.equal((await cancelled).accepted, false);
  assert.equal(host.getUpdateState().status, "downloaded");
  assert.equal(host.getUpdateState().installPhase, null);
  assert.deepEqual(fixture.calls.splice(0), ["begin_drain", "drain_status", "end_drain", "close"]);
  assert.equal(existsSync(join(userDataDir, "commonswarm-shell-v1", DESKTOP_UPDATE_INSTALL_RECORD_FILE)), false);

  const installing = invoke(channel.UPDATE_INSTALL_CHANNEL, "0.3.13");
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(squirrel.quitAndInstallCount, 0);
  if (quitNow) {
    assert.equal(beforeQuit(), true);
    assert.deepEqual(prompts[1], { ...question, buttons: ["Keep waiting", "Quit now"] });
  } else {
    fixture.finish();
  }
  const installed = await installing;
  assert.deepEqual(fixture.calls, quitNow
    ? ["begin_drain", "drain_status", "stop", "close"]
    : ["begin_drain", "drain_status", "drain_status", "stop", "close"]);
  assert.equal(installed.completed, true);
  assert.equal(squirrel.quitAndInstallCount, 1);
  assert.equal(closePrevented, false, "quitAndInstall must be able to close the window");
  assert.equal(beforeQuitPrevented, false, "before-quit must not call preventDefault after prepareForUpdateInstall");
}

test("DesktopAutoUpdaterController: unlinked private fd defeats benign same-size path replacement before Squirrel handoff", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-samesize-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));

  const zipBytes = Buffer.from("PK\x03\x04verified-commonswarm-release-archive-0.3.13-payload!", "utf8");
  const replacementBytes = Buffer.alloc(zipBytes.byteLength, 0x58); // exact same length, benign different bytes
  assert.equal(replacementBytes.byteLength, zipBytes.byteLength);
  assert.notDeepEqual(replacementBytes, zipBytes);

  const zipSha256 = createHash("sha256").update(zipBytes).digest("hex");
  const zipAssetName = "CommonSwarm-0.3.13-arm64-mac.zip";
  const zipDownloadUrl = `https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/${zipAssetName}`;

  let allocatedStagedPath: string | null = null;
  let verifiedRequestsCount = 0;

  const fakeFetch: typeof fetch = async (input) => {
    if (String(input) === DESKTOP_GITHUB_RELEASES_API_URL) {
      return makeJsonResponse([
        {
          tag_name: "desktop-v0.3.13",
          draft: false,
          prerelease: false,
          assets: [
            {
              name: zipAssetName,
              browser_download_url: zipDownloadUrl,
              digest: `sha256:${zipSha256}`,
              size: zipBytes.byteLength,
            },
          ],
        },
      ]);
    }
    return new Response(zipBytes, {
      status: 200,
      headers: { "content-length": String(zipBytes.byteLength) },
    });
  };

  const squirrel = createFakeSquirrelAutoUpdater({
    onCheck: (feedUrl, emitter) => {
      void (async () => {
        try {
          assert.ok(allocatedStagedPath, "staging path must have been allocated before handoff");
          // Directory entry must already be removed before Squirrel handoff.
          assert.equal(existsSync(allocatedStagedPath), false);
          assert.deepEqual(readdirSync(join(dataDir, "updates")), []);

          // Write a benign same-size replacement file at the exact staged path before Squirrel fetches.
          writeFileSync(allocatedStagedPath, replacementBytes, { mode: 0o600 });
          assert.equal(existsSync(allocatedStagedPath), true);
          assert.equal(statSync(allocatedStagedPath).size, zipBytes.byteLength);

          const feedRes = await sendRawHttp(feedUrl);
          assert.equal(feedRes.status, 200);
          const feedJson = JSON.parse(feedRes.body.toString("utf8")) as { url: string };

          // HEAD + two sequential GET requests must all observe the private verified descriptor, never the replacement.
          const headRes = await sendRawHttp(feedJson.url, { method: "HEAD" });
          assert.equal(headRes.status, 200);
          assert.equal(headRes.headers["content-length"], String(zipBytes.byteLength));
          assert.equal(headRes.body.byteLength, 0);

          for (let attempt = 0; attempt < 2; attempt++) {
            const zipRes = await sendRawHttp(feedJson.url);
            assert.equal(zipRes.status, 200);
            assert.deepEqual(zipRes.body, zipBytes);
            assert.equal(createHash("sha256").update(zipRes.body).digest("hex"), zipSha256);
            verifiedRequestsCount += 1;
          }
          emitter.emit("update-downloaded");
        } catch (err) {
          emitter.emit("error", err instanceof Error ? err : new Error(String(err)));
        }
      })();
    },
  });

  const controller = new DesktopAutoUpdaterController({
    currentVersion: "0.3.12",
    platform: "darwin",
    arch: "arm64",
    isPackaged: true,
    dataDir,
    autoUpdater: squirrel,
    fetchFn: fakeFetch,
    onStagedZipPathAllocatedForTest: (path) => {
      allocatedStagedPath = path;
    },
  });
  t.after(() => controller.destroy());

  await controller.checkForUpdates();
  const dlRes = await controller.downloadUpdate();
  assert.equal(dlRes.accepted, true);
  assert.equal(dlRes.completed, true);
  assert.equal(verifiedRequestsCount, 2);
  assert.equal(dlRes.state.status, "downloaded");
});

test("DesktopAutoUpdaterController: multi-chunk download avoids listener warnings and handles open/stream errors cleanly", async (t) => {
  const zipAssetName = "CommonSwarm-0.3.13-arm64-mac.zip";
  const zipDownloadUrl = `https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/${zipAssetName}`;

  // 1. Multi-chunk streaming (64 chunks) emits zero MaxListenersExceededWarning and serves exact bytes
  {
    const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-multichunk-"));
    t.after(() => rmSync(dataDir, { recursive: true, force: true }));

    const chunkCount = 64;
    const chunkSize = 2048;
    const fullZip = Buffer.alloc(chunkCount * chunkSize);
    for (let i = 0; i < fullZip.byteLength; i++) {
      fullZip[i] = i & 0xff;
    }
    const zipSha256 = createHash("sha256").update(fullZip).digest("hex");

    const warnings: Error[] = [];
    const onWarning = (w: Error) => warnings.push(w);
    process.on("warning", onWarning);
    t.after(() => process.off("warning", onWarning));

    let servedBytes: Buffer | null = null;
    const squirrel = createFakeSquirrelAutoUpdater({
      onCheck: (feedUrl, emitter) => {
        void (async () => {
          try {
            const feedRes = await sendRawHttp(feedUrl);
            const feedJson = JSON.parse(feedRes.body.toString("utf8")) as { url: string };
            const zipRes = await sendRawHttp(feedJson.url);
            assert.equal(zipRes.status, 200);
            servedBytes = zipRes.body;
            emitter.emit("update-downloaded");
          } catch (err) {
            emitter.emit("error", err instanceof Error ? err : new Error(String(err)));
          }
        })();
      },
    });

    const controller = new DesktopAutoUpdaterController({
      currentVersion: "0.3.12",
      platform: "darwin",
      arch: "arm64",
      isPackaged: true,
      dataDir,
      autoUpdater: squirrel,
      fetchFn: async (input) => {
        if (String(input) === DESKTOP_GITHUB_RELEASES_API_URL) {
          return makeJsonResponse([
            {
              tag_name: "desktop-v0.3.13",
              draft: false,
              prerelease: false,
              assets: [
                {
                  name: zipAssetName,
                  browser_download_url: zipDownloadUrl,
                  digest: `sha256:${zipSha256}`,
                  size: fullZip.byteLength,
                },
              ],
            },
          ]);
        }
        let chunkIndex = 0;
        const stream = new ReadableStream<Uint8Array>({
          pull(ctrl) {
            if (chunkIndex >= chunkCount) {
              ctrl.close();
              return;
            }
            const start = chunkIndex * chunkSize;
            chunkIndex += 1;
            ctrl.enqueue(fullZip.subarray(start, start + chunkSize));
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { "content-length": String(fullZip.byteLength) },
        });
      },
    });
    t.after(() => controller.destroy());

    await controller.checkForUpdates();
    const dl = await controller.downloadUpdate();
    assert.equal(dl.completed, true);
    assert.ok(servedBytes && Buffer.compare(servedBytes, fullZip) === 0);
    assert.equal(
      warnings.some((w) => w.name === "MaxListenersExceededWarning"),
      false,
      `Unexpected listener warning: ${warnings.map((w) => w.message).join("; ")}`,
    );
    assert.deepEqual(readdirSync(join(dataDir, "updates")), []);
  }

  // 2. Async file-open failure (read-only updates dir) fails closed without unhandled EventEmitter errors
  if (typeof process.getuid === "function" && process.getuid() !== 0) {
    const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-ro-"));
    const updatesDir = join(dataDir, "updates");
    mkdirSync(updatesDir, { mode: 0o700 });
    chmodSync(updatesDir, 0o500);
    t.after(() => {
      try {
        chmodSync(updatesDir, 0o700);
      } catch {
        // Ignore cleanup errors.
      }
      rmSync(dataDir, { recursive: true, force: true });
    });

    const zipBytes = Buffer.from("PK\x03\x04readonly-dir-test", "utf8");
    const zipSha256 = createHash("sha256").update(zipBytes).digest("hex");
    const squirrel = createFakeSquirrelAutoUpdater();

    const controller = new DesktopAutoUpdaterController({
      currentVersion: "0.3.12",
      platform: "darwin",
      arch: "arm64",
      isPackaged: true,
      dataDir,
      autoUpdater: squirrel,
      fetchFn: async (input) => {
        if (String(input) === DESKTOP_GITHUB_RELEASES_API_URL) {
          return makeJsonResponse([
            {
              tag_name: "desktop-v0.3.13",
              draft: false,
              prerelease: false,
              assets: [{ name: zipAssetName, browser_download_url: zipDownloadUrl, digest: `sha256:${zipSha256}` }],
            },
          ]);
        }
        return new Response(zipBytes, { status: 200 });
      },
    });
    t.after(() => controller.destroy());

    await controller.checkForUpdates();
    const dl = await controller.downloadUpdate();
    assert.equal(dl.accepted, true);
    assert.equal(dl.completed, false);
    assert.equal(dl.state.status, "available");
    assert.equal(dl.state.errorContext, "download");
    assert.equal(squirrel.checkCount, 0);
  }

  // 3. Mid-stream network error cleanly closes unlinked handle and leaves updates dir empty
  {
    const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-streamerr-"));
    t.after(() => rmSync(dataDir, { recursive: true, force: true }));

    const squirrel = createFakeSquirrelAutoUpdater();
    const controller = new DesktopAutoUpdaterController({
      currentVersion: "0.3.12",
      platform: "darwin",
      arch: "arm64",
      isPackaged: true,
      dataDir,
      autoUpdater: squirrel,
      fetchFn: async (input) => {
        if (String(input) === DESKTOP_GITHUB_RELEASES_API_URL) {
          return makeJsonResponse([
            {
              tag_name: "desktop-v0.3.13",
              draft: false,
              prerelease: false,
              assets: [
                { name: zipAssetName, browser_download_url: zipDownloadUrl, digest: `sha256:${"c".repeat(64)}` },
              ],
            },
          ]);
        }
        let sent = 0;
        const stream = new ReadableStream<Uint8Array>({
          pull(ctrl) {
            if (sent < 2) {
              sent += 1;
              ctrl.enqueue(Buffer.from("partial-chunk"));
              return;
            }
            ctrl.error(new Error("simulated network reset"));
          },
        });
        return new Response(stream, { status: 200 });
      },
    });
    t.after(() => controller.destroy());

    await controller.checkForUpdates();
    const dl = await controller.downloadUpdate();
    assert.equal(dl.accepted, true);
    assert.equal(dl.completed, false);
    assert.equal(dl.state.status, "available");
    assert.equal(dl.state.errorContext, "download");
    assert.match(dl.state.message ?? "", /simulated network reset/i);
    assert.equal(squirrel.checkCount, 0);
    assert.deepEqual(readdirSync(join(dataDir, "updates")), []);
  }
});

test("DesktopAutoUpdaterController: ad-hoc signing and Squirrel signature errors fall back cleanly to DMG download without Retry loops", async (t) => {
  // 1. Codesign output & bundle-path parsing
  assert.equal(
    parseCodesignOutput(
      "Executable=/Applications/CommonSwarm.app/Contents/MacOS/CommonSwarm\nSignature=adhoc\nTeamIdentifier=not set\n",
    ),
    "adhoc_or_unsigned",
  );
  assert.equal(
    parseCodesignOutput(
      "Authority=Developer ID Application: Yulan Ventures LLC (ABCDE12345)\nTeamIdentifier=ABCDE12345\n",
    ),
    "signed",
  );
  assert.equal(parseCodesignOutput(""), "unknown");
  assert.equal(
    resolveMacAppBundlePath("/Applications/CommonSwarm.app/Contents/MacOS/CommonSwarm"),
    "/Applications/CommonSwarm.app",
  );
  assert.equal(resolveMacAppBundlePath("/opt/homebrew/bin/node"), null);
  assert.equal(resolveMacAppBundlePath("/Applications/../evil.app/Contents/MacOS/CommonSwarm"), null);
  assert.equal(
    isCodeSignatureUpdateError(
      "Code signature at URL file:///tmp/CommonSwarm.app did not pass validation: code failed to satisfy specified code requirement(s)",
    ),
    true,
  );
  assert.equal(isCodeSignatureUpdateError("Network timeout"), false);

  const zipBytes = Buffer.from("PK\x03\x04adhoc-test-zip-payload", "utf8");
  const zipSha256 = createHash("sha256").update(zipBytes).digest("hex");
  const dmgUrl =
    "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/CommonSwarm-0.3.13-arm64.dmg";
  const zipAssetName = "CommonSwarm-0.3.13-arm64-mac.zip";
  const zipDownloadUrl = `https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/${zipAssetName}`;
  const releasePayload = [
    {
      tag_name: "desktop-v0.3.13",
      draft: false,
      prerelease: false,
      html_url: "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.13",
      assets: [
        { name: "CommonSwarm-0.3.13-arm64.dmg", browser_download_url: dmgUrl },
        {
          name: zipAssetName,
          browser_download_url: zipDownloadUrl,
          digest: `sha256:${zipSha256}`,
          size: zipBytes.byteLength,
        },
      ],
    },
  ];

  // 2. Proactive ad-hoc build detection: skips zip download and falls back straight to allowlisted DMG link with reason
  {
    const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-adhoc-proactive-"));
    t.after(() => rmSync(dataDir, { recursive: true, force: true }));
    let zipFetchCount = 0;
    const squirrel = createFakeSquirrelAutoUpdater();
    const controller = new DesktopAutoUpdaterController({
      currentVersion: "0.3.12",
      platform: "darwin",
      arch: "arm64",
      isPackaged: true,
      dataDir,
      autoUpdater: squirrel,
      checkCodeSigningFn: async () => "adhoc_or_unsigned",
      fetchFn: async (input) => {
        if (String(input) === DESKTOP_GITHUB_RELEASES_API_URL) {
          return makeJsonResponse(releasePayload);
        }
        zipFetchCount += 1;
        return new Response(zipBytes, { status: 200 });
      },
    });
    t.after(() => controller.destroy());

    await controller.checkForUpdates();
    const machineState = controller.getState();
    assert.equal(machineState.status, "available");
    assert.equal(machineState.canAutoInstall, false);
    assert.equal(machineState.message, DESKTOP_SIGNING_REQUIRED_MESSAGE);
    assert.equal(machineState.downloadUrl, dmgUrl);

    const dl = await controller.downloadUpdate();
    assert.equal(dl.accepted, false);
    assert.equal(zipFetchCount, 0);
    assert.equal(squirrel.checkCount, 0);


  }

  // 3. Reactive Squirrel.Mac signature rejection: downgrades cleanly to DMG fallback instead of looping on Retry
  {
    const dataDir = mkdtempSync(join(tmpdir(), "cs-auto-updater-adhoc-reactive-"));
    t.after(() => rmSync(dataDir, { recursive: true, force: true }));
    const squirrel = createFakeSquirrelAutoUpdater({
      onCheck: (_feedUrl, emitter) => {
        queueMicrotask(() =>
          emitter.emit(
            "error",
            new Error(
              "Code signature at URL file:///tmp/CommonSwarm.app did not pass validation: code failed to satisfy specified code requirement(s)",
            ),
          ),
        );
      },
    });
    const controller = new DesktopAutoUpdaterController({
      currentVersion: "0.3.12",
      platform: "darwin",
      arch: "arm64",
      isPackaged: true,
      dataDir,
      autoUpdater: squirrel,
      checkCodeSigningFn: async () => "signed",
      fetchFn: async (input) => {
        if (String(input) === DESKTOP_GITHUB_RELEASES_API_URL) {
          return makeJsonResponse(releasePayload);
        }
        return new Response(zipBytes, { status: 200 });
      },
    });
    t.after(() => controller.destroy());

    await controller.checkForUpdates();
    assert.equal(controller.getState().canAutoInstall, true);

    const dl = await controller.downloadUpdate();
    assert.equal(dl.accepted, true);
    assert.equal(dl.completed, false);
    assert.equal(dl.state.status, "available");
    assert.equal(dl.state.canAutoInstall, false);
    assert.equal(dl.state.canRetry, false);
    assert.equal(dl.state.errorContext, "download");
    assert.equal(dl.state.message, DESKTOP_SIGNING_REQUIRED_MESSAGE);

    // Subsequent downloadUpdate refuses instead of looping on Retry
    const secondDl = await controller.downloadUpdate();
    assert.equal(secondDl.accepted, false);


  }
});

function drainFixture(mode: "embedded" | "external" = "embedded", holdScan = false) {
  const calls: string[] = [];
  let idle = false;
  let draining = false;
  let refuse: string | undefined;
  const host = {
    start: async () => ({ mode, state: "running" }),
    reserveShutdown: async () => () => {},
    getStatus: () => ({ mode, state: "running" }),
    isLocalOwnerAttached: () => true,
    openDrainConnection: async () => ({
      async call(method: string) {
        calls.push(method);
        if (method === "begin_drain") {
          if (refuse) {
            throw Object.assign(new Error('Method "begin_drain" is forbidden on owner.sock.'), { code: refuse });
          }
          draining = true;
        }
        if (method === "end_drain") draining = false;
        if (holdScan && draining && method === "drain_status") await new Promise(() => {});
        return { idle, draining };
      },
      close() { calls.push("close"); },
    }),
    stop: async () => { calls.push("stop"); },
    getVerifiedOwnerSocketPath: () => null,
    getOwnerAuthToken: () => null,
  } as unknown as EmbeddedHostSupervisor;
  return { host, calls, finish: () => { idle = true; }, refuse: (code: string) => { refuse = code; } };
}

test("Embedded quit offers Keep open first, then Keep waiting leaves the fence until idle", async () => {
  const f = drainFixture();
  const drain = new DesktopHostDrain(f.host);
  const commit = async () => { f.calls.push("quit"); };
  const keep = async (waiting: boolean) => { f.calls.push(waiting ? "wait" : "keep"); return false; };
  await drain.quit(keep, commit);
  assert.deepEqual(f.calls.splice(0), ["drain_status", "keep", "close"]);
  const first = drain.quit(async waiting => { f.calls.push(waiting ? "now" : "finish"); return true; }, commit);
  await new Promise(resolve => setImmediate(resolve));
  await drain.quit(keep, commit);
  assert.deepEqual(f.calls, ["drain_status", "finish", "begin_drain", "drain_status", "wait"]);
  f.finish();
  await first;
  assert.deepEqual(f.calls.splice(0).slice(-3), ["drain_status", "quit", "close"]);
  await drain.quit(keep, commit);
  assert.deepEqual(f.calls, ["drain_status", "begin_drain", "drain_status", "quit", "close"]);
});

test("Second Cmd+Q → Quit now commits the original quit immediately during a slow scan", async () => {
  const f = drainFixture("embedded", true);
  const drain = new DesktopHostDrain(f.host);
  const confirm = async (waiting: boolean) => { f.calls.push(waiting ? "now" : "finish"); return true; };
  const first = drain.quit(confirm, async () => { f.calls.push("quit"); });
  await new Promise(resolve => setImmediate(resolve));
  await drain.quit(confirm, async () => { f.calls.push("wrong commit"); });
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(f.calls, ["drain_status", "finish", "begin_drain", "drain_status", "now", "quit", "close"]);
  await first;
});

test("External quit detaches directly and update restores admission, with fallback only on older hosts", async t => {
  const f = drainFixture("external");
  const drain = new DesktopHostDrain(f.host);
  const commit = async () => { f.calls.push("detach"); };
  await drain.quit(async () => assert.fail("external host quit dialog"), commit);
  assert.deepEqual(f.calls.splice(0), ["detach"]);
  const installing = drain.update(commit, () => {});
  await new Promise(resolve => setImmediate(resolve));
  await drain.quit(async waiting => waiting, async () => assert.fail("must keep the update commit"));
  assert.equal(await installing, true);
  assert.deepEqual(f.calls.splice(0), ["begin_drain", "drain_status", "detach", "end_drain", "close"]);
  f.finish();
  await drain.update(commit, () => {});
  assert.deepEqual(f.calls.splice(0), ["begin_drain", "drain_status", "detach", "end_drain", "close"]);
  const log = t.mock.method(console, "info", () => {});
  for (const code of ["ipc_method_forbidden", "unknown_method"]) {
    f.refuse(code);
    await drain.update(commit, () => {});
    assert.deepEqual(f.calls.splice(0), ["begin_drain", "detach", "close"]);
  }
  assert.equal(log.mock.callCount(), 1);
  assert.deepEqual(log.mock.calls[0].arguments, ["External host does not support drain. Detaching for update."]);
  f.refuse("owner_auth_required");
  await assert.rejects(drain.update(commit, () => {}), { code: "owner_auth_required" });
  const embedded = drainFixture();
  embedded.refuse("unknown_method");
  await assert.rejects(new DesktopHostDrain(embedded.host).update(commit, () => {}), { code: "unknown_method" });
  assert.ok(!f.calls.includes("detach"));
});
