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
import test from "node:test";
import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_EVENT_CHANNELS,
  DESKTOP_IPC_CHANNELS,
} from "../apps/desktop/src/constants.ts";
import {
  buildDesktopApplicationMenuTemplate,
  installDesktopApplicationMenu,
  type DesktopMenuItemTemplate,
} from "../apps/desktop/src/desktop-menu.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import {
  createInitialDesktopUpdateState,
  reduceDesktopUpdateStateOnCheckFailure,
  reduceDesktopUpdateStateOnCheckStart,
  reduceDesktopUpdateStateOnDownloadComplete,
  reduceDesktopUpdateStateOnDownloadFailure,
  reduceDesktopUpdateStateOnDownloadLost,
  reduceDesktopUpdateStateOnDownloadProgress,
  reduceDesktopUpdateStateOnDownloadStart,
  reduceDesktopUpdateStateOnInstallFailure,
  reduceDesktopUpdateStateOnNoUpdate,
  reduceDesktopUpdateStateOnUpdateAvailable,
  resolveNotAppliedInstallVersion,
  shouldBroadcastDownloadProgress,
  type DesktopUpdateState,
} from "../apps/desktop/src/desktop-update-machine.ts";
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
} from "../apps/desktop/src/desktop-updates.ts";
import { startDesktopApplication, type ElectronAppRuntimeLike } from "../apps/desktop/src/main.ts";
import type { IpcFrameLike } from "../apps/desktop/src/ipc-guard.ts";
import type { ElectronSafeStoragePort } from "../apps/desktop/src/safe-storage.ts";
import {
  applyDesktopAppInfo,
  applyDesktopUpdateCheckResult,
  applyDesktopUpdateState,
  canCheckAppUpdates,
  checkWebBuildUpdate,
  createInitialAppUpdatesState,
  handleUpdateExternalLinkClick,
  isAllowedUpdateExternalUrl,
  resolveDesktopUpdateAction,
  resolveDesktopUpdateNotice,
} from "../apps/web/src/shell/app-version-updates.ts";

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

test("desktop-updates: fail-closed URL allowlist matches across main process and renderer", () => {
  const allowed = [
    "https://commonswarm.com/download",
    "https://github.com/yulanventures/commonswarm-app/releases",
    "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.5",
    "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.6-arm64.dmg",
    "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.6.dmg",
  ];
  for (const url of allowed) {
    assert.equal(isAllowedDesktopUpdateUrl(url), true, `main should allow ${url}`);
    assert.equal(isAllowedUpdateExternalUrl(url), true, `renderer should allow ${url}`);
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
    assert.equal(isAllowedUpdateExternalUrl(url), false, `renderer must reject ${url}`);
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

test("DesktopHost IPC: APP_GET_INFO, APP_CHECK_UPDATES single-flight, and fail-closed APP_OPEN_UPDATE_URL", async (t) => {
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

  // Untrusted frame rejected on all three channels
  for (const ch of [
    DESKTOP_IPC_CHANNELS.APP_GET_INFO,
    DESKTOP_IPC_CHANNELS.APP_CHECK_UPDATES,
    DESKTOP_IPC_CHANNELS.APP_OPEN_UPDATE_URL,
  ]) {
    const res = await host.handleIpc(ch, { senderFrame: untrustedFrame }, ch === DESKTOP_IPC_CHANNELS.APP_OPEN_UPDATE_URL ? { url: DESKTOP_DOWNLOAD_PAGE_URL } : undefined);
    assert.equal(res.ok, false);
    assert.equal(res.error.code, "untrusted_frame");
  }

  // APP_GET_INFO returns version + bundled engine commit
  const infoRes = await host.handleIpc(DESKTOP_IPC_CHANNELS.APP_GET_INFO, { senderFrame: mainFrame });
  assert.equal(infoRes.ok, true);
  assert.equal((infoRes.data as { appVersion: string }).appVersion, "0.3.5");
  assert.equal((infoRes.data as { engineBundled: boolean }).engineBundled, true);
  assert.equal((infoRes.data as { engineCommit: string }).engineCommit, commit);
  assert.equal((infoRes.data as { arch: string }).arch, "arm64");

  // Concurrent APP_CHECK_UPDATES calls coalesce to one outbound fetch
  const [c1, c2] = await Promise.all([
    host.handleIpc(DESKTOP_IPC_CHANNELS.APP_CHECK_UPDATES, { senderFrame: mainFrame }),
    host.handleIpc(DESKTOP_IPC_CHANNELS.APP_CHECK_UPDATES, { senderFrame: mainFrame }),
  ]);
  assert.equal(fetchCount, 1);
  assert.equal(c1.ok, true);
  assert.equal(c2.ok, true);
  assert.equal((c1.data as { status: string }).status, "update_available");

  // APP_OPEN_UPDATE_URL fails closed on arbitrary https:// URLs
  const badUrlRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.APP_OPEN_UPDATE_URL,
    { senderFrame: mainFrame },
    { url: "https://example.com/not-commonswarm.dmg" },
  );
  assert.equal(badUrlRes.ok, false);
  assert.equal(badUrlRes.error.code, "invalid_update_url");
  assert.equal(openedExternal.length, 0);

  // APP_OPEN_UPDATE_URL opens allowlisted DMG URL
  const goodUrl =
    "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.6-arm64.dmg";
  const goodUrlRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.APP_OPEN_UPDATE_URL,
    { senderFrame: mainFrame },
    { url: goodUrl },
  );
  assert.equal(goodUrlRes.ok, true);
  assert.deepEqual(openedExternal, [goodUrl]);
});

test("macOS application menu wires CommonSwarm -> Check for Updates… to renderer event and window focus", async (t) => {
  const darwinTemplate = buildDesktopApplicationMenuTemplate({
    appName: "CommonSwarm",
    platform: "darwin",
    onCheckForUpdates: () => {},
  });
  const appSubmenu = darwinTemplate[0]?.submenu ?? [];
  assert.equal(darwinTemplate[0]?.label, "CommonSwarm");
  assert.ok(appSubmenu.some((item) => item.label === "Check for Updates…"));
  assert.ok(darwinTemplate.some((item) => item.label === "Edit"));
  assert.ok(darwinTemplate.some((item) => item.label === "View"));
  assert.ok(darwinTemplate.some((item) => item.label === "Window"));

  const linuxTemplate = buildDesktopApplicationMenuTemplate({
    appName: "CommonSwarm",
    platform: "linux",
    onCheckForUpdates: () => {},
  });
  const helpSubmenu = linuxTemplate.find((item) => item.label === "Help")?.submenu ?? [];
  assert.ok(helpSubmenu.some((item) => item.label === "Check for Updates…"));

  // End-to-end through startDesktopApplication
  const userDataDir = mkdtempSync(join(tmpdir(), "cs-desktop-menu-main-"));
  t.after(() => rmSync(userDataDir, { recursive: true, force: true }));

  let installedTemplate: readonly DesktopMenuItemTemplate[] = [];
  const sentEvents: Array<{ channel: string; data: unknown }> = [];
  let focusCalls = 0;
  let showCalls = 0;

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
    shell: { openExternal: async () => {} },
    dialog: { showSaveDialog: async () => ({ canceled: true }) },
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
  });
  t.after(() => host.destroy());

  const checkItem = installedTemplate[0]?.submenu?.find((item) => item.label === "Check for Updates…");
  assert.ok(checkItem?.click, "Check for Updates… menu item must be clickable");
  checkItem.click();

  assert.equal(showCalls, 1);
  assert.equal(focusCalls, 1);
  assert.equal(sentEvents.length, 1);
  assert.equal(sentEvents[0]!.channel, DESKTOP_EVENT_CHANNELS.CHECK_UPDATES_REQUESTED);
  assert.equal((sentEvents[0]!.data as { source: string }).source, "menu");

  // installDesktopApplicationMenu no-ops safely when menuApi is omitted
  assert.equal(installDesktopApplicationMenu(undefined, { onCheckForUpdates: () => {} }), false);
});

test("renderer app-version-updates: trusted external update clicks, state reducers, and web build check", async () => {
  const opened: string[] = [];
  const fakeWin = {
    commonswarmDesktop: {
      getAppInfo: async () => ({ ok: true, data: {} }),
      checkForUpdates: async () => ({ ok: true, data: {} }),
      openUpdateUrl: async (url: string) => {
        opened.push(url);
        return { ok: true, data: { opened: true } };
      },
      onCheckForUpdatesRequested: () => () => {},
    },
  };

  const goodUrl =
    "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.6/CommonSwarm-0.3.6-arm64.dmg";

  // Untrusted click rejected
  let prevented = false;
  assert.equal(
    handleUpdateExternalLinkClick(
      { isTrusted: false, button: 0, preventDefault: () => { prevented = true; } },
      goodUrl,
      { win: fakeWin },
    ),
    false,
  );
  assert.equal(prevented, false);
  assert.equal(opened.length, 0);

  // Non-allowlisted URL always calls preventDefault and never opens
  prevented = false;
  assert.equal(
    handleUpdateExternalLinkClick(
      { isTrusted: true, button: 0, preventDefault: () => { prevented = true; } },
      "https://evil.example/CommonSwarm-0.3.6-arm64.dmg",
      { win: fakeWin },
    ),
    false,
  );
  assert.equal(prevented, true);
  assert.equal(opened.length, 0);

  // Trusted primary click on allowlisted URL invokes openUpdateUrl once
  prevented = false;
  assert.equal(
    handleUpdateExternalLinkClick(
      { isTrusted: true, button: 0, preventDefault: () => { prevented = true; } },
      goodUrl,
      { win: fakeWin },
    ),
    true,
  );
  assert.equal(prevented, true);
  assert.deepEqual(opened, [goodUrl]);

  // State reducers sanitize output URLs and shorten commit SHA
  const initial = createInitialAppUpdatesState({ runtime: "desktop", appVersion: "0.3.5" });
  const withInfo = applyDesktopAppInfo(initial, {
    appVersion: "0.3.5",
    engineBundled: true,
    engineCommit: "31d0c2fb51335ffd52a1d36fb2c1c6f3e4d404ea",
    engineSha256: "a".repeat(64),
    platform: "darwin",
    arch: "arm64",
    releasesUrl: DESKTOP_GITHUB_RELEASES_WEB_URL,
    downloadPageUrl: DESKTOP_DOWNLOAD_PAGE_URL,
  });
  assert.equal(withInfo.engineCommit, "31d0c2fb5133");
  const withUpdate = applyDesktopUpdateCheckResult(withInfo, {
    status: "update_available",
    currentVersion: "0.3.5",
    latestVersion: "0.3.6",
    releaseTag: "desktop-v0.3.6",
    downloadUrl: "https://evil.example/spoof.dmg",
    releaseUrl: "https://evil.example/spoof",
    assetName: "CommonSwarm-0.3.6-arm64.dmg",
    arch: "arm64",
    checkedAt: "2026-12-05T13:30:00.000Z",
    errorMessage: null,
  });
  assert.equal(withUpdate.downloadUrl, DESKTOP_DOWNLOAD_PAGE_URL);
  assert.equal(withUpdate.releaseUrl, DESKTOP_GITHUB_RELEASES_WEB_URL);

  // Web build update checker
  const runningHtml = '<div id="root"></div><script src="/app/assets/index-AAA.js"></script>';
  const newerHtml = '<div id="root"></div><script src="/app/assets/index-BBB.js"></script>';
  const sameRes = await checkWebBuildUpdate({
    base: "/app/",
    runningAssets: "/app/assets/index-AAA.js",
    fetchPage: async () => runningHtml,
  });
  assert.equal(sameRes.status, "up_to_date");

  const newerRes = await checkWebBuildUpdate({
    base: "/app/",
    runningAssets: "/app/assets/index-AAA.js",
    fetchPage: async () => newerHtml,
  });
  assert.equal(newerRes.status, "update_available");

  const failRes = await checkWebBuildUpdate({
    base: "/app/",
    runningAssets: "/app/assets/index-AAA.js",
    fetchPage: async () => "<html><body>Sign in</body></html>",
  });
  assert.equal(failRes.status, "error");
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

test("desktop-update-machine: deterministic state transitions, progress throttling, install-record recovery, and Rosetta arm64 upgrade", async () => {
  let state = createInitialDesktopUpdateState({
    currentVersion: "0.3.12",
    runtimeInfo: { hostArch: "arm64", appArch: "x64", runningUnderArm64Translation: true },
    enabled: true,
    nativeUpdaterSupported: true,
    releaseUrl: DESKTOP_GITHUB_RELEASES_WEB_URL,
    downloadUrl: DESKTOP_DOWNLOAD_PAGE_URL,
  });
  assert.equal(state.status, "idle");
  assert.equal(state.runningUnderArm64Translation, true);

  state = reduceDesktopUpdateStateOnCheckStart(state, "2026-12-07T15:00:00.000Z");
  assert.equal(state.status, "checking");

  state = reduceDesktopUpdateStateOnUpdateAvailable(
    state,
    {
      version: "0.3.13",
      releaseTag: "desktop-v0.3.13",
      releaseUrl: "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.13",
      downloadUrl: "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/CommonSwarm-0.3.13-arm64.dmg",
      assetName: "CommonSwarm-0.3.13-arm64.dmg",
      zipAssetName: "CommonSwarm-0.3.13-arm64-mac.zip",
      canAutoInstall: true,
    },
    "2026-12-07T15:00:01.000Z",
  );
  assert.equal(state.status, "available");
  assert.equal(state.availableVersion, "0.3.13");
  assert.equal(state.canAutoInstall, true);

  state = reduceDesktopUpdateStateOnDownloadStart(state);
  assert.equal(state.status, "downloading");
  assert.equal(state.downloadPercent, 0);
  assert.equal(shouldBroadcastDownloadProgress(state, 5), false);
  assert.equal(shouldBroadcastDownloadProgress(state, 10), true);

  state = reduceDesktopUpdateStateOnDownloadProgress(state, 42);
  assert.equal(state.downloadPercent, 42);
  assert.equal(shouldBroadcastDownloadProgress(state, 49), false);
  assert.equal(shouldBroadcastDownloadProgress(state, 50), true);
  assert.equal(shouldBroadcastDownloadProgress(state, 100), true);

  const failedDownload = reduceDesktopUpdateStateOnDownloadFailure(state, "Checksum mismatch");
  assert.equal(failedDownload.status, "available");
  assert.equal(failedDownload.errorContext, "download");
  assert.equal(failedDownload.canRetry, true);

  state = reduceDesktopUpdateStateOnDownloadComplete(state, "0.3.13");
  assert.equal(state.status, "downloaded");
  assert.equal(state.downloadedVersion, "0.3.13");
  assert.equal(state.downloadPercent, 100);

  // Check failure or no-update preserves already-downloaded build
  const afterCheckFail = reduceDesktopUpdateStateOnCheckFailure(state, "offline", "2026-12-07T15:05:00.000Z");
  assert.equal(afterCheckFail.status, "downloaded");
  assert.equal(afterCheckFail.downloadedVersion, "0.3.13");

  const afterNoUpdate = reduceDesktopUpdateStateOnNoUpdate(state, "2026-12-07T15:06:00.000Z");
  assert.equal(afterNoUpdate.status, "downloaded");

  const afterInstallFail = reduceDesktopUpdateStateOnInstallFailure(state, "macOS refused restart");
  assert.equal(afterInstallFail.status, "downloaded");
  assert.equal(afterInstallFail.errorContext, "install");
  assert.equal(afterInstallFail.canRetry, true);

  const afterLost = reduceDesktopUpdateStateOnDownloadLost(state);
  assert.equal(afterLost.status, "available");
  assert.equal(afterLost.downloadedVersion, null);

  assert.equal(
    resolveNotAppliedInstallVersion({ fromVersion: "0.3.12", targetVersion: "0.3.13" }, "0.3.12"),
    "0.3.13",
  );
  assert.equal(
    resolveNotAppliedInstallVersion({ fromVersion: "0.3.12", targetVersion: "0.3.13" }, "0.3.13"),
    null,
  );
  assert.equal(resolveEffectiveTargetArch("x64", true), "arm64");
  assert.equal(resolveEffectiveTargetArch("x64", false), "x64");

  // Rosetta Intel install on 0.3.12 upgrades to native arm64 build when 0.3.12 arm64 zip is published
  const rosettaRes = await checkDesktopUpdates({
    currentVersion: "0.3.12",
    arch: "x64",
    runningUnderArm64Translation: true,
    fetchFn: async () =>
      makeJsonResponse([
        {
          tag_name: "desktop-v0.3.12",
          draft: false,
          prerelease: false,
          html_url: "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.12",
          assets: [
            {
              name: "CommonSwarm-0.3.12-arm64-mac.zip",
              browser_download_url:
                "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.12/CommonSwarm-0.3.12-arm64-mac.zip",
              digest: `sha256:${"b".repeat(64)}`,
              size: 12345,
            },
          ],
        },
      ]),
  });
  assert.equal(rosettaRes.status, "update_available");
  assert.equal(rosettaRes.arch, "arm64");
  assert.equal(rosettaRes.zipAssetName, "CommonSwarm-0.3.12-arm64-mac.zip");
  assert.equal(rosettaRes.zipSha256, "b".repeat(64));
});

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

test("main.ts + DesktopHost IPC: APP_GET_UPDATE_STATE, APP_DOWNLOAD_UPDATE, APP_INSTALL_UPDATE, and unblocked before-quit on install", async (t) => {
  const userDataDir = mkdtempSync(join(tmpdir(), "cs-main-updater-ipc-"));
  t.after(() => rmSync(userDataDir, { recursive: true, force: true }));

  const zipBytes = Buffer.from("PK\x03\x04main-ipc-zip", "utf8");
  const zipSha = createHash("sha256").update(zipBytes).digest("hex");
  const zipAssetName = "CommonSwarm-0.3.13-arm64-mac.zip";
  const zipDownloadUrl = `https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/${zipAssetName}`;

  const handlers = new Map<string, (event: { senderFrame: IpcFrameLike }, payload?: unknown) => Promise<unknown>>();
  let beforeQuitListener: ((event?: { preventDefault?(): void }) => void) | null = null;
  let beforeQuitPrevented = false;
  const sentEvents: Array<{ channel: string; data: unknown }> = [];
  const mainFrame: IpcFrameLike = { url: `${DESKTOP_APP_ORIGIN}/index.html` };

  const squirrel = createFakeSquirrelAutoUpdater({
    onCheck: (_feedUrl, emitter) => {
      queueMicrotask(() => emitter.emit("update-downloaded"));
    },
    onQuitAndInstall: () => {
      beforeQuitListener?.({
        preventDefault: () => {
          beforeQuitPrevented = true;
        },
      });
    },
  });

  const electronRuntime: ElectronAppRuntimeLike = {
    app: {
      getName: () => "CommonSwarm",
      getVersion: () => "0.3.12",
      isPackaged: true,
      runningUnderARM64Translation: false,
      setAsDefaultProtocolClient: () => true,
      requestSingleInstanceLock: () => true,
      getPath: () => userDataDir,
      quit: () => {},
      on: (event: string, listener: any) => {
        if (event === "before-quit") beforeQuitListener = listener;
      },
    },
    autoUpdater: squirrel,
    platform: "darwin",
    arch: "arm64",
    ipcMain: {
      handle: (channel, listener) => {
        handlers.set(channel, listener as any);
      },
    },
    shell: { openExternal: async () => {} },
    dialog: { showSaveDialog: async () => ({ canceled: true }) },
    safeStorage: createFakeSafeStorage(),
    session: {
      webRequest: { onHeadersReceived: () => {} },
      clearStorageData: async () => {},
      clearCache: async () => {},
      on: () => {},
    },
    createBrowserWindow: () => ({
      webContents: {
        mainFrame,
        on: () => {},
        setWindowOpenHandler: () => {},
        send: (channel, data) => {
          sentEvents.push({ channel, data });
        },
      },
      loadURL: async () => {},
      focus: () => {},
    }),
  };

  const { host } = await startDesktopApplication({
    electron: electronRuntime,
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

  const invoke = async (channel: string, payload?: unknown) => {
    const fn = handlers.get(channel);
    assert.ok(fn, `missing handler for ${channel}`);
    return (await fn({ senderFrame: mainFrame }, payload)) as { ok: boolean; data?: any; error?: { code: string } };
  };

  // Strict IPC payload validation rejects unknown fields and bad expectedVersion
  const badState = await invoke(DESKTOP_IPC_CHANNELS.APP_GET_UPDATE_STATE, { extra: 1 });
  assert.equal(badState.ok, false);
  const badDl = await invoke(DESKTOP_IPC_CHANNELS.APP_DOWNLOAD_UPDATE, { extra: 1 });
  assert.equal(badDl.ok, false);
  const badInstall = await invoke(DESKTOP_IPC_CHANNELS.APP_INSTALL_UPDATE, { expectedVersion: "not-a-semver" });
  assert.equal(badInstall.ok, false);

  const initialStateRes = await invoke(DESKTOP_IPC_CHANNELS.APP_GET_UPDATE_STATE);
  assert.equal(initialStateRes.ok, true);
  assert.equal(initialStateRes.data.nativeUpdaterSupported, true);

  await invoke(DESKTOP_IPC_CHANNELS.APP_CHECK_UPDATES);
  const dlRes = await invoke(DESKTOP_IPC_CHANNELS.APP_DOWNLOAD_UPDATE);
  assert.equal(dlRes.ok, true);
  assert.equal(dlRes.data.completed, true);
  assert.equal(dlRes.data.state.status, "downloaded");
  assert.ok(sentEvents.some((e) => e.channel === DESKTOP_EVENT_CHANNELS.UPDATE_STATE_CHANGED));

  const installRes = await invoke(DESKTOP_IPC_CHANNELS.APP_INSTALL_UPDATE, { expectedVersion: "0.3.13" });
  assert.equal(installRes.ok, true);
  assert.equal(installRes.data.completed, true);
  assert.equal(squirrel.quitAndInstallCount, 1);
  assert.equal(beforeQuitPrevented, false, "before-quit must not call preventDefault after prepareForUpdateInstall");
});

test("renderer combined updater: applyDesktopUpdateState, resolveDesktopUpdateAction, and resolveDesktopUpdateNotice", () => {
  const webState = createInitialAppUpdatesState({ runtime: "web", appVersion: "0.3.12" });
  assert.equal(resolveDesktopUpdateAction(webState), "none");
  assert.equal(resolveDesktopUpdateNotice(webState), null);

  const desktopBase = createInitialAppUpdatesState({ runtime: "desktop", appVersion: "0.3.12" });
  const baseMachine = {
    enabled: true,
    nativeUpdaterSupported: true,
    canAutoInstall: true,
    status: "available" as const,
    currentVersion: "0.3.12",
    hostArch: "arm64",
    appArch: "arm64",
    runningUnderArm64Translation: false,
    availableVersion: "0.3.13",
    downloadedVersion: null,
    notAppliedVersion: null,
    downloadPercent: null,
    checkedAt: "2026-12-07T15:30:00.000Z",
    message: null,
    errorContext: null,
    canRetry: false,
    releaseTag: "desktop-v0.3.13",
    releaseUrl: "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.13",
    downloadUrl: "https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v0.3.13/CommonSwarm-0.3.13-arm64.dmg",
    assetName: "CommonSwarm-0.3.13-arm64.dmg",
    zipAssetName: "CommonSwarm-0.3.13-arm64-mac.zip",
  };

  // 1. Available with native auto-install -> in-app "Update" action
  const availableState = applyDesktopUpdateState(desktopBase, baseMachine);
  assert.equal(resolveDesktopUpdateAction(availableState), "download");
  assert.equal(canCheckAppUpdates(availableState), true);
  const availNotice = resolveDesktopUpdateNotice(availableState);
  assert.equal(availNotice?.primaryAction, "download");
  assert.equal(availNotice?.primaryLabel, "Update");
  assert.equal(availNotice?.text, "CommonSwarm v0.3.13 is available");

  // 2. Downloading -> busy progress notice, check disabled
  const downloadingState = applyDesktopUpdateState(availableState, {
    ...baseMachine,
    status: "downloading",
    downloadPercent: 42,
  });
  assert.equal(canCheckAppUpdates(downloadingState), false);
  const dlNotice = resolveDesktopUpdateNotice(downloadingState);
  assert.equal(dlNotice?.busy, true);
  assert.equal(dlNotice?.dismissible, false);
  assert.equal(dlNotice?.text, "Downloading CommonSwarm v0.3.13 (42%)");

  // 3. Downloaded -> "Restart to update"
  const downloadedState = applyDesktopUpdateState(downloadingState, {
    ...baseMachine,
    status: "downloaded",
    downloadedVersion: "0.3.13",
    downloadPercent: 100,
    canRetry: true,
  });
  assert.equal(resolveDesktopUpdateAction(downloadedState), "install");
  const readyNotice = resolveDesktopUpdateNotice(downloadedState);
  assert.equal(readyNotice?.primaryAction, "install");
  assert.equal(readyNotice?.primaryLabel, "Restart to update");
  assert.equal(readyNotice?.text, "CommonSwarm v0.3.13 is ready");

  // 4. Install error -> "Retry restart"
  const installErrState = applyDesktopUpdateState(downloadedState, {
    ...baseMachine,
    status: "downloaded",
    downloadedVersion: "0.3.13",
    downloadPercent: 100,
    errorContext: "install",
    message: "macOS refused restart",
    canRetry: true,
  });
  const errNotice = resolveDesktopUpdateNotice(installErrState);
  assert.equal(errNotice?.primaryAction, "install");
  assert.equal(errNotice?.primaryLabel, "Retry restart");

  // 5. Legacy DMG-only release (canAutoInstall: false) -> external allowlisted download fallback
  const legacyState = applyDesktopUpdateState(desktopBase, {
    ...baseMachine,
    canAutoInstall: false,
    zipAssetName: null,
  });
  assert.equal(resolveDesktopUpdateAction(legacyState), "external");
  const legacyNotice = resolveDesktopUpdateNotice(legacyState);
  assert.equal(legacyNotice?.primaryAction, "external");
  assert.equal(legacyNotice?.primaryLabel, "Download");
  assert.equal(legacyNotice?.downloadUrl, baseMachine.downloadUrl);
});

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

test("DesktopAutoUpdaterController + renderer: ad-hoc signing and Squirrel signature errors fall back cleanly to DMG download without Retry loops", async (t) => {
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

    const viewState = applyDesktopUpdateState(
      createInitialAppUpdatesState({ runtime: "desktop", appVersion: "0.3.12" }),
      machineState,
    );
    assert.equal(resolveDesktopUpdateAction(viewState), "external");
    const notice = resolveDesktopUpdateNotice(viewState);
    assert.equal(notice?.primaryAction, "external");
    assert.equal(notice?.primaryLabel, "Download");
    assert.equal(notice?.downloadUrl, dmgUrl);
    assert.equal(notice?.text, DESKTOP_SIGNING_REQUIRED_MESSAGE);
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

    const viewState = applyDesktopUpdateState(
      createInitialAppUpdatesState({ runtime: "desktop", appVersion: "0.3.12" }),
      dl.state,
    );
    assert.equal(resolveDesktopUpdateAction(viewState), "external");
    const notice = resolveDesktopUpdateNotice(viewState);
    assert.equal(notice?.primaryAction, "external");
    assert.equal(notice?.primaryLabel, "Download");
    assert.equal(notice?.downloadUrl, dmgUrl);
    assert.equal(notice?.text, DESKTOP_SIGNING_REQUIRED_MESSAGE);
  }
});
