import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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
  DESKTOP_DOWNLOAD_PAGE_URL,
  DESKTOP_GITHUB_RELEASES_API_URL,
  DESKTOP_GITHUB_RELEASES_WEB_URL,
  checkDesktopUpdates,
  compareSemver,
  expectedMacDmgAssetName,
  isAllowedDesktopUpdateUrl,
  parseDesktopReleaseTag,
  readBundledEngineSummary,
} from "../apps/desktop/src/desktop-updates.ts";
import { startDesktopApplication, type ElectronAppRuntimeLike } from "../apps/desktop/src/main.ts";
import type { IpcFrameLike } from "../apps/desktop/src/ipc-guard.ts";
import type { ElectronSafeStoragePort } from "../apps/desktop/src/safe-storage.ts";
import {
  applyDesktopAppInfo,
  applyDesktopUpdateCheckResult,
  checkWebBuildUpdate,
  createInitialAppUpdatesState,
  handleUpdateExternalLinkClick,
  isAllowedUpdateExternalUrl,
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
