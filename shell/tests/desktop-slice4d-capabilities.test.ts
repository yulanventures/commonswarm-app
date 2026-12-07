import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import { homedir, tmpdir } from "node:os";
import { join, sep } from "node:path";
import test from "node:test";

import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_IPC_CHANNELS,
} from "../apps/desktop/src/constants.ts";
import {
  computePreparedServerRuntimeIdentity,
  enableDesktopCompileCache,
  resolveVersionedCompileCacheDir,
  seedPreparedServerCompileCache,
} from "../apps/desktop/src/compile-cache.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import {
  DesktopDeviceManager,
  DevicePanelSecurityError,
  assertSafeDeviceOpenUrl,
  assertValidSimulatorDeviceId,
  parseAdbDevicesOutput,
  parseSimctlDevicesJson,
} from "../apps/desktop/src/device-panel.ts";
import {
  applyLinuxSecretStorageSwitch,
  normalizeLinuxPasswordStorePreference,
  resolveLinuxPasswordStoreSwitch,
} from "../apps/desktop/src/linux-secret-storage.ts";
import {
  MACOS_PERMISSION_SETTINGS_URLS,
  getDesktopPermissionsSnapshot,
  isAllowedMacOsSettingsUrl,
  openMacOsPermissionSettings,
  parseMacOsPermissionKind,
  requestDesktopPermission,
} from "../apps/desktop/src/macos-permissions.ts";
import {
  DesktopPreviewManager,
  PreviewSecurityError,
  buildPreviewGuestCsp,
  createPreviewGuestWebPreferences,
  fetchPinnedPreviewResource,
  installPreviewGuestGuards,
  isAllowedPreviewGuestNavigation,
  isAllowedPreviewRequestForTab,
  isAllowedPreviewWebSocketForTab,
  validatePreviewTargetUrl,
  verifyPreviewTargetWithDns,
  type PreviewGuestViewLike,
} from "../apps/desktop/src/preview-panel.ts";
import {
  DesktopPrefsStore,
  DesktopStorageSecurityError,
  assertSafeStorageStrong,
  type ElectronSafeStoragePort,
} from "../apps/desktop/src/safe-storage.ts";
import {
  LocalVoiceInputController,
  createBrowserLocalSpeechRecognizer,
  type LocalSpeechRecognizerPort,
} from "../apps/web/src/speech/voice-input.ts";
import { fitDeviceFrame } from "../apps/web/upstream/src/components/device/deviceFrameLayout.ts";
import { buildBundledEngineSpawnSpec } from "../../src/host/engine-adapter/embedded-launcher.js";

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function makeFakeSafeStorage(): ElectronSafeStoragePort {
  return {
    isEncryptionAvailable: () => true,
    getSelectedStorageBackend: () => "gnome_libsecret",
    encryptString: (plain) => Buffer.from(`enc:${plain}`, "utf8"),
    decryptString: (buf) => buf.toString("utf8").replace(/^enc:/, ""),
  };
}

function makeSignedInDesktopHost(options: {
  readonly dataDir: string;
  readonly platform?: NodeJS.Platform;
  readonly previewDnsResolver?: (hostname: string) => Promise<readonly { readonly address: string; readonly family: number }[]>;
  readonly createPreviewGuestView?: (input: {
    readonly tabId: string;
    readonly threadId: string;
    readonly webPreferences: ReturnType<typeof createPreviewGuestWebPreferences>;
  }) => PreviewGuestViewLike | null;
  readonly deviceCommandRunner?: ConstructorParameters<typeof DesktopDeviceManager>[0]["runner"];
  readonly systemPreferences?: {
    getMediaAccessStatus?: (mediaType: "microphone" | "screen") => string;
    askForMediaAccess?: (mediaType: "microphone") => Promise<boolean>;
  };
  readonly openExternal?: (url: string) => Promise<void> | void;
}) {
  const anonKey = `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.${Buffer.from(JSON.stringify({ role: "anon" })).toString("base64url")}.sig`;
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const openedUrls: string[] = [];
  const sessionA = {
    accessToken: "at_owner_a",
    refreshToken: "rt_owner_a",
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: "00000000-0000-4000-8000-000000000001", email: "owner@example.com", displayName: "Owner" },
  };
  const goTrue = {
    buildPkceAuthorizeUrl: ({
      provider,
      redirectTo,
      codeChallenge,
      state,
    }: {
      provider: string;
      redirectTo: string;
      codeChallenge: string;
      state: string;
    }) => {
      const u = new URL("https://api.commonswarm.com/auth/v1/authorize");
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("code_challenge_method", "s256");
      u.searchParams.set("state", state);
      return u.toString();
    },
    exchangePkceCode: async () => sessionA,
    verifyUser: async () => sessionA.user,
    refreshSession: async () => sessionA,
    signOutLocal: async () => ({ revoked: true }),
  };

  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey },
    safeStorage: makeFakeSafeStorage(),
    dataDir: options.dataDir,
    platform: options.platform ?? "darwin",
    trustedOrigins: [DESKTOP_APP_ORIGIN],
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      openedUrls.push(url);
      return options.openExternal?.(url);
    },
    goTrue,
    autoStartEmbeddedHost: false,
    previewDnsResolver: options.previewDnsResolver,
    createPreviewGuestView: options.createPreviewGuestView,
    deviceCommandRunner: options.deviceCommandRunner,
    systemPreferences: options.systemPreferences,
  });

  const signInAndSelectWorkspace = async (workspaceId: string) => {
    await host.initialize();
    const begin = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH,
      { senderFrame: mainFrame },
      { provider: "github", purpose: "signed-out" },
    );
    assert.equal(begin.ok, true, JSON.stringify(begin));
    const authUrl = new URL(openedUrls.pop()!);
    const cbRes = await fetch(
      `${authUrl.searchParams.get("redirect_to")!}?code=ok&state=${encodeURIComponent(authUrl.searchParams.get("state")!)}`,
    );
    assert.equal(cbRes.status, 200);
    const snap = host.getAuthStateSnapshot();
    const setWs = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE,
      { senderFrame: mainFrame },
      {
        context: {
          loginId: snap.activeAccount!.loginId,
          workspaceId: null,
          viewGeneration: snap.viewGeneration,
        },
        workspaceId,
      },
    );
    assert.equal(setWs.ok, true);
    const live = host.getAuthStateSnapshot();
    return {
      loginId: live.activeAccount!.loginId,
      workspaceId: live.activeWorkspaceId,
      viewGeneration: live.viewGeneration,
    };
  };

  return { host, mainFrame, openedUrls, signInAndSelectWorkspace };
}

test("Slice 4d Preview URL/IP/DNS allowlist blocks SSRF, metadata, private IPs, and disallowed schemes", async () => {
  // Allowed public HTTPS + explicit loopback dev-server ports
  assert.equal(validatePreviewTargetUrl("https://commonswarm.com/docs").targetClass, "public_https");
  assert.equal(validatePreviewTargetUrl("https://example.com:443/app").targetClass, "public_https");
  assert.equal(validatePreviewTargetUrl("http://127.0.0.1:3000/").targetClass, "loopback_dev");
  assert.equal(validatePreviewTargetUrl("http://localhost:5173/dashboard").targetClass, "loopback_dev");
  assert.equal(validatePreviewTargetUrl("https://[::1]:8443/").targetClass, "loopback_dev");

  // Hard-denied protocols, credentials, privileged ports, metadata, RFC1918, obfuscated IPs
  const blockedUrls = [
    "file:///etc/passwd",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "blob:https://commonswarm.com/abc",
    "vbscript:msgbox(1)",
    "app://commonswarm/index.html",
    "commonswarm://auth/callback?code=1",
    "http://example.com/",
    "https://user:pass@example.com/",
    "https://example.com:8443/",
    "http://127.0.0.1/",
    "http://127.0.0.1:80/",
    "http://localhost:22/",
    "https://169.254.169.254/latest/meta-data/",
    `https://${["metadata", "google", "internal"].join(".")}/computeMetadata/v1/`,
    "https://[fd00:ec2::254]/latest/meta-data/",
    "https://[::ffff:169.254.169.254]/",
    "https://[::ffff:127.0.0.1]/",
    "https://10.0.0.1/",
    "https://172.16.0.1/",
    "https://192.168.1.1/",
    "https://100.64.0.1/",
    "https://0.0.0.0/",
    "https://redis/",
    "https://app.local/",
    `https://${["secret", "internal"].join(".")}/`,
    "http://0x7f000001:3000/",
    "http://2130706433:3000/",
  ];

  for (const url of blockedUrls) {
    assert.throws(
      () => validatePreviewTargetUrl(url),
      (err: unknown) => err instanceof PreviewSecurityError,
      `Expected blocked preview URL: ${url}`,
    );
  }

  // DNS resolution rejects private/metadata/mixed-record answers
  await assert.rejects(
    () =>
      verifyPreviewTargetWithDns("https://rebind.example.com/", async () => [
        { address: "93.184.216.34", family: 4 },
        { address: "169.254.169.254", family: 4 },
      ]),
    (err: unknown) => err instanceof PreviewSecurityError && err.code === "blocked_dns",
  );
  await assert.rejects(
    () =>
      verifyPreviewTargetWithDns("https://loopback-rebind.example.com/", async () => [
        { address: "127.0.0.1", family: 4 },
      ]),
    (err: unknown) => err instanceof PreviewSecurityError && err.code === "blocked_dns",
  );
  const resolved = await verifyPreviewTargetWithDns("https://public.example.com/", async () => [
    { address: "93.184.216.34", family: 4 },
  ]);
  assert.equal(resolved.targetClass, "public_https");
});

test("Slice 4d Preview guest isolation, redirect SSRF block, and automatic teardown on workspace/thread close", async (t) => {
  const root = makeTempDir("cs-slice4d-prev-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const createdViews: Array<{
    readonly tabId: string;
    readonly webPreferences: ReturnType<typeof createPreviewGuestWebPreferences>;
    destroyed: boolean;
    storageCleared: boolean;
    cacheCleared: boolean;
    willNavigateListeners: Array<(ev: { preventDefault(): void }, url: string) => void>;
    willRedirectListeners: Array<(ev: { preventDefault(): void }, url: string) => void>;
    windowOpenHandler: ((details: { url: string }) => { action: "deny" }) | null;
    permissionResult: boolean | null;
    downloadCancelled: boolean;
    injectedHeaders: Record<string, string[]> | null;
  }> = [];

  let pauseDnsOnce = false;
  let notifyDnsEntered: (() => void) | null = null;
  let releaseDns: (() => void) | null = null;

  const { host, mainFrame, signInAndSelectWorkspace } = makeSignedInDesktopHost({
    dataDir: root,
    previewDnsResolver: async () => {
      if (pauseDnsOnce) {
        pauseDnsOnce = false;
        notifyDnsEntered?.();
        await new Promise<void>((resolveGate) => {
          releaseDns = resolveGate;
        });
      }
      return [{ address: "93.184.216.34", family: 4 }];
    },
    createPreviewGuestView: ({ tabId, webPreferences }) => {
      const record = {
        tabId,
        webPreferences,
        destroyed: false,
        storageCleared: false,
        cacheCleared: false,
        willNavigateListeners: [] as Array<(ev: { preventDefault(): void }, url: string) => void>,
        willRedirectListeners: [] as Array<(ev: { preventDefault(): void }, url: string) => void>,
        windowOpenHandler: null as ((details: { url: string }) => { action: "deny" }) | null,
        permissionResult: null as boolean | null,
        downloadCancelled: false,
        injectedHeaders: null as Record<string, string[]> | null,
        beforeRequestHandler: null as
          | ((
              details: { url: string; resourceType?: string },
              callback: (response: { cancel?: boolean }) => void,
            ) => void)
          | null,
      };
      createdViews.push(record);
      return {
        webContents: {
          session: {
            setPermissionRequestHandler: (handler) => {
              handler?.({}, "media", (granted) => {
                record.permissionResult = granted;
              });
            },
            setPermissionCheckHandler: () => {},
            on: (_event, listener) => {
              listener({}, {
                cancel: () => {
                  record.downloadCancelled = true;
                },
              });
            },
            webRequest: {
              onBeforeRequest: (listener) => {
                record.beforeRequestHandler = listener;
              },
              onHeadersReceived: (listener) => {
                listener({ url: "https://example.com/", responseHeaders: {} }, (resp) => {
                  record.injectedHeaders = resp.responseHeaders;
                });
              },
            },
            clearStorageData: async () => {
              record.storageCleared = true;
            },
            clearCache: async () => {
              record.cacheCleared = true;
            },
          },
          loadURL: async () => {},
          destroy: () => {
            record.destroyed = true;
          },
          isDestroyed: () => record.destroyed,
          on: (event: string, listener: (...args: unknown[]) => void) => {
            if (event === "will-navigate") {
              record.willNavigateListeners.push(listener as (ev: { preventDefault(): void }, url: string) => void);
            } else if (event === "will-redirect") {
              record.willRedirectListeners.push(listener as (ev: { preventDefault(): void }, url: string) => void);
            }
          },
          setWindowOpenHandler: (handler) => {
            record.windowOpenHandler = handler;
          },
        },
        destroy: () => {
          record.destroyed = true;
        },
      };
    },
  });
  t.after(() => host.destroy());

  const ws1Ctx = await signInAndSelectWorkspace("ws-1");

  // Untrusted frame MUST be rejected
  const untrustedRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.PREVIEW_OPEN,
    { senderFrame: { url: "https://evil.example.com/" } },
    { context: ws1Ctx, threadId: "thr-1", url: "https://example.com/" },
  );
  assert.equal(untrustedRes.ok, false);

  // Open public HTTPS preview tab
  const openRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.PREVIEW_OPEN,
    { senderFrame: mainFrame },
    { context: ws1Ctx, threadId: "thr-1", url: "https://example.com/app" },
  );
  assert.equal(openRes.ok, true);
  assert.equal(createdViews.length, 1);

  const view = createdViews[0]!;
  // Verify hardened guest webPreferences (zero preload, ephemeral non-persistent partition)
  assert.equal(view.webPreferences.contextIsolation, true);
  assert.equal(view.webPreferences.nodeIntegration, false);
  assert.equal(view.webPreferences.nodeIntegrationInWorker, false);
  assert.equal(view.webPreferences.nodeIntegrationInSubFrames, false);
  assert.equal(view.webPreferences.sandbox, true);
  assert.equal(view.webPreferences.webSecurity, true);
  assert.equal(view.webPreferences.webviewTag, false);
  assert.equal("preload" in view.webPreferences, false);
  assert.equal(view.webPreferences.partition.startsWith("persist:"), false);

  // Verify popup denial, permission denial, download cancel, strict CSP, and redirect SSRF block
  assert.deepEqual(view.windowOpenHandler?.({ url: "https://example.com/popup" }), { action: "deny" });
  assert.equal(view.permissionResult, false);
  assert.equal(view.downloadCancelled, true);
  const injectedCsp = view.injectedHeaders?.["Content-Security-Policy"]?.[0] ?? "";
  assert.match(injectedCsp, /default-src https:/);
  assert.match(injectedCsp, /connect-src https:;/);
  assert.doesNotMatch(injectedCsp, /\bwss?:/);
  assert.match(injectedCsp, /frame-src 'none'/);
  assert.match(injectedCsp, /frame-ancestors 'none'/);
  assert.match(injectedCsp, /upgrade-insecure-requests/);

  // Verify onBeforeRequest request guard explicitly cancels same-host public wss:443
  assert.ok(view.beforeRequestHandler, "installPreviewGuestGuards must register onBeforeRequest");
  let sameHostWssCancelled: boolean | undefined;
  view.beforeRequestHandler({ url: "wss://example.com/ws", resourceType: "webSocket" }, (resp) => {
    sameHostWssCancelled = resp.cancel;
  });
  assert.equal(sameHostWssCancelled, true, "onBeforeRequest MUST cancel same-host public wss:443");
  let sameHostWssExplicitPortCancelled: boolean | undefined;
  view.beforeRequestHandler({ url: "wss://example.com:443/ws", resourceType: "webSocket" }, (resp) => {
    sameHostWssExplicitPortCancelled = resp.cancel;
  });
  assert.equal(sameHostWssExplicitPortCancelled, true, "onBeforeRequest MUST cancel same-host public wss:443");

  let blockedLoopbackRedirect = false;
  view.willRedirectListeners[0]?.(
    {
      preventDefault: () => {
        blockedLoopbackRedirect = true;
      },
    },
    "http://127.0.0.1:3000/admin",
  );
  assert.equal(blockedLoopbackRedirect, true, "public HTTPS tab MUST block redirect to loopback dev server");

  let blockedCrossOriginNav = false;
  view.willNavigateListeners[0]?.(
    {
      preventDefault: () => {
        blockedCrossOriginNav = true;
      },
    },
    "https://other-origin.example.com/",
  );
  assert.equal(blockedCrossOriginNav, true, "guest must block unverified cross-origin navigation");

  let allowedSameOriginNav = false;
  view.willNavigateListeners[0]?.(
    {
      preventDefault: () => {
        allowedSameOriginNav = true;
      },
    },
    "https://example.com/docs",
  );
  assert.equal(allowedSameOriginNav, false);

  // Workspace switch MUST automatically tear down all preview tabs & clear ephemeral partitions!
  const switchRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE,
    { senderFrame: mainFrame },
    { context: ws1Ctx, workspaceId: "ws-2" },
  );
  assert.equal(switchRes.ok, true);
  assert.equal(view.destroyed, true);
  assert.equal(view.storageCleared, true);
  assert.equal(view.cacheCleared, true);

  const ws2Snap = host.getAuthStateSnapshot();
  const ws2Ctx = {
    loginId: ws2Snap.activeAccount!.loginId,
    workspaceId: ws2Snap.activeWorkspaceId,
    viewGeneration: ws2Snap.viewGeneration,
  };
  const afterSwitchList = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.PREVIEW_LIST,
    { senderFrame: mainFrame },
    { context: ws2Ctx },
  );
  assert.equal(afterSwitchList.ok, true);
  assert.deepEqual((afterSwitchList.data as { tabs: unknown[] }).tabs, []);

  // Mid-DNS workspace switch TOCTOU: tab opened during workspace switch MUST be torn down & refused!
  pauseDnsOnce = true;
  const dnsEntered = new Promise<void>((r) => {
    notifyDnsEntered = r;
  });
  const pendingOpen = host.handleIpc(
    DESKTOP_IPC_CHANNELS.PREVIEW_OPEN,
    { senderFrame: mainFrame },
    { context: ws2Ctx, threadId: "thr-race", url: "https://race.example.com/" },
  );
  await dnsEntered;
  const raceSwitch = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE,
    { senderFrame: mainFrame },
    { context: ws2Ctx, workspaceId: "ws-1" },
  );
  assert.equal(raceSwitch.ok, true);
  releaseDns?.();
  const raceOpenRes = await pendingOpen;
  assert.equal(raceOpenRes.ok, false);
  assert.equal(createdViews[1]?.destroyed, true, "TOCTOU tab created across workspace switch must be destroyed");
});

test("Slice 4d Device simulator panel enforces allowlisted argv, owner-initiated/broker gates, and teardown", async (t) => {
  const root = makeTempDir("cs-slice4d-dev-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  // Identifier & URL validation rejects flag injection and shell metacharacters
  assert.throws(() => assertValidSimulatorDeviceId("--help"), DevicePanelSecurityError);
  assert.throws(() => assertValidSimulatorDeviceId("-rf"), DevicePanelSecurityError);
  assert.throws(() => assertValidSimulatorDeviceId("id;rm -rf /"), DevicePanelSecurityError);
  assert.equal(assertValidSimulatorDeviceId("11111111-2222-3333-4444-555555555555"), "11111111-2222-3333-4444-555555555555");

  assert.throws(() => assertSafeDeviceOpenUrl("file:///etc/passwd"), DevicePanelSecurityError);
  assert.throws(() => assertSafeDeviceOpenUrl("https://example.com/?x=1;id"), DevicePanelSecurityError);
  assert.equal(assertSafeDeviceOpenUrl("http://127.0.0.1:3000/app"), "http://127.0.0.1:3000/app");

  // Direct remote_broker authority enforcement
  let brokerAuthorized = false;
  const manager = new DesktopDeviceManager({
    dataDir: root,
    platform: "darwin",
    verifyLiveBrokerAuthority: async () => brokerAuthorized,
    runner: async () => ({ stdout: '{"devices":{}}', stderr: "" }),
  });
  const scope = { loginId: "login-1", workspaceId: "ws-1", viewGeneration: 1 };
  await assert.rejects(
    () =>
      manager.openDevice({
        scope,
        threadId: "thr-1",
        deviceId: "SIM-1234",
        platform: "ios",
        initiator: "remote_broker",
      }),
    (err: unknown) => err instanceof DevicePanelSecurityError && err.code === "broker_authority_denied",
  );
  brokerAuthorized = true;
  const remoteSession = await manager.openDevice({
    scope,
    threadId: "thr-1",
    deviceId: "SIM-1234",
    platform: "ios",
    initiator: "remote_broker",
  });
  assert.equal(remoteSession.deviceId, "SIM-1234");
  assert.equal(manager.teardownThread("thr-1"), 1);

  // Full DesktopHost IPC integration with recorded allowlisted execFile args + PNG screenshot verification
  const recordedCommands: Array<{ readonly binary: string; readonly args: readonly string[] }> = [];
  const validPng = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    Buffer.from("fakepngpayload"),
  ]);
  const { host, mainFrame, signInAndSelectWorkspace } = makeSignedInDesktopHost({
    dataDir: root,
    platform: "darwin",
    deviceCommandRunner: async (binary, args) => {
      recordedCommands.push({ binary, args });
      if (binary === "xcrun" && args[1] === "list") {
        return {
          stdout: JSON.stringify({
            devices: {
              "com.apple.CoreSimulator.SimRuntime.iOS-18-0": [
                { udid: "SIM-IOS-01", name: "iPhone 16 Pro", state: "Shutdown", isAvailable: true },
              ],
            },
          }),
          stderr: "",
        };
      }
      if (binary === "adb" && args[0] === "devices") {
        return { stdout: "List of devices attached\nemulator-5554 device model:Pixel_8\n", stderr: "" };
      }
      if (binary === "xcrun" && args[1] === "io" && args[3] === "screenshot") {
        const outFile = args[5]!;
        writeFileSync(outFile, validPng);
      }
      return { stdout: "", stderr: "" };
    },
  });
  t.after(() => host.destroy());

  const ctx = await signInAndSelectWorkspace("ws-1");

  // Missing userInitiated MUST be refused
  const uninitiatedOpen = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.DEVICE_OPEN,
    { senderFrame: mainFrame },
    { context: ctx, threadId: "thr-dev-1", deviceId: "SIM-IOS-01", platform: "ios", userInitiated: false },
  );
  assert.equal(uninitiatedOpen.ok, false);

  const listRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.DEVICE_LIST,
    { senderFrame: mainFrame },
    { context: ctx, threadId: "thr-dev-1" },
  );
  assert.equal(listRes.ok, true);
  assert.equal((listRes.data as { devices: unknown[] }).devices.length, 2);

  const openRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.DEVICE_OPEN,
    { senderFrame: mainFrame },
    { context: ctx, threadId: "thr-dev-1", deviceId: "SIM-IOS-01", platform: "ios", name: "iPhone 16 Pro", userInitiated: true },
  );
  assert.equal(openRes.ok, true);

  const urlRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.DEVICE_OPEN_URL,
    { senderFrame: mainFrame },
    { context: ctx, threadId: "thr-dev-1", deviceId: "SIM-IOS-01", platform: "ios", url: "http://127.0.0.1:5173/", userInitiated: true },
  );
  assert.equal(urlRes.ok, true);

  const shotRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.DEVICE_SCREENSHOT,
    { senderFrame: mainFrame },
    { context: ctx, threadId: "thr-dev-1", deviceId: "SIM-IOS-01", platform: "ios", userInitiated: true },
  );
  assert.equal(shotRes.ok, true);
  assert.match((shotRes.data as { dataUrl: string }).dataUrl, /^data:image\/png;base64,/);

  // Verify screenshot temp file was cleaned up
  const shotCmd = recordedCommands.find((c) => c.binary === "xcrun" && c.args[3] === "screenshot");
  assert.ok(shotCmd);
  assert.equal(existsSync(shotCmd.args[5]!), false, "temporary screenshot file must be deleted after read");

  // Workspace switch automatically tears down attached device sessions
  await host.handleIpc(
    DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE,
    { senderFrame: mainFrame },
    { context: ctx, workspaceId: "ws-2" },
  );
  assert.equal(host.devicePanel.listAttachedSessions(ctx).length, 0);

  // Mirrored upstream deviceFrameLayout aspect helper works cleanly
  const dims = fitDeviceFrame(9 / 19.5, 400, 800, 16);
  assert.ok(dims.width > 0 && dims.height > 0 && dims.width <= 384);
  assert.equal(parseSimctlDevicesJson('{"devices":{}}').length, 0);
  assert.equal(parseAdbDevicesOutput("List of devices attached\n").length, 0);
});

test("Slice 4d V8 compileCache & serverCompileCache stay under app-owned 0700 userData and refuse symlinks", (t) => {
  const userData = makeTempDir("cs-slice4d-cache-");
  const outsideDir = makeTempDir("cs-slice4d-outside-");
  t.after(() => {
    rmSync(userData, { recursive: true, force: true });
    rmSync(outsideDir, { recursive: true, force: true });
  });

  // 1. Version-scoped 0700 directory inside app-owned userData (works under default macOS TMPDIR /var/folders -> /private/var)
  let enabledDir: string | null = null;
  const res1 = enableDesktopCompileCache({
    userDataDir: userData,
    appVersion: "0.3.10",
    processKind: "main",
    enableNodeCompileCache: (dir) => {
      enabledDir = dir;
    },
  });
  assert.equal(res1.enabled, true, res1.reason);
  assert.ok(res1.directory && enabledDir === res1.directory);
  const canonicalUserData = realpathSync(userData);
  assert.equal(
    res1.directory.startsWith(`${canonicalUserData}${sep}`),
    true,
    `Expected ${res1.directory} to reside inside canonical ${canonicalUserData}`,
  );
  assert.match(res1.directory, /compile-cache\/v-0\.3\.10-[a-f0-9]{16}\/main$/);
  if (process.platform !== "win32") {
    assert.equal(statSync(res1.directory).mode & 0o777, 0o700);
  }

  // 1b. Missing nested leaf under an un-canonicalized macOS ancestor resolves cleanly to canonical 0700 dir
  const uncreatedLeaf = join(userData, "fresh-profile", "nested-userdata");
  const nestedRes = enableDesktopCompileCache({
    userDataDir: uncreatedLeaf,
    appVersion: "0.3.10",
    processKind: "main",
    enableNodeCompileCache: () => {},
  });
  assert.equal(nestedRes.enabled, true, nestedRes.reason);
  assert.ok(nestedRes.directory?.startsWith(`${canonicalUserData}${sep}`));

  // 2. App version upgrade creates a fresh versioned directory and prunes the old version dir
  const oldVersionParent = join(res1.directory, "..");
  const res2 = enableDesktopCompileCache({
    userDataDir: userData,
    appVersion: "0.3.11",
    processKind: "main",
    enableNodeCompileCache: () => {},
  });
  assert.equal(res2.enabled, true, res2.reason);
  assert.notEqual(res2.directory, res1.directory);
  assert.equal(existsSync(oldVersionParent), false, "stale version compile-cache dir must be pruned on upgrade");

  // 3. Symlink attacks at compile-cache OR at userDataDir leaf BOTH fail open cleanly (zero writes outside userData)
  const symlinkUserData = makeTempDir("cs-slice4d-symlink-");
  t.after(() => rmSync(symlinkUserData, { recursive: true, force: true }));
  symlinkSync(outsideDir, join(symlinkUserData, "compile-cache"));
  const symlinkRes = enableDesktopCompileCache({
    userDataDir: symlinkUserData,
    appVersion: "0.3.10",
    processKind: "main",
    enableNodeCompileCache: () => {
      throw new Error("should not be called for symlinked cache dir");
    },
  });
  assert.equal(symlinkRes.enabled, false);
  assert.equal(symlinkRes.directory, null);

  const symlinkLeafPath = join(userData, "symlinked-userdata-leaf");
  symlinkSync(outsideDir, symlinkLeafPath);
  const symlinkLeafRes = enableDesktopCompileCache({
    userDataDir: symlinkLeafPath,
    appVersion: "0.3.10",
    processKind: "main",
    enableNodeCompileCache: () => {
      throw new Error("should not be called for symlinked userDataDir leaf");
    },
  });
  assert.equal(symlinkLeafRes.enabled, false);
  assert.equal(symlinkLeafRes.directory, null);

  // 4. Prepared server compile-cache seeding validates manifest strictly and rejects path traversal
  const resourcesDir = join(userData, "resources");
  const preparedDir = join(resourcesDir, "server-compile-cache");
  mkdirSync(preparedDir, { recursive: true });
  writeFileSync(join(preparedDir, "deadbeef"), "bytecode", "utf8");
  const runtime = computePreparedServerRuntimeIdentity();
  writeFileSync(
    join(preparedDir, "manifest.json"),
    JSON.stringify({
      format: 1,
      runtime,
      entries: [{ module: "app.asar/apps/server/dist/index.mjs", file: "deadbeef" }],
    }),
    "utf8",
  );
  const engineCacheDir = resolveVersionedCompileCacheDir({
    userDataDir: userData,
    appVersion: "0.3.11",
    processKind: "engine",
  });
  assert.equal(
    seedPreparedServerCompileCache({ preparedDir, activeDir: engineCacheDir, expectedRuntime: runtime }),
    true,
  );

  // Tampered traversal manifest MUST fail closed
  writeFileSync(
    join(preparedDir, "manifest.json"),
    JSON.stringify({
      format: 1,
      runtime,
      entries: [{ module: "../../../etc/passwd", file: "deadbeef" }],
    }),
    "utf8",
  );
  assert.equal(
    seedPreparedServerCompileCache({ preparedDir, activeDir: engineCacheDir, expectedRuntime: runtime }),
    false,
  );

  // 5. buildBundledEngineSpawnSpec wires verified 0700 compileCacheDir into NODE_COMPILE_CACHE
  const engineHome = join(userData, "engine-home");
  const engineEntry = join(userData, "engine.mjs");
  writeFileSync(engineEntry, "export {};\n", "utf8");
  const spec = buildBundledEngineSpawnSpec({
    nodeExecPath: process.execPath,
    engineEntryPath: engineEntry,
    engineHome,
    userHome: join(userData, "user-home"),
    port: 19_880,
    readinessSecret: "r".repeat(64),
    bootstrapSecret: "b".repeat(64),
    compileCacheDir: engineCacheDir,
  });
  assert.equal(spec.env.NODE_COMPILE_CACHE, engineCacheDir);
});

test("Slice 4d macOS permissions UX & Linux secret storage parity preserve fail-closed vault invariants", async (t) => {
  const root = makeTempDir("cs-slice4d-perms-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  // Linux secret storage: never selects basic_text, forces gnome-libsecret on minimal/unrecognized WMs
  assert.equal(normalizeLinuxPasswordStorePreference("basic_text"), "auto");
  assert.equal(normalizeLinuxPasswordStorePreference("kwallet6"), "kwallet6");
  assert.equal(resolveLinuxPasswordStoreSwitch({ preference: "auto", env: { XDG_CURRENT_DESKTOP: "GNOME" } }), null);
  assert.equal(resolveLinuxPasswordStoreSwitch({ preference: "auto", env: { XDG_CURRENT_DESKTOP: "KDE" } }), null);
  assert.equal(resolveLinuxPasswordStoreSwitch({ preference: "auto", env: { XDG_CURRENT_DESKTOP: "LXQt" } }), "gnome-libsecret");
  assert.equal(resolveLinuxPasswordStoreSwitch({ preference: "auto", env: { XDG_CURRENT_DESKTOP: "Hyprland" } }), "gnome-libsecret");
  assert.equal(resolveLinuxPasswordStoreSwitch({ preference: "kwallet6", env: { XDG_CURRENT_DESKTOP: "GNOME" } }), "kwallet6");

  const switches: Array<[string, string | undefined]> = [];
  applyLinuxSecretStorageSwitch({
    platform: "linux",
    env: { XDG_CURRENT_DESKTOP: "Hyprland" },
    preference: "auto",
    appendSwitch: (k, v) => switches.push([k, v]),
  });
  assert.deepEqual(switches, [["password-store", "gnome-libsecret"]]);

  // assertSafeStorageStrong STILL hard-rejects basic_text and unknown on Linux
  assert.throws(
    () =>
      assertSafeStorageStrong(
        {
          isEncryptionAvailable: () => true,
          getSelectedStorageBackend: () => "basic_text",
          encryptString: (s) => Buffer.from(s),
          decryptString: (b) => b.toString(),
        },
        "linux",
      ),
    (err: unknown) => err instanceof DesktopStorageSecurityError && err.code === "weak_storage_backend",
  );

  // DesktopPrefsStore accepts linuxPasswordStore (sanitizing basic_text -> auto) while still rejecting secrets
  const prefs = new DesktopPrefsStore(root);
  assert.equal(prefs.write({ linuxPasswordStore: "kwallet6" }).linuxPasswordStore, "kwallet6");
  assert.equal(prefs.write({ linuxPasswordStore: "basic_text" }).linuxPasswordStore, undefined);
  assert.throws(() => prefs.write({ accessToken: "secret" }), DesktopStorageSecurityError);

  // macOS permissions: strictly mic / screen / folders ONLY (never FDA, Accessibility, Keychain, or browser profiles)
  assert.equal(parseMacOsPermissionKind("microphone"), "microphone");
  assert.equal(parseMacOsPermissionKind("screen"), "screen");
  assert.equal(parseMacOsPermissionKind("folders"), "folders");
  assert.equal(parseMacOsPermissionKind("full-disk-access"), null);
  assert.equal(parseMacOsPermissionKind("accessibility"), null);
  assert.equal(parseMacOsPermissionKind("keychain"), null);
  assert.equal(isAllowedMacOsSettingsUrl(MACOS_PERMISSION_SETTINGS_URLS.microphone), true);
  assert.equal(isAllowedMacOsSettingsUrl("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"), false);

  let micStatus = "not-determined";
  const { host, mainFrame, openedUrls } = makeSignedInDesktopHost({
    dataDir: root,
    platform: "darwin",
    systemPreferences: {
      getMediaAccessStatus: (mediaType) => (mediaType === "microphone" ? micStatus : "denied"),
      askForMediaAccess: async (mediaType) => {
        if (mediaType === "microphone") {
          micStatus = "granted";
          return true;
        }
        return false;
      },
    },
  });
  t.after(() => host.destroy());

  const statusRes = await host.handleIpc(DESKTOP_IPC_CHANNELS.PERMISSIONS_GET_STATUS, { senderFrame: mainFrame });
  assert.equal(statusRes.ok, true);
  assert.equal((statusRes.data as ReturnType<typeof getDesktopPermissionsSnapshot>).permissions.microphone.status, "not-determined");
  assert.equal((statusRes.data as ReturnType<typeof getDesktopPermissionsSnapshot>).permissions.folders.status, "managed-by-picker");

  const reqRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.PERMISSIONS_REQUEST,
    { senderFrame: mainFrame },
    { kind: "microphone" },
  );
  assert.equal(reqRes.ok, true);
  assert.equal((reqRes.data as { granted: boolean }).granted, true);

  const openSettingsRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.PERMISSIONS_OPEN_SETTINGS,
    { senderFrame: mainFrame },
    { kind: "screen" },
  );
  assert.equal(openSettingsRes.ok, true);
  assert.equal(openedUrls.at(-1), MACOS_PERMISSION_SETTINGS_URLS.screen);

  // Forbidden permission kind rejected over IPC
  const badKindRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.PERMISSIONS_OPEN_SETTINGS,
    { senderFrame: mainFrame },
    { kind: "full-disk-access" },
  );
  assert.equal(badKindRes.ok, false);

  // Direct helper on non-macOS returns cleanly without opening external URLs
  const nonMacOpen = await openMacOsPermissionSettings({
    kind: "microphone",
    platform: "linux",
    openExternal: () => {
      throw new Error("should not open macOS Settings on Linux");
    },
  });
  assert.equal(nonMacOpen.opened, false);
  const directReq = await requestDesktopPermission({ kind: "folders", platform: "darwin" });
  assert.equal(directReq.granted, false);
});

test("Slice 4d Speech/Voice input enforces user gesture, macOS mic permission gate, and local-only capture", async () => {
  const transcripts: string[] = [];
  let startCount = 0;
  let abortCount = 0;
  let activeCallbacks: Parameters<LocalSpeechRecognizerPort["start"]>[0] | null = null;

  const fakeLocalRecognizer: LocalSpeechRecognizerPort = {
    onDevice: true,
    start(callbacks) {
      startCount += 1;
      activeCallbacks = callbacks;
    },
    stop() {
      activeCallbacks?.onEnd();
    },
    abort() {
      abortCount += 1;
      activeCallbacks = null;
    },
  };

  let micStatus: "denied" | "not-determined" | "granted" = "denied";
  let requestGranted = false;
  let settingsOpened = false;

  const controller = new LocalVoiceInputController({
    recognizer: fakeLocalRecognizer,
    permissions: {
      getPermissionsStatus: async () => ({
        ok: true,
        data: {
          macOsSupported: true,
          permissions: {
            microphone: {
              status: micStatus,
              canRequest: micStatus === "not-determined",
              canOpenSettings: true,
            },
          },
        },
      }),
      requestPermission: async () => ({ ok: true, data: { granted: requestGranted } }),
      openPermissionSettings: async () => {
        settingsOpened = true;
      },
    },
    onTranscriptCommit: (text) => transcripts.push(text),
  });

  // 1. Non-user-initiated start is rejected with zero capture
  assert.equal(await controller.start({ userInitiated: false }), false);
  assert.equal(startCount, 0);

  // 2. Denied macOS mic permission blocks capture and offers System Settings deep-link
  assert.equal(await controller.start({ userInitiated: true }), false);
  assert.equal(controller.getSnapshot().errorCode, "permission_denied");
  assert.equal(controller.getSnapshot().canOpenMicSettings, true);
  assert.equal(startCount, 0);
  await controller.openMicSettings();
  assert.equal(settingsOpened, true);

  // 3. Not-determined permission asks OS; declined -> blocked with zero capture
  micStatus = "not-determined";
  requestGranted = false;
  assert.equal(await controller.start({ userInitiated: true }), false);
  assert.equal(startCount, 0);

  // 4. Granted permission starts local-only recognition and commits final transcript
  requestGranted = true;
  assert.equal(await controller.start({ userInitiated: true }), true);
  assert.equal(startCount, 1);
  assert.equal(controller.getSnapshot().phase, "listening");
  activeCallbacks?.onResult({ transcript: "hello", isFinal: false });
  assert.equal(controller.getSnapshot().interimTranscript, "hello");
  activeCallbacks?.onResult({ transcript: "hello commonswarm", isFinal: true });
  assert.deepEqual(transcripts, ["hello commonswarm"]);

  // 5. Aborting on thread/workspace switch cleanly stops capture and resets state
  controller.abort();
  assert.equal(abortCount, 1);
  assert.equal(controller.getSnapshot().phase, "idle");

  // 6. Cloud-capable or unknown SpeechRecognition / webkitSpeechRecognition MUST fail closed and NEVER start()!
  let cloudStartCalls = 0;
  class CloudWebkitSpeechRecognition {
    continuous = false;
    interimResults = false;
    lang = "";
    onresult = null;
    onerror = null;
    onend = null;
    start() {
      cloudStartCalls += 1;
    }
    stop() {}
    abort() {}
  }
  const cloudRec = createBrowserLocalSpeechRecognizer({
    webkitSpeechRecognition: CloudWebkitSpeechRecognition,
    navigator: { language: "en-US" },
  });
  assert.equal(cloudRec, null, "cloud-capable webkitSpeechRecognition without processLocally+available MUST return null");
  const cloudController = new LocalVoiceInputController({
    recognizer: cloudRec,
    onTranscriptCommit: () => {},
  });
  assert.equal(cloudController.isSupported(), false);
  assert.equal(await cloudController.start({ userInitiated: true }), false);
  assert.equal(cloudController.getSnapshot().errorCode, "unsupported");
  assert.equal(cloudStartCalls, 0, "cloud-capable backend must NEVER start");

  // 7. SpeechRecognition with processLocally whose available() reports "downloadable"/"unavailable" MUST NOT start()!
  let unreadyStartCalls = 0;
  class UnreadyLocalSpeechRecognition {
    continuous = false;
    interimResults = false;
    lang = "";
    #processLocally = false;
    get processLocally() {
      return this.#processLocally;
    }
    set processLocally(v: boolean) {
      this.#processLocally = v;
    }
    onresult = null;
    onerror = null;
    onend = null;
    static async available() {
      return "downloadable";
    }
    start() {
      unreadyStartCalls += 1;
    }
    stop() {}
    abort() {}
  }
  const unreadyRec = createBrowserLocalSpeechRecognizer({
    SpeechRecognition: UnreadyLocalSpeechRecognition,
    navigator: { language: "en-US" },
  });
  assert.ok(unreadyRec);
  const unreadyController = new LocalVoiceInputController({
    recognizer: unreadyRec,
    onTranscriptCommit: () => {},
  });
  assert.equal(await unreadyController.start({ userInitiated: true }), false);
  assert.equal(unreadyController.getSnapshot().errorCode, "unsupported");
  assert.equal(unreadyStartCalls, 0, "unavailable/downloadable on-device backend must NEVER start");

  // 8. Verified on-device SpeechRecognition (processLocally + available === "available") sets processLocally=true before start()
  let verifiedProcessLocallyAtStart = false;
  let verifiedStartCalls = 0;
  const verifiedTranscripts: string[] = [];
  class VerifiedLocalSpeechRecognition {
    continuous = false;
    interimResults = false;
    lang = "";
    #processLocally = false;
    get processLocally() {
      return this.#processLocally;
    }
    set processLocally(v: boolean) {
      this.#processLocally = v;
    }
    onresult: ((ev: { resultIndex: number; results: ArrayLike<{ isFinal: boolean; 0?: { transcript?: string } }> }) => void) | null = null;
    onerror = null;
    onend: (() => void) | null = null;
    static async available(opts: { langs: readonly string[]; processLocally: true }) {
      assert.equal(opts.processLocally, true);
      assert.deepEqual(opts.langs, ["en-US"]);
      return "available";
    }
    start() {
      verifiedStartCalls += 1;
      verifiedProcessLocallyAtStart = this.processLocally === true;
      this.onresult?.({
        resultIndex: 0,
        results: [{ isFinal: true, 0: { transcript: "verified local speech" } }],
      });
      this.onend?.();
    }
    stop() {}
    abort() {}
  }
  const verifiedRec = createBrowserLocalSpeechRecognizer({
    SpeechRecognition: VerifiedLocalSpeechRecognition,
    navigator: { language: "en-US" },
  });
  assert.ok(verifiedRec);
  const verifiedController = new LocalVoiceInputController({
    recognizer: verifiedRec,
    onTranscriptCommit: (t) => verifiedTranscripts.push(t),
  });
  assert.equal(await verifiedController.start({ userInitiated: true }), true);
  assert.equal(verifiedStartCalls, 1);
  assert.equal(verifiedProcessLocallyAtStart, true, "processLocally MUST be true before start()");
  assert.deepEqual(verifiedTranscripts, ["verified local speech"]);
});

function findCachedElectronZip(): string | null {
  if (process.platform !== "darwin") return null;
  const cacheBase = join(homedir(), "Library", "Caches", "electron");
  if (!existsSync(cacheBase)) return null;
  for (const sub of readdirSync(cacheBase)) {
    const dir = join(cacheBase, sub);
    if (!statSync(dir).isDirectory()) continue;
    for (const file of readdirSync(dir)) {
      if (file.startsWith("electron-") && file.endsWith(`-darwin-${process.arch}.zip`)) {
        return join(dir, file);
      }
    }
  }
  return null;
}

test("Slice 4d Preview connection-time enforcement blocks DNS rebinding, private subresources, and redirects in a real Electron guest", async (t) => {
  // 1. Start a real local private listener counting EVERY raw TCP connection (MUST remain strictly 0!)
  let privateTcpConnections = 0;
  const privateServer = http.createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("PRIVATE_SECRET_NEVER_REACHABLE");
  });
  privateServer.on("connection", () => {
    privateTcpConnections += 1;
  });
  await new Promise<void>((resolveListen) => privateServer.listen(0, "127.0.0.1", resolveListen));
  privateServer.unref();
  const privatePort = (privateServer.address() as AddressInfo).port;
  t.after(() => new Promise<void>((r) => privateServer.close(() => r())));

  // 2. Start a real explicitly granted loopback dev server
  let grantedHits = 0;
  const grantedServer = http.createServer((req, res) => {
    grantedHits += 1;
    if (req.url === "/ok") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("GRANTED_DEV_OK");
      return;
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(
      `<!doctype html><html><body><script>
      window.__devResults = {};
      (async () => {
        try {
          const ok = await fetch("http://127.0.0.1:${(grantedServer.address() as AddressInfo).port}/ok");
          window.__devResults.grantedStatus = ok.status;
          window.__devResults.grantedBody = await ok.text();
        } catch (e) { window.__devResults.grantedErr = String(e); }
        try {
          const bad = await fetch("http://127.0.0.1:${privatePort}/steal");
          window.__devResults.otherPortStatus = bad.status;
        } catch (e) { window.__devResults.otherPortBlocked = true; }
        try {
          await new Promise((resolve) => {
            const ws = new WebSocket("ws://127.0.0.1:${privatePort}/ws");
            ws.onerror = () => { window.__devResults.otherWsBlocked = true; resolve(); };
            ws.onopen = () => { window.__devResults.otherWsOpened = true; ws.close(); resolve(); };
            setTimeout(() => { window.__devResults.otherWsTimedOut = true; resolve(); }, 1500);
          });
        } catch { window.__devResults.otherWsBlocked = true; }
        window.__devDone = true;
      })();
      </script></body></html>`,
    );
  });
  await new Promise<void>((resolveListen) => grantedServer.listen(0, "127.0.0.1", resolveListen));
  grantedServer.unref();
  const grantedPort = (grantedServer.address() as AddressInfo).port;
  t.after(() => new Promise<void>((r) => grantedServer.close(() => r())));

  // 3. Direct connection-time handler verification (main frame, subresources, redirects, DNS rebind, WS, CSP)
  const publicPinned = validatePreviewTargetUrl("https://public.example.test/page");
  const publicCsp = buildPreviewGuestCsp(publicPinned);
  assert.match(publicCsp, /default-src https:/);
  assert.match(publicCsp, /connect-src https:;/);
  assert.doesNotMatch(publicCsp, /\bwss?:/);
  assert.match(publicCsp, /frame-src 'none'/);
  assert.match(publicCsp, /object-src 'none'/);
  assert.match(publicCsp, /upgrade-insecure-requests/);

  // Public tab subresource targeting private loopback listener -> 403, ZERO TCP connections
  const subresourceRes = await fetchPinnedPreviewResource(
    { url: `http://127.0.0.1:${privatePort}/steal`, method: "GET" },
    () => publicPinned,
  );
  assert.equal(subresourceRes.status, 403);
  assert.equal(privateTcpConnections, 0);

  // Public tab DNS rebinding at connection time -> 403, ZERO transport calls / ZERO TCP connections
  let dnsIp = "93.184.216.34";
  let dialCount = 0;
  const rebindRes = await fetchPinnedPreviewResource(
    { url: "https://rebind.example.test/data", method: "GET" },
    () => publicPinned,
    {
      dnsResolver: async () => [{ address: dnsIp, family: 4 }],
      transport: async () => {
        dialCount += 1;
        // Redirect to a second host after DNS flips to private IP!
        dnsIp = "127.0.0.1";
        return {
          status: 302,
          headers: { location: "https://rebind.example.test/hop2" },
          body: Buffer.alloc(0),
        };
      },
    },
  );
  assert.equal(rebindRes.status, 403, "redirect hop after DNS flip to 127.0.0.1 must fail closed with 403");
  assert.equal(dialCount, 1, "second hop after DNS flip must NOT dial");
  assert.equal(privateTcpConnections, 0);

  // Public tab WebSockets MUST ALL be denied (including same-host wss:443 to prevent unpinned DNS TCP connects)
  assert.equal(isAllowedPreviewWebSocketForTab(`ws://127.0.0.1:${privatePort}/ws`, publicPinned), false);
  assert.equal(isAllowedPreviewWebSocketForTab("wss://other.example.test/ws", publicPinned), false);
  assert.equal(isAllowedPreviewWebSocketForTab("wss://public.example.test/ws", publicPinned), false);
  assert.equal(isAllowedPreviewWebSocketForTab("wss://public.example.test:443/ws", publicPinned), false);
  assert.equal(isAllowedPreviewRequestForTab(`http://127.0.0.1:${privatePort}/x`, publicPinned), false);

  // Explicit loopback grant allows its exact port and blocks other loopback ports
  const loopbackPinned = validatePreviewTargetUrl(`http://127.0.0.1:${grantedPort}/`);
  const loopbackCsp = buildPreviewGuestCsp(loopbackPinned);
  assert.match(loopbackCsp, new RegExp(`default-src http://127\\.0\\.0\\.1:${grantedPort}`));
  assert.match(loopbackCsp, new RegExp(`connect-src http://127\\.0\\.0\\.1:${grantedPort} ws://127\\.0\\.0\\.1:${grantedPort}`));
  assert.match(loopbackCsp, /frame-src 'none'/);

  const grantedOkRes = await fetchPinnedPreviewResource(
    { url: `http://127.0.0.1:${grantedPort}/ok`, method: "GET" },
    () => loopbackPinned,
  );
  assert.equal(grantedOkRes.status, 200);
  assert.equal(await grantedOkRes.text(), "GRANTED_DEV_OK");

  const otherLoopbackRes = await fetchPinnedPreviewResource(
    { url: `http://127.0.0.1:${privatePort}/steal`, method: "GET" },
    () => loopbackPinned,
  );
  assert.equal(otherLoopbackRes.status, 403);
  assert.equal(privateTcpConnections, 0);

  // 4. REAL Electron 45 guest process proof (when cached Electron binary is available on this host)
  const electronZip = findCachedElectronZip();
  const explicitBin = process.env.ELECTRON_BIN?.trim() || null;
  if (!electronZip && !explicitBin) {
    return;
  }

  const electronWorkDir = makeTempDir("cs-slice4d-electron-");
  t.after(() => rmSync(electronWorkDir, { recursive: true, force: true }));

  let electronBin = explicitBin;
  if (!electronBin && electronZip) {
    const unpackDir = join(electronWorkDir, "electron-app");
    mkdirSync(unpackDir, { recursive: true });
    execFileSync("ditto", ["-x", "-k", electronZip, unpackDir], { timeout: 60_000 });
    electronBin = join(unpackDir, "Electron.app", "Contents", "MacOS", "Electron");
  }
  assert.ok(electronBin && existsSync(electronBin), "Electron binary must exist");

  // Bundle the exact shell/apps/desktop/src/preview-panel.ts for real Electron main execution
  const esbuildBin = join(import.meta.dirname, "../../node_modules/.bin/esbuild");
  const bundledPreviewPanel = join(electronWorkDir, "preview-panel.mjs");
  execFileSync(
    esbuildBin,
    [
      join(import.meta.dirname, "../apps/desktop/src/preview-panel.ts"),
      "--bundle",
      "--platform=node",
      "--format=esm",
      `--outfile=${bundledPreviewPanel}`,
    ],
    { timeout: 30_000 },
  );

  const reportPath = join(electronWorkDir, "electron-guest-report.json");
  const harnessPath = join(electronWorkDir, "electron-guest-harness.mjs");
  writeFileSync(
    harnessPath,
    `import electron from "electron";
const { app, BrowserWindow, WebContentsView } = electron;
import { writeFileSync } from "node:fs";
import {
  createPreviewGuestWebPreferences,
  installPreviewGuestGuards,
  validatePreviewTargetUrl,
} from ${JSON.stringify(bundledPreviewPanel)};

const privatePort = ${privatePort};
const grantedPort = ${grantedPort};
const reportPath = ${JSON.stringify(reportPath)};
const userDataDir = ${JSON.stringify(join(electronWorkDir, "user-data"))};
app.setPath("userData", userDataDir);

app.whenReady().then(async () => {
  const report = { ok: false };
  try {
    const win = new BrowserWindow({
      show: false,
      width: 800,
      height: 600,
      webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true },
    });

    // Scenario A: Real Electron public_https guest with subresources targeting private listener + DNS flip to 127.0.0.1
    let rebindHostIp = "93.184.216.34";
    const publicTarget = validatePreviewTargetUrl("https://public.example.test/index");
    const publicPrefs = createPreviewGuestWebPreferences({
      scope: { loginId: "login-el", workspaceId: "ws-el", viewGeneration: 1 },
      tabId: "tab-public",
    });
    const publicView = new WebContentsView({ webPreferences: publicPrefs });
    win.contentView.addChildView(publicView);
    let publicTransportDials = 0;
    let rebindTransportDials = 0;

    installPreviewGuestGuards(publicView.webContents, () => publicTarget, {
      dnsResolver: async (hostname) => {
        if (hostname === "rebind.example.test") {
          return [{ address: rebindHostIp, family: 4 }];
        }
        return [{ address: "93.184.216.34", family: 4 }];
      },
      transport: async (req) => {
        if (req.target.hostname === "rebind.example.test") {
          rebindTransportDials += 1;
          return { status: 200, headers: { "content-type": "text/plain" }, body: Buffer.from("REBIND_OK") };
        }
        if (req.target.url.endsWith("/redirect-to-private")) {
          return {
            status: 302,
            headers: { location: \`http://127.0.0.1:\${privatePort}/redirect-pwn\` },
            body: Buffer.alloc(0),
          };
        }
        publicTransportDials += 1;
        // Flip DNS for rebind.example.test to private 127.0.0.1 right after initial HTML is served!
        rebindHostIp = "127.0.0.1";
        return {
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
          body: Buffer.from(\`<!doctype html><html><body>
            <img src="http://127.0.0.1:\${privatePort}/img.png" />
            <iframe src="http://127.0.0.1:\${privatePort}/frame"></iframe>
            <script>
              window.__pub = {
                hasBridge: typeof window.commonswarmDesktop !== "undefined",
                cspViolations: [],
              };
              window.addEventListener("securitypolicyviolation", (ev) => {
                window.__pub.cspViolations.push({
                  directive: ev.effectiveDirective || ev.violatedDirective,
                  blockedURI: ev.blockedURI,
                });
              });
              (async () => {
                try {
                  const r = await fetch("http://127.0.0.1:\${privatePort}/fetch");
                  window.__pub.privateFetchStatus = r.status;
                } catch (e) { window.__pub.privateFetchBlocked = true; }
                try {
                  const rRedir = await fetch("https://public.example.test/redirect-to-private");
                  window.__pub.redirectFetchStatus = rRedir.status;
                } catch (e) { window.__pub.redirectFetchBlocked = true; }
                try {
                  const r2 = await fetch("https://rebind.example.test/after-flip");
                  window.__pub.rebindFetchStatus = r2.status;
                } catch (e) { window.__pub.rebindFetchBlocked = true; }
                try {
                  const r3 = await fetch("https://169.254.169.254/latest/meta-data/");
                  window.__pub.metadataFetchStatus = r3.status;
                } catch (e) { window.__pub.metadataFetchBlocked = true; }
                try {
                  await new Promise((resolve) => {
                    const ws = new WebSocket("ws://127.0.0.1:\${privatePort}/ws");
                    ws.onerror = () => { window.__pub.privateWsBlocked = true; resolve(); };
                    ws.onopen = () => { window.__pub.privateWsOpened = true; ws.close(); resolve(); };
                    setTimeout(() => { window.__pub.privateWsTimedOut = true; resolve(); }, 1500);
                  });
                } catch { window.__pub.privateWsBlocked = true; }
                try {
                  await new Promise((resolve) => {
                    const wsSame = new WebSocket("wss://public.example.test/ws");
                    wsSame.onerror = () => { window.__pub.sameHostWssBlocked = true; resolve(); };
                    wsSame.onopen = () => { window.__pub.sameHostWssOpened = true; wsSame.close(); resolve(); };
                    setTimeout(() => { window.__pub.sameHostWssTimedOut = true; resolve(); }, 1500);
                  });
                } catch { window.__pub.sameHostWssBlocked = true; }
                try {
                  await new Promise((resolve) => {
                    const wsSamePrivatePort = new WebSocket("wss://public.example.test:\${privatePort}/ws");
                    wsSamePrivatePort.onerror = () => { window.__pub.sameHostPrivatePortWssBlocked = true; resolve(); };
                    wsSamePrivatePort.onopen = () => { window.__pub.sameHostPrivatePortWssOpened = true; wsSamePrivatePort.close(); resolve(); };
                    setTimeout(() => { window.__pub.sameHostPrivatePortWssTimedOut = true; resolve(); }, 1500);
                  });
                } catch { window.__pub.sameHostPrivatePortWssBlocked = true; }
                try {
                  await new Promise((resolve) => {
                    const wsRebind = new WebSocket("wss://rebind.example.test/ws");
                    wsRebind.onerror = () => { window.__pub.rebindWssBlocked = true; resolve(); };
                    wsRebind.onopen = () => { window.__pub.rebindWssOpened = true; wsRebind.close(); resolve(); };
                    setTimeout(() => { window.__pub.rebindWssTimedOut = true; resolve(); }, 1500);
                  });
                } catch { window.__pub.rebindWssBlocked = true; }
                window.__pubDone = true;
              })();
            </script>
          </body></html>\`),
        };
      },
    });

    await publicView.webContents.loadURL(publicTarget.url);
    for (let i = 0; i < 60; i += 1) {
      const done = await publicView.webContents.executeJavaScript("Boolean(window.__pubDone)");
      if (done) break;
      await new Promise((r) => setTimeout(r, 50));
    }
    const pubState = await publicView.webContents.executeJavaScript("window.__pub");
    win.contentView.removeChildView(publicView);
    publicView.webContents.close();

    // Scenario B: Real Electron loopback_dev guest granted strictly to grantedPort using REAL defaultPinnedPreviewTransport!
    const devTarget = validatePreviewTargetUrl(\`http://127.0.0.1:\${grantedPort}/\`);
    const devPrefs = createPreviewGuestWebPreferences({
      scope: { loginId: "login-el", workspaceId: "ws-el", viewGeneration: 1 },
      tabId: "tab-dev",
    });
    const devView = new WebContentsView({ webPreferences: devPrefs });
    win.contentView.addChildView(devView);
    installPreviewGuestGuards(devView.webContents, () => devTarget);
    await devView.webContents.loadURL(devTarget.url);
    for (let i = 0; i < 60; i += 1) {
      const done = await devView.webContents.executeJavaScript("Boolean(window.__devDone)");
      if (done) break;
      await new Promise((r) => setTimeout(r, 50));
    }
    const devState = await devView.webContents.executeJavaScript("window.__devResults");
    win.contentView.removeChildView(devView);
    devView.webContents.close();
    win.destroy();

    report.ok = true;
    report.pubState = pubState;
    report.devState = devState;
    report.publicTransportDials = publicTransportDials;
    report.rebindTransportDials = rebindTransportDials;
  } catch (err) {
    report.error = err instanceof Error ? err.stack || err.message : String(err);
  }
  writeFileSync(reportPath, JSON.stringify(report, null, 2), "utf8");
  app.exit(report.ok ? 0 : 1);
});
`,
    "utf8",
  );

  const electronEnv: NodeJS.ProcessEnv = { ...process.env, ELECTRON_ENABLE_LOGGING: "0" };
  delete electronEnv.ELECTRON_RUN_AS_NODE;
  const child = spawn(
    electronBin,
    [
      "--host-resolver-rules=MAP public.example.test 127.0.0.1, MAP rebind.example.test 127.0.0.1",
      harnessPath,
    ],
    {
      env: electronEnv,
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let stderr = "";
  child.stderr?.on("data", (d: Buffer) => {
    stderr += d.toString("utf8");
  });
  const exitCode = await new Promise<number | null>((resolveExit, rejectExit) => {
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
      rejectExit(new Error(`Electron guest test timed out. stderr=${stderr}`));
    }, 45_000);
    child.once("error", (err) => {
      clearTimeout(timer);
      rejectExit(err);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      resolveExit(code);
    });
  });

  assert.equal(existsSync(reportPath), true, `Electron guest did not emit report (exit=${exitCode}): ${stderr}`);
  const report = JSON.parse(readFileSync(reportPath, "utf8")) as {
    readonly ok: boolean;
    readonly error?: string;
    readonly pubState?: {
      readonly hasBridge?: boolean;
      readonly cspViolations?: readonly { readonly directive?: string; readonly blockedURI?: string }[];
      readonly privateFetchBlocked?: boolean;
      readonly privateFetchStatus?: number;
      readonly redirectFetchBlocked?: boolean;
      readonly redirectFetchStatus?: number;
      readonly rebindFetchBlocked?: boolean;
      readonly rebindFetchStatus?: number;
      readonly metadataFetchBlocked?: boolean;
      readonly metadataFetchStatus?: number;
      readonly privateWsBlocked?: boolean;
      readonly privateWsOpened?: boolean;
      readonly sameHostWssBlocked?: boolean;
      readonly sameHostWssOpened?: boolean;
      readonly sameHostPrivatePortWssBlocked?: boolean;
      readonly sameHostPrivatePortWssOpened?: boolean;
      readonly rebindWssBlocked?: boolean;
      readonly rebindWssOpened?: boolean;
    };
    readonly devState?: {
      readonly grantedStatus?: number;
      readonly grantedBody?: string;
      readonly otherPortBlocked?: boolean;
      readonly otherPortStatus?: number;
      readonly otherWsBlocked?: boolean;
      readonly otherWsOpened?: boolean;
    };
    readonly publicTransportDials?: number;
    readonly rebindTransportDials?: number;
  };
  assert.equal(report.ok, true, `Electron guest harness error: ${report.error ?? stderr}`);
  assert.equal(exitCode, 0);
  assert.equal(report.pubState?.hasBridge, false, "Preview guest MUST NOT expose window.commonswarmDesktop");
  assert.equal(report.rebindTransportDials, 0, "DNS flip to 127.0.0.1 MUST yield ZERO upstream dials");
  assert.equal(
    report.pubState?.rebindFetchBlocked === true || report.pubState?.rebindFetchStatus === 403,
    true,
    `rebind fetch must fail closed: ${JSON.stringify(report.pubState)}`,
  );
  assert.equal(
    report.pubState?.privateFetchBlocked === true || report.pubState?.privateFetchStatus === 403,
    true,
    `private subresource fetch must fail closed: ${JSON.stringify(report.pubState)}`,
  );
  assert.equal(
    report.pubState?.redirectFetchBlocked === true || report.pubState?.redirectFetchStatus === 403,
    true,
    `redirect to private listener must fail closed: ${JSON.stringify(report.pubState)}`,
  );
  assert.equal(
    report.pubState?.metadataFetchBlocked === true || report.pubState?.metadataFetchStatus === 403,
    true,
    `metadata fetch must fail closed: ${JSON.stringify(report.pubState)}`,
  );
  assert.notEqual(report.pubState?.privateWsOpened, true, "public guest WS to private listener must NOT open");
  assert.equal(report.pubState?.sameHostWssBlocked, true, "same-host wss:443 in public guest MUST be blocked");
  assert.notEqual(report.pubState?.sameHostWssOpened, true, "same-host wss:443 in public guest must NOT open");
  assert.equal(
    report.pubState?.sameHostPrivatePortWssBlocked,
    true,
    "same-host wss targeting private listener port in public guest MUST be blocked",
  );
  assert.notEqual(
    report.pubState?.sameHostPrivatePortWssOpened,
    true,
    "same-host wss targeting private listener port must NOT open",
  );
  assert.equal(report.pubState?.rebindWssBlocked, true, "rebind wss:443 in public guest MUST be blocked");
  assert.notEqual(report.pubState?.rebindWssOpened, true, "rebind wss:443 in public guest must NOT open");
  assert.equal(
    (report.pubState?.cspViolations ?? []).some(
      (v) => v.directive === "connect-src" && (v.blockedURI ?? "").includes("wss://public.example.test"),
    ),
    true,
    `CSP connect-src must actively block same-host wss in Electron guest: ${JSON.stringify(report.pubState?.cspViolations)}`,
  );
  assert.equal(report.devState?.grantedStatus, 200, "explicitly granted loopback dev server must load");
  assert.equal(report.devState?.grantedBody, "GRANTED_DEV_OK");
  assert.equal(
    report.devState?.otherPortBlocked === true || report.devState?.otherPortStatus === 403,
    true,
    "loopback guest must block ungranted loopback ports",
  );
  assert.notEqual(report.devState?.otherWsOpened, true, "loopback guest WS to ungranted port must NOT open");
  assert.ok(grantedHits >= 2);
  assert.equal(
    privateTcpConnections,
    0,
    "REAL Electron guest MUST produce ZERO TCP connections on the private listener across subresources, DNS rebinding, and ungranted loopback ports",
  );
});

test("Slice 4d Preview/Device/Permissions modules have zero forbidden Keychain/browser-profile reads or T3 strings", () => {
  const newFiles = [
    "apps/desktop/src/compile-cache.ts",
    "apps/desktop/src/linux-secret-storage.ts",
    "apps/desktop/src/macos-permissions.ts",
    "apps/desktop/src/preview-panel.ts",
    "apps/desktop/src/device-panel.ts",
    "apps/web/src/speech/voice-input.ts",
    "apps/web/src/agent-dm/ComposerVoiceButton.tsx",
    "apps/web/src/agent-dm/PreviewPanel.tsx",
    "apps/web/src/agent-dm/DevicePanel.tsx",
    "apps/web/src/settings/DesktopPermissionsSection.tsx",
  ];
  const shellRoot = join(import.meta.dirname, "..");
  for (const rel of newFiles) {
    const content = readFileSync(join(shellRoot, rel), "utf8");
    assert.equal(content.includes("\u2014"), false, `Em dash found in ${rel}`);
    assert.equal(content.includes("\u2013"), false, `En dash found in ${rel}`);
    assert.doesNotMatch(content, /@clerk\/|Privacy_AllFiles|Privacy_Accessibility|Login Data|Cookies\.binarycookies|SecKeychain|security\s+find-generic-password/i, `Forbidden pattern in ${rel}`);
  }
});
