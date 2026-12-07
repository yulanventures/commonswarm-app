import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { generateKeyPairSync } from "node:crypto";
import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_IPC_CHANNELS,
} from "../apps/desktop/src/constants.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import {
  buildDesktopApplicationMenuTemplate,
  resolveDesktopMenuAppName,
} from "../apps/desktop/src/desktop-menu.ts";
import {
  formatRuntimeLimitDialogOptions,
  resolveRuntimeLimitDialogSelection,
  type BrokerOwnerIpcPort,
} from "../apps/desktop/src/local-host-onboarding.ts";
import { startDesktopApplication, type ElectronAppRuntimeLike } from "../apps/desktop/src/main.ts";
import { createDesktopPreloadApi } from "../apps/desktop/src/preload.ts";
import type { DesktopLocalHostStatus, EmbeddedHostSupervisor } from "../apps/desktop/src/embedded-host.ts";
import {
  RUNTIME_MODES,
  formatRuntimeModeLabel,
  isRuntimeModeAboveLimit,
  type RuntimeMode,
} from "../packages/session-client/src/index.ts";
import { isRuntimeModePolicyError } from "../apps/web/src/agents/desktop-onboarding.ts";
import {
  DEFAULT_NEW_AGENT_RUNTIME_MODE,
  resolveDefaultLaunchRuntimeMode,
} from "../apps/web/src/agent-dm/model.ts";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const REPO_ROOT = resolve(SHELL_ROOT, "..");
const API_URL = "https://api.commonswarm.com";
const ANON_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.signature";
const USER_A = "11111111-1111-4111-8111-111111111111";
const USER_B = "22222222-2222-4222-8222-222222222222";
const DEVICE_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

function createFakeSafeStorage() {
  return {
    isEncryptionAvailable: () => true,
    encryptString: (plain: string) => Buffer.from(`enc:${plain}`, "utf8"),
    decryptString: (buf: Buffer) => buf.toString("utf8").replace(/^enc:/, ""),
  };
}

function createFakeEd25519PubB64Url(): string {
  const { publicKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  return spki.subarray(spki.length - 32).toString("base64url");
}

function createFakeEmbeddedHost(initial: {
  mode?: "embedded" | "hardened" | "external";
  state?: DesktopLocalHostStatus["state"];
  ownerUserId?: string | null;
  socketPath?: string | null;
  token?: string | null;
}): EmbeddedHostSupervisor & {
  setStatus(patch: Partial<DesktopLocalHostStatus>): void;
  setSocketAndToken(socketPath: string | null, token: string | null): void;
} {
  let status: DesktopLocalHostStatus = Object.freeze({
    mode: initial.mode ?? "embedded",
    state: initial.state ?? "running",
    engineBundled: true,
    bundledEngineSha256: "0".repeat(64),
    appVersion: "0.3.13",
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    ownerUserId: initial.ownerUserId ?? USER_A,
    engineReady: true,
    brokerReady: true,
    relayReady: true,
    upgradeApplied: false,
    errorCode: null,
    errorMessage: null,
    identityPubEd25519: null,
    identitySasFingerprint: null,
    approvedControlKeyIds: Object.freeze([]),
    maxRuntimeMode: null,
  });
  let socketPath = initial.socketPath ?? "/tmp/fake-embedded-owner.sock";
  let token = initial.token ?? "per-boot-owner-token-secret";

  const fake = {
    appVersion: "0.3.13",
    stateDir: "/tmp/fake-embedded-host",
    getStatus: () => status,
    getVerifiedOwnerSocketPath: () => (status.mode === "embedded" && status.state === "running" ? socketPath : null),
    getOwnerAuthToken: () => (status.mode === "embedded" && status.state === "running" ? token : null),
    getBundledEngineManifest: () => null,
    start: async () => status,
    stop: async () => status,
    setStatus(patch: Partial<DesktopLocalHostStatus>) {
      status = Object.freeze({ ...status, ...patch });
    },
    setSocketAndToken(nextSocket: string | null, nextToken: string | null) {
      socketPath = nextSocket;
      token = nextToken;
    },
  };
  return fake as unknown as EmbeddedHostSupervisor & {
    setStatus(patch: Partial<DesktopLocalHostStatus>): void;
    setSocketAndToken(socketPath: string | null, token: string | null): void;
  };
}

function createSignedInDesktopHost(options: {
  dataDir: string;
  embeddedHost: EmbeddedHostSupervisor;
  brokerIpc: BrokerOwnerIpcPort;
  chooseLocalHostRuntimeLimit?: (current: RuntimeMode) => Promise<RuntimeMode | undefined>;
  updateEmbeddedRuntimeLimitPolicy?: (
    socketPath: string,
    ownerAuthToken: string,
    params: { readonly max_runtime_mode: RuntimeMode; readonly expected_max_runtime_mode: RuntimeMode },
  ) => Promise<unknown>;
  onLocalHostStatusChanged?: (status: DesktopLocalHostStatus) => void;
}) {
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const host = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: createFakeSafeStorage(),
    dataDir: options.dataDir,
    getMainFrame: () => mainFrame,
    openExternal: () => {},
    embeddedHost: options.embeddedHost,
    autoStartEmbeddedHost: false,
    onboardingBrokerIpc: options.brokerIpc,
    chooseLocalHostRuntimeLimit: options.chooseLocalHostRuntimeLimit,
    updateEmbeddedRuntimeLimitPolicy: options.updateEmbeddedRuntimeLimitPolicy,
    onLocalHostStatusChanged: options.onLocalHostStatusChanged,
  });

  const trustedEvent = { senderFrame: mainFrame, sender: { mainFrame } };
  return { host, mainFrame, trustedEvent };
}

test("runtime-limit labels, dialog formatting, and policy error detection", () => {
  assert.equal(formatRuntimeModeLabel("approval-required"), "Ask permission");
  assert.equal(formatRuntimeModeLabel("auto-accept-edits"), "Auto-accept edits");
  assert.equal(formatRuntimeModeLabel("auto"), "Auto");
  assert.equal(formatRuntimeModeLabel("full-access"), "Full access");

  assert.equal(isRuntimeModeAboveLimit("approval-required", "approval-required"), false);
  assert.equal(isRuntimeModeAboveLimit("auto-accept-edits", "approval-required"), true);
  assert.equal(isRuntimeModeAboveLimit("full-access", "auto"), true);
  assert.equal(isRuntimeModeAboveLimit("auto", "full-access"), false);

  const dialogOpts = formatRuntimeLimitDialogOptions("approval-required");
  assert.equal(dialogOpts.title, "This Mac Runtime Limit");
  assert.match(dialogOpts.message, /Choose the highest permission level agents on this Mac can use/);
  assert.match(dialogOpts.detail, /This Mac maximum \(current\): Ask permission\./);
  assert.match(dialogOpts.detail, /Ask permission \(Current\):/);
  assert.match(dialogOpts.detail, /Auto: /);
  assert.deepEqual(dialogOpts.buttons, [
    "Cancel",
    "Ask permission (Current)",
    "Auto-accept edits",
    "Auto",
    "Full access",
  ]);
  assert.equal(dialogOpts.defaultId, 0);
  assert.equal(dialogOpts.cancelId, 0);
  assert.equal(dialogOpts.noLink, true);

  assert.equal(resolveRuntimeLimitDialogSelection(0), undefined);
  assert.equal(resolveRuntimeLimitDialogSelection(-1), undefined);
  assert.equal(resolveRuntimeLimitDialogSelection(RUNTIME_MODES.length + 1), undefined);
  assert.equal(resolveRuntimeLimitDialogSelection(Number.NaN), undefined);
  assert.equal(resolveRuntimeLimitDialogSelection(1), "approval-required");
  assert.equal(resolveRuntimeLimitDialogSelection(2), "auto-accept-edits");
  assert.equal(resolveRuntimeLimitDialogSelection(3), "auto");
  assert.equal(resolveRuntimeLimitDialogSelection(4), "full-access");

  assert.equal(isRuntimeModePolicyError({ code: "runtime_mode_exceeds_policy", message: "blocked" }), true);
  assert.equal(isRuntimeModePolicyError(new Error("This host allows up to Ask permission.")), true);
  assert.equal(isRuntimeModePolicyError(new Error("Network offline")), false);
  assert.equal(isRuntimeModePolicyError(null), false);
});

test("desktop menu: resolves CommonSwarm app name and refreshes Local Host Runtime Limit on embedded mode transition", async (t) => {
  const desktopPkg = JSON.parse(readFileSync(join(SHELL_ROOT, "apps/desktop/package.json"), "utf8")) as {
    productName?: string;
  };
  assert.equal(desktopPkg.productName, "CommonSwarm");

  assert.equal(resolveDesktopMenuAppName(""), "CommonSwarm");
  assert.equal(resolveDesktopMenuAppName("Electron"), "CommonSwarm");
  assert.equal(resolveDesktopMenuAppName("@commonswarm/shell-desktop"), "CommonSwarm");
  assert.equal(resolveDesktopMenuAppName("CommonSwarm"), "CommonSwarm");

  const tpl = buildDesktopApplicationMenuTemplate({
    appName: "@commonswarm/shell-desktop",
    platform: "darwin",
    onCheckForUpdates: () => {},
  });
  assert.equal(tpl[0]?.label, "CommonSwarm");

  const userDataDir = mkdtempSync(join(tmpdir(), "cs-runtime-limit-menu-"));
  t.after(() => rmSync(userDataDir, { recursive: true, force: true }));

  let setNameCalledWith: string | null = null;
  const installedTemplates: Array<readonly { label?: string; submenu?: readonly { label?: string }[] }[]> = [];
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const fakeEmbedded = createFakeEmbeddedHost({ mode: "external", state: "idle" });

  const electron: ElectronAppRuntimeLike = {
    app: {
      getName: () => "@commonswarm/shell-desktop",
      setName: (name: string) => {
        setNameCalledWith = name;
      },
      setAsDefaultProtocolClient: () => true,
      requestSingleInstanceLock: () => true,
      getPath: () => userDataDir,
      getVersion: () => "0.3.13",
      isPackaged: true,
      quit: () => {},
      on: () => {},
    },
    menu: {
      buildFromTemplate: (template) => template,
      setApplicationMenu: (menu) => {
        installedTemplates.push(menu as typeof installedTemplates[number]);
      },
    },
    platform: "darwin",
    arch: "arm64",
    ipcMain: { handle: () => {} },
    shell: { openExternal: async () => {} },
    dialog: {
      showSaveDialog: async () => ({ canceled: true }),
      showMessageBox: async () => ({ response: 0 }),
    },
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
        send: () => {},
      },
      loadURL: async () => {},
      focus: () => {},
    }),
  };

  await startDesktopApplication({
    electron,
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    preloadPath: join(SHELL_ROOT, "apps/desktop/src/preload-entry.cjs"),
    embeddedHost: fakeEmbedded,
    disableAutoUpdate: true,
  });

  assert.equal(setNameCalledWith, "CommonSwarm");
  assert.equal(installedTemplates.length, 1);
  assert.equal(installedTemplates[0]?.[0]?.label, "CommonSwarm");
  assert.equal(
    installedTemplates[0]?.[0]?.submenu?.some((item) => item.label === "Local Host Runtime Limit…"),
    false,
    "external host mode must not expose embedded runtime limit menu item",
  );

  // When an embedded host boots (or transitions into embedded mode), the menu exposes Local Host Runtime Limit…
  const embeddedTemplates: Array<readonly { label?: string; submenu?: readonly { label?: string; click?: () => void }[] }[]> = [];
  const embeddedUserDataDir = mkdtempSync(join(tmpdir(), "cs-runtime-limit-menu-emb-"));
  t.after(() => rmSync(embeddedUserDataDir, { recursive: true, force: true }));
  const embeddedFake = createFakeEmbeddedHost({ mode: "embedded", state: "running" });
  const embeddedDialogCalls: unknown[] = [];
  await startDesktopApplication({
    electron: {
      ...electron,
      app: { ...electron.app, getPath: () => embeddedUserDataDir },
      menu: {
        buildFromTemplate: (template) => template,
        setApplicationMenu: (menu) => {
          embeddedTemplates.push(menu as typeof embeddedTemplates[number]);
        },
      },
      dialog: {
        showSaveDialog: async () => ({ canceled: true }),
        showMessageBox: async (opts) => {
          embeddedDialogCalls.push(opts);
          return { response: 0 };
        },
      },
    },
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    preloadPath: join(SHELL_ROOT, "apps/desktop/src/preload-entry.cjs"),
    embeddedHost: embeddedFake,
    disableAutoUpdate: true,
  });
  assert.equal(embeddedTemplates.length, 1);
  assert.equal(embeddedTemplates[0]?.[0]?.label, "CommonSwarm");
  const limitMenuItem = embeddedTemplates[0]?.[0]?.submenu?.find(
    (item) => item.label === "Local Host Runtime Limit…",
  );
  assert.ok(limitMenuItem?.click, "embedded host must wire CommonSwarm > Local Host Runtime Limit…");
  await limitMenuItem.click();
  assert.equal(embeddedDialogCalls.length, 1, "menu click must open native dialog or error dialog");

  // When embedded host is unenrolled (needs_setup), clicking Local Host Runtime Limit… routes
  // straight to "Set up this Mac" in the renderer instead of showing a dead-end error box.
  const unenrolledTemplates: Array<readonly { label?: string; submenu?: readonly { label?: string; click?: () => void }[] }[]> = [];
  const unenrolledUserDataDir = mkdtempSync(join(tmpdir(), "cs-runtime-limit-menu-setup-"));
  t.after(() => rmSync(unenrolledUserDataDir, { recursive: true, force: true }));
  const unenrolledFake = createFakeEmbeddedHost({ mode: "embedded", state: "needs_setup" });
  const unenrolledDialogCalls: unknown[] = [];
  const pushedEvents: Array<{ channel: string; payload: unknown }> = [];
  await startDesktopApplication({
    electron: {
      ...electron,
      app: { ...electron.app, getPath: () => unenrolledUserDataDir },
      menu: {
        buildFromTemplate: (template) => template,
        setApplicationMenu: (menu) => {
          unenrolledTemplates.push(menu as typeof unenrolledTemplates[number]);
        },
      },
      dialog: {
        showSaveDialog: async () => ({ canceled: true }),
        showMessageBox: async (opts) => {
          unenrolledDialogCalls.push(opts);
          return { response: 0 };
        },
      },
      createBrowserWindow: () => ({
        webContents: {
          mainFrame,
          on: () => {},
          setWindowOpenHandler: () => {},
          send: (channel: string, payload: unknown) => {
            pushedEvents.push({ channel, payload });
          },
        },
        loadURL: async () => {},
        focus: () => {},
      }),
    },
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    preloadPath: join(SHELL_ROOT, "apps/desktop/src/preload-entry.cjs"),
    embeddedHost: unenrolledFake,
    disableAutoUpdate: true,
  });
  const unenrolledLimitItem = unenrolledTemplates[0]?.[0]?.submenu?.find(
    (item) => item.label === "Local Host Runtime Limit…",
  );
  assert.ok(unenrolledLimitItem?.click);
  await unenrolledLimitItem.click();
  assert.equal(unenrolledDialogCalls.length, 0, "unenrolled menu click must not show a dead-end error dialog");
  assert.ok(
    pushedEvents.some((ev) => ev.channel === "commonswarm:event:setupLocalHostRequested"),
    "unenrolled menu click must route renderer straight to Set up this Mac",
  );
});

test("HOST_CONFIGURE_RUNTIME_LIMIT: parameterless IPC rejects payloads, enforces native OS dialog, coalesces concurrent calls, and updates HOST_GET_STATUS", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-runtime-limit-ipc-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));

  const identityPub = createFakeEd25519PubB64Url();
  let currentPolicyMode: RuntimeMode = "approval-required";
  let dialogCalls = 0;
  let nextChoice: RuntimeMode | undefined = "auto-accept-edits";
  let deferredChoice: { resolve: (mode: RuntimeMode | undefined) => void } | null = null;
  const policyUpdates: Array<{
    socketPath: string;
    ownerAuthToken: string;
    params: { max_runtime_mode: RuntimeMode; expected_max_runtime_mode: RuntimeMode };
  }> = [];
  const pushedStatuses: DesktopLocalHostStatus[] = [];

  const embeddedHost = createFakeEmbeddedHost({ mode: "embedded", state: "running", ownerUserId: USER_A });
  const brokerIpc: BrokerOwnerIpcPort = {
    getStatus: async () =>
      ({
        device_id: DEVICE_ID,
        device_generation: 1,
        owner_user_id: USER_A,
        identity_pubkey_ed25519: identityPub,
        trusted_control_keys: [],
        policy: { max_runtime_mode: currentPolicyMode },
      }) as unknown as Awaited<ReturnType<BrokerOwnerIpcPort["getStatus"]>>,
    approveControlKey: async () => {
      throw new Error("unused");
    },
    addOrUpdateBinding: async () => {
      throw new Error("unused");
    },
  };

  const { host, trustedEvent } = createSignedInDesktopHost({
    dataDir,
    embeddedHost,
    brokerIpc,
    chooseLocalHostRuntimeLimit: async () => {
      dialogCalls += 1;
      if (deferredChoice) {
        return await new Promise<RuntimeMode | undefined>((resolveChoice) => {
          deferredChoice = { resolve: resolveChoice };
        });
      }
      return nextChoice;
    },
    updateEmbeddedRuntimeLimitPolicy: async (socketPath, ownerAuthToken, params) => {
      policyUpdates.push({ socketPath, ownerAuthToken, params });
      currentPolicyMode = params.max_runtime_mode;
      return { ok: true };
    },
    onLocalHostStatusChanged: (status) => {
      pushedStatuses.push(status);
    },
  });

  await host.accounts.commitSignedInSession({
    accessToken: "at-a",
    refreshToken: "rt-a",
    expiresAt: Math.floor(Date.now() / 1000) + 3_600,
    user: {
      id: USER_A,
      email: "owner@commonswarm.com",
      label: "Owner",
    },
  });
  const snap = host.getAuthStateSnapshot();
  const claim = {
    loginId: snap.activeAccount!.loginId,
    workspaceId: snap.activeWorkspaceId,
    viewGeneration: snap.viewGeneration,
  };

  // 1. Preload strips any renderer-supplied arguments on both TS and CJS entrypoints.
  const invokedCalls: Array<{ channel: string; payload: unknown }> = [];
  const preloadApi = createDesktopPreloadApi({
    invoke: async (channel, payload) => {
      invokedCalls.push({ channel, payload });
      return { ok: true, data: { changed: false, previousMaxRuntimeMode: "approval-required", maxRuntimeMode: "approval-required" } };
    },
    on: () => {},
    removeListener: () => {},
  });
  await (preloadApi.configureLocalHostRuntimeLimit as unknown as (arg?: unknown) => Promise<unknown>)({
    maxRuntimeMode: "full-access",
  });
  assert.deepEqual(invokedCalls, [
    { channel: DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, payload: undefined },
  ]);

  const require = createRequire(import.meta.url);
  const cjsPreload = require(join(SHELL_ROOT, "apps/desktop/src/preload-entry.cjs")) as {
    CHANNELS: Record<string, string>;
    buildBridge: (ipc: {
      invoke: (channel: string, payload?: unknown) => Promise<unknown>;
      on: () => void;
      removeListener: () => void;
    }) => Record<string, (...args: unknown[]) => Promise<unknown>>;
  };
  assert.equal(cjsPreload.CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT);
  const cjsCalls: Array<{ channel: string; payload: unknown }> = [];
  const cjsBridge = cjsPreload.buildBridge({
    invoke: async (channel, payload) => {
      cjsCalls.push({ channel, payload });
      return { ok: true, data: null };
    },
    on: () => {},
    removeListener: () => {},
  });
  await cjsBridge.configureLocalHostRuntimeLimit!({ maxRuntimeMode: "full-access" });
  assert.deepEqual(cjsCalls, [
    { channel: DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, payload: undefined },
  ]);

  // 2. Main-process IPC rejects untrusted senders AND any non-empty payload arguments.
  const untrustedRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT,
    { senderFrame: { url: "https://evil.example/" }, sender: { mainFrame: trustedEvent.senderFrame } },
    undefined,
  );
  assert.equal(untrustedRes.ok, false);
  assert.equal(dialogCalls, 0);

  const injectedModeRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT,
    trustedEvent,
    { maxRuntimeMode: "full-access" },
  );
  assert.equal(injectedModeRes.ok, false);
  if (!injectedModeRes.ok) {
    assert.equal(injectedModeRes.error.code, "unknown_field");
  }
  assert.equal(dialogCalls, 0);

  const injectedStringRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT,
    trustedEvent,
    "full-access",
  );
  assert.equal(injectedStringRes.ok, false);
  if (!injectedStringRes.ok) {
    assert.equal(injectedStringRes.error.code, "invalid_payload");
  }
  assert.equal(dialogCalls, 0);

  // 3. Unauthenticated HOST_GET_STATUS does NOT disclose maxRuntimeMode; account-fenced call DOES.
  const unauthStatus = await host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_GET_STATUS, trustedEvent, undefined);
  assert.equal(unauthStatus.ok, true);
  if (unauthStatus.ok) {
    assert.equal((unauthStatus.data as DesktopLocalHostStatus).maxRuntimeMode, null);
  }
  const authStatusBefore = await host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_GET_STATUS, trustedEvent, { context: claim });
  assert.equal(authStatusBefore.ok, true);
  if (authStatusBefore.ok) {
    assert.equal((authStatusBefore.data as DesktopLocalHostStatus).maxRuntimeMode, "approval-required");
  }

  // 4. Native OS dialog cancellation preserves existing policy without calling update_policy.
  nextChoice = undefined;
  const cancelRes = await host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, trustedEvent, undefined);
  assert.equal(cancelRes.ok, true);
  if (cancelRes.ok) {
    assert.deepEqual(cancelRes.data, {
      changed: false,
      previousMaxRuntimeMode: "approval-required",
      maxRuntimeMode: "approval-required",
    });
  }
  assert.equal(dialogCalls, 1);
  assert.equal(policyUpdates.length, 0);
  assert.equal(pushedStatuses.length, 0);

  // 5. Concurrent calls coalesce cleanly into a single native OS dialog and CAS update_policy.
  deferredChoice = { resolve: () => {} };
  const p1 = host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, trustedEvent, undefined);
  const p2 = host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, trustedEvent, undefined);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(dialogCalls, 2, "concurrent calls must coalesce into one OS dialog");
  deferredChoice!.resolve("auto-accept-edits");
  deferredChoice = null;
  const [res1, res2] = await Promise.all([p1, p2]);
  assert.equal(res1.ok, true);
  assert.equal(res2.ok, true);
  if (res1.ok && res2.ok) {
    assert.deepEqual(res1.data, {
      changed: true,
      previousMaxRuntimeMode: "approval-required",
      maxRuntimeMode: "auto-accept-edits",
    });
    assert.deepEqual(res2.data, res1.data);
  }
  assert.equal(policyUpdates.length, 1);
  assert.equal(policyUpdates[0]?.socketPath, "/tmp/fake-embedded-owner.sock");
  assert.equal(policyUpdates[0]?.ownerAuthToken, "per-boot-owner-token-secret");
  assert.deepEqual(policyUpdates[0]?.params, {
    max_runtime_mode: "auto-accept-edits",
    expected_max_runtime_mode: "approval-required",
  });
  assert.equal(pushedStatuses.length, 1);

  const authStatusAfter = await host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_GET_STATUS, trustedEvent, { context: claim });
  assert.equal(authStatusAfter.ok, true);
  if (authStatusAfter.ok) {
    assert.equal((authStatusAfter.data as DesktopLocalHostStatus).maxRuntimeMode, "auto-accept-edits");
  }

  // 6. Account switch while native dialog is open aborts cleanly without calling update_policy.
  deferredChoice = { resolve: () => {} };
  const pendingDuringSwitch = host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, trustedEvent, undefined);
  await new Promise((r) => setTimeout(r, 15));
  await host.accounts.commitSignedInSession({
    accessToken: "at-b",
    refreshToken: "rt-b",
    expiresAt: Math.floor(Date.now() / 1000) + 3_600,
    user: {
      id: USER_B,
      email: "other@commonswarm.com",
      label: "Other",
    },
  });
  deferredChoice!.resolve("full-access");
  deferredChoice = null;
  const switchRes = await pendingDuringSwitch;
  assert.equal(switchRes.ok, false);
  assert.equal(policyUpdates.length, 1, "account switch mid-dialog must never mutate host policy");

  // 7. Non-embedded (hardened/external) hosts fail closed without opening the dialog.
  embeddedHost.setStatus({ mode: "hardened" });
  const hardenedRes = await host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, trustedEvent, undefined);
  assert.equal(hardenedRes.ok, false);
  if (!hardenedRes.ok) {
    assert.equal(hardenedRes.error.code, "local_host_unavailable");
  }
});

test("HOST_CONFIGURE_RUNTIME_LIMIT: fences cross-account joiners, cancel/unchanged after switch or sign-out, and switch/restart during broker acknowledgement", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-runtime-limit-fence-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));

  const identityPub = createFakeEd25519PubB64Url();
  let currentPolicyMode: RuntimeMode = "approval-required";
  let dialogCalls = 0;
  let pendingDialog: { resolve: (mode: RuntimeMode | undefined) => void } | null = null;
  let pendingUpdate: { resolve: () => void } | null = null;
  let updatePolicyCalls = 0;

  const embeddedHost = createFakeEmbeddedHost({ mode: "embedded", state: "running", ownerUserId: USER_A });
  const brokerIpc: BrokerOwnerIpcPort = {
    getStatus: async () =>
      ({
        device_id: DEVICE_ID,
        device_generation: 1,
        owner_user_id: USER_A,
        identity_pubkey_ed25519: identityPub,
        trusted_control_keys: [],
        policy: { max_runtime_mode: currentPolicyMode },
      }) as unknown as Awaited<ReturnType<BrokerOwnerIpcPort["getStatus"]>>,
    approveControlKey: async () => {
      throw new Error("unused");
    },
    addOrUpdateBinding: async () => {
      throw new Error("unused");
    },
  };

  const { host, trustedEvent } = createSignedInDesktopHost({
    dataDir,
    embeddedHost,
    brokerIpc,
    chooseLocalHostRuntimeLimit: async () => {
      dialogCalls += 1;
      return await new Promise<RuntimeMode | undefined>((resolveChoice) => {
        pendingDialog = { resolve: resolveChoice };
      });
    },
    updateEmbeddedRuntimeLimitPolicy: async (_socket, _token, params) => {
      updatePolicyCalls += 1;
      await new Promise<void>((resolveUpdate) => {
        pendingUpdate = { resolve: resolveUpdate };
      });
      currentPolicyMode = params.max_runtime_mode;
      return { ok: true };
    },
  });

  const signIn = async (userId: string, email: string) => {
    await host.accounts.commitSignedInSession({
      accessToken: `at-${userId}`,
      refreshToken: `rt-${userId}`,
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: userId, email, label: email },
    });
  };

  // Scenario A: Account switches while dialog is pending -> new account CANNOT join in-flight
  // dialog (global one-dialog limit preserved), and cancelling original dialog discloses no mode.
  await signIn(USER_A, "owner-a@commonswarm.com");
  const callA1 = host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, trustedEvent, undefined);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(dialogCalls, 1);

  await signIn(USER_B, "owner-b@commonswarm.com");
  const joinAttemptByB = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT,
    trustedEvent,
    undefined,
  );
  assert.equal(joinAttemptByB.ok, false, "switched account must never join prior owner's dialog");
  if (!joinAttemptByB.ok) {
    assert.equal(joinAttemptByB.error.code, "stale_context");
  }
  assert.equal(dialogCalls, 1, "global one-dialog limit must prevent opening a second dialog");
  assert.equal("data" in joinAttemptByB, false);

  // Resolve pending dialog as Cancel -> must fail closed without disclosing previousMaxRuntimeMode/maxRuntimeMode.
  pendingDialog!.resolve(undefined);
  pendingDialog = null;
  const resA1 = await callA1;
  assert.equal(resA1.ok, false, "cancel after account switch must not disclose runtime mode");
  assert.equal("data" in resA1, false);
  assert.equal(updatePolicyCalls, 0);

  // Scenario B: Account switches while dialog is pending, then user selects unchanged mode -> must fail closed.
  await signIn(USER_A, "owner-a@commonswarm.com");
  const callA2 = host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, trustedEvent, undefined);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(dialogCalls, 2);

  await signIn(USER_B, "owner-b@commonswarm.com");
  pendingDialog!.resolve("approval-required");
  pendingDialog = null;
  const resA2 = await callA2;
  assert.equal(resA2.ok, false, "unchanged selection after account switch must not disclose runtime mode");
  assert.equal("data" in resA2, false);
  assert.equal(updatePolicyCalls, 0);

  // Scenario C: Sign-out while dialog is pending -> signed-out caller cannot join, and cancel fails closed.
  await signIn(USER_A, "owner-a@commonswarm.com");
  const callA3 = host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, trustedEvent, undefined);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(dialogCalls, 3);

  await host.accounts.signOutAll();
  const joinAfterSignOut = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT,
    trustedEvent,
    undefined,
  );
  assert.equal(joinAfterSignOut.ok, false, "signed-out caller must never join prior owner's dialog");
  if (!joinAfterSignOut.ok) {
    assert.equal(joinAfterSignOut.error.code, "unauthenticated");
  }
  assert.equal(dialogCalls, 3);

  pendingDialog!.resolve(undefined);
  pendingDialog = null;
  const resA3 = await callA3;
  assert.equal(resA3.ok, false, "cancel after sign-out must not disclose runtime mode");
  assert.equal("data" in resA3, false);
  assert.equal(updatePolicyCalls, 0);

  // Scenario D: Account switches DURING broker update_policy acknowledgement -> post-update disclosure fence rejects.
  await signIn(USER_A, "owner-a@commonswarm.com");
  const callA4 = host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, trustedEvent, undefined);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(dialogCalls, 4);
  pendingDialog!.resolve("auto");
  pendingDialog = null;
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(updatePolicyCalls, 1);

  await signIn(USER_B, "owner-b@commonswarm.com");
  pendingUpdate!.resolve();
  pendingUpdate = null;
  const resA4 = await callA4;
  assert.equal(resA4.ok, false, "account switch during broker acknowledgement must not disclose updated mode");
  assert.equal("data" in resA4, false);

  // Scenario E: Host token rotates DURING broker update_policy acknowledgement -> post-update disclosure fence rejects.
  await signIn(USER_A, "owner-a@commonswarm.com");
  const callA5 = host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_CONFIGURE_RUNTIME_LIMIT, trustedEvent, undefined);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(dialogCalls, 5);
  pendingDialog!.resolve("full-access");
  pendingDialog = null;
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(updatePolicyCalls, 2);

  embeddedHost.setSocketAndToken("/tmp/fake-embedded-owner.sock", "rotated-owner-token");
  pendingUpdate!.resolve();
  pendingUpdate = null;
  const resA5 = await callA5;
  assert.equal(resA5.ok, false, "host identity rotation during broker acknowledgement must not disclose updated mode");
  assert.equal("data" in resA5, false);
});

test("broker copy + LaunchHostThreadDialog + HostPairingSection + App.tsx contracts preserve remote/local boundary", () => {
  const brokerSrc = readFileSync(join(REPO_ROOT, "src/host/broker/broker.ts"), "utf8");
  assert.match(
    brokerSrc,
    /Use Change host limit or open CommonSwarm > Local Host Runtime Limit… in the menu bar\./,
    "broker local workspace error must name the exact inline action and CommonSwarm menu path",
  );
  assert.match(
    brokerSrc,
    /update max_runtime_mode in the target host's policy\.json and restart the host\./,
    "broker remote host error must still instruct updating policy.json",
  );

  const launchDialogSrc = readFileSync(
    join(SHELL_ROOT, "apps/web/src/agent-dm/LaunchHostThreadDialog.tsx"),
    "utf8",
  );
  assert.match(launchDialogSrc, /formatRuntimeModeLabel\(mode\)/);
  assert.match(launchDialogSrc, /<Select\b/);
  assert.match(launchDialogSrc, /<PickerRowContent\b/);
  assert.match(launchDialogSrc, /<Textarea\b/);
  assert.doesNotMatch(launchDialogSrc, /<select\b/);
  assert.doesNotMatch(launchDialogSrc, /<textarea\b/);
  assert.match(launchDialogSrc, /onConfigureLocalHostRuntimeLimit && localHostMaxRuntimeMode/);
  assert.match(launchDialogSrc, /errorIsRuntimeLimit && onConfigureLocalHostRuntimeLimit/);
  assert.match(launchDialogSrc, /data-launch-change-host-limit=""/);
  assert.match(launchDialogSrc, /data-launch-error-change-host-limit=""/);

  const settingsViewSrc = readFileSync(
    join(SHELL_ROOT, "apps/web/src/settings/SettingsView.tsx"),
    "utf8",
  );
  assert.match(settingsViewSrc, /<SettingsGroup\b/);
  assert.match(settingsViewSrc, /data-settings-change-host-limit=""/);
  assert.match(settingsViewSrc, /hostPairing\?\.localHostPairing\?\.onConfigureRuntimeLimit/);

  const pairingSrc = readFileSync(
    join(SHELL_ROOT, "apps/web/src/settings/HostPairingSection.tsx"),
    "utf8",
  );
  assert.match(pairingSrc, /isLocalHost && localHostPairing\?\.maxRuntimeMode/);
  assert.match(pairingSrc, /isLocalHost && localHostPairing\?\.onConfigureRuntimeLimit/);
  assert.match(pairingSrc, /data-host-change-runtime-limit=\{idLower\}/);

  const appSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/App.tsx"), "utf8");
  assert.match(
    appSrc,
    /localHostMaxRuntimeMode=\{localDialogDevice \? \(localHostStatus\?\.maxRuntimeMode \?\? null\) : null\}/,
    "App.tsx must only pass localHostMaxRuntimeMode when target device is the local embedded host",
  );
  assert.match(
    appSrc,
    /onConfigureLocalHostRuntimeLimit=\{\s*localDialogDevice && desktopOnboardingBridge\?\.configureLocalHostRuntimeLimit/,
    "App.tsx must never pass local-host configure button for remote/non-embedded hosts",
  );
  assert.match(appSrc, /maxRuntimeMode:\s*null,/);
});

test("New agent dialog default runtime mode, Advanced declutter, and SettingsView Advanced declutter contracts", () => {
  // 1. Default runtime mode aligns to `auto`, clamped down to any stricter live host ceiling
  //    (and never auto-escalating to `full-access`).
  assert.equal(DEFAULT_NEW_AGENT_RUNTIME_MODE, "auto");
  assert.equal(resolveDefaultLaunchRuntimeMode(null), "auto");
  assert.equal(resolveDefaultLaunchRuntimeMode(undefined), "auto");
  assert.equal(resolveDefaultLaunchRuntimeMode("auto"), "auto");
  assert.equal(resolveDefaultLaunchRuntimeMode("full-access"), "auto");
  assert.equal(resolveDefaultLaunchRuntimeMode("auto-accept-edits"), "auto-accept-edits");
  assert.equal(resolveDefaultLaunchRuntimeMode("approval-required"), "approval-required");

  // 2. LaunchHostThreadDialog declutter:
  //    - Computer selector shown only when 2+ hosts exist (`devices.length > 1`)
  //    - Up front: Agent name, Computer (2+), Project/folder, First message
  //    - Collapsed-by-default Advanced disclosure (`useState(false)`) holds Provider/Model,
  //      Permissions/Host limit, Channels, Checkout/Worktree options, and Thread title
  //    - Auto-expands Advanced only when a runtime-limit warning or error fires
  const launchDialogSrc = readFileSync(
    join(SHELL_ROOT, "apps/web/src/agent-dm/LaunchHostThreadDialog.tsx"),
    "utf8",
  );
  assert.match(launchDialogSrc, /resolveDefaultLaunchRuntimeMode\(localHostMaxRuntimeMode\)/);
  assert.match(launchDialogSrc, /devices && devices\.length > 1 && onSelectDeviceId/);
  assert.match(launchDialogSrc, /const \[advancedOpen, setAdvancedOpen\] = useState\(false\);/);
  assert.match(launchDialogSrc, /if \(exceedsLocalLimit \|\| \(error && errorIsRuntimeLimit\)\) \{\s*setAdvancedOpen\(true\);/);
  assert.match(launchDialogSrc, /<Collapsible open=\{advancedOpen\} onOpenChange=\{setAdvancedOpen\} data-launch-advanced="">/);
  assert.match(launchDialogSrc, /<CollapsibleTrigger data-opens="advanced" data-launch-advanced-trigger="">/);

  const launchAdvancedStart = launchDialogSrc.indexOf("data-launch-advanced=\"\"");
  const launchAdvancedEnd = launchDialogSrc.indexOf("</Collapsible>", launchAdvancedStart);
  assert.ok(launchAdvancedStart > 0 && launchAdvancedEnd > launchAdvancedStart);
  const launchBeforeAdvanced = launchDialogSrc.slice(0, launchAdvancedStart);
  const launchInsideAdvanced = launchDialogSrc.slice(launchAdvancedStart, launchAdvancedEnd);

  assert.match(launchBeforeAdvanced, /data-launch-agent-name=""/);
  assert.match(launchBeforeAdvanced, /data-launch-device=""/);
  assert.match(launchBeforeAdvanced, /data-launch-project=""/);
  assert.match(launchBeforeAdvanced, /aria-label="First message"/);
  assert.doesNotMatch(launchBeforeAdvanced, /data-launch-runtime-mode=""/);
  assert.doesNotMatch(launchBeforeAdvanced, /data-launch-strategy=""/);

  assert.match(launchInsideAdvanced, /aria-label="Provider"/);
  assert.match(launchInsideAdvanced, /aria-label="Model"/);
  assert.match(launchInsideAdvanced, /data-launch-runtime-mode=""/);
  assert.match(launchInsideAdvanced, /data-launch-change-host-limit=""/);
  assert.match(launchInsideAdvanced, /Channels/);
  assert.match(launchInsideAdvanced, /data-launch-strategy=""/);
  assert.match(launchInsideAdvanced, /aria-label="Thread title"/);

  // 3. SettingsView layout:
  //    - Up top: Workspace settings, Appearance, Accounts, unified This Mac (status + limit + Providers),
  //      Hosts, Connectors, Version
  //    - Collapsed-by-default Advanced disclosure (`useState(false)`) holds Control keys,
  //      DesktopPermissionsSection, Diagnostics, and Open Source Notices
  //    - Hardened single-account fallback guard at click time when onSignOutAccount is omitted
  const settingsViewSrc = readFileSync(
    join(SHELL_ROOT, "apps/web/src/settings/SettingsView.tsx"),
    "utf8",
  );
  assert.match(settingsViewSrc, /const \[advancedOpen, setAdvancedOpen\] = useState\(false\);/);
  assert.match(
    settingsViewSrc,
    /accounts\.length === 1 && accounts\[0\]\?\.loginId === confirm\.loginId/,
    "SettingsView optional onSignOutAccount fallback must verify single-account loginId at click time",
  );
  assert.match(settingsViewSrc, /<Collapsible open=\{advancedOpen\} onOpenChange=\{setAdvancedOpen\} data-settings-advanced="">/);
  assert.match(settingsViewSrc, /<CollapsibleTrigger data-opens="advanced" data-settings-advanced-trigger="">/);

  const settingsAdvancedStart = settingsViewSrc.indexOf("data-settings-advanced=\"\"");
  const settingsAdvancedEnd = settingsViewSrc.indexOf("</Collapsible>", settingsAdvancedStart);
  assert.ok(settingsAdvancedStart > 0 && settingsAdvancedEnd > settingsAdvancedStart);
  const settingsBeforeAdvanced = settingsViewSrc.slice(0, settingsAdvancedStart);
  const settingsInsideAdvanced = settingsViewSrc.slice(settingsAdvancedStart, settingsAdvancedEnd);

  assert.match(settingsBeforeAdvanced, /aria-label="Workspace settings"/);
  assert.match(settingsBeforeAdvanced, /aria-label="Appearance"/);
  assert.match(settingsBeforeAdvanced, /aria-label="Accounts"/);
  assert.match(settingsBeforeAdvanced, /aria-label="This Mac"/);
  assert.match(settingsBeforeAdvanced, /data-settings-change-host-limit=""/);
  assert.match(settingsBeforeAdvanced, /<ProjectProviderSection\b/);
  assert.match(settingsBeforeAdvanced, /<HostPairingSection pairing=\{hostPairing\} section="hosts"/);
  assert.match(settingsBeforeAdvanced, /<ConnectorsSection\b/);
  assert.match(settingsBeforeAdvanced, /aria-label="Version and updates"/);
  assert.doesNotMatch(settingsBeforeAdvanced, /<DesktopPermissionsSection\b/);
  assert.doesNotMatch(settingsBeforeAdvanced, /Open Source Notices/);

  assert.match(settingsInsideAdvanced, /<HostPairingSection pairing=\{hostPairing\} section="control-keys"/);
  assert.match(settingsInsideAdvanced, /<DesktopPermissionsSection\b/);
  assert.match(settingsInsideAdvanced, /Open Source Notices/);
});
