import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, extname, join, resolve, sep } from "node:path";
import { test } from "node:test";
import { persistTestHostEnrollment } from "./support/desktop-provider-enrollment.ts";
import { resolveHostStatePaths } from "../../src/host/cli/state.ts";
import { chromium, _electron } from "playwright-core";
import { HostBroker } from "../../src/host/broker/broker.ts";
import { generateRelayTicketSigningKey } from "../../src/host/broker/crypto.ts";
import { BrokerIpcClient, BrokerIpcServer } from "../../src/host/broker/ipc.ts";
import { createDefaultHostPolicy } from "../../src/host/broker/policy.ts";
import type { EngineTransport } from "../../src/host/engine-adapter/client.ts";
import { openLocalProject } from "../../src/host/engine-adapter/local-project.ts";
import { withBundledEngine } from "../../tests/support/bundled-engine.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { DESKTOP_APP_ORIGIN, DESKTOP_IPC_CHANNELS as IPC } from "../apps/desktop/src/constants.ts";
import { EncryptedDesktopCredentialStore } from "../apps/desktop/src/safe-storage.ts";
import { InstallationControlKeys } from "../apps/desktop/src/installation-control-key.ts";
import type { EmbeddedHostSupervisor } from "../apps/desktop/src/embedded-host.ts";
import type { ProjectProviderEvent } from "../packages/contracts/src/project-providers.ts";

import { projectProviderUsage } from "../../src/host/engine-adapter/provider-usage.ts";

test("provider usage egress excludes free text, credential fields and malformed measurements", () => {
  const secret = "fixture-private-session-cookie";
  const row = { driver: "codex", instanceId: "codex", installed: true, enabled: true, version: "1.2.3",
    displayName: secret, token: secret, cookie: secret, environment: [{ value: secret }],
    versionAdvisory: { status: "behind_latest", latestVersion: "2.0.1", updateCommand: secret },
    updateState: { output: secret }, auth: { email: secret }, usageLimits: { credentialFingerprint: secret,
      windows: [{ kind: "weekly", usedPercent: 14, resetsAt: "2026-12-09T12:00:00.000Z", id: secret, label: secret },
        { usedPercent: 101 }] } };
  assert.deepEqual(projectProviderUsage([row, { ...row, instanceId: "other" }], ["codex"], true), [{
    driver: "codex", instanceId: "codex", installed: true, enabled: true, updateStatus: null, meterStatus: null, version: "1.2.3", latestVersion: "2.0.1", advisory: "behind_latest",
    windows: [{ kind: "weekly", usedPercent: 14, resetsAt: "2026-12-09T12:00:00.000Z" }],
  }]);
  for (const installedVersion of [null, secret]) {
    assert.equal(projectProviderUsage([{ ...row, installedVersion }], ["codex"], true)[0]?.version, null);
  }
});

const bundle = process.env.CS_TEST_ENGINE_DIR;
const build = resolve(import.meta.dirname, "../apps/web/dist-capture");
test("native project provider controls persist on the bundled engine through the paired Desktop host", {
  skip: !bundle && "Set CS_TEST_ENGINE_DIR and build the web capture entry", timeout: 90_000,
}, async () => {
  await withBundledEngine(bundle!, async ({ adapter, transport, settings, workspaceRoot }) => {
    const root = await mkdtemp(join(tmpdir(), "cs-providers-"));
    const dataDir = join(root, "desktop");
    const stateDir = join(root, "broker");
    const projectRoot = join(workspaceRoot, "CommonSwarm");
    await mkdir(projectRoot);
    const { id: projectId } = await openLocalProject(transport, projectRoot, () => {});
    await assert.rejects(settings.call("server.updateSettings", {
      patch: {}, providerInstanceMutation: { operation: "upsert", instanceId: "antigravity", instance: { driver: "antigravity", enabled: true } },
    }), /providers:manage/);
    const otherRoot = join(workspaceRoot, "Other project");
    await mkdir(otherRoot);
    const otherProject = await openLocalProject(transport, otherRoot, () => {});
    const ownerUserId = randomUUID(), workspaceId = randomUUID(), ownerAuthToken = randomUUID();
    const policy = { ...createDefaultHostPolicy(), allowed_providers: ["codex", "claudeAgent", "antigravity"], allowed_workspace_roots: [projectRoot, otherRoot] };
    const broker = new HostBroker({ stateDir, embeddedWorkspace: workspaceRoot, ownerUserId, engineAdapter: adapter,
      initialPolicy: policy, relayTicketVerifyJwks: { keys: [generateRelayTicketSigningKey().publicJwk] } });
    persistTestHostEnrollment(stateDir, broker);
    broker.updateLocalPolicy(policy);
    const ownerSocketPath = join(stateDir, "owner.sock");
    const server = new BrokerIpcServer({ broker, ownerSocketPath, bridgeSocketPath: join(stateDir, "bridge.sock"), ownerAuthToken });
    const frame = { url: DESKTOP_APP_ORIGIN + "/" };
    const publicConfig = { apiUrl: "https://api.commonswarm.example", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" };
    const safeStorage = { isEncryptionAvailable: () => true, encryptString: (s: string) => Buffer.from(s), decryptString: (b: Buffer) => b.toString() };
    const keys = new InstallationControlKeys(new EncryptedDesktopCredentialStore({
      dataDir, platform: "darwin", safeStorage, fileName: "installation-control.vault.json",
    }), publicConfig.apiUrl);
    const key = keys.getOrCreate(ownerUserId);
    const { deviceId, deviceGeneration, identityPubEd25519 } = broker.identity;
    keys.rememberPairing(ownerUserId, key.keyId, { deviceId, deviceGeneration, identityPubEd25519 });
    broker.approveControlKey({ key_id: key.keyId, algorithm: "ecdsa-p256", public_key: key.publicKeyP256,
      fingerprint_sha256: key.fingerprintSha256, label: "Test installation" });
    let push: (event: ProjectProviderEvent) => void = () => {};
    // Pause after a real configuration read to change authority while a write is in flight.
    let afterConfigRead: (() => Promise<void>) | undefined;
    const writer: EngineTransport = {
      async call<Result>(method: string, params: Record<string, unknown>) {
        const result = await settings.call<Result>(method, params);
        if (method === "server.getConfig") await afterConfigRead?.();
        return result;
      },
      subscribe: settings.subscribe.bind(settings),
    };
    const host = new DesktopHost({ config: publicConfig, dataDir, safeStorage, platform: "darwin",
      engineDir: bundle, appVersion: JSON.parse(await readFile(resolve(import.meta.dirname, "../apps/desktop/package.json"), "utf8")).version,
      openExternal: () => {}, getMainFrame: () => frame, autoStartEmbeddedHost: false, onProjectProviders: event => push(event),
      embeddedHost: { stateDir, getBundledEngineManifest: () => null, getStatus: () => ({ mode: "embedded", state: "running" }), stop: async () => {},
        getVerifiedOwnerSocketPath: () => ownerSocketPath, getOwnerAuthToken: () => ownerAuthToken,
        withOwnerEngineTransport: (_scopes: string[], fn: (transport: EngineTransport) => Promise<void>) => fn(writer),
      } as unknown as EmbeddedHostSupervisor });
    let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined;
    let electron: Awaited<ReturnType<typeof _electron.launch>> | undefined;
    try {
      await server.start();
      const bridgeClient = new BrokerIpcClient(join(stateDir, "bridge.sock"), { authField: "owner_auth_token", authToken: ownerAuthToken });
      try {
        await bridgeClient.connect();
        await assert.rejects(bridgeClient.call("read_local_provider_usage", {
          ownerUserId, deviceId, deviceGeneration, projectId, keyId: key.keyId,
        }), /not allowed|forbidden|not permitted/i);
        await assert.rejects(bridgeClient.call("subscribe_project_providers", {
          ownerUserId, deviceId, deviceGeneration, projectId, keyId: key.keyId,
        }), /not allowed|forbidden|not permitted/i);
        await assert.rejects(bridgeClient.call("set_project_provider", { projectId, provider: "antigravity", enabled: true }),
          /not allowed|forbidden|not permitted/i);
      } finally {
        bridgeClient.close();
      }
      await host.accounts.commitSignedInSession({ accessToken: "isolated", refreshToken: "isolated", expiresAt: Date.now() / 1000 + 3600,
        user: { id: ownerUserId, email: null, displayName: "Owner" } });
      host.accounts.setActiveWorkspace(workspaceId);
      const { activeAccount, viewGeneration } = host.getAuthStateSnapshot();
      const target = { context: { loginId: activeAccount!.loginId, workspaceId, viewGeneration }, deviceId, deviceGeneration, projectId };
      const ipc = (channel: typeof IPC[keyof typeof IPC], input: unknown) => host.handleIpc(channel, { senderFrame: frame }, input);
      const engineConfig = await transport.call<{providers: {driver: string; displayName?: string}[]}>("server.getConfig", {});
      assert.ok(engineConfig.providers.some(p => p.displayName === "fixture-private-token-cookie"));
      const info = await ipc(IPC.APP_GET_INFO, undefined);
      assert.ok(info.ok && (info.data as {engineCommit: string}).engineCommit === "1cf91f7c89ce7e3f444b3119dfeec6afc9f529b1");
      const summary = await ipc(IPC.HOST_READ_PROVIDER_USAGE, target);
      assert.ok(summary.ok && Array.isArray(summary.data) && summary.data.some(p => p.driver === "codex"));
      assert.doesNotMatch(JSON.stringify(summary), /fixture-private|FIXTURE_ONLY/);
      assert.equal((await ipc(IPC.HOST_READ_PROVIDER_USAGE, { ...target, deviceGeneration: deviceGeneration + 1 })).ok, false);
      const ownerClient = new BrokerIpcClient(ownerSocketPath, { authField: "owner_auth_token", authToken: ownerAuthToken });
      try {
        await ownerClient.connect();
        const claim = { projectId, deviceId, deviceGeneration, ownerUserId, keyId: key.keyId };
        await assert.rejects(ownerClient.call("read_local_provider_usage", { ...claim, owner_auth_token: randomUUID() }),
          { code: "owner_auth_required" });
        for (const denied of [{ ownerUserId: randomUUID() }, { deviceGeneration: deviceGeneration + 1 }]) {
          await assert.rejects(ownerClient.call("read_local_provider_usage", { ...claim, ...denied }), { code: "local_owner_required" });
        }
      } finally { ownerClient.close(); }
      let sessionId = "";
      const captureDir = process.env.CS_TEST_USAGE_SCREENSHOTS;
      let page;
      if (captureDir) {
        const executablePath = process.env.CS_TEST_ELECTRON_PATH;
        assert.ok(executablePath, "Set CS_TEST_ELECTRON_PATH to the native Electron executable");
        const main = join(root, "capture.cjs");
        await writeFile(main, `const { app, BrowserWindow } = require('electron');
          app.whenReady().then(() => { const win = new BrowserWindow({ width: 1280, height: 860,
            webPreferences: { sandbox: true, contextIsolation: true } }); win.loadURL('about:blank'); });`);
        electron = await _electron.launch({ executablePath, args: ["--use-mock-keychain", "--password-store=basic",
          "--user-data-dir=" + join(root, "profile"), main], env: { PATH: process.env.PATH!, HOME: root, TMPDIR: root } });
        page = await electron.firstWindow();
      } else {
        browser = await chromium.launch();
        page = await browser.newPage({ viewport: { width: 1360, height: 930 }, colorScheme: "dark" });
      }
      page.on("pageerror", error => console.error("Provider route error", error.message));
      await page.route("**/*", async route => {
        const url = new URL(route.request().url());
        const file = resolve(build, "." + url.pathname);
        if (url.origin !== "https://desktop.test" || !file.startsWith(build + sep)) return route.abort();
        const types: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2" };
        try { await route.fulfill({ body: await readFile(file), contentType: types[extname(file)] ?? "application/octet-stream" }); }
        catch { await route.fulfill({ status: 404, body: "" }); }
      });
      await page.exposeFunction("openProviders", (input: { sessionId: string }) => {
        sessionId = input.sessionId;
        return ipc(IPC.HOST_OPEN_PROJECT_PROVIDERS, input);
      });
      await page.exposeFunction("closeProviders", (input: unknown) => ipc(IPC.HOST_CLOSE_PROJECT_PROVIDERS, input));
      await page.exposeFunction("setProvider", (input: unknown) => ipc(IPC.HOST_SET_PROJECT_PROVIDER, input));
      await page.exposeFunction("probeHost", () => adapter.probe());
      await page.exposeFunction("readUsage", (input: unknown) => ipc(IPC.HOST_READ_PROVIDER_USAGE, input));
      await page.exposeFunction("appInfo", () => ipc(IPC.APP_GET_INFO, undefined));
      await page.exposeFunction("checkUpdates", () => ipc(IPC.APP_CHECK_UPDATES, undefined));
      const fixture = { ...target, deviceLabel: "Local host", projects: [
        { projectId, workspaceRoot: projectRoot, title: "CommonSwarm" },
      ] };
      // Pass plain browser JavaScript: tsx's debug-name helpers do not exist in the renderer.
      await page.addInitScript({ content: `
        window.commonswarmDesktop = { getAppInfo: window.appInfo, checkForUpdates: window.checkUpdates,
          readProviderUsage: window.readUsage, openUpdateUrl() {}, onCheckForUpdatesRequested() { return () => {}; } };
        const listeners = new Set();
        window.receiveProviders = event => listeners.forEach(listener => listener(event));
        window.providerCaptureSettings = {
          ...${JSON.stringify(fixture)}, probeHost: window.probeHost,
          bridge: { openProjectProviders: window.openProviders, closeProjectProviders: window.closeProviders,
            setProjectProvider: window.setProvider,
            onProjectProviders(listener) { listeners.add(listener); return () => listeners.delete(listener); }
          }
        };` });
      push = event => {
        assert.doesNotMatch(JSON.stringify(event), /fixture-private|FIXTURE_ONLY/);
        void page.evaluate(event => (window as any).receiveProviders(event), event).catch(() => {}); };
      await page.goto("https://desktop.test/capture.html?state=provider-settings-live");
      const toggle = page.getByRole("switch", { name: "Enable Antigravity", exact: true });
      await toggle.waitFor();
      const versions = page.getByRole("region", { name: "Local provider CLIs" });
      await versions.getByText("Codex", {exact: true}).waitFor();
      if (captureDir) {
        await mkdir(captureDir, { recursive: true });
        await page.getByRole("button", { name: "Provider usage", exact: true }).click();
        const usage = page.getByRole("dialog", { name: "Provider usage" });
        await usage.getByRole("heading", { name: "Codex" }).waitFor();
        await page.evaluate(() => document.fonts.ready);
        await page.screenshot({ path: join(captureDir, "rail-usage.png"), animations: "disabled" });
        await page.keyboard.press("Escape");
        await page.locator('[data-slot="rail-update-button"]').click();
        const updates = page.getByRole("dialog", { name: "Version and updates" });
        await updates.getByText(/^v?\d+\.\d+\.\d+$/).last().waitFor();
        await updates.locator("dd").filter({ hasText: /\d+\.\d+\.\d+.*(Update|Up to date|Automatic checks off)/ }).waitFor();
        await page.screenshot({ path: join(captureDir, "rail-updates.png"), animations: "disabled" });
        await page.keyboard.press("Escape");
      }
      const change = { ...target, sessionId, provider: "antigravity", enabled: true };
      const foreignFrame = await host.handleIpc(IPC.HOST_SET_PROJECT_PROVIDER, { senderFrame: { url: "https://remote.example" } }, change);
      assert.equal(foreignFrame.ok, false);
      for (const invalid of [
        { ...change, sessionId: randomUUID() }, { ...change, projectId: otherProject.id },
        { ...change, deviceGeneration: deviceGeneration + 1 }, { ...change, deviceId: randomUUID() },
        { ...change, context: { ...target.context, workspaceId: randomUUID() } }, { ...change, config: { binaryPath: "/tmp/other" } },
      ]) {
        assert.equal((await ipc(IPC.HOST_SET_PROJECT_PROVIDER, invalid)).ok, false);
      }

      const settingsOnDisk = async () => {
        const config = await settings.call<{ projectSettingsOverrides: Record<string, { providerInstances?: Record<string, { enabled: boolean }> }> }>("server.getSettings", {});
        return config.projectSettingsOverrides[projectId]?.providerInstances?.antigravity?.enabled;
      };
      await page.getByRole("button", { name: "Select Antigravity", exact: true }).click();
      assert.equal(await page.getByRole("region", { name: "Antigravity device settings" }).locator("dt", { hasText: "Executable" })
        .locator("+ dd").textContent(), "Custom path configured");
      await toggle.click();
      await page.waitForFunction(() => document.querySelector('[aria-label="Enable Antigravity"]')?.getAttribute("aria-checked") === "true");
      assert.equal(await settingsOnDisk(), true);
      if (process.env.CS_TEST_PROVIDER_SCREENSHOT) {
        await toggle.waitFor({ state: "visible" });
        await page.waitForFunction(() => {
          const toggle = document.querySelector<HTMLElement>('[aria-label="Enable Antigravity"]');
          return toggle?.getAttribute("aria-checked") === "true" && !toggle.hasAttribute("data-disabled");
        });
        await toggle.evaluate(async element => {
          await document.fonts.ready;
          await Promise.all(element.getAnimations({ subtree: true }).map(animation => animation.finished.catch(() => {})));
        });
        await mkdir(dirname(process.env.CS_TEST_PROVIDER_SCREENSHOT), { recursive: true });
        await page.screenshot({ path: process.env.CS_TEST_PROVIDER_SCREENSHOT });
      }
      await toggle.click();
      await page.waitForFunction(() => document.querySelector('[aria-label="Enable Antigravity"]')?.getAttribute("aria-checked") === "false");
      assert.equal(await settingsOnDisk(), false);
      const reset = page.getByRole("button", { name: "Reset Antigravity enablement to default" });
      await reset.click();
      await reset.waitFor({ state: "detached" });
      assert.equal(await settingsOnDisk(), undefined);
      // Both projects and both workspaces belong to the same enrolled owner. A
      // fresh view can select either project, but cannot retarget a live write.
      const nextWorkspace = randomUUID();
      host.accounts.setActiveWorkspace(nextWorkspace);
      assert.equal((await ipc(IPC.HOST_SET_PROJECT_PROVIDER, change)).ok, false);
      const newContext = { ...target.context, workspaceId: nextWorkspace, viewGeneration: host.getAuthStateSnapshot().viewGeneration };
      const openProject = async (id: string) => {
        const view = { ...target, context: newContext, projectId: id, sessionId: randomUUID() };
        const first = new Promise<void>(resolve => {
          push = event => { if ("snapshot" in event && event.sessionId === view.sessionId) resolve(); };
        });
        assert.equal((await ipc(IPC.HOST_OPEN_PROJECT_PROVIDERS, view)).ok, true);
        await first;
        return view;
      };
      const same = await openProject(projectId);
      assert.equal((await ipc(IPC.HOST_SET_PROJECT_PROVIDER, { ...same, provider: "antigravity", enabled: true })).ok, true);
      assert.equal(await settingsOnDisk(), true);
      const next = await openProject(otherProject.id);
      assert.equal((await ipc(IPC.HOST_SET_PROJECT_PROVIDER, { ...same, provider: "antigravity", enabled: false })).ok, false);
      assert.equal((await ipc(IPC.HOST_SET_PROJECT_PROVIDER, { ...next, provider: "antigravity", enabled: true })).ok, true);
      assert.equal((await ipc(IPC.HOST_SET_PROJECT_PROVIDER, { ...next, projectId, provider: "antigravity", enabled: false })).ok, false);
      assert.equal(await settingsOnDisk(), true);
      const reading = Promise.withResolvers<void>();
      const resumeWrite = Promise.withResolvers<void>();
      afterConfigRead = () => { reading.resolve(); return resumeWrite.promise; };
      const inFlight = ipc(IPC.HOST_SET_PROJECT_PROVIDER, { ...next, provider: "antigravity", enabled: false });
      await reading.promise;
      broker.updateLocalPolicy({ ...policy, allowed_workspace_roots: [projectRoot] });
      resumeWrite.resolve();
      assert.equal((await inFlight).ok, false);
      afterConfigRead = undefined;
      assert.equal((await ipc(IPC.HOST_SET_PROJECT_PROVIDER, { ...next, provider: "antigravity", enabled: false })).ok, false);
      assert.equal((await ipc(IPC.HOST_OPEN_PROJECT_PROVIDERS, { ...next, sessionId: randomUUID() })).ok, false);
      broker.updateLocalPolicy(policy);
      // Enrollment withdrawal fences an existing write and any subsequent read.
      const reopened = await openProject(otherProject.id);
      await rm(resolveHostStatePaths(stateDir).enrollmentPath);
      assert.equal((await ipc(IPC.HOST_SET_PROJECT_PROVIDER, { ...reopened, provider: "antigravity", enabled: false })).ok, false);
      assert.equal((await ipc(IPC.HOST_OPEN_PROJECT_PROVIDERS, { ...reopened, sessionId: randomUUID() })).ok, false);

      persistTestHostEnrollment(stateDir, broker);
      const ownerView = await openProject(otherProject.id);
      await host.accounts.commitSignedInSession({ accessToken: "other", refreshToken: "other", expiresAt: Date.now() / 1000 + 3600,
        user: { id: randomUUID(), email: null, displayName: "Other account" } });
      host.accounts.setActiveWorkspace(nextWorkspace);
      const otherState = host.getAuthStateSnapshot();
      const otherContext = { loginId: otherState.activeAccount!.loginId, workspaceId: nextWorkspace, viewGeneration: otherState.viewGeneration };
      assert.equal((await ipc(IPC.HOST_OPEN_PROJECT_PROVIDERS, { ...ownerView, context: otherContext, sessionId: randomUUID() })).ok, false);
      assert.equal((await ipc(IPC.HOST_SET_PROJECT_PROVIDER, { ...ownerView, context: otherContext, provider: "antigravity", enabled: false })).ok, false);
      assert.equal((await ipc(IPC.HOST_READ_PROVIDER_USAGE, { ...target, context: otherContext })).ok, false);
      const final = await settings.call<{projectSettingsOverrides: Record<string, {providerInstances?: Record<string, {enabled?: boolean}>}>}>("server.getSettings", {});
      assert.equal(final.projectSettingsOverrides[otherProject.id]?.providerInstances?.antigravity?.enabled, true);
    } finally {
      push = () => {};
      await browser?.close();
      await electron?.close();
      await host.destroy();
      await server.close();
      broker.close();
      await rm(root, { recursive: true, force: true });
    }
  }, { providerInstances: { codex: { driver: "codex", displayName: "fixture-private-token-cookie", enabled: true, usageAccess: "denied" },
    claudeAgent: { driver: "claudeAgent", enabled: false }, antigravity: {
    driver: "antigravity", enabled: false, environment: [{ name: "FIXTURE_ONLY", value: "fixture-private-value", sensitive: true }],
    config: { binaryPath: "/nonexistent/fixture-private-command" },
  } } });
});
