import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { mkdtemp, mkdir, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import {
  buildElectronBuilderConfig,
  FORBIDDEN_PACK_GLOBS,
} from "../apps/desktop/electron-builder.config.mjs";
import { auditPackedDesktopBundle } from "../apps/desktop/scripts/after-pack.mjs";
import {
  adhocSignAndVerifyMacAppBundle,
  parseCodesignDisplayOutput,
  planMacAdhocSignTargets,
} from "../apps/desktop/scripts/adhoc-sign.mjs";
import { buildAsarBufferFromFiles } from "../apps/desktop/scripts/asar-util.mjs";
import { resolveNotarizeConfig, runNotarizeHook } from "../apps/desktop/scripts/notarize.mjs";
import {
  assembleSignedMacDesktopPackage,
  buildPublicCompileEnv,
  buildSigningEnv,
  validateSignedMacReleaseEnv,
} from "../apps/desktop/scripts/package-signed.mjs";
import { assembleUnsignedDesktopPackage } from "../apps/desktop/scripts/package-unsigned.mjs";
import {
  classifyUpstreamFiles,
  loadUpstreamPin,
  summarizeUpstreamComparison,
} from "../scripts/check-upstream-sync.mjs";
import { DESKTOP_IPC_CHANNELS, DESKTOP_EVENT_CHANNELS } from "../apps/desktop/src/constants.ts";
import { launchElectronDesktop, resolveAppProtocolAsset } from "../apps/desktop/src/electron-entry.ts";
import { createDesktopPreloadApi } from "../apps/desktop/src/preload.ts";
import { checkShellTrademarkHygiene } from "../scripts/check-trademark-hygiene.mjs";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const DESKTOP_ROOT = resolve(SHELL_ROOT, "apps/desktop");
const require = createRequire(import.meta.url);

function fakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });
const SERVICE_ROLE_KEY = fakeJwt({ role: "service_role", ref: "commonswarm" });

test("Phase C desktop packaging: unsigned macOS/Linux defaults, fail-closed opt-in signing, zero credentials/publish, & hardened entitlements", async () => {
  // 1. Default unsigned local config (zero signing, zero spend, zero auto-publish)
  const unsigned = buildElectronBuilderConfig({});
  assert.equal(unsigned.appId, "com.commonswarm.desktop");
  assert.equal(unsigned.productName, "CommonSwarm");
  assert.equal(unsigned.asar, true);
  assert.equal(unsigned.publish, null);
  assert.equal(unsigned.afterPack, "scripts/after-pack.mjs");
  assert.equal("afterSign" in unsigned, false);
  assert.equal(unsigned.mac.identity, null);
  assert.equal(unsigned.mac.hardenedRuntime, false);
  assert.equal(unsigned.mac.notarize, false);
  assert.equal(unsigned.dmg.sign, false);
  assert.ok(
    unsigned.mac.target.some(
      (t: { target: string; arch: string[] }) =>
        t.target === "dmg" && t.arch.includes("arm64") && t.arch.includes("x64"),
    ),
    "mac target must include dmg for arm64 and x64",
  );
  assert.ok(
    unsigned.mac.target.some(
      (t: { target: string; arch: string[] }) =>
        t.target === "zip" && t.arch.includes("arm64") && t.arch.includes("x64"),
    ),
    "mac target must include zip for Squirrel.Mac in-app auto-updates",
  );
  assert.deepEqual(unsigned.protocols, [{ name: "CommonSwarm", schemes: ["commonswarm"] }]);
  assert.ok(unsigned.linux.target.some((t: { target: string }) => t.target === "AppImage"));
  assert.ok(unsigned.linux.target.some((t: { target: string }) => t.target === "tar.gz"));
  for (const glob of FORBIDDEN_PACK_GLOBS) {
    assert.ok(unsigned.files.includes(glob), `missing forbidden pack glob ${glob}`);
  }

  // 2. Opt-in signing (CS_DESKTOP_SIGN=1) fails closed when credentials are missing
  assert.throws(
    () => buildElectronBuilderConfig({ CS_DESKTOP_SIGN: "1" }),
    /requires CSC_NAME or CSC_LINK/,
  );
  assert.throws(
    () => buildElectronBuilderConfig({ CS_DESKTOP_SIGN: "1", CSC_LINK: "base64-cert" }),
    /requires CSC_KEY_PASSWORD/,
  );

  // 3. Opt-in signing enables hardened runtime + dmg signing + afterSign hook
  const signed = buildElectronBuilderConfig({
    CS_DESKTOP_SIGN: "1",
    CSC_NAME: "Developer ID Application: Example",
  });
  assert.equal(signed.mac.hardenedRuntime, true);
  assert.equal(signed.mac.identity, "Developer ID Application: Example");
  assert.equal(signed.dmg.sign, true);
  assert.equal(signed.afterSign, "scripts/notarize.mjs");

  // 4. Hardened Runtime entitlements plist forbids dangerous security relaxations
  const plist = await readFile(join(DESKTOP_ROOT, "packaging/entitlements.mac.plist"), "utf8");
  assert.ok(plist.includes("com.apple.security.network.client"));
  for (const dangerous of [
    "disable-library-validation",
    "allow-dyld-environment-variables",
    "disable-executable-page-protection",
    "allow-unsigned-executable-memory",
    "allow-jit",
  ]) {
    assert.equal(plist.includes(dangerous), false, `entitlements must never enable ${dangerous}`);
  }

  // 5. CommonJS preload-entry.cjs stays in exact lockstep with constants.ts & preload.ts
  const cjsPreload = require(join(DESKTOP_ROOT, "src/preload-entry.cjs")) as {
    CHANNELS: Record<string, string>;
    STATE_CHANGED_EVENT: string;
    CHECK_UPDATES_REQUESTED_EVENT: string;
    COPY_DEBUG_LOG_REQUESTED_EVENT: string;
    SETUP_LOCAL_HOST_REQUESTED_EVENT: string;
    UPDATE_STATE_CHANGED_EVENT: string;
    buildBridge: (ipc: unknown) => Record<string, unknown>;
  };
  assert.deepEqual(cjsPreload.CHANNELS, DESKTOP_IPC_CHANNELS);
  assert.equal(cjsPreload.STATE_CHANGED_EVENT, DESKTOP_EVENT_CHANNELS.STATE_CHANGED);
  assert.equal(cjsPreload.CHECK_UPDATES_REQUESTED_EVENT, DESKTOP_EVENT_CHANNELS.CHECK_UPDATES_REQUESTED);
  assert.equal(cjsPreload.COPY_DEBUG_LOG_REQUESTED_EVENT, DESKTOP_EVENT_CHANNELS.COPY_DEBUG_LOG_REQUESTED);
  assert.equal(cjsPreload.SETUP_LOCAL_HOST_REQUESTED_EVENT, DESKTOP_EVENT_CHANNELS.SETUP_LOCAL_HOST_REQUESTED);
  assert.equal(cjsPreload.UPDATE_STATE_CHANGED_EVENT, DESKTOP_EVENT_CHANNELS.UPDATE_STATE_CHANGED);
  const tsMethods = Object.keys(
    createDesktopPreloadApi({
      invoke: async () => ({}),
      on: () => {},
      removeListener: () => {},
    }),
  ).sort();
  const cjsMethods = Object.keys(
    cjsPreload.buildBridge({
      invoke: async () => ({}),
      on: () => {},
      removeListener: () => {},
    }),
  ).sort();
  assert.deepEqual(cjsMethods, tsMethods);

  // 6. Packaged Electron launch verifier EXPECTED_BRIDGE_METHODS stays in exact-set lockstep
  const verifierSrc = await readFile(join(DESKTOP_ROOT, "scripts/verify-packaged-electron.mjs"), "utf8");
  const expectedBlockMatch = verifierSrc.match(/const\s+EXPECTED_BRIDGE_METHODS\s*=\s*\[([\s\S]*?)\];/);
  assert.ok(expectedBlockMatch, "verify-packaged-electron.mjs must declare EXPECTED_BRIDGE_METHODS");
  const verifierMethods = Array.from(expectedBlockMatch[1]!.matchAll(/"([^"]+)"/g), (m) => m[1]!);
  assert.deepEqual(
    verifierMethods,
    tsMethods,
    "verify-packaged-electron.mjs EXPECTED_BRIDGE_METHODS must exactly match sorted preload methods",
  );
});

test("Phase C desktop notarize hook: no-op when disabled/non-darwin, fail-closed on missing creds, path confinement, and secret redaction", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "cs-desktop-notarize-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const appOutDir = join(root, "out");
  await mkdir(join(appOutDir, "CommonSwarm.app"), { recursive: true });

  const baseCtx = {
    electronPlatformName: "darwin",
    appOutDir,
    packager: { appInfo: { productFilename: "CommonSwarm" } },
  };

  // No-op when disabled or non-darwin
  assert.deepEqual(await resolveNotarizeConfig(baseCtx, {}), { skipped: true, reason: "notarization_disabled" });
  assert.deepEqual(
    await resolveNotarizeConfig({ ...baseCtx, electronPlatformName: "linux" }, { CS_DESKTOP_NOTARIZE: "1" }),
    { skipped: true, reason: "non_darwin" },
  );

  // Fail-closed when enabled without credentials
  await assert.rejects(
    () => resolveNotarizeConfig(baseCtx, { CS_DESKTOP_NOTARIZE: "1" }),
    /requires either/,
  );

  // Fail-closed on productFilename path traversal
  await assert.rejects(
    () =>
      resolveNotarizeConfig(
        { ...baseCtx, packager: { appInfo: { productFilename: "../Evil" } } },
        {
          CS_DESKTOP_NOTARIZE: "1",
          APPLE_ID: "ops@example.test",
          APPLE_APP_SPECIFIC_PASSWORD: "secret-app-password",
          APPLE_TEAM_ID: "TEAM123456",
        },
      ),
    /invalid productFilename/,
  );

  // Secret redaction on notarization failure
  const secretPw = "xxxx-yyyy-zzzz-secret";
  await assert.rejects(
    () =>
      runNotarizeHook(baseCtx, {
        env: {
          CS_DESKTOP_NOTARIZE: "1",
          APPLE_ID: "ops@example.test",
          APPLE_APP_SPECIFIC_PASSWORD: secretPw,
          APPLE_TEAM_ID: "TEAM123456",
        },
        notarizeFn: async () => {
          throw new Error(`notarytool auth failed for password ${secretPw}`);
        },
      }),
    (err: unknown) =>
      err instanceof Error &&
      !err.message.includes(secretPw) &&
      err.message.includes("[REDACTED]"),
  );
});

test("Phase C desktop afterPack audit inspects ASAR archives and rejects .env, keys/certs, sourcemaps, symlink escapes, oversized unscannable files, corrupt ASARs, and service_role JWTs", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "cs-desktop-afterpack-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const cleanDir = join(root, "clean");
  const outsideFile = join(root, "outside.txt");
  await mkdir(join(cleanDir, "resources"), { recursive: true });
  await writeFile(outsideFile, "outside", "utf8");
  await writeFile(join(cleanDir, "resources", "app.js"), `const k = "${ANON_KEY}";\n`, "utf8");
  // Clean ASAR archive passes full content audit
  await writeFile(
    join(cleanDir, "resources", "app.asar"),
    buildAsarBufferFromFiles({
      "package.json": JSON.stringify({ name: "commonswarm", main: "dist/electron-entry.js" }),
      "dist/electron-entry.js": `export const key = "${ANON_KEY}";\n`,
      "web-dist/index.html": "<!doctype html><html><body><div id=\"root\"></div></body></html>",
    }),
  );

  const ok = await auditPackedDesktopBundle(cleanDir);
  assert.equal(ok.ok, true);
  assert.equal(ok.asarArchivesAudited, 1);
  assert.ok(ok.scannedFiles >= 4);

  for (const [label, fileName, content] of [
    ["env file", ".env.production", "SECRET=1\n"],
    ["signing cert", "cert.p12", "binary"],
    ["sourcemap", "bundle.js.map", "{}"],
    ["service_role JWT", "leak.js", `const k = "${SERVICE_ROLE_KEY}";\n`],
  ] as const) {
    const badDir = join(root, `bad-${label.replaceAll(" ", "-")}`);
    await mkdir(badDir, { recursive: true });
    await writeFile(join(badDir, fileName), content, "utf8");
    await assert.rejects(
      () => auditPackedDesktopBundle(badDir),
      /afterPack security audit failed/,
      `expected afterPack audit to fail on ${label}`,
    );
  }

  // security review regression: dummy service_role JWT packed INSIDE app.asar MUST fail closed!
  const badAsarJwtDir = join(root, "bad-asar-jwt");
  await mkdir(join(badAsarJwtDir, "resources"), { recursive: true });
  await writeFile(
    join(badAsarJwtDir, "resources", "app.asar"),
    buildAsarBufferFromFiles({
      "package.json": JSON.stringify({ name: "commonswarm", main: "dist/electron-entry.js" }),
      "dist/electron-entry.js": `export const leaked = "${SERVICE_ROLE_KEY}";\n`,
    }),
  );
  await assert.rejects(
    () => auditPackedDesktopBundle(badAsarJwtDir),
    /asar_service_role_jwt:resources\/app\.asar!dist\/electron-entry\.js/,
  );

  // Forbidden .env packed INSIDE app.asar MUST fail closed!
  const badAsarEnvDir = join(root, "bad-asar-env");
  await mkdir(join(badAsarEnvDir, "resources"), { recursive: true });
  await writeFile(
    join(badAsarEnvDir, "resources", "app.asar"),
    buildAsarBufferFromFiles({ ".env.production": "SECRET=1\n" }),
  );
  await assert.rejects(
    () => auditPackedDesktopBundle(badAsarEnvDir),
    /asar_forbidden_file:resources\/app\.asar!\.env\.production/,
  );

  // Corrupt / truncated app.asar MUST fail closed!
  const badCorruptAsarDir = join(root, "bad-corrupt-asar");
  await mkdir(join(badCorruptAsarDir, "resources"), { recursive: true });
  await writeFile(join(badCorruptAsarDir, "resources", "app.asar"), Buffer.from("not-an-asar"));
  await assert.rejects(() => auditPackedDesktopBundle(badCorruptAsarDir), /corrupt_asar/);

  // Oversized covered file (both unpacked AND inside app.asar) MUST fail closed instead of skipping!
  const oversizedUnpackedDir = join(root, "bad-oversized-unpacked");
  await mkdir(oversizedUnpackedDir, { recursive: true });
  await writeFile(join(oversizedUnpackedDir, "huge.js"), "x".repeat(2048), "utf8");
  await assert.rejects(
    () => auditPackedDesktopBundle(oversizedUnpackedDir, { maxScanFileBytes: 512 }),
    /unscannable_oversized_file:huge\.js/,
  );

  const oversizedAsarDir = join(root, "bad-oversized-asar");
  await mkdir(join(oversizedAsarDir, "resources"), { recursive: true });
  await writeFile(
    join(oversizedAsarDir, "resources", "app.asar"),
    buildAsarBufferFromFiles({ "dist/huge.js": "x".repeat(2048) }),
  );
  await assert.rejects(
    () => auditPackedDesktopBundle(oversizedAsarDir, { maxScanFileBytes: 512 }),
    /unscannable_oversized_file:resources\/app\.asar!dist\/huge\.js/,
  );

  const symlinkDir = join(root, "bad-symlink");
  await mkdir(symlinkDir, { recursive: true });
  await symlink(outsideFile, join(symlinkDir, "escape.txt"));
  await assert.rejects(() => auditPackedDesktopBundle(symlinkDir), /symlink_escape/);
});

test("Phase C reproducible unsigned desktop build & package launches via compiled dist/electron-entry.js, serves real web-dist renderer, and exposes packaged preload bridge", async (t) => {
  const outDir = await mkdtemp(join(tmpdir(), "cs-desktop-unsigned-pkg-"));
  t.after(async () => {
    await rm(outDir, { recursive: true, force: true });
    await rm(join(DESKTOP_ROOT, "dist"), { recursive: true, force: true });
    await rm(join(DESKTOP_ROOT, "build"), { recursive: true, force: true });
  });

  // 1. Run the real reproducible unsigned build + web-dist assembly + ASAR pack + afterPack audit
  const packaged = await assembleUnsignedDesktopPackage({ outDir });
  assert.equal(packaged.audit.ok, true);
  assert.equal(packaged.audit.asarArchivesAudited, 1);
  assert.ok(packaged.audit.scannedFiles >= 7, `expected >=7 scanned files inside app.asar, got ${packaged.audit.scannedFiles}`);

  // 2. Verify compiled main wrapper detects Electron via process.versions.electron (not argv[1])
  // and synchronously registers app:// before dynamic import, then import & launch it!
  const compiledWrapperSource = await readFile(packaged.mainEntryPath, "utf8");
  assert.ok(compiledWrapperSource.includes("process.versions.electron"));
  assert.ok(compiledWrapperSource.includes("registerSchemesAsPrivileged"));
  assert.equal(compiledWrapperSource.includes("process.argv[1]"), false);

  const compiledEntry = (await import(pathToFileURL(packaged.mainEntryPath).href)) as {
    launchElectronDesktop: typeof launchElectronDesktop;
    PACKAGED_WEB_DIST_DIR: string;
    PACKAGED_PRELOAD_PATH: string;
  };
  assert.equal(await realpath(compiledEntry.PACKAGED_WEB_DIST_DIR), await realpath(packaged.webDistDir));
  assert.equal(await realpath(compiledEntry.PACKAGED_PRELOAD_PATH), await realpath(packaged.preloadPath));

  const userDataDir = join(outDir, "userdata");
  await mkdir(userDataDir, { recursive: true });
  let appProtocolHandler: ((req: { method: string; url: string }) => Promise<Response>) | null = null;
  let capturedPreloadPath: string | null = null;
  let loadedUrl: string | null = null;
  const invokedChannels: string[] = [];

  await compiledEntry.launchElectronDesktop({
    env: {
      PUBLIC_SUPABASE_URL: "https://api.commonswarm.com",
      PUBLIC_SUPABASE_ANON_KEY: ANON_KEY,
      PUBLIC_MCP_ORIGIN: "https://mcp.commonswarm.com",
    },
    webDistDir: compiledEntry.PACKAGED_WEB_DIST_DIR,
    preloadPath: compiledEntry.PACKAGED_PRELOAD_PATH,
    loadElectron: async () => ({
      protocol: {
        registerSchemesAsPrivileged() {},
        handle(_scheme, handler) {
          appProtocolHandler = handler;
        },
      },
      app: {
        async whenReady() {},
        setAppUserModelId() {},
        setAsDefaultProtocolClient() {
          return true;
        },
        requestSingleInstanceLock() {
          return true;
        },
        getPath() {
          return userDataDir;
        },
        quit() {},
        on() {},
      },
      ipcMain: { handle() {} },
      safeStorage: {
        isEncryptionAvailable: () => true,
        getSelectedStorageBackend: () => "keychain",
        encryptString: (s) => Buffer.from(s, "utf8"),
        decryptString: (b) => b.toString("utf8"),
      },
      session: {
        defaultSession: {
          webRequest: { onHeadersReceived() {} },
          clearStorageData: async () => {},
          clearCache: async () => {},
          on() {},
        },
      },
      shell: { openExternal: async () => {} },
      dialog: { showSaveDialog: async () => ({ canceled: true }) },
      BrowserWindow: class {
        webContents = {
          mainFrame: { url: "app://commonswarm/index.html", top: null as unknown },
          on() {},
          setWindowOpenHandler() {},
          send() {},
        };
        constructor(opts: { webPreferences: { preload: string; contextIsolation: boolean; sandbox: boolean; nodeIntegration: boolean } }) {
          capturedPreloadPath = opts.webPreferences.preload;
          assert.equal(opts.webPreferences.contextIsolation, true);
          assert.equal(opts.webPreferences.sandbox, true);
          assert.equal(opts.webPreferences.nodeIntegration, false);
          this.webContents.mainFrame.top = this.webContents.mainFrame;
        }
        async loadURL(u: string) {
          loadedUrl = u;
        }
        focus() {}
      } as never,
    }),
  });

  // 3. Verify packaged renderer (`web-dist/index.html` + built JS asset) loads over `app://commonswarm`
  assert.equal(loadedUrl, "app://commonswarm/index.html");
  assert.ok(capturedPreloadPath !== null);
  assert.equal(await realpath(capturedPreloadPath), await realpath(packaged.preloadPath));
  assert.ok(appProtocolHandler !== null);
  const htmlRes = await (appProtocolHandler as (req: { method: string; url: string }) => Promise<Response>)({
    method: "GET",
    url: "app://commonswarm/index.html",
  });
  assert.equal(htmlRes.status, 200);
  assert.equal(htmlRes.headers.get("X-Frame-Options"), "DENY");
  assert.ok(htmlRes.headers.get("Content-Security-Policy")?.includes("frame-ancestors 'none'"));
  const htmlBody = await htmlRes.text();
  assert.ok(htmlBody.includes('<div id="root">'), "packaged renderer must serve built web shell HTML");
  assert.ok(
    htmlBody.includes('<meta name="commonswarm:url" content="https://api.commonswarm.com" />'),
    "packaged index.html must receive validated public URL meta tag",
  );
  assert.ok(
    htmlBody.includes(`<meta name="commonswarm:anon-key" content="${ANON_KEY}" />`),
    "packaged index.html must receive validated public anon-key meta tag",
  );
  const assetMatch = htmlBody.match(/\/assets\/[^"]+\.js/);
  assert.ok(assetMatch, "packaged renderer HTML must reference built Vite JS bundle");
  const jsRes = await (appProtocolHandler as (req: { method: string; url: string }) => Promise<Response>)({
    method: "GET",
    url: `app://commonswarm${assetMatch[0]}`,
  });
  assert.equal(jsRes.status, 200);

  // 4. Verify packaged preload script (`dist/preload-entry.cjs`) exposes the exact allowlisted bridge
  const packagedPreload = require(capturedPreloadPath!) as {
    CHANNELS: Record<string, string>;
    buildBridge: (ipc: {
      invoke: (ch: string) => Promise<unknown>;
      on: () => void;
      removeListener: () => void;
    }) => Record<string, (...args: unknown[]) => unknown>;
  };
  assert.deepEqual(packagedPreload.CHANNELS, DESKTOP_IPC_CHANNELS);
  const bridge = packagedPreload.buildBridge({
    invoke: async (ch: string) => {
      invokedChannels.push(ch);
      return { ok: true };
    },
    on: () => {},
    removeListener: () => {},
  });
  await bridge.getCapabilities();
  assert.deepEqual(invokedChannels, [DESKTOP_IPC_CHANNELS.TRANSPORT_CAPABILITIES]);
});

test("Phase C desktop app://commonswarm protocol resolver enforces host, method, realpath confinement, CSP headers, and trademark hygiene", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "cs-desktop-proto-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const webDist = join(root, "web-dist");
  const outside = join(root, "secret.txt");
  await mkdir(join(webDist, "assets"), { recursive: true });
  await writeFile(outside, "TOP_SECRET", "utf8");
  await writeFile(join(webDist, "index.html"), "<!doctype html><html><body>OK</body></html>", "utf8");
  await writeFile(join(webDist, "assets", "main.js"), "console.log('ok');", "utf8");
  await symlink(outside, join(webDist, "assets", "escape.js"));

  const config = {
    apiUrl: "https://api.commonswarm.com",
    anonKey: ANON_KEY,
    mcpOrigin: "https://mcp.commonswarm.com",
  };

  // Valid SPA root + deep route + static asset
  const idx = await resolveAppProtocolAsset({ method: "GET", url: "app://commonswarm/channels", webDistDir: webDist, config });
  assert.equal(idx.status, 200);
  assert.equal(idx.headers["X-Frame-Options"], "DENY");
  assert.ok(idx.headers["Content-Security-Policy"]?.includes("frame-ancestors 'none'"));
  assert.equal(idx.headers["Cache-Control"], "no-store");

  const js = await resolveAppProtocolAsset({ method: "GET", url: "app://commonswarm/assets/main.js", webDistDir: webDist, config });
  assert.equal(js.status, 200);
  assert.ok(js.headers["Cache-Control"]?.includes("immutable"));

  // Negative security checks
  assert.equal((await resolveAppProtocolAsset({ method: "POST", url: "app://commonswarm/", webDistDir: webDist, config })).status, 405);
  assert.equal((await resolveAppProtocolAsset({ method: "GET", url: "app://evil.example/index.html", webDistDir: webDist, config })).status, 403);
  assert.equal((await resolveAppProtocolAsset({ method: "GET", url: "app://commonswarm/%2e%2e/secret.txt", webDistDir: webDist, config })).status, 403);
  assert.equal((await resolveAppProtocolAsset({ method: "GET", url: "app://commonswarm/assets/escape.js", webDistDir: webDist, config })).status, 404);

  // launchElectronDesktop fails closed on service_role key BEFORE loading Electron
  let loaded = false;
  await assert.rejects(
    () =>
      launchElectronDesktop({
        env: { PUBLIC_SUPABASE_URL: "https://api.commonswarm.com", PUBLIC_SUPABASE_ANON_KEY: SERVICE_ROLE_KEY },
        loadElectron: async () => {
          loaded = true;
          throw new Error("should not be called");
        },
      }),
    /role=anon/,
  );
  assert.equal(loaded, false);

  // launchElectronDesktop registers privileged app:// scheme before whenReady() and serves bundled assets
  const events: string[] = [];
  let appHandler: ((req: { method: string; url: string }) => Promise<Response>) | null = null;
  let loadedUrl: string | null = null;
  const userDataDir = join(root, "userdata");
  await mkdir(userDataDir, { recursive: true });
  await launchElectronDesktop({
    env: { PUBLIC_SUPABASE_URL: "https://api.commonswarm.com", PUBLIC_SUPABASE_ANON_KEY: ANON_KEY },
    webDistDir: webDist,
    preloadPath: join(DESKTOP_ROOT, "src/preload-entry.cjs"),
    loadElectron: async () => ({
      protocol: {
        registerSchemesAsPrivileged(schemes) {
          events.push(`register:${schemes.map((s) => s.scheme).join(",")}`);
        },
        handle(scheme, handler) {
          events.push(`handle:${scheme}`);
          appHandler = handler;
        },
      },
      app: {
        async whenReady() {
          events.push("whenReady");
        },
        setAppUserModelId() {},
        setAsDefaultProtocolClient() {
          return true;
        },
        requestSingleInstanceLock() {
          return true;
        },
        getPath() {
          return userDataDir;
        },
        quit() {},
        on() {},
      },
      ipcMain: { handle() {} },
      safeStorage: {
        isEncryptionAvailable: () => true,
        getSelectedStorageBackend: () => "keychain",
        encryptString: (s) => Buffer.from(s, "utf8"),
        decryptString: (b) => b.toString("utf8"),
      },
      session: {
        defaultSession: {
          webRequest: { onHeadersReceived() {} },
          clearStorageData: async () => {},
          clearCache: async () => {},
          on() {},
        },
      },
      shell: { openExternal: async () => {} },
      dialog: { showSaveDialog: async () => ({ canceled: true }) },
      BrowserWindow: class {
        webContents = {
          mainFrame: { url: "app://commonswarm/index.html", top: null as unknown },
          on() {},
          setWindowOpenHandler() {},
          send() {},
        };
        constructor() {
          this.webContents.mainFrame.top = this.webContents.mainFrame;
        }
        async loadURL(u: string) {
          loadedUrl = u;
        }
        focus() {}
      } as never,
    }),
  });
  assert.deepEqual(events, ["register:app", "whenReady", "handle:app"]);
  assert.equal(loadedUrl, "app://commonswarm/index.html");
  assert.ok(appHandler !== null);
  const protoRes = await (appHandler as (req: { method: string; url: string }) => Promise<Response>)({
    method: "GET",
    url: "app://commonswarm/index.html",
  });
  assert.equal(protoRes.status, 200);
  assert.equal(protoRes.headers.get("X-Frame-Options"), "DENY");

  // Trademark hygiene stays 100% green across shell/
  const hygiene = checkShellTrademarkHygiene(SHELL_ROOT);
  assert.equal(hygiene.ok, true, `Hygiene violations: ${JSON.stringify(hygiene.violations)}`);
});

test("Phase C signed macOS release preflight fails closed on missing signing/notarize creds and redacts secrets", async (t) => {
  assert.throws(
    () => validateSignedMacReleaseEnv({}, "linux"),
    /require darwin host/,
  );
  assert.throws(
    () => validateSignedMacReleaseEnv({}, "darwin"),
    /CS_DESKTOP_SIGN=1/,
  );
  assert.throws(
    () => validateSignedMacReleaseEnv({ CS_DESKTOP_SIGN: "1" }, "darwin"),
    /CS_DESKTOP_NOTARIZE=1/,
  );
  assert.throws(
    () =>
      validateSignedMacReleaseEnv(
        { CS_DESKTOP_SIGN: "1", CS_DESKTOP_NOTARIZE: "1", CSC_NAME: "Developer ID Application: Test" },
        "darwin",
      ),
    /APPLE_API_KEY/,
  );
  assert.throws(
    () =>
      validateSignedMacReleaseEnv(
        {
          CS_DESKTOP_SIGN: "1",
          CS_DESKTOP_NOTARIZE: "1",
          CSC_NAME: "Developer ID Application: Test",
          APPLE_API_KEY: "/tmp/AuthKey.p8",
        },
        "darwin",
      ),
    /API key mode requires/,
  );

  const okApiKey = validateSignedMacReleaseEnv(
    {
      CS_DESKTOP_SIGN: "1",
      CS_DESKTOP_NOTARIZE: "1",
      CSC_NAME: "Developer ID Application: Test",
      APPLE_API_KEY: "/tmp/AuthKey.p8",
      APPLE_API_KEY_ID: "KEY1234567",
      APPLE_API_ISSUER: "00000000-0000-4000-8000-000000000001",
    },
    "darwin",
  );
  assert.equal(okApiKey.notarizeMode, "api-key");
  assert.equal(okApiKey.config.publish, null);
  assert.equal(okApiKey.config.mac.hardenedRuntime, true);

  // Public-only compile env must NEVER carry signing, notarization, or ambient secret env vars.
  const fullEnv = {
    PATH: process.env.PATH ?? "/usr/bin:/bin",
    HOME: process.env.HOME ?? "/tmp",
    NODE_OPTIONS: "--require /tmp/nonexistent-preload.cjs",
    PUBLIC_SUPABASE_URL: "https://api.commonswarm.com",
    CS_DESKTOP_SIGN: "1",
    CS_DESKTOP_NOTARIZE: "1",
    CSC_LINK: "SUPER_SECRET_P12_DATA",
    CSC_KEY_PASSWORD: "9z",
    APPLE_ID: "release@example.invalid",
    APPLE_APP_SPECIFIC_PASSWORD: "APP_SPECIFIC_SECRET_PW",
    APPLE_TEAM_ID: "TEAM123456",
    UNRELATED_AMBIENT_SECRET: "DO_NOT_LEAK_ME",
  };
  const compileEnv = buildPublicCompileEnv(fullEnv);
  assert.equal(compileEnv.PUBLIC_SUPABASE_URL, "https://api.commonswarm.com");
  for (const forbidden of [
    "CS_DESKTOP_SIGN",
    "CS_DESKTOP_NOTARIZE",
    "CSC_LINK",
    "CSC_KEY_PASSWORD",
    "APPLE_ID",
    "APPLE_APP_SPECIFIC_PASSWORD",
    "APPLE_TEAM_ID",
    "UNRELATED_AMBIENT_SECRET",
  ]) {
    assert.equal(forbidden in compileEnv, false, `compileEnv must omit ${forbidden}`);
  }
  const signingEnv = buildSigningEnv(fullEnv, compileEnv);
  assert.equal(signingEnv.CSC_LINK, "SUPER_SECRET_P12_DATA");
  assert.equal("NODE_OPTIONS" in signingEnv, false, "signingEnv must strip NODE_OPTIONS");
  assert.equal("UNRELATED_AMBIENT_SECRET" in signingEnv, false, "signingEnv must omit unrelated ambient secrets");

  // Real sentinel subprocess checks:
  // 1. Both web build and buildDesktopMain receive strictly public-only compileEnv.
  // 2. Real child subprocess sees NO NODE_OPTIONS and its stdout/stderr secret sentinels
  //    (including short <4 char CSC_KEY_PASSWORD) are redacted before emission on both exit 0 & 1.
  const workDir = await mkdtemp(join(tmpdir(), "cs-signed-sentinel-"));
  t.after(() => rm(workDir, { recursive: true, force: true }));
  const webDist = join(workDir, "web-dist");
  const mainDist = join(workDir, "main-dist");
  await mkdir(mainDist, { recursive: true });
  let seenWebEnv: Record<string, string> | null = null;
  let seenMainEnv: Record<string, string> | null = null;

  const sentinelScript = [
    'process.stdout.write("node_opts=" + String(process.env.NODE_OPTIONS) + " stdout-leak:" + process.env.CSC_LINK + ":" + process.env.CSC_KEY_PASSWORD + "\\n");',
    'process.stderr.write("stderr-leak:" + process.env.APPLE_APP_SPECIFIC_PASSWORD + ":" + process.env.CSC_KEY_PASSWORD + "\\n");',
    'process.exit(Number(process.argv[1] || "0"));',
  ].join("");

  // Success path (exit 0): NODE_OPTIONS absent in child; stdout & stderr redact all secrets including short CSC_KEY_PASSWORD.
  const capturedOutOk: string[] = [];
  const capturedErrOk: string[] = [];
  const resOk = await assembleSignedMacDesktopPackage({
    platform: "darwin",
    webDistSource: webDist,
    env: fullEnv,
    buildWeb: async (envPassed: Record<string, string>) => {
      seenWebEnv = envPassed;
      await mkdir(webDist, { recursive: true });
      await writeFile(join(webDist, "index.html"), "<!doctype html><div id='root'></div>");
    },
    buildMain: async (opts: { env: Record<string, string>; requirePublicConfig?: boolean }) => {
      seenMainEnv = opts.env;
      assert.equal(opts.requirePublicConfig, true);
      return { distDir: mainDist, publicConfigPath: join(mainDist, "public-config.json") };
    },
    electronBuilderBin: process.execPath,
    electronBuilderArgs: ["-e", sentinelScript, "0"],
    stdout: { write: (chunk: string) => { capturedOutOk.push(chunk); return true; } },
    stderr: { write: (chunk: string) => { capturedErrOk.push(chunk); return true; } },
  });
  assert.equal(resOk.mode, "signed-mac");
  assert.ok(seenWebEnv && !("CSC_LINK" in seenWebEnv) && !("APPLE_APP_SPECIFIC_PASSWORD" in seenWebEnv));
  assert.ok(seenMainEnv && !("CSC_LINK" in seenMainEnv) && !("APPLE_APP_SPECIFIC_PASSWORD" in seenMainEnv));
  const outOkStr = capturedOutOk.join("");
  const errOkStr = capturedErrOk.join("");
  assert.match(outOkStr, /node_opts=undefined/);
  assert.doesNotMatch(outOkStr, /SUPER_SECRET_P12_DATA|9z/);
  assert.match(outOkStr, /stdout-leak:\[REDACTED\]:\[REDACTED\]/);
  assert.doesNotMatch(errOkStr, /APP_SPECIFIC_SECRET_PW|9z/);
  assert.match(errOkStr, /stderr-leak:\[REDACTED\]:\[REDACTED\]/);

  // Failure path (exit 1): both output streams AND the thrown Error must redact all secret sentinels.
  const capturedOutFail: string[] = [];
  const capturedErrFail: string[] = [];
  await assert.rejects(
    () =>
      assembleSignedMacDesktopPackage({
        platform: "darwin",
        webDistSource: webDist,
        env: fullEnv,
        buildMain: async () => ({ distDir: mainDist, publicConfigPath: join(mainDist, "public-config.json") }),
        electronBuilderBin: process.execPath,
        electronBuilderArgs: ["-e", sentinelScript, "1"],
        stdout: { write: (chunk: string) => { capturedOutFail.push(chunk); return true; } },
        stderr: { write: (chunk: string) => { capturedErrFail.push(chunk); return true; } },
      }),
    (err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      assert.doesNotMatch(msg, /SUPER_SECRET_P12_DATA|9z|APP_SPECIFIC_SECRET_PW/);
      assert.match(msg, /\[REDACTED\]/);
      return true;
    },
  );
  assert.match(capturedOutFail.join(""), /node_opts=undefined/);
  assert.doesNotMatch(capturedOutFail.join(""), /SUPER_SECRET_P12_DATA|9z/);
  assert.match(capturedOutFail.join(""), /stdout-leak:\[REDACTED\]:\[REDACTED\]/);
  assert.doesNotMatch(capturedErrFail.join(""), /APP_SPECIFIC_SECRET_PW|9z/);
  assert.match(capturedErrFail.join(""), /stderr-leak:\[REDACTED\]:\[REDACTED\]/);
});

test("Upstream sync inspector parses UPSTREAM_PIN.json and segregates stripped surfaces cleanly", () => {
  const pin = loadUpstreamPin(SHELL_ROOT);
  assert.match(pin.pinnedCommit, /^[0-9a-f]{40}$/);
  const classified = classifyUpstreamFiles([
    "apps/web/src/components/ChatView.tsx",
    "apps/server/src/index.ts",
    "packages/relay/src/tunnel.ts",
    "packages/ui/src/Button.tsx",
    "assets/brand-logo.svg",
  ]);
  assert.deepEqual(classified.candidateFiles, [
    "apps/web/src/components/ChatView.tsx",
    "packages/ui/src/Button.tsx",
  ]);
  assert.deepEqual(classified.strippedFiles, [
    "apps/server/src/index.ts",
    "assets/brand-logo.svg",
    "packages/relay/src/tunnel.ts",
  ]);
  const summary = summarizeUpstreamComparison(pin, {
    ahead_by: 1,
    behind_by: 0,
    status: "ahead",
    commits: [{ sha: "abcdef1234567890", commit: { message: "feat: improve list perf\n\ndetails", committer: { date: "2026-11-30T00:00:00Z" } } }],
    files: [{ filename: "apps/web/src/components/ChatView.tsx" }],
  });
  assert.equal(summary.aheadBy, 1);
  assert.equal(summary.commits[0]?.sha, "abcdef123456");
  assert.equal(summary.candidateFiles.length, 1);
});

test("Phase C desktop bundled public-config.json rejects service_role at build time and boots Finder-launched apps with zero ambient env vars", async () => {
  const { buildDesktopMain } = await import("../apps/desktop/scripts/build.mjs");
  const outDir = await mkdtemp(join(tmpdir(), "cs-desktop-pubcfg-"));
  const webDist = join(outDir, "web-dist");
  await mkdir(webDist, { recursive: true });
  await writeFile(join(webDist, "index.html"), "<!doctype html><head></head><body><div id=\"root\"></div></body>", "utf8");

  try {
    // 1. Build-time guard rejects service_role, non-anon JWTs (without reflecting untrusted role claims),
    //    and unsafe API/MCP URLs (queries, fragments, credentials, paths, or non-https) before writing.
    await assert.rejects(
      () =>
        buildDesktopMain({
          env: {
            ...process.env,
            PUBLIC_SUPABASE_URL: "https://api.commonswarm.com",
            PUBLIC_SUPABASE_ANON_KEY: SERVICE_ROLE_KEY,
            PUBLIC_MCP_ORIGIN: "https://mcp.commonswarm.com",
          },
        }),
      /service_role/i,
    );

    const untrustedRoleSentinel = "untrusted_role_sentinel_xyz";
    await assert.rejects(
      () =>
        buildDesktopMain({
          env: {
            ...process.env,
            PUBLIC_SUPABASE_URL: "https://api.commonswarm.com",
            PUBLIC_SUPABASE_ANON_KEY: fakeJwt({ role: untrustedRoleSentinel, ref: "commonswarm" }),
            PUBLIC_MCP_ORIGIN: "https://mcp.commonswarm.com",
          },
        }),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /non-anon JWT/i);
        assert.equal(err.message.includes(untrustedRoleSentinel), false);
        return true;
      },
    );

    const badUrlCases: Array<{
      label: string;
      apiUrl: string;
      mcpOrigin: string;
      expected: RegExp;
    }> = [
      {
        label: "API query string",
        apiUrl: "https://api.commonswarm.com?apikey=secret",
        mcpOrigin: "https://mcp.commonswarm.com",
        expected: /PUBLIC_SUPABASE_URL must not include query parameters or fragments/,
      },
      {
        label: "API fragment",
        apiUrl: "https://api.commonswarm.com#token=secret",
        mcpOrigin: "https://mcp.commonswarm.com",
        expected: /PUBLIC_SUPABASE_URL must not include query parameters or fragments/,
      },
      {
        label: "API empty query",
        apiUrl: "https://api.commonswarm.com?",
        mcpOrigin: "https://mcp.commonswarm.com",
        expected: /PUBLIC_SUPABASE_URL must not include query parameters or fragments/,
      },
      {
        label: "API path",
        apiUrl: "https://api.commonswarm.com/v1",
        mcpOrigin: "https://mcp.commonswarm.com",
        expected: /PUBLIC_SUPABASE_URL must be a bare origin/,
      },
      {
        label: "API credentials",
        apiUrl: "https://user:pass@api.commonswarm.com",
        mcpOrigin: "https://mcp.commonswarm.com",
        expected: /PUBLIC_SUPABASE_URL must not embed credentials/,
      },
      {
        label: "API non-https",
        apiUrl: "http://api.commonswarm.com",
        mcpOrigin: "https://mcp.commonswarm.com",
        expected: /PUBLIC_SUPABASE_URL must use https:\/\//,
      },
      {
        label: "MCP query string",
        apiUrl: "https://api.commonswarm.com",
        mcpOrigin: "https://mcp.commonswarm.com?secret=1",
        expected: /PUBLIC_MCP_ORIGIN must not include query parameters or fragments/,
      },
      {
        label: "MCP fragment",
        apiUrl: "https://api.commonswarm.com",
        mcpOrigin: "https://mcp.commonswarm.com#secret=1",
        expected: /PUBLIC_MCP_ORIGIN must not include query parameters or fragments/,
      },
      {
        label: "MCP empty fragment",
        apiUrl: "https://api.commonswarm.com",
        mcpOrigin: "https://mcp.commonswarm.com#",
        expected: /PUBLIC_MCP_ORIGIN must not include query parameters or fragments/,
      },
      {
        label: "MCP path",
        apiUrl: "https://api.commonswarm.com",
        mcpOrigin: "https://mcp.commonswarm.com/oauth",
        expected: /PUBLIC_MCP_ORIGIN must be a bare origin/,
      },
      {
        label: "MCP credentials",
        apiUrl: "https://api.commonswarm.com",
        mcpOrigin: "https://user:pass@mcp.commonswarm.com",
        expected: /PUBLIC_MCP_ORIGIN must not embed credentials/,
      },
      {
        label: "MCP non-https",
        apiUrl: "https://api.commonswarm.com",
        mcpOrigin: "http://mcp.commonswarm.com",
        expected: /PUBLIC_MCP_ORIGIN must use https:\/\//,
      },
    ];

    for (const tc of badUrlCases) {
      await assert.rejects(
        () =>
          buildDesktopMain({
            env: {
              ...process.env,
              PUBLIC_SUPABASE_URL: tc.apiUrl,
              PUBLIC_SUPABASE_ANON_KEY: ANON_KEY,
              PUBLIC_MCP_ORIGIN: tc.mcpOrigin,
            },
          }),
        tc.expected,
        `expected buildDesktopMain to reject ${tc.label}`,
      );
    }

    // 2. Unsigned package with public anon key serializes canonical origins into dist/public-config.json and passes ASAR audit.
    const packaged = await assembleUnsignedDesktopPackage({
      webDistSource: webDist,
      outDir: join(outDir, "stage"),
      env: {
        ...process.env,
        PUBLIC_SUPABASE_URL: "https://API.CommonSwarm.com/",
        PUBLIC_SUPABASE_ANON_KEY: ANON_KEY,
        PUBLIC_MCP_ORIGIN: "https://MCP.CommonSwarm.com/",
      },
    });
    assert.equal(packaged.audit.ok, true);
    const serializedConfig = JSON.parse(await readFile(join(DESKTOP_ROOT, "dist", "public-config.json"), "utf8")) as {
      apiUrl: string;
      anonKey: string;
      mcpOrigin: string;
    };
    assert.deepEqual(serializedConfig, {
      apiUrl: "https://api.commonswarm.com",
      anonKey: ANON_KEY,
      mcpOrigin: "https://mcp.commonswarm.com",
    });

    // 3. Packaged dist/electron-entry.js launches cleanly with EMPTY env (simulating macOS Finder launch).
    const compiledEntry = await import(`${pathToFileURL(packaged.mainEntryPath).href}?pubcfg=${Date.now()}`);
    assert.ok(compiledEntry.PACKAGED_PUBLIC_CONFIG_PATH.endsWith("public-config.json"));
    const userDataDir = join(outDir, "userdata");
    await mkdir(userDataDir, { recursive: true });
    let appProtocolHandler: ((req: { method: string; url: string }) => Promise<Response>) | null = null;

    await compiledEntry.launchElectronDesktop({
      env: {},
      webDistDir: compiledEntry.PACKAGED_WEB_DIST_DIR,
      preloadPath: compiledEntry.PACKAGED_PRELOAD_PATH,
      publicConfigPath: compiledEntry.PACKAGED_PUBLIC_CONFIG_PATH,
      loadElectron: async () => ({
        protocol: {
          registerSchemesAsPrivileged() {},
          handle(_scheme: string, handler: (req: { method: string; url: string }) => Promise<Response>) {
            appProtocolHandler = handler;
          },
        },
        app: {
          async whenReady() {},
          setAppUserModelId() {},
          setAsDefaultProtocolClient() {
            return true;
          },
          requestSingleInstanceLock() {
            return true;
          },
          getPath() {
            return userDataDir;
          },
          quit() {},
          on() {},
        },
        ipcMain: { handle() {} },
        safeStorage: {
          isEncryptionAvailable: () => true,
          getSelectedStorageBackend: () => "keychain",
          encryptString: (s: string) => Buffer.from(s, "utf8"),
          decryptString: (b: Buffer) => b.toString("utf8"),
        },
        session: {
          defaultSession: {
            webRequest: { onHeadersReceived() {} },
            clearStorageData: async () => {},
            clearCache: async () => {},
            on() {},
          },
        },
        shell: { openExternal: async () => {} },
        dialog: { showSaveDialog: async () => ({ canceled: true }) },
        BrowserWindow: class {
          webContents = {
            mainFrame: { url: "app://commonswarm/index.html", top: null as unknown },
            on() {},
            setWindowOpenHandler() {},
            send() {},
          };
          constructor() {
            this.webContents.mainFrame.top = this.webContents.mainFrame;
          }
          async loadURL() {}
          focus() {}
        } as never,
      }),
    });

    assert.ok(appProtocolHandler !== null);
    const htmlRes = await (appProtocolHandler as (req: { method: string; url: string }) => Promise<Response>)({
      method: "GET",
      url: "app://commonswarm/index.html",
    });
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes('<meta name="commonswarm:url" content="https://api.commonswarm.com" />'));
    assert.ok(html.includes(`<meta name="commonswarm:anon-key" content="${ANON_KEY}" />`));
    assert.ok(html.includes('<meta name="commonswarm:mcp-origin" content="https://mcp.commonswarm.com" />'));
  } finally {
    await rm(outDir, { recursive: true, force: true });
    await rm(join(DESKTOP_ROOT, "dist"), { recursive: true, force: true });
    await rm(join(DESKTOP_ROOT, "build"), { recursive: true, force: true });
  }
});

test("Packaged Electron builds fail closed when PUBLIC_SUPABASE_ANON_KEY / dist/public-config.json is missing", async (t) => {
  const { buildDesktopMain } = await import("../apps/desktop/scripts/build.mjs");
  const root = await mkdtemp(join(tmpdir(), "cs-desktop-req-pubcfg-"));
  t.after(() => rm(root, { recursive: true, force: true }));

  await assert.rejects(
    () =>
      buildDesktopMain({
        desktopRoot: DESKTOP_ROOT,
        requirePublicConfig: true,
        env: { PATH: process.env.PATH ?? "" },
      }),
    /require PUBLIC_SUPABASE_ANON_KEY \(role: anon\)/,
  );

  await assert.rejects(
    () =>
      assembleUnsignedDesktopPackage({
        desktopRoot: DESKTOP_ROOT,
        webDistSource: join(root, "web"),
        outDir: join(root, "out"),
        useElectronBuilder: true,
        env: { PATH: process.env.PATH ?? "" },
      }),
    /require PUBLIC_SUPABASE_ANON_KEY \(role: anon\)/,
  );

  // afterPack audit with requirePublicConfig=true rejects ASAR lacking dist/public-config.json,
  // even when a sibling decoy .asar contains a valid dist/public-config.json!
  const decoyDir = join(root, "decoy");
  await mkdir(join(decoyDir, "resources"), { recursive: true });
  await writeFile(
    join(decoyDir, "resources", "app.asar"),
    buildAsarBufferFromFiles({
      "package.json": JSON.stringify({ name: "commonswarm", main: "dist/electron-entry.js" }),
      "dist/electron-entry.js": "export {};\n",
    }),
  );
  await writeFile(
    join(decoyDir, "resources", "decoy.asar"),
    buildAsarBufferFromFiles({
      "dist/public-config.json": JSON.stringify({
        apiUrl: "https://api.commonswarm.com",
        anonKey: ANON_KEY,
        mcpOrigin: "https://mcp.commonswarm.com",
      }),
    }),
  );
  await assert.rejects(
    () => auditPackedDesktopBundle(decoyDir, { requirePublicConfig: true }),
    /missing_public_config_in_asar:dist\/public-config\.json/,
  );

  // afterPack audit reuses build.mjs validator: rejects credential-bearing apiUrl/mcpOrigin,
  // missing mcpOrigin, and malformed compact JWS shapes even when payload role is anon.
  const anonPayloadPart = ANON_KEY.split(".")[1];
  for (const [label, badConfig] of [
    [
      "credential-bearing apiUrl",
      { apiUrl: "https://user:pass@api.commonswarm.com", anonKey: ANON_KEY, mcpOrigin: "https://mcp.commonswarm.com" },
    ],
    [
      "credential-bearing mcpOrigin",
      { apiUrl: "https://api.commonswarm.com", anonKey: ANON_KEY, mcpOrigin: "https://user:pass@mcp.commonswarm.com" },
    ],
    [
      "missing mcpOrigin",
      { apiUrl: "https://api.commonswarm.com", anonKey: ANON_KEY },
    ],
    [
      "malformed compact JWS",
      {
        apiUrl: "https://api.commonswarm.com",
        anonKey: `bad header!.${anonPayloadPart}.sig`,
        mcpOrigin: "https://mcp.commonswarm.com",
      },
    ],
  ] as const) {
    const badCfgDir = join(root, `bad-cfg-${label.replaceAll(/[^a-z0-9]+/gi, "-")}`);
    await mkdir(join(badCfgDir, "resources"), { recursive: true });
    await writeFile(
      join(badCfgDir, "resources", "app.asar"),
      buildAsarBufferFromFiles({
        "package.json": JSON.stringify({ name: "commonswarm", main: "dist/electron-entry.js" }),
        "dist/electron-entry.js": "export {};\n",
        "dist/public-config.json": JSON.stringify(badConfig),
      }),
    );
    await assert.rejects(
      () => auditPackedDesktopBundle(badCfgDir, { requirePublicConfig: true }),
      /invalid_public_config:resources\/app\.asar!dist\/public-config\.json/,
      `expected afterPack audit to reject ${label}`,
    );
  }

  // afterPack audit with requirePublicConfig=true passes when valid role=anon public-config.json
  // and all required runtime entries are present in runtime app.asar
  const validDir = join(root, "valid");
  await mkdir(join(validDir, "resources"), { recursive: true });
  await writeFile(
    join(validDir, "resources", "app.asar"),
    buildAsarBufferFromFiles({
      "package.json": JSON.stringify({ name: "commonswarm", main: "dist/electron-entry.js" }),
      "dist/electron-entry.js": "export {};\n",
      "dist/electron-main.js": "export {};\n",
      "dist/preload-entry.cjs": "module.exports = {};\n",
      "dist/embedded-host-worker.js": "export {};\n",
      "dist/public-config.json": JSON.stringify({
        apiUrl: "https://api.commonswarm.com",
        anonKey: ANON_KEY,
        mcpOrigin: "https://mcp.commonswarm.com",
      }),
    }),
  );
  const ok = await auditPackedDesktopBundle(validDir, { requirePublicConfig: true });
  assert.equal(ok.ok, true);
  assert.equal(ok.runtimeAppAsarPublicConfigValid, true);
});

test("Desktop runtime import gate rejects unresolved bare packages, missing relative imports, worker electron imports, and missing runtime entries; built worker boots out-of-repo with scrubbed env", async (t) => {
  const { execFileSync } = await import("node:child_process");
  const { cp } = await import("node:fs/promises");
  const { buildDesktopMain } = await import("../apps/desktop/scripts/build.mjs");
  const root = await mkdtemp(join(tmpdir(), "cs-desktop-runtime-imports-"));
  t.after(async () => {
    await rm(root, { recursive: true, force: true });
    await rm(join(DESKTOP_ROOT, "dist"), { recursive: true, force: true });
  });

  // 1. Negative afterPack ASAR tests: unresolved bare package (@supabase/supabase-js),
  //    missing relative import, forbidden electron import in worker, and missing worker entry.
  const validBaseFiles = {
    "package.json": JSON.stringify({ name: "commonswarm", main: "dist/electron-entry.js" }),
    "dist/electron-entry.js": 'import { createRequire } from "node:module"; const req = createRequire(import.meta.url); req("electron");\n',
    "dist/electron-main.js": 'export async function launchElectronDesktop() { return import("electron"); }\n',
    "dist/preload-entry.cjs": 'const { contextBridge } = require("electron"); module.exports = { contextBridge };\n',
    "dist/embedded-host-worker.js": 'import { DatabaseSync } from "node:sqlite"; export { DatabaseSync };\n',
    "dist/public-config.json": JSON.stringify({
      apiUrl: "https://api.commonswarm.com",
      anonKey: ANON_KEY,
      mcpOrigin: "https://mcp.commonswarm.com",
    }),
  };

  const negativeCases: Array<{
    label: string;
    files: Record<string, string>;
    expected: RegExp;
  }> = [
    {
      label: "unresolved bare @supabase/supabase-js in worker",
      files: {
        ...validBaseFiles,
        "dist/embedded-host-worker.js": 'import { createClient } from "@supabase/supabase-js"; console.log(createClient);\n',
      },
      expected: /unresolved_bare_import:dist\/embedded-host-worker\.js:@supabase\/supabase-js/,
    },
    {
      label: "missing relative import in dist/",
      files: {
        ...validBaseFiles,
        "dist/electron-entry.js": 'import "./does-not-exist.js";\n',
      },
      expected: /missing_relative_import:dist\/electron-entry\.js:\.\/does-not-exist\.js/,
    },
    {
      label: "forbidden electron import inside worker",
      files: {
        ...validBaseFiles,
        "dist/embedded-host-worker.js": 'import electron from "electron"; console.log(electron);\n',
      },
      expected: /forbidden_electron_import:dist\/embedded-host-worker\.js/,
    },
    {
      label: "missing dist/embedded-host-worker.js entry",
      files: {
        "package.json": validBaseFiles["package.json"],
        "dist/electron-entry.js": validBaseFiles["dist/electron-entry.js"],
        "dist/preload-entry.cjs": validBaseFiles["dist/preload-entry.cjs"],
        "dist/public-config.json": validBaseFiles["dist/public-config.json"],
      },
      expected: /missing_runtime_entry:dist\/embedded-host-worker\.js/,
    },
  ];

  for (const tc of negativeCases) {
    const dir = join(root, tc.label.replaceAll(/[^a-z0-9]+/gi, "-"));
    await mkdir(join(dir, "resources"), { recursive: true });
    await writeFile(join(dir, "resources", "app.asar"), buildAsarBufferFromFiles(tc.files));
    await assert.rejects(
      () => auditPackedDesktopBundle(dir, { requirePublicConfig: true, requireRuntimeEntries: true }),
      tc.expected,
      `expected afterPack audit to reject ${tc.label}`,
    );
  }

  // 2. Real build emits a self-contained dist/embedded-host-worker.js that passes the AST gate
  //    and loads cleanly outside the repo (under /tmp with scrubbed env) for both broker & bridge.
  const built = await buildDesktopMain({
    desktopRoot: DESKTOP_ROOT,
    requirePublicConfig: true,
    env: {
      ...process.env,
      PUBLIC_SUPABASE_URL: "https://api.commonswarm.com",
      PUBLIC_SUPABASE_ANON_KEY: ANON_KEY,
      PUBLIC_MCP_ORIGIN: "https://mcp.commonswarm.com",
    },
  });
  const isolatedWorkerDir = join(root, "out-of-repo-worker");
  await mkdir(isolatedWorkerDir, { recursive: true });
  const isolatedWorkerPath = join(isolatedWorkerDir, "embedded-host-worker.mjs");
  await cp(built.workerEntryPath, isolatedWorkerPath);

  for (const role of ["broker", "bridge"] as const) {
    let stderr = "";
    let exitCode = 0;
    try {
      execFileSync(process.execPath, [isolatedWorkerPath, "--role", role], {
        cwd: isolatedWorkerDir,
        env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: isolatedWorkerDir },
        input: "",
        stdio: ["pipe", "pipe", "pipe"],
        encoding: "utf8",
      });
    } catch (err) {
      const e = err as { status?: number; stderr?: string };
      exitCode = e.status ?? 1;
      stderr = String(e.stderr ?? "");
    }
    assert.notEqual(exitCode, 0, `expected --role ${role} with empty stdin to fail cleanly`);
    assert.equal(
      /ERR_MODULE_NOT_FOUND|Cannot find package|Cannot find module/i.test(stderr),
      false,
      `built worker --role ${role} failed module resolution outside repo: ${stderr}`,
    );
    assert.ok(
      stderr.includes("Bootstrap stdin closed without payload."),
      `expected empty-stdin bootstrap message for --role ${role}, got: ${stderr}`,
    );
  }
});

test("macOS ad-hoc signing plans Frameworks-only inside-out targets, excludes Resources/engine, rejects symlink escapes, and enforces bound Info.plist", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "cs-desktop-adhoc-"));
  t.after(() => rm(root, { recursive: true, force: true }));

  // 1. parseCodesignDisplayOutput accepts valid ad-hoc signature and rejects unbound/unsealed/wrong-id signatures
  const validDisplay = [
    "Executable=/tmp/CommonSwarm.app/Contents/MacOS/CommonSwarm",
    "Identifier=com.commonswarm.desktop",
    "Format=app bundle with Mach-O thin (arm64)",
    "Signature=adhoc",
    "Info.plist entries=31",
    "Sealed Resources version=2 rules=13 files=11",
  ].join("\n");
  assert.deepEqual(parseCodesignDisplayOutput(validDisplay), {
    identifier: "com.commonswarm.desktop",
    signature: "adhoc",
    infoPlistEntries: 31,
    sealedResourcesFiles: 11,
  });

  assert.throws(
    () => parseCodesignDisplayOutput(validDisplay.replace("Identifier=com.commonswarm.desktop", "Identifier=Electron")),
    /expected Identifier=com\.commonswarm\.desktop/,
  );
  assert.throws(
    () => parseCodesignDisplayOutput(validDisplay.replace("Info.plist entries=31", "Info.plist=not bound")),
    /Info\.plist is not bound/,
  );
  assert.throws(
    () => parseCodesignDisplayOutput(validDisplay.replace("Sealed Resources version=2 rules=13 files=11", "Sealed Resources=none")),
    /Sealed Resources are missing/,
  );

  // 2. planMacAdhocSignTargets orders nested Mach-Os deepest-first -> frameworks -> helper apps -> outer .app
  //    and NEVER includes Mach-O files under Contents/Resources/engine/**
  const macho64Header = Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 0x00, 0x00, 0x00, 0x00]);
  const appDir = join(root, "CommonSwarm.app");
  const fwVersionsA = join(appDir, "Contents", "Frameworks", "Electron Framework.framework", "Versions", "A");
  const fwHelpers = join(fwVersionsA, "Helpers");
  const helperApp = join(appDir, "Contents", "Frameworks", "CommonSwarm Helper.app");
  const engineBinDir = join(appDir, "Contents", "Resources", "engine", "node_modules", "native");
  await mkdir(fwHelpers, { recursive: true });
  await mkdir(join(helperApp, "Contents", "MacOS"), { recursive: true });
  await mkdir(engineBinDir, { recursive: true });

  const helperBin = join(fwHelpers, "app_shim_loader");
  const fwMainBin = join(fwVersionsA, "Electron Framework");
  const helperAppBin = join(helperApp, "Contents", "MacOS", "CommonSwarm Helper");
  const engineMachO = join(engineBinDir, "addon.node");
  await writeFile(helperBin, macho64Header);
  await writeFile(fwMainBin, macho64Header);
  await writeFile(helperAppBin, macho64Header);
  await writeFile(engineMachO, macho64Header);

  const plan = await planMacAdhocSignTargets(appDir);
  const canonicalHelperBin = join(plan.canonicalAppRoot, "Contents", "Frameworks", "Electron Framework.framework", "Versions", "A", "Helpers", "app_shim_loader");
  const canonicalFwMainBin = join(plan.canonicalAppRoot, "Contents", "Frameworks", "Electron Framework.framework", "Versions", "A", "Electron Framework");
  const canonicalFw = join(plan.canonicalAppRoot, "Contents", "Frameworks", "Electron Framework.framework");
  const canonicalHelperApp = join(plan.canonicalAppRoot, "Contents", "Frameworks", "CommonSwarm Helper.app");
  assert.ok(plan.orderedTargets.indexOf(canonicalHelperBin) >= 0);
  assert.ok(plan.orderedTargets.indexOf(canonicalHelperBin) < plan.orderedTargets.indexOf(canonicalFwMainBin));
  assert.ok(plan.orderedTargets.indexOf(canonicalFwMainBin) < plan.orderedTargets.indexOf(canonicalFw));
  assert.ok(plan.orderedTargets.indexOf(canonicalFw) < plan.orderedTargets.indexOf(canonicalHelperApp));
  assert.equal(plan.orderedTargets.at(-1), plan.canonicalAppRoot);
  assert.equal(
    plan.orderedTargets.some((target) => target.includes("Contents/Resources/engine")),
    false,
    "ad-hoc signing must never mutate Mach-O binaries inside Contents/Resources/engine",
  );

  // 3. adhocSignAndVerifyMacAppBundle invokes codesign inside-out, verifies --deep --strict, and parses -dv
  const seenCalls: string[][] = [];
  const signed = await adhocSignAndVerifyMacAppBundle(appDir, {
    expectedAppId: "com.commonswarm.desktop",
    execCodesign: (args: string[]) => {
      seenCalls.push(args);
      if (args[0] === "-dv") return { stdout: "", stderr: validDisplay };
      return { stdout: "", stderr: "" };
    },
  });
  assert.equal(signed.ok, true);
  assert.equal(signed.identifier, "com.commonswarm.desktop");
  assert.equal(signed.infoPlistEntries, 31);
  assert.equal(seenCalls.some((c) => c.includes("--deep") && c.includes("--sign")), false, "must not pass --deep to codesign --sign");
  assert.ok(seenCalls.some((c) => c[0] === "--verify" && c.includes("--deep") && c.includes("--strict")));

  // 4. Symlink escaping Contents/Frameworks fails closed
  const outside = join(root, "outside.dylib");
  await writeFile(outside, macho64Header);
  await symlink(outside, join(fwHelpers, "escape.dylib"));
  await assert.rejects(() => planMacAdhocSignTargets(appDir), /symlink escape/);
});
