/**
 * End-to-end launch verifier for a genuine unsigned packaged Electron artifact produced by
 * `electron-builder` (`shell/apps/desktop`).
 *
 * Launches the real packaged binary with a dummy public anon-key config, connects via
 * Chromium DevTools Protocol on 127.0.0.1, and verifies:
 * - Main process booted from `resources/app.asar` via `dist/electron-entry.js` (no argv[1] hack)
 * - Renderer loaded `app://commonswarm/index.html` and mounted the packaged React shell
 * - Preload bridge (`dist/preload-entry.cjs`) exposed the expected `window.commonswarmDesktop`
 *   methods with `contextIsolation: true, sandbox: true, nodeIntegration: false` (zero Node/ipcRenderer)
 * - Live IPC round-trip `window.commonswarmDesktop.getCapabilities()` succeeded through real `ipcMain`
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

const EXPECTED_BRIDGE_METHODS = [
  "beginOAuthSignIn",
  "cancelLocalProviderAuth",
  "cancelLocalProviderInstall",
  "closeLocalProject",
  "closeProjectProviders",
  "closeSessionSocket",
  "command",
  "completeManualOAuthCallback",
  "configureLocalHostRuntimeLimit",
  "configureLocalProvider",
  "detectLocalProviders",
  "discoverLocalHost",
  "downloadStorage",
  "enableLocalProvider",
  "getAppInfo",
  "getAuthState",
  "getCapabilities",
  "getDebugLog",
  "getLatestCliRelease",
  "getLocalHostStatus",
  "getPrefs",
  "launchNativeAgent",
  "listLocalProviders",
  "listSeatTools",
  "logoutLocalProviderAuth",
  "mcpApproveToolCall",
  "mcpListConnectors",
  "mcpRemoveConnector",
  "mcpRevokeSignIn",
  "mcpSetEnabled",
  "mcpSetToolGrant",
  "mcpStartSignIn",
  "mcpUpsertRemote",
  "mcpUpsertStdio",
  "onCopyDebugLogRequested",
  "onLocalHostStatusChanged",
  "onLocalProviderAuth",
  "onLocalProviderInstall",
  "onProjectProviders",
  "onRealtimeEvent",
  "onSessionEvent",
  "onSetupLocalHostRequested",
  "onStateChanged",
  "openExternal",
  "openProjectProviders",
  "openSessionSocket",
  "pairLocalHost",
  "pairStockClient",
  "pickLocalProject",
  "previewCloseTab",
  "previewCloseThread",
  "previewListTabs",
  "previewNavigateTab",
  "previewOpenTab",
  "previewReloadTab",
  "previewSetBounds",
  "read",
  "readProviderUsage",
  "renameLocalHost",
  "respondLocalProviderAuth",
  "resumeHostingOnThisMac",
  "saveAttachment",
  "sendSessionFrame",
  "setActiveWorkspace",
  "setLocalPairingMode",
  "setOwnerWake",
  "setPrefs",
  "setProjectProvider",
  "setSeatTools",
  "setupLocalHost",
  "signOut",
  "signOutAll",
  "startLocalProviderAuth",
  "startLocalProviderInstall",
  "stopHostingOnThisMac",
  "subscribeWorkspaceSignals",
  "switchAccount",
  "unsubscribeWorkspaceSignals",
  "uploadStorage",
];

const EXPECTED_STOCK_METHODS = ["cancel", "close", "http", "onEvent", "open", "register", "release", "send"];

function fakeAnonJwt() {
  const h = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const p = Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm-dummy" })).toString("base64url");
  return `${h}.${p}.dummysignature`;
}

async function getFreePort() {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolvePort(port));
    });
  });
}

async function waitForPageTarget(port, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`, { signal: AbortSignal.timeout(1500) });
      if (res.ok) {
        const list = await res.json();
        const page = list.find(
          (t) => t.type === "page" && typeof t.url === "string" && t.url.startsWith("app://commonswarm/"),
        );
        if (page && page.webSocketDebuggerUrl) {
          return page;
        }
      }
    } catch {
      // Wait for Chromium DevTools endpoint to come up.
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error("Timed out waiting for packaged Electron app://commonswarm page target.");
}

async function cdpEval(wsUrl, expression) {
  return new Promise((resolveEval, rejectEval) => {
    const ws = new WebSocket(wsUrl);
    let settled = false;
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      try {
        ws.close();
      } catch {}
      fn(val);
    };
    const timer = setTimeout(() => finish(rejectEval, new Error("CDP evaluation timed out")), 10_000);
    ws.addEventListener("open", () => {
      ws.send(
        JSON.stringify({
          id: 1,
          method: "Runtime.evaluate",
          params: { expression, awaitPromise: true, returnByValue: true },
        }),
      );
    });
    ws.addEventListener("message", (evt) => {
      const msg = JSON.parse(String(evt.data));
      if (msg.id !== 1) return;
      clearTimeout(timer);
      if (msg.error) {
        finish(rejectEval, new Error(`CDP error: ${JSON.stringify(msg.error)}`));
      } else if (msg.result?.exceptionDetails) {
        finish(rejectEval, new Error(`Renderer exception: ${JSON.stringify(msg.result.exceptionDetails)}`));
      } else {
        finish(resolveEval, msg.result?.result?.value);
      }
    });
    ws.addEventListener("error", (err) => {
      clearTimeout(timer);
      finish(rejectEval, new Error(`CDP WebSocket error: ${err}`));
    });
  });
}

async function main() {
  const argv = process.argv.slice(2);
  const binIdx = argv.indexOf("--binary");
  const binaryPath = binIdx >= 0 ? argv[binIdx + 1] : null;
  if (!binaryPath) {
    throw new Error("Usage: node scripts/verify-packaged-electron.mjs --binary <path> [--no-sandbox]");
  }
  const noSandbox = argv.includes("--no-sandbox");
  const port = await getFreePort();
  const userDataDir = await mkdtemp(join(tmpdir(), "cs-packaged-electron-"));
  const logs = [];

  const childArgs = [
    ...(process.platform === "darwin" ? ["--use-mock-keychain"] : []),
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${userDataDir}`,
    ...(noSandbox ? ["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"] : []),
  ];

  const childEnv = {
    ...process.env,
    PUBLIC_SUPABASE_URL: "https://api.commonswarm.com",
    PUBLIC_SUPABASE_ANON_KEY: fakeAnonJwt(),
    PUBLIC_MCP_ORIGIN: "https://mcp.commonswarm.com",
    ELECTRON_ENABLE_LOGGING: "1",
  };
  if (argv.includes("--zero-env")) {
    for (const name of Object.keys(childEnv)) {
      if (/^(?:VITE_|PUBLIC_|CS_|COMMONSWARM_)/.test(name)) delete childEnv[name];
    }
  }
  delete childEnv.ELECTRON_RUN_AS_NODE;
  delete childEnv.NODE_OPTIONS;

  const child = spawn(binaryPath, childArgs, {
    env: childEnv,
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => logs.push(d.toString("utf8")));
  child.stderr.on("data", (d) => logs.push(d.toString("utf8")));

  try {
    const target = await waitForPageTarget(port);
    console.log("PACKAGED_TARGET_URL:", target.url);
    assert.match(target.url, /^app:\/\/commonswarm\/(?:index\.html|company\/channels)$/);

    // Wait for navigation commit and React mount inside #root.
    let inspection = null;
    let lastEvalError = null;
    for (let i = 0; i < 60; i += 1) {
      try {
        inspection = await cdpEval(
          target.webSocketDebuggerUrl,
          `(async () => {
            const root = document.getElementById("root");
            const bridge = window.commonswarmDesktop;
            const bridgeKeys = bridge ? Object.keys(bridge).sort() : null;
            const stock = window.commonswarmStock;
            const desktop = window.desktopBridge;
            const stockDesktop = desktop ? {
              branding: desktop.getAppBranding()?.displayName,
              config: desktop.connectConfig,
              customFrontend: desktop.isCustomFrontend(),
              updateChannel: (await desktop.getUpdateState()).channel,
              gesturelessDownload: await bridge.saveAttachment({ fileId: "11111111-1111-4111-8111-111111111111", filename: "fixture" }),
            } : null;
            const stockKeys = stock ? Object.keys(stock).sort() : null;
            const stockAdmission = stock ? await stock.register({ seatId: "smoke-seat", threadId: "smoke-thread" }) : null;
            const caps = bridge ? await bridge.getCapabilities() : null;
            const authState = bridge ? await bridge.getAuthState() : null;
            const appInfo = bridge ? await bridge.getAppInfo() : null;
            const malformedUpdate = desktop ? await desktop.installUpdate("invalid-version").then(() => false, () => true) : null;
            return {
              readyState: document.readyState,
              href: window.location.href,
              rootHtmlLen: root ? root.innerHTML.length : 0,
              rootText: root ? root.innerText.slice(0, 120) : "",
              csp: document.querySelector('meta[http-equiv="Content-Security-Policy"]')?.content,
              bridgeKeys,
              stockKeys,
              stockDesktop,
              stockAdmission,
              hasRequire: typeof window.require !== "undefined",
              hasProcess: typeof window.process !== "undefined",
              hasIpcRenderer: typeof window.ipcRenderer !== "undefined",
              caps,
              authStateOk: Boolean(authState && authState.ok),
              appInfo,
              malformedUpdate,
            };
          })()`,
        );
        lastEvalError = null;
        if (inspection?.rootText.includes("Continue with GitHub") &&
            inspection.rootText.includes("Continue with Google") && inspection.bridgeKeys) break;
      } catch (err) {
        lastEvalError = err;
        // Re-fetch target in case navigation recreated the WebSocket target.
        const refreshed = await waitForPageTarget(port, 5_000).catch(() => null);
        if (refreshed) target.webSocketDebuggerUrl = refreshed.webSocketDebuggerUrl;
      }
      await new Promise((r) => setTimeout(r, 200));
    }
    if (!inspection && lastEvalError) {
      throw lastEvalError;
    }

    console.log("PACKAGED_INSPECTION:", JSON.stringify(inspection));
    assert.ok(inspection, "CDP inspection returned null");
    if (argv.includes("--expect-stock")) {
      assert.equal(inspection.href, "app://commonswarm/company/channels");
      for (const directive of ["script-src 'self'", "style-src 'self'", "frame-src 'none'"]) {
        assert.ok(inspection.csp?.split(";").map(value => value.trim()).includes(directive));
      }
      assert.doesNotMatch(inspection.csp, /wasm-unsafe-eval/);
    } else {
      assert.match(inspection.href, /^app:\/\/commonswarm\/(?:index\.html|company\/channels)$/);
    }
    assert.ok(inspection.rootHtmlLen > 0, "React renderer did not mount inside #root");
    assert.equal(
      inspection.rootText.includes("Missing PUBLIC_SUPABASE_URL"),
      false,
      `Renderer reported missing public config: ${inspection.rootText}`,
    );
    assert.ok(
      inspection.rootText.includes("Continue with GitHub") && inspection.rootText.includes("Continue with Google"),
      `Expected AuthGate sign-in controls in mounted renderer, got: ${inspection.rootText}`,
    );
    assert.deepEqual(inspection.bridgeKeys, EXPECTED_BRIDGE_METHODS);
    assert.deepEqual(inspection.stockKeys, EXPECTED_STOCK_METHODS);
    assert.deepEqual(inspection.stockDesktop, {
      branding: "CommonSwarm",
      config: null,
      customFrontend: false,
      updateChannel: "latest",
      gesturelessDownload: false,
    });
    assert.equal(inspection.stockAdmission?.ok, false);
    assert.equal(inspection.stockAdmission?.error?.code, "stock_unavailable");
    assert.equal(inspection.hasRequire, false, "window.require must not be exposed");
    assert.equal(inspection.hasProcess, false, "window.process must not be exposed");
    assert.equal(inspection.hasIpcRenderer, false, "window.ipcRenderer must not be exposed");
    assert.equal(inspection.caps?.ok, true, `getCapabilities IPC failed: ${JSON.stringify(inspection.caps)}`);
    assert.equal(inspection.caps?.data?.supportsCloudWorkspaces, true);
    assert.equal(inspection.authStateOk, true, "getAuthState IPC failed");
    assert.equal(inspection.appInfo?.ok, true, `getAppInfo IPC failed: ${JSON.stringify(inspection.appInfo)}`);
    assert.match(String(inspection.appInfo?.data?.appVersion ?? ""), /^\d+\.\d+\.\d+$/);
    assert.equal(inspection.malformedUpdate, true, "Stock updater must reject an invalid install version");
    console.log("PACKAGED_ELECTRON_VERIFY_PASS");
  } catch (err) {
    console.error("PACKAGED_ELECTRON_LOGS:\n" + logs.join(""));
    throw err;
  } finally {
    try {
      child.kill("SIGTERM");
    } catch {}
    await new Promise((r) => setTimeout(r, 400));
    try {
      child.kill("SIGKILL");
    } catch {}
    await rm(userDataDir, { recursive: true, force: true });
  }
}

await main();
