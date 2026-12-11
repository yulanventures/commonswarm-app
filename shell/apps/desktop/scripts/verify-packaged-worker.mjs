/**
 * Out-of-repo packaged `.app` worker & 3-process embedded host live boot verifier.
 *
 * Proves that a packaged CommonSwarm Desktop `.app` bundle (mounted DMG or copied outside the
 * monorepo so zero ancestor `node_modules/@supabase/supabase-js` directories exist) can:
 * 1. Import `app.asar/dist/electron-main.js` under `ELECTRON_RUN_AS_NODE=1` with zero
 *    `ERR_MODULE_NOT_FOUND` errors.
 * 2. Load `app.asar/dist/embedded-host-worker.js --role broker` under `ELECTRON_RUN_AS_NODE=1`
 *    with zero `ERR_MODULE_NOT_FOUND` errors (exiting cleanly at empty stdin payload check).
 * 3. Load `app.asar/dist/embedded-host-worker.js --role bridge` under `ELECTRON_RUN_AS_NODE=1`
 *    with zero `ERR_MODULE_NOT_FOUND` errors (exiting cleanly at empty stdin payload check).
 * 4. Boot the full 3-process embedded host stack (`engine` + `broker` + `bridge`) from already-
 *    persisted `host/{device_identity.json,host_enrollment.json,policy.json}` in an isolated
 *    `/tmp` `stateDir`, verify `owner.sock` + `bridge.sock` + live `host.status` RPC + engine
 *    readiness, and shut down cleanly with zero orphan child processes.
 *
 * Usage:
 *   node --import tsx shell/apps/desktop/scripts/verify-packaged-worker.mjs --app /Volumes/.../CommonSwarm.app
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { mkdtemp, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

function assertNoAncestorSupabaseNodeModules(startPath) {
  let cursor = resolve(startPath);
  while (true) {
    if (existsSync(join(cursor, "node_modules", "@supabase", "supabase-js"))) {
      throw new Error(
        `Packaged .app path (${startPath}) has an ancestor node_modules/@supabase/supabase-js at ${cursor}; mount the DMG or copy the .app outside the repository first.`,
      );
    }
    const parent = dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
}

function runSubprocess(execPath, args, options) {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn(execPath, args, {
      cwd: options.cwd,
      env: options.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.once("error", rejectRun);
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
      rejectRun(new Error(`Timed out after ${options.timeoutMs}ms waiting for ${execPath} ${args.join(" ")}`));
    }, options.timeoutMs);
    child.once("close", (code, signal) => {
      clearTimeout(timer);
      resolveRun({ code, signal, stdout, stderr });
    });
  });
}

function resolveMacAppBinary(appPath) {
  const macBinary = join(appPath, "Contents", "MacOS", "CommonSwarm");
  if (!existsSync(macBinary)) {
    throw new Error(`Expected packaged macOS binary at ${macBinary}`);
  }
  return macBinary;
}

export async function verifyPackagedDesktopWorkers(options) {
  const appPath = await realpath(options.appPath);
  assertNoAncestorSupabaseNodeModules(appPath);

  const binaryPath = resolveMacAppBinary(appPath);
  const appAsarDir = join(appPath, "Contents", "Resources", "app.asar");
  const mainBundlePath = join(appAsarDir, "dist", "electron-main.js");
  const workerPath = join(appAsarDir, "dist", "embedded-host-worker.js");
  const engineDir = join(appPath, "Contents", "Resources", "engine");

  const udsSafeTmpBase = process.platform === "darwin" && tmpdir().length > 48 ? "/tmp" : tmpdir();
  const scratchDir = await mkdtemp(join(udsSafeTmpBase, "cs-vw-"));
  const isolatedHome = join(scratchDir, "home");
  const stateDir = join(scratchDir, "host");
  const baseEnv = {
    PATH: "/usr/bin:/bin",
    HOME: isolatedHome,
    TMPDIR: scratchDir,
    ELECTRON_RUN_AS_NODE: "1",
  };

  try {
    // 1. Out-of-repo main bundle import check under Electron Node runtime.
    const mainRes = await runSubprocess(
      binaryPath,
      [
        "--input-type=module",
        "-e",
        `const mod = await import(${JSON.stringify(pathToFileURL(mainBundlePath).href)}); if (typeof mod.launchElectronDesktop !== "function") throw new Error("missing launchElectronDesktop"); console.log("MAIN_LOAD_OK");`,
      ],
      {
        cwd: scratchDir,
        env: {
          ...baseEnv,
          CS_DESKTOP_NO_AUTO_LAUNCH: "1",
        },
        timeoutMs: 15_000,
      },
    );
    assert.equal(
      mainRes.code,
      0,
      `packaged electron-main.js failed to load outside repo (code=${mainRes.code}):\n${mainRes.stderr}`,
    );
    assert.ok(mainRes.stdout.includes("MAIN_LOAD_OK"), `unexpected stdout: ${mainRes.stdout}`);

    // 2. Out-of-repo worker module-graph checks (broker + bridge) with empty stdin.
    for (const role of ["broker", "bridge"]) {
      const res = await runSubprocess(binaryPath, [workerPath, "--role", role], {
        cwd: scratchDir,
        env: baseEnv,
        timeoutMs: 15_000,
      });
      assert.notEqual(res.code, 0, `expected --role ${role} with empty stdin to exit non-zero`);
      assert.equal(
        /ERR_MODULE_NOT_FOUND|Cannot find package|Cannot find module/i.test(res.stderr),
        false,
        `packaged worker --role ${role} hit module resolution error:\n${res.stderr}`,
      );
      assert.ok(
        res.stderr.includes("Bootstrap stdin closed without payload."),
        `expected empty-stdin bootstrap error for --role ${role}, got stderr:\n${res.stderr}\nstdout:\n${res.stdout}`,
      );
    }

    // 3. Full 3-process live boot smoke (bundled engine + broker + bridge) from already-persisted state.
    let liveBoot = null;
    if (options.skipLiveBoot !== true) {
      assert.ok(
        existsSync(join(engineDir, "engine-artifact-manifest.json")),
        `expected bundled engine manifest at ${engineDir}`,
      );

      const { EmbeddedHostSupervisor } = await import("../src/embedded-host.ts");
      const { grantColdStartClearance } = await import("../src/hosting-choice.ts");
      const {
        ensureHostStateDir,
        ensureInitialHostPolicyFile,
        writeHostEnrollmentFile,
        writeHostIdentityFile,
      } = await import("../../../../src/host/cli/state.ts");
      const { generateHostDeviceIdentity } = await import("../../../../src/host/broker/crypto.ts");
      const { getBrokerOwnerStatus } = await import("../../../../src/host/cli/owner-ipc.ts");

      const paths = ensureHostStateDir(stateDir);
      ensureInitialHostPolicyFile(paths);
      const identity = generateHostDeviceIdentity({ deviceGeneration: 1 });
      writeHostIdentityFile(paths, identity);
      const ownerUserId = "00000000-0000-4000-8000-000000000001";
      const nowIso = new Date().toISOString();
      const appVersion = options.appVersion ?? "0.3.29";
      writeHostEnrollmentFile(paths, {
        version: 1,
        device_id: identity.deviceId,
        device_generation: identity.deviceGeneration,
        owner_user_id: ownerUserId,
        label: "Packaged Smoke Host",
        cloud_url: "https://api.commonswarm.com",
        relay_url: "wss://127.0.0.1:1/relay/v1",
        engine_version: appVersion,
        enrolled_at: nowIso,
        updated_at: nowIso,
      });

      const supervisor = new EmbeddedHostSupervisor({
        stateDir,
        appVersion,
        apiUrl: "https://api.commonswarm.com",
        engineDir,
        workerEntryPath: workerPath,
        nodeExecPath: binaryPath,
        env: {
          PATH: "/usr/bin:/bin",
          HOME: isolatedHome,
          TMPDIR: scratchDir,
        },
        userHome: isolatedHome,
        runAsNode: true,
        startupTimeoutMs: 25_000,
        shutdownGraceMs: 3_000,
      });

      try {
        // Without cloud confirmation in this process, cold start must fail closed.
        const unconfirmed = await supervisor.start();
        assert.equal(unconfirmed.mode, "embedded", "expected embedded mode before confirmation");
        assert.equal(unconfirmed.state, "stopped", `expected unconfirmed start to stop, got ${unconfirmed.state}`);
        assert.equal(
          unconfirmed.errorCode,
          "revocation_unconfirmed",
          `expected revocation_unconfirmed before confirmation, got ${unconfirmed.errorCode}`,
        );

        // Grant synthetic in-process cold-start clearance (equivalent to cloud confirming this active host).
        grantColdStartClearance(stateDir, {
          apiUrl: "https://api.commonswarm.com",
          ownerUserId,
          deviceId: identity.deviceId,
          deviceGeneration: identity.deviceGeneration,
          identityPubEd25519: identity.identityPubEd25519,
          secretBoxPubX25519: identity.secretBoxPubX25519,
          secretBoxPubSig: identity.secretBoxPubSig,
        });

        const status = await supervisor.start();
        assert.equal(status.mode, "embedded", "expected embedded mode");
        assert.equal(
          status.state,
          "running",
          `expected running state, got ${status.state}: ${status.errorCode} ${status.errorMessage}`,
        );
        assert.equal(status.engineReady, true, "expected engineReady=true");
        assert.equal(status.brokerReady, true, "expected brokerReady=true");
        assert.equal(status.deviceId, identity.deviceId, "deviceId mismatch");
        assert.equal(status.ownerUserId, ownerUserId, "ownerUserId mismatch");

        const ownerSocketPath = supervisor.getVerifiedOwnerSocketPath();
        assert.ok(ownerSocketPath && existsSync(ownerSocketPath), "expected verified owner.sock");
        assert.ok(existsSync(paths.bridgeSocketPath), "expected bridge.sock");

        const managedRaw = JSON.parse(readFileSync(join(stateDir, ".managed-pids.json"), "utf8"));
        const managedChildren = Array.isArray(managedRaw.children) ? managedRaw.children : [];
        const roles = managedChildren.map((c) => c.role).sort();
        assert.deepEqual(roles, ["bridge", "broker", "engine"], `expected all 3 child roles, got ${JSON.stringify(roles)}`);
        for (const child of managedChildren) {
          assert.ok(typeof child.pid === "number" && child.pid > 1, `invalid pid for ${child.role}`);
          process.kill(child.pid, 0);
        }

        // Live owner-socket status round-trip proving the packaged broker serves authenticated IPC requests.
        const brokerStatus = await getBrokerOwnerStatus(ownerSocketPath, 5_000);
        assert.equal(brokerStatus.device_id, identity.deviceId);
        assert.equal(brokerStatus.owner_user_id, ownerUserId);
        assert.equal(brokerStatus.identity_pubkey_ed25519, identity.identityPubEd25519);

        const stopped = await supervisor.stop();
        assert.equal(stopped.state, "stopped", `expected stopped state, got ${stopped.state}`);
        assert.equal(existsSync(join(stateDir, ".supervisor.lock")), false, ".supervisor.lock should be removed");
        assert.equal(existsSync(join(stateDir, ".managed-pids.json")), false, ".managed-pids.json should be removed");

        const deadline = Date.now() + 3_000;
        while (Date.now() < deadline) {
          const alive = managedChildren.filter((c) => {
            try {
              process.kill(c.pid, 0);
              return true;
            } catch {
              return false;
            }
          });
          if (alive.length === 0) break;
          await new Promise((r) => setTimeout(r, 50));
        }
        const surviving = managedChildren.filter((c) => {
          try {
            process.kill(c.pid, 0);
            return true;
          } catch {
            return false;
          }
        });
        assert.deepEqual(surviving, [], `orphan processes survived stop(): ${JSON.stringify(surviving)}`);

        liveBoot = {
          ok: true,
          deviceId: status.deviceId,
          engineSha256: status.bundledEngineSha256,
          roles,
          childPids: managedChildren.map((c) => ({ role: c.role, pid: c.pid })),
        };
      } catch (err) {
        await supervisor.stop().catch(() => {});
        throw err;
      }
    }

    return {
      ok: true,
      appPath,
      mainModuleLoadOk: true,
      brokerModuleLoadOk: true,
      bridgeModuleLoadOk: true,
      liveBoot,
    };
  } finally {
    await rm(scratchDir, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const appIdx = argv.indexOf("--app");
  const appPath = appIdx >= 0 ? argv[appIdx + 1] : null;
  if (!appPath) {
    throw new Error(
      "Usage: node --import tsx scripts/verify-packaged-worker.mjs --app <path-to-CommonSwarm.app> [--skip-live-boot]",
    );
  }
  const skipLiveBoot = argv.includes("--skip-live-boot");
  const result = await verifyPackagedDesktopWorkers({ appPath, skipLiveBoot });
  console.log("PACKAGED_WORKER_VERIFY_PASS:", JSON.stringify(result));
}
