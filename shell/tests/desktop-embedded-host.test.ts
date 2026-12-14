import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import nodeFs, {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  statSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { syncBuiltinESMExports } from "node:module";
import { pathToFileURL } from "node:url";
import { createServer as createNetServer } from "node:net";
import { join, resolve } from "node:path";
import { test, type TestContext } from "node:test";
import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_IPC_CHANNELS,
} from "../apps/desktop/src/constants.ts";
import { confirmHostActiveWithCloud, runAutoEnroll, type RunAutoEnrollOptions } from "../apps/desktop/src/auto-enroll.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import {
  HOSTING_CHOICE_FILE, dropColdStartClearance, getColdStartClearance, grantColdStartClearance, readHostingChoice,
  recordHostRevocation, writeHostingChoice,
} from "../apps/desktop/src/hosting-choice.ts";
import {
  EmbeddedHostSupervisor,
  defaultReadBootId,
  defaultReadProcessIdentity,
  resolveDesktopHostMode,
  verifyPersistedProcessMatches,
} from "../apps/desktop/src/embedded-host.ts";
import { createDefaultHostPolicy } from "../../src/host/broker/policy.ts";
import { stockEngineLeaseSignal } from "../../src/host/broker/stock-engine-lease.ts";
import afterPack, { auditPackedDesktopBundle } from "../apps/desktop/scripts/after-pack.mjs";
import { stageBundledEngineArtifact } from "../apps/desktop/scripts/stage-engine.mjs";
import {
  DESKTOP_READINESS_PROOF_PATH,
  decodeDesktopBackendBootstrap,
  deriveDesktopBootstrapToken as upstreamDeriveBootstrapToken,
  deriveDesktopReadinessProof as upstreamDeriveReadinessProof,
  verifyDesktopBootstrapToken as upstreamVerifyBootstrapToken,
  verifyDesktopReadinessProof as upstreamVerifyReadinessProof,
} from "../packages/upstream-orchestration/src/desktop.ts";
import {
  buildBundledEngineSpawnSpec,
  deriveDesktopBootstrapToken,
  deriveDesktopReadinessProof,
} from "../../src/host/engine-adapter/embedded-launcher.ts";
import {
  generateHostDeviceIdentity,
} from "../../src/host/broker/crypto.ts";
import {
  ensureHostStateDir,
  readHostEnrollmentFile,
  readHostIdentityFile,
  resolveHostStatePaths,
  writeHostEnrollmentFile,
  writeHostIdentityFile,
} from "../../src/host/cli/state.ts";

function makePrivateTempDir(prefix: string): string {
  const base = existsSync("/private/tmp") ? "/private/tmp" : "/tmp";
  return mkdtempSync(join(base, prefix));
}

function sha256Hex(content: string | Buffer): string {
  return createHash("sha256").update(content).digest("hex");
}

function readEnginePin(): { pinnedCommit: string; upstreamRepository: string; upstreamLicense: string } {
  const pinPath = resolve(import.meta.dirname, "../../deploy/host-engine/engine-pin.json");
  return JSON.parse(readFileSync(pinPath, "utf8")) as {
    pinnedCommit: string;
    upstreamRepository: string;
    upstreamLicense: string;
  };
}

const fakeOwnerServer = `
  const srv = createServer(socket => socket.once("data", data => {
    const { id, method, params } = JSON.parse(data.toString());
    if (method !== "host_versions" || params.owner_auth_token !== bootstrap.ownerAuthToken) return socket.destroy();
    const { app, artifactSha256, pinnedCommit } = bootstrap.build;
    const result = {
      app, cli: "0.1.0", node: process.versions.node, helper: "none", protocolMin: 2, protocolMax: 2,
      engineArtifactHash: artifactSha256, enginePin: pinnedCommit, overlayDigest: "",
    };
    socket.end(JSON.stringify({ id, type: "response", ok: true, result }) + "\\n");
  }));`;

function writePinnedFakeEngineArtifact(
  dir: string,
  options: {
    pinnedCommit?: string;
    upstreamRepository?: string;
    entryCode?: string;
    includeSourceMap?: boolean;
  } = {},
): { entryPath: string; artifactSha256: string } {
  const pin = readEnginePin();
  const bundleDir = join(dir, "bundle");
  mkdirSync(bundleDir, { recursive: true });
  const entryCode = options.entryCode ?? "process.exit(0);\n";
  const entryPath = join(bundleDir, "bin.mjs");
  writeFileSync(entryPath, entryCode, "utf8");

  const files: Record<string, string> = {
    "bundle/bin.mjs": sha256Hex(entryCode),
  };
  if (options.includeSourceMap) {
    const mapText = '{"version":3,"sources":[]}\n';
    writeFileSync(join(bundleDir, "bin.mjs.map"), mapText, "utf8");
    files["bundle/bin.mjs.map"] = sha256Hex(mapText);
  }
  const artifactSha256 = sha256Hex(JSON.stringify(files));
  writeFileSync(
    join(dir, "engine-artifact-manifest.json"),
    `${JSON.stringify(
      {
        schemaVersion: 1,
        upstreamRepository: options.upstreamRepository ?? pin.upstreamRepository,
        pinnedCommit: options.pinnedCommit ?? pin.pinnedCommit,
        listenHost: "127.0.0.1",
        listenPort: 3774,
        artifactSha256,
        files,
      },
      null,
      2,
    )}\n`,
    "utf8",
  );
  return { entryPath, artifactSha256 };
}

function seedEnrolledHostState(stateDir: string, ownerUserId = "11111111-1111-4111-8111-111111111111"): {
  deviceId: string;
  deviceGeneration: number;
  policyPath: string;
} {
  ensureHostStateDir(stateDir);
  const paths = resolveHostStatePaths(stateDir);
  const identity = generateHostDeviceIdentity("22222222-2222-4222-8222-222222222222", 1);
  writeHostIdentityFile(paths, identity);
  writeHostEnrollmentFile(paths, {
    version: 1,
    device_id: identity.deviceId,
    device_generation: identity.deviceGeneration,
    owner_user_id: ownerUserId,
    label: "Test Mac",
    cloud_url: "https://api.commonswarm.com",
    relay_url: "wss://relay.commonswarm.com/relay/v1",
    enrolled_at: "2026-12-04T16:00:00.000Z",
    engine_version: "0.3.3",
    updated_at: "2026-12-04T16:00:00.000Z",
  });
  writeFileSync(paths.policyPath, JSON.stringify({ ...createDefaultHostPolicy(), preserve_marker: "keep-me" }), { mode: 0o600 });
  // As after a cloud answer in this process that the identity is an active host. Without it no
  // supervisor starts an identity it found on disk.
  grantColdStartClearance(stateDir, {
    apiUrl: "https://api.commonswarm.com",
    ownerUserId,
    deviceId: identity.deviceId,
    deviceGeneration: identity.deviceGeneration,
    identityPubEd25519: identity.identityPubEd25519,
    secretBoxPubX25519: identity.secretBoxPubX25519,
    secretBoxPubSig: identity.secretBoxPubSig,
  });
  return { deviceId: identity.deviceId, deviceGeneration: identity.deviceGeneration, policyPath: paths.policyPath };
}

test("embedded launcher FD-3 bootstrap envelope and HMAC proofs match mirrored upstream contracts bit-for-bit", async (t) => {
  const root = makePrivateTempDir("cs-desk-parity-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const entryPath = join(root, "bin.mjs");
  writeFileSync(entryPath, "console.log('ok');\n", "utf8");
  const readinessSecret = randomBytes(32).toString("hex");
  const bootstrapSecret = randomBytes(32).toString("hex");
  const nowMs = Date.UTC(2026, 11, 4, 16, 0, 0);

  const spec = buildBundledEngineSpawnSpec({
    nodeExecPath: process.execPath,
    engineEntryPath: entryPath,
    engineHome: join(root, "engine-home"),
    port: 44123,
    readinessSecret,
    bootstrapSecret,
    nowMs,
    userHome: join(root, "home"),
  });

  // Exact upstream Effect Schema validation!
  const decoded = decodeDesktopBackendBootstrap(JSON.parse(spec.bootstrapEnvelopeJson));
  assert.equal(decoded.mode, "desktop");
  assert.equal(decoded.noBrowser, true);
  assert.equal(decoded.host, "127.0.0.1");
  assert.equal(decoded.port, 44123);
  assert.equal(decoded.tailscaleServeEnabled, false);
  assert.equal(decoded.tailscaleServePort, 443);
  assert.equal(decoded.desktopReadinessSecret, readinessSecret);
  assert.equal(decoded.desktopBootstrapSecret, bootstrapSecret);

  // Bit-for-bit HMAC parity with mirrored upstream shared helpers.
  const localProof = deriveDesktopReadinessProof(readinessSecret, "nonce-xyz");
  const upstreamProof = await upstreamDeriveReadinessProof(readinessSecret, "nonce-xyz");
  assert.equal(localProof, upstreamProof);
  assert.equal(await upstreamVerifyReadinessProof(readinessSecret, "nonce-xyz", localProof), true);

  const localToken = deriveDesktopBootstrapToken(bootstrapSecret, nowMs);
  const upstreamToken = await upstreamDeriveBootstrapToken(bootstrapSecret, nowMs);
  assert.equal(localToken, upstreamToken);
  assert.equal(await upstreamVerifyBootstrapToken(bootstrapSecret, localToken, nowMs), true);
  assert.equal(decoded.desktopBootstrapToken, upstreamToken);
});

test("resolveDesktopHostMode fails closed on unverified explicit socket or detected hardened install and never downgrades to embedded", () => {
  // 1. Explicit socket env failing verification -> external error, zero downgrade.
  const badExternal = resolveDesktopHostMode({
    env: { CS_HOST_OWNER_SOCKET: "/tmp/nonexistent-owner.sock" },
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
    resolveSecureSocketFn: () => null,
  });
  assert.equal(badExternal.mode, "external");
  assert.equal(badExternal.verifiedSocketPath, null);
  assert.equal(badExternal.errorCode, "external_socket_unverified");

  // 2. Explicit socket env passing verification -> external verified.
  const goodExternal = resolveDesktopHostMode({
    env: { CS_HOST_OWNER_SOCKET: "/var/run/custom-owner.sock" },
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
    resolveSecureSocketFn: (p) => p,
  });
  assert.equal(goodExternal.mode, "external");
  assert.equal(goodExternal.verifiedSocketPath, "/var/run/custom-owner.sock");
  assert.equal(goodExternal.errorCode, null);

  // 3. Hardened install detected (via PF stamp UID or /opt/commonswarm socket) failing verification -> hardened error, zero downgrade.
  const badHardened = resolveDesktopHostMode({
    env: {},
    platform: "darwin",
    existsFn: () => true,
    readInstalledBrokerUidFn: () => 502,
    resolveSecureSocketFn: () => null,
  });
  assert.equal(badHardened.mode, "hardened");
  assert.equal(badHardened.verifiedSocketPath, null);
  assert.equal(badHardened.errorCode, "hardened_host_unverified");

  // 4. Hardened install detected via CS_HOST_BROKER_UID without socket -> hardened error, zero downgrade.
  const badHardenedUidOnly = resolveDesktopHostMode({
    env: { CS_HOST_BROKER_UID: "502" },
    platform: "darwin",
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
    resolveSecureSocketFn: () => null,
  });
  assert.equal(badHardenedUidOnly.mode, "hardened");
  assert.equal(badHardenedUidOnly.errorCode, "hardened_host_unverified");

  // 5. Genuine absence of both explicit env and hardened install -> embedded.
  const embedded = resolveDesktopHostMode({
    env: {},
    platform: "darwin",
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
    resolveSecureSocketFn: () => null,
  });
  assert.equal(embedded.mode, "embedded");
  assert.equal(embedded.errorCode, null);
});

test("EmbeddedHostSupervisor enforces per-state-dir lock, upgrade replacement, orphan cleanup, separated broker/bridge workers, clean stop, and zero secret leak in status", async (t) => {
  const root = makePrivateTempDir("cs-desk-sup-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const stateDir = join(root, "host-state");
  const seeded = seedEnrolledHostState(stateDir);
  const engineDir = join(root, "engine");
  const brokerPayloadCapture = join(root, "broker-bootstrap.json");
  const bridgePayloadCapture = join(root, "bridge-bootstrap.json");
  const environmentId = randomUUID();
  const environmentPath = join(root, "engine-environment.json");
  writeFileSync(environmentPath, JSON.stringify({ environmentId, orchestrationProtocolVersion: 2 }));

  // Fake engine child serving readiness, token exchange and environment discovery on loopback.
  const scopeLog = join(root, "scopes");
  const fakeEngineCode = `import { readFileSync, writeFileSync } from "node:fs";
import { createHmac, randomBytes } from "node:crypto";
import { createServer } from "node:http";
const env = JSON.parse(readFileSync(3, "utf8"));
const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://127.0.0.1");
  if (req.method === "GET" && url.pathname === ${JSON.stringify(DESKTOP_READINESS_PROOF_PATH)}) {
    const ch = url.searchParams.get("challenge") ?? "";
    const proof = createHmac("sha256", env.desktopReadinessSecret).update("t3-desktop-readiness:" + ch).digest("hex");
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end(proof);
    return;
  }
  if (req.method === "POST" && url.pathname === "/oauth/token") {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const params = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
      if (params.get("subject_token") !== env.desktopBootstrapToken) {
        res.writeHead(401);
        res.end();
        return;
      }
      const requestedScope = params.get("scope") ?? "orchestration:read orchestration:operate";
      writeFileSync(${JSON.stringify(scopeLog)}, requestedScope);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        access_token: "eng_live_" + randomBytes(16).toString("hex"),
        token_type: "Bearer",
        issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
        expires_in: 3600,
        scope: requestedScope,
      }));
    });
    return;
  }
  if (req.method === "GET" && url.pathname === "/.well-known/t3/environment") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(readFileSync(${JSON.stringify(environmentPath)}));
    return;
  }
  res.writeHead(404);
  res.end();
});
server.listen(env.port, "127.0.0.1");
process.on("SIGTERM", () => server.close(() => process.exit(0)));
`;
  const { artifactSha256 } = writePinnedFakeEngineArtifact(engineDir, { entryCode: fakeEngineCode });

  // Fake separated worker script for --role broker and --role bridge.
  const workerPath = join(root, "fake-worker.mjs");
  writeFileSync(
    workerPath,
    `import { readFileSync, writeFileSync, chmodSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
const role = process.argv[process.argv.indexOf("--role") + 1];
const bootstrap = JSON.parse(readFileSync(0, "utf8"));
if (role === "broker") {
  writeFileSync(${JSON.stringify(brokerPayloadCapture)}, JSON.stringify(bootstrap));
  const ownerSock = join(bootstrap.stateDir, "owner.sock");
  const bridgeSock = join(bootstrap.stateDir, "bridge.sock");
  try { rmSync(ownerSock, { force: true }); } catch {}
  try { rmSync(bridgeSock, { force: true }); } catch {}
  ${fakeOwnerServer}
  srv.listen(ownerSock, () => {
    chmodSync(ownerSock, 0o600);
    process.stdout.write(JSON.stringify({ status: "running", role: "broker", pid: process.pid, ownerSocketPath: ownerSock, bridgeSocketPath: bridgeSock, brokerReady: true }) + "\\n");
  });
  process.on("SIGUSR2", () => process.stdout.write("stock-engine-identity-drift\\n"));
  process.on("SIGTERM", () => srv.close(() => process.exit(0)));
} else if (role === "bridge") {
  writeFileSync(${JSON.stringify(bridgePayloadCapture)}, JSON.stringify(bootstrap));
  process.stdout.write(JSON.stringify({ status: "running", role: "bridge", pid: process.pid, relayReady: true }) + "\\n");
  setInterval(() => {}, 10000);
  process.on("SIGTERM", () => process.exit(0));
}
`,
    "utf8",
  );

  // Plant a verified same-boot orphan child in `.managed-pids.json` (with exact bootId + startTime + commandHint)
  // to prove verified orphan cleanup works while unverified/recycled PIDs are never signaled!
  const orphan = spawn(process.execPath, ["-e", "setInterval(() => {}, 60000); // cs-test-orphan-marker"], {
    stdio: "ignore",
  });
  assert.ok(orphan.pid && orphan.pid > 1);
  t.after(() => {
    try {
      process.kill(orphan.pid!, "SIGKILL");
    } catch {
      // already dead
    }
  });
  const currentBootId = defaultReadBootId();
  const orphanIdentity = defaultReadProcessIdentity(orphan.pid);
  assert.ok(currentBootId && orphanIdentity);
  writeFileSync(
    join(stateDir, ".managed-pids.json"),
    JSON.stringify({
      version: 1,
      supervisorPid: 999999,
      instanceId: "dead-prev",
      bootId: currentBootId,
      children: [
        {
          role: "engine",
          pid: orphan.pid,
          startedAtMs: Date.now() - 10_000,
          bootId: currentBootId,
          processStartTime: orphanIdentity.startTime,
          commandHint: "cs-test-orphan-marker",
        },
      ],
    }),
    { mode: 0o600 },
  );
  // Seed prior runtime-version.json (0.2.0) to verify upgrade replacement preserves identity & policy!
  writeFileSync(
    join(stateDir, "runtime-version.json"),
    JSON.stringify({
      version: 1,
      appVersion: "0.2.0",
      engineSha256: "0".repeat(64),
      pinnedCommit: "0".repeat(40),
      updatedAt: "2026-12-01T00:00:00.000Z",
    }),
    { mode: 0o600 },
  );

  const supervisor = new EmbeddedHostSupervisor({
    stateDir,
    appVersion: "0.3.0",
    apiUrl: "https://api.commonswarm.com",
    engineDir,
    expectedEngineCommit: readEnginePin().pinnedCommit,
    workerEntryPath: workerPath,
    nodeExecPath: process.execPath,
    runAsNode: false,
    userHome: join(root, "fake-home"),
    env: { PATH: process.env.PATH },
    platform: process.platform,
    existsFn: (p) => (p.startsWith("/opt/commonswarm") ? false : existsSync(p)),
    readInstalledBrokerUidFn: () => null,
    startupTimeoutMs: 10_000,
  });

  const status = await supervisor.start();
  t.after(async () => {
    await supervisor.stop();
  });

  assert.equal(status.mode, "embedded");
  assert.equal(status.state, "running");
  assert.equal(status.engineBundled, true);
  assert.equal(status.bundledEngineSha256, artifactSha256);
  assert.equal(status.runningVersions?.app, "0.3.0");
  assert.equal(status.runningVersions?.cli, "0.1.0");
  assert.equal(status.runningVersions?.engineArtifactHash, artifactSha256);
  assert.equal(status.runningVersions?.overlayDigest, "");
  assert.equal(status.versionSkew, "incompatible", "this test engine has no overlay receipt");
  assert.equal(status.deviceId, seeded.deviceId);
  assert.equal(status.engineReady, true);
  assert.equal(status.brokerReady, true);
  assert.equal(status.relayReady, true);
  assert.equal(status.upgradeApplied, true);
  // The legacy relay URL is repaired for the run and never written back by the supervisor.
  assert.equal(JSON.parse(readFileSync(resolveHostStatePaths(stateDir).enrollmentPath, "utf8")).relay_url, "wss://relay.commonswarm.com/relay/v1");
  assert.equal(JSON.parse(readFileSync(brokerPayloadCapture, "utf8")).relayUrl, "wss://api.commonswarm.com/relay/v1");

  // Orphan process was cleaned up (allow Node libuv SIGCHLD reap on Linux before kill(pid, 0))!
  if (orphan.exitCode === null && orphan.signalCode === null) {
    await new Promise<void>((resolveExit) => {
      const timer = setTimeout(resolveExit, 1_000);
      orphan.once("exit", () => {
        clearTimeout(timer);
        resolveExit();
      });
    });
  }
  let orphanAlive = true;
  try {
    process.kill(orphan.pid, 0);
  } catch {
    orphanAlive = false;
  }
  assert.equal(orphanAlive, false);

  // Upgrade preserved existing identity & policy!
  const policyAfter = JSON.parse(readFileSync(seeded.policyPath, "utf8")) as Record<string, unknown>;
  assert.equal(policyAfter.preserve_marker, "keep-me");
  const versionAfter = JSON.parse(readFileSync(join(stateDir, "runtime-version.json"), "utf8")) as Record<string, unknown>;
  assert.equal(versionAfter.appVersion, "0.3.0");
  assert.equal(versionAfter.engineSha256, artifactSha256);

  // Broker and Bridge separation: Bridge receives ZERO engineToken, ownerAuthToken, or stateDir!
  const brokerBoot = JSON.parse(readFileSync(brokerPayloadCapture, "utf8")) as Record<string, unknown>;
  const bridgeBoot = JSON.parse(readFileSync(bridgePayloadCapture, "utf8")) as Record<string, unknown>;
  assert.deepEqual(brokerBoot.build, { app: "0.3.0", artifactSha256, pinnedCommit: readEnginePin().pinnedCommit });
  assert.equal(bridgeBoot.build, undefined);
  assert.equal(typeof brokerBoot.engineToken, "string");
  assert.equal(supervisor.getStockEngineLease()?.engineEnvironmentId, environmentId);
  assert.deepEqual(readFileSync(scopeLog, "utf8").split(" "), [
    "orchestration:read", "orchestration:operate", "source-control:write", "filesystem:read",
    "terminal:read", "terminal:operate", "preview:operate",
  ]);
  assert.equal((brokerBoot.stockEngine as { engineEnvironmentId: string }).engineEnvironmentId, environmentId);
  assert.equal(typeof brokerBoot.ownerAuthToken, "string");
  assert.equal(typeof brokerBoot.bridgeAuthToken, "string");
  assert.equal(bridgeBoot.bridgeAuthToken, brokerBoot.bridgeAuthToken);
  const wakeDir = String(bridgeBoot.wakeStateDir);
  const seatsPath = String(bridgeBoot.wakeSeatsFile);
  assert.ok(!wakeDir.startsWith(String(brokerBoot.stateDir) + "/"));
  assert.equal(statSync(wakeDir).mode & 0o777, 0o700);
  assert.equal(statSync(seatsPath).mode & 0o777, 0o600);
  assert.deepEqual(JSON.parse(readFileSync(seatsPath, "utf8")), { version: 1, seats: [] });
  assert.equal("engineToken" in bridgeBoot, false);
  assert.equal("ownerAuthToken" in bridgeBoot, false);
  assert.equal("stateDir" in bridgeBoot, false);
  assert.equal("engineHome" in bridgeBoot, false);
  assert.equal("stockEngine" in bridgeBoot, false);

  // Status snapshot contains zero secrets!
  const statusJson = JSON.stringify(status);
  assert.equal(statusJson.includes(String(brokerBoot.engineToken)), false);
  assert.equal(statusJson.includes(String(brokerBoot.ownerAuthToken)), false);
  assert.equal(statusJson.includes(String(brokerBoot.bridgeAuthToken)), false);

  const managed = JSON.parse(readFileSync(join(stateDir, ".managed-pids.json"), "utf8")) as {
    children: { role: string; pid: number }[];
  };
  const broker = managed.children.find(child => child.role === "broker");
  assert(broker);

  // Same-version concurrent second supervisor fails closed with host_lock_held!
  const contending = new EmbeddedHostSupervisor({
    stateDir,
    appVersion: "0.3.0",
    apiUrl: "https://api.commonswarm.com",
    engineDir,
    expectedEngineCommit: readEnginePin().pinnedCommit,
    workerEntryPath: workerPath,
    nodeExecPath: process.execPath,
    runAsNode: false,
    userHome: join(root, "fake-home"),
    env: { PATH: process.env.PATH },
    platform: process.platform,
    existsFn: (p) => (p.startsWith("/opt/commonswarm") ? false : existsSync(p)),
    readInstalledBrokerUidFn: () => null,
    allowReplaceOlderVersion: false,
    isPidAliveFn: () => true,
  });
  // Write a simulated live other-PID lock to test active-lock contention (same PID is ignored by lockAlive).
  const activeLockPath = join(stateDir, ".supervisor.lock");
  const prevLock = JSON.parse(readFileSync(activeLockPath, "utf8")) as Record<string, unknown>;
  writeFileSync(activeLockPath, JSON.stringify({ ...prevLock, pid: process.pid + 9999 }), { mode: 0o600 });
  const contendedStatus = await contending.start();
  assert.equal(contendedStatus.state, "error");
  assert.equal(contendedStatus.errorCode, "host_lock_held");
  // Restore original lock so stop() releases it cleanly.
  writeFileSync(activeLockPath, JSON.stringify(prevLock), { mode: 0o600 });

  // A broker identity report invalidates Desktop's copy before another view can use it.
  const oldLease = supervisor.getStockEngineLease();
  assert(oldLease);
  const invalidated = once(stockEngineLeaseSignal(oldLease), "abort", { signal: AbortSignal.timeout(2_000) });
  process.kill(broker.pid, "SIGUSR2");
  await invalidated;
  assert.equal(supervisor.getStockEngineLease(), null);
  const freshEnvironmentId = randomUUID();
  writeFileSync(environmentPath, JSON.stringify({ environmentId: freshEnvironmentId, orchestrationProtocolVersion: 2 }));
  assert.equal((await supervisor.restart()).state, "running");
  const freshLease = supervisor.getStockEngineLease();
  assert.equal(freshLease?.engineEnvironmentId, freshEnvironmentId);
  assert.notEqual(freshLease?.generation, oldLease.generation);

  // Clean stop terminates children and removes lock + managed-pids.
  const stopped = await supervisor.stop();
  assert.equal(stopped.state, "stopped");
  assert.equal(stopped.runningVersions, null, "a stopped host reports no running versions");
  assert.equal(stopped.versionSkew, null);
  assert.equal(supervisor.getOwnerAuthToken(), null);
  assert.equal(existsSync(activeLockPath), false);
  assert.equal(existsSync(join(stateDir, ".managed-pids.json")), false);

  writeFileSync(environmentPath, JSON.stringify({ environmentId: "not-a-uuid", orchestrationProtocolVersion: 2 }));
  const invalidEnvironment = await supervisor.start();
  assert.equal(invalidEnvironment.state, "error");
  assert.match(invalidEnvironment.errorMessage ?? "", /environment identity is unavailable/);
  assert.equal(supervisor.getStockEngineLease(), null);

  // An already-enrolled host whose policy.json is missing must fail closed on restart
  // (never silently recreate defaults or escalate to auto).
  rmSync(seeded.policyPath);
  const missingPolicy = await supervisor.start();
  assert.equal(missingPolicy.state, "error");
  assert.equal(missingPolicy.errorCode, "missing_policy");
  assert.equal(existsSync(seeded.policyPath), false);
});

test("the embedded broker worker refuses malformed engine identity in its bootstrap lease", (t) => {
  const stateDir = makePrivateTempDir("cs-bad-lease-");
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));
  const worker = spawnSync(process.execPath, [
    "--import", "tsx", resolve(import.meta.dirname, "../../src/host/cli/embedded-worker-entry.ts"), "--role", "broker",
  ], {
    input: JSON.stringify({
      role: "broker", stateDir, engineUrl: "http://127.0.0.1:25987",
      stockEngine: { port: 25987, readinessSecret: "a".repeat(64), expiresAt: Date.now() + 60_000, engineEnvironmentId: "not-a-uuid" },
    }) + "\n",
    encoding: "utf8",
    timeout: 5_000,
  });
  assert.equal(worker.status, 1);
  assert.match(worker.stderr, /Invalid embedded stock engine lease/);
});

test("DesktopHost HOST_GET_STATUS enforces sender trust and exposes zero secrets or signing access to renderer", async (t) => {
  const root = makePrivateTempDir("cs-desk-ipc-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/`, top: null as unknown };
  mainFrame.top = mainFrame;

  const fakeSupervisor = {
    getStatus: () => ({
      mode: "embedded" as const,
      state: "needs_setup" as const,
      engineBundled: true,
      bundledEngineSha256: "a".repeat(64),
      appVersion: "0.3.0",
      deviceId: null,
      deviceGeneration: null,
      ownerUserId: null,
      engineReady: false,
      brokerReady: false,
      relayReady: false,
      upgradeApplied: false,
      errorCode: null,
      errorMessage: null,
    }),
    getVerifiedOwnerSocketPath: () => null,
    getOwnerAuthToken: () => "super-secret-owner-token-must-never-leak",
  } as unknown as EmbeddedHostSupervisor;

  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (s: string) => Buffer.from(s, "utf8"),
      decryptString: (b: Buffer) => b.toString("utf8"),
    },
    dataDir: join(root, "desktop-data"),
    platform: "darwin",
    getMainFrame: () => mainFrame as never,
    openExternal: () => undefined,
    embeddedHost: fakeSupervisor,
  });

  // Untrusted origin is rejected.
  const evilRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_GET_STATUS,
    { senderFrame: { url: "https://evil.example/", top: mainFrame } } as never,
    undefined,
  );
  assert.equal(evilRes.ok, false);

  // Trusted top-level app:// frame receives sanitized status with zero secrets.
  const okRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_GET_STATUS,
    { senderFrame: mainFrame } as never,
    undefined,
  );
  assert.equal(okRes.ok, true);
  assert.equal(JSON.stringify(okRes).includes("super-secret-owner-token"), false);
  if (okRes.ok) {
    const data = okRes.data as Record<string, unknown>;
    assert.equal(data.mode, "embedded");
    assert.equal(data.state, "needs_setup");
    assert.equal(data.engineBundled, true);
  }
});

test("stageBundledEngineArtifact and after-pack audit extraResources/engine alongside ASAR and reject tampering, pin drift, maps, and unmanifested files", async (t) => {
  const root = makePrivateTempDir("cs-desk-stage-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const srcEngine = join(root, "src-engine");
  writePinnedFakeEngineArtifact(srcEngine, { includeSourceMap: true });

  const appOutDir = join(root, "app-out");
  const stagedEngine = join(appOutDir, "CommonSwarm.app", "Contents", "Resources", "engine");

  const staged = await stageBundledEngineArtifact({
    engineDir: srcEngine,
    targetDir: stagedEngine,
  });
  assert.equal(staged.strippedSourceMaps, 1);
  assert.equal(staged.shippedFileCount, 1);
  assert.equal(existsSync(join(stagedEngine, "bundle", "bin.mjs.map")), false);

  // Clean extraResources/engine passes afterPack audit!
  const cleanAudit = await auditPackedDesktopBundle(appOutDir);
  assert.equal(cleanAudit.ok, true);
  assert.equal(cleanAudit.engineDirsAudited, 1);

  // Default afterPack hook copies CS_DESKTOP_STAGED_ENGINE_DIR verbatim into macOS Contents/Resources/engine and audits it.
  const hookAppOutDir = join(root, "hook-app-out");
  mkdirSync(join(hookAppOutDir, "CommonSwarm.app", "Contents", "Resources"), { recursive: true });
  const prevEnv = process.env.CS_DESKTOP_STAGED_ENGINE_DIR;
  process.env.CS_DESKTOP_STAGED_ENGINE_DIR = stagedEngine;
  try {
    await afterPack({ appOutDir: hookAppOutDir });
    assert.equal(
      existsSync(join(hookAppOutDir, "CommonSwarm.app", "Contents", "Resources", "engine", "bundle", "bin.mjs")),
      true,
    );
  } finally {
    if (prevEnv === undefined) {
      delete process.env.CS_DESKTOP_STAGED_ENGINE_DIR;
    } else {
      process.env.CS_DESKTOP_STAGED_ENGINE_DIR = prevEnv;
    }
  }

  // Tampering with bundle/bin.mjs inside extraResources/engine fails afterPack audit!
  writeFileSync(join(stagedEngine, "bundle", "bin.mjs"), "console.log('tampered');\n", "utf8");
  await assert.rejects(() => auditPackedDesktopBundle(appOutDir), /engine_digest_mismatch/);

  // Re-stage clean, then inject an unmanifested file inside extraResources/engine -> fails!
  await stageBundledEngineArtifact({ engineDir: srcEngine, targetDir: stagedEngine });
  writeFileSync(join(stagedEngine, "bundle", "extra.js"), "console.log('smuggled');\n", "utf8");
  await assert.rejects(() => auditPackedDesktopBundle(appOutDir), /engine_unmanifested_file/);

  // Re-stage clean, then inject a service_role JWT inside extraResources/engine -> fails!
  await stageBundledEngineArtifact({ engineDir: srcEngine, targetDir: stagedEngine });
  const fakeServiceJwt =
    "eyJhbGciOiJIUzI1NiJ9." +
    Buffer.from(JSON.stringify({ role: "service_role" })).toString("base64url") +
    ".signature";
  writeFileSync(join(stagedEngine, "bundle", "bin.mjs"), `const x = "${fakeServiceJwt}";\n`, "utf8");
  await assert.rejects(() => auditPackedDesktopBundle(appOutDir), /service_role_jwt/);

  // Staging refuses non-pinned commit!
  const wrongCommitEngine = join(root, "wrong-commit");
  writePinnedFakeEngineArtifact(wrongCommitEngine, {
    pinnedCommit: "1111111111111111111111111111111111111111",
  });
  await assert.rejects(
    () => stageBundledEngineArtifact({ engineDir: wrongCommitEngine, targetDir: join(root, "out-bad") }),
    /does not match pinned commit/,
  );

  // Staging refuses symlinked file inside engine artifact!
  const symlinkEngine = join(root, "symlink-engine");
  writePinnedFakeEngineArtifact(symlinkEngine);
  const outsideFile = join(root, "outside.mjs");
  writeFileSync(outsideFile, "process.exit(0);\n", "utf8");
  rmSync(join(symlinkEngine, "bundle", "bin.mjs"));
  symlinkSync(outsideFile, join(symlinkEngine, "bundle", "bin.mjs"));
  await assert.rejects(
    () => stageBundledEngineArtifact({ engineDir: symlinkEngine, targetDir: join(root, "out-sym") }),
    /regular non-symlink file/,
  );
});

test("orphan cleanup never signals unverifiable, post-reboot, or recycled PIDs before SIGTERM or SIGKILL", async (t) => {
  const root = makePrivateTempDir("cs-desk-pid-reuse-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  // 1. Direct unit check of verifyPersistedProcessMatches.
  const baseTarget = {
    pid: 42424,
    bootId: "darwin:1700000000",
    processStartTime: "Thu Dec  4 10:00:00 2026",
    commandHint: "--role broker",
  };
  assert.equal(
    verifyPersistedProcessMatches(baseTarget, "darwin:1700000000", () => ({
      pid: 42424,
      startTime: "Thu Dec  4 10:00:00 2026",
      command: "/Applications/CommonSwarm.app/Contents/MacOS/CommonSwarm worker.js --role broker",
    })),
    true,
  );
  // Post-reboot mismatch -> false!
  assert.equal(
    verifyPersistedProcessMatches(baseTarget, "darwin:1700099999", () => ({
      pid: 42424,
      startTime: "Thu Dec  4 10:00:00 2026",
      command: "worker.js --role broker",
    })),
    false,
  );
  // PID reuse with different startTime -> false!
  assert.equal(
    verifyPersistedProcessMatches(baseTarget, "darwin:1700000000", () => ({
      pid: 42424,
      startTime: "Thu Dec  4 10:05:00 2026",
      command: "worker.js --role broker",
    })),
    false,
  );
  // PID reuse with unrelated command -> false!
  assert.equal(
    verifyPersistedProcessMatches(baseTarget, "darwin:1700000000", () => ({
      pid: 42424,
      startTime: "Thu Dec  4 10:00:00 2026",
      command: "/usr/bin/ssh-agent -l",
    })),
    false,
  );
  // Unverifiable (missing startTime / missing bootId / unreadable ps) -> false!
  assert.equal(verifyPersistedProcessMatches({ pid: 42424 }, "darwin:1700000000", () => null), false);
  assert.equal(verifyPersistedProcessMatches(baseTarget, null, () => null), false);

  // 2. End-to-end supervisor startup: plant 4 stale records in .managed-pids.json:
  //    - pid 50001: different bootId (post-reboot) -> must NEVER be signaled
  //    - pid 50002: missing processStartTime/commandHint -> must NEVER be signaled
  //    - pid 50003: recycled PID with unrelated command -> must NEVER be signaled
  //    - pid 50004: matches before SIGTERM, then recycled to unrelated process before SIGKILL -> ONLY SIGTERM, NEVER SIGKILL!
  const stateDir = join(root, "host-state");
  seedEnrolledHostState(stateDir);
  const engineDir = join(root, "engine");
  writePinnedFakeEngineArtifact(engineDir);
  writeFileSync(
    join(stateDir, ".managed-pids.json"),
    JSON.stringify({
      version: 1,
      supervisorPid: 999999,
      instanceId: "old",
      bootId: "darwin:1700000000",
      children: [
        {
          role: "engine",
          pid: 50001,
          startedAtMs: 1,
          bootId: "darwin:1699999999",
          processStartTime: "Thu Dec  4 09:00:00 2026",
          commandHint: "bin.mjs",
        },
        {
          role: "broker",
          pid: 50002,
          startedAtMs: 1,
        },
        {
          role: "bridge",
          pid: 50003,
          startedAtMs: 1,
          bootId: "darwin:1700000000",
          processStartTime: "Thu Dec  4 09:00:00 2026",
          commandHint: "--role bridge",
        },
        {
          role: "broker",
          pid: 50004,
          startedAtMs: 1,
          bootId: "darwin:1700000000",
          processStartTime: "Thu Dec  4 09:00:00 2026",
          commandHint: "--role broker",
        },
      ],
    }),
    { mode: 0o600 },
  );

  const signalsSent: Array<{ pid: number; signal: NodeJS.Signals }> = [];
  let pid50004Termed = false;
  const supervisor = new EmbeddedHostSupervisor({
    stateDir,
    appVersion: "0.3.0",
    apiUrl: "https://api.commonswarm.com",
    engineDir,
    expectedEngineCommit: readEnginePin().pinnedCommit,
    workerEntryPath: join(root, "missing-worker.mjs"),
    nodeExecPath: process.execPath,
    runAsNode: false,
    userHome: join(root, "fake-home"),
    env: { PATH: process.env.PATH },
    platform: "darwin",
    existsFn: (p) => (p.startsWith("/opt/commonswarm") ? false : existsSync(p)),
    readInstalledBrokerUidFn: () => null,
    shutdownGraceMs: 100,
    startupTimeoutMs: 500,
    readBootIdFn: () => "darwin:1700000000",
    readProcessIdentityFn: (pid) => {
      if (pid === 50001) return { pid, startTime: "Thu Dec  4 09:00:00 2026", command: "bin.mjs" };
      if (pid === 50002) return { pid, startTime: "Thu Dec  4 09:00:00 2026", command: "/Applications/Notes.app" };
      if (pid === 50003) return { pid, startTime: "Thu Dec  4 09:10:00 2026", command: "/usr/bin/unrelated" };
      if (pid === 50004) {
        return pid50004Termed
          ? { pid, startTime: "Thu Dec  4 10:42:00 2026", command: "/Applications/Safari.app" }
          : { pid, startTime: "Thu Dec  4 09:00:00 2026", command: "worker.js --role broker" };
      }
      return null;
    },
    killPidFn: (pid, signal) => {
      signalsSent.push({ pid, signal });
      if (pid === 50004 && signal === "SIGTERM") {
        pid50004Termed = true;
      }
    },
  });

  // Startup will acquire the lock, run cleanupOrphanedPids, then fail later because fake engine exits 0.
  await supervisor.start();
  await supervisor.stop();

  assert.deepEqual(signalsSent, [{ pid: 50004, signal: "SIGTERM" }]);
});

/* ------------------------------------------------------------------ */
/* Start fence: a start is bound to the context that asked for it       */
/* ------------------------------------------------------------------ */

/**
 * A real supervisor over real child processes: a fake engine that answers readiness, and fake
 * broker and bridge workers. The broker reports ready only once `brokerGate` exists, so a test
 * can hold a start inside its wait for broker readiness.
 */
/**
 * `attachRoot`: build the supervisor over a rig another process made, as an app that was just
 * launched would find it. Nothing is seeded, so nothing is confirmed in this process.
 */
function makeFencedStartRig(t: { after(fn: () => unknown): void }, ownerUserId: string, attachRoot?: string) {
  const root = attachRoot ?? makePrivateTempDir("cs-desk-fence-");
  const stateDir = join(root, "host-state");
  const seeded = attachRoot
    ? { deviceId: readHostIdentityFile(resolveHostStatePaths(stateDir))!.deviceId }
    : seedEnrolledHostState(stateDir, ownerUserId);
  const engineDir = join(root, "engine");
  const brokerGate = join(root, "broker-gate");
  const failBridge = join(root, "fail-bridge");
  const brokerBootPath = join(root, "broker-boot.json");
  const environmentPath = join(root, "engine-environment.json");
  if (!attachRoot) writeFileSync(environmentPath, JSON.stringify({ environmentId: randomUUID(), orchestrationProtocolVersion: 2 }));
  const fakeEngineCode = `import { readFileSync } from "node:fs";
import { createHmac, randomBytes } from "node:crypto";
import { createServer } from "node:http";
const env = JSON.parse(readFileSync(3, "utf8"));
const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://127.0.0.1");
  if (req.method === "GET" && url.pathname === ${JSON.stringify(DESKTOP_READINESS_PROOF_PATH)}) {
    const ch = url.searchParams.get("challenge") ?? "";
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end(createHmac("sha256", env.desktopReadinessSecret).update("t3-desktop-readiness:" + ch).digest("hex"));
    return;
  }
  if (req.method === "POST" && url.pathname === "/oauth/token") {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const params = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        access_token: "eng_live_" + randomBytes(16).toString("hex"),
        token_type: "Bearer",
        issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
        expires_in: 3600,
        scope: params.get("scope") ?? "orchestration:read orchestration:operate",
      }));
    });
    return;
  }
  if (req.method === "GET" && url.pathname === "/.well-known/t3/environment") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(readFileSync(${JSON.stringify(environmentPath)}));
    return;
  }
  res.writeHead(404);
  res.end();
});
server.listen(env.port, "127.0.0.1");
process.on("SIGTERM", () => server.close(() => process.exit(0)));
`;
  if (!attachRoot) writePinnedFakeEngineArtifact(engineDir, { entryCode: fakeEngineCode });
  const workerPath = join(root, "fake-worker.mjs");
  if (!attachRoot) writeFileSync(
    workerPath,
    `import { existsSync, readFileSync, chmodSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
const role = process.argv[process.argv.indexOf("--role") + 1];
const bootstrap = JSON.parse(readFileSync(0, "utf8"));
process.on("SIGTERM", () => process.exit(0));
if (role === "broker") {
  writeFileSync(${JSON.stringify(brokerBootPath)}, JSON.stringify({ relayUrl: bootstrap.relayUrl ?? null }));
  const ownerSock = join(bootstrap.stateDir, "owner.sock");
  const bridgeSock = join(bootstrap.stateDir, "bridge.sock");
  try { rmSync(ownerSock, { force: true }); } catch {}
  ${fakeOwnerServer}
  const announce = () => {
    if (!existsSync(${JSON.stringify(brokerGate)})) { setTimeout(announce, 10); return; }
    srv.listen(ownerSock, () => {
      chmodSync(ownerSock, 0o600);
      process.stdout.write(JSON.stringify({ status: "running", role: "broker", pid: process.pid, ownerSocketPath: ownerSock, bridgeSocketPath: bridgeSock, brokerReady: true }) + "\\n");
    });
  };
  announce();
} else {
  const fail = ${JSON.stringify(failBridge)};
  if (existsSync(fail)) {
    if (readFileSync(fail, "utf8") === "once") rmSync(fail);
    process.stderr.write("private child diagnostic: " + bootstrap.bridgeSocketPath);
    process.exit(1);
  }
  process.stdout.write(JSON.stringify({ status: "running", role: "bridge", pid: process.pid, relayReady: true }) + "\\n");
  setInterval(() => {}, 10000);
}
`,
    "utf8",
  );
  /** Every process the supervisor spawned, in order, by role. */
  const spawned: { role: "engine" | "broker" | "bridge"; pid: number; child: ReturnType<typeof spawn> }[] = [];
  const spawnFn = ((command: string, args: readonly string[], options: object) => {
    const child = spawn(command, args as string[], options as never);
    const roleAt = args.indexOf("--role");
    const role = roleAt >= 0 ? (args[roleAt + 1] as "broker" | "bridge") : "engine";
    spawned.push({ role, pid: child.pid ?? -1, child });
    return child;
  }) as typeof spawn;
  const states: string[] = [];
  const supervisor = new EmbeddedHostSupervisor({
    stateDir,
    appVersion: "0.3.0",
    apiUrl: "https://api.commonswarm.com",
    engineDir,
    expectedEngineCommit: readEnginePin().pinnedCommit,
    workerEntryPath: workerPath,
    nodeExecPath: process.execPath,
    runAsNode: false,
    userHome: join(root, "fake-home"),
    env: { PATH: process.env.PATH },
    platform: process.platform,
    existsFn: (p) => (p.startsWith("/opt/commonswarm") ? false : existsSync(p)),
    readInstalledBrokerUidFn: () => null,
    startupTimeoutMs: 15_000,
    spawnFn,
    onStatusChanged: (status) => states.push(status.state),
  });
  // One hook, in this order: let a held broker finish, stop every child, then remove the files.
  t.after(async () => {
    try {
      writeFileSync(brokerGate, "open");
      await supervisor.stop();
    } finally {
      if (!attachRoot) rmSync(root, { recursive: true, force: true });
    }
  });
  const alive = (pid: number) => {
    try {
      process.kill(pid, 0);
      return true;
    } catch {
      return false;
    }
  };
  const until = async (what: string, check: () => boolean) => {
    const deadline = Date.now() + 15_000;
    while (!check()) {
      if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
      await new Promise((resolveWait) => setTimeout(resolveWait, 10));
    }
  };
  const identity = readHostIdentityFile(resolveHostStatePaths(stateDir))!;
  /** The owner socket answer a broker started from this state directory would give. */
  const getBrokerStatus = async () => ({
    device_id: identity.deviceId,
    device_generation: identity.deviceGeneration,
    owner_user_id: ownerUserId,
    identity_pubkey_ed25519: identity.identityPubEd25519,
    policy: createDefaultHostPolicy(),
  }) as never;
  return {
    root, stateDir, seeded, supervisor, spawned, states, alive, until, getBrokerStatus, brokerBootPath, failBridge,
    openBrokerGate: () => writeFileSync(brokerGate, "open"),
  };
}

const FENCE_OWNER = "11111111-1111-4111-8111-111111111111";

test("a bridge that exits during startup retries once without restarting the broker or engine", async (t) => {
  const rig = makeFencedStartRig(t, FENCE_OWNER);
  writeFileSync(rig.failBridge, "once");
  rig.openBrokerGate();
  const result = await rig.supervisor.start();
  assert.equal(result.state, "running");
  assert.equal(result.relayReady, true);
  assert.deepEqual(rig.spawned.map(p => p.role), ["engine", "broker", "bridge", "bridge"]);
  assert.equal(rig.alive(rig.spawned[2]!.pid), false);
  assert.equal(rig.alive(rig.spawned[3]!.pid), true);
});

test("repeated bridge startup failure is bounded, actionable and never exposes worker stderr", async (t) => {
  const rig = makeFencedStartRig(t, FENCE_OWNER);
  writeFileSync(rig.failBridge, "always");
  rig.openBrokerGate();
  const result = await rig.supervisor.start();
  assert.equal(result.state, "error");
  assert.equal(result.errorCode, "embedded_bridge_start_failed");
  assert.doesNotMatch(result.errorMessage ?? "", /private child diagnostic|bridge\.sock|\/tmp\//);
  assert.deepEqual(rig.spawned.map(p => p.role), ["engine", "broker", "bridge", "bridge"]);
  assert.ok(rig.spawned.every(p => !rig.alive(p.pid)));
  assert.equal(rig.supervisor.getVerifiedOwnerSocketPath(), null);
});

test("a stale account during bridge startup prevents a retry and releases the host", async (t) => {
  const rig = makeFencedStartRig(t, FENCE_OWNER);
  writeFileSync(rig.failBridge, "once");
  rig.openBrokerGate();
  const result = await rig.supervisor.start({ isCurrent: () => existsSync(rig.failBridge) });
  assert.equal(result.startFenced, true);
  assert.deepEqual(rig.spawned.map(p => p.role), ["engine", "broker", "bridge"]);
  assert.ok(rig.spawned.every(p => !rig.alive(p.pid)));
});

test("a bridge retry cannot outlive cloud clearance for its host identity", async (t) => {
  const rig = makeFencedStartRig(t, FENCE_OWNER);
  writeFileSync(rig.failBridge, "once");
  rig.openBrokerGate();
  const starting = rig.supervisor.start();
  await rig.until("first bridge exit", () => rig.spawned.some(p => p.role === "bridge" && p.child.exitCode === 1));
  const confirmed = getColdStartClearance(rig.stateDir, "https://api.commonswarm.com");
  assert.ok(confirmed);
  dropColdStartClearance(rig.stateDir, confirmed);
  const result = await starting;
  assert.equal(result.errorCode, "revocation_unconfirmed");
  assert.deepEqual(rig.spawned.map(p => p.role), ["engine", "broker", "bridge"]);
  assert.ok(rig.spawned.every(p => !rig.alive(p.pid)));
});

test("a bridge retry respects an owner stop recorded during backoff", async (t) => {
  const rig = makeFencedStartRig(t, FENCE_OWNER);
  writeFileSync(rig.failBridge, "once");
  rig.openBrokerGate();
  const starting = rig.supervisor.start();
  await rig.until("first bridge exit", () => rig.spawned.some(p => p.role === "bridge" && p.child.exitCode === 1));
  writeHostingChoice(rig.stateDir, {
    choice: "stopped_by_owner", ownerUserId: FENCE_OWNER, deviceId: rig.seeded.deviceId, nowMs: Date.now(),
  });
  assert.equal((await starting).startFenced, true);
  assert.deepEqual(rig.spawned.map(p => p.role), ["engine", "broker", "bridge"]);
  assert.ok(rig.spawned.every(p => !rig.alive(p.pid)));
});

function fencedAutoEnrollOptions(
  rig: ReturnType<typeof makeFencedStartRig>,
  isCurrent: () => boolean,
  host: RunAutoEnrollOptions["host"] = rig.supervisor,
): RunAutoEnrollOptions {
  return {
    stateDir: rig.stateDir,
    mode: "embedded",
    appVersion: "0.3.0",
    apiUrl: "https://api.commonswarm.com",
    userId: FENCE_OWNER,
    isCurrent,
    hasAuthority: () => false,
    transport: {
      command: async () => {
        throw new Error("a returning host sends nothing to the cloud");
      },
      read: async () => {
        throw new Error("a host the cloud confirmed in this process is not asked about again");
      },
    },
    host,
    getBrokerStatus: rig.getBrokerStatus,
    resolveLabel: () => "This Mac",
  };
}

test("an account switch while host.start() is queued spawns no broker or bridge and reports nothing started", async (t) => {
  const rig = makeFencedStartRig(t, FENCE_OWNER);

  // 1. Queued behind a stop, on an idle supervisor: the fenced start changes nothing at all.
  let current = true;
  const stopFirst = rig.supervisor.stop();
  const queued = rig.supervisor.start({ isCurrent: () => current });
  current = false;
  await stopFirst;
  const fenced = await queued;
  assert.equal(fenced.startFenced, true);
  assert.equal(fenced.startedRunGeneration, undefined);
  assert.deepEqual(rig.spawned, [], "no engine, broker or bridge was spawned");
  assert.equal(rig.states.includes("starting"), false, "the fenced start never entered starting");
  assert.equal(rig.supervisor.getVerifiedOwnerSocketPath(), null);

  // 2. Queued behind another operation's start, through unattended enrollment. That other start
  //    is valid and is held inside its wait for broker readiness.
  const other = rig.supervisor.start();
  await rig.until("the other operation's broker", () => rig.spawned.some((p) => p.role === "broker"));
  let accountCurrent = true;
  let startRequested = false;
  const port: RunAutoEnrollOptions["host"] = {
    start: (options) => {
      startRequested = true;
      return rig.supervisor.start(options);
    },
    stop: () => rig.supervisor.stop(),
    stopRun: (generation) => rig.supervisor.stopRun(generation),
    getVerifiedOwnerSocketPath: () => rig.supervisor.getVerifiedOwnerSocketPath(),
  };
  const enrolling = runAutoEnroll(fencedAutoEnrollOptions(rig, () => accountCurrent, port));
  await rig.until("the queued start", () => startRequested);
  // The account is switched while that start is still queued.
  accountCurrent = false;
  rig.openBrokerGate();
  const otherStatus = await other;
  assert.equal(otherStatus.state, "running");
  assert.equal(typeof otherStatus.startedRunGeneration, "number");
  assert.deepEqual(await enrolling, { kind: "skipped", reason: "stale_context" }, "startAndVerify reported fenced");
  assert.deepEqual(rig.spawned.map((p) => p.role), ["engine", "broker", "bridge"], "only the other operation spawned anything");
  assert.equal(rig.supervisor.getStatus().state, "running", "the other operation's run is untouched");
  for (const child of rig.spawned) assert.equal(rig.alive(child.pid), true, `${child.role} of the valid run is alive`);
});

test("an account switch while host.start() awaits readiness tears down only that start's workers and publishes nothing", async (t) => {
  const rig = makeFencedStartRig(t, FENCE_OWNER);
  let accountCurrent = true;
  const enrolling = runAutoEnroll(fencedAutoEnrollOptions(rig, () => accountCurrent));
  await rig.until("the stale start's broker", () => rig.spawned.some((p) => p.role === "broker"));
  const staleWorkers = [...rig.spawned];
  assert.deepEqual(staleWorkers.map((p) => p.role), ["engine", "broker"]);
  for (const child of staleWorkers) assert.equal(rig.alive(child.pid), true);
  assert.equal(rig.supervisor.getVerifiedOwnerSocketPath(), null, "nothing is published while readiness is awaited");

  // A newer, valid start is queued behind the stale one. Then the account is switched, and
  // only after that does the broker of the stale start report ready.
  const newer = rig.supervisor.start();
  accountCurrent = false;
  rig.openBrokerGate();

  assert.deepEqual(await enrolling, { kind: "skipped", reason: "stale_context" }, "startAndVerify reported fenced");
  await rig.until("the stale workers to exit", () => staleWorkers.every((p) => !rig.alive(p.pid)));
  const newerStatus = await newer;
  assert.equal(newerStatus.state, "running");
  assert.equal(newerStatus.startFenced, undefined);
  const newerWorkers = rig.spawned.slice(staleWorkers.length);
  assert.deepEqual(newerWorkers.map((p) => p.role), ["engine", "broker", "bridge"], "the stale start never spawned a bridge");
  for (const child of newerWorkers) assert.equal(rig.alive(child.pid), true, `${child.role} of the newer run is untouched`);
  assert.equal(rig.supervisor.getStatus().state, "running");

  // The stale start published no running state: the first running event belongs to the newer run.
  const firstRunning = rig.states.indexOf("running");
  assert.equal(rig.states.slice(0, firstRunning).includes("stopped"), true, "the stale start ended stopped, never running");
  assert.equal(rig.states.filter((s) => s === "running").length, 1);
  assert.equal(rig.states.includes("error"), false, "a fenced start is not an error");

  // A stop aimed at the stale start's run never reaches the newer run.
  const newerGeneration = newerStatus.startedRunGeneration!;
  await rig.supervisor.stopRun(newerGeneration - 1);
  assert.equal(rig.supervisor.getStatus().state, "running");
  for (const child of newerWorkers) assert.equal(rig.alive(child.pid), true);
  await rig.supervisor.stopRun(newerGeneration);
  assert.equal(rig.supervisor.getStatus().state, "stopped");
});

/* ------------------------------------------------------------------ */
/* The supervisor never writes the enrollment                           */
/* ------------------------------------------------------------------ */

const CLI_COMMANDS_MODULE = pathToFileURL(join(import.meta.dirname, "..", "..", "src", "host", "cli", "commands.ts")).href;

/** `cswarm host rotate-keys` in another process, start to commit, under the enrollment lock. */
function rotateKeysInAnotherProcess(stateDir: string) {
  const script = `
    const { rotateHostKeys } = await import(${JSON.stringify(CLI_COMMANDS_MODULE)});
    const client = {
      target: { url: "https://api.commonswarm.com" },
      enrollHostDevice: async (input) => ({
        created: false,
        rotated: true,
        device: { ...input, owner_user_id: ${JSON.stringify(FENCE_OWNER)}, device_kind: "host", capabilities: {},
          control_key_epoch: 1, created_at: null, last_seen_at: null, revoked_at: null },
      }),
    };
    const result = await rotateHostKeys({ client, stateDir: ${JSON.stringify(stateDir)}, mode: "host-identity" });
    process.stdout.write("rotated:" + result.device_generation + "\\n");
    process.exit(0);
  `;
  return spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
    cwd: join(import.meta.dirname, ".."),
    encoding: "utf8",
    timeout: 60_000,
  });
}

test("a CLI key rotation committed while the supervisor repairs a legacy relay URL is never overwritten", async (t) => {
  const rig = makeFencedStartRig(t, FENCE_OWNER);
  rig.openBrokerGate();
  const paths = resolveHostStatePaths(rig.stateDir);
  const legacyRelay = readHostEnrollmentFile(paths)!.relay_url;
  assert.equal(legacyRelay, "wss://relay.commonswarm.com/relay/v1", "the saved relay URL is one the supervisor repairs");

  const rotateInAnotherProcess = () => rotateKeysInAnotherProcess(rig.stateDir);

  // The rotation commits at the one moment that matters: right after the supervisor finished its
  // last read of host_enrollment.json under its own lock, before anything it does with that read.
  // That is the fourth read of a start: the first look, the clearance check, the clearance check
  // again under the lock, then the locked read the repair is computed from.
  let enrollmentReads = 0;
  let watchedFd: number | null = null;
  let rotation: ReturnType<typeof rotateInAnotherProcess> | null = null;
  let afterRotation: { enrollment: string; identity: string } | null = null;
  const realOpen = nodeFs.openSync;
  const realClose = nodeFs.closeSync;
  nodeFs.openSync = ((path: nodeFs.PathLike, ...rest: unknown[]) => {
    const fd = (realOpen as (...args: unknown[]) => number)(path, ...rest);
    if (rotation === null && String(path).endsWith("/host_enrollment.json")) {
      enrollmentReads += 1;
      if (enrollmentReads === 4) watchedFd = fd;
    }
    return fd;
  }) as typeof nodeFs.openSync;
  nodeFs.closeSync = ((fd: number) => {
    realClose(fd);
    if (watchedFd !== null && fd === watchedFd && rotation === null) {
      watchedFd = null;
      rotation = rotateInAnotherProcess();
      afterRotation = {
        enrollment: readFileSync(paths.enrollmentPath, "utf8"),
        identity: readFileSync(paths.identityPath, "utf8"),
      };
    }
  }) as typeof nodeFs.closeSync;
  syncBuiltinESMExports();
  const restore = () => {
    nodeFs.openSync = realOpen;
    nodeFs.closeSync = realClose;
    syncBuiltinESMExports();
  };
  t.after(restore);

  const status = await rig.supervisor.start();
  restore();

  assert.ok(rotation, "the rotation ran inside the supervisor's start, after its locked read");
  const ran = rotation as ReturnType<typeof rotateInAnotherProcess>;
  assert.equal(ran.status, 0, ran.stderr);
  assert.match(ran.stdout, /rotated:2/);
  const committed = afterRotation as unknown as { enrollment: string; identity: string };
  assert.equal(JSON.parse(committed.enrollment).device_generation, 2);

  // Nothing the supervisor did afterwards touched what the CLI committed.
  assert.equal(readFileSync(paths.enrollmentPath, "utf8"), committed.enrollment, "the rotated enrollment is byte for byte the CLI's");
  assert.equal(readFileSync(paths.identityPath, "utf8"), committed.identity);
  assert.equal(readHostEnrollmentFile(paths)!.device_generation, 2);
  assert.equal(readHostIdentityFile(paths)!.deviceGeneration, 2);
  assert.equal(readHostEnrollmentFile(paths)!.relay_url, legacyRelay, "the repair was never written");

  // The identity this start read is no longer the one installed, and the cloud never confirmed
  // the rotated one in this process: the start ends with nothing spawned.
  assert.deepEqual([status.state, status.errorCode], ["stopped", "revocation_unconfirmed"]);
  assert.deepEqual(rig.spawned, [], "no engine, broker or bridge for an identity that changed under the start");
});

/* ------------------------------------------------------------------ */
/* A removal that was heard and could not be written                    */
/* ------------------------------------------------------------------ */

/**
 * Set only in the process this file starts to play the app after a relaunch. That process shares
 * no memory with the one that heard the removal: it has the disk and the cloud, nothing else.
 */
const COLD_START_CHILD = process.env.CS_TEST_COLD_START_CHILD;
const COLD_START_CHILD_TEST = "relaunched app: a host found on disk waits for the cloud";

if (COLD_START_CHILD) {
  test(COLD_START_CHILD_TEST, async (t) => {
    const plan = JSON.parse(COLD_START_CHILD) as { root: string; cloud: "offline" | "active" | "removed"; out: string };
    const rig = makeFencedStartRig(t, FENCE_OWNER, plan.root);
    rig.openBrokerGate();
    const identity = readHostIdentityFile(resolveHostStatePaths(rig.stateDir))!;
    const row = {
      device_id: identity.deviceId,
      owner_user_id: FENCE_OWNER,
      label: "Test Mac",
      device_kind: "host",
      device_generation: identity.deviceGeneration,
      identity_pubkey_ed25519: identity.identityPubEd25519,
      secret_box_pubkey_x25519: identity.secretBoxPubX25519,
      secret_box_pubkey_sig: identity.secretBoxPubSig,
      revoked_at: plan.cloud === "removed" ? "2026-12-09T00:00:00.000Z" : null,
    };
    let reads = 0;
    // What launch does, in its order: a direct start, then host automation for the signed in owner.
    const direct = await rig.supervisor.start();
    const outcome = await runAutoEnroll({
      ...fencedAutoEnrollOptions(rig, () => true),
      transport: {
        command: async () => {
          throw new Error("a returning host sends no command");
        },
        read: async () => {
          reads += 1;
          if (plan.cloud === "offline") throw Object.assign(new Error("fetch failed"), { status: 503 });
          return { devices: [row] };
        },
      },
    });
    const again = await rig.supervisor.start();
    const choicePath = join(rig.stateDir, HOSTING_CHOICE_FILE);
    writeFileSync(plan.out, JSON.stringify({
      direct: [direct.state, direct.errorCode],
      outcome,
      again: [again.state, again.errorCode],
      reads,
      spawned: rig.spawned.map((p) => p.role),
      choice: existsSync(choicePath) ? JSON.parse(readFileSync(choicePath, "utf8")).choice : null,
    }));
  });
}

interface ColdStartReport {
  readonly direct: readonly [string, string | null];
  readonly outcome: Record<string, unknown>;
  readonly again: readonly [string, string | null];
  readonly reads: number;
  readonly spawned: readonly string[];
  readonly choice: string | null;
}

/** Launch the app again over `root`: a new process, with the cloud in the given condition. */
function relaunchOver(root: string, cloud: "offline" | "active" | "removed"): ColdStartReport {
  const out = join(root, `cold-start-${cloud}-${randomUUID()}.json`);
  const env: NodeJS.ProcessEnv = { ...process.env, CS_TEST_COLD_START_CHILD: JSON.stringify({ root, cloud, out }) };
  delete env.NODE_TEST_CONTEXT;
  const child = spawnSync(
    process.execPath,
    ["--import", "tsx", "--test-name-pattern", COLD_START_CHILD_TEST, import.meta.filename],
    { cwd: join(import.meta.dirname, ".."), env, encoding: "utf8", timeout: 120_000 },
  );
  assert.equal(child.status, 0, `${child.stdout}\n${child.stderr}`);
  assert.equal(existsSync(out), true, `the relaunched app reported nothing:\n${child.stdout}`);
  return JSON.parse(readFileSync(out, "utf8")) as ColdStartReport;
}

test("a removal whose record could not be written is not forgotten by a restart: no worker spawns before the cloud answers", async (t) => {
  const rig = makeFencedStartRig(t, FENCE_OWNER);
  rig.openBrokerGate();
  const running = await rig.supervisor.start();
  assert.equal(running.state, "running");
  assert.deepEqual(rig.spawned.map((p) => p.role), ["engine", "broker", "bridge"]);

  // The server confirms the removal while the disk refuses the record, for the rest of this
  // process's life. Nothing durable says the host was removed.
  let refusedWrites = 0;
  const realRename = nodeFs.renameSync;
  nodeFs.renameSync = ((from: nodeFs.PathLike, to: nodeFs.PathLike) => {
    if (String(to).endsWith(HOSTING_CHOICE_FILE)) {
      refusedWrites += 1;
      throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
    }
    return realRename(from, to);
  }) as typeof nodeFs.renameSync;
  syncBuiltinESMExports();
  t.after(() => {
    nodeFs.renameSync = realRename;
    syncBuiltinESMExports();
  });
  const recorded = recordHostRevocation(rig.stateDir, { ownerUserId: FENCE_OWNER, deviceId: rig.seeded.deviceId, nowMs: Date.now() });
  assert.equal(recorded.persisted, false);
  assert.ok(refusedWrites >= 1, "the durable write was attempted and failed");
  await rig.supervisor.stop();
  const fenced = await rig.supervisor.start();
  assert.deepEqual([fenced.state, fenced.errorCode], ["stopped", "host_revoked"], "this process still knows");
  assert.equal(existsSync(join(rig.stateDir, HOSTING_CHOICE_FILE)), false, "the disk knows nothing");
  const spawnedBefore = rig.spawned.length;

  // The app is launched again with the cloud out of reach. The disk shows a complete, unremoved
  // host. Nothing is spawned: not at the direct start, not by host automation, not on a retry.
  const offline = relaunchOver(rig.root, "offline");
  assert.deepEqual(offline.spawned, [], "zero engine, broker or bridge spawns");
  assert.deepEqual(offline.direct, ["stopped", "revocation_unconfirmed"]);
  assert.deepEqual(offline.outcome, { kind: "skipped", reason: "cloud_unavailable" });
  assert.deepEqual(offline.again, ["stopped", "revocation_unconfirmed"]);
  assert.equal(offline.reads, 1, "the cloud was asked");

  // Launched once more with the cloud reachable: it says removed. Still nothing is spawned, and
  // this time the removal reaches the disk.
  const removed = relaunchOver(rig.root, "removed");
  assert.deepEqual(removed.spawned, []);
  assert.deepEqual(removed.outcome, { kind: "skipped", reason: "revoked" });
  assert.deepEqual(removed.again, ["stopped", "host_revoked"]);
  assert.equal(removed.choice, "revoked");
  assert.equal(rig.spawned.length, spawnedBefore);

  // The control: a host nobody removed. Offline it waits; once the cloud lists it as active it
  // starts, in the same kind of fresh process.
  const kept = makeFencedStartRig(t, FENCE_OWNER);
  const keptOffline = relaunchOver(kept.root, "offline");
  assert.deepEqual(keptOffline.spawned, []);
  assert.deepEqual(keptOffline.again, ["stopped", "revocation_unconfirmed"]);
  const keptOnline = relaunchOver(kept.root, "active");
  assert.deepEqual(keptOnline.direct, ["stopped", "revocation_unconfirmed"], "not before the cloud answered");
  assert.equal(keptOnline.outcome.kind, "resumed");
  assert.deepEqual(keptOnline.spawned, ["engine", "broker", "bridge"]);
  assert.deepEqual(keptOnline.again, ["running", null]);
  assert.equal(keptOnline.choice, null);
});

test("a clearance is for the exact identity the cloud confirmed: after a key rotation nothing spawns until the new generation is confirmed", async (t) => {
  const rig = makeFencedStartRig(t, FENCE_OWNER);
  rig.openBrokerGate();
  const paths = resolveHostStatePaths(rig.stateDir);
  const roles = () => rig.spawned.map((p) => p.role);

  // Generation 1 was confirmed by the cloud in this process, and runs.
  const first = await rig.supervisor.start();
  assert.equal(first.state, "running");
  assert.deepEqual(roles(), ["engine", "broker", "bridge"]);
  await rig.supervisor.stop();

  // `cswarm host rotate-keys`, in another process: same device id, generation 2, new keys.
  const generationOne = readHostIdentityFile(paths)!;
  const rotation = rotateKeysInAnotherProcess(rig.stateDir);
  assert.equal(rotation.status, 0, rotation.stderr);
  const generationTwo = readHostIdentityFile(paths)!;
  assert.equal(generationTwo.deviceId, generationOne.deviceId, "the rotation keeps the device id");
  assert.equal(generationTwo.deviceGeneration, 2);
  assert.notEqual(generationTwo.identityPubEd25519, generationOne.identityPubEd25519);

  // The same process starts again with the cloud out of reach. Generation 1's clearance does not
  // carry over: a direct start, a queued start and host automation all spawn nothing.
  const direct = await rig.supervisor.start();
  assert.deepEqual([direct.state, direct.errorCode], ["stopped", "revocation_unconfirmed"]);
  const stopFirst = rig.supervisor.stop();
  const queued = rig.supervisor.start();
  await stopFirst;
  const queuedStatus = await queued;
  assert.deepEqual([queuedStatus.state, queuedStatus.errorCode], ["stopped", "revocation_unconfirmed"]);

  const row = (identity: typeof generationOne) => ({
    device_id: identity.deviceId,
    owner_user_id: FENCE_OWNER,
    label: "Test Mac",
    device_kind: "host",
    device_generation: identity.deviceGeneration,
    identity_pubkey_ed25519: identity.identityPubEd25519,
    secret_box_pubkey_x25519: identity.secretBoxPubX25519,
    secret_box_pubkey_sig: identity.secretBoxPubSig,
    revoked_at: null,
  });
  let cloud: "offline" | typeof generationOne = "offline";
  let reads = 0;
  const automation = () => runAutoEnroll({
    ...fencedAutoEnrollOptions(rig, () => true),
    transport: {
      command: async () => {
        throw new Error("a returning host sends no command");
      },
      read: async () => {
        reads += 1;
        if (cloud === "offline") throw Object.assign(new Error("fetch failed"), { status: 503 });
        return { devices: [row(cloud)] };
      },
    },
    // What the broker of the identity installed now would answer.
    getBrokerStatus: async () => {
      const installed = readHostIdentityFile(paths)!;
      return {
        device_id: installed.deviceId,
        device_generation: installed.deviceGeneration,
        owner_user_id: FENCE_OWNER,
        identity_pubkey_ed25519: installed.identityPubEd25519,
        policy: createDefaultHostPolicy(),
      } as never;
    },
  });
  assert.deepEqual(await automation(), { kind: "skipped", reason: "cloud_unavailable" });
  assert.equal(reads, 1, "the cloud is asked again for the rotated identity");

  // The cloud still lists generation 1: that is not the identity installed here.
  cloud = generationOne;
  assert.deepEqual(await automation(), { kind: "skipped", reason: "revocation_unconfirmed" });
  const stillRefused = await rig.supervisor.start();
  assert.deepEqual([stillRefused.state, stillRefused.errorCode], ["stopped", "revocation_unconfirmed"]);
  assert.deepEqual(roles(), ["engine", "broker", "bridge"], "zero engine, broker or bridge spawns since the rotation");

  // The cloud confirms generation 2. Only now does anything spawn.
  cloud = generationTwo;
  const resumed = await automation();
  assert.equal(resumed.kind, "resumed");
  assert.deepEqual(roles(), ["engine", "broker", "bridge", "engine", "broker", "bridge"]);
  assert.equal(rig.supervisor.getStatus().state, "running");
  assert.equal(rig.supervisor.getStatus().deviceGeneration, 2);
});

/** Exercise the real Desktop timer with a pinned owner and an in-memory directory. */
async function runningHost(t: TestContext, autoStart = false) {
  const rig = makeFencedStartRig(t, FENCE_OWNER);
  rig.openBrokerGate();
  assert.equal((await rig.supervisor.start()).state, "running");
  const paths = resolveHostStatePaths(rig.stateDir);
  const row = () => {
    const identity = readHostIdentityFile(paths)!;
    return {
      device_id: identity.deviceId, owner_user_id: FENCE_OWNER, device_kind: "host",
      device_generation: identity.deviceGeneration, identity_pubkey_ed25519: identity.identityPubEd25519,
      secret_box_pubkey_x25519: identity.secretBoxPubX25519, secret_box_pubkey_sig: identity.secretBoxPubSig,
      revoked_at: null as string | null,
    };
  };
  t.mock.timers.enable({ apis: ["setInterval"] });
  const desktop = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (s) => Buffer.from(s),
      decryptString: (b) => b.toString(),
    },
    dataDir: join(rig.root, "desktop-data"),
    getMainFrame: () => null,
    openExternal: () => undefined,
    embeddedHost: rig.supervisor,
    autoStartEmbeddedHost: autoStart,
    // What the broker of the identity installed now would answer on its owner socket.
    onboardingBrokerIpc: {
      getStatus: async () => {
        const installed = readHostIdentityFile(resolveHostStatePaths(rig.stateDir))!;
        return {
          device_id: installed.deviceId, device_generation: installed.deviceGeneration, owner_user_id: FENCE_OWNER,
          identity_pubkey_ed25519: installed.identityPubEd25519, policy: createDefaultHostPolicy(),
        };
      },
    } as never,
  });
  t.after(() => desktop.destroy());
  rig.supervisor.setProviderMcpIssuer(null);
  const owner = { userId: FENCE_OWNER, isCurrent: () => true };
  t.mock.method(desktop.accounts, "pinContext", () => owner);
  const cloud = { devices: [row()], offline: false };
  const read = t.mock.method(desktop.connection, "read", async () => {
    if (cloud.offline) throw new Error("offline");
    return { devices: cloud.devices };
  });
  const check = t.mock.method(rig.supervisor, "recheckRunningIdentity");
  const tick = async () => {
    const before = check.mock.callCount();
    t.mock.timers.tick(14_999);
    assert.equal(check.mock.callCount(), before);
    t.mock.timers.tick(1);
    assert.equal(check.mock.callCount(), before + 1);
    return await check.mock.calls[before]!.result!;
  };
  const confirm = () => confirmHostActiveWithCloud({
    stateDir: rig.stateDir, apiUrl: "https://api.commonswarm.com", userId: FENCE_OWNER,
    isCurrent: () => true, read: async () => ({ devices: [row()] }),
  });
  return { ...rig, paths, owner, cloud, read, tick, confirm, desktop };
}

test("running rotation stops all workers on the next pass and waits for the new clearance", async (t) => {
  const rig = await runningHost(t);
  const rotation = rotateKeysInAnotherProcess(rig.stateDir);
  assert.equal(rotation.status, 0, rotation.stderr);
  const stopped = await rig.tick();
  assert.deepEqual([stopped.state, stopped.errorCode], ["stopped", "revocation_unconfirmed"]);
  assert.equal(rig.read.mock.callCount(), 0);
  assert.equal(readHostingChoice(rig.stateDir).kind, "none");
  for (const child of rig.spawned) assert.equal(rig.alive(child.pid), false);
  assert.equal((await rig.supervisor.start()).state, "stopped");
  assert.equal(rig.spawned.length, 3);
  assert.equal(await rig.confirm(), "active");
  const next = await rig.supervisor.start();
  assert.deepEqual([next.state, next.deviceGeneration], ["running", 2]);
  assert.equal(rig.spawned.length, 6);
});

for (const sequence of [
  ["revoked"], ["unconfirmed"], ["unavailable"], ["active"], ["unavailable", "revoked"],
] as const) {
  test(`running cloud check: ${sequence.join(" then ")}`, async (t) => {
    const rig = await runningHost(t);
    for (const [index, answer] of sequence.entries()) {
      rig.cloud.offline = answer === "unavailable";
      if (answer === "revoked") rig.cloud.devices[0]!.revoked_at = "2026-12-09T00:00:00.000Z";
      if (answer === "unconfirmed") rig.cloud.devices = [];
      const status = await rig.tick();
      assert.equal(rig.read.mock.callCount(), index + 1);
      assert.deepEqual(rig.read.mock.calls[index]!.arguments[1], { resource: "my_host_devices" });
      assert.equal(rig.spawned.length, 3);
      const choice = readHostingChoice(rig.stateDir);
      if (answer === "active" || answer === "unavailable") {
        assert.equal(status.state, "running", answer);
        assert.equal(choice.kind, "none");
        assert.equal(rig.states.includes("stopped"), false);
        for (const child of rig.spawned) assert.equal(rig.alive(child.pid), true);
      } else if (answer === "unconfirmed") {
        // Stopped and not startable in this process, but nothing durable: no removal was heard.
        assert.deepEqual([status.state, status.errorCode], ["stopped", "revocation_unconfirmed"]);
        for (const child of rig.spawned) assert.equal(rig.alive(child.pid), false);
        assert.equal(choice.kind, "none");
        assert.equal((await rig.supervisor.start()).state, "stopped");
        assert.equal(rig.spawned.length, 3);
      } else {
        assert.deepEqual([status.state, status.errorCode], ["stopped", "host_revoked"], answer);
        for (const child of rig.spawned) assert.equal(rig.alive(child.pid), false);
        assert.equal(choice.kind, "choice");
        assert.equal(choice.record.choice, "revoked");
        assert.equal(choice.record.device_id, rig.seeded.deviceId);
        assert.equal(choice.record.owner_user_id, FENCE_OWNER);
        const relaunched = relaunchOver(rig.root, "active");
        assert.deepEqual(relaunched.again, ["stopped", "host_revoked"]);
        assert.deepEqual(relaunched.spawned, []);
      }
    }
  });
}

test("a stale or foreign account cannot revoke the host, and disk checks continue", async (t) => {
  const rig = await runningHost(t);
  rig.cloud.devices = [];
  const checking = rig.tick();
  rig.owner.isCurrent = () => false;
  assert.equal((await checking).state, "running");
  rig.owner.userId = randomUUID();
  rig.owner.isCurrent = () => true;
  assert.equal((await rig.tick()).state, "running");
  assert.equal(rig.read.mock.callCount(), 1);
  writeHostEnrollmentFile(rig.paths, { ...readHostEnrollmentFile(rig.paths)!, device_generation: 2 });
  assert.equal((await rig.tick()).state, "stopped");
  assert.equal(readHostingChoice(rig.stateDir).kind, "none");
});

test("a stale cloud answer cannot revoke a replacement run or hold up Stop", async (t) => {
  const rig = await runningHost(t);
  const reply = Promise.withResolvers<{ devices: never[] }>();
  rig.read.mock.mockImplementationOnce(() => reply.promise);
  const check = rig.tick();
  const overlapping = rig.supervisor.recheckRunningIdentity();
  assert.equal(rig.read.mock.callCount(), 1);
  await rig.supervisor.stop();
  assert.equal((await rig.supervisor.start()).state, "running");
  reply.resolve({ devices: [] });
  await Promise.all([check, overlapping]);
  assert.equal(rig.supervisor.getStatus().state, "running");
  assert.equal(readHostingChoice(rig.stateDir).kind, "none");
});

test("a rotation during the directory read stops the old run without blocking its replacement", async (t) => {
  const rig = await runningHost(t);
  rig.read.mock.mockImplementationOnce(async () => {
    const rotated = generateHostDeviceIdentity({ deviceId: rig.seeded.deviceId, deviceGeneration: 2 });
    writeHostIdentityFile(rig.paths, rotated);
    writeHostEnrollmentFile(rig.paths, { ...readHostEnrollmentFile(rig.paths)!, device_generation: 2 });
    return { devices: [] };
  });
  const result = await rig.tick();
  assert.deepEqual([result.state, result.errorCode], ["stopped", "revocation_unconfirmed"]);
  assert.equal(readHostingChoice(rig.stateDir).kind, "none");
});

test("a rotation the cloud lists before this disk does stops the old run without blocking the new generation", async (t) => {
  const rig = await runningHost(t);
  // The CLI registers the rotated generation in the cloud before it rewrites the local identity.
  const rotated = generateHostDeviceIdentity({ deviceId: rig.seeded.deviceId, deviceGeneration: 2 });
  const old = rig.cloud.devices[0]!;
  rig.cloud.devices = [{
    ...old, device_generation: 2, identity_pubkey_ed25519: rotated.identityPubEd25519,
    secret_box_pubkey_x25519: rotated.secretBoxPubX25519, secret_box_pubkey_sig: rotated.secretBoxPubSig,
  }];
  const stopped = await rig.tick();
  assert.deepEqual([stopped.state, stopped.errorCode], ["stopped", "revocation_unconfirmed"]);
  for (const child of rig.spawned) assert.equal(rig.alive(child.pid), false);
  assert.equal(readHostingChoice(rig.stateDir).kind, "none");
  assert.equal((await rig.supervisor.start()).state, "stopped");
  assert.equal(rig.spawned.length, 3);
  // The CLI then writes the rotated identity. The cloud confirms it and it starts.
  writeHostIdentityFile(rig.paths, rotated);
  writeHostEnrollmentFile(rig.paths, { ...readHostEnrollmentFile(rig.paths)!, device_generation: 2 });
  assert.equal(await rig.confirm(), "active");
  const next = await rig.supervisor.start();
  assert.deepEqual([next.state, next.deviceGeneration], ["running", 2]);
  assert.equal(rig.spawned.length, 6);
});

test("after a rotation the cloud listed first, the host serves the new generation with no one acting", async (t) => {
  const rig = await runningHost(t, true);
  await rig.desktop.whenHostAutomationIdle();
  const rotated = generateHostDeviceIdentity({ deviceId: rig.seeded.deviceId, deviceGeneration: 2 });
  const listed = {
    ...rig.cloud.devices[0]!, device_generation: 2, identity_pubkey_ed25519: rotated.identityPubEd25519,
    secret_box_pubkey_x25519: rotated.secretBoxPubX25519, secret_box_pubkey_sig: rotated.secretBoxPubSig,
  };
  rig.cloud.devices = [listed];
  const stopped = await rig.tick();
  assert.deepEqual([stopped.state, stopped.errorCode], ["stopped", "revocation_unconfirmed"]);
  // The automation that runs on the stop still finds the old tuple on disk and starts nothing.
  await rig.desktop.whenHostAutomationIdle();
  assert.equal(rig.supervisor.getStatus().state, "stopped");
  assert.equal(rig.spawned.length, 3);
  const readsBefore = rig.read.mock.callCount();
  // A pass with nothing new on disk asks nothing.
  await rig.tick();
  await rig.desktop.whenHostAutomationIdle();
  assert.equal(rig.read.mock.callCount(), readsBefore);
  // The CLI finishes the rotation on disk. The next pass asks once and the new generation serves.
  writeHostIdentityFile(rig.paths, rotated);
  writeHostEnrollmentFile(rig.paths, { ...readHostEnrollmentFile(rig.paths)!, device_generation: 2 });
  await rig.tick();
  await rig.desktop.whenHostAutomationIdle();
  await rig.until("the new generation serving", () => rig.supervisor.getStatus().state === "running");
  assert.equal(rig.supervisor.getStatus().deviceGeneration, 2);
  assert.equal(rig.spawned.length, 6);
  assert.equal(readHostingChoice(rig.stateDir).kind, "none");
});

test("a stale run's unconfirmed answer forgets only its own clearance, never a newer generation's", (t) => {
  const root = makePrivateTempDir("cs-desk-clearance-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const stateDir = join(root, "host-state");
  const apiUrl = "https://api.commonswarm.com";
  const seeded = seedEnrolledHostState(stateDir);
  const stale = getColdStartClearance(stateDir, apiUrl);
  assert.equal(stale?.deviceGeneration, 1);
  // The cloud confirms the rotated generation before the CLI rewrites this disk.
  const rotated = generateHostDeviceIdentity({ deviceId: seeded.deviceId, deviceGeneration: 2 });
  grantColdStartClearance(stateDir, {
    apiUrl, ownerUserId: stale!.ownerUserId, deviceId: rotated.deviceId, deviceGeneration: 2,
    identityPubEd25519: rotated.identityPubEd25519, secretBoxPubX25519: rotated.secretBoxPubX25519,
    secretBoxPubSig: rotated.secretBoxPubSig,
  });
  // The old run's check then hears "unconfirmed" for its own tuple.
  dropColdStartClearance(stateDir, stale!);
  const paths = resolveHostStatePaths(stateDir);
  writeHostIdentityFile(paths, rotated);
  writeHostEnrollmentFile(paths, { ...readHostEnrollmentFile(paths)!, device_generation: 2 });
  const kept = getColdStartClearance(stateDir, apiUrl);
  assert.equal(kept?.deviceGeneration, 2, "the newer clearance survives the stale drop");
  dropColdStartClearance(stateDir, kept!);
  assert.equal(getColdStartClearance(stateDir, apiUrl), null, "the exact tuple drops its own clearance");
});

async function crashBroker(rig: Awaited<ReturnType<typeof runningHost>>) {
  const broker = rig.spawned.find((p) => p.role === "broker")!.child;
  broker.kill("SIGTERM");
  await once(broker, "exit");
  assert.equal(rig.supervisor.getStatus().errorCode, "broker_restarting");
  await rig.until("crash recovery", () => rig.spawned.length > 3 ||
    !["starting", "stopping"].includes(rig.supervisor.getStatus().state));
  return rig.supervisor.getStatus();
}

test("crash recovery checks the owner directory before respawning", async (t) => {
  const rig = await runningHost(t);
  rig.cloud.devices[0]!.revoked_at = "2026-12-09T00:00:00.000Z";
  const status = await crashBroker(rig);
  assert.deepEqual([status.state, status.errorCode], ["stopped", "host_revoked"]);
  assert.equal(rig.read.mock.callCount(), 1);
  assert.equal(rig.spawned.length, 3);
});

test("crash after rotation cannot respawn the old run even if the new tuple already has clearance", async (t) => {
  const rig = await runningHost(t);
  const rotation = rotateKeysInAnotherProcess(rig.stateDir);
  assert.equal(rotation.status, 0, rotation.stderr);
  assert.equal(await rig.confirm(), "active");
  const status = await crashBroker(rig);
  assert.deepEqual([status.state, status.errorCode], ["stopped", "revocation_unconfirmed"]);
  assert.equal(rig.spawned.length, 3);
  assert.equal(readHostingChoice(rig.stateDir).kind, "none");
});
