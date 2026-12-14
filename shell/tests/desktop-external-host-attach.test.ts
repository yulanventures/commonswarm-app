import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { HostBroker } from "../../src/host/broker/broker.js";
import { generateHostDeviceIdentity } from "../../src/host/broker/crypto.js";
import { CLI_BUILD_VERSION } from "../../src/cloud/client-build.js";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { BrokerIpcClient, BrokerIpcServer } from "../../src/host/broker/ipc.js";
import { createDefaultHostPolicy, writePrivateBrokerJsonSync } from "../../src/host/broker/policy.js";
import { invalidateStockEngineLease } from "../../src/host/broker/stock-engine-lease.js";
import {
  LAUNCHD_AGENT_MARKER_FILENAME,
  OWNER_ATTACH_FILENAME,
  SUPERVISOR_LOCK_FILENAME,
  readCurrentHostBootId,
  readHostProcessIdentity,
  writeLocalOwnerAttachFile,
  writePrivateOwnerFile0600,
} from "../../src/host/cli/owner-attach.js";
import { HostBrokerSupervisor } from "../../src/host/cli/runtime.js";
import {
  ensureHostStateDir,
  writeHostEnrollmentFile,
  writeHostIdentityFile,
} from "../../src/host/cli/state.js";
import { DESKTOP_BOOTSTRAP_TOKEN_WINDOW_MS, DESKTOP_READINESS_PROOF_PATH } from "../../src/host/engine-adapter/embedded-launcher.js";
import { LocalProviderAuthError } from "../../src/host/engine-adapter/local-provider-auth.js";
import {
  EmbeddedHostSupervisor,
  resolveDesktopHostMode,
} from "../apps/desktop/src/embedded-host.ts";
import { DesktopLocalProviderAuthManager } from "../apps/desktop/src/local-provider-auth.ts";
import type { PinnedAccountContext } from "../packages/runtime/src/index.ts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const WS_MODULE_PATH = resolve(REPO_ROOT, "node_modules/ws/wrapper.mjs");

function makePrivateTmp(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  chmodSync(dir, 0o700);
  return dir;
}

function sha256Hex(content: string | Buffer): string {
  return createHash("sha256").update(content).digest("hex");
}

function readEnginePin(): { pinnedCommit: string; upstreamRepository: string } {
  return JSON.parse(readFileSync(resolve(REPO_ROOT, "deploy/host-engine/engine-pin.json"), "utf8")) as {
    pinnedCommit: string;
    upstreamRepository: string;
  };
}

function writeFakeBundledEngine(dir: string, entryCode: string): void {
  const pin = readEnginePin();
  const bundleDir = join(dir, "bundle");
  mkdirSync(bundleDir, { recursive: true, mode: 0o700 });
  writeFileSync(join(bundleDir, "bin.mjs"), entryCode, "utf8");
  const receipt = JSON.stringify({ overlaySha256: "c".repeat(64) });
  writeFileSync(join(bundleDir, "provider-mcp-build.json"), receipt);
  const files: Record<string, string> = {
    "bundle/bin.mjs": sha256Hex(entryCode), "bundle/provider-mcp-build.json": sha256Hex(receipt),
  };
  writeFileSync(
    join(dir, "engine-artifact-manifest.json"),
    `${JSON.stringify(
      {
        schemaVersion: 1,
        upstreamRepository: pin.upstreamRepository,
        pinnedCommit: pin.pinnedCommit,
        listenHost: "127.0.0.1",
        listenPort: 3774,
        artifactSha256: sha256Hex(JSON.stringify(files)),
        files,
      },
      null,
      2,
    )}\n`,
    "utf8",
  );
}

function seedEnrolledHost(
  stateDir: string,
  ownerUserId = "11111111-1111-4111-8111-111111111111",
  cloudUrl = "https://api.commonswarm.com",
) {
  const paths = ensureHostStateDir(stateDir);
  const identity = generateHostDeviceIdentity({ deviceGeneration: 1 });
  writeHostIdentityFile(paths, identity);
  writePrivateBrokerJsonSync(paths.policyPath, {
    ...createDefaultHostPolicy(),
    allowed_providers: ["antigravity", "claudeAgent", "codex"],
  });
  writeHostEnrollmentFile(paths, {
    version: 1,
    device_id: identity.deviceId,
    device_generation: identity.deviceGeneration,
    owner_user_id: ownerUserId,
    label: "Owner Mac mini",
    cloud_url: cloudUrl,
    relay_url: "wss://relay.commonswarm.com/relay/v1",
    engine_version: "0.0.1",
    enrolled_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });
  return { paths, identity, ownerUserId };
}

function buildFakeRpcEngineCode(environmentId: string, enginePidFile: string): string {
  return `import { readFileSync, writeFileSync } from "node:fs";
import { createHmac, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { WebSocketServer } from ${JSON.stringify(WS_MODULE_PATH)};
writeFileSync(${JSON.stringify(enginePidFile)}, String(process.pid), "utf8");
const env = JSON.parse(readFileSync(3, "utf8"));
// Like the real engine (upstream isValidDesktopBootstrapToken): a rotating token from the
// bootstrap secret is valid for the previous, current and next window on the engine's own clock.
const bootstrapTokenAccepted = (token) => {
  if (typeof env.desktopBootstrapSecret !== "string") return token === env.desktopBootstrapToken;
  const current = Math.floor(Date.now() / ${DESKTOP_BOOTSTRAP_TOKEN_WINDOW_MS});
  return [current - 1, current, current + 1].some((window) =>
    createHmac("sha256", env.desktopBootstrapSecret).update("t3-desktop-bootstrap:" + window).digest("hex") === token);
};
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
      if (!bootstrapTokenAccepted(params.get("subject_token"))) {
        res.writeHead(401);
        res.end();
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        access_token: "eng_live_" + randomBytes(16).toString("hex"),
        token_type: req.headers.dpop ? "DPoP" : "Bearer",
        issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
        expires_in: 3600,
        scope: params.get("scope") ?? "orchestration:read orchestration:operate",
      }));
    });
    return;
  }
  if (req.method === "GET" && url.pathname === "/.well-known/t3/environment") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ environmentId: ${JSON.stringify(environmentId)}, orchestrationProtocolVersion: 2 }));
    return;
  }
  res.writeHead(404);
  res.end();
});
const wss = new WebSocketServer({ server, path: "/ws" });
wss.on("connection", (ws) => {
  ws.on("message", (buf) => {
    let msg;
    try { msg = JSON.parse(buf.toString("utf8")); } catch { return; }
    if (msg._tag === "Request") {
      if (msg.tag === "server.getConfig") {
        ws.send(JSON.stringify({
          _tag: "Exit",
          requestId: msg.id,
          exit: {
            _tag: "Success",
            value: {
              providers: [
                {
                  instanceId: "antigravity",
                  driver: "antigravity",
                  displayName: "Antigravity",
                  enabled: true,
                  installed: true,
                  version: "1.5.25",
                  status: "ready",
                  auth: { status: "authenticated", type: "oauth-personal" },
                  setup: { canAuthenticate: true, canInstall: true },
                  models: [{ slug: "gemini-4-neon", name: "Gemini 4 Neon", isDefault: true }],
                },
              ],
              settings: { providerInstances: { antigravity: { enabled: true } } },
            },
          },
        }));
        return;
      }
      ws.send(JSON.stringify({ _tag: "Exit", requestId: msg.id, exit: { _tag: "Success", value: { ok: true, method: msg.tag } } }));
    }
  });
});
server.listen(env.port, "127.0.0.1");
process.on("SIGTERM", () => server.close(() => process.exit(0)));
`;
}

function makePinned(userId: string): PinnedAccountContext {
  return {
    userId,
    loginId: `login-${userId.slice(0, 8)}`,
    workspaceId: "ws-1",
    viewGeneration: 1,
    isCurrent: () => true,
  };
}

test("resolveDesktopHostMode fails closed when LaunchAgent marker or live external daemon lock owns stateDir, and hardened still dominates", (t) => {
  const root = makePrivateTmp("cs-ext-mode-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const stateDir = join(root, "state");
  ensureHostStateDir(stateDir);

  // Installed LaunchAgent marker without a running daemon fails closed (never falls back to embedded).
  writePrivateOwnerFile0600(join(stateDir, LAUNCHD_AGENT_MARKER_FILENAME), {
    version: 1,
    label: "com.commonswarm.host",
    plistPath: join(root, "com.commonswarm.host.plist"),
    stateDir,
    engineDir: join(root, "engine"),
    installedAt: new Date().toISOString(),
  });
  const stoppedDaemon = resolveDesktopHostMode({
    env: {},
    platform: "darwin",
    stateDir,
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
  });
  assert.equal(stoppedDaemon.mode, "external");
  assert.equal(stoppedDaemon.errorCode, "external_daemon_unavailable");
  assert.equal(stoppedDaemon.verifiedSocketPath, null);

  // Hardened install still dominates and fails closed into hardened mode (never external attach).
  const hardenedDominates = resolveDesktopHostMode({
    env: { CS_HOST_BROKER_UID: "502" },
    platform: "darwin",
    stateDir,
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
    resolveSecureSocketFn: () => null,
  });
  assert.equal(hardenedDominates.mode, "hardened");
  assert.equal(hardenedDominates.errorCode, "hardened_host_unverified");

  // Remove marker and plant live external_daemon lock -> still fails closed into external_daemon_unavailable.
  rmSync(join(stateDir, LAUNCHD_AGENT_MARKER_FILENAME), { force: true });
  writePrivateOwnerFile0600(join(stateDir, SUPERVISOR_LOCK_FILENAME), {
    version: 1,
    kind: "external_daemon",
    pid: 99991,
    instanceId: randomUUID(),
    startedAt: new Date().toISOString(),
    appVersion: "external-daemon",
    engineSha256: null,
    bootId: "darwin:1000",
  });
  const lockedByDaemon = resolveDesktopHostMode({
    env: {},
    platform: "darwin",
    stateDir,
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
    isPidAliveFn: (pid) => pid === 99991,
    readBootIdFn: () => "darwin:1000",
  });
  assert.equal(lockedByDaemon.mode, "external");
  assert.equal(lockedByDaemon.errorCode, "external_daemon_unavailable");
});

async function versionFixture(t: TestContext) {
  const root = makePrivateTmp("versions-");
  const stateDir = join(root, "state");
  const engineDir = join(root, "engine");
  seedEnrolledHost(stateDir);
  writeFakeBundledEngine(engineDir, buildFakeRpcEngineCode(randomUUID(), join(root, "pid")));
  const apiUrl = "https://api.commonswarm.com";
  const daemon = new HostBrokerSupervisor({
    stateDir, engineDir, apiUrl, enableLocalOwnerAttach: true,
    relayTicketVerifyJwks: { keys: [] }, peerUidVerifier: () => true,
  });
  await daemon.start();
  const supervisor = new EmbeddedHostSupervisor({
    stateDir, engineDir, appVersion: CLI_BUILD_VERSION, apiUrl, env: {},
    existsFn: path => path === engineDir, readInstalledBrokerUidFn: () => null,
  });
  t.after(async () => {
    await supervisor.stop();
    await daemon.stop();
    rmSync(root, { recursive: true, force: true });
  });
  const manifest = JSON.parse(readFileSync(join(engineDir, "engine-artifact-manifest.json"), "utf8"));
  const expected = {
    app: CLI_BUILD_VERSION, cli: CLI_BUILD_VERSION, node: process.versions.node, helper: "none",
    protocolMin: 2, protocolMax: 2, enginePin: readEnginePin().pinnedCommit,
    engineArtifactHash: manifest.artifactSha256, overlayDigest: "c".repeat(64),
  };
  const lock = JSON.parse(readFileSync(join(stateDir, SUPERVISOR_LOCK_FILENAME), "utf8"));
  assert.equal(lock.engineSha256, expected.engineArtifactHash);

  // Keep the actual socket, identity, lease and engine proofs for every attach.
  const call = BrokerIpcClient.prototype.call;
  const replies: { next?: () => unknown; reads: number } = { reads: 0 };
  t.mock.method(BrokerIpcClient.prototype, "call", async function (this: BrokerIpcClient, method: string, params?: Record<string, unknown>) {
    if (method === "host_versions") {
      replies.reads++;
      if (replies.next) return replies.next();
    }
    return call.call(this, method, params);
  });
  return { root, apiUrl, supervisor, expected, replies, engineDir };
}

test("Desktop classifies the verified host at attach and reads fresh versions on resume", async t => {
  const { supervisor, root, apiUrl, expected, replies, engineDir } = await versionFixture(t);
  const status = await supervisor.start();
  assert.equal(status.state, "running", status.errorMessage ?? "");
  assert.deepEqual(status.runningVersions, expected);
  assert.ok(Object.isFrozen(status.runningVersions));
  assert.equal(status.versionSkew, "match");
  assert.equal(replies.reads, 1);

  const desktop = new DesktopHost({
    config: { apiUrl, anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: s => Buffer.from(s, "utf8"), decryptString: b => b.toString("utf8"),
    },
    dataDir: join(root, "desktop"), getMainFrame: () => null,
    openExternal: () => {}, embeddedHost: supervisor,
  });
  try {
    // Neither comparison input comes from a fresh disk read on wake.
    rmSync(join(engineDir, "engine-artifact-manifest.json"));
    replies.next = () => ({ ...expected, app: "0.3.1", ownerAuthToken: "private" });
    desktop.handleSystemResume();
    await supervisor.acquireStockEngineLease(); // queued behind the resume read
    assert.equal(replies.reads, 2);
    assert.deepEqual(desktop.getLocalHostStatus().runningVersions, { ...expected, app: "0.3.1" });
    assert.equal(desktop.getLocalHostStatus().versionSkew, "compatible");

    await supervisor.stop();
    assert.equal(supervisor.getStatus().runningVersions, null);
    replies.next = () => ({ ...expected, protocolMin: 3, protocolMax: 4 });
    const disjoint = await supervisor.start();
    assert.equal(disjoint.versionSkew, "incompatible");
    assert.equal(disjoint.state, "running");
    assert.ok(supervisor.getStockEngineLease());

    replies.next = () => ({ ...expected, app: "/private/path" });
    desktop.handleSystemResume();
    await supervisor.acquireStockEngineLease();
    assert.equal(desktop.getLocalHostStatus().runningVersions, null);
    assert.equal(desktop.getLocalHostStatus().versionSkew, null);
  } finally {
    await desktop.destroy();
  }
});

test("Desktop reads versions on resume only from the attach record it verified", async t => {
  const { supervisor, root, replies, expected } = await versionFixture(t);
  const status = await supervisor.start();
  assert.equal(status.state, "running", status.errorMessage ?? "");
  assert.equal(replies.reads, 1);
  type Attach = { record: { pid: number; ownerAuthToken: string }; verifiedSocketPath: string };
  const target = supervisor as unknown as { verifyExternalAttachRecord(dir: string): Attach | null };
  const verify = target.verifyExternalAttachRecord.bind(supervisor);
  // A different path that still reaches a live broker, so only the path check can refuse it.
  const otherSocket = join(root, "other.sock");
  const verified = verify((supervisor as unknown as { externalAttachStateDir: string }).externalAttachStateDir);
  assert.ok(verified);
  symlinkSync(verified.verifiedSocketPath, otherSocket);
  const changes: Array<[string, (attach: Attach) => Attach | null]> = [
    ["another daemon pid", a => ({ ...a, record: { ...a.record, pid: a.record.pid + 1 } })],
    ["another owner token", a => ({ ...a, record: { ...a.record, ownerAuthToken: "0".repeat(64) } })],
    ["another socket", a => ({ ...a, verifiedSocketPath: otherSocket })],
    ["a record that no longer verifies", () => null],
  ];
  for (const [name, change] of changes) {
    const swapped = t.mock.method(target, "verifyExternalAttachRecord", (dir: string) => {
      const attach = verify(dir);
      return attach && change(attach);
    });
    await supervisor.refreshHostVersions();
    assert.equal(replies.reads, 1, `${name}: no owner request`);
    assert.equal(supervisor.getStatus().runningVersions, null, name);
    swapped.mock.restore();
    await supervisor.refreshHostVersions();
    assert.equal(replies.reads, 2, `${name}: the verified record reads again`);
    assert.deepEqual(supervisor.getStatus().runningVersions, expected, name);
    replies.reads = 1;
  }
});

test("Desktop still attaches with unknown versions on legacy refusals and other errors", async t => {
  const { supervisor, replies } = await versionFixture(t);
  for (const code of ["unknown_method", "ipc_method_unknown", "ipc_method_forbidden", "ipc_closed"]) {
    replies.next = () => {
      throw Object.assign(new Error('Method "host_versions" is forbidden on owner.sock.'), { code });
    };
    const status = await supervisor.start();
    assert.equal(status.state, "running", code);
    assert.equal(status.runningVersions, null);
    assert.equal(status.versionSkew, null);
    assert.ok(supervisor.isLocalOwnerAttached());
    await supervisor.stop();
  }
  assert.equal(replies.reads, 4);
});

test("Desktop attaches locally to verified external daemon, preserves live engine across Desktop quit/relaunch, refreshes expired lease, and fails closed on tampering or foreign accounts", async (t) => {
  const root = makePrivateTmp("cs-ext-attach-e2e-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const stateDir = join(root, "state");
  const engineDir = join(root, "engine");
  const enginePidFile = join(root, "engine.pid");
  const environmentId = randomUUID();
  const { identity, ownerUserId } = seedEnrolledHost(stateDir);
  const jwks = { keys: [] };
  writeFakeBundledEngine(engineDir, buildFakeRpcEngineCode(environmentId, enginePidFile));

  // 1. Start persistent external daemon (simulating ~/Library/LaunchAgents `cswarm host run --owner-attach`).
  let clockMs = Date.now();
  const externalDaemon = new HostBrokerSupervisor({
    stateDir,
    apiUrl: "https://api.commonswarm.com",
    relayUrl: "wss://relay.commonswarm.com/relay/v1",
    engineDir,
    enableLocalOwnerAttach: true,
    relayTicketVerifyJwks: jwks,
    peerUidVerifier: () => true,
    nowMs: () => clockMs,
  });
  await externalDaemon.start();
  t.after(() => externalDaemon.stop());

  const initialEnginePid = Number(readFileSync(enginePidFile, "utf8").trim());
  assert.ok(Number.isSafeInteger(initialEnginePid) && initialEnginePid > 1);

  // 2. Desktop instance #1 starts on the same stateDir (zero env vars required) -> attaches cleanly.
  const desktop1 = new EmbeddedHostSupervisor({
    stateDir,
    appVersion: "0.3.36",
    apiUrl: "https://api.commonswarm.com",
    env: {},
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
  });
  const status1 = await desktop1.start();
  assert.equal(status1.mode, "external");
  assert.equal(status1.state, "running");
  assert.equal(status1.engineReady, true);
  assert.equal(status1.brokerReady, true);
  assert.equal(status1.deviceId, identity.deviceId.toLowerCase());
  assert.equal(status1.ownerUserId, ownerUserId.toLowerCase());
  assert.equal(desktop1.isLocalOwnerAttached(), true);
  assert.equal(desktop1.getOwnerAuthToken(), externalDaemon.getOwnerAuthToken());

  const lease1 = desktop1.getStockEngineLease();
  assert.ok(lease1, "Desktop must receive verified StockEngineLease over owner.sock");
  assert.equal(lease1.engineEnvironmentId, environmentId);

  // Real DPoP local-owner engine RPC through external daemon's live engine.
  const probe = await desktop1.withOwnerEngineTransport(["orchestration:read"], (transport) =>
    transport.call<{ ok: boolean }>("server.probe", {}),
  );
  assert.equal(probe.ok, true);

  // Local provider auth manager works for verified owner on attached external host,
  // and still rejects foreign accounts!
  const providerAuth = new DesktopLocalProviderAuthManager({ getHost: () => desktop1 });
  const listed = await providerAuth.listProviders(makePinned(ownerUserId));
  assert.deepEqual(listed.providers.map((p) => p.instanceId), ["antigravity"]);

  await assert.rejects(
    providerAuth.listProviders(makePinned(randomUUID())),
    (err: unknown) => err instanceof LocalProviderAuthError && err.code === "local_owner_required",
  );

  // 3. Simulate Desktop quit / update install (`desktop1.stop()`):
  //    Desktop detaches cleanly WITHOUT killing the external daemon or its running engine!
  await desktop1.stop();
  assert.equal(desktop1.getStatus().state, "stopped");
  assert.equal(desktop1.isLocalOwnerAttached(), false);
  assert.equal(desktop1.getOwnerAuthToken(), null);
  assert.equal(desktop1.getStockEngineLease(), null);
  assert.equal(existsSync(join(stateDir, OWNER_ATTACH_FILENAME)), true, "Desktop stop must not delete daemon attach file");
  // External engine process is STILL alive (active agent turns survive uninterrupted!).
  assert.doesNotThrow(() => process.kill(initialEnginePid, 0));

  // 4. Simulate fresh Desktop launch after app update (`desktop2.start()`, also via explicit CS_HOST_STATE_DIR):
  const unrelatedDefaultDir = join(root, "desktop-default-dir");
  mkdirSync(unrelatedDefaultDir, { mode: 0o700 });
  const desktop2 = new EmbeddedHostSupervisor({
    stateDir: unrelatedDefaultDir,
    appVersion: "0.3.36",
    apiUrl: "https://api.commonswarm.com",
    env: { CS_HOST_STATE_DIR: stateDir },
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
    nowMs: () => clockMs,
  });
  t.after(() => desktop2.stop());
  const status2 = await desktop2.start();
  assert.equal(status2.mode, "external");
  assert.equal(status2.state, "running");
  assert.equal(desktop2.isLocalOwnerAttached(), true);
  assert.equal(desktop2.getEffectiveStateDir(), realpathSync(stateDir));
  const lease2 = desktop2.getStockEngineLease();
  assert.ok(lease2);
  assert.equal(lease2.port, lease1.port, "re-attached to exact same live engine process");
  assert.equal(lease2.engineEnvironmentId, environmentId);

  // 5. Simulate BOTH local lease invalidation AND true 1h broker lease expiry ->
  //    acquireStockEngineLease refreshes via owner.sock and rotates broker's WS transport in lockstep
  //    without killing or restarting the external daemon!
  invalidateStockEngineLease(lease2);
  assert.equal(desktop2.getStockEngineLease(), null);
  const tokenBeforeExpiry = lease2.token;
  clockMs += 3_700_000;
  const refreshedLease = await desktop2.acquireStockEngineLease();
  assert.ok(refreshedLease, "acquireStockEngineLease must re-fetch live rotated lease from external daemon");
  assert.notEqual(refreshedLease.token, tokenBeforeExpiry, "expired managed lease must rotate to a fresh token");
  assert.equal(refreshedLease.port, lease1.port);
  assert.equal(refreshedLease.engineEnvironmentId, environmentId);
  assert.equal(await externalDaemon.probeEngineReadiness(1_000), true, "broker transport must remain healthy after lockstep rotation");
  assert.doesNotThrow(() => process.kill(initialEnginePid, 0));

  // 6. Tampered owner_attach.json fails closed (never falls back to embedded or returns partial credentials).
  const attachPath = join(stateDir, OWNER_ATTACH_FILENAME);
  const originalAttach = readFileSync(attachPath, "utf8");
  const tampered = { ...JSON.parse(originalAttach), ownerAuthToken: randomBytes(32).toString("hex") };
  writePrivateOwnerFile0600(attachPath, tampered);

  const desktop3 = new EmbeddedHostSupervisor({
    stateDir,
    appVersion: "0.3.36",
    apiUrl: "https://api.commonswarm.com",
    env: {},
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
  });
  const status3 = await desktop3.start();
  assert.equal(status3.mode, "external");
  assert.equal(status3.state, "error");
  assert.equal(status3.errorCode, "external_owner_attach_failed");
  assert.equal(desktop3.isLocalOwnerAttached(), false);
  assert.equal(desktop3.getOwnerAuthToken(), null);
  assert.equal(desktop3.getStockEngineLease(), null);

  // Restore attach file so externalDaemon.stop() cleans up cleanly.
  writeFileSync(attachPath, originalAttach, { mode: 0o600 });
  chmodSync(attachPath, 0o600);
});

test("EmbeddedHostSupervisor never kills a live external_daemon lock on app upgrade and guards reloadWakeSeats SIGHUP against PID reuse", async (t) => {
  const root = makePrivateTmp("cs-ext-lock-guard-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const stateDir = join(root, "state");
  seedEnrolledHost(stateDir);

  // Plant a live external_daemon lock (without owner_attach.json) and attempt an embedded start with allowReplaceOlderVersion=true.
  const killedPids: Array<{ pid: number; signal: NodeJS.Signals }> = [];
  writePrivateOwnerFile0600(join(stateDir, SUPERVISOR_LOCK_FILENAME), {
    version: 1,
    kind: "external_daemon",
    pid: 88881,
    instanceId: randomUUID(),
    startedAt: new Date().toISOString(),
    appVersion: "external-daemon",
    engineSha256: null,
    bootId: "darwin:5555",
    processStartTime: "Wed Dec 9 23:00:00 2026",
    commandHint: "node",
  });

  const sup = new EmbeddedHostSupervisor({
    stateDir,
    appVersion: "9.9.9",
    apiUrl: "https://api.commonswarm.com",
    allowReplaceOlderVersion: true,
    env: {},
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
    isPidAliveFn: (pid) => pid === 88881,
    readBootIdFn: () => "darwin:5555",
    readProcessIdentityFn: (pid) =>
      pid === 88881
        ? { pid: 88881, startTime: "Wed Dec 9 23:00:00 2026", command: "/opt/node/bin/node cli.js host run" }
        : null,
    killPidFn: (pid, signal) => {
      killedPids.push({ pid, signal });
    },
  });
  const st = await sup.start();
  assert.equal(st.mode, "external");
  assert.equal(st.state, "error");
  assert.equal(st.errorCode, "external_daemon_unavailable");
  assert.deepEqual(killedPids, [], "Desktop must never signal an external daemon on startup or upgrade");
});

test("Desktop binds external attach to Desktop API origin, enrollment cloud_url origin, and daemon effective API origin on initial attach and lease refresh", async (t) => {
  const root = makePrivateTmp("cs-ext-cross-origin-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const ownerUserId = "22222222-2222-4222-8222-222222222222";

  // 1. Cross-origin matching-UUID refusal (auto-attach AND explicit CS_HOST_STATE_DIR):
  //    External daemon + enrollment are on staging; Desktop is configured for production with the exact same UUIDs.
  const stagingStateDir = join(root, "staging-state");
  const engineDir = join(root, "engine");
  const enginePidFile = join(root, "engine.pid");
  const environmentId = randomUUID();
  const { identity: stagingIdentity } = seedEnrolledHost(
    stagingStateDir,
    ownerUserId,
    "https://staging.api.commonswarm.com",
  );
  writeFakeBundledEngine(engineDir, buildFakeRpcEngineCode(environmentId, enginePidFile));

  const stagingDaemon = new HostBrokerSupervisor({
    stateDir: stagingStateDir,
    apiUrl: "https://staging.api.commonswarm.com",
    relayUrl: "wss://relay.commonswarm.com/relay/v1",
    engineDir,
    enableLocalOwnerAttach: true,
    relayTicketVerifyJwks: { keys: [] },
    peerUidVerifier: () => true,
  });
  await stagingDaemon.start();
  t.after(() => stagingDaemon.stop());

  const prodDesktopAuto = new EmbeddedHostSupervisor({
    stateDir: stagingStateDir,
    appVersion: "0.3.36",
    apiUrl: "https://api.commonswarm.com",
    env: {},
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
  });
  const autoStatus = await prodDesktopAuto.start();
  assert.equal(autoStatus.mode, "external");
  assert.equal(autoStatus.state, "error");
  assert.equal(autoStatus.errorCode, "external_owner_origin_mismatch");
  assert.equal(prodDesktopAuto.isLocalOwnerAttached(), false);
  assert.equal(prodDesktopAuto.getOwnerAuthToken(), null);
  assert.equal(prodDesktopAuto.getStockEngineLease(), null);
  assert.equal(prodDesktopAuto.getVerifiedOwnerSocketPath(), null);

  const unrelatedDir = join(root, "unrelated-default");
  mkdirSync(unrelatedDir, { mode: 0o700 });
  const prodDesktopExplicit = new EmbeddedHostSupervisor({
    stateDir: unrelatedDir,
    appVersion: "0.3.36",
    apiUrl: "https://api.commonswarm.com",
    env: { CS_HOST_STATE_DIR: stagingStateDir },
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
  });
  const explicitStatus = await prodDesktopExplicit.start();
  assert.equal(explicitStatus.mode, "external");
  assert.equal(explicitStatus.state, "error");
  assert.equal(explicitStatus.errorCode, "external_owner_attach_failed");
  assert.equal(prodDesktopExplicit.isLocalOwnerAttached(), false);
  assert.equal(prodDesktopExplicit.getOwnerAuthToken(), null);
  assert.equal(prodDesktopExplicit.getStockEngineLease(), null);
  assert.equal(prodDesktopExplicit.getVerifiedOwnerSocketPath(), null);

  // 2. Spoofed disk files vs live daemon effective API origin:
  //    Even if owner_attach.json + host_enrollment.json claim production origin with matching UUIDs,
  //    Desktop must check broker status.cloud_origin BEFORE calling get_local_owner_engine_lease (0 lease RPCs!).
  const spoofStateDir = join(root, "spoof-state");
  const { identity: spoofIdentity } = seedEnrolledHost(
    spoofStateDir,
    ownerUserId,
    "https://api.commonswarm.com",
  );
  const spoofBroker = new HostBroker({
    stateDir: spoofStateDir,
    ownerUserId,
    identity: spoofIdentity,
    relayTicketVerifyJwks: { keys: [] },
    engineAdapter: {
      setPolicyGates: () => {},
      invokeRpc: async () => ({ ok: true }),
      subscribeRpc: async () => () => {},
      close: async () => {},
    } as never,
  });
  t.after(() => spoofBroker.close());

  let leaseRequestCount = 0;
  const spoofToken = randomBytes(32).toString("hex");
  const spoofOwnerSock = join(realpathSync(spoofStateDir), "owner.sock");
  const spoofBridgeSock = join(realpathSync(spoofStateDir), "bridge.sock");
  const spoofIpc = new BrokerIpcServer({
    broker: spoofBroker,
    bridgeSocketPath: spoofBridgeSock,
    ownerSocketPath: spoofOwnerSock,
    hardened: false,
    ownerAuthToken: spoofToken,
    cloudOrigin: "https://staging.api.commonswarm.com",
    getLocalOwnerEngineAttach: () => {
      leaseRequestCount += 1;
      return {
        cloudOrigin: "https://staging.api.commonswarm.com",
        lease: {
          port: 44112,
          readinessSecret: "a".repeat(64),
          token: "eng_should_never_be_issued",
          expiresAt: Date.now() + 60_000,
          generation: 1,
          engineEnvironmentId: randomUUID(),
        },
        ownerEngineBoot: null,
        wakeStateDir: null,
      };
    },
    peerUidVerifier: () => true,
  });
  await spoofIpc.start();
  t.after(() => spoofIpc.close());

  const selfProc = readHostProcessIdentity(process.pid);
  writeLocalOwnerAttachFile(spoofStateDir, {
    version: 1,
    mode: "external_daemon",
    pid: process.pid,
    uid: process.getuid?.() ?? 501,
    bootId: readCurrentHostBootId(),
    processStartTime: selfProc?.startTime ?? null,
    commandHint: selfProc?.command.split(/\s+/)[0] ? selfProc.command.split(/\s+/)[0]!.split("/").pop()! : "node",
    cloudOrigin: "https://api.commonswarm.com",
    deviceId: spoofIdentity.deviceId,
    deviceGeneration: spoofIdentity.deviceGeneration,
    ownerUserId,
    ownerSocketPath: spoofOwnerSock,
    ownerAuthToken: spoofToken,
    wakeStateDir: null,
  });

  const prodDesktopSpoofed = new EmbeddedHostSupervisor({
    stateDir: spoofStateDir,
    appVersion: "0.3.36",
    apiUrl: "https://api.commonswarm.com",
    env: {},
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
  });
  const spoofStatus = await prodDesktopSpoofed.start();
  assert.equal(spoofStatus.mode, "external");
  assert.equal(spoofStatus.state, "error");
  assert.equal(spoofStatus.errorCode, "external_owner_attach_failed");
  assert.equal(leaseRequestCount, 0, "Desktop must reject mismatched daemon cloud_origin BEFORE requesting a lease");
  assert.equal(prodDesktopSpoofed.isLocalOwnerAttached(), false);
  assert.equal(prodDesktopSpoofed.getStockEngineLease(), null);
  assert.equal(prodDesktopSpoofed.getVerifiedOwnerSocketPath(), null);

  // 3. Refresh-time cross-origin refusal:
  //    Valid attach on staging; then enrollment cloud_url drifts to another origin -> lease refresh fails closed!
  const stagingDesktop = new EmbeddedHostSupervisor({
    stateDir: stagingStateDir,
    appVersion: "0.3.36",
    apiUrl: "https://staging.api.commonswarm.com",
    env: {},
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
  });
  t.after(() => stagingDesktop.stop());
  const okStatus = await stagingDesktop.start();
  assert.equal(okStatus.state, "running");
  assert.equal(stagingDesktop.isLocalOwnerAttached(), true);
  const liveLease = stagingDesktop.getStockEngineLease();
  assert.ok(liveLease);

  // Drift enrollment cloud_url to production while preserving exact same owner/device/generation UUIDs.
  writeHostEnrollmentFile(ensureHostStateDir(stagingStateDir), {
    version: 1,
    device_id: stagingIdentity.deviceId,
    device_generation: stagingIdentity.deviceGeneration,
    owner_user_id: ownerUserId,
    label: "Owner Mac mini",
    cloud_url: "https://api.commonswarm.com",
    relay_url: "wss://relay.commonswarm.com/relay/v1",
    engine_version: "0.0.1",
    enrolled_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });

  // Open owner engine transport must fail closed immediately on origin drift.
  await assert.rejects(
    stagingDesktop.withOwnerEngineTransport(["orchestration:read"], async () => ({ ok: true })),
    /External local host state changed/i,
  );

  // Re-attach check: invalidate lease and call acquireStockEngineLease -> fails closed with zero refreshed lease.
  const stagingDesktopRefresh = new EmbeddedHostSupervisor({
    stateDir: stagingStateDir,
    appVersion: "0.3.36",
    apiUrl: "https://staging.api.commonswarm.com",
    env: {},
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
  });
  // Restore staging enrollment to attach cleanly first, then drift before refresh!
  writeHostEnrollmentFile(ensureHostStateDir(stagingStateDir), {
    version: 1,
    device_id: stagingIdentity.deviceId,
    device_generation: stagingIdentity.deviceGeneration,
    owner_user_id: ownerUserId,
    label: "Owner Mac mini",
    cloud_url: "https://staging.api.commonswarm.com",
    relay_url: "wss://relay.commonswarm.com/relay/v1",
    engine_version: "0.0.1",
    enrolled_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });
  t.after(() => stagingDesktopRefresh.stop());
  assert.equal((await stagingDesktopRefresh.start()).state, "running");
  const leaseBeforeDrift = stagingDesktopRefresh.getStockEngineLease();
  assert.ok(leaseBeforeDrift);
  writeHostEnrollmentFile(ensureHostStateDir(stagingStateDir), {
    version: 1,
    device_id: stagingIdentity.deviceId,
    device_generation: stagingIdentity.deviceGeneration,
    owner_user_id: ownerUserId,
    label: "Owner Mac mini",
    cloud_url: "https://api.commonswarm.com",
    relay_url: "wss://relay.commonswarm.com/relay/v1",
    engine_version: "0.0.1",
    enrolled_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });
  invalidateStockEngineLease(leaseBeforeDrift);
  const refreshedAfterDrift = await stagingDesktopRefresh.acquireStockEngineLease();
  assert.equal(refreshedAfterDrift, null, "lease refresh must fail closed when cloud origin drifts");
  assert.equal(stagingDesktopRefresh.getStatus().state, "error");
  assert.equal(stagingDesktopRefresh.getStatus().errorCode, "external_owner_attach_lost");
  assert.equal(stagingDesktopRefresh.isLocalOwnerAttached(), false);
  assert.equal(stagingDesktopRefresh.getOwnerAuthToken(), null);
  assert.equal(stagingDesktopRefresh.getVerifiedOwnerSocketPath(), null);
});
