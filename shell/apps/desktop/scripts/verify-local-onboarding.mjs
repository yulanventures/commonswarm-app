// Drive the production renderer and DesktopHost against isolated account and ticket fixtures.
// Usage: node --import tsx shell/apps/desktop/scripts/verify-local-onboarding.mjs /tmp/CommonSwarm.app
import assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { parseAsarBuffer } from "./asar-util.mjs";
import { chromium } from "playwright-core";
import { DesktopHost } from "../src/desktop-host.ts";
import { EmbeddedHostSupervisor } from "../src/embedded-host.ts";
import { getBrokerOwnerStatus } from "../../../../src/host/cli/owner-ipc.ts";
import { computeEngineThreadIdSha256, generateOwnerControlKeyP256, generateRelayTicketSigningKey, signRelayTicketJwt,
  RELAY_TICKET_ISSUER, RELAY_TICKET_AUDIENCE } from "../../../../src/host/broker/crypto.ts";

const app = resolve(process.argv[2]);
const { entries } = parseAsarBuffer(await readFile(join(app, "Contents/Resources/app.asar")));
const assets = new Map(entries.filter((e) => e.kind === "file").map((e) => [e.path, e]));
const tmp = await mkdtemp("/tmp/cs-ui-");
const owner = crypto.randomUUID();
const workspace = crypto.randomUUID();
const principal = crypto.randomUUID();
const issuer = generateRelayTicketSigningKey();
let device, key, remote, binding;
let registrations = 0;
const api = createServer((req, res) => {
  res.setHeader("content-type", "application/json");
  if (req.url.endsWith("/jwks.json")) return res.end(JSON.stringify({ keys: [issuer.publicJwk] }));
  if (!device || !req.url.endsWith("/host")) { res.writeHead(404); return res.end(); }
  const now = Math.floor(Date.now() / 1000);
  const ticket = signRelayTicketJwt({ iss: RELAY_TICKET_ISSUER, aud: RELAY_TICKET_AUDIENCE,
    role: "producer", lane: "owner", iat: now, exp: now + 60, jti: crypto.randomUUID(),
    owner_user_id: owner, device_id: device.device_id, device_generation: device.device_generation,
    control_key_epoch: 1, active_control_key_ids: key ? [key.key_id] : [],
    bindings: binding ? [{ binding_id: binding.binding_id, binding_epoch: 1, workspace_id: workspace,
      principal_id: principal, engine_thread_id_sha256: computeEngineThreadIdSha256("local", binding.engine_thread_id) }] : [],
  }, issuer);
  res.end(JSON.stringify({ ticket }));
});
await new Promise((done) => api.listen(0, "127.0.0.1", done));
const browser = await chromium.launch();
const page = await browser.newPage();
page.on("pageerror", e => console.error(e.message));
page.setDefaultTimeout(12_000);
const emit = (type, detail) => void page.evaluate(([type, detail]) =>
  window.dispatchEvent(new CustomEvent(type, { detail })), [type, detail]).catch(() => {});
const hostRuntime = new EmbeddedHostSupervisor({
  stateDir: join(tmp, "host"), appVersion: "0.3.16", apiUrl: `http://127.0.0.1:${api.address().port}`,
  defaultRelayUrl: "wss://127.0.0.1:1/relay/v1", userHome: join(tmp, "home"),
  nodeExecPath: join(app, "Contents/MacOS/CommonSwarm"),
  engineDir: join(app, "Contents/Resources/engine"),
  workerEntryPath: join(app, "Contents/Resources/app.asar/dist/embedded-host-worker.js"),
  onStatusChanged: (s) => emit("commonswarm:event:hostStatusChanged", s),
});
const confirmations = [];
const frame = { url: "app://commonswarm/" };
frame.top = frame;
const config = { apiUrl: "https://api.commonswarm.com", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" };
// Model the OS-kept secret for the isolated DesktopHost fixture.
const osKey = randomBytes(32);
const safeStorage = {
  isEncryptionAvailable: () => true,
  encryptString(text) {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", osKey, iv);
    const bytes = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), bytes]);
  },
  decryptString(blob) {
    const cipher = createDecipheriv("aes-256-gcm", osKey, blob.subarray(0, 12));
    cipher.setAuthTag(blob.subarray(12, 28));
    return Buffer.concat([cipher.update(blob.subarray(28)), cipher.final()]).toString("utf8");
  },
};
const newHost = () => new DesktopHost({
  config, dataDir: join(tmp, "desktop"), embeddedHost: hostRuntime, getMainFrame: () => frame,
  safeStorage,
  detectLocalProvidersFn: () => [{ id: "codex", engineProvider: "codex", label: "Codex", installed: true }],
  openExternal: () => {}, confirmLocalHostAction: async (req) => { confirmations.push(req); return req.kind === "setup_local_host"; },
  onStateChanged: (s) => emit("commonswarm:event:stateChanged", s),
  onSessionEvent: (s) => emit("commonswarm:event:sessionEvent", s),
  transport: {
    connect: async () => {}, disconnect: async () => {}, getCapabilities: () => ({ supportsCloudWorkspaces: true }),
    async read(_, { resource }) {
      switch (resource) {
        case "workspaces": return { workspaces: [{ workspace_id: workspace, name: "Verification", role: "owner" }] };
        case "my_owner_control_keys": return { keys: [key, remote].filter(Boolean) };
        case "my_host_devices": return { devices: [device] };
        case "roster": return { agents: binding ? [{ principal_id: principal, name: "First agent", owner_user_id: owner, transport: "local" }] : [] };
        default: return {};
      }
    },
    async command(_, { command }) {
      switch (command.kind) {
        case "enroll_host_device": device = { ...command, owner_user_id: owner }; return { device };
        case "register_owner_control_key": registrations++; key = { ...command, user_id: owner }; return {};
        case "conversation_open": return { conversation: { conversation_id: crypto.randomUUID() } };
        case "create_agent_principal": return { principal: { principal_id: principal } };
        case "bind_agent_thread": binding = { ...command, binding_epoch: 1 }; return { binding };
        default: throw Error(`Unexpected command ${command.kind}`);
      }
    },
  },
});
let host = newHost();
try {
  await host.initialize();
  await host.accounts.commitSignedInSession({ accessToken: "fixture", refreshToken: "fixture-refresh",
    expiresAt: Math.floor(Date.now() / 1000) + 3600, user: { id: owner, email: "owner@example.test", displayName: "Owner" } });

  const installationCommands = new Set();
  await page.exposeFunction("invoke", async (channel, payload) => {
    if (channel === "commonswarm:host:setupLocal") {
      assert.deepEqual(Object.keys(payload).sort(), ["context", "label"]);
    }
    if (channel === "commonswarm:session:send" && payload.frameJson) {
      const command = JSON.parse(payload.frameJson);
      if (command.type === "DesktopOwnerCommand") {
        installationCommands.add(command.payload.command_kind);
        assert.ok(!("signature" in command.payload));
      }
    }
    const res = await host.handleIpc(channel, { senderFrame: frame }, payload);
    assert.doesNotMatch(JSON.stringify(res), /"privateKeyJwk"|"setupChallenge"/);
    if (!res.ok) console.error(channel, res.error);
    return res;
  });
  const preload = assets.get("dist/preload-entry.cjs").readBytes().toString("utf8");
  await page.addInitScript({ content: `(() => {
    const module = { exports: {} };
    ${preload}
    window.commonswarmDesktop = module.exports.buildBridge({
      invoke: window.invoke,
      on: (name, listener) => { listener.wrapper = event => listener(null, event.detail); window.addEventListener(name, listener.wrapper); },
      off: (name, listener) => window.removeEventListener(name, listener.wrapper),
    });
  })();` });
  const mime = { html: "text/html", js: "application/javascript", css: "text/css", woff2: "font/woff2", svg: "image/svg+xml" };
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== "https://shell.test") return route.abort();
    const path = url.pathname === "/" ? "/index.html" : url.pathname;
    const asset = assets.get("dist/web-dist" + path);
    return asset ? route.fulfill({ body: asset.readBytes(), contentType: mime[path.split(".").at(-1)] })
      : route.fulfill({ status: 404 });
  });
  await page.goto("https://shell.test");
  const setup = page.locator("[data-local-host-setup-dialog]");
  await setup.locator("input").fill("Mac Mini");
  await setup.locator("[data-local-host-confirm]").click();
  const launch = page.getByRole("dialog", { name: "New agent" });
  await launch.waitFor();
  await launch.locator("[data-launch-agent-name]").fill("First agent");
  await launch.locator("[data-launch-submit]:enabled").waitFor();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Agents", exact: true }).first().click();
  await page.getByRole("button", { name: "New local agent" }).click();
  await launch.waitFor();
  await launch.locator("[data-launch-agent-name]").fill("First agent");
  await page.keyboard.press("Escape");
  const firstKey = key.key_id;
  const vaultPath = join(tmp, "desktop/installation-control.vault.json");
  assert.equal((await stat(vaultPath)).mode & 0o777, 0o600);
  const [ciphertext] = Object.values(JSON.parse(await readFile(vaultPath, "utf8")).entries);
  const sealed = Buffer.from(ciphertext, "base64");
  assert.ok(!sealed.includes("privateKeyJwk"));
  assert.ok(JSON.parse(safeStorage.decryptString(sealed)).key.privateKeyJwk.d);
  await page.goto("about:blank");
  await host.destroy();
  host = newHost();
  await host.initialize();
  await page.goto("https://shell.test");
  await page.getByRole("button", { name: "Agents", exact: true }).first().click();
  await page.getByRole("button", { name: "New local agent" }).click();
  await launch.locator("[data-launch-agent-name]").fill("First agent");
  await launch.locator("[data-launch-submit]").click();
  await launch.waitFor({ state: "hidden", timeout: 30_000 });
  assert.deepEqual(confirmations.map((r) => r.kind), ["setup_local_host"]);
  assert.ok(installationCommands.has("thread.launch"));
  assert.ok(installationCommands.has("binding.bind"));
  assert.equal(registrations, 1);
  assert.equal(key.key_id, firstKey);
  const status = await getBrokerOwnerStatus(hostRuntime.getVerifiedOwnerSocketPath());
  const verified = status.bindings.find((b) => b.principal_id === principal);
  assert.ok(verified?.engine_thread_id);
  assert.equal(verified.engine_thread_id, binding.engine_thread_id);
  assert.equal(status.trusted_control_keys.length, 1);
  assert.equal(status.trusted_control_keys[0].key_id, firstKey);
  const other = generateOwnerControlKeyP256();
  remote = { user_id: owner, key_id: other.keyId, client_kind: "desktop", label: "Other Mac",
    fingerprint_sha256: other.fingerprintSha256, public_key_p256: other.publicKey };
  const ctx = host.accounts.pinContext();
  const setupClaim = { loginId: ctx.loginId, workspaceId: ctx.workspaceId, viewGeneration: ctx.viewGeneration };
  const attempt = await host.handleIpc("commonswarm:host:setupLocal", { senderFrame: frame },
    { context: setupClaim, selfKey: { keyId: other.keyId, publicKeyP256: other.publicKey } });
  assert.equal(attempt.error?.code, "unknown_field");
  assert.equal(confirmations.length, 1);
  const declined = await host.handleIpc("commonswarm:host:pairLocal", { senderFrame: frame }, {
    context: setupClaim, expectedDeviceId: status.device_id, expectedDeviceGeneration: status.device_generation,
    expectedIdentityPubEd25519: status.identity_pubkey_ed25519, keyId: other.keyId,
    publicKeyP256: other.publicKey, label: "Other Mac", clientKind: "desktop",
  });
  assert.equal(declined.error?.code, "confirmation_required");
  assert.equal(confirmations.length, 2);
  assert.equal(confirmations[1].clientSasFingerprint, other.sasFingerprint);
  assert.equal(confirmations[1].hostSasFingerprint, status.identity_sas);
  assert.equal(confirmations[1].keyFingerprintSha256, other.fingerprintSha256);
  const finalStatus = await getBrokerOwnerStatus(hostRuntime.getVerifiedOwnerSocketPath());
  assert.deepEqual(finalStatus.trusted_control_keys, status.trusted_control_keys);
  console.log("ONBOARDING_PASS", { setupConfirmations: 1, registrations, coldRestart: true,
    rendererKeyRejected: true, remoteSasDeclinePreservedTrust: true,
    project: verified.engine_project_id, thread: verified.engine_thread_id });
} catch (error) {
  const fields = await page.locator("[data-launch-agent-name], [data-launch-project], [data-launch-submit]")
    .evaluateAll((nodes) => nodes.map((node) => ({ value: node.value, disabled: node.disabled }))).catch(() => []);
  console.error(error, fields, (await page.locator("body").innerText({timeout: 1000}).catch(() => "")).slice(-2800));
  throw error;
} finally {
  await browser.close();
  await host.destroy();
  api.closeAllConnections();
  api.close();
  await rm(tmp, { recursive: true, force: true });
}
