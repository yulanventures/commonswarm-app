import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { test, type TestContext } from "node:test";
import { agentCredentialStore, credentialLineageKey } from "../../src/cloud/agent-credential.js";
import { cloudTarget } from "../../src/cloud/config.js";
import { provisionBridgeWakeSeat, wakeSeatDir } from "../../src/host/bridge/seat-provisioning.js";
import { generateHostDeviceIdentity } from "../../src/host/broker/crypto.js";
import { createDefaultHostPolicy, type LocalBindingRecord } from "../../src/host/broker/policy.js";
import { ensureHostStateDir, writeHostEnrollmentFile, writeHostIdentityFile } from "../../src/host/cli/state.js";
import { DESKTOP_APP_ORIGIN, DESKTOP_IPC_CHANNELS } from "../apps/desktop/src/constants.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { DesktopSeatTools } from "../apps/desktop/src/seat-tools.ts";
import { DesktopSeatAccess } from "../apps/desktop/src/seat-access.ts";

const target = cloudTarget("https://api.commonswarm.example", "anonymous");
const owner = randomUUID(), workspace = randomUUID();
function binding(provider = "codex"): LocalBindingRecord {
  return {
    binding_id: randomUUID(), binding_epoch: 2, workspace_id: workspace, principal_id: randomUUID(),
    engine_env_id: "local", engine_project_id: randomUUID(), engine_thread_id: randomUUID(),
    provider, inbound_policy: "owner_only",
  };
}
const request = (b: LocalBindingRecord) => ({ bindingId: b.binding_id, bindingEpoch: b.binding_epoch });
const read = (path: string) => JSON.parse(readFileSync(path, "utf8"));

function fixture(t: TestContext, initial = binding()) {
  const data = realpathSync(mkdtempSync(join(tmpdir(), "cs-sa-")));
  t.after(() => rmSync(data, { recursive: true, force: true }));
  const root = join(data, "seat-access");
  const identity = { ownerUserId: owner, deviceId: randomUUID(), deviceGeneration: 1 };
  const status = {
    owner_user_id: owner, device_id: identity.deviceId, device_generation: 1,
    bindings: [initial], active_binding_ids: [initial.binding_id], policy: createDefaultHostPolicy(),
    identity_sas: "test", trusted_control_keys: [],
  };
  const state = {
    signedIn: true, userId: owner, current: true, boot: randomUUID(), mints: 0, managed: true, fail: false,
    onRevoke: async () => {}, onMint: () => {}, onAcquire: () => {}, directoryOwner: owner,
    revoke: "accepted" as "accepted" | "unconfirmed" | "offline" | "token_revoked" | "token_not_found" | "principal_not_owned",
  };
  const socket = join(data, "owner.sock");
  const broker = { getStatus: async (path: string) => {
    assert.equal(path, socket);
    return status;
  } };
  const host = {
    getStatus: () => ({ ...identity, mode: "embedded", state: "running" }),
    getOwnerAuthToken: () => state.boot, getVerifiedOwnerSocketPath: () => socket,
  };
  const calls: string[] = [];
  const tokens = new Map<string, LocalBindingRecord>();
  // Token id -> the directory that holds it, so a revoke can record whether the key was still on disk.
  const minted = new Map<string, string>();
  const revokes: { tokenId: string; held: boolean }[] = [];
  const sent: { kind: unknown; userId: string }[] = [];
  const command = async (pinned: { userId: string; workspaceId: string },
    input: { workspaceId: string; command: Record<string, unknown> }) => {
    sent.push({ kind: input.command.kind, userId: pinned.userId });
    assert.equal(pinned.userId, owner);
    assert.equal(pinned.workspaceId, workspace);
    assert.equal(input.workspaceId, workspace);
    if (input.command.kind === "revoke_agent_token") {
      const tokenId = String(input.command.token_id);
      const held = minted.get(tokenId);
      revokes.push({ tokenId, held: held !== undefined && existsSync(join(held, "credential.json")) });
      await state.onRevoke();
      if (state.revoke === "accepted") return { status: "accepted", event_ids: [randomUUID()] };
      if (state.revoke === "unconfirmed") return { event_ids: [] };
      if (state.revoke === "offline") throw new Error("network down " + root);
      throw Object.assign(new Error("refused"), { status: 409, code: state.revoke });
    }
    assert.equal(input.command.kind, "mint_agent_token");
    assert.equal(input.command.device_id, identity.deviceId);
    const seat = status.bindings.find(b => b.principal_id === input.command.principal_id);
    assert.ok(seat);
    state.mints++;
    if (state.fail) throw new Error("sensitive mint failure " + root);
    const token = "swm_agt_" + randomBytes(32).toString("base64url");
    const tokenId = randomUUID();
    tokens.set(token, seat);
    minted.set(tokenId, wakeSeatDir(root, seat.binding_id, seat.binding_epoch));
    state.onMint();
    return { status: "accepted", token_id: tokenId, run_id: input.command.run_id,
      agent_token: token, expires_at: new Date(Date.now() + 3_600_000).toISOString() };
  };
  t.mock.method(globalThis, "fetch", async (_url: string, init: RequestInit) => {
    assert.equal(init.redirect, "error");
    const body = JSON.parse(String(init.body));
    const credential = new Headers(init.headers).get("authorization")?.slice(7);
    const kind = body.resource ?? body.command.kind;
    calls.push(kind);
    if (kind === "enable_agent_management") {
      assert.equal(credential, "owner-session");
      state.managed = true;
    } else {
      const seat = tokens.get(credential!);
      assert.ok(seat);
      assert.equal(body.workspace_id, seat.workspace_id);
      if (kind === "members") return Response.json({ members: [], agents: [], identity: {
        credential_valid: true, workspace_id: seat.workspace_id, principal_id: seat.principal_id, owner_user_id: state.directoryOwner,
      } });
      if (kind === "acquire_agent_session") {
        assert.equal(body.command.provider, seat.provider);
        assert.equal(body.command.host_session_ref, seat.binding_id);
        if (!state.managed) return Response.json({ error: "session_not_managed" }, { status: 409 });
        state.onAcquire();
      } else assert.equal(kind, "renew_agent_session");
    }
    return Response.json({ ok: true, status: "accepted", generation: 1 });
  });
  const service = new DesktopSeatAccess({
    root, target, broker, host: host as never, verify: id => id === owner ? identity : null,
    accounts: {
      pinContext: () => state.signedIn ? { userId: state.userId, loginId: "login", viewGeneration: 1,
        workspaceId: randomUUID(), isCurrent: () => state.current } : null,
      getValidAccessToken: async pinned => {
        assert.equal(pinned.userId, owner);
        assert.equal(pinned.workspaceId, workspace);
        return "owner-session";
      },
    }, connection: { command } as never,
  });
  const dir = (b = initial) => wakeSeatDir(root, b.binding_id, b.binding_epoch);
  const ensure = (b = initial) => service.ensure(request(b));
  const mintedIds = () => [...minted.keys()];
  return { data, root, dir, initial, identity, status, state, broker, host, command, calls, service, ensure, minted, mintedIds, revokes, sent };
}

for (const provider of ["codex", "claudeAgent", "antigravity", "grok", "muse"]) {
  test(`existing ${provider} seat acquires and renews privately without channel wake`, async t => {
    const { initial, dir, root, ensure, calls, state, data } = fixture(t, binding(provider));
    const expected = { dir: dir(), profilePath: join(dir(), "profile.json"), hostSessionId: initial.binding_id };
    assert.deepEqual(await ensure(), expected);
    assert.deepEqual(await ensure(), expected);
    assert.equal(state.mints, 1);
    assert.deepEqual(calls, ["members", "acquire_agent_session", "members", "renew_agent_session"]);
    assert.equal(read(expected.profilePath).principal_id, initial.principal_id);
    assert.equal(read(join(dir(), "session.json")).provider, provider);
    assert.ok(read(join(dir(), "bearer.json")).token);
    assert.equal(statSync(root).mode & 0o777, 0o700);
    assert.equal(statSync(dir()).mode & 0o777, 0o700);
    for (const name of readdirSync(dir())) assert.equal(statSync(join(dir(), name)).mode & 0o777, 0o600);
    assert.ok(!readdirSync(data, { recursive: true }).some(path => String(path).endsWith("wake-seats.json")));
  });
}

test("concurrent ensures issue one key and enable management using the owner", async t => {
  const { ensure, state, calls } = fixture(t);
  state.managed = false;
  const [first, second] = await Promise.all([ensure(), ensure()]);
  assert.ok("dir" in first);
  assert.deepEqual(second, first);
  assert.equal(state.mints, 1);
  assert.deepEqual(calls, ["members", "acquire_agent_session", "enable_agent_management", "acquire_agent_session",
    "members", "renew_agent_session"]);
});

test("channel wake still refuses Claude before touching disk", async t => {
  const { data, identity } = fixture(t);
  const wakeStateDir = join(data, "wake");
  await assert.rejects(provisionBridgeWakeSeat({
    target, wakeStateDir, binding: binding("claudeAgent"), ownerId: owner, deviceId: identity.deviceId,
    fetcher: fetch, mint: async () => assert.fail(), ownerToken: async () => assert.fail(), assertCurrent: () => {},
  }), /unavailable for this provider/);
  assert.ok(!existsSync(wakeStateDir));
});

for (const [reason, code, change] of [
  ["workspace_untrusted", "binding_unavailable", f => f.status.bindings = [{ ...f.initial, inbound_policy: "workspace_untrusted" }]],
  ["channel_wake_only", "binding_unavailable", f => f.status.bindings = [{ ...f.initial, channel_wake_only: true }]],
  ["stale epoch", "binding_unavailable", f => f.status.bindings = [{ ...f.initial, binding_epoch: 3 }]],
  ["fenced", "binding_unavailable", f => f.status.active_binding_ids = []],
  ["a seat policy opened to the workspace", "binding_unavailable", f => f.status.policy = {
    ...f.status.policy,
    seat_policies: { [f.initial.principal_id]: {
      inbound_policy: "workspace_untrusted", max_runtime_mode: "approval-required", allowed_workspace_roots: [],
    } },
  }],
  ["uncommitted", "binding_unavailable", f => f.status.bindings = []],
  ["other owner", "host_changed", f => f.status.owner_user_id = randomUUID()],
  ["other device", "host_changed", f => f.status.device_id = randomUUID()],
  ["other generation", "host_changed", f => f.status.device_generation++],
  ["other signed-in account", "account_changed", f => f.state.userId = randomUUID()],
  ["signed out", "signed_out", f => f.state.signedIn = false],
  ["unknown provider", "binding_unavailable", f => f.status.bindings = [{ ...f.initial, provider: "other" }]],
] satisfies [string, string, (f: ReturnType<typeof fixture>) => unknown][]) {
  test(`refuses ${reason} before minting`, async t => {
    const f = fixture(t);
    change(f);
    assert.deepEqual(await f.ensure(), { code });
    assert.equal(f.state.mints, 0);
    assert.ok(!existsSync(f.dir()));
  });
}

for (const phase of ["during fetch", "after provisioning"] as const) {
  test(`cancelled ensure preserves an existing credential ${phase}`, async t => {
    const f = fixture(t);
    assert.ok("dir" in await f.ensure());
    const mintsBefore = f.state.mints;
    const revokesBefore = f.revokes.length;
    const files = () => ["credential.json", "profile.json"].map(file => readFileSync(join(f.dir(), file)));
    const before = files();
    f.calls.length = 0;
    let proceed = true;
    if (phase === "during fetch") {
      const fetch = globalThis.fetch;
      t.mock.method(globalThis, "fetch", async (...args: Parameters<typeof fetch>) => {
        const response = await fetch(...args);
        proceed = false;
        return response;
      });
    } else {
      // The first broker read after renewal is the final stillBound check.
      const getStatus = f.broker.getStatus;
      t.mock.method(f.broker, "getStatus", async (socket: string) => {
        if (f.calls.includes("renew_agent_session")) proceed = false;
        return getStatus(socket);
      });
    }
    assert.deepEqual(await f.service.ensure({
      ...request(f.initial), reenable: false, shouldProceed: () => proceed,
    }), { code: "not_enabled" });
    assert.deepEqual(f.calls, phase === "during fetch" ? ["members"] : ["members", "renew_agent_session"]);
    assert.equal(f.revokes.length, revokesBefore);
    assert.equal(f.state.mints, mintsBefore);
    assert.deepEqual(files(), before);
  });
}

for (const interrupted of [false, true]) {
  test(`cancelled ensure revokes its own mint in ${interrupted ? "an interrupted" : "a new"} placement`, async t => {
    const f = fixture(t);
    if (interrupted) seedPlacement(f.dir());
    let proceed = true;
    f.state.onMint = () => { proceed = false; };
    assert.deepEqual(await f.service.ensure({
      ...request(f.initial), reenable: false, shouldProceed: () => proceed,
    }), { code: "not_enabled" });
    assert.equal(f.state.mints, 1);
    assert.deepEqual(f.revokes, [{ tokenId: f.mintedIds()[0], held: true }]);
    assert.ok(!existsSync(f.dir()));
  });
}

function seedPlacement(dir: string) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(join(dir, ".desktop-seat.json"), JSON.stringify({
    version: 1, seat: basename(dir), workspace_id: workspace,
  }), { mode: 0o600 });
}

test("switching account during mint cannot install the agent key", async t => {
  const { state, ensure, dir } = fixture(t);
  state.onMint = () => { state.current = false; };
  assert.deepEqual(await ensure(), { code: "account_changed" });
  assert.equal(state.mints, 1);
  for (const file of ["credential.json", "session.json", "profile.json", "bearer.json"]) assert.ok(!existsSync(join(dir(), file)));
});

test("a host restart during mint cannot install the agent key", async t => {
  const { state, ensure, dir } = fixture(t);
  state.onMint = () => { state.boot = randomUUID(); };
  assert.deepEqual(await ensure(), { code: "host_changed" });
  assert.ok(!existsSync(join(dir(), "credential.json")));
});

test("switching accounts during acquisition cannot publish a profile", async t => {
  const { state, ensure, dir } = fixture(t);
  state.onAcquire = () => { state.current = false; };
  assert.ok("code" in await ensure());
  assert.ok(!existsSync(join(dir(), "profile.json")));
  assert.ok(!existsSync(join(dir(), "bearer.json")));
  assert.equal(read(join(dir(), "session.json")).generation, 0);
});

test("a foreign directory identity cannot enable a session", async t => {
  const { state, ensure, calls, dir } = fixture(t);
  state.directoryOwner = randomUUID();
  assert.deepEqual(await ensure(), { code: "setup_failed" });
  assert.deepEqual(calls, ["members"]);
  assert.ok(!existsSync(join(dir(), "session.json")));
});

test("a policy change during acquisition revokes the new key before removing access", async t => {
  const { state, status, initial, ensure, dir, mintedIds, revokes } = fixture(t);
  state.onAcquire = () => { status.bindings = [{ ...initial, channel_wake_only: true }]; };
  assert.deepEqual(await ensure(), { code: "binding_unavailable" });
  assert.deepEqual(revokes, [{ tokenId: mintedIds()[0], held: true }]);
  assert.ok(!existsSync(dir()));
});

test("a policy change during acquisition keeps the key on disk when the revoke fails", async t => {
  const { state, status, initial, ensure, dir, service, mintedIds, revokes } = fixture(t);
  state.onAcquire = () => { status.bindings = [{ ...initial, channel_wake_only: true }]; };
  state.revoke = "offline";
  assert.deepEqual(await ensure(), { code: "binding_unavailable" });
  assert.equal(revokes.length, 1);
  assert.ok(existsSync(join(dir(), "credential.json")));
  state.revoke = "accepted";
  await service.onHostStarted();
  assert.deepEqual(revokes.at(-1), { tokenId: mintedIds()[0], held: true });
  assert.ok(!existsSync(dir()));
});

test("incomplete owner status cannot erase live access", async t => {
  const { ensure, status, dir } = fixture(t);
  assert.ok("dir" in await ensure());
  Reflect.deleteProperty(status, "active_binding_ids");
  assert.deepEqual(await ensure(), { code: "host_changed" });
  assert.ok(existsSync(join(dir(), "profile.json")));
});

test("the private root cannot be redirected through a symlink", async t => {
  const { ensure, data, root, state } = fixture(t);
  const other = join(data, "elsewhere");
  mkdirSync(other, { mode: 0o700 });
  symlinkSync(other, root);
  assert.deepEqual(await ensure(), { code: "setup_failed" });
  assert.deepEqual(readdirSync(other), []);
  assert.equal(state.mints, 0);
});

test("ensure prunes only the removed binding and preserves unrelated directories and symlinks", async t => {
  const { status, initial, root, ensure, dir, minted, revokes } = fixture(t);
  const other = binding();
  status.bindings.push(other);
  status.active_binding_ids.push(other.binding_id);
  assert.ok("dir" in await ensure());
  assert.ok("dir" in await ensure(other));
  const unrelated = dir(binding());
  mkdirSync(unrelated, { mode: 0o700 });
  const link = dir(binding());
  symlinkSync(dir(other), link);
  status.bindings = [other];
  status.active_binding_ids = [other.binding_id];
  assert.ok("dir" in await ensure(other));
  const initialKey = [...minted].find(([, held]) => held === dir(initial))![0];
  assert.deepEqual(revokes, [{ tokenId: initialKey, held: true }]);
  assert.ok(!existsSync(dir(initial)));
  assert.ok(existsSync(join(dir(other), "profile.json")));
  assert.ok(existsSync(unrelated) && existsSync(link));
  assert.equal(readdirSync(root).length, 3);
});

for (const reason of ["epoch", "policy", "retirement"]) {
  test(`host startup revokes the key for a changed ${reason} before pruning, without minting`, async t => {
    const { service, status, initial, ensure, dir, state, mintedIds, revokes } = fixture(t);
    assert.ok("dir" in await ensure());
    if (reason === "epoch") status.bindings = [{ ...initial, binding_epoch: 3 }];
    if (reason === "policy") status.bindings = [{ ...initial, inbound_policy: "workspace_untrusted" }];
    if (reason === "retirement") status.active_binding_ids = [];
    await service.onHostStarted();
    assert.deepEqual(revokes, [{ tokenId: mintedIds()[0], held: true }]);
    assert.ok(!existsSync(dir()));
    assert.equal(state.mints, 1);
  });
}

for (const [reason, calls, change] of [
  ["signed out", 0, f => f.state.signedIn = false],
  ["signed in as another account", 0, f => f.state.userId = randomUUID()],
  ["offline", 1, f => f.state.revoke = "offline"],
  ["refused", 1, f => f.state.revoke = "principal_not_owned"],
  ["unconfirmed", 1, f => f.state.revoke = "unconfirmed"],
] satisfies [string, number, (f: ReturnType<typeof fixture>) => unknown][]) {
  test(`a retired key stays on disk until the server confirms its revoke (${reason})`, async t => {
    const f = fixture(t);
    assert.ok("dir" in await f.ensure());
    f.status.bindings = [{ ...f.initial, binding_epoch: 3 }];
    change(f);
    await assert.rejects(f.service.onHostStarted(), /waiting to be revoked/);
    assert.equal(f.revokes.length, calls);
    assert.equal(f.sent.filter(c => c.kind === "revoke_agent_token").length, calls);
    assert.ok(existsSync(join(f.dir(), "credential.json")));
    Object.assign(f.state, { signedIn: true, userId: owner, revoke: "accepted" });
    await f.service.onHostStarted();
    assert.deepEqual(f.revokes.at(-1), { tokenId: f.mintedIds()[0], held: true });
    assert.ok(!existsSync(f.dir()));
  });
}

for (const code of ["token_revoked", "token_not_found"] as const) {
  test(`a key the server reports as ${code} is removed`, async t => {
    const { service, status, ensure, dir, state, revokes } = fixture(t);
    assert.ok("dir" in await ensure());
    status.active_binding_ids = [];
    state.revoke = code;
    await service.onHostStarted();
    assert.equal(revokes.length, 1);
    assert.ok(!existsSync(dir()));
  });
}

for (const action of ["startup", "disable"]) {
  test(`a renewed key revokes both the issued key and its latest successor on ${action}`, async t => {
    const { service, status, initial, ensure, dir, minted, mintedIds, revokes } = fixture(t);
    assert.ok("dir" in await ensure());
    const issued = read(join(dir(), "credential.json"));
    const successor = randomUUID();
    minted.set(successor, dir());
    const store = await agentCredentialStore({ target, lineageKey: credentialLineageKey(issued.agent_token), stateDirectory: dir() });
    await store.write({
      version: 1, token: "swm_agt_" + randomBytes(32).toString("base64url"), tokenId: successor,
      principalId: initial.principal_id, runId: issued.run_id, rootTokenId: issued.token_id, generation: 1,
      issuedAt: Date.now(), expiresAt: Date.now() + 3_600_000, horizonExpiresAt: null, successorsRemaining: null, pendingRenewal: null,
    });
    if (action === "startup") {
      status.active_binding_ids = [];
      await service.onHostStarted();
    } else {
      assert.deepEqual(await service.disable(request(initial)), { ok: true });
    }
    assert.deepEqual(revokes, [{ tokenId: mintedIds()[0], held: true }, { tokenId: successor, held: true }]);
    assert.ok(!existsSync(dir()));
  });
}

for (const [kind, contents] of [["malformed", () => "{}"], ["bare", (issued: { agent_token: string }) => issued.agent_token]] as const) {
  test(`a ${kind} key file that names no token keeps its directory`, async t => {
    const { service, status, ensure, dir, revokes } = fixture(t);
    assert.ok("dir" in await ensure());
    writeFileSync(join(dir(), "credential.json"), contents(read(join(dir(), "credential.json"))));
    status.active_binding_ids = [];
    await assert.rejects(service.onHostStarted(), /waiting to be revoked/);
    assert.deepEqual(revokes, []);
    assert.ok(existsSync(join(dir(), "credential.json")));
  });
}

test("a directory that never stored a key is removed without contacting the server", async t => {
  const { service, status, state, ensure, dir, revokes } = fixture(t);
  state.onMint = () => { state.current = false; };
  assert.deepEqual(await ensure(), { code: "account_changed" });
  assert.ok(existsSync(dir()) && !existsSync(join(dir(), "credential.json")));
  state.current = true;
  status.active_binding_ids = [];
  await service.onHostStarted();
  assert.deepEqual(revokes, []);
  assert.ok(!existsSync(dir()));
});

for (const [name, refusal, attempts, warning, action] of [
  ["resume respects a pre-existing off marker", null, 1, "seat_access_failed", "resumeOff"],
  ["returns unchanged before background setup succeeds", null, 1, null],
  ["returns unchanged before background setup fails", null, 2, "seat_access_setup_failed", "failMint"],
  ["recovers from setup failure", "setup_failed", 2, null],
  ["recovers from unavailable binding", "binding_unavailable", 2, null],
  ["stops on host change", "host_changed", 1, "seat_access_host_changed"],
  ["stops on account change", "account_changed", 1, "seat_access_account_changed"],
  ["stops on sign out", "signed_out", 1, "seat_access_signed_out"],
  ["stops on pending revoke", "revoke_pending", 1, "seat_access_revoke_pending"],
  ["stops on disabled access", "not_enabled", 1, "seat_access_failed"],
  ["stops on missing seat", "not_found", 1, "seat_access_failed"],
  ["skips retry after workspace switch", "setup_failed", 1, "seat_access_account_changed", "switch"],
  ["skips retry after explicit disable", "setup_failed", 1, null, "disable"],
  ["skips retry after destroy", "setup_failed", 1, null, "destroy"],
] as const) {
  test(`launch ${name}`, { timeout: 5000 }, async t => {
    const f = fixture(t);
    const stateDir = join(f.data, "host");
    const paths = ensureHostStateDir(stateDir);
    const device = generateHostDeviceIdentity({ deviceGeneration: 1 });
    f.identity.deviceId = f.status.device_id = device.deviceId;
    f.status.bindings = [];
    f.status.active_binding_ids = [];
    f.state.fail = action === "failMint";
    const now = new Date().toISOString();
    writeHostIdentityFile(paths, device);
    writeHostEnrollmentFile(paths, { version: 1, owner_user_id: owner, device_id: device.deviceId, device_generation: 1,
      label: "Local", cloud_url: target.url, relay_url: null, engine_version: null, enrolled_at: now, updated_at: now });
    const frame = { url: DESKTOP_APP_ORIGIN + "/", top: null as unknown };
    frame.top = frame;
    const operationId = randomUUID();
    const principalId = randomUUID();
    const setup = t.mock.method(DesktopSeatAccess.prototype, "ensure");
    if (refusal) setup.mock.mockImplementationOnce(async () => ({ code: refusal }));
    const release = t.mock.method(DesktopSeatTools.prototype, "releaseBinding");
    let interruptedSeat: LocalBindingRecord | undefined;
    const desktop = new DesktopHost({
      config: { apiUrl: target.url, anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" },
      dataDir: f.data, platform: "darwin", getMainFrame: () => frame as never,
      openExternal: () => {}, confirmLocalHostAction: async () => true, autoStartEmbeddedHost: false,
      safeStorage: { isEncryptionAvailable: () => true, encryptString: s => Buffer.from(s), decryptString: b => b.toString() },
      embeddedHost: { ...f.host, stateDir, stop: async () => {} } as never,
      onboardingBrokerIpc: {
        ...f.broker, approveControlKey: async () => assert.fail(),
        addOrUpdateBinding: async (_socket, _token, row) => {
          if (action === "resumeOff" && !interruptedSeat) {
            interruptedSeat = row;
            throw new Error("interrupt launch before local confirmation");
          }
          f.status.bindings.push(row);
          f.status.active_binding_ids.push(row.binding_id);
          return row;
        },
      },
      transport: {
        command: async (...args: Parameters<typeof f.command>) => {
          const cmd = args[1].command;
          if (cmd.kind === "create_and_bind_agent_thread") return {
            status: "accepted", principal: { principal_id: principalId },
            binding: { binding_id: cmd.binding_id, binding_epoch: 2 },
          };
          return f.command(...args);
        },
        read: async () => ({}), disconnect: async () => {},
      } as never,
    });
    try {
      await desktop.accounts.commitSignedInSession({
        accessToken: "owner-session", refreshToken: "refresh", expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: owner, email: "owner@example.com", label: "Owner" },
      });
      desktop.accounts.setActiveWorkspace(workspace);
      const { activeAccount, viewGeneration } = desktop.getAuthStateSnapshot();
      const launch = () => desktop.handleIpc(DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT, { senderFrame: frame } as never, {
        context: { loginId: activeAccount!.loginId, viewGeneration, workspaceId: workspace },
        workspaceId: workspace, name: "Builder", provider: "codex", cwd: stateDir, operationId,
      });
      if (action === "resumeOff") {
        assert.equal((await launch()).ok, false);
        assert.ok(interruptedSeat);
        const dir = f.dir(interruptedSeat);
        seedPlacement(dir);
        writeFileSync(join(dir, ".desktop-seat-off.json"), "true", { mode: 0o600 });
      }
      const response = await launch();
      assert.equal(response.ok, true, JSON.stringify(response));
      assert.equal(f.state.mints, 0);
      const seat = f.status.bindings[0]!;
      const expected = { ok: true, data: {
        operationId, principalId, name: "Builder", bindingId: seat.binding_id, bindingEpoch: 2,
        deviceId: device.deviceId, deviceGeneration: 1, provider: "codex", workspaceRoot: stateDir,
      } };
      assert.deepEqual(response, expected);
      assert.equal(setup.mock.callCount(), 0);
      t.mock.timers.enable({ apis: ["setTimeout"] });
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(setup.mock.callCount(), 1);
      await setup.mock.calls[0]!.result;
      assert.equal(release.mock.callCount(), 1);
      const warnings = () => desktop.getDebugLogSnapshot().entries
        .filter(entry => entry.action === "seat_access:ensure").map(entry => entry.code);
      if (attempts === 2) assert.deepEqual(warnings(), []);
      if (action === "switch") desktop.accounts.setActiveWorkspace(randomUUID());
      if (action === "disable") {
        const disabled = await desktop.handleIpc(DESKTOP_IPC_CHANNELS.HOST_SET_SEAT_TOOLS, { senderFrame: frame } as never, {
          context: { loginId: activeAccount!.loginId, viewGeneration, workspaceId: workspace },
          principalId, enabled: false,
        });
        assert.deepEqual(disabled, { ok: true, data: { enabled: false } });
      }
      if (action === "destroy") await desktop.destroy();
      t.mock.timers.tick(400);
      assert.equal(setup.mock.callCount(), attempts);
      await setup.mock.calls[attempts - 1]!.result;
      t.mock.timers.tick(1000);
      assert.equal(setup.mock.callCount(), attempts);
      const expectedReleases = action === "disable" ? attempts + 1 : attempts;
      assert.deepEqual(release.mock.calls.map(call => call.arguments[0]), Array(expectedReleases).fill(seat.binding_id));
      if (action === "resumeOff") {
        assert.deepEqual(request(seat), request(interruptedSeat!));
        assert.ok(existsSync(join(f.dir(seat), ".desktop-seat-off.json")));
        assert.equal(f.state.mints, 0);
        assert.equal(f.revokes.length, 0);
      } else {
        assert.equal(f.state.mints, attempts - (refusal ? 1 : 0));
      }
      assert.deepEqual(response, expected);
      assert.equal(existsSync(join(f.dir(seat), "profile.json")), !warning && action !== "destroy" && action !== "disable");
      assert.deepEqual(warnings(), warning ? [warning] : []);
      assert.doesNotMatch(JSON.stringify(desktop.getDebugLogSnapshot()), /sensitive mint failure|seat-access|swm_agt_/);
    } finally {
      if (action !== "destroy") await desktop.destroy();
    }
  });
}

test("launch retry is cancelled before slow list and never clears an off marker or re-mints inside the lock", { timeout: 5000 }, async t => {
  // Part A: ensure({ reenable: false }) directly refuses a marked-off placement without retiring or minting.
  {
    const f = fixture(t);
    const placement = request(f.initial);
    assert.ok("dir" in await f.ensure());
    f.state.revoke = "offline";
    assert.deepEqual(await f.service.disable(placement), { code: "revoke_pending" });
    const off = join(f.dir(), ".desktop-seat-off.json");
    assert.ok(existsSync(off));
    const mintsBefore = f.state.mints;
    const revokesBefore = f.revokes.length;
    assert.deepEqual(await f.service.ensure({ ...placement, reenable: false }), { code: "not_enabled" });
    assert.ok(existsSync(off), "reenable:false must preserve the off marker");
    assert.equal(f.state.mints, mintsBefore, "reenable:false must not re-mint");
    assert.equal(f.revokes.length, revokesBefore, "reenable:false must not retire the off marker");
  }

  // Part B: slow toggle list() cancels the armed retry before awaiting, and a retry already in pre-lock
  // prune() when disable() writes the off marker cannot clear it or re-mint once it enters withFileLock.
  const f = fixture(t);
  const stateDir = join(f.data, "host");
  const paths = ensureHostStateDir(stateDir);
  const device = generateHostDeviceIdentity({ deviceGeneration: 1 });
  f.identity.deviceId = f.status.device_id = device.deviceId;
  f.status.bindings = [];
  f.status.active_binding_ids = [];
  const now = new Date().toISOString();
  writeHostIdentityFile(paths, device);
  writeHostEnrollmentFile(paths, { version: 1, owner_user_id: owner, device_id: device.deviceId, device_generation: 1,
    label: "Local", cloud_url: target.url, relay_url: null, engine_version: null, enrolled_at: now, updated_at: now });
  const frame = { url: DESKTOP_APP_ORIGIN + "/", top: null as unknown };
  frame.top = frame;
  const principalId = randomUUID();
  let nextPrincipalId = principalId;
  let holdPruneStatus = false;
  const pruneEntered = Promise.withResolvers<void>();
  const releasePrune = Promise.withResolvers<void>();
  const desktop = new DesktopHost({
    config: { apiUrl: target.url, anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" },
    dataDir: f.data, platform: "darwin", getMainFrame: () => frame as never,
    openExternal: () => {}, confirmLocalHostAction: async () => true, autoStartEmbeddedHost: false,
    safeStorage: { isEncryptionAvailable: () => true, encryptString: s => Buffer.from(s), decryptString: b => b.toString() },
    embeddedHost: { ...f.host, stateDir, stop: async () => {} } as never,
    onboardingBrokerIpc: {
      ...f.broker,
      getStatus: async (socket) => {
        if (holdPruneStatus) {
          holdPruneStatus = false;
          pruneEntered.resolve();
          await releasePrune.promise;
        }
        return f.broker.getStatus(socket);
      },
      approveControlKey: async () => assert.fail(),
      addOrUpdateBinding: async (_socket, _token, row) => {
        f.status.bindings.push(row);
        f.status.active_binding_ids.push(row.binding_id);
        return row;
      },
    },
    transport: {
      command: async (...args: Parameters<typeof f.command>) => {
        const cmd = args[1].command;
        if (cmd.kind === "create_and_bind_agent_thread") return {
          status: "accepted", principal: { principal_id: nextPrincipalId },
          binding: { binding_id: cmd.binding_id, binding_epoch: 2 },
        };
        return f.command(...args);
      },
      read: async () => ({}), disconnect: async () => {},
    } as never,
  });
  try {
    await desktop.accounts.commitSignedInSession({
      accessToken: "owner-session", refreshToken: "refresh", expiresAt: Math.floor(Date.now() / 1000) + 3600,
      user: { id: owner, email: "owner@example.com", label: "Owner" },
    });
    desktop.accounts.setActiveWorkspace(workspace);
    const { activeAccount, viewGeneration } = desktop.getAuthStateSnapshot();
    const ctx = { loginId: activeAccount!.loginId, viewGeneration, workspaceId: workspace };

    // Scenario 1: slow access.list() during HOST_SET_SEAT_TOOLS(false) cancels armed retry before any await.
    const setupSpy = t.mock.method(DesktopSeatAccess.prototype, "ensure");
    setupSpy.mock.mockImplementationOnce(async () => ({ code: "setup_failed" }));
    const listEntered = Promise.withResolvers<void>();
    const releaseList = Promise.withResolvers<void>();
    const realList = DesktopSeatAccess.prototype.list;
    const listSpy = t.mock.method(DesktopSeatAccess.prototype, "list", async function (this: DesktopSeatAccess) {
      listEntered.resolve();
      await releaseList.promise;
      return realList.call(this);
    });
    const res1 = await desktop.handleIpc(DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT, { senderFrame: frame } as never, {
      context: ctx, workspaceId: workspace, name: "Builder", provider: "codex", cwd: stateDir, operationId: randomUUID(),
    });
    assert.equal(res1.ok, true);
    t.mock.timers.enable({ apis: ["setTimeout"] });
    await new Promise(resolve => setImmediate(resolve));
    await setupSpy.mock.calls[0]!.result;
    assert.equal(setupSpy.mock.callCount(), 1);
    const disablePending = desktop.handleIpc(DESKTOP_IPC_CHANNELS.HOST_SET_SEAT_TOOLS, { senderFrame: frame } as never, {
      context: ctx, principalId, enabled: false,
    });
    await listEntered.promise;
    t.mock.timers.tick(400);
    assert.equal(setupSpy.mock.callCount(), 1, "retry timer must be cancelled before awaiting list()");
    releaseList.resolve();
    assert.deepEqual(await disablePending, { ok: true, data: { enabled: false } });
    assert.equal(f.state.mints, 0);
    listSpy.mock.restore();
    setupSpy.mock.restore();

    // Scenario 2: retry timer fires and pauses inside pre-lock prune() before disable() writes offMarker;
    // when the retry resumes into withFileLock, it must keep offMarker intact and never re-mint.
    t.mock.timers.reset();
    nextPrincipalId = randomUUID();
    const setupSpy2 = t.mock.method(DesktopSeatAccess.prototype, "ensure");
    setupSpy2.mock.mockImplementationOnce(async () => ({ code: "setup_failed" }));
    const res2 = await desktop.handleIpc(DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT, { senderFrame: frame } as never, {
      context: ctx, workspaceId: workspace, name: "Builder2", provider: "codex", cwd: stateDir, operationId: randomUUID(),
    });
    assert.equal(res2.ok, true, JSON.stringify(res2));
    const seat2 = f.status.bindings[f.status.bindings.length - 1]!;
    const dir2 = f.dir(seat2);
    t.mock.timers.enable({ apis: ["setTimeout"] });
    await new Promise(resolve => setImmediate(resolve));
    await setupSpy2.mock.calls[0]!.result;
    // Seed an owned seat directory + credential for seat2 so disable() writes offMarker.
    assert.ok("dir" in await (desktop as unknown as { seatAccess: DesktopSeatAccess }).seatAccess.ensure({
      bindingId: seat2.binding_id, bindingEpoch: seat2.binding_epoch, principalId: seat2.principal_id,
    }));
    const mintsBeforeDisable = f.state.mints;
    holdPruneStatus = true;
    t.mock.timers.tick(400);
    await pruneEntered.promise;
    // Owner disables seat2 while the retry is paused before the lock; keep revoke offline so offMarker stays.
    f.state.revoke = "offline";
    const disable2 = await desktop.handleIpc(DESKTOP_IPC_CHANNELS.HOST_SET_SEAT_TOOLS, { senderFrame: frame } as never, {
      context: ctx, principalId: seat2.principal_id, enabled: false,
    });
    assert.equal(disable2.ok, false);
    const off2 = join(dir2, ".desktop-seat-off.json");
    assert.ok(existsSync(off2), "disable() must write offMarker before releasing lock");
    releasePrune.resolve();
    await setupSpy2.mock.calls[setupSpy2.mock.callCount() - 1]!.result;
    assert.ok(existsSync(off2), "paused launch retry must leave offMarker intact");
    assert.equal(f.state.mints, mintsBeforeDisable, "paused launch retry must not re-mint after disable");
  } finally {
    await desktop.destroy();
  }
});

test("seat tools list shows only live owner-only native placements and their stored key state", async t => {
  const { initial, service, status, ensure, dir } = fixture(t);
  const other = binding("claudeAgent"), effective = binding(), inactive = binding();
  status.bindings.push(other, effective, binding("unknown"), { ...binding(), channel_wake_only: true },
    { ...binding(), inbound_policy: "workspace_untrusted" }, inactive);
  status.active_binding_ids = status.bindings.filter(b => b !== inactive).map(b => b.binding_id);
  status.policy = { ...status.policy, seat_policies: { [effective.principal_id]: {
    inbound_policy: "workspace_untrusted", max_runtime_mode: "approval-required", allowed_workspace_roots: [],
  } } };
  const rows = (enabled: boolean) => [
    { ...request(initial), principalId: initial.principal_id, enabled },
    { ...request(other), principalId: other.principal_id, enabled: false },
  ];
  assert.deepEqual(await service.list(), rows(false));
  assert.ok("dir" in await ensure());
  assert.deepEqual(await service.list(), rows(true));
  writeFileSync(join(dir(), "credential.json"), "{}");
  assert.deepEqual(await service.list(), rows(false));
});

test("seat tools disable marks off before revoke, denies probes immediately and retries on startup", async t => {
  const { service, initial, ensure, dir, state, revokes, mintedIds, calls } = fixture(t);
  const placement = request(initial);
  assert.ok("dir" in await ensure());
  const off = join(dir(), ".desktop-seat-off.json");
  const probe = () => service.ensure({ ...placement, issue: false });
  let markedAtRevoke = false;
  const started = Promise.withResolvers<void>();
  const finish = Promise.withResolvers<void>();
  state.revoke = "offline";
  state.onRevoke = async () => {
    markedAtRevoke = existsSync(off);
    started.resolve();
    await finish.promise;
  };
  const pending = service.disable(placement);
  await started.promise;
  try {
    assert.ok(markedAtRevoke);
    assert.equal(statSync(off).mode & 0o777, 0o600);
    assert.deepEqual(await probe(), { code: "not_enabled" });
    assert.equal(await service.isLive(placement.bindingId, placement.bindingEpoch), false);
    assert.equal((await service.list())[0]!.enabled, false);
  } finally {
    finish.resolve();
  }
  assert.deepEqual(await pending, { code: "revoke_pending" });
  assert.ok(existsSync(off));
  assert.deepEqual(await probe(), { code: "not_enabled" });
  assert.deepEqual(calls, ["members", "acquire_agent_session"]);
  assert.deepEqual(revokes, [{ tokenId: mintedIds()[0], held: true }]);
  state.revoke = "accepted";
  await service.onHostStarted();
  assert.deepEqual(revokes, Array(2).fill({ tokenId: mintedIds()[0], held: true }));
  assert.equal(existsSync(dir()), false);
  assert.equal(state.mints, 1);
});

test("seat tools on waits for the off key to be revoked before exactly one fresh mint", async t => {
  const { service, initial, ensure, dir, state, sent, mintedIds, revokes } = fixture(t);
  assert.ok("dir" in await ensure());
  state.revoke = "offline";
  assert.deepEqual(await service.disable(request(initial)), { code: "revoke_pending" });
  assert.deepEqual(await ensure(), { code: "revoke_pending" });
  assert.equal(state.mints, 1);
  assert.equal((await service.list())[0]!.enabled, false);
  state.revoke = "accepted";
  assert.ok("dir" in await ensure());
  assert.deepEqual(sent.map(c => c.kind), ["mint_agent_token", "revoke_agent_token", "revoke_agent_token",
    "revoke_agent_token", "mint_agent_token"]);
  assert.deepEqual(revokes, Array(3).fill({ tokenId: mintedIds()[0], held: true }));
  assert.equal(read(join(dir(), "credential.json")).token_id, mintedIds()[1]);
  assert.equal((await service.list())[0]!.enabled, true);
});

test("seat tools issuing for another live agent retries marked directories only with valid ownership", async t => {
  const { service, initial, status, state, ensure, dir, revokes } = fixture(t);
  const other = binding();
  status.bindings.push(other);
  status.active_binding_ids.push(other.binding_id);
  assert.ok("dir" in await ensure());
  state.revoke = "offline";
  assert.deepEqual(await service.disable(request(initial)), { code: "revoke_pending" });
  state.revoke = "accepted";
  const foreign = dir(binding());
  mkdirSync(foreign, { mode: 0o700 });
  writeFileSync(join(foreign, ".desktop-seat-off.json"), "true", { mode: 0o600 });
  const link = dir(binding());
  symlinkSync(foreign, link);
  assert.ok("dir" in await ensure(other));
  assert.equal(revokes.length, 2);
  assert.ok(!existsSync(dir()) && existsSync(link) && existsSync(foreign));
});

test("seat tools disable is idempotent without a key and refuses an unowned directory", async t => {
  const { service, initial, ensure, dir, state, revokes } = fixture(t);
  state.fail = true;
  assert.deepEqual(await ensure(), { code: "setup_failed" });
  assert.ok(existsSync(dir()));
  for (let i = 0; i < 2; i++) assert.deepEqual(await service.disable(request(initial)), { ok: true });
  assert.ok(!existsSync(dir()));
  mkdirSync(dir(), { mode: 0o700 });
  assert.deepEqual(await service.disable(request(initial)), { code: "setup_failed" });
  assert.deepEqual(readdirSync(dir()), []);
  assert.deepEqual(revokes, []);
});

test("seat tools on cannot mint for a placement fenced during revoke", async t => {
  const { service, initial, status, state, ensure, dir } = fixture(t);
  assert.ok("dir" in await ensure());
  state.revoke = "offline";
  assert.deepEqual(await service.disable(request(initial)), { code: "revoke_pending" });
  state.revoke = "accepted";
  state.onRevoke = async () => { status.active_binding_ids = []; };
  assert.deepEqual(await ensure(), { code: "binding_unavailable" });
  assert.equal(state.mints, 1);
  assert.ok(!existsSync(dir()));
});

test("a tool probe never prunes or revokes another seat", async t => {
  const { service, status, initial, ensure, dir, revokes, sent } = fixture(t);
  assert.ok("dir" in await ensure());
  const other = binding();
  status.bindings = [other];
  status.active_binding_ids = [other.binding_id];
  assert.deepEqual(await service.ensure({ ...request(other), issue: false }), { code: "not_enabled" });
  assert.deepEqual(revokes, []);
  assert.ok(sent.every(c => c.kind !== "revoke_agent_token"));
  assert.ok(existsSync(join(dir(initial), "credential.json")));
  assert.ok(!existsSync(dir(other)));
});
