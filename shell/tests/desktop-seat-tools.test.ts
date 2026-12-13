import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { test, type TestContext } from "node:test";
import { agentCredentialStore, credentialLineageKey } from "../../src/cloud/agent-credential.js";
import { cloudTarget } from "../../src/cloud/config.js";
import { AGENT_SESSION_KEY_HEADER } from "../../src/cloud/session-contract.js";
import { withFileLock } from "../../src/cloud/storage.js";
import { readSessionContext, writeSessionContext } from "../../src/cloud/session-context.js";
import { provisionSeatAccess, SeatNotEnabled, wakeSeatDir } from "../../src/host/bridge/seat-provisioning.js";
import { BrokerIpcClient } from "../../src/host/broker/ipc.js";
import { generateHostDeviceIdentity } from "../../src/host/broker/crypto.js";
import { createDefaultHostPolicy, getEffectiveSeatPolicy, type LocalBindingRecord } from "../../src/host/broker/policy.js";
import { ensureHostStateDir, writeHostEnrollmentFile, writeHostIdentityFile } from "../../src/host/cli/state.js";
import { buildStableAdvertisedToolName } from "../../src/host/mcp-gateway/index.js";
import { PROVIDER_MCP_DIRECT_TOOLS_HEADER } from "../../src/host/provider-mcp/transport.js";
import { DesktopChannelWake, type ChannelWakeJob } from "../apps/desktop/src/channel-wake.ts";
import { DESKTOP_APP_ORIGIN, DESKTOP_IPC_CHANNELS } from "../apps/desktop/src/constants.ts";
import { createDesktopPreloadApi } from "../apps/desktop/src/preload.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { DesktopOwnerWake } from "../apps/desktop/src/owner-wake.ts";
import { DesktopSeatAccess } from "../apps/desktop/src/seat-access.ts";
import { DesktopSeatTools, SEAT_TOOLS } from "../apps/desktop/src/seat-tools.ts";

const expected = [
  "whoami", "check", "note", "reply", "react", "working_on", "channel_ls", "channel_read", "members",
  "file_get", "memory_search", "memory_get", "todo_list", "todo_read", "todo_queue", "comment_list",
  "todo_comment", "todo_start", "todo_set_state",
];
const names = expected.map(name => "cswarm_" + name).sort();
const loopback = globalThis.fetch;
const key = () => "swm_agt_" + randomBytes(32).toString("base64url");
const read = (path: string) => JSON.parse(readFileSync(path, "utf8"));
const placement = (b: LocalBindingRecord) => ({ bindingId: b.binding_id, bindingEpoch: b.binding_epoch });

async function fixture(t: TestContext) {
  const data = realpathSync(mkdtempSync(join(tmpdir(), "cs-st-")));
  const owner = randomUUID(), workspace = randomUUID(), wakeThread = randomUUID();
  const target = cloudTarget("https://api.commonswarm.example", "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig");
  const stateDir = join(data, "host");
  const paths = ensureHostStateDir(stateDir);
  const device = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const scope = { ownerUserId: owner, deviceId: device.deviceId, deviceGeneration: 1, workspaceId: workspace };
  const now = new Date().toISOString();
  writeHostIdentityFile(paths, device);
  writeHostEnrollmentFile(paths, { version: 1, owner_user_id: owner, device_id: device.deviceId, device_generation: 1,
    label: "Local", cloud_url: target.url, relay_url: null, engine_version: null, enrolled_at: now, updated_at: now });
  const binding = (): LocalBindingRecord => ({
    binding_id: randomUUID(), binding_epoch: 2, workspace_id: workspace, principal_id: randomUUID(),
    engine_env_id: "local", engine_project_id: randomUUID(), engine_thread_id: randomUUID(),
    provider: "codex", inbound_policy: "owner_only",
  });
  const a = binding(), b = binding();
  const base = { owner_user_id: owner, device_id: device.deviceId, device_generation: 1 };
  const status = { ...base, bindings: [a, b], active_binding_ids: [a.binding_id, b.binding_id],
    identity_sas: "test", trusted_control_keys: [], policy: createDefaultHostPolicy() };
  const dir = (seat = a) => wakeSeatDir(join(data, "seat-access"), seat.binding_id, seat.binding_epoch);
  const keys = new Map<string, string>();
  const commands: string[] = [];
  const received: { kind: string; token: string; proof: string | null; workspace: string }[] = [];
  const clock = { now: Date.now() };
  const api = { offline: false, onRead: () => {}, messageId: randomUUID(), unmanaged: false };
  t.mock.method(globalThis, "fetch", async (_url: string, init: RequestInit) => {
    const headers = new Headers(init.headers);
    const token = headers.get("authorization")?.slice(7) ?? "";
    const body = JSON.parse(String(init.body));
    const kind = body.resource ?? body.command?.kind;
    received.push({ kind, token, proof: headers.get(AGENT_SESSION_KEY_HEADER), workspace: body.workspace_id });
    const principal = keys.get(token);
    if (!principal) return Response.json({ error: "unauthorized" }, { status: 401 });
    if (kind === "acquire_agent_session" && api.unmanaged) return Response.json({ error: "session_not_managed" }, { status: 409 });
    if (kind === "members") {
      api.onRead();
      return Response.json({
        agents: [{ name: "Seat", principal_id: principal, owner_user_id: owner }], members: [],
        identity: { credential_valid: true, workspace_id: body.workspace_id, principal_id: principal, owner_user_id: owner },
      });
    }
    if (kind === "signals") return Response.json({
      signals: body.after_id ? [] : [{
        id: api.messageId, workspace_id: workspace, from: owner, from_kind: "user", to: null, to_agent: principal,
        in_reply_to: null, about: null, kind: "note", body: "hello", created_at: now, until: "2099-01-01T00:00:00.000Z",
        sender_owner_relation: "same_owner", channel_id: null,
      }], capabilities: { cursor_after: 1, sender_owner_relation: 1 },
    });
    if (kind === "ack_agent_delivery") return Response.json({ ok: true, status: "accepted", event_ids: [],
      outcome: "observed", signal_ids: body.command.signal_ids, observed_signal_ids: body.command.signal_ids, refused: [] });
    if (kind === "post_signal") return Response.json({ ok: true, status: "accepted", events: [], event_ids: [], signal: {
      id: randomUUID(), workspace_id: workspace, from: principal, from_kind: "agent", to: null, to_agent: null,
      in_reply_to: null, about: null, kind: "note", body: body.command.body, created_at: now, until: null, channel_id: null,
    } });
    return Response.json({ ok: true, status: "accepted", generation: 1 });
  });
  const wake: ChannelWakeJob = { ...base, ...a, thread_id: wakeThread, signal_id: randomUUID(), channel_id: randomUUID() };
  t.mock.method(DesktopChannelWake.prototype, "resolveJob", async (thread: string) => thread === wakeThread ? wake : null);
  const frame = { url: DESKTOP_APP_ORIGIN + "/", top: null as unknown };
  frame.top = frame;
  const desktop = new DesktopHost({
    dataDir: data, platform: "darwin", autoStartEmbeddedHost: false, now: () => clock.now,
    config: { apiUrl: target.url, anonKey: target.anonKey }, getMainFrame: () => frame as never, openExternal: () => {},
    safeStorage: { isEncryptionAvailable: () => true, encryptString: s => Buffer.from(s), decryptString: b => b.toString() },
    embeddedHost: { stateDir, getStatus: () => ({ ...scope, mode: "embedded", state: "running" }),
      getVerifiedOwnerSocketPath: () => paths.ownerSocketPath, getOwnerAuthToken: () => "boot",
      getWakeStateDir: () => join(data, "wake"), reloadWakeSeats: () => {}, stop: async () => {} } as never,
    onboardingBrokerIpc: {
      getStatus: async () => status, approveControlKey: async () => assert.fail(), addOrUpdateBinding: async () => assert.fail(),
      resolveLiveThreadBinding: async (_path, _token, thread) => {
        const row = status.bindings.find(item => item.engine_thread_id === thread);
        return row ? { ...base, binding: { ...row, engine_thread_id: thread } }
          : { ...base, binding: null, private_thread: { engine_thread_id: thread, project_id: "p", canonical_root: data } };
      },
    },
    transport: {
      command: async (_account: unknown, { command }: { command: Record<string, string> }) => {
        commands.push(command.kind!);
        if (command.kind === "revoke_agent_token") {
          if (api.offline) throw new Error("offline " + data);
          return { status: "accepted", event_ids: [randomUUID()] };
        }
        assert.equal(command.kind, "mint_agent_token");
        const token = key();
        keys.set(token, command.principal_id!);
        return { status: "accepted", token_id: randomUUID(), run_id: command.run_id, agent_token: token,
          expires_at: new Date(Date.now() + 3_600_000).toISOString() };
      },
      read: async () => ({}), disconnect: async () => {},
    } as never,
  });
  t.after(async () => { await desktop.destroy(); rmSync(data, { recursive: true, force: true }); });
  const login = async (id: string) => {
    await desktop.accounts.commitSignedInSession({ accessToken: "owner-session", refreshToken: randomUUID(),
      expiresAt: Math.floor(Date.now() / 1000) + 3600, user: { id, email: id + "@example.com", displayName: "Owner" } });
    desktop.accounts.setActiveWorkspace(workspace);
  };
  await login(owner);
  const issuer = await desktop.ensureProviderMcpIssuanceBridge();
  const issue = async (threadId = a.engine_thread_id!, providerSessionId: string = randomUUID()) => {
    const res = await loopback(issuer.endpoint, { method: "POST", headers: {
      authorization: "Bearer " + issuer.authToken, "content-type": "application/json",
    }, body: JSON.stringify({ threadId, providerSessionId }) });
    const value = await res.json();
    assert.equal(res.status, 200, JSON.stringify(value.error));
    return value;
  };
  const enable = async (seat = a) => {
    const access = await desktop["seatAccess"]!.ensure(placement(seat));
    assert.ok("dir" in access, JSON.stringify(access));
    return read(join(dir(seat), "credential.json")).agent_token as string;
  };
  const addConnector = () => {
    const actor = { kind: "local_owner", trustSource: "local_owner_ipc", ...scope, sessionId: "sess",
      localNativeOwnerConfirmed: true, trustedOwnerInteraction: true } as const;
    const gateway = desktop.mcpGateway;
    const connector = gateway.upsertRemoteConnector(actor, {
      name: "linear", endpointUrl: "https://mcp.linear.app/mcp", issuer: "https://linear.app",
    });
    gateway.recordDiscoveredTools(actor, connector.connectorId, [{ toolName: "issues", inputSchema: { type: "object" } }]);
    gateway.setConnectorEnabled(actor, connector.connectorId, true);
    gateway.setToolGrant(actor, connector.connectorId, "issues", "allowed");
    return buildStableAdvertisedToolName(connector, "issues");
  };
  const context = () => {
    const { activeAccount, viewGeneration } = desktop.getAuthStateSnapshot();
    return { loginId: activeAccount!.loginId, workspaceId: workspace, viewGeneration };
  };
  const preload = createDesktopPreloadApi({
    invoke: (channel, payload) => desktop.handleIpc(channel as never, { senderFrame: frame } as never, payload),
    on: () => {}, removeListener: () => {},
  });
  const toggle = (enabled: boolean) => preload.setSeatTools({ context: context(), enabled, principalId: a.principal_id });
  return { desktop, issue, enable, frame, context, preload, toggle, addConnector, a, b, status, commands, keys, received, dir, target, clock, login, wakeThread, api };
}

function mockWakeBroker(t: TestContext, f: Awaited<ReturnType<typeof fixture>>, events: string[] = []) {
  const principalId = f.a.principal_id;
  const broker = { fail: false };
  t.mock.method(BrokerIpcClient.prototype, "connect", async () => {});
  t.mock.method(BrokerIpcClient.prototype, "call", async (method: string, params: { enabled: boolean }) => {
    if (method !== "set_owner_wake") throw new Error("Unexpected IPC method");
    events.push(method + " " + params.enabled);
    if (broker.fail) throw new Error("swm_agt_private");
    f.status.policy = { ...f.status.policy, seat_policies: {
      [principalId]: { ...getEffectiveSeatPolicy(f.status.policy, principalId), owner_wake: params.enabled },
    } };
    return { enabled: params.enabled };
  });
  return broker;
}

test("only successful channel_member_add relays refresh channel admission", async t => {
  const { desktop, preload, context } = await fixture(t);
  const refresh = t.mock.method(desktop["channelWake"]!, "refreshInBackground", () => {});
  const relay = (kind: string) => preload.command({
    context: context(), commandId: randomUUID(), workspaceId: context().workspaceId, command: { kind },
  });
  const result = { status: "accepted", event_ids: [] };
  const command = t.mock.method(desktop["connection"], "command", async () => result);
  assert.deepEqual(await relay("channel_member_remove"), { ok: true, data: result });
  assert.equal(refresh.mock.callCount(), 0);
  assert.deepEqual(await relay("channel_member_add"), { ok: true, data: result });
  assert.equal(refresh.mock.callCount(), 1);
  refresh.mock.mockImplementation(() => { throw new Error("refresh unavailable"); });
  assert.deepEqual(await relay("channel_member_add"), { ok: true, data: result });
  assert.equal(refresh.mock.callCount(), 2);
  command.mock.mockImplementation(async () => { throw new Error("offline"); });
  assert.equal((await relay("channel_member_add")).ok, false);
  assert.equal(refresh.mock.callCount(), 2);
});

type Issued = { endpoint: string; authorizationHeader: string };
async function rpc(session: Issued, name?: string, args = {}, direct = false) {
  const res = await loopback(session.endpoint, { method: "POST", headers: {
    authorization: session.authorizationHeader, "content-type": "application/json", accept: "application/json, text/event-stream",
    ...(direct ? { [PROVIDER_MCP_DIRECT_TOOLS_HEADER]: "1" } : {}),
  }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: name ? "tools/call" : "tools/list",
    params: name ? { name, arguments: args } : {} }) });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}
async function list(session: Issued, direct = false) {
  const { status, body } = await rpc(session, undefined, {}, direct);
  assert.equal(status, 200);
  return body.result.tools.map((tool: { name: string }) => tool.name).sort();
}
async function denied(session: Issued, name = "cswarm_whoami", direct = false) {
  const { status, body } = await rpc(session, name, {}, direct);
  assert.equal(status, 403, name);
  assert.equal(body.error.data.code, "tool_denied");
}
async function call(session: Issued, name = "cswarm_whoami", args = {}) {
  const { status, body } = await rpc(session, name, args);
  assert.equal(status, 200, JSON.stringify(body.error));
  assert.ok(!body.result.isError, JSON.stringify(body.result));
  return JSON.parse(body.result.content[0].text);
}

test("two threads send their own seat key and managed proof, sharing one setup per token", async t => {
  const f = await fixture(t);
  const tokenA = await f.enable(), tokenB = await f.enable(f.b);
  const ensure = t.mock.method(DesktopSeatAccess.prototype, "ensure");
  const a = await f.issue(), b = await f.issue(f.b.engine_thread_id!);
  assert.notEqual(a.authorizationHeader, b.authorizationHeader);
  assert.deepEqual(await Promise.all([list(a), list(a)]), [names, names]);
  assert.equal(ensure.mock.callCount(), 1);
  assert.deepEqual(await list(a), names);
  for (const [session, seat, token] of [[a, f.a, tokenA], [b, f.b, tokenB]] as const) {
    const proof = read(join(f.dir(seat), "session.json")).session_key;
    assert.equal((await call(session)).principal_id, seat.principal_id);
    assert.deepEqual(f.received.at(-1), { kind: "members", token, proof, workspace: seat.workspace_id });
    await call(session, "cswarm_note", { body: "hello", request_id: randomUUID() });
    assert.deepEqual(f.received.at(-1), { kind: "post_signal", token, proof, workspace: seat.workspace_id });
  }
  const other = randomUUID();
  await call(a, "cswarm_whoami", { workspace_id: other });
  assert.equal(f.received.at(-1)?.workspace, other);
  assert.equal(f.received.at(-1)?.token, tokenA);
  const count = f.received.length;
  assert.equal((await rpc(a, "cswarm_whoami", { principal_id: f.b.principal_id })).status, 403);
  assert.equal(f.received.length, count);
  await call(a, "cswarm_check");
  // The next call waits for the in-memory transport's deferred cursor commit.
  await call(a);
  assert.equal(read(join(f.dir(), "check.json")).cursor.id, f.api.messageId);
  assert.equal(f.received.find(row => row.kind === "signals")?.proof, read(join(f.dir(), "session.json")).session_key);
  assert.deepEqual(ensure.mock.calls.map(c => c.arguments[0]), [f.a, f.b].map(seat => ({ ...placement(seat), issue: false })));
  assert.equal(f.commands.length, 2);
  assert.equal(f.received.filter(r => r.kind === "renew_agent_session").length, 2);
  await list(await f.issue());
  assert.equal(ensure.mock.callCount(), 3);
});

test("the seat's latest renewal stays in use and missing proof never falls back to CLI state", async t => {
  const f = await fixture(t);
  const original = await f.enable();
  const issued = read(join(f.dir(), "credential.json"));
  const store = await agentCredentialStore({ target: f.target, lineageKey: credentialLineageKey(original), stateDirectory: f.dir() });
  const successor = key();
  f.keys.set(successor, f.a.principal_id);
  await store.write({ version: 1, token: successor, tokenId: randomUUID(), generation: 1, rootTokenId: issued.token_id,
    principalId: f.a.principal_id, runId: issued.run_id, issuedAt: Date.now(), expiresAt: Date.now() + 3_600_000,
    horizonExpiresAt: null, successorsRemaining: null, pendingRenewal: null });
  const session = await f.issue();
  await call(session);
  assert.equal(f.received.at(-1)?.token, successor);
  rmSync(join(f.dir(), "session.json"));
  const count = f.received.length;
  const result = await rpc(session, "cswarm_whoami");
  assert.ok(result.body.result?.isError || result.status === 403);
  assert.equal(f.received.length, count);
});

test("only v1 seat tools are advertised and callable, never in the direct subset", async t => {
  assert.deepEqual(SEAT_TOOLS, expected);
  const f = await fixture(t);
  await f.enable();
  const session = await f.issue();
  assert.deepEqual(await list(session), names);
  assert.deepEqual(await list(session, true), []);
  await denied(session, "cswarm_whoami", true);
  for (const tool of ["ask", "asks_open", "file_put", "memory_save", "object_read", "check_answerable", "todo_create", "todo_assign", "seat_admin"]) {
    await denied(session, tool);
    await denied(session, "cswarm_" + tool);
  }
  await denied(session, "cswarm_cswarm_whoami");
});

for (const off of [false, true]) {
  test(`no issuance during list, call, provider wake, channel wake or private thread resolution (${off ? "off" : "absent"})`, async t => {
    const f = await fixture(t);
    if (off) {
      await f.enable();
      f.api.offline = true;
      assert.deepEqual(await f.desktop["seatAccess"]!.disable(placement(f.a)), { code: "revoke_pending" });
      f.commands.length = f.received.length = 0;
    }
    const connector = f.addConnector();
    const ensure = t.mock.method(DesktopSeatAccess.prototype, "ensure");
    for (const session of [await f.issue(), await f.issue(f.a.engine_thread_id!, "wake-" + randomUUID())]) {
      assert.deepEqual(await list(session), [connector]);
      await denied(session);
    }
    assert.equal(ensure.mock.callCount(), 2);
    for (const call of ensure.mock.calls) assert.deepEqual(await call.result, { code: "not_enabled" });
    const wake = await f.issue(f.wakeThread);
    assert.equal(wake.channelWakeOnly, true);
    assert.deepEqual(await list(wake), ["cswarm_check", "cswarm_reply"]);
    assert.deepEqual(await f.issue(randomUUID()), { disposition: "owner_private" });
    assert.equal(ensure.mock.callCount(), 2);
    assert.deepEqual(f.commands, []);
    assert.deepEqual(f.received, []);
    assert.equal(existsSync(f.dir()), off);
  });
}

test("a leftover mint journal cannot restart issuance on a provider request", async t => {
  const f = await fixture(t);
  await f.enable();
  rmSync(join(f.dir(), "credential.json"));
  assert.ok(existsSync(join(f.dir(), "mint.json")));
  f.commands.length = f.received.length = 0;
  const session = await f.issue();
  await denied(session);
  assert.deepEqual(await list(session), []);
  assert.deepEqual(f.commands, []);
  assert.deepEqual(f.received, []);
  assert.ok(!existsSync(join(f.dir(), "credential.json")));
});

test("existing access cannot mint if the credential disappears inside the provisioning lock", async t => {
  const f = await fixture(t);
  await f.enable();
  const dir = f.dir();
  const credential = join(dir, "credential.json");
  rmSync(join(dir, "mint.json"));
  await assert.rejects(provisionSeatAccess({
    issue: false, dir, target: f.target, binding: f.a, ownerId: f.status.owner_user_id, deviceId: f.status.device_id,
    assertCurrent: () => rmSync(credential, { force: true }),
    ownerToken: async () => assert.fail(), fetcher: async () => assert.fail(),
  }), SeatNotEnabled);
  assert.ok(!existsSync(join(dir, "mint.json")));
});

test("the gateway bounds seat results and never echoes oversized content", async t => {
  const f = await fixture(t);
  const session = await f.issue();
  t.mock.method(DesktopSeatTools.prototype, "call", async () => ({
    content: [{ type: "text", text: "sensitive".repeat(16_384) }],
  }));
  const result = await rpc(session, "cswarm_file_get");
  assert.equal(result.status, 413);
  assert.equal(result.body.error.data.code, "response_too_large");
  assert.doesNotMatch(JSON.stringify(result), /sensitive/);
});

test("an unexpected setup failure leaves connectors usable and errors private", async t => {
  const f = await fixture(t);
  const connector = f.addConnector();
  t.mock.method(DesktopSeatAccess.prototype, "ensure", async () => { throw new Error(f.dir() + " swm_agt_private"); });
  const session = await f.issue();
  assert.deepEqual(await list(session), [connector]);
  const result = await rpc(session, "cswarm_whoami");
  assert.equal(result.status, 403);
  assert.doesNotMatch(JSON.stringify([result, f.desktop.getDebugLogSnapshot()]), /seat-access|swm_agt_private/);
});

for (const policy of ["workspace_untrusted", "channel_wake_only", "effective"] as const) {
  test(`${policy} denies seat list and call even with an existing key and cached client`, async t => {
    const f = await fixture(t);
    await f.enable();
    const warm = await f.issue();
    assert.deepEqual(await list(warm), names);
    if (policy === "effective") f.status.policy = { ...f.status.policy, seat_policies: {
      [f.a.principal_id]: { inbound_policy: "workspace_untrusted", max_runtime_mode: "approval-required", allowed_workspace_roots: [] },
    } };
    else f.status.bindings[0] = policy === "channel_wake_only"
      ? { ...f.a, channel_wake_only: true } : { ...f.a, inbound_policy: "workspace_untrusted" };
    for (const session of [warm, await f.issue()]) {
      assert.deepEqual(await list(session), []);
      await denied(session);
    }
  });
}

for (const reason of ["epoch", "revoked", "expired", "sign-out", "account switch"] as const) {
  test(`${reason} fences the next call and releases the cached seat`, async t => {
    const f = await fixture(t);
    await f.enable();
    const session = await f.issue();
    await call(session);
    const close = t.mock.method(DesktopSeatTools.prototype, "release");
    const before = f.received.length;
    if (reason === "epoch") f.status.bindings[0] = { ...f.a, binding_epoch: 3 };
    if (reason === "revoked") f.desktop.mcpGateway.revokeProviderTokensByMatch({ threadId: f.a.engine_thread_id! });
    if (reason === "expired") f.clock.now = session.expiresAtMs;
    if (reason === "sign-out") await f.desktop.accounts.signOutAll();
    if (reason === "account switch") await f.login(randomUUID());
    assert.equal((await rpc(session, "cswarm_whoami")).status, 401);
    assert.equal((await rpc(session)).status, 401);
    assert.equal(close.mock.callCount(), 1);
    assert.equal(f.received.length, before);
  });
}

test("a binding changed during a read cannot receive its result", async t => {
  const f = await fixture(t);
  await f.enable();
  const session = await f.issue();
  await list(session);
  f.api.onRead = () => { f.status.bindings[0] = { ...f.a, binding_epoch: 3 }; };
  const result = await rpc(session, "cswarm_whoami");
  assert.equal(result.status, 401);
  assert.ok(!JSON.stringify(result).includes(f.a.principal_id));
});

test("a binding changed while seat tools are listed cannot receive the list", async t => {
  const f = await fixture(t);
  await f.enable();
  const session = await f.issue();
  f.api.onRead = () => { f.status.bindings[0] = { ...f.a, binding_epoch: 3 }; };
  const result = await rpc(session);
  assert.equal(result.status, 401);
  assert.ok(!JSON.stringify(result).includes("cswarm_"));
});

for (const change of ["another seat's session", "a session without proof"] as const) {
  test(`a connected seat never presents ${change}`, async t => {
    const f = await fixture(t);
    const token = await f.enable();
    await f.enable(f.b);
    const session = await f.issue();
    await call(session);
    const proof = f.received.findLast(r => r.token === token && r.proof)?.proof;
    assert.ok(proof);
    const path = join(f.dir(), "session.json");
    if (change === "another seat's session") copyFileSync(join(f.dir(f.b), "session.json"), path);
    else await writeSessionContext(path, { ...await readSessionContext(path), generation: 0 });
    const before = f.received.length;
    const result = await rpc(session, "cswarm_whoami");
    assert.ok(result.status !== 200 || result.body.result.isError, JSON.stringify(result.body));
    assert.deepEqual(f.received.slice(before).filter(r => r.token === token && r.proof !== proof), []);
  });
}

test("a provider request never turns management on with the owner's credential", async t => {
  const f = await fixture(t);
  await f.enable();
  rmSync(join(f.dir(), "session.json"));
  f.api.unmanaged = true;
  const before = f.received.length;
  const session = await f.issue();
  assert.ok(!(await list(session)).some((name: string) => name.startsWith("cswarm_")));
  await denied(session);
  const sent = f.received.slice(before).map(r => r.kind);
  assert.ok(sent.includes("acquire_agent_session"));
  assert.ok(!sent.includes("enable_agent_management"));
  assert.deepEqual(f.commands, ["mint_agent_token"]);
});

test("channel inspection skips a switch for a stale placement or an existing channel binding", async t => {
  const f = await fixture(t);
  const wake = f.desktop["channelWake"]!;
  await wake.refresh();
  const command = t.mock.method(f.desktop["connection"], "command");
  const current = { ...placement(f.a), principalId: f.a.principal_id };
  let status = f.status;
  t.mock.method(BrokerIpcClient.prototype, "connect", async () => {});
  t.mock.method(BrokerIpcClient.prototype, "call", async () => status);
  for (const stale of [{ bindingId: randomUUID() }, { bindingEpoch: 3 }, { principalId: randomUUID() }]) {
    await wake.inspectOwnerSwitch({ ...current, ...stale });
  }
  status = { ...f.status, owner_user_id: randomUUID() };
  await wake.inspectOwnerSwitch(current);
  status = { ...f.status, bindings: [{ ...f.a, channel_wake_only: true }] };
  await wake.inspectOwnerSwitch(current);
  assert.equal(command.mock.callCount(), 0);
});

for (const mode of ["tools", "wake", "inspect failure", "mark failure", "not admitted"] as const) {
  test(`channel inspection before owner switch success (${mode})`, async t => {
    const f = await fixture(t);
    const events: string[] = [];
    await f.desktop["channelWake"]!.refresh();
    let offline = mode === "inspect failure";
    t.mock.method(BrokerIpcClient.prototype, "connect", async () => {});
    t.mock.method(BrokerIpcClient.prototype, "call", async (method: string, params: Record<string, unknown>) => {
      if (method === "status") return { ...f.status, active_binding_ids: [f.a.binding_id], verified_channel_wake_providers: ["codex"] };
      if (method === "set_owner_wake") return { enabled: params.enabled };
      assert.equal(method, "mark_channel_exposed");
      assert.equal(params.binding_id, f.a.binding_id);
      assert.equal(params.binding_epoch, f.a.binding_epoch);
      if (mode === "mark failure") throw new Error("binding changed");
      await new Promise<void>(resolve => setImmediate(resolve));
      events.push("marked");
      return { ...f.a, channel_exposed: true };
    });
    const connection = f.desktop["connection"];
    const command = connection.command.bind(connection);
    t.mock.method(connection, "command", async (...args: Parameters<typeof command>) => {
      const input = args[1].command;
      if (input.kind !== "reconcile_channel_wake_policy") return command(...args);
      assert.equal(input.action, "inspect");
      assert.equal(input.binding_id, f.a.binding_id);
      events.push("inspect");
      if (offline) throw new Error("offline");
      return { admitted: mode !== "not admitted" };
    });
    const result = mode === "wake"
      ? await f.preload.setOwnerWake({ context: f.context(), enabled: true, principalId: f.a.principal_id })
      : await f.toggle(true);
    if (mode === "mark failure") {
      assert.equal(result.ok, false);
      return;
    }
    assert.deepEqual(result, { ok: true, data: { enabled: true } });
    assert.deepEqual(events, mode === "tools" || mode === "wake" ? ["inspect", "marked"] : ["inspect"]);
    assert.equal((await f.desktop["seatAccess"]!.list())[0]?.enabled, true);
    events.length = 0;
    if (mode === "inspect failure") {
      offline = false;
      await f.desktop["channelWake"]!.refresh(false);
      assert.deepEqual(events, ["inspect", "marked"]);
      const toolsEnabled = f.desktop["channelWake"]!["toolsEnabled"]!;
      assert.equal(await toolsEnabled(f.a), true);
      assert.equal(await toolsEnabled(f.b), false);
      assert.equal(await toolsEnabled({ ...f.a, binding_id: randomUUID() }), false);
      assert.equal(await toolsEnabled({ ...f.a, binding_epoch: f.a.binding_epoch + 1 }), false);
    }
    if (mode === "tools") {
      assert.equal((await f.toggle(false)).ok, true);
      assert.deepEqual(events, []);
    }
  });
}

test("seat tools IPC projects only public row state and refreshes all live clients and cached refusals", async t => {
  const f = await fixture(t);
  mockWakeBroker(t, f);
  const listRows = () => f.preload.listSeatTools({ context: f.context() });
  const expectedRows = (enabled: boolean) => ({ ok: true, data: { rows: [
    { principalId: f.a.principal_id, enabled, wake: false }, { principalId: f.b.principal_id, enabled: false, wake: false },
  ] } });
  const sessions = [await f.issue(), await f.issue()];
  for (const session of sessions) assert.deepEqual(await list(session), []);
  assert.deepEqual(await listRows(), expectedRows(false));
  assert.deepEqual(f.commands, []);
  assert.deepEqual(await f.toggle(true), { ok: true, data: { enabled: true } });
  assert.deepEqual(f.commands, ["mint_agent_token"]);
  assert.deepEqual(await listRows(), expectedRows(true));
  for (const session of sessions) {
    assert.deepEqual(await list(session), names);
    assert.equal((await call(session)).principal_id, f.a.principal_id);
  }
  const release = t.mock.method(DesktopSeatTools.prototype, "releaseBinding");
  f.api.offline = true;
  const result = await f.toggle(false);
  assert.equal(!result.ok && result.error.code, "revoke_pending");
  assert.deepEqual(await listRows(), expectedRows(false));
  const before = f.received.length;
  for (const session of sessions) {
    await denied(session);
    assert.deepEqual(await list(session), []);
  }
  assert.equal(f.received.length, before);
  const failed = await f.toggle(true);
  assert.equal(!failed.ok && failed.error.code, "revoke_pending");
  assert.deepEqual(f.commands, ["mint_agent_token", "revoke_agent_token", "revoke_agent_token"]);
  f.api.offline = false;
  assert.deepEqual(await f.toggle(true), { ok: true, data: { enabled: true } });
  for (const session of sessions) assert.deepEqual(await list(session), names);
  assert.deepEqual(await f.toggle(false), { ok: true, data: { enabled: false } });
  assert.equal(existsSync(f.dir()), false);
  assert.deepEqual(release.mock.calls.map(c => c.arguments), Array(4).fill([f.a.binding_id]));
  assert.doesNotMatch(JSON.stringify([result, failed, f.desktop.getDebugLogSnapshot()]), /cs-st-|seat-access|swm_agt_/);
});

test("seat tools IPC refuses forged placements, unknown agents, stale accounts and untrusted frames", async t => {
  const f = await fixture(t);
  const context = f.context();
  const expectRefused = async (response: ReturnType<DesktopHost["handleIpc"]>, code: string) => {
    const result = await response;
    assert.equal(!result.ok && result.error.code, code);
  };
  const { HOST_LIST_SEAT_TOOLS: read, HOST_SET_SEAT_TOOLS: write, HOST_SET_OWNER_WAKE: wake } = DESKTOP_IPC_CHANNELS;
  const send = (channel: typeof read | typeof write | typeof wake, fields = {}, frame = f.frame) =>
    f.desktop.handleIpc(channel, { senderFrame: frame } as never, {
      context, ...(channel !== read ? { principalId: f.a.principal_id, enabled: true } : {}), ...fields,
    });
  for (const channel of [read, write, wake]) {
    await expectRefused(send(channel, { bindingId: f.b.binding_id }), "unknown_field");
    await expectRefused(send(channel, { context: { ...context, extra: true } }), "unknown_field");
    await expectRefused(send(channel, { context: { ...context, loginId: randomUUID() } }), "account_changed");
    await expectRefused(send(channel, { context: { ...context, viewGeneration: context.viewGeneration + 1 } }), "account_changed");
    await expectRefused(send(channel, {}, { ...f.frame }), "untrusted_frame");
  }
  for (const channel of [write, wake]) {
    await expectRefused(send(channel, { enabled: 1 }), "invalid_payload");
    await expectRefused(send(channel, { principalId: randomUUID() }), "not_found");
  }
  f.status.active_binding_ids = [f.b.binding_id];
  await expectRefused(send(write), "not_found");
  await f.login(randomUUID());
  for (const channel of [read, write, wake]) await expectRefused(send(channel, { context: f.context() }), "host_changed");
  await f.desktop.accounts.signOutAll();
  await expectRefused(send(write), "signed_out");
  assert.deepEqual(f.commands, []);
});

test("seat tools IPC rechecks the pinned view and agent after asynchronous lookup", async t => {
  const f = await fixture(t);
  const access = f.desktop["seatAccess"]!;
  const listRows = access.list.bind(access);
  const change = t.mock.method(access, "list", async () => {
    const rows = await listRows();
    f.status.bindings[0] = { ...f.a, principal_id: randomUUID() };
    return rows;
  });
  const rebound = await f.toggle(true);
  assert.equal(!rebound.ok && rebound.error.code, "binding_unavailable");
  f.status.bindings[0] = f.a;
  change.mock.mockImplementation(async () => {
    const rows = await listRows();
    f.desktop.accounts.setActiveWorkspace(randomUUID());
    return rows;
  });
  const stale = await f.toggle(true);
  assert.equal(!stale.ok && stale.error.code, "account_changed");
  assert.deepEqual(f.commands, []);
});

test("seat tools release closes just the changed binding and preserves another agent's client", async t => {
  const f = await fixture(t);
  mockWakeBroker(t, f);
  await f.enable();
  await f.enable(f.b);
  const first = await f.issue(), second = await f.issue(f.b.engine_thread_id!);
  assert.deepEqual(await list(first), names);
  assert.deepEqual(await list(second), names);
  const ensure = t.mock.method(DesktopSeatAccess.prototype, "ensure");
  const clients = f.desktop["seatTools"]["clients"];
  const connected = await Promise.all([...clients.values()].map(entry => entry.pending));
  const closes = connected.map(client => t.mock.method(client!, "close"));
  assert.deepEqual(await f.toggle(false), { ok: true, data: { enabled: false } });
  assert.deepEqual(closes.map(close => close.mock.callCount()), [1, 0]);
  assert.equal(clients.size, 1);
  assert.deepEqual(await list(second), names);
  assert.equal(ensure.mock.callCount(), 0);
  await denied(first);
  assert.deepEqual(await list(first), []);
});

test("seat tools IPC hides unexpected failures and releases even on thrown errors", async t => {
  const f = await fixture(t);
  const release = t.mock.method(DesktopSeatTools.prototype, "releaseBinding");
  const fail = async () => { throw Object.assign(new Error(f.dir() + " swm_agt_private"), { code: "secret_detail" }); };
  t.mock.method(DesktopSeatAccess.prototype, "ensure", fail);
  t.mock.method(DesktopSeatAccess.prototype, "disable", fail);
  for (const enabled of [true, false]) {
    const result = await f.toggle(enabled);
    assert.equal(!result.ok && result.error.code, "setup_failed");
    assert.doesNotMatch(JSON.stringify([result, f.desktop.getDebugLogSnapshot()]), /cs-st-|swm_agt_private|secret_detail/);
  }
  assert.deepEqual(release.mock.calls.map(c => c.arguments), [[f.a.binding_id], [f.a.binding_id]]);
  assert.deepEqual(f.commands, []);
});

test("turning tools off during a call withholds its result", async t => {
  const f = await fixture(t);
  await f.enable();
  const session = await f.issue();
  await call(session);
  f.api.onRead = () => writeFileSync(join(f.dir(), ".desktop-seat-off.json"), "true", { mode: 0o600 });
  const result = await rpc(session, "cswarm_whoami");
  assert.equal(result.status, 403);
  assert.equal(result.body.error.data.code, "tool_denied");
  assert.ok(!JSON.stringify(result).includes(f.a.principal_id));
});

test("wake IPC enables tools before granting, and tools Off withdraws before disabling even on IPC failure", async t => {
  const f = await fixture(t);
  const events: string[] = [];
  const access = f.desktop["seatAccess"]!;
  const ensure = access.ensure.bind(access), disable = access.disable.bind(access);
  t.mock.method(access, "ensure", async (input: Parameters<typeof ensure>[0]) => {
    events.push(input.issue === false ? "refresh" : "issue");
    return ensure(input);
  });
  t.mock.method(access, "disable", async (input: Parameters<typeof disable>[0]) => {
    events.push("disable");
    return disable(input);
  });
  const principalId = f.a.principal_id;
  const broker = mockWakeBroker(t, f, events);
  const set = (enabled: boolean) => f.preload.setOwnerWake({ context: f.context(), principalId, enabled });
  const row = async () => {
    const result = await f.preload.listSeatTools({ context: f.context() });
    assert.ok(result.ok);
    return result.data.rows[0];
  };
  assert.deepEqual(await set(true), { ok: true, data: { enabled: true } });
  assert.deepEqual(events, ["issue", "set_owner_wake true", "refresh"]);
  assert.deepEqual(await row(), { principalId, enabled: true, wake: true });
  assert.deepEqual(await set(false), { ok: true, data: { enabled: false } });
  assert.equal(await access.ownerWakeConsent({ ...placement(f.a), principalId }, "read"), false);
  assert.deepEqual(await row(), { principalId, enabled: true, wake: false });
  assert.deepEqual(await set(true), { ok: true, data: { enabled: true } });
  assert.equal(events.filter(event => event === "issue").length, 1);
  broker.fail = true;
  events.length = 0;
  const off = await f.toggle(false);
  assert.equal(!off.ok && off.error.code, "revoke_pending");
  assert.equal(events[0], "set_owner_wake false");
  assert.ok(events.includes("disable"));
  assert.deepEqual(await row(), { principalId, enabled: false, wake: false });
  assert.deepEqual(f.commands, ["mint_agent_token", "revoke_agent_token"]);
  const wake = f.desktop["ownerWake"]!;
  await wake.refresh();
  assert.equal(getEffectiveSeatPolicy(f.status.policy, principalId).owner_wake, true);
  broker.fail = false;
  await wake.refresh();
  assert.equal(getEffectiveSeatPolicy(f.status.policy, principalId).owner_wake, false);
  assert.equal(existsSync(f.dir()), false);
  broker.fail = true;
  const refused = await set(false);
  assert.equal(!refused.ok && refused.error.code, "setup_failed");
  assert.doesNotMatch(JSON.stringify(refused), /swm_agt_private/);
});

test("consent reads wait for placement retirement under the Tools lock", async t => {
  const f = await fixture(t);
  const access = f.desktop["seatAccess"]!;
  const p = { ...placement(f.a), principalId: f.a.principal_id };
  await f.enable();
  await access.ownerWakeConsent(p, "write");
  let reading: Promise<boolean>;
  await withFileLock(dirname(f.dir()), basename(f.dir()), async () => {
    reading = access.ownerWakeConsent(p, "read");
    // Other placements can still progress while this one is locked.
    await f.enable(f.b);
    rmSync(f.dir(), { recursive: true });
  });
  assert.equal(await reading!, false);
});

test("wake consent cannot create a placement, cross principals or outlive Tools", async t => {
  const f = await fixture(t);
  const access = f.desktop["seatAccess"]!;
  const p = { ...placement(f.a), principalId: f.a.principal_id };
  await assert.rejects(access.ownerWakeConsent(p, "write"), { code: "not_enabled" });
  assert.equal(existsSync(f.dir()), false);
  await f.enable();
  await access.ownerWakeConsent(p, "write");
  assert.equal(await access.ownerWakeConsent({ ...p, principalId: f.b.principal_id }, "read"), false);
  f.api.offline = true;
  assert.deepEqual(await access.disable(p), { code: "revoke_pending" });
  await assert.rejects(access.ownerWakeConsent(p, "write"), { code: "not_enabled" });
  f.api.offline = false;
  assert.deepEqual(await access.disable(p), { ok: true });
  assert.equal(await access.ownerWakeConsent(p, "read"), false);
  await access.ownerWakeConsent(p, "remove");
  assert.equal(existsSync(f.dir()), false);
});

for (const scenario of ["restart", "restart on new epoch", "live re-placement"] as const) {
  test(`wake consent stays with its exact Tools placement (${scenario})`, async t => {
    let restarted: DesktopOwnerWake | undefined;
    t.after(() => restarted?.stop());
    const f = await fixture(t);
    mockWakeBroker(t, f);
    const principalId = f.a.principal_id;
    const host = f.desktop.embeddedHost!, access = f.desktop["seatAccess"]!;
    const seats = () => read(join(host.getWakeStateDir()!, "wake-seats.json")).seats;
    const wake = f.desktop["ownerWake"]!;
    await f.enable();
    assert.deepEqual(await wake.set({ ...placement(f.a), principalId, enabled: true }), { enabled: true });
    await wake.refresh();
    assert.equal(seats().length, 1);
    if (scenario !== "live re-placement") {
      wake.stop();
      assert.deepEqual(seats(), []);
      restarted = new DesktopOwnerWake(host, access);
    }
    if (scenario !== "restart") {
      const next = { ...f.a, binding_epoch: f.a.binding_epoch + 1 };
      f.status.bindings[0] = next;
      // Retain the old directory and its consent while the key waits for revocation.
      f.api.offline = true;
      await f.enable(next);
      assert.ok(existsSync(f.dir()));
      assert.equal(await access.isLive(next.binding_id, next.binding_epoch), true);
    }
    await (restarted ?? wake).refresh();
    const enabled = scenario === "restart";
    assert.equal(getEffectiveSeatPolicy(f.status.policy, principalId).owner_wake, enabled);
    assert.deepEqual(seats().map((seat: LocalBindingRecord) => seat.binding_epoch), enabled ? [f.a.binding_epoch] : []);
  });
}

test("an unavailable wake cannot issue a key, even via direct IPC", async t => {
  const f = await fixture(t);
  f.status.bindings[0] = { ...f.a, engine_thread_id: null };
  const context = f.context(), principalId = f.a.principal_id;
  const result = await f.preload.listSeatTools({ context });
  assert.ok(result.ok);
  assert.deepEqual(result.data.rows[0], { principalId, enabled: false, wake: null });
  const refused = await f.preload.setOwnerWake({ context, principalId, enabled: true });
  assert.equal(!refused.ok && refused.error.code, "binding_unavailable");
  assert.deepEqual(f.commands, []);
});

test("wake Off uses the broker's exact upper-case policy key", async t => {
  const f = await fixture(t);
  const principalId = "ABCDEFAB-CAFE-4BAD-81DE-ABCDEFABCDEF";
  f.status.bindings[0] = { ...f.a, principal_id: principalId };
  f.status.policy = { ...f.status.policy, seat_policies: {
    [principalId]: { ...getEffectiveSeatPolicy(f.status.policy, principalId), owner_wake: true },
  } };
  const calls: unknown[] = [];
  t.mock.method(BrokerIpcClient.prototype, "connect", async () => {});
  t.mock.method(BrokerIpcClient.prototype, "call", async (method: string, params: { principal_id: string }) => {
    if (method !== "set_owner_wake") throw new Error("Unexpected IPC method");
    calls.push(params);
    const { [params.principal_id]: removed, ...seat_policies } = f.status.policy.seat_policies;
    f.status.policy = { ...f.status.policy, seat_policies };
    return { enabled: false };
  });
  const context = f.context();
  assert.deepEqual(await f.preload.setOwnerWake({ context, principalId, enabled: false }), { ok: true, data: { enabled: false } });
  assert.deepEqual(calls, [{ binding_id: f.a.binding_id, binding_epoch: f.a.binding_epoch, principal_id: principalId, enabled: false }]);
  assert.equal(getEffectiveSeatPolicy(f.status.policy, principalId).owner_wake, undefined);
});

test("wake IPC rechecks the owner view after setup before granting", async t => {
  const f = await fixture(t);
  const access = f.desktop["seatAccess"]!;
  const ensure = access.ensure.bind(access);
  const set = t.mock.method(f.desktop["ownerWake"]!, "set");
  t.mock.method(access, "ensure", async (input: Parameters<typeof ensure>[0]) => {
    const tools = await ensure(input);
    f.desktop.accounts.setActiveWorkspace(randomUUID());
    return tools;
  });
  const result = await f.preload.setOwnerWake({ context: f.context(), principalId: f.a.principal_id, enabled: true });
  assert.equal(!result.ok && result.error.code, "account_changed");
  assert.equal(set.mock.callCount(), 0);
});
