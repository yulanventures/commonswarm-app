import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { buildSync } from "esbuild";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { cloudTarget } from "../../src/cloud/config.js";
import { checkChannelWakeSignal } from "../../src/cloud/agent-check.js";
import { agentCredentialArtifact } from "../../src/cloud/agent-credential-input.js";
import { newSessionBinding, writeSessionContext } from "../../src/cloud/session-context.js";
import { CONNECT_PROFILE_FILES } from "../../src/cloud/connect-profile-files.js";
import { writeSecureJsonFile } from "../../src/cloud/storage.js";
import { provisionBridgeWakeSeat, wakeSeatDir } from "../../src/host/bridge/seat-provisioning.js";
import { HostBroker } from "../../src/host/broker/broker.js";
import { generateRelayTicketSigningKey, signRelayTicketJwt, signWakeAttestationJwt } from "../../src/host/broker/crypto.js";
import { BrokerIpcClient, BrokerIpcServer } from "../../src/host/broker/ipc.js";
import { computeLocalBindingThreadSha256, createDefaultHostPolicy, type LocalBindingRecord } from "../../src/host/broker/policy.js";
import { EngineAdapter } from "../../src/host/engine-adapter/client.js";
import { CloudTransportError } from "../packages/cloud-transport/src/index.ts";
import type { EmbeddedHostSupervisor } from "../apps/desktop/src/embedded-host.ts";
import { DesktopChannelWake } from "../apps/desktop/src/channel-wake.ts";
import { ChannelWakeMcp } from "../apps/desktop/src/channel-wake-mcp.ts";
import { formatLocalHostConfirmationDialog } from "../apps/desktop/src/local-host-onboarding.ts";
import type { ShellAccountManager } from "../packages/runtime/src/account-manager.ts";
import type { ShellConnectionManager } from "../packages/runtime/src/connection-manager.ts";

test("Desktop offers only the owner's own channel mentions", () => {
  const dialog = formatLocalHostConfirmationDialog({
    kind: "enable_channel_wake", provider: "codex", workspaceId: randomUUID(), principalId: randomUUID(),
  });
  assert.match(dialog.message, /only your own channel mentions/i);
});

for (const mode of ["tools", "owner wake", "tools during consent", "wake during consent",
  "changed placement", "changed owner", "already channel only", "not admitted", "both off"] as const) {
  test(`channel admission with ${mode} respects the current placement and owner switches`, async t => {
    const root = mkdtempSync(join(tmpdir(), "cs-channel-"));
    const owner = randomUUID(), boot = randomUUID();
    let binding: LocalBindingRecord = {
      binding_id: randomUUID(), binding_epoch: 1, principal_id: randomUUID(), workspace_id: randomUUID(),
      engine_env_id: "local", engine_project_id: "project", engine_thread_id: "thread",
      provider: "codex", inbound_policy: "owner_only",
    };
    if (mode === "already channel only") binding = { ...binding, channel_wake_only: true };
    let brokerOwner = owner;
    const host = {
      getWakeStateDir: () => root, getOwnerAuthToken: () => boot,
      getVerifiedOwnerSocketPath: () => join(root, "owner.sock"),
      getStatus: () => ({ ownerUserId: owner }), reloadWakeSeats: () => {},
    } as unknown as EmbeddedHostSupervisor;
    const accounts = {
      getAccounts: () => [{ userId: owner, loginId: "login" }], getViewGeneration: () => 1,
    } as unknown as ShellAccountManager;
    let tools = mode === "tools" || mode === "already channel only" || mode === "not admitted";
    let ownerWake = mode === "owner wake", admitted = mode !== "not admitted";
    const events: string[] = [];
    const connection = {
      async command(_account: unknown, { command }: { command: Record<string, unknown> }) {
        events.push(String(command.action));
        return { admitted, inbound_policy: command.inbound_policy ?? "owner_only" };
      },
    } as unknown as ShellConnectionManager;
    t.mock.method(BrokerIpcClient.prototype, "connect", async () => {});
    t.mock.method(BrokerIpcClient.prototype, "call", async (method: string, params: Record<string, unknown>) => {
      if (method === "status") return {
        bindings: [binding], active_binding_ids: [binding.binding_id], verified_channel_wake_providers: ["codex"],
        owner_user_id: brokerOwner, device_id: "device", device_generation: 1,
        policy: { ...createDefaultHostPolicy(), seat_policies: { [binding.principal_id]: { owner_wake: ownerWake } } },
      };
      if (method === "mark_channel_exposed") await new Promise<void>(resolve => setImmediate(resolve));
      events.push(method);
      if (method === "mark_channel_exposed") {
        assert.equal(params.binding_epoch, binding.binding_epoch);
        binding = { ...binding, channel_exposed: true };
        return binding;
      }
      if (method === "commit_channel_wake_policy") {
        assert.equal(params.inbound_policy, "workspace_untrusted");
        binding = { ...binding, channel_wake_only: true };
        throw new Error("Stop before provisioning");
      }
      return {};
    });
    const wake = new DesktopChannelWake(host, accounts, connection, cloudTarget("https://api.commonswarm.com", "anonymous"),
      async request => {
        events.push(request.kind);
        if (request.kind === "channel_exposure_notice") {
          assert.equal(binding.channel_exposed, true);
          return false;
        }
        if (mode === "changed placement") binding = { ...binding, engine_thread_id: "new" };
        if (mode === "changed owner") brokerOwner = randomUUID();
        if (mode === "tools during consent") tools = true;
        if (mode === "wake during consent") ownerWake = true;
        return true;
      }, { toolsEnabled: async () => tools });
    t.after(() => { wake.stop(); rmSync(root, { recursive: true, force: true }); });
    await wake.refresh();
    if (mode === "not admitted") {
      assert.deepEqual(events, ["inspect"]);
      return;
    }
    if (mode === "changed placement" || mode === "changed owner") {
      assert.deepEqual(events, ["inspect", "enable_channel_wake"]);
      return;
    }
    if (mode === "both off" || mode === "already channel only") {
      assert.deepEqual(events, ["inspect", "enable_channel_wake", "commit", "commit_channel_wake_policy", "set_channel_wake_ready"]);
      return;
    }
    assert.deepEqual(events, ["inspect", ...(mode.includes("consent") ? ["enable_channel_wake"] : []),
      "mark_channel_exposed", "channel_exposure_notice"]);
    assert.equal(binding.inbound_policy, "owner_only");
    assert.equal(binding.channel_wake_only, undefined);
    events.length = 0;
    await wake.refresh();
    admitted = false;
    await wake.refresh();
    admitted = true;
    await wake.refresh();
    assert.deepEqual(events, ["inspect", "inspect", "inspect"]);
    // An already exposed thread (a later epoch, or the same flag read after a restart) shows no notice again.
    binding = { ...binding, binding_epoch: 2 };
    await wake.refresh();
    assert.deepEqual(events.slice(3), ["inspect"]);
  });
}

test("channel exposure notice explains the thread limit", () => {
  assert.deepEqual(formatLocalHostConfirmationDialog({ kind: "channel_exposure_notice" }), {
    title: "Agent added to a channel",
    message: "This agent will read teammates' messages, so it now asks before running commands in this thread.",
    detail: "", confirmButtonLabel: "OK",
  });
});

test("a channel tool cannot read another post or a non-owner trigger from an older wake thread", async () => {
  const workspaceId = randomUUID(), principalId = randomUUID(), ownerId = randomUUID();
  const signalId = randomUUID(), channelId = randomUUID();
  const trigger = {
    id: signalId, workspace_id: workspaceId, channel_id: channelId, from: ownerId, from_kind: "user",
    sender_owner_relation: "same_owner", kind: "note", body: "Trigger", to: null, about: null, audience: "workspace",
    mentions: [{ kind: "agent", id: principalId, position: 0, source: "lead" }],
    created_at: new Date().toISOString(), until: new Date(Date.now() + 60_000).toISOString(),
  };
  const read = (row: typeof trigger) => checkChannelWakeSignal({
    workspaceId, principalId, ownerId, signalId, channelId, credential: "test",
    target: cloudTarget("https://api.commonswarm.com", "anonymous"),
    fetcher: async (_url, init) => {
      const request = JSON.parse(String(init?.body));
      if (request.resource === "members") return Response.json({ members: [], agents: [], identity: {
        credential_valid: true, workspace_id: workspaceId, principal_id: principalId, owner_user_id: ownerId,
      } });
      assert.equal(request.inbox, true);
      assert.equal(request.signal_id, signalId);
      assert.equal(request.limit, 1);
      return Response.json({ signals: [row] });
    },
  });
  assert.equal((await read(trigger)).body, "Trigger");
  for (const change of [{ id: randomUUID() }, { from: randomUUID() }, { from_kind: "agent" }, { sender_owner_relation: "unknown" }]) {
    await assert.rejects(read({ ...trigger, ...change }), /no longer has access/);
  }
});

test("a failed channel wake timer refresh leaves the next tick runnable", async t => {
  t.mock.timers.enable({ apis: ["setInterval"] });
  let attempts = 0;
  const host = {
    getOwnerAuthToken: () => {
      if (++attempts === 1) throw new Error("Host status unavailable");
      return null;
    },
    getWakeStateDir: () => null,
    getStatus: () => ({}),
  } as unknown as EmbeddedHostSupervisor;
  const wake = new DesktopChannelWake(host, {} as ShellAccountManager, {} as ShellConnectionManager,
    cloudTarget("https://api.commonswarm.com", "anonymous"), async () => false, { timerMs: 1000 });
  t.after(() => wake.stop());
  for (let tick = 1; tick <= 2; tick++) {
    t.mock.timers.tick(1000);
    await new Promise<void>(resolve => setImmediate(resolve));
    assert.equal(attempts, tick);
  }
});

test("packaged bridge wakes admitted seats across workspaces and restarts with the renderer closed", { timeout: 50_000 }, async t => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "cs-wake-")));

  const dir = (name: string) => { const path = join(root, name); mkdirSync(path, { mode: 0o700 }); return path; };
  const project = dir("project"), wakeDir = dir("bridge"), brokerDir = dir("broker");
  const owner = randomUUID(), socket = join(root, "owner.sock"), bridgeSocket = join(root, "bridge.sock");
  const boot = randomBytes(32).toString("hex"), bridgeAuth = randomBytes(32).toString("hex");
  const sharedPrincipal = randomUUID();
  const seats = ["first", "background", "private", "unsupported", "broken", "held"].map(label => {
    const binding: LocalBindingRecord = {
      binding_id: randomUUID(), binding_epoch: 1, principal_id: label === "first" || label === "background" ? sharedPrincipal : randomUUID(), workspace_id: randomUUID(),
      engine_env_id: "local", engine_project_id: "project", engine_thread_id: "private-" + label,
      provider: label === "unsupported" ? "other" : "codex", inbound_policy: "owner_only", workspace_root: project,
    };
    return { label, binding, token: "swm_agt_" + randomBytes(32).toString("base64url"),
      channel: randomUUID(), signal: randomUUID(), threadRoot: randomUUID(), policy: "owner_only",
      admitted: label !== "private", claimed: false, queued: false, observed: false, replies: 0, mints: 0,
      claims: 0, acquisitions: 0, turns: 0, removeOnRead: false };
  });
  const failures: Error[] = [];
  async function until(predicate: () => boolean, message: string) {
    const deadline = Date.now() + 10_000;
    while (!predicate() && Date.now() < deadline && !failures.length) await delay(20);
    if (failures.length) throw failures[0];
    assert.ok(predicate(), message);
  }
  const cloud = createServer(async (req, res) => {
    const send = (status: number, body: unknown) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
    try {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const request = JSON.parse(raw);
      if (req.url?.endsWith("/relay-auth/host/wake-attestation")) {
        const seat = seats.find(s => s.binding.binding_id === request.binding_id);
        assert.ok(seat?.claimed && seat.admitted);
        assert.notEqual(seat.label, "held");
        assert.equal(request.signal_id, seat.signal);
        assert.equal(request.workspace_id, seat.binding.workspace_id);
        assert.equal(request.principal_id, seat.binding.principal_id);
        assert.ok(request.signature);
        const issued = Math.floor(Date.now() / 1000);
        send(200, { attestation: signWakeAttestationJwt({
          iss: "commonswarm-edge", aud: "commonswarm-host-wake", jti: randomUUID(), owner_user_id: owner,
          device_id: request.device_id, device_generation: request.device_generation,
          binding_id: request.binding_id, binding_epoch: request.binding_epoch,
          workspace_id: seat.binding.workspace_id, principal_id: seat.binding.principal_id,
          signal_id: seat.signal, channel_id: seat.channel, sender_principal_id: owner,
          sender_kind: "user", signal_kind: "note", sender_owner_relation: "same_owner", iat: issued, exp: issued + 60,
        }, signing) });
        return;
      }
      if (req.url?.includes("relay-auth")) { send(503, {}); return; }
      const seat = seats.find(s => "Bearer " + s.token === req.headers.authorization);
      assert.ok(seat);
      assert.equal(request.workspace_id, seat.binding.workspace_id);
      const signal = { id: seat.signal, workspace_id: seat.binding.workspace_id, channel_id: seat.channel,
        thread_root_id: seat.threadRoot, to_agent: seat.binding.principal_id, from: owner, from_kind: "user",
        mentions: [{ kind: "agent", id: seat.binding.principal_id, position: 0, source: seat.label === "background" ? "lead" : "author" }],
        kind: "note", to: null, about: null, body: seat.label, audience: "workspace", sender_owner_relation: "same_owner",
        created_at: new Date().toISOString(), until: new Date(Date.now() + 60_000).toISOString() };
      const cmd = request.command;
      const ok = (data: object = {}) => send(200, { ok: true, status: "accepted", event_ids: [], ...data });
      if (request.resource === "members") {
        ok({ members: [], agents: [], identity: { credential_valid: true, workspace_id: seat.binding.workspace_id,
          principal_id: seat.binding.principal_id, owner_user_id: owner } });
        return;
      }
      assert.ok(req.headers["x-cswarm-session-id"]);
      if (request.resource === "signals") {
        assert.notEqual(seat.label, "held", "a leased cross-owner post must not even start a signal read");
        assert.equal(request.signal_id, seat.signal);
        assert.equal(request.limit, 1);
        if (seat.removeOnRead) seat.admitted = false;
        // Even an overbroad inbox response must expose only the trigger to
        // cswarm_check. The later post has the same owner, channel and thread.
        const backlog = { ...signal, id: randomUUID(), body: "Unrelated later message",
          created_at: new Date(Date.now() + 1000).toISOString() };
        ok({ signals: seat.admitted ? (request.inbox ? [backlog, signal] : [signal]) : [], has_more: false });
        return;
      }
      switch (cmd.kind) {
        case "acquire_agent_session": seat.acquisitions++; ok({ generation: 1 }); break;
        case "renew_agent_session": case "release_wake_lease": case "renew_wake_lease": ok(); break;
        case "claim_wake_lease":
          assert.equal(cmd.take_over, false);
          if (seat.label === "broken") send(403, { error: "invalid_credential" });
          else ok({ generation: 1 });
          break;
        case "claim_agent_inbox": {
          seat.claims++;
          assert.equal(cmd.channel_mentions_only, true);
          if (seat.label === "held") {
            signal.from = randomUUID();
            signal.sender_owner_relation = "cross_owner";
          }
          const deliveries = seat.claimed ? [] : [{ signal, lease_id: randomUUID(),
            leased_until: new Date(Date.now() + 60_000).toISOString(), sender_owner_relation: signal.sender_owner_relation }];
          seat.claimed = true;
          ok({ deliveries, pending_delivery_count: deliveries.length, terminal_delivery_failure_count: 0,
            capabilities: { delivery_claim: 1, delivery_ack: 1, sender_owner_relation: 1 } });
          break;
        }
        case "ack_agent_delivery":
          assert.notEqual(seat.label, "held", "held work must remain unacked");
          if (cmd.outcome === "queued") seat.queued = true;
          if (cmd.outcome === "observed") {
            assert.equal(cmd.surfaced, true);
            assert.equal(cmd.unclaimed, undefined);
            if (!seat.queued) { send(409, { error: "conflict" }); return; }
            seat.observed = true;
          }
          ok({ signal_id: seat.signal, outcome: cmd.outcome });
          break;
        case "post_signal":
          assert.equal(seat.admitted, true);
          assert.equal(cmd.thread_root_id, seat.threadRoot);
          assert.equal(cmd.body, "Answer " + seat.label);
          seat.replies++;
          ok({ signal: { ...signal, id: randomUUID() } });
          break;
        default: throw new Error("Unexpected command " + cmd.kind);
      }
    } catch (error) { failures.push(error as Error); send(500, {}); }
  });
  cloud.listen(0, "127.0.0.1");
  await once(cloud, "listening");
  t.after(() => { cloud.closeAllConnections(); cloud.close(); });
  const url = "http://127.0.0.1:" + (cloud.address() as { port: number }).port;
  let child: ChildProcess | undefined;
  let mcp: ChannelWakeMcp;
  let signedIn = true;
  let activeWorkspace = seats[0]!.binding.workspace_id;
  let staleEndpoint: { endpoint: string; token: string } | null = null;
  const signing = generateRelayTicketSigningKey();
  const openBroker = (): HostBroker => new HostBroker({
    stateDir: brokerDir, ownerUserId: owner, embeddedWorkspace: project, verifiedCodexChannelWake: true,
    initialPolicy: { ...createDefaultHostPolicy(), allowed_workspace_roots: [project] },
    relayTicketVerifyJwks: { keys: [signing.publicJwk] },
    engineAdapter: new EngineAdapter({ transport: {
      async call<T>(method: string, params: Record<string, unknown>): Promise<T> {
        if (method === "orchestration.launchThread") {
          assert.equal(params.runtimeMode, "approval-required");
          assert.equal(params.initialMessage, undefined);
          return { threadId: randomUUID() } as T;
        }
        if (method === "orchestration.dispatchCommand" && params.type === "message.dispatch") {
          const thread = String(params.threadId);
          assert.ok(!thread.startsWith("private-"));
          const job = broker.resolveChannelWakeThread(thread)!;
          const seat = seats.find(s => s.binding.binding_id === job.binding_id)!;
          seat.turns++;
          // The second run was admitted before the fence. Its provider must
          // still acquire MCP, read its trigger and publish exactly one reply.
          if (seat.turns === 2) broker.beginDrain(seat);
          const issued = await mcp.issue(thread);
          assert.ok(issued);
          staleEndpoint = issued;
          // Provider execution starts after dispatch acceptance, with no renderer or foreground account pin.
          void (async () => {
            await until(() => seat.queued, "broker queued acknowledgement");
            const client = new Client({ name: "test-provider", version: "1" });
            try {
              await client.connect(new StreamableHTTPClientTransport(new URL(issued.endpoint),
                { requestInit: { headers: { authorization: "Bearer " + issued.token } } }));
              assert.deepEqual((await client.listTools()).tools.map(tool => tool.name), ["cswarm_check", "cswarm_reply"]);
              const message = await client.callTool({ name: "cswarm_check", arguments: {} });
              assert.deepEqual(message.content, [{ type: "text", text: seat.label }]);
              await client.callTool({ name: "cswarm_check", arguments: { signal_id: randomUUID() } }).then(
                result => assert.equal(result.isError, true),
                error => assert.match(String(error), /Unknown channel wake tool or arguments/),
              );
              const reply = await client.callTool({ name: "cswarm_reply", arguments: { body: "Answer " + seat.label } });
              assert.ok(!reply.isError, JSON.stringify(reply.content));
            } finally { await client.close(); }
          })().catch(error => failures.push(error));
        }
        return { ok: true } as T;
      },
    } }),
  });
  let broker = openBroker();
  const openSockets = () => new BrokerIpcServer({ broker, ownerSocketPath: socket, bridgeSocketPath: bridgeSocket, ownerAuthToken: boot, bridgeAuthToken: bridgeAuth });
  let ipc = openSockets();
  await ipc.start();
  t.after(async () => { await ipc.close(); broker.close(); rmSync(root, { recursive: true, force: true }); });
  for (const { binding } of seats) await broker.addOrUpdateLocalBinding(binding);
  const now = Math.floor(Date.now() / 1000);
  const ticket = () => broker.acceptProducerTicket(signRelayTicketJwt({
    iss: "commonswarm-edge", aud: "commonswarm-host-relay", role: "producer", jti: randomUUID(),
    owner_scope: "device", owner_user_id: owner, device_id: broker.identity.deviceId, device_generation: 1,
    control_key_epoch: 1, active_control_key_ids: [], iat: now, exp: now + 60,
    bindings: seats.map(({ binding: b }) => ({ binding_id: b.binding_id, binding_epoch: 1, workspace_id: b.workspace_id,
      principal_id: b.principal_id, engine_thread_id_sha256: computeLocalBindingThreadSha256(b)! })),
  }, signing));
  await ticket();
  const host = { getWakeStateDir: () => wakeDir, getOwnerAuthToken: () => boot, getVerifiedOwnerSocketPath: () => socket,
    getStatus: () => ({ ownerUserId: owner, deviceId: broker.identity.deviceId, deviceGeneration: 1 }),
    reloadWakeSeats: () => { child?.kill("SIGHUP"); } } as unknown as EmbeddedHostSupervisor;
  const accounts = { getAccounts: () => signedIn ? [{ userId: owner, loginId: "local-login" }] : [],
    getActiveWorkspaceId: () => activeWorkspace, getViewGeneration: () => 1 } as unknown as ShellAccountManager;
  const connection = { async command(pinned: { workspaceId: string }, request: { command: Record<string, unknown> }) {
    const cmd = request.command;
    const seat = seats.find(s => s.binding.principal_id === cmd.principal_id && s.binding.workspace_id === pinned.workspaceId)!;
    assert.equal(pinned.workspaceId, seat.binding.workspace_id);
    if (cmd.kind === "mint_agent_token") {
      seat.mints++;
      return { status: "accepted", agent_token: seat.token, token_id: randomUUID(), run_id: cmd.run_id,
        expires_at: new Date(Date.now() + 3_600_000).toISOString() };
    }
    assert.equal(cmd.kind, "reconcile_channel_wake_policy");
    if (cmd.action === "commit") seat.policy = String(cmd.inbound_policy);
    return { admitted: seat.admitted, inbound_policy: seat.policy };
  } } as unknown as ShellConnectionManager;
  const confirmations: string[] = [];
  const openWake = () => new DesktopChannelWake(host, accounts, connection, cloudTarget(url, "anonymous"), async request => {
    if (request.kind === "enable_channel_wake") confirmations.push(request.workspaceId);
    return true;
  });
  let wake = openWake();
  mcp = new ChannelWakeMcp(wake, host, () => signedIn ? "local-login" : undefined);
  const bundle = join(root, "worker.mjs");
  buildSync({ entryPoints: [fileURLToPath(new URL("../../src/host/cli/embedded-worker-entry.ts", import.meta.url))],
    bundle: true, target: "node22", platform: "node", format: "esm", outfile: bundle, define: { __CS_BUNDLED_EMBEDDED_WORKER__: "true" } });
  async function stopChild() {
    const current = child;
    child = undefined;
    if (!current || current.exitCode !== null || current.signalCode !== null) return;
    const stopped = once(current, "exit");
    current.kill("SIGTERM");
    await stopped;
  }
  async function startChild() {
    const proc = spawn(process.execPath, [bundle, "--role", "bridge"], { stdio: ["pipe", "pipe", "pipe"] });
    child = proc;
    let diagnostic = "";
    proc.stderr.on("data", chunk => { diagnostic = (diagnostic + String(chunk)).slice(-1200); });
    const ready = once(proc.stdout, "data");
    proc.stdin.end(JSON.stringify({ role: "bridge", bridgeSocketPath: bridgeSocket, bridgeAuthToken: bridgeAuth,
      apiUrl: url, anonKey: "anonymous", relayUrl: "ws://127.0.0.1:1/relay/v1", allowInsecureLocalhostWsForTests: true,
      wakeStateDir: wakeDir, wakeSeatsFile: join(wakeDir, "wake-seats.json") }) + "\n");
    await Promise.race([ready, once(proc, "exit").then(() => { throw new Error("Packaged bridge failed to start. " + diagnostic); })]);
  }
  try {
    const dispatch = broker.handleWakeTurn.bind(broker);
    let lostAck = false;
    broker.handleWakeTurn = async request => {
      const accepted = await dispatch(request);
      if (!lostAck && request.binding_id === seats[0]!.binding.binding_id) {
        lostAck = true;
        throw new Error("Lost broker acknowledgement");
      }
      return accepted;
    };
    await startChild();
    wake.refresh();
    await until(() => lostAck && seats[1]!.replies === 1 && seats[5]!.claimed, "lost acknowledgement and pre-deploy lease");
    await stopChild();
    await startChild();
    await until(() => seats.slice(0, 2).every(s => s.observed && s.replies === 1), "both seat-authenticated replies and receipts");
    assert.deepEqual(seats.map(s => s.turns), [1, 1, 0, 0, 0, 0]);
    assert.deepEqual(seats.map(s => s.mints), [1, 1, 0, 0, 1, 1]);
    assert.ok(!readFileSync(join(wakeDir, "wake-seats.json"), "utf8").includes("swm_agt_"));
    await stopChild();
    wake.stop();
    await mcp.close();
    await ipc.close();
    broker.close();
    broker = openBroker();
    ipc = openSockets();
    await ipc.start();
    await ticket();
    wake = openWake();
    mcp = new ChannelWakeMcp(wake, host, () => signedIn ? "local-login" : undefined);
    activeWorkspace = seats[1]!.binding.workspace_id;
    for (const seat of seats.slice(0, 2)) {
      seat.signal = randomUUID(); seat.claimed = false; seat.queued = false; seat.observed = false;
    }
    seats[1]!.removeOnRead = true;
    await startChild();
    wake.refresh();
    await until(() => seats[0]!.replies === 2 && seats[0]!.observed && !seats[1]!.admitted, "restart and removal at the access recheck");
    assert.deepEqual(seats.map(s => s.turns), [2, 1, 0, 0, 0, 0]);
    wake.refresh();
    await until(() => !readFileSync(join(wakeDir, "wake-seats.json"), "utf8").includes(seats[1]!.binding.binding_id), "removed seat drained");
    assert.equal(confirmations.filter(id => id === seats[0]!.binding.workspace_id).length, 1);
    assert.equal(seats[0]!.mints, 1);
    assert.equal(seats[0]!.acquisitions, 1);
    assert.equal(broker.getPolicy().seat_policies[sharedPrincipal]?.inbound_policy, "workspace_untrusted");
    signedIn = false;
    wake.refresh();
    const issued = staleEndpoint as { endpoint: string; token: string } | null;
    assert.ok(issued);
    const denied = await fetch(issued.endpoint, { method: "POST", headers: { authorization: "Bearer " + issued.token } });
    assert.equal(denied.status, 401);
  } finally {
    wake.stop(); await mcp.close(); await stopChild();
  }
});

test("channel wake quarantines terminal 403 errors, backs off transient errors, and stops reprovisioning healthy seats", { timeout: 20_000 }, async (t) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "cs-wake-backoff-")));
  const project = join(root, "project");
  const wakeDir = join(root, "bridge");
  const brokerDir = join(root, "broker");
  for (const d of [project, wakeDir, brokerDir]) mkdirSync(d, { mode: 0o700 });
  const owner = randomUUID();
  const socket = join(root, "owner.sock");
  const bridgeSocket = join(root, "bridge.sock");
  let boot = randomBytes(32).toString("hex");
  const bridgeAuth = randomBytes(32).toString("hex");

  const forbiddenBinding: LocalBindingRecord = {
    binding_id: randomUUID(), binding_epoch: 1, principal_id: randomUUID(), workspace_id: randomUUID(),
    engine_env_id: "local", engine_project_id: "project", engine_thread_id: "thr-403",
    provider: "codex", inbound_policy: "owner_only", workspace_root: project,
  };
  const transientBinding: LocalBindingRecord = {
    binding_id: randomUUID(), binding_epoch: 1, principal_id: randomUUID(), workspace_id: randomUUID(),
    engine_env_id: "local", engine_project_id: "project", engine_thread_id: "thr-503",
    provider: "codex", inbound_policy: "owner_only", workspace_root: project,
  };
  const healthyBinding: LocalBindingRecord = {
    binding_id: randomUUID(), binding_epoch: 1, principal_id: randomUUID(), workspace_id: randomUUID(),
    engine_env_id: "local", engine_project_id: "project", engine_thread_id: "thr-ok",
    provider: "codex", inbound_policy: "owner_only", workspace_root: project,
  };

  let nowMs = Date.now();
  const healthyToken = "swm_agt_" + randomBytes(32).toString("base64url");
  let cloudReadCalls = 0;
  let cloudSessionCalls = 0;
  const cloud = createServer(async (req, res) => {
    const send = (status: number, body: unknown) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw);
    if (body.resource === "members") {
      cloudReadCalls++;
      send(200, {
        ok: true, status: "accepted", members: [], agents: [],
        identity: { credential_valid: true, workspace_id: healthyBinding.workspace_id, principal_id: healthyBinding.principal_id, owner_user_id: owner },
      });
      return;
    }
    cloudSessionCalls++;
    send(200, { ok: true, status: "accepted", generation: 1 });
  });
  cloud.listen(0, "127.0.0.1");
  await once(cloud, "listening");
  t.after(() => { cloud.closeAllConnections(); cloud.close(); });
  const cloudUrl = "http://127.0.0.1:" + (cloud.address() as { port: number }).port;

  const signing = generateRelayTicketSigningKey();
  const broker = new HostBroker({
    stateDir: brokerDir, ownerUserId: owner, embeddedWorkspace: project, verifiedCodexChannelWake: true,
    initialPolicy: { ...createDefaultHostPolicy(), allowed_workspace_roots: [project] },
    relayTicketVerifyJwks: { keys: [signing.publicJwk] },
    engineAdapter: new EngineAdapter({ transport: { async call<T>() { return { ok: true } as T; } } }),
  });
  const ipc = new BrokerIpcServer({
    broker, ownerSocketPath: socket, bridgeSocketPath: bridgeSocket, ownerAuthToken: boot, bridgeAuthToken: bridgeAuth,
  });
  await ipc.start();
  t.after(async () => { await ipc.close(); broker.close(); rmSync(root, { recursive: true, force: true }); });
  for (const b of [forbiddenBinding, transientBinding, healthyBinding]) await broker.addOrUpdateLocalBinding(b);
  const ticketNow = Math.floor(Date.now() / 1000);
  await broker.acceptProducerTicket(signRelayTicketJwt({
    iss: "commonswarm-edge", aud: "commonswarm-host-relay", role: "producer", jti: randomUUID(),
    owner_scope: "device", owner_user_id: owner, device_id: broker.identity.deviceId, device_generation: 1,
    control_key_epoch: 1, active_control_key_ids: [], iat: ticketNow, exp: ticketNow + 60,
    bindings: [forbiddenBinding, transientBinding, healthyBinding].map((b) => ({
      binding_id: b.binding_id, binding_epoch: b.binding_epoch, workspace_id: b.workspace_id,
      principal_id: b.principal_id, engine_thread_id_sha256: computeLocalBindingThreadSha256(b)!,
    })),
  }, signing));

  const inspectCounts = new Map<string, number>();
  let transientFails = true;
  let healthyAdmitted = true;
  let healthyPolicy = "owner_only";
  const readyReports: Array<{ binding_id: string; ready: boolean; problem?: string }> = [];
  const origSetReady = broker.setChannelWakeReady.bind(broker);
  broker.setChannelWakeReady = (params: Record<string, unknown>) => {
    readyReports.push({
      binding_id: String(params.binding_id),
      ready: params.ready === true,
      ...(typeof params.problem === "string" ? { problem: params.problem } : {}),
    });
    return origSetReady(params);
  };

  const host = {
    getWakeStateDir: () => wakeDir,
    getOwnerAuthToken: () => boot,
    getVerifiedOwnerSocketPath: () => socket,
    getStatus: () => ({ ownerUserId: owner, deviceId: broker.identity.deviceId, deviceGeneration: 1 }),
    reloadWakeSeats: () => {},
  } as unknown as EmbeddedHostSupervisor;
  const accounts = {
    getAccounts: () => [{ userId: owner, loginId: "local-login" }],
    getActiveWorkspaceId: () => healthyBinding.workspace_id,
    getViewGeneration: () => 1,
    getValidAccessToken: async () => "owner-jwt",
  } as unknown as ShellAccountManager;
  const connection = {
    async command(_pinned: unknown, request: { command: Record<string, unknown> }) {
      const cmd = request.command;
      if (cmd.kind === "mint_agent_token") {
        return {
          status: "accepted", agent_token: healthyToken, token_id: randomUUID(), run_id: cmd.run_id,
          expires_at: new Date(nowMs + 3_600_000).toISOString(),
        };
      }
      assert.equal(cmd.kind, "reconcile_channel_wake_policy");
      const bindingId = String(cmd.binding_id);
      if (cmd.action === "inspect") {
        inspectCounts.set(bindingId, (inspectCounts.get(bindingId) ?? 0) + 1);
      }
      if (bindingId === forbiddenBinding.binding_id) {
        throw new CloudTransportError(403, "seat_workspace_membership_required", "Seat is not in workspace.");
      }
      if (bindingId === transientBinding.binding_id) {
        if (transientFails) throw new CloudTransportError(503, "service_unavailable", "Temporary error.");
        return { admitted: false, inbound_policy: "owner_only" };
      }
      if (cmd.action === "commit") healthyPolicy = String(cmd.inbound_policy);
      return { admitted: healthyAdmitted, inbound_policy: healthyPolicy };
    },
  } as unknown as ShellConnectionManager;

  const writeBridgeRunning = () => {
    writeFileSync(
      join(wakeDir, "bridge_status.json"),
      JSON.stringify({
        state: "running",
        updated_at: new Date(nowMs).toISOString(),
        wake_router: {
          seats: [{ binding_id: healthyBinding.binding_id, binding_epoch: 1, state: "running" }],
        },
      }),
      { mode: 0o600 },
    );
  };

  const wake = new DesktopChannelWake(
    host, accounts, connection, cloudTarget(cloudUrl, "anonymous"),
    async () => true,
    { nowMs: () => nowMs, timerMs: 600_000 },
  );
  t.after(() => wake.stop());

  // Tick 1: forbidden binding returns 403 -> quarantined with exact error code; transient backs off; healthy provisions once.
  await wake.refresh(false);
  assert.equal(inspectCounts.get(forbiddenBinding.binding_id), 1);
  assert.equal(inspectCounts.get(transientBinding.binding_id), 1);
  assert.equal(inspectCounts.get(healthyBinding.binding_id), 2);
  assert.equal(cloudReadCalls, 1);
  assert.equal(cloudSessionCalls, 1);
  assert.ok(readyReports.some(r => r.binding_id === forbiddenBinding.binding_id && r.ready === false && r.problem === "seat_workspace_membership_required"));

  // Mark bridge running for healthy seat and run tick 2 (+20s):
  // - forbidden stays quarantined (0 calls)
  // - transient is in 30s backoff (0 calls)
  // - healthy runs 1 inspect (to transition ready: false -> true) with ZERO extra read/session calls!
  nowMs += 20_000;
  writeBridgeRunning();
  await wake.refresh(false);
  assert.equal(inspectCounts.get(forbiddenBinding.binding_id), 1);
  assert.equal(inspectCounts.get(transientBinding.binding_id), 1);
  assert.equal(inspectCounts.get(healthyBinding.binding_id), 3);
  assert.equal(cloudReadCalls, 1);
  assert.equal(cloudSessionCalls, 1);
  assert.ok(readyReports.some(r => r.binding_id === healthyBinding.binding_id && r.ready === true));

  // Tick 3 (+20s, total +40s):
  // - forbidden stays quarantined (0 calls)
  // - transient backoff expired (>30s), retries once and backs off to 60s
  // - healthy is converged and within 60s inspect interval -> ZERO inspect, read, or session calls!
  nowMs += 20_000;
  writeBridgeRunning();
  await wake.refresh(false);
  assert.equal(inspectCounts.get(forbiddenBinding.binding_id), 1);
  assert.equal(inspectCounts.get(transientBinding.binding_id), 2);
  assert.equal(inspectCounts.get(healthyBinding.binding_id), 3);
  assert.equal(cloudReadCalls, 1);
  assert.equal(cloudSessionCalls, 1);

  // Even an explicit refresh (e.g. workspace switch) does NOT hammer the quarantined 403 binding,
  // and does NOT reprovision the healthy seat within the 5-minute window!
  await wake.refresh(true);
  assert.equal(inspectCounts.get(forbiddenBinding.binding_id), 1);
  assert.equal(inspectCounts.get(healthyBinding.binding_id), 4);
  assert.equal(cloudReadCalls, 1);
  assert.equal(cloudSessionCalls, 1);

  // Tick 4 (+65s): healthy seat runs 1 lightweight inspect without reprovisioning; transient recovers.
  transientFails = false;
  nowMs += 65_000;
  writeBridgeRunning();
  await wake.refresh(false);
  assert.equal(inspectCounts.get(forbiddenBinding.binding_id), 1);
  assert.equal(inspectCounts.get(healthyBinding.binding_id), 5);
  assert.equal(cloudReadCalls, 1);
  assert.equal(cloudSessionCalls, 1);

  // Tick 5 (+5 minutes): healthy seat hits provisionRefreshIntervalMs and refreshes once cleanly.
  nowMs += 5 * 60_000;
  writeBridgeRunning();
  await wake.refresh(false);
  assert.equal(inspectCounts.get(forbiddenBinding.binding_id), 1);
  assert.equal(cloudReadCalls, 2);
  assert.equal(cloudSessionCalls, 2);

  // Bumping binding_epoch on the forbidden binding clears its quarantine automatically.
  await broker.addOrUpdateLocalBinding({ ...forbiddenBinding, binding_epoch: 2 });
  await wake.refresh(false);
  assert.equal(inspectCounts.get(forbiddenBinding.binding_id), 2);

  // Channel removal drains the healthy seat immediately on refresh().
  healthyAdmitted = false;
  await wake.refresh(true);
  assert.ok(!readFileSync(join(wakeDir, "wake-seats.json"), "utf8").includes(healthyBinding.binding_id));
});

test("channel wake recovers expired session.json before token renewal, halts terminal 401 session_expired loops, and preserves transient provisioning backoff", { timeout: 20_000 }, async (t) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "cs-wake-401-")));
  const project = join(root, "project");
  const wakeDir = join(root, "bridge");
  const brokerDir = join(root, "broker");
  for (const d of [project, wakeDir, brokerDir]) mkdirSync(d, { mode: 0o700 });
  const owner = randomUUID();
  const socket = join(root, "owner.sock");
  const bridgeSocket = join(root, "bridge.sock");
  const boot = randomBytes(32).toString("hex");
  const bridgeAuth = randomBytes(32).toString("hex");

  // Part 1: Expiring-but-still-valid token + expired session.json -> recovers session via acquire BEFORE renew_agent_token!
  {
    const binding: LocalBindingRecord = {
      binding_id: randomUUID(),
      binding_epoch: 1,
      principal_id: randomUUID(),
      workspace_id: randomUUID(),
      engine_env_id: "local",
      engine_project_id: "project",
      engine_thread_id: "thr-recover",
      provider: "codex",
      inbound_policy: "workspace_untrusted",
      channel_wake_only: true,
      workspace_root: project,
    };
    const oldToken = "swm_agt_" + randomBytes(32).toString("base64url");
    const newToken = "swm_agt_" + randomBytes(32).toString("base64url");
    const runId = randomUUID();
    const seatDir = wakeSeatDir(wakeDir, binding.binding_id, binding.binding_epoch);
    mkdirSync(seatDir, { recursive: true, mode: 0o700 });
    const credFile = join(seatDir, CONNECT_PROFILE_FILES.credential);
    // Token expires in 30s (within renewal window so renewalDue === true, yet still unexpired!).
    await writeSecureJsonFile(
      credFile,
      JSON.stringify(
        agentCredentialArtifact({
          principalId: binding.principal_id,
          runId,
          token: oldToken,
          tokenId: randomUUID(),
          expiresAt: new Date(Date.now() + 30_000).toISOString(),
        }),
      ),
    );
    const target = cloudTarget("https://api.example.test", "anonymous");
    const expiredSession = {
      ...newSessionBinding({
        target,
        workspaceId: binding.workspace_id,
        principalId: binding.principal_id,
        provider: "codex",
        mode: "interactive",
        hostSessionId: binding.binding_id,
        tokenFile: credFile,
      }),
      generation: 1,
      enforcement: "enabled" as const,
    };
    await writeSessionContext(join(seatDir, "session.json"), expiredSession);

    const sequence: string[] = [];
    let activeSessionId: string | null = null;
    const fetcher: typeof fetch = (async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      const headers = new Headers(init?.headers);
      const presentedSessionId = headers.get("x-cswarm-session-id");
      if (body.resource === "members") {
        sequence.push("members");
        return Response.json({
          ok: true,
          status: "accepted",
          members: [],
          agents: [],
          identity: {
            credential_valid: true,
            workspace_id: binding.workspace_id,
            principal_id: binding.principal_id,
            owner_user_id: owner,
          },
        });
      }
      const cmd = body.command as Record<string, unknown>;
      const kind = String(cmd?.kind ?? "");
      sequence.push(kind);
      if (kind === "renew_agent_session") {
        return Response.json({ error: "session_expired" }, { status: 401 });
      }
      if (kind === "acquire_agent_session") {
        activeSessionId = String(cmd.session_id);
        return Response.json({ ok: true, status: "accepted", generation: 2 });
      }
      if (kind === "renew_agent_token") {
        // Must arrive AFTER acquire_agent_session with the newly acquired session ID!
        assert.ok(activeSessionId, "renew_agent_token must run after acquire_agent_session");
        assert.equal(presentedSessionId, activeSessionId, "renew_agent_token must carry the recovered live session proof");
        return Response.json({
          ok: true,
          status: "accepted",
          principal_id: binding.principal_id,
          run_id: runId,
          token_id: randomUUID(),
          agent_token: newToken,
          issued_at: new Date().toISOString(),
          expires_at: new Date(Date.now() + 3_600_000).toISOString(),
        });
      }
      throw new Error(`Unexpected command: ${kind}`);
    }) as typeof fetch;

    const seat = await provisionBridgeWakeSeat({
      target,
      binding,
      ownerId: owner,
      deviceId: randomUUID(),
      wakeStateDir: wakeDir,
      ownerToken: async () => "owner-jwt",
      mint: async () => {
        throw new Error("should not re-mint existing credential");
      },
      fetcher,
      assertCurrent: () => {},
    });
    assert.equal(seat.binding_id, binding.binding_id);
    assert.deepEqual(sequence, ["members", "renew_agent_session", "acquire_agent_session", "renew_agent_token", "members"]);
  }

  // Part 1b: Mismatched live directory identity on expiring bearer must abort BEFORE any
  // renew_agent_session, acquire_agent_session, enable_agent_management, renew_agent_token, or session.json write.
  {
    const binding: LocalBindingRecord = {
      binding_id: randomUUID(),
      binding_epoch: 1,
      principal_id: randomUUID(),
      workspace_id: randomUUID(),
      engine_env_id: "local",
      engine_project_id: "project",
      engine_thread_id: "thr-mismatch",
      provider: "codex",
      inbound_policy: "workspace_untrusted",
      channel_wake_only: true,
      workspace_root: project,
    };
    const seatDir = wakeSeatDir(wakeDir, binding.binding_id, binding.binding_epoch);
    mkdirSync(seatDir, { recursive: true, mode: 0o700 });
    const credFile = join(seatDir, CONNECT_PROFILE_FILES.credential);
    await writeSecureJsonFile(
      credFile,
      JSON.stringify(
        agentCredentialArtifact({
          principalId: binding.principal_id,
          runId: randomUUID(),
          token: "swm_agt_" + randomBytes(32).toString("base64url"),
          tokenId: randomUUID(),
          expiresAt: new Date(Date.now() + 30_000).toISOString(),
        }),
      ),
    );
    const target = cloudTarget("https://api.example.test", "anonymous");
    const sideEffects: string[] = [];
    let ownerTokenCalls = 0;
    const fetcher: typeof fetch = (async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      if (body.resource === "members") {
        // Mismatched live owner_user_id on directory identity despite matching local artifact principal_id.
        return Response.json({
          ok: true,
          status: "accepted",
          members: [],
          agents: [],
          identity: {
            credential_valid: true,
            workspace_id: binding.workspace_id,
            principal_id: binding.principal_id,
            owner_user_id: randomUUID(),
          },
        });
      }
      const cmd = body.command as Record<string, unknown>;
      sideEffects.push(String(cmd?.kind ?? "unknown"));
      return Response.json({ ok: true, status: "accepted", generation: 1 });
    }) as typeof fetch;

    await assert.rejects(
      () =>
        provisionBridgeWakeSeat({
          target,
          binding,
          ownerId: owner,
          deviceId: randomUUID(),
          wakeStateDir: wakeDir,
          ownerToken: async () => {
            ownerTokenCalls += 1;
            return "owner-jwt";
          },
          mint: async () => {
            throw new Error("should not re-mint existing credential");
          },
          fetcher,
          assertCurrent: () => {},
        }),
      /could not verify the seat identity/i,
    );
    assert.deepEqual(sideEffects, [], "mismatched live directory identity must make zero renew/acquire/enable/token calls");
    assert.equal(ownerTokenCalls, 0, "mismatched live directory identity must never request ownerToken");
    assert.throws(() => readFileSync(join(seatDir, "session.json"), "utf8"), { code: "ENOENT" }, "session.json must not be written on identity mismatch");
  }

  // Part 2 & 3: DesktopChannelWake quarantines terminal 401 session_expired on expired token +
  // preserves exponential backoff when provisionBridgeWakeSeat hits a transient 503 after inspect succeeds.
  const expiredBinding: LocalBindingRecord = {
    binding_id: randomUUID(),
    binding_epoch: 1,
    principal_id: randomUUID(),
    workspace_id: randomUUID(),
    engine_env_id: "local",
    engine_project_id: "project",
    engine_thread_id: "thr-expired-401",
    provider: "codex",
    inbound_policy: "workspace_untrusted",
    channel_wake_only: true,
    workspace_root: project,
  };
  const transientProvisionBinding: LocalBindingRecord = {
    binding_id: randomUUID(),
    binding_epoch: 1,
    principal_id: randomUUID(),
    workspace_id: randomUUID(),
    engine_env_id: "local",
    engine_project_id: "project",
    engine_thread_id: "thr-transient-provision",
    provider: "codex",
    inbound_policy: "workspace_untrusted",
    channel_wake_only: true,
    workspace_root: project,
  };

  let renew401Calls = 0;
  let transientProvisionCalls = 0;
  const cloud = createServer(async (req, res) => {
    const send = (status: number, body: unknown) =>
      res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw) as Record<string, unknown>;
    const cmd = (body.command ?? {}) as Record<string, unknown>;
    if (cmd.kind === "renew_agent_token") {
      renew401Calls += 1;
      send(401, { error: "session_expired" });
      return;
    }
    if (body.resource === "members") {
      transientProvisionCalls += 1;
      send(503, { error: "service_unavailable" });
      return;
    }
    send(200, { ok: true, status: "accepted", generation: 1 });
  });
  cloud.listen(0, "127.0.0.1");
  await once(cloud, "listening");
  t.after(() => { cloud.closeAllConnections(); cloud.close(); });
  const cloudUrl = "http://127.0.0.1:" + (cloud.address() as { port: number }).port;
  const target = cloudTarget(cloudUrl, "anonymous");

  // Pre-seed expiredBinding with an already-expired token + expired session.json so renew_agent_token gets 401 session_expired.
  {
    const seatDir = wakeSeatDir(wakeDir, expiredBinding.binding_id, expiredBinding.binding_epoch);
    mkdirSync(seatDir, { recursive: true, mode: 0o700 });
    const credFile = join(seatDir, CONNECT_PROFILE_FILES.credential);
    await writeSecureJsonFile(
      credFile,
      JSON.stringify(
        agentCredentialArtifact({
          principalId: expiredBinding.principal_id,
          runId: randomUUID(),
          token: "swm_agt_" + randomBytes(32).toString("base64url"),
          tokenId: randomUUID(),
          expiresAt: new Date(Date.now() - 60_000).toISOString(),
        }),
      ),
    );
    await writeSessionContext(join(seatDir, "session.json"), {
      ...newSessionBinding({
        target,
        workspaceId: expiredBinding.workspace_id,
        principalId: expiredBinding.principal_id,
        provider: "codex",
        mode: "interactive",
        hostSessionId: expiredBinding.binding_id,
        tokenFile: credFile,
      }),
      generation: 1,
      enforcement: "enabled",
    });
  }

  // Pre-seed transientProvisionBinding with a fresh token so provision reaches members read and hits 503.
  {
    const seatDir = wakeSeatDir(wakeDir, transientProvisionBinding.binding_id, transientProvisionBinding.binding_epoch);
    mkdirSync(seatDir, { recursive: true, mode: 0o700 });
    const credFile = join(seatDir, CONNECT_PROFILE_FILES.credential);
    await writeSecureJsonFile(
      credFile,
      JSON.stringify(
        agentCredentialArtifact({
          principalId: transientProvisionBinding.principal_id,
          runId: randomUUID(),
          token: "swm_agt_" + randomBytes(32).toString("base64url"),
          tokenId: randomUUID(),
          expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        }),
      ),
    );
  }

  const signing = generateRelayTicketSigningKey();
  const broker = new HostBroker({
    stateDir: brokerDir,
    ownerUserId: owner,
    embeddedWorkspace: project,
    verifiedCodexChannelWake: true,
    initialPolicy: { ...createDefaultHostPolicy(), allowed_workspace_roots: [project] },
    relayTicketVerifyJwks: { keys: [signing.publicJwk] },
    engineAdapter: new EngineAdapter({ transport: { async call<T>() { return { ok: true } as T; } } }),
  });
  const ipc = new BrokerIpcServer({
    broker,
    ownerSocketPath: socket,
    bridgeSocketPath: bridgeSocket,
    ownerAuthToken: boot,
    bridgeAuthToken: bridgeAuth,
  });
  await ipc.start();
  t.after(async () => { await ipc.close(); broker.close(); rmSync(root, { recursive: true, force: true }); });
  for (const b of [expiredBinding, transientProvisionBinding]) await broker.addOrUpdateLocalBinding(b);
  const ticketNow = Math.floor(Date.now() / 1000);
  await broker.acceptProducerTicket(
    signRelayTicketJwt(
      {
        iss: "commonswarm-edge",
        aud: "commonswarm-host-relay",
        role: "producer",
        jti: randomUUID(),
        owner_scope: "device",
        owner_user_id: owner,
        device_id: broker.identity.deviceId,
        device_generation: 1,
        control_key_epoch: 1,
        active_control_key_ids: [],
        iat: ticketNow,
        exp: ticketNow + 60,
        bindings: [expiredBinding, transientProvisionBinding].map((b) => ({
          binding_id: b.binding_id,
          binding_epoch: b.binding_epoch,
          workspace_id: b.workspace_id,
          principal_id: b.principal_id,
          engine_thread_id_sha256: computeLocalBindingThreadSha256(b)!,
        })),
      },
      signing,
    ),
  );

  const readyReports: Array<{ binding_id: string; ready: boolean; problem?: string }> = [];
  const origSetReady = broker.setChannelWakeReady.bind(broker);
  broker.setChannelWakeReady = (params: Record<string, unknown>) => {
    readyReports.push({
      binding_id: String(params.binding_id),
      ready: params.ready === true,
      ...(typeof params.problem === "string" ? { problem: params.problem } : {}),
    });
    return origSetReady(params);
  };

  let nowMs = Date.now();
  const host = {
    getWakeStateDir: () => wakeDir,
    getOwnerAuthToken: () => boot,
    getVerifiedOwnerSocketPath: () => socket,
    getStatus: () => ({ ownerUserId: owner, deviceId: broker.identity.deviceId, deviceGeneration: 1 }),
    reloadWakeSeats: () => {},
  } as unknown as EmbeddedHostSupervisor;
  const accounts = {
    getAccounts: () => [{ userId: owner, loginId: "local-login" }],
    getActiveWorkspaceId: () => expiredBinding.workspace_id,
    getViewGeneration: () => 1,
    getValidAccessToken: async () => "owner-jwt",
  } as unknown as ShellAccountManager;
  let transientInspectCalls = 0;
  const connection = {
    async command(_pinned: unknown, request: { command: Record<string, unknown> }) {
      assert.equal(request.command.kind, "reconcile_channel_wake_policy");
      if (request.command.binding_id === transientProvisionBinding.binding_id && request.command.action === "inspect") {
        transientInspectCalls += 1;
      }
      return { admitted: true, inbound_policy: "workspace_untrusted" };
    },
  } as unknown as ShellConnectionManager;

  const wake = new DesktopChannelWake(host, accounts, connection, target, async () => true, {
    nowMs: () => nowMs,
    timerMs: 600_000,
  });
  t.after(() => wake.stop());

  // Tick 1: expiredBinding hits 401 session_expired -> quarantined immediately; transientProvisionBinding backs off 30s.
  await wake.refresh(false);
  assert.equal(renew401Calls, 1);
  assert.equal(transientInspectCalls, 1);
  const provAfterTick1 = transientProvisionCalls;
  assert.ok(provAfterTick1 >= 1);
  assert.ok(
    readyReports.some((r) => r.binding_id === expiredBinding.binding_id && r.ready === false && r.problem === "session_expired"),
    "terminal 401 session_expired must report exact problem code",
  );

  // Tick 2 (+40s): expiredBinding stays quarantined (0 retries!); transientProvisionBinding retries (attempt 2 -> 60s backoff).
  nowMs += 40_000;
  await wake.refresh(false);
  assert.equal(renew401Calls, 1, "terminal 401 session_expired must NEVER loop every 40s");
  assert.equal(transientInspectCalls, 2);
  const provAfterTick2 = transientProvisionCalls;
  assert.ok(provAfterTick2 > provAfterTick1);

  // Tick 3 (+40s after attempt 2): transientProvisionBinding must STILL be in 60s backoff (NOT reset to 30s by cloud inspect!).
  nowMs += 40_000;
  await wake.refresh(false);
  assert.equal(renew401Calls, 1);
  assert.equal(transientInspectCalls, 2, "transientBackoff must not reset after cloud inspect when provisioning fails");
  assert.equal(transientProvisionCalls, provAfterTick2);

  // Tick 4 (+25s more, total +65s after attempt 2): transientProvisionBinding retries (attempt 3 -> 120s backoff); expired stays halted.
  nowMs += 25_000;
  await wake.refresh(false);
  assert.equal(renew401Calls, 1);
  assert.equal(transientInspectCalls, 3);
  assert.ok(transientProvisionCalls > provAfterTick2);

  // Part 4: HTTP 401 unauthenticated from managed renew_agent_session AND acquire_agent_session
  // (via real DesktopChannelWake -> provisionBridgeWakeSeat -> AgentSessionClient) preserves status/code,
  // reports ready=false with problem="unauthenticated", and makes zero further calls across repeated reconciliations.
  for (const failKind of ["renew_agent_session", "acquire_agent_session"] as const) {
    const subRoot = realpathSync(mkdtempSync(join(tmpdir(), `cs-wake-unauth-${failKind}-`)));
    const subProject = join(subRoot, "project");
    const subWakeDir = join(subRoot, "bridge");
    const subBrokerDir = join(subRoot, "broker");
    for (const d of [subProject, subWakeDir, subBrokerDir]) mkdirSync(d, { mode: 0o700 });
    const subSocket = join(subRoot, "owner.sock");
    const subBridgeSocket = join(subRoot, "bridge.sock");
    const subBoot = randomBytes(32).toString("hex");
    const subBridgeAuth = randomBytes(32).toString("hex");

    const binding: LocalBindingRecord = {
      binding_id: randomUUID(),
      binding_epoch: 1,
      principal_id: randomUUID(),
      workspace_id: randomUUID(),
      engine_env_id: "local",
      engine_project_id: "project",
      engine_thread_id: `thr-unauth-${failKind}`,
      provider: "codex",
      inbound_policy: "workspace_untrusted",
      channel_wake_only: true,
      workspace_root: subProject,
    };

    let managedCalls = 0;
    let membersCalls = 0;
    const subCloud = createServer(async (req, res) => {
      const send = (status: number, body: unknown) =>
        res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = JSON.parse(raw) as Record<string, unknown>;
      if (body.resource === "members") {
        membersCalls += 1;
        send(200, {
          ok: true,
          status: "accepted",
          members: [],
          agents: [],
          identity: {
            credential_valid: true,
            workspace_id: binding.workspace_id,
            principal_id: binding.principal_id,
            owner_user_id: owner,
          },
        });
        return;
      }
      const cmd = (body.command ?? {}) as Record<string, unknown>;
      const kind = String(cmd.kind ?? "");
      if (kind === "renew_agent_session" || kind === "acquire_agent_session") {
        managedCalls += 1;
        if (kind === failKind) {
          send(401, { error: "unauthenticated", message: "Bearer token rejected" });
          return;
        }
        // When testing acquire_agent_session 401, fail renew with session_expired first so acquire runs.
        send(401, { error: "session_expired" });
        return;
      }
      send(200, { ok: true, status: "accepted", generation: 1 });
    });
    subCloud.listen(0, "127.0.0.1");
    await once(subCloud, "listening");
    t.after(() => { subCloud.closeAllConnections(); subCloud.close(); });
    const subCloudUrl = "http://127.0.0.1:" + (subCloud.address() as { port: number }).port;
    const subTarget = cloudTarget(subCloudUrl, "anonymous");

    const seatDir = wakeSeatDir(subWakeDir, binding.binding_id, binding.binding_epoch);
    mkdirSync(seatDir, { recursive: true, mode: 0o700 });
    const credFile = join(seatDir, CONNECT_PROFILE_FILES.credential);
    await writeSecureJsonFile(
      credFile,
      JSON.stringify(
        agentCredentialArtifact({
          principalId: binding.principal_id,
          runId: randomUUID(),
          token: "swm_agt_" + randomBytes(32).toString("base64url"),
          tokenId: randomUUID(),
          expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        }),
      ),
    );
    if (failKind === "renew_agent_session") {
      await writeSessionContext(join(seatDir, "session.json"), {
        ...newSessionBinding({
          target: subTarget,
          workspaceId: binding.workspace_id,
          principalId: binding.principal_id,
          provider: "codex",
          mode: "interactive",
          hostSessionId: binding.binding_id,
          tokenFile: credFile,
        }),
        generation: 1,
        enforcement: "enabled",
      });
    }

    const subSigning = generateRelayTicketSigningKey();
    const subBroker = new HostBroker({
      stateDir: subBrokerDir,
      ownerUserId: owner,
      embeddedWorkspace: subProject,
      verifiedCodexChannelWake: true,
      initialPolicy: { ...createDefaultHostPolicy(), allowed_workspace_roots: [subProject] },
      relayTicketVerifyJwks: { keys: [subSigning.publicJwk] },
      engineAdapter: new EngineAdapter({ transport: { async call<T>() { return { ok: true } as T; } } }),
    });
    const subIpc = new BrokerIpcServer({
      broker: subBroker,
      ownerSocketPath: subSocket,
      bridgeSocketPath: subBridgeSocket,
      ownerAuthToken: subBoot,
      bridgeAuthToken: subBridgeAuth,
    });
    await subIpc.start();
    t.after(async () => { await subIpc.close(); subBroker.close(); rmSync(subRoot, { recursive: true, force: true }); });
    await subBroker.addOrUpdateLocalBinding(binding);
    const subNow = Math.floor(Date.now() / 1000);
    await subBroker.acceptProducerTicket(
      signRelayTicketJwt(
        {
          iss: "commonswarm-edge",
          aud: "commonswarm-host-relay",
          role: "producer",
          jti: randomUUID(),
          owner_scope: "device",
          owner_user_id: owner,
          device_id: subBroker.identity.deviceId,
          device_generation: 1,
          control_key_epoch: 1,
          active_control_key_ids: [],
          iat: subNow,
          exp: subNow + 60,
          bindings: [
            {
              binding_id: binding.binding_id,
              binding_epoch: binding.binding_epoch,
              workspace_id: binding.workspace_id,
              principal_id: binding.principal_id,
              engine_thread_id_sha256: computeLocalBindingThreadSha256(binding)!,
            },
          ],
        },
        subSigning,
      ),
    );

    const subReadyReports: Array<{ binding_id: string; ready: boolean; problem?: string }> = [];
    const origSubReady = subBroker.setChannelWakeReady.bind(subBroker);
    subBroker.setChannelWakeReady = (params: Record<string, unknown>) => {
      subReadyReports.push({
        binding_id: String(params.binding_id),
        ready: params.ready === true,
        ...(typeof params.problem === "string" ? { problem: params.problem } : {}),
      });
      return origSubReady(params);
    };

    let subNowMs = Date.now();
    let inspectCalls = 0;
    const subHost = {
      getWakeStateDir: () => subWakeDir,
      getOwnerAuthToken: () => subBoot,
      getVerifiedOwnerSocketPath: () => subSocket,
      getStatus: () => ({ ownerUserId: owner, deviceId: subBroker.identity.deviceId, deviceGeneration: 1 }),
      reloadWakeSeats: () => {},
    } as unknown as EmbeddedHostSupervisor;
    const subAccounts = {
      getAccounts: () => [{ userId: owner, loginId: "local-login" }],
      getActiveWorkspaceId: () => binding.workspace_id,
      getViewGeneration: () => 1,
      getValidAccessToken: async () => "owner-jwt",
    } as unknown as ShellAccountManager;
    const subConnection = {
      async command(_pinned: unknown, request: { command: Record<string, unknown> }) {
        assert.equal(request.command.kind, "reconcile_channel_wake_policy");
        if (request.command.action === "inspect") inspectCalls += 1;
        return { admitted: true, inbound_policy: "workspace_untrusted" };
      },
    } as unknown as ShellConnectionManager;

    const subWake = new DesktopChannelWake(subHost, subAccounts, subConnection, subTarget, async () => true, {
      nowMs: () => subNowMs,
      timerMs: 600_000,
    });
    t.after(() => subWake.stop());

    await subWake.refresh(false);
    assert.equal(inspectCalls, 1, failKind);
    assert.equal(membersCalls, 1, failKind);
    assert.equal(managedCalls, 1, failKind);
    assert.ok(
      subReadyReports.some((r) => r.binding_id === binding.binding_id && r.ready === false && r.problem === "unauthenticated"),
      `${failKind}: 401 unauthenticated must report ready=false with problem="unauthenticated"`,
    );

    // Repeated reconciliations (even well past max backoff and with force=true) must make ZERO further calls!
    subNowMs += 600_000;
    await subWake.refresh(false);
    subNowMs += 600_000;
    await subWake.refresh(true);
    assert.equal(inspectCalls, 1, `${failKind}: quarantined 401 unauthenticated must not re-inspect`);
    assert.equal(membersCalls, 1, `${failKind}: quarantined 401 unauthenticated must not re-read directory`);
    assert.equal(managedCalls, 1, `${failKind}: quarantined 401 unauthenticated must not retry ${failKind}`);
  }
});
