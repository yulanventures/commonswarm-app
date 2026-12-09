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
import { HostBroker } from "../../src/host/broker/broker.js";
import { generateRelayTicketSigningKey, signRelayTicketJwt } from "../../src/host/broker/crypto.js";
import { BrokerIpcServer } from "../../src/host/broker/ipc.js";
import { computeLocalBindingThreadSha256, createDefaultHostPolicy, type LocalBindingRecord } from "../../src/host/broker/policy.js";
import { EngineAdapter } from "../../src/host/engine-adapter/client.js";
import { CloudTransportError } from "../packages/cloud-transport/src/index.ts";
import type { EmbeddedHostSupervisor } from "../apps/desktop/src/embedded-host.ts";
import { DesktopChannelWake } from "../apps/desktop/src/channel-wake.ts";
import { ChannelWakeMcp } from "../apps/desktop/src/channel-wake-mcp.ts";
import type { ShellAccountManager } from "../packages/runtime/src/account-manager.ts";
import type { ShellConnectionManager } from "../packages/runtime/src/connection-manager.ts";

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
  const seats = ["first", "background", "private", "unsupported", "broken"].map(label => {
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
      if (req.url?.includes("relay-auth")) { send(503, {}); return; }
      const seat = seats.find(s => "Bearer " + s.token === req.headers.authorization);
      assert.ok(seat);
      assert.equal(request.workspace_id, seat.binding.workspace_id);
      const signal = { id: seat.signal, workspace_id: seat.binding.workspace_id, channel_id: seat.channel,
        thread_root_id: seat.threadRoot, to_agent: seat.binding.principal_id, from: owner, from_kind: "user",
        mentions: [{ kind: "agent", id: seat.binding.principal_id, position: 0, source: "explicit" }],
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
        assert.equal(request.signal_id, seat.signal);
        if (seat.removeOnRead) seat.admitted = false;
        ok({ signals: seat.admitted ? [signal] : [], has_more: false });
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
          const deliveries = seat.claimed ? [] : [{ signal, lease_id: randomUUID(),
            leased_until: new Date(Date.now() + 60_000).toISOString(), sender_owner_relation: "same_owner" }];
          seat.claimed = true;
          ok({ deliveries, pending_delivery_count: deliveries.length, terminal_delivery_failure_count: 0,
            capabilities: { delivery_claim: 1, delivery_ack: 1, sender_owner_relation: 1 } });
          break;
        }
        case "ack_agent_delivery":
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
    await until(() => lostAck && seats[1]!.replies === 1, "committed dispatch with lost acknowledgement");
    await stopChild();
    await startChild();
    await until(() => seats.slice(0, 2).every(s => s.observed && s.replies === 1), "both seat-authenticated replies and receipts");
    assert.deepEqual(seats.map(s => s.turns), [1, 1, 0, 0, 0]);
    assert.deepEqual(seats.map(s => s.mints), [1, 1, 0, 0, 1]);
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
    assert.deepEqual(seats.map(s => s.turns), [2, 1, 0, 0, 0]);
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
