import assert from "node:assert/strict";
import { chmod, mkdtemp, rm } from "node:fs/promises";
import type { lstatSync, readFileSync } from "node:fs";
import { EventEmitter } from "node:events";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { PinnedAccountContext, PublicShellConfig } from "../packages/contracts/src/index.ts";
import { RelaySessionClient, type PinnedHostIdentity } from "../packages/session-client/src/index.ts";
import { fetchOwnerHostDirectoryResult } from "../apps/web/src/agent-dm/host-directory.ts";
import {
  createDesktopSessionWebSocketFactory,
  type DesktopSessionBridgeEvent,
  type DesktopSessionBridgeLike,
} from "../apps/web/src/agent-dm/desktop-session-socket.ts";
import { DesktopSessionTransportManager, readInstalledBrokerUid } from "../apps/desktop/src/session-transport.ts";

test("installed Broker UID requires protected root-owned metadata", () => {
  let unsafePath = "";
  const lstat = ((path: string) => ({
    uid: 0,
    mode: path === unsafePath ? 0o775 : 0o755,
    size: 200,
    isDirectory: () => !path.endsWith(".json"),
    isFile: () => path.endsWith(".json"),
  })) as typeof lstatSync;
  const readStamp = (() => JSON.stringify({
    schemaVersion: 1, ok: true, anchorName: "com.commonswarm.engine", brokerUid: 491,
  })) as typeof readFileSync;
  assert.equal(readInstalledBrokerUid(lstat, readStamp), 491);
  unsafePath = "/opt/commonswarm";
  assert.equal(readInstalledBrokerUid(lstat, readStamp), null);
  unsafePath = "/opt/commonswarm/pf-stamp/engine-pf.json";
  assert.equal(readInstalledBrokerUid(lstat, readStamp), null);
});

test("renderer cold start discovers scoped bindings and opens an authenticated local session without a cloud ticket", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "cs-discover-"));
  const path = join(dir, "owner.sock");
  const pin: PinnedHostIdentity = {
    deviceId: "30000000-0000-4000-8000-000000000011",
    deviceGeneration: 1,
    identityPubEd25519: "A".repeat(43),
    identityFingerprintSha256: "0".repeat(64),
    identitySasFingerprint: "0000:0000:0000:0000:0000:0000:0000:0000",
    pinnedAt: new Date().toISOString(),
  };
  const bindingId = "40000000-0000-4000-8000-000000000011";
  const binding = {
    binding_id: bindingId, binding_epoch: 2, workspace_id: "active",
    principal_id: "seat", engine_env_id: "env", engine_project_id: "project",
    engine_thread_id: "thread", inbound_policy: "owner_only",
  };
  const otherId = "40000000-0000-4000-8000-000000000012";
  const server = createServer((socket) => {
    socket.once("data", (bytes) => {
      const request = JSON.parse(bytes.toString());
      const status = {
        device_id: pin.deviceId, device_generation: pin.deviceGeneration,
        owner_user_id: "owner", identity_pubkey_ed25519: pin.identityPubEd25519,
        active_binding_ids: [bindingId, otherId],
        bindings: [binding, { ...binding, binding_id: otherId, workspace_id: "other" }],
      };
      assert.ok(request.method === "status" || request.method === "hello");
      socket.write(JSON.stringify({ type: "response", id: request.id, ok: true, result: status }) + "\n");
    });
  });
  t.after(async () => {
    server.close();
    await rm(dir, { recursive: true });
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(path, resolve);
  });
  await chmod(path, 0o600);
  const apiUrl = "https://api.commonswarm.com";
  const events = new EventEmitter();
  const manager = new DesktopSessionTransportManager({
    config: { apiUrl } as PublicShellConfig,
    localBrokerSocketPath: path,
    onSessionEvent: (event) => events.emit("session", event),
    remoteWebSocketFactory: () => { throw new Error("Offline session must stay local"); },
  });
  let active = true;
  const context: PinnedAccountContext = {
    userId: "owner", loginId: "login", workspaceId: "active", viewGeneration: 3,
    isCurrent: (workspaceId) => active && workspaceId === "active",
  };
  const bridge: DesktopSessionBridgeLike = {
    discoverLocalHost: async ({ context: claim, pins }) => {
      assert.equal(claim.loginId, context.loginId);
      assert.equal(claim.workspaceId, context.workspaceId);
      return { ok: true, data: await manager.discoverLocalHost(context, pins) };
    },
    openSessionSocket: async ({ context: claim, ...request }) => {
      assert.equal(claim.viewGeneration, context.viewGeneration);
      assert.equal(request.localOnly, true);
      return { ok: true, data: await manager.openSession(context, request) };
    },
    sendSessionFrame: async ({ sessionId, frameJson }) => {
      await manager.sendSessionFrame(context, sessionId, frameJson);
      return { ok: true };
    },
    closeSessionSocket: async ({ sessionId }) => ({ ok: true, data: { closed: manager.closeSession(sessionId) } }),
    onSessionEvent: (listener: (event: DesktopSessionBridgeEvent) => void) => {
      events.on("session", listener);
      return () => events.off("session", listener);
    },
  };
  const params = {
    apiUrl, anonKey: "anon", pinned: context, expectedWorkspaceId: "active",
    getAccessToken: async () => "test-token",
    fetchFn: async () => { throw new TypeError("cloud unreachable"); },
  };
  const result = await fetchOwnerHostDirectoryResult(params, bridge, async (scope) => {
    assert.deepEqual(scope, { origin: apiUrl, userId: context.userId });
    return [pin];
  });
  // A cloud outage stays transient; the verified local host rides along as local facts.
  assert.equal(result.kind, "transient_error");
  assert.ok(result.kind === "transient_error" && result.localFacts);
  const localFacts = result.kind === "transient_error" ? result.localFacts! : null;
  assert.deepEqual(localFacts!.bindings.map((item) => item.bindingId), [bindingId]);
  const [target] = localFacts!.bindings;
  assert.ok(target);

  const factory = createDesktopSessionWebSocketFactory(bridge, () => active ? context : null);
  let ticketAttempts = 0;
  const client = new RelaySessionClient({
    apiUrl, anonKey: params.anonKey, pinned: context, expectedWorkspaceId: "active",
    target: { lane: "owner", bindingId },
    localBrokerTarget: target,
    webSocketFactory: factory,
    getAccessToken: async () => { throw new Error("ticket credentials unavailable"); },
    fetchFn: async () => { ticketAttempts++; throw new TypeError("ticket service unreachable"); },
  });
  t.after(() => {
    client.dispose();
    factory.dispose();
    manager.closeAll("test_cleanup");
  });
  const ticket = await client.connect();
  assert.equal(ticket.ticket, "local_broker_uds");
  assert.equal(ticketAttempts, 0);

  assert.equal((await fetchOwnerHostDirectoryResult(params, bridge,
    async () => [{ ...pin, deviceGeneration: 2 }])).kind, "transient_error");
  assert.equal(await manager.discoverLocalHost({ ...context, userId: "other" }, [pin]), null);
  assert.equal((await fetchOwnerHostDirectoryResult(params, bridge, async () => {
    active = false;
    return [pin];
  })).kind, "stale_context");
});
