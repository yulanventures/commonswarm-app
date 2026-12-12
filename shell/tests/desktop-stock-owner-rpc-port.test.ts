import assert from "node:assert/strict";
import test from "node:test";

import { stockOwnerRpcAdmits, stockOwnerRpcInput, type StockOwnerRpcInput } from "../../src/host/broker/stock-provider-setup.ts";
import { STOCK_OWNER_RPC_SCOPES, createStockOwnerRpcPort } from "../apps/desktop/src/stock-owner-rpc-port.ts";
import type { StockBinding } from "../packages/contracts/src/stock-scope.ts";

const seat: StockBinding = {
  ownerId: "owner-1", workspaceId: "workspace-1", seatId: "seat-1", projectId: "project-a", threadId: "thread-a",
  engineId: "local", deviceId: "device-1", deviceGeneration: 1, bindingId: "binding-1", epoch: 1,
  canWrite: true, localOwner: true, keyId: "key-1", role: "owner",
};
const hostBinding: StockBinding = {
  kind: "host", ownerId: "owner-1", workspaceId: "workspace-1", seatId: "", projectId: "", threadId: "",
  engineId: "local", deviceId: "device-1", deviceGeneration: 1, bindingId: "", epoch: 0,
  canWrite: true, localOwner: true, keyId: "key-1", role: "owner", allowedProviders: ["codex"],
};
const signIn: StockOwnerRpcInput = {
  method: "provider.mcpSignIn.start",
  payload: { threadId: "thread-a", providerThreadId: "provider-thread-1", server: "linear" },
  secrets: [],
};
const install: StockOwnerRpcInput = {
  method: "server.prepareAcpRegistryAgent", payload: { agentId: "agent-a" }, secrets: [],
};
const bindProject: StockOwnerRpcInput = {
  method: "issueTrackers.bindProject",
  payload: { projectId: "project-a", binding: { tracker: "linear", scope: "OURS" } },
  secrets: [],
};

interface Access {
  readonly allowedProviders: readonly string[];
  readonly allowedAcpAgents: readonly string[];
  readonly authority: number;
}

interface Harness {
  readonly sent: string[];
  readonly scopes: Array<readonly string[]>;
  readonly closed: { count: number };
  state: { current: boolean; live: boolean; authority: number; agents: string[]; onOpen?: () => void; onCall?: () => void };
  readonly port: ReturnType<typeof createStockOwnerRpcPort>;
  readonly pinned: { isCurrent(workspaceId?: string): boolean };
}

function harness(): Harness {
  const sent: string[] = [];
  const scopes: Array<readonly string[]> = [];
  const closed = { count: 0 };
  const state: Harness["state"] = { current: true, live: true, authority: 1, agents: ["agent-a"] };
  const pinned = { isCurrent: (workspaceId?: string) => state.current && workspaceId === "workspace-1" };
  const port = createStockOwnerRpcPort<Access>({
    openTransport: async (requested) => {
      scopes.push([...requested]);
      state.onOpen?.();
      return {
        transport: {
          call: async (method: string, _params: Record<string, unknown>, beforeDispatch?: () => void) => {
            // The connection opens after the post-open authorization; drift lands in that gap.
            await Promise.resolve();
            state.onCall?.();
            beforeDispatch?.();
            sent.push(method);
            return { ok: true };
          },
        },
        close: async () => { closed.count++; },
      };
    },
    authorizeSettings: async () => {
      await Promise.resolve();
      if (state.authority === 0) throw new Error("revoked");
      return { allowedProviders: ["codex"], allowedAcpAgents: [...state.agents], authority: state.authority };
    },
    admits: (input, access) => stockOwnerRpcAdmits(input, access),
    assertLive: (_pinned, _scope, access) => {
      if (state.authority !== access.authority || JSON.stringify(state.agents) !== JSON.stringify(access.allowedAcpAgents)) {
        throw new Error("authority changed");
      }
    },
  });
  return { sent, scopes, closed, state, port, pinned };
}

const call = (h: Harness, scope = seat, input = signIn, signal = new AbortController().signal) =>
  h.port.call(h.pinned as never, scope, input, signal, () => h.state.live);

test("an owner write reaches the engine once on its own narrow session when authority holds throughout", async () => {
  const h = harness();
  assert.deepEqual(await call(h), { ok: true });
  assert.deepEqual(h.sent, ["provider.mcpSignIn.start"]);
  assert.deepEqual(h.scopes, [[...STOCK_OWNER_RPC_SCOPES]]);
  assert.deepEqual([...STOCK_OWNER_RPC_SCOPES], ["orchestration:read", "settings:write", "providers:manage"]);
  assert.equal(h.closed.count, 1);
  assert.deepEqual(await call(h, hostBinding, install), { ok: true });
});

test("a downgrade while the owner session opens reaches zero engine calls", async (t) => {
  const drifts: ReadonlyArray<readonly [string, (h: Harness) => void]> = [
    ["settings authority revoked", (h) => { h.state.authority = 0; }],
    ["account context switched", (h) => { h.state.current = false; }],
    ["bridge registration no longer live", (h) => { h.state.live = false; }],
    ["agent removed from the ACP allowlist", (h) => { h.state.agents = []; }],
  ];
  for (const [label, drift] of drifts) {
    await t.test(label, async () => {
      const h = harness();
      h.state.onOpen = () => drift(h);
      await assert.rejects(call(h, hostBinding, install));
      assert.deepEqual(h.sent, [], label);
      assert.equal(h.closed.count, 1, `${label} closes the owner session`);
    });
  }
});

test("authority that changes after re-authorization but before the send is caught by the send fence", async (t) => {
  const drifts: ReadonlyArray<readonly [string, (h: Harness) => void]> = [
    ["live local authority moved", (h) => { h.state.authority = 2; }],
    ["ACP allowlist changed", (h) => { h.state.agents = ["agent-b"]; }],
    ["account context switched", (h) => { h.state.current = false; }],
    ["bridge registration no longer live", (h) => { h.state.live = false; }],
  ];
  for (const [label, drift] of drifts) {
    await t.test(label, async () => {
      const h = harness();
      h.state.onCall = () => drift(h);
      await assert.rejects(call(h, hostBinding, install));
      assert.deepEqual(h.sent, [], label);
    });
  }
});

test("an aborted call never sends and closes the owner session", async () => {
  const h = harness();
  const controller = new AbortController();
  h.state.onOpen = () => controller.abort();
  await assert.rejects(call(h, seat, signIn, controller.signal));
  assert.deepEqual(h.sent, []);
  assert.ok(h.closed.count >= 1);
});

test("an empty ACP allowlist refuses every install before a session opens", async () => {
  const h = harness();
  h.state.agents = [];
  await assert.rejects(call(h, hostBinding, install));
  assert.deepEqual(h.scopes, []);
  assert.deepEqual(h.sent, []);
});

test("the binding kind, project and thread must match the method before any session opens", async () => {
  const refused: ReadonlyArray<readonly [string, StockBinding, StockOwnerRpcInput]> = [
    ["viewer", { ...seat, role: "viewer" }, signIn],
    ["read-only", { ...seat, canWrite: false }, signIn],
    ["keyless", { ...seat, keyId: undefined }, signIn],
    ["not the local owner", { ...seat, localOwner: false }, signIn],
    ["environment-wide write on a seat", seat, install],
    ["thread write on the host binding", hostBinding, signIn],
    ["host binding that is not admitted", { ...hostBinding, role: "admin" }, install],
    ["thread write without a bound thread", { ...seat, threadId: "" }, signIn],
    ["ACP write without a bound thread", { ...seat, threadId: "" }, {
      method: "server.logoutAcpRegistry", payload: { instanceId: "codex" }, secrets: [],
    }],
    ["project settings on the host binding", hostBinding, bindProject],
    ["project settings on a host-kind binding naming the project", { ...seat, kind: "host" }, bindProject],
    ["project settings for a viewer", { ...seat, role: "viewer" }, bindProject],
    ["project settings for another project", seat, { ...bindProject, payload: { ...bindProject.payload, projectId: "project-b" } }],
    ["another thread", seat, { ...signIn, payload: { ...signIn.payload, threadId: "thread-b" } }],
    ["another project", seat, {
      method: "server.disableAcpRegistryProvider",
      payload: { instanceId: "codex", projectId: "project-b", providerId: "provider-1" }, secrets: [],
    }],
  ];
  for (const [label, bad, input] of refused) {
    const h = harness();
    await assert.rejects(call(h, bad, input), label);
    assert.deepEqual(h.scopes, [], label);
    assert.deepEqual(h.sent, [], label);
  }
});

test("project settings run on the owner's project binding without a bound thread", async () => {
  const h = harness();
  assert.deepEqual(await call(h, { ...seat, threadId: "" }, bindProject), { ok: true });
  assert.deepEqual(h.sent, ["issueTrackers.bindProject"]);
  assert.equal(h.closed.count, 1);
});

test("an ACP provider base URL that names a link-local or metadata host is refused, since it receives the owner's key headers", () => {
  const provider = (baseUrl: string) => stockOwnerRpcInput("server.setAcpRegistryProvider", {
    instanceId: "codex", projectId: "project-a", providerId: "provider-1", apiType: "openai", baseUrl,
    headers: { authorization: "Bearer sk-canary-value" },
  }, seat);
  assert.notEqual(provider("https://llm.example.com/v1"), null);
  for (const baseUrl of [
    "https://169.254.169.254/latest", "https://[fe80::1]/v1", "https://[::ffff:169.254.169.254]/v1",
    "https://metadata.goog/v1", "https://metadata.goog./v1", `https://llm.${"intern"}al/v1`,
  ]) {
    assert.equal(provider(baseUrl), null, baseUrl);
  }
});
