import assert from "node:assert/strict";
import test from "node:test";

import { STOCK_PEER_LINK_SCOPES, createStockPeerLinkPort } from "../apps/desktop/src/stock-peer-link-port.ts";
import type { StockPeerLinkInput } from "../../src/host/broker/stock-engine-bridge.ts";
import type { StockBinding } from "../packages/contracts/src/stock-scope.ts";

const scope: StockBinding = {
  ownerId: "owner-1", workspaceId: "workspace-1", seatId: "seat-1", projectId: "project-a", threadId: "thread-a",
  engineId: "engine-1", deviceId: "device-1", deviceGeneration: 1, bindingId: "binding-1", epoch: 1,
  canWrite: true, localOwner: true, keyId: "key-1", role: "owner",
};
const hostScope: StockBinding = {
  ...scope, kind: "host", engineId: "local", seatId: "", projectId: "", threadId: "", bindingId: "", epoch: 0,
  allowedProviders: ["codex"],
};
const link: StockPeerLinkInput = {
  method: "peerLinks.link",
  payload: { url: "https://peer.example.com/", pairingCode: "pairing-code-1", access: "approval-required" },
};

interface Harness {
  readonly sent: string[];
  readonly scopes: (readonly string[])[];
  readonly closed: { count: number };
  state: { current: boolean; live: boolean; authority: number; onOpen?: () => void };
  readonly port: ReturnType<typeof createStockPeerLinkPort>;
  readonly pinned: { isCurrent(workspaceId?: string): boolean };
}

function harness(): Harness {
  const sent: string[] = [];
  const scopes: (readonly string[])[] = [];
  const closed = { count: 0 };
  const state: Harness["state"] = { current: true, live: true, authority: 1 };
  const pinned = { isCurrent: (workspaceId?: string) => state.current && workspaceId === "workspace-1" };
  const port = createStockPeerLinkPort<number>({
    openTransport: async (requested) => {
      scopes.push(requested);
      state.onOpen?.();
      return {
        transport: {
          call: async (method: string, _params: Record<string, unknown>, beforeDispatch?: () => void) => {
            await Promise.resolve();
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
      return state.authority;
    },
    assertLive: (_pinned, _scope, access) => {
      if (state.authority !== access) throw new Error("authority changed");
    },
  });
  return { sent, scopes, closed, state, port, pinned };
}

const call = (h: Harness, input: StockPeerLinkInput = link, binding: StockBinding = scope, signal = new AbortController().signal) =>
  h.port.call(h.pinned as never, binding, input, signal, () => h.state.live);

test("a peer link call runs once on its own owner session with the access scopes only", async () => {
  const h = harness();
  assert.deepEqual(await call(h), { ok: true });
  assert.deepEqual(h.sent, ["peerLinks.link"]);
  assert.deepEqual(h.scopes, [STOCK_PEER_LINK_SCOPES]);
  assert.deepEqual([...STOCK_PEER_LINK_SCOPES], ["orchestration:read", "access:read", "access:write"]);
  assert.equal(h.closed.count, 1);
});

test("the admitted local owner host scope may list and link, but never answer a thread's request", async () => {
  const host = hostScope;
  const listed = harness();
  assert.deepEqual(await call(listed, { method: "peerLinks.list", payload: {} }, host), { ok: true });
  assert.deepEqual(listed.sent, ["peerLinks.list"]);
  const answered = harness();
  await assert.rejects(call(answered, {
    method: "peerLinks.answerRequest", payload: { threadId: "", turnItemId: "item-1", answer: { type: "decline" } },
  }, host));
  assert.deepEqual(answered.sent, []);
  assert.deepEqual(answered.scopes, []);
});

test("an answer for another thread never opens an owner session", async () => {
  const h = harness();
  await assert.rejects(call(h, {
    method: "peerLinks.answerRequest", payload: { threadId: "thread-b", turnItemId: "item-1", answer: { type: "decline" } },
  }));
  assert.deepEqual(h.sent, []);
  assert.deepEqual(h.scopes, []);
});

test("remote, viewer, read-only and keyless bindings make zero engine calls", async () => {
  for (const bad of [
    { ...scope, localOwner: false },
    { ...scope, role: "viewer" as const },
    { ...scope, canWrite: false },
    { ...scope, keyId: undefined },
    { ...hostScope, localOwner: false },
    { ...hostScope, allowedProviders: undefined },
  ]) {
    const h = harness();
    await assert.rejects(call(h, link, bad));
    assert.deepEqual(h.sent, [], JSON.stringify(bad));
    assert.deepEqual(h.scopes, [], JSON.stringify(bad));
  }
});

test("a downgrade while the owner session opens reaches zero engine calls", async (t) => {
  const drifts: ReadonlyArray<readonly [string, (h: Harness) => void]> = [
    ["settings authority revoked", (h) => { h.state.authority = 0; }],
    ["account context switched", (h) => { h.state.current = false; }],
    ["bridge registration no longer live", (h) => { h.state.live = false; }],
  ];
  for (const [label, drift] of drifts) {
    await t.test(label, async () => {
      const h = harness();
      h.state.onOpen = () => drift(h);
      await assert.rejects(call(h));
      assert.deepEqual(h.sent, [], label);
      assert.equal(h.closed.count, 1, `${label} closes the owner session`);
    });
  }
});

test("drift between the post-open authorization and the send is caught by the send fence", async (t) => {
  const drifts: ReadonlyArray<readonly [string, (h: Harness) => void]> = [
    ["live local authority moved", (h) => { h.state.authority = 2; }],
    ["account context switched", (h) => { h.state.current = false; }],
    ["bridge registration no longer live", (h) => { h.state.live = false; }],
  ];
  for (const [label, drift] of drifts) {
    await t.test(label, async () => {
      const h = harness();
      const sent: string[] = [];
      const port = createStockPeerLinkPort<number>({
        openTransport: async () => ({
          transport: {
            call: async (method: string, _params: Record<string, unknown>, beforeDispatch?: () => void) => {
              await Promise.resolve();
              drift(h);
              beforeDispatch?.();
              sent.push(method);
              return { ok: true };
            },
          },
          close: async () => undefined,
        }),
        authorizeSettings: async () => h.state.authority,
        assertLive: (_pinned, _scope, access) => {
          if (h.state.authority !== access) throw new Error("authority changed");
        },
      });
      await assert.rejects(port.call(h.pinned as never, scope, link, new AbortController().signal, () => h.state.live));
      assert.deepEqual(sent, [], label);
    });
  }
});

test("an aborted call never sends and closes the owner session", async () => {
  const h = harness();
  const controller = new AbortController();
  h.state.onOpen = () => controller.abort();
  await assert.rejects(call(h, link, scope, controller.signal));
  assert.deepEqual(h.sent, []);
  assert.ok(h.closed.count >= 1);
});
