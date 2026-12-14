import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { StockBridgePool, STOCK_BRIDGE_POOL_MAX_SEATS } from "../apps/desktop/src/stock-bridge-pool.ts";
import type { StockSocketEvent } from "../apps/desktop/src/stock-engine-bridge.ts";
import type { StockBinding } from "../packages/contracts/src/stock-scope.ts";
import {
  readLocalStockBindings,
  readLocalStockEnvironments,
  readStockMarker,
  readStockRegistration,
  scopedStockAssetUrl,
  releaseStockSeat,
  selectStockSeat,
  setStockContextScopeKey,
  stockFetch,
  stockSocket,
  subscribeStockEnvironment,
  syncLocalStockSeats,
} from "../apps/web/src/upstream-shims/lib/stock-ipc.ts";

const seat = (n: number) => ({ seatId: "seat-" + n, threadId: "thread-" + n, label: "Agent " + n });
const open = (n: number) => selectStockSeat(seat(n).seatId, seat(n).threadId);
const profiles = () => readLocalStockEnvironments().map(({ environmentId, reference, httpOrigin, socketUrl }) =>
  ({ environmentId, reference, httpOrigin, socketUrl }));

// Real Desktop registration, authority and foreground tenure. No provider or engine required.
function harness(t: TestContext) {
  const context = {
    userId: "owner", loginId: "login", workspaceId: "workspace", viewGeneration: 1, isCurrent: () => true,
  };
  const frame = { url: "app://commonswarm/index.html" };
  const sender = { mainFrame: frame, send: () => {} };
  const caller = { sender, senderFrame: frame };
  const lease = {
    generation: 1, port: 0, token: "test", readinessSecret: "test",
    engineEnvironmentId: randomUUID(), expiresAt: Date.now() + 60_000,
  };
  let listener: ((event: StockSocketEvent) => void) | undefined;
  const denied = new Set<string>();
  const channelOnly = new Set<string>();
  const revokers = new Map<string, () => void>();
  const held = new Map<string, Promise<void>>();
  const bindings = new Map<string, StockBinding>();
  const pool = new StockBridgePool({
    getWindow: () => sender,
    origins: new Set(["app://commonswarm"]),
    getContext: () => context,
    getLease: () => lease,
    resolveBinding: async (_, threadId) => {
      const wait = held.get(threadId);
      if (wait) await wait;
      if (denied.has(threadId)) return null;
      if (!bindings.has(threadId)) {
        bindings.set(threadId, {
          ...seat(Number(threadId.split("-")[1])), ownerId: context.userId, workspaceId: context.workspaceId,
          deviceId: "device", deviceGeneration: 1, engineId: "local", epoch: 1, bindingId: randomUUID(),
          projectId: "project", role: "owner", localOwner: true, keyId: "test-key",
          canWrite: !channelOnly.has(threadId),
          ...(channelOnly.has(threadId) ? { channelWakeOnly: true } : {}),
        });
      }
      return bindings.get(threadId)!;
    },
    watchBinding: async (scope, signal, revoke) => {
      revokers.set(scope.threadId, revoke);
      signal.addEventListener("abort", () => revokers.delete(scope.threadId), { once: true });
    },
    authorizeSettings: async () => ({ allowedProviders: ["codex"] }),
    send: (_, event) => listener?.(event),
  });
  const calls = { opened: 0, closed: 0, reads: 0 };
  let holdNextReply: (() => Promise<void>) | undefined;
  const bridge = {
    register: async (raw: unknown) => {
      const reply = await pool.invoke("register", caller, raw);
      const hold = holdNextReply;
      holdNextReply = undefined;
      if (hold) await hold();
      return reply;
    },
    release: (raw: unknown) => pool.invoke("release", caller, raw),
    open: async ({ id }: { id: string }) => {
      calls.opened++;
      queueMicrotask(() => listener?.({ kind: "open", id }));
      return { ok: true, data: { id } };
    },
    close: async () => { calls.closed++; return { ok: true }; },
    http: async () => {
      calls.reads++;
      return { ok: true, data: { status: 200, headers: [], body: "{}" } };
    },
    cancel: async () => ({ ok: true }),
    send: async () => ({ ok: true }),
    onEvent: (next: typeof listener) => { listener = next; return () => { listener = undefined; }; },
  };
  Object.defineProperty(globalThis, "window", {
    value: { location: { protocol: "app:", host: "commonswarm" }, commonswarmStock: bridge },
    configurable: true,
  });
  setStockContextScopeKey("scope-a");
  t.after(() => {
    setStockContextScopeKey("");
    pool.clearAll();
    Reflect.deleteProperty(globalThis, "window");
  });
  return {
    pool, caller, context, calls, denied, channelOnly, revokers, held,
    pauseReply() {
      const ready = Promise.withResolvers<void>();
      const resume = Promise.withResolvers<void>();
      holdNextReply = () => { ready.resolve(); return resume.promise; };
      return { ready: ready.promise, resume: resume.resolve };
    },
  };
}

test("a local channel-only registration exposes its label but never warms or promotes a private chat", async (t) => {
  const { channelOnly, calls, pool } = harness(t);
  channelOnly.add(seat(1).threadId);
  channelOnly.add(seat(2).threadId);
  await syncLocalStockSeats([seat(1)]);
  assert.equal(readLocalStockBindings()[0]?.channelWakeOnly, true);
  assert.deepEqual(readLocalStockEnvironments(), []);
  assert.equal(await open(1), false);
  assert.equal(await open(2), false, "a click before the background check must also fail closed");
  assert.equal(pool.foregroundReference, null);
  assert.equal(readStockRegistration(), undefined);
  assert.deepEqual(readLocalStockEnvironments(), []);
  assert.deepEqual(calls, { opened: 0, closed: 0, reads: 0 });
  setStockContextScopeKey("scope-b");
  assert.deepEqual(readLocalStockBindings(), []);
});

test("agent → channel → agent preserves scoped profiles, adopted sockets and order, and ends connector access", async (t) => {
  const { pool, context, calls, revokers } = harness(t);
  const roster = [seat(1), seat(2)];
  await syncLocalStockSeats(roster);
  const original = profiles();
  const sockets = readLocalStockEnvironments().map((local) => stockSocket(local.socketUrl));
  // Consume all prewarmed resources. A second warmup on promotion would now open extra sockets.
  for (const entry of readLocalStockEnvironments()) {
    for (const path of ["/.well-known/t3/environment", "/api/auth/session", "/api/orchestration/shell",
      "/api/orchestration/threads/" + entry.threadId + "/bounded"]) {
      await stockFetch(entry.httpOrigin + path, { headers: { authorization: "Bearer " + entry.marker } });
    }
  }
  const snapshots: ReturnType<typeof profiles>[] = [];
  const unsubscribe = subscribeStockEnvironment(() => snapshots.push(profiles()));
  for (const n of [1, 2, 1, 2]) {
    assert.equal(await open(n), true);
    assert.equal(readStockRegistration()?.seatId, seat(n).seatId);
    assert.equal(pool.foregroundReference, original[n - 1]!.reference);
    const grant = pool.connectorAuthorization();
    await grant.verify(context, false);
    await syncLocalStockSeats(roster);
    releaseStockSeat();
    assert.equal(readStockRegistration(), undefined);
    assert.equal(readStockMarker(), null);
    assert.equal(pool.foregroundReference, null);
    assert.equal(grant.signal.aborted, true);
    await assert.rejects(grant.verify(context, false), /unavailable/);
    assert.equal(pool.connectorAuthorization().signal.aborted, true);
    await syncLocalStockSeats(roster);
  }
  unsubscribe();
  for (const snapshot of snapshots) assert.deepEqual(snapshot, original);
  assert.deepEqual(calls, { opened: 2, closed: 0, reads: 8 });
  assert.deepEqual(sockets.map((s) => s.readyState), [1, 1]);
  revokers.get(seat(1).threadId)!();
  assert.deepEqual(sockets.map((s) => s.readyState), [3, 1]);
  assert.deepEqual(profiles(), [original[1]]);
  setStockContextScopeKey("scope-b");
  assert.deepEqual(profiles(), []);
  assert.equal(sockets[1]!.readyState, 3);
  assert.equal(pool.hasReference(original[1]!.reference), false);
});

test("leaving during a pending promotion cannot restore connector access or displace a newer promotion", async (t) => {
  const { pool, caller, held } = harness(t);
  await syncLocalStockSeats([seat(1), seat(2)]);
  const [a, b] = profiles();
  const pending = Promise.withResolvers<void>();
  held.set(seat(1).threadId, pending.promise);
  const first = open(1);
  releaseStockSeat();
  pending.resolve();
  assert.equal(await first, false);
  assert.equal(pool.foregroundReference, null);
  assert.equal(readStockRegistration(), undefined);
  assert.deepEqual(profiles(), [a, b]);

  const secondPending = Promise.withResolvers<void>();
  held.set(seat(2).threadId, secondPending.promise);
  const second = open(2);
  const delayed = { reference: a!.reference, foregroundOnly: true };
  assert.equal((await pool.invoke("release", caller, delayed)).ok, true);
  secondPending.resolve();
  assert.equal(await second, true);
  assert.equal(pool.foregroundReference, b!.reference);
  const current = { reference: b!.reference, foregroundOnly: true };
  assert.equal((await pool.invoke("release", { ...caller, senderFrame: null }, current)).ok, false);
  assert.equal((await pool.invoke("release", caller, { ...current, other: true })).ok, false);
  assert.equal((await pool.invoke("release", caller, { ...current, reference: "unknown" })).ok, false);
  assert.equal(pool.foregroundReference, b!.reference);
  releaseStockSeat(b!.reference);
  assert.equal(pool.hasReference(b!.reference), false);
});

test("a rejected promotion, a seat outside the pool and roster removal fully release their registrations", async (t) => {
  const { pool, denied } = harness(t);
  await syncLocalStockSeats([seat(1), seat(2)]);
  const [one, two] = profiles();
  denied.add(seat(1).threadId);
  assert.equal(await open(1), false);
  assert.equal(pool.hasReference(one!.reference), false);
  assert.equal(readStockRegistration(), undefined);
  assert.equal(await open(3), true);
  const selected = pool.foregroundReference!;
  releaseStockSeat();
  assert.equal(pool.hasReference(selected), false);
  assert.deepEqual(profiles(), [two]);
  await syncLocalStockSeats([]);
  assert.deepEqual(profiles(), []);
  assert.equal(pool.hasReference(two!.reference), false);
});

test("a superseded promotion cannot evict a successful return to the same seat", async (t) => {
  const { pool, held } = harness(t);
  await syncLocalStockSeats([seat(1), seat(2)]);
  const original = profiles();
  const pending = Promise.withResolvers<void>();
  held.set(seat(1).threadId, pending.promise);
  const first = open(1);
  releaseStockSeat();
  assert.equal(await open(2), true);
  releaseStockSeat();
  held.delete(seat(1).threadId);
  assert.equal(await open(1), true);
  pending.resolve();
  assert.equal(await first, false);
  assert.equal(readStockRegistration()?.seatId, seat(1).seatId);
  assert.equal(pool.foregroundReference, original[0]!.reference);
  assert.deepEqual(profiles(), original);
});

test("a delayed success cannot claim or retire a reference reused by the latest selection", async (t) => {
  const { pool, pauseReply } = harness(t);
  await syncLocalStockSeats([seat(1)]);
  const original = profiles();
  const delay = pauseReply();
  const first = open(1);
  await delay.ready;
  assert.equal(readStockRegistration(), undefined, "foreground requires a confirmed promotion");
  releaseStockSeat();
  assert.equal(pool.foregroundReference, null);
  assert.equal(await open(1), true);
  delay.resume();
  assert.equal(await first, false);
  assert.equal(pool.foregroundReference, original[0]!.reference);
  assert.deepEqual(profiles(), original);
});

test("an off-pool selection reserves one slot and refills it on leaving without churning the rest", async (t) => {
  harness(t);
  const cap = STOCK_BRIDGE_POOL_MAX_SEATS;
  const roster = Array.from({ length: cap + 2 }, (_, i) => seat(i + 1));
  await syncLocalStockSeats(roster);
  const original = profiles();
  assert.equal(original.length, cap);
  assert.equal(await open(cap + 1), true);
  await syncLocalStockSeats(roster);
  assert.equal(profiles().length, cap);
  assert.deepEqual(profiles().slice(0, -1), original.slice(0, -1));
  releaseStockSeat();
  await syncLocalStockSeats(roster);
  assert.equal(profiles().length, cap);
  assert.deepEqual(profiles().slice(0, -1), original.slice(0, -1));
  assert.equal(readLocalStockEnvironments().at(-1)!.seatId, seat(cap).seatId);
});

test("only scoped asset and upload paths on a live Desktop profile resolve to the app protocol", async (t) => {
  harness(t);
  await syncLocalStockSeats([seat(1)]);
  const origin = profiles()[0]!.httpOrigin;
  for (const prefix of ["/api/assets/scoped/", "/api/attachments/upload/"]) {
    const path = prefix + randomUUID();
    assert.equal(scopedStockAssetUrl(origin, path), "app://commonswarm" + path);
    assert.equal(scopedStockAssetUrl(origin + "/", path), "app://commonswarm" + path);
    assert.equal(scopedStockAssetUrl(origin, path + "/../other"), null);
    assert.equal(scopedStockAssetUrl(origin, "https://example.com" + path), null);
  }
  assert.equal(scopedStockAssetUrl(origin, "/api/auth/session"), null);
  releaseStockSeat(profiles()[0]!.reference);
  assert.equal(scopedStockAssetUrl(origin, "/api/assets/scoped/" + randomUUID()), null);
});
