import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { BrokerIpcClient } from "../../src/host/broker/ipc.js";
import { createDefaultHostPolicy, getEffectiveSeatPolicy, type LocalBindingRecord } from "../../src/host/broker/policy.js";
import { closePooledOwnerSocket } from "../apps/desktop/src/local-host-onboarding.ts";
import { DesktopOwnerWake } from "../apps/desktop/src/owner-wake.ts";
import type { DesktopSeatAccess, SeatAccessResult } from "../apps/desktop/src/seat-access.ts";
import { WakeSeatsFile } from "../apps/desktop/src/wake-seats.ts";

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "ow-"));
  const file = join(dir, "wake-seats.json");
  const socket = join(dir, "owner.sock");
  const seat = join(dir, "seat");
  const b: LocalBindingRecord = {
    binding_id: randomUUID(), binding_epoch: 1, principal_id: randomUUID().toUpperCase(), workspace_id: randomUUID(),
    engine_env_id: "local", engine_project_id: "project", engine_thread_id: "thread", provider: "codex", inbound_policy: "owner_only",
  };
  const p = { bindingId: b.binding_id, bindingEpoch: b.binding_epoch, principalId: b.principal_id };
  const expected = {
    binding_id: b.binding_id, binding_epoch: 1, workspace_id: b.workspace_id, principal_id: b.principal_id,
    wake_thread_mode: "inbox" as const, owner_wake: true, same_owner_wake: true, take_over: false,
    agent_token_file: join(seat, "bearer.json"), session_context_file: join(seat, "session.json"),
  };
  const status = { bindings: [b], active_binding_ids: [b.binding_id], policy: createDefaultHostPolicy() };
  const events: string[] = [];
  const calls: unknown[] = [];
  const state = { boot: "boot", loginId: "login", live: true, fail: false, refuse: false, now: 0, dir,
    ensure: async (): Promise<SeatAccessResult> => ({ dir: seat, profilePath: "", hostSessionId: b.binding_id }) };
  const seats = () => existsSync(file) ? JSON.parse(readFileSync(file, "utf8")).seats : [];
  const host = { getOwnerAuthToken: () => state.boot, getWakeStateDir: () => state.dir,
    reloadWakeSeats: () => events.push("publish " + seats().length) };
  const grant = (enabled: boolean) => {
    status.policy = { ...status.policy, seat_policies: {
      [p.principalId]: { ...getEffectiveSeatPolicy(status.policy, p.principalId), owner_wake: enabled },
    } };
  };
  t.mock.method(BrokerIpcClient.prototype, "connect", async () => {});
  t.mock.method(BrokerIpcClient.prototype, "call", async (method: string, params: { enabled: boolean }) => {
    events.push(method + " " + params.enabled);
    calls.push(params);
    if (state.fail) throw new Error("private broker error");
    if (state.refuse) return { enabled: !params.enabled };
    grant(params.enabled);
    return { enabled: params.enabled };
  });
  const access = {
    ownerContext: () => {
      const { boot, loginId } = state;
      if (!loginId) throw new Error("signed_out");
      return { boot, socket, account: { loginId }, ownerStatus: async () => status, assertCurrent: () => {
        if (state.boot !== boot || state.loginId !== loginId) throw new Error("stale");
      } } as ReturnType<DesktopSeatAccess["ownerContext"]>;
    },
    list: async () => [{ ...p, enabled: state.live }],
    isLive: async () => state.live,
    ensure: async (input: Parameters<DesktopSeatAccess["ensure"]>[0]) => {
      assert.deepEqual(input, { ...p, issue: false });
      events.push("ensure");
      return state.ensure();
    },
  };
  const writer = new WakeSeatsFile(host);
  const wake = new DesktopOwnerWake(host, access, writer, () => state.now);
  t.after(() => { wake.stop(); closePooledOwnerSocket(socket); rmSync(dir, { recursive: true, force: true }); });
  const set = async (enabled: boolean) => {
    const result = await wake.set({ ...p, enabled });
    await wake.refresh();
    return result;
  };
  return { wake, state, status, writer, dir, b, p, expected, grant, seats, calls, events, set };
}

test("On grants before refreshing existing access and publishes only the inbox seat", async t => {
  const f = fixture(t);
  assert.deepEqual(await f.wake.list(), [{ ...f.p, wake: false }]);
  assert.deepEqual(await f.set(true), { enabled: true });
  assert.deepEqual(f.events, ["set_owner_wake true", "ensure", "publish 1"]);
  assert.deepEqual(f.calls, [{ binding_id: f.b.binding_id, binding_epoch: 1, principal_id: f.b.principal_id, enabled: true }]);
  assert.deepEqual(f.seats(), [f.expected]);
  assert.deepEqual(await f.wake.list(), [{ ...f.p, wake: true }]);
  f.state.live = false;
  assert.deepEqual(await f.wake.list(), [{ ...f.p, wake: false }]);
});

test("On refuses tools off without granting or publishing", async t => {
  const f = fixture(t);
  f.state.live = false;
  assert.deepEqual(await f.set(true), { code: "setup_failed" });
  assert.deepEqual(f.events, []);
});

test("On rolls back a grant if the existing key disappears", async t => {
  const f = fixture(t);
  f.state.ensure = async () => ({ code: "not_enabled" });
  assert.deepEqual(await f.set(true), { code: "setup_failed" });
  assert.deepEqual(f.events, ["set_owner_wake true", "ensure", "set_owner_wake false"]);
  assert.deepEqual(f.seats(), []);
});

for (const failure of [false, true]) {
  test(`Off withdraws before removing the seat (IPC failure: ${failure})`, async t => {
    const f = fixture(t);
    await f.set(true);
    f.events.length = 0;
    f.state.fail = failure;
    assert.deepEqual(await f.set(false), failure ? { code: "setup_failed" } : { enabled: false });
    assert.deepEqual(f.events.slice(0, 2), ["set_owner_wake false", "publish 0"]);
    assert.deepEqual(f.seats(), []);
    f.state.fail = false;
    await f.wake.refresh();
    assert.deepEqual(f.seats(), []);
    assert.equal((await f.wake.list())[0]?.wake, false);
  });
}

for (const reason of ["epoch", "gone", "tools off", "not_enabled", "not_found", "policy"] as const) {
  test(`refresh drops and withdraws on ${reason}`, async t => {
    const f = fixture(t);
    await f.set(true);
    if (reason === "epoch") f.status.bindings[0] = { ...f.b, binding_epoch: 2 };
    if (reason === "gone") f.status.active_binding_ids = [];
    if (reason === "tools off") f.state.live = false;
    if (reason === "policy") f.status.policy = { ...f.status.policy, allowed_providers: [] };
    if (reason === "not_enabled" || reason === "not_found") {
      f.state.now = 300_000;
      f.state.ensure = async () => ({ code: reason });
    }
    await f.wake.refresh();
    assert.deepEqual(f.calls.at(-1), { binding_id: f.b.binding_id, binding_epoch: reason === "epoch" ? 2 : 1,
      principal_id: f.b.principal_id, enabled: false });
    assert.deepEqual(f.seats(), []);
  });
}

for (const code of ["setup_failed", "binding_unavailable", "revoke_pending", "host_changed", "account_changed", "signed_out"] as const) {
  test(`refresh keeps the grant and the seat, and backs off, on ${code}`, async t => {
    const f = fixture(t);
    await f.set(true);
    const calls = f.calls.length;
    f.state.ensure = async () => ({ code });
    for (const [now, attempts] of [[300_000, 2], [329_999, 2], [330_000, 3], [389_999, 3], [390_000, 4]] as const) {
      f.state.now = now;
      await f.wake.refresh();
      assert.equal(f.events.filter(event => event === "ensure").length, attempts);
      assert.deepEqual(f.seats(), [f.expected]);
    }
    assert.equal(f.calls.length, calls);
    f.state.ensure = async () => ({ dir: join(f.dir, "seat"), profilePath: "", hostSessionId: f.b.binding_id });
    f.state.now = 510_000;
    await f.wake.refresh();
    assert.equal(f.events.filter(event => event === "ensure").length, 5);
    assert.deepEqual(f.seats(), [f.expected]);
    assert.equal(f.calls.length, calls);
  });
}

test("refresh restores grants, renews every five minutes and backs off transient failures", async t => {
  const f = fixture(t);
  f.grant(true);
  await f.wake.refresh();
  f.state.now = 299_999;
  await f.wake.refresh();
  assert.deepEqual(f.events, ["ensure", "publish 1"]);
  f.state.ensure = async () => ({ code: "setup_failed" });
  for (const [now, attempts] of [[300_000, 2], [329_999, 2], [330_000, 3], [389_999, 3], [390_000, 4]] as const) {
    f.state.now = now;
    await f.wake.refresh();
    assert.equal(f.events.filter(event => event === "ensure").length, attempts);
    assert.deepEqual(f.seats(), [f.expected]);
  }
  assert.deepEqual(f.events, ["ensure", "publish 1", "ensure", "ensure", "ensure"]);
  f.grant(false);
  await f.wake.refresh();
  assert.deepEqual(f.seats(), []);
  assert.deepEqual(f.calls, []);
});

test("an in-flight renewal cannot republish after Off", async t => {
  const f = fixture(t);
  await f.set(true);
  f.state.now = 300_000;
  const started = Promise.withResolvers<void>(), finish = Promise.withResolvers<void>();
  const ensure = f.state.ensure;
  f.state.ensure = async () => { started.resolve(); await finish.promise; return ensure(); };
  const pending = f.wake.refresh();
  await started.promise;
  await f.wake.set({ ...f.p, enabled: false });
  finish.resolve();
  await pending;
  assert.deepEqual(f.seats(), []);
});

for (const reason of ["boot", "loginId", "stop"] as const) {
  test(`${reason} clears published seats`, async t => {
    const f = fixture(t);
    await f.set(true);
    if (reason === "stop") {
      f.wake.stop();
      assert.deepEqual(f.seats(), []);
    } else f.state[reason] = "changed";
    f.state.ensure = async () => ({ code: "setup_failed" });
    await f.wake.refresh();
    assert.deepEqual(f.seats(), []);
    assert.equal(f.events.at(3), "publish 0");
    assert.equal(f.calls.length, 1);
  });
}

test("channel and owner seats coexist, channel wins collisions and a stale directory cannot publish", async t => {
  const f = fixture(t);
  const channel = { ...f.expected, binding_id: randomUUID(), owner_wake: false, same_owner_wake: false, channel_mentions_only: true };
  f.writer.publish("channel", f.dir, [channel]);
  await f.set(true);
  assert.deepEqual(f.seats(), [channel, f.expected]);
  const same = { ...channel, binding_id: f.b.binding_id, binding_epoch: 2 };
  f.writer.publish("channel", f.dir, [same]);
  assert.deepEqual(f.seats(), [same]);
  f.state.dir = join(f.dir, "new");
  f.writer.publish("channel", f.dir, []);
  assert.deepEqual(f.seats(), [same]);
  f.state.dir = f.dir;
  f.writer.publish("channel", f.dir, []);
  assert.deepEqual(f.seats(), [f.expected]);
});

for (const reason of ["thread", "new_thread", "channel", "inbound", "effective", "mandatory", "denied", "non-native", "inactive"] as const) {
  test(`wake eligibility excludes ${reason}`, async t => {
    const f = fixture(t);
    const { status, b } = f;
    if (reason === "thread") status.bindings[0] = { ...b, engine_thread_id: null };
    if (reason === "new_thread") status.bindings[0] = { ...b, wake_thread_mode: "new_thread" };
    if (reason === "channel") status.bindings[0] = { ...b, channel_wake_only: true };
    if (reason === "inbound") status.bindings[0] = { ...b, inbound_policy: "workspace_untrusted" };
    if (reason === "effective") status.policy = { ...status.policy, seat_policies: {
      [b.principal_id]: { ...getEffectiveSeatPolicy(status.policy, b.principal_id), inbound_policy: "workspace_untrusted" },
    } };
    if (reason === "mandatory" || reason === "non-native") {
      const provider = reason === "mandatory" ? "hermes" : "other";
      status.bindings[0] = { ...b, provider };
      status.policy = { ...status.policy, allowed_providers: [provider] };
    }
    if (reason === "denied") status.policy = { ...status.policy, allowed_providers: [] };
    if (reason === "inactive") status.active_binding_ids = [];
    assert.deepEqual(await f.wake.list(), reason === "inactive" ? [] : [{ ...f.p, wake: null }]);
    assert.deepEqual(await f.set(true), { code: "setup_failed" });
    assert.deepEqual(f.events, []);
  });
}

test("a changed placement or a refused broker grant never reaches ensure", async t => {
  const f = fixture(t);
  for (const change of [{ bindingId: randomUUID() }, { bindingEpoch: 2 }, { principalId: randomUUID() }]) {
    assert.deepEqual(await f.wake.set({ ...f.p, ...change, enabled: true }), { code: "setup_failed" });
  }
  assert.deepEqual(f.events, []);
  f.state.fail = true;
  assert.deepEqual(await f.set(true), { code: "setup_failed" });
  assert.deepEqual(f.events, ["set_owner_wake true"]);
});

test("Off supersedes an in-flight On without publishing a seat", async t => {
  const f = fixture(t);
  const started = Promise.withResolvers<void>(), finish = Promise.withResolvers<void>();
  const ensure = f.state.ensure;
  f.state.ensure = async () => { started.resolve(); await finish.promise; return ensure(); };
  const pending = f.wake.set({ ...f.p, enabled: true });
  await started.promise;
  await f.wake.set({ ...f.p, enabled: false });
  finish.resolve();
  assert.deepEqual(await pending, { code: "setup_failed" });
  assert.deepEqual(f.events, ["set_owner_wake true", "ensure", "set_owner_wake false"]);
});

test("a changed wake directory during On cannot publish to either directory", async t => {
  const f = fixture(t);
  const ensure = f.state.ensure;
  f.state.ensure = async () => { f.state.dir = join(f.dir, "other"); return ensure(); };
  assert.deepEqual(await f.set(true), { code: "setup_failed" });
  assert.deepEqual(f.seats(), []);
  assert.equal(existsSync(join(f.state.dir, "wake-seats.json")), false);
});

test("a new boot never reuses channel seats cached by the shared writer", async t => {
  const f = fixture(t);
  f.writer.publish("channel", f.dir, [f.expected]);
  f.state.boot = "new";
  f.writer.publish("owner", f.dir, []);
  assert.deepEqual(f.seats(), []);
});

test("an unconfirmed grant never publishes a seat", async t => {
  const f = fixture(t);
  f.state.refuse = true;
  assert.deepEqual(await f.set(true), { code: "setup_failed" });
  assert.deepEqual(f.events, ["set_owner_wake true"]);
});

test("sign-out clears seats and prevents further grants", async t => {
  const f = fixture(t);
  await f.set(true);
  f.state.loginId = "";
  await f.wake.refresh();
  assert.deepEqual(f.seats(), []);
  assert.deepEqual(await f.wake.list(), []);
  assert.deepEqual(await f.set(true), { code: "setup_failed" });
  assert.equal(f.calls.length, 1);
});

test("a failed withdrawal for a vanished binding retries with the last broker tuple", async t => {
  const f = fixture(t);
  await f.set(true);
  f.status.bindings = [];
  f.state.fail = true;
  await f.wake.refresh();
  assert.deepEqual(f.seats(), []);
  f.state.fail = false;
  await f.wake.refresh();
  assert.equal(f.calls.length, 3);
  assert.deepEqual(f.calls[2], { binding_id: f.b.binding_id, binding_epoch: 1, principal_id: f.b.principal_id, enabled: false });
  assert.equal(getEffectiveSeatPolicy(f.status.policy, f.b.principal_id).owner_wake, false);
});
