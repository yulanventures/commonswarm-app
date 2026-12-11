import assert from "node:assert/strict";
import test from "node:test";
import { extractSurface, assertClassified } from "../scripts/check-stock-protocol-inventory.mjs";

test("protocol declaration additions require individual security classifications", () => {
  const cases = [
    ["http", "PUT /extra", 'const endpoint = HttpApiEndpoint.put("extra", "/extra");', ""],
    ["http", "GET /server-only", "", 'const route = HttpRouter.add("GET", "/server-only", handler);'],
    ["rpc", "extra.read", 'const Extra = Rpc.make("extra.read", { payload: Input });', ""],
    ["event", "contract.ts:extra.arrived", 'const Event = Schema.Struct({ kind: Schema.Literal("extra.arrived") });', ""],
    ["subscription", "extra.stream", 'const Stream = Rpc.make("extra.stream", { stream: true });', ""],
  ];
  for (const [kind, key, contract, server] of cases) {
    const { surface, serverRoutes } = extractSurface(new Map([["contract.ts", contract]]), new Map([["server.ts", server]]));
    for (const route of serverRoutes) surface.http.add(route);
    const classified = { http: {}, rpc: kind === "subscription" ? { [key]: "unavailable" } : {}, event: {}, subscription: {} };
    assert.throws(() => assertClassified(surface, classified), (error) => error.message.includes(`unclassified ${kind}: ${key}`));
    classified[kind][key] = "unavailable";
    assert.doesNotThrow(() => assertClassified(surface, classified));
  }
});

const LOCAL_OWNER_WRITES = [
  "provider.auth.cancel", "provider.auth.complete", "provider.auth.logout", "provider.auth.removeMethod",
  "provider.auth.respond", "provider.auth.start", "provider.install.cancel", "provider.install.remove",
  "provider.install.start", "server.updateProvider",
];
const LOCAL_OWNER_STREAMS = ["provider.auth.subscribe", "provider.install.subscribe"];
const HOST_UPDATE_SURFACE = [
  "server.updateServer", "server.updateServerWithProgress", "server.getNpmRelease", "server.commitDesktopUpdate",
];

test("local owner dispositions are limited to the reviewed provider setup calls", () => {
  const surface = { http: new Set(), rpc: new Set(["extra.read", "provider.auth.start"]), event: new Set(), subscription: new Set() };
  const classified = (rpc) => ({ http: {}, rpc, event: {}, subscription: {} });
  assert.doesNotThrow(() => assertClassified(surface, classified({
    "extra.read": "unavailable", "provider.auth.start": "local_owner_write",
  })));
  for (const disposition of ["local_owner_write", "local_owner_stream"]) {
    assert.throws(
      () => assertClassified(surface, classified({ "extra.read": disposition, "provider.auth.start": "local_owner_write" })),
      (error) => error.message.includes("local owner disposition is not reviewed for rpc: extra.read"),
    );
  }
  // A stream call cannot be promoted to a write, and a write cannot be promoted to a stream.
  assert.throws(
    () => assertClassified(surface, classified({ "extra.read": "unavailable", "provider.auth.start": "local_owner_stream" })),
    (error) => error.message.includes("local owner disposition is not reviewed for rpc: provider.auth.start"),
  );
  const events = { http: new Set(), rpc: new Set(), event: new Set(["contract.ts:provider.auth.start"]), subscription: new Set() };
  assert.throws(
    () => assertClassified(events, { http: {}, rpc: {}, event: { "contract.ts:provider.auth.start": "local_owner_write" }, subscription: {} }),
    (error) => error.message.includes("local owner disposition is not reviewed for event"),
  );
});

test("the host update surface cannot leave the unavailable disposition", () => {
  for (const entry of HOST_UPDATE_SURFACE) {
    const surface = { http: new Set(), rpc: new Set([entry]), event: new Set(), subscription: new Set() };
    for (const disposition of ["scoped_read", "scoped_write", "scoped_stream", "local_owner_write", "local_owner_stream", "host_only"]) {
      assert.throws(
        () => assertClassified(surface, { http: {}, rpc: { [entry]: disposition }, event: {}, subscription: {} }),
        (error) => error.message.includes(`host update surface must stay unavailable for rpc: ${entry}`),
      );
    }
    assert.doesNotThrow(() => assertClassified(surface, { http: {}, rpc: { [entry]: "unavailable" }, event: {}, subscription: {} }));
  }
});

test("the committed inventory admits exactly the twelve local owner provider setup calls", async () => {
  const { default: inventory } = await import("../../src/host/broker/stock-protocol-inventory.ts");
  const withDisposition = (kind, disposition) => Object.entries(inventory.classifications[kind])
    .filter(([, value]) => value === disposition).map(([key]) => key).sort();
  assert.deepEqual(withDisposition("rpc", "local_owner_write"), [...LOCAL_OWNER_WRITES].sort());
  assert.deepEqual(withDisposition("rpc", "local_owner_stream"), [...LOCAL_OWNER_STREAMS].sort());
  assert.deepEqual(withDisposition("subscription", "local_owner_stream"), [...LOCAL_OWNER_STREAMS].sort());
  assert.deepEqual(withDisposition("subscription", "local_owner_write"), []);
  for (const kind of ["http", "event"]) {
    assert.deepEqual(withDisposition(kind, "local_owner_write"), []);
    assert.deepEqual(withDisposition(kind, "local_owner_stream"), []);
  }
  for (const entry of HOST_UPDATE_SURFACE) {
    assert.equal(inventory.classifications.rpc[entry], "unavailable");
  }
  assert.equal(inventory.classifications.subscription["server.updateServerWithProgress"], "unavailable");
  for (const entry of Object.keys(inventory.classifications.rpc)) {
    if (entry.startsWith("provider.chatgpt.") || entry.startsWith("provider.mcpSignIn.") ||
        entry === "provider.consumeResetCredit" || entry === "provider.uploadFeedback" || /AcpRegistry/.test(entry)) {
      assert.equal(inventory.classifications.rpc[entry], "unavailable", entry);
    }
  }
});
