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
