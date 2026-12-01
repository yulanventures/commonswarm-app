/**
 * Removing an agent: the server says what will happen, the app says it, and the command sent is
 * the one for that answer.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { CloudAuthExpiredError, CloudTransportAdapter, CloudTransportError } from "../packages/cloud-transport/src/index.ts";
import { removalCommand, removalCopy, removalRefusal, removalScopeFrom } from "../packages/runtime/src/agent-removal.ts";

const WS = "10000000-0000-4000-8000-000000000001";
const AGENT = "20000000-0000-4000-8000-000000000001";
const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const config = { apiUrl: "https://api.commonswarm.com", anonKey: `${b64({ alg: "HS256" })}.${b64({ role: "anon" })}.sig` };
const pinned = { userId: "00000000-0000-4000-8000-00000000000a", loginId: "l", workspaceId: WS as string | null, viewGeneration: 1, isCurrent: () => true };

test("the command is the one for the scope: the workspace wording can never send the permanent command", () => {
  assert.deepEqual(removalCommand("workspace", AGENT), { kind: "remove_agent_from_workspace", principal_id: AGENT });
  assert.deepEqual(removalCommand("permanent", AGENT), { kind: "revoke_agent_principal", principal_id: AGENT });
  // Exactly the two keys the edge takes for either kind.
  assert.deepEqual(Object.keys(removalCommand("workspace", AGENT)).sort(), ["kind", "principal_id"]);
});

test("the server's answer is a scope, or null; anything else is not read as 'may not'", () => {
  assert.equal(removalScopeFrom("workspace"), "workspace");
  assert.equal(removalScopeFrom("permanent"), "permanent");
  assert.equal(removalScopeFrom(null), null);
  for (const other of [undefined, "", "everywhere", "WORKSPACE", {}, [], 0, true]) assert.throws(() => removalScopeFrom(other), TypeError, JSON.stringify(other));
});

test("the words say what the scope's command does, and promise nothing this app cannot do", () => {
  const here = removalCopy("workspace", "Scout", "Northwind", "local");
  assert.equal(here.title, "Remove Scout from Northwind?");
  assert.equal(here.action, "Remove from workspace");
  assert.deepEqual(here.ends, ["It loses access to this workspace now."]);
  assert.deepEqual(here.stays, ["Its key and its other workspaces are not touched.", "Its messages stay."]);
  assert.equal(removalCopy("workspace", "Scout", null, "local").title, "Remove Scout from this workspace?");
  assert.equal(removalCopy("workspace", "Scout", "  ", "local").title, "Remove Scout from this workspace?");

  // A hosted agent has no key. What is left alone is its connection to the app it runs in.
  const hosted = removalCopy("workspace", "Reviewer", "Northwind", "hosted_mcp");
  assert.deepEqual(hosted.stays, ["Its app connection and its other workspaces are not touched.", "Its messages stay."]);
  assert.doesNotMatch(JSON.stringify(hosted), /\bkey\b/);
  assert.deepEqual({ ...hosted, stays: here.stays, title: here.title }, here, "nothing else differs");

  const everywhere = removalCopy("permanent", "Builder", "Northwind", "local");
  assert.equal(everywhere.title, "Permanently remove Builder?");
  assert.equal(everywhere.action, "Permanently remove");
  assert.match(everywhere.ends.join(" "), /every workspace/);
  assert.match(everywhere.ends.join(" "), /cannot be undone/);
  // The permanent wording never names one workspace, and the workspace wording never says permanent.
  assert.doesNotMatch(JSON.stringify(everywhere), /Northwind|this workspace/);
  assert.doesNotMatch(JSON.stringify(here), /permanent|for good|every workspace|cannot be undone/i);
  // Nothing in this app adds an agent back, and old messages keep the plain name.
  for (const copy of [here, hosted, everywhere]) assert.doesNotMatch(JSON.stringify(copy), /add it back|\(removed\)/i);
});

test("a refusal is said as the server's; an answer nobody could read is not called one", () => {
  assert.deepEqual(removalRefusal(new CloudTransportError(403, "forbidden", "x")), { decided: true, message: "The server refused to remove this agent. Nothing changed." });
  assert.equal(removalRefusal(new CloudTransportError(409, "principal_not_owned", "x", "Member may revoke only their own principal")).message, "The server refused to remove this agent. Nothing changed.");
  assert.equal(removalRefusal(new CloudAuthExpiredError()).message, "Your session ended. Nothing was removed.");
  assert.equal(removalRefusal(new CloudTransportError(429, "rate_limited", "x")).decided, true);
  assert.equal(removalRefusal(new CloudTransportError(426, "upgrade_required", "x")).decided, true);
  assert.equal(removalRefusal(new CloudTransportError(400, "invalid_request", "x")).decided, true);
  // Lost, a server fault, or "already removed": the roster answers, not this function.
  for (const unknown of [new TypeError("Failed to fetch"), new CloudTransportError(502, "http_502", "x"), new CloudTransportError(409, "principal_revoked", "x", "agent principal is already revoked"), new CloudTransportError(409, "command_id_conflict", "x"), null]) {
    assert.deepEqual(removalRefusal(unknown), { decided: false, message: "The removal could not be confirmed." });
  }
});

test("the scope read: the server's function by name, its two arguments by the names the function declares", async () => {
  const seen: Array<{ url: string; method: string; headers: Record<string, string>; body: string }> = [];
  const replies: Response[] = [
    Response.json("workspace"), Response.json("permanent"), Response.json(null), Response.json("everywhere"), Response.json({ scope: "workspace" }),
    new Response("<html>bad gateway</html>", { status: 200 }), Response.json({ message: "JWT expired" }, { status: 401 }), Response.json({ code: "PGRST202", message: "no function" }, { status: 404 }),
  ];
  const transport = new CloudTransportAdapter({
    config,
    getAccessToken: async () => "person-token",
    fetcher: (async (input: RequestInfo | URL, init?: RequestInit) => {
      seen.push({ url: String(input), method: String(init?.method), headers: Object.fromEntries(Object.entries(init?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), String(v)])), body: String(init?.body) });
      return replies.shift()!;
    }) as typeof fetch,
  });
  const read = () => transport.read<{ scope: unknown }>(pinned, { resource: "agent_removal_scope", workspaceId: WS, payload: { principalId: AGENT.toUpperCase() } });

  assert.deepEqual(await read(), { scope: "workspace" });
  assert.equal(seen[0]!.url, "https://api.commonswarm.com/rest/v1/rpc/agent_removal_scope");
  assert.equal(seen[0]!.method, "POST");
  assert.equal(seen[0]!.headers["content-profile"], "swarm_read");
  assert.equal(seen[0]!.headers.authorization, "Bearer person-token");
  assert.deepEqual(JSON.parse(seen[0]!.body), { p_workspace_id: WS, p_principal_id: AGENT }, "ids go lower case");

  // The body's keys are the function's own parameter names, read from its definition.
  const sql = readFileSync(new URL("../../supabase/migrations/20261119000002_agent_removal_scope.sql", import.meta.url), "utf8");
  const declared = /CREATE FUNCTION swarm_read\.agent_removal_scope\(([^)]*)\)/.exec(sql)![1]!.split(",").map((part) => part.trim().split(/\s+/)[0]);
  assert.deepEqual(Object.keys(JSON.parse(seen[0]!.body)), declared);
  assert.match(sql, /GRANT EXECUTE ON FUNCTION swarm_read\.agent_removal_scope\(uuid, uuid\) TO authenticated;/);

  assert.deepEqual(await read(), { scope: "permanent" });
  assert.deepEqual(await read(), { scope: null }, "null is the server saying this person may not remove this agent");
  // None of these is "may not": each is a read that failed.
  await assert.rejects(read, (error: { code?: string }) => error.code === "malformed_response", "a word that is not a scope");
  await assert.rejects(read, (error: { code?: string }) => error.code === "malformed_response", "an object");
  await assert.rejects(read, (error: { code?: string }) => error.code === "malformed_response", "a body that is not JSON");
  await assert.rejects(read, (error: unknown) => error instanceof CloudAuthExpiredError);
  await assert.rejects(read, (error: { status?: number }) => error.status === 404);

  // Not sent at all without a workspace and an agent that are ids.
  const sentBefore = seen.length;
  await assert.rejects(transport.read(pinned, { resource: "agent_removal_scope", workspaceId: WS, payload: { principalId: "a-builder" } }), (error: { code?: string }) => error.code === "invalid_request");
  await assert.rejects(transport.read(pinned, { resource: "agent_removal_scope", workspaceId: WS, payload: {} }), (error: { code?: string }) => error.code === "invalid_request");
  assert.equal(seen.length, sentBefore);
});
