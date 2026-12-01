/**
 * Adding an agent the person already has: what can be offered, the command, and the read it
 * comes from.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  ACCOUNT_AGENT_COLUMNS,
  ACCOUNT_AGENT_WORKSPACE_KEYS,
  accountAgentFromRow,
  accountAgentKind,
  addableAccountAgents,
  isLiveInWorkspace,
  type AccountAgent,
} from "../../src/protocol/account-agents.ts";
import { CloudAuthExpiredError, CloudTransportAdapter, CloudTransportError } from "../packages/cloud-transport/src/index.ts";
import { ADD_REFUSED_NOT_HERE, ADD_UNCONFIRMED, addAgentCommand, addNeedsDirectory, addRefusal, settleAdd } from "../packages/runtime/src/agent-add.ts";

const WS = "10000000-0000-4000-8000-000000000001";
const ORG = "70000000-0000-4000-8000-000000000001";
const OTHER_ORG = "70000000-0000-4000-8000-000000000002";
const id = (n: number) => `20000000-0000-4000-8000-00000000000${n}`;
const place = (workspaceId: string, orgId: string, over: Record<string, unknown> = {}) => ({ workspace_id: workspaceId, workspace_name: "W", org_id: orgId, org_name: "O", added_at: "2026-11-01T00:00:00Z", revoked_at: null, archived_at: null, ...over });
const SIBLING = "10000000-0000-4000-8000-000000000002";
const ELSEWHERE = "10000000-0000-4000-8000-000000000003";

/** Rows with exactly the view's columns. */
const ROWS = [
  { principal_id: id(1), name: "Here", model: "m", transport: "local", created_at: "x", revoked_at: null, workspaces: [place(WS, ORG)] },
  { principal_id: id(2), name: "Sibling local", model: null, transport: "local", created_at: "x", revoked_at: null, workspaces: [place(SIBLING, ORG)] },
  { principal_id: id(3), name: "Sibling hosted", model: null, transport: "hosted_mcp", created_at: "x", revoked_at: null, workspaces: [place(SIBLING, ORG)] },
  { principal_id: id(4), name: "Taken out of here", model: null, transport: "local", created_at: "x", revoked_at: null, workspaces: [place(WS, ORG, { revoked_at: "2026-11-20T00:00:00Z" })] },
  { principal_id: id(5), name: "Other organization", model: null, transport: "local", created_at: "x", revoked_at: null, workspaces: [place(ELSEWHERE, OTHER_ORG)] },
  { principal_id: id(6), name: "Removed for good", model: null, transport: "local", created_at: "x", revoked_at: "2026-11-01T00:00:00Z", workspaces: [place(SIBLING, ORG)] },
  { principal_id: id(7), name: "Local, only a removed place in a sibling", model: null, transport: "local", created_at: "x", revoked_at: null, workspaces: [place(SIBLING, ORG, { revoked_at: "2026-11-20T00:00:00Z" })] },
  { principal_id: id(8), name: "Sibling archived", model: null, transport: "hosted_mcp", created_at: "x", revoked_at: null, workspaces: [place(SIBLING, ORG, { archived_at: "2026-11-20T00:00:00Z" })] },
];

test("a directory row is read by the view's own columns", () => {
  const sql = readFileSync(new URL("../../supabase/migrations/20261028000001_account_agents.sql", import.meta.url), "utf8");
  const view = sql.slice(sql.indexOf("CREATE VIEW swarm_read.account_agents"));
  const selected = /SELECT ([^\n]+),\n\s+coalesce\(/.exec(view)![1]!.split(",").map((column) => column.trim().replace(/^p\./, ""));
  for (const column of ACCOUNT_AGENT_COLUMNS.filter((column) => column !== "workspaces")) assert.ok(selected.includes(column), `the view selects ${column}`);
  assert.match(view, /AS workspaces/);
  const built = [...view.matchAll(/'([a-z_]+)',/g)].map((match) => match[1]);
  for (const key of ACCOUNT_AGENT_WORKSPACE_KEYS) assert.ok(built.includes(key), `each workspace entry carries ${key}`);
  assert.match(view, /WHERE p\.owner_user_id = auth\.uid\(\)/, "the view lists only the caller's own agents");

  const agent = accountAgentFromRow(ROWS[3])!;
  assert.deepEqual(agent, { id: id(4), name: "Taken out of here", model: null, transport: "local", revokedAt: null, workspaces: [{ id: WS, name: "W", orgId: ORG, orgName: "O", revokedAt: "2026-11-20T00:00:00Z", archivedAt: null }] });
  for (const bad of [null, "x", [], {}, { name: "no id" }, { principal_id: "" }]) assert.equal(accountAgentFromRow(bad), null);
  assert.deepEqual(accountAgentFromRow({ principal_id: id(1), workspaces: "not a list" })?.workspaces, []);
});

test("what can be offered: not removed, not already here, with a place in this organization", () => {
  const mine = ROWS.map(accountAgentFromRow).filter((agent): agent is AccountAgent => agent !== null);
  assert.deepEqual(addableAccountAgents(mine, WS, ORG).map((agent) => agent.name), ["Sibling local", "Sibling hosted", "Taken out of here"]);
  // The organization is the open workspace's. Asked about another one, the answer follows it:
  // only the agent that has a place there, and none of this organization's.
  assert.deepEqual(addableAccountAgents(mine, WS, OTHER_ORG).map((agent) => agent.name), ["Other organization"]);
  assert.deepEqual(addableAccountAgents([], WS, ORG), []);
  assert.equal(accountAgentKind({ transport: "hosted_mcp" }), "Connected app");
  assert.equal(accountAgentKind({ transport: "local" }), "Terminal");
});

test("only a live place in the workspace proves an agent is in it; not being offered proves nothing", () => {
  const by = (name: string) => accountAgentFromRow(ROWS.find((row) => row.name === name))!;
  assert.equal(isLiveInWorkspace(by("Here"), WS), true);
  assert.equal(isLiveInWorkspace(by("Taken out of here"), WS), false, "its place here was removed");
  assert.equal(isLiveInWorkspace(by("Sibling local"), WS), false, "it is somewhere else");
  // Neither of these is offered for adding, and neither is in the workspace.
  const mine = ROWS.map(accountAgentFromRow).filter((agent): agent is AccountAgent => agent !== null);
  const offered = new Set(addableAccountAgents(mine, WS, ORG).map((agent) => agent.name));
  for (const name of ["Removed for good", "Other organization"]) {
    assert.equal(offered.has(name), false);
    assert.equal(isLiveInWorkspace(by(name), WS), false, `${name}: not offered, and not here`);
  }
  // A removed agent with a live-looking place is still not in the workspace.
  assert.equal(isLiveInWorkspace({ ...by("Here"), revokedAt: "2026-11-30T00:00:00Z" }, WS), false);
});

test("the command has exactly the two keys the edge takes", () => {
  assert.deepEqual(addAgentCommand(id(2)), { kind: "add_agent_to_workspace", principal_id: id(2) });
});

test("a refusal is said as the server's; an answer nobody could read is not called one", () => {
  assert.deepEqual(addRefusal(new CloudTransportError(403, "forbidden", "x")), { decided: true, message: "The server refused to add this agent. Nothing changed." });
  assert.equal(addRefusal(new CloudAuthExpiredError()).message, "Your session ended. Nothing was added.");
  for (const status of [400, 426, 429]) assert.equal(addRefusal(new CloudTransportError(status, "x", "x")).decided, true, String(status));
  for (const unknown of [new TypeError("Failed to fetch"), new CloudTransportError(502, "http_502", "x"), new CloudTransportError(409, "command_id_conflict", "x"), null]) {
    assert.deepEqual(addRefusal(unknown), { decided: false, message: "The add could not be confirmed." });
  }
});

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const config = { apiUrl: "https://api.commonswarm.com", anonKey: `${b64({ alg: "HS256" })}.${b64({ role: "anon" })}.sig` };
const pinned = { userId: "00000000-0000-4000-8000-00000000000a", loginId: "l", workspaceId: WS as string | null, viewGeneration: 1, isCurrent: () => true };

test("after a request that did not come back accepted: what a row says, and what stays unknown", () => {
  const lost = new TypeError("Failed to fetch");
  const refused = new CloudTransportError(403, "forbidden", "x");
  const NOTHING = "The server refused to add this agent. Nothing changed.";
  const unknown = { added: false, message: ADD_UNCONFIRMED, unknown: true };
  const said = (message: string) => ({ added: false, message, unknown: false });
  assert.equal(ADD_REFUSED_NOT_HERE, "The server refused this request. The agent is not in this workspace now.");

  // When the directory is asked: when something is not known, this answer or an earlier one.
  assert.equal(addNeedsDirectory(lost, false), true);
  assert.equal(addNeedsDirectory(refused, false), false, "a first refusal is the server's answer");
  assert.equal(addNeedsDirectory(refused, true), true, "a refusal after an unknown outcome is checked");

  // First press.
  assert.deepEqual(settleAdd(lost, false, "member"), { added: true });
  assert.deepEqual(settleAdd(lost, false, "not_member"), unknown);
  assert.deepEqual(settleAdd(lost, false, "unknown"), unknown, "no row is not an add");
  assert.deepEqual(settleAdd(refused, false, null), said(NOTHING));

  // After an outcome nobody knows, a refusal speaks for its own request only. The directory
  // says what is true now, not what the earlier request did: it may have added the agent and
  // someone may have taken it out since. So "nothing changed" is never said.
  assert.deepEqual(settleAdd(refused, true, "member"), { added: true }, "it is in the workspace now");
  assert.deepEqual(settleAdd(refused, true, "not_member"), said(ADD_REFUSED_NOT_HERE));
  assert.deepEqual(settleAdd(refused, true, "unknown"), unknown, "no row says neither");
  assert.deepEqual(settleAdd(refused, true, null), unknown);
  assert.deepEqual(settleAdd(lost, true, "not_member"), unknown);
  assert.deepEqual(settleAdd(lost, true, "member"), { added: true });
  for (const error of [refused, new CloudTransportError(400, "invalid_request", "x"), new CloudAuthExpiredError(), new CloudTransportError(429, "rate_limited", "x"), new CloudTransportError(426, "upgrade_required", "x")]) {
    for (const seen of ["member", "not_member", "unknown", null] as const) {
      const settled = settleAdd(error, true, seen);
      if (!settled.added) assert.doesNotMatch(settled.message, /nothing (changed|was added)/i, `${seen}: ${settled.message}`);
    }
  }
});

test("the directory read: the account's view in the read schema; an answer that is not a list is a failed read", async () => {
  const seen: Array<{ url: URL; method: string; headers: Record<string, string> }> = [];
  const replies: Response[] = [Response.json(ROWS), Response.json([]), Response.json(null), Response.json({ agents: [] }), new Response("<html>bad gateway</html>", { status: 200 }), Response.json({ message: "JWT expired" }, { status: 401 })];
  const transport = new CloudTransportAdapter({
    config,
    getAccessToken: async () => "person-token",
    fetcher: (async (input: RequestInfo | URL, init?: RequestInit) => {
      seen.push({ url: new URL(String(input)), method: String(init?.method), headers: Object.fromEntries(Object.entries(init?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), String(v)])) });
      return replies.shift()!;
    }) as typeof fetch,
  });
  const read = () => transport.read<{ agents: unknown[] }>(pinned, { resource: "account_agents" });

  assert.equal((await read()).agents.length, ROWS.length);
  assert.equal(seen[0]!.url.pathname, "/rest/v1/account_agents");
  assert.equal(seen[0]!.method, "GET");
  assert.equal(seen[0]!.headers["accept-profile"], "swarm_read");
  assert.equal(seen[0]!.headers.authorization, "Bearer person-token");
  assert.equal(seen[0]!.url.searchParams.has("workspace_id"), false, "the directory is the account's, not one workspace's");

  assert.deepEqual((await read()).agents, [], "an empty list is an answer: the person has no agents");
  // None of these is "no agents".
  await assert.rejects(read, (error: { code?: string }) => error.code === "malformed_response", "null");
  await assert.rejects(read, (error: { code?: string }) => error.code === "malformed_response", "an object");
  await assert.rejects(read, (error: { code?: string }) => error.code === "malformed_response", "a page that is not JSON");
  await assert.rejects(read, (error: unknown) => error instanceof CloudAuthExpiredError);
});

test("the same holds for every list the app reads from a view: not a list is a failed read, never an empty list", async () => {
  const transport = new CloudTransportAdapter({ config, getAccessToken: async () => "person-token", fetcher: (async () => new Response("<html>bad gateway</html>", { status: 200 })) as typeof fetch });
  for (const resource of ["roster", "members", "files", "channels"]) {
    await assert.rejects(transport.read(pinned, { resource, workspaceId: WS }), (error: { code?: string }) => error.code === "malformed_response", resource);
  }
  await assert.rejects(transport.read(pinned, { resource: "workspaces" }), (error: { code?: string }) => error.code === "malformed_response");
});
