/**
 * Removing an agent: the server says what will happen, the app says it, and the command sent is
 * the one for that answer.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test, type TestContext } from "node:test";
import { CloudAuthExpiredError, CloudTransportAdapter, CloudTransportError } from "../packages/cloud-transport/src/index.ts";
import type { EnvironmentTransportPort, PinnedAccountContext } from "../packages/contracts/src/index.ts";
import { ShellAccountManager, ShellConnectionManager, WorkspaceController } from "../packages/runtime/src/index.ts";
import { REMOVAL_REFUSED_STILL_HERE, REMOVAL_UNCONFIRMED, removalCommand, removalCopy, removalNeedsRoster, removalRefusal, removalScopeFrom, settleRemoval } from "../packages/runtime/src/agent-removal.ts";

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
  // The permanent command, refused because the agent is already removed in this workspace: this
  // request did nothing, and the sentence does not say the agent was ended everywhere (someone
  // may have taken it out of this workspace only).
  for (const code of ["principal_revoked", "principal_not_found"]) {
    assert.deepEqual(removalRefusal(new CloudTransportError(409, code, "x", "agent principal is already revoked")), {
      decided: true,
      message: "The server says this agent is already removed here. It did not confirm ending it everywhere.",
    });
  }
  // Lost, or a server fault: nobody knows.
  for (const unknown of [new TypeError("Failed to fetch"), new CloudTransportError(502, "http_502", "x"), new CloudTransportError(409, "command_id_conflict", "x"), null]) {
    assert.deepEqual(removalRefusal(unknown), { decided: false, message: "The removal could not be confirmed." });
  }
});

test("after a request that did not come back accepted: what closes the question, what is said, and what stays unknown", () => {
  const lost = new TypeError("Failed to fetch");
  const refused = new CloudTransportError(403, "forbidden", "x");
  const already = new CloudTransportError(409, "principal_revoked", "x", "agent principal is already revoked");
  const NOTHING = "The server refused to remove this agent. Nothing changed.";
  const ALREADY = "The server says this agent is already removed here. It did not confirm ending it everywhere.";
  const unknown = { removed: false, message: REMOVAL_UNCONFIRMED, unknown: true };
  const said = (message: string) => ({ removed: false, message, unknown: false });

  // When the roster is asked: only for a removal from this workspace, and only when something
  // is not known, this answer or an earlier one.
  assert.equal(removalNeedsRoster("workspace", lost, false), true);
  assert.equal(removalNeedsRoster("workspace", refused, false), false, "a first refusal is the server's answer");
  assert.equal(removalNeedsRoster("workspace", refused, true), true, "a refusal after an unknown outcome is checked");
  for (const error of [lost, refused, already]) for (const after of [false, true]) assert.equal(removalNeedsRoster("permanent", error, after), false, "never for a permanent removal");

  // From this workspace, first press.
  assert.deepEqual(settleRemoval("workspace", lost, false, "removed"), { removed: true });
  assert.deepEqual(settleRemoval("workspace", lost, false, "still_here"), unknown);
  assert.deepEqual(settleRemoval("workspace", lost, false, "unknown"), unknown, "no row is not a removal");
  assert.deepEqual(settleRemoval("workspace", refused, false, null), said(NOTHING));

  // From this workspace, after an outcome nobody knows: a refusal speaks for its own request
  // only. A live row says the agent is here now, not that nothing changed: the earlier request
  // may have removed it and someone may have added it back. So "nothing changed" is never said.
  assert.deepEqual(settleRemoval("workspace", refused, true, "removed"), { removed: true }, "it is out of the workspace now");
  assert.deepEqual(settleRemoval("workspace", refused, true, "still_here"), said(REMOVAL_REFUSED_STILL_HERE));
  assert.equal(REMOVAL_REFUSED_STILL_HERE, "The server refused this request. The agent is in this workspace now.");
  for (const error of [refused, new CloudTransportError(400, "invalid_request", "x"), new CloudAuthExpiredError(), new CloudTransportError(429, "rate_limited", "x")]) {
    for (const seen of ["removed", "still_here", "unknown", null] as const) {
      const settled = settleRemoval("workspace", error, true, seen);
      if (!settled.removed) assert.doesNotMatch(settled.message, /nothing (changed|was removed)/i, `${seen}: ${settled.message}`);
    }
  }
  assert.deepEqual(settleRemoval("workspace", refused, true, "unknown"), unknown, "no row proves neither");
  assert.deepEqual(settleRemoval("workspace", lost, true, "still_here"), unknown);
  assert.deepEqual(settleRemoval("workspace", lost, true, "removed"), { removed: true });

  // Everywhere, for good: the roster proves nothing, whatever it shows.
  for (const seen of ["removed", "still_here", "unknown", null] as const) {
    assert.deepEqual(settleRemoval("permanent", lost, false, seen), unknown);
    assert.deepEqual(settleRemoval("permanent", refused, false, seen), said(NOTHING));
    assert.deepEqual(settleRemoval("permanent", already, false, seen), said(ALREADY));
    // After an outcome nobody knows, only "already removed here" is said: it claims nothing
    // about the earlier request. "Nothing changed" is never said.
    assert.deepEqual(settleRemoval("permanent", refused, true, seen), unknown);
    assert.deepEqual(settleRemoval("permanent", already, true, seen), said(ALREADY));
    assert.deepEqual(settleRemoval("permanent", lost, true, seen), unknown);
  }
});

test("the reducer's refusal, as the command edge sends it, reaches the dialog as a decided answer", async () => {
  // The reducer's own reasons and sentences for this command, read from its source, so this
  // test is fed what the server would send and not a body written to suit it.
  const reducer = readFileSync(new URL("../../src/protocol/workspace-commands.ts", import.meta.url), "utf8");
  const start = reducer.indexOf("case 'revoke_agent_principal': {");
  const rule = reducer.slice(start, reducer.indexOf("case 'rename_agent': {", start));
  assert.ok(start > 0 && rule.length > 0);
  const refusals = [...rule.matchAll(/domain\(ctx, cmd\.kind, '([a-z_]+)', '([^']+)'\)/g)].map((m) => ({ reason: m[1]!, detail: m[2]! }));
  assert.deepEqual(refusals.map((r) => r.reason), ["principal_not_found", "principal_revoked", "principal_not_owned"]);

  const already = "The server says this agent is already removed here. It did not confirm ending it everywhere.";
  const expected: Record<string, string> = { principal_not_found: already, principal_revoked: already, principal_not_owned: "The server refused to remove this agent. Nothing changed." };
  for (const { reason, detail } of refusals) {
    // A refused workspace command is answered with HTTP 200 and this body.
    const transport = new CloudTransportAdapter({
      config,
      getAccessToken: async () => "person-token",
      fetcher: (async () => Response.json({ status: "rejected", ok: false, reason, detail, class: "domain", event_ids: [], min_client_version: "0.1.0" })) as typeof fetch,
    });
    const thrown: unknown = await transport.command(pinned, { commandId: "command-0001", workspaceId: WS, command: removalCommand("permanent", AGENT) }).then(
      () => null,
      (error: unknown) => error,
    );
    assert.ok(thrown instanceof CloudTransportError, `${reason} is thrown, not returned`);
    assert.equal(thrown.code, reason);
    assert.deepEqual(removalRefusal(thrown), { decided: true, message: expected[reason] }, reason);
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

test("the roster can be asked for one agent's row, so the answer does not depend on how many rows there are", async () => {
  const seen: URL[] = [];
  const transport = new CloudTransportAdapter({
    config,
    getAccessToken: async () => "person-token",
    fetcher: (async (input: RequestInfo | URL) => {
      seen.push(new URL(String(input)));
      return Response.json([{ principal_id: AGENT, workspace_id: WS, name: "A", revoked_at: "2026-11-30T00:00:00Z" }]);
    }) as typeof fetch,
  });
  const one = await transport.read<{ agents: unknown[] }>(pinned, { resource: "roster", workspaceId: WS, payload: { principalId: AGENT.toUpperCase() } });
  assert.equal(one.agents.length, 1);
  assert.equal(seen[0]!.pathname, "/rest/v1/agent_principals");
  assert.equal(seen[0]!.searchParams.get("workspace_id"), `eq.${WS}`);
  assert.equal(seen[0]!.searchParams.get("principal_id"), `eq.${AGENT}`, "by id, lower case");
  // The whole roster, as before, when no agent is named.
  await transport.read(pinned, { resource: "roster", workspaceId: WS });
  assert.equal(seen[1]!.searchParams.has("principal_id"), false);
  // Not sent for something that is not an id.
  await assert.rejects(transport.read(pinned, { resource: "roster", workspaceId: WS, payload: { principalId: "a-builder" } }), (error: { code?: string }) => error.code === "invalid_request");
  assert.equal(seen.length, 2);
});


/** A signed-in controller on one workspace with two agents, a DM with the first, and a command the test answers. */
async function openRemovalWorkspace(t: TestContext) {
  const OWNER = "00000000-0000-4000-8000-00000000000a";
  const OTHER_WS = "10000000-0000-4000-8000-000000000002";
  const OTHER_AGENT = "20000000-0000-4000-8000-000000000002";
  const DM = "30000000-0000-4000-8000-000000000001";
  const jwt = (role: string) => `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: OWNER, role, exp: Math.floor(Date.now() / 1000) + 3600 })}.sig`;
  const session = () => ({ accessToken: jwt("authenticated"), refreshToken: "refresh-token", expiresAt: Math.floor(Date.now() / 1000) + 3600, user: { id: OWNER, email: "owner@example.com", displayName: "The Owner" } });
  const accounts = new ShellAccountManager({
    config: { apiUrl: config.apiUrl, anonKey: jwt("anon") },
    registeredCallbackUrls: ["https://commonswarm.com/app"],
    goTrue: {
      buildPkceAuthorizeUrl: (input) => `https://auth.example/authorize?state=${encodeURIComponent(input.state)}`,
      exchangePkceCode: async () => session(),
      refreshSession: async () => session(),
      verifyUser: async () => session().user,
      signOutLocal: async () => ({ revoked: true }),
    },
  });
  t.after(() => accounts.destroy());
  const { authorizeUrl } = await accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: "https://commonswarm.com/app" });
  const oauthState = new URL(authorizeUrl).searchParams.get("state")!;
  await accounts.completeOAuthCallback({ rawCallbackUrl: `https://commonswarm.com/app?code=removal-code&state=${encodeURIComponent(oauthState)}` });

  // The command is answered by the test, so the state can be read while it is still out.
  const sent: Array<{ resolve: () => void; reject: (error: unknown) => void }> = [];
  const agentRow = (id: string, name: string) => ({ principal_id: id, name, transport: "host", model: "codex", owner_user_id: OWNER });
  const transport: EnvironmentTransportPort = {
    getCapabilities: () => ({ supportsCloudWorkspaces: true, supportsRealtimeSignals: false, supportsLocalWorktrees: false, supportsInlineDiffs: false, supportsTerminal: false, supportsAcpProviders: false }),
    connect: async () => {},
    disconnect: async () => {},
    read: async <T,>(_pinned: PinnedAccountContext, req: { readonly resource: string; readonly workspaceId?: string | null }): Promise<T> => {
      const here = req.workspaceId !== OTHER_WS;
      if (req.resource === "workspaces") return { workspaces: [{ workspace_id: WS, name: "Home", slug: "home" }, { workspace_id: OTHER_WS, name: "Other", slug: "other" }] } as T;
      if (req.resource === "roster") return { agents: here ? [agentRow(AGENT, "Scout"), agentRow(OTHER_AGENT, "Builder")] : [] } as T;
      if (req.resource === "conversations") {
        return { conversations: here ? [{ conversation_id: DM, kind: "dm", title: "Scout", unread_count: 0, members: [{ kind: "user", id: OWNER, name: "The Owner", left_at: null }, { kind: "agent", id: AGENT, name: "Scout", left_at: null }] }] : [] } as T;
      }
      if (req.resource === "home_overview") {
        const live = (id: string) => ({ principal_id: id, status: { work: "working", facts: { transport: "local" } } });
        const workspace = (id: string, agents: unknown[]) => ({ workspace_id: id, people: [{ user_id: OWNER, agents }], needs_you: { asks: [], assigned: [], waiting: [] } });
        return { viewer_user_id: OWNER, generated_at: "2026-12-08T10:00:00Z", workspaces: [workspace(WS, [live(AGENT), live(OTHER_AGENT)]), workspace(OTHER_WS, [])] } as T;
      }
      if (req.resource === "channels") return { channels: [] } as T;
      if (req.resource === "members") return { members: [] } as T;
      if (req.resource === "files") return { files: [] } as T;
      if (req.resource === "conversation_history") return { messages: [], has_more: false } as T;
      if (req.resource === "decision_queue") return { queue: { workspace_id: req.workspaceId ?? WS, total: 0, truncated: false, asks: [] } } as T;
      if (req.resource === "waiting_todos") return { queue: null } as T;
      return {} as T;
    },
    command: <T,>(): Promise<T> => new Promise<T>((resolve, reject) => sent.push({ resolve: () => resolve({ status: "accepted", ok: true, event_ids: [] } as T), reject })),
  };
  const controller = new WorkspaceController({ accounts, connection: new ShellConnectionManager({ transport }) });
  t.after(() => controller.destroy());
  await controller.selectWorkspace(WS);
  await controller.selectFeed({ kind: "conversation", conversationId: DM });

  /** The four parts of the state a removal touches. */
  const rows = () => {
    const state = controller.getState();
    return { roster: state.roster.map((agent) => agent.principalId), conversations: state.conversations.map((conv) => conv.conversationId), activeFeed: state.activeFeed, overview: Object.keys(state.overview?.agents ?? {}).sort() };
  };
  const pending = async () => {
    for (let turn = 0; turn < 50 && sent.length === 0; turn += 1) await new Promise((resolve) => setTimeout(resolve, 1));
    assert.equal(sent.length, 1, "one command is out");
    return sent.shift()!;
  };
  return { controller, rows, pending, OTHER_WS, OTHER_AGENT, DM };
}

test("a removal takes the agent's rows out before the server answers, and a refusal puts each one back", async (t) => {
  const { controller, rows, pending, OTHER_AGENT, DM } = await openRemovalWorkspace(t);
  const before = rows();
  assert.deepEqual(before, { roster: [AGENT, OTHER_AGENT], conversations: [DM], activeFeed: { kind: "conversation", conversationId: DM }, overview: [AGENT, OTHER_AGENT].sort() });
  const fullBefore = controller.getState();
  const gone = { roster: [OTHER_AGENT], conversations: [], activeFeed: null, overview: [OTHER_AGENT] };

  // Refused: out at once, back when the server says no, and the dialog gets the server's own error.
  const refused = new CloudTransportError(403, "forbidden", "x");
  const question = controller.beginAgentRemoval(AGENT);
  const refusedPress = question.remove("workspace").then(() => null, (error: unknown) => error);
  const refusedCommand = await pending();
  assert.deepEqual(rows(), gone, "gone while the command is still out");
  refusedCommand.reject(refused);
  assert.equal(await refusedPress, refused, "the same error object reaches the dialog");
  assert.deepEqual(rows(), before, "each row is back where it was");
  assert.deepEqual(controller.getState().roster, fullBefore.roster);
  assert.deepEqual(controller.getState().conversations, fullBefore.conversations);
  assert.deepEqual(controller.getState().overview, fullBefore.overview);
  assert.deepEqual(removalRefusal(refused), { decided: true, message: "The server refused to remove this agent. Nothing changed." });

  // An answer nobody could read is put back the same way: it is not known to be removed.
  const lost = new TypeError("Failed to fetch");
  const lostPress = question.remove("workspace").then(() => null, (error: unknown) => error);
  const lostCommand = await pending();
  assert.deepEqual(rows(), gone);
  lostCommand.reject(lost);
  assert.equal(await lostPress, lost);
  assert.deepEqual(rows(), before);

  // A read that brought the row back while the command was out is not doubled by the restore.
  const racedPress = question.remove("workspace").then(() => null, (error: unknown) => error);
  const racedCommand = await pending();
  await controller.refreshPeople();
  assert.deepEqual(rows().roster, [AGENT, OTHER_AGENT], "the roster read answered with the row");
  racedCommand.reject(refused);
  assert.equal(await racedPress, refused);
  assert.deepEqual(rows().roster, [AGENT, OTHER_AGENT], "one row, not two");
  assert.deepEqual(rows().conversations, [DM]);

  // Accepted: it stays out, also when a roster read landed with the row while the command was out.
  const acceptedPress = question.remove("workspace");
  const acceptedCommand = await pending();
  assert.deepEqual(rows(), gone);
  await controller.refreshPeople();
  assert.deepEqual(rows().roster, [AGENT, OTHER_AGENT]);
  acceptedCommand.resolve();
  await acceptedPress;
  assert.deepEqual(rows().roster, [OTHER_AGENT], "taken out again once the server accepted");
  assert.deepEqual(rows().conversations, []);
  assert.deepEqual(rows().overview, [OTHER_AGENT]);
});

test("a refusal that arrives after the person opened another workspace restores nothing there", async (t) => {
  const { controller, rows, pending, OTHER_WS } = await openRemovalWorkspace(t);
  const question = controller.beginAgentRemoval(AGENT);
  const press = question.remove("permanent").then(() => null, (error: unknown) => error);
  const command = await pending();
  assert.equal(rows().roster.includes(AGENT), false);

  await controller.selectWorkspace(OTHER_WS);
  assert.equal(question.isCurrent(), false);
  const elsewhere = rows();
  assert.deepEqual(elsewhere.roster, [], "the other workspace has no agents");
  command.reject(new CloudTransportError(403, "forbidden", "x"));
  assert.ok((await press) instanceof Error, "the press still ends as not done");
  assert.deepEqual(rows(), elsewhere, "nothing of the first workspace is written into the second");

  // A question that is already over when pressed takes nothing out and sends nothing.
  await controller.selectWorkspace(WS);
  const back = rows();
  assert.equal(back.roster.includes(AGENT), true, "the workspace is as the server has it");
  await assert.rejects(question.remove("permanent"), (error: Error) => error.name === "StaleContextError");
  assert.deepEqual(rows(), back);
});

test("CloudTransportAdapter.command rejects empty, unparseable, and ok:false HTTP 2xx responses", async () => {
  for (const response of [
    new Response("", { status: 200 }),
    new Response("<html>ok</html>", { status: 200 }),
    Response.json(null),
    Response.json([]),
  ]) {
    const transport = new CloudTransportAdapter({
      config,
      getAccessToken: async () => "person-token",
      fetcher: (async () => response) as typeof fetch,
    });
    const thrown = await transport
      .command(pinned, { commandId: "cmd-malformed-1", workspaceId: WS, command: removalCommand("workspace", AGENT) })
      .then(() => null, (error: unknown) => error);
    assert.ok(thrown instanceof CloudTransportError);
    assert.equal(thrown.status, 502);
    assert.equal(thrown.code, "malformed_response");
    assert.equal(removalNeedsRoster("workspace", thrown, false), true);
    assert.deepEqual(settleRemoval("workspace", thrown, false, "still_here"), {
      removed: false,
      message: REMOVAL_UNCONFIRMED,
      unknown: true,
    });
    assert.deepEqual(settleRemoval("workspace", thrown, false, "removed"), { removed: true });
    assert.deepEqual(settleRemoval("permanent", thrown, false, null), {
      removed: false,
      message: REMOVAL_UNCONFIRMED,
      unknown: true,
    });
  }

  const okFalseTransport = new CloudTransportAdapter({
    config,
    getAccessToken: async () => "person-token",
    fetcher: (async () => Response.json({ ok: false, reason: "forbidden" })) as typeof fetch,
  });
  await assert.rejects(
    okFalseTransport.command(pinned, {
      commandId: "cmd-ok-false",
      workspaceId: WS,
      command: { kind: "rename_agent", principal_id: AGENT, name: "Renamed" },
    }),
    (error: unknown) => error instanceof CloudTransportError && error.status === 409 && error.code === "forbidden",
  );
});

test("WorkspaceController renameAgent and beginAgentRemoval reject empty/unconfirmed 2xx receipts and restore rows", async (t) => {
  const OWNER = "00000000-0000-4000-8000-00000000000a";
  const jwt = (role: string) => `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: OWNER, role, exp: Math.floor(Date.now() / 1000) + 3600 })}.sig`;
  const session = () => ({ accessToken: jwt("authenticated"), refreshToken: "refresh-token", expiresAt: Math.floor(Date.now() / 1000) + 3600, user: { id: OWNER, email: "owner@example.com", displayName: "The Owner" } });
  const accounts = new ShellAccountManager({
    config: { apiUrl: config.apiUrl, anonKey: jwt("anon") },
    registeredCallbackUrls: ["https://commonswarm.com/app"],
    goTrue: {
      buildPkceAuthorizeUrl: (input) => `https://auth.example/authorize?state=${encodeURIComponent(input.state)}`,
      exchangePkceCode: async () => session(),
      refreshSession: async () => session(),
      verifyUser: async () => session().user,
      signOutLocal: async () => ({ revoked: true }),
    },
  });
  t.after(() => accounts.destroy());
  const { authorizeUrl } = await accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: "https://commonswarm.com/app" });
  await accounts.completeOAuthCallback({ rawCallbackUrl: `https://commonswarm.com/app?code=receipt-code&state=${encodeURIComponent(new URL(authorizeUrl).searchParams.get("state")!)}` });

  let nextReceipt: unknown = {};
  let rosterRevokedAt: string | null = null;
  const transport: EnvironmentTransportPort = {
    getCapabilities: () => ({ supportsCloudWorkspaces: true, supportsRealtimeSignals: false, supportsLocalWorktrees: false, supportsInlineDiffs: false, supportsTerminal: false, supportsAcpProviders: false }),
    connect: async () => {},
    disconnect: async () => {},
    read: async <T,>(_p: PinnedAccountContext, req: { readonly resource: string }): Promise<T> => {
      if (req.resource === "workspaces") return { workspaces: [{ workspace_id: WS, name: "Home", slug: "home" }] } as T;
      if (req.resource === "roster") return { agents: [{ principal_id: AGENT, name: "Scout", transport: "host", model: "codex", owner_user_id: OWNER, revoked_at: rosterRevokedAt }] } as T;
      if (req.resource === "channels") return { channels: [] } as T;
      if (req.resource === "conversations") return { conversations: [] } as T;
      if (req.resource === "members") return { members: [] } as T;
      if (req.resource === "files") return { files: [] } as T;
      if (req.resource === "home_overview") return { viewer_user_id: OWNER, generated_at: "2026-12-08T10:00:00Z", workspaces: [] } as T;
      if (req.resource === "decision_queue") return { queue: { workspace_id: WS, total: 0, truncated: false, asks: [] } } as T;
      if (req.resource === "waiting_todos") return { queue: null } as T;
      return {} as T;
    },
    command: async <T,>(): Promise<T> => nextReceipt as T,
  };
  const controller = new WorkspaceController({ accounts, connection: new ShellConnectionManager({ transport }) });
  t.after(() => controller.destroy());
  await controller.selectWorkspace(WS);

  // Empty/unconfirmed 2xx receipts must NEVER patch roster on renameAgent.
  for (const bad of [{}, { status: "ok" }, { status: "accepted" }, { ok: true }, null]) {
    nextReceipt = bad;
    await assert.rejects(() => controller.renameAgent(AGENT, "Renamed"), TypeError);
    assert.equal(controller.getState().roster[0]?.name, "Scout");
  }

  // Empty/unconfirmed 2xx receipts on remove must restore roster and trigger unknown-outcome settlement.
  for (const bad of [{}, { status: "ok" }, { status: "accepted" }, { ok: true }, null]) {
    nextReceipt = bad;
    const q = controller.beginAgentRemoval(AGENT);
    const err = await q.remove("workspace").then(() => null, (e: unknown) => e);
    assert.ok(err instanceof TypeError);
    assert.equal(controller.getState().roster.length, 1, "optimistic removal rolled back on unreadable 2xx");
    assert.equal(removalNeedsRoster("workspace", err, false), true);
    rosterRevokedAt = null;
    assert.equal(await q.outcome(), "still_here");
    rosterRevokedAt = "2026-12-10T21:00:00Z";
    assert.equal(await q.outcome(), "removed");
    assert.deepEqual(settleRemoval("workspace", err, false, "removed"), { removed: true });
  }

  // Affirmative accepted receipt commits cleanly.
  nextReceipt = { status: "accepted", ok: true, event_ids: ["ev-1"] };
  await controller.renameAgent(AGENT, "Renamed");
  assert.equal(controller.getState().roster[0]?.name, "Renamed");
});
