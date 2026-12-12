/**
 * The Agents page's data: the roster says who is here, the server's home overview says what each
 * is doing, and the repository's shared status function says it in words.
 *
 * The answer below is typed by the shared contract, so it cannot hold a field the server does
 * not send. Every time in it is set against one clock.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import type { AgentWorkFacts, HomeOverview } from "../../src/protocol/home-contract.ts";
import { hostedSeatNameValid } from "../../src/protocol/hosted-authority.ts";
import { AGENT_NAME_RULE, AGENT_NAME_TAKEN_MESSAGE, PRINCIPAL_NAME_TAKEN } from "../../src/protocol/workspace-commands.ts";
import { seatToolsError, seatToolsForAgent } from "../apps/web/src/agents/seat-tools.ts";
import { SERVER_NAME_RULE, SERVER_NAME_TAKEN, nameWithinServerRule } from "../apps/web/src/capture/rename-script.ts";
import { CloudAuthExpiredError, CloudTransportAdapter, CloudTransportError } from "../packages/cloud-transport/src/index.ts";
import type { AgentSeatRecord, WorkspaceMemberRecord } from "../packages/contracts/src/index.ts";
import {
  OVERVIEW_LIVE_MAX_AGE_MS,
  OVERVIEW_MAX_CLOCK_SKEW_MS,
  agentDoingTitle,
  agentLive,
  agentStatus,
  groupAgentsByOwner,
  isOverviewFresh,
  mayManageAgent,
  renameRefusal,
  sectionKeepsOverviewLive,
  workingAgentCount,
  workspaceOverviewFrom,
} from "../packages/runtime/src/overview.ts";

const NOW = Date.parse("2026-11-30T17:42:00.000Z");
const at = (minutesAgo: number) => new Date(NOW - minutesAgo * 60_000).toISOString();
const WS = "10000000-0000-4000-8000-000000000001";
const OTHER_WS = "10000000-0000-4000-8000-000000000002";
const maya = "00000000-0000-4000-8000-00000000000a";
const dev = "00000000-0000-4000-8000-00000000000b";
const priya = "00000000-0000-4000-8000-00000000000c";
const id = (n: number) => `20000000-0000-4000-8000-00000000000${n}`;
const CLOCK = { locale: "en-US", timeZone: "UTC" };

const facts = (over: Partial<AgentWorkFacts>): AgentWorkFacts => ({
  transport: "local", turn_only: false, connection: "live", last_activity_at: null, messages_waiting_since: null,
  messages_waiting_count: 0, wake: { watcher_at: null, channel_at: null, listener_at: null, turn_at: null }, doing: null, working_on: null, ...over,
});
const listening = (minutesAgo: number) => ({ watcher_at: null, channel_at: null, listener_at: at(minutesAgo), turn_at: null });
const NO_QUEUE = { working: 0, up_next: 0, not_yet: 0, requests: 0 };
const NOTHING = { asks: [], assigned: [], waiting: [] };

const ANSWER: HomeOverview = {
  viewer_user_id: maya,
  generated_at: at(0),
  workspaces: [
    { workspace_id: OTHER_WS, name: "Elsewhere", role: "member", last_seen_at: null, new_messages: 0, content: null, people: [], needs_you: NOTHING },
    {
      workspace_id: WS, name: "Northwind", role: "owner", last_seen_at: at(30), new_messages: 3, content: null,
      people: [
        { user_id: maya, display_name: "Maya Okafor", role: "owner", is_viewer: true, agents: [
          { principal_id: id(1), name: "Builder", queue: NO_QUEUE, status: { work: "working", facts: facts({ last_activity_at: at(4), wake: listening(1), doing: { todo_id: id(9), title: "Batch the backfill", since: at(38) } }) } },
          { principal_id: id(2), name: "Ops", queue: NO_QUEUE, status: { work: "disconnected", facts: facts({ connection: "key_ended", last_activity_at: at(2900) }) } },
        ] },
        { user_id: dev, display_name: "Dev Raman", role: "admin", is_viewer: false, agents: [
          { principal_id: id(3), name: "Reviewer", queue: NO_QUEUE, status: { work: "idle", facts: facts({ transport: "hosted_mcp", turn_only: true, last_activity_at: at(39), messages_waiting_since: at(12), messages_waiting_count: 2 }) } },
          { principal_id: id(4), name: "Runner", queue: NO_QUEUE, status: { work: "idle", facts: facts({ last_activity_at: at(190), wake: listening(200) }) } },
          { principal_id: id(5), name: "Scribe", queue: NO_QUEUE, status: { work: "working", facts: facts({ last_activity_at: at(1), doing: { todo_id: id(8), title: null, since: at(9) } }) } },
        ] },
        { user_id: priya, display_name: "Priya Nair", role: "member", is_viewer: false, agents: [
          { principal_id: id(6), name: "Notetaker", queue: NO_QUEUE, status: { work: "idle", facts: facts({ transport: "hosted_mcp", turn_only: true, last_activity_at: at(125) }) } },
          { principal_id: id(7), name: "Scout", queue: NO_QUEUE, status: { work: "idle", facts: facts({ last_activity_at: at(52), wake: listening(0.5) }) } },
        ] },
      ],
      needs_you: NOTHING,
    },
  ],
};

const overview = workspaceOverviewFrom(ANSWER, WS)!;
const say = (principalId: string) => {
  const status = agentStatus(agentLive(overview, principalId), NOW, CLOCK);
  return `${status.line} [${status.indicator}]`;
};

test("the overview: one workspace of the answer, by id; a malformed answer or a missing workspace is no overview at all", () => {
  assert.equal(overview.workspaceId, WS);
  assert.equal(Object.keys(overview.agents).length, 7);
  assert.equal(workspaceOverviewFrom(ANSWER, WS.toUpperCase())?.workspaceId, WS, "ids are compared without case");
  assert.equal(agentLive(overview, id(1).toUpperCase())?.work, "working", "and so are agent ids");

  // None of these is "a workspace with no agents": the caller records a failed read.
  assert.equal(workspaceOverviewFrom(ANSWER, "30000000-0000-4000-8000-000000000001"), null, "the workspace is not in the answer");
  assert.equal(workspaceOverviewFrom(null, WS), null, "the function answers null to anyone who is not a signed-in person");
  assert.equal(workspaceOverviewFrom({ workspaces: [] }, WS), null);
  assert.equal(workspaceOverviewFrom([], WS), null);
  assert.equal(workspaceOverviewFrom("ok", WS), null);
  // A workspace nobody has connected an agent to is an overview, with nothing in it.
  assert.deepEqual(workspaceOverviewFrom(ANSWER, OTHER_WS)?.agents, {});

  // Explicit read timestamp is preserved; non-finite timestamps fail closed.
  const stamped = workspaceOverviewFrom(ANSWER, WS, NOW + 1_234);
  assert.equal(stamped?.receivedAtMs, NOW + 1_234);
  assert.equal(workspaceOverviewFrom(ANSWER, WS, Number.NaN), null);
  assert.equal(workspaceOverviewFrom(ANSWER, WS, Number.POSITIVE_INFINITY), null);
  assert.equal(workspaceOverviewFrom({ ...ANSWER, generated_at: "not-a-timestamp" }, WS), null);
});

test("isOverviewFresh enforces bounded age since the last successful read and fails closed on clock anomalies", () => {
  const stamped = workspaceOverviewFrom(ANSWER, WS, NOW)!;
  assert.equal(isOverviewFresh(null, NOW), false);
  assert.equal(isOverviewFresh(stamped, NOW), true);
  assert.equal(isOverviewFresh(stamped, NOW + OVERVIEW_LIVE_MAX_AGE_MS), true, "exact max-age boundary stays fresh");
  assert.equal(isOverviewFresh(stamped, NOW + OVERVIEW_LIVE_MAX_AGE_MS + 1), false, "1ms past max age expires");
  assert.equal(isOverviewFresh(stamped, NOW - 5_000), true, "small backward NTP adjustment stays fresh");
  assert.equal(isOverviewFresh(stamped, NOW - OVERVIEW_MAX_CLOCK_SKEW_MS - 1), false, "large backward clock skew fails closed");
  assert.equal(isOverviewFresh(stamped, Number.NaN), false);
  assert.equal(isOverviewFresh({ ...stamped, receivedAtMs: Number.NaN }, NOW), false);
});

test("what a row says is the shared status function's, for each state it tells apart", () => {
  assert.equal(say(id(1)), "Working · 38 min [dot]", "working, with a listener heard from a minute ago");
  assert.equal(say(id(5)), "Working · 9 min ago [ring]", "working with no verified listener is never a filled dot");
  assert.equal(say(id(2)), "Key ended [diamond]");
  assert.equal(say(id(3)), "Waiting since 17:30 · 2 unseen [diamond]");
  assert.equal(say(id(4)), "Not listening · last active 3 h ago [ring]");
  assert.equal(say(id(6)), "Turn-only, checks when opened · 2 h ago [ring]");
  assert.equal(say(id(7)), "Listening · verified just now [dot]");
  assert.equal(agentStatus(agentLive(overview, id(2)), NOW, CLOCK).attention, true, "a fault asks for attention");

  // A state is true as of a moment. The same facts, asked about five minutes later with no new
  // read: the listener is no longer verified, so the filled dots are gone.
  const later = (principalId: string) => {
    const status = agentStatus(agentLive(overview, principalId), NOW + 5 * 60_000, CLOCK);
    return `${status.line} [${status.indicator}]`;
  };
  assert.equal(later(id(7)), "Not listening · last active 57 min ago [ring]");
  assert.equal(later(id(1)), "Working · 43 min ago [ring]");
  assert.equal(agentStatus(agentLive(overview, id(1)), NOW, CLOCK).attention, false);
});

test("the work class is the server's word: the facts never overrule it", () => {
  const live = (work: unknown, over: Partial<AgentWorkFacts>) =>
    agentLive(workspaceOverviewFrom({ ...ANSWER, workspaces: [{ ...ANSWER.workspaces[1], people: [{ user_id: maya, display_name: "M", role: "owner", is_viewer: true, agents: [{ principal_id: id(1), name: "A", queue: null, status: { work, facts: facts(over) } }] }] }] }, WS), id(1));
  const busy = { last_activity_at: at(1), wake: listening(1), doing: { todo_id: id(9), title: "T", since: at(5) } };

  // The facts alone would read as working (a Doing to-do, active a minute ago). The server said idle.
  assert.equal(agentStatus(live("idle", busy), NOW, CLOCK).kind, "listening");
  // The server said working, with nothing in the facts to show for it. It is still working.
  assert.equal(agentStatus(live("working", { wake: listening(1) }), NOW, CLOCK).kind, "working");
  // Connected by the facts; the server said disconnected.
  assert.equal(agentStatus(live("disconnected", { wake: listening(1) }), NOW, CLOCK).line, "Needs reconnecting");

  // A word this build does not know is not turned into one it does, and no state is worked out
  // from the facts in its place.
  assert.equal(live("hibernating", busy)?.work, null);
  assert.equal(agentStatus(live("hibernating", busy), NOW, CLOCK).line, "Status unavailable");
  assert.equal(agentStatus(live("hibernating", busy), NOW, CLOCK).indicator, "ring");
  // A connection fault the facts state is still said.
  assert.equal(agentStatus(live("hibernating", { connection: "key_ended" }), NOW, CLOCK).line, "Key ended");
});

test("an agent the overview does not describe reads Status unavailable, and so does every agent when there is no overview", () => {
  const stranger = agentStatus(agentLive(overview, id(0)), NOW, CLOCK);
  assert.equal(`${stranger.line} [${stranger.indicator}]`, "Status unavailable [ring]");
  assert.equal(stranger.attention, false);
  assert.equal(agentStatus(agentLive(null, id(1)), NOW, CLOCK).line, "Status unavailable");
});

test("the to-do in Doing: its title when the reader may see it, nothing when the server sends none", () => {
  assert.equal(agentDoingTitle(agentLive(overview, id(1))), "Batch the backfill");
  assert.equal(agentDoingTitle(agentLive(overview, id(5))), null, "a null title is not replaced");
  assert.equal(agentDoingTitle(agentLive(overview, id(3))), null, "no to-do in Doing");
  assert.equal(agentDoingTitle(undefined), null);
  assert.equal(agentDoingTitle({ work: "working", facts: { doing: { todo_id: id(9), title: "   ", since: at(1) } } }), null);
});

const seat = (n: number, name: string, ownerUserId: string): AgentSeatRecord => ({ principalId: id(n), name, ownerUserId, transport: "local", model: null });
const member = (userId: string, displayName: string, role: WorkspaceMemberRecord["role"]): WorkspaceMemberRecord => ({ userId, displayName, email: null, role, revokedAt: null });
const ROSTER = [seat(7, "Scout", priya), seat(5, "Scribe", dev), seat(1, "Builder", maya), seat(3, "reviewer", dev), seat(2, "Ops", maya), seat(4, "Runner", dev), seat(6, "Notetaker", priya)];
const MEMBERS = [member(priya, "Priya Nair", "member"), member(dev, "Dev Raman", "admin"), member(maya, "Maya Okafor", "owner"), member("00000000-0000-4000-8000-00000000000d", "Sam Ortiz", "member")];

test("groups: the reader first, then by name; nobody without agents; nobody's agent dropped", () => {
  const groups = groupAgentsByOwner(ROSTER, MEMBERS, maya);
  assert.deepEqual(groups.map((group) => `${group.owner?.displayName}${group.owner?.isViewer ? " (you)" : ""}: ${group.agents.map((agent) => agent.name).join(", ")}`), [
    "Maya Okafor (you): Builder, Ops",
    "Dev Raman: reviewer, Runner, Scribe",
    "Priya Nair: Notetaker, Scout",
  ]);

  // The roster names an owner who is not among the members (the overview would leave that agent
  // out; the page does not). It comes last, under no person.
  const withOrphan = groupAgentsByOwner([...ROSTER, seat(8, "Courier", "00000000-0000-4000-8000-0000000000ff")], MEMBERS, maya);
  assert.equal(withOrphan.at(-1)?.owner, null);
  assert.deepEqual(withOrphan.at(-1)?.agents.map((agent) => agent.name), ["Courier"]);
  assert.equal(withOrphan.reduce((sum, group) => sum + group.agents.length, 0), ROSTER.length + 1, "every agent of the roster is in exactly one group");

  // Signed out of nothing in particular: no reader, so no group is first for that reason.
  assert.deepEqual(groupAgentsByOwner(ROSTER, MEMBERS, null).map((group) => group.owner?.displayName), ["Dev Raman", "Maya Okafor", "Priya Nair"]);
  assert.deepEqual(groupAgentsByOwner([], MEMBERS, maya), []);

  // The people did not load. Nobody is called "not a member": one group under no one, by name.
  const unowned = groupAgentsByOwner(ROSTER, null, maya);
  assert.equal(unowned.length, 1);
  assert.equal(unowned[0]!.owner, null);
  assert.deepEqual(unowned[0]!.agents.map((agent) => agent.name), ["Builder", "Notetaker", "Ops", "reviewer", "Runner", "Scout", "Scribe"]);
  assert.deepEqual(groupAgentsByOwner([], null, maya), []);
});

test("who may rename: the agent's owner, or an owner or admin of the workspace (the server's rule)", () => {
  const scout = seat(7, "Scout", priya);
  assert.equal(mayManageAgent(scout, MEMBERS, priya), true, "its owner");
  assert.equal(mayManageAgent(scout, MEMBERS, maya), true, "a workspace owner");
  assert.equal(mayManageAgent(scout, MEMBERS, dev), true, "a workspace admin");
  assert.equal(mayManageAgent(seat(1, "Builder", maya), MEMBERS, priya), false, "a member, on someone else's agent");
  assert.equal(mayManageAgent(scout, MEMBERS, null), false);
  assert.equal(mayManageAgent(scout, [], maya), false, "a role that did not load is not assumed");
});

test("Agents, Channels, and Waiting on you keep the overview fresh on the timer; other sections leave it alone", () => {
  assert.equal(sectionKeepsOverviewLive("roster"), true);
  assert.equal(sectionKeepsOverviewLive("channels"), true);
  assert.equal(sectionKeepsOverviewLive("todos"), true);
  for (const section of ["brain", "files", "invitations", "settings", ""]) assert.equal(sectionKeepsOverviewLive(section), false, section);
});

test("the working count is the number of roster agents the server says are working", () => {
  assert.equal(workingAgentCount(ROSTER, overview), 2);
  assert.equal(workingAgentCount(ROSTER.filter((agent) => agent.name !== "Builder"), overview), 1, "an agent that is no longer on the roster is not counted");
  assert.equal(workingAgentCount(ROSTER, null), 0);
});

test("a refused rename says why in the server's words; an answer nobody could read is not called a refusal", () => {
  // The reducer's refusal, as the edge answers it and the transport throws it.
  assert.deepEqual(renameRefusal(new CloudTransportError(409, PRINCIPAL_NAME_TAKEN.code, "The server rejected the command.", AGENT_NAME_TAKEN_MESSAGE)), { decided: true, message: AGENT_NAME_TAKEN_MESSAGE });
  // The edge's own check of the name, before the reducer.
  assert.deepEqual(renameRefusal(new CloudTransportError(400, "invalid_request", AGENT_NAME_RULE, AGENT_NAME_RULE)), { decided: true, message: AGENT_NAME_RULE });
  // A 400 with no sentence from the server: the transport's own filler is never shown as the server's.
  assert.deepEqual(renameRefusal(new CloudTransportError(400, "invalid_request", "Cloud command failed (invalid_request).")), { decided: true, message: "That name cannot be used." });
  // The session ended, or the app is too old: the server answered, so nothing was renamed.
  assert.equal(renameRefusal(new CloudAuthExpiredError()).decided, true);
  assert.equal(renameRefusal(new CloudAuthExpiredError()).message, "Your session ended. Nothing was renamed.");
  assert.equal(renameRefusal(new CloudTransportError(426, "upgrade_required", "x")).decided, true);
  // A refusal with a reason this build does not know is still a refusal, without the server's developer wording.
  assert.deepEqual(renameRefusal(new CloudTransportError(409, "some_new_reason", "x", "internal wording")), { decided: true, message: "The server refused this rename." });
  assert.equal(renameRefusal(new CloudTransportError(403, "forbidden", "x")).message, "Your role cannot rename this agent.");
  assert.equal(renameRefusal(new CloudTransportError(409, "principal_not_owned", "x", "Member may rename only their own agent")).message, "Your role cannot rename this agent.");
  assert.equal(renameRefusal(new CloudTransportError(409, "principal_revoked", "x", "agent principal is revoked")).message, "This agent was removed.");
  assert.equal(renameRefusal(new CloudTransportError(429, "rate_limited", "x")).decided, true);

  for (const unknown of [new TypeError("Failed to fetch"), new CloudTransportError(502, "http_502", "x"), new CloudTransportError(409, "stale_context", "x"), null]) {
    assert.deepEqual(renameRefusal(unknown), { decided: false, message: "The rename could not be confirmed." });
  }
});

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const config = { apiUrl: "https://api.commonswarm.com", anonKey: `${b64({ alg: "HS256" })}.${b64({ role: "anon" })}.sig` };
const pinned = { userId: maya, loginId: "l", workspaceId: WS as string | null, viewGeneration: 1, isCurrent: () => true };

test("the overview read: the function the site calls, in the read schema, with the person's token and no arguments", async () => {
  const seen: Array<{ url: string; method: string; headers: Record<string, string>; body: string }> = [];
  const replies: Response[] = [Response.json(ANSWER), Response.json(null), Response.json({ message: "JWT expired" }, { status: 401 }), Response.json({ code: "PGRST202", message: "no function" }, { status: 404 })];
  const transport = new CloudTransportAdapter({
    config,
    getAccessToken: async () => "person-token",
    fetcher: (async (input: RequestInfo | URL, init?: RequestInit) => {
      seen.push({ url: String(input), method: String(init?.method), headers: Object.fromEntries(Object.entries(init?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), String(v)])), body: String(init?.body) });
      return replies.shift()!;
    }) as typeof fetch,
  });
  const read = () => transport.read<Record<string, unknown>>(pinned, { resource: "home_overview" });

  assert.equal(workspaceOverviewFrom(await read(), WS)?.workspaceId, WS);
  assert.equal(seen[0]!.url, "https://api.commonswarm.com/rest/v1/rpc/home_overview");
  assert.equal(seen[0]!.method, "POST");
  assert.equal(seen[0]!.body, "{}");
  assert.equal(seen[0]!.headers["content-profile"], "swarm_read");
  assert.equal(seen[0]!.headers.authorization, "Bearer person-token");
  assert.equal(seen[0]!.headers.apikey, config.anonKey);

  // The function answers null to a caller it does not take for a signed-in person. That is not an overview.
  await assert.rejects(read, (error: { code?: string }) => error.code === "malformed_response");
  await assert.rejects(read, (error: unknown) => error instanceof CloudAuthExpiredError);
  await assert.rejects(read, (error: { status?: number; code?: string }) => error.status === 404 && error.code === "PGRST202");
});

test("a rename the reducer refuses is thrown with the reducer's reason and sentence", async () => {
  // The body the command edge builds for a refused workspace command.
  const refused = { status: "rejected", ok: false, reason: PRINCIPAL_NAME_TAKEN.code, detail: AGENT_NAME_TAKEN_MESSAGE, class: "domain", event_ids: [], min_client_version: "0.1.0" };
  const sent: Array<Record<string, unknown>> = [];
  const transport = new CloudTransportAdapter({
    config,
    getAccessToken: async () => "person-token",
    fetcher: (async (_input: RequestInfo | URL, init?: RequestInit) => {
      sent.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return Response.json(refused);
    }) as typeof fetch,
  });
  const rename = transport.command(pinned, { commandId: "command-0001", workspaceId: WS, command: { kind: "rename_agent", principal_id: id(1), name: "scout" } });
  await assert.rejects(rename, (error: unknown) => {
    assert.ok(error instanceof CloudTransportError);
    assert.equal(error.code, PRINCIPAL_NAME_TAKEN.code);
    assert.equal(error.detail, AGENT_NAME_TAKEN_MESSAGE);
    assert.deepEqual(renameRefusal(error), { decided: true, message: AGENT_NAME_TAKEN_MESSAGE });
    return true;
  });
  assert.deepEqual(sent[0]!.command, { kind: "rename_agent", principal_id: id(1), name: "scout" }, "the command has exactly the three keys the edge takes");
  assert.deepEqual(sent[0]!.stream, { kind: "workspace" });
});

test("a name the edge's validator refuses is thrown with the validator's sentence, and only the server's words are carried as its words", async () => {
  // The edge: HTTP 400, `error: "invalid_request"`, and the validator's sentence in `message`.
  const replies = [Response.json({ error: "invalid_request", message: AGENT_NAME_RULE }, { status: 400 }), Response.json({ error: "invalid_request" }, { status: 400 })];
  const transport = new CloudTransportAdapter({ config, getAccessToken: async () => "person-token", fetcher: (async () => replies.shift()!) as typeof fetch });
  const rename = () => transport.command(pinned, { commandId: "command-0002", workspaceId: WS, command: { kind: "rename_agent", principal_id: id(1), name: "a\u0007b" } });
  const first = await rename().then(() => null, (error: unknown) => error);
  assert.ok(first instanceof CloudTransportError);
  assert.equal(first.detail, AGENT_NAME_RULE);
  assert.deepEqual(renameRefusal(first), { decided: true, message: AGENT_NAME_RULE });
  // No sentence from the server: the error still has a message for a log, and no `detail`.
  const second = await rename().then(() => null, (error: unknown) => error);
  assert.ok(second instanceof CloudTransportError);
  assert.equal(second.detail, null);
  assert.equal(renameRefusal(second).message, "That name cannot be used.");
});

test("the capture run's scripted rename answers in the protocol's own words and by its own rule", () => {
  assert.equal(SERVER_NAME_TAKEN.code, PRINCIPAL_NAME_TAKEN.code);
  assert.equal(SERVER_NAME_TAKEN.sentence, AGENT_NAME_TAKEN_MESSAGE);
  assert.equal(SERVER_NAME_RULE, AGENT_NAME_RULE);
  const samples = ["Builder", "a", "x".repeat(80), "x".repeat(81), "", " lead", "trail ", "tab\there", "bell\u0007", "del\u007f", "two words", "émile", "名前", 7, null, undefined, "\u0085next-line", "nbsp\u00a0end\u00a0"];
  for (const sample of samples) assert.equal(nameWithinServerRule(sample), hostedSeatNameValid(sample), `the same answer for ${JSON.stringify(sample)}`);
});

test("seat tools controls require the viewer's own local agent and a matching Desktop row", async () => {
  const agent = seat(1, "Builder", maya);
  const changes: unknown[] = [];
  const tools = {
    rows: [{ principalId: id(1), enabled: false, wake: null }],
    set: async (change: unknown) => { changes.push(change); return null; },
  };
  assert.equal(seatToolsForAgent(agent, maya), null);
  assert.equal(seatToolsForAgent(agent, dev, tools), null);
  assert.equal(seatToolsForAgent({ ...agent, transport: "hosted_mcp" }, maya, tools), null);
  assert.equal(seatToolsForAgent(seat(2, "Ops", maya), maya, tools), null);
  for (const enabled of [false, true]) {
    tools.rows[0]!.enabled = enabled;
    const row = seatToolsForAgent(agent, maya, tools);
    assert.equal(row?.checked, enabled);
    await row!.change(!enabled);
  }
  assert.deepEqual(changes, [{ principalId: id(1), enabled: true }, { principalId: id(1), enabled: false }]);
});

test("seat tools errors give the retry line only for pending revocation", () => {
  assert.equal(seatToolsError("revoke_pending"), "Couldn't reach CommonSwarm to revoke the key. Tools are off on this Mac; it will retry.");
  for (const code of ["not_found", "account_changed", "setup_failed", "unexpected private detail"]) {
    assert.equal(seatToolsError(code), "Couldn't change CommonSwarm tools. Try again.");
  }
});

test("wake menu requires support and eligibility, mirrors the bell and sends only the agent and switch", async () => {
  const agent = seat(1, "Builder", maya);
  const changes: unknown[] = [];
  const tools = {
    set: async () => assert.fail(),
    setOwnerWake: async (change: unknown) => { changes.push(change); return null; },
  };
  const row = { principalId: id(1), enabled: true, wake: true };
  assert.equal(seatToolsForAgent(agent, maya, { rows: [row], set: tools.set })?.wake, null);
  assert.equal(seatToolsForAgent(agent, maya, { ...tools, rows: [{ ...row, wake: null }] })?.wake, null);
  for (const checked of [false, true]) {
    const control = seatToolsForAgent(agent, maya, { ...tools, rows: [{ ...row, enabled: checked, wake: checked }] });
    assert.equal(control?.wake?.checked, checked);
    await control!.wake!.change(!checked);
  }
  assert.deepEqual(changes, [{ principalId: id(1), enabled: true }, { principalId: id(1), enabled: false }]);
  for (const code of ["setup_failed", "revoke_pending", "unexpected private detail"]) {
    assert.equal(seatToolsError(code, true), "Couldn't change wakes. Try again.");
  }
});
