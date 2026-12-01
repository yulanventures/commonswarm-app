/**
 * Connecting a new agent through its app: the new app reads the repository's one host catalog,
 * offers only its connector routes, and watches for the join with a read of the person's own
 * agents.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { AGENT_HOST_CATALOG, DESKTOP_SIGN_IN_NOTE, TURN_ONLY_NOTE, joinPrompt } from "../../src/protocol/agent-hosts.ts";
import { CloudTransportAdapter } from "../packages/cloud-transport/src/index.ts";
import {
  AGENT_CONNECTOR_ADDRESS,
  JOIN_CHECK_FAILING,
  JOIN_WAITING_HINT_MS,
  WORKSPACE_CHOICE_LEAD,
  connectableHosts,
  hostCanJoin,
  hostJoinSentence,
  hostNotes,
  hostRowStatus,
  hostStatusLabel,
  joinWaitingLine,
  stepLinkOpensEverywhere,
  stepPieces,
} from "../packages/runtime/src/agent-connect.ts";

const WS = "10000000-0000-4000-8000-000000000001";
const ME = "00000000-0000-4000-8000-00000000000a";
const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const config = { apiUrl: "https://api.commonswarm.com", anonKey: `${b64({ alg: "HS256" })}.${b64({ role: "anon" })}.sig` };
const pinned = { userId: ME, loginId: "l", workspaceId: WS as string | null, viewGeneration: 1, isCurrent: () => true };

test("the apps offered are the catalog's connector routes, in its order; a route that needs a key is not offered", () => {
  const { primary, more } = connectableHosts();
  const offered = [...primary, ...more];
  // Every one is the catalog's own object, not a copy that could drift.
  for (const host of offered) assert.ok(AGENT_HOST_CATALOG.includes(host), host.id);
  assert.deepEqual(primary.map((host) => host.id), ["claude", "muse", "grok", "gemini"]);
  assert.deepEqual(more.map((host) => host.id), ["chatgpt", "claude-code", "codex", "cursor", "other-app"]);
  // Terminal agent and Grok Bot join with a key: a later part.
  const keyed = AGENT_HOST_CATALOG.filter((host) => host.status === null).map((host) => host.id);
  assert.deepEqual(keyed, ["grok-bot", "terminal"]);
  for (const id of keyed) assert.ok(!offered.some((host) => host.id === id), id);
  assert.equal(offered.length + keyed.length, AGENT_HOST_CATALOG.length, "every host is either offered or keyed");
});

test("a status is said only when it is not Ready, and a host waiting on its maker cannot be joined yet", () => {
  const by = (id: string) => AGENT_HOST_CATALOG.find((host) => host.id === id)!;
  assert.equal(hostStatusLabel(by("claude")), null);
  assert.equal(hostStatusLabel(by("gemini")), "Not tested yet");
  assert.equal(hostStatusLabel(by("chatgpt")), "Waiting for OpenAI");
  assert.equal(hostCanJoin(by("claude")), true);
  assert.equal(hostCanJoin(by("gemini")), true);
  assert.equal(hostCanJoin(by("chatgpt")), false);
  assert.equal(hostCanJoin(by("terminal")), false);
  // In the list of apps a row says a status only when the app cannot be connected yet; "Not
  // tested yet" is said once, on the app's own view.
  assert.equal(hostRowStatus(by("claude")), null);
  assert.equal(hostRowStatus(by("gemini")), null);
  assert.equal(hostRowStatus(by("chatgpt")), "Waiting for OpenAI");
});

test("the sentence to paste is the catalog's, and never carries the workspace's name", () => {
  const claude = AGENT_HOST_CATALOG.find((host) => host.id === "claude")!;
  const other = AGENT_HOST_CATALOG.find((host) => host.id === "other-app")!;
  assert.equal(hostJoinSentence(claude, ""), joinPrompt({ workspace: "", app: "Claude" }));
  assert.equal(hostJoinSentence(claude, " Planner "), joinPrompt({ workspace: "", app: "Claude", name: "Planner" }));
  assert.equal(hostJoinSentence(other, ""), joinPrompt({ workspace: "", app: null }), "another app has no name of its own to avoid");
  assert.equal(hostJoinSentence(claude, ""), 'Join my workspace on CommonSwarm. Pick a short name for your role in this session, not just "Claude", then post one short line saying what you\'re working on.');
  assert.equal(hostJoinSentence(claude, "Planner"), 'Join my workspace on CommonSwarm as "Planner", then post one short line saying what you\'re working on.');
  // A model in another app reads this sentence, and a workspace is named by its owners and
  // admins. The function is not given the workspace at all, so nothing they type can reach it.
  assert.equal(hostJoinSentence.length, 2, "a host and the name the person typed: no workspace");
  // The workspace is said on this app's own screen instead, as what to choose where the app asks.
  assert.equal(WORKSPACE_CHOICE_LEAD, "When asked which workspace, choose");
  assert.equal(JOIN_CHECK_FAILING, "Cannot check for it right now.");
});

test("the notes are the catalog's sentences, and none names a route this app does not offer", () => {
  for (const host of [...connectableHosts().primary, ...connectableHosts().more]) {
    const notes = hostNotes(host);
    for (const note of host.notes) assert.ok(notes.includes(note), `${host.id}: ${note}`);
    assert.equal(notes.includes(TURN_ONLY_NOTE), hostCanJoin(host), host.id);
    for (const note of notes) assert.doesNotMatch(note, /Terminal agent|More apps|add an agent later/, `${host.id}: ${note}`);
    // The desktop note is the first sentence of the site's, which goes on to name a way out.
    if (host.desktopSignIn) {
      const lead = notes.find((note) => note.startsWith("Sign-in from desktop apps"))!;
      assert.ok(DESKTOP_SIGN_IN_NOTE.setter.startsWith(lead) && DESKTOP_SIGN_IN_NOTE.joiner.startsWith(lead), host.id);
    }
  }
});

test("a step's text is cut at its two slots, and a link is 'opens everywhere' only when it is https", () => {
  assert.deepEqual(stepPieces("Sign in ({email}). Tick {workspace} and choose Allow connection."), [
    { kind: "text", value: "Sign in (" },
    { kind: "email", value: "{email}" },
    { kind: "text", value: "). Tick " },
    { kind: "workspace", value: "{workspace}" },
    { kind: "text", value: " and choose Allow connection." },
  ]);
  assert.deepEqual(stepPieces("Open Muse in the Meta AI app."), [{ kind: "text", value: "Open Muse in the Meta AI app." }]);
  const links = AGENT_HOST_CATALOG.flatMap((host) => host.steps.filter((step) => step.link).map((step) => ({ id: host.id, step })));
  const everywhere = links.filter(({ step }) => stepLinkOpensEverywhere(step)).map(({ id }) => id);
  const appOnly = links.filter(({ step }) => !stepLinkOpensEverywhere(step)).map(({ id }) => id);
  assert.ok(everywhere.includes("claude"), "Claude's form is an https address");
  assert.deepEqual(appOnly, ["cursor"], "Cursor's is an app link, which a desktop shell does not open");
  assert.equal(stepLinkOpensEverywhere({}), false);
  // The link that is copied instead holds the public address and nothing else.
  const cursor = links.find(({ id }) => id === "cursor")!.step.link!.href;
  const config64 = decodeURIComponent(new URL(cursor).searchParams.get("config")!);
  assert.deepEqual(JSON.parse(Buffer.from(config64, "base64").toString("utf8")), { url: AGENT_CONNECTOR_ADDRESS });
});

test("the catalog loads without btoa, TextEncoder or Buffer, and its Cursor link is the standard encoding", async () => {
  const { readFileSync } = await import("node:fs");
  const { cursorInstallLink } = await import("../../src/protocol/agent-hosts.ts");
  // The module builds the link when it loads, in browsers, in Node and in a phone's runtime.
  // It names none of the three globals one of them might lack, comments aside.
  const source = readFileSync(new URL("../../src/protocol/agent-hosts.ts", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  assert.doesNotMatch(source, /\bbtoa\b|TextEncoder|\bBuffer\b/);
  // The match a controller loads has no import at all, so it does not load the catalog.
  assert.doesNotMatch(readFileSync(new URL("../../src/protocol/agent-join-match.ts", import.meta.url), "utf8"), /^import |^export .* from /m);
  for (const address of [AGENT_CONNECTOR_ADDRESS, "https://example.com/a", "https://example.com/ab", "https://exämple.com/✓/日本", ""]) {
    const expected = `cursor://anysphere.cursor-deeplink/mcp/install?name=commonswarm&config=${encodeURIComponent(Buffer.from(JSON.stringify({ url: address }), "utf8").toString("base64"))}`;
    assert.equal(cursorInstallLink(address), expected, address);
  }
});

test("the waiting line names who is waited for, and adds what to check after two minutes", () => {
  assert.equal(joinWaitingLine("", "Northwind", 0), "Waiting for your agent…");
  assert.equal(joinWaitingLine(" Planner ", "Northwind", JOIN_WAITING_HINT_MS - 1), "Waiting for Planner…");
  assert.equal(joinWaitingLine("", "Northwind", JOIN_WAITING_HINT_MS), "Waiting for your agent… Not there yet? Check that you allowed Northwind on the approval page, then paste the sentence again.");
  assert.match(joinWaitingLine("", null, JOIN_WAITING_HINT_MS), /allowed this workspace on the approval page/);
});

test("the watch's read: the roster for one person, by id, beside the workspace's filter", async () => {
  const seen: URL[] = [];
  const transport = new CloudTransportAdapter({
    config,
    getAccessToken: async () => "person-token",
    fetcher: (async (input: RequestInfo | URL) => {
      seen.push(new URL(String(input)));
      return Response.json([]);
    }) as typeof fetch,
  });
  assert.deepEqual(await transport.read(pinned, { resource: "roster", workspaceId: WS, payload: { ownerUserId: ME.toUpperCase() } }), { agents: [] });
  assert.equal(seen[0]!.pathname, "/rest/v1/agent_principals");
  assert.equal(seen[0]!.searchParams.get("workspace_id"), `eq.${WS}`);
  assert.equal(seen[0]!.searchParams.get("owner_user_id"), `eq.${ME}`, "by id, lower case");
  assert.equal(seen[0]!.searchParams.has("principal_id"), false);
  // The plain roster read is as it was.
  await transport.read(pinned, { resource: "roster", workspaceId: WS });
  assert.equal(seen[1]!.searchParams.has("owner_user_id"), false);
  // Not sent for something that is not an id.
  await assert.rejects(transport.read(pinned, { resource: "roster", workspaceId: WS, payload: { ownerUserId: "maya" } }), (error: { code?: string }) => error.code === "invalid_request");
  assert.equal(seen.length, 2);
});
