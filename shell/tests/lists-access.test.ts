/**
 * Lists & docs access: the page's words for a refused to-do list, what it offers, the command it
 * sends, and how an answer is read.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { accessRefusalMessage, householdConfirmLabel } from "../../src/protocol/household-access.ts";
import { CloudTransportAdapter, CloudTransportError } from "../packages/cloud-transport/src/index.ts";
import {
  LISTS_ACCESS_REFUSED_NOT_CONFIRMED,
  LISTS_ACCESS_UNKNOWN,
  LISTS_TURN_ON_SETTING,
  listsAccessAnswer,
  listsAccessNeedsReadBack,
  listsAccessCommand,
  listsAccessFailure,
  listsAccessLabel,
  listsAccessOffer,
  listsAccessRefusalMessage,
  listsAccessTitle,
  listsRefusalTitle,
  settleListsAccess,
} from "../packages/runtime/src/lists-access.ts";
import { HouseholdRefusedError } from "../packages/runtime/src/workspace-controller.ts";

const WS = "10000000-0000-4000-8000-000000000001";
const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const config = { apiUrl: "https://api.commonswarm.com", anonKey: `${b64({ alg: "HS256" })}.${b64({ role: "anon" })}.sig` };
const pinned = { userId: "00000000-0000-4000-8000-00000000000a", loginId: "l", workspaceId: WS as string | null, viewGeneration: 1, isCurrent: () => true };

test("the page says only what the read's reason is true of", () => {
  assert.equal(listsRefusalTitle("content_consent_required"), "Your access to Lists & docs is not confirmed for this workspace");
  // The read sends this when Lists & docs is not on yet, the workspace is archived, the person was
  // removed, or Lists & docs is kept as "Just me". "No longer a member" is true of only one of them.
  assert.equal(listsRefusalTitle("workspace_access_refused"), "Lists & docs is not open to you in this workspace");
  assert.doesNotMatch(listsRefusalTitle("workspace_access_refused"), /member|turned on|owner/i);
  assert.equal(listsRefusalTitle("something_new"), "To-dos are not available in this workspace");
});

test("what is offered: confirm where it is set up; turn on only for a known owner; nothing otherwise", () => {
  assert.equal(listsAccessOffer("content_consent_required", false), "confirm");
  assert.equal(listsAccessOffer("content_consent_required", true), "confirm");
  assert.equal(listsAccessOffer("content_consent_required", null), "confirm");
  assert.equal(listsAccessOffer("workspace_access_refused", true), "turn-on");
  assert.equal(listsAccessOffer("workspace_access_refused", false), null, "a member cannot turn it on");
  assert.equal(listsAccessOffer("workspace_access_refused", null), null, "a role not known offers nothing");
  assert.equal(listsAccessOffer("owner_confirmation_required", true), null);
  assert.equal(listsAccessOffer(null, true), null);
  // An archived workspace: the command would only refuse, with a sentence about membership.
  assert.equal(listsAccessOffer("workspace_access_refused", true, true), null);
  assert.equal(listsAccessOffer("content_consent_required", true, true), "confirm", "the read refuses an archived workspace before consent, so this does not arise there");
});

test("one command for both, always 'Me and people I invite', with exactly the keys the server takes", () => {
  assert.deepEqual(listsAccessCommand("editor"), { kind: "household_permissions", purpose: "shared", content_role: "editor" });
  assert.deepEqual(listsAccessCommand("reader"), { kind: "household_permissions", purpose: "shared", content_role: "reader" });
  // The server's own list of accepted keys, read from its source.
  const server = readFileSync(new URL("../../supabase/functions/command/household-permissions.ts", import.meta.url), "utf8");
  assert.match(server, /\['kind', 'purpose', 'content_role', 'connection'\]\.includes\(key\)/);
  for (const key of Object.keys(listsAccessCommand("editor"))) assert.ok(["kind", "purpose", "content_role", "connection"].includes(key), key);
  // This app never sends "Just me".
  const source = readFileSync(new URL("../packages/runtime/src/lists-access.ts", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  assert.doesNotMatch(source, /"personal"/);
});

test("the button and the title, in the site's words; nothing named before a choice", () => {
  assert.equal(listsAccessLabel("confirm", null), householdConfirmLabel(false, { purpose: "shared", role: null }));
  assert.equal(listsAccessLabel("confirm", "editor"), "Turn on · My access: Editor");
  assert.equal(listsAccessLabel("turn-on", null), householdConfirmLabel(true, { purpose: "shared", role: null }));
  assert.equal(listsAccessLabel("turn-on", "reader"), "Turn on for me and people I invite · My access: Reader");
  assert.equal(listsAccessTitle("confirm"), "Confirm your access to Lists & docs");
  assert.equal(listsAccessTitle("turn-on"), "Turn on Lists & docs");
  // The owner is told, before sending, that turning on fixes the setting: apart from their role.
  assert.equal(LISTS_TURN_ON_SETTING, "This sets Lists & docs here for you and people you invite. It cannot be changed to Just me later.");
  assert.doesNotMatch(LISTS_TURN_ON_SETTING, /Reader|Editor|My access/);
});

test("an answer is committed or a refusal with a reason; anything else is not an answer", () => {
  assert.deepEqual(listsAccessAnswer({ status: "committed", content_role: "editor", consent_receipt_id: "x", connection_confirmed: false, expires_at: null }), { committed: true });
  assert.deepEqual(listsAccessAnswer({ status: "refused", reason: "owner_confirmation_required" }), { committed: false, reason: "owner_confirmation_required" });
  for (const other of [null, {}, [], "committed", { status: "refused" }, { status: "accepted" }, { status: "rejected", reason: "x" }]) {
    assert.throws(() => listsAccessAnswer(other), TypeError, JSON.stringify(other));
  }
});

test("refusals in the site's words; 'Just me' said as who can use it, never as a choice this app lacks", () => {
  for (const reason of ["owner_confirmation_required", "workspace_access_refused", "human_confirmation_required", "request_id_reused", "invalid_request"]) {
    assert.equal(listsAccessRefusalMessage(reason, false), accessRefusalMessage(reason), reason);
    assert.equal(listsAccessRefusalMessage(reason, true), accessRefusalMessage(reason), reason);
  }
  assert.equal(listsAccessRefusalMessage("workspace_boundary_mismatch", false), "Only the owner can use Lists & docs in this workspace. Nothing was changed.");
  assert.equal(listsAccessRefusalMessage("workspace_boundary_mismatch", true), "Only the person who set up Lists & docs here can use it. Nothing was changed.");
  for (const owner of [false, true]) assert.doesNotMatch(listsAccessRefusalMessage("workspace_boundary_mismatch", owner), /choose|option/i);
});

test("a failed request: the transport's own refusals are decided; anything else is unknown", () => {
  assert.equal(listsAccessFailure(new CloudTransportError(401, "unauthorized", "x")).decided, true);
  assert.equal(listsAccessFailure(new CloudTransportError(429, "rate_limited", "x")).decided, true);
  assert.equal(listsAccessFailure(new CloudTransportError(426, "upgrade_required", "x")).decided, true);
  assert.equal(listsAccessFailure(new CloudTransportError(400, "invalid_request", "x")).decided, true);
  for (const unknown of [new TypeError("Failed to fetch"), new CloudTransportError(502, "http_502", "x"), new TypeError("The Lists & docs answer was not one this app can read."), null]) {
    assert.deepEqual(listsAccessFailure(unknown), { decided: false, message: LISTS_ACCESS_UNKNOWN });
  }
});

test("on the wire: the general envelope, and the server's refusal comes back as a body, not an error", async () => {
  const sent: Array<Record<string, unknown>> = [];
  let answer: Record<string, unknown> = { status: "refused", reason: "owner_confirmation_required" };
  const transport = new CloudTransportAdapter({
    config,
    getAccessToken: async () => "person-token",
    fetcher: (async (_input: RequestInfo | URL, init?: RequestInit) => {
      sent.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return Response.json(answer);
    }) as typeof fetch,
  });
  const refused = await transport.command<Record<string, unknown>>(pinned, { commandId: "c-1", workspaceId: WS, command: listsAccessCommand("editor") });
  assert.deepEqual(listsAccessAnswer(refused), { committed: false, reason: "owner_confirmation_required" }, "a 200 refusal is a body the app must read, not a thrown error");
  answer = { status: "committed", content_role: "editor", consent_receipt_id: "r", connection_confirmed: false, expires_at: null };
  assert.deepEqual(listsAccessAnswer(await transport.command(pinned, { commandId: "c-1", workspaceId: WS, command: listsAccessCommand("editor") })), { committed: true });
  assert.equal(sent[0]!.workspace_id, WS);
  assert.deepEqual(sent[0]!.stream, { kind: "workspace" });
  assert.deepEqual(sent[0]!.command, { kind: "household_permissions", purpose: "shared", content_role: "editor" });
  assert.equal(sent[0]!.command_id, sent[1]!.command_id, "the same request sent again carries the same id");
});

test("after a request that did not come back committed: what closes the dialog, what is said, and what stays unknown", () => {
  const lost = new TypeError("Failed to fetch");
  const refused = new HouseholdRefusedError("owner_confirmation_required");
  const session = new CloudTransportError(401, "unauthorized", "x");
  const unknown = { done: false, message: LISTS_ACCESS_UNKNOWN, unknown: true };
  const said = (message: string) => ({ done: false, message, unknown: false });

  // When the list is read back: when something is not known, this answer or an earlier one.
  assert.equal(listsAccessNeedsReadBack(lost, false), true);
  assert.equal(listsAccessNeedsReadBack(refused, false), false, "a first refusal is the server's answer");
  assert.equal(listsAccessNeedsReadBack(session, false), false);
  assert.equal(listsAccessNeedsReadBack(refused, true), true, "a refusal after an unknown outcome is checked");

  // First press.
  assert.deepEqual(settleListsAccess(lost, false, "confirmed", false), { done: true }, "the list reads back: it happened");
  assert.deepEqual(settleListsAccess(lost, false, "not_confirmed", false), unknown, "not yet is not 'never': the request may still land");
  assert.deepEqual(settleListsAccess(lost, false, null, false), unknown);
  assert.deepEqual(settleListsAccess(refused, false, null, true), said(accessRefusalMessage("owner_confirmation_required")));
  assert.deepEqual(settleListsAccess(session, false, null, false), said(accessRefusalMessage("human_confirmation_required")));

  // After an outcome nobody knew: a refusal speaks for its own request only; what is said is what
  // the read-back shows now, and never "Nothing was changed".
  assert.deepEqual(settleListsAccess(refused, true, "confirmed", false), { done: true });
  assert.deepEqual(settleListsAccess(refused, true, "not_confirmed", false), said(LISTS_ACCESS_REFUSED_NOT_CONFIRMED));
  assert.deepEqual(settleListsAccess(refused, true, null, false), unknown);
  assert.deepEqual(settleListsAccess(lost, true, "not_confirmed", false), unknown);
  for (const error of [refused, session, new HouseholdRefusedError("workspace_boundary_mismatch"), new CloudTransportError(429, "rate_limited", "x")]) {
    for (const seen of ["confirmed", "not_confirmed", null] as const) {
      for (const owner of [false, true]) {
        const settled = settleListsAccess(error, true, seen, owner);
        if (!settled.done) assert.doesNotMatch(settled.message, /nothing was changed/i, `${seen}: ${settled.message}`);
      }
    }
  }
  assert.equal(LISTS_ACCESS_REFUSED_NOT_CONFIRMED, "The server refused this request. Your access is not confirmed.");
});
