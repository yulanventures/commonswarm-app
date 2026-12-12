/**
 * Reviewing an invitation in the new app, against the server's own pure code.
 *
 * The scripted server below answers the way the edge does where that can be done without a
 * database: it checks the envelope by the edge's rule for this kind, parses the command with
 * `parseHumanInviteCommand`, and decides with `decideHumanInvite`. What the app sends is
 * therefore judged by the server's functions, not by a double that accepts anything.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { H0_REQUEST_ID_RE } from "../../src/h0/verbs.ts";
import {
  HOUSEHOLD_JOIN_CONSENT_VERSION,
  HOUSEHOLD_JOIN_DISCLOSURE,
  decideHumanInvite,
  parseHumanInviteCommand,
  type HumanInviteFacts,
} from "../../src/protocol/household-invitations.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import { humanInvitationClient } from "../../src/cloud/human-invitation-transport.ts";
import {
  accountInvitationApi,
  createInvitationReviewHost,
  createInvitationReviewStore,
  type InvitationAccount,
} from "../packages/runtime/src/invitation-review.ts";

const alice: InvitationAccount = { userId: "00000000-0000-4000-8000-0000000000a1", loginId: "login-alice" };
const bob: InvitationAccount = { userId: "00000000-0000-4000-8000-0000000000b2", loginId: "login-bob" };
const INVITE = "10000000-0000-4000-8000-000000000001";
const WORKSPACE = "20000000-0000-4000-8000-000000000001";
const DIGEST = "a".repeat(64);

/** Who is signed in, as the account manager reports it. */
function session(initial: InvitationAccount | null) {
  const state = {
    active: initial, generation: 0, tokenError: null as Error | null, tokenGate: null as Promise<void> | null,
    /** Runs once the token is in hand and before it is returned: the moment between the lookup and the send. */
    afterToken: null as (() => void) | null,
    expired: 0, listeners: new Set<() => void>(),
  };
  const pin = (): PinnedAccountContext | null => {
    const captured = state.active;
    const generation = state.generation;
    if (!captured) return null;
    return {
      userId: captured.userId,
      loginId: captured.loginId,
      workspaceId: null,
      viewGeneration: generation,
      isCurrent: () => state.active?.loginId === captured.loginId && state.generation === generation,
    };
  };
  return {
    state,
    pin,
    getAccessToken: async (pinned: PinnedAccountContext) => {
      if (state.tokenGate) await state.tokenGate;
      if (state.tokenError) throw state.tokenError;
      state.afterToken?.();
      return `token-for-${pinned.loginId}`;
    },
    onSessionExpired: () => {
      state.expired += 1;
    },
    switchTo(account: InvitationAccount | null) {
      state.active = account;
      state.generation += 1;
      for (const listener of state.listeners) listener();
    },
  };
}

/** The edge's handling of this kind, as far as it goes without a database. */
function server(facts: () => HumanInviteFacts, inbox: () => unknown[] = () => [{ invitation_id: INVITE, workspace_name: "Pinecrest", inviter_display_name: "Dev Raman", expires_at: "2026-12-07T00:00:00Z" }]) {
  const requests: Array<{ path: string; token: string; body: Record<string, unknown> }> = [];
  const script = { failNext: 0, status401: false, gate: null as Promise<void> | null };
  const fetcher = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = new URL(String(input)).pathname;
    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    const headers = init?.headers as Record<string, string>;
    requests.push({ path, token: headers.authorization ?? "", body });
    assert.equal(headers.apikey, "anon-key");
    // A response that takes its time: the request left, and its answer waits on the gate.
    if (script.gate) await script.gate;
    if (script.status401) return Response.json({ error: "unauthenticated" }, { status: 401 });
    if (script.failNext > 0) {
      script.failNext -= 1;
      return Response.json({ error: "internal_error" }, { status: 500 });
    }
    if (path === "/functions/v1/read") {
      assert.deepEqual(body, { resource: "human_invitations" });
      return Response.json({ invitations: inbox() });
    }
    assert.equal(path, "/functions/v1/command");
    // supabase/functions/command/index.ts, the household_invitation branch.
    if (typeof body.command_id !== "string" || typeof body.client_version !== "string" || body.workspace_id !== undefined || body.stream !== undefined) {
      return Response.json({ error: "invalid_request" }, { status: 400 });
    }
    if (!H0_REQUEST_ID_RE.test(body.command_id)) return Response.json({ error: "invalid_request" }, { status: 400 });
    const command = parseHumanInviteCommand(body.command);
    if (!command) return Response.json({ error: "invalid_request" }, { status: 400 });
    const decision = decideHumanInvite(command, facts());
    if (decision.status === "refused") return Response.json({ error: "refused", reason: decision.reason }, { status: 409 });
    if (decision.status === "preview") {
      return Response.json({
        status: "preview", workspace_id: WORKSPACE, workspace_name: "Pinecrest", invitation_id: INVITE,
        audience: [{ display_name: "Dev Raman", role: "owner" }], disclosure: HOUSEHOLD_JOIN_DISCLOSURE,
        expires_at: facts().expires_at, preview_digest: facts().preview_digest, consent_version: HOUSEHOLD_JOIN_CONSENT_VERSION,
      });
    }
    if (decision.status === "decline" || decision.status === "already_declined") return Response.json({ status: "declined" });
    return Response.json({ status: "joined", workspace_id: WORKSPACE, workspace_name: "Pinecrest", content_role: "content_role" in command ? command.content_role : null, agents_provisioned_by_join: false });
  }) as typeof fetch;
  return { requests, script, fetcher, commands: () => requests.filter((r) => r.path === "/functions/v1/command") };
}

const openFacts = (over: Partial<HumanInviteFacts> = {}): HumanInviteFacts => ({
  human: true, identity_verified: true, recipient_matches: true, invitation_kind: "member", role: "member", personal_boundary: false,
  inviter_can_invite: true, parent_live: true, now: 1_800_000_000_000, expires_at: 1_800_600_000_000, revoked_at: null,
  accepted_at: null, accepted_by: null, user_id: alice.userId, member_live: false, preview_digest: DIGEST,
  membership_revoked_at: null, invitation_created_at: 1_799_000_000_000, ...over,
});

let counter = 0;
const apiFor = (account: InvitationAccount, s: ReturnType<typeof session>, srv: ReturnType<typeof server>) =>
  accountInvitationApi({
    apiUrl: "https://api.example.test/", anonKey: "anon-key", clientVersion: "0.1.0", account, session: s,
    uuid: () => `00000000-0000-4000-8000-${String((counter += 1)).padStart(12, "0")}`, fetcher: srv.fetcher,
  });

test("the envelope is the one the edge takes for an invitation, and the command passes the server's parser", async () => {
  const s = session(alice);
  const srv = server(() => openFacts());
  const store = createInvitationReviewStore(apiFor(alice, s, srv), alice.userId);
  await store.load();
  assert.deepEqual(store.getView().invitations.map((row) => row.invitation_id), [INVITE]);
  await store.review(INVITE);
  const preview = srv.commands().at(-1)!;
  assert.deepEqual(Object.keys(preview.body).sort(), ["client_version", "command", "command_id"], "no workspace and no stream: the edge refuses either");
  assert.match(String(preview.body.command_id), /^join_[0-9a-f-]{36}$/);
  assert.equal(preview.body.client_version, "0.1.0");
  assert.equal(preview.token, "Bearer token-for-login-alice");
  assert.deepEqual(preview.body.command, { kind: "household_invitation", action: "preview", invitation: { source: "delegated", invitation_id: INVITE } });
  assert.equal(store.getView().preview?.disclosure, HOUSEHOLD_JOIN_DISCLOSURE, "the server's disclosure is held exactly as sent");
  assert.equal(store.getView().confirmed_role, null, "nothing is chosen for the person");
});

test("joining needs the access chosen and the tick; then it sends the consent version and the reviewed digest", async () => {
  const s = session(alice);
  const srv = server(() => openFacts());
  const store = createInvitationReviewStore(apiFor(alice, s, srv), alice.userId);
  await store.load();
  await store.review(INVITE);
  const before = srv.commands().length;
  await store.accept("reader", false);
  await store.accept("", true);
  await store.accept("owner", true);
  assert.equal(srv.commands().length, before, "without the tick, or without one of the two kinds of access, nothing is sent");
  await store.accept("editor", true);
  assert.deepEqual(srv.commands().at(-1)!.body.command, {
    kind: "household_invitation", action: "accept", invitation: { source: "delegated", invitation_id: INVITE },
    consent_version: HOUSEHOLD_JOIN_CONSENT_VERSION, preview_digest: DIGEST, content_role: "editor",
  });
  assert.equal(store.getView().joined, true);
  assert.equal(store.getView().message, "You joined Pinecrest.");
});

test("link review keeps the same private reference through consent without changing the inbox", async () => {
  const account = { userId: openFacts().user_id, loginId: "login-recipient" };
  const srv = server(() => openFacts());
  const inbox = createInvitationReviewStore(apiFor(account, session(account), srv), account.userId);
  const token = "swm_inv_" + "x".repeat(43);
  const link = inbox.forLink(token);
  assert.ok(link);
  await link.review();
  assert.equal(link.getView().preview?.workspace_id, WORKSPACE);
  assert.equal(JSON.stringify(link.getView()).includes(token), false);
  await link.accept("editor", false);
  assert.equal(srv.commands().length, 1);
  await link.accept("editor", true);
  assert.equal(link.getView().joined, true);
  await inbox.review(INVITE);
  assert.deepEqual(srv.commands().map(({ body }) => parseHumanInviteCommand(body.command)?.invitation), [
    { source: "link", token },
    { source: "link", token },
    { source: "delegated", invitation_id: INVITE },
  ]);
});

test("the server's consent refusals, by its own decision function", () => {
  const accept = (over: Record<string, unknown>) => parseHumanInviteCommand({
    kind: "household_invitation", action: "accept", invitation: { source: "delegated", invitation_id: INVITE },
    consent_version: HOUSEHOLD_JOIN_CONSENT_VERSION, preview_digest: DIGEST, content_role: "reader", ...over,
  });
  // A command without the consent version, or with an access that is not one of the two, does not parse.
  assert.equal(accept({ consent_version: "something-else" }), null);
  assert.equal(accept({ content_role: "owner" }), null);
  assert.equal(accept({ preview_digest: "short" }), null);
  // One that parses still joins only on the digest that was reviewed.
  assert.deepEqual(decideHumanInvite(accept({})!, openFacts()), { status: "join" });
  assert.deepEqual(decideHumanInvite(accept({ preview_digest: "b".repeat(64) })!, openFacts()), { status: "refused", reason: "review_changed" });
  assert.deepEqual(decideHumanInvite(accept({})!, openFacts({ recipient_matches: false })).status, "refused");
});

test("the workspace changed after the review: the join is refused and the choices are cleared", async () => {
  const s = session(alice);
  let digest = DIGEST;
  const srv = server(() => openFacts({ preview_digest: digest }));
  const store = createInvitationReviewStore(apiFor(alice, s, srv), alice.userId);
  await store.load();
  await store.review(INVITE);
  digest = "c".repeat(64);
  await store.accept("reader", true);
  const view = store.getView();
  assert.equal(view.joined, false);
  assert.equal(view.failed, true);
  assert.equal(view.preview, null, "the review that was agreed to is gone");
  assert.equal(view.confirmed_role, null, "and so is the access that was chosen");
  assert.equal(view.message, "The workspace changed. Review the invitation again.");
});

test("a result that could not be read is retried as the same request, never a second one", async () => {
  const s = session(alice);
  const srv = server(() => openFacts());
  const store = createInvitationReviewStore(apiFor(alice, s, srv), alice.userId);
  await store.load();
  await store.review(INVITE);
  srv.script.failNext = 1;
  await store.accept("reader", true);
  assert.equal(store.getView().joined, false);
  assert.equal(store.getView().failed, true);
  assert.notEqual(store.getView().preview, null, "the review stays open for the retry");
  const first = srv.commands().at(-1)!;
  await store.accept("reader", true);
  const second = srv.commands().at(-1)!;
  assert.notEqual(first, second);
  assert.equal(second.body.command_id, first.body.command_id, "the retry carries the same request id");
  assert.deepEqual(second.body.command, first.body.command);
  assert.equal(store.getView().joined, true);

  // Declining is the same: one request per invitation until its result is known.
  const other = createInvitationReviewStore(apiFor(alice, s, srv), alice.userId);
  await other.load();
  srv.script.failNext = 1;
  await other.decline(INVITE);
  assert.equal(other.getView().invitations.length, 1, "it leaves the list only once the server has confirmed");
  const declineFirst = srv.commands().at(-1)!;
  await other.decline(INVITE);
  assert.equal(srv.commands().at(-1)!.body.command_id, declineFirst.body.command_id);
  assert.deepEqual(srv.commands().at(-1)!.body.command, { kind: "household_invitation", action: "decline", invitation: { source: "delegated", invitation_id: INVITE } });
  assert.equal(other.getView().invitations.length, 0);
  assert.equal(other.getView().message, "Invitation declined.");
});

test("a request made for one account is never sent as another", async () => {
  const s = session(alice);
  const srv = server(() => openFacts());
  const api = apiFor(alice, s, srv);
  const store = createInvitationReviewStore(api, alice.userId);
  await store.load();
  await store.review(INVITE);
  // The active account changes while Alice's review is open.
  s.switchTo(bob);
  const before = srv.requests.length;
  await store.accept("reader", true);
  assert.equal(srv.requests.length, before, "nothing leaves the app: Alice's client cannot authenticate as Bob");
  assert.equal(store.getView().joined, false);
  // Signed out is the same.
  s.switchTo(null);
  await store.accept("reader", true);
  await store.load();
  assert.equal(srv.requests.length, before);
});

test("the host follows the signed-in account: a switch drops the open review and what was prepared", async () => {
  const s = session(alice);
  const srv = server(() => openFacts(), () => [{ invitation_id: INVITE, workspace_name: "Pinecrest", inviter_display_name: "Dev Raman", expires_at: "2026-12-07T00:00:00Z" }]);
  const host = createInvitationReviewHost({
    activeAccount: () => s.state.active,
    onAccountsChange: (listener) => {
      s.state.listeners.add(listener);
      return () => s.state.listeners.delete(listener);
    },
    apiFor: (account) => apiFor(account, s, srv),
  });
  let renders = 0;
  host.subscribe(() => {
    renders += 1;
  });
  await new Promise((done) => setTimeout(done, 0));
  assert.equal(host.getView().account, alice.userId);
  assert.equal(host.getView().invitations.length, 1, "the list is read as soon as someone is signed in");
  await host.review(INVITE);
  assert.notEqual(host.getView().preview, null);

  s.switchTo(bob);
  await new Promise((done) => setTimeout(done, 0));
  assert.equal(host.getView().account, bob.userId);
  assert.equal(host.getView().preview, null, "Alice's open review is not shown to Bob");
  assert.equal(srv.requests.at(-1)!.token, "Bearer token-for-login-bob", "Bob's list is read as Bob");
  const commandsBefore = srv.commands().length;
  await host.accept("reader", true);
  assert.equal(srv.commands().length, commandsBefore, "a join pressed after the switch sends nothing: Bob has reviewed nothing");
  assert.ok(renders > 0);

  s.switchTo(null);
  assert.equal(host.getView().account, null);
  assert.deepEqual(host.getView().invitations, []);
  host.destroy();
});

test("an expired session is said to be one, and is not mistaken for an invitation that went away", async () => {
  const s = session(alice);
  const srv = server(() => openFacts());
  const store = createInvitationReviewStore(apiFor(alice, s, srv), alice.userId);
  await store.load();
  assert.equal(store.getView().invitations.length, 1);

  // The session cannot be refreshed: the list on screen is kept, and the app is told.
  s.state.tokenError = Object.assign(new Error("Session slot is missing."), { name: "ShellAuthError", code: "session_missing" });
  await store.load();
  assert.equal(s.state.expired, 1);
  assert.equal(store.getView().recoveryPending, true);
  assert.equal(store.getView().failed, false);
  assert.equal(store.getView().invitations.length, 1, "what was shown is kept for after sign-in");

  // A context that merely moved on is not an expired session.
  s.state.tokenError = Object.assign(new Error("Account or view context changed."), { name: "ShellAuthError", code: "stale_context" });
  await store.load();
  assert.equal(s.state.expired, 1);
  assert.equal(store.getView().recoveryPending, false);

  // The server answers 401 to a token that looked valid.
  s.state.tokenError = null;
  srv.script.status401 = true;
  await store.load();
  assert.equal(s.state.expired, 2);
  assert.equal(store.getView().recoveryPending, true);
  await store.review(INVITE);
  assert.equal(s.state.expired, 3);
  assert.equal(store.getView().message, "The result could not be read. Check again.", "not 'this invitation is unavailable'");
});

test("a late answer for one account never marks another account's session expired", async () => {
  const gate = () => {
    let release = () => {};
    const waiting = new Promise<void>((done) => {
      release = done;
    });
    return { waiting, release };
  };

  // A 401 that comes back after the switch. Alice's request left as Alice; Bob is active when it lands.
  {
    const s = session(alice);
    const srv = server(() => openFacts());
    const store = createInvitationReviewStore(apiFor(alice, s, srv), alice.userId);
    await store.load();
    const held = gate();
    srv.script.gate = held.waiting;
    srv.script.status401 = true;
    const pending = store.review(INVITE);
    await new Promise((done) => setTimeout(done, 0));
    assert.equal(srv.commands().at(-1)!.token, "Bearer token-for-login-alice", "the request did leave, as Alice");
    s.switchTo(bob);
    held.release();
    await pending;
    assert.equal(s.state.expired, 0, "Bob's session is not marked expired by Alice's late 401");
    assert.equal(s.state.active, bob);
    // The same 401 while Alice is still the one active is reported, so the check is not simply off.
    const again = session(alice);
    const srvAgain = server(() => openFacts());
    srvAgain.script.status401 = true;
    const storeAgain = createInvitationReviewStore(apiFor(alice, again, srvAgain), alice.userId);
    await storeAgain.review(INVITE);
    assert.equal(again.state.expired, 1);
  }

  // A token lookup that fails after the switch.
  {
    const s = session(alice);
    const srv = server(() => openFacts());
    const store = createInvitationReviewStore(apiFor(alice, s, srv), alice.userId);
    const held = gate();
    s.state.tokenGate = held.waiting;
    s.state.tokenError = Object.assign(new Error("Session slot is missing."), { name: "ShellAuthError", code: "session_missing" });
    const pending = store.load();
    await new Promise((done) => setTimeout(done, 0));
    s.switchTo(bob);
    held.release();
    await pending;
    assert.equal(s.state.expired, 0, "Bob's session is not marked expired by Alice's failed token lookup");
    assert.equal(srv.requests.length, 0, "and nothing was sent");
  }

  // Signing out and in again as the same person is a new session: the old one's 401 is not about it.
  {
    const s = session(alice);
    const srv = server(() => openFacts());
    const store = createInvitationReviewStore(apiFor(alice, s, srv), alice.userId);
    await store.load();
    const held = gate();
    srv.script.gate = held.waiting;
    srv.script.status401 = true;
    const pending = store.review(INVITE);
    await new Promise((done) => setTimeout(done, 0));
    s.switchTo(null);
    s.switchTo(alice);
    held.release();
    await pending;
    assert.equal(s.state.expired, 0, "a 401 from before the sign-out does not expire the session signed in after it");
  }
});

test("a request whose session changed between the token lookup and the send never leaves", async () => {
  // The same account is still active, but the session the request was authenticated with is not
  // the current one any more (a sign-out and sign-in, or the app's view moving on). The token is
  // in hand at that moment.
  {
    const s = session(alice);
    const srv = server(() => openFacts());
    const store = createInvitationReviewStore(apiFor(alice, s, srv), alice.userId);
    s.state.afterToken = () => {
      s.state.generation += 1;
    };
    await store.load();
    assert.equal(srv.requests.length, 0, "the list read was not sent");
    assert.equal(store.getView().failed, true, "and the page does not say there are none");
    await store.review(INVITE);
    assert.equal(srv.requests.length, 0, "the preview was not sent");
    assert.equal(s.state.expired, 0, "a request that was never sent says nothing about the session");
    // With the context left alone the same calls do leave, so the check is not simply refusing everything.
    s.state.afterToken = null;
    await store.load();
    await store.review(INVITE);
    assert.equal(srv.requests.length, 2);
  }

  // The same, for a join: consent that was given is not sent on a session that changed.
  {
    const s = session(alice);
    const srv = server(() => openFacts());
    const store = createInvitationReviewStore(apiFor(alice, s, srv), alice.userId);
    await store.load();
    await store.review(INVITE);
    const before = srv.requests.length;
    s.state.afterToken = () => s.switchTo(bob);
    await store.accept("reader", true);
    assert.equal(srv.requests.length, before, "no join left the app");
    assert.equal(s.state.expired, 0);
  }

  // Two requests in hand at once, with the same token. One was authenticated before the context
  // moved on and one after. Each carries its own pin: only the second leaves.
  {
    const s = session(alice);
    const srv = server(() => openFacts());
    const api = apiFor(alice, s, srv);
    let release = () => {};
    s.state.tokenGate = new Promise<void>((done) => {
      release = done;
    });
    const first = api.inbox().then(() => "sent", () => "not sent");
    await new Promise((done) => setTimeout(done, 0));
    s.state.generation += 1;
    const second = api.inbox().then(() => "sent", () => "not sent");
    await new Promise((done) => setTimeout(done, 0));
    release();
    assert.deepEqual(await Promise.all([first, second]), ["not sent", "sent"]);
    assert.equal(srv.requests.length, 1, "one token, two pins: the stale request does not ride on the fresh one");
  }

  // The shared client itself: the context is invalidated after `authenticate` has returned and
  // before the client resumes. The check runs with nothing awaited between it and the dispatch.
  {
    let current = true;
    let dispatched = 0;
    const client = humanInvitationClient({
      url: "https://api.example.test", anonKey: "anon-key", requestId: () => "join_00000000-0000-4000-8000-000000000001",
      commandEnvelope: (commandId, command) => ({ command_id: commandId, client_version: "0.1.0", command }),
      authenticate: async () => {
        // Queued before the caller's continuation, so it runs in the gap after this returns.
        queueMicrotask(() => {
          current = false;
        });
        return {
          credential: "token",
          beforeSend: () => {
            if (!current) throw new Error("the session changed first");
          },
        };
      },
      fetcher: (async () => {
        dispatched += 1;
        return Response.json({ invitations: [] });
      }) as typeof fetch,
    });
    await assert.rejects(client.inbox(), /the session changed first/);
    await assert.rejects(client.preview({ source: "delegated", invitation_id: INVITE }), /the session changed first/);
    assert.equal(dispatched, 0);
    // A bare credential still works as before: the site passes one.
    const plain = humanInvitationClient({
      url: "https://api.example.test", anonKey: "anon-key", requestId: () => "join_00000000-0000-4000-8000-000000000002",
      commandEnvelope: (commandId, command) => ({ command_id: commandId, client_version: "0.1.0", command }),
      authenticate: async () => "token",
      fetcher: (async () => Response.json({ invitations: [] })) as typeof fetch,
    });
    assert.deepEqual(await plain.inbox(), []);
  }
});
