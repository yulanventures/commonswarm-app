import { HOUSEHOLD_LOCAL_SEAT, validateHouseholdToolArguments } from "../../src/protocol/household-tool-registry.ts";
import assert from "node:assert/strict";
import test from "node:test";
import {
  BRAIN_SLUG_SEPARATORS,
  FILE_CONTENT_WARNING,
  TODO_CONFLICT_MESSAGE,
  TODO_DECISION_NOTE_LIMIT,
  brainLinkSegments,
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type GoTrueAuthPort,
  type PinnedAccountContext,
  type ShellSessionTokens,
  type SubscriptionHandle,
  type TransportCommandRequest,
  type TransportReadRequest,
  type WorkspaceSignalEvent,
} from "../packages/contracts/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  type WorkspaceControllerState,
} from "../packages/runtime/src/index.ts";

function fakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });
const API_URL = "https://api.commonswarm.com";
const CALLBACK_URL = "https://commonswarm.com/app";

function createTestGoTrue(): GoTrueAuthPort {
  let seq = 0;
  return {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const u = new URL("/auth/v1/authorize", API_URL);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode({ code }) {
      seq += 1;
      const userId = code.startsWith("user-b") ? "00000000-0000-4000-8000-000000000002" : "00000000-0000-4000-8000-000000000001";
      const label = code.startsWith("user-b") ? "Bob" : "Alice";
      const tokens: ShellSessionTokens = {
        accessToken: fakeJwt({ sub: userId, session_id: `sess-${seq}` }),
        refreshToken: `ref-${seq}`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: userId, email: `${label.toLowerCase()}@example.test`, displayName: label },
      };
      return tokens;
    },
    async verifyUser(accessToken) {
      const payload = JSON.parse(Buffer.from(accessToken.split(".")[1]!, "base64url").toString("utf8")) as { sub: string };
      return {
        id: payload.sub,
        email: payload.sub.endsWith("2") ? "bob@example.test" : "alice@example.test",
        displayName: payload.sub.endsWith("2") ? "Bob" : "Alice",
      };
    },
    async refreshSession(refreshToken) {
      return {
        accessToken: fakeJwt({ sub: "00000000-0000-4000-8000-000000000001", session_id: "sess-refreshed" }),
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: "00000000-0000-4000-8000-000000000001", email: "alice@example.test", displayName: "Alice" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
}

class FakeWorkspaceTransport implements EnvironmentTransportPort {
  readonly readLog: TransportReadRequest[] = [];
  readonly commandLog: TransportCommandRequest[] = [];
  onSignalHandler: ((ev: WorkspaceSignalEvent) => void) | null = null;
  onAuthExpiredHandler: ((reason: string) => void) | null = null;
  readResponder: (req: TransportReadRequest, pinned: PinnedAccountContext) => Promise<Record<string, unknown>> = async () => ({});
  commandResponder: (req: TransportCommandRequest, pinned: PinnedAccountContext) => Promise<Record<string, unknown>> = async () => ({ status: "ok" });

  getCapabilities(): EnvironmentCapabilities {
    return {
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    };
  }

  async connect(): Promise<void> {}
  async disconnect(): Promise<void> {
    this.onSignalHandler = null;
  }

  async read<T = Record<string, unknown>>(pinned: PinnedAccountContext, request: TransportReadRequest): Promise<T> {
    this.readLog.push(request);
    return (await this.readResponder(request, pinned)) as T;
  }

  async command<T = Record<string, unknown>>(pinned: PinnedAccountContext, request: TransportCommandRequest): Promise<T> {
    this.commandLog.push(request);
    return (await this.commandResponder(request, pinned)) as T;
  }

  async subscribeWorkspaceSignals(
    _pinned: PinnedAccountContext,
    _workspaceId: string,
    handlers: {
      onSignal(event: WorkspaceSignalEvent): void;
      onDisconnect(reason: string): void;
      onAuthExpired(reason: string): void;
    },
  ): Promise<SubscriptionHandle> {
    this.onSignalHandler = handlers.onSignal;
    this.onAuthExpiredHandler = handlers.onAuthExpired;
    return {
      unsubscribe: () => {
        this.onSignalHandler = null;
      },
    };
  }
}

async function signInAccount(manager: ShellAccountManager, code: string) {
  const { attempt } = manager.beginOAuthSignIn({
    provider: "github",
    purpose: manager.getActiveAccount() ? "add-account" : "signed-out",
    callbackUrl: CALLBACK_URL,
  });
  return manager.completeOAuthCallback({
    rawCallbackUrl: `${CALLBACK_URL}?code=${code}&state=${attempt.state}`,
    replaceUrl: () => {},
  });
}

test("Milestone A1: WorkspaceController covers all 7 surfaces, F-09 base_version + offer safety, Brain links, H0 link-join, untrusted files, and invitations", async () => {
  const storage = createMemoryKeyValueStorage();
  const locks = createInProcessLockPort();
  const goTrue = createTestGoTrue();
  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue,
    storage,
    locks,
    registeredCallbackUrls: [CALLBACK_URL],
  });
  await signInAccount(accounts, "user-a-code");

  const wsId = "10000000-0000-4000-8000-000000000001";
  const chGeneral = "20000000-0000-4000-8000-000000000001";
  const dmConv = "30000000-0000-4000-8000-000000000001";
  const agentId = "40000000-0000-4000-8000-000000000001";
  const todoTask = "50000000-0000-4000-8000-000000000001";
  const todoApproval = "50000000-0000-4000-8000-000000000002";
  const todoAfterOffer = "50000000-0000-4000-8000-000000000003";
  const todoSafeOffer = "50000000-0000-4000-8000-000000000004";
  const invId = "60000000-0000-4000-8000-000000000001";

  const transport = new FakeWorkspaceTransport();
  /** Messages this run posted, with the place each went to. */
  const posted: Array<Record<string, unknown> & { id: string; created_at: string; place: string }> = [];
  transport.readResponder = async (req) => {
    if (req.resource === "workspaces") {
      return { workspaces: [{ workspace_id: wsId, name: "HQ", role: "owner" }] };
    }
    if (req.resource === "human_invitations") {
      return {
        invitations: [
          {
            invitation_id: invId,
            workspace_id: "10000000-0000-4000-8000-000000000099",
            workspace_name: "Partner Org",
            role: "member",
            status: "pending",
            created_at: "2026-11-30T10:00:00Z",
          },
        ],
      };
    }
    // Rows below have the fields the server returns (the conversations read and the history
    // read in the migrations), not invented ones.
    if (req.resource === "conversations") {
      return {
        conversations: [
          { conversation_id: chGeneral, kind: "general", channel_id: null, slug: "general", archived_at: null, joined: true, members: [], unread_count: 7, mention_count: 0, last_message_at: "2026-11-30T10:01:00Z" },
          {
            conversation_id: dmConv,
            kind: "group_dm",
            channel_id: null,
            slug: null,
            archived_at: null,
            joined: true,
            members: [
              { kind: "user", id: "00000000-0000-4000-8000-000000000001", name: "Operator", left_at: null },
              { kind: "user", id: "00000000-0000-4000-8000-0000000000a1", name: "Alice", left_at: null },
              { kind: "agent", id: "00000000-0000-4000-8000-0000000000b0", name: "Bob", left_at: null },
            ],
            unread_count: 3,
            mention_count: 0,
            last_message_at: null,
          },
        ],
      };
    }
    if (req.resource === "conversation_history" && req.payload?.after_id) {
      // What was posted to this place since, as the server would return it: oldest first.
      const here = posted.filter((row) => row.place === req.payload!.conversation_id);
      const rows = here.slice(here.findIndex((row) => row.id === req.payload!.after_id) + 1).map(({ place: _place, ...row }) => row);
      const newest = rows.at(-1);
      return { conversation: {}, messages: rows, has_more: false, next_before: null, next_after: newest ? { created_at: newest.created_at, id: newest.id } : null };
    }
    if (req.resource === "conversation_history" && req.payload?.before_id) {
      return {
        conversation: {},
        messages: [{ id: "sig-0", workspace_id: wsId, from: "00000000-0000-4000-8000-0000000000a1", from_kind: "user", kind: "note", body: "Earlier.", created_at: "2026-11-30T09:00:00Z", thread_root_id: null, attachments: [], recipients: [] }],
        has_more: false,
        next_before: { created_at: "2026-11-30T09:00:00Z", id: "sig-0" },
        next_after: { created_at: "2026-11-30T09:00:00Z", id: "sig-0" },
      };
    }
    if (req.resource === "conversation_history") {
      return {
        conversation: {},
        messages: [
          {
            id: "sig-1",
            workspace_id: wsId,
            from: "00000000-0000-4000-8000-0000000000a1",
            from_kind: "user",
            kind: "note",
            body: "Check release-checklist and `roadmap` but not roadmap in prose.",
            created_at: "2026-11-30T10:01:00Z",
            thread_root_id: null,
            attachments: [],
            recipients: [],
            mentions: [],
          },
        ],
        has_more: true,
        next_before: { created_at: "2026-11-30T10:01:00Z", id: "sig-1" },
        next_after: { created_at: "2026-11-30T10:01:00Z", id: "sig-1" },
      };
    }
    if (req.resource === "members") {
      return { members: [{ user_id: "00000000-0000-4000-8000-000000000001", display_name: "Alice", role: "owner", revoked_at: null }] };
    }
    if (req.resource === "roster") {
      return { agents: [{ principal_id: agentId, name: "Builder", owner_user_id: "00000000-0000-4000-8000-000000000001", transport: "local", status: "working", model: "claude", doing_title: "Ship A1" }] };
    }
    if (req.resource === "memory_search") {
      return { items: [{ topic: "release-checklist", title: "Release Checklist", updated_at: "2026-11-30T09:00:00Z" }, { topic: "roadmap", title: "Roadmap", updated_at: "2026-11-30T09:00:00Z" }] };
    }
    if (req.resource === "memory_get") {
      const topic = String(req.payload?.topic ?? "");
      return { item: { topic, title: "Release Checklist", body: "Run real PG proofs.", backlinks: ["roadmap"] } };
    }
    if (req.resource === "files") {
      return {
        files: [
          { file_id: "f-safe", name: "spec.pdf", content_type: "application/pdf", size_bytes: 2048, sha256: "a".repeat(64), download_url: "https://r2.commonswarm.com/spec.pdf" },
          { file_id: "f-xss", name: "evil.svg", content_type: "image/svg+xml", size_bytes: 128, download_url: "javascript:alert(1)" },
          // The view keeps a removed file's row until it is purged, with the columns it really has.
          { file_id: "f-gone", workspace_id: wsId, name: "old-plan.md", current_version: 2, created_at: "2026-11-01T09:00:00Z", tombstoned_at: "2026-11-20T09:00:00Z", size_bytes: 512, content_type: "text/markdown", sha256: "b".repeat(64), committed_at: "2026-11-02T09:00:00Z" },
        ],
      };
    }
    if (req.resource === "household" && req.payload?.tool === "todo_list") {
      return {
        todos: [
          { todo_id: todoTask, version: 4, kind: "task", title: "Run smoke test", state: "open", origin_placement: "channel", origin_channel_id: chGeneral, gate: { kind: "none", clear: true } },
          { todo_id: todoApproval, version: 2, kind: "approval", title: "Approve deploy", state: "open", origin_placement: "general", gate: { kind: "none", clear: true } },
          {
            todo_id: todoAfterOffer, version: 3, kind: "task", title: "Deploy prod", state: "open", origin_placement: "dm", origin_conversation_id: dmConv,
            has_notes: false,
            offer: { offer_id: "off-1", to: { kind: "agent", id: agentId }, decider_user_id: "00000000-0000-4000-8000-000000000001", start: "queue", gate: { kind: "after", todo_id: todoApproval }, at: "2026-11-30T10:00:00Z" },
          },
          {
            todo_id: todoSafeOffer, version: 1, kind: "task", title: "Lint docs", state: "open", origin_placement: "group_dm", origin_conversation_id: dmConv,
            has_notes: false,
            offer: { offer_id: "off-2", to: { kind: "agent", id: agentId }, decider_user_id: "00000000-0000-4000-8000-000000000001", start: "queue", gate: { kind: "none" }, at: "2026-11-30T10:00:00Z" },
          },
        ],
      };
    }
    if (req.resource === "household" && req.payload?.tool === "todo_read") {
      return {
        todo: {
          todo_id: todoAfterOffer, version: 3, kind: "task", title: "Deploy prod", notes: "Full deploy steps", state: "open",
          offer: { offer_id: "off-1", to: { kind: "agent", id: agentId }, decider_user_id: "00000000-0000-4000-8000-000000000001", start: "queue", gate: { kind: "after", todo_id: todoApproval }, at: "2026-11-30T10:00:00Z" },
          offer_prerequisite: { todo_id: todoApproval, title: "Approve deploy", state: "open" },
        },
        comments: [],
      };
    }
    return {};
  };

  transport.commandResponder = async (req) => {
    const cmd = req.command;
    if (cmd.kind === "post_signal") {
      // An accepted post is in history from then on, in the place it was posted to. A reply in a
      // channel thread names no place, so the place is the one open when it was sent.
      const feed = controller.getState().activeFeed;
      const n = posted.length + 1;
      const row = {
        id: `posted-${String(n).padStart(3, "0")}`,
        workspace_id: wsId,
        from: "00000000-0000-4000-8000-000000000001",
        from_kind: "user",
        kind: cmd.signal_kind,
        body: cmd.body,
        attachments: [],
        created_at: `2026-11-30T10:05:${String(n).padStart(2, "0")}.000000+00:00`,
        thread_root_id: cmd.thread_root_id ?? null,
        recipients: [],
        mentions: [],
      };
      posted.push({ ...row, place: feed?.kind === "channel" ? feed.channelId : (feed?.conversationId ?? "") });
      if (cmd.body === "accepted, no row") return { status: "accepted", ok: true, event_ids: [], events: [] };
      // The fields the command edge returns for an accepted post: no name, no reply count.
      return {
        status: "accepted",
        ok: true,
        event_ids: [],
        events: [],
        signal: { ...row, to: null, to_agent: null, in_reply_to: null, chain_hop: 0, about: null, channel_id: null },
      };
    }
    if (cmd.kind === "mint_agent_join_credential") {
      return { credential_id: "h0-cred-1", join_url: "https://api.commonswarm.com/functions/v1/h0/join/tok", expires_at: "2026-12-01T00:00:00Z" };
    }
    if (cmd.kind === "household_tool" && cmd.tool === "todo_start") {
      return { status: "conflict", current: { todo_id: todoTask, version: 5, kind: "task", title: "Run smoke test", state: "doing" } };
    }
    if (cmd.kind === "household_todo_decide") {
      return {
        status: "committed",
        value: {
          todo_id: todoApproval, version: 3, kind: "approval", title: "Approve deploy", state: "done",
          decision_status: "approved", decision: { status: "approved", by: "00000000-0000-4000-8000-000000000001", at: "2026-11-30T10:05:00Z", note: "Ship it" },
        },
      };
    }
    if (cmd.kind === "household_todo_answer") {
      return { status: "committed", value: { todo_id: String(cmd.todo_id), version: Number(cmd.base_version) + 1, kind: "task", title: "Answered", state: "open", offer: null } };
    }
    return { status: "ok" };
  };

  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });

  // 1. Account overview: workspaces and the invitations waiting for this person
  await controller.loadAccountOverview();
  assert.equal(controller.getState().workspaces.length, 1);
  assert.equal(controller.getState().invitations.length, 1);
  assert.equal(controller.getState().invitations[0]!.status, "pending");

  // 2. Hydrate workspace across all surfaces
  await controller.selectWorkspace(wsId);
  const st: WorkspaceControllerState = controller.getState();
  assert.equal(st.channels.length, 1);
  assert.equal(st.conversations.length, 1);
  assert.equal(st.signals.length, 1);
  assert.equal(st.channels[0]!.name, "general");
  assert.equal(st.channels[0]!.isGeneral, true);
  assert.equal(st.channels[0]!.unreadCount, 7);
  assert.equal(st.conversations[0]!.unreadCount, 3);
  assert.equal(st.conversations[0]!.title, "Alice, Bob", "a group is named for the others in it");
  assert.equal(st.signals[0]!.author.id, "00000000-0000-4000-8000-0000000000a1");
  assert.deepEqual(JSON.parse(st.signalsNextCursor!), { created_at: "2026-11-30T10:01:00Z", id: "sig-1" });
  // The history read asked for this conversation by id, in the keys the server accepts.
  const historyRead = transport.readLog.findLast((r) => r.resource === "conversation_history")!;
  assert.deepEqual(historyRead.payload, { conversation_id: chGeneral, limit: 50, include_mentions: true });
  assert.equal(st.roster.length, 1);
  // The Brain reads are closed to people on the server, so the load no longer sends them.
  assert.equal(st.brainTopics.length, 0);
  assert.equal(transport.readLog.some((r) => r.resource === "memory_search" || r.resource === "memory_get"), false);
  assert.equal(st.todos.length, 4);

  // 3. Canonical BRAIN_SLUG_SEPARATORS brain-link parsing
  assert.deepEqual([...BRAIN_SLUG_SEPARATORS], ["-", "_", "."]);
  const proseSegs = brainLinkSegments("Check release-checklist and roadmap", ["release-checklist", "roadmap"]);
  assert.deepEqual(
    proseSegs.filter((s) => s.topic !== null).map((s) => s.topic),
    ["release-checklist"],
    "only slug-shaped topic links in plain prose; bare word requires exact code span",
  );
  const codeSegs = brainLinkSegments("roadmap", ["release-checklist", "roadmap"], { codeSpan: "roadmap" });
  assert.equal(codeSegs[0]!.topic, "roadmap");

  // 4. Untrusted file handling: FILE_CONTENT_WARNING attached + javascript: URL stripped!
  assert.equal(st.files[0]!.contentWarning, FILE_CONTENT_WARNING);
  assert.equal(st.files[0]!.downloadUrl, "https://r2.commonswarm.com/spec.pdf");
  assert.equal(st.files[1]!.contentWarning, FILE_CONTENT_WARNING);
  assert.equal(st.files[1]!.downloadUrl, null, "javascript: download URL MUST be rejected");
  assert.deepEqual(st.files.map((file) => file.fileId), ["f-safe", "f-xss"], "a removed file is not listed");

  // 5. Revoking a join link (minting is not offered: the old command was not one the server takes)
  await controller.revokeH0LinkJoin("h0-cred-1");
  assert.deepEqual(transport.commandLog.at(-1)!.command, { kind: "revoke_agent_join_credential", join_credential_id: "h0-cred-1" });

  // 6. Todos F-09 + R4 offer-term safety:
  //    (a) after-gated offer fails closed inline (zero network call!), succeeds from detail after reading offer_prerequisite.
  const afterTodo = st.todos.find((t) => t.todoId === todoAfterOffer)!;
  assert.equal(afterTodo.placement, "dm");
  assert.equal(controller.getInlineOfferTerms(afterTodo).eligible, false);
  const cmdCountBefore = transport.commandLog.length;
  const blockedInline = await controller.answerOffer(afterTodo, "accept", { fromDetail: false });
  assert.deepEqual(blockedInline, { status: "refused", reason: "review_required" });
  assert.equal(transport.commandLog.length, cmdCountBefore, "ineligible inline offer accept must never hit network");

  const detail = await controller.readTodoDetail(todoAfterOffer);
  assert.equal(detail?.offerPrerequisite?.todoId, todoApproval);
  const detailAccept = await controller.answerOffer(detail!, "accept", { fromDetail: true });
  assert.equal(detailAccept.status, "committed");

  //    (b) gate:none offer with no hidden notes is eligible inline!
  const safeTodo = controller.getState().todos.find((t) => t.todoId === todoSafeOffer)!;
  assert.equal(safeTodo.placement, "group_dm");
  assert.equal(controller.getInlineOfferTerms(safeTodo).eligible, true);
  const safeAccept = await controller.answerOffer(safeTodo, "accept", { fromDetail: false });
  assert.equal(safeAccept.status, "committed");

  //    (c) startTodo ALWAYS sends base_version on todo_start (F-09) and handles conflict cleanly!
  const taskItem = controller.getState().todos.find((t) => t.todoId === todoTask)!;
  const startRes = await controller.startTodo(taskItem);
  assert.equal(startRes.status, "conflict");
  if (startRes.status === "conflict") {
    assert.equal(startRes.message, TODO_CONFLICT_MESSAGE);
    assert.equal(startRes.current?.version, 5);
  }
  const startCmd = transport.commandLog.find((c) => c.command.kind === "household_tool" && c.command.tool === "todo_start");
  assert.equal((startCmd?.command.arguments as Record<string, unknown>).base_version, 4);

  //    (d) decideApproval enforces TODO_DECISION_NOTE_LIMIT and sends household_todo_decide.
  const approvalItem = controller.getState().todos.find((t) => t.todoId === todoApproval)!;
  const tooLongNote = await controller.decideApproval(approvalItem, "approve", "x".repeat(TODO_DECISION_NOTE_LIMIT + 1));
  assert.deepEqual(tooLongNote, { status: "refused", reason: "notes_invalid" });
  const approved = await controller.decideApproval(approvalItem, "approve", "Ship it");
  assert.equal(approved.status, "committed");
  if (approved.status === "committed") {
    assert.equal(approved.todo.decisionStatus, "approved");
  }

  // 6b. Chat on the wire: the exact commands and reads, against server-shaped replies.
  const base = { kind: "post_signal", signal_kind: "note", to_user_id: null, to_agent_principal_id: null, in_reply_to: null, about: null };
  const lastCommand = () => transport.commandLog.at(-1)!.command;
  controller.setSection("channels");
  await controller.selectFeed({ kind: "channel", channelId: chGeneral });

  // Reading a channel clears its count, by the same marker a direct message uses.
  assert.equal(controller.getState().channels.find((c) => c.channelId === chGeneral)!.unreadCount, 7);
  await controller.markActiveRead();
  assert.deepEqual(transport.commandLog.at(-1)!.command, { kind: "conversation_mark_read", conversation_id: chGeneral, through_signal_id: "sig-1" });
  assert.equal(controller.getState().channels.find((c) => c.channelId === chGeneral)!.unreadCount, 0);

  assert.equal(await controller.postSignal({ body: "  hello channel  " }), true);
  assert.deepEqual(lastCommand(), { ...base, body: "hello channel", mentions: [], conversation_id: chGeneral });
  const postedRow = controller.getState().signals.at(-1)!;
  assert.equal(postedRow.body, "hello channel");
  assert.equal(postedRow.author.displayName, "Alice", "the author's name comes from the loaded members, not the reply");

  assert.equal(await controller.postSignal({ body: "a reply", parentSignalId: "sig-1" }), true);
  assert.deepEqual(lastCommand(), { ...base, body: "a reply", mentions: [], thread_root_id: "sig-1" }, "a channel thread reply names its root and no conversation");
  assert.equal(controller.getState().signals.find((sig) => sig.id === "sig-1")!.replyCount, 1, "the root counts the reply just posted");

  // Mentions: who the body names, read against the people and agents loaded, in the order written.
  const viewerId = "00000000-0000-4000-8000-000000000001";
  assert.equal(await controller.postSignal({ body: "@Builder and @alice, look. Not @nobody." }), true);
  assert.deepEqual(lastCommand(), {
    ...base, body: "@Builder and @alice, look. Not @nobody.",
    mentions: [{ kind: "agent", id: agentId }, { kind: "user", id: viewerId }],
    conversation_id: chGeneral,
  });
  // A reply in a channel thread carries its own tags and nothing more: the server adds the thread's agents.
  assert.equal(await controller.postSignal({ body: "@Builder see this", parentSignalId: "sig-1" }), true);
  assert.deepEqual(lastCommand(), { ...base, body: "@Builder see this", mentions: [{ kind: "agent", id: agentId }], thread_root_id: "sig-1" });

  // An accepted post whose reply cannot be read is still sent: it resolves true and reads history.
  const readsBefore = transport.readLog.length;
  assert.equal(await controller.postSignal({ body: "accepted, no row" }), true);
  const followUp = transport.readLog.slice(readsBefore).find((r) => r.resource === "conversation_history")!;
  assert.ok(followUp.payload?.after_id, "an accepted post with no usable reply is followed by a read of newer messages");
  assert.equal(await controller.postSignal({ body: "   " }), false, "nothing is sent for a blank body");

  // An older page goes on top, asked for with the server's own cursor.
  await controller.selectFeed({ kind: "channel", channelId: chGeneral });
  await controller.selectFeed({ kind: "channel", channelId: chGeneral }, controller.getState().signalsNextCursor);
  assert.deepEqual(transport.readLog.at(-1)!.payload, {
    conversation_id: chGeneral, limit: 50, include_mentions: true, before_created_at: "2026-11-30T10:01:00Z", before_id: "sig-1",
  });
  assert.deepEqual(controller.getState().signals.map((sig) => sig.id), ["sig-0", "sig-1"]);
  assert.equal(controller.getState().signalsNextCursor, null);

  await controller.selectFeed({ kind: "conversation", conversationId: dmConv });
  assert.equal(await controller.postSignal({ body: "hello dm" }), true);
  assert.deepEqual(lastCommand(), { ...base, body: "hello dm", conversation_id: dmConv }, "a direct message carries no mention list");
  assert.equal(await controller.postSignal({ body: "@Builder in a direct message" }), true);
  assert.deepEqual(lastCommand(), { ...base, body: "@Builder in a direct message", conversation_id: dmConv }, "a tag in a direct message is words: no list is sent");
  assert.equal(await controller.postSignal({ body: "dm reply", parentSignalId: "sig-1" }), true);
  assert.deepEqual(lastCommand(), { ...base, body: "dm reply", conversation_id: dmConv, thread_root_id: "sig-1" });

  // Someone else's message lands between the last timed read and this person's own post. The
  // server's order is theirs first. A cursor taken from the local list would step over theirs
  // for good, and a read marker would then mark it read unseen.
  {
    const historyRow = (id: string, at: string, from: string, body: string) => ({
      id, workspace_id: wsId, from, from_kind: "user", kind: "note", body, created_at: at, thread_root_id: null, attachments: [], recipients: [], mentions: [],
    });
    const theirs = historyRow("between-1", "2026-11-30T11:00:00.100000+00:00", "00000000-0000-4000-8000-0000000000a1", "theirs, a moment earlier");
    const mine = historyRow("between-2", "2026-11-30T11:00:00.200000+00:00", "00000000-0000-4000-8000-000000000001", "mine");
    const reader = transport.readResponder;
    const commander = transport.commandResponder;
    await controller.selectFeed({ kind: "conversation", conversationId: dmConv });
    // What the server holds after the post, read back by position as the real read does.
    const stored = [theirs, mine];
    transport.readResponder = async (req, pinned) => {
      if (req.resource !== "conversation_history" || !req.payload?.after_id) return reader(req, pinned);
      const rows = stored.slice(stored.findIndex((row) => row.id === req.payload!.after_id) + 1);
      const newest = rows.at(-1);
      return { conversation: {}, messages: rows, has_more: false, next_before: null, next_after: newest ? { created_at: newest.created_at, id: newest.id } : null };
    };
    transport.commandResponder = async (req, pinned) =>
      req.command.kind === "post_signal" ? { status: "accepted", ok: true, event_ids: [], events: [], signal: { ...mine, to: null, to_agent: null, in_reply_to: null, chain_hop: 0, about: null, channel_id: null } } : commander(req, pinned);
    const markersBefore = transport.commandLog.filter((c) => c.command.kind === "conversation_mark_read").length;
    assert.equal(await controller.postSignal({ body: "mine" }), true);
    await controller.refreshActiveFeed();
    assert.deepEqual(
      controller.getState().signals.slice(-2).map((sig) => sig.id),
      ["between-1", "between-2"],
      "a message that landed just before this person's own is shown, and before it",
    );
    // Reading the server is not the person reading: a post and a timed read send no read marker.
    // Only the app sends one, when the timeline says the reader is at the newest message.
    assert.equal(transport.commandLog.filter((c) => c.command.kind === "conversation_mark_read").length, markersBefore);

    // The read after a post fails: the accepted message is shown anyway, and when a read does
    // land, the one that came just before it goes above it.
    const theirsLater = historyRow("between-3", "2026-11-30T11:01:00.100000+00:00", "00000000-0000-4000-8000-0000000000a1", "theirs again");
    const mineLater = historyRow("between-4", "2026-11-30T11:01:00.200000+00:00", "00000000-0000-4000-8000-000000000001", "mine again");
    // The server's copy of the message carries the mention it stored; the accepted reply's copy does not.
    stored.push(theirsLater, { ...mineLater, mentions: [{ position: 0, kind: "agent", id: agentId, source: "author" }] });
    const answering = transport.readResponder;
    transport.readResponder = async () => {
      throw new Error("offline for a moment");
    };
    transport.commandResponder = async (req, pinned) =>
      req.command.kind === "post_signal" ? { status: "accepted", ok: true, event_ids: [], events: [], signal: { ...mineLater, to: null, to_agent: null, in_reply_to: null, chain_hop: 0, about: null, channel_id: null } } : commander(req, pinned);
    assert.equal(await controller.postSignal({ body: "mine again" }), true, "accepted is accepted, whatever the read after it does");
    assert.equal(controller.getState().signals.at(-1)!.id, "between-4");
    assert.equal(controller.getState().error, null);
    transport.readResponder = answering;
    await controller.refreshActiveFeed();
    assert.deepEqual(controller.getState().signals.slice(-4).map((sig) => sig.id), ["between-1", "between-2", "between-3", "between-4"]);
    assert.deepEqual(
      controller.getState().signals.at(-1)!.mentions,
      [{ kind: "agent", id: agentId, source: "author" }],
      "the server's copy replaces the one shown from the accepted reply, so its stored mentions are drawn",
    );

    // The read marker follows the server's pages, so it never runs ahead of what was read.
    await controller.markActiveRead();
    assert.equal(lastCommand().through_signal_id, "between-4");

    transport.readResponder = reader;
    transport.commandResponder = commander;
    await controller.selectFeed({ kind: "conversation", conversationId: dmConv });
  }

  // Read markers: one command for the open place, sent once for each position, and the count clears.
  const marksSent = () => transport.commandLog.filter((c) => c.command.kind === "conversation_mark_read").length;
  const dmUnread = () => controller.getState().conversations.find((c) => c.conversationId === dmConv)!.unreadCount;
  await controller.refreshConversations();
  const marksAtStart = marksSent();
  assert.equal(dmUnread(), 3, "the lists were read again, so the count is the server's");
  await controller.markActiveRead();
  assert.deepEqual(lastCommand(), { kind: "conversation_mark_read", conversation_id: dmConv, through_signal_id: "sig-1" });
  assert.equal(dmUnread(), 0);
  await controller.markActiveRead();
  assert.equal(marksSent(), marksAtStart + 1, "the same position is reported once");

  // A marker that does not land says nothing and is sent again the next time the person looks.
  const commander = transport.commandResponder;
  transport.commandResponder = async (req, pinned) => {
    if (req.command.kind === "conversation_mark_read") throw new Error("offline for a moment");
    return commander(req, pinned);
  };
  assert.equal(await controller.postSignal({ body: "one more" }), true);
  await controller.markActiveRead();
  await controller.markActiveRead();
  assert.equal(marksSent(), marksAtStart + 3, "a marker that failed is tried again");
  assert.equal(controller.getState().error, null);
  transport.commandResponder = commander;

  // A timed re-read that fails for a moment says nothing either; the next tick tries again.
  const reader = transport.readResponder;
  transport.readResponder = async () => {
    throw new Error("offline for a moment");
  };
  await controller.refreshActiveFeed();
  await controller.refreshConversations();
  assert.equal(controller.getState().error, null);
  assert.equal(controller.getState().authRecoveryRequired, false);
  transport.readResponder = reader;

  await controller.inviteMember("sam@example.test");
  assert.deepEqual(lastCommand(), { kind: "invite_member", email: "sam@example.test", ttl_ms: 604_800_000 });
  controller.setSection("todos");

  // 6c. Every household tool call this run made carries arguments the server's own validator
  //     takes, and the same arguments without the seat are refused (the server answers 403).
  const householdCalls = [
    ...transport.readLog.filter((r) => r.resource === "household").map((r) => r.payload as { tool: string; arguments: Record<string, unknown> }),
    ...transport.commandLog.filter((c) => c.command.kind === "household_tool").map((c) => c.command as unknown as { tool: string; arguments: Record<string, unknown> }),
  ];
  assert.ok(householdCalls.some((call) => call.tool === "todo_list") && householdCalls.some((call) => call.tool === "todo_start"));
  for (const call of householdCalls) {
    assert.equal(call.arguments.seat, HOUSEHOLD_LOCAL_SEAT, `${call.tool} carries the fixed seat`);
    assert.doesNotThrow(() => validateHouseholdToolArguments(call.tool, call.arguments), `${call.tool} arguments`);
    const { seat: _seat, ...withoutSeat } = call.arguments;
    assert.throws(() => validateHouseholdToolArguments(call.tool, withoutSeat), `${call.tool} without the seat`);
  }

  // 6d. A list that fails to load is named, not shown as empty; trying again loads only what failed.
  {
    const reader = transport.readResponder;
    transport.readResponder = async (req, pinned) => {
      if (req.resource === "files" || req.resource === "roster" || req.resource === "members") throw new Error("that read failed");
      return reader(req, pinned);
    };
    await controller.selectWorkspace(wsId);
    assert.deepEqual([...controller.getState().failedReads].sort(), ["files", "members", "roster"]);
    assert.deepEqual(controller.getState().files, []);
    assert.equal(controller.getState().error, null, "the workspace itself loaded");
    assert.ok(controller.getState().channels.length > 0);
    assert.ok(controller.getState().todos.length > 0, "a list that did load is there");

    // Trying again while they still fail changes nothing and says nothing.
    await controller.retryFailedReads();
    assert.deepEqual([...controller.getState().failedReads].sort(), ["files", "members", "roster"]);
    assert.equal(controller.getState().error, null);

    // Trying again once they answer loads them, and leaves the open place and its thread alone.
    await controller.selectFeed({ kind: "conversation", conversationId: dmConv });
    controller.setActiveThreadRoot("sig-1");
    const before = controller.getState();
    transport.readResponder = async (req, pinned) => {
      if (req.resource === "roster") throw new Error("that read failed");
      return reader(req, pinned);
    };
    const readsBeforeRetry = transport.readLog.length;
    await controller.retryFailedReads();
    const after = controller.getState();
    assert.deepEqual(after.failedReads, ["roster"], "a list that loads is no longer failed; one that still fails stays");
    assert.deepEqual(after.files.map((file) => file.fileId), ["f-safe", "f-xss"]);
    assert.equal(after.members.length, 1);
    assert.deepEqual(after.activeFeed, before.activeFeed, "the open place is not reset");
    assert.equal(after.activeThreadRootId, "sig-1", "the open thread is not closed");
    assert.equal(after.signals, before.signals, "the messages on screen are not reloaded");
    assert.deepEqual(
      transport.readLog.slice(readsBeforeRetry).map((r) => r.resource).sort(),
      ["files", "members", "roster"],
      "only the lists that failed are read again",
    );
    transport.readResponder = reader;
    await controller.retryFailedReads();
    assert.deepEqual(controller.getState().failedReads, []);
    assert.ok(controller.getState().roster.length > 0);

    // The Files refresh button is another way in: a list it loads is no longer failed.
    transport.readResponder = async (req, pinned) => {
      if (req.resource === "files") throw new Error("that read failed");
      return reader(req, pinned);
    };
    await controller.selectWorkspace(wsId);
    assert.deepEqual(controller.getState().failedReads, ["files"]);
    transport.readResponder = reader;
    await controller.refreshFiles();
    assert.deepEqual(controller.getState().failedReads, []);

    // An expired session is not a list failing: it is shown as an expired session.
    class CloudAuthExpiredError extends Error {
      override name = "CloudAuthExpiredError";
    }
    transport.readResponder = async (req, pinned) => {
      if (req.resource === "files") throw new CloudAuthExpiredError("session expired");
      return reader(req, pinned);
    };
    await controller.selectWorkspace(wsId);
    assert.equal(controller.getState().authRecoveryRequired, true);
    assert.deepEqual(controller.getState().failedReads, []);
    transport.readResponder = reader;
    await controller.loadAccountOverview();
    assert.equal(controller.getState().authRecoveryRequired, false);
    await controller.selectWorkspace(wsId);
  }

  // 6e. A tag is never dropped in silence: a send that cannot name who it means is not sent.
  {
    const reader = transport.readResponder;
    const sentBefore = () => transport.commandLog.filter((c) => c.command.kind === "post_signal").length;
    const refusal = async (body: string) => {
      const before = sentBefore();
      const error = await controller.postSignal({ body }).then(() => null, (e: unknown) => e as Error);
      assert.equal(sentBefore(), before, `nothing is sent for: ${body}`);
      return error;
    };

    // Two entries share a name: an agent called Alice beside the person.
    transport.readResponder = async (req, pinned) =>
      req.resource === "roster"
        ? { agents: [{ principal_id: agentId, name: "Builder", owner_user_id: viewerId, transport: "local", status: "idle" }, { principal_id: "00000000-0000-4000-8000-0000000000b9", name: "alice", owner_user_id: viewerId, transport: "local", status: "idle" }] }
        : reader(req, pinned);
    await controller.selectWorkspace(wsId);
    const shared = await refusal("@Alice can you look?");
    assert.equal(shared?.name, "ChatSendRefusedError");
    // The sentence names the shared name as one of the two spells it.
    assert.match(shared!.message, /^More than one here is named @alice\. Pick one from the list\.$/i);
    assert.equal(await controller.postSignal({ body: "@Builder can you look?" }), true, "a name only one of them has still sends");

    // The agents did not load: a body that may name someone is held back, one that cannot is sent.
    transport.readResponder = async (req, pinned) => {
      if (req.resource === "roster") throw new Error("that read failed");
      return reader(req, pinned);
    };
    await controller.selectWorkspace(wsId);
    assert.deepEqual(controller.getState().failedReads, ["roster"]);
    const unloaded = await refusal("@Builder can you look?");
    assert.equal(unloaded?.name, "ChatSendRefusedError");
    assert.match(unloaded!.message, /did not load/);
    assert.equal(await controller.postSignal({ body: "no tag in this one" }), true);
    assert.deepEqual(transport.commandLog.at(-1)!.command.mentions, []);

    transport.readResponder = reader;
    await controller.selectWorkspace(wsId);
    assert.deepEqual(controller.getState().failedReads, []);
  }

  // 7. AuthRecoveryRequired preserved on auth_expired
  transport.onAuthExpiredHandler?.("jwt_expired");
  assert.equal(controller.getState().authRecoveryRequired, true);
  assert.equal(controller.getState().activeAccount?.email, "alice@example.test");
  // An expired session stops the timed work: no re-reads and no read markers until sign-in.
  controller.setSection("channels");
  const [readsAtExpiry, commandsAtExpiry] = [transport.readLog.length, transport.commandLog.length];
  await controller.refreshActiveFeed();
  await controller.refreshConversations();
  await controller.markActiveRead();
  assert.deepEqual([transport.readLog.length, transport.commandLog.length], [readsAtExpiry, commandsAtExpiry]);

  // 8. F-05 Account switch clears activeWorkspaceId, drops stale workspace state & blocks old Realtime signals!
  const { account: bobAccount } = await signInAccount(accounts, "user-b-code");
  assert.equal(accounts.getActiveAccount()?.loginId, bobAccount.loginId);
  assert.equal(controller.getState().activeWorkspaceId, null);
  assert.deepEqual(controller.getState().channels, []);
  assert.deepEqual(controller.getState().todos, []);
  assert.deepEqual(controller.getState().h0Credentials, []);
  assert.equal(controller.getState().authRecoveryRequired, false);

  controller.destroy();
  accounts.destroy();
});

test("Milestone A1 auth redirect persistence: OAuth attempt survives browser reload via attemptStorage and clears on single-use or signOutAll", async () => {
  const storage = createMemoryKeyValueStorage();
  const locks = createInProcessLockPort();
  const sessionStorage = createMemoryKeyValueStorage();
  const goTrue = createTestGoTrue();

  const tabBeforeRedirect = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue,
    storage,
    locks,
    attemptStorage: sessionStorage,
    registeredCallbackUrls: [CALLBACK_URL],
  });
  const { attempt } = tabBeforeRedirect.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: CALLBACK_URL,
  });
  tabBeforeRedirect.destroy();

  // Simulate brand-new browser JS heap after OAuth redirect back to /app?code=...&state=...
  const tabAfterRedirect = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue,
    storage,
    locks,
    attemptStorage: sessionStorage,
    registeredCallbackUrls: [CALLBACK_URL],
  });
  const done = await tabAfterRedirect.completeOAuthCallback({
    rawCallbackUrl: `${CALLBACK_URL}?code=user-a-reload&state=${attempt.state}`,
    replaceUrl: () => {},
  });
  assert.equal(done.account.email, "alice@example.test");

  // Replay of the exact same callback URL MUST fail closed (single-use consumed from attemptStorage too!).
  await assert.rejects(
    () =>
      tabAfterRedirect.completeOAuthCallback({
        rawCallbackUrl: `${CALLBACK_URL}?code=user-a-reload&state=${attempt.state}`,
        replaceUrl: () => {},
      }),
    /no_outstanding_attempt|No active OAuth sign-in attempt/,
  );

  // Start another attempt, then call signOutAll -> persisted attempt MUST be wiped!
  const { attempt: second } = tabAfterRedirect.beginOAuthSignIn({
    provider: "google",
    purpose: "add-account",
    callbackUrl: CALLBACK_URL,
  });
  await tabAfterRedirect.signOutAll();
  await assert.rejects(
    () =>
      tabAfterRedirect.completeOAuthCallback({
        rawCallbackUrl: `${CALLBACK_URL}?code=user-b-after-signout&state=${second.state}`,
        replaceUrl: () => {},
      }),
    /no_outstanding_attempt|No active OAuth sign-in attempt/,
  );
  tabAfterRedirect.destroy();
});
