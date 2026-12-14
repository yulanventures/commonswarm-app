import { HOUSEHOLD_LOCAL_SEAT, validateHouseholdToolArguments } from "../../src/protocol/household-tool-registry.ts";
import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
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
  ChatSendRefusedError,
  MENTION_UNAVAILABLE,
  OVERVIEW_LIVE_MAX_AGE_MS,
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  type WorkspaceControllerState,
  addRefusal,
  agentDoingTitle,
  agentLive,
  agentStatusIndicator,
  isOverviewFresh,
  removalRefusal,
  renameRefusal,
  workingAgentCount,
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
  commandResponder: (req: TransportCommandRequest, pinned: PinnedAccountContext) => Promise<Record<string, unknown>> = async () => ({ status: "accepted", ok: true, event_ids: [] });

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

test("create workspace handles refusal, retries the same request and opens #general", async (t) => {
  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue: createTestGoTrue(),
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [CALLBACK_URL],
  });
  await signInAccount(accounts, "user-a-code");
  const transport = new FakeWorkspaceTransport();
  const controller = new WorkspaceController({ accounts, connection: new ShellConnectionManager({ transport }) });
  t.after(() => {
    controller.destroy();
    accounts.destroy();
  });
  const general = "20000000-0000-4000-8000-000000000001";
  transport.readResponder = async ({ resource }) => {
    if (resource === "workspaces") return { workspaces: [] };
    if (resource === "conversations") return { conversations: [
      { conversation_id: "other", kind: "public_channel", slug: "other", joined: true },
      { conversation_id: general, kind: "general", slug: "general", joined: true },
    ] };
    return {};
  };
  await controller.loadAccountOverview();
  transport.commandResponder = async () => {
    throw Object.assign(new Error("Forbidden"), { status: 403, code: "forbidden" });
  };
  await assert.rejects(controller.createWorkspace("Team"), /Workspace creation is not enabled/);
  assert.equal(controller.getState().error, null, "a refusal leaves onboarding available");
  assert.equal(controller.pendingWorkspaceName, null);

  transport.commandResponder = async () => { throw new TypeError("Network error"); };
  await assert.rejects(controller.createWorkspace(" Team "), /may have been created/);
  assert.equal(controller.getState().activeWorkspaceId, null);
  assert.equal(controller.pendingWorkspaceName, "Team");
  await assert.rejects(controller.createWorkspace("Another"), /original workspace name/);
  const attempt = transport.commandLog[1]!;
  const workspaceId = String(attempt.command.workspace_id);
  assert.notEqual(workspaceId, transport.commandLog[0]!.command.workspace_id);
  assert.notEqual(attempt.commandId, transport.commandLog[0]!.commandId);
  assert.equal(attempt.scope, "account");
  assert.equal(attempt.workspaceId, "account");
  assert.deepEqual(attempt.command, { kind: "create_workspace", name: "Team", workspace_id: workspaceId });
  transport.commandResponder = async () => ({ status: "accepted", workspace_id: workspaceId });
  assert.equal(await controller.createWorkspace("Team"), workspaceId);
  assert.equal(transport.commandLog.length, 3);
  assert.deepEqual(transport.commandLog[2], attempt);
  assert.equal(controller.pendingWorkspaceName, null);
  const state = controller.getState();
  assert.equal(state.activeWorkspaceId, workspaceId);
  assert.equal(state.workspaces[0]?.name, "Team");
  assert.equal(state.listsLoaded, true);
  assert.equal(state.section, "channels");
  assert.deepEqual(state.activeFeed, { kind: "channel", channelId: general });
});

const senderId = "00000000-0000-4000-8000-000000000001";
const otherOwnerId = "00000000-0000-4000-8000-000000000002";
const builder = {
  principal_id: "40000000-0000-4000-8000-000000000001", name: "Builder", owner_user_id: otherOwnerId, transport: "local",
};
const newBuilder = { ...builder, principal_id: "40000000-0000-4000-8000-000000000002", owner_user_id: senderId };

async function openMentionChannel(t: TestContext, initial: typeof builder) {
  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue: createTestGoTrue(),
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [CALLBACK_URL],
  });
  await signInAccount(accounts, "user-a-code");
  const transport = new FakeWorkspaceTransport();
  const controller = new WorkspaceController({ accounts, connection: new ShellConnectionManager({ transport }) });
  t.after(() => {
    controller.destroy();
    accounts.destroy();
  });
  const workspaceId = "10000000-0000-4000-8000-000000000001";
  const channelId = "20000000-0000-4000-8000-000000000001";
  let agents = [initial];
  let admitted = [initial];
  transport.readResponder = async ({ resource }) => {
    if (resource === "workspaces") return { workspaces: [{ workspace_id: workspaceId, name: "HQ" }] };
    if (resource === "conversations") return { conversations: [
      { conversation_id: channelId, channel_id: channelId, kind: "public_channel", slug: "build", joined: true },
    ] };
    if (resource === "channels") return { channels: [{ channel_id: channelId, visibility: "open" }] };
    if (resource === "channel_members") return {
      members: admitted.map((agent) => ({ channel_id: channelId, kind: "agent", id: agent.principal_id })),
    };
    if (resource === "members") return { members: [
      { user_id: senderId, display_name: "Alice", role: "owner", revoked_at: null },
      { user_id: otherOwnerId, display_name: "Bob", role: "member", revoked_at: null },
    ] };
    if (resource === "roster") return { agents };
    return {};
  };
  await controller.loadAccountOverview();
  await controller.selectWorkspace(workspaceId);
  await controller.selectFeed({ kind: "channel", channelId });
  await controller.loadChannelAccess(channelId);

  return {
    controller,
    posts: () => transport.commandLog.filter(({ command }) => command.kind === "post_signal"),
    // Only the next reads see these changes. The draft still resolves against the loaded channel.
    refreshWith(roster: typeof agents, members = roster) {
      agents = roster;
      admitted = members;
    },
  };
}

async function assertMentionRefused(channel: Awaited<ReturnType<typeof openMentionChannel>>) {
  await assert.rejects(channel.controller.postSignal({ body: "@Builder check this" }), (error) => {
    assert.ok(error instanceof ChatSendRefusedError);
    assert.equal(error.message, MENTION_UNAVAILABLE);
    return true;
  });
  assert.deepEqual(channel.posts(), []);
}

test("a refresh that hands the named agent to the sender refuses the send", async (t) => {
  const channel = await openMentionChannel(t, builder);
  channel.refreshWith([{ ...builder, owner_user_id: senderId }]);
  await assertMentionRefused(channel);
});

test("a refresh that adds the sender's new agent under the same name refuses the send", async (t) => {
  const channel = await openMentionChannel(t, builder);
  // Keep both namesakes on the roster, but only the new one in the channel.
  channel.refreshWith([builder, newBuilder], [newBuilder]);
  await assertMentionRefused(channel);
});

test("a refresh cannot swap one of the sender's agents for another with the same name", async (t) => {
  const original = { ...builder, owner_user_id: senderId };
  const channel = await openMentionChannel(t, original);
  channel.refreshWith([original, newBuilder], [newBuilder]);
  await assertMentionRefused(channel);
});

test("a refresh that transfers the agent away from the sender keeps the text and drops the recipient", async (t) => {
  const channel = await openMentionChannel(t, { ...builder, owner_user_id: senderId });
  channel.refreshWith([builder]);
  const body = "@Builder check this";
  assert.equal(await channel.controller.postSignal({ body }), true);
  const posts = channel.posts();
  assert.equal(posts.length, 1);
  assert.equal(posts[0]!.command.body, body);
  assert.deepEqual(posts[0]!.command.mentions, []);
});

test("a name shared with someone else's agent is unavailable without offering both as recipients", async (t) => {
  const channel = await openMentionChannel(t, builder);
  channel.refreshWith([builder, newBuilder]);
  await assertMentionRefused(channel);
});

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
  const orgId = "70000000-0000-4000-8000-000000000001";
  const agentId = "40000000-0000-4000-8000-000000000001";
  const removedAgentId = "40000000-0000-4000-8000-0000000000dd";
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
      // The view's own columns: no role, and the organization the workspace belongs to.
      return { workspaces: [{ workspace_id: wsId, name: "HQ", archived_at: null, org_id: orgId, org_display_name: "HQ" }] };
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
      // The roster view's own columns, for a live agent and for one that was removed.
      return { agents: [
        { principal_id: agentId, workspace_id: wsId, name: "Builder", owner_user_id: "00000000-0000-4000-8000-000000000001", transport: "local", turn_only: false, model: "claude", revoked_at: null },
        { principal_id: removedAgentId, workspace_id: wsId, name: "Old Hand", owner_user_id: "00000000-0000-4000-8000-000000000001", transport: "local", turn_only: false, model: null, revoked_at: "2026-11-01T09:00:00Z" },
      ] };
    }
    if (req.resource === "home_overview") {
      // The home overview: every workspace the person is in, this one among them.
      return {
        viewer_user_id: "00000000-0000-4000-8000-000000000001",
        generated_at: "2026-11-30T10:00:00Z",
        workspaces: [{
          workspace_id: wsId, name: "Acme", role: "owner", last_seen_at: null, new_messages: 0, content: null,
          people: [{ user_id: "00000000-0000-4000-8000-000000000001", display_name: "Alice", role: "owner", is_viewer: true, agents: [
            { principal_id: agentId, name: "Builder", queue: null, status: { work: "working", facts: { transport: "local", turn_only: false, connection: "live", last_activity_at: "2026-11-30T09:59:00Z", messages_waiting_since: null, messages_waiting_count: 0, doing: { todo_id: "50000000-0000-4000-8000-000000000001", title: "Ship A1", since: "2026-11-30T09:40:00Z" }, working_on: null } } },
          ] }],
          needs_you: { asks: [], assigned: [], waiting: [] },
        }],
      };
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
    return { status: "accepted", ok: true, event_ids: [] };
  };

  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });

  // 1. Account overview: the workspaces this account is in. Invitations are read by the review, not here.
  await controller.loadAccountOverview();
  assert.equal(controller.getState().workspaces.length, 1);
  assert.equal(transport.readLog.some((r) => r.resource === "human_invitations"), false);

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
  assert.deepEqual(historyRead.payload, { conversation_id: chGeneral, limit: 50, include_mentions: true, include_reactions: true });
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
  const viewerName = controller.getState().members.find((member) => member.userId === viewerId)!.displayName;
  const taggedBody = `@Builder and @${viewerName.toLowerCase()}, look.`;
  await assert.rejects(controller.postSignal({ body: `${taggedBody} @nobody` }), /no longer available/);
  assert.equal(await controller.postSignal({ body: taggedBody }), true);
  assert.deepEqual(lastCommand(), {
    ...base, body: taggedBody,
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
    conversation_id: chGeneral, limit: 50, include_mentions: true, include_reactions: true, before_created_at: "2026-11-30T10:01:00Z", before_id: "sig-1",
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
        ? { agents: [{ principal_id: agentId, name: "Builder", owner_user_id: viewerId, transport: "local" }, { principal_id: "00000000-0000-4000-8000-0000000000b9", name: "alice", owner_user_id: viewerId, transport: "local" }] }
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

    // An explicit name that has not loaded must never silently address the lead.
    const newcomer = "00000000-0000-4000-8000-0000000000c7";
    transport.readResponder = async (req, pinned) =>
      req.resource === "members"
        ? { members: [{ user_id: viewerId, display_name: viewerName, role: "owner", revoked_at: null }, { user_id: newcomer, display_name: "Newcomer", role: "member", revoked_at: null }] }
        : reader(req, pinned);
    assert.equal((await refusal("@Newcomer welcome"))?.name, "ChatSendRefusedError");
    const feedBefore = controller.getState().activeFeed;
    await controller.refreshPeople();
    assert.deepEqual(controller.getState().activeFeed, feedBefore, "the open place is left alone");
    assert.equal(await controller.postSignal({ body: "@Newcomer welcome" }), true);
    assert.deepEqual(transport.commandLog.at(-1)!.command.mentions, [{ kind: "user", id: newcomer }]);
    // A read that fails leaves the people as they were, and says nothing.
    transport.readResponder = async (req, pinned) => {
      if (req.resource === "members" || req.resource === "roster") throw new Error("offline for a moment");
      return reader(req, pinned);
    };
    await controller.refreshPeople();
    assert.equal(controller.getState().error, null);
    assert.equal(controller.getState().members.length, 2);
    transport.readResponder = reader;
    await controller.selectWorkspace(wsId);
  }

  // 6f. After joining a workspace elsewhere in the app: its list is read again and nothing else
  // moves; then the person can be taken to it.
  {
    const reader = transport.readResponder;
    const joinedWs = "10000000-0000-4000-8000-0000000000ff";
    await controller.selectFeed({ kind: "conversation", conversationId: dmConv });
    controller.setActiveThreadRoot("sig-1");
    controller.setSection("invitations");
    const before = controller.getState();
    transport.readResponder = async (req, pinned) =>
      req.resource === "workspaces"
        ? { workspaces: [{ workspace_id: wsId, name: "Acme", role: "owner" }, { workspace_id: joinedWs, name: "Pinecrest", role: "member" }] }
        : reader(req, pinned);
    const readsBefore = transport.readLog.length;
    await controller.refreshWorkspaces();
    const after = controller.getState();
    assert.deepEqual(after.workspaces.map((w) => w.workspaceId), [wsId, joinedWs]);
    assert.deepEqual(transport.readLog.slice(readsBefore).map((r) => r.resource), ["workspaces"], "one read, of the workspaces");
    assert.equal(after.activeWorkspaceId, before.activeWorkspaceId);
    assert.deepEqual(after.activeFeed, before.activeFeed, "the open place is not reset");
    assert.equal(after.activeThreadRootId, "sig-1");
    assert.equal(after.signals, before.signals);
    assert.equal(after.section, "invitations", "the page that reported the join stays");
    assert.equal(after.loading, before.loading);

    // A read that fails says nothing and leaves the list as it was.
    transport.readResponder = async (req, pinned) => {
      if (req.resource === "workspaces") throw new Error("offline for a moment");
      return reader(req, pinned);
    };
    await controller.refreshWorkspaces();
    assert.equal(controller.getState().error, null);
    assert.equal(controller.getState().workspaces.length, 2);

    // Open: the workspace's channels, not its Invitations page.
    transport.readResponder = reader;
    await controller.openWorkspace(joinedWs);
    assert.equal(controller.getState().activeWorkspaceId, joinedWs);
    assert.equal(controller.getState().section, "channels");
    await controller.selectWorkspace(wsId);
  }

  // 6g. The server refuses the to-do list and says why. That is not an empty list, and not an outage.
  {
    const reader = transport.readResponder;
    const todosAnswer = (answer: Record<string, unknown> | Error) => {
      transport.readResponder = async (req, pinned) => {
        if (req.resource === "household" && req.payload?.tool === "todo_list") {
          if (answer instanceof Error) throw answer;
          return answer;
        }
        return reader(req, pinned);
      };
    };
    // The shape the household surface answers with: HTTP 200, a status and a reason.
    todosAnswer({ status: "refused", reason: "content_consent_required" });
    await controller.selectWorkspace(wsId);
    let st = controller.getState();
    assert.deepEqual(st.todos, []);
    assert.deepEqual(st.failedReads, ["todos"], "a refused list is not shown as none");
    assert.equal(st.todosRefusal, "content_consent_required");
    assert.equal(st.error, null);

    // The reason changes while the person waits: the page follows it, quietly.
    todosAnswer({ status: "refused", reason: "owner_confirmation_required" });
    await controller.retryFailedReads();
    assert.equal(controller.getState().todosRefusal, "owner_confirmation_required");
    assert.deepEqual(controller.getState().failedReads, ["todos"]);

    // Access is given: the next retry loads the list and the refusal is gone.
    transport.readResponder = reader;
    await controller.retryFailedReads();
    st = controller.getState();
    assert.equal(st.todosRefusal, null);
    assert.deepEqual(st.failedReads, []);
    assert.ok(st.todos.length > 0);

    // An outage is still an outage, with no reason attached.
    todosAnswer(new Error("that read failed"));
    await controller.selectWorkspace(wsId);
    assert.deepEqual(controller.getState().failedReads, ["todos"]);
    assert.equal(controller.getState().todosRefusal, null);
    transport.readResponder = reader;
    await controller.selectWorkspace(wsId);
    assert.deepEqual(controller.getState().failedReads, []);
  }

  // 6h. Agents: the roster says who is here, the overview says what each is doing, and a rename
  // is the server's to judge.
  {
    const reader = transport.readResponder;
    let st = controller.getState();
    // The roster carries no state of its own, and a removed agent is not on it.
    assert.deepEqual(st.roster, [{ principalId: agentId, name: "Builder", ownerUserId: viewerId, transport: "local", turnOnly: false, model: "claude" }]);
    assert.equal(agentLive(st.overview, agentId)?.work, "working");
    assert.equal(agentDoingTitle(agentLive(st.overview, agentId)), "Ship A1");
    assert.equal(workingAgentCount(st.roster, st.overview), 1);
    assert.ok(transport.readLog.some((r) => r.resource === "home_overview" && r.workspaceId === undefined), "the overview is one read for the account, not per workspace");

    const overviewAnswer = (answer: Record<string, unknown> | Error | null) => {
      transport.readResponder = async (req, pinned) => {
        if (req.resource !== "home_overview") return reader(req, pinned);
        if (answer instanceof Error) throw answer;
        return answer as Record<string, unknown>;
      };
    };

    // The live read fails: the agents are still listed, and what they are doing is not known.
    overviewAnswer(new Error("that read failed"));
    await controller.selectWorkspace(wsId);
    st = controller.getState();
    assert.deepEqual(st.failedReads, ["overview"]);
    assert.equal(st.overview, null);
    assert.equal(st.roster.length, 1, "who is here did load");
    assert.equal(st.error, null);

    // An answer that does not hold this workspace is a failed read, not a workspace with no agents.
    const elsewhere = await reader({ resource: "home_overview" } as TransportReadRequest, null as unknown as PinnedAccountContext);
    overviewAnswer({ ...elsewhere, workspaces: [] });
    await controller.retryFailedReads();
    assert.deepEqual(controller.getState().failedReads, ["overview"]);
    assert.equal(controller.getState().overview, null);
    // So is the null the function answers to a caller it does not take for a signed-in person.
    overviewAnswer(null);
    await controller.retryFailedReads();
    assert.deepEqual(controller.getState().failedReads, ["overview"]);

    // It heals at the next read.
    transport.readResponder = reader;
    await controller.retryFailedReads();
    assert.deepEqual(controller.getState().failedReads, []);
    assert.equal(agentLive(controller.getState().overview, agentId)?.work, "working");

    // The timed read follows the server: the agent stops working.
    const idle = structuredClone(elsewhere) as { workspaces: Array<{ people: Array<{ agents: Array<{ status: { work: string } }> }> }> };
    idle.workspaces[0]!.people[0]!.agents[0]!.status.work = "idle";
    overviewAnswer(idle as unknown as Record<string, unknown>);
    // The people refresh, which runs on every page for mentions, does not ask for the overview:
    // the server works it out for every workspace the person is in.
    let readsBefore = transport.readLog.length;
    await controller.refreshPeople();
    assert.deepEqual(transport.readLog.slice(readsBefore).map((r) => r.resource).sort(), ["members", "roster"]);
    assert.equal(agentLive(controller.getState().overview, agentId)?.work, "working", "so the overview is as it was");
    // The overview's own read asks for it, and nothing else.
    readsBefore = transport.readLog.length;
    await controller.refreshOverview();
    assert.deepEqual(transport.readLog.slice(readsBefore).map((r) => r.resource), ["home_overview"]);
    assert.equal(agentLive(controller.getState().overview, agentId)?.work, "idle");
    assert.equal(workingAgentCount(controller.getState().roster, controller.getState().overview), 0);
    // A timed read that fails invalidates the matching overview and records the failure so stale
    // Working indicators and cached Doing titles cannot persist across outages or revoked access.
    transport.readResponder = reader;
    await controller.refreshOverview();
    assert.equal(agentLive(controller.getState().overview, agentId)?.work, "working");
    assert.equal(agentDoingTitle(agentLive(controller.getState().overview, agentId)), "Ship A1");
    overviewAnswer(new Error("offline for a moment"));
    await controller.refreshOverview();
    assert.equal(controller.getState().overview, null);
    assert.deepEqual(controller.getState().failedReads, ["overview"]);
    assert.equal(workingAgentCount(controller.getState().roster, controller.getState().overview), 0);
    assert.equal(controller.getState().error, null);

    // It failed when the workspace loaded. Off its page the timer's retry leaves it alone; on
    // its page the overview's own read heals it.
    await controller.selectWorkspace(wsId);
    assert.deepEqual(controller.getState().failedReads, ["overview"]);
    transport.readResponder = reader;
    readsBefore = transport.readLog.length;
    await controller.retryFailedReads({ except: ["overview"] });
    assert.deepEqual(transport.readLog.slice(readsBefore), [], "nothing is asked for");
    assert.deepEqual(controller.getState().failedReads, ["overview"]);
    await controller.refreshOverview();
    assert.deepEqual(controller.getState().failedReads, []);
    assert.equal(agentLive(controller.getState().overview, agentId)?.work, "working");

    // Rename: one command with the three keys the edge takes, the name trimmed.
    const commands = transport.commandResponder;
    await controller.renameAgent(agentId, "  Foreman  ");
    assert.deepEqual(transport.commandLog.at(-1)!.command, { kind: "rename_agent", principal_id: agentId, name: "Foreman" });
    assert.equal(controller.getState().roster[0]!.name, "Foreman");
    // A refusal is thrown as the transport threw it, and the name on the row does not change.
    const refused = Object.assign(new Error("rejected"), { name: "CloudTransportError", status: 409, code: "principal_name_taken", detail: "Another agent in this workspace already uses that name, ignoring case. Choose another." });
    transport.commandResponder = async () => {
      throw refused;
    };
    await assert.rejects(controller.renameAgent(agentId, "Old Hand"), (error: unknown) => error === refused);
    assert.equal(controller.getState().roster[0]!.name, "Foreman");
    assert.deepEqual(renameRefusal(refused), { decided: true, message: refused.detail });
    transport.commandResponder = commands;
    // Nothing so far has removed an agent: a rename never does.
    assert.equal(transport.commandLog.some((c) => /revoke_agent_principal|remove_agent_from_workspace/.test(String(c.command.kind))), false);
  }

  // 6i. "The lists have been read for the open workspace" is a fact of its own. A page asks it
  // before it says a list is empty, so it must be false until that workspace's load answers,
  // true after, and untouched by the reads that run on a timer.
  {
    const reader = transport.readResponder;
    const otherWs = "10000000-0000-4000-8000-0000000000ee";
    assert.equal(controller.getState().listsLoaded, true, "the open workspace has loaded");

    // Open another workspace, with its first read held back.
    let release: () => void = () => {};
    const held = new Promise<void>((done) => { release = done; });
    transport.readResponder = async (req, pinned) => {
      if (req.resource === "conversations") await held;
      return reader(req, pinned);
    };
    const opening = controller.selectWorkspace(otherWs);
    let st = controller.getState();
    assert.equal(st.activeWorkspaceId, otherWs);
    assert.equal(st.listsLoaded, false, "from the moment the workspace changes");
    assert.deepEqual(st.roster, [], "its roster is empty because nobody has asked, not because it has no agents");
    release();
    await opening;
    assert.equal(controller.getState().listsLoaded, true, "once its load has answered");

    // A load that fails outright leaves it false, with the error said: the page shows nothing
    // and claims nothing.
    transport.readResponder = async (req, pinned) => {
      if (req.resource === "conversations") throw new Error("the workspace did not load");
      return reader(req, pinned);
    };
    await controller.selectWorkspace(wsId);
    st = controller.getState();
    assert.equal(st.listsLoaded, false);
    assert.equal(st.loading, false, "and the load is over");
    assert.match(String(st.error), /did not load/);

    // The next load that answers sets it, and the timed reads leave it alone.
    transport.readResponder = reader;
    await controller.selectWorkspace(wsId);
    assert.equal(controller.getState().listsLoaded, true);
    assert.equal(controller.getState().loading, false);
    for (const timed of [() => controller.refreshPeople(), () => controller.refreshOverview(), () => controller.refreshActiveFeed(), () => controller.refreshConversations(), () => controller.retryFailedReads(), () => controller.refreshWorkspaces()]) {
      const before = controller.getState();
      const running = timed();
      assert.equal(controller.getState().loading, before.loading, "a timed read does not start a load");
      await running;
      assert.equal(controller.getState().listsLoaded, true);
      assert.equal(controller.getState().loading, false);
    }
  }

  // 6j. Removing an agent: the server is asked what it would do, and the command sent is the
  // one for that answer.
  {
    const reader = transport.readResponder;
    const commands = transport.commandResponder;
    const scopeAnswer = (answer: Record<string, unknown> | Error) => {
      transport.readResponder = async (req, pinned) => {
        if (req.resource !== "agent_removal_scope") return reader(req, pinned);
        if (answer instanceof Error) throw answer;
        return answer;
      };
    };

    scopeAnswer({ scope: "workspace" });
    const asked = controller.beginAgentRemoval(agentId);
    assert.equal(asked.isCurrent(), true);
    assert.equal(await asked.readScope(), "workspace");
    assert.deepEqual(transport.readLog.at(-1), { resource: "agent_removal_scope", workspaceId: wsId, payload: { principalId: agentId } });
    scopeAnswer({ scope: "permanent" });
    assert.equal(await asked.readScope(), "permanent");
    // Null is the server's "may not". A read that fails, or answers something else, is thrown.
    scopeAnswer({ scope: null });
    assert.equal(await asked.readScope(), null);
    scopeAnswer(new Error("that read failed"));
    await assert.rejects(asked.readScope(), /that read failed/);
    scopeAnswer({ scope: "everywhere" });
    await assert.rejects(asked.readScope(), TypeError);
    scopeAnswer({});
    await assert.rejects(asked.readScope(), TypeError);
    transport.readResponder = reader;

    // Out of this workspace only: the command that can do nothing more.
    await asked.remove("workspace");
    const first = transport.commandLog.at(-1)!;
    assert.deepEqual(first, { commandId: first.commandId, workspaceId: wsId, command: { kind: "remove_agent_from_workspace", principal_id: agentId } });
    assert.deepEqual(controller.getState().roster, [], "it is off the roster at once");

    // Everywhere, for good: only when that was the scope. A new question has a new request id.
    await controller.refreshPeople();
    assert.equal(controller.getState().roster.length, 1);
    await controller.beginAgentRemoval(agentId).remove("permanent");
    const second = transport.commandLog.at(-1)!;
    assert.deepEqual(second.command, { kind: "revoke_agent_principal", principal_id: agentId });
    assert.notEqual(second.commandId, first.commandId);

    // A refusal is thrown as the transport threw it, and the roster is as it was.
    await controller.refreshPeople();
    const refused = Object.assign(new Error("refused"), { name: "CloudTransportError", status: 403, code: "forbidden" });
    transport.commandResponder = async () => {
      throw refused;
    };
    const third = controller.beginAgentRemoval(agentId);
    await assert.rejects(third.remove("workspace"), (error: unknown) => error === refused);
    assert.equal(controller.getState().roster.length, 1);
    assert.deepEqual(removalRefusal(refused), { decided: true, message: "The server refused to remove this agent. Nothing changed." });
    // The same question pressed again is the same request: one id for its whole life.
    transport.commandResponder = commands;
    await third.remove("workspace");
    const [refusedSend, pressedAgain] = transport.commandLog.slice(-2);
    assert.equal(refusedSend!.commandId, pressedAgain!.commandId);
    assert.notEqual(pressedAgain!.commandId, second.commandId);
    await controller.refreshPeople();

    // After a removal whose answer nobody could read: only the roster showing this agent's row
    // marked removed means it happened.
    const rosterAnswer = (answer: Record<string, unknown> | Error) => {
      transport.readResponder = async (req, pinned) => {
        if (req.resource !== "roster") return reader(req, pinned);
        if (answer instanceof Error) throw answer;
        return answer;
      };
    };
    const lost = controller.beginAgentRemoval(agentId);
    const row = { principal_id: agentId, workspace_id: wsId, name: "Builder", owner_user_id: viewerId, transport: "local", turn_only: false, model: null };
    rosterAnswer({ agents: [{ ...row, revoked_at: null }] });
    assert.equal(await lost.outcome(), "still_here");
    rosterAnswer({ agents: [{ ...row, revoked_at: "2026-11-30T10:00:00Z" }] });
    assert.equal(await lost.outcome(), "removed");
    rosterAnswer({ agents: [{ ...row, principal_id: agentId.toUpperCase(), revoked_at: "2026-11-30T10:00:00Z" }] });
    assert.equal(await lost.outcome(), "removed", "ids are compared without case");
    // No row for it: the read may have been cut short. Not proof of anything.
    rosterAnswer({ agents: [{ ...row, principal_id: removedAgentId, revoked_at: "2026-11-01T09:00:00Z" }] });
    assert.equal(await lost.outcome(), "unknown");
    rosterAnswer({ agents: [] });
    assert.equal(await lost.outcome(), "unknown");
    rosterAnswer(new Error("that read failed"));
    await assert.rejects(lost.outcome(), /that read failed/);
    rosterAnswer({ agents: null });
    await assert.rejects(lost.outcome(), /did not answer with a list/);
    assert.deepEqual(transport.readLog.at(-1), { resource: "roster", workspaceId: wsId, payload: { principalId: agentId } }, "the roster is asked for this one agent");
    transport.readResponder = reader;

    // The question belongs to the view it was opened in. The person opens another workspace and
    // comes back before answering: the same account, the same workspace id, and still nothing
    // is asked and nothing is sent.
    const elsewhere = "10000000-0000-4000-8000-0000000000ee";
    const left = controller.beginAgentRemoval(agentId);
    await controller.selectWorkspace(elsewhere);
    assert.equal(left.isCurrent(), false);
    await controller.selectWorkspace(wsId);
    assert.equal(controller.getState().activeWorkspaceId, wsId);
    assert.equal(left.isCurrent(), false, "coming back does not revive it");
    const readsBefore = transport.readLog.length;
    const commandsBefore = transport.commandLog.length;
    await assert.rejects(left.readScope(), (error: Error) => error.name === "StaleContextError");
    await assert.rejects(left.outcome(), (error: Error) => error.name === "StaleContextError");
    await assert.rejects(left.remove("permanent"), (error: Error) => error.name === "StaleContextError");
    assert.equal(transport.readLog.length, readsBefore, "no scope read");
    assert.equal(transport.commandLog.length, commandsBefore, "no removal");
  }

  // 6k. Adding an agent the person already has: the directory, filtered for this workspace,
  // and one command per agent.
  {
    const reader = transport.readResponder;
    const sibling = "10000000-0000-4000-8000-0000000000aa";
    const place = (workspaceId: string, org: string, revokedAt: string | null = null) => ({ workspace_id: workspaceId, workspace_name: "W", org_id: org, org_name: "O", added_at: "2026-11-01T00:00:00Z", revoked_at: revokedAt, archived_at: null });
    const mine = (n: string, name: string, transport: string, workspaces: unknown[]) => ({ principal_id: `40000000-0000-4000-8000-0000000000${n}`, name, model: null, transport, created_at: "x", revoked_at: null, workspaces });
    const directory = [
      mine("01", "Builder", "local", [place(wsId, orgId)]),
      mine("b2", "zeta", "local", [place(sibling, orgId)]),
      mine("b3", "Alpha", "hosted_mcp", [place(sibling, orgId)]),
      mine("b4", "Elsewhere", "local", [place(sibling, "70000000-0000-4000-8000-0000000000ff")]),
    ];
    const directoryAnswer = (answer: Record<string, unknown> | Error) => {
      transport.readResponder = async (req, pinned) => {
        if (req.resource !== "account_agents") return reader(req, pinned);
        if (answer instanceof Error) throw answer;
        return answer;
      };
    };
    assert.equal(controller.getState().workspaces[0]!.orgId, orgId, "the workspace's organization comes with the workspace list");

    directoryAnswer({ agents: directory });
    const opened = controller.beginAgentAdd();
    assert.deepEqual((await opened.list()).map((agent) => agent.name), ["Alpha", "zeta"], "this organization's, not already here, in name order");
    assert.deepEqual(transport.readLog.at(-1), { resource: "account_agents" }, "the directory is the account's: no workspace on the read");

    // None of these is "none can be added".
    directoryAnswer(new Error("that read failed"));
    await assert.rejects(opened.list(), /that read failed/);
    directoryAnswer({ agents: null });
    await assert.rejects(opened.list(), /did not answer with a list/);
    directoryAnswer({});
    await assert.rejects(opened.list(), /did not answer with a list/);
    // An empty directory is an answer.
    directoryAnswer({ agents: [] });
    assert.deepEqual(await opened.list(), []);
    directoryAnswer({ agents: directory });

    // The workspace list came without an organization: nothing can be filtered, and that is a
    // failure to know, not "none". (The directory is not even read.)
    transport.readResponder = async (req, pinned) =>
      req.resource === "workspaces" ? { workspaces: [{ workspace_id: wsId, name: "HQ", archived_at: null }] } : req.resource === "account_agents" ? { agents: directory } : reader(req, pinned);
    await controller.refreshWorkspaces();
    assert.equal(controller.getState().workspaces[0]!.orgId, null);
    const directoryReads = () => transport.readLog.filter((r) => r.resource === "account_agents").length;
    const before = directoryReads();
    const unknownYet = controller.beginAgentAdd();
    await assert.rejects(unknownYet.list(), /organization is not known/);
    assert.equal(directoryReads(), before);
    directoryAnswer({ agents: directory });
    await controller.refreshWorkspaces();
    assert.equal(controller.getState().workspaces[0]!.orgId, orgId);
    // The same opening, tried again once the workspace list has it: it succeeds.
    assert.deepEqual((await unknownYet.list()).map((agent) => agent.name), ["Alpha", "zeta"]);

    const zeta = "40000000-0000-4000-8000-0000000000b2";
    const alpha = "40000000-0000-4000-8000-0000000000b3";

    // After an add whose answer nobody could read: only the directory showing the agent in this
    // workspace, live, means it happened.
    assert.equal(await opened.membership(agentId), "member", "Builder is here");
    // zeta is in a sibling workspace and has no entry for this one. That is absence, not an
    // answer: the view lists an agent's places only in workspaces the reader is a member of.
    assert.equal(await opened.membership(zeta), "unknown", "no entry for this workspace is not 'not here'");
    // "Not here" is said only when a row shows it: its place in this workspace marked removed.
    directoryAnswer({ agents: directory.map((row) => (row.principal_id === zeta ? { ...row, workspaces: [...row.workspaces, { ...place(wsId, orgId), revoked_at: "2026-11-30T00:00:00Z" }] } : row)) });
    assert.equal(await opened.membership(zeta), "not_member", "its place here is marked removed");
    // A place marked removed in another workspace says nothing about this one.
    directoryAnswer({ agents: directory.map((row) => (row.principal_id === alpha ? { ...row, workspaces: [{ ...place(sibling, orgId), revoked_at: "2026-11-30T00:00:00Z" }] } : row)) });
    assert.equal(await opened.membership(alpha), "unknown", "removed from a sibling workspace, no entry for this one");
    directoryAnswer({ agents: directory.map((row) => (row.principal_id === zeta ? { ...row, workspaces: [...row.workspaces, { ...place(wsId, orgId), revoked_at: "2026-11-30T00:00:00Z" }] } : row)) });
    assert.equal(await opened.membership(zeta.toUpperCase()), "not_member", "ids are compared without case");
    directoryAnswer({ agents: directory });
    assert.equal(await opened.membership("40000000-0000-4000-8000-0000000000ff"), "unknown", "no row for it is not an answer either way");
    directoryAnswer({ agents: directory.map((row) => (row.principal_id === agentId ? { ...row, revoked_at: "2026-11-30T00:00:00Z" } : row)) });
    assert.equal(await opened.membership(agentId), "not_member", "removed for good is not here, whatever its place says");
    directoryAnswer({ agents: directory.filter((row) => row.principal_id !== zeta) });
    assert.equal(await opened.membership(zeta), "unknown", "gone from the offered list, and not shown as here: not proof of an add");
    directoryAnswer(new Error("that read failed"));
    await assert.rejects(opened.membership(zeta), /that read failed/);
    directoryAnswer({ agents: null });
    await assert.rejects(opened.membership(zeta), /did not answer with a list/);
    directoryAnswer({ agents: directory });

    // One command, with exactly the two keys; one request id per agent for this opening.
    await opened.add(zeta);
    const first = transport.commandLog.at(-1)!;
    assert.deepEqual(first, { commandId: first.commandId, workspaceId: wsId, command: { kind: "add_agent_to_workspace", principal_id: zeta } });
    await opened.add(zeta);
    assert.equal(transport.commandLog.at(-1)!.commandId, first.commandId, "the same agent again is the same request");
    await opened.add(alpha);
    assert.notEqual(transport.commandLog.at(-1)!.commandId, first.commandId, "another agent is another request");
    await controller.beginAgentAdd().add(zeta);
    assert.notEqual(transport.commandLog.at(-1)!.commandId, first.commandId, "a new opening is a new request");

    // A refusal is thrown as the transport threw it.
    const commands = transport.commandResponder;
    const refused = Object.assign(new Error("refused"), { name: "CloudTransportError", status: 403, code: "forbidden" });
    transport.commandResponder = async () => {
      throw refused;
    };
    await assert.rejects(opened.add(alpha), (error: unknown) => error === refused);
    assert.deepEqual(addRefusal(refused), { decided: true, message: "The server refused to add this agent. Nothing changed." });
    transport.commandResponder = commands;

    // Bound to the view it was opened in: leave the workspace and come back, and it reads and
    // sends nothing.
    await controller.selectWorkspace("10000000-0000-4000-8000-0000000000ee");
    await controller.selectWorkspace(wsId);
    assert.equal(opened.isCurrent(), false);
    const [reads, sent] = [transport.readLog.length, transport.commandLog.length];
    await assert.rejects(opened.list(), (error: Error) => error.name === "StaleContextError");
    await assert.rejects(opened.membership(zeta), (error: Error) => error.name === "StaleContextError");
    await assert.rejects(opened.add(zeta), (error: Error) => error.name === "StaleContextError");
    assert.deepEqual([transport.readLog.length, transport.commandLog.length], [reads, sent], "no directory read and no add");
    transport.readResponder = reader;
  }

  // 6l. Watching for an agent the person connects from its own app: nothing is sent, the
  // person's own agents are read fresh and by owner, and only a new live row is a join.
  {
    const reader = transport.readResponder;
    const me = controller.getState().activeAccount!.userId;
    const other = "00000000-0000-4000-8000-0000000000aa";
    const seat = (n: string, name: string, owner: string, transportKind: string, revokedAt: string | null = null) => ({ principal_id: `50000000-0000-4000-8000-0000000000${n}`, workspace_id: wsId, owner_user_id: owner, name, transport: transportKind, model: null, revoked_at: revokedAt });
    const rosterAnswer = (answer: unknown[] | Error | null) => {
      transport.readResponder = async (req, pinned) => {
        if (req.resource !== "roster" || !req.payload?.ownerUserId) return reader(req, pinned);
        if (answer instanceof Error) throw answer;
        return { agents: answer };
      };
    };
    const here = [seat("01", "Builder", me, "local"), seat("02", "Claude", me, "hosted_mcp"), seat("03", "Gone", me, "hosted_mcp", "2026-11-30T00:00:00Z")];

    const [sentBefore] = [transport.commandLog.length];
    const watch = controller.beginAgentConnect();
    assert.equal(watch.isCurrent(), true);
    // Before the agents that were here have been read, nothing can be called new.
    rosterAnswer(here);
    await assert.rejects(watch.joined(""), /has not read the agents/);
    // A failed first read is "not watching", never "none were here".
    rosterAnswer(new Error("that read failed"));
    await assert.rejects(watch.begin(), /that read failed/);
    rosterAnswer(here);
    await assert.rejects(watch.joined(""), /has not read the agents/, "every existing agent would otherwise be announced as joined");
    rosterAnswer(null);
    await assert.rejects(watch.begin(), /did not answer with a list/);

    rosterAnswer(here);
    await watch.begin();
    // The read is this watch's own: the roster, for this workspace, for this person only.
    assert.deepEqual(transport.readLog.at(-1), { resource: "roster", workspaceId: wsId, payload: { ownerUserId: me } });
    assert.equal(await watch.joined(""), null, "nothing new yet");

    // Not a join: a local agent, someone else's agent, a row marked removed, an agent already here.
    rosterAnswer([...here, seat("04", "Terminal", me, "local"), seat("05", "Theirs", other, "hosted_mcp"), seat("06", "Left", me, "hosted_mcp", "2026-11-30T00:00:00Z")]);
    assert.equal(await watch.joined(""), null);
    // A join: the person's own, connected through an app, live now and not live then.
    rosterAnswer([...here, seat("07", "Planner", me, "hosted_mcp")]);
    assert.equal((await watch.joined(""))?.name, "Planner");
    assert.equal((await watch.joined(" planner "))?.name, "Planner", "a typed name matches without case or outer spaces");
    assert.equal(await watch.joined("Scout"), null, "a typed name that is not the new agent's is not a match");
    // An agent that was removed when the watch began and is live again counts: it joined.
    rosterAnswer([seat("01", "Builder", me, "local"), seat("02", "Claude", me, "hosted_mcp"), seat("03", "Gone", me, "hosted_mcp")]);
    assert.equal((await watch.joined(""))?.name, "Gone");
    // A read that fails, or is not a list, is thrown: never "nobody joined".
    rosterAnswer(new Error("that read failed"));
    await assert.rejects(watch.joined(""), /that read failed/);
    rosterAnswer(null);
    await assert.rejects(watch.joined(""), /did not answer with a list/);
    assert.equal(transport.commandLog.length, sentBefore, "watching sends no command");

    // Beginning again reads again: what is here now is what a later join is measured against.
    rosterAnswer([...here, seat("07", "Planner", me, "hosted_mcp")]);
    await watch.begin();
    assert.equal(await watch.joined(""), null, "Planner was already here when this watch began again");

    // Bound to the view it was opened in: leave the workspace and come back, and it reads nothing.
    await controller.selectWorkspace("10000000-0000-4000-8000-0000000000ee");
    await controller.selectWorkspace(wsId);
    assert.equal(watch.isCurrent(), false);
    const reads = transport.readLog.length;
    await assert.rejects(watch.joined(""), (error: Error) => error.name === "StaleContextError");
    await assert.rejects(watch.begin(), (error: Error) => error.name === "StaleContextError");
    // A watch whose beginning failed is not watching, whatever the reason.
    await assert.rejects(watch.joined(""), /has not read the agents/);
    assert.equal(transport.readLog.length, reads, "no read once the view has changed");
    transport.readResponder = reader;
  }

  // 6m. Confirming one's own access to Lists & docs: one bound question, one request id per role,
  // a refusal is the server's reason, an answer nobody can read is not one, and the to-do list
  // read back is the proof.
  {
    const reader = transport.readResponder;
    const commands = transport.commandResponder;
    let commandAnswer: Record<string, unknown> | Error = { status: "committed", content_role: "editor", consent_receipt_id: "r", connection_confirmed: false, expires_at: null };
    transport.commandResponder = async (req, pinned) => {
      if ((req.command as { kind?: string }).kind !== "household_permissions") return commands(req, pinned);
      if (commandAnswer instanceof Error) throw commandAnswer;
      return commandAnswer;
    };
    let todoAnswer: Record<string, unknown> | Error = { status: "refused", reason: "content_consent_required" };
    transport.readResponder = async (req, pinned) => {
      if (req.resource !== "household") return reader(req, pinned);
      if (todoAnswer instanceof Error) throw todoAnswer;
      return todoAnswer;
    };

    const asked = controller.beginListsAccess();
    assert.equal(asked.isCurrent(), true);
    await asked.confirm("editor");
    const first = transport.commandLog.at(-1)!;
    assert.deepEqual(first, { commandId: first.commandId, workspaceId: wsId, command: { kind: "household_permissions", purpose: "shared", content_role: "editor" } });
    await asked.confirm("editor");
    assert.equal(transport.commandLog.at(-1)!.commandId, first.commandId, "the same role again is the same request");
    await asked.confirm("reader");
    assert.notEqual(transport.commandLog.at(-1)!.commandId, first.commandId, "another role is another request (the same id with another body is refused)");
    await controller.beginListsAccess().confirm("editor");
    assert.notEqual(transport.commandLog.at(-1)!.commandId, first.commandId, "a new opening is a new request");

    // The server refuses with HTTP 200 and a reason: thrown as that reason.
    commandAnswer = { status: "refused", reason: "owner_confirmation_required" };
    await assert.rejects(asked.confirm("editor"), (error: Error & { reason?: string }) => error.name === "HouseholdRefusedError" && error.reason === "owner_confirmation_required");
    // An answer that is neither: not read as either.
    commandAnswer = { status: "accepted" };
    await assert.rejects(asked.confirm("editor"), TypeError);
    commandAnswer = new TypeError("Failed to fetch");
    await assert.rejects(asked.confirm("editor"), /Failed to fetch/);

    // The read-back: a list is the proof; a refusal is "not yet"; a failed or malformed read throws.
    todoAnswer = { status: "refused", reason: "content_consent_required" };
    assert.equal(await asked.readBack(), "not_confirmed");
    todoAnswer = { todos: [], next_offset: null };
    assert.equal(await asked.readBack(), "confirmed", "an empty list is a list: the person can read Lists & docs here");
    // An answer without a list is not proof, and not "no to-dos".
    for (const answer of [{}, { todos: null }, { todos: "x" }, { items: {} }, { status: "ok" }]) {
      todoAnswer = answer;
      await assert.rejects(asked.readBack(), /did not answer with a list/, JSON.stringify(answer));
    }
    todoAnswer = { items: [] };
    assert.equal(await asked.readBack(), "confirmed", "the page also takes items");
    todoAnswer = { todos: [], next_offset: null };
    assert.equal(transport.readLog.at(-1)!.resource, "household");
    // The read-back is the page's own read, with the page's arguments.
    const pageRead = transport.readLog.at(-1)!;
    assert.deepEqual(pageRead.payload, { tool: "todo_list", arguments: { seat: "seat_0000000000000000000000", scope: "all", offset: 0, limit: 50 } }, "the same request the page makes");
    todoAnswer = new Error("that read failed");
    await assert.rejects(asked.readBack(), /that read failed/);

    // Bound to the view it was opened in: leave the workspace and come back, and it sends and
    // reads nothing.
    commandAnswer = { status: "committed", content_role: "editor", consent_receipt_id: "r", connection_confirmed: false, expires_at: null };
    todoAnswer = { todos: [] };
    await controller.selectWorkspace("10000000-0000-4000-8000-0000000000ee");
    await controller.selectWorkspace(wsId);
    assert.equal(asked.isCurrent(), false);
    const [reads, sent] = [transport.readLog.length, transport.commandLog.length];
    await assert.rejects(asked.confirm("editor"), (error: Error) => error.name === "StaleContextError");
    await assert.rejects(asked.readBack(), (error: Error) => error.name === "StaleContextError");
    assert.deepEqual([transport.readLog.length, transport.commandLog.length], [reads, sent], "no command and no read");
    transport.readResponder = reader;
    transport.commandResponder = commands;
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

  // 9. A removal question is bound to the account that opened it. Bob opens one in a workspace;
  // then Alice is the active account, in the same workspace. The question Bob opened asks
  // nothing and sends nothing: it is never re-pinned to whoever is active when it is answered.
  {
    const reader = transport.readResponder;
    transport.readResponder = async (req, pinned) => (req.resource === "agent_removal_scope" ? { scope: "permanent" } : reader(req, pinned));
    await controller.loadAccountOverview();
    await controller.selectWorkspace(wsId);
    assert.equal(controller.getState().activeAccount?.loginId, bobAccount.loginId);
    const asBob = controller.beginAgentRemoval(agentId);
    assert.equal(await asBob.readScope(), "permanent", "in the context it was opened in, it works");

    const alice = accounts.getAccounts().find((account) => account.email === "alice@example.test")!;
    await accounts.switchAccount(alice.loginId);
    await controller.loadAccountOverview();
    await controller.selectWorkspace(wsId);
    assert.equal(controller.getState().activeAccount?.loginId, alice.loginId);
    assert.equal(controller.getState().activeWorkspaceId, wsId, "the same workspace, as another account");
    assert.equal(asBob.isCurrent(), false);

    const [reads, sent] = [transport.readLog.length, transport.commandLog.length];
    await assert.rejects(asBob.readScope(), (error: Error) => error.name === "StaleContextError");
    await assert.rejects(asBob.remove("permanent"), (error: Error) => error.name === "StaleContextError");
    await assert.rejects(asBob.remove("workspace"), (error: Error) => error.name === "StaleContextError");
    assert.equal(transport.readLog.length, reads, "no scope read as Alice for a question Bob opened");
    assert.equal(transport.commandLog.length, sent, "no removal as Alice for a question Bob opened");

    // A question Alice opens herself is hers, and does send.
    await controller.beginAgentRemoval(agentId).remove("workspace");
    assert.deepEqual(transport.commandLog.at(-1)!.command, { kind: "remove_agent_from_workspace", principal_id: agentId });

    // The same for "add an agent": opened by Alice, then Bob is the active account in the same
    // workspace. Alice's opening reads no directory and adds nothing as Bob.
    const asAlice = controller.beginAgentAdd();
    // And for confirming Lists & docs access: opened by Alice.
    const accessAsAlice = controller.beginListsAccess();
    // And for a watch for an agent connecting from its app: begun by Alice, it has read who was here.
    const watchAsAlice = controller.beginAgentConnect();
    await watchAsAlice.begin();
    assert.equal(await watchAsAlice.joined(""), null);
    await accounts.switchAccount(bobAccount.loginId);
    await controller.loadAccountOverview();
    await controller.selectWorkspace(wsId);
    assert.equal(controller.getState().activeAccount?.loginId, bobAccount.loginId);
    assert.equal(controller.getState().activeWorkspaceId, wsId);
    assert.equal(asAlice.isCurrent(), false);
    const [addReads, addSent] = [transport.readLog.length, transport.commandLog.length];
    await assert.rejects(asAlice.list(), (error: Error) => error.name === "StaleContextError");
    await assert.rejects(asAlice.add(agentId), (error: Error) => error.name === "StaleContextError");
    assert.deepEqual([transport.readLog.length, transport.commandLog.length], [addReads, addSent], "no directory read and no add as Bob for an opening Alice made");
    // Alice's watch reads nothing as Bob, in the same workspace: no agent of Bob's is ever
    // measured against who was here for Alice.
    assert.equal(watchAsAlice.isCurrent(), false);
    await assert.rejects(watchAsAlice.joined(""), (error: Error) => error.name === "StaleContextError");
    await assert.rejects(watchAsAlice.begin(), (error: Error) => error.name === "StaleContextError");
    assert.equal(transport.readLog.length, addReads, "no read as Bob for a watch Alice began");
    // Alice's Lists & docs confirmation sends and reads nothing as Bob, in the same workspace.
    assert.equal(accessAsAlice.isCurrent(), false);
    await assert.rejects(accessAsAlice.confirm("editor"), (error: Error) => error.name === "StaleContextError");
    await assert.rejects(accessAsAlice.readBack(), (error: Error) => error.name === "StaleContextError");
    assert.deepEqual([transport.readLog.length, transport.commandLog.length], [addReads, addSent], "no confirmation and no read as Bob for one Alice opened");
    transport.readResponder = reader;
  }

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

test("WorkspaceController overview refresh invalidates matching cache on failure, bounds age, fences stale failures, and recovers without leaking prior Doing title", async () => {
  const storage = createMemoryKeyValueStorage();
  const locks = createInProcessLockPort();
  const goTrue = createTestGoTrue();
  const wsA = "00000000-0000-4000-8000-0000000000a1";
  const wsB = "00000000-0000-4000-8000-0000000000b2";
  const viewerId = "00000000-0000-4000-8000-000000000001";
  const agentA = "00000000-0000-4000-8000-0000000000f1";
  const agentB = "00000000-0000-4000-8000-0000000000f2";

  let clockNow = Date.parse("2026-12-01T17:00:00.000Z");

  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue,
    storage,
    locks,
    registeredCallbackUrls: [CALLBACK_URL],
    now: () => clockNow,
  });
  const { attempt } = accounts.beginOAuthSignIn({ provider: "github", purpose: "sign-in", callbackUrl: CALLBACK_URL });
  await accounts.completeOAuthCallback({
    rawCallbackUrl: `${CALLBACK_URL}?code=user-a-fresh&state=${attempt.state}`,
    replaceUrl: () => {},
  });

  const makeOverviewPayload = (options: { titleA: string | null; workA?: "working" | "idle"; titleB?: string | null }) => ({
    viewer_user_id: viewerId,
    generated_at: new Date(clockNow).toISOString(),
    workspaces: [
      {
        workspace_id: wsA,
        name: "Alpha",
        role: "owner",
        last_seen_at: new Date(clockNow).toISOString(),
        new_messages: 0,
        content: null,
        needs_you: { asks: [], assigned: [], waiting: [] },
        people: [
          {
            user_id: viewerId,
            display_name: "Owner",
            role: "owner",
            is_viewer: true,
            agents: [
              {
                principal_id: agentA,
                name: "Builder",
                queue: { working: 1, up_next: 0, not_yet: 0, requests: 0 },
                status: {
                  work: options.workA ?? "working",
                  facts: {
                    transport: "local",
                    turn_only: false,
                    connection: "live",
                    last_activity_at: new Date(clockNow - 60_000).toISOString(),
                    messages_waiting_since: null,
                    messages_waiting_count: 0,
                    wake: { watcher_at: null, channel_at: null, listener_at: new Date(clockNow - 30_000).toISOString(), turn_at: null },
                    doing: options.workA === "idle" ? null : { todo_id: "todo-1", title: options.titleA, since: new Date(clockNow - 15 * 60_000).toISOString() },
                    working_on: null,
                  },
                },
              },
            ],
          },
        ],
      },
      {
        workspace_id: wsB,
        name: "Beta",
        role: "owner",
        last_seen_at: new Date(clockNow).toISOString(),
        new_messages: 0,
        content: null,
        needs_you: { asks: [], assigned: [], waiting: [] },
        people: [
          {
            user_id: viewerId,
            display_name: "Owner",
            role: "owner",
            is_viewer: true,
            agents: [
              {
                principal_id: agentB,
                name: "Helper",
                queue: { working: 1, up_next: 0, not_yet: 0, requests: 0 },
                status: {
                  work: "working",
                  facts: {
                    transport: "local",
                    turn_only: false,
                    connection: "live",
                    last_activity_at: new Date(clockNow - 60_000).toISOString(),
                    messages_waiting_since: null,
                    messages_waiting_count: 0,
                    wake: { watcher_at: null, channel_at: null, listener_at: new Date(clockNow - 20_000).toISOString(), turn_at: null },
                    doing: { todo_id: "todo-2", title: options.titleB ?? "Beta task", since: new Date(clockNow - 10 * 60_000).toISOString() },
                    working_on: null,
                  },
                },
              },
            ],
          },
        ],
      },
    ],
  });

  let overviewResponder: () => Promise<Record<string, unknown>> = async () =>
    makeOverviewPayload({ titleA: "Batch the invoice backfill" });
  let filesGate: Promise<void> | null = null;

  const transport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    subscribeWorkspaceSignals: async (): Promise<SubscriptionHandle> => ({ unsubscribe() {} }),
    command: async () => ({ status: "accepted" }) as never,
    read: async <T,>(_pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> => {
      if (req.resource === "workspaces") {
        return {
          workspaces: [
            { workspace_id: wsA, name: "Alpha", role: "owner", org_id: "org-1", archived_at: null },
            { workspace_id: wsB, name: "Beta", role: "owner", org_id: "org-1", archived_at: null },
          ],
        } as T;
      }
      if (req.resource === "conversations") {
        return { conversations: [{ conversation_id: `gen-${req.workspaceId}`, kind: "general", slug: "general", joined: true, archived_at: null, unread_count: 0 }] } as T;
      }
      if (req.resource === "members") {
        return { members: [{ user_id: viewerId, display_name: "Owner", email: "owner@example.com", role: "owner", revoked_at: null }] } as T;
      }
      if (req.resource === "roster") {
        const id = req.workspaceId === wsB ? agentB : agentA;
        const name = req.workspaceId === wsB ? "Helper" : "Builder";
        return { agents: [{ principal_id: id, name, owner_user_id: viewerId, transport: "local", model: "claude", revoked_at: null }] } as T;
      }
      if (req.resource === "household") return { todos: [] } as T;
      if (req.resource === "files") {
        if (filesGate) await filesGate;
        return { files: [] } as T;
      }
      if (req.resource === "conversation_history") return { messages: [], has_more: false, next_before: null, next_after: null } as T;
      if (req.resource === "home_overview") return (await overviewResponder()) as T;
      return {} as T;
    },
  };

  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection, now: () => clockNow });
  await controller.loadAccountOverview();
  await controller.selectWorkspace(wsA);

  // 1. Initial titled Working agent is fresh and carries its Doing title.
  let st = controller.getState();
  assert.equal(isOverviewFresh(st.overview, clockNow), true);
  assert.equal(st.overview?.receivedAtMs, clockNow);
  assert.equal(agentStatusIndicator(st.overview, agentA, clockNow)?.kind, "working");
  assert.equal(agentStatusIndicator(st.overview, agentA, clockNow)?.detail.includes("Batch the invoice backfill"), true);

  // 2. Failed refresh immediately invalidates matching overview (no persistent Working or Doing title).
  overviewResponder = async () => {
    throw new Error("overview_unavailable");
  };
  await controller.refreshOverview();
  st = controller.getState();
  assert.equal(st.overview, null);
  assert.deepEqual(st.failedReads, ["overview"]);
  assert.equal(agentStatusIndicator(st.overview, agentA, clockNow), null);
  assert.equal(workingAgentCount(st.roster, st.overview), 0);

  // 3. Recovery after Lists & docs access is lost (title: null): recovers Working without old Doing title.
  clockNow += 10_000;
  overviewResponder = async () => makeOverviewPayload({ titleA: null });
  await controller.refreshOverview();
  st = controller.getState();
  assert.deepEqual(st.failedReads, []);
  assert.equal(st.overview?.receivedAtMs, clockNow);
  assert.equal(isOverviewFresh(st.overview, clockNow), true);
  assert.equal(agentStatusIndicator(st.overview, agentA, clockNow)?.kind, "working");
  assert.equal(agentStatusIndicator(st.overview, agentA, clockNow)?.detail.includes("Batch the invoice backfill"), false);

  // 4. Bounded age without a new successful read: expires Working + cached title until recovered.
  overviewResponder = async () => makeOverviewPayload({ titleA: "Fresh post-recovery task" });
  await controller.refreshOverview();
  assert.equal(agentStatusIndicator(controller.getState().overview, agentA, clockNow)?.detail.includes("Fresh post-recovery task"), true);
  clockNow += OVERVIEW_LIVE_MAX_AGE_MS + 1;
  assert.equal(isOverviewFresh(controller.getState().overview, clockNow), false);
  assert.equal(agentStatusIndicator(controller.getState().overview, agentA, clockNow), null);
  // Recovery on the next successful refresh restores fresh status at the advanced clock.
  await controller.refreshOverview();
  assert.equal(controller.getState().overview?.receivedAtMs, clockNow);
  assert.equal(isOverviewFresh(controller.getState().overview, clockNow), true);
  assert.equal(agentStatusIndicator(controller.getState().overview, agentA, clockNow)?.kind, "working");

  // 5. Stale out-of-order rejection on same workspace must NOT invalidate a newer successful refresh.
  let rejectSlow!: (err: Error) => void;
  const slowPromise = new Promise<Record<string, unknown>>((_resolve, reject) => {
    rejectSlow = reject;
  });
  let calls = 0;
  overviewResponder = async () => {
    calls += 1;
    if (calls === 1) return slowPromise;
    return makeOverviewPayload({ titleA: "Newer win" });
  };
  const slowRefresh = controller.refreshOverview();
  clockNow += 1_000;
  await controller.refreshOverview();
  assert.equal(agentStatusIndicator(controller.getState().overview, agentA, clockNow)?.detail.includes("Newer win"), true);
  rejectSlow(new Error("late_stale_failure"));
  await slowRefresh;
  assert.equal(controller.getState().failedReads.includes("overview"), false);
  assert.equal(agentStatusIndicator(controller.getState().overview, agentA, clockNow)?.detail.includes("Newer win"), true);

  // 6. Cross-workspace fencing: a failing refresh for wsA must NOT invalidate wsB's fresh overview.
  let rejectWsA!: (err: Error) => void;
  const wsAPromise = new Promise<Record<string, unknown>>((_resolve, reject) => {
    rejectWsA = reject;
  });
  let wsACall = true;
  overviewResponder = async () => {
    if (wsACall) {
      wsACall = false;
      return wsAPromise;
    }
    return makeOverviewPayload({ titleA: null, titleB: "Beta live work" });
  };
  const inFlightWsA = controller.refreshOverview();
  await controller.selectWorkspace(wsB);
  rejectWsA(new Error("wsA_failed_after_switch"));
  await inFlightWsA;
  assert.equal(controller.getState().activeWorkspaceId, wsB);
  assert.equal(controller.getState().overview?.workspaceId, wsB);
  assert.equal(controller.getState().failedReads.includes("overview"), false);
  assert.equal(agentStatusIndicator(controller.getState().overview, agentB, clockNow)?.detail.includes("Beta live work"), true);

  // 7. Held hydration witness (newer failed refresh wins): selectWorkspace reads an older titled
  // overview while waiting on an unrelated read (files); a newer same-workspace refreshOverview
  // fails meanwhile. Completing hydration MUST preserve overview === null and failedReads: ["overview"].
  {
    let releaseFiles!: () => void;
    filesGate = new Promise<void>((resolve) => {
      releaseFiles = resolve;
    });
    let hydrationOverviewResolved!: () => void;
    const hydrationOverviewDone = new Promise<void>((resolve) => {
      hydrationOverviewResolved = resolve;
    });
    let firstOverview = true;
    overviewResponder = async () => {
      if (firstOverview) {
        firstOverview = false;
        const payload = makeOverviewPayload({ titleA: "Stale hydration title" });
        hydrationOverviewResolved();
        return payload;
      }
      throw new Error("newer_refresh_failed_during_hydration");
    };
    const hydrating = controller.selectWorkspace(wsA);
    await hydrationOverviewDone;
    clockNow += 2_000;
    await controller.refreshOverview();
    assert.equal(controller.getState().overview, null);
    assert.equal(controller.getState().failedReads.includes("overview"), true);
    releaseFiles();
    filesGate = null;
    await hydrating;
    assert.equal(controller.getState().overview, null, "superseded hydration must not restore older overview");
    assert.equal(controller.getState().failedReads.includes("overview"), true, "superseded hydration must not erase newer overview failure");
    assert.equal(agentStatusIndicator(controller.getState().overview, agentA, clockNow), null);
  }

  // 8. Held hydration witness (newer redacted refresh wins): selectWorkspace reads an older titled
  // overview while waiting on files; a newer same-workspace refreshOverview returns doing.title = null
  // (Lists & docs access lost). Completing hydration MUST keep the newer redacted overview.
  {
    let releaseFiles!: () => void;
    filesGate = new Promise<void>((resolve) => {
      releaseFiles = resolve;
    });
    let hydrationOverviewResolved!: () => void;
    const hydrationOverviewDone = new Promise<void>((resolve) => {
      hydrationOverviewResolved = resolve;
    });
    let firstOverview = true;
    overviewResponder = async () => {
      if (firstOverview) {
        firstOverview = false;
        const payload = makeOverviewPayload({ titleA: "Stale hydration title" });
        hydrationOverviewResolved();
        return payload;
      }
      return makeOverviewPayload({ titleA: null });
    };
    const hydrating = controller.selectWorkspace(wsA);
    await hydrationOverviewDone;
    clockNow += 2_000;
    const redactedAt = clockNow;
    await controller.refreshOverview();
    assert.equal(controller.getState().overview?.receivedAtMs, redactedAt);
    assert.equal(agentDoingTitle(agentLive(controller.getState().overview, agentA)), null);
    releaseFiles();
    filesGate = null;
    await hydrating;
    assert.equal(controller.getState().overview?.receivedAtMs, redactedAt, "superseded hydration must keep newer redacted overview");
    assert.equal(agentDoingTitle(agentLive(controller.getState().overview, agentA)), null);
    assert.equal(controller.getState().failedReads.includes("overview"), false);
    assert.equal(agentStatusIndicator(controller.getState().overview, agentA, clockNow)?.detail.includes("Stale hydration title"), false);
  }

  controller.destroy();
  accounts.destroy();
});

test("mobile directory opens before secondary reads and preserves the first tap", async (t) => {
  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue: createTestGoTrue(),
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [CALLBACK_URL],
  });
  await signInAccount(accounts, "user-a-code");
  const transport = new FakeWorkspaceTransport();
  const controller = new WorkspaceController({ accounts, connection: new ShellConnectionManager({ transport }) });
  t.after(() => {
    controller.destroy();
    accounts.destroy();
  });
  const workspaceId = "10000000-0000-4000-8000-000000000001";
  const general = "20000000-0000-4000-8000-000000000001";
  const project = "20000000-0000-4000-8000-000000000002";
  let release!: () => void;
  const pending = new Promise<void>((resolve) => { release = resolve; });
  transport.readResponder = async ({ resource }) => {
    if (resource === "conversations") return { conversations: [
      { conversation_id: general, kind: "general", slug: "general", joined: true },
      { conversation_id: project, kind: "public_channel", slug: "project", joined: true },
    ] };
    if (resource === "roster") await pending;
    return {};
  };
  const opening = controller.selectWorkspace(workspaceId, { directoryFirst: true });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(controller.getState().loading, false);
  assert.equal(controller.getState().channels.length, 2);
  assert.equal(controller.getState().activeFeed, null);
  assert.equal(transport.readLog.some((read) => read.resource === "conversation_history"), false);
  const target = { kind: "channel" as const, channelId: project };
  await controller.selectFeed(target);
  release();
  await opening;
  assert.deepEqual(controller.getState().activeFeed, target);
  assert.equal(transport.readLog.filter((read) => read.resource === "conversation_history").length, 1);
  await controller.selectWorkspace("10000000-0000-4000-8000-000000000002", { directoryFirst: true });
  await controller.selectWorkspace(workspaceId, { directoryFirst: true });
  assert.equal(controller.getState().activeFeed, null, "a cached workspace also opens its directory");
  assert.deepEqual(controller.getState().signals, []);
});
