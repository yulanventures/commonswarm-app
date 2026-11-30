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
    if (req.resource === "channels") {
      return { channels: [{ channel_id: chGeneral, name: "general", slug: "general", is_general: true, unread_count: 1 }] };
    }
    if (req.resource === "conversations") {
      return { conversations: [{ conversation_id: dmConv, kind: "group_dm", title: "Ops Trio", participants: [{ name: "Alice" }, { name: "Bob" }], unread_count: 0 }] };
    }
    if (req.resource === "channel_messages") {
      return {
        messages: [
          {
            id: "sig-1",
            workspace_id: wsId,
            channel_id: chGeneral,
            parent_signal_id: null,
            kind: "note",
            body: "Check release-checklist and `roadmap` but not roadmap in prose.",
            from_kind: "user",
            from_user: "00000000-0000-4000-8000-000000000001",
            from_display_name: "Alice",
            created_at: "2026-11-30T10:01:00Z",
            reply_count: 0,
          },
        ],
        next_cursor: "cursor-older-1",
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

  // 1. Account overview + cross-workspace invitation acceptance (before selecting a workspace!)
  await controller.loadAccountOverview();
  assert.equal(controller.getState().workspaces.length, 1);
  assert.equal(controller.getState().invitations.length, 1);
  await controller.acceptInvitation(controller.getState().invitations[0]!);
  assert.equal(controller.getState().invitations[0]!.status, "accepted");

  // 2. Hydrate workspace across all surfaces
  await controller.selectWorkspace(wsId);
  const st: WorkspaceControllerState = controller.getState();
  assert.equal(st.channels.length, 1);
  assert.equal(st.conversations.length, 1);
  assert.equal(st.signals.length, 1);
  assert.equal(st.signalsNextCursor, "cursor-older-1");
  assert.equal(st.roster.length, 1);
  assert.equal(st.brainTopics.length, 2);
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

  // 5. H0 Link-Join mint & revoke
  const minted = await controller.mintH0LinkJoin("Mac Mini");
  assert.equal(minted?.credentialId, "h0-cred-1");
  await controller.revokeH0LinkJoin("h0-cred-1");
  assert.ok(controller.getState().h0Credentials[0]!.revokedAt !== null);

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

  // 7. AuthRecoveryRequired preserved on auth_expired
  transport.onAuthExpiredHandler?.("jwt_expired");
  assert.equal(controller.getState().authRecoveryRequired, true);
  assert.equal(controller.getState().activeAccount?.email, "alice@example.test");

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
