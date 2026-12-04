/**
 * Waiting on you: strict RPC parsers, structured choices, approval/offer safety gates,
 * CloudTransportAdapter pagination/batching/fencing, and WorkspaceController state flows.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  CHOICE_ANSWER_FAILED,
  CHOICE_ANSWER_UNSUPPORTED,
  OTHER_TEXT_MAX,
  TODO_DECISION_NOTE_LIMIT,
  answerChoiceCommand,
  answerNeedsV2,
  cleanOtherText,
  draftSubmission,
  orderedChoiceOptions,
  parseAskChoices,
  parseDecisionQueue,
  parseWaitingTodosQueue,
  splitChoicePrompt,
  type AskChoiceState,
  type DecisionAsk,
  type TodoItem,
  type WaitingTodoEntry,
} from "../packages/contracts/src/index.ts";
import { CloudTransportAdapter, CloudTransportError } from "../packages/cloud-transport/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  assignmentSnapshot,
  canAnswerOffer,
  canAssignTodo,
  canDecideApproval,
  canStartNowForAssignee,
  canWithdrawOffer,
  computeWaitingCount,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  evaluateWaitingApproval,
  evaluateWaitingOffer,
  plainAskReplyCommand,
  resolveAskPlace,
  resolveTodoPartyLabel,
  resolveTodoPlace,
  todoRefusalMessage,
} from "../packages/runtime/src/index.ts";
import type {
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  GoTrueAuthPort,
  PinnedAccountContext,
  ShellSessionTokens,
  SubscriptionHandle,
  TransportCommandRequest,
  TransportReadRequest,
} from "../packages/contracts/src/index.ts";

const WS = "10000000-0000-4000-8000-000000000001";
const OTHER_WS = "20000000-0000-4000-8000-000000000002";
const USER_A = "00000000-0000-4000-8000-00000000000a";
const USER_B = "00000000-0000-4000-8000-00000000000b";
const AGENT_1 = "00000000-0000-4000-8000-0000000000a1";
const CHAN_1 = "30000000-0000-4000-8000-000000000001";
const CONV_1 = "40000000-0000-4000-8000-000000000001";
const SIG_1 = "50000000-0000-4000-8000-000000000001";
const SIG_2 = "50000000-0000-4000-8000-000000000002";
const TODO_1 = "60000000-0000-4000-8000-000000000001";
const TODO_2 = "60000000-0000-4000-8000-000000000002";
const OFFER_1 = "70000000-0000-4000-8000-000000000001";

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const config = {
  apiUrl: "https://api.commonswarm.com",
  anonKey: `${b64({ alg: "HS256" })}.${b64({ role: "anon" })}.sig`,
};

function makeAsk(id: string, overrides: Partial<DecisionAsk> = {}): DecisionAsk {
  return {
    signal_id: id,
    from: { kind: "agent", id: AGENT_1, name: "Builder" },
    body: "Which window should we use?\n\n- Tonight\n- Tomorrow",
    created_at: "2026-11-30T17:10:00.000Z",
    until: "2026-12-01T17:10:00.000Z",
    conversation_id: CONV_1,
    conversation_kind: "public_channel",
    reraised: null,
    ...overrides,
  };
}

function makeWaitingTodo(id: string, overrides: Partial<WaitingTodoEntry> = {}): WaitingTodoEntry {
  return {
    todo_id: id,
    title: "Approve migration window",
    state: "open",
    due_on: "2026-12-02",
    reason: "assigned",
    agent_id: null,
    state_at: "2026-11-30T17:00:00.000Z",
    placement: "channel",
    channel_id: CHAN_1,
    conversation_id: null,
    version: 3,
    kind: "approval",
    notes_preview: "Zero-downtime index build.",
    notes_truncated: false,
    requested_by: { kind: "agent", id: AGENT_1, name: "Builder" },
    ...overrides,
  };
}

function makeTodoItem(id: string, overrides: Partial<TodoItem> = {}): TodoItem {
  return {
    todoId: id,
    title: "Approve migration window",
    notes: "Zero-downtime index build.",
    hasNotes: true,
    notesTruncated: false,
    kind: "approval",
    state: "open",
    version: 3,
    placement: "channel",
    originChannelId: CHAN_1,
    originConversationId: null,
    dueOn: "2026-12-02",
    assignee: { kind: "user", id: USER_A, displayName: "Alex" },
    decisionStatus: null,
    decisionNote: null,
    offer: null,
    gate: { kind: "none" },
    updatedAt: "2026-11-30T17:00:00.000Z",
    ...overrides,
  };
}

test("parseDecisionQueue and parseWaitingTodosQueue fail closed on malformed or cross-workspace data", () => {
  assert.equal(parseDecisionQueue(null, WS), null);
  assert.equal(parseWaitingTodosQueue(null, WS), null);

  const validQueue = {
    workspace_id: WS,
    generated_at: "2026-11-30T17:42:00.000Z",
    total: 1,
    truncated: false,
    asks: [makeAsk(SIG_1)],
  };
  const parsedQueue = parseDecisionQueue(validQueue, WS);
  assert.equal(parsedQueue?.asks.length, 1);

  assert.throws(() => parseDecisionQueue({ ...validQueue, workspace_id: OTHER_WS }, WS));
  assert.throws(() => parseDecisionQueue({ ...validQueue, total: 0 }, WS), "asks.length > total must throw");
  assert.throws(() => parseDecisionQueue({ ...validQueue, asks: [{ ...makeAsk(SIG_1), conversation_kind: "bogus" }] }, WS));
  assert.throws(() => parseDecisionQueue({ ...validQueue, asks: [{ ...makeAsk(SIG_1), reraised: { count: 0, last_at: "2026-11-30T17:00:00.000Z" } }] }, WS));

  const validTodos = {
    workspace_id: WS,
    generated_at: "2026-11-30T17:42:00.000Z",
    total: 1,
    truncated: false,
    todos: [makeWaitingTodo(TODO_1)],
  };
  const parsedTodos = parseWaitingTodosQueue(validTodos, WS);
  assert.equal(parsedTodos?.todos.length, 1);

  assert.throws(() => parseWaitingTodosQueue({ ...validTodos, workspace_id: OTHER_WS }, WS));
  assert.throws(() => parseWaitingTodosQueue({ ...validTodos, total: 0 }, WS));
  // Channel placement must have channel_id and no conversation_id.
  assert.throws(() => parseWaitingTodosQueue({ ...validTodos, todos: [makeWaitingTodo(TODO_1, { placement: "channel", channel_id: null })] }, WS));
  assert.throws(() => parseWaitingTodosQueue({ ...validTodos, todos: [makeWaitingTodo(TODO_1, { placement: "channel", channel_id: CHAN_1, conversation_id: CONV_1 })] }, WS));
  // DM placement must have conversation_id and null channel_id.
  assert.throws(() => parseWaitingTodosQueue({ ...validTodos, todos: [makeWaitingTodo(TODO_1, { placement: "dm", channel_id: null, conversation_id: null })] }, WS));
  assert.throws(() => parseWaitingTodosQueue({ ...validTodos, todos: [makeWaitingTodo(TODO_1, { placement: "dm", channel_id: CHAN_1, conversation_id: CONV_1 })] }, WS));
  // Version must be integer >= 1 when present.
  assert.throws(() => parseWaitingTodosQueue({ ...validTodos, todos: [makeWaitingTodo(TODO_1, { version: 0 })] }, WS));
});

test("structured choices preserve recommended-first order, v1/v2 wire shapes, and Other text hygiene", () => {
  const parsed = parseAskChoices({
    asks: [
      {
        signal_id: SIG_1,
        multi: false,
        options: [
          { id: "opt-2", label: "Tomorrow", description: "After standup", recommended: false },
          { id: "opt-1", label: "Tonight", description: "Low traffic", recommended: true },
        ],
        answer: null,
      },
    ],
  });
  assert.ok(parsed && parsed.length === 1);
  assert.deepEqual(
    orderedChoiceOptions(parsed[0]!.options).map((o) => o.id),
    ["opt-1", "opt-2"],
  );
  assert.equal(parseAskChoices({ not: "an array" }), null);

  assert.deepEqual(splitChoicePrompt("Migration is staged.\n\nWhich window should we use?"), {
    prose: "Migration is staged.",
    question: "Which window should we use?",
  });

  // Single-select regular option uses v1 wire shape (option_id).
  const v1Cmd = answerChoiceCommand(SIG_1, false, { optionIds: ["opt-1"], otherText: null });
  assert.deepEqual(v1Cmd, { kind: "answer_choice", signal_id: SIG_1, option_id: "opt-1" });
  assert.equal(answerNeedsV2(v1Cmd), false);

  // Single-select Other uses v2 wire shape (other_text).
  const otherCmd = answerChoiceCommand(SIG_1, false, { optionIds: [], otherText: "Next Tuesday" });
  assert.deepEqual(otherCmd, { kind: "answer_choice", signal_id: SIG_1, other_text: "Next Tuesday" });
  assert.equal(answerNeedsV2(otherCmd), true);

  // Multi-select always uses v2 option_ids (+ optional other_text).
  const multiCmd = answerChoiceCommand(SIG_1, true, { optionIds: ["opt-1", "opt-2"], otherText: "Also notify ops" });
  assert.deepEqual(multiCmd, {
    kind: "answer_choice",
    signal_id: SIG_1,
    option_ids: ["opt-1", "opt-2"],
    other_text: "Also notify ops",
  });
  assert.equal(answerNeedsV2(multiCmd), true);

  // cleanOtherText rejects blank, control characters, and > OTHER_TEXT_MAX.
  assert.equal(cleanOtherText("  Ship it  "), "Ship it");
  assert.equal(cleanOtherText("   "), null);
  assert.equal(cleanOtherText("bad\u0007bell"), null);
  assert.equal(cleanOtherText("x".repeat(OTHER_TEXT_MAX + 1)), null);
  assert.equal(draftSubmission(parsed[0]!, { selected: [], otherOpen: true, otherText: "   " }), null);
  assert.deepEqual(
    draftSubmission(
      { multi: true, options: parsed[0]!.options },
      { selected: ["opt-1", "opt-1", "unknown"], otherOpen: true, otherText: "  Also notify ops " },
    ),
    { optionIds: ["opt-1"], otherText: "Also notify ops" },
  );
});

test("approval decider and inline offer safety gates fail closed", () => {
  const approvalForA = makeTodoItem(TODO_1, { assignee: { kind: "user", id: USER_A, displayName: "Alex" } });
  const approvalForB = makeTodoItem(TODO_2, { assignee: { kind: "user", id: USER_B, displayName: "Sam" } });
  assert.equal(canDecideApproval(approvalForA, USER_A), true);
  assert.equal(canDecideApproval(approvalForB, USER_A), false, "another user cannot decide even as owner/admin");
  assert.equal(canDecideApproval({ ...approvalForA, decisionStatus: "approved" }, USER_A), false);
  assert.equal(canDecideApproval({ ...approvalForA, kind: "task" }, USER_A), false);

  const offerTodo = makeTodoItem(TODO_1, {
    kind: "task",
    offer: {
      offerId: OFFER_1,
      deciderUserId: USER_A,
      byUserId: USER_B,
      start: "now",
      gate: { kind: "none" },
    },
  });
  assert.equal(canAnswerOffer(offerTodo, USER_A), true);
  assert.equal(canAnswerOffer(offerTodo, USER_B), false);
  assert.equal(canWithdrawOffer(offerTodo, USER_B, "member"), true, "offerer may withdraw");
  assert.equal(canWithdrawOffer(offerTodo, USER_A, "owner"), true, "owner may withdraw");
  assert.equal(canWithdrawOffer(offerTodo, USER_A, "member"), false, "non-offerer member may not withdraw");

  // Truncated OR absent notes_truncated forces Review & decide on approvals.
  const truncatedApproval = evaluateWaitingApproval(makeWaitingTodo(TODO_1, { notes_truncated: true }), null, USER_A);
  assert.equal(truncatedApproval.isApproval, true);
  assert.equal(truncatedApproval.canDecide, true);
  assert.equal(truncatedApproval.canInline, false);

  const missingTruncatedApprovalRow = makeWaitingTodo(TODO_1);
  delete (missingTruncatedApprovalRow as { notes_truncated?: boolean }).notes_truncated;
  const partialApproval = evaluateWaitingApproval(missingTruncatedApprovalRow, approvalForA, USER_A);
  assert.equal(partialApproval.isApproval, true);
  assert.equal(partialApproval.canDecide, true);
  assert.equal(partialApproval.canInline, false, "absent notes_truncated must route to Review & decide even if fullTodo is loaded");

  // Positive control: explicit notes_truncated: false enables inline approval.
  const fullApproval = evaluateWaitingApproval(makeWaitingTodo(TODO_1, { notes_truncated: false }), approvalForA, USER_A);
  assert.equal(fullApproval.canInline, true);

  // Partial offer rows (absent notes_truncated, absent offer_gate, or offer_gate: null) must fail closed.
  const missingTruncatedOfferRow = makeWaitingTodo(TODO_1, {
    reason: "request",
    kind: "task",
    offer_id: OFFER_1,
    offer_start: "now",
    offer_gate: { kind: "none" },
  });
  delete (missingTruncatedOfferRow as { notes_truncated?: boolean }).notes_truncated;
  const offerMissingTruncated = evaluateWaitingOffer(missingTruncatedOfferRow, offerTodo, USER_A);
  assert.equal(offerMissingTruncated.canInline, false);
  assert.deepEqual(offerMissingTruncated.terms, { eligible: false, reason: "notes" });

  const missingGateOfferRow = makeWaitingTodo(TODO_1, {
    reason: "request",
    kind: "task",
    offer_id: OFFER_1,
    offer_start: "now",
    notes_truncated: false,
  });
  delete (missingGateOfferRow as { offer_gate?: unknown }).offer_gate;
  const offerMissingGate = evaluateWaitingOffer(missingGateOfferRow, offerTodo, USER_A);
  assert.equal(offerMissingGate.canInline, false, "absent offer_gate must never fall back to fullTodo.offer.gate or coerce to none");
  assert.deepEqual(offerMissingGate.terms, { eligible: false, reason: "unknown_gate" });

  const nullGateOffer = evaluateWaitingOffer(
    makeWaitingTodo(TODO_1, {
      reason: "request",
      kind: "task",
      offer_id: OFFER_1,
      offer_start: "now",
      notes_truncated: false,
      offer_gate: null,
    }),
    offerTodo,
    USER_A,
  );
  assert.equal(nullGateOffer.canInline, false, "offer_gate: null fails closed via canonical evaluateInlineOfferTerms");
  assert.deepEqual(nullGateOffer.terms, { eligible: false, reason: "unknown_gate" });

  // Positive control: explicit notes_truncated: false + explicit validated { kind: "none" } gate allows inline offer.
  const noneGateOffer = evaluateWaitingOffer(
    makeWaitingTodo(TODO_1, {
      reason: "request",
      kind: "task",
      offer_id: OFFER_1,
      offer_start: "now",
      notes_truncated: false,
      offer_gate: { kind: "none" },
    }),
    offerTodo,
    USER_A,
  );
  assert.equal(noneGateOffer.canInline, true);
  assert.deepEqual(noneGateOffer.terms, { eligible: true, gateKind: "none", gateText: null });

  // Offer with prerequisite (`after`) or truncated notes must fail closed on inline actions.
  const afterOffer = evaluateWaitingOffer(
    makeWaitingTodo(TODO_1, {
      reason: "request",
      kind: "task",
      offer_id: OFFER_1,
      offer_start: "queue",
      offer_gate: { kind: "after", todo_id: TODO_2 },
      notes_truncated: false,
    }),
    null,
    USER_A,
  );
  assert.equal(afterOffer.isRequest, true);
  assert.equal(afterOffer.canInline, false);
  assert.equal(afterOffer.terms?.eligible, false);

  const holdOffer = evaluateWaitingOffer(
    makeWaitingTodo(TODO_1, {
      reason: "request",
      kind: "task",
      offer_id: OFFER_1,
      offer_start: "now",
      offer_gate: { kind: "hold", note: "Wait for QA sign-off" },
      notes_truncated: false,
    }),
    null,
    USER_A,
  );
  assert.equal(holdOffer.canInline, true);
  assert.equal(holdOffer.terms?.eligible, true);
  if (holdOffer.terms?.eligible) {
    assert.equal(holdOffer.terms.gateText, "Wait for QA sign-off");
  }
});

test("computeWaitingCount, place resolvers, and plainAskReplyCommand stay exact", () => {
  assert.equal(
    computeWaitingCount({
      waitingAsksLoaded: true,
      waitingAsksTotal: 2,
      waitingAsksCount: 2,
      waitingTodosLoaded: false,
      waitingTodosTotal: 0,
      waitingTodosCount: 0,
      overview: {
        viewerUserId: USER_A,
        generatedAt: "2026-11-30T17:42:00.000Z",
        workspaceId: WS,
        people: [],
        agents: [],
        needsYou: { asks: 2, assigned: 1, waiting: 1 },
      },
      todos: [],
      viewerUserId: USER_A,
    }),
    4,
  );
  // Even when Lists & docs is unconfirmed (waitingTodos = 0), open asks keep the badge accurate.
  assert.equal(
    computeWaitingCount({
      waitingAsksLoaded: true,
      waitingAsksTotal: 2,
      waitingAsksCount: 2,
      waitingTodosLoaded: true,
      waitingTodosTotal: 0,
      waitingTodosCount: 0,
      overview: null,
      todos: [],
      viewerUserId: USER_A,
    }),
    2,
  );

  const channels = [
    { channelId: CHAN_1, conversationId: CONV_1, slug: "launch-plan", title: "#launch-plan", isGeneral: false, isPrivate: false },
  ];
  const conversations = [
    { conversationId: "40000000-0000-4000-8000-000000000009", kind: "dm" as const, title: "Sam Ortiz", unreadCount: 0, lastMessageAt: null },
  ];
  assert.deepEqual(resolveAskPlace(makeAsk(SIG_1), channels, conversations), {
    label: "#launch-plan",
    target: { kind: "channel", channelId: CHAN_1 },
  });
  assert.deepEqual(resolveTodoPlace("dm", null, "40000000-0000-4000-8000-000000000009", channels, conversations), {
    label: "Sam Ortiz",
    target: { kind: "conversation", conversationId: "40000000-0000-4000-8000-000000000009" },
  });
  assert.deepEqual(plainAskReplyCommand(SIG_1, "Go ahead"), {
    kind: "post_signal",
    signal_kind: "note",
    body: "Go ahead",
    to_user_id: null,
    to_agent_principal_id: null,
    in_reply_to: SIG_1,
    about: null,
  });
});

test("CloudTransportAdapter paginates decision_queue & waiting_todos, batches ask_choices at 50, and enforces context pinning", async () => {
  const calls: Array<{ path: string; body: Record<string, unknown>; acceptProfile: string | null }> = [];
  let current = true;
  const pinned: PinnedAccountContext = {
    userId: USER_A,
    loginId: "login-1",
    workspaceId: WS,
    viewGeneration: 1,
    isCurrent: () => current,
  };

  const transport = new CloudTransportAdapter({
    config,
    getAccessToken: async () => "human-token",
    fetcher: (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      const headers = new Headers(init?.headers);
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      calls.push({ path: url.pathname, body, acceptProfile: headers.get("accept-profile") });
      if (url.pathname === "/rest/v1/rpc/decision_queue") {
        return Response.json({
          workspace_id: WS,
          generated_at: "2026-11-30T17:42:00.000Z",
          total: 2,
          truncated: true,
          asks: [makeAsk(SIG_1, { created_at: "2026-11-30T17:10:00.000Z" })],
        });
      }
      if (url.pathname === "/rest/v1/rpc/decision_queue_page") {
        return Response.json({
          workspace_id: WS,
          generated_at: "2026-11-30T17:42:01.000Z",
          total: 2,
          truncated: false,
          asks: [
            makeAsk(SIG_1, { created_at: "2026-11-30T17:10:00.000Z" }), // duplicate filtered
            makeAsk(SIG_2, { created_at: "2026-11-30T17:12:00.000Z" }),
          ],
        });
      }
      if (url.pathname === "/rest/v1/rpc/ask_choices") {
        const ids = body.p_signal_ids as string[];
        return Response.json({
          asks: ids.slice(0, 1).map((id) => ({
            signal_id: id,
            multi: false,
            options: [
              { id: "opt-1", label: "Yes", recommended: true },
              { id: "opt-2", label: "No" },
            ],
            answer: null,
          })),
        });
      }
      if (url.pathname === "/rest/v1/rpc/waiting_todos_page") {
        if (!body.p_after_todo_id) {
          return Response.json({
            workspace_id: WS,
            generated_at: "2026-11-30T17:42:00.000Z",
            total: 2,
            truncated: true,
            todos: [makeWaitingTodo(TODO_1, { state_at: "2026-11-30T17:00:00.000Z" })],
          });
        }
        return Response.json({
          workspace_id: WS,
          generated_at: "2026-11-30T17:42:01.000Z",
          total: 2,
          truncated: false,
          todos: [makeWaitingTodo(TODO_2, { state_at: "2026-11-30T17:05:00.000Z" })],
        });
      }
      throw new Error(`Unexpected path ${url.pathname}`);
    }) as typeof fetch,
  });

  // 1. decision_queue + decision_queue_page
  const dq = await transport.read<{ queue: { asks: DecisionAsk[]; truncated: boolean; total: number } }>(pinned, {
    resource: "decision_queue",
    workspaceId: WS,
  });
  assert.equal(dq.queue.asks.length, 2);
  assert.equal(dq.queue.truncated, false);
  assert.equal(calls[0]!.acceptProfile, "swarm_read");
  assert.deepEqual(calls[1]!.body, {
    p_workspace_id: WS,
    p_after_created_at: "2026-11-30T17:10:00.000Z",
    p_after_id: SIG_1,
  });

  // 2. ask_choices batches > 50 ids into chunks of 50
  const fiftyFiveIds = Array.from(
    { length: 55 },
    (_, i) => `50000000-0000-4000-8000-${String(i + 1).padStart(12, "0")}`,
  );
  const choices = await transport.read<{ asks: AskChoiceState[] }>(pinned, {
    resource: "ask_choices",
    workspaceId: WS,
    payload: { signalIds: fiftyFiveIds },
  });
  assert.equal(choices.asks.length, 2);
  const choiceCalls = calls.filter((c) => c.path === "/rest/v1/rpc/ask_choices");
  assert.equal(choiceCalls.length, 2);
  assert.equal((choiceCalls[0]!.body.p_signal_ids as string[]).length, 50);
  assert.equal((choiceCalls[1]!.body.p_signal_ids as string[]).length, 5);

  // 3. waiting_todos_page pagination
  const wt = await transport.read<{ queue: { todos: WaitingTodoEntry[]; truncated: boolean } }>(pinned, {
    resource: "waiting_todos",
    workspaceId: WS,
  });
  assert.equal(wt.queue.todos.length, 2);
  assert.equal(wt.queue.truncated, false);
  const wtCalls = calls.filter((c) => c.path === "/rest/v1/rpc/waiting_todos_page");
  assert.deepEqual(wtCalls[0]!.body, { p_workspace_id: WS, p_limit: 50 });
  assert.deepEqual(wtCalls[1]!.body, {
    p_workspace_id: WS,
    p_limit: 50,
    p_after_state_at: "2026-11-30T17:00:00.000Z",
    p_after_todo_id: TODO_1,
  });

  // 4. Stale context throws 409 stale_context
  current = false;
  await assert.rejects(
    () => transport.read(pinned, { resource: "decision_queue", workspaceId: WS }),
    (err: unknown) => err instanceof CloudTransportError && err.status === 409 && err.code === "stale_context",
  );
});

test("WorkspaceController keeps Questions loaded when Lists & docs is refused, handles choice/plain answers, and enforces inline approval/offer safety", async () => {
  const sentCommands: Array<Record<string, unknown>> = [];
  let commandMode: "ok" | "v1_reject" | "network_error" = "ok";

  const transport: EnvironmentTransportPort = {
    getCapabilities: (): EnvironmentCapabilities => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: false,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    async connect() {},
    async disconnect() {},
    async read<T>(_pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> {
      if (req.resource === "workspaces") {
        return { workspaces: [{ workspace_id: WS, name: "Launch", role: "owner" }] } as T;
      }
      if (req.resource === "channels") return { channels: [{ channel_id: CHAN_1, conversation_id: CONV_1, slug: "launch-plan", is_general: false }] } as T;
      if (req.resource === "conversations") return { conversations: [] } as T;
      if (req.resource === "conversation_history") return { messages: [], has_more: false } as T;
      if (req.resource === "agents" || req.resource === "workspace_members" || req.resource === "files" || req.resource === "h0_credentials") {
        return { items: [], members: [], agents: [], files: [] } as T;
      }
      if (req.resource === "home_overview") {
        return {
          viewer_user_id: USER_A,
          generated_at: "2026-11-30T17:42:00.000Z",
          workspaces: [{ workspace_id: WS, people: [], agents: [], needs_you: { asks: 2, assigned: 0, waiting: 0 } }],
        } as T;
      }
      if (req.resource === "decision_queue") {
        return {
          queue: {
            workspace_id: WS,
            generated_at: "2026-11-30T17:42:00.000Z",
            total: 2,
            truncated: false,
            asks: [makeAsk(SIG_1), makeAsk(SIG_2, { body: "Ready to run the smoke check?" })],
          },
        } as T;
      }
      if (req.resource === "ask_choices") {
        return {
          asks: [
            {
              signalId: SIG_1,
              multi: false,
              options: [
                { id: "opt-1", label: "Tonight", recommended: true },
                { id: "opt-2", label: "Tomorrow" },
              ],
              answer: null,
            },
          ],
        } as T;
      }
      if (req.resource === "waiting_todos") {
        return {
          queue: {
            workspace_id: WS,
            generated_at: "2026-11-30T17:42:00.000Z",
            total: 2,
            truncated: false,
            todos: [
              makeWaitingTodo(TODO_1, { version: 3, notes_truncated: false }),
              makeWaitingTodo(TODO_2, {
                reason: "request",
                kind: "task",
                offer_id: OFFER_1,
                version: 2,
                notes_truncated: true,
                offer_gate: { kind: "none" },
              }),
            ],
          },
        } as T;
      }
      if (req.resource === "household") {
        // Simulate Lists & docs not confirmed yet!
        return { status: "refused", reason: "content_consent_required" } as T;
      }
      return {} as T;
    },
    async command<T>(_pinned: PinnedAccountContext, req: TransportCommandRequest): Promise<T> {
      sentCommands.push(req.command);
      if (commandMode === "v1_reject") {
        throw new CloudTransportError(400, "invalid_request", "v1 server rejected option_ids");
      }
      if (commandMode === "network_error") {
        throw new CloudTransportError(503, "network_error", "offline");
      }
      if (req.command.kind === "household_todo_decide" || req.command.kind === "household_todo_answer" || req.command.kind === "household_tool") {
        const todoId = String(req.command.todo_id ?? (req.command.arguments as Record<string, unknown> | undefined)?.todo_id ?? TODO_1);
        return {
          status: "committed",
          value: {
            todo_id: todoId,
            title: "Approve migration window",
            notes: "Zero-downtime index build.",
            kind: req.command.kind === "household_todo_decide" ? "approval" : "task",
            state: "done",
            version: 4,
            origin_placement: "channel",
            origin_channel_id: CHAN_1,
            decision_status: req.command.kind === "household_todo_decide" ? "approved" : null,
            offer: null,
            gate: { kind: "none" },
            updated_at: "2026-11-30T17:43:00.000Z",
          },
        } as T;
      }
      return { status: "ok" } as T;
    },
    async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
      return { unsubscribe() {} };
    },
  };

  const callbackUrl = "https://commonswarm.com/app";
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      return `${config.apiUrl}/auth/v1/authorize?provider=${provider}&redirect_to=${encodeURIComponent(redirectTo)}&code_challenge=${codeChallenge}&state=${state}`;
    },
    async exchangePkceCode(): Promise<ShellSessionTokens> {
      return {
        accessToken: `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: USER_A, session_id: "sess-1" })}.sig`,
        refreshToken: "ref-1",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_A, email: "alex@example.com", displayName: "Alex" },
      };
    },
    async verifyUser() {
      return { id: USER_A, email: "alex@example.com", displayName: "Alex" };
    },
    async refreshSession() {
      return {
        accessToken: `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: USER_A, session_id: "sess-2" })}.sig`,
        refreshToken: "ref-2",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_A, email: "alex@example.com", displayName: "Alex" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
  const accounts = new ShellAccountManager({
    config,
    goTrue,
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [callbackUrl],
  });
  const { attempt } = accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl,
  });
  await accounts.completeOAuthCallback({
    rawCallbackUrl: `${callbackUrl}?code=ok&state=${attempt.state}`,
    replaceUrl: () => {},
  });
  const connection = new ShellConnectionManager({ accounts, transport, reconnectDelayMs: 5000 });
  const controller = new WorkspaceController({ accounts, connection, generateId: () => "cmd-1" });

  await controller.openWorkspace(WS);
  // Even though `todos` was refused (Lists & docs unconfirmed), Questions loaded cleanly!
  assert.equal(controller.getState().todosRefusal, "content_consent_required");
  assert.equal(controller.getState().waitingAsksLoaded, true);
  assert.equal(controller.getState().waitingAsks.length, 2);
  assert.ok(controller.getState().waitingAskChoices[SIG_1]);

  // 1. v1 server rejecting v2 multi/Other answer returns CHOICE_ANSWER_UNSUPPORTED
  commandMode = "v1_reject";
  const unsupported = await controller.answerChoice(SIG_1, false, { optionIds: [], otherText: "Next week" });
  assert.deepEqual(unsupported, { ok: false, message: CHOICE_ANSWER_UNSUPPORTED });
  // v1 option rejected returns generic CHOICE_ANSWER_FAILED
  const failedV1 = await controller.answerChoice(SIG_1, false, { optionIds: ["opt-1"], otherText: null });
  assert.deepEqual(failedV1, { ok: false, message: CHOICE_ANSWER_FAILED });

  // 2. Answering choice optimistically removes SIG_1
  commandMode = "ok";
  const answered = await controller.answerChoice(SIG_1, false, { optionIds: ["opt-1"], otherText: null });
  assert.deepEqual(answered, { ok: true });
  assert.equal(controller.getState().waitingAsks.some((a) => a.signal_id === SIG_1), false);

  // 3. Plain ask reply sends post_signal with in_reply_to and removes SIG_2
  const replied = await controller.answerPlainAsk(SIG_2, "Yes, run it now.");
  assert.deepEqual(replied, { ok: true });
  assert.deepEqual(sentCommands.at(-1), plainAskReplyCommand(SIG_2, "Yes, run it now."));

  // 4. Inline approval guard refuses locally (0 command calls) when notesTruncated is absent or true,
  //    or note exceeds limit; explicit notesTruncated: false commits cleanly.
  const beforeApprovalGuards = sentCommands.length;
  const absentNotesApproval = await controller.decideApprovalEntry(
    { todoId: TODO_1, version: 3 },
    "approve",
  );
  assert.deepEqual(absentNotesApproval, { status: "refused", reason: "review_required" });
  const absentNotesDecline = await controller.decideApprovalEntry(
    { todoId: TODO_1, version: 3 },
    "decline",
  );
  assert.deepEqual(absentNotesDecline, { status: "refused", reason: "review_required" });
  const blockedApproval = await controller.decideApprovalEntry(
    { todoId: TODO_1, version: 3, notesTruncated: true },
    "approve",
  );
  assert.deepEqual(blockedApproval, { status: "refused", reason: "review_required" });
  const tooLongNote = await controller.decideApprovalEntry(
    { todoId: TODO_1, version: 3, notesTruncated: false },
    "approve",
    "x".repeat(TODO_DECISION_NOTE_LIMIT + 1),
  );
  assert.deepEqual(tooLongNote, { status: "refused", reason: "notes_invalid" });
  assert.equal(sentCommands.length, beforeApprovalGuards, "blocked inline approvals must make zero command calls");

  const validApproval = await controller.decideApprovalEntry(
    { todoId: TODO_1, version: 3, notesTruncated: false },
    "approve",
    "Ship it",
  );
  assert.equal(validApproval.status, "committed");
  assert.equal(sentCommands.length, beforeApprovalGuards + 1);
  assert.deepEqual(sentCommands.at(-1), {
    kind: "household_todo_decide",
    todo_id: TODO_1,
    base_version: 3,
    decision: "approve",
    note: "Ship it",
  });

  // 5. Inline offer guard refuses locally (0 command calls) when notesTruncated or offerGate is absent,
  //    notesTruncated is true, or offerGate is null; explicit notesTruncated: false + { kind: "none" }
  //    commits inline, and fromDetail: true commits after full review.
  const beforeOfferGuards = sentCommands.length;
  const offerAbsentNotes = await controller.answerOfferEntry(
    { todoId: TODO_2, offerId: OFFER_1, version: 2, offerGate: { kind: "none" } },
    "accept",
    { fromDetail: false },
  );
  assert.deepEqual(offerAbsentNotes, { status: "refused", reason: "review_required" });
  const offerAbsentGate = await controller.answerOfferEntry(
    { todoId: TODO_2, offerId: OFFER_1, version: 2, notesTruncated: false },
    "accept",
    { fromDetail: false },
  );
  assert.deepEqual(offerAbsentGate, { status: "refused", reason: "review_required" });
  const offerAbsentGateDecline = await controller.answerOfferEntry(
    { todoId: TODO_2, offerId: OFFER_1, version: 2, notesTruncated: false },
    "decline",
    { fromDetail: false },
  );
  assert.deepEqual(offerAbsentGateDecline, { status: "refused", reason: "review_required" });
  const offerNullGate = await controller.answerOfferEntry(
    { todoId: TODO_2, offerId: OFFER_1, version: 2, notesTruncated: false, offerGate: null },
    "accept",
    { fromDetail: false },
  );
  assert.deepEqual(offerNullGate, { status: "refused", reason: "review_required" });
  const blockedOffer = await controller.answerOfferEntry(
    { todoId: TODO_2, offerId: OFFER_1, version: 2, notesTruncated: true, offerGate: { kind: "none" } },
    "accept",
    { fromDetail: false },
  );
  assert.deepEqual(blockedOffer, { status: "refused", reason: "review_required" });
  assert.equal(sentCommands.length, beforeOfferGuards, "incomplete or unsafe inline offers must make zero command calls");

  const validInlineOffer = await controller.answerOfferEntry(
    { todoId: TODO_2, offerId: OFFER_1, version: 2, notesTruncated: false, offerGate: { kind: "none" } },
    "accept",
    { fromDetail: false },
  );
  assert.equal(validInlineOffer.status, "committed");
  assert.equal(sentCommands.length, beforeOfferGuards + 1);
  assert.deepEqual(sentCommands.at(-1), {
    kind: "household_todo_answer",
    todo_id: TODO_2,
    offer_id: OFFER_1,
    base_version: 2,
    answer: "accept",
  });

  const detailOffer = await controller.answerOfferEntry(
    { todoId: TODO_2, offerId: OFFER_1, version: 2, notesTruncated: true, offerGate: { kind: "none" } },
    "accept",
    { fromDetail: true },
  );
  assert.equal(detailOffer.status, "committed");
  assert.equal(sentCommands.length, beforeOfferGuards + 2);
  assert.deepEqual(sentCommands.at(-1), {
    kind: "household_todo_answer",
    todo_id: TODO_2,
    offer_id: OFFER_1,
    base_version: 2,
    answer: "accept",
  });

  // 6. Transport failure returns refused cleanly without throwing
  commandMode = "network_error";
  const netFail = await controller.markWaitingTodoDone({ todoId: TODO_1, version: 3 });
  assert.deepEqual(netFail, { status: "refused", reason: "network_error" });

  controller.destroy();
});

test("todo reassignment rules, party labels, refusal messages, and WorkspaceController.assignTodo flows", async () => {
  const openTask = makeTodoItem(TODO_1, {
    kind: "task",
    state: "open",
    version: 3,
    assignee: { kind: "agent", id: AGENT_1, label: "Builder" },
  });
  const doingTask = makeTodoItem(TODO_1, { kind: "task", state: "doing", version: 4 });
  const doneTask = makeTodoItem(TODO_1, { kind: "task", state: "done", version: 5 });
  const openApprovalForA = makeTodoItem(TODO_2, {
    kind: "approval",
    state: "open",
    version: 2,
    assignee: { kind: "user", id: USER_A, label: "Alex" },
  });
  const openApprovalForB = makeTodoItem(TODO_2, {
    kind: "approval",
    state: "open",
    version: 2,
    assignee: { kind: "user", id: USER_B, label: "Sam" },
  });

  // 1. Authorization & eligibility helpers match src/protocol/household-todos.ts
  assert.equal(canAssignTodo(openTask, USER_A, "member"), true);
  assert.equal(canAssignTodo(doingTask, USER_A, "member"), true);
  assert.equal(canAssignTodo(doneTask, USER_A, "owner"), false);
  assert.equal(canAssignTodo(openTask, null, "owner"), false);
  assert.equal(canAssignTodo(openApprovalForA, USER_A, "member"), true, "current decider may reassign approval");
  assert.equal(canAssignTodo(openApprovalForB, USER_A, "member"), false, "non-decider member may not reassign approval");
  assert.equal(canAssignTodo(openApprovalForB, USER_A, "admin"), true, "admin may reassign approval");
  assert.equal(canAssignTodo(openApprovalForB, USER_A, "owner"), true, "owner may reassign approval");
  assert.equal(canAssignTodo({ ...openApprovalForA, decisionStatus: "approved" }, USER_A, "owner"), false);

  const members = [
    { userId: USER_A, displayName: "Alex" },
    { userId: USER_B, displayName: "Sam" },
  ];
  const agents = [
    { principalId: AGENT_1, name: "Builder", ownerUserId: USER_A },
    { principalId: "00000000-0000-4000-8000-0000000000a2", name: "Scout", ownerUserId: USER_B },
  ];
  assert.equal(canStartNowForAssignee({ kind: "agent", id: AGENT_1 }, agents, USER_A), true);
  assert.equal(canStartNowForAssignee({ kind: "agent", id: AGENT_1 }, agents, USER_B), false);
  assert.equal(canStartNowForAssignee({ kind: "user", id: USER_A }, agents, USER_A), false);
  assert.equal(canStartNowForAssignee(null, agents, USER_A), false);

  assert.equal(resolveTodoPartyLabel({ kind: "user", id: USER_B }, members, agents), "Sam");
  assert.equal(resolveTodoPartyLabel({ kind: "agent", id: AGENT_1 }, members, agents), "Builder");
  assert.equal(resolveTodoPartyLabel({ kind: "agent", id: "00000000-0000-4000-8000-0000000000ff", label: "RetiredBot" }, members, agents), "RetiredBot");
  assert.equal(resolveTodoPartyLabel(null, members, agents), null);

  assert.match(todoRefusalMessage("assignee_not_member"), /not in this workspace/i);
  assert.match(todoRefusalMessage("assignee_removed"), /removed/i);
  assert.match(todoRefusalMessage("human_confirmation_required"), /signed-in person/i);
  assert.match(todoRefusalMessage("offer_pending_frozen"), /pending request/i);

  // 2. WorkspaceController.assignTodo wire contract, optimistic concurrency conflict, and waiting queue pruning
  const sentCommands: Record<string, unknown>[] = [];
  let assignResponseMode: "commit" | "conflict" = "commit";
  const REMOVED_AGENT = "00000000-0000-4000-8000-0000000000aa";
  const waitingRows: WaitingTodoEntry[] = [
    makeWaitingTodo(TODO_1, {
      reason: "agent_removed",
      kind: "task",
      agent_id: REMOVED_AGENT,
      version: 3,
    }),
    makeWaitingTodo(TODO_2, {
      reason: "assigned",
      kind: "approval",
      version: 2,
    }),
  ];

  const transport: EnvironmentTransportPort = {
    getCapabilities: (): EnvironmentCapabilities => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: false,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    async connect() {},
    async disconnect() {},
    async read<T>(_pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> {
      if (req.resource === "workspaces") return { workspaces: [{ workspace_id: WS, name: "Main", role: "owner" }] } as T;
      if (req.resource === "waiting_todos") {
        return {
          queue: {
            workspace_id: WS,
            generated_at: "2026-12-02T16:00:00.000Z",
            total: waitingRows.length,
            truncated: false,
            todos: [...waitingRows],
          },
        } as T;
      }
      if (req.resource === "household") {
        const tool = (req.payload as { tool?: string } | undefined)?.tool;
        if (tool === "todo_list") {
          return {
            status: "ok",
            todos: [
              {
                todo_id: TODO_1,
                version: 3,
                kind: "task",
                title: "Recover orphaned task",
                notes: "",
                state: "open",
                assignee: { kind: "agent", id: REMOVED_AGENT },
                gate: { kind: "none" },
                offer: null,
              },
              {
                todo_id: TODO_2,
                version: 2,
                kind: "approval",
                title: "Approve release",
                notes: "",
                state: "open",
                assignee: { kind: "user", id: USER_A },
                gate: { kind: "none" },
                offer: null,
              },
            ],
          } as T;
        }
      }
      return {} as T;
    },
    async command<T>(_pinned: PinnedAccountContext, req: TransportCommandRequest): Promise<T> {
      sentCommands.push(req.command);
      const args = (req.command.arguments ?? {}) as Record<string, unknown>;
      const todoId = String(args.todo_id ?? TODO_1);
      if (assignResponseMode === "conflict") {
        return {
          status: "conflict",
          current: {
            todo_id: todoId,
            version: 9,
            kind: "task",
            title: "Recover orphaned task",
            notes: "Updated concurrently",
            state: "open",
            assignee: { kind: "user", id: USER_B },
            gate: { kind: "none" },
            offer: null,
          },
        } as T;
      }
      const idx = waitingRows.findIndex((row) => row.todo_id === todoId);
      if (idx >= 0) waitingRows.splice(idx, 1);
      return {
        status: "committed",
        value: {
          todo_id: todoId,
          version: Number(args.base_version) + 1,
          kind: todoId === TODO_2 ? "approval" : "task",
          title: todoId === TODO_2 ? "Approve release" : "Recover orphaned task",
          notes: "",
          state: "open",
          assignee: args.to ?? null,
          gate: { kind: "none" },
          offer: null,
        },
      } as T;
    },
    async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
      return { unsubscribe() {} };
    },
  };

  const callbackUrl = "https://commonswarm.com/app";
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      return `${config.apiUrl}/auth/v1/authorize?provider=${provider}&redirect_to=${encodeURIComponent(redirectTo)}&code_challenge=${codeChallenge}&state=${state}`;
    },
    async exchangePkceCode(): Promise<ShellSessionTokens> {
      return {
        accessToken: `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: USER_A, session_id: "sess-1" })}.sig`,
        refreshToken: "ref-1",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_A, email: "alex@example.com", displayName: "Alex" },
      };
    },
    async verifyUser() {
      return { id: USER_A, email: "alex@example.com", displayName: "Alex" };
    },
    async refreshSession() {
      return {
        accessToken: `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: USER_A, session_id: "sess-2" })}.sig`,
        refreshToken: "ref-2",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_A, email: "alex@example.com", displayName: "Alex" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
  const accounts = new ShellAccountManager({
    config,
    goTrue,
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [callbackUrl],
  });
  const { attempt } = accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl,
  });
  await accounts.completeOAuthCallback({
    rawCallbackUrl: `${callbackUrl}?code=ok&state=${attempt.state}`,
    replaceUrl: () => {},
  });
  let idSeq = 0;
  const connection = new ShellConnectionManager({ accounts, transport, reconnectDelayMs: 5000 });
  const controller = new WorkspaceController({ accounts, connection, generateId: () => `reassign-${++idSeq}` });

  await controller.openWorkspace(WS);
  assert.equal(controller.getState().waitingTodos.length, 2);

  // Local guards refuse invalid targets with 0 network calls.
  assert.deepEqual(
    await controller.assignTodo(doneTask, { to: { kind: "user", id: USER_B } }),
    { status: "refused", reason: "invalid_transition" },
  );
  assert.deepEqual(
    await controller.assignTodo(openApprovalForA, { to: null }),
    { status: "refused", reason: "invalid_transition" },
  );
  assert.deepEqual(
    await controller.assignTodo(openApprovalForA, { to: { kind: "agent", id: AGENT_1 } }),
    { status: "refused", reason: "invalid_transition" },
  );
  assert.deepEqual(
    await controller.assignTodo(openApprovalForA, { to: { kind: "user", id: USER_B }, start: "now" }),
    { status: "refused", reason: "invalid_transition" },
  );
  assert.deepEqual(
    await controller.assignTodo({ ...openApprovalForA, decisionStatus: "approved" }, { to: { kind: "user", id: USER_B } }),
    { status: "refused", reason: "approval_decided_frozen" },
  );
  assert.equal(sentCommands.length, 0, "local guards must send zero commands");

  // Reassigning orphaned task off removed agent sends exact base_version + start:"now" and prunes agent_removed entry.
  const reassignedTask = await controller.assignTodo(openTask, {
    to: { kind: "agent", id: AGENT_1 },
    start: "now",
  });
  assert.equal(reassignedTask.status, "committed");
  assert.deepEqual(sentCommands.at(-1), {
    kind: "household_tool",
    tool: "todo_assign",
    arguments: {
      seat: "seat_0000000000000000000000",
      request_id: "reassign-1",
      todo_id: TODO_1,
      base_version: 3,
      to: { kind: "agent", id: AGENT_1 },
      start: "now",
    },
  });
  assert.equal(
    controller.getState().waitingTodos.some((entry) => entry.todo_id === TODO_1),
    false,
    "agent_removed entry must clear once reassigned off the removed agent",
  );

  // Reassigning approval away from signed-in decider sends exact base_version and prunes assigned entry.
  const reassignedApproval = await controller.assignTodo(openApprovalForA, {
    to: { kind: "user", id: USER_B },
  });
  assert.equal(reassignedApproval.status, "committed");
  assert.deepEqual(sentCommands.at(-1), {
    kind: "household_tool",
    tool: "todo_assign",
    arguments: {
      seat: "seat_0000000000000000000000",
      request_id: "reassign-2",
      todo_id: TODO_2,
      base_version: 2,
      to: { kind: "user", id: USER_B },
    },
  });
  assert.equal(
    controller.getState().waitingTodos.some((entry) => entry.todo_id === TODO_2),
    false,
    "assigned waiting entry must clear when reassigned to another person",
  );

  // Optimistic concurrency conflict refreshes todo state to server's current version (v9).
  assignResponseMode = "conflict";
  const conflicted = await controller.assignTodo(openTask, { to: null });
  assert.equal(conflicted.status, "conflict");
  assert.equal(conflicted.current?.version, 9);
  assert.equal(controller.getState().todos.find((t) => t.todoId === TODO_1)?.version, 9);

  controller.destroy();
});

test("reassignment uses the reviewed version, including waiting rows outside the to-do list", async () => {
  const current = makeTodoItem(TODO_1, { version: 7 });
  const older = { ...current, version: 6 };
  assert.equal(await assignmentSnapshot(TODO_1, 7, current, () => assert.fail("unneeded read")), current);
  for (const cached of [older, null]) {
    assert.equal(await assignmentSnapshot(TODO_1, 7, cached, async (id) => {
      assert.equal(id, TODO_1);
      return current;
    }), current);
  }
  for (const invalid of [null, older, { ...current, version: NaN }, { ...current, todoId: TODO_2 }]) {
    assert.equal(await assignmentSnapshot(TODO_1, 7, null, async () => invalid), null);
  }
});
