import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import type {
  ChannelRecord,
  DecisionAsk,
  WaitingTodoEntry,
} from "../packages/contracts/src/index.ts";
import {
  askBelongsToChannel,
  waitingForChannelView,
  waitingTodoBelongsToChannel,
} from "../packages/runtime/src/index.ts";

const SHELL_ROOT = resolve(import.meta.dirname, "..");

function makeChannel(overrides: Partial<ChannelRecord> & { channelId: string; slug: string }): ChannelRecord {
  return {
    name: overrides.slug,
    conversationId: null,
    isGeneral: false,
    isPrivate: false,
    archivedAt: null,
    unreadCount: 0,
    ...overrides,
  };
}

function makeAsk(overrides: Partial<DecisionAsk> & { signal_id: string }): DecisionAsk {
  return {
    workspace_id: "ws-1",
    body: "Need a decision",
    created_at: "2026-12-03T18:00:00.000Z",
    from: { kind: "agent", id: "agent-1", name: "Builder" },
    conversation_id: null,
    conversation_kind: null,
    reraised: null,
    ...overrides,
  };
}

function makeWaitingTodo(overrides: Partial<WaitingTodoEntry> & { todo_id: string }): WaitingTodoEntry {
  return {
    title: "Approve release",
    state: "open",
    due_on: null,
    reason: "approval_requested",
    agent_id: "agent-1",
    state_at: "2026-12-03T18:00:00.000Z",
    placement: "workspace",
    channel_id: null,
    conversation_id: null,
    ...overrides,
  };
}

test("waitingForChannelView filters asks and to-dos strictly to the active named channel", () => {
  const launch = makeChannel({
    channelId: "ch-Launch",
    slug: "launch-plan",
    conversationId: "conv-Launch",
  });
  const billing = makeChannel({
    channelId: "ch-billing",
    slug: "billing-migration",
    conversationId: "conv-billing",
  });

  const askByChannelId = makeAsk({ signal_id: "a1", conversation_id: "CH-LAUNCH", conversation_kind: "public_channel" });
  const askLegacyNoKind = makeAsk({ signal_id: "a2", conversation_id: "conv-launch", conversation_kind: null });
  const askWrongVisibility = makeAsk({ signal_id: "a-priv", conversation_id: "conv-launch", conversation_kind: "private_channel" });
  const askOtherChannel = makeAsk({ signal_id: "a3", conversation_id: "ch-billing", conversation_kind: "public_channel" });
  const askGeneral = makeAsk({ signal_id: "a4", conversation_id: "conv-general", conversation_kind: "general" });
  const askDm = makeAsk({ signal_id: "a5", conversation_id: "conv-launch", conversation_kind: "dm" });
  const askGroupDm = makeAsk({ signal_id: "a6", conversation_id: "ch-launch", conversation_kind: "group_dm" });

  const todoMatch = makeWaitingTodo({ todo_id: "t1", placement: "channel", channel_id: "ch-launch" });
  const todoBothAgree = makeWaitingTodo({
    todo_id: "t1b",
    placement: "channel",
    channel_id: "CH-LAUNCH",
    conversation_id: "conv-launch",
  });
  const todoContradictConv = makeWaitingTodo({
    todo_id: "t-bad-conv",
    placement: "channel",
    channel_id: "ch-launch",
    conversation_id: "conv-billing",
  });
  const todoContradictChan = makeWaitingTodo({
    todo_id: "t-bad-chan",
    placement: "channel",
    channel_id: billing.channelId,
    conversation_id: "conv-launch",
  });
  const todoNoIds = makeWaitingTodo({ todo_id: "t-empty", placement: "channel", channel_id: null, conversation_id: null });
  const todoOther = makeWaitingTodo({ todo_id: "t2", placement: "channel", channel_id: billing.channelId });
  const todoGeneral = makeWaitingTodo({ todo_id: "t3", placement: "general" });
  const todoWorkspace = makeWaitingTodo({ todo_id: "t4", placement: "workspace", channel_id: "ch-launch" });
  const todoDm = makeWaitingTodo({ todo_id: "t5", placement: "dm", conversation_id: "conv-launch" });

  const slice = waitingForChannelView(
    launch,
    [askByChannelId, askLegacyNoKind, askWrongVisibility, askOtherChannel, askGeneral, askDm, askGroupDm],
    [
      todoMatch,
      todoBothAgree,
      todoContradictConv,
      todoContradictChan,
      todoNoIds,
      todoOther,
      todoGeneral,
      todoWorkspace,
      todoDm,
    ],
  );

  assert.deepEqual(slice.asks.map((a) => a.signal_id), ["a1", "a2"]);
  assert.deepEqual(slice.todos.map((t) => t.todo_id), ["t1", "t1b"]);
  assert.equal(slice.count, 4);

  assert.equal(askBelongsToChannel(askDm, launch), false);
  assert.equal(askBelongsToChannel(askWrongVisibility, launch), false);
  assert.equal(waitingTodoBelongsToChannel(todoContradictConv, launch), false);
  assert.equal(waitingTodoBelongsToChannel(todoContradictChan, launch), false);
  assert.equal(waitingTodoBelongsToChannel(todoWorkspace, launch), false);

  // Private channel accepts private_channel and rejects public_channel even with matching ID.
  const privateChannel = makeChannel({
    channelId: "ch-secret",
    slug: "hiring",
    conversationId: "conv-secret",
    isPrivate: true,
  });
  assert.equal(
    askBelongsToChannel(makeAsk({ signal_id: "p1", conversation_id: "conv-secret", conversation_kind: "private_channel" }), privateChannel),
    true,
  );
  assert.equal(
    askBelongsToChannel(makeAsk({ signal_id: "p2", conversation_id: "conv-secret", conversation_kind: "public_channel" }), privateChannel),
    false,
  );
});

test("waitingForChannelView scopes #general strictly and rejects contradictory scope fields", () => {
  const general = makeChannel({
    channelId: "ch-general",
    slug: "general",
    conversationId: "conv-general",
    isGeneral: true,
  });

  const askGeneralLegacyNoId = makeAsk({ signal_id: "g1", conversation_id: null, conversation_kind: "general" });
  const askGeneralMatchingId = makeAsk({ signal_id: "g2", conversation_id: "CONV-GENERAL", conversation_kind: "general" });
  const askGeneralLegacyNoKind = makeAsk({ signal_id: "g3", conversation_id: "CONV-GENERAL", conversation_kind: null });
  const askGeneralMismatchedId = makeAsk({ signal_id: "g-bad-id", conversation_id: "conv-other", conversation_kind: "general" });
  const askDmCollidingId = makeAsk({ signal_id: "g-bad-dm", conversation_id: "conv-general", conversation_kind: "dm" });
  const askGroupDmCollidingId = makeAsk({ signal_id: "g-bad-gdm", conversation_id: "conv-general", conversation_kind: "group_dm" });
  const askChannelCollidingId = makeAsk({ signal_id: "g-bad-ch", conversation_id: "conv-general", conversation_kind: "public_channel" });
  const askNamedChannel = makeAsk({ signal_id: "c1", conversation_id: "ch-launch", conversation_kind: "public_channel" });

  const todoGeneralLegacy = makeWaitingTodo({ todo_id: "tg1", placement: "general", channel_id: null, conversation_id: null });
  const todoGeneralMatchingConv = makeWaitingTodo({ todo_id: "tg2", placement: "general", conversation_id: "CONV-GENERAL" });
  const todoGeneralMismatchedConv = makeWaitingTodo({ todo_id: "tg-bad-conv", placement: "general", conversation_id: "conv-other" });
  const todoGeneralMismatchedChan = makeWaitingTodo({ todo_id: "tg-bad-chan", placement: "general", channel_id: "ch-launch" });
  const todoDmCollidingId = makeWaitingTodo({ todo_id: "td-bad", placement: "dm", conversation_id: "conv-general" });
  const todoGroupDmCollidingId = makeWaitingTodo({ todo_id: "tgdm-bad", placement: "group_dm", conversation_id: "conv-general" });
  const todoWorkspaceCollidingId = makeWaitingTodo({ todo_id: "tw-bad", placement: "workspace", conversation_id: "conv-general" });
  const todoChannelCollidingId = makeWaitingTodo({ todo_id: "tc-bad", placement: "channel", channel_id: "ch-general" });

  const slice = waitingForChannelView(
    general,
    [
      askGeneralLegacyNoId,
      askGeneralMatchingId,
      askGeneralLegacyNoKind,
      askGeneralMismatchedId,
      askDmCollidingId,
      askGroupDmCollidingId,
      askChannelCollidingId,
      askNamedChannel,
    ],
    [
      todoGeneralLegacy,
      todoGeneralMatchingConv,
      todoGeneralMismatchedConv,
      todoGeneralMismatchedChan,
      todoDmCollidingId,
      todoGroupDmCollidingId,
      todoWorkspaceCollidingId,
      todoChannelCollidingId,
    ],
  );

  assert.deepEqual(slice.asks.map((a) => a.signal_id), ["g1", "g2", "g3"]);
  assert.deepEqual(slice.todos.map((t) => t.todo_id), ["tg1", "tg2"]);
  assert.equal(slice.count, 5);
});

test("Channel Waiting header trigger, pane tab, shared card reuse, and token hygiene stay wired", () => {
  const appSource = readFileSync(resolve(SHELL_ROOT, "apps/web/src/App.tsx"), "utf8");
  const paneSource = readFileSync(resolve(SHELL_ROOT, "apps/web/src/chat/ChannelContextPane.tsx"), "utf8");
  const paneCss = readFileSync(resolve(SHELL_ROOT, "apps/web/src/styles/channel-pane.css"), "utf8");

  assert.match(appSource, /data-channel-open-waiting=""/);
  assert.match(appSource, /toggleChannelPaneTab\("waiting"\)/);
  assert.match(appSource, /channelWaiting=\{channelWaitingData\}/);

  assert.match(paneSource, /export type ChannelContextTab = "waiting" \| "files" \| "brain" \| "access";/);
  assert.match(paneSource, /data-channel-tab="waiting"/);
  assert.match(paneSource, /data-channel-pane-waiting=""/);
  assert.match(paneSource, /data-channel-open-queue=""/);
  assert.match(paneSource, /<AskCard\b/);
  assert.match(paneSource, /<WaitingTodoCard\b/);
  assert.match(paneSource, /tone="dashed"/);

  // Zero invented hex colors in channel-pane.css; lime badge uses Yulan v2 semantic tokens.
  assert.doesNotMatch(paneCss, /#[0-9a-fA-F]{3,8}\b/);
  assert.match(paneCss, /var\(--yv-lime-400\)/);
  assert.match(paneCss, /var\(--yv-lime-ink\)/);
});
