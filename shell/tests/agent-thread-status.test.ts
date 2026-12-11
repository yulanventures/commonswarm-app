/**
 * Live work status and provider of an agent row.
 *
 * The engine decides the status and the roster names the model. These tests hold the two
 * promises the row makes: an unknown status is never renamed, and an unknown provider gets no
 * icon.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  AGENT_THREAD_WORK_LABELS,
  agentHostStatusIndicator,
  agentProviderLabel,
  agentThreadStatusIndicator,
  agentThreadUnavailableIndicator,
  agentThreadWorkStateFromEngineLabel,
  resolveAgentProviderKind,
  resolveSidebarDirectMessages,
  type AgentProviderKind,
  type AgentThreadWorkState,
} from "../packages/runtime/src/index.ts";
import type { AgentSeatRecord } from "../packages/contracts/src/index.ts";

test("the engine's status wording maps to one work state each, whatever its case", () => {
  const cases: ReadonlyArray<readonly [string, AgentThreadWorkState]> = [
    ["Pending Approval", "approval"],
    ["Awaiting Input", "input"],
    ["Guest Request", "guest_request"],
    ["Working", "working"],
    ["Connecting", "connecting"],
    ["Reconnecting", "reconnecting"],
    ["Offline", "offline"],
    ["Waiting", "waiting"],
    ["Failed", "failed"],
    ["Plan Ready", "plan_ready"],
    ["Completed", "done"],
  ];
  for (const [label, state] of cases) {
    assert.equal(agentThreadWorkStateFromEngineLabel(label), state, label);
    assert.equal(agentThreadWorkStateFromEngineLabel(`  ${label.toUpperCase()} `), state, label);
  }
  // Every state has wording, so none is reachable only by accident.
  assert.deepEqual(new Set(cases.map(([, state]) => state)), new Set(Object.keys(AGENT_THREAD_WORK_LABELS)));
});

test("status wording this build does not know is not renamed", () => {
  for (const label of ["Compacting", "", "work", "Working hard", null, undefined]) {
    assert.equal(agentThreadWorkStateFromEngineLabel(label), null, String(label));
  }
});

test("each work state draws with the row's own status vocabulary", () => {
  const needsYou: AgentThreadWorkState[] = ["approval", "input", "guest_request", "failed"];
  const quiet: AgentThreadWorkState[] = ["connecting", "reconnecting", "offline"];
  const ready: AgentThreadWorkState[] = ["waiting", "plan_ready", "done"];
  for (const state of needsYou) {
    const indicator = agentThreadStatusIndicator(state, "Mac mini");
    assert.equal(indicator.tone, "needs-you", state);
    assert.equal(indicator.attention, true, state);
    assert.equal(indicator.shape, "diamond", state);
    assert.equal(indicator.inlineLabel, AGENT_THREAD_WORK_LABELS[state]);
    assert.match(indicator.detail, /Mac mini/);
  }
  for (const state of quiet) {
    const indicator = agentThreadStatusIndicator(state, "Mac mini");
    assert.equal(indicator.tone, "offline", state);
    assert.equal(indicator.attention, false, state);
    assert.equal(indicator.kind, "not_listening", state);
  }
  for (const state of ready) {
    const indicator = agentThreadStatusIndicator(state);
    assert.equal(indicator.tone, "ready", state);
    assert.equal(indicator.attention, false, state);
    assert.equal(indicator.pulse, false, state);
  }
  const working = agentThreadStatusIndicator("working", "Mac mini");
  assert.deepEqual(
    { kind: working.kind, tone: working.tone, pulse: working.pulse, attention: working.attention, label: working.inlineLabel },
    { kind: "working", tone: "working", pulse: true, attention: false, label: "Working" },
  );
  assert.equal(working.detail, "Working on Mac mini");
  assert.equal(agentThreadStatusIndicator("working").detail, "Working");
  assert.equal(agentThreadStatusIndicator("offline", "Mac mini").detail, "Mac mini is offline");
  assert.equal(agentThreadStatusIndicator("offline").detail, "Offline");
});

test("a host that needs the person asks on the agent's row; one only the host can fix stays quiet", () => {
  const pair = agentHostStatusIndicator({ hostLabel: "Mac mini", presenceLabel: "Pair host", needsPerson: true });
  assert.equal(pair.tone, "needs-you");
  assert.equal(pair.attention, true);
  assert.equal(pair.inlineLabel, "Pair host");
  assert.equal(pair.detail, "Mac mini: Pair host");
  assert.equal(pair.action, "pair");

  const waiting = agentHostStatusIndicator({ hostLabel: "Mac mini", presenceLabel: "Waiting for host", needsPerson: false });
  assert.equal(waiting.tone, "offline");
  assert.equal(waiting.attention, false);
  assert.equal(waiting.inlineLabel, "Waiting for host");
  assert.equal(waiting.action, undefined);
});

test("a local thread that cannot be opened says so", () => {
  const named = agentThreadUnavailableIndicator("This Mac");
  assert.equal(named.inlineLabel, "Unavailable");
  assert.equal(named.attention, true);
  assert.equal(named.detail, "The thread on This Mac is unavailable");
  assert.equal(agentThreadUnavailableIndicator().detail, "The thread is unavailable");
});

test("a model string maps to the provider that runs it by its leading word", () => {
  const cases: ReadonlyArray<readonly [string, AgentProviderKind]> = [
    ["claude-fable-5-2", "claudeAgent"],
    ["Claude Opus 5.5", "claudeAgent"],
    ["fable-5", "claudeAgent"],
    ["opus", "claudeAgent"],
    ["sonnet-5.5", "claudeAgent"],
    ["haiku", "claudeAgent"],
    ["anthropic/claude-opus-4-6", "claudeAgent"],
    ["gpt-5.4", "codex"],
    ["GPT 5.2 Codex", "codex"],
    ["codex", "codex"],
    ["o3", "codex"],
    ["o4-mini", "codex"],
    ["openai/gpt-5", "codex"],
    ["gemini 3 pro", "antigravity"],
    ["antigravity", "antigravity"],
    ["grok-4", "cursor"],
    ["cursor", "cursor"],
    ["muse-spark", "muse"],
    ["opencode", "opencode"],
    ["kiro", "kiro"],
    ["pi", "pi"],
  ];
  for (const [model, kind] of cases) assert.equal(resolveAgentProviderKind(model), kind, model);
});

test("a model string that names no known provider gets no provider", () => {
  for (const model of [
    "",
    "   ",
    "llama-4",
    "mistral-large",
    "custom-model",
    // A known word later in the text, or inside another word, is not the provider.
    "my-claude-wrapper",
    "pilot",
    "opusculum",
    "geminiish",
    "o2",
    "grokking",
    null,
    undefined,
  ]) {
    assert.equal(resolveAgentProviderKind(model), null, String(model));
  }
});

test("the first text that names a provider wins, and a provider/model pair is read provider first", () => {
  assert.equal(resolveAgentProviderKind(null, "unknown", "gpt-5"), "codex");
  assert.equal(resolveAgentProviderKind("codex", "claude-opus"), "codex");
  assert.equal(resolveAgentProviderKind("cursor/claude-sonnet"), "cursor");
  assert.equal(resolveAgentProviderKind("openrouter/claude-sonnet"), "claudeAgent");
  assert.equal(resolveAgentProviderKind(), null);
});

test("every provider has a display name", () => {
  const kinds: AgentProviderKind[] = ["claudeAgent", "codex", "antigravity", "cursor", "muse", "opencode", "kiro", "pi"];
  const labels = kinds.map(agentProviderLabel);
  assert.equal(new Set(labels).size, kinds.length);
  for (const label of labels) assert.ok(label.trim().length > 0);
  assert.equal(agentProviderLabel("claudeAgent"), "Claude");
  assert.equal(agentProviderLabel("codex"), "Codex");
});

test("an agent row takes its provider from the roster model unless a live thread already named one", () => {
  const seat = (principalId: string, name: string, model: string | null): AgentSeatRecord => ({
    principalId,
    name,
    ownerUserId: "user-owner",
    model,
    transport: "hosted_mcp",
    turnOnly: false,
  });
  const result = resolveSidebarDirectMessages({
    conversations: [],
    roster: [
      seat("a-claude", "Claude Agent", "claude-fable-5-2"),
      seat("a-gpt", "GPT Agent", "gpt-5.4"),
      seat("a-unknown", "Unknown Agent", "llama-4"),
      seat("a-none", "No Model Agent", null),
      seat("a-live", "Live Agent", "claude-fable-5-2"),
    ],
    members: [],
    viewerUserId: "user-owner",
    agentDetailFor: (principalId) =>
      principalId === "a-live"
        ? { agentKind: "thread", modelLabel: "GPT 5.4", providerKind: "codex", providerLabel: "Work Codex" }
        : null,
  });
  const detailOf = (principalId: string) =>
    [...result.unread, ...result.other].find((item) => item.principalId === principalId)?.agentDetail;

  assert.equal(detailOf("a-claude")?.providerKind, "claudeAgent");
  assert.equal(detailOf("a-claude")?.providerLabel, "Claude");
  assert.equal(detailOf("a-gpt")?.providerKind, "codex");
  // No provider is invented for a model this build does not know, or for no model at all.
  assert.equal(detailOf("a-unknown")?.providerKind, undefined);
  assert.equal(detailOf("a-unknown")?.providerLabel, undefined);
  assert.equal(detailOf("a-none")?.providerKind, undefined);
  // The live thread's provider is the truth; the roster model does not overrule it.
  assert.equal(detailOf("a-live")?.providerKind, "codex");
  assert.equal(detailOf("a-live")?.providerLabel, "Work Codex");
});
