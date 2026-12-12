import assert from "node:assert/strict";
import { PreviewTabs } from "../../src/host/broker/stock-preview-rpc.ts";
import { PreviewHandles } from "../../src/host/broker/stock-preview.ts";
import { createRequire } from "node:module";
import test from "node:test";

import {
  STOCK_SIDE_CHAT_LIMIT, STOCK_SIDE_CHAT_WRITE_TYPES, stockCommand, stockCommandCanRun, stockThreadContextId,
} from "../../src/host/broker/stock-commands.ts";
import {
  admitLocalOwnerThreadFamily, cleanStockValue, isAdmittedSideChat, isStockSideChatLineage, scopedHistoryItems,
  scopedProjection, scopedRpcInput, scopedShell, scopedStreamItem, scopedThread, scopedTurnItem, stockDisposition,
  stockHttpRequest, STOCK_SIDE_CHAT_READ_METHODS, type StockBinding, type StockScopeContext,
} from "../../src/host/broker/stock-scope.ts";
import { OrchestrationV2ShellStreamItem } from "../packages/upstream-orchestration/src/generated/contracts/orchestrationV2.ts";
import { ThreadContextRecord } from "../packages/upstream-orchestration/src/generated/contracts/composerContext.ts";
import {
  threadContextRecord, toKindScopedComposerContextId,
} from "../packages/upstream-orchestration/src/generated/shared/composerContextReferences.ts";

const upstreamRequire = createRequire(new URL("../packages/upstream-orchestration/package.json", import.meta.url));
const { decodeUnknownSync } = await import(upstreamRequire.resolve("effect/Schema"));

const threadA = "thread:project:11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222";
const sideChat = "thread:project:11111111-1111-4111-8111-111111111111:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const otherSideChat = "thread:project:11111111-1111-4111-8111-111111111111:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const subagent = "thread:project:11111111-1111-4111-8111-111111111111:cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const otherSeat = "thread:project:11111111-1111-4111-8111-111111111111:dddddddd-dddd-4ddd-8ddd-dddddddddddd";
const projectA = "project-a";
const date = "2026-12-08T00:00:00Z";
const secret = "side-chat-secret-canary-unique";

const ownerScope: StockBinding = {
  ownerId: "owner", workspaceId: "workspace-a", seatId: "seat-a", projectId: projectA, threadId: threadA,
  engineId: "local", deviceId: "device-a", deviceGeneration: 1, bindingId: "binding-a", epoch: 1,
  role: "owner", canWrite: true, localOwner: true, keyId: "local-key", runtimeCeiling: "approval-required",
  provider: "codex", allowedProviders: ["codex"],
};
const relayedScope: StockBinding = { ...ownerScope, localOwner: false };
const clean = (value: unknown) => cleanStockValue(value, ownerScope, (text) => text.includes(secret));

const row = (id: string, extra: Record<string, unknown> = {}) => ({
  createdBy: "user", creationSource: "web", id, projectId: projectA, title: "Row " + id.slice(-4),
  providerInstanceId: "codex", modelSelection: { instanceId: "codex", model: "gpt-5.4" },
  runtimeMode: "approval-required", interactionMode: "default", branch: null, worktreePath: null,
  activeProviderThreadId: null, latestRunId: null, activeRunId: null, status: "idle", latestUserMessageAt: null,
  hasActionableProposedPlan: false, providerInstanceHistory: [], itemCount: 0, visibleItemCount: 0,
  createdAt: date, updatedAt: date, archivedAt: null, settledOverride: null, settledAt: null, lastVisitedAt: null,
  deletedAt: null, forkedFrom: null,
  ...extra,
});
const sideChatLineage = { parentThreadId: threadA, rootThreadId: threadA, relationshipToParent: "fork", sideChat: true };
const boundRow = row(threadA, { lineage: { parentThreadId: null, rootThreadId: threadA, relationshipToParent: null } });
const sideChatRow = row(sideChat, { lineage: sideChatLineage });
const subagentRow = row(subagent, {
  lineage: { parentThreadId: threadA, rootThreadId: threadA, relationshipToParent: "subagent" },
});

const fork = (extra: Record<string, unknown> = {}) => ({
  type: "thread.fork", commandId: "cmd-fork-1", createdBy: "user", creationSource: "web",
  sourceThreadId: threadA, targetThreadId: sideChat, sourcePoint: { type: "latest_stable" }, sideChat: true,
  title: "Side chat", ...extra,
});
const mergeBack = (extra: Record<string, unknown> = {}) => ({
  type: "thread.merge_back", commandId: "cmd-merge-1", createdBy: "user", creationSource: "web",
  sourceThreadId: sideChat, targetThreadId: threadA, sourcePoint: { type: "run", runId: "run-side-1" }, ...extra,
});
const owner = { localOwner: true } as const;

test("side chat writes are a fixed set of eleven and the cap is eight", () => {
  assert.deepEqual([...STOCK_SIDE_CHAT_WRITE_TYPES].sort(), [
    "message.dispatch", "run.interrupt", "runtime-request.respond", "thread.archive", "thread.delete",
    "thread.interaction-mode.set", "thread.model-selection.set", "thread.runtime-mode.set", "thread.stop",
    "thread.user-input.dismiss", "thread.visit",
  ]);
  assert.equal(STOCK_SIDE_CHAT_LIMIT, 8);
  for (const type of ["thread.fork", "thread.merge_back", "thread.delete"]) {
    assert.equal(stockDisposition("event", `orchestrationV2.ts:${type}`), "scoped_write", type);
  }
  for (const held of ["thread.create", "thread.deleted", "delegated_task.request"]) {
    assert.equal(stockDisposition("event", `orchestrationV2.ts:${held}`), "unavailable", held);
  }
  assert.equal(stockDisposition("rpc", "orchestration.launchThread"), "unavailable");
});

test("a side chat fork from the local owner is rebuilt field by field and re-sanitizes to itself", () => {
  const expected = {
    type: "thread.fork", commandId: "cmd-fork-1", createdBy: "user", creationSource: "web",
    sourceThreadId: threadA, targetThreadId: sideChat, sourcePoint: { type: "latest_stable" }, sideChat: true,
    title: "Side chat",
  };
  const built = stockCommand(fork({ creationSource: "desktop", title: "  Side chat  " }), threadA, "approval-required",
    () => false, owner);
  assert.deepEqual(built, expected);
  assert.deepEqual(stockCommand(built, threadA, "approval-required", () => false, owner), expected);
  assert.equal(stockCommandCanRun(built!), false);
  const untitled = stockCommand(fork({ title: undefined }), threadA, "approval-required", () => false, owner);
  assert.equal(Object.hasOwn(untitled ?? {}, "title"), false);
  assert.equal(untitled?.targetThreadId, sideChat);
});

test("side chat forks from anywhere but the bound thread, or carrying placement, provider or server fields, are refused", () => {
  const refused: Array<[string, Record<string, unknown>, { localOwner?: boolean }?]> = [
    ["relayed session", fork(), { localOwner: false }],
    ["no options", fork(), {}],
    ["foreign source", fork({ sourceThreadId: otherSeat })],
    ["subagent source", fork({ sourceThreadId: subagent })],
    ["side chat source", fork({ sourceThreadId: otherSideChat })],
    ["sideChat missing", fork({ sideChat: undefined })],
    ["sideChat false", fork({ sideChat: false })],
    ["run source point", fork({ sourcePoint: { type: "run", runId: "run-1" } })],
    ["checkpoint source point", fork({ sourcePoint: { type: "checkpoint", checkpointId: "cp-1" } })],
    ["extra source point field", fork({ sourcePoint: { type: "latest_stable", runId: "run-1" } })],
    ["target is the bound thread", fork({ targetThreadId: threadA })],
    ["target traversal", fork({ targetThreadId: "thread:../escape" })],
    ["target not a string", fork({ targetThreadId: 7 })],
    ["worktreePath", fork({ worktreePath: "/tmp/escape" })],
    ["runtimeMode", fork({ runtimeMode: "full-access" })],
    ["modelSelection", fork({ modelSelection: { instanceId: "codex", model: "gpt-5.4" } })],
    ["branch", fork({ branch: "main" })],
    ["group", fork({ group: { id: "grp", name: "Group" } })],
    ["linkOrigin", fork({ linkOrigin: { sessionId: "s", label: "peer" } })],
    ["delegatedFrom", fork({ delegatedFrom: { threadId: otherSeat } })],
    ["workflowRun", fork({ workflowRun: { runId: "wf-1" } })],
    ["importedNativeThread", fork({ importedNativeThread: {} })],
    ["toolOverrides", fork({ toolOverrides: {} })],
    ["createdAt", fork({ createdAt: date })],
    ["agent creator", fork({ createdBy: "agent" })],
    ["title control", fork({ title: "bell\u0007" })],
    ["title C1 control", fork({ title: "a\u0085b" })],
    ["title empty", fork({ title: "   " })],
    ["title oversized", fork({ title: "t".repeat(201) })],
    ["bad commandId", fork({ commandId: "../cmd" })],
  ];
  for (const [label, payload, options = owner] of refused) {
    assert.equal(stockCommand(payload, threadA, "approval-required", () => false, options), null, label);
  }
});

test("merge back only takes a side chat run back into the bound thread and counts as a run there", () => {
  const expected = {
    type: "thread.merge_back", commandId: "cmd-merge-1", createdBy: "user", creationSource: "web",
    sourceThreadId: sideChat, targetThreadId: threadA, sourcePoint: { type: "run", runId: "run-side-1" },
  };
  const built = stockCommand(mergeBack(), threadA, "approval-required", () => false, owner);
  assert.deepEqual(built, expected);
  assert.deepEqual(stockCommand(built, threadA, "approval-required", () => false, owner), expected);
  assert.equal(stockCommandCanRun(built!), true);
  const refused: Array<[string, Record<string, unknown>, { localOwner?: boolean }?]> = [
    ["relayed session", mergeBack(), { localOwner: false }],
    ["into another thread", mergeBack({ targetThreadId: otherSeat })],
    ["into the side chat itself", mergeBack({ targetThreadId: sideChat })],
    ["from the bound thread", mergeBack({ sourceThreadId: threadA })],
    ["latest stable point", mergeBack({ sourcePoint: { type: "latest_stable" } })],
    ["checkpoint point", mergeBack({ sourcePoint: { type: "checkpoint", checkpointId: "cp-1" } })],
    ["run point extra field", mergeBack({ sourcePoint: { type: "run", runId: "run-side-1", checkpointId: "cp" } })],
    ["bad run id", mergeBack({ sourcePoint: { type: "run", runId: "../run" } })],
    ["extra field", mergeBack({ title: "Merge" })],
  ];
  for (const [label, payload, options = owner] of refused) {
    assert.equal(stockCommand(payload, threadA, "approval-required", () => false, options), null, label);
  }
});

test("each lineage condition of a side chat is load-bearing", () => {
  assert.equal(isStockSideChatLineage(sideChatRow, threadA, projectA), true);
  const broken: Array<[string, Record<string, unknown>]> = [
    ["subagent relationship", { lineage: { ...sideChatLineage, relationshipToParent: "subagent" } }],
    ["sideChat missing", { lineage: { ...sideChatLineage, sideChat: undefined } }],
    ["sideChat false", { lineage: { ...sideChatLineage, sideChat: false } }],
    ["parent is another seat", { lineage: { ...sideChatLineage, parentThreadId: otherSeat } }],
    ["parent is a subagent", { lineage: { ...sideChatLineage, parentThreadId: subagent } }],
    ["parent is another side chat", { lineage: { ...sideChatLineage, parentThreadId: otherSideChat } }],
    ["root missing", { lineage: { ...sideChatLineage, rootThreadId: null } }],
    ["workflow step", { lineage: { ...sideChatLineage, workflowStep: true } }],
    ["no lineage", { lineage: null }],
    ["delegated", { delegatedFrom: { environmentId: "env", threadId: threadA, title: "x" } }],
    ["workflow run", { workflowRun: { runId: "wf-1" } }],
    ["peer link", { linkOrigin: { sessionId: "s", label: "peer" } }],
    ["foreign project", { projectId: "project-b" }],
  ];
  for (const [label, extra] of broken) {
    assert.equal(isStockSideChatLineage({ ...sideChatRow, ...extra }, threadA, projectA), false, label);
  }
  assert.equal(isStockSideChatLineage({ ...sideChatRow, id: threadA }, threadA, projectA), false, "the bound thread itself");
  assert.equal(isStockSideChatLineage(sideChatRow, otherSeat, projectA), false, "another seat's thread");
});

test("the family admits a side chat only for the local owner, only from the bound thread, and only when the broker recorded it", () => {
  const recorded = new Set([sideChat]);
  const forged = row(otherSideChat, { lineage: sideChatLineage });
  const rows = [boundRow, sideChatRow, forged, subagentRow];
  assert.deepEqual([...admitLocalOwnerThreadFamily(rows, ownerScope, undefined, recorded)].sort(),
    [threadA, sideChat, subagent].sort());
  assert.deepEqual([...admitLocalOwnerThreadFamily(rows, ownerScope)].sort(), [threadA, subagent].sort());
  assert.deepEqual([...admitLocalOwnerThreadFamily(rows, relayedScope, undefined, recorded)], [threadA]);
  assert.equal(admitLocalOwnerThreadFamily(rows, { ...ownerScope, kind: "host" }, undefined, recorded).has(sideChat), false);
  // A fork whose parent is a subagent is never a side chat, even when the subagent is admitted.
  const chained = row(otherSideChat, { lineage: { ...sideChatLineage, parentThreadId: subagent } });
  assert.equal(admitLocalOwnerThreadFamily([boundRow, subagentRow, chained], ownerScope, undefined,
    new Set([otherSideChat])).has(otherSideChat), false);
  assert.equal(isAdmittedSideChat(sideChatRow, ownerScope, new Set([threadA]), recorded), true);
  assert.equal(isAdmittedSideChat(sideChatRow, ownerScope, new Set([threadA]), new Set()), false);
  assert.equal(isAdmittedSideChat(sideChatRow, relayedScope, new Set([threadA]), recorded), false);
});

test("an admitted side chat projects a rebuilt fork lineage, a subagent keeps its own, and engine lineage is never copied", () => {
  const admittedFamilyIds = new Set([threadA, sideChat, subagent]);
  const ctx = { admittedFamilyIds, sideChatIds: new Set([sideChat]) };
  const engineSideChat = {
    ...sideChatRow,
    lineage: { ...sideChatLineage, rootThreadId: threadA, workflowStep: false, extra: secret },
    forkedFrom: { threadId: otherSeat, runId: "run-foreign" },
    pullRequests: [{ host: "github.com", repository: "acme/repo", number: 1 }],
    toolOverrides: { servers: { x: true } },
  };
  const projected = scopedThread(engineSideChat, ownerScope, clean, ctx);
  assert(projected);
  assert.deepEqual(projected.lineage, {
    parentThreadId: threadA, relationshipToParent: "fork", rootThreadId: threadA, sideChat: true,
  });
  assert.equal(projected.forkedFrom, null);
  assert.equal(projected.pullRequests, undefined);
  assert.equal(projected.toolOverrides, undefined);
  assert.equal(JSON.stringify(projected).includes(secret), false);
  assert.equal(JSON.stringify(projected).includes(otherSeat), false);
  const decoded = decodeUnknownSync(OrchestrationV2ShellStreamItem)({
    kind: "thread.updated", sequence: 1, location: "active", thread: projected,
  });
  assert.equal(decoded.thread.lineage.sideChat, true);
  assert.equal(decoded.thread.lineage.relationshipToParent, "fork");

  const child = scopedThread(subagentRow, ownerScope, clean, ctx);
  assert.deepEqual(child?.lineage, { parentThreadId: threadA, relationshipToParent: "subagent", rootThreadId: threadA });
  assert.equal(child?.forkedFrom, null);

  // Admitted to the family some other way but not recorded as a side chat: never projected as one.
  const unrecorded = scopedThread(sideChatRow, ownerScope, clean, { admittedFamilyIds, sideChatIds: new Set() });
  assert.equal(stockRecordLineage(unrecorded)?.relationshipToParent, "subagent");
  assert.equal(stockRecordLineage(unrecorded)?.sideChat, undefined);
});

test("the shell and its stream carry a recorded side chat and drop a forged one", () => {
  const forged = row(otherSideChat, { lineage: { ...sideChatLineage, parentThreadId: otherSeat } });
  const snapshot = {
    schemaVersion: 2, snapshotSequence: 5, projects: [{ id: projectA, title: "A", createdAt: date, updatedAt: date }],
    threads: [boundRow, sideChatRow, forged], archivedThreads: [],
  };
  const shell = scopedShell(snapshot, ownerScope, clean, { sideChatIds: new Set([sideChat, otherSideChat]) });
  assert.deepEqual((shell?.threads as Array<{ id: string }>).map((entry) => entry.id), [threadA, sideChat]);
  const relayed = scopedShell(snapshot, relayedScope, clean, { sideChatIds: new Set([sideChat]) });
  assert.deepEqual((relayed?.threads as Array<{ id: string }>).map((entry) => entry.id), [threadA]);

  const streamed = scopedStreamItem("orchestration.subscribeShell", {
    kind: "thread.updated", location: "active", thread: sideChatRow,
  }, ownerScope, clean, 3, undefined, { admittedFamilyIds: new Set([threadA]), sideChatIds: new Set([sideChat]) });
  assert.equal(stockRecordLineage(streamed?.thread)?.sideChat, true);
  assert.equal(scopedStreamItem("orchestration.subscribeShell", {
    kind: "thread.updated", location: "active", thread: sideChatRow,
  }, ownerScope, clean, 3, undefined, { admittedFamilyIds: new Set([threadA]) }), null);
});

function stockRecordLineage(value: unknown): Record<string, unknown> | undefined {
  const lineage = value && typeof value === "object" ? (value as { lineage?: unknown }).lineage : undefined;
  return lineage && typeof lineage === "object" ? lineage as Record<string, unknown> : undefined;
}

test("a side chat takes the composer's mode clamped to the seat ceiling, exactly as the bound thread does", () => {
  const set = (threadId: string, runtimeMode: string) => ({
    type: "thread.runtime-mode.set", commandId: "cmd-mode-1", threadId, runtimeMode,
  });
  for (const [requested, ceiling, expected] of [
    ["full-access", "approval-required", "approval-required"],
    ["auto", "approval-required", "approval-required"],
    ["approval-required", "full-access", "approval-required"],
    ["full-access", "auto", "auto"],
  ] as const) {
    const onSideChat = stockCommand(set(sideChat, requested), sideChat, ceiling, () => false, { ...owner, sideChat: true });
    const onBound = stockCommand(set(threadA, requested), threadA, ceiling, () => false, owner);
    assert.equal(onSideChat?.runtimeMode, expected, `${requested} under ${ceiling}`);
    assert.equal(onBound?.runtimeMode, onSideChat?.runtimeMode, `${requested} under ${ceiling} matches the bound thread`);
  }
  assert.equal(stockCommand(set(sideChat, "root"), sideChat, "full-access", () => false, { ...owner, sideChat: true }), null);
});

test("only a side chat of the local owner may be deleted, plainly or with onlyIfUnused, and with no other field", () => {
  const discard = (threadId: string, extra: Record<string, unknown> = {}) => ({
    type: "thread.delete", commandId: "cmd-delete-1", threadId, onlyIfUnused: true, ...extra,
  });
  assert.deepEqual(stockCommand(discard(sideChat), sideChat, "approval-required", () => false, { ...owner, sideChat: true }),
    discard(sideChat));
  assert.equal(stockCommandCanRun(discard(sideChat)), false);
  // The pane's Delete button sends no onlyIfUnused; the broker then requires no run going.
  const plain = { type: "thread.delete", commandId: "cmd-delete-2", threadId: sideChat };
  assert.deepEqual(stockCommand(plain, sideChat, "approval-required", () => false, { ...owner, sideChat: true }), plain);
  assert.equal(stockCommand({ ...plain, threadId: threadA }, threadA, "approval-required", () => false, owner), null,
    "plain delete of the bound thread");
  assert.equal(stockCommand(plain, sideChat, "approval-required", () => false, { localOwner: false, sideChat: true }), null,
    "plain delete from a relayed session");
  const refused: Array<[string, Record<string, unknown>, string, { localOwner?: boolean; sideChat?: boolean }]> = [
    ["the bound thread", discard(threadA), threadA, owner],
    ["the bound thread named as a side chat", discard(threadA), threadA, { ...owner, sideChat: false }],
    ["a relayed session", discard(sideChat), sideChat, { localOwner: false, sideChat: true }],
    ["no onlyIfUnused", discard(sideChat, { onlyIfUnused: undefined }), sideChat, { ...owner, sideChat: true }],
    ["onlyIfUnused false", discard(sideChat, { onlyIfUnused: false }), sideChat, { ...owner, sideChat: true }],
    ["onlyIfUnused string", discard(sideChat, { onlyIfUnused: "true" }), sideChat, { ...owner, sideChat: true }],
    ["extra field", discard(sideChat, { hard: true }), sideChat, { ...owner, sideChat: true }],
    ["another thread", discard(otherSideChat), sideChat, { ...owner, sideChat: true }],
  ];
  for (const [label, payload, pinned, options] of refused) {
    assert.equal(stockCommand(payload, pinned, "approval-required", () => false, options), null, label);
  }
});

const sideScope: StockBinding = { ...ownerScope, threadId: sideChat };
const sideClean = (value: unknown) => cleanStockValue(value, sideScope, (text) => text.includes(secret));
const familyCtx: StockScopeContext = {
  admittedFamilyIds: new Set([threadA, sideChat, subagent, otherSideChat]), sideChatIds: new Set([sideChat]),
};
const sideCtx: StockScopeContext = { ...familyCtx, viewThreadId: sideChat };
const msg = (threadId: string, text: string, n: number) => ({
  createdBy: "user", creationSource: "web", id: `msg-${n}`, threadId, runId: null, nodeId: null, role: "assistant",
  text, streaming: false, createdAt: date, updatedAt: date, attachments: [],
});
const item = (threadId: string, text: string, n: number) => ({
  ...msg(threadId, text, n), type: "assistant_message", messageId: `msg-${n}`, ordinal: n, status: "completed",
  title: null, startedAt: null, completedAt: date,
});
const mixed = [
  ["Side chat body", sideChat], ["Bound thread body", threadA], ["Subagent body", subagent],
  ["Other side chat body", otherSideChat], [`Secret ${secret}`, sideChat],
] as const;
const projectionOf = (thread: unknown) => ({
  thread, updatedAt: date,
  messages: mixed.map(([text, threadId], n) => msg(threadId, text, n)),
  turnItems: mixed.map(([text, threadId], n) => item(threadId, text, n)),
  runs: [{ id: "run-side", threadId: sideChat, ordinal: 1, status: "completed" },
    { id: "run-bound", threadId: threadA, ordinal: 1, status: "completed" }],
  visibleTurnItems: mixed.map(([text, threadId], n) => ({
    position: n, sourceThreadId: threadId, visibility: "local", sourceItemId: `msg-${n}`, item: item(threadId, text, n),
  })),
});
const texts = (rows: unknown) => (rows as Array<{ text?: string; item?: { text: string } }>).map((row) => row.text ?? row.item?.text);

test("a side chat read keys items on the side chat, drops foreign threads and secrets, and carries no primary-only field", () => {
  const engineRow = {
    ...sideChatRow,
    pullRequests: [{ host: "github.com", repository: "acme/repo", number: 1 }],
    issues: [{ tracker: "github", key: "1" }], toolOverrides: { servers: { x: true } },
    handoff: { state: "pending" },
  };
  const projected = scopedProjection(projectionOf(engineRow), ownerScope, sideClean, sideCtx);
  assert(projected);
  assert.equal((projected.thread as { id: string }).id, sideChat);
  assert.deepEqual(stockRecordLineage(projected.thread), {
    parentThreadId: threadA, relationshipToParent: "fork", rootThreadId: threadA, sideChat: true,
  });
  for (const field of ["pullRequests", "issues", "toolOverrides", "linkedPullRequest", "branchPullRequest", "handoff"]) {
    assert.equal(Object.hasOwn(projected.thread as object, field), false, field);
  }
  // The side chat's two rows remain; the registered secret is cut from the second's text.
  assert.deepEqual(texts(projected.messages), ["Side chat body", ""]);
  assert.deepEqual(texts(projected.turnItems), ["Side chat body", ""]);
  assert.deepEqual(texts(projected.visibleTurnItems), ["Side chat body", ""]);
  assert.deepEqual((projected.runs as Array<{ id: string }>).map((run) => run.id), ["run-side"]);
  assert.equal(JSON.stringify(projected).includes(secret), false);

  // The bound thread's own read is unchanged: its items, and none of the side chat's.
  const bound = scopedProjection(projectionOf(boundRow), ownerScope, clean, familyCtx);
  assert.deepEqual(texts(bound?.messages), ["Bound thread body"]);
  assert.deepEqual((bound?.runs as Array<{ id: string }>).map((run) => run.id), ["run-bound"]);

  assert.deepEqual(texts(scopedHistoryItems(projectionOf(sideChatRow).visibleTurnItems, ownerScope, sideClean, sideCtx)),
    ["Side chat body", ""]);
  // Under the bound thread's cleaner a side chat's history row is dropped whole, so its reads need their own.
  assert.deepEqual(scopedHistoryItems(projectionOf(sideChatRow).visibleTurnItems, ownerScope, clean, sideCtx), []);
  assert.equal(scopedTurnItem(item(sideChat, "Side chat body", 0), ownerScope, sideClean, sideCtx)?.threadId, sideChat);
  assert.equal(scopedTurnItem(item(threadA, "Bound thread body", 1), ownerScope, sideClean, sideCtx), null);
  assert.equal(scopedTurnItem(item(otherSideChat, "Other", 3), ownerScope, sideClean, sideCtx), null);
});

test("a side chat read refuses a projection of another thread, a forged side chat, a subagent and a relayed session", () => {
  // The engine answers with the bound thread, or another row, for a side chat read.
  assert.equal(scopedProjection(projectionOf(boundRow), ownerScope, sideClean, sideCtx), null);
  assert.equal(scopedProjection(projectionOf(row(otherSideChat, { lineage: sideChatLineage })), ownerScope, sideClean,
    sideCtx), null);
  // Not in the broker's record: refused even with a side chat's lineage and a family seat.
  const forgedCtx: StockScopeContext = { ...familyCtx, viewThreadId: otherSideChat };
  const forgedScope = { ...ownerScope, threadId: otherSideChat };
  const forgedClean = (value: unknown) => cleanStockValue(value, forgedScope, () => false);
  assert.equal(scopedProjection(projectionOf(row(otherSideChat, { lineage: sideChatLineage })), ownerScope, forgedClean,
    forgedCtx), null);
  const subagentCtx: StockScopeContext = { ...familyCtx, viewThreadId: subagent };
  assert.equal(scopedProjection(projectionOf(subagentRow), ownerScope,
    (value) => cleanStockValue(value, { ...ownerScope, threadId: subagent }, () => false), subagentCtx), null);
  assert.equal(scopedProjection(projectionOf(sideChatRow), relayedScope, sideClean, sideCtx), null);
});

test("a side chat thread stream keeps the side chat's events, keyed on it, and drops the bound thread's and others'", () => {
  const event = (threadId: string, type: string, payload: unknown, n: number) => ({
    kind: "event", event: { id: `event-${n}`, threadId, runId: null, nodeId: null, driver: null, providerInstanceId: null,
      occurredAt: date, type, payload },
  });
  const stream = (raw: unknown, ctx = sideCtx, cleanFn = sideClean) =>
    scopedStreamItem("orchestration.subscribeThread", raw, ownerScope, cleanFn, 1, undefined, ctx);
  const kept = stream(event(sideChat, "message.updated", msg(sideChat, "Side chat body", 1), 1));
  assert.equal((kept?.event as { threadId: string }).threadId, sideChat);
  assert.equal(((kept?.event as { payload: { text: string } }).payload).text, "Side chat body");
  assert.equal(stream(event(threadA, "message.updated", msg(threadA, "Bound", 2), 2)), null);
  assert.equal(stream(event(subagent, "message.updated", msg(subagent, "Sub", 3), 3)), null);
  assert.equal(stream(event(sideChat, "message.updated", msg(threadA, "Smuggled bound row", 4), 4)), null);
  assert.equal(JSON.stringify(stream(event(sideChat, "message.updated", msg(sideChat, secret, 5), 5))).includes(secret), false);
  // Thread events carry the side chat row; pull request, issue and tool switch events stay the bound thread's.
  const archived = stream(event(sideChat, "thread.archived", { ...sideChatRow, archivedAt: date }, 6));
  assert.equal(stockRecordLineage((archived?.event as { payload: unknown }).payload)?.sideChat, true);
  assert.equal(stream(event(sideChat, "thread.archived", { ...boundRow, archivedAt: date }, 7)), null);
  for (const type of ["thread.pull-request-synced", "thread.issue-synced", "thread.tool-overrides-updated"]) {
    assert.equal(stream(event(sideChat, type, sideChatRow, 8)), null, type);
  }
  // The bound thread's stream is unchanged by a side chat in the family.
  assert.equal(stream(event(sideChat, "message.updated", msg(sideChat, "Side", 9), 9), familyCtx, clean), null);
  assert.equal((stream(event(threadA, "message.updated", msg(threadA, "Bound", 10), 10), familyCtx, clean)?.event as
    { threadId: string }).threadId, threadA);
});

test("the per-thread reads a side chat may name are the side chat pane's, and their input names only that side chat", () => {
  assert.deepEqual([...STOCK_SIDE_CHAT_READ_METHODS].sort(), [
    "orchestration.getThreadProjection", "orchestration.getTurnItem", "orchestration.subscribeCommandOutput",
    "orchestration.subscribePromptSuggestion", "orchestration.subscribeThread",
  ]);
  // The bridge builds a side chat read's input against the side chat as the bound thread's against the bound thread.
  for (const method of STOCK_SIDE_CHAT_READ_METHODS) {
    const payload = method === "orchestration.getTurnItem" || method === "orchestration.subscribeCommandOutput"
      ? { threadId: sideChat, itemId: "item-1" } : { threadId: sideChat };
    assert.equal(scopedRpcInput(method, payload, sideScope, () => false)?.threadId, sideChat, method);
    assert.equal(scopedRpcInput(method, payload, ownerScope, () => false), null, `${method} against the bound scope`);
  }
});

test("the thread HTTP reads name an admitted side chat only for the local owner", () => {
  const request = (threadId: string, suffix = "bounded") => ({
    method: "GET", headers: [], segments: ["api", "orchestration", "threads", encodeURIComponent(threadId), suffix],
  });
  const admitted = (threadId: string) => threadId === sideChat;
  assert.equal(stockHttpRequest(request(threadA), ownerScope, admitted)?.threadId, threadA);
  const side = stockHttpRequest(request(sideChat, "history"), ownerScope, admitted);
  assert.equal(side?.threadId, sideChat);
  assert.equal(side?.route, "GET /api/orchestration/threads/:threadId/history");
  assert.equal(side?.path, "/api/orchestration/threads/" + encodeURIComponent(sideChat) + "/history");
  assert.equal(stockHttpRequest(request(sideChat), ownerScope), null, "no admission check");
  assert.equal(stockHttpRequest(request(otherSideChat), ownerScope, admitted), null, "forged side chat");
  assert.equal(stockHttpRequest(request(subagent), ownerScope, admitted), null, "subagent");
  assert.equal(stockHttpRequest(request(sideChat), relayedScope, admitted), null, "relayed session");
  assert.equal(stockHttpRequest(request(sideChat, "transcript"), ownerScope, admitted), null, "closed route");
  assert.equal(stockHttpRequest(request("thread:../escape"), ownerScope, () => true), null, "traversal");
});

test("a side chat takes the composer's model, interaction mode and visit through the bound thread's sanitizers", () => {
  const asSideChat = { ...owner, sideChat: true, allowedProviders: ["codex"] };
  const model = (instanceId: string) => ({
    type: "thread.model-selection.set", commandId: "cmd-model-1", threadId: sideChat,
    modelSelection: { instanceId, model: "gpt-5.4" },
  });
  const built = stockCommand(model("codex"), sideChat, "approval-required", () => false, asSideChat);
  assert.equal((built?.modelSelection as { instanceId: string } | undefined)?.instanceId, "codex");
  const onBound = stockCommand({ ...model("codex"), threadId: threadA }, threadA, "approval-required", () => false,
    { ...owner, allowedProviders: ["codex"] });
  assert.deepEqual({ ...onBound, threadId: sideChat }, built, "the same sanitizer as on the bound thread");
  assert.equal(stockCommand(model("claude"), sideChat, "approval-required", () => false, asSideChat), null,
    "a provider outside the seat's allowed providers");
  // Interaction mode is its own field: it never carries or raises a runtime mode.
  const plan = stockCommand({ type: "thread.interaction-mode.set", commandId: "cmd-plan-1", threadId: sideChat,
    interactionMode: "plan", runtimeMode: "full-access" }, sideChat, "approval-required", () => false, asSideChat);
  assert.deepEqual(plan, { type: "thread.interaction-mode.set", commandId: "cmd-plan-1", threadId: sideChat, interactionMode: "plan" });
  assert.equal(stockCommand({ type: "thread.interaction-mode.set", commandId: "cmd-plan-2", threadId: sideChat,
    interactionMode: "full-access" }, sideChat, "approval-required", () => false, asSideChat), null);
  assert.deepEqual(stockCommand({ type: "thread.visit", commandId: "cmd-visit-1", threadId: sideChat, visitedAt: date,
    opened: true }, sideChat, "approval-required", () => false, asSideChat),
  { type: "thread.visit", commandId: "cmd-visit-1", threadId: sideChat, visitedAt: date, opened: true });
  assert.equal(stockCommand({ type: "thread.visit", commandId: "cmd-visit-2", threadId: sideChat, visitedAt: "soon" },
    sideChat, "approval-required", () => false, asSideChat), null);
});

test("a side chat chip on a write to the bound thread names only an admitted side chat and is rebuilt to the engine's shape", () => {
  const engineEnv = "0fe0a0b8-fa1b-4df7-93e7-6c10d01ffc4e";
  assert.equal(stockThreadContextId(sideChat), toKindScopedComposerContextId("thread", sideChat));
  assert.equal(stockThreadContextId("plain-thread"), toKindScopedComposerContextId("thread", "plain-thread"));
  const chip = (threadId: string, extra: Record<string, unknown> = {}) => ({
    ...threadContextRecord({ environmentId: "renderer-env", threadId } as never, "Side chat"), ...extra,
  });
  const send = (records: unknown[], threadId = threadA) => ({
    type: "message.dispatch", commandId: "cmd-msg-ctx", threadId, messageId: "msg-ctx", text: "see the side chat",
    attachments: [], dispatchMode: { type: "start_immediately" }, context: { version: 1, records },
  });
  const admission = { admitted: (id: string) => id === sideChat, environmentId: engineEnv };
  const withChip = { ...owner, threadContext: admission };
  const built = stockCommand(send([chip(sideChat, { snapshot: { text: secret }, text: secret })]), threadA,
    "approval-required", () => false, withChip);
  const record = (built?.context as { records: Array<Record<string, unknown>> } | undefined)?.records[0];
  assert.deepEqual(record, {
    version: 1, kind: "thread", contextId: toKindScopedComposerContextId("thread", sideChat), label: "Side chat",
    environmentId: engineEnv, threadId: sideChat, title: "Side chat",
  });
  assert.equal(JSON.stringify(built).includes(secret), false);
  assert.equal(decodeUnknownSync(ThreadContextRecord)(record).threadId, sideChat);
  const refused: Array<[string, Record<string, unknown>, Parameters<typeof stockCommand>[4]?, string?]> = [
    ["the bound thread", send([chip(threadA)])],
    ["a subagent", send([chip(subagent)])],
    ["a forged side chat", send([chip(otherSideChat)])],
    ["another seat's thread", send([chip(otherSeat)])],
    ["no admission (a relayed session, or a write into a side chat)", send([chip(sideChat)]), owner],
    ["a write into a side chat", send([chip(sideChat)], sideChat), { ...owner, sideChat: true }, sideChat],
    ["a context id that is not the side chat's", send([chip(sideChat, { contextId: "thread_other" })])],
    ["reference markup in the label", send([chip(sideChat, { label: "Side [chat]" })])],
    ["an oversized title", send([chip(sideChat, { title: "t".repeat(201) })])],
  ];
  for (const [label, payload, options = withChip, pinned = threadA] of refused) {
    assert.equal(stockCommand(payload, pinned, "approval-required", () => false, options), null, label);
  }
});

test("PV1 C2 tab and chooser handles cannot move between a side chat and its root or a subagent", () => {
  const tabs = new PreviewTabs(8181);
  const snapshot = { threadId: sideChat, tabId: "tab", runtime: "server", updatedAt: date, navStatus: { _tag: "Idle" } };
  assert.equal(tabs.snapshot(threadA, snapshot), null);
  assert.ok(tabs.snapshot(sideChat, snapshot));
  assert.ok(tabs.has(sideChat, "tab"));
  for (const thread of [threadA, otherSideChat, subagent, otherSeat]) assert.ok(!tabs.has(thread, "tab"));
  const key = "12345678-1234-4234-8234-123456789012";
  const handles = new PreviewHandles();
  const source = { threadId: sideChat, tabId: "tab", stop: new AbortController() };
  const chooser = handles.mint(source, "chooser", "picker")!;
  const path = (threadId: string) => "app://commonswarm/api/preview-stream/scoped/" + key + "/upload?" +
    new URLSearchParams({ threadId, tabId: "tab", chooser });
  assert.ok(handles.resolve(key, path(sideChat), "POST"));
  for (const thread of [threadA, otherSideChat, subagent, otherSeat]) {
    assert.equal(handles.resolve(key, path(thread), "POST"), null);
  }
  handles.close(source);
  assert.equal(handles.resolve(key, path(sideChat), "POST"), null);
});


test("PV1 eight popups per tab leave all 64 download handles available", () => {
  const handles = new PreviewHandles();
  const source = { threadId: threadA, tabId: "one", stop: new AbortController() };
  const secondStream = { ...source, stop: new AbortController() };
  for (let i = 0; i < 8; i++) assert.ok(handles.mint(source, "popup", "popup-" + i));
  assert.equal(handles.mint(secondStream, "popup", "ninth"), null);
  assert.ok(handles.mint({ ...source, tabId: "two" }, "popup", "other-tab"));
  for (let i = 0; i < 64; i++) assert.ok(handles.mint(source, "download", "download-" + i));
  assert.equal(handles.mint(source, "download", "overflow"), null);
  handles.close(source);
  assert.ok(handles.mint(secondStream, "popup", "replacement"));
});
