import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import * as Effect from "effect/Effect";
import * as Stream from "effect/Stream";
import { CommandId, MessageId, ThreadId } from "../../../packages/upstream-orchestration/src/generated/contracts/baseSchemas.ts";
import type { AgentThreadStore } from "../../../packages/session-client/src/agent-thread-store.ts";
import { applyOrchestrationV2ProjectionEvent } from "../../../packages/upstream-orchestration/src/index.ts";
import { ProviderInstanceId } from "../../../packages/upstream-orchestration/src/generated/contracts/providerInstance.ts";
import { boundThreadSession } from "../src/agent-dm/native/thread-rpc-session.ts";

export function exerciseBoundThread(store: AgentThreadStore, text: string, modelStarted: () => Promise<void>) {
  return Effect.runPromise(Effect.scoped(Effect.gen(function* () {
    const threadId = ThreadId.make(store.getSnapshot().binding!.engineThreadId!);
    const session = yield* boundThreadSession(store);
    const config = yield* session.initialConfig;
    assert.deepEqual(config.providers.map(row => row.instanceId).sort(), ["claudeAgent", "codex"]);
    const result = yield* session.client["orchestration.dispatchCommand"]({
      type: "thread.runtime-mode.set", threadId, commandId: CommandId.make(randomUUID()), runtimeMode: "full-access",
    });
    assert.ok(result.sequence > 0);
    const read = () => session.client["orchestration.getThreadProjection"]({ threadId });
    assert.equal((yield* read()).thread.runtimeMode, "full-access");
    const messageId = MessageId.make(randomUUID());
    for (const [provider, model] of [["claudeAgent", "sonnet"], ["codex", "gpt-5.4"]] as const) {
      yield* session.client["orchestration.dispatchCommand"]({ type: "thread.model-selection.set",
        commandId: CommandId.make(randomUUID()), threadId, modelSelection: { instanceId: ProviderInstanceId.make(provider), model } });
      const selection = (yield* read()).thread.modelSelection;
      assert.equal(selection.instanceId, provider);
      assert.equal(selection.model, model);
    }
    const sent = yield* session.client["orchestration.dispatchCommand"]({
      type: "message.dispatch", threadId, commandId: CommandId.make(randomUUID()), messageId,
      text, attachments: [], createdBy: "user", creationSource: "web", dispatchMode: { type: "start_immediately" },
    });
    assert.ok(sent.sequence > result.sequence);
    assert.ok((yield* read()).messages.some(message => message.text === text));
    const events = yield* session.client["orchestration.subscribeThread"]({ threadId, requestCompletionMarker: true }).pipe(
      Stream.takeUntil(event => event.kind === "synchronized"), Stream.runCollect);
    const initial = events[0];
    assert.ok(initial?.kind === "snapshot");
    let hydrated = initial.projection;
    for (const item of events.slice(1)) {
      if (item.kind === "snapshot") hydrated = item.projection;
      if (item.kind === "event") {
        const projection = applyOrchestrationV2ProjectionEvent(hydrated, item.event);
        assert.ok(projection);
        hydrated = projection;
      }
    }
    assert.ok(hydrated.messages.some(message => message.id === messageId && message.text === text));
    assert.equal(events.at(-1)?.kind, "synchronized");
    const dispatch = session.client["orchestration.dispatchCommand"];
    yield* Effect.promise(modelStarted);
    let projection = yield* read();
    let active = projection.runs.find(run => run.userMessageId === messageId);
    for (let i = 0; i < 60 && active?.status !== "running"; i++) {
      if (active?.status === "failed") break;
      yield* Effect.sleep("100 millis");
      projection = yield* read();
      active = projection.runs.find(run => run.userMessageId === messageId);
    }
    assert.ok(active && active.status === "running", "expected a running provider, saw " + active?.status);
    const queuedMessageId = MessageId.make(randomUUID());
    yield* dispatch({ type: "message.dispatch", commandId: CommandId.make(randomUUID()), threadId, messageId: queuedMessageId,
      createdBy: "user", creationSource: "web", text: "Queued", attachments: [], explicitQueue: true,
      dispatchMode: { type: "queue_after_active" } });
    const queued = (yield* read()).runs.find(run => run.userMessageId === queuedMessageId);
    assert.ok(queued && queued.status === "queued");
    yield* dispatch({ type: "queued-run.edit", commandId: CommandId.make(randomUUID()), threadId, runId: queued.id, text: "Edited" });
    assert.equal((yield* read()).messages.find(row => row.id === queuedMessageId)?.text, "Edited");
    yield* dispatch({ type: "queued-run.cancel", commandId: CommandId.make(randomUUID()), threadId, runId: queued.id });
    yield* dispatch({ type: "message.dispatch", commandId: CommandId.make(randomUUID()), threadId, messageId: MessageId.make(randomUUID()),
      createdBy: "user", creationSource: "web", text: "Steer", attachments: [],
      dispatchMode: { type: "steer_active", targetRunId: active.id }, deliveryIntent: "steer" });
    yield* dispatch({ type: "run.interrupt", commandId: CommandId.make(randomUUID()), threadId, runId: active.id });
    for (let i = 0; i < 40; i++) {
      if ((yield* read()).runs.find(run => run.id === active.id)?.status === "interrupted") break;
      yield* Effect.sleep("50 millis");
    }
    const final = yield* read();
    assert.equal(final.runs.find(run => run.id === active.id)?.status, "interrupted");
    assert.ok(!final.runs.some(run => run.id === queued.id), "cancelled queue entry was removed");
    assert.ok(final.messages.some(message => message.text === "Steer"));
    assert.ok(yield* Effect.isFailure(session.client["server.updateSettings"]({ patch: {} })));
    assert.ok(yield* Effect.isFailure(session.client["orchestration.getThreadProjection"]({ threadId: ThreadId.make(randomUUID()) })));
  })).pipe(Effect.timeout("20 seconds")));
}

export function verifyBoundThreadReconnect(store: AgentThreadStore, text: string) {
  return Effect.runPromise(Effect.scoped(Effect.gen(function* () {
    const old = yield* boundThreadSession(store);
    yield* old.ready;
    store.getRelayClient()!.disconnect();
    assert.ok(yield* Effect.isFailure(old.closed));
    yield* Effect.promise(() => store.connect());
    for (let i = 0; i < 100 && store.getSnapshot().mode !== "live_owner"; i++) yield* Effect.sleep("30 millis");
    const reconnected = store.getSnapshot();
    assert.equal(reconnected.mode, "live_owner", JSON.stringify({ error: reconnected.lastError, socket: store.getRelayClient()?.getState(), hello: store.getPendingHelloId() }));
    const fresh = yield* boundThreadSession(store);
    yield* fresh.ready;
    const threadId = ThreadId.make(store.getSnapshot().binding!.engineThreadId!);
    const resumed = yield* fresh.client["orchestration.getThreadProjection"]({ threadId });
    assert.equal(resumed.messages.filter(row => row.text === text).length, 1);
    assert.ok(yield* Effect.isFailure(old.client["orchestration.getThreadProjection"]({ threadId })));
  })).pipe(Effect.timeout("15 seconds")));
}
