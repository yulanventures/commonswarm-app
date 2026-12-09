import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { CommandId, MessageId, ThreadId } from "../../packages/upstream-orchestration/src/generated/contracts/baseSchemas.ts";
import type { AgentThreadStore } from "../../packages/session-client/src/agent-thread-store.ts";
import { applyOrchestrationV2ProjectionEvent } from "../../packages/upstream-orchestration/src/index.ts";
import { ProviderInstanceId } from "../../packages/upstream-orchestration/src/generated/contracts/providerInstance.ts";
import type { ProjectProviderSnapshot } from "../../packages/contracts/src/project-providers.ts";
import type {
  OrchestrationV2Command, OrchestrationV2ThreadProjection, OrchestrationV2ThreadStreamItem,
} from "../../packages/upstream-orchestration/src/generated/contracts/orchestrationV2.ts";

async function request<A>(store: AgentThreadStore, method: string, params: Readonly<Record<string, unknown>>) {
  return await store.nativeThreadRequest(method, params) as A;
}

export async function exerciseBoundThread(store: AgentThreadStore, text: string, modelStarted: () => Promise<void>) {
  const threadId = ThreadId.make(store.getSnapshot().binding!.engineThreadId!);
  const config = await request<ProjectProviderSnapshot>(store, "commonswarm.getThreadConfig", { threadId });
  const dispatch = (command: OrchestrationV2Command) =>
    request<{ sequence: number }>(store, "orchestration.dispatchCommand", command);
  assert.deepEqual(config.providers.map(row => row.instanceId).sort(), ["claudeAgent", "codex"]);
  const result = await dispatch({
    type: "thread.runtime-mode.set", threadId, commandId: CommandId.make(randomUUID()), runtimeMode: "full-access",
  });
  assert.ok(result.sequence > 0);
  const read = () => request<OrchestrationV2ThreadProjection>(store, "orchestration.getThreadProjection", { threadId });
  assert.equal((await read()).thread.runtimeMode, "full-access");
  const messageId = MessageId.make(randomUUID());
  for (const [provider, model] of [["claudeAgent", "sonnet"], ["codex", "gpt-5.4"]] as const) {
    await dispatch({ type: "thread.model-selection.set",
      commandId: CommandId.make(randomUUID()), threadId, modelSelection: { instanceId: ProviderInstanceId.make(provider), model } });
    const selection = (await read()).thread.modelSelection;
    assert.equal(selection.instanceId, provider);
    assert.equal(selection.model, model);
  }
  const sent = await dispatch({
    type: "message.dispatch", threadId, commandId: CommandId.make(randomUUID()), messageId,
    text, attachments: [], createdBy: "user", creationSource: "web", dispatchMode: { type: "start_immediately" },
  });
  assert.ok(sent.sequence > result.sequence);
  assert.ok((await read()).messages.some(message => message.text === text));
  const events = await request<readonly OrchestrationV2ThreadStreamItem[]>(store, "commonswarm.readThreadStream", { threadId });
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
  await modelStarted();
  let projection = await read();
  let active = projection.runs.find(run => run.userMessageId === messageId);
  for (let i = 0; i < 60 && active?.status !== "running"; i++) {
    if (active?.status === "failed") break;
    await delay(100);
    projection = await read();
    active = projection.runs.find(run => run.userMessageId === messageId);
  }
  assert.ok(active && active.status === "running", "expected a running provider, saw " + active?.status);
  const queuedMessageId = MessageId.make(randomUUID());
  await dispatch({ type: "message.dispatch", commandId: CommandId.make(randomUUID()), threadId, messageId: queuedMessageId,
    createdBy: "user", creationSource: "web", text: "Queued", attachments: [], explicitQueue: true,
    dispatchMode: { type: "queue_after_active" } });
  const queued = (await read()).runs.find(run => run.userMessageId === queuedMessageId);
  assert.ok(queued && queued.status === "queued");
  await dispatch({ type: "queued-run.edit", commandId: CommandId.make(randomUUID()), threadId, runId: queued.id, text: "Edited" });
  assert.equal((await read()).messages.find(row => row.id === queuedMessageId)?.text, "Edited");
  await dispatch({ type: "queued-run.cancel", commandId: CommandId.make(randomUUID()), threadId, runId: queued.id });
  await dispatch({ type: "message.dispatch", commandId: CommandId.make(randomUUID()), threadId, messageId: MessageId.make(randomUUID()),
    createdBy: "user", creationSource: "web", text: "Steer", attachments: [],
    dispatchMode: { type: "steer_active", targetRunId: active.id }, deliveryIntent: "steer" });
  await dispatch({ type: "run.interrupt", commandId: CommandId.make(randomUUID()), threadId, runId: active.id });
  for (let i = 0; i < 40; i++) {
    if ((await read()).runs.find(run => run.id === active.id)?.status === "interrupted") break;
    await delay(50);
  }
  const final = await read();
  assert.equal(final.runs.find(run => run.id === active.id)?.status, "interrupted");
  assert.ok(!final.runs.some(run => run.id === queued.id), "cancelled queue entry was removed");
  assert.ok(final.messages.some(message => message.text === "Steer"));
  await assert.rejects(request(store, "server.updateSettings", { threadId, patch: {} }));
  await assert.rejects(request(store, "orchestration.getThreadProjection", { threadId: ThreadId.make(randomUUID()) }));
}

export async function verifyBoundThreadReconnect(store: AgentThreadStore, text: string) {
  const threadId = ThreadId.make(store.getSnapshot().binding!.engineThreadId!);
  const read = () => request<OrchestrationV2ThreadProjection>(store, "orchestration.getThreadProjection", { threadId });
  store.getRelayClient()!.disconnect();
  await assert.rejects(read());
  await store.connect();
  for (let i = 0; i < 100 && store.getSnapshot().mode !== "live_owner"; i++) await delay(30);
  const reconnected = store.getSnapshot();
  assert.equal(reconnected.mode, "live_owner", JSON.stringify({ error: reconnected.lastError, socket: store.getRelayClient()?.getState(), hello: store.getPendingHelloId() }));
  const resumed = await read();
  assert.equal(resumed.messages.filter(row => row.text === text).length, 1);
}
