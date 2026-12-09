import * as Stream from "effect/Stream";
import { applyOrchestrationV2ProjectionEvent, type OrchestrationV2ThreadProjection } from "../../../../../packages/upstream-orchestration/src/index.ts";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import { useEffect, useState } from "react";
import type { AgentThreadStore, ModelSelection } from "../../../../../packages/session-client/src/index.ts";
import * as Schema from "effect/Schema";
import { ModelSelection as NativeModelSelection } from "../../../../../packages/upstream-orchestration/src/generated/contracts/modelSelection.ts";
import type { ChatImageAttachment } from "../../../../../packages/upstream-orchestration/src/generated/contracts/chatAttachment.ts";
import { CommandId, MessageId, RunId, ThreadId, TurnItemId } from "../../../../../packages/upstream-orchestration/src/generated/contracts/baseSchemas.ts";
import type { RpcSession } from "../../../../../packages/upstream-orchestration/src/shipping-shims/client-runtime/rpc/session.ts";
import { boundThreadSession } from "./thread-rpc-session.ts";
import {
  boundThreadFailureLabel,
  classifyBoundThreadFailure,
  newBoundThreadCorrelationId,
  type BoundThreadFailure,
  type BoundThreadFailureStage,
} from "./bound-thread-failure.ts";

function composerActions(session: RpcSession, store: AgentThreadStore, id: string) {
  const threadId = ThreadId.make(id);
  const dispatch = session.client["orchestration.dispatchCommand"];
  const commandId = () => CommandId.make(crypto.randomUUID());
  const activeRun = () => {
    const id = store.getSnapshot().activeRunId;
    if (!id) throw new Error("The turn has ended.");
    return RunId.make(id);
  };
  return {
    async readOutput(id: string) {
      const { item } = await Effect.runPromise(session.client["orchestration.getTurnItem"]({ threadId, itemId: TurnItemId.make(id) }));
      if (item?.type !== "command_execution" && item?.type !== "dynamic_tool") throw new Error("Unavailable tool output.");
      return typeof item.output === "string" ? item.output : JSON.stringify(item.output ?? "");
    },
    readDiff(fromTurnCount: number, toTurnCount: number) {
      return Effect.runPromise(session.client["orchestration.getTurnDiff"]({ threadId, fromTurnCount, toTurnCount }));
    },
    send(text: string, steer = false, attachments: readonly ChatImageAttachment[] = []) {
      const queue = !steer && store.getSnapshot().activeRunId != null;
      return Effect.runPromise(dispatch({ type: "message.dispatch", commandId: commandId(), threadId,
        messageId: MessageId.make(crypto.randomUUID()), text, attachments: [...attachments], createdBy: "user", creationSource: "web",
        ...(steer ? { deliveryIntent: "steer" } : queue ? { explicitQueue: true } : {}),
        dispatchMode: steer ? { type: "steer_active", targetRunId: activeRun() } :
          { type: queue ? "queue_after_active" : "start_immediately" },
      }));
    },
    async select(selection: ModelSelection) {
      const current = store.getSnapshot().modelSelection;
      if (current?.provider !== selection.provider || current.model !== selection.model ||
          JSON.stringify(current.optionsList ?? current.options ?? []) !== JSON.stringify(selection.optionsList ?? selection.options ?? [])) {
        const modelSelection = Schema.decodeUnknownSync(NativeModelSelection)({
          instanceId: selection.provider, model: selection.model, options: selection.optionsList ?? selection.options,
        });
        await Effect.runPromise(dispatch({ type: "thread.model-selection.set", commandId: commandId(), threadId, modelSelection }));
      }
      if (current?.runtimeMode !== selection.runtimeMode) {
        await Effect.runPromise(dispatch({ type: "thread.runtime-mode.set", commandId: commandId(), threadId, runtimeMode: selection.runtimeMode }));
      }
      if (selection.interactionMode && current?.interactionMode !== selection.interactionMode) {
        await Effect.runPromise(dispatch({ type: "thread.interaction-mode.set", commandId: commandId(), threadId,
          interactionMode: selection.interactionMode === "plan" ? "plan" : "default" }));
      }
    },
    interrupt: () => Effect.runPromise(dispatch({ type: "run.interrupt", commandId: commandId(), threadId, runId: activeRun() })),
    edit: (id: string, text: string) => Effect.runPromise(dispatch({ type: "queued-run.edit", commandId: commandId(), threadId, runId: RunId.make(id), text })),
    cancel: (id: string) => Effect.runPromise(dispatch({ type: "queued-run.cancel", commandId: commandId(), threadId, runId: RunId.make(id) })),
    promote: (id: string) => Effect.runPromise(dispatch({ type: "queued-message.promote-to-steer", commandId: commandId(), threadId, queuedRunId: RunId.make(id), targetRunId: activeRun() })),
  };
}

export function useBoundComposer(store: AgentThreadStore, enabled: boolean) {
  const binding = store.getSnapshot().binding;
  const [connected, setConnected] = useState<{ binding: typeof binding; store: AgentThreadStore;
    actions: ReturnType<typeof composerActions> | null; projection?: OrchestrationV2ThreadProjection; catalog?: Readonly<Record<string, readonly string[]>>; error?: string;
    failure?: BoundThreadFailure } | null>(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    setConnected(null);
    if (!enabled || !binding?.engineThreadId) return;
    const id = binding.engineThreadId;
    let active = true;
    const startedAtMs = Date.now();
    const correlationId = newBoundThreadCorrelationId();
    let failure: BoundThreadFailure | null = null;
    const reportFailure = (error: unknown, stage: BoundThreadFailureStage) => {
      failure ??= classifyBoundThreadFailure(error, stage, Date.now() - startedAtMs, correlationId);
    };
    const run = Effect.scoped(Effect.gen(function* () {
      const session = yield* boundThreadSession(store, reportFailure);
      const config = yield* session.initialConfig;
      const overrides = Object.entries(config.settings.projectSettingsOverrides).find(([key]) => key === binding.engineProjectId)?.[1];
      const catalog = Object.fromEntries(config.providers
        .filter(row => overrides?.providerInstances?.[row.instanceId]?.enabled ?? row.enabled)
        .map(row => [String(row.instanceId), [...row.models].sort((a, b) => Number(!!b.isDefault) - Number(!!a.isDefault)).map(model => model.slug)]));
      const actions = composerActions(session, store, id);
      let projection: OrchestrationV2ThreadProjection | null = null;
      let synchronized = false;
      const stream = Stream.runForEach(session.client["orchestration.subscribeThread"]({
        threadId: ThreadId.make(id), requestCompletionMarker: true,
      }), item => Effect.sync(() => {
        if (item.kind === "snapshot") projection = item.projection;
        if (item.kind === "event") projection = applyOrchestrationV2ProjectionEvent(projection, item.event);
        if (item.kind === "synchronized") synchronized = true;
        if (active && synchronized && projection?.thread.id === id && store.isBoundThreadCurrent(binding)) {
          setConnected({ store, binding, actions, catalog, projection });
        }
      }));
      yield* Effect.raceFirst(session.closed, stream);
    })).pipe(Effect.catch((error) => Effect.sync(() => {
      if (!active) return;
      const final = failure ?? classifyBoundThreadFailure(error, "connect", Date.now() - startedAtMs, correlationId);
      setConnected({ store, binding, actions: null, error: boundThreadFailureLabel(final), failure: final });
    })));
    const fiber = Effect.runFork(run);
    return () => { active = false; Effect.runFork(Fiber.interrupt(fiber)); };
  }, [store, binding, enabled, attempt]);
  const current = enabled && connected?.binding === binding && connected.store === store ? connected : null;
  return { projection: current?.projection, actions: current?.actions ?? null, catalog: current?.catalog, error: current?.error,
    failure: current?.failure ?? null, reconnect: () => setAttempt(value => value + 1) };
}
