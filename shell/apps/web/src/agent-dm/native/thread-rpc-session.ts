import type { AgentThreadStore } from "../../../../../packages/session-client/src/agent-thread-store.ts";
import type { ProjectProviderSnapshot } from "../../../../../packages/contracts/src/project-providers.ts";
import { EnvironmentId } from "../../../../../packages/upstream-orchestration/src/generated/contracts/baseSchemas.ts";
import { PrimaryConnectionTarget } from "../../../../../packages/upstream-orchestration/src/generated/client-runtime/connection/model.ts";
import { projectServerConfig } from "../../settings/native/project-settings-session.ts";
import { configRpcSessionFactory } from "../../native/config-rpc-session.ts";
import type { BoundThreadFailureStage } from "./bound-thread-failure.ts";

/** Receives the raw cause and the stage; the caller maps it through the closed allowlist. */
export type BoundThreadFailureReporter = (error: unknown, stage: BoundThreadFailureStage) => void;

export function boundThreadSession(store: AgentThreadStore, reportFailure?: BoundThreadFailureReporter) {
  const { binding, device } = store.getSnapshot();
  if (!binding?.engineThreadId || !binding.engineProjectId || !device) throw new Error("Select a bound thread.");
  const threadId = binding.engineThreadId;
  const projectId = binding.engineProjectId;
  const { deviceId, label } = device;
  const isLive = () => store.isBoundThreadCurrent(binding);
  const target = (payload: unknown) => {
    if (!isLive() || !payload || typeof payload !== "object" || !("threadId" in payload) || payload.threadId !== threadId) {
      throw new Error("Thread session changed.");
    }
    return payload as Record<string, unknown>;
  };
  const fetchConfig = async () => {
    const snapshot = await store.nativeThreadRequest("commonswarm.getThreadConfig", target({ threadId }));
    target({ threadId });
    return projectServerConfig({ deviceId, projectId }, label, snapshot as ProjectProviderSnapshot, false);
  };

  const factory = configRpcSessionFactory({ deviceId, workspaceId: binding.primaryWorkspaceId,
    refreshConfig: fetchConfig, isCurrent: isLive,
    open(_label, _sessionId, onConfig, onClose) {
      let active = true;
      const stop = store.subscribe(() => { if (!isLive()) onClose("Thread disconnected."); });
      void fetchConfig().then(config => { if (active) onConfig(config); },
        error => {
          if (!active) return;
          reportFailure?.(error, "authorize");
          onClose("The host could not authorize this thread.");
        });
      return () => { active = false; stop(); };
    },
    async request(method, payload) {
      if (method !== "orchestration.dispatchCommand" && method !== "orchestration.getThreadProjection" &&
          method !== "orchestration.getTurnDiff" && method !== "orchestration.getTurnItem") {
        throw new Error("This operation is unavailable in a bound thread.");
      }
      const value = await store.nativeThreadRequest(method, target(payload));
      target(payload);
      return { value: () => value };
    },
    subscribeThread(payload, publish, fail) {
      // Coalesce wakeups. Only the broker can associate a snapshot or event tail
      // with a verified cursor. Every read is signed for this seat.
      let closed = false;
      let reading = false;
      let pending = false;
      let sequence: number | undefined;
      let synchronized = false;
      let lastProjection = store.getSnapshot().nativeProjection;
      async function refresh() {
        pending = true;
        if (reading) return;
        reading = true;
        try {
          while (pending && !closed) {
            pending = false;
            const input = target(payload);
            const result = await store.nativeThreadRequest("commonswarm.readThreadStream", {
              threadId, ...(sequence === undefined ? {} : { afterSequence: sequence }),
            });
            if (closed) return;
            target(payload);
            if (!Array.isArray(result)) throw new Error("Invalid thread stream.");
            for (const item of result) {
              if (item.kind === "snapshot") sequence = item.snapshotSequence;
              if (item.kind === "event") sequence = item.sequence;
              publish(item);
            }
            if (!synchronized && input.requestCompletionMarker === true) {
              publish({ kind: "synchronized" });
              synchronized = true;
            }
          }
        } catch (error) {
          if (closed) return;
          reportFailure?.(error, "stream");
          fail("The bound thread stream closed.");
        } finally {
          reading = false;
        }
      }
      const stop = store.subscribe(() => {
        const state = store.getSnapshot();
        if (!isLive() || state.nativeProjection !== lastProjection) {
          lastProjection = state.nativeProjection;
          void refresh();
        }
      });
      queueMicrotask(() => { void refresh(); });
      return () => { closed = true; stop(); };
    },
  });
  const environmentId = EnvironmentId.make(deviceId);
  const endpoint = "app://commonswarm";
  return factory.connect({ environmentId, label, httpBaseUrl: endpoint, socketUrl: endpoint, httpAuthorization: null,
    target: new PrimaryConnectionTarget({ environmentId, label, httpBaseUrl: endpoint, wsBaseUrl: endpoint }) });
}
