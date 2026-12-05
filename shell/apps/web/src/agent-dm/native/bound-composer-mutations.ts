import type { AgentThreadStore, ModelSelection, RuntimeMode, SendTurnOptions } from "../../../../../packages/session-client/src/index.ts";
import { canSendLiveOwnerAction } from "../model.ts";
import type { useBoundComposer } from "./use-bound-composer.ts";

export function boundComposerMutations(
  store: AgentThreadStore,
  actions: ReturnType<typeof useBoundComposer>["actions"],
  enqueueOffline: (text: string, options?: SendTurnOptions) => void,
) {
  // A disconnected native session still owns this thread. Only a legacy hello enables legacy writes.
  function session() {
    const state = store.getSnapshot();
    if (state.nativeThreadSessionAvailable === false) return null;
    if (!actions || !state.nativeThreadSessionAvailable || !canSendLiveOwnerAction(state)) {
      throw new Error("The thread is reconnecting.");
    }
    return actions;
  }

  function requireLegacyAttachments() {
    if (store.getSnapshot().nativeThreadSessionAvailable !== false) {
      throw new Error("Image attachments are unavailable on this thread.");
    }
  }

  return {
    async send(text: string, opts?: SendTurnOptions) {
      if (opts?.attachments?.length) requireLegacyAttachments();
      const current = session();
      if (current) await current.send(text);
      else if (canSendLiveOwnerAction(store.getSnapshot())) await store.sendTurn(text, opts);
      else enqueueOffline(text, opts);
    },
    async upload(bytes: Uint8Array, fileName?: string) {
      requireLegacyAttachments();
      return store.uploadImage(bytes, fileName);
    },
    async steer(text: string, opts: { readonly runtimeMode?: RuntimeMode }) {
      const current = session();
      if (current) await current.send(text, true);
      else await store.steerTurn(text, opts);
    },
    async interrupt() {
      const current = session();
      if (current) await current.interrupt();
      else await store.interruptTurn();
    },
    async cancel(id: string) {
      const current = session();
      if (current) await current.cancel(id);
      else await store.cancelQueuedTurn(id);
    },
    async edit(id: string, text: string) {
      const current = session();
      if (current) await current.edit(id, text);
      else await store.editQueuedTurn(id, text);
    },
    async promote(id: string) {
      const current = session();
      if (current) await current.promote(id);
      else await store.promoteQueuedTurnToSteer(id, { targetRunId: store.getSnapshot().activeRunId ?? undefined });
    },
    async select(selection: ModelSelection) {
      const current = session();
      if (current) await current.select(selection);
      else await store.switchProvider(selection);
    },
  };
}
