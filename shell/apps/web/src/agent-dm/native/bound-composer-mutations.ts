import * as Schema from "effect/Schema";
import type { AgentThreadStore, ModelSelection, RuntimeMode, SendTurnOptions } from "../../../../../packages/session-client/src/index.ts";
import { ChatImageAttachment } from "../../../../../packages/upstream-orchestration/src/generated/contracts/chatAttachment.ts";
import { canSendLiveOwnerAction } from "../model.ts";
import type { useBoundComposer } from "./use-bound-composer.ts";

const MAX_REMEMBERED_UPLOAD_META = 64;

interface UploadedImageMeta {
  readonly name: string;
  readonly mimeType: string;
  readonly sizeBytes: number;
}

function defaultImageNameForMime(mime: string): string {
  const ext = mime.split("/")[1]?.replace(/[^a-z0-9]/gi, "") || "png";
  return `image.${ext}`;
}

export function boundComposerMutations(
  store: AgentThreadStore,
  actions: ReturnType<typeof useBoundComposer>["actions"],
  enqueueOffline: (text: string, options?: SendTurnOptions) => void,
) {
  const uploadedMeta = new Map<string, UploadedImageMeta>();

  // A disconnected native session still owns this thread. Only a legacy hello enables legacy writes.
  function session() {
    const state = store.getSnapshot();
    if (state.nativeThreadSessionAvailable === false) return null;
    if (!actions || !state.nativeThreadSessionAvailable || !canSendLiveOwnerAction(state)) {
      throw new Error("The thread is reconnecting.");
    }
    return actions;
  }

  function toNativeAttachments(opts?: SendTurnOptions): readonly ChatImageAttachment[] {
    const ids = opts?.attachments;
    if (!ids || ids.length === 0) return [];
    const stagedById = new Map((opts?.stagedImages ?? []).map((img) => [img.uploadId, img]));
    return ids.map((id) => {
      const staged = stagedById.get(id);
      const cached = uploadedMeta.get(id);
      const mimeType = staged?.mime ?? cached?.mimeType ?? "image/png";
      const rawName = (staged?.name ?? cached?.name ?? defaultImageNameForMime(mimeType)).trim();
      const name = (rawName || defaultImageNameForMime(mimeType)).slice(0, 255);
      const rawSize = staged?.totalBytes ?? cached?.sizeBytes ?? 1;
      const sizeBytes = Number.isInteger(rawSize) && rawSize >= 0 ? rawSize : 1;
      return Schema.decodeUnknownSync(ChatImageAttachment)({
        type: "image",
        id,
        name,
        mimeType,
        sizeBytes,
      });
    });
  }

  return {
    async send(text: string, opts?: SendTurnOptions) {
      const current = session();
      if (current) await current.send(text, false, toNativeAttachments(opts));
      else if (canSendLiveOwnerAction(store.getSnapshot())) await store.sendTurn(text, opts);
      else enqueueOffline(text, opts);
    },
    async upload(bytes: Uint8Array, fileName?: string) {
      session();
      const uploaded = await store.uploadImage(bytes, fileName);
      if (uploaded && typeof uploaded.uploadId === "string" && uploaded.uploadId.length > 0) {
        if (uploadedMeta.size >= MAX_REMEMBERED_UPLOAD_META) {
          const oldest = uploadedMeta.keys().next().value;
          if (oldest !== undefined) uploadedMeta.delete(oldest);
        }
        uploadedMeta.set(uploaded.uploadId, {
          name: fileName?.trim() || defaultImageNameForMime(uploaded.mime),
          mimeType: uploaded.mime,
          sizeBytes: uploaded.totalBytes,
        });
      }
      return uploaded;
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
