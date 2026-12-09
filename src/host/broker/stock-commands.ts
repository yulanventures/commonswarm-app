import { isRuntimeMode, minRuntimeMode, type RuntimeMode } from "../engine-adapter/types.js";

function record(raw: unknown): Record<string, unknown> | undefined {
  return raw && typeof raw === "object" && !Array.isArray(raw) ? raw as Record<string, unknown> : undefined;
}

const id = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,127}$/.test(value);

const validAttachmentName = (value: unknown): value is string =>
  typeof value === "string" &&
  value.length > 0 &&
  value.length <= 255 &&
  value.trim().length > 0 &&
  value !== "." &&
  value !== ".." &&
  !/[/\\\x00-\x1f\x7f]/.test(value);

export function stockCommand(
  raw: unknown,
  threadId: string,
  ceiling: RuntimeMode,
  hasAttachment: (attachment: string) => boolean,
): Record<string, unknown> | null {
  const input = record(raw);
  if (input?.threadId !== threadId || !id(input.commandId)) return null;
  const command = { type: input.type, commandId: input.commandId, threadId };
  switch (input.type) {
    case "message.dispatch":
    case "queued-run.edit": {
      if (typeof input.text !== "string" || input.text.length > 100_000) return null;
      const attachments = input.attachments;
      if ((attachments !== undefined || input.type === "message.dispatch") &&
          (!Array.isArray(attachments) || attachments.length > 12)) return null;
      const safeAttachments = [];
      for (const rawAttachment of (Array.isArray(attachments) ? attachments : [])) {
        const attachment = record(rawAttachment);
        if (!attachment || !id(attachment.id) || !hasAttachment(attachment.id) ||
            (attachment.type !== "image" && attachment.type !== "file") ||
            !validAttachmentName(attachment.name) ||
            typeof attachment.mimeType !== "string" || attachment.mimeType.length > 100 ||
            typeof attachment.sizeBytes !== "number" || !Number.isSafeInteger(attachment.sizeBytes) ||
            attachment.sizeBytes < 1) return null;
        safeAttachments.push({
          id: attachment.id, type: attachment.type, name: attachment.name,
          mimeType: attachment.mimeType, sizeBytes: attachment.sizeBytes,
        });
      }
      if (input.type === "queued-run.edit") {
        return id(input.runId) ? {
          ...command, runId: input.runId, text: input.text,
          ...(attachments === undefined ? {} : { attachments: safeAttachments }),
        } : null;
      }
      const mode = record(input.dispatchMode);
      if (!id(input.messageId) || !mode) return null;
      const dispatchMode = mode.type === "start_immediately" || mode.type === "queue_after_active"
        ? { type: mode.type }
        : mode.type === "steer_active" && id(mode.targetRunId)
          ? { type: mode.type, targetRunId: mode.targetRunId } : null;
      const intent = mode.type === "steer_active" ? "steer" : input.deliveryIntent;
      return dispatchMode ? {
        ...command, messageId: input.messageId, text: input.text, attachments: safeAttachments, dispatchMode,
        ...(intent === "auto" || intent === "steer" || intent === "restart" ? { deliveryIntent: intent } : {}),
        ...(input.explicitQueue === true && mode.type === "queue_after_active" ? { explicitQueue: true } : {}),
        createdBy: "user", creationSource: "web",
      } : null;
    }
    case "run.interrupt":
      return id(input.runId) ? { ...command, runId: input.runId, holdQueue: true } : null;
    case "thread.stop":
    case "queue.resume":
      return command;
    case "queued-run.start":
    case "queued-run.cancel":
      return id(input.runId) ? { ...command, runId: input.runId } : null;
    case "queued-run.reorder":
      return id(input.runId) && (input.beforeRunId === null || id(input.beforeRunId))
        ? { ...command, runId: input.runId, beforeRunId: input.beforeRunId } : null;
    case "queued-message.promote-to-steer":
      return id(input.queuedRunId) && id(input.targetRunId)
        ? { ...command, queuedRunId: input.queuedRunId, targetRunId: input.targetRunId } : null;
    case "thread.runtime-mode.set":
      return isRuntimeMode(input.runtimeMode)
        ? { ...command, runtimeMode: minRuntimeMode(input.runtimeMode, ceiling) } : null;
    case "thread.interaction-mode.set":
      return input.interactionMode === "default" || input.interactionMode === "plan"
        ? { ...command, interactionMode: input.interactionMode } : null;
    case "thread.metadata.update":
      return typeof input.title === "string" && input.title.trim().length > 0 && input.title.length <= 255
        ? { ...command, title: input.title.trim() } : null;
    case "thread.visit":
      return typeof input.visitedAt === "string" && input.visitedAt.length <= 40 && Number.isFinite(Date.parse(input.visitedAt))
        ? { ...command, visitedAt: input.visitedAt, opened: input.opened === true } : null;
    default:
      return null;
  }
}

export function stockCommandCanRun(command: Record<string, unknown>): boolean {
  return command.type === "message.dispatch" || command.type === "queue.resume" ||
    command.type === "queued-run.start" || command.type === "queued-message.promote-to-steer";
}
