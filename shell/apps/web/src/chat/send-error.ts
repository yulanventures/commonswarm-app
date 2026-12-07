/**
 * Pure composer send-failure formatter preserving actionable server `detail`,
 * error `code`, and HTTP `status` while redacting secrets and local paths.
 */
import { sanitizeDiagnosticText } from "../../../../packages/contracts/src/index.ts";
import { fileActionErrorMessage } from "../../../../packages/runtime/src/index.ts";

export const COMPOSER_NOT_SENT_MESSAGE = "Not sent. Your message is still here.";

export function formatSendFailureMessage(error: unknown): string {
  const code =
    error && typeof error === "object" && "code" in error && typeof (error as { code?: unknown }).code === "string"
      ? (error as { code: string }).code.trim()
      : "";
  const rawStatus =
    error && typeof error === "object" && "status" in error
      ? (error as { status?: unknown }).status
      : undefined;
  const status =
    typeof rawStatus === "number" && Number.isSafeInteger(rawStatus) && rawStatus >= 100 && rawStatus <= 599
      ? rawStatus
      : undefined;
  const detail =
    error && typeof error === "object" && "detail" in error && typeof (error as { detail?: unknown }).detail === "string"
      ? (error as { detail: string }).detail.trim()
      : "";

  if (error instanceof Error && error.name === "ChatSendRefusedError") {
    return error.message;
  }
  if (code === "file_too_large") {
    return "Attachment is larger than the 25 MB file limit.";
  }
  if (
    code === "channel_archived" ||
    code === "channel_not_found" ||
    code === "signal_attachment_scope_mismatch" ||
    code === "signal_attachment_unavailable" ||
    code === "signal_attachment_version_unavailable" ||
    code === "file_not_found"
  ) {
    return fileActionErrorMessage(error, "upload");
  }
  if (detail.length > 0) {
    return sanitizeDiagnosticText(detail, 220);
  }

  const tags: string[] = [];
  if (code && code !== "ipc_error" && code !== (status !== undefined ? `http_${status}` : "")) {
    tags.push(code);
  }
  if (status !== undefined) {
    tags.push(`HTTP ${status}`);
  }
  const tagText = tags.join(", ");

  const rawReason = error instanceof Error ? error.message.trim() : "";
  const reason =
    rawReason.length > 0 && rawReason !== "Operation failed." && rawReason !== COMPOSER_NOT_SENT_MESSAGE
      ? sanitizeDiagnosticText(rawReason, 160).replace(/\.+$/, "")
      : "";

  if (reason.length > 0) {
    const suffix = tagText && !reason.includes(tagText) ? ` (${tagText})` : "";
    return `Not sent: ${reason}${suffix}. Your message is still here.`;
  }
  if (tagText.length > 0) {
    return `Not sent (${tagText}). Your message is still here.`;
  }
  return COMPOSER_NOT_SENT_MESSAGE;
}
