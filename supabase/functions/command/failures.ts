/** Durable, secret-minimising records for command failures that escape a transaction. */

export type CommandFailureReason =
  | "internal_error"
  | "lock_timeout"
  | "test_rollback";

export interface DurableCommandFailure {
  command_kind: string;
  reason: CommandFailureReason;
  db_code: string | null;
  detail: string;
  request_id: string;
}

export interface CommandFailureResult {
  status: 500 | 503;
  body: { error: "internal_error" | "temporarily_unavailable" };
}

export type InsertCommandFailure = (
  failure: DurableCommandFailure,
) => Promise<void>;

const FAILURE_UNSAFE_GLOBAL_RE =
  /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu;

function boundedSafeText(value: string, maximum: number): string {
  return value.replace(FAILURE_UNSAFE_GLOBAL_RE, "").slice(0, maximum);
}

/** Read only a stable database/library code from an unknown thrown value. */
export function dbCode(error: unknown): string | null {
  if (error === null || typeof error !== "object") return null;
  const code = (error as Record<string, unknown>).code;
  return typeof code === "string" && code.length > 0 ? code : null;
}

/** Keep the existing bounded error presentation without copying request data. */
export function safeError(error: unknown): string {
  if (error instanceof Error) {
    return boundedSafeText(`${error.name}: ${error.message}`, 512);
  }
  return "unknown error";
}

/** Admin diagnostics must never echo SQL values, bearer material or URLs.
 * Read only the class/message, never postgres detail, query or parameters.
 */
export function safeAdminError(error: unknown): string {
  if (!(error instanceof Error)) return "unknown error";
  const redact = (value: string) => value
    .replace(/swm_[A-Za-z0-9_-]+/gu, "[credential]")
    .replace(/[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/gu, "[token]")
    .replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s]+/giu, "[url]")
    .replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.|'')*'/gu, "[value]")
    .replace(/\b(?:password|secret|token|credential|authorization)\s*[:=]\s*\S+/giu, "[secret]");
  return boundedSafeText(redact(`${error.name}: ${error.message}`), 512);
}

/** By SQLSTATE, never by message: 55P03 and 40P01 rolled back in full, so both get the retryable 503. */
export function classifyCommandFailure(
  isTestRollback: boolean,
  code: string | null,
): CommandFailureReason {
  if (isTestRollback) return "test_rollback";
  return code === "55P03" || code === "40P01" ? "lock_timeout" : "internal_error";
}

/** Build the allowlisted row; request bodies and credentials are not inputs. */
export function durableCommandFailure(input: {
  commandKind: string;
  reason: CommandFailureReason;
  code: string | null;
  error: unknown;
  requestId: string;
}): DurableCommandFailure {
  const commandKind = boundedSafeText(input.commandKind, 64) || "unknown";
  const code = input.code === null
    ? null
    : boundedSafeText(input.code, 64) || null;
  return {
    command_kind: commandKind,
    reason: input.reason,
    db_code: code,
    detail: safeError(input.error),
    request_id: input.requestId,
  };
}

/** Attempt one diagnostic insert without ever replacing the original response. */
export async function finishCommandFailure(
  failure: DurableCommandFailure,
  insert: InsertCommandFailure,
  onInsertFailure: (error: unknown) => void = () => {},
): Promise<CommandFailureResult> {
  try {
    await insert(failure);
  } catch (error) {
    try {
      onInsertFailure(error);
    } catch {
      // Reporting a diagnostic failure must not mask the command failure either.
    }
  }
  return failure.reason === "lock_timeout"
    ? { status: 503, body: { error: "temporarily_unavailable" } }
    : { status: 500, body: { error: "internal_error" } };
}

/** An OAuth admin transaction that ended in SQLSTATE 40P01 rolled back in full, and its
 * failure card caches no result (recordAdminFailure), so the same command_id can run again.
 * Read by code, never by message. */
export function adminFailureRetryable(error: unknown): boolean {
  return dbCode(error) === "40P01";
}

/** OAuth admin failure response. A retryable failure adds `retryable: true` (the
 * `{ error, request_id, retryable }` envelope the clients parse); every other body is unchanged. */
export function adminOAuthFailureResult(
  error: unknown,
  code: "admin_command_failed" | "admin_failure_audit_unavailable",
): { status: 503; body: { error: string; retryable?: true } } {
  return { status: 503, body: adminFailureRetryable(error) ? { error: code, retryable: true } : { error: code } };
}

/** Activity edge failure response (maintainer ruling 30). By SQLSTATE, never by message: a 40P01
 * rolled back in full, so it gets the 503 of finishCommandFailure; 55P03 and every other failure
 * keep the activity edge's 500. */
export function activityFailureResult(error: unknown): CommandFailureResult {
  return dbCode(error) === "40P01"
    ? { status: 503, body: { error: "temporarily_unavailable" } }
    : { status: 500, body: { error: "internal_error" } };
}
