/**
 * Closed allowlist for why a bound thread could not open. Raw host or relay text never reaches
 * the screen: an unknown code maps to `unavailable` with Reconnect.
 */
export type BoundThreadFailureStage = "authorize" | "stream" | "connect";
export type BoundThreadFailureCode =
  | "not_paired"
  | "host_offline"
  | "timeout"
  | "session_changed"
  | "unavailable";
export type BoundThreadFailureAction = "pair" | "refresh" | "reconnect";

export interface BoundThreadFailure {
  readonly code: BoundThreadFailureCode;
  readonly stage: BoundThreadFailureStage;
  readonly action: BoundThreadFailureAction;
  readonly elapsedMs: number;
  /** Opaque per-attempt reference for support; carries no host, account or key data. */
  readonly correlationId: string;
}

const CODE_BY_SOURCE: Readonly<Record<string, BoundThreadFailureCode>> = Object.freeze({
  untrusted_control_key: "not_paired",
  untrusted_pq_control_key: "not_paired",
  control_key_revoked: "not_paired",
  control_key_cloud_revoked: "not_paired",
  owner_auth_required: "not_paired",
  host_offline: "host_offline",
  transport_closed: "host_offline",
  network_error: "host_offline",
  command_timeout: "timeout",
  auth_timeout: "timeout",
  request_timeout: "timeout",
  stale_context: "session_changed",
  stale_binding_epoch: "session_changed",
  stale_device_generation: "session_changed",
  // `forbidden` from the thread store means the owner lane is not live for this binding.
  forbidden: "host_offline",
});

/** `ConnectionTransientError.reason` from the config session (no `code` field). */
const CODE_BY_TRANSIENT_REASON: Readonly<Record<string, BoundThreadFailureCode>> = Object.freeze({
  timeout: "timeout",
  transport: "host_offline",
  network: "host_offline",
});

const ACTION_BY_CODE: Readonly<Record<BoundThreadFailureCode, BoundThreadFailureAction>> = Object.freeze({
  not_paired: "pair",
  host_offline: "reconnect",
  timeout: "reconnect",
  session_changed: "refresh",
  unavailable: "reconnect",
});

const LABEL_BY_CODE: Readonly<Record<BoundThreadFailureCode, string>> = Object.freeze({
  not_paired: "This app is not paired with the host.",
  host_offline: "The host is offline.",
  timeout: "The host did not answer.",
  session_changed: "This thread changed.",
  unavailable: "Could not open this thread on the host.",
});

function readCode(err: unknown, key: "serverCode" | "code" | "reason"): string | null {
  if (!err || typeof err !== "object") return null;
  const value = (err as Record<string, unknown>)[key];
  return typeof value === "string" ? value : null;
}

/** Map any thrown value to an allowlisted failure. Host text is read only as a lookup key. */
export function classifyBoundThreadFailure(
  err: unknown,
  stage: BoundThreadFailureStage,
  elapsedMs: number,
  correlationId: string,
): BoundThreadFailure {
  const server = readCode(err, "serverCode");
  const local = readCode(err, "code");
  const reason = readCode(err, "reason");
  const code =
    (server && Object.hasOwn(CODE_BY_SOURCE, server) ? CODE_BY_SOURCE[server] : undefined) ??
    (local && Object.hasOwn(CODE_BY_SOURCE, local) ? CODE_BY_SOURCE[local] : undefined) ??
    (reason && Object.hasOwn(CODE_BY_TRANSIENT_REASON, reason) ? CODE_BY_TRANSIENT_REASON[reason] : undefined) ??
    "unavailable";
  return Object.freeze({
    code,
    stage,
    action: ACTION_BY_CODE[code],
    elapsedMs: Math.max(0, Math.round(elapsedMs)),
    correlationId,
  });
}

export function boundThreadFailureLabel(failure: BoundThreadFailure | null | undefined): string {
  return LABEL_BY_CODE[failure?.code ?? "unavailable"];
}

export function formatBoundThreadDiagnostic(failure: BoundThreadFailure): string {
  const seconds = (failure.elapsedMs / 1000).toFixed(1);
  return `${failure.stage}, ${seconds} s, ref ${failure.correlationId}`;
}

export function newBoundThreadCorrelationId(): string {
  const bytes = new Uint8Array(4);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
