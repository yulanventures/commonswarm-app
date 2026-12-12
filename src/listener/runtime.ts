import { AgentQuarantine } from "../cloud/agent-quarantine.js";
import { createHash } from "node:crypto";
import {
  CommandHttpError,
  CommandTransportError,
  declareAgentModel,
  SIGNAL_REQUEST_TIMEOUT_MS,
  type SignalRecord,
} from "../cloud/command-client.js";
import type { CloudTarget } from "../cloud/config.js";
import {
  DeliveryCommandClient,
  DeliveryHttpError,
  DeliveryProtocolError,
  DeliveryMalformedResponseError,
  DeliveryResponseError,
  DeliveryTransportError,
  DELIVERY_REQUEST_TIMEOUT_MS,
  H0_SEAT_CLAIM_REFUSED_CODE,
  H0_SEAT_LISTENER_STOP_SENTENCE,
  type DeliveryClaimResult,
  type DeliveryRow,
  type DeliveryOutcome,
} from "../cloud/delivery.js";
import {
  classifySignalReadFailure,
  CONFIRMED_CREDENTIAL_LOSS_CODES,
  COMMAND_CONFIRMED_CREDENTIAL_LOSS_CODES,
  decayFollowAttempt,
  followErrorEnvelope,
  followHttpDetails,
  isConfirmedCredentialHttpFailure,
  isFollowCredentialFailure,
  isRestartableReadError,
  isRetryableFollowError,
  ListenerCredentialStateMismatchError,
  nextFollowBackoffMs,
  readAgentSignalPage,
  SIGNAL_READ_TIMEOUT_MS,
  SignalHttpError,
  SignalMalformedError,
  type AgentSignalPage,
  type SignalReadFailureClassification,
  type SignalCursor,
} from "../cloud/signals.js";
import {
  RenewalCredentialCheckError,
  RenewalRetryError,
  RenewalReauthorisationRequired,
  RenewalRevoked,
  RENEW_TIMEOUT_MS,
} from "../cloud/renewal.js";
import { ACP_DEFAULT_REQUEST_TIMEOUT_MS } from "../host/bounds.js";
import { AcpHostError, TRANSIENT_ACP_CODES } from "../host/types.js";
import type {
  ListenerDeliveryJournal,
  ListenerDeliveryJournalRecord,
} from "./delivery-journal.js";
import { newReceivedAskRecord } from "./engine.js";
import {
  newObservedNoteRecord,
  newRoutedMainRecord,
} from "./file-store.js";
import {
  decideListenerRoute,
  LISTENER_MAIN_QUEUE_MAX,
  pendingMainEntry,
  type FilePendingMainQueue,
  type ListenerRouteDecision,
  type ListenerRouteMode,
} from "./main-routing.js";
import {
  LISTENER_DELIVERY_MAX_LEASE_MS,
  LISTENER_LEASE_CLOCK_SKEW_ALLOWANCE_MS,
  LISTENER_PROMPT_TIMEOUT_MS,
} from "./types.js";
export { LISTENER_DELIVERY_MAX_LEASE_MS };
import type {
  ListenerDeliveryHoldReleaseReason,
} from "./types.js";
import type {
  ListenerEffectRecord,
  ListenerEffectStore,
  ListenerModel,
  ListenerProcessResult,
  ListenerPromptMode,
  ListenerPromptResult,
  ListenerReplyPoster,
  ListenerSenderProvenance,
  ListenerSenderProvenanceContext,
} from "./types.js";
import type { ActivityPublishErrorCode } from "./activity.js";
import {
  IDLE_POLL_DEFAULT_MS,
  IDLE_POLL_MAX_MS,
  nextIdlePollMs,
} from "../cloud/idle-poll.js";
import type { WakeHint } from "../cloud/wake.js";
import {
  createWakeSubscriber,
  LISTENER_RECONCILE_POLL_MS,
  LISTENER_WAKE_MODE_PUSH,
  type ListenerWakeStatus,
  type WakeHandle,
} from "./wake.js";

export const LISTENER_PAGE_LIMIT = 100;
export const LISTENER_CLAIM_REFUSALS_BEFORE_READ = 3;
export const LISTENER_IDLE_POLL_MS = IDLE_POLL_DEFAULT_MS;
export const LISTENER_IDLE_POLL_MAX_MS = IDLE_POLL_MAX_MS;
export const LISTENER_DELIVERY_SAFETY_MARGIN_MS = 30_000;
export const LISTENER_ACK_ONLY_MINIMUM_MS =
  DELIVERY_REQUEST_TIMEOUT_MS + LISTENER_DELIVERY_SAFETY_MARGIN_MS;
export const LISTENER_REPLY_ONLY_MINIMUM_MS =
  SIGNAL_REQUEST_TIMEOUT_MS + LISTENER_ACK_ONLY_MINIMUM_MS;
export const LISTENER_PROMPT_START_MINIMUM_MS =
  SIGNAL_READ_TIMEOUT_MS +
  ACP_DEFAULT_REQUEST_TIMEOUT_MS +
  LISTENER_REPLY_ONLY_MINIMUM_MS;
export const LISTENER_DELIVERY_HOLD_BUDGET_MS = LISTENER_PROMPT_TIMEOUT_MS;
export const LISTENER_DELIVERY_RETRY_INITIAL_MS = 500;
export const LISTENER_DELIVERY_RETRY_MAX_MS = 30_000;
/** EADDRNOTAVAIL probes slowly so the listener does not amplify port exhaustion. */
export const LISTENER_HOST_PORTS_PROBE_MS = 60_000;
/**
 * Confirmed-loss answers required before a permanent credential stop, counting
 * the answer that opened the window. Three checks are the floor.
 */
export const CREDENTIAL_LOSS_CONFIRM_MIN_CHECKS = 3;
export const CREDENTIAL_LOSS_CONFIRM_INTERVAL_MS = 5 * 60_000;
export const RENEWAL_WINDOW_RETRY_MS = 30_000;
export const LISTENER_REQUEST_WAIT_FLOOR_MS = 1_000;
export const RENEWAL_PENDING_WRITE_ALLOWANCE_MS = 5_000;
export const RENEWAL_SERVER_CLOCK_LEAD_ALLOWANCE_MS = 30_000;
export const RENEWAL_EXPIRY_HEADROOM_MS = 8_000;
export const RENEWAL_WINDOW_EXPIRY_MARGIN_MS =
  2 * RENEW_TIMEOUT_MS + RENEWAL_SERVER_CLOCK_LEAD_ALLOWANCE_MS +
  2 * LISTENER_REQUEST_WAIT_FLOOR_MS + 2 * RENEWAL_PENDING_WRITE_ALLOWANCE_MS +
  RENEWAL_EXPIRY_HEADROOM_MS;
export const CREDENTIAL_LOSS_CONFIRM_WINDOW_MS =
  (CREDENTIAL_LOSS_CONFIRM_MIN_CHECKS - 1) * CREDENTIAL_LOSS_CONFIRM_INTERVAL_MS;

export const READ_FATAL_ANSWERS = Object.freeze({
  credentialCodes: CONFIRMED_CREDENTIAL_LOSS_CODES,
  configurationCode: "delivery_configuration_missing",
  refusals: Object.freeze([
    [400, "invalid_request"],
    [404, "channel_not_found"],
  ] as const),
});

export const COMMAND_FATAL_ANSWERS = Object.freeze({
  credentialCodes: COMMAND_CONFIRMED_CREDENTIAL_LOSS_CODES,
  h0FenceCode: H0_SEAT_CLAIM_REFUSED_CODE,
  refusals: Object.freeze([
    [400, "invalid_request"],
    [409, "command_id_conflict"],
    [409, "delivery_ack_conflict"],
    [409, "delivery_not_surfaced"],
    [413, "payload_too_large"],
    // command/index.ts version gate: the compiled client version cannot change on retry.
    [426, "upgrade_required"],
    [403, H0_SEAT_CLAIM_REFUSED_CODE],
  ] as const),
});

function exactRefusal(
  set: readonly (readonly [number, string])[],
  status: number,
  code: string | null,
): boolean {
  return code !== null && set.some(([s, c]) => s === status && c === code);
}

function fatalReadRefusal(error: unknown): boolean {
  const http = followHttpDetails(error);
  return http !== null && exactRefusal(
    READ_FATAL_ANSWERS.refusals, http.status, followErrorEnvelope(error).error,
  );
}

function fatalCommandRefusal(error: DeliveryHttpError): boolean {
  return error.recognizedEnvelope && exactRefusal(
    COMMAND_FATAL_ANSWERS.refusals, error.status, error.code,
  );
}

export class ListenerH0SeatError extends Error {
  readonly code = H0_SEAT_CLAIM_REFUSED_CODE;
  constructor() {
    super(H0_SEAT_LISTENER_STOP_SENTENCE);
    this.name = "ListenerH0SeatError";
  }
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export type ListenerDeliveryMode = "durable_claim" | "cursor_fallback";

export type ListenerDeliveryClient = Pick<
  DeliveryCommandClient,
  "claimAgentInbox" | "ackAgentDelivery"
>;

export type ListenerDeliveryJournalClient = Pick<
  ListenerDeliveryJournal,
  | "read"
  | "reserveClaim"
  | "recordClaimAttempt"
  | "recordLease"
  | "prepareAck"
  | "clearActive"
>;

export class ListenerCapabilityError extends Error {
  static readonly CODES = Object.freeze([
    "sender_relation_capability_missing",
    "cursor_capability_missing",
    "delivery_capability_inconsistent",
    "delivery_configuration_missing",
  ] as const);
  static readonly READ_EDGE_CODES: readonly string[] =
    ListenerCapabilityError.CODES.filter((code) => code !== "delivery_configuration_missing");
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "ListenerCapabilityError";
    this.code = code;
  }
}

export interface ListenerCredentialSession {
  bearer(): Promise<string>;
  readonly expiry?: number | null;
  readonly renewalDue?: boolean;
  readonly renewalAt?: number | null;
}

export class ListenerLeaseResponseError extends Error {
  override name = "ListenerLeaseResponseError";
}

export interface ListenerRuntimeModel extends ListenerModel {
  start(): Promise<void>;
  cancel(): void;
  close(): Promise<void>;
}

/** Stand-in so the listener never constructs a provider host. start() and prompt() throw. */
export class NullListenerModel implements ListenerRuntimeModel {
  async start(): Promise<void> {
    throw new Error("listener never starts a model");
  }
  async prompt(
    _signal: SignalRecord,
    _mode: ListenerPromptMode,
    _prompt: string,
    _attempt: number,
  ): Promise<ListenerPromptResult> {
    throw new Error("listener never prompts a model");
  }
  cancel(): void {}
  async close(): Promise<void> {}
}

export type ListenerRuntimeEvent =
  | {
    type: "ready";
    workspaceId: string;
    principalId: string;
    cadenceMs?: number;
    ts: string;
  }
  | {
    type: "idle_poll";
    intervalMs: number;
    pushReconcileWait?: boolean;
    ts: string;
  }
  | {
    type: "canary_attempt";
    attempt: number;
    total: number;
    passed: boolean;
    reason: string | null;
    ts: string;
  }
  | { type: "model_declared"; ok: boolean; model: string; ts: string }
  | {
    type: "effect";
    signalId: string;
    status: ListenerProcessResult["status"] | "observed" | "routed_main";
    failureCode: string | null;
    ts: string;
  }
  | {
    type: "read_retry";
    attempt: number;
    episodeAttempt: number;
    episodeStartedAt: string;
    failure: SignalReadFailureClassification;
    code: string;
    renewalExpiresAt?: string;
    delayMs: number;
    ts: string;
  }
  | {
    type: "read_recovered";
    attempts: number;
    durationMs: number;
    startedAt: string;
    ts: string;
  }
  | { type: "malformed_row"; index: number; ts: string }
  | { type: "claim_retry"; code: string; attempts: number; delayMs: number; renewalExpiresAt?: string; ts: string }
  | { type: "claim_retry_cleared"; ts: string }
  | { type: "ack_retry"; code: string; attempt: number; delayMs: number; renewalExpiresAt?: string; ts: string }
  | { type: "ack_retry_cleared"; ts: string }
  | {
    type: "activity_publish_failure";
    code: ActivityPublishErrorCode;
    ts: string;
  }
  | {
    type: "delivery_mode";
    mode: ListenerDeliveryMode;
    pendingDeliveryCount: number | null;
    ts: string;
  }
  | {
    type: "delivery_claim";
    signalId: string | null;
    pendingDeliveryCount: number;
    terminalDeliveryFailureCount: number;
    ts: string;
  }
  | { type: "delivery_terminal_failures"; count: number; ts: string }
  | {
    /**
     * The seat was handed back before this delivery reached a terminal effect,
     * so the next delivery can be claimed now instead of after the lease.
     */
    type: "delivery_hold_released";
    signalId: string;
    reason: ListenerDeliveryHoldReleaseReason;
    heldMs: number;
    ts: string;
  }
  | {
    type: "delivery_ack";
    signalId: string;
    outcome: DeliveryOutcome;
    ts: string;
  }
  | {
    type: "routing_decision";
    signalId: string;
    routeMode: ListenerRouteMode;
    decision: ListenerRouteDecision;
    threshold: number | null;
    bodyLength: number;
    ts: string;
  }
  | {
    type: "main_queue";
    signalId: string;
    pendingCount: number;
    droppedOldest: boolean;
    droppedCount: number;
    ts: string;
  }
  | {
    type: "main_queue_full";
    pendingCount: number;
    limit: number;
    ts: string;
  }
  | {
    type: "wake";
    wake: ListenerWakeStatus;
    ts: string;
  }
  | {
    /**
     * A confirmed credential-loss answer started or continued the confirmation
     * window. The listener is still running. `stopAt` is when it will stop if
     * every remaining check also confirms the loss.
     */
    type: "credential_check";
    stopAt: string;
    checks: number;
    code: string;
    edge: "read" | "command";
    renewalExpiresAt?: string;
    nextAttemptAt?: string;
    ts: string;
  }
  | {
    type: "credential_check_cleared";
    ts: string;
  };

export interface ListenerRuntimeOptions {
  target: CloudTarget;
  workspaceId: string;
  principalId: string;
  credentialSession: ListenerCredentialSession;
  store: ListenerEffectStore;
  model: ListenerRuntimeModel;
  signal?: AbortSignal;
  fetcher?: typeof fetch;
  now?: () => number;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  random?: () => number;
  pageLimit?: number;
  pollMs?: number;
  onEvent?: (event: ListenerRuntimeEvent) => void;
  readPage?: (input: {
    token: string;
    after: SignalCursor | null;
    limit: number;
    signal?: AbortSignal;
    onMalformedRow: (index: number) => void;
  }) => Promise<AgentSignalPage>;
  poster?: ListenerReplyPoster;
  declareModel?: string;
  listenerInstanceId?: string;
  deliveryJournal?: ListenerDeliveryJournalClient;
  deliveryClient?: ListenerDeliveryClient;
  resolveSenderProvenance?: (
    signal: SignalRecord,
    context: ListenerSenderProvenanceContext,
  ) => Promise<ListenerSenderProvenance>;
  onBroadcastsConsumed?: (signalIds: readonly string[]) => Promise<void>;
  routeMode?: ListenerRouteMode;
  deferOverChars?: number | null;
  pendingMainQueue?: Pick<FilePendingMainQueue, "enqueue"> & Partial<Pick<FilePendingMainQueue, "count" | "readForDelivery">>;
  /** Optional native-wake arrival hook (e.g., CodexQueueAdapter via NativeWakeBridge). */
  onMainArrival?: (signal: SignalRecord) => Promise<void> | void;
  /**
   * Bound on one delivery's hold of the worker seat, measured from the moment
   * the claim was RESERVED (the journal's claimCreatedAt), which precedes the
   * lease grant by one claim round trip, so the measured hold is never shorter
   * than the real one. Defaults to LISTENER_DELIVERY_HOLD_BUDGET_MS; `cswarm
   * listen start --turn-budget` passes the same value it gives a prompt turn.
   *
   * Not clamped to the server lease. leaseSpent refuses to START a phase when
   * what is left of the lease is under the phase minimum; it does not interrupt
   * a running turn, so a turn budget above the lease really does hold the
   * worker past it.
   *
   * The first process attempt of a lease always runs, so a budget shorter than
   * one turn cannot starve a delivery; the bound stops the SECOND and later
   * attempts and replaces the wait-out-the-lease sleep with an immediate
   * release.
   */
  deliveryHoldBudgetMs?: number;
  wake?: WakeHandle;
  createWake?: (target: CloudTarget) => WakeHandle;
}

export type ListenerRuntimeStop =
  | { reason: "cancelled" }
  | { reason: "credential"; error: Error }
  | { reason: "fatal"; error: Error };

/**
 * Whether a stopped runtime is worth starting again (D-051 companion 2).
 *
 * Honouring `retryable: false` correctly turns a saturation failure into a
 * terminated receiver. The server computes `retryable` from SQLSTATE, so a
 * condition that clears on its own still arrives here as fatal — and a bounded
 * restart is what keeps a receiver from being killed by a transient ceiling.
 * The immediate veto and this outer recovery are different layers: the client
 * still does not retry the refused read, and the supervisor may later start a
 * fresh runtime.
 *
 * The line is drawn at "could the same read plausibly succeed later", and it is
 * drawn by ENUMERATION, not by exclusion — see `isRestartableRuntimeError`.
 *
 * ~~Superseded (2026-08-05, dead), both written before D-057 closed the
 * classification: "nothing in this repo restarts one" — false, this function is
 * what restarts one, bounded, via `runListenerSupervisor`; and "Everything
 * else — 5xx, transport, timeouts, a dead model child — is worth a bounded
 * number of further attempts" — false, an unrecognised failure now returns
 * false and acquires no decision.~~
 */
export function isRestartableListenerStop(stop: ListenerRuntimeStop): boolean {
  if (stop.reason !== "fatal") return false;
  return isRestartableRuntimeError(stop.error);
}

/**
 * D-057: CLOSED classification over every error type the runtime can reach a
 * fatal stop with. A restart decision must never be a default applied to
 * unrecognised input.
 *
 * The previous version delegated every fatal stop to the read-path predicate,
 * which excluded three signal types and returned true for everything else. The
 * runtime also emits delivery errors and ACP startup failures, so a delivery
 * 400, a 409 conflict, a malformed 2xx and a version mismatch were all
 * restartable — the supervisor would repeat delivery commands and provider
 * starts that cannot succeed, contradicting its own stated boundary. The set
 * that failed open was exactly the set the tests did not cover.
 *
 * Adding a new error type to the runtime now defaults it to "do not restart".
 * That is the safe direction: a missed restart is a stopped listener an
 * operator can see, while a wrong restart is work repeated against a server.
 */
const TRANSIENT_NETWORK_ERROR_CODES = new Set([
  "ECONNRESET",
  "ETIMEDOUT",
  "EAI_AGAIN",
  "ENOTFOUND",
  "ECONNREFUSED",
  "EPIPE",
  "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_HEADERS_TIMEOUT",
  "UND_ERR_BODY_TIMEOUT",
  "UND_ERR_SOCKET",
]);

function isTransientNetworkError(
  error: unknown,
  depth = 0,
  seen = new Set<unknown>(),
): boolean {
  if (!error || typeof error !== "object" || depth > 4 || seen.has(error)) {
    return false;
  }
  seen.add(error);
  const record = error as { code?: unknown; cause?: unknown; errors?: unknown };
  if (typeof record.code === "string" && TRANSIENT_NETWORK_ERROR_CODES.has(record.code)) {
    return true;
  }
  if (Array.isArray(record.errors) && record.errors.length > 0) {
    if (record.errors.every((inner) => isTransientNetworkError(inner, depth + 1, seen))) {
      return true;
    }
  }
  if (record.cause !== undefined) {
    return isTransientNetworkError(record.cause, depth + 1, seen);
  }
  return false;
}

function isRestartableRuntimeError(error: unknown): boolean {
  if (
    error instanceof ListenerH0SeatError ||
    (error instanceof DeliveryHttpError &&
      error.recognizedEnvelope &&
      error.code === COMMAND_FATAL_ANSWERS.h0FenceCode)
  ) {
    return false;
  }
  // Delivery: command-surface codes only. `forbidden` on this edge is not a
  // credential check, so it stays restartable like any other unconfirmed 403.
  if (error instanceof DeliveryTransportError) return true;
  if (error instanceof DeliveryHttpError) {
    if (isConfirmedCredentialHttpFailure(error.status, error.code, "command")) {
      return false;
    }
    return !fatalCommandRefusal(error);
  }
  if (error instanceof DeliveryResponseError) return true;
  if (error instanceof DeliveryMalformedResponseError) return true;
  if (error instanceof ListenerLeaseResponseError) return true;
  if (error instanceof DeliveryProtocolError) return false;
  if (error instanceof RenewalRetryError) return true;

  if (error instanceof CommandTransportError) return true;
  if (error instanceof CommandHttpError) {
    if (isConfirmedCredentialHttpFailure(error.status, error.code, "command")) {
      return false;
    }
    return error.status === 429 || error.status >= 500 ||
      error.status === 401 || error.status === 403;
  }

  if (error instanceof AcpHostError) return TRANSIENT_ACP_CODES.has(error.code);

  // A foreign read service can omit wire capabilities. Local configuration
  // errors remain fatal.
  if (error instanceof ListenerCapabilityError) {
    return error.code !== READ_FATAL_ANSWERS.configurationCode;
  }

  if (
    error instanceof RenewalReauthorisationRequired ||
    error instanceof RenewalRevoked ||
    error instanceof ListenerCredentialStateMismatchError
  ) {
    return false;
  }

  if (fatalReadRefusal(error)) {
    return false;
  }

  return isRestartableReadError(error) ||
    isForeignReadResponseFailure(error) ||
    isTransientNetworkError(error);
}

function isForeignReadResponseFailure(error: unknown): boolean {
  if (error instanceof ListenerCapabilityError) {
    return error.code !== READ_FATAL_ANSWERS.configurationCode;
  }
  if (classifySignalReadFailure(error).code === "malformed_response") return true;
  const http = followHttpDetails(error);
  return http !== null && !fatalReadRefusal(error) &&
    !isConfirmedCredentialHttpFailure(http.status, followErrorEnvelope(error).error, "read");
}

/**
 * Name-only cancellation recognition, plus the explicit caller signal state
 * adjudicated by callers. Arbitrary `aborted`/`cancelled` message substrings
 * are untrusted and must never become cancellation; typed HTTP errors can
 * never be cancellation because of their text.
 */
function isAbort(error: unknown): boolean {
  return error instanceof Error && error.name === "AbortError";
}

/**
 * Local renewal horizon and missing-secret failures stop at once. A renewal
 * HTTP credential answer is a server sample and enters the confirmation window.
 */
function isLocalCredentialLoss(error: unknown): boolean {
  if (
    error instanceof RenewalReauthorisationRequired ||
    error instanceof RenewalRevoked
  ) {
    return true;
  }
  if (followHttpDetails(error) !== null ||
    error instanceof CommandHttpError ||
    error instanceof DeliveryHttpError ||
    error instanceof SignalHttpError
  ) {
    return false;
  }
  return isFollowCredentialFailure(error);
}

/**
 * A server answer whose code, on that edge, means the credential is dead.
 * Command-edge `forbidden` is not in this set. One answer opens the
 * confirmation window; it does not stop the listener.
 */
function isServerConfirmedCredentialLoss(error: unknown): boolean {
  if (error instanceof RenewalCredentialCheckError) {
    return isConfirmedCredentialHttpFailure(error.status, error.code, "command");
  }
  if (error instanceof CommandHttpError || error instanceof DeliveryHttpError) {
    return isConfirmedCredentialHttpFailure(error.status, error.code, "command");
  }
  if (error instanceof SignalHttpError) {
    return isConfirmedCredentialHttpFailure(
      error.status,
      error.envelope.error,
      "read",
    );
  }
  return isFollowCredentialFailure(error) && followErrorEnvelope(error).error !== null;
}

function isH0SeatClaimRefusal(error: unknown): boolean {
  return error instanceof DeliveryHttpError &&
    error.recognizedEnvelope &&
    error.status === 403 &&
    error.code === COMMAND_FATAL_ANSWERS.h0FenceCode;
}

function isForeignDeliveryHttpResponse(error: DeliveryHttpError): boolean {
  return !error.recognizedEnvelope;
}

function deliveryRetryCode(error: unknown): string {
  if (error instanceof RenewalRetryError) return error.code;
  if (error instanceof DeliveryResponseError) return "malformed_response";
  if (error instanceof DeliveryHttpError) {
    return isForeignDeliveryHttpResponse(error) ? `http_${error.status}` : error.code;
  }
  return "delivery_unreachable";
}

function isRetryableDeliveryError(error: unknown): boolean {
  if (error instanceof RenewalRetryError) return true;
  if (error instanceof DeliveryTransportError) return true;
  if (error instanceof DeliveryResponseError) return true;
  if (error instanceof DeliveryMalformedResponseError) return true;
  if (!(error instanceof DeliveryHttpError)) return false;
  if (fatalCommandRefusal(error)) return false;
  if (isConfirmedCredentialHttpFailure(error.status, error.code, "command")) {
    return false;
  }
  return true;
}

function deliveryRetryDelay(
  attempt: number,
  error: unknown,
  random: () => number,
): number {
  const exponent = Math.min(20, Math.max(0, attempt - 1));
  const ceiling = Math.min(
    LISTENER_DELIVERY_RETRY_MAX_MS,
    LISTENER_DELIVERY_RETRY_INITIAL_MS * (2 ** exponent),
  );
  const jitter = Math.floor((0.5 + Math.max(0, Math.min(1, random())) * 0.5) * ceiling);
  const retryAfter = error instanceof DeliveryHttpError && error.status === 429
    ? error.retryAfterMs ?? 0
    : 0;
  return Math.max(jitter, retryAfter);
}

function validateClaimResult(result: DeliveryClaimResult): void {
  if (result.deliveries.length > 1) {
    throw new DeliveryProtocolError("delivery claim returned more than one row");
  }
}

function exactRecoveredLease(
  active: NonNullable<ListenerDeliveryJournalRecord["active"]>,
  delivery: DeliveryRow,
): boolean {
  return active.signalId === delivery.signal.id.toLowerCase() &&
    active.leaseId === delivery.leaseId.toLowerCase() &&
    active.leasedUntil === delivery.leasedUntil;
}

function authoritativeSignal(delivery: DeliveryRow): SignalRecord {
  return {
    ...delivery.signal,
    sender_owner_relation: delivery.senderOwnerRelation,
  };
}

function ackForTerminalEffect(
  record: ListenerEffectRecord,
  now: () => number,
): { outcome: DeliveryOutcome; lastErrorCode: "provider_refused" | "local_effect_failed" | "host_session_failed" | null } {
  if (record.state === "done" && record.signalKind === "ask" && record.replySignalId) {
    return { outcome: "replied", lastErrorCode: null };
  }
  if (record.state === "observed" && record.signalKind === "note") {
    return { outcome: "observed", lastErrorCode: null };
  }
  if (record.state === "routed_main") {
    return { outcome: "queued", lastErrorCode: null };
  }
  if (
    record.state === "expired" &&
    record.signalKind === "ask" &&
    Date.parse(record.askUntil) <= now()
  ) {
    return { outcome: "expired", lastErrorCode: null };
  }
  if (record.state !== "failed" || record.signalKind !== "ask") {
    throw new Error("listener effect is not a verified terminal delivery effect");
  }
  const code = record.failureCode ?? "";
  if (
    code === "model_refusal" ||
    code === "model_cancelled" ||
    code === "blank_reply"
  ) {
    return { outcome: "failed_terminal", lastErrorCode: "provider_refused" };
  }
  if (/prompt|acp|child|host|session/i.test(code)) {
    return { outcome: "failed_terminal", lastErrorCode: "host_session_failed" };
  }
  if (/post|http_|transport|reply_body/i.test(code)) {
    return { outcome: "failed_terminal", lastErrorCode: "local_effect_failed" };
  }
  return { outcome: "failed_terminal", lastErrorCode: "local_effect_failed" };
}

function isAckableTerminalEffect(
  record: ListenerEffectRecord,
  now: () => number,
): boolean {
  return (record.state === "done" &&
      record.signalKind === "ask" &&
      !!record.replySignalId) ||
    (record.state === "observed" && record.signalKind === "note") ||
    record.state === "routed_main" ||
    (record.state === "expired" &&
      record.signalKind === "ask" &&
      Date.parse(record.askUntil) <= now()) ||
    (record.state === "failed" && record.signalKind === "ask");
}

function verifyPreparedAckEffect(
  record: ListenerEffectRecord | null,
  active: NonNullable<ListenerDeliveryJournalRecord["active"]>,
  now: () => number,
): void {
  if (record === null || record.signalId !== active.signalId || active.ack === null) {
    throw new Error("prepared delivery ACK has no matching terminal effect");
  }
  const mapped = ackForTerminalEffect(record, now);
  if (
    mapped.outcome !== active.ack.outcome ||
    mapped.lastErrorCode !== active.ack.lastErrorCode
  ) {
    throw new Error("prepared delivery ACK does not match the terminal effect");
  }
}

function asError(error: unknown): Error {
  return error instanceof Error ? error : new Error(String(error));
}

function eventTime(now: () => number): string {
  return new Date(now()).toISOString();
}

async function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return;
  await new Promise<void>((resolve) => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const finish = () => {
      if (timer !== undefined) clearTimeout(timer);
      signal?.removeEventListener("abort", finish);
      resolve();
    };
    signal?.addEventListener("abort", finish, { once: true });
    timer = setTimeout(finish, ms);
  });
}

function requireCapabilities(page: AgentSignalPage): void {
  if (!page.capabilities.senderOwnerRelation) {
    throw new ListenerCapabilityError(
      ListenerCapabilityError.CODES[0],
      "the read service does not prove sender ownership; refusing to wake a model",
    );
  }
  if (!page.capabilities.cursorAfter || page.legacyCursorFallback) {
    throw new ListenerCapabilityError(
      ListenerCapabilityError.CODES[1],
      "the read service does not support lossless ascending inbox pages; refusing to wake a model",
    );
  }
}

function classifyDeliveryMode(
  page: AgentSignalPage,
  durableConfigured: boolean,
): ListenerDeliveryMode {
  const { deliveryClaim, deliveryAck } = page.capabilities;
  if (deliveryClaim && !deliveryAck) {
    throw new ListenerCapabilityError(
      ListenerCapabilityError.CODES[2],
      "the read service delivery capability is inconsistent",
    );
  }
  if ((deliveryClaim || deliveryAck) && !durableConfigured) {
    throw new ListenerCapabilityError(
      ListenerCapabilityError.CODES[3],
      "durable delivery configuration is required by the read service",
    );
  }
  return deliveryClaim && deliveryAck ? "durable_claim" : "cursor_fallback";
}

function sameEffectSignal(
  record: ListenerEffectRecord,
  signal: SignalRecord,
): boolean {
  return record.signalId === signal.id.toLowerCase() &&
    record.signalKind === signal.kind &&
    record.askBody === signal.body &&
    record.askUntil === signal.until &&
    record.senderOwnerRelation === (signal.sender_owner_relation ?? "unknown");
}

function immutableSignalFingerprint(
  signalId: string,
  signalKind: string,
  body: string,
  until: string,
  senderOwnerRelation: string,
): string {
  return createHash("sha256").update(JSON.stringify([
    signalId,
    signalKind,
    body,
    until,
    senderOwnerRelation,
  ])).digest("hex");
}

function signalFingerprint(signal: SignalRecord): string {
  return immutableSignalFingerprint(
    signal.id.toLowerCase(),
    signal.kind,
    signal.body,
    signal.until,
    signal.sender_owner_relation ?? "unknown",
  );
}

function sameRecoveredEffect(
  active: NonNullable<ListenerDeliveryJournalRecord["active"]>,
  effect: ListenerEffectRecord,
): boolean {
  return typeof active.signalFingerprint === "string" &&
    active.signalFingerprint === immutableSignalFingerprint(
      effect.signalId,
      effect.signalKind,
      effect.askBody,
      effect.askUntil,
      effect.senderOwnerRelation,
    );
}

async function readOrReplaceUnreadableEffect(
  store: ListenerEffectStore,
  signal: SignalRecord,
  now: () => number,
): Promise<ListenerEffectRecord | null> {
  try {
    return await store.read(signal.id);
  } catch {
    // Retry before replacement so one transient read does not discard a valid
    // effect. The signal came from the authoritative read/claim response.
  }
  try {
    return await store.read(signal.id);
  } catch {
    const replacement = signal.kind === "note"
      ? newObservedNoteRecord({
        signalId: signal.id,
        body: signal.body,
        until: signal.until,
        senderOwnerRelation: signal.sender_owner_relation ?? "unknown",
        updatedAt: eventTime(now),
      })
      : {
        ...newReceivedAskRecord(signal, now()),
        state: "failed" as const,
        failureCode: "local_effect_corrupt",
      };
    // A corrupt ask may have posted already, but its exact reply body/receipt
    // is no longer knowable. Terminalize the local-effect failure instead of
    // prompting a different reply under the same idempotency command id.
    await store.write(replacement);
    const repaired = await store.read(signal.id);
    if (repaired === null || !sameEffectSignal(repaired, signal)) {
      throw new Error("unreadable listener effect could not be replaced");
    }
    return repaired;
  }
}

async function closeBeforeStart(
  model: ListenerRuntimeModel,
  error: Error,
): Promise<ListenerRuntimeStop> {
  model.cancel();
  try {
    await model.close();
  } catch (closeError) {
    return { reason: "fatal", error: asError(closeError) };
  }
  return { reason: "fatal", error };
}

/**
 * Durable listener loop. The first authenticated capability-bearing read and
 * provider canary both succeed before `ready` is emitted.
 */
export async function runListenerRuntime(
  options: ListenerRuntimeOptions,
): Promise<ListenerRuntimeStop> {
  const now = options.now ?? Date.now;
  const rawSleep = options.sleep ?? defaultSleep;
  let waitGeneration = 0;
  const renewalDeadline = (): number | null => {
    const expiry = options.credentialSession.expiry;
    return expiry === null || expiry === undefined
      ? null : expiry - RENEWAL_WINDOW_EXPIRY_MARGIN_MS;
  };
  const renewalWaitBoundary = (): number | null => {
    const expiry = options.credentialSession.expiry;
    if (expiry === null || expiry === undefined || now() >= expiry) return null;
    const dueAt = options.credentialSession.renewalAt;
    if (dueAt === null) return null;
    if (dueAt !== undefined && now() < dueAt) return dueAt;
    if (dueAt === undefined && options.credentialSession.renewalDue === false) return null;
    return renewalDeadline();
  };
  const capWaitMs = (ms: number): number => {
    const boundary = renewalWaitBoundary();
    const wait = boundary === null ? ms : Math.min(ms, Math.max(0, boundary - now()));
    return Math.max(LISTENER_REQUEST_WAIT_FLOOR_MS, wait);
  };
  const mayWaitForWake = (): boolean => {
    const boundary = renewalWaitBoundary();
    return boundary === null || now() < boundary;
  };
  const sleep = async (ms: number, signal?: AbortSignal): Promise<void> => {
    const capped = capWaitMs(ms);
    if (capped <= 0) return;
    await rawSleep(capped, signal);
    if (!signal?.aborted) waitGeneration += 1;
  };
  const random = options.random ?? Math.random;
  const pageLimit = options.pageLimit ?? LISTENER_PAGE_LIMIT;
  const pollMs = options.pollMs ?? LISTENER_IDLE_POLL_MS;
  let emptyIdleStreak = 0;
  const routeMode = options.routeMode ?? "main";
  const deferOverChars = options.deferOverChars ?? null;
  const deliveryHoldBudgetMs = options.deliveryHoldBudgetMs ??
    LISTENER_DELIVERY_HOLD_BUDGET_MS;
  const abort = options.signal;
  let lastRequestWaitGeneration = -1;
  let requestGate: Promise<void> = Promise.resolve();
  const paceRequest = async (): Promise<void> => {
    const preceding = requestGate;
    let release!: () => void;
    requestGate = new Promise<void>((resolve) => { release = resolve; });
    await preceding;
    try {
      if (lastRequestWaitGeneration === waitGeneration) {
        await rawSleep(LISTENER_REQUEST_WAIT_FLOOR_MS, abort);
        if (!abort?.aborted) waitGeneration += 1;
      }
      if (abort?.aborted) throw new DOMException("listener stopped", "AbortError");
      lastRequestWaitGeneration = waitGeneration;
    } finally {
      release();
    }
  };
  const idleSleep = async (hadDelivery: boolean): Promise<void> => {
    if (hadDelivery) emptyIdleStreak = 0;
    const intervalMs = capWaitMs(nextIdlePollMs(pollMs, emptyIdleStreak, LISTENER_IDLE_POLL_MAX_MS));
    if (!hadDelivery) emptyIdleStreak += 1;
    options.onEvent?.({
      type: "idle_poll",
      intervalMs,
      ts: eventTime(now),
    });
    await sleep(intervalMs, abort);
  };
  const hasInstanceId = options.listenerInstanceId !== undefined;
  const hasJournal = options.deliveryJournal !== undefined;
  if (hasInstanceId !== hasJournal) {
    return await closeBeforeStart(
      options.model,
      new Error("listener instance id and delivery journal must be configured together"),
    );
  }
  if (hasInstanceId && !UUID_RE.test(options.listenerInstanceId!)) {
    return await closeBeforeStart(
      options.model,
      new Error("listener instance id must be a UUID"),
    );
  }
  if (options.deliveryClient !== undefined && !hasInstanceId) {
    return await closeBeforeStart(
      options.model,
      new Error("an injected delivery client requires durable delivery configuration"),
    );
  }
  if (
    !Number.isSafeInteger(deliveryHoldBudgetMs) || deliveryHoldBudgetMs <= 0
  ) {
    return await closeBeforeStart(
      options.model,
      new Error("listener delivery hold budget must be a positive number of milliseconds"),
    );
  }
  try {
    decideListenerRoute(routeMode, deferOverChars, 0);
    if (options.pendingMainQueue === undefined) {
      throw new Error("main listener routing requires a pending queue");
    }
  } catch (error) {
    return await closeBeforeStart(options.model, asError(error));
  }
  let initialJournal: ListenerDeliveryJournalRecord | null = null;
  if (hasJournal) {
    try {
      initialJournal = await options.deliveryJournal!.read();
      if (
        initialJournal.workspaceId !== options.workspaceId.toLowerCase() ||
        initialJournal.principalId !== options.principalId.toLowerCase() ||
        initialJournal.listenerInstanceId !== options.listenerInstanceId!.toLowerCase()
      ) {
        throw new Error("delivery journal identity does not match the listener");
      }
    } catch (error) {
      return await closeBeforeStart(options.model, asError(error));
    }
  }
  const quarantine = new AgentQuarantine(options.target.profileId, options.workspaceId, options.principalId);
  try {
    await options.pendingMainQueue!.readForDelivery?.(quarantine, options.workspaceId, options.principalId);
  } catch (error) {
    return await closeBeforeStart(options.model, asError(error));
  }
  const durableConfigured = initialJournal !== null;
  const deliveryClient = durableConfigured
    ? options.deliveryClient ?? new DeliveryCommandClient(options.target, options.fetcher)
    : null;
  let journalSnapshot = initialJournal;
  const warnedClaimCommands = new Set<string>();
  const routeSignalToMain = async (
    signal: SignalRecord,
  ): Promise<ListenerEffectRecord | null> => {
    if (signal.kind !== "ask" && signal.kind !== "note") {
      throw new Error("only directed asks and notes can route to the main session");
    }
    const signalKind = signal.kind;
    let provenance: ListenerSenderProvenance = {
      senderName: null,
      operatorId: null,
      operatorName: null,
    };
    if (options.resolveSenderProvenance) {
      try {
        provenance = await options.resolveSenderProvenance(signal, {
          ...(abort ? { signal: abort } : {}),
          deadlineMs: now() + SIGNAL_READ_TIMEOUT_MS,
        });
      } catch {
      }
    }
    // Load-bearing crash order: the atomic, fsynced local queue write must
    // finish before the terminal effect can prepare or send a queued ACK.
    // If the queue is at capacity, leave the work unacknowledged on the server
    // instead of dropping older entries.
    const queued = await options.pendingMainQueue!.enqueue(
      pendingMainEntry(signal, options.principalId, provenance, now(), {
        observationPending: deliveryMode === "durable_claim",
      }),
    );
    if (queued.queueFull === true) {
      options.onEvent?.({
        type: "main_queue_full",
        pendingCount: queued.count,
        limit: LISTENER_MAIN_QUEUE_MAX,
        ts: eventTime(now),
      });
      return null;
    }
    options.onEvent?.({
      type: "main_queue",
      signalId: signal.id,
      pendingCount: queued.count,
      droppedOldest: queued.droppedOldest,
      droppedCount: queued.droppedCount,
      ts: eventTime(now),
    });
    if (queued.added && options.onMainArrival) {
      try {
        await options.onMainArrival(signal);
      } catch { /* Native wake is best-effort and must never disrupt durable queueing. */ }
    }
    const existing = await options.store.read(signal.id);
    if (existing !== null) {
      if (!sameEffectSignal(existing, signal)) {
        throw new Error("stored listener effect does not match the main-routed message");
      }
      if (existing.state === "routed_main") {
        return existing;
      }
    }
    await options.store.write(newRoutedMainRecord({
      signalId: signal.id,
      signalKind,
      body: signal.body,
      until: signal.until,
      senderOwnerRelation: signal.sender_owner_relation ?? "unknown",
      updatedAt: eventTime(now),
    }));
    const persisted = await options.store.read(signal.id);
    if (
      persisted === null || !sameEffectSignal(persisted, signal) ||
      persisted.state !== "routed_main"
    ) {
      throw new Error("main-routed message effect could not be verified");
    }
    return persisted;
  };
  let malformedWarnings = 0;
  const readPage = options.readPage ?? (async (input) =>
    await readAgentSignalPage(
      options.target,
      { kind: "agent", token: input.token },
      {
        workspaceId: options.workspaceId,
        inbox: true,
        ascending: true,
        limit: input.limit,
        ...(input.after === null ? {} : { after: input.after }),
        includeStale: false,
      },
      {
        ...(options.fetcher ? { fetcher: options.fetcher } : {}),
        ...(input.signal ? { signal: input.signal } : {}),
      },
      {
        quarantineInvalidRelation: true,
        tolerateMalformedRows: true,
        maxMalformedRows: 3,
        onMalformedRow: input.onMalformedRow,
      },
    ));

  let after: SignalCursor | null = null;
  let ready = false;
  let deliveryMode: ListenerDeliveryMode | null = null;
  let readAttempt = 0;
  let readEpisodeStartedAtMs: number | null = null;
  let readEpisodeAttempts = 0;
  // Cancel in-flight host turns immediately on abort — do not wait for finally.
  // A hung engine.process must see cancel while still pending, not only after it returns.
  const onAbort = () => {
    options.model.cancel();
  };
  if (abort) {
    if (abort.aborted) {
      options.model.cancel();
      await options.model.close();
      return { reason: "cancelled" };
    }
    abort.addEventListener("abort", onAbort);
  }
  let stop: ListenerRuntimeStop | undefined;
  let wakeSubscriber: WakeHandle | null = options.wake ?? null;
  let reconcileDueAt = now();
  let plannedWakeUntil: number | null = null;

  const ensureWake = (): WakeHandle => {
    if (wakeSubscriber === null) {
      wakeSubscriber = options.createWake
        ? options.createWake(options.target)
        : createWakeSubscriber({ target: options.target, now });
    }
    return wakeSubscriber;
  };

  const applyWakeHint = (hint: WakeHint | undefined): void => {
    if (hint === undefined) return;
    try {
      ensureWake().setTopic(hint.topic);
    } catch {
    }
  };

  const emitWake = (): void => {
    if (wakeSubscriber === null) return;
    options.onEvent?.({
      type: "wake",
      wake: wakeSubscriber.snapshot(now()),
      ts: eventTime(now),
    });
  };

  const waitCapMs = (): number => {
    if (
      wakeSubscriber !== null &&
      wakeSubscriber.snapshot(now()).mode === LISTENER_WAKE_MODE_PUSH
    ) {
      return LISTENER_RECONCILE_POLL_MS;
    }
    return nextIdlePollMs(pollMs, emptyIdleStreak, LISTENER_IDLE_POLL_MAX_MS);
  };
  const wakeWaitUntil = (): number => Math.max(now() + LISTENER_REQUEST_WAIT_FLOOR_MS,
    Math.min(reconcileDueAt, now() + waitCapMs(), renewalWaitBoundary() ?? Infinity));

  /**
   * Confirmation window for a server credential-loss answer. `checks` counts
   * confirmed-loss answers only. A transient failure does not count and does
   * not clear the window; it pushes `stopAt` out by the remaining intervals.
   */
  let credentialWindow: {
    startedAtMs: number;
    checks: number;
    stopAtMs: number;
    code: string;
    edge: "read" | "command";
  } | null = null;

  const confirmedLossCode = (error: unknown): string => {
    if (error instanceof DeliveryHttpError || error instanceof CommandHttpError ||
        error instanceof RenewalCredentialCheckError) {
      const code = error.code;
      if (typeof code === "string" && /^[a-z0-9_-]{1,96}$/.test(code)) return code;
    }
    const code = followErrorEnvelope(error).error;
    if (typeof code === "string" && /^[a-z0-9_-]{1,96}$/.test(code)) return code;
    return "unauthenticated";
  };

  const emitCredentialCheck = (delayMs: number): void => {
    if (credentialWindow === null) return;
    options.onEvent?.({
      type: "credential_check",
      stopAt: new Date(credentialWindow.stopAtMs).toISOString(),
      checks: credentialWindow.checks,
      code: credentialWindow.code,
      edge: credentialWindow.edge,
      ...(delayMs > 0 ? { nextAttemptAt: new Date(now() + delayMs).toISOString() } : {}),
      ...(options.credentialSession.expiry == null ? {}
        : { renewalExpiresAt: new Date(options.credentialSession.expiry).toISOString() }),
      ts: eventTime(now),
    });
  };

  const projectCredentialStopAt = (atMs: number): number => {
    if (credentialWindow === null) return atMs;
    const remaining = Math.max(
      0,
      CREDENTIAL_LOSS_CONFIRM_MIN_CHECKS - credentialWindow.checks,
    );
    return Math.max(
      credentialWindow.startedAtMs + CREDENTIAL_LOSS_CONFIRM_WINDOW_MS,
      atMs + remaining * credentialCheckDelayMs(atMs),
    );
  };

  const credentialCheckDelayMs = (atMs: number): number => {
    const expiry = options.credentialSession.expiry;
    return expiry !== null && expiry !== undefined && atMs < expiry
      ? RENEWAL_WINDOW_RETRY_MS : CREDENTIAL_LOSS_CONFIRM_INTERVAL_MS;
  };

  const clearCredentialWindow = (): void => {
    if (credentialWindow === null) return;
    credentialWindow = null;
    options.onEvent?.({
      type: "credential_check_cleared",
      ts: eventTime(now),
    });
  };

  const holdCredentialWindow = async (
    kind: "confirmed" | "transient",
    error: unknown,
  ): Promise<ListenerRuntimeStop | "continue"> => {
    const atMs = now();
    if (kind === "confirmed") {
      if (credentialWindow === null) {
        credentialWindow = {
          startedAtMs: atMs,
          checks: 1,
          stopAtMs: atMs + CREDENTIAL_LOSS_CONFIRM_WINDOW_MS,
          code: confirmedLossCode(error),
          edge: error instanceof DeliveryHttpError || error instanceof CommandHttpError ||
              error instanceof RenewalCredentialCheckError
            ? "command" : "read",
        };
      } else {
        credentialWindow.checks += 1;
        credentialWindow.code = confirmedLossCode(error);
        credentialWindow.edge = error instanceof DeliveryHttpError || error instanceof CommandHttpError ||
          error instanceof RenewalCredentialCheckError
          ? "command" : "read";
        credentialWindow.stopAtMs = projectCredentialStopAt(atMs);
      }
      const window = credentialWindow;
      if (
        window.checks >= CREDENTIAL_LOSS_CONFIRM_MIN_CHECKS &&
        atMs >= window.startedAtMs + CREDENTIAL_LOSS_CONFIRM_WINDOW_MS
      ) {
        window.stopAtMs = atMs;
        emitCredentialCheck(0);
        return { reason: "credential", error: asError(error) };
      }
    } else if (credentialWindow !== null) {
      credentialWindow.stopAtMs = Math.max(
        credentialWindow.stopAtMs,
        projectCredentialStopAt(atMs),
      );
    } else {
      return "continue";
    }
    const delayMs = credentialCheckDelayMs(atMs);
    emitCredentialCheck(capWaitMs(delayMs));
    await sleep(delayMs, abort);
    if (abort?.aborted) return { reason: "cancelled" };
    return "continue";
  };

  let ackAttempt = 0;
  let ackReadDue = false;
  const sendPreparedAck = async (
    active: NonNullable<ListenerDeliveryJournalRecord["active"]>,
  ): Promise<ListenerRuntimeStop | null> => {
    if (
      active.phase !== "ack_pending" ||
      active.signalId === null ||
      active.leaseId === null ||
      active.leasedUntil === null ||
      active.ack === null
    ) {
      return {
        reason: "fatal",
        error: new Error("delivery journal ACK state is incomplete"),
      };
    }
    try {
      const terminal = await options.store.read(active.signalId);
      if (terminal && !await quarantine.allows(active.signalId, terminal.senderOwnerRelation)) {
        await options.deliveryJournal!.clearActive(eventTime(now));
        return null;
      }
      verifyPreparedAckEffect(terminal, active, now);
    } catch (error) {
      return { reason: "fatal", error: asError(error) };
    }
    while (true) {
      try {
        if (options.credentialSession.renewalDue === true) await paceRequest();
        const credential = await options.credentialSession.bearer();
        await paceRequest();
        if (await quarantine.held(active.signalId)) {
          await options.deliveryJournal!.clearActive(eventTime(now));
          return null;
        }
        await deliveryClient!.ackAgentDelivery({
          workspaceId: options.workspaceId,
          credential,
          commandId: active.ack.commandId,
          signalId: active.signalId,
          leaseId: active.leaseId,
          listenerInstanceId: options.listenerInstanceId!,
          outcome: active.ack.outcome,
          lastErrorCode: active.ack.lastErrorCode,
        });
        await options.deliveryJournal!.clearActive(eventTime(now));
        after = null;
        ackAttempt = 0;
        clearCredentialWindow();
        options.onEvent?.({ type: "ack_retry_cleared", ts: eventTime(now) });
        options.onEvent?.({
          type: "delivery_ack",
          signalId: active.signalId,
          outcome: active.ack.outcome,
          ts: eventTime(now),
        });
        return null;
      } catch (error) {
        const staleUnavailable = now() >= Date.parse(active.leasedUntil) &&
          error instanceof DeliveryHttpError &&
          error.status === 403 &&
          error.code === "delivery_unavailable";
        if (staleUnavailable) {
          try {
            await options.deliveryJournal!.clearActive(eventTime(now));
            after = null;
            options.onEvent?.({ type: "ack_retry_cleared", ts: eventTime(now) });
            return null;
          } catch (clearError) {
            return { reason: "fatal", error: asError(clearError) };
          }
        }
        if (abort?.aborted) return { reason: "cancelled" };
        if (isH0SeatClaimRefusal(error)) {
          return { reason: "fatal", error: new ListenerH0SeatError() };
        }
        if (isLocalCredentialLoss(error)) {
          return { reason: "credential", error: asError(error) };
        }
        if (isServerConfirmedCredentialLoss(error)) {
          const decided = await holdCredentialWindow("confirmed", error);
          if (decided !== "continue") return decided;
          continue;
        }
        if (credentialWindow !== null && isRetryableDeliveryError(error)) {
          const decided = await holdCredentialWindow("transient", error);
          if (decided !== "continue") return decided;
          continue;
        }
        if (!isRetryableDeliveryError(error)) {
          return { reason: "fatal", error: asError(error) };
        }
        ackAttempt += 1;
        const delayMs = capWaitMs(deliveryRetryDelay(ackAttempt, error, random));
        options.onEvent?.({ type: "ack_retry", code: deliveryRetryCode(error), attempt: ackAttempt, delayMs,
          ...(error instanceof RenewalRetryError && error.expiresAt !== null
            ? { renewalExpiresAt: new Date(error.expiresAt).toISOString() } : {}), ts: eventTime(now) });
        await sleep(delayMs, abort);
        if (abort?.aborted) return { reason: "cancelled" };
        if (ackAttempt % LISTENER_CLAIM_REFUSALS_BEFORE_READ === 0) {
          ackReadDue = true;
          return null;
        }
      }
    }
  };
  try {
    let forceRead = false;
    let claimRefusals = 0;
    let deliveryAttempt = 0;
    while (true) {
      if (abort?.aborted) {
        stop = { reason: "cancelled" };
        break;
      }
      let skipRead = false;
      if (
        ready && !forceRead &&
        deliveryMode === "durable_claim" &&
        wakeSubscriber !== null &&
        wakeSubscriber.hasTopic && mayWaitForWake()
      ) {
        const until = Math.max(now() + LISTENER_REQUEST_WAIT_FLOOR_MS,
          plannedWakeUntil ?? wakeWaitUntil());
        plannedWakeUntil = null;
        const wakeWaitStartedAt = now();
        const reason = await wakeSubscriber.next({
          until,
          ...(abort ? { signal: abort } : {}),
        });
        const remainingFloorMs = LISTENER_REQUEST_WAIT_FLOOR_MS - (now() - wakeWaitStartedAt);
        if (remainingFloorMs > 0 && !abort?.aborted) await rawSleep(remainingFloorMs, abort);
        if (!abort?.aborted) waitGeneration += 1;
        emitWake();
        if (abort?.aborted) {
          stop = { reason: "cancelled" };
          break;
        }
        if (
          reason === "wake" &&
          wakeSubscriber.snapshot(now()).mode === LISTENER_WAKE_MODE_PUSH
        ) {
          const coalesceMs = wakeSubscriber.coalescingRemainingMs(now());
          if (coalesceMs > 0) await sleep(coalesceMs, abort);
          if (abort?.aborted) {
            stop = { reason: "cancelled" };
            break;
          }
          if (wakeSubscriber.snapshot(now()).mode === LISTENER_WAKE_MODE_PUSH) {
            skipRead = true;
          }
        }
      } else {
        plannedWakeUntil = null;
      }
      let page: AgentSignalPage | null = null;
      forceRead = false;
      ackReadDue = false;
      if (skipRead) {
      } else try {
        if (options.credentialSession.renewalDue === true) await paceRequest();
        const token = await options.credentialSession.bearer();
        await paceRequest();
        page = await readPage({
          token,
          after,
          limit: pageLimit,
          ...(abort ? { signal: abort } : {}),
          onMalformedRow: (index) => {
            if (malformedWarnings >= 3) return;
            malformedWarnings += 1;
            options.onEvent?.({
              type: "malformed_row",
              index,
              ts: eventTime(now),
            });
          },
        });
        // Also record untrusted reads on the claim path before lease recovery.
        for (const row of page.signals) {
          if (row.kind !== "ask" && row.kind !== "note") continue;
          if (!row.reaction && (!page.capabilities.senderOwnerRelation || row.sender_owner_relation !== "same_owner")) {
            await quarantine.allows(row.id, "unknown", row.from, row.created_at);
          }
        }
        requireCapabilities(page);
        if (page.rawCount >= pageLimit && page.nextCursor === null) {
          throw new SignalMalformedError(
            "the read service returned a full page without a safe cursor",
          );
        }
        applyWakeHint(page.wake);
        emitWake();
        if (readEpisodeStartedAtMs !== null) {
          const recoveredAtMs = now();
          options.onEvent?.({
            type: "read_recovered",
            attempts: readEpisodeAttempts,
            durationMs: Math.max(0, recoveredAtMs - readEpisodeStartedAtMs),
            startedAt: new Date(readEpisodeStartedAtMs).toISOString(),
            ts: new Date(recoveredAtMs).toISOString(),
          });
          readEpisodeStartedAtMs = null;
          readEpisodeAttempts = 0;
        }
        const nextMode = classifyDeliveryMode(page, durableConfigured);
        clearCredentialWindow();
        if (nextMode !== deliveryMode) {
          deliveryMode = nextMode;
          options.onEvent?.({
            type: "delivery_mode",
            mode: nextMode,
            pendingDeliveryCount: nextMode === "durable_claim"
              ? page.pendingDeliveryCount
              : null,
            ts: eventTime(now),
          });
        }
        readAttempt = decayFollowAttempt(readAttempt);
      } catch (error) {
        // Exact caller abort state is authoritative, then the closed credential
        // predicate, then name-only AbortError. This preserves an explicit
        // caller abort that already won while preventing hostile error message
        // text from impersonating cancellation.
        if (abort?.aborted) {
          stop = { reason: "cancelled" };
          break;
        }
        if (isLocalCredentialLoss(error)) {
          stop = { reason: "credential", error: asError(error) };
          break;
        }
        if (isServerConfirmedCredentialLoss(error)) {
          const decided = await holdCredentialWindow("confirmed", error);
          if (decided !== "continue") {
            stop = decided;
            break;
          }
          forceRead = true;
          continue;
        }
        const failure = classifySignalReadFailure(error);
        const transientRead = error instanceof RenewalRetryError ||
          (!fatalReadRefusal(error) && (isRetryableFollowError(error) ||
          isForeignReadResponseFailure(error) ||
          failure.code === "aborted" ||
          failure.code === "host_ports_exhausted"));
        if (credentialWindow !== null && transientRead) {
          const decided = await holdCredentialWindow("transient", error);
          if (decided !== "continue") {
            stop = decided;
            break;
          }
          forceRead = true;
          continue;
        }
        if (transientRead) {
          readAttempt += 1;
          const delayMs = capWaitMs(failure.code === "host_ports_exhausted"
            ? LISTENER_HOST_PORTS_PROBE_MS
            : nextFollowBackoffMs(readAttempt, null, random));
          const failedAtMs = now();
          if (readEpisodeStartedAtMs === null) {
            readEpisodeStartedAtMs = failedAtMs;
            readEpisodeAttempts = 0;
          }
          readEpisodeAttempts += 1;
          options.onEvent?.({
            type: "read_retry",
            attempt: readAttempt,
            episodeAttempt: readEpisodeAttempts,
            episodeStartedAt: new Date(readEpisodeStartedAtMs).toISOString(),
            failure,
            code: error instanceof RenewalRetryError ? error.code
              : error instanceof ListenerCapabilityError ? error.code
              : failure.code === "http_status" ? `http_${failure.httpStatus}`
              : failure.code,
            ...(error instanceof RenewalRetryError && error.expiresAt !== null
              ? { renewalExpiresAt: new Date(error.expiresAt).toISOString() }
              : {}),
            delayMs,
            ts: new Date(failedAtMs).toISOString(),
          });
          await sleep(delayMs, abort);
          forceRead = true;
          continue;
        }
        stop = { reason: "fatal", error: asError(error) };
        break;
      }

      if (!ready) {
        ready = true;
        options.onEvent?.({
          type: "ready",
          workspaceId: options.workspaceId,
          principalId: options.principalId,
          cadenceMs: pollMs,
          ts: eventTime(now),
        });
        if (options.declareModel !== undefined) {
          const declaredLabel = options.declareModel;
          void (async () => {
            let declared = false;
            try {
              if (options.credentialSession.renewalDue === true) await paceRequest();
              const credential = await options.credentialSession.bearer();
              await paceRequest();
              const outcome = await declareAgentModel(options.target, {
                workspaceId: options.workspaceId,
                model: declaredLabel,
                credential,
                ...(abort ? { signal: abort } : {}),
              }, options.fetcher);
              declared = outcome.httpStatus === 200;
            } catch {
              declared = false;
            }
            options.onEvent?.({
              type: "model_declared",
              ok: declared,
              model: declaredLabel,
              ts: eventTime(now),
            });
          })();
        }
      }

      let currentJournalRecord: ListenerDeliveryJournalRecord | null = null;
      if (durableConfigured) {
        try {
          currentJournalRecord = journalSnapshot ??
            await options.deliveryJournal!.read();
          journalSnapshot = null;
        } catch (error) {
          stop = { reason: "fatal", error: asError(error) };
          break;
        }
      }

      const recovery = currentJournalRecord?.active ?? null;
      if (recovery?.phase === "ack_pending") {
        const horizon = Date.parse(recovery.leasedUntil!) +
          LISTENER_DELIVERY_SAFETY_MARGIN_MS;
        if (
          (page?.capabilities.deliveryAck === true || skipRead) && now() < horizon
        ) {
          const ackStop = await sendPreparedAck(recovery);
          if (ackStop !== null) {
            stop = ackStop;
            break;
          }
          if (abort?.aborted) {
            stop = { reason: "cancelled" };
            break;
          }
          if (ackReadDue) {
            forceRead = true;
            continue;
          }
          await idleSleep(true);
          continue;
        }
        await sleep(Math.max(0, horizon - now()), abort);
        if (abort?.aborted) {
          stop = { reason: "cancelled" };
          break;
        }
        if (now() >= horizon) {
          try {
            await options.deliveryJournal!.clearActive(eventTime(now));
            after = null;
          } catch (error) {
            stop = { reason: "fatal", error: asError(error) };
            break;
          }
        }
        continue;
      }

      if (recovery?.phase === "leased") {
        if (page?.capabilities.deliveryAck === true || skipRead) {
          let terminal: ListenerEffectRecord | null = null;
          if (recovery.signalId !== null) {
            try {
              terminal = await options.store.read(recovery.signalId);
            } catch {
              // An unreadable effect cannot safely be ACKed. Treat it exactly
              // like a missing effect so stale-lease clearing remains reachable.
              terminal = null;
            }
          }
          if (terminal && !await quarantine.allows(terminal.signalId, terminal.senderOwnerRelation)) {
            await options.deliveryJournal!.clearActive(eventTime(now));
            continue;
          }
          if (
            terminal !== null &&
            sameRecoveredEffect(recovery, terminal) &&
            isAckableTerminalEffect(terminal, now)
          ) {
            try {
              const mapped = ackForTerminalEffect(terminal, now);
              await options.deliveryJournal!.prepareAck({
                outcome: mapped.outcome,
                lastErrorCode: mapped.lastErrorCode,
                preparedAt: eventTime(now),
                now: eventTime(now),
              });
              const prepared = await options.deliveryJournal!.read();
              const ackStop = await sendPreparedAck(prepared.active!);
              if (ackStop !== null) {
                stop = ackStop;
                break;
              }
              if (ackReadDue) forceRead = true;
              continue;
            } catch (error) {
              stop = { reason: "fatal", error: asError(error) };
              break;
            }
          }
        }
        const leasedUntilMs = Date.parse(recovery.leasedUntil!);
        if (deliveryMode !== "durable_claim" || now() >= leasedUntilMs) {
          const horizon = leasedUntilMs + LISTENER_DELIVERY_SAFETY_MARGIN_MS;
          await sleep(Math.max(0, horizon - now()), abort);
          if (abort?.aborted) {
            stop = { reason: "cancelled" };
            break;
          }
          if (now() >= horizon) {
            try {
              await options.deliveryJournal!.clearActive(eventTime(now));
              after = null;
            } catch (error) {
              stop = { reason: "fatal", error: asError(error) };
              break;
            }
          }
          continue;
        }
      }

      if (recovery?.phase === "claim_pending") {
        const horizon = recovery.claimLastAttemptAt === null
          ? now()
          : Date.parse(recovery.claimLastAttemptAt) +
            LISTENER_DELIVERY_MAX_LEASE_MS + LISTENER_DELIVERY_SAFETY_MARGIN_MS;
        if (deliveryMode !== "durable_claim" || now() >= horizon) {
          await sleep(Math.max(0, horizon - now()), abort);
          if (abort?.aborted) {
            stop = { reason: "cancelled" };
            break;
          }
          if (now() >= horizon) {
            try {
              await options.deliveryJournal!.clearActive(eventTime(now));
              after = null;
            } catch (error) {
              stop = { reason: "fatal", error: asError(error) };
              break;
            }
          }
          continue;
        }
      }

      if (deliveryMode === "durable_claim") {
        if (abort?.aborted) {
          stop = { reason: "cancelled" };
          break;
        }
        const journal = options.deliveryJournal!;
        const record = currentJournalRecord!;
        let active = record.active;
        if (active === null && options.pendingMainQueue?.count !== undefined) {
          let pendingCount: number;
          try {
            pendingCount = await options.pendingMainQueue.count();
          } catch (error) {
            stop = { reason: "fatal", error: asError(error) };
            break;
          }
          if (pendingCount >= LISTENER_MAIN_QUEUE_MAX) {
            options.onEvent?.({
              type: "main_queue_full",
              pendingCount,
              limit: LISTENER_MAIN_QUEUE_MAX,
              ts: eventTime(now),
            });
            await idleSleep(false);
            continue;
          }
        }
        if (active === null) {
          try {
            active = await journal.reserveClaim(eventTime(now));
          } catch (error) {
            stop = { reason: "fatal", error: asError(error) };
            break;
          }
        }

        let result: DeliveryClaimResult | null = null;
        while (result === null && !stop) {
          try {
            await journal.recordClaimAttempt(eventTime(now));
            if (options.credentialSession.renewalDue === true) await paceRequest();
            const credential = await options.credentialSession.bearer();
            await paceRequest();
            result = await deliveryClient!.claimAgentInbox({
              workspaceId: options.workspaceId,
              credential,
              commandId: active.claimCommandId,
              listenerInstanceId: options.listenerInstanceId!,
              expectedPrincipalId: options.principalId,
              route: "listener",
              quarantineInvalidRelation: true,
            });
            validateClaimResult(result);
          } catch (error) {
            if (abort?.aborted) {
              stop = { reason: "cancelled" };
              break;
            }
            if (isH0SeatClaimRefusal(error)) {
              stop = { reason: "fatal", error: new ListenerH0SeatError() };
              break;
            }
            if (isLocalCredentialLoss(error)) {
              stop = { reason: "credential", error: asError(error) };
              break;
            }
            if (isServerConfirmedCredentialLoss(error)) {
              const decided = await holdCredentialWindow("confirmed", error);
              if (decided !== "continue") {
                stop = decided;
                break;
              }
              continue;
            }
            if (
              error instanceof DeliveryHttpError &&
              error.code === "rate_limited"
            ) {
              wakeSubscriber?.markRateLimited(now());
              emitWake();
            }
            const retryableClaim = isRetryableDeliveryError(error);
            const delayMs = capWaitMs(retryableClaim
              ? credentialWindow !== null
                ? RENEWAL_WINDOW_RETRY_MS
                : deliveryRetryDelay(deliveryAttempt + 1, error, random)
              : 0);
            if (retryableClaim) {
              claimRefusals += 1;
              options.onEvent?.({
                type: "claim_retry",
                code: deliveryRetryCode(error),
                attempts: claimRefusals,
                delayMs: credentialWindow !== null
                  ? capWaitMs(options.credentialSession.expiry == null
                    ? CREDENTIAL_LOSS_CONFIRM_INTERVAL_MS : RENEWAL_WINDOW_RETRY_MS)
                  : delayMs,
                ...(error instanceof RenewalRetryError && error.expiresAt !== null
                  ? { renewalExpiresAt: new Date(error.expiresAt).toISOString() } : {}),
                ts: eventTime(now),
              });
            }
            if (credentialWindow !== null && retryableClaim) {
              const decided = await holdCredentialWindow("transient", error);
              if (decided !== "continue") {
                stop = decided;
                break;
              }
              if (claimRefusals >= LISTENER_CLAIM_REFUSALS_BEFORE_READ) {
                forceRead = true;
                break;
              }
              continue;
            }
            if (!retryableClaim) {
              stop = { reason: "fatal", error: asError(error) };
              break;
            }
            deliveryAttempt += 1;
            await sleep(delayMs, abort);
            if (abort?.aborted) {
              stop = { reason: "cancelled" };
              break;
            }
            if (claimRefusals >= LISTENER_CLAIM_REFUSALS_BEFORE_READ) {
              forceRead = true;
              break;
            }
          }
        }
        if (stop) break;
        if (forceRead) continue;
        if (result === null) {
          stop = { reason: "fatal", error: new Error("delivery claim did not settle") };
          break;
        }
        if (claimRefusals > 0) {
          claimRefusals = 0;
          deliveryAttempt = 0;
          options.onEvent?.({ type: "claim_retry_cleared", ts: eventTime(now) });
        }
        clearCredentialWindow();
        applyWakeHint(result.wake);
        if (!skipRead && wakeSubscriber !== null && wakeSubscriber.hasTopic) {
          wakeSubscriber.noteReconcile(now());
          reconcileDueAt = now() + LISTENER_RECONCILE_POLL_MS;
        }
        if (skipRead) wakeSubscriber?.noteWakeClaim(now());
        else wakeSubscriber?.noteClaim(now());
        emitWake();
        const claimed = result.deliveries[0] ?? null;
        options.onEvent?.({
          type: "delivery_claim",
          signalId: claimed?.signal.id ?? null,
          pendingDeliveryCount: result.pendingDeliveryCount,
          terminalDeliveryFailureCount: result.terminalDeliveryFailureCount,
          ts: eventTime(now),
        });
        if (
          result.terminalDeliveryFailureCount > 0 &&
          !warnedClaimCommands.has(active.claimCommandId)
        ) {
          warnedClaimCommands.add(active.claimCommandId);
          options.onEvent?.({
            type: "delivery_terminal_failures",
            count: result.terminalDeliveryFailureCount,
            ts: eventTime(now),
          });
        }
        if (claimed === null) {
          if (active.phase === "leased") {
            stop = {
              reason: "fatal",
              error: new ListenerLeaseResponseError("delivery claim replay did not return the stored lease"),
            };
            break;
          }
          try {
            await journal.clearActive(eventTime(now));
          } catch (error) {
            stop = { reason: "fatal", error: asError(error) };
            break;
          }
          if (wakeSubscriber !== null && wakeSubscriber.hasTopic) {
            const snap = wakeSubscriber.snapshot(now());
            plannedWakeUntil = wakeWaitUntil();
            const intervalMs = plannedWakeUntil - now();
            if (snap.mode === LISTENER_WAKE_MODE_PUSH) emptyIdleStreak = 0;
            else emptyIdleStreak += 1;
            options.onEvent?.({
              type: "idle_poll",
              intervalMs,
              pushReconcileWait: snap.mode === LISTENER_WAKE_MODE_PUSH && !skipRead,
              ts: eventTime(now),
            });
            emitWake();
            continue;
          }
          await idleSleep(false);
          continue;
        }
        emptyIdleStreak = 0;
        options.onEvent?.({
          type: "idle_poll",
          intervalMs: pollMs,
          ts: eventTime(now),
        });

        const leasedUntilMs = Date.parse(claimed.leasedUntil);
        if (
          !Number.isFinite(leasedUntilMs) ||
          leasedUntilMs >
            now() + LISTENER_DELIVERY_MAX_LEASE_MS + LISTENER_LEASE_CLOCK_SKEW_ALLOWANCE_MS
        ) {
          stop = { reason: "fatal", error: new ListenerLeaseResponseError("delivery lease deadline is invalid") };
          break;
        }
        if (active.phase === "leased") {
          if (!exactRecoveredLease(active, claimed)) {
            stop = {
              reason: "fatal",
              error: new ListenerLeaseResponseError("delivery claim replay does not match the stored lease"),
            };
            break;
          }
        } else {
          try {
            await journal.recordLease({
              signalId: claimed.signal.id,
              leaseId: claimed.leaseId,
              leasedUntil: claimed.leasedUntil,
              signalFingerprint: signalFingerprint(authoritativeSignal(claimed)),
              now: eventTime(now),
            });
          } catch (error) {
            stop = { reason: "fatal", error: asError(error) };
            break;
          }
        }
        if (abort?.aborted) {
          stop = { reason: "cancelled" };
          break;
        }
        const signal = authoritativeSignal(claimed);
        if (!await quarantine.admit(signal)) {
          // Drop only the local reservation. Do not ACK, release for retry,
          // or charge an effect attempt. The server owns the lease expiry.
          await journal.clearActive(eventTime(now));
          await idleSleep(false);
          continue;
        }
        let terminal: ListenerEffectRecord | null = null;
        try {
          const existing = await readOrReplaceUnreadableEffect(
            options.store,
            signal,
            now,
          );
          if (existing !== null && !sameEffectSignal(existing, signal)) {
            throw new Error("stored listener effect does not match the authoritative delivery");
          }
          if (signal.kind !== "ask" && signal.kind !== "note") {
            throw new Error("claimed delivery has an unsupported signal kind");
          }
          const decision = decideListenerRoute(
            routeMode,
            deferOverChars,
            signal.body.length,
          );
          options.onEvent?.({
            type: "routing_decision",
            signalId: signal.id,
            routeMode,
            decision,
            threshold: deferOverChars,
            bodyLength: signal.body.length,
            ts: eventTime(now),
          });
          if (
            existing !== null &&
            (existing.state === "failed" ||
              existing.state === "done" ||
              existing.state === "expired")
          ) {
            terminal = existing;
            options.onEvent?.({
              type: "effect",
              signalId: signal.id,
              status: existing.state,
              failureCode: existing.failureCode,
              ts: eventTime(now),
            });
          } else {
            terminal = await routeSignalToMain(signal);
            if (terminal !== null) {
              options.onEvent?.({
                type: "effect",
                signalId: signal.id,
                status: "routed_main",
                failureCode: null,
                ts: eventTime(now),
              });
            }
          }
        } catch (error) {
          if (abort?.aborted) {
            stop = { reason: "cancelled" };
          } else if (isLocalCredentialLoss(error)) {
            stop = { reason: "credential", error: asError(error) };
          } else if (isServerConfirmedCredentialLoss(error)) {
            const decided = await holdCredentialWindow("confirmed", error);
            if (decided !== "continue") stop = decided;
            else {
              continue;
            }
          } else if (
            credentialWindow !== null &&
            (isRetryableFollowError(error) || isRetryableDeliveryError(error))
          ) {
            const decided = await holdCredentialWindow("transient", error);
            if (decided !== "continue") stop = decided;
            else {
              continue;
            }
          } else if (isAbort(error)) {
            stop = { reason: "cancelled" };
          } else {
            stop = { reason: "fatal", error: asError(error) };
          }
          break;
        }
        if (stop) break;
        if (terminal === null) {
          await idleSleep(false);
          continue;
        }

        try {
          // Load-bearing order: terminal effect persistence and exact reread
          // precede prepareAck; prepareAck persistence precedes network ACK.
          const persisted = await options.store.read(signal.id);
          if (persisted === null || !sameEffectSignal(persisted, signal)) {
            throw new Error("terminal listener effect does not match the delivery");
          }
          const mapped = ackForTerminalEffect(persisted, now);
          await journal.prepareAck({
            outcome: mapped.outcome,
            lastErrorCode: mapped.lastErrorCode,
            preparedAt: eventTime(now),
            now: eventTime(now),
          });
          const prepared = await journal.read();
          const ackStop = await sendPreparedAck(prepared.active!);
          if (ackStop !== null) {
            stop = ackStop;
            break;
          }
          if (ackReadDue) forceRead = true;
        } catch (error) {
          stop = { reason: "fatal", error: asError(error) };
          break;
        }
        if (abort?.aborted) {
          stop = { reason: "cancelled" };
          break;
        }
        continue;
      }

      if (page === null) continue;

      let queueFullPaused = false;
      for (const signal of page.signals) {
        if (abort?.aborted) {
          stop = { reason: "cancelled" };
          break;
        }
        if (signal.kind !== "ask" && signal.kind !== "note") continue;
        try {
          if (!await quarantine.admit(signal)) continue;
          const existing = await readOrReplaceUnreadableEffect(
            options.store,
            signal,
            now,
          );
          const decision = decideListenerRoute(
            routeMode,
            deferOverChars,
            signal.body.length,
          );
          options.onEvent?.({
            type: "routing_decision",
            signalId: signal.id,
            routeMode,
            decision,
            threshold: deferOverChars,
            bodyLength: signal.body.length,
            ts: eventTime(now),
          });
          if (
            existing !== null &&
            (existing.state === "failed" ||
              existing.state === "done" ||
              existing.state === "expired")
          ) {
            options.onEvent?.({
              type: "effect",
              signalId: signal.id,
              status: existing.state,
              failureCode: existing.failureCode,
              ts: eventTime(now),
            });
            continue;
          }
          const routed = await routeSignalToMain(signal);
          if (routed === null) {
            queueFullPaused = true;
            break;
          }
          options.onEvent?.({
            type: "effect",
            signalId: signal.id,
            status: "routed_main",
            failureCode: null,
            ts: eventTime(now),
          });
        } catch (error) {
          if (abort?.aborted) {
            stop = { reason: "cancelled" };
            break;
          }
          if (isLocalCredentialLoss(error)) {
            stop = { reason: "credential", error: asError(error) };
            break;
          }
          if (isServerConfirmedCredentialLoss(error)) {
            const decided = await holdCredentialWindow("confirmed", error);
            if (decided !== "continue") {
              stop = decided;
              break;
            }
            stop = { reason: "cancelled" };
            break;
          }
          if (
            credentialWindow !== null &&
            (isRetryableFollowError(error) || isRetryableDeliveryError(error))
          ) {
            const decided = await holdCredentialWindow("transient", error);
            if (decided !== "continue") {
              stop = decided;
              break;
            }
            stop = { reason: "cancelled" };
            break;
          }
          if (isAbort(error)) {
            stop = { reason: "cancelled" };
            break;
          }
          stop = { reason: "fatal", error: asError(error) };
          break;
        }
      }
      if (stop?.reason === "cancelled" && abort?.aborted !== true && credentialWindow !== null) {
        stop = undefined;
        continue;
      }
      if (stop) break;
      if (queueFullPaused) {
        await idleSleep(false);
        continue;
      }

      const fullPage = page.rawCount >= pageLimit;
      if (fullPage) {
        after = page.nextCursor!;
        continue;
      }
      // Full scan complete. Reset so late commits with older timestamps appear.
      after = null;
      await idleSleep(page.signals.length > 0);
    }
  } finally {
    abort?.removeEventListener("abort", onAbort);
    options.model.cancel();
    try {
      await wakeSubscriber?.close();
    } catch {
      // A down socket must not hide the model close outcome.
    }
    // Never swallow close failures — child_exit_timeout must reach supervisor.
    try {
      await options.model.close();
    } catch (error) {
      stop = { reason: "fatal", error: asError(error) };
    }
  }
  return stop ?? { reason: "cancelled" };
}
