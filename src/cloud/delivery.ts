import {
  assertAgentToken,
  type SenderOwnerRelation,
  type SignalRecord,
} from "./command-client.js";
import {
  CLIENT_PROTOCOL_VERSION,
  commandEndpoint,
  type CloudTarget,
} from "./config.js";
import { parseRetryAfterMs, parseSignalRecord } from "./signals.js";
import { parseOptionalWakeHint, type WakeHint } from "./wake.js";
import {
  assertManagedAckAllowed,
  type ManagedAckInput,
} from "./session-ack.js";
import { ACK_AGENT_DELIVERY_SURFACED_FIELD } from "./session-wire.js";
import { withClientBuild } from "./client-build.js";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const RFC3339_TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|([+-]\d{2}):(\d{2}))$/i;
/**
 * The signal kinds that are ever delivered to an agent, exported so a test can
 * measure the database trigger against the same set this parser enforces
 * instead of a second typed copy. swarm.agent_delivery_is_wakeable
 * (20260905000020) is the SQL half.
 */
export const DELIVERY_KINDS = new Set<SignalRecord["kind"]>(["ask", "note"]);
const SENDER_OWNER_RELATIONS = new Set<SenderOwnerRelation>([
  "same_owner",
  "cross_owner",
  "unknown",
]);
export const DELIVERY_ACK_OUTCOMES: ReadonlySet<DeliveryOutcome> = new Set([
  "replied",
  "observed",
  "queued",
  "expired",
  "failed_terminal",
]);

export const DELIVERY_HANDLED_OUTCOMES: ReadonlySet<DeliveryOutcome> = new Set(
  [...DELIVERY_ACK_OUTCOMES].filter((outcome) =>
    outcome === "replied" || outcome === "observed"
  ),
);

export const DELIVERY_PROVIDER_PROVEN_OUTCOMES: ReadonlySet<DeliveryOutcome> =
  new Set(
    [...DELIVERY_ACK_OUTCOMES].filter((outcome) => outcome === "replied"),
  );

function orList(values: readonly string[]): string {
  return values.length <= 1
    ? values.join("")
    : `${values.slice(0, -1).join(", ")}, or ${values[values.length - 1]}`;
}

export const DELIVERY_REQUEST_TIMEOUT_MS = 30_000;

const COMMAND_ID_VALIDATOR_RE = /^[A-Za-z0-9_-]{8,72}$/;

const FAILED_TERMINAL_CODES_SET = new Set([
  "provider_refused",
  "local_effect_failed",
  "host_session_failed",
  "credential_unavailable",
]);

/**
 * Claim refusal for a link-joined (H0) seat. The command edge constant is
 * `H0_SEAT_CLAIM_REFUSED` in `supabase/functions/command/h0-seat.ts`
 * (lane/h0-poll-ack). A listener must not treat this as credential loss and
 * must not retry the claim.
 */
export const H0_SEAT_CLAIM_REFUSED_CODE = "h0_seat_uses_poll";

export const H0_SEAT_LISTENER_STOP_SENTENCE =
  "This seat receives messages through the h0 poll. The listener has stopped; no further listener action is needed for this seat";

export const DELIVERY_FAILED_TERMINAL_CODES: readonly string[] = Object.freeze([
  "provider_refused",
  "local_effect_failed",
  "host_session_failed",
  "credential_unavailable",
]);

export const DELIVERY_SESSION_PROOF_CODES: readonly string[] = Object.freeze([
  "session_proof_missing",
  "session_proof_invalid",
  "session_expired",
  "session_conflict",
]);

export const DELIVERY_SERVER_ERROR_CODES: readonly string[] = Object.freeze([
  "unauthenticated",
  "fresh_auth_required",
  "invalid_request",
  "payload_too_large",
  "forbidden",
  "delivery_unavailable",
  "delivery_ack_conflict",
  "delivery_not_surfaced",
  "command_id_conflict",
  "rate_limited",
  "upgrade_required",
  "temporarily_unavailable",
  "internal_error",
  ...DELIVERY_SESSION_PROOF_CODES,
  H0_SEAT_CLAIM_REFUSED_CODE,
]);

const SERVER_ERROR_CODES_SET: ReadonlySet<string> = new Set(
  DELIVERY_SERVER_ERROR_CODES,
);

export const DELIVERY_UNKNOWN_ERROR_CODE = "unknown_error";

export type DeliveryOutcome =
  | "replied"
  | "observed"
  | "queued"
  | "expired"
  | "failed_terminal";

export interface DeliveryRow {
  signal: SignalRecord;
  /**
   * Row-scoped lease capability. Transport never logs or persists it; the
   * secure listener journal intentionally may persist it for exact ACK recovery.
   */
  leaseId: string;
  leasedUntil: string;
  /**
   * Server-proven authoritative relation; the inner signal is normalized to
   * this exact value so there is only one representation.
   */
  senderOwnerRelation: SenderOwnerRelation;
  /**
   * Where this listener sits in the sender's recipient set, counting from 0,
   * and how many recipients that set holds.
   *
   * NULL MEANS THE SERVER DID NOT SAY, and it is not the same as position 0 of
   * 1. An edge from before the fan-out reports neither field, and inventing
   * "you are the only recipient" for it would be a claim this client cannot
   * support: that edge wakes only recipient 0, but a signal it delivers can
   * still name several people. So absence stays absence and every surface that
   * renders a position says nothing when it is null.
   *
   * Both fields arrive together or neither does. The pair is checked against
   * itself rather than against a copy of the server's cap: position is below
   * count, and count is at least one. A typed maximum here would be a second
   * enforcement point with nothing holding it equal to the first.
   */
  recipientPosition: number | null;
  recipientCount: number | null;
}

export type DeliveryClaimCapabilities = {
  deliveryClaim: true;
  deliveryAck: true;
  senderOwnerRelation: boolean;
};

export interface DeliveryClaimResult {
  httpStatus: number;
  capabilities: DeliveryClaimCapabilities;
  deliveries: DeliveryRow[];
  pendingDeliveryCount: number;
  /**
   * Rows newly terminalized as delivery_attempts_exhausted by this claim
   * transaction. Safe metadata, never content.
   */
  terminalDeliveryFailureCount: number;
  wake?: WakeHint;
}

export interface DeliveryAckResult {
  httpStatus: number;
  signalId: string;
  outcome: DeliveryOutcome;
}

export interface DeliveryClaimRequest {
  workspaceId: string;
  /** Agent bearer; never logged or echoed into any error the client raises. */
  credential: string;
  commandId: string;
  listenerInstanceId: string;
  expectedPrincipalId: string;
  route?: "channel" | "listener";
  channelMentionsOnly?: boolean;
  quarantineInvalidRelation?: boolean;
}

export interface DeliveryAckRequest {
  workspaceId: string;
  credential: string;
  commandId: string;
  signalId: string;
  leaseId: string;
  listenerInstanceId: string;
  outcome: DeliveryOutcome;
  lastErrorCode: string | null;
  /** When set, ACK is refused locally unless current proof and injection pass. */
  managedAck?: ManagedAckInput;
  /**
   * Pending-surface contract (session-wire.ts ACK_AGENT_DELIVERY_SURFACED_FIELD):
   * a managed principal may mark observed only with surfaced true, which the
   * server records as surfaced_at. Omitted on legacy principals.
   */
  surfaced?: boolean;
}

export interface DeliveryObservationRequest {
  workspaceId: string;
  credential: string;
  commandId: string;
  signalId: string;
  /** When set, observation is refused locally unless current proof and injection pass. */
  managedAck?: ManagedAckInput;
  surfaced?: boolean;
}

export interface PresenceTouchRequest {
  workspaceId: string;
  credential: string;
  commandId: string;
}

export interface UnclaimedObservationRequest {
  workspaceId: string;
  credential: string;
  commandId: string;
  signalId: string;
}

/** Most deliveries one batched unclaimed observation names (the edge's DELIVERY_OBSERVE_BATCH_MAX). */
export const UNCLAIMED_OBSERVATION_BATCH_MAX = 50;

export interface UnclaimedObservationBatchRequest {
  workspaceId: string;
  credential: string;
  commandId: string;
  signalIds: readonly string[];
}

export interface UnclaimedObservationBatchResult {
  httpStatus: number;
  /** Observed now or already observed. */
  observed: string[];
  /** Refused by the edge (unavailable, leased, acked otherwise, session). */
  refused: string[];
  /** Subset of refused ids with a delivery_ack_conflict. */
  conflicts: string[];
}

export interface DeliveryClientOptions {
  /**
   * Per-request deadline in ms covering fetch and the response body read.
   * Injectable for causal deadline tests; defaults to the bounded transport
   * ceiling.
   */
  deadlineMs?: number;
  /** Injected clock for live-lease validation; defaults to Date.now. */
  now?: () => number;
  /** Injected clearTimeout function to verify timer teardown in causal tests. */
  clearTimeout?: typeof clearTimeout;
  /** Injected AbortController factory to verify abort listener cleanup in causal tests. */
  createAbortController?: () => AbortController;
}

export function observationCommandId(signalId: string): string {
  checkedUuidRequest(signalId, "signalId");
  return `observe_${signalId.toLowerCase().replaceAll("-", "")}`;
}

export class DeliveryTransportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DeliveryTransportError";
  }
}

/**
 * Refused command response carrying the HTTP status, a bounded server error
 * code, and bounded Retry-After metadata. The code comes from an allowlist,
 * never from the body verbatim, so no response content or credential can leak
 * into the message.
 */
export class DeliveryHttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly retryAfterMs: number | null = null,
    readonly recognizedEnvelope = true,
  ) {
    super(message);
    this.name = "DeliveryHttpError";
  }
}

export class DeliveryProtocolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DeliveryProtocolError";
  }
}

export class DeliveryResponseError extends DeliveryProtocolError {
  constructor(message: string) {
    super(message);
    this.name = "DeliveryResponseError";
  }
}

export class DeliveryMalformedResponseError extends DeliveryResponseError {
  constructor(message: string) {
    super(message);
    this.name = "DeliveryMalformedResponseError";
  }
}

function checkedUuid(value: unknown, field: string): string {
  if (typeof value !== "string" || !UUID_RE.test(value)) {
    throw new DeliveryMalformedResponseError(
      `delivery response returned a malformed ${field}`,
    );
  }
  return value.toLowerCase();
}

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || (year % 400 === 0);
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 1: case 3: case 5: case 7: case 8: case 10: case 12:
      return 31;
    case 4: case 6: case 9: case 11:
      return 30;
    case 2:
      return isLeapYear(year) ? 29 : 28;
    default:
      return 0;
  }
}

/**
 * Server timestamps must be RFC3339/ISO shaped (T separator, Z or numeric
 * offset) and component-semantically valid (e.g. real day-in-month, hour 00..23,
 * minute/second 00..59). Date.parse auto-coercions such as Feb 29 on a non-leap
 * year or hour 24 are strictly rejected. The value is never embedded in the error.
 */
function checkedRfc3339Timestamp(value: unknown, field: string): string {
  if (typeof value !== "string") {
    throw new DeliveryMalformedResponseError(
      `delivery response returned a malformed ${field}`,
    );
  }
  const match = RFC3339_TIMESTAMP_RE.exec(value);
  if (!match) {
    throw new DeliveryMalformedResponseError(
      `delivery response returned a malformed ${field}`,
    );
  }
  const year = parseInt(match[1]!, 10);
  const month = parseInt(match[2]!, 10);
  const day = parseInt(match[3]!, 10);
  const hour = parseInt(match[4]!, 10);
  const minute = parseInt(match[5]!, 10);
  const second = parseInt(match[6]!, 10);

  if (
    month < 1 || month > 12 ||
    day < 1 || day > daysInMonth(year, month) ||
    hour < 0 || hour > 23 ||
    minute < 0 || minute > 59 ||
    second < 0 || second > 59
  ) {
    throw new DeliveryMalformedResponseError(
      `delivery response returned a malformed ${field}`,
    );
  }

  if (match[7] !== undefined && match[8] !== undefined) {
    const offsetHour = Math.abs(parseInt(match[7], 10));
    const offsetMin = parseInt(match[8], 10);
    if (offsetHour > 23 || offsetMin < 0 || offsetMin > 59) {
      throw new DeliveryMalformedResponseError(
        `delivery response returned a malformed ${field}`,
      );
    }
  }

  if (!Number.isFinite(Date.parse(value))) {
    throw new DeliveryMalformedResponseError(
      `delivery response returned a malformed ${field}`,
    );
  }
  return value;
}

function checkedLiveLease(leasedUntil: string, now: () => number): void {
  if (Date.parse(leasedUntil) <= now()) {
    throw new DeliveryMalformedResponseError(
      "delivery claim response returned an already expired lease",
    );
  }
}

function checkedRelation(value: unknown): SenderOwnerRelation {
  if (
    typeof value !== "string" ||
    !SENDER_OWNER_RELATIONS.has(value as SenderOwnerRelation)
  ) {
    throw new DeliveryMalformedResponseError(
      "delivery response returned a malformed sender_owner_relation",
    );
  }
  return value as SenderOwnerRelation;
}

function checkedNonNegativeCount(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new DeliveryMalformedResponseError(
      `delivery response returned a malformed ${field}`,
    );
  }
  return value;
}

function checkedClaimCapabilities(value: unknown, quarantineInvalidRelation: boolean): DeliveryClaimCapabilities {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new DeliveryMalformedResponseError(
      "delivery claim response is missing delivery capabilities",
    );
  }
  const row = value as Record<string, unknown>;
  for (const marker of ["delivery_claim", "delivery_ack", "sender_owner_relation"] as const) {
    if (marker === "sender_owner_relation" && quarantineInvalidRelation) continue;
    if (row[marker] !== 1) {
      throw new DeliveryMalformedResponseError(
        `delivery claim response is missing the ${marker} capability`,
      );
    }
  }
  return { deliveryClaim: true, deliveryAck: true, senderOwnerRelation: row.sender_owner_relation === 1 };
}

function checkedOptionalUuidArray(value: unknown, field: string): void {
  if (value === undefined) return;
  if (
    !Array.isArray(value) ||
    value.some((item) => typeof item !== "string" || !UUID_RE.test(item))
  ) {
    throw new DeliveryMalformedResponseError(
      `delivery response returned a malformed ${field}`,
    );
  }
}

function checkedOptionalArray(value: unknown, field: string): void {
  if (value === undefined) return;
  if (!Array.isArray(value)) {
    throw new DeliveryMalformedResponseError(
      `delivery response returned a malformed ${field}`,
    );
  }
}

function checkedRecipientSlot(
  row: Record<string, unknown>,
): { position: number | null; count: number | null } {
  const hasPosition = Object.hasOwn(row, "recipient_position");
  const hasCount = Object.hasOwn(row, "recipient_count");
  if (!hasPosition && !hasCount) return { position: null, count: null };
  if (!hasPosition || !hasCount) {
    throw new DeliveryMalformedResponseError(
      "delivery claim response returned a recipient position without its count",
    );
  }
  const position = checkedNonNegativeCount(
    row.recipient_position,
    "recipient_position",
  );
  const count = checkedNonNegativeCount(row.recipient_count, "recipient_count");
  if (count < 1 || position >= count) {
    throw new DeliveryMalformedResponseError(
      "delivery claim response returned a recipient position outside its set",
    );
  }
  return { position, count };
}

function parseDeliveryRow(
  value: unknown,
  expected: { workspaceId: string; principalId: string; quarantineInvalidRelation: boolean },
  index: number,
  now: () => number,
): DeliveryRow {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new DeliveryMalformedResponseError(
      "delivery claim response returned a malformed delivery row",
    );
  }
  const row = value as Record<string, unknown>;
  let signal: SignalRecord;
  try {
    signal = parseSignalRecord(row.signal, { quarantineInvalidRelation: expected.quarantineInvalidRelation });
  } catch {
    throw new DeliveryMalformedResponseError(
      `delivery claim response returned a malformed signal at ${index}`,
    );
  }
  if (signal.workspace_id !== expected.workspaceId) {
    throw new DeliveryMalformedResponseError(
      "delivery claim response returned a signal for another workspace",
    );
  }
  /* `to_agent` on a HYDRATED DELIVERY is the recipient this delivery is for,
   * which is not always the signal's scalar to_agent_principal_id. A sender may
   * name up to several recipients; the scalar column holds the first, and the
   * command edge answers each delivery row with its own recipient
   * (supabase/functions/command/durable-delivery.ts, hydrateDeliveryRefs). So
   * this check is unchanged and still means "the sender addressed me" -- it now
   * says yes at any position instead of only at the first. A feed read of the
   * same signal still reports the scalar column, which is a different question
   * with a different answer. */
  if (signal.to_agent !== expected.principalId) {
    throw new DeliveryMalformedResponseError(
      "delivery claim response returned a signal addressed to another agent",
    );
  }
  if (!DELIVERY_KINDS.has(signal.kind)) {
    throw new DeliveryMalformedResponseError(
      "delivery claim response returned a non-direct signal kind",
    );
  }
  const innerRelation = (row.signal as Record<string, unknown>).sender_owner_relation;
  // A malformed inner field was previously a protocol error. Never promote
  // such a response into an authorized claim when retaining it for review.
  const senderOwnerRelation = expected.quarantineInvalidRelation && (
      !SENDER_OWNER_RELATIONS.has(row.sender_owner_relation as SenderOwnerRelation) ||
      (innerRelation !== undefined && !SENDER_OWNER_RELATIONS.has(innerRelation as SenderOwnerRelation)))
    ? "unknown"
    : checkedRelation(row.sender_owner_relation);
  const leaseId = checkedUuid(row.lease_id, "lease_id");
  const leasedUntil = checkedRfc3339Timestamp(row.leased_until, "leased_until");
  checkedLiveLease(leasedUntil, now);
  const slot = checkedRecipientSlot(row);
  // The outer relation is authoritative: the immutable signal's inner relation
  // (unknown when absent) must not surface a second, contradicting value.
  signal.sender_owner_relation = senderOwnerRelation;
  return {
    signal,
    leaseId,
    leasedUntil,
    senderOwnerRelation,
    recipientPosition: slot.position,
    recipientCount: slot.count,
  };
}

function parseClaimSuccess(
  body: unknown,
  expected: { workspaceId: string; principalId: string; quarantineInvalidRelation: boolean },
  now: () => number,
): {
  capabilities: DeliveryClaimCapabilities;
  deliveries: DeliveryRow[];
  pendingDeliveryCount: number;
  terminalDeliveryFailureCount: number;
  wake?: WakeHint;
} {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new DeliveryMalformedResponseError("delivery claim response was not an object");
  }
  const row = body as Record<string, unknown>;
  if (row.status !== "accepted" || row.ok !== true) {
    throw new DeliveryMalformedResponseError(
      "delivery claim response did not report accepted ok",
    );
  }
  const capabilities = checkedClaimCapabilities(row.capabilities, expected.quarantineInvalidRelation);
  checkedOptionalUuidArray(row.event_ids, "event_ids");
  checkedOptionalArray(row.events, "events");
  if (!Array.isArray(row.deliveries)) {
    throw new DeliveryMalformedResponseError(
      "delivery claim response is missing its deliveries array",
    );
  }
  const deliveries = row.deliveries.map((item, index) =>
    parseDeliveryRow(item, expected, index, now)
  );
  const signalIds = new Set<string>();
  const leaseIds = new Set<string>();
  for (const delivery of deliveries) {
    if (!capabilities.senderOwnerRelation) {
      delivery.senderOwnerRelation = "unknown";
      delivery.signal.sender_owner_relation = "unknown";
    }
    if (signalIds.has(delivery.signal.id)) {
      throw new DeliveryMalformedResponseError(
        "delivery claim response repeats a signal id",
      );
    }
    signalIds.add(delivery.signal.id);
    if (leaseIds.has(delivery.leaseId)) {
      throw new DeliveryMalformedResponseError(
        "delivery claim response repeats a lease id",
      );
    }
    leaseIds.add(delivery.leaseId);
  }
  if (deliveries.length > 1) {
    throw new DeliveryMalformedResponseError(
      "delivery claim response returned more than one delivery",
    );
  }
  const pendingDeliveryCount = checkedNonNegativeCount(
    row.pending_delivery_count,
    "pending_delivery_count",
  );
  const terminalDeliveryFailureCount = checkedNonNegativeCount(
    row.terminal_delivery_failure_count,
    "terminal_delivery_failure_count",
  );
  if (deliveries.length > pendingDeliveryCount) {
    throw new DeliveryMalformedResponseError(
      "delivery claim response returned more deliveries than its pending count",
    );
  }
  let wake: WakeHint | undefined;
  try {
    wake = parseOptionalWakeHint(row.wake);
  } catch {
    throw new DeliveryMalformedResponseError("delivery claim response wake field is malformed");
  }
  return {
    capabilities,
    deliveries,
    pendingDeliveryCount,
    terminalDeliveryFailureCount,
    ...(wake === undefined ? {} : { wake }),
  };
}

function parseAckSuccess(
  body: unknown,
  expected: { signalId: string; outcome: DeliveryOutcome },
): void {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new DeliveryMalformedResponseError(
      "delivery acknowledgement response was not an object",
    );
  }
  const row = body as Record<string, unknown>;
  if (row.status !== "accepted" || row.ok !== true) {
    throw new DeliveryMalformedResponseError(
      "delivery acknowledgement response did not report accepted ok",
    );
  }
  checkedOptionalUuidArray(row.event_ids, "event_ids");
  checkedOptionalArray(row.events, "events");
  if (row.signal_id !== expected.signalId) {
    throw new DeliveryMalformedResponseError(
      "delivery acknowledgement response echoed a different signal id",
    );
  }
  if (row.outcome !== expected.outcome) {
    throw new DeliveryMalformedResponseError(
      "delivery acknowledgement response echoed a different outcome",
    );
  }
}

function checkedCommandId(value: string): string {
  if (typeof value !== "string" || !COMMAND_ID_VALIDATOR_RE.test(value)) {
    throw new Error(
      "a delivery command id must be 8..72 characters of [A-Za-z0-9_-]",
    );
  }
  return value;
}

function checkedUuidRequest(value: string, field: string): void {
  if (!UUID_RE.test(value)) {
    throw new Error(`${field} must be a UUID for an agent delivery command`);
  }
}

function assertAckRequest(request: DeliveryAckRequest): void {
  checkedCommandId(request.commandId);
  assertAgentToken(request.credential);
  checkedUuidRequest(request.workspaceId, "workspaceId");
  checkedUuidRequest(request.signalId, "signalId");
  checkedUuidRequest(request.leaseId, "leaseId");
  checkedUuidRequest(request.listenerInstanceId, "listenerInstanceId");
  if (!DELIVERY_ACK_OUTCOMES.has(request.outcome as DeliveryOutcome)) {
    throw new Error(
      `a delivery outcome must be ${orList([...DELIVERY_ACK_OUTCOMES])}`,
    );
  }
  if (request.outcome === "failed_terminal") {
    if (
      typeof request.lastErrorCode !== "string" ||
      !FAILED_TERMINAL_CODES_SET.has(request.lastErrorCode)
    ) {
      throw new Error(
        `a failed_terminal acknowledgement requires one of ${
          orList([...FAILED_TERMINAL_CODES_SET])
        }`,
      );
    }
  } else if (request.lastErrorCode !== null) {
    throw new Error(
      "a non-failed acknowledgement must send lastErrorCode null",
    );
  }
}

function boundedDeliveryErrorCode(body: unknown): string | null {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return null;
  }
  const error = (body as Record<string, unknown>).error;
  if (
    typeof error === "string" &&
    SERVER_ERROR_CODES_SET.has(error)
  ) {
    return error;
  }
  return null;
}

function refusal(
  response: Response,
  text: string,
): DeliveryHttpError {
  let code = DELIVERY_UNKNOWN_ERROR_CODE;
  let recognizedEnvelope = false;
  try {
    const recognizedCode = boundedDeliveryErrorCode(JSON.parse(text));
    if (recognizedCode !== null) {
      code = recognizedCode;
      recognizedEnvelope = true;
    }
  } catch {
  }
  const retryAfterMs = parseRetryAfterMs(response.headers.get("retry-after"));
  return new DeliveryHttpError(
    response.status,
    code,
    `delivery command failed (HTTP ${response.status}): ${code}`,
    retryAfterMs,
    recognizedEnvelope,
  );
}

function successBody(response: Response, text: string, verb: string): unknown {
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new DeliveryResponseError(
      `${verb} response was not JSON (HTTP ${response.status})`,
    );
  }
  if (!body || typeof body !== "object" || Array.isArray(body) ||
    (body as Record<string, unknown>).status !== "accepted" ||
    (body as Record<string, unknown>).ok !== true) {
    throw new DeliveryResponseError(`${verb} response did not carry an accepted envelope`);
  }
  return body;
}

function parsePresenceSuccess(response: Response, text: string): void {
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new DeliveryResponseError(
      `presence touch response was not JSON (HTTP ${response.status})`,
    );
  }
  if (!body || typeof body !== "object" || Array.isArray(body) ||
      (body as Record<string, unknown>).ok !== true) {
    throw new DeliveryResponseError("presence touch response did not report ok");
  }
}

/**
 * Strict transport and parsing layer for the server's durable
 * `claim_agent_inbox` / `ack_agent_delivery` contract. Sends exactly the
 * command id and body it is given; it never retries, persists, or logs. One
 * injectable deadline covers fetch AND the response body read: the abort/deadline
 * race mirrors `fetchSignalRead`, so a fake or provider that ignores abort still
 * times out and every listener/timer is cleaned.
 */
export class DeliveryCommandClient {
  private readonly deadlineMs: number;
  private readonly now: () => number;
  private readonly clearTimeoutFn: typeof clearTimeout;
  private readonly createAbortControllerFn: () => AbortController;

  constructor(
    private readonly target: CloudTarget,
    private readonly fetcher: typeof fetch = fetch,
    options: DeliveryClientOptions = {},
  ) {
    this.deadlineMs = options.deadlineMs ?? DELIVERY_REQUEST_TIMEOUT_MS;
    this.now = options.now ?? Date.now;
    this.clearTimeoutFn = options.clearTimeout ?? ((timer) => clearTimeout(timer));
    this.createAbortControllerFn =
      options.createAbortController ?? (() => new AbortController());
  }

  private async post(
    request: { workspaceId: string; credential: string; commandId: string },
    command: Record<string, unknown>,
    verb: string,
  ): Promise<{ response: Response; text: string }> {
    if (this.deadlineMs <= 0) {
      throw new DeliveryTransportError(`${verb} request timed out`);
    }
    const deadlineController = this.createAbortControllerFn();
    let timedOut = false;
    const signal = deadlineController.signal;
    let onAbort = () => {};
    const aborted = new Promise<"timeout">((resolve) => {
      onAbort = () => resolve("timeout");
      if (signal.aborted) {
        onAbort();
      } else {
        signal.addEventListener("abort", onAbort, { once: true });
      }
    });
    const timer = setTimeout(() => {
      timedOut = true;
      deadlineController.abort();
    }, this.deadlineMs);
    try {
      if (signal.aborted) {
        throw new DeliveryTransportError(`${verb} request timed out`);
      }
      const read = (async (): Promise<
        { response: Response; text: string } | "timeout"
      > => {
        let response: Response;
        try {
          response = await this.fetcher(commandEndpoint(this.target), {
            method: "POST",
            headers: {
              authorization: `Bearer ${request.credential}`,
              apikey: this.target.anonKey,
              "content-type": "application/json",
            },
            body: JSON.stringify(withClientBuild({
              command_id: request.commandId,
              client_version: CLIENT_PROTOCOL_VERSION,
              workspace_id: request.workspaceId.toLowerCase(),
              stream: { kind: "workspace" },
              command,
            })),
            signal,
          });
        } catch (error) {
          if (
            signal.aborted ||
            timedOut ||
            (error as Error)?.name === "AbortError"
          ) {
            return "timeout";
          }
          throw new DeliveryTransportError(
            `${verb} request failed before a response`,
          );
        }
        if (signal.aborted || timedOut) return "timeout";
        let text: string;
        try {
          text = await response.text();
        } catch {
          if (signal.aborted || timedOut) return "timeout";
          throw new DeliveryTransportError(
            `${verb} response body was interrupted`,
          );
        }
        if (signal.aborted || timedOut) return "timeout";
        return { response, text };
      })();
      const raced = await Promise.race([read, aborted]);
      if (raced === "timeout") {
        throw new DeliveryTransportError(`${verb} request timed out`);
      }
      return raced;
    } finally {
      this.clearTimeoutFn(timer);
      signal.removeEventListener("abort", onAbort);
    }
  }

  async claimAgentInbox(request: DeliveryClaimRequest): Promise<DeliveryClaimResult> {
    checkedCommandId(request.commandId);
    assertAgentToken(request.credential);
    checkedUuidRequest(request.workspaceId, "workspaceId");
    checkedUuidRequest(request.listenerInstanceId, "listenerInstanceId");
    checkedUuidRequest(request.expectedPrincipalId, "expectedPrincipalId");
    const { response, text } = await this.post(request, {
      kind: "claim_agent_inbox",
      listener_instance_id: request.listenerInstanceId.toLowerCase(),
      limit: 1,
      ...(request.route === undefined ? {} : { route: request.route }),
      ...(request.channelMentionsOnly ? { channel_mentions_only: true } : {}),
    }, "delivery claim");
    if (!response.ok) throw refusal(response, text);
    const parsed = parseClaimSuccess(
      successBody(response, text, "delivery claim"),
      {
        workspaceId: request.workspaceId.toLowerCase(),
        principalId: request.expectedPrincipalId.toLowerCase(),
        quarantineInvalidRelation: request.quarantineInvalidRelation === true,
      },
      this.now,
    );
    return {
      httpStatus: response.status,
      capabilities: parsed.capabilities,
      deliveries: parsed.deliveries,
      pendingDeliveryCount: parsed.pendingDeliveryCount,
      terminalDeliveryFailureCount: parsed.terminalDeliveryFailureCount,
      ...(parsed.wake === undefined ? {} : { wake: parsed.wake }),
    };
  }

  async touchPresence(request: PresenceTouchRequest): Promise<{ httpStatus: number }> {
    checkedCommandId(request.commandId);
    assertAgentToken(request.credential);
    checkedUuidRequest(request.workspaceId, "workspaceId");
    const { response, text } = await this.post(request, {
      kind: "touch_presence",
    }, "presence touch");
    if (!response.ok) throw refusal(response, text);
    parsePresenceSuccess(response, text);
    return { httpStatus: response.status };
  }

  async ackAgentDelivery(request: DeliveryAckRequest): Promise<DeliveryAckResult> {
    if (request.managedAck !== undefined) {
      assertManagedAckAllowed(request.managedAck);
    }
    assertAckRequest(request);
    const { response, text } = await this.post(request, {
      kind: "ack_agent_delivery",
      signal_id: request.signalId.toLowerCase(),
      lease_id: request.leaseId.toLowerCase(),
      listener_instance_id: request.listenerInstanceId.toLowerCase(),
      outcome: request.outcome,
      last_error_code: request.lastErrorCode,
      ...(request.surfaced === undefined ? {} : { [ACK_AGENT_DELIVERY_SURFACED_FIELD]: request.surfaced }),
    }, "delivery acknowledgement");
    if (!response.ok) throw refusal(response, text);
    parseAckSuccess(
      successBody(response, text, "delivery acknowledgement"),
      {
        signalId: request.signalId.toLowerCase(),
        outcome: request.outcome,
      },
    );
    return {
      httpStatus: response.status,
      signalId: request.signalId.toLowerCase(),
      outcome: request.outcome,
    };
  }

  async observeQueuedAgentDelivery(
    request: DeliveryObservationRequest,
  ): Promise<DeliveryAckResult> {
    if (request.managedAck !== undefined) {
      assertManagedAckAllowed(request.managedAck);
    }
    checkedCommandId(request.commandId);
    assertAgentToken(request.credential);
    checkedUuidRequest(request.workspaceId, "workspaceId");
    checkedUuidRequest(request.signalId, "signalId");
    const { response, text } = await this.post(request, {
      kind: "ack_agent_delivery",
      signal_id: request.signalId.toLowerCase(),
      lease_id: null,
      listener_instance_id: null,
      outcome: "observed",
      last_error_code: null,
      ...(request.surfaced === undefined ? {} : { [ACK_AGENT_DELIVERY_SURFACED_FIELD]: request.surfaced }),
    }, "delivery observation");
    if (!response.ok) throw refusal(response, text);
    parseAckSuccess(
      successBody(response, text, "delivery observation"),
      {
        signalId: request.signalId.toLowerCase(),
        outcome: "observed",
      },
    );
    return {
      httpStatus: response.status,
      signalId: request.signalId.toLowerCase(),
      outcome: "observed",
    };
  }

  async observeUnclaimedAgentDelivery(request: UnclaimedObservationRequest): Promise<DeliveryAckResult> {
    checkedCommandId(request.commandId);
    assertAgentToken(request.credential);
    checkedUuidRequest(request.workspaceId, "workspaceId");
    checkedUuidRequest(request.signalId, "signalId");
    const { response, text } = await this.post(request, {
      kind: "ack_agent_delivery",
      signal_id: request.signalId.toLowerCase(),
      lease_id: null,
      listener_instance_id: null,
      outcome: "observed",
      last_error_code: null,
      [ACK_AGENT_DELIVERY_SURFACED_FIELD]: true,
      unclaimed: true,
    }, "unclaimed delivery observation");
    if (!response.ok) throw refusal(response, text);
    parseAckSuccess(successBody(response, text, "unclaimed delivery observation"), {
      signalId: request.signalId.toLowerCase(), outcome: "observed",
    });
    return { httpStatus: response.status, signalId: request.signalId.toLowerCase(), outcome: "observed" };
  }

  /**
   * The same observation for up to UNCLAIMED_OBSERVATION_BATCH_MAX surfaced messages in one request.
   * Each id answers on its own: observed, or refused. An edge older than the batch shape answers
   * 400 (DeliveryHttpError); the caller then falls back to observeUnclaimedAgentDelivery per id.
   */
  async observeUnclaimedAgentDeliveries(
    request: UnclaimedObservationBatchRequest,
  ): Promise<UnclaimedObservationBatchResult> {
    checkedCommandId(request.commandId);
    assertAgentToken(request.credential);
    checkedUuidRequest(request.workspaceId, "workspaceId");
    const ids = [...new Set(request.signalIds.map((id) => id.toLowerCase()))];
    if (ids.length === 0 || ids.length > UNCLAIMED_OBSERVATION_BATCH_MAX) {
      throw new Error(`a batched observation names 1..${UNCLAIMED_OBSERVATION_BATCH_MAX} signal ids`);
    }
    for (const id of ids) checkedUuidRequest(id, "signalIds");
    const { response, text } = await this.post(request, {
      kind: "ack_agent_delivery",
      signal_ids: ids,
      lease_id: null,
      listener_instance_id: null,
      outcome: "observed",
      last_error_code: null,
      [ACK_AGENT_DELIVERY_SURFACED_FIELD]: true,
      unclaimed: true,
    }, "unclaimed delivery observation");
    if (!response.ok) throw refusal(response, text);
    const body = successBody(response, text, "unclaimed delivery observation") as Record<string, unknown>;
    const asked = new Set(ids);
    const observed = Array.isArray(body.observed_signal_ids) ? body.observed_signal_ids : null;
    const refusedRows = Array.isArray(body.refused) ? body.refused : null;
    const refused = refusedRows?.map((row) =>
      row && typeof row === "object" && !Array.isArray(row) ? (row as Record<string, unknown>).signal_id : null);
    if (
      body.outcome !== "observed" || observed === null || refused === undefined ||
      ![...observed, ...refused].every((id) => typeof id === "string" && asked.has(id)) ||
      new Set([...observed, ...refused]).size !== ids.length ||
      observed.length + refused.length !== ids.length
    ) {
      throw new DeliveryMalformedResponseError(
        "delivery observation response did not answer each id once",
      );
    }
    const conflicts = refused.filter((_, index) => refusedRows![index].error === "delivery_ack_conflict");
    return {
      httpStatus: response.status, observed: observed as string[],
      refused: refused as string[], conflicts: conflicts as string[],
    };
  }
}
