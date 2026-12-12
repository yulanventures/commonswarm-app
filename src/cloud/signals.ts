import { fetchRestReadRetrying } from "./rest-read-retry.js";
import type { WithheldSignal } from "./agent-quarantine.js";
import {
  readEndpoint,
  type CloudTarget,
} from "./config.js";
import {
  CommandHttpError,
  type PostSignalCommand,
  type SenderOwnerRelation,
  type SignalKind,
  type SignalMentionRef,
  type SignalReactionSummary,
  type SignalRecipientRef,
  type SignalRecord,
} from "./command-client.js";
import {
  relativeAge,
  relativeExpiry,
} from "./workspaces.js";
import {
  describeServerError,
  EMPTY_SERVER_ERROR_ENVELOPE,
  parseServerErrorEnvelope,
  serverRefusedRetry,
  type ServerErrorEnvelope,
} from "./error-envelope.js";
import {
  attachmentRetrievalCommand,
  formatAttachmentSize,
  parseSignalAttachments,
  SignalAttachmentMalformedError,
} from "./attachments.js";
import { parseOptionalWakeHint, type WakeHint } from "./wake.js";
import { parseServerSessionStatus, type ServerSessionStatus } from "./session-client.js";
import { isReplyStatus } from "./reply-status.js";
import { CHAIN_MAX_HOPS } from "./ask-chain-constants.js";
import { normalizeReactionEmoji } from "../protocol/signal-reactions.js";
import type { ReplyTarget } from "../protocol/reply-placement.js";
import type { MentionRosterEntry } from "../protocol/mention-address.js";
import type { SeatWakeInput } from "../protocol/seat-status.js";
import type { AgentPresenceRow } from "./agent-presence.js";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SIGNAL_KINDS = new Set<SignalKind>(["working-on", "note", "ask"]);
const SIGNAL_BODY_DISPLAY_MAX = 8_000;
const SIGNAL_ABOUT_DISPLAY_MAX = 500;
/** Default per-read ceiling when no wait deadline is active. */
export const SIGNAL_READ_TIMEOUT_MS = 30_000;

/**
 * Per-read deadline abort (wait remaining time or the default read ceiling).
 * Wait paths map this to a successful timed-out idle state; one-shot paths
 * still surface it as an unreachable-service failure.
 */
export class SignalReadTimeoutError extends Error {
  constructor(
    message = "signal read timed out",
    readonly phase: "response" | "body" = "response",
  ) {
    super(message);
    this.name = "SignalReadTimeoutError";
  }
}

/** Typed boundary error for a host that cannot allocate an outbound source port. */
export class SignalHostPortsExhaustedError extends Error {
  readonly code = "EADDRNOTAVAIL";

  constructor() {
    super("the host could not allocate an outbound source port");
    this.name = "SignalHostPortsExhaustedError";
  }
}

export type SignalReadFailureCode =
  | "http_status"
  | "no_response"
  | "body_timeout"
  | "malformed_response"
  | "aborted"
  | "host_ports_exhausted"
  | "unclassified";

export interface SignalReadFailureClassification {
  code: SignalReadFailureCode;
  httpStatus: number | null;
  errorConstructor: string | null;
}

export type SignalCredential =
  | { kind: "human"; accessToken: string; userId: string }
  | { kind: "agent"; token: string };

/** Keyset high-water for lossless follow pagination (created_at, id). */
export interface SignalCursor {
  created_at: string;
  id: string;
}

export interface SignalQuery {
  /** Exact signal to present after an inbox wake. */
  signalId?: string;
  workspaceId: string;
  inbox: boolean;
  about?: string;
  kind?: SignalKind;
  /** Filter replies correlated to this signal id. */
  in_reply_to?: string;
  /**
   * Filter to one channel, for an AGENT read. The `read` edge takes the slug
   * and resolves it against `swarm_read.channels` itself, so the agent path
   * never needs the id. It travels in its own key on the request body, never
   * folded into the group agent bodies always send.
   */
  channel?: string;
  /**
   * Filter to one channel, for a HUMAN read. PostgREST has no slug lookup on
   * `swarm_read.signals`, so the caller resolves the slug against
   * `swarm_read.channels` first and passes the id it found.
   */
  channelId?: string;
  /** Only unfiled messages (channel_id NULL): `--channel general` on a person's read. */
  unfiledOnly?: boolean;
  since?: string;
  /**
   * Strict keyset lower bound: return rows after this (created_at, id).
   * Implies ascending order. Used by the follow stream to page a backlog
   * without the newest-N window silently dropping older rows.
   */
  after?: SignalCursor;
  /**
   * Independent strict keyset lower bound for the open_system_alerts
   * reconciliation feed (inbox reads only).
   */
  alertAfter?: SignalCursor;
  /**
   * Oldest-first order. Follow catch-up uses this so a backlog larger than
   * --limit is drained page by page instead of truncated to the newest page.
   * One-shot inbox/feed keep the default (newest first).
   */
  ascending?: boolean;
  limit?: number;
  includeStale?: boolean;
}

export interface SignalReadCapabilities {
  senderOwnerRelation: boolean;
  cursorAfter: boolean;
  /** Command edge supports claim_agent_inbox; absent means cursor-only. */
  deliveryClaim: boolean;
  /** Command edge supports ack_agent_delivery. */
  deliveryAck: boolean;
}

export interface AgentSignalPage {
  signals: SignalRecord[];
  capabilities: SignalReadCapabilities;
  /** True only when a pre-capability edge required a legacy newest-first read. */
  legacyCursorFallback: boolean;
  /** Server row count before tolerant quarantine. */
  rawCount: number;
  /** Cursor of the last raw row, null when it was not safely readable. */
  nextCursor: SignalCursor | null;
  malformedRows: number;
  /**
   * Live-unacked delivery count for this exact agent, null only on edges that
   * advertise no delivery capability. A capability-carrying edge must send a
   * valid non-negative safe integer. No content is ever included.
   */
  pendingDeliveryCount: number | null;
  /** Optional wake join hint. 0.1.57 servers omit it. */
  wake?: WakeHint;
  /** Open system alerts routed to this lead seat, cursor-independent for late-commit reconciliation. */
  openSystemAlerts?: SignalRecord[];
  /** True when more open_system_alerts pages follow after the last row in openSystemAlerts. */
  openSystemAlertsHasMore?: boolean;
}

/** Bounded CLI wait window for inbox --wait / ask --wait (seconds). */
export const SIGNAL_WAIT_MIN_SECONDS = 1;
export const SIGNAL_WAIT_MAX_SECONDS = 300;
/** Default poll cadence while a wait is open; shortened near the deadline. */
export const SIGNAL_WAIT_POLL_MS = 1_000;
/**
 * Follow-stream idle rearm cadence. Slower than the wait path's 1Hz poll so a
 * long-lived receiver does not hammer the edge on empty inboxes.
 */
export const SIGNAL_FOLLOW_POLL_MS = 2_000;
/** First retry delay after a retryable follow failure. */
export const SIGNAL_FOLLOW_BACKOFF_INITIAL_MS = 500;
/** Cap on exponential backoff between follow rearms. */
export const SIGNAL_FOLLOW_BACKOFF_MAX_MS = 30_000;
/** In-process signal-id memory for one follow run (at-least-once, no durable ack). */
export const SIGNAL_FOLLOW_SEEN_MAX = 1_024;
/**
 * Minimum spacing after an emitted signal before the next arm. Keeps rearm
 * prompt relative to idle without a zero-delay request storm.
 */
export const SIGNAL_FOLLOW_POST_EMIT_MS = 250;
/**
 * Follow drain page size. Uses the server maximum so a burst larger than the
 * historical default of 50 is still walked to completion page by page.
 */
export const SIGNAL_FOLLOW_PAGE_LIMIT = 100;

/**
 * HTTP failure for follow classification tests and helpers. The shared one-shot
 * read path still throws plain Error with the same message so existing contracts
 * stay name-stable; Retry-After is attached via a weak map on those Errors.
 */
export class SignalHttpError extends Error {
  readonly status: number;
  readonly retryAfterMs: number | null;
  readonly envelope: ServerErrorEnvelope;

  constructor(
    status: number,
    retryAfterMs: number | null = null,
    envelope: ServerErrorEnvelope = EMPTY_SERVER_ERROR_ENVELOPE,
  ) {
    super(describeServerError(`signal read failed (HTTP ${status})`, envelope));
    this.name = "SignalHttpError";
    this.status = status;
    this.retryAfterMs = retryAfterMs;
    this.envelope = envelope;
  }
}

/** Transport unreachable for follow classification tests/helpers. */
export class SignalTransportError extends Error {
  constructor(message = "signal read could not reach the cloud service") {
    super(message);
    this.name = "SignalTransportError";
  }
}

/** A credential required by this local process is missing from its own store. */
export class LocalCredentialSecretAbsentError extends Error {
  constructor(message = "agent credential secret is absent") {
    super(message);
    this.name = "LocalCredentialSecretAbsentError";
  }
}

/** The listener's own credential file failed its write/read consistency check. */
export class ListenerCredentialStateMismatchError extends LocalCredentialSecretAbsentError {
  readonly code = "local_credential_state_mismatch";
  constructor() {
    super("listener credential state did not preserve the live credential");
    this.name = "ListenerCredentialStateMismatchError";
  }
}

/** Malformed body for follow classification tests/helpers. */
export class SignalMalformedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SignalMalformedError";
  }
}

export class SignalRecipientError extends Error {
  readonly name = "SignalRecipientError";
  constructor(readonly code: "recipient_unknown" | "recipient_ambiguous" | "recipient_invalid", message: string) {
    super(message);
  }
}

/** Retry-After attached to plain Errors thrown by the shared read path. */
const plainHttpRetryAfterMs = new WeakMap<Error, number | null>();
const plainHttpStatus = new WeakMap<Error, number>();
/** The server's failure envelope, carried alongside the status (D-051). */
const plainHttpEnvelope = new WeakMap<Error, ServerErrorEnvelope>();
/**
 * D-058: transport failures are tagged by identity at construction, never
 * recognised by their wording. The prose match this replaced let any error
 * spelled "signal read could not reach the cloud service" acquire a transport
 * verdict — the same untrusted-text control flow D-053 removed elsewhere,
 * surviving inside the D-057 closed classification.
 */
const plainTransportErrors = new WeakSet<Error>();
const plainTransportFailureCodes = new WeakMap<
  Error,
  "no_response" | "body_timeout"
>();
const plainMalformedErrors = new WeakSet<Error>();

/** Build the shared plain transport Error, tagged so classification is by identity. */
function plainTransportError(
  failureCode: "no_response" | "body_timeout" = "no_response",
): Error {
  const error = new Error("signal read could not reach the cloud service");
  plainTransportErrors.add(error);
  plainTransportFailureCodes.set(error, failureCode);
  return error;
}

function plainMalformedError(message: string): Error {
  const error = new SignalMalformedError(message);
  plainMalformedErrors.add(error);
  return error;
}

function checkedUuid(value: unknown, field: string): string {
  if (typeof value !== "string" || !UUID_RE.test(value)) {
    throw new SignalMalformedError(`signal read returned a malformed ${field}`);
  }
  return value.toLowerCase();
}

function checkedNullableUuid(value: unknown, field: string): string | null {
  return value === null ? null : checkedUuid(value, field);
}

function checkedBoolean(value: unknown, field: string): boolean {
  if (typeof value !== "boolean") {
    throw new SignalMalformedError(`signal read returned a malformed ${field}`);
  }
  return value;
}

function checkedTimestamp(value: unknown, field: string): string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value))) {
    throw new SignalMalformedError(`signal read returned a malformed ${field}`);
  }
  return value;
}

/**
 * A delivery marker that is present but not exactly 1 is a malformed
 * advertisement, never a legacy downgrade. Absent means the capability is
 * simply not offered.
 */
function deliveryCapabilityMarker(
  row: Record<string, unknown>,
  key: string,
): boolean {
  if (row[key] === undefined) return false;
  if (row[key] !== 1) {
    throw new SignalMalformedError("signal read returned a malformed delivery capability marker");
  }
  return true;
}

function signalReadCapabilities(value: unknown): SignalReadCapabilities {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return {
      senderOwnerRelation: false,
      cursorAfter: false,
      deliveryClaim: false,
      deliveryAck: false,
    };
  }
  const row = value as Record<string, unknown>;
  return {
    senderOwnerRelation: row.sender_owner_relation === 1,
    cursorAfter: row.cursor_after === 1,
    deliveryClaim: deliveryCapabilityMarker(row, "delivery_claim"),
    deliveryAck: deliveryCapabilityMarker(row, "delivery_ack"),
  };
}

/**
 * Strict live-unacked count on a capable agent inbox page. A missing, negative,
 * fractional, unsafe, or otherwise malformed count is a protocol error; a
 * delivery marker advertises the field, so its absence cannot be tolerated.
 */
function pendingDeliveryCountOf(
  body: Record<string, unknown>,
  capabilities: SignalReadCapabilities,
): number | null {
  if (!capabilities.deliveryClaim && !capabilities.deliveryAck) return null;
  const value = body.pending_delivery_count;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new SignalMalformedError("signal read returned a malformed pending_delivery_count");
  }
  return value;
}

const SENDER_OWNER_RELATIONS = new Set<SenderOwnerRelation>([
  "same_owner",
  "cross_owner",
  "unknown",
]);

/**
 * Parse one signal row.
 *
 * Forward-compatible: unknown top-level fields are ignored so a newer edge can
 * add columns without killing old clients. Absent optional known fields
 * (to_agent, in_reply_to) normalize to null so an older edge still parses.
 * Absent sender_owner_relation normalizes to "unknown" (fail-closed for wake).
 *
 * Fail-closed: required identity/body/kind/time fields must be well-formed;
 * a present optional UUID/enum that is invalid is refused rather than coerced.
 * Server-controlled string maxima are not structural: a newer server may
 * legitimately raise them, so reads preserve longer body/about values.
 */
/** The two recipient kinds a signal's list may hold, in one place. */
const SIGNAL_RECIPIENT_KINDS = new Set<SignalRecipientRef["kind"]>([
  "user",
  "agent",
]);

/**
 * Parse a signal's recipient list.
 *
 * ABSENT STAYS ABSENT, the rule channel_id already carries here: an edge that
 * predates multi-recipient signals never sends the field, and the human REST
 * read does not name the column. Turning that into `[]` would say "addressed to
 * nobody" about a signal that is addressed to several people, which is the
 * false-statement failure this file already refuses for channel_id.
 *
 * What it refuses, and why each one rather than a looser shape:
 *   not an array          the field is a list or it is malformed
 *   an entry that is not
 *     exactly kind/id/position
 *                         an unknown key means a shape this reader does not
 *                         understand, and guessing at it would be a claim
 *   a kind outside the set, a non-UUID id, a fractional or negative position
 *   a repeated position or a repeated id
 *                         the database makes both unique per signal, so a
 *                         duplicate is a corrupted row and not a new shape
 *
 * It deliberately does NOT require positions to be contiguous or sorted. The
 * database enforces contiguity and the view orders by position; re-deriving
 * either here would refuse a valid row for a rule this reader does not own.
 */
/**
 * Parse a signal's mention list. Absent stays absent: only a read that asked for mentions gets
 * them. Each entry needs a position, a kind and an id; a source this client does not know is kept.
 * Keys beyond those four are ignored, so the server can add one without breaking this reader.
 */
function parseSignalMentions(value: unknown): { mentions?: SignalMentionRef[] } {
  if (value === undefined) return {};
  if (!Array.isArray(value)) throw new SignalMalformedError("signal read returned a malformed mentions list");
  return {
    mentions: value.map((entry) => {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        throw new SignalMalformedError("signal read returned a malformed mention");
      }
      const mention = entry as Record<string, unknown>;
      if (
        !Number.isSafeInteger(mention.position) || (mention.position as number) < 0 ||
        !SIGNAL_RECIPIENT_KINDS.has(mention.kind as SignalMentionRef["kind"]) ||
        typeof mention.source !== "string"
      ) {
        throw new SignalMalformedError("signal read returned a malformed mention");
      }
      return {
        position: mention.position as number,
        kind: mention.kind as SignalMentionRef["kind"],
        id: checkedUuid(mention.id, "mention id"),
        source: mention.source,
      };
    }),
  };
}

/**
 * Parse a row's reactions and, on a reaction note, the reaction it stands for. Absent stays
 * absent: only a read that asked for reactions gets them. Keys beyond the documented ones are
 * ignored, so the server can add one without breaking this reader.
 */
function parseSignalReactions(
  value: unknown,
  note: unknown,
): { reactions?: SignalReactionSummary[]; reaction?: { emoji: string; signal_id: string } } {
  const malformed = (what: string) => new SignalMalformedError(`signal read returned a malformed ${what}`);
  const record = (entry: unknown, what: string): Record<string, unknown> => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) throw malformed(what);
    return entry as Record<string, unknown>;
  };
  const emoji = (entry: unknown, what: string): string => {
    if (typeof entry !== "string" || entry.length < 1 || entry.length > 64) throw malformed(what);
    return entry;
  };
  let reactions: SignalReactionSummary[] | undefined;
  if (value !== undefined) {
    if (!Array.isArray(value)) throw malformed("reactions list");
    reactions = value.map((entry) => {
      const row = record(entry, "reaction");
      if (!Number.isSafeInteger(row.count) || (row.count as number) < 1 || !Array.isArray(row.actors)) {
        throw malformed("reaction");
      }
      return {
        emoji: emoji(row.emoji, "reaction"),
        count: row.count as number,
        actors: row.actors.map((actor) => {
          const who = record(actor, "reaction actor");
          if (!SIGNAL_RECIPIENT_KINDS.has(who.kind as SignalRecipientRef["kind"])) throw malformed("reaction actor");
          return { kind: who.kind as "user" | "agent", id: checkedUuid(who.id, "reaction actor id") };
        }),
      };
    });
  }
  let reaction: { emoji: string; signal_id: string } | undefined;
  if (note !== undefined) {
    const row = record(note, "reaction note");
    reaction = { emoji: emoji(row.emoji, "reaction note"), signal_id: checkedUuid(row.signal_id, "reaction signal_id") };
  }
  return { ...(reactions === undefined ? {} : { reactions }), ...(reaction === undefined ? {} : { reaction }) };
}

function parseSignalSystemAlert(
  value: unknown,
): { system_alert?: { alert_id: string; kind: string; affected_principal_id: string } } {
  if (value === undefined) return {};
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new SignalMalformedError("signal read returned a malformed system_alert marker");
  }
  const row = value as Record<string, unknown>;
  if (typeof row.kind !== "string" || row.kind.trim().length === 0) {
    throw new SignalMalformedError("signal read returned a malformed system_alert kind");
  }
  return {
    system_alert: {
      alert_id: checkedUuid(row.alert_id, "system_alert alert_id"),
      kind: row.kind,
      affected_principal_id: checkedUuid(row.affected_principal_id, "system_alert affected_principal_id"),
    },
  };
}

function parseSignalRecipients(
  value: unknown,
): { recipients?: SignalRecipientRef[] } {
  if (value === undefined) return {};
  if (!Array.isArray(value)) {
    throw new SignalMalformedError("signal read returned a malformed recipients list");
  }
  const recipients: SignalRecipientRef[] = [];
  const seenPositions = new Set<number>();
  const seenIds = new Set<string>();
  for (const entry of value) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new SignalMalformedError("signal read returned a malformed recipients list");
    }
    const row = entry as Record<string, unknown>;
    const keys = Object.keys(row).sort();
    if (
      keys.length !== 3 || keys[0] !== "id" || keys[1] !== "kind" ||
      keys[2] !== "position" ||
      typeof row.kind !== "string" ||
      !SIGNAL_RECIPIENT_KINDS.has(row.kind as SignalRecipientRef["kind"]) ||
      typeof row.position !== "number" ||
      !Number.isSafeInteger(row.position) ||
      row.position < 0
    ) {
      throw new SignalMalformedError("signal read returned a malformed recipients list");
    }
    const id = checkedUuid(row.id, "recipients[].id");
    if (seenPositions.has(row.position) || seenIds.has(id)) {
      throw new SignalMalformedError("signal read returned a repeated recipient");
    }
    seenPositions.add(row.position);
    seenIds.add(id);
    recipients.push({
      kind: row.kind as SignalRecipientRef["kind"],
      id,
      position: row.position,
    });
  }
  return { recipients };
}

/**
 * Whether this signal names this agent principal ANYWHERE in its recipient set.
 *
 * `to_agent` alone answers only for position 0. Every agent in the set is woken
 * (20260905000020_wake_all_recipients), so a reader that asks the scalar
 * question drops rows the service has already handed the model, and one that
 * REFUSES on the scalar question throws on a signal the sender addressed to it.
 *
 * When `recipients` is absent this falls back to the scalar column, which is
 * the honest answer for an edge that never reported a set: the scalar column is
 * everything that reader knows.
 *
 * WHAT IT TRUSTS, because a review arm asked. The answer comes from the server's
 * own row, so a server that put this principal in `recipients` could get a
 * signal surfaced that the scalar check refused. That is not a new trust
 * boundary: the same server writes `to_agent`, which the scalar check trusted
 * for exactly the same question. The service is the authority on who a sender
 * addressed, and no client-side rule can second-guess it without a second
 * source.
 */
/** The message mentions this agent: an @tag, the lead rule, or a thread it is in. */
export function signalMentionsAgent(
  signal: Pick<SignalRecord, "mentions">,
  principalId: string,
): boolean {
  return (signal.mentions ?? []).some((mention) => mention.kind === "agent" && mention.id === principalId);
}

/**
 * The message is for this agent, addressed or mentioned. An inbox read returns exactly these rows,
 * so a row that is neither came from the wrong place.
 */
export function signalReachesAgent(
  signal: Pick<SignalRecord, "to_agent" | "recipients" | "mentions">,
  principalId: string,
): boolean {
  return signalAddressesAgent(signal, principalId) || signalMentionsAgent(signal, principalId);
}

export function signalAddressesAgent(
  signal: Pick<SignalRecord, "to_agent" | "recipients">,
  principalId: string,
): boolean {
  if (signal.to_agent === principalId) return true;
  return (signal.recipients ?? []).some(
    (recipient) =>
      recipient.kind === "agent" && recipient.id === principalId,
  );
}

/**
 * Where an answer to this delivery belongs. A message the whole workspace can read is answered in
 * the open, in its thread (the thread it is in, or one started on it); this returns that thread's
 * root. Anything else is answered privately to its author, and this returns null.
 */
export function publicReplyThreadRoot(
  signal: Pick<SignalRecord, "id" | "audience" | "thread_root_id">,
): string | null {
  return signal.audience === "workspace" ? signal.thread_root_id ?? signal.id : null;
}

export function parseSignalRecord(
  value: unknown,
  options: { attachmentsEnabled?: boolean; quarantineInvalidRelation?: boolean } = {},
): SignalRecord {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new SignalMalformedError("signal read returned a malformed row");
  }
  const row = value as Record<string, unknown>;
  if (
    typeof row.from_kind !== "string" ||
    !["user", "agent"].includes(row.from_kind) ||
    typeof row.kind !== "string" ||
    !SIGNAL_KINDS.has(row.kind as SignalKind) ||
    typeof row.body !== "string" ||
    row.body.length < 1 ||
    !(row.about === null ||
      typeof row.about === "string")
  ) {
    throw new SignalMalformedError("signal read returned malformed signal data");
  }
  let senderOwnerRelation: SenderOwnerRelation = "unknown";
  if (row.sender_owner_relation !== undefined) {
    if (
      typeof row.sender_owner_relation !== "string" ||
      !SENDER_OWNER_RELATIONS.has(
        row.sender_owner_relation as SenderOwnerRelation,
      )
    ) {
      if (!options.quarantineInvalidRelation) {
        throw new SignalMalformedError("signal read returned a malformed sender_owner_relation");
      }
    } else {
      senderOwnerRelation = row.sender_owner_relation as SenderOwnerRelation;
    }
  }
  const chainHop = row.chain_hop === undefined || row.chain_hop === null ? 0 : row.chain_hop;
  if (typeof chainHop !== "number" || !Number.isSafeInteger(chainHop) || chainHop < 0 || chainHop > CHAIN_MAX_HOPS) {
    throw new SignalMalformedError("signal read returned a malformed chain_hop");
  }
  return {
    id: checkedUuid(row.id, "id"),
    workspace_id: checkedUuid(row.workspace_id, "workspace_id"),
    from: checkedUuid(row.from, "from"),
    from_kind: row.from_kind as SignalRecord["from_kind"],
    to: checkedNullableUuid(row.to, "to"),
    // Absent fields are treated as null so an old server response still parses.
    to_agent: row.to_agent === undefined
      ? null
      : checkedNullableUuid(row.to_agent, "to_agent"),
    in_reply_to: row.in_reply_to === undefined
      ? null
      : checkedNullableUuid(row.in_reply_to, "in_reply_to"),
    reply_status: row.reply_status === undefined || row.reply_status === null
      ? null
      : isReplyStatus(row.reply_status)
      ? row.reply_status
      : (() => {
        throw new SignalMalformedError("signal read returned a malformed reply_status");
      })(),
    about: row.about as string | null,
    kind: row.kind as SignalKind,
    body: row.body,
    attachments: parseSignalAttachments(row.attachments, {
      enabled: options.attachmentsEnabled !== false,
    }),
    until: checkedTimestamp(row.until, "until"),
    created_at: checkedTimestamp(row.created_at, "created_at"),
    ...(chainHop === 0 ? {} : { chain_hop: chainHop }),
    sender_owner_relation: senderOwnerRelation,
    /* ABSENT AND NULL ARE DIFFERENT HERE, and the difference is a claim.
     *
     * `null` means the server said this signal is in no channel. Absent means
     * this reader never asked: the human REST path names the chat columns only
     * when a channel filter is set, and an edge that predates channels never
     * returns them. Normalizing absence to null, the way `to_agent` above does,
     * would put `"channel_id": null` in `cswarm feed --json` for a signal that
     * IS filed in a channel — a false statement, not a missing one. So an
     * absent key stays absent, and a present one is checked. */
    ...(row.channel_id === undefined
      ? {}
      : { channel_id: checkedNullableUuid(row.channel_id, "channel_id") }),
    ...(row.channel_visibility === "open" || row.channel_visibility === "private" || row.channel_visibility === null
      ? { channel_visibility: row.channel_visibility }
      : {}),
    ...(row.thread_root_id === undefined
      ? {}
      : {
        thread_root_id: checkedNullableUuid(
          row.thread_root_id,
          "thread_root_id",
        ),
      }),
    // A value this client does not know is dropped, not refused: it then answers privately.
    ...(row.audience === "workspace" || row.audience === "private" ? { audience: row.audience } : {}),
    ...(row.broadcast_to_channel === undefined ? {} : {
      broadcast_to_channel: checkedBoolean(
        row.broadcast_to_channel,
        "broadcast_to_channel",
      ),
    }),
    /* Same absent-is-not-null rule as channel_id above, and for a stronger
     * reason: an empty list is a real answer here (the signal is addressed to
     * nobody), so absence cannot be flattened into it. */
    ...parseSignalRecipients(row.recipients),
    ...parseSignalMentions(row.mentions),
    ...parseSignalReactions(row.reactions, row.reaction),
    ...parseSignalSystemAlert(row.system_alert),
  };
}

function cursorFromUnknown(value: unknown): SignalCursor | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const row = value as Record<string, unknown>;
  try {
    return {
      created_at: checkedTimestamp(row.created_at, "created_at"),
      id: checkedUuid(row.id, "id"),
    };
  } catch {
    return null;
  }
}

function parseSignalRows(
  rows: unknown[],
  options: {
    quarantineInvalidRelation?: boolean;
    tolerateMalformedRows: boolean;
    maxMalformedRows: number;
    onMalformedRow?: (index: number, error: Error) => void;
  },
): { signals: SignalRecord[]; malformedRows: number } {
  const signals: SignalRecord[] = [];
  let malformedRows = 0;
  for (const [index, row] of rows.entries()) {
    try {
      signals.push(parseSignalRecord(row, { quarantineInvalidRelation: options.quarantineInvalidRelation === true }));
    } catch (error) {
      if (!options.tolerateMalformedRows) throw error;
      malformedRows += 1;
      const parsed = error instanceof Error ? error : new Error(String(error));
      options.onMalformedRow?.(index, parsed);
      if (malformedRows > options.maxMalformedRows) {
        throw new SignalMalformedError(
          `signal read returned too many malformed rows (more than ${options.maxMalformedRows})`,
        );
      }
    }
  }
  return { signals, malformedRows };
}

/** @deprecated Use parseSignalRecord — kept as an internal alias. */
const signalRecord = parseSignalRecord;

/** Compare (created_at, id) keyset cursors: <0 before, 0 equal, >0 after. */
export function compareSignalCursor(
  a: SignalCursor,
  b: SignalCursor,
): number {
  const byTime = Date.parse(a.created_at) - Date.parse(b.created_at);
  if (byTime !== 0) return byTime;
  if (a.id < b.id) return -1;
  if (a.id > b.id) return 1;
  return 0;
}

function checkedAfter(value: SignalCursor | undefined): SignalCursor | undefined {
  if (value === undefined) return undefined;
  return {
    created_at: checkedTimestamp(value.created_at, "after.created_at"),
    id: checkedUuid(value.id, "after.id"),
  };
}

/** Strictly after the keyset cursor (used after a gte lower bound). */
function rowsAfterCursor(
  rows: readonly SignalRecord[],
  after: SignalCursor | undefined,
): SignalRecord[] {
  if (after === undefined) return [...rows];
  return rows.filter((row) =>
    compareSignalCursor(
      { created_at: row.created_at, id: row.id },
      after,
    ) > 0
  );
}

function sortSignals(
  rows: readonly SignalRecord[],
  ascending: boolean,
): SignalRecord[] {
  return [...rows].sort((a, b) => {
    const cmp = compareSignalCursor(
      { created_at: a.created_at, id: a.id },
      { created_at: b.created_at, id: b.id },
    );
    return ascending ? cmp : -cmp;
  });
}

/** Parse Retry-After as delta-seconds or HTTP-date into a delay in ms. */
export function parseRetryAfterMs(
  header: string | null,
  nowMs: number = Date.now(),
): number | null {
  if (header === null || header.trim() === "") return null;
  const trimmed = header.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (!Number.isSafeInteger(seconds) || seconds < 0) return null;
    return Math.min(seconds * 1000, SIGNAL_FOLLOW_BACKOFF_MAX_MS);
  }
  const when = Date.parse(trimmed);
  if (!Number.isFinite(when)) return null;
  return Math.max(0, Math.min(when - nowMs, SIGNAL_FOLLOW_BACKOFF_MAX_MS));
}

/**
 * Throw a plain Error so one-shot callers keep the pre-follow failure taxonomy.
 * The body is already parsed by fetchSignalRead; its envelope rides along so
 * classification can honour `retryable` and the operator sees `request_id`.
 */
function throwSignalHttp(
  response: Response,
  body: unknown,
  failure = "signal read failed",
): never {
  const status = response.status;
  const retryAfterMs = parseRetryAfterMs(response.headers.get("retry-after"));
  const envelope = parseServerErrorEnvelope(body);
  const error = new Error(
    describeServerError(`${failure} (HTTP ${status})`, envelope),
  );
  plainHttpStatus.set(error, status);
  plainHttpRetryAfterMs.set(error, retryAfterMs);
  plainHttpEnvelope.set(error, envelope);
  throw error;
}

/**
 * Status + Retry-After for follow classification (typed or tagged plain Errors).
 *
 * D-058: the message-regex fallback that used to sit here is gone. Every HTTP
 * failure this module raises is already tagged by identity in `plainHttpStatus`
 * at construction, so the regex was redundant for real errors and was the one
 * way an unrecognised error type could acquire a status — and with it a restart
 * verdict — purely from how it was worded.
 */
export function followHttpDetails(
  error: unknown,
): { status: number; retryAfterMs: number | null } | null {
  if (error instanceof SignalHttpError) {
    return { status: error.status, retryAfterMs: error.retryAfterMs };
  }
  if (error instanceof Error) {
    const mapped = plainHttpStatus.get(error);
    if (mapped !== undefined) {
      return {
        status: mapped,
        retryAfterMs: plainHttpRetryAfterMs.get(error) ?? null,
      };
    }
  }
  return null;
}

/**
 * The server's failure envelope for an error raised by the read path. Empty
 * when the failure carried no readable body, which leaves status classification
 * unchanged.
 */
export function followErrorEnvelope(error: unknown): ServerErrorEnvelope {
  if (error instanceof SignalHttpError) return error.envelope;
  if (error instanceof Error) {
    return plainHttpEnvelope.get(error) ?? EMPTY_SERVER_ERROR_ENVELOPE;
  }
  return EMPTY_SERVER_ERROR_ENVELOPE;
}

/**
 * D-058: identity only. Was an exact-prose match, so an unrecognised error type
 * spelled the same way acquired a transport verdict and, through the restart
 * classifier, a restart it had not earned.
 */
function isTransportFollowMessage(error: unknown): boolean {
  return error instanceof SignalTransportError ||
    error instanceof SignalHostPortsExhaustedError ||
    (error instanceof Error && plainTransportErrors.has(error));
}

function safeConstructorName(error: unknown): string {
  if (error === null || typeof error !== "object") return typeof error;
  const name = (error as { constructor?: { name?: unknown } }).constructor?.name;
  if (typeof name !== "string" || name.length === 0) return "Unknown";
  return name.replace(/[^A-Za-z0-9_$-]+/g, "_").slice(0, 96) || "Unknown";
}

/** Stable D-053 read-failure classification; no branch reads error message text. */
export function classifySignalReadFailure(
  error: unknown,
): SignalReadFailureClassification {
  if (
    error instanceof SignalHostPortsExhaustedError ||
    (error !== null && typeof error === "object" &&
      (error as { code?: unknown }).code === "EADDRNOTAVAIL")
  ) {
    return {
      code: "host_ports_exhausted",
      httpStatus: null,
      errorConstructor: null,
    };
  }
  const http = followHttpDetails(error);
  if (http !== null) {
    return {
      code: "http_status",
      httpStatus: http.status,
      errorConstructor: null,
    };
  }
  if (error instanceof SignalReadTimeoutError) {
    return {
      code: error.phase === "body" ? "body_timeout" : "no_response",
      httpStatus: null,
      errorConstructor: null,
    };
  }
  if (error instanceof Error && plainTransportErrors.has(error)) {
    return {
      code: plainTransportFailureCodes.get(error) ?? "no_response",
      httpStatus: null,
      errorConstructor: null,
    };
  }
  if (error instanceof SignalTransportError) {
    return { code: "no_response", httpStatus: null, errorConstructor: null };
  }
  if (
    error instanceof SignalMalformedError ||
    error instanceof SignalAttachmentMalformedError ||
    (error instanceof Error && plainMalformedErrors.has(error))
  ) {
    return {
      code: "malformed_response",
      httpStatus: null,
      errorConstructor: null,
    };
  }
  if (error instanceof Error && error.name === "AbortError") {
    return { code: "aborted", httpStatus: null, errorConstructor: null };
  }
  return {
    code: "unclassified",
    httpStatus: null,
    errorConstructor: safeConstructorName(error),
  };
}

/**
 * Whether a failed read could plausibly succeed on a later attempt.
 *
 * Scope: the READ path only. The follow CLI's exit status calls this directly;
 * the supervisor's `isRestartableRuntimeError` delegates only its read-path
 * portion here and decides delivery, command and ACP failures itself. Those two
 * surfaces therefore agree about read failures by construction, which is the
 * property worth having.
 *
 * ENUMERATED, not excluded (D-057): timeout, transport, and HTTP 429/5xx are
 * restartable; everything else returns false and acquires no decision. A server
 * refusal still restarts, because the `retryable: false` veto governs an
 * IMMEDIATE retry of the same request, not whether a later run may work.
 *
 * ~~Superseded (2026-08-05, dead): "The single source for that judgement…so the
 * two surfaces cannot drift" — false since D-057 gave the runtime its own closed
 * classifier; and "Everything else — 5xx, a server refusal, transport,
 * timeouts — may clear on its own", which states the rule by exclusion when it
 * is now an enumeration.~~
 */
export function isRestartableReadError(error: unknown): boolean {
  if (error instanceof SignalReadTimeoutError) return true;
  if (isTransportFollowMessage(error)) return true;
  const http = followHttpDetails(error);
  if (http !== null) {
    // A confirmed credential refusal will not succeed later. A 401/403 that
    // does not carry one of those codes can be a foreign backend or a blip.
    if (isConfirmedCredentialHttpFailure(
      http.status,
      followErrorEnvelope(error).error,
    )) {
      return false;
    }
    // Status plus code. The `retryable: false` veto governs an IMMEDIATE retry
    // of the same request; it does not assert that a later run cannot work.
    return http.status === 429 || http.status >= 500 ||
      http.status === 401 || http.status === 403;
  }
  // D-057: CLOSED. An unrecognised failure acquires no decision. This used to
  // exclude three known types and return true for everything else, so a plain
  // TypeError, a delivery 400 and an ACP version mismatch all bought up to
  // five restarts — verified by execution before the fix.
  return false;
}

/** A malformed body/row: a protocol defect, so repeating the read cannot help. */
export function isMalformedFollowMessage(error: unknown): boolean {
  return error instanceof SignalMalformedError ||
    error instanceof SignalAttachmentMalformedError ||
    (error instanceof Error && plainMalformedErrors.has(error));
}

function checkedLimit(value: number | undefined): number {
  const limit = value ?? 50;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
    throw new Error("--limit must be an integer in 1..100");
  }
  return limit;
}

export const INBOX_SINCE_EXAMPLE = "2026-09-25T12:00:00+00:00";
export const SINCE_OFFSET_GUIDANCE = `For --since, include a time zone when using a timestamp, for example ${INBOX_SINCE_EXAMPLE}.`;

export function checkedSince(value: string | undefined): string | undefined {
  if (value !== undefined && !Number.isFinite(Date.parse(value))) {
    throw new Error("--since must be an ISO-8601 timestamp");
  }
  return value;
}

export interface SignalReadOptions {
  fetcher?: typeof fetch;
  /** Caller-supplied abort; combined with the per-read timeout ceiling. */
  signal?: AbortSignal;
  /**
   * Absolute epoch ms for a wait window. Each read aborts at
   * min(SIGNAL_READ_TIMEOUT_MS, remaining until deadlineMs).
   */
  deadlineMs?: number;
  now?: () => number;
}

function normalizeReadOptions(
  fetcherOrOptions: typeof fetch | SignalReadOptions | undefined,
): Required<Pick<SignalReadOptions, "fetcher" | "now">> & SignalReadOptions {
  if (typeof fetcherOrOptions === "function") {
    return { fetcher: fetcherOrOptions, now: Date.now };
  }
  return {
    fetcher: fetcherOrOptions?.fetcher ?? fetch,
    signal: fetcherOrOptions?.signal,
    deadlineMs: fetcherOrOptions?.deadlineMs,
    now: fetcherOrOptions?.now ?? Date.now,
  };
}

function perReadTimeoutMs(options: SignalReadOptions): number {
  if (options.deadlineMs === undefined) return SIGNAL_READ_TIMEOUT_MS;
  const remaining = options.deadlineMs - (options.now ?? Date.now)();
  if (remaining <= 0) return 0;
  return Math.min(SIGNAL_READ_TIMEOUT_MS, remaining);
}

/**
 * Fetch with an application deadline. Timeout aborts throw
 * SignalReadTimeoutError; transport failures return null; HTTP/body problems
 * return a response the caller validates.
 */
async function fetchSignalRead(
  fetcher: typeof fetch,
  input: Parameters<typeof fetch>[0],
  init: RequestInit,
  timeoutMs: number = SIGNAL_READ_TIMEOUT_MS,
): Promise<{ response: Response; body: unknown } | null> {
  if (timeoutMs <= 0) {
    throw new SignalReadTimeoutError();
  }
  const deadlineController = new AbortController();
  let timedOut = false;
  let responseReceived = false;
  const signal = init.signal
    ? AbortSignal.any([init.signal, deadlineController.signal])
    : deadlineController.signal;
  let onAbort = () => {};
  const aborted = new Promise<"timeout">((resolve) => {
    onAbort = () => resolve("timeout");
    if (signal.aborted) {
      onAbort();
    } else {
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
  const timeout = setTimeout(() => {
    timedOut = true;
    deadlineController.abort();
  }, timeoutMs);
  try {
    if (signal.aborted) {
      throw new SignalReadTimeoutError();
    }
    const read = (async (): Promise<
      { response: Response; body: unknown } | null | "timeout"
    > => {
      let response: Response;
      try {
        response = await fetcher(input, {
          ...init,
          signal,
        });
      } catch (error) {
        if (signal.aborted || timedOut) {
          return "timeout";
        }
        if (error instanceof Error && error.name === "AbortError") throw error;
        if (
          error !== null && typeof error === "object" &&
          (error as { code?: unknown }).code === "EADDRNOTAVAIL"
        ) {
          throw new SignalHostPortsExhaustedError();
        }
        return null;
      }
      responseReceived = true;
      if (signal.aborted || timedOut) return "timeout";
      // D-051: failure bodies are read on the same terms as success bodies.
      // They carry request_id and the server's `retryable` instruction, and
      // returning body:null here is what discarded both.
      try {
        return { response, body: await response.json() };
      } catch (error) {
        if (signal.aborted || timedOut) return "timeout";
        if (error instanceof Error && error.name === "AbortError") throw error;
        return { response, body: null };
      }
    })();
    const raced = await Promise.race([read, aborted]);
    if (raced === "timeout") {
      throw new SignalReadTimeoutError(
        "signal read timed out",
        responseReceived ? "body" : "response",
      );
    }
    return raced;
  } finally {
    clearTimeout(timeout);
    signal.removeEventListener("abort", onAbort);
  }
}

/** Retries for a read whose isolate crashed. Two, so a failing service still fails promptly. */
const READ_RETRY_ATTEMPTS = 2;

/** First backoff. Doubled on the second attempt. Short, because the retry costs a round trip. */
const READ_RETRY_BASE_MS = 250;

/**
 * A 5xx on a read is worth repeating once or twice, because the commonest one is not a refusal.
 *
 * D-076: `postgres@3.4.9` can crash the read isolate outside the handler's promise catch — a
 * `nextWrite` firing after `closed()` has nulled the socket — and the platform then answers 503.
 * Measured: 8 crashes in a day, 8/8 joining a `POST 503 /read`. Upstream PR #1168 fixes it and is
 * still open, so there is no version to upgrade to. A retry reaches a FRESH ISOLATE, which is why
 * it works here and would not for an ordinary server error.
 *
 * Scoped deliberately:
 * - **Reads only.** Every caller of `fetchSignalRead` is a read, so repeating cannot duplicate a
 *   signal. A write must never get this treatment without idempotency keys.
 * - **5xx only.** A 4xx says the request is wrong; repeating it cannot help.
 * - **The server's veto wins.** D-051: `retryable: false` governs exactly this — an immediate
 *   retry of the same request — so it is honoured before the status.
 * - **Timeouts propagate.** They are already bounded by the caller's deadline, and retrying one
 *   would spend that deadline twice.
 * - **A caller's abort wins.** Checked before sleeping, so cancellation stays prompt.
 * - **One-shot reads only.** `agentSignalPage` is shared with `readAgentSignalPage`, which
 *   the follow loop drives, and that loop ALREADY retries with earned backoff (D-051,
 *   D-056). Wrapping it here put a second retry underneath a working one and silently
 *   absorbed the failures the outer loop counts — two D-051 gates caught it. The same
 *   mistake D-063 was filed for. So this applies to `humanSignals` and
 *   `readAgentSignalDirectory`, which have no retry above them and are where the measured
 *   member-read failure lives.
 */
async function fetchSignalReadRetrying(
  fetcher: typeof fetch,
  input: Parameters<typeof fetch>[0],
  init: RequestInit,
  timeoutMs: number = SIGNAL_READ_TIMEOUT_MS,
  sleep: (ms: number) => Promise<void> = (ms) =>
    new Promise((resolve) => setTimeout(resolve, ms)),
  retryTimeoutMs?: () => number | undefined,
): Promise<{ response: Response; body: unknown } | null> {
  let result = await fetchSignalRead(fetcher, input, init, retryTimeoutMs?.() ?? timeoutMs);
  for (let attempt = 1; attempt <= READ_RETRY_ATTEMPTS; attempt += 1) {
    if (result === null || result.response.ok) return result;
    if (result.response.status < 500) return result;
    const envelope = result.body;
    if (
      envelope !== null && typeof envelope === "object" &&
      (envelope as Record<string, unknown>).retryable === false
    ) {
      return result;
    }
    if (init.signal?.aborted) return result;
    const delayMs = READ_RETRY_BASE_MS * attempt;
    const remainingMs = retryTimeoutMs?.();
    if (remainingMs !== undefined && remainingMs <= delayMs) return result;
    await sleep(delayMs);
    if (init.signal?.aborted) return result;
    result = await fetchSignalRead(fetcher, input, init, retryTimeoutMs?.() ?? timeoutMs);
  }
  return result;
}

function mapReadFailure(error: unknown, waitBound: boolean): never {
  if (error instanceof SignalReadTimeoutError) {
    if (waitBound) throw error;
    throw plainTransportError(
      error.phase === "body" ? "body_timeout" : "no_response",
    );
  }
  throw error;
}

async function humanSignals(
  target: CloudTarget,
  credential: Extract<SignalCredential, { kind: "human" }>,
  query: SignalQuery,
  options: ReturnType<typeof normalizeReadOptions>,
): Promise<SignalRecord[]> {
  const url = new URL("/rest/v1/signals", target.url);
  /* The chat columns are asked for ONLY when a channel filter was asked for.
   * They exist on `swarm_read.signals` from migration 20260905000003 onward,
   * and PostgREST answers 400 for a column a view does not have — so naming
   * them unconditionally would break plain `cswarm feed` against a deployment
   * that has not applied the chat migrations, in exchange for a field nobody
   * asked to see. A caller who asks to filter by channel is asking for the
   * feature, and a 400 there is the honest answer. */
  url.searchParams.set(
    "select",
    [
      "id,workspace_id,from,from_kind,to,to_agent,in_reply_to,reply_status,about,kind,body,attachments,until,created_at,chain_hop",
      ...(query.channelId === undefined && query.unfiledOnly !== true
        ? []
        : ["channel_id", "thread_root_id", "broadcast_to_channel"]),
    ].join(","),
  );
  url.searchParams.set("workspace_id", `eq.${query.workspaceId}`);
  if (query.signalId) url.searchParams.set("id", `eq.${query.signalId}`);
  if (query.channelId !== undefined) {
    url.searchParams.set("channel_id", `eq.${query.channelId}`);
  } else if (query.unfiledOnly === true) {
    url.searchParams.set("channel_id", "is.null");
  }
  if (query.inbox) url.searchParams.set("to", `eq.${credential.userId}`);
  if (!query.includeStale) {
    url.searchParams.set("until", "gt.now");
  }
  if (query.about !== undefined) {
    url.searchParams.set("about", `eq.${query.about}`);
  }
  if (query.kind !== undefined) {
    url.searchParams.set("kind", `eq.${query.kind}`);
  }
  if (query.in_reply_to !== undefined) {
    url.searchParams.set("in_reply_to", `eq.${query.in_reply_to}`);
  }
  const ascending = query.ascending === true || query.after !== undefined;
  // Keyset pages use gte on created_at then filter strictly-after client-side so
  // same-timestamp rows with a later id are not lost.
  if (query.after !== undefined) {
    url.searchParams.set("created_at", `gte.${query.after.created_at}`);
  } else if (query.since !== undefined) {
    url.searchParams.set("created_at", `gte.${query.since}`);
  }
  url.searchParams.set(
    "order",
    ascending ? "created_at.asc,id.asc" : "created_at.desc,id.desc",
  );
  url.searchParams.set("limit", String(query.limit));
  const deadlineMs = options.now() + perReadTimeoutMs(options);
  const retryState = { attempted: false };
  const restFetcher: typeof fetch = (input, init) => fetchRestReadRetrying(
    options.fetcher, input, init ?? {}, { deadlineMs, now: options.now, retryState },
  );
  let result: { response: Response; body: unknown } | null;
  try {
    result = await fetchSignalReadRetrying(restFetcher, url, {
      headers: {
        authorization: `Bearer ${credential.accessToken}`,
        apikey: target.anonKey,
        "accept-profile": "swarm_read",
      },
      ...(options.signal ? { signal: options.signal } : {}),
    }, perReadTimeoutMs(options), undefined, () =>
      // Once the JWT wait is spent, transport retries keep that original ceiling.
      retryState.attempted ? Math.max(0, deadlineMs - options.now()) : undefined);
  } catch (error) {
    mapReadFailure(error, options.deadlineMs !== undefined);
  }
  if (result === null) {
    throw plainTransportError();
  }
  const { response, body } = result;
  if (!response.ok) {
    throwSignalHttp(response, body);
  }
  if (!Array.isArray(body)) {
    throw plainMalformedError("signal read returned malformed JSON");
  }
  const parsed = body.map((value) => parseSignalRecord(value));
  return sortSignals(rowsAfterCursor(parsed, query.after), ascending);
}

async function agentSignalPage(
  target: CloudTarget,
  credential: Extract<SignalCredential, { kind: "agent" }>,
  query: SignalQuery,
  options: ReturnType<typeof normalizeReadOptions>,
  allowLegacyCursorFallback = false,
  parseOptions: {
    quarantineInvalidRelation?: boolean;
    tolerateMalformedRows: boolean;
    maxMalformedRows: number;
    onMalformedRow?: (index: number, error: Error) => void;
  } = {
    tolerateMalformedRows: false,
    maxMalformedRows: 0,
  },
): Promise<AgentSignalPage> {
  const cursorRequested = query.ascending === true || query.after !== undefined;
  const perform = async (
    includeCursor: boolean,
    includeOptional: boolean,
  ): Promise<{ response: Response; body: unknown }> => {
    let result: { response: Response; body: unknown } | null;
    try {
      result = await fetchSignalRead(options.fetcher, readEndpoint(target), {
        method: "POST",
        headers: {
          authorization: `Bearer ${credential.token}`,
          apikey: target.anonKey,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          resource: "signals",
          workspace_id: query.workspaceId,
          inbox: query.inbox,
          ...(query.signalId ? { signal_id: query.signalId } : {}),
          about: query.about ?? null,
          kind: query.kind ?? null,
          in_reply_to: query.in_reply_to ?? null,
          /* Its OWN key, present only when asked for. The read edge groups it
           * with `chatReadKeys` and refuses a key it did not expect, and every
           * agent body already carries `in_reply_to`, so folding `channel` in
           * beside it would 400 every agent read that omits a channel. */
          ...(query.channel === undefined ? {} : { channel: query.channel }),
          since: query.since ?? null,
          ...(includeCursor
            ? {
              after_created_at: query.after?.created_at ?? null,
              after_id: query.after?.id ?? null,
            }
            : {}),
          ...(includeOptional && query.alertAfter !== undefined
            ? {
              alert_after_created_at: query.alertAfter.created_at,
              alert_after_id: query.alertAfter.id,
            }
            : {}),
          limit: query.limit,
          include_stale: query.includeStale ?? false,
          /* Each row's mentions, as stored. Without it the edge names this agent in to_agent on an
           * inbox row that only mentions it, for clients that admit only addressed rows. Reactions
           * also mark a reaction note (`reaction`), which this client never acknowledges. */
          ...(includeOptional ? { include_mentions: true, include_reactions: true } : {}),
        }),
        ...(options.signal ? { signal: options.signal } : {}),
      }, perReadTimeoutMs(options));
    } catch (error) {
      mapReadFailure(error, options.deadlineMs !== undefined);
    }
    if (result === null) {
      throw plainTransportError();
    }
    return result;
  };

  let result = await perform(cursorRequested, true);
  /* An edge from before include_mentions or include_reactions refuses a key it does not know. Ask
   * once more without both: that edge returns no mention rows and no reaction notes, so nothing is
   * missed that it could have returned. */
  if (result.response.status === 400) result = await perform(cursorRequested, false);
  let legacyCursorFallback = false;
  if (
    result.response.status === 400 &&
    cursorRequested &&
    allowLegacyCursorFallback
  ) {
    const original = result;
    result = await perform(false, false);
    if (!result.response.ok) throwSignalHttp(result.response, result.body);
    const fallbackBody = result.body;
    const fallbackCapabilities = fallbackBody &&
        typeof fallbackBody === "object" &&
        !Array.isArray(fallbackBody)
      ? signalReadCapabilities(
        (fallbackBody as Record<string, unknown>).capabilities,
      )
      : {
        senderOwnerRelation: false,
        cursorAfter: false,
        deliveryClaim: false,
        deliveryAck: false,
      };
    // A capable edge rejecting the capability request is a real protocol bug,
    // not an excuse to silently fall back to a lossy newest-N window.
    if (fallbackCapabilities.cursorAfter) {
      throwSignalHttp(original.response, original.body);
    }
    legacyCursorFallback = true;
  }
  const { response, body } = result;
  if (!response.ok) throwSignalHttp(response, body);
  if (
    !body ||
    typeof body !== "object" ||
    Array.isArray(body) ||
    !Array.isArray((body as Record<string, unknown>).signals)
  ) {
    throw plainMalformedError("signal read returned malformed JSON");
  }
  const capabilities = signalReadCapabilities(
    (body as Record<string, unknown>).capabilities,
  );
  const pendingDeliveryCount = pendingDeliveryCountOf(
    body as Record<string, unknown>,
    capabilities,
  );
  const rawRows = (body as Record<string, unknown>).signals as unknown[];
  const parsedRows = parseSignalRows(rawRows, parseOptions);
  const ascending = query.ascending === true || query.after !== undefined;
  let wake: WakeHint | undefined;
  try {
    wake = parseOptionalWakeHint((body as Record<string, unknown>).wake);
  } catch {
    throw plainMalformedError("signal read returned a malformed wake hint");
  }
  const rawOpenAlerts = (body as Record<string, unknown>).open_system_alerts;
  const openSystemAlerts = Array.isArray(rawOpenAlerts)
    ? parseSignalRows(rawOpenAlerts, parseOptions).signals
    : undefined;
  if (parseOptions.quarantineInvalidRelation && !capabilities.senderOwnerRelation) {
    for (const signal of [...parsedRows.signals, ...(openSystemAlerts ?? [])]) signal.sender_owner_relation = "unknown";
  }
  const openSystemAlertsHasMore =
    (body as Record<string, unknown>).open_system_alerts_has_more === true;
  return {
    signals: sortSignals(
      rowsAfterCursor(parsedRows.signals, query.after),
      ascending,
    ),
    capabilities,
    legacyCursorFallback,
    rawCount: rawRows.length,
    nextCursor: rawRows.length === 0
      ? null
      : cursorFromUnknown(rawRows[rawRows.length - 1]),
    malformedRows: parsedRows.malformedRows,
    pendingDeliveryCount,
    ...(wake === undefined ? {} : { wake }),
    ...(openSystemAlerts === undefined ? {} : { openSystemAlerts }),
    ...(openSystemAlertsHasMore ? { openSystemAlertsHasMore: true } : {}),
  };
}

export interface SignalMember {
  user_id: string;
  display_name: string;
}

export interface SignalAgent {
  /** Absent on older read edges; null means the stored model was cleared. */
  model?: string | null;
  transport?: 'local' | 'hosted_mcp';
  turn_only?: boolean;
  /** Own visible session only; null when the session view exposes no row. */
  generation?: number | null;
  principal_id: string;
  name: string;
  owner_user_id?: string;
  /** Coarse wake/presence timestamps projected from swarm_read.agent_presence when present. */
  presence?: AgentPresenceRow;
}

/** The principal proven by the bearer credential, not by client-held metadata. */
export interface SignalAgentIdentity {
  /** Validated bearer run; absent on older compatible read edges. */
  run_id?: string;
  credential_valid: true;
  owner_user_id: string;
  principal_id: string;
  workspace_id: string;
  /**
   * The workspace's human display name, so an agent names a workspace the way a person does.
   * Optional because an older deployment's read edge does not send it, and null when the row
   * carries no name; callers must render the id alone rather than inventing one.
   */
  workspace_name?: string | null;
  /** The workspace's configured Lead agent, if any. */
  lead_agent_principal_id?: string | null;
  /** True when the authenticated agent is the workspace's Lead agent. */
  is_workspace_lead?: boolean;
  /** Explicit server-side managed timestamp (null when unmanaged; omitted on older read edges). */
  managed_at?: string | null;
}

export interface SignalDirectory {
  members: readonly SignalMember[];
  agents: readonly SignalAgent[];
  identity?: SignalAgentIdentity;
  sessionStatus?: ServerSessionStatus;
}

export type ResolvedSignalRecipient =
  | { kind: "user"; id: string }
  | { kind: "agent"; id: string };

function parseAgentMemberRow(value: unknown): SignalAgent {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new SignalMalformedError("member read returned a malformed agent row");
  }
  const row = value as Record<string, unknown>;
  if (typeof row.name !== "string") {
    throw new SignalMalformedError("member read returned a malformed agent name");
  }
  if (row.model !== undefined && row.model !== null && typeof row.model !== "string") {
    throw new SignalMalformedError("member read returned a malformed agent model");
  }
  if (row.transport !== undefined && row.transport !== "local" && row.transport !== "hosted_mcp") {
    throw new SignalMalformedError("member read returned a malformed agent transport");
  }
  if (row.turn_only !== undefined && typeof row.turn_only !== "boolean") {
    throw new SignalMalformedError("member read returned a malformed agent turn_only flag");
  }
  if (row.generation !== undefined && row.generation !== null &&
    (typeof row.generation !== "number" || !Number.isSafeInteger(row.generation) || row.generation < 1)) {
    throw new SignalMalformedError("member read returned a malformed agent generation");
  }
  const hasPresenceProjection =
    "last_command_at" in row &&
    "client_build" in row &&
    "watcher_at" in row &&
    "channel_at" in row &&
    "listener_at" in row &&
    "turn_at" in row &&
    "last_ack_via" in row &&
    "last_ack_at" in row &&
    "current_client_build" in row;
  let presence: AgentPresenceRow | undefined;
  if (hasPresenceProjection) {
    const ackVia = row.last_ack_via;
    if (ackVia !== null && ackVia !== "leased" && ackVia !== "unclaimed") {
      throw new SignalMalformedError("member read returned a malformed agent last_ack_via");
    }
    const nullablePresenceTimestamp = (candidate: unknown, field: string): string | null => {
      if (candidate === null) return null;
      if (typeof candidate !== "string" || !Number.isFinite(Date.parse(candidate))) {
        throw new SignalMalformedError(`member read returned a malformed agent ${field}`);
      }
      return candidate;
    };
    const nullablePresenceString = (candidate: unknown, field: string): string | null => {
      if (candidate === null) return null;
      if (typeof candidate !== "string") {
        throw new SignalMalformedError(`member read returned a malformed agent ${field}`);
      }
      return candidate;
    };
    presence = {
      last_command_at: nullablePresenceTimestamp(row.last_command_at, "last_command_at"),
      client_build: nullablePresenceString(row.client_build, "client_build"),
      watcher_at: nullablePresenceTimestamp(row.watcher_at, "watcher_at"),
      channel_at: nullablePresenceTimestamp(row.channel_at, "channel_at"),
      listener_at: nullablePresenceTimestamp(row.listener_at, "listener_at"),
      turn_at: nullablePresenceTimestamp(row.turn_at, "turn_at"),
      last_ack_via: ackVia,
      last_ack_at: nullablePresenceTimestamp(row.last_ack_at, "last_ack_at"),
      current_client_build: nullablePresenceString(
        row.current_client_build,
        "current_client_build",
      ),
    };
  }
  return {
    ...(row.model === undefined ? {} : { model: row.model as string | null }),
    ...(row.transport === undefined
      ? {}
      : { transport: row.transport as 'local' | 'hosted_mcp' }),
    ...(row.turn_only === undefined ? {} : { turn_only: row.turn_only as boolean }),
    ...(row.generation === undefined ? {} : { generation: row.generation as number | null }),
    principal_id: checkedUuid(row.principal_id, "agent principal_id"),
    name: row.name,
    ...(row.owner_user_id === undefined
      ? {}
      : { owner_user_id: checkedUuid(row.owner_user_id, "agent owner_user_id") }),
    ...(presence === undefined ? {} : { presence }),
  };
}

function parseMemberRow(value: unknown): SignalMember {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new SignalMalformedError("member read returned a malformed row");
  }
  const row = value as Record<string, unknown>;
  if (typeof row.display_name !== "string") {
    throw new SignalMalformedError("member read returned a malformed display name");
  }
  return {
    user_id: checkedUuid(row.user_id, "member user_id"),
    display_name: row.display_name,
  };
}

function parseAgentIdentity(value: unknown): SignalAgentIdentity {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new SignalMalformedError("member read returned a malformed credential identity");
  }
  const row = value as Record<string, unknown>;
  if (row.credential_valid !== true) {
    throw new SignalMalformedError("member read returned a malformed credential validity");
  }
  /* Absent on an older deployment, null when the row carries no name. Neither is an error:
   * the caller renders the id alone rather than inventing a name. A present value is bounded
   * and sanitised at the point of display, like every other server-supplied label. */
  const name = row.workspace_name;
  if (name !== undefined && name !== null && typeof name !== "string") {
    throw new SignalMalformedError("member read returned a malformed workspace name");
  }
  const leadId =
    row.lead_agent_principal_id === undefined
      ? undefined
      : row.lead_agent_principal_id === null
        ? null
        : checkedUuid(row.lead_agent_principal_id, "identity lead_agent_principal_id");
  if (row.is_workspace_lead !== undefined && typeof row.is_workspace_lead !== "boolean") {
    throw new SignalMalformedError("member read returned a malformed is_workspace_lead flag");
  }
  const managedAt = row.managed_at;
  if (
    managedAt !== undefined &&
    managedAt !== null &&
    (typeof managedAt !== "string" || managedAt.length === 0)
  ) {
    throw new SignalMalformedError("member read returned a malformed managed_at timestamp");
  }
  return {
    credential_valid: true,
    ...(row.run_id === undefined ? {} : { run_id: checkedUuid(row.run_id, "identity run_id") }),
    owner_user_id: checkedUuid(row.owner_user_id, "identity owner_user_id"),
    principal_id: checkedUuid(row.principal_id, "identity principal_id"),
    workspace_id: checkedUuid(row.workspace_id, "identity workspace_id"),
    workspace_name: typeof name === "string" ? name : null,
    ...(leadId === undefined ? {} : { lead_agent_principal_id: leadId }),
    ...(row.is_workspace_lead === undefined ? {} : { is_workspace_lead: row.is_workspace_lead }),
    ...(managedAt === undefined ? {} : { managed_at: managedAt }),
  };
}

export const ROSTER_STATUSES = ["active", "idle", "inactive", "not_picking_up", "off"] as const;
export type RosterStatus = typeof ROSTER_STATUSES[number];
export interface RosterEntry {
  principal_id: string;
  name: string;
  transport: string;
  turn_only: boolean;
  owner: { user_id: string; display_name: string | null };
  status: RosterStatus;
  connection: string;
  last_activity_at: string | null;
  /** text is set only for a workspace-wide or open-channel working-on; it is agent-written, untrusted data. */
  open_work: { since: string; text: string | null } | null;
  /** Unacked visible directed messages waiting for this agent: count and oldest time, never their content. */
  messages_waiting?: { count: number; since: string | null };
  /** Coarse wake route timestamps from agent_presence (null when absent). */
  wake?: SeatWakeInput | null;
  /** Open asks from this agent to people: a count and the oldest time, never their content. */
  waiting_on_people: { count: number; since: string | null };
  platform: string | null;
  job: string | null;
  reports_to: string | null;
  parent: string | null;
  source: string;
}
export interface AgentRoster {
  workspace_id: string;
  generated_at: string | null;
  lead_agent_principal_id: string | null;
  truncated: boolean;
  agents: RosterEntry[];
}

function nullableText(value: unknown, field: string): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== "string") throw new SignalMalformedError(`roster read returned malformed ${field}`);
  return value;
}

function parseRosterEntry(value: unknown): RosterEntry {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new SignalMalformedError("roster read returned a malformed agent");
  const row = value as Record<string, unknown>;
  const owner = row.owner as Record<string, unknown> | null;
  const waiting = row.waiting_on_people as Record<string, unknown> | null;
  const work = row.open_work as Record<string, unknown> | null;
  if (typeof row.name !== "string" || typeof row.transport !== "string" || typeof row.turn_only !== "boolean" ||
    !owner || typeof owner !== "object" || !waiting || typeof waiting !== "object" ||
    !(ROSTER_STATUSES as readonly unknown[]).includes(row.status) || typeof row.connection !== "string" ||
    !Number.isSafeInteger(waiting.count) || (waiting.count as number) < 0 || typeof row.source !== "string" ||
    (work !== null && (typeof work !== "object" || typeof work.since !== "string"))) {
    throw new SignalMalformedError("roster read returned a malformed agent");
  }
  const messagesWaiting = row.messages_waiting as Record<string, unknown> | null | undefined;
  let parsedMessagesWaiting: { count: number; since: string | null } | undefined;
  if (messagesWaiting !== undefined && messagesWaiting !== null) {
    if (typeof messagesWaiting !== "object" || Array.isArray(messagesWaiting)
      || !Number.isSafeInteger(messagesWaiting.count) || (messagesWaiting.count as number) < 0) {
      throw new SignalMalformedError("roster read returned malformed messages_waiting");
    }
    parsedMessagesWaiting = {
      count: messagesWaiting.count as number,
      since: nullableText(messagesWaiting.since, "messages_waiting since"),
    };
  }
  const wake = row.wake as Record<string, unknown> | null | undefined;
  let parsedWake: SeatWakeInput | null | undefined;
  if (wake === null) {
    parsedWake = null;
  } else if (wake !== undefined) {
    if (typeof wake !== "object" || Array.isArray(wake)) {
      throw new SignalMalformedError("roster read returned malformed wake");
    }
    parsedWake = {
      watcher_at: nullableText(wake.watcher_at, "wake watcher_at"),
      channel_at: nullableText(wake.channel_at, "wake channel_at"),
      listener_at: nullableText(wake.listener_at, "wake listener_at"),
      turn_at: nullableText(wake.turn_at, "wake turn_at"),
    };
  }
  return {
    principal_id: checkedUuid(row.principal_id, "roster principal_id"),
    name: row.name,
    transport: row.transport,
    turn_only: row.turn_only,
    owner: { user_id: checkedUuid(owner.user_id, "roster owner user_id"), display_name: nullableText(owner.display_name, "owner name") },
    status: row.status as RosterStatus,
    connection: row.connection,
    last_activity_at: nullableText(row.last_activity_at, "last_activity_at"),
    open_work: work === null ? null : { since: work.since as string, text: nullableText(work.text, "open_work text") },
    ...(parsedMessagesWaiting !== undefined ? { messages_waiting: parsedMessagesWaiting } : {}),
    ...(parsedWake !== undefined ? { wake: parsedWake } : {}),
    waiting_on_people: { count: waiting.count as number, since: nullableText(waiting.since, "waiting since") },
    platform: nullableText(row.platform, "platform"),
    job: nullableText(row.job, "job"),
    reports_to: nullableText(row.reports_to, "reports_to"),
    parent: nullableText(row.parent, "parent"),
    source: row.source,
  };
}

/** Roster R1a: every agent in the bound workspace, derived from activity. */
export async function readAgentRoster(
  target: CloudTarget,
  token: string,
  workspaceId: string,
  fetcherOrOptions: typeof fetch | SignalReadOptions = fetch,
): Promise<AgentRoster> {
  const options = normalizeReadOptions(fetcherOrOptions);
  let result: { response: Response; body: unknown } | null;
  try {
    result = await fetchSignalReadRetrying(options.fetcher, readEndpoint(target), {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, apikey: target.anonKey, "content-type": "application/json" },
      body: JSON.stringify({ resource: "roster", workspace_id: workspaceId }),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    }, perReadTimeoutMs(options));
  } catch (error) {
    if (error instanceof SignalReadTimeoutError) {
      if (options.deadlineMs !== undefined) throw error;
      throw new SignalTransportError("roster read could not reach the cloud service");
    }
    throw error;
  }
  if (result === null) throw new SignalTransportError("roster read could not reach the cloud service");
  const { response, body } = result;
  if (!response.ok) throwSignalHttp(response, body, "roster read failed");
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new SignalMalformedError("roster read returned malformed JSON");
  const payload = body as Record<string, unknown>;
  if (!Array.isArray(payload.agents) || typeof payload.truncated !== "boolean") {
    throw new SignalMalformedError("roster read returned malformed JSON");
  }
  return {
    workspace_id: checkedUuid(payload.workspace_id, "roster workspace_id"),
    generated_at: nullableText(payload.generated_at, "generated_at"),
    lead_agent_principal_id: payload.lead_agent_principal_id == null ? null : checkedUuid(payload.lead_agent_principal_id, "roster lead"),
    truncated: payload.truncated,
    agents: payload.agents.map(parseRosterEntry),
  };
}

export interface MyOpenAsk {
  signal_id: string;
  created_at: string;
  until: string;
  addressees: string[];
  where: string;
  body_preview: string;
}

export interface MyOpenAsksPage {
  workspace_id: string;
  generated_at: string;
  total: number;
  truncated: boolean;
  asks: MyOpenAsk[];
}

function parseMyOpenAsk(value: unknown): MyOpenAsk {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new SignalMalformedError("my_open_asks returned a malformed ask row");
  }
  const row = value as Record<string, unknown>;
  if (
    !Array.isArray(row.addressees) ||
    !row.addressees.every((name) => typeof name === "string") ||
    typeof row.where !== "string" ||
    typeof row.body_preview !== "string"
  ) {
    throw new SignalMalformedError("my_open_asks returned a malformed ask row");
  }
  return {
    signal_id: checkedUuid(row.signal_id, "my_open_asks signal_id"),
    created_at: checkedTimestamp(row.created_at, "my_open_asks created_at"),
    until: checkedTimestamp(row.until, "my_open_asks until"),
    addressees: row.addressees as string[],
    where: row.where,
    body_preview: row.body_preview,
  };
}

/** List only the authenticated caller's own open asks in a workspace (agent or human bearer). */
export async function readMyOpenAsks(
  target: CloudTarget,
  token: string,
  workspaceId: string,
  params: { limit?: number; afterCreatedAt?: string; afterId?: string } = {},
  fetcherOrOptions: typeof fetch | SignalReadOptions = fetch,
): Promise<MyOpenAsksPage> {
  const options = normalizeReadOptions(fetcherOrOptions);
  const requestBody: Record<string, unknown> = {
    resource: "my_open_asks",
    workspace_id: workspaceId,
    ...(params.limit === undefined ? {} : { limit: params.limit }),
    ...(params.afterCreatedAt !== undefined && params.afterId !== undefined
      ? { after_created_at: params.afterCreatedAt, after_id: params.afterId }
      : {}),
  };
  let result: { response: Response; body: unknown } | null;
  try {
    result = await fetchSignalReadRetrying(options.fetcher, readEndpoint(target), {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        apikey: target.anonKey,
        "content-type": "application/json",
      },
      body: JSON.stringify(requestBody),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    }, perReadTimeoutMs(options));
  } catch (error) {
    if (error instanceof SignalReadTimeoutError) {
      if (options.deadlineMs !== undefined) throw error;
      throw new SignalTransportError("open asks read could not reach the cloud service");
    }
    throw error;
  }
  if (result === null) throw new SignalTransportError("open asks read could not reach the cloud service");
  const { response, body } = result;
  if (!response.ok) throwSignalHttp(response, body, "open asks read failed");
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new SignalMalformedError("open asks read returned malformed JSON");
  }
  const payload = body as Record<string, unknown>;
  if (
    !Array.isArray(payload.asks) ||
    typeof payload.total !== "number" ||
    !Number.isSafeInteger(payload.total) ||
    payload.total < 0 ||
    typeof payload.truncated !== "boolean"
  ) {
    throw new SignalMalformedError("open asks read returned malformed JSON");
  }
  return {
    workspace_id: checkedUuid(payload.workspace_id, "my_open_asks workspace_id"),
    generated_at: checkedTimestamp(payload.generated_at, "my_open_asks generated_at"),
    total: payload.total,
    truncated: payload.truncated,
    asks: payload.asks.map(parseMyOpenAsk),
  };
}

export async function readAgentSignalDirectory(
  target: CloudTarget,
  token: string,
  workspaceId: string,
  fetcherOrOptions: typeof fetch | SignalReadOptions = fetch,
): Promise<SignalDirectory> {
  const options = normalizeReadOptions(fetcherOrOptions);
  let result: { response: Response; body: unknown } | null;
  try {
    result = await fetchSignalReadRetrying(options.fetcher, readEndpoint(target), {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        apikey: target.anonKey,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        resource: "members",
        workspace_id: workspaceId,
      }),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    }, perReadTimeoutMs(options));
  } catch (error) {
    if (error instanceof SignalReadTimeoutError) {
      if (options.deadlineMs !== undefined) throw error;
      throw new SignalTransportError("member read could not reach the cloud service");
    }
    throw error;
  }
  if (result === null) {
    throw new SignalTransportError("member read could not reach the cloud service");
  }
  const { response, body } = result;
  if (!response.ok) {
    throwSignalHttp(response, body, "member read failed");
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new SignalMalformedError("member read returned malformed JSON");
  }
  const payload = body as Record<string, unknown>;
  if (!Array.isArray(payload.members)) {
    throw new SignalMalformedError("member read returned malformed JSON");
  }
  const agentsRaw = payload.agents;
  const agents = agentsRaw === undefined
    ? []
    : Array.isArray(agentsRaw)
    ? agentsRaw.map(parseAgentMemberRow)
    : (() => {
      throw new SignalMalformedError("member read returned malformed agents");
    })();
  return {
    members: payload.members.map(parseMemberRow),
    agents,
    ...(payload.identity === undefined
      ? {}
      : (() => {
        const identity = parseAgentIdentity(payload.identity);
        return { identity, sessionStatus: parseServerSessionStatus(body, identity.principal_id) };
      })()),
  };
}

/** @deprecated Prefer readAgentSignalDirectory; kept for call sites that only need humans. */
export async function readAgentSignalMembers(
  target: CloudTarget,
  token: string,
  workspaceId: string,
  fetcher: typeof fetch = fetch,
): Promise<SignalMember[]> {
  const directory = await readAgentSignalDirectory(
    target,
    token,
    workspaceId,
    fetcher,
  );
  return [...directory.members];
}

/**
 * The message a reply answers, read only to decide where the reply goes
 * (src/protocol/reply-placement.ts). One row by id from what this caller can already read: an
 * agent through the read edge's feed with `signal_id`, a person through swarm_read.signals.
 *
 * null when the caller can't read it, when the read is refused, or when the deployment can't look a
 * message up by id (an edge from before `signal_id` refuses the key with a 400). Each way the reply
 * falls back to the flags, so a message the caller can't see is refused exactly as before.
 */
export interface SignalReplyTarget extends ReplyTarget {
  channel_id: string | null;
}

export async function readReplyTarget(
  target: CloudTarget,
  credential: SignalCredential,
  workspaceId: string,
  signalId: string,
  fetcherOrOptions: typeof fetch | SignalReadOptions = fetch,
): Promise<SignalReplyTarget | null> {
  if (!UUID_RE.test(workspaceId) || !UUID_RE.test(signalId)) throw new Error("reply target must be a signal UUID");
  const options = normalizeReadOptions(fetcherOrOptions);
  const id = signalId.toLowerCase();
  let result: { response: Response; body: unknown } | null;
  try {
    if (credential.kind === "agent") {
      result = await fetchSignalReadRetrying(options.fetcher, readEndpoint(target), {
        method: "POST",
        headers: { authorization: `Bearer ${credential.token}`, apikey: target.anonKey, "content-type": "application/json" },
        body: JSON.stringify({
          resource: "signals", workspace_id: workspaceId.toLowerCase(), inbox: false, about: null, kind: null,
          in_reply_to: null, since: null, limit: 1, include_stale: true, signal_id: id,
        }),
        ...(options.signal === undefined ? {} : { signal: options.signal }),
      }, perReadTimeoutMs(options));
    } else {
      const url = new URL("/rest/v1/signals", target.url);
      url.searchParams.set("select", "id,from,from_kind,to,to_agent,in_reply_to,thread_root_id,channel_id");
      url.searchParams.set("workspace_id", `eq.${workspaceId.toLowerCase()}`);
      url.searchParams.set("id", `eq.${id}`);
      url.searchParams.set("limit", "1");
      result = await fetchSignalReadRetrying(options.fetcher, url, {
        headers: { authorization: `Bearer ${credential.accessToken}`, apikey: target.anonKey, "accept-profile": "swarm_read" },
        ...(options.signal === undefined ? {} : { signal: options.signal }),
      }, perReadTimeoutMs(options));
    }
  } catch (error) {
    mapReadFailure(error, options.deadlineMs !== undefined);
  }
  if (result === null) throw plainTransportError();
  const { response, body } = result;
  /* These leave the flags in charge: an edge from before `signal_id` answers 400, and a refused or
   * missing read is refused again, with the reply's own sentence, when the reply is sent. Anything
   * else (a rate limit, a timeout) is an error: guessing would send a thread reply privately. */
  if ([400, 401, 403, 404].includes(response.status)) return null;
  if (!response.ok) throwSignalHttp(response, body);
  const rows = credential.kind === "agent"
    ? (body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>).signals : undefined)
    : body;
  if (!Array.isArray(rows)) throw plainMalformedError("signal read returned malformed JSON");
  const row = rows.find((value) =>
    value !== null && typeof value === "object" && (value as Record<string, unknown>).id === id
  ) as Record<string, unknown> | undefined;
  if (row === undefined) return null;
  const text = (value: unknown): string | null => typeof value === "string" ? value : null;
  return {
    id,
    to: text(row.to),
    to_agent: text(row.to_agent),
    in_reply_to: text(row.in_reply_to),
    thread_root_id: text(row.thread_root_id),
    channel_id: text(row.channel_id),
    recipients: Array.isArray(row.recipients) ? row.recipients : null,
    audience: text(row.audience),
    from: text(row.from),
    from_kind: text(row.from_kind),
  };
}

/** The directory as the shared mention resolver reads it (src/protocol/mention-address.ts). */
export function mentionRosterFromDirectory(directory: SignalDirectory): MentionRosterEntry[] {
  return [
    ...directory.members.map((member) => ({ kind: "user" as const, id: member.user_id, name: member.display_name })),
    ...directory.agents.map((agent) => ({ kind: "agent" as const, id: agent.principal_id, name: agent.name })),
  ];
}

export function resolveSignalRecipient(
  selector: string,
  directory: SignalDirectory | readonly SignalMember[],
): ResolvedSignalRecipient {
  const resolved: SignalDirectory = Array.isArray(directory)
    ? { members: directory, agents: [] }
    : directory as SignalDirectory;

  if (UUID_RE.test(selector)) {
    const normalized = selector.toLowerCase();
    const member = resolved.members.find((row) => row.user_id === normalized);
    const agent = resolved.agents.find((row) =>
      row.principal_id === normalized
    );
    if (member && !agent) return { kind: "user", id: member.user_id };
    if (agent && !member) return { kind: "agent", id: agent.principal_id };
    if (member && agent) {
      throw new SignalRecipientError("recipient_ambiguous", "signal recipient id matches both a member and an agent; use a unique id");
    }
    throw new SignalRecipientError("recipient_unknown", "signal recipient is not a live member or agent of this workspace");
  }

  const memberMatches = resolved.members.filter(
    (member) => member.display_name === selector,
  );
  const agentMatches = resolved.agents.filter(
    (agent) => agent.name === selector,
  );
  const total = memberMatches.length + agentMatches.length;
  if (total === 1) {
    if (memberMatches.length === 1) {
      return { kind: "user", id: memberMatches[0]!.user_id };
    }
    return { kind: "agent", id: agentMatches[0]!.principal_id };
  }
  if (total > 1) {
    const choices = [
      ...memberMatches.map((member) => `user ${member.user_id}`),
      ...agentMatches.map((agent) => `agent ${agent.principal_id}`),
    ];
    throw new SignalRecipientError("recipient_ambiguous", `signal recipient name is ambiguous; use one of these ids: ${choices.join(", ")}`);
  }
  throw new SignalRecipientError("recipient_unknown", "signal recipient is not a live member or agent of this workspace");
}

export function parseWaitSeconds(value: string): number {
  if (!/^[1-9]\d*$/.test(value)) {
    throw new Error("--wait must be an integer number of seconds in 1..300");
  }
  const seconds = Number(value);
  if (
    !Number.isSafeInteger(seconds) ||
    seconds < SIGNAL_WAIT_MIN_SECONDS ||
    seconds > SIGNAL_WAIT_MAX_SECONDS
  ) {
    throw new Error("--wait must be an integer number of seconds in 1..300");
  }
  return seconds;
}

export function waitDeadlineMs(
  waitSeconds: number,
  nowMs: number = Date.now(),
): number {
  return nowMs + waitSeconds * 1000;
}

export function nextWaitSleepMs(
  nowMs: number,
  deadlineMs: number,
  pollMs: number = SIGNAL_WAIT_POLL_MS,
): number {
  return Math.max(0, Math.min(pollMs, deadlineMs - nowMs));
}

export interface SignalWaitResult {
  signals: SignalRecord[];
  timedOut: boolean;
}

export async function pollForSignals(options: {
  read: () => Promise<SignalRecord[]>;
  deadlineMs: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  pollMs?: number;
}): Promise<SignalWaitResult> {
  const now = options.now ?? Date.now;
  const sleep = options.sleep ??
    ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
  const pollMs = options.pollMs ?? SIGNAL_WAIT_POLL_MS;

  const probe = async (): Promise<SignalWaitResult | "empty"> => {
    try {
      const signals = await options.read();
      if (signals.length > 0) return { signals, timedOut: false };
      return "empty";
    } catch (error) {
      if (error instanceof SignalReadTimeoutError) {
        return { signals: [], timedOut: true };
      }
      throw error;
    }
  };

  const first = await probe();
  if (first !== "empty") return first;

  while (now() < options.deadlineMs) {
    const sleepMs = nextWaitSleepMs(now(), options.deadlineMs, pollMs);
    if (sleepMs > 0) await sleep(sleepMs);
    const next = await probe();
    if (next !== "empty") return next;
  }
  return { signals: [], timedOut: true };
}

function normalizedSignalQuery(query: SignalQuery): SignalQuery {
  if (!UUID_RE.test(query.workspaceId)) {
    throw new Error("--workspace-id must be a UUID");
  }
  if (query.in_reply_to !== undefined && !UUID_RE.test(query.in_reply_to)) {
    throw new Error("in_reply_to must be a signal UUID");
  }
  const after = checkedAfter(query.after);
  const alertAfter = checkedAfter(query.alertAfter);
  return {
    ...query,
    workspaceId: query.workspaceId.toLowerCase(),
    ...(query.in_reply_to === undefined
      ? {}
      : { in_reply_to: query.in_reply_to.toLowerCase() }),
    limit: checkedLimit(query.limit),
    since: checkedSince(query.since),
    ...(after === undefined ? {} : { after }),
    ...(alertAfter === undefined ? {} : { alertAfter }),
    ascending: query.ascending === true || after !== undefined,
    includeStale: query.includeStale ?? false,
  };
}

export async function readAgentSignalPage(
  target: CloudTarget,
  credential: Extract<SignalCredential, { kind: "agent" }>,
  query: SignalQuery,
  fetcherOrOptions: typeof fetch | SignalReadOptions = fetch,
  pageOptions?: {
    allowLegacyCursorFallback?: boolean;
    quarantineInvalidRelation?: boolean;
    tolerateMalformedRows?: boolean;
    maxMalformedRows?: number;
    onMalformedRow?: (index: number, error: Error) => void;
  },
): Promise<AgentSignalPage> {
  const readOptions = normalizeReadOptions(fetcherOrOptions);
  const maxMalformedRows = pageOptions?.maxMalformedRows ?? 3;
  if (!Number.isSafeInteger(maxMalformedRows) || maxMalformedRows < 0) {
    throw new Error("maxMalformedRows must be a non-negative integer");
  }
  return await agentSignalPage(
    target,
    credential,
    normalizedSignalQuery(query),
    readOptions,
    pageOptions?.allowLegacyCursorFallback === true,
    {
      quarantineInvalidRelation: pageOptions?.quarantineInvalidRelation === true,
      tolerateMalformedRows: pageOptions?.tolerateMalformedRows === true,
      maxMalformedRows,
      ...(pageOptions?.onMalformedRow
        ? { onMalformedRow: pageOptions.onMalformedRow }
        : {}),
    },
  );
}

export async function readSignals(
  target: CloudTarget,
  credential: SignalCredential,
  query: SignalQuery,
  fetcherOrOptions: typeof fetch | SignalReadOptions = fetch,
): Promise<SignalRecord[]> {
  const options = normalizeReadOptions(fetcherOrOptions);
  const normalized = normalizedSignalQuery(query);
  return credential.kind === "human"
    ? await humanSignals(target, credential, normalized, options)
    : (await agentSignalPage(
      target,
      credential,
      normalized,
      options,
      true,
      {
        quarantineInvalidRelation: normalized.inbox,
        tolerateMalformedRows: false,
        maxMalformedRows: 0,
      },
    )).signals;
}

export async function readDirectedInboxSince(
  target: CloudTarget,
  credential: Extract<SignalCredential, { kind: "agent" }>,
  query: SignalQuery,
  fetcherOrOptions: typeof fetch | (SignalReadOptions & { onTruncated?: (last: SignalCursor) => void }) = fetch,
): Promise<SignalRecord[]> {
  const rows: SignalRecord[] = [];
  let after: SignalCursor | undefined;
  const pageSize = 100;
  const options = normalizeReadOptions(fetcherOrOptions);
  const started = options.now();
  let pages = 0;
  const deadlineMs = Math.min(options.deadlineMs ?? Infinity, started + INBOX_SINCE_TIME_CAP_MS);
  while (true) {
    let page: AgentSignalPage;
    try { page = await readAgentSignalPage(target, credential, {
      ...query, inbox: true, ascending: true, limit: pageSize,
      ...(after ? { after } : {}),
    }, { ...options, deadlineMs }, { quarantineInvalidRelation: true }); }
    catch (error) {
      if (error instanceof SignalReadTimeoutError && after && rows.length > 0) {
        if (typeof fetcherOrOptions !== "function") fetcherOrOptions.onTruncated?.(after);
        return rows.reverse();
      }
      throw error;
    }
    if (!page.capabilities.cursorAfter || page.legacyCursorFallback) {
      throw new InboxSinceError("inbox_paging_unsupported", "This deployment cannot page inbox --since without gaps. Update the read service.");
    }
    pages += 1;
    rows.push(...page.signals);
    if (page.rawCount < pageSize) return rows.reverse();
    if (page.nextCursor === null || (after && page.nextCursor.created_at === after.created_at && page.nextCursor.id === after.id)) {
      throw new InboxSinceError("inbox_page_stalled", "The inbox page did not advance. Retry after the read service is updated.");
    }
    after = page.nextCursor;
    if (pages >= INBOX_SINCE_PAGE_CAP || options.now() - started >= INBOX_SINCE_TIME_CAP_MS) {
      if (typeof fetcherOrOptions !== "function") fetcherOrOptions.onTruncated?.(after);
      return rows.reverse();
    }
  }
}

export const INBOX_SINCE_PAGE_CAP = 10;
export const INBOX_SINCE_TIME_CAP_MS = 20_000;
export class InboxSinceError extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}

export const SIGNAL_STATUS_UNAVAILABLE_MESSAGE =
  "Signal summary is temporarily unavailable; core workspace status is still shown.";

export interface SignalStatusSupplement {
  recentSignals: SignalRecord[] | null;
  waitingAsks: number | null;
  warning: string | null;
}

export interface SignalAuthorLabels {
  workspaceName?: string | null;
  users: ReadonlyMap<string, string>;
  agents: ReadonlyMap<string, string>;
  currentUserId?: string;
}

export async function settleSignalAuthorLabels(
  labels: Promise<SignalAuthorLabels>,
): Promise<SignalAuthorLabels> {
  return await labels.catch(() => ({
    users: new Map(),
    agents: new Map(),
  }));
}

export async function settleSignalStatus(
  recent: Promise<SignalRecord[]>,
  asks: Promise<SignalRecord[]>,
): Promise<SignalStatusSupplement> {
  const [recentResult, asksResult] = await Promise.allSettled([recent, asks]);
  const available = recentResult.status === "fulfilled" &&
    asksResult.status === "fulfilled";
  return {
    recentSignals: recentResult.status === "fulfilled"
      ? recentResult.value
      : null,
    waitingAsks: asksResult.status === "fulfilled"
      ? asksResult.value.length
      : null,
    warning: available ? null : SIGNAL_STATUS_UNAVAILABLE_MESSAGE,
  };
}

export function signalReadJsonPayload(
  workspaceId: string,
  inbox: boolean,
  signals: readonly (SignalRecord | WithheldSignal)[],
  options: { waited?: boolean; timedOut?: boolean } = {},
): Record<string, unknown> {
  const waited = options.waited === true;
  const timedOut = options.timedOut === true;
  const emptyMessage = timedOut
    ? inbox
      ? "Nothing arrived before the wait ended."
      : "No matching signals arrived before the wait ended."
    : inbox
    ? "Nothing is waiting for you."
    : "No matching signals are visible.";
  const message = signals.length === 0
    ? emptyMessage
    : `${signals.length} signal${signals.length === 1 ? "" : "s"} visible.`;
  return {
    workspace_id: workspaceId,
    view: inbox ? "inbox" : "feed",
    signals,
    ...(waited ? { waited: true, timed_out: timedOut } : {}),
    message,
  };
}

export function askWaitJsonPayload(
  ask: SignalRecord,
  reply: SignalRecord | WithheldSignal | null,
  timedOut: boolean,
): Record<string, unknown> {
  return {
    status: "accepted",
    message: timedOut
      ? ASK_WAIT_TIMEOUT_MESSAGE
      : "Ask shared and a correlated reply arrived.",
    signal: ask,
    reply,
    timed_out: timedOut,
  };
}

export function postSignalTargets(
  recipient: ResolvedSignalRecipient | null,
): Pick<
  PostSignalCommand,
  "to_user_id" | "to_agent_principal_id" | "in_reply_to"
> {
  if (recipient === null) {
    return {
      to_user_id: null,
      to_agent_principal_id: null,
      in_reply_to: null,
    };
  }
  if (recipient.kind === "user") {
    return {
      to_user_id: recipient.id,
      to_agent_principal_id: null,
      in_reply_to: null,
    };
  }
  return {
    to_user_id: null,
    to_agent_principal_id: recipient.id,
    in_reply_to: null,
  };
}

export const ASK_WAIT_TIMEOUT_MESSAGE =
  "Ask shared. No reply arrived before the wait ended; the ask remains live. Check for a reply with: cswarm inbox";

function askFailureDetail(error: unknown): {
  detail: string;
  serverError: boolean;
} {
  const readHttp = followHttpDetails(error);
  if (readHttp !== null) {
    return {
      detail: describeServerError(
        `HTTP ${readHttp.status}`,
        followErrorEnvelope(error),
      ),
      serverError: true,
    };
  }
  if (error instanceof CommandHttpError) {
    return {
      detail: `HTTP ${error.status}; server detail: ${
        error.message
          .replace(/^signal read failed \(HTTP \d+\)(?:: )?/, "")
          .slice(0, 240)
      }`,
      serverError: true,
    };
  }
  return {
    detail: error instanceof Error
      ? error.message.slice(0, 300)
      : "unknown error",
    serverError: false,
  };
}

export function askCreateFailureMessage(
  workspaceId: string,
  error: unknown,
): string {
  const failure = askFailureDetail(error);
  const cause = failure.serverError
    ? `server error before it was confirmed: ${failure.detail}`
    : `request failure before it was confirmed: ${failure.detail}`;
  return `Your message may not have been posted (${cause}). Check with: cswarm feed --workspace-id ${workspaceId} — and resend if it is not there.`;
}

export function askReplyReadFailureMessage(
  workspaceId: string,
  error: unknown,
): string {
  const failure = askFailureDetail(error);
  return `Your message was posted, but its reply could not be fetched (${failure.detail}). Do not resend this ask. Check with: cswarm inbox --workspace-id ${workspaceId}`;
}

/** ` [👀 2  👍 1]` for a row with reactions; empty when there are none or nobody asked. */
export function reactionSummary(reactions: SignalRecord["reactions"]): string {
  if (reactions === undefined || reactions.length === 0) return "";
  // An emoji the shared rule would not store is quoted, so a terminal never prints raw control text.
  const shown = (emoji: string) => normalizeReactionEmoji(emoji) === emoji ? emoji : JSON.stringify(emoji);
  return ` [${reactions.map((reaction) => `${shown(reaction.emoji)} ${reaction.count}`).join("  ")}]`;
}

export function renderSignals(
  signals: readonly (SignalRecord | WithheldSignal)[],
  options: {
    inbox: boolean;
    includeStale: boolean;
    now?: number;
    authors?: SignalAuthorLabels;
    workspace?: { id: string; name: string | null };
  },
): string {
  const heading = (base: string): string =>
    options.workspace === undefined
      ? `${base}:`
      : `${base} — ${
        options.workspace.name === null
          ? options.workspace.id
          : `${options.workspace.name} (${options.workspace.id})`
      }:`;
  const feedScopeGuidance =
    "This feed shows broadcast signals and messages you sent. Read messages directed to you with: cswarm inbox";
  if (signals.length === 0) {
    return [
      heading(options.inbox ? "Inbox" : "Recent broadcast signals"),
      options.inbox
        ? "Nothing is waiting for you."
        : options.includeStale
        ? "No broadcast signals have been shared in this workspace yet."
        : "No live broadcast signals in this workspace yet.",
      ...(options.inbox ? [] : [feedScopeGuidance]),
    ].join("\n");
  }
  const now = options.now ?? Date.now();
  const lines = [heading(options.inbox ? "Inbox" : "Recent broadcast signals")];
  for (const signal of signals) {
    if ("owner_view" in signal) {
      lines.push(`- ${signal.id} from ${signal.from_kind} ${signal.from} at ${signal.created_at}`,
        `  Review in ${signal.owner_view}`);
      continue;
    }
    const authorKind = signal.from_kind === "agent" ? "agent" : "member";
    const authorName = signal.from_kind === "agent"
      ? options.authors?.agents.get(signal.from)
      : options.authors?.users.get(signal.from);
    const author = authorName === undefined
      ? `${authorKind} ${signal.from}`
      : `${authorKind} ${authorName} (${signal.from})${
        signal.from_kind === "user" &&
          options.authors?.currentUserId === signal.from
          ? " — you"
          : ""
      }`;
    const parsedUntil = Date.parse(signal.until);
    const permanentUntil = Number.isFinite(parsedUntil) && parsedUntil >= Date.UTC(9000, 0, 1);
    const expired = !permanentUntil && parsedUntil <= now ? " (expired)" : "";
    const expirySegment = permanentUntil ? "" : ` — ${relativeExpiry(signal.until, now)}${expired}`;
    const aboutClipped = signal.about !== null &&
      signal.about.length > SIGNAL_ABOUT_DISPLAY_MAX;
    const displayedAbout = aboutClipped
      ? signal.about!.slice(0, SIGNAL_ABOUT_DISPLAY_MAX)
      : signal.about;
    const about = displayedAbout === null
      ? ""
      : ` about ${JSON.stringify(displayedAbout)}`;
    // A reaction note's body already names the message it is about.
    const replyTo = (signal.in_reply_to ?? null) === null || signal.reaction !== undefined
      ? ""
      : ` — in reply to ${signal.in_reply_to}`;
    const replyStatus = signal.reply_status == null
      ? ""
      : ` (${signal.reply_status})`;
    const chainHop = (signal.chain_hop ?? 0) > 0
      ? ` — hop ${signal.chain_hop} of ${CHAIN_MAX_HOPS}`
      : "";
    /* The signal's OWN id, because `cswarm reply <signal-id>` requires it and no human-readable
     * surface printed it — not feed, not inbox, not status, not the confirmation after a post.
     * The core loop was unusable from the CLI: you could read an ask and had no way to answer it.
     *
     * Worse than absent. The line already carries a uuid — the AUTHOR's — so a reader following
     * the obvious cue pastes the wrong one and gets a refusal that looks like their mistake.
     * Shown only for kinds that can BE replied to, so every other row stays quiet. */
    const replyable = signal.kind === "ask" && signal.reaction === undefined && signal.system_alert === undefined;
    // A message the workspace or channel reads is answered in its thread, as the hook and an arrival say.
    const threadRoot = publicReplyThreadRoot(signal);
    const idHint = signal.system_alert !== undefined
      ? ` — resolve with: cswarm alert resolve ${signal.system_alert.alert_id} "<note>"`
      : !replyable ? ""
      : threadRoot === null ? ` — reply with: cswarm reply ${signal.id}`
      : ` — reply with: cswarm reply ${threadRoot} --thread`;
    const bodyClipped = signal.body.length > SIGNAL_BODY_DISPLAY_MAX;
    const displayedBody = bodyClipped
      ? signal.body.slice(0, SIGNAL_BODY_DISPLAY_MAX)
      : signal.body;
    const tag = signal.system_alert !== undefined
      ? "system-alert"
      : signal.reaction === undefined ? signal.kind : "reaction";
    lines.push(
      `- [${tag}]${replyStatus} ${author} — ${
        relativeAge(signal.created_at, now)
      }${expirySegment}${about}${replyTo}${chainHop}: ${
        JSON.stringify(displayedBody)
      }${reactionSummary(signal.reactions)}${idHint}`,
    );
    for (const [index, attachment] of (signal.attachments ?? []).entries()) {
      lines.push(
        `  Attachment ${index + 1}: ${JSON.stringify(attachment.name)} · ${
          formatAttachmentSize(attachment.size_bytes)
        } · ${attachment.content_type}`,
      );
      lines.push(
        `  Get: ${attachmentRetrievalCommand(signal.workspace_id, attachment)}`,
      );
    }
    if (bodyClipped) {
      lines.push(
        `  WARNING: Body clipped for display. Showing ${SIGNAL_BODY_DISPLAY_MAX} of ${signal.body.length} characters. Use --json to read the full body.`,
      );
    }
    if (aboutClipped) {
      lines.push(
        `  WARNING: About reference clipped for display. Showing ${SIGNAL_ABOUT_DISPLAY_MAX} of ${signal.about!.length} characters. Use --json to read the full reference.`,
      );
    }
  }
  if (!options.inbox) lines.push(feedScopeGuidance);
  return lines.join("\n");
}

export function renderSignalStatus(
  recent: readonly SignalRecord[],
  waitingAsks: number,
  options: { authors?: SignalAuthorLabels; now?: number } = {},
): string {
  const askSummary = waitingAsks === 0
    ? "No asks are waiting in your inbox."
    : `${waitingAsks}${waitingAsks === 100 ? "+" : ""} ask${
      waitingAsks === 1 ? " is" : "s are"
    } waiting — run cswarm inbox.`;
  return `${renderSignals(recent, {
    inbox: false,
    includeStale: false,
    ...options,
  })}\n${askSummary}`;
}

export type FollowFrame =
  | {
    type: "ready";
    workspace_id: string;
    view: "inbox";
    ts: string;
  }
  | {
    type: "signal";
    signal: SignalRecord | WithheldSignal;
    ts: string;
  }
  | {
    type: "retrying";
    reason: string;
    attempt: number;
    delay_ms: number;
    ts: string;
  }
  /**
   * D-055: the stream's terminal condition. `--ndjson` exists for machine
   * consumption — the connect prompt points non-Grok hosts at it — so a fatal
   * stop written as bare text made the stream's LAST word the one line a
   * wrapper cannot parse. The information was already there; only the
   * encoding was wrong.
   */
  | {
    type: "error";
    reason: FollowStopReason;
    server_error: string | null;
    request_id: string | null;
    server_refused: boolean;
    message: string;
    ts: string;
  };

export type FollowStopReason =
  | "cancelled"
  | "fatal_http"
  | "malformed"
  | "credential"
  | "error";

export interface FollowStop {
  reason: FollowStopReason;
  error?: Error;
}

/**
 * The terminal frame for a follow stop that is not a clean cancellation.
 * Returns null for "cancelled": an operator stop is not an error, and the
 * stream simply ends.
 */
export function followStopFrame(
  stop: FollowStop,
  nowMs: number,
): Extract<FollowFrame, { type: "error" }> | null {
  if (stop.reason === "cancelled") return null;
  const envelope = followErrorEnvelope(stop.error);
  return {
    type: "error",
    reason: stop.reason,
    server_error: envelope.error,
    request_id: envelope.requestId,
    server_refused: envelope.retryable === false,
    message: stop.error?.message ?? `inbox follow stopped (${stop.reason})`,
    ts: followTs(nowMs),
  };
}

export class BoundedSignalIdSet {
  private readonly order: string[] = [];
  private readonly ids = new Set<string>();

  constructor(private readonly max: number = SIGNAL_FOLLOW_SEEN_MAX) {
    if (!Number.isSafeInteger(max) || max < 1) {
      throw new Error("BoundedSignalIdSet max must be a positive integer");
    }
  }

  get size(): number {
    return this.ids.size;
  }

  has(id: string): boolean {
    return this.ids.has(id);
  }

  add(id: string): boolean {
    if (this.ids.has(id)) return false;
    this.ids.add(id);
    this.order.push(id);
    while (this.order.length > this.max) {
      const oldest = this.order.shift();
      if (oldest !== undefined) this.ids.delete(oldest);
    }
    return true;
  }
}

export function nextFollowBackoffMs(
  attempt: number,
  retryAfterMs: number | null = null,
  random: () => number = Math.random,
): number {
  const safeAttempt = Math.max(1, Math.min(attempt, 16));
  const exp = Math.min(
    SIGNAL_FOLLOW_BACKOFF_MAX_MS,
    SIGNAL_FOLLOW_BACKOFF_INITIAL_MS * (2 ** (safeAttempt - 1)),
  );
  const jittered = Math.floor(exp * (0.5 + random() * 0.5));
  if (retryAfterMs === null) return jittered;
  return Math.min(
    SIGNAL_FOLLOW_BACKOFF_MAX_MS,
    Math.max(jittered, retryAfterMs),
  );
}

export function decayFollowAttempt(attempt: number): number {
  return attempt > 0 ? attempt - 1 : 0;
}

/**
 * How long a follow loop keeps absorbing server refusals within one burst.
 *
 * D-056. The veto from D-051 is correct and stays: a refusal must block an
 * IMMEDIATE retry, because retrying into pooler exhaustion amplifies the very
 * condition that caused it. What the veto cannot see is that the server's
 * `retryable:false` is sometimes WRONG. Measured: pooler exhaustion reaches
 * `read` as a generic `XX000`, `XX000` is not in that function's
 * `RETRYABLE_CODES`, so a transient busy spell is reported as permanent. The
 * fault clears on its own within minutes.
 *
 * Honouring a false permanent refusal kills an unsupervised receiver on its
 * first burst, silently, with nothing to restart it — `cswarm inbox --follow`
 * has no supervisor. So the refusal is honoured as "do not retry NOW" rather
 * than "never retry": each tolerated refusal waits the full jittered backoff
 * before the next attempt.
 *
 * ~~"...which is the opposite of amplification."~~ DEAD (Plumb, 2026-08-05):
 * that was false. It is bounded, rate-limited amplification — fewer requests
 * than the fielded 0.1.6's unbounded retry, but more than zero, and they land
 * on the saturated service. Say bounded, not absent.
 *
 * And this IS a bounded override of the veto, not merely a block on immediate
 * retry. Ordinary retries were already delayed, so "it only blocks an IMMEDIATE
 * retry" distinguishes nothing and overstates what is preserved: a
 * `retryable:false` now buys the same delayed rearm that other retries get, via
 * a second branch. The honest statement is that the refusal is overridden, on a
 * bounded budget, because the server's verdict is measurably wrong for this
 * fault.
 *
 * This is a WORKAROUND for a server-side misclassification, not a design
 * choice. The correct fix classifies the pooler's exhaustion as retryable at
 * source; that change is a `read` deploy and is gated separately. When it
 * lands, this tolerance becomes redundant rather than wrong.
 *
 * Bounded, not unbounded: the fielded 0.1.6 retries forever, which is the
 * other failure this replaces. Exhausting the budget still produces the
 * terminal frame with `server_refused: true` and exit 75, so a supervisor that
 * does exist keeps its restart signal.
 *
 * WHY TIME AND NOT A COUNT. A count cannot express the intent. Measured by
 * Verity against the first version of this: a budget of 3 buys 1.75-3.5s,
 * because the tolerated attempts share the backoff ladder and the first three
 * rungs are 250/500/1000ms. Against a fault window whose measured upper bound
 * is ~420s that is under 1%, so the receiver died anyway and the fix only
 * looked like one. The budget is therefore the WINDOW to survive, and the
 * existing 30s backoff cap bounds the request count that falls out of it:
 * at most 9 attempts across 60s (that is the worst case at random()=0; ~6 is
 * typical mid-jitter). The 30s backoff cap is irrelevant at this budget — it
 * saves ONE request, because the ladder only reaches 30s at attempt 7 and the
 * window closes at 8-9. The cap only starts to matter if the budget is ever
 * raised past ~120s, which is the trigger to revisit it.
 *
 * 60s DELIBERATELY DOES NOT COVER THE WHOLE OBSERVED FAULT. The measured upper
 * bound for a pooler burst is ~420s, and a budget that long means a receiver
 * sits silent for seven minutes, which is its own bad outcome. So this covers
 * SHORT spells in process. State the longer case as what is IMPLEMENTED rather
 * than as what it enables (Plumb): a spell outlasting the window ends the
 * session with the terminal frame and exit 75, and IT STAYS ENDED unless an
 * external supervisor or a person restarts it. Nothing shipped consumes exit
 * 75 today -- it marks the stop as restartable, it does not restart anything.
 * Do not let a release note imply it survives the full window.
 *
 * That rate is the honest comparison, and it is against the FIELDED
 * alternative rather than against silence: 0.1.6 retries this same fault
 * unbounded, at a measured 13.2 frames/min. Simulated against the real ladder
 * (Plumb): this emits 7-9 retry frames before the window closes — roughly
 * 53-68% of the fielded rate, not the "quarter" an earlier version of this
 * comment claimed. Less load than what is in production today, and materially
 * more than zero; the thing it replaces is a receiver that dies and never
 * comes back.
 *
 * NOT A HARD 60s CEILING, and the wording matters (Plumb): the elapsed check
 * runs BEFORE the sleep, so the loop stops at the first refusal observed AFTER
 * the window closes. Simulated stop times are 60.7s / 68.6s / 61.5s across the
 * jitter range, plus request latency. Read it as "keep retrying until a refusal
 * lands past 60s", not "stop at exactly 60s".
 *
 * PER BURST, NOT PER LIFETIME. The window resets on any successful read, for
 * the same reason `attempt` decays there. A lifetime budget killed a healthy
 * long-lived receiver that met a handful of ISOLATED refusals hours apart,
 * with a success between each -- nothing about that is a burst. Every test
 * used consecutive refusals, so nothing could tell the two apart.
 *
 * The 420s figure is an UPPER BOUND from one observation with load ceasing,
 * not a validated value, and the 60s default deliberately does NOT cover it —
 * see the split above. The 10-minute ceiling sits above the observed fault so
 * an operator can choose to cover it, and below forever so a typo cannot.
 */
export const DEFAULT_REFUSAL_TOLERANCE_MS = 60_000;

/**
 * Resolve the refusal budget from `CSWARM_REFUSAL_TOLERANCE_MS`.
 *
 * A REAL PRODUCT KNOB, not test scaffolding: a supervised host sets `0` to
 * restore the strict D-051 veto, because tolerance exists for the unsupervised
 * path. It also happens to make the value injectable, which is what lets a test
 * exercise the budget without sleeping it.
 *
 * NEVER SILENT WHEN IT DISAGREES WITH YOU. Both review arms independently
 * arrived at this, from opposite directions, and it is the part that matters:
 *
 *   - Plumb: `CSWARM_REFUSAL_TOLERANCE_MS=O` (letter O, the likeliest typo for
 *     an intended strict `0`) resolved to the DEFAULT, so a host asking for no
 *     tolerance silently got 60s of it. Fail-open on the knob's own purpose.
 *   - Verity: a value above the ceiling was clamped without a word, so the knob
 *     quietly disagreed with the operator.
 *
 * They proposed opposite fallbacks for malformed input — 0 vs the default —
 * and the tie breaks on which mistake is worse. Malformed -> 0 means someone
 * fat-fingering a LARGE value gets the strict veto and their receivers die on
 * the first refusal, which is precisely the D-056 failure this exists to
 * prevent. Malformed -> default means someone fat-fingering `0` gets a little
 * more retry load than they wanted. So the default stays, and the warning is
 * what makes it honest: the operator is told, rather than the code guessing
 * silently in either direction.
 *
 * Unset or empty is NOT a mistake — no intent was expressed — so it takes the
 * default without comment. Negative clamps to 0: the sign is likelier a typo
 * than an intent to remove the bound. The upper clamp exists because
 * `600000000` would otherwise buy a ~7-day budget, i.e. the unbounded retry of
 * 0.1.6 that this change exists to REPLACE, re-created by accident through the
 * knob added to prevent it.
 */
export const MAX_REFUSAL_TOLERANCE_MS = 10 * 60_000;

export function resolveRefusalToleranceMs(
  raw: string | undefined,
  warn: (message: string) => void = () => {},
): number {
  if (raw === undefined || raw.trim() === "") {
    return DEFAULT_REFUSAL_TOLERANCE_MS;
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) {
    warn(
      `CSWARM_REFUSAL_TOLERANCE_MS is not a number (${JSON.stringify(raw)}); ` +
        `using the default ${DEFAULT_REFUSAL_TOLERANCE_MS}ms. Set 0 to disable tolerance.`,
    );
    return DEFAULT_REFUSAL_TOLERANCE_MS;
  }
  if (parsed < 0) {
    warn(
      `CSWARM_REFUSAL_TOLERANCE_MS is negative (${parsed}); using 0, which disables tolerance.`,
    );
    return 0;
  }
  if (parsed > MAX_REFUSAL_TOLERANCE_MS) {
    warn(
      `CSWARM_REFUSAL_TOLERANCE_MS ${parsed}ms exceeds the ${MAX_REFUSAL_TOLERANCE_MS}ms ceiling; using the ceiling.`,
    );
    return MAX_REFUSAL_TOLERANCE_MS;
  }
  return parsed;
}

/**
 * Which edge produced the HTTP refusal. The same slug does not mean the same
 * thing on both.
 */
export type CredentialCheckSurface = "read" | "command";

/**
 * Read-edge `error` slugs that mean this credential is revoked, expired, or
 * unknown. The read edge assigns them; this client does not invent them.
 *
 * Unknown or expired is `unauthenticated`: 401 when `agent_delivery_read_context`
 * yields no row, which is also what an expired token yields. Revoked is
 * `forbidden`: the read edge's only 403 `forbidden` is `agent.is_revoked`.
 *
 * Status copy joins this list. It is the read surface, not every 403 the
 * command edge can return.
 */
export const CONFIRMED_CREDENTIAL_LOSS_CODES: readonly string[] = Object.freeze([
  "unauthenticated",
  "forbidden",
]);

/**
 * Command-edge slugs that confirm the credential itself is dead.
 *
 * `unauthenticated` is the auth failure: missing bearer, a token
 * `authenticateAgent` cannot load, or an expired token. `forbidden` is not in
 * this set. The command edge returns that slug for refusals that are not a
 * credential check (role, scope, target eligibility, and the rest of the list
 * in the outage lane record). A revoked delivery command is
 * `delivery_unavailable`, which is also absent: that slug is shared with a
 * route failure.
 */
export const COMMAND_CONFIRMED_CREDENTIAL_LOSS_CODES: readonly string[] =
  Object.freeze([
    "unauthenticated",
  ]);

const READ_CONFIRMED_CREDENTIAL_LOSS_CODE_SET: ReadonlySet<string> = new Set(
  CONFIRMED_CREDENTIAL_LOSS_CODES,
);
const COMMAND_CONFIRMED_CREDENTIAL_LOSS_CODE_SET: ReadonlySet<string> = new Set(
  COMMAND_CONFIRMED_CREDENTIAL_LOSS_CODES,
);

export function isConfirmedCredentialLossCode(
  code: string | null | undefined,
  surface: CredentialCheckSurface = "read",
): boolean {
  if (typeof code !== "string") return false;
  const set = surface === "command"
    ? COMMAND_CONFIRMED_CREDENTIAL_LOSS_CODE_SET
    : READ_CONFIRMED_CREDENTIAL_LOSS_CODE_SET;
  return set.has(code);
}

/**
 * A confirmed credential-loss answer is HTTP 401 or 403 plus a code that
 * surface assigns to a dead credential. Status alone is not enough: a foreign
 * backend can answer 403 with HTML or another body's JSON during a DNS cut,
 * and that credential is still good. One such answer is still not a permanent
 * listener stop; the listener re-checks it across a window of at least ten
 * minutes and three checks before it stops.
 */
export function isConfirmedCredentialHttpFailure(
  status: number,
  code: string | null | undefined,
  surface: CredentialCheckSurface = "read",
): boolean {
  return (status === 401 || status === 403) &&
    isConfirmedCredentialLossCode(code, surface);
}

export function isRetryableFollowError(error: unknown): boolean {
  const http = followHttpDetails(error);
  if (
    http !== null &&
    (http.status === 401 || http.status === 403) &&
    !isConfirmedCredentialHttpFailure(
      http.status,
      followErrorEnvelope(error).error,
    )
  ) {
    return true;
  }
  if (serverRefusedRetry(followErrorEnvelope(error))) return false;
  if (error instanceof SignalHostPortsExhaustedError) return true;
  if (error instanceof SignalReadTimeoutError) return true;
  if (isTransportFollowMessage(error)) return true;
  if (http) return http.status === 429 || http.status >= 500;
  return false;
}

export function isFatalFollowError(error: unknown): boolean {
  if (isMalformedFollowMessage(error)) return true;
  const http = followHttpDetails(error);
  if (!http) return false;
  if (http.status === 401 || http.status === 403) {
    return isConfirmedCredentialHttpFailure(
      http.status,
      followErrorEnvelope(error).error,
    );
  }
  return http.status === 400 ||
    http.status === 404 ||
    http.status === 426 ||
    (http.status >= 400 && http.status < 500 && http.status !== 429);
}

/**
 * Credential refusal/horizon/secret-absence stop classifier used by the CLI
 * and pure tests. Matches Renewal* by name to avoid coupling this module to
 * renewal.ts, and uses a named local error for secret absence.
 */
export function isFollowCredentialFailure(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  const http = followHttpDetails(error);
  if (http !== null) {
    // It came off the wire, so status plus the server's own error slug decide.
    // Returning here keeps the wording check below out of reach of response
    // text: since D-051 the message can carry server-supplied fields, and an
    // unanchored phrase test over a message that contains external text is
    // the same defect as the `/aborted/i` one this sweep removed. A 401 or
    // 403 with no confirmed slug is not this failure.
    return isConfirmedCredentialHttpFailure(
      http.status,
      followErrorEnvelope(error).error,
    );
  }
  if (
    error.name === "RenewalReauthorisationRequired" ||
    error.name === "RenewalRevoked" ||
    error.name === "RenewalSuspended"
  ) {
    return true;
  }
  return error instanceof LocalCredentialSecretAbsentError;
}

function followRetryReason(error: unknown): string {
  if (error instanceof SignalReadTimeoutError) return "idle_deadline";
  if (isTransportFollowMessage(error)) return "transport";
  const http = followHttpDetails(error);
  if (http) {
    if (http.status === 429) return "http_429";
    if (http.status >= 500) return `http_${http.status}`;
  }
  return "retryable";
}

function followTs(nowMs: number): string {
  return new Date(nowMs).toISOString();
}

export function formatFollowFrame(frame: FollowFrame): string {
  return JSON.stringify(frame);
}

/**
 * Name-only cancellation recognition, matching runtime.ts `isAbort`.
 *
 * The message regex that used to sit here — `/aborted/i.test(error.message)` —
 * let arbitrary error TEXT impersonate a caller cancellation. D-051 made that
 * reachable from outside: failure bodies are now parsed, so a server answering
 * `{"error":"aborted"}` would have produced the message "signal read failed
 * (HTTP 500): aborted" and been classified as a clean cancel instead of an
 * error. A receiver would exit quietly, reporting success, having read nothing.
 *
 * This is the same defect the A2 credential-escape work removed from the engine
 * and runtime classifiers; signals.ts kept its copy. Cancellation is a fact
 * about our own AbortSignal or a typed local abort, never about wording.
 */
function isAbortError(error: unknown): boolean {
  return error instanceof Error && error.name === "AbortError";
}

export interface FollowArmRequest {
  after: SignalCursor | null;
  limit: number;
}

export interface FollowArmPage {
  signals: SignalRecord[];
  /** Row count before malformed-row quarantine. */
  rawCount: number;
  /** Last server row cursor; required to continue a full page. */
  nextCursor: SignalCursor | null;
  /** False for a legacy edge whose newest-N response cannot be keyset-paged. */
  canPage: boolean;
}

/**
 * Long-running inbox receive loop. Caller supplies `arm`, which must refresh
 * credentials (AgentCredentialSession.bearer when agent) and perform one read
 * page. The loop walks a backlog with an ascending keyset cursor so a burst
 * larger than one page cannot be silently truncated to the newest N rows.
 * Emits ready only after the first successful arm. Does not ack rows.
 */
export async function runInboxFollow(options: {
  workspaceId: string;
  arm: (
    page: FollowArmRequest,
  ) => Promise<SignalRecord[] | FollowArmPage>;
  emit: (frame: FollowFrame) => void;
  presentSignal?: (signal: SignalRecord) => Promise<SignalRecord | WithheldSignal>;
  afterEmitBatch?: (signals: readonly SignalRecord[]) => Promise<void> | void;
  /**
   * Optional side-effect sleep hook for tests (e.g. advance a fake clock).
   * Production delay always uses a clearable timer so cancel cannot leave a
   * pending setTimeout holding the event loop.
   */
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  random?: () => number;
  signal?: AbortSignal;
  pollMs?: number;
  postEmitMs?: number;
  pageLimit?: number;
  seen?: BoundedSignalIdSet;
  isCredentialFailure?: (error: unknown) => boolean;
  /**
   * How long to keep absorbing server refusals within one burst, in ms.
   * Injectable so a test can pin it, and so a supervised host can set 0 to
   * restore the strict veto — tolerance exists for the UNSUPERVISED path.
   * See DEFAULT_REFUSAL_TOLERANCE_MS.
   */
  refusalToleranceMs?: number;
}): Promise<FollowStop> {
  const now = options.now ?? Date.now;
  const sleepHook = options.sleep;
  const random = options.random ?? Math.random;
  const pollMs = options.pollMs ?? SIGNAL_FOLLOW_POLL_MS;
  const postEmitMs = options.postEmitMs ?? SIGNAL_FOLLOW_POST_EMIT_MS;
  const pageLimit = options.pageLimit ?? SIGNAL_FOLLOW_PAGE_LIMIT;
  const seen = options.seen ?? new BoundedSignalIdSet();
  const isCredentialFailure = options.isCredentialFailure ??
    isFollowCredentialFailure;
  const abort = options.signal;

  let ready = false;
  let attempt = 0;
  let refusedSinceMs: number | null = null;
  const refusalToleranceMs = options.refusalToleranceMs ??
    DEFAULT_REFUSAL_TOLERANCE_MS;
  let after: SignalCursor | null = null;

  const cancelled = (): boolean => abort?.aborted === true;

  const sleepInterruptible = async (ms: number): Promise<"ok" | "cancelled"> => {
    if (cancelled()) return "cancelled";
    if (ms <= 0) return cancelled() ? "cancelled" : "ok";
    let timer: ReturnType<typeof setTimeout> | undefined;
    let onAbort: (() => void) | undefined;
    try {
      await new Promise<void>((resolve) => {
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          if (timer !== undefined) clearTimeout(timer);
          if (onAbort && abort) abort.removeEventListener("abort", onAbort);
          resolve();
        };
        if (abort) {
          if (abort.aborted) {
            finish();
            return;
          }
          onAbort = finish;
          abort.addEventListener("abort", onAbort, { once: true });
        }
        timer = setTimeout(finish, ms);
        if (sleepHook) {
          void Promise.resolve(sleepHook(ms)).then(finish, finish);
        }
      });
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      if (onAbort && abort) abort.removeEventListener("abort", onAbort);
    }
    return cancelled() ? "cancelled" : "ok";
  };

  /**
   * D-055: the terminal condition is part of the stream, so the loop that owns
   * the stream emits it. Leaving this to each caller is what put a bare,
   * unparseable line at the end of an --ndjson stream.
   */
  const stopWith = (stop: FollowStop): FollowStop => {
    const frame = followStopFrame(stop, now());
    if (frame) options.emit(frame);
    return stop;
  };

  while (true) {
    if (cancelled()) return { reason: "cancelled" };

    try {
      const armResult = await options.arm({ after, limit: pageLimit });
      const rows = Array.isArray(armResult)
        ? armResult
        : armResult.signals;
      const rawCount = Array.isArray(armResult)
        ? rows.length
        : armResult.rawCount;
      const nextCursor = Array.isArray(armResult)
        ? (rows.length === 0
          ? null
          : {
            created_at: rows[rows.length - 1]!.created_at,
            id: rows[rows.length - 1]!.id,
          })
        : armResult.nextCursor;
      const canPage = Array.isArray(armResult) ? true : armResult.canPage;
      // Decay, never reset: an isolated success between failures must not wipe
      // the backoff the failures earned. See decayFollowAttempt.
      attempt = decayFollowAttempt(attempt);
      // The REFUSAL window, by contrast, does reset here: it bounds one burst,
      // not the process lifetime. Without this a healthy receiver that met a few
      // isolated refusals hours apart -- a success between every one -- would
      // eventually exhaust the budget and die for no reason.
      refusedSinceMs = null;

      if (!ready) {
        options.emit({
          type: "ready",
          workspace_id: options.workspaceId,
          view: "inbox",
          ts: followTs(now()),
        });
        ready = true;
      }

      const ordered = sortSignals(rows, true);

      const emittedSignals: SignalRecord[] = [];
      let emitted = false;
      let cancelledDuringEmit = false;
      for (const signal of ordered) {
        if (cancelled()) {
          cancelledDuringEmit = true;
          break;
        }
        if (seen.has(signal.id)) continue;
        const shown = options.presentSignal ? await options.presentSignal(signal) : signal;
        seen.add(signal.id);
        options.emit({
          type: "signal",
          signal: shown,
          ts: followTs(now()),
        });
        emitted = true;
        if (!("owner_view" in shown)) emittedSignals.push(shown);
      }
      if (emittedSignals.length > 0) {
        await options.afterEmitBatch?.(emittedSignals);
      }
      if (cancelledDuringEmit) return { reason: "cancelled" };

      const fullPage = canPage && rawCount >= pageLimit;
      if (fullPage && nextCursor === null) {
        throw new SignalMalformedError(
          "signal read cannot continue a full page because its terminal cursor is malformed",
        );
      }
      // Advance even when every valid row was a duplicate. The cursor comes
      // from the last raw row so quarantining an earlier malformed row cannot
      // pin a full page forever.
      if (fullPage) after = nextCursor;
      // The tuple cursor is a page cursor for one complete scan, not a durable
      // high-water mark. Reset after the last partial page so a row that commits
      // late with an older created_at is discovered on the next full scan.
      if (!fullPage) after = null;
      const waitMs = fullPage
        ? (emitted ? postEmitMs : 0)
        : (emitted ? postEmitMs : pollMs);
      const wait = await sleepInterruptible(waitMs);
      if (wait === "cancelled") return { reason: "cancelled" };
    } catch (error) {
      // Precedence mirrors runtime.ts: our own abort state is authoritative,
      // then the credential predicate, then name-only AbortError. A caller
      // that did not abort cannot be cancelled by what an error says.
      if (cancelled()) {
        return { reason: "cancelled" };
      }
      if (isCredentialFailure(error)) {
        return stopWith({
          reason: "credential",
          error: error instanceof Error ? error : new Error(String(error)),
        });
      }
      if (isAbortError(error)) {
        return { reason: "cancelled" };
      }
      if (isRetryableFollowError(error)) {
        attempt += 1;
        const retryAfterMs = followHttpDetails(error)?.retryAfterMs ?? null;
        const delayMs = nextFollowBackoffMs(attempt, retryAfterMs, random);
        if (ready) {
          options.emit({
            type: "retrying",
            reason: followRetryReason(error),
            attempt,
            delay_ms: delayMs,
            ts: followTs(now()),
          });
        }
        const wait = await sleepInterruptible(delayMs);
        if (wait === "cancelled") return { reason: "cancelled" };
        continue;
      }
      if (isMalformedFollowMessage(error)) {
        return stopWith({
          reason: "malformed",
          error: error instanceof Error ? error : new Error(String(error)),
        });
      }
      if (isFatalFollowError(error)) {
        return stopWith({
          reason: "fatal_http",
          error: error instanceof Error ? error : new Error(String(error)),
        });
      }
      // BOUNDED REFUSAL TOLERANCE (D-056). Deliberately last: everything with a
      // known cause -- cancellation, credential, malformed, fatal 4xx -- has already
      // returned, so this only absorbs what would otherwise be a bare "error" stop.
      // `isRetryableFollowError` is untouched above, so the refusal still blocks an
      // immediate retry; this waits the full backoff first. See
      // DEFAULT_REFUSAL_TOLERANCE_MS for why a refusal is not taken as permanent.
      if (serverRefusedRetry(followErrorEnvelope(error))) {
        const nowMs = now();
        if (refusedSinceMs === null) refusedSinceMs = nowMs;
        const toleratedForMs = nowMs - refusedSinceMs;
        if (toleratedForMs <= refusalToleranceMs && refusalToleranceMs > 0) {
          attempt += 1;
          const delayMs = nextFollowBackoffMs(
            attempt,
            followHttpDetails(error)?.retryAfterMs ?? null,
            random,
          );
          if (ready) {
            options.emit({
              type: "retrying",
              reason: "server_refused_tolerated",
              attempt,
              delay_ms: delayMs,
              ts: followTs(nowMs),
            });
          }
          const wait = await sleepInterruptible(delayMs);
          if (wait === "cancelled") return { reason: "cancelled" };
          continue;
        }
      }
      return stopWith({
        reason: "error",
        error: error instanceof Error ? error : new Error(String(error)),
      });
    }
  }
}
