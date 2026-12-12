/**
 * Server half of durable direct-signal delivery (claim / ack).
 * Spec: design specification
 *
 * Bodies never enter delivery metadata, the idempotency ledger, or audit detail.
 * Fresh and replay responses hydrate immutable signals after exact-recipient auth.
 */
import type postgres from "postgres";

type Sql = postgres.TransactionSql<Record<string, unknown>>;

export const CLAIM_AGENT_INBOX_KIND = "claim_agent_inbox";
export const ACK_AGENT_DELIVERY_KIND = "ack_agent_delivery";

/**
 * Idle polls write no audit_log row and no idempotency_keys row. A claim that
 * leases a row, or that terminalizes a poisoned row, still writes both. Poison
 * is state-changing even when delivery_refs is empty; a retry must replay, not
 * re-execute. The same predicate the command edge uses; do not retype it.
 */
export function claimAgentInboxPersistsLedger(
  ledger: DeliveryClaimLedgerResponse,
): boolean {
  return ledger.delivery_refs.length > 0 ||
    ledger.terminal_delivery_failure_count > 0 ||
    (ledger.sender_not_live_count ?? 0) > 0;
}

/**
 * The sender's current admission in the signal's workspace, for a signal aliased `s` (security condition,
 * 2026-11-10: a removed sender's queued message is not pushed into an agent's context). A person needs a live
 * membership. An agent needs a live principal whose owner holds a live membership, and either a live membership
 * row for the agent in this workspace or, for a principal with no row there at all (a registrar), this as its home
 * workspace: an absent row is never read as removal. Credentials are never consulted, so rotating or expiring the
 * sender's bearer after it posted does not cancel the message.
 */
function senderLive(tx: Sql, recipientPrincipalId: string) {
  return tx`(
    (
      (s.from_kind = 'user' AND EXISTS (
        SELECT 1 FROM swarm.memberships AS sender_member
        WHERE sender_member.workspace_id = s.workspace_id
          AND sender_member.user_id = s.from_principal
          AND sender_member.revoked_at IS NULL))
      OR (s.from_kind = 'agent' AND EXISTS (
        SELECT 1
        FROM swarm.agent_principals AS sender_agent
        JOIN swarm.memberships AS sender_owner
          ON sender_owner.workspace_id = s.workspace_id
         AND sender_owner.user_id = sender_agent.owner_user_id
         AND sender_owner.revoked_at IS NULL
        WHERE sender_agent.principal_id = s.from_principal
          AND sender_agent.revoked_at IS NULL
          AND (
            EXISTS (
              SELECT 1 FROM swarm.agent_workspace_memberships AS sender_seat
              WHERE sender_seat.principal_id = sender_agent.principal_id
                AND sender_seat.workspace_id = s.workspace_id
                AND sender_seat.owner_user_id = sender_agent.owner_user_id
                AND sender_seat.revoked_at IS NULL)
            OR (sender_agent.workspace_id = s.workspace_id AND NOT EXISTS (
              SELECT 1 FROM swarm.agent_workspace_memberships AS any_seat
              WHERE any_seat.principal_id = sender_agent.principal_id
                AND any_seat.workspace_id = s.workspace_id))
          )))
    )
    AND (
      s.channel_id IS NULL
      OR (
        swarm.actor_can_access_channel(s.workspace_id, s.channel_id, s.from_kind, s.from_principal)
        AND swarm.actor_can_access_channel(s.workspace_id, s.channel_id, 'agent', ${recipientPrincipalId}::uuid)
      )
    )
  )`;
}

/** The author row for the relation label: its home workspace, or a live membership in the signal's workspace. */
export function authorInWorkspace(tx: Sql) {
  return tx`(
    author.workspace_id = s.workspace_id
    OR EXISTS (
      SELECT 1 FROM swarm.agent_workspace_memberships AS author_seat
      WHERE author_seat.principal_id = author.principal_id
        AND author_seat.workspace_id = s.workspace_id
        AND author_seat.owner_user_id = author.owner_user_id
        AND author_seat.revoked_at IS NULL)
  )`;
}

/** Fixed first-release lease duration; callers cannot widen it. */
export const DELIVERY_LEASE_MS = 15 * 60 * 1000;
/** Server-side poison ceiling; callers cannot raise it. */
export const DELIVERY_MAX_ATTEMPTS = 10;
export const DELIVERY_CLAIM_DEFAULT_LIMIT = 10;
export const DELIVERY_CLAIM_MAX_LIMIT = 100;
// Keep accepting installed clients' limits, but only authorize one bounded page.
export const INPUT_PAGE_LIMIT = 50;
export const DELIVERY_CLAIM_RATE_LIMIT_PER_MINUTE = 120;
export const DELIVERY_ACK_RATE_LIMIT_PER_MINUTE = 240;
export const DELIVERY_MAX_OUTSTANDING_LEASES = 100;

export const DELIVERY_ACK_OUTCOMES = [
  "replied",
  "observed",
  "queued",
  "expired",
  "failed_terminal",
] as const;
export type DeliveryAckOutcome = (typeof DELIVERY_ACK_OUTCOMES)[number];

/** Client-supplied failed_terminal codes (server poison path is distinct). */
export const DELIVERY_CLIENT_ERROR_CODES = new Set([
  "provider_refused",
  "local_effect_failed",
  "host_session_failed",
  "credential_unavailable",
]);

export type SenderOwnerRelation = "same_owner" | "cross_owner" | "unknown";

export interface ClaimAgentInboxCommand {
  kind: "claim_agent_inbox";
  listener_instance_id: string;
  limit: number;
  route?: "channel" | "listener";
  channel_mentions_only?: boolean;
}

export interface AckAgentDeliveryCommand {
  kind: "ack_agent_delivery";
  signal_id: string;
  lease_id: string | null;
  listener_instance_id: string | null;
  outcome: DeliveryAckOutcome;
  last_error_code: string | null;
  /** Closed boolean. Required for managed principals; ignored for unmanaged. */
  surfaced?: boolean;
  /** check's distinct unclaimed observation; queued hook promotion omits it. */
  unclaimed?: true;
}

/** Most deliveries one batched unclaimed observation names. */
export const DELIVERY_OBSERVE_BATCH_MAX = 50;

/**
 * check's unclaimed observation for several surfaced messages in one request. Only this shape:
 * every field but the ids is fixed, and `signal_id` never appears beside `signal_ids`.
 */
export interface AckAgentDeliveryBatchCommand {
  kind: "ack_agent_delivery";
  signal_ids: string[];
  lease_id: null;
  listener_instance_id: null;
  outcome: "observed";
  last_error_code: null;
  surfaced: true;
  unclaimed: true;
}

export interface DeliveryLedgerRef {
  signal_id: string;
  lease_id: string;
  leased_until: string;
  sender_owner_relation: SenderOwnerRelation;
}

export interface DeliveryClaimLedgerResponse {
  ok: true;
  event_ids: [];
  delivery_refs: DeliveryLedgerRef[];
  pending_delivery_count: number;
  terminal_delivery_failure_count: number;
  /** Deliveries this claim terminalized because their sender is no longer admitted (sender_not_live). Kept apart
   *  from terminal_delivery_failure_count, which raises the attempts-exhausted security alert. */
  sender_not_live_count?: number;
  /**
   * When the OLDEST row in `pending_delivery_count` was enqueued, so a listener
   * can say how long its queue has been waiting instead of only how long it is.
   * The claim wire carried no enqueue times, and
   * delivery design bounds records
   * three wordings that were refused because the listener could not support
   * them. This is the server change that bound asked for.
   *
   * THREE STATES, and they are not interchangeable:
   *   a string  the oldest pending row's enqueue time, as ISO 8601
   *   null      the server looked and nothing is pending
   *   absent    the server did not report it
   *
   * `absent` is reachable on a REPLAY of a claim that was stored before this
   * field existed. A replay of that response also carries the count observed at
   * the time, so collapsing absent into null would pair "nothing is waiting"
   * with a non-zero count and say something the server never said.
   *
   * It counts exactly the set `pending_delivery_count` counts, measured in the
   * same statement -- which includes the row this very claim just leased,
   * because a claim does not acknowledge anything.
   */
  oldest_pending_at?: string | null;
}

export interface DeliveryAckLedgerResponse {
  ok: true;
  event_ids: [];
  signal_id: string;
  outcome: DeliveryAckOutcome;
}

export interface HydratedDelivery {
  signal: {
    id: string;
    workspace_id: string;
    from: string;
    from_kind: "user" | "agent";
    to: string | null;
    to_agent: string | null;
    in_reply_to: string | null;
    chain_hop: number | null;
    about: string | null;
    kind: string;
    body: string;
    attachments: Array<{
      file_id: string;
      version_n: number;
      name: string;
      content_type: string;
      size_bytes: number;
    }>;
    until: string;
    created_at: string;
    /** Where the message sits, so the agent can answer in the same place. Null for an unfiled or top-level message. */
    channel_id: string | null;
    channel_visibility?: "open" | "private" | null;
    thread_root_id: string | null;
    /**
     * Who can read the message this delivery is for. "workspace": it has no recipient and is not a
     * private reply, so the agent was woken by a mention and an answer belongs in the open, in the
     * message's thread. "private": it was addressed, and an answer goes back to its author alone.
     * A client that predates this field ignores it and answers privately, as before. It is part
     * of the delivery, like to_agent above: a feed read of the same signal does not carry it.
     */
    audience: "workspace" | "private";
  };
  lease_id: string;
  leased_until: string;
  sender_owner_relation: SenderOwnerRelation;
  /**
   * Where this delivery's own recipient sits in the signal's recipient set,
   * counting from 0, and how many recipients the set holds.
   *
   * `signal.to_agent` is the recipient THIS delivery is for, not the signal's
   * scalar column, so a listener at position 1 sees itself and can tell it is
   * one of several. Without these two numbers it could not: the wire carries
   * one recipient and never the set.
   *
   * A signal with no swarm.signal_recipients rows is the scalar shape, which
   * is one recipient at position 0, so it reports `0` and `1` rather than
   * nothing. `recipient_position` is always less than `recipient_count`.
   */
  recipient_position: number;
  recipient_count: number;
}

export const DELIVERY_CAPABILITIES = {
  delivery_claim: 1,
  delivery_ack: 1,
  sender_owner_relation: 1,
  /* Says `signal.to_agent` on a hydrated delivery is THIS DELIVERY'S recipient
   * rather than the signal's scalar `to_agent_principal_id`, and that
   * recipient_position / recipient_count are reported beside it. The two
   * meanings agree for every signal that has one recipient, which is why an
   * installed listener that never checks this marker keeps working. */
  recipient_fanout: 1,
  /* Says the server REPORTS oldest_pending_at, which is what lets a reader tell
   * "absent because this server does not send it" from "absent because this is
   * a replay of an older stored response". Clients check the markers they
   * require and ignore the rest, so adding one is safe for every installed
   * listener. */
  oldest_pending_at: 1,
} as const;

function asIso(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

/** H0 and hosted check run in write transactions. Call only after selecting
 * the ordered page. A denied ref must stay held if its author later returns. */
export async function recheckAgentInput(
  tx: Sql, workspace: string, principal: string, ids: readonly string[],
): Promise<Set<string>> {
  if (ids.length > INPUT_PAGE_LIMIT) throw new Error("oversized input page");
  if (!ids.length) return new Set();
  const checked = await tx<{ id: string }[]>`
    WITH page AS MATERIALIZED (
      SELECT id FROM unnest(${ids}::uuid[]) page(id) LIMIT ${INPUT_PAGE_LIMIT}
    ), checked AS MATERIALIZED (
      SELECT id, swarm.agent_input_allowed(${workspace}::uuid, ${principal}::uuid, id) AS allowed FROM page
    ), held AS (
      UPDATE swarm.signal_deliveries d SET owner_held = true
      FROM checked c
      WHERE d.workspace_id = ${workspace}::uuid AND d.recipient_agent_principal_id = ${principal}::uuid
        AND d.signal_id = c.id AND NOT c.allowed AND NOT d.owner_held
        AND (d.acked_at IS NULL OR (d.ack_outcome = 'queued' AND d.surfaced_at IS NULL))
    )
    SELECT id FROM checked WHERE allowed
  `;
  return new Set(checked.map(row => row.id));
}

/** Old ledgers can include held work outside the leased page. Recount on replay. */
export async function pendingAgentInput(
  tx: Sql,
  args: { workspaceId: string; recipientPrincipalId: string; managed?: boolean },
) {
  const managed = args.managed === true;
  // Exact live-unacked count (unacked + immutable signal still live), and
  // the enqueue time of the OLDEST row in that same set. One statement, one
  // snapshot: a separate query could count one set and time another.
  const countRows = await tx<
    { pending: string | number; oldest: Date | string | null }[]
  >`
    SELECT count(*)::int AS pending, min(d.enqueued_at) AS oldest
    FROM swarm.signal_deliveries AS d
    JOIN swarm.signals AS s
      ON s.id = d.signal_id
     AND s.workspace_id = d.workspace_id
    WHERE d.workspace_id = ${args.workspaceId}::uuid
      AND d.recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
      AND NOT d.owner_held
      AND s.until > statement_timestamp()
      AND (
        d.acked_at IS NULL
        OR (
          ${managed}
          AND d.ack_outcome = 'queued'
          AND d.surfaced_at IS NULL
        )
      )
  `;
  const pending = Number(countRows[0]?.pending ?? 0);
  const oldestPending = countRows[0]?.oldest ?? null;

  return { pending, oldestPending: oldestPending === null ? null : asIso(oldestPending) };
}

/**
 * Six-step claim mutation in exact order. Returns body-free ledger refs plus
 * the live-unacked count observed in this transaction.
 */
export async function claimAgentInbox(
  tx: Sql,
  args: {
    workspaceId: string;
    recipientPrincipalId: string;
    receiverOwnerUserId: string;
    listenerInstanceId: string;
    limit: number;
    /** When true, bind the verified proof and treat queued-unsurfaced as pending. */
    managed?: boolean;
    /** Verified proof. Set at claim time; never read from the command body. */
    session?: { session_id: string; generation: number } | null;
    /** A channel listener re-takes its own outstanding lease (a restarted channel re-checks before it shows the
     *  message again); other routes never see a row they already hold. */
    reclaimOwnLeases?: boolean;
    channelMentionsOnly?: boolean;
  },
): Promise<DeliveryClaimLedgerResponse | null> {
  const managed = args.managed === true;
  const reclaimOwn = args.reclaimOwnLeases === true;
  const sessionId = args.session?.session_id ?? null;
  const sessionGeneration = args.session?.generation ?? null;
  // 1. Serialize claims on this principal without blocking signal writers'
  //    foreign-key KEY SHARE locks. Poll holds the same lock before the seat row.
  /* The claimer has to be a live member of THIS workspace. swarm.agent_principals.workspace_id is
   * only the workspace an agent started in, so selecting on it refused every claim an agent made
   * in a second workspace it was added to (20261028000002), and its deliveries there were never
   * taken. The lock stays on the principal row alone. */
  const principalRows = await tx<{ principal_id: string; revoked_at: Date | null }[]>`
    SELECT p.principal_id, p.revoked_at
    FROM swarm.agent_principals AS p
    WHERE p.principal_id = ${args.recipientPrincipalId}::uuid
      AND p.owner_user_id = ${args.receiverOwnerUserId}::uuid
      AND EXISTS (
        SELECT 1 FROM swarm.agent_workspace_memberships AS seat
        WHERE seat.principal_id = p.principal_id
          AND seat.workspace_id = ${args.workspaceId}::uuid
          AND seat.revoked_at IS NULL
      )
    FOR NO KEY UPDATE OF p
  `;
  const principalRow = principalRows[0];
  if (!principalRow || principalRow.revoked_at !== null) {
    return null;
  }

  // Desktop can only wake on a mention authored by the human owner of
  // this recipient. A sibling agent also has relation same_owner. Neither
  // agent authorship nor an old placement approval is owner consent.
  const mention = tx`s.channel_id IS NOT NULL AND EXISTS (
    SELECT 1 FROM swarm.signal_mentions AS m
    WHERE m.workspace_id = d.workspace_id AND m.signal_id = s.id
      AND m.mentioned_agent_principal_id = d.recipient_agent_principal_id
  )`;
  const ownerAuthor = tx`s.from_kind = 'user'
    AND s.from_principal = ${args.receiverOwnerUserId}::uuid
    AND EXISTS (
      SELECT 1 FROM swarm.memberships AS member
      WHERE member.workspace_id = s.workspace_id
        AND member.user_id = s.from_principal AND member.revoked_at IS NULL
    )`;
  // Desktop only reads a mention the whole channel sees (hydration and the
  // trigger-only check both require it). Never lease what it would skip.
  const wholeChannelPost = tx`s.to_user_id IS NULL AND s.to_agent_principal_id IS NULL
    AND s.in_reply_to IS NULL AND NOT EXISTS (
      SELECT 1 FROM swarm.signal_recipients AS anyone
      WHERE anyone.signal_id = s.id AND anyone.workspace_id = s.workspace_id
    )`;
  const wakeScope = args.channelMentionsOnly
    ? tx`AND ${mention} AND ${wholeChannelPost} AND ${ownerAuthor}`
    : tx``;

  // Release only this listener's held mentions. No ack, retry charge or
  // change to another receiver's live lease. Seat renewal never extends these.
  if (args.channelMentionsOnly) {
    await tx`
      UPDATE swarm.signal_deliveries AS d
      SET lease_id = NULL, leased_by = NULL, leased_until = NULL,
          session_id = NULL, session_generation = NULL, updated_at = statement_timestamp()
      FROM swarm.signals AS s
      WHERE s.id = d.signal_id AND s.workspace_id = d.workspace_id
        AND d.workspace_id = ${args.workspaceId}::uuid
        AND d.recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
        AND d.acked_at IS NULL AND d.leased_by = ${args.listenerInstanceId}::uuid
        AND d.session_id IS NOT DISTINCT FROM ${sessionId}::uuid
        AND d.session_generation IS NOT DISTINCT FROM ${sessionGeneration}::bigint
        AND ${mention} AND NOT (${ownerAuthor})
    `;
  }

  // 2. Reset this recipient's stale leases without acknowledging them.
  await tx`
    UPDATE swarm.signal_deliveries
    SET
      lease_id = NULL,
      leased_by = NULL,
      leased_until = NULL,
      lease_expiry_count = lease_expiry_count + 1,
      last_lease_expired_at = statement_timestamp(),
      updated_at = statement_timestamp()
    WHERE workspace_id = ${args.workspaceId}::uuid
      AND recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
      AND NOT owner_held
      AND acked_at IS NULL
      AND lease_id IS NOT NULL
      AND leased_until <= statement_timestamp()
  `;

  // 3. Terminalize unleased rows whose immutable signal TTL elapsed as expired.
  // Managed queued-unsurfaced rows stay pending until surfaced_at, but TTL still wins.
  await tx`
    UPDATE swarm.signal_deliveries AS d
    SET
      acked_at = statement_timestamp(),
      ack_outcome = 'expired',
      last_error_code = NULL,
      lease_id = NULL,
      leased_by = NULL,
      leased_until = NULL,
      session_id = NULL,
      session_generation = NULL,
      updated_at = statement_timestamp()
    FROM swarm.signals AS s
    WHERE s.id = d.signal_id
      AND s.workspace_id = d.workspace_id
      AND d.workspace_id = ${args.workspaceId}::uuid
      AND d.recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
      AND NOT d.owner_held
      AND d.lease_id IS NULL
      AND s.until <= statement_timestamp()
      ${wakeScope}
      AND (
        d.acked_at IS NULL
        OR (
          ${managed}
          AND d.ack_outcome = 'queued'
          AND d.surfaced_at IS NULL
        )
      )
  `;

  // 3b. A removed sender can still have a live lease or a managed
  // queue receipt. Neither will necessarily appear in the claim page.
  // Lock pending rows before deciding between a hold and cancellation.
  const cancelSender = tx`
    acked_at = statement_timestamp(), ack_outcome = 'failed_terminal',
    last_error_code = 'sender_not_live', last_lease_id = COALESCE(d.lease_id, d.last_lease_id),
    last_leased_by = CASE WHEN d.lease_id IS NULL THEN d.last_leased_by ELSE d.leased_by END,
    lease_id = NULL, leased_by = NULL, leased_until = NULL, session_id = NULL,
    session_generation = NULL, updated_at = statement_timestamp()
  `;
  const swept = await tx`
    WITH not_live AS MATERIALIZED (
      SELECT d.workspace_id, d.signal_id, d.recipient_agent_principal_id
      FROM swarm.signal_deliveries d
      JOIN swarm.signals s ON s.id = d.signal_id AND s.workspace_id = d.workspace_id
      WHERE d.workspace_id = ${args.workspaceId}::uuid
        AND d.recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
        AND NOT d.owner_held AND s.until > statement_timestamp()
        AND (d.acked_at IS NULL OR (${managed} AND d.ack_outcome = 'queued' AND d.surfaced_at IS NULL))
        AND NOT ${senderLive(tx, args.recipientPrincipalId)}
        ${wakeScope}
      -- One bounded page per claim. The claim page checks sender liveness itself,
      -- so later rows stay undelivered until a following claim sweeps them.
      ORDER BY d.enqueued_at, d.signal_id
      LIMIT ${INPUT_PAGE_LIMIT}
      FOR NO KEY UPDATE OF d
    ), checked AS MATERIALIZED (
      SELECT n.*, swarm.agent_input_allowed(n.workspace_id, n.recipient_agent_principal_id, n.signal_id) AS allowed
      FROM not_live n
    ), held AS (
      UPDATE swarm.signal_deliveries d SET owner_held = true
      FROM checked c
      WHERE d.signal_id = c.signal_id AND d.recipient_agent_principal_id = c.recipient_agent_principal_id
        AND NOT c.allowed
    )
    UPDATE swarm.signal_deliveries d SET ${cancelSender}
    FROM checked c
    WHERE d.signal_id = c.signal_id AND d.recipient_agent_principal_id = c.recipient_agent_principal_id
      AND c.allowed
  `;

  // 4. Terminalize remaining unleased, signal-live rows at the ten-attempt ceiling.
  // Count rows newly failed in this transaction.
  // Managed rows already validly acked as 'queued' (awaiting local hook surfacing)
  // succeeded on their attempt and must not be poisoned before the hook surfaces them;
  // if their session is later recovered/reclaimed, reclaimUnsurfacedLeases clears
  // acked_at back to NULL so Step 4 can terminalize them on the next claim.
  const poisonRows = await tx<{ signal_id: string }[]>`
    UPDATE swarm.signal_deliveries AS d
    SET
      acked_at = statement_timestamp(),
      ack_outcome = 'failed_terminal',
      last_error_code = 'delivery_attempts_exhausted',
      lease_id = NULL,
      leased_by = NULL,
      leased_until = NULL,
      updated_at = statement_timestamp()
    FROM swarm.signals AS s
    WHERE s.id = d.signal_id
      AND s.workspace_id = d.workspace_id
      AND d.workspace_id = ${args.workspaceId}::uuid
      AND d.recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
      AND NOT d.owner_held
      AND d.lease_id IS NULL
      AND d.attempt_count >= ${DELIVERY_MAX_ATTEMPTS}
      ${wakeScope}
      AND s.until > statement_timestamp()
      AND d.acked_at IS NULL
    RETURNING d.signal_id
  `;
  const terminalDeliveryFailureCount = poisonRows.length;

  // 5. Count currently live active leases for this principal and compute slots.
  const activeLeaseRows = await tx<{ active: string | number }[]>`
    SELECT count(*)::int AS active
    FROM swarm.signal_deliveries
    WHERE workspace_id = ${args.workspaceId}::uuid
      AND recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
      AND NOT owner_held
      AND acked_at IS NULL
      AND lease_id IS NOT NULL
      AND leased_until > statement_timestamp()
  `;
  const activeLiveLeases = Number(activeLeaseRows[0]?.active ?? 0);
  const slots = Math.max(0, DELIVERY_MAX_OUTSTANDING_LEASES - activeLiveLeases);
  const effectiveLimit = Math.min(args.limit, slots, INPUT_PAGE_LIMIT);

  // 6. Select candidate rows with LIMIT effectiveLimit and FOR UPDATE SKIP LOCKED.
  type Lease = {
    signal_id: string;
    lease_id: string;
    leased_until: Date;
    sender_owner_relation: SenderOwnerRelation;
  };
  type Cancellation = { signal_id: string; lease_id: null; leased_until: null; sender_owner_relation: null };
  const results: (Lease | Cancellation)[] = effectiveLimit <= 0 ? [] : await tx<(Lease | Cancellation)[]>`
    WITH candidates AS MATERIALIZED (
      SELECT d.signal_id, d.recipient_agent_principal_id, d.workspace_id,
             ${senderLive(tx, args.recipientPrincipalId)} AS sender_live
      FROM swarm.signal_deliveries AS d
      JOIN swarm.signals AS s
        ON s.id = d.signal_id
       AND s.workspace_id = d.workspace_id
      WHERE d.workspace_id = ${args.workspaceId}::uuid
        AND d.recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
        AND NOT d.owner_held
        ${wakeScope}
        AND d.acked_at IS NULL
        AND (
          d.lease_id IS NULL
          OR (${reclaimOwn} AND d.leased_by = ${args.listenerInstanceId}::uuid AND d.leased_until > statement_timestamp())
        )
        AND d.attempt_count < ${DELIVERY_MAX_ATTEMPTS}
        AND s.until > statement_timestamp()
        AND (
          d.session_id IS NULL
          OR (
            ${sessionId}::uuid IS NOT NULL
            AND d.session_id = ${sessionId}::uuid
            AND d.session_generation = ${sessionGeneration}
          )
        )
      ORDER BY d.enqueued_at ASC, d.signal_id ASC
      LIMIT ${effectiveLimit}
      FOR UPDATE OF d SKIP LOCKED
    ),
    checked AS MATERIALIZED (
      SELECT c.*, swarm.agent_input_allowed(c.workspace_id, c.recipient_agent_principal_id, c.signal_id) AS allowed
      FROM candidates c
    ),
    held AS (
      UPDATE swarm.signal_deliveries d SET owner_held = true
      FROM checked c
      WHERE d.signal_id = c.signal_id AND d.recipient_agent_principal_id = c.recipient_agent_principal_id
        AND NOT c.allowed
    ),
    canceled AS (
      -- A failed input check always wins over sender/channel cleanup.
      UPDATE swarm.signal_deliveries d
      SET ${cancelSender}
      FROM checked c
      WHERE d.signal_id = c.signal_id AND d.recipient_agent_principal_id = c.recipient_agent_principal_id
        AND c.allowed AND NOT c.sender_live
      RETURNING d.signal_id
    ),
    updated AS (
      UPDATE swarm.signal_deliveries AS d
      SET
        lease_id = gen_random_uuid(),
        leased_by = ${args.listenerInstanceId}::uuid,
        leased_until = statement_timestamp()
          + (${DELIVERY_LEASE_MS} * interval '1 millisecond'),
        attempt_count = CASE
          -- Re-taking this listener's own live lease is the same attempt.
          WHEN d.lease_id IS NOT NULL AND d.leased_by = ${args.listenerInstanceId}::uuid
          THEN d.attempt_count
          WHEN ${managed}
            AND d.session_id IS NULL
            AND d.attempt_count > 0
            AND d.surfaced_at IS NULL
          THEN d.attempt_count
          ELSE d.attempt_count + 1
        END,
        session_id = ${sessionId}::uuid,
        session_generation = ${sessionGeneration},
        delivered_at = COALESCE(d.delivered_at, statement_timestamp()),
        updated_at = statement_timestamp()
      FROM checked AS c
      WHERE c.allowed AND c.sender_live AND d.signal_id = c.signal_id
        AND d.recipient_agent_principal_id = c.recipient_agent_principal_id
      RETURNING
        d.signal_id,
        d.lease_id,
        d.leased_until,
        d.workspace_id
    )
    (SELECT
      u.signal_id,
      u.lease_id,
      u.leased_until,
      CASE
        WHEN s.from_kind = 'user'
         AND author_member.user_id IS NOT NULL
         AND s.from_principal = ${args.receiverOwnerUserId}::uuid
          THEN 'same_owner'
        WHEN s.from_kind = 'user'
         AND author_member.user_id IS NOT NULL
          THEN 'cross_owner'
        WHEN s.from_kind = 'agent'
         AND author.principal_id IS NOT NULL
         AND author_member.user_id IS NOT NULL
         AND author.owner_user_id = ${args.receiverOwnerUserId}::uuid
          THEN 'same_owner'
        WHEN s.from_kind = 'agent'
         AND author.principal_id IS NOT NULL
         AND author_member.user_id IS NOT NULL
          THEN 'cross_owner'
        ELSE 'unknown'
      END::text AS sender_owner_relation
    FROM updated AS u
    JOIN swarm.signals AS s
      ON s.id = u.signal_id
     AND s.workspace_id = u.workspace_id
    LEFT JOIN swarm.agent_principals AS author
      ON s.from_kind = 'agent'
     AND author.principal_id = s.from_principal
     AND author.revoked_at IS NULL
     AND ${authorInWorkspace(tx)}
    LEFT JOIN swarm.memberships AS author_member
      ON author_member.workspace_id = s.workspace_id
     AND author_member.user_id = COALESCE(author.owner_user_id, CASE WHEN s.from_kind = 'user' THEN s.from_principal END)
     AND author_member.revoked_at IS NULL
    ORDER BY s.created_at ASC, s.id ASC)
    UNION ALL
    SELECT signal_id, NULL, NULL, NULL FROM canceled
  `;
  const claimed = results.filter((row): row is Lease => row.lease_id !== null);
  // The page takes a fresh snapshot and can see a removal after step 3b.
  const senderNotLiveCount = swept.count + (results.length - claimed.length);

  const { pending, oldestPending } = await pendingAgentInput(tx, args);

  return {
    ok: true,
    event_ids: [],
    delivery_refs: claimed.map((row) => ({
      signal_id: row.signal_id,
      lease_id: row.lease_id,
      leased_until: asIso(row.leased_until),
      sender_owner_relation: row.sender_owner_relation,
    })),
    pending_delivery_count: pending,
    terminal_delivery_failure_count: terminalDeliveryFailureCount,
    ...(senderNotLiveCount > 0 ? { sender_not_live_count: senderNotLiveCount } : {}),
    /* min() over an empty set is NULL, which is exactly the "nothing pending"
     * state, so no separate branch on the count is needed or wanted: branching
     * would let the two disagree. */
    oldest_pending_at: oldestPending,
  };
}

/**
 * Hydrate body-free claim refs from immutable signals after recipient-set auth.
 * Missing or mismatched rows are integrity failures (caller maps to
 * delivery_unavailable without enumerating).
 *
 * THE AUTHORIZATION IS THE RECIPIENT SET, not the scalar column. Until
 * 20260905000020 the WHERE read `s.to_agent_principal_id = <the claimer>`, so a
 * delivery row written for a recipient at position 1 could never hydrate: it
 * leased, answered 403 and committed, burning one of ten attempts. It now also
 * accepts a claimer named in swarm.signal_recipients, which is the same set the
 * read view's own predicate uses, so nothing is readable here that is not
 * readable there.
 *
 * AND `to_agent` IS THE DELIVERY'S OWN RECIPIENT. Every row handed back belongs
 * to `args.recipientPrincipalId` -- the claim selected on that column and the
 * WHERE above re-checks the sender addressed them -- so reporting it is
 * reporting who this delivery is for. The scalar column would report recipient
 * 0, which for a position-1 row is somebody else, and every installed listener
 * refuses a delivery whose `to_agent` is not its own principal. This is what
 * lets a 0.1.55 listener take a position-1 delivery with no client release.
 */
export async function hydrateDeliveryRefs(
  tx: Sql,
  args: {
    workspaceId: string;
    recipientPrincipalId: string;
    recipientOwnerUserId?: string | null;
    channelMentionsOnly?: boolean;
    refs: DeliveryLedgerRef[];
  },
): Promise<HydratedDelivery[] | null> {
  if (args.refs.length === 0) return [];
  // Older idempotency ledgers can contain up to 100 refs. Never release
  // more than one page on replay. Unreturned leases expire normally.
  const refs = args.refs.slice(0, INPUT_PAGE_LIMIT);
  const signalIds = refs.map((ref) => ref.signal_id);
  const rows = await tx<{
    id: string;
    workspace_id: string;
    from_principal: string;
    from_kind: "user" | "agent";
    to_user_id: string | null;
    to_agent_principal_id: string | null;
    in_reply_to: string | null;
    chain_hop: number | null;
    about: string | null;
    kind: string;
    body: string;
    attachments: Array<{
      file_id: string;
      version_n: number;
      name: string;
      content_type: string;
      size_bytes: number;
    }>;
    until: Date;
    created_at: Date;
    channel_id: string | null;
    channel_visibility: "open" | "private" | null;
    thread_root_id: string | null;
    sender_owner_relation: SenderOwnerRelation;
    recipient_position: number;
    recipient_count: number;
    whole_workspace: boolean;
    input_allowed: boolean;
    sender_live: boolean;
    sender_canceled: boolean;
  }[]>`
    SELECT
      swarm.agent_input_allowed(s.workspace_id, ${args.recipientPrincipalId}::uuid, s.id) AS input_allowed,
      ${senderLive(tx, args.recipientPrincipalId)} AS sender_live,
      /* A delivery already ended as sender_not_live stays ended, even after the sender is re-added: a replay of an
       * old claim reads its stored refs here and must not resume it. */
      EXISTS (
        SELECT 1 FROM swarm.signal_deliveries AS ended
        WHERE ended.signal_id = s.id
          AND ended.workspace_id = s.workspace_id
          AND ended.recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
          AND ended.ack_outcome = 'failed_terminal'
          AND ended.last_error_code = 'sender_not_live'
      ) AS sender_canceled,
      s.id,
      s.workspace_id,
      s.from_principal,
      s.from_kind,
      s.to_user_id,
      s.to_agent_principal_id,
      s.in_reply_to,
      s.chain_hop,
      s.about,
      s.kind,
      s.body,
      COALESCE(
        (
          SELECT jsonb_agg(
            jsonb_build_object(
              'file_id', attachment.file_id,
              'version_n', attachment.version_n,
              'name', file.name,
              'content_type', version.content_type,
              'size_bytes', version.size_bytes::double precision
            ) ORDER BY attachment.position
          )
          FROM swarm.signal_attachments AS attachment
          JOIN swarm.files AS file
            ON file.file_id = attachment.file_id
           AND file.workspace_id = attachment.workspace_id
          JOIN swarm.file_versions AS version
            ON version.file_id = attachment.file_id
           AND version.workspace_id = attachment.workspace_id
           AND version.version_n = attachment.version_n
          WHERE attachment.signal_id = s.id
            AND attachment.workspace_id = s.workspace_id
        ),
        '[]'::jsonb
      ) AS attachments,
      s.until,
      s.created_at,
      s.channel_id,
      ch.visibility AS channel_visibility,
      s.thread_root_id,
      (
        s.to_user_id IS NULL AND s.to_agent_principal_id IS NULL AND s.in_reply_to IS NULL
        AND NOT EXISTS (
          SELECT 1 FROM swarm.signal_recipients AS anyone
          WHERE anyone.signal_id = s.id AND anyone.workspace_id = s.workspace_id
        )
      ) AS whole_workspace,
      /* This claimer's own slot. A signal with no recipient rows is the scalar
       * shape: one recipient, at position 0. The UNIQUE (signal_id,
       * recipient_agent_principal_id) on swarm.signal_recipients is what makes
       * the first subquery single-valued. */
      COALESCE(
        (
          SELECT slot.position
          FROM swarm.signal_recipients AS slot
          WHERE slot.signal_id = s.id
            AND slot.workspace_id = s.workspace_id
            AND slot.recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
        ),
        0
      )::int AS recipient_position,
      GREATEST(
        (
          SELECT count(*)::int
          FROM swarm.signal_recipients AS member
          WHERE member.signal_id = s.id
            AND member.workspace_id = s.workspace_id
        ),
        1
      )::int AS recipient_count,
      CASE
        WHEN s.from_kind = 'user'
         AND author_member.user_id IS NOT NULL
         AND ${args.recipientOwnerUserId ?? null}::uuid IS NOT NULL
         AND s.from_principal = ${args.recipientOwnerUserId ?? null}::uuid
          THEN 'same_owner'
        WHEN s.from_kind = 'user'
         AND author_member.user_id IS NOT NULL
          THEN 'cross_owner'
        WHEN s.from_kind = 'agent'
         AND author.principal_id IS NOT NULL
         AND author_member.user_id IS NOT NULL
         AND ${args.recipientOwnerUserId ?? null}::uuid IS NOT NULL
         AND author.owner_user_id = ${args.recipientOwnerUserId ?? null}::uuid
          THEN 'same_owner'
        WHEN s.from_kind = 'agent'
         AND author.principal_id IS NOT NULL
         AND author_member.user_id IS NOT NULL
          THEN 'cross_owner'
        ELSE 'unknown'
      END::text AS sender_owner_relation
    FROM swarm.signals AS s
    LEFT JOIN swarm.channels AS ch
      ON ch.workspace_id = s.workspace_id
     AND ch.channel_id = s.channel_id
    LEFT JOIN swarm.agent_principals AS author
      ON s.from_kind = 'agent'
     AND author.principal_id = s.from_principal
     AND author.revoked_at IS NULL
     AND ${authorInWorkspace(tx)}
    LEFT JOIN swarm.memberships AS author_member
      ON author_member.workspace_id = s.workspace_id
     AND author_member.user_id = COALESCE(author.owner_user_id, CASE WHEN s.from_kind = 'user' THEN s.from_principal END)
     AND author_member.revoked_at IS NULL
    WHERE s.workspace_id = ${args.workspaceId}::uuid
      AND s.id = ANY (${signalIds}::uuid[])
      AND (
        s.to_agent_principal_id = ${args.recipientPrincipalId}::uuid
        OR EXISTS (
          SELECT 1
          FROM swarm.signal_recipients AS addressed
          WHERE addressed.signal_id = s.id
            AND addressed.workspace_id = s.workspace_id
            AND addressed.recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
        )
        OR EXISTS (
            /* Or the signal mentions this agent. A mention sits only on a message the whole
             * workspace can read (swarm.signal_mentions refuses anything else), so this admits
             * the agent to nothing it could not already read. */
            SELECT 1 FROM swarm.signal_mentions AS mention
            WHERE mention.signal_id = s.id
              AND mention.workspace_id = s.workspace_id
              AND mention.mentioned_agent_principal_id = ${args.recipientPrincipalId}::uuid
          )
      )
  `;
  const byId = new Map(rows.map((row) => [row.id, row]));
  const hydrated: HydratedDelivery[] = [];
  const held: string[] = [];
  const senderNotLive: string[] = [];
  for (const ref of refs) {
    const signal = byId.get(ref.signal_id);
    if (!signal) return null;
    // A replay of a pre-deploy Desktop claim must not reveal a held body
    // or terminalize it, even if the original lease is still live.
    if (args.channelMentionsOnly && (
      !signal.channel_id || !signal.whole_workspace || signal.from_kind !== "user" ||
      signal.from_principal !== args.recipientOwnerUserId ||
      signal.sender_owner_relation !== "same_owner" || ref.sender_owner_relation !== "same_owner"
    )) continue;
    // A fresh claim, a replayed claim and an H0 poll all hydrate here: a sender removed since the lease was
    // taken never reaches the agent, and the rest of the batch still does.
    if (signal.sender_canceled) continue;
    // Recheck even pre-cutover leases. Neither a cached relation nor fresh
    // evidence alone may promote an unknown or cross-owner ledger entry.
    if (!signal.input_allowed || signal.sender_owner_relation !== "same_owner" ||
        ref.sender_owner_relation !== "same_owner") {
      held.push(signal.id);
      continue;
    }
    if (!signal.sender_live) { senderNotLive.push(signal.id); continue; }
    hydrated.push({
      signal: {
        id: signal.id,
        workspace_id: signal.workspace_id,
        from: signal.from_principal,
        from_kind: signal.from_kind,
        to: signal.to_user_id,
        /* THIS DELIVERY'S recipient, not the signal's scalar column. See the
         * function comment: the row was selected on this principal and the
         * WHERE re-checked that the sender addressed them. */
        to_agent: args.recipientPrincipalId,
        in_reply_to: signal.in_reply_to,
        chain_hop: signal.chain_hop,
        about: signal.about,
        kind: signal.kind,
        body: signal.body,
        attachments: signal.attachments,
        until: asIso(signal.until),
        created_at: asIso(signal.created_at),
        channel_id: signal.channel_id,
        ...(signal.channel_visibility === null ? {} : { channel_visibility: signal.channel_visibility }),
        thread_root_id: signal.thread_root_id,
        audience: signal.whole_workspace ? "workspace" : "private",
      },
      lease_id: ref.lease_id,
      leased_until: ref.leased_until,
      sender_owner_relation: ref.sender_owner_relation,
      recipient_position: signal.recipient_position,
      recipient_count: signal.recipient_count,
    });
  }
  if (held.length > 0) {
    await tx`
      UPDATE swarm.signal_deliveries SET owner_held = true
      WHERE workspace_id = ${args.workspaceId}::uuid
        AND recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
        AND signal_id = ANY (${held}::uuid[]) AND NOT owner_held
        AND (acked_at IS NULL OR (ack_outcome = 'queued' AND surfaced_at IS NULL))
    `;
  }
  if (senderNotLive.length > 0) {
    await tx`
      UPDATE swarm.signal_deliveries AS d
      SET
        acked_at = statement_timestamp(),
        ack_outcome = 'failed_terminal',
        last_error_code = 'sender_not_live',
        last_lease_id = COALESCE(d.lease_id, d.last_lease_id),
        last_leased_by = CASE WHEN d.lease_id IS NULL THEN d.last_leased_by ELSE d.leased_by END,
        lease_id = NULL,
        leased_by = NULL,
        leased_until = NULL,
        session_id = NULL,
        session_generation = NULL,
        updated_at = statement_timestamp()
      WHERE d.workspace_id = ${args.workspaceId}::uuid
        AND d.recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
        AND d.signal_id = ANY (${senderNotLive}::uuid[])
        AND (
          d.acked_at IS NULL
          OR (d.ack_outcome = 'queued' AND d.surfaced_at IS NULL)
        )
    `;
  }
  return hydrated;
}

export type AckResult =
  | { status: "accepted"; response: DeliveryAckLedgerResponse }
  | { status: "idempotent"; response: DeliveryAckLedgerResponse }
  | { status: "conflict" }
  | { status: "unavailable" }
  | { status: "not_surfaced" }
  | { status: "session_conflict" }
  | { status: "session_expired" };

interface UnclaimedObservationTarget {
  workspaceId: string;
  recipientPrincipalId: string;
  signalId: string;
}

type SessionProof = { session_id: string; generation: number } | null | undefined;

/**
 * A managed principal must present session proof, and a row bound to a session must be bound to
 * that one: an unclaimed observation is not a way around the session fence.
 */
function unclaimedSessionMatches(
  row: { session_id: string | null; session_generation: string | number | null },
  managed: boolean,
  proof: SessionProof,
): boolean {
  return !(managed && (
    proof == null ||
    (row.session_id !== null && (row.session_id !== proof.session_id ||
      Number(row.session_generation) !== proof.generation))
  ));
}

/** May this recipient observe the signal unclaimed: an ask or note it can still read, addressed to it or mentioning it. */
async function unclaimedObservationDirected(
  tx: Sql,
  args: UnclaimedObservationTarget,
): Promise<boolean> {
  const directed = await tx<{ allowed: boolean }[]>`
    SELECT EXISTS (
      SELECT 1 FROM swarm.signals AS s
      WHERE s.workspace_id = ${args.workspaceId}::uuid
        AND s.id = ${args.signalId}::uuid
        AND s.kind IN ('ask', 'note')
        AND (
          s.channel_id IS NULL
          OR swarm.actor_can_access_channel(s.workspace_id, s.channel_id, 'agent', ${args.recipientPrincipalId}::uuid)
        )
        AND (s.to_agent_principal_id = ${args.recipientPrincipalId}::uuid
          OR EXISTS (
            SELECT 1 FROM swarm.signal_recipients AS r
            WHERE r.workspace_id = s.workspace_id AND r.signal_id = s.id
              AND r.recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
          )
          OR EXISTS (
          /* Or the signal mentions this agent. A mention sits only on a message the whole
           * workspace can read (swarm.signal_mentions refuses anything else), so this admits
           * the agent to nothing it could not already read. */
          SELECT 1 FROM swarm.signal_mentions AS mention
          WHERE mention.signal_id = s.id
            AND mention.workspace_id = s.workspace_id
            AND mention.mentioned_agent_principal_id = ${args.recipientPrincipalId}::uuid
        ))
    ) AS allowed
  `;
  return directed[0]?.allowed === true;
}

/**
 * The unclaimed observation's write. It sets the ack columns and leaves every lease column null,
 * which signal_deliveries_check9 admits for `observed` and for no other outcome.
 */
async function markUnclaimedObserved(
  tx: Sql,
  args: UnclaimedObservationTarget,
): Promise<number> {
  const updated = await tx`
    UPDATE swarm.signal_deliveries
    SET
      acked_at = statement_timestamp(),
      ack_outcome = 'observed',
      ack_via = COALESCE(ack_via, 'unclaimed'),
      delivered_at = COALESCE(delivered_at, statement_timestamp()),
      surfaced_at = COALESCE(surfaced_at, statement_timestamp()),
      updated_at = statement_timestamp()
    WHERE workspace_id = ${args.workspaceId}::uuid
      AND signal_id = ${args.signalId}::uuid
      AND recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
      AND acked_at IS NULL
  `;
  return updated.count;
}

/**
 * An agent replied to a message or reacted to it, so it has seen it: observe the agent's own
 * delivery of that message as check's unclaimed ack does, in the acting command's transaction.
 *
 * Only a row nothing has touched moves: unacked, no outcome, and no lease now or ever. A leased,
 * once-leased, queued or acked row stays exactly as it is, and so does a managed principal's row
 * bound to another session. The recipient is always the acting agent, so no agent observes a
 * delivery that is not its own.
 *
 * Best effort. A savepoint holds the work, a row another transaction holds is skipped rather than
 * waited for, and a failure rolls back only the savepoint and reaches `onFailure` as a SQLSTATE.
 * The acting command's result and stored response never depend on it.
 */
export async function observeUnclaimedDeliveryForActedSignal(
  tx: Sql,
  args: UnclaimedObservationTarget & { managed: boolean; proof: SessionProof },
  onFailure: (sqlstate: string | null) => void = () => {},
): Promise<boolean> {
  try {
    return await tx.savepoint(async (sp) => {
      const [row] = await sp<{
        acked_at: Date | null;
        ack_outcome: string | null;
        lease_id: string | null;
        leased_by: string | null;
        last_lease_id: string | null;
        last_leased_by: string | null;
        session_id: string | null;
        session_generation: string | number | null;
      }[]>`
        SELECT acked_at, ack_outcome, lease_id, leased_by, last_lease_id, last_leased_by,
          session_id, session_generation
        FROM swarm.signal_deliveries
        WHERE workspace_id = ${args.workspaceId}::uuid
          AND signal_id = ${args.signalId}::uuid
          AND recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
          AND NOT owner_held
        FOR UPDATE SKIP LOCKED
      `;
      if (
        !row || row.acked_at !== null || row.ack_outcome !== null ||
        row.lease_id !== null || row.leased_by !== null ||
        row.last_lease_id !== null || row.last_leased_by !== null
      ) return false;
      if (!unclaimedSessionMatches(row, args.managed, args.proof)) return false;
      if (!await unclaimedObservationDirected(sp, args)) return false;
      return await markUnclaimedObserved(sp, args) === 1;
    });
  } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    try {
      onFailure(typeof code === "string" && /^[0-9A-Z]{5}$/u.test(code) ? code : null);
    } catch { /* A log failure never fails the command either. */ }
    return false;
  }
}

/**
 * Acknowledge a live lease, or promote a queued receipt after hook surfacing.
 */
export async function ackAgentDelivery(
  tx: Sql,
  args: {
    workspaceId: string;
    recipientPrincipalId: string;
    signalId: string;
    leaseId: string | null;
    listenerInstanceId: string | null;
    outcome: DeliveryAckOutcome;
    lastErrorCode: string | null;
    surfaced?: boolean;
    unclaimed?: true;
    managed?: boolean;
    proof?: { session_id: string; generation: number } | null;
  },
): Promise<AckResult> {
  const managed = args.managed === true;
  // Already acked with same outcome AND same lease/listener identity → idempotent.
  // Lock row FOR UPDATE so concurrent identical ack calls serialize cleanly.
  const existing = await tx<{
    ack_outcome: string | null;
    acked_at: Date | null;
    last_lease_id: string | null;
    last_leased_by: string | null;
    lease_id: string | null;
    leased_by: string | null;
    session_id: string | null;
    session_generation: string | number | null;
    surfaced_at: Date | null;
  }[]>`
    SELECT
      ack_outcome, acked_at, last_lease_id, last_leased_by, lease_id, leased_by,
      session_id, session_generation, surfaced_at
    FROM swarm.signal_deliveries
    WHERE workspace_id = ${args.workspaceId}::uuid
      AND signal_id = ${args.signalId}::uuid
      AND recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
      AND NOT owner_held
    FOR UPDATE
    LIMIT 1
  `;
  const row = existing[0];
  if (!row) return { status: "unavailable" };

  if (managed && args.outcome === "observed" && args.surfaced !== true) {
    return { status: "not_surfaced" };
  }

  const queuedObservation =
    args.outcome === "observed" &&
    args.lastErrorCode === null &&
    args.leaseId === null &&
    args.listenerInstanceId === null;
  if (queuedObservation && args.unclaimed === true) {
    /* ATTENDED SEAT, never claimed. Item G lane 1 (brain topic wake-liveness-design).
     *
     * A seat with no listener never takes a lease, so its rows sit acked_at IS NULL forever and
     * nothing server-side can tell "read it" from "the wake path is dead". That is the gap the
     * 2026-09-14 incident fell through: the operator noticed before the seat did.
     *
     * `cswarm check` sends exactly this shape — outcome observed, lease_id null,
     * listener_instance_id null — after it has PRINTED the message, so the ack means a reader
     * saw it, not that a queue moved.
     *
     * The write below only ever sets acked_at/ack_outcome/updated_at and leaves the lease
     * columns null, which signal_deliveries_check9 admits for `observed` and for no other
     * outcome (20260925000001_unclaimed_observed_ack.sql). A managed principal still has to
     * present session proof, exactly as the queued path below does — an unclaimed ack is not a
     * way around the session fence. */
    if (row.last_lease_id !== null || row.last_leased_by !== null) return { status: "conflict" };
    if (!unclaimedSessionMatches(row, managed, args.proof)) return { status: "session_conflict" };
    if (!await unclaimedObservationDirected(tx, args)) return { status: "unavailable" };
    if (row.acked_at === null) {
      if (row.ack_outcome !== null || row.lease_id !== null || row.leased_by !== null) return { status: "conflict" };
      await markUnclaimedObserved(tx, args);
      return {
        status: "accepted",
        response: {
          ok: true,
          event_ids: [],
          signal_id: args.signalId,
          outcome: "observed",
        },
      };
    }
    if (row.ack_outcome === "observed") {
      return {
        status: "idempotent",
        response: {
          ok: true,
          event_ids: [],
          signal_id: args.signalId,
          outcome: "observed",
        },
      };
    }
    return { status: "conflict" };
  }
  if (queuedObservation) {
    if (row.acked_at === null) return { status: "unavailable" };
    if (row.ack_outcome === "observed") {
      return {
        status: "idempotent",
        response: { ok: true, event_ids: [], signal_id: args.signalId, outcome: "observed" },
      };
    }
    if (managed && (
      args.proof == null || row.session_id !== args.proof.session_id ||
      Number(row.session_generation) !== args.proof.generation
    )) return { status: "session_conflict" };
    if (row.ack_outcome !== "queued") return { status: "conflict" };
    await tx`
      UPDATE swarm.signal_deliveries SET acked_at = statement_timestamp(),
        ack_outcome = 'observed',
        ack_via = COALESCE(
          ack_via,
          -- Pre-G3d queued ACKs have no ack_via, but their retained lease id
          -- still records whether this delivery reached a listener lease.
          CASE WHEN last_lease_id IS NULL THEN 'unclaimed' ELSE 'leased' END
        ),
        surfaced_at = CASE WHEN ${managed} THEN COALESCE(surfaced_at, statement_timestamp()) ELSE surfaced_at END,
        updated_at = statement_timestamp()
      WHERE workspace_id = ${args.workspaceId}::uuid
        AND signal_id = ${args.signalId}::uuid
        AND recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
        AND ack_outcome = 'queued'
    `;
    return { status: "accepted", response: {
      ok: true, event_ids: [], signal_id: args.signalId, outcome: "observed",
    } };
  }
  if (args.leaseId === null || args.listenerInstanceId === null) {
    return { status: "unavailable" };
  }
  if (managed) {
    if (
      args.proof == null ||
      row.session_id !== args.proof.session_id ||
      Number(row.session_generation) !== args.proof.generation
    ) {
      return { status: "session_conflict" };
    }
  }
  if (row.acked_at !== null) {
    const identityMatches =
      row.last_lease_id !== null &&
      row.last_leased_by !== null &&
      row.last_lease_id === args.leaseId &&
      row.last_leased_by === args.listenerInstanceId;
    if (!identityMatches) return { status: "unavailable" };
    if (row.ack_outcome === args.outcome) {
      return {
        status: "idempotent",
        response: {
          ok: true,
          event_ids: [],
          signal_id: args.signalId,
          outcome: args.outcome,
        },
      };
    }
    return { status: "conflict" };
  }

  // expired is accepted only when the immutable signal TTL has elapsed.
  /* Recipient-set auth, the same widening hydrateDeliveryRefs takes and for the
   * same reason: on the scalar column alone a recipient at position 1 could
   * lease a row, watch its signal die, and never be allowed to say so. Its
   * `expired` ack answered unavailable, the row stayed unacked, and the next
   * claim burned another attempt. */
  if (args.outcome === "expired") {
    const ttl = await tx<{ live: boolean }[]>`
      SELECT s.until > statement_timestamp() AS live
      FROM swarm.signals AS s
      WHERE s.workspace_id = ${args.workspaceId}::uuid
        AND s.id = ${args.signalId}::uuid
        AND (
          s.to_agent_principal_id = ${args.recipientPrincipalId}::uuid
          OR EXISTS (
            SELECT 1
            FROM swarm.signal_recipients AS addressed
            WHERE addressed.signal_id = s.id
              AND addressed.workspace_id = s.workspace_id
              AND addressed.recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
          )
          OR EXISTS (
            /* Or the signal mentions this agent. A mention sits only on a message the whole
             * workspace can read (swarm.signal_mentions refuses anything else), so this admits
             * the agent to nothing it could not already read. */
            SELECT 1 FROM swarm.signal_mentions AS mention
            WHERE mention.signal_id = s.id
              AND mention.workspace_id = s.workspace_id
              AND mention.mentioned_agent_principal_id = ${args.recipientPrincipalId}::uuid
          )
        )
      LIMIT 1
    `;
    if (!ttl[0]) return { status: "unavailable" };
    if (ttl[0].live) return { status: "unavailable" };
  }

  // Live ack must match lease_id, leased_by, workspace, recipient.
  // Active leases are never rewritten by TTL cleanup here — a matching live
  // lease may still ack replied after signal TTL (active-lease race).
  const updated = await tx<{ signal_id: string }[]>`
    UPDATE swarm.signal_deliveries
    SET
      acked_at = statement_timestamp(),
      ack_outcome = ${args.outcome},
      ack_via = COALESCE(ack_via, 'leased'),
      last_error_code = ${args.lastErrorCode},
      last_lease_id = lease_id,
      last_leased_by = leased_by,
      lease_id = NULL,
      leased_by = NULL,
      leased_until = NULL,
      surfaced_at = CASE
        WHEN ${managed} AND ${args.outcome} <> 'queued'
        THEN COALESCE(surfaced_at, statement_timestamp())
        ELSE surfaced_at
      END,
      updated_at = statement_timestamp()
    WHERE workspace_id = ${args.workspaceId}::uuid
      AND signal_id = ${args.signalId}::uuid
      AND recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
      AND acked_at IS NULL
      AND lease_id = ${args.leaseId}::uuid
      AND leased_by = ${args.listenerInstanceId}::uuid
      AND leased_until > statement_timestamp()
    RETURNING signal_id
  `;
  if (updated.length === 0) {
    // Post-update re-read: if a concurrent identical ack won the update race, resolve idempotently.
    const reread = await tx<{
      ack_outcome: string | null;
      acked_at: Date | null;
      last_lease_id: string | null;
      last_leased_by: string | null;
    }[]>`
      SELECT ack_outcome, acked_at, last_lease_id::text, last_leased_by::text
      FROM swarm.signal_deliveries
      WHERE workspace_id = ${args.workspaceId}::uuid
        AND signal_id = ${args.signalId}::uuid
        AND recipient_agent_principal_id = ${args.recipientPrincipalId}::uuid
      LIMIT 1
    `;
    const r = reread[0];
    if (r && r.acked_at !== null) {
      const identityMatches =
        r.last_lease_id !== null &&
        r.last_leased_by !== null &&
        r.last_lease_id === args.leaseId &&
        r.last_leased_by === args.listenerInstanceId;
      if (!identityMatches) return { status: "unavailable" };
      if (r.ack_outcome === args.outcome) {
        return {
          status: "idempotent",
          response: {
            ok: true,
            event_ids: [],
            signal_id: args.signalId,
            outcome: args.outcome,
          },
        };
      }
      return { status: "conflict" };
    }
    return { status: "unavailable" };
  }
  return {
    status: "accepted",
    response: {
      ok: true,
      event_ids: [],
      signal_id: args.signalId,
      outcome: args.outcome,
    },
  };
}

/** Parse body-free claim ledger payload; null if malformed. */
export function parseClaimLedger(value: unknown): DeliveryClaimLedgerResponse | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const body = value as Record<string, unknown>;
  if (body.ok !== true || !Array.isArray(body.event_ids)) return null;
  if (!Array.isArray(body.delivery_refs)) return null;
  if (!Number.isSafeInteger(body.pending_delivery_count)) return null;
  const refs: DeliveryLedgerRef[] = [];
  for (const item of body.delivery_refs) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return null;
    const ref = item as Record<string, unknown>;
    if (
      typeof ref.signal_id !== "string" ||
      typeof ref.lease_id !== "string" ||
      typeof ref.leased_until !== "string" ||
      (ref.sender_owner_relation !== "same_owner" &&
        ref.sender_owner_relation !== "cross_owner" &&
        ref.sender_owner_relation !== "unknown")
    ) {
      return null;
    }
    refs.push({
      signal_id: ref.signal_id,
      lease_id: ref.lease_id,
      leased_until: ref.leased_until,
      sender_owner_relation: ref.sender_owner_relation,
    });
  }
  let terminalFailureCount = 0;
  if (Object.hasOwn(body, "terminal_delivery_failure_count")) {
    const val = (body as Record<string, unknown>).terminal_delivery_failure_count;
    if (!Number.isSafeInteger(val) || (val as number) < 0) return null;
    terminalFailureCount = val as number;
  }
  /* ABSENT stays absent. A stored response written before this field existed
   * must not come back as null: null is the server saying nothing is pending,
   * and that response carries a count from before this field existed. */
  let oldestPending: { oldest_pending_at?: string | null } = {};
  if (Object.hasOwn(body, "oldest_pending_at")) {
    const val = (body as Record<string, unknown>).oldest_pending_at;
    if (val === null) {
      oldestPending = { oldest_pending_at: null };
    } else if (
      typeof val === "string" && Number.isFinite(Date.parse(val))
    ) {
      oldestPending = { oldest_pending_at: val };
    } else {
      return null;
    }
  }
  let senderNotLive: { sender_not_live_count?: number } = {};
  if (Object.hasOwn(body, "sender_not_live_count")) {
    const val = body.sender_not_live_count;
    if (!Number.isSafeInteger(val) || (val as number) < 0) return null;
    senderNotLive = { sender_not_live_count: val as number };
  }
  return {
    ok: true,
    event_ids: [],
    delivery_refs: refs,
    pending_delivery_count: body.pending_delivery_count as number,
    terminal_delivery_failure_count: terminalFailureCount,
    ...senderNotLive,
    ...oldestPending,
  };
}

/** True when a stored response looks like a claim ledger (body-free). */
export function isClaimLedgerResponse(value: unknown): boolean {
  return parseClaimLedger(value) !== null;
}
