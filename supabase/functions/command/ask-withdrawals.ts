/**
 * Sender ask withdrawal & replacement: dedicated command module
 * (kept separate from command/index.ts, modeled on waiting-dismissals.ts).
 * Exact sender authorization, open-ask checks, idempotency, locking, and
 * read-time Waiting/Archived propagation live in 20261125000001_ask_withdrawals.sql.
 */
import type postgres from "postgres";

type Sql = postgres.TransactionSql<Record<string, unknown>>;

export const ASK_WITHDRAWAL_COMMAND_KINDS = [
  "withdraw_ask",
] as const;
export type AskWithdrawalCommandKind = typeof ASK_WITHDRAWAL_COMMAND_KINDS[number];

export interface WithdrawAskCommand {
  kind: "withdraw_ask";
  signal_id: string;
}

export type AskWithdrawalParse =
  | { ok: true; command: WithdrawAskCommand }
  | { ok: false; status: 400; reason: string };

export type AskWithdrawalOutcome =
  | {
    ok: true;
    response: Record<string, unknown>;
  }
  | {
    ok: false;
    status: 400 | 403 | 404;
    error: string;
    message: string;
    reason: string;
  };

export const ASK_WITHDRAWAL_NOT_FOUND_BODY = {
  error: "not_found",
  message: "No open ask of yours has that id.",
} as const;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isAskWithdrawalCommandKind(kind: unknown): kind is AskWithdrawalCommandKind {
  return typeof kind === "string" &&
    (ASK_WITHDRAWAL_COMMAND_KINDS as readonly string[]).includes(kind);
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const own = Object.keys(value);
  return own.length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function isUuid(value: unknown): value is string {
  return typeof value === "string" && UUID_RE.test(value);
}

export function parseAskWithdrawalCommand(cmd: Record<string, unknown>): AskWithdrawalParse {
  if (!isAskWithdrawalCommandKind(cmd.kind)) {
    return { ok: false, status: 400, reason: "Unknown ask withdrawal command." };
  }
  if (!exactKeys(cmd, ["kind", "signal_id"])) {
    return {
      ok: false,
      status: 400,
      reason: "withdraw_ask takes signal_id only.",
    };
  }
  if (!isUuid(cmd.signal_id)) {
    return {
      ok: false,
      status: 400,
      reason: "signal_id must be the UUID of an open ask you sent.",
    };
  }
  return {
    ok: true,
    command: {
      kind: "withdraw_ask",
      signal_id: cmd.signal_id.toLowerCase(),
    },
  };
}

export async function applyWithdrawAsk(
  tx: Sql,
  workspaceId: string,
  actorKind: "user" | "agent",
  actorId: string,
  signalId: string,
  replacedBySignalId: string | null = null,
): Promise<AskWithdrawalOutcome> {
  const [row] = await tx<{ result: Record<string, unknown> }[]>`
    SELECT swarm.withdraw_ask(
      ${workspaceId}::uuid,
      ${actorKind},
      ${actorId}::uuid,
      ${signalId}::uuid,
      ${replacedBySignalId}::uuid
    ) AS result
  `;

  const result = row?.result ?? {};
  const status = typeof result.status === "string" ? result.status : "invalid_request";

  if (status === "ok") {
    return {
      ok: true,
      response: {
        signal_id: signalId.toLowerCase(),
        withdrawn: Boolean(result.withdrawn),
        ...(typeof result.created === "boolean" ? { created: result.created } : {}),
        ...(typeof result.withdrawn_at === "string" ? { withdrawn_at: result.withdrawn_at } : {}),
      },
    };
  }

  if (status === "not_found") {
    return {
      ok: false,
      status: 404,
      error: ASK_WITHDRAWAL_NOT_FOUND_BODY.error,
      message: ASK_WITHDRAWAL_NOT_FOUND_BODY.message,
      reason: "ask_not_found",
    };
  }

  if (status === "forbidden") {
    return {
      ok: false,
      status: 403,
      error: "forbidden",
      message: "You cannot withdraw asks in this workspace.",
      reason: "ask_withdrawal_forbidden",
    };
  }

  return {
    ok: false,
    status: 400,
    error: "invalid_request",
    message: "Invalid ask withdrawal parameters.",
    reason: "ask_withdrawal_invalid_request",
  };
}

/**
 * Reauthorize releasing a withdrawal or replacement receipt to the calling actor (C3).
 * Checks exact sender, live workspace authority, current placement access (C1), and that the
 * withdrawal row exists for this actor (matching expectedReplacedBySignalId when supplied).
 *
 * `requireOpenDeadline` makes the fresh-vs-replay deadline rule explicit:
 * - `true` (FRESH paths only: standalone withdraw_ask and both replacement forms, called after the
 *   final receipt, audit, spend write and credential fence): requires the old ask's `until` to
 *   still be in the future on the database clock (`clock_timestamp()`, not statement start time).
 * - `false` (REPLAY paths only): deliberately omits the deadline check so an authorized replay may
 *   still return the stored receipt of a withdrawal that committed in time after `until` passes.
 *
 * Returns null when authorized, or the uniform 404 body otherwise.
 */
export async function reauthorizeAskWithdrawalRelease(
  tx: Sql,
  workspaceId: string,
  actorKind: "user" | "agent",
  actorId: string,
  signalId: string,
  expectedReplacedBySignalId: string | null,
  requireOpenDeadline: boolean,
): Promise<{ status: 404; body: Record<string, unknown> } | null> {
  if (
    !UUID_RE.test(workspaceId) ||
    !UUID_RE.test(actorId) ||
    !UUID_RE.test(signalId) ||
    (expectedReplacedBySignalId !== null && !UUID_RE.test(expectedReplacedBySignalId))
  ) {
    return { status: 404, body: { ...ASK_WITHDRAWAL_NOT_FOUND_BODY } };
  }
  const [row] = await tx<{ allowed: boolean }[]>`
    SELECT swarm.ask_withdrawal_release_allowed(
      ${workspaceId}::uuid,
      ${actorKind},
      ${actorId}::uuid,
      ${signalId}::uuid,
      ${expectedReplacedBySignalId}::uuid,
      ${requireOpenDeadline}::boolean
    ) AS allowed
  `;
  if (row?.allowed === true) return null;
  return {
    status: 404,
    body: { ...ASK_WITHDRAWAL_NOT_FOUND_BODY },
  };
}

export interface AskReplacementPlacementRow {
  channel_id: string | null;
  channel_slug: string | null;
  channel_archived_at: Date | null;
  placement_ok: boolean;
}

/**
 * Load a replacement ask's channel metadata and placement authorization using only tables readable by
 * `swarm_command` (`swarm.signals`, `swarm.channels`) plus the SECURITY DEFINER predicate
 * `swarm.ask_sender_can_access_placement` (which inspects `swarm.conversation_signals` and
 * `swarm.conversations` as `swarm_admin`, preserving `swarm_command`'s zero direct SELECT on
 * conversation tables).
 */
export async function loadAskReplacementPlacement(
  tx: Sql,
  workspaceId: string,
  actorKind: "user" | "agent",
  actorId: string,
  newSignalId: string,
): Promise<AskReplacementPlacementRow | undefined> {
  if (
    !UUID_RE.test(workspaceId) ||
    !UUID_RE.test(actorId) ||
    !UUID_RE.test(newSignalId)
  ) {
    return undefined;
  }
  const [placed] = await tx<AskReplacementPlacementRow[]>`
    SELECT
      s.channel_id,
      ch.slug AS channel_slug,
      ch.archived_at AS channel_archived_at,
      swarm.ask_sender_can_access_placement(
        s.workspace_id,
        s.id,
        ${actorKind},
        ${actorId}::uuid
      ) AS placement_ok
    FROM swarm.signals AS s
    LEFT JOIN swarm.channels AS ch
      ON ch.workspace_id = s.workspace_id
     AND ch.channel_id = s.channel_id
    WHERE s.workspace_id = ${workspaceId}::uuid
      AND s.id = ${newSignalId}::uuid
      AND s.kind = 'ask'
    LIMIT 1
  `;
  return placed;
}

export interface AskWithdrawalReplayTarget {
  kind: "withdraw_ask" | "replacement";
  oldSignalId: string;
  newSignalId: string | null;
}

/**
 * Extract the bound old ask (and expected replacement signal id for post_signal / ask_choice
 * supersedes) from a command + stored idempotency response so replay reauthorization can verify
 * both the old ask withdrawal row and the new ask's destination.
 */
export function storedAskWithdrawalReplayTarget(
  kind: string,
  command: { readonly signal_id?: unknown; readonly supersedes?: unknown },
  storedResponse: Record<string, unknown>,
): AskWithdrawalReplayTarget | null {
  if (kind === "withdraw_ask") {
    const cmdSignalId = typeof command.signal_id === "string" && UUID_RE.test(command.signal_id)
      ? command.signal_id.toLowerCase()
      : null;
    const storedSignalId = typeof storedResponse.signal_id === "string" && UUID_RE.test(storedResponse.signal_id)
      ? storedResponse.signal_id.toLowerCase()
      : null;
    const oldSignalId = cmdSignalId ?? storedSignalId;
    if (oldSignalId === null) return null;
    if (cmdSignalId !== null && storedSignalId !== null && cmdSignalId !== storedSignalId) {
      return null;
    }
    return { kind: "withdraw_ask", oldSignalId, newSignalId: null };
  }
  if (kind === "post_signal" || kind === "ask_choice") {
    const cmdSupersedes = typeof command.supersedes === "string" && UUID_RE.test(command.supersedes)
      ? command.supersedes.toLowerCase()
      : null;
    const storedSuperseded = typeof storedResponse.superseded_signal_id === "string" &&
        UUID_RE.test(storedResponse.superseded_signal_id)
      ? storedResponse.superseded_signal_id.toLowerCase()
      : null;
    if (cmdSupersedes === null && storedSuperseded === null) return null;
    if (cmdSupersedes !== null && storedSuperseded !== null && cmdSupersedes !== storedSuperseded) {
      return { kind: "replacement", oldSignalId: cmdSupersedes, newSignalId: null };
    }
    const oldSignalId = cmdSupersedes ?? storedSuperseded!;
    const signalObj = storedResponse.signal !== null && typeof storedResponse.signal === "object"
      ? storedResponse.signal as Record<string, unknown>
      : null;
    const newSignalId = typeof signalObj?.id === "string" && UUID_RE.test(signalObj.id)
      ? signalObj.id.toLowerCase()
      : null;
    return { kind: "replacement", oldSignalId, newSignalId };
  }
  return null;
}

/**
 * Resolve distinct effective channel ids (canonical conversation's channel, falling back to
 * scalar channel_id) for withdrawal-related signal references via the narrow SECURITY DEFINER
 * resolver (swarm_command EXECUTE only; zero direct conversation-table grants). Takes no actor
 * and applies no access check so audit tags remain intact even after access loss.
 */
export async function resolveAskWithdrawalEffectiveChannelIds(
  tx: Sql,
  workspaceId: string,
  signalIds: readonly string[],
): Promise<string[] | undefined> {
  if (!UUID_RE.test(workspaceId)) return undefined;
  const validIds = [
    ...new Set(
      signalIds
        .filter((id): id is string => typeof id === "string" && UUID_RE.test(id))
        .map((id) => id.toLowerCase()),
    ),
  ];
  if (validIds.length === 0) return undefined;
  const rows = await tx<{ channel_id: string }[]>`
    SELECT channel_id
    FROM swarm.ask_withdrawal_effective_channel_ids(
      ${workspaceId}::uuid,
      ${validIds}::uuid[]
    )
  `;
  const ids = rows
    .map((row) => row.channel_id)
    .filter((id): id is string => typeof id === "string" && UUID_RE.test(id))
    .map((id) => id.toLowerCase());
  return ids.length > 0 ? ids : undefined;
}

/**
 * Preserve withdraw_ask and post_signal/ask_choice supersedes fields on idempotency replay.
 * Standalone withdraw_ask replay deliberately strips replaced_by_signal_id (including from
 * receipts stored before security review C3) so a standalone receipt never exposes a replacement ask id.
 */
export function askWithdrawalReplayFields(response: Record<string, unknown>): Record<string, unknown> {
  const fields: Record<string, unknown> = {};
  if (typeof response.superseded_signal_id === "string" && UUID_RE.test(response.superseded_signal_id)) {
    fields.superseded_signal_id = response.superseded_signal_id.toLowerCase();
  }
  if (typeof response.withdrawn === "boolean" && typeof response.signal_id === "string" && UUID_RE.test(response.signal_id)) {
    fields.signal_id = response.signal_id.toLowerCase();
    fields.withdrawn = response.withdrawn;
    if (typeof response.created === "boolean") fields.created = response.created;
    if (typeof response.withdrawn_at === "string") fields.withdrawn_at = response.withdrawn_at;
  }
  return fields;
}
