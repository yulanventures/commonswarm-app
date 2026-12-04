/**
 * Durable SQLite replay, idempotency, post-dispatch reconciliation, and monotonic
 * `control_key_epoch` store for Host Broker.
 *
 * Security invariants (AGENT-DM-PARITY-SECURITY.md §3.2.4):
 * - File mode `0600` inside Broker's `0700` state directory.
 * - `PRAGMA journal_mode = DELETE` (WAL off) and `PRAGMA synchronous = FULL`.
 * - Durable state machine per `(key_id, device_generation, command_id)`:
 *   1. Reserved as `"pending"` (`ok: false`) BEFORE invoking any Engine RPC, advancing
 *      `max_seen_seq` strictly monotonically.
 *   2. Marked `"completed"` (`ok: true`) ONLY AFTER Engine dispatch succeeds.
 *   3. Marked `"failed"` (`ok: false`, with retryability metadata) if Engine dispatch fails.
 * - Idempotent retry reconciliation:
 *   - Retries carrying the exact same `(binding_id, binding_epoch, command_id, command_kind,
 *     command_digest)` with either the same `client_seq` or a strictly newer `client_seq >
 *     max_seen_seq` (e.g. re-signed after a lost ACK or reconnect) return the recorded outcome
 *     (or re-attempt if a prior transient failure was recorded and `client_seq` advanced)
 *     instead of false-positive `replay_detected`.
 *   - Any mismatched binding/epoch/kind/digest or stale/replayed `(key_id, client_seq)` is
 *     strictly rejected with `replay_detected`.
 * - Persists `max_seen_control_key_epoch` monotonically across restarts to block ticket rollback.
 */
import { chmodSync, existsSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { constantTimeEqualHex } from "./crypto.js";
import { ensureBrokerStateDir } from "./policy.js";

export const IDEMPOTENCY_WINDOW_MS = 24 * 60 * 60 * 1000;

export type CommandDispatchStatus = "pending" | "completed" | "failed" | "ambiguous";

export interface RecordedCommandError {
  readonly ok: false;
  readonly status: "failed" | "ambiguous";
  readonly command_id: string;
  readonly code: string;
  readonly message: string;
  readonly httpStatus: number;
  readonly retryable: boolean;
  readonly ambiguous?: boolean;
}

export interface StoredCommandRecord {
  readonly keyId: string;
  readonly deviceGeneration: number;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly commandId: string;
  readonly commandKind: string;
  readonly clientSeq: number;
  readonly commandDigest: string;
  readonly status: CommandDispatchStatus;
  readonly acceptedAtMs: number;
  readonly ack: Record<string, unknown>;
}

export type ReplayCheckResult =
  | { readonly kind: "accepted_new" }
  | { readonly kind: "idempotent_hit"; readonly cachedAck: Record<string, unknown> }
  | { readonly kind: "idempotent_failed"; readonly cachedError: RecordedCommandError }
  | { readonly kind: "idempotent_ambiguous"; readonly cachedError: RecordedCommandError }
  | { readonly kind: "in_flight"; readonly commandId: string }
  | { readonly kind: "replay_detected"; readonly reason: string };

export type WakeDispatchStatus = "in_flight" | "completed" | "failed" | "ambiguous";

export interface StoredWakeDispatchRecord {
  readonly bindingId: string;
  readonly wakeId: string;
  readonly bindingEpoch: number;
  readonly engineCommandId: string;
  readonly chosenThreadId: string | null;
  readonly status: WakeDispatchStatus;
  readonly updatedAtMs: number;
  readonly result: Record<string, unknown>;
}

export type WakeDispatchReserveResult =
  | { readonly kind: "reserved" }
  | { readonly kind: "already_completed"; readonly record: StoredWakeDispatchRecord }
  | { readonly kind: "already_in_flight"; readonly record: StoredWakeDispatchRecord }
  | { readonly kind: "already_ambiguous"; readonly record: StoredWakeDispatchRecord };

interface WakeDispatchRow {
  readonly binding_id: string;
  readonly wake_id: string;
  readonly binding_epoch: number;
  readonly engine_command_id: string;
  readonly chosen_thread_id: string | null;
  readonly status: WakeDispatchStatus;
  readonly updated_at_ms: number;
  readonly result_json: string;
}

interface AcceptedCommandRow {
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly command_kind: string;
  readonly client_seq: number;
  readonly command_digest: string;
  readonly status: CommandDispatchStatus;
  readonly accepted_at_ms: number;
  readonly ack_json: string;
}

export class BrokerReplayStore {
  private readonly db: DatabaseSync;
  private closed = false;

  constructor(dbPath: string) {
    ensureBrokerStateDir(dirname(dbPath));
    this.db = new DatabaseSync(dbPath);
    if (process.platform !== "win32" && existsSync(dbPath)) {
      chmodSync(dbPath, 0o600);
    }
    this.db.exec(`
      PRAGMA journal_mode = DELETE;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS broker_meta (
        meta_key TEXT PRIMARY KEY,
        int_value INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS command_seq_state (
        key_id TEXT NOT NULL,
        device_generation INTEGER NOT NULL,
        max_seen_seq INTEGER NOT NULL,
        PRIMARY KEY (key_id, device_generation)
      );
      CREATE TABLE IF NOT EXISTS accepted_commands (
        key_id TEXT NOT NULL,
        device_generation INTEGER NOT NULL,
        binding_id TEXT NOT NULL DEFAULT '',
        binding_epoch INTEGER NOT NULL DEFAULT 0,
        command_id TEXT NOT NULL,
        command_kind TEXT NOT NULL DEFAULT '',
        client_seq INTEGER NOT NULL,
        command_digest TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'completed',
        accepted_at_ms INTEGER NOT NULL,
        ack_json TEXT NOT NULL,
        PRIMARY KEY (key_id, device_generation, command_id)
      );
      CREATE TABLE IF NOT EXISTS wake_dispatches (
        binding_id TEXT NOT NULL,
        wake_id TEXT NOT NULL,
        binding_epoch INTEGER NOT NULL,
        engine_command_id TEXT NOT NULL,
        chosen_thread_id TEXT,
        status TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        result_json TEXT NOT NULL,
        PRIMARY KEY (binding_id, wake_id)
      );
      CREATE TABLE IF NOT EXISTS untrusted_turn_provenance (
        binding_id TEXT NOT NULL,
        thread_id TEXT NOT NULL,
        active INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        PRIMARY KEY (binding_id, thread_id)
      );
      CREATE TABLE IF NOT EXISTS fenced_bindings (
        binding_id TEXT PRIMARY KEY,
        reason TEXT NOT NULL,
        fenced_at_ms INTEGER NOT NULL
      );
    `);
    this.migrateAcceptedCommandsColumns();
    this.recoverOrphanedInFlightWakes();
    if (process.platform !== "win32" && existsSync(dbPath)) {
      chmodSync(dbPath, 0o600);
    }
  }

  /**
   * Any `wake_dispatches` row left in `in_flight` from a prior crashed Broker process can no
   * longer complete in this process. Transition it to `ambiguous` on boot so duplicate
   * suppression remains enforced while `reconcile_wake_turn` surfaces a terminal reconciliation
   * outcome instead of leaving Bridge polling `in_flight` indefinitely.
   */
  private recoverOrphanedInFlightWakes(): void {
    this.db
      .prepare(
        `UPDATE wake_dispatches
            SET status = 'ambiguous',
                updated_at_ms = ?,
                result_json = ?
          WHERE status = 'in_flight'`,
      )
      .run(
        Date.now(),
        JSON.stringify({
          ok: false,
          code: "broker_restarted_in_flight",
          message: "Host Broker restarted while wake dispatch was in flight.",
        }),
      );
  }

  private migrateAcceptedCommandsColumns(): void {
    const columns = this.db.prepare("PRAGMA table_info(accepted_commands)").all() as Array<{ name?: string }>;
    const existing = new Set(columns.map((c) => c.name));
    if (!existing.has("binding_id")) {
      this.db.exec("ALTER TABLE accepted_commands ADD COLUMN binding_id TEXT NOT NULL DEFAULT ''");
    }
    if (!existing.has("binding_epoch")) {
      this.db.exec("ALTER TABLE accepted_commands ADD COLUMN binding_epoch INTEGER NOT NULL DEFAULT 0");
    }
    if (!existing.has("command_kind")) {
      this.db.exec("ALTER TABLE accepted_commands ADD COLUMN command_kind TEXT NOT NULL DEFAULT ''");
    }
    if (!existing.has("status")) {
      this.db.exec("ALTER TABLE accepted_commands ADD COLUMN status TEXT NOT NULL DEFAULT 'completed'");
    }
  }

  getMaxSeenControlKeyEpoch(): number {
    const row = this.db
      .prepare("SELECT int_value FROM broker_meta WHERE meta_key = 'max_seen_control_key_epoch'")
      .get() as { int_value?: number } | undefined;
    return typeof row?.int_value === "number" ? row.int_value : 0;
  }

  /**
   * Enforce monotonic `control_key_epoch`. Returns false on rollback attempt.
   */
  advanceControlKeyEpoch(epoch: number): boolean {
    if (!Number.isSafeInteger(epoch) || epoch < 1) return false;
    const current = this.getMaxSeenControlKeyEpoch();
    if (epoch < current) return false;
    if (epoch > current) {
      this.db
        .prepare(
          "INSERT INTO broker_meta (meta_key, int_value) VALUES ('max_seen_control_key_epoch', ?) ON CONFLICT(meta_key) DO UPDATE SET int_value = excluded.int_value",
        )
        .run(epoch);
    }
    return true;
  }

  /**
   * Transactionally check idempotency/monotonicity and durably reserve a command as `"pending"`
   * BEFORE the Engine RPC executes.
   */
  checkAndReserveCommand(params: {
    readonly keyId: string;
    readonly deviceGeneration: number;
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly commandId: string;
    readonly commandKind: string;
    readonly clientSeq: number;
    readonly commandDigest: string;
    readonly nowMs: number;
  }): ReplayCheckResult {
    const {
      keyId,
      deviceGeneration,
      bindingId,
      bindingEpoch,
      commandId,
      commandKind,
      clientSeq,
      commandDigest,
      nowMs,
    } = params;
    if (!Number.isSafeInteger(clientSeq) || clientSeq < 1) {
      return { kind: "replay_detected", reason: "client_seq must be a positive integer." };
    }

    this.db.exec("BEGIN IMMEDIATE");
    try {
      // Purge expired idempotency rows older than 24 hours.
      const cutoff = nowMs - IDEMPOTENCY_WINDOW_MS;
      this.db.prepare("DELETE FROM accepted_commands WHERE accepted_at_ms < ?").run(cutoff);

      const seqRow = this.db
        .prepare("SELECT max_seen_seq FROM command_seq_state WHERE key_id = ? AND device_generation = ?")
        .get(keyId, deviceGeneration) as { max_seen_seq: number } | undefined;
      const maxSeenSeq = seqRow?.max_seen_seq ?? 0;

      const existing = this.db
        .prepare(
          `SELECT binding_id, binding_epoch, command_kind, client_seq, command_digest, status, accepted_at_ms, ack_json
             FROM accepted_commands
            WHERE key_id = ? AND device_generation = ? AND command_id = ?`,
        )
        .get(keyId, deviceGeneration, commandId) as AcceptedCommandRow | undefined;

      if (existing) {
        const sameTuple =
          existing.binding_id === bindingId &&
          existing.binding_epoch === bindingEpoch &&
          existing.command_kind === commandKind &&
          constantTimeEqualHex(existing.command_digest, commandDigest);

        if (!sameTuple) {
          this.db.exec("COMMIT");
          return {
            kind: "replay_detected",
            reason: "command_id already used with a different binding, epoch, kind, or payload_digest.",
          };
        }

        const sameSeq = existing.client_seq === clientSeq;
        const newerSeq = clientSeq > maxSeenSeq;
        if (!sameSeq && !newerSeq) {
          this.db.exec("COMMIT");
          return {
            kind: "replay_detected",
            reason: `stale client_seq (${clientSeq}) for command_id "${commandId}" (max_seen_seq=${maxSeenSeq}).`,
          };
        }

        if (newerSeq) {
          this.db
            .prepare(
              "INSERT INTO command_seq_state (key_id, device_generation, max_seen_seq) VALUES (?, ?, ?) ON CONFLICT(key_id, device_generation) DO UPDATE SET max_seen_seq = excluded.max_seen_seq",
            )
            .run(keyId, deviceGeneration, clientSeq);
        }

        if (existing.status === "completed") {
          if (newerSeq) {
            this.db
              .prepare(
                "UPDATE accepted_commands SET client_seq = ? WHERE key_id = ? AND device_generation = ? AND command_id = ?",
              )
              .run(clientSeq, keyId, deviceGeneration, commandId);
          }
          this.db.exec("COMMIT");
          return {
            kind: "idempotent_hit",
            cachedAck: JSON.parse(existing.ack_json) as Record<string, unknown>,
          };
        }

        if (existing.status === "pending") {
          this.db.exec("COMMIT");
          return { kind: "in_flight", commandId };
        }

        // Ambiguous post-send outcomes (timeout, dropped reply, socket close) MUST remain
        // strictly fenced: never flip back to "pending" or re-dispatch a potential duplicate effect.
        if (existing.status === "ambiguous") {
          const recordedAmbiguous = JSON.parse(existing.ack_json) as RecordedCommandError;
          if (newerSeq) {
            this.db
              .prepare(
                "UPDATE accepted_commands SET client_seq = ? WHERE key_id = ? AND device_generation = ? AND command_id = ?",
              )
              .run(clientSeq, keyId, deviceGeneration, commandId);
          }
          this.db.exec("COMMIT");
          return {
            kind: "idempotent_ambiguous",
            cachedError: recordedAmbiguous,
          };
        }

        // existing.status === "failed": ONLY definitely-unapplied transient rejections (never
        // ambiguous transport timeouts/closes) may re-attempt when the client advances client_seq.
        const recordedFailure = JSON.parse(existing.ack_json) as RecordedCommandError;
        if (newerSeq && recordedFailure.retryable === true && recordedFailure.ambiguous !== true) {
          const pendingAck = JSON.stringify({
            ok: false,
            status: "pending",
            command_id: commandId,
          });
          this.db
            .prepare(
              `UPDATE accepted_commands
                  SET client_seq = ?, status = 'pending', accepted_at_ms = ?, ack_json = ?
                WHERE key_id = ? AND device_generation = ? AND command_id = ?`,
            )
            .run(clientSeq, nowMs, pendingAck, keyId, deviceGeneration, commandId);
          this.db.exec("COMMIT");
          return { kind: "accepted_new" };
        }

        if (newerSeq) {
          this.db
            .prepare(
              "UPDATE accepted_commands SET client_seq = ? WHERE key_id = ? AND device_generation = ? AND command_id = ?",
            )
            .run(clientSeq, keyId, deviceGeneration, commandId);
        }
        this.db.exec("COMMIT");
        return {
          kind: "idempotent_failed",
          cachedError: recordedFailure,
        };
      }

      if (clientSeq <= maxSeenSeq) {
        this.db.exec("COMMIT");
        return {
          kind: "replay_detected",
          reason: `client_seq (${clientSeq}) must be strictly greater than max_seen_seq (${maxSeenSeq}).`,
        };
      }

      this.db
        .prepare(
          "INSERT INTO command_seq_state (key_id, device_generation, max_seen_seq) VALUES (?, ?, ?) ON CONFLICT(key_id, device_generation) DO UPDATE SET max_seen_seq = excluded.max_seen_seq",
        )
        .run(keyId, deviceGeneration, clientSeq);

      const pendingAck = JSON.stringify({
        ok: false,
        status: "pending",
        command_id: commandId,
      });
      this.db
        .prepare(
          `INSERT INTO accepted_commands (
             key_id, device_generation, binding_id, binding_epoch, command_id,
             command_kind, client_seq, command_digest, status, accepted_at_ms, ack_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
        )
        .run(
          keyId,
          deviceGeneration,
          bindingId,
          bindingEpoch,
          commandId,
          commandKind,
          clientSeq,
          commandDigest,
          nowMs,
          pendingAck,
        );

      this.db.exec("COMMIT");
      return { kind: "accepted_new" };
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  /**
   * Mark a reserved command `"completed"` (`ok: true`) ONLY AFTER Engine dispatch succeeds.
   */
  recordCommandCompleted(params: {
    readonly keyId: string;
    readonly deviceGeneration: number;
    readonly commandId: string;
    readonly ack: Record<string, unknown>;
  }): void {
    this.db
      .prepare(
        "UPDATE accepted_commands SET status = 'completed', ack_json = ? WHERE key_id = ? AND device_generation = ? AND command_id = ?",
      )
      .run(JSON.stringify(params.ack), params.keyId, params.deviceGeneration, params.commandId);
  }

  /**
   * Mark a reserved command `"failed"` after a definite, non-applied Engine rejection or
   * pre-send validation failure so retryable explicit rejections can be distinguished cleanly.
   */
  recordCommandFailure(params: {
    readonly keyId: string;
    readonly deviceGeneration: number;
    readonly commandId: string;
    readonly error: RecordedCommandError;
  }): void {
    this.db
      .prepare(
        "UPDATE accepted_commands SET status = 'failed', ack_json = ? WHERE key_id = ? AND device_generation = ? AND command_id = ?",
      )
      .run(JSON.stringify(params.error), params.keyId, params.deviceGeneration, params.commandId);
  }

  /**
   * Fence a reserved command as `"ambiguous"` when the request was transmitted to the Engine
   * and its outcome is unknown (e.g. RPC timeout, dropped reply, or WebSocket close).
   * Once fenced, retries for the same `command_id` never re-dispatch blindly to the Engine.
   */
  recordCommandAmbiguous(params: {
    readonly keyId: string;
    readonly deviceGeneration: number;
    readonly commandId: string;
    readonly error: RecordedCommandError;
  }): void {
    const fencedError: RecordedCommandError = {
      ...params.error,
      status: "ambiguous",
      retryable: false,
      ambiguous: true,
    };
    this.db
      .prepare(
        "UPDATE accepted_commands SET status = 'ambiguous', ack_json = ? WHERE key_id = ? AND device_generation = ? AND command_id = ?",
      )
      .run(JSON.stringify(fencedError), params.keyId, params.deviceGeneration, params.commandId);
  }

  /** Backwards-compatible alias for `recordCommandCompleted`. */
  recordCommandAck(params: {
    readonly keyId: string;
    readonly deviceGeneration: number;
    readonly commandId: string;
    readonly ack: Record<string, unknown>;
  }): void {
    this.recordCommandCompleted(params);
  }

  /** Read the durable record for `(key_id, device_generation, command_id)`. */
  getCommandRecord(params: {
    readonly keyId: string;
    readonly deviceGeneration: number;
    readonly commandId: string;
  }): StoredCommandRecord | null {
    const row = this.db
      .prepare(
        `SELECT binding_id, binding_epoch, command_kind, client_seq, command_digest, status, accepted_at_ms, ack_json
           FROM accepted_commands
          WHERE key_id = ? AND device_generation = ? AND command_id = ?`,
      )
      .get(params.keyId, params.deviceGeneration, params.commandId) as AcceptedCommandRow | undefined;
    if (!row) return null;
    return {
      keyId: params.keyId,
      deviceGeneration: params.deviceGeneration,
      bindingId: row.binding_id,
      bindingEpoch: row.binding_epoch,
      commandId: params.commandId,
      commandKind: row.command_kind,
      clientSeq: row.client_seq,
      commandDigest: row.command_digest,
      status: row.status,
      acceptedAtMs: row.accepted_at_ms,
      ack: JSON.parse(row.ack_json) as Record<string, unknown>,
    };
  }

  /** Durable wake dispatch reservation keyed by `(binding_id, wake_id)`. */
  reserveWakeDispatch(params: {
    readonly bindingId: string;
    readonly wakeId: string;
    readonly bindingEpoch: number;
    readonly engineCommandId: string;
    readonly chosenThreadId: string | null;
    readonly nowMs: number;
  }): WakeDispatchReserveResult {
    const existing = this.getWakeDispatch(params.bindingId, params.wakeId);
    if (existing) {
      if (existing.status === "completed") {
        return { kind: "already_completed", record: existing };
      }
      if (existing.status === "in_flight") {
        return { kind: "already_in_flight", record: existing };
      }
      if (existing.status === "ambiguous") {
        return { kind: "already_ambiguous", record: existing };
      }
      // Prior deterministic failure may be explicitly retried only with fresh attempt update.
      this.db
        .prepare(
          `UPDATE wake_dispatches
              SET binding_epoch = ?, engine_command_id = ?, chosen_thread_id = ?, status = 'in_flight', updated_at_ms = ?, result_json = '{}'
            WHERE binding_id = ? AND wake_id = ?`,
        )
        .run(
          params.bindingEpoch,
          params.engineCommandId,
          params.chosenThreadId,
          params.nowMs,
          params.bindingId,
          params.wakeId,
        );
      return { kind: "reserved" };
    }
    this.db
      .prepare(
        `INSERT INTO wake_dispatches (binding_id, wake_id, binding_epoch, engine_command_id, chosen_thread_id, status, updated_at_ms, result_json)
         VALUES (?, ?, ?, ?, ?, 'in_flight', ?, '{}')`,
      )
      .run(
        params.bindingId,
        params.wakeId,
        params.bindingEpoch,
        params.engineCommandId,
        params.chosenThreadId,
        params.nowMs,
      );
    return { kind: "reserved" };
  }

  completeWakeDispatch(params: {
    readonly bindingId: string;
    readonly wakeId: string;
    readonly chosenThreadId: string | null;
    readonly result: Record<string, unknown>;
    readonly nowMs: number;
  }): void {
    this.db
      .prepare(
        `UPDATE wake_dispatches
            SET status = 'completed', chosen_thread_id = ?, updated_at_ms = ?, result_json = ?
          WHERE binding_id = ? AND wake_id = ?`,
      )
      .run(
        params.chosenThreadId,
        params.nowMs,
        JSON.stringify(params.result),
        params.bindingId,
        params.wakeId,
      );
  }

  failWakeDispatch(params: {
    readonly bindingId: string;
    readonly wakeId: string;
    readonly status: "failed" | "ambiguous";
    readonly errorResult: Record<string, unknown>;
    readonly nowMs: number;
  }): void {
    this.db
      .prepare(
        `UPDATE wake_dispatches
            SET status = ?, updated_at_ms = ?, result_json = ?
          WHERE binding_id = ? AND wake_id = ?`,
      )
      .run(
        params.status,
        params.nowMs,
        JSON.stringify(params.errorResult),
        params.bindingId,
        params.wakeId,
      );
  }

  getWakeDispatch(bindingId: string, wakeId: string): StoredWakeDispatchRecord | null {
    const row = this.db
      .prepare(
        `SELECT binding_id, wake_id, binding_epoch, engine_command_id, chosen_thread_id, status, updated_at_ms, result_json
           FROM wake_dispatches
          WHERE binding_id = ? AND wake_id = ?`,
      )
      .get(bindingId, wakeId) as WakeDispatchRow | undefined;
    if (!row) return null;
    return {
      bindingId: row.binding_id,
      wakeId: row.wake_id,
      bindingEpoch: row.binding_epoch,
      engineCommandId: row.engine_command_id,
      chosenThreadId: row.chosen_thread_id,
      status: row.status,
      updatedAtMs: row.updated_at_ms,
      result: JSON.parse(row.result_json) as Record<string, unknown>,
    };
  }

  listWakeThreadIdsForBinding(bindingId: string): string[] {
    const rows = this.db
      .prepare(
        `SELECT DISTINCT chosen_thread_id
           FROM wake_dispatches
          WHERE binding_id = ? AND chosen_thread_id IS NOT NULL AND chosen_thread_id != ''`,
      )
      .all(bindingId) as Array<{ chosen_thread_id?: string }>;
    return rows
      .map((r) => (typeof r.chosen_thread_id === "string" ? r.chosen_thread_id : ""))
      .filter((id) => id.length > 0);
  }

  listUnresolvedWakeDispatchesForBinding(bindingId: string): StoredWakeDispatchRecord[] {
    const rows = this.db
      .prepare(
        `SELECT binding_id, wake_id, binding_epoch, engine_command_id, chosen_thread_id, status, updated_at_ms, result_json
           FROM wake_dispatches
          WHERE binding_id = ?
            AND status IN ('in_flight', 'ambiguous')
            AND (chosen_thread_id IS NULL OR chosen_thread_id = '')`,
      )
      .all(bindingId) as unknown as WakeDispatchRow[];
    return rows.map((row) => ({
      bindingId: row.binding_id,
      wakeId: row.wake_id,
      bindingEpoch: row.binding_epoch,
      engineCommandId: row.engine_command_id,
      chosenThreadId: row.chosen_thread_id,
      status: row.status,
      updatedAtMs: row.updated_at_ms,
      result: JSON.parse(row.result_json) as Record<string, unknown>,
    }));
  }

  markBindingFenced(bindingId: string, reason: string, nowMs: number): void {
    if (!bindingId) return;
    this.db
      .prepare(
        `INSERT INTO fenced_bindings (binding_id, reason, fenced_at_ms)
         VALUES (?, ?, ?)
         ON CONFLICT (binding_id) DO UPDATE SET
           reason = excluded.reason,
           fenced_at_ms = excluded.fenced_at_ms`,
      )
      .run(bindingId, reason, nowMs);
  }

  clearBindingFenced(bindingId: string): void {
    if (!bindingId) return;
    this.db.prepare(`DELETE FROM fenced_bindings WHERE binding_id = ?`).run(bindingId);
  }

  isBindingFenced(bindingId: string): boolean {
    if (!bindingId) return false;
    const row = this.db
      .prepare(`SELECT 1 AS hit FROM fenced_bindings WHERE binding_id = ? LIMIT 1`)
      .get(bindingId) as { hit?: number } | undefined;
    return row?.hit === 1;
  }

  setUntrustedTurnActive(bindingId: string, threadId: string, active: boolean, nowMs: number): void {
    if (!bindingId || !threadId) return;
    this.db
      .prepare(
        `INSERT INTO untrusted_turn_provenance (binding_id, thread_id, active, updated_at_ms)
         VALUES (?, ?, ?, ?)
         ON CONFLICT (binding_id, thread_id) DO UPDATE SET
           active = excluded.active,
           updated_at_ms = excluded.updated_at_ms`,
      )
      .run(bindingId, threadId, active ? 1 : 0, nowMs);
  }

  isUntrustedTurnActive(bindingId: string, threadId: string): boolean {
    if (!bindingId || !threadId) return false;
    const row = this.db
      .prepare(
        `SELECT active
           FROM untrusted_turn_provenance
          WHERE binding_id = ? AND thread_id = ?`,
      )
      .get(bindingId, threadId) as { active?: number } | undefined;
    return row?.active === 1;
  }

  isUntrustedTurnActiveByThread(threadId: string): boolean {
    if (!threadId) return false;
    const row = this.db
      .prepare(
        `SELECT 1 AS hit
           FROM untrusted_turn_provenance
          WHERE thread_id = ? AND active = 1
          LIMIT 1`,
      )
      .get(threadId) as { hit?: number } | undefined;
    return row?.hit === 1;
  }

  clearUntrustedTurnForThread(threadId: string, nowMs: number): void {
    if (!threadId) return;
    this.db
      .prepare(
        `UPDATE untrusted_turn_provenance
            SET active = 0, updated_at_ms = ?
          WHERE thread_id = ?`,
      )
      .run(nowMs, threadId);
  }

  clearUntrustedTurnsForBinding(bindingId: string): void {
    if (!bindingId) return;
    this.db.prepare("DELETE FROM untrusted_turn_provenance WHERE binding_id = ?").run(bindingId);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
}
