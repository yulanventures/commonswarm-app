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
import { isRuntimeMode, type RuntimeMode } from "../engine-adapter/types.js";
import { constantTimeEqualHex } from "./crypto.js";
import { ensureBrokerStateDir } from "./policy.js";

export function normalizeEngineThreadId(threadId: string): string {
  return threadId.trim();
}

export const IDEMPOTENCY_WINDOW_MS = 24 * 60 * 60 * 1000;
export const MAX_PENDING_LAUNCH_AUTHORIZATIONS = 256;

export interface StoredChannelWakeJob {
  thread_id: string;
  binding_id: string;
  binding_epoch: number;
  device_generation: number;
  principal_id: string;
  workspace_id: string;
  signal_id: string;
  channel_id: string;
}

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

export interface OwnerThreadHost {
  readonly ownerUserId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
}

export interface OwnerThreadProject {
  readonly project_id: string;
  readonly canonical_root: string;
}

export interface StoredLaunchAuthorization {
  readonly launchToken: string;
  readonly threadId: string;
  readonly ownerKeyId: string;
  readonly deviceGeneration: number;
  readonly launchCommandId: string;
  readonly projectId: string;
  readonly provider: string;
  readonly canonicalCwd: string;
  readonly workspaceStrategyType: "root" | "existing_worktree" | "worktree";
  readonly verifiedRepoPaths: readonly string[];
  readonly ownerRuntimeMode?: RuntimeMode;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
  readonly reservedByCommandId: string | null;
  readonly reservedBindingId: string | null;
  readonly consumedByCommandId: string | null;
  readonly consumedAtMs: number | null;
}

export type ConsumeLaunchAuthorizationResult =
  | { readonly ok: true; readonly record: StoredLaunchAuthorization }
  | {
      readonly ok: false;
      readonly code:
        | "launch_auth_invalid_or_expired"
        | "launch_auth_already_used"
        | "launch_auth_thread_mismatch"
        | "launch_auth_key_mismatch"
        | "launch_auth_device_mismatch";
      readonly reason: string;
      readonly httpStatus: number;
    };

interface LaunchAuthorizationRow {
  readonly launch_token: string;
  readonly thread_id: string;
  readonly owner_key_id: string;
  readonly device_generation: number;
  readonly launch_command_id: string;
  readonly project_id: string;
  readonly provider: string;
  readonly canonical_cwd: string;
  readonly workspace_strategy_type: string;
  readonly verified_repo_paths_json: string;
  readonly owner_runtime_mode: string | null;
  readonly created_at_ms: number;
  readonly expires_at_ms: number;
  readonly reserved_by_command_id: string | null;
  readonly reserved_binding_id: string | null;
  readonly consumed_by_command_id: string | null;
  readonly consumed_at_ms: number | null;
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
      CREATE TABLE IF NOT EXISTS channel_exposed_threads (
        thread_id TEXT PRIMARY KEY, binding_id TEXT NOT NULL, exposed_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS channel_wake_threads (
        thread_id TEXT PRIMARY KEY, binding_id TEXT NOT NULL, binding_epoch INTEGER NOT NULL,
        device_generation INTEGER NOT NULL, principal_id TEXT NOT NULL, workspace_id TEXT NOT NULL,
        signal_id TEXT NOT NULL, channel_id TEXT NOT NULL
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
      CREATE TABLE IF NOT EXISTS stock_side_chats (
        thread_id TEXT PRIMARY KEY,
        binding_id TEXT NOT NULL,
        source_thread_id TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS stock_side_chats_binding ON stock_side_chats (binding_id);
      CREATE TABLE IF NOT EXISTS fenced_bindings (
        binding_id TEXT PRIMARY KEY,
        reason TEXT NOT NULL,
        fenced_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS owner_private_threads (
        thread_id TEXT PRIMARY KEY,
        owner_user_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_generation INTEGER NOT NULL,
        project_id TEXT NOT NULL,
        canonical_root TEXT NOT NULL,
        retired INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS pending_launch_authorizations (
        launch_token TEXT PRIMARY KEY,
        thread_id TEXT NOT NULL UNIQUE,
        owner_key_id TEXT NOT NULL,
        device_generation INTEGER NOT NULL,
        launch_command_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        canonical_cwd TEXT NOT NULL,
        workspace_strategy_type TEXT NOT NULL,
        verified_repo_paths_json TEXT NOT NULL,
        owner_runtime_mode TEXT,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        reserved_by_command_id TEXT,
        reserved_binding_id TEXT,
        consumed_by_command_id TEXT,
        consumed_at_ms INTEGER
      );
    `);
    this.migrateAcceptedCommandsColumns();
    this.migrateLaunchAuthorizationColumns();
    this.recoverOrphanedInFlightWakes();
    this.recoverOrphanedPendingBindingBinds();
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

  private migrateLaunchAuthorizationColumns(): void {
    const columns = this.db
      .prepare("PRAGMA table_info(pending_launch_authorizations)")
      .all() as Array<{ name?: string }>;
    const existing = new Set(columns.map((c) => c.name));
    if (!existing.has("owner_runtime_mode")) {
      this.db.exec("ALTER TABLE pending_launch_authorizations ADD COLUMN owner_runtime_mode TEXT");
    }
    if (!existing.has("reserved_by_command_id")) {
      this.db.exec("ALTER TABLE pending_launch_authorizations ADD COLUMN reserved_by_command_id TEXT");
    }
    if (!existing.has("reserved_binding_id")) {
      this.db.exec("ALTER TABLE pending_launch_authorizations ADD COLUMN reserved_binding_id TEXT");
    }
  }

  /**
   * Return the set of binding IDs that were reserved for `binding.bind` prior to `bindings.json`
   * persistence but have NOT yet completed their atomic SQLite receipt commit. On boot, HostBroker
   * quarantines these staged rows out of live `localBindings`/`runtimeStates` until exact-command
   * recovery finalizes them.
   */
  listUnfinalizedReservedBindingIds(): ReadonlySet<string> {
    const rows = this.db
      .prepare(
        `SELECT reserved_binding_id
           FROM pending_launch_authorizations
          WHERE reserved_by_command_id IS NOT NULL
            AND reserved_binding_id IS NOT NULL
            AND consumed_by_command_id IS NULL`,
      )
      .all() as Array<{ reserved_binding_id?: string | null }>;
    const out = new Set<string>();
    for (const row of rows) {
      if (typeof row.reserved_binding_id === "string" && row.reserved_binding_id.length > 0) {
        out.add(row.reserved_binding_id.toLowerCase());
      }
    }
    return out;
  }

  /**
   * Any `binding.bind` row left in `pending` from a crashed Broker process can no longer finish
   * in that process. Transition it to a retryable `failed` record on boot so the exact same
   * `(key_id, device_generation, command_id, payload_digest)` can safely recover across both
   * `bindings.json` and SQLite crash boundaries without changing payload or duplicating bindings.
   */
  private recoverOrphanedPendingBindingBinds(): void {
    const rows = this.db
      .prepare(
        `SELECT key_id, device_generation, command_id
           FROM accepted_commands
          WHERE command_kind = 'binding.bind' AND status = 'pending'`,
      )
      .all() as Array<{ key_id: string; device_generation: number; command_id: string }>;
    if (rows.length === 0) return;
    const stmt = this.db.prepare(
      `UPDATE accepted_commands
          SET status = 'failed', ack_json = ?
        WHERE key_id = ? AND device_generation = ? AND command_id = ? AND status = 'pending'`,
    );
    for (const row of rows) {
      const err: RecordedCommandError = {
        ok: false,
        status: "failed",
        command_id: row.command_id,
        code: "broker_restarted_in_flight",
        message: "Host Broker restarted while binding.bind was in flight; retry with the same command_id to recover.",
        httpStatus: 503,
        retryable: true,
      };
      stmt.run(JSON.stringify(err), row.key_id, row.device_generation, row.command_id);
    }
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
   * Persisted monotonic PQC protocol version floor (1 = legacy, 2 = hybrid-PQ).
   * Once advanced to 2, any lower-version enrollment or command fails closed across restarts.
   */
  getProtocolFloor(): 1 | 2 {
    const row = this.db
      .prepare("SELECT int_value FROM broker_meta WHERE meta_key = 'pq_protocol_floor'")
      .get() as { int_value?: number } | undefined;
    return row?.int_value === 2 ? 2 : 1;
  }

  advanceProtocolFloor(floor: 1 | 2): boolean {
    if (floor !== 1 && floor !== 2) return false;
    const current = this.getProtocolFloor();
    if (floor < current) return false;
    if (floor > current) {
      this.db
        .prepare(
          "INSERT INTO broker_meta (meta_key, int_value) VALUES ('pq_protocol_floor', ?) ON CONFLICT(meta_key) DO UPDATE SET int_value = excluded.int_value",
        )
        .run(floor);
    }
    return true;
  }

  getKeyProtocolFloor(keyId: string): 1 | 2 {
    const normalized = typeof keyId === "string" ? keyId.trim().toLowerCase() : "";
    if (!normalized) return 1;
    const row = this.db
      .prepare("SELECT int_value FROM broker_meta WHERE meta_key = ?")
      .get(`pq_key_floor:${normalized}`) as { int_value?: number } | undefined;
    return row?.int_value === 2 ? 2 : 1;
  }

  advanceKeyProtocolFloor(keyId: string, floor: 1 | 2): boolean {
    const normalized = typeof keyId === "string" ? keyId.trim().toLowerCase() : "";
    if (!normalized || (floor !== 1 && floor !== 2)) return false;
    const current = this.getKeyProtocolFloor(normalized);
    if (floor < current) return false;
    if (floor > current) {
      this.db
        .prepare(
          "INSERT INTO broker_meta (meta_key, int_value) VALUES (?, ?) ON CONFLICT(meta_key) DO UPDATE SET int_value = excluded.int_value",
        )
        .run(`pq_key_floor:${normalized}`, floor);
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
      // Purge expired idempotency rows older than 24 hours, EXCEPT unresolved `binding.bind`
      // reservations so their original payload digest remains pinned across prolonged downtime.
      const cutoff = nowMs - IDEMPOTENCY_WINDOW_MS;
      this.db
        .prepare(
          `DELETE FROM accepted_commands
            WHERE accepted_at_ms < ?
              AND NOT (
                command_kind = 'binding.bind'
                AND command_id IN (
                  SELECT reserved_by_command_id
                    FROM pending_launch_authorizations
                   WHERE reserved_by_command_id IS NOT NULL
                     AND consumed_by_command_id IS NULL
                )
              )`,
        )
        .run(cutoff);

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

  // Older brokers recorded isolated channel jobs separately from their seat inboxes.
  channelWakeThreadsMissingExposure(): Array<Pick<StoredChannelWakeJob, "thread_id" | "binding_id">> {
    return this.db.prepare(`
      SELECT thread_id, binding_id FROM channel_wake_threads AS job
      WHERE NOT EXISTS (SELECT 1 FROM channel_exposed_threads WHERE thread_id = job.thread_id)
    `).all() as Array<Pick<StoredChannelWakeJob, "thread_id" | "binding_id">>;
  }

  recordChannelWakeThread(job: StoredChannelWakeJob, nowMs = Date.now()): void {
    // An isolated channel job has its own engine thread, separate from the seat inbox.
    this.recordChannelExposedThread(job.thread_id, job.binding_id, nowMs);
    this.db.prepare(`INSERT INTO channel_wake_threads
      (thread_id, binding_id, binding_epoch, device_generation, principal_id, workspace_id, signal_id, channel_id)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(job.thread_id, job.binding_id, job.binding_epoch, job.device_generation,
        job.principal_id, job.workspace_id, job.signal_id, job.channel_id);
  }

  channelWakeForThread(threadId: string): StoredChannelWakeJob | undefined {
    return this.db.prepare("SELECT * FROM channel_wake_threads WHERE thread_id = ?").get(threadId) as
      StoredChannelWakeJob | undefined;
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
          WHERE binding_id = ? AND chosen_thread_id IS NOT NULL AND chosen_thread_id != ''
          UNION SELECT thread_id FROM channel_wake_threads WHERE binding_id = ?`,
      )
      .all(bindingId, bindingId) as Array<{ chosen_thread_id?: string }>;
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
    if (!bindingId || !this.isBindingFenced(bindingId)) return;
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

  // Exposure belongs to the engine thread for its lifetime, even after its first binding is gone.
  recordChannelExposedThread(threadId: string, bindingId: string, nowMs: number): void {
    this.db.prepare(
      `INSERT OR IGNORE INTO channel_exposed_threads (thread_id, binding_id, exposed_at_ms) VALUES (?, ?, ?)`,
    ).run(normalizeEngineThreadId(threadId), bindingId, nowMs);
  }

  isChannelExposedThread(threadId: string): boolean {
    return !!this.db.prepare("SELECT 1 FROM channel_exposed_threads WHERE thread_id = ?")
      .get(normalizeEngineThreadId(threadId));
  }

  /**
   * Records a side chat under the seat binding that created it. A thread already recorded keeps
   * its first binding; rows outlive their binding so a later binding on the same engine thread
   * never inherits them.
   */
  recordStockSideChat(bindingId: string, threadId: string, sourceThreadId: string, nowMs: number): void {
    if (!bindingId || !threadId || !sourceThreadId) return;
    this.db
      .prepare(
        `INSERT OR IGNORE INTO stock_side_chats (thread_id, binding_id, source_thread_id, created_at_ms)
         VALUES (?, ?, ?, ?)`,
      )
      .run(threadId, bindingId, sourceThreadId, nowMs);
  }

  stockSideChat(threadId: string): { readonly bindingId: string; readonly sourceThreadId: string } | null {
    if (!threadId) return null;
    const row = this.db
      .prepare(`SELECT binding_id, source_thread_id FROM stock_side_chats WHERE thread_id = ?`)
      .get(threadId) as { binding_id?: string; source_thread_id?: string } | undefined;
    return typeof row?.binding_id === "string" && typeof row.source_thread_id === "string"
      ? { bindingId: row.binding_id, sourceThreadId: row.source_thread_id }
      : null;
  }

  /** Forgets a discarded side chat so it no longer counts toward its binding's cap. */
  forgetStockSideChat(bindingId: string, threadId: string): void {
    if (!bindingId || !threadId) return;
    this.db.prepare(`DELETE FROM stock_side_chats WHERE thread_id = ? AND binding_id = ?`).run(threadId, bindingId);
  }

  /** The binding's side chats, of one bound thread when `sourceThreadId` is given. */
  listStockSideChats(bindingId: string, sourceThreadId?: string): string[] {
    if (!bindingId || sourceThreadId === "") return [];
    const rows = (sourceThreadId === undefined
      ? this.db
          .prepare(`SELECT thread_id FROM stock_side_chats WHERE binding_id = ? ORDER BY created_at_ms, thread_id`)
          .all(bindingId)
      : this.db
          .prepare(
            `SELECT thread_id FROM stock_side_chats
              WHERE binding_id = ? AND source_thread_id = ?
              ORDER BY created_at_ms, thread_id`,
          )
          .all(bindingId, sourceThreadId)) as Array<{ thread_id?: string }>;
    return rows.map((row) => (typeof row.thread_id === "string" ? row.thread_id : "")).filter((id) => id.length > 0);
  }

  clearUntrustedTurnsForBinding(bindingId: string): void {
    if (!bindingId) return;
    this.db.prepare("DELETE FROM untrusted_turn_provenance WHERE binding_id = ?").run(bindingId);
  }

  private mapLaunchAuthorizationRow(row: LaunchAuthorizationRow): StoredLaunchAuthorization {
    let repos: string[] = [];
    try {
      const parsed = JSON.parse(row.verified_repo_paths_json) as unknown;
      if (Array.isArray(parsed)) {
        repos = parsed.filter((item): item is string => typeof item === "string" && item.length > 0);
      }
    } catch {
      repos = [];
    }
    const strategyType =
      row.workspace_strategy_type === "worktree" || row.workspace_strategy_type === "existing_worktree"
        ? row.workspace_strategy_type
        : "root";
    return {
      launchToken: row.launch_token,
      threadId: row.thread_id,
      ownerKeyId: row.owner_key_id,
      deviceGeneration: row.device_generation,
      launchCommandId: row.launch_command_id,
      projectId: row.project_id,
      provider: row.provider,
      canonicalCwd: row.canonical_cwd,
      workspaceStrategyType: strategyType,
      verifiedRepoPaths: repos,
      ...(isRuntimeMode(row.owner_runtime_mode) ? { ownerRuntimeMode: row.owner_runtime_mode } : {}),
      createdAtMs: row.created_at_ms,
      expiresAtMs: row.expires_at_ms,
      reservedByCommandId: row.reserved_by_command_id ?? null,
      reservedBindingId: row.reserved_binding_id ?? null,
      consumedByCommandId: row.consumed_by_command_id,
      consumedAtMs: row.consumed_at_ms,
    };
  }

  countUnresolvedLaunchReservations(): number {
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt
           FROM pending_launch_authorizations
          WHERE reserved_by_command_id IS NOT NULL
            AND consumed_by_command_id IS NULL`,
      )
      .get() as { cnt?: number } | undefined;
    return typeof row?.cnt === "number" ? row.cnt : 0;
  }

  /**
   * Read-only lookup of a previously accepted `thread.handoff.apply` command receipt strictly
   * scoped to `(keyId, deviceGeneration, commandId, command_kind='thread.handoff.apply')`.
   */
  getHandoffApplyCommandStatus(input: {
    readonly keyId: string;
    readonly deviceGeneration: number;
    readonly commandId: string;
  }):
    | { readonly status: "not_found" }
    | { readonly status: "in_flight" }
    | { readonly status: "ambiguous" }
    | { readonly status: "failed"; readonly code: string; readonly message: string }
    | { readonly status: "completed"; readonly ack: Record<string, unknown> } {
    const row = this.db
      .prepare(
        `SELECT status, ack_json
           FROM accepted_commands
          WHERE key_id = ?
            AND device_generation = ?
            AND command_id = ?
            AND command_kind = 'thread.handoff.apply'`,
      )
      .get(input.keyId, input.deviceGeneration, input.commandId) as
      | { readonly status?: string; readonly ack_json?: string }
      | undefined;
    if (!row || typeof row.status !== "string") {
      return { status: "not_found" };
    }
    if (row.status === "pending") {
      return { status: "in_flight" };
    }
    if (row.status === "ambiguous") {
      return { status: "ambiguous" };
    }
    let parsed: Record<string, unknown> = {};
    if (typeof row.ack_json === "string" && row.ack_json.length > 0) {
      try {
        const raw = JSON.parse(row.ack_json);
        if (raw && typeof raw === "object" && !Array.isArray(raw)) {
          parsed = raw as Record<string, unknown>;
        }
      } catch {
        parsed = {};
      }
    }
    if (row.status === "failed") {
      return {
        status: "failed",
        code: typeof parsed.code === "string" ? parsed.code : "command_failed",
        message: typeof parsed.message === "string" ? parsed.message : "Previous handoff apply failed.",
      };
    }
    if (row.status === "completed") {
      return { status: "completed", ack: parsed };
    }
    return { status: "ambiguous" };
  }

  /**
   * Fail-closed pre-flight capacity check for launch authorizations before executing side effects
   * (such as importing a worktree or launching a thread on the Engine).
   *
   * Note: unresolved reservations are NEVER age-pruned, so capacity saturation depends solely
   * on the current unresolved reservation count plus any in-flight handoff apply slots.
   */
  assertLaunchAuthorizationCapacity(reservedInFlight = 0): void {
    const unresolvedCount = this.countUnresolvedLaunchReservations();
    if (unresolvedCount + Math.max(0, reservedInFlight) >= MAX_PENDING_LAUNCH_AUTHORIZATIONS) {
      throw new Error("launch_auth_capacity_exceeded");
    }
  }

  getPrivateThread(threadId: string, host: OwnerThreadHost): OwnerThreadProject | undefined {
    return this.db.prepare(
      `SELECT project_id, canonical_root FROM owner_private_threads
       WHERE thread_id = ? AND owner_user_id = ? AND device_id = ? AND device_generation = ? AND retired = 0`,
    ).get(threadId, host.ownerUserId, host.deviceId, host.deviceGeneration) as OwnerThreadProject | undefined;
  }

  recordPrivateThread(threadId: string, host: OwnerThreadHost, project: OwnerThreadProject): void {
    // A signed send can confirm the same thread while its launch RPC is returning.
    const existing = this.getPrivateThread(threadId, host);
    if (existing?.project_id === project.project_id && existing.canonical_root === project.canonical_root) return;
    this.db.prepare(
      `INSERT INTO owner_private_threads (thread_id, owner_user_id, device_id, device_generation, project_id, canonical_root)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ).run(threadId, host.ownerUserId, host.deviceId, host.deviceGeneration, project.project_id, project.canonical_root);
  }

  retirePrivateThread(threadId: string): void {
    const active = this.db
      .prepare("SELECT 1 AS hit FROM owner_private_threads WHERE thread_id = ? AND retired = 0 LIMIT 1")
      .get(threadId) as { hit?: number } | undefined;
    if (active?.hit !== 1) return;
    this.db.prepare("UPDATE owner_private_threads SET retired = 1 WHERE thread_id = ?").run(threadId);
  }

  hasPrivateThreadRecord(threadId: string): boolean {
    return !!this.db.prepare("SELECT 1 FROM owner_private_threads WHERE thread_id = ?").get(threadId);
  }

  legacyPrivateLaunches(deviceGeneration: number) {
    return this.db.prepare(
      `SELECT thread_id, project_id, canonical_cwd, owner_key_id FROM pending_launch_authorizations AS launch
       WHERE device_generation = ? AND reserved_by_command_id IS NULL AND consumed_by_command_id IS NULL
       AND EXISTS (SELECT 1 FROM accepted_commands AS command
         WHERE command.command_kind = 'thread.launch' AND command.status = 'completed'
           AND command.command_id = launch.launch_command_id AND command.key_id = launch.owner_key_id
           AND command.device_generation = launch.device_generation)
       AND NOT EXISTS (SELECT 1 FROM owner_private_threads WHERE thread_id = launch.thread_id)`,
    ).all(deviceGeneration) as Array<{thread_id: string; project_id: string; canonical_cwd: string; owner_key_id: string}>;
  }

  /**
   * Persist a short-lived, single-use launch authorization bound to a specific newly-launched
   * Engine thread, owner control key, and host device generation.
   *
   * Security invariant: unresolved bind reservations (`reserved_by_command_id IS NOT NULL AND
   * consumed_by_command_id IS NULL`) act as durable quarantine markers for staged `bindings.json`
   * rows and are NEVER evicted by age or by the 256-row cap. If unresolved reservations alone
   * saturate the 256-row cap, refuses new authorizations fail-closed rather than dropping a marker.
   */
  recordLaunchAuthorization(
    record: Omit<
      StoredLaunchAuthorization,
      "reservedByCommandId" | "reservedBindingId" | "consumedByCommandId" | "consumedAtMs"
    >,
    privateLaunch?: { host: OwnerThreadHost; project: OwnerThreadProject },
  ): void {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      // Prune ONLY expired unreserved authorizations and completed (consumed) rows older than 24h.
      // Unresolved reservations (`reserved_by_command_id IS NOT NULL AND consumed_by_command_id IS NULL`)
      // MUST NEVER be age-pruned while their staged `bindings.json` entry may exist on disk.
      this.db
        .prepare(
          `DELETE FROM pending_launch_authorizations
            WHERE consumed_by_command_id IS NULL
              AND reserved_by_command_id IS NULL
              AND expires_at_ms < ?`,
        )
        .run(record.createdAtMs);
      this.db
        .prepare(
          "DELETE FROM pending_launch_authorizations WHERE consumed_by_command_id IS NOT NULL AND consumed_at_ms < ?",
        )
        .run(record.createdAtMs - IDEMPOTENCY_WINDOW_MS);

      const unresolvedRow = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt
             FROM pending_launch_authorizations
            WHERE reserved_by_command_id IS NOT NULL
              AND consumed_by_command_id IS NULL`,
        )
        .get() as { cnt?: number } | undefined;
      const unresolvedCount = typeof unresolvedRow?.cnt === "number" ? unresolvedRow.cnt : 0;
      if (unresolvedCount >= MAX_PENDING_LAUNCH_AUTHORIZATIONS) {
        throw new Error("launch_auth_capacity_exceeded");
      }

      this.db
        .prepare(
          `INSERT INTO pending_launch_authorizations (
             launch_token, thread_id, owner_key_id, device_generation, launch_command_id,
             project_id, provider, canonical_cwd, workspace_strategy_type, verified_repo_paths_json, owner_runtime_mode,
             created_at_ms, expires_at_ms, reserved_by_command_id, reserved_binding_id, consumed_by_command_id, consumed_at_ms
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)`,
        )
        .run(
          record.launchToken,
          record.threadId,
          record.ownerKeyId,
          record.deviceGeneration,
          record.launchCommandId,
          record.projectId,
          record.provider,
          record.canonicalCwd,
          record.workspaceStrategyType,
          JSON.stringify(record.verifiedRepoPaths),
          record.ownerRuntimeMode ?? null,
          record.createdAtMs,
          record.expiresAtMs,
        );

      if (privateLaunch) this.recordPrivateThread(record.threadId, privateLaunch.host, privateLaunch.project);

      // Keep total rows bounded to MAX_PENDING_LAUNCH_AUTHORIZATIONS (256) by evicting ONLY
      // non-unresolved rows (`NOT (reserved_by_command_id IS NOT NULL AND consumed_by_command_id IS NULL)`).
      const allowedEvictableRows = Math.max(1, MAX_PENDING_LAUNCH_AUTHORIZATIONS - unresolvedCount);
      this.db
        .prepare(
          `DELETE FROM pending_launch_authorizations
            WHERE NOT (reserved_by_command_id IS NOT NULL AND consumed_by_command_id IS NULL)
              AND launch_token NOT IN (
                SELECT launch_token
                  FROM pending_launch_authorizations
                 WHERE NOT (reserved_by_command_id IS NOT NULL AND consumed_by_command_id IS NULL)
                 ORDER BY created_at_ms DESC
                 LIMIT ?
              )`,
        )
        .run(allowedEvictableRows);
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  getLaunchAuthorization(
    launchToken: string,
    nowMs: number,
    options?: { readonly allowExpiredForReservedCommandId?: string },
  ): StoredLaunchAuthorization | null {
    if (!launchToken) return null;
    const row = this.db
      .prepare(
        `SELECT launch_token, thread_id, owner_key_id, device_generation, launch_command_id,
                project_id, provider, canonical_cwd, workspace_strategy_type, verified_repo_paths_json, owner_runtime_mode,
                created_at_ms, expires_at_ms, reserved_by_command_id, reserved_binding_id, consumed_by_command_id, consumed_at_ms
           FROM pending_launch_authorizations
          WHERE launch_token = ?`,
      )
      .get(launchToken) as LaunchAuthorizationRow | undefined;
    if (!row) return null;
    const isReservedRecovery =
      Boolean(options?.allowExpiredForReservedCommandId) &&
      row.reserved_by_command_id === options?.allowExpiredForReservedCommandId;
    if (row.consumed_by_command_id === null && !isReservedRecovery && nowMs > row.expires_at_ms) {
      return null;
    }
    return this.mapLaunchAuthorizationRow(row);
  }

  /**
   * Atomically reserve a host-recorded launch authorization for a specific `binding.bind`
   * `command_id` BEFORE writing `bindings.json`. Re-entering with the exact same `command_id`
   * succeeds idempotently so interrupted writes can recover cleanly without allowing any other
   * `command_id` to hijack the launch authorization.
   */
  reserveLaunchAuthorizationForBind(params: {
    readonly launchToken: string;
    readonly threadId: string;
    readonly ownerKeyId: string;
    readonly deviceGeneration: number;
    readonly commandId: string;
    readonly bindingId: string;
    readonly nowMs: number;
  }): ConsumeLaunchAuthorizationResult {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare(
          `SELECT launch_token, thread_id, owner_key_id, device_generation, launch_command_id,
                  project_id, provider, canonical_cwd, workspace_strategy_type, verified_repo_paths_json, owner_runtime_mode,
                  created_at_ms, expires_at_ms, reserved_by_command_id, reserved_binding_id, consumed_by_command_id, consumed_at_ms
             FROM pending_launch_authorizations
            WHERE launch_token = ?`,
        )
        .get(params.launchToken) as LaunchAuthorizationRow | undefined;

      if (!row) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_invalid_or_expired",
          reason: "Host launch authorization is missing or expired.",
          httpStatus: 403,
        };
      }
      if (row.consumed_by_command_id !== null) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_already_used",
          reason: "Host launch authorization has already been consumed.",
          httpStatus: 409,
        };
      }
      if (row.reserved_by_command_id !== null && row.reserved_by_command_id !== params.commandId) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_already_used",
          reason: "Host launch authorization is already reserved by another binding.bind command.",
          httpStatus: 409,
        };
      }
      if (params.nowMs > row.expires_at_ms) {
        if (row.reserved_by_command_id === null) {
          this.db.prepare("DELETE FROM pending_launch_authorizations WHERE launch_token = ?").run(params.launchToken);
        }
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_invalid_or_expired",
          reason: "Host launch authorization has expired.",
          httpStatus: 403,
        };
      }
      if (row.thread_id !== params.threadId) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_thread_mismatch",
          reason: "Host launch authorization does not match target engine_thread_id.",
          httpStatus: 403,
        };
      }
      if (row.owner_key_id !== params.ownerKeyId) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_key_mismatch",
          reason: "Host launch authorization is bound to a different OwnerControlKey.",
          httpStatus: 403,
        };
      }
      if (row.device_generation !== params.deviceGeneration) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_device_mismatch",
          reason: "Host launch authorization is bound to a different host device_generation.",
          httpStatus: 403,
        };
      }

      const normalizedBindingId = params.bindingId.toLowerCase();
      if (row.reserved_by_command_id !== params.commandId || row.reserved_binding_id !== normalizedBindingId) {
        this.db
          .prepare(
            `UPDATE pending_launch_authorizations
                SET reserved_by_command_id = ?, reserved_binding_id = ?
              WHERE launch_token = ?
                AND (reserved_by_command_id IS NULL OR reserved_by_command_id = ?)
                AND consumed_by_command_id IS NULL`,
          )
          .run(params.commandId, normalizedBindingId, params.launchToken, params.commandId);
      }
      this.db.exec("COMMIT");

      return {
        ok: true,
        record: this.mapLaunchAuthorizationRow({
          ...row,
          reserved_by_command_id: params.commandId,
          reserved_binding_id: normalizedBindingId,
        }),
      };
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  /**
   * Release a launch-authorization reservation when `bindings.json` persistence definitively failed
   * before atomic rename, keeping the launch authorization reusable for exact-command retry.
   */
  releaseLaunchAuthorizationReservation(launchToken: string, commandId: string): void {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db
        .prepare(
          `UPDATE pending_launch_authorizations
              SET reserved_by_command_id = NULL, reserved_binding_id = NULL
            WHERE launch_token = ?
              AND reserved_by_command_id = ?
              AND consumed_by_command_id IS NULL`,
        )
        .run(launchToken, commandId);
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  /**
   * Atomically finalize a durably persisted `binding.bind` in a single SQLite transaction:
   * marks `pending_launch_authorizations` consumed, marks `accepted_commands` completed with the
   * exact ack receipt, and clears any stale `fenced_bindings` tombstone for `bindingId`.
   */
  completeBindingBindAtomically(params: {
    readonly launchToken: string;
    readonly threadId: string;
    readonly ownerKeyId: string;
    readonly deviceGeneration: number;
    readonly commandId: string;
    readonly bindingId: string;
    readonly ack: Record<string, unknown>;
    readonly nowMs: number;
    readonly allowExpiredReservedRecovery?: boolean;
  }): ConsumeLaunchAuthorizationResult {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare(
          `SELECT launch_token, thread_id, owner_key_id, device_generation, launch_command_id,
                  project_id, provider, canonical_cwd, workspace_strategy_type, verified_repo_paths_json, owner_runtime_mode,
                  created_at_ms, expires_at_ms, reserved_by_command_id, reserved_binding_id, consumed_by_command_id, consumed_at_ms
             FROM pending_launch_authorizations
            WHERE launch_token = ?`,
        )
        .get(params.launchToken) as LaunchAuthorizationRow | undefined;

      if (!row) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_invalid_or_expired",
          reason: "Host launch authorization is missing or expired.",
          httpStatus: 403,
        };
      }
      if (row.consumed_by_command_id !== null && row.consumed_by_command_id !== params.commandId) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_already_used",
          reason: "Host launch authorization has already been consumed.",
          httpStatus: 409,
        };
      }
      if (row.reserved_by_command_id !== null && row.reserved_by_command_id !== params.commandId) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_already_used",
          reason: "Host launch authorization is reserved by a different command.",
          httpStatus: 409,
        };
      }
      const isReservedRecovery =
        params.allowExpiredReservedRecovery === true && row.reserved_by_command_id === params.commandId;
      if (!isReservedRecovery && row.consumed_by_command_id === null && params.nowMs > row.expires_at_ms) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_invalid_or_expired",
          reason: "Host launch authorization has expired.",
          httpStatus: 403,
        };
      }
      if (row.thread_id !== params.threadId) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_thread_mismatch",
          reason: "Host launch authorization does not match target engine_thread_id.",
          httpStatus: 403,
        };
      }
      if (row.owner_key_id !== params.ownerKeyId) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_key_mismatch",
          reason: "Host launch authorization is bound to a different OwnerControlKey.",
          httpStatus: 403,
        };
      }
      if (row.device_generation !== params.deviceGeneration) {
        this.db.exec("COMMIT");
        return {
          ok: false,
          code: "launch_auth_device_mismatch",
          reason: "Host launch authorization is bound to a different host device_generation.",
          httpStatus: 403,
        };
      }

      const normalizedBindingId = params.bindingId.toLowerCase();
      this.db
        .prepare(
          `UPDATE pending_launch_authorizations
              SET reserved_by_command_id = ?,
                  reserved_binding_id = ?,
                  consumed_by_command_id = ?,
                  consumed_at_ms = COALESCE(consumed_at_ms, ?)
            WHERE launch_token = ?
              AND (consumed_by_command_id IS NULL OR consumed_by_command_id = ?)`,
        )
        .run(params.commandId, normalizedBindingId, params.commandId, params.nowMs, params.launchToken, params.commandId);

      this.db
        .prepare(
          `UPDATE accepted_commands
              SET status = 'completed', ack_json = ?
            WHERE key_id = ? AND device_generation = ? AND command_id = ?`,
        )
        .run(JSON.stringify(params.ack), params.ownerKeyId, params.deviceGeneration, params.commandId);

      this.retirePrivateThread(params.threadId);
      this.db.prepare("DELETE FROM fenced_bindings WHERE binding_id = ?").run(normalizedBindingId);

      this.db.exec("COMMIT");

      return {
        ok: true,
        record: this.mapLaunchAuthorizationRow({
          ...row,
          reserved_by_command_id: params.commandId,
          reserved_binding_id: normalizedBindingId,
          consumed_by_command_id: params.commandId,
          consumed_at_ms: row.consumed_at_ms ?? params.nowMs,
        }),
      };
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
}
