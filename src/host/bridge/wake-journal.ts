/**
 * Bridge-owned durable `0600` wake router journal and private seat wake configuration reader.
 *
 * Security invariants:
 * - Stored strictly inside Bridge's own `0700` state directory — NEVER inside Broker's `0700`
 *   state dir or `T3CODE_HOME`.
 * - All reads use `O_NOFOLLOW` + FD-verified `fstatSync` (`isFile()`, current UID, `0600`,
 *   bounded byte size).
 * - All writes use exclusive `O_CREAT | O_EXCL | O_NOFOLLOW` temp files + `fsyncSync` + atomic
 *   `renameSync` so a crash mid-wake never corrupts in-flight `(wake_id, chosen_thread_id,
 *   engine_command_id)` reconciliation state.
 */
import { randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import type { AgentSessionProof } from "../../cloud/session-contract.js";
import { parseSessionProof } from "../../cloud/session-proof.js";
import type { WakeSenderOwnerRelation } from "../broker/broker.js";
import type { LocalBindingWakeThreadMode } from "../broker/policy.js";

export type BridgeWakePromptMode = "fixed_check" | "untrusted_envelope";
export type WakeJournalPhase = "reserved" | "dispatched" | "acked" | "terminal";

export interface BridgeWakeSeatConfig {
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly workspace_id: string;
  readonly principal_id: string;
  readonly wake_thread_mode: LocalBindingWakeThreadMode;
  readonly agent_token_file: string;
  readonly session_context_file?: string;
  readonly channel_mentions_only?: boolean;
  readonly same_owner_wake?: boolean;
  readonly owner_wake?: boolean;
  readonly take_over?: boolean;
  readonly prompt_mode?: BridgeWakePromptMode;
  readonly workspace_root?: string;
  readonly model?: string;
}

export interface BridgeWakeSeatsFile {
  readonly version: 1;
  readonly seats: readonly BridgeWakeSeatConfig[];
}

export interface WakeJournalEntry {
  readonly version: 1;
  readonly wake_id: string;
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly lease_generation: number;
  readonly workspace_id: string;
  readonly principal_id: string;
  readonly signal_id: string;
  readonly lease_id: string;
  readonly leased_until: string;
  readonly sender_principal_id: string;
  readonly sender_owner_relation: WakeSenderOwnerRelation;
  readonly wake_thread_mode: LocalBindingWakeThreadMode;
  readonly chosen_thread_id: string | null;
  readonly engine_command_id: string;
  readonly phase: WakeJournalPhase;
  readonly ack_outcome?: "queued" | "observed" | "failed_terminal";
  readonly ack_error_code?: string | null;
  readonly updated_at: string;
}

export class BridgeWakeStorageError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "BridgeWakeStorageError";
    this.code = code;
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const MAX_WAKE_SEATS_BYTES = 262_144;
const MAX_WAKE_JOURNAL_BYTES = 524_288;
const MAX_SEAT_TOKEN_BYTES = 8_192;

export function ensurePrivateBridgeDir(dirPath: string): string {
  if (typeof dirPath !== "string" || !isAbsolute(dirPath) || /[\x00-\x1f\x7f]/.test(dirPath)) {
    throw new BridgeWakeStorageError("invalid_bridge_dir", "Bridge wake state dir must be a clean absolute path.");
  }
  let st = null;
  try {
    st = lstatSync(dirPath);
  } catch {
    mkdirSync(dirPath, { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") chmodSync(dirPath, 0o700);
    st = lstatSync(dirPath);
  }
  if (!st.isDirectory() || st.isSymbolicLink()) {
    throw new BridgeWakeStorageError("invalid_bridge_dir", "Bridge wake state dir must be a non-symlink directory.");
  }
  if (process.getuid && st.uid !== process.getuid()) {
    throw new BridgeWakeStorageError("untrusted_bridge_dir_owner", "Bridge wake state dir must be owned by Bridge UID.");
  }
  if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
    throw new BridgeWakeStorageError("insecure_bridge_dir_mode", "Bridge wake state dir must have mode 0700.");
  }
  return realpathSync(dirPath);
}

function readPrivateBridgeFileUtf8(filePath: string, maxBytes: number, allowMissing: boolean): string | null {
  if (typeof filePath !== "string" || !isAbsolute(filePath) || /[\x00-\x1f\x7f]/.test(filePath)) {
    throw new BridgeWakeStorageError("invalid_bridge_file", "Bridge private file path must be a clean absolute path.");
  }
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = openSync(filePath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (allowMissing && code === "ENOENT") return null;
    if (code === "ELOOP") {
      throw new BridgeWakeStorageError("symlink_refused", `Refusing symlink at ${filePath}.`);
    }
    throw new BridgeWakeStorageError("private_file_unreadable", `Could not open ${filePath}.`);
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new BridgeWakeStorageError("invalid_private_file", `${filePath} must be a regular file.`);
    }
    if (process.getuid && st.uid !== process.getuid()) {
      throw new BridgeWakeStorageError("untrusted_file_owner", `${filePath} must be owned by current user.`);
    }
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
      throw new BridgeWakeStorageError("insecure_file_mode", `${filePath} must have 0600 permissions.`);
    }
    if (st.size > maxBytes) {
      throw new BridgeWakeStorageError("private_file_too_large", `${filePath} exceeds maximum byte cap.`);
    }
    const buf = Buffer.alloc(st.size + 1);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    if (offset > maxBytes) {
      throw new BridgeWakeStorageError("private_file_too_large", `${filePath} exceeds maximum byte cap.`);
    }
    return buf.subarray(0, offset).toString("utf8");
  } finally {
    closeSync(fd);
  }
}

export function writePrivateBridgeJsonSync(filePath: string, data: unknown): void {
  const dir = dirname(filePath);
  ensurePrivateBridgeDir(dir);
  const content = JSON.stringify(data, null, 2) + "\n";
  const tmpPath = join(dir, `.tmp.${process.pid}.${randomUUID()}`);
  const flags =
    fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(tmpPath, flags, 0o600);
    writeFileSync(fd, content, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    if (process.platform !== "win32") chmodSync(tmpPath, 0o600);
    renameSync(tmpPath, filePath);
    if (process.platform !== "win32") {
      fd = openSync(dir, fsConstants.O_RDONLY);
      fsyncSync(fd);
      closeSync(fd);
      fd = null;
    }
  } catch (err) {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    throw err;
  }
}

/**
 * Read a Bridge-owned `0600` seat token file (supports either a raw `swm_agt_*` line or a
 * JSON credential envelope with `{ token }` / `{ agent_token }`).
 */
export function readPrivateBridgeSeatTokenFile(tokenFilePath: string): string {
  const raw = readPrivateBridgeFileUtf8(tokenFilePath, MAX_SEAT_TOKEN_BYTES, false);
  const trimmed = (raw ?? "").trim();
  if (!trimmed) {
    throw new BridgeWakeStorageError("empty_seat_token", `Seat token file is empty: ${tokenFilePath}`);
  }
  if (trimmed.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new BridgeWakeStorageError("invalid_seat_token", `Malformed JSON in seat token file: ${tokenFilePath}`);
    }
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      const candidate =
        typeof obj.token === "string"
          ? obj.token
          : typeof obj.agent_token === "string"
            ? obj.agent_token
            : "";
      if (candidate.trim().length > 0) {
        return candidate.trim();
      }
    }
    throw new BridgeWakeStorageError("invalid_seat_token", `Missing token field in ${tokenFilePath}`);
  }
  return trimmed;
}

/**
 * Read a Bridge-owned `0600` session-context file and extract a live `AgentSessionProof`
 * (`x-cswarm-session-id`, `x-cswarm-session-generation`, `x-cswarm-session-key`).
 * Returns `null` if the session context was locally released (`released_at !== null`).
 */
export function readPrivateBridgeSessionProofFile(sessionContextPath: string): AgentSessionProof | null {
  const raw = readPrivateBridgeFileUtf8(sessionContextPath, MAX_SEAT_TOKEN_BYTES * 2, false);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw ?? "");
  } catch {
    throw new BridgeWakeStorageError(
      "invalid_session_context",
      `Malformed JSON in session context file: ${sessionContextPath}`,
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new BridgeWakeStorageError(
      "invalid_session_context",
      `Session context file must be a JSON object: ${sessionContextPath}`,
    );
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.released_at !== null && obj.released_at !== undefined) {
    return null;
  }
  const proof = parseSessionProof({
    session_id: obj.session_id,
    generation: obj.generation,
    key: typeof obj.session_key === "string" ? obj.session_key : obj.key,
  });
  if (!proof) {
    throw new BridgeWakeStorageError(
      "invalid_session_context",
      `Missing or invalid live session proof in ${sessionContextPath}`,
    );
  }
  return proof;
}

/**
 * Read or durably persist the Bridge's stable UUIDv4 `host_id` inside its `0700` state dir
 * for Edge `claim_wake_lease` (`host_id` UUID contract).
 */
export function readOrCreateBridgeHostId(wakeStateDir: string): string {
  const dir = ensurePrivateBridgeDir(wakeStateDir);
  const hostIdPath = join(dir, "host_id.json");
  const raw = readPrivateBridgeFileUtf8(hostIdPath, 1024, true);
  if (raw !== null) {
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (typeof parsed?.host_id === "string" && UUID_RE.test(parsed.host_id)) {
        return parsed.host_id.toLowerCase();
      }
    } catch {
      // Fall through and regenerate corrupt host_id file cleanly.
    }
  }
  const nextId = randomUUID();
  writePrivateBridgeJsonSync(hostIdPath, { version: 1, host_id: nextId });
  return nextId;
}

export function readBridgeWakeSeatsConfig(filePath: string, mode: "strict" | "embedded" = "strict"): readonly BridgeWakeSeatConfig[] {
  const isolateSeats = mode === "embedded";
  const raw = readPrivateBridgeFileUtf8(filePath, MAX_WAKE_SEATS_BYTES, isolateSeats);
  if (raw === null) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw ?? "");
  } catch {
    throw new BridgeWakeStorageError("invalid_wake_seats_config", `Malformed JSON in ${filePath}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new BridgeWakeStorageError("invalid_wake_seats_config", "Wake seats config must be a JSON object.");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.version !== 1 || !Array.isArray(obj.seats)) {
    throw new BridgeWakeStorageError("invalid_wake_seats_config", "Wake seats config must have version=1 and seats[].");
  }
  const seats: BridgeWakeSeatConfig[] = [];
  const seenBindings = new Set<string>();
  const duplicates = new Set<string>();
  for (const item of obj.seats) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      if (isolateSeats) continue;
      throw new BridgeWakeStorageError("invalid_wake_seats_config", "Each wake seat entry must be an object.");
    }
    const row = item as Record<string, unknown>;
    const bindingId = typeof row.binding_id === "string" ? row.binding_id.trim().toLowerCase() : "";
    const workspaceId = typeof row.workspace_id === "string" ? row.workspace_id.trim().toLowerCase() : "";
    const principalId = typeof row.principal_id === "string" ? row.principal_id.trim().toLowerCase() : "";
    const bindingEpoch = row.binding_epoch;
    const wakeMode = row.wake_thread_mode === "new_thread" ? "new_thread" : "inbox";
    const tokenFile = typeof row.agent_token_file === "string" ? row.agent_token_file.trim() : "";
    const sessionContextFile =
      typeof row.session_context_file === "string" && row.session_context_file.trim().length > 0
        ? row.session_context_file.trim()
        : undefined;
    const takeOver = typeof row.take_over === "boolean" ? row.take_over : undefined;
    const channelMentionsOnly = row.channel_mentions_only === true;
    const sameOwnerWake = row.same_owner_wake === true;
    const ownerWake = row.owner_wake === true;
    const promptMode: BridgeWakePromptMode =
      row.prompt_mode === "untrusted_envelope" ? "untrusted_envelope" : "fixed_check";

    if (
      !UUID_RE.test(bindingId) ||
      !UUID_RE.test(workspaceId) ||
      !UUID_RE.test(principalId) ||
      typeof bindingEpoch !== "number" ||
      !Number.isSafeInteger(bindingEpoch) ||
      bindingEpoch < 1 ||
      !isAbsolute(tokenFile) ||
      (sessionContextFile !== undefined && !isAbsolute(sessionContextFile)) ||
      (row.channel_mentions_only !== undefined && typeof row.channel_mentions_only !== "boolean") ||
      (row.same_owner_wake !== undefined && typeof row.same_owner_wake !== "boolean") ||
      (row.owner_wake !== undefined && typeof row.owner_wake !== "boolean") ||
      (ownerWake && (!sameOwnerWake || row.wake_thread_mode !== "inbox")) ||
      (sameOwnerWake && (channelMentionsOnly || wakeMode !== "inbox"))
    ) {
      if (isolateSeats) continue;
      throw new BridgeWakeStorageError(
        "invalid_wake_seats_config",
        `Invalid wake seat entry for binding_id="${bindingId || "(missing)"}".`,
      );
    }
    if (seenBindings.has(bindingId)) {
      if (isolateSeats) { duplicates.add(bindingId); continue; }
      throw new BridgeWakeStorageError(
        "duplicate_wake_seat_binding",
        `Duplicate wake seat config for binding_id="${bindingId}".`,
      );
    }
    seenBindings.add(bindingId);
    seats.push({
      binding_id: bindingId,
      binding_epoch: bindingEpoch,
      workspace_id: workspaceId,
      principal_id: principalId,
      wake_thread_mode: wakeMode,
      agent_token_file: tokenFile,
      ...(sessionContextFile !== undefined ? { session_context_file: sessionContextFile } : {}),
      ...(channelMentionsOnly ? { channel_mentions_only: true } : {}),
      ...(sameOwnerWake ? { same_owner_wake: true } : {}),
      ...(ownerWake ? { owner_wake: true } : {}),
      ...(takeOver !== undefined ? { take_over: takeOver } : {}),
      prompt_mode: promptMode,
      ...(typeof row.workspace_root === "string" && row.workspace_root.trim().length > 0
        ? { workspace_root: row.workspace_root.trim() }
        : {}),
      ...(typeof row.model === "string" && row.model.trim().length > 0 ? { model: row.model.trim() } : {}),
    });
  }
  return duplicates.size ? seats.filter(seat => !duplicates.has(seat.binding_id)) : seats;
}

export class WakeRouterJournal {
  private readonly dirPath: string;

  constructor(stateDir: string) {
    this.dirPath = ensurePrivateBridgeDir(stateDir);
  }

  private filePathForBinding(bindingId: string): string {
    const safe = bindingId.toLowerCase().replace(/[^a-z0-9_-]/g, "");
    if (!safe) {
      throw new BridgeWakeStorageError("invalid_binding_id", "Wake journal binding_id is invalid.");
    }
    return join(this.dirPath, `wake_journal_${safe}.json`);
  }

  readEntries(bindingId: string): readonly WakeJournalEntry[] {
    const path = this.filePathForBinding(bindingId);
    const raw = readPrivateBridgeFileUtf8(path, MAX_WAKE_JOURNAL_BYTES, true);
    if (raw === null) return [];
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return [];
    }
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (entry): entry is WakeJournalEntry =>
        entry !== null &&
        typeof entry === "object" &&
        !Array.isArray(entry) &&
        (entry as Record<string, unknown>).version === 1 &&
        typeof (entry as Record<string, unknown>).wake_id === "string" &&
        typeof (entry as Record<string, unknown>).signal_id === "string",
    );
  }

  getEntry(bindingId: string, wakeId: string): WakeJournalEntry | null {
    return this.readEntries(bindingId).find((entry) => entry.wake_id === wakeId) ?? null;
  }

  upsertEntry(entry: WakeJournalEntry): void {
    const existing = this.readEntries(entry.binding_id).filter((item) => item.wake_id !== entry.wake_id);
    existing.push(entry);
    // Keep journal strictly bounded (most recent 256 unresolved entries).
    const bounded = existing.length > 256 ? existing.slice(existing.length - 256) : existing;
    writePrivateBridgeJsonSync(this.filePathForBinding(entry.binding_id), bounded);
  }

  removeEntry(bindingId: string, wakeId: string): void {
    const existing = this.readEntries(bindingId);
    const next = existing.filter((item) => item.wake_id !== wakeId);
    if (next.length === existing.length) return;
    writePrivateBridgeJsonSync(this.filePathForBinding(bindingId), next);
  }
}
