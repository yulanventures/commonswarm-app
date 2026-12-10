/**
 * Storage and verification for the two control key trust sources a host knows.
 *
 * - `local_sas`: a key the owner approved on this host. It lives in `trusted_control_keys.json`
 *   and is owned by `HostBroker`.
 * - `account`: a key the account trusts. The signed producer ticket pins its hybrid fingerprint;
 *   the public bytes arrive separately and are kept in `account_control_keys.json`.
 *
 * Nothing in this file grants authority. `account_control_keys.json` is a cache of public bytes:
 * a cached key is admitted only while a fresh producer ticket for this host's own owner pins a
 * fingerprint equal to the one recomputed from those bytes. A fingerprint stored on disk is never
 * read back as a fact. Account keys are never written to `trusted_control_keys.json`, so a host in
 * `manual_sas` mode, and a downgraded host, never treats one as approved on the host.
 *
 * `denied_control_keys.json` holds local tombstones. A tombstone refuses a key in both pairing
 * modes, online and offline, whatever a later ticket says. Only the local owner clears one.
 */
import { randomUUID } from "node:crypto";
import { chmodSync, lstatSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { computeKeyFingerprints } from "./crypto.js";
import {
  PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
  PQ_P256_PUBLIC_KEY_BYTES,
  PQ_PROTOCOL_FLOOR_HYBRID_V2,
  type PqCryptoProvider,
  pqComputeHybridKeyFingerprint,
  pqConstantTimeEqual,
  pqDecodeBase64Url,
  pqEncodeBase64Url,
  pqUtf8Encode,
} from "./pq-crypto.js";
import {
  type TrustedControlKeyRecord,
  ensureBrokerStateDir,
  readPrivateBrokerJsonEntrySync,
  writePrivateBrokerJsonSync,
} from "./policy.js";

export const ACCOUNT_CONTROL_KEYS_FILE = "account_control_keys.json";
export const DENIED_CONTROL_KEYS_FILE = "denied_control_keys.json";
export const CONTROL_KEY_AUTHORITY_LOCK_DB = "control-key-authority.lock.sqlite";
const DEFAULT_LOCK_TIMEOUT_MS = 5_000;
const activeBrokerControlKeyLocks = new Map<string, string>();
const activeShortControlKeyLocks = new Set<string>();
/** The only suite an account trusted client key may use. */
export const ACCOUNT_CONTROL_KEY_SUITE = "ecdsa-p256+ml-dsa-65" as const;
/** A ticket pins at most 32 keys, so the cache never needs to hold more. */
export const MAX_ACCOUNT_CONTROL_KEYS = 32;
/** Upper bound on local tombstones. At the bound a new revoke is refused, never an old one dropped. */
export const MAX_DENIED_CONTROL_KEYS = 1024;

export type ControlKeyTrustSource = "local_sas" | "account";

export type ControlKeyAuthorityRefusal =
  | "invalid_key_id"
  | "tombstoned"
  | "revoked_locally"
  | "manual_pairing_required"
  | "ticket_not_fresh"
  | "ticket_owner_mismatch"
  | "key_not_active"
  | "key_not_pinned"
  | "key_material_missing"
  | "key_material_mismatch";

export type ControlKeyAuthority =
  | { readonly ok: true; readonly source: ControlKeyTrustSource; readonly record: TrustedControlKeyRecord }
  | { readonly ok: false; readonly reason: ControlKeyAuthorityRefusal };

/** Refusals a fresh ticket or a key material fetch could turn into an admission. */
export const CONTROL_KEY_REFUSALS_WORTH_A_REFRESH: ReadonlySet<ControlKeyAuthorityRefusal> = new Set([
  "ticket_not_fresh",
  "key_not_active",
  "key_not_pinned",
  "key_material_missing",
]);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Lower-case UUID form of a control key id, or null when it is not one. */
export function normalizeControlKeyId(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const normalized = raw.trim().toLowerCase();
  return UUID_RE.test(normalized) ? normalized : null;
}

/** Public bytes of one account control key, as cached on disk. It carries no fingerprint. */
export interface AccountControlKeyMaterial {
  readonly key_id: string;
  readonly suite: typeof ACCOUNT_CONTROL_KEY_SUITE;
  /** Raw 65-byte uncompressed P-256 point, base64url. */
  readonly classical_public_key: string;
  /** Raw 1952-byte ML-DSA-65 public key, base64url. */
  readonly ml_dsa_65_public_key: string;
  readonly cached_at: string;
}

export interface VerifiedAccountControlKey {
  readonly material: AccountControlKeyMaterial;
  /** SHA-384 hybrid fingerprint recomputed from the bytes in `material`. */
  readonly fingerprintSha384: string;
  /** The key in the shape the broker's signature checks use. It exists in memory only. */
  readonly record: TrustedControlKeyRecord;
}

/**
 * Read one key from a `POST /host/control-keys` response, or from the cache file. Returns null for
 * anything that is not a hybrid `ecdsa-p256+ml-dsa-65` key with well formed public bytes. Every
 * other field of the input, including any fingerprint it claims, is ignored.
 */
export function parseAccountControlKeyMaterial(raw: unknown, cachedAt: string): AccountControlKeyMaterial | null {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const keyId = normalizeControlKeyId(obj.key_id);
  const suite = obj.suite ?? obj.pq_suite;
  const classical = obj.classical_public_key ?? obj.public_key_p256;
  const mlDsa = obj.ml_dsa_65_public_key ?? obj.pq_pubkey_ml_dsa_65;
  if (keyId === null || suite !== ACCOUNT_CONTROL_KEY_SUITE || typeof classical !== "string" || typeof mlDsa !== "string") {
    return null;
  }
  try {
    const classicalBytes = pqDecodeBase64Url(classical, {
      exactBytes: PQ_P256_PUBLIC_KEY_BYTES,
      fieldName: "classical_public_key",
    });
    const mlDsaBytes = pqDecodeBase64Url(mlDsa, {
      exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
      fieldName: "ml_dsa_65_public_key",
    });
    return {
      key_id: keyId,
      suite: ACCOUNT_CONTROL_KEY_SUITE,
      // Re-encode so the cache holds one canonical spelling of the bytes.
      classical_public_key: pqEncodeBase64Url(classicalBytes),
      ml_dsa_65_public_key: pqEncodeBase64Url(mlDsaBytes),
      cached_at: typeof obj.cached_at === "string" && obj.cached_at.length <= 64 ? obj.cached_at : cachedAt,
    };
  } catch {
    return null;
  }
}

/**
 * Recompute the owner role hybrid fingerprint of a key from its public bytes and build the record
 * the broker verifies signatures against. Returns null when the bytes are not a valid key.
 */
export async function verifyAccountControlKeyMaterial(
  material: AccountControlKeyMaterial,
  provider?: PqCryptoProvider,
): Promise<VerifiedAccountControlKey | null> {
  try {
    const classicalBytes = pqDecodeBase64Url(material.classical_public_key, {
      exactBytes: PQ_P256_PUBLIC_KEY_BYTES,
      fieldName: "classical_public_key",
    });
    const mlDsaBytes = pqDecodeBase64Url(material.ml_dsa_65_public_key, {
      exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
      fieldName: "ml_dsa_65_public_key",
    });
    const { fingerprintSha384, sasFingerprint } = await pqComputeHybridKeyFingerprint(
      {
        role: "owner",
        suite: ACCOUNT_CONTROL_KEY_SUITE,
        classicalPublicKey: classicalBytes,
        mlDsa65PublicKey: mlDsaBytes,
      },
      provider,
    );
    return {
      material,
      fingerprintSha384,
      record: {
        key_id: material.key_id,
        key_role: "owner",
        algorithm: "ecdsa-p256",
        public_key: material.classical_public_key,
        fingerprint_sha256: computeKeyFingerprints(classicalBytes).fingerprintSha256,
        label: "Account device",
        approved_at: material.cached_at,
        revoked_at: null,
        protocol_floor: PQ_PROTOCOL_FLOOR_HYBRID_V2,
        legacy_pin: false,
        pq_v2: {
          v: 2,
          role: "owner",
          suite: ACCOUNT_CONTROL_KEY_SUITE,
          classical_public_key: material.classical_public_key,
          ml_dsa_65_public_key: material.ml_dsa_65_public_key,
          hybrid_fingerprint_sha384: fingerprintSha384,
          hybrid_sas_fingerprint: sasFingerprint,
        },
      },
    };
  } catch {
    return null;
  }
}

/** Constant-time comparison of a recomputed fingerprint with a ticket pin. */
export function controlKeyFingerprintMatchesPin(recomputedSha384: string, pinnedSha384: string): boolean {
  return pqConstantTimeEqual(
    pqUtf8Encode(recomputedSha384.toLowerCase()),
    pqUtf8Encode(pinnedSha384.toLowerCase()),
  );
}

/** Load the cached material. A missing or damaged cache is empty: the cache grants nothing. */
export function readAccountControlKeyCacheSync(stateDir: string, nowIso: string): AccountControlKeyMaterial[] {
  let raw: unknown;
  try {
    // 32 keys of about 3.7 KB each, with headroom.
    const entry = readPrivateBrokerJsonEntrySync<unknown>(join(stateDir, ACCOUNT_CONTROL_KEYS_FILE), 262_144);
    if (!entry.exists) return [];
    raw = entry.value;
  } catch {
    return [];
  }
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const result: AccountControlKeyMaterial[] = [];
  for (const item of raw) {
    const material = parseAccountControlKeyMaterial(item, nowIso);
    if (material === null || seen.has(material.key_id) || result.length >= MAX_ACCOUNT_CONTROL_KEYS) continue;
    seen.add(material.key_id);
    result.push(material);
  }
  return result;
}

export function writeAccountControlKeyCacheSync(stateDir: string, materials: readonly AccountControlKeyMaterial[]): void {
  writePrivateBrokerJsonSync(join(stateDir, ACCOUNT_CONTROL_KEYS_FILE), [...materials]);
}

export interface DeniedControlKeyRecord {
  readonly key_id: string;
  readonly denied_at: string;
  readonly reason: "local_revoke";
}

export interface DeniedControlKeyStore {
  readonly records: Map<string, DeniedControlKeyRecord>;
  /**
   * True when the file exists but cannot be read as a tombstone list. The broker then admits no
   * account key at all, because it can no longer tell which ones the owner refused.
   */
  readonly unreadable: boolean;
}

export function readDeniedControlKeysSync(stateDir: string): DeniedControlKeyStore {
  const records = new Map<string, DeniedControlKeyRecord>();
  let raw: unknown;
  try {
    const entry = readPrivateBrokerJsonEntrySync<unknown>(join(stateDir, DENIED_CONTROL_KEYS_FILE), 262_144);
    if (!entry.exists) return { records, unreadable: false };
    raw = entry.value;
  } catch {
    return { records, unreadable: true };
  }
  if (!Array.isArray(raw)) return { records, unreadable: true };
  for (const item of raw) {
    const keyId =
      item !== null && typeof item === "object" && !Array.isArray(item)
        ? normalizeControlKeyId((item as Record<string, unknown>).key_id)
        : null;
    if (keyId === null) return { records, unreadable: true };
    const deniedAt = (item as Record<string, unknown>).denied_at;
    records.set(keyId, {
      key_id: keyId,
      denied_at: typeof deniedAt === "string" && deniedAt.length <= 64 ? deniedAt : "",
      reason: "local_revoke",
    });
  }
  return { records, unreadable: false };
}

export class ControlKeyAuthorityBusyError extends Error {
  readonly code = "control_key_authority_busy" as const;

  constructor(message: string) {
    super(message);
    this.name = "ControlKeyAuthorityBusyError";
  }
}

export interface BrokerControlKeyAuthorityLease {
  readonly token: string;
  readonly stateDir: string;
  release(): void;
}

function canonicalStateDirKey(stateDir: string): string {
  const abs = resolve(stateDir);
  try {
    return realpathSync(abs);
  } catch {
    return abs;
  }
}

function assertNoSymlinkIfExists(filePath: string): void {
  try {
    const st = lstatSync(filePath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing symlink control-key authority lock path: ${filePath}`);
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === "ENOENT") return;
    throw err;
  }
}

function isSqliteBusyError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const msg = err.message.toLowerCase();
  const code = String((err as { code?: unknown; errcode?: unknown }).code ?? "").toLowerCase();
  return (
    msg.includes("database is locked") ||
    msg.includes("database table is locked") ||
    msg.includes("sqlite_busy") ||
    code.includes("sqlite_busy")
  );
}

function sleepSyncMs(ms: number): void {
  if (ms <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Acquire a kernel-enforced process-lifetime OS exclusive lock via SQLite `PRAGMA locking_mode = EXCLUSIVE`.
 * No mtime heuristics and no pathname unlinking: the OS kernel holds the lock as long as the handle
 * stays open and releases it automatically on close or process death (including SIGKILL).
 *
 * Uses `busy_timeout = 0` plus close-and-jittered-retry so two concurrent contenders never deadlock
 * holding SQLite `SHARED` locks while waiting to upgrade to `EXCLUSIVE`.
 */
function openExclusiveControlKeyLockDb(stateDir: string, timeoutMs: number): DatabaseSync {
  ensureBrokerStateDir(stateDir);
  const lockDbPath = join(stateDir, CONTROL_KEY_AUTHORITY_LOCK_DB);
  const boundedTimeoutMs = Math.max(0, Math.floor(Number.isFinite(timeoutMs) ? timeoutMs : DEFAULT_LOCK_TIMEOUT_MS));
  const deadline = Date.now() + boundedTimeoutMs;

  while (true) {
    assertNoSymlinkIfExists(lockDbPath);
    assertNoSymlinkIfExists(`${lockDbPath}-journal`);
    assertNoSymlinkIfExists(`${lockDbPath}-wal`);
    assertNoSymlinkIfExists(`${lockDbPath}-shm`);

    const db = new DatabaseSync(lockDbPath);
    try {
      db.exec("PRAGMA busy_timeout = 0;");
      db.exec("PRAGMA synchronous = FULL;");
      db.exec("PRAGMA locking_mode = EXCLUSIVE;");
      db.exec(
        "BEGIN EXCLUSIVE; CREATE TABLE IF NOT EXISTS control_key_authority_lock (id INTEGER PRIMARY KEY CHECK (id = 1), holder TEXT NOT NULL); INSERT OR REPLACE INTO control_key_authority_lock (id, holder) VALUES (1, 'locked'); COMMIT;",
      );
      if (process.platform !== "win32") {
        chmodSync(lockDbPath, 0o600);
      }
      return db;
    } catch (err) {
      try {
        db.close();
      } catch {
        // ignore
      }
      if (isSqliteBusyError(err)) {
        const remainingMs = deadline - Date.now();
        if (remainingMs <= 0) {
          throw new ControlKeyAuthorityBusyError(
            `Control-key authority lock in ${stateDir} is held by an active broker or concurrent writer.`,
          );
        }
        const jitterMs = 4 + Math.floor(Math.random() * 17);
        sleepSyncMs(Math.min(jitterMs, remainingMs));
        continue;
      }
      throw err;
    }
  }
}

/**
 * Acquire writer ownership for the lifetime of a HostBroker instance, BEFORE reading
 * `trusted_control_keys.json` and `denied_control_keys.json` and held until `broker.close()`.
 * Serializes broker startup against concurrent offline CLI revokes and blocks offline file writes
 * while the broker is starting (including before IPC `owner.sock` binds) or running.
 */
export function acquireBrokerControlKeyAuthorityLeaseSync(
  stateDir: string,
  options?: { readonly timeoutMs?: number },
): BrokerControlKeyAuthorityLease {
  ensureBrokerStateDir(stateDir);
  const canonicalDir = canonicalStateDirKey(stateDir);
  if (activeBrokerControlKeyLocks.has(canonicalDir) || activeShortControlKeyLocks.has(canonicalDir)) {
    throw new ControlKeyAuthorityBusyError(
      `Control-key authority lock in ${stateDir} is already held in this process.`,
    );
  }
  const db = openExclusiveControlKeyLockDb(stateDir, options?.timeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS);
  const token = randomUUID();
  activeBrokerControlKeyLocks.set(canonicalDir, token);
  let released = false;
  return {
    token,
    stateDir: canonicalDir,
    release(): void {
      if (released) return;
      released = true;
      if (activeBrokerControlKeyLocks.get(canonicalDir) === token) {
        activeBrokerControlKeyLocks.delete(canonicalDir);
      }
      try {
        db.close();
      } catch {
        // ignore
      }
    },
  };
}

/**
 * Serialize cross-process reads and writes of control-key trust and tombstone state in `stateDir`
 * using kernel-enforced OS exclusive locking. Fails closed with `ControlKeyAuthorityBusyError`
 * when a live broker or concurrent writer holds ownership beyond `timeoutMs`.
 */
export function withControlKeyStateLockSync<T>(
  stateDir: string,
  fn: () => T,
  options?: { readonly timeoutMs?: number; readonly brokerLeaseToken?: string },
): T {
  ensureBrokerStateDir(stateDir);
  const canonicalDir = canonicalStateDirKey(stateDir);
  if (options?.brokerLeaseToken && activeBrokerControlKeyLocks.get(canonicalDir) === options.brokerLeaseToken) {
    return fn();
  }
  if (activeShortControlKeyLocks.has(canonicalDir)) {
    return fn();
  }
  if (activeBrokerControlKeyLocks.has(canonicalDir)) {
    throw new ControlKeyAuthorityBusyError(
      `Control-key authority lock in ${stateDir} is held by a live HostBroker in this process.`,
    );
  }
  const db = openExclusiveControlKeyLockDb(stateDir, options?.timeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS);
  activeShortControlKeyLocks.add(canonicalDir);
  try {
    return fn();
  } finally {
    activeShortControlKeyLocks.delete(canonicalDir);
    try {
      db.close();
    } catch {
      // ignore
    }
  }
}

export function writeDeniedControlKeysSync(
  stateDir: string,
  records: ReadonlyMap<string, DeniedControlKeyRecord>,
  brokerLeaseToken?: string,
): void {
  withControlKeyStateLockSync(
    stateDir,
    () => {
      writePrivateBrokerJsonSync(join(stateDir, DENIED_CONTROL_KEYS_FILE), [...records.values()]);
    },
    brokerLeaseToken ? { brokerLeaseToken } : undefined,
  );
}

export interface AddDeniedControlKeyTombstoneResult {
  readonly ok: boolean;
  readonly added: boolean;
  readonly reason?: "invalid_key_id" | "unreadable" | "full";
}

/**
 * Write a tombstone straight to the state directory under the shared OS control-key state lock.
 * Reports whether the write succeeded and whether the tombstone was newly added.
 */
export function addDeniedControlKeyTombstoneDetailedSync(
  stateDir: string,
  rawKeyId: string,
  nowIso: string,
  options?: { readonly timeoutMs?: number },
): AddDeniedControlKeyTombstoneResult {
  const keyId = normalizeControlKeyId(rawKeyId);
  if (keyId === null) return { ok: false, added: false, reason: "invalid_key_id" };
  return withControlKeyStateLockSync(
    stateDir,
    () => {
      const store = readDeniedControlKeysSync(stateDir);
      if (store.unreadable) return { ok: false, added: false, reason: "unreadable" };
      if (store.records.has(keyId)) return { ok: true, added: false };
      if (store.records.size >= MAX_DENIED_CONTROL_KEYS) return { ok: false, added: false, reason: "full" };
      store.records.set(keyId, { key_id: keyId, denied_at: nowIso, reason: "local_revoke" });
      writePrivateBrokerJsonSync(join(stateDir, DENIED_CONTROL_KEYS_FILE), [...store.records.values()]);
      return { ok: true, added: true };
    },
    options,
  );
}

/**
 * Write a tombstone straight to the state directory. For the local CLI when the broker is not
 * running; a running broker writes its own. Returns false when the key id is not a UUID, the
 * existing file is unreadable or the store is full, so the caller can report the failure.
 */
export function addDeniedControlKeyTombstoneSync(
  stateDir: string,
  rawKeyId: string,
  nowIso: string,
  options?: { readonly timeoutMs?: number },
): boolean {
  return addDeniedControlKeyTombstoneDetailedSync(stateDir, rawKeyId, nowIso, options).ok;
}
