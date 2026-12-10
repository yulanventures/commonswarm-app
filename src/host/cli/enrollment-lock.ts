/**
 * The one lock every writer of a host installation's identity and enrollment takes.
 *
 * `cswarm host enroll`, `cswarm host keys rotate --host-identity` and the Desktop app's unattended
 * and explicit setup all publish `device_identity.json`, `host_enrollment.json` and `policy.json`
 * in the same state directory. Each of them holds this lock around its check and its write, so no
 * two writers can both conclude "nothing is here yet" and publish over each other.
 *
 * Kernel-enforced, the same discipline as the broker's control key authority lock: SQLite
 * `locking_mode = EXCLUSIVE` on a handle that stays open for the critical section, with
 * `busy_timeout = 0` and a close-and-jittered-retry loop. The kernel releases the lock when the
 * handle closes or the process dies. No timestamp heuristics and no lock file removal.
 *
 * The lock is not reentrant. Take it at an entry point, never inside a helper another holder calls.
 */
import { chmodSync, lstatSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { ensureHostStateDir } from "./state.js";

/** Lock database in the host state directory. The name predates the shared helper and is kept. */
export const HOST_ENROLLMENT_LOCK_DB = "auto-enroll.lock.sqlite";
/** The Desktop app's journal of an unattended enrollment that has not finished publishing. */
export const HOST_AUTO_ENROLL_JOURNAL_FILE = "auto_enroll_journal.json";

export const DEFAULT_HOST_ENROLLMENT_LOCK_TIMEOUT_MS = 5_000;

export class InstallationBusyError extends Error {
  readonly code = "installation_busy" as const;
  constructor() {
    super("Another process is changing this Mac's host installation.");
    this.name = "InstallationBusyError";
  }
}

/** A state directory key that is the same for every spelling of the same directory. */
export function canonicalHostStateDirKey(dir: string): string {
  const abs = resolve(dir);
  try {
    return realpathSync(abs);
  } catch {
    return abs;
  }
}

function assertNoSymlinkIfExists(filePath: string): void {
  try {
    if (lstatSync(filePath).isSymbolicLink()) {
      throw new Error("Refusing a symlinked installation lock.");
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === "ENOENT") return;
    throw err;
  }
}

function isSqliteBusyError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const message = err.message.toLowerCase();
  const code = String((err as { code?: unknown }).code ?? "").toLowerCase();
  return (
    message.includes("database is locked") ||
    message.includes("database table is locked") ||
    message.includes("sqlite_busy") ||
    code.includes("sqlite_busy")
  );
}

interface LockHandle {
  close(): void;
}

async function openExclusiveEnrollmentLock(stateDir: string, timeoutMs: number): Promise<LockHandle> {
  const { DatabaseSync } = await import("node:sqlite");
  const lockDbPath = join(stateDir, HOST_ENROLLMENT_LOCK_DB);
  const deadline = Date.now() + Math.max(0, Math.floor(Number.isFinite(timeoutMs) ? timeoutMs : 0));
  for (;;) {
    for (const suffix of ["", "-journal", "-wal", "-shm"]) assertNoSymlinkIfExists(lockDbPath + suffix);
    const db = new DatabaseSync(lockDbPath);
    try {
      db.exec("PRAGMA busy_timeout = 0;");
      db.exec("PRAGMA synchronous = FULL;");
      db.exec("PRAGMA locking_mode = EXCLUSIVE;");
      db.exec(
        "BEGIN EXCLUSIVE; CREATE TABLE IF NOT EXISTS installation_lock (id INTEGER PRIMARY KEY CHECK (id = 1), holder TEXT NOT NULL); INSERT OR REPLACE INTO installation_lock (id, holder) VALUES (1, 'locked'); COMMIT;",
      );
      if (process.platform !== "win32") chmodSync(lockDbPath, 0o600);
      return db;
    } catch (err) {
      try {
        db.close();
      } catch {
        // ignore
      }
      if (!isSqliteBusyError(err)) throw err;
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) throw new InstallationBusyError();
      await delay(Math.min(10 + Math.floor(Math.random() * 30), remainingMs));
    }
  }
}

const enrollmentQueues = new Map<string, Promise<void>>();

/**
 * Every lock handle that is currently held. A handle that nothing references can be finalized,
 * which closes it and gives up the OS lock while the process is still inside its critical
 * section. Holding it here ties the lock to `close()` and to process exit, and to nothing else.
 */
const heldEnrollmentLocks = new Set<LockHandle>();

/**
 * Run `fn` as the only writer of this host installation: after every earlier call in this
 * process, and while holding the OS exclusive lock against every other process.
 */
export async function withHostEnrollmentLock<T>(
  stateDir: string | undefined,
  fn: () => Promise<T>,
  options: { readonly timeoutMs?: number } = {},
): Promise<T> {
  const key = canonicalHostStateDirKey(ensureHostStateDir(stateDir).stateDir);
  const previous = enrollmentQueues.get(key) ?? Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((resolveGate) => {
    release = resolveGate;
  });
  const tail = previous.then(() => gate);
  enrollmentQueues.set(key, tail);
  await previous;
  try {
    const paths = ensureHostStateDir(stateDir);
    const lock = await openExclusiveEnrollmentLock(
      paths.stateDir,
      options.timeoutMs ?? DEFAULT_HOST_ENROLLMENT_LOCK_TIMEOUT_MS,
    );
    heldEnrollmentLocks.add(lock);
    try {
      return await fn();
    } finally {
      heldEnrollmentLocks.delete(lock);
      try {
        lock.close();
      } catch {
        // ignore
      }
    }
  } finally {
    release();
    if (enrollmentQueues.get(key) === tail) enrollmentQueues.delete(key);
  }
}
