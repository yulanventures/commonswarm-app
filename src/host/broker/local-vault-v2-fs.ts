/**
 * Node POSIX atomic 0600 filesystem persistence and in-process v1 -> v2 file migration
 * for `LocalVaultV2`.
 *
 * Security invariants:
 * - Temp files are created strictly inside the vault's own 0700 directory (NEVER `os.tmpdir()`
 *   or default macOS `TMPDIR`), using `O_WRONLY | O_CREAT | O_EXCL` mode `0o600`, explicit
 *   `fsyncSync`, `chmodSync(0o600)`, atomic `renameSync`, and best-effort parent directory fsync.
 * - Rejects symlinks (`lstatSync().isSymbolicLink()`) on vault target paths and legacy sources.
 * - Atomic in-process v1 -> v2 migration verifies exact decrypt readback from the newly written
 *   v2 file BEFORE overwriting and unlinking the legacy file, preserving the legacy file intact
 *   on any mid-write or verification error.
 * - Never touches macOS Keychain, browser password stores, or system credential stores.
 */
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";
import {
  LocalVaultV2,
  LocalVaultV2Error,
  migrateV1EntriesInProcess,
  type InProcessVaultMigrationResult,
  type LegacyV1MigrationEntry,
  type LocalVaultRecordSlot,
  type LocalVaultV2Options,
  type VaultKeyHandle,
} from "./local-vault-v2.js";
import type { PqCryptoProvider } from "./pq-crypto.js";

function assertNotSymlinkIfExists(filePath: string): void {
  if (!existsSync(filePath)) return;
  const st = lstatSync(filePath);
  if (st.isSymbolicLink()) {
    throw new LocalVaultV2Error("invalid_envelope", "Refusing symlink vault path.");
  }
}

function bestEffortFsyncDir(dirPath: string): void {
  let fd: number | null = null;
  try {
    fd = openSync(dirPath, fsConstants.O_RDONLY);
    fsyncSync(fd);
  } catch {
    // Best-effort on platforms or filesystems that do not allow fsync on directories.
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors after fsync.
      }
    }
  }
}

export interface AtomicWrite0600Hooks {
  /** Optional fault-injection hook for testing crash/failure before rename. */
  readonly beforeRename?: (tmpPath: string, targetPath: string) => void;
}

/**
 * Atomically persist UTF-8 bytes to `filePath` with mode `0600` inside `dirname(filePath)`
 * (never `TMPDIR`), using `O_EXCL` temp creation + `fsync` + `rename`.
 */
export function writeVaultFileAtomic0600(
  filePath: string,
  contentUtf8: string,
  hooks?: AtomicWrite0600Hooks,
): void {
  assertNotSymlinkIfExists(filePath);
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dir, 0o700);
  } catch {
    // Best-effort on non-POSIX filesystems.
  }

  const suffix = randomBytes(12).toString("hex");
  const tmpPath = `${filePath}.${process.pid}.${suffix}.tmp`;
  const payload = Buffer.from(contentUtf8, "utf8");
  let fd: number | null = null;
  try {
    fd = openSync(
      tmpPath,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL,
      0o600,
    );
    let offset = 0;
    while (offset < payload.byteLength) {
      const written = writeSync(fd, payload, offset, payload.byteLength - offset);
      if (written <= 0) {
        throw new Error("Short write while persisting vault file.");
      }
      offset += written;
    }
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    try {
      chmodSync(tmpPath, 0o600);
    } catch {
      // Best-effort on non-POSIX filesystems.
    }
    hooks?.beforeRename?.(tmpPath, filePath);
    renameSync(tmpPath, filePath);
    bestEffortFsyncDir(dir);
  } catch (err) {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close error during failure cleanup.
      }
    }
    try {
      if (existsSync(tmpPath)) {
        unlinkSync(tmpPath);
      }
    } catch {
      // Ignore temp cleanup error.
    }
    throw err;
  } finally {
    payload.fill(0);
  }
}

/**
 * Best-effort secure removal of a legacy plaintext/v1 file: overwrites file bytes with
 * zeroes + `fsync`, then unlinks. Rejects symlinks.
 */
export function secureRemoveLegacyFile(filePath: string): void {
  if (!existsSync(filePath)) return;
  const st = lstatSync(filePath);
  if (st.isSymbolicLink()) {
    throw new LocalVaultV2Error("migration_failed", "Refusing to unlink symlink legacy file.");
  }
  const size = st.size;
  if (size > 0) {
    let fd: number | null = null;
    try {
      fd = openSync(filePath, fsConstants.O_WRONLY);
      const zeros = Buffer.alloc(Math.min(size, 65_536), 0);
      let remaining = size;
      let pos = 0;
      while (remaining > 0) {
        const chunk = Math.min(remaining, zeros.byteLength);
        writeSync(fd, zeros, 0, chunk, pos);
        pos += chunk;
        remaining -= chunk;
      }
      fsyncSync(fd);
    } catch {
      // Proceed to unlink even if overwrite is restricted by filesystem.
    } finally {
      if (fd !== null) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close error.
        }
      }
    }
  }
  unlinkSync(filePath);
  bestEffortFsyncDir(dirname(filePath));
}

/**
 * File-backed `LocalVaultV2` persisting atomically to a 0600 file inside the app-owned
 * state directory (never `TMPDIR`).
 */
export class FileLocalVaultV2 {
  readonly filePath: string;
  readonly vault: LocalVaultV2;

  constructor(options: LocalVaultV2Options & { readonly filePath: string }) {
    this.filePath = options.filePath;
    this.vault = new LocalVaultV2(options);
  }

  isLocked(): boolean {
    return this.vault.isLocked();
  }

  lock(): void {
    this.vault.lock();
  }

  destroy(): void {
    this.vault.destroy();
  }

  async openOrCreate(): Promise<void> {
    assertNotSymlinkIfExists(this.filePath);
    if (!existsSync(this.filePath)) {
      await this.vault.initializeNew();
      this.flush();
      return;
    }
    const raw = readFileSync(this.filePath, "utf8");
    await this.vault.loadFromDocumentJson(raw);
  }

  async openExisting(): Promise<void> {
    assertNotSymlinkIfExists(this.filePath);
    if (!existsSync(this.filePath)) {
      this.vault.lock();
      throw new LocalVaultV2Error("vault_locked", "Local vault v2 file does not exist.");
    }
    const raw = readFileSync(this.filePath, "utf8");
    await this.vault.loadFromDocumentJson(raw);
  }

  flush(hooks?: AtomicWrite0600Hooks): void {
    const serialized = this.vault.exportDocumentJson();
    writeVaultFileAtomic0600(this.filePath, serialized, hooks);
  }

  async setString(slot: LocalVaultRecordSlot, value: string): Promise<void> {
    await this.vault.setString(slot, value);
    this.flush();
  }

  async getString(slot: LocalVaultRecordSlot): Promise<string | null> {
    return await this.vault.getString(slot);
  }

  async setBytes(slot: LocalVaultRecordSlot, value: Uint8Array): Promise<void> {
    await this.vault.setBytes(slot, value);
    this.flush();
  }

  async getBytes(slot: LocalVaultRecordSlot): Promise<Uint8Array<ArrayBuffer> | null> {
    return await this.vault.getBytes(slot);
  }

  async deleteRecord(slot: LocalVaultRecordSlot): Promise<boolean> {
    const removed = await this.vault.deleteRecord(slot);
    if (removed) this.flush();
    return removed;
  }

  async rotateKek(): Promise<bigint> {
    const nextVersion = await this.vault.rotateKek();
    this.flush();
    return nextVersion;
  }
}

/**
 * Atomically migrate legacy v1 entries into a new `LocalVaultV2` file on disk:
 * 1. Writes v2 file atomically (0600 temp in target dir + fsync + rename).
 * 2. Re-reads from disk and verifies exact decrypt parity for every migrated record.
 * 3. Securely removes `legacyFilePath` (zero overwrite + fsync + unlink) ONLY after
 *    100% verified readback. Any failure leaves `legacyFilePath` completely intact.
 */
export async function migrateLegacyFileToLocalVaultV2(options: {
  readonly vaultId: string;
  readonly keyHandle: VaultKeyHandle;
  readonly targetV2Path: string;
  readonly legacyFilePath: string;
  readonly entries: readonly LegacyV1MigrationEntry[];
  readonly provider?: PqCryptoProvider;
  readonly writeHooks?: AtomicWrite0600Hooks;
  readonly afterPersistBeforeReadback?: (targetV2Path: string) => void;
}): Promise<InProcessVaultMigrationResult> {
  assertNotSymlinkIfExists(options.targetV2Path);
  assertNotSymlinkIfExists(options.legacyFilePath);
  return await migrateV1EntriesInProcess({
    vaultId: options.vaultId,
    keyHandle: options.keyHandle,
    entries: options.entries,
    provider: options.provider,
    persistSerializedV2(serializedJson) {
      writeVaultFileAtomic0600(options.targetV2Path, serializedJson, options.writeHooks);
      options.afterPersistBeforeReadback?.(options.targetV2Path);
    },
    readBackSerializedV2() {
      assertNotSymlinkIfExists(options.targetV2Path);
      return readFileSync(options.targetV2Path, "utf8");
    },
    removeLegacySource() {
      secureRemoveLegacyFile(options.legacyFilePath);
    },
  });
}
