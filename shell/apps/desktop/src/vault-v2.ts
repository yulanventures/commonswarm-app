/**
 * Desktop main-process PQC Slice D App-Owned 256-Bit Local Vault adapter
 * (`commonswarm-local-vault-v2`).
 *
 * Security invariants:
 * - NEVER reads the macOS Keychain directly, NEVER enumerates system credential stores,
 *   NEVER accesses browser password stores or browser profile files, and NEVER exposes
 *   vault secrets or KEKs over Electron renderer IPC.
 * - Explicitly refuses weak wrapper-only storage (Electron `safeStorage` alone) for the
 *   256-bit vault KEK. Requires either:
 *   1. An approved app-owned non-synced platform key handle (`DesktopAppKeyHandlePort`)
 *      performing wrap/unwrap internally with backup and sync disabled, OR
 *   2. A separately provisioned 256-bit high-entropy unlock key (`provisionedUnlockKey`).
 *   Otherwise persistence is disabled (fail-closed) and the vault stays locked.
 * - Supports atomic in-process v1 -> v2 migration from legacy `EncryptedDesktopCredentialStore`
 *   (`credentials.vault.json`) into `credentials.vault.v2.json` with 0600 atomic write +
 *   fsync + rename, verified decrypt readback, and secure removal of legacy file ONLY after
 *   verified readback.
 */
import { existsSync, readFileSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import type { KeyValueStoragePort } from "../../../packages/contracts/src/index.ts";
import {
  LOCAL_VAULT_V2_SCHEMAS,
  LocalVaultV2Error,
  assertApprovedPersistentVaultKeyHandle,
  assertNoVaultSecretInIpcPayload,
  createDisabledPersistenceHandle,
  createProvisionedUnlockKeyHandle,
  type InProcessVaultMigrationResult,
  type LegacyV1MigrationEntry,
  type LocalVaultRecordSlot,
  type VaultKeyHandle,
  type WrappedVaultKekV2,
  type LocalVaultKekWrapContext,
} from "../../../../src/host/broker/local-vault-v2.js";
import {
  FileLocalVaultV2,
  migrateLegacyFileToLocalVaultV2,
  type AtomicWrite0600Hooks,
} from "../../../../src/host/broker/local-vault-v2-fs.js";
import {
  pqUtf8Encode,
  pqZeroBytes,
  type PqCryptoProvider,
} from "../../../../src/host/broker/pq-crypto.js";
import {
  assertSafeStorageStrong,
  type ElectronSafeStoragePort,
} from "./credential-vault.ts";

export { assertNoVaultSecretInIpcPayload };

/**
 * Approved app-owned OS platform key handle for Electron main process (for example,
 * Secure Enclave / CNG / TPM app-owned non-synced wrapping handle performing unwrap
 * internally without reading or enumerating the system Keychain or browser stores).
 */
export interface DesktopAppKeyHandlePort {
  readonly handleId: string;
  readonly backupDisabled: boolean;
  readonly syncDisabled: boolean;
  readonly performsInternalUnwrap: boolean;
  /** Must be false; Electron safeStorage alone is rejected as a weak wrapper. */
  readonly isSafeStorageOnlyWrapper?: boolean;
  isAvailable(): boolean | Promise<boolean>;
  wrapKek(kekBytes: Uint8Array, context: LocalVaultKekWrapContext): Promise<WrappedVaultKekV2>;
  unwrapKek(wrapped: WrappedVaultKekV2, context: LocalVaultKekWrapContext): Promise<Uint8Array<ArrayBuffer>>;
  lock?(): void;
}

export function adaptDesktopAppKeyHandle(port: DesktopAppKeyHandlePort): VaultKeyHandle {
  return {
    capabilities: Object.freeze({
      handleId: port.handleId,
      trustClass: "app_owned_hardware_handle",
      backupDisabled: port.backupDisabled,
      syncDisabled: port.syncDisabled,
      performsInternalUnwrap: port.performsInternalUnwrap,
      isWeakWrapperOnly: port.isSafeStorageOnlyWrapper === true,
      persistenceAllowed: true,
    }),
    isAvailable: () => port.isAvailable(),
    wrapKek: (kekBytes, context) => port.wrapKek(kekBytes, context),
    unwrapKek: (wrapped, context) => port.unwrapKek(wrapped, context),
    lock: port.lock ? () => port.lock?.() : undefined,
  };
}

export interface DesktopLocalVaultV2Options {
  readonly dataDir: string;
  readonly vaultId?: string;
  readonly fileName?: string;
  /** Approved app-owned non-synced platform key handle (preferred). */
  readonly appKeyHandle?: DesktopAppKeyHandlePort | null;
  /** Separately provisioned 256-bit high-entropy unlock key when no native handle exists. */
  readonly provisionedUnlockKey?: Uint8Array | null;
  readonly provisionedHandleId?: string;
  readonly provider?: PqCryptoProvider;
  readonly maxWritesPerKek?: bigint | number;
}

/**
 * Resolve the Desktop main-process `VaultKeyHandle`.
 * Fails closed / disables persistence if neither an approved app-owned non-synced handle
 * nor a separately provisioned high-entropy 256-bit unlock key is provided.
 */
export function resolveDesktopVaultKeyHandle(options: {
  readonly appKeyHandle?: DesktopAppKeyHandlePort | null;
  readonly provisionedUnlockKey?: Uint8Array | null;
  readonly provisionedHandleId?: string;
  readonly provider?: PqCryptoProvider;
}): VaultKeyHandle {
  if (options.appKeyHandle) {
    return adaptDesktopAppKeyHandle(options.appKeyHandle);
  }
  if (options.provisionedUnlockKey) {
    return createProvisionedUnlockKeyHandle({
      handleId: options.provisionedHandleId ?? "desktop-provisioned-unlock-v2",
      unlockKey: options.provisionedUnlockKey,
      provider: options.provider,
    });
  }
  return createDisabledPersistenceHandle(
    "Desktop local vault v2 persistence disabled: no approved app-owned key handle or separately provisioned 256-bit unlock key configured.",
  );
}

/**
 * Main-process-only Desktop 256-bit local vault v2.
 * Plaintext secrets NEVER touch disk, `TMPDIR`, logs, or renderer IPC.
 */
export class DesktopLocalVaultV2 {
  readonly vaultPath: string;
  readonly keyHandle: VaultKeyHandle;
  private readonly store: FileLocalVaultV2;

  constructor(options: DesktopLocalVaultV2Options) {
    this.vaultPath = join(options.dataDir, options.fileName ?? "credentials.vault.v2.json");
    this.keyHandle = resolveDesktopVaultKeyHandle(options);
    this.store = new FileLocalVaultV2({
      vaultId: options.vaultId ?? "commonswarm-desktop-vault-v2",
      filePath: this.vaultPath,
      keyHandle: this.keyHandle,
      provider: options.provider,
      maxWritesPerKek: options.maxWritesPerKek,
    });
  }

  isLocked(): boolean {
    return this.store.isLocked();
  }

  lock(): void {
    this.store.lock();
  }

  destroy(): void {
    this.store.destroy();
  }

  async openOrCreate(): Promise<void> {
    await assertApprovedPersistentVaultKeyHandle(this.keyHandle);
    await this.store.openOrCreate();
  }

  async openExisting(): Promise<void> {
    await assertApprovedPersistentVaultKeyHandle(this.keyHandle);
    await this.store.openExisting();
  }

  async setSecret(slot: LocalVaultRecordSlot, value: string): Promise<void> {
    await this.store.setString(slot, value);
  }

  async getSecret(slot: LocalVaultRecordSlot): Promise<string | null> {
    return await this.store.getString(slot);
  }

  async deleteSecret(slot: LocalVaultRecordSlot): Promise<boolean> {
    return await this.store.deleteRecord(slot);
  }

  async rotateKek(): Promise<bigint> {
    return await this.store.rotateKek();
  }

  getActiveKeyVersion(): bigint {
    return this.store.vault.getActiveKeyVersion();
  }

  listSlots(): readonly LocalVaultRecordSlot[] {
    return this.store.vault.listSlots();
  }
}

export interface MigrateDesktopV1ToV2Options {
  readonly dataDir: string;
  readonly legacyFileName?: string;
  readonly targetV2FileName?: string;
  readonly vaultId?: string;
  /** Legacy v1 Electron safeStorage port used ONLY in-process to read existing v1 entries. */
  readonly legacySafeStorage: ElectronSafeStoragePort;
  readonly platform?: NodeJS.Platform;
  readonly appKeyHandle?: DesktopAppKeyHandlePort | null;
  readonly provisionedUnlockKey?: Uint8Array | null;
  readonly provisionedHandleId?: string;
  readonly mapLegacyKeyToSlot?: (legacyKey: string) => LocalVaultRecordSlot;
  readonly provider?: PqCryptoProvider;
  readonly writeHooks?: AtomicWrite0600Hooks;
  readonly afterPersistBeforeReadback?: (targetV2Path: string) => void;
}

/**
 * Atomic in-process v1 -> v2 Desktop vault migration:
 * - Reads existing `credentials.vault.json` entries in-process using legacy `safeStorage`
 *   (strictly rejecting weak backends).
 * - Encrypts into `credentials.vault.v2.json` behind the approved v2 `VaultKeyHandle`
 *   using atomic 0600 temp file + fsync + rename (never `TMPDIR`).
 * - Verifies exact decrypt readback from disk before securely overwriting and removing
 *   `credentials.vault.json`.
 * - Preserves `credentials.vault.json` completely intact if any error occurs.
 */
export async function migrateDesktopV1VaultToV2(
  options: MigrateDesktopV1ToV2Options,
): Promise<InProcessVaultMigrationResult> {
  const legacyPath = join(options.dataDir, options.legacyFileName ?? "credentials.vault.json");
  const targetV2Path = join(options.dataDir, options.targetV2FileName ?? "credentials.vault.v2.json");
  const keyHandle = resolveDesktopVaultKeyHandle(options);
  await assertApprovedPersistentVaultKeyHandle(keyHandle);

  if (!existsSync(legacyPath)) {
    throw new LocalVaultV2Error("migration_failed", "Legacy Desktop v1 vault file does not exist.");
  }

  assertSafeStorageStrong(options.legacySafeStorage, options.platform ?? process.platform);
  const rawLegacy = readFileSync(legacyPath, "utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawLegacy);
  } catch {
    throw new LocalVaultV2Error("migration_failed", "Legacy Desktop v1 vault is not valid JSON.");
  }
  if (
    !parsed ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    (parsed as { version?: unknown }).version !== 1 ||
    !(parsed as { entries?: unknown }).entries ||
    typeof (parsed as { entries?: unknown }).entries !== "object" ||
    Array.isArray((parsed as { entries?: unknown }).entries)
  ) {
    throw new LocalVaultV2Error("migration_failed", "Legacy Desktop v1 vault has invalid schema.");
  }

  const legacyEntriesObj = (parsed as { entries: Record<string, unknown> }).entries;
  const migrationEntries: LegacyV1MigrationEntry[] = [];
  const defaultMapper = (legacyKey: string): LocalVaultRecordSlot => ({
    schema: LOCAL_VAULT_V2_SCHEMAS.credentials,
    logical_slot: legacyKey,
    account_id: "-",
  });
  const mapper = options.mapLegacyKeyToSlot ?? defaultMapper;

  try {
    for (const [legacyKey, encodedVal] of Object.entries(legacyEntriesObj)) {
      if (typeof encodedVal !== "string" || encodedVal.length === 0) {
        throw new LocalVaultV2Error("migration_failed", "Legacy v1 vault contains malformed entry.");
      }
      const cipherBuf = Buffer.from(encodedVal, "base64");
      const plainStr = options.legacySafeStorage.decryptString(cipherBuf);
      const slot = mapper(legacyKey);
      migrationEntries.push({
        schema: slot.schema,
        logical_slot: slot.logical_slot,
        account_id: slot.account_id,
        plaintext: pqUtf8Encode(plainStr),
      });
    }

    return await migrateLegacyFileToLocalVaultV2({
      vaultId: options.vaultId ?? "commonswarm-desktop-vault-v2",
      keyHandle,
      targetV2Path,
      legacyFilePath: legacyPath,
      entries: migrationEntries,
      provider: options.provider,
      writeHooks: options.writeHooks,
      afterPersistBeforeReadback: options.afterPersistBeforeReadback,
    });
  } finally {
    for (const entry of migrationEntries) {
      pqZeroBytes(entry.plaintext);
    }
  }
}

export interface DesktopLocalVaultV2StorageAdapterOptions {
  readonly dataDir: string;
  readonly vaultId: string;
  readonly schema: string;
  readonly fileName: string;
  readonly legacyFileName?: string;
  readonly appKeyHandle?: DesktopAppKeyHandlePort | null;
  readonly provisionedUnlockKey?: Uint8Array | null;
  readonly provisionedHandleId?: string;
  readonly legacySafeStorage?: ElectronSafeStoragePort;
  readonly platform?: NodeJS.Platform;
  readonly migrateLegacyV1?: boolean;
  readonly provider?: PqCryptoProvider;
  readonly maxWritesPerKek?: bigint | number;
}

/**
 * Production main-process `KeyValueStoragePort` backed by `DesktopLocalVaultV2`.
 *
 * Security invariants:
 * - Starts strictly LOCKED (`isLocked() === true`) until `initializeOrMigrate()` unlocks
 *   or initializes the vault with an approved non-synced app key handle or separately
 *   provisioned 256-bit high-entropy unlock key.
 * - Any read/write/remove while locked throws `LocalVaultV2Error("vault_locked")` with
 *   zero fallback to legacy `safeStorage` or plaintext disk storage.
 * - On startup, if a legacy v1 vault file exists and the v2 vault does not, runs atomic
 *   in-process `migrateDesktopV1VaultToV2` with verified readback before removing legacy.
 * - Serializes encrypted writes to disk (`flushPendingWrites()`) and zeroes all cached
 *   entries and KEKs immediately on `lock()` or `destroy()`.
 */
export class DesktopLocalVaultV2StorageAdapter implements KeyValueStoragePort {
  readonly vault: DesktopLocalVaultV2;
  private readonly options: DesktopLocalVaultV2StorageAdapterOptions;
  private readonly cache = new Map<string, string>();
  private unlocked = false;
  private migratedFromV1 = false;
  private writeChain: Promise<void> = Promise.resolve();
  private lastWriteError: unknown = null;

  constructor(options: DesktopLocalVaultV2StorageAdapterOptions) {
    this.options = options;
    this.vault = new DesktopLocalVaultV2({
      dataDir: options.dataDir,
      vaultId: options.vaultId,
      fileName: options.fileName,
      appKeyHandle: options.appKeyHandle,
      provisionedUnlockKey: options.provisionedUnlockKey,
      provisionedHandleId: options.provisionedHandleId,
      provider: options.provider,
      maxWritesPerKek: options.maxWritesPerKek,
    });
  }

  isLocked(): boolean {
    return !this.unlocked || this.vault.isLocked();
  }

  wasMigratedFromV1(): boolean {
    return this.migratedFromV1;
  }

  getActiveKeyVersion(): bigint {
    return this.vault.getActiveKeyVersion();
  }

  async initializeOrMigrate(): Promise<{ readonly migratedFromV1: boolean }> {
    this.lock();
    try {
      await assertApprovedPersistentVaultKeyHandle(this.vault.keyHandle);
      const legacyPath = this.options.legacyFileName
        ? join(this.options.dataDir, this.options.legacyFileName)
        : null;
      const shouldMigrate =
        this.options.migrateLegacyV1 !== false &&
        legacyPath !== null &&
        existsSync(legacyPath) &&
        !existsSync(this.vault.vaultPath);

      if (shouldMigrate && legacyPath) {
        if (!this.options.legacySafeStorage) {
          throw new LocalVaultV2Error(
            "migration_failed",
            "Legacy v1 vault exists but legacySafeStorage was not provided for in-process migration.",
          );
        }
        await migrateDesktopV1VaultToV2({
          dataDir: this.options.dataDir,
          legacyFileName: this.options.legacyFileName,
          targetV2FileName: this.options.fileName,
          vaultId: this.options.vaultId,
          legacySafeStorage: this.options.legacySafeStorage,
          platform: this.options.platform,
          appKeyHandle: this.options.appKeyHandle,
          provisionedUnlockKey: this.options.provisionedUnlockKey,
          provisionedHandleId: this.options.provisionedHandleId,
          mapLegacyKeyToSlot: (legacyKey) => ({
            schema: this.options.schema,
            logical_slot: legacyKey,
            account_id: "-",
          }),
          provider: this.options.provider,
        });
        this.migratedFromV1 = true;
      }

      await this.vault.openOrCreate();
      this.cache.clear();
      for (const slot of this.vault.listSlots()) {
        if (slot.schema !== this.options.schema || slot.account_id !== "-") continue;
        const plain = await this.vault.getSecret(slot);
        if (plain !== null) {
          this.cache.set(slot.logical_slot, plain);
        }
      }
      this.lastWriteError = null;
      this.unlocked = true;
      return { migratedFromV1: this.migratedFromV1 };
    } catch (err) {
      this.lock();
      throw err;
    }
  }

  private assertUnlocked(): void {
    if (this.isLocked()) {
      throw new LocalVaultV2Error(
        "vault_locked",
        "Desktop local vault v2 is locked; refusing credential access without approved key handle.",
      );
    }
    if (this.lastWriteError !== null) {
      const err = this.lastWriteError;
      this.lock();
      throw err instanceof LocalVaultV2Error
        ? err
        : new LocalVaultV2Error("vault_locked", "Desktop local vault v2 locked after persistence error.");
    }
  }

  getItem(key: string): string | null {
    this.assertUnlocked();
    return this.cache.get(key) ?? null;
  }

  setItem(key: string, value: string): void {
    this.assertUnlocked();
    this.cache.set(key, value);
    this.enqueuePersist(async () => {
      await this.vault.setSecret(
        { schema: this.options.schema, logical_slot: key, account_id: "-" },
        value,
      );
    });
  }

  removeItem(key: string): void {
    this.assertUnlocked();
    if (!this.cache.has(key)) return;
    this.cache.delete(key);
    this.enqueuePersist(async () => {
      await this.vault.deleteSecret({
        schema: this.options.schema,
        logical_slot: key,
        account_id: "-",
      });
    });
  }

  wipeAll(): void {
    this.assertUnlocked();
    const keys = [...this.cache.keys()];
    this.cache.clear();
    this.enqueuePersist(async () => {
      for (const k of keys) {
        await this.vault.deleteSecret({
          schema: this.options.schema,
          logical_slot: k,
          account_id: "-",
        });
      }
      if (existsSync(this.vault.vaultPath)) {
        unlinkSync(this.vault.vaultPath);
      }
    });
  }

  private enqueuePersist(op: () => Promise<void>): void {
    this.writeChain = this.writeChain
      .then(async () => {
        await op();
      })
      .catch((err) => {
        this.lastWriteError = err;
        this.lock();
      });
  }

  async flushPendingWrites(): Promise<void> {
    await this.writeChain;
    if (this.lastWriteError !== null) {
      const err = this.lastWriteError;
      this.lastWriteError = null;
      throw err instanceof LocalVaultV2Error
        ? err
        : new LocalVaultV2Error("vault_locked", "Desktop local vault v2 write failed; vault locked.");
    }
  }

  lock(): void {
    this.unlocked = false;
    this.cache.clear();
    this.vault.lock();
  }

  async destroy(): Promise<void> {
    try {
      await this.writeChain;
    } catch {
      // Lock/zero unconditionally during shutdown.
    }
    this.unlocked = false;
    this.cache.clear();
    this.vault.destroy();
  }
}
