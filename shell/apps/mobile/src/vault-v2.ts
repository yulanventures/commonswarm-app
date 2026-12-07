/**
 * Mobile native PQC Slice D App-Owned 256-Bit Local Vault adapter
 * (`commonswarm-local-vault-v2`).
 *
 * Zero `node:*` or `Buffer` imports so Expo iOS, Android, Hermes, and Node unit tests
 * share identical pure TypeScript/WebCrypto code.
 *
 * Security invariants:
 * - Generates a 32-byte vault KEK wrapped inside an app-owned native keystore handle
 *   (iOS Secure Enclave / Keychain or Android StrongBox / Keystore) performing unwrap
 *   internally with mandatory `backupDisabled: true`, `syncDisabled: true`,
 *   `deviceOnly: true`, and `AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY`.
 * - NEVER enumerates system credential stores, NEVER accesses browser profiles, and
 *   NEVER falls back to plaintext AsyncStorage or SQLite.
 * - Where an approved native handle is unavailable, requires a separately provisioned
 *   256-bit high-entropy unlock key or disables persistence (vault stays locked on errors).
 * - Supports atomic in-process v1 -> v2 migration from `MobileSecureCredentialStore`
 *   with verified decrypt readback BEFORE deleting legacy slots and flushing deletes.
 */
import {
  LOCAL_VAULT_V2_SCHEMAS,
  LocalVaultV2,
  LocalVaultV2Error,
  assertApprovedPersistentVaultKeyHandle,
  createDisabledPersistenceHandle,
  createProvisionedUnlockKeyHandle,
  migrateV1EntriesInProcess,
  type InProcessVaultMigrationResult,
  type LegacyV1MigrationEntry,
  type LocalVaultKekWrapContext,
  type LocalVaultRecordSlot,
  type VaultKeyHandle,
  type WrappedVaultKekV2,
} from "../../../packages/session-client/src/local-vault-v2.ts";
import {
  pqUtf8Encode,
  pqZeroBytes,
  type PqCryptoProvider,
} from "../../../packages/session-client/src/pq-crypto.ts";
import type { KeyValueStoragePort } from "../../../packages/contracts/src/index.ts";
import { MOBILE_KEYCHAIN_ACCESSIBILITY } from "./constants.ts";
import type { MobileKeychainAccessibility, MobileSecureCredentialStore } from "./secure-storage.ts";

export interface MobileVaultPersistencePort {
  readDocumentJson(): Promise<string | null> | string | null;
  writeDocumentJsonAtomic(json: string): Promise<void> | void;
  deleteDocument?(): Promise<void> | void;
}

/**
 * Approved native mobile app-owned key handle (iOS Secure Enclave / Keychain or
 * Android Keystore / StrongBox) that wraps and unwraps the 32-byte vault KEK internally
 * with OS backup and cross-device sync explicitly disabled.
 */
export interface MobileNativeVaultKeyHandlePort {
  readonly handleId: string;
  readonly keychainAccessible: MobileKeychainAccessibility;
  readonly backupDisabled: boolean;
  readonly syncDisabled: boolean;
  readonly deviceOnly: boolean;
  readonly performsInternalUnwrap: boolean;
  isAvailable(): boolean | Promise<boolean>;
  wrapKek(kekBytes: Uint8Array, context: LocalVaultKekWrapContext): Promise<WrappedVaultKekV2>;
  unwrapKek(wrapped: WrappedVaultKekV2, context: LocalVaultKekWrapContext): Promise<Uint8Array<ArrayBuffer>>;
  lock?(): void;
}

export function adaptMobileNativeVaultKeyHandle(port: MobileNativeVaultKeyHandlePort): VaultKeyHandle {
  const accessibilityValid = port.keychainAccessible === MOBILE_KEYCHAIN_ACCESSIBILITY;
  return {
    capabilities: Object.freeze({
      handleId: port.handleId,
      trustClass: "app_owned_hardware_handle",
      backupDisabled: port.backupDisabled === true && port.deviceOnly === true && accessibilityValid,
      syncDisabled: port.syncDisabled === true && port.deviceOnly === true && accessibilityValid,
      performsInternalUnwrap: port.performsInternalUnwrap === true,
      isWeakWrapperOnly: false,
      persistenceAllowed: true,
    }),
    isAvailable: () => port.isAvailable(),
    wrapKek: (kekBytes, context) => port.wrapKek(kekBytes, context),
    unwrapKek: (wrapped, context) => port.unwrapKek(wrapped, context),
    lock: port.lock ? () => port.lock?.() : undefined,
  };
}

export function resolveMobileVaultKeyHandle(options: {
  readonly nativeKeyHandle?: MobileNativeVaultKeyHandlePort | null;
  readonly provisionedUnlockKey?: Uint8Array | null;
  readonly provisionedHandleId?: string;
  readonly provider?: PqCryptoProvider;
}): VaultKeyHandle {
  if (options.nativeKeyHandle) {
    return adaptMobileNativeVaultKeyHandle(options.nativeKeyHandle);
  }
  if (options.provisionedUnlockKey) {
    return createProvisionedUnlockKeyHandle({
      handleId: options.provisionedHandleId ?? "mobile-provisioned-unlock-v2",
      unlockKey: options.provisionedUnlockKey,
      provider: options.provider,
    });
  }
  return createDisabledPersistenceHandle(
    "Mobile local vault v2 persistence disabled: no approved native app-owned key handle or separately provisioned 256-bit unlock key configured.",
  );
}

export interface MobileLocalVaultV2Options {
  readonly vaultId?: string;
  readonly persistence: MobileVaultPersistencePort;
  readonly nativeKeyHandle?: MobileNativeVaultKeyHandlePort | null;
  readonly provisionedUnlockKey?: Uint8Array | null;
  readonly provisionedHandleId?: string;
  readonly provider?: PqCryptoProvider;
  readonly maxWritesPerKek?: bigint | number;
}

export class MobileLocalVaultV2 {
  readonly keyHandle: VaultKeyHandle;
  readonly vault: LocalVaultV2;
  private readonly persistence: MobileVaultPersistencePort;

  constructor(options: MobileLocalVaultV2Options) {
    this.persistence = options.persistence;
    this.keyHandle = resolveMobileVaultKeyHandle(options);
    this.vault = new LocalVaultV2({
      vaultId: options.vaultId ?? "commonswarm-mobile-vault-v2",
      keyHandle: this.keyHandle,
      provider: options.provider,
      maxWritesPerKek: options.maxWritesPerKek,
    });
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
    await assertApprovedPersistentVaultKeyHandle(this.keyHandle);
    const existing = await this.persistence.readDocumentJson();
    if (!existing) {
      await this.vault.initializeNew();
      await this.persistence.writeDocumentJsonAtomic(this.vault.exportDocumentJson());
      return;
    }
    await this.vault.loadFromDocumentJson(existing);
  }

  async setSecret(slot: LocalVaultRecordSlot, value: string): Promise<void> {
    await this.vault.setString(slot, value);
    await this.persistence.writeDocumentJsonAtomic(this.vault.exportDocumentJson());
  }

  async getSecret(slot: LocalVaultRecordSlot): Promise<string | null> {
    return await this.vault.getString(slot);
  }

  async deleteSecret(slot: LocalVaultRecordSlot): Promise<boolean> {
    const removed = await this.vault.deleteRecord(slot);
    if (removed) {
      await this.persistence.writeDocumentJsonAtomic(this.vault.exportDocumentJson());
    }
    return removed;
  }

  async rotateKek(): Promise<bigint> {
    const nextVersion = await this.vault.rotateKek();
    await this.persistence.writeDocumentJsonAtomic(this.vault.exportDocumentJson());
    return nextVersion;
  }
}

/**
 * Atomic in-process v1 -> v2 Mobile vault migration from legacy `MobileSecureCredentialStore`:
 * reads legacy keys in-process, writes encrypted v2 vault atomically, verifies decrypt readback
 * for every migrated record, and deletes legacy slots + awaits `flushPendingDeletes()` ONLY
 * after 100% readback verification succeeds.
 */
export async function migrateMobileV1VaultToV2(options: {
  readonly vaultId?: string;
  readonly legacyStore: MobileSecureCredentialStore;
  readonly legacyKeys: readonly string[];
  readonly persistence: MobileVaultPersistencePort;
  readonly nativeKeyHandle?: MobileNativeVaultKeyHandlePort | null;
  readonly provisionedUnlockKey?: Uint8Array | null;
  readonly provisionedHandleId?: string;
  readonly mapLegacyKeyToSlot?: (legacyKey: string) => LocalVaultRecordSlot;
  readonly provider?: PqCryptoProvider;
}): Promise<InProcessVaultMigrationResult> {
  const keyHandle = resolveMobileVaultKeyHandle(options);
  await assertApprovedPersistentVaultKeyHandle(keyHandle);
  await options.legacyStore.verifyAvailability();

  const presentKeys: string[] = [];
  const entries: LegacyV1MigrationEntry[] = [];
  const mapper =
    options.mapLegacyKeyToSlot ??
    ((legacyKey: string): LocalVaultRecordSlot => ({
      schema: LOCAL_VAULT_V2_SCHEMAS.credentials,
      logical_slot: legacyKey,
      account_id: "-",
    }));

  try {
    for (const key of options.legacyKeys) {
      const value = options.legacyStore.getItem(key);
      if (value === null) continue;
      presentKeys.push(key);
      const slot = mapper(key);
      entries.push({
        schema: slot.schema,
        logical_slot: slot.logical_slot,
        account_id: slot.account_id,
        plaintext: pqUtf8Encode(value),
      });
    }

    return await migrateV1EntriesInProcess({
      vaultId: options.vaultId ?? "commonswarm-mobile-vault-v2",
      keyHandle,
      entries,
      provider: options.provider,
      async persistSerializedV2(serializedJson) {
        await options.persistence.writeDocumentJsonAtomic(serializedJson);
      },
      async readBackSerializedV2() {
        const readBack = await options.persistence.readDocumentJson();
        if (!readBack) {
          throw new LocalVaultV2Error(
            "readback_verification_failed",
            "Mobile v2 vault readback returned null; legacy entries preserved.",
          );
        }
        return readBack;
      },
      async removeLegacySource() {
        for (const key of presentKeys) {
          options.legacyStore.removeItem(key);
        }
        await options.legacyStore.flushPendingDeletes();
      },
    });
  } finally {
    for (const entry of entries) {
      pqZeroBytes(entry.plaintext);
    }
  }
}

export interface MobileLocalVaultV2StorageAdapterOptions {
  readonly vaultId?: string;
  readonly schema?: string;
  readonly persistence: MobileVaultPersistencePort;
  readonly nativeKeyHandle?: MobileNativeVaultKeyHandlePort | null;
  readonly provisionedUnlockKey?: Uint8Array | null;
  readonly provisionedHandleId?: string;
  readonly legacyStore?: MobileSecureCredentialStore;
  readonly migrateLegacyV1Keys?: readonly string[];
  readonly provider?: PqCryptoProvider;
  readonly maxWritesPerKek?: bigint | number;
}

/**
 * Production mobile `KeyValueStoragePort` backed by `MobileLocalVaultV2`.
 *
 * Security invariants:
 * - Starts strictly LOCKED (`isLocked() === true`, `isAvailable() === false`) until
 *   `initializeOrMigrate()` unlocks or initializes with an approved non-synced device-only
 *   native handle or separately provisioned 256-bit high-entropy unlock key.
 * - Refuses every read/write/remove while locked with `LocalVaultV2Error("vault_locked")`
 *   and never falls back to legacy v1 SecureStore, AsyncStorage, or SQLite.
 * - Runs atomic in-process `migrateMobileV1VaultToV2` on first startup when legacy v1 keys
 *   exist and no v2 document is persisted yet.
 */
export class MobileLocalVaultV2StorageAdapter implements KeyValueStoragePort {
  readonly vault: MobileLocalVaultV2;
  private readonly options: MobileLocalVaultV2StorageAdapterOptions;
  private readonly schema: string;
  private readonly cache = new Map<string, string>();
  private unlocked = false;
  private migratedFromV1 = false;
  private writeChain: Promise<void> = Promise.resolve();
  private lastWriteError: unknown = null;

  constructor(options: MobileLocalVaultV2StorageAdapterOptions) {
    this.options = options;
    this.schema = options.schema ?? LOCAL_VAULT_V2_SCHEMAS.credentials;
    this.vault = new MobileLocalVaultV2({
      vaultId: options.vaultId ?? "commonswarm-mobile-vault-v2",
      persistence: options.persistence,
      nativeKeyHandle: options.nativeKeyHandle,
      provisionedUnlockKey: options.provisionedUnlockKey,
      provisionedHandleId: options.provisionedHandleId,
      provider: options.provider,
      maxWritesPerKek: options.maxWritesPerKek,
    });
  }

  isLocked(): boolean {
    return !this.unlocked || this.vault.isLocked();
  }

  isAvailable(): boolean {
    return !this.isLocked();
  }

  wasMigratedFromV1(): boolean {
    return this.migratedFromV1;
  }

  async verifyAvailability(): Promise<void> {
    if (this.isLocked()) {
      throw new LocalVaultV2Error(
        "vault_locked",
        "Mobile local vault v2 is locked; refusing credential access without approved native key handle.",
      );
    }
    await assertApprovedPersistentVaultKeyHandle(this.vault.keyHandle);
  }

  async initializeOrMigrate(): Promise<{ readonly migratedFromV1: boolean }> {
    this.lock();
    try {
      await assertApprovedPersistentVaultKeyHandle(this.vault.keyHandle);
      const existingDoc = await this.options.persistence.readDocumentJson();
      const legacyKeys = this.options.migrateLegacyV1Keys ?? [];
      if (!existingDoc && this.options.legacyStore && legacyKeys.length > 0) {
        await this.options.legacyStore.verifyAvailability();
        const hasAnyLegacy = legacyKeys.some((k) => this.options.legacyStore!.getItem(k) !== null);
        if (hasAnyLegacy) {
          await migrateMobileV1VaultToV2({
            vaultId: this.options.vaultId ?? "commonswarm-mobile-vault-v2",
            legacyStore: this.options.legacyStore,
            legacyKeys,
            persistence: this.options.persistence,
            nativeKeyHandle: this.options.nativeKeyHandle,
            provisionedUnlockKey: this.options.provisionedUnlockKey,
            provisionedHandleId: this.options.provisionedHandleId,
            mapLegacyKeyToSlot: (legacyKey) => ({
              schema: this.schema,
              logical_slot: legacyKey,
              account_id: "-",
            }),
            provider: this.options.provider,
          });
          this.migratedFromV1 = true;
        }
      }

      await this.vault.openOrCreate();
      this.cache.clear();
      for (const slot of this.vault.vault.listSlots()) {
        if (slot.schema !== this.schema || slot.account_id !== "-") continue;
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
        "Mobile local vault v2 is locked; refusing credential access without approved native key handle.",
      );
    }
    if (this.lastWriteError !== null) {
      const err = this.lastWriteError;
      this.lock();
      throw err instanceof LocalVaultV2Error
        ? err
        : new LocalVaultV2Error("vault_locked", "Mobile local vault v2 locked after persistence error.");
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
      await this.vault.setSecret({ schema: this.schema, logical_slot: key, account_id: "-" }, value);
    });
  }

  removeItem(key: string): void {
    this.assertUnlocked();
    if (!this.cache.has(key)) return;
    this.cache.delete(key);
    this.enqueuePersist(async () => {
      await this.vault.deleteSecret({ schema: this.schema, logical_slot: key, account_id: "-" });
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
        : new LocalVaultV2Error("vault_locked", "Mobile local vault v2 write failed; vault locked.");
    }
  }

  async flushPendingDeletes(): Promise<void> {
    await this.flushPendingWrites();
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
