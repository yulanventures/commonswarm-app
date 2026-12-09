import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  BROWSER_ORIGIN_COMPROMISE_WARNING,
  LOCAL_VAULT_V2_SCHEMAS,
  LocalVaultV2Error,
  buildMcpConnectorTokenSlot,
  createBrowserVaultPostureV2,
  createProvisionedUnlockKeyHandle,
  type LocalVaultKekWrapContext,
  type WrappedVaultKekV2,
} from "../packages/session-client/src/index.ts";
import {
  EncryptedDesktopCredentialStore,
  type ElectronSafeStoragePort,
} from "../apps/desktop/src/credential-vault.ts";
import {
  DesktopHost,
} from "../apps/desktop/src/desktop-host.ts";
import {
  DesktopLocalVaultV2,
  assertNoVaultSecretInIpcPayload,
  migrateDesktopV1VaultToV2,
  type DesktopAppKeyHandlePort,
} from "../apps/desktop/src/vault-v2.ts";
import { MOBILE_KEYCHAIN_ACCESSIBILITY } from "../apps/mobile/src/constants.ts";
import { MobileHost } from "../apps/mobile/src/mobile-host.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
} from "../packages/runtime/src/index.ts";
import {
  FILE_CONTENT_WARNING,
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type PinnedAccountContext,
  type SubscriptionHandle,
  type TransportCommandRequest,
  type TransportReadRequest,
  type TransportStorageDownloadRequest,
  type TransportStorageUploadRequest,
} from "../packages/contracts/src/index.ts";
import {
  MobileSecureCredentialStore,
  type MobileSecureStoreOptions,
  type MobileSecureStorePort,
} from "../apps/mobile/src/secure-storage.ts";
import {
  MobileLocalVaultV2,
  migrateMobileV1VaultToV2,
  type MobileNativeVaultKeyHandlePort,
  type MobileVaultPersistencePort,
} from "../apps/mobile/src/vault-v2.ts";

function createTestDesktopSafeStorage(): ElectronSafeStoragePort {
  return {
    isEncryptionAvailable: () => true,
    getSelectedStorageBackend: () => "gnome_libsecret",
    encryptString: (plainText: string) => Buffer.from(`v1enc:${plainText}`, "utf8"),
    decryptString: (encrypted: Buffer) => {
      const s = encrypted.toString("utf8");
      if (!s.startsWith("v1enc:")) throw new Error("corrupt v1 ciphertext");
      return s.slice("v1enc:".length);
    },
  };
}

function createTestDesktopAppKeyHandle(
  overrides?: Partial<DesktopAppKeyHandlePort> & { readonly hardwareKeyBytes?: Uint8Array },
): DesktopAppKeyHandlePort {
  const internalKey = overrides?.hardwareKeyBytes ? new Uint8Array(overrides.hardwareKeyBytes) : new Uint8Array(randomBytes(32));
  const inner = createProvisionedUnlockKeyHandle({
    handleId: overrides?.handleId ?? "desktop-hw-handle-1",
    unlockKey: internalKey,
  });
  return {
    handleId: overrides?.handleId ?? "desktop-hw-handle-1",
    backupDisabled: overrides?.backupDisabled ?? true,
    syncDisabled: overrides?.syncDisabled ?? true,
    performsInternalUnwrap: overrides?.performsInternalUnwrap ?? true,
    isSafeStorageOnlyWrapper: overrides?.isSafeStorageOnlyWrapper ?? false,
    isAvailable: overrides?.isAvailable ?? (() => true),
    async wrapKek(kekBytes: Uint8Array, context: LocalVaultKekWrapContext): Promise<WrappedVaultKekV2> {
      const wrapped = await inner.wrapKek(kekBytes, context);
      return { ...wrapped, trust_class: "app_owned_hardware_handle" };
    },
    async unwrapKek(wrapped: WrappedVaultKekV2, context: LocalVaultKekWrapContext): Promise<Uint8Array<ArrayBuffer>> {
      return await inner.unwrapKek({ ...wrapped, trust_class: "provisioned_unlock_key" }, context);
    },
    lock: () => inner.lock?.(),
  };
}

function createTestMobileNativeKeyHandle(
  overrides?: Partial<MobileNativeVaultKeyHandlePort> & { readonly hardwareKeyBytes?: Uint8Array },
): MobileNativeVaultKeyHandlePort {
  const internalKey = overrides?.hardwareKeyBytes ? new Uint8Array(overrides.hardwareKeyBytes) : new Uint8Array(randomBytes(32));
  const inner = createProvisionedUnlockKeyHandle({
    handleId: overrides?.handleId ?? "mobile-se-handle-1",
    unlockKey: internalKey,
  });
  return {
    handleId: overrides?.handleId ?? "mobile-se-handle-1",
    keychainAccessible: overrides?.keychainAccessible ?? MOBILE_KEYCHAIN_ACCESSIBILITY,
    backupDisabled: overrides?.backupDisabled ?? true,
    syncDisabled: overrides?.syncDisabled ?? true,
    deviceOnly: overrides?.deviceOnly ?? true,
    performsInternalUnwrap: overrides?.performsInternalUnwrap ?? true,
    isAvailable: overrides?.isAvailable ?? (() => true),
    async wrapKek(kekBytes: Uint8Array, context: LocalVaultKekWrapContext): Promise<WrappedVaultKekV2> {
      const wrapped = await inner.wrapKek(kekBytes, context);
      return { ...wrapped, trust_class: "app_owned_hardware_handle" };
    },
    async unwrapKek(wrapped: WrappedVaultKekV2, context: LocalVaultKekWrapContext): Promise<Uint8Array<ArrayBuffer>> {
      return await inner.unwrapKek({ ...wrapped, trust_class: "provisioned_unlock_key" }, context);
    },
    lock: () => inner.lock?.(),
  };
}

test("DesktopLocalVaultV2: rejects safeStorage-only weak wrapper, fails closed when unconfigured, stores scoped secrets cleanly, and guards renderer IPC", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-desktop-vault-v2-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));

  // 1. No handle and no provisioned unlock key -> persistence disabled (fail-closed).
  const disabled = new DesktopLocalVaultV2({ dataDir });
  await assert.rejects(
    () => disabled.openOrCreate(),
    (err: unknown) => err instanceof LocalVaultV2Error && err.code === "persistence_disabled",
  );
  assert.equal(disabled.isLocked(), true);

  // 2. Weak safeStorage-only wrapper explicitly refused.
  const weakDesktopVault = new DesktopLocalVaultV2({
    dataDir,
    appKeyHandle: createTestDesktopAppKeyHandle({ isSafeStorageOnlyWrapper: true }),
  });
  await assert.rejects(
    () => weakDesktopVault.openOrCreate(),
    (err: unknown) => err instanceof LocalVaultV2Error && err.code === "weak_key_handle",
  );
  assert.equal(weakDesktopVault.isLocked(), true);

  // 3. Approved app-owned non-synced handle persists 0600 encrypted vault with zero plaintext.
  const appHandle = createTestDesktopAppKeyHandle();
  const vault = new DesktopLocalVaultV2({ dataDir, appKeyHandle: appHandle });
  await vault.openOrCreate();

  const mcpSlot = {
    schema: LOCAL_VAULT_V2_SCHEMAS.mcpOAuthTokens,
    logical_slot: buildMcpConnectorTokenSlot("slack-mcp", "oauth_bundle"),
    account_id: "acct-desktop-1",
  };
  const secretToken = "desktop_mcp_oauth_secret_sentinel_123456";
  await vault.setSecret(mcpSlot, secretToken);
  assert.equal(await vault.getSecret(mcpSlot), secretToken);

  const rawFile = readFileSync(vault.vaultPath, "utf8");
  assert.equal(rawFile.includes(secretToken), false);
  assert.equal(statSync(vault.vaultPath).mode & 0o777, 0o600);

  // Renderer IPC boundary guard blocks secrets and KEKs.
  assert.throws(
    () => assertNoVaultSecretInIpcPayload({ ok: true, token: secretToken }, [secretToken]),
    (err: unknown) => err instanceof LocalVaultV2Error && err.code === "ipc_secret_refused",
  );
  assertNoVaultSecretInIpcPayload({ ok: true, locked: false, activeKeyVersion: "1" }, [secretToken]);

  vault.destroy();
});

test("migrateDesktopV1VaultToV2: atomic in-process migration from EncryptedDesktopCredentialStore with failure safety and verified readback", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-desktop-migrate-v2-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));

  const tmpBefore = new Set(readdirSync(tmpdir()));
  const legacySafeStorage = createTestDesktopSafeStorage();
  const legacyStore = new EncryptedDesktopCredentialStore({
    safeStorage: legacySafeStorage,
    dataDir,
  });
  const refreshSentinel = "refresh_token_sentinel_desktop_v1_998877";
  legacyStore.setItem("session:acct-1", JSON.stringify({ refresh: refreshSentinel }));
  const legacyPath = join(dataDir, "credentials.vault.json");
  const legacyOriginalContent = readFileSync(legacyPath, "utf8");

  const unlockKey = new Uint8Array(randomBytes(32));

  // Failure mid-write leaves legacy file 100% intact.
  await assert.rejects(
    () =>
      migrateDesktopV1VaultToV2({
        dataDir,
        legacySafeStorage,
        provisionedUnlockKey: unlockKey,
        writeHooks: {
          beforeRename() {
            throw new Error("disk full before rename");
          },
        },
      }),
    (err: unknown) => err instanceof LocalVaultV2Error && err.code === "migration_failed",
  );
  assert.equal(existsSync(legacyPath), true);
  assert.equal(readFileSync(legacyPath, "utf8"), legacyOriginalContent);

  // Full migration succeeds, verifies readback, and securely removes legacy v1 file.
  const migrated = await migrateDesktopV1VaultToV2({
    dataDir,
    legacySafeStorage,
    provisionedUnlockKey: unlockKey,
  });
  assert.equal(migrated.migratedCount, 1);
  assert.equal(migrated.verifiedCount, 1);
  assert.equal(migrated.legacyRemoved, true);
  assert.equal(existsSync(legacyPath), false);

  const v2Path = join(dataDir, "credentials.vault.v2.json");
  assert.equal(existsSync(v2Path), true);
  assert.equal(readFileSync(v2Path, "utf8").includes(refreshSentinel), false);

  const reopened = new DesktopLocalVaultV2({ dataDir, provisionedUnlockKey: unlockKey });
  await reopened.openExisting();
  const decrypted = await reopened.getSecret({
    schema: LOCAL_VAULT_V2_SCHEMAS.credentials,
    logical_slot: "session:acct-1",
    account_id: "-",
  });
  assert.equal(decrypted, JSON.stringify({ refresh: refreshSentinel }));

  // Default OS TMPDIR stays clean of any vault or temp artifacts.
  assert.deepEqual(
    readdirSync(tmpdir()).filter(
      (name) => !tmpBefore.has(name) && (name.includes("credentials.vault") || name.endsWith(".tmp")),
    ),
    [],
  );
  assert.deepEqual(
    readdirSync(dataDir).filter((name) => name.endsWith(".tmp")),
    [],
  );
  reopened.destroy();
});

test("MobileLocalVaultV2 & migrateMobileV1VaultToV2: enforces non-synced device-only native handle and verified readback before legacy wipe", async () => {
  const persistedDocs = new Map<string, string>();
  const persistence: MobileVaultPersistencePort = {
    readDocumentJson: () => persistedDocs.get("vault-v2") ?? null,
    writeDocumentJsonAtomic: (json: string) => {
      persistedDocs.set("vault-v2", json);
    },
  };

  // Synced / backup-enabled mobile handle is rejected fail-closed.
  const badMobile = new MobileLocalVaultV2({
    persistence,
    nativeKeyHandle: createTestMobileNativeKeyHandle({ syncDisabled: false }),
  });
  await assert.rejects(
    () => badMobile.openOrCreate(),
    (err: unknown) => err instanceof LocalVaultV2Error && err.code === "weak_key_handle",
  );
  assert.equal(badMobile.isLocked(), true);

  // Set up legacy MobileSecureCredentialStore with a test port.
  const legacyKv = new Map<string, string>();
  let flushedDeletes = 0;
  const securePort: MobileSecureStorePort = {
    isAvailable: () => true,
    isAvailableAsync: async () => true,
    getItem: (key: string, _opts: MobileSecureStoreOptions) => legacyKv.get(key) ?? null,
    setItem: (key: string, value: string, _opts: MobileSecureStoreOptions) => {
      legacyKv.set(key, value);
    },
    deleteItem: (key: string, _opts: MobileSecureStoreOptions) => {
      legacyKv.delete(key);
    },
    flushPendingDeletes: async () => {
      flushedDeletes += 1;
    },
  };
  const legacyStore = new MobileSecureCredentialStore(securePort);
  await legacyStore.verifyAvailability();
  const mobileSecret = "mobile_session_secret_sentinel_554433";
  legacyStore.setItem("mobile:acct:primary", mobileSecret);

  const nativeHandle = createTestMobileNativeKeyHandle();
  const migrated = await migrateMobileV1VaultToV2({
    legacyStore,
    legacyKeys: ["mobile:acct:primary"],
    persistence,
    nativeKeyHandle: nativeHandle,
  });
  assert.equal(migrated.migratedCount, 1);
  assert.equal(migrated.verifiedCount, 1);
  assert.equal(migrated.legacyRemoved, true);
  assert.equal(flushedDeletes, 1);
  assert.equal(legacyStore.getItem("mobile:acct:primary"), null);
  assert.equal((persistedDocs.get("vault-v2") ?? "").includes(mobileSecret), false);

  const reopened = new MobileLocalVaultV2({ persistence, nativeKeyHandle: nativeHandle });
  await reopened.openOrCreate();
  assert.equal(
    await reopened.getSecret({
      schema: LOCAL_VAULT_V2_SCHEMAS.credentials,
      logical_slot: "mobile:acct:primary",
      account_id: "-",
    }),
    mobileSecret,
  );
  reopened.destroy();
});

test("BrowserVaultPostureV2: ephemeral default and user-unlocked mode both surface origin-compromise warning", async () => {
  const ephemeral = createBrowserVaultPostureV2();
  assert.equal(ephemeral.mode, "ephemeral_memory_only");
  assert.equal(ephemeral.warning, BROWSER_ORIGIN_COMPROMISE_WARNING);

  const userUnlocked = createBrowserVaultPostureV2({
    userUnlockKey: new Uint8Array(randomBytes(32)),
  });
  assert.equal(userUnlocked.mode, "user_unlocked_v2");
  assert.equal(userUnlocked.warning, BROWSER_ORIGIN_COMPROMISE_WARNING);
  if (userUnlocked.mode === "user_unlocked_v2") {
    await userUnlocked.vault.initializeNew();
    const slot = {
      schema: LOCAL_VAULT_V2_SCHEMAS.credentials,
      logical_slot: "browser_pairing",
      account_id: "acct-web-1",
    };
    await userUnlocked.vault.setString(slot, "web-pairing-secret");
    assert.equal(await userUnlocked.vault.getString(slot), "web-pairing-secret");
    userUnlocked.vault.destroy();
  }
});

const TEST_ANON_JWT = `${Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url")}.${Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm" })).toString("base64url")}.sig`;

test("DesktopHost opt-in LocalVaultV2 production path: startup migration from v1, restart unlock, and locked-on-missing-handle", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-desktop-host-v2-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));

  const legacySafeStorage = createTestDesktopSafeStorage();
  const legacyCreds = new EncryptedDesktopCredentialStore({ safeStorage: legacySafeStorage, dataDir });
  const legacyInstall = new EncryptedDesktopCredentialStore({
    safeStorage: legacySafeStorage,
    dataDir,
    fileName: "installation-control.vault.json",
  });
  const legacyCredSentinel = "desktop_host_v1_cred_sentinel_112233";
  const legacyInstallSentinel = "desktop_host_v1_install_key_sentinel_445566";
  legacyCreds.setItem("acct:legacy-slot", legacyCredSentinel);
  legacyInstall.setItem('["https://api.commonswarm.com","user-1"]', legacyInstallSentinel);

  const desktopHwSeed = new Uint8Array(randomBytes(32));
  const appKeyHandle1 = createTestDesktopAppKeyHandle({ hardwareKeyBytes: desktopHwSeed });
  const baseHostOpts = {
    config: { apiUrl: "https://api.commonswarm.com", anonKey: TEST_ANON_JWT },
    safeStorage: legacySafeStorage,
    dataDir,
    getMainFrame: () => null,
    openExternal: () => {},
  };

  // 1. Construct DesktopHost with opt-in vaultV2: starts strictly LOCKED before initializeVaultV2().
  const host1 = new DesktopHost({
    ...baseHostOpts,
    vaultV2: { enabled: true, appKeyHandle: appKeyHandle1 },
  });
  assert.equal(host1.getVaultV2Status().enabled, true);
  assert.equal(host1.getVaultV2Status().locked, true);
  assert.throws(
    () => host1.credentials.getItem("acct:legacy-slot"),
    (err: unknown) => err instanceof LocalVaultV2Error && err.code === "vault_locked",
  );

  // 2. Startup migrates legacy v1 vaults atomically in-process and removes legacy files after verified readback.
  const status1 = await host1.initializeVaultV2();
  assert.equal(status1.locked, false);
  assert.equal(status1.migratedCredentialsFromV1, true);
  assert.equal(status1.migratedInstallationKeysFromV1, true);
  assert.equal(existsSync(join(dataDir, "credentials.vault.json")), false);
  assert.equal(existsSync(join(dataDir, "installation-control.vault.json")), false);
  assert.equal(existsSync(join(dataDir, "credentials.vault.v2.json")), true);
  assert.equal(existsSync(join(dataDir, "installation-control.vault.v2.json")), true);
  assert.equal(host1.credentials.getItem("acct:legacy-slot"), legacyCredSentinel);

  const newCredSentinel = "desktop_host_v2_new_session_sentinel_778899";
  host1.credentials.setItem("acct:new-v2-slot", newCredSentinel);
  await host1.flushVaultV2();
  const v2DiskRaw = readFileSync(join(dataDir, "credentials.vault.v2.json"), "utf8");
  assert.equal(v2DiskRaw.includes(legacyCredSentinel), false);
  assert.equal(v2DiskRaw.includes(newCredSentinel), false);
  await host1.destroy();

  // 3. Restart with approved handle unlocks cleanly and restores both migrated and new credentials.
  const appKeyHandle2 = createTestDesktopAppKeyHandle({ hardwareKeyBytes: desktopHwSeed });
  const host2 = new DesktopHost({
    ...baseHostOpts,
    vaultV2: { enabled: true, appKeyHandle: appKeyHandle2 },
  });
  const status2 = await host2.initializeVaultV2();
  assert.equal(status2.locked, false);
  assert.equal(status2.migratedCredentialsFromV1, false);
  assert.equal(host2.credentials.getItem("acct:legacy-slot"), legacyCredSentinel);
  assert.equal(host2.credentials.getItem("acct:new-v2-slot"), newCredSentinel);
  await host2.destroy();

  // 4. Restart with MISSING key handle fails closed and stays strictly LOCKED (zero fallback to v1/plaintext!).
  const hostMissingHandle = new DesktopHost({
    ...baseHostOpts,
    vaultV2: { enabled: true, appKeyHandle: null },
  });
  await assert.rejects(
    () => hostMissingHandle.initializeVaultV2(),
    (err: unknown) => err instanceof LocalVaultV2Error && err.code === "persistence_disabled",
  );
  assert.equal(hostMissingHandle.getVaultV2Status().locked, true);
  assert.throws(
    () => hostMissingHandle.credentials.getItem("acct:legacy-slot"),
    (err: unknown) => err instanceof LocalVaultV2Error && err.code === "vault_locked",
  );
  await hostMissingHandle.destroy();
});

test("MobileHost opt-in LocalVaultV2 production path: startup migration from v1, restart unlock, and locked-on-missing-handle", async () => {
  const persistedDocs = new Map<string, string>();
  const persistence: MobileVaultPersistencePort = {
    readDocumentJson: () => persistedDocs.get("mobile-host-v2") ?? null,
    writeDocumentJsonAtomic: (json: string) => {
      persistedDocs.set("mobile-host-v2", json);
    },
  };

  const legacyKv = new Map<string, string>();
  const securePort: MobileSecureStorePort = {
    isAvailable: () => true,
    isAvailableAsync: async () => true,
    getItem: (key: string) => legacyKv.get(key) ?? null,
    setItem: (key: string, value: string) => {
      legacyKv.set(key, value);
    },
    deleteItem: (key: string) => {
      legacyKv.delete(key);
    },
    flushPendingDeletes: async () => {},
  };
  const legacyStoreSeed = new MobileSecureCredentialStore(securePort);
  await legacyStoreSeed.verifyAvailability();
  const mobileLegacySentinel = "mobile_host_v1_cred_sentinel_990011";
  legacyStoreSeed.setItem("mobile:acct:slot1", mobileLegacySentinel);

  const mobileHwSeed = new Uint8Array(randomBytes(32));
  const nativeKeyHandle1 = createTestMobileNativeKeyHandle({ hardwareKeyBytes: mobileHwSeed });
  const baseMobileOpts = {
    config: { apiUrl: "https://api.commonswarm.com", anonKey: TEST_ANON_JWT },
    secureStore: securePort,
    webBrowser: {
      openAuthSessionAsync: async () => ({ type: "cancel" as const }),
    },
  };

  // 1. Construct MobileHost with opt-in vaultV2: starts strictly LOCKED.
  const m1 = new MobileHost({
    ...baseMobileOpts,
    vaultV2: {
      enabled: true,
      persistence,
      nativeKeyHandle: nativeKeyHandle1,
      migrateLegacyV1Keys: ["mobile:acct:slot1"],
    },
  });
  assert.equal(m1.getVaultV2Status().enabled, true);
  assert.equal(m1.getVaultV2Status().locked, true);
  assert.throws(
    () => m1.vaultV2Credentials!.getItem("mobile:acct:slot1"),
    (err: unknown) => err instanceof LocalVaultV2Error && err.code === "vault_locked",
  );

  // 2. Startup migrates legacy v1 SecureStore slot and removes legacy copy after verified readback.
  const ms1 = await m1.initializeVaultV2();
  assert.equal(ms1.locked, false);
  assert.equal(ms1.migratedFromV1, true);
  assert.equal(legacyStoreSeed.getItem("mobile:acct:slot1"), null);
  assert.equal(m1.vaultV2Credentials!.getItem("mobile:acct:slot1"), mobileLegacySentinel);

  const mobileNewSentinel = "mobile_host_v2_new_cred_sentinel_223344";
  m1.vaultV2Credentials!.setItem("mobile:acct:slot2", mobileNewSentinel);
  await m1.flushVaultV2();
  assert.equal((persistedDocs.get("mobile-host-v2") ?? "").includes(mobileLegacySentinel), false);
  assert.equal((persistedDocs.get("mobile-host-v2") ?? "").includes(mobileNewSentinel), false);
  await m1.destroy();

  // 3. Restart with approved native handle unlocks cleanly and reads back both slots.
  const nativeKeyHandle2 = createTestMobileNativeKeyHandle({ hardwareKeyBytes: mobileHwSeed });
  const m2 = new MobileHost({
    ...baseMobileOpts,
    vaultV2: { enabled: true, persistence, nativeKeyHandle: nativeKeyHandle2 },
  });
  const ms2 = await m2.initializeVaultV2();
  assert.equal(ms2.locked, false);
  assert.equal(m2.vaultV2Credentials!.getItem("mobile:acct:slot1"), mobileLegacySentinel);
  assert.equal(m2.vaultV2Credentials!.getItem("mobile:acct:slot2"), mobileNewSentinel);
  await m2.destroy();

  // 4. Restart with MISSING native handle fails closed and remains strictly LOCKED!
  const mMissing = new MobileHost({
    ...baseMobileOpts,
    vaultV2: { enabled: true, persistence, nativeKeyHandle: null },
  });
  await assert.rejects(
    () => mMissing.initializeVaultV2(),
    (err: unknown) => err instanceof LocalVaultV2Error && err.code === "persistence_disabled",
  );
  assert.equal(mMissing.getVaultV2Status().locked, true);
  assert.throws(
    () => mMissing.vaultV2Credentials!.getItem("mobile:acct:slot1"),
    (err: unknown) => err instanceof LocalVaultV2Error && err.code === "vault_locked",
  );
  await mMissing.destroy();
});

test("WorkspaceController handles v2 encrypted file upload (upload_mode: encrypted_v2) and download (content_b64) with zero direct storage PUT/GET", async () => {
  const WS_ID = "11111111-1111-4111-8111-111111111111";
  const USER_ID = "22222222-2222-4222-8222-222222222222";
  const storedByFileId = new Map<string, { name: string; contentType: string; bytesB64: string }>();
  let storageUploadCalls = 0;
  let storageDownloadCalls = 0;

  const transport: EnvironmentTransportPort = {
    async read<T>(_pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> {
      if (req.resource === "workspaces") {
        return { workspaces: [{ workspace_id: WS_ID, name: "Encrypted WS", role: "owner", org_id: "org-1" }] } as T;
      }
      if (req.resource === "conversations") return { conversations: [] } as T;
      if (req.resource === "members") return { members: [] } as T;
      if (req.resource === "roster") return { agents: [] } as T;
      if (req.resource === "household") return { todos: [] } as T;
      if (req.resource === "home_overview") return { viewer_user_id: USER_ID, generated_at: new Date().toISOString(), workspaces: [] } as T;
      if (req.resource === "decision_queue") return { asks: [], total: 0, truncated: false } as T;
      if (req.resource === "waiting_todos") return { items: [], total: 0, truncated: false } as T;
      if (req.resource === "files") return { files: [] } as T;
      return {} as T;
    },
    async command<T>(_pinned: PinnedAccountContext, req: TransportCommandRequest): Promise<T> {
      if (req.command.kind === "file_version_create") {
        const fid = String(req.command.file_id);
        storedByFileId.set(fid, {
          name: String(req.command.name),
          contentType: String(req.command.content_type),
          bytesB64: "",
        });
        return {
          status: "accepted",
          file_id: fid,
          version_id: req.command.version_id,
          version_n: 1,
          name: req.command.name,
          upload_mode: "encrypted_v2",
          upload_path: null,
          upload_token: null,
          content_encryption_version: 2,
        } as T;
      }
      if (req.command.kind === "file_version_commit") {
        const fid = String(req.command.file_id);
        const rec = storedByFileId.get(fid);
        assert.ok(rec, "file_version_create must precede commit");
        assert.equal(typeof req.command.plaintext_bytes_b64, "string");
        rec.bytesB64 = String(req.command.plaintext_bytes_b64);
        return {
          status: "accepted",
          file_id: fid,
          version_id: req.command.version_id,
          version_n: 1,
          name: rec.name,
          content_encryption_version: 2,
        } as T;
      }
      if (req.command.kind === "file_download_url") {
        const fid = String(req.command.file_id);
        const rec = storedByFileId.get(fid);
        assert.ok(rec, "committed file must exist");
        return {
          status: "accepted",
          file_id: fid,
          version_n: 1,
          name: rec.name,
          content_type: rec.contentType,
          download_mode: "encrypted_v2_decrypted",
          download_path: null,
          content_encryption_version: 2,
          content_b64: rec.bytesB64,
          content_warning: FILE_CONTENT_WARNING,
        } as T;
      }
      return { status: "accepted" } as T;
    },
    async uploadStorageBytes(_pinned: PinnedAccountContext, _req: TransportStorageUploadRequest) {
      storageUploadCalls += 1;
      throw new Error("Raw storage PUT must NOT be called for upload_mode: encrypted_v2");
    },
    async downloadStorageBytes(_pinned: PinnedAccountContext, _req: TransportStorageDownloadRequest) {
      storageDownloadCalls += 1;
      throw new Error("Raw storage GET must NOT be called for download_mode: encrypted_v2_decrypted");
    },
    resolveStorageUrl(path: string) {
      return `https://api.commonswarm.com${path}`;
    },
    getCapabilities(): EnvironmentCapabilities {
      return {
        platform: "web",
        canOpenExternalLinks: true,
        supportsDesktopNotifications: false,
        supportsFileUpload: true,
        supportsLocalHost: false,
        supportsHostPairing: false,
        supportsDeepLinks: false,
      };
    },
    async connect() {},
    async disconnect() {},
    async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
      return { unsubscribe() {} };
    },
  };

  const fakeJwt = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 })).toString("base64url")}.sig`;
  const anonJwt = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ role: "anon" })).toString("base64url")}.sig`;
  const accounts = new ShellAccountManager({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: anonJwt },
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: ["https://app.commonswarm.com/auth/callback"],
    goTrue: {
      buildPkceAuthorizeUrl: ({ provider, state }) =>
        `https://api.commonswarm.com/auth/v1/authorize?provider=${provider}&state=${state}`,
      exchangePkceCode: async () => ({
        accessToken: fakeJwt,
        refreshToken: "ref-token",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "member@example.test", displayName: "Member" },
      }),
      verifyUser: async () => ({ id: USER_ID, email: "member@example.test", displayName: "Member" }),
      refreshSession: async (refreshToken) => ({
        accessToken: fakeJwt,
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "member@example.test", displayName: "Member" },
      }),
      signOutLocal: async () => ({ revoked: true }),
    },
  });
  const { attempt } = accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: "https://app.commonswarm.com/auth/callback",
  });
  await accounts.completeOAuthCallback({
    rawCallbackUrl: `https://app.commonswarm.com/auth/callback?code=ok&state=${attempt.state}`,
    replaceUrl: () => {},
  });

  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });
  await controller.selectWorkspace(WS_ID);

  const expectedText = "# Encrypted v2 Shell File\nRound-trip through WorkspaceController.\n";
  const uploadFile = new File([expectedText], "shell-v2-roundtrip.md", { type: "text/markdown" });
  const uploadRes = await controller.uploadWorkspaceFile(uploadFile);
  assert.equal(uploadRes.status, "uploaded");
  if (uploadRes.status !== "uploaded") throw new Error("expected uploaded");
  assert.equal(storageUploadCalls, 0);

  // Both loadAttachmentBlob AND loadAttachmentMedia (even with supportsStorageUrlResolution === true)
  // decode content_b64 cleanly without any raw storage GET!
  const blobRes = await controller.loadAttachmentBlob({ fileId: uploadRes.fileId, versionN: uploadRes.versionN });
  assert.equal(await blobRes.blob.text(), expectedText);

  const mediaRes = await controller.loadAttachmentMedia({ fileId: uploadRes.fileId, versionN: uploadRes.versionN });
  assert.ok(mediaRes.blob, "loadAttachmentMedia must return decrypted Blob for encrypted_v2_decrypted");
  assert.equal(await mediaRes.blob!.text(), expectedText);
  assert.equal(storageDownloadCalls, 0);

  controller.destroy();
});
