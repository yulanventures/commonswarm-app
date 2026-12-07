import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  LocalVaultV2Error,
  createProvisionedUnlockKeyHandle,
  type LocalVaultKekWrapContext,
  type WrappedVaultKekV2,
} from "../packages/session-client/src/index.ts";
import {
  createDesktopMain,
  startDesktopApplication,
  type ElectronAppRuntimeLike,
} from "../apps/desktop/src/main.ts";
import {
  EncryptedDesktopCredentialStore,
  type ElectronSafeStoragePort,
} from "../apps/desktop/src/safe-storage.ts";
import type { DesktopAppKeyHandlePort } from "../apps/desktop/src/vault-v2.ts";
import { MOBILE_KEYCHAIN_ACCESSIBILITY } from "../apps/mobile/src/constants.ts";
import {
  createExpoProductionMobileHost,
  initializeExpoProductionMobileHost,
  type ExpoConstantsModuleLike,
  type ExpoSecureStoreModuleLike,
  type ExpoWebBrowserModuleLike,
} from "../apps/mobile/src/expo-adapter-factories.ts";
import { encodeSecureStoreKey } from "../apps/mobile/src/secure-storage.ts";
import type {
  MobileNativeVaultKeyHandlePort,
  MobileVaultPersistencePort,
} from "../apps/mobile/src/vault-v2.ts";

const TEST_ANON_JWT = [
  Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
  Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm" })).toString("base64url"),
  "sig",
].join(".");

const TEST_CONFIG = {
  apiUrl: "https://api.commonswarm.com",
  anonKey: TEST_ANON_JWT,
  mcpOrigin: "https://mcp.commonswarm.com",
};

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
  const internalKey = overrides?.hardwareKeyBytes
    ? new Uint8Array(overrides.hardwareKeyBytes)
    : new Uint8Array(randomBytes(32));
  const inner = createProvisionedUnlockKeyHandle({
    handleId: overrides?.handleId ?? "desktop-e1-hw-handle",
    unlockKey: internalKey,
  });
  return {
    handleId: overrides?.handleId ?? "desktop-e1-hw-handle",
    backupDisabled: overrides?.backupDisabled ?? true,
    syncDisabled: overrides?.syncDisabled ?? true,
    performsInternalUnwrap: overrides?.performsInternalUnwrap ?? true,
    isSafeStorageOnlyWrapper: overrides?.isSafeStorageOnlyWrapper ?? false,
    isAvailable: overrides?.isAvailable ?? (() => true),
    wrapKek:
      overrides?.wrapKek ??
      (async (kekBytes: Uint8Array, context: LocalVaultKekWrapContext) => {
        const wrapped = await inner.wrapKek(kekBytes, context);
        return { ...wrapped, trust_class: "app_owned_hardware_handle" as const };
      }),
    unwrapKek:
      overrides?.unwrapKek ??
      (async (wrapped: WrappedVaultKekV2, context: LocalVaultKekWrapContext) =>
        await inner.unwrapKek({ ...wrapped, trust_class: "provisioned_unlock_key" }, context)),
    lock: overrides?.lock ?? (() => inner.lock?.()),
  };
}

function createMockElectronRuntime(userDataDir: string): {
  readonly electron: ElectronAppRuntimeLike;
  readonly stats: { windowCreatedCount: number; loadedUrls: string[] };
} {
  const stats = { windowCreatedCount: 0, loadedUrls: [] as string[] };
  const mainFrame = { url: "app://commonswarm.local/index.html" };
  const electron: ElectronAppRuntimeLike = {
    app: {
      getName: () => "CommonSwarm",
      setAppUserModelId: () => {},
      setAsDefaultProtocolClient: () => true,
      requestSingleInstanceLock: () => true,
      getPath: () => userDataDir,
      getVersion: () => "0.1.112",
      quit: () => {},
      on: () => {},
    },
    platform: "linux",
    arch: "x64",
    ipcMain: {
      handle: () => {},
    },
    shell: {
      openExternal: async () => {},
    },
    dialog: {
      showSaveDialog: async () => ({ canceled: true }),
    },
    safeStorage: createTestDesktopSafeStorage(),
    session: {
      webRequest: {
        onHeadersReceived: () => {},
      },
      clearStorageData: async () => {},
      clearCache: async () => {},
      on: () => {},
    },
    createBrowserWindow: () => {
      stats.windowCreatedCount += 1;
      return {
        webContents: {
          mainFrame,
          send: () => {},
          setWindowOpenHandler: () => {},
          on: () => {},
        },
        loadURL: async (url: string) => {
          stats.loadedUrls.push(url);
        },
        focus: () => {},
      };
    },
  };
  return { electron, stats };
}

function createMockExpoSecureStore(initial?: Record<string, string>): {
  readonly module: ExpoSecureStoreModuleLike;
  readonly entries: Map<string, string>;
} {
  const entries = new Map<string, string>(Object.entries(initial ?? {}));
  const module: ExpoSecureStoreModuleLike = {
    AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: 2,
    async isAvailableAsync() {
      return true;
    },
    getItem(key, options) {
      assert.equal(options?.keychainAccessible, 2);
      return entries.get(key) ?? null;
    },
    setItem(key, value, options) {
      assert.equal(options?.keychainAccessible, 2);
      entries.set(key, value);
    },
    async deleteItemAsync(key, options) {
      assert.equal(options?.keychainAccessible, 2);
      entries.delete(key);
    },
  };
  return { module, entries };
}

function createTestMobileNativeKeyHandle(
  overrides?: Partial<MobileNativeVaultKeyHandlePort> & { readonly hardwareKeyBytes?: Uint8Array },
): MobileNativeVaultKeyHandlePort {
  const internalKey = overrides?.hardwareKeyBytes
    ? new Uint8Array(overrides.hardwareKeyBytes)
    : new Uint8Array(randomBytes(32));
  const inner = createProvisionedUnlockKeyHandle({
    handleId: overrides?.handleId ?? "mobile-e1-hw-handle",
    unlockKey: internalKey,
  });
  return {
    handleId: overrides?.handleId ?? "mobile-e1-hw-handle",
    keychainAccessible: overrides?.keychainAccessible ?? MOBILE_KEYCHAIN_ACCESSIBILITY,
    backupDisabled: overrides?.backupDisabled ?? true,
    syncDisabled: overrides?.syncDisabled ?? true,
    deviceOnly: overrides?.deviceOnly ?? true,
    performsInternalUnwrap: overrides?.performsInternalUnwrap ?? true,
    isAvailable: overrides?.isAvailable ?? (() => true),
    wrapKek:
      overrides?.wrapKek ??
      (async (kekBytes: Uint8Array, context: LocalVaultKekWrapContext) => {
        const wrapped = await inner.wrapKek(kekBytes, context);
        return { ...wrapped, trust_class: "app_owned_hardware_handle" as const };
      }),
    unwrapKek:
      overrides?.unwrapKek ??
      (async (wrapped: WrappedVaultKekV2, context: LocalVaultKekWrapContext) =>
        await inner.unwrapKek({ ...wrapped, trust_class: "provisioned_unlock_key" }, context)),
    lock: overrides?.lock ?? (() => inner.lock?.()),
  };
}

test("Desktop startDesktopApplication stays strictly dark by default and unlocks/restarts when vaultV2 opted in", async () => {
  const userDataDir = mkdtempSync(join(tmpdir(), "cswarm-e1-desktop-factory-"));
  try {
    // 1. Default startup (no vaultV2 option): strictly dark / v1 legacy behavior.
    const defaultRuntime = createMockElectronRuntime(userDataDir);
    const defaultStarted = await startDesktopApplication({
      electron: defaultRuntime.electron,
      config: TEST_CONFIG,
      preloadPath: "/opt/commonswarm/preload.cjs",
    });
    assert.deepEqual(defaultStarted.host.getVaultV2Status(), {
      enabled: false,
      locked: false,
      migratedCredentialsFromV1: false,
      migratedInstallationKeysFromV1: false,
      activeKeyVersion: null,
    });
    assert.equal(defaultRuntime.stats.windowCreatedCount, 1);
    await defaultStarted.host.destroy();

    // 2. Opt-in vaultV2 through startDesktopApplication: unlocks, persists ciphertext, survives restart.
    const hwKey = new Uint8Array(randomBytes(32));
    const v2UserDataDir = mkdtempSync(join(tmpdir(), "cswarm-e1-desktop-v2-"));
    try {
      const runtimeA = createMockElectronRuntime(v2UserDataDir);
      const startedA = await startDesktopApplication({
        electron: runtimeA.electron,
        config: TEST_CONFIG,
        preloadPath: "/opt/commonswarm/preload.cjs",
        vaultV2: {
          enabled: true,
          appKeyHandle: createTestDesktopAppKeyHandle({ hardwareKeyBytes: hwKey }),
        },
      });
      const statusA = startedA.host.getVaultV2Status();
      assert.equal(statusA.enabled, true);
      assert.equal(statusA.locked, false);
      assert.equal(statusA.activeKeyVersion, "1");

      const secretVal = "desktop-e1-refresh-token-top-secret-9911";
      startedA.host.credentials.setItem("session.primary", secretVal);
      await startedA.host.flushVaultV2();

      const vaultFilePath = join(v2UserDataDir, "commonswarm-shell-v1", "credentials.vault.v2.json");
      assert.equal(existsSync(vaultFilePath), true);
      const rawVaultOnDisk = readFileSync(vaultFilePath, "utf8");
      assert.equal(rawVaultOnDisk.includes(secretVal), false, "plaintext secret must never appear on disk");
      await startedA.host.destroy();

      // Restart via startDesktopApplication with same approved hardware key handle.
      const runtimeB = createMockElectronRuntime(v2UserDataDir);
      const startedB = await startDesktopApplication({
        electron: runtimeB.electron,
        config: TEST_CONFIG,
        preloadPath: "/opt/commonswarm/preload.cjs",
        vaultV2: {
          enabled: true,
          appKeyHandle: createTestDesktopAppKeyHandle({ hardwareKeyBytes: hwKey }),
        },
      });
      assert.equal(startedB.host.getVaultV2Status().locked, false);
      assert.equal(startedB.host.credentials.getItem("session.primary"), secretVal);
      await startedB.host.destroy();
    } finally {
      rmSync(v2UserDataDir, { recursive: true, force: true });
    }
  } finally {
    rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Desktop createDesktopMain / startDesktopApplication fails closed on migration write/readback errors and weak/missing handles, preserving legacy v1 secrets for recovery", async () => {
  const userDataDir = mkdtempSync(join(tmpdir(), "cswarm-e1-desktop-mig-"));
  const shellDataDir = join(userDataDir, "commonswarm-shell-v1");
  const legacyPath = join(shellDataDir, "credentials.vault.json");
  const v2Path = join(shellDataDir, "credentials.vault.v2.json");
  const legacySecret = "legacy-v1-desktop-secret-must-survive-failed-migration";

  try {
    // Seed legacy v1 credentials.vault.json.
    const safeStorage = createTestDesktopSafeStorage();
    const legacyStore = new EncryptedDesktopCredentialStore({
      dataDir: shellDataDir,
      safeStorage,
      platform: "linux",
    });
    legacyStore.setItem("accounts.v1", legacySecret);
    assert.equal(existsSync(legacyPath), true);
    const originalLegacyBytes = readFileSync(legacyPath, "utf8");

    // 1. Missing key handle -> fails closed, stays locked, no window created, legacy v1 intact.
    const missingRuntime = createMockElectronRuntime(userDataDir);
    const missingMain = createDesktopMain({
      electron: missingRuntime.electron,
      config: TEST_CONFIG,
      preloadPath: "/opt/commonswarm/preload.cjs",
      vaultV2: { enabled: true },
    });
    assert.equal(missingMain.host.getVaultV2Status().locked, true);
    await assert.rejects(() => missingMain.start(), (err: unknown) => err instanceof LocalVaultV2Error);
    assert.equal(missingMain.host.getVaultV2Status().locked, true);
    assert.equal(missingMain.host.getVaultV2Status().migratedCredentialsFromV1, false);
    assert.equal(missingRuntime.stats.windowCreatedCount, 0);
    assert.throws(() => missingMain.host.credentials.getItem("accounts.v1"), (err: unknown) =>
      err instanceof LocalVaultV2Error && err.code === "vault_locked",
    );
    assert.equal(readFileSync(legacyPath, "utf8"), originalLegacyBytes);
    assert.equal(existsSync(v2Path), false);
    await missingMain.host.destroy();

    // 2. Weak safeStorage-only handle -> explicitly rejected, stays locked, legacy v1 intact.
    const weakRuntime = createMockElectronRuntime(userDataDir);
    const weakMain = createDesktopMain({
      electron: weakRuntime.electron,
      config: TEST_CONFIG,
      preloadPath: "/opt/commonswarm/preload.cjs",
      vaultV2: {
        enabled: true,
        appKeyHandle: createTestDesktopAppKeyHandle({ isSafeStorageOnlyWrapper: true }),
      },
    });
    await assert.rejects(
      () => weakMain.start(),
      (err: unknown) => err instanceof LocalVaultV2Error && err.code === "weak_key_handle",
    );
    assert.equal(weakMain.host.getVaultV2Status().locked, true);
    assert.equal(weakRuntime.stats.windowCreatedCount, 0);
    assert.equal(readFileSync(legacyPath, "utf8"), originalLegacyBytes);
    await weakMain.host.destroy();

    // 3. Migration write failure (handle wrapKek throws) -> vault stays locked, legacy v1 intact.
    const writeFailRuntime = createMockElectronRuntime(userDataDir);
    const writeFailMain = createDesktopMain({
      electron: writeFailRuntime.electron,
      config: TEST_CONFIG,
      preloadPath: "/opt/commonswarm/preload.cjs",
      vaultV2: {
        enabled: true,
        appKeyHandle: createTestDesktopAppKeyHandle({
          wrapKek: async () => {
            throw new Error("simulated hardware wrap failure");
          },
        }),
      },
    });
    await assert.rejects(() => writeFailMain.start());
    assert.equal(writeFailMain.host.getVaultV2Status().locked, true);
    assert.equal(writeFailMain.host.getVaultV2Status().migratedCredentialsFromV1, false);
    assert.equal(writeFailRuntime.stats.windowCreatedCount, 0);
    assert.equal(readFileSync(legacyPath, "utf8"), originalLegacyBytes);
    assert.equal(existsSync(v2Path), false);
    await writeFailMain.host.destroy();

    // 4. Migration readback verification failure (unwrapKek fails during readback) ->
    //    vault stays locked, unmigrated, and legacy v1 remains intact on disk.
    const readbackFailKey = new Uint8Array(randomBytes(32));
    const readbackFailRuntime = createMockElectronRuntime(userDataDir);
    const readbackFailMain = createDesktopMain({
      electron: readbackFailRuntime.electron,
      config: TEST_CONFIG,
      preloadPath: "/opt/commonswarm/preload.cjs",
      vaultV2: {
        enabled: true,
        appKeyHandle: createTestDesktopAppKeyHandle({
          hardwareKeyBytes: readbackFailKey,
          unwrapKek: async () => {
            throw new Error("simulated readback unwrap failure");
          },
        }),
      },
    });
    await assert.rejects(() => readbackFailMain.start());
    assert.equal(readbackFailMain.host.getVaultV2Status().locked, true);
    assert.equal(readbackFailMain.host.getVaultV2Status().migratedCredentialsFromV1, false);
    assert.equal(readbackFailRuntime.stats.windowCreatedCount, 0);
    assert.equal(existsSync(legacyPath), true, "legacy v1 file MUST remain intact when readback fails");
    assert.equal(readFileSync(legacyPath, "utf8"), originalLegacyBytes);
    await readbackFailMain.host.destroy();

    // Clean any partial target file if created before readback failed so recovery rehearsal starts cleanly.
    if (existsSync(v2Path)) rmSync(v2Path, { force: true });

    // 5. Recovery rehearsal: startDesktopApplication with healthy approved handle migrates cleanly!
    const healthyKey = new Uint8Array(randomBytes(32));
    const recoveryRuntime = createMockElectronRuntime(userDataDir);
    const recovered = await startDesktopApplication({
      electron: recoveryRuntime.electron,
      config: TEST_CONFIG,
      preloadPath: "/opt/commonswarm/preload.cjs",
      vaultV2: {
        enabled: true,
        appKeyHandle: createTestDesktopAppKeyHandle({ hardwareKeyBytes: healthyKey }),
      },
    });
    assert.equal(recovered.host.getVaultV2Status().enabled, true);
    assert.equal(recovered.host.getVaultV2Status().locked, false);
    assert.equal(recovered.host.getVaultV2Status().migratedCredentialsFromV1, true);
    assert.equal(recovered.host.credentials.getItem("accounts.v1"), legacySecret);
    assert.equal(existsSync(legacyPath), false, "legacy v1 file removed only after verified readback");
    assert.equal(existsSync(v2Path), true);
    assert.equal(readFileSync(v2Path, "utf8").includes(legacySecret), false);
    await recovered.host.destroy();
  } finally {
    rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Mobile createExpoProductionMobileHost stays dark by default and enforces locked-on-error migration and recovery when opted in", async () => {
  const constants: ExpoConstantsModuleLike = {
    expoConfig: {
      extra: {
        apiUrl: TEST_CONFIG.apiUrl,
        anonKey: TEST_CONFIG.anonKey,
        mcpOrigin: TEST_CONFIG.mcpOrigin,
      },
    },
  };
  const webBrowser: ExpoWebBrowserModuleLike = {
    openAuthSessionAsync: async () => ({ type: "cancel" }),
  };

  // 1. Default createExpoProductionMobileHost (no vaultV2): strictly dark.
  const defaultStore = createMockExpoSecureStore();
  const darkHost = createExpoProductionMobileHost({
    constants,
    secureStore: defaultStore.module,
    webBrowser,
  });
  assert.deepEqual(darkHost.getVaultV2Status(), {
    enabled: false,
    locked: false,
    migratedFromV1: false,
    activeKeyVersion: null,
  });
  await darkHost.destroy();

  // 2. Opt-in vaultV2 with legacy v1 secret -> locked-on-error write & readback failure rehearsal -> recovery.
  const legacySlot = "commonswarm.mobile.session.v1";
  const encodedLegacySlot = encodeSecureStoreKey(legacySlot);
  const legacySecret = "mobile-e1-legacy-v1-session-secret-8842";
  const expoStore = createMockExpoSecureStore({ [encodedLegacySlot]: legacySecret });
  let persistedDoc: string | null = null;
  let failWrite = true;
  let corruptReadbackAfterWrite = false;
  let writeCount = 0;

  const persistence: MobileVaultPersistencePort = {
    async readDocumentJson() {
      if (corruptReadbackAfterWrite && writeCount > 0) {
        return "{\"v\":2,\"corrupted\":true}";
      }
      return persistedDoc;
    },
    async writeDocumentJsonAtomic(json: string) {
      if (failWrite) throw new Error("simulated mobile atomic persistence error");
      writeCount += 1;
      persistedDoc = json;
    },
  };

  const hwKey = new Uint8Array(randomBytes(32));

  // 2a. Non-device-only / sync-enabled handle rejected fail-closed; legacy slot preserved.
  const weakMobileHost = createExpoProductionMobileHost({
    constants,
    secureStore: expoStore.module,
    webBrowser,
    vaultV2: {
      enabled: true,
      persistence,
      nativeKeyHandle: createTestMobileNativeKeyHandle({ hardwareKeyBytes: hwKey, syncDisabled: false }),
      migrateLegacyV1Keys: [legacySlot],
    },
  });
  assert.equal(weakMobileHost.getVaultV2Status().enabled, true);
  assert.equal(weakMobileHost.getVaultV2Status().locked, true);
  await assert.rejects(() => initializeExpoProductionMobileHost(weakMobileHost), (err: unknown) =>
    err instanceof LocalVaultV2Error,
  );
  assert.equal(weakMobileHost.getVaultV2Status().locked, true);
  assert.equal(expoStore.entries.get(encodedLegacySlot), legacySecret);
  await weakMobileHost.destroy();

  // 2b. Atomic write failure during migration -> stays locked, legacy slot intact.
  const writeFailHost = createExpoProductionMobileHost({
    constants,
    secureStore: expoStore.module,
    webBrowser,
    vaultV2: {
      enabled: true,
      persistence,
      nativeKeyHandle: createTestMobileNativeKeyHandle({ hardwareKeyBytes: hwKey }),
      migrateLegacyV1Keys: [legacySlot],
    },
  });
  await assert.rejects(() => initializeExpoProductionMobileHost(writeFailHost));
  assert.equal(writeFailHost.getVaultV2Status().locked, true);
  assert.equal(writeFailHost.getVaultV2Status().migratedFromV1, false);
  assert.equal(expoStore.entries.get(encodedLegacySlot), legacySecret);
  assert.equal(persistedDoc, null);
  await writeFailHost.destroy();

  // 2c. Readback verification failure AFTER atomic write -> stays locked, legacy slot intact!
  failWrite = false;
  corruptReadbackAfterWrite = true;
  writeCount = 0;
  const readbackFailHost = createExpoProductionMobileHost({
    constants,
    secureStore: expoStore.module,
    webBrowser,
    vaultV2: {
      enabled: true,
      persistence,
      nativeKeyHandle: createTestMobileNativeKeyHandle({ hardwareKeyBytes: hwKey }),
      migrateLegacyV1Keys: [legacySlot],
    },
  });
  await assert.rejects(() => initializeExpoProductionMobileHost(readbackFailHost));
  assert.equal(writeCount, 1, "migration attempted write before readback verification failed");
  assert.equal(readbackFailHost.getVaultV2Status().locked, true);
  assert.equal(readbackFailHost.getVaultV2Status().migratedFromV1, false);
  assert.equal(
    expoStore.entries.get(encodedLegacySlot),
    legacySecret,
    "legacy v1 slot must remain intact on readback failure",
  );
  await readbackFailHost.destroy();

  // 2d. Recovery rehearsal with healthy persistence -> migrates atomically, removes legacy v1, survives restart!
  persistedDoc = null;
  corruptReadbackAfterWrite = false;
  writeCount = 0;
  const healthyHost = createExpoProductionMobileHost({
    constants,
    secureStore: expoStore.module,
    webBrowser,
    vaultV2: {
      enabled: true,
      persistence,
      nativeKeyHandle: createTestMobileNativeKeyHandle({ hardwareKeyBytes: hwKey }),
      migrateLegacyV1Keys: [legacySlot],
    },
  });
  await initializeExpoProductionMobileHost(healthyHost);
  assert.equal(healthyHost.getVaultV2Status().locked, false);
  assert.equal(healthyHost.getVaultV2Status().migratedFromV1, true);
  assert.equal(healthyHost.vaultV2Credentials?.getItem(legacySlot), legacySecret);
  assert.equal(
    expoStore.entries.has(encodedLegacySlot),
    false,
    "legacy v1 slot deleted only after verified readback",
  );
  assert.ok(persistedDoc && !persistedDoc.includes(legacySecret), "persisted v2 document contains ciphertext only");
  await healthyHost.destroy();

  // 2e. Restart on fresh createExpoProductionMobileHost instance restores migrated secret from v2 persistence!
  const restartedHost = createExpoProductionMobileHost({
    constants,
    secureStore: expoStore.module,
    webBrowser,
    vaultV2: {
      enabled: true,
      persistence,
      nativeKeyHandle: createTestMobileNativeKeyHandle({ hardwareKeyBytes: hwKey }),
      migrateLegacyV1Keys: [legacySlot],
    },
  });
  await initializeExpoProductionMobileHost(restartedHost);
  assert.equal(restartedHost.getVaultV2Status().locked, false);
  assert.equal(restartedHost.vaultV2Credentials?.getItem(legacySlot), legacySecret);
  await restartedHost.destroy();
});

test("Desktop and Mobile Slice E1 factory files contain zero macOS Keychain or browser password store reads", () => {
  const shellRoot = fileURLToPath(new URL("..", import.meta.url));
  const desktopMainSrc = readFileSync(join(shellRoot, "apps/desktop/src/main.ts"), "utf8");
  const desktopVaultSrc = readFileSync(join(shellRoot, "apps/desktop/src/vault-v2.ts"), "utf8");
  const mobileFactorySrc = readFileSync(join(shellRoot, "apps/mobile/src/expo-adapter-factories.ts"), "utf8");
  const mobileVaultSrc = readFileSync(join(shellRoot, "apps/mobile/src/vault-v2.ts"), "utf8");
  for (const [label, src] of [
    ["desktop/main.ts", desktopMainSrc],
    ["desktop/vault-v2.ts", desktopVaultSrc],
    ["mobile/expo-adapter-factories.ts", mobileFactorySrc],
    ["mobile/vault-v2.ts", mobileVaultSrc],
  ] as const) {
    assert.equal(/find-generic-password|SecKeychain|login\.keychain|Login Data|Cookies/i.test(src), false, label);
  }
});
