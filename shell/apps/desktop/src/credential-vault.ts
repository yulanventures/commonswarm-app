/**
 * Main-process encrypted credential storage backed by Electron `safeStorage`
 * (macOS Keychain / Windows DPAPI / Linux Secret Service) (security review Criterion #1).
 *
 * Fail-closed invariants:
 * - Rejects unavailable encryption (`!safeStorage.isEncryptionAvailable()`).
 * - Explicitly rejects weak Linux backends (`basic_text` and `unknown`).
 * - Re-verifies encryption availability/backend BEFORE every read and write.
 * - Never falls back to plaintext disk storage; writes encrypted ciphertexts
 *   atomically (`0700` directory, `0600` temp file + rename).
 * - Non-secret UI preferences live in a separate `DesktopPrefsStore` that refuses
 *   any credential-shaped keys.
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { KeyValueStoragePort } from "../../../packages/contracts/src/index.ts";
import {
  DEFAULT_LINUX_PASSWORD_STORE,
  normalizeLinuxPasswordStorePreference,
  type LinuxPasswordStorePreference,
} from "../upstream/src/linuxSecretStorage.ts";

export interface ElectronSafeStoragePort {
  isEncryptionAvailable(): boolean;
  encryptString(plainText: string): Buffer;
  decryptString(encrypted: Buffer): string;
  /** Available on Electron >= 26 (Linux backend inspection: gnome_libsecret, kwallet*, basic_text, unknown). */
  getSelectedStorageBackend?(): string;
}

export class DesktopStorageSecurityError extends Error {
  readonly code: "safe_storage_unavailable" | "weak_storage_backend" | "corrupt_vault" | "forbidden_pref_key";

  constructor(
    code: "safe_storage_unavailable" | "weak_storage_backend" | "corrupt_vault" | "forbidden_pref_key",
    message: string,
  ) {
    super(message);
    this.name = "DesktopStorageSecurityError";
    this.code = code;
  }
}

const WEAK_BACKENDS = new Set(["basic_text", "unknown"]);

/**
 * Fail closed if OS keychain / DPAPI / Secret Service encryption is unavailable or weak.
 * Explicitly rejects Linux `basic_text` (plaintext fallback in Chromium/Electron).
 */
export function assertSafeStorageStrong(
  safeStorage: ElectronSafeStoragePort,
  platform: NodeJS.Platform = process.platform,
): void {
  if (!safeStorage || typeof safeStorage.isEncryptionAvailable !== "function" || !safeStorage.isEncryptionAvailable()) {
    throw new DesktopStorageSecurityError(
      "safe_storage_unavailable",
      "OS encrypted credential storage is unavailable; refusing insecure fallback.",
    );
  }
  if (typeof safeStorage.getSelectedStorageBackend === "function") {
    const backend = String(safeStorage.getSelectedStorageBackend() ?? "").trim().toLowerCase();
    if (WEAK_BACKENDS.has(backend) || (platform === "linux" && backend.length === 0)) {
      throw new DesktopStorageSecurityError(
        "weak_storage_backend",
        `Refusing weak desktop credential storage backend: ${backend || "empty"}.`,
      );
    }
  }
}

interface EncryptedVaultFile {
  readonly version: 1;
  readonly entries: Record<string, string>;
}

function writeFileAtomic0600(filePath: string, content: string): void {
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dir, 0o700);
  } catch {
    // Best-effort on non-POSIX platforms.
  }
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  writeFileSync(tmpPath, content, { encoding: "utf8", mode: 0o600 });
  try {
    chmodSync(tmpPath, 0o600);
  } catch {
    // Best-effort on non-POSIX platforms.
  }
  renameSync(tmpPath, filePath);
}

/**
 * Main-process-only KeyValueStoragePort encrypting every value with Electron `safeStorage`.
 * Plaintext secrets NEVER touch disk; weak or unavailable backends throw before any I/O.
 */
export class EncryptedDesktopCredentialStore implements KeyValueStoragePort {
  private readonly safeStorage: ElectronSafeStoragePort;
  private readonly vaultPath: string;
  private readonly platform: NodeJS.Platform;

  constructor(options: {
    readonly safeStorage: ElectronSafeStoragePort;
    readonly dataDir: string;
    readonly fileName?: string;
    readonly platform?: NodeJS.Platform;
  }) {
    this.safeStorage = options.safeStorage;
    this.vaultPath = join(options.dataDir, options.fileName ?? "credentials.vault.json");
    this.platform = options.platform ?? process.platform;
    // Fail closed immediately on startup if OS keychain/Secret Service is weak or absent.
    assertSafeStorageStrong(this.safeStorage, this.platform);
  }

  private readVault(): EncryptedVaultFile {
    assertSafeStorageStrong(this.safeStorage, this.platform);
    if (!existsSync(this.vaultPath)) {
      return { version: 1, entries: {} };
    }
    const raw = readFileSync(this.vaultPath, "utf8");
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new DesktopStorageSecurityError("corrupt_vault", "Desktop credential vault is not valid JSON.");
    }
    if (
      !parsed ||
      typeof parsed !== "object" ||
      Array.isArray(parsed) ||
      (parsed as Partial<EncryptedVaultFile>).version !== 1 ||
      typeof (parsed as Partial<EncryptedVaultFile>).entries !== "object" ||
      (parsed as Partial<EncryptedVaultFile>).entries === null ||
      Array.isArray((parsed as Partial<EncryptedVaultFile>).entries)
    ) {
      throw new DesktopStorageSecurityError("corrupt_vault", "Desktop credential vault has invalid schema.");
    }
    return {
      version: 1,
      entries: { ...(parsed as EncryptedVaultFile).entries },
    };
  }

  private writeVault(vault: EncryptedVaultFile): void {
    assertSafeStorageStrong(this.safeStorage, this.platform);
    writeFileAtomic0600(this.vaultPath, JSON.stringify(vault));
  }

  getItem(key: string): string | null {
    const vault = this.readVault();
    const encoded = Object.hasOwn(vault.entries, key) ? vault.entries[key] : undefined;
    if (typeof encoded !== "string" || encoded.length === 0) return null;
    const cipherBuf = Buffer.from(encoded, "base64");
    return this.safeStorage.decryptString(cipherBuf);
  }

  setItem(key: string, value: string): void {
    const vault = this.readVault();
    const encrypted = this.safeStorage.encryptString(value);
    vault.entries[key] = encrypted.toString("base64");
    this.writeVault(vault);
  }

  removeItem(key: string): void {
    const vault = this.readVault();
    if (!Object.hasOwn(vault.entries, key)) return;
    delete vault.entries[key];
    this.writeVault(vault);
  }

  wipeAll(): void {
    assertSafeStorageStrong(this.safeStorage, this.platform);
    if (existsSync(this.vaultPath)) {
      unlinkSync(this.vaultPath);
    }
  }
}

export interface DesktopUiPrefs {
  readonly theme: "system" | "light" | "dark";
  readonly windowBounds?: {
    readonly width: number;
    readonly height: number;
  };
  readonly linuxPasswordStore?: LinuxPasswordStorePreference;
}

const DEFAULT_PREFS: DesktopUiPrefs = Object.freeze({ theme: "system" });
const ALLOWED_PREF_KEYS = new Set(["theme", "windowBounds", "linuxPasswordStore"]);

/**
 * Non-secret UI preferences store (strictly rejects credential/token keys).
 */
export class DesktopPrefsStore {
  private readonly prefsPath: string;

  constructor(dataDir: string) {
    this.prefsPath = join(dataDir, "ui-prefs.json");
  }

  read(): DesktopUiPrefs {
    if (!existsSync(this.prefsPath)) return { ...DEFAULT_PREFS };
    try {
      const parsed = JSON.parse(readFileSync(this.prefsPath, "utf8")) as Record<string, unknown>;
      const theme = parsed.theme === "light" || parsed.theme === "dark" ? parsed.theme : "system";
      const bounds =
        parsed.windowBounds && typeof parsed.windowBounds === "object" && !Array.isArray(parsed.windowBounds)
          ? (parsed.windowBounds as Record<string, unknown>)
          : null;
      const width = typeof bounds?.width === "number" && bounds.width >= 400 && bounds.width <= 8192 ? Math.floor(bounds.width) : null;
      const height = typeof bounds?.height === "number" && bounds.height >= 300 && bounds.height <= 8192 ? Math.floor(bounds.height) : null;
      const linuxPasswordStore =
        parsed.linuxPasswordStore !== undefined
          ? normalizeLinuxPasswordStorePreference(parsed.linuxPasswordStore)
          : undefined;
      return {
        theme,
        ...(width && height ? { windowBounds: { width, height } } : {}),
        ...(linuxPasswordStore && linuxPasswordStore !== DEFAULT_LINUX_PASSWORD_STORE
          ? { linuxPasswordStore }
          : {}),
      };
    } catch {
      return { ...DEFAULT_PREFS };
    }
  }

  write(patch: Record<string, unknown>): DesktopUiPrefs {
    for (const key of Object.keys(patch)) {
      if (!ALLOWED_PREF_KEYS.has(key)) {
        throw new DesktopStorageSecurityError(
          "forbidden_pref_key",
          `Refused non-allowlisted preference key: ${key}.`,
        );
      }
    }
    const current = this.read();
    const nextLinuxStore =
      patch.linuxPasswordStore !== undefined
        ? normalizeLinuxPasswordStorePreference(patch.linuxPasswordStore)
        : current.linuxPasswordStore;
    const next: DesktopUiPrefs = {
      theme: patch.theme === "light" || patch.theme === "dark" || patch.theme === "system" ? patch.theme : current.theme,
      ...(patch.windowBounds !== undefined
        ? (() => {
            const b = patch.windowBounds as Record<string, unknown> | null;
            if (
              b &&
              typeof b === "object" &&
              typeof b.width === "number" &&
              typeof b.height === "number" &&
              b.width >= 400 &&
              b.width <= 8192 &&
              b.height >= 300 &&
              b.height <= 8192
            ) {
              return { windowBounds: { width: Math.floor(b.width), height: Math.floor(b.height) } };
            }
            return {};
          })()
        : current.windowBounds
          ? { windowBounds: current.windowBounds }
          : {}),
      ...(nextLinuxStore && nextLinuxStore !== DEFAULT_LINUX_PASSWORD_STORE
        ? { linuxPasswordStore: nextLinuxStore }
        : {}),
    };
    writeFileAtomic0600(this.prefsPath, JSON.stringify(next, null, 2));
    return next;
  }
}
