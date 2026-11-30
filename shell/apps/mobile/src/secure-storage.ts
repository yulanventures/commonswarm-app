/**
 * Hardened mobile credential storage backed by OS Keychain / Keystore
 * (`expo-secure-store` port) with mandatory `AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY`
 * accessibility and fail-closed availability enforcement (Milestone A3, blueprint §3.2).
 *
 * Non-secret UI preferences live in a strictly separated `MobilePrefsStore` that
 * refuses credential/token keys; credentials NEVER fall back to AsyncStorage or SQLite.
 */
import type { KeyValueStoragePort } from "../../../packages/contracts/src/index.ts";
import {
  MOBILE_KEYCHAIN_ACCESSIBILITY,
  MOBILE_SURFACES,
  type MobileSurfaceId,
} from "./constants.ts";

export type MobileKeychainAccessibility = typeof MOBILE_KEYCHAIN_ACCESSIBILITY;

export interface MobileSecureStoreOptions {
  readonly keychainAccessible: MobileKeychainAccessibility;
}

export interface MobileSecureStorePort {
  isAvailable(): boolean;
  isAvailableAsync?(): Promise<boolean>;
  getItem(key: string, options: MobileSecureStoreOptions): string | null;
  setItem(key: string, value: string, options: MobileSecureStoreOptions): void;
  deleteItem(key: string, options: MobileSecureStoreOptions): void;
  flushPendingDeletes?(): Promise<void>;
}

export class MobileStorageSecurityError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "MobileStorageSecurityError";
    this.code = code;
  }
}

const SECURE_STORE_KEY_RE = /^[A-Za-z0-9._-]+$/;

/**
 * Bijectively encode any logical storage key (e.g. `commonswarm:shell:v1:slot:...`)
 * into an iOS Keychain / Android `expo-secure-store` safe identifier strictly matching
 * `[A-Za-z0-9._-]+` with zero collision risk.
 */
export function encodeSecureStoreKey(logicalKey: string): string {
  if (typeof logicalKey !== "string" || logicalKey.length === 0) {
    throw new MobileStorageSecurityError("invalid_storage_key", "SecureStore key must be a non-empty string.");
  }
  const bytes = new TextEncoder().encode(logicalKey);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  const encoded = `cs_v1_${hex}`;
  if (!SECURE_STORE_KEY_RE.test(encoded)) {
    throw new MobileStorageSecurityError("invalid_storage_key", "Encoded SecureStore key failed character policy.");
  }
  return encoded;
}

const REQUIRED_SECURE_OPTIONS: MobileSecureStoreOptions = Object.freeze({
  keychainAccessible: MOBILE_KEYCHAIN_ACCESSIBILITY,
});

export class MobileSecureCredentialStore implements KeyValueStoragePort {
  private readonly store: MobileSecureStorePort;
  private asyncVerifiedUnavailable = false;

  constructor(store: MobileSecureStorePort) {
    this.store = store;
    // Sync-only ports fail closed immediately in constructor. Ports implementing
    // `isAvailableAsync` (like real expo-secure-store) still fail closed on every
    // read/write/delete until `verifyAvailability()` confirms OS keystore readiness.
    if (typeof this.store.isAvailableAsync !== "function") {
      this.assertAvailableSync();
    }
  }

  /**
   * Perform async OS keystore availability check during startup (`expo-secure-store`
   * `isAvailableAsync()`). Fails closed immediately if unavailable.
   */
  async verifyAvailability(): Promise<void> {
    if (typeof this.store.isAvailableAsync === "function") {
      const available = await this.store.isAvailableAsync();
      if (!available) {
        this.asyncVerifiedUnavailable = true;
        throw new MobileStorageSecurityError(
          "secure_store_unavailable",
          "Device hardware/OS keystore is unavailable; refusing plaintext credential storage fallback.",
        );
      }
      this.asyncVerifiedUnavailable = false;
    }
    this.assertAvailableSync();
  }

  isAvailable(): boolean {
    return !this.asyncVerifiedUnavailable && this.store.isAvailable();
  }

  private assertAvailableSync(): void {
    if (!this.isAvailable()) {
      throw new MobileStorageSecurityError(
        "secure_store_unavailable",
        "Device hardware/OS keystore is unavailable; refusing plaintext credential storage fallback.",
      );
    }
  }

  getItem(key: string): string | null {
    this.assertAvailableSync();
    return this.store.getItem(encodeSecureStoreKey(key), REQUIRED_SECURE_OPTIONS);
  }

  setItem(key: string, value: string): void {
    this.assertAvailableSync();
    if (typeof value !== "string") {
      throw new MobileStorageSecurityError("invalid_storage_value", "SecureStore values must be strings.");
    }
    this.store.setItem(encodeSecureStoreKey(key), value, REQUIRED_SECURE_OPTIONS);
  }

  removeItem(key: string): void {
    this.assertAvailableSync();
    this.store.deleteItem(encodeSecureStoreKey(key), REQUIRED_SECURE_OPTIONS);
  }

  async flushPendingDeletes(): Promise<void> {
    if (typeof this.store.flushPendingDeletes === "function") {
      await this.store.flushPendingDeletes();
    }
  }
}

export interface MobileUiPrefs {
  readonly theme?: "light" | "dark" | "system";
  readonly lastSurface?: MobileSurfaceId;
}

const ALLOWED_PREF_KEYS = new Set(["theme", "lastSurface"]);
const ALLOWED_THEMES = new Set(["light", "dark", "system"]);
const ALLOWED_SURFACES = new Set<string>(MOBILE_SURFACES);
const MOBILE_PREFS_STORAGE_KEY = "commonswarm:shell:v1:mobile-prefs";

/**
 * Non-secret mobile UI preferences store (e.g. AsyncStorage backed).
 * Strictly rejects any credential/token or non-allowlisted key.
 */
export class MobilePrefsStore {
  private readonly backing: KeyValueStoragePort;

  constructor(backing: KeyValueStoragePort) {
    this.backing = backing;
  }

  read(): MobileUiPrefs {
    const raw = this.backing.getItem(MOBILE_PREFS_STORAGE_KEY);
    if (!raw) return {};
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
      const out: { theme?: "light" | "dark" | "system"; lastSurface?: MobileSurfaceId } = {};
      if (typeof parsed.theme === "string" && ALLOWED_THEMES.has(parsed.theme)) {
        out.theme = parsed.theme as "light" | "dark" | "system";
      }
      if (typeof parsed.lastSurface === "string" && ALLOWED_SURFACES.has(parsed.lastSurface)) {
        out.lastSurface = parsed.lastSurface as MobileSurfaceId;
      }
      return out;
    } catch {
      return {};
    }
  }

  write(patch: Record<string, unknown>): MobileUiPrefs {
    if (!patch || typeof patch !== "object" || Array.isArray(patch)) {
      throw new MobileStorageSecurityError("invalid_prefs", "Mobile prefs patch must be a plain object.");
    }
    for (const key of Object.keys(patch)) {
      if (!ALLOWED_PREF_KEYS.has(key)) {
        throw new MobileStorageSecurityError(
          "forbidden_pref_key",
          `Refused non-allowlisted or credential key in mobile prefs store: ${key}.`,
        );
      }
    }
    const next: { theme?: "light" | "dark" | "system"; lastSurface?: MobileSurfaceId } = { ...this.read() };
    if ("theme" in patch) {
      if (typeof patch.theme !== "string" || !ALLOWED_THEMES.has(patch.theme)) {
        throw new MobileStorageSecurityError("invalid_prefs", "theme must be light, dark, or system.");
      }
      next.theme = patch.theme as "light" | "dark" | "system";
    }
    if ("lastSurface" in patch) {
      if (typeof patch.lastSurface !== "string" || !ALLOWED_SURFACES.has(patch.lastSurface)) {
        throw new MobileStorageSecurityError("invalid_prefs", "lastSurface must be a valid mobile surface.");
      }
      next.lastSurface = patch.lastSurface as MobileSurfaceId;
    }
    this.backing.setItem(MOBILE_PREFS_STORAGE_KEY, JSON.stringify(next));
    return next;
  }

  clear(): void {
    this.backing.removeItem(MOBILE_PREFS_STORAGE_KEY);
  }
}
