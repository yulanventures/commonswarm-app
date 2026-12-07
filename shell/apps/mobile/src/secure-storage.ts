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
import {
  MAX_BASE_FONT_SIZE,
  MAX_CODE_FONT_SIZE,
  MIN_BASE_FONT_SIZE,
  MIN_CODE_FONT_SIZE,
  isAllowedMobileMonoFontId,
  isAllowedMobileTextFontId,
  isAllowedMobileThreadRowDensity,
  sanitizeStoredSidebarRowLayout,
  type MobileMonoFontId,
  type MobileTextFontId,
  type MobileThreadRowDensity,
  type StoredSidebarRowLayout,
} from "./lib/mobile-25-preferences.ts";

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
  readonly textFont?: MobileTextFontId;
  readonly monoFont?: MobileMonoFontId;
  readonly baseFontSize?: number;
  readonly codeFontSize?: number | null;
  readonly codeWordBreak?: boolean;
  readonly threadRowDensity?: MobileThreadRowDensity;
  readonly threadRowShowStatus?: boolean;
  readonly threadRowShowBranch?: boolean;
  readonly threadRowShowTimestamp?: boolean;
  readonly threadRowShowShelves?: boolean;
  readonly threadRowLayout?: StoredSidebarRowLayout;
}

const ALLOWED_PREF_KEYS = new Set([
  "theme",
  "lastSurface",
  "textFont",
  "monoFont",
  "baseFontSize",
  "codeFontSize",
  "codeWordBreak",
  "threadRowDensity",
  "threadRowShowStatus",
  "threadRowShowBranch",
  "threadRowShowTimestamp",
  "threadRowShowShelves",
  "threadRowLayout",
]);
const ALLOWED_THEMES = new Set(["light", "dark", "system"]);
const ALLOWED_SURFACES = new Set<string>(MOBILE_SURFACES);
export const MOBILE_PREFS_STORAGE_KEY = "commonswarm:shell:v1:mobile-prefs";

type MutableMobileUiPrefs = {
  theme?: "light" | "dark" | "system";
  lastSurface?: MobileSurfaceId;
  textFont?: MobileTextFontId;
  monoFont?: MobileMonoFontId;
  baseFontSize?: number;
  codeFontSize?: number | null;
  codeWordBreak?: boolean;
  threadRowDensity?: MobileThreadRowDensity;
  threadRowShowStatus?: boolean;
  threadRowShowBranch?: boolean;
  threadRowShowTimestamp?: boolean;
  threadRowShowShelves?: boolean;
  threadRowLayout?: StoredSidebarRowLayout;
};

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
      const out: MutableMobileUiPrefs = {};
      if (typeof parsed.theme === "string" && ALLOWED_THEMES.has(parsed.theme)) {
        out.theme = parsed.theme as "light" | "dark" | "system";
      }
      if (typeof parsed.lastSurface === "string" && ALLOWED_SURFACES.has(parsed.lastSurface)) {
        out.lastSurface = parsed.lastSurface as MobileSurfaceId;
      }
      if (isAllowedMobileTextFontId(parsed.textFont)) {
        out.textFont = parsed.textFont;
      }
      if (isAllowedMobileMonoFontId(parsed.monoFont)) {
        out.monoFont = parsed.monoFont;
      }
      if (
        typeof parsed.baseFontSize === "number" &&
        Number.isFinite(parsed.baseFontSize) &&
        parsed.baseFontSize >= MIN_BASE_FONT_SIZE &&
        parsed.baseFontSize <= MAX_BASE_FONT_SIZE
      ) {
        out.baseFontSize = Math.round(parsed.baseFontSize);
      }
      if (parsed.codeFontSize === null) {
        out.codeFontSize = null;
      } else if (
        typeof parsed.codeFontSize === "number" &&
        Number.isFinite(parsed.codeFontSize) &&
        parsed.codeFontSize >= MIN_CODE_FONT_SIZE &&
        parsed.codeFontSize <= MAX_CODE_FONT_SIZE
      ) {
        out.codeFontSize = Math.round(parsed.codeFontSize);
      }
      if (typeof parsed.codeWordBreak === "boolean") {
        out.codeWordBreak = parsed.codeWordBreak;
      }
      if (isAllowedMobileThreadRowDensity(parsed.threadRowDensity)) {
        out.threadRowDensity = parsed.threadRowDensity;
      }
      if (typeof parsed.threadRowShowStatus === "boolean") {
        out.threadRowShowStatus = parsed.threadRowShowStatus;
      }
      if (typeof parsed.threadRowShowBranch === "boolean") {
        out.threadRowShowBranch = parsed.threadRowShowBranch;
      }
      if (typeof parsed.threadRowShowTimestamp === "boolean") {
        out.threadRowShowTimestamp = parsed.threadRowShowTimestamp;
      }
      if (typeof parsed.threadRowShowShelves === "boolean") {
        out.threadRowShowShelves = parsed.threadRowShowShelves;
      }
      if (parsed.threadRowLayout !== undefined) {
        const cleanLayout = sanitizeStoredSidebarRowLayout(parsed.threadRowLayout);
        if (cleanLayout) {
          out.threadRowLayout = cleanLayout;
        }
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
    const next: MutableMobileUiPrefs = { ...this.read() };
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
    if ("textFont" in patch) {
      if (!isAllowedMobileTextFontId(patch.textFont)) {
        throw new MobileStorageSecurityError("invalid_prefs", "textFont must be an allowlisted font id.");
      }
      next.textFont = patch.textFont;
    }
    if ("monoFont" in patch) {
      if (!isAllowedMobileMonoFontId(patch.monoFont)) {
        throw new MobileStorageSecurityError("invalid_prefs", "monoFont must be an allowlisted mono font id.");
      }
      next.monoFont = patch.monoFont;
    }
    if ("baseFontSize" in patch) {
      if (
        typeof patch.baseFontSize !== "number" ||
        !Number.isFinite(patch.baseFontSize) ||
        patch.baseFontSize < MIN_BASE_FONT_SIZE ||
        patch.baseFontSize > MAX_BASE_FONT_SIZE
      ) {
        throw new MobileStorageSecurityError("invalid_prefs", "baseFontSize must be within allowed bounds.");
      }
      next.baseFontSize = Math.round(patch.baseFontSize);
    }
    if ("codeFontSize" in patch) {
      if (patch.codeFontSize === null) {
        next.codeFontSize = null;
      } else if (
        typeof patch.codeFontSize === "number" &&
        Number.isFinite(patch.codeFontSize) &&
        patch.codeFontSize >= MIN_CODE_FONT_SIZE &&
        patch.codeFontSize <= MAX_CODE_FONT_SIZE
      ) {
        next.codeFontSize = Math.round(patch.codeFontSize);
      } else {
        throw new MobileStorageSecurityError("invalid_prefs", "codeFontSize must be null or within allowed bounds.");
      }
    }
    if ("codeWordBreak" in patch) {
      if (typeof patch.codeWordBreak !== "boolean") {
        throw new MobileStorageSecurityError("invalid_prefs", "codeWordBreak must be a boolean.");
      }
      next.codeWordBreak = patch.codeWordBreak;
    }
    if ("threadRowDensity" in patch) {
      if (!isAllowedMobileThreadRowDensity(patch.threadRowDensity)) {
        throw new MobileStorageSecurityError("invalid_prefs", "threadRowDensity must be comfortable or compact.");
      }
      next.threadRowDensity = patch.threadRowDensity;
    }
    if ("threadRowShowStatus" in patch) {
      if (typeof patch.threadRowShowStatus !== "boolean") {
        throw new MobileStorageSecurityError("invalid_prefs", "threadRowShowStatus must be a boolean.");
      }
      next.threadRowShowStatus = patch.threadRowShowStatus;
    }
    if ("threadRowShowBranch" in patch) {
      if (typeof patch.threadRowShowBranch !== "boolean") {
        throw new MobileStorageSecurityError("invalid_prefs", "threadRowShowBranch must be a boolean.");
      }
      next.threadRowShowBranch = patch.threadRowShowBranch;
    }
    if ("threadRowShowTimestamp" in patch) {
      if (typeof patch.threadRowShowTimestamp !== "boolean") {
        throw new MobileStorageSecurityError("invalid_prefs", "threadRowShowTimestamp must be a boolean.");
      }
      next.threadRowShowTimestamp = patch.threadRowShowTimestamp;
    }
    if ("threadRowShowShelves" in patch) {
      if (typeof patch.threadRowShowShelves !== "boolean") {
        throw new MobileStorageSecurityError("invalid_prefs", "threadRowShowShelves must be a boolean.");
      }
      next.threadRowShowShelves = patch.threadRowShowShelves;
    }
    if ("threadRowLayout" in patch) {
      const cleanLayout = sanitizeStoredSidebarRowLayout(patch.threadRowLayout);
      if (!cleanLayout) {
        throw new MobileStorageSecurityError("invalid_prefs", "threadRowLayout must be a valid allowlisted layout.");
      }
      next.threadRowLayout = cleanLayout;
    }
    this.backing.setItem(MOBILE_PREFS_STORAGE_KEY, JSON.stringify(next));
    return next;
  }

  clear(): void {
    this.backing.removeItem(MOBILE_PREFS_STORAGE_KEY);
  }
}
