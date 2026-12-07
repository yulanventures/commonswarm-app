/**
 * Linux safe secret-storage backend selection parity for CommonSwarm Desktop.
 *
 * Security invariants:
 * - NEVER selects or allows `basic_text` plaintext fallback.
 * - Preserves `assertSafeStorageStrong()` and `DesktopLocalVaultV2` fail-closed invariants.
 * - On Linux desktops where Chromium defaults to `basic_text` (e.g. LXQt, Hyprland, Sway, i3,
 *   or minimal window managers), explicitly selects `gnome-libsecret` via `--password-store`
 *   before Electron `app.whenReady()`.
 */

export type LinuxPasswordStorePreference =
  | "auto"
  | "gnome-libsecret"
  | "kwallet"
  | "kwallet5"
  | "kwallet6";

export type LinuxPasswordStoreSwitch = Exclude<LinuxPasswordStorePreference, "auto">;

export const DEFAULT_LINUX_PASSWORD_STORE: LinuxPasswordStorePreference = "auto";

const ELECTRON_LIBSECRET_DESKTOPS = new Set([
  "Deepin",
  "GNOME",
  "Pantheon",
  "UKUI",
  "Unity",
  "X-Cinnamon",
  "XFCE",
]);

const ELECTRON_KDE_DESKTOP = "KDE";
const ELECTRON_UNPROTECTED_DESKTOPS = new Set(["LXQt"]);

export function normalizeLinuxPasswordStorePreference(
  value: unknown,
): LinuxPasswordStorePreference {
  return value === "gnome-libsecret" ||
    value === "kwallet" ||
    value === "kwallet5" ||
    value === "kwallet6"
    ? value
    : DEFAULT_LINUX_PASSWORD_STORE;
}

function electronSelectsProtectedBackend(env: Readonly<Record<string, string | undefined>>): boolean {
  const raw = env.XDG_CURRENT_DESKTOP;
  if (!raw) return false;
  for (const name of raw.split(":")) {
    const trimmed = name.trim();
    if (trimmed.length === 0) continue;
    if (trimmed === ELECTRON_KDE_DESKTOP || ELECTRON_LIBSECRET_DESKTOPS.has(trimmed)) {
      return true;
    }
    if (ELECTRON_UNPROTECTED_DESKTOPS.has(trimmed)) {
      return false;
    }
  }
  return false;
}

/**
 * Determine whether Electron requires an explicit `--password-store` switch on Linux
 * so Chromium selects a protected OS secret service rather than `basic_text`.
 */
export function resolveLinuxPasswordStoreSwitch(input: {
  readonly preference: LinuxPasswordStorePreference;
  readonly env: Readonly<Record<string, string | undefined>>;
}): LinuxPasswordStoreSwitch | null {
  const normalized = normalizeLinuxPasswordStorePreference(input.preference);
  if (normalized !== "auto") {
    return normalized;
  }
  return electronSelectsProtectedBackend(input.env) ? null : "gnome-libsecret";
}

/**
 * Apply the Linux `--password-store` command-line switch prior to Electron `app.whenReady()`.
 * No-op on macOS and Windows.
 */
export function applyLinuxSecretStorageSwitch(input: {
  readonly platform?: NodeJS.Platform;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly preference?: unknown;
  readonly appendSwitch?: (switchName: string, value?: string) => void;
}): LinuxPasswordStoreSwitch | null {
  if ((input.platform ?? process.platform) !== "linux") {
    return null;
  }
  const preference = normalizeLinuxPasswordStorePreference(input.preference);
  const selected = resolveLinuxPasswordStoreSwitch({
    preference,
    env: input.env ?? process.env,
  });
  if (selected && typeof input.appendSwitch === "function") {
    input.appendSwitch("password-store", selected);
  }
  return selected;
}
