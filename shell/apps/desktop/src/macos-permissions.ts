/**
 * Hardened macOS Permissions UX & System Settings deep-link helper.
 *
 * Security invariants:
 * - Strictly scoped to microphone, screen recording, and user-selected folder access ONLY.
 * - NEVER requests or links to Full Disk Access or Accessibility.
 * - NEVER reads the macOS Keychain, browser password stores, or browser profile files.
 * - Deep-links ONLY to the fixed allowlisted `x-apple.systempreferences:` URLs below.
 */

export type MacOsPermissionKind = "microphone" | "screen" | "folders";

export type MacOsMediaAccessStatus =
  | "not-determined"
  | "granted"
  | "denied"
  | "restricted"
  | "unknown"
  | "managed-by-picker"
  | "unsupported";

export const MACOS_PERMISSION_SETTINGS_URLS: Readonly<Record<MacOsPermissionKind, string>> = Object.freeze({
  microphone: "x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone",
  screen: "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture",
  folders: "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders",
});

export interface MacOsPermissionEntry {
  readonly kind: MacOsPermissionKind;
  readonly label: string;
  readonly status: MacOsMediaAccessStatus;
  readonly canRequest: boolean;
  readonly canOpenSettings: boolean;
}

export interface DesktopPermissionsSnapshot {
  readonly platform: NodeJS.Platform;
  readonly macOsSupported: boolean;
  readonly permissions: Readonly<Record<MacOsPermissionKind, MacOsPermissionEntry>>;
}

export interface ElectronSystemPreferencesPort {
  getMediaAccessStatus?(mediaType: "microphone" | "screen"): string;
  askForMediaAccess?(mediaType: "microphone"): Promise<boolean>;
}

const VALID_KINDS = new Set<string>(["microphone", "screen", "folders"]);
const VALID_MEDIA_STATUSES = new Set<string>([
  "not-determined",
  "granted",
  "denied",
  "restricted",
  "unknown",
]);

export function parseMacOsPermissionKind(raw: unknown): MacOsPermissionKind | null {
  if (typeof raw !== "string" || !VALID_KINDS.has(raw)) {
    return null;
  }
  return raw as MacOsPermissionKind;
}

export function isAllowedMacOsSettingsUrl(rawUrl: string): boolean {
  return Object.values(MACOS_PERMISSION_SETTINGS_URLS).includes(rawUrl);
}

function normalizeMediaStatus(raw: unknown): MacOsMediaAccessStatus {
  if (typeof raw === "string" && VALID_MEDIA_STATUSES.has(raw)) {
    return raw as MacOsMediaAccessStatus;
  }
  return "unknown";
}

export function getDesktopPermissionsSnapshot(input: {
  readonly platform?: NodeJS.Platform;
  readonly systemPreferences?: ElectronSystemPreferencesPort | null;
}): DesktopPermissionsSnapshot {
  const platform = input.platform ?? process.platform;
  const isMac = platform === "darwin";
  const sysPrefs = input.systemPreferences ?? null;

  if (!isMac) {
    return Object.freeze({
      platform,
      macOsSupported: false,
      permissions: Object.freeze({
        microphone: Object.freeze({
          kind: "microphone",
          label: "Microphone",
          status: "unsupported",
          canRequest: false,
          canOpenSettings: false,
        }),
        screen: Object.freeze({
          kind: "screen",
          label: "Screen Recording",
          status: "unsupported",
          canRequest: false,
          canOpenSettings: false,
        }),
        folders: Object.freeze({
          kind: "folders",
          label: "Files and Folders",
          status: "managed-by-picker",
          canRequest: false,
          canOpenSettings: false,
        }),
      }),
    });
  }

  let micStatus: MacOsMediaAccessStatus = "unknown";
  let screenStatus: MacOsMediaAccessStatus = "unknown";
  if (sysPrefs && typeof sysPrefs.getMediaAccessStatus === "function") {
    try {
      micStatus = normalizeMediaStatus(sysPrefs.getMediaAccessStatus("microphone"));
    } catch {
      micStatus = "unknown";
    }
    try {
      screenStatus = normalizeMediaStatus(sysPrefs.getMediaAccessStatus("screen"));
    } catch {
      screenStatus = "unknown";
    }
  }

  return Object.freeze({
    platform,
    macOsSupported: true,
    permissions: Object.freeze({
      microphone: Object.freeze({
        kind: "microphone",
        label: "Microphone",
        status: micStatus,
        canRequest: micStatus === "not-determined" && typeof sysPrefs?.askForMediaAccess === "function",
        canOpenSettings: true,
      }),
      screen: Object.freeze({
        kind: "screen",
        label: "Screen Recording",
        status: screenStatus,
        canRequest: false,
        canOpenSettings: true,
      }),
      folders: Object.freeze({
        kind: "folders",
        label: "Files and Folders",
        status: "managed-by-picker",
        canRequest: false,
        canOpenSettings: true,
      }),
    }),
  });
}

export async function requestDesktopPermission(input: {
  readonly kind: MacOsPermissionKind;
  readonly platform?: NodeJS.Platform;
  readonly systemPreferences?: ElectronSystemPreferencesPort | null;
}): Promise<{ readonly granted: boolean; readonly snapshot: DesktopPermissionsSnapshot }> {
  const platform = input.platform ?? process.platform;
  const sysPrefs = input.systemPreferences ?? null;
  let granted = false;

  if (
    platform === "darwin" &&
    input.kind === "microphone" &&
    sysPrefs &&
    typeof sysPrefs.askForMediaAccess === "function"
  ) {
    try {
      granted = Boolean(await sysPrefs.askForMediaAccess("microphone"));
    } catch {
      granted = false;
    }
  }

  const snapshot = getDesktopPermissionsSnapshot({ platform, systemPreferences: sysPrefs });
  if (input.kind === "microphone" && snapshot.permissions.microphone.status === "granted") {
    granted = true;
  }
  return { granted, snapshot };
}

export async function openMacOsPermissionSettings(input: {
  readonly kind: MacOsPermissionKind;
  readonly platform?: NodeJS.Platform;
  readonly openExternal: (url: string) => Promise<void> | void;
}): Promise<{ readonly opened: boolean; readonly url: string | null }> {
  const platform = input.platform ?? process.platform;
  if (platform !== "darwin") {
    return { opened: false, url: null };
  }
  const url = MACOS_PERMISSION_SETTINGS_URLS[input.kind];
  if (!url || !isAllowedMacOsSettingsUrl(url)) {
    throw new Error(`Unsupported macOS permission settings target: ${String(input.kind)}`);
  }
  await input.openExternal(url);
  return { opened: true, url };
}
