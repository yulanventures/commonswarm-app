/**
 * Native desktop window chrome configuration and traffic-light positioning for CommonSwarm Desktop.
 *
 * macOS `hiddenInset` titlebar positioning and zoom-aware traffic-light centering are adapted
 * from the MIT-licensed pinned upstream desktop window controller (see `shell/THIRD_PARTY_NOTICES.md`).
 *
 * Security invariants:
 * - Read-only chrome metadata only (`platform`, `titleBarStyle`, `isFullScreen`).
 * - Never weakens `BrowserWindow` webPreferences (`nodeIntegration: false`, `contextIsolation: true`,
 *   `sandbox: true`), CSP headers, or navigation/popup guards.
 */

/** Matches `--cs-spacing-header` (56px) in `shell/style.md`. */
export const DESKTOP_TOPBAR_HEIGHT = 56;
/** Standard macOS traffic-light button radius (14pt diameter at any web zoom factor). */
export const MACOS_WINDOW_BUTTON_RADIUS = 7;
export const MACOS_WINDOW_BUTTON_X = 16;

export const DESKTOP_MIN_WINDOW_WIDTH = 760;
export const DESKTOP_MIN_WINDOW_HEIGHT = 540;

/** Matches published commonswarm.com dark/light ground (`--elev-0`) to eliminate launch flash. */
export const DESKTOP_WINDOW_BG_DARK = "#000000";
export const DESKTOP_WINDOW_BG_LIGHT = "#ffffff";

export type DesktopTitleBarStyle = "hiddenInset" | "default";

export interface DesktopWindowChromeState {
  readonly platform: NodeJS.Platform;
  readonly titleBarStyle: DesktopTitleBarStyle;
  readonly isFullScreen: boolean;
}

export interface DesktopWindowChromeOptions {
  readonly minWidth: number;
  readonly minHeight: number;
  readonly backgroundColor: string;
  readonly titleBarStyle?: "hiddenInset";
  readonly trafficLightPosition?: { readonly x: number; readonly y: number };
}

export function resolveWindowBackgroundColor(shouldUseDarkColors: boolean): string {
  return shouldUseDarkColors ? DESKTOP_WINDOW_BG_DARK : DESKTOP_WINDOW_BG_LIGHT;
}

export function resolveTrafficLightPosition(zoomFactor = 1): { readonly x: number; readonly y: number } {
  const safeZoom =
    typeof zoomFactor === "number" && Number.isFinite(zoomFactor) && zoomFactor > 0
      ? Math.min(3, Math.max(0.5, zoomFactor))
      : 1;
  return Object.freeze({
    x: MACOS_WINDOW_BUTTON_X,
    y: Math.round((DESKTOP_TOPBAR_HEIGHT * safeZoom) / 2 - MACOS_WINDOW_BUTTON_RADIUS),
  });
}

export function resolveDesktopTitleBarStyle(platform: NodeJS.Platform): DesktopTitleBarStyle {
  return platform === "darwin" ? "hiddenInset" : "default";
}

export function buildDesktopWindowChromeOptions(input: {
  readonly platform: NodeJS.Platform;
  readonly shouldUseDarkColors: boolean;
}): DesktopWindowChromeOptions {
  const base: DesktopWindowChromeOptions = {
    minWidth: DESKTOP_MIN_WINDOW_WIDTH,
    minHeight: DESKTOP_MIN_WINDOW_HEIGHT,
    backgroundColor: resolveWindowBackgroundColor(input.shouldUseDarkColors),
  };
  if (input.platform === "darwin") {
    return Object.freeze({
      ...base,
      titleBarStyle: "hiddenInset",
      trafficLightPosition: resolveTrafficLightPosition(1),
    });
  }
  return Object.freeze(base);
}

export function createDesktopWindowChromeState(input: {
  readonly platform: NodeJS.Platform;
  readonly isFullScreen?: boolean;
}): DesktopWindowChromeState {
  return Object.freeze({
    platform: input.platform,
    titleBarStyle: resolveDesktopTitleBarStyle(input.platform),
    isFullScreen: input.isFullScreen === true,
  });
}
