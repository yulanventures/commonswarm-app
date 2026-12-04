/**
 * External link handling across Web, PWA, shipped Electron wrapper, and CommonSwarm Desktop.
 *
 * - Regular browsers, PWAs, and the legacy Electron wrapper rely on native
 *   `target="_blank" rel="noopener noreferrer"`.
 * - CommonSwarm Desktop (`window.commonswarmDesktop.openExternal`) intercepts trusted primary
 *   clicks (`isTrusted === true`) on safe `https://` URLs with `event.preventDefault()` and
 *   invokes `openExternal(url)` strictly once. Electron `will-navigate` and
 *   `setWindowOpenHandler` strictly block/deny without auto-launching `openExternal`, so
 *   programmatic redirects, `window.open()` popups, and synthetic clicks produce zero launches.
 */

export const EXTERNAL_LINK_TARGET = "_blank";
export const EXTERNAL_LINK_REL = "noopener noreferrer";

export interface ExternalLinkClickEventLike {
  readonly defaultPrevented?: boolean;
  readonly button?: number;
  readonly isTrusted?: boolean;
  readonly nativeEvent?: {
    readonly isTrusted?: boolean;
  };
  preventDefault(): void;
}

export interface DesktopExternalWindowLike {
  readonly commonswarmDesktop?: {
    readonly openExternal?: unknown;
  };
  readonly location?: {
    readonly href?: string;
  };
}

export type DesktopOpenExternalFn = (url: string) => Promise<unknown> | unknown;

export function getDesktopOpenExternal(
  win: DesktopExternalWindowLike | undefined = typeof window !== "undefined" ? (window as unknown as DesktopExternalWindowLike) : undefined,
): DesktopOpenExternalFn | null {
  const openExternal = win?.commonswarmDesktop?.openExternal;
  return typeof openExternal === "function" ? (openExternal as DesktopOpenExternalFn) : null;
}

export function isSafeDesktopExternalHttpsUrl(
  rawHref: string | null | undefined,
  baseHref?: string,
): string | null {
  if (typeof rawHref !== "string") return null;
  const trimmed = rawHref.trim();
  if (!trimmed) return null;
  try {
    const resolvedBase =
      baseHref ??
      (typeof window !== "undefined" && typeof window.location?.href === "string"
        ? window.location.href
        : "https://commonswarm.com/app");
    const parsed = new URL(trimmed, resolvedBase);
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    if (parsed.hostname.length === 0) return null;
    return parsed.href;
  } catch {
    return null;
  }
}

export function handleExternalLinkClick(
  event: ExternalLinkClickEventLike,
  rawHref: string | null | undefined,
  options?: {
    readonly win?: DesktopExternalWindowLike;
    readonly baseHref?: string;
  },
): boolean {
  if (event.defaultPrevented) return false;
  if (event.button !== undefined && event.button !== 0) return false;
  const trusted = event.nativeEvent?.isTrusted ?? event.isTrusted;
  if (trusted !== true) return false;

  const win =
    options?.win ??
    (typeof window !== "undefined" ? (window as unknown as DesktopExternalWindowLike) : undefined);
  const openExternal = getDesktopOpenExternal(win);
  if (!openExternal) return false;

  const safeUrl = isSafeDesktopExternalHttpsUrl(rawHref, options?.baseHref ?? win?.location?.href);
  if (!safeUrl) return false;

  event.preventDefault();
  try {
    void Promise.resolve(openExternal(safeUrl)).catch(() => {});
  } catch {
    // Never let a desktop IPC bridge error leave the renderer throwing during a link click.
  }
  return true;
}
