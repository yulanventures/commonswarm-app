import { isDeniedDesktopDestination } from "../../../scripts/desktop-destinations.mjs";
/**
 * Hardened Electron BrowserWindow, navigation, popup, CSP, and quarantined download
 * security guards (blueprint §3.2 & §7).
 */
import { join } from "node:path";
import { DESKTOP_APP_ORIGIN } from "./constants.ts";
import { STOCK_RESOURCE_PREFIX } from "../../../packages/contracts/src/stock-scope.ts";
import {
  FILE_CONTENT_WARNING,
  buildShellHttpSecurityHeaders,
  type PublicShellConfig,
} from "../../../packages/contracts/src/index.ts";

export interface HardenedWebPreferences {
  readonly contextIsolation: true;
  readonly nodeIntegration: false;
  readonly sandbox: true;
  readonly webSecurity: true;
  readonly allowRunningInsecureContent: false;
  readonly webviewTag: false;
  readonly preload: string;
}

export function createHardenedWebPreferences(preloadPath: string): HardenedWebPreferences {
  if (!preloadPath || typeof preloadPath !== "string") {
    throw new Error("A compiled preload script path is required for BrowserWindow.");
  }
  return Object.freeze({
    contextIsolation: true,
    nodeIntegration: false,
    sandbox: true,
    webSecurity: true,
    allowRunningInsecureContent: false,
    webviewTag: false,
    preload: preloadPath,
  });
}

export const DEFAULT_HTTP_APP_PATH_PREFIX = "/app";

export interface InAppNavigationOptions {
  /**
   * Required path prefix for `https:`/`http:` trusted app origins (default `"/app"`).
   * Ignored for the bundled `app://commonswarm` scheme, where all app-host paths stay in-app.
   */
  readonly appPathPrefix?: string;
}

function hasTraversalSegment(pathname: string): boolean {
  for (const segment of pathname.split("/")) {
    if (!segment) continue;
    let decoded: string;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      return true;
    }
    if (
      decoded === "." ||
      decoded === ".." ||
      decoded.includes("/") ||
      decoded.includes("\\") ||
      decoded.includes("\0")
    ) {
      return true;
    }
  }
  return false;
}

function normalizeAppPathPrefix(rawPrefix: string | undefined): string {
  if (!rawPrefix) return DEFAULT_HTTP_APP_PATH_PREFIX;
  const trimmed = rawPrefix.trim().replace(/\/+$/, "");
  if (!trimmed.startsWith("/") || trimmed === "/" || hasTraversalSegment(trimmed)) {
    return DEFAULT_HTTP_APP_PATH_PREFIX;
  }
  return trimmed;
}

/**
 * Derive the in-app path prefix for an `https:`/`http:` desktop app URL (e.g.
 * `https://commonswarm.com/app/index.html` -> `"/app"`). Fails closed to `"/app"`
 * so root-level website paths are never permitted inside the Electron window.
 */
export function deriveHttpAppPathPrefix(rawAppUrl: string): string {
  try {
    const parsed = new URL(rawAppUrl);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return DEFAULT_HTTP_APP_PATH_PREFIX;
    }
    if (hasTraversalSegment(parsed.pathname)) {
      return DEFAULT_HTTP_APP_PATH_PREFIX;
    }
    const segments = parsed.pathname.split("/").filter(Boolean);
    if (segments.length === 0) return DEFAULT_HTTP_APP_PATH_PREFIX;
    const first = segments[0]!;
    if (first.includes(".")) return DEFAULT_HTTP_APP_PATH_PREFIX;
    return `/${first}`;
  } catch {
    return DEFAULT_HTTP_APP_PATH_PREFIX;
  }
}

/**
 * Only permit in-window navigation within the trusted app origins and, for `https:`/`http:`
 * app origins, strictly within the configured app path prefix (default `"/app"`).
 * Keeps `app://commonswarm/*` in-app while blocking external websites, non-app pages on the
 * same origin, `javascript:`, `file:`, `data:`, `vbscript:`, credentials, and custom schemes.
 */
export function isAllowedInAppNavigation(
  rawUrl: string,
  trustedOrigins: ReadonlySet<string>,
  options?: InAppNavigationOptions,
): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) return false;
    if (parsed.protocol === "app:") {
      return trustedOrigins.has(`app://${parsed.host}`);
    }
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      if (!trustedOrigins.has(parsed.origin)) return false;
      if (hasTraversalSegment(parsed.pathname)) return false;
      const prefix = normalizeAppPathPrefix(options?.appPathPrefix);
      return parsed.pathname === prefix || parsed.pathname.startsWith(`${prefix}/`);
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Only permit opening external `https://` links in the OS browser; reject `http:`, `file:`,
 * `javascript:`, `data:`, `vbscript:`, or embedded credentials.
 */
export function isAllowedExternalUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") return false;
    if (parsed.username || parsed.password) return false;
    return parsed.hostname.length > 0 && !isDeniedDesktopDestination(parsed);
  } catch {
    return false;
  }
}

export interface WindowSecurityWebContentsLike {
  on(event: "will-navigate", listener: (event: { preventDefault(): void }, url: string) => void): void;
  setWindowOpenHandler(handler: (details: { url: string }) => { action: "deny" }): void;
}

export function installNavigationGuards(
  webContents: WindowSecurityWebContentsLike,
  trustedOrigins: ReadonlySet<string>,
  options?: InAppNavigationOptions,
): void {
  // Never invoke openExternal from will-navigate or setWindowOpenHandler:
  // programmatic redirects and script-initiated window.open() calls lack
  // user-activation guarantees. Strictly block disallowed in-window navigations
  // and deny all popups; genuine user link clicks route exclusively through the
  // guarded click path (handleExternalLinkClick -> window.commonswarmDesktop.openExternal
  // -> DesktopHost SHELL_OPEN_EXTERNAL).
  webContents.on("will-navigate", (event, url) => {
    if (!isAllowedInAppNavigation(url, trustedOrigins, options)) {
      event.preventDefault();
    }
  });

  webContents.setWindowOpenHandler(() => ({ action: "deny" }));
}

export interface SessionHeadersReceiverLike {
  webRequest: {
    onHeadersReceived(
      listener: (
        details: { url: string; responseHeaders?: Record<string, string[]> },
        callback: (response: { responseHeaders: Record<string, string[]> }) => void,
      ) => void,
    ): void;
  };
}

function isScopedAssetResponseUrl(rawUrl: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.username || parsed.password) return false;
  if (`${parsed.protocol}//${parsed.host}` !== DESKTOP_APP_ORIGIN) return false;
  if (!parsed.pathname.startsWith(STOCK_RESOURCE_PREFIX)) return false;
  const id = parsed.pathname.slice(STOCK_RESOURCE_PREFIX.length);
  return /^[a-f0-9-]{36}$/.test(id);
}

/**
 * Inject HTTP security headers (including `frame-ancestors 'none'` and `X-Frame-Options: DENY`)
 * onto every app-origin response served into the Electron BrowserWindow.
 */
export function installSessionCspHeaders(
  session: SessionHeadersReceiverLike,
  config: PublicShellConfig,
  trustedOrigins: ReadonlySet<string>,
  options?: InAppNavigationOptions,
): void {
  const securityHeaders = buildShellHttpSecurityHeaders(config);
  session.webRequest.onHeadersReceived((details, callback) => {
    const existing = { ...(details.responseHeaders ?? {}) };
    if (isScopedAssetResponseUrl(details.url) || details.url.startsWith(DESKTOP_APP_ORIGIN + "/api/preview-stream/scoped/")) {
      // Scoped assets carry their own per-kind CSP (sandbox / frame-ancestors 'self') from
      // StockEngineBridge.readResource(); preserve it instead of overwriting with parent shell
      // frame-ancestors 'none' / X-Frame-Options: DENY, failing closed if absent.
      const hasCsp = Object.keys(existing).some((key) => key.toLowerCase() === "content-security-policy");
      if (!hasCsp) {
        existing["Content-Security-Policy"] = ["default-src 'none'; frame-ancestors 'none'; sandbox"];
      }
      existing["X-Content-Type-Options"] = ["nosniff"];
      existing["Referrer-Policy"] = ["no-referrer"];
      callback({ responseHeaders: existing });
      return;
    }
    if (isAllowedInAppNavigation(details.url, trustedOrigins, options)) {
      for (const [k, v] of Object.entries(securityHeaders)) {
        existing[k] = [v];
      }
    }
    callback({ responseHeaders: existing });
  });
}

export interface DownloadItemLike {
  getFilename(): string;
  getURLChain(): string[];
  setSaveDialogOptions(options: { title: string; message: string; defaultPath: string }): void;
}

function safeDownloadBasename(raw: string): string {
  const basename = (raw.split(/[\\/]/).pop() ?? "").replace(/[<>:"|?*\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "_")
    .trim().replace(/^\.+|[. ]+$/g, "");
  const bounded = [...basename].slice(0, 60).join("");
  if (!bounded) return "download";
  if (/^(?:aux|con|nul|prn|com[0-9¹²³]|lpt[0-9¹²³])(?:\.|$)/i.test(bounded)) return `_${bounded}`;
  return bounded;
}

export function handleQuarantinedDownload(item: DownloadItemLike, downloadsDir: string, filename: string): void {
  item.setSaveDialogOptions({
    title: "Save downloaded file",
    message: FILE_CONTENT_WARNING,
    defaultPath: join(downloadsDir, safeDownloadBasename(filename)),
  });
}
