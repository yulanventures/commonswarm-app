/**
 * Hardened Electron BrowserWindow, navigation, popup, CSP, and quarantined download
 * security guards (blueprint §3.2 & §7).
 */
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

function originOfUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === "app:") return `app://${parsed.host}`;
    if (parsed.protocol === "https:" || parsed.protocol === "http:") return parsed.origin;
    return null;
  } catch {
    return null;
  }
}

/**
 * Only permit in-window navigation within the trusted app origins.
 * Blocks external websites, `javascript:`, `file:`, `data:`, and custom schemes.
 */
export function isAllowedInAppNavigation(rawUrl: string, trustedOrigins: ReadonlySet<string>): boolean {
  const origin = originOfUrl(rawUrl);
  return origin !== null && trustedOrigins.has(origin);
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
    return parsed.hostname.length > 0;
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
  openExternal: (url: string) => Promise<void> | void,
): void {
  webContents.on("will-navigate", (event, url) => {
    if (!isAllowedInAppNavigation(url, trustedOrigins)) {
      event.preventDefault();
    }
  });

  webContents.setWindowOpenHandler(({ url }) => {
    if (isAllowedExternalUrl(url)) {
      void openExternal(url);
    }
    return { action: "deny" };
  });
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

/**
 * Inject HTTP security headers (including `frame-ancestors 'none'` and `X-Frame-Options: DENY`)
 * onto every app-origin response served into the Electron BrowserWindow.
 */
export function installSessionCspHeaders(
  session: SessionHeadersReceiverLike,
  config: PublicShellConfig,
  trustedOrigins: ReadonlySet<string>,
): void {
  const securityHeaders = buildShellHttpSecurityHeaders(config);
  session.webRequest.onHeadersReceived((details, callback) => {
    const existing = { ...(details.responseHeaders ?? {}) };
    if (isAllowedInAppNavigation(details.url, trustedOrigins)) {
      for (const [k, v] of Object.entries(securityHeaders)) {
        existing[k] = [v];
      }
    }
    callback({ responseHeaders: existing });
  });
}

export interface DownloadItemLike {
  getFilename(): string;
  setSavePath(path: string): void;
  cancel(): void;
}

/**
 * Quarantined download handler: prompts the user with a native Save dialog carrying
 * `FILE_CONTENT_WARNING`, cancels if dismissed, and NEVER auto-opens or executes downloads.
 */
export async function handleQuarantinedDownload(
  item: DownloadItemLike,
  showSaveDialog: (opts: { title: string; defaultPath: string; message: string }) => Promise<{ canceled: boolean; filePath?: string }>,
): Promise<{ saved: boolean; filePath?: string }> {
  const safeName = item.getFilename().replace(/[/\\]/g, "_") || "download";
  const result = await showSaveDialog({
    title: "Save downloaded file",
    defaultPath: safeName,
    message: FILE_CONTENT_WARNING,
  });
  if (result.canceled || !result.filePath) {
    item.cancel();
    return { saved: false };
  }
  item.setSavePath(result.filePath);
  return { saved: true, filePath: result.filePath };
}
