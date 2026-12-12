import { isDeniedDesktopDestination } from "../../../scripts/desktop-destinations.mjs";
import { ATTACHMENT_PROTOCOL_PREFIX, type ShellDownloads } from "./upstream-shims/downloads.ts";
import { resolveSpellCheckerLanguages } from "./upstream-shims/window/DesktopWindow.ts";
/**
 * Production Electron main-process entrypoint for CommonSwarm Desktop (Phase C packaging).
 *
 * Serves bundled static Web shell assets (`web-dist/`) strictly over the privileged
 * `app://commonswarm` custom protocol (never `file://`), enforcing realpath confinement,
 * HTTP security headers (`buildShellHttpSecurityHeaders`), and public-anon-key validation
 * before calling `startDesktopApplication()`.
 */
import { existsSync } from "node:fs";
import { lstat, readFile, realpath } from "node:fs/promises";
import { extname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildShellHttpSecurityHeaders,
  validatePublicShellConfig,
  type PublicShellConfig,
  type ValidatePublicShellConfigOptions,
} from "../../../packages/contracts/src/index.ts";
import { DESKTOP_APP_ORIGIN } from "./constants.ts";
import { normalizeLinuxPasswordStorePreference, resolveLinuxPasswordStoreSwitch } from "../upstream/src/linuxSecretStorage.ts";
import { createDesktopMain, type ElectronAppRuntimeLike } from "./main.ts";
import {
  STOCK_DEVICE_HUB_PREFIX, STOCK_RESOURCE_PREFIX, STOCK_UPLOAD_PREFIX,
} from "../../../packages/contracts/src/stock-scope.ts";
import type { StockBridgePool } from "./stock-bridge-pool.ts";
import type { PreviewGuestViewLike, PreviewGuestWebPreferences } from "./upstream-shims/preview/Manager.ts";
import { DesktopPrefsStore } from "./credential-vault.ts";

const CONTENT_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
};

export interface AppProtocolAssetResult {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}

function escapeHtmlAttr(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function injectPublicConfigMeta(html: string, config: PublicShellConfig): string {
  const tags: string[] = [];
  if (!html.includes('name="commonswarm:url"')) {
    tags.push(`<meta name="commonswarm:url" content="${escapeHtmlAttr(config.apiUrl)}" />`);
  }
  if (!html.includes('name="commonswarm:anon-key"')) {
    tags.push(`<meta name="commonswarm:anon-key" content="${escapeHtmlAttr(config.anonKey)}" />`);
  }
  if (config.mcpOrigin && !html.includes('name="commonswarm:mcp-origin"')) {
    tags.push(`<meta name="commonswarm:mcp-origin" content="${escapeHtmlAttr(config.mcpOrigin)}" />`);
  }
  if (tags.length === 0) return html;
  const block = `    ${tags.join("\n    ")}\n`;
  const closeHeadIdx = html.indexOf("</head>");
  if (closeHeadIdx >= 0) {
    return `${html.slice(0, closeHeadIdx)}${block}${html.slice(closeHeadIdx)}`;
  }
  return `${block}${html}`;
}

function isConfinedInside(candidate: string, root: string): boolean {
  return candidate === root || candidate.startsWith(`${root}${sep}`);
}

/**
 * Pure, testable static asset resolver for `app://commonswarm/*` protocol requests.
 * Rejects non-GET/HEAD methods, foreign hosts, path traversal (`../`), and symlinks escaping `webDistDir`.
 */
export async function resolveAppProtocolAsset(input: {
  readonly method: string;
  readonly url: string;
  readonly webDistDir: string;
  readonly config: PublicShellConfig;
}): Promise<AppProtocolAssetResult> {
  const securityHeaders = buildShellHttpSecurityHeaders(input.config);
  const method = input.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    return {
      status: 405,
      headers: { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8" },
      body: Buffer.from("Method Not Allowed", "utf8"),
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(input.url);
  } catch {
    return {
      status: 400,
      headers: { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8" },
      body: Buffer.from("Bad Request", "utf8"),
    };
  }

  const expected = new URL(DESKTOP_APP_ORIGIN);
  if (parsed.protocol !== expected.protocol || parsed.host !== expected.host) {
    return {
      status: 403,
      headers: { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8" },
      body: Buffer.from("Forbidden", "utf8"),
    };
  }

  // Reject raw dot-segment traversal before WHATWG URL normalization hides `..` / `%2e%2e`.
  const rawAfterOrigin = input.url.slice(DESKTOP_APP_ORIGIN.length).split(/[?#]/, 1)[0] ?? "";
  if (/(?:^|\/)(?:\.|%2e){1,2}(?:\/|$)/i.test(rawAfterOrigin)) {
    return {
      status: 403,
      headers: { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8" },
      body: Buffer.from("Forbidden", "utf8"),
    };
  }

  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(parsed.pathname);
  } catch {
    return {
      status: 400,
      headers: { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8" },
      body: Buffer.from("Bad Request", "utf8"),
    };
  }

  if (decodedPath.includes("\0") || decodedPath.includes("\\")) {
    return {
      status: 400,
      headers: { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8" },
      body: Buffer.from("Bad Request", "utf8"),
    };
  }
  const segments = decodedPath.split("/").filter((s) => s.length > 0);
  if (segments.some((s) => s === "." || s === "..")) {
    return {
      status: 403,
      headers: { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8" },
      body: Buffer.from("Forbidden", "utf8"),
    };
  }

  const canonicalRoot = await realpath(input.webDistDir);
  const relPath = segments.join(sep);
  let targetPath: string | null = null;

  const tryFile = async (candidate: string): Promise<string | null> => {
    if (!isConfinedInside(candidate, canonicalRoot)) return null;
    const st = await lstat(candidate).catch(() => null);
    if (!st) return null;
    const resolved = await realpath(candidate).catch(() => null);
    if (!resolved || !isConfinedInside(resolved, canonicalRoot)) return null;
    const resolvedStat = await lstat(resolved).catch(() => null);
    return resolvedStat && resolvedStat.isFile() ? resolved : null;
  };

  if (relPath.length > 0) {
    targetPath = await tryFile(resolve(canonicalRoot, relPath));
  }
  if (!targetPath && !extname(decodedPath)) {
    targetPath = await tryFile(join(canonicalRoot, "index.html"));
  }

  if (!targetPath) {
    return {
      status: 404,
      headers: { ...securityHeaders, "Content-Type": "text/plain; charset=utf-8" },
      body: Buffer.from("Not Found", "utf8"),
    };
  }

  const rawBody = method === "HEAD" ? Buffer.alloc(0) : await readFile(targetPath);
  const isIndexHtml = targetPath.endsWith("index.html");
  const body =
    method === "GET" && isIndexHtml
      ? Buffer.from(injectPublicConfigMeta(rawBody.toString("utf8"), input.config), "utf8")
      : rawBody;
  const contentType = CONTENT_TYPES[extname(targetPath).toLowerCase()] ?? "application/octet-stream";
  return {
    status: 200,
    headers: {
      ...securityHeaders,
      "Content-Type": contentType,
      "Cache-Control": isIndexHtml ? "no-store" : "public, max-age=31536000, immutable",
    },
    body,
  };
}

interface DynamicElectronModule {
  app: ElectronAppRuntimeLike["app"] & {
    whenReady(): Promise<void>;
    getPreferredSystemLanguages?(): string[];
    commandLine?: {
      appendSwitch(switchName: string, value?: string): void;
    };
  };
  BrowserWindow: new (options: {
    width: number;
    height: number;
    minWidth?: number;
    minHeight?: number;
    backgroundColor?: string;
    titleBarStyle?: "hiddenInset";
    trafficLightPosition?: { readonly x: number; readonly y: number };
    webPreferences: unknown;
  }) => ReturnType<ElectronAppRuntimeLike["createBrowserWindow"]> & {
    contentView?: {
      addChildView?(view: unknown): void;
      removeChildView?(view: unknown): void;
    };
  };
  WebContentsView?: new (options: { webPreferences: PreviewGuestWebPreferences }) => PreviewGuestViewLike;
  ipcMain: ElectronAppRuntimeLike["ipcMain"];
  powerMonitor?: ElectronAppRuntimeLike["powerMonitor"];
  safeStorage: ElectronAppRuntimeLike["safeStorage"];
  session: {
    defaultSession: ElectronAppRuntimeLike["session"] & {
      availableSpellCheckerLanguages?: string[];
      getSpellCheckerLanguages?(): string[];
      setSpellCheckerLanguages?(languages: string[]): void;
      webRequest?: {
        onBeforeRequest?(
          filter: { urls: string[] },
          listener: (details: {
            url: string; method: string; webContents?: unknown; frame?: unknown; resourceType?: string;
          }, callback: (decision: { cancel: boolean }) => void) => void,
        ): void;
      };
    };
  };
  shell: ElectronAppRuntimeLike["shell"];
  clipboard?: ElectronAppRuntimeLike["clipboard"];
  dialog: ElectronAppRuntimeLike["dialog"];
  Notification?: {
    new (options: { readonly title: string; readonly body: string }): { show(): void };
    isSupported(): boolean;
  };
  autoUpdater?: ElectronAppRuntimeLike["autoUpdater"];
  Menu?: ElectronAppRuntimeLike["menu"];
  protocol: {
    registerSchemesAsPrivileged(
      schemes: Array<{
        scheme: string;
        privileges: { standard: boolean; secure: boolean; supportFetchAPI: boolean; corsEnabled: boolean };
      }>,
    ): void;
    handle(
      scheme: string,
      handler: (request: Request) => Promise<Response>,
    ): void;
  };
}

async function readBundledPublicConfig(
  candidatePaths: readonly string[],
): Promise<{ readonly apiUrl?: unknown; readonly anonKey?: unknown; readonly mcpOrigin?: unknown } | null> {
  for (const candidate of candidatePaths) {
    if (!existsSync(candidate)) continue;
    try {
      const parsed = JSON.parse(await readFile(candidate, "utf8")) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const rec = parsed as Record<string, unknown>;
        return {
          apiUrl: rec.apiUrl,
          anonKey: rec.anonKey,
          mcpOrigin: rec.mcpOrigin,
        };
      }
    } catch {
      // Fall through to fail-closed validatePublicShellConfig if corrupt.
    }
  }
  return null;
}

const DESKTOP_SCOPED_RESOURCE_PREFIX = DESKTOP_APP_ORIGIN + STOCK_RESOURCE_PREFIX;
const DESKTOP_SCOPED_UPLOAD_PREFIX = DESKTOP_APP_ORIGIN + STOCK_UPLOAD_PREFIX;
// The local owner's device hub proxy: same-origin, so the page CSP needs no new source.
const DESKTOP_PREVIEW_PREFIX = DESKTOP_APP_ORIGIN + "/api/preview-stream/scoped/";
const DESKTOP_DEVICE_HUB_PREFIX = DESKTOP_APP_ORIGIN + STOCK_DEVICE_HUB_PREFIX;

export interface DesktopBeforeRequestDetails {
  readonly url: string;
  readonly method: string;
  readonly webContents?: unknown;
  readonly frame?: unknown;
  readonly resourceType?: string;
}

export interface DesktopScopedResourceAuthorizer {
  allowsResourceRequest(
    url: string,
    sender: unknown,
    frame: unknown,
    options?: { readonly allowSubFrame?: boolean },
  ): boolean;
}

/**
 * Pure request gate used by `session.defaultSession.webRequest.onBeforeRequest`.
 * Permits `subFrame` ONLY for scoped asset URLs (`app://commonswarm/api/assets/scoped/...`,
 * verified against `stockBridge`) and browser-internal `about:`/`blob:` frames, never uploads
 * or arbitrary origins.
 */
export function evaluateDesktopBeforeRequest(
  details: DesktopBeforeRequestDetails,
  context: {
    readonly activeMainWebContents?: unknown;
    readonly stockBridge?: DesktopScopedResourceAuthorizer;
  },
): "allow" | "allow-scoped" | "cancel" {
  let parsed: URL;
  try {
    parsed = new URL(details.url);
  } catch {
    return "cancel";
  }
  if (isDeniedDesktopDestination(parsed)) {
    return "cancel";
  }
  const isScopedAsset = details.url.startsWith(DESKTOP_SCOPED_RESOURCE_PREFIX);
  const isScopedUpload = details.url.startsWith(DESKTOP_SCOPED_UPLOAD_PREFIX);
  const isDeviceHub = details.url.startsWith(DESKTOP_DEVICE_HUB_PREFIX);
  const isPreview = details.url.startsWith(DESKTOP_PREVIEW_PREFIX);
  if (isScopedAsset || isScopedUpload || isDeviceHub || isPreview) {
    const allowedMethod = isScopedUpload
      ? details.method === "POST"
      : isDeviceHub || isPreview
        ? details.method === "GET" || details.method === "POST"
        : details.method === "GET" || details.method === "HEAD";
    const isScopedSubFrame = isScopedAsset && details.resourceType === "subFrame";
    const allowedResourceType =
      details.resourceType !== "mainFrame" &&
      (details.resourceType !== "subFrame" || isScopedSubFrame);
    const allowed =
      allowedMethod &&
      allowedResourceType &&
      context.stockBridge?.allowsResourceRequest(
        details.url,
        details.webContents,
        details.frame,
        isScopedSubFrame ? { allowSubFrame: true } : undefined,
      ) === true;
    return allowed ? "allow-scoped" : "cancel";
  }
  if (details.webContents === context.activeMainWebContents) {
    if (details.resourceType === "subFrame" && parsed.protocol !== "about:" && parsed.protocol !== "blob:") {
      return "cancel";
    }
    if (
      /^(?:https?|wss?):$/.test(parsed.protocol) &&
      (/^(?:localhost\.?|127\.|\[)/i.test(parsed.hostname) ||
        parsed.hostname === "0.0.0.0" ||
        parsed.hostname === "stock.invalid" ||
        parsed.hostname.endsWith(".stock.invalid"))
    ) {
      return "cancel";
    }
  }
  return "allow";
}

export async function launchElectronDesktop(options: {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly webDistDir?: string;
  readonly preloadPath?: string;
  readonly publicConfigPath?: string;
  readonly workerEntryPath?: string;
  readonly engineDir?: string | null;
  readonly cliDir?: string | null;
  readonly disableEmbeddedHost?: boolean;
  readonly configOptions?: ValidatePublicShellConfigOptions;
  readonly loadElectron?: () => Promise<DynamicElectronModule>;
} = {}): Promise<void> {
  const env = options.env ?? process.env;
  const here = resolve(fileURLToPath(new URL(".", import.meta.url)));
  const bundledConfig = await readBundledPublicConfig(
    options.publicConfigPath
      ? [options.publicConfigPath]
      : [resolve(here, "public-config.json"), resolve(here, "..", "public-config.json")],
  );
  const validatedConfig = validatePublicShellConfig(
    {
      apiUrl: env.PUBLIC_SUPABASE_URL ?? bundledConfig?.apiUrl ?? "https://api.commonswarm.com",
      anonKey: env.PUBLIC_SUPABASE_ANON_KEY ?? bundledConfig?.anonKey,
      mcpOrigin: env.PUBLIC_MCP_ORIGIN ?? bundledConfig?.mcpOrigin ?? "https://mcp.commonswarm.com",
    },
    options.configOptions,
  );
  const relayUrl = env.CS_DESKTOP_RELAY_URL?.trim() || null;
  for (const destination of [validatedConfig.apiUrl, validatedConfig.mcpOrigin, relayUrl]) {
    if (destination && isDeniedDesktopDestination(new URL(destination))) {
      throw new Error("Desktop configuration points to an unavailable service.");
    }
  }

  const loadElectron =
    options.loadElectron ??
    (async () => {
      const specifier = "electron";
      const mod = (await import(specifier)) as unknown as { default?: DynamicElectronModule } & DynamicElectronModule;
      return (mod.default && typeof mod.default === "object" ? mod.default : mod) as DynamicElectronModule;
    });
  const electronMod = await loadElectron();

  // Select a protected Linux secret-storage backend before app.whenReady() so Chromium
  // never degrades to basic_text on minimal or unrecognized desktop environments.
  let savedLinuxPasswordStore: unknown;
  try {
    const earlyUserData = electronMod.app.getPath?.("userData");
    if (earlyUserData) {
      savedLinuxPasswordStore = new DesktopPrefsStore(join(earlyUserData, "commonswarm-shell-v1")).read().linuxPasswordStore;
    }
  } catch {
    // Fall back to default "auto" Linux secret-storage resolution.
  }
  if (process.platform === "linux") {
    const passwordStore = resolveLinuxPasswordStoreSwitch({
      preference: normalizeLinuxPasswordStorePreference(savedLinuxPasswordStore),
      env,
    });
    if (passwordStore) electronMod.app.commandLine?.appendSwitch?.("password-store", passwordStore);
  }

  if (typeof electronMod.protocol?.registerSchemesAsPrivileged === "function") {
    try {
      electronMod.protocol.registerSchemesAsPrivileged([
        {
          scheme: "app",
          privileges: {
            standard: true,
            secure: true,
            supportFetchAPI: true,
            corsEnabled: true,
          },
        },
      ]);
    } catch {
      // If scheme was already registered synchronously by the wrapper before dynamic import, continue.
    }
  }

  await electronMod.app.whenReady();
  const spellChecker = electronMod.session.defaultSession;
  if (process.platform !== "darwin" && spellChecker.availableSpellCheckerLanguages &&
      spellChecker.getSpellCheckerLanguages && electronMod.app.getPreferredSystemLanguages) {
    const languages = resolveSpellCheckerLanguages(
      spellChecker.getSpellCheckerLanguages(),
      electronMod.app.getPreferredSystemLanguages(),
      spellChecker.availableSpellCheckerLanguages,
    );
    if (languages) spellChecker.setSpellCheckerLanguages?.(languages);
  }

  const sameDirWebDist = resolve(here, "web-dist");
  const webDistDir = options.webDistDir ?? (existsSync(sameDirWebDist) ? sameDirWebDist : resolve(here, "..", "web-dist"));
  const preloadPath = options.preloadPath ?? resolve(here, "../dist/preload-entry.cjs");

  let downloads: ShellDownloads | undefined;
  let stockBridge: StockBridgePool | undefined;
  const resourceAdmissions = new Map<string, { count: number; expires: number }>();
  const resourcePrefix = DESKTOP_SCOPED_RESOURCE_PREFIX;
  const uploadPrefix = DESKTOP_SCOPED_UPLOAD_PREFIX;
  const isScopedResource = (url: string) =>
    url.startsWith(resourcePrefix) || url.startsWith(uploadPrefix) || url.startsWith(DESKTOP_DEVICE_HUB_PREFIX) || url.startsWith(DESKTOP_PREVIEW_PREFIX);
  const resourceFilter = electronMod.session.defaultSession.webRequest;
  resourceFilter?.onBeforeRequest?.({ urls: ["<all_urls>"] }, (details, callback) => {
    const decision = evaluateDesktopBeforeRequest(details, {
      activeMainWebContents: activeMainWindow?.webContents,
      stockBridge,
    });
    if (decision === "cancel") {
      callback({ cancel: true });
      return;
    }
    if (decision === "allow-scoped") {
      const now = Date.now();
      for (const [id, admission] of resourceAdmissions) {
        if (admission.expires <= now) resourceAdmissions.delete(id);
      }
      const key = details.method + " " + details.url;
      const count = resourceAdmissions.get(key)?.count ?? 0;
      if (resourceAdmissions.size >= 128 || count >= 8) { callback({ cancel: true }); return; }
      resourceAdmissions.set(key, { count: count + 1, expires: now + 2_000 });
    }
    callback({ cancel: false });
  });
  electronMod.protocol.handle("app", async (request) => {
    if (request.url.startsWith(ATTACHMENT_PROTOCOL_PREFIX)) {
      return downloads?.read(request.url, request.method) ?? new Response(null, { status: 404 });
    }
    if (isScopedResource(request.url)) {
      const key = request.method + " " + request.url;
      const admission = resourceAdmissions.get(key);
      if (!stockBridge || !admission || admission.expires <= Date.now()) return new Response(null, { status: 404 });
      if (--admission.count === 0) resourceAdmissions.delete(key);
      return request.url.startsWith(uploadPrefix) ? stockBridge.uploadResource(request) : stockBridge.readResource(request);
    }
    const asset = await resolveAppProtocolAsset({
      method: request.method,
      url: request.url,
      webDistDir,
      config: validatedConfig,
    });
    return new Response(new Uint8Array(asset.body), {
      status: asset.status,
      headers: asset.headers,
    });
  });

  let activeMainWindow: ReturnType<DynamicElectronModule["BrowserWindow"]["prototype"]["constructor"]> & {
    contentView?: {
      addChildView?(view: unknown): void;
      removeChildView?(view: unknown): void;
    };
  } | null = null;

  const runtime: ElectronAppRuntimeLike = {
    app: electronMod.app,
    ...(electronMod.autoUpdater ? { autoUpdater: electronMod.autoUpdater } : {}),
    ...(electronMod.Menu ? { menu: electronMod.Menu } : {}),
    platform: process.platform,
    arch: process.arch,
    ipcMain: electronMod.ipcMain,
    ...(electronMod.powerMonitor ? { powerMonitor: electronMod.powerMonitor } : {}),
    shell: electronMod.shell,
    ...(electronMod.clipboard ? { clipboard: electronMod.clipboard } : {}),
    dialog: electronMod.dialog,
    showNotification: ({ title, body }) => {
      const Notification = electronMod.Notification;
      if (typeof Notification !== "function" || !Notification.isSupported()) return;
      new Notification({ title, body }).show();
    },
    safeStorage: electronMod.safeStorage,
    ...(typeof electronMod.WebContentsView === "function"
      ? {
          createPreviewGuestView: ({ webPreferences }) => {
            const view = new electronMod.WebContentsView!({ webPreferences });
            const ownerWindow = activeMainWindow;
            try {
              ownerWindow?.contentView?.addChildView?.(view);
            } catch {
              // Best-effort attach on Electron runtimes without contentView.
            }
            const origDestroy = view.destroy?.bind(view);
            return {
              webContents: view.webContents,
              setBounds: (bounds) => view.setBounds?.(bounds),
              destroy: () => {
                try {
                  ownerWindow?.contentView?.removeChildView?.(view);
                } catch {
                  // Ignore if window already closed.
                }
                origDestroy?.();
              },
            };
          },
        }
      : {}),
    session: electronMod.session.defaultSession,
    createBrowserWindow: (opts) => {
      const win = new electronMod.BrowserWindow(opts);
      activeMainWindow = win;
      return win;
    },
  };

  const sameDirWorker = resolve(here, "embedded-host-worker.js");
  const distRootWorker = resolve(here, "..", "..", "..", "..", "embedded-host-worker.js");
  const workerEntryPath =
    options.workerEntryPath ??
    (existsSync(sameDirWorker)
      ? sameDirWorker
      : existsSync(distRootWorker)
        ? distRootWorker
        : null);
  const resourcesPath = (process as { resourcesPath?: string }).resourcesPath;
  const resolvedEngineDir =
    options.engineDir !== undefined
      ? options.engineDir
      : resourcesPath
        ? join(resourcesPath, "engine")
        : null;
  const resolvedCliDir =
    options.cliDir !== undefined
      ? options.cliDir
      : resourcesPath
        ? join(resourcesPath, "cli")
        : null;

  const main = createDesktopMain({
    electron: runtime,
    config: validatedConfig,
    configOptions: options.configOptions,
    appUrl: `${DESKTOP_APP_ORIGIN}/index.html`,
    preloadPath,
    claimedHttpsCallbackUrl: env.CS_DESKTOP_CLAIMED_CALLBACK_URL?.trim() || null,
    engineDir: resolvedEngineDir,
    cliDir: resolvedCliDir,
    disableAutoUpdate: env.CS_DESKTOP_DISABLE_AUTO_UPDATE === "1",
    ...(options.disableEmbeddedHost
      ? {}
      : {
          embeddedHostOptions: {
            env,
            engineDir: resolvedEngineDir,
            workerEntryPath,
            defaultRelayUrl: relayUrl,
          },
        }),
  });
  stockBridge = main.stockBridge;
  downloads = main.downloads;
  await main.start();
}

if (
  typeof process !== "undefined" &&
  process.env.CS_DESKTOP_NO_AUTO_LAUNCH !== "1" &&
  ((Boolean(process.versions?.electron) && !process.env.CS_DESKTOP_LOADED_VIA_WRAPPER) ||
    (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)))
) {
  void launchElectronDesktop();
}
