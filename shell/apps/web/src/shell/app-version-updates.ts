import type { ProviderUsageBridge } from "../../../../packages/contracts/src/project-providers.ts";
/**
 * Browser-safe version display and combined Web/Desktop update helpers for CommonSwarm.
 *
 * Desktop update action resolution is adapted from the MIT-licensed desktop update logic
 * in the pinned upstream repository (see `shell/THIRD_PARTY_NOTICES.md`).
 *
 * Security invariants:
 * - Zero `node:*` or Electron main-process imports.
 * - On Desktop, all update checks, in-app macOS downloads/installs, and external update-URL
 *   launches go strictly through main-process IPC (`getAppInfo`, `checkForUpdates`,
 *   `getUpdateState`, `downloadUpdate`, `installUpdate`, `openUpdateUrl`,
 *   `onCheckForUpdatesRequested`, `onUpdateStateChanged`).
 * - Both main process and renderer enforce the exact same fail-closed allowlist permitting ONLY
 *   `https://github.com/yulanventures/commonswarm-app/releases/...` or
 *   `https://commonswarm.com/download`.
 * - External update clicks require a trusted primary user gesture (`isTrusted === true`,
 *   `button === 0`).
 * - On Web, update checks probe ONLY the same-origin app path via `app-update.ts` helpers
 *   (zero external API calls, zero CSP relaxations).
 */
import { buildAssets, buildFromUrls, isAppPage } from "./app-update.ts";
import type { ExternalLinkClickEventLike } from "./external-link.ts";

declare const __COMMONSWARM_APP_VERSION__: string | undefined;

export const DESKTOP_DOWNLOAD_PAGE_URL = "https://commonswarm.com/download";
export const DESKTOP_RELEASES_WEB_URL = "https://github.com/yulanventures/commonswarm-app/releases";

const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const ALLOWED_GITHUB_RELEASE_TAG_PATH_RE =
  /^\/yulanventures\/commonswarm-app\/releases\/tag\/desktop-v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const ALLOWED_GITHUB_RELEASE_DOWNLOAD_PATH_RE =
  /^\/yulanventures\/commonswarm-app\/releases\/download\/desktop-v((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))\/CommonSwarm-\1(?:-arm64)?\.dmg$/;
const MAX_UPDATE_URL_LENGTH = 512;

export interface DesktopAppInfoSnapshot {
  readonly appVersion: string;
  readonly engineBundled: boolean;
  readonly engineCommit: string | null;
  readonly engineSha256: string | null;
  readonly platform: string;
  readonly arch: string;
  readonly releasesUrl: string;
  readonly downloadPageUrl: string;
}

export interface DesktopUpdateCheckSnapshot {
  readonly status: "up_to_date" | "update_available" | "error";
  readonly currentVersion: string;
  readonly latestVersion: string | null;
  readonly releaseTag: string | null;
  readonly downloadUrl: string;
  readonly releaseUrl: string;
  readonly assetName: string | null;
  readonly zipAssetName?: string | null;
  readonly arch: string;
  readonly checkedAt: string;
  readonly errorMessage: string | null;
}

export type DesktopUpdateMachineStatus =
  | "disabled"
  | "idle"
  | "checking"
  | "up-to-date"
  | "available"
  | "downloading"
  | "downloaded"
  | "error";

export type DesktopUpdateErrorContextSnapshot = "check" | "download" | "install" | null;

export interface DesktopUpdateStateSnapshot {
  readonly enabled: boolean;
  readonly nativeUpdaterSupported: boolean;
  readonly canAutoInstall: boolean;
  readonly status: DesktopUpdateMachineStatus;
  readonly currentVersion: string;
  readonly hostArch: string;
  readonly appArch: string;
  readonly runningUnderArm64Translation: boolean;
  readonly availableVersion: string | null;
  readonly downloadedVersion: string | null;
  readonly notAppliedVersion: string | null;
  readonly downloadPercent: number | null;
  readonly checkedAt: string | null;
  readonly message: string | null;
  readonly errorContext: DesktopUpdateErrorContextSnapshot;
  readonly canRetry: boolean;
  readonly releaseTag: string | null;
  readonly releaseUrl: string;
  readonly downloadUrl: string;
  readonly assetName: string | null;
  readonly zipAssetName: string | null;
}

export interface DesktopUpdateActionResultSnapshot {
  readonly accepted: boolean;
  readonly completed: boolean;
  readonly state: DesktopUpdateStateSnapshot;
}

export type DesktopUpdatesIpcResult<T> =
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly error: { readonly code: string; readonly message: string } };

export interface DesktopUpdatesBridgeLike extends Partial<ProviderUsageBridge> {
  getAppInfo(): Promise<DesktopUpdatesIpcResult<DesktopAppInfoSnapshot>>;
  checkForUpdates(): Promise<DesktopUpdatesIpcResult<DesktopUpdateCheckSnapshot>>;
  getUpdateState?(): Promise<DesktopUpdatesIpcResult<DesktopUpdateStateSnapshot>>;
  downloadUpdate?(): Promise<DesktopUpdatesIpcResult<DesktopUpdateActionResultSnapshot>>;
  installUpdate?(input?: {
    readonly expectedVersion?: string;
  }): Promise<DesktopUpdatesIpcResult<DesktopUpdateActionResultSnapshot>>;
  openUpdateUrl(url: string): Promise<DesktopUpdatesIpcResult<{ readonly opened: boolean }>>;
  onCheckForUpdatesRequested(
    listener: (event: { readonly source: string; readonly requestedAt: string }) => void,
  ): () => void;
  onUpdateStateChanged?(listener: (state: DesktopUpdateStateSnapshot) => void): () => void;
}

export type AppUpdateStatus =
  | "idle"
  | "checking"
  | "up_to_date"
  | "update_available"
  | "downloading"
  | "downloaded"
  | "error";

export type DesktopUpdatePrimaryAction = "download" | "install" | "external" | "none";

export interface AppUpdatesViewState {
  readonly runtime: "desktop" | "web";
  readonly appVersion: string;
  readonly engineBundled: boolean;
  readonly engineCommit: string | null;
  readonly arch: string | null;
  readonly status: AppUpdateStatus;
  readonly latestVersion: string | null;
  readonly downloadedVersion: string | null;
  readonly notAppliedVersion: string | null;
  readonly nativeUpdaterSupported: boolean;
  readonly canAutoInstall: boolean;
  readonly downloadPercent: number | null;
  readonly errorContext: DesktopUpdateErrorContextSnapshot;
  readonly canRetry: boolean;
  readonly runningUnderArm64Translation: boolean;
  readonly downloadUrl: string | null;
  readonly releaseUrl: string | null;
  readonly assetName: string | null;
  readonly checkedAt: string | null;
  readonly errorMessage: string | null;
}

export interface DesktopUpdateNoticeModel {
  readonly dismissKey: string;
  readonly text: string;
  readonly primaryAction: DesktopUpdatePrimaryAction;
  readonly primaryLabel: string | null;
  readonly busy: boolean;
  readonly dismissible: boolean;
  readonly downloadUrl: string | null;
}

export function resolveBuildAppVersion(override?: string | null): string {
  const raw =
    typeof override === "string" && override.trim().length > 0
      ? override.trim()
      : typeof __COMMONSWARM_APP_VERSION__ === "string" && __COMMONSWARM_APP_VERSION__.trim().length > 0
        ? __COMMONSWARM_APP_VERSION__.trim()
        : "0.0.0";
  const normalized = raw.replace(/^(?:desktop-)?v?/i, "");
  return SEMVER_RE.test(normalized) ? normalized : "0.0.0";
}

export function formatCompactVersion(version: string): string {
  const normalized = resolveBuildAppVersion(version);
  return `v${normalized}`;
}

export function formatEngineCommitShort(commit: string | null | undefined): string | null {
  if (typeof commit !== "string") return null;
  const trimmed = commit.trim();
  if (!/^[0-9a-f]{7,40}$/i.test(trimmed)) return null;
  return trimmed.slice(0, 12).toLowerCase();
}

export function formatArchLabel(arch: string | null | undefined): string | null {
  if (!arch) return null;
  if (arch === "arm64") return "Apple Silicon";
  if (arch === "x64") return "Intel";
  return arch;
}

/**
 * Fail-closed allowlist matching `shell/apps/desktop/src/desktop-updates.ts`.
 * Permits ONLY official `yulanventures/commonswarm-app` release/DMG URLs or
 * `https://commonswarm.com/download`.
 */
export function isAllowedUpdateExternalUrl(rawUrl: unknown): boolean {
  if (typeof rawUrl !== "string") return false;
  const trimmed = rawUrl.trim();
  if (trimmed !== rawUrl || trimmed.length === 0 || trimmed.length > MAX_UPDATE_URL_LENGTH) return false;
  if (/[\x00-\x1f\x7f\\]/.test(trimmed)) return false;
  if (trimmed.includes("..") || /%2e|%2f|%5c/i.test(trimmed)) return false;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") return false;
  if (parsed.username || parsed.password || parsed.port !== "") return false;
  if (parsed.search !== "" || parsed.hash !== "") return false;
  if (parsed.href !== trimmed) return false;
  if (parsed.hostname === "commonswarm.com") {
    return parsed.pathname === "/download";
  }
  if (parsed.hostname === "github.com") {
    return (
      parsed.pathname === "/yulanventures/commonswarm-app/releases" ||
      ALLOWED_GITHUB_RELEASE_TAG_PATH_RE.test(parsed.pathname) ||
      ALLOWED_GITHUB_RELEASE_DOWNLOAD_PATH_RE.test(parsed.pathname)
    );
  }
  return false;
}

export function sanitizeUpdateExternalUrl(rawUrl: unknown, fallback = DESKTOP_DOWNLOAD_PAGE_URL): string {
  if (typeof rawUrl === "string" && isAllowedUpdateExternalUrl(rawUrl)) {
    return rawUrl.trim();
  }
  return isAllowedUpdateExternalUrl(fallback) ? fallback : DESKTOP_DOWNLOAD_PAGE_URL;
}

export function detectDesktopUpdatesBridge(
  win: unknown = typeof window !== "undefined" ? window : undefined,
): DesktopUpdatesBridgeLike | null {
  if (!win || typeof win !== "object") return null;
  const candidate = (win as Record<string, unknown>).commonswarmDesktop;
  if (!candidate || typeof candidate !== "object") return null;
  const b = candidate as Record<string, unknown>;
  if (
    typeof b.getAppInfo !== "function" ||
    typeof b.checkForUpdates !== "function" ||
    typeof b.openUpdateUrl !== "function" ||
    typeof b.onCheckForUpdatesRequested !== "function"
  ) {
    return null;
  }
  return candidate as DesktopUpdatesBridgeLike;
}

/**
 * Handles clicks on external update links (`Download vX.Y.Z`, `Download page`):
 * - Always fails closed (blocks navigation) if `rawHref` is not on the strict update URL allowlist.
 * - On Desktop, intercepts trusted primary clicks and invokes `openUpdateUrl(url)` strictly once.
 * - On Web, allows native `target="_blank" rel="noopener noreferrer"` only for allowlisted URLs.
 */
export function handleUpdateExternalLinkClick(
  event: ExternalLinkClickEventLike,
  rawHref: string | null | undefined,
  options?: {
    readonly win?: unknown;
  },
): boolean {
  if (!isAllowedUpdateExternalUrl(rawHref)) {
    event.preventDefault();
    return false;
  }
  if (event.defaultPrevented) return false;
  if (event.button !== undefined && event.button !== 0) return false;
  const trusted = event.nativeEvent?.isTrusted ?? event.isTrusted;
  if (trusted !== true) return false;

  const bridge = detectDesktopUpdatesBridge(options?.win);
  if (!bridge) return false;

  const safeUrl = rawHref!.trim();
  event.preventDefault();
  try {
    void Promise.resolve(bridge.openUpdateUrl(safeUrl)).catch(() => {});
  } catch {
    // Keep renderer resilient if IPC rejects.
  }
  return true;
}

export function createInitialAppUpdatesState(options: {
  readonly runtime: "desktop" | "web";
  readonly appVersion?: string;
}): AppUpdatesViewState {
  return Object.freeze({
    runtime: options.runtime,
    appVersion: resolveBuildAppVersion(options.appVersion),
    engineBundled: false,
    engineCommit: null,
    arch: null,
    status: "idle",
    latestVersion: null,
    downloadedVersion: null,
    notAppliedVersion: null,
    nativeUpdaterSupported: false,
    canAutoInstall: false,
    downloadPercent: null,
    errorContext: null,
    canRetry: false,
    runningUnderArm64Translation: false,
    downloadUrl: options.runtime === "desktop" ? DESKTOP_DOWNLOAD_PAGE_URL : null,
    releaseUrl: options.runtime === "desktop" ? DESKTOP_RELEASES_WEB_URL : null,
    assetName: null,
    checkedAt: null,
    errorMessage: null,
  });
}

export function applyDesktopAppInfo(
  current: AppUpdatesViewState,
  info: DesktopAppInfoSnapshot,
): AppUpdatesViewState {
  return Object.freeze({
    ...current,
    runtime: "desktop",
    appVersion: resolveBuildAppVersion(info.appVersion || current.appVersion),
    engineBundled: info.engineBundled === true,
    engineCommit: formatEngineCommitShort(info.engineCommit),
    arch: typeof info.arch === "string" && info.arch.trim().length > 0 ? info.arch.trim() : current.arch,
    downloadUrl:
      (current.status === "update_available" || current.status === "downloading" || current.status === "downloaded") &&
      current.downloadUrl
        ? sanitizeUpdateExternalUrl(current.downloadUrl)
        : sanitizeUpdateExternalUrl(info.downloadPageUrl, DESKTOP_DOWNLOAD_PAGE_URL),
    releaseUrl: sanitizeUpdateExternalUrl(info.releasesUrl, DESKTOP_RELEASES_WEB_URL),
  });
}

function mapMachineStatus(status: DesktopUpdateMachineStatus): AppUpdateStatus {
  switch (status) {
    case "checking":
      return "checking";
    case "up-to-date":
      return "up_to_date";
    case "available":
      return "update_available";
    case "downloading":
      return "downloading";
    case "downloaded":
      return "downloaded";
    case "error":
      return "error";
    default:
      return "idle";
  }
}

export function applyDesktopUpdateState(
  current: AppUpdatesViewState,
  updateState: DesktopUpdateStateSnapshot,
): AppUpdatesViewState {
  const status = mapMachineStatus(updateState.status);
  const availableVersion =
    updateState.availableVersion && SEMVER_RE.test(updateState.availableVersion)
      ? updateState.availableVersion
      : null;
  const downloadedVersion =
    updateState.downloadedVersion && SEMVER_RE.test(updateState.downloadedVersion)
      ? updateState.downloadedVersion
      : null;
  const notAppliedVersion =
    updateState.notAppliedVersion && SEMVER_RE.test(updateState.notAppliedVersion)
      ? updateState.notAppliedVersion
      : null;
  const downloadPercent =
    typeof updateState.downloadPercent === "number" && Number.isFinite(updateState.downloadPercent)
      ? Math.max(0, Math.min(100, Math.round(updateState.downloadPercent)))
      : null;
  const errorMessage =
    typeof updateState.message === "string" && updateState.message.trim().length > 0
      ? updateState.message.trim()
      : null;
  return Object.freeze({
    ...current,
    runtime: "desktop",
    appVersion: resolveBuildAppVersion(updateState.currentVersion || current.appVersion),
    arch:
      typeof updateState.appArch === "string" && updateState.appArch.trim().length > 0
        ? updateState.appArch.trim()
        : current.arch,
    status,
    latestVersion: downloadedVersion ?? availableVersion,
    downloadedVersion,
    notAppliedVersion,
    nativeUpdaterSupported: updateState.nativeUpdaterSupported === true,
    canAutoInstall: updateState.canAutoInstall === true,
    downloadPercent,
    errorContext: updateState.errorContext ?? null,
    canRetry: updateState.canRetry === true,
    runningUnderArm64Translation: updateState.runningUnderArm64Translation === true,
    downloadUrl: sanitizeUpdateExternalUrl(updateState.downloadUrl, DESKTOP_DOWNLOAD_PAGE_URL),
    releaseUrl: sanitizeUpdateExternalUrl(updateState.releaseUrl, DESKTOP_RELEASES_WEB_URL),
    assetName: typeof updateState.assetName === "string" && updateState.assetName.length > 0 ? updateState.assetName : null,
    checkedAt: typeof updateState.checkedAt === "string" ? updateState.checkedAt : current.checkedAt,
    errorMessage:
      status === "error" ||
      updateState.errorContext !== null ||
      (status === "update_available" && updateState.canAutoInstall !== true && errorMessage !== null)
        ? errorMessage
        : null,
  });
}

export function applyDesktopUpdateCheckResult(
  current: AppUpdatesViewState,
  result: DesktopUpdateCheckSnapshot,
): AppUpdatesViewState {
  // Preserve already-downloaded update when a background check reports an error or no newer build.
  if (current.downloadedVersion && (result.status === "error" || result.status === "up_to_date")) {
    return Object.freeze({
      ...current,
      checkedAt: typeof result.checkedAt === "string" ? result.checkedAt : current.checkedAt,
    });
  }
  const latestVersion = result.latestVersion && SEMVER_RE.test(result.latestVersion) ? result.latestVersion : null;
  const preserveDownloaded =
    result.status === "update_available" && latestVersion !== null && current.downloadedVersion === latestVersion;
  return Object.freeze({
    ...current,
    runtime: "desktop",
    appVersion: resolveBuildAppVersion(result.currentVersion || current.appVersion),
    arch: typeof result.arch === "string" && result.arch.trim().length > 0 ? result.arch.trim() : current.arch,
    status: preserveDownloaded ? "downloaded" : result.status,
    latestVersion,
    downloadedVersion: preserveDownloaded ? current.downloadedVersion : null,
    downloadPercent: preserveDownloaded ? 100 : null,
    downloadUrl: sanitizeUpdateExternalUrl(result.downloadUrl, DESKTOP_DOWNLOAD_PAGE_URL),
    releaseUrl: sanitizeUpdateExternalUrl(result.releaseUrl, DESKTOP_RELEASES_WEB_URL),
    assetName: typeof result.assetName === "string" && result.assetName.length > 0 ? result.assetName : null,
    checkedAt: typeof result.checkedAt === "string" ? result.checkedAt : null,
    errorContext: result.status === "error" ? "check" : null,
    canRetry: result.status === "error" || preserveDownloaded,
    errorMessage: result.status === "error" ? (result.errorMessage || "Could not check for updates.") : null,
  });
}

export function resolveDesktopUpdateAction(state: AppUpdatesViewState): DesktopUpdatePrimaryAction {
  if (state.runtime !== "desktop") return "none";
  if (
    state.downloadedVersion &&
    (state.status === "downloaded" ||
      (state.status === "error" && (state.errorContext === null || state.errorContext === "install")))
  ) {
    return "install";
  }
  if (state.status === "update_available" || (state.status === "error" && state.errorContext === "download" && state.latestVersion)) {
    if (state.canAutoInstall && state.nativeUpdaterSupported) {
      return "download";
    }
    if (state.downloadUrl && isAllowedUpdateExternalUrl(state.downloadUrl)) {
      return "external";
    }
  }
  return "none";
}

export function canCheckAppUpdates(state: AppUpdatesViewState): boolean {
  return state.status !== "checking" && state.status !== "downloading";
}

export function resolveDesktopUpdateNotice(state: AppUpdatesViewState): DesktopUpdateNoticeModel | null {
  if (state.runtime !== "desktop") return null;

  if (state.status === "downloading") {
    const ver = state.latestVersion ? ` v${state.latestVersion}` : "";
    const pct = state.downloadPercent !== null ? ` (${state.downloadPercent}%)` : "";
    return {
      dismissKey: `desktop:downloading:${state.latestVersion ?? "latest"}`,
      text: `Downloading CommonSwarm${ver}${pct}`,
      primaryAction: "none",
      primaryLabel: null,
      busy: true,
      dismissible: false,
      downloadUrl: null,
    };
  }

  const action = resolveDesktopUpdateAction(state);
  if (action === "install") {
    const version = state.downloadedVersion ?? state.latestVersion;
    const isInstallError = state.errorContext === "install";
    const text = isInstallError
      ? state.errorMessage || "Could not restart to install update."
      : version
        ? `CommonSwarm v${version} is ready`
        : "CommonSwarm update is ready";
    return {
      dismissKey: `desktop:downloaded:${version ?? "latest"}`,
      text,
      primaryAction: "install",
      primaryLabel: isInstallError ? "Retry restart" : "Restart to update",
      busy: false,
      dismissible: true,
      downloadUrl: null,
    };
  }

  if (action === "download") {
    const version = state.latestVersion;
    const isDownloadError = state.errorContext === "download";
    const notApplied = Boolean(version && state.notAppliedVersion === version);
    const text = isDownloadError
      ? state.errorMessage || "Update download failed."
      : notApplied
        ? `CommonSwarm v${version} did not apply`
        : version
          ? `CommonSwarm v${version} is available`
          : "CommonSwarm update is available";
    return {
      dismissKey: `desktop:available:${version ?? "latest"}`,
      text,
      primaryAction: "download",
      primaryLabel: isDownloadError || notApplied ? "Retry" : "Update",
      busy: false,
      dismissible: true,
      downloadUrl: null,
    };
  }

  if (action === "external") {
    const version = state.latestVersion;
    const safeUrl = state.downloadUrl && isAllowedUpdateExternalUrl(state.downloadUrl) ? state.downloadUrl : null;
    if (!safeUrl) return null;
    const text = state.errorMessage
      ? state.errorMessage
      : version
        ? `CommonSwarm v${version} is available`
        : "CommonSwarm update is available";
    return {
      dismissKey: `desktop:external:${version ?? "latest"}`,
      text,
      primaryAction: "external",
      primaryLabel: "Download",
      busy: false,
      dismissible: true,
      downloadUrl: safeUrl,
    };
  }

  return null;
}

export async function checkWebBuildUpdate(options: {
  readonly base: string;
  readonly runningAssets: string;
  readonly fetchPage: () => Promise<string | null>;
  readonly now?: () => Date;
}): Promise<{
  readonly status: "up_to_date" | "update_available" | "error";
  readonly checkedAt: string;
  readonly errorMessage: string | null;
}> {
  const checkedAt = (options.now ? options.now() : new Date()).toISOString();
  if (!options.runningAssets) {
    return { status: "up_to_date", checkedAt, errorMessage: null };
  }
  let html: string | null = null;
  try {
    html = await options.fetchPage();
  } catch {
    html = null;
  }
  if (html === null || !isAppPage(html, options.base)) {
    return { status: "error", checkedAt, errorMessage: "Could not check for updates." };
  }
  const served = buildAssets(html, options.base);
  return {
    status: served !== options.runningAssets ? "update_available" : "up_to_date",
    checkedAt,
    errorMessage: null,
  };
}

export function readRunningWebAssets(base: string): string {
  if (typeof document === "undefined") return "";
  return buildFromUrls(
    Array.from(
      document.querySelectorAll("script[src], link[href]"),
      (el) => el.getAttribute("src") ?? el.getAttribute("href") ?? "",
    ),
    base,
  );
}
