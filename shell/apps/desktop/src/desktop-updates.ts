/**
 * Fail-closed Desktop version metadata, GitHub Releases update checker, and
 * Squirrel.Mac (`electron.autoUpdater`) in-app macOS updater for CommonSwarm Desktop.
 *
 * Security invariants:
 * - Queries strictly the pinned HTTPS GitHub Releases API URL for `yulanventures/commonswarm-app`
 *   with zero credentials, zero cookies, `redirect: "error"`, a strict request timeout, and a
 *   bounded response body cap (1 MiB).
 * - Filters exclusively to published, non-draft, non-prerelease `desktop-v<major>.<minor>.<patch>`
 *   tags (so CLI `v*` releases never mask or confuse Desktop update checks).
 * - Every returned release/download URL passes `isAllowedDesktopUpdateUrl`, allowing ONLY exact
 *   `https://github.com/yulanventures/commonswarm-app/releases/...` or `https://commonswarm.com/download`
 *   URLs (no credentials, no query/fragment, no traversal, no non-default ports), failing closed to
 *   `https://commonswarm.com/download`.
 * - In-app macOS `.zip` updates validate every redirect hop strictly against GitHub release CDN
 *   hostnames over HTTPS, enforce a 512 MiB cap, verify SHA-256 (`timingSafeEqual`) against
 *   GitHub Release metadata and/or `SHA256SUMS.txt` (failing closed if missing or mismatched),
 *   and serve the verified archive to Electron's built-in Squirrel.Mac (`autoUpdater`) over a
 *   short-lived `127.0.0.1` loopback server gated by a 256-bit CSPRNG token so macOS verifies the
 *   Apple Developer ID code signature before replacing the `.app` bundle.
 * - Bundled engine metadata is read fail-soft from the regular non-symlink `engine-artifact-manifest.json`
 *   file without ever leaking local filesystem paths or secrets to the renderer.
 */
import { execFile } from "node:child_process";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { open as openFile, type FileHandle } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { isAbsolute, join } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import {
  createInitialDesktopUpdateState,
  reduceDesktopUpdateStateOnCheckFailure,
  reduceDesktopUpdateStateOnCheckStart,
  reduceDesktopUpdateStateOnDownloadComplete,
  reduceDesktopUpdateStateOnDownloadFailure,
  reduceDesktopUpdateStateOnDownloadProgress,
  reduceDesktopUpdateStateOnDownloadStart,
  reduceDesktopUpdateStateOnInstallFailure,
  reduceDesktopUpdateStateOnNoUpdate,
  reduceDesktopUpdateStateOnUpdateAvailable,
  resolveNotAppliedInstallVersion,
  type DesktopUpdateInstallRecord,
} from "../upstream/src/updates/updateMachine.ts";
import type {
  DesktopRuntimeArch,
  DesktopUpdateState as StockUpdateState,
} from "../../../packages/upstream-orchestration/src/generated/contracts/ipc.ts";

// Keep installer metadata in main. The stock bridge exposes only the stock state.
export interface DesktopUpdateState extends StockUpdateState {
  readonly installPhase?: "finishing_turn" | null;
  readonly nativeUpdaterSupported: boolean;
  readonly canAutoInstall: boolean;
  readonly releaseTag: string | null;
  readonly releaseUrl: string;
  readonly downloadUrl: string;
  readonly assetName: string | null;
  readonly zipAssetName: string | null;
}

export interface DesktopUpdateActionResult {
  readonly accepted: boolean;
  readonly completed: boolean;
  readonly state: DesktopUpdateState;
}

function runtimeArch(value: string): DesktopRuntimeArch {
  return value === "arm64" || value === "x64" ? value : "other";
}

export const DESKTOP_GITHUB_RELEASES_API_URL =
  "https://api.github.com/repos/yulanventures/commonswarm-app/releases?per_page=20";
export const CLI_GITHUB_LATEST_RELEASE_API_URL =
  "https://api.github.com/repos/yulanventures/commonswarm-app/releases/latest";
export const CLI_RELEASE_SOURCE_REPO = "yulanventures/commonswarm-app" as const;
export const DESKTOP_GITHUB_RELEASES_WEB_URL =
  "https://github.com/yulanventures/commonswarm-app/releases";
export const DESKTOP_DOWNLOAD_PAGE_URL = "https://commonswarm.com/download";
export const DESKTOP_UPDATE_FETCH_TIMEOUT_MS = 10_000;
export const DESKTOP_UPDATE_DOWNLOAD_TIMEOUT_MS = 5 * 60_000;
export const DESKTOP_UPDATE_SQUIRREL_TIMEOUT_MS = 120_000;
export const DESKTOP_UPDATE_MAX_RESPONSE_BYTES = 1024 * 1024;
export const DESKTOP_UPDATE_MAX_SHA256SUMS_BYTES = 64 * 1024;
export const DESKTOP_UPDATE_MAX_ZIP_BYTES = 512 * 1024 * 1024;
export const DESKTOP_UPDATE_MAX_REDIRECTS = 3;
export const DESKTOP_UPDATE_STARTUP_DELAY_MS = 15_000;
export const DESKTOP_UPDATE_POLL_INTERVAL_MS = 60 * 60_000;
export const DESKTOP_UPDATE_INSTALL_RECORD_FILE = "desktop-update-install.json";
export const DESKTOP_SIGNING_REQUIRED_MESSAGE =
  "In-app Mac updates require an Apple Developer ID signed build. Download the installer instead.";

export type DesktopCodeSigningStatus = "signed" | "adhoc_or_unsigned" | "unknown";

const CODE_SIGNATURE_ERROR_RE =
  /\b(code signature|code requirement|secstaticcode|errseccs|not signed|signature validation|team identifier|developer id|adhoc|ad-hoc)\b/i;

export function isCodeSignatureUpdateError(message: string): boolean {
  return typeof message === "string" && CODE_SIGNATURE_ERROR_RE.test(message);
}

export function parseCodesignOutput(output: string): DesktopCodeSigningStatus {
  if (typeof output !== "string" || output.trim().length === 0) {
    return "unknown";
  }
  if (
    /\bSignature=adhoc\b/i.test(output) ||
    /\bTeamIdentifier=not set\b/i.test(output) ||
    /code object is not signed at all/i.test(output)
  ) {
    return "adhoc_or_unsigned";
  }
  if (
    /\bTeamIdentifier=[A-Z0-9]{10}\b/.test(output) &&
    /\bAuthority=Developer ID Application:/i.test(output)
  ) {
    return "signed";
  }
  return "unknown";
}

export function resolveMacAppBundlePath(execPath: string): string | null {
  if (typeof execPath !== "string" || !isAbsolute(execPath) || /[\x00-\x1f\x7f]/.test(execPath)) {
    return null;
  }
  const marker = ".app/Contents/MacOS/";
  const idx = execPath.indexOf(marker);
  if (idx <= 0) {
    return null;
  }
  const bundlePath = execPath.slice(0, idx + 4);
  if (!isAbsolute(bundlePath) || bundlePath.includes("..")) {
    return null;
  }
  return bundlePath;
}

export async function inspectMacAppCodeSigning(execPath = process.execPath): Promise<DesktopCodeSigningStatus> {
  if (process.platform !== "darwin") {
    return "unknown";
  }
  const bundlePath = resolveMacAppBundlePath(execPath);
  if (!bundlePath) {
    return "unknown";
  }
  try {
    const st = lstatSync(bundlePath);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      return "unknown";
    }
  } catch {
    return "unknown";
  }
  return await new Promise<DesktopCodeSigningStatus>((resolveStatus) => {
    execFile(
      "/usr/bin/codesign",
      ["-dv", bundlePath],
      { timeout: 3_000, maxBuffer: 64 * 1024 },
      (_err, stdout, stderr) => {
        resolveStatus(parseCodesignOutput(`${stdout ?? ""}\n${stderr ?? ""}`));
      },
    );
  });
}

const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const CLI_RELEASE_TAG_RE = /^v?((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))$/;
const DESKTOP_RELEASE_TAG_RE = /^desktop-v((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))$/;
const ALLOWED_GITHUB_RELEASE_TAG_PATH_RE =
  /^\/yulanventures\/commonswarm-app\/releases\/tag\/desktop-v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const ALLOWED_GITHUB_RELEASE_DOWNLOAD_PATH_RE =
  /^\/yulanventures\/commonswarm-app\/releases\/download\/desktop-v((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))\/CommonSwarm-\1(?:-arm64)?\.dmg$/;
const ALLOWED_GITHUB_RELEASE_ZIP_PATH_RE =
  /^\/yulanventures\/commonswarm-app\/releases\/download\/desktop-v((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))\/CommonSwarm-\1(?:-arm64)?-mac\.zip$/;
const ALLOWED_GITHUB_RELEASE_SHA256SUMS_PATH_RE =
  /^\/yulanventures\/commonswarm-app\/releases\/download\/desktop-v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\/SHA256SUMS\.txt$/;
const ALLOWED_GITHUB_DOWNLOAD_PREFIX = "/yulanventures/commonswarm-app/releases/download/";
const ALLOWED_REDIRECT_CDN_HOSTS = new Set([
  "objects.githubusercontent.com",
  "release-assets.githubusercontent.com",
]);
const HEX_40_RE = /^[0-9a-f]{40}$/i;
const HEX_64_RE = /^[0-9a-f]{64}$/i;
const SHA256_DIGEST_RE = /^sha256:([0-9a-f]{64})$/i;
const SHA256SUMS_LINE_RE = /^([0-9a-f]{64})\s+\*?([A-Za-z0-9._-]+)$/i;
// The pinned engine manifest includes one digest per bundled file.
const MAX_MANIFEST_READ_BYTES = 1024 * 1024;
const MAX_INSTALL_RECORD_BYTES = 4096;
const MAX_UPDATE_URL_LENGTH = 512;
const MAX_REDIRECT_URL_LENGTH = 2048;

export interface ParsedSemver {
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
}

export interface DesktopAppInfo {
  readonly appVersion: string;
  readonly engineBundled: boolean;
  readonly engineCommit: string | null;
  readonly engineSha256: string | null;
  readonly platform: string;
  readonly arch: string;
  readonly releasesUrl: string;
  readonly downloadPageUrl: string;
}

export interface DesktopCliReleaseInfo {
  readonly version: string;
  readonly tagName: string;
  readonly sourceRepo: typeof CLI_RELEASE_SOURCE_REPO;
  readonly checkedAt: string;
}

export interface DesktopUpdateCheckResult {
  readonly status: "up_to_date" | "update_available" | "error";
  readonly currentVersion: string;
  readonly latestVersion: string | null;
  readonly releaseTag: string | null;
  readonly downloadUrl: string;
  readonly releaseUrl: string;
  readonly assetName: string | null;
  readonly zipAssetName: string | null;
  readonly zipDownloadUrl: string | null;
  readonly zipSha256: string | null;
  readonly zipSizeBytes: number | null;
  readonly sha256SumsUrl: string | null;
  readonly arch: string;
  readonly checkedAt: string;
  readonly errorMessage: string | null;
}

export interface BundledEngineSummary {
  readonly pinnedCommit: string;
  readonly artifactSha256: string | null;
}

export interface ElectronAutoUpdaterPort {
  setFeedURL(options: { readonly url: string }): void;
  checkForUpdates(): void;
  quitAndInstall(): void;
  on(event: "update-downloaded", listener: (...args: unknown[]) => void): void;
  on(event: "update-not-available", listener: (...args: unknown[]) => void): void;
  on(event: "error", listener: (error: Error) => void): void;
  removeListener(event: "update-downloaded", listener: (...args: unknown[]) => void): void;
  removeListener(event: "update-not-available", listener: (...args: unknown[]) => void): void;
  removeListener(event: "error", listener: (error: Error) => void): void;
}

export function normalizeDesktopVersion(raw: unknown): string {
  if (typeof raw !== "string") return "0.0.0";
  const trimmed = raw.trim().replace(/^(?:desktop-)?v?/i, "");
  return parseSemver(trimmed) ? trimmed : "0.0.0";
}

export function parseSemver(raw: unknown): ParsedSemver | null {
  if (typeof raw !== "string") return null;
  const match = SEMVER_RE.exec(raw.trim());
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }
  return { major, minor, patch };
}

export function parseDesktopReleaseTag(rawTag: unknown): string | null {
  if (typeof rawTag !== "string") return null;
  const match = DESKTOP_RELEASE_TAG_RE.exec(rawTag.trim());
  if (!match) return null;
  return parseSemver(match[1]) ? match[1]! : null;
}

export function parseCliReleaseTag(rawTag: unknown): string | null {
  if (typeof rawTag !== "string") return null;
  const match = CLI_RELEASE_TAG_RE.exec(rawTag.trim());
  if (!match) return null;
  return parseSemver(match[1]) ? match[1]! : null;
}

/**
 * Returns -1 if `a < b`, 0 if `a === b`, 1 if `a > b`. Returns null if either is not a valid semver.
 */
export function compareSemver(a: string, b: string): -1 | 0 | 1 | null {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;
  return 0;
}

/**
 * Resolve the target macOS architecture for update selection.
 * If an Intel build is running under Apple Silicon Rosetta translation, target native `arm64`.
 */
export function resolveEffectiveTargetArch(
  appArch: string,
  runningUnderArm64Translation = false,
): string {
  if (runningUnderArm64Translation) {
    return "arm64";
  }
  return typeof appArch === "string" && appArch.trim().length > 0 ? appArch.trim() : process.arch;
}

/**
 * Strict fail-closed allowlist for external URLs opened by the Desktop update check flow.
 * Allows ONLY:
 * - `https://commonswarm.com/download`
 * - `https://github.com/yulanventures/commonswarm-app/releases`
 * - `https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v<X.Y.Z>`
 * - `https://github.com/yulanventures/commonswarm-app/releases/download/desktop-v<X.Y.Z>/CommonSwarm-<X.Y.Z>(-arm64)?.dmg`
 */
export function isAllowedDesktopUpdateUrl(rawUrl: unknown): boolean {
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

/**
 * Strict fail-closed allowlist for macOS in-app auto-update `.zip` release asset URLs.
 */
export function isAllowedDesktopZipUrl(rawUrl: unknown): boolean {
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
  return parsed.hostname === "github.com" && ALLOWED_GITHUB_RELEASE_ZIP_PATH_RE.test(parsed.pathname);
}

/**
 * Strict fail-closed allowlist for release `SHA256SUMS.txt` asset URLs.
 */
export function isAllowedDesktopSha256SumsUrl(rawUrl: unknown): boolean {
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
  return parsed.hostname === "github.com" && ALLOWED_GITHUB_RELEASE_SHA256SUMS_PATH_RE.test(parsed.pathname);
}

/**
 * Strict hop-by-hop redirect allowlist for downloading verified release `.zip` or `SHA256SUMS.txt`.
 * Allows ONLY HTTPS on `github.com` (confined to `/yulanventures/commonswarm-app/releases/download/...`)
 * or GitHub's official release asset CDN hosts (`objects.githubusercontent.com`,
 * `release-assets.githubusercontent.com`).
 */
export function isAllowedDesktopDownloadRedirectUrl(rawUrl: unknown): boolean {
  if (typeof rawUrl !== "string") return false;
  const trimmed = rawUrl.trim();
  if (trimmed !== rawUrl || trimmed.length === 0 || trimmed.length > MAX_REDIRECT_URL_LENGTH) return false;
  if (/[\x00-\x1f\x7f\\]/.test(trimmed)) return false;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") return false;
  if (parsed.username || parsed.password || parsed.port !== "") return false;
  if (parsed.hash !== "") return false;
  if (parsed.hostname === "github.com") {
    if (parsed.pathname.includes("..") || /%2e|%5c/i.test(parsed.pathname)) return false;
    return parsed.pathname.startsWith(ALLOWED_GITHUB_DOWNLOAD_PREFIX);
  }
  return ALLOWED_REDIRECT_CDN_HOSTS.has(parsed.hostname);
}

export function sanitizeDesktopUpdateUrl(
  rawUrl: unknown,
  fallback: string = DESKTOP_DOWNLOAD_PAGE_URL,
): string {
  if (typeof rawUrl === "string" && isAllowedDesktopUpdateUrl(rawUrl)) {
    return rawUrl.trim();
  }
  return isAllowedDesktopUpdateUrl(fallback) ? fallback : DESKTOP_DOWNLOAD_PAGE_URL;
}

export function expectedMacDmgAssetName(version: string, arch: string): string | null {
  if (!parseSemver(version)) return null;
  if (arch === "arm64") return `CommonSwarm-${version}-arm64.dmg`;
  if (arch === "x64") return `CommonSwarm-${version}.dmg`;
  return null;
}

export function expectedMacZipAssetName(version: string, arch: string): string | null {
  if (!parseSemver(version)) return null;
  if (arch === "arm64") return `CommonSwarm-${version}-arm64-mac.zip`;
  if (arch === "x64") return `CommonSwarm-${version}-mac.zip`;
  return null;
}

export function parseAssetSha256Digest(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const match = SHA256_DIGEST_RE.exec(raw.trim());
  return match?.[1] ? match[1].toLowerCase() : null;
}

export function parseSha256SumsText(text: string): ReadonlyMap<string, string> {
  const out = new Map<string, string>();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const match = SHA256SUMS_LINE_RE.exec(line);
    if (!match?.[1] || !match[2]) continue;
    const filename = match[2];
    if (filename.includes("..") || filename.includes("/") || filename.includes("\\")) continue;
    out.set(filename, match[1].toLowerCase());
  }
  return out;
}

interface GitHubReleaseAssetLike {
  readonly name?: unknown;
  readonly browser_download_url?: unknown;
  readonly digest?: unknown;
  readonly size?: unknown;
}

interface GitHubReleaseLike {
  readonly tag_name?: unknown;
  readonly draft?: unknown;
  readonly prerelease?: unknown;
  readonly html_url?: unknown;
  readonly assets?: unknown;
}

function selectLatestDesktopRelease(releases: readonly unknown[]): {
  readonly version: string;
  readonly tag: string;
  readonly release: GitHubReleaseLike;
} | null {
  let best: { readonly version: string; readonly tag: string; readonly release: GitHubReleaseLike } | null = null;
  for (const item of releases) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const rel = item as GitHubReleaseLike;
    if (rel.draft === true || rel.prerelease === true) continue;
    const version = parseDesktopReleaseTag(rel.tag_name);
    if (!version) continue;
    if (!best || compareSemver(version, best.version) === 1) {
      best = { version, tag: `desktop-v${version}`, release: rel };
    }
  }
  return best;
}

async function readBoundedResponseText(response: Response, maxBytes: number): Promise<string> {
  const contentLengthHeader = response.headers?.get?.("content-length");
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new Error("Update response exceeded size limit.");
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error("Update response exceeded size limit.");
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    return Buffer.concat(chunks, total).toString("utf8");
  }

  const buf = Buffer.from(await response.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw new Error("Update response exceeded size limit.");
  }
  return buf.toString("utf8");
}

async function fetchWithPinnedRedirects(options: {
  readonly url: string;
  readonly fetchFn: typeof fetch;
  readonly timeoutMs: number;
  readonly userAgent: string;
  readonly accept?: string;
  readonly isAllowedInitialUrl: (url: string) => boolean;
  readonly isAllowedRedirectUrl?: (url: string) => boolean;
}): Promise<Response> {
  if (!options.isAllowedInitialUrl(options.url)) {
    throw new Error("Update download URL refused by allowlist.");
  }
  const allowRedirect = options.isAllowedRedirectUrl ?? isAllowedDesktopDownloadRedirectUrl;
  let currentUrl = options.url;
  for (let hop = 0; hop <= DESKTOP_UPDATE_MAX_REDIRECTS; hop++) {
    const response = await options.fetchFn(currentUrl, {
      method: "GET",
      redirect: "manual",
      credentials: "omit",
      headers: {
        ...(options.accept ? { Accept: options.accept } : {}),
        "User-Agent": options.userAgent,
      },
      signal: AbortSignal.timeout(options.timeoutMs),
    });
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers?.get?.("location");
      if (!location) {
        throw new Error("Update server returned a redirect without a target URL.");
      }
      let nextUrl: string;
      try {
        nextUrl = new URL(location, currentUrl).toString();
      } catch {
        throw new Error("Update redirect target URL was invalid.");
      }
      if (!allowRedirect(nextUrl)) {
        throw new Error("Update redirect target refused by allowlist.");
      }
      currentUrl = nextUrl;
      continue;
    }
    return response;
  }
  throw new Error("Update download exceeded redirect limit.");
}

function selectLatestCliRelease(
  releases: unknown,
): { readonly version: string; readonly tagName: string } | null {
  if (!Array.isArray(releases)) return null;
  let best: { readonly version: string; readonly tagName: string } | null = null;
  for (const item of releases) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const rel = item as GitHubReleaseLike;
    if (rel.draft === true || rel.prerelease === true) continue;
    const version = parseCliReleaseTag(rel.tag_name);
    if (!version) continue;
    if (!best || compareSemver(version, best.version) === 1) {
      best = { version, tagName: `v${version}` };
    }
  }
  return best;
}

export interface CheckLatestCliReleaseOptions {
  readonly userAgentVersion?: string;
  readonly fetchFn?: typeof fetch;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly now?: () => Date;
}

/**
 * Fetch the latest published non-draft, non-prerelease `cswarm` CLI release strictly from
 * `yulanventures/commonswarm-app` (`releases/latest`, falling back to `releases?per_page=20`
 * if `releases/latest` points to a `desktop-v*` release).
 */
export async function checkLatestCommonSwarmCliRelease(
  options: CheckLatestCliReleaseOptions = {},
): Promise<DesktopCliReleaseInfo | null> {
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? DESKTOP_UPDATE_FETCH_TIMEOUT_MS;
  const maxBytes = options.maxResponseBytes ?? DESKTOP_UPDATE_MAX_RESPONSE_BYTES;
  const checkedAt = (options.now ? options.now() : new Date()).toISOString();
  const userAgent = `CommonSwarm-Desktop/${normalizeDesktopVersion(options.userAgentVersion ?? "0.0.0")}`;

  const fetchJson = async (url: string): Promise<unknown> => {
    const response = await fetchFn(url, {
      method: "GET",
      redirect: "error",
      credentials: "omit",
      headers: {
        Accept: "application/vnd.github+json",
        "User-Agent": userAgent,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (response.status === 404) {
      return null;
    }
    if (!response.ok) {
      throw new Error(`Could not check CommonSwarm CLI releases (HTTP ${response.status}).`);
    }
    const text = await readBoundedResponseText(response, maxBytes);
    return JSON.parse(text) as unknown;
  };

  const latestRaw = await fetchJson(CLI_GITHUB_LATEST_RELEASE_API_URL);
  if (latestRaw && typeof latestRaw === "object" && !Array.isArray(latestRaw)) {
    const rel = latestRaw as GitHubReleaseLike;
    if (rel.draft !== true && rel.prerelease !== true) {
      const version = parseCliReleaseTag(rel.tag_name);
      if (version) {
        return Object.freeze({
          version,
          tagName: `v${version}`,
          sourceRepo: CLI_RELEASE_SOURCE_REPO,
          checkedAt,
        });
      }
    }
  }

  const listRaw = await fetchJson(DESKTOP_GITHUB_RELEASES_API_URL);
  const selected = selectLatestCliRelease(listRaw);
  if (!selected) {
    return null;
  }
  return Object.freeze({
    version: selected.version,
    tagName: selected.tagName,
    sourceRepo: CLI_RELEASE_SOURCE_REPO,
    checkedAt,
  });
}

export interface CheckDesktopUpdatesOptions {
  readonly currentVersion: string;
  readonly arch?: string;
  readonly runningUnderArm64Translation?: boolean;
  readonly fetchFn?: typeof fetch;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly now?: () => Date;
}

export async function checkDesktopUpdates(
  options: CheckDesktopUpdatesOptions,
): Promise<DesktopUpdateCheckResult> {
  const currentVersion = normalizeDesktopVersion(options.currentVersion);
  const baseArch =
    typeof options.arch === "string" && options.arch.trim().length > 0 ? options.arch.trim() : process.arch;
  const arch = resolveEffectiveTargetArch(baseArch, options.runningUnderArm64Translation === true);
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? DESKTOP_UPDATE_FETCH_TIMEOUT_MS;
  const maxBytes = options.maxResponseBytes ?? DESKTOP_UPDATE_MAX_RESPONSE_BYTES;
  const checkedAt = (options.now ? options.now() : new Date()).toISOString();

  const makeError = (errorMessage: string): DesktopUpdateCheckResult =>
    Object.freeze({
      status: "error",
      currentVersion,
      latestVersion: null,
      releaseTag: null,
      downloadUrl: DESKTOP_DOWNLOAD_PAGE_URL,
      releaseUrl: DESKTOP_GITHUB_RELEASES_WEB_URL,
      assetName: null,
      zipAssetName: null,
      zipDownloadUrl: null,
      zipSha256: null,
      zipSizeBytes: null,
      sha256SumsUrl: null,
      arch,
      checkedAt,
      errorMessage,
    });

  let response: Response;
  try {
    response = await fetchFn(DESKTOP_GITHUB_RELEASES_API_URL, {
      method: "GET",
      redirect: "error",
      credentials: "omit",
      headers: {
        Accept: "application/vnd.github+json",
        "User-Agent": `CommonSwarm-Desktop/${currentVersion}`,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    return makeError("Could not reach update server.");
  }

  if (!response.ok) {
    if (response.status === 403 || response.status === 429) {
      return makeError("Update check rate limited. Try again shortly.");
    }
    return makeError("Could not check for updates.");
  }

  let parsed: unknown;
  try {
    const rawText = await readBoundedResponseText(response, maxBytes);
    parsed = JSON.parse(rawText);
  } catch {
    return makeError("Could not read update metadata.");
  }

  if (!Array.isArray(parsed)) {
    return makeError("Could not read update metadata.");
  }

  const latest = selectLatestDesktopRelease(parsed);
  if (!latest) {
    return makeError("No desktop release metadata found.");
  }

  const canonicalReleaseUrl = `https://github.com/yulanventures/commonswarm-app/releases/tag/${latest.tag}`;
  const releaseUrl = sanitizeDesktopUpdateUrl(
    latest.release.html_url === canonicalReleaseUrl ? latest.release.html_url : canonicalReleaseUrl,
    DESKTOP_GITHUB_RELEASES_WEB_URL,
  );

  const assets = Array.isArray(latest.release.assets)
    ? (latest.release.assets as readonly GitHubReleaseAssetLike[])
    : [];

  const expectedAsset = expectedMacDmgAssetName(latest.version, arch);
  let matchedAssetName: string | null = null;
  let downloadUrl = DESKTOP_DOWNLOAD_PAGE_URL;
  if (expectedAsset && assets.length > 0) {
    const expectedDownloadUrl = `https://github.com/yulanventures/commonswarm-app/releases/download/${latest.tag}/${expectedAsset}`;
    const asset = assets.find(
      (entry) =>
        entry &&
        typeof entry === "object" &&
        entry.name === expectedAsset &&
        entry.browser_download_url === expectedDownloadUrl &&
        isAllowedDesktopUpdateUrl(entry.browser_download_url),
    );
    if (asset && typeof asset.browser_download_url === "string") {
      matchedAssetName = expectedAsset;
      downloadUrl = asset.browser_download_url;
    } else {
      downloadUrl = sanitizeDesktopUpdateUrl(releaseUrl, DESKTOP_DOWNLOAD_PAGE_URL);
    }
  } else {
    downloadUrl = sanitizeDesktopUpdateUrl(releaseUrl, DESKTOP_DOWNLOAD_PAGE_URL);
  }

  const expectedZipAsset = expectedMacZipAssetName(latest.version, arch);
  let zipAssetName: string | null = null;
  let zipDownloadUrl: string | null = null;
  let zipSha256: string | null = null;
  let zipSizeBytes: number | null = null;
  if (expectedZipAsset && assets.length > 0) {
    const expectedZipUrl = `https://github.com/yulanventures/commonswarm-app/releases/download/${latest.tag}/${expectedZipAsset}`;
    const zipAsset = assets.find(
      (entry) =>
        entry &&
        typeof entry === "object" &&
        entry.name === expectedZipAsset &&
        entry.browser_download_url === expectedZipUrl &&
        isAllowedDesktopZipUrl(entry.browser_download_url),
    );
    if (zipAsset && typeof zipAsset.browser_download_url === "string") {
      zipAssetName = expectedZipAsset;
      zipDownloadUrl = zipAsset.browser_download_url;
      zipSha256 = parseAssetSha256Digest(zipAsset.digest);
      zipSizeBytes =
        typeof zipAsset.size === "number" &&
        Number.isSafeInteger(zipAsset.size) &&
        zipAsset.size > 0 &&
        zipAsset.size <= DESKTOP_UPDATE_MAX_ZIP_BYTES
          ? zipAsset.size
          : null;
    }
  }

  let sha256SumsUrl: string | null = null;
  if (assets.length > 0) {
    const expectedSumsUrl = `https://github.com/yulanventures/commonswarm-app/releases/download/${latest.tag}/SHA256SUMS.txt`;
    const sumsAsset = assets.find(
      (entry) =>
        entry &&
        typeof entry === "object" &&
        entry.name === "SHA256SUMS.txt" &&
        entry.browser_download_url === expectedSumsUrl &&
        isAllowedDesktopSha256SumsUrl(entry.browser_download_url),
    );
    if (sumsAsset && typeof sumsAsset.browser_download_url === "string") {
      sha256SumsUrl = sumsAsset.browser_download_url;
    }
  }

  const cmp = compareSemver(currentVersion, latest.version);
  // Allow upgrading an Intel build running under Rosetta to the native Apple Silicon build
  // even on the same version when a native arm64 archive is published.
  const needsArchUpgrade = options.runningUnderArm64Translation === true && cmp === 0 && zipAssetName !== null;
  const status = (cmp !== null && cmp < 0) || needsArchUpgrade ? "update_available" : "up_to_date";

  return Object.freeze({
    status,
    currentVersion,
    latestVersion: latest.version,
    releaseTag: latest.tag,
    downloadUrl: sanitizeDesktopUpdateUrl(downloadUrl, DESKTOP_DOWNLOAD_PAGE_URL),
    releaseUrl: sanitizeDesktopUpdateUrl(releaseUrl, DESKTOP_GITHUB_RELEASES_WEB_URL),
    assetName: matchedAssetName,
    zipAssetName,
    zipDownloadUrl,
    zipSha256,
    zipSizeBytes,
    sha256SumsUrl,
    arch,
    checkedAt,
    errorMessage: null,
  });
}

function readSafeJsonFile(filePath: string, maxBytes: number): unknown | null {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = openSync(filePath, flags);
  } catch {
    return null;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size <= 0 || st.size > maxBytes) {
      return null;
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = readSync(fd, buf, offset, st.size - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    return JSON.parse(buf.subarray(0, offset).toString("utf8")) as unknown;
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

function ensurePrivateDirectory(dirPath: string): void {
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  const st = lstatSync(dirPath);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error("Update staging directory must be a non-symlink directory.");
  }
}

function safeUnlink(filePath: string | null | undefined): void {
  if (!filePath) return;
  try {
    unlinkSync(filePath);
  } catch {
    // Ignore already-deleted paths.
  }
}

function sanitizeUpdaterErrorMessage(err: unknown, fallback: string): string {
  const raw = err instanceof Error ? err.message : typeof err === "string" ? err : "";
  const clean = raw
    .replace(/[\r\n\t]+/g, " ")
    .replace(/https?:\/\/[^\s]+/gi, "[url]")
    .replace(/\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, "[redacted]")
    .trim()
    .slice(0, 200);
  return clean.length > 0 ? clean : fallback;
}

function readAndClearInstallRecord(dataDir: string): DesktopUpdateInstallRecord | null {
  const markerPath = join(dataDir, DESKTOP_UPDATE_INSTALL_RECORD_FILE);
  const parsed = readSafeJsonFile(markerPath, MAX_INSTALL_RECORD_BYTES);
  safeUnlink(markerPath);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }
  const rec = parsed as Record<string, unknown>;
  if (
    typeof rec.fromVersion !== "string" ||
    typeof rec.targetVersion !== "string" ||
    !parseSemver(rec.fromVersion) ||
    !parseSemver(rec.targetVersion)
  ) {
    return null;
  }
  return {
    fromVersion: rec.fromVersion,
    targetVersion: rec.targetVersion,
  };
}

function writeInstallRecord(dataDir: string, record: DesktopUpdateInstallRecord): void {
  ensurePrivateDirectory(dataDir);
  const markerPath = join(dataDir, DESKTOP_UPDATE_INSTALL_RECORD_FILE);
  const tmpPath = join(dataDir, `.${DESKTOP_UPDATE_INSTALL_RECORD_FILE}.${randomBytes(6).toString("hex")}.tmp`);
  writeFileSync(tmpPath, `${JSON.stringify(record)}\n`, { mode: 0o600, flag: "wx" });
  try {
    const existing = lstatSync(markerPath);
    if (existing.isSymbolicLink()) {
      safeUnlink(tmpPath);
      throw new Error("Refusing to overwrite symlinked update install marker.");
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
      safeUnlink(tmpPath);
      throw err;
    }
  }
  renameSync(tmpPath, markerPath);
}

interface PendingZipCandidate {
  readonly version: string;
  readonly zipAssetName: string;
  readonly zipDownloadUrl: string;
  readonly zipSha256: string | null;
  readonly zipSizeBytes: number | null;
  readonly sha256SumsUrl: string | null;
}

interface VerifiedStagedZip {
  readonly handle: FileHandle;
  readonly sizeBytes: number;
}

const STREAM_READ_CHUNK_BYTES = 64 * 1024;

async function openUnlinkedPrivateFile(filePath: string): Promise<FileHandle> {
  const flags =
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    fsConstants.O_RDWR |
    (fsConstants.O_NOFOLLOW ?? 0);
  const handle = await openFile(filePath, flags, 0o600);
  try {
    unlinkSync(filePath);
    const st = await handle.stat();
    if (!st.isFile() || st.nlink !== 0) {
      throw new Error("Update staging file could not be isolated.");
    }
    return handle;
  } catch (err) {
    await handle.close().catch(() => {});
    safeUnlink(filePath);
    throw err;
  }
}

async function writeBufferAll(handle: FileHandle, data: Uint8Array, offset: number): Promise<void> {
  let written = 0;
  while (written < data.byteLength) {
    const result = await handle.write(data, written, data.byteLength - written, offset + written);
    if (result.bytesWritten <= 0) {
      throw new Error("Short write while staging update archive.");
    }
    written += result.bytesWritten;
  }
}

async function* streamVerifiedFileHandle(
  handle: FileHandle,
  totalBytes: number,
  signal: AbortSignal,
): AsyncGenerator<Buffer> {
  let offset = 0;
  while (offset < totalBytes) {
    if (signal.aborted) {
      throw new Error("Update transfer aborted.");
    }
    const toRead = Math.min(STREAM_READ_CHUNK_BYTES, totalBytes - offset);
    const chunk = Buffer.allocUnsafe(toRead);
    const { bytesRead } = await handle.read(chunk, 0, toRead, offset);
    if (bytesRead <= 0) {
      throw new Error("Unexpected EOF while serving verified update archive.");
    }
    offset += bytesRead;
    yield bytesRead === toRead ? chunk : chunk.subarray(0, bytesRead);
  }
}

export interface DesktopAutoUpdaterControllerOptions {
  readonly currentVersion: string;
  readonly platform: NodeJS.Platform;
  readonly arch: string;
  readonly isPackaged: boolean;
  readonly runningUnderArm64Translation?: boolean;
  readonly dataDir: string;
  readonly disableAutoUpdate?: boolean;
  readonly autoUpdater?: ElectronAutoUpdaterPort | null;
  readonly fetchFn?: typeof fetch;
  readonly checkUpdatesFn?: () => Promise<DesktopUpdateCheckResult>;
  readonly checkCodeSigningFn?: () => Promise<DesktopCodeSigningStatus>;
  readonly drain?: import("./host-drain.js").DesktopHostDrain;
  readonly prepareForInstall?: () => Promise<void>;
  readonly onStateChanged?: (state: DesktopUpdateState) => void;
  readonly now?: () => Date;
  readonly startupDelayMs?: number;
  readonly pollIntervalMs?: number;
  readonly downloadTimeoutMs?: number;
  readonly squirrelTimeoutMs?: number;
  readonly maxZipBytes?: number;
  /** Testing seam: override initial download URL validation (never set in production). */
  readonly allowTestDownloadUrl?: (url: string) => boolean;
  /** Testing seam: observe the allocated staging path before unlinking (never set in production). */
  readonly onStagedZipPathAllocatedForTest?: (stagedZipPath: string) => void;
}

/**
 * Main-process Desktop auto-updater controller.
 *
 * Combines GitHub Releases `desktop-v*` checks, fail-closed SHA-256 verification,
 * ephemeral loopback Squirrel.Mac handoff (`electron.autoUpdater`), clean host shutdown
 * before `quitAndInstall()`, and startup `desktop-update-install.json` failure detection.
 */
export class DesktopAutoUpdaterController {
  private readonly currentVersion: string;
  private readonly platform: NodeJS.Platform;
  private readonly appArch: string;
  private readonly hostArch: string;
  private readonly runningUnderArm64Translation: boolean;
  private readonly isPackaged: boolean;
  private readonly dataDir: string;
  private readonly disableAutoUpdate: boolean;
  private readonly autoUpdater: ElectronAutoUpdaterPort | null;
  private readonly fetchFn: typeof fetch;
  private readonly checkUpdatesFn?: () => Promise<DesktopUpdateCheckResult>;
  private readonly checkCodeSigningFn?: () => Promise<DesktopCodeSigningStatus>;
  private readonly drain?: DesktopAutoUpdaterControllerOptions["drain"];
  private readonly prepareForInstall?: () => Promise<void>;
  private readonly onStateChanged?: (state: DesktopUpdateState) => void;
  private readonly now: () => Date;
  private readonly startupDelayMs: number;
  private readonly pollIntervalMs: number;
  private readonly downloadTimeoutMs: number;
  private readonly squirrelTimeoutMs: number;
  private readonly maxZipBytes: number;
  private readonly allowTestDownloadUrl?: (url: string) => boolean;
  private readonly onStagedZipPathAllocatedForTest?: (stagedZipPath: string) => void;

  private readonly nativeUpdaterSupported: boolean;
  private state: DesktopUpdateState;
  private activeAction: "check" | "download" | "install" | null = null;
  private inFlightCheck: Promise<DesktopUpdateCheckResult> | null = null;
  private pendingZip: PendingZipCandidate | null = null;
  private startupTimer: ReturnType<typeof setTimeout> | null = null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private activeLoopbackClose: (() => Promise<void>) | null = null;
  private activeSquirrelInstallErrorListener: ((err: Error) => void) | null = null;
  private codeSigningStatusPromise: Promise<DesktopCodeSigningStatus> | null = null;
  private destroyed = false;

  constructor(options: DesktopAutoUpdaterControllerOptions) {
    this.currentVersion = normalizeDesktopVersion(options.currentVersion);
    this.platform = options.platform;
    this.appArch = typeof options.arch === "string" && options.arch.trim().length > 0 ? options.arch.trim() : process.arch;
    this.runningUnderArm64Translation = options.runningUnderArm64Translation === true;
    this.hostArch = resolveEffectiveTargetArch(this.appArch, this.runningUnderArm64Translation);
    this.isPackaged = options.isPackaged === true;
    this.dataDir = options.dataDir;
    this.disableAutoUpdate = options.disableAutoUpdate === true;
    this.autoUpdater = options.autoUpdater ?? null;
    this.fetchFn = options.fetchFn ?? fetch;
    this.checkUpdatesFn = options.checkUpdatesFn;
    this.checkCodeSigningFn = options.checkCodeSigningFn;
    this.drain = options.drain;
    this.prepareForInstall = options.prepareForInstall;
    this.onStateChanged = options.onStateChanged;
    this.now = options.now ?? (() => new Date());
    this.startupDelayMs = options.startupDelayMs ?? DESKTOP_UPDATE_STARTUP_DELAY_MS;
    this.pollIntervalMs = options.pollIntervalMs ?? DESKTOP_UPDATE_POLL_INTERVAL_MS;
    this.downloadTimeoutMs = options.downloadTimeoutMs ?? DESKTOP_UPDATE_DOWNLOAD_TIMEOUT_MS;
    this.squirrelTimeoutMs = options.squirrelTimeoutMs ?? DESKTOP_UPDATE_SQUIRREL_TIMEOUT_MS;
    this.maxZipBytes = options.maxZipBytes ?? DESKTOP_UPDATE_MAX_ZIP_BYTES;
    this.allowTestDownloadUrl = options.allowTestDownloadUrl;
    this.onStagedZipPathAllocatedForTest = options.onStagedZipPathAllocatedForTest;

    this.nativeUpdaterSupported =
      !this.disableAutoUpdate &&
      this.platform === "darwin" &&
      this.isPackaged &&
      this.autoUpdater !== null;

    const priorInstall = readAndClearInstallRecord(this.dataDir);
    const notAppliedVersion = priorInstall
      ? resolveNotAppliedInstallVersion(priorInstall, this.currentVersion)
      : null;

    const enabled = !this.disableAutoUpdate;
    this.state = Object.freeze({
      ...createInitialDesktopUpdateState(this.currentVersion, {
        hostArch: runtimeArch(this.hostArch),
        appArch: runtimeArch(this.appArch),
        runningUnderArm64Translation: this.runningUnderArm64Translation,
      }, "latest"),
      enabled,
      status: enabled ? "idle" : "disabled",
      message: enabled ? null : "Automatic updates are disabled.",
      nativeUpdaterSupported: this.nativeUpdaterSupported,
      canAutoInstall: false,
      releaseTag: null,
      releaseUrl: DESKTOP_GITHUB_RELEASES_WEB_URL,
      downloadUrl: DESKTOP_DOWNLOAD_PAGE_URL,
      assetName: null,
      zipAssetName: null,
      ...(notAppliedVersion === null ? {} : { notAppliedVersion }),
    });
  }

  getState(): DesktopUpdateState {
    return this.state;
  }

  private setState(next: StockUpdateState & Partial<DesktopUpdateState>): DesktopUpdateState {
    this.state = Object.freeze({ ...this.state, ...next });
    if (!this.destroyed) {
      this.onStateChanged?.(this.state);
    }
    return this.state;
  }

  /**
   * Start background startup + periodic update polling (packaged builds only).
   */
  startBackgroundPolling(): void {
    if (this.destroyed || this.disableAutoUpdate || !this.isPackaged) {
      return;
    }
    if (this.startupTimer || this.pollTimer) {
      return;
    }
    this.startupTimer = setTimeout(() => {
      this.startupTimer = null;
      if (this.destroyed) return;
      void this.checkForUpdates().catch(() => {});
    }, this.startupDelayMs);
    this.startupTimer.unref?.();

    this.pollTimer = setInterval(() => {
      if (this.destroyed) return;
      if (this.activeAction !== null) return;
      void this.checkForUpdates().catch(() => {});
    }, this.pollIntervalMs);
    this.pollTimer.unref?.();
  }

  private async getCodeSigningStatus(): Promise<DesktopCodeSigningStatus> {
    if (!this.nativeUpdaterSupported) {
      return "unknown";
    }
    if (!this.codeSigningStatusPromise) {
      const fn = this.checkCodeSigningFn ?? (() => inspectMacAppCodeSigning());
      this.codeSigningStatusPromise = Promise.resolve()
        .then(() => fn())
        .catch(() => "unknown" as const);
    }
    return await this.codeSigningStatusPromise;
  }

  async checkForUpdates(): Promise<DesktopUpdateCheckResult> {
    if (this.inFlightCheck) {
      return await this.inFlightCheck;
    }
    if (this.activeAction === "download" || this.activeAction === "install") {
      return Object.freeze({
        status: this.state.availableVersion ? "update_available" : "up_to_date",
        currentVersion: this.currentVersion,
        latestVersion: this.state.availableVersion,
        releaseTag: this.state.releaseTag,
        downloadUrl: this.state.downloadUrl,
        releaseUrl: this.state.releaseUrl,
        assetName: this.state.assetName,
        zipAssetName: this.state.zipAssetName,
        zipDownloadUrl: this.pendingZip?.zipDownloadUrl ?? null,
        zipSha256: this.pendingZip?.zipSha256 ?? null,
        zipSizeBytes: this.pendingZip?.zipSizeBytes ?? null,
        sha256SumsUrl: this.pendingZip?.sha256SumsUrl ?? null,
        arch: this.hostArch,
        checkedAt: this.state.checkedAt ?? this.now().toISOString(),
        errorMessage: null,
      });
    }

    this.activeAction = "check";
    const startedAt = this.now().toISOString();
    this.setState(reduceDesktopUpdateStateOnCheckStart(this.state, startedAt));

    let run!: Promise<DesktopUpdateCheckResult>;
    run = (async (): Promise<DesktopUpdateCheckResult> => {
      try {
        const res = this.checkUpdatesFn
          ? await this.checkUpdatesFn()
          : await checkDesktopUpdates({
              currentVersion: this.currentVersion,
              arch: this.appArch,
              runningUnderArm64Translation: this.runningUnderArm64Translation,
              fetchFn: this.fetchFn,
              now: this.now,
            });

        if (res.status === "error") {
          this.setState(
            reduceDesktopUpdateStateOnCheckFailure(
              this.state,
              res.errorMessage || "Could not check for updates.",
              res.checkedAt,
            ),
          );
          return res;
        }

        if (res.status === "update_available" && res.latestVersion) {
          const hasChecksumSource = Boolean(res.zipSha256 || res.sha256SumsUrl);
          const hasZipAsset = Boolean(res.zipAssetName && res.zipDownloadUrl && hasChecksumSource);
          const signingStatus =
            this.nativeUpdaterSupported && hasZipAsset ? await this.getCodeSigningStatus() : "unknown";
          const blockedOnSigning = signingStatus === "adhoc_or_unsigned";
          const canAutoInstall = this.nativeUpdaterSupported && hasZipAsset && !blockedOnSigning;
          this.pendingZip =
            canAutoInstall && res.zipAssetName && res.zipDownloadUrl
              ? {
                  version: res.latestVersion,
                  zipAssetName: res.zipAssetName,
                  zipDownloadUrl: res.zipDownloadUrl,
                  zipSha256: res.zipSha256 ?? null,
                  zipSizeBytes: res.zipSizeBytes ?? null,
                  sha256SumsUrl: res.sha256SumsUrl ?? null,
                }
              : null;

          this.setState({
            ...reduceDesktopUpdateStateOnUpdateAvailable(this.state, res.latestVersion, res.checkedAt),
            releaseTag: res.releaseTag,
            releaseUrl: res.releaseUrl,
            downloadUrl: res.downloadUrl,
            assetName: res.assetName,
            zipAssetName: res.zipAssetName,
            canAutoInstall,
            message: blockedOnSigning ? DESKTOP_SIGNING_REQUIRED_MESSAGE : null,
          });
          return res;
        }

        this.pendingZip = null;
        const next = reduceDesktopUpdateStateOnNoUpdate(this.state, res.checkedAt);
        this.setState(next.status === "downloaded" ? next : {
          ...next,
          canAutoInstall: false,
          releaseTag: res.releaseTag ?? this.state.releaseTag,
          releaseUrl: res.releaseUrl,
          downloadUrl: res.downloadUrl,
          assetName: res.assetName,
          zipAssetName: null,
        });
        return res;
      } catch (err) {
        const checkedAt = this.now().toISOString();
        const message = sanitizeUpdaterErrorMessage(err, "Could not check for updates.");
        this.setState(reduceDesktopUpdateStateOnCheckFailure(this.state, message, checkedAt));
        return Object.freeze({
          status: "error",
          currentVersion: this.currentVersion,
          latestVersion: null,
          releaseTag: null,
          downloadUrl: DESKTOP_DOWNLOAD_PAGE_URL,
          releaseUrl: DESKTOP_GITHUB_RELEASES_WEB_URL,
          assetName: null,
          zipAssetName: null,
          zipDownloadUrl: null,
          zipSha256: null,
          zipSizeBytes: null,
          sha256SumsUrl: null,
          arch: this.hostArch,
          checkedAt,
          errorMessage: message,
        });
      } finally {
        if (this.activeAction === "check") {
          this.activeAction = null;
        }
        if (this.inFlightCheck === run) {
          this.inFlightCheck = null;
        }
      }
    })();

    this.inFlightCheck = run;
    return await run;
  }

  private async resolveExpectedZipSha256(candidate: PendingZipCandidate): Promise<string> {
    let fromSums: string | null = null;
    if (candidate.sha256SumsUrl) {
      const sumsResponse = await fetchWithPinnedRedirects({
        url: candidate.sha256SumsUrl,
        fetchFn: this.fetchFn,
        timeoutMs: DESKTOP_UPDATE_FETCH_TIMEOUT_MS,
        userAgent: `CommonSwarm-Desktop/${this.currentVersion}`,
        isAllowedInitialUrl: this.allowTestDownloadUrl ?? isAllowedDesktopSha256SumsUrl,
        ...(this.allowTestDownloadUrl ? { isAllowedRedirectUrl: this.allowTestDownloadUrl } : {}),
      });
      if (!sumsResponse.ok) {
        if (!candidate.zipSha256) {
          throw new Error("Could not fetch update checksums.");
        }
      } else {
        const sumsText = await readBoundedResponseText(sumsResponse, DESKTOP_UPDATE_MAX_SHA256SUMS_BYTES);
        const sumsMap = parseSha256SumsText(sumsText);
        fromSums = sumsMap.get(candidate.zipAssetName) ?? null;
      }
    }

    if (candidate.zipSha256 && fromSums && candidate.zipSha256 !== fromSums) {
      throw new Error("Update checksum mismatch between release metadata and SHA256SUMS.txt.");
    }
    const resolved = candidate.zipSha256 ?? fromSums;
    if (!resolved || !HEX_64_RE.test(resolved)) {
      throw new Error("Update integrity checksum is unavailable.");
    }
    return resolved.toLowerCase();
  }

  private async downloadVerifiedZip(
    candidate: PendingZipCandidate,
    expectedSha256: string,
    stagedZipPath: string,
  ): Promise<VerifiedStagedZip> {
    const response = await fetchWithPinnedRedirects({
      url: candidate.zipDownloadUrl,
      fetchFn: this.fetchFn,
      timeoutMs: this.downloadTimeoutMs,
      userAgent: `CommonSwarm-Desktop/${this.currentVersion}`,
      isAllowedInitialUrl: this.allowTestDownloadUrl ?? isAllowedDesktopZipUrl,
      ...(this.allowTestDownloadUrl ? { isAllowedRedirectUrl: this.allowTestDownloadUrl } : {}),
    });
    if (!response.ok) {
      throw new Error(`Update download failed (HTTP ${response.status}).`);
    }

    const headerLenRaw = response.headers?.get?.("content-length");
    const headerLen = headerLenRaw ? Number(headerLenRaw) : NaN;
    if (Number.isFinite(headerLen) && headerLen > this.maxZipBytes) {
      throw new Error("Update archive exceeded maximum allowed size.");
    }
    const totalExpectedBytes =
      candidate.zipSizeBytes ?? (Number.isFinite(headerLen) && headerLen > 0 ? headerLen : null);

    const hasher = createHash("sha256");
    // Open an exclusive 0600 file and remove its directory entry immediately so no path-based
    // swap or same-size replacement can affect the verified descriptor during download or handoff.
    const handle = await openUnlinkedPrivateFile(stagedZipPath);
    let bytesWritten = 0;

    try {
      if (response.body && typeof response.body.getReader === "function") {
        const reader = response.body.getReader();
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value || value.byteLength === 0) continue;
            const offset = bytesWritten;
            bytesWritten += value.byteLength;
            if (bytesWritten > this.maxZipBytes) {
              await reader.cancel().catch(() => {});
              throw new Error("Update archive exceeded maximum allowed size.");
            }
            hasher.update(value);
            await writeBufferAll(handle, value, offset);
            if (totalExpectedBytes && totalExpectedBytes > 0) {
              // Reserve 95-100% for macOS signature verification & Squirrel staging.
              const pct = Math.min(95, Math.floor((bytesWritten / totalExpectedBytes) * 95));
              if (Math.floor(pct / 10) !== Math.floor((this.state.downloadPercent ?? 0) / 10) || pct === 100) {
                this.setState(reduceDesktopUpdateStateOnDownloadProgress(this.state, pct));
              }
            }
          }
        } finally {
          reader.releaseLock();
        }
      } else {
        const buf = Buffer.from(await response.arrayBuffer());
        bytesWritten = buf.byteLength;
        if (bytesWritten > this.maxZipBytes) {
          throw new Error("Update archive exceeded maximum allowed size.");
        }
        hasher.update(buf);
        await writeBufferAll(handle, buf, 0);
      }

      if (bytesWritten === 0) {
        throw new Error("Downloaded update archive was empty.");
      }
      if (candidate.zipSizeBytes !== null && bytesWritten !== candidate.zipSizeBytes) {
        throw new Error("Downloaded update archive size did not match release metadata.");
      }

      const computedHex = hasher.digest("hex").toLowerCase();
      const expectedBuf = Buffer.from(expectedSha256, "hex");
      const computedBuf = Buffer.from(computedHex, "hex");
      if (expectedBuf.length !== computedBuf.length || !timingSafeEqual(expectedBuf, computedBuf)) {
        throw new Error("Downloaded update archive failed SHA-256 verification.");
      }

      const st = await handle.stat();
      if (!st.isFile() || st.nlink !== 0 || st.size !== bytesWritten) {
        throw new Error("Staged update archive failed isolation verification.");
      }

      return { handle, sizeBytes: bytesWritten };
    } catch (err) {
      await handle.close().catch(() => {});
      throw err;
    }
  }

  private async stageZipWithSquirrelMac(
    verifiedZip: VerifiedStagedZip,
    zipAssetName: string,
  ): Promise<void> {
    const updater = this.autoUpdater;
    if (!updater) {
      throw new Error("Native macOS updater runtime is unavailable.");
    }

    const token = randomBytes(32).toString("hex");
    const tokenBuf = Buffer.from(token, "utf8");
    const feedPath = `/${token}/feed.json`;
    const zipPath = `/${token}/${encodeURIComponent(zipAssetName)}`;

    let boundPort = 0;
    let closing = false;
    const serverAbort = new AbortController();
    const activeStreams = new Set<Promise<void>>();

    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const method = (req.method ?? "").toUpperCase();
      if (method !== "GET" && method !== "HEAD") {
        res.writeHead(405, { "Cache-Control": "no-store" });
        res.end();
        return;
      }
      const expectedHost = `127.0.0.1:${boundPort}`;
      if (req.headers.host !== expectedHost) {
        res.writeHead(403, { "Cache-Control": "no-store" });
        res.end();
        return;
      }
      const rawUrl = req.url ?? "";
      const parts = rawUrl.split("/");
      const suppliedToken = parts[1] ?? "";
      const suppliedBuf = Buffer.from(suppliedToken, "utf8");
      if (suppliedBuf.length !== tokenBuf.length || !timingSafeEqual(suppliedBuf, tokenBuf)) {
        res.writeHead(404, { "Cache-Control": "no-store" });
        res.end();
        return;
      }

      if (rawUrl === feedPath) {
        const body = Buffer.from(
          JSON.stringify({ url: `http://${expectedHost}${zipPath}` }),
          "utf8",
        );
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Length": String(body.byteLength),
          "Cache-Control": "no-store",
        });
        res.end(method === "HEAD" ? undefined : body);
        return;
      }

      if (rawUrl === zipPath) {
        if (closing) {
          res.writeHead(503, { "Cache-Control": "no-store" });
          res.end();
          return;
        }
        res.writeHead(200, {
          "Content-Type": "application/zip",
          "Content-Length": String(verifiedZip.sizeBytes),
          "Cache-Control": "no-store",
        });
        if (method === "HEAD") {
          res.end();
          return;
        }
        const source = Readable.from(
          streamVerifiedFileHandle(verifiedZip.handle, verifiedZip.sizeBytes, serverAbort.signal),
        );
        const transfer = pipeline(source, res)
          .catch(() => {
            if (!res.destroyed) {
              res.destroy();
            }
          })
          .finally(() => {
            activeStreams.delete(transfer);
          });
        activeStreams.add(transfer);
        return;
      }

      res.writeHead(404, { "Cache-Control": "no-store" });
      res.end();
    });
    server.on("connect", (_req, sock) => sock.destroy());
    server.on("upgrade", (_req, sock) => sock.destroy());

    await new Promise<void>((resolveListen, rejectListen) => {
      server.once("error", rejectListen);
      server.listen(0, "127.0.0.1", () => {
        server.off("error", rejectListen);
        resolveListen();
      });
    });
    server.unref();
    boundPort = (server.address() as AddressInfo).port;

    const closeServer = (): Promise<void> =>
      new Promise<void>((resolveClose) => {
        server.close(() => resolveClose());
        server.closeAllConnections?.();
      });
    this.activeLoopbackClose = async () => {
      closing = true;
      serverAbort.abort();
      await closeServer();
      await Promise.allSettled(activeStreams);
    };

    try {
      await new Promise<void>((resolveStage, rejectStage) => {
        let settled = false;
        const timer = setTimeout(() => {
          finish(new Error("Timed out verifying and staging macOS update."));
        }, this.squirrelTimeoutMs);
        timer.unref?.();

        const onDownloaded = () => finish();
        const onNotAvailable = () => finish(new Error("macOS updater rejected the staged archive."));
        const onError = (error: Error) =>
          finish(new Error(sanitizeUpdaterErrorMessage(error, "macOS update verification failed.")));

        const finish = (err?: Error) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          updater.removeListener("update-downloaded", onDownloaded);
          updater.removeListener("update-not-available", onNotAvailable);
          updater.removeListener("error", onError);
          if (err) {
            rejectStage(err);
          } else {
            resolveStage();
          }
        };

        updater.on("update-downloaded", onDownloaded);
        updater.on("update-not-available", onNotAvailable);
        updater.on("error", onError);

        try {
          updater.setFeedURL({ url: `http://127.0.0.1:${boundPort}${feedPath}` });
          updater.checkForUpdates();
        } catch (err) {
          finish(err instanceof Error ? err : new Error("Could not start macOS update verification."));
        }
      });
    } finally {
      this.activeLoopbackClose = null;
      closing = true;
      serverAbort.abort();
      await closeServer();
      await Promise.allSettled(activeStreams);
    }
  }

  async downloadUpdate(): Promise<DesktopUpdateActionResult> {
    if (this.destroyed || this.activeAction !== null) {
      return Object.freeze({ accepted: false, completed: false, state: this.state });
    }
    if (!this.nativeUpdaterSupported || !this.autoUpdater) {
      return Object.freeze({ accepted: false, completed: false, state: this.state });
    }
    const candidate = this.pendingZip;
    if (!candidate || !this.state.availableVersion || candidate.version !== this.state.availableVersion) {
      return Object.freeze({ accepted: false, completed: false, state: this.state });
    }
    if (this.state.downloadedVersion === candidate.version && this.state.status === "downloaded") {
      return Object.freeze({ accepted: false, completed: true, state: this.state });
    }

    this.activeAction = "download";
    this.setState(reduceDesktopUpdateStateOnDownloadStart(this.state));

    let stagedZip: VerifiedStagedZip | null = null;
    try {
      const expectedSha256 = await this.resolveExpectedZipSha256(candidate);
      const updatesDir = join(this.dataDir, "updates");
      ensurePrivateDirectory(updatesDir);
      const stagedZipPath = join(
        updatesDir,
        `staged-${candidate.version}-${randomBytes(8).toString("hex")}.zip`,
      );
      this.onStagedZipPathAllocatedForTest?.(stagedZipPath);
      stagedZip = await this.downloadVerifiedZip(candidate, expectedSha256, stagedZipPath);
      this.setState(reduceDesktopUpdateStateOnDownloadProgress(this.state, 96));
      await this.stageZipWithSquirrelMac(stagedZip, candidate.zipAssetName);
      const next = this.setState(reduceDesktopUpdateStateOnDownloadComplete(this.state, candidate.version));
      return Object.freeze({ accepted: true, completed: true, state: next });
    } catch (err) {
      const rawMessage = sanitizeUpdaterErrorMessage(err, "Could not download update.");
      const requiresManualDownload = isCodeSignatureUpdateError(rawMessage);
      if (requiresManualDownload) {
        this.pendingZip = null;
      }
      const message = requiresManualDownload ? DESKTOP_SIGNING_REQUIRED_MESSAGE : rawMessage;
      const next = this.setState(
        {
          ...reduceDesktopUpdateStateOnDownloadFailure(this.state, message),
          ...(requiresManualDownload ? { canAutoInstall: false, canRetry: false } : {}),
        },
      );
      return Object.freeze({ accepted: true, completed: false, state: next });
    } finally {
      if (stagedZip) {
        await stagedZip.handle.close().catch(() => {});
      }
      if (this.activeAction === "download") {
        this.activeAction = null;
      }
    }
  }

  private installFailure(message: string, manual: boolean): StockUpdateState & Partial<DesktopUpdateState> {
    const next = reduceDesktopUpdateStateOnInstallFailure(this.state, message);
    return manual ? {
      ...next,
      status: next.availableVersion ? "available" : "error",
      downloadedVersion: null,
      canAutoInstall: false,
      downloadPercent: null,
      canRetry: false,
    } : next;
  }

  async installUpdate(expectedVersion?: string): Promise<DesktopUpdateActionResult> {
    if (this.destroyed || this.activeAction !== null) {
      return Object.freeze({ accepted: false, completed: false, state: this.state });
    }
    if (!this.nativeUpdaterSupported || !this.autoUpdater) {
      return Object.freeze({ accepted: false, completed: false, state: this.state });
    }
    const targetVersion = this.state.downloadedVersion;
    if (!targetVersion || this.state.status !== "downloaded") {
      return Object.freeze({ accepted: false, completed: false, state: this.state });
    }
    if (expectedVersion !== undefined && expectedVersion !== targetVersion) {
      return Object.freeze({ accepted: false, completed: false, state: this.state });
    }

    this.activeAction = "install";
    const updater = this.autoUpdater;
    const markerPath = join(this.dataDir, DESKTOP_UPDATE_INSTALL_RECORD_FILE);
    let markerWritten = false;

    const detachLateError = () => {
      if (this.activeSquirrelInstallErrorListener) {
        updater.removeListener("error", this.activeSquirrelInstallErrorListener);
        this.activeSquirrelInstallErrorListener = null;
      }
    };

    try {
      const prepare = async () => {
        writeInstallRecord(this.dataDir, { fromVersion: this.currentVersion, targetVersion });
        markerWritten = true;
        await this.prepareForInstall?.();
      };
      if (this.drain) {
        const ready = await this.drain.update(prepare, busy => {
          if (busy || this.state.installPhase) {
            this.setState({ ...this.state, installPhase: busy ? "finishing_turn" : null });
          }
        });
        if (!ready) {
          this.activeAction = null;
          return Object.freeze({ accepted: false, completed: false, state: this.state });
        }
      } else {
        await prepare();
      }

      detachLateError();
      const onLateInstallError = (err: Error) => {
        detachLateError();
        if (this.activeAction === "install") {
          this.activeAction = null;
        }
        safeUnlink(markerPath);
        const rawMessage = sanitizeUpdaterErrorMessage(err, "Could not restart to install update.");
        const requiresManualDownload = isCodeSignatureUpdateError(rawMessage);
        if (requiresManualDownload) {
          this.pendingZip = null;
        }
        const message = requiresManualDownload ? DESKTOP_SIGNING_REQUIRED_MESSAGE : rawMessage;
        this.setState(this.installFailure(message, requiresManualDownload));
      };
      this.activeSquirrelInstallErrorListener = onLateInstallError;
      updater.on("error", onLateInstallError);

      updater.quitAndInstall();
      return Object.freeze({ accepted: true, completed: true, state: this.state });
    } catch (err) {
      detachLateError();
      if (markerWritten) {
        safeUnlink(markerPath);
      }
      if (this.activeAction === "install") {
        this.activeAction = null;
      }
      const rawMessage = sanitizeUpdaterErrorMessage(err, "Could not install update.");
      const requiresManualDownload = isCodeSignatureUpdateError(rawMessage);
      if (requiresManualDownload) {
        this.pendingZip = null;
      }
      const message = requiresManualDownload ? DESKTOP_SIGNING_REQUIRED_MESSAGE : rawMessage;
      const next = this.setState(
        this.installFailure(message, requiresManualDownload),
      );
      return Object.freeze({ accepted: true, completed: false, state: next });
    }
  }

  private cachedCliRelease: { readonly info: DesktopCliReleaseInfo; readonly expiresAtMs: number } | null = null;
  private cliReleaseInFlight: Promise<DesktopCliReleaseInfo | null> | null = null;

  async getLatestCliRelease(): Promise<DesktopCliReleaseInfo | null> {
    const nowMs = this.now().getTime();
    if (this.cachedCliRelease && this.cachedCliRelease.expiresAtMs > nowMs) {
      return this.cachedCliRelease.info;
    }
    if (this.cliReleaseInFlight) {
      return await this.cliReleaseInFlight;
    }
    const pending = checkLatestCommonSwarmCliRelease({
      userAgentVersion: this.currentVersion,
      fetchFn: this.fetchFn,
      now: this.now,
    }).then((info) => {
      if (info) {
        this.cachedCliRelease = {
          info,
          expiresAtMs: this.now().getTime() + 60_000,
        };
      }
      return info;
    });
    this.cliReleaseInFlight = pending;
    try {
      return await pending;
    } finally {
      if (this.cliReleaseInFlight === pending) {
        this.cliReleaseInFlight = null;
      }
    }
  }

  stopBackgroundPolling(): void {
    if (this.startupTimer) {
      clearTimeout(this.startupTimer);
      this.startupTimer = null;
    }
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  async destroy(): Promise<void> {
    this.destroyed = true;
    this.stopBackgroundPolling();
    if (this.activeSquirrelInstallErrorListener && this.autoUpdater) {
      this.autoUpdater.removeListener("error", this.activeSquirrelInstallErrorListener);
      this.activeSquirrelInstallErrorListener = null;
    }
    const closeLoopback = this.activeLoopbackClose;
    this.activeLoopbackClose = null;
    if (closeLoopback) {
      await closeLoopback();
    }
  }
}

/**
 * Fail-soft reader for the bundled engine's `engine-artifact-manifest.json` so `app:getInfo`
 * can report the bundled engine commit even before the embedded host finishes starting.
 */
export function readBundledEngineSummary(engineDir: string | null | undefined): BundledEngineSummary | null {
  if (typeof engineDir !== "string" || !isAbsolute(engineDir) || /[\x00-\x1f\x7f]/.test(engineDir)) {
    return null;
  }
  try {
    const dirStat = lstatSync(engineDir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      return null;
    }
  } catch {
    return null;
  }
  const manifestPath = join(engineDir, "engine-artifact-manifest.json");
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = openSync(manifestPath, flags);
  } catch {
    return null;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size <= 0 || st.size > MAX_MANIFEST_READ_BYTES) {
      return null;
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = readSync(fd, buf, offset, st.size - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    const parsed = JSON.parse(buf.subarray(0, offset).toString("utf8")) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || parsed.schemaVersion !== 1) {
      return null;
    }
    if (typeof parsed.pinnedCommit !== "string" || !HEX_40_RE.test(parsed.pinnedCommit)) {
      return null;
    }
    const artifactSha256 =
      typeof parsed.artifactSha256 === "string" && HEX_64_RE.test(parsed.artifactSha256)
        ? parsed.artifactSha256.toLowerCase()
        : null;
    return Object.freeze({
      pinnedCommit: parsed.pinnedCommit.toLowerCase(),
      artifactSha256,
    });
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}
