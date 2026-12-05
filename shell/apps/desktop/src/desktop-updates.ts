/**
 * Fail-closed Desktop version metadata and GitHub Releases update checker for CommonSwarm Desktop.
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
 * - Bundled engine metadata is read fail-soft from the regular non-symlink `engine-artifact-manifest.json`
 *   file without ever leaking local filesystem paths or secrets to the renderer.
 */
import { closeSync, constants as fsConstants, fstatSync, lstatSync, openSync, readSync } from "node:fs";
import { isAbsolute, join } from "node:path";

export const DESKTOP_GITHUB_RELEASES_API_URL =
  "https://api.github.com/repos/yulanventures/commonswarm-app/releases?per_page=20";
export const DESKTOP_GITHUB_RELEASES_WEB_URL =
  "https://github.com/yulanventures/commonswarm-app/releases";
export const DESKTOP_DOWNLOAD_PAGE_URL = "https://commonswarm.com/download";
export const DESKTOP_UPDATE_FETCH_TIMEOUT_MS = 10_000;
export const DESKTOP_UPDATE_MAX_RESPONSE_BYTES = 1024 * 1024;

const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const DESKTOP_RELEASE_TAG_RE = /^desktop-v((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))$/;
const ALLOWED_GITHUB_RELEASE_TAG_PATH_RE =
  /^\/yulanventures\/commonswarm-app\/releases\/tag\/desktop-v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const ALLOWED_GITHUB_RELEASE_DOWNLOAD_PATH_RE =
  /^\/yulanventures\/commonswarm-app\/releases\/download\/desktop-v((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))\/CommonSwarm-\1(?:-arm64)?\.dmg$/;
const HEX_40_RE = /^[0-9a-f]{40}$/i;
const HEX_64_RE = /^[0-9a-f]{64}$/i;
// The pinned engine manifest includes one digest per bundled file.
const MAX_MANIFEST_READ_BYTES = 1024 * 1024;
const MAX_UPDATE_URL_LENGTH = 512;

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

export interface DesktopUpdateCheckResult {
  readonly status: "up_to_date" | "update_available" | "error";
  readonly currentVersion: string;
  readonly latestVersion: string | null;
  readonly releaseTag: string | null;
  readonly downloadUrl: string;
  readonly releaseUrl: string;
  readonly assetName: string | null;
  readonly arch: string;
  readonly checkedAt: string;
  readonly errorMessage: string | null;
}

export interface BundledEngineSummary {
  readonly pinnedCommit: string;
  readonly artifactSha256: string | null;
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

interface GitHubReleaseAssetLike {
  readonly name?: unknown;
  readonly browser_download_url?: unknown;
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

export interface CheckDesktopUpdatesOptions {
  readonly currentVersion: string;
  readonly arch?: string;
  readonly fetchFn?: typeof fetch;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly now?: () => Date;
}

export async function checkDesktopUpdates(
  options: CheckDesktopUpdatesOptions,
): Promise<DesktopUpdateCheckResult> {
  const currentVersion = normalizeDesktopVersion(options.currentVersion);
  const arch = typeof options.arch === "string" && options.arch.trim().length > 0 ? options.arch.trim() : process.arch;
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

  const expectedAsset = expectedMacDmgAssetName(latest.version, arch);
  let matchedAssetName: string | null = null;
  let downloadUrl = DESKTOP_DOWNLOAD_PAGE_URL;
  if (expectedAsset && Array.isArray(latest.release.assets)) {
    const expectedDownloadUrl = `https://github.com/yulanventures/commonswarm-app/releases/download/${latest.tag}/${expectedAsset}`;
    const asset = (latest.release.assets as readonly GitHubReleaseAssetLike[]).find(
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

  const cmp = compareSemver(currentVersion, latest.version);
  const status = cmp !== null && cmp < 0 ? "update_available" : "up_to_date";

  return Object.freeze({
    status,
    currentVersion,
    latestVersion: latest.version,
    releaseTag: latest.tag,
    downloadUrl: sanitizeDesktopUpdateUrl(downloadUrl, DESKTOP_DOWNLOAD_PAGE_URL),
    releaseUrl: sanitizeDesktopUpdateUrl(releaseUrl, DESKTOP_GITHUB_RELEASES_WEB_URL),
    assetName: matchedAssetName,
    arch,
    checkedAt,
    errorMessage: null,
  });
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
