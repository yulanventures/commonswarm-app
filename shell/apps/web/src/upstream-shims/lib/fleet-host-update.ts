/**
 * Client-side CommonSwarm CLI release lookup and owner-signed fleet host update dispatch.
 *
 * Security invariants:
 * - Release metadata is pinned strictly to `yulanventures/commonswarm-app` (never upstream
 *   repositories or npm `t3`). On Desktop, requests route through Electron main IPC
 *   (`commonswarm:app:getLatestCliRelease`) so the renderer never dials GitHub directly.
 * - Host updates invoke ONLY the owner-signed `host.update` control-plane command over
 *   Relay E2EE v2 with a strict `x.y.z` semver payload (`{ target_version }`), never the
 *   denied engine `server.updateServer` RPC or `environment:maintain` scope.
 */
import {
  getRemoteStockHostUpdateTarget,
  type RemoteHostUpdateAck,
} from "./stock-remote";

export const COMMONSWARM_CLI_RELEASE_REPO = "yulanventures/commonswarm-app" as const;
export const COMMONSWARM_CLI_RELEASES_LATEST_URL =
  "https://api.github.com/repos/yulanventures/commonswarm-app/releases/latest" as const;
export const COMMONSWARM_CLI_RELEASES_LIST_URL =
  "https://api.github.com/repos/yulanventures/commonswarm-app/releases?per_page=20" as const;

const STRICT_CLI_SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const CLI_RELEASE_TAG_RE = /^v?((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))$/;
const FETCH_TIMEOUT_MS = 10_000;
const MAX_RELEASE_RESPONSE_BYTES = 256 * 1024;

export interface CommonSwarmCliReleaseMetadata {
  readonly version: string;
  readonly tagName: string;
  readonly sourceRepo: typeof COMMONSWARM_CLI_RELEASE_REPO;
}

export type FleetHostUpdateExecutor = (
  environmentId: string,
  targetVersion: string,
) => Promise<RemoteHostUpdateAck>;

export type FleetCliReleaseResolver = () => Promise<CommonSwarmCliReleaseMetadata | null>;

interface DesktopCliReleaseBridge {
  getLatestCliRelease?: () => Promise<
    | { readonly ok: true; readonly data: { readonly version: string; readonly tagName: string; readonly sourceRepo: string } | null }
    | { readonly ok: false; readonly error?: { readonly message?: string } }
  >;
}

let customReleaseResolver: FleetCliReleaseResolver | null = null;
let customHostUpdateAdapter: {
  readonly canUpdate: (environmentId: string) => boolean;
  readonly execute: FleetHostUpdateExecutor;
} | null = null;

/** Test hook to inject a deterministic CLI release lookup without live network calls. */
export function setFleetCliReleaseResolverForTest(resolver: FleetCliReleaseResolver | null): void {
  customReleaseResolver = resolver;
}

/** Test hook to inject a deterministic owner-signed host update executor. */
export function setFleetHostUpdateAdapterForTest(
  adapter: {
    readonly canUpdate: (environmentId: string) => boolean;
    readonly execute: FleetHostUpdateExecutor;
  } | null,
): void {
  customHostUpdateAdapter = adapter;
}

export function parseStrictCliSemver(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed !== raw || !STRICT_CLI_SEMVER_RE.test(trimmed)) return null;
  const parts = trimmed.split(".");
  for (const part of parts) {
    if (!Number.isSafeInteger(Number(part))) return null;
  }
  return trimmed;
}

export function compareStrictCliSemver(left: string, right: string): -1 | 0 | 1 | null {
  const a = parseStrictCliSemver(left);
  const b = parseStrictCliSemver(right);
  if (!a || !b) return null;
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i += 1) {
    if (pa[i]! !== pb[i]!) return pa[i]! < pb[i]! ? -1 : 1;
  }
  return 0;
}

export function parseCliReleaseTag(rawTag: unknown): string | null {
  if (typeof rawTag !== "string") return null;
  const match = CLI_RELEASE_TAG_RE.exec(rawTag.trim());
  if (!match?.[1]) return null;
  return parseStrictCliSemver(match[1]);
}

function desktopBridge(): DesktopCliReleaseBridge | undefined {
  if (typeof window === "undefined") return undefined;
  return (window as Window & { commonswarmDesktop?: DesktopCliReleaseBridge }).commonswarmDesktop;
}

export function isPinnedCommonSwarmCliReleaseUrl(rawUrl: string): boolean {
  return rawUrl === COMMONSWARM_CLI_RELEASES_LATEST_URL || rawUrl === COMMONSWARM_CLI_RELEASES_LIST_URL;
}

/**
 * Look up the latest published non-draft, non-prerelease CommonSwarm CLI release from
 * `yulanventures/commonswarm-app`. Uses Electron main IPC on Desktop so zero GitHub egress
 * occurs directly from the renderer process.
 */
export async function fetchLatestCommonSwarmCliRelease(options?: {
  readonly fetchImpl?: typeof globalThis.fetch;
}): Promise<CommonSwarmCliReleaseMetadata | null> {
  if (customReleaseResolver && !options?.fetchImpl) {
    const resolved = await customReleaseResolver();
    if (!resolved) return null;
    const version = parseStrictCliSemver(resolved.version);
    if (!version || resolved.sourceRepo !== COMMONSWARM_CLI_RELEASE_REPO) {
      throw new Error("CommonSwarm CLI release metadata failed validation.");
    }
    return { version, tagName: `v${version}`, sourceRepo: COMMONSWARM_CLI_RELEASE_REPO };
  }

  const desktop = options?.fetchImpl ? undefined : desktopBridge();
  if (desktop?.getLatestCliRelease) {
    const res = await desktop.getLatestCliRelease();
    if (!res.ok) {
      throw new Error(res.error?.message || "Could not check CommonSwarm CLI releases.");
    }
    if (!res.data) return null;
    const version = parseStrictCliSemver(res.data.version);
    if (!version || res.data.sourceRepo !== COMMONSWARM_CLI_RELEASE_REPO) {
      throw new Error("CommonSwarm CLI release metadata failed validation.");
    }
    return { version, tagName: `v${version}`, sourceRepo: COMMONSWARM_CLI_RELEASE_REPO };
  }

  const fetchImpl = options?.fetchImpl ?? (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null);
  if (!fetchImpl) {
    throw new Error("CommonSwarm CLI release lookup is unavailable in this environment.");
  }

  const fetchJson = async (url: string): Promise<unknown> => {
    if (!isPinnedCommonSwarmCliReleaseUrl(url)) {
      throw new Error("Refused non-pinned CommonSwarm CLI release URL.");
    }
    const response = await fetchImpl(url, {
      method: "GET",
      redirect: "error",
      credentials: "omit",
      headers: { Accept: "application/vnd.github+json" },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (response.status === 404) return null;
    if (!response.ok) {
      throw new Error(`Could not check CommonSwarm CLI releases (HTTP ${response.status}).`);
    }
    const contentLength = Number(response.headers.get("content-length"));
    if (Number.isFinite(contentLength) && contentLength > MAX_RELEASE_RESPONSE_BYTES) {
      throw new Error("CommonSwarm CLI release response exceeded size limit.");
    }
    const text = await response.text();
    if (new TextEncoder().encode(text).byteLength > MAX_RELEASE_RESPONSE_BYTES) {
      throw new Error("CommonSwarm CLI release response exceeded size limit.");
    }
    return JSON.parse(text) as unknown;
  };

  const latestRaw = await fetchJson(COMMONSWARM_CLI_RELEASES_LATEST_URL);
  if (latestRaw && typeof latestRaw === "object" && !Array.isArray(latestRaw)) {
    const rel = latestRaw as { readonly tag_name?: unknown; readonly draft?: unknown; readonly prerelease?: unknown };
    if (rel.draft !== true && rel.prerelease !== true) {
      const version = parseCliReleaseTag(rel.tag_name);
      if (version) {
        return { version, tagName: `v${version}`, sourceRepo: COMMONSWARM_CLI_RELEASE_REPO };
      }
    }
  }

  const listRaw = await fetchJson(COMMONSWARM_CLI_RELEASES_LIST_URL);
  if (!Array.isArray(listRaw)) return null;
  let bestVersion: string | null = null;
  for (const item of listRaw) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const rel = item as { readonly tag_name?: unknown; readonly draft?: unknown; readonly prerelease?: unknown };
    if (rel.draft === true || rel.prerelease === true) continue;
    const candidate = parseCliReleaseTag(rel.tag_name);
    if (!candidate) continue;
    if (!bestVersion || compareStrictCliSemver(candidate, bestVersion) === 1) {
      bestVersion = candidate;
    }
  }
  return bestVersion
    ? { version: bestVersion, tagName: `v${bestVersion}`, sourceRepo: COMMONSWARM_CLI_RELEASE_REPO }
    : null;
}

export function canUpdateFleetHost(environmentId: string): boolean {
  if (customHostUpdateAdapter) {
    return customHostUpdateAdapter.canUpdate(environmentId);
  }
  return getRemoteStockHostUpdateTarget(environmentId) !== null;
}

export async function executeFleetHostUpdate(
  environmentId: string,
  targetVersion: string,
): Promise<RemoteHostUpdateAck> {
  const validVersion = parseStrictCliSemver(targetVersion);
  if (!validVersion) {
    throw new Error("Host update target version must be an exact x.y.z semver string.");
  }
  if (customHostUpdateAdapter) {
    if (!customHostUpdateAdapter.canUpdate(environmentId)) {
      throw new Error("Owner-signed host update is unavailable for this environment.");
    }
    return await customHostUpdateAdapter.execute(environmentId, validVersion);
  }
  const target = getRemoteStockHostUpdateTarget(environmentId);
  if (!target) {
    throw new Error("Owner-signed host update is unavailable for this environment.");
  }
  return await target.sendHostUpdate(validVersion);
}
