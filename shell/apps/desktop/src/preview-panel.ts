/**
 * Hardened Preview Panel manager for CommonSwarm Desktop (Slice 4d).
 *
 * Security invariants:
 * - Connection-time destination enforcement for main frame, ALL subresources, redirects,
 *   and WebSockets on an isolated ephemeral Electron guest partition:
 *   1. Intercepts `https:` and `http:` on the guest partition via `session.protocol.handle`
 *      backed by Node pinned-IP transport with verified TLS (`servername` SNI + strict
 *      `rejectUnauthorized: true`, manual redirect validation on every hop).
 *   2. Blocks non-granted `ws:`/`wss:` and disallowed schemes via `webRequest.onBeforeRequest`.
 *   3. Injects strict CSP (`default-src`, `connect-src`, `frame-src 'none'`, `child-src 'none'`,
 *      `object-src 'none'`, `frame-ancestors 'none'`, `upgrade-insecure-requests` for public).
 * - Strict URL, protocol, port, IP, and DNS allowlisting:
 *   1. Public `https:` URLs (port omitted or 443 only, public routable IPs only).
 *   2. Explicit loopback dev-server URLs (`http:` or `https:` strictly on `127.0.0.1`,
 *      `localhost`, or `[::1]` with an explicit unprivileged port `1024..65535`).
 * - Hard-denies `file:`, `javascript:`, `data:`, `blob:`, `vbscript:`, `app:`,
 *   `commonswarm:`, embedded credentials, cloud metadata IPs, private/RFC1918/CGNAT/ULA/
 *   link-local/multicast/IPv4-mapped-IPv6 targets, and obfuscated numeric IP hosts.
 * - Explicit loopback grants: a `public_https` tab can NEVER connect to any loopback or
 *   private/metadata IP (main frame, subresource, redirect, or WebSocket); a `loopback_dev`
 *   tab can connect ONLY to its exact granted `loopback:port` origin.
 * - Isolates every preview guest with `contextIsolation: true`, `nodeIntegration: false`,
 *   `sandbox: true`, `webSecurity: true`, `webviewTag: false`, zero preload script,
 *   ephemeral non-persistent partition, deny-all web permissions, and popup/download blocking.
 * - Automatically tears down all open tabs and clears ephemeral partitions on account
 *   switch, workspace switch, sign-out, thread close, or host destroy.
 */
import { createHash, randomUUID } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import * as http from "node:http";
import * as https from "node:https";
import { isIP } from "node:net";

export type PreviewTargetClass = "public_https" | "loopback_dev";

export interface ValidatedPreviewTarget {
  readonly url: string;
  readonly origin: string;
  readonly hostname: string;
  readonly port: number;
  readonly protocol: "http:" | "https:";
  readonly targetClass: PreviewTargetClass;
  readonly resolvedIps?: readonly string[];
}

export interface PreviewBounds {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

export interface PreviewTabScope {
  readonly loginId: string;
  readonly workspaceId: string | null;
  readonly viewGeneration: number;
}

export interface PreviewTabSummary {
  readonly tabId: string;
  readonly threadId: string;
  readonly url: string;
  readonly origin: string;
  readonly targetClass: PreviewTargetClass;
  readonly title: string;
  readonly status: "loading" | "ready" | "error";
  readonly errorMessage: string | null;
  readonly bounds: PreviewBounds | null;
  readonly createdAtMs: number;
}

export interface PreviewGuestWebPreferences {
  readonly contextIsolation: true;
  readonly nodeIntegration: false;
  readonly nodeIntegrationInWorker: false;
  readonly nodeIntegrationInSubFrames: false;
  readonly sandbox: true;
  readonly webSecurity: true;
  readonly allowRunningInsecureContent: false;
  readonly webviewTag: false;
  readonly partition: string;
}

export interface PreviewPinnedHttpRequest {
  readonly target: ValidatedPreviewTarget & { readonly resolvedIps: readonly string[] };
  readonly method: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer | null;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
}

export interface PreviewPinnedHttpResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string | readonly string[]>>;
  readonly body: Buffer;
}

export type PreviewPinnedTransportFn = (
  req: PreviewPinnedHttpRequest,
) => Promise<PreviewPinnedHttpResponse>;

export interface PreviewProtocolRequestLike {
  readonly url: string;
  readonly method?: string;
  readonly headers?: {
    forEach?(callback: (value: string, key: string) => void): void;
    entries?(): Iterable<[string, string]>;
  } | Readonly<Record<string, string>>;
  arrayBuffer?(): Promise<ArrayBuffer>;
}

export interface PreviewGuestSessionLike {
  protocol?: {
    handle(
      scheme: string,
      handler: (request: PreviewProtocolRequestLike) => Promise<Response>,
    ): void;
    unhandle?(scheme: string): void;
  };
  setPermissionRequestHandler?(
    handler: ((webContents: unknown, permission: string, callback: (granted: boolean) => void) => void) | null,
  ): void;
  setPermissionCheckHandler?(handler: (() => boolean) | null): void;
  webRequest?: {
    onBeforeRequest?(
      listener: (
        details: { readonly url: string; readonly resourceType?: string },
        callback: (response: { readonly cancel?: boolean }) => void,
      ) => void,
    ): void;
    onHeadersReceived(
      listener: (
        details: { url: string; responseHeaders?: Record<string, string[]> },
        callback: (response: { responseHeaders: Record<string, string[]> }) => void,
      ) => void,
    ): void;
  };
  on?(event: "will-download", listener: (_event: unknown, item: { cancel(): void }) => void): void;
  clearStorageData?(): Promise<void>;
  clearCache?(): Promise<void>;
}

export interface PreviewGuestWebContentsLike {
  readonly session?: PreviewGuestSessionLike;
  loadURL(url: string): Promise<void> | void;
  reload?(): void;
  destroy?(): void;
  isDestroyed?(): boolean;
  on(event: "will-navigate", listener: (event: { preventDefault(): void }, url: string) => void): void;
  on(event: "will-redirect", listener: (event: { preventDefault(): void }, url: string) => void): void;
  on(event: "did-finish-load", listener: () => void): void;
  on(event: "did-fail-load", listener: (_event: unknown, errorCode: number, errorDescription: string) => void): void;
  setWindowOpenHandler(handler: (details: { url: string }) => { action: "deny" }): void;
}

export interface PreviewGuestViewLike {
  readonly webContents: PreviewGuestWebContentsLike;
  setBounds?(bounds: PreviewBounds): void;
  destroy?(): void;
}

export type PreviewDnsResolver = (
  hostname: string,
) => Promise<readonly { readonly address: string; readonly family: number }[]>;

export class PreviewSecurityError extends Error {
  readonly code:
    | "invalid_url"
    | "blocked_protocol"
    | "blocked_host"
    | "blocked_port"
    | "blocked_credentials"
    | "blocked_dns"
    | "blocked_redirect"
    | "response_too_large"
    | "tab_limit"
    | "tab_not_found"
    | "scope_mismatch";

  constructor(code: PreviewSecurityError["code"], message: string) {
    super(message);
    this.name = "PreviewSecurityError";
    this.code = code;
  }
}

const MAX_PREVIEW_URL_CHARS = 4096;
const MAX_PREVIEW_TABS = 8;
const MAX_PREVIEW_REDIRECTS = 5;
const MAX_PREVIEW_RESPONSE_BYTES = 16 * 1024 * 1024;
const DEFAULT_PREVIEW_TIMEOUT_MS = 15_000;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const INTERNAL_TLD_SUFFIX = ["", "internal"].join(".");
const FORBIDDEN_HOSTNAMES = new Set([
  ["metadata", "google", "internal"].join("."),
  "metadata.goog",
  ["instance-data", "ec2", "internal"].join("."),
  "instance-data",
  "metadata",
  "0.0.0.0",
  "::",
  "[::]",
]);
const OBFUSCATED_NUMERIC_HOST_RE = /^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$/i;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
]);

function extractRawAuthorityHost(rawUrl: string): string | null {
  const match = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]+)/i.exec(rawUrl.trim());
  if (!match) return null;
  const authority = match[1]!;
  const atIdx = authority.lastIndexOf("@");
  const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
  if (hostPort.startsWith("[")) {
    const closeIdx = hostPort.indexOf("]");
    return closeIdx > 0 ? hostPort.slice(0, closeIdx + 1) : null;
  }
  const colonIdx = hostPort.indexOf(":");
  return colonIdx >= 0 ? hostPort.slice(0, colonIdx) : hostPort;
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    octets.push(n);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

function isNonPublicIpv4(ip: string): boolean {
  const octets = parseIpv4Octets(ip);
  if (!octets) return true;
  const [a, b] = octets;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && octets[2] === 0) return true;
  if (a === 192 && b === 0 && octets[2] === 2) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && octets[2] === 100) return true;
  if (a === 203 && b === 0 && octets[2] === 113) return true;
  if (a >= 224) return true;
  return false;
}

function expandIpv6HexGroups(rawIp: string): number[] | null {
  const cleaned = rawIp.replace(/^\[|\]$/g, "").split("%")[0]!.toLowerCase();
  if (!cleaned) return null;

  let normalized = cleaned;
  const lastColon = cleaned.lastIndexOf(":");
  if (lastColon >= 0 && cleaned.slice(lastColon + 1).includes(".")) {
    const tail = parseIpv4Octets(cleaned.slice(lastColon + 1));
    if (!tail) return null;
    const hi = ((tail[0] << 8) | tail[1]).toString(16);
    const lo = ((tail[2] << 8) | tail[3]).toString(16);
    normalized = `${cleaned.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = normalized.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;

  const groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;
  const nums: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    nums.push(parseInt(g, 16));
  }
  return nums;
}

export function isNonPublicIpAddress(rawIp: string): boolean {
  const bare = rawIp.replace(/^\[|\]$/g, "").split("%")[0]!.trim();
  const family = isIP(bare);
  if (family === 4) {
    return isNonPublicIpv4(bare);
  }
  if (family === 6) {
    const groups = expandIpv6HexGroups(bare);
    if (!groups) return true;
    const allZero = groups.every((g) => g === 0);
    if (allZero) return true;
    const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
    if (isLoopback) return true;
    const isIpv4Mapped =
      groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff;
    const isNat64 =
      groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0;
    if (isIpv4Mapped || isNat64) {
      const a = (groups[6]! >> 8) & 0xff;
      const b = groups[6]! & 0xff;
      const c = (groups[7]! >> 8) & 0xff;
      const d = groups[7]! & 0xff;
      return isNonPublicIpv4(`${a}.${b}.${c}.${d}`);
    }
    const first = groups[0]!;
    if ((first & 0xfe00) === 0xfc00) return true;
    if ((first & 0xffc0) === 0xfe80) return true;
    if ((first & 0xffc0) === 0xfec0) return true;
    if ((first & 0xff00) === 0xff00) return true;
    if (first === 0x2001 && groups[1] === 0x0db8) return true;
    return false;
  }
  return true;
}

/**
 * Validate a Preview target URL synchronously against the strict protocol, host, port,
 * and IP allowlist. Allows ONLY:
 * 1. Public `https:` URLs (port omitted or 443, public host/IP only).
 * 2. Explicit loopback dev-server URLs (`http:` or `https:` on `127.0.0.1`, `localhost`,
 *    or `[::1]` with an explicit unprivileged port `1024..65535`).
 */
export function validatePreviewTargetUrl(rawUrl: string): ValidatedPreviewTarget {
  if (typeof rawUrl !== "string") {
    throw new PreviewSecurityError("invalid_url", "Preview URL must be a string.");
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_PREVIEW_URL_CHARS) {
    throw new PreviewSecurityError("invalid_url", "Preview URL is empty or exceeds maximum length.");
  }
  if (/[\x00-\x1f\x7f\s]/.test(trimmed)) {
    throw new PreviewSecurityError("invalid_url", "Preview URL must not contain whitespace or control characters.");
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new PreviewSecurityError("invalid_url", "Preview URL is malformed.");
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new PreviewSecurityError(
      "blocked_protocol",
      `Preview protocol "${parsed.protocol}" is denied. Only https: or loopback dev servers are allowed.`,
    );
  }

  if (parsed.username || parsed.password) {
    throw new PreviewSecurityError("blocked_credentials", "Preview URL must not contain embedded credentials.");
  }

  const rawHost = extractRawAuthorityHost(trimmed);
  const hostLower = parsed.hostname.toLowerCase();
  if (!hostLower || !rawHost) {
    throw new PreviewSecurityError("invalid_url", "Preview URL must specify a valid hostname.");
  }

  // Reject obfuscated numeric IP notations (hex, octal, integer shorthand) unless literally 127.0.0.1.
  if (
    rawHost !== "127.0.0.1" &&
    !rawHost.startsWith("[") &&
    OBFUSCATED_NUMERIC_HOST_RE.test(rawHost) &&
    !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(rawHost)
  ) {
    throw new PreviewSecurityError("blocked_host", `Obfuscated IP host "${rawHost}" is denied.`);
  }

  // Explicit loopback dev-server branch: 127.0.0.1, localhost, or [::1] with explicit port 1024..65535.
  if (LOOPBACK_HOSTS.has(hostLower)) {
    if (!parsed.port) {
      throw new PreviewSecurityError(
        "blocked_port",
        "Loopback preview targets require an explicit unprivileged dev-server port (1024-65535).",
      );
    }
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1024 || portNum > 65535) {
      throw new PreviewSecurityError(
        "blocked_port",
        `Loopback preview port ${parsed.port} is outside the allowed dev-server range (1024-65535).`,
      );
    }
    return Object.freeze({
      url: parsed.toString(),
      origin: parsed.origin,
      hostname: hostLower,
      port: portNum,
      protocol: parsed.protocol,
      targetClass: "loopback_dev",
    });
  }

  // All non-loopback targets MUST be public HTTPS on default port 443.
  if (parsed.protocol !== "https:") {
    throw new PreviewSecurityError("blocked_protocol", "Non-loopback preview targets require https:.");
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    throw new PreviewSecurityError(
      "blocked_port",
      `Public HTTPS preview targets may only use port 443 (got ${parsed.port}).`,
    );
  }
  if (
    FORBIDDEN_HOSTNAMES.has(hostLower) ||
    hostLower.endsWith(".local") ||
    hostLower.endsWith(INTERNAL_TLD_SUFFIX) ||
    hostLower.endsWith(".localhost") ||
    hostLower.endsWith(".arpa") ||
    hostLower.endsWith(".home.arpa")
  ) {
    throw new PreviewSecurityError("blocked_host", `Preview target host "${hostLower}" is denied.`);
  }

  const bareHost = hostLower.replace(/^\[|\]$/g, "");
  if (isIP(bareHost) !== 0) {
    if (isNonPublicIpAddress(bareHost)) {
      throw new PreviewSecurityError("blocked_host", `Non-public IP address "${bareHost}" is denied.`);
    }
  } else if (!hostLower.includes(".")) {
    throw new PreviewSecurityError("blocked_host", `Single-label intranet hostname "${hostLower}" is denied.`);
  }

  return Object.freeze({
    url: parsed.toString(),
    origin: parsed.origin,
    hostname: hostLower,
    port: 443,
    protocol: "https:",
    targetClass: "public_https",
  });
}

/**
 * Verify DNS resolution AT CONNECTION TIME for preview targets so hostnames resolving
 * to loopback, RFC1918, CGNAT, link-local, or cloud metadata IPs fail closed, and return
 * the exact resolved IP(s) to dial directly (eliminating Chromium DNS rebinding).
 */
export async function verifyPreviewTargetWithDns(
  rawUrl: string,
  dnsResolver?: PreviewDnsResolver | null,
): Promise<ValidatedPreviewTarget & { readonly resolvedIps: readonly string[] }> {
  const validated = validatePreviewTargetUrl(rawUrl);
  if (validated.targetClass === "loopback_dev") {
    const bareLoopback = validated.hostname.replace(/^\[|\]$/g, "");
    const ip = bareLoopback === "::1" ? "::1" : "127.0.0.1";
    return Object.freeze({ ...validated, resolvedIps: Object.freeze([ip]) });
  }
  const bareHost = validated.hostname.replace(/^\[|\]$/g, "");
  if (isIP(bareHost) !== 0) {
    return Object.freeze({ ...validated, resolvedIps: Object.freeze([bareHost]) });
  }
  const resolveFn: PreviewDnsResolver =
    dnsResolver ?? (async (host) => dnsLookup(host, { all: true, verbatim: true }));
  let records: readonly { readonly address: string; readonly family: number }[];
  try {
    records = await resolveFn(validated.hostname);
  } catch {
    throw new PreviewSecurityError("blocked_dns", `Failed to resolve preview host "${validated.hostname}".`);
  }
  if (!Array.isArray(records) || records.length === 0) {
    throw new PreviewSecurityError("blocked_dns", `No DNS records found for preview host "${validated.hostname}".`);
  }
  const ips: string[] = [];
  for (const record of records) {
    if (!record?.address || isNonPublicIpAddress(record.address)) {
      throw new PreviewSecurityError(
        "blocked_dns",
        `Preview host "${validated.hostname}" resolved to a non-public IP address.`,
      );
    }
    ips.push(record.address);
  }
  return Object.freeze({ ...validated, resolvedIps: Object.freeze(ips) });
}

/**
 * Build hardened Electron WebPreferences for a Preview guest view.
 * Uses an ephemeral non-persistent partition (no `persist:` prefix) and ZERO preload script.
 */
export function createPreviewGuestWebPreferences(input: {
  readonly scope: PreviewTabScope;
  readonly tabId: string;
}): PreviewGuestWebPreferences {
  const scopeDigest = createHash("sha256")
    .update(`${input.scope.loginId}|${input.scope.workspaceId ?? ""}|${input.scope.viewGeneration}`, "utf8")
    .digest("hex")
    .slice(0, 16);
  const safeTabId = input.tabId.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 24) || "tab";
  return Object.freeze({
    contextIsolation: true,
    nodeIntegration: false,
    nodeIntegrationInWorker: false,
    nodeIntegrationInSubFrames: false,
    sandbox: true,
    webSecurity: true,
    allowRunningInsecureContent: false,
    webviewTag: false,
    partition: `commonswarm-preview-${scopeDigest}-${safeTabId}`,
  });
}

/**
 * Strict Content-Security-Policy injected onto every response inside the isolated preview
 * guest partition. Enforces explicit `default-src`, `connect-src`, `frame-src 'none'`,
 * `child-src 'none'`, `object-src 'none'`, and `frame-ancestors 'none'`.
 */
export function buildPreviewGuestCsp(
  pinnedTarget: PreviewTargetClass | Pick<ValidatedPreviewTarget, "targetClass" | "origin">,
): string {
  const targetClass = typeof pinnedTarget === "string" ? pinnedTarget : pinnedTarget.targetClass;
  if (targetClass === "public_https") {
    return [
      "default-src https:",
      "script-src https: 'unsafe-inline'",
      "style-src https: 'unsafe-inline'",
      "img-src https: data: blob:",
      "font-src https: data:",
      "connect-src https:",
      "media-src https: blob:",
      "frame-src 'none'",
      "child-src 'none'",
      "worker-src 'self' blob:",
      "object-src 'none'",
      "base-uri 'self'",
      "frame-ancestors 'none'",
      "upgrade-insecure-requests",
    ].join("; ");
  }
  const origin = typeof pinnedTarget === "string" ? "'self'" : pinnedTarget.origin;
  const wsOrigin =
    origin.startsWith("https://")
      ? `wss://${origin.slice("https://".length)}`
      : origin.startsWith("http://")
        ? `ws://${origin.slice("http://".length)}`
        : "'none'";
  return [
    `default-src ${origin}`,
    `script-src ${origin} 'unsafe-inline' 'unsafe-eval'`,
    `style-src ${origin} 'unsafe-inline'`,
    `img-src ${origin} data: blob:`,
    `font-src ${origin} data:`,
    `connect-src ${origin} ${wsOrigin}`,
    `media-src ${origin} blob:`,
    "frame-src 'none'",
    "child-src 'none'",
    `worker-src ${origin} blob:`,
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

/**
 * Check whether an in-guest top-level navigation or redirect is permitted for `pinnedTarget`.
 */
export function isAllowedPreviewGuestNavigation(
  candidateUrl: string,
  pinnedTarget: Pick<ValidatedPreviewTarget, "targetClass" | "origin">,
): boolean {
  try {
    const validated = validatePreviewTargetUrl(candidateUrl);
    return validated.targetClass === pinnedTarget.targetClass && validated.origin === pinnedTarget.origin;
  } catch {
    return false;
  }
}

/**
 * Check whether a subresource or main-frame HTTP(S) URL is permitted under the tab's
 * explicit destination grant (`public_https` allows only public `https:` targets;
 * `loopback_dev` allows ONLY its exact granted loopback origin).
 */
export function isAllowedPreviewRequestForTab(
  candidateUrl: string,
  pinnedTarget: Pick<ValidatedPreviewTarget, "targetClass" | "origin">,
): boolean {
  try {
    const validated = validatePreviewTargetUrl(candidateUrl);
    if (pinnedTarget.targetClass === "public_https") {
      return validated.targetClass === "public_https";
    }
    return validated.targetClass === "loopback_dev" && validated.origin === pinnedTarget.origin;
  } catch {
    return false;
  }
}

/**
 * Check whether a WebSocket URL (`ws:`/`wss:`) is permitted under the tab's explicit
 * destination grant.
 * - Public preview tabs (`public_https`) DENY ALL WebSockets (both `ws:` and `wss:`,
 *   including same-host `wss:443`) because Chromium WebSockets bypass `protocol.handle`
 *   and would otherwise perform an unpinned DNS resolution before TLS validation.
 * - Explicit loopback dev-server tabs (`loopback_dev`) allow `ws:`/`wss:` strictly to
 *   their exact granted loopback host and unprivileged port (e.g. local HMR).
 */
export function isAllowedPreviewWebSocketForTab(
  candidateUrl: string,
  pinnedTarget: Pick<ValidatedPreviewTarget, "targetClass" | "origin" | "hostname" | "port">,
): boolean {
  if (pinnedTarget.targetClass !== "loopback_dev") {
    return false;
  }
  try {
    const parsed = new URL(candidateUrl);
    if (parsed.username || parsed.password) return false;
    if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") return false;
    const mappedUrl = `${parsed.protocol === "wss:" ? "https:" : "http:"}//${parsed.host}${parsed.pathname}${parsed.search}`;
    const validated = validatePreviewTargetUrl(mappedUrl);
    return (
      validated.targetClass === "loopback_dev" &&
      validated.hostname === pinnedTarget.hostname &&
      validated.port === pinnedTarget.port
    );
  } catch {
    return false;
  }
}

/**
 * Connection-time default pinned-IP transport.
 * Connects strictly to `req.target.resolvedIps[0]` (no second DNS lookup) and enforces
 * verified TLS (`servername` SNI + `rejectUnauthorized: true`) for every `https:` request.
 */
export function defaultPinnedPreviewTransport(
  req: PreviewPinnedHttpRequest,
): Promise<PreviewPinnedHttpResponse> {
  return new Promise<PreviewPinnedHttpResponse>((resolveRes, rejectRes) => {
    const parsed = new URL(req.target.url);
    const verifiedIp = req.target.resolvedIps[0];
    if (!verifiedIp) {
      rejectRes(new PreviewSecurityError("blocked_dns", "Missing verified IP for preview connection."));
      return;
    }
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lower = k.toLowerCase();
      if (HOP_BY_HOP_HEADERS.has(lower)) continue;
      headers[lower] = v;
    }
    headers.host = parsed.host;
    if (req.body && req.body.byteLength > 0) {
      headers["content-length"] = String(req.body.byteLength);
    }

    const requestOptions: https.RequestOptions = {
      host: verifiedIp,
      port: req.target.port,
      path: `${parsed.pathname}${parsed.search}`,
      method: req.method,
      headers,
      timeout: req.timeoutMs,
      ...(req.target.protocol === "https:"
        ? {
            servername: req.target.hostname.replace(/^\[|\]$/g, ""),
            rejectUnauthorized: true,
          }
        : {}),
    };

    const transportMod = req.target.protocol === "https:" ? https : http;
    const outReq = transportMod.request(requestOptions, (res) => {
      const chunks: Buffer[] = [];
      let total = 0;
      res.on("data", (chunk: Buffer) => {
        total += chunk.byteLength;
        if (total > req.maxResponseBytes) {
          outReq.destroy();
          rejectRes(new PreviewSecurityError("response_too_large", "Preview response exceeded byte limit."));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => {
        const outHeaders: Record<string, string | readonly string[]> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          outHeaders[k.toLowerCase()] = v;
        }
        resolveRes({
          status: res.statusCode ?? 502,
          headers: outHeaders,
          body: Buffer.concat(chunks),
        });
      });
      res.on("error", rejectRes);
    });

    outReq.on("timeout", () => {
      outReq.destroy(new Error("Preview upstream connection timed out."));
    });
    outReq.on("error", rejectRes);
    if (req.body && req.body.byteLength > 0) {
      outReq.write(req.body);
    }
    outReq.end();
  });
}

function readRequestHeaders(raw: PreviewProtocolRequestLike["headers"]): Record<string, string> {
  const out: Record<string, string> = {};
  if (!raw) return out;
  if (typeof (raw as { forEach?: unknown }).forEach === "function") {
    (raw as { forEach: (cb: (value: string, key: string) => void) => void }).forEach((value, key) => {
      out[key.toLowerCase()] = value;
    });
  } else if (typeof (raw as { entries?: unknown }).entries === "function") {
    for (const [key, value] of (raw as { entries: () => Iterable<[string, string]> }).entries()) {
      out[key.toLowerCase()] = value;
    }
  } else {
    for (const [key, value] of Object.entries(raw as Record<string, string>)) {
      if (typeof value === "string") {
        out[key.toLowerCase()] = value;
      }
    }
  }
  return out;
}

/**
 * Connection-time handler for `session.protocol.handle("https" | "http", ...)`.
 * Re-validates destination policy and DNS on the initial request AND every redirect hop
 * before dialing the exact DNS-verified IP over verified TLS.
 */
export async function fetchPinnedPreviewResource(
  request: PreviewProtocolRequestLike,
  getPinnedTarget: () => Pick<ValidatedPreviewTarget, "targetClass" | "origin" | "hostname" | "port">,
  options: {
    readonly dnsResolver?: PreviewDnsResolver | null;
    readonly transport?: PreviewPinnedTransportFn | null;
    readonly timeoutMs?: number;
    readonly maxResponseBytes?: number;
  } = {},
): Promise<Response> {
  const transport = options.transport ?? defaultPinnedPreviewTransport;
  const timeoutMs = options.timeoutMs ?? DEFAULT_PREVIEW_TIMEOUT_MS;
  const maxResponseBytes = options.maxResponseBytes ?? MAX_PREVIEW_RESPONSE_BYTES;
  const pinnedTarget = getPinnedTarget();

  let currentUrl = request.url;
  let currentMethod = (request.method ?? "GET").toUpperCase();
  let currentHeaders = readRequestHeaders(request.headers);
  let currentBody: Buffer | null = null;
  if (currentMethod !== "GET" && currentMethod !== "HEAD" && typeof request.arrayBuffer === "function") {
    try {
      const ab = await request.arrayBuffer();
      if (ab.byteLength > 0) {
        currentBody = Buffer.from(ab);
      }
    } catch {
      currentBody = null;
    }
  }

  try {
    for (let redirectCount = 0; redirectCount <= MAX_PREVIEW_REDIRECTS; redirectCount += 1) {
      if (!isAllowedPreviewRequestForTab(currentUrl, pinnedTarget)) {
        throw new PreviewSecurityError(
          "blocked_host",
          `Preview request to "${currentUrl}" is denied by active tab destination policy.`,
        );
      }
      const verified = await verifyPreviewTargetWithDns(currentUrl, options.dnsResolver);
      if (pinnedTarget.targetClass === "public_https" && verified.targetClass !== "public_https") {
        throw new PreviewSecurityError("blocked_host", "Public preview tab cannot connect to loopback targets.");
      }
      if (
        pinnedTarget.targetClass === "loopback_dev" &&
        (verified.targetClass !== "loopback_dev" || verified.origin !== pinnedTarget.origin)
      ) {
        throw new PreviewSecurityError("blocked_host", "Loopback preview tab can only connect to its granted origin.");
      }

      const upstream = await transport({
        target: verified,
        method: currentMethod,
        headers: currentHeaders,
        body: currentBody,
        timeoutMs,
        maxResponseBytes,
      });

      if (REDIRECT_STATUSES.has(upstream.status)) {
        const rawLoc = upstream.headers.location;
        const location = Array.isArray(rawLoc) ? rawLoc[0] : rawLoc;
        if (!location) {
          throw new PreviewSecurityError("blocked_redirect", "Redirect response missing Location header.");
        }
        if (redirectCount >= MAX_PREVIEW_REDIRECTS) {
          throw new PreviewSecurityError("blocked_redirect", "Preview exceeded maximum redirect hops.");
        }
        const nextUrl = new URL(location, currentUrl).toString();
        if (!isAllowedPreviewRequestForTab(nextUrl, pinnedTarget)) {
          throw new PreviewSecurityError(
            "blocked_redirect",
            "Preview redirect target is denied by destination policy.",
          );
        }
        const nextOrigin = new URL(nextUrl).origin;
        if (nextOrigin !== verified.origin) {
          const stripped: Record<string, string> = {};
          for (const [k, v] of Object.entries(currentHeaders)) {
            const lower = k.toLowerCase();
            if (lower === "authorization" || lower === "cookie") continue;
            stripped[lower] = v;
          }
          currentHeaders = stripped;
        }
        if (upstream.status === 303 || ((upstream.status === 301 || upstream.status === 302) && currentMethod === "POST")) {
          currentMethod = "GET";
          currentBody = null;
        }
        currentUrl = nextUrl;
        continue;
      }

      const responseHeaders = new Headers();
      for (const [key, value] of Object.entries(upstream.headers)) {
        const lower = key.toLowerCase();
        if (HOP_BY_HOP_HEADERS.has(lower)) continue;
        if (Array.isArray(value)) {
          for (const item of value) responseHeaders.append(key, item);
        } else if (typeof value === "string") {
          responseHeaders.set(key, value);
        }
      }
      responseHeaders.set("x-content-type-options", "nosniff");
      responseHeaders.set("referrer-policy", "no-referrer");
      responseHeaders.append("content-security-policy", buildPreviewGuestCsp(pinnedTarget));

      return new Response(new Uint8Array(upstream.body), {
        status: upstream.status,
        headers: responseHeaders,
      });
    }

    throw new PreviewSecurityError("blocked_redirect", "Preview exceeded maximum redirect hops.");
  } catch (err) {
    if (err instanceof PreviewSecurityError) {
      return new Response(err.message, {
        status: 403,
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer",
        },
      });
    }
    return new Response(err instanceof Error ? err.message : "Preview connection failed.", {
      status: 502,
      headers: {
        "content-type": "text/plain; charset=utf-8",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
      },
    });
  }
}

export interface InstallPreviewGuestGuardsOptions {
  readonly dnsResolver?: PreviewDnsResolver | null;
  readonly transport?: PreviewPinnedTransportFn | null;
}

/**
 * Install connection-time protocol interception (`https:` and `http:` via pinned-IP verified
 * TLS), `onBeforeRequest` WebSocket/scheme blocking, strict CSP response headers, popup
 * denial, navigation/redirect guards, deny-all web permissions, and download cancellation.
 */
export function installPreviewGuestGuards(
  webContents: PreviewGuestWebContentsLike,
  getPinnedTarget: () => Pick<ValidatedPreviewTarget, "targetClass" | "origin" | "hostname" | "port">,
  options: InstallPreviewGuestGuardsOptions = {},
): void {
  webContents.setWindowOpenHandler(() => ({ action: "deny" }));

  const enforceNavigation = (event: { preventDefault(): void }, url: string) => {
    if (!isAllowedPreviewGuestNavigation(url, getPinnedTarget())) {
      event.preventDefault();
    }
  };
  webContents.on("will-navigate", enforceNavigation);
  webContents.on("will-redirect", enforceNavigation);

  const guestSession = webContents.session;
  if (guestSession) {
    // 1. Connection-time enforcement for ALL http:/https: main-frame, subresource, and redirect requests.
    if (guestSession.protocol && typeof guestSession.protocol.handle === "function") {
      const handleScheme = (request: PreviewProtocolRequestLike) =>
        fetchPinnedPreviewResource(request, getPinnedTarget, {
          dnsResolver: options.dnsResolver,
          transport: options.transport,
        });
      guestSession.protocol.handle("https", handleScheme);
      guestSession.protocol.handle("http", handleScheme);
    }

    // 2. Block disallowed ws:/wss:, file:, data: navigations, and non-granted http:/https: before sockets open.
    guestSession.webRequest?.onBeforeRequest?.((details, callback) => {
      const target = getPinnedTarget();
      const raw = details.url;
      let scheme = "";
      try {
        scheme = new URL(raw).protocol;
      } catch {
        callback({ cancel: true });
        return;
      }
      if (scheme === "http:" || scheme === "https:") {
        callback({ cancel: !isAllowedPreviewRequestForTab(raw, target) });
        return;
      }
      if (scheme === "ws:" || scheme === "wss:") {
        callback({ cancel: !isAllowedPreviewWebSocketForTab(raw, target) });
        return;
      }
      if (scheme === "data:" || scheme === "blob:") {
        // Allow data:/blob: for subresource media/images only; block top-level or subframe navigations.
        const rt = (details.resourceType ?? "").toLowerCase();
        callback({ cancel: rt === "mainframe" || rt === "subframe" || rt === "object" });
        return;
      }
      if (raw === "about:blank") {
        callback({ cancel: false });
        return;
      }
      callback({ cancel: true });
    });

    // 3. Deny all OS/browser permissions and downloads in preview guest partition.
    guestSession.setPermissionRequestHandler?.((_wc, _permission, callback) => {
      callback(false);
    });
    guestSession.setPermissionCheckHandler?.(() => false);
    guestSession.on?.("will-download", (_event, item) => {
      item.cancel();
    });

    // 4. Inject strict CSP + nosniff + no-referrer onto every response header set.
    guestSession.webRequest?.onHeadersReceived((details, callback) => {
      const headers = { ...(details.responseHeaders ?? {}) };
      const target = getPinnedTarget();
      headers["X-Content-Type-Options"] = ["nosniff"];
      headers["Referrer-Policy"] = ["no-referrer"];
      const existingCspKey = Object.keys(headers).find((k) => k.toLowerCase() === "content-security-policy");
      const guardCsp = buildPreviewGuestCsp(target);
      if (existingCspKey) {
        headers[existingCspKey] = [...(headers[existingCspKey] ?? []), guardCsp];
      } else {
        headers["Content-Security-Policy"] = [guardCsp];
      }
      callback({ responseHeaders: headers });
    });
  }
}

function sameScope(a: PreviewTabScope, b: PreviewTabScope): boolean {
  return a.loginId === b.loginId && a.workspaceId === b.workspaceId && a.viewGeneration === b.viewGeneration;
}

function normalizeBounds(raw: PreviewBounds | null | undefined): PreviewBounds | null {
  if (!raw) return null;
  const x = Math.max(0, Math.floor(raw.x));
  const y = Math.max(0, Math.floor(raw.y));
  const width = Math.max(0, Math.min(8192, Math.floor(raw.width)));
  const height = Math.max(0, Math.min(8192, Math.floor(raw.height)));
  return Object.freeze({ x, y, width, height });
}

interface InternalPreviewTab {
  readonly tabId: string;
  readonly threadId: string;
  readonly scope: PreviewTabScope;
  target: ValidatedPreviewTarget;
  title: string;
  status: "loading" | "ready" | "error";
  errorMessage: string | null;
  bounds: PreviewBounds | null;
  readonly createdAtMs: number;
  readonly webPreferences: PreviewGuestWebPreferences;
  readonly guestView: PreviewGuestViewLike | null;
}

export interface DesktopPreviewManagerOptions {
  readonly dnsResolver?: PreviewDnsResolver | null;
  readonly pinnedTransport?: PreviewPinnedTransportFn | null;
  readonly createGuestView?: (input: {
    readonly tabId: string;
    readonly threadId: string;
    readonly webPreferences: PreviewGuestWebPreferences;
  }) => PreviewGuestViewLike | null;
  readonly nowMs?: () => number;
}

/**
 * Main-process Preview Panel tab lifecycle manager with strict scope fencing,
 * connection-time pinned-IP policy enforcement, and automatic teardown on account
 * switch, workspace switch, sign-out, or thread close.
 */
export class DesktopPreviewManager {
  private readonly tabs = new Map<string, InternalPreviewTab>();
  private readonly dnsResolver: PreviewDnsResolver | null;
  private readonly pinnedTransport: PreviewPinnedTransportFn | null;
  private readonly createGuestView: DesktopPreviewManagerOptions["createGuestView"] | null;
  private readonly nowMs: () => number;

  constructor(options: DesktopPreviewManagerOptions = {}) {
    this.dnsResolver = options.dnsResolver ?? null;
    this.pinnedTransport = options.pinnedTransport ?? null;
    this.createGuestView = options.createGuestView ?? null;
    this.nowMs = options.nowMs ?? (() => Date.now());
  }

  private toSummary(tab: InternalPreviewTab): PreviewTabSummary {
    return Object.freeze({
      tabId: tab.tabId,
      threadId: tab.threadId,
      url: tab.target.url,
      origin: tab.target.origin,
      targetClass: tab.target.targetClass,
      title: tab.title,
      status: tab.status,
      errorMessage: tab.errorMessage,
      bounds: tab.bounds,
      createdAtMs: tab.createdAtMs,
    });
  }

  listTabs(scope: PreviewTabScope, threadId?: string): readonly PreviewTabSummary[] {
    const out: PreviewTabSummary[] = [];
    for (const tab of this.tabs.values()) {
      if (!sameScope(tab.scope, scope)) continue;
      if (threadId && tab.threadId !== threadId) continue;
      out.push(this.toSummary(tab));
    }
    return Object.freeze(out);
  }

  getTabWebPreferences(tabId: string): PreviewGuestWebPreferences | null {
    return this.tabs.get(tabId)?.webPreferences ?? null;
  }

  async openTab(input: {
    readonly scope: PreviewTabScope;
    readonly threadId: string;
    readonly url: string;
    readonly title?: string;
    readonly bounds?: PreviewBounds | null;
  }): Promise<PreviewTabSummary> {
    if (this.tabs.size >= MAX_PREVIEW_TABS) {
      throw new PreviewSecurityError("tab_limit", `Maximum of ${MAX_PREVIEW_TABS} preview tabs reached.`);
    }
    const target = await verifyPreviewTargetWithDns(input.url, this.dnsResolver);
    const tabId = `prev_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const webPreferences = createPreviewGuestWebPreferences({ scope: input.scope, tabId });
    const bounds = normalizeBounds(input.bounds);

    const tab: InternalPreviewTab = {
      tabId,
      threadId: input.threadId,
      scope: Object.freeze({ ...input.scope }),
      target,
      title: (input.title?.trim() || target.hostname).slice(0, 160),
      status: "loading",
      errorMessage: null,
      bounds,
      createdAtMs: this.nowMs(),
      webPreferences,
      guestView: null,
    };

    if (this.createGuestView) {
      const guestView = this.createGuestView({ tabId, threadId: input.threadId, webPreferences });
      if (guestView) {
        (tab as { guestView: PreviewGuestViewLike | null }).guestView = guestView;
        installPreviewGuestGuards(guestView.webContents, () => tab.target, {
          dnsResolver: this.dnsResolver,
          transport: this.pinnedTransport,
        });
        guestView.webContents.on("did-finish-load", () => {
          tab.status = "ready";
          tab.errorMessage = null;
        });
        guestView.webContents.on("did-fail-load", (_ev, _code, desc) => {
          tab.status = "error";
          tab.errorMessage = desc || "Failed to load preview.";
        });
        if (bounds) {
          guestView.setBounds?.(bounds);
        }
        await guestView.webContents.loadURL(target.url);
        if (tab.status === "loading") {
          tab.status = "ready";
        }
      } else {
        tab.status = "ready";
      }
    } else {
      tab.status = "ready";
    }

    this.tabs.set(tabId, tab);
    return this.toSummary(tab);
  }

  async navigateTab(input: {
    readonly scope: PreviewTabScope;
    readonly tabId: string;
    readonly url: string;
  }): Promise<PreviewTabSummary> {
    const tab = this.tabs.get(input.tabId);
    if (!tab) {
      throw new PreviewSecurityError("tab_not_found", `Preview tab "${input.tabId}" was not found.`);
    }
    if (!sameScope(tab.scope, input.scope)) {
      throw new PreviewSecurityError("scope_mismatch", "Preview tab does not belong to the active workspace/account.");
    }
    const target = await verifyPreviewTargetWithDns(input.url, this.dnsResolver);
    tab.target = target;
    tab.title = target.hostname.slice(0, 160);
    tab.status = "loading";
    tab.errorMessage = null;
    if (tab.guestView) {
      await tab.guestView.webContents.loadURL(target.url);
    }
    if (tab.status === "loading") {
      tab.status = "ready";
    }
    return this.toSummary(tab);
  }

  reloadTab(input: { readonly scope: PreviewTabScope; readonly tabId: string }): PreviewTabSummary {
    const tab = this.tabs.get(input.tabId);
    if (!tab) {
      throw new PreviewSecurityError("tab_not_found", `Preview tab "${input.tabId}" was not found.`);
    }
    if (!sameScope(tab.scope, input.scope)) {
      throw new PreviewSecurityError("scope_mismatch", "Preview tab does not belong to the active workspace/account.");
    }
    tab.guestView?.webContents.reload?.();
    return this.toSummary(tab);
  }

  setTabBounds(input: {
    readonly scope: PreviewTabScope;
    readonly tabId: string;
    readonly bounds: PreviewBounds;
  }): PreviewTabSummary {
    const tab = this.tabs.get(input.tabId);
    if (!tab) {
      throw new PreviewSecurityError("tab_not_found", `Preview tab "${input.tabId}" was not found.`);
    }
    if (!sameScope(tab.scope, input.scope)) {
      throw new PreviewSecurityError("scope_mismatch", "Preview tab does not belong to the active workspace/account.");
    }
    tab.bounds = normalizeBounds(input.bounds);
    if (tab.bounds) {
      tab.guestView?.setBounds?.(tab.bounds);
    }
    return this.toSummary(tab);
  }

  private async destroyInternalTab(tab: InternalPreviewTab): Promise<void> {
    this.tabs.delete(tab.tabId);
    const guestSession = tab.guestView?.webContents.session;
    try {
      guestSession?.protocol?.unhandle?.("https");
      guestSession?.protocol?.unhandle?.("http");
    } catch {
      // Ignore unhandle errors if scheme was not registered.
    }
    try {
      await Promise.allSettled([
        guestSession?.clearStorageData?.(),
        guestSession?.clearCache?.(),
      ]);
    } catch {
      // Best-effort partition cleanup.
    }
    try {
      tab.guestView?.destroy?.();
      if (!tab.guestView?.webContents.isDestroyed?.()) {
        tab.guestView?.webContents.destroy?.();
      }
    } catch {
      // Ignore already-destroyed views.
    }
  }

  async closeTab(input: { readonly scope: PreviewTabScope; readonly tabId: string }): Promise<boolean> {
    const tab = this.tabs.get(input.tabId);
    if (!tab) return false;
    if (!sameScope(tab.scope, input.scope)) {
      throw new PreviewSecurityError("scope_mismatch", "Preview tab does not belong to the active workspace/account.");
    }
    await this.destroyInternalTab(tab);
    return true;
  }

  async teardownThread(threadId: string, _reason = "thread_closed"): Promise<number> {
    const victims = [...this.tabs.values()].filter((t) => t.threadId === threadId);
    for (const victim of victims) {
      await this.destroyInternalTab(victim);
    }
    return victims.length;
  }

  async teardownAll(_reason = "context_changed"): Promise<number> {
    const victims = [...this.tabs.values()];
    for (const victim of victims) {
      await this.destroyInternalTab(victim);
    }
    return victims.length;
  }
}
