/**
 * Outbound HTTPS destination validation, DNS pinning, redirect hardening, and
 * bounded HTTP/SSE transport for CommonSwarm's MCP Gateway (Gates 5, 6, 7, 8).
 *
 * Security invariants:
 * - Outbound HTTPS with verified TLS (`rejectUnauthorized: true`) ONLY.
 * - Rejects userinfo, unapproved ports, and ALL nonpublic IPs (including
 *   loopback, RFC1918, CGNAT, link-local/metadata `169.254.169.254`, ULA,
 *   IPv4-mapped IPv6 `::ffff:a.b.c.d`, NAT64, 6to4, Teredo, multicast).
 * - Resolves and validates EVERY DNS address returned for the hostname, pins
 *   the actual TCP/TLS dial to a validated IP while preserving original TLS SNI
 *   (`servername`), and repeats full validation on every request and reconnect.
 * - Rejects redirects by default; when explicitly enabled, revalidates every
 *   hop, strips credentials (`Authorization`, `Cookie`, custom secret headers)
 *   on cross-origin redirects, and enforces issuer/resource origin binding.
 * - Bounds deadlines, redirect counts, response bytes, SSE queue depth, and
 *   per-connector concurrency; cancels outstanding work immediately on abort.
 */
import { lookup as dnsLookup } from "node:dns/promises";
import * as https from "node:https";
import { isIP } from "node:net";
import { McpGatewayError } from "./types.js";

export const DEFAULT_ALLOWED_HTTPS_PORTS: readonly number[] = Object.freeze([443]);
export const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
export const MAX_REQUEST_TIMEOUT_MS = 60_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
export const HARD_MAX_RESPONSE_BYTES = 10 * 1024 * 1024;
export const DEFAULT_MAX_REDIRECTS = 0;
export const HARD_MAX_REDIRECTS = 3;
export const DEFAULT_MAX_SSE_EVENTS = 1_000;
export const DEFAULT_MAX_SSE_BYTES = 2 * 1024 * 1024;
export const DEFAULT_MAX_CONCURRENCY = 4;

export interface ResolvedAddress {
  readonly address: string;
  readonly family: 4 | 6;
}

export type DnsResolverFn = (hostname: string) => Promise<readonly ResolvedAddress[]>;

export interface DestinationPolicy {
  readonly allowedPorts?: readonly number[];
  readonly dnsResolver?: DnsResolverFn;
}

const DEFAULT_DNS_RESOLVER: DnsResolverFn = async (hostname: string) => {
  const results = await dnsLookup(hostname, { all: true, verbatim: true });
  return results.map((entry) => ({
    address: entry.address,
    family: entry.family === 6 ? 6 : 4,
  }));
};

function parseIpv4Octets(ip: string): readonly [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

export function isPublicRoutableIpv4(ip: string): boolean {
  const octets = parseIpv4Octets(ip);
  if (!octets) return false;
  const [a, b, c] = octets;
  if (a === 0) return false; // 0.0.0.0/8 ("this network")
  if (a === 10) return false; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return false; // 100.64.0.0/10 CGNAT
  if (a === 127) return false; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return false; // 169.254.0.0/16 link-local & cloud metadata (169.254.169.254)
  if (a === 172 && b >= 16 && b <= 31) return false; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && c === 0) return false; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return false; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return false; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return false; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return false; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return false; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return false; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + broadcast
  return true;
}

function expandIpv6ToWords(rawIp: string): readonly number[] | null {
  const withoutZone = rawIp.includes("%") ? rawIp.slice(0, rawIp.indexOf("%")) : rawIp;
  const ip = withoutZone.toLowerCase();
  if (ip.includes(":::")) return null;

  // Handle dotted-quad tail (e.g., ::ffff:169.254.169.254 or ::127.0.0.1)
  let normalized = ip;
  const lastColon = ip.lastIndexOf(":");
  if (lastColon >= 0 && ip.slice(lastColon + 1).includes(".")) {
    const octets = parseIpv4Octets(ip.slice(lastColon + 1));
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    normalized = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = normalized.split("::");
  if (halves.length > 2) return null;

  const parseGroup = (segment: string): number[] | null => {
    if (segment === "") return [];
    const parts = segment.split(":");
    const out: number[] = [];
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      out.push(Number.parseInt(part, 16));
    }
    return out;
  };

  if (halves.length === 1) {
    const words = parseGroup(halves[0]!);
    return words && words.length === 8 ? words : null;
  }

  const left = parseGroup(halves[0]!);
  const right = parseGroup(halves[1]!);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function wordsToIpv4(w6: number, w7: number): string {
  return `${(w6 >> 8) & 0xff}.${w6 & 0xff}.${(w7 >> 8) & 0xff}.${w7 & 0xff}`;
}

export function isPublicRoutableIpv6(ip: string): boolean {
  if (ip.includes("%")) return false; // Zone IDs only appear on link-local/scoped addresses
  const words = expandIpv6ToWords(ip);
  if (!words || words.length !== 8) return false;
  const [w0, w1, w2, w3, w4, w5, w6, w7] = words as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];

  // Unspecified :: and loopback ::1
  const firstSixZero = w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0;
  if (firstSixZero && w6 === 0 && (w7 === 0 || w7 === 1)) return false;

  // IPv4-compatible ::a.b.c.d (deprecated; always treat embedded IPv4 conservatively and reject)
  if (firstSixZero) return false;

  // IPv4-mapped IPv6 ::ffff:0:0/96 -> validate embedded IPv4 AND reject private/loopback/metadata
  if (w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0xffff) {
    return isPublicRoutableIpv4(wordsToIpv4(w6, w7));
  }
  // IPv4-translated ::ffff:0:0:0/96
  if (w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0xffff && w5 === 0) {
    return false;
  }
  // Well-known NAT64 prefix 64:ff9b::/96 & local NAT64 64:ff9b:1::/48
  if (w0 === 0x0064 && w1 === 0xff9b) return false;
  // Discard-only 100::/64
  if (w0 === 0x0100 && w1 === 0 && w2 === 0 && w3 === 0) return false;
  // Teredo 2001:0000::/32
  if (w0 === 0x2001 && w1 === 0x0000) return false;
  // Benchmarking / ORCHID / Documentation 2001:db8::/32, 2001:2::/48, 2001:10::/28, 2001:20::/28
  if (w0 === 0x2001 && (w1 === 0x0db8 || w1 === 0x0002 || (w1 & 0xfff0) === 0x0010 || (w1 & 0xfff0) === 0x0020)) {
    return false;
  }
  // 6to4 2002::/16 (can embed private IPv4 in w1:w2)
  if (w0 === 0x2002) return false;
  // Unique Local Addresses fc00::/7 (fc00:: - fdff::)
  if ((w0 & 0xfe00) === 0xfc00) return false;
  // Link-local fe80::/10 and site-local fec0::/10
  if ((w0 & 0xffc0) === 0xfe80 || (w0 & 0xffc0) === 0xfec0) return false;
  // Multicast ff00::/8
  if ((w0 & 0xff00) === 0xff00) return false;

  // Require Global Unicast 2000::/3
  return (w0 & 0xe000) === 0x2000;
}

export function isPublicRoutableIp(address: string): boolean {
  const trimmed = address.trim();
  const family = isIP(trimmed);
  if (family === 4) return isPublicRoutableIpv4(trimmed);
  if (family === 6) return isPublicRoutableIpv6(trimmed);
  return false;
}

function stripIpv6Brackets(hostname: string): string {
  return hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  ["metadata", "google", "internal"].join("."),
  "metadata.goog",
  "instance-data",
  ["instance-data", "ec2", "internal"].join("."),
]);

/**
 * Parse and validate an outbound MCP HTTPS URL (Gate 5).
 * Rejects non-HTTPS schemes, userinfo, unapproved ports, local/metadata hostnames,
 * and nonpublic IP literals (including IPv4-mapped IPv6).
 */
export function parseStrictMcpHttpsUrl(
  rawUrl: string,
  policy?: Pick<DestinationPolicy, "allowedPorts">,
): URL {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0 || rawUrl.length > 4096) {
    throw new McpGatewayError("blocked_destination", "Outbound MCP URL must be a non-empty HTTPS URL.", 400);
  }
  if (/[\x00-\x1f\x7f\s]/.test(rawUrl)) {
    throw new McpGatewayError("blocked_destination", "Outbound MCP URL contains invalid whitespace or control characters.", 400);
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new McpGatewayError("blocked_destination", "Malformed outbound MCP URL.", 400);
  }
  if (parsed.protocol !== "https:") {
    throw new McpGatewayError("blocked_destination", `Outbound MCP destination must use https: (got ${parsed.protocol}).`, 403);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new McpGatewayError("blocked_destination", "Outbound MCP URL must not contain userinfo credentials.", 403);
  }
  const allowedPorts = policy?.allowedPorts ?? DEFAULT_ALLOWED_HTTPS_PORTS;
  const effectivePort = parsed.port === "" ? 443 : Number(parsed.port);
  if (!Number.isInteger(effectivePort) || !allowedPorts.includes(effectivePort)) {
    throw new McpGatewayError(
      "blocked_destination",
      `Outbound MCP destination port ${parsed.port || "443"} is not approved.`,
      403,
    );
  }

  const hostRaw = stripIpv6Brackets(parsed.hostname.toLowerCase());
  const hostNormalized = hostRaw.replace(/\.+$/, "");
  if (!hostNormalized) {
    throw new McpGatewayError("blocked_destination", "Outbound MCP URL has an empty hostname.", 403);
  }
  if (
    BLOCKED_HOSTNAMES.has(hostNormalized) ||
    hostNormalized.endsWith(".localhost") ||
    hostNormalized.endsWith(".local") ||
    hostNormalized.endsWith(["", "internal"].join(".")) ||
    hostNormalized.endsWith(".arpa")
  ) {
    throw new McpGatewayError(
      "blocked_destination",
      `Outbound MCP hostname "${hostNormalized}" is blocked.`,
      403,
    );
  }

  if (isIP(hostNormalized) !== 0) {
    if (!isPublicRoutableIp(hostNormalized)) {
      throw new McpGatewayError(
        "blocked_destination",
        `Outbound MCP IP literal "${hostNormalized}" is nonpublic and blocked.`,
        403,
      );
    }
  } else if (!hostNormalized.includes(".")) {
    throw new McpGatewayError(
      "blocked_destination",
      `Single-label hostname "${hostNormalized}" is blocked for outbound MCP HTTPS.`,
      403,
    );
  }

  return parsed;
}

export interface PinnedMcpDestination {
  readonly url: URL;
  readonly hostname: string;
  readonly port: number;
  readonly pinnedAddress: string;
  readonly pinnedFamily: 4 | 6;
  readonly allValidatedAddresses: readonly ResolvedAddress[];
}

/**
 * Resolve ALL DNS addresses for `rawUrl`, reject if ANY resolved address is nonpublic
 * (including mapped IPv6 and metadata ranges), and return a pinned address + original TLS SNI
 * hostname (Gate 6). Must be invoked on every request, redirect hop, and reconnect.
 */
export async function resolveAndPinMcpDestination(
  rawUrl: string,
  policy?: DestinationPolicy,
): Promise<PinnedMcpDestination> {
  const url = parseStrictMcpHttpsUrl(rawUrl, policy);
  const hostname = stripIpv6Brackets(url.hostname.toLowerCase());
  const port = url.port === "" ? 443 : Number(url.port);

  const ipFamily = isIP(hostname);
  if (ipFamily === 4 || ipFamily === 6) {
    if (!isPublicRoutableIp(hostname)) {
      throw new McpGatewayError("blocked_destination", `Resolved IP "${hostname}" is nonpublic.`, 403);
    }
    const resolved: ResolvedAddress = { address: hostname, family: ipFamily };
    return {
      url,
      hostname,
      port,
      pinnedAddress: hostname,
      pinnedFamily: ipFamily,
      allValidatedAddresses: Object.freeze([resolved]),
    };
  }

  const resolver = policy?.dnsResolver ?? DEFAULT_DNS_RESOLVER;
  let addresses: readonly ResolvedAddress[];
  try {
    addresses = await resolver(hostname);
  } catch {
    throw new McpGatewayError("blocked_destination", `DNS resolution failed for "${hostname}".`, 502);
  }
  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw new McpGatewayError("blocked_destination", `DNS resolution returned zero addresses for "${hostname}".`, 403);
  }

  const validated: ResolvedAddress[] = [];
  for (const entry of addresses) {
    const addr = typeof entry.address === "string" ? entry.address.trim() : "";
    const family = isIP(addr);
    if ((family !== 4 && family !== 6) || !isPublicRoutableIp(addr)) {
      throw new McpGatewayError(
        "blocked_destination",
        `DNS for "${hostname}" resolved to nonpublic address "${addr}"; refusing connection.`,
        403,
      );
    }
    validated.push({ address: addr, family });
  }

  return {
    url,
    hostname,
    port,
    pinnedAddress: validated[0]!.address,
    pinnedFamily: validated[0]!.family,
    allValidatedAddresses: Object.freeze(validated),
  };
}

const SENSITIVE_CROSS_ORIGIN_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "x-api-key",
  "x-auth-token",
]);

function stripCredentialsForCrossOrigin(
  headers: Readonly<Record<string, string>>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (SENSITIVE_CROSS_ORIGIN_HEADERS.has(lower) || lower.includes("token") || lower.includes("secret")) {
      continue;
    }
    out[k] = v;
  }
  return out;
}

export interface PinnedHttpsRequestOptions {
  readonly url: string;
  readonly method?: "GET" | "POST" | "DELETE";
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string | Uint8Array;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  /** Redirects are rejected by default (0). Explicit opt-in is capped at 3 hops. */
  readonly maxRedirects?: number;
  /** Optional origin binding enforced on initial URL AND every redirect hop (Gate 7). */
  readonly expectedOrigin?: string;
  readonly policy?: DestinationPolicy;
  readonly signal?: AbortSignal;
  /** Optional revalidation hook executed after DNS resolution immediately before transport dispatch. */
  readonly beforeTransport?: (destination: PinnedMcpDestination) => Promise<void> | void;
  /** Optional transport override for deterministic offline security testing (still executes full validation). */
  readonly transport?: PinnedHttpsTransportFn;
}

export interface PinnedHttpsResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
  readonly finalUrl: string;
  readonly pinnedAddress: string;
  readonly redirectCount: number;
}

export type PinnedHttpsTransportFn = (input: {
  readonly destination: PinnedMcpDestination;
  readonly method: "GET" | "POST" | "DELETE";
  readonly headers: Readonly<Record<string, string>>;
  readonly body?: string | Uint8Array;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
  readonly signal?: AbortSignal;
}) => Promise<{
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}>;

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export const defaultPinnedHttpsTransport: PinnedHttpsTransportFn = async (input) => {
  const { destination, method, headers, body, timeoutMs, maxResponseBytes, signal } = input;
  if (signal?.aborted) {
    throw new McpGatewayError("request_aborted", "Outbound MCP request aborted.", 499);
  }
  return await new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const finishError = (err: Error) => {
      if (settled) return;
      settled = true;
      req.destroy();
      rejectPromise(err);
    };

    const req = https.request(
      {
        protocol: "https:",
        hostname: destination.hostname,
        port: destination.port,
        path: `${destination.url.pathname}${destination.url.search}`,
        method,
        headers: { ...headers, host: destination.url.host },
        servername: destination.hostname,
        rejectUnauthorized: true,
        // Pin the TCP dial strictly to the validated IP returned by resolveAndPinMcpDestination.
        lookup: (_host, opts, callback) => {
          const allRequested = typeof opts === "object" && opts !== null && opts.all === true;
          if (allRequested) {
            callback(null, [{ address: destination.pinnedAddress, family: destination.pinnedFamily }]);
          } else {
            callback(null, destination.pinnedAddress, destination.pinnedFamily);
          }
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on("data", (chunk: Buffer) => {
          totalBytes += chunk.byteLength;
          if (totalBytes > maxResponseBytes) {
            res.destroy();
            finishError(
              new McpGatewayError(
                "response_too_large",
                `Outbound MCP response exceeded ${maxResponseBytes}-byte bound.`,
                502,
              ),
            );
            return;
          }
          chunks.push(chunk);
        });
        res.on("error", (err) => {
          finishError(new McpGatewayError("blocked_destination", err.message, 502));
        });
        res.on("end", () => {
          if (settled) return;
          settled = true;
          const outHeaders: Record<string, string> = {};
          for (const [k, v] of Object.entries(res.headers)) {
            if (typeof v === "string") outHeaders[k.toLowerCase()] = v;
            else if (Array.isArray(v)) outHeaders[k.toLowerCase()] = v.join(", ");
          }
          resolvePromise({
            status: res.statusCode ?? 0,
            headers: outHeaders,
            body: Buffer.concat(chunks),
          });
        });
      },
    );

    const timer = setTimeout(() => {
      finishError(new McpGatewayError("request_timeout", `Outbound MCP request timed out after ${timeoutMs}ms.`, 504));
    }, timeoutMs);
    timer.unref?.();

    const onAbort = () => {
      clearTimeout(timer);
      finishError(new McpGatewayError("request_aborted", "Outbound MCP request aborted.", 499));
    };
    signal?.addEventListener("abort", onAbort, { once: true });

    req.on("error", (err) => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      finishError(new McpGatewayError("blocked_destination", `Outbound HTTPS request failed: ${err.message}`, 502));
    });
    req.on("close", () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    });

    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
};

/**
 * Execute an outbound HTTPS request with mandatory DNS pinning, verified TLS,
 * strict redirect policy (default deny, hop-by-hop revalidation + cross-origin
 * credential stripping + origin binding), and bounded size/deadline enforcement.
 */
export async function pinnedHttpsRequest(options: PinnedHttpsRequestOptions): Promise<PinnedHttpsResponse> {
  const timeoutMs = Math.min(Math.max(500, options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS), MAX_REQUEST_TIMEOUT_MS);
  const maxResponseBytes = Math.min(
    Math.max(64, options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES),
    HARD_MAX_RESPONSE_BYTES,
  );
  const maxRedirects = Math.min(Math.max(0, options.maxRedirects ?? DEFAULT_MAX_REDIRECTS), HARD_MAX_REDIRECTS);
  const transport = options.transport ?? defaultPinnedHttpsTransport;

  let currentUrl = options.url;
  let currentMethod: "GET" | "POST" | "DELETE" = options.method ?? "GET";
  let currentHeaders: Record<string, string> = { ...(options.headers ?? {}) };
  let currentBody = options.body;
  let redirectCount = 0;

  while (true) {
    const destination = await resolveAndPinMcpDestination(currentUrl, options.policy);
    if (options.expectedOrigin !== undefined && destination.url.origin !== options.expectedOrigin) {
      throw new McpGatewayError(
        "oauth_issuer_mismatch",
        `Outbound MCP destination origin "${destination.url.origin}" does not match expected origin "${options.expectedOrigin}".`,
        403,
      );
    }
    if (options.signal?.aborted) {
      if (options.signal.reason instanceof McpGatewayError) {
        throw options.signal.reason;
      }
      throw new McpGatewayError("request_aborted", "Outbound MCP request aborted.", 499);
    }
    if (options.beforeTransport) {
      await options.beforeTransport(destination);
    }
    if (options.signal?.aborted) {
      if (options.signal.reason instanceof McpGatewayError) {
        throw options.signal.reason;
      }
      throw new McpGatewayError("request_aborted", "Outbound MCP request aborted.", 499);
    }

    const res = await transport({
      destination,
      method: currentMethod,
      headers: currentHeaders,
      ...(currentBody !== undefined ? { body: currentBody } : {}),
      timeoutMs,
      maxResponseBytes,
      ...(options.signal ? { signal: options.signal } : {}),
    });

    if (res.body.byteLength > maxResponseBytes) {
      throw new McpGatewayError(
        "response_too_large",
        `Outbound MCP response exceeded ${maxResponseBytes}-byte bound.`,
        502,
      );
    }

    if (!REDIRECT_STATUSES.has(res.status)) {
      return {
        status: res.status,
        headers: res.headers,
        body: res.body,
        finalUrl: destination.url.toString(),
        pinnedAddress: destination.pinnedAddress,
        redirectCount,
      };
    }

    if (maxRedirects === 0) {
      throw new McpGatewayError(
        "redirect_rejected",
        `Outbound MCP redirect (HTTP ${res.status}) is rejected by default.`,
        403,
      );
    }
    if (redirectCount >= maxRedirects) {
      throw new McpGatewayError(
        "redirect_limit_exceeded",
        `Outbound MCP redirect limit (${maxRedirects}) exceeded.`,
        403,
      );
    }

    const location = res.headers.location;
    if (!location) {
      throw new McpGatewayError("redirect_rejected", "Redirect response missing Location header.", 502);
    }
    let nextUrl: URL;
    try {
      nextUrl = new URL(location, destination.url);
    } catch {
      throw new McpGatewayError("redirect_rejected", "Redirect Location header is malformed.", 403);
    }
    // Validate next hop URL immediately before following.
    const validatedNext = parseStrictMcpHttpsUrl(nextUrl.toString(), options.policy);
    if (options.expectedOrigin !== undefined && validatedNext.origin !== options.expectedOrigin) {
      throw new McpGatewayError(
        "oauth_issuer_mismatch",
        `Redirect target origin "${validatedNext.origin}" violates issuer/resource binding "${options.expectedOrigin}".`,
        403,
      );
    }
    if (validatedNext.origin !== destination.url.origin) {
      currentHeaders = stripCredentialsForCrossOrigin(currentHeaders);
    }
    if (res.status === 303 || ((res.status === 301 || res.status === 302) && currentMethod === "POST")) {
      currentMethod = "GET";
      currentBody = undefined;
    }
    currentUrl = validatedNext.toString();
    redirectCount += 1;
  }
}

/**
 * Bounded per-connector concurrency & SSE queue guard (Gate 8).
 */
export class BoundedConnectorLimiter {
  private readonly maxConcurrent: number;
  private readonly maxSseEvents: number;
  private readonly maxSseBytes: number;
  private readonly active = new Map<string, Set<AbortController>>();

  constructor(options?: {
    readonly maxConcurrent?: number;
    readonly maxSseEvents?: number;
    readonly maxSseBytes?: number;
  }) {
    this.maxConcurrent = Math.max(1, options?.maxConcurrent ?? DEFAULT_MAX_CONCURRENCY);
    this.maxSseEvents = Math.max(1, options?.maxSseEvents ?? DEFAULT_MAX_SSE_EVENTS);
    this.maxSseBytes = Math.max(1024, options?.maxSseBytes ?? DEFAULT_MAX_SSE_BYTES);
  }

  acquire(connectorKey: string, externalSignal?: AbortSignal): {
    readonly controller: AbortController;
    readonly release: () => void;
  } {
    let set = this.active.get(connectorKey);
    if (!set) {
      set = new Set();
      this.active.set(connectorKey, set);
    }
    if (set.size >= this.maxConcurrent) {
      throw new McpGatewayError(
        "concurrency_limit_exceeded",
        `Connector "${connectorKey}" exceeded max concurrency (${this.maxConcurrent}).`,
        429,
      );
    }
    const controller = new AbortController();
    set.add(controller);

    const onExternalAbort = () => controller.abort(externalSignal?.reason ?? new Error("client_disconnected"));
    if (externalSignal) {
      if (externalSignal.aborted) {
        set.delete(controller);
        throw new McpGatewayError("request_aborted", "Caller disconnected before request started.", 499);
      }
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }

    const release = () => {
      externalSignal?.removeEventListener("abort", onExternalAbort);
      const bucket = this.active.get(connectorKey);
      if (bucket) {
        bucket.delete(controller);
        if (bucket.size === 0) this.active.delete(connectorKey);
      }
    };
    return { controller, release };
  }

  /** Cancel and fence all outstanding requests/streams matching a predicate. */
  abortMatching(predicate: (connectorKey: string) => boolean, reason = "grant_revoked"): number {
    let aborted = 0;
    for (const [key, controllers] of this.active.entries()) {
      if (!predicate(key)) continue;
      for (const ctrl of controllers) {
        if (!ctrl.signal.aborted) {
          ctrl.abort(new McpGatewayError("stream_fenced", `Stream fenced (${reason}).`, 403));
          aborted += 1;
        }
      }
      this.active.delete(key);
    }
    return aborted;
  }

  createBoundedSseQueue(): {
    readonly push: (eventData: string) => void;
    readonly drain: () => readonly string[];
    readonly size: () => number;
  } {
    const queue: string[] = [];
    let bytes = 0;
    return {
      push: (eventData: string) => {
        const len = Buffer.byteLength(eventData, "utf8");
        if (queue.length + 1 > this.maxSseEvents || bytes + len > this.maxSseBytes) {
          throw new McpGatewayError(
            "sse_queue_exceeded",
            `SSE queue exceeded limit (${this.maxSseEvents} events / ${this.maxSseBytes} bytes).`,
            502,
          );
        }
        queue.push(eventData);
        bytes += len;
      },
      drain: () => {
        const copy = [...queue];
        queue.length = 0;
        bytes = 0;
        return copy;
      },
      size: () => queue.length,
    };
  }
}
