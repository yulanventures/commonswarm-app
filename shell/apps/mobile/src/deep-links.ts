/**
 * Strict Universal Link / App Link / custom-scheme deep-link parser for CommonSwarm Mobile
 * (Milestone A3, blueprint §3.2 & §7).
 *
 * Security invariants:
 * - Allowlists ONLY `/auth/callback`, `/invite`, and `/app` routes on either the exact
 *   claimed HTTPS origin (`https://commonswarm.com`) or `commonswarm://`.
 * - Rejects cleartext `http://`, `javascript:`, `file:`, `data:`, embedded credentials,
 *   path traversal (`..`), untrusted origins, and unknown routes.
 * - Rejects forbidden secret query/fragment parameters (`access_token`, `refresh_token`,
 *   `provider_token`, `token_hash`, `apikey`, `authorization`, `code_verifier`, etc.)
 *   and strips any unknown query parameters before reaching app routes.
 */
import {
  MOBILE_CUSTOM_SCHEME,
  MOBILE_SURFACES,
  MOBILE_UNIVERSAL_LINK_ORIGIN,
  type MobileSurfaceId,
} from "./constants.ts";

export class MobileDeepLinkSecurityError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "MobileDeepLinkSecurityError";
    this.code = code;
  }
}

export type ParsedMobileDeepLink =
  | {
      readonly route: "auth-callback";
      readonly rawUrl: string;
      readonly callbackEndpoint: string;
      readonly transport: "claimed-https" | "custom-scheme";
    }
  | {
      readonly route: "invite";
      readonly inviteToken: string | null;
      readonly transport: "claimed-https" | "custom-scheme";
    }
  | {
      readonly route: "app";
      readonly workspaceId: string | null;
      readonly surface: MobileSurfaceId | null;
      readonly transport: "claimed-https" | "custom-scheme";
    };

export interface ParseMobileDeepLinkOptions {
  readonly universalLinkOrigin?: string;
  readonly customScheme?: string;
}

const MAX_DEEP_LINK_BYTES = 4096;
const INVITE_TOKEN_RE = /^[A-Za-z0-9._-]{8,128}$/;
const WORKSPACE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const SURFACE_SET = new Set<string>(MOBILE_SURFACES);
const FORBIDDEN_HASH_PARAMS = [
  "access_token",
  "refresh_token",
  "provider_token",
  "provider_refresh_token",
  "token_hash",
] as const;
const FORBIDDEN_CALLBACK_QUERY_PARAMS = [
  "token_hash",
  "access_token",
  "refresh_token",
  "provider_token",
  "provider_refresh_token",
  "apikey",
  "authorization",
  "code_verifier",
] as const;
const FORBIDDEN_ROUTE_QUERY_PARAMS = new Set<string>([
  ...FORBIDDEN_CALLBACK_QUERY_PARAMS,
  "code",
  "state",
  "type",
]);
const FORBIDDEN_CALLBACK_TYPES = new Set(["recovery", "email_change", "magiclink", "invite"]);

function normalizeHttpsOrigin(rawOrigin: string): string {
  const parsed = new URL(rawOrigin);
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
    throw new MobileDeepLinkSecurityError("invalid_universal_origin", "Universal link origin must be https:// without credentials.");
  }
  return parsed.origin;
}

function hasPathTraversal(rawUrl: string, pathname: string): boolean {
  const beforeQueryOrHash = rawUrl.split(/[?#]/, 1)[0] ?? rawUrl;
  const schemeIdx = beforeQueryOrHash.indexOf("://");
  const rawAfterAuthority = schemeIdx >= 0 ? beforeQueryOrHash.slice(schemeIdx + 3) : beforeQueryOrHash;
  const rawPathPart = rawAfterAuthority.includes("/") ? rawAfterAuthority.slice(rawAfterAuthority.indexOf("/")) : "";
  const decodedRawPath = decodeURIComponentSafe(rawPathPart);
  const decodedParsedPath = decodeURIComponentSafe(pathname);
  return (
    rawUrl.includes("\\") ||
    rawPathPart.includes("..") ||
    decodedRawPath.includes("..") ||
    decodedRawPath.includes("\\") ||
    decodedRawPath.includes("\0") ||
    pathname.includes("..") ||
    decodedParsedPath.includes("..") ||
    decodedParsedPath.includes("\\") ||
    decodedParsedPath.includes("\0")
  );
}

function decodeURIComponentSafe(input: string): string {
  try {
    return decodeURIComponent(input);
  } catch {
    throw new MobileDeepLinkSecurityError("malformed_deep_link", "Deep link contains malformed percent-encoding.");
  }
}

export function parseMobileDeepLink(
  rawUrl: string,
  options: ParseMobileDeepLinkOptions = {},
): ParsedMobileDeepLink {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    throw new MobileDeepLinkSecurityError("invalid_deep_link", "Deep link URL must be a non-empty string.");
  }
  if (new TextEncoder().encode(rawUrl).byteLength > MAX_DEEP_LINK_BYTES) {
    throw new MobileDeepLinkSecurityError("deep_link_too_large", "Deep link URL exceeds maximum allowed length.");
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new MobileDeepLinkSecurityError("malformed_deep_link", "Deep link is not a valid URL.");
  }

  if (parsed.username || parsed.password) {
    throw new MobileDeepLinkSecurityError("embedded_credentials", "Deep link URLs must not contain embedded credentials.");
  }

  const allowedHttpsOrigin = normalizeHttpsOrigin(options.universalLinkOrigin ?? MOBILE_UNIVERSAL_LINK_ORIGIN);
  const allowedScheme = `${(options.customScheme ?? MOBILE_CUSTOM_SCHEME).toLowerCase()}:`;

  let transport: "claimed-https" | "custom-scheme";
  let canonicalPath: string;
  let callbackEndpoint: string;

  if (parsed.protocol === "https:") {
    if (parsed.origin !== allowedHttpsOrigin) {
      throw new MobileDeepLinkSecurityError("untrusted_deep_link_origin", `Refused deep link from untrusted origin: ${parsed.origin}.`);
    }
    if (hasPathTraversal(rawUrl, parsed.pathname)) {
      throw new MobileDeepLinkSecurityError("path_traversal", "Refused deep link containing path traversal.");
    }
    transport = "claimed-https";
    canonicalPath = parsed.pathname.replace(/\/+$/, "") || "/";
    callbackEndpoint = `${parsed.origin}${canonicalPath}`;
  } else if (parsed.protocol === allowedScheme) {
    if (parsed.port) {
      throw new MobileDeepLinkSecurityError("invalid_deep_link", "Custom scheme deep link must not specify a port.");
    }
    const hostSegment = parsed.hostname.trim().toLowerCase();
    const restPath = parsed.pathname === "/" ? "" : parsed.pathname;
    if (!hostSegment) {
      throw new MobileDeepLinkSecurityError("disallowed_route", "Custom scheme deep link is missing route segment.");
    }
    if (hasPathTraversal(rawUrl, `/${hostSegment}${restPath}`)) {
      throw new MobileDeepLinkSecurityError("path_traversal", "Refused deep link containing path traversal.");
    }
    transport = "custom-scheme";
    canonicalPath = `/${hostSegment}${restPath}`.replace(/\/+$/, "");
    callbackEndpoint = `${allowedScheme}//${hostSegment}${restPath.replace(/\/+$/, "")}`;
  } else {
    throw new MobileDeepLinkSecurityError("disallowed_scheme", `Refused deep link with disallowed scheme: ${parsed.protocol}`);
  }

  // Route 1: /auth/callback
  if (canonicalPath === "/auth/callback") {
    const hashParams = new URLSearchParams(parsed.hash.replace(/^#/, ""));
    for (const forbidden of FORBIDDEN_HASH_PARAMS) {
      if (hashParams.has(forbidden)) {
        throw new MobileDeepLinkSecurityError("forbidden_bearer_fragment", `Refused forbidden bearer fragment parameter: ${forbidden}.`);
      }
    }
    for (const forbidden of FORBIDDEN_CALLBACK_QUERY_PARAMS) {
      if (parsed.searchParams.has(forbidden)) {
        throw new MobileDeepLinkSecurityError("forbidden_callback_param", `Refused forbidden callback query parameter: ${forbidden}.`);
      }
    }
    const callbackType =
      parsed.searchParams.get("type")?.trim().toLowerCase() ??
      hashParams.get("type")?.trim().toLowerCase();
    if (callbackType && FORBIDDEN_CALLBACK_TYPES.has(callbackType)) {
      throw new MobileDeepLinkSecurityError("forbidden_callback_type", `Refused forbidden callback type: ${callbackType}.`);
    }
    return Object.freeze({
      route: "auth-callback",
      rawUrl,
      callbackEndpoint,
      transport,
    });
  }

  // Non-callback routes MUST NOT carry URL fragments or arbitrary secret query parameters.
  if (parsed.hash && parsed.hash.length > 0) {
    throw new MobileDeepLinkSecurityError("forbidden_fragment", "URL fragments are refused on non-callback deep links.");
  }
  for (const key of parsed.searchParams.keys()) {
    if (FORBIDDEN_ROUTE_QUERY_PARAMS.has(key.toLowerCase())) {
      throw new MobileDeepLinkSecurityError("forbidden_query_secret", `Refused secret query parameter on deep link: ${key}.`);
    }
  }

  // Route 2: /invite or /invite/<token>
  if (canonicalPath === "/invite" || canonicalPath.startsWith("/invite/")) {
    const suffix = canonicalPath === "/invite" ? "" : canonicalPath.slice("/invite/".length);
    if (suffix.includes("/")) {
      throw new MobileDeepLinkSecurityError("disallowed_route", "Invite route accepts at most one token path segment.");
    }
    const queryToken = parsed.searchParams.get("token")?.trim() ?? "";
    const candidate = suffix || queryToken;
    if (candidate.length > 0 && !INVITE_TOKEN_RE.test(candidate)) {
      throw new MobileDeepLinkSecurityError("invalid_invite_token", "Invite deep link token failed format validation.");
    }
    return Object.freeze({
      route: "invite",
      inviteToken: candidate.length > 0 ? candidate : null,
      transport,
    });
  }

  // Route 3: /app (allowlisted workspace + surface params only; unknown params stripped).
  if (canonicalPath === "/app") {
    const rawWorkspace = parsed.searchParams.get("workspace")?.trim() ?? "";
    const workspaceId = rawWorkspace.length > 0 ? rawWorkspace : null;
    if (workspaceId !== null && !WORKSPACE_ID_RE.test(workspaceId)) {
      throw new MobileDeepLinkSecurityError("invalid_workspace_id", "App deep link workspace parameter is invalid.");
    }
    const rawSurface = parsed.searchParams.get("surface")?.trim().toLowerCase() ?? "";
    const surface = rawSurface.length > 0 && SURFACE_SET.has(rawSurface)
      ? (rawSurface as MobileSurfaceId)
      : null;
    return Object.freeze({
      route: "app",
      workspaceId,
      surface,
      transport,
    });
  }

  throw new MobileDeepLinkSecurityError("disallowed_route", `Deep link route is not allowlisted: ${canonicalPath}.`);
}
