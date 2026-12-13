/**
 * Mobile OAuth uses the system browser with S256 PKCE and defaults to
 * commonswarm://auth/callback. On iOS, opting into claimed HTTPS requires
 * Associated Domains and a live apple-app-site-association file.
 */
import type { PublicShellConfig } from "../../../packages/contracts/src/index.ts";
import {
  MOBILE_CLAIMED_HTTPS_CALLBACK_URL,
  MOBILE_CUSTOM_CALLBACK_URL,
} from "./constants.ts";

export type MobileAuthSessionResult =
  | { readonly type: "success"; readonly url: string }
  | { readonly type: "cancel" }
  | { readonly type: "dismiss" };

export interface MobileAuthSessionOptions {
  /** Passed to iOS ASWebAuthenticationSession; defaults to false unless caller opts into ephemeral session. */
  readonly preferEphemeralSession?: boolean;
}

export interface MobileWebBrowserPort {
  openAuthSessionAsync(
    authorizeUrl: string,
    redirectUrl: string,
    options?: MobileAuthSessionOptions,
  ): Promise<MobileAuthSessionResult>;
}

export interface MobileCallbackResolution {
  readonly mode: "claimed-https" | "custom-scheme";
  readonly callbackUrl: string;
}

export class MobileAuthSecurityError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "MobileAuthSecurityError";
    this.code = code;
  }
}

/**
 * security review Criterion #3:
 * Prefer claimed HTTPS Universal Links / App Links over custom URI schemes wherever supported.
 */
export function resolveMobileCallbackUrl(options: {
  readonly supportsClaimedHttpsLinks?: boolean;
  readonly claimedHttpsCallbackUrl?: string | null;
  readonly customCallbackUrl?: string;
} = {}): MobileCallbackResolution {
  const claimed = options.claimedHttpsCallbackUrl ?? MOBILE_CLAIMED_HTTPS_CALLBACK_URL;
  if (options.supportsClaimedHttpsLinks !== false && claimed) {
    const parsed = new URL(claimed);
    if (
      parsed.protocol !== "https:" ||
      parsed.username ||
      parsed.password ||
      parsed.pathname !== "/auth/callback"
    ) {
      throw new MobileAuthSecurityError(
        "invalid_claimed_callback",
        "Claimed mobile callback URL must be https://<origin>/auth/callback without credentials.",
      );
    }
    return Object.freeze({
      mode: "claimed-https",
      callbackUrl: `${parsed.origin}${parsed.pathname}`,
    });
  }
  const fallback = options.customCallbackUrl ?? MOBILE_CUSTOM_CALLBACK_URL;
  return Object.freeze({
    mode: "custom-scheme",
    callbackUrl: fallback,
  });
}

/**
 * Validate the GoTrue S256 PKCE authorize URL before launching ASWebAuthenticationSession / Custom Tabs.
 * Enforces ATS/HTTPS-only transport, exact configured API origin, `/auth/v1/authorize`, and S256 PKCE.
 */
export function validateMobileAuthorizeUrl(
  rawUrl: string,
  config: PublicShellConfig,
  options: {
    readonly allowLocalhostHttp?: boolean;
    readonly expected?: { readonly callbackUrl: string; readonly state: string };
  } = {},
): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new MobileAuthSecurityError("invalid_authorize_url", "Authorize URL is malformed.");
  }
  const apiOrigin = new URL(config.apiUrl).origin;
  const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
  if (parsed.protocol !== "https:" && !(options.allowLocalhostHttp && parsed.protocol === "http:" && isLoopback)) {
    throw new MobileAuthSecurityError("insecure_authorize_url", "Mobile OAuth authorize URL must use https://.");
  }
  if (parsed.username || parsed.password) {
    throw new MobileAuthSecurityError("invalid_authorize_url", "Authorize URL must not contain embedded credentials.");
  }
  if (parsed.origin !== apiOrigin || parsed.pathname !== "/auth/v1/authorize") {
    throw new MobileAuthSecurityError(
      "untrusted_authorize_origin",
      "Mobile OAuth authorize URL must target the configured apiUrl /auth/v1/authorize endpoint.",
    );
  }
  const methods = parsed.searchParams.getAll("code_challenge_method");
  const challenges = parsed.searchParams.getAll("code_challenge");
  if (
    methods.length !== 1 || methods[0]?.toLowerCase() !== "s256" ||
    challenges.length !== 1 || !/^[A-Za-z0-9_-]{43,128}$/.test(challenges[0] ?? "")
  ) {
    throw new MobileAuthSecurityError("missing_pkce_params", "Mobile OAuth requires a valid S256 PKCE challenge.");
  }

  // GoTrue returns the client state inside redirect_to alongside the authorization code.
  const targets = parsed.searchParams.getAll("redirect_to");
  let redirect: URL;
  try {
    redirect = new URL(targets[0] ?? "");
  } catch {
    throw new MobileAuthSecurityError("invalid_redirect_to", "Mobile OAuth requires a valid redirect_to URL.");
  }
  const states = redirect.searchParams.getAll("state");
  if (targets.length !== 1 || states.length !== 1 || !states[0] || redirect.username || redirect.password) {
    throw new MobileAuthSecurityError("invalid_redirect_to", "Mobile OAuth requires one callback with a non-empty state and no credentials.");
  }
  if (options.expected) {
    const callbackUrl = redirect.protocol === "https:" || redirect.protocol === "http:"
      ? `${redirect.origin}${redirect.pathname}`
      : `${redirect.protocol}//${redirect.host.toLowerCase()}${redirect.pathname}`;
    if (
      callbackUrl !== options.expected.callbackUrl ||
      states[0] !== options.expected.state ||
      Array.from(redirect.searchParams.keys()).some((key) => key !== "state") ||
      redirect.href.includes("#")
    ) {
      throw new MobileAuthSecurityError("invalid_redirect_to", "Mobile OAuth redirect_to does not match the sign-in attempt.");
    }
  }
  return parsed.toString();
}
