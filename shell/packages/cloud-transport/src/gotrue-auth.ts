/**
 * Direct GoTrue S256 PKCE & session HTTP adapter targeting api.commonswarm.com.
 * Zero third-party auth SDKs or cloud relays; strips upstream provider tokens.
 */
import {
  validatePublicShellConfig,
  type GoTrueAuthPort,
  type PublicShellConfig,
  type ShellAuthProvider,
  type ShellSessionTokens,
  type ShellUserIdentity,
  type ValidatePublicShellConfigOptions,
} from "../../contracts/src/index.ts";
import { DEFAULT_AUTH_TIMEOUT_MS, runWithTimeout } from "./timeout.ts";

export class CloudGoTrueError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "CloudGoTrueError";
    this.status = status;
    this.code = code;
  }
}

export interface DirectGoTrueAuthOptions {
  readonly config: { apiUrl?: unknown; anonKey?: unknown; mcpOrigin?: unknown };
  readonly configOptions?: ValidatePublicShellConfigOptions;
  readonly fetcher?: typeof fetch;
  /** Hard per-request timeout in ms (default 15s; 0 disables). Prevents hung auth fetches from pinning Web Locks. */
  readonly requestTimeoutMs?: number;
}

function parseUserIdentity(raw: unknown): ShellUserIdentity {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new CloudGoTrueError(502, "malformed_user", "GoTrue response missing user object.");
  }
  const obj = raw as Record<string, unknown>;
  const id = typeof obj.id === "string" ? obj.id.trim() : "";
  if (!id) {
    throw new CloudGoTrueError(502, "malformed_user", "GoTrue user object missing id.");
  }
  const email = typeof obj.email === "string" && obj.email.trim().length > 0 ? obj.email.trim() : null;
  const meta =
    obj.user_metadata && typeof obj.user_metadata === "object" && !Array.isArray(obj.user_metadata)
      ? (obj.user_metadata as Record<string, unknown>)
      : null;
  const rawName = meta?.full_name ?? meta?.name ?? meta?.user_name;
  const displayName = typeof rawName === "string" && rawName.trim().length > 0 ? rawName.trim() : null;
  return { id, email, displayName };
}

function parseSessionTokens(raw: unknown): ShellSessionTokens {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new CloudGoTrueError(502, "malformed_session", "GoTrue response missing session object.");
  }
  const obj = raw as Record<string, unknown>;
  const accessToken = typeof obj.access_token === "string" ? obj.access_token : "";
  const refreshToken = typeof obj.refresh_token === "string" ? obj.refresh_token : "";
  const expiresAt =
    typeof obj.expires_at === "number" && Number.isFinite(obj.expires_at)
      ? Math.floor(obj.expires_at)
      : typeof obj.expires_in === "number" && Number.isFinite(obj.expires_in)
        ? Math.floor(Date.now() / 1000) + Math.floor(obj.expires_in)
        : 0;
  if (!accessToken || !refreshToken || expiresAt <= 0) {
    throw new CloudGoTrueError(502, "malformed_session", "GoTrue session missing required token fields.");
  }
  // Explicitly strip any upstream provider_token / provider_refresh_token fields.
  return {
    accessToken,
    refreshToken,
    expiresAt,
    user: parseUserIdentity(obj.user),
  };
}

export class DirectGoTrueAuth implements GoTrueAuthPort {
  readonly config: PublicShellConfig;
  private readonly fetcher: typeof fetch;
  private readonly requestTimeoutMs: number;

  constructor(options: DirectGoTrueAuthOptions) {
    this.config = validatePublicShellConfig(options.config, options.configOptions);
    // Wrap globalThis.fetch so calling `this.fetcher(...)` never binds `this` to the class instance
    // (which throws `TypeError: Failed to execute 'fetch' on 'Window': Illegal invocation` in browsers).
    this.fetcher = options.fetcher ?? ((input, init) => globalThis.fetch(input, init));
    this.requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_AUTH_TIMEOUT_MS;
  }

  buildPkceAuthorizeUrl(input: {
    provider: ShellAuthProvider;
    redirectTo: string;
    codeChallenge: string;
    state: string;
  }): string {
    // GoTrue generates its own internal OAuth state between GoTrue and the upstream IdP and ignores
    // top-level `state` on /auth/v1/authorize; round-trip our client CSRF state inside `redirect_to`
    // (matching ios/CommonSwarm/PKCE.swift and site/src/lib/multi-account.ts).
    const redirect = new URL(input.redirectTo);
    redirect.searchParams.set("state", input.state);
    const url = new URL("/auth/v1/authorize", this.config.apiUrl);
    url.searchParams.set("provider", input.provider);
    url.searchParams.set("redirect_to", redirect.toString());
    url.searchParams.set("code_challenge", input.codeChallenge);
    url.searchParams.set("code_challenge_method", "s256");
    return url.toString();
  }

  async exchangePkceCode(input: {
    code: string;
    codeVerifier: string;
    signal?: AbortSignal | undefined;
  }): Promise<ShellSessionTokens> {
    const endpoint = new URL("/auth/v1/token?grant_type=pkce", this.config.apiUrl);
    return runWithTimeout(this.requestTimeoutMs, input.signal, async (reqSignal) => {
      const response = await this.fetcher(endpoint, {
        method: "POST",
        signal: reqSignal,
        headers: {
          "content-type": "application/json",
        },
        body: JSON.stringify({
          auth_code: input.code,
          code_verifier: input.codeVerifier,
        }),
      });
      const body = await response.json().catch(() => null) as Record<string, unknown> | null;
      if (reqSignal.aborted) throw reqSignal.reason;
      if (!response.ok) {
        const code = typeof body?.error_code === "string"
          ? body.error_code
          : typeof body?.error === "string"
            ? body.error
            : `http_${response.status}`;
        const message = typeof body?.msg === "string"
          ? body.msg
          : typeof body?.error_description === "string"
            ? body.error_description
            : `PKCE exchange failed (${code}).`;
        throw new CloudGoTrueError(response.status, code, message);
      }
      return parseSessionTokens(body);
    });
  }

  async verifyUser(accessToken: string, signal?: AbortSignal): Promise<ShellUserIdentity> {
    const endpoint = new URL("/auth/v1/user", this.config.apiUrl);
    return runWithTimeout(this.requestTimeoutMs, signal, async (reqSignal) => {
      const response = await this.fetcher(endpoint, {
        method: "GET",
        signal: reqSignal,
        headers: {
          authorization: `Bearer ${accessToken}`,
        },
      });
      const body = await response.json().catch(() => null) as Record<string, unknown> | null;
      if (reqSignal.aborted) throw reqSignal.reason;
      if (!response.ok) {
        const code = typeof body?.error_code === "string" ? body.error_code : `http_${response.status}`;
        throw new CloudGoTrueError(response.status, code, `User verification failed (${code}).`);
      }
      return parseUserIdentity(body);
    });
  }

  async refreshSession(refreshToken: string, signal?: AbortSignal): Promise<ShellSessionTokens> {
    const endpoint = new URL("/auth/v1/token?grant_type=refresh_token", this.config.apiUrl);
    return runWithTimeout(this.requestTimeoutMs, signal, async (reqSignal) => {
      const response = await this.fetcher(endpoint, {
        method: "POST",
        signal: reqSignal,
        headers: {
          "content-type": "application/json",
        },
        body: JSON.stringify({ refresh_token: refreshToken }),
      });
      const body = await response.json().catch(() => null) as Record<string, unknown> | null;
      if (reqSignal.aborted) throw reqSignal.reason;
      if (!response.ok) {
        const code = typeof body?.error_code === "string"
          ? body.error_code
          : typeof body?.error === "string"
            ? body.error
            : `http_${response.status}`;
        throw new CloudGoTrueError(response.status, code, `Token refresh failed (${code}).`);
      }
      return parseSessionTokens(body);
    });
  }

  async signOutLocal(accessToken: string, signal?: AbortSignal): Promise<{ revoked: boolean }> {
    const endpoint = new URL("/auth/v1/logout?scope=local", this.config.apiUrl);
    return runWithTimeout(this.requestTimeoutMs, signal, async (reqSignal) => {
      const response = await this.fetcher(endpoint, {
        method: "POST",
        signal: reqSignal,
        headers: {
          authorization: `Bearer ${accessToken}`,
        },
      });
      if (response.status === 204 || response.ok) {
        return { revoked: true };
      }
      const body = await response.json().catch(() => null) as Record<string, unknown> | null;
      if (reqSignal.aborted) throw reqSignal.reason;
      const code = typeof body?.error_code === "string" ? body.error_code : "";
      return { revoked: code === "session_not_found" };
    });
  }
}
