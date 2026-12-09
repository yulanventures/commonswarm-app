/**
 * Host-only OAuth 2.1 + PKCE S256 manager for remote MCP connectors (Gates 9, 10, 11).
 *
 * Security invariants:
 * - Authorization starts ONLY from verified trusted owner interaction and launches
 *   in the system browser (`launchTarget: "system_browser"`).
 * - Sign-in card exposes verified connector, issuer, resource, and scopes, and NEVER
 *   exposes PKCE verifiers, client secrets, authorization codes, or tokens.
 * - Uses PKCE S256, one-use expiring `state` (atomic consume BEFORE network exchange),
 *   exact registered `redirect_uri`, session binding, and account/workspace binding.
 * - Rejects issuer mismatch, state replay, expiry, redirect mismatch, session mismatch,
 *   and callbacks arriving after an account or workspace switch.
 * - Performs token exchange and refresh ONLY on the host via `pinnedHttpsRequest`,
 *   storing credentials strictly inside `McpCredentialVault`.
 */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  parseStrictMcpHttpsUrl,
  pinnedHttpsRequest,
  type DestinationPolicy,
  type PinnedHttpsTransportFn,
} from "./destination.js";
import {
  McpGatewayError,
  normalizeId,
  sameScope,
  type McpManagementActor,
  type McpOAuthSignInCard,
  type McpRedactedTokenSummary,
  type McpScopeBinding,
  type RemoteHttpMcpConnectorConfig,
} from "./types.js";
import { McpCredentialVault, type StoredMcpOAuthCredentials } from "./vault.js";

export const DEFAULT_OAUTH_STATE_TTL_MS = 5 * 60_000;
export const MAX_OAUTH_STATE_TTL_MS = 10 * 60_000;
export const DEFAULT_LOCAL_OAUTH_REDIRECT_URI = "http://127.0.0.1:3774/mcp/oauth/callback";

interface PendingOAuthAuthorization {
  readonly state: string;
  readonly codeVerifier: string;
  readonly codeChallenge: string;
  readonly connectorId: string;
  readonly connectorLabel: string;
  readonly scope: McpScopeBinding;
  readonly sessionId: string;
  readonly issuer: string;
  readonly issuerOrigin: string;
  readonly resource: string;
  readonly tokenEndpoint: string;
  readonly authorizationEndpoint: string;
  readonly redirectUri: string;
  readonly scopes: readonly string[];
  readonly clientId: string;
  readonly clientSecret?: string;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
  consumed: boolean;
}

export function computePkceS256Challenge(codeVerifier: string): string {
  return createHash("sha256").update(codeVerifier, "utf8").digest("base64url");
}

function constantTimeEquals(a: string, b: string): boolean {
  const left = Buffer.from(a, "utf8");
  const right = Buffer.from(b, "utf8");
  if (left.byteLength !== right.byteLength) return false;
  return timingSafeEqual(left, right);
}

function validateRegisteredRedirectUri(redirectUri: string): string {
  let parsed: URL;
  try {
    parsed = new URL(redirectUri);
  } catch {
    throw new McpGatewayError("oauth_redirect_mismatch", "Registered OAuth redirect URI is invalid.", 400);
  }
  if (parsed.username !== "" || parsed.password !== "" || parsed.hash !== "") {
    throw new McpGatewayError("oauth_redirect_mismatch", "OAuth redirect URI must not include userinfo or fragment.", 400);
  }
  const isLoopbackHttp = parsed.protocol === "http:" && parsed.hostname === "127.0.0.1";
  const isCustomScheme = parsed.protocol === "commonswarm:" || parsed.protocol === "commonswarm-dev:";
  if (!isLoopbackHttp && !isCustomScheme) {
    throw new McpGatewayError(
      "oauth_redirect_mismatch",
      "OAuth redirect URI must be exact loopback 127.0.0.1 or commonswarm:// app scheme.",
      400,
    );
  }
  return parsed.toString();
}

export interface McpOAuthManagerOptions {
  readonly vault: McpCredentialVault;
  readonly destinationPolicy?: DestinationPolicy;
  readonly transport?: PinnedHttpsTransportFn;
  readonly nowMs?: () => number;
  readonly stateTtlMs?: number;
}

export class McpOAuthManager {
  private readonly vault: McpCredentialVault;
  private readonly destinationPolicy?: DestinationPolicy;
  private readonly transport?: PinnedHttpsTransportFn;
  private readonly nowMs: () => number;
  private readonly stateTtlMs: number;
  private readonly pendingByState = new Map<string, PendingOAuthAuthorization>();
  private readonly consumedStates = new Set<string>();

  constructor(options: McpOAuthManagerOptions) {
    this.vault = options.vault;
    if (options.destinationPolicy) this.destinationPolicy = options.destinationPolicy;
    if (options.transport) this.transport = options.transport;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.stateTtlMs = Math.min(
      Math.max(15_000, options.stateTtlMs ?? DEFAULT_OAUTH_STATE_TTL_MS),
      MAX_OAUTH_STATE_TTL_MS,
    );
  }

  /**
   * Begin OAuth 2.1 + PKCE S256 flow from a trusted local owner interaction (Gate 9 & 10).
   * Returns a verified sign-in card for system browser launch with ZERO secrets exposed.
   */
  startAuthorization(input: {
    readonly actor: McpManagementActor;
    readonly connector: RemoteHttpMcpConnectorConfig;
    readonly authorizationEndpoint: string;
    readonly tokenEndpoint: string;
    readonly clientId: string;
    readonly clientSecret?: string;
    readonly redirectUri?: string;
    readonly scopes?: readonly string[];
  }): McpOAuthSignInCard {
    if (
      input.actor.kind !== "local_owner" ||
      input.actor.trustSource !== "local_owner_ipc" ||
      !input.actor.trustedOwnerInteraction
    ) {
      throw new McpGatewayError(
        "oauth_untrusted_trigger",
        "OAuth sign-in must be started from a trusted local owner interaction.",
        403,
      );
    }
    const actorScope: McpScopeBinding = {
      ownerUserId: input.actor.ownerUserId,
      deviceId: input.actor.deviceId,
      deviceGeneration: input.actor.deviceGeneration,
      workspaceId: input.actor.workspaceId,
    };
    if (!sameScope(actorScope, input.connector.scope)) {
      throw new McpGatewayError(
        "oauth_account_switched",
        "Connector scope does not match the active local owner session.",
        403,
      );
    }

    const issuerUrl = parseStrictMcpHttpsUrl(input.connector.issuer, this.destinationPolicy);
    const resourceUrl = parseStrictMcpHttpsUrl(input.connector.resource, this.destinationPolicy);
    const authUrl = parseStrictMcpHttpsUrl(input.authorizationEndpoint, this.destinationPolicy);
    const tokenUrl = parseStrictMcpHttpsUrl(input.tokenEndpoint, this.destinationPolicy);

    if (authUrl.origin !== issuerUrl.origin || tokenUrl.origin !== issuerUrl.origin) {
      throw new McpGatewayError(
        "oauth_issuer_mismatch",
        "OAuth authorization and token endpoints must match the connector's verified issuer origin.",
        403,
      );
    }

    const clientId = input.clientId.trim();
    if (!clientId || clientId.length > 256) {
      throw new McpGatewayError("invalid_input", "OAuth client_id is required.", 400);
    }
    const redirectUri = validateRegisteredRedirectUri(
      input.redirectUri ?? input.connector.redirectUri ?? DEFAULT_LOCAL_OAUTH_REDIRECT_URI,
    );
    const scopes = [...new Set((input.scopes ?? input.connector.scopes).map((s) => s.trim()).filter(Boolean))];
    if (scopes.length === 0) {
      throw new McpGatewayError("invalid_input", "At least one OAuth scope must be declared on the sign-in card.", 400);
    }

    const state = randomBytes(32).toString("base64url");
    const codeVerifier = randomBytes(32).toString("base64url");
    const codeChallenge = computePkceS256Challenge(codeVerifier);
    this.vault.registerEphemeralSecret(codeVerifier);
    if (input.clientSecret) {
      this.vault.registerEphemeralSecret(input.clientSecret);
    }

    const now = this.nowMs();
    const expiresAtMs = now + this.stateTtlMs;
    this.pruneExpiredStates(now);

    this.pendingByState.set(state, {
      state,
      codeVerifier,
      codeChallenge,
      connectorId: input.connector.connectorId,
      connectorLabel: input.connector.label,
      scope: actorScope,
      sessionId: input.actor.sessionId,
      issuer: issuerUrl.toString(),
      issuerOrigin: issuerUrl.origin,
      resource: resourceUrl.toString(),
      tokenEndpoint: tokenUrl.toString(),
      authorizationEndpoint: authUrl.toString(),
      redirectUri,
      scopes,
      clientId,
      ...(input.clientSecret ? { clientSecret: input.clientSecret } : {}),
      issuedAtMs: now,
      expiresAtMs,
      consumed: false,
    });

    const launchUrl = new URL(authUrl.toString());
    launchUrl.searchParams.set("response_type", "code");
    launchUrl.searchParams.set("client_id", clientId);
    launchUrl.searchParams.set("redirect_uri", redirectUri);
    launchUrl.searchParams.set("scope", scopes.join(" "));
    launchUrl.searchParams.set("state", state);
    launchUrl.searchParams.set("code_challenge", codeChallenge);
    launchUrl.searchParams.set("code_challenge_method", "S256");
    launchUrl.searchParams.set("resource", resourceUrl.toString());

    return Object.freeze({
      connectorId: input.connector.connectorId,
      connectorLabel: input.connector.label,
      issuer: issuerUrl.toString(),
      resource: resourceUrl.toString(),
      scopes: Object.freeze(scopes),
      authorizationUrl: launchUrl.toString(),
      redirectUri,
      stateExpiresAtMs: expiresAtMs,
      launchTarget: "system_browser",
    });
  }

  /**
   * Complete OAuth callback strictly on host (Gates 10 & 11):
   * - Validates exact state, non-replay (consumed BEFORE network exchange), expiry,
   *   redirect URI, session binding, issuer match, and active account/workspace scope.
   * - Exchanges authorization code + PKCE code_verifier on host via pinned HTTPS.
   * - Persists tokens exclusively in `McpCredentialVault` and returns ONLY redacted metadata.
   */
  async completeAuthorizationCallback(input: {
    readonly state: string;
    readonly code: string;
    readonly redirectUri: string;
    readonly iss?: string;
    readonly activeScope: McpScopeBinding;
    readonly activeSessionId: string;
    readonly signal?: AbortSignal;
    readonly beforePersist?: () => Promise<void>;
  }): Promise<McpRedactedTokenSummary> {
    const state = (input.state ?? "").trim();
    const code = (input.code ?? "").trim();
    if (!state || !code) {
      throw new McpGatewayError("oauth_state_invalid", "OAuth callback requires state and code.", 400);
    }
    this.vault.registerEphemeralSecret(code);

    if (this.consumedStates.has(state)) {
      throw new McpGatewayError("oauth_state_replayed", "OAuth state has already been used.", 403);
    }
    const pending = this.pendingByState.get(state);
    if (!pending) {
      throw new McpGatewayError("oauth_state_invalid", "Unknown or expired OAuth state.", 403);
    }
    if (pending.consumed) {
      throw new McpGatewayError("oauth_state_replayed", "OAuth state has already been consumed.", 403);
    }

    const now = this.nowMs();
    if (now >= pending.expiresAtMs) {
      this.pendingByState.delete(state);
      throw new McpGatewayError("oauth_state_expired", "OAuth authorization state has expired.", 403);
    }

    // Reject callback after account switch, device generation bump, or workspace switch.
    if (!sameScope(pending.scope, input.activeScope)) {
      throw new McpGatewayError(
        "oauth_account_switched",
        "OAuth callback rejected because active owner, device generation, or workspace changed.",
        403,
      );
    }
    if (!constantTimeEquals(pending.sessionId, input.activeSessionId)) {
      throw new McpGatewayError(
        "oauth_session_mismatch",
        "OAuth callback session does not match the initiating owner session.",
        403,
      );
    }
    if (input.redirectUri !== pending.redirectUri) {
      throw new McpGatewayError(
        "oauth_redirect_mismatch",
        "OAuth callback redirect_uri does not match the exact registered callback.",
        403,
      );
    }
    if (input.iss !== undefined) {
      const normalizedIss = parseStrictMcpHttpsUrl(input.iss, this.destinationPolicy).toString();
      if (normalizedIss !== pending.issuer && new URL(normalizedIss).origin !== pending.issuerOrigin) {
        throw new McpGatewayError(
          "oauth_issuer_mismatch",
          "OAuth callback issuer does not match the expected connector issuer.",
          403,
        );
      }
      if (normalizedIss.replace(/\/+$/, "") !== pending.issuer.replace(/\/+$/, "")) {
        throw new McpGatewayError(
          "oauth_issuer_mismatch",
          "OAuth callback issuer does not exactly match the connector issuer.",
          403,
        );
      }
    }

    // Atomically consume single-use state BEFORE performing the outbound token exchange.
    pending.consumed = true;
    this.pendingByState.delete(state);
    this.consumedStates.add(state);

    const form = new URLSearchParams();
    form.set("grant_type", "authorization_code");
    form.set("code", code);
    form.set("redirect_uri", pending.redirectUri);
    form.set("client_id", pending.clientId);
    form.set("code_verifier", pending.codeVerifier);
    form.set("resource", pending.resource);
    if (pending.clientSecret) {
      form.set("client_secret", pending.clientSecret);
    }

    const res = await pinnedHttpsRequest({
      url: pending.tokenEndpoint,
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: form.toString(),
      maxRedirects: 0,
      expectedOrigin: pending.issuerOrigin,
      ...(this.destinationPolicy ? { policy: this.destinationPolicy } : {}),
      ...(this.transport ? { transport: this.transport } : {}),
      ...(input.signal ? { signal: input.signal } : {}),
    });

    if (res.status < 200 || res.status >= 300) {
      throw new McpGatewayError("oauth_exchange_failed", `OAuth token exchange failed (HTTP ${res.status}).`, 502);
    }

    let tokenJson: Record<string, unknown>;
    try {
      tokenJson = JSON.parse(res.body.toString("utf8")) as Record<string, unknown>;
    } catch {
      throw new McpGatewayError("oauth_exchange_failed", "OAuth token endpoint returned malformed JSON.", 502);
    }
    const accessToken = typeof tokenJson.access_token === "string" ? tokenJson.access_token.trim() : "";
    if (!accessToken) {
      throw new McpGatewayError("oauth_exchange_failed", "OAuth token response missing access_token.", 502);
    }
    const refreshToken =
      typeof tokenJson.refresh_token === "string" && tokenJson.refresh_token.trim().length > 0
        ? tokenJson.refresh_token.trim()
        : undefined;
    const expiresInSec =
      typeof tokenJson.expires_in === "number" && Number.isFinite(tokenJson.expires_in) && tokenJson.expires_in > 0
        ? tokenJson.expires_in
        : null;
    const grantedScopes =
      typeof tokenJson.scope === "string" && tokenJson.scope.trim().length > 0
        ? tokenJson.scope.trim().split(/\s+/)
        : pending.scopes;

    const creds: StoredMcpOAuthCredentials = {
      accessToken,
      ...(refreshToken ? { refreshToken } : {}),
      tokenType: "Bearer",
      expiresAtMs: expiresInSec !== null ? now + Math.round(expiresInSec * 1000) : null,
      scopes: grantedScopes,
      clientId: pending.clientId,
      ...(pending.clientSecret ? { clientSecret: pending.clientSecret } : {}),
      issuer: pending.issuer,
      resource: pending.resource,
      updatedAtMs: now,
    };

    await input.beforePersist?.();
    input.signal?.throwIfAborted();
    return this.vault.putCredentials(pending.scope, pending.connectorId, creds);
  }

  /**
   * Host-only refresh of an authenticated connector's OAuth token (Gate 11).
   * Returns ONLY redacted summary metadata; tokens stay exclusively in `McpCredentialVault`.
   */
  async refreshConnectorToken(input: {
    readonly scope: McpScopeBinding;
    readonly connector: RemoteHttpMcpConnectorConfig;
    readonly tokenEndpoint: string;
    readonly signal?: AbortSignal;
  }): Promise<McpRedactedTokenSummary> {
    if (!sameScope(input.scope, input.connector.scope)) {
      throw new McpGatewayError("oauth_account_switched", "Refresh scope does not match connector owner/workspace.", 403);
    }
    const issuerUrl = parseStrictMcpHttpsUrl(input.connector.issuer, this.destinationPolicy);
    const tokenUrl = parseStrictMcpHttpsUrl(input.tokenEndpoint, this.destinationPolicy);
    if (tokenUrl.origin !== issuerUrl.origin) {
      throw new McpGatewayError("oauth_issuer_mismatch", "Refresh token endpoint origin does not match issuer.", 403);
    }

    const existing = this.vault.getCredentials(input.scope, input.connector.connectorId, {
      issuer: issuerUrl.toString(),
      resource: parseStrictMcpHttpsUrl(input.connector.resource, this.destinationPolicy).toString(),
    });
    if (!existing?.refreshToken) {
      throw new McpGatewayError("oauth_refresh_failed", "No refresh token is stored for this connector.", 401);
    }

    const form = new URLSearchParams();
    form.set("grant_type", "refresh_token");
    form.set("refresh_token", existing.refreshToken);
    if (existing.clientId) form.set("client_id", existing.clientId);
    if (existing.clientSecret) form.set("client_secret", existing.clientSecret);
    form.set("resource", existing.resource);

    const res = await pinnedHttpsRequest({
      url: tokenUrl.toString(),
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: form.toString(),
      maxRedirects: 0,
      expectedOrigin: issuerUrl.origin,
      ...(this.destinationPolicy ? { policy: this.destinationPolicy } : {}),
      ...(this.transport ? { transport: this.transport } : {}),
      ...(input.signal ? { signal: input.signal } : {}),
    });

    if (res.status < 200 || res.status >= 300) {
      throw new McpGatewayError("oauth_refresh_failed", `OAuth token refresh failed (HTTP ${res.status}).`, 502);
    }

    let tokenJson: Record<string, unknown>;
    try {
      tokenJson = JSON.parse(res.body.toString("utf8")) as Record<string, unknown>;
    } catch {
      throw new McpGatewayError("oauth_refresh_failed", "OAuth refresh endpoint returned malformed JSON.", 502);
    }
    const accessToken = typeof tokenJson.access_token === "string" ? tokenJson.access_token.trim() : "";
    if (!accessToken) {
      throw new McpGatewayError("oauth_refresh_failed", "OAuth refresh response missing access_token.", 502);
    }
    const nextRefresh =
      typeof tokenJson.refresh_token === "string" && tokenJson.refresh_token.trim().length > 0
        ? tokenJson.refresh_token.trim()
        : existing.refreshToken;
    const now = this.nowMs();
    const expiresInSec =
      typeof tokenJson.expires_in === "number" && Number.isFinite(tokenJson.expires_in) && tokenJson.expires_in > 0
        ? tokenJson.expires_in
        : null;

    const updated: StoredMcpOAuthCredentials = {
      ...existing,
      accessToken,
      refreshToken: nextRefresh,
      expiresAtMs: expiresInSec !== null ? now + Math.round(expiresInSec * 1000) : existing.expiresAtMs,
      updatedAtMs: now,
    };
    return this.vault.putCredentials(input.scope, input.connector.connectorId, updated);
  }

  /** Drop all pending OAuth states for an invalidated owner/workspace context (e.g., on account switch). */
  invalidateScope(predicate: (scope: McpScopeBinding) => boolean): number {
    let removed = 0;
    for (const [state, pending] of this.pendingByState.entries()) {
      if (predicate(pending.scope)) {
        this.pendingByState.delete(state);
        removed += 1;
      }
    }
    return removed;
  }

  private pruneExpiredStates(now: number): void {
    for (const [state, pending] of this.pendingByState.entries()) {
      if (now >= pending.expiresAtMs) {
        this.pendingByState.delete(state);
      }
    }
    // Keep consumed state replay cache bounded while preserving recent replay rejection.
    if (this.consumedStates.size > 4096) {
      const oldest = Array.from(this.consumedStates).slice(0, 1024);
      for (const s of oldest) this.consumedStates.delete(s);
    }
  }
}

export function extractStateFromAuthorizationUrl(authorizationUrl: string): string | null {
  try {
    return new URL(authorizationUrl).searchParams.get("state");
  } catch {
    return null;
  }
}

export function assertNoOAuthSecretsInPayload(payload: unknown, secrets: readonly string[]): void {
  const serialized = JSON.stringify(payload);
  for (const secret of secrets) {
    if (secret && serialized.includes(secret)) {
      throw new McpGatewayError("vault_auth_failed", "OAuth secret leaked into non-vault payload.", 500);
    }
  }
}

export function isScopeMatchingOwner(scope: McpScopeBinding, ownerUserId: string): boolean {
  return normalizeId(scope.ownerUserId) === normalizeId(ownerUserId);
}
