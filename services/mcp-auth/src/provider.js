import { effectiveAdminGate } from "./admin-gate.js";
import { ADMIN_RESOURCE, ADMIN_ACCESS_TTL_SECONDS, adminConsentOptions } from "./admin-policy.generated.js";
import { AdminConsentError, adminDigest, resolveAdminClientMetadata } from "./admin-consent.js";
import { AdminTokenLifecycle, adminTokenLifetime, requireMeasuredAdminRelease } from "./admin-lifecycle.js";
import { adminTransactionContext, adminQuery } from "./admin-transaction.js";
import { bindProviderAdminNonceStore } from "./provider-admin-pin.js";
import { createHash, randomBytes } from "node:crypto";
import { generateKeyPair, exportJWK } from "jose";
import Provider, { errors, interactionPolicy } from "oidc-provider";

import {
  createMetadataFetch,
  createPinnedMetadataFetch,
  metadataUrlAllowed,
  METADATA_BODY_LIMIT_BYTES,
} from "./metadata-fetch.js";
import { createAtomicMemoryAdapter } from "./memory-adapter.js";
import { CLIENT_SCOPES, createMemoryRegistrationStore, createRegistrationLimiter,
  registrationErrorResponse, validateClientPolicy } from "./registration.js";

export const ISSUER = "https://mcp.commonswarm.com";
export const RESOURCE = "https://mcp.commonswarm.com/mcp";
export const ACCESS_TOKEN_TTL_SECONDS = 5 * 60;
export const AUTHORIZATION_CODE_TTL_SECONDS = 60;
export const REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
export const CIMD_CACHE_DURATION_SECONDS = Object.freeze({ min: 30, max: 5 * 60 });
export const TEST_ACCOUNT_ID = "commonswarm-test-user";
export const RESOURCE_SCOPES = Object.freeze(["mcp"]);

async function signingJwk() {
  const { privateKey } = await generateKeyPair("ES256", { extractable: true });
  return {
    ...await exportJWK(privateKey),
    alg: "ES256",
    kid: "mcp-auth-spike-es256",
    use: "sig",
  };
}

const TOKEN_BODY_LIMIT = 56 * 1024;
const REPLAY_PARAMS = new Set(["grant_type", "refresh_token", "client_id", "resource", "scope"]);
/** The only refresh request shape eligible for replay: each supported parameter at most once,
 *  nothing else, grant_type refresh_token. The fingerprint covers every parameter except the token. */
export function replayShape(params) {
  const seen = new Map();
  for (const [key, value] of params) {
    if (!REPLAY_PARAMS.has(key) || seen.has(key)) return undefined;
    seen.set(key, value);
  }
  if (seen.get("grant_type") !== "refresh_token" || !seen.get("refresh_token") || !seen.get("client_id")) return undefined;
  const canonical = JSON.stringify(["grant_type", "client_id", "resource", "scope"].map(key => [key, seen.get(key) ?? null]));
  return { refreshToken: seen.get("refresh_token"), clientId: seen.get("client_id"), resource: seen.get("resource"),
    fingerprint: createHash("sha256").update(canonical).digest("base64url") };
}
/** Drain a token request body within oidc-provider's own limit; it then parses ctx.req.body. */
async function readTokenBody(req, length) {
  if (length !== undefined && length > TOKEN_BODY_LIMIT) throw new errors.InvalidRequest("failed to parse the request body");
  const chunks = [];
  let received = 0;
  for await (const chunk of req) {
    received += chunk.length;
    if (received > TOKEN_BODY_LIMIT) throw new errors.InvalidRequest("failed to parse the request body");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, received).toString("utf8");
}

export async function createMcpProvider({
  adapter = createAtomicMemoryAdapter(),
  fetch: injectedFetch,
  cookieKeys = [randomBytes(32).toString("base64url"), randomBytes(32).toString("base64url")],
  jwks,
  findAccount,
  metadataFetch: injectedMetadataFetch,
  cimdCacheDuration = CIMD_CACHE_DURATION_SECONDS,
  authorizationCodeTtlSeconds = AUTHORIZATION_CODE_TTL_SECONDS,
  accessTokenTtlSeconds = ACCESS_TOKEN_TTL_SECONDS,
  refreshTokenTtlSeconds = REFRESH_TOKEN_TTL_SECONDS,
  nativeLoopbackEnabled = false,
  providerGrantActive = async () => true,
  providerGrantResource = async () => undefined,
  clientMetadataAccepted = async () => true,
  activeSigningKid,
  registrationEnabled = true,
  registrationStore = createMemoryRegistrationStore(),
  registrationLimiter = createRegistrationLimiter(),
} = {}) {
  const metadataFetch = injectedMetadataFetch ?? (injectedFetch === undefined
    ? createPinnedMetadataFetch()
    : createMetadataFetch(injectedFetch));
  // Admin eligibility always checks the current document, independently of the
  // ordinary CIMD transport/cache used for provider client resolution.
  const adminMetadataFetch = injectedFetch === undefined
    ? createPinnedMetadataFetch()
    : createMetadataFetch(injectedFetch);
  if (!Number.isFinite(cimdCacheDuration?.min) || !Number.isFinite(cimdCacheDuration?.max) ||
      cimdCacheDuration.min <= 0 || cimdCacheDuration.max < cimdCacheDuration.min) {
    throw new TypeError("CIMD cache duration must have bounded min and max seconds");
  }
  const hostedRefreshProofs = new WeakMap();
  const adminLifecycle = new AdminTokenLifecycle({ activeKid: activeSigningKid ?? jwks?.keys?.[0]?.kid });
  const policy = interactionPolicy.base();
  // A provider session can outlive the authenticated browser session. The
  // default no_session check only tests accountId; without an Account,
  // loadGrant creates no Grant and the subsequent consent checks would throw.
  policy.get("login").checks.add(new interactionPolicy.Check(
    "account_unavailable", "End-User authentication is required", "login_required",
    (ctx) => Boolean(ctx.oidc.session.accountId && !ctx.oidc.account),
  ));
  const renewableMcpGrant = async (client, source, resource) => resource === RESOURCE &&
    client.grantTypeAllowed("refresh_token") && source.scopes.has("mcp") &&
    await providerGrantActive(source.grantId);
  const provider = new Provider(ISSUER, {
    adapter: (model) => model === "Client" ? registrationStore : adapter(model),
    clientAuthMethods: ["none"],
    // Match omitted client algorithms to the provider's ES256 signing key.
    clientDefaults: {
      id_token_signed_response_alg: "ES256",
      authorization_signed_response_alg: "ES256",
      introspection_signed_response_alg: "ES256",
      token_endpoint_auth_method: "none",
      scope: CLIENT_SCOPES.join(" "),
    },
    cookies: {
      keys: cookieKeys,
      long: { httpOnly: true, sameSite: "lax", secure: true, signed: true },
      short: { httpOnly: true, sameSite: "lax", secure: true, signed: true },
    },
    features: {
      registration: { enabled: registrationEnabled, initialAccessToken: false,
        issueRegistrationAccessToken: false, idFactory: registrationLimiter },
      pushedAuthorizationRequests: { enabled: false },
      clientIdMetadataDocument: {
        ack: "draft-02",
        enabled: true,
        allowFetch: (_ctx, clientId) => metadataUrlAllowed(clientId),
        allowClient: async (_ctx, client) => {
          const metadata = client.metadata();
          if (!nativeLoopbackEnabled && metadata.application_type === "native") return false;
          return await clientMetadataAccepted(metadata);
        },
        cacheDuration: cimdCacheDuration,
      },
      devInteractions: { enabled: false },
      resourceIndicators: {
        enabled: true,
        defaultResource: (_ctx, _client, resource) => {
          if (Array.isArray(resource)) {
            throw new errors.InvalidTarget("exactly one resource indicator is required");
          }
          if (resource === undefined) {
            throw new errors.InvalidTarget("resource indicator is required");
          }
          return resource;
        },
        getResourceServerInfo: async (ctx, resource, client) => {
          if (resource === ADMIN_RESOURCE) {
            if (await effectiveAdminGate() !== "open") throw new errors.InvalidTarget("admin issuance closed");
            await requireMeasuredAdminRelease();
            const policy = (await adminQuery(`SELECT * FROM commonswarm_oauth.admin_verified_clients
              WHERE client_id=$1 AND active AND withdrawn_at IS NULL`, [client.clientId])).rows[0];
            const registered = (await adminQuery(`SELECT 1 FROM commonswarm_oauth.registered_clients WHERE client_id=$1`, [client.clientId])).rowCount;
            if (!policy || registered || policy.application_type !== "web" || !policy.dpop_tested ||
                !policy.pkce_s256_tested || !policy.origin_control_verified || !policy.redirect_tested ||
                !metadataUrlAllowed(client.clientId)) {
              throw new errors.InvalidTarget("verified hosted admin client required");
            }
            try {
              const source = client.clientIdMetadataDocument ? "cimd" : "static";
              const metadata = await resolveAdminClientMetadata({ client, source, fetchMetadata: adminMetadataFetch });
              if (source !== policy.registration_source || policy.metadata_digest !== adminDigest(metadata)) {
                throw new errors.InvalidTarget("verified hosted admin client required");
              }
            } catch {
              throw new errors.InvalidTarget("verified hosted admin client required");
            }
            const unit = adminTransactionContext().token;
            if (ctx.path === "/token" && !unit) throw new errors.InvalidGrant("admin transaction required");
            return { audience: ADMIN_RESOURCE, accessTokenFormat: "jwt", jwt: { sign: { alg: "ES256" } },
              accessTokenTTL: ADMIN_ACCESS_TTL_SECONDS,
              scope: (unit?.binding.scope_names ?? adminConsentOptions().filter(o => o.available).map(o => o.scope)).join(" ") };
          }
          if (resource !== RESOURCE) {
            throw new errors.InvalidTarget("unsupported resource");
          }
          return {
            accessTokenFormat: "jwt",
            accessTokenTTL: ACCESS_TOKEN_TTL_SECONDS,
            audience: RESOURCE,
            jwt: { sign: { alg: "ES256" } },
            scope: RESOURCE_SCOPES.join(" "),
          };
        },
        useGrantedResource: (ctx) => {
          if (ctx.oidc.params.resource === undefined) {
            throw new errors.InvalidTarget("resource indicator is required at the token endpoint");
          }
          return false;
        },
      },
    },
    fetch: metadataFetch,
    fetchResponseBodyLimits: {
      "client_id metadata document": METADATA_BODY_LIMIT_BYTES,
    },
    findAccount: findAccount ?? (async (_ctx, accountId) => ({
      accountId,
      claims: async () => ({ sub: accountId }),
    })),
    formats: {
      customizers: {
        jwt: (_ctx, token, jwt) => {
          if (token.aud !== ADMIN_RESOURCE) return;
          const unit = adminTransactionContext().token;
          if (!unit || token.grantId !== unit.binding.provider_grant_id) {
            throw new AdminConsentError("invalid_grant", 400);
          }
          // 9.12.2 has already chosen iat and preserves this payload at signing.
          // Use that one instant for expiry and the response's expires_in; a
          // separate SQL/app clock read could cross a second or skew the cap.
          const ttl = adminTokenLifetime(unit.binding, jwt.payload.iat);
          jwt.payload.exp = jwt.payload.iat + ttl;
          token.expiresIn = ttl;
        },
      },
    },
    grantTypes: ["authorization_code", "refresh_token"],
    loadExistingGrant: async ctx => {
      const explicit = ctx.oidc.result?.consent?.grantId;
      const id = explicit ?? ctx.oidc.session.grantIdFor(ctx.oidc.client.clientId);
      if (!id) return undefined;
      const resource = ctx.oidc.params.resource;
      const bound = await providerGrantResource(id);
      if (bound && bound !== resource) {
        if (explicit) throw new errors.InvalidTarget("grant resource mismatch");
        return undefined;
      }
      const grant = await ctx.oidc.provider.Grant.find(id);
      if (grant?.resources && (Object.keys(grant.resources).length !== 1 || !Object.hasOwn(grant.resources,resource))) {
        if (explicit) throw new errors.InvalidTarget("grant resource mismatch");
        return undefined;
      }
      return grant;
    },
    interactions: { policy },
    expiresWithSession: async (ctx, source) => {
      // AuthorizationCode.resource is set before this hook. Keep renewable
      // hosted consent independent of the browser's provider Session, just as
      // offline_access would; rotation retains this choice from the code.
      if (await renewableMcpGrant(ctx.oidc.client, source, source.resource)) return false;
      return !source.scopes.has("offline_access");
    },
    issueRefreshToken: async (ctx, client, source) => {
      if (!client.grantTypeAllowed("refresh_token")) return false;
      // MCP's completed workspace consent authorizes a renewable connection
      // even without prompt=consent, when oidc-provider removes offline_access.
      if (ctx.oidc.entities.AccessToken?.aud === RESOURCE) {
        return renewableMcpGrant(client, source, RESOURCE);
      }
      // Preserve the OIDC rule for other resources, including admin grants.
      return source.scopes.has("offline_access");
    },
    jwks: jwks ?? { keys: [await signingJwk()] },
    pkce: { required: () => true },
    responseTypes: ["code"],
    routes: {
      authorization: "/authorize",
      jwks: "/jwks",
    },
    rotateRefreshToken: async (ctx) => {
      const predecessor = ctx.oidc.entities.RefreshToken;
      if (!adminTransactionContext(false)) {
        const proof = await predecessor.adapter.proveHostedRefreshToken?.(
          predecessor, ctx.oidc.client.clientId);
        if (proof) hostedRefreshProofs.set(ctx, proof);
      }
      return true;
    },
    scopes: CLIENT_SCOPES,
    extraClientMetadata: {
      properties: ["scope", "dpop_signing_alg"],
      validator: (_ctx, _key, _value, metadata) => validateClientPolicy(metadata, nativeLoopbackEnabled),
    },
    ttl: {
      // A numeric override bypasses the provider's resource TTL. Validate the
      // admin bound here; the JWT customizer clips it using the signed iat.
      AccessToken: (_ctx, token) => {
        if (token.aud !== ADMIN_RESOURCE) return accessTokenTtlSeconds;
        const ttl = token.resourceServer?.accessTokenTTL;
        if (!Number.isSafeInteger(ttl) || ttl <= 0 || ttl > ADMIN_ACCESS_TTL_SECONDS) {
          throw new AdminConsentError("invalid_grant", 400);
        }
        return ttl;
      },
      AuthorizationCode: authorizationCodeTtlSeconds,
      Grant: refreshTokenTtlSeconds,
      Interaction: 10 * 60,
      RefreshToken: (ctx) => {
        const now = Date.now();
        const rotated = ctx?.oidc?.entities.RotatedRefreshToken;
        let ttl = refreshTokenTtlSeconds;
        const proof = ctx && hostedRefreshProofs.get(ctx);
        const provenHosted = !adminTransactionContext(false) && proof &&
          proof.predecessor === rotated && proof.artifactId === rotated.jti &&
          proof.family === rotated.grantId && proof.owner === rotated.accountId &&
          proof.clientId === rotated.clientId && proof.clientId === ctx.oidc.client.clientId &&
          proof.resource === (Array.isArray(rotated.resource) && rotated.resource.length === 1
            ? rotated.resource[0] : rotated.resource);
        // Only adapter proof for this exact predecessor can outlive its stale
        // exp. Consume and upsert still enforce fresh canonical policy/CAS.
        // Exp-less tokens must not call remainingTTL here (it recurses).
        if (rotated && !provenHosted && Object.hasOwn(rotated, "exp")) {
          if (!Number.isSafeInteger(rotated.exp) || rotated.exp <= 0) {
            throw new errors.InvalidGrant("refresh token deadline is invalid");
          }
          ttl = Math.min(ttl, rotated.exp - Math.floor(now / 1000));
        }
        const adminToken = adminTransactionContext(false)?.token;
        if (adminToken) {
          ttl = Math.min(ttl, Math.floor(
            (new Date(adminToken.binding.refresh_deadline).getTime() - now) / 1000));
        }
        // A deadline may elapse after validation. Never pass zero to the
        // provider's positive-integer TTL validator or lose a finite bound.
        if (!Number.isSafeInteger(ttl) || ttl <= 0) {
          throw new errors.InvalidGrant("refresh token has expired");
        }
        return ttl;
      },
      Session: refreshTokenTtlSeconds,
    },
    extraTokenClaims: async (_ctx, token) => {
      if (adminTransactionContext(false)?.token) return adminLifecycle.claims(token);
      const heldActive = await adapter("RefreshToken").isHeldHostedGrantActive?.(token.grantId);
      if (heldActive === false || (heldActive === undefined && !await providerGrantActive(token.grantId))) {
        throw new errors.InvalidGrant("provider grant is inactive");
      }
      return { grant_id: token.grantId };
    },
  });

  // Production terminates TLS before this app. Tests exercise the same trusted
  // proxy shape over an ephemeral loopback HTTP server.
  provider.proxy = true;
  // RFC 7591 errors are JSON regardless of Accept. Capture the typed error at
  // the provider boundary; never serialize an exception or reflected URI value.
  // Hosted refresh replay (GameMaster, 2026-11-03): an exact repeat of a just-rotated hosted refresh
  // token gets the SAME response back instead of oidc-provider's reuse revoke. Nothing new is minted;
  // the adapter decides eligibility under the family locks and returns nothing otherwise.
  provider.use(async (ctx, next) => {
    const rtAdapter = adapter("RefreshToken");
    if (ctx.method !== "POST" || ctx.path !== "/token" || !ctx.is("application/x-www-form-urlencoded") ||
        typeof rtAdapter.replayHostedRotation !== "function") return next();
    const raw = await readTokenBody(ctx.req, ctx.request.length);
    ctx.req.body = raw; // oidc-provider's body parser reads this once the stream is drained.
    const params = new URLSearchParams(raw);
    const shape = replayShape(params);
    const presented = [shape?.refreshToken];
    const clientId = [shape?.clientId];
    // Note: createAdminHttpHandler attaches ADMIN_TOKEN_INGRESS on EVERY POST /token
    // before inspecting params.resource, so admin vs. hosted MCP routing is keyed on
    // params.resource (plus adminTransactionContext + grant_class='hosted_mcp' in the adapter).
    const isNonAdminRefresh =
      params.get("grant_type") === "refresh_token" &&
      !params.getAll("resource").includes(ADMIN_RESOURCE);
    const eligible = shape !== undefined && shape.resource !== ADMIN_RESOURCE && !ctx.get("authorization") && !ctx.get("dpop");
    const runRefresh = async () => {
      if (eligible) {
        // Any doubt falls through to the provider's ordinary refresh (and its reuse fence). The stored
        // response is bound to the full request fingerprint, so a changed scope or resource never matches.
        const replayed = await rtAdapter.replayHostedRotation({ predecessor: presented[0], clientId: clientId[0],
          fingerprint: shape.fingerprint }).catch(() => undefined);
        if (replayed) {
          ctx.status = 200;
          ctx.set("cache-control", "no-store");
          ctx.set("pragma", "no-cache");
          ctx.body = replayed;
          ctx.state.replayedClientId = clientId[0];
          provider.emit("grant.replayed", ctx);
          return;
        }
        ctx.state.hostedRefreshReplay = {
          predecessor: presented[0],
          clientId: clientId[0],
          fingerprint: shape.fingerprint,
          remembered: false,
        };
      }
      await next();
      if (eligible && !ctx.state.hostedRefreshReplay?.remembered && ctx.status === 200 &&
          typeof ctx.body?.refresh_token === "string" && ctx.body.refresh_token !== presented[0]) {
        // Fallback for non-transactional adapters (e.g. memory/mock): a failure only means a later repeat takes reuse.
        await rtAdapter.rememberHostedRotation({ predecessor: presented[0],
          successor: ctx.body.refresh_token, clientId: clientId[0], fingerprint: shape.fingerprint, body: ctx.body }).catch(() => false);
      }
    };
    if (isNonAdminRefresh && typeof rtAdapter.withHostedRefreshTransaction === "function") {
      await rtAdapter.withHostedRefreshTransaction(runRefresh, eligible ? {
        predecessor: presented[0],
        clientId: clientId[0],
        fingerprint: shape.fingerprint,
      } : null);
    } else {
      await runRefresh();
    }
  });
  for (const event of ["registration_create.error", "server_error"]) {
    provider.on(event, (ctx, error) => {
      if (ctx.path === "/reg") ctx.state.registrationFailure = registrationErrorResponse(error);
    });
  }
  provider.use(async (ctx, next) => {
    if (ctx.path !== "/reg") return next();
    ctx.req.headers.accept = "application/json";
    try { await next(); }
    catch (error) { ctx.state.registrationFailure = registrationErrorResponse(error); }
    const failure = ctx.state.registrationFailure;
    if (failure || ctx.status >= 400) {
      ctx.status = failure?.status ?? ctx.status;
      ctx.body = failure?.body ?? { error: "invalid_request",
        error_description: "registration requires POST on an enabled registration endpoint" };
      ctx.type = "application/json";
    }
  });
  provider.use(async (ctx, next) => {
    try { await next(); }
    finally { ctx.state.registrationSettle?.(ctx.status === 201); }
  });
  await bindProviderAdminNonceStore(provider, async ctx => {
    if (ctx.status < 400 && adminTransactionContext(false)?.token) {
      await adminLifecycle.recordToken(ctx.body);
    }
    const hostedRefresh = ctx.state.hostedRefreshReplay;
    const rtAdapter = adapter("RefreshToken");
    if (typeof rtAdapter.commitHostedRefreshRotation === "function" && ctx.status === 200) {
      const rememberInput = hostedRefresh && typeof ctx.body?.refresh_token === "string" &&
        ctx.body.refresh_token !== hostedRefresh.predecessor
        ? {
          predecessor: hostedRefresh.predecessor,
          successor: ctx.body.refresh_token,
          clientId: hostedRefresh.clientId,
          fingerprint: hostedRefresh.fingerprint,
          body: ctx.body,
        }
        : null;
      const committed = await rtAdapter.commitHostedRefreshRotation(rememberInput);
      if (committed && hostedRefresh && rememberInput) hostedRefresh.remembered = true;
    }
    if (ctx.status < 400 && ctx.oidc.entities.AccessToken) {
      await registrationStore.markUsed(ctx.oidc.entities.Client.clientId);
    }
  });
  provider.use(async (ctx, next) => {
    // oidc-provider filters unknown authorization scopes. Refuse escalation
    // explicitly rather than silently turning it into a narrower request.
    let gateRefusal;
    const adminOpen = ctx.path === "/authorize" && ctx.query.resource === ADMIN_RESOURCE
      && await effectiveAdminGate({ onRefusal: code => { gateRefusal = code; } }) === "open";
    if (ctx.path === "/authorize" && typeof ctx.query.scope === "string" &&
        ctx.query.scope.split(" ").filter(Boolean).some((scope) => !CLIENT_SCOPES.includes(scope) &&
          !(adminOpen &&
            adminConsentOptions().some(o => o.available && o.scope === scope)))) {
      // This middleware precedes the provider's error handler. Preserve the
      // scope refusal while recording the gate cause through its normal logger.
      provider.emit("authorization.error", ctx, gateRefusal
        ? new AdminConsentError(gateRefusal, 503) : new errors.InvalidScope("requested scope is not allowed"));
      ctx.status = 400;
      ctx.body = { error: "invalid_scope" };
      return;
    }
    await next();
    // Koa copies Location into redirect bodies. Callback data belongs only in
    // the protocol header for all provider redirects, including logout.
    if (ctx.status >= 300 && ctx.status < 400 &&
        ctx.response.get("location")) {
      ctx.body = "";
    }
    const entities = ctx.oidc?.entities;
    if ((entities?.AuthorizationCode || entities?.AccessToken) && ctx.status < 400 &&
        ctx.path.startsWith("/authorize")) {
      await registrationStore.markUsed(entities.Client.clientId);
    }
  });
  return provider;
}
