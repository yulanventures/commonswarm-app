// Ordinary MCP interactions: verified GoTrue callbacks and bound consent inputs
// produce live-bound login reuse or an activated P9b finish handoff.
// OAuth freshness, live sessions, Origin/CSRF and request bindings remain required;
// admin dispatch stays separate and provider results never enter page inputs.
import { AUTH_PROVIDER_CATALOG } from "./auth-provider-catalog.js";
import { sessionReuseDecision } from "./session-policy.js";

import { randomUUID } from "node:crypto";
import { errors } from "oidc-provider";

import {
  assertAllowedOrigin,
  consentSecurityHeaders,
  INTERACTION_SECURITY_HEADERS,
  opaqueMatches,
  parseCookies,
  SESSION_COOKIE,
  sessionCookie,
} from "./browser-security.js";
import { ClientError, InteractionStateError } from "./client-error.js";
import { CONSENT_SUBMIT_PATH, formatRedirectDestination, renderConsentPage, renderSignInPage, renderDifferentAccountPage, renderConsentResultPage } from "./interaction-page.js";
import { metadataUrlAllowed } from "./metadata-fetch.js";
import { RESOURCE, RESOURCE_SCOPES } from "./provider.js";

export function respond(response, status, body, headers = {}) {
  response.writeHead(status, {
    ...INTERACTION_SECURITY_HEADERS,
    "content-type": "application/json; charset=utf-8",
    ...headers,
  });
  response.end(JSON.stringify(body));
}

function respondHtml(response, status, body, headers) {
  response.writeHead(status, {
    ...INTERACTION_SECURITY_HEADERS,
    "content-type": "text/html; charset=utf-8",
    ...headers,
  });
  response.end(body);
}

export async function readBody(request, maximumBytes, timeoutMs) {
  const chunks = [];
  let received = 0;
  let timedOut = false;
  const timeout = setTimeout(() => {
    timedOut = true;
    request.destroy(new Error("request body read timeout"));
  }, timeoutMs);
  timeout.unref?.();
  try {
    for await (const chunk of request) {
      received += chunk.length;
      if (received > maximumBytes) {
        throw new ClientError(413);
      }
      chunks.push(chunk);
    }
  } catch (error) {
    if (error instanceof ClientError) throw error;
    if (timedOut) throw new ClientError(400);
    throw error;
  } finally {
    clearTimeout(timeout);
  }
  const source = Buffer.concat(chunks).toString("utf8");
  const contentType = String(request.headers["content-type"] ?? "").split(";", 1)[0].trim();
  if (contentType === "application/x-www-form-urlencoded") {
    const parameters = new URLSearchParams(source);
    return {
      format: "form",
      value: {
        ...Object.fromEntries(parameters),
        selection_version: Number(parameters.get("selection_version")),
        csrf_token: parameters.get("csrf_token"),
        workspace_ids: parameters.getAll("workspace_ids"),
        home_workspace_id: parameters.get("home_workspace_id"),
        scope_names: parameters.getAll("scope_names"),
      },
    };
  }
  try {
    return { format: "json", value: JSON.parse(source) };
  } catch {
    throw new ClientError(400);
  }
}

export function identity(session, oidcSession, lastLogin) {
  const login = lastLogin?.accountId === session.user_id ? lastLogin : oidcSession;
  const provider = login?.accountId === session.user_id && Array.isArray(login.amr)
    ? AUTH_PROVIDER_CATALOG.find(({ id }) => login.amr.includes(id))?.id ?? null
    : null;
  return {
    userId: session.user_id,
    email: session.user_email,
    provider,
    displayName: session.user_display_name,
    identityVerified: session.authenticated_at !== null,
    interactiveAuthAtSeconds: session.authenticated_at === null
      ? null
      : Math.floor(new Date(session.authenticated_at).getTime() / 1000),
    // The GoTrue session this browser session is bound to; the command transaction admits it under
    // the credential fence (CS-E04) before any grant or workspace change.
    sessionId: typeof session.gotrue_session_id === "string" ? session.gotrue_session_id : null,
  };
}

export function oidcLogin(session, details) {
  const { provider } = identity(session, details.session, details.lastSubmission?.login);
  return { accountId: session.user_id,
    ts: Math.floor(new Date(session.authenticated_at).getTime() / 1000),
    ...(provider ? { amr: [provider] } : {}) };
}

async function findClient(provider, clientId) {
  if (!provider?.Client?.find) return undefined;
  try {
    return await provider.Client.find(clientId);
  } catch {
    return undefined;
  }
}

async function clientConsentDisplay(provider, clientId, redirectUri) {
  const client = await findClient(provider, clientId);
  if (metadataUrlAllowed(clientId)) {
    return { verified: true, primary: new URL(clientId).host,
      metadataHost: new URL(clientId).hostname, declaredName: client?.clientName ?? null };
  }
  return {
    verified: false,
    primary: formatRedirectDestination(redirectUri),
    declaredName: client?.clientName ?? null,
  };
}

async function consentReturnDestination(provider, attempt) {
  if (!attempt || attempt.resource !== RESOURCE) return {};
  const client = await findClient(provider, attempt.client_id);
  // Never build a return link from submitted parameters or an OAuth callback.
  if (!client?.redirectUris?.includes(attempt.redirect_uri)) return {};
  const name = client.clientName || new URL(attempt.redirect_uri).hostname;
  const uri = client.clientUri;
  if (typeof uri !== "string" || /[\s\u0000-\u001f\u007f\\]/u.test(uri)) return { clientName: name };
  try {
    const url = new URL(uri);
    if (url.protocol !== "https:" || url.username || url.password || url.hash ||
        url.origin !== new URL(attempt.redirect_uri).origin) return { clientName: name };
    return { clientName: name, restartUrl: url.href };
  } catch {
    return { clientName: name };
  }
}

export async function ensureSession(request, response, store) {
  const supplied = parseCookies(request.headers.cookie).get(SESSION_COOKIE);
  if (supplied) {
    const session = await store.requireSession(supplied);
    if (session) {
      response.setHeader("set-cookie", sessionCookie(supplied));
      return { id: supplied, session };
    }
  }
  const id = await store.createSession();
  response.setHeader("set-cookie", sessionCookie(id));
  return { id, session: await store.requireSession(id) };
}

export function bindingFromDetails(uid, sessionId, details, session) {
  const params = details?.params;
  if (!params || typeof params !== "object" || Array.isArray(params) ||
      Array.isArray(params.resource) || typeof params.resource !== "string" ||
      typeof params.client_id !== "string" || typeof params.redirect_uri !== "string" ||
      typeof params.code_challenge !== "string") {
    throw new Error("OAuth interaction binding is incomplete");
  }
  return {
    interactionUid: uid,
    sessionId,
    // Only the validated CommonSwarm session supplies identity. Provider
    // sessions and request parameters cannot authenticate this browser.
    userId: session?.authenticated_at != null ? session.user_id : null,
    clientId: params.client_id,
    redirectUri: params.redirect_uri,
    resource: params.resource,
    scopes: String(params.scope ?? "").split(" ").filter(Boolean),
    pkceChallenge: params.code_challenge,
    oauthState: params.state,
  };
}

function consentPromptDetails(details) {
  if (details?.prompt?.name !== "consent" || !details.prompt.details ||
      typeof details.prompt.details !== "object" || Array.isArray(details.prompt.details)) {
    throw new Error("consent interaction prompt details are incomplete");
  }
  const promptDetails = details.prompt.details;
  for (const value of [promptDetails.missingOIDCScope, promptDetails.missingOIDCClaims]) {
    if (value !== undefined && (!Array.isArray(value) ||
        value.some((item) => typeof item !== "string"))) {
      throw new Error("consent interaction prompt details are malformed");
    }
  }
  const resourceScopes = promptDetails.missingResourceScopes;
  if (resourceScopes !== undefined && (!resourceScopes || typeof resourceScopes !== "object" ||
      Array.isArray(resourceScopes) || Object.values(resourceScopes).some((scopes) =>
        !Array.isArray(scopes) || scopes.some((scope) => typeof scope !== "string")))) {
    throw new Error("consent interaction prompt details are malformed");
  }
  return promptDetails;
}

export function createInteractionHandler({
  provider,
  store,
  gotrue,
  consentOrchestrator,
  workspaceReader,
  finishFlow,
  allowedOrigins,
  callbackUrl,
  maxBodyBytes = 64 * 1024,
  bodyReadTimeoutMs = 10_000,
}) {
  return async function handleInteraction(request, response, url, routeResource) {
    if (url.pathname === "/oauth/callback/gotrue") {
      const interactionUid = url.searchParams.get("interaction");
      const state = url.searchParams.get("state");
      const code = url.searchParams.get("code");
      const selectedProvider = url.searchParams.get("provider");
      const sessionId = parseCookies(request.headers.cookie).get(SESSION_COOKIE);
      if (request.method !== "GET" || !interactionUid || !state || !code || !sessionId ||
          !gotrue.providers?.includes(selectedProvider)) {
        throw new InteractionStateError("invalid_callback");
      }
      const pending = await store.consumeSignIn(interactionUid, sessionId, state, selectedProvider);
      const result = await gotrue.exchange({ code, verifier: pending.signin_pkce_verifier, provider: selectedProvider });
      await store.attachUser(interactionUid, sessionId, {
        id: result.identity.userId,
        email: result.identity.email,
        displayName: result.identity.displayName,
        identityVerified: result.identity.identityVerified,
        gotrueSessionId: result.identity.gotrueSessionId,
        interactiveAuthAtSeconds: result.identity.interactiveAuthAtSeconds,
      });
      // Only hosted MCP uses this callback write. Admin artifacts retain their
      // existing transaction boundary. The provider/state pair was checked above.
      if (pending.resource === RESOURCE) {
        const interaction = await provider.Interaction.find(interactionUid);
        if (!interaction) throw new InteractionStateError("interaction_expired");
        interaction.lastSubmission = { ...interaction.lastSubmission,
          login: { accountId: result.identity.userId, amr: [selectedProvider],
            ts: result.identity.interactiveAuthAtSeconds } };
        await interaction.persist();
      }
      const rotated = await store.rotateSession(sessionId);
      response.writeHead(303, {
        ...INTERACTION_SECURITY_HEADERS,
        "set-cookie": sessionCookie(rotated),
        location: `/interaction/${encodeURIComponent(interactionUid)}`,
      });
      response.end();
      return true;
    }

    const match = /^\/interaction\/([^/]+)(?:\/(selection|consent|switch-account|sign-in))?$/u.exec(url.pathname);
    if (!match) return false;
    let interactionUid;
    try {
      interactionUid = decodeURIComponent(match[1]);
    } catch (error) {
      if (!(error instanceof URIError)) throw error;
      throw new InteractionStateError("interaction_expired");
    }
    if (`/interaction/${interactionUid}` === CONSENT_SUBMIT_PATH) return false;
    const operation = match[2] ?? "view";
    let parsed;
    let body;
    if (request.method === "POST" && ["selection", "consent", "switch-account"].includes(operation)) {
      parsed = await readBody(request, maxBodyBytes, bodyReadTimeoutMs);
      body = parsed.value;
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        throw new ClientError(400);
      }
    }
    const browser = await ensureSession(request, response, store);

    async function unavailableConsent(status = 410) {
      if (request.method !== "POST" || operation !== "consent") return false;
      try {
        assertAllowedOrigin(request.headers.origin, allowedOrigins);
      } catch (error) {
        if (error?.code !== "origin_forbidden") throw error;
        respond(response, 403, { error: "origin_forbidden" });
        return true;
      }
      const csrfToken = parsed.format === "form" ? body.csrf_token : request.headers["x-cswarm-csrf"];
      if (typeof csrfToken !== "string" || csrfToken.length < 20) {
        respond(response, 403, { error: "csrf_required" });
        return true;
      }
      const attempt = await store.findConsentAttempt(interactionUid, browser.id);
      const completed = attempt?.resource === RESOURCE && attempt.unexpired &&
        attempt.completed_at != null && attempt.consent_token_consumed_at != null &&
        opaqueMatches(csrfToken, attempt.consent_token_hash);
      // JSON consumers retain the existing expired error. HTML acknowledges only
      // the original completed submission, without resuming or granting again.
      if (String(request.headers.accept ?? "").includes("application/json")) {
        throw new InteractionStateError("interaction_expired");
      }
      const destination = completed || (attempt?.completed_at == null && attempt?.resource === RESOURCE)
        ? await consentReturnDestination(provider, attempt) : {};
      respondHtml(response, completed ? 409 : status, renderConsentResultPage({ completed, ...destination }));
      return true;
    }
    let details;
    try {
      details = await provider.interactionDetails(request, response);
    } catch (error) {
      // The pinned provider uses this class for missing/expired interactions,
      // missing interaction cookies, and unavailable/changed provider sessions.
      if (!(error instanceof errors.SessionNotFound)) throw error;
      if (await unavailableConsent()) return true;
      throw new InteractionStateError("interaction_expired", undefined, { cause: error });
    }
    if (details.uid !== interactionUid) {
      throw new InteractionStateError("interaction_mismatch");
    }
    // Dispatch after the existing body/session checks so ordinary MCP keeps
    // its error precedence, including 413 for oversized completed submissions.
    if (routeResource && await routeResource(details, { browser, parsed })) return true;
    // Permanent defense: this handler can only create hosted MCP authority.
    // Never rely on resource metadata or an issuance flag to enforce this.
    const resources = Array.isArray(details.params?.resource)
      ? details.params.resource : [details.params?.resource];
    if (resources.includes("https://api.commonswarm.com/admin")) {
      respond(response, 400, { error: "invalid_target" });
      return true;
    }
    let bound;
    try {
      bound = await store.bindInteraction(
        bindingFromDetails(interactionUid, browser.id, details, browser.session),
      );
    } catch (error) {
      if (!(error instanceof InteractionStateError) || error.code !== "interaction_binding_mismatch") throw error;
      // A live binding refusal keeps its 409 contract and original JSON error.
      if (String(request.headers.accept ?? "").includes("application/json")) throw error;
      if (await unavailableConsent(error.status)) return true;
      throw error;
    }
    const session = await store.requireSession(browser.id);
    // P2 reads the original GoTrue authentication event, never a refresh/return
    // timestamp. Current providers offer account selection, not forced login.
    const reuse = await sessionReuseDecision(session, details.params, { pool: store.pool });
    const prompts = String(details.params.prompt ?? "").split(/\s+/u);
    if (prompts.includes("none") && (!reuse.allowed || details.prompt?.name !== "login")) {
      await provider.interactionFinished(request, response, {
        error: reuse.allowed ? "interaction_required" : "login_required",
      }, { mergeWithLastSubmission: false });
      return true;
    }
    if (prompts.includes("login") || session?.user_id && !reuse.allowed) {
      const fresh = prompts.includes("login") || reuse.reason === "fresh_login_required";
      respond(response, fresh ? 400 : 403, {
        error: fresh ? "unsupported_fresh_login" : "authentication_required",
        message: fresh ? "This sign-in provider cannot prove a new authentication. Return to your client and start a new connection."
          : "Sign-in is no longer available. Return to your client and start a new connection.",
      });
      return true;
    }
    if (bound.user_id && session?.user_id && bound.user_id !== session.user_id) {
      respondHtml(response, 409, renderDifferentAccountPage());
      return true;
    }
    const switchAccount = { action: `/interaction/${encodeURIComponent(interactionUid)}/switch-account` };

    async function consentHeaders() {
      const redirectUri = details.params.redirect_uri;
      // Non-HTTPS callbacks need the provider-approved native client's metadata.
      // Pass only its registered URIs, never a request-supplied scheme allowlist.
      const client = new URL(redirectUri).protocol !== "https:"
        ? await findClient(provider, details.params.client_id)
        : null;
      const native = client?.applicationType === "native";
      return consentSecurityHeaders(redirectUri, { allowLoopback: native,
        registeredRedirectUris: native ? client.redirectUris : [] });
    }

    if (request.method === "GET" && ["view", "sign-in"].includes(operation)) {
      if (!session?.user_id) {
        const choices = gotrue.providers ?? [];
        const selectedProvider = url.searchParams.get("provider");
        if (selectedProvider !== null && !choices.includes(selectedProvider)) {
          respond(response, 400, { error: "invalid_provider" });
          return true;
        }
        const selectAccount = url.searchParams.get("select_account") === "1";
        if (selectedProvider === null && (choices.length > 1 || operation === "sign-in")) {
          respondHtml(response, 200, renderSignInPage({ interactionUid, providers: choices, selectAccount }));
          return true;
        }
        const signIn = gotrue.begin({ callbackUrl, interactionUid,
          provider: selectedProvider ?? choices[0], selectAccount });
        await store.beginSignIn(interactionUid, browser.id, signIn);
        response.writeHead(303, { ...INTERACTION_SECURITY_HEADERS, location: signIn.url.toString() });
        response.end();
        return true;
      }
      if (details.prompt?.name === "login") {
        await provider.interactionFinished(request, response, {
          login: oidcLogin(session, details),
        }, { mergeWithLastSubmission: false });
        return true;
      }
      if (details.prompt?.name !== "consent") throw new Error("unsupported interaction prompt");
      consentPromptDetails(details);
      const currentIdentity = identity(session, details.session, details.lastSubmission?.login);
      const workspaces = await workspaceReader(currentIdentity);
      const progress = await consentOrchestrator.status?.(interactionUid) ?? [];
      const homeWorkspaceId = progress.find((step) => step.kind === "begin")?.workspaceId ?? null;
      const csrf = await store.issueConsentToken(interactionUid, browser.id, session.user_id);
      respondHtml(response, 200, renderConsentPage({
        interactionUid,
        redirectUri: details.params.redirect_uri,
        clientDisplay: await clientConsentDisplay(provider, details.params.client_id, details.params.redirect_uri),
        identity: currentIdentity,
        switchAccount,
        workspaces,
        selectedWorkspaceIds: bound.selected_workspace_ids ?? [],
        homeWorkspaceId,
        selectionLocked: bound.commonswarm_grant_id != null,
        selectionVersion: csrf.selectionVersion,
        csrfToken: csrf.token,
        progress,
      }), await consentHeaders());
      return true;
    }

    if (request.method !== "POST" || !["selection", "consent", "switch-account"].includes(operation)) {
      respond(response, 405, { error: "method_not_allowed" }, { allow: ["view", "sign-in"].includes(operation) ? "GET" : "POST" });
      return true;
    }
    try {
      assertAllowedOrigin(request.headers.origin, allowedOrigins);
    } catch (error) {
      if (error?.code !== "origin_forbidden") throw error;
      respond(response, 403, { error: "origin_forbidden" });
      return true;
    }
    if (!session?.user_id || bound.user_id !== session.user_id) {
      respond(response, 403, { error: "authentication_required" });
      return true;
    }
    const csrfToken = parsed.format === "form"
      ? body.csrf_token
      : request.headers["x-cswarm-csrf"];
    if (typeof csrfToken !== "string" || csrfToken.length < 20) {
      respond(response, 403, { error: "csrf_required" });
      return true;
    }
    if (operation === "switch-account") {
      const next = await store.switchAccount({ interactionUid, sessionId: browser.id,
        userId: session.user_id, token: csrfToken });
      response.writeHead(303, { ...INTERACTION_SECURITY_HEADERS,
        "set-cookie": [sessionCookie(browser.id, { clear: true }), sessionCookie(next)],
        location: `/interaction/${encodeURIComponent(interactionUid)}/sign-in?select_account=1` });
      response.end();
      return true;
    }
    async function invalidRequest(message, selectedWorkspaceIds = [], workspaces, refreshToken = false) {
      if (parsed.format !== "form" || operation !== "consent") {
        respond(response, 400, { error: "invalid_request" });
        return;
      }
      const csrf = refreshToken
        ? await store.issueConsentToken(interactionUid, browser.id, session.user_id)
        : { selectionVersion: body.selection_version, token: csrfToken };
      respondHtml(response, 400, renderConsentPage({
        interactionUid,
        redirectUri: details.params.redirect_uri,
        clientDisplay: await clientConsentDisplay(provider, details.params.client_id, details.params.redirect_uri),
        identity: identity(session, details.session, details.lastSubmission?.login),
        switchAccount,
        workspaces: workspaces ?? await workspaceReader(identity(session)),
        selectedWorkspaceIds,
        selectionLocked: bound.commonswarm_grant_id != null,
        homeWorkspaceId: null,
        selectionVersion: csrf.selectionVersion,
        csrfToken: csrf.token,
        validationError: message,
      }), await consentHeaders());
    }
    if (!Number.isSafeInteger(body.selection_version)) {
      await invalidRequest("Reload the workspace selection and try again.", [], undefined, true);
      return true;
    }

    if (operation === "selection") {
      if (!Array.isArray(body.workspace_ids) ||
          body.workspace_ids.some((id) => typeof id !== "string")) {
        respond(response, 400, { error: "invalid_request" });
        return true;
      }
      const available = await workspaceReader(identity(session));
      const availableIds = new Set(available.map((workspace) => workspace.id));
      if (body.workspace_ids.some((id) => !availableIds.has(id))) {
        respond(response, 403, { error: "workspace_forbidden" });
        return true;
      }
      const selected = await store.selectWithToken({
        interactionUid,
        sessionId: browser.id,
        userId: session.user_id,
        token: csrfToken,
        selectionVersion: body.selection_version,
        workspaceIds: body.workspace_ids,
      });
      respond(response, 200, {
        selection_version: selected.interaction.selection_version,
        csrf_token: selected.token,
      });
      return true;
    }

    const promptDetails = consentPromptDetails(details);
    const formWorkspaceIds = parsed.format === "form" ? body.workspace_ids : null;
    if (formWorkspaceIds !== null && (!Array.isArray(formWorkspaceIds) ||
        formWorkspaceIds.some((id) => typeof id !== "string"))) {
      await invalidRequest("Select at least one workspace for this connection.");
      return true;
    }
    const available = formWorkspaceIds === null ? null : await workspaceReader(identity(session));
    if (formWorkspaceIds !== null) {
      const availableIds = new Set(available.map((workspace) => workspace.id));
      if (formWorkspaceIds.some((id) => !availableIds.has(id))) {
        respond(response, 403, { error: "workspace_forbidden" });
        return true;
      }
    }
    const selectedWorkspaceIds = [...new Set(formWorkspaceIds ?? bound.selected_workspace_ids ?? [])];
    if (parsed.format === "form" && selectedWorkspaceIds.length === 1 && !body.home_workspace_id) {
      body.home_workspace_id = selectedWorkspaceIds[0];
    }
    if (typeof body.home_workspace_id !== "string" ||
        (parsed.format === "form" && !selectedWorkspaceIds.includes(body.home_workspace_id))) {
      // Validation keeps the form's token and CAS version usable for correction.
      await invalidRequest(selectedWorkspaceIds.length === 0
        ? "Select at least one workspace for this connection."
        : "Choose a home workspace for this connection.", selectedWorkspaceIds, available);
      return true;
    }
    const consent = formWorkspaceIds === null
      ? await store.consumeConsent({
          interactionUid,
          sessionId: browser.id,
          userId: session.user_id,
          token: csrfToken,
          selectionVersion: body.selection_version,
        })
      : await store.selectAndConsumeConsent({
          interactionUid,
          sessionId: browser.id,
          userId: session.user_id,
          token: csrfToken,
          selectionVersion: body.selection_version,
          workspaceIds: formWorkspaceIds,
        });
    if (!Array.isArray(consent.selected_workspace_ids) ||
        !consent.selected_workspace_ids.includes(body.home_workspace_id)) {
      await invalidRequest("Choose a home workspace for this connection.", [], undefined, true);
      return true;
    }
    let grant = consent.provider_grant_id
      ? await provider.Grant.find(consent.provider_grant_id)
      : undefined;
    if (!grant) {
      grant = new provider.Grant({ accountId: session.user_id, clientId: consent.client_id });
      // Prompt details are a delta against the provider session's old grant.
      // This connection gets its own manifest-bound grant, so authorize the
      // full validated request, including scopes already met by that old grant.
      const requestedScopes = String(details.params.scope ?? "").split(" ").filter(Boolean);
      grant.addOIDCScope(requestedScopes.join(" "));
      grant.addResourceScope(details.params.resource,
        requestedScopes.filter((scope) => RESOURCE_SCOPES.includes(scope)).join(" "));
      if (promptDetails.missingOIDCClaims) {
        grant.addOIDCClaims(promptDetails.missingOIDCClaims);
      }
      const providerGrantId = await grant.save();
      const persisted = await store.bindProviderGrant(interactionUid, providerGrantId,
        consent.commonswarm_grant_id ?? randomUUID());
      consent.provider_grant_id = persisted.provider_grant_id;
      consent.commonswarm_grant_id = persisted.commonswarm_grant_id;
    }
    let grantActivated = false;
    try {
      const live = await store.requireSession(browser.id);
      if (live?.user_id !== session.user_id ||
          !(await sessionReuseDecision(live, details.params, { pool: store.pool })).allowed) {
        throw new InteractionStateError("interaction_expired");
      }
      await consentOrchestrator.activate({
        interactionRef: interactionUid,
        providerGrantId: consent.provider_grant_id,
        clientId: consent.client_id,
        identity: identity(session, details.session, details.lastSubmission?.login),
        workspaceIds: consent.selected_workspace_ids,
        homeWorkspaceId: body.home_workspace_id,
        grantId: consent.commonswarm_grant_id,
      });
      grantActivated = true;
      // Activation and provider persistence have separate idempotent retries.
      // A crash or revocation at either boundary must not reach finish/code.
      if (provider.Grant.adapter?.promoteHostedGrant) {
        await provider.Grant.adapter.promoteHostedGrant(consent.provider_grant_id, {
          hostedGrantId: consent.commonswarm_grant_id,
          accountId: session.user_id,
          clientId: consent.client_id,
        });
        grant = await provider.Grant.find(consent.provider_grant_id);
        if (!grant) throw new errors.InvalidGrant("activated Grant unavailable");
      }
    } catch (error) {
      const progress = await consentOrchestrator.status?.(interactionUid) ??
        (error.consentProgress?.succeeded ?? []).map((step) => ({ ...step, complete: true }));
      const activated = grantActivated || progress.some(
        (step) => step.complete && step.kind === "activate",
      );
      if (parsed.format !== "form") {
        respond(response, 502, {
          error: "consent_incomplete",
          inactive: !activated,
          succeeded: progress.filter((step) => step.complete).map((step) => ({
            kind: step.kind,
            workspace_id: step.workspaceId,
          })),
        });
        return true;
      }
      const retry = await store.issueConsentToken(interactionUid, browser.id, session.user_id);
      const workspaces = await workspaceReader(identity(session));
      respondHtml(response, 502, renderConsentPage({
        interactionUid,
        redirectUri: details.params.redirect_uri,
        clientDisplay: await clientConsentDisplay(provider, consent.client_id, details.params.redirect_uri),
        identity: identity(session, details.session, details.lastSubmission?.login),
        switchAccount: null,
        workspaces,
        selectedWorkspaceIds: consent.selected_workspace_ids,
        homeWorkspaceId: body.home_workspace_id,
        selectionLocked: true,
        selectionVersion: retry.selectionVersion,
        csrfToken: retry.token,
        progress,
        failure: "CommonSwarm could not finish every consent step.",
      }), await consentHeaders());
      return true;
    }
    const providerResult = {
      ...(details.session?.accountId && details.session.accountId !== session.user_id
        ? { login: oidcLogin(session, details) } : {}),
      consent: { grantId: consent.provider_grant_id },
    };
    if (finishFlow && details.params.resource === RESOURCE) {
      const workspaces = available ?? await workspaceReader(identity(session));
      const home = workspaces.find(workspace => workspace.id === body.home_workspace_id);
      if (!home) throw new InteractionStateError("interaction_expired");
      const { clientId, redirectUri, resource, scopes, pkceChallenge, oauthState } =
        bindingFromDetails(interactionUid, browser.id, details, session);
      return await finishFlow.prepareFinish(request, response, {
        interactionUid, sessionId: browser.id, userId: session.user_id,
        request: { clientId, redirectUri, resource, scopes, pkceChallenge, oauthState: oauthState ?? null },
      }, {
        providerResult,
        displayModel: {
          clientDisplay: await clientConsentDisplay(provider, consent.client_id, details.params.redirect_uri),
          identity: identity(session, details.session, details.lastSubmission?.login),
          workspaceCount: consent.selected_workspace_ids.length,
          homeWorkspaceName: home.name,
        },
      });
    }
    await store.complete(interactionUid);
    await provider.interactionFinished(request, response, providerResult);
    return true;
  };
}
