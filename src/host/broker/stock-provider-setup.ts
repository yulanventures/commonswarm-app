/**
 * Local-owner provider setup on the stock tunnel: the exact inbound payload allowlists for the
 * twelve admitted calls, the outbound sanitizers that emit the pinned upstream wire shapes, and
 * the managed policy summary the upstream client reads to hide what stays denied.
 *
 * Security invariants:
 * - Only the calls listed here are ever forwarded, each with an exact key set. An unknown key,
 *   a terminal response, a `targetVersion`, or a `returnUrl` refuses the whole request.
 * - Every instance must be a built-in provider. The caller intersects it with the host's
 *   `policy.allowed_providers` before and after every await.
 * - Outbound states are rebuilt field by field. Executable paths, environment values, secret
 *   references, direct endpoints, account emails and raw installer or terminal output never
 *   reach the renderer. Sign-in URLs are https without userinfo.
 * - A terminal interaction, or a browser or device-code interaction without a safe URL, fails
 *   the flow closed instead of being offered.
 */
import { isRuntimeMode } from "../engine-adapter/types.js";
import {
  BUILTIN_LOCAL_PROVIDER_IDS, isBuiltinLocalProviderId, sanitizeProviderAuthUrl,
  type BuiltinLocalProviderId,
} from "../engine-adapter/local-provider-auth.js";
import {
  isAdmittedHostScopedStockBinding, isHostScopedStockBinding, isLinkLocalOrMetadataHost, isLocalOwnerStockScope, stockMcpServerIcon,
  stockMcpTransportSummary, stockRecord, type StockBinding, type StockRecord,
} from "./stock-scope.js";

export const STOCK_PROVIDER_SETUP_WRITES = [
  "provider.auth.start", "provider.auth.respond", "provider.auth.complete", "provider.auth.cancel",
  "provider.auth.logout", "provider.auth.removeMethod",
  "provider.install.start", "provider.install.cancel", "provider.install.remove",
  "server.updateProvider",
] as const;
export const STOCK_PROVIDER_SETUP_STREAMS = ["provider.auth.subscribe", "provider.install.subscribe"] as const;

export type StockProviderSetupWrite = (typeof STOCK_PROVIDER_SETUP_WRITES)[number];
export type StockProviderSetupStream = (typeof STOCK_PROVIDER_SETUP_STREAMS)[number];
export type StockProviderSetupMethod = StockProviderSetupWrite | StockProviderSetupStream;

/** A request that passed the allowlist. `payload` is the exact object forwarded to the engine. */
export interface StockProviderSetupInput<Method extends StockProviderSetupMethod = StockProviderSetupMethod> {
  readonly method: Method;
  readonly provider: BuiltinLocalProviderId;
  readonly payload: StockRecord;
}

export type StockProviderSetupText = (text: string) => string | null;

/** The scope the upstream client requires before it renders any provider setup control. */
export const STOCK_PROVIDERS_MANAGE_SCOPE = "providers:manage";
export const STOCK_PROVIDER_AUTH_UNAVAILABLE = "This sign-in method is not available here.";

const WRITES = new Set<string>(STOCK_PROVIDER_SETUP_WRITES);
const STREAMS = new Set<string>(STOCK_PROVIDER_SETUP_STREAMS);
const CONTROL = /[\x00-\x1f\x7f]/;
const MAX_ID = 128;
const MAX_METHODS = 32;
const MAX_FIELDS = 16;
const MAX_CREDENTIAL_VALUE = 16_384;
const MAX_CALLBACK = 16_384;
const MAX_TEXT = 320;
const MAX_VERSION = 64;
const MAX_BYTES = Number.MAX_SAFE_INTEGER;

const KEYS: Readonly<Record<StockProviderSetupMethod, {
  readonly required: readonly string[]; readonly optional?: readonly string[];
}>> = {
  "provider.auth.start": { required: ["instanceId"], optional: ["methodId", "callbackMode"] },
  "provider.auth.respond": { required: ["instanceId", "flowId", "interactionId", "response"] },
  "provider.auth.complete": { required: ["instanceId", "flowId", "callbackUrl"] },
  "provider.auth.cancel": { required: ["instanceId", "flowId"] },
  "provider.auth.logout": { required: ["instanceId"] },
  "provider.auth.removeMethod": { required: ["instanceId", "methodId"] },
  "provider.auth.subscribe": { required: ["instanceId"] },
  "provider.install.start": { required: ["instanceId"] },
  "provider.install.cancel": { required: ["instanceId", "operationId"] },
  "provider.install.remove": { required: ["instanceId"] },
  "provider.install.subscribe": { required: ["instanceId"] },
  "server.updateProvider": { required: ["provider", "instanceId"] },
};

export function isStockProviderSetupWrite(method: unknown): method is StockProviderSetupWrite {
  return typeof method === "string" && WRITES.has(method);
}

export function isStockProviderSetupStream(method: unknown): method is StockProviderSetupStream {
  return typeof method === "string" && STREAMS.has(method);
}

function plain(value: unknown): StockRecord | null {
  const record = stockRecord(value);
  if (!record) return null;
  const prototype = Object.getPrototypeOf(record);
  return prototype === Object.prototype || prototype === null ? record : null;
}

function exactKeys(record: StockRecord, required: readonly string[], optional: readonly string[] = []): boolean {
  const keys = Object.keys(record);
  return required.every((key) => Object.hasOwn(record, key)) &&
    keys.every((key) => required.includes(key) || optional.includes(key));
}

function setupId(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_ID && value === value.trim() &&
    !CONTROL.test(value) ? value : null;
}

function authResponse(raw: unknown): StockRecord | null {
  const response = plain(raw);
  if (!response) return null;
  if (response.type === "browser") {
    return exactKeys(response, ["type", "action"]) && (response.action === "accept" || response.action === "decline")
      ? { type: "browser", action: response.action } : null;
  }
  if (response.type === "credentials") {
    const values = plain(response.values);
    if (!values || !exactKeys(response, ["type", "values"])) return null;
    const entries = Object.entries(values);
    if (entries.length === 0 || entries.length > MAX_FIELDS) return null;
    const out: Record<string, string> = {};
    for (const [key, value] of entries) {
      if (!setupId(key) || key in Object.prototype || typeof value !== "string" ||
          value.length > MAX_CREDENTIAL_VALUE) return null;
      out[key] = value;
    }
    return { type: "credentials", values: out };
  }
  // Terminal responses drive a pty the shell does not carry. They are refused, never forwarded.
  return null;
}

/**
 * Validates one renderer payload against the exact allowlist for `method`. Returns the payload to
 * forward, or null when the method is not admitted or the payload carries anything unexpected.
 */
export function stockProviderSetupInput(method: string, raw: unknown): StockProviderSetupInput | null {
  if (!WRITES.has(method) && !STREAMS.has(method)) return null;
  const admitted = method as StockProviderSetupMethod;
  const input = plain(raw);
  const keys = KEYS[admitted];
  if (!input || !exactKeys(input, keys.required, keys.optional)) return null;
  const provider = input.instanceId;
  if (!isBuiltinLocalProviderId(provider)) return null;
  const accept = (payload: StockRecord): StockProviderSetupInput => ({ method: admitted, provider, payload });
  switch (admitted) {
    case "provider.auth.start": {
      const methodId = input.methodId === undefined ? undefined : setupId(input.methodId);
      if (methodId === null) return null;
      if (input.callbackMode !== undefined && input.callbackMode !== "server" && input.callbackMode !== "client") return null;
      // The owner's browser runs on the engine's own machine, so the engine always receives the callback.
      return accept({ instanceId: provider, ...(methodId ? { methodId } : {}), callbackMode: "server" });
    }
    case "provider.auth.respond": {
      const flowId = setupId(input.flowId);
      const interactionId = setupId(input.interactionId);
      const response = authResponse(input.response);
      return flowId && interactionId && response ? accept({ instanceId: provider, flowId, interactionId, response }) : null;
    }
    case "provider.auth.complete": {
      const flowId = setupId(input.flowId);
      const callbackUrl = input.callbackUrl;
      if (!flowId || typeof callbackUrl !== "string" || !callbackUrl || callbackUrl !== callbackUrl.trim() ||
          callbackUrl.length > MAX_CALLBACK || CONTROL.test(callbackUrl)) return null;
      return accept({ instanceId: provider, flowId, callbackUrl });
    }
    case "provider.auth.cancel": {
      const flowId = setupId(input.flowId);
      return flowId ? accept({ instanceId: provider, flowId }) : null;
    }
    case "provider.auth.removeMethod": {
      const methodId = setupId(input.methodId);
      return methodId ? accept({ instanceId: provider, methodId }) : null;
    }
    case "provider.install.cancel": {
      const operationId = setupId(input.operationId);
      return operationId ? accept({ instanceId: provider, operationId }) : null;
    }
    case "server.updateProvider":
      // Built-in instances are named after their driver. No version or URL comes from the renderer.
      return input.provider === provider ? accept({ provider, instanceId: provider }) : null;
    case "provider.auth.logout":
    case "provider.auth.subscribe":
    case "provider.install.start":
    case "provider.install.remove":
    case "provider.install.subscribe":
      return accept({ instanceId: provider });
  }
}


/**
 * Local-owner writes that are not provider setup: issue tracker connections, source control
 * sign-in, MCP server sign-in (the Labs gateway and an agent's own sign-in notice), the servers
 * agents configure themselves, and the ACP registry. They reach the engine only through the owner
 * port, never the seat transport.
 */
export const STOCK_OWNER_RPC_WRITES = [
  "issueTrackers.connect", "issueTrackers.bindProject",
  "sourceControl.signInStart", "sourceControl.signInWait", "sourceControl.signInCancel",
  "mcpGateway.signIn.start", "mcpGateway.signIn.complete", "mcpGateway.signOut",
  "provider.mcpSignIn.start", "provider.mcpSignIn.complete", "tools.agentMcpServers",
  "server.prepareAcpRegistryAgent", "server.uninstallAcpRegistryManagedBinary",
  "server.acceptAcpRegistryUrlAuth", "server.logoutAcpRegistry",
  "server.setAcpRegistryProvider", "server.disableAcpRegistryProvider",
] as const;
export type StockOwnerRpcMethod = (typeof STOCK_OWNER_RPC_WRITES)[number];

/**
 * Calls that act on the whole environment rather than one project: only the local owner's
 * admitted host binding may make them. Every other owner call needs the owner's project binding.
 */
const OWNER_RPC_HOST_WRITES = new Set<string>([
  "mcpGateway.signIn.start", "mcpGateway.signIn.complete", "mcpGateway.signOut", "tools.agentMcpServers",
  "server.prepareAcpRegistryAgent", "server.uninstallAcpRegistryManagedBinary",
]);

/**
 * Project settings calls: they need the owner's project binding but no bound thread. Every other
 * project call also needs the bound thread.
 */
const OWNER_RPC_PROJECT_WRITES = new Set<string>([
  "issueTrackers.connect", "issueTrackers.bindProject",
  "sourceControl.signInStart", "sourceControl.signInWait", "sourceControl.signInCancel",
]);

/**
 * A request that passed the owner allowlist. `payload` is the exact object forwarded. `secrets`
 * are values the engine must never echo back; the bridge registers them before forwarding.
 */
export interface StockOwnerRpcInput {
  readonly method: StockOwnerRpcMethod;
  readonly payload: StockRecord;
  readonly secrets: readonly string[];
}

/** The live host authority an owner call is admitted against, read before and after each await. */
export interface StockOwnerRpcAccess {
  readonly allowedProviders: readonly string[];
  readonly allowedAcpAgents?: readonly string[];
}

const OWNER_RPC_WRITES = new Set<string>(STOCK_OWNER_RPC_WRITES);
const OWNER_KIND = /^[a-z][a-z0-9-]{0,63}$/;
const OWNER_ACCOUNT_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const OWNER_HOST = /^[A-Za-z0-9.-]+(?::\d{1,5})?$/;
const MAX_TRACKER_TOKEN = 4_096;
// A shorter token would match too much ordinary output once registered as a secret.
const MIN_TRACKER_TOKEN = 8;
const MAX_TRACKER_FIELD = 512;
const MAX_TRACKER_SCOPE = 1_024;
const MAX_TRACKER_ADDITIONAL_SCOPES = 250;
// The engine's gateway server name: lowercase, starting with a letter, at most 48 characters.
const MCP_SERVER_NAME = /^[a-z][a-z0-9_-]{0,47}$/;
// An agent's own server name, as its sign-in notice reports it.
const MCP_AGENT_SERVER_NAME = /^[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,255}$/;
const ACP_AGENT_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const OWNER_THREAD_ID = /^(?!.*\.\.)(?=[A-Za-z0-9_.:-]{1,128}$)[A-Za-z0-9_-][A-Za-z0-9_.-]*(?::[A-Za-z0-9_-][A-Za-z0-9_.-]*)*$/;
const PROVIDER_THREAD_ID = /^[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,255}$/;
const ELICITATION_ID = /^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,255}$/;
const ACP_PROVIDER_ID = /^[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,255}$/;
const ACP_API_TYPE = /^[a-z][a-z0-9._-]{0,63}$/;
const HEADER_NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;
const MAX_CALLBACK_URL = 16_384;
const MAX_HEADER_VALUE = 8_192;
const MAX_HEADERS = 16;
// A shorter value would match too much ordinary output once registered as a secret.
const MIN_SECRET = 8;
const CALLBACK_PORT_MIN = 20_000;
const CALLBACK_PORT_MAX = 60_000;
const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

export function isStockOwnerRpcWrite(method: unknown): method is StockOwnerRpcMethod {
  return typeof method === "string" && OWNER_RPC_WRITES.has(method);
}

/** Whether a method acts on the whole environment and so needs the admitted host binding. */
export function isStockOwnerRpcHostWrite(method: StockOwnerRpcMethod): boolean {
  return OWNER_RPC_HOST_WRITES.has(method);
}

/**
 * Whether a binding is the kind a method needs: the admitted host binding for environment-wide
 * calls, the owner's project binding for project settings, and the project binding with a bound
 * thread for everything else. The local owner's own writable, paired binding only.
 */
export function stockOwnerRpcBindingAdmits(method: StockOwnerRpcMethod, scope: StockBinding): boolean {
  if (!isLocalOwnerStockScope(scope) || scope.canWrite !== true || scope.role === "viewer" || !scope.keyId) return false;
  if (isStockOwnerRpcHostWrite(method)) return isAdmittedHostScopedStockBinding(scope);
  if (isHostScopedStockBinding(scope) || !scope.projectId) return false;
  return OWNER_RPC_PROJECT_WRITES.has(method) || Boolean(scope.threadId);
}

/** Trims like the contract's `TrimmedNonEmptyString`; refuses empty, over-long or control text. */
function ownerText(value: unknown, max: number): string | null {
  if (typeof value !== "string" || value.length > max * 4) return null;
  const trimmed = value.trim();
  return trimmed.length > 0 && trimmed.length <= max && !CONTROL.test(trimmed) ? trimmed : null;
}

function ownerPattern(value: unknown, pattern: RegExp): string | null {
  const text = ownerText(value, 64);
  return text !== null && pattern.test(text) ? text : null;
}

function ownerHost(value: unknown): string | null {
  const text = ownerText(value, 255);
  return text !== null && OWNER_HOST.test(text) && !text.includes("..") ? text : null;
}

function trackerFields(raw: unknown): Record<string, string> | null {
  const fields = plain(raw);
  if (!fields) return null;
  const entries = Object.entries(fields);
  if (entries.length > MAX_FIELDS) return null;
  const out: Record<string, string> = {};
  for (const [key, value] of entries) {
    const text = ownerText(value, MAX_TRACKER_FIELD);
    if (!setupId(key) || key in Object.prototype || text === null) return null;
    out[key] = text;
  }
  return out;
}

function trackerBinding(raw: unknown): StockRecord | null {
  const binding = plain(raw);
  if (!binding || !exactKeys(binding, ["tracker", "scope"], ["accountId", "additionalScopes"])) return null;
  const tracker = ownerPattern(binding.tracker, OWNER_KIND);
  const accountId = binding.accountId === undefined ? undefined : ownerPattern(binding.accountId, OWNER_ACCOUNT_ID);
  const scope = ownerText(binding.scope, MAX_TRACKER_SCOPE);
  if (!tracker || accountId === null || !scope) return null;
  let additionalScopes: string[] | undefined;
  if (binding.additionalScopes !== undefined) {
    if (!Array.isArray(binding.additionalScopes) || binding.additionalScopes.length > MAX_TRACKER_ADDITIONAL_SCOPES) return null;
    additionalScopes = [];
    for (const entry of binding.additionalScopes) {
      const text = ownerText(entry, MAX_TRACKER_SCOPE);
      if (text === null) return null;
      additionalScopes.push(text);
    }
  }
  return {
    tracker, scope,
    ...(accountId !== undefined ? { accountId } : {}),
    ...(additionalScopes !== undefined ? { additionalScopes } : {}),
  };
}

function safeHttpsUrl(value: unknown): string | null {
  const text = ownerText(value, 2_048);
  if (!text) return null;
  try {
    const url = new URL(text);
    return url.protocol === "https:" && !url.username && !url.password && url.hostname ? url.toString() : null;
  } catch {
    return null;
  }
}

/** Exact, untrimmed, control-free text within a pattern; anything else refuses the request. */
function ownerExact(value: unknown, pattern: RegExp): string | null {
  return typeof value === "string" && value === value.trim() && !CONTROL.test(value) && pattern.test(value) ? value : null;
}

/**
 * The address the browser lands on after approving an MCP sign-in. The engine opens no listener:
 * the user pastes it back. Only its own loopback shape passes, and the engine re-checks the
 * exact attempt. Returns the URL and the secrets it carries, or null.
 */
export function stockMcpCallbackUrl(value: unknown): { readonly url: string; readonly secrets: readonly string[] } | null {
  if (typeof value !== "string" || value.length > MAX_CALLBACK_URL || value !== value.trim() || CONTROL.test(value)) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  const port = Number(url.port);
  if (url.protocol !== "http:" || url.hostname !== "127.0.0.1" || url.username || url.password ||
      url.pathname !== "/callback" || !/^\d{5}$/.test(url.port) ||
      port < CALLBACK_PORT_MIN || port > CALLBACK_PORT_MAX || url.hash) return null;
  const secrets = [value];
  for (const [key, entry] of url.searchParams) {
    if ((key === "code" || key === "state") && entry.length >= MIN_SECRET) secrets.push(entry);
  }
  return { url: value, secrets };
}

/** An https URL without userinfo, or null. */
function ownerHttpsUrl(value: unknown, max = 2_048): string | null {
  if (typeof value !== "string" || value.length > max || value !== value.trim() || CONTROL.test(value)) return null;
  try {
    const url = new URL(value);
    // An ACP base URL receives the owner's API key headers, so a metadata literal is refused too.
    return url.protocol === "https:" && url.hostname && !url.username && !url.password &&
      !isLinkLocalOrMetadataHost(url.hostname) ? url.toString() : null;
  } catch {
    return null;
  }
}

function acpHeaders(raw: unknown): { readonly headers: Record<string, string>; readonly secrets: readonly string[] } | null {
  const record = plain(raw);
  if (!record) return null;
  const entries = Object.entries(record);
  if (entries.length > MAX_HEADERS) return null;
  const headers: Record<string, string> = {};
  const secrets: string[] = [];
  for (const [name, value] of entries) {
    if (!HEADER_NAME.test(name) || name in Object.prototype || typeof value !== "string" ||
        value.length > MAX_HEADER_VALUE || CONTROL.test(value)) return null;
    headers[name] = value;
    // A header value is a credential: an API key or a bearer token.
    if (value.length >= MIN_SECRET) secrets.push(value);
  }
  return { headers, secrets };
}

/**
 * Validates one owner write against its exact contract keys and the binding kind it needs. A
 * project write may only name the bound project and the bound thread. Allowlist membership
 * (providers, ACP agents) is checked separately against live authority: see
 * `stockOwnerRpcAdmits`.
 */
export function stockOwnerRpcInput(method: string, raw: unknown, scope: StockBinding): StockOwnerRpcInput | null {
  if (!isStockOwnerRpcWrite(method) || !stockOwnerRpcBindingAdmits(method, scope)) return null;
  const input = plain(raw);
  if (!input) return null;
  switch (method) {
    case "issueTrackers.connect": {
      if (!exactKeys(input, ["tracker", "token"], ["accountId", "addAccount", "fields"])) return null;
      const tracker = ownerPattern(input.tracker, OWNER_KIND);
      const accountId = input.accountId === undefined ? undefined : ownerPattern(input.accountId, OWNER_ACCOUNT_ID);
      if (!tracker || accountId === null) return null;
      if (input.addAccount !== undefined && typeof input.addAccount !== "boolean") return null;
      let token: string | null = null;
      if (input.token !== null) {
        token = ownerText(input.token, MAX_TRACKER_TOKEN);
        if (token === null || token.length < MIN_TRACKER_TOKEN) return null;
      }
      const fields = input.fields === undefined ? undefined : trackerFields(input.fields);
      if (fields === null) return null;
      return {
        method,
        payload: {
          tracker, token,
          ...(accountId !== undefined ? { accountId } : {}),
          ...(input.addAccount !== undefined ? { addAccount: input.addAccount } : {}),
          ...(fields !== undefined ? { fields } : {}),
        },
        secrets: token === null ? [] : [token],
      };
    }
    case "issueTrackers.bindProject": {
      if (!exactKeys(input, ["projectId", "binding"], ["accountId"])) return null;
      if (typeof input.projectId !== "string" || input.projectId.trim() !== scope.projectId) return null;
      const binding = input.binding === null ? null : trackerBinding(input.binding);
      if (input.binding !== null && binding === null) return null;
      const accountId = input.accountId === undefined ? undefined : ownerPattern(input.accountId, OWNER_ACCOUNT_ID);
      if (accountId === null) return null;
      return {
        method,
        payload: { projectId: scope.projectId, binding, ...(accountId !== undefined ? { accountId } : {}) },
        secrets: [],
      };
    }
    case "sourceControl.signInStart":
    case "sourceControl.signInWait":
    case "sourceControl.signInCancel": {
      if (!exactKeys(input, ["provider", "host"])) return null;
      const provider = ownerPattern(input.provider, OWNER_KIND);
      const host = ownerHost(input.host);
      return provider && host ? { method, payload: { provider, host }, secrets: [] } : null;
    }
    case "mcpGateway.signIn.start":
    case "mcpGateway.signOut": {
      if (!exactKeys(input, ["server"])) return null;
      const server = ownerExact(input.server, MCP_SERVER_NAME);
      return server ? { method, payload: { server }, secrets: [] } : null;
    }
    case "mcpGateway.signIn.complete": {
      if (!exactKeys(input, ["server", "callbackUrl"])) return null;
      const server = ownerExact(input.server, MCP_SERVER_NAME);
      const callback = stockMcpCallbackUrl(input.callbackUrl);
      return server && callback ? { method, payload: { server, callbackUrl: callback.url }, secrets: callback.secrets } : null;
    }
    case "provider.mcpSignIn.start":
    case "provider.mcpSignIn.complete": {
      const complete = method === "provider.mcpSignIn.complete";
      if (!exactKeys(input, complete ? ["threadId", "providerThreadId", "server", "callbackUrl"]
        : ["threadId", "providerThreadId", "server"])) return null;
      // Only the bound thread's own session may ask for a sign-in.
      if (ownerExact(input.threadId, OWNER_THREAD_ID) !== scope.threadId) return null;
      const providerThreadId = ownerExact(input.providerThreadId, PROVIDER_THREAD_ID);
      const server = ownerExact(input.server, MCP_AGENT_SERVER_NAME);
      if (!providerThreadId || !server) return null;
      const payload = { threadId: scope.threadId, providerThreadId, server };
      if (!complete) return { method, payload, secrets: [] };
      const callback = stockMcpCallbackUrl(input.callbackUrl);
      return callback ? { method, payload: { ...payload, callbackUrl: callback.url }, secrets: callback.secrets } : null;
    }
    case "tools.agentMcpServers":
      return exactKeys(input, []) ? { method, payload: {}, secrets: [] } : null;
    case "server.prepareAcpRegistryAgent":
    case "server.uninstallAcpRegistryManagedBinary": {
      if (!exactKeys(input, ["agentId"])) return null;
      const agentId = ownerExact(input.agentId, ACP_AGENT_ID);
      // The bridge passes no path: the engine keeps uninstalls inside its managed directory.
      return agentId ? { method, payload: { agentId }, secrets: [] } : null;
    }
    case "server.acceptAcpRegistryUrlAuth": {
      if (!exactKeys(input, ["instanceId", "elicitationId"])) return null;
      const instanceId = setupId(input.instanceId);
      const elicitationId = ownerExact(input.elicitationId, ELICITATION_ID);
      return instanceId && elicitationId ? { method, payload: { instanceId, elicitationId }, secrets: [] } : null;
    }
    case "server.logoutAcpRegistry": {
      if (!exactKeys(input, ["instanceId"])) return null;
      const instanceId = setupId(input.instanceId);
      return instanceId ? { method, payload: { instanceId }, secrets: [] } : null;
    }
    case "server.setAcpRegistryProvider": {
      if (!exactKeys(input, ["instanceId", "projectId", "providerId", "apiType", "baseUrl"], ["headers"])) return null;
      const instanceId = setupId(input.instanceId);
      const providerId = ownerExact(input.providerId, ACP_PROVIDER_ID);
      const apiType = ownerExact(input.apiType, ACP_API_TYPE);
      const baseUrl = ownerHttpsUrl(input.baseUrl);
      const headers = input.headers === undefined ? undefined : acpHeaders(input.headers);
      if (!instanceId || input.projectId !== scope.projectId || !providerId || !apiType || !baseUrl || headers === null) return null;
      return {
        method,
        payload: {
          instanceId, projectId: scope.projectId, providerId, apiType, baseUrl,
          ...(headers ? { headers: headers.headers } : {}),
        },
        secrets: headers?.secrets ?? [],
      };
    }
    case "server.disableAcpRegistryProvider": {
      if (!exactKeys(input, ["instanceId", "projectId", "providerId"])) return null;
      const instanceId = setupId(input.instanceId);
      const providerId = ownerExact(input.providerId, ACP_PROVIDER_ID);
      if (!instanceId || input.projectId !== scope.projectId || !providerId) return null;
      return { method, payload: { instanceId, projectId: scope.projectId, providerId }, secrets: [] };
    }
  }
}

/**
 * Whether live host authority admits an owner write. ACP agent installs need the agent on the
 * host policy's `allowed_acp_agents` (empty refuses all). ACP instance writes need the instance
 * on the live provider allowlist and a non-empty ACP allowlist. MCP sign-ins need no allowlist.
 */
export function stockOwnerRpcAdmits(input: StockOwnerRpcInput, access: StockOwnerRpcAccess): boolean {
  const agents = access.allowedAcpAgents ?? [];
  switch (input.method) {
    case "server.prepareAcpRegistryAgent":
    case "server.uninstallAcpRegistryManagedBinary":
      return typeof input.payload.agentId === "string" && agents.includes(input.payload.agentId);
    case "server.acceptAcpRegistryUrlAuth":
    case "server.logoutAcpRegistry":
    case "server.setAcpRegistryProvider":
    case "server.disableAcpRegistryProvider":
      return agents.length > 0 && typeof input.payload.instanceId === "string" &&
        access.allowedProviders.includes(input.payload.instanceId);
    default:
      return true;
  }
}

function ownerIsoTime(value: unknown): string | null {
  return typeof value === "string" && value.length <= 64 && ISO_TIME.test(value) && Number.isFinite(Date.parse(value)) ? value : null;
}

/**
 * Rebuilds one owner write's reply field by field. Returns `{ ok: false }` when the reply cannot
 * be shown, and `{ ok: true, value: undefined }` for the void calls.
 */
export function stockOwnerRpcResult(
  input: StockOwnerRpcInput,
  raw: unknown,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false } {
  const result = plain(raw);
  switch (input.method) {
    case "issueTrackers.bindProject":
    case "sourceControl.signInCancel":
      return raw === undefined || raw === null ? { ok: true, value: undefined } : { ok: false };
    case "sourceControl.signInStart": {
      const prompt = plain(raw);
      const userCode = prompt ? ownerText(prompt.userCode, 64) : null;
      const verificationUri = prompt ? safeHttpsUrl(prompt.verificationUri) : null;
      const expiresAt = prompt?.expiresAt;
      if (!userCode || !verificationUri || typeof expiresAt !== "number" || !Number.isFinite(expiresAt)) return { ok: false };
      return { ok: true, value: { userCode, verificationUri, expiresAt } };
    }
    case "sourceControl.signInWait": {
      const result = plain(raw);
      const account = result ? ownerText(result.account, 256) : null;
      return account ? { ok: true, value: { account } } : { ok: false };
    }
    case "issueTrackers.connect":
      // The connection carries a credential form the bridge rebuilds with the seat's cleaner.
      return plain(raw) ? { ok: true, value: raw } : { ok: false };
    case "mcpGateway.signOut":
      return raw === undefined || raw === null ? { ok: true, value: undefined } : { ok: false };
    case "mcpGateway.signIn.start": {
      const authorizationUrl = result ? ownerHttpsUrl(result.authorizationUrl, 8_192) : null;
      return authorizationUrl ? { ok: true, value: { authorizationUrl } } : { ok: false };
    }
    case "provider.mcpSignIn.start": {
      if (!result) return { ok: false };
      const authorizationUrl = result.authorizationUrl === null ? null : ownerHttpsUrl(result.authorizationUrl, 8_192);
      const signedInAt = result.signedInAt === null ? null : ownerIsoTime(result.signedInAt);
      if ((result.authorizationUrl !== null && authorizationUrl === null) ||
          (result.signedInAt !== null && signedInAt === null)) return { ok: false };
      return { ok: true, value: { authorizationUrl, signedInAt } };
    }
    case "mcpGateway.signIn.complete":
    case "provider.mcpSignIn.complete": {
      const signedInAt = result ? ownerIsoTime(result.signedInAt) : null;
      return signedInAt ? { ok: true, value: { signedInAt } } : { ok: false };
    }
    case "tools.agentMcpServers":
      return result && Array.isArray(result.servers) ? { ok: true, value: { servers: stockAgentMcpServers(result.servers) } } : { ok: false };
    case "server.prepareAcpRegistryAgent": {
      if (!result || result.agentId !== input.payload.agentId || result.prepared !== true ||
          !["binary", "npx", "uvx"].includes(result.distribution as string)) return { ok: false };
      const version = ownerExact(result.version, /^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/);
      return version
        ? { ok: true, value: { agentId: input.payload.agentId, version, distribution: result.distribution, prepared: true } }
        : { ok: false };
    }
    case "server.uninstallAcpRegistryManagedBinary":
      return result && result.agentId === input.payload.agentId && typeof result.removed === "boolean"
        ? { ok: true, value: { agentId: input.payload.agentId, removed: result.removed } } : { ok: false };
    case "server.acceptAcpRegistryUrlAuth":
      return result && typeof result.accepted === "boolean" ? { ok: true, value: { accepted: result.accepted } } : { ok: false };
    case "server.logoutAcpRegistry":
      return result?.loggedOut === true ? { ok: true, value: { loggedOut: true } } : { ok: false };
    case "server.setAcpRegistryProvider":
      return result?.configured === true ? { ok: true, value: { configured: true } } : { ok: false };
    case "server.disableAcpRegistryProvider":
      return result?.disabled === true ? { ok: true, value: { disabled: true } } : { ok: false };
  }
}

const MAX_AGENT_MCP_SERVERS = 256;

/** A transport as the stock client's types want it, with every secret-bearing list emptied. */
function stockMcpTransport(raw: unknown): StockRecord | null {
  const transport = plain(raw);
  const summary = stockMcpTransportSummary(raw);
  if (!transport || !summary) return null;
  return transport.type === "http"
    ? { type: "http", url: summary, headers: [] }
    : { type: "stdio", command: summary, args: [], env: [] };
}

/**
 * Servers the environment's agents load from their own configs. A source that names a project
 * folder belongs to that project, which this binding does not own, so it is dropped, and a
 * server left without a source is dropped with it. Config files show only their own name.
 */
function stockAgentMcpServers(raw: readonly unknown[]): StockRecord[] {
  const out: StockRecord[] = [];
  for (const entry of raw.slice(0, MAX_AGENT_MCP_SERVERS)) {
    const server = plain(entry);
    const name = server ? ownerExact(server.name, MCP_AGENT_SERVER_NAME) : null;
    if (!server || !name || !Array.isArray(server.sources)) continue;
    const sources = server.sources.flatMap((rawSource) => {
      const source = plain(rawSource);
      if (!source || source.project !== undefined) return [];
      const agent = typeof source.agent === "string" ? safeText(source.agent, 64) : null;
      const driver = setupId(source.driver);
      const file = typeof source.file === "string" ? source.file.trim().split(/[\\/]/).pop() ?? "" : "";
      if (!agent || !driver || !/^[A-Za-z0-9._-]{1,128}$/.test(file)) return [];
      return [{ agent, driver, file, ...(source.disabled === true ? { disabled: true } : {}) }];
    });
    if (sources.length === 0) continue;
    const transport = server.transport === undefined ? undefined : stockMcpTransport(server.transport);
    if (transport === null) continue;
    const icon = stockMcpServerIcon(server.icon);
    out.push({
      name,
      ...(transport ? { transport } : {}),
      ...(server.unsupported === "sse" ? { unsupported: "sse" } : {}),
      valuesToEnter: [],
      dropped: [],
      sources,
      ...(icon ? { icon } : {}),
    });
  }
  return out;
}

const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+/i;
const PATH =/(?:^|[\s"'`(=:,;[{<>])(?:~|\.{1,2})?\/[^\s/]+(?:\/|$|[\s"'`),;\]}>])|(?:^|[\s"'`(=:,;[{<>])~(?:[\s"'`),;\]}>]|$)|[A-Za-z]:\\|\\\\[^\s\\]/;
// Addresses belong in the dedicated sign-in URL fields, never in free text.
const URL_LIKE = /[a-z][a-z0-9+.-]*:\/\//i;
const ENV_ASSIGNMENT = /(?:^|[\s"'`(])[A-Za-z_][A-Za-z0-9_]{1,}=\S/;
const SECRET_REFERENCE = /\$\{?[A-Za-z_]|\bop:\/\/|\b(?:secret|vault|keychain|env)[:/]/i;

/** True when free text could carry a path, an environment value, a secret reference, an email or an address. */
export function isUnsafeStockProviderText(text: string): boolean {
  return EMAIL.test(text) || PATH.test(text) || URL_LIKE.test(text) ||
    ENV_ASSIGNMENT.test(text) || SECRET_REFERENCE.test(text);
}

function safeText(value: unknown, max: number, scrub?: StockProviderSetupText): string | null {
  if (typeof value !== "string") return null;
  const flat = value.replace(/[\x00-\x1f\x7f]+/g, " ").trim().slice(0, max).trim();
  if (!flat || isUnsafeStockProviderText(flat)) return null;
  const scrubbed = scrub ? scrub(flat) : flat;
  return typeof scrubbed === "string" && scrubbed.trim() && !isUnsafeStockProviderText(scrubbed) ? scrubbed.trim() : null;
}

/** True when a message repeats the withheld command or installer output it sits beside. */
function quotes(message: unknown, withheld: unknown): boolean {
  if (typeof message !== "string" || typeof withheld !== "string") return false;
  const lines = withheld.split(/[\r\n]+/).map((line) => line.trim()).filter((line) => line.length >= 4);
  return lines.some((line) => message.includes(line));
}

function safeTime(value: unknown): string | null {
  return typeof value === "string" && value.length <= 40 && /^\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:\d{2})$/.test(value) &&
    Number.isFinite(Date.parse(value)) ? value : null;
}

function byteCount(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= MAX_BYTES ? value : null;
}

const AUTH_PHASES = new Set(["idle", "starting", "waiting", "verifying", "succeeded", "failed", "cancelled"]);
const INSTALL_PHASES = new Set(["idle", "downloading", "extracting", "verifying", "succeeded", "failed", "cancelled"]);
const ADVISORY_STATUSES = new Set(["unknown", "current", "behind_latest"]);
const UPDATE_STATUSES = new Set(["idle", "queued", "running", "succeeded", "failed", "unchanged"]);

function authMethods(raw: unknown, scrub?: StockProviderSetupText): StockRecord[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const methods: StockRecord[] = [];
  for (const entry of raw) {
    if (methods.length >= MAX_METHODS) break;
    const method = stockRecord(entry);
    const id = setupId(method?.id);
    // A terminal method needs a pty the shell cannot complete, so it is never offered.
    if (!method || !id || isUnsafeStockProviderText(id) || (method.type !== "agent" && method.type !== "credentials")) continue;
    methods.push({
      id,
      name: safeText(method.name, 120, scrub) ?? (method.type === "credentials" ? "Credentials" : "Sign in"),
      description: safeText(method.description, MAX_TEXT, scrub),
      type: method.type,
      ...(typeof method.canRemove === "boolean" ? { canRemove: method.canRemove } : {}),
    });
  }
  return methods;
}

function authInteraction(raw: unknown, scrub?: StockProviderSetupText): { readonly value: StockRecord | null; readonly blocked: boolean } {
  if (raw === null || raw === undefined) return { value: null, blocked: false };
  const interaction = stockRecord(raw);
  const id = setupId(interaction?.id);
  if (!interaction || !id) return { value: null, blocked: true };
  if (interaction.type === "browser") {
    const url = sanitizeProviderAuthUrl(interaction.url);
    return url ? { value: {
      type: "browser", id, url, requiresConsent: interaction.requiresConsent === true,
      ...(typeof interaction.acceptsCallback === "boolean" ? { acceptsCallback: interaction.acceptsCallback } : {}),
    }, blocked: false } : { value: null, blocked: true };
  }
  if (interaction.type === "deviceCode") {
    const url = sanitizeProviderAuthUrl(interaction.url);
    const userCode = typeof interaction.userCode === "string" ? interaction.userCode.trim() : "";
    return url && userCode && userCode.length <= 64 && !CONTROL.test(userCode)
      ? { value: { type: "deviceCode", id, url, userCode }, blocked: false } : { value: null, blocked: true };
  }
  if (interaction.type === "credentials" && Array.isArray(interaction.fields)) {
    const fields: StockRecord[] = [];
    for (const entry of interaction.fields.slice(0, MAX_FIELDS)) {
      const field = stockRecord(entry);
      const name = setupId(field?.name);
      if (!field || !name || name in Object.prototype) return { value: null, blocked: true };
      fields.push({ name, label: safeText(field.label, 120, scrub) ?? name, secret: field.secret !== false });
    }
    return fields.length ? { value: { type: "credentials", id, fields }, blocked: false } : { value: null, blocked: true };
  }
  // Terminal and unknown interactions are refused.
  return { value: null, blocked: true };
}

/**
 * True when the engine's auth state asks for something this surface refuses: a terminal
 * interaction, or an interaction whose URL is not a safe https address. The executor cancels the
 * flow on the engine when this holds.
 */
export function isBlockedStockProviderAuthState(raw: unknown): boolean {
  const state = stockRecord(raw);
  return Boolean(state) && authInteraction(state!.interaction).blocked;
}

/** Rebuilds an engine auth state as the pinned upstream `ProviderAuthState`, or null when unreadable. */
export function sanitizeStockProviderAuthState(
  raw: unknown, provider: BuiltinLocalProviderId, scrub?: StockProviderSetupText,
): StockRecord | null {
  const state = stockRecord(raw);
  if (!state || (state.instanceId !== undefined && state.instanceId !== provider)) return null;
  const phase = typeof state.phase === "string" && AUTH_PHASES.has(state.phase) ? state.phase : null;
  if (!phase) return null;
  const flowId = setupId(state.flowId);
  const methods = authMethods(state.methods, scrub);
  const interaction = authInteraction(state.interaction, scrub);
  if (interaction.blocked) {
    return {
      instanceId: provider, phase: "failed", flowId, authorizationUrl: null, expiresAt: null,
      message: STOCK_PROVIDER_AUTH_UNAVAILABLE, ...(methods ? { methods } : {}), interaction: null,
    };
  }
  return {
    instanceId: provider, phase, flowId,
    authorizationUrl: sanitizeProviderAuthUrl(state.authorizationUrl),
    expiresAt: safeTime(state.expiresAt),
    message: safeText(state.message, MAX_TEXT, scrub),
    ...(methods ? { methods } : {}),
    interaction: interaction.value,
  };
}

/** Rebuilds an engine install state as the pinned upstream `ProviderInstallState`, or null when unreadable. */
export function sanitizeStockProviderInstallState(
  raw: unknown, provider: BuiltinLocalProviderId, scrub?: StockProviderSetupText,
): StockRecord | null {
  const state = stockRecord(raw);
  if (!state || (state.driver !== undefined && state.driver !== provider)) return null;
  const phase = typeof state.phase === "string" && INSTALL_PHASES.has(state.phase) ? state.phase : null;
  if (!phase) return null;
  return {
    driver: provider,
    operationId: setupId(state.operationId),
    phase,
    downloadedBytes: byteCount(state.downloadedBytes) ?? 0,
    totalBytes: byteCount(state.totalBytes),
    version: safeText(state.version, MAX_VERSION),
    installedVersion: safeText(state.installedVersion, MAX_VERSION),
    ...(state.source === "managed" || state.source === "local" ? { source: state.source } : {}),
    canRemove: state.canRemove === true,
    message: safeText(state.message, MAX_TEXT, scrub),
  };
}

/**
 * Rebuilds a provider version advisory. `updateCommand` is always present and always null: the
 * renderer never sees a shell command, and a null command is how upstream marks an update the
 * environment runs itself.
 */
export function sanitizeStockVersionAdvisory(raw: unknown, scrub?: StockProviderSetupText): StockRecord | null {
  const advisory = stockRecord(raw);
  const status = typeof advisory?.status === "string" && ADVISORY_STATUSES.has(advisory.status) ? advisory.status : null;
  if (!advisory || !status) return null;
  return {
    status,
    currentVersion: safeText(advisory.currentVersion, MAX_VERSION),
    latestVersion: safeText(advisory.latestVersion, MAX_VERSION),
    updateCommand: null,
    canUpdate: advisory.canUpdate === true,
    checkedAt: safeTime(advisory.checkedAt),
    message: quotes(advisory.message, advisory.updateCommand) ? null : safeText(advisory.message, MAX_TEXT, scrub),
  };
}

/** Rebuilds a provider update state. `output` is always present and always null. */
export function sanitizeStockUpdateState(raw: unknown, scrub?: StockProviderSetupText): StockRecord | null {
  const state = stockRecord(raw);
  const status = typeof state?.status === "string" && UPDATE_STATUSES.has(state.status) ? state.status : null;
  if (!state || !status) return null;
  return {
    status,
    startedAt: safeTime(state.startedAt),
    finishedAt: safeTime(state.finishedAt),
    message: quotes(state.message, state.output) ? null : safeText(state.message, MAX_TEXT, scrub),
    output: null,
  };
}

/** The two setup switches the upstream client needs to offer install and sign-in. No documentation URL. */
export function sanitizeStockProviderSetup(raw: unknown): StockRecord | null {
  const setup = stockRecord(raw);
  return setup ? { canAuthenticate: setup.canAuthenticate === true, canInstall: setup.canInstall === true } : null;
}

/** Built-in drivers the host policy allows, in the closed list's own order. */
export function stockAllowedProviderDrivers(allowedProviders: readonly string[]): BuiltinLocalProviderId[] {
  return BUILTIN_LOCAL_PROVIDER_IDS.filter((id) => allowedProviders.includes(id));
}

export interface StockHostProviderSettingsUpdate {
  readonly instanceId: BuiltinLocalProviderId;
  readonly enabled?: boolean;
  readonly binaryPath?: string | null;
  readonly usageAccess?: "allowed" | "denied";
}

const HOST_SETTINGS_REQUIRED_KEYS = ["patch"] as const;
const HOST_SETTINGS_OPTIONAL_KEYS = ["providerInstanceMutation", "sparseResult", "settingsDefaultsDigest"] as const;
const HOST_INSTANCE_KEYS = new Set(["driver", "enabled", "config", "binaryPath", "usageAccess"]);
const MAX_BINARY_PATH_INPUT = 512;

function parseHostProviderBinaryPath(raw: unknown): { readonly ok: true; readonly value: string | null } | { readonly ok: false } {
  if (raw === null) return { ok: true, value: null };
  if (typeof raw !== "string" || raw.length > MAX_BINARY_PATH_INPUT || CONTROL.test(raw)) return { ok: false };
  const trimmed = raw.trim();
  return { ok: true, value: trimmed.length === 0 ? null : trimmed };
}

function parseHostProviderInstanceUpdate(
  instanceId: unknown,
  rawInstance: unknown,
): StockHostProviderSettingsUpdate | null {
  if (!isBuiltinLocalProviderId(instanceId)) return null;
  const instance = plain(rawInstance);
  if (!instance) return null;
  const keys = Object.keys(instance);
  if (keys.length === 0 || keys.some((key) => !HOST_INSTANCE_KEYS.has(key))) return null;
  if (instance.driver !== undefined && instance.driver !== instanceId) return null;

  let enabled: boolean | undefined;
  if (instance.enabled !== undefined) {
    if (typeof instance.enabled !== "boolean") return null;
    enabled = instance.enabled;
  }

  let usageAccess: "allowed" | "denied" | undefined;
  if (instance.usageAccess !== undefined) {
    if (instance.usageAccess !== "allowed" && instance.usageAccess !== "denied") return null;
    usageAccess = instance.usageAccess;
  }

  let binaryPath: string | null | undefined;
  const hasTopBinaryPath = Object.hasOwn(instance, "binaryPath");
  if (hasTopBinaryPath) {
    const parsed = parseHostProviderBinaryPath(instance.binaryPath);
    if (!parsed.ok) return null;
    binaryPath = parsed.value;
  }

  if (instance.config !== undefined) {
    const config = plain(instance.config);
    if (!config) return null;
    const configKeys = Object.keys(config);
    if (configKeys.some((key) => key !== "binaryPath")) return null;
    if (Object.hasOwn(config, "binaryPath")) {
      if (hasTopBinaryPath) return null;
      const parsed = parseHostProviderBinaryPath(config.binaryPath);
      if (!parsed.ok) return null;
      binaryPath = parsed.value;
    }
  }

  if (enabled === undefined && binaryPath === undefined && usageAccess === undefined) return null;
  return {
    instanceId,
    ...(enabled !== undefined ? { enabled } : {}),
    ...(binaryPath !== undefined ? { binaryPath } : {}),
    ...(usageAccess !== undefined ? { usageAccess } : {}),
  };
}

/**
 * Validates one local-owner host-level `server.updateSettings` payload. Accepts only a single
 * built-in provider's `enabled` boolean and/or `binaryPath` (string | null), either via
 * `providerInstanceMutation` (`operation: "upsert"`) or `patch.providerInstances.<builtinId>`.
 * Rejects any unknown key, non-built-in provider, `environment`, `launchArgs`, `setupMode`,
 * `mcpServers`, or create/remove mutation.
 */
export function stockHostProviderSettingsUpdate(raw: unknown): StockHostProviderSettingsUpdate | null {
  const input = plain(raw);
  if (!input || !exactKeys(input, HOST_SETTINGS_REQUIRED_KEYS, HOST_SETTINGS_OPTIONAL_KEYS)) return null;
  if (input.sparseResult !== undefined && typeof input.sparseResult !== "boolean") return null;
  if (input.settingsDefaultsDigest !== undefined) {
    if (
      typeof input.settingsDefaultsDigest !== "string" ||
      !input.settingsDefaultsDigest.trim() ||
      input.settingsDefaultsDigest.length > 256 ||
      CONTROL.test(input.settingsDefaultsDigest)
    ) {
      return null;
    }
  }
  const patch = plain(input.patch);
  if (!patch) return null;

  if (input.providerInstanceMutation !== undefined) {
    if (Object.keys(patch).length !== 0) return null;
    const mutation = plain(input.providerInstanceMutation);
    if (
      !mutation ||
      !exactKeys(mutation, ["operation", "instanceId", "instance"]) ||
      mutation.operation !== "upsert"
    ) {
      return null;
    }
    return parseHostProviderInstanceUpdate(mutation.instanceId, mutation.instance);
  }

  const patchKeys = Object.keys(patch);
  if (patchKeys.length !== 1 || patchKeys[0] !== "providerInstances") return null;
  const instances = plain(patch.providerInstances);
  if (!instances) return null;
  const entries = Object.entries(instances);
  if (entries.length !== 1) return null;
  const [instanceId, rawInstance] = entries[0]!;
  if (instanceId in Object.prototype) return null;
  return parseHostProviderInstanceUpdate(instanceId, rawInstance);
}

/**
 * The managed policy summary projected to the local owner, built from host policy. The upstream
 * client uses it to hide what stays denied: drivers outside the allowlist (including the ACP
 * registry), text generators, new provider instances, new MCP servers, launch arguments,
 * environment variables and the managed ChatGPT runtime. `config.binaryPath` is left unlocked.
 *
 * Returns null when the policy allows no built-in driver. The upstream schema cannot express an
 * empty allowlist (absent means every driver), so the caller must then withhold the scope too.
 */
export function stockManagedPolicySummary(
  allowedProviders: readonly string[],
  maxRuntimeMode?: StockBinding["runtimeCeiling"],
): StockRecord | null {
  const drivers = stockAllowedProviderDrivers(allowedProviders);
  if (drivers.length === 0) return null;
  const ceiling = isRuntimeMode(maxRuntimeMode) ? maxRuntimeMode : "approval-required";
  return {
    organization: "CommonSwarm",
    lockedSettings: ["providerInstances", "mcpServers"],
    limits: {
      maxRuntimeMode: ceiling,
      webhookTasks: false,
      providers: {
        allowedDrivers: drivers,
        lockedInstanceFields: Object.fromEntries(drivers.map((driver) => [driver, [
          "config.launchArgs", "config.setupMode", "environment",
        ]])),
      },
    },
  };
}
