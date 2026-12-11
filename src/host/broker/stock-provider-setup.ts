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
import {
  BUILTIN_LOCAL_PROVIDER_IDS, isBuiltinLocalProviderId, sanitizeProviderAuthUrl,
  type BuiltinLocalProviderId,
} from "../engine-adapter/local-provider-auth.js";
import { stockRecord, type StockRecord } from "./stock-scope.js";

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

const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+/i;
const PATH = /(?:^|[\s"'`(=:,;[{<>])(?:~|\.{1,2})?\/[^\s/]+(?:\/|$|[\s"'`),;\]}>])|(?:^|[\s"'`(=:,;[{<>])~(?:[\s"'`),;\]}>]|$)|[A-Za-z]:\\|\\\\[^\s\\]/;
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
}

const HOST_SETTINGS_REQUIRED_KEYS = ["patch"] as const;
const HOST_SETTINGS_OPTIONAL_KEYS = ["providerInstanceMutation", "sparseResult", "settingsDefaultsDigest"] as const;
const HOST_INSTANCE_KEYS = new Set(["driver", "enabled", "config", "binaryPath"]);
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

  if (enabled === undefined && binaryPath === undefined) return null;
  return {
    instanceId,
    ...(enabled !== undefined ? { enabled } : {}),
    ...(binaryPath !== undefined ? { binaryPath } : {}),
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
export function stockManagedPolicySummary(allowedProviders: readonly string[]): StockRecord | null {
  const drivers = stockAllowedProviderDrivers(allowedProviders);
  if (drivers.length === 0) return null;
  return {
    organization: "CommonSwarm",
    lockedSettings: ["providerInstances", "mcpServers"],
    limits: {
      providers: {
        allowedDrivers: drivers,
        lockedInstanceFields: Object.fromEntries(drivers.map((driver) => [driver, [
          "config.launchArgs", "config.setupMode", "environment",
        ]])),
      },
    },
  };
}
