/**
 * Local-owner-only provider enable, configuration, managed install, and interactive
 * sign-in helpers over an ephemeral DPoP loopback engine session.
 *
 * Security invariants:
 * - Strictly invoked by the local Desktop owner process (`openLocalOwnerSession`);
 *   never exposed on the Broker RPC allowlist or remote relay.
 * - The stock tunnel admits provider setup for the local owner alone, through the reviewed
 *   `local_owner_write` and `local_owner_stream` calls in `stock-protocol-inventory.ts`. The
 *   Desktop owner process executes them; the lease socket and relayed sessions never carry them.
 * - Closed built-in provider allowlist intersected with the host's `policy.allowed_providers`.
 * - Optional custom `binaryPath` is validated fail-closed (absolute path, no traversal or
 *   control characters, regular executable file on disk, non-group/world-writable, owned by
 *   root or current UID, and trusted parent directory).
 * - Authorization URLs are restricted strictly to `https:` with no embedded userinfo.
 * - Zero provider secrets, OAuth codes, cookies, raw terminal streams, or raw settings blobs
 *   are returned to the renderer or written to logs.
 */
import { accessSync, constants as fsConstants, lstatSync, realpathSync } from "node:fs";
import { dirname, isAbsolute } from "node:path";
import type { EngineTransport } from "./client.js";

export const BUILTIN_LOCAL_PROVIDER_IDS = [
  "antigravity",
  "claudeAgent",
  "codex",
  "cursor",
  "grok",
  "muse",
] as const;

export type BuiltinLocalProviderId = (typeof BUILTIN_LOCAL_PROVIDER_IDS)[number];

const BUILTIN_PROVIDER_SET = new Set<string>(BUILTIN_LOCAL_PROVIDER_IDS);
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const MAX_BINARY_PATH_BYTES = 512;
const MAX_AUTH_URL_BYTES = 4096;
const MAX_MODELS = 128;

export interface LocalProviderModelSummary {
  readonly slug: string;
  readonly name: string;
  readonly isDefault: boolean;
}

export type LocalProviderStatus = "ready" | "warning" | "error" | "disabled" | "unknown";

export interface LocalProviderSummary {
  readonly instanceId: BuiltinLocalProviderId;
  readonly driver: BuiltinLocalProviderId;
  readonly displayName: string;
  readonly enabled: boolean;
  readonly installed: boolean;
  readonly availability?: "available" | "unavailable";
  readonly checkedAt: string | null;
  readonly version: string | null;
  readonly status: LocalProviderStatus;
  readonly message: string | null;
  readonly hasCustomBinaryPath: boolean;
  readonly auth: {
    readonly status: "authenticated" | "unauthenticated" | "unknown";
    readonly type: string | null;
    readonly canLogout: boolean;
  };
  readonly setup: {
    readonly canAuthenticate: boolean;
    readonly canInstall: boolean;
  };
  readonly models: readonly LocalProviderModelSummary[];
}

export interface LocalProviderAuthCredentialField {
  readonly name: string;
  readonly label: string;
  readonly secret: boolean;
}

export type LocalProviderAuthInteraction =
  | {
      readonly type: "credentials";
      readonly id: string;
      readonly fields: readonly LocalProviderAuthCredentialField[];
    }
  | {
      readonly type: "browser";
      readonly id: string;
      readonly url: string | null;
      readonly requiresConsent: boolean;
      readonly acceptsCallback: boolean;
    }
  | {
      readonly type: "deviceCode";
      readonly id: string;
      readonly url: string | null;
      readonly userCode: string;
    }
  | {
      readonly type: "unsupported_terminal";
      readonly id: string;
    };

export type LocalProviderAuthPhase =
  | "idle"
  | "starting"
  | "waiting"
  | "verifying"
  | "succeeded"
  | "failed"
  | "cancelled";

export interface LocalProviderAuthState {
  readonly instanceId: BuiltinLocalProviderId;
  readonly phase: LocalProviderAuthPhase;
  readonly flowId: string | null;
  readonly authorizationUrl: string | null;
  readonly expiresAt: string | null;
  readonly message: string | null;
  readonly methods?: readonly { readonly id: string; readonly type: "agent" | "credentials" }[];
  readonly interaction: LocalProviderAuthInteraction | null;
}

export type LocalProviderInstallPhase =
  | "idle"
  | "downloading"
  | "extracting"
  | "verifying"
  | "installed"
  | "failed"
  | "cancelled";

export interface LocalProviderInstallState {
  readonly instanceId: BuiltinLocalProviderId;
  readonly phase: LocalProviderInstallPhase;
  readonly operationId: string | null;
  readonly version: string | null;
  readonly installedVersion: string | null;
  readonly downloadedBytes: number | null;
  readonly totalBytes: number | null;
  readonly canRemove: boolean;
  readonly message: string | null;
}

export type LocalProviderAuthResponseInput =
  | { readonly type: "credentials"; readonly values: Readonly<Record<string, string>> }
  | { readonly type: "browser"; readonly action: "accept" | "decline" };

export class LocalProviderAuthError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "LocalProviderAuthError";
    this.code = code;
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function boundedString(value: unknown, maxLen: number): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.replace(CONTROL_CHARS_RE, " ").trim();
  if (!trimmed) return null;
  return trimmed.slice(0, maxLen);
}

export function isBuiltinLocalProviderId(value: unknown): value is BuiltinLocalProviderId {
  return typeof value === "string" && BUILTIN_PROVIDER_SET.has(value);
}

export function assertAllowedLocalProvider(
  rawProvider: unknown,
  allowedProviders: readonly string[],
): BuiltinLocalProviderId {
  if (!isBuiltinLocalProviderId(rawProvider)) {
    throw new LocalProviderAuthError("invalid_provider", "Select a supported built-in local provider.");
  }
  if (!allowedProviders.includes(rawProvider)) {
    throw new LocalProviderAuthError("provider_not_allowed", "This provider is disabled by host policy.");
  }
  return rawProvider;
}

export function sanitizeProviderAuthUrl(rawUrl: unknown): string | null {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > MAX_AUTH_URL_BYTES || CONTROL_CHARS_RE.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

export interface VerifyLocalBinaryPathOptions {
  readonly expectedOwnerUid?: number;
}

/**
 * Fail-closed verification for an owner-supplied custom provider binary path.
 * Ensures the path is clean, absolute, non-traversal, resolves to a regular executable
 * file with safe ownership and non-group/world-writable permissions.
 */
export function verifyTrustedLocalBinaryPath(
  rawPath: unknown,
  options?: VerifyLocalBinaryPathOptions,
): string {
  if (typeof rawPath !== "string") {
    throw new LocalProviderAuthError("invalid_binary_path", "Binary path must be a string.");
  }
  const trimmed = rawPath.trim();
  if (
    !trimmed ||
    trimmed.length > MAX_BINARY_PATH_BYTES ||
    !isAbsolute(trimmed) ||
    CONTROL_CHARS_RE.test(trimmed) ||
    trimmed.split(/[\\/]+/).includes("..")
  ) {
    throw new LocalProviderAuthError(
      "invalid_binary_path",
      "Binary path must be a clean absolute path without traversal.",
    );
  }
  let canonical: string;
  try {
    canonical = realpathSync(trimmed);
  } catch {
    throw new LocalProviderAuthError("binary_not_found", "The selected provider binary does not exist.");
  }
  const st = lstatSync(canonical);
  if (!st.isFile()) {
    throw new LocalProviderAuthError("binary_not_file", "The selected provider binary must be a regular file.");
  }
  const uid = options?.expectedOwnerUid ?? (typeof process.getuid === "function" ? process.getuid() : null);
  if (uid !== null && st.uid !== 0 && st.uid !== uid) {
    throw new LocalProviderAuthError("binary_untrusted_owner", "The provider binary is not owned by this user or root.");
  }
  if ((st.mode & 0o022) !== 0) {
    throw new LocalProviderAuthError("binary_writable", "The provider binary must not be group-writable or world-writable.");
  }
  let dir = dirname(canonical);
  let isDirectParent = true;
  while (true) {
    const dirStat = lstatSync(dir);
    if (uid !== null && dirStat.uid !== 0 && dirStat.uid !== uid) {
      throw new LocalProviderAuthError("binary_untrusted_parent", "The provider binary directory is not owned by this user or root.");
    }
    const isRootSticky = dirStat.uid === 0 && (dirStat.mode & 0o1000) !== 0;
    const isWorldWritable = (dirStat.mode & 0o002) !== 0;
    const isGroupWritable = (dirStat.mode & 0o020) !== 0;
    const isMacAdminHigherAncestor =
      !isDirectParent &&
      process.platform === "darwin" &&
      (dirStat.gid === 80 || dirStat.gid === 0);
    if ((isWorldWritable && !isRootSticky) || (isGroupWritable && !isRootSticky && !isMacAdminHigherAncestor)) {
      throw new LocalProviderAuthError("binary_writable_parent", "The provider binary directory must not be group-writable or world-writable.");
    }
    const nextDir = dirname(dir);
    if (nextDir === dir) break;
    dir = nextDir;
    isDirectParent = false;
  }
  try {
    accessSync(canonical, fsConstants.X_OK);
  } catch {
    throw new LocalProviderAuthError("binary_not_executable", "The selected provider binary is not executable.");
  }
  return canonical;
}

function normalizeAuthStatus(raw: unknown): "authenticated" | "unauthenticated" | "unknown" {
  if (raw === "authenticated" || raw === "unauthenticated" || raw === "unknown") return raw;
  return "unknown";
}

export function sanitizeLocalProviderSummary(
  rawProvider: unknown,
  rawInstanceSettings: unknown,
): LocalProviderSummary | null {
  const rec = asRecord(rawProvider);
  if (!rec || !isBuiltinLocalProviderId(rec.instanceId) || !isBuiltinLocalProviderId(rec.driver)) {
    return null;
  }
  const authRec = asRecord(rec.auth);
  const setupRec = asRecord(rec.setup);
  const instanceSettings = asRecord(rawInstanceSettings);
  const configSettings = asRecord(instanceSettings?.config);
  const hasCustomBinaryPath =
    typeof configSettings?.binaryPath === "string" && configSettings.binaryPath.trim().length > 0;
  const rawModels = Array.isArray(rec.models) ? rec.models : [];
  const models: LocalProviderModelSummary[] = [];
  let hasDefault = false;
  for (const item of rawModels) {
    if (models.length === MAX_MODELS && hasDefault) break;
    const m = asRecord(item);
    const isDefault = m?.isDefault === true;
    if (models.length === MAX_MODELS && !isDefault) continue;
    const slug = boundedString(m?.slug, 160);
    const name = boundedString(m?.name, 160);
    if (!slug || !name) continue;
    // Keep the launch default even when it falls beyond the summary limit.
    if (models.length === MAX_MODELS) models.pop();
    models.push({ slug, name, isDefault });
    hasDefault ||= isDefault;
  }
  const displayName = boundedString(rec.displayName, 80) ?? rec.instanceId;
  const checkedAtMs = typeof rec.checkedAt === "string" && rec.checkedAt.length <= 64
    ? Date.parse(rec.checkedAt)
    : Number.NaN;
  const status: LocalProviderStatus =
    rec.status === "ready" || rec.status === "warning" || rec.status === "error" || rec.status === "disabled"
      ? rec.status
      : "unknown";
  return {
    instanceId: rec.instanceId,
    driver: rec.driver,
    displayName,
    enabled: rec.enabled === true,
    installed: rec.installed === true,
    ...(rec.availability === "available" || rec.availability === "unavailable"
      ? { availability: rec.availability }
      : {}),
    // Date.parse also accepts text around a date, such as an account name or a path, so only
    // a timestamp rebuilt from the parsed value reaches the renderer.
    checkedAt: Number.isFinite(checkedAtMs) ? new Date(checkedAtMs).toISOString() : null,
    version: boundedString(rec.version, 64),
    status,
    // Engine diagnostics can name the account or a binary path. The row label already shows
    // enabled, installed and sign-in state, so only a failing or degraded check adds text.
    message: rec.enabled === true && rec.installed === true
      ? (rec.status === "error" ? "Not working on this Mac." : rec.status === "warning" ? "Needs attention." : null)
      : null,
    hasCustomBinaryPath,
    auth: {
      status: normalizeAuthStatus(authRec?.status),
      type: boundedString(authRec?.type, 64),
      canLogout: authRec?.canLogout === true || setupRec?.canAuthenticate === true,
    },
    setup: {
      canAuthenticate: setupRec?.canAuthenticate === true,
      canInstall: setupRec?.canInstall === true,
    },
    models,
  };
}

const VALID_AUTH_PHASES = new Set<LocalProviderAuthPhase>([
  "idle",
  "starting",
  "waiting",
  "verifying",
  "succeeded",
  "failed",
  "cancelled",
]);

function sanitizeAuthInteraction(raw: unknown): LocalProviderAuthInteraction | null {
  const rec = asRecord(raw);
  if (!rec) return null;
  const id = boundedString(rec.id, 128);
  if (!id) return null;
  if (rec.type === "credentials" && Array.isArray(rec.fields)) {
    const fields: LocalProviderAuthCredentialField[] = [];
    for (const rawField of rec.fields) {
      if (fields.length >= 8) break;
      const f = asRecord(rawField);
      const name = boundedString(f?.name, 64);
      if (!name || name in Object.prototype) continue;
      const label = boundedString(f?.label, 120) ?? name;
      fields.push({ name, label, secret: f?.secret === true });
    }
    return fields.length > 0 ? { type: "credentials", id, fields } : null;
  }
  if (rec.type === "browser") {
    return {
      type: "browser",
      id,
      url: sanitizeProviderAuthUrl(rec.url),
      requiresConsent: rec.requiresConsent === true,
      acceptsCallback: rec.acceptsCallback === true,
    };
  }
  if (rec.type === "deviceCode") {
    const userCode = boundedString(rec.userCode, 64);
    if (!userCode) return null;
    return {
      type: "deviceCode",
      id,
      url: sanitizeProviderAuthUrl(rec.url),
      userCode,
    };
  }
  if (rec.type === "terminal") {
    return { type: "unsupported_terminal", id };
  }
  return null;
}

// Provider text can name accounts or paths, so the renderer only sees fixed text per phase.
const AUTH_PHASE_MESSAGES: Readonly<Record<LocalProviderAuthPhase, string | null>> = {
  idle: null,
  starting: "Starting sign-in.",
  waiting: "Finish signing in.",
  verifying: "Checking sign-in.",
  succeeded: "Signed in.",
  failed: "Sign-in failed. Try again.",
  cancelled: null,
};

const INSTALL_PHASE_MESSAGES: Readonly<Record<LocalProviderInstallPhase, string | null>> = {
  idle: null,
  downloading: "Downloading.",
  extracting: "Unpacking.",
  verifying: "Checking the install.",
  installed: "Installed.",
  failed: "Installation failed. Try again.",
  cancelled: "Installation cancelled.",
};

export function sanitizeLocalProviderAuthState(
  rawState: unknown,
  fallbackInstanceId?: BuiltinLocalProviderId,
): LocalProviderAuthState | null {
  const rec = asRecord(rawState);
  if (!rec) return null;
  const instanceId = isBuiltinLocalProviderId(rec.instanceId)
    ? rec.instanceId
    : fallbackInstanceId;
  if (!instanceId) return null;
  const rawPhase = typeof rec.phase === "string" ? rec.phase : "idle";
  const phase: LocalProviderAuthPhase = VALID_AUTH_PHASES.has(rawPhase as LocalProviderAuthPhase)
    ? (rawPhase as LocalProviderAuthPhase)
    : "idle";
  const methods: { id: string; type: "agent" | "credentials" }[] = [];
  if (Array.isArray(rec.methods)) {
    for (const entry of rec.methods.slice(0, 32)) {
      const method = asRecord(entry);
      if (method?.type !== "agent" && method?.type !== "credentials") continue;
      const id = boundedString(method.id, 128);
      if (id) methods.push({ id, type: method.type });
    }
  }
  return {
    instanceId,
    phase,
    flowId: boundedString(rec.flowId, 128),
    authorizationUrl: sanitizeProviderAuthUrl(rec.authorizationUrl),
    expiresAt: boundedString(rec.expiresAt, 64),
    message: AUTH_PHASE_MESSAGES[phase],
    ...(Array.isArray(rec.methods) ? { methods } : {}),
    interaction: sanitizeAuthInteraction(rec.interaction),
  };
}

const VALID_INSTALL_PHASES = new Set<LocalProviderInstallPhase>([
  "idle",
  "downloading",
  "extracting",
  "verifying",
  "installed",
  "failed",
  "cancelled",
]);

export function sanitizeLocalProviderInstallState(
  rawState: unknown,
  fallbackInstanceId?: BuiltinLocalProviderId,
): LocalProviderInstallState | null {
  const rec = asRecord(rawState);
  if (!rec) return null;
  // Built-in default instances use their driver as the ID (see configureLocalEngineProvider).
  const instanceId = fallbackInstanceId ?? rec.instanceId ?? rec.driver;
  if (!isBuiltinLocalProviderId(instanceId)) return null;
  if (rec.instanceId !== undefined && rec.instanceId !== instanceId) return null;
  if (rec.driver !== undefined && rec.driver !== instanceId) return null;
  const rawPhase = rec.phase === "succeeded" ? "installed" : rec.phase;
  const phase: LocalProviderInstallPhase = VALID_INSTALL_PHASES.has(rawPhase as LocalProviderInstallPhase)
    ? (rawPhase as LocalProviderInstallPhase)
    : "idle";
  const downloadedBytes =
    typeof rec.downloadedBytes === "number" && Number.isFinite(rec.downloadedBytes) && rec.downloadedBytes >= 0
      ? Math.floor(rec.downloadedBytes)
      : null;
  const totalBytes =
    typeof rec.totalBytes === "number" && Number.isFinite(rec.totalBytes) && rec.totalBytes >= 0
      ? Math.floor(rec.totalBytes)
      : null;
  return {
    instanceId,
    phase,
    operationId: boundedString(rec.operationId, 128),
    version: boundedString(rec.version, 64),
    installedVersion: boundedString(rec.installedVersion, 64),
    downloadedBytes,
    totalBytes,
    canRemove: rec.canRemove === true,
    message: INSTALL_PHASE_MESSAGES[phase],
  };
}

export async function listLocalEngineProviders(
  transport: EngineTransport,
  allowedProviders: readonly string[],
  assertCurrent: () => void,
  options?: { readonly refresh?: boolean; readonly instanceId?: BuiltinLocalProviderId },
): Promise<readonly LocalProviderSummary[]> {
  assertCurrent();
  if (options?.refresh) {
    const refreshPayload = options.instanceId ? { instanceId: options.instanceId } : {};
    await transport.call("server.refreshProviders", refreshPayload);
    assertCurrent();
  }
  const config = await transport.call<Record<string, unknown>>("server.getConfig", {});
  assertCurrent();
  const rawProviders = Array.isArray(config?.providers) ? config.providers : [];
  const settingsRec = asRecord(config?.settings);
  const providerInstances = asRecord(settingsRec?.providerInstances) ?? {};
  const allowedSet = new Set(allowedProviders);
  const results: LocalProviderSummary[] = [];
  for (const raw of rawProviders) {
    const rec = asRecord(raw);
    if (!rec || !isBuiltinLocalProviderId(rec.instanceId) || !allowedSet.has(rec.instanceId)) continue;
    const summary = sanitizeLocalProviderSummary(rec, providerInstances[rec.instanceId]);
    if (summary) results.push(summary);
  }
  return results;
}

export async function configureLocalEngineProvider(
  transport: EngineTransport,
  input: {
    readonly instanceId: string;
    readonly enabled?: boolean;
    readonly binaryPath?: string | null;
    readonly usageAccess?: "allowed" | "denied";
  },
  allowedProviders: readonly string[],
  assertCurrent: () => void,
  binaryOptions?: VerifyLocalBinaryPathOptions,
): Promise<LocalProviderSummary> {
  assertCurrent();
  const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
  if (input.enabled === undefined && input.binaryPath === undefined && input.usageAccess === undefined) {
    throw new LocalProviderAuthError("invalid_provider_config", "Specify enabled, binaryPath, or usageAccess.");
  }
  let verifiedBinaryPath: string | null | undefined = undefined;
  if (input.binaryPath !== undefined) {
    if (input.binaryPath === null || input.binaryPath.trim() === "") {
      verifiedBinaryPath = null;
    } else {
      verifiedBinaryPath = verifyTrustedLocalBinaryPath(input.binaryPath, binaryOptions);
    }
  }
  const settings = await transport.call<Record<string, unknown>>("server.getSettings", {}, assertCurrent);
  assertCurrent();
  const providerInstances = asRecord(settings?.providerInstances) ?? {};
  const existingInstance = asRecord(providerInstances[instanceId]) ?? {};
  const existingConfig = asRecord(existingInstance.config) ?? {};
  const resolvedEnabled =
    typeof input.enabled === "boolean"
      ? input.enabled
      : typeof existingInstance.enabled === "boolean"
        ? existingInstance.enabled
        : typeof existingConfig.enabled === "boolean"
          ? existingConfig.enabled
          : undefined;
  const nextConfig: Record<string, unknown> = {
    ...existingConfig,
    ...(resolvedEnabled !== undefined ? { enabled: resolvedEnabled } : {}),
  };
  if (verifiedBinaryPath === null) {
    delete nextConfig.binaryPath;
  } else if (typeof verifiedBinaryPath === "string") {
    nextConfig.binaryPath = verifiedBinaryPath;
  }
  await transport.call(
    "server.updateSettings",
    {
      patch: {
        providerInstances: {
          [instanceId]: {
            ...existingInstance,
            driver: instanceId,
            ...(resolvedEnabled !== undefined ? { enabled: resolvedEnabled } : {}),
            ...(input.usageAccess !== undefined ? { usageAccess: input.usageAccess } : {}),
            config: nextConfig,
          },
        },
      },
    },
    assertCurrent,
  );
  assertCurrent();
  const providers = await listLocalEngineProviders(transport, allowedProviders, assertCurrent, {
    refresh: true,
    instanceId,
  });
  const updated = providers.find((entry) => entry.instanceId === instanceId);
  if (!updated) {
    throw new LocalProviderAuthError("provider_unavailable", "Provider status could not be loaded after update.");
  }
  return updated;
}
