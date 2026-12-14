/**
 * Main-process IPC validation, trusted sender/frame enforcement, authoritative
 * state comparison, and secret-free error sanitization — security review Criteria #1 & #2.
 */
import {
  CHAT_ATTACHMENT_MAX_BYTES,
  resolveSafeStorageUrl,
  type NativeProviderReadinessReason,
  type PinnedAccountContext,
  type ShellAuthProvider,
  type ShellSignInPurpose,
} from "../../../packages/contracts/src/index.ts";
import type { ShellAccountManager } from "../../../packages/runtime/src/index.ts";

export interface IpcFrameLike {
  readonly url: string;
}

export interface IpcEventLike {
  readonly sender?: unknown;
  readonly senderFrame: IpcFrameLike | null | undefined;
}

export interface DesktopAuthoritativeClaim {
  readonly loginId: string;
  readonly workspaceId: string | null;
  readonly viewGeneration: number;
}

export interface SanitizedIpcError {
  readonly reason?: NativeProviderReadinessReason;
  readonly code: string;
  readonly message: string;
  readonly status?: number;
  readonly detail?: string;
}

export class DesktopIpcSecurityError extends Error {
  readonly code: string;
  readonly status?: number;

  constructor(code: string, message: string, status?: number) {
    super(message);
    this.name = "DesktopIpcSecurityError";
    this.code = code;
    if (typeof status === "number" && Number.isSafeInteger(status) && status >= 100 && status <= 599) {
      this.status = status;
    }
  }
}

export class NativeProviderNotReadyError extends Error {
  readonly code = "provider_not_ready";

  constructor(label: string, readonly reason: NativeProviderReadinessReason) {
    const messages: Record<NativeProviderReadinessReason, string> = {
      missing: `Set up ${label} in Settings → Local providers.`,
      disabled: `Turn on ${label} in Settings → Local providers.`,
      not_installed: `Install ${label} in Settings → Local providers.`,
      unavailable: `Check ${label} in Settings → Local providers.`,
      unhealthy: `Check ${label} in Settings → Local providers.`,
      signed_out: `Sign in to ${label} in Settings → Local providers.`,
      sign_in_unknown: `Verify your ${label} account in Settings → Local providers.`,
      stale_check: `Try again to confirm ${label} is ready.`,
      no_model: `Check the models for ${label} in Settings → Local providers.`,
      model_unavailable: `Pick a model ${label} lists.`,
    };
    super(messages[reason]);
    this.name = "NativeProviderNotReadyError";
  }
}

const MAX_IPC_PAYLOAD_BYTES = 256 * 1024;
const UUID_OR_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const RESOURCE_RE = /^[a-z0-9_]{1,64}$/;
const JWT_LIKE_RE = /\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b/g;
const BEARER_RE = /\b(?:Bearer|Basic|Token|Digest|ApiKey)\s+[A-Za-z0-9._~+/=-]+/gi;
const COOKIE_HEADER_RE = /\b(set-cookie|cookie)\s*[:=]\s*[^\r\n]+/gi;
const SECRET_KV_RE =
  /(["']?\b(?:refresh_token|access_token|provider_token|provider_refresh_token|id_token|apikey|api_key|authorization|code_verifier|client_secret|secret|password|passwd|session_id|session_token|token|sig|signature)\b["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s"',;}]+)/gi;
const SIGNED_QUERY_TOKEN_RE = /([?&](?:token|sig|signature|access_token|refresh_token)=)[^&\s"'<>)]+/gi;
const RAW_OBJECT_OR_HEADER_RE = /^\s*[{[]|\b(?:set-cookie|cookie|authorization)\s*[:=]/i;
const MAX_STORAGE_PATH_LEN = 4096;
const MAX_CONTENT_TYPE_LEN = 256;
const FORBIDDEN_CREDENTIAL_KEYS = new Set([
  "accessToken",
  "access_token",
  "refreshToken",
  "refresh_token",
  "providerToken",
  "provider_token",
  "providerRefreshToken",
  "provider_refresh_token",
  "authorization",
  "pkceVerifier",
  "code_verifier",
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function originOfUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) return null;
    if (parsed.protocol === "app:") {
      return `app://${parsed.host}`;
    }
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.origin;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * security review Criterion #2:
 * Every IPC handler MUST validate that `event.senderFrame` is strictly the main window's
 * top-level `mainFrame` AND its URL matches an exact trusted app origin.
 */
export function assertTrustedIpcSender(
  event: IpcEventLike,
  mainFrame: IpcFrameLike | null,
  trustedOrigins: ReadonlySet<string>,
): void {
  if (!mainFrame || !event || !event.senderFrame) {
    throw new DesktopIpcSecurityError("untrusted_sender", "IPC request refused: missing main frame.");
  }
  if (event.senderFrame !== mainFrame) {
    throw new DesktopIpcSecurityError("untrusted_frame", "IPC request refused: sender is not the top-level mainFrame.");
  }
  const frameOrigin = originOfUrl(event.senderFrame.url);
  if (!frameOrigin || !trustedOrigins.has(frameOrigin)) {
    throw new DesktopIpcSecurityError("untrusted_origin", "IPC request refused: frame origin is not trusted.");
  }
}

export function assertShellIpcSender(
  event: IpcEventLike,
  shell: { readonly mainFrame: IpcFrameLike } | null,
  trustedOrigins: ReadonlySet<string>,
): void {
  if (!shell || event.sender !== shell) {
    throw new DesktopIpcSecurityError("untrusted_sender", "IPC request refused: sender is not the shell window.");
  }
  assertTrustedIpcSender(event, shell.mainFrame, trustedOrigins);
}

/**
 * Reject any IPC request object that attempts to carry tokens/secrets or exceeds size limits,
 * and verify exact allowed top-level keys.
 */
export function assertStrictPayloadObject(
  raw: unknown,
  allowedKeys: ReadonlySet<string>,
  label: string,
): Record<string, unknown> {
  if (!isPlainRecord(raw)) {
    throw new DesktopIpcSecurityError("invalid_payload", `${label} payload must be a JSON object.`);
  }
  for (const key of Object.keys(raw)) {
    if (FORBIDDEN_CREDENTIAL_KEYS.has(key)) {
      throw new DesktopIpcSecurityError("forbidden_credential_field", `Credentials are forbidden in IPC payloads (${key}).`);
    }
    if (!allowedKeys.has(key)) {
      throw new DesktopIpcSecurityError("unknown_field", `Unexpected field in ${label} payload: ${key}.`);
    }
  }
  let serialized: string;
  try {
    serialized = JSON.stringify(raw);
  } catch {
    throw new DesktopIpcSecurityError("invalid_payload", `${label} payload is not serializable.`);
  }
  if (Buffer.byteLength(serialized, "utf8") > MAX_IPC_PAYLOAD_BYTES) {
    throw new DesktopIpcSecurityError("payload_too_large", `${label} payload exceeds maximum IPC byte budget.`);
  }
  assertNoNestedCredentialKeys(raw);
  return raw;
}

function assertNoNestedCredentialKeys(value: unknown, depth = 0): void {
  if (depth > 16 || value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) assertNoNestedCredentialKeys(item, depth + 1);
    return;
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_CREDENTIAL_KEYS.has(k)) {
      throw new DesktopIpcSecurityError("forbidden_credential_field", `Credentials are forbidden in IPC payloads (${k}).`);
    }
    assertNoNestedCredentialKeys(v, depth + 1);
  }
}

export function parseAuthoritativeClaim(raw: unknown): DesktopAuthoritativeClaim {
  const obj = assertStrictPayloadObject(
    raw,
    new Set(["loginId", "workspaceId", "viewGeneration"]),
    "context",
  );
  if (typeof obj.loginId !== "string" || !UUID_OR_ID_RE.test(obj.loginId)) {
    throw new DesktopIpcSecurityError("invalid_payload", "context.loginId must be a valid login identifier.");
  }
  if (obj.workspaceId !== null && (typeof obj.workspaceId !== "string" || !UUID_OR_ID_RE.test(obj.workspaceId))) {
    throw new DesktopIpcSecurityError("invalid_payload", "context.workspaceId must be a valid workspace identifier or null.");
  }
  if (typeof obj.viewGeneration !== "number" || !Number.isSafeInteger(obj.viewGeneration) || obj.viewGeneration < 0) {
    throw new DesktopIpcSecurityError("invalid_payload", "context.viewGeneration must be a non-negative integer.");
  }
  return {
    loginId: obj.loginId,
    workspaceId: obj.workspaceId,
    viewGeneration: obj.viewGeneration,
  };
}

/**
 * security review Criterion #2:
 * Compare renderer-supplied `(loginId, workspaceId, viewGeneration)` against main-owned
 * authoritative state in `ShellAccountManager` BEFORE executing any privileged or network call.
 */
export function assertAuthoritativeState(
  accounts: ShellAccountManager,
  claim: DesktopAuthoritativeClaim,
  expectedWorkspaceId?: string | null,
): PinnedAccountContext {
  const pinned = accounts.pinContext();
  if (!pinned) {
    throw new DesktopIpcSecurityError("unauthenticated", "No active signed-in account in main process.");
  }
  if (
    pinned.loginId !== claim.loginId ||
    pinned.workspaceId !== claim.workspaceId ||
    pinned.viewGeneration !== claim.viewGeneration
  ) {
    throw new DesktopIpcSecurityError(
      "stale_context",
      "Renderer context (loginId, workspaceId, viewGeneration) does not match main-owned authoritative state.",
    );
  }
  if (expectedWorkspaceId !== undefined && !pinned.isCurrent(expectedWorkspaceId)) {
    throw new DesktopIpcSecurityError("stale_context", "Target workspace does not match main-owned active workspace.");
  }
  return pinned;
}

/**
 * Re-verify a previously pinned context after an async teardown or lock wait.
 * Prevents TOCTOU races where an OAuth promotion, account switch, or sign-out
 * interleaved during `connection.disconnect()` or lock acquisition.
 */
export function assertPinnedContextCurrent(
  pinned: PinnedAccountContext,
  expectedWorkspaceId: string | null = pinned.workspaceId,
): void {
  if (!pinned.isCurrent(expectedWorkspaceId)) {
    throw new DesktopIpcSecurityError(
      "stale_context",
      "Account or view context changed while operation was in flight.",
    );
  }
}

export function parseBeginOAuthPayload(raw: unknown): {
  provider: ShellAuthProvider;
  purpose: ShellSignInPurpose;
  context?: DesktopAuthoritativeClaim;
} {
  const obj = assertStrictPayloadObject(raw, new Set(["provider", "purpose", "context"]), "beginOAuth");
  if (obj.provider !== "github" && obj.provider !== "google") {
    throw new DesktopIpcSecurityError("invalid_payload", "provider must be github or google.");
  }
  if (obj.purpose === "verify-account") {
    return { provider: obj.provider, purpose: obj.purpose, context: parseAuthoritativeClaim(obj.context) };
  }
  if ("context" in obj || (obj.purpose !== "signed-out" && obj.purpose !== "add-account" && obj.purpose !== "invite")) {
    throw new DesktopIpcSecurityError("invalid_payload", "purpose must be signed-out, add-account, or invite.");
  }
  return { provider: obj.provider, purpose: obj.purpose };
}

const MAX_MANUAL_CALLBACK_URL_LEN = 4096;

export function parseCompleteManualCallbackPayload(raw: unknown): {
  callbackUrl: string;
} {
  const obj = assertStrictPayloadObject(raw, new Set(["callbackUrl"]), "auth:completeManualCallback");
  if (typeof obj.callbackUrl !== "string") {
    throw new DesktopIpcSecurityError("invalid_payload", "callbackUrl must be a string.");
  }
  const trimmed = obj.callbackUrl.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_MANUAL_CALLBACK_URL_LEN) {
    throw new DesktopIpcSecurityError("invalid_payload", "callbackUrl must be a non-empty URL.");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new DesktopIpcSecurityError("invalid_payload", "callbackUrl must be a valid callback URL.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:" && parsed.protocol !== "commonswarm:") {
    throw new DesktopIpcSecurityError("invalid_payload", "callbackUrl uses an unsupported URL scheme.");
  }
  if (parsed.username || parsed.password) {
    throw new DesktopIpcSecurityError("invalid_payload", "callbackUrl must not include URL credentials.");
  }
  return { callbackUrl: trimmed };
}

export function parseReadPayload(raw: unknown): {
  context: DesktopAuthoritativeClaim;
  resource: string;
  workspaceId?: string;
  payload?: Readonly<Record<string, unknown>>;
} {
  const obj = assertStrictPayloadObject(
    raw,
    new Set(["context", "resource", "workspaceId", "payload"]),
    "transport:read",
  );
  const context = parseAuthoritativeClaim(obj.context);
  if (typeof obj.resource !== "string" || !RESOURCE_RE.test(obj.resource)) {
    throw new DesktopIpcSecurityError("invalid_payload", "resource must be a valid identifier.");
  }
  let workspaceId: string | undefined;
  if (obj.workspaceId !== undefined) {
    if (typeof obj.workspaceId !== "string" || !UUID_OR_ID_RE.test(obj.workspaceId)) {
      throw new DesktopIpcSecurityError("invalid_payload", "workspaceId must be a valid identifier.");
    }
    workspaceId = obj.workspaceId;
  }
  let payload: Readonly<Record<string, unknown>> | undefined;
  if (obj.payload !== undefined) {
    if (!isPlainRecord(obj.payload)) {
      throw new DesktopIpcSecurityError("invalid_payload", "payload must be a plain object.");
    }
    payload = obj.payload;
  }
  return { context, resource: obj.resource, ...(workspaceId ? { workspaceId } : {}), ...(payload ? { payload } : {}) };
}

export function parseCommandPayload(raw: unknown): {
  context: DesktopAuthoritativeClaim;
  commandId: string;
  workspaceId: string;
  scope?: "workspace" | "account";
  command: Readonly<Record<string, unknown>>;
} {
  const obj = assertStrictPayloadObject(
    raw,
    new Set(["context", "commandId", "workspaceId", "scope", "command"]),
    "transport:command",
  );
  const context = parseAuthoritativeClaim(obj.context);
  if (typeof obj.commandId !== "string" || !UUID_OR_ID_RE.test(obj.commandId)) {
    throw new DesktopIpcSecurityError("invalid_payload", "commandId must be a valid identifier.");
  }
  if (typeof obj.workspaceId !== "string" || !UUID_OR_ID_RE.test(obj.workspaceId)) {
    throw new DesktopIpcSecurityError("invalid_payload", "workspaceId must be a valid identifier.");
  }
  let scope: "workspace" | "account" | undefined;
  if (obj.scope !== undefined) {
    if (obj.scope !== "workspace" && obj.scope !== "account") {
      throw new DesktopIpcSecurityError("invalid_payload", "scope must be workspace or account.");
    }
    scope = obj.scope;
  }
  if (!isPlainRecord(obj.command) || typeof obj.command.kind !== "string" || obj.command.kind.length === 0) {
    throw new DesktopIpcSecurityError("invalid_payload", "command must be an object with a non-empty kind.");
  }
  return {
    context,
    commandId: obj.commandId,
    workspaceId: obj.workspaceId,
    ...(scope ? { scope } : {}),
    command: obj.command,
  };
}

export function parseRealtimeSubscribePayload(raw: unknown): {
  context: DesktopAuthoritativeClaim;
  workspaceId: string;
} {
  const obj = assertStrictPayloadObject(
    raw,
    new Set(["context", "workspaceId"]),
    "realtime:subscribe",
  );
  const context = parseAuthoritativeClaim(obj.context);
  if (typeof obj.workspaceId !== "string" || !UUID_OR_ID_RE.test(obj.workspaceId)) {
    throw new DesktopIpcSecurityError("invalid_payload", "realtime:subscribe workspaceId must be a valid identifier.");
  }
  if (context.workspaceId !== obj.workspaceId) {
    throw new DesktopIpcSecurityError("stale_context", "realtime:subscribe workspaceId must match active context workspace.");
  }
  return { context, workspaceId: obj.workspaceId };
}

export function parseRealtimeUnsubscribePayload(raw: unknown): {
  subscriptionId: string;
} {
  const obj = assertStrictPayloadObject(
    raw,
    new Set(["subscriptionId"]),
    "realtime:unsubscribe",
  );
  if (typeof obj.subscriptionId !== "string" || !/^rt_[A-Za-z0-9_-]{1,64}$/.test(obj.subscriptionId)) {
    throw new DesktopIpcSecurityError("invalid_payload", "realtime:unsubscribe subscriptionId must be a valid identifier.");
  }
  return { subscriptionId: obj.subscriptionId };
}

export function parseSessionOpenPayload(raw: unknown): {
  context: DesktopAuthoritativeClaim;
  lane: "owner" | "workspace_status";
  relayUrl?: string;
  deviceId?: string;
  deviceGeneration?: number;
  bindingId?: string;
  bindingEpoch?: number;
  workspaceId?: string;
  localOnly?: boolean;
  stockControlKeyEpoch?: number;
} {
  const obj = assertStrictPayloadObject(
    raw,
    new Set([
      "context",
      "lane",
      "relayUrl",
      "deviceId",
      "deviceGeneration",
      "bindingId",
      "bindingEpoch",
      "workspaceId",
      "localOnly",
      "stockControlKeyEpoch",
    ]),
    "session:open",
  );
  const context = parseAuthoritativeClaim(obj.context);
  if (obj.lane !== "owner" && obj.lane !== "workspace_status") {
    throw new DesktopIpcSecurityError("invalid_payload", "session:open lane must be owner or workspace_status.");
  }
  let relayUrl: string | undefined;
  if (obj.relayUrl !== undefined) {
    if (typeof obj.relayUrl !== "string" || obj.relayUrl.length === 0 || obj.relayUrl.length > 512) {
      throw new DesktopIpcSecurityError("invalid_payload", "session:open relayUrl must be a bounded string.");
    }
    relayUrl = obj.relayUrl;
  }
  let deviceId: string | undefined;
  if (obj.deviceId !== undefined) {
    if (typeof obj.deviceId !== "string" || !UUID_OR_ID_RE.test(obj.deviceId)) {
      throw new DesktopIpcSecurityError("invalid_payload", "session:open deviceId must be a valid identifier.");
    }
    deviceId = obj.deviceId;
  }
  let deviceGeneration: number | undefined;
  if (obj.deviceGeneration !== undefined) {
    if (typeof obj.deviceGeneration !== "number" || !Number.isSafeInteger(obj.deviceGeneration) || obj.deviceGeneration < 1) {
      throw new DesktopIpcSecurityError("invalid_payload", "session:open deviceGeneration must be a positive integer.");
    }
    deviceGeneration = obj.deviceGeneration;
  }
  let bindingId: string | undefined;
  if (obj.bindingId !== undefined) {
    if (typeof obj.bindingId !== "string" || (obj.bindingId !== "-" && !UUID_OR_ID_RE.test(obj.bindingId))) {
      throw new DesktopIpcSecurityError("invalid_payload", "session:open bindingId must be a valid identifier or '-'.");
    }
    bindingId = obj.bindingId;
  }
  let bindingEpoch: number | undefined;
  if (obj.bindingEpoch !== undefined) {
    if (typeof obj.bindingEpoch !== "number" || !Number.isSafeInteger(obj.bindingEpoch) || obj.bindingEpoch < 0) {
      throw new DesktopIpcSecurityError("invalid_payload", "session:open bindingEpoch must be a non-negative integer.");
    }
    bindingEpoch = obj.bindingEpoch;
  }
  let workspaceId: string | undefined;
  if (obj.workspaceId !== undefined) {
    if (typeof obj.workspaceId !== "string" || !UUID_OR_ID_RE.test(obj.workspaceId)) {
      throw new DesktopIpcSecurityError("invalid_payload", "session:open workspaceId must be a valid identifier.");
    }
    workspaceId = obj.workspaceId;
  }
  let localOnly: boolean | undefined;
  if (obj.localOnly !== undefined) {
    if (typeof obj.localOnly !== "boolean") {
      throw new DesktopIpcSecurityError("invalid_payload", "session:open localOnly must be a boolean.");
    }
    localOnly = obj.localOnly;
  }
  const stockControlKeyEpoch = obj.stockControlKeyEpoch;
  if (stockControlKeyEpoch !== undefined && (
    typeof stockControlKeyEpoch !== "number" || !Number.isSafeInteger(stockControlKeyEpoch) || stockControlKeyEpoch < 1 ||
    obj.lane !== "owner" || localOnly || !deviceId || !deviceGeneration || !bindingId || bindingId === "-" || !bindingEpoch
  )) throw new DesktopIpcSecurityError("invalid_payload", "Invalid scoped stock session.");
  return {
    context,
    ...(typeof stockControlKeyEpoch === "number" ? { stockControlKeyEpoch } : {}),
    lane: obj.lane,
    ...(relayUrl ? { relayUrl } : {}),
    ...(deviceId ? { deviceId } : {}),
    ...(deviceGeneration !== undefined ? { deviceGeneration } : {}),
    ...(bindingId ? { bindingId } : {}),
    ...(bindingEpoch !== undefined ? { bindingEpoch } : {}),
    ...(workspaceId ? { workspaceId } : {}),
    ...(localOnly !== undefined ? { localOnly } : {}),
  };
}

export function parseSessionSendPayload(raw: unknown): {
  context: DesktopAuthoritativeClaim;
  sessionId: string;
  frameJson: string;
} {
  const obj = assertStrictPayloadObject(
    raw,
    new Set(["context", "sessionId", "frameJson"]),
    "session:send",
  );
  const context = parseAuthoritativeClaim(obj.context);
  if (typeof obj.sessionId !== "string" || !UUID_OR_ID_RE.test(obj.sessionId)) {
    throw new DesktopIpcSecurityError("invalid_payload", "session:send sessionId must be a valid identifier.");
  }
  if (typeof obj.frameJson !== "string" || obj.frameJson.length === 0) {
    throw new DesktopIpcSecurityError("invalid_payload", "session:send frameJson must be a non-empty string.");
  }
  return { context, sessionId: obj.sessionId, frameJson: obj.frameJson };
}

export function parseSessionClosePayload(raw: unknown): {
  context?: DesktopAuthoritativeClaim;
  sessionId: string;
  code?: number;
  reason?: string;
} {
  const obj = assertStrictPayloadObject(
    raw,
    new Set(["context", "sessionId", "code", "reason"]),
    "session:close",
  );
  const context = obj.context !== undefined ? parseAuthoritativeClaim(obj.context) : undefined;
  if (typeof obj.sessionId !== "string" || !UUID_OR_ID_RE.test(obj.sessionId)) {
    throw new DesktopIpcSecurityError("invalid_payload", "session:close sessionId must be a valid identifier.");
  }
  let code: number | undefined;
  if (obj.code !== undefined) {
    if (typeof obj.code !== "number" || !Number.isSafeInteger(obj.code) || obj.code < 1000 || obj.code > 4999) {
      throw new DesktopIpcSecurityError("invalid_payload", "session:close code must be a valid WebSocket close code.");
    }
    code = obj.code;
  }
  let reason: string | undefined;
  if (obj.reason !== undefined) {
    if (typeof obj.reason !== "string" || obj.reason.length > 123) {
      throw new DesktopIpcSecurityError("invalid_payload", "session:close reason must be a string <= 123 chars.");
    }
    reason = obj.reason;
  }
  return {
    ...(context ? { context } : {}),
    sessionId: obj.sessionId,
    ...(code !== undefined ? { code } : {}),
    ...(reason !== undefined ? { reason } : {}),
  };
}

export interface ParsedHostSetupLocalPayload {
  readonly context: DesktopAuthoritativeClaim;
  readonly label?: string;
  readonly freshIdentity?: true;
}

export function parseHostSetupLocalPayload(raw: unknown): ParsedHostSetupLocalPayload {
  const obj = assertStrictPayloadObject(
    raw,
    new Set(["context", "label", "freshIdentity"]),
    "host:setupLocal",
  );
  if (obj.freshIdentity !== undefined && obj.freshIdentity !== true) {
    throw new DesktopIpcSecurityError("invalid_payload", "host:setupLocal freshIdentity must be true when present.");
  }
  const context = parseAuthoritativeClaim(obj.context);
  let label: string | undefined;
  if (obj.label !== undefined) {
    if (typeof obj.label !== "string" || obj.label.trim().length === 0 || obj.label.trim().length > 80) {
      throw new DesktopIpcSecurityError("invalid_payload", "host:setupLocal label must be 1 to 80 characters.");
    }
    label = obj.label.trim();
  }
  return { context, ...(label ? { label } : {}), ...(obj.freshIdentity === true ? { freshIdentity: true as const } : {}) };
}

export interface ParsedHostRenameLocalPayload {
  readonly context: DesktopAuthoritativeClaim;
  readonly label: string;
}

/** `host:renameLocal` carries only the new label; main supplies this Mac's identity. */
export function parseHostRenameLocalPayload(raw: unknown): ParsedHostRenameLocalPayload {
  const obj = assertStrictPayloadObject(raw, new Set(["context", "label"]), "host:renameLocal");
  const context = parseAuthoritativeClaim(obj.context);
  if (typeof obj.label !== "string" || obj.label.trim().length === 0 || obj.label.trim().length > 80) {
    throw new DesktopIpcSecurityError("invalid_payload", "host:renameLocal label must be 1 to 80 characters.");
  }
  return { context, label: obj.label.trim() };
}

export type ParsedHostPairClientKind = "web" | "desktop" | "mobile" | "cli";

const HOST_PAIR_CLIENT_KINDS: ReadonlySet<string> = Object.freeze(
  new Set<ParsedHostPairClientKind>(["web", "desktop", "mobile", "cli"]),
);

export interface ParsedHostGetStatusPayload {
  readonly context?: DesktopAuthoritativeClaim;
}

export function parseHostGetStatusPayload(raw: unknown): ParsedHostGetStatusPayload {
  if (raw === undefined || raw === null) {
    return {};
  }
  const obj = assertStrictPayloadObject(raw, new Set(["context"]), "host:getStatus");
  if (obj.context === undefined) {
    return {};
  }
  return {
    context: parseAuthoritativeClaim(obj.context),
  };
}

export interface ParsedLocalOwnerActionPayload {
  readonly context: DesktopAuthoritativeClaim;
}

/** `host:stopHosting` and `host:resumeHosting`: the caller's account claim and nothing else. */
export function parseLocalOwnerActionPayload(raw: unknown, label: string): ParsedLocalOwnerActionPayload {
  const obj = assertStrictPayloadObject(raw, new Set(["context"]), label);
  return { context: parseAuthoritativeClaim(obj.context) };
}

export function parseHostSetSeatToolsPayload(raw: unknown) {
  return parseSeatToggle(raw, "host:setSeatTools");
}

export function parseHostSetOwnerWakePayload(raw: unknown) {
  return parseSeatToggle(raw, "host:setOwnerWake");
}

function parseSeatToggle(raw: unknown, label: string) {
  const obj = assertStrictPayloadObject(raw, new Set(["context", "principalId", "enabled"]), label);
  if (typeof obj.principalId !== "string" || !UUID_OR_ID_RE.test(obj.principalId) || typeof obj.enabled !== "boolean") {
    throw new DesktopIpcSecurityError("invalid_payload", "An agent identifier and boolean enabled are required.");
  }
  return { context: parseAuthoritativeClaim(obj.context), principalId: obj.principalId, enabled: obj.enabled };
}

export interface ParsedHostSetPairingModePayload {
  readonly context: DesktopAuthoritativeClaim;
  readonly pairingMode: "account_auto" | "manual_sas";
}

export function parseHostSetPairingModePayload(raw: unknown): ParsedHostSetPairingModePayload {
  const obj = assertStrictPayloadObject(raw, new Set(["context", "pairingMode"]), "host:setPairingMode");
  if (obj.pairingMode !== "account_auto" && obj.pairingMode !== "manual_sas") {
    throw new DesktopIpcSecurityError("invalid_payload", 'pairingMode must be "account_auto" or "manual_sas".');
  }
  return { context: parseAuthoritativeClaim(obj.context), pairingMode: obj.pairingMode };
}

export interface ParsedHostPairLocalPayload {
  readonly context: DesktopAuthoritativeClaim;
  readonly expectedDeviceId: string;
  readonly expectedDeviceGeneration: number;
  readonly expectedIdentityPubEd25519: string;
  readonly keyId: string;
  readonly publicKeyP256: string;
  readonly label: string;
  readonly clientKind: ParsedHostPairClientKind;
}

export function parseHostPairLocalPayload(raw: unknown): ParsedHostPairLocalPayload {
  const obj = assertStrictPayloadObject(
    raw,
    new Set([
      "context",
      "expectedDeviceId",
      "expectedDeviceGeneration",
      "expectedIdentityPubEd25519",
      "keyId",
      "publicKeyP256",
      "label",
      "clientKind",
    ]),
    "host:pairLocal",
  );
  const context = parseAuthoritativeClaim(obj.context);
  if (typeof obj.expectedDeviceId !== "string" || obj.expectedDeviceId.trim().length < 8) {
    throw new DesktopIpcSecurityError("invalid_payload", "host:pairLocal expectedDeviceId is required.");
  }
  if (
    typeof obj.expectedDeviceGeneration !== "number" ||
    !Number.isSafeInteger(obj.expectedDeviceGeneration) ||
    obj.expectedDeviceGeneration < 1
  ) {
    throw new DesktopIpcSecurityError("invalid_payload", "host:pairLocal expectedDeviceGeneration must be >= 1.");
  }
  if (typeof obj.expectedIdentityPubEd25519 !== "string" || obj.expectedIdentityPubEd25519.trim().length < 16) {
    throw new DesktopIpcSecurityError("invalid_payload", "host:pairLocal expectedIdentityPubEd25519 is required.");
  }
  if (typeof obj.keyId !== "string" || obj.keyId.trim().length < 8) {
    throw new DesktopIpcSecurityError("invalid_payload", "host:pairLocal keyId is required.");
  }
  if (typeof obj.publicKeyP256 !== "string" || obj.publicKeyP256.trim().length < 16) {
    throw new DesktopIpcSecurityError("invalid_payload", "host:pairLocal publicKeyP256 is required.");
  }
  if (typeof obj.label !== "string" || obj.label.trim().length === 0 || obj.label.trim().length > 80) {
    throw new DesktopIpcSecurityError("invalid_payload", "host:pairLocal label must be 1 to 80 characters.");
  }
  if (typeof obj.clientKind !== "string" || !HOST_PAIR_CLIENT_KINDS.has(obj.clientKind)) {
    throw new DesktopIpcSecurityError(
      "invalid_payload",
      'host:pairLocal clientKind must be one of "web", "desktop", "mobile", or "cli".',
    );
  }
  return {
    context,
    expectedDeviceId: obj.expectedDeviceId.trim(),
    expectedDeviceGeneration: obj.expectedDeviceGeneration,
    expectedIdentityPubEd25519: obj.expectedIdentityPubEd25519.trim(),
    keyId: obj.keyId.trim(),
    publicKeyP256: obj.publicKeyP256.trim(),
    label: obj.label.trim(),
    clientKind: obj.clientKind as ParsedHostPairClientKind,
  };
}

export interface ParsedHostLaunchNativeAgentPayload {
  readonly context: DesktopAuthoritativeClaim;
  readonly operationId?: string;
  readonly workspaceId: string;
  readonly name: string;
  readonly provider: string;
  readonly cwd?: string;
  readonly model?: string;
  readonly effort?: "low" | "medium" | "high" | "xhigh";
  readonly runtimeMode?: "approval-required" | "auto-accept-edits" | "auto" | "full-access";
}

const VALID_LAUNCH_EFFORTS = new Set(["low", "medium", "high", "xhigh"]);
const VALID_LAUNCH_RUNTIME_MODES = new Set(["approval-required", "auto-accept-edits", "auto", "full-access"]);

export function parseHostLaunchNativeAgentPayload(raw: unknown): ParsedHostLaunchNativeAgentPayload {
  const obj = assertStrictPayloadObject(
    raw,
    new Set(["context", "operationId", "workspaceId", "name", "provider", "cwd", "model", "effort", "runtimeMode"]),
    "host:launchNativeAgent",
  );
  const context = parseAuthoritativeClaim(obj.context);
  let operationId: string | undefined;
  if (obj.operationId !== undefined) {
    if (typeof obj.operationId !== "string" || !UUID_OR_ID_RE.test(obj.operationId.trim())) {
      throw new DesktopIpcSecurityError("invalid_payload", "host:launchNativeAgent operationId must be a valid identifier.");
    }
    operationId = obj.operationId.trim();
  }
  if (typeof obj.workspaceId !== "string" || obj.workspaceId.trim().length < 8) {
    throw new DesktopIpcSecurityError("invalid_payload", "host:launchNativeAgent workspaceId is required.");
  }
  if (typeof obj.name !== "string" || obj.name.trim().length === 0 || obj.name.trim().length > 80) {
    throw new DesktopIpcSecurityError("invalid_payload", "host:launchNativeAgent name must be 1 to 80 characters.");
  }
  if (typeof obj.provider !== "string" || obj.provider.trim().length === 0 || obj.provider.trim().length > 40) {
    throw new DesktopIpcSecurityError("invalid_payload", "host:launchNativeAgent provider is required.");
  }
  let cwd: string | undefined;
  if (obj.cwd !== undefined) {
    if (typeof obj.cwd !== "string" || obj.cwd.trim().length === 0 || obj.cwd.length > 512) {
      throw new DesktopIpcSecurityError("invalid_payload", "host:launchNativeAgent cwd must be a valid path.");
    }
    cwd = obj.cwd.trim();
  }
  let model: string | undefined;
  if (obj.model !== undefined) {
    if (typeof obj.model !== "string" || obj.model.trim().length === 0 || obj.model.length > 200 || /[\x00-\x1f\x7f]/.test(obj.model)) {
      throw new DesktopIpcSecurityError("invalid_payload", "host:launchNativeAgent model must be a valid model identifier.");
    }
    model = obj.model.trim();
  }
  let effort: ParsedHostLaunchNativeAgentPayload["effort"];
  if (obj.effort !== undefined) {
    if (typeof obj.effort !== "string" || !VALID_LAUNCH_EFFORTS.has(obj.effort)) {
      throw new DesktopIpcSecurityError("invalid_payload", "host:launchNativeAgent effort is invalid.");
    }
    effort = obj.effort as ParsedHostLaunchNativeAgentPayload["effort"];
  }
  let runtimeMode: ParsedHostLaunchNativeAgentPayload["runtimeMode"];
  if (obj.runtimeMode !== undefined) {
    if (typeof obj.runtimeMode !== "string" || !VALID_LAUNCH_RUNTIME_MODES.has(obj.runtimeMode)) {
      throw new DesktopIpcSecurityError("invalid_payload", "host:launchNativeAgent runtimeMode is invalid.");
    }
    runtimeMode = obj.runtimeMode as ParsedHostLaunchNativeAgentPayload["runtimeMode"];
  }
  return {
    context,
    ...(operationId ? { operationId } : {}),
    workspaceId: obj.workspaceId.trim(),
    name: obj.name.trim(),
    provider: obj.provider.trim(),
    ...(cwd ? { cwd } : {}),
    ...(model ? { model } : {}),
    ...(effort ? { effort } : {}),
    ...(runtimeMode ? { runtimeMode } : {}),
  };
}

export interface ParsedUploadStoragePayload {
  readonly context: DesktopAuthoritativeClaim;
  readonly workspaceId: string;
  readonly uploadPath: string;
  readonly contentType: string;
  readonly bytes: Uint8Array;
}

export function parseUploadStoragePayload(raw: unknown, apiUrl: string): ParsedUploadStoragePayload {
  if (!isPlainRecord(raw)) {
    throw new DesktopIpcSecurityError("invalid_payload", "transport:uploadStorage payload must be an object.", 400);
  }
  const allowedKeys = new Set(["context", "workspaceId", "uploadPath", "contentType", "bytes"]);
  for (const key of Object.keys(raw)) {
    if (FORBIDDEN_CREDENTIAL_KEYS.has(key)) {
      throw new DesktopIpcSecurityError("forbidden_credential_field", `Credentials are forbidden in IPC payloads (${key}).`, 400);
    }
    if (!allowedKeys.has(key)) {
      throw new DesktopIpcSecurityError("unknown_field", `Unexpected field in transport:uploadStorage payload: ${key}.`, 400);
    }
  }
  const context = parseAuthoritativeClaim(raw.context);
  if (typeof raw.workspaceId !== "string" || !UUID_OR_ID_RE.test(raw.workspaceId)) {
    throw new DesktopIpcSecurityError("invalid_payload", "transport:uploadStorage workspaceId must be a valid identifier.", 400);
  }
  if (
    typeof raw.uploadPath !== "string" ||
    raw.uploadPath.length === 0 ||
    raw.uploadPath.length > MAX_STORAGE_PATH_LEN
  ) {
    throw new DesktopIpcSecurityError("unsafe_storage_path", "CommonSwarm did not receive a safe upload path.", 400);
  }
  try {
    resolveSafeStorageUrl(apiUrl, raw.uploadPath);
  } catch {
    throw new DesktopIpcSecurityError("unsafe_storage_path", "CommonSwarm did not receive a safe upload path.", 400);
  }
  if (
    typeof raw.contentType !== "string" ||
    raw.contentType.trim().length === 0 ||
    raw.contentType.length > MAX_CONTENT_TYPE_LEN ||
    /[\u0000-\u001f\u007f]/.test(raw.contentType)
  ) {
    throw new DesktopIpcSecurityError("invalid_payload", "transport:uploadStorage contentType must be a valid media type.", 400);
  }
  let sourceBytes: Uint8Array;
  if (raw.bytes instanceof Uint8Array) {
    if (raw.bytes.byteLength > CHAT_ATTACHMENT_MAX_BYTES) {
      throw new DesktopIpcSecurityError("file_too_large", "Attachment exceeds maximum allowed size (25 MB).", 413);
    }
    // Copy exact slice so oversized detached/shared parent buffers are never retained.
    sourceBytes = new Uint8Array(raw.bytes.byteLength);
    sourceBytes.set(raw.bytes);
  } else if (raw.bytes instanceof ArrayBuffer) {
    if (raw.bytes.byteLength > CHAT_ATTACHMENT_MAX_BYTES) {
      throw new DesktopIpcSecurityError("file_too_large", "Attachment exceeds maximum allowed size (25 MB).", 413);
    }
    sourceBytes = new Uint8Array(raw.bytes.slice(0));
  } else {
    throw new DesktopIpcSecurityError("invalid_payload", "transport:uploadStorage bytes must be a Uint8Array or ArrayBuffer.", 400);
  }
  return {
    context,
    workspaceId: raw.workspaceId,
    uploadPath: raw.uploadPath,
    contentType: raw.contentType.trim(),
    bytes: sourceBytes,
  };
}

export interface ParsedDownloadStoragePayload {
  readonly context: DesktopAuthoritativeClaim;
  readonly workspaceId: string;
  readonly downloadPath: string;
  readonly maxBytes: number;
}

export function parseDownloadStoragePayload(raw: unknown, apiUrl: string): ParsedDownloadStoragePayload {
  const obj = assertStrictPayloadObject(
    raw,
    new Set(["context", "workspaceId", "downloadPath", "maxBytes"]),
    "transport:downloadStorage",
  );
  const context = parseAuthoritativeClaim(obj.context);
  if (typeof obj.workspaceId !== "string" || !UUID_OR_ID_RE.test(obj.workspaceId)) {
    throw new DesktopIpcSecurityError("invalid_payload", "transport:downloadStorage workspaceId must be a valid identifier.", 400);
  }
  if (
    typeof obj.downloadPath !== "string" ||
    obj.downloadPath.length === 0 ||
    obj.downloadPath.length > MAX_STORAGE_PATH_LEN
  ) {
    throw new DesktopIpcSecurityError("unsafe_storage_path", "CommonSwarm did not receive a safe download path.", 400);
  }
  try {
    resolveSafeStorageUrl(apiUrl, obj.downloadPath);
  } catch {
    throw new DesktopIpcSecurityError("unsafe_storage_path", "CommonSwarm did not receive a safe download path.", 400);
  }
  let maxBytes = CHAT_ATTACHMENT_MAX_BYTES;
  if (obj.maxBytes !== undefined) {
    if (
      typeof obj.maxBytes !== "number" ||
      !Number.isSafeInteger(obj.maxBytes) ||
      obj.maxBytes < 1 ||
      obj.maxBytes > CHAT_ATTACHMENT_MAX_BYTES
    ) {
      throw new DesktopIpcSecurityError(
        "invalid_payload",
        `transport:downloadStorage maxBytes must be between 1 and ${CHAT_ATTACHMENT_MAX_BYTES}.`,
        400,
      );
    }
    maxBytes = obj.maxBytes;
  }
  return {
    context,
    workspaceId: obj.workspaceId,
    downloadPath: obj.downloadPath,
    maxBytes,
  };
}

function redactIpcSecretText(raw: string, maxLen = 300): string {
  return raw
    .replace(COOKIE_HEADER_RE, "$1=[redacted]")
    .replace(JWT_LIKE_RE, "[redacted-jwt]")
    .replace(BEARER_RE, "Bearer [redacted]")
    .replace(SECRET_KV_RE, "$1[redacted]")
    .replace(SIGNED_QUERY_TOKEN_RE, "$1[redacted]")
    .slice(0, maxLen);
}

/**
 * security review Criterion #1:
 * Scrub any credential/JWT/Bearer/JSON-secret/cookie artifacts from BOTH IPC response objects
 * and IPC error payloads before crossing back into the renderer process while preserving
 * sanitized HTTP `status` and concise non-raw `detail` diagnostics.
 */
export function sanitizeIpcError(error: unknown): SanitizedIpcError {
  const isTimeout = error instanceof Error && error.name === "CloudRequestTimeoutError";
  const code =
    error && typeof error === "object" && "code" in error && typeof (error as { code?: unknown }).code === "string"
      ? (error as { code: string }).code
      : error instanceof Error && error.name === "CloudAuthExpiredError"
        ? "auth_expired"
        : error instanceof Error && error.name === "StaleContextError"
          ? "stale_context"
          : isTimeout
            ? "request_timeout"
            : "ipc_error";
  const rawStatus =
    error && typeof error === "object" && "status" in error
      ? (error as { status?: unknown }).status
      : undefined;
  const status =
    typeof rawStatus === "number" && Number.isSafeInteger(rawStatus) && rawStatus >= 100 && rawStatus <= 599
      ? rawStatus
      : isTimeout
        ? 408
        : undefined;
  const rawMessage = error instanceof Error ? error.message : typeof error === "string" ? error : "Operation failed.";
  const redacted = redactIpcSecretText(rawMessage, 300);
  const isCloudTransportError = error instanceof Error && error.name === "CloudTransportError";
  const rawDetail =
    isCloudTransportError &&
    "detail" in error &&
    typeof (error as { detail?: unknown }).detail === "string"
      ? (error as { detail: string }).detail.trim()
      : "";
  // Drop raw JSON dumps or raw HTTP header lines from crossing IPC in `detail`.
  const safeDetail =
    rawDetail.length > 0 && !RAW_OBJECT_OR_HEADER_RE.test(rawDetail)
      ? redactIpcSecretText(rawDetail, 300)
      : undefined;
  return Object.freeze({
    code,
    message: redacted,
    ...(error instanceof NativeProviderNotReadyError ? { reason: error.reason } : {}),
    ...(status !== undefined ? { status } : {}),
    ...(safeDetail ? { detail: safeDetail } : {}),
  });
}

export function stripSecretsFromIpcResponse<T>(value: T, depth = 0): T {
  if (depth > 20 || value === null || value === undefined) return value;
  if (typeof value === "string") {
    return value
      .replace(JWT_LIKE_RE, "[redacted-jwt]")
      .replace(BEARER_RE, "Bearer [redacted]") as unknown as T;
  }
  if (typeof value !== "object") return value;
  if (Array.isArray(value)) {
    return value.map((item) => stripSecretsFromIpcResponse(item, depth + 1)) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_CREDENTIAL_KEYS.has(k)) continue;
    out[k] = stripSecretsFromIpcResponse(v, depth + 1);
  }
  return out as T;
}
