/**
 * Bounded, metadata-only diagnostic ring buffer and text formatter shared between
 * Electron main process (`DesktopHost`) and the renderer (`@commonswarm/shell-web`).
 *
 * Security invariants:
 * - Strictly metadata-only: ZERO free-form error messages, server/provider `detail`,
 *   relay close/error strings, message bodies, file contents, headers, cookies, tokens,
 *   emails, query strings, or local paths ever enter the buffer or exported text.
 * - Exported event descriptions are generated exclusively from closed, client-owned
 *   message templates keyed by allowlisted `(category, code, status)`.
 */

export type DiagnosticSource = "main" | "renderer";
export type DiagnosticLevel = "info" | "warn" | "error";
export type DiagnosticCategory =
  | "ipc"
  | "transport"
  | "storage"
  | "chat"
  | "realtime"
  | "host"
  | "relay"
  | "updater"
  | "auth"
  | "app";

export interface DiagnosticLogEntry {
  readonly timestamp: string;
  readonly source: DiagnosticSource;
  readonly level: DiagnosticLevel;
  readonly category: DiagnosticCategory;
  readonly action: string;
  readonly code?: string;
  readonly status?: number;
  /** Client-authored trusted summary derived strictly from `(category, code, status)`. */
  readonly summary: string;
}

export interface RecordDiagnosticInput {
  readonly level?: DiagnosticLevel;
  readonly category: DiagnosticCategory;
  readonly action: string;
  readonly code?: string | null;
  readonly status?: number | null;
  readonly timestamp?: string;
}

export interface DesktopDebugLogSnapshot {
  readonly runtime: "desktop";
  readonly appVersion: string;
  readonly platform: string;
  readonly arch: string;
  readonly entries: readonly DiagnosticLogEntry[];
}

export const MAX_DIAGNOSTIC_LOG_ENTRIES = 100;

const JWT_LIKE_RE = /\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b/g;
const AUTH_SCHEME_RE = /\b(?:Bearer|Basic|Token|Digest|ApiKey)\s+[A-Za-z0-9._~+/=-]+/gi;
const COOKIE_HEADER_RE = /\b(set-cookie|cookie)\s*[:=]\s*[^\r\n]+/gi;
const SECRET_KV_RE =
  /(["']?\b(?:refresh_token|access_token|provider_token|provider_refresh_token|id_token|apikey|api_key|authorization|code_verifier|client_secret|secret|password|passwd|session_id|session_token|token|sig|signature)\b["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s"',;}]+)/gi;
const QUERY_STRING_RE = /\?[^\s"'<>)]+/g;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const FILE_URL_RE = /\bfile:\/\/[^\s"'<>)]+/gi;
const POSIX_LOCAL_PATH_RE =
  /(?<![A-Za-z0-9_.-])\/(?:Users|home|private|var|tmp|Volumes|etc|root)(?:\/[^\s"'<>),;]+)*/g;
const WINDOWS_LOCAL_PATH_RE = /\b[A-Za-z]:\\[^\s"'<>),;]+/g;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]+/g;
const MULTI_SPACE_RE = /\s{2,}/g;
const SAFE_VERSION_RE = /^[A-Za-z0-9._+-]{1,48}$/;
const SAFE_PLATFORM_RE = /^[a-z0-9_-]{1,32}$/;
const HTTP_STATUS_CODE_RE = /^http_([1-5]\d{2})$/;
const WS_CLOSE_CODE_RE = /^ws_([1-4]\d{3})$/;

const ALLOWED_CATEGORIES: ReadonlySet<DiagnosticCategory> = new Set([
  "ipc",
  "transport",
  "storage",
  "chat",
  "realtime",
  "host",
  "relay",
  "updater",
  "auth",
  "app",
]);

/** Closed allowlist of known read resources that may appear in diagnostic actions. */
export const ALLOWED_DIAGNOSTIC_READ_RESOURCES: ReadonlySet<string> = new Set([
  "workspaces",
  "account_agents",
  "my_owner_control_keys",
  "my_host_devices",
  "my_agent_thread_bindings",
  "home_overview",
  "agent_removal_scope",
  "decision_queue",
  "ask_choices",
  "waiting_todos",
  "conversations",
  "conversation_history",
  "channels",
  "channel_members",
  "members",
  "roster",
  "files",
  "todos",
  "signals",
]);

/** Closed allowlist of known command kinds that may appear in diagnostic actions. */
export const ALLOWED_DIAGNOSTIC_COMMAND_KINDS: ReadonlySet<string> = new Set([
  "post_signal",
  "attachment_stage_create",
  "file_version_create",
  "file_version_commit",
  "file_download_url",
  "file_tombstone",
  "conversation_open",
  "channel_create",
  "channel_archive",
  "enroll_host_device",
  "revoke_host_device",
  "revoke_owner_control_key",
  "register_owner_control_key",
  "bind_agent_thread",
  "unbind_agent_thread",
  "move_agent_thread",
  "ask_respond",
  "todo_create",
  "todo_update",
  "invitation_accept",
  "invitation_decline",
]);

/**
 * Closed allowlist of scoped engine request names that may appear in diagnostic actions as `stock:<name>`.
 * Any other refused request is recorded as `stock:other`.
 */
export const ALLOWED_DIAGNOSTIC_STOCK_METHODS: ReadonlySet<string> = new Set([
  "scheduledtasks.subscribe",
  "scheduledtasks.upsert",
  "scheduledtasks.setenabled",
  "scheduledtasks.delete",
  "scheduledtasks.runnow",
  "orchestration.dispatchcommand",
  "subscribeserverconfig",
  "server.getconfig",
  "server.getsettings",
  "server.refreshproviders",
  "server.updatesettings",
  "server.upsertkeybinding",
  "server.removekeybinding",
  "other",
]);

/** Closed allowlist of known main-process and renderer diagnostic actions. */
const ALLOWED_DIAGNOSTIC_ACTIONS: ReadonlySet<string> = new Set([
  // Renderer actions
  "send_signal",
  "send_signal_with_attachments",
  "connect",
  "read",
  "command",
  "upload_storage",
  "download_storage",
  "preview_storage",
  "refresh_files",
  "remove_file",
  // Main-process lifecycle actions
  "updater:state",
  "session:error",
  "session:close",
  "embedded_host:error",
  "seat_access:ensure",
  "seat_access:cleanup",
  "unknown_channel",
  // Main-process IPC channel actions (exact known channels)
  "auth:getstate",
  "auth:beginoauth",
  "auth:completemanualcallback",
  "auth:switchaccount",
  "auth:signout",
  "auth:signoutall",
  "workspace:setactive",
  "transport:capabilities",
  "transport:read",
  "transport:command",
  "transport:uploadstorage",
  "transport:downloadstorage",
  "session:discover-local",
  "session:open",
  "session:send",
  "session:close",
  "host:getstatus",
  "host:configureruntimelimit",
  "host:setpairingmode",
  "host:stophosting",
  "host:resumehosting",
  "host:readproviderusage",
  "host:openprojectproviders",
  "host:closeprojectproviders",
  "host:setprojectprovider",
  "host:enableprovider",
  "host:detectproviders",
  "host:listlocalproviders",
  "host:configurelocalprovider",
  "host:startlocalproviderauth",
  "host:respondlocalproviderauth",
  "host:cancellocalproviderauth",
  "host:logoutlocalproviderauth",
  "host:startlocalproviderinstall",
  "host:cancellocalproviderinstall",
  "host:closeproject",
  "host:pickproject",
  "host:setuplocal",
  "host:renamelocal",
  "host:stockpairing",
  "host:pairlocal",
  "host:launchnativeagent",
  "mcp:listconnectors",
  "mcp:upsertremote",
  "mcp:upsertstdio",
  "mcp:setenabled",
  "mcp:removeconnector",
  "mcp:settoolgrant",
  "mcp:approvetoolcall",
  "mcp:startsignin",
  "mcp:revokesignin",
  "preview:list",
  "preview:open",
  "preview:navigate",
  "preview:reload",
  "preview:setbounds",
  "preview:close",
  "preview:closethread",
  "device:list",
  "device:open",
  "device:openurl",
  "device:screenshot",
  "device:close",
  "device:closethread",
  "permissions:getstatus",
  "permissions:request",
  "permissions:opensettings",
  "prefs:get",
  "prefs:set",
  "shell:openexternal",
  "app:getinfo",
  "app:getdebuglog",
  "app:checkupdates",
  "app:getupdatestate",
  "app:downloadupdate",
  "app:installupdate",
  "app:openupdateurl",
  "window:getchrome",
  // Composite read/command actions strictly derived from closed allowlists
  ...Array.from(ALLOWED_DIAGNOSTIC_READ_RESOURCES, (r) => `read:${r}`),
  ...Array.from(ALLOWED_DIAGNOSTIC_READ_RESOURCES, (r) => `transport:read:${r}`),
  ...Array.from(ALLOWED_DIAGNOSTIC_COMMAND_KINDS, (k) => `command:${k}`),
  ...Array.from(ALLOWED_DIAGNOSTIC_COMMAND_KINDS, (k) => `transport:command:${k}`),
  ...Array.from(ALLOWED_DIAGNOSTIC_STOCK_METHODS, (m) => `stock:${m}`),
]);

/**
 * Closed, client-owned summary templates keyed by allowlisted error codes.
 * External/server/provider free-form text NEVER enters diagnostic log entries.
 */
const TRUSTED_CODE_SUMMARIES: Readonly<Record<string, string>> = Object.freeze({
  auth_expired: "Session expired or unauthorized.",
  unauthenticated: "No active signed-in session.",
  stale_context: "Active account or workspace changed while request was in flight.",
  request_timeout: "Request timed out before completing.",
  network_error: "Network request failed before reaching server.",
  file_too_large: "Attachment exceeded the 25 MB size limit.",
  unsafe_storage_path: "Rejected an unsafe storage path.",
  unsupported_transport: "Current transport does not support file transfers.",
  channel_archived: "Target channel is archived.",
  channel_not_found: "Target channel was not found.",
  file_not_found: "Requested file was not found.",
  signal_attachment_scope_mismatch: "Attachment scope did not match the target channel.",
  signal_attachment_unavailable: "Attachment was not available for posting.",
  signal_attachment_version_unavailable: "Requested attachment version was unavailable.",
  staged_attachment_not_pending: "Staged attachment was already consumed or expired.",
  staged_attachment_unavailable: "Staged attachment was unavailable on the server.",
  staged_attachment_channel_mismatch: "Staged attachment belonged to a different channel.",
  private_channel_attachments_unsupported: "Attachments are not supported for this channel.",
  untrusted_sender: "IPC request rejected from missing main frame.",
  untrusted_frame: "IPC request rejected from untrusted frame.",
  untrusted_origin: "IPC request rejected from untrusted origin.",
  invalid_payload: "IPC request payload failed schema validation.",
  unknown_field: "IPC request payload included an unexpected field.",
  forbidden_credential_field: "IPC request rejected forbidden credential field.",
  payload_too_large: "IPC request payload exceeded byte budget.",
  unknown_channel: "IPC channel is not supported.",
  session_error: "Local or relay session transport reported an error.",
  session_closed: "Session transport closed unexpectedly.",
  host_error: "Embedded local host runtime reported an error.",
  embedded_host_start_failed: "The local host could not start.",
  embedded_bridge_start_failed: "The local relay bridge could not start.",
  seat_access_failed: "Desktop could not update agent seat access.",
  seat_access_signed_out: "Sign in to set up agent seat access.",
  seat_access_account_changed: "The account or workspace changed during seat access setup.",
  seat_access_host_changed: "The local host changed during seat access setup.",
  seat_access_binding_unavailable: "The agent binding is unavailable for seat access setup.",
  seat_access_revoke_pending: "Seat access revocation is still pending.",
  seat_access_setup_failed: "Desktop could not set up agent seat access.",
  local_host_unavailable: "This Mac's host is not available for this action.",
  local_host_unconfirmed: "Could not confirm this Mac's host with CommonSwarm while offline.",
  local_host_busy: "This Mac's host is busy. Try again.",
  not_local_owner: "This Mac's host belongs to another account.",
  confirmation_declined: "Action was cancelled.",
  fresh_auth_required: "Recent sign-in required to finish connecting.",
  control_key_limit: "Maximum number of connected devices reached.",
  control_key_revoked: "This client key was revoked.",
  missing_policy: "Embedded host policy file is missing.",
  invalid_policy: "Embedded host policy file is invalid.",
  update_error: "Desktop updater reported an error.",
  check: "Desktop update check failed.",
  download: "Desktop update download failed.",
  install: "Desktop update installation failed.",
  rate_limited: "Request was rate limited.",
  rejected: "Server rejected the command.",
  malformed_response: "Server returned an unexpected response.",
  stock_unauthorized: "A live authority check refused the scoped engine request.",
  stock_unavailable: "The scoped engine request is not available in this session.",
  stock_invalid_input: "The scoped engine request input was refused.",
  stock_write_failed: "The scoped engine write did not complete.",
  stock_engine_error: "The engine reported a failure for the scoped request.",
  stock_filtered_output: "The scope filter withheld the engine result.",
  ipc_error: "Desktop IPC operation failed.",
  unknown_error: "Operation failed with an unrecognized error code.",
});

/**
 * Scrubs tokens, credentials (including quoted JSON keys and multi-cookie headers),
 * URL query parameters, emails, local paths, and control characters from UI display text.
 */
export function sanitizeDiagnosticText(raw: string, maxLen = 240): string {
  if (typeof raw !== "string") return "";
  const cleaned = raw
    .replace(CONTROL_CHARS_RE, " ")
    .replace(COOKIE_HEADER_RE, "$1=[redacted]")
    .replace(JWT_LIKE_RE, "[redacted-jwt]")
    .replace(AUTH_SCHEME_RE, "[redacted-auth]")
    .replace(SECRET_KV_RE, "$1[redacted]")
    .replace(QUERY_STRING_RE, "?[redacted-query]")
    .replace(EMAIL_RE, "[redacted-email]")
    .replace(FILE_URL_RE, "[redacted-path]")
    .replace(POSIX_LOCAL_PATH_RE, "[redacted-path]")
    .replace(WINDOWS_LOCAL_PATH_RE, "[redacted-path]")
    .replace(MULTI_SPACE_RE, " ")
    .trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, Math.max(0, maxLen - 3))}...`;
}

export function normalizeDiagnosticCode(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const normalized = raw.trim().toLowerCase();
  if (normalized.length === 0) return undefined;
  if (
    Object.prototype.hasOwnProperty.call(TRUSTED_CODE_SUMMARIES, normalized) ||
    HTTP_STATUS_CODE_RE.test(normalized) ||
    WS_CLOSE_CODE_RE.test(normalized)
  ) {
    return normalized;
  }
  return "unknown_error";
}

export function normalizeDiagnosticAction(raw: unknown): string {
  if (typeof raw !== "string") return "unknown";
  const normalized = raw.trim().toLowerCase();
  if (ALLOWED_DIAGNOSTIC_ACTIONS.has(normalized)) {
    return normalized;
  }
  return "unknown";
}

function normalizeHttpStatus(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 100 && value <= 599) {
    return value;
  }
  return undefined;
}

function normalizeTimestamp(raw: unknown, nowIso: () => string): string {
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(trimmed)) {
      return trimmed;
    }
  }
  return nowIso();
}

/**
 * Produces a strictly trusted, client-authored summary string from allowlisted metadata.
 * Never interpolates free-form server/provider/relay text.
 */
export function resolveTrustedDiagnosticSummary(input: {
  readonly category: DiagnosticCategory;
  readonly code?: string | undefined;
  readonly status?: number | undefined;
}): string {
  if (input.code && input.code !== "unknown_error") {
    const exact = TRUSTED_CODE_SUMMARIES[input.code];
    if (exact) return exact;
    if (WS_CLOSE_CODE_RE.test(input.code)) {
      return `Session transport closed (${input.code}).`;
    }
    if (HTTP_STATUS_CODE_RE.test(input.code)) {
      return `Server request failed with HTTP ${input.code.slice(5)}.`;
    }
  }
  if (input.status !== undefined) {
    if (input.category === "storage") {
      return `Storage transfer failed with HTTP ${input.status}.`;
    }
    if (input.category === "chat") {
      return `Message send failed with HTTP ${input.status}.`;
    }
    return `Request failed with HTTP ${input.status}.`;
  }
  if (input.code === "unknown_error") {
    return TRUSTED_CODE_SUMMARIES.unknown_error!;
  }
  switch (input.category) {
    case "storage":
      return "Storage transfer failed.";
    case "chat":
      return "Message send failed.";
    case "transport":
      return "Cloud transport request failed.";
    case "realtime":
      return "Realtime connection event.";
    case "host":
      return "Local host runtime event.";
    case "relay":
      return "Session relay event.";
    case "updater":
      return "Desktop updater event.";
    case "auth":
      return "Authentication event.";
    case "ipc":
      return "Desktop IPC request failed.";
    default:
      return "Application diagnostic event.";
  }
}

export class DiagnosticLogBuffer {
  private readonly source: DiagnosticSource;
  private readonly capacity: number;
  private readonly nowIso: () => string;
  private readonly entries: DiagnosticLogEntry[] = [];

  constructor(options: {
    readonly source: DiagnosticSource;
    readonly capacity?: number;
    readonly nowIso?: () => string;
  }) {
    this.source = options.source;
    const rawCap = options.capacity ?? MAX_DIAGNOSTIC_LOG_ENTRIES;
    this.capacity = Number.isSafeInteger(rawCap) ? Math.min(200, Math.max(1, rawCap)) : MAX_DIAGNOSTIC_LOG_ENTRIES;
    this.nowIso = options.nowIso ?? (() => new Date().toISOString());
  }

  get size(): number {
    return this.entries.length;
  }

  record(input: RecordDiagnosticInput): DiagnosticLogEntry {
    const level: DiagnosticLevel =
      input.level === "info" || input.level === "warn" || input.level === "error"
        ? input.level
        : "error";
    const category: DiagnosticCategory = ALLOWED_CATEGORIES.has(input.category)
      ? input.category
      : "app";
    const action = normalizeDiagnosticAction(input.action);
    const code = normalizeDiagnosticCode(input.code);
    const status = normalizeHttpStatus(input.status);
    const summary = resolveTrustedDiagnosticSummary({ category, code, status });
    const entry: DiagnosticLogEntry = Object.freeze({
      timestamp: normalizeTimestamp(input.timestamp, this.nowIso),
      source: this.source,
      level,
      category,
      action,
      ...(code ? { code } : {}),
      ...(status !== undefined ? { status } : {}),
      summary,
    });
    this.entries.push(entry);
    while (this.entries.length > this.capacity) {
      this.entries.shift();
    }
    return entry;
  }

  snapshot(): readonly DiagnosticLogEntry[] {
    return Object.freeze([...this.entries]);
  }

  clear(): void {
    this.entries.length = 0;
  }
}

export function sanitizeDiagnosticEntry(entry: DiagnosticLogEntry): DiagnosticLogEntry {
  const level: DiagnosticLevel =
    entry.level === "info" || entry.level === "warn" || entry.level === "error"
      ? entry.level
      : "error";
  const source: DiagnosticSource = entry.source === "main" ? "main" : "renderer";
  const category: DiagnosticCategory = ALLOWED_CATEGORIES.has(entry.category) ? entry.category : "app";
  const action = normalizeDiagnosticAction(entry.action);
  const code = normalizeDiagnosticCode(entry.code);
  const status = normalizeHttpStatus(entry.status);
  // Always recompute summary from trusted templates; ignore any untrusted incoming summary/message field.
  const summary = resolveTrustedDiagnosticSummary({ category, code, status });
  return Object.freeze({
    timestamp: normalizeTimestamp(entry.timestamp, () => new Date().toISOString()),
    source,
    level,
    category,
    action,
    ...(code ? { code } : {}),
    ...(status !== undefined ? { status } : {}),
    summary,
  });
}

export interface FormatDiagnosticLogInput {
  readonly runtime: "desktop" | "web";
  readonly appVersion?: string | null;
  readonly platform?: string | null;
  readonly arch?: string | null;
  readonly generatedAt?: string;
  readonly entries: readonly DiagnosticLogEntry[];
  readonly maxEntries?: number;
}

export function formatDiagnosticLogText(input: FormatDiagnosticLogInput): string {
  const maxEntries = input.maxEntries ?? MAX_DIAGNOSTIC_LOG_ENTRIES;
  const sanitizedEntries = input.entries
    .map((entry) => sanitizeDiagnosticEntry(entry))
    .sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  const bounded =
    sanitizedEntries.length > maxEntries
      ? sanitizedEntries.slice(sanitizedEntries.length - maxEntries)
      : sanitizedEntries;

  const generatedAt = normalizeTimestamp(input.generatedAt, () => new Date().toISOString());
  const rawVersion = typeof input.appVersion === "string" ? input.appVersion.trim() : "";
  const version = SAFE_VERSION_RE.test(rawVersion) ? rawVersion : "unknown";
  const rawPlatform = typeof input.platform === "string" ? input.platform.trim().toLowerCase() : "";
  const platform = SAFE_PLATFORM_RE.test(rawPlatform) ? rawPlatform : null;
  const rawArch = typeof input.arch === "string" ? input.arch.trim().toLowerCase() : "";
  const arch = SAFE_PLATFORM_RE.test(rawArch) ? rawArch : null;
  const osLine = platform ? (arch ? `${platform} ${arch}` : platform) : "browser";

  const lines: string[] = [
    "CommonSwarm Debug Log (sanitized metadata)",
    `Generated: ${generatedAt}`,
    `Runtime: ${input.runtime}`,
    `Version: ${version}`,
    `OS: ${osLine}`,
    `Events: ${bounded.length}`,
  ];

  if (bounded.length === 0) {
    lines.push("(No recent diagnostic events recorded.)");
  } else {
    lines.push("");
    for (const entry of bounded) {
      const tags: string[] = [];
      if (entry.code) tags.push(entry.code);
      if (entry.status !== undefined) tags.push(`HTTP ${entry.status}`);
      const tagText = tags.length > 0 ? ` (${tags.join(", ")})` : "";
      lines.push(
        `${entry.timestamp} [${entry.level}] [${entry.source}/${entry.category}] ${entry.action}${tagText}: ${entry.summary}`,
      );
    }
  }
  return `${lines.join("\n")}\n`;
}
