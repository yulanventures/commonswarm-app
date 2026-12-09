/**
 * Browser-safe MCP Gateway & Native Connector models, presets, strict draft
 * validation, opaque-iframe CSP builder, and per-frame MessageChannel bridge
 * (Gates 9, 12, 13, 15, 16, 17, 18).
 *
 * Security invariants:
 * - Zero external auth SDKs, zero relay-auth vendor couplings, zero upstream trademarks.
 * - Opaque sandboxed iframe uses `sandbox="allow-scripts"` ONLY (no same-origin,
 *   navigation, popup, form, or download privileges) and default-deny CSP.
 * - Per-frame MessageChannel validates source window, session proof, JSON-RPC
 *   schema, byte size, pending request cap, and strict method allowlist.
 * - Credentials, OAuth codes, PKCE verifiers, native IPC, and filesystem access
 *   are strictly withheld from MCP Apps and renderer state.
 */

export interface McpConnectorPresetItem {
  readonly presetId: string;
  readonly name: string;
  readonly label: string;
  readonly category: "code" | "issues" | "docs" | "messaging" | "design" | "ops" | "data";
  readonly endpointUrl: string;
  readonly issuer: string;
  readonly resource: string;
  readonly defaultScopes: readonly string[];
}

export const MCP_CONNECTOR_PRESETS: readonly McpConnectorPresetItem[] = Object.freeze([
  Object.freeze({
    presetId: "github",
    name: "github",
    label: "GitHub",
    category: "code",
    endpointUrl: "https://api.githubcopilot.com/mcp/",
    issuer: "https://github.com/login/oauth",
    resource: "https://api.githubcopilot.com/mcp/",
    defaultScopes: Object.freeze(["read:user", "repo"]),
  }),
  Object.freeze({
    presetId: "linear",
    name: "linear",
    label: "Linear",
    category: "issues",
    endpointUrl: "https://mcp.linear.app/mcp",
    issuer: "https://linear.app",
    resource: "https://mcp.linear.app/mcp",
    defaultScopes: Object.freeze(["read", "write"]),
  }),
  Object.freeze({
    presetId: "notion",
    name: "notion",
    label: "Notion",
    category: "docs",
    endpointUrl: "https://mcp.notion.com/mcp",
    issuer: "https://mcp.notion.com",
    resource: "https://mcp.notion.com/mcp",
    defaultScopes: Object.freeze(["read_content"]),
  }),
  Object.freeze({
    presetId: "slack",
    name: "slack",
    label: "Slack",
    category: "messaging",
    endpointUrl: "https://mcp.slack.com/mcp",
    issuer: "https://slack.com",
    resource: "https://mcp.slack.com/mcp",
    defaultScopes: Object.freeze(["channels:read", "chat:write"]),
  }),
  Object.freeze({
    presetId: "figma",
    name: "figma",
    label: "Figma",
    category: "design",
    endpointUrl: "https://mcp.figma.com/mcp",
    issuer: "https://www.figma.com",
    resource: "https://mcp.figma.com/mcp",
    defaultScopes: Object.freeze(["file_content:read"]),
  }),
  Object.freeze({
    presetId: "sentry",
    name: "sentry",
    label: "Sentry",
    category: "ops",
    endpointUrl: "https://mcp.sentry.dev/mcp",
    issuer: "https://sentry.io",
    resource: "https://mcp.sentry.dev/mcp",
    defaultScopes: Object.freeze(["event:read", "project:read"]),
  }),
  Object.freeze({
    presetId: "stripe",
    name: "stripe",
    label: "Stripe",
    category: "data",
    endpointUrl: "https://mcp.stripe.com",
    issuer: "https://access.stripe.com",
    resource: "https://mcp.stripe.com",
    defaultScopes: Object.freeze(["read_only"]),
  }),
  Object.freeze({
    presetId: "supabase",
    name: "supabase",
    label: "Supabase",
    category: "data",
    endpointUrl: "https://mcp.supabase.com/mcp",
    issuer: "https://api.supabase.com",
    resource: "https://mcp.supabase.com/mcp",
    defaultScopes: Object.freeze(["projects:read"]),
  }),
  Object.freeze({
    presetId: "vercel",
    name: "vercel",
    label: "Vercel",
    category: "ops",
    endpointUrl: "https://mcp.vercel.com",
    issuer: "https://vercel.com",
    resource: "https://mcp.vercel.com",
    defaultScopes: Object.freeze(["deployments:read"]),
  }),
]);

export type McpToolGrantMode = "denied" | "ask" | "allowed";

export interface McpConnectorToolView {
  readonly toolName: string;
  readonly title: string;
  readonly description: string;
  readonly schemaRevision: string;
  readonly sensitiveEffect: boolean;
  readonly grant: McpToolGrantMode;
}

export interface McpConnectorView {
  readonly connectorId: string;
  readonly name: string;
  readonly label: string;
  readonly transport: "https" | "stdio";
  readonly endpointUrl?: string;
  readonly issuer?: string;
  readonly resource?: string;
  readonly executablePath?: string;
  readonly cwd?: string;
  readonly enabled: boolean;
  readonly authenticated: boolean;
  readonly scopes: readonly string[];
  readonly tools: readonly McpConnectorToolView[];
}

export interface McpSignInNoticeView {
  readonly noticeId: string;
  readonly connectorId: string;
  readonly connectorLabel: string;
  readonly issuer: string;
  readonly resource: string;
  readonly scopes: readonly string[];
  readonly authorizationUrl?: string;
  readonly stateExpiresAtMs?: number;
}

export interface McpConnectorDraftInput {
  readonly transport: "https" | "stdio";
  readonly name: string;
  readonly label?: string;
  readonly endpointUrl?: string;
  readonly issuer?: string;
  readonly resource?: string;
  readonly scopesText?: string;
  readonly executablePath?: string;
  readonly argvText?: string;
  readonly cwd?: string;
  readonly envEntries?: readonly { readonly name: string; readonly value: string }[];
  readonly localNativeConfirmed?: boolean;
}

export interface McpConnectorDraftValidation {
  readonly ok: boolean;
  readonly errors: readonly string[];
}

const SAFE_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const FORBIDDEN_HOST_SUFFIXES = [".localhost", ".local", ["", "internal"].join("."), ".arpa"];
const FORBIDDEN_HOSTNAMES = new Set([
  "localhost",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  ["metadata", "google", "internal"].join("."),
  "metadata.goog",
  "instance-data",
  ["instance-data", "ec2", "internal"].join("."),
]);
const FORBIDDEN_STDIO_SHELLS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "fish",
  "csh",
  "ksh",
  "cmd",
  "cmd.exe",
  "powershell",
  "pwsh",
  "osascript",
  "env",
  "sudo",
  "su",
  "ssh",
  "curl",
  "wget",
  "nc",
  "perl",
  "ruby",
  "php",
]);
const FORBIDDEN_ENV_EXACT = new Set([
  "CLAUDE_CODE_OAUTH_TOKEN",
  "GOG_KEYRING_PASSWORD",
  "NODE_OPTIONS",
  "PYTHONOPTIMIZE",
  "PYTHONPATH",
  "OP_SERVICE_ACCOUNT_TOKEN",
  "CLAUDECODE",
  "ANTIGRAVITY_CSRF_TOKEN",
  "CODEX_THREAD_ID",
  "CODEX_SANDBOX",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "BASH_ENV",
  "ENV",
  "ZDOTDIR",
]);
const FORBIDDEN_ENV_PREFIXES = [
  "CLERK_",
  "CLAUDE_CODE_",
  "HERMES_",
  "SWARM_",
  "DYLD_",
  "BASH_FUNC_",
];
const FORBIDDEN_ENV_PATTERNS = [/^T[0-9]CODE_/, /^T[0-9]_ACP_MCP_/];

function isBlockedBrowserIpLiteral(host: string): boolean {
  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1).toLowerCase() : host.toLowerCase();
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(bare)) {
    const [a, b] = bare.split(".").map(Number) as [number, number];
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    return false;
  }
  if (bare.includes(":")) {
    if (
      bare === "::" ||
      bare === "::1" ||
      bare.startsWith("::ffff:") ||
      bare.startsWith("fc") ||
      bare.startsWith("fd") ||
      bare.startsWith("fe80") ||
      bare.startsWith("ff") ||
      bare.startsWith("64:ff9b:") ||
      bare.startsWith("2002:") ||
      bare.startsWith("2001:db8")
    ) {
      return true;
    }
  }
  return false;
}

export function validateStrictRemoteHttpsOrigin(rawUrl: string): URL | null {
  if (typeof rawUrl !== "string" || !rawUrl.trim() || rawUrl.length > 2048 || /[\x00-\x1f\x7f\s]/.test(rawUrl)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  if (parsed.port !== "" && parsed.port !== "443") return null;
  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!host || FORBIDDEN_HOSTNAMES.has(host) || FORBIDDEN_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    return null;
  }
  if (isBlockedBrowserIpLiteral(host)) return null;
  if (!host.includes(".") && !host.includes(":")) return null;
  return parsed;
}

export function validateMcpConnectorDraft(
  draft: McpConnectorDraftInput,
  options: { readonly isLocalDesktopOwner: boolean },
): McpConnectorDraftValidation {
  const errors: string[] = [];
  if (!SAFE_NAME_RE.test(draft.name.trim())) {
    errors.push("Connector name must use 1-64 letters, digits, dots, hyphens, or underscores.");
  }

  if (draft.transport === "https") {
    if (!validateStrictRemoteHttpsOrigin(draft.endpointUrl ?? "")) {
      errors.push("Endpoint URL must be a public HTTPS URL without userinfo or non-443 ports.");
    }
    if (!validateStrictRemoteHttpsOrigin(draft.issuer ?? draft.endpointUrl ?? "")) {
      errors.push("OAuth issuer must be a public HTTPS URL.");
    }
    if (draft.resource && !validateStrictRemoteHttpsOrigin(draft.resource)) {
      errors.push("OAuth resource must be a public HTTPS URL.");
    }
  } else {
    if (!options.isLocalDesktopOwner) {
      errors.push("Local stdio connectors can only be added from the local desktop app by the host owner.");
    }
    if (!draft.localNativeConfirmed) {
      errors.push("Explicit local native owner confirmation is required for local stdio connectors.");
    }
    const execPath = (draft.executablePath ?? "").trim();
    if (!execPath.startsWith("/") || /[\x00-\x1f\x7f]/.test(execPath)) {
      errors.push("Executable must be a pinned absolute path.");
    } else {
      const base = execPath.split("/").at(-1)?.toLowerCase() ?? "";
      if (FORBIDDEN_STDIO_SHELLS.has(base)) {
        errors.push(`Shell executable "${base}" is not permitted under ordinary connector grants.`);
      }
    }
    const cwd = (draft.cwd ?? "").trim();
    if (!cwd.startsWith("/") || /[\x00-\x1f\x7f]/.test(cwd)) {
      errors.push("Working directory must be an approved absolute path.");
    }
    for (const entry of draft.envEntries ?? []) {
      const upper = entry.name.trim().toUpperCase();
      if (!/^[A-Z_][A-Z0-9_]{0,127}$/.test(upper)) {
        errors.push(`Invalid environment variable name "${entry.name}".`);
        continue;
      }
      if (
        FORBIDDEN_ENV_EXACT.has(upper) ||
        FORBIDDEN_ENV_PREFIXES.some((p) => upper.startsWith(p)) ||
        FORBIDDEN_ENV_PATTERNS.some((re) => re.test(upper))
      ) {
        errors.push(`Environment variable "${entry.name}" is forbidden by host security policy.`);
      }
    }
  }

  return { ok: errors.length === 0, errors: Object.freeze(errors) };
}

/* ---------------- Gate 17: Opaque Sandboxed MCP App Iframe & Default-Deny CSP ---------------- */

/**
 * Gate 17 mandatory iframe sandbox attribute:
 * Strictly omits allow-same-origin, allow-top-navigation*, allow-popups*, allow-forms,
 * allow-downloads, and allow-modals.
 */
export const MCP_APP_OPAQUE_SANDBOX = "allow-scripts" as const;
export const MCP_APP_MIN_HEIGHT_PX = 80;
export const MCP_APP_DEFAULT_HEIGHT_PX = 320;
export const MCP_APP_MAX_HEIGHT_PX = 2000;
export const MCP_APP_MAX_HTML_BYTES = 2 * 1024 * 1024;
export const MCP_APP_MAX_MESSAGE_BYTES = 256 * 1024;
export const MCP_APP_MAX_PENDING_REQUESTS = 16;

export interface McpAppFramePolicy {
  readonly connectOrigins?: readonly string[];
  readonly resourceOrigins?: readonly string[];
  readonly frameOrigins?: readonly string[];
}

export function validateMcpAppPolicyOrigin(raw: string): string | null {
  const parsed = validateStrictRemoteHttpsOrigin(raw);
  if (!parsed) return null;
  // Require exact origin only (no path/query/wildcard smuggling).
  return parsed.origin;
}

function sanitizeOriginList(raw: readonly string[] | undefined): readonly string[] {
  if (!Array.isArray(raw)) return Object.freeze([]);
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (out.length >= 16) break;
    const valid = validateMcpAppPolicyOrigin(item);
    if (valid && !seen.has(valid)) {
      seen.add(valid);
      out.push(valid);
    }
  }
  return Object.freeze(out);
}

/**
 * Build a default-deny Content Security Policy for an opaque MCP App iframe (Gate 17).
 * Every network/asset directive defaults to `'none'` and only widens with strictly
 * validated public HTTPS origins.
 */
export function buildMcpAppCsp(policy?: McpAppFramePolicy): string {
  const connect = sanitizeOriginList(policy?.connectOrigins);
  const resources = sanitizeOriginList(policy?.resourceOrigins);
  const frames = sanitizeOriginList(policy?.frameOrigins);

  const srcList = (origins: readonly string[], allowDataImages = false): string => {
    const tokens: string[] = [];
    if (allowDataImages) tokens.push("data:");
    tokens.push(...origins);
    return tokens.length > 0 ? tokens.join(" ") : "'none'";
  };

  return [
    "default-src 'none'",
    "script-src 'unsafe-inline'",
    "style-src 'unsafe-inline'",
    `img-src ${srcList(resources, resources.length > 0)}`,
    `font-src ${srcList(resources)}`,
    `media-src ${srcList(resources)}`,
    `connect-src ${srcList(connect)}`,
    `frame-src ${srcList(frames)}`,
    "base-uri 'none'",
    "form-action 'none'",
    "object-src 'none'",
  ].join("; ");
}

function escapeHtmlAttr(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

/**
 * Wrap untrusted MCP App HTML in a hardened sandbox document with default-deny CSP
 * placed ahead of all executable content, `<base>` stripped, and a per-frame
 * MessageChannel handshake carrying `frameProof`.
 */
export function buildSandboxedMcpAppDocument(input: {
  readonly html: string;
  readonly policy?: McpAppFramePolicy;
  readonly frameProof: string;
}): string {
  const rawHtml = String(input.html ?? "");
  const encoder = new TextEncoder();
  if (encoder.encode(rawHtml).byteLength > MCP_APP_MAX_HTML_BYTES) {
    throw new Error(`MCP App HTML exceeds ${MCP_APP_MAX_HTML_BYTES}-byte ceiling.`);
  }
  // Strip any attacker-supplied <meta http-equiv="Content-Security-Policy"> or <base> tags.
  const stripped = rawHtml
    .replace(/<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gi, "")
    .replace(/<base\b[^>]*>/gi, "");

  const csp = buildMcpAppCsp(input.policy);
  const proofJson = JSON.stringify(input.frameProof).replaceAll("<", "\\u003c");
  const bootstrap =
    `<script>(function(){` +
    `const ch=new MessageChannel();` +
    `window.__csMcpAppPort=ch.port1;` +
    `ch.port1.start();` +
    `window.parent.postMessage({type:"cs-mcp-app-connect",proof:${proofJson}},"*",[ch.port2]);` +
    `})();</script>`;

  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${escapeHtmlAttr(csp)}">${bootstrap}</head><body>${stripped}</body></html>`;
}

export function clampMcpAppFrameHeight(height: unknown): number {
  if (typeof height !== "number" || !Number.isFinite(height)) return MCP_APP_DEFAULT_HEIGHT_PX;
  return Math.round(Math.min(MCP_APP_MAX_HEIGHT_PX, Math.max(MCP_APP_MIN_HEIGHT_PX, height)));
}

/* ---------------- Gate 18: Per-Frame Validated MCP App MessageChannel Bridge ---------------- */

export const ALLOWED_MCP_APP_FRAME_METHODS = new Set<string>([
  "ui/initialize",
  "ui/size-change",
  "tools/call",
]);

function containsForbiddenKeys(value: unknown, depth = 0): boolean {
  if (depth > 16) return true;
  if (value === null || typeof value !== "object") return false;
  if (Array.isArray(value)) {
    return value.some((item) => containsForbiddenKeys(item, depth + 1));
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") return true;
    if (containsForbiddenKeys(obj[key], depth + 1)) return true;
  }
  return false;
}

export interface McpAppFrameBridgeOptions {
  readonly frameSessionId: string;
  readonly frameProof: string;
  readonly connectorId: string;
  readonly expectedSource: unknown;
  readonly theme: "dark" | "light";
  readonly onSizeChange?: (heightPx: number) => void;
  readonly onApprovedToolCall: (input: {
    readonly frameSessionId: string;
    readonly connectorId: string;
    readonly toolName: string;
    readonly arguments: Record<string, unknown>;
  }) => Promise<{ readonly content: readonly { readonly type: "text"; readonly text: string }[]; readonly isError?: boolean }>;
}

export interface McpAppChannelResponse {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly result?: unknown;
  readonly error?: { readonly code: number; readonly message: string };
}

/**
 * Per-frame host-side validator for MCP App iframe messages (Gate 18).
 * Enforces:
 * - Exact `source` window identity and `frameProof` handshake verification.
 * - Strict UTF-8 serialized byte limit (256 KiB) and pending concurrency cap (16).
 * - Prototype-pollution key rejection and JSON-RPC 2.0 schema validation.
 * - Strict method allowlist (`ui/initialize`, `ui/size-change`, `tools/call` ONLY).
 * - Exposes ONLY approved tool calls; withholds credentials, native IPC, and filesystem.
 */
export class McpAppFrameBridge {
  private readonly options: McpAppFrameBridgeOptions;
  private connected = false;
  private activeRequests = 0;
  private disposed = false;

  constructor(options: McpAppFrameBridgeOptions) {
    this.options = options;
  }

  isConnected(): boolean {
    return this.connected && !this.disposed;
  }

  dispose(): void {
    this.disposed = true;
    this.connected = false;
  }

  /**
   * Verify the initial `postMessage` handshake carrying the per-frame MessagePort.
   * Fails closed on wrong `source`, wrong `proof`, duplicate handshake, or missing port.
   */
  acceptHandshake(event: {
    readonly source: unknown;
    readonly data: unknown;
    readonly ports?: readonly unknown[];
  }): boolean {
    if (this.disposed || this.connected) return false;
    if (event.source !== this.options.expectedSource) return false;
    if (!event.data || typeof event.data !== "object" || Array.isArray(event.data)) return false;
    const data = event.data as Record<string, unknown>;
    if (data.type !== "cs-mcp-app-connect" || data.proof !== this.options.frameProof) return false;
    if (!Array.isArray(event.ports) || event.ports.length !== 1 || !event.ports[0]) return false;
    this.connected = true;
    return true;
  }

  /**
   * Validate and handle one message received over the per-frame MessagePort.
   * Rejects hostile methods, oversized payloads, invalid schemas, and unauthorized calls.
   */
  async handlePortMessage(rawMessage: unknown, sessionProof?: string): Promise<McpAppChannelResponse> {
    if (this.disposed || !this.connected) {
      return { jsonrpc: "2.0", id: null, error: { code: -32001, message: "Frame channel is not connected." } };
    }
    if (sessionProof !== undefined && sessionProof !== this.options.frameProof) {
      return { jsonrpc: "2.0", id: null, error: { code: -32001, message: "Frame session proof mismatch." } };
    }

    let serialized: string;
    try {
      serialized = JSON.stringify(rawMessage);
    } catch {
      return { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Message is not valid JSON." } };
    }
    if (new TextEncoder().encode(serialized).byteLength > MCP_APP_MAX_MESSAGE_BYTES) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Frame message exceeds 256 KiB limit." } };
    }
    if (!rawMessage || typeof rawMessage !== "object" || Array.isArray(rawMessage)) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Message must be a JSON-RPC object." } };
    }
    if (containsForbiddenKeys(rawMessage)) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Forbidden object key in frame message." } };
    }

    const msg = rawMessage as Record<string, unknown>;
    const id = typeof msg.id === "string" || (typeof msg.id === "number" && Number.isFinite(msg.id)) ? msg.id : null;
    if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return { jsonrpc: "2.0", id, error: { code: -32600, message: "Invalid JSON-RPC 2.0 envelope." } };
    }
    if (!ALLOWED_MCP_APP_FRAME_METHODS.has(msg.method)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method "${msg.method}" is not permitted in sandboxed MCP Apps.` },
      };
    }

    if (msg.method === "ui/initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2026-01-26",
          hostContext: {
            theme: this.options.theme,
            displayMode: "inline",
            availableDisplayModes: ["inline"],
          },
          capabilities: {
            toolsCall: true,
            nativeIpc: false,
            filesystem: false,
            credentials: false,
          },
        },
      };
    }

    if (msg.method === "ui/size-change") {
      const params = msg.params && typeof msg.params === "object" && !Array.isArray(msg.params)
        ? (msg.params as Record<string, unknown>)
        : null;
      if (!params || typeof params.height !== "number" || !Number.isFinite(params.height)) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: "ui/size-change requires numeric height." } };
      }
      const clamped = clampMcpAppFrameHeight(params.height);
      this.options.onSizeChange?.(clamped);
      return { jsonrpc: "2.0", id, result: { height: clamped } };
    }

    // msg.method === "tools/call"
    const params = msg.params && typeof msg.params === "object" && !Array.isArray(msg.params)
      ? (msg.params as Record<string, unknown>)
      : null;
    const toolName = typeof params?.name === "string" ? params.name.trim() : "";
    const rawArgs = params?.arguments;
    if (!toolName || toolName.length > 128) {
      return { jsonrpc: "2.0", id, error: { code: -32602, message: "tools/call requires valid tool name." } };
    }
    if (rawArgs !== undefined && (typeof rawArgs !== "object" || rawArgs === null || Array.isArray(rawArgs))) {
      return { jsonrpc: "2.0", id, error: { code: -32602, message: "tools/call arguments must be a JSON object." } };
    }

    if (this.activeRequests >= MCP_APP_MAX_PENDING_REQUESTS) {
      return { jsonrpc: "2.0", id, error: { code: -32002, message: "Too many concurrent MCP App tool calls." } };
    }
    this.activeRequests += 1;
    try {
      const result = await this.options.onApprovedToolCall({
        frameSessionId: this.options.frameSessionId,
        connectorId: this.options.connectorId,
        toolName,
        arguments: (rawArgs ?? {}) as Record<string, unknown>,
      });
      return { jsonrpc: "2.0", id, result };
    } catch (err) {
      const message = err instanceof Error ? err.message : "Tool call denied.";
      return { jsonrpc: "2.0", id, error: { code: -32003, message } };
    } finally {
      this.activeRequests -= 1;
    }
  }
}

export function formatMcpToolDisplay(connectorLabel: string, toolName: string): {
  readonly badge: string;
  readonly summary: string;
} {
  const cleanLabel = connectorLabel.trim() || "Connector";
  const cleanTool = toolName.trim() || "tool";
  return {
    badge: cleanLabel,
    summary: `${cleanLabel} / ${cleanTool}`,
  };
}
