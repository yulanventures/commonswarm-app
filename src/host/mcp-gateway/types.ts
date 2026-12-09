/**
 * CommonSwarm Host-Side MCP Gateway & Native Connector types and presets.
 *
 * Security invariants (Slice 4c Gates 1-19):
 * - Connectors and newly discovered tools default to denied.
 * - Grants bind to exact (ownerUserId, deviceId, deviceGeneration, workspaceId, connectorId, toolName).
 * - Approvals bind to exact (connectorId, toolName, toolSchemaRevision, canonicalArgumentsSha256, scope).
 * - Credentials, authorization codes, and PKCE verifiers never leave the host vault.
 */

export type McpGatewayErrorCode =
  | "invalid_input"
  | "unauthorized_management"
  | "forbidden_ingress"
  | "provider_management_denied"
  | "invalid_provider_token"
  | "blocked_destination"
  | "redirect_rejected"
  | "redirect_limit_exceeded"
  | "response_too_large"
  | "sse_queue_exceeded"
  | "concurrency_limit_exceeded"
  | "request_timeout"
  | "request_aborted"
  | "oauth_untrusted_trigger"
  | "oauth_state_invalid"
  | "oauth_state_expired"
  | "oauth_state_replayed"
  | "oauth_session_mismatch"
  | "oauth_account_switched"
  | "oauth_issuer_mismatch"
  | "oauth_redirect_mismatch"
  | "oauth_exchange_failed"
  | "oauth_refresh_failed"
  | "vault_auth_failed"
  | "stdio_confirmation_required"
  | "stdio_remote_denied"
  | "stdio_delegated_denied"
  | "stdio_model_denied"
  | "stdio_executable_invalid"
  | "stdio_shell_escape_denied"
  | "stdio_cwd_denied"
  | "stdio_env_forbidden"
  | "sandbox_unavailable"
  | "connector_not_found"
  | "connector_denied"
  | "tool_denied"
  | "approval_required"
  | "approval_invalid"
  | "approval_drifted"
  | "grant_stale"
  | "stream_fenced";

export class McpGatewayError extends Error {
  readonly code: McpGatewayErrorCode;
  readonly httpStatus: number;

  constructor(code: McpGatewayErrorCode, message: string, httpStatus = 403) {
    super(message);
    this.name = "McpGatewayError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export interface McpScopeBinding {
  readonly ownerUserId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly workspaceId: string;
}

export type McpManagementActor =
  | {
      readonly kind: "local_owner";
      readonly trustSource: "local_owner_ipc";
      readonly ownerUserId: string;
      readonly deviceId: string;
      readonly deviceGeneration: number;
      readonly workspaceId: string;
      readonly sessionId: string;
      readonly localNativeOwnerConfirmed: boolean;
      readonly trustedOwnerInteraction: boolean;
    }
  | {
      readonly kind: "remote_owner" | "delegated_peer" | "model_tool" | "lan_client" | "relay_client";
      readonly trustSource: string;
      readonly ownerUserId?: string;
      readonly sessionId?: string;
    };

export interface McpConnectorPreset {
  readonly presetId: string;
  readonly name: string;
  readonly label: string;
  readonly category: "code" | "issues" | "docs" | "messaging" | "design" | "ops" | "data";
  readonly transport: "https";
  readonly endpointUrl: string;
  readonly issuer: string;
  readonly resource: string;
  readonly defaultScopes: readonly string[];
  readonly iconUrl?: string;
}

/**
 * Curated one-click remote OAuth 2.1 HTTPS MCP connector presets.
 * Every preset is HTTPS-only and starts disabled/denied until explicitly added,
 * authenticated by the owner in the system browser, and granted per-tool access.
 */
export const CURATED_MCP_CONNECTOR_PRESETS: readonly McpConnectorPreset[] = Object.freeze([
  Object.freeze({
    presetId: "github",
    name: "github",
    label: "GitHub",
    category: "code",
    transport: "https",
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
    transport: "https",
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
    transport: "https",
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
    transport: "https",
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
    transport: "https",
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
    transport: "https",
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
    transport: "https",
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
    transport: "https",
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
    transport: "https",
    endpointUrl: "https://mcp.vercel.com",
    issuer: "https://vercel.com",
    resource: "https://mcp.vercel.com",
    defaultScopes: Object.freeze(["deployments:read"]),
  }),
]);

export interface RemoteHttpMcpConnectorConfig {
  readonly connectorId: string;
  readonly name: string;
  readonly label: string;
  readonly transport: "https";
  readonly endpointUrl: string;
  readonly issuer: string;
  readonly resource: string;
  readonly scopes: readonly string[];
  readonly clientId?: string;
  readonly redirectUri?: string;
  readonly iconUrl?: string;
  readonly presetId?: string;
  readonly enabled: boolean;
  readonly scope: McpScopeBinding;
  readonly revision: number;
  readonly createdAtMs: number;
  readonly updatedAtMs: number;
}

export type StdioSandboxKind = "macos-seatbelt" | "linux-bwrap";

export interface LocalStdioMcpConnectorConfig {
  readonly connectorId: string;
  readonly name: string;
  readonly label: string;
  readonly transport: "stdio";
  readonly executablePath: string;
  readonly executableSha256?: string;
  readonly argv: readonly string[];
  readonly cwd: string;
  readonly env: Readonly<Record<string, string>>;
  readonly sandbox: StdioSandboxKind;
  readonly maxLifetimeMs: number;
  readonly enabled: boolean;
  readonly scope: McpScopeBinding;
  readonly revision: number;
  readonly createdAtMs: number;
  readonly updatedAtMs: number;
}

export type McpConnectorConfig = RemoteHttpMcpConnectorConfig | LocalStdioMcpConnectorConfig;

export interface McpDiscoveredTool {
  readonly connectorId: string;
  readonly toolName: string;
  readonly title: string;
  readonly description: string;
  readonly inputSchemaJson: string;
  readonly schemaRevision: string;
  readonly sensitiveEffect: boolean;
  readonly directOnly?: boolean;
  readonly untrusted: true;
}

export interface McpStandardToolInputSchema {
  readonly type: "object";
  readonly properties?: Readonly<Record<string, Record<string, unknown>>>;
  readonly required?: readonly string[];
  readonly [key: string]: unknown;
}

export interface McpStandardToolDefinition {
  readonly name: string;
  readonly title?: string;
  readonly description?: string;
  readonly inputSchema: McpStandardToolInputSchema;
}

export interface McpAdvertisedProviderTool {
  readonly name: string;
  readonly connectorId: string;
  readonly connectorName: string;
  readonly toolName: string;
  readonly schemaRevision: string;
  readonly sensitiveEffect: boolean;
  readonly directOnly: boolean;
  readonly tool: McpStandardToolDefinition;
}

export interface ProviderMcpServerRegistration {
  readonly serverName: "t3-code" | "t3-code-direct";
  readonly endpoint: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly toolNames: readonly string[];
}

export interface ProviderMcpRegistrationPlan {
  readonly primary: ProviderMcpServerRegistration;
  readonly direct?: ProviderMcpServerRegistration;
}

export type McpToolGrantState = "denied" | "ask" | "allowed";

export interface McpToolGrantRecord {
  readonly ownerUserId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly workspaceId: string;
  readonly connectorId: string;
  readonly toolName: string;
  readonly schemaRevision: string;
  readonly state: McpToolGrantState;
  readonly grantRevision: number;
  readonly grantedAtMs: number;
  readonly revokedAtMs?: number;
}

export interface McpToolApprovalRecord {
  readonly approvalId: string;
  readonly ownerUserId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly workspaceId: string;
  readonly connectorId: string;
  readonly toolName: string;
  readonly schemaRevision: string;
  readonly argumentsSha256: string;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
  readonly consumedAtMs?: number;
}

export interface McpOAuthSignInCard {
  readonly connectorId: string;
  readonly connectorLabel: string;
  readonly issuer: string;
  readonly resource: string;
  readonly scopes: readonly string[];
  readonly authorizationUrl: string;
  readonly redirectUri: string;
  readonly stateExpiresAtMs: number;
  readonly launchTarget: "system_browser";
}

export interface McpRedactedTokenSummary {
  readonly connectorId: string;
  readonly authenticated: boolean;
  readonly issuer: string;
  readonly resource: string;
  readonly scopes: readonly string[];
  readonly expiresAtMs: number | null;
  readonly hasRefreshToken: boolean;
}

export interface McpUntrustedToolResult {
  readonly connectorId: string;
  readonly toolName: string;
  readonly schemaRevision: string;
  readonly untrusted: true;
  readonly isError: boolean;
  readonly content: readonly { readonly type: "text"; readonly text: string }[];
  readonly truncated: boolean;
}

export const SAFE_CONNECTOR_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
export const SAFE_TOOL_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;

export function normalizeId(value: string): string {
  return value.trim().toLowerCase();
}

export function sameScope(a: McpScopeBinding, b: McpScopeBinding): boolean {
  return (
    normalizeId(a.ownerUserId) === normalizeId(b.ownerUserId) &&
    normalizeId(a.deviceId) === normalizeId(b.deviceId) &&
    a.deviceGeneration === b.deviceGeneration &&
    normalizeId(a.workspaceId) === normalizeId(b.workspaceId)
  );
}
