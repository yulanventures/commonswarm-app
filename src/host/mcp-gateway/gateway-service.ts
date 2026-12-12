/**
 * Cohesive Host-Side MCP Gateway Service combining:
 * - Gate 2: Local owner management authority (rejecting LAN, relay, remote, delegated, model).
 * - Gate 3: Scoped provider token invocation isolation (denying management methods).
 * - Gate 4 & 8: Live grant recheck + active stream & stdio child fencing on revocation/context switch.
 * - Gate 5-7: Strict HTTPS-only DNS-pinned outbound transport & redirect hardening.
 * - Gate 9-11: Host-only OAuth 2.1 + PKCE S256 & Slice D-compatible authenticated vault.
 * - Gate 12-14: Local native owner confirmation + pinned/sandboxed stdio execution.
 * - Gate 15-16: Default-deny connectors/tools, separated discovery, drift-invalidated approvals.
 */
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { rmSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  CallToolRequestSchema,
  type CallToolResult,
  type Tool,
  ErrorCode,
  ListToolsRequestSchema,
  McpError,
} from "@modelcontextprotocol/sdk/types.js";
import {
  PROVIDER_MCP_DIRECT_TOOLS_HEADER,
  isDeniedProviderMcpManagementMethod,
  parseValidatedDirectToolsHeader,
  startProviderMcpTransport,
} from "../provider-mcp/transport.js";
import {
  BoundedConnectorLimiter,
  parseStrictMcpHttpsUrl,
  pinnedHttpsRequest,
  type DestinationPolicy,
  type PinnedHttpsTransportFn,
} from "./destination.js";
import { McpOAuthManager } from "./oauth.js";
import {
  MAX_TOOL_RESULT_CHARS,
  McpGatewayPolicyEngine,
  sanitizeUntrustedToolResult,
} from "./policy-engine.js";
import {
  DEFAULT_STDIO_MAX_LIFETIME_MS,
  assertLocalNativeStdioAuthority,
  buildSandboxedStdioPlan,
  spawnSandboxedStdioConnector,
  type ManagedStdioChild,
  type SandboxCommandPlan,
} from "./stdio-launcher.js";
import {
  CURATED_MCP_CONNECTOR_PRESETS,
  McpGatewayError,
  SAFE_CONNECTOR_NAME_RE,
  normalizeId,
  sameScope,
  type LocalStdioMcpConnectorConfig,
  type McpAdvertisedProviderTool,
  type McpConnectorConfig,
  type McpConnectorPreset,
  type McpDiscoveredTool,
  type McpManagementActor,
  type McpOAuthSignInCard,
  type McpRedactedTokenSummary,
  type McpScopeBinding,
  type McpStandardToolInputSchema,
  type McpToolApprovalRecord,
  type McpToolGrantRecord,
  type McpToolGrantState,
  type McpUntrustedToolResult,
  type ProviderMcpRegistrationPlan,
  type RemoteHttpMcpConnectorConfig,
  type StdioSandboxKind,
} from "./types.js";
import { McpCredentialVault } from "./vault.js";

export interface ScopedProviderSession {
  readonly token: string;
  readonly scope: McpScopeBinding;
  readonly threadId: string;
  readonly providerSessionId?: string;
  readonly bindingId?: string;
  readonly bindingEpoch?: number;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
  revoked: boolean;
}

export type LiveProviderSessionAuthorityVerifier = (
  session: ScopedProviderSession,
) => Promise<boolean> | boolean;

export const SEAT_TOOL_PREFIX = "cswarm_";

export interface SeatToolsProvider {
  list(session: ScopedProviderSession): Promise<readonly Tool[]>;
  call(session: ScopedProviderSession, name: string, args: Record<string, unknown>, signal: AbortSignal): Promise<CallToolResult>;
  release(session: ScopedProviderSession): void;
}

export interface HostMcpGatewayServiceOptions {
  readonly seatTools?: SeatToolsProvider;
  readonly stateDir: string;
  readonly vaultMasterKey: Uint8Array;
  readonly allowedWorkspaceRoots: readonly string[];
  readonly allowedWorkspaceRootsResolver?: () => readonly string[];
  readonly excludedPrivateRoots?: readonly string[];
  readonly verifyLiveProviderSessionAuthority?: LiveProviderSessionAuthorityVerifier;
  readonly destinationPolicy?: DestinationPolicy;
  readonly transport?: PinnedHttpsTransportFn;
  readonly nowMs?: () => number;
  readonly platform?: NodeJS.Platform;
  readonly sandboxBinaryOverride?: string;
}

function assertLocalOwnerManagementActor(actor: McpManagementActor): Extract<McpManagementActor, { kind: "local_owner" }> {
  if (actor.kind !== "local_owner" || actor.trustSource !== "local_owner_ipc") {
    throw new McpGatewayError(
      "unauthorized_management",
      `MCP connector management requires authenticated local owner authority (rejected "${actor.kind}" via "${actor.trustSource}").`,
      403,
    );
  }
  if (!actor.ownerUserId?.trim() || !actor.deviceId?.trim() || !actor.workspaceId?.trim() || actor.deviceGeneration < 1) {
    throw new McpGatewayError("unauthorized_management", "Local owner management actor is missing scope fields.", 403);
  }
  return actor;
}

function actorScopeOf(actor: Extract<McpManagementActor, { kind: "local_owner" }>): McpScopeBinding {
  return {
    ownerUserId: normalizeId(actor.ownerUserId),
    deviceId: normalizeId(actor.deviceId),
    deviceGeneration: actor.deviceGeneration,
    workspaceId: normalizeId(actor.workspaceId),
  };
}

function scopeMapKey(scope: McpScopeBinding): string {
  return [
    normalizeId(scope.ownerUserId),
    normalizeId(scope.deviceId),
    String(scope.deviceGeneration),
    normalizeId(scope.workspaceId),
  ].join("|");
}

function strongTargetIdentitySuffix(connectorId: string, toolName: string): string {
  return createHash("sha256")
    .update(`${normalizeId(connectorId)}\0${toolName}`, "utf8")
    .digest("hex")
    .slice(0, 32);
}

function sanitizeConnectorSlug(raw: string): string {
  const cleaned = raw.trim().replace(/[^A-Za-z0-9-]+/g, "-").replace(/^-+|-+$/g, "");
  if (!cleaned) return "connector";
  return /^[A-Za-z0-9]/.test(cleaned) ? cleaned.slice(0, 32) : `c-${cleaned.slice(0, 30)}`;
}

function sanitizeAdvertisedToolName(raw: string): string {
  const cleaned = raw.trim().replace(/[^A-Za-z0-9._:/-]/g, "_");
  if (!cleaned) return "tool";
  return /^[A-Za-z0-9]/.test(cleaned) ? cleaned : `t_${cleaned}`;
}

/**
 * Deterministic, order-independent advertised MCP tool name bound to a fixed 128-bit
 * SHA-256 identity over the full connector ID and raw tool name.
 * Never emits bare tool names and always reserves the 33-char suffix before prefix truncation.
 */
export function buildStableAdvertisedToolName(
  connector: Pick<McpConnectorConfig, "connectorId" | "name">,
  rawToolName: string,
): string {
  const identityHash = strongTargetIdentitySuffix(connector.connectorId, rawToolName);
  const connSlug = sanitizeConnectorSlug(connector.name);
  const toolSlug = sanitizeAdvertisedToolName(rawToolName);
  const maxPrefixLen = 128 - (1 + identityHash.length); // 95 chars
  const prefix = sanitizeAdvertisedToolName(`${connSlug}__${toolSlug}`).slice(0, maxPrefixLen);
  return `${prefix}_${identityHash}`;
}

/**
 * Fail-closed collision filter for generated advertised tool identities.
 * Never resolves collisions by catalog order: if two distinct targets produce the
 * same generated advertised name, every colliding entry is rejected and excluded.
 */
export function rejectDuplicateAdvertisedIdentities<
  T extends { readonly name: string; readonly connectorId: string; readonly toolName: string },
>(candidates: readonly T[]): readonly T[] {
  const counts = new Map<string, number>();
  for (const item of candidates) {
    counts.set(item.name, (counts.get(item.name) ?? 0) + 1);
  }
  return Object.freeze(candidates.filter((item) => counts.get(item.name) === 1));
}

export function parseMcpToolInputSchema(inputSchemaJson: string): McpStandardToolInputSchema {
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(inputSchemaJson);
  } catch {
    parsed = null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { type: "object", properties: {} };
  }
  const raw = parsed as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    if (key === "type") continue;
    if (key === "properties") {
      if (value && typeof value === "object" && !Array.isArray(value)) {
        const sanitizedProps: Record<string, Record<string, unknown>> = {};
        for (const [propName, propSchema] of Object.entries(value as Record<string, unknown>)) {
          if (propName === "__proto__" || propName === "constructor" || propName === "prototype") continue;
          if (propSchema && typeof propSchema === "object" && !Array.isArray(propSchema)) {
            sanitizedProps[propName] = propSchema as Record<string, unknown>;
          }
        }
        out.properties = sanitizedProps;
      }
      continue;
    }
    if (key === "required") {
      if (Array.isArray(value)) {
        out.required = value.filter((item): item is string => typeof item === "string");
      }
      continue;
    }
    out[key] = value;
  }
  out.type = "object";
  if (!("properties" in out)) {
    out.properties = {};
  }
  return out as McpStandardToolInputSchema;
}

function normalizeJsonAcceptHeader(req: IncomingMessage): void {
  const current = typeof req.headers.accept === "string" ? req.headers.accept : "";
  const lower = current.toLowerCase();
  const alreadyBoth = lower.includes("application/json") && lower.includes("text/event-stream");
  if (alreadyBoth) return;
  const acceptsJson = !current.trim() || lower.includes("*/*") || lower.includes("application/json");
  if (!acceptsJson) return;
  const normalizedAccept = "application/json, text/event-stream";
  req.headers.accept = normalizedAccept;
  if (req.headersDistinct) {
    req.headersDistinct.accept = [normalizedAccept];
  }
  if (Array.isArray(req.rawHeaders)) {
    const nextRaw: string[] = [];
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      const key = req.rawHeaders[i] ?? "";
      const val = req.rawHeaders[i + 1] ?? "";
      if (key.toLowerCase() === "accept") continue;
      nextRaw.push(key, val);
    }
    nextRaw.push("accept", normalizedAccept);
    req.rawHeaders = nextRaw;
  }
}

export class HostMcpGatewayService {
  readonly vault: McpCredentialVault;
  readonly oauth: McpOAuthManager;
  readonly policyEngine: McpGatewayPolicyEngine;
  readonly limiter: BoundedConnectorLimiter;

  private readonly allowedWorkspaceRoots: readonly string[];
  private readonly allowedWorkspaceRootsResolver?: () => readonly string[];
  private readonly excludedPrivateRoots: readonly string[];
  private readonly verifyLiveProviderSessionAuthority?: LiveProviderSessionAuthorityVerifier;
  private readonly destinationPolicy?: DestinationPolicy;
  private readonly transport?: PinnedHttpsTransportFn;
  private readonly nowMs: () => number;
  private readonly platform?: NodeJS.Platform;
  private readonly sandboxBinaryOverride?: string;

  private readonly connectors = new Map<string, McpConnectorConfig>();
  private readonly seatTools?: SeatToolsProvider;
  private readonly expiryTimers = new Map<string, NodeJS.Timeout>();
  private readonly providerSessions = new Map<string, ScopedProviderSession>();
  private readonly activeStdioChildren = new Map<string, Set<ManagedStdioChild>>();
  private activeContextScope: McpScopeBinding | null = null;
  private providerBridge: { readonly endpoint: string; readonly close: () => Promise<void> } | null = null;

  constructor(options: HostMcpGatewayServiceOptions) {
    this.seatTools = options.seatTools;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.allowedWorkspaceRoots = [...options.allowedWorkspaceRoots];
    if (options.allowedWorkspaceRootsResolver) {
      this.allowedWorkspaceRootsResolver = options.allowedWorkspaceRootsResolver;
    }
    this.excludedPrivateRoots = Object.freeze([
      options.stateDir,
      ...(options.excludedPrivateRoots ?? []),
    ]);
    if (options.verifyLiveProviderSessionAuthority) {
      this.verifyLiveProviderSessionAuthority = options.verifyLiveProviderSessionAuthority;
    }
    if (options.destinationPolicy) this.destinationPolicy = options.destinationPolicy;
    if (options.transport) this.transport = options.transport;
    if (options.platform) this.platform = options.platform;
    if (options.sandboxBinaryOverride) this.sandboxBinaryOverride = options.sandboxBinaryOverride;

    this.vault = new McpCredentialVault({
      stateDir: options.stateDir,
      masterKey: options.vaultMasterKey,
    });
    this.oauth = new McpOAuthManager({
      vault: this.vault,
      ...(this.destinationPolicy ? { destinationPolicy: this.destinationPolicy } : {}),
      ...(this.transport ? { transport: this.transport } : {}),
      nowMs: this.nowMs,
    });
    this.policyEngine = new McpGatewayPolicyEngine({ nowMs: this.nowMs });
    this.limiter = new BoundedConnectorLimiter();
  }

  getPresets(): readonly McpConnectorPreset[] {
    return CURATED_MCP_CONNECTOR_PRESETS;
  }

  /**
   * Switch active owner/device/workspace context (Gate 4 & 10):
   * immediately fences and aborts all active streams, stdio children, and pending
   * OAuth states that no longer match the new context.
   */
  setActiveContextScope(nextScope: McpScopeBinding): {
    readonly fencedStreams: number;
    readonly invalidatedOAuthStates: number;
  } {
    const normalized: McpScopeBinding = {
      ownerUserId: normalizeId(nextScope.ownerUserId),
      deviceId: normalizeId(nextScope.deviceId),
      deviceGeneration: nextScope.deviceGeneration,
      workspaceId: normalizeId(nextScope.workspaceId),
    };
    const changed = this.activeContextScope !== null && !sameScope(this.activeContextScope, normalized);
    this.activeContextScope = normalized;
    if (!changed) {
      return { fencedStreams: 0, invalidatedOAuthStates: 0 };
    }
    const fencedStreams = this.fenceOutsideScope(normalized, "context_switch");
    const invalidatedOAuthStates = this.oauth.invalidateScope((scope) => !sameScope(scope, normalized));
    return { fencedStreams, invalidatedOAuthStates };
  }

  listConnectors(actor: McpManagementActor): readonly {
    readonly connector: McpConnectorConfig;
    readonly tokenSummary: McpRedactedTokenSummary | null;
    readonly discoveredTools: readonly McpDiscoveredTool[];
  }[] {
    const localOwner = assertLocalOwnerManagementActor(actor);
    const scope = actorScopeOf(localOwner);
    const out: Array<{
      readonly connector: McpConnectorConfig;
      readonly tokenSummary: McpRedactedTokenSummary | null;
      readonly discoveredTools: readonly McpDiscoveredTool[];
    }> = [];
    for (const connector of this.connectors.values()) {
      if (!sameScope(connector.scope, scope)) continue;
      out.push({
        connector,
        tokenSummary:
          connector.transport === "https"
            ? this.vault.getSummary(scope, connector.connectorId)
            : null,
        discoveredTools: this.policyEngine.getDiscoveredTools(connector.connectorId),
      });
    }
    return Object.freeze(out);
  }

  /**
   * Add or update a remote HTTPS MCP connector (Gates 2, 5, 15).
   * Always starts disabled (`enabled: false`) until explicitly enabled by the local owner.
   */
  upsertRemoteConnector(
    actor: McpManagementActor,
    input: {
      readonly connectorId?: string;
      readonly name: string;
      readonly label?: string;
      readonly endpointUrl: string;
      readonly issuer: string;
      readonly resource?: string;
      readonly scopes?: readonly string[];
      readonly clientId?: string;
      readonly redirectUri?: string;
      readonly iconUrl?: string;
      readonly presetId?: string;
    },
  ): RemoteHttpMcpConnectorConfig {
    const localOwner = assertLocalOwnerManagementActor(actor);
    const scope = actorScopeOf(localOwner);
    const name = input.name.trim();
    if (!SAFE_CONNECTOR_NAME_RE.test(name)) {
      throw new McpGatewayError("invalid_input", `Invalid connector name "${name}".`, 400);
    }
    const endpointUrl = parseStrictMcpHttpsUrl(input.endpointUrl, this.destinationPolicy).toString();
    const issuer = parseStrictMcpHttpsUrl(input.issuer, this.destinationPolicy).toString();
    const resource = parseStrictMcpHttpsUrl(input.resource ?? endpointUrl, this.destinationPolicy).toString();
    const iconUrl = input.iconUrl
      ? parseStrictMcpHttpsUrl(input.iconUrl, this.destinationPolicy).toString()
      : undefined;

    const connectorId = input.connectorId?.trim() || `mcp_${randomUUID().replaceAll("-", "").slice(0, 16)}`;
    const existing = this.connectors.get(connectorId);
    if (existing && !sameScope(existing.scope, scope)) {
      throw new McpGatewayError("unauthorized_management", "Connector belongs to a different owner/workspace scope.", 403);
    }

    const now = this.nowMs();
    const config: RemoteHttpMcpConnectorConfig = Object.freeze({
      connectorId,
      name,
      label: (input.label ?? name).trim().slice(0, 80) || name,
      transport: "https",
      endpointUrl,
      issuer,
      resource,
      scopes: Object.freeze([...new Set((input.scopes ?? []).map((s) => s.trim()).filter(Boolean))]),
      ...(input.clientId?.trim() ? { clientId: input.clientId.trim() } : {}),
      ...(input.redirectUri?.trim() ? { redirectUri: input.redirectUri.trim() } : {}),
      ...(iconUrl ? { iconUrl } : {}),
      ...(input.presetId?.trim() ? { presetId: input.presetId.trim() } : {}),
      // Gate 15: new or mutated connectors always default to disabled until explicitly enabled.
      enabled: false,
      scope,
      revision: (existing?.revision ?? 0) + 1,
      createdAtMs: existing?.createdAtMs ?? now,
      updatedAtMs: now,
    });
    this.connectors.set(connectorId, config);
    if (existing) {
      this.policyEngine.revokeConnectorGrants(connectorId);
      this.fenceConnector(connectorId, "connector_updated");
    }
    return config;
  }

  /**
   * Add or update a local stdio MCP connector (Gates 12, 13, 14, 15).
   * Strictly requires local native owner confirmation; rejects remote owners, delegated peers,
   * and model-driven registration; validates pinned executable, literal argv, canonical cwd,
   * post-overlay forbidden env vars, and declared OS sandbox availability before saving.
   */
  upsertStdioConnector(
    actor: McpManagementActor,
    input: {
      readonly connectorId?: string;
      readonly name: string;
      readonly label?: string;
      readonly executablePath: string;
      readonly executableSha256?: string;
      readonly argv: readonly string[];
      readonly cwd: string;
      readonly env?: Readonly<Record<string, string>>;
      readonly sandbox?: StdioSandboxKind;
      readonly maxLifetimeMs?: number;
    },
  ): LocalStdioMcpConnectorConfig {
    assertLocalNativeStdioAuthority(actor);
    const localOwner = assertLocalOwnerManagementActor(actor);
    const scope = actorScopeOf(localOwner);
    const name = input.name.trim();
    if (!SAFE_CONNECTOR_NAME_RE.test(name)) {
      throw new McpGatewayError("invalid_input", `Invalid connector name "${name}".`, 400);
    }

    const platform = this.platform ?? process.platform;
    const sandbox: StdioSandboxKind =
      input.sandbox ?? (platform === "darwin" ? "macos-seatbelt" : "linux-bwrap");
    const maxLifetimeMs = input.maxLifetimeMs ?? DEFAULT_STDIO_MAX_LIFETIME_MS;

    // Validate executable, argv, cwd, forbidden env overlays, and OS sandbox availability upfront.
    const plan = buildSandboxedStdioPlan({
      connector: {
        executablePath: input.executablePath,
        ...(input.executableSha256 !== undefined ? { executableSha256: input.executableSha256 } : {}),
        argv: input.argv,
        cwd: input.cwd,
        env: input.env ?? {},
        sandbox,
        maxLifetimeMs,
      },
      allowedWorkspaceRoots: this.resolveAllowedWorkspaceRoots(),
      excludedPrivateRoots: this.excludedPrivateRoots,
      platform,
      ...(this.sandboxBinaryOverride ? { sandboxBinaryOverride: this.sandboxBinaryOverride } : {}),
    });
    if (plan.ownsScratchDir) {
      try {
        rmSync(plan.scratchDir, { recursive: true, force: true });
      } catch {
        // Ignore cleanup errors.
      }
    }

    const connectorId = input.connectorId?.trim() || `mcp_stdio_${randomUUID().replaceAll("-", "").slice(0, 14)}`;
    const existing = this.connectors.get(connectorId);
    if (existing && !sameScope(existing.scope, scope)) {
      throw new McpGatewayError("unauthorized_management", "Connector belongs to a different owner/workspace scope.", 403);
    }

    const now = this.nowMs();
    const config: LocalStdioMcpConnectorConfig = Object.freeze({
      connectorId,
      name,
      label: (input.label ?? name).trim().slice(0, 80) || name,
      transport: "stdio",
      executablePath: input.executablePath,
      ...(input.executableSha256 !== undefined ? { executableSha256: input.executableSha256 } : {}),
      argv: Object.freeze([...input.argv]),
      cwd: plan.cwd,
      env: Object.freeze({ ...(input.env ?? {}) }),
      sandbox: plan.sandbox,
      maxLifetimeMs: plan.maxLifetimeMs,
      // Gate 15: default denied.
      enabled: false,
      scope,
      revision: (existing?.revision ?? 0) + 1,
      createdAtMs: existing?.createdAtMs ?? now,
      updatedAtMs: now,
    });
    this.connectors.set(connectorId, config);
    if (existing) {
      this.policyEngine.revokeConnectorGrants(connectorId);
      this.fenceConnector(connectorId, "stdio_connector_updated");
    }
    return config;
  }

  setConnectorEnabled(
    actor: McpManagementActor,
    connectorId: string,
    enabled: boolean,
  ): McpConnectorConfig {
    const localOwner = assertLocalOwnerManagementActor(actor);
    const scope = actorScopeOf(localOwner);
    const existing = this.connectors.get(connectorId);
    if (!existing || !sameScope(existing.scope, scope)) {
      throw new McpGatewayError("connector_not_found", `Connector "${connectorId}" not found.`, 404);
    }
    if (existing.transport === "stdio" && enabled) {
      assertLocalNativeStdioAuthority(actor);
    }
    const updated: McpConnectorConfig = Object.freeze({
      ...existing,
      enabled,
      updatedAtMs: this.nowMs(),
    });
    this.connectors.set(connectorId, updated);
    if (!enabled) {
      this.fenceConnector(connectorId, "connector_disabled");
    }
    return updated;
  }

  removeConnector(actor: McpManagementActor, connectorId: string): boolean {
    const localOwner = assertLocalOwnerManagementActor(actor);
    const scope = actorScopeOf(localOwner);
    const existing = this.connectors.get(connectorId);
    if (!existing || !sameScope(existing.scope, scope)) {
      return false;
    }
    if (existing.transport === "stdio") {
      assertLocalNativeStdioAuthority(actor);
    }
    this.connectors.delete(connectorId);
    this.policyEngine.revokeConnectorGrants(connectorId);
    this.vault.deleteCredentials(scope, connectorId);
    this.fenceConnector(connectorId, "connector_removed");
    return true;
  }

  /**
   * Separate tool discovery from invocation (Gate 15).
   * Discovered tools default to denied and are sanitized/tagged as untrusted.
   */
  recordDiscoveredTools(
    actor: McpManagementActor,
    connectorId: string,
    rawTools: Parameters<McpGatewayPolicyEngine["recordDiscoveredTools"]>[1],
  ): readonly McpDiscoveredTool[] {
    const localOwner = assertLocalOwnerManagementActor(actor);
    const scope = actorScopeOf(localOwner);
    const connector = this.connectors.get(connectorId);
    if (!connector || !sameScope(connector.scope, scope)) {
      throw new McpGatewayError("connector_not_found", `Connector "${connectorId}" not found.`, 404);
    }
    return this.policyEngine.recordDiscoveredTools(connectorId, rawTools);
  }

  setToolGrant(
    actor: McpManagementActor,
    connectorId: string,
    toolName: string,
    state: McpToolGrantState,
  ): McpToolGrantRecord {
    const localOwner = assertLocalOwnerManagementActor(actor);
    const scope = actorScopeOf(localOwner);
    const connector = this.connectors.get(connectorId);
    if (!connector || !sameScope(connector.scope, scope)) {
      throw new McpGatewayError("connector_not_found", `Connector "${connectorId}" not found.`, 404);
    }
    if (connector.transport === "stdio" && state !== "denied") {
      assertLocalNativeStdioAuthority(actor);
    }
    const previousGrant = this.policyEngine.getToolGrant(scope, connectorId, toolName);
    const grant = this.policyEngine.setToolGrant({ scope, connector, toolName, state });
    if (state === "denied" || (state === "ask" && previousGrant?.state === "allowed")) {
      this.fenceConnector(
        connectorId,
        state === "denied" ? `tool_grant_revoked:${toolName}` : `tool_grant_tightened:${toolName}`,
      );
    }
    return grant;
  }

  approveToolCall(
    actor: McpManagementActor,
    input: {
      readonly connectorId: string;
      readonly toolName: string;
      readonly arguments: Record<string, unknown>;
      readonly ttlMs?: number;
    },
  ): McpToolApprovalRecord {
    const localOwner = assertLocalOwnerManagementActor(actor);
    const scope = actorScopeOf(localOwner);
    const connector = this.connectors.get(input.connectorId);
    if (!connector || !sameScope(connector.scope, scope)) {
      throw new McpGatewayError("connector_not_found", `Connector "${input.connectorId}" not found.`, 404);
    }
    if (connector.transport === "stdio") {
      assertLocalNativeStdioAuthority(actor);
    }
    return this.policyEngine.issueToolApproval({
      scope,
      connector,
      toolName: input.toolName,
      arguments: input.arguments,
      ...(input.ttlMs !== undefined ? { ttlMs: input.ttlMs } : {}),
    });
  }

  startOAuthSignIn(
    actor: McpManagementActor,
    input: {
      readonly connectorId: string;
      readonly authorizationEndpoint: string;
      readonly tokenEndpoint: string;
      readonly clientId: string;
      readonly clientSecret?: string;
      readonly redirectUri?: string;
      readonly scopes?: readonly string[];
    },
  ): McpOAuthSignInCard {
    const localOwner = assertLocalOwnerManagementActor(actor);
    const scope = actorScopeOf(localOwner);
    const connector = this.connectors.get(input.connectorId);
    if (!connector || connector.transport !== "https" || !sameScope(connector.scope, scope)) {
      throw new McpGatewayError("connector_not_found", `Remote HTTPS connector "${input.connectorId}" not found.`, 404);
    }
    return this.oauth.startAuthorization({
      actor,
      connector,
      authorizationEndpoint: input.authorizationEndpoint,
      tokenEndpoint: input.tokenEndpoint,
      clientId: input.clientId,
      ...(input.clientSecret ? { clientSecret: input.clientSecret } : {}),
      ...(input.redirectUri ? { redirectUri: input.redirectUri } : {}),
      ...(input.scopes ? { scopes: input.scopes } : {}),
    });
  }

  async completeOAuthCallback(input: {
    readonly state: string;
    readonly code: string;
    readonly redirectUri: string;
    readonly iss?: string;
    readonly activeScope: McpScopeBinding;
    readonly activeSessionId: string;
    readonly signal?: AbortSignal;
    readonly beforePersist?: () => Promise<void>;
  }): Promise<McpRedactedTokenSummary> {
    if (this.activeContextScope && !sameScope(this.activeContextScope, input.activeScope)) {
      throw new McpGatewayError("oauth_account_switched", "Active context switched before OAuth callback completed.", 403);
    }
    return this.oauth.completeAuthorizationCallback(input);
  }

  revokeConnectorTokens(actor: McpManagementActor, connectorId: string): boolean {
    const localOwner = assertLocalOwnerManagementActor(actor);
    const scope = actorScopeOf(localOwner);
    const deleted = this.vault.deleteCredentials(scope, connectorId);
    this.fenceConnector(connectorId, "tokens_revoked");
    return deleted;
  }

  /* ---------------- Scoped Provider Session & Tool Invocation (Gates 3, 4, 8, 15, 16) ---------------- */

  issueScopedProviderToken(input: {
    readonly scope: McpScopeBinding;
    readonly threadId: string;
    readonly providerSessionId?: string;
    readonly bindingId?: string;
    readonly bindingEpoch?: number;
    readonly ttlMs?: number;
  }): ScopedProviderSession {
    const token = randomBytes(32).toString("base64url");
    const now = this.nowMs();
    const bindingId = input.bindingId?.trim() ? normalizeId(input.bindingId) : undefined;
    const bindingEpoch =
      typeof input.bindingEpoch === "number" && Number.isSafeInteger(input.bindingEpoch) && input.bindingEpoch >= 1
        ? input.bindingEpoch
        : undefined;
    const session: ScopedProviderSession = {
      token,
      scope: {
        ownerUserId: normalizeId(input.scope.ownerUserId),
        deviceId: normalizeId(input.scope.deviceId),
        deviceGeneration: input.scope.deviceGeneration,
        workspaceId: normalizeId(input.scope.workspaceId),
      },
      threadId: input.threadId,
      ...(input.providerSessionId ? { providerSessionId: input.providerSessionId } : {}),
      ...(bindingId ? { bindingId } : {}),
      ...(bindingEpoch !== undefined ? { bindingEpoch } : {}),
      issuedAtMs: now,
      expiresAtMs: now + Math.min(Math.max(5_000, input.ttlMs ?? 30 * 60_000), 2 * 60 * 60_000),
      revoked: false,
    };
    this.providerSessions.set(token, session);
    if (this.seatTools && bindingId) {
      const timer = setTimeout(() => this.revokeProviderToken(token), session.expiresAtMs - now);
      this.expiryTimers.set(token, timer.unref());
    }
    return session;
  }

  private retireProviderSession(session: ScopedProviderSession, reason: string): number {
    const { token } = session;
    session.revoked = true;
    this.providerSessions.delete(token);
    clearTimeout(this.expiryTimers.get(token));
    this.expiryTimers.delete(token);
    this.seatTools?.release(session);
    return this.limiter.abortMatching((key) => key.startsWith(`${token}|`), reason);
  }

  revokeProviderToken(token: string): void {
    const session = this.providerSessions.get(token);
    if (session) this.retireProviderSession(session, "provider_token_revoked");
  }

  revokeProviderTokensByMatch(filter: {
    readonly threadId?: string;
    readonly providerSessionId?: string;
    readonly bindingId?: string;
    readonly all?: boolean;
  }): number {
    const normalizedBindingId = filter.bindingId?.trim() ? normalizeId(filter.bindingId) : undefined;
    let revoked = 0;
    for (const session of this.providerSessions.values()) {
      const matched =
        filter.all === true ||
        (filter.threadId !== undefined && session.threadId === filter.threadId) ||
        (filter.providerSessionId !== undefined && session.providerSessionId === filter.providerSessionId) ||
        (normalizedBindingId !== undefined && session.bindingId === normalizedBindingId);
      if (!matched) continue;
      this.retireProviderSession(session, "provider_session_revoked");
      revoked += 1;
    }
    return revoked;
  }

  validateProviderToken(token: string): ScopedProviderSession | null {
    const session = this.providerSessions.get(token);
    if (!session) return null;
    if (session.revoked || this.nowMs() >= session.expiresAtMs) {
      this.revokeProviderToken(token);
      return null;
    }
    if (this.activeContextScope && !sameScope(this.activeContextScope, session.scope)) {
      return null;
    }
    return session;
  }

  /**
   * Validate a scoped provider token against BOTH local session/context state AND
   * live broker binding authority (`verifyLiveProviderSessionAuthority`). On any
   * broker-side fence, removal, rebind, or epoch mismatch, immediately revokes the
   * token and aborts all active work bound to that token/binding.
   */
  async validateProviderTokenLive(token: string): Promise<ScopedProviderSession | null> {
    const session = this.validateProviderToken(token);
    if (!session) return null;
    if (!this.verifyLiveProviderSessionAuthority) {
      return session;
    }
    let authorized = false;
    try {
      authorized = Boolean(await this.verifyLiveProviderSessionAuthority(session));
    } catch {
      authorized = false;
    }
    const stillLocal = this.validateProviderToken(token);
    if (!authorized || !stillLocal) {
      this.revokeProviderToken(token);
      if (session.bindingId) {
        this.revokeProviderTokensByMatch({ bindingId: session.bindingId });
      }
      return null;
    }
    return stillLocal;
  }

  /**
   * Provider-plane MCP call handler (Gates 3, 4, 5-8, 15, 16):
   * - Requires a valid scoped provider token and trusted dispatch flag.
   * - Explicitly denies ALL management methods on the provider plane.
   * - Rechecks connector enabled state, scope, grant, schema revision, and exact approval
   *   BEFORE invoking upstream AND again before delivering results.
   */
  async invokeConnectorToolAsProvider(input: {
    readonly providerToken: string;
    readonly trustedProviderDispatch: boolean;
    readonly method: string;
    readonly connectorId: string;
    readonly toolName: string;
    readonly arguments: Record<string, unknown>;
    readonly approvalId?: string;
    readonly signal?: AbortSignal;
  }): Promise<McpUntrustedToolResult> {
    if (!input.trustedProviderDispatch) {
      throw new McpGatewayError(
        "invalid_provider_token",
        "Provider MCP invocation requires trusted provider transport dispatch.",
        403,
      );
    }
    if (isDeniedProviderMcpManagementMethod(input.method) || input.method !== "tools/call") {
      throw new McpGatewayError(
        "provider_management_denied",
        `Method "${input.method}" is not permitted on the scoped provider MCP lane.`,
        403,
      );
    }
    const session = await this.validateProviderTokenLive(input.providerToken);
    if (!session) {
      throw new McpGatewayError("invalid_provider_token", "Scoped provider MCP token is invalid, expired, or revoked.", 401);
    }

    const connector = this.connectors.get(input.connectorId);
    if (!connector) {
      throw new McpGatewayError("connector_not_found", `Connector "${input.connectorId}" not found.`, 404);
    }

    // Recheck live grant + approval BEFORE acquiring concurrency slot or touching network/process.
    const {
      tool,
      grant: admittedGrant,
      approvalVerified,
    } = this.policyEngine.authorizeInvocation({
      scope: session.scope,
      connector,
      toolName: input.toolName,
      arguments: input.arguments,
      ...(input.approvalId ? { approvalId: input.approvalId } : {}),
      consumeApproval: true,
    });

    const limiterKey = `${session.token}|${connector.connectorId}`;
    const slot = this.limiter.acquire(limiterKey, input.signal);

    try {
      if (connector.transport === "https") {
        const creds = this.vault.getCredentials(session.scope, connector.connectorId, {
          issuer: connector.issuer,
          resource: connector.resource,
        });
        const headers: Record<string, string> = {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        };
        const hadAccessToken = Boolean(creds?.accessToken);
        if (creds?.accessToken) {
          headers.authorization = `Bearer ${creds.accessToken}`;
        }

        const res = await pinnedHttpsRequest({
          url: connector.endpointUrl,
          method: "POST",
          headers,
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: randomUUID(),
            method: "tools/call",
            params: {
              name: tool.toolName,
              arguments: input.arguments,
            },
          }),
          maxRedirects: 0,
          ...(this.destinationPolicy ? { policy: this.destinationPolicy } : {}),
          ...(this.transport ? { transport: this.transport } : {}),
          signal: slot.controller.signal,
          // Revalidate pinned session/binding, connector state, vault auth, and current grant
          // AFTER DNS resolution immediately before transport dispatch (without re-consuming approval).
          beforeTransport: async () => {
            const preSession = await this.validateProviderTokenLive(input.providerToken);
            const preConnector = this.connectors.get(input.connectorId);
            if (
              !preSession ||
              !preConnector ||
              !preConnector.enabled ||
              preConnector.revision !== connector.revision ||
              slot.controller.signal.aborted
            ) {
              throw new McpGatewayError(
                "stream_fenced",
                "Connector session, binding, or connector state was revoked before upstream dispatch.",
                403,
              );
            }
            if (hadAccessToken) {
              const liveSummary = this.vault.getSummary(preSession.scope, preConnector.connectorId);
              if (!liveSummary?.authenticated) {
                throw new McpGatewayError(
                  "stream_fenced",
                  "Connector OAuth credentials were revoked before upstream dispatch.",
                  403,
                );
              }
            }
            const preGrant = this.policyEngine.getToolGrant(
              preSession.scope,
              preConnector.connectorId,
              tool.toolName,
            );
            const preTool = this.policyEngine
              .getDiscoveredTools(preConnector.connectorId)
              .find((entry) => entry.toolName === tool.toolName);
            if (
              !preGrant ||
              preGrant.revokedAtMs !== undefined ||
              preGrant.state === "denied" ||
              preGrant.grantRevision !== admittedGrant.grantRevision ||
              preGrant.state !== admittedGrant.state ||
              !preTool ||
              preTool.schemaRevision !== tool.schemaRevision ||
              preGrant.schemaRevision !== tool.schemaRevision
            ) {
              throw new McpGatewayError(
                "grant_stale",
                "Tool grant or schema changed before upstream dispatch.",
                403,
              );
            }
            if ((preGrant.state === "ask" || preTool.sensitiveEffect) && !approvalVerified) {
              throw new McpGatewayError(
                "approval_required",
                "Explicit owner approval is required before upstream dispatch.",
                403,
              );
            }
          },
        });

        // Recheck live broker binding authority, grant, and session AFTER async upstream roundtrip before disclosing result!
        const liveSession = await this.validateProviderTokenLive(input.providerToken);
        const liveConnector = this.connectors.get(input.connectorId);
        if (!liveSession || !liveConnector || !liveConnector.enabled || slot.controller.signal.aborted) {
          throw new McpGatewayError("stream_fenced", "Connector session, binding, or grant was revoked during invocation.", 403);
        }
        const liveGrant = this.policyEngine.getToolGrant(liveSession.scope, liveConnector.connectorId, tool.toolName);
        if (
          !liveGrant ||
          liveGrant.revokedAtMs !== undefined ||
          liveGrant.state === "denied" ||
          liveGrant.grantRevision !== admittedGrant.grantRevision ||
          liveGrant.state !== admittedGrant.state ||
          liveGrant.schemaRevision !== tool.schemaRevision ||
          ((liveGrant.state === "ask" || tool.sensitiveEffect) && !approvalVerified)
        ) {
          throw new McpGatewayError("grant_stale", "Tool grant was revoked or changed during invocation.", 403);
        }

        const rawText = res.body.toString("utf8");
        return sanitizeUntrustedToolResult({
          connectorId: connector.connectorId,
          toolName: tool.toolName,
          schemaRevision: tool.schemaRevision,
          isError: res.status < 200 || res.status >= 300,
          rawTexts: [rawText],
          redact: (t) => this.vault.redactText(t),
        });
      }

      // Sandboxed stdio execution plan verification (fail closed if sandbox cannot be enforced).
      const plan = this.buildStdioExecutionPlan(connector);
      const managed = spawnSandboxedStdioConnector(plan, slot.controller.signal);
      let children = this.activeStdioChildren.get(connector.connectorId);
      if (!children) {
        children = new Set();
        this.activeStdioChildren.set(connector.connectorId, children);
      }
      children.add(managed);
      try {
        // Bound stdio invocation response read cleanly.
        const output = await new Promise<string>((resolveOut, rejectOut) => {
          const chunks: Buffer[] = [];
          let total = 0;
          const MAX_STDIO_OUT = 256 * 1024;
          managed.child.stdout?.on("data", (chunk: Buffer) => {
            total += chunk.byteLength;
            if (total > MAX_STDIO_OUT) {
              managed.terminate("stdout_limit");
              rejectOut(new McpGatewayError("response_too_large", "Stdio MCP response exceeded size bound.", 502));
              return;
            }
            chunks.push(chunk);
          });
          managed.child.once("error", (err) => {
            rejectOut(new McpGatewayError("sandbox_unavailable", `Sandboxed stdio spawn failed: ${err.message}`, 502));
          });
          managed.child.once("exit", () => {
            resolveOut(Buffer.concat(chunks).toString("utf8"));
          });
          managed.child.stdin?.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: randomUUID(),
              method: "tools/call",
              params: { name: tool.toolName, arguments: input.arguments },
            }) + "\n",
          );
        });
        // Recheck live broker binding authority, grant, and session AFTER async stdio execution before disclosing result!
        const liveSession = await this.validateProviderTokenLive(input.providerToken);
        const liveConnector = this.connectors.get(input.connectorId);
        if (!liveSession || !liveConnector || !liveConnector.enabled || slot.controller.signal.aborted) {
          throw new McpGatewayError("stream_fenced", "Connector session, binding, or grant was revoked during invocation.", 403);
        }
        const liveGrant = this.policyEngine.getToolGrant(liveSession.scope, liveConnector.connectorId, tool.toolName);
        if (
          !liveGrant ||
          liveGrant.revokedAtMs !== undefined ||
          liveGrant.state === "denied" ||
          liveGrant.grantRevision !== admittedGrant.grantRevision ||
          liveGrant.state !== admittedGrant.state ||
          liveGrant.schemaRevision !== tool.schemaRevision ||
          ((liveGrant.state === "ask" || tool.sensitiveEffect) && !approvalVerified)
        ) {
          throw new McpGatewayError("grant_stale", "Tool grant was revoked or changed during invocation.", 403);
        }
        return sanitizeUntrustedToolResult({
          connectorId: connector.connectorId,
          toolName: tool.toolName,
          schemaRevision: tool.schemaRevision,
          rawTexts: [output],
          redact: (t) => this.vault.redactText(t),
        });
      } finally {
        managed.terminate("completed");
        children.delete(managed);
        if (children.size === 0) this.activeStdioChildren.delete(connector.connectorId);
      }
    } finally {
      slot.release();
    }
  }

  resolveAllowedWorkspaceRoots(): readonly string[] {
    const dynamic = this.allowedWorkspaceRootsResolver ? this.allowedWorkspaceRootsResolver() : [];
    return Object.freeze([...new Set([...this.allowedWorkspaceRoots, ...dynamic])]);
  }

  buildStdioExecutionPlan(connector: LocalStdioMcpConnectorConfig): SandboxCommandPlan {
    return buildSandboxedStdioPlan({
      connector,
      allowedWorkspaceRoots: this.resolveAllowedWorkspaceRoots(),
      excludedPrivateRoots: this.excludedPrivateRoots,
      ...(this.platform ? { platform: this.platform } : {}),
      ...(this.sandboxBinaryOverride ? { sandboxBinaryOverride: this.sandboxBinaryOverride } : {}),
    });
  }

  /**
   * Start the live loopback trusted provider MCP HTTP bridge backed by `startProviderMcpTransport`
   * (Gates 1, 3, 4, 15, 16). Every provider `tools/list` and `tools/call` executes directly
   * against THIS `HostMcpGatewayService` policy, grant, vault, and stream-fencing state.
   */
  async startTrustedProviderMcpBridge(): Promise<{ readonly endpoint: string }> {
    if (this.providerBridge) {
      return { endpoint: this.providerBridge.endpoint };
    }
    const handle = await startProviderMcpTransport(
      async (token) => (await this.validateProviderTokenLive(token)) !== null,
      (req, res) => {
        void this.handleTrustedProviderMcpHttpRequest(req, res);
      },
    );
    handle.unref();
    this.providerBridge = handle;
    return { endpoint: handle.endpoint };
  }

  getTrustedProviderMcpEndpoint(): string | null {
    return this.providerBridge?.endpoint ?? null;
  }

  async stopTrustedProviderMcpBridge(): Promise<void> {
    if (this.seatTools) this.revokeProviderTokensByMatch({ all: true });
    const active = this.providerBridge;
    this.providerBridge = null;
    if (active) {
      await active.close();
    }
  }

  /**
   * Build the deterministic, collision-safe authorized provider tool catalog for `scope`
   * and update the per-scope advertised-name map.
   */
  private buildScopeAdvertisedCatalog(scope: McpScopeBinding): {
    readonly entries: readonly McpAdvertisedProviderTool[];
    readonly byAdvertisedName: ReadonlyMap<string, McpAdvertisedProviderTool>;
    readonly byTargetKey: ReadonlyMap<string, McpAdvertisedProviderTool>;
  } {
    const rawAuthorized: Array<{
      readonly connector: McpConnectorConfig;
      readonly tool: McpDiscoveredTool;
    }> = [];
    for (const connector of this.connectors.values()) {
      if (!connector.enabled || !sameScope(connector.scope, scope)) continue;
      for (const tool of this.policyEngine.getDiscoveredTools(connector.connectorId)) {
        const grant = this.policyEngine.getToolGrant(scope, connector.connectorId, tool.toolName);
        if (!grant || grant.revokedAtMs !== undefined || grant.state === "denied") continue;
        if (grant.schemaRevision !== tool.schemaRevision) continue;
        rawAuthorized.push({ connector, tool });
      }
    }

    rawAuthorized.sort((a, b) => {
      const nameCmp = a.connector.name.toLowerCase().localeCompare(b.connector.name.toLowerCase());
      if (nameCmp !== 0) return nameCmp;
      const idCmp = a.connector.connectorId.toLowerCase().localeCompare(b.connector.connectorId.toLowerCase());
      if (idCmp !== 0) return idCmp;
      return a.tool.toolName.localeCompare(b.tool.toolName);
    });

    const candidateEntries: McpAdvertisedProviderTool[] = [];

    for (const { connector, tool } of rawAuthorized) {
      const advertisedName = buildStableAdvertisedToolName(connector, tool.toolName);
      const directOnly = tool.directOnly === true;
      const inputSchema = parseMcpToolInputSchema(tool.inputSchemaJson);
      const standardTool = Object.freeze({
        name: advertisedName,
        ...(tool.title ? { title: tool.title } : {}),
        ...(tool.description ? { description: tool.description } : {}),
        inputSchema,
      });
      candidateEntries.push(
        Object.freeze({
          name: advertisedName,
          connectorId: connector.connectorId,
          connectorName: connector.name,
          toolName: tool.toolName,
          schemaRevision: tool.schemaRevision,
          sensitiveEffect: tool.sensitiveEffect,
          directOnly,
          tool: standardTool,
        }),
      );
    }

    const entries = rejectDuplicateAdvertisedIdentities(candidateEntries);
    const byAdvertisedName = new Map<string, McpAdvertisedProviderTool>();
    const byTargetKey = new Map<string, McpAdvertisedProviderTool>();
    for (const entry of entries) {
      byAdvertisedName.set(entry.name, entry);
      byTargetKey.set(`${normalizeId(entry.connectorId)}|${entry.toolName}`, entry);
    }

    return {
      entries,
      byAdvertisedName,
      byTargetKey,
    };
  }

  /**
   * List currently authorized provider MCP tools for `scope` as standard MCP `Tool` entries
   * with stable connector-ID-bound advertised names. When `directOnly` is true, returns only the
   * intentional direct-only subset; otherwise returns the standard non-direct subset.
   */
  listAuthorizedProviderTools(
    scope: McpScopeBinding,
    options?: { readonly directOnly?: boolean },
  ): readonly McpAdvertisedProviderTool[] {
    const wantDirectOnly = options?.directOnly === true;
    const catalog = this.buildScopeAdvertisedCatalog(scope);
    return Object.freeze(catalog.entries.filter((entry) => entry.directOnly === wantDirectOnly));
  }

  /**
   * Build the Codex / provider MCP server registration plan for a scoped session.
   * Omits the `t3-code-direct` registration whenever the intentional direct-only
   * authorized subset for `scope` is empty.
   */
  buildProviderMcpRegistrationPlan(input: {
    readonly scope: McpScopeBinding;
    readonly endpoint: string;
    readonly authorizationHeader: string;
  }): ProviderMcpRegistrationPlan {
    const standardTools = this.listAuthorizedProviderTools(input.scope, { directOnly: false });
    const directTools = this.listAuthorizedProviderTools(input.scope, { directOnly: true });
    return Object.freeze({
      primary: Object.freeze({
        serverName: "t3-code",
        endpoint: input.endpoint,
        headers: Object.freeze({ Authorization: input.authorizationHeader }),
        toolNames: Object.freeze(standardTools.map((entry) => entry.name)),
      }),
      ...(directTools.length > 0
        ? {
            direct: Object.freeze({
              serverName: "t3-code-direct",
              endpoint: input.endpoint,
              headers: Object.freeze({
                Authorization: input.authorizationHeader,
                [PROVIDER_MCP_DIRECT_TOOLS_HEADER]: "1",
              }),
              toolNames: Object.freeze(directTools.map((entry) => entry.name)),
            }),
          }
        : {}),
    });
  }

  private resolveAdvertisedToolForScope(
    scope: McpScopeBinding,
    advertisedName: string,
    options?: { readonly directOnly?: boolean },
  ): McpAdvertisedProviderTool | null {
    const wantDirectOnly = options?.directOnly === true;
    const catalog = this.buildScopeAdvertisedCatalog(scope);
    const live = catalog.byAdvertisedName.get(advertisedName);
    if (!live) {
      return null;
    }
    return live.directOnly === wantDirectOnly ? live : null;
  }

  private async handleTrustedProviderMcpHttpRequest(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const sendJson = (status: number, body: unknown, extraHeaders: Record<string, string> = {}) => {
      if (res.writableEnded || res.destroyed) return;
      res.writeHead(status, {
        "content-type": "application/json",
        "cache-control": "no-store",
        connection: "close",
        ...extraHeaders,
      });
      res.end(JSON.stringify(body));
    };

    if (req.headers["x-commonswarm-provider-only"] !== "1") {
      sendJson(403, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32001, message: "Trusted provider MCP dispatch required." },
      });
      return;
    }

    const authHeader = typeof req.headers.authorization === "string" ? req.headers.authorization : "";
    const tokenMatch = /^Bearer ([A-Za-z0-9_-]{43})$/i.exec(authHeader);
    const providerToken = tokenMatch?.[1] ?? "";
    const session = providerToken ? await this.validateProviderTokenLive(providerToken) : null;
    if (!session) {
      sendJson(401, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32001, message: "Scoped provider MCP token is invalid or revoked." },
      });
      return;
    }

    const httpMethod = req.method ?? "";
    if (httpMethod === "GET") {
      sendJson(
        405,
        {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32000, message: "Standalone SSE stream is not offered on this stateless MCP endpoint." },
        },
        { allow: "POST, DELETE" },
      );
      return;
    }
    if (httpMethod === "DELETE") {
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });
      res.setHeader("cache-control", "no-store");
      try {
        await transport.handleRequest(req, res);
      } finally {
        await transport.close().catch(() => {});
      }
      return;
    }
    if (httpMethod !== "POST") {
      sendJson(
        405,
        {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Provider MCP calls require POST." },
        },
        { allow: "POST, DELETE" },
      );
      return;
    }

    const MAX_BODY_BYTES = 256 * 1024;
    let rawBody: string;
    try {
      rawBody = await new Promise<string>((resolveBody, rejectBody) => {
        const chunks: Buffer[] = [];
        let total = 0;
        req.on("data", (chunk: Buffer) => {
          total += chunk.byteLength;
          if (total > MAX_BODY_BYTES) {
            rejectBody(new McpGatewayError("invalid_input", "Provider MCP body exceeds 256 KiB limit.", 413));
            req.destroy();
            return;
          }
          chunks.push(chunk);
        });
        req.on("error", rejectBody);
        req.on("end", () => resolveBody(Buffer.concat(chunks).toString("utf8")));
      });
    } catch (err) {
      const status = err instanceof McpGatewayError ? err.httpStatus : 400;
      sendJson(status, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: err instanceof Error ? err.message : "Invalid request body." },
      });
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      sendJson(400, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Malformed JSON-RPC payload." },
      });
      return;
    }
    const isNonEmptyArray = Array.isArray(parsed) && parsed.length > 0;
    const isPlainObject = Boolean(parsed) && typeof parsed === "object" && !Array.isArray(parsed);
    if (!isPlainObject && !isNonEmptyArray) {
      sendJson(400, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "JSON-RPC payload must be an object." },
      });
      return;
    }

    const incomingMessages = Array.isArray(parsed) ? parsed : [parsed];
    const extraCallParamsById = new Map<
      string | number,
      { readonly connectorId?: string; readonly approvalId?: string }
    >();
    for (const item of incomingMessages) {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        sendJson(400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "JSON-RPC payload must be an object." },
        });
        return;
      }
      const msg = item as Record<string, unknown>;
      const id = typeof msg.id === "string" || (typeof msg.id === "number" && Number.isFinite(msg.id)) ? msg.id : null;
      const method = typeof msg.method === "string" ? msg.method.trim() : "";
      if (method && isDeniedProviderMcpManagementMethod(method)) {
        sendJson(403, {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Method "${method}" is denied on the scoped provider MCP lane.` },
        });
        return;
      }
      if (method === "tools/call" && id !== null && msg.params && typeof msg.params === "object" && !Array.isArray(msg.params)) {
        const rawParams = msg.params as Record<string, unknown>;
        const connectorId = typeof rawParams.connectorId === "string" && rawParams.connectorId.trim()
          ? rawParams.connectorId.trim()
          : undefined;
        const meta =
          rawParams._meta && typeof rawParams._meta === "object" && !Array.isArray(rawParams._meta)
            ? (rawParams._meta as Record<string, unknown>)
            : null;
        const rawApprovalId =
          typeof rawParams.approvalId === "string"
            ? rawParams.approvalId.trim()
            : typeof meta?.approvalId === "string"
              ? meta.approvalId.trim()
              : "";
        const approvalId = rawApprovalId || undefined;
        if (connectorId || approvalId) {
          extraCallParamsById.set(id, {
            ...(connectorId ? { connectorId } : {}),
            ...(approvalId ? { approvalId } : {}),
          });
        }
      }
    }

    const directOnlyRequested =
      parseValidatedDirectToolsHeader(req.headers[PROVIDER_MCP_DIRECT_TOOLS_HEADER]) === "1";

    normalizeJsonAcceptHeader(req);

    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    const mcpServer = new Server(
      { name: "commonswarm-host-mcp-gateway", version: "1.0.0" },
      { capabilities: { tools: { listChanged: false } } },
    );

    let gatewayHttpStatus: number | null = null;

    mcpServer.setRequestHandler(ListToolsRequestSchema, async () => {
      // Recheck live broker binding authority right before disclosing tool catalog
      const liveForList = await this.validateProviderTokenLive(providerToken);
      if (!liveForList) {
        gatewayHttpStatus = 401;
        throw new McpError(
          -32001,
          "Scoped provider MCP binding is no longer authorized.",
          { code: "invalid_provider_token" },
        );
      }
      let seatTools: readonly Tool[] = [];
      if (this.seatTools && liveForList.bindingId && !directOnlyRequested) {
        try {
          seatTools = await this.seatTools.list(liveForList);
        } catch {
          // A missing or unavailable seat does not affect connector grants.
        }
        if (!await this.validateProviderTokenLive(providerToken)) {
          gatewayHttpStatus = 401;
          throw new McpError(-32001, "Scoped provider MCP binding is no longer authorized.", { code: "invalid_provider_token" });
        }
      }
      const advertised = this.listAuthorizedProviderTools(liveForList.scope, {
        directOnly: directOnlyRequested,
      });
      return {
        tools: [...advertised.map((entry) => entry.tool), ...seatTools],
      };
    });

    mcpServer.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
      const liveForCall = await this.validateProviderTokenLive(providerToken);
      if (!liveForCall) {
        gatewayHttpStatus = 401;
        throw new McpError(
          -32001,
          "Scoped provider MCP binding is no longer authorized.",
          { code: "invalid_provider_token" },
        );
      }

      const rawParams = request.params as Record<string, unknown>;
      const extraCallParams = extraCallParamsById.get(extra.requestId);
      const requestedName = typeof rawParams.name === "string" ? rawParams.name.trim() : "";
      const explicitConnectorId = extraCallParams?.connectorId ?? "";
      const rawArgs = rawParams.arguments;
      const approvalId = extraCallParams?.approvalId;

      if (!requestedName) {
        throw new McpError(ErrorCode.InvalidParams, "tools/call requires tool name.");
      }
      if (rawArgs !== undefined && (typeof rawArgs !== "object" || rawArgs === null || Array.isArray(rawArgs))) {
        throw new McpError(ErrorCode.InvalidParams, "tools/call arguments must be a JSON object.");
      }

      const abortController = new AbortController();
      const onDisconnect = () => {
        if (!res.writableEnded) {
          abortController.abort(new Error("provider_client_disconnected"));
        }
      };
      const onExtraAbort = () => {
        abortController.abort(extra.signal.reason ?? new Error("provider_request_aborted"));
      };
      res.once("close", onDisconnect);
      extra.signal.addEventListener("abort", onExtraAbort, { once: true });

      try {
        if (requestedName.startsWith(SEAT_TOOL_PREFIX) && this.seatTools) {
          const denied = new McpGatewayError("tool_denied", "Seat tool is unavailable.", 403);
          const unauthorized = () =>
            new McpGatewayError("invalid_provider_token", "Scoped provider MCP binding is no longer authorized.", 401);
          if (directOnlyRequested || !liveForCall.bindingId || explicitConnectorId) throw denied;
          let result: CallToolResult;
          try {
            result = await this.seatTools.call(liveForCall, requestedName,
              (rawArgs ?? {}) as Record<string, unknown>, abortController.signal);
          } catch {
            // Do not expose SDK, profile or filesystem errors across the provider boundary.
            // A call that failed because the binding lost authority reports that, as below.
            if (!await this.validateProviderTokenLive(providerToken)) throw unauthorized();
            throw denied;
          }
          if (!await this.validateProviderTokenLive(providerToken)) throw unauthorized();
          // Seat results come from our own cswarm handlers, which already mark workspace content
          // untrusted_content, so they skip the connector sanitizer and keep only the size cap.
          if (JSON.stringify(result).length > MAX_TOOL_RESULT_CHARS) {
            throw new McpGatewayError("response_too_large", "Seat tool result exceeds the gateway limit.", 413);
          }
          return result;
        }
        let targetConnectorId: string;
        let targetToolName: string;
        if (explicitConnectorId) {
          targetConnectorId = explicitConnectorId;
          targetToolName = requestedName;
          if (directOnlyRequested) {
            const directCatalog = this.listAuthorizedProviderTools(liveForCall.scope, { directOnly: true });
            const matchedDirect = directCatalog.find(
              (entry) =>
                normalizeId(entry.connectorId) === normalizeId(explicitConnectorId) &&
                entry.toolName === requestedName,
            );
            if (!matchedDirect) {
              throw new McpGatewayError(
                "tool_denied",
                `Tool "${requestedName}" is not in the direct-only tool subset for this scope.`,
                403,
              );
            }
          }
        } else {
          const resolved = this.resolveAdvertisedToolForScope(liveForCall.scope, requestedName, {
            directOnly: directOnlyRequested,
          });
          if (!resolved) {
            throw new McpGatewayError(
              "tool_denied",
              `Tool "${requestedName}" is not authorized in this scope.`,
              403,
            );
          }
          targetConnectorId = resolved.connectorId;
          targetToolName = resolved.toolName;
        }

        const result = await this.invokeConnectorToolAsProvider({
          providerToken,
          trustedProviderDispatch: true,
          method: "tools/call",
          connectorId: targetConnectorId,
          toolName: targetToolName,
          arguments: (rawArgs ?? {}) as Record<string, unknown>,
          ...(approvalId ? { approvalId } : {}),
          signal: abortController.signal,
        });
        return {
          content: result.content.map((item) => ({ type: item.type, text: item.text })),
          isError: result.isError,
        };
      } catch (err) {
        if (err instanceof McpGatewayError) {
          gatewayHttpStatus = err.httpStatus;
          throw new McpError(
            err.httpStatus === 401 ? -32001 : -32003,
            this.vault.redactText(err.message),
            { code: err.code },
          );
        }
        if (err instanceof McpError) {
          throw err;
        }
        gatewayHttpStatus = 502;
        const message = err instanceof Error ? this.vault.redactText(err.message) : "Tool invocation failed.";
        throw new McpError(-32003, message);
      } finally {
        res.off("close", onDisconnect);
        extra.signal.removeEventListener("abort", onExtraAbort);
      }
    });

    const origWriteHead = res.writeHead.bind(res) as ServerResponse["writeHead"];
    res.writeHead = ((statusCode: number, ...args: unknown[]) => {
      const effectiveStatus = gatewayHttpStatus !== null && statusCode === 200 ? gatewayHttpStatus : statusCode;
      return (origWriteHead as (...params: unknown[]) => ServerResponse)(effectiveStatus, ...args);
    }) as ServerResponse["writeHead"];
    res.setHeader("cache-control", "no-store");

    try {
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, parsed);
    } catch (err) {
      if (!res.headersSent && !res.writableEnded && !res.destroyed) {
        sendJson(500, {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32603,
            message: err instanceof Error ? this.vault.redactText(err.message) : "Internal MCP gateway error.",
          },
        });
      }
    } finally {
      await mcpServer.close().catch(() => {});
    }
  }

  private fenceConnector(connectorId: string, reason: string): number {
    const aborted = this.limiter.abortMatching((key) => key.endsWith(`|${connectorId}`), reason);
    const children = this.activeStdioChildren.get(connectorId);
    if (children) {
      for (const managed of children) managed.terminate(reason);
      this.activeStdioChildren.delete(connectorId);
    }
    return aborted;
  }

  private fenceOutsideScope(activeScope: McpScopeBinding, reason: string): number {
    let total = 0;
    for (const session of this.providerSessions.values()) {
      if (!sameScope(session.scope, activeScope)) {
        total += this.retireProviderSession(session, reason);
      }
    }
    for (const connector of this.connectors.values()) {
      if (!sameScope(connector.scope, activeScope)) {
        total += this.fenceConnector(connector.connectorId, reason);
      }
    }
    return total;
  }
}
