/**
 * Default-deny connector grant, per-tool approval, and drift-invalidation policy
 * engine for CommonSwarm's MCP Gateway (Gates 4, 15, 16).
 *
 * Security invariants:
 * - Every new connector defaults to disabled (`enabled: false`), and every newly
 *   discovered tool defaults to `state: "denied"`.
 * - Discovery is strictly separated from invocation: recording discovered tools
 *   never grants invoke permission and marks all descriptions as untrusted.
 * - Grants bind to exact (ownerUserId, deviceId, deviceGeneration, workspaceId,
 *   connectorId, toolName, schemaRevision) and are rechecked immediately before use.
 * - Approvals for sensitive effects bind to exact (connectorId, toolName,
 *   schemaRevision, canonicalArgumentsSha256, scope) and invalidate on ANY drift.
 */
import { createHash, randomUUID } from "node:crypto";
import {
  McpGatewayError,
  SAFE_TOOL_NAME_RE,
  normalizeId,
  sameScope,
  type McpConnectorConfig,
  type McpDiscoveredTool,
  type McpScopeBinding,
  type McpToolApprovalRecord,
  type McpToolGrantRecord,
  type McpToolGrantState,
  type McpUntrustedToolResult,
} from "./types.js";
import { redactMcpSecretsFromText } from "./vault.js";

const MAX_TOOL_TITLE_CHARS = 160;
const MAX_TOOL_DESCRIPTION_CHARS = 2_000;
export const MAX_TOOL_RESULT_CHARS = 128 * 1024;
const DEFAULT_APPROVAL_TTL_MS = 5 * 60_000;
const MAX_APPROVAL_TTL_MS = 15 * 60_000;

function stripControlChars(text: string): string {
  return text.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "");
}

function canonicalizeValue(value: unknown): unknown {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map(canonicalizeValue);
  const obj = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort()) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      throw new McpGatewayError("invalid_input", `Forbidden object key "${key}" in MCP tool arguments.`, 400);
    }
    const val = obj[key];
    if (val !== undefined) {
      sorted[key] = canonicalizeValue(val);
    }
  }
  return sorted;
}

export function hashCanonicalJson(value: unknown): string {
  const canonical = JSON.stringify(canonicalizeValue(value));
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function computeToolSchemaRevision(input: {
  readonly connectorId: string;
  readonly toolName: string;
  readonly inputSchema: unknown;
  readonly sensitiveEffect: boolean;
}): string {
  return hashCanonicalJson({
    connectorId: normalizeId(input.connectorId),
    toolName: input.toolName,
    inputSchema: input.inputSchema ?? {},
    sensitiveEffect: input.sensitiveEffect,
  });
}

function grantKey(scope: McpScopeBinding, connectorId: string, toolName: string): string {
  return [
    normalizeId(scope.ownerUserId),
    normalizeId(scope.deviceId),
    String(scope.deviceGeneration),
    normalizeId(scope.workspaceId),
    normalizeId(connectorId),
    toolName,
  ].join("|");
}

export function sanitizeDiscoveredTool(input: {
  readonly connectorId: string;
  readonly toolName: string;
  readonly title?: string;
  readonly description?: string;
  readonly inputSchema?: unknown;
  readonly sensitiveEffect?: boolean;
  readonly directOnly?: boolean;
}): McpDiscoveredTool {
  const toolName = (input.toolName ?? "").trim();
  if (!SAFE_TOOL_NAME_RE.test(toolName)) {
    throw new McpGatewayError("invalid_input", `Invalid MCP tool name: "${toolName}".`, 400);
  }
  const title = stripControlChars((input.title ?? toolName).trim()).slice(0, MAX_TOOL_TITLE_CHARS) || toolName;
  const description = stripControlChars((input.description ?? "").trim()).slice(0, MAX_TOOL_DESCRIPTION_CHARS);
  const sensitiveEffect = input.sensitiveEffect ?? true; // Default sensitive unless explicitly classified read-only
  const directOnly = input.directOnly === true;
  const inputSchema = canonicalizeValue(input.inputSchema ?? {});
  const inputSchemaJson = JSON.stringify(inputSchema);
  const schemaRevision = computeToolSchemaRevision({
    connectorId: input.connectorId,
    toolName,
    inputSchema,
    sensitiveEffect,
  });
  return Object.freeze({
    connectorId: input.connectorId,
    toolName,
    title,
    description,
    inputSchemaJson,
    schemaRevision,
    sensitiveEffect,
    ...(directOnly ? { directOnly: true } : {}),
    untrusted: true,
  });
}

export function sanitizeUntrustedToolResult(input: {
  readonly connectorId: string;
  readonly toolName: string;
  readonly schemaRevision: string;
  readonly isError?: boolean;
  readonly rawTexts: readonly string[];
  readonly redact?: (text: string) => string;
}): McpUntrustedToolResult {
  const redact = input.redact ?? ((s: string) => redactMcpSecretsFromText(s));
  let remaining = MAX_TOOL_RESULT_CHARS;
  let truncated = false;
  const content: Array<{ readonly type: "text"; readonly text: string }> = [];
  for (const raw of input.rawTexts) {
    const cleaned = redact(stripControlChars(String(raw ?? "")));
    if (cleaned.length <= remaining) {
      content.push({ type: "text", text: cleaned });
      remaining -= cleaned.length;
    } else {
      if (remaining > 0) {
        content.push({ type: "text", text: cleaned.slice(0, remaining) });
        remaining = 0;
      }
      truncated = true;
      break;
    }
  }
  return Object.freeze({
    connectorId: input.connectorId,
    toolName: input.toolName,
    schemaRevision: input.schemaRevision,
    untrusted: true,
    isError: input.isError === true,
    content: Object.freeze(content),
    truncated,
  });
}

export class McpGatewayPolicyEngine {
  private readonly nowMs: () => number;
  private readonly discoveredTools = new Map<string, Map<string, McpDiscoveredTool>>();
  private readonly grants = new Map<string, McpToolGrantRecord>();
  private readonly approvals = new Map<string, McpToolApprovalRecord>();

  constructor(options?: { readonly nowMs?: () => number }) {
    this.nowMs = options?.nowMs ?? (() => Date.now());
  }

  /**
   * Record discovered tools for a connector (Gate 15: discovery is separated from invocation).
   * Newly discovered tools default to denied; any existing tool whose schemaRevision changed
   * automatically invalidates prior grants and approvals (Gate 16 drift protection).
   */
  recordDiscoveredTools(
    connectorId: string,
    rawTools: readonly {
      readonly toolName: string;
      readonly title?: string;
      readonly description?: string;
      readonly inputSchema?: unknown;
      readonly sensitiveEffect?: boolean;
      readonly directOnly?: boolean;
    }[],
  ): readonly McpDiscoveredTool[] {
    const map = new Map<string, McpDiscoveredTool>();
    for (const raw of rawTools) {
      const sanitized = sanitizeDiscoveredTool({ ...raw, connectorId });
      map.set(sanitized.toolName, sanitized);
    }
    this.discoveredTools.set(normalizeId(connectorId), map);

    // Invalidate any stale approvals whose tool vanished or whose schemaRevision drifted.
    const normConn = normalizeId(connectorId);
    for (const [approvalId, approval] of this.approvals.entries()) {
      if (normalizeId(approval.connectorId) !== normConn) continue;
      const latest = map.get(approval.toolName);
      if (!latest || latest.schemaRevision !== approval.schemaRevision) {
        this.approvals.delete(approvalId);
      }
    }
    return Object.freeze([...map.values()]);
  }

  getDiscoveredTools(connectorId: string): readonly McpDiscoveredTool[] {
    const map = this.discoveredTools.get(normalizeId(connectorId));
    return map ? Object.freeze([...map.values()]) : Object.freeze([]);
  }

  getDiscoveredTool(connectorId: string, toolName: string): McpDiscoveredTool | null {
    return this.discoveredTools.get(normalizeId(connectorId))?.get(toolName) ?? null;
  }

  /**
   * Grant or deny a specific tool bound to exact (owner, device, generation, workspace,
   * connector, tool, schemaRevision) (Gates 4 & 15).
   */
  setToolGrant(input: {
    readonly scope: McpScopeBinding;
    readonly connector: McpConnectorConfig;
    readonly toolName: string;
    readonly state: McpToolGrantState;
  }): McpToolGrantRecord {
    if (!sameScope(input.scope, input.connector.scope)) {
      throw new McpGatewayError("grant_stale", "Grant scope does not match connector scope.", 403);
    }
    const tool = this.getDiscoveredTool(input.connector.connectorId, input.toolName);
    if (!tool) {
      throw new McpGatewayError(
        "tool_denied",
        `Tool "${input.toolName}" has not been discovered on connector "${input.connector.name}".`,
        404,
      );
    }
    const now = this.nowMs();
    const key = grantKey(input.scope, input.connector.connectorId, tool.toolName);
    const existing = this.grants.get(key);
    const record: McpToolGrantRecord = Object.freeze({
      ownerUserId: normalizeId(input.scope.ownerUserId),
      deviceId: normalizeId(input.scope.deviceId),
      deviceGeneration: input.scope.deviceGeneration,
      workspaceId: normalizeId(input.scope.workspaceId),
      connectorId: input.connector.connectorId,
      toolName: tool.toolName,
      schemaRevision: tool.schemaRevision,
      state: input.state,
      grantRevision: (existing?.grantRevision ?? 0) + 1,
      grantedAtMs: now,
      ...(input.state === "denied" ? { revokedAtMs: now } : {}),
    });
    this.grants.set(key, record);
    if (input.state === "denied") {
      this.revokeApprovalsForTool(input.connector.connectorId, tool.toolName);
    }
    return record;
  }

  getToolGrant(scope: McpScopeBinding, connectorId: string, toolName: string): McpToolGrantRecord | null {
    return this.grants.get(grantKey(scope, connectorId, toolName)) ?? null;
  }

  /**
   * Issue a single-use approval bound to exact connector, tool, schemaRevision,
   * canonical arguments digest, and live scope (Gate 16).
   */
  issueToolApproval(input: {
    readonly scope: McpScopeBinding;
    readonly connector: McpConnectorConfig;
    readonly toolName: string;
    readonly arguments: Record<string, unknown>;
    readonly ttlMs?: number;
  }): McpToolApprovalRecord {
    if (!sameScope(input.scope, input.connector.scope)) {
      throw new McpGatewayError("grant_stale", "Approval scope does not match connector scope.", 403);
    }
    const tool = this.getDiscoveredTool(input.connector.connectorId, input.toolName);
    if (!tool) {
      throw new McpGatewayError("tool_denied", `Tool "${input.toolName}" is not discovered.`, 404);
    }
    const now = this.nowMs();
    const ttlMs = Math.min(Math.max(10_000, input.ttlMs ?? DEFAULT_APPROVAL_TTL_MS), MAX_APPROVAL_TTL_MS);
    const approval: McpToolApprovalRecord = Object.freeze({
      approvalId: randomUUID(),
      ownerUserId: normalizeId(input.scope.ownerUserId),
      deviceId: normalizeId(input.scope.deviceId),
      deviceGeneration: input.scope.deviceGeneration,
      workspaceId: normalizeId(input.scope.workspaceId),
      connectorId: input.connector.connectorId,
      toolName: tool.toolName,
      schemaRevision: tool.schemaRevision,
      argumentsSha256: hashCanonicalJson(input.arguments),
      issuedAtMs: now,
      expiresAtMs: now + ttlMs,
    });
    this.approvals.set(approval.approvalId, approval);
    return approval;
  }

  /**
   * Recheck exact connector enabled state, live scope binding, tool grant, schema revision,
   * and (for sensitive effects or `ask` grants) exact approval binding BEFORE invocation
   * (Gates 4, 15, 16). Consumes single-use approval on success.
   */
  authorizeInvocation(input: {
    readonly scope: McpScopeBinding;
    readonly connector: McpConnectorConfig;
    readonly toolName: string;
    readonly arguments: Record<string, unknown>;
    readonly approvalId?: string;
    readonly consumeApproval?: boolean;
  }): {
    readonly tool: McpDiscoveredTool;
    readonly grant: McpToolGrantRecord;
    readonly approvalVerified: boolean;
  } {
    if (!input.connector.enabled) {
      throw new McpGatewayError("connector_denied", `Connector "${input.connector.name}" is disabled.`, 403);
    }
    if (!sameScope(input.scope, input.connector.scope)) {
      throw new McpGatewayError(
        "grant_stale",
        "Connector invocation rejected: active owner, device generation, or workspace does not match connector scope.",
        403,
      );
    }
    const tool = this.getDiscoveredTool(input.connector.connectorId, input.toolName);
    if (!tool) {
      throw new McpGatewayError(
        "tool_denied",
        `Tool "${input.toolName}" is not discovered on connector "${input.connector.name}".`,
        403,
      );
    }
    const grant = this.grants.get(grantKey(input.scope, input.connector.connectorId, tool.toolName));
    if (!grant || grant.revokedAtMs !== undefined || grant.state === "denied") {
      throw new McpGatewayError(
        "tool_denied",
        `Tool "${tool.toolName}" on connector "${input.connector.name}" is denied by default.`,
        403,
      );
    }
    if (grant.schemaRevision !== tool.schemaRevision) {
      throw new McpGatewayError(
        "approval_drifted",
        `Grant for "${tool.toolName}" invalidated because tool schema revision drifted.`,
        403,
      );
    }

    const needsExplicitApproval = grant.state === "ask" || tool.sensitiveEffect;
    if (needsExplicitApproval) {
      if (!input.approvalId) {
        throw new McpGatewayError(
          "approval_required",
          `Explicit owner approval is required to invoke "${tool.toolName}".`,
          403,
        );
      }
      const approval = this.approvals.get(input.approvalId);
      if (!approval || approval.consumedAtMs !== undefined) {
        throw new McpGatewayError("approval_invalid", "Tool approval is missing or already consumed.", 403);
      }
      const now = this.nowMs();
      if (now >= approval.expiresAtMs) {
        this.approvals.delete(approval.approvalId);
        throw new McpGatewayError("approval_invalid", "Tool approval has expired.", 403);
      }
      const approvalScope: McpScopeBinding = {
        ownerUserId: approval.ownerUserId,
        deviceId: approval.deviceId,
        deviceGeneration: approval.deviceGeneration,
        workspaceId: approval.workspaceId,
      };
      if (!sameScope(approvalScope, input.scope)) {
        throw new McpGatewayError(
          "approval_drifted",
          "Tool approval invalidated due to owner, device generation, or workspace switch.",
          403,
        );
      }
      if (
        normalizeId(approval.connectorId) !== normalizeId(input.connector.connectorId) ||
        approval.toolName !== tool.toolName ||
        approval.schemaRevision !== tool.schemaRevision
      ) {
        throw new McpGatewayError(
          "approval_drifted",
          "Tool approval invalidated because connector, tool, or schema revision drifted.",
          403,
        );
      }
      const argsHash = hashCanonicalJson(input.arguments);
      if (approval.argumentsSha256 !== argsHash) {
        throw new McpGatewayError(
          "approval_drifted",
          "Tool approval invalidated because invocation arguments changed.",
          403,
        );
      }
      if (input.consumeApproval !== false) {
        this.approvals.set(approval.approvalId, Object.freeze({ ...approval, consumedAtMs: now }));
      }
    }

    return { tool, grant, approvalVerified: needsExplicitApproval };
  }

  revokeConnectorGrants(connectorId: string): void {
    const normConn = normalizeId(connectorId);
    const now = this.nowMs();
    for (const [key, grant] of this.grants.entries()) {
      if (normalizeId(grant.connectorId) === normConn) {
        this.grants.set(
          key,
          Object.freeze({ ...grant, state: "denied", grantRevision: grant.grantRevision + 1, revokedAtMs: now }),
        );
      }
    }
    for (const [approvalId, approval] of this.approvals.entries()) {
      if (normalizeId(approval.connectorId) === normConn) {
        this.approvals.delete(approvalId);
      }
    }
  }

  revokeScopeGrants(predicate: (scope: McpScopeBinding) => boolean): void {
    const now = this.nowMs();
    for (const [key, grant] of this.grants.entries()) {
      const scope: McpScopeBinding = {
        ownerUserId: grant.ownerUserId,
        deviceId: grant.deviceId,
        deviceGeneration: grant.deviceGeneration,
        workspaceId: grant.workspaceId,
      };
      if (predicate(scope)) {
        this.grants.set(
          key,
          Object.freeze({ ...grant, state: "denied", grantRevision: grant.grantRevision + 1, revokedAtMs: now }),
        );
      }
    }
    for (const [approvalId, approval] of this.approvals.entries()) {
      const scope: McpScopeBinding = {
        ownerUserId: approval.ownerUserId,
        deviceId: approval.deviceId,
        deviceGeneration: approval.deviceGeneration,
        workspaceId: approval.workspaceId,
      };
      if (predicate(scope)) {
        this.approvals.delete(approvalId);
      }
    }
  }

  private revokeApprovalsForTool(connectorId: string, toolName: string): void {
    const normConn = normalizeId(connectorId);
    for (const [approvalId, approval] of this.approvals.entries()) {
      if (normalizeId(approval.connectorId) === normConn && approval.toolName === toolName) {
        this.approvals.delete(approvalId);
      }
    }
  }
}
