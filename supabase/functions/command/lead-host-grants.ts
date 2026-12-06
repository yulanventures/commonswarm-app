/**
 * Delegated Lead Host Orchestration cloud grant commands (PR 2 of 3).
 *
 * Dedicated module invoked from `supabase/functions/command/index.ts` alongside
 * `host-control-plane.ts`. Pure Web Standard + `postgres` types so both Deno
 * edge runtime and Node PostgreSQL 17 tests exercise the exact same handler.
 *
 * Security invariants:
 * - Every command requires a live, verified human user session (`credentialKind === "user"`,
 *   non-null `actor.user`, null `agent`, `identityVerified === true`). Agents, hosted seats,
 *   and non-owner teammates are refused (`401`/`403`) before any DB mutation.
 * - Grants are strictly scoped to the grantor's own workspace (`role = 'owner'`), own active
 *   local Workspace Lead (`w.lead_agent_principal_id = lead_principal_id`), and own active
 *   enrolled `host` device matching `device_generation`.
 * - Capabilities come from a fixed non-privileged allowlist; mandatory owner-only providers
 *   (`openclaw*`, `hermes*`) and `full-access` runtime mode are unconditionally rejected.
 * - `narrow_lead_host_grant` and `renew_lead_host_grant` require strict `expected_grant_epoch`
 *   CAS (`409 epoch_mismatch`). Narrowing is strictly monotonic (never widens).
 * - Renewable grant TTL (`60s..30d`) is strictly decoupled from the underlying agent seat,
 *   `agent_tokens`, and `renewal_grants`.
 * - `revoke_lead_host_grant` irreversibly revokes the grant, bumps `grant_epoch`, triggers
 *   an atomic `control_key_epoch` bump on the host device, and writes an append-only row to
 *   `swarm.lead_host_orchestration_audit` (zero secrets or message bodies).
 */
import type {
  HostControlPlaneAuditEntry,
  HostControlPlaneAuthContext,
  HostControlPlaneCommandInput,
  HostControlPlaneCommandResult,
  HostControlPlaneSql,
} from "./host-control-plane.ts";

export const LEAD_HOST_GRANT_COMMAND_KINDS = [
  "create_lead_host_grant",
  "narrow_lead_host_grant",
  "renew_lead_host_grant",
  "revoke_lead_host_grant",
] as const;

export type LeadHostGrantCommandKind =
  (typeof LEAD_HOST_GRANT_COMMAND_KINDS)[number];

const LEAD_HOST_GRANT_KIND_SET: ReadonlySet<string> = new Set(
  LEAD_HOST_GRANT_COMMAND_KINDS,
);

export function isLeadHostGrantCommandKind(
  kind: unknown,
): kind is LeadHostGrantCommandKind {
  return typeof kind === "string" && LEAD_HOST_GRANT_KIND_SET.has(kind);
}

export const LEAD_HOST_GRANT_CAPABILITIES = [
  "host_status_read",
  "thread_launch",
  "thread_send",
  "thread_interrupt",
  "thread_list",
  "thread_read",
  "binding_create",
  "binding_move",
  "binding_unbind",
] as const;

export type LeadHostGrantCapability =
  (typeof LEAD_HOST_GRANT_CAPABILITIES)[number];

const CAPABILITY_SET: ReadonlySet<string> = new Set(LEAD_HOST_GRANT_CAPABILITIES);

export const LEAD_HOST_GRANT_RUNTIME_MODES = [
  "approval-required",
  "auto-accept-edits",
  "auto",
] as const;

export type LeadHostGrantRuntimeMode =
  (typeof LEAD_HOST_GRANT_RUNTIME_MODES)[number];

const RUNTIME_MODE_RANK: Readonly<Record<LeadHostGrantRuntimeMode, number>> = {
  "approval-required": 1,
  "auto-accept-edits": 2,
  auto: 3,
};

export const LEAD_HOST_GRANT_MIN_TTL_SECONDS = 60;
export const LEAD_HOST_GRANT_MAX_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
const MAX_PROVIDERS = 16;
const MAX_WORKSPACE_ROOTS = 16;
const MAX_WORKSPACE_ROOT_LENGTH = 512;
const MAX_REASON_LENGTH = 200;

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SHA384_HEX_RE = /^[0-9a-f]{96}$/;
const PROVIDER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MANDATORY_OWNER_ONLY_PROVIDER_RE = /^(openclaw|hermes)($|[-_])/;
const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$/;
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/;
const ROOT_DOT_SEGMENT_RE = /(^|\/)(\.|\.\.)(\/|$)/;

export interface HandleLeadHostGrantParams {
  tx: HostControlPlaneSql;
  body: HostControlPlaneCommandInput;
  auth: HostControlPlaneAuthContext | null;
  ignoredIdentity: string | null;
  insertAudit: (audit: HostControlPlaneAuditEntry) => Promise<void>;
}

interface LeadHostGrantDbRow {
  grant_id: string;
  workspace_id: string;
  grantor_user_id: string;
  lead_principal_id: string;
  device_id: string;
  device_generation: string | number;
  grant_epoch: string | number;
  delegated_key_id: string;
  delegated_key_fingerprint_sha256: string;
  pq_protocol_floor?: number | null;
  delegated_key_pq_suite?: string | null;
  delegated_key_hybrid_fingerprint_sha384?: string | null;
  capabilities: string[];
  allowed_providers: string[];
  max_runtime_mode: string;
  allowed_workspace_roots: string[];
  expires_at: Date | string;
  created_at: Date | string;
  updated_at: Date | string;
  revoked_at: Date | string | null;
  revoked_reason: string | null;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasAllowedKeys(
  record: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[] = [],
): boolean {
  const allowed = new Set([...required, ...optional]);
  for (const key of required) {
    if (!Object.prototype.hasOwnProperty.call(record, key)) return false;
  }
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) return false;
  }
  return true;
}

function parseUuid(value: unknown): string | null {
  if (typeof value !== "string" || !UUID_RE.test(value)) return null;
  return value.toLowerCase();
}

function isPositiveSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

function parseDbBigInt(value: string | number | bigint): number {
  const num = typeof value === "number" ? value : Number(value);
  if (!Number.isSafeInteger(num)) {
    throw new Error(`unsafe integer from database: ${String(value)}`);
  }
  return num;
}

function toIsoString(value: Date | string | null | undefined): string | null {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) return value.toISOString();
  return value;
}

function parseReason(value: unknown): { ok: true; reason: string | null } | { ok: false } {
  if (value === undefined || value === null) return { ok: true, reason: null };
  if (
    typeof value !== "string" ||
    value.length < 1 ||
    value.length > MAX_REASON_LENGTH ||
    value.trim().length === 0 ||
    CONTROL_RE.test(value)
  ) {
    return { ok: false };
  }
  return { ok: true, reason: value.trim() };
}

function parseCapabilities(value: unknown): LeadHostGrantCapability[] | null {
  if (!Array.isArray(value) || value.length < 1 || value.length > LEAD_HOST_GRANT_CAPABILITIES.length) {
    return null;
  }
  const seen = new Set<LeadHostGrantCapability>();
  for (const item of value) {
    if (typeof item !== "string" || !CAPABILITY_SET.has(item)) return null;
    const cap = item as LeadHostGrantCapability;
    if (seen.has(cap)) return null;
    seen.add(cap);
  }
  return [...seen].sort();
}

function parseAllowedProviders(value: unknown): { ok: true; providers: string[] } | { ok: false; reason: string } {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_PROVIDERS) {
    return { ok: false, reason: "invalid_allowed_providers" };
  }
  const seenLower = new Set<string>();
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== "string" || !PROVIDER_RE.test(item)) {
      return { ok: false, reason: "invalid_allowed_providers" };
    }
    const lower = item.toLowerCase();
    if (MANDATORY_OWNER_ONLY_PROVIDER_RE.test(lower)) {
      return { ok: false, reason: "mandatory_owner_only_provider_forbidden" };
    }
    if (seenLower.has(lower)) {
      return { ok: false, reason: "duplicate_allowed_providers" };
    }
    seenLower.add(lower);
    out.push(item);
  }
  out.sort();
  return { ok: true, providers: out };
}

function parseRuntimeMode(value: unknown): LeadHostGrantRuntimeMode | null {
  if (
    value === "approval-required" ||
    value === "auto-accept-edits" ||
    value === "auto"
  ) {
    return value;
  }
  return null;
}

function parseWorkspaceRoots(value: unknown): string[] | null {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_WORKSPACE_ROOTS) {
    return null;
  }
  const seen = new Set<string>();
  for (const item of value) {
    if (
      typeof item !== "string" ||
      item.length < 2 ||
      item.length > MAX_WORKSPACE_ROOT_LENGTH ||
      !item.startsWith("/") ||
      item.endsWith("/") ||
      item.includes("//") ||
      CONTROL_RE.test(item) ||
      ROOT_DOT_SEGMENT_RE.test(item)
    ) {
      return null;
    }
    if (seen.has(item)) return null;
    seen.add(item);
  }
  return [...seen].sort();
}

function parseTtlSeconds(value: unknown): number | null {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < LEAD_HOST_GRANT_MIN_TTL_SECONDS ||
    value > LEAD_HOST_GRANT_MAX_TTL_SECONDS
  ) {
    return null;
  }
  return value;
}

function isSubset(candidate: readonly string[], existing: readonly string[]): boolean {
  const existingSet = new Set(existing);
  return candidate.every((item) => existingSet.has(item));
}

function sameSortedStrings(a: readonly string[], b: readonly string[]): boolean {
  const sa = [...a].sort();
  const sb = [...b].sort();
  if (sa.length !== sb.length) return false;
  return sa.every((val, i) => val === sb[i]);
}

function compareSemver(left: string, right: string): number | null {
  const a = SEMVER_RE.exec(left);
  const b = SEMVER_RE.exec(right);
  if (!a || !b) return null;
  for (let i = 1; i <= 3; i += 1) {
    const diff = Number(a[i]) - Number(b[i]);
    if (diff !== 0) return diff;
  }
  return 0;
}

async function checkMinClientVersion(
  tx: HostControlPlaneSql,
  clientVersion: unknown,
): Promise<
  | { ok: true; minClientVersion: string }
  | { ok: false; status: number; error: string; reason: string; minClientVersion?: string }
> {
  if (typeof clientVersion !== "string" || !SEMVER_RE.test(clientVersion)) {
    return { ok: false, status: 400, error: "invalid_request", reason: "invalid_client_version" };
  }
  const [configRow] = await tx<{ min_client_version: string }[]>`
    SELECT min_client_version
    FROM swarm.protocol_config
    WHERE id = true
  `;
  const minClientVersion = configRow?.min_client_version ?? "0.1.0";
  const cmp = compareSemver(clientVersion, minClientVersion);
  if (cmp === null) {
    return { ok: false, status: 400, error: "invalid_request", reason: "invalid_client_version" };
  }
  if (cmp < 0) {
    return {
      ok: false,
      status: 426,
      error: "upgrade_required",
      reason: "client_version_below_minimum",
      minClientVersion,
    };
  }
  return { ok: true, minClientVersion };
}

function serializeGrant(row: LeadHostGrantDbRow): Record<string, unknown> {
  return {
    grant_id: row.grant_id.toLowerCase(),
    workspace_id: row.workspace_id.toLowerCase(),
    grantor_user_id: row.grantor_user_id.toLowerCase(),
    lead_principal_id: row.lead_principal_id.toLowerCase(),
    device_id: row.device_id.toLowerCase(),
    device_generation: parseDbBigInt(row.device_generation),
    grant_epoch: parseDbBigInt(row.grant_epoch),
    delegated_key_id: row.delegated_key_id.toLowerCase(),
    delegated_key_fingerprint_sha256: row.delegated_key_fingerprint_sha256.toLowerCase(),
    ...(row.pq_protocol_floor !== undefined && row.pq_protocol_floor !== null
      ? { pq_protocol_floor: row.pq_protocol_floor }
      : {}),
    ...(row.delegated_key_pq_suite !== undefined && row.delegated_key_pq_suite !== null
      ? { delegated_key_pq_suite: row.delegated_key_pq_suite }
      : {}),
    ...(row.delegated_key_hybrid_fingerprint_sha384 !== undefined &&
        row.delegated_key_hybrid_fingerprint_sha384 !== null
      ? { delegated_key_hybrid_fingerprint_sha384: row.delegated_key_hybrid_fingerprint_sha384.toLowerCase() }
      : {}),
    capabilities: [...row.capabilities].sort(),
    allowed_providers: [...row.allowed_providers].sort(),
    max_runtime_mode: row.max_runtime_mode,
    allowed_workspace_roots: [...row.allowed_workspace_roots].sort(),
    expires_at: toIsoString(row.expires_at),
    created_at: toIsoString(row.created_at),
    updated_at: toIsoString(row.updated_at),
    revoked_at: toIsoString(row.revoked_at),
    revoked_reason: row.revoked_reason,
  };
}

function pgErrorCode(error: unknown): string | null {
  if (!error || typeof error !== "object") return null;
  const code = (error as { code?: unknown }).code;
  return typeof code === "string" ? code : null;
}

function pgConstraintName(error: unknown): string | null {
  if (!error || typeof error !== "object") return null;
  const name = (error as { constraint_name?: unknown }).constraint_name;
  return typeof name === "string" ? name : null;
}

async function verifyLiveGrantPrerequisites(
  tx: HostControlPlaneSql,
  params: {
    ownerUserId: string;
    workspaceId: string;
    leadPrincipalId: string;
    deviceId: string;
    deviceGeneration: number;
  },
): Promise<{ ok: true } | { ok: false; status: number; error: string; reason: string }> {
  // Plain SELECTs here avoid PostgreSQL applying UPDATE RLS policies to FOR SHARE on
  // read-only tables (`workspaces`, `agent_workspace_memberships`); `guard_lead_host_orchestration_grants()`
  // re-verifies all live workspace/owner/lead/seat/device invariants atomically on write,
  // and every `swarm_read` relay RPC live-joins the same invariants on every ticket/status check.
  const [ws] = await tx<{ archived_at: Date | string | null; lead_agent_principal_id: string | null }[]>`
    SELECT archived_at, lead_agent_principal_id
    FROM swarm.workspaces
    WHERE workspace_id = ${params.workspaceId}::uuid
  `;
  if (!ws || ws.archived_at !== null) {
    return { ok: false, status: 404, error: "workspace_not_found", reason: "workspace_not_found_or_archived" };
  }

  const [membership] = await tx<{ role: string; revoked_at: Date | string | null }[]>`
    SELECT role, revoked_at
    FROM swarm.memberships
    WHERE workspace_id = ${params.workspaceId}::uuid
      AND user_id = ${params.ownerUserId}::uuid
  `;
  if (!membership || membership.revoked_at !== null || membership.role !== "owner") {
    return { ok: false, status: 403, error: "forbidden", reason: "workspace_owner_required" };
  }

  if (
    ws.lead_agent_principal_id === null ||
    ws.lead_agent_principal_id.toLowerCase() !== params.leadPrincipalId
  ) {
    return { ok: false, status: 403, error: "lead_required", reason: "principal_not_active_workspace_lead" };
  }

  const [principal] = await tx<{
    owner_user_id: string;
    transport: string;
    turn_only: boolean;
    revoked_at: Date | string | null;
    tombstoned: boolean;
  }[]>`
    SELECT
      p.owner_user_id,
      p.transport,
      p.turn_only,
      p.revoked_at,
      EXISTS (
        SELECT 1 FROM swarm.revocation_tombstones AS rt
        WHERE rt.kind = 'agent_principal' AND rt.target_id = p.principal_id
      ) AS tombstoned
    FROM swarm.agent_principals AS p
    WHERE p.principal_id = ${params.leadPrincipalId}::uuid
  `;
  if (
    !principal ||
    principal.owner_user_id.toLowerCase() !== params.ownerUserId ||
    principal.transport !== "local" ||
    principal.turn_only ||
    principal.revoked_at !== null ||
    principal.tombstoned
  ) {
    return { ok: false, status: 403, error: "forbidden", reason: "lead_seat_not_owned_or_inactive" };
  }

  const [seatMembership] = await tx<{ revoked_at: Date | string | null }[]>`
    SELECT revoked_at
    FROM swarm.agent_workspace_memberships
    WHERE workspace_id = ${params.workspaceId}::uuid
      AND principal_id = ${params.leadPrincipalId}::uuid
      AND owner_user_id = ${params.ownerUserId}::uuid
  `;
  if (!seatMembership || seatMembership.revoked_at !== null) {
    return { ok: false, status: 403, error: "forbidden", reason: "lead_seat_not_in_workspace" };
  }

  const [device] = await tx<{
    user_id: string;
    device_kind: string;
    device_generation: string | number;
    revoked_at: Date | string | null;
    tombstoned: boolean;
  }[]>`
    SELECT
      d.user_id,
      d.device_kind,
      d.device_generation,
      d.revoked_at,
      EXISTS (
        SELECT 1 FROM swarm.revocation_tombstones AS rt
        WHERE rt.kind = 'device' AND rt.target_id = d.device_id
      ) AS tombstoned
    FROM swarm.devices AS d
    WHERE d.device_id = ${params.deviceId}::uuid
  `;
  if (
    !device ||
    device.user_id.toLowerCase() !== params.ownerUserId ||
    device.device_kind !== "host" ||
    device.revoked_at !== null ||
    device.tombstoned
  ) {
    return { ok: false, status: 404, error: "host_device_not_found", reason: "host_device_not_owned_or_inactive" };
  }
  if (parseDbBigInt(device.device_generation) !== params.deviceGeneration) {
    return { ok: false, status: 409, error: "device_generation_mismatch", reason: "device_generation_mismatch" };
  }

  return { ok: true };
}

async function insertGrantAuditRow(
  tx: HostControlPlaneSql,
  entry: {
    grantId: string;
    workspaceId: string;
    grantorUserId: string;
    leadPrincipalId: string;
    deviceId: string;
    eventKind: "grant_created" | "grant_narrowed" | "grant_renewed" | "grant_revoked";
    grantEpoch: number;
    actorId: string;
    reason: string | null;
    detail: Record<string, unknown>;
  },
): Promise<void> {
  await tx`
    INSERT INTO swarm.lead_host_orchestration_audit (
      grant_id,
      workspace_id,
      grantor_user_id,
      lead_principal_id,
      device_id,
      event_kind,
      grant_epoch,
      actor_kind,
      actor_id,
      reason,
      detail
    ) VALUES (
      ${entry.grantId}::uuid,
      ${entry.workspaceId}::uuid,
      ${entry.grantorUserId}::uuid,
      ${entry.leadPrincipalId}::uuid,
      ${entry.deviceId}::uuid,
      ${entry.eventKind},
      ${entry.grantEpoch}::bigint,
      'user',
      ${entry.actorId}::uuid,
      ${entry.reason},
      ${JSON.stringify(entry.detail)}::text::jsonb
    )
  `;
}

export async function handleLeadHostGrantCommand(
  params: HandleLeadHostGrantParams,
): Promise<HostControlPlaneCommandResult> {
  const { tx, body, auth, ignoredIdentity, insertAudit } = params;
  const command = isPlainRecord(body.command) ? body.command : null;
  const kind = command && typeof command.kind === "string" ? command.kind : "unknown";

  if (!isLeadHostGrantCommandKind(kind)) {
    return { status: 400, body: { error: "invalid_request" } };
  }

  // 1. Live verified human user session gate.
  if (auth === null) {
    return { status: 401, body: { error: "unauthenticated" } };
  }
  if (auth.credentialKind !== "user" || auth.agent !== null) {
    await insertAudit({
      auth,
      commandKind: kind,
      outcome: "authz",
      reason: "forbidden",
      detail: ignoredIdentity,
    });
    return { status: 403, body: { error: "forbidden" } };
  }
  if (auth.actor.user === null || !UUID_RE.test(auth.actor.user)) {
    return { status: 401, body: { error: "unauthenticated" } };
  }
  if (!auth.identityVerified) {
    await insertAudit({
      auth,
      commandKind: kind,
      outcome: "authz",
      reason: "identity_unverified",
      detail: ignoredIdentity,
    });
    return { status: 403, body: { error: "forbidden" } };
  }
  const ownerUserId = auth.actor.user.toLowerCase();

  // 2. Account-scoped envelope validation (matching host-control-plane.ts).
  if (body.workspace_id !== undefined || body.stream !== undefined) {
    await insertAudit({
      auth,
      commandKind: kind,
      outcome: "validation",
      reason: "unexpected_envelope_route",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }

  const versionCheck = await checkMinClientVersion(tx, body.client_version);
  if (!versionCheck.ok) {
    await insertAudit({
      auth,
      commandKind: kind,
      outcome: "validation",
      reason: versionCheck.reason,
      detail: ignoredIdentity,
    });
    return {
      status: versionCheck.status,
      body: {
        error: versionCheck.error,
        ...(versionCheck.minClientVersion !== undefined
          ? { min_client_version: versionCheck.minClientVersion }
          : {}),
      },
    };
  }
  const { minClientVersion } = versionCheck;

  if (kind === "create_lead_host_grant") {
    if (
      !hasAllowedKeys(
        command!,
        [
          "kind",
          "grant_id",
          "workspace_id",
          "lead_principal_id",
          "device_id",
          "device_generation",
          "delegated_key_id",
          "delegated_key_fingerprint_sha256",
          "capabilities",
          "allowed_providers",
          "max_runtime_mode",
          "allowed_workspace_roots",
          "ttl_seconds",
        ],
        ["reason", "pq_protocol_floor", "delegated_key_pq_suite", "delegated_key_hybrid_fingerprint_sha384"],
      )
    ) {
      await insertAudit({ auth, commandKind: kind, outcome: "validation", reason: "invalid_fields", detail: ignoredIdentity });
      return { status: 400, body: { error: "invalid_request" } };
    }

    const grantId = parseUuid(command!.grant_id);
    const workspaceId = parseUuid(command!.workspace_id);
    const leadPrincipalId = parseUuid(command!.lead_principal_id);
    const deviceId = parseUuid(command!.device_id);
    const deviceGeneration = isPositiveSafeInt(command!.device_generation) ? command!.device_generation : null;
    const delegatedKeyId = parseUuid(command!.delegated_key_id);
    const fingerprint =
      typeof command!.delegated_key_fingerprint_sha256 === "string" &&
        SHA256_HEX_RE.test(command!.delegated_key_fingerprint_sha256)
        ? command!.delegated_key_fingerprint_sha256
        : null;
    const capabilities = parseCapabilities(command!.capabilities);
    const providersParsed = parseAllowedProviders(command!.allowed_providers);
    const maxRuntimeMode = parseRuntimeMode(command!.max_runtime_mode);
    const workspaceRoots = parseWorkspaceRoots(command!.allowed_workspace_roots);
    const ttlSeconds = parseTtlSeconds(command!.ttl_seconds);
    const reasonParsed = parseReason(command!.reason);

    const hasAnyPqField =
      command!.pq_protocol_floor !== undefined ||
      command!.delegated_key_pq_suite !== undefined ||
      command!.delegated_key_hybrid_fingerprint_sha384 !== undefined;
    let pqPin: {
      pqProtocolFloor: 2;
      pqSuite: "ed25519+ml-dsa-65";
      hybridFingerprintSha384: string;
    } | null = null;
    let pqInvalidReason: string | null = null;
    if (hasAnyPqField) {
      if (command!.pq_protocol_floor !== undefined && command!.pq_protocol_floor !== 2) {
        pqInvalidReason = "invalid_pq_protocol_floor";
      } else if (command!.delegated_key_pq_suite !== "ed25519+ml-dsa-65") {
        pqInvalidReason = "invalid_delegated_pq_suite";
      } else if (
        typeof command!.delegated_key_hybrid_fingerprint_sha384 !== "string" ||
        !SHA384_HEX_RE.test(command!.delegated_key_hybrid_fingerprint_sha384)
      ) {
        pqInvalidReason = "invalid_delegated_hybrid_fingerprint";
      } else {
        pqPin = {
          pqProtocolFloor: 2,
          pqSuite: "ed25519+ml-dsa-65",
          hybridFingerprintSha384: command!.delegated_key_hybrid_fingerprint_sha384,
        };
      }
    }

    if (
      grantId === null ||
      workspaceId === null ||
      leadPrincipalId === null ||
      deviceId === null ||
      deviceGeneration === null ||
      delegatedKeyId === null ||
      fingerprint === null ||
      capabilities === null ||
      !providersParsed.ok ||
      maxRuntimeMode === null ||
      workspaceRoots === null ||
      ttlSeconds === null ||
      !reasonParsed.ok ||
      pqInvalidReason !== null
    ) {
      const reason = pqInvalidReason ?? (!providersParsed.ok ? providersParsed.reason : "invalid_grant_arguments");
      await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "validation", reason, detail: ignoredIdentity });
      return { status: 400, body: { error: "invalid_request", reason } };
    }

    const prereq = await verifyLiveGrantPrerequisites(tx, {
      ownerUserId,
      workspaceId,
      leadPrincipalId,
      deviceId,
      deviceGeneration,
    });
    if (!prereq.ok) {
      await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "authz", reason: prereq.reason, detail: ignoredIdentity });
      return { status: prereq.status, body: { error: prereq.error, reason: prereq.reason } };
    }

    // Check idempotent replay by grant_id.
    const [existing] = await tx<LeadHostGrantDbRow[]>`
      SELECT *
      FROM swarm.lead_host_orchestration_grants
      WHERE grant_id = ${grantId}::uuid
      FOR UPDATE
    `;
    if (existing) {
      const sameOwner = existing.grantor_user_id.toLowerCase() === ownerUserId;
      const samePq = pqPin !== null
        ? existing.pq_protocol_floor === 2 &&
          existing.delegated_key_pq_suite === pqPin.pqSuite &&
          existing.delegated_key_hybrid_fingerprint_sha384?.toLowerCase() === pqPin.hybridFingerprintSha384
        : (existing.pq_protocol_floor === undefined || existing.pq_protocol_floor === null || existing.pq_protocol_floor === 1) &&
          (existing.delegated_key_pq_suite === undefined || existing.delegated_key_pq_suite === null) &&
          (existing.delegated_key_hybrid_fingerprint_sha384 === undefined || existing.delegated_key_hybrid_fingerprint_sha384 === null);
      const samePayload =
        sameOwner &&
        existing.workspace_id.toLowerCase() === workspaceId &&
        existing.lead_principal_id.toLowerCase() === leadPrincipalId &&
        existing.device_id.toLowerCase() === deviceId &&
        parseDbBigInt(existing.device_generation) === deviceGeneration &&
        existing.delegated_key_id.toLowerCase() === delegatedKeyId &&
        existing.delegated_key_fingerprint_sha256.toLowerCase() === fingerprint &&
        samePq &&
        sameSortedStrings(existing.capabilities, capabilities) &&
        sameSortedStrings(existing.allowed_providers, providersParsed.providers) &&
        existing.max_runtime_mode === maxRuntimeMode &&
        sameSortedStrings(existing.allowed_workspace_roots, workspaceRoots) &&
        existing.revoked_at === null;
      if (samePayload) {
        await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "accepted", reason: "idempotent_replay", detail: ignoredIdentity });
        return {
          status: 200,
          body: {
            ok: true,
            status: "accepted",
            replayed: true,
            min_client_version: minClientVersion,
            grant: serializeGrant(existing),
          },
        };
      }
      await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "conflict", reason: "grant_id_conflict", detail: ignoredIdentity });
      return { status: 409, body: { error: "grant_already_exists" } };
    }

    let inserted: LeadHostGrantDbRow;
    try {
      const rows = await tx.savepoint(async (sp) =>
        pqPin !== null
          ? await sp<LeadHostGrantDbRow[]>`
            INSERT INTO swarm.lead_host_orchestration_grants (
              grant_id,
              workspace_id,
              grantor_user_id,
              lead_principal_id,
              device_id,
              device_generation,
              grant_epoch,
              delegated_key_id,
              delegated_key_fingerprint_sha256,
              pq_protocol_floor,
              delegated_key_pq_suite,
              delegated_key_hybrid_fingerprint_sha384,
              capabilities,
              allowed_providers,
              max_runtime_mode,
              allowed_workspace_roots,
              expires_at
            ) VALUES (
              ${grantId}::uuid,
              ${workspaceId}::uuid,
              ${ownerUserId}::uuid,
              ${leadPrincipalId}::uuid,
              ${deviceId}::uuid,
              ${deviceGeneration}::bigint,
              1,
              ${delegatedKeyId}::uuid,
              ${fingerprint},
              2,
              ${pqPin.pqSuite},
              ${pqPin.hybridFingerprintSha384},
              ${capabilities}::text[],
              ${providersParsed.providers}::text[],
              ${maxRuntimeMode},
              ${workspaceRoots}::text[],
              statement_timestamp() + make_interval(secs => ${ttlSeconds})
            )
            RETURNING *
          `
          : await sp<LeadHostGrantDbRow[]>`
            INSERT INTO swarm.lead_host_orchestration_grants (
              grant_id,
              workspace_id,
              grantor_user_id,
              lead_principal_id,
              device_id,
              device_generation,
              grant_epoch,
              delegated_key_id,
              delegated_key_fingerprint_sha256,
              capabilities,
              allowed_providers,
              max_runtime_mode,
              allowed_workspace_roots,
              expires_at
            ) VALUES (
              ${grantId}::uuid,
              ${workspaceId}::uuid,
              ${ownerUserId}::uuid,
              ${leadPrincipalId}::uuid,
              ${deviceId}::uuid,
              ${deviceGeneration}::bigint,
              1,
              ${delegatedKeyId}::uuid,
              ${fingerprint},
              ${capabilities}::text[],
              ${providersParsed.providers}::text[],
              ${maxRuntimeMode},
              ${workspaceRoots}::text[],
              statement_timestamp() + make_interval(secs => ${ttlSeconds})
            )
            RETURNING *
          `
      );
      inserted = rows[0]!;
    } catch (error) {
      if (pgErrorCode(error) === "23505") {
        const constraint = pgConstraintName(error);
        const errCode = constraint === "lead_host_orchestration_grants_live_unique"
          ? "active_grant_exists"
          : "grant_already_exists";
        await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "conflict", reason: errCode, detail: ignoredIdentity });
        return { status: 409, body: { error: errCode } };
      }
      throw error;
    }

    await insertGrantAuditRow(tx, {
      grantId,
      workspaceId,
      grantorUserId: ownerUserId,
      leadPrincipalId,
      deviceId,
      eventKind: "grant_created",
      grantEpoch: 1,
      actorId: ownerUserId,
      reason: reasonParsed.reason,
      detail: {
        device_generation: deviceGeneration,
        delegated_key_id: delegatedKeyId,
        capabilities,
        allowed_providers: providersParsed.providers,
        max_runtime_mode: maxRuntimeMode,
        allowed_workspace_roots_count: workspaceRoots.length,
        ttl_seconds: ttlSeconds,
      },
    });
    await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "accepted", detail: ignoredIdentity });
    return {
      status: 200,
      body: {
        ok: true,
        status: "accepted",
        min_client_version: minClientVersion,
        grant: serializeGrant(inserted),
      },
    };
  }

  if (kind === "narrow_lead_host_grant") {
    if (
      !hasAllowedKeys(
        command!,
        ["kind", "grant_id", "expected_grant_epoch"],
        ["capabilities", "allowed_providers", "max_runtime_mode", "allowed_workspace_roots", "reason"],
      )
    ) {
      await insertAudit({ auth, commandKind: kind, outcome: "validation", reason: "invalid_fields", detail: ignoredIdentity });
      return { status: 400, body: { error: "invalid_request" } };
    }
    const grantId = parseUuid(command!.grant_id);
    const expectedEpoch = isPositiveSafeInt(command!.expected_grant_epoch) ? command!.expected_grant_epoch : null;
    const reasonParsed = parseReason(command!.reason);
    const hasScopeArg =
      command!.capabilities !== undefined ||
      command!.allowed_providers !== undefined ||
      command!.max_runtime_mode !== undefined ||
      command!.allowed_workspace_roots !== undefined;
    if (grantId === null || expectedEpoch === null || !reasonParsed.ok || !hasScopeArg) {
      await insertAudit({ auth, commandKind: kind, outcome: "validation", reason: "invalid_narrow_arguments", detail: ignoredIdentity });
      return { status: 400, body: { error: "invalid_request" } };
    }

    const nextCaps = command!.capabilities === undefined ? undefined : parseCapabilities(command!.capabilities);
    const nextProviders = command!.allowed_providers === undefined ? undefined : parseAllowedProviders(command!.allowed_providers);
    const nextMode = command!.max_runtime_mode === undefined ? undefined : parseRuntimeMode(command!.max_runtime_mode);
    const nextRoots = command!.allowed_workspace_roots === undefined ? undefined : parseWorkspaceRoots(command!.allowed_workspace_roots);

    if (
      (command!.capabilities !== undefined && nextCaps === null) ||
      (nextProviders !== undefined && !nextProviders.ok) ||
      (command!.max_runtime_mode !== undefined && nextMode === null) ||
      (command!.allowed_workspace_roots !== undefined && nextRoots === null)
    ) {
      const reason = nextProviders !== undefined && !nextProviders.ok ? nextProviders.reason : "invalid_narrow_scope";
      await insertAudit({ auth, commandKind: kind, outcome: "validation", reason, detail: ignoredIdentity });
      return { status: 400, body: { error: "invalid_request", reason } };
    }

    const [row] = await tx<(LeadHostGrantDbRow & { is_expired: boolean })[]>`
      SELECT *, (expires_at <= statement_timestamp()) AS is_expired
      FROM swarm.lead_host_orchestration_grants
      WHERE grant_id = ${grantId}::uuid
        AND grantor_user_id = ${ownerUserId}::uuid
      FOR UPDATE
    `;
    if (!row) {
      await insertAudit({ auth, commandKind: kind, outcome: "not_found", reason: "grant_not_found", detail: ignoredIdentity });
      return { status: 404, body: { error: "grant_not_found" } };
    }
    const workspaceId = row.workspace_id.toLowerCase();
    if (row.revoked_at !== null) {
      await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "conflict", reason: "grant_revoked", detail: ignoredIdentity });
      return { status: 409, body: { error: "grant_revoked" } };
    }
    const currentEpoch = parseDbBigInt(row.grant_epoch);
    if (currentEpoch !== expectedEpoch) {
      await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "conflict", reason: "epoch_mismatch", detail: ignoredIdentity });
      return { status: 409, body: { error: "epoch_mismatch", current_grant_epoch: currentEpoch } };
    }
    if (row.is_expired) {
      await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "conflict", reason: "grant_expired", detail: ignoredIdentity });
      return { status: 409, body: { error: "grant_expired" } };
    }

    const finalCaps = nextCaps ?? [...row.capabilities].sort();
    const finalProviders = nextProviders?.ok ? nextProviders.providers : [...row.allowed_providers].sort();
    const finalMode = nextMode ?? (row.max_runtime_mode as LeadHostGrantRuntimeMode);
    const finalRoots = nextRoots ?? [...row.allowed_workspace_roots].sort();

    if (
      !isSubset(finalCaps, row.capabilities) ||
      !isSubset(finalProviders, row.allowed_providers) ||
      !isSubset(finalRoots, row.allowed_workspace_roots) ||
      RUNTIME_MODE_RANK[finalMode] > RUNTIME_MODE_RANK[row.max_runtime_mode as LeadHostGrantRuntimeMode]
    ) {
      await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "validation", reason: "cannot_widen_grant", detail: ignoredIdentity });
      return { status: 400, body: { error: "cannot_widen_grant" } };
    }

    const prereq = await verifyLiveGrantPrerequisites(tx, {
      ownerUserId,
      workspaceId,
      leadPrincipalId: row.lead_principal_id.toLowerCase(),
      deviceId: row.device_id.toLowerCase(),
      deviceGeneration: parseDbBigInt(row.device_generation),
    });
    if (!prereq.ok) {
      await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "authz", reason: prereq.reason, detail: ignoredIdentity });
      return { status: prereq.status, body: { error: prereq.error, reason: prereq.reason } };
    }

    const [updated] = await tx<LeadHostGrantDbRow[]>`
      UPDATE swarm.lead_host_orchestration_grants
      SET
        capabilities = ${finalCaps}::text[],
        allowed_providers = ${finalProviders}::text[],
        max_runtime_mode = ${finalMode},
        allowed_workspace_roots = ${finalRoots}::text[],
        grant_epoch = grant_epoch + 1,
        updated_at = statement_timestamp()
      WHERE grant_id = ${grantId}::uuid
        AND grantor_user_id = ${ownerUserId}::uuid
      RETURNING *
    `;

    const newEpoch = parseDbBigInt(updated!.grant_epoch);
    await insertGrantAuditRow(tx, {
      grantId,
      workspaceId,
      grantorUserId: ownerUserId,
      leadPrincipalId: row.lead_principal_id.toLowerCase(),
      deviceId: row.device_id.toLowerCase(),
      eventKind: "grant_narrowed",
      grantEpoch: newEpoch,
      actorId: ownerUserId,
      reason: reasonParsed.reason,
      detail: {
        capabilities: finalCaps,
        allowed_providers: finalProviders,
        max_runtime_mode: finalMode,
        allowed_workspace_roots_count: finalRoots.length,
      },
    });
    await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "accepted", detail: ignoredIdentity });
    return {
      status: 200,
      body: {
        ok: true,
        status: "accepted",
        min_client_version: minClientVersion,
        grant: serializeGrant(updated!),
      },
    };
  }

  if (kind === "renew_lead_host_grant") {
    if (
      !hasAllowedKeys(
        command!,
        ["kind", "grant_id", "expected_grant_epoch", "ttl_seconds"],
        ["device_generation", "reason"],
      )
    ) {
      await insertAudit({ auth, commandKind: kind, outcome: "validation", reason: "invalid_fields", detail: ignoredIdentity });
      return { status: 400, body: { error: "invalid_request" } };
    }
    const grantId = parseUuid(command!.grant_id);
    const expectedEpoch = isPositiveSafeInt(command!.expected_grant_epoch) ? command!.expected_grant_epoch : null;
    const ttlSeconds = parseTtlSeconds(command!.ttl_seconds);
    const nextGen = command!.device_generation === undefined
      ? undefined
      : isPositiveSafeInt(command!.device_generation)
      ? command!.device_generation
      : null;
    const reasonParsed = parseReason(command!.reason);

    if (
      grantId === null ||
      expectedEpoch === null ||
      ttlSeconds === null ||
      nextGen === null ||
      !reasonParsed.ok
    ) {
      await insertAudit({ auth, commandKind: kind, outcome: "validation", reason: "invalid_renew_arguments", detail: ignoredIdentity });
      return { status: 400, body: { error: "invalid_request" } };
    }

    const [row] = await tx<LeadHostGrantDbRow[]>`
      SELECT *
      FROM swarm.lead_host_orchestration_grants
      WHERE grant_id = ${grantId}::uuid
        AND grantor_user_id = ${ownerUserId}::uuid
      FOR UPDATE
    `;
    if (!row) {
      await insertAudit({ auth, commandKind: kind, outcome: "not_found", reason: "grant_not_found", detail: ignoredIdentity });
      return { status: 404, body: { error: "grant_not_found" } };
    }
    const workspaceId = row.workspace_id.toLowerCase();
    if (row.revoked_at !== null) {
      await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "conflict", reason: "grant_revoked", detail: ignoredIdentity });
      return { status: 409, body: { error: "grant_revoked" } };
    }
    const currentEpoch = parseDbBigInt(row.grant_epoch);
    if (currentEpoch !== expectedEpoch) {
      await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "conflict", reason: "epoch_mismatch", detail: ignoredIdentity });
      return { status: 409, body: { error: "epoch_mismatch", current_grant_epoch: currentEpoch } };
    }
    const currentDeviceGen = parseDbBigInt(row.device_generation);
    const targetDeviceGen = nextGen ?? currentDeviceGen;
    if (targetDeviceGen < currentDeviceGen) {
      await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "validation", reason: "device_generation_rollback", detail: ignoredIdentity });
      return { status: 400, body: { error: "invalid_request", reason: "device_generation_rollback" } };
    }

    const prereq = await verifyLiveGrantPrerequisites(tx, {
      ownerUserId,
      workspaceId,
      leadPrincipalId: row.lead_principal_id.toLowerCase(),
      deviceId: row.device_id.toLowerCase(),
      deviceGeneration: targetDeviceGen,
    });
    if (!prereq.ok) {
      await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "authz", reason: prereq.reason, detail: ignoredIdentity });
      return { status: prereq.status, body: { error: prereq.error, reason: prereq.reason } };
    }

    const [updated] = await tx<LeadHostGrantDbRow[]>`
      UPDATE swarm.lead_host_orchestration_grants
      SET
        device_generation = ${targetDeviceGen}::bigint,
        expires_at = statement_timestamp() + make_interval(secs => ${ttlSeconds}),
        grant_epoch = grant_epoch + 1,
        updated_at = statement_timestamp()
      WHERE grant_id = ${grantId}::uuid
        AND grantor_user_id = ${ownerUserId}::uuid
      RETURNING *
    `;

    const newEpoch = parseDbBigInt(updated!.grant_epoch);
    await insertGrantAuditRow(tx, {
      grantId,
      workspaceId,
      grantorUserId: ownerUserId,
      leadPrincipalId: row.lead_principal_id.toLowerCase(),
      deviceId: row.device_id.toLowerCase(),
      eventKind: "grant_renewed",
      grantEpoch: newEpoch,
      actorId: ownerUserId,
      reason: reasonParsed.reason,
      detail: {
        device_generation: targetDeviceGen,
        ttl_seconds: ttlSeconds,
      },
    });
    await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "accepted", detail: ignoredIdentity });
    return {
      status: 200,
      body: {
        ok: true,
        status: "accepted",
        min_client_version: minClientVersion,
        grant: serializeGrant(updated!),
      },
    };
  }

  // revoke_lead_host_grant
  if (!hasAllowedKeys(command!, ["kind", "grant_id"], ["reason"])) {
    await insertAudit({ auth, commandKind: kind, outcome: "validation", reason: "invalid_fields", detail: ignoredIdentity });
    return { status: 400, body: { error: "invalid_request" } };
  }
  const grantId = parseUuid(command!.grant_id);
  const reasonParsed = parseReason(command!.reason);
  if (grantId === null || !reasonParsed.ok) {
    await insertAudit({ auth, commandKind: kind, outcome: "validation", reason: "invalid_revoke_arguments", detail: ignoredIdentity });
    return { status: 400, body: { error: "invalid_request" } };
  }

  const [row] = await tx<LeadHostGrantDbRow[]>`
    SELECT *
    FROM swarm.lead_host_orchestration_grants
    WHERE grant_id = ${grantId}::uuid
      AND grantor_user_id = ${ownerUserId}::uuid
    FOR UPDATE
  `;
  if (!row) {
    await insertAudit({ auth, commandKind: kind, outcome: "not_found", reason: "grant_not_found", detail: ignoredIdentity });
    return { status: 404, body: { error: "grant_not_found" } };
  }
  const workspaceId = row.workspace_id.toLowerCase();

  if (row.revoked_at !== null) {
    const [dev] = await tx<{ control_key_epoch: string | number }[]>`
      SELECT control_key_epoch FROM swarm.devices WHERE device_id = ${row.device_id}::uuid
    `;
    await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "accepted", reason: "already_revoked", detail: ignoredIdentity });
    return {
      status: 200,
      body: {
        ok: true,
        status: "accepted",
        already_revoked: true,
        min_client_version: minClientVersion,
        control_key_epoch: dev ? parseDbBigInt(dev.control_key_epoch) : null,
        grant: serializeGrant(row),
      },
    };
  }

  const revokedReason = reasonParsed.reason ?? "owner_revoked";
  const [updated] = await tx<LeadHostGrantDbRow[]>`
    UPDATE swarm.lead_host_orchestration_grants
    SET
      revoked_at = statement_timestamp(),
      revoked_reason = ${revokedReason},
      grant_epoch = grant_epoch + 1,
      updated_at = statement_timestamp()
    WHERE grant_id = ${grantId}::uuid
      AND grantor_user_id = ${ownerUserId}::uuid
    RETURNING *
  `;
  const [dev] = await tx<{ control_key_epoch: string | number }[]>`
    SELECT control_key_epoch FROM swarm.devices WHERE device_id = ${row.device_id}::uuid
  `;
  const newEpoch = parseDbBigInt(updated!.grant_epoch);
  await insertGrantAuditRow(tx, {
    grantId,
    workspaceId,
    grantorUserId: ownerUserId,
    leadPrincipalId: row.lead_principal_id.toLowerCase(),
    deviceId: row.device_id.toLowerCase(),
    eventKind: "grant_revoked",
    grantEpoch: newEpoch,
    actorId: ownerUserId,
    reason: revokedReason,
    detail: {
      control_key_epoch: dev ? parseDbBigInt(dev.control_key_epoch) : null,
    },
  });
  await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "accepted", detail: ignoredIdentity });
  return {
    status: 200,
    body: {
      ok: true,
      status: "accepted",
      min_client_version: minClientVersion,
      control_key_epoch: dev ? parseDbBigInt(dev.control_key_epoch) : null,
      grant: serializeGrant(updated!),
    },
  };
}
