/**
 * Bounded, owner-scoped durable journal for moving an owned agent seat between paired hosts.
 *
 * Security & durability invariants:
 * - Zero `node:*` or `Buffer` dependencies (safe across Web, Electron Desktop, and Mobile).
 * - Strictly scoped to `(originHash, userId)` so records never leak across accounts or origins.
 * - Bounded to 16 entries per account with a 24h TTL matching HostBroker's command receipt window.
 * - Persists stable deterministic command IDs, `launchAuthToken`, `launchAuthExpiresAt`,
 *   `movedBindingEpoch`, and stage transitions BEFORE/AFTER every network step so renderer
 *   restarts, context switches, and lost replies converge without a second import or epoch advance.
 * - Erased completely on account sign-out / sign-out-all.
 */
import type { RemoteAgentLaunchStorage } from "./remote-agent-launch.ts";

export const AGENT_MOVE_JOURNAL_KEY_PREFIX = "commonswarm:shell:v1:agent-move:";
export const AGENT_MOVE_JOURNAL_MAX_ENTRIES = 16;
export const AGENT_MOVE_JOURNAL_TTL_MS = 24 * 60 * 60 * 1000;

export type AgentMoveStorage = RemoteAgentLaunchStorage;

export type AgentMoveStage =
  | "packing"
  | "applying"
  | "moving_cloud"
  | "binding_target"
  | "expired";

export interface AgentMoveJournalScope {
  readonly originHash: string;
  readonly userId: string;
}

export interface AgentMoveJournalRecord {
  readonly version: 1;
  readonly handoffId: string;
  readonly userId: string;
  readonly workspaceId: string;
  readonly principalId: string;
  readonly bindingId: string;
  readonly expectedBindingEpoch: number;
  readonly sourceDeviceId: string;
  readonly sourceDeviceGeneration: number;
  readonly sourceThreadId: string;
  readonly targetDeviceId: string;
  readonly targetDeviceGeneration: number;
  readonly targetLabel: string;
  readonly targetProjectId: string | null;
  readonly engineEnvId: string;
  readonly applyCommandId: string;
  readonly moveCommandId: string;
  readonly bindCommandId: string;
  readonly cleanupCommandId: string;
  readonly stage: AgentMoveStage;
  readonly targetThreadId: string | null;
  readonly resolvedProjectId: string | null;
  readonly worktreePath: string | null;
  readonly branch: string | null;
  readonly launchAuthToken: string | null;
  readonly launchAuthExpiresAt: string | null;
  readonly movedBindingEpoch: number | null;
  readonly applyOutcomeUnknown: boolean;
  readonly cloudMoveAttempted: boolean;
  readonly cloudMoved: boolean;
  readonly targetBindAttempted: boolean;
  readonly lastError: string | null;
  readonly createdAtMs: number;
  readonly updatedAtMs: number;
}

const VALID_STAGES = new Set<AgentMoveStage>([
  "packing",
  "applying",
  "moving_cloud",
  "binding_target",
  "expired",
]);

function normalizeId(value: string): string {
  return value.trim().toLowerCase();
}

export function agentMoveJournalStorageKey(scope: AgentMoveJournalScope): string {
  return `${AGENT_MOVE_JOURNAL_KEY_PREFIX}${scope.originHash.trim()}:${normalizeId(scope.userId)}`;
}

export class MemoryAgentMoveStorage implements AgentMoveStorage {
  private readonly map = new Map<string, string>();

  get length(): number {
    return this.map.size;
  }

  key(index: number): string | null {
    return [...this.map.keys()][index] ?? null;
  }

  getItem(key: string): string | null {
    return this.map.get(key) ?? null;
  }

  setItem(key: string, value: string): void {
    this.map.set(key, value);
  }

  removeItem(key: string): void {
    this.map.delete(key);
  }
}

function asNonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

function asOptionalString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

function asPositiveInt(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1 ? value : null;
}

function parseRecord(raw: unknown, expectedUserId: string): AgentMoveJournalRecord | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (r.version !== 1) return null;
  const handoffId = asNonEmptyString(r.handoffId);
  const userId = asNonEmptyString(r.userId);
  const workspaceId = asNonEmptyString(r.workspaceId);
  const principalId = asNonEmptyString(r.principalId);
  const bindingId = asNonEmptyString(r.bindingId);
  const expectedBindingEpoch = asPositiveInt(r.expectedBindingEpoch);
  const sourceDeviceId = asNonEmptyString(r.sourceDeviceId);
  const sourceDeviceGeneration = asPositiveInt(r.sourceDeviceGeneration);
  const sourceThreadId = asNonEmptyString(r.sourceThreadId);
  const targetDeviceId = asNonEmptyString(r.targetDeviceId);
  const targetDeviceGeneration = asPositiveInt(r.targetDeviceGeneration);
  const targetLabel = asNonEmptyString(r.targetLabel);
  const engineEnvId = asNonEmptyString(r.engineEnvId) ?? "local";
  const applyCommandId = asNonEmptyString(r.applyCommandId);
  const moveCommandId = asNonEmptyString(r.moveCommandId);
  const bindCommandId = asNonEmptyString(r.bindCommandId);
  const cleanupCommandId = asNonEmptyString(r.cleanupCommandId);
  const stage = typeof r.stage === "string" && VALID_STAGES.has(r.stage as AgentMoveStage)
    ? (r.stage as AgentMoveStage)
    : null;
  const createdAtMs = typeof r.createdAtMs === "number" && Number.isFinite(r.createdAtMs) ? r.createdAtMs : null;
  const updatedAtMs = typeof r.updatedAtMs === "number" && Number.isFinite(r.updatedAtMs) ? r.updatedAtMs : null;

  if (
    !handoffId ||
    !userId ||
    normalizeId(userId) !== normalizeId(expectedUserId) ||
    !workspaceId ||
    !principalId ||
    !bindingId ||
    expectedBindingEpoch === null ||
    !sourceDeviceId ||
    sourceDeviceGeneration === null ||
    !sourceThreadId ||
    !targetDeviceId ||
    targetDeviceGeneration === null ||
    !targetLabel ||
    !applyCommandId ||
    !moveCommandId ||
    !bindCommandId ||
    !cleanupCommandId ||
    !stage ||
    createdAtMs === null ||
    updatedAtMs === null
  ) {
    return null;
  }

  return Object.freeze({
    version: 1,
    handoffId,
    userId: normalizeId(userId),
    workspaceId: normalizeId(workspaceId),
    principalId: normalizeId(principalId),
    bindingId: normalizeId(bindingId),
    expectedBindingEpoch,
    sourceDeviceId,
    sourceDeviceGeneration,
    sourceThreadId,
    targetDeviceId,
    targetDeviceGeneration,
    targetLabel,
    targetProjectId: asOptionalString(r.targetProjectId),
    engineEnvId,
    applyCommandId,
    moveCommandId,
    bindCommandId,
    cleanupCommandId,
    stage,
    targetThreadId: asOptionalString(r.targetThreadId),
    resolvedProjectId: asOptionalString(r.resolvedProjectId),
    worktreePath: asOptionalString(r.worktreePath),
    branch: asOptionalString(r.branch),
    launchAuthToken: asOptionalString(r.launchAuthToken),
    launchAuthExpiresAt: asOptionalString(r.launchAuthExpiresAt),
    movedBindingEpoch: asPositiveInt(r.movedBindingEpoch),
    applyOutcomeUnknown: r.applyOutcomeUnknown === true,
    cloudMoveAttempted: r.cloudMoveAttempted === true,
    cloudMoved: r.cloudMoved === true,
    targetBindAttempted: r.targetBindAttempted === true,
    lastError: asOptionalString(r.lastError),
    createdAtMs,
    updatedAtMs,
  });
}

function readScopeRecords(
  storage: AgentMoveStorage,
  scope: AgentMoveJournalScope,
  nowMs: number,
): AgentMoveJournalRecord[] {
  const key = agentMoveJournalStorageKey(scope);
  let raw: string | null = null;
  try {
    raw = storage.getItem(key);
  } catch {
    return [];
  }
  if (!raw) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const valid: AgentMoveJournalRecord[] = [];
  for (const entry of parsed) {
    const rec = parseRecord(entry, scope.userId);
    if (!rec) continue;
    if (nowMs - rec.updatedAtMs > AGENT_MOVE_JOURNAL_TTL_MS) continue;
    valid.push(rec);
  }
  valid.sort((a, b) => b.updatedAtMs - a.updatedAtMs);
  return valid.slice(0, AGENT_MOVE_JOURNAL_MAX_ENTRIES);
}

function writeScopeRecords(
  storage: AgentMoveStorage,
  scope: AgentMoveJournalScope,
  records: readonly AgentMoveJournalRecord[],
): void {
  const key = agentMoveJournalStorageKey(scope);
  try {
    if (records.length === 0) {
      storage.removeItem(key);
    } else {
      storage.setItem(key, JSON.stringify(records.slice(0, AGENT_MOVE_JOURNAL_MAX_ENTRIES)));
    }
  } catch {
    // Storage quota or unavailable storage: keep runtime resilient.
  }
}

export function listAgentMoveRecords(
  storage: AgentMoveStorage | null | undefined,
  scope: AgentMoveJournalScope,
  opts?: {
    readonly workspaceId?: string | null;
    readonly bindingId?: string | null;
    readonly nowMs?: () => number;
  },
): readonly AgentMoveJournalRecord[] {
  if (!storage || !scope.originHash.trim() || !scope.userId.trim()) return Object.freeze([]);
  const now = (opts?.nowMs ?? Date.now)();
  const all = readScopeRecords(storage, scope, now);
  const wsFilter = opts?.workspaceId ? normalizeId(opts.workspaceId) : null;
  const bindingFilter = opts?.bindingId ? normalizeId(opts.bindingId) : null;
  return Object.freeze(
    all.filter(
      (rec) =>
        (!wsFilter || rec.workspaceId === wsFilter) &&
        (!bindingFilter || rec.bindingId === bindingFilter),
    ),
  );
}

export function getAgentMoveRecord(
  storage: AgentMoveStorage | null | undefined,
  scope: AgentMoveJournalScope,
  handoffId: string,
  nowMs?: () => number,
): AgentMoveJournalRecord | null {
  if (!storage || !handoffId.trim()) return null;
  const all = listAgentMoveRecords(storage, scope, { nowMs });
  return all.find((rec) => rec.handoffId === handoffId.trim()) ?? null;
}

export function upsertAgentMoveRecord(
  storage: AgentMoveStorage | null | undefined,
  scope: AgentMoveJournalScope,
  record: AgentMoveJournalRecord,
  nowMs: number = Date.now(),
): void {
  if (!storage || !scope.originHash.trim() || !scope.userId.trim()) return;
  const existing = readScopeRecords(storage, scope, nowMs).filter(
    (rec) => rec.handoffId !== record.handoffId,
  );
  const updated: AgentMoveJournalRecord = Object.freeze({
    ...record,
    updatedAtMs: nowMs,
  });
  const next = [updated, ...existing].slice(0, AGENT_MOVE_JOURNAL_MAX_ENTRIES);
  writeScopeRecords(storage, scope, next);
}

export function deleteAgentMoveRecord(
  storage: AgentMoveStorage | null | undefined,
  scope: AgentMoveJournalScope,
  handoffId: string,
  nowMs: number = Date.now(),
): void {
  if (!storage || !scope.originHash.trim() || !scope.userId.trim()) return;
  const remaining = readScopeRecords(storage, scope, nowMs).filter(
    (rec) => rec.handoffId !== handoffId,
  );
  writeScopeRecords(storage, scope, remaining);
}

export function clearAgentMoveJournalForAccount(
  storage: AgentMoveStorage | null | undefined,
  originHash: string,
  userId: string,
): void {
  if (!storage || !originHash.trim() || !userId.trim()) return;
  try {
    storage.removeItem(agentMoveJournalStorageKey({ originHash, userId }));
  } catch {
    // Ignore storage removal error.
  }
}

export function clearAllAgentMoveJournals(storage: AgentMoveStorage | null | undefined): void {
  if (!storage || typeof storage.key !== "function" || typeof storage.length !== "number") return;
  const keysToRemove: string[] = [];
  for (let i = 0; i < storage.length; i += 1) {
    const key = storage.key(i);
    if (key && key.startsWith(AGENT_MOVE_JOURNAL_KEY_PREFIX)) {
      keysToRemove.push(key);
    }
  }
  for (const key of keysToRemove) {
    try {
      storage.removeItem(key);
    } catch {
      // Ignore storage removal error.
    }
  }
}

export function isAgentMoveLaunchAuthExpired(
  launchAuthExpiresAt: string | null | undefined,
  nowMs: number = Date.now(),
): boolean {
  if (!launchAuthExpiresAt) return false;
  const parsed = Date.parse(launchAuthExpiresAt);
  if (!Number.isFinite(parsed)) return false;
  return nowMs >= parsed;
}
