/**
 * Bounded, account/device-scoped resumable journal and orchestration flow for launching
 * a host thread on a paired device and binding it to a workspace agent seat.
 *
 * Security & durability invariants:
 * - Zero `node:*` or `Buffer` dependencies (safe across Web, Electron Desktop, and Mobile).
 * - Persists a bounded operation record (max 16 entries per account+device, 24h TTL) BEFORE
 *   the very first mutation (`thread.launch`), with stable command IDs for every step:
 *   1. `thread.launch` (owner-signed device command -> returns single-use `launch_auth_token`)
 *   2. `create_agent_principal` (workspace-scoped cloud command)
 *   3. `bind_agent_thread` (account-scoped cloud command, `wake_thread_mode: "inbox"`, `inbound_policy: "owner_only"`)
 *   4. `binding.bind` (owner-signed device command verified against launch auth + live Engine + live Producer Ticket)
 * - Every `await` is strictly fenced on `pinned.isCurrent(workspaceId)`.
 * - Partial failure (especially cloud-bound / local-pending) leaves the record visible in the
 *   journal so the owner can either Resume (same command IDs) or explicitly Clean up via the
 *   existing owner-authorized `unbind_agent_thread` flow.
 * - Account sign-out / sign-out-all erases all journal entries for that account.
 */
import { channelMemberAddCommand } from "../../runtime/src/channel-access.ts";
import type { PinnedAccountContext } from "../../runtime/src/account-manager.ts";
import { webCryptoSessionProvider, type SessionCryptoProvider } from "./crypto.ts";
import type {
  BindLaunchedHostThreadOptions,
  HostLaunchWorkspaceStrategy,
  LaunchHostThreadOptions,
  LaunchHostThreadResult,
} from "./host-device-shell-store.ts";
import type { CommandAckResult } from "./relay-client.ts";
import { SessionClientError, type RuntimeMode } from "./types.ts";

export const REMOTE_AGENT_LAUNCH_KEY_PREFIX = "commonswarm:shell:v1:remote-launch:";
export const REMOTE_AGENT_LAUNCH_MAX_ENTRIES = 16;
export const REMOTE_AGENT_LAUNCH_TTL_MS = 24 * 60 * 60 * 1000;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type RemoteAgentLaunchStage =
  | "launching_thread"
  | "creating_seat"
  | "binding_cloud"
  | "binding_local"
  | "adding_channels"
  | "enrolling_wake";

export interface RemoteAgentLaunchStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
  key?(index: number): string | null;
  readonly length?: number;
}

export interface RemoteAgentLaunchRecord {
  readonly version: 1;
  readonly operationId: string;
  readonly userId: string;
  readonly workspaceId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly agentName: string;
  readonly projectId: string;
  readonly cwd: string | null;
  readonly workspaceStrategy: HostLaunchWorkspaceStrategy;
  readonly title: string | null;
  readonly prompt: string | null;
  readonly provider: string | null;
  readonly model: string | null;
  readonly runtimeMode: RuntimeMode | null;
  readonly launchOutcomeUnknown: boolean;
  readonly launchCommandId: string;
  readonly channelAdmitted?: boolean;
  readonly channelAdmissions: readonly { readonly channelId: string; readonly commandId: string }[];
  readonly seatCommandId: string;
  readonly bindCommandId: string;
  readonly localBindCommandId: string;
  readonly cleanupCommandId: string;
  readonly bindingId: string;
  readonly stage: RemoteAgentLaunchStage;
  readonly threadId: string | null;
  readonly launchAuthToken: string | null;
  readonly launchAuthExpiresAt: string | null;
  readonly resolvedCwd: string | null;
  readonly principalId: string | null;
  readonly bindingEpoch: number | null;
  readonly cloudBound: boolean;
  readonly lastError: string | null;
  readonly createdAtMs: number;
  readonly updatedAtMs: number;
}

export interface RemoteAgentLaunchCommandPort {
  command(
    pinned: PinnedAccountContext,
    input: {
      readonly commandId: string;
      readonly workspaceId: string;
      readonly scope?: "workspace" | "account";
      readonly command: Readonly<Record<string, unknown>>;
    },
  ): Promise<unknown>;
}

export interface RemoteAgentLaunchHostPort {
  launchThread(opts: LaunchHostThreadOptions): Promise<LaunchHostThreadResult>;
  confirmChannelWake?(scope: { bindingId: string; bindingEpoch: number; principalId: string; workspaceId: string }): Promise<CommandAckResult>;
  bindLaunchedThread(opts: BindLaunchedHostThreadOptions): Promise<CommandAckResult>;
}

export interface RemoteAgentLaunchScope {
  readonly originHash: string;
  readonly userId: string;
  readonly deviceId: string;
}

export interface StartOrResumeRemoteAgentLaunchInput {
  readonly storage: RemoteAgentLaunchStorage;
  readonly originHash: string;
  readonly pinned: PinnedAccountContext;
  readonly workspaceId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly hostPort: RemoteAgentLaunchHostPort;
  readonly commandPort: RemoteAgentLaunchCommandPort;
  readonly resumeOperationId?: string;
  readonly finishWithoutRemainingChannels?: boolean;
  readonly agentName?: string;
  readonly channelIds?: readonly string[];
  readonly projectId?: string;
  readonly cwd?: string | null;
  readonly workspaceStrategy?: HostLaunchWorkspaceStrategy;
  readonly title?: string | null;
  readonly prompt?: string | null;
  readonly provider?: string | null;
  readonly model?: string | null;
  readonly runtimeMode?: RuntimeMode | null;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly nowMs?: () => number;
}

export interface RemoteAgentLaunchResult {
  readonly operationId: string;
  readonly principalId: string;
  readonly agentName: string;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly threadId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
}

export interface CleanupAbandonedRemoteAgentLaunchInput {
  readonly storage: RemoteAgentLaunchStorage;
  readonly originHash: string;
  readonly pinned: PinnedAccountContext;
  readonly workspaceId: string;
  readonly deviceId: string;
  readonly operationId: string;
  readonly commandPort: RemoteAgentLaunchCommandPort;
  readonly nowMs?: () => number;
}

export interface CleanupAbandonedRemoteAgentLaunchResult {
  readonly operationId: string;
  readonly cloudUnbound: boolean;
  readonly alreadyClean: boolean;
}

export class MemoryRemoteAgentLaunchStorage implements RemoteAgentLaunchStorage {
  private readonly map = new Map<string, string>();

  get length(): number {
    return this.map.size;
  }

  key(index: number): string | null {
    const keys = [...this.map.keys()];
    return index >= 0 && index < keys.length ? (keys[index] ?? null) : null;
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

function normalizeScopePart(value: string): string {
  return encodeURIComponent(value.trim().toLowerCase());
}

export function remoteAgentLaunchStorageKey(scope: RemoteAgentLaunchScope): string {
  return (
    `${REMOTE_AGENT_LAUNCH_KEY_PREFIX}` +
    `${normalizeScopePart(scope.originHash)}:${normalizeScopePart(scope.userId)}:${normalizeScopePart(scope.deviceId)}`
  );
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function parseWorkspaceStrategy(raw: unknown): HostLaunchWorkspaceStrategy | null {
  const rec = asRecord(raw);
  if (!rec) return null;
  if (rec.type === "root") {
    return typeof rec.branch === "string" && rec.branch.trim().length > 0
      ? { type: "root", branch: rec.branch.trim() }
      : { type: "root" };
  }
  if (rec.type === "existing_worktree") {
    const worktreePath = typeof rec.worktreePath === "string" ? rec.worktreePath.trim() : "";
    if (!worktreePath) return null;
    return typeof rec.branch === "string" && rec.branch.trim().length > 0
      ? { type: "existing_worktree", worktreePath, branch: rec.branch.trim() }
      : { type: "existing_worktree", worktreePath };
  }
  if (rec.type === "worktree") {
    const baseRef = typeof rec.baseRef === "string" ? rec.baseRef.trim() : "";
    if (!baseRef) return null;
    const branch = typeof rec.branch === "string" && rec.branch.trim().length > 0 ? rec.branch.trim() : undefined;
    const startFromOrigin = typeof rec.startFromOrigin === "boolean" ? rec.startFromOrigin : undefined;
    let repositories: Array<{ readonly path: string }> | undefined;
    if (Array.isArray(rec.repositories)) {
      repositories = [];
      for (const item of rec.repositories) {
        const repoRec = asRecord(item);
        const path = repoRec && typeof repoRec.path === "string" ? repoRec.path.trim() : "";
        if (path) repositories.push({ path });
      }
      if (repositories.length === 0) repositories = undefined;
    }
    return {
      type: "worktree",
      baseRef,
      ...(branch ? { branch } : {}),
      ...(startFromOrigin !== undefined ? { startFromOrigin } : {}),
      ...(repositories ? { repositories } : {}),
    };
  }
  return null;
}

function isValidStage(value: unknown): value is RemoteAgentLaunchStage {
  return (
    value === "launching_thread" ||
    value === "creating_seat" ||
    value === "binding_cloud" ||
    value === "binding_local" ||
    value === "adding_channels" || value === "enrolling_wake"
  );
}

function parseStoredRecord(raw: unknown, expectedScope: RemoteAgentLaunchScope): RemoteAgentLaunchRecord | null {
  const rec = asRecord(raw);
  if (!rec || rec.version !== 1) return null;
  if (
    typeof rec.operationId !== "string" ||
    !UUID_RE.test(rec.operationId) ||
    typeof rec.userId !== "string" ||
    rec.userId.toLowerCase() !== expectedScope.userId.toLowerCase() ||
    typeof rec.workspaceId !== "string" ||
    !UUID_RE.test(rec.workspaceId) ||
    typeof rec.deviceId !== "string" ||
    rec.deviceId.toLowerCase() !== expectedScope.deviceId.toLowerCase() ||
    typeof rec.deviceGeneration !== "number" ||
    !Number.isSafeInteger(rec.deviceGeneration) ||
    rec.deviceGeneration < 1 ||
    typeof rec.agentName !== "string" ||
    rec.agentName.trim().length === 0 ||
    typeof rec.projectId !== "string" ||
    rec.projectId.trim().length === 0 ||
    typeof rec.launchCommandId !== "string" ||
    !UUID_RE.test(rec.launchCommandId) ||
    typeof rec.seatCommandId !== "string" ||
    !UUID_RE.test(rec.seatCommandId) ||
    typeof rec.bindCommandId !== "string" ||
    !UUID_RE.test(rec.bindCommandId) ||
    typeof rec.localBindCommandId !== "string" ||
    !UUID_RE.test(rec.localBindCommandId) ||
    typeof rec.cleanupCommandId !== "string" ||
    !UUID_RE.test(rec.cleanupCommandId) ||
    typeof rec.bindingId !== "string" ||
    !UUID_RE.test(rec.bindingId) ||
    !isValidStage(rec.stage) ||
    typeof rec.cloudBound !== "boolean" ||
    typeof rec.createdAtMs !== "number" ||
    !Number.isFinite(rec.createdAtMs) ||
    typeof rec.updatedAtMs !== "number" ||
    !Number.isFinite(rec.updatedAtMs)
  ) {
    return null;
  }
  const workspaceStrategy = parseWorkspaceStrategy(rec.workspaceStrategy);
  if (!workspaceStrategy) return null;

  const channelAdmissions: { channelId: string; commandId: string }[] = [];
  if (rec.channelAdmissions !== undefined) {
    if (!Array.isArray(rec.channelAdmissions)) return null;
    for (const entry of rec.channelAdmissions) {
      if (typeof entry?.channelId !== "string" || !UUID_RE.test(entry.channelId) ||
          typeof entry.commandId !== "string" || !UUID_RE.test(entry.commandId)) return null;
      channelAdmissions.push({ channelId: entry.channelId, commandId: entry.commandId });
    }
  }
  const optStr = (value: unknown): string | null =>
    typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
  const principalId = optStr(rec.principalId);
  if (principalId !== null && !UUID_RE.test(principalId)) return null;
  const bindingEpoch =
    typeof rec.bindingEpoch === "number" && Number.isSafeInteger(rec.bindingEpoch) && rec.bindingEpoch >= 1
      ? rec.bindingEpoch
      : null;

  return Object.freeze({
    version: 1,
    operationId: rec.operationId.toLowerCase(),
    userId: rec.userId.toLowerCase(),
    workspaceId: rec.workspaceId.toLowerCase(),
    deviceId: rec.deviceId.toLowerCase(),
    deviceGeneration: rec.deviceGeneration,
    agentName: rec.agentName.trim(),
    projectId: rec.projectId.trim(),
    cwd: optStr(rec.cwd),
    workspaceStrategy,
    title: optStr(rec.title),
    prompt: optStr(rec.prompt),
    provider: optStr(rec.provider),
    model: optStr(rec.model),
    runtimeMode:
      rec.runtimeMode === "approval-required" ||
      rec.runtimeMode === "auto-accept-edits" ||
      rec.runtimeMode === "auto" ||
      rec.runtimeMode === "full-access"
        ? rec.runtimeMode
        : null,
    // Older journals did not distinguish a rejected RPC from loss of its acknowledgement.
    launchOutcomeUnknown: typeof rec.launchOutcomeUnknown === "boolean" ? rec.launchOutcomeUnknown
      : !(typeof rec.lastError === "string" && /provider instance .+ is disabled for project/i.test(rec.lastError)),
    launchCommandId: rec.launchCommandId.toLowerCase(),
    ...(typeof rec.channelAdmitted === "boolean" ? { channelAdmitted: rec.channelAdmitted } : {}),
    channelAdmissions,
    seatCommandId: rec.seatCommandId.toLowerCase(),
    bindCommandId: rec.bindCommandId.toLowerCase(),
    localBindCommandId: rec.localBindCommandId.toLowerCase(),
    cleanupCommandId: rec.cleanupCommandId.toLowerCase(),
    bindingId: rec.bindingId.toLowerCase(),
    stage: rec.stage,
    threadId: optStr(rec.threadId),
    launchAuthToken: optStr(rec.launchAuthToken),
    launchAuthExpiresAt: optStr(rec.launchAuthExpiresAt),
    resolvedCwd: optStr(rec.resolvedCwd),
    principalId: principalId ? principalId.toLowerCase() : null,
    bindingEpoch,
    cloudBound: rec.cloudBound,
    lastError: optStr(rec.lastError),
    createdAtMs: rec.createdAtMs,
    updatedAtMs: rec.updatedAtMs,
  });
}

function pruneRecords(
  records: readonly RemoteAgentLaunchRecord[],
  nowMs: number,
): readonly RemoteAgentLaunchRecord[] {
  const cutoff = nowMs - REMOTE_AGENT_LAUNCH_TTL_MS;
  const fresh = records.filter((r) => r.updatedAtMs >= cutoff);
  fresh.sort((a, b) => b.updatedAtMs - a.updatedAtMs);
  return Object.freeze(fresh.slice(0, REMOTE_AGENT_LAUNCH_MAX_ENTRIES));
}

export function listRemoteAgentLaunchRecords(
  storage: RemoteAgentLaunchStorage | null | undefined,
  scope: RemoteAgentLaunchScope,
  options?: { readonly workspaceId?: string | null; readonly nowMs?: () => number },
): readonly RemoteAgentLaunchRecord[] {
  if (!storage) return Object.freeze([]);
  const now = (options?.nowMs ?? Date.now)();
  const key = remoteAgentLaunchStorageKey(scope);
  let raw: string | null = null;
  try {
    raw = storage.getItem(key);
  } catch {
    return Object.freeze([]);
  }
  if (!raw) return Object.freeze([]);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return Object.freeze([]);
  }
  const items = Array.isArray(parsed) ? parsed : [];
  const valid: RemoteAgentLaunchRecord[] = [];
  for (const item of items) {
    const rec = parseStoredRecord(item, scope);
    if (rec) valid.push(rec);
  }
  const pruned = pruneRecords(valid, now);
  if (pruned.length !== items.length) {
    saveScopeRecords(storage, scope, pruned);
  }
  const filterWs = options?.workspaceId?.trim().toLowerCase() ?? null;
  if (!filterWs) return pruned;
  return Object.freeze(pruned.filter((r) => r.workspaceId === filterWs));
}

function saveScopeRecords(
  storage: RemoteAgentLaunchStorage,
  scope: RemoteAgentLaunchScope,
  records: readonly RemoteAgentLaunchRecord[],
): void {
  const key = remoteAgentLaunchStorageKey(scope);
  try {
    if (records.length === 0) {
      storage.removeItem(key);
    } else {
      storage.setItem(key, JSON.stringify(records));
    }
  } catch {
    // Storage quota or private-mode restriction; caller still operates safely in memory.
  }
}

function upsertRemoteAgentLaunchRecord(
  storage: RemoteAgentLaunchStorage,
  scope: RemoteAgentLaunchScope,
  record: RemoteAgentLaunchRecord,
  nowMs: number,
): readonly RemoteAgentLaunchRecord[] {
  const existing = listRemoteAgentLaunchRecords(storage, scope, { nowMs: () => nowMs });
  const next = existing.filter((r) => r.operationId !== record.operationId);
  next.unshift(Object.freeze({ ...record, updatedAtMs: nowMs }));
  const pruned = pruneRecords(next, nowMs);
  saveScopeRecords(storage, scope, pruned);
  return pruned;
}

function deleteRemoteAgentLaunchRecord(
  storage: RemoteAgentLaunchStorage,
  scope: RemoteAgentLaunchScope,
  operationId: string,
  nowMs: number,
): void {
  const existing = listRemoteAgentLaunchRecords(storage, scope, { nowMs: () => nowMs });
  const next = existing.filter((r) => r.operationId !== operationId.toLowerCase());
  saveScopeRecords(storage, scope, next);
}

/**
 * Erase all persisted remote-agent launch operation records for one account (all devices).
 * Wire into account sign-out so no account-scoped launch tokens or operation metadata survive.
 */
export function clearRemoteAgentLaunchJournalForAccount(
  storage: RemoteAgentLaunchStorage | null | undefined,
  originHash: string,
  userId: string,
): void {
  if (!storage || typeof storage.length !== "number" || typeof storage.key !== "function") {
    return;
  }
  const prefix = `${REMOTE_AGENT_LAUNCH_KEY_PREFIX}${normalizeScopePart(originHash)}:${normalizeScopePart(userId)}:`;
  const toRemove: string[] = [];
  try {
    for (let i = 0; i < storage.length; i += 1) {
      const k = storage.key(i);
      if (k && k.startsWith(prefix)) {
        toRemove.push(k);
      }
    }
    for (const k of toRemove) {
      storage.removeItem(k);
    }
  } catch {
    // Ignore storage iteration failures.
  }
}

/** Erase all persisted remote-agent launch operation records across all accounts. */
export function clearAllRemoteAgentLaunchJournals(
  storage: RemoteAgentLaunchStorage | null | undefined,
): void {
  if (!storage || typeof storage.length !== "number" || typeof storage.key !== "function") {
    return;
  }
  const toRemove: string[] = [];
  try {
    for (let i = 0; i < storage.length; i += 1) {
      const k = storage.key(i);
      if (k && k.startsWith(REMOTE_AGENT_LAUNCH_KEY_PREFIX)) {
        toRemove.push(k);
      }
    }
    for (const k of toRemove) {
      storage.removeItem(k);
    }
  } catch {
    // Ignore storage iteration failures.
  }
}

export function describeRemoteAgentLaunchStage(record: RemoteAgentLaunchRecord): string {
  if (record.cloudBound && record.stage === "binding_local") {
    return "Cloud bound, host bind pending";
  }
  switch (record.stage) {
    case "launching_thread":
      return "Starting host thread";
    case "creating_seat":
      return "Creating agent seat";
    case "binding_cloud":
      return "Binding in cloud";
    case "enrolling_wake":
      return "Waiting for channel wake on the host";
    case "adding_channels":
      return "Adding agent to channels";
    case "binding_local":
      return "Finalizing host bind";
  }
}

function assertPinned(pinned: PinnedAccountContext, workspaceId: string): void {
  if (!pinned.isCurrent(workspaceId)) {
    throw new SessionClientError(
      "stale_context",
      "Account or workspace changed during agent launch.",
      409,
    );
  }
}

function errorText(err: unknown): string {
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message.trim();
  }
  return "Could not complete agent launch.";
}

function isAlreadyUnboundError(err: unknown): boolean {
  if (err instanceof SessionClientError) {
    if (err.httpStatus === 404 || err.code === "not_found") return true;
    const sc = (err.serverCode ?? "").toLowerCase();
    if (sc === "not_found" || sc === "binding_not_found" || sc === "already_unbound" || sc === "already_revoked") {
      return true;
    }
  }
  const rec = asRecord(err);
  const status = typeof rec?.status === "number" ? rec.status : typeof rec?.httpStatus === "number" ? rec.httpStatus : null;
  if (status === 404) return true;
  const code = typeof rec?.code === "string" ? rec.code.toLowerCase() : "";
  if (code === "not_found" || code === "binding_not_found" || code === "already_unbound" || code === "already_revoked") {
    return true;
  }
  const msg = err instanceof Error ? err.message.toLowerCase() : "";
  return msg.includes("not_found") || msg.includes("already_unbound") || msg.includes("already_revoked");
}

function sameStrategy(a: HostLaunchWorkspaceStrategy, b: HostLaunchWorkspaceStrategy): boolean {
  return JSON.stringify(parseWorkspaceStrategy(a)) === JSON.stringify(parseWorkspaceStrategy(b));
}

/**
 * Start a new remote agent launch OR resume an existing persisted operation with identical
 * stable command IDs across all 4 steps (`thread.launch` -> `create_agent_principal` ->
 * `bind_agent_thread` -> `binding.bind`).
 */
export async function executeOrResumeRemoteAgentLaunch(
  input: StartOrResumeRemoteAgentLaunchInput,
): Promise<RemoteAgentLaunchResult> {
  const nowFn = input.nowMs ?? Date.now;
  const cryptoProvider = input.cryptoProvider ?? webCryptoSessionProvider;
  const normalizedWorkspaceId = input.workspaceId.trim().toLowerCase();
  const normalizedDeviceId = input.deviceId.trim().toLowerCase();
  const normalizedUserId = input.pinned.userId.trim().toLowerCase();

  assertPinned(input.pinned, normalizedWorkspaceId);
  if (!UUID_RE.test(normalizedWorkspaceId) || !UUID_RE.test(normalizedDeviceId)) {
    throw new SessionClientError("invalid_request", "Valid workspaceId and deviceId are required.", 400);
  }
  if (!Number.isSafeInteger(input.deviceGeneration) || input.deviceGeneration < 1) {
    throw new SessionClientError("invalid_request", "Valid deviceGeneration is required.", 400);
  }

  const scope: RemoteAgentLaunchScope = {
    originHash: input.originHash,
    userId: normalizedUserId,
    deviceId: normalizedDeviceId,
  };

  const existingRecords = listRemoteAgentLaunchRecords(input.storage, scope, {
    workspaceId: normalizedWorkspaceId,
    nowMs: nowFn,
  });

  let record: RemoteAgentLaunchRecord | null = null;
  if (input.resumeOperationId) {
    const targetOpId = input.resumeOperationId.trim().toLowerCase();
    record = existingRecords.find((r) => r.operationId === targetOpId) ?? null;
    if (!record) {
      throw new SessionClientError("not_found", "Pending agent launch operation was not found.", 404);
    }
    if (record.deviceGeneration !== input.deviceGeneration) {
      throw new SessionClientError(
        "fenced",
        "Host device generation changed since this launch started. Clean up the pending operation and start a new one.",
        409,
      );
    }
  } else {
    const agentName = (input.agentName ?? "").trim();
    const projectId = (input.projectId ?? "").trim();
    if (!agentName) {
      throw new SessionClientError("invalid_request", "Agent name is required.", 400);
    }
    if (!projectId) {
      throw new SessionClientError("invalid_request", "Project is required.", 400);
    }
    const workspaceStrategy: HostLaunchWorkspaceStrategy = input.workspaceStrategy ?? { type: "root" };
    // Reuse an existing matching in-flight/incomplete record for the same target rather than duplicating.
    record =
      existingRecords.find(
        (r) =>
          r.workspaceId === normalizedWorkspaceId &&
          r.deviceGeneration === input.deviceGeneration &&
          r.agentName === agentName &&
          ((!r.threadId && !r.principalId && !r.cloudBound) ||
            (r.projectId === projectId && sameStrategy(r.workspaceStrategy, workspaceStrategy))),
      ) ?? null;

    const channelIds = [...new Set((input.channelIds ?? []).map((id) => id.trim().toLowerCase()))];
    if (channelIds.some((id) => !UUID_RE.test(id))) {
      throw new SessionClientError("invalid_request", "Select a valid workspace channel.", 400);
    }
    const params = {
      cwd: input.cwd?.trim() || null,
      title: input.title?.trim() || agentName,
      prompt: input.prompt?.trim() || null,
      provider: input.provider?.trim() || null,
      model: input.model?.trim() || null,
      runtimeMode: input.runtimeMode ?? null,
    };
    const newAdmissions = () => channelIds.map((channelId) => ({
      channelId,
      commandId: record?.channelAdmissions.find((entry) => entry.channelId === channelId)?.commandId ?? cryptoProvider.randomUuid().toLowerCase(),
    }));

    if (record && !record.threadId && !record.principalId && !record.cloudBound) {
      const launchChanged = record.projectId !== projectId || !sameStrategy(record.workspaceStrategy, workspaceStrategy) ||
        (Object.keys(params) as (keyof typeof params)[]).some((key) => params[key] !== record![key]);
      if (launchChanged && (!record.lastError || record.launchOutcomeUnknown)) {
        throw new SessionClientError("command_rejected", "The host has not confirmed the outcome of the previous launch. Resume it before changing its settings.", 409);
      }
      record = {
        ...record,
        projectId,
        workspaceStrategy,
        ...params,
        launchCommandId: launchChanged ? cryptoProvider.randomUuid().toLowerCase() : record.launchCommandId,
        channelAdmissions: newAdmissions(),
        lastError: null,
        updatedAtMs: nowFn(),
      };
      upsertRemoteAgentLaunchRecord(input.storage, scope, record, record.updatedAtMs);
    }
    if (!record) {
      const now = nowFn();
      record = Object.freeze({
        version: 1,
        operationId: cryptoProvider.randomUuid().toLowerCase(),
        userId: normalizedUserId,
        workspaceId: normalizedWorkspaceId,
        deviceId: normalizedDeviceId,
        deviceGeneration: input.deviceGeneration,
        agentName,
        projectId,
        workspaceStrategy,
        ...params,
        channelAdmissions: newAdmissions(),
        channelAdmitted: false,
        launchOutcomeUnknown: false,
        launchCommandId: cryptoProvider.randomUuid().toLowerCase(),
        seatCommandId: cryptoProvider.randomUuid().toLowerCase(),
        bindCommandId: cryptoProvider.randomUuid().toLowerCase(),
        localBindCommandId: cryptoProvider.randomUuid().toLowerCase(),
        cleanupCommandId: cryptoProvider.randomUuid().toLowerCase(),
        bindingId: cryptoProvider.randomUuid().toLowerCase(),
        stage: "launching_thread",
        threadId: null,
        launchAuthToken: null,
        launchAuthExpiresAt: null,
        resolvedCwd: null,
        principalId: null,
        bindingEpoch: null,
        cloudBound: false,
        lastError: null,
        createdAtMs: now,
        updatedAtMs: now,
      });
      // Persist BEFORE the very first mutation so restarts/unknown outcomes always resume the same command IDs.
      upsertRemoteAgentLaunchRecord(input.storage, scope, record, now);
    }
  }

  if (input.finishWithoutRemainingChannels && (
    !input.resumeOperationId || record.stage !== "adding_channels" || !record.threadId || !record.principalId || !record.cloudBound
  )) {
    throw new SessionClientError("invalid_request", "Only a bound agent waiting on channel membership can finish without channels.", 400);
  }
  const persistProgress = (patch: Partial<RemoteAgentLaunchRecord>): RemoteAgentLaunchRecord => {
    const next: RemoteAgentLaunchRecord = Object.freeze({
      ...record!,
      ...patch,
      updatedAtMs: nowFn(),
    });
    record = next;
    upsertRemoteAgentLaunchRecord(input.storage, scope, next, next.updatedAtMs);
    return next;
  };

  const recoveringUnknownLaunch = record.launchOutcomeUnknown;
  try {
    // Step 1: Launch host thread with stable `launchCommandId` (idempotent on Broker replay).
    if (!record.threadId || !record.launchAuthToken) {
      persistProgress({ stage: "launching_thread", launchOutcomeUnknown: true, lastError: null });
      const launchRes = await input.hostPort.launchThread({
        commandId: record.launchCommandId,
        projectId: record.projectId,
        ...(record.cwd ? { cwd: record.cwd } : {}),
        workspaceStrategy: record.workspaceStrategy,
        ...(record.title ? { title: record.title } : {}),
        ...(record.prompt ? { prompt: record.prompt } : {}),
        ...(record.provider ? { provider: record.provider } : {}),
        ...(record.model ? { model: record.model } : {}),
        ...(record.runtimeMode ? { runtimeMode: record.runtimeMode } : {}),
        autoSelect: false,
      });
      assertPinned(input.pinned, normalizedWorkspaceId);
      if (!launchRes.threadId || !launchRes.launchAuthToken) {
        throw new SessionClientError(
          "command_rejected",
          "Host did not return a bindable thread launch authorization. Update the host to the latest version and try again.",
          502,
        );
      }
      persistProgress({
        threadId: launchRes.threadId,
        launchOutcomeUnknown: false,
        launchAuthToken: launchRes.launchAuthToken,
        launchAuthExpiresAt: launchRes.launchAuthExpiresAt,
        resolvedCwd: launchRes.cwd ?? record.cwd,
        stage: "creating_seat",
        lastError: null,
      });
    }

    // Step 2: Create workspace agent principal seat with stable `seatCommandId`.
    if (!record.principalId) {
      persistProgress({ stage: "creating_seat", lastError: null });
      const seatRaw = await input.commandPort.command(input.pinned, {
        commandId: record.seatCommandId,
        workspaceId: normalizedWorkspaceId,
        scope: "workspace",
        command: {
          kind: "create_agent_principal",
          name: record.agentName,
        },
      });
      assertPinned(input.pinned, normalizedWorkspaceId);
      const seatBody = asRecord(seatRaw);
      const seatObj = asRecord(seatBody?.principal) ?? asRecord(seatBody?.agent) ?? seatBody;
      const principalId =
        (typeof seatObj?.principal_id === "string" && UUID_RE.test(seatObj.principal_id)
          ? seatObj.principal_id
          : typeof seatObj?.id === "string" && UUID_RE.test(seatObj.id)
            ? seatObj.id
            : ""
        ).toLowerCase();
      if (!principalId) {
        throw new SessionClientError(
          "command_rejected",
          "Cloud did not return a valid agent principal_id.",
          502,
        );
      }
      persistProgress({
        principalId,
        stage: "binding_cloud",
        lastError: null,
      });
    }

    // Step 3: Bind agent seat to this host device and launched thread in cloud with stable `bindCommandId`.
    if (!record.cloudBound) {
      persistProgress({ stage: "binding_cloud", lastError: null });
      const bindRaw = await input.commandPort.command(input.pinned, {
        commandId: record.bindCommandId,
        workspaceId: "account",
        scope: "account",
        command: {
          kind: "bind_agent_thread",
          binding_id: record.bindingId,
          principal_id: record.principalId,
          primary_workspace_id: normalizedWorkspaceId,
          device_id: normalizedDeviceId,
          device_generation: record.deviceGeneration,
          engine_env_id: "local",
          engine_project_id: record.projectId,
          engine_thread_id: record.threadId,
          wake_thread_mode: "inbox",
          inbound_policy: "owner_only",
        },
      });
      assertPinned(input.pinned, normalizedWorkspaceId);
      const bindBody = asRecord(bindRaw);
      const cloudBinding = asRecord(bindBody?.binding);
      const confirmedBindingId =
        typeof cloudBinding?.binding_id === "string" && UUID_RE.test(cloudBinding.binding_id)
          ? cloudBinding.binding_id.toLowerCase()
          : record.bindingId;
      const bindingEpoch =
        typeof cloudBinding?.binding_epoch === "number" &&
        Number.isSafeInteger(cloudBinding.binding_epoch) &&
        cloudBinding.binding_epoch >= 1
          ? cloudBinding.binding_epoch
          : 1;
      persistProgress({
        bindingId: confirmedBindingId,
        bindingEpoch,
        cloudBound: true,
        stage: "binding_local",
        lastError: null,
      });
    }

    // Step 4: Commit local binding on HostBroker with stable `localBindCommandId`.
    if (record.stage !== "adding_channels" && record.stage !== "enrolling_wake") {
      persistProgress({ stage: "binding_local", lastError: null });
      await input.hostPort.bindLaunchedThread({
        commandId: record.localBindCommandId,
        launchAuthToken: record.launchAuthToken!,
        bindingId: record.bindingId,
        bindingEpoch: record.bindingEpoch ?? 1,
        workspaceId: normalizedWorkspaceId,
        principalId: record.principalId!,
        engineEnvId: "local",
        engineProjectId: record.projectId,
        engineThreadId: record.threadId!,
        ...(record.provider ? { provider: record.provider } : {}),
        ...(record.resolvedCwd ? { workspaceRoot: record.resolvedCwd } : {}),
        inboundPolicy: "owner_only",
      });
      assertPinned(input.pinned, normalizedWorkspaceId);
      if (record.channelAdmissions.length) persistProgress({ stage: "adding_channels" });
    }
    for (const admission of input.finishWithoutRemainingChannels ? [] : record.channelAdmissions) {
      await input.commandPort.command(input.pinned, {
        commandId: admission.commandId,
        workspaceId: normalizedWorkspaceId,
        scope: "workspace",
        command: channelMemberAddCommand({
          channelId: admission.channelId,
          members: [{ kind: "agent", id: record.principalId! }],
        }),
      });
      assertPinned(input.pinned, normalizedWorkspaceId);
      persistProgress({ channelAdmitted: true, channelAdmissions: record.channelAdmissions.slice(1), lastError: null });
    }

    // Older journals stored only outstanding admissions. A resumed enrollment can also
    // outlive the last channel membership while the host is offline.
    if (record.stage === "enrolling_wake" || (record.stage === "adding_channels" && record.channelAdmitted === undefined)) {
      const state = asRecord(await input.commandPort.command(input.pinned, {
        commandId: cryptoProvider.randomUuid(), workspaceId: "account", scope: "account",
        command: { kind: "reconcile_channel_wake_policy", action: "inspect", binding_id: record.bindingId,
          binding_epoch: record.bindingEpoch, device_generation: record.deviceGeneration, device_id: normalizedDeviceId,
          workspace_id: normalizedWorkspaceId, principal_id: record.principalId, engine_env_id: "local",
          engine_project_id: record.projectId, engine_thread_id: record.threadId },
      }));
      assertPinned(input.pinned, normalizedWorkspaceId);
      if (typeof state?.admitted !== "boolean") throw new SessionClientError("command_rejected", "Could not verify channel membership.", 409);
      persistProgress({ channelAdmitted: state.admitted });
    }
    if (record.channelAdmitted) {
      persistProgress({ stage: "enrolling_wake", channelAdmissions: [], lastError: null });
      if (!input.hostPort.confirmChannelWake) {
        throw new SessionClientError("command_rejected", "Update the host to enable channel mentions.", 409);
      }
      await input.hostPort.confirmChannelWake({
        bindingId: record.bindingId, bindingEpoch: record.bindingEpoch!, principalId: record.principalId!,
        workspaceId: normalizedWorkspaceId,
      });
      assertPinned(input.pinned, normalizedWorkspaceId);
    }

    // Completed durably end-to-end: remove pending operation record.
    deleteRemoteAgentLaunchRecord(input.storage, scope, record.operationId, nowFn());

    return Object.freeze({
      operationId: record.operationId,
      principalId: record.principalId!,
      agentName: record.agentName,
      bindingId: record.bindingId,
      bindingEpoch: record.bindingEpoch ?? 1,
      threadId: record.threadId!,
      deviceId: normalizedDeviceId,
      deviceGeneration: record.deviceGeneration,
    });
  } catch (err) {
    // Only record lastError if still in the same account/workspace; never write stale errors after account switch.
    if (input.pinned.isCurrent(normalizedWorkspaceId)) {
      // An interrupted connection can hide an accepted launch. Preserve its command ID until reconciled.
      const rejected = err instanceof SessionClientError && (
        (!recoveringUnknownLaunch && err.code === "invalid_request") ||
        (err.code === "command_rejected" && (
          err.serverCode === "OrchestrationV2ThreadLaunchError" ||
          (!recoveringUnknownLaunch && err.httpStatus !== undefined && err.httpStatus < 500 &&
            err.serverCode !== "command_outcome_unknown" && err.serverCode !== "command_in_flight")
        ))
      );
      persistProgress({
        lastError: errorText(err),
        ...(record.stage === "launching_thread" && rejected ? { launchOutcomeUnknown: false } : {}),
      });
    }
    throw err;
  }
}

/**
 * Explicitly clean up an abandoned pending agent launch through the existing owner-authorized
 * `unbind_agent_thread` cloud flow when a cloud binding was created (or may have been created
 * during an unknown `binding_cloud` outcome), then remove the journal entry.
 */
export async function cleanupAbandonedRemoteAgentLaunch(
  input: CleanupAbandonedRemoteAgentLaunchInput,
): Promise<CleanupAbandonedRemoteAgentLaunchResult> {
  const nowFn = input.nowMs ?? Date.now;
  const normalizedWorkspaceId = input.workspaceId.trim().toLowerCase();
  const normalizedDeviceId = input.deviceId.trim().toLowerCase();
  const normalizedUserId = input.pinned.userId.trim().toLowerCase();
  const targetOpId = input.operationId.trim().toLowerCase();

  assertPinned(input.pinned, normalizedWorkspaceId);

  const scope: RemoteAgentLaunchScope = {
    originHash: input.originHash,
    userId: normalizedUserId,
    deviceId: normalizedDeviceId,
  };
  const existing = listRemoteAgentLaunchRecords(input.storage, scope, {
    workspaceId: normalizedWorkspaceId,
    nowMs: nowFn,
  });
  const record = existing.find((r) => r.operationId === targetOpId);
  if (!record) {
    return { operationId: targetOpId, cloudUnbound: false, alreadyClean: true };
  }

  let cloudUnbound = false;
  const mayHaveCloudBinding =
    record.cloudBound || (record.stage === "binding_cloud" && record.principalId !== null);

  if (mayHaveCloudBinding) {
    try {
      await input.commandPort.command(input.pinned, {
        commandId: record.cleanupCommandId,
        workspaceId: "account",
        scope: "account",
        command: {
          kind: "unbind_agent_thread",
          binding_id: record.bindingId,
          expected_binding_epoch: record.bindingEpoch ?? 1,
        },
      });
      assertPinned(input.pinned, normalizedWorkspaceId);
      cloudUnbound = true;
    } catch (err) {
      if (err instanceof SessionClientError && err.code === "stale_context") {
        throw err;
      }
      if (!isAlreadyUnboundError(err)) {
        if (input.pinned.isCurrent(normalizedWorkspaceId)) {
          upsertRemoteAgentLaunchRecord(
            input.storage,
            scope,
            Object.freeze({ ...record, lastError: errorText(err) }),
            nowFn(),
          );
        }
        throw err;
      }
    }
  }

  deleteRemoteAgentLaunchRecord(input.storage, scope, record.operationId, nowFn());
  return { operationId: record.operationId, cloudUnbound, alreadyClean: !cloudUnbound };
}
