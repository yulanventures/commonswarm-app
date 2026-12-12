import { readWakeInput } from "../cloud/wake-input.js";
import { AgentQuarantine } from "../cloud/agent-quarantine.js";
import type { Dirent } from "node:fs";
import { readdir } from "node:fs/promises";
import { isAbsolute, join } from "node:path";
import type { SignalRecord } from "../cloud/command-client.js";
import { listBrainRowsAsAgent } from "../cloud/brain-agent.js";
import { brainTopicSnapshots } from "../cloud/brain.js";
import { cloudTarget, type CloudTarget } from "../cloud/config.js";
import {
  DeliveryCommandClient,
  observationCommandId,
} from "../cloud/delivery.js";
import {
  canAckManagedDelivery,
  managedAckInput,
} from "../cloud/session-ack.js";
import {
  assertLocalSessionBinding,
  listSessionContextFiles,
  listSessionContexts,
  readSessionContext,
  sessionProofOf,
  type SessionContextDocument,
} from "../cloud/session-context.js";
import { verifiedLiveSessionContexts } from "../cloud/live-session-context.js";
import type { AgentSessionProof } from "../cloud/session-contract.js";
import { bindSessionProof } from "../cloud/session-proof.js";
import { reportSeenReactions, seenAckTargets } from "../cloud/agent-signal-receipts.js";
import {
  followHttpDetails,
  readAgentSignalDirectory,
  publicReplyThreadRoot,
  readAgentSignalPage,
  signalReachesAgent,
  type SignalDirectory,
} from "../cloud/signals.js";
import {
  deleteSecureJsonFile,
  readSecureJsonFile,
  readSecureJsonFileIfPresent,
  withFileLock,
  writeSecureJsonFile,
} from "../cloud/storage.js";
import {
  AGENT_CHECK_TIMEOUT_MS,
  HOST_HOOK_PROCESS_DEADLINE_MS,
  processDeadlineDelayMs,
} from "../cloud/agent-check-budget.js";
import { defaultListenerStateDirectory } from "./file-store.js";
import {
  BRAIN_DIGEST_RENDER_LIMIT,
  FileBrainDigestStore,
  renderBrainDigestSummary,
} from "./brain-digest.js";
import {
  MESSAGE_STATUS_BUDGET_MS,
  applyMessageStatusEvent,
  claudeToolLabel,
  setMessageStatusOptIn,
  type MessageStatusEvent,
} from "./message-status.js";
import {
  FilePendingMainQueue,
  type PendingMainEntry,
} from "./main-routing.js";
import {
  listenerPaths,
  queryListenerControl,
  readListenerStatus,
  readListenerStatusIfPresent,
  writeListenerStatus,
  type ListenerPaths,
  type ListenerStatus,
} from "./control.js";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const TOKEN_RE = /^swm_agt_[A-Za-z0-9_-]{43}$/;
const INSTANCE_KEY_RE = /^[0-9a-f]{64}$/;
const MAX_HOOK_CREDENTIAL_BYTES = 8 * 1024;
const MAX_HOOK_SURFACE_BYTES = 128 * 1024;
const MAX_GLOBAL_STATE_BYTES = 4 * 1024;
const LISTENER_CREDENTIAL_FILE = "listener-credential.json";
const RETIRED_HOOK_CREDENTIAL_FILE = "hook-credential.json";
const HOOK_SURFACE_FILE = "hook-surface.json";
const GLOBAL_STATE_FILE = "hook-check.json";
const HOOK_SURFACE_LOCK = "hook-surface";
const GLOBAL_STATE_LOCK = "hook-check";
const HOOK_LOCK_TIMEOUT_MS = 250;

/* `cswarm hook install claude` does not write a host timeout. Keep this check on
 * the receive-hook budget so both turn-check paths have the same internal bound. */
export const HOOK_CHECK_TIMEOUT_MS = AGENT_CHECK_TIMEOUT_MS;
/** Absolute process age at which the listener hook must stop. */
export const HOOK_PROCESS_DEADLINE_MS = HOST_HOOK_PROCESS_DEADLINE_MS;
export function hookProcessDeadlineDelayMs(): number {
  return processDeadlineDelayMs(HOOK_PROCESS_DEADLINE_MS);
}
export const HOOK_DEFAULT_COOLDOWN_SECONDS = 30;
export const HOOK_SURFACED_IDS_MAX = 1_024;
export const HOOK_BODY_PREVIEW_CHARS = 1_000;
export const HOOK_BODY_PREVIEW_CHARS_MIN = 240;
export const HOOK_BODY_PREVIEW_CHARS_NONE = 0;
export const HOOK_BODY_PREVIEW_TIERS = [
  HOOK_BODY_PREVIEW_CHARS,
  HOOK_BODY_PREVIEW_CHARS_MIN,
  HOOK_BODY_PREVIEW_CHARS_NONE,
] as const;
/* UTF-8 bytes of rendered signal blocks per check. MAX_HOOK_SURFACE_BYTES above
 * caps the hook-surface.json STATE FILE read, not stdout; before 2026-09-06 no
 * bound applied to rendered text at all. Same value, separate meaning. */
export const HOOK_RENDER_BUDGET_BYTES = 128 * 1024;
export const HOOK_FULL_TEXT_COMMAND = "cswarm inbox";
export const HOOK_MULTI_PRINCIPAL_GUIDANCE =
  "This host runs multiple agents. The CommonSwarm hook needs --principal-id. " +
  "Reinstall it for this agent: cswarm hook install claude --principal-id <uuid> --write";

export interface ListenerCredentialState {
  version: 1;
  profileId: string;
  targetUrl: string;
  anonKey: string;
  workspaceId: string;
  principalId: string;
  credential: string;
  updatedAt: string;
}

interface HookSurfaceFile {
  version: 1;
  surfacedSignalIds: string[];
  reportedDroppedCount: number;
  credentialFailureReported: boolean;
}

interface HookGlobalState {
  version: 1;
  lastCheckAt: number;
}

export interface HookCheckOptions {
  stateDirectory?: string;
  principalIds?: readonly string[];
  cooldownSeconds?: number;
  now?: () => number;
  fetcher?: typeof fetch;
  write?: (output: string) => void | Promise<void>;
  isListenerLive?: (context: {
    paths: ListenerPaths;
    status: ListenerStatus;
  }) => boolean | Promise<boolean>;
  /**
   * The host conversation this hook process runs inside, as the host itself
   * reported it (Claude Code passes `session_id` on the hook's stdin). Absent
   * means the host did not prove the conversation: a managed principal then
   * fails closed to manual and marks nothing observed.
   */
  hostSessionId?: string;
  /**
   * Opt-in message status (`hook install claude --message-status`): after surfacing a queued message,
   * mark the agent Working on it. Runs beside the observation writes, inside its own budget.
   */
  messageStatus?: boolean;
}

function exactKeys(row: Record<string, unknown>, keys: readonly string[]): boolean {
  const expected = new Set(keys);
  return Object.keys(row).length === expected.size &&
    Object.keys(row).every((key) => expected.has(key));
}

function hasRequiredKeys(
  row: Record<string, unknown>,
  keys: readonly string[],
): boolean {
  return keys.every((key) => Object.hasOwn(row, key));
}

const LISTENER_CREDENTIAL_KEYS = [
  "version",
  "profileId",
  "targetUrl",
  "anonKey",
  "workspaceId",
  "principalId",
  "credential",
  "updatedAt",
] as const;
const HOOK_SURFACE_KEYS = new Set([
  "version",
  "surfacedSignalIds",
  "reportedDroppedCount",
  "credentialFailureReported",
]);

function parseListenerCredential(
  raw: string,
  rejectUnknownKeys = false,
): ListenerCredentialState {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new Error("stored listener hook credential is malformed");
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("stored listener hook credential is malformed");
  }
  const row = value as Record<string, unknown>;
  if (
    !(rejectUnknownKeys
      ? exactKeys(row, LISTENER_CREDENTIAL_KEYS)
      : hasRequiredKeys(row, LISTENER_CREDENTIAL_KEYS)) ||
    row.version !== 1 ||
    typeof row.profileId !== "string" || !/^[0-9a-f]{24}$/.test(row.profileId) ||
    typeof row.targetUrl !== "string" ||
    typeof row.anonKey !== "string" || row.anonKey.length < 1 || row.anonKey.length > 4_096 ||
    typeof row.workspaceId !== "string" || !UUID_RE.test(row.workspaceId) ||
    typeof row.principalId !== "string" || !UUID_RE.test(row.principalId) ||
    typeof row.credential !== "string" || !TOKEN_RE.test(row.credential) ||
    typeof row.updatedAt !== "string" || !Number.isFinite(Date.parse(row.updatedAt))
  ) {
    throw new Error("stored listener hook credential is malformed");
  }
  const target = cloudTarget(row.targetUrl, row.anonKey);
  if (target.profileId !== row.profileId) {
    throw new Error("stored listener hook credential target does not match its profile");
  }
  return {
    version: 1,
    profileId: row.profileId,
    targetUrl: target.url,
    anonKey: target.anonKey,
    workspaceId: row.workspaceId.toLowerCase(),
    principalId: row.principalId.toLowerCase(),
    credential: row.credential,
    updatedAt: row.updatedAt,
  };
}

export async function writeListenerCredentialState(
  instanceDirectory: string,
  input: {
    target: CloudTarget;
    workspaceId: string;
    principalId: string;
    credential: string;
    now?: number;
  },
): Promise<void> {
  if (!isAbsolute(instanceDirectory)) {
    throw new Error("listener hook state directory must be absolute");
  }
  const record = parseListenerCredential(JSON.stringify({
    version: 1,
    profileId: input.target.profileId,
    targetUrl: input.target.url,
    anonKey: input.target.anonKey,
    workspaceId: input.workspaceId,
    principalId: input.principalId,
    credential: input.credential,
    updatedAt: new Date(input.now ?? Date.now()).toISOString(),
  }), true);
  await writeSecureJsonFile(
    join(instanceDirectory, LISTENER_CREDENTIAL_FILE),
    JSON.stringify(record),
  );
  await deleteSecureJsonFile(
    join(instanceDirectory, RETIRED_HOOK_CREDENTIAL_FILE),
  ).catch(() => undefined);
}

export async function readListenerCredentialState(
  instanceDirectory: string,
): Promise<ListenerCredentialState | null> {
  const raw = await readSecureJsonFile(
    join(instanceDirectory, LISTENER_CREDENTIAL_FILE),
    MAX_HOOK_CREDENTIAL_BYTES,
  );
  return raw === null ? null : parseListenerCredential(raw);
}

function parseSurface(raw: string, rejectUnknownKeys = false): HookSurfaceFile {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new Error("stored listener hook surface state is malformed");
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("stored listener hook surface state is malformed");
  }
  const row = value as Record<string, unknown>;
  if (
    (rejectUnknownKeys && Object.keys(row).some((key) => !HOOK_SURFACE_KEYS.has(key))) ||
    row.version !== 1 || !Array.isArray(row.surfacedSignalIds) ||
    row.surfacedSignalIds.length > HOOK_SURFACED_IDS_MAX ||
    row.surfacedSignalIds.some((id) => typeof id !== "string" || !UUID_RE.test(id)) ||
    !(row.reportedDroppedCount === undefined ||
      (typeof row.reportedDroppedCount === "number" &&
        Number.isSafeInteger(row.reportedDroppedCount) && row.reportedDroppedCount >= 0)) ||
    !(row.credentialFailureReported === undefined ||
      typeof row.credentialFailureReported === "boolean")
  ) {
    throw new Error("stored listener hook surface state is malformed");
  }
  const ids = row.surfacedSignalIds.map((id) => String(id).toLowerCase());
  if (new Set(ids).size !== ids.length) {
    throw new Error("stored listener hook surface state repeats a signal");
  }
  return {
    version: 1,
    surfacedSignalIds: ids,
    reportedDroppedCount: typeof row.reportedDroppedCount === "number"
      ? row.reportedDroppedCount
      : 0,
    credentialFailureReported: row.credentialFailureReported === true,
  };
}

export interface HookSurfaceStage<T> {
  unseen: T[];
  droppedSinceLastCheck: number;
  credentialFailureReported: boolean;
}

export interface HookSurfaceEvidence {
  exists: boolean;
  surfacedSignalIds: readonly string[];
}

export class FileHookSurfaceStore {
  private readonly path: string;

  constructor(private readonly instanceDirectory: string) {
    if (!isAbsolute(instanceDirectory)) {
      throw new Error("listener hook surface directory must be absolute");
    }
    this.path = join(instanceDirectory, HOOK_SURFACE_FILE);
  }

  async previewUnseen<T extends { signalId: string }>(items: readonly T[]): Promise<T[]> {
    const raw = await readSecureJsonFileIfPresent(this.path, MAX_HOOK_SURFACE_BYTES);
    const seen = new Set(raw === null ? [] : parseSurface(raw).surfacedSignalIds);
    const unseen: T[] = [];
    for (const item of items) {
      const signalId = item.signalId.toLowerCase();
      if (!UUID_RE.test(signalId) || seen.has(signalId)) continue;
      seen.add(signalId);
      unseen.push(item);
    }
    return unseen;
  }

  async evidence(): Promise<HookSurfaceEvidence> {
    return await withFileLock(this.instanceDirectory, HOOK_SURFACE_LOCK, async () => {
      const raw = await readSecureJsonFile(this.path, MAX_HOOK_SURFACE_BYTES);
      if (raw === null) return { exists: false, surfacedSignalIds: [] };
      const state = parseSurface(raw);
      return {
        exists: true,
        surfacedSignalIds: state.surfacedSignalIds,
      };
    }, { timeoutMs: HOOK_LOCK_TIMEOUT_MS });
  }

  async stage<T extends { signalId: string }>(
    items: readonly T[],
    droppedCount: number,
  ): Promise<HookSurfaceStage<T>> {
    return await withFileLock(this.instanceDirectory, HOOK_SURFACE_LOCK, async () => {
      const raw = await readSecureJsonFile(this.path, MAX_HOOK_SURFACE_BYTES);
      const state = raw === null
        ? {
          version: 1 as const,
          surfacedSignalIds: [],
          reportedDroppedCount: 0,
          credentialFailureReported: false,
        }
        : parseSurface(raw);
      const seen = new Set(state.surfacedSignalIds);
      const unseen: T[] = [];
      for (const item of items) {
        const signalId = item.signalId.toLowerCase();
        if (!UUID_RE.test(signalId) || seen.has(signalId)) continue;
        seen.add(signalId);
        unseen.push(item);
      }
      return {
        unseen,
        droppedSinceLastCheck: droppedCount < state.reportedDroppedCount
          ? droppedCount
          : droppedCount - state.reportedDroppedCount,
        credentialFailureReported: state.credentialFailureReported,
      };
    }, { timeoutMs: HOOK_LOCK_TIMEOUT_MS });
  }

  async commit(options: {
    signalIds?: readonly string[];
    droppedCount?: number;
    credentialFailureReported?: boolean;
  }): Promise<void> {
    await withFileLock(this.instanceDirectory, HOOK_SURFACE_LOCK, async () => {
      const raw = await readSecureJsonFile(this.path, MAX_HOOK_SURFACE_BYTES);
      const state = raw === null
        ? {
          version: 1 as const,
          surfacedSignalIds: [],
          reportedDroppedCount: 0,
          credentialFailureReported: false,
        }
        : parseSurface(raw);
      const seen = new Set(state.surfacedSignalIds);
      for (const signalId of options.signalIds ?? []) {
        const checked = signalId.toLowerCase();
        if (UUID_RE.test(checked)) seen.add(checked);
      }
      await writeSecureJsonFile(
        this.path,
        JSON.stringify(parseSurface(JSON.stringify({
          version: 1,
          surfacedSignalIds: [...seen].slice(-HOOK_SURFACED_IDS_MAX),
          reportedDroppedCount: options.droppedCount ?? state.reportedDroppedCount,
          credentialFailureReported: options.credentialFailureReported ??
            state.credentialFailureReported,
        }), true)),
      );
    }, { timeoutMs: HOOK_LOCK_TIMEOUT_MS });
  }

  async claimUnseen<T extends { signalId: string }>(items: readonly T[]): Promise<T[]> {
    const staged = await this.stage(items, 0);
    if (staged.unseen.length > 0) {
      await this.commit({ signalIds: staged.unseen.map((item) => item.signalId) });
    }
    return staged.unseen;
  }
}

function parseGlobalState(raw: string): HookGlobalState {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new Error("stored hook cooldown state is malformed");
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("stored hook cooldown state is malformed");
  }
  const row = value as Record<string, unknown>;
  if (
    !hasRequiredKeys(row, ["version", "lastCheckAt"]) || row.version !== 1 ||
    typeof row.lastCheckAt !== "number" || !Number.isSafeInteger(row.lastCheckAt) ||
    row.lastCheckAt < 0
  ) {
    throw new Error("stored hook cooldown state is malformed");
  }
  return { version: 1, lastCheckAt: row.lastCheckAt };
}

async function reserveCheck(
  stateDirectory: string,
  cooldownMs: number,
  now: number,
): Promise<boolean> {
  return await withFileLock(stateDirectory, GLOBAL_STATE_LOCK, async () => {
    const path = join(stateDirectory, GLOBAL_STATE_FILE);
    const raw = await readSecureJsonFile(path, MAX_GLOBAL_STATE_BYTES);
    const previous = raw === null ? null : parseGlobalState(raw);
    if (previous !== null && now - previous.lastCheckAt < cooldownMs) return false;
    await writeSecureJsonFile(path, JSON.stringify({ version: 1, lastCheckAt: now }));
    return true;
  }, { timeoutMs: HOOK_LOCK_TIMEOUT_MS });
}

interface ListenerHookContext {
  instanceDirectory: string;
  paths: ListenerPaths | null;
  status: ListenerStatus | null;
  listenerLive: boolean | null;
  credential: ListenerCredentialState | null;
  credentialReadFailed: boolean;
}

interface StoredStatusContext {
  instanceDirectory: string;
  paths: ListenerPaths;
  status: ListenerStatus;
}

interface HookContextDiscovery {
  contexts: ListenerHookContext[];
  requiresPrincipalScope: boolean;
}

function processIsAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

async function statusContext(
  stateDirectory: string,
  key: string,
  instanceDirectory: string,
): Promise<{ paths: ListenerPaths; status: ListenerStatus } | null> {
  const provisional: ListenerPaths = {
    key,
    instanceDirectory,
    statusPath: join(instanceDirectory, "status.json"),
    logPath: join(instanceDirectory, "events.ndjson"),
    socketPath: "",
  };
  const status = await readListenerStatus(provisional).catch(() => null);
  if (status === null) return null;
  const paths = listenerPaths({
    profileId: status.profileId,
    workspaceId: status.workspaceId,
    principalId: status.principalId,
    stateDirectory,
  });
  if (paths.key !== key || paths.instanceDirectory !== instanceDirectory) return null;
  return { paths, status };
}

async function listenerIsLive(context: {
  paths: ListenerPaths;
  status: ListenerStatus;
}): Promise<boolean> {
  if (
    context.status.state === "stopped" ||
    context.status.state === "failed" ||
    !processIsAlive(context.status.pid)
  ) {
    return false;
  }
  try {
    await queryListenerControl(context.paths, "status", 250);
    return true;
  } catch {
    return false;
  }
}

async function discoverStoredStatusContexts(
  stateDirectory: string,
): Promise<StoredStatusContext[]> {
  let entries: Dirent<string>[];
  try {
    entries = await readdir(stateDirectory, { withFileTypes: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw error;
  }
  const contexts: StoredStatusContext[] = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || !INSTANCE_KEY_RE.test(entry.name)) continue;
    const instanceDirectory = join(stateDirectory, entry.name);
    const storedStatus = await statusContext(
      stateDirectory,
      entry.name,
      instanceDirectory,
    );
    if (storedStatus !== null) {
      contexts.push({
        instanceDirectory,
        paths: storedStatus.paths,
        status: storedStatus.status,
      });
    }
  }
  return contexts;
}

export async function discoverListenerHookPrincipalIds(
  stateDirectory = defaultListenerStateDirectory(),
): Promise<string[]> {
  if (!isAbsolute(stateDirectory)) return [];
  const stored = await discoverStoredStatusContexts(stateDirectory);
  return [...new Set(stored.map((context) => context.status.principalId))].sort();
}

async function discoverContexts(
  stateDirectory: string,
  principalIds: readonly string[] | undefined,
  isListenerLive: NonNullable<HookCheckOptions["isListenerLive"]> = listenerIsLive,
): Promise<HookContextDiscovery> {
  const storedContexts = await discoverStoredStatusContexts(stateDirectory);
  const availablePrincipals = new Set(
    storedContexts.map((context) => context.status.principalId),
  );
  let selectedPrincipals: Set<string>;
  if (principalIds === undefined) {
    if (availablePrincipals.size > 1) {
      return { contexts: [], requiresPrincipalScope: true };
    }
    selectedPrincipals = availablePrincipals;
  } else {
    if (principalIds.some((principalId) => !UUID_RE.test(principalId))) {
      return { contexts: [], requiresPrincipalScope: false };
    }
    selectedPrincipals = new Set(principalIds.map((principalId) => principalId.toLowerCase()));
  }
  const contexts: ListenerHookContext[] = [];
  for (const storedStatus of storedContexts) {
    if (!selectedPrincipals.has(storedStatus.status.principalId)) continue;
    const statusIsLive = await isListenerLive(storedStatus);
    if (statusIsLive === false) {
      contexts.push({
        instanceDirectory: storedStatus.instanceDirectory,
        paths: storedStatus.paths,
        status: storedStatus.status,
        listenerLive: false,
        credential: null,
        credentialReadFailed: false,
      });
      continue;
    }
    await deleteSecureJsonFile(
      join(storedStatus.instanceDirectory, RETIRED_HOOK_CREDENTIAL_FILE),
    ).catch(() => undefined);
    try {
      const credential = await readListenerCredentialState(storedStatus.instanceDirectory);
      contexts.push({
        instanceDirectory: storedStatus.instanceDirectory,
        paths: storedStatus.paths,
        status: storedStatus.status,
        listenerLive: statusIsLive,
        credential,
        credentialReadFailed: credential === null,
      });
    } catch {
      contexts.push({
        instanceDirectory: storedStatus.instanceDirectory,
        paths: storedStatus.paths,
        status: storedStatus.status,
        listenerLive: statusIsLive,
        credential: null,
        credentialReadFailed: true,
      });
    }
  }
  return { contexts, requiresPrincipalScope: false };
}

type SurfaceItem = PendingMainEntry;

function entryFromSignal(
  signal: SignalRecord,
  principalId: string,
  directory: SignalDirectory | null,
  now: number,
): SurfaceItem {
  const senderName = signal.from_kind === "agent"
    ? directory?.agents.find((agent) => agent.principal_id === signal.from)?.name ?? null
    : directory?.members.find((member) => member.user_id === signal.from)?.display_name ?? null;
  return {
    signalId: signal.id,
    workspaceId: signal.workspace_id,
    principalId,
    fromId: signal.from,
    fromKind: signal.from_kind,
    ...(signal.kind === "ask" || signal.kind === "note" ? { kind: signal.kind } : {}),
    senderName,
    body: signal.body,
    ...((signal.attachments?.length ?? 0) > 0
      ? { attachmentCount: signal.attachments!.length }
      : {}),
    createdAt: signal.created_at,
    queuedAt: new Date(now).toISOString(),
    ...(signal.reaction !== undefined
      ? { reactedTo: signal.reaction.signal_id }
      : publicReplyThreadRoot(signal) === null ? {} : { replyThreadRootId: publicReplyThreadRoot(signal)! }),
    ...(signal.channel_visibility === "open" || signal.channel_visibility === "private"
      ? { channelVisibility: signal.channel_visibility }
      : {}),
  };
}

export type HookPreviewCap = (typeof HOOK_BODY_PREVIEW_TIERS)[number];

/* The preview shows the first `cap` characters (UTF-16 units, the unit of
 * String.length) of the line-ending-normalised body, then an ellipsis, then a
 * suffix whose N is the count NOT shown, so "first 1,000 plus N more" is exact.
 * The suffix sits outside the JSON quotes: it is ours, not the sender's. */
function preview(value: string, cap: HookPreviewCap): string {
  const text = value.replaceAll("\r\n", "\n").replaceAll("\r", "\n");
  if (text.length <= cap) return JSON.stringify(text);
  const hidden = text.length - cap;
  return `${JSON.stringify(`${text.slice(0, cap)}…`)} ${hookPreviewSuffix(hidden)}`;
}

export function hookPreviewSuffix(hiddenChars: number): string {
  return `[… ${hiddenChars} more chars — ${HOOK_FULL_TEXT_COMMAND}]`;
}

/** Render untrusted teammate text only inside JSON quotes in a CommonSwarm block. */
export function renderHookSignal(
  item: SurfaceItem,
  cap: HookPreviewCap = HOOK_BODY_PREVIEW_CHARS,
): string {
  const sender = item.senderName === null ? item.fromId : item.senderName;
  const senderKind = item.fromKind === "user" ? "teammate" : "agent";
  const readableWhere = item.channelVisibility === "private"
    ? "members of that private channel can read"
    : "everyone in the workspace can read";
  const intent = item.reactedTo !== undefined
    ? "reacted to your message:"
    : item.replyThreadRootId !== undefined
    ? `mentioned you in a message ${readableWhere}:`
    : item.kind === "ask"
    ? "is asking you:"
    : item.kind === "note"
    ? "sent you a note:"
    : "sent you a message:";
  /* A message the channel/workspace audience can read is answered in its thread, and the line
   * says who can read that thread so the agent knows its answer is not a 1:1 DM before writing.
   * The same line names the private way, which a mentioned agent may still use. */
  const optional = item.kind === "note" ? " (optional)" : "";
  const replyLine = item.reactedTo !== undefined
    ? `reply (optional), in your message's thread: cswarm reply ${item.reactedTo} "<answer>" --thread --workspace-id ${item.workspaceId}`
    : item.replyThreadRootId === undefined
    ? `reply${optional}: cswarm reply ${item.signalId} "<answer>" --workspace-id ${item.workspaceId}`
    : `reply in the thread${optional}, where ${readableWhere} it: cswarm reply ${item.replyThreadRootId} "<answer>" --thread --workspace-id ${item.workspaceId} (to answer only the author: cswarm reply ${item.signalId} "<answer>" --private --workspace-id ${item.workspaceId})`;
  const header = `[CommonSwarm] ${senderKind} ${JSON.stringify(sender)} ${intent}`;
  if (cap === HOOK_BODY_PREVIEW_CHARS_NONE) return [header, replyLine].join("\n");
  return [
    header,
    preview(item.body, cap),
    ...(item.attachmentCount === undefined
      ? []
      : [`Attachments: ${item.attachmentCount}. Run ${HOOK_FULL_TEXT_COMMAND} to see names and exact retrieval commands.`]),
    replyLine,
  ].join("\n");
}

const HOOK_BLOCK_SEPARATOR = "\n\n";

/* Render a page of signals in arrival order under one UTF-8 byte budget. Each
 * item is tried at the current tier; when the surface so far, plus that block,
 * plus the two-line floor of every LATER item would exceed the budget, the tier
 * drops for it and for every later item. Reserving the floor is what makes the
 * bound hold: without it the last items would still add their two lines after
 * the budget was spent. Nothing is dropped. The bound is therefore exact
 * whenever the floors alone fit (100 items are about 15 KB); if they do not,
 * every item renders at the floor and the overflow is the floors' own size.
 * Other blocks the hook emits (stranded queue, drop counts, credential
 * warnings, the brain digest) are outside this budget. */
export function renderHookSignals(
  items: readonly SurfaceItem[],
  budgetBytes: number = HOOK_RENDER_BUDGET_BYTES,
): { blocks: string[]; caps: HookPreviewCap[] } {
  const separator = HOOK_BLOCK_SEPARATOR.length;
  const floors = items.map((item) =>
    Buffer.byteLength(renderHookSignal(item, HOOK_BODY_PREVIEW_CHARS_NONE), "utf8") + separator
  );
  const reserveAfter: number[] = new Array(items.length).fill(0);
  for (let index = items.length - 2; index >= 0; index -= 1) {
    reserveAfter[index] = reserveAfter[index + 1]! + floors[index + 1]!;
  }
  const blocks: string[] = [];
  const caps: HookPreviewCap[] = [];
  let tier = 0;
  let bytes = 0;
  items.forEach((item, index) => {
    const costAt = (cap: HookPreviewCap): { block: string; cost: number } => {
      const block = renderHookSignal(item, cap);
      return {
        block,
        cost: Buffer.byteLength(block, "utf8") + (index === 0 ? 0 : separator),
      };
    };
    let candidate = costAt(HOOK_BODY_PREVIEW_TIERS[tier]!);
    while (
      bytes + candidate.cost + reserveAfter[index]! > budgetBytes &&
      tier < HOOK_BODY_PREVIEW_TIERS.length - 1
    ) {
      tier += 1;
      candidate = costAt(HOOK_BODY_PREVIEW_TIERS[tier]!);
    }
    blocks.push(candidate.block);
    caps.push(HOOK_BODY_PREVIEW_TIERS[tier]!);
    bytes += candidate.cost;
  });
  return { blocks, caps };
}

export function listenerRestartCommand(status: ListenerStatus): string {
  return [
    "cswarm listen start",
    "--agent-token-stdin",
    `--workspace-id ${status.workspaceId}`,
    `--provider ${status.provider}`,
    ...(status.permissionMode ? [`--permissions ${status.permissionMode}`] : []),
    "--route main",
  ].join(" ");
}

function renderStrandedQueue(context: ListenerHookContext, count: number): string {
  const status = context.status!;
  const noun = count === 1 ? "message" : "messages";
  const verb = count === 1 ? "was" : "were";
  return `[CommonSwarm] ${count} ${noun} ${verb} waiting for agent ${status.principalId} ` +
    `in listener ${status.instanceId}, but that listener is no longer running. ` +
    "Restart it by piping the same agent credential into: " +
    listenerRestartCommand(status);
}

async function inboxItems(
  context: ListenerHookContext,
  options: { fetcher?: typeof fetch; signal: AbortSignal; deadlineMs: number; now: () => number },
): Promise<{ items: SurfaceItem[]; seen: string[] }> {
  const stored = context.credential!;
  const target = cloudTarget(stored.targetUrl, stored.anonKey);
  const readOptions = {
    ...(options.fetcher ? { fetcher: options.fetcher } : {}),
    signal: options.signal,
    deadlineMs: options.deadlineMs,
    now: options.now,
  };
  const page = await readAgentSignalPage(
    target,
    { kind: "agent", token: stored.credential },
    {
      workspaceId: stored.workspaceId,
      inbox: true,
      ascending: false,
      limit: 100,
      includeStale: false,
    },
    readOptions,
    { quarantineInvalidRelation: true, tolerateMalformedRows: true, maxMalformedRows: 3 },
  );
  const candidatesForAgent = page.signals.filter((signal) =>
    (signal.kind === "ask" || signal.kind === "note") &&
    signal.workspace_id === stored.workspaceId &&
    signalReachesAgent(signal, stored.principalId)
  );
  const quarantine = new AgentQuarantine(target.profileId, stored.workspaceId, stored.principalId);
  const directed: SignalRecord[] = [];
  for (const row of candidatesForAgent) {
    if (await quarantine.admit(row)) directed.push(row);
  }
  if (directed.length === 0) return { items: [], seen: [] };
  // Which of these get 👀 once surfaced. Decided here, where the full rows still are; unbounded,
  // because only the ones this hook prints are marked (reportSeenReactions bounds those).
  const seen = seenAckTargets(directed, stored.principalId, Number.POSITIVE_INFINITY);
  let directory: SignalDirectory | null = null;
  try {
    directory = await readAgentSignalDirectory(
      target,
      stored.credential,
      stored.workspaceId,
      readOptions,
    );
  } catch {
    directory = null;
  }
  const candidates = directed
    .map((signal) => entryFromSignal(signal, stored.principalId, directory, options.now()))
    .sort((left, right) => Date.parse(left.createdAt) - Date.parse(right.createdAt));
  return { items: candidates, seen };
}

function renderDroppedAsks(count: number): string {
  return `${count} routed asks were dropped from the overflow queue; ` +
    "check cswarm inbox. The signals remain in the inbox.";
}

const CREDENTIAL_READ_WARNING =
  "CommonSwarm could not read the configured listener credential safely. The hook is not checking routed asks. " +
  "Restart the listener with a fresh credential; any credential state file must be mode 0600. Then run cswarm listen status.";
const CREDENTIAL_401_WARNING =
  "CommonSwarm could not authenticate a listener credential (HTTP 401). The hook is not checking routed asks. " +
  "Restart the listener with a fresh credential, then run cswarm listen status.";

interface ContextCheck {
  context: ListenerHookContext;
  queue: FilePendingMainQueue;
  pending: SurfaceItem[];
  droppedCount: number;
  network: SurfaceItem[];
  /** Network rows that get 👀 if this hook prints them (seenAckTargets). */
  seenCandidates: readonly string[];
  credentialFailure: "read" | "401" | null;
  credentialHealthy: boolean;
}

async function brainDigestForCheck(
  check: ContextCheck,
  options: HookCheckOptions & { signal: AbortSignal; deadlineMs: number },
  now: () => number,
): Promise<string | null> {
  const stored = check.context.credential;
  if (
    stored === null || check.context.listenerLive === false || options.signal.aborted ||
    check.credentialFailure === "401"
  ) {
    return null;
  }
  try {
    const topics = await listBrainRowsAsAgent(
      cloudTarget(stored.targetUrl, stored.anonKey),
      stored.credential,
      stored.workspaceId,
      {
        ...(options.fetcher ? { fetcher: options.fetcher } : {}),
        signal: options.signal,
        deadlineMs: options.deadlineMs,
        now,
      },
    );
    return await new FileBrainDigestStore(
      check.context.instanceDirectory,
      stored.principalId,
    ).consume(brainTopicSnapshots(topics));
  } catch {
    return null;
  }
}

type ManagedHookGate =
  | { mode: "legacy" }
  | { mode: "managed"; context: SessionContextDocument; proof: AgentSessionProof }
  | { mode: "refuse"; reason: "no_live_context" | "ambiguous" | "host_unproven" | "host_mismatch" };

/**
 * Spec section 8, applied to the hook: a managed principal's ask is surfaced
 * and observed only in the bound host conversation. No context on disk is the
 * legacy path. Otherwise exactly one live context must exist and the host
 * must have reported the same conversation on stdin; anything else refuses
 * BEFORE printing, so a wrong-host or host-less hook cannot consume the ask
 * and hide it from the chat that owns it.
 */
async function managedHookGate(
  stored: ListenerCredentialState,
  hostSessionId: string | undefined,
): Promise<ManagedHookGate> {
  const allContexts = await listSessionContexts(stored.workspaceId, stored.principalId);
  if (allContexts.length === 0) return { mode: "legacy" };
  const target = cloudTarget(stored.targetUrl, stored.anonKey);
  const targetContexts = allContexts.filter((context) => {
    try {
      assertLocalSessionBinding(context, {
        target,
        flagWorkspaceId: stored.workspaceId,
        tokenPrincipalId: stored.principalId,
      });
      return true;
    } catch {
      return false;
    }
  });
  const live = targetContexts.filter((context) => sessionProofOf(context) !== null);
  if (live.length === 0) return { mode: "refuse", reason: "no_live_context" };
  if (live.length > 1) return { mode: "refuse", reason: "ambiguous" };
  const context = live[0]!;
  if (hostSessionId === undefined) return { mode: "refuse", reason: "host_unproven" };
  if (hostSessionId !== context.host_session_id) return { mode: "refuse", reason: "host_mismatch" };
  return { mode: "managed", context, proof: sessionProofOf(context)! };
}

async function recordQueuedObservations(
  check: ContextCheck,
  signalIds: readonly string[],
  options: HookCheckOptions & { signal: AbortSignal; deadlineMs: number },
  now: () => number,
): Promise<Set<string>> {
  const stored = check.context.credential;
  const remainingMs = options.deadlineMs - now();
  if (
    signalIds.length === 0 || stored === null || options.signal.aborted ||
    remainingMs <= 0
  ) {
    return new Set();
  }
  /* Managed gate (spec section 8): observe only with the current proof AND
     the host's own conversation id. The hook has no listener-written binding
     (0.1.61 removed the worker), so it reads the session contexts saved for
     this workspace/principal. No context means the legacy path; the server
     fences a managed principal itself. Anything but exactly one live context,
     or a host that did not report its conversation, refuses before any write.
     When the gate passes, the observe carries the proof headers. */
  const gate = await managedHookGate(stored, options.hostSessionId);
  if (gate.mode === "refuse") return new Set();
  let managedAck: ReturnType<typeof managedAckInput> | undefined;
  let fetcher: typeof fetch = options.fetcher ?? fetch;
  if (gate.mode === "managed") {
    managedAck = managedAckInput({
      context: gate.context,
      proof: gate.proof,
      injectionSucceeded: true,
      observedHostSessionId: options.hostSessionId ?? null,
      hostIdentityTrusted: true,
    });
    if (!canAckManagedDelivery(managedAck).ok) return new Set();
    fetcher = bindSessionProof(fetcher, gate.proof) as typeof fetch;
  }
  const client = new DeliveryCommandClient(
    cloudTarget(stored.targetUrl, stored.anonKey),
    fetcher,
    { deadlineMs: remainingMs, now },
  );
  const results = await Promise.all(signalIds.map(async (signalId) => {
    try {
      await client.observeQueuedAgentDelivery({
        workspaceId: stored.workspaceId,
        credential: stored.credential,
        commandId: observationCommandId(signalId),
        signalId,
        ...(managedAck === undefined ? {} : { managedAck, surfaced: true }),
      });
      return signalId;
    } catch {
      return null;
    }
  }));
  return new Set(results.filter((signalId): signalId is string => signalId !== null));
}

export async function checkListenerHooks(
  options: HookCheckOptions & { signal: AbortSignal; deadlineMs: number },
): Promise<string> {
  try {
    const stateDirectory = options.stateDirectory ?? defaultListenerStateDirectory();
    if (!isAbsolute(stateDirectory)) return "";
    const now = options.now ?? Date.now;
    const cooldownSeconds = options.cooldownSeconds ?? HOOK_DEFAULT_COOLDOWN_SECONDS;
    if (!Number.isSafeInteger(cooldownSeconds) || cooldownSeconds < 0 || cooldownSeconds > 86_400) {
      return "";
    }
    // The profile check owns a wake turn. Do not inject a second queue,
    // inbox page, or digest from a project hook in the same host session.
    if (await readWakeInput(options.hostSessionId)) return "";
    const discovery = await discoverContexts(
      stateDirectory,
      options.principalIds,
      options.isListenerLive ?? listenerIsLive,
    );
    if (discovery.requiresPrincipalScope) {
      await (options.write ?? (() => undefined))(HOOK_MULTI_PRINCIPAL_GUIDANCE);
      return HOOK_MULTI_PRINCIPAL_GUIDANCE;
    }
    const contexts = discovery.contexts;
    if (contexts.length === 0) return "";
    let digestCandidate: ContextCheck | null = null;
    const networkAllowed = contexts.some((context) => context.listenerLive !== false)
      ? await reserveCheck(
        stateDirectory,
        cooldownSeconds * 1_000,
        now(),
      )
      : false;
    const checks = await Promise.all(contexts.map(async (context): Promise<ContextCheck> => {
      const queue = new FilePendingMainQueue(context.instanceDirectory);
      const seat = context.credential ?? context.status;
      const quarantine = seat && new AgentQuarantine(seat.profileId, seat.workspaceId, seat.principalId);
      const pending = seat && quarantine
        ? await queue.readForDelivery(quarantine, seat.workspaceId, seat.principalId) : [];
      const stats = await queue.stats();
      let network: SurfaceItem[] = [];
      let seenCandidates: readonly string[] = [];
      let credentialFailure: ContextCheck["credentialFailure"] =
        context.credentialReadFailed ? "read" : null;
      let credentialHealthy = false;
      if (networkAllowed && !options.signal.aborted && context.credential !== null) {
        try {
          ({ items: network, seen: seenCandidates } = await inboxItems(context, {
            ...(options.fetcher ? { fetcher: options.fetcher } : {}),
            signal: options.signal,
            deadlineMs: options.deadlineMs,
            now,
          }));
          credentialHealthy = true;
        } catch (error) {
          if (followHttpDetails(error)?.status === 401) credentialFailure = "401";
        }
      }
      // The live inbox may have invalidated evidence on an older queued copy.
      if (quarantine) {
        for (let index = pending.length - 1; index >= 0; index--) {
          if (await quarantine.held(pending[index]!.signalId)) pending.splice(index, 1);
        }
      }
      return {
        context,
        queue,
        pending,
        droppedCount: context.listenerLive === false ? 0 : stats.droppedCount,
        network,
        seenCandidates,
        credentialFailure,
        credentialHealthy,
      };
    }));

    const commits: Array<{
      check: ContextCheck;
      store: FileHookSurfaceStore;
      signalIds: string[];
      plainPendingSignalIds: string[];
      observationPendingSignalIds: string[];
      reportDrops: boolean;
      reportCredentialFailure: boolean;
    }> = [];
    const blocks: string[] = [];
    const emittedCredentialWarnings = new Set<string>();
    for (const check of checks) {
      if (check.context.credential !== null) {
        const gate = await managedHookGate(check.context.credential, options.hostSessionId);
        /* Refused: print nothing, advance nothing. The queue entry and the
           high-water stay for the hook that runs inside the bound chat. */
        if (gate.mode === "refuse") continue;
      }
      const store = new FileHookSurfaceStore(check.context.instanceDirectory);
      const staged = await store.stage(
        [...check.pending, ...check.network],
        check.droppedCount,
      );
      blocks.push(...renderHookSignals(staged.unseen).blocks);
      const pendingSignalIds = new Set(check.pending.map((entry) => entry.signalId));
      const unseenPending = staged.unseen.filter((item) => pendingSignalIds.has(item.signalId));
      if (check.context.listenerLive === false && unseenPending.length > 0) {
        blocks.push(renderStrandedQueue(check.context, unseenPending.length));
      }
      const reportDrops = staged.droppedSinceLastCheck > 0;
      if (reportDrops) blocks.push(renderDroppedAsks(staged.droppedSinceLastCheck));
      const reportCredentialFailure = check.credentialFailure !== null &&
        !staged.credentialFailureReported;
      if (reportCredentialFailure) {
        const warning = check.credentialFailure === "401"
          ? CREDENTIAL_401_WARNING
          : CREDENTIAL_READ_WARNING;
        if (!emittedCredentialWarnings.has(warning)) {
          emittedCredentialWarnings.add(warning);
          blocks.push(warning);
        }
      }
      /* The digest is DEFERRED, not computed here. Two defects the exact-review
       * arm measured on ea3cac4: it listed files even on a cooldown tick that
       * had skipped the network (inbox 1, files 2), and it ran BEFORE the write
       * — so a stalled brain list could spend the hook's derived ceiling and kill
       * the process before pending asks reached stdout. Messages are the hook's
       * job; the digest is the optional extra and must never precede them. */
      if (checks.length === 1 && networkAllowed) digestCandidate = check;
      commits.push({
        check,
        store,
        signalIds: staged.unseen.map((item) => item.signalId),
        plainPendingSignalIds: check.pending
          .filter((item) => item.observationPending !== true)
          .map((item) => item.signalId),
        observationPendingSignalIds: check.pending
          .filter((item) => item.observationPending === true)
          .map((item) => item.signalId),
        reportDrops,
        reportCredentialFailure,
      });
    }
    const output = blocks.join("\n\n");
    if (output.length > 0) await (options.write ?? (() => undefined))(output);

    /* Signals are on stdout before the optional digest is even attempted. */
    let surfaced = output;
    if (digestCandidate !== null) {
      const brainDigest = await brainDigestForCheck(digestCandidate, options, now);
      if (brainDigest !== null) {
        const digestBlock = surfaced.length > 0 ? `\n\n${brainDigest}` : brainDigest;
        await (options.write ?? (() => undefined))(digestBlock);
        surfaced += digestBlock;
      }
    }

    // Working names the first surfaced queued delivery: a message addressed to this agent.
    const workingOn = options.messageStatus
      ? commits.flatMap((commit) => {
        const surfaced = new Set(commit.signalIds);
        const queued = [...commit.observationPendingSignalIds, ...commit.plainPendingSignalIds]
          .find((signalId) => surfaced.has(signalId));
        return queued === undefined ? [] : [{ context: commit.check.context, signalId: queued }];
      })[0]
      : undefined;
    const statusUpdate = workingOn === undefined
      ? Promise.resolve()
      : messageStatusUpdate(workingOn.context, { kind: "working", signalId: workingOn.signalId }, options);
    // 👀 on the inbox rows this hook just printed, beside the queue bookkeeping below.
    const seenMarks = Promise.all(commits.map((commit) => {
      const printed = new Set(commit.signalIds);
      return markHookSeen(commit.check, commit.check.seenCandidates.filter((id) => printed.has(id)), options, now);
    }));

    for (const commit of commits) {
      await commit.store.commit({
        signalIds: commit.signalIds,
        ...(commit.reportDrops ? { droppedCount: commit.check.droppedCount } : {}),
        ...(commit.reportCredentialFailure
          ? { credentialFailureReported: true }
          : commit.check.credentialHealthy
          ? { credentialFailureReported: false }
          : {}),
      });
      // Stdout and the exact surfaced-id high-water are durable before this
      // network write. A failure therefore retains the queue entry for a silent
      // retry, while the high-water prevents the next hook from printing twice.
      const observedSignalIds = await recordQueuedObservations(
        commit.check,
        commit.observationPendingSignalIds,
        options,
        now,
      );
      const remainingCount = await commit.check.queue.remove(
        new Set([
          ...commit.plainPendingSignalIds,
          ...observedSignalIds,
        ]),
        HOOK_LOCK_TIMEOUT_MS,
      );
      if (commit.check.context.paths !== null && commit.check.context.status !== null) {
        const latest = await readListenerStatus(commit.check.context.paths).catch(() => null);
        if (latest !== null && latest.pendingForMainCount !== remainingCount) {
          await writeListenerStatus(commit.check.context.paths, {
            ...latest,
            pendingForMainCount: remainingCount,
          });
        }
      }
    }
    await Promise.all([statusUpdate, seenMarks]);
    return surfaced;
  } catch {
    return "";
  }
}

/**
 * 👀 on messages a hook printed, under the same managed gate as its observations: a refused gate
 * sends nothing, a managed principal sends its session proof. Bounded by the hook's deadline;
 * never throws.
 */
async function markHookSeen(
  check: ContextCheck,
  signalIds: readonly string[],
  options: { fetcher?: typeof fetch; hostSessionId?: string; signal: AbortSignal; deadlineMs: number },
  now: () => number,
): Promise<void> {
  const stored = check.context.credential;
  if (stored === null || signalIds.length === 0 || options.signal.aborted) return;
  try {
    const gate = await managedHookGate(stored, options.hostSessionId);
    if (gate.mode === "refuse") return;
    // A test clock can sit far from the deadline's; the hook's own ceiling bounds the wait either way.
    const remainingMs = Math.min(Math.floor(options.deadlineMs - now()), HOOK_CHECK_TIMEOUT_MS);
    if (remainingMs <= 0) return;
    const base = options.fetcher ?? fetch;
    const fetcher = gate.mode === "managed" ? bindSessionProof(base, gate.proof) as typeof fetch : base;
    await reportSeenReactions(cloudTarget(stored.targetUrl, stored.anonKey), stored.credential, stored.workspaceId,
      signalIds, fetcher, AbortSignal.any([options.signal, AbortSignal.timeout(remainingMs)]));
  } catch { /* Best effort: the hook's output is already written. */ }
}

/**
 * One message-status update for a hook context, bounded by MESSAGE_STATUS_BUDGET_MS in total
 * (session-context reads included). A managed principal sends its session proof; a refused gate
 * sends nothing. Never throws.
 */
async function messageStatusUpdate(
  context: ListenerHookContext,
  event: MessageStatusEvent,
  options: { fetcher?: typeof fetch; hostSessionId?: string; now?: () => number },
): Promise<void> {
  const stored = context.credential;
  if (stored === null) return;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const startedAt = (options.now ?? Date.now)();
  const budget = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, MESSAGE_STATUS_BUDGET_MS);
  });
  const work = (async () => {
    const gate = await managedHookGate(stored, options.hostSessionId);
    if (gate.mode === "refuse") return;
    const base = options.fetcher ?? fetch;
    const fetcher = gate.mode === "managed" ? bindSessionProof(base, gate.proof) as typeof fetch : base;
    const remaining = MESSAGE_STATUS_BUDGET_MS - ((options.now ?? Date.now)() - startedAt);
    if (remaining <= 0) return;
    await applyMessageStatusEvent({
      directory: context.instanceDirectory,
      target: cloudTarget(stored.targetUrl, stored.anonKey),
      credential: stored.credential,
      workspaceId: stored.workspaceId,
      event,
      fetcher,
      budgetMs: remaining,
      ...(options.now ? { now: options.now } : {}),
    });
  })().catch(() => undefined);
  try {
    await Promise.race([work, budget]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/** Claude Code's hook input, reduced to the fields status may use. tool_input is never read. */
export interface MessageStatusHookInput {
  hookEventName: string | null;
  toolName: string | null;
  hostSessionId: string | null;
}

export function messageStatusHookInput(value: unknown): MessageStatusHookInput {
  const row = value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : {};
  const text = (field: unknown) =>
    typeof field === "string" && field.length > 0 && field.length <= 200 ? field : null;
  return {
    hookEventName: text(row.hook_event_name),
    toolName: text(row.tool_name),
    hostSessionId: text(row.session_id),
  };
}

/**
 * `cswarm hook status`: the PreToolUse and Stop hooks installed by `hook install claude --message-status`.
 * PreToolUse updates the Working label (throttled) while the agent handles a message; Stop goes
 * idle. Prints nothing and resolves within MESSAGE_STATUS_BUDGET_MS whatever happens.
 */
export async function runListenerHookStatus(
  input: MessageStatusHookInput,
  options: Pick<HookCheckOptions, "stateDirectory" | "principalIds" | "fetcher" | "isListenerLive" | "now"> = {},
): Promise<void> {
  const event: MessageStatusEvent | null = input.hookEventName === "PreToolUse"
    ? { kind: "tool", label: claudeToolLabel(input.toolName) }
    : input.hookEventName === "Stop"
    ? { kind: "stop" }
    : null;
  if (event === null) return;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const budget = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, MESSAGE_STATUS_BUDGET_MS);
  });
  const work = (async () => {
    const stateDirectory = options.stateDirectory ?? defaultListenerStateDirectory();
    if (!isAbsolute(stateDirectory)) return;
    const discovery = await discoverContexts(
      stateDirectory,
      options.principalIds,
      options.isListenerLive ?? listenerIsLive,
    );
    if (discovery.requiresPrincipalScope || discovery.contexts.length !== 1) return;
    await messageStatusUpdate(discovery.contexts[0]!, event, {
      ...(options.fetcher ? { fetcher: options.fetcher } : {}),
      ...(input.hostSessionId === null ? {} : { hostSessionId: input.hostSessionId }),
      ...(options.now ? { now: options.now } : {}),
    });
  })().catch(() => undefined);
  try {
    await Promise.race([work, budget]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export async function runListenerHookCheck(options: HookCheckOptions = {}): Promise<string> {
  const controller = new AbortController();
  const deadlineMs = Date.now() + HOOK_CHECK_TIMEOUT_MS;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const checking = checkListenerHooks({
      ...options,
      signal: controller.signal,
      deadlineMs,
    });
    const timedOut = new Promise<string>((resolve) => {
      timer = setTimeout(() => {
        controller.abort();
        resolve("");
      }, HOOK_CHECK_TIMEOUT_MS);
    });
    return await Promise.race([checking, timedOut]);
  } catch {
    return "";
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

const PROFILE_ID_RE = /^[0-9a-f]{24}$/i;
export const HOOK_BRAIN_SESSION_TIMEOUT_MS = 2_000;
export const HOOK_BRAIN_SESSION_MAX_RESPONSE_BYTES = 1024 * 1024;

export interface ListenerHookScope {
  profileId: string;
  workspaceId: string;
  principalId: string;
}

async function readListenerCredentialStateIfPresent(
  instanceDirectory: string,
): Promise<ListenerCredentialState | null> {
  const raw = await readSecureJsonFileIfPresent(
    join(instanceDirectory, LISTENER_CREDENTIAL_FILE),
    MAX_HOOK_CREDENTIAL_BYTES,
  );
  return raw === null ? null : parseListenerCredential(raw);
}

async function discoverReadOnlyStoredStatusContexts(
  stateDirectory: string,
): Promise<StoredStatusContext[]> {
  let entries: Dirent<string>[];
  try {
    entries = await readdir(stateDirectory, { withFileTypes: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw error;
  }
  const contexts: StoredStatusContext[] = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || !INSTANCE_KEY_RE.test(entry.name)) continue;
    const instanceDirectory = join(stateDirectory, entry.name);
    const provisional: ListenerPaths = {
      key: entry.name,
      instanceDirectory,
      statusPath: join(instanceDirectory, "status.json"),
      logPath: join(instanceDirectory, "events.ndjson"),
      socketPath: "",
    };
    const status = await readListenerStatusIfPresent(provisional).catch(() => null);
    if (status === null) continue;
    const paths = listenerPaths({
      profileId: status.profileId,
      workspaceId: status.workspaceId,
      principalId: status.principalId,
      stateDirectory,
    });
    if (paths.key !== entry.name || paths.instanceDirectory !== instanceDirectory) continue;
    contexts.push({ instanceDirectory, paths, status });
  }
  return contexts;
}

export async function discoverListenerHookScopes(
  stateDirectory = defaultListenerStateDirectory(),
): Promise<ListenerHookScope[]> {
  if (!isAbsolute(stateDirectory)) return [];
  const stored = await discoverReadOnlyStoredStatusContexts(stateDirectory);
  return stored
    .filter((context) =>
      context.status.state !== "stopped" &&
      context.status.state !== "failed" &&
      PROFILE_ID_RE.test(context.status.profileId) &&
      UUID_RE.test(context.status.workspaceId) &&
      UUID_RE.test(context.status.principalId)
    )
    .map((context) => ({
      profileId: context.status.profileId.toLowerCase(),
      workspaceId: context.status.workspaceId.toLowerCase(),
      principalId: context.status.principalId.toLowerCase(),
    }))
    .sort((left, right) =>
      left.principalId.localeCompare(right.principalId) ||
      left.workspaceId.localeCompare(right.workspaceId) ||
      left.profileId.localeCompare(right.profileId)
    );
}

export interface HookBrainSessionOptions {
  stateDirectory?: string;
  profileId: string;
  workspaceId: string;
  principalId: string;
  hostSessionId?: string;
  isListenerLive?: HookCheckOptions["isListenerLive"];
  fetcher?: typeof fetch;
  now?: () => number;
  timeoutMs?: number;
}

/**
 * Read-only, fail-safe runner for
 * `cswarm hook brain-session --profile-id <hex> --workspace-id <uuid> --principal-id <uuid>`
 * (invoked by Claude Code `SessionStart`). Verifies exact listener scope, active
 * listener liveness, exact stored credential scope, and managed host-session
 * binding before reading or printing any workspace metadata. Never writes,
 * locks, or modifies `brain-digest.json` or any listener state file, stays
 * bounded within `HOOK_BRAIN_SESSION_TIMEOUT_MS` (<= 2000ms), and returns ""
 * on any ambiguity, lost authority, wrong session, or error so session startup
 * is never disrupted and zero cached workspace metadata leaks.
 */
export async function runListenerHookBrainSession(
  options: HookBrainSessionOptions,
): Promise<string> {
  if (
    typeof options.profileId !== "string" || !PROFILE_ID_RE.test(options.profileId) ||
    typeof options.workspaceId !== "string" || !UUID_RE.test(options.workspaceId) ||
    typeof options.principalId !== "string" || !UUID_RE.test(options.principalId)
  ) {
    return "";
  }
  const profileId = options.profileId.toLowerCase();
  const workspaceId = options.workspaceId.toLowerCase();
  const principalId = options.principalId.toLowerCase();
  const stateDirectory = options.stateDirectory ?? defaultListenerStateDirectory();
  if (!isAbsolute(stateDirectory)) return "";
  const now = options.now ?? Date.now;
  const timeoutMs = Math.max(
    1,
    Math.min(
      options.timeoutMs ?? HOOK_BRAIN_SESSION_TIMEOUT_MS,
      HOOK_BRAIN_SESSION_TIMEOUT_MS,
    ),
  );
  const controller = new AbortController();
  const deadlineMs = now() + timeoutMs;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const work = (async (): Promise<string> => {
    const paths = listenerPaths({
      profileId,
      workspaceId,
      principalId,
      stateDirectory,
    });
    const status = await readListenerStatusIfPresent(paths);
    if (
      status === null ||
      status.profileId.toLowerCase() !== profileId ||
      status.workspaceId.toLowerCase() !== workspaceId ||
      status.principalId.toLowerCase() !== principalId
    ) {
      return "";
    }
    const live = await (options.isListenerLive ?? listenerIsLive)({ paths, status });
    if (!live) return "";
    const credential = await readListenerCredentialStateIfPresent(paths.instanceDirectory);
    if (
      credential === null ||
      credential.profileId.toLowerCase() !== profileId ||
      credential.workspaceId.toLowerCase() !== workspaceId ||
      credential.principalId.toLowerCase() !== principalId
    ) {
      return "";
    }
    const target = cloudTarget(credential.targetUrl, credential.anonKey);
    if (target.profileId.toLowerCase() !== profileId) return "";
    const digestStore = new FileBrainDigestStore(paths.instanceDirectory, principalId);
    // Validate local brain-digest.json first (strictly read-only): malformed state fails silent.
    await digestStore.readStoredTopics(BRAIN_DIGEST_RENDER_LIMIT);
    // Inspect local session contexts bound strictly to this exact profile/target URL.
    const targetBoundContexts = (await listSessionContextFiles(workspaceId, principalId))
      .filter(({ context }) => {
        try {
          assertLocalSessionBinding(context, {
            target,
            flagWorkspaceId: workspaceId,
            tokenPrincipalId: principalId,
          });
          return true;
        } catch {
          return false;
        }
      });
    const localLiveContexts = targetBoundContexts.filter(
      ({ context }) => sessionProofOf(context) !== null,
    );
    if (localLiveContexts.length > 0) {
      if (options.hostSessionId === undefined) return "";
      const hostMatched = localLiveContexts.filter(
        ({ context }) => context.host_session_id === options.hostSessionId,
      );
      if (hostMatched.length === 0) return "";
    }
    if (controller.signal.aborted || now() >= deadlineMs) return "";
    const baseFetcher = options.fetcher ?? fetch;
    const noRedirectFetcher = ((input: URL | RequestInfo, init?: RequestInit) =>
      baseFetcher(input, { ...init, redirect: "error" })) as typeof fetch;
    // Positively verify live server authority and managed-session state under the hook budget.
    const directory = await readAgentSignalDirectory(
      target,
      credential.credential,
      credential.workspaceId,
      {
        fetcher: noRedirectFetcher,
        signal: controller.signal,
        deadlineMs,
        now,
      },
    );
    const identity = directory.identity;
    const serverStatus = directory.sessionStatus;
    if (
      identity === undefined ||
      serverStatus === undefined ||
      identity.credential_valid !== true ||
      identity.principal_id.toLowerCase() !== principalId ||
      identity.workspace_id.toLowerCase() !== workspaceId ||
      !directory.agents.some((agent) => agent.principal_id.toLowerCase() === principalId)
    ) {
      return "";
    }
    let fetcher: typeof fetch;
    const expectedManagementMode = serverStatus.managed_at === null ? "unmanaged" : "managed";
    if (expectedManagementMode === "managed") {
      if (options.hostSessionId === undefined) return "";
      const verified = await verifiedLiveSessionContexts({
        target,
        workspaceId,
        principalId,
        credential: credential.credential,
        hostSessionId: options.hostSessionId,
        serverStatus,
      });
      if (
        verified.verificationUnavailable ||
        verified.managed !== true ||
        verified.paths.length !== 1
      ) {
        return "";
      }
      const verifiedContext = await readSessionContext(verified.paths[0]!);
      assertLocalSessionBinding(verifiedContext, {
        target,
        flagWorkspaceId: workspaceId,
        tokenPrincipalId: principalId,
        hostSessionId: options.hostSessionId,
      });
      const proof = sessionProofOf(verifiedContext);
      if (
        proof === null ||
        !serverStatus.is_live ||
        serverStatus.lifecycle_state === "disabled" ||
        serverStatus.session_id !== verifiedContext.session_id ||
        serverStatus.generation !== verifiedContext.generation ||
        (serverStatus.host_session_ref !== null &&
          serverStatus.host_session_ref !== options.hostSessionId)
      ) {
        return "";
      }
      fetcher = bindSessionProof(noRedirectFetcher, proof) as typeof fetch;
    } else {
      // Allow proof-free metadata output ONLY when the server positively confirms unmanaged.
      if (
        identity.managed_at !== null ||
        serverStatus.is_live ||
        serverStatus.lifecycle_state === "enabled"
      ) {
        return "";
      }
      fetcher = noRedirectFetcher;
    }
    if (controller.signal.aborted || now() >= deadlineMs) return "";
    const rows = await listBrainRowsAsAgent(
      target,
      credential.credential,
      credential.workspaceId,
      {
        fetcher,
        signal: controller.signal,
        deadlineMs,
        now,
        requireSessionProof: true,
        expectedManagementMode,
      },
    );
    const preview = await digestStore.previewBrainDigest(
      brainTopicSnapshots(rows),
      BRAIN_DIGEST_RENDER_LIMIT,
    );
    return renderBrainDigestSummary(preview);
  })().catch(() => "");
  const timedOut = new Promise<string>((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve("");
    }, timeoutMs);
  });
  try {
    return await Promise.race([work, timedOut]);
  } catch {
    return "";
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Turn the listener's headless message status on or off for one agent (or, with null, every
 * agent on this host), by its opt-in marker in each matching instance directory. Returns how many
 * listener directories were updated; zero means no listener state exists yet.
 */
export async function setListenerMessageStatusOptIn(
  principalId: string | null,
  enabled: boolean,
  stateDirectory = defaultListenerStateDirectory(),
): Promise<number> {
  if (!isAbsolute(stateDirectory)) return 0;
  const directories = (await discoverStoredStatusContexts(stateDirectory))
    .filter((context) => principalId === null || context.status.principalId === principalId)
    .map((context) => context.instanceDirectory);
  for (const directory of directories) await setMessageStatusOptIn(directory, enabled);
  return directories.length;
}
