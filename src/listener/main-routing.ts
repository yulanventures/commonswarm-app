import type { AgentQuarantine } from "../cloud/agent-quarantine.js";
import { isAbsolute, join } from "node:path";
import {
  readSecureJsonFile,
  withFileLock,
  writeSecureJsonFile,
} from "../cloud/storage.js";
import type { SignalRecord } from "../cloud/command-client.js";
import { publicReplyThreadRoot } from "../cloud/signals.js";
import type { ListenerSenderProvenance } from "./types.js";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const MAX_QUEUE_BYTES = 1024 * 1024;
const QUEUE_FILE = "pending-for-main.json";
const QUEUE_LOCK = "pending-for-main";
const QUEUE_KEYS = new Set(["version", "entries", "droppedCount"]);
const ENTRY_KEYS = new Set([
  "signalId",
  "workspaceId",
  "principalId",
  "fromId",
  "fromKind",
  "senderOwnerRelation",
  "kind",
  "senderName",
  "body",
  "attachmentCount",
  "createdAt",
  "queuedAt",
  "observationPending",
  "reactedTo",
  "replyThreadRootId",
  "channelVisibility",
]);

export const LISTENER_MAIN_QUEUE_MAX = 200;
export const LISTENER_DEFER_OVER_MIN = 1;
export const LISTENER_DEFER_OVER_MAX = 10_000;

export const LISTENER_ROUTE_MODES = ["main"] as const;
export type ListenerRouteMode = (typeof LISTENER_ROUTE_MODES)[number];
export type ListenerRouteDecision = ListenerRouteMode;

/** Status files from older builds still parse; they cannot be started again. */
export const LISTENER_STORED_ROUTE_MODES = ["worker", "main", "split"] as const;
export type StoredListenerRouteMode = (typeof LISTENER_STORED_ROUTE_MODES)[number];

/** Event logs from older builds still parse; live listeners only write main. */
export const LISTENER_STORED_ROUTE_DECISIONS = ["worker", "main"] as const;
export type StoredListenerRouteDecision =
  (typeof LISTENER_STORED_ROUTE_DECISIONS)[number];

export const LISTENER_MAIN_HOST_LIMIT_CLAUSES = {
  host_configuration: "This listener never starts a model.",
  deny_canary_scope: "No provider worker is started, so no deny canary runs.",
  steady_allow_unproven:
    "Provider permission flags name the attendance surface kind only.",
  cross_owner_context:
    "Directed messages wait in pending-for-main.json for the seat's own session.",
  local_state_lifecycle:
    "No provider home is created or removed by this listener.",
} as const;

export const LISTENER_ROUTE_RULING =
  "a listener never answers for a session; the seat's own session reads the queue";

export const LISTENER_ATTENDANCE_SURFACES = ["hook", "watcher"] as const;
export const NO_LISTENER_STATUS = "no_listener" as const;
export const NO_LISTENER_STATUS_SENTENCE =
  "No listener is running for this agent in {stateDirectory}. Attended seats are reached through their session check.";
export type ListenerAttendanceSurface = (typeof LISTENER_ATTENDANCE_SURFACES)[number];

export const LISTENER_ALLOW_UNATTENDED_CLAUSE =
  "Use --allow-unattended only when you accept a queue that may not wake a session.";

export const LISTENER_NONE_ATTENDING_SENTENCE =
  "Signals queue and nothing wakes the session.";

function orList(values: readonly string[]): string {
  return values.length <= 1
    ? values.join("")
    : `${values.slice(0, -1).join(", ")}, or ${values[values.length - 1]}`;
}

export function listenerAcceptedRoutesSentence(): string {
  return orList(LISTENER_ROUTE_MODES);
}

export function listenerRouteUsage(): string {
  return LISTENER_ROUTE_MODES.join("|");
}

export function isLiveListenerRouteMode(value: string): value is ListenerRouteMode {
  return (LISTENER_ROUTE_MODES as readonly string[]).includes(value);
}

export function isStoredListenerRouteMode(
  value: string,
): value is StoredListenerRouteMode {
  return (LISTENER_STORED_ROUTE_MODES as readonly string[]).includes(value);
}

export function isStoredListenerRouteDecision(
  value: string,
): value is StoredListenerRouteDecision {
  return (LISTENER_STORED_ROUTE_DECISIONS as readonly string[]).includes(value);
}

export function listenerRouteRefusedSentence(requested: string): string {
  return `--route ${requested} is refused: accepted --route values are ${listenerAcceptedRoutesSentence()}; ${LISTENER_ROUTE_RULING}.`;
}

export function listenerDeferOverRefusedSentence(): string {
  return `--defer-over is refused: it only applied to split, and accepted --route values are ${listenerAcceptedRoutesSentence()}; ${LISTENER_ROUTE_RULING}.`;
}

export function listenerLegacyRouteSentence(
  routeMode: StoredListenerRouteMode,
): string {
  if (isLiveListenerRouteMode(routeMode)) {
    return "Ask route: main; directed asks wait for this interactive session.";
  }
  return `LEGACY: this status file has routeMode ${routeMode}. That route cannot be started again; ${LISTENER_ROUTE_RULING}.`;
}

export function listenerAttendanceSurfaceRemedy(
  surface: ListenerAttendanceSurface,
  principalId: string,
): string {
  if (surface === "hook") {
    return `cswarm hook install claude --principal-id ${principalId} --write, then start a fresh session`;
  }
  return `cswarm inbox --notify for agent ${principalId} on this host`;
}

export function listenerAttendanceRemediesSentence(principalId: string): string {
  return LISTENER_ATTENDANCE_SURFACES
    .map((surface) => listenerAttendanceSurfaceRemedy(surface, principalId))
    .join("; or ");
}

export function listenerUnattendedRefusedMessage(principalId: string): string {
  return `listen_unattended_refused: listen start needs an attendance surface for agent ${principalId}. Next: ${listenerAttendanceRemediesSentence(principalId)}. ${LISTENER_ALLOW_UNATTENDED_CLAUSE}`;
}

export function listenerAttendingSurfaces(
  hook: boolean,
  watcher: boolean,
): ListenerAttendanceSurface[] {
  return LISTENER_ATTENDANCE_SURFACES.filter((surface) =>
    surface === "hook" ? hook : watcher
  );
}

export function listenerAttendingSentence(
  surfaces: readonly ListenerAttendanceSurface[],
): string {
  if (surfaces.length === 0) {
    return `ATTENDING: none. ${LISTENER_NONE_ATTENDING_SENTENCE}`;
  }
  return `ATTENDING: ${orList(surfaces)}.`;
}

export function decideListenerRoute(
  route: ListenerRouteMode,
  threshold: number | null,
  bodyLength: number,
): ListenerRouteDecision {
  if (!Number.isSafeInteger(bodyLength) || bodyLength < 0) {
    throw new Error("listener route body length must be a non-negative integer");
  }
  if (!isLiveListenerRouteMode(route)) {
    throw new Error("listener route mode is invalid");
  }
  if (threshold !== null) {
    throw new Error("main route cannot have a split threshold");
  }
  return "main";
}

export interface PendingMainEntry {
  signalId: string;
  workspaceId: string;
  principalId: string;
  fromId: string;
  fromKind: "user" | "agent";
  senderOwnerRelation?: "same_owner";
  kind?: "ask" | "note";
  senderName: string | null;
  body: string;
  attachmentCount?: number;
  createdAt: string;
  queuedAt: string;
  observationPending?: true;
  /** Set when the channel/workspace audience can read the message: the thread an answer is posted in. Absent: answer privately. */
  replyThreadRootId?: string;
  /** Visibility of the channel when known ("open" | "private"), so private-channel mentions are described accurately. */
  channelVisibility?: "open" | "private";
  /** Set when the item is a person's reaction to the agent's own message: that message's id. The item's
   *  id is the reaction's, not a message, so an answer goes in the message's thread. */
  reactedTo?: string;
}

interface PendingMainFile {
  version: 1;
  entries: PendingMainEntry[];
  droppedCount: number;
}

function checkedTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function parseEntry(value: unknown, rejectUnknownKeys: boolean): PendingMainEntry {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("stored pending-for-main entry is malformed");
  }
  const row = value as Record<string, unknown>;
  if (rejectUnknownKeys && Object.keys(row).some((key) => !ENTRY_KEYS.has(key))) {
    throw new Error("stored pending-for-main entry is malformed");
  }
  if (
    typeof row.signalId !== "string" || !UUID_RE.test(row.signalId) ||
    typeof row.workspaceId !== "string" || !UUID_RE.test(row.workspaceId) ||
    typeof row.principalId !== "string" || !UUID_RE.test(row.principalId) ||
    typeof row.fromId !== "string" || !UUID_RE.test(row.fromId) ||
    (row.fromKind !== "user" && row.fromKind !== "agent") ||
    !(row.kind === undefined || row.kind === "ask" || row.kind === "note") ||
    !(row.senderName === null ||
      (typeof row.senderName === "string" && row.senderName.length <= 200)) ||
    typeof row.body !== "string" || row.body.length < 1 ||
    !(row.attachmentCount === undefined ||
      (typeof row.attachmentCount === "number" &&
        Number.isSafeInteger(row.attachmentCount) &&
        row.attachmentCount >= 1 && row.attachmentCount <= 8)) ||
    !checkedTimestamp(row.createdAt) || !checkedTimestamp(row.queuedAt) ||
    !(row.observationPending === undefined || row.observationPending === true) ||
    !(row.replyThreadRootId === undefined ||
      (typeof row.replyThreadRootId === "string" && UUID_RE.test(row.replyThreadRootId))) ||
    !(row.channelVisibility === undefined ||
      row.channelVisibility === "open" ||
      row.channelVisibility === "private")
  ) {
    throw new Error("stored pending-for-main entry is malformed");
  }
  return {
    signalId: row.signalId.toLowerCase(),
    workspaceId: row.workspaceId.toLowerCase(),
    principalId: row.principalId.toLowerCase(),
    fromId: row.fromId.toLowerCase(),
    fromKind: row.fromKind,
    ...(row.senderOwnerRelation === "same_owner" ? { senderOwnerRelation: row.senderOwnerRelation } : {}),
    ...(row.kind === "ask" || row.kind === "note" ? { kind: row.kind } : {}),
    senderName: row.senderName,
    body: row.body,
    ...(typeof row.attachmentCount === "number"
      ? { attachmentCount: row.attachmentCount }
      : {}),
    createdAt: row.createdAt,
    queuedAt: row.queuedAt,
    ...(row.observationPending === true ? { observationPending: true as const } : {}),
    ...(typeof row.reactedTo === "string" && UUID_RE.test(row.reactedTo) ? { reactedTo: row.reactedTo } : {}),
    ...(typeof row.replyThreadRootId === "string" ? { replyThreadRootId: row.replyThreadRootId.toLowerCase() } : {}),
    ...(row.channelVisibility === "open" || row.channelVisibility === "private"
      ? { channelVisibility: row.channelVisibility }
      : {}),
  };
}

function parseFile(raw: string, rejectUnknownKeys = false): PendingMainFile {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new Error("stored pending-for-main queue is malformed");
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("stored pending-for-main queue is malformed");
  }
  const row = value as Record<string, unknown>;
  if (
    (rejectUnknownKeys && Object.keys(row).some((key) => !QUEUE_KEYS.has(key))) ||
    row.version !== 1 || !Array.isArray(row.entries) ||
    row.entries.length > LISTENER_MAIN_QUEUE_MAX ||
    !(row.droppedCount === undefined ||
      (typeof row.droppedCount === "number" &&
        Number.isSafeInteger(row.droppedCount) && row.droppedCount >= 0))
  ) {
    throw new Error("stored pending-for-main queue is malformed");
  }
  const entries = row.entries.map((entry) => parseEntry(entry, rejectUnknownKeys));
  if (new Set(entries.map((entry) => entry.signalId)).size !== entries.length) {
    throw new Error("stored pending-for-main queue repeats a signal");
  }
  return { version: 1, entries, droppedCount: row.droppedCount ?? 0 };
}

export class FilePendingMainQueue {
  readonly path: string;
  private readonly directory: string;

  constructor(instanceDirectory: string) {
    if (!isAbsolute(instanceDirectory)) {
      throw new Error("pending-for-main directory must be absolute");
    }
    this.directory = instanceDirectory;
    this.path = join(instanceDirectory, QUEUE_FILE);
  }

  private async readUnlocked(): Promise<PendingMainFile> {
    const raw = await readSecureJsonFile(this.path, MAX_QUEUE_BYTES);
    return raw === null ? { version: 1, entries: [], droppedCount: 0 } : parseFile(raw);
  }

  private async writeUnlocked(file: PendingMainFile): Promise<void> {
    const canonical = parseFile(JSON.stringify(file), true);
    await writeSecureJsonFile(this.path, JSON.stringify(canonical));
  }

  async read(): Promise<PendingMainEntry[]> {
    return [...(await this.readUnlocked()).entries];
  }

  /** Evacuate unverified pre-upgrade entries before ACK recovery or hook injection. */
  async readForDelivery(quarantine: AgentQuarantine, workspaceId: string, principalId: string): Promise<PendingMainEntry[]> {
    const pending: PendingMainEntry[] = [];
    const held = new Set<string>();
    for (const item of await this.read()) {
      if (item.workspaceId !== workspaceId || item.principalId !== principalId) continue;
      if (item.reactedTo && item.senderOwnerRelation !== "same_owner") held.add(item.signalId);
      else if (await quarantine.allows(item.signalId, item.senderOwnerRelation, item.fromId, item.createdAt)) pending.push(item);
      else held.add(item.signalId);
    }
    if (held.size) await this.remove(held);
    return pending;
  }

  async count(): Promise<number> {
    return (await this.readUnlocked()).entries.length;
  }

  async stats(): Promise<{ count: number; droppedCount: number }> {
    const file = await this.readUnlocked();
    return { count: file.entries.length, droppedCount: file.droppedCount };
  }

  async enqueue(entry: PendingMainEntry): Promise<{
    count: number;
    added: boolean;
    droppedOldest: boolean;
    droppedCount: number;
    queueFull?: boolean;
  }> {
    const checked = parseEntry(entry, true);
    return await withFileLock(this.directory, QUEUE_LOCK, async () => {
      const file = await this.readUnlocked();
      if (file.entries.some((item) => item.signalId === checked.signalId)) {
        return {
          count: file.entries.length,
          added: false,
          droppedOldest: false,
          droppedCount: file.droppedCount,
          queueFull: false,
        };
      }
      if (file.entries.length >= LISTENER_MAIN_QUEUE_MAX) {
        return {
          count: file.entries.length,
          added: false,
          droppedOldest: false,
          droppedCount: file.droppedCount,
          queueFull: true,
        };
      }
      file.entries.push(checked);
      await this.writeUnlocked(file);
      return {
        count: file.entries.length,
        added: true,
        droppedOldest: false,
        droppedCount: file.droppedCount,
        queueFull: false,
      };
    });
  }

  async remove(signalIds: ReadonlySet<string>, lockTimeoutMs?: number): Promise<number> {
    if (signalIds.size === 0) return await this.count();
    return await withFileLock(this.directory, QUEUE_LOCK, async () => {
      const file = await this.readUnlocked();
      const entries = file.entries.filter((entry) => !signalIds.has(entry.signalId));
      if (entries.length !== file.entries.length) {
        await this.writeUnlocked({
          version: 1,
          entries,
          droppedCount: file.droppedCount,
        });
      }
      return entries.length;
    }, lockTimeoutMs === undefined ? {} : { timeoutMs: lockTimeoutMs });
  }
}

export function pendingMainEntry(
  signal: SignalRecord,
  principalId: string,
  provenance: ListenerSenderProvenance,
  now: number,
  options: { observationPending?: boolean } = {},
): PendingMainEntry {
  if (signal.kind !== "ask" && signal.kind !== "note") {
    throw new Error("only directed asks and notes can enter the pending-for-main queue");
  }
  return parseEntry({
    signalId: signal.id,
    workspaceId: signal.workspace_id,
    principalId,
    fromId: signal.from,
    fromKind: signal.from_kind,
    senderOwnerRelation: signal.sender_owner_relation,
    kind: signal.kind,
    senderName: provenance.senderName,
    body: signal.body,
    ...((signal.attachments?.length ?? 0) > 0
      ? { attachmentCount: signal.attachments!.length }
      : {}),
    createdAt: signal.created_at,
    queuedAt: new Date(now).toISOString(),
    ...(options.observationPending ? { observationPending: true } : {}),
    ...(signal.reaction ? { reactedTo: signal.reaction.signal_id } : {}),
    ...(publicReplyThreadRoot(signal) === null ? {} : { replyThreadRootId: publicReplyThreadRoot(signal)! }),
    ...(signal.channel_visibility === "open" || signal.channel_visibility === "private"
      ? { channelVisibility: signal.channel_visibility }
      : {}),
  }, true);
}
