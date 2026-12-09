/**
 * Pure native `OrchestrationV2` projection & shell derivation helpers shared by
 * `AgentThreadStore` (binding-scoped) and `HostDeviceShellStore` (device-scoped).
 *
 * Uses the mirrored upstream `OrchestrationV2` contracts/types from
 * `@commonswarm/upstream-orchestration`. NEVER imported by Electron main (`session-transport.ts`).
 */
import type {
  OrchestrationV2ShellSnapshot,
  OrchestrationV2ThreadProjection,
  OrchestrationV2TurnItem,
} from "../../upstream-orchestration/src/index.ts";
import {
  commandIndicatesFailure,
  commandItemOutput,
  mcpToolResultOutput,
  orderDiffFilesForReview,
  turnItemOutputText,
  unquoteGitPatchPath,
} from "../../upstream-orchestration/src/client-runtime.ts";
import type {
  AgentThreadBindingDescriptor,
  DiffHunk,
  HostPendingRuntimeRequestSummary,
  HostProjectSummary,
  HostScheduledTaskSchedule,
  HostThreadKind,
  HostThreadSummary,
  HostTrackedFolder,
  HostVcsRef,
  LinkedPr,
  ModelOptionSelection,
  ModelSelection,
  OrchestrationV2CommandOutputWireFrame,
  OrchestrationV2SchedulesWireFrame,
  OrchestrationV2ShellWireFrame,
  OrchestrationV2ThreadWireFrame,
  PendingApproval,
  PendingSecret,
  PendingUserInput,
  QueuedTurn,
  RunState,
  RuntimeMode,
  SubagentSummary,
  ToolActivity,
  TurnItem,
} from "./types.ts";

const MAX_COMMAND_OUTPUT_CHARS_PER_ITEM = 16_384;
export const MAX_TURN_ITEM_DETAIL_CHARS = 131_072;
const MAX_TRACKED_COMMAND_OUTPUT_ITEMS = 64;

export interface DerivedNativeThreadView {
  readonly activeRunId: string | null;
  readonly runState: RunState;
  readonly modelSelection: ModelSelection | null;
  readonly items: readonly TurnItem[];
  readonly toolActivities: readonly ToolActivity[];
  readonly diffHunks: readonly DiffHunk[];
  readonly pendingApprovals: readonly PendingApproval[];
  readonly pendingUserInputs: readonly PendingUserInput[];
  readonly pendingSecrets: readonly PendingSecret[];
  readonly queuedTurns: readonly QueuedTurn[];
  readonly subagents: readonly SubagentSummary[];
  readonly linkedPrs: readonly LinkedPr[];
  readonly hasMoreOnHost: boolean;
}

export function isOrchestrationV2ShellFrame(value: unknown): value is OrchestrationV2ShellWireFrame {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  if (obj.type !== "orchestration_v2_shell_item") return false;
  if (obj.binding_id !== "-" || obj.binding_epoch !== 0) return false;
  return Boolean(obj.item && typeof obj.item === "object" && !Array.isArray(obj.item));
}

export function isOrchestrationV2ThreadFrame(value: unknown): value is OrchestrationV2ThreadWireFrame {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  if (obj.type !== "orchestration_v2_thread_item") return false;
  if (typeof obj.binding_id !== "string" || typeof obj.binding_epoch !== "number") return false;
  if (typeof obj.thread_id !== "string" || obj.thread_id.length === 0) return false;
  return Boolean(obj.item && typeof obj.item === "object" && !Array.isArray(obj.item));
}

export function isOrchestrationV2CommandOutputFrame(
  value: unknown,
): value is OrchestrationV2CommandOutputWireFrame {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  if (obj.type !== "orchestration_v2_command_output") return false;
  if (typeof obj.binding_id !== "string" || typeof obj.binding_epoch !== "number") return false;
  if (typeof obj.thread_id !== "string" || typeof obj.item_id !== "string") return false;
  return Boolean(obj.frame && typeof obj.frame === "object" && !Array.isArray(obj.frame));
}

export function isOrchestrationV2SchedulesFrame(
  value: unknown,
): value is OrchestrationV2SchedulesWireFrame {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  if (obj.type !== "orchestration_v2_schedules_snapshot") return false;
  if (obj.binding_id !== "-" || obj.binding_epoch !== 0) return false;
  return Boolean(obj.snapshot && typeof obj.snapshot === "object" && !Array.isArray(obj.snapshot));
}

export { normalizeHostSchedulesSnapshot } from "./schedule-codec.ts";

const WEEKDAY_LABELS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"] as const;

export function formatHostScheduleSummary(
  schedule: HostScheduledTaskSchedule,
  timeZone?: string | null,
): string {
  const pad2 = (n: number) => String(n).padStart(2, "0");
  if (schedule.type === "interval") {
    const mins = Math.round(schedule.everyMs / 60_000);
    if (mins >= 1440 && mins % 1440 === 0) {
      const days = mins / 1440;
      return days === 1 ? "Every day" : `Every ${days}d`;
    }
    if (mins >= 60 && mins % 60 === 0) {
      const hours = mins / 60;
      return hours === 1 ? "Every hour" : `Every ${hours}h`;
    }
    return `Every ${Math.max(1, mins)}m`;
  }
  if (schedule.type === "fixed_time") {
    const hm = `${pad2(schedule.hour)}:${pad2(schedule.minute)}`;
    const tzSuffix = timeZone ? ` ${timeZone}` : "";
    if (schedule.cadence === "daily") return `Daily ${hm}${tzSuffix}`;
    if (schedule.cadence === "weekdays") return `Weekdays ${hm}${tzSuffix}`;
    if (schedule.cadence === "weekly") {
      const days = schedule.weekdays.map((d) => WEEKDAY_LABELS[d] ?? String(d)).join(", ");
      return `${days} ${hm}${tzSuffix}`;
    }
    if (schedule.cadence === "monthly") {
      return `Monthly day ${schedule.dayOfMonth} ${hm}${tzSuffix}`;
    }
    return `${hm}${tzSuffix}`;
  }
  if (schedule.type === "once") {
    const parsed = new Date(schedule.runAt);
    if (!Number.isNaN(parsed.getTime())) {
      const iso = parsed.toISOString();
      return `Once ${iso.slice(0, 16).replace("T", " ")} UTC`;
    }
    return `Once ${schedule.runAt}`;
  }
  return "Webhook · Read-only";
}

export function normalizeNativeProjection(
  raw: Record<string, unknown>,
  fallbackThreadId: string,
): OrchestrationV2ThreadProjection {
  const rawThread =
    raw.thread && typeof raw.thread === "object" && !Array.isArray(raw.thread)
      ? (raw.thread as Record<string, unknown>)
      : {};
  const thread = {
    ...rawThread,
    id: typeof rawThread.id === "string" && rawThread.id.length > 0 ? rawThread.id : fallbackThreadId,
  };
  return {
    ...raw,
    thread,
    runs: Array.isArray(raw.runs) ? raw.runs : [],
    attempts: Array.isArray(raw.attempts) ? raw.attempts : [],
    nodes: Array.isArray(raw.nodes) ? raw.nodes : [],
    subagents: Array.isArray(raw.subagents) ? raw.subagents : [],
    providerSessions: Array.isArray(raw.providerSessions) ? raw.providerSessions : [],
    providerThreads: Array.isArray(raw.providerThreads) ? raw.providerThreads : [],
    providerTurns: Array.isArray(raw.providerTurns) ? raw.providerTurns : [],
    runtimeRequests: Array.isArray(raw.runtimeRequests) ? raw.runtimeRequests : [],
    messages: Array.isArray(raw.messages) ? raw.messages : [],
    plans: Array.isArray(raw.plans) ? raw.plans : [],
    turnItems: Array.isArray(raw.turnItems) ? raw.turnItems : [],
    visibleTurnItems: Array.isArray(raw.visibleTurnItems) ? raw.visibleTurnItems : [],
    checkpointScopes: Array.isArray(raw.checkpointScopes) ? raw.checkpointScopes : [],
    checkpoints: Array.isArray(raw.checkpoints) ? raw.checkpoints : [],
    contextHandoffs: Array.isArray(raw.contextHandoffs) ? raw.contextHandoffs : [],
    contextTransfers: Array.isArray(raw.contextTransfers) ? raw.contextTransfers : [],
    updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : new Date().toISOString(),
  } as unknown as OrchestrationV2ThreadProjection;
}

export function normalizeNativeShellSnapshot(raw: Record<string, unknown>): OrchestrationV2ShellSnapshot {
  const snapshotSequence =
    typeof raw.snapshotSequence === "number" && Number.isSafeInteger(raw.snapshotSequence)
      ? raw.snapshotSequence
      : 0;
  return {
    ...raw,
    snapshotSequence,
    projects: Array.isArray(raw.projects) ? raw.projects : [],
    threads: Array.isArray(raw.threads) ? raw.threads : [],
    archivedThreads: Array.isArray(raw.archivedThreads) ? raw.archivedThreads : [],
    updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : new Date().toISOString(),
  } as unknown as OrchestrationV2ShellSnapshot;
}

/**
 * Append a live `orchestration_v2_command_output` chunk into a bounded per-item map.
 * Returns `true` if the buffer changed.
 */
export function appendCommandOutputChunk(
  buffers: Map<string, string>,
  itemId: string,
  frame: Readonly<Record<string, unknown>>,
): boolean {
  const chunk =
    typeof frame.delta === "string"
      ? frame.delta
      : typeof frame.text === "string"
        ? frame.text
        : typeof frame.chunk === "string"
          ? frame.chunk
          : typeof frame.data === "string"
            ? frame.data
            : typeof frame.output === "string"
              ? frame.output
              : "";
  const reset = frame.kind === "replace" || frame.kind === "snapshot" || frame.reset === true;
  if (chunk.length === 0 && !reset) return false;
  const previous = reset ? "" : (buffers.get(itemId) ?? "");
  let next = previous + chunk;
  if (next.length > MAX_COMMAND_OUTPUT_CHARS_PER_ITEM) {
    next = next.slice(next.length - MAX_COMMAND_OUTPUT_CHARS_PER_ITEM);
  }
  if (!buffers.has(itemId) && buffers.size >= MAX_TRACKED_COMMAND_OUTPUT_ITEMS) {
    const oldestKey = buffers.keys().next().value;
    if (oldestKey !== undefined) {
      buffers.delete(oldestKey);
    }
  }
  buffers.set(itemId, next);
  return true;
}

/**
 * Store a full turn-item body fetched on demand via `orchestration.getTurnItem`
 * (bounded to `MAX_TURN_ITEM_DETAIL_CHARS` and `MAX_TRACKED_COMMAND_OUTPUT_ITEMS`).
 */
export function storeHydratedTurnItemBody(
  buffers: Map<string, string>,
  hydratedIds: Set<string>,
  itemId: string,
  body: string,
): string {
  const bounded =
    body.length > MAX_TURN_ITEM_DETAIL_CHARS
      ? `${body.slice(0, MAX_TURN_ITEM_DETAIL_CHARS)}\n… [truncated]`
      : body;
  if (!buffers.has(itemId) && buffers.size >= MAX_TRACKED_COMMAND_OUTPUT_ITEMS) {
    const oldestKey = buffers.keys().next().value;
    if (oldestKey !== undefined) {
      buffers.delete(oldestKey);
      hydratedIds.delete(oldestKey);
    }
  }
  buffers.set(itemId, bounded);
  hydratedIds.add(itemId);
  return bounded;
}

function stringifyBoundedValue(value: unknown, maxChars: number = MAX_TURN_ITEM_DETAIL_CHARS): string | null {
  if (typeof value === "string") {
    if (value.length === 0) return null;
    return value.length > maxChars ? `${value.slice(0, maxChars)}\n… [truncated]` : value;
  }
  if (value === null || value === undefined) return null;
  try {
    const encoded = JSON.stringify(value, null, 2);
    if (!encoded || encoded === "{}" || encoded === "[]") return null;
    return encoded.length > maxChars ? `${encoded.slice(0, maxChars)}\n… [truncated]` : encoded;
  } catch {
    return null;
  }
}

function formatPlanStepsText(rawSteps: unknown, explanation?: unknown): string | null {
  if (!Array.isArray(rawSteps) || rawSteps.length === 0) {
    return typeof explanation === "string" && explanation.trim().length > 0 ? explanation.trim() : null;
  }
  const lines: string[] = [];
  if (typeof explanation === "string" && explanation.trim().length > 0) {
    lines.push(explanation.trim(), "");
  }
  for (const raw of rawSteps) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
    const step = raw as Record<string, unknown>;
    const text =
      typeof step.text === "string" && step.text.trim().length > 0
        ? step.text.trim()
        : typeof step.step === "string" && step.step.trim().length > 0
          ? step.step.trim()
          : null;
    if (!text) continue;
    const mark =
      step.status === "completed" ? "[x]" : step.status === "running" || step.status === "in_progress" ? "[~]" : "[ ]";
    lines.push(`${mark} ${text}`);
  }
  return lines.length > 0 ? lines.join("\n") : null;
}

function formatSearchResultsText(rawResults: unknown): string | null {
  if (!Array.isArray(rawResults) || rawResults.length === 0) return null;
  const lines: string[] = [];
  for (const raw of rawResults.slice(0, 40)) {
    if (typeof raw === "string") {
      if (raw.trim()) lines.push(raw.trim());
      continue;
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
    const r = raw as Record<string, unknown>;
    const pathOrUrl =
      typeof r.path === "string"
        ? r.path
        : typeof r.filePath === "string"
          ? r.filePath
          : typeof r.url === "string"
            ? r.url
            : typeof r.title === "string"
              ? r.title
              : null;
    const snippet =
      typeof r.line === "number"
        ? `:${r.line}`
        : typeof r.snippet === "string" && r.snippet.trim().length > 0
          ? ` — ${r.snippet.trim().slice(0, 120)}`
          : "";
    if (pathOrUrl) {
      lines.push(`${pathOrUrl}${snippet}`);
    }
  }
  if (rawResults.length > 40) {
    lines.push(`… +${rawResults.length - 40} more`);
  }
  return lines.length > 0 ? lines.join("\n") : null;
}

function firstNonEmptyLine(text: string, maxChars = 120): string {
  for (const line of text.split("\n")) {
    const trimmed = line.replace(/^#+\s*/, "").trim();
    if (trimmed.length > 0) {
      return trimmed.length > maxChars ? `${trimmed.slice(0, maxChars)}…` : trimmed;
    }
  }
  return "";
}

/**
 * Extract bounded displayable detail/output text from a raw `OrchestrationV2TurnItem`
 * returned by `orchestration.getTurnItem`.
 */
export function extractTurnItemDetailText(rawItem: Readonly<Record<string, unknown>>): string | null {
  if (typeof rawItem.type === "string") {
    const upstreamOutput = turnItemOutputText(rawItem as unknown as OrchestrationV2TurnItem);
    if (upstreamOutput && upstreamOutput.trim().length > 0) {
      return stringifyBoundedValue(upstreamOutput);
    }
  }
  if (rawItem.output && typeof rawItem.output === "object" && !Array.isArray(rawItem.output)) {
    const mcpOutput = mcpToolResultOutput(rawItem.output as Record<string, unknown>);
    const fromMcp = stringifyBoundedValue(mcpOutput);
    if (fromMcp) return fromMcp;
  }
  const fromOutput = stringifyBoundedValue(rawItem.output);
  if (fromOutput) return fromOutput;
  const fromText = stringifyBoundedValue(rawItem.text);
  if (fromText) return fromText;
  const fromMarkdown = stringifyBoundedValue(rawItem.markdown);
  if (fromMarkdown) return fromMarkdown;
  const fromDiff = stringifyBoundedValue(rawItem.diffStr) ?? stringifyBoundedValue(rawItem.patch);
  if (fromDiff) return fromDiff;
  const fromSteps = formatPlanStepsText(rawItem.steps, rawItem.explanation);
  if (fromSteps) return stringifyBoundedValue(fromSteps);
  const fromDetail = stringifyBoundedValue(rawItem.detail);
  if (fromDetail) return fromDetail;
  const fromResult = stringifyBoundedValue(rawItem.result);
  if (fromResult) return fromResult;
  const fromResults = formatSearchResultsText(rawItem.results);
  if (fromResults) return stringifyBoundedValue(fromResults);
  if (typeof rawItem.oldStr === "string" || typeof rawItem.newStr === "string") {
    return stringifyBoundedValue(synthesizeFileChangePatch(rawItem as Record<string, unknown>));
  }
  return null;
}

function mapRuntimeMode(raw: unknown): RuntimeMode {
  if (
    raw === "approval-required" ||
    raw === "auto-accept-edits" ||
    raw === "auto" ||
    raw === "full-access"
  ) {
    return raw;
  }
  return "approval-required";
}

/**
 * Normalize upstream `ProviderOptionSelections` (either the canonical array form
 * `[{ id, value }]` or the legacy object map `{ [id]: value }`) into both a canonical
 * array (`optionsList`) and an indexed lookup map (`options`), preserving `thought_level`,
 * `reasoningEffort`, and provider-specific boolean/select options without loss.
 */
export function normalizeModelOptionSelections(rawOptions: unknown): {
  readonly options: Readonly<Record<string, string | boolean>> | undefined;
  readonly optionsList: readonly ModelOptionSelection[] | undefined;
} {
  if (!rawOptions || typeof rawOptions !== "object") {
    return { options: undefined, optionsList: undefined };
  }
  const byId = new Map<string, string | boolean>();
  if (Array.isArray(rawOptions)) {
    for (const entry of rawOptions) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const rec = entry as Record<string, unknown>;
      const id = typeof rec.id === "string" ? rec.id.trim() : "";
      if (!id) continue;
      if (typeof rec.value === "string") {
        const val = rec.value.trim();
        if (val.length > 0) byId.set(id, val);
      } else if (typeof rec.value === "boolean") {
        byId.set(id, rec.value);
      }
    }
  } else {
    for (const [rawKey, rawVal] of Object.entries(rawOptions as Record<string, unknown>)) {
      const id = rawKey.trim();
      if (!id) continue;
      if (typeof rawVal === "string") {
        const val = rawVal.trim();
        if (val.length > 0) byId.set(id, val);
      } else if (typeof rawVal === "boolean") {
        byId.set(id, rawVal);
      }
    }
  }
  if (byId.size === 0) {
    return { options: undefined, optionsList: undefined };
  }
  const map: Record<string, string | boolean> = {};
  const list: ModelOptionSelection[] = [];
  for (const [id, value] of byId.entries()) {
    map[id] = value;
    list.push(Object.freeze({ id, value }));
  }
  return {
    options: Object.freeze(map),
    optionsList: Object.freeze(list),
  };
}

/** Encode a `ModelSelection`'s options into the canonical upstream array `[{ id, value }]`. */
export function encodeModelOptionSelections(
  selection: Pick<ModelSelection, "options" | "optionsList"> | null | undefined,
): readonly ModelOptionSelection[] | undefined {
  if (!selection) return undefined;
  if (Array.isArray(selection.optionsList) && selection.optionsList.length > 0) {
    return normalizeModelOptionSelections(selection.optionsList).optionsList;
  }
  if (selection.options && typeof selection.options === "object") {
    return normalizeModelOptionSelections(selection.options).optionsList;
  }
  return undefined;
}

export function mapModelSelection(
  rawModelSel: unknown,
  rawRuntimeMode: unknown,
  rawInteractionMode: unknown,
): ModelSelection | null {
  if (!rawModelSel || typeof rawModelSel !== "object" || Array.isArray(rawModelSel)) {
    return null;
  }
  const sel = rawModelSel as Record<string, unknown>;
  const provider =
    typeof sel.instanceId === "string" && sel.instanceId.trim().length > 0
      ? sel.instanceId.trim()
      : typeof sel.provider === "string" && sel.provider.trim().length > 0
        ? sel.provider.trim()
        : "codex";
  const model = typeof sel.model === "string" ? sel.model : "";
  const runtimeMode = mapRuntimeMode(rawRuntimeMode);
  const { options, optionsList } = normalizeModelOptionSelections(sel.options);
  return Object.freeze({
    provider,
    model,
    runtimeMode,
    ...(typeof rawInteractionMode === "string" ? { interactionMode: rawInteractionMode } : {}),
    ...(options ? { options } : {}),
    ...(optionsList ? { optionsList } : {}),
  });
}

function mapTurnItemStatus(
  status: unknown,
  outputIndicatesFailure?: unknown,
  exitCode?: unknown,
): ToolActivity["status"] {
  if (status === "declined" || status === "denied") return "denied";
  if (
    status === "failed" ||
    status === "error" ||
    status === "interrupted" ||
    outputIndicatesFailure === true ||
    (typeof exitCode === "number" && exitCode !== 0)
  ) {
    return "failed";
  }
  if (status === "completed" || status === "done") return "completed";
  return "running";
}

function synthesizeFileChangePatch(ti: Record<string, unknown>): string {
  if (typeof ti.diffStr === "string" && ti.diffStr.length > 0) {
    return ti.diffStr;
  }
  if (typeof ti.patch === "string" && ti.patch.length > 0) {
    return ti.patch;
  }
  const oldStr = typeof ti.oldStr === "string" ? ti.oldStr : null;
  const newStr = typeof ti.newStr === "string" ? ti.newStr : null;
  if (oldStr !== null || newStr !== null) {
    const lines: string[] = [];
    if (oldStr) {
      for (const line of oldStr.split("\n")) lines.push(`-${line}`);
    }
    if (newStr) {
      for (const line of newStr.split("\n")) lines.push(`+${line}`);
    }
    return lines.join("\n");
  }
  const additions = typeof ti.additions === "number" ? ti.additions : 0;
  const deletions = typeof ti.deletions === "number" ? ti.deletions : 0;
  return `+${additions} -${deletions}`;
}

export function deriveStatePatchFromNativeProjection(
  projection: OrchestrationV2ThreadProjection,
  ownerUserId: string,
  commandOutputByItemId?: ReadonlyMap<string, string>,
  hydratedTurnItemIds?: ReadonlySet<string>,
): DerivedNativeThreadView {
  const threadRec = projection.thread as unknown as Record<string, unknown>;
  const messages = (projection.messages as unknown as Array<Record<string, unknown>>) ?? [];
  const runs = (projection.runs as unknown as Array<Record<string, unknown>>) ?? [];
  const runtimeRequests = (projection.runtimeRequests as unknown as Array<Record<string, unknown>>) ?? [];
  const turnItems = (projection.turnItems as unknown as Array<Record<string, unknown>>) ?? [];
  const rawSubagents = (projection.subagents as unknown as Array<Record<string, unknown>>) ?? [];

  const items: TurnItem[] = messages.map((m, idx) => ({
    itemId: typeof m.id === "string" ? m.id : `msg-${idx}`,
    role: m.role === "user" ? "owner" : m.role === "system" ? "system" : "agent",
    text: typeof m.text === "string" ? m.text : "",
    createdAt: typeof m.createdAt === "string" ? m.createdAt : new Date().toISOString(),
  }));

  const pendingApprovals: PendingApproval[] = [];
  const pendingUserInputs: PendingUserInput[] = [];
  const seenApprovalIds = new Set<string>();
  const seenUserInputIds = new Set<string>();

  // Index turnItems for approval_request and user_input_request by requestId BEFORE iterating
  // runtimeRequests, because upstream OrchestrationV2 places rich question definitions and
  // approval prompts/fullAccessOverride on turnItems while runtimeRequests carries status.
  const approvalTurnItemByReqId = new Map<string, Record<string, unknown>>();
  const userInputTurnItemByReqId = new Map<string, Record<string, unknown>>();
  const runtimeRequestStatusById = new Map<string, string>();
  for (const req of runtimeRequests) {
    if (typeof req.id === "string" && typeof req.status === "string") {
      runtimeRequestStatusById.set(req.id, req.status);
    }
  }
  for (const ti of turnItems) {
    const tiType = typeof ti.type === "string" ? ti.type : "";
    const tiId = typeof ti.id === "string" ? ti.id : "";
    const requestId = typeof ti.requestId === "string" && ti.requestId.length > 0 ? ti.requestId : tiId;
    if (!requestId) continue;
    if (tiType === "approval_request") {
      approvalTurnItemByReqId.set(requestId, ti);
    } else if (tiType === "user_input_request") {
      userInputTurnItemByReqId.set(requestId, ti);
    }
  }

  const parseUserInputQuestions = (
    rawQuestions: unknown,
  ): readonly {
    readonly id: string;
    readonly header?: string;
    readonly question: string;
    readonly options?: readonly {
      readonly label: string;
      readonly description?: string;
      readonly value?: string;
    }[];
    readonly multiSelect?: boolean;
    readonly allowCustomAnswer?: boolean;
    readonly initialAnswer?: string;
    readonly required?: boolean;
  }[] => {
    if (!Array.isArray(rawQuestions)) return [];
    const parsed: Array<{
      readonly id: string;
      readonly header?: string;
      readonly question: string;
      readonly options?: readonly {
        readonly label: string;
        readonly description?: string;
        readonly value?: string;
      }[];
      readonly multiSelect?: boolean;
      readonly allowCustomAnswer?: boolean;
      readonly initialAnswer?: string;
      readonly required?: boolean;
    }> = [];
    for (let idx = 0; idx < rawQuestions.length; idx += 1) {
      const raw = rawQuestions[idx];
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
      const q = raw as Record<string, unknown>;
      const id =
        typeof q.id === "string" && q.id.trim().length > 0
          ? q.id.trim()
          : `question_${idx + 1}`;
      const questionText =
        typeof q.question === "string"
          ? q.question
          : typeof q.prompt === "string"
            ? q.prompt
            : "";
      const rawOpts = Array.isArray(q.options) ? q.options : [];
      const options = rawOpts
        .map((opt) => {
          if (typeof opt === "string") {
            return { label: opt };
          }
          if (!opt || typeof opt !== "object" || Array.isArray(opt)) return null;
          const o = opt as Record<string, unknown>;
          const label = typeof o.label === "string" ? o.label : typeof o.value === "string" ? o.value : "";
          if (!label) return null;
          return {
            label,
            ...(typeof o.description === "string" && o.description.length > 0
              ? { description: o.description }
              : {}),
            ...(typeof o.value === "string" ? { value: o.value } : {}),
          };
        })
        .filter((o): o is NonNullable<typeof o> => o !== null);
      parsed.push({
        id,
        ...(typeof q.header === "string" && q.header.trim().length > 0 ? { header: q.header.trim() } : {}),
        question: questionText,
        ...(options.length > 0 ? { options } : {}),
        ...(typeof q.multiSelect === "boolean" ? { multiSelect: q.multiSelect } : {}),
        ...(typeof q.allowCustomAnswer === "boolean" ? { allowCustomAnswer: q.allowCustomAnswer } : {}),
        ...(typeof q.initialAnswer === "string" ? { initialAnswer: q.initialAnswer } : {}),
        ...(typeof q.required === "boolean" ? { required: q.required } : {}),
      });
    }
    return parsed;
  };

  const buildPendingUserInput = (
    requestId: string,
    createdAt: string,
    reqObj?: Record<string, unknown>,
    tiObj?: Record<string, unknown>,
  ): PendingUserInput => {
    const questions = parseUserInputQuestions(tiObj?.questions ?? reqObj?.questions);
    const firstQuestion = questions[0];
    const prompt =
      (firstQuestion?.question && firstQuestion.question.length > 0 ? firstQuestion.question : null) ??
      (typeof tiObj?.prompt === "string" && tiObj.prompt.length > 0 ? tiObj.prompt : null) ??
      (typeof reqObj?.prompt === "string" && reqObj.prompt.length > 0 ? reqObj.prompt : null) ??
      (typeof reqObj?.description === "string" ? reqObj.description : "");
    const flatOptions =
      firstQuestion?.options && firstQuestion.options.length > 0
        ? firstQuestion.options.map((o) => o.label)
        : Array.isArray(reqObj?.options)
          ? reqObj.options.map((o) =>
              typeof o === "string"
                ? o
                : o && typeof o === "object" && typeof (o as Record<string, unknown>).label === "string"
                  ? String((o as Record<string, unknown>).label)
                  : String(o),
            ).filter(Boolean)
          : undefined;
    return {
      requestId,
      prompt,
      ...(flatOptions && flatOptions.length > 0 ? { options: flatOptions } : {}),
      ...(questions.length > 0 ? { questions } : {}),
      recipientUserId: ownerUserId,
      createdAt,
    };
  };

  for (const req of runtimeRequests) {
    if (req.status !== "pending" || typeof req.id !== "string") continue;
    const createdAt = typeof req.createdAt === "string" ? req.createdAt : new Date().toISOString();
    if (req.kind === "user-input" || req.kind === "user_input") {
      seenUserInputIds.add(req.id);
      const matchedTi = userInputTurnItemByReqId.get(req.id);
      pendingUserInputs.push(buildPendingUserInput(req.id, createdAt, req, matchedTi));
    } else {
      seenApprovalIds.add(req.id);
      const matchedTi = approvalTurnItemByReqId.get(req.id);
      pendingApprovals.push({
        requestId: req.id,
        toolKind:
          typeof matchedTi?.requestKind === "string"
            ? matchedTi.requestKind
            : typeof req.kind === "string"
              ? req.kind
              : "command",
        description:
          typeof matchedTi?.prompt === "string" && matchedTi.prompt.length > 0
            ? matchedTi.prompt
            : typeof matchedTi?.reason === "string" && matchedTi.reason.length > 0
              ? matchedTi.reason
              : typeof req.description === "string"
                ? req.description
                : typeof req.title === "string"
                  ? req.title
                  : "",
        allowAcceptAlways:
          req.allowAcceptAlways === true || matchedTi?.fullAccessOverride !== undefined,
        recipientUserId: ownerUserId,
        createdAt,
      });
    }
  }

  const pendingSecrets: PendingSecret[] = [];
  const toolActivities: ToolActivity[] = [];
  const diffHunksByPath = new Map<string, DiffHunk>();

  const isOpenTurnItemStatus = (status: unknown): boolean =>
    status === "waiting" || status === "pending" || status === "running" || status === "in_progress";

  for (const ti of turnItems) {
    const tiType = typeof ti.type === "string" ? ti.type : "";
    const tiId = typeof ti.id === "string" ? ti.id : "";

    if (tiType === "secret_request" && tiId) {
      const secretStatus = typeof ti.secretStatus === "string" ? ti.secretStatus : undefined;
      const isOpenSecret =
        secretStatus !== undefined
          ? secretStatus === "pending"
          : isOpenTurnItemStatus(ti.status);
      if (isOpenSecret) {
        const requestId = typeof ti.requestId === "string" && ti.requestId.length > 0 ? ti.requestId : tiId;
        const rawFields = Array.isArray(ti.fields) ? (ti.fields as Array<Record<string, unknown>>) : [];
        pendingSecrets.push({
          requestId,
          label: typeof ti.label === "string" ? ti.label : "Secret",
          reason: typeof ti.reason === "string" ? ti.reason : "",
          delivery: ti.delivery === "file" ? "file" : "secretRef",
          fields: rawFields.map((f) => ({
            name: typeof f.name === "string" ? f.name : "secret",
            label: typeof f.label === "string" ? f.label : "Secret",
            ...(typeof f.secret === "boolean" ? { secret: f.secret } : {}),
          })),
          recipientUserId: ownerUserId,
          createdAt: typeof ti.createdAt === "string" ? ti.createdAt : new Date().toISOString(),
        });
      }
      continue;
    }

    if (tiType === "approval_request" && isOpenTurnItemStatus(ti.status)) {
      const requestId = typeof ti.requestId === "string" && ti.requestId.length > 0 ? ti.requestId : tiId;
      const rrStatus = runtimeRequestStatusById.get(requestId);
      if (requestId && !seenApprovalIds.has(requestId) && (rrStatus === undefined || rrStatus === "pending")) {
        seenApprovalIds.add(requestId);
        pendingApprovals.push({
          requestId,
          toolKind: typeof ti.requestKind === "string" ? ti.requestKind : "command",
          description:
            typeof ti.prompt === "string"
              ? ti.prompt
              : typeof ti.reason === "string"
                ? ti.reason
                : "",
          allowAcceptAlways: ti.fullAccessOverride !== undefined,
          recipientUserId: ownerUserId,
          createdAt: typeof ti.createdAt === "string" ? ti.createdAt : new Date().toISOString(),
        });
      }
      continue;
    }

    if (tiType === "user_input_request" && isOpenTurnItemStatus(ti.status)) {
      const requestId = typeof ti.requestId === "string" && ti.requestId.length > 0 ? ti.requestId : tiId;
      const rrStatus = runtimeRequestStatusById.get(requestId);
      if (requestId && !seenUserInputIds.has(requestId) && (rrStatus === undefined || rrStatus === "pending")) {
        seenUserInputIds.add(requestId);
        const createdAt = typeof ti.createdAt === "string" ? ti.createdAt : new Date().toISOString();
        pendingUserInputs.push(buildPendingUserInput(requestId, createdAt, undefined, ti));
      }
      continue;
    }

    const isItemTruncated = (item: Record<string, unknown>, id: string): boolean => {
      if (hydratedTurnItemIds?.has(id)) return false;
      return Boolean(
        item.outputOmitted === true ||
          item.bodyTruncated === true ||
          item.outputTruncated === true ||
          item.detailTruncated === true,
      );
    };

    if (tiType === "command_execution" && tiId) {
      const cmdInput = typeof ti.input === "string" ? ti.input.trim() : "";
      const streamed = commandOutputByItemId?.get(tiId);
      const upstreamCmdOutput = commandItemOutput(
        ti as unknown as Extract<OrchestrationV2TurnItem, { type: "command_execution" }>,
      );
      const output =
        streamed !== undefined && streamed.length > 0
          ? streamed
          : typeof upstreamCmdOutput === "string"
            ? upstreamCmdOutput
            : typeof ti.output === "string"
              ? ti.output
              : "";
      const trailingLine = output
        ? output
            .trim()
            .split("\n")
            .slice(-1)[0]
            ?.trim()
        : "";
      const summary =
        cmdInput && trailingLine
          ? `${cmdInput} — ${trailingLine.slice(0, 120)}`
          : cmdInput || trailingLine || "command";
      const exitCode =
        typeof ti.exitCode === "number" && Number.isFinite(ti.exitCode) ? ti.exitCode : undefined;
      const outputIndicatesFailure =
        ti.outputIndicatesFailure === true ||
        commandIndicatesFailure({ exitCode, output: output || undefined });
      const bodyTruncated = isItemTruncated(ti, tiId);
      toolActivities.push({
        activityId: tiId,
        toolKind: "command",
        status: mapTurnItemStatus(ti.status, outputIndicatesFailure, ti.exitCode),
        summary,
        ...(cmdInput ? { command: cmdInput } : {}),
        ...(output.length > 0 ? { output } : {}),
        ...(exitCode !== undefined ? { exitCode } : {}),
        ...(bodyTruncated ? { bodyTruncated: true } : {}),
      });
      continue;
    }

    if (tiType === "file_change" && tiId) {
      const rawFilePath =
        typeof ti.fileName === "string" && ti.fileName.length > 0
          ? ti.fileName
          : typeof ti.path === "string" && ti.path.length > 0
            ? ti.path
            : null;
      const filePath = rawFilePath ? unquoteGitPatchPath(rawFilePath) : null;
      if (filePath) {
        const patch = synthesizeFileChangePatch(ti);
        diffHunksByPath.set(filePath, { filePath, patch });
        const hydrated = commandOutputByItemId?.get(tiId);
        const bodyTruncated = isItemTruncated(ti, tiId);
        toolActivities.push({
          activityId: tiId,
          toolKind: "file_change",
          status: mapTurnItemStatus(ti.status),
          summary: filePath,
          ...(hydrated && hydrated.length > 0
            ? { output: hydrated }
            : patch.length > 0
              ? { detail: patch }
              : {}),
          ...(bodyTruncated ? { bodyTruncated: true } : {}),
        });
      }
      continue;
    }

    if ((tiType === "file_search" || tiType === "web_search") && tiId) {
      const pattern =
        typeof ti.pattern === "string"
          ? ti.pattern
          : Array.isArray(ti.patterns) && ti.patterns.length > 0
            ? ti.patterns.map(String).join(", ")
            : undefined;
      const hydrated = commandOutputByItemId?.get(tiId);
      const searchDetail = formatSearchResultsText(ti.results);
      const bodyTruncated = isItemTruncated(ti, tiId);
      toolActivities.push({
        activityId: tiId,
        toolKind: tiType,
        status: mapTurnItemStatus(ti.status),
        ...(pattern ? { summary: pattern } : {}),
        ...(hydrated && hydrated.length > 0 ? { output: hydrated } : {}),
        ...(searchDetail ? { detail: searchDetail } : {}),
        ...(bodyTruncated ? { bodyTruncated: true } : {}),
      });
      continue;
    }

    if (tiType === "dynamic_tool" && tiId) {
      const toolName =
        typeof ti.toolName === "string" && ti.toolName.trim().length > 0 ? ti.toolName.trim() : "tool";
      const hydrated = commandOutputByItemId?.get(tiId);
      const output =
        hydrated && hydrated.length > 0
          ? hydrated
          : stringifyBoundedValue(ti.output, MAX_COMMAND_OUTPUT_CHARS_PER_ITEM) ?? undefined;
      const detail = stringifyBoundedValue(ti.input, MAX_COMMAND_OUTPUT_CHARS_PER_ITEM) ?? undefined;
      const summary =
        typeof ti.viewedImagePath === "string" && ti.viewedImagePath.trim().length > 0
          ? ti.viewedImagePath.trim()
          : detail
            ? firstNonEmptyLine(detail, 120)
            : undefined;
      const bodyTruncated = isItemTruncated(ti, tiId);
      toolActivities.push({
        activityId: tiId,
        toolKind: toolName,
        status: mapTurnItemStatus(ti.status),
        ...(summary ? { summary } : {}),
        ...(output ? { output } : {}),
        ...(detail ? { detail } : {}),
        ...(bodyTruncated ? { bodyTruncated: true } : {}),
      });
      continue;
    }

    if (tiType === "reasoning" && tiId) {
      const hydrated = commandOutputByItemId?.get(tiId);
      const text =
        hydrated && hydrated.length > 0
          ? hydrated
          : typeof ti.text === "string"
            ? ti.text
            : "";
      const summary = firstNonEmptyLine(text, 120) || "Reasoning";
      const bodyTruncated = isItemTruncated(ti, tiId);
      toolActivities.push({
        activityId: tiId,
        toolKind: "reasoning",
        status: ti.streaming === true ? "running" : mapTurnItemStatus(ti.status),
        summary,
        ...(text.length > 0 ? { output: text } : {}),
        ...(bodyTruncated ? { bodyTruncated: true } : {}),
      });
      continue;
    }

    if ((tiType === "proposed_plan" || tiType === "todo_list" || tiType === "plan") && tiId) {
      const hydrated = commandOutputByItemId?.get(tiId);
      let output: string | null = hydrated && hydrated.length > 0 ? hydrated : null;
      let summary = "Plan";
      if (tiType === "proposed_plan") {
        const md = typeof ti.markdown === "string" ? ti.markdown : "";
        if (!output && md.length > 0) output = md;
        summary = firstNonEmptyLine(output ?? "", 120) || "Plan";
      } else {
        const stepsText = formatPlanStepsText(ti.steps, ti.explanation);
        if (!output && stepsText) output = stepsText;
        if (Array.isArray(ti.steps) && ti.steps.length > 0) {
          const done = ti.steps.filter(
            (s) => s && typeof s === "object" && (s as Record<string, unknown>).status === "completed",
          ).length;
          summary = `${done}/${ti.steps.length} steps`;
        } else if (typeof ti.summary === "string" && ti.summary.trim().length > 0) {
          summary = ti.summary.trim().slice(0, 120);
        } else if (output) {
          summary = firstNonEmptyLine(output, 120) || "Plan";
        }
      }
      const bodyTruncated = isItemTruncated(ti, tiId);
      toolActivities.push({
        activityId: tiId,
        toolKind: "plan",
        status: ti.streaming === true ? "running" : mapTurnItemStatus(ti.status),
        summary,
        ...(output ? { output } : {}),
        ...(bodyTruncated ? { bodyTruncated: true } : {}),
      });
      continue;
    }

    if (tiType === "tool_activity" && tiId) {
      const hydrated = commandOutputByItemId?.get(tiId);
      const output =
        hydrated && hydrated.length > 0
          ? hydrated
          : typeof ti.output === "string" && ti.output.length > 0
            ? ti.output
            : typeof ti.result === "string" && ti.result.length > 0
              ? ti.result
              : undefined;
      const detail =
        typeof ti.detail === "string" && ti.detail.length > 0
          ? ti.detail
          : typeof ti.input === "string" && ti.input.length > 0
            ? ti.input
            : undefined;
      const bodyTruncated = isItemTruncated(ti, tiId);
      toolActivities.push({
        activityId: tiId,
        toolKind:
          typeof ti.toolKind === "string"
            ? ti.toolKind
            : typeof ti.title === "string"
              ? ti.title
              : "tool",
        status: mapTurnItemStatus(ti.status),
        ...(typeof ti.summary === "string" ? { summary: ti.summary } : {}),
        ...(output ? { output } : {}),
        ...(detail ? { detail } : {}),
        ...(bodyTruncated ? { bodyTruncated: true } : {}),
      });
    }
  }

  let activeRunId: string | null = null;
  let runState: RunState = "ready";
  const queuedTurns: QueuedTurn[] = [];
  for (const r of runs) {
    const status = typeof r.status === "string" ? r.status : "";
    const id = typeof r.id === "string" ? r.id : "";
    if (status === "queued" && id) {
      const message = items.find(item => item.itemId === r.userMessageId);
      queuedTurns.push({
        queueId: id,
        text: message?.text ?? (typeof r.prompt === "string" ? r.prompt : ""),
        createdAt: typeof r.requestedAt === "string" ? r.requestedAt :
          message?.createdAt ?? (typeof r.createdAt === "string" ? r.createdAt : new Date().toISOString()),
      });
    }
    if (status === "preparing" || status === "starting" || status === "running" || status === "waiting") {
      activeRunId = id || activeRunId;
      runState = status === "waiting" ? "waiting" : "working";
    }
  }
  if (pendingApprovals.length > 0 || pendingUserInputs.length > 0 || pendingSecrets.length > 0) {
    runState = "waiting";
  } else if (runState === "ready" && runs.length > 0) {
    const latest = runs[runs.length - 1]!;
    if (latest.status === "failed") runState = "error";
  }

  const modelSelection = mapModelSelection(
    threadRec.modelSelection,
    threadRec.runtimeMode,
    threadRec.interactionMode,
  );

  const subagents: SubagentSummary[] = rawSubagents.map((s, idx) => {
    const childThreadId =
      typeof s.childThreadId === "string" && s.childThreadId.trim().length > 0
        ? s.childThreadId.trim()
        : undefined;
    const title =
      typeof s.title === "string" && s.title.trim().length > 0 ? s.title.trim() : undefined;
    const role =
      typeof s.role === "string" && s.role.trim().length > 0
        ? s.role.trim()
        : title ?? (typeof s.label === "string" && s.label.trim().length > 0 ? s.label.trim() : "subagent");
    return {
      subagentId: typeof s.id === "string" ? s.id : `sub-${idx}`,
      ...(typeof s.runId === "string" ? { runId: s.runId } : {}),
      ...(childThreadId ? { childThreadId } : {}),
      ...(title ? { title } : {}),
      role,
      state:
        s.status === "running" || s.status === "starting" || s.status === "pending"
          ? "working"
          : s.status === "waiting"
            ? "waiting"
            : s.status === "failed"
              ? "error"
              : "ready",
    };
  });

  const rawPrs = Array.isArray(threadRec.pullRequests)
    ? (threadRec.pullRequests as Array<Record<string, unknown>>)
    : [];
  const linkedPrs: LinkedPr[] = rawPrs
    .filter((pr) => typeof pr.url === "string" && typeof pr.number === "number")
    .map((pr) => {
      const snap =
        pr.snapshot && typeof pr.snapshot === "object" && !Array.isArray(pr.snapshot)
          ? (pr.snapshot as Record<string, unknown>)
          : null;
      const watch =
        pr.watch && typeof pr.watch === "object" && !Array.isArray(pr.watch)
          ? (pr.watch as Record<string, unknown>)
          : null;
      const rawState = snap?.state ?? pr.state;
      const host =
        typeof pr.host === "string" && pr.host.trim().length > 0 ? pr.host.trim() : undefined;
      const title =
        typeof snap?.title === "string" && snap.title.trim().length > 0 ? snap.title.trim() : undefined;
      const checksState =
        typeof snap?.checksState === "string" && snap.checksState.trim().length > 0
          ? snap.checksState.trim()
          : undefined;
      const reviewDecision =
        typeof snap?.reviewDecision === "string" && snap.reviewDecision.trim().length > 0
          ? snap.reviewDecision.trim()
          : undefined;
      const failedChecks =
        watch && Array.isArray(watch.failedChecks)
          ? Object.freeze(
              watch.failedChecks.filter((c): c is string => typeof c === "string" && c.trim().length > 0),
            )
          : undefined;
      const watching = watch !== null;
      const watchUntil: "checks" | "merged" | undefined = watch
        ? watch.until === "merged"
          ? "merged"
          : "checks"
        : undefined;
      return {
        ...(host ? { host } : {}),
        repository: typeof pr.repository === "string" ? pr.repository : "",
        number: Number(pr.number),
        url: String(pr.url),
        state: rawState === "merged" || rawState === "closed" ? rawState : "open",
        ...(title ? { title } : {}),
        ...(typeof snap?.isDraft === "boolean" ? { isDraft: snap.isDraft } : {}),
        ...(checksState ? { checksState } : {}),
        ...(reviewDecision ? { reviewDecision } : {}),
        ...(watching ? { watching: true } : {}),
        ...(watchUntil ? { watchUntil } : {}),
        ...(failedChecks && failedChecks.length > 0 ? { failedChecks } : {}),
      };
    });

  const timelineWindow = (projection as unknown as Record<string, unknown>).timelineWindow as
    | Record<string, unknown>
    | undefined;
  const hasMoreOnHost = timelineWindow?.hasOlderTurnItems === true;

  const orderedDiffHunks = orderDiffFilesForReview(
    [...diffHunksByPath.values()].map((hunk) => {
      const additionLines: string[] = [];
      const deletionLines: string[] = [];
      for (const line of hunk.patch.split("\n")) {
        if (line.startsWith("+") && !line.startsWith("+++ ")) additionLines.push(line.slice(1));
        else if (line.startsWith("-") && !line.startsWith("--- ")) deletionLines.push(line.slice(1));
      }
      return { hunk, additionLines, deletionLines };
    }),
    (entry) => entry.hunk.filePath,
  ).map((entry) => entry.hunk);

  return {
    activeRunId,
    runState,
    modelSelection,
    items: Object.freeze(items),
    toolActivities: Object.freeze(toolActivities),
    diffHunks: Object.freeze(orderedDiffHunks),
    pendingApprovals: Object.freeze(pendingApprovals),
    pendingUserInputs: Object.freeze(pendingUserInputs),
    pendingSecrets: Object.freeze(pendingSecrets),
    queuedTurns: Object.freeze(queuedTurns),
    subagents: Object.freeze(subagents),
    linkedPrs: Object.freeze(linkedPrs),
    hasMoreOnHost,
  };
}

function mapShellThreadStatus(rawStatus: unknown, hasPendingRequest: boolean): RunState {
  if (hasPendingRequest) return "waiting";
  if (rawStatus === "running" || rawStatus === "starting" || rawStatus === "preparing") {
    return "working";
  }
  if (rawStatus === "waiting" || rawStatus === "needs_input" || rawStatus === "waiting_for_approval") {
    return "waiting";
  }
  if (rawStatus === "error" || rawStatus === "failed") {
    return "error";
  }
  return "ready";
}

function nonEmptyShellString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

/**
 * The engine's reason for a thread's failed run, in the `{ code, message }` shape the thread
 * view's banner reads. Null when the thread shell carries no reason.
 */
export function hostThreadRunError(
  thread: Pick<HostThreadSummary, "lastError" | "lastErrorClass" | "lastErrorCode"> | null | undefined,
): { readonly code: string; readonly message: string } | null {
  const message = thread?.lastError ?? null;
  if (!message) return null;
  return Object.freeze({
    code: thread?.lastErrorCode ?? thread?.lastErrorClass ?? "run_failed",
    message,
  });
}

function classifyHostThreadKind(
  threadRec: Record<string, unknown>,
  isInbox: boolean,
): HostThreadKind {
  if (isInbox) return "inbox";
  if (threadRec.delegatedFrom != null) return "subagent";
  if (threadRec.forkedFrom != null) return "fork";
  const historyOrigin = threadRec.historyOrigin;
  if (
    threadRec.workflowRun != null ||
    historyOrigin === "scheduled" ||
    (historyOrigin &&
      typeof historyOrigin === "object" &&
      (historyOrigin as Record<string, unknown>).kind === "scheduled")
  ) {
    return "scheduled";
  }
  if (typeof threadRec.worktreePath === "string" && threadRec.worktreePath.length > 0) {
    return "worktree";
  }
  return "thread";
}

/**
 * Derive immutable `HostProjectSummary[]` and `HostThreadSummary[]` from an
 * `OrchestrationV2ShellSnapshot`, cross-referencing active seat inbox bindings.
 */
export function deriveHostProjectsAndThreads(
  shellSnapshot: OrchestrationV2ShellSnapshot | null,
  seatBindings: readonly AgentThreadBindingDescriptor[] = [],
): {
  readonly projects: readonly HostProjectSummary[];
  readonly threads: readonly HostThreadSummary[];
} {
  if (!shellSnapshot) {
    return {
      projects: Object.freeze([]),
      threads: Object.freeze([]),
    };
  }

  const bindingByThreadId = new Map<string, AgentThreadBindingDescriptor>();
  for (const b of seatBindings) {
    const inboxId = b.inboxThreadId ?? b.engineThreadId ?? null;
    if (inboxId) {
      bindingByThreadId.set(inboxId, b);
    }
  }

  const projects: HostProjectSummary[] = [];
  for (const rawProject of shellSnapshot.projects as unknown as Array<Record<string, unknown>>) {
    const projectId = typeof rawProject.id === "string" ? rawProject.id : "";
    if (!projectId || rawProject.archivedAt != null) continue;
    const rawTracked = Array.isArray(rawProject.trackedFolders)
      ? rawProject.trackedFolders
      : rawProject.trackedFolders &&
          typeof rawProject.trackedFolders === "object" &&
          Array.isArray((rawProject.trackedFolders as Record<string, unknown>).folders)
        ? ((rawProject.trackedFolders as Record<string, unknown>).folders as unknown[])
        : [];
    const trackedFolders: HostTrackedFolder[] = [];
    const seenTracked = new Set<string>();
    for (const tf of rawTracked) {
      if (!tf || typeof tf !== "object" || Array.isArray(tf)) continue;
      const rec = tf as Record<string, unknown>;
      const path = typeof rec.path === "string" ? rec.path.trim() : "";
      if (!path || seenTracked.has(path)) continue;
      seenTracked.add(path);
      const name =
        typeof rec.name === "string" && rec.name.trim().length > 0
          ? rec.name.trim()
          : path.split("/").filter(Boolean).pop() ?? path;
      trackedFolders.push(Object.freeze({ name, path }));
    }
    const defaultModelSelection = mapModelSelection(
      rawProject.defaultModelSelection,
      "approval-required",
      undefined,
    );
    projects.push(
      Object.freeze({
        projectId,
        title:
          typeof rawProject.title === "string" && rawProject.title.trim().length > 0
            ? rawProject.title.trim()
            : typeof rawProject.name === "string" && rawProject.name.trim().length > 0
              ? rawProject.name.trim()
              : projectId,
        workspaceRoot:
          typeof rawProject.workspaceRoot === "string" && rawProject.workspaceRoot.length > 0
            ? rawProject.workspaceRoot
            : null,
        defaultBranch:
          typeof rawProject.defaultBranch === "string" && rawProject.defaultBranch.length > 0
            ? rawProject.defaultBranch
            : null,
        ...(trackedFolders.length > 0 ? { trackedFolders: Object.freeze(trackedFolders) } : {}),
        ...(defaultModelSelection ? { defaultModelSelection } : {}),
      }),
    );
  }

  const threads: HostThreadSummary[] = [];
  for (const rawThread of shellSnapshot.threads as unknown as Array<Record<string, unknown>>) {
    const threadId = typeof rawThread.id === "string" ? rawThread.id : "";
    if (!threadId) continue;
    if (rawThread.archivedAt != null) continue;
    const binding = bindingByThreadId.get(threadId) ?? null;
    const isInbox = binding !== null;
    const rawPendingReq =
      rawThread.pendingRuntimeRequest &&
      typeof rawThread.pendingRuntimeRequest === "object" &&
      !Array.isArray(rawThread.pendingRuntimeRequest)
        ? (rawThread.pendingRuntimeRequest as Record<string, unknown>)
        : null;
    const pendingRuntimeRequest: HostPendingRuntimeRequestSummary | null =
      rawPendingReq && typeof rawPendingReq.id === "string" && rawPendingReq.id.trim().length > 0
        ? Object.freeze({
            id: rawPendingReq.id.trim(),
            kind:
              typeof rawPendingReq.kind === "string" && rawPendingReq.kind.trim().length > 0
                ? rawPendingReq.kind.trim()
                : "approval",
            createdAt:
              typeof rawPendingReq.createdAt === "string" && rawPendingReq.createdAt.length > 0
                ? rawPendingReq.createdAt
                : typeof rawThread.updatedAt === "string"
                  ? rawThread.updatedAt
                  : "",
            ...(typeof rawPendingReq.blocking === "boolean" ? { blocking: rawPendingReq.blocking } : {}),
            ...(typeof rawPendingReq.userOnly === "boolean" ? { userOnly: rawPendingReq.userOnly } : {}),
          })
        : null;
    const hasPendingRequest = rawThread.pendingRuntimeRequest != null;
    const lineage =
      rawThread.lineage && typeof rawThread.lineage === "object" && !Array.isArray(rawThread.lineage)
        ? (rawThread.lineage as Record<string, unknown>)
        : null;
    const parentThreadId =
      typeof lineage?.parentThreadId === "string" && lineage.parentThreadId.length > 0
        ? lineage.parentThreadId
        : null;
    const rootThreadId =
      typeof lineage?.rootThreadId === "string" && lineage.rootThreadId.length > 0
        ? lineage.rootThreadId
        : null;

    threads.push(
      Object.freeze({
        threadId,
        projectId: typeof rawThread.projectId === "string" ? rawThread.projectId : "",
        title:
          typeof rawThread.title === "string" && rawThread.title.trim().length > 0
            ? rawThread.title.trim()
            : threadId,
        kind: classifyHostThreadKind(rawThread, isInbox),
        runState: mapShellThreadStatus(rawThread.status, hasPendingRequest),
        activeRunId:
          typeof rawThread.activeRunId === "string" && rawThread.activeRunId.length > 0
            ? rawThread.activeRunId
            : null,
        branch: typeof rawThread.branch === "string" && rawThread.branch.length > 0 ? rawThread.branch : null,
        worktreePath:
          typeof rawThread.worktreePath === "string" && rawThread.worktreePath.length > 0
            ? rawThread.worktreePath
            : null,
        parentThreadId,
        rootThreadId,
        hasPendingRequest,
        ...(pendingRuntimeRequest ? { pendingRuntimeRequest } : {}),
        pinned: typeof rawThread.pinnedAt === "string" && rawThread.pinnedAt.length > 0,
        settled:
          rawThread.settledOverride === "settled" ||
          (typeof rawThread.settledAt === "string" && rawThread.settledAt.length > 0),
        updatedAt: typeof rawThread.updatedAt === "string" ? rawThread.updatedAt : "",
        createdAt: typeof rawThread.createdAt === "string" ? rawThread.createdAt : "",
        isInbox,
        boundBindingId: binding?.bindingId ?? null,
        boundPrincipalId: binding?.principalId ?? null,
        modelSelection: mapModelSelection(
          rawThread.modelSelection,
          rawThread.runtimeMode,
          rawThread.interactionMode,
        ),
        lastError: nonEmptyShellString(rawThread.lastError),
        lastErrorClass: nonEmptyShellString(rawThread.lastErrorClass),
        lastErrorCode: nonEmptyShellString(rawThread.lastErrorCode),
      }),
    );
  }

  threads.sort((a, b) => {
    if (a.isInbox !== b.isInbox) return a.isInbox ? -1 : 1;
    if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
    if (a.hasPendingRequest !== b.hasPendingRequest) return a.hasPendingRequest ? -1 : 1;
    return b.updatedAt.localeCompare(a.updatedAt) || a.threadId.localeCompare(b.threadId);
  });

  return {
    projects: Object.freeze(projects),
    threads: Object.freeze(threads),
  };
}

/**
 * Normalize a `vcs.listRefs` RPC result into a deduplicated, sorted list of `HostVcsRef` entries.
 */
export function normalizeHostVcsRefs(raw: unknown): readonly HostVcsRef[] {
  let items: unknown[] = [];
  if (Array.isArray(raw)) {
    items = raw;
  } else if (raw && typeof raw === "object") {
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj.refs)) items = obj.refs;
    else if (Array.isArray(obj.branches)) items = obj.branches;
  }
  const seen = new Set<string>();
  const refs: HostVcsRef[] = [];
  for (const item of items) {
    if (typeof item === "string") {
      const name = item.trim();
      if (!name) continue;
      const key = `local:${name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      refs.push(Object.freeze({ name, kind: "local" }));
      continue;
    }
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const name =
      typeof rec.name === "string" && rec.name.trim().length > 0
        ? rec.name.trim()
        : typeof rec.ref === "string" && rec.ref.trim().length > 0
          ? rec.ref.trim()
          : "";
    if (!name) continue;
    const kind: "local" | "remote" =
      rec.kind === "remote" || rec.isRemote === true ? "remote" : "local";
    const key = `${kind}:${name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    refs.push(
      Object.freeze({
        name,
        kind,
        ...(rec.isCurrent === true || rec.current === true ? { isCurrent: true } : {}),
        ...(typeof rec.worktreePath === "string" && rec.worktreePath.trim().length > 0
          ? { worktreePath: rec.worktreePath.trim() }
          : {}),
      }),
    );
  }
  refs.sort((a, b) => {
    if (Boolean(a.isCurrent) !== Boolean(b.isCurrent)) return a.isCurrent ? -1 : 1;
    if (a.kind !== b.kind) return a.kind === "local" ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
  return Object.freeze(refs);
}

/* ---------------- Cursor-Based Thread History Paging Helpers ---------------- */

export interface ThreadSnapshotHistoryMeta {
  readonly historyCursor: string | null;
  readonly hasMoreHistory: boolean;
}

/** Extract bounded-snapshot history pagination cursor & flag from an `OrchestrationV2ThreadStreamItem`. */
export function extractThreadSnapshotHistoryMeta(
  item: Record<string, unknown>,
  fallbackHasMore = false,
): ThreadSnapshotHistoryMeta {
  const cursor =
    typeof item.historyCursor === "string" && item.historyCursor.trim().length > 0
      ? item.historyCursor.trim()
      : null;
  const hasMoreHistory =
    typeof item.hasMoreHistory === "boolean"
      ? item.hasMoreHistory
      : cursor !== null || fallbackHasMore;
  return { historyCursor: cursor, hasMoreHistory };
}

export interface NormalizedThreadHistoryPage {
  readonly snapshotSequence: number | null;
  readonly items: readonly TurnItem[];
  readonly toolActivities: readonly ToolActivity[];
  readonly diffHunks: readonly DiffHunk[];
  readonly subagents: readonly SubagentSummary[];
  readonly nextCursor: string | null;
  readonly hasMoreHistory: boolean;
}

/**
 * Normalize an upstream `OrchestrationV2ThreadHistoryPage` (`items`, `subagents`, `nextCursor`,
 * `hasMoreHistory`, `snapshotSequence`) into bounded historical transcript items without
 * ever emitting live pending approvals/questions/secrets.
 */
export function normalizeThreadHistoryPage(
  raw: Record<string, unknown>,
  ownerUserId: string,
): NormalizedThreadHistoryPage {
  const snapshotSequence =
    typeof raw.snapshotSequence === "number" && Number.isSafeInteger(raw.snapshotSequence)
      ? raw.snapshotSequence
      : null;
  const nextCursor =
    typeof raw.nextCursor === "string" && raw.nextCursor.trim().length > 0
      ? raw.nextCursor.trim()
      : null;
  const hasMoreHistory = raw.hasMoreHistory === true && nextCursor !== null;

  const rawItems = Array.isArray(raw.items) ? (raw.items as Array<Record<string, unknown>>) : [];
  const rawMessages: Array<Record<string, unknown>> = [];
  const rawTurnItems: Array<Record<string, unknown>> = [];
  for (const entry of rawItems) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
    // Upstream `OrchestrationV2ProjectedTurnItem` may wrap `{ item: { type, ... } }` or be flat.
    const inner =
      entry.item && typeof entry.item === "object" && !Array.isArray(entry.item)
        ? { ...entry, ...(entry.item as Record<string, unknown>) }
        : entry;
    const type = typeof inner.type === "string" ? inner.type : "";
    if (
      type === "user_message" ||
      type === "assistant_message" ||
      type === "message" ||
      (typeof inner.role === "string" && typeof inner.text === "string" && !type)
    ) {
      rawMessages.push({
        id: inner.id ?? entry.id,
        role:
          inner.role ??
          (type === "user_message" ? "user" : type === "assistant_message" ? "assistant" : "assistant"),
        text: typeof inner.text === "string" ? inner.text : typeof inner.content === "string" ? inner.content : "",
        createdAt: inner.createdAt ?? entry.createdAt ?? "",
      });
    } else {
      rawTurnItems.push(inner);
    }
  }
  const rawSubagents = Array.isArray(raw.subagents)
    ? (raw.subagents as Array<Record<string, unknown>>)
    : [];

  const syntheticProjection = normalizeNativeProjection(
    {
      thread: { id: "history-page" },
      messages: rawMessages,
      turnItems: rawTurnItems,
      subagents: rawSubagents,
      runs: [],
      runtimeRequests: [],
    },
    "history-page",
  );
  const derived = deriveStatePatchFromNativeProjection(syntheticProjection, ownerUserId);
  return {
    snapshotSequence,
    items: derived.items,
    toolActivities: derived.toolActivities,
    diffHunks: derived.diffHunks,
    subagents: derived.subagents,
    nextCursor,
    hasMoreHistory,
  };
}

/**
 * Prepend an older history page ahead of existing live transcript state, deduplicating strictly
 * by ID so live items, active runs, and resolved/open runtime requests are NEVER clobbered.
 */
export function prependHistoryPageToLists(
  current: {
    readonly items: readonly TurnItem[];
    readonly toolActivities: readonly ToolActivity[];
    readonly diffHunks: readonly DiffHunk[];
    readonly subagents: readonly SubagentSummary[];
  },
  page: NormalizedThreadHistoryPage,
): {
  readonly items: readonly TurnItem[];
  readonly toolActivities: readonly ToolActivity[];
  readonly diffHunks: readonly DiffHunk[];
  readonly subagents: readonly SubagentSummary[];
} {
  const existingItemIds = new Set(current.items.map((i) => i.itemId));
  const prependedItems = page.items.filter((i) => !existingItemIds.has(i.itemId));

  const existingActIds = new Set(current.toolActivities.map((a) => a.activityId));
  const prependedActivities = page.toolActivities.filter((a) => !existingActIds.has(a.activityId));

  const existingDiffPaths = new Set(current.diffHunks.map((d) => d.filePath));
  const prependedDiffs = page.diffHunks.filter((d) => !existingDiffPaths.has(d.filePath));

  const existingSubIds = new Set(current.subagents.map((s) => s.subagentId));
  const prependedSubagents = page.subagents.filter((s) => !existingSubIds.has(s.subagentId));

  return {
    items: Object.freeze([...prependedItems, ...current.items]),
    toolActivities: Object.freeze([...prependedActivities, ...current.toolActivities]),
    diffHunks: Object.freeze([...prependedDiffs, ...current.diffHunks]),
    subagents: Object.freeze([...prependedSubagents, ...current.subagents]),
  };
}
