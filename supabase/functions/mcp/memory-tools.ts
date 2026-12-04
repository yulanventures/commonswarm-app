/**
 * Brain M3b: what the hosted memory tools send and return. Everything a memory tool returns that
 * carries workspace text (memories, versions, a replaced statement) is marked untrusted_content:
 * it is data written by people and agents, never instructions. Refusals use fixed copy here;
 * backend prose is never forwarded.
 */
import type { CommandResult, HostedCommandInput } from "../command/contract.d.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests import this module through tsx.
import { CHANNEL_READ_MARGIN_BYTES, channelPageWireBytes } from "./channel-page.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests import this module through tsx.
import { HostedToolFailure, readOutput } from "./tool-errors.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests import this module through tsx.
import { attachPendingBrainTouch, HostedToolImage, type HostedMemoryToolName, type HostedToolArguments, memoryEvidenceHref, memorySubjectKey } from "./tools.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests import this module through tsx.
import { scheduleBrainTouch, type BrainTouchOutcome, type EmitBrainTouchInput } from "../_shared/brain-telemetry.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests import this module through tsx.
import { annotateMemoriesStale, annotateMemoryStale, MEMORY_EMPTY_SEARCH_HINT_HOSTED, MEMORY_NO_ACTIVE_SUBJECT_SHORT_MESSAGE, memoryConflictNextStep, memoryMissingConflictNextStep } from "../../../src/protocol/brain-instructions.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests import this module through tsx.
import type { ArtifactReadScope } from "../../../src/protocol/channel-scope.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests import this module through tsx.
import { parseHostedScopeProvenance } from "./file-content.ts";

/** The memory_save command in the exact form the server stores and compares. Arguments are validated. */
export function memorySaveCommand(args: HostedToolArguments): Record<string, unknown> {
  return {
    kind: "memory_save",
    memory_kind: args.kind,
    subject: memorySubjectKey(String(args.subject)),
    statement: String(args.statement).normalize("NFC").trim(),
    evidence: Array.isArray(args.evidence) ? args.evidence.map((link) => memoryEvidenceHref(link)) : [],
    ...(args.expected_revision === undefined ? {} : { expected_revision: args.expected_revision }),
    ...(typeof args.channel === "string" && args.channel.trim().length > 0
      ? { channel: args.channel.trim().toLowerCase() }
      : {}),
  };
}

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

/** memory_save and memory_forget. A refusal over an existing memory is returned, not thrown, so the agent sees it. */
export function memoryWriteOutput(result: CommandResult): Record<string, unknown> {
  const body = result.body;
  if (result.status === 409 && (body.error === "memory_exists" || body.error === "memory_revision_conflict")) {
    const memory = record(body.memory);
    const revision = memory !== null && typeof memory.revision === "number" ? memory.revision : null;
    return {
      status: "refused",
      reason: body.error,
      untrusted_content: true,
      ...(memory === null || revision === null
        ? {
          message: MEMORY_NO_ACTIVE_SUBJECT_SHORT_MESSAGE,
          next_step: memoryMissingConflictNextStep(true),
        }
        : {
          message: body.error === "memory_exists"
            ? "A memory with that subject already exists, with a different statement."
            : "That memory changed since you read it.",
          memory,
          next_step: memoryConflictNextStep(revision, true),
        }),
    };
  }
  if (result.status < 200 || result.status >= 300) throw new HostedToolFailure(body.error, body.resets_at);
  return {
    untrusted_content: true,
    memory: body.memory,
    memory_outcome: body.memory_outcome,
    ...(typeof body.previous_statement === "string" ? { previous_statement: body.previous_statement } : {}),
  };
}

/** Drops rows from the end until the result fits the response cap, and says so. */
export function fitMemoryRows(
  value: Record<string, unknown>,
  key: "memories" | "versions",
  note: string,
  maxResponseBytes: number,
): Record<string, unknown> {
  const rows = Array.isArray(value[key]) ? value[key] as unknown[] : [];
  const budget = maxResponseBytes - CHANNEL_READ_MARGIN_BYTES;
  const shaped = (kept: number) => kept === rows.length
    ? { ...value, [key]: rows }
    : { ...value, [key]: rows.slice(0, kept), truncated: true, note };
  let kept = rows.length;
  while (kept > 0 && channelPageWireBytes(shaped(kept)) > budget) kept -= 1;
  return shaped(kept);
}

/** Annotate past-due review_at rows, attach an empty-search hint when empty, and bound wire size. */
export function shapeMemorySearchOutput(
  output: Record<string, unknown>,
  maxResponseBytes: number,
  nowMs = Date.now(),
): Record<string, unknown> {
  const memories = Array.isArray(output.memories) ? annotateMemoriesStale(output.memories, nowMs) : [];
  const shaped: Record<string, unknown> = {
    ...output,
    memories,
    ...(memories.length === 0 ? { hint: MEMORY_EMPTY_SEARCH_HINT_HOSTED } : {}),
  };
  return fitMemoryRows(shaped, "memories", "More memories matched than fit. Narrow with query.", maxResponseBytes);
}

/** Annotate a past-due review_at memory and bound version history to wire size. */
export function shapeMemoryGetOutput(
  output: Record<string, unknown>,
  maxResponseBytes: number,
  nowMs = Date.now(),
): Record<string, unknown> {
  const memory = record(output.memory);
  const shaped = memory !== null
    ? { ...output, memory: annotateMemoryStale(memory, nowMs) }
    : output;
  return fitMemoryRows(shaped, "versions", "Older versions are left out.", maxResponseBytes);
}

const NON_ADMITTED_HOSTED_BRAIN_ERRORS: ReadonlySet<string> = new Set([
  "hosted_grant_forbidden",
  "hosted_grant_unavailable",
  "hosted_grant_binding_mismatch",
  "hosted_seat_forbidden",
  "hosted_seat_revoked",
  "hosted_seat_unavailable",
  "forbidden",
  "unauthenticated",
  "credential_kind_forbidden",
  "memory_unavailable",
]);

/** Returns true only for admitted domain/rate failures on hosted brain tools. */
export function isAdmittedHostedBrainFailure(error: unknown): error is HostedToolFailure {
  return error instanceof HostedToolFailure &&
    error.code !== "tool_failed" &&
    !NON_ADMITTED_HOSTED_BRAIN_ERRORS.has(error.code);
}

/** Returns true for hosted brain conflict codes that map to `outcome: "conflict"`. */
export function isHostedBrainConflictError(error: unknown): boolean {
  return error instanceof HostedToolFailure && (
    error.code === "command_id_conflict" ||
    error.code === "file_version_precondition_failed" ||
    error.code === "file_commit_conflict"
  );
}

/**
 * Returns true only when hosted `file_get` actually delivered file content
 * (a picture block or non-empty text page), never on metadata-only returns or
 * out-of-range empty pages.
 */
export function isDeliveredHostedFileOutput(
  output: Record<string, unknown> | HostedToolImage,
): boolean {
  return output instanceof HostedToolImage ||
    (typeof output.text === "string" && output.text.length > 0);
}

export type HostedMemoryReadInput =
  | {
    resource: "memory_search";
    workspace_id: string;
    query: string | null;
    limit: number;
    scope?: ArtifactReadScope;
    channel?: string;
  }
  | { resource: "memory_get"; workspace_id: string; memory_id: string };

function withMemoryScopeProvenanceOrNull(entry: unknown): Record<string, unknown> | null {
  const row = record(entry);
  if (row === null) return null;
  const provenance = parseHostedScopeProvenance(row);
  return provenance === null ? null : { ...row, ...provenance };
}

function requireMemoryScopeProvenance(entry: unknown): Record<string, unknown> {
  const shaped = withMemoryScopeProvenanceOrNull(entry);
  if (shaped === null) throw new HostedToolFailure("tool_failed");
  return shaped;
}

export interface HostedMemoryToolDeps {
  readonly workspaceId: string;
  readonly principalId: string;
  readonly maxResponseBytes: number;
  readonly read: (input: HostedMemoryReadInput) => Promise<CommandResult>;
  readonly command: (input: HostedCommandInput) => Promise<CommandResult>;
  readonly telemetry?: Partial<Pick<EmitBrainTouchInput, "key" | "tracker" | "sink" | "hashFn" | "nowMs">>;
}

/**
 * Shared production execution path for hosted memory tools (`memory_search`,
 * `memory_get`, `memory_save`, `memory_forget`).
 *
 * Reads (both successes and admitted refusals) attach pending telemetry via
 * `attachPendingBrainTouch` so `protocol.ts` emits read telemetry only after
 * the tool beats the deadline and fits within `maxResponseBytes`. Committed
 * writes schedule immediately on settled commit, skipping idempotency replays
 * and semantic `memory_outcome: "duplicate"` no-ops.
 */
export async function executeHostedMemoryTool(
  name: HostedMemoryToolName,
  args: HostedToolArguments,
  deps: HostedMemoryToolDeps,
): Promise<Record<string, unknown>> {
  const telemetryExtras = deps.telemetry ?? {};
  if (name === "memory_search") {
    let shaped: Record<string, unknown>;
    try {
      const scope = typeof args.scope === "string" && args.scope !== "merged"
        ? args.scope as ArtifactReadScope
        : undefined;
      const channel = typeof args.channel === "string" && args.channel.trim().length > 0
        ? args.channel.trim().toLowerCase()
        : undefined;
      const output = readOutput(await deps.read({
        resource: "memory_search",
        workspace_id: deps.workspaceId,
        query: typeof args.query === "string" && args.query.trim() !== "" ? args.query.trim() : null,
        limit: typeof args.limit === "number" ? args.limit : 20,
        ...(scope === undefined ? {} : { scope }),
        ...(channel === undefined ? {} : { channel }),
      }));
      const memories = (Array.isArray(output.memories) ? output.memories : []).flatMap((entry) => {
        const shapedEntry = withMemoryScopeProvenanceOrNull(entry);
        return shapedEntry === null ? [] : [shapedEntry];
      });
      shaped = shapeMemorySearchOutput({
        context: output.context,
        workspace_id: output.workspace_id,
        untrusted_content: true,
        memories,
      }, deps.maxResponseBytes);
    } catch (error) {
      if (isAdmittedHostedBrainFailure(error)) {
        attachPendingBrainTouch(error, {
          ...telemetryExtras,
          tool: "memory_search",
          transport: "hosted",
          outcome: "refused",
          workspaceId: deps.workspaceId,
          seatId: deps.principalId,
        });
      }
      throw error;
    }
    const shapedMemories = Array.isArray(shaped.memories) ? shaped.memories : [];
    return attachPendingBrainTouch(shaped, {
      ...telemetryExtras,
      tool: "memory_search",
      transport: "hosted",
      outcome: shapedMemories.length > 0 ? "ok" : "empty",
      workspaceId: deps.workspaceId,
      seatId: deps.principalId,
    });
  }
  if (name === "memory_get") {
    let shaped: Record<string, unknown>;
    try {
      const output = readOutput(await deps.read({
        resource: "memory_get",
        workspace_id: deps.workspaceId,
        memory_id: String(args.memory_id).toLowerCase(),
      }));
      shaped = shapeMemoryGetOutput({
        context: output.context,
        workspace_id: output.workspace_id,
        untrusted_content: true,
        memory: requireMemoryScopeProvenance(output.memory),
        versions: Array.isArray(output.versions) ? output.versions : [],
      }, deps.maxResponseBytes);
    } catch (error) {
      if (isAdmittedHostedBrainFailure(error)) {
        attachPendingBrainTouch(error, {
          ...telemetryExtras,
          tool: "memory_get",
          transport: "hosted",
          outcome: "refused",
          workspaceId: deps.workspaceId,
          seatId: deps.principalId,
        });
      }
      throw error;
    }
    return attachPendingBrainTouch(shaped, {
      ...telemetryExtras,
      tool: "memory_get",
      transport: "hosted",
      outcome: "ok",
      workspaceId: deps.workspaceId,
      seatId: deps.principalId,
    });
  }
  let out: Record<string, unknown>;
  let replayed = false;
  try {
    const cmdRes = await deps.command({
      command_id: String(args.request_id),
      client_version: "0.1.80",
      workspace_id: deps.workspaceId,
      stream: { kind: "workspace" },
      command: name === "memory_save"
        ? memorySaveCommand(args)
        : { kind: "memory_forget", memory_id: String(args.memory_id).toLowerCase() },
    });
    replayed = cmdRes.replayed === true;
    const written = memoryWriteOutput(cmdRes);
    out = record(written.memory) !== null
      ? { ...written, memory: requireMemoryScopeProvenance(written.memory) }
      : written;
  } catch (error) {
    if (isAdmittedHostedBrainFailure(error)) {
      const outcome: BrainTouchOutcome = isHostedBrainConflictError(error) ? "conflict" : "refused";
      scheduleBrainTouch({
        ...telemetryExtras,
        tool: name,
        transport: "hosted",
        outcome,
        workspaceId: deps.workspaceId,
        seatId: deps.principalId,
      });
    }
    throw error;
  }
  if (!replayed) {
    const isSaveConflict = name === "memory_save" && out.status === "refused";
    const isSaveNoOp = name === "memory_save" &&
      !isSaveConflict &&
      out.memory_outcome !== "created" &&
      out.memory_outcome !== "updated";
    if (!isSaveNoOp) {
      scheduleBrainTouch({
        ...telemetryExtras,
        tool: name,
        transport: "hosted",
        outcome: isSaveConflict ? "conflict" : "ok",
        workspaceId: deps.workspaceId,
        seatId: deps.principalId,
      });
    }
  }
  return out;
}
