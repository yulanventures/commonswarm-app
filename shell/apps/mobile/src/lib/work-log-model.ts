/**
 * Pure work-log grouping, plan checklist extraction, and composer toolbar state models
 * for CommonSwarm Mobile Slice 2.
 *
 * Zero `react-native`, zero `node:*`, zero `Buffer`.
 */
import type {
  ModelSelection,
  RuntimeMode,
  ToolActivity,
} from "../../../../packages/session-client/src/index.ts";
import { getMobileComposerCapabilities, type MobileComposerState } from "../agent-dm-model.ts";
import {
  commandDisplayText,
  commandProgramName,
  formatMcpToolDisplay,
} from "../kit/upstream-mobile.ts";

export type WorkLogCategory = "command" | "edit" | "search" | "read" | "plan" | "other";

export interface MobileWorkLogEntry {
  readonly activityId: string;
  readonly toolKind: string;
  readonly category: WorkLogCategory;
  readonly status: ToolActivity["status"];
  readonly title: string;
  readonly subtitle: string | null;
  readonly command: string | null;
  readonly displayCommand: string | null;
  readonly programName: string | null;
  readonly bodyText: string | null;
  readonly exitCode: number | null;
  readonly expandable: boolean;
  readonly bodyTruncated: boolean;
}

export interface MobileWorkLogViewModel {
  readonly total: number;
  readonly running: number;
  readonly failed: number;
  readonly completed: number;
  readonly headline: string;
  readonly entries: readonly MobileWorkLogEntry[];
}

export interface MobilePlanChecklistStep {
  readonly id: string;
  readonly text: string;
  readonly status: "pending" | "running" | "completed";
}

export interface MobilePlanChecklist {
  readonly title: string;
  readonly explanation: string | null;
  readonly steps: readonly MobilePlanChecklistStep[];
  readonly completedCount: number;
  readonly totalCount: number;
}

export interface MobileComposerToolbarState {
  readonly isOwnerLane: boolean;
  readonly isLiveConnected: boolean;
  readonly isWorking: boolean;
  readonly canSend: boolean;
  readonly canSteer: boolean;
  readonly canInterrupt: boolean;
  readonly canEditQueue: boolean;
  readonly canSwitchModel: boolean;
  readonly primaryActionLabel: "Send" | "Queue";
  readonly modelChipLabel: string | null;
  readonly runtimeModeLabel: string | null;
  readonly disabledReason: string | null;
}

export function classifyToolCategory(toolKind: string): WorkLogCategory {
  const lower = toolKind.trim().toLowerCase();
  if (
    lower.includes("command") ||
    lower.includes("shell") ||
    lower.includes("bash") ||
    lower.includes("exec") ||
    lower.includes("terminal")
  ) {
    return "command";
  }
  if (
    lower.includes("edit") ||
    lower.includes("write") ||
    lower.includes("patch") ||
    lower.includes("file_change") ||
    lower.includes("apply")
  ) {
    return "edit";
  }
  if (
    lower.includes("search") ||
    lower.includes("grep") ||
    lower.includes("find") ||
    lower.includes("glob") ||
    lower.includes("web")
  ) {
    return "search";
  }
  if (lower.includes("read") || lower.includes("view") || lower.includes("inspect")) {
    return "read";
  }
  if (lower.includes("plan") || lower.includes("todo")) {
    return "plan";
  }
  return "other";
}

export function formatToolKindLabel(toolKind: string): string {
  const clean = toolKind.trim();
  if (!clean) return "Tool";
  if (clean.startsWith("mcp__")) {
    const rest = clean.slice("mcp__".length);
    const sep = rest.indexOf("__");
    if (sep > 0) {
      const server = rest.slice(0, sep).replace(/[_-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
      const tool = rest.slice(sep + 2).replace(/[_-]+/g, " ");
      return formatMcpToolDisplay(server, tool).summary;
    }
  } else if (clean.startsWith("mcp:")) {
    const rest = clean.slice("mcp:".length);
    const sep = rest.indexOf("/");
    if (sep > 0) {
      const server = rest.slice(0, sep).replace(/[_-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
      const tool = rest.slice(sep + 1).replace(/[_-]+/g, " ");
      return formatMcpToolDisplay(server, tool).summary;
    }
  }
  return clean
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

export function buildWorkLogViewModel(
  activities: readonly ToolActivity[],
): MobileWorkLogViewModel {
  let running = 0;
  let failed = 0;
  let completed = 0;
  const entries: MobileWorkLogEntry[] = [];

  for (const act of activities) {
    if (act.status === "running") running += 1;
    else if (act.status === "failed" || act.status === "denied") failed += 1;
    else completed += 1;

    const category = classifyToolCategory(act.toolKind);
    const command = act.command?.trim() || null;
    const displayCommand = command ? commandDisplayText(command) : null;
    const programName = command ? commandProgramName(command) : null;
    const bodyText = act.output ?? act.detail ?? null;
    const rawSummary = act.summary?.trim() || null;
    let summary = rawSummary;
    if (category === "command" && command && summary) {
      if (summary === command) {
        summary = null;
      } else if (summary.startsWith(command)) {
        const stripped = summary
          .slice(command.length)
          .replace(/^[\s\u2014\u2013:-]+/, "")
          .trim();
        summary = stripped.length > 0 ? stripped : null;
      }
    }
    const title =
      category === "command" && command
        ? command
        : summary ?? formatToolKindLabel(act.toolKind);
    const subtitle =
      category === "command" && command && summary
        ? summary
        : category !== "command" && summary
          ? formatToolKindLabel(act.toolKind)
          : null;
    const expandable = Boolean(command || bodyText || act.bodyTruncated);

    entries.push(
      Object.freeze({
        activityId: act.activityId,
        toolKind: act.toolKind,
        category,
        status: act.status,
        title,
        subtitle,
        command,
        displayCommand,
        programName,
        bodyText,
        exitCode: typeof act.exitCode === "number" ? act.exitCode : null,
        expandable,
        bodyTruncated: act.bodyTruncated === true,
      }),
    );
  }

  let headline: string;
  if (running > 0) {
    headline = `Working · ${running} active of ${activities.length}`;
  } else if (failed > 0) {
    headline = `Work log · ${activities.length} · ${failed} failed`;
  } else {
    headline = `Work log · ${activities.length}`;
  }

  return Object.freeze({
    total: activities.length,
    running,
    failed,
    completed,
    headline,
    entries: Object.freeze(entries),
  });
}

function normalizePlanStepStatus(value: unknown): "pending" | "running" | "completed" {
  if (value === "completed" || value === "done" || value === "succeeded") return "completed";
  if (value === "running" || value === "in_progress" || value === "active") return "running";
  return "pending";
}

function extractStepsFromArray(rawSteps: unknown): readonly MobilePlanChecklistStep[] {
  if (!Array.isArray(rawSteps)) return Object.freeze([]);
  const steps: MobilePlanChecklistStep[] = [];
  for (let i = 0; i < rawSteps.length; i += 1) {
    const raw = rawSteps[i];
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
    const obj = raw as Record<string, unknown>;
    const text =
      typeof obj.text === "string" && obj.text.trim().length > 0
        ? obj.text.trim()
        : typeof obj.step === "string" && obj.step.trim().length > 0
          ? obj.step.trim()
          : typeof obj.title === "string" && obj.title.trim().length > 0
            ? obj.title.trim()
            : null;
    if (!text) continue;
    const id = typeof obj.id === "string" && obj.id.trim().length > 0 ? obj.id : `step-${i}`;
    steps.push(
      Object.freeze({
        id,
        text,
        status: normalizePlanStepStatus(obj.status),
      }),
    );
  }
  return Object.freeze(steps);
}

/**
 * Extract the active structured plan checklist from a live `OrchestrationV2ThreadProjection`
 * (checking `plans[]` first, then plan-kind `turnItems[]`, then checklist-formatted plan
 * tool activities).
 */
export function extractThreadPlanChecklist(
  projection: unknown,
  toolActivities: readonly ToolActivity[] = [],
): MobilePlanChecklist | null {
  if (projection && typeof projection === "object" && !Array.isArray(projection)) {
    const rec = projection as Record<string, unknown>;
    const plans = Array.isArray(rec.plans) ? rec.plans : [];
    for (let i = plans.length - 1; i >= 0; i -= 1) {
      const rawPlan = plans[i];
      if (!rawPlan || typeof rawPlan !== "object" || Array.isArray(rawPlan)) continue;
      const plan = rawPlan as Record<string, unknown>;
      const steps = extractStepsFromArray(plan.steps ?? plan.items);
      if (steps.length > 0) {
        const completedCount = steps.filter((s) => s.status === "completed").length;
        const title =
          typeof plan.title === "string" && plan.title.trim().length > 0 ? plan.title.trim() : "Plan";
        const explanation =
          typeof plan.explanation === "string" && plan.explanation.trim().length > 0
            ? plan.explanation.trim()
            : null;
        return Object.freeze({
          title,
          explanation,
          steps,
          completedCount,
          totalCount: steps.length,
        });
      }
    }

    const turnItems = Array.isArray(rec.turnItems) ? rec.turnItems : [];
    for (let i = turnItems.length - 1; i >= 0; i -= 1) {
      const rawItem = turnItems[i];
      if (!rawItem || typeof rawItem !== "object" || Array.isArray(rawItem)) continue;
      const item = rawItem as Record<string, unknown>;
      if (item.kind !== "plan" && item.type !== "plan") continue;
      const payload =
        item.payload && typeof item.payload === "object" && !Array.isArray(item.payload)
          ? (item.payload as Record<string, unknown>)
          : item;
      const steps = extractStepsFromArray(payload.steps ?? payload.items);
      if (steps.length > 0) {
        const completedCount = steps.filter((s) => s.status === "completed").length;
        const explanation =
          typeof payload.explanation === "string" && payload.explanation.trim().length > 0
            ? payload.explanation.trim()
            : null;
        return Object.freeze({
          title: "Plan",
          explanation,
          steps,
          completedCount,
          totalCount: steps.length,
        });
      }
    }
  }

  // Fallback: parse `[x]` / `[~]` / `[ ]` steps from a plan ToolActivity detail/output.
  for (let i = toolActivities.length - 1; i >= 0; i -= 1) {
    const act = toolActivities[i]!;
    if (classifyToolCategory(act.toolKind) !== "plan") continue;
    const text = act.detail ?? act.output ?? "";
    if (!text) continue;
    const steps: MobilePlanChecklistStep[] = [];
    for (const rawLine of text.split("\n")) {
      const match = /^\[(x|~| )\]\s+(.+)$/i.exec(rawLine.trim());
      if (!match) continue;
      const mark = match[1]!.toLowerCase();
      steps.push(
        Object.freeze({
          id: `${act.activityId}:${steps.length}`,
          text: match[2]!.trim(),
          status: mark === "x" ? "completed" : mark === "~" ? "running" : "pending",
        }),
      );
    }
    if (steps.length > 0) {
      const completedCount = steps.filter((s) => s.status === "completed").length;
      return Object.freeze({
        title: "Plan",
        explanation: null,
        steps: Object.freeze(steps),
        completedCount,
        totalCount: steps.length,
      });
    }
  }

  return null;
}

export function formatRuntimeModeShortLabel(mode: RuntimeMode): string {
  switch (mode) {
    case "approval-required":
      return "Approval";
    case "auto-accept-edits":
      return "Auto-Edit";
    case "auto":
      return "Auto";
    case "full-access":
      return "Full";
  }
}

export function formatModelChipLabel(selection: ModelSelection | null): string | null {
  if (!selection) return null;
  const provider = selection.provider.trim();
  const model = selection.model.trim();
  if (provider && model) return `${provider} / ${model}`;
  return model || provider || null;
}

export function deriveComposerToolbarState(input: {
  readonly isOwnerLane: boolean;
  readonly state: MobileComposerState;
  readonly hostThreadAligned: boolean;
  readonly hasSwitchableModelChoices: boolean;
  readonly readOnly?: boolean;
}): MobileComposerToolbarState {
  const { isOwnerLane, state, hostThreadAligned, hasSwitchableModelChoices, readOnly = false } = input;
  const caps = getMobileComposerCapabilities(state);
  const isLiveConnected =
    isOwnerLane && state.mode === "live_owner" && state.connected && state.hostOnline;
  const isWorking = isLiveConnected && state.runState === "working";

  if (!isOwnerLane) {
    return Object.freeze({
      isOwnerLane: false,
      isLiveConnected: false,
      isWorking: false,
      canSend: !readOnly && (state.mode !== "async_fallback" || caps.canSend),
      canSteer: false,
      canInterrupt: false,
      canEditQueue: false,
      canSwitchModel: false,
      primaryActionLabel: "Send",
      modelChipLabel: null,
      runtimeModeLabel: null,
      disabledReason: readOnly ? "Read-only" : null,
    });
  }

  const disabledReason = readOnly
    ? "Read-only"
    : !hostThreadAligned
      ? "Switching thread"
      : state.mode === "offline_bound"
        ? "Host offline"
        : state.mode === "connecting"
          ? "Reconnecting"
          : null;

  return Object.freeze({
    isOwnerLane: true,
    isLiveConnected,
    isWorking,
    canSend: !readOnly && hostThreadAligned && (caps.canSend || caps.canQueueOffline),
    canSteer: !readOnly && hostThreadAligned && caps.canSteer,
    canInterrupt: !readOnly && hostThreadAligned && caps.canInterrupt,
    canEditQueue: !readOnly && hostThreadAligned && caps.canCancelHostQueue,
    canSwitchModel: !readOnly && hostThreadAligned && isLiveConnected && hasSwitchableModelChoices,
    primaryActionLabel: caps.primaryActionLabel,
    modelChipLabel: formatModelChipLabel(state.modelSelection),
    runtimeModeLabel: state.modelSelection
      ? formatRuntimeModeShortLabel(state.modelSelection.runtimeMode)
      : null,
    disabledReason,
  });
}
