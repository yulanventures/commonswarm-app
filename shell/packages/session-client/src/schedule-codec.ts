import type {
  HostScheduledTask,
  HostScheduledTaskRunStatus,
  HostScheduledTaskSchedule,
  HostScheduledTaskThreadMode,
  HostScheduledTaskUpsertInput,
  HostScheduledTaskWorkspaceStrategy,
  ModelSelection,
  RuntimeMode,
} from "./types.ts";

interface DecodedSchedule extends HostScheduledTask {
  readonly wire: Readonly<Record<string, unknown>>;
}

export function encodeScheduledTask(task: DecodedSchedule): Record<string, unknown> {
  return { ...task.wire };
}

/** Build an edit from the decoded task and the fields the owner changed. */
export function buildScheduleEdit(
  task: HostScheduledTask & Partial<Pick<DecodedSchedule, "wire">>,
  changes: Pick<HostScheduledTaskUpsertInput, "title" | "prompt" | "projectId" | "threadMode"> &
    Partial<Pick<HostScheduledTaskUpsertInput, "schedule" | "runtimeMode">>,
): HostScheduledTaskUpsertInput | null {
  if (!task.modelSelection || task.schedule.type === "webhook") return null;
  const projectChanged = changes.projectId !== task.projectId;
  const clearsThread = projectChanged ||
    (changes.threadMode === "new_thread" && changes.threadMode !== task.threadMode);
  const wire = task.wire;
  const storedModel: HostScheduledTaskUpsertInput["modelSelection"] =
    // Schedule options also accept the upstream array form. The store forwards this object verbatim.
    wire?.modelSelection as HostScheduledTaskUpsertInput["modelSelection"] | undefined ??
    { provider: task.modelSelection.provider, model: task.modelSelection.model, options: task.modelSelection.options };
  return {
    id: task.id,
    requireExisting: true,
    enabled: task.enabled,
    schedule: (wire?.schedule ?? task.schedule) as HostScheduledTaskUpsertInput["schedule"],
    workspaceStrategy: projectChanged ? { type: "root" } : task.workspaceStrategy,
    modelSelection: storedModel,
    runtimeMode: task.runtimeMode,
    interactionMode: task.interactionMode,
    ...changes,
    ...(clearsThread ? { unbindThread: true } : task.threadId ? { threadId: task.threadId } : {}),
  };
}

const VALID_SCHEDULE_RUN_STATUSES = new Set<HostScheduledTaskRunStatus>([
  "never",
  "running",
  "succeeded",
  "failed",
]);

const VALID_SCHEDULE_THREAD_MODES = new Set<HostScheduledTaskThreadMode>([
  "new_thread",
  "continue",
  "fresh_session",
]);

const VALID_RUNTIME_MODES = new Set<RuntimeMode>([
  "approval-required",
  "auto-accept-edits",
  "auto",
  "full-access",
]);

function normalizeScheduledTaskSchedule(raw: unknown, rawWebhook: unknown): HostScheduledTaskSchedule | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  if (obj.type === "interval" && typeof obj.everyMs === "number" && Number.isFinite(obj.everyMs) && obj.everyMs > 0) {
    return Object.freeze({ type: "interval", everyMs: Math.floor(obj.everyMs) });
  }
  if (obj.type === "fixed_time") {
    if (typeof obj.timeOfDay === "string") {
      const match = /^(\d{1,2}):(\d{2})$/.exec(obj.timeOfDay);
      if (!match) return null;
      return normalizeScheduledTaskSchedule({
        ...obj,
        hour: Number(match[1]),
        minute: Number(match[2]),
        cadence: Array.isArray(obj.weekdays) ? "weekly" : "daily",
      }, rawWebhook);
    }
    const hour = typeof obj.hour === "number" && Number.isInteger(obj.hour) && obj.hour >= 0 && obj.hour <= 23 ? obj.hour : null;
    const minute = typeof obj.minute === "number" && Number.isInteger(obj.minute) && obj.minute >= 0 && obj.minute <= 59 ? obj.minute : null;
    if (hour === null || minute === null) return null;
    if (obj.cadence === "daily" || obj.cadence === "weekdays") {
      return Object.freeze({ type: "fixed_time", cadence: obj.cadence, hour, minute });
    }
    if (obj.cadence === "weekly" && Array.isArray(obj.weekdays)) {
      const weekdays = obj.weekdays.filter(
        (d): d is number => typeof d === "number" && Number.isInteger(d) && d >= 0 && d <= 6,
      );
      if (weekdays.length > 0) {
        return Object.freeze({
          type: "fixed_time",
          cadence: "weekly",
          weekdays: Object.freeze([...new Set(weekdays)].sort((a, b) => a - b)),
          hour,
          minute,
        });
      }
    }
    if (
      obj.cadence === "monthly" &&
      typeof obj.dayOfMonth === "number" &&
      Number.isInteger(obj.dayOfMonth) &&
      obj.dayOfMonth >= 1 &&
      obj.dayOfMonth <= 31
    ) {
      return Object.freeze({
        type: "fixed_time",
        cadence: "monthly",
        dayOfMonth: obj.dayOfMonth,
        hour,
        minute,
      });
    }
    return null;
  }
  if (obj.type === "once" && typeof obj.runAt === "string" && obj.runAt.trim().length > 0) {
    return Object.freeze({ type: "once", runAt: obj.runAt.trim() });
  }
  if (obj.type === "webhook") {
    const wh = rawWebhook && typeof rawWebhook === "object" && !Array.isArray(rawWebhook)
      ? (rawWebhook as Record<string, unknown>)
      : null;
    return Object.freeze({ type: "webhook", hasSecret: Boolean(wh?.hasSecret) });
  }
  return null;
}

function normalizeScheduleWorkspaceStrategy(raw: unknown): HostScheduledTaskWorkspaceStrategy {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return Object.freeze({ type: "root" });
  }
  const obj = raw as Record<string, unknown>;
  const type =
    obj.type === "existing_worktree" || obj.type === "worktree" || obj.type === "root"
      ? obj.type
      : "root";
  return Object.freeze({
    type,
    ...(typeof obj.branch === "string" && obj.branch.trim().length > 0 ? { branch: obj.branch.trim() } : {}),
    ...(typeof obj.baseRef === "string" && obj.baseRef.trim().length > 0 ? { baseRef: obj.baseRef.trim() } : {}),
    ...(typeof obj.startFromOrigin === "boolean" ? { startFromOrigin: obj.startFromOrigin } : {}),
    ...(typeof obj.worktreePath === "string" && obj.worktreePath.trim().length > 0
      ? { worktreePath: obj.worktreePath.trim() }
      : {}),
  });
}

export function normalizeHostSchedulesSnapshot(raw: Record<string, unknown>): {
  readonly tasks: readonly DecodedSchedule[];
  readonly timeZone: string | null;
} {
  const rawTasks = Array.isArray(raw.tasks) ? raw.tasks : [];
  const timeZone =
    typeof raw.timeZone === "string" && raw.timeZone.trim().length > 0 ? raw.timeZone.trim() : null;
  const tasks: DecodedSchedule[] = [];
  for (const item of rawTasks) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const id = typeof obj.id === "string" ? obj.id.trim() : "";
    const title = typeof obj.title === "string" ? obj.title.trim() : "";
    const prompt = typeof obj.prompt === "string" ? obj.prompt : "";
    const projectId = typeof obj.projectId === "string" ? obj.projectId.trim() : "";
    if (!id || !title || !projectId) continue;
    const schedule = normalizeScheduledTaskSchedule(obj.schedule, obj.webhook);
    if (!schedule) continue;

    const threadId =
      typeof obj.threadId === "string" && obj.threadId.trim().length > 0 ? obj.threadId.trim() : null;
    const threadMode: HostScheduledTaskThreadMode =
      typeof obj.threadMode === "string" && VALID_SCHEDULE_THREAD_MODES.has(obj.threadMode as HostScheduledTaskThreadMode)
        ? (obj.threadMode as HostScheduledTaskThreadMode)
        : obj.freshSession === true
          ? "fresh_session"
          : threadId === null
          ? "new_thread"
          : "continue";
    const runtimeMode: RuntimeMode =
      typeof obj.runtimeMode === "string" && VALID_RUNTIME_MODES.has(obj.runtimeMode as RuntimeMode)
        ? (obj.runtimeMode as RuntimeMode)
        : "approval-required";
    const interactionMode: "default" | "plan" = obj.interactionMode === "plan" ? "plan" : "default";
    const lastRunStatus: HostScheduledTaskRunStatus =
      typeof obj.lastRunStatus === "string" &&
      VALID_SCHEDULE_RUN_STATUSES.has(obj.lastRunStatus as HostScheduledTaskRunStatus)
        ? (obj.lastRunStatus as HostScheduledTaskRunStatus)
        : "never";

    const rawMs =
      obj.modelSelection && typeof obj.modelSelection === "object" && !Array.isArray(obj.modelSelection)
        ? (obj.modelSelection as Record<string, unknown>)
        : null;
    const provider = rawMs?.instanceId ?? rawMs?.provider;
    const modelSelection: ModelSelection | null =
      typeof provider === "string" && typeof rawMs?.model === "string"
        ? Object.freeze({
            provider, model: rawMs.model, runtimeMode, interactionMode,
            ...(rawMs.options && typeof rawMs.options === "object" && !Array.isArray(rawMs.options)
              ? { options: Object.freeze({ ...(rawMs.options as Record<string, unknown>) }) }
              : {}),
          })
        : null;

    tasks.push(
      Object.freeze({
        wire: Object.freeze(schedule.type === "webhook"
          ? { ...obj, schedule: { type: "webhook" }, webhook: { hasSecret: schedule.hasSecret } }
          : { ...obj }),
        id,
        title,
        prompt,
        enabled: Boolean(obj.enabled),
        schedule,
        projectId,
        threadId,
        threadMode,
        workspaceStrategy: normalizeScheduleWorkspaceStrategy(obj.workspaceStrategy),
        modelSelection,
        runtimeMode,
        interactionMode,
        createdAt: typeof obj.createdAt === "string" ? obj.createdAt : "",
        updatedAt: typeof obj.updatedAt === "string" ? obj.updatedAt : "",
        nextRunAt: typeof obj.nextRunAt === "string" && obj.nextRunAt.length > 0 ? obj.nextRunAt : null,
        lastRunAt: typeof obj.lastRunAt === "string" && obj.lastRunAt.length > 0 ? obj.lastRunAt : null,
        lastRunStatus,
        lastRunError: typeof obj.lastRunError === "string" && obj.lastRunError.length > 0 ? obj.lastRunError : null,
        runCount: typeof obj.runCount === "number" && Number.isFinite(obj.runCount) && obj.runCount >= 0 ? Math.floor(obj.runCount) : 0,
        blockedByPolicy:
          typeof obj.blockedByPolicy === "string" && obj.blockedByPolicy.trim().length > 0
            ? obj.blockedByPolicy.trim()
            : null,
        isReadOnlyWebhook: schedule.type === "webhook",
      }),
    );
  }
  tasks.sort((a, b) => {
    const cmpTime = b.updatedAt.localeCompare(a.updatedAt);
    if (cmpTime !== 0) return cmpTime;
    return a.title.localeCompare(b.title);
  });
  return { tasks: Object.freeze(tasks), timeZone };
}
