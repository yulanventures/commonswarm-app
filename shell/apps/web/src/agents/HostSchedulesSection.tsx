import { buildScheduleEdit } from "../../../../packages/session-client/src/schedule-codec.ts";
import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import {
  formatHostScheduleSummary,
  type HostDeviceDescriptor,
  type HostDeviceShellStore,
  type HostDeviceShellStoreState,
  type HostScheduledTask,
  type HostScheduledTaskThreadMode,
  type HostScheduledTaskUpsertInput,
  type HostScheduledTaskUpsertSchedule,
  type RuntimeMode,
} from "../../../../packages/session-client/src/index.ts";
import { sanitizeDisplayText } from "../agent-dm/model.ts";
import {
  Button,
  Input,
  Select,
  SelectItem,
  SelectPopup,
  SelectTrigger,
  SelectValue,
  Textarea,
} from "../kit/index.ts";

const NOOP_SUBSCRIBE = () => () => {};
const GET_NULL_SHELL_STATE = (): HostDeviceShellStoreState | null => null;

type FormScheduleKind = "interval" | "daily" | "weekdays" | "weekly" | "monthly" | "once";

interface ScheduleFormState {
  readonly original: HostScheduledTask | null;
  readonly title: string;
  readonly projectId: string;
  readonly kind: FormScheduleKind;
  readonly intervalMinutes: string;
  readonly timeHm: string;
  readonly runAt: string;
  readonly provider: string;
  readonly model: string;
  readonly runtimeMode: RuntimeMode;
  readonly threadMode: HostScheduledTaskThreadMode;
  readonly prompt: string;
  readonly enabled: boolean;
}

function defaultFormState(
  shellState: HostDeviceShellStoreState | null,
  device: HostDeviceDescriptor,
): ScheduleFormState {
  const firstProject = shellState?.projects[0]?.projectId ?? "";
  const firstThreadModel = shellState?.threads.find((t) => t.modelSelection?.provider)?.modelSelection ?? null;
  const rawProviders = device.capabilities?.providers;
  const firstCapProvider =
    Array.isArray(rawProviders) && typeof rawProviders[0] === "string" && rawProviders[0].trim().length > 0
      ? rawProviders[0].trim()
      : null;
  const fallbackProvider = firstThreadModel?.provider ?? firstCapProvider ?? "codex";
  const fallbackModel = firstThreadModel?.model ?? "default";
  return {
    original: null,
    title: "",
    projectId: firstProject,
    kind: "interval",
    intervalMinutes: "60",
    timeHm: "09:00",
    runAt: new Date(Date.now() + 3_600_000).toISOString().slice(0, 16),
    provider: fallbackProvider,
    model: fallbackModel,
    runtimeMode: "approval-required",
    threadMode: "new_thread",
    prompt: "",
    enabled: true,
  };
}

function formStateFromTask(task: HostScheduledTask): ScheduleFormState {
  const pad2 = (n: number) => String(n).padStart(2, "0");
  let kind: FormScheduleKind = "interval";
  let intervalMinutes = "60";
  let timeHm = "09:00";
  let runAt = "";

  if (task.schedule.type === "interval") {
    kind = "interval";
    intervalMinutes = String(task.schedule.everyMs / 60_000);
  } else if (task.schedule.type === "fixed_time") {
    kind = task.schedule.cadence;
    timeHm = `${pad2(task.schedule.hour)}:${pad2(task.schedule.minute)}`;
  } else if (task.schedule.type === "once") {
    kind = "once";
    runAt = task.schedule.runAt.slice(0, 16);
  }

  return {
    original: task,
    title: task.title,
    projectId: task.projectId,
    kind,
    intervalMinutes,
    timeHm,
    runAt,
    provider: task.modelSelection?.provider ?? "",
    model: task.modelSelection?.model ?? "",
    runtimeMode: task.runtimeMode,
    threadMode: task.threadMode,
    prompt: task.prompt,
    enabled: task.enabled,
  };
}

function buildScheduleFromForm(form: ScheduleFormState): HostScheduledTaskUpsertSchedule | string {
  if (form.original) {
    const initial = formStateFromTask(form.original);
    if (form.kind === initial.kind && form.intervalMinutes === initial.intervalMinutes &&
        form.timeHm === initial.timeHm && form.runAt === initial.runAt &&
        form.original.schedule.type !== "webhook") {
      return form.original.schedule;
    }
  }
  if (form.kind === "interval") {
    const mins = Number(form.intervalMinutes);
    if (!Number.isSafeInteger(mins * 60_000) || mins < 1) {
      return "Interval must be at least 1 minute.";
    }
    return { type: "interval", everyMs: mins * 60_000 };
  }
  if (form.kind !== "once") {
    const match = /^(\d{1,2}):(\d{2})$/.exec(form.timeHm.trim());
    if (!match) return "Time must use HH:MM format.";
    const hour = Number.parseInt(match[1]!, 10);
    const minute = Number.parseInt(match[2]!, 10);
    if (hour < 0 || hour > 23 || minute < 0 || minute > 59) {
      return "Time must be between 00:00 and 23:59.";
    }
    if (form.kind === "weekly" || form.kind === "monthly") {
      const saved = form.original?.schedule;
      return saved?.type === "fixed_time" && saved.cadence === form.kind
        ? { ...saved, hour, minute }
        : "Choose a cadence.";
    }
    return { type: "fixed_time", cadence: form.kind, hour, minute };
  }
  const parsed = new Date(form.runAt);
  if (Number.isNaN(parsed.getTime())) {
    return "Run time must be a valid date and time.";
  }
  return { type: "once", runAt: parsed.toISOString() };
}

function formatShortTimestamp(iso: string | null): string | null {
  if (!iso) return null;
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toISOString().slice(0, 16).replace("T", " ");
}

function statusBadgeMeta(task: HostScheduledTask): { readonly label: string; readonly tone: "working" | "needs-you" | "idle" } {
  if (task.blockedByPolicy) return { label: "Blocked", tone: "needs-you" };
  if (task.lastRunStatus === "running") return { label: "Running", tone: "working" };
  if (task.lastRunStatus === "failed") return { label: "Failed", tone: "needs-you" };
  if (!task.enabled) return { label: "Paused", tone: "idle" };
  return { label: "Active", tone: "working" };
}

export interface HostSchedulesSectionProps {
  readonly device: HostDeviceDescriptor;
  readonly online: boolean;
  readonly getStore: (deviceId: string) => HostDeviceShellStore | null;
  readonly acquireStore: (deviceId: string) => HostDeviceShellStore | null;
  readonly releaseStore: (deviceId: string) => void;
  readonly onOpenThread?: ((deviceId: string, threadId: string) => void) | null;
}

export function HostSchedulesSection({
  device,
  online,
  getStore,
  acquireStore,
  releaseStore,
  onOpenThread,
}: HostSchedulesSectionProps) {
  const existingStore = getStore(device.deviceId);
  const [expanded, setExpanded] = useState(Boolean(existingStore));
  const [store, setStore] = useState<HostDeviceShellStore | null>(existingStore);
  const [form, setForm] = useState<ScheduleFormState | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!expanded) {
      setStore(getStore(device.deviceId));
      return;
    }
    const acquired = acquireStore(device.deviceId);
    setStore(acquired);
    return () => {
      releaseStore(device.deviceId);
    };
  }, [expanded, device.deviceId, acquireStore, releaseStore, getStore]);

  const shellState = useSyncExternalStore(
    store ? store.subscribe : NOOP_SUBSCRIBE,
    store ? store.getSnapshot : GET_NULL_SHELL_STATE,
    GET_NULL_SHELL_STATE,
  );

  const isLive = Boolean(shellState?.connected && shellState.hostOnline);
  const schedules = shellState?.schedules ?? [];
  const schedulesLoaded = shellState?.schedulesLoaded ?? false;
  const timeZone = shellState?.schedulesTimeZone ?? null;

  useEffect(() => {
    if (!expanded || !store || !isLive || schedulesLoaded) return;
    void store.refreshSchedules().catch((err) => {
      setError(err instanceof Error ? err.message : "Could not load schedules.");
    });
  }, [expanded, store, isLive, schedulesLoaded]);

  const handleToggle = useCallback(
    async (task: HostScheduledTask) => {
      if (!store) return;
      setBusyId(task.id);
      setError(null);
      try {
        await store.toggleSchedule(task.id, !task.enabled);
        await store.refreshSchedules().catch(() => {});
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not update schedule.");
      } finally {
        setBusyId(null);
      }
    },
    [store],
  );

  const handleDelete = useCallback(
    async (id: string) => {
      if (!store) return;
      setBusyId(id);
      setError(null);
      try {
        await store.deleteSchedule(id);
        setConfirmDeleteId(null);
        await store.refreshSchedules().catch(() => {});
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not delete schedule.");
      } finally {
        setBusyId(null);
      }
    },
    [store],
  );

  const handleSave = useCallback(
    async (e: React.FormEvent) => {
      e.preventDefault();
      if (!store || !form) return;
      const title = form.title.trim();
      const prompt = form.prompt.trim();
      const projectId = form.projectId.trim();
      const provider = form.provider.trim();
      const model = form.model.trim();
      if (!title || !prompt || !projectId || !provider || !model) {
        setError("Title, project, provider, model, and prompt are required.");
        return;
      }
      const schedule = buildScheduleFromForm(form);
      if (typeof schedule === "string") {
        setError(schedule);
        return;
      }
      const payload: HostScheduledTaskUpsertInput = {
        title,
        prompt,
        enabled: form.enabled,
        schedule,
        projectId,
        threadMode: form.threadMode,
        workspaceStrategy: { type: "root" },
        modelSelection: { provider, model },
        runtimeMode: form.runtimeMode,
        interactionMode: "default",
      };
      const edit = form.original && buildScheduleEdit(form.original, {
        title, prompt, projectId, threadMode: form.threadMode, runtimeMode: form.runtimeMode,
        ...(schedule !== form.original.schedule ? { schedule } : {}),
      });
      if (form.original && !edit) {
        setError("This schedule is unavailable for editing.");
        return;
      }
      const modelChanged = provider !== form.original?.modelSelection?.provider || model !== form.original?.modelSelection?.model;
      setBusyId(form.original?.id ?? "__create__");
      setError(null);
      try {
        await store.upsertSchedule(edit ? { ...edit, ...(modelChanged ? { modelSelection: payload.modelSelection } : {}) } : payload);
        setForm(null);
        await store.refreshSchedules().catch(() => {});
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not save schedule.");
      } finally {
        setBusyId(null);
      }
    },
    [store, form],
  );

  return (
    <div data-slot="host-schedules" data-device-id={device.deviceId}>
      <div data-slot="host-schedules-bar">
        <button
          type="button"
          data-slot="host-schedules-toggle"
          aria-expanded={expanded}
          onClick={() => setExpanded((prev) => !prev)}
        >
          <span>Schedules</span>
          {schedulesLoaded ? <span data-slot="host-schedules-count">{schedules.length}</span> : null}
        </button>
        {expanded ? (
          <div data-slot="host-schedules-actions">
            {isLive ? (
              <Button
                tone="quiet"
                size="xs"
                type="button"
                onClick={() => {
                  setError(null);
                  void store?.refreshSchedules().catch((err) => {
                    setError(err instanceof Error ? err.message : "Could not refresh schedules.");
                  });
                }}
              >
                Refresh
              </Button>
            ) : null}
            {isLive && !form ? (
              <Button
                tone="secondary"
                size="xs"
                type="button"
                data-schedule-new={device.deviceId}
                onClick={() => {
                  setError(null);
                  setForm(defaultFormState(shellState, device));
                }}
              >
                New schedule
              </Button>
            ) : null}
          </div>
        ) : null}
      </div>

      {expanded ? (
        <div data-slot="host-schedules-body">
          {error ? (
            <p role="alert" data-slot="host-schedules-error">
              {error}
            </p>
          ) : null}

          {!online && !isLive ? (
            <p data-slot="host-schedules-empty">Host offline</p>
          ) : !schedulesLoaded ? (
            <p data-slot="host-schedules-empty">Loading schedules…</p>
          ) : null}

          {form ? (
            <form data-slot="host-schedule-form" onSubmit={handleSave}>
              <div data-slot="host-schedule-form-grid">
                <Input
                  aria-label="Schedule title"
                  placeholder="Title"
                  value={form.title}
                  onChange={(e) => setForm({ ...form, title: e.target.value })}
                />
                {shellState && shellState.projects.length > 0 ? (
                  <Select
                    value={form.projectId}
                    onValueChange={(next) => {
                      if (typeof next === "string") setForm({ ...form, projectId: next });
                    }}
                  >
                    <SelectTrigger size="sm" aria-label="Project" data-slot="host-schedule-select">
                      <SelectValue>
                        {(() => {
                          const found = shellState.projects.find((p) => p.projectId === form.projectId);
                          return found ? sanitizeDisplayText(found.title) : "Project";
                        })()}
                      </SelectValue>
                    </SelectTrigger>
                    <SelectPopup>
                      {shellState.projects.map((p) => (
                        <SelectItem key={p.projectId} value={p.projectId}>
                          {sanitizeDisplayText(p.title)}
                        </SelectItem>
                      ))}
                    </SelectPopup>
                  </Select>
                ) : (
                  <Input
                    aria-label="Project ID"
                    placeholder="Project ID"
                    value={form.projectId}
                    onChange={(e) => setForm({ ...form, projectId: e.target.value })}
                  />
                )}
                <Select
                  value={form.kind}
                  onValueChange={(next) => {
                    if (typeof next === "string") setForm({ ...form, kind: next as FormScheduleKind });
                  }}
                >
                  <SelectTrigger size="sm" aria-label="Cadence" data-slot="host-schedule-select">
                    <SelectValue>
                      {form.kind === "interval"
                        ? "Interval"
                        : form.kind === "daily"
                          ? "Daily"
                          : form.kind === "weekdays"
                            ? "Weekdays"
                            : form.kind === "weekly"
                              ? "Weekly"
                              : form.kind === "monthly"
                                ? "Monthly"
                                : "Once"}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectPopup>
                    <SelectItem value="interval">Interval</SelectItem>
                    <SelectItem value="daily">Daily</SelectItem>
                    <SelectItem value="weekdays">Weekdays</SelectItem>
                    {form.original?.schedule.type === "fixed_time" && form.original.schedule.cadence === "weekly" ? (
                      <SelectItem value="weekly">Weekly</SelectItem>
                    ) : null}
                    {form.original?.schedule.type === "fixed_time" && form.original.schedule.cadence === "monthly" ? (
                      <SelectItem value="monthly">Monthly</SelectItem>
                    ) : null}
                    <SelectItem value="once">Once</SelectItem>
                  </SelectPopup>
                </Select>
                {form.kind === "interval" ? (
                  <Input
                    aria-label="Interval minutes"
                    type="number"
                    min={1}
                    placeholder="Minutes"
                    value={form.intervalMinutes}
                    onChange={(e) => setForm({ ...form, intervalMinutes: e.target.value })}
                  />
                ) : form.kind === "once" ? (
                  <Input
                    aria-label="Run at"
                    type="datetime-local"
                    value={form.runAt}
                    onChange={(e) => setForm({ ...form, runAt: e.target.value })}
                  />
                ) : (
                  <Input
                    aria-label="Time (HH:MM)"
                    placeholder="09:00"
                    value={form.timeHm}
                    onChange={(e) => setForm({ ...form, timeHm: e.target.value })}
                  />
                )}
                <Input
                  aria-label="Provider"
                  placeholder="Provider"
                  value={form.provider}
                  onChange={(e) => setForm({ ...form, provider: e.target.value })}
                />
                <Input
                  aria-label="Model"
                  placeholder="Model"
                  value={form.model}
                  onChange={(e) => setForm({ ...form, model: e.target.value })}
                />
                <Select
                  value={form.runtimeMode}
                  onValueChange={(next) => {
                    if (typeof next === "string") setForm({ ...form, runtimeMode: next as RuntimeMode });
                  }}
                >
                  <SelectTrigger size="sm" aria-label="Runtime mode" data-slot="host-schedule-select">
                    <SelectValue>
                      {form.runtimeMode === "approval-required"
                        ? "Approval required"
                        : form.runtimeMode === "auto-accept-edits"
                          ? "Auto-accept edits"
                          : form.runtimeMode === "auto"
                            ? "Auto"
                            : "Full access"}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectPopup>
                    <SelectItem value="approval-required">Approval required</SelectItem>
                    <SelectItem value="auto-accept-edits">Auto-accept edits</SelectItem>
                    <SelectItem value="auto">Auto</SelectItem>
                    <SelectItem value="full-access">Full access</SelectItem>
                  </SelectPopup>
                </Select>
                <Select
                  value={form.threadMode}
                  onValueChange={(next) => {
                    if (typeof next === "string") {
                      setForm({ ...form, threadMode: next as HostScheduledTaskThreadMode });
                    }
                  }}
                >
                  <SelectTrigger size="sm" aria-label="Thread mode" data-slot="host-schedule-select">
                    <SelectValue>
                      {form.threadMode === "new_thread"
                        ? "New thread"
                        : form.threadMode === "continue"
                          ? "Continue thread"
                          : "Fresh session"}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectPopup>
                    <SelectItem value="new_thread">New thread</SelectItem>
                    <SelectItem value="continue">Continue thread</SelectItem>
                    <SelectItem value="fresh_session">Fresh session</SelectItem>
                  </SelectPopup>
                </Select>
              </div>
              <Textarea
                size="sm"
                aria-label="Prompt"
                data-slot="host-schedule-prompt"
                rows={3}
                placeholder="Prompt"
                value={form.prompt}
                onChange={(e) => setForm({ ...form, prompt: e.target.value })}
              />
              <div data-slot="host-schedule-form-footer">
                <Button
                  tone="primary"
                  size="xs"
                  type="submit"
                  disabled={busyId !== null}
                >
                  {form.original?.id ? "Save" : "Create"}
                </Button>
                <Button
                  tone="ghost"
                  size="xs"
                  type="button"
                  onClick={() => {
                    setForm(null);
                    setError(null);
                  }}
                >
                  Cancel
                </Button>
              </div>
            </form>
          ) : null}

          {schedulesLoaded && schedules.length === 0 && !form ? (
            <p data-slot="host-schedules-empty">No schedules</p>
          ) : null}

          {schedules.length > 0 ? (
            <ul data-slot="host-schedule-rows">
              {schedules.map((task) => {
                const badge = statusBadgeMeta(task);
                const nextRun = formatShortTimestamp(task.nextRunAt);
                const isBusy = busyId === task.id;
                const confirmingDelete = confirmDeleteId === task.id;
                return (
                  <li key={task.id} data-slot="host-schedule-row" data-schedule-id={task.id}>
                    <div data-slot="host-schedule-main">
                      <span data-slot="host-schedule-title">{sanitizeDisplayText(task.title)}</span>
                      <span data-slot="host-schedule-cadence">
                        {formatHostScheduleSummary(task.schedule, timeZone)}
                      </span>
                      <span data-slot="host-schedule-status" data-tone={badge.tone}>
                        {badge.label}
                      </span>
                      {nextRun && task.enabled ? (
                        <span data-slot="host-schedule-meta">Next {nextRun}</span>
                      ) : null}
                      {task.runCount > 0 ? (
                        <span data-slot="host-schedule-meta">
                          {task.runCount} {task.runCount === 1 ? "run" : "runs"}
                        </span>
                      ) : null}
                    </div>
                    <div data-slot="host-schedule-controls">
                      <Button
                        tone="quiet"
                        size="xs"
                        type="button"
                        disabled={isBusy || !isLive || (!task.enabled && task.isReadOnlyWebhook)}
                        onClick={() => void handleToggle(task)}
                      >
                        {task.enabled ? "Pause" : "Enable"}
                      </Button>
                      {task.threadId && onOpenThread ? (
                        <Button
                          tone="quiet"
                          size="xs"
                          type="button"
                          onClick={() => onOpenThread(device.deviceId, task.threadId!)}
                        >
                          Thread
                        </Button>
                      ) : null}
                      {!task.isReadOnlyWebhook ? (
                        <Button
                          tone="quiet"
                          size="xs"
                          type="button"
                          disabled={isBusy || !isLive}
                          onClick={() => {
                            setError(null);
                            setForm(formStateFromTask(task));
                          }}
                        >
                          Edit
                        </Button>
                      ) : null}
                      {confirmingDelete ? (
                        <>
                          <Button
                            tone="danger"
                            size="xs"
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleDelete(task.id)}
                          >
                            Confirm
                          </Button>
                          <Button
                            tone="ghost"
                            size="xs"
                            type="button"
                            onClick={() => setConfirmDeleteId(null)}
                          >
                            Cancel
                          </Button>
                        </>
                      ) : (
                        <Button
                          tone="ghost"
                          size="xs"
                          type="button"
                          disabled={isBusy || !isLive}
                          onClick={() => setConfirmDeleteId(task.id)}
                        >
                          Delete
                        </Button>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
