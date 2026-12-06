import React, { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { Pressable, StyleSheet, Text, TextInput, View } from "react-native";
import {
  formatHostScheduleSummary,
  type HostDeviceDescriptor,
  type HostDeviceShellStore,
  type HostDeviceShellStoreState,
  type HostScheduledTask,
  type HostScheduledTaskThreadMode,
} from "../../../packages/session-client/src/index.ts";
import { buildScheduleEdit } from "../../../packages/session-client/src/schedule-codec.ts";
import type { MobileThemePalette } from "./constants.ts";
import { AgentSheetFenceController } from "./lib/agent-thread-fence.ts";
import {
  armDeleteScheduleConfirmation,
  executeTargetBoundConfirmation,
  matchesDeleteScheduleConfirmation,
  type DeleteScheduleConfirmationTarget,
} from "./lib/host-fleet-model.ts";
import type { MobileHost } from "./mobile-host.ts";

const NOOP_SUBSCRIBE = () => () => {};
const GET_NULL_SHELL_STATE = (): HostDeviceShellStoreState | null => null;

const THREAD_MODES = [
  ["continue", "Bound thread"],
  ["fresh_session", "Fresh session"],
  ["new_thread", "New thread"],
] as const;

export interface MobileHostSchedulesPanelProps {
  readonly host: MobileHost;
  readonly workspaceId: string | null;
  readonly contextKey: string;
  readonly palette: MobileThemePalette;
}

function DeviceSchedulesCard({
  host,
  workspaceId,
  contextKey,
  device,
  palette,
}: {
  readonly host: MobileHost;
  readonly workspaceId: string;
  readonly contextKey: string;
  readonly device: HostDeviceDescriptor;
  readonly palette: MobileThemePalette;
}): React.ReactElement {
  const [expanded, setExpanded] = useState(false);
  const [store, setStore] = useState<HostDeviceShellStore | null>(() =>
    host.agentDms.getHostShellStore(device.deviceId),
  );
  const [creating, setCreating] = useState(false);
  const [original, setOriginal] = useState<HostScheduledTask | null>(null);
  const [projectId, setProjectId] = useState("");
  const [threadMode, setThreadMode] = useState<HostScheduledTaskThreadMode | null>(null);
  const [threadId, setThreadId] = useState("");

  function openForm(task: HostScheduledTask | null) {
    setOriginal(task);
    setTitle(task?.title ?? "");
    setPrompt(task?.prompt ?? "");
    setIntervalMinutes(task?.schedule.type === "interval" ? String(task.schedule.everyMs / 60_000) : "60");
    setProjectId(task?.projectId ?? "");
    setThreadMode(task?.threadMode ?? null);
    setThreadId(task?.threadId ?? "");
    setCreating(true);
    setError(null);
  }
  const [title, setTitle] = useState("");
  const [prompt, setPrompt] = useState("");
  const [intervalMinutes, setIntervalMinutes] = useState("60");
  const [confirmDeleteTarget, setConfirmDeleteTarget] =
    useState<DeleteScheduleConfirmationTarget | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const fenceRef = useRef<AgentSheetFenceController | null>(null);
  if (!fenceRef.current) {
    fenceRef.current = new AgentSheetFenceController({
      contextFenceKey: contextKey,
      deviceId: `${device.deviceId}:${device.deviceGeneration}`,
      threadKey: null,
    });
  }
  const fence = fenceRef.current;

  useEffect(() => {
    fence.updateAnchor({
      contextFenceKey: contextKey,
      deviceId: `${device.deviceId}:${device.deviceGeneration}`,
      threadKey: null,
    });
    setConfirmDeleteTarget(null);
  }, [contextKey, device.deviceId, device.deviceGeneration, fence]);

  useEffect(() => {
    if (!expanded) {
      setStore(host.agentDms.getHostShellStore(device.deviceId));
      return;
    }
    const acquired = host.agentDms.acquireHostShell(device, workspaceId);
    setStore(acquired);
    return () => {
      host.agentDms.releaseHostShell(device.deviceId);
    };
  }, [expanded, host, device, workspaceId]);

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
    setConfirmDeleteTarget((prev) => {
      if (!prev) return null;
      const liveTask = schedules.find((t) => t.id === prev.scheduleId) ?? null;
      return matchesDeleteScheduleConfirmation(prev, contextKey, device, liveTask) ? prev : null;
    });
  }, [contextKey, device, schedules]);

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
      const outcome = await fence.runSafe(async () => {
        await store.toggleSchedule(task.id, !task.enabled);
        await store.refreshSchedules().catch(() => {});
      });
      if (outcome.status === "stale") return;
      setBusyId(null);
      if (outcome.status === "error") {
        setError(outcome.error instanceof Error ? outcome.error.message : "Could not update schedule.");
      }
    },
    [store, fence],
  );

  const handleRunNow = useCallback(
    async (task: HostScheduledTask) => {
      if (!store) return;
      setBusyId(task.id);
      setError(null);
      const outcome = await fence.runSafe(async () => {
        await store.runScheduleNow(task.id);
        await store.refreshSchedules().catch(() => {});
      });
      if (outcome.status === "stale") return;
      setBusyId(null);
      if (outcome.status === "error") {
        setError(outcome.error instanceof Error ? outcome.error.message : "Could not run schedule.");
      }
    },
    [store, fence],
  );

  const handleDelete = useCallback(
    async (
      armedTarget: DeleteScheduleConfirmationTarget | null,
      task: HostScheduledTask,
    ) => {
      if (!store || !armedTarget) return;
      if (!matchesDeleteScheduleConfirmation(armedTarget, contextKey, device, task)) {
        setConfirmDeleteTarget(null);
        setError("Schedule changed. Tap Delete again to confirm.");
        return;
      }
      setBusyId(armedTarget.scheduleId);
      setError(null);
      const isStillCurrent = () => {
        const anchor = fence.getAnchor();
        return (
          anchor.contextFenceKey === armedTarget.contextFenceKey &&
          anchor.deviceId === `${armedTarget.deviceId}:${armedTarget.deviceGeneration}`
        );
      };
      const outcome = await fence.runSafe(async () =>
        executeTargetBoundConfirmation({
          isStillCurrent,
          isTargetCurrent: () => {
            const liveTask =
              store.getSnapshot().schedules.find((s) => s.id === armedTarget.scheduleId) ?? null;
            return matchesDeleteScheduleConfirmation(
              armedTarget,
              fence.getAnchor().contextFenceKey,
              device,
              liveTask,
            );
          },
          onTargetChanged: () => {
            setConfirmDeleteTarget(null);
          },
          mutate: async () => {
            await store.deleteSchedule(armedTarget.scheduleId);
            await store.refreshSchedules().catch(() => {});
          },
        }),
      );
      if (outcome.status === "stale") return;
      setBusyId(null);
      setConfirmDeleteTarget(null);
      if (outcome.status === "error") {
        setError(outcome.error instanceof Error ? outcome.error.message : "Could not delete schedule.");
        return;
      }
      if (outcome.value.status === "target_changed") {
        setError("Schedule changed. Tap Delete again to confirm.");
      }
    },
    [store, fence, contextKey, device],
  );

  const handleSave = useCallback(async () => {
    if (!store) return;
    const trimmedTitle = title.trim();
    const trimmedPrompt = prompt.trim();
    const everyMs = Number(intervalMinutes) * 60_000;
    const intervalChanged = !original || (original.schedule.type === "interval" &&
      intervalMinutes !== String(original.schedule.everyMs / 60_000));
    const selectedThread = shellState?.threads.find((t) => t.threadId === threadId && t.projectId === projectId);
    const firstModel = selectedThread?.modelSelection ??
      shellState?.threads.find((t) => t.projectId === projectId && t.modelSelection?.provider)?.modelSelection;
    const rawProviders = device.capabilities?.providers;
    const firstCapProvider =
      Array.isArray(rawProviders) && typeof rawProviders[0] === "string" && rawProviders[0].trim().length > 0
        ? rawProviders[0].trim()
        : null;
    const provider = firstModel?.provider ?? firstCapProvider ?? "codex";
    const model = firstModel?.model ?? "default";
    if (!trimmedTitle || !trimmedPrompt || !projectId || !threadMode ||
        (intervalChanged && (!Number.isSafeInteger(everyMs) || everyMs < 60_000))) {
      setError("Choose a project and thread mode, and enter a title, prompt, and valid interval.");
      return;
    }
    const schedule = { type: "interval" as const, everyMs };
    const edit = original && buildScheduleEdit(original, {
      title: trimmedTitle, prompt: trimmedPrompt, projectId, threadMode,
      ...(intervalChanged ? { schedule } : {}),
    });
    if (original && !edit) {
      setError("This schedule is unavailable for editing.");
      return;
    }
    const destination = threadMode !== "new_thread" && selectedThread
      ? { threadId: selectedThread.threadId, unbindThread: false } : {};
    setBusyId(original?.id ?? "__create__");
    setError(null);
    try {
      await store.upsertSchedule(edit ? { ...edit, ...destination } : {
        title: trimmedTitle,
        prompt: trimmedPrompt,
        enabled: true,
        schedule,
        projectId,
        threadMode,
        ...destination,
        workspaceStrategy: { type: "root" },
        modelSelection: { provider, model },
        runtimeMode: "approval-required",
        interactionMode: "default",
      });
      setTitle("");
      setPrompt("");
      setCreating(false);
      await store.refreshSchedules().catch(() => {});
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save schedule.");
    } finally {
      setBusyId(null);
    }
  }, [store, title, prompt, intervalMinutes, shellState, device.capabilities, original, projectId, threadMode, threadId]);

  return (
    <View style={[styles.card, { borderColor: palette.border, backgroundColor: palette.raised }]}>
      <View style={styles.rowBetween}>
        <Pressable onPress={() => setExpanded((v) => !v)} style={styles.toggleHeader}>
          <Text style={[styles.heading, { color: palette.ink }]}>
            {device.label} · Schedules{schedulesLoaded ? ` (${schedules.length})` : ""}
          </Text>
        </Pressable>
        {expanded && isLive ? (
          <Pressable
            style={[styles.pillButton, { borderColor: palette.border }]}
            onPress={() => {
              setError(null);
              if (creating) setCreating(false);
              else openForm(null);
            }}
          >
            <Text style={[styles.buttonText, { color: palette.ink }]}>{creating ? "Close" : "New"}</Text>
          </Pressable>
        ) : null}
      </View>

      {expanded ? (
        <View style={styles.body}>
          {error ? <Text style={styles.errorText}>{error}</Text> : null}

          {creating ? (
            <View style={styles.form}>
              <TextInput
                value={title}
                onChangeText={setTitle}
                placeholder="Title"
                placeholderTextColor={palette.muted}
                style={[styles.input, { borderColor: palette.border, color: palette.ink }]}
              />
              {(!original || original.schedule.type === "interval") ? (
                <TextInput
                  value={intervalMinutes}
                  onChangeText={setIntervalMinutes}
                  placeholder="Interval (minutes)"
                  keyboardType="number-pad"
                  placeholderTextColor={palette.muted}
                  style={[styles.input, { borderColor: palette.border, color: palette.ink }]}
                />
              ) : (
                <Text style={[styles.meta, { color: palette.muted }]}>
                  {formatHostScheduleSummary(original.schedule, timeZone)}
                </Text>
              )}
              <Text style={[styles.meta, { color: palette.muted }]}>Project</Text>
              <View style={styles.controls}>
                {shellState?.projects.map((project) => (
                  <Pressable
                    key={project.projectId}
                    accessibilityRole="button"
                    accessibilityState={{ selected: projectId === project.projectId }}
                    style={[styles.pillButton, { borderColor: projectId === project.projectId ? palette.accent : palette.border }]}
                    onPress={() => {
                      if (projectId !== project.projectId) setThreadId("");
                      setProjectId(project.projectId);
                    }}
                  >
                    <Text style={[styles.buttonText, { color: palette.ink }]}>{project.title}</Text>
                  </Pressable>
                ))}
              </View>
              <Text style={[styles.meta, { color: palette.muted }]}>Thread mode</Text>
              <View style={styles.controls}>
                {THREAD_MODES.map(([mode, label]) => (
                  <Pressable
                    key={mode}
                    accessibilityRole="button"
                    accessibilityState={{ selected: threadMode === mode }}
                    style={[styles.pillButton, { borderColor: threadMode === mode ? palette.accent : palette.border }]}
                    onPress={() => setThreadMode(mode)}
                  >
                    <Text style={[styles.buttonText, { color: palette.ink }]}>{label}</Text>
                  </Pressable>
                ))}
              </View>
              {projectId && threadMode && threadMode !== "new_thread" ? (
                <View style={styles.controls}>
                  {shellState?.threads.filter((thread) => thread.projectId === projectId).map((thread) => (
                    <Pressable
                      key={thread.threadId}
                      accessibilityRole="button"
                      accessibilityState={{ selected: threadId === thread.threadId }}
                      style={[styles.pillButton, { borderColor: threadId === thread.threadId ? palette.accent : palette.border }]}
                      onPress={() => setThreadId(thread.threadId)}
                    >
                      <Text style={[styles.buttonText, { color: palette.ink }]}>{thread.title}</Text>
                    </Pressable>
                  ))}
                </View>
              ) : null}
              <TextInput
                value={prompt}
                onChangeText={setPrompt}
                placeholder="Prompt"
                multiline
                placeholderTextColor={palette.muted}
                style={[styles.input, styles.multiline, { borderColor: palette.border, color: palette.ink }]}
              />
              <Pressable
                style={[styles.primaryButton, { backgroundColor: palette.accent }]}
                disabled={busyId !== null}
                onPress={() => void handleSave()}
              >
                <Text style={[styles.primaryButtonText, { color: palette.onAccent }]}>{original ? "Save" : "Create"}</Text>
              </Pressable>
            </View>
          ) : null}

          {!schedulesLoaded ? (
            <Text style={[styles.meta, { color: palette.muted }]}>
              {isLive ? "Loading schedules…" : "Connecting…"}
            </Text>
          ) : schedules.length === 0 ? (
            <Text style={[styles.meta, { color: palette.muted }]}>No schedules</Text>
          ) : (
            schedules.map((task) => {
              const isBusy = busyId === task.id;
              const confirming = matchesDeleteScheduleConfirmation(
                confirmDeleteTarget,
                contextKey,
                device,
                task,
              );
              return (
                <View key={task.id} style={[styles.taskRow, { borderColor: palette.border }]}>
                  <View style={styles.taskHeader}>
                    <Text numberOfLines={1} style={[styles.taskTitle, { color: palette.ink }]}>
                      {task.title}
                    </Text>
                    <Text style={[styles.meta, { color: palette.muted }]}>
                      {formatHostScheduleSummary(task.schedule, timeZone)}
                    </Text>
                  </View>
                  <View style={styles.controls}>
                    <Pressable
                      style={[styles.pillButton, { borderColor: palette.accent }]}
                      disabled={isBusy || !isLive || Boolean(task.blockedByPolicy) || task.lastRunStatus === "running"}
                      onPress={() => void handleRunNow(task)}
                    >
                      <Text style={[styles.buttonText, { color: palette.accentInk }]}>
                        Run now
                      </Text>
                    </Pressable>
                    <Pressable
                      style={[styles.pillButton, { borderColor: palette.border }]}
                      disabled={isBusy || !isLive || (!task.enabled && task.isReadOnlyWebhook)}
                      onPress={() => void handleToggle(task)}
                    >
                      <Text style={[styles.buttonText, { color: palette.ink }]}>
                        {task.enabled ? "Pause" : "Enable"}
                      </Text>
                    </Pressable>
                    {!task.isReadOnlyWebhook && task.modelSelection ? (
                      <Pressable
                        style={[styles.pillButton, { borderColor: palette.border }]}
                        disabled={isBusy || !isLive}
                        onPress={() => openForm(task)}
                      >
                        <Text style={[styles.buttonText, { color: palette.ink }]}>Edit</Text>
                      </Pressable>
                    ) : null}
                    {confirming ? (
                      <Pressable
                        style={[styles.pillButton, { borderColor: "#D9483F" }]}
                        disabled={isBusy}
                        onPress={() => void handleDelete(confirmDeleteTarget, task)}
                      >
                        <Text style={styles.errorText}>Confirm</Text>
                      </Pressable>
                    ) : (
                      <Pressable
                        style={[styles.pillButton, { borderColor: palette.border }]}
                        disabled={isBusy || !isLive}
                        onPress={() =>
                          setConfirmDeleteTarget(
                            armDeleteScheduleConfirmation(contextKey, device, task),
                          )
                        }
                      >
                        <Text style={[styles.buttonText, { color: palette.muted }]}>Delete</Text>
                      </Pressable>
                    )}
                  </View>
                </View>
              );
            })
          )}
        </View>
      ) : null}
    </View>
  );
}

export function MobileHostSchedulesPanel({
  host,
  workspaceId,
  contextKey,
  palette,
}: MobileHostSchedulesPanelProps): React.ReactElement | null {
  const [devices, setDevices] = useState<readonly HostDeviceDescriptor[]>([]);

  useEffect(() => {
    let active = true;
    setDevices([]);
    void host
      .fetchHostDirectory()
      .then((res) => {
        if (!active) return;
        if (res.kind === "ok") {
          setDevices(res.directory.devices.filter((d) => !d.revokedAt));
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [host, contextKey]);

  if (!workspaceId || devices.length === 0) return null;
  return (
    <View key={contextKey} style={styles.container}>
      {devices.map((device) => (
        <DeviceSchedulesCard
          key={device.deviceId}
          host={host}
          workspaceId={workspaceId}
          contextKey={contextKey}
          device={device}
          palette={palette}
        />
      ))}
    </View>
  );
}

const styles = StyleSheet.create({
  container: { gap: 8 },
  card: { borderWidth: 1, borderRadius: 12, padding: 12, gap: 8 },
  rowBetween: { flexDirection: "row", alignItems: "center", justifyContent: "space-between", gap: 8 },
  toggleHeader: { flex: 1, minHeight: 32, justifyContent: "center" },
  heading: { fontSize: 14, fontWeight: "600" },
  body: { gap: 8 },
  form: { gap: 8 },
  input: { borderWidth: 1, borderRadius: 10, paddingHorizontal: 10, paddingVertical: 8, fontSize: 14 },
  multiline: { minHeight: 64, textAlignVertical: "top" },
  taskRow: { borderTopWidth: 1, paddingTop: 8, gap: 6 },
  taskHeader: { gap: 2 },
  taskTitle: { fontSize: 14, fontWeight: "500" },
  meta: { fontSize: 12 },
  controls: { flexDirection: "row", flexWrap: "wrap", gap: 6 },
  pillButton: { borderWidth: 1, borderRadius: 999, paddingHorizontal: 10, paddingVertical: 6 },
  buttonText: { fontSize: 12, fontWeight: "500" },
  primaryButton: { borderRadius: 999, paddingHorizontal: 14, paddingVertical: 8, alignSelf: "flex-start" },
  primaryButtonText: { fontSize: 13, fontWeight: "600" },
  errorText: { fontSize: 12, color: "#F5A6A0" },
});
