import React, { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import {
  KeyboardAvoidingView,
  Modal,
  Platform,
  Pressable,
  RefreshControl,
  ScrollView,
  StyleSheet,
  TextInput,
  View,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import {
  formatHostScheduleSummary,
  type HostDeviceDescriptor,
  type HostDeviceShellStore,
  type HostDeviceShellStoreState,
  type HostScheduledTask,
  type HostScheduledTaskThreadMode,
  type PinnedHostIdentity,
} from "../../../../packages/session-client/src/index.ts";
import { buildScheduleEdit } from "../../../../packages/session-client/src/schedule-codec.ts";
import { AgentSheetFenceController } from "../lib/agent-thread-fence.ts";
import {
  armDeleteScheduleConfirmation,
  buildHostFleetViewModel,
  buildScheduleListViewModel,
  executeTargetBoundConfirmation,
  matchesDeleteScheduleConfirmation,
  type DeleteScheduleConfirmationTarget,
  type ScheduleFilter,
} from "../lib/host-fleet-model.ts";
import { MOBILE_SHAPE } from "../lib/mobile-theme.ts";
import { AppSymbol } from "../ui/AppSymbol.tsx";
import {
  AppText,
  Button,
  Chip,
  EmptyState,
  ErrorBanner,
  StatusDot,
  triggerHaptic,
} from "../ui/Primitives.tsx";
import { useMobileTheme } from "../ui/ThemeContext.tsx";
import { useMobileHost } from "./MobileHostContext.tsx";

const NOOP_SUBSCRIBE = () => () => {};
const GET_NULL_SHELL_STATE = (): HostDeviceShellStoreState | null => null;

const THREAD_MODES: ReadonlyArray<readonly [HostScheduledTaskThreadMode, string]> = [
  ["continue", "Bound thread"],
  ["fresh_session", "Fresh session"],
  ["new_thread", "New thread"],
];

export function SchedulesScreen(): React.ReactElement {
  const { palette } = useMobileTheme();
  const { host, authState, contextFenceKey } = useMobileHost();

  const [devices, setDevices] = useState<readonly HostDeviceDescriptor[]>([]);
  const [pinnedByDevice, setPinnedByDevice] = useState<Readonly<Record<string, PinnedHostIdentity>>>({});
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);
  const [store, setStore] = useState<HostDeviceShellStore | null>(null);
  const [filter, setFilter] = useState<ScheduleFilter>("all");
  const [loadingHosts, setLoadingHosts] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [busyTaskKey, setBusyTaskKey] = useState<string | null>(null);
  const [confirmDeleteTarget, setConfirmDeleteTarget] =
    useState<DeleteScheduleConfirmationTarget | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Create/Edit modal state
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingTask, setEditingTask] = useState<HostScheduledTask | null>(null);
  const [title, setTitle] = useState("");
  const [prompt, setPrompt] = useState("");
  const [intervalMinutes, setIntervalMinutes] = useState("60");
  const [projectId, setProjectId] = useState("");
  const [threadMode, setThreadMode] = useState<HostScheduledTaskThreadMode>("new_thread");
  const [threadId, setThreadId] = useState("");

  const dirFenceRef = useRef<AgentSheetFenceController | null>(null);
  if (!dirFenceRef.current) {
    dirFenceRef.current = new AgentSheetFenceController({
      contextFenceKey,
      deviceId: null,
      threadKey: null,
    });
  }
  const dirFence = dirFenceRef.current;

  const actionFenceRef = useRef<AgentSheetFenceController | null>(null);
  if (!actionFenceRef.current) {
    actionFenceRef.current = new AgentSheetFenceController({
      contextFenceKey,
      deviceId: null,
      threadKey: null,
    });
  }
  const actionFence = actionFenceRef.current;

  const loadDirectory = useCallback(async () => {
    setLoadingHosts(true);
    const outcome = await dirFence.runSafe(async () => {
      const [pinnedList, dir] = await Promise.all([
        host.listPinnedHosts(),
        host.fetchHostDirectory(),
      ]);
      const pinMap: Record<string, PinnedHostIdentity> = {};
      for (const p of pinnedList) {
        pinMap[p.deviceId.toLowerCase()] = p;
      }
      const hostDevices = dir.kind === "ok" ? dir.directory.devices : [];
      return { hostDevices, pinMap };
    });
    if (outcome.status === "stale") return;
    setLoadingHosts(false);
    if (outcome.status === "error") {
      setError(
        outcome.error instanceof Error ? outcome.error.message : "Could not load hosts.",
      );
      return;
    }
    setDevices(outcome.value.hostDevices);
    setPinnedByDevice(outcome.value.pinMap);
  }, [dirFence, host]);

  // Clear all screen and modal state strictly on account/workspace switch.
  useEffect(() => {
    dirFence.updateAnchor({ contextFenceKey, deviceId: null, threadKey: null });
    actionFence.updateAnchor({ contextFenceKey, deviceId: null, threadKey: null });
    setDevices([]);
    setPinnedByDevice({});
    setSelectedDeviceId(null);
    setStore(null);
    setEditorOpen(false);
    setEditingTask(null);
    setConfirmDeleteTarget(null);
    setBusyTaskKey(null);
    setError(null);
    void loadDirectory();
  }, [contextFenceKey, dirFence, actionFence, loadDirectory]);

  const pinnedHosts = useMemo(() => {
    const fleet = buildHostFleetViewModel({ devices, pinnedByDevice });
    return fleet.items.filter((item) => item.pinStatus === "pinned" && item.health !== "revoked");
  }, [devices, pinnedByDevice]);

  const activeHostItem = useMemo(() => {
    if (pinnedHosts.length === 0) return null;
    if (selectedDeviceId) {
      const match = pinnedHosts.find(
        (item) => item.device.deviceId.toLowerCase() === selectedDeviceId.toLowerCase(),
      );
      if (match) return match;
    }
    return pinnedHosts[0]!;
  }, [pinnedHosts, selectedDeviceId]);

  const activeDevice = activeHostItem?.device ?? null;
  const activeWorkspaceId = authState.activeWorkspaceId;

  // Acquire & release HostDeviceShellStore fenced strictly by contextFenceKey + deviceId + generation.
  useEffect(() => {
    actionFence.updateAnchor({
      contextFenceKey,
      deviceId: activeDevice ? `${activeDevice.deviceId}:${activeDevice.deviceGeneration}` : null,
      threadKey: null,
    });
    setConfirmDeleteTarget(null);
    setEditorOpen(false);
    setEditingTask(null);
    setError(null);

    if (!activeDevice || !activeWorkspaceId) {
      setStore(null);
      return;
    }
    const acquired = host.agentDms.acquireHostShell(activeDevice, activeWorkspaceId);
    setStore(acquired);
    return () => {
      host.agentDms.releaseHostShell(activeDevice.deviceId);
    };
  }, [activeDevice, activeWorkspaceId, contextFenceKey, host, actionFence]);

  const shellState = useSyncExternalStore(
    store ? store.subscribe : NOOP_SUBSCRIBE,
    store ? store.getSnapshot : GET_NULL_SHELL_STATE,
    GET_NULL_SHELL_STATE,
  );

  const isLive = Boolean(shellState?.connected && shellState.hostOnline);
  const schedules = shellState?.schedules ?? [];
  const schedulesLoaded = shellState?.schedulesLoaded ?? false;
  const timeZone = shellState?.schedulesTimeZone ?? null;

  // Disarm delete confirmation immediately if the target schedule changed or disappeared.
  useEffect(() => {
    setConfirmDeleteTarget((prev) => {
      if (!prev) return null;
      const liveTask = schedules.find((t) => t.id === prev.scheduleId) ?? null;
      return matchesDeleteScheduleConfirmation(prev, contextFenceKey, activeDevice, liveTask)
        ? prev
        : null;
    });
  }, [contextFenceKey, activeDevice, schedules]);

  useEffect(() => {
    if (!store || !isLive || schedulesLoaded) return;
    void actionFence
      .runSafe(() => store.refreshSchedules())
      .then((outcome) => {
        if (outcome.status === "error") {
          setError(
            outcome.error instanceof Error
              ? outcome.error.message
              : "Could not load schedules.",
          );
        }
      });
  }, [store, isLive, schedulesLoaded, actionFence]);

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    setError(null);
    try {
      await loadDirectory();
      if (store && isLive) {
        const outcome = await actionFence.runSafe(() => store.refreshSchedules());
        if (outcome.status === "error") {
          setError(
            outcome.error instanceof Error
              ? outcome.error.message
              : "Could not refresh schedules.",
          );
        }
      }
    } finally {
      setRefreshing(false);
    }
  }, [loadDirectory, store, isLive, actionFence]);

  const handleToggle = useCallback(
    async (task: HostScheduledTask) => {
      if (!store || busyTaskKey) return;
      setBusyTaskKey(`toggle:${task.id}`);
      setError(null);
      const outcome = await actionFence.runSafe(async () => {
        await store.toggleSchedule(task.id, !task.enabled);
        await store.refreshSchedules().catch(() => {});
      });
      if (outcome.status === "stale") return;
      setBusyTaskKey(null);
      if (outcome.status === "error") {
        setError(
          outcome.error instanceof Error ? outcome.error.message : "Could not update schedule.",
        );
        return;
      }
      triggerHaptic("light");
    },
    [store, busyTaskKey, actionFence],
  );

  const handleRunNow = useCallback(
    async (task: HostScheduledTask) => {
      if (!store || busyTaskKey) return;
      setBusyTaskKey(`run:${task.id}`);
      setError(null);
      const outcome = await actionFence.runSafe(async () => {
        await store.runScheduleNow(task.id);
        await store.refreshSchedules().catch(() => {});
      });
      if (outcome.status === "stale") return;
      setBusyTaskKey(null);
      if (outcome.status === "error") {
        setError(
          outcome.error instanceof Error ? outcome.error.message : "Could not run schedule.",
        );
        return;
      }
      triggerHaptic("success");
    },
    [store, busyTaskKey, actionFence],
  );

  const handleDelete = useCallback(
    async (
      armedTarget: DeleteScheduleConfirmationTarget | null,
      task: HostScheduledTask,
    ) => {
      if (!store || !armedTarget || busyTaskKey) return;
      if (!matchesDeleteScheduleConfirmation(armedTarget, contextFenceKey, activeDevice, task)) {
        setConfirmDeleteTarget(null);
        setError("Schedule changed. Tap delete again to confirm.");
        return;
      }
      setBusyTaskKey(`delete:${armedTarget.scheduleId}`);
      setError(null);
      const isStillCurrent = () => {
        const anchor = actionFence.getAnchor();
        return (
          anchor.contextFenceKey === armedTarget.contextFenceKey &&
          anchor.deviceId === `${armedTarget.deviceId}:${armedTarget.deviceGeneration}`
        );
      };
      const outcome = await actionFence.runSafe(async () =>
        executeTargetBoundConfirmation({
          isStillCurrent,
          isTargetCurrent: () => {
            const liveTask =
              store.getSnapshot().schedules.find((s) => s.id === armedTarget.scheduleId) ?? null;
            return matchesDeleteScheduleConfirmation(
              armedTarget,
              actionFence.getAnchor().contextFenceKey,
              activeDevice,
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
      setBusyTaskKey(null);
      setConfirmDeleteTarget(null);
      if (outcome.status === "error") {
        setError(
          outcome.error instanceof Error ? outcome.error.message : "Could not delete schedule.",
        );
        return;
      }
      if (outcome.value.status === "target_changed") {
        setError("Schedule changed. Tap delete again to confirm.");
        return;
      }
      triggerHaptic("warning");
    },
    [store, busyTaskKey, actionFence, contextFenceKey, activeDevice],
  );

  const openEditor = useCallback(
    (task: HostScheduledTask | null) => {
      setEditingTask(task);
      setTitle(task?.title ?? "");
      setPrompt(task?.prompt ?? "");
      setIntervalMinutes(
        task?.schedule.type === "interval" ? String(task.schedule.everyMs / 60_000) : "60",
      );
      setProjectId(task?.projectId ?? shellState?.projects[0]?.projectId ?? "");
      setThreadMode(task?.threadMode ?? "new_thread");
      setThreadId(task?.threadId ?? "");
      setError(null);
      setEditorOpen(true);
    },
    [shellState?.projects],
  );

  const handleSave = useCallback(async () => {
    if (!store || !activeDevice || busyTaskKey) return;
    const trimmedTitle = title.trim();
    const trimmedPrompt = prompt.trim();
    const everyMs = Number(intervalMinutes) * 60_000;
    const intervalChanged =
      !editingTask ||
      (editingTask.schedule.type === "interval" &&
        intervalMinutes !== String(editingTask.schedule.everyMs / 60_000));
    const selectedThread = shellState?.threads.find(
      (t) => t.threadId === threadId && t.projectId === projectId,
    );
    const firstModel =
      selectedThread?.modelSelection ??
      shellState?.threads.find((t) => t.projectId === projectId && t.modelSelection?.provider)
        ?.modelSelection;
    const rawProviders = activeDevice.capabilities?.providers;
    const firstCapProvider =
      Array.isArray(rawProviders) &&
      typeof rawProviders[0] === "string" &&
      rawProviders[0].trim().length > 0
        ? rawProviders[0].trim()
        : null;
    const provider = firstModel?.provider ?? firstCapProvider ?? "codex";
    const model = firstModel?.model ?? "default";

    if (
      !trimmedTitle ||
      !trimmedPrompt ||
      !projectId ||
      (intervalChanged && (!Number.isSafeInteger(everyMs) || everyMs < 60_000))
    ) {
      setError("Choose a project and enter a title, prompt, and interval of at least 1 minute.");
      return;
    }

    const schedule = { type: "interval" as const, everyMs };
    const edit =
      editingTask &&
      buildScheduleEdit(editingTask, {
        title: trimmedTitle,
        prompt: trimmedPrompt,
        projectId,
        threadMode,
        ...(intervalChanged ? { schedule } : {}),
      });
    if (editingTask && !edit) {
      setError("This schedule is unavailable for editing.");
      return;
    }

    const destination =
      threadMode !== "new_thread" && selectedThread
        ? { threadId: selectedThread.threadId, unbindThread: false }
        : {};

    setBusyTaskKey("save");
    setError(null);
    const outcome = await actionFence.runSafe(async () => {
      await store.upsertSchedule(
        edit
          ? { ...edit, ...destination }
          : {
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
            },
      );
      await store.refreshSchedules().catch(() => {});
    });
    if (outcome.status === "stale") return;
    setBusyTaskKey(null);
    if (outcome.status === "error") {
      setError(
        outcome.error instanceof Error ? outcome.error.message : "Could not save schedule.",
      );
      return;
    }
    triggerHaptic("success");
    setEditorOpen(false);
    setEditingTask(null);
  }, [
    store,
    activeDevice,
    busyTaskKey,
    title,
    prompt,
    intervalMinutes,
    editingTask,
    shellState,
    threadId,
    projectId,
    threadMode,
    actionFence,
  ]);

  const vm = useMemo(
    () =>
      buildScheduleListViewModel({
        tasks: schedules,
        filter,
        timeZone,
        isLive,
      }),
    [schedules, filter, timeZone, isLive],
  );

  const filterOptions: ReadonlyArray<readonly [ScheduleFilter, string]> = [
    ["all", `All (${vm.totalCount})`],
    ["active", `Active (${vm.activeCount})`],
    ["paused", `Paused (${vm.pausedCount})`],
  ];

  return (
    <View style={[styles.screen, { backgroundColor: palette.canvas }]}>
      <ScrollView
        testID="schedules-screen"
        style={styles.screen}
        contentContainerStyle={styles.content}
        refreshControl={
          <RefreshControl
            refreshing={refreshing}
            onRefresh={() => void handleRefresh()}
            tintColor={palette.muted}
          />
        }
      >
        {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}

        {loadingHosts && pinnedHosts.length === 0 ? (
          <View style={[styles.card, { borderColor: palette.hairline, backgroundColor: palette.raised }]}>
            <AppText role="footnote" tone="muted">
              Loading hosts...
            </AppText>
          </View>
        ) : pinnedHosts.length === 0 ? (
          <EmptyState icon="schedule" title="No paired hosts" />
        ) : (
          <>
            {pinnedHosts.length > 1 ? (
              <ScrollView
                horizontal
                showsHorizontalScrollIndicator={false}
                contentContainerStyle={styles.pillRow}
              >
                {pinnedHosts.map((item) => {
                  const selected =
                    activeDevice?.deviceId.toLowerCase() === item.device.deviceId.toLowerCase();
                  return (
                    <Pressable
                      key={item.device.deviceId}
                      accessibilityRole="button"
                      accessibilityState={{ selected }}
                      onPress={() => {
                        triggerHaptic("selection");
                        setSelectedDeviceId(item.device.deviceId);
                      }}
                      style={[
                        styles.hostPill,
                        {
                          backgroundColor: selected ? palette.accent : palette.raised,
                          borderColor: selected ? palette.accent : palette.border,
                        },
                      ]}
                    >
                      <StatusDot
                        state={item.health === "online" ? "online" : "offline"}
                        size={7}
                      />
                      <AppText
                        role="footnote"
                        weight="600"
                        style={{ color: selected ? palette.onAccent : palette.ink }}
                      >
                        {item.device.label}
                      </AppText>
                    </Pressable>
                  );
                })}
              </ScrollView>
            ) : null}

            {/* Host Status + Filter + New Strip */}
            <View style={styles.toolbarRow}>
              <View style={styles.filterGroup}>
                {filterOptions.map(([key, labelText]) => {
                  const selected = filter === key;
                  return (
                    <Pressable
                      key={key}
                      testID={`schedule-filter-${key}`}
                      accessibilityRole="button"
                      accessibilityState={{ selected }}
                      onPress={() => {
                        triggerHaptic("selection");
                        setFilter(key);
                      }}
                      style={[
                        styles.filterPill,
                        {
                          backgroundColor: selected ? palette.accent : palette.raised,
                          borderColor: selected ? palette.accent : palette.border,
                        },
                      ]}
                    >
                      <AppText
                        role="caption"
                        weight="600"
                        style={{ color: selected ? palette.onAccent : palette.secondary }}
                      >
                        {labelText}
                      </AppText>
                    </Pressable>
                  );
                })}
              </View>
              <Button
                testID="schedule-new-btn"
                label="New"
                icon="plus"
                tone="primary"
                size="compact"
                disabled={!isLive || busyTaskKey !== null}
                onPress={() => openEditor(null)}
              />
            </View>

            {!schedulesLoaded ? (
              <View style={[styles.card, { borderColor: palette.hairline, backgroundColor: palette.raised }]}>
                <View style={styles.connectingRow}>
                  <StatusDot state={isLive ? "online" : "offline"} size={8} />
                  <AppText role="footnote" tone="muted">
                    {isLive
                      ? `Loading schedules from ${activeDevice?.label ?? "host"}...`
                      : `Connecting to ${activeDevice?.label ?? "host"}...`}
                  </AppText>
                </View>
              </View>
            ) : vm.items.length === 0 ? (
              <EmptyState
                icon="schedule"
                title={filter === "all" ? "No scheduled tasks" : `No ${filter} schedules`}
                actionLabel={filter === "all" && isLive ? "New schedule" : undefined}
                onAction={filter === "all" && isLive ? () => openEditor(null) : undefined}
              />
            ) : (
              <View style={styles.taskList}>
                {vm.items.map((item) => {
                  const { task } = item;
                  const confirmingDelete = matchesDeleteScheduleConfirmation(
                    confirmDeleteTarget,
                    contextFenceKey,
                    activeDevice,
                    task,
                  );
                  const runningNow = busyTaskKey === `run:${task.id}`;
                  const toggling = busyTaskKey === `toggle:${task.id}`;
                  const deleting = busyTaskKey === `delete:${task.id}`;
                  const rowBusy = busyTaskKey !== null;

                  return (
                    <View
                      key={task.id}
                      testID={`schedule-card-${task.id}`}
                      style={[
                        styles.taskCard,
                        { borderColor: palette.hairline, backgroundColor: palette.raised },
                      ]}
                    >
                      <View style={styles.taskTop}>
                        <View style={styles.taskTitleRow}>
                          <AppSymbol name="clock" size={16} color={palette.secondary} />
                          <AppText
                            role="body"
                            weight="600"
                            numberOfLines={1}
                            style={{ flex: 1 }}
                          >
                            {task.title}
                          </AppText>
                        </View>
                        <Chip label={item.statusLabel} tone={item.statusTone} />
                      </View>

                      <View style={styles.metaRow}>
                        <AppText role="caption" tone="secondary">
                          {item.cadenceLabel}
                        </AppText>
                        {item.nextRunLabel ? (
                          <AppText role="caption" tone="muted">
                            {`· Next ${item.nextRunLabel}`}
                          </AppText>
                        ) : null}
                        {item.lastRunLabel ? (
                          <AppText role="caption" tone="muted">
                            {`· Last ${item.lastRunLabel}`}
                          </AppText>
                        ) : null}
                      </View>

                      {task.lastRunError || task.blockedByPolicy ? (
                        <View
                          style={[
                            styles.taskErrorBox,
                            {
                              borderColor: palette.danger,
                              backgroundColor: palette.dangerSurface,
                            },
                          ]}
                        >
                          <AppText role="caption" tone="danger" numberOfLines={2}>
                            {task.blockedByPolicy ?? task.lastRunError}
                          </AppText>
                        </View>
                      ) : null}

                      {confirmingDelete ? (
                        <View
                          style={[
                            styles.confirmStrip,
                            {
                              borderColor: palette.danger,
                              backgroundColor: palette.dangerSurface,
                            },
                          ]}
                        >
                          <AppText role="footnote" weight="600" tone="danger" style={{ flex: 1 }}>
                            Delete schedule?
                          </AppText>
                          <Button
                            label="Delete"
                            tone="danger"
                            size="compact"
                            loading={deleting}
                            disabled={rowBusy}
                            onPress={() => void handleDelete(confirmDeleteTarget, task)}
                          />
                          <Button
                            label="Cancel"
                            tone="secondary"
                            size="compact"
                            disabled={rowBusy}
                            onPress={() => setConfirmDeleteTarget(null)}
                          />
                        </View>
                      ) : (
                        <View style={styles.actionRow}>
                          <Button
                            testID={`schedule-run-${task.id}`}
                            label="Run now"
                            icon="play"
                            tone="primary"
                            size="compact"
                            loading={runningNow}
                            disabled={rowBusy || !item.canRunNow}
                            onPress={() => void handleRunNow(task)}
                          />
                          <Button
                            testID={`schedule-toggle-${task.id}`}
                            label={task.enabled ? "Pause" : "Enable"}
                            icon={task.enabled ? "pause" : "check"}
                            tone="secondary"
                            size="compact"
                            loading={toggling}
                            disabled={rowBusy || !item.canToggle}
                            onPress={() => void handleToggle(task)}
                          />
                          {item.canEdit ? (
                            <Button
                              label="Edit"
                              icon="edit"
                              tone="secondary"
                              size="compact"
                              disabled={rowBusy}
                              onPress={() => openEditor(task)}
                            />
                          ) : null}
                          <Pressable
                            testID={`schedule-delete-${task.id}`}
                            accessibilityRole="button"
                            accessibilityLabel={`Delete ${task.title}`}
                            disabled={rowBusy || !item.canDelete}
                            onPress={() => {
                              triggerHaptic("light");
                              setConfirmDeleteTarget(
                                armDeleteScheduleConfirmation(contextFenceKey, activeDevice, task),
                              );
                            }}
                            style={({ pressed }) => [
                              styles.deleteIconBtn,
                              {
                                backgroundColor: palette.dangerSurface,
                                borderColor: palette.danger,
                                opacity: rowBusy || !item.canDelete ? 0.45 : pressed ? 0.78 : 1,
                              },
                            ]}
                          >
                            <AppSymbol name="trash" size={16} color={palette.dangerInk} />
                          </Pressable>
                        </View>
                      )}
                    </View>
                  );
                })}
              </View>
            )}
          </>
        )}
      </ScrollView>

      {/* Schedule Editor Modal */}
      <Modal
        visible={editorOpen}
        animationType="slide"
        presentationStyle="pageSheet"
        onRequestClose={() => setEditorOpen(false)}
      >
        <SafeAreaView style={[styles.modalRoot, { backgroundColor: palette.canvas }]}>
          <View style={[styles.modalHeader, { borderBottomColor: palette.hairline }]}>
            <AppText role="headline" weight="600">
              {editingTask ? "Edit schedule" : "New schedule"}
            </AppText>
            <Button
              label="Close"
              tone="ghost"
              size="compact"
              onPress={() => setEditorOpen(false)}
            />
          </View>
          <KeyboardAvoidingView
            style={styles.modalRoot}
            behavior={Platform.OS === "ios" ? "padding" : undefined}
          >
            <ScrollView contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">
              {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}

              <View style={styles.formField}>
                <AppText role="caption" weight="600" tone="muted">
                  TITLE
                </AppText>
                <TextInput
                  value={title}
                  onChangeText={setTitle}
                  placeholder="Nightly test check"
                  placeholderTextColor={palette.muted}
                  style={[
                    styles.input,
                    { borderColor: palette.border, backgroundColor: palette.raised, color: palette.ink },
                  ]}
                />
              </View>

              <View style={styles.formField}>
                <AppText role="caption" weight="600" tone="muted">
                  CADENCE
                </AppText>
                {!editingTask || editingTask.schedule.type === "interval" ? (
                  <TextInput
                    value={intervalMinutes}
                    onChangeText={setIntervalMinutes}
                    placeholder="Interval in minutes"
                    keyboardType="number-pad"
                    placeholderTextColor={palette.muted}
                    style={[
                      styles.input,
                      { borderColor: palette.border, backgroundColor: palette.raised, color: palette.ink },
                    ]}
                  />
                ) : (
                  <View style={[styles.card, { borderColor: palette.border, backgroundColor: palette.raised }]}>
                    <AppText role="footnote" tone="secondary">
                      {formatHostScheduleSummary(editingTask.schedule, timeZone)}
                    </AppText>
                  </View>
                )}
              </View>

              <View style={styles.formField}>
                <AppText role="caption" weight="600" tone="muted">
                  PROJECT
                </AppText>
                <View style={styles.chipWrap}>
                  {(shellState?.projects ?? []).map((proj) => (
                    <Chip
                      key={proj.projectId}
                      label={proj.title}
                      selected={projectId === proj.projectId}
                      onPress={() => {
                        if (projectId !== proj.projectId) setThreadId("");
                        setProjectId(proj.projectId);
                      }}
                    />
                  ))}
                </View>
              </View>

              <View style={styles.formField}>
                <AppText role="caption" weight="600" tone="muted">
                  THREAD MODE
                </AppText>
                <View style={styles.chipWrap}>
                  {THREAD_MODES.map(([modeKey, modeLabel]) => (
                    <Chip
                      key={modeKey}
                      label={modeLabel}
                      selected={threadMode === modeKey}
                      onPress={() => setThreadMode(modeKey)}
                    />
                  ))}
                </View>
              </View>

              {projectId && threadMode !== "new_thread" ? (
                <View style={styles.formField}>
                  <AppText role="caption" weight="600" tone="muted">
                    TARGET THREAD
                  </AppText>
                  <View style={styles.chipWrap}>
                    {(shellState?.threads ?? [])
                      .filter((t) => t.projectId === projectId)
                      .map((thread) => (
                        <Chip
                          key={thread.threadId}
                          label={thread.title}
                          selected={threadId === thread.threadId}
                          onPress={() => setThreadId(thread.threadId)}
                        />
                      ))}
                  </View>
                </View>
              ) : null}

              <View style={styles.formField}>
                <AppText role="caption" weight="600" tone="muted">
                  PROMPT
                </AppText>
                <TextInput
                  value={prompt}
                  onChangeText={setPrompt}
                  placeholder="Instructions for each scheduled run"
                  multiline
                  placeholderTextColor={palette.muted}
                  style={[
                    styles.input,
                    styles.multiline,
                    { borderColor: palette.border, backgroundColor: palette.raised, color: palette.ink },
                  ]}
                />
              </View>

              <Button
                label={editingTask ? "Save schedule" : "Create schedule"}
                tone="primary"
                fullWidth
                loading={busyTaskKey === "save"}
                disabled={busyTaskKey !== null}
                onPress={() => void handleSave()}
              />
            </ScrollView>
          </KeyboardAvoidingView>
        </SafeAreaView>
      </Modal>
    </View>
  );
}

const styles = StyleSheet.create({
  screen: {
    flex: 1,
  },
  content: {
    padding: 16,
    paddingBottom: 36,
    gap: 14,
  },
  card: {
    borderWidth: StyleSheet.hairlineWidth,
    borderRadius: MOBILE_SHAPE.card,
    padding: 14,
  },
  connectingRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  pillRow: {
    flexDirection: "row",
    gap: 8,
  },
  hostPill: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    minHeight: 44,
    paddingHorizontal: 14,
    borderRadius: MOBILE_SHAPE.pill,
    borderWidth: StyleSheet.hairlineWidth * 2,
  },
  toolbarRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  filterGroup: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    flexWrap: "wrap",
    flex: 1,
  },
  filterPill: {
    minHeight: 38,
    paddingHorizontal: 11,
    borderRadius: MOBILE_SHAPE.pill,
    borderWidth: StyleSheet.hairlineWidth * 2,
    alignItems: "center",
    justifyContent: "center",
  },
  taskList: {
    gap: 12,
  },
  taskCard: {
    borderWidth: StyleSheet.hairlineWidth,
    borderRadius: MOBILE_SHAPE.card,
    padding: 14,
    gap: 10,
  },
  taskTop: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  taskTitleRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    flex: 1,
    minWidth: 0,
  },
  metaRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    alignItems: "center",
    gap: 5,
  },
  taskErrorBox: {
    borderWidth: StyleSheet.hairlineWidth * 2,
    borderRadius: 10,
    paddingHorizontal: 10,
    paddingVertical: 8,
  },
  actionRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
    alignItems: "center",
  },
  deleteIconBtn: {
    marginLeft: "auto",
    width: 44,
    height: 38,
    borderRadius: MOBILE_SHAPE.control,
    borderWidth: StyleSheet.hairlineWidth * 2,
    alignItems: "center",
    justifyContent: "center",
  },
  confirmStrip: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    paddingHorizontal: 10,
    paddingVertical: 8,
    borderRadius: MOBILE_SHAPE.control,
    borderWidth: StyleSheet.hairlineWidth * 2,
  },
  modalRoot: {
    flex: 1,
  },
  modalHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 18,
    paddingVertical: 12,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  formField: {
    gap: 6,
  },
  chipWrap: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
  },
  input: {
    minHeight: 44,
    borderWidth: StyleSheet.hairlineWidth * 2,
    borderRadius: MOBILE_SHAPE.control,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 15,
  },
  multiline: {
    minHeight: 96,
    textAlignVertical: "top",
  },
});
