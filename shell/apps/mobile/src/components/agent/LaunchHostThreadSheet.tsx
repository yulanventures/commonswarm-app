import React, { useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import {
  ActivityIndicator,
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from "react-native";
import {
  RUNTIME_MODES,
  type HostDeviceShellStore,
  type HostDeviceShellStoreState,
  type HostVcsRef,
  type LaunchHostThreadResult,
  type ModelSelection,
  type RuntimeMode,
} from "../../../../../packages/session-client/src/index.ts";
import { extractOwnerModelChoices } from "../../agent-dm-model.ts";
import type { MobileThemePalette } from "../../constants.ts";
import {
  AgentSheetFenceController,
  validateHostThreadLaunchDraft,
} from "../../lib/agent-thread-fence.ts";
import { formatRuntimeModeShortLabel } from "../../lib/work-log-model.ts";
import { AppSymbol } from "../../ui/AppSymbol.tsx";
import { triggerHaptic } from "../../ui/Primitives.tsx";

const MONO_FONT = Platform.select({
  ios: "Menlo",
  android: "monospace",
  default: "monospace",
});

const NOOP_SUBSCRIBE = () => () => {};
const GET_NULL_SHELL_STATE = (): HostDeviceShellStoreState | null => null;

export interface LaunchHostThreadSheetProps {
  readonly visible: boolean;
  readonly hostShellStore: HostDeviceShellStore | null;
  readonly contextFenceKey: string;
  readonly hostLabel?: string | null;
  readonly initialProjectId?: string | null;
  readonly initialModelSelection?: ModelSelection | null;
  readonly palette: MobileThemePalette;
  readonly onClose: () => void;
  readonly onLaunched: (result: LaunchHostThreadResult) => void;
}

export function LaunchHostThreadSheet({
  visible,
  hostShellStore,
  contextFenceKey,
  hostLabel = null,
  initialProjectId = null,
  initialModelSelection = null,
  palette,
  onClose,
  onLaunched,
}: LaunchHostThreadSheetProps): React.ReactElement {
  const shellState = useSyncExternalStore(
    hostShellStore ? hostShellStore.subscribe : NOOP_SUBSCRIBE,
    hostShellStore ? hostShellStore.getSnapshot : GET_NULL_SHELL_STATE,
    GET_NULL_SHELL_STATE,
  );

  const deviceId = shellState?.device.deviceId ?? null;
  const projects = shellState?.projects ?? [];

  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(
    initialProjectId ?? projects[0]?.projectId ?? null,
  );
  const [useWorktree, setUseWorktree] = useState(false);
  const [branchDraft, setBranchDraft] = useState("");
  const [baseRefDraft, setBaseRefDraft] = useState("");
  const [vcsRefs, setVcsRefs] = useState<readonly HostVcsRef[]>([]);
  const [loadingRefs, setLoadingRefs] = useState(false);
  const [selectedRepoPaths, setSelectedRepoPaths] = useState<readonly string[]>([]);
  const [selectedProvider, setSelectedProvider] = useState<string>(
    initialModelSelection?.provider ?? "",
  );
  const [selectedModel, setSelectedModel] = useState<string>(
    initialModelSelection?.model ?? "",
  );
  const [runtimeMode, setRuntimeMode] = useState<RuntimeMode>(
    initialModelSelection?.runtimeMode ?? "approval-required",
  );
  const [promptDraft, setPromptDraft] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);

  const refsFenceRef = useRef(
    new AgentSheetFenceController({
      contextFenceKey,
      deviceId,
      threadKey: selectedProjectId,
    }),
  );
  const launchFenceRef = useRef(
    new AgentSheetFenceController({
      contextFenceKey,
      deviceId,
      threadKey: null,
    }),
  );

  // Fence & clear sheet state strictly whenever account/workspace context or host device changes.
  useEffect(() => {
    const changed = launchFenceRef.current.updateAnchor({
      contextFenceKey,
      deviceId,
      threadKey: null,
    });
    refsFenceRef.current.updateAnchor({
      contextFenceKey,
      deviceId,
      threadKey: selectedProjectId,
    });
    if (changed) {
      setUseWorktree(false);
      setBranchDraft("");
      setBaseRefDraft("");
      setVcsRefs([]);
      setSelectedRepoPaths([]);
      setPromptDraft("");
      setErrorText(null);
      setSubmitting(false);
    }
  }, [contextFenceKey, deviceId, selectedProjectId]);

  const selectedProject = useMemo(
    () =>
      projects.find((p) => p.projectId === selectedProjectId) ?? projects[0] ?? null,
    [projects, selectedProjectId],
  );

  useEffect(() => {
    if (!visible) return;
    if (!selectedProjectId && projects[0]) {
      setSelectedProjectId(initialProjectId ?? projects[0].projectId);
    }
  }, [visible, selectedProjectId, projects, initialProjectId]);

  // Extract available providers/models from host capabilities and active thread defaults.
  const modelChoices = useMemo(() => {
    if (!shellState) {
      return { providers: [], runtimeModes: RUNTIME_MODES, hasSwitchableChoices: false };
    }
    const syntheticState = {
      mode: shellState.mode,
      fallbackReason: null,
      binding: null,
      device: shellState.device,
      connected: shellState.connected,
      hostOnline: shellState.hostOnline,
      lastSeenAt: shellState.lastSeenAt,
      clockSkewMs: shellState.clockSkewMs,
      engineSeq: shellState.activeThreadSeq,
      activeRunId: shellState.activeRunId,
      runState: shellState.runState,
      modelSelection:
        initialModelSelection ??
        selectedProject?.defaultModelSelection ??
        shellState.modelSelection ??
        shellState.threads[0]?.modelSelection ??
        null,
      items: [],
      toolActivities: [],
      diffHunks: [],
      pendingApprovals: [],
      pendingUserInputs: [],
      pendingSecrets: [],
      queuedTurns: [],
      offlineQueue: [],
      subagents: [],
      linkedPrs: [],
      hasMoreOnHost: false,
      lastError: null,
    } as const;
    return extractOwnerModelChoices(syntheticState);
  }, [shellState, initialModelSelection, selectedProject]);

  useEffect(() => {
    if (!visible) return;
    if (!selectedProvider && modelChoices.providers[0]) {
      setSelectedProvider(modelChoices.providers[0].provider);
      setSelectedModel(modelChoices.providers[0].models[0] ?? "");
    }
  }, [visible, selectedProvider, modelChoices.providers]);

  // Connect host shell store when sheet opens if idle.
  useEffect(() => {
    if (!visible || !hostShellStore) return;
    if (hostShellStore.getRelayClient().getState() === "idle") {
      void hostShellStore.connect().catch(() => {});
    }
  }, [visible, hostShellStore]);

  // Fenced VCS ref loading whenever project or worktree mode changes.
  useEffect(() => {
    if (!visible || !selectedProject) return;
    const folders = selectedProject.trackedFolders ?? [];
    setSelectedRepoPaths(
      folders.length > 0 && folders.length <= 8 ? folders.map((f) => f.path) : [],
    );
    setBaseRefDraft((prev) =>
      prev.trim().length > 0 ? prev : (selectedProject.defaultBranch ?? ""),
    );

    const cwd = selectedProject.workspaceRoot?.trim() ?? "";
    if (!hostShellStore || !shellState?.hostOnline || !cwd) {
      setVcsRefs([]);
      setLoadingRefs(false);
      return;
    }

    refsFenceRef.current.updateAnchor({
      contextFenceKey,
      deviceId,
      threadKey: selectedProject.projectId,
    });
    setLoadingRefs(true);
    void refsFenceRef.current
      .run(() => hostShellStore.listVcsRefs(cwd))
      .then((res) => {
        if (res.status !== "commit") return;
        setVcsRefs(res.value);
        setBaseRefDraft((prev) => {
          if (prev.trim().length > 0) return prev;
          const preferred =
            res.value.find(
              (r) =>
                r.kind === "remote" &&
                selectedProject.defaultBranch &&
                r.name.endsWith(`/${selectedProject.defaultBranch}`),
            ) ??
            res.value.find((r) => r.isCurrent) ??
            res.value[0];
          return preferred ? preferred.name : prev;
        });
      })
      .catch(() => {
        setVcsRefs([]);
      })
      .finally(() => {
        setLoadingRefs(false);
      });
  }, [
    visible,
    selectedProject,
    hostShellStore,
    shellState?.hostOnline,
    contextFenceKey,
    deviceId,
  ]);

  const validation = useMemo(
    () =>
      validateHostThreadLaunchDraft({
        projectId: selectedProject?.projectId ?? null,
        useWorktree,
        branch: branchDraft,
        baseRef: baseRefDraft,
        defaultBranch: selectedProject?.defaultBranch ?? null,
        provider: selectedProvider || null,
        model: selectedModel || null,
        runtimeMode,
        prompt: promptDraft,
        selectedRepoPaths,
      }),
    [
      selectedProject,
      useWorktree,
      branchDraft,
      baseRefDraft,
      selectedProvider,
      selectedModel,
      runtimeMode,
      promptDraft,
      selectedRepoPaths,
    ],
  );

  const isHostOnline = Boolean(shellState?.connected && shellState.hostOnline);
  const canSubmit = isHostOnline && validation.valid && !submitting;

  const handleSubmit = async () => {
    if (!hostShellStore || !selectedProject || !canSubmit) return;
    setSubmitting(true);
    setErrorText(null);
    const trackedFolders = selectedProject.trackedFolders ?? [];
    const cleanPrompt = promptDraft.trim();
    const provider =
      selectedProvider.trim() ||
      selectedProject.defaultModelSelection?.provider ||
      shellState?.modelSelection?.provider ||
      undefined;
    const model =
      selectedModel.trim() ||
      selectedProject.defaultModelSelection?.model ||
      shellState?.modelSelection?.model ||
      undefined;

    try {
      const fenced = await launchFenceRef.current.run(() =>
        hostShellStore.launchThread({
          projectId: selectedProject.projectId,
          ...(selectedProject.workspaceRoot ? { cwd: selectedProject.workspaceRoot } : {}),
          workspaceStrategy: useWorktree
            ? {
                type: "worktree",
                baseRef: validation.resolvedBaseRef!,
                ...(validation.resolvedBranch ? { branch: validation.resolvedBranch } : {}),
                startFromOrigin: true,
                ...(trackedFolders.length > 0 && selectedRepoPaths.length > 0
                  ? { repositories: selectedRepoPaths.map((path) => ({ path })) }
                  : {}),
              }
            : { type: "root" },
          runtimeMode,
          ...(provider ? { provider } : {}),
          ...(model ? { model } : {}),
          ...(cleanPrompt ? { prompt: cleanPrompt } : {}),
          autoSelect: false,
        }),
      );
      if (fenced.status !== "commit") {
        return;
      }
      triggerHaptic("success");
      setBranchDraft("");
      setPromptDraft("");
      setUseWorktree(false);
      onLaunched(fenced.value);
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : "Could not launch thread.");
    } finally {
      setSubmitting(false);
    }
  };

  const allowedModes =
    modelChoices.runtimeModes.length > 0 ? modelChoices.runtimeModes : RUNTIME_MODES;
  const trackedFolders = selectedProject?.trackedFolders ?? [];

  return (
    <Modal
      visible={visible}
      transparent
      animationType="slide"
      onRequestClose={onClose}
    >
      <View style={styles.scrim}>
        <Pressable style={styles.backdrop} onPress={onClose} />
        <View
          testID="launch-host-thread-sheet"
          style={[
            styles.sheet,
            { backgroundColor: palette.raised, borderColor: palette.border },
          ]}
        >
          <View style={styles.handleWrap}>
            <View style={[styles.handle, { backgroundColor: palette.border }]} />
          </View>

          <View style={styles.header}>
            <View style={styles.headerTitleGroup}>
              <AppSymbol name="host" size={16} color={palette.accentInk} />
              <Text numberOfLines={1} style={[styles.title, { color: palette.ink }]}>
                {hostLabel ? `Launch on ${hostLabel}` : "Launch agent thread"}
              </Text>
            </View>
            <Pressable
              accessibilityRole="button"
              onPress={onClose}
              style={[styles.closeBtn, { backgroundColor: palette.subtle }]}
            >
              <AppSymbol name="close" size={14} color={palette.ink} />
            </Pressable>
          </View>

          {!isHostOnline ? (
            <View
              style={[
                styles.statusBanner,
                {
                  backgroundColor: palette.needsYouSurface,
                  borderColor: palette.approvalBorder,
                },
              ]}
            >
              <ActivityIndicator size="small" color={palette.needsYouInk} />
              <Text style={[styles.statusBannerText, { color: palette.needsYouInk }]}>
                {shellState?.mode === "connecting" ? "Connecting to host..." : "Host offline"}
              </Text>
            </View>
          ) : null}

          {errorText ? (
            <View
              style={[
                styles.statusBanner,
                {
                  backgroundColor: palette.dangerSurface,
                  borderColor: palette.danger,
                },
              ]}
            >
              <Text style={[styles.statusBannerText, { color: palette.dangerInk }]}>
                {errorText}
              </Text>
            </View>
          ) : null}

          <ScrollView
            contentContainerStyle={styles.body}
            keyboardShouldPersistTaps="handled"
          >
            {/* Project Picker */}
            <View style={styles.section}>
              <Text style={[styles.sectionLabel, { color: palette.muted }]}>Project</Text>
              {projects.length === 0 ? (
                <Text style={[styles.emptyLine, { color: palette.muted }]}>
                  {isHostOnline ? "No projects reported by host" : "Waiting for projects..."}
                </Text>
              ) : (
                <View style={styles.chipWrap}>
                  {projects.map((proj) => {
                    const active = selectedProject?.projectId === proj.projectId;
                    return (
                      <Pressable
                        key={proj.projectId}
                        testID={`launch-project-${proj.projectId}`}
                        onPress={() => {
                          triggerHaptic("selection");
                          setSelectedProjectId(proj.projectId);
                          setBaseRefDraft(proj.defaultBranch ?? "");
                        }}
                        style={[
                          styles.choiceChip,
                          {
                            borderColor: active ? palette.accent : palette.border,
                            backgroundColor: active ? palette.accentSurface : palette.canvas,
                          },
                        ]}
                      >
                        <AppSymbol
                          name="folder"
                          size={13}
                          color={active ? palette.accentInk : palette.muted}
                        />
                        <Text
                          style={[
                            styles.choiceChipText,
                            { color: active ? palette.accentInk : palette.ink },
                          ]}
                        >
                          {proj.title}
                        </Text>
                      </Pressable>
                    );
                  })}
                </View>
              )}
            </View>

            {/* Checkout vs Worktree Segmented Toggle */}
            <View style={styles.section}>
              <Text style={[styles.sectionLabel, { color: palette.muted }]}>Checkout</Text>
              <View
                style={[
                  styles.segmentWrap,
                  { backgroundColor: palette.canvas, borderColor: palette.hairline },
                ]}
              >
                <Pressable
                  testID="launch-mode-root"
                  onPress={() => {
                    triggerHaptic("selection");
                    setUseWorktree(false);
                  }}
                  style={[
                    styles.segmentBtn,
                    !useWorktree && { backgroundColor: palette.selected },
                  ]}
                >
                  <Text
                    style={[
                      styles.segmentText,
                      { color: !useWorktree ? palette.ink : palette.muted },
                    ]}
                  >
                    Main checkout
                  </Text>
                </Pressable>
                <Pressable
                  testID="launch-mode-worktree"
                  onPress={() => {
                    triggerHaptic("selection");
                    setUseWorktree(true);
                  }}
                  style={[
                    styles.segmentBtn,
                    useWorktree && { backgroundColor: palette.selected },
                  ]}
                >
                  <AppSymbol
                    name="gitBranch"
                    size={13}
                    color={useWorktree ? palette.ink : palette.muted}
                  />
                  <Text
                    style={[
                      styles.segmentText,
                      { color: useWorktree ? palette.ink : palette.muted },
                    ]}
                  >
                    New worktree
                  </Text>
                </Pressable>
              </View>
            </View>

            {/* Worktree Options */}
            {useWorktree ? (
              <View style={styles.section}>
                <TextInput
                  testID="launch-branch-input"
                  value={branchDraft}
                  onChangeText={setBranchDraft}
                  autoCapitalize="none"
                  autoCorrect={false}
                  placeholder="Branch name (optional)"
                  placeholderTextColor={palette.muted}
                  style={[
                    styles.input,
                    {
                      borderColor: palette.border,
                      backgroundColor: palette.canvas,
                      color: palette.ink,
                    },
                  ]}
                />

                <View style={styles.refHeaderRow}>
                  <Text style={[styles.sectionLabel, { color: palette.muted }]}>
                    Base ref
                  </Text>
                  {loadingRefs ? (
                    <ActivityIndicator size="small" color={palette.muted} />
                  ) : null}
                </View>

                <TextInput
                  testID="launch-baseref-input"
                  value={baseRefDraft}
                  onChangeText={setBaseRefDraft}
                  autoCapitalize="none"
                  autoCorrect={false}
                  placeholder="origin/main"
                  placeholderTextColor={palette.muted}
                  style={[
                    styles.input,
                    {
                      borderColor: palette.border,
                      backgroundColor: palette.canvas,
                      color: palette.ink,
                    },
                  ]}
                />

                {vcsRefs.length > 0 ? (
                  <View style={styles.chipWrap}>
                    {vcsRefs.slice(0, 6).map((ref) => {
                      const active = baseRefDraft.trim() === ref.name;
                      return (
                        <Pressable
                          key={`${ref.kind}:${ref.name}`}
                          onPress={() => {
                            triggerHaptic("selection");
                            setBaseRefDraft(ref.name);
                          }}
                          style={[
                            styles.miniChip,
                            {
                              borderColor: active ? palette.accent : palette.border,
                              backgroundColor: active ? palette.accentSurface : palette.canvas,
                            },
                          ]}
                        >
                          <Text
                            style={[
                              styles.miniChipText,
                              { color: active ? palette.accentInk : palette.ink },
                            ]}
                          >
                            {ref.name}
                          </Text>
                        </Pressable>
                      );
                    })}
                  </View>
                ) : null}

                {trackedFolders.length > 0 ? (
                  <View style={styles.chipWrap}>
                    {trackedFolders.map((folder) => {
                      const active = selectedRepoPaths.includes(folder.path);
                      return (
                        <Pressable
                          key={folder.path}
                          onPress={() => {
                            triggerHaptic("selection");
                            setSelectedRepoPaths((prev) =>
                              prev.includes(folder.path)
                                ? prev.filter((p) => p !== folder.path)
                                : [...prev, folder.path],
                            );
                          }}
                          style={[
                            styles.miniChip,
                            {
                              borderColor: active ? palette.accent : palette.border,
                              backgroundColor: active ? palette.accentSurface : palette.canvas,
                            },
                          ]}
                        >
                          <Text
                            style={[
                              styles.miniChipText,
                              { color: active ? palette.accentInk : palette.ink },
                            ]}
                          >
                            {folder.name}
                          </Text>
                        </Pressable>
                      );
                    })}
                  </View>
                ) : null}
              </View>
            ) : null}

            {/* Provider & Model */}
            {modelChoices.providers.length > 0 ? (
              <View style={styles.section}>
                <Text style={[styles.sectionLabel, { color: palette.muted }]}>Model</Text>
                <View style={styles.chipWrap}>
                  {modelChoices.providers.flatMap((entry) =>
                    (entry.models.length > 0 ? entry.models : [entry.provider]).map((model) => {
                      const active =
                        selectedProvider === entry.provider && selectedModel === model;
                      return (
                        <Pressable
                          key={`${entry.provider}:${model}`}
                          onPress={() => {
                            triggerHaptic("selection");
                            setSelectedProvider(entry.provider);
                            setSelectedModel(model);
                          }}
                          style={[
                            styles.miniChip,
                            {
                              borderColor: active ? palette.accent : palette.border,
                              backgroundColor: active ? palette.accentSurface : palette.canvas,
                            },
                          ]}
                        >
                          <Text
                            style={[
                              styles.miniChipText,
                              { color: active ? palette.accentInk : palette.ink },
                            ]}
                          >
                            {entry.provider} / {model}
                          </Text>
                        </Pressable>
                      );
                    }),
                  )}
                </View>
              </View>
            ) : null}

            {/* Runtime Mode */}
            <View style={styles.section}>
              <Text style={[styles.sectionLabel, { color: palette.muted }]}>Mode</Text>
              <View style={styles.chipWrap}>
                {allowedModes.map((mode) => {
                  const active = runtimeMode === mode;
                  return (
                    <Pressable
                      key={mode}
                      testID={`launch-runtime-${mode}`}
                      onPress={() => {
                        triggerHaptic("selection");
                        setRuntimeMode(mode);
                      }}
                      style={[
                        styles.miniChip,
                        {
                          borderColor: active ? palette.accent : palette.border,
                          backgroundColor: active ? palette.accentSurface : palette.canvas,
                        },
                      ]}
                    >
                      <Text
                        style={[
                          styles.miniChipText,
                          { color: active ? palette.accentInk : palette.ink },
                        ]}
                      >
                        {formatRuntimeModeShortLabel(mode)}
                      </Text>
                    </Pressable>
                  );
                })}
              </View>
            </View>

            {/* Initial Prompt */}
            <View style={styles.section}>
              <Text style={[styles.sectionLabel, { color: palette.muted }]}>Prompt</Text>
              <TextInput
                testID="launch-prompt-input"
                value={promptDraft}
                onChangeText={setPromptDraft}
                multiline
                placeholder="Initial task (optional)"
                placeholderTextColor={palette.muted}
                style={[
                  styles.promptInput,
                  {
                    borderColor: palette.border,
                    backgroundColor: palette.canvas,
                    color: palette.ink,
                  },
                ]}
              />
            </View>
          </ScrollView>

          <View
            style={[
              styles.footer,
              { borderTopColor: palette.hairline },
            ]}
          >
            <Pressable
              testID="launch-submit-button"
              accessibilityRole="button"
              disabled={!canSubmit}
              onPress={() => void handleSubmit()}
              style={[
                styles.submitButton,
                {
                  backgroundColor: palette.accent,
                  opacity: canSubmit ? 1 : 0.45,
                },
              ]}
            >
              {submitting ? (
                <ActivityIndicator size="small" color={palette.onAccent} />
              ) : (
                <>
                  <AppSymbol name="play" size={14} color={palette.onAccent} />
                  <Text style={[styles.submitText, { color: palette.onAccent }]}>
                    {useWorktree ? "Launch in worktree" : "Launch thread"}
                  </Text>
                </>
              )}
            </Pressable>
          </View>
        </View>
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  scrim: {
    flex: 1,
    backgroundColor: "rgba(0,0,0,0.55)",
    justifyContent: "flex-end",
  },
  backdrop: {
    flex: 1,
  },
  sheet: {
    maxHeight: "86%",
    borderTopLeftRadius: 20,
    borderTopRightRadius: 20,
    borderTopWidth: StyleSheet.hairlineWidth,
  },
  handleWrap: {
    alignItems: "center",
    paddingTop: 10,
    paddingBottom: 6,
  },
  handle: {
    width: 36,
    height: 4,
    borderRadius: 2,
  },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingBottom: 10,
    gap: 10,
  },
  headerTitleGroup: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    flex: 1,
    minWidth: 0,
  },
  title: {
    fontSize: 17,
    fontWeight: "700",
    flexShrink: 1,
  },
  closeBtn: {
    width: 32,
    height: 32,
    borderRadius: 16,
    alignItems: "center",
    justifyContent: "center",
  },
  statusBanner: {
    marginHorizontal: 16,
    marginBottom: 8,
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  statusBannerText: {
    fontSize: 13,
    fontWeight: "600",
    flex: 1,
  },
  body: {
    paddingHorizontal: 16,
    paddingBottom: 16,
    gap: 14,
  },
  section: {
    gap: 7,
  },
  sectionLabel: {
    fontSize: 12,
    fontWeight: "600",
    letterSpacing: 0.3,
  },
  refHeaderRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
  },
  emptyLine: {
    fontSize: 13.5,
  },
  chipWrap: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 7,
  },
  choiceChip: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    minHeight: 38,
    paddingHorizontal: 12,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
  },
  choiceChipText: {
    fontSize: 13.5,
    fontWeight: "600",
  },
  miniChip: {
    minHeight: 34,
    paddingHorizontal: 10,
    borderRadius: 8,
    borderWidth: StyleSheet.hairlineWidth,
    alignItems: "center",
    justifyContent: "center",
  },
  miniChipText: {
    fontSize: 12,
    fontWeight: "600",
    fontFamily: MONO_FONT,
  },
  segmentWrap: {
    flexDirection: "row",
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
    padding: 3,
    gap: 4,
  },
  segmentBtn: {
    flex: 1,
    minHeight: 36,
    borderRadius: 8,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 6,
  },
  segmentText: {
    fontSize: 13,
    fontWeight: "600",
  },
  input: {
    minHeight: 42,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 12,
    paddingVertical: 8,
    fontSize: 14.5,
    fontFamily: MONO_FONT,
  },
  promptInput: {
    minHeight: 74,
    maxHeight: 140,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 15,
    textAlignVertical: "top",
  },
  footer: {
    borderTopWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 16,
    paddingTop: 12,
    paddingBottom: Platform.OS === "ios" ? 28 : 16,
  },
  submitButton: {
    minHeight: 46,
    borderRadius: 12,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 8,
  },
  submitText: {
    fontSize: 15,
    fontWeight: "700",
  },
});
