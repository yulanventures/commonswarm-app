/**
 * Native iPhone Agent DM view (`<MobileAgentThreadView>`) consuming `@commonswarm/session-client`'s
 * `AgentThreadStore` via `useSyncExternalStore`, plus reusable inline prompt cards shared with the
 * mobile Waiting surface.
 *
 * Security & UI invariants:
 * - Zero `node:*`, `Buffer`, `AsyncStorage`, or `localStorage` usage.
 * - E2EE `request_secret` uses `secureTextEntry={true}`, displays the locally pinned host SAS
 *   fingerprint badge, fails closed when unverified, and clears draft input state immediately on submit.
 * - Linked PR chips enforce `https://`-only URLs via `filterSafeLinkedPrs` and `openSafeLinkedPrUrl`.
 * - `async_fallback` renders plain native Async DM without owner-only controls or relay traffic.
 * - Zero taglines, helper text, or filler labels.
 */
import React, { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import {
  KeyboardAvoidingView,
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from "react-native";
import type {
  ConversationRecord,
  SignalRecord,
} from "../../../packages/contracts/src/index.ts";
import {
  canCommitPostActionNavigation,
  clearScopedComposerDraft,
  createEmptyHostComposerDraftMap,
  getScopedComposerDraft,
  isHostThreadDestinationAligned,
  prepareScopedComposerSubmission,
  resolveAgentComposerDestinationKey,
  setScopedComposerDraftText,
  type AgentThreadStore,
  type AgentThreadStoreState,
  type ApprovalDecision,
  type CommandAckResult,
  type HostComposerDraftMap,
  type HostDeviceDescriptor,
  type HostDeviceShellStore,
  type HostDeviceShellStoreState,
  type HostThreadNavigationToken,
  type HostVcsRef,
  type OfflineQueuedOwnerTurn,
  type OwnerWaitingMirrorItem,
  type PendingApproval,
  type PendingSecret,
  type PendingUserInput,
  type PendingUserInputQuestion,
  type PinnedHostIdentity,
  type RunState,
  type RuntimeMode,
  type SendTurnOptions,
  type SendTurnResult,
} from "../../../packages/session-client/src/index.ts";
import {
  buildNextModelSelection,
  clearSecretDraft,
  createEmptySecretDraft,
  extractOwnerModelChoices,
  filterSafeLinkedPrs,
  formatCompactLastSeen,
  formatHostSasBadge,
  formatMobileHostThreadKindBadge,
  formatRunStateLabel,
  getMobileComposerCapabilities,
  mergeOfflineQueuedTurns,
  openSafeLinkedPrUrl,
  resolveMobileAgentThreadPresentation,
  resolveSecretFields,
  selectMobileHostSwitcherThreads,
  submitMobileSecretRequest,
  summarizeDiffHunks,
  summarizeToolActivities,
  type MobileDmRouteResolution,
} from "./agent-dm-model.ts";
import type { MobileThemePalette } from "./constants.ts";

type MobileThreadTab = "thread" | "subagents" | "diffs" | "prs";

const NOOP_SUBSCRIBE = (_listener: () => void): (() => void) => () => {};

const EMPTY_FALLBACK_STATE: AgentThreadStoreState = Object.freeze({
  mode: "async_fallback",
  fallbackReason: "unbound",
  binding: null,
  device: null,
  connected: false,
  hostOnline: false,
  lastSeenAt: null,
  clockSkewMs: 0,
  engineSeq: 0,
  activeRunId: null,
  runState: "offline",
  modelSelection: null,
  items: Object.freeze([]),
  toolActivities: Object.freeze([]),
  diffHunks: Object.freeze([]),
  pendingApprovals: Object.freeze([]),
  pendingUserInputs: Object.freeze([]),
  pendingSecrets: Object.freeze([]),
  queuedTurns: Object.freeze([]),
  offlineQueue: Object.freeze([]),
  subagents: Object.freeze([]),
  linkedPrs: Object.freeze([]),
  hasMoreOnHost: false,
  lastError: null,
});

const GET_EMPTY_FALLBACK_STATE = (): AgentThreadStoreState => EMPTY_FALLBACK_STATE;
const GET_NULL_HOST_SHELL_STATE = (): HostDeviceShellStoreState | null => null;

const MONO_FONT = Platform.select({ ios: "Menlo", android: "monospace", default: "monospace" });

/* ---------------- Shared Inline Interactive Cards (DM + Waiting Surface) ---------------- */

export interface MobileApprovalCardProps {
  readonly approval: PendingApproval;
  readonly palette: MobileThemePalette;
  readonly disabled?: boolean;
  readonly onRespond: (requestId: string, decision: ApprovalDecision) => Promise<unknown>;
}

export function MobileApprovalCard(props: MobileApprovalCardProps): React.ReactElement {
  const { approval, palette, disabled = false, onRespond } = props;
  const [busy, setBusy] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);

  const handleDecision = async (decision: ApprovalDecision) => {
    if (busy || disabled) return;
    setBusy(true);
    setErrorText(null);
    try {
      await onRespond(approval.requestId, decision);
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : "Failed to respond.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <View
      style={[
        styles.promptCard,
        { backgroundColor: palette.approvalSurface, borderColor: palette.approvalBorder },
      ]}
    >
      <View style={styles.cardHeaderRow}>
        <View style={[styles.badgePill, { backgroundColor: palette.needsYouSurface }]}>
          <Text style={[styles.monoBadgeText, { color: palette.needsYouInk }]}>{approval.toolKind}</Text>
        </View>
      </View>
      <Text style={[styles.bodyText, { color: palette.ink }]}>{approval.description}</Text>
      {errorText ? <Text style={[styles.errorLine, { color: palette.dangerInk }]}>{errorText}</Text> : null}
      <View style={styles.actionRow}>
        <Pressable
          disabled={busy || disabled}
          style={[
            styles.primaryActionButton,
            { backgroundColor: palette.accent, opacity: busy || disabled ? 0.5 : 1 },
          ]}
          onPress={() => {
            void handleDecision("approve");
          }}
        >
          <Text style={[styles.primaryActionText, { color: palette.onAccent }]}>Approve</Text>
        </Pressable>
        {approval.allowAcceptAlways ? (
          <Pressable
            disabled={busy || disabled}
            style={[
              styles.secondaryActionButton,
              { borderColor: palette.border, opacity: busy || disabled ? 0.5 : 1 },
            ]}
            onPress={() => {
              void handleDecision("approve_always");
            }}
          >
            <Text style={[styles.secondaryActionText, { color: palette.ink }]}>Always</Text>
          </Pressable>
        ) : null}
        <Pressable
          disabled={busy || disabled}
          style={[
            styles.secondaryActionButton,
            { borderColor: palette.border, opacity: busy || disabled ? 0.5 : 1 },
          ]}
          onPress={() => {
            void handleDecision("deny");
          }}
        >
          <Text style={[styles.secondaryActionText, { color: palette.ink }]}>Decline</Text>
        </Pressable>
      </View>
    </View>
  );
}

export interface MobileUserInputCardProps {
  readonly userInput: PendingUserInput;
  readonly palette: MobileThemePalette;
  readonly disabled?: boolean;
  readonly onRespond: (requestId: string, answers: Readonly<Record<string, unknown>>) => Promise<unknown>;
}

export function MobileUserInputCard(props: MobileUserInputCardProps): React.ReactElement {
  const { userInput, palette, disabled = false, onRespond } = props;
  const questions = useMemo<readonly PendingUserInputQuestion[]>(
    () =>
      userInput.questions && userInput.questions.length > 0
        ? userInput.questions
        : [
            {
              id: "answer",
              question: userInput.prompt,
              ...(userInput.options && userInput.options.length > 0
                ? { options: userInput.options.map((label) => ({ label })) }
                : {}),
            },
          ],
    [userInput],
  );
  const isSingleSimple = questions.length === 1 && questions[0]!.multiSelect !== true;
  const [selectedByQuestion, setSelectedByQuestion] = useState<Record<string, string | readonly string[]>>(() => {
    const init: Record<string, string | readonly string[]> = {};
    for (const q of questions) {
      if (q.initialAnswer) {
        init[q.id] = q.multiSelect ? [q.initialAnswer] : q.initialAnswer;
      }
    }
    return init;
  });
  const [textByQuestion, setTextByQuestion] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);

  const submitAnswers = async (answers: Readonly<Record<string, unknown>>) => {
    if (Object.keys(answers).length === 0 || busy || disabled) return;
    setBusy(true);
    setErrorText(null);
    try {
      await onRespond(userInput.requestId, answers);
      setTextByQuestion({});
      setSelectedByQuestion({});
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : "Failed to submit answer.");
    } finally {
      setBusy(false);
    }
  };

  const resolveAnswerPayload = (): Record<string, unknown> => {
    const answers: Record<string, unknown> = {};
    for (const q of questions) {
      const typed = (textByQuestion[q.id] ?? "").trim();
      const picked = selectedByQuestion[q.id];
      if (q.multiSelect) {
        const list = Array.isArray(picked) ? [...picked] : [];
        if (typed.length > 0 && !list.includes(typed)) {
          list.push(typed);
        }
        if (list.length > 0) {
          answers[q.id] = list;
        }
      } else if (typed.length > 0) {
        answers[q.id] = typed;
      } else if (typeof picked === "string" && picked.trim().length > 0) {
        answers[q.id] = picked.trim();
      }
    }
    return answers;
  };

  const resolvedPayload = resolveAnswerPayload();
  const canSubmitAll =
    Object.keys(resolvedPayload).length > 0 &&
    questions.every((q) => q.required !== true || resolvedPayload[q.id] !== undefined);

  return (
    <View
      style={[
        styles.promptCard,
        { backgroundColor: palette.raised, borderColor: palette.border },
      ]}
    >
      {questions.map((q) => {
        const opts = q.options ?? [];
        const picked = selectedByQuestion[q.id];
        const textVal = textByQuestion[q.id] ?? "";
        return (
          <View key={q.id} style={{ gap: 8 }}>
            <Text style={[styles.cardTitle, { color: palette.ink }]}>{q.question}</Text>
            {opts.length > 0 ? (
              <View style={styles.optionWrap}>
                {opts.map((opt, idx) => {
                  const submitValue = opt.value !== undefined ? opt.value : opt.label;
                  const isSelected = q.multiSelect
                    ? Array.isArray(picked) && picked.includes(submitValue)
                    : picked === submitValue;
                  return (
                    <Pressable
                      key={`${q.id}:${idx}:${opt.label}`}
                      disabled={busy || disabled}
                      style={[
                        styles.optionChip,
                        {
                          borderColor: isSelected ? palette.accent : palette.border,
                          backgroundColor: isSelected ? palette.accent : palette.subtle,
                          opacity: busy || disabled ? 0.5 : 1,
                        },
                      ]}
                      onPress={() => {
                        if (isSingleSimple) {
                          void submitAnswers({ [q.id]: submitValue });
                          return;
                        }
                        setSelectedByQuestion((prev) => {
                          if (q.multiSelect) {
                            const current = Array.isArray(prev[q.id]) ? [...(prev[q.id] as readonly string[])] : [];
                            const next = current.includes(submitValue)
                              ? current.filter((v) => v !== submitValue)
                              : [...current, submitValue];
                            return { ...prev, [q.id]: next };
                          }
                          return { ...prev, [q.id]: submitValue };
                        });
                      }}
                    >
                      <Text
                        style={[
                          styles.optionChipText,
                          { color: isSelected ? palette.onAccent : palette.ink },
                        ]}
                      >
                        {opt.label}
                      </Text>
                    </Pressable>
                  );
                })}
              </View>
            ) : null}
            {q.allowCustomAnswer !== false || opts.length === 0 ? (
              <View style={styles.inlineInputRow}>
                <TextInput
                  value={textVal}
                  onChangeText={(nextText) =>
                    setTextByQuestion((prev) => ({ ...prev, [q.id]: nextText }))
                  }
                  editable={!busy && !disabled}
                  placeholder="Answer"
                  placeholderTextColor={palette.muted}
                  style={[
                    styles.inlineTextInput,
                    { borderColor: palette.border, backgroundColor: palette.canvas, color: palette.ink },
                  ]}
                  returnKeyType="send"
                  onSubmitEditing={() => {
                    if (isSingleSimple) {
                      const trimmed = textVal.trim();
                      if (trimmed) void submitAnswers({ [q.id]: trimmed });
                    }
                  }}
                />
                {isSingleSimple ? (
                  <Pressable
                    disabled={busy || disabled || textVal.trim().length === 0}
                    style={[
                      styles.primaryActionButton,
                      {
                        backgroundColor: palette.accent,
                        opacity: busy || disabled || textVal.trim().length === 0 ? 0.5 : 1,
                      },
                    ]}
                    onPress={() => {
                      const trimmed = textVal.trim();
                      if (trimmed) void submitAnswers({ [q.id]: trimmed });
                    }}
                  >
                    <Text style={[styles.primaryActionText, { color: palette.onAccent }]}>Send</Text>
                  </Pressable>
                ) : null}
              </View>
            ) : null}
          </View>
        );
      })}
      {!isSingleSimple ? (
        <View style={styles.actionRow}>
          <Pressable
            disabled={busy || disabled || !canSubmitAll}
            style={[
              styles.primaryActionButton,
              {
                backgroundColor: palette.accent,
                opacity: busy || disabled || !canSubmitAll ? 0.5 : 1,
              },
            ]}
            onPress={() => {
              void submitAnswers(resolveAnswerPayload());
            }}
          >
            <Text style={[styles.primaryActionText, { color: palette.onAccent }]}>Send</Text>
          </Pressable>
        </View>
      ) : null}
      {errorText ? <Text style={[styles.errorLine, { color: palette.dangerInk }]}>{errorText}</Text> : null}
    </View>
  );
}

export interface MobileSecretRequestCardProps {
  readonly secret: PendingSecret;
  readonly pinnedHost: PinnedHostIdentity | null;
  readonly device: HostDeviceDescriptor | null;
  readonly palette: MobileThemePalette;
  readonly disabled?: boolean;
  readonly onSubmit: (
    draftValues: Readonly<Record<string, string>>,
    clearDraft: () => void,
  ) => Promise<unknown>;
}

export function MobileSecretRequestCard(props: MobileSecretRequestCardProps): React.ReactElement {
  const { secret, pinnedHost, device, palette, disabled = false, onSubmit } = props;
  const fields = useMemo(() => resolveSecretFields(secret), [secret]);
  const sasBadge = useMemo(() => formatHostSasBadge(pinnedHost, device), [pinnedHost, device]);
  const [draft, setDraft] = useState<Record<string, string>>(() => createEmptySecretDraft(secret));
  const [busy, setBusy] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);

  const hasValue = fields.some((f) => (draft[f.name] ?? "").length > 0);
  const canSubmit = !busy && !disabled && sasBadge.verified && hasValue;

  const handleSubmit = async () => {
    if (!canSubmit) return;
    setBusy(true);
    setErrorText(null);
    const snapshot = { ...draft };
    const clearDraft = () => {
      setDraft(clearSecretDraft(secret));
    };
    try {
      await onSubmit(snapshot, clearDraft);
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : "Failed to seal secret.");
    } finally {
      for (const key of Object.keys(snapshot)) {
        snapshot[key] = "";
        delete snapshot[key];
      }
      setBusy(false);
    }
  };

  return (
    <View
      style={[
        styles.promptCard,
        { backgroundColor: palette.approvalSurface, borderColor: palette.approvalBorder },
      ]}
    >
      <View style={styles.cardHeaderRow}>
        <Text style={[styles.cardTitle, { color: palette.ink }]}>{secret.label}</Text>
        <View
          style={[
            styles.badgePill,
            {
              backgroundColor: sasBadge.verified ? palette.workingSurface : palette.dangerSurface,
            },
          ]}
        >
          <Text
            style={[
              styles.monoBadgeText,
              { color: sasBadge.verified ? palette.workingInk : palette.dangerInk },
            ]}
          >
            {sasBadge.badgeText}
          </Text>
        </View>
      </View>
      {secret.reason ? <Text style={[styles.bodyText, { color: palette.secondary }]}>{secret.reason}</Text> : null}
      {fields.map((field) => (
        <View key={field.name} style={styles.secretFieldBlock}>
          <Text style={[styles.fieldLabel, { color: palette.muted }]}>{field.label}</Text>
          <TextInput
            value={draft[field.name] ?? ""}
            onChangeText={(value) => {
              setDraft((prev) => ({ ...prev, [field.name]: value }));
            }}
            editable={!busy && !disabled && sasBadge.verified}
            secureTextEntry={field.secureTextEntry}
            autoCapitalize="none"
            autoCorrect={false}
            spellCheck={false}
            textContentType="none"
            placeholder={field.label}
            placeholderTextColor={palette.muted}
            style={[
              styles.inlineTextInput,
              { borderColor: palette.border, backgroundColor: palette.canvas, color: palette.ink },
            ]}
          />
        </View>
      ))}
      {errorText ? <Text style={[styles.errorLine, { color: palette.dangerInk }]}>{errorText}</Text> : null}
      <View style={styles.actionRow}>
        <Pressable
          disabled={!canSubmit}
          style={[
            styles.primaryActionButton,
            { backgroundColor: palette.accent, opacity: canSubmit ? 1 : 0.45 },
          ]}
          onPress={() => {
            void handleSubmit();
          }}
        >
          <Text style={[styles.primaryActionText, { color: palette.onAccent }]}>Seal & Send</Text>
        </Pressable>
      </View>
    </View>
  );
}

export interface MobileWaitingEngineCardProps {
  readonly item: OwnerWaitingMirrorItem;
  readonly pinnedHost: PinnedHostIdentity | null;
  readonly device: HostDeviceDescriptor | null;
  readonly palette: MobileThemePalette;
  readonly onRespondApproval: (bindingId: string, requestId: string, decision: ApprovalDecision) => Promise<unknown>;
  readonly onRespondUserInput: (
    bindingId: string,
    requestId: string,
    answers: Readonly<Record<string, unknown>>,
  ) => Promise<unknown>;
  readonly onRespondSecret: (input: {
    readonly bindingId: string;
    readonly secret: PendingSecret;
    readonly draftValues: Readonly<Record<string, string>>;
    readonly clearDraft: () => void;
  }) => Promise<unknown>;
}

export function MobileWaitingEngineCard(props: MobileWaitingEngineCardProps): React.ReactElement | null {
  const { item, pinnedHost, device, palette, onRespondApproval, onRespondUserInput, onRespondSecret } = props;
  if (item.kind === "approval" && item.approval) {
    return (
      <MobileApprovalCard
        approval={item.approval}
        palette={palette}
        onRespond={(requestId, decision) => onRespondApproval(item.bindingId, requestId, decision)}
      />
    );
  }
  if (item.kind === "user_input" && item.userInput) {
    return (
      <MobileUserInputCard
        userInput={item.userInput}
        palette={palette}
        onRespond={(requestId, answers) => onRespondUserInput(item.bindingId, requestId, answers)}
      />
    );
  }
  if (item.kind === "secret" && item.secret) {
    const secret = item.secret;
    return (
      <MobileSecretRequestCard
        secret={secret}
        pinnedHost={pinnedHost}
        device={device}
        palette={palette}
        onSubmit={(draftValues, clearDraft) =>
          onRespondSecret({
            bindingId: item.bindingId,
            secret,
            draftValues,
            clearDraft,
          })
        }
      />
    );
  }
  return null;
}

/* ---------------- Main Native iPhone <MobileAgentThreadView> ---------------- */

export interface MobileAgentThreadViewProps {
  readonly conversation: ConversationRecord;
  readonly route: MobileDmRouteResolution;
  readonly store: AgentThreadStore | null;
  readonly hostShellStore?: HostDeviceShellStore | null;
  readonly pinnedHost: PinnedHostIdentity | null;
  readonly device: HostDeviceDescriptor | null;
  readonly localOfflineQueue: readonly OfflineQueuedOwnerTurn[];
  readonly asyncSignals: readonly SignalRecord[];
  readonly palette: MobileThemePalette;
  readonly onBack: () => void;
  readonly onSubmitTurn: (text: string, opts?: SendTurnOptions) => Promise<SendTurnResult>;
  readonly onCancelLocalOfflineTurn: (commandId: string) => void;
  readonly onSendAsyncMessage: (body: string) => Promise<unknown>;
  readonly onOpenUrl: (url: string) => Promise<unknown>;
}

function statusDotColor(
  mode: AgentThreadStoreState["mode"],
  runState: RunState,
  palette: MobileThemePalette,
): string {
  if (mode === "offline_bound" || mode === "connecting") return palette.offline;
  if (runState === "working" || runState === "ready") return palette.working;
  if (runState === "waiting") return palette.needsYou;
  if (runState === "error") return palette.danger;
  return palette.offline;
}

export function MobileAgentThreadView(props: MobileAgentThreadViewProps): React.ReactElement {
  const {
    conversation,
    route,
    store,
    hostShellStore = null,
    pinnedHost,
    device,
    localOfflineQueue,
    asyncSignals,
    palette,
    onBack,
    onSubmitTurn,
    onCancelLocalOfflineTurn,
    onSendAsyncMessage,
    onOpenUrl,
  } = props;

  const bindingState = useSyncExternalStore(
    store ? store.subscribe : NOOP_SUBSCRIBE,
    store ? store.getSnapshot : GET_EMPTY_FALLBACK_STATE,
    store ? store.getSnapshot : GET_EMPTY_FALLBACK_STATE,
  );
  const hostShellState = useSyncExternalStore(
    hostShellStore ? hostShellStore.subscribe : NOOP_SUBSCRIBE,
    hostShellStore ? hostShellStore.getSnapshot : GET_NULL_HOST_SHELL_STATE,
    hostShellStore ? hostShellStore.getSnapshot : GET_NULL_HOST_SHELL_STATE,
  );

  const [activeTab, setActiveTab] = useState<MobileThreadTab>("thread");
  const [workLogExpanded, setWorkLogExpanded] = useState<boolean>(false);
  const [expandedWorkIds, setExpandedWorkIds] = useState<Readonly<Record<string, boolean>>>({});
  const [loadingTurnItemId, setLoadingTurnItemId] = useState<string | null>(null);
  const [loadingHistory, setLoadingHistory] = useState<boolean>(false);
  const [expandedDiffPaths, setExpandedDiffPaths] = useState<Readonly<Record<string, boolean>>>({});
  const [modelPickerOpen, setModelPickerOpen] = useState<boolean>(false);
  const [threadPickerOpen, setThreadPickerOpen] = useState<boolean>(false);
  const [selectedHostThreadId, setSelectedHostThreadId] = useState<string | null>(null);
  const [parentThreadStack, setParentThreadStack] = useState<readonly (string | null)[]>([]);
  const [launchingThread, setLaunchingThread] = useState<boolean>(false);
  const [launchBranchDraft, setLaunchBranchDraft] = useState<string>("");
  const [launchBaseRefDraft, setLaunchBaseRefDraft] = useState<string>("");
  const [launchRefs, setLaunchRefs] = useState<readonly HostVcsRef[]>([]);
  const [launchRepoPaths, setLaunchRepoPaths] = useState<readonly string[]>([]);
  const [editingQueueId, setEditingQueueId] = useState<string | null>(null);
  const [editingQueueText, setEditingQueueText] = useState<string>("");
  const [threadActionBusy, setThreadActionBusy] = useState<boolean>(false);
  const [scopedDrafts, setScopedDrafts] = useState<HostComposerDraftMap>(createEmptyHostComposerDraftMap);
  const [sending, setSending] = useState<boolean>(false);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    selectionGenRef.current += 1;
    setSelectedHostThreadId(null);
    setParentThreadStack([]);
    setExpandedWorkIds({});
    setLoadingTurnItemId(null);
    setLoadingHistory(false);
    setThreadPickerOpen(false);
    setScopedDrafts(createEmptyHostComposerDraftMap());
    setActionError(null);
  }, [store, hostShellStore, conversation.conversationId]);

  const inboxThreadId =
    bindingState.activeThreadId ??
    bindingState.binding?.inboxThreadId ??
    bindingState.binding?.engineThreadId ??
    null;
  const viewingExternalHostThread = Boolean(
    hostShellStore &&
      selectedHostThreadId !== null &&
      selectedHostThreadId !== inboxThreadId,
  );
  const externalTargetThreadId =
    viewingExternalHostThread && selectedHostThreadId !== null ? selectedHostThreadId : null;
  const hostThreadAligned = isHostThreadDestinationAligned(hostShellState, externalTargetThreadId);
  const state = useMemo(
    () =>
      viewingExternalHostThread && hostShellStore && hostShellState
        ? hostShellStore.toAgentThreadStateView(bindingState.binding, externalTargetThreadId)
        : bindingState,
    [viewingExternalHostThread, hostShellStore, hostShellState, bindingState, externalTargetThreadId],
  );
  const switcherThreads = useMemo(
    () => selectMobileHostSwitcherThreads(hostShellState?.threads ?? [], inboxThreadId),
    [hostShellState?.threads, inboxThreadId],
  );
  const activeSwitcherThread = useMemo(() => {
    const targetId = viewingExternalHostThread ? selectedHostThreadId : inboxThreadId;
    if (!targetId) return null;
    return switcherThreads.find((t) => t.threadId === targetId) ?? null;
  }, [viewingExternalHostThread, selectedHostThreadId, inboxThreadId, switcherThreads]);

  const launchTargetProjectId =
    activeSwitcherThread?.projectId ||
    bindingState.binding?.engineProjectId ||
    hostShellState?.projects[0]?.projectId ||
    null;
  const launchTargetProject = useMemo(
    () =>
      launchTargetProjectId
        ? (hostShellState?.projects.find((p) => p.projectId === launchTargetProjectId) ?? null)
        : null,
    [hostShellState?.projects, launchTargetProjectId],
  );
  const launchTrackedFolders = launchTargetProject?.trackedFolders ?? [];

  useEffect(() => {
    if (!threadPickerOpen || !launchTargetProject) return;
    const defaultFolders = launchTargetProject.trackedFolders ?? [];
    setLaunchRepoPaths(
      defaultFolders.length > 0 && defaultFolders.length <= 8
        ? defaultFolders.map((f) => f.path)
        : [],
    );
    setLaunchBaseRefDraft((prev) =>
      prev.trim().length > 0 ? prev : (launchTargetProject.defaultBranch ?? ""),
    );
    const cwd = launchTargetProject.workspaceRoot?.trim() ?? "";
    if (!hostShellStore || !hostShellState?.hostOnline || !cwd) {
      setLaunchRefs([]);
      return;
    }
    let cancelled = false;
    void hostShellStore
      .listVcsRefs(cwd)
      .then((list) => {
        if (cancelled) return;
        setLaunchRefs(list);
        setLaunchBaseRefDraft((prev) => {
          if (prev.trim().length > 0) return prev;
          const preferred =
            list.find(
              (r) =>
                r.kind === "remote" &&
                launchTargetProject.defaultBranch &&
                r.name.endsWith(`/${launchTargetProject.defaultBranch}`),
            ) ??
            list.find((r) => r.isCurrent) ??
            list[0];
          return preferred ? preferred.name : prev;
        });
      })
      .catch(() => {
        if (!cancelled) setLaunchRefs([]);
      });
    return () => {
      cancelled = true;
    };
  }, [threadPickerOpen, launchTargetProject, hostShellStore, hostShellState?.hostOnline]);

  const presentation = resolveMobileAgentThreadPresentation({
    route,
    hasStore: store !== null,
    bindingState,
    hasHostShellStore: hostShellStore !== null,
    viewingExternalHostThread,
  });
  const isOwnerLane = presentation.showLiveOwnerLane;
  const showHostThreadSwitcher = presentation.showHostThreadSwitcher;
  const effectiveDevice = state.device ?? device;
  const hostLabel = effectiveDevice?.label ?? route.hostLabel;
  const composerDestinationKey = resolveAgentComposerDestinationKey({
    conversationId: conversation.conversationId,
    bindingId: bindingState.binding?.bindingId ?? null,
    deviceId: effectiveDevice?.deviceId ?? null,
    inboxThreadId,
    selectedHostThreadId: hostShellStore ? selectedHostThreadId : null,
  });
  const activeDestKeyRef = useRef(composerDestinationKey);
  activeDestKeyRef.current = composerDestinationKey;
  const mountedRef = useRef(true);
  const storeRef = useRef(store);
  storeRef.current = store;
  const hostShellStoreRef = useRef(hostShellStore);
  hostShellStoreRef.current = hostShellStore;
  const selectionGenRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const readNavToken = (): HostThreadNavigationToken & { readonly mounted: boolean } => ({
    mounted: mountedRef.current,
    storeRef: storeRef.current,
    hostShellStoreRef: hostShellStoreRef.current,
    destinationKey: activeDestKeyRef.current,
    selectionGen: selectionGenRef.current,
    hostSelectionGen: hostShellStoreRef.current?.getSelectionGeneration(),
  });

  const composerText = getScopedComposerDraft(scopedDrafts, composerDestinationKey).text;

  useEffect(() => {
    setExpandedWorkIds({});
    setLoadingTurnItemId(null);
    setLoadingHistory(false);
    setEditingQueueId(null);
    setEditingQueueText("");
  }, [composerDestinationKey]);

  const toolSummary = useMemo(() => summarizeToolActivities(state.toolActivities), [state.toolActivities]);
  const diffSummary = useMemo(() => summarizeDiffHunks(state.diffHunks), [state.diffHunks]);
  const safeLinkedPrs = useMemo(() => filterSafeLinkedPrs(state.linkedPrs), [state.linkedPrs]);
  const modelChoices = useMemo(() => extractOwnerModelChoices(state), [state]);
  const composerCaps = useMemo(() => getMobileComposerCapabilities(state), [state]);
  const offlineEntries = useMemo(
    () => mergeOfflineQueuedTurns(viewingExternalHostThread ? [] : localOfflineQueue, state.offlineQueue),
    [viewingExternalHostThread, localOfflineQueue, state.offlineQueue],
  );

  const baseTitle = conversation.title || conversation.participantNames.join(", ") || conversation.conversationId;
  const title = viewingExternalHostThread && activeSwitcherThread ? activeSwitcherThread.title : baseTitle;
  const statusLabel = formatRunStateLabel(state.mode, state.runState);
  const lastSeenLabel = formatCompactLastSeen(state.lastSeenAt);

  const handleOpenThreadPicker = () => {
    setThreadPickerOpen(true);
    if (hostShellStore && hostShellStore.getRelayClient().getState() === "idle") {
      void hostShellStore.connect().catch(() => undefined);
    }
  };

  const handleSelectHostThread = async (
    threadId: string | null,
    opts?: { readonly preserveParentStack?: boolean },
  ) => {
    const mySelectionGen = ++selectionGenRef.current;
    setThreadPickerOpen(false);
    setActionError(null);
    if (!opts?.preserveParentStack) {
      setParentThreadStack([]);
    }
    if (threadId === null || (inboxThreadId !== null && threadId === inboxThreadId)) {
      setSelectedHostThreadId(null);
      if (hostShellStore) {
        await hostShellStore.selectThread(null).catch(() => undefined);
      }
      return;
    }
    setSelectedHostThreadId(threadId);
    if (hostShellStore) {
      try {
        if (hostShellStore.getRelayClient().getState() === "idle") {
          await hostShellStore.connect();
        }
        if (
          !mountedRef.current ||
          hostShellStoreRef.current !== hostShellStore ||
          selectionGenRef.current !== mySelectionGen
        ) {
          return;
        }
        await hostShellStore.selectThread(threadId);
      } catch (err) {
        if (mountedRef.current && selectionGenRef.current === mySelectionGen) {
          setActionError(err instanceof Error ? err.message : "Switch failed.");
        }
      }
    }
  };

  const handleOpenSubagentThread = async (childThreadId: string) => {
    if (!hostShellStore) return;
    const currentThread = viewingExternalHostThread ? selectedHostThreadId : inboxThreadId;
    if (childThreadId === currentThread) return;
    setParentThreadStack((prev) => [...prev, currentThread]);
    setActiveTab("thread");
    await handleSelectHostThread(childThreadId, { preserveParentStack: true });
  };

  const handleBackToParentThread = async () => {
    if (parentThreadStack.length === 0) return;
    const parentThreadId = parentThreadStack[parentThreadStack.length - 1] ?? null;
    setParentThreadStack((prev) => prev.slice(0, -1));
    await handleSelectHostThread(parentThreadId, { preserveParentStack: true });
  };

  const handleLoadFullHistory = async () => {
    if (loadingHistory || state.mode !== "live_owner" || !hostThreadAligned) return;
    setLoadingHistory(true);
    setActionError(null);
    try {
      if (externalTargetThreadId && hostShellStore) {
        if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
        await hostShellStore.loadFullHistory(externalTargetThreadId);
      } else if (store) {
        await store.loadFullHistory();
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Could not load earlier messages.");
    } finally {
      setLoadingHistory(false);
    }
  };

  const handleLoadTurnItem = async (activityId: string) => {
    if (loadingTurnItemId || state.mode !== "live_owner" || !hostThreadAligned) return;
    setLoadingTurnItemId(activityId);
    setActionError(null);
    try {
      if (externalTargetThreadId && hostShellStore) {
        if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
        await hostShellStore.fetchTurnItemBody(activityId, externalTargetThreadId);
      } else if (store) {
        await store.fetchTurnItemBody(activityId);
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Could not load output.");
    } finally {
      setLoadingTurnItemId((prev) => (prev === activityId ? null : prev));
    }
  };

  const toggleWorkItem = (activityId: string) => {
    setExpandedWorkIds((prev) => ({ ...prev, [activityId]: !prev[activityId] }));
  };

  const handleLaunchNewHostThread = async () => {
    if (!hostShellStore || !hostShellState || launchingThread) return;
    const targetProjectId = launchTargetProjectId;
    if (!targetProjectId) return;
    const targetProject = launchTargetProject;
    const targetCwd = targetProject?.workspaceRoot || undefined;
    const targetProvider =
      state.modelSelection?.provider ||
      targetProject?.defaultModelSelection?.provider ||
      activeSwitcherThread?.modelSelection?.provider ||
      hostShellState.threads.find((t) => t.projectId === targetProjectId && t.modelSelection?.provider)?.modelSelection?.provider ||
      hostShellState.threads[0]?.modelSelection?.provider ||
      undefined;
    const targetModel =
      state.modelSelection?.model ||
      targetProject?.defaultModelSelection?.model ||
      activeSwitcherThread?.modelSelection?.model ||
      undefined;
    const cleanBranch = launchBranchDraft.trim();
    const cleanBaseRef = launchBaseRefDraft.trim() || targetProject?.defaultBranch?.trim() || "";
    if (cleanBranch && !cleanBaseRef) {
      setActionError("Base ref is required to create a new worktree (e.g. origin/main).");
      return;
    }
    const captured = readNavToken();
    setLaunchingThread(true);
    setActionError(null);
    try {
      const res = await hostShellStore.launchThread({
        projectId: targetProjectId,
        ...(targetCwd ? { cwd: targetCwd } : {}),
        workspaceStrategy: cleanBranch
          ? {
              type: "worktree",
              branch: cleanBranch,
              baseRef: cleanBaseRef,
              startFromOrigin: true,
              ...(launchTrackedFolders.length > 0 && launchRepoPaths.length > 0
                ? { repositories: launchRepoPaths.map((path) => ({ path })) }
                : {}),
            }
          : { type: "root" },
        runtimeMode: state.modelSelection?.runtimeMode,
        ...(targetProvider ? { provider: targetProvider } : {}),
        ...(targetModel ? { model: targetModel } : {}),
        autoSelect: false,
      });
      if (!canCommitPostActionNavigation(captured, readNavToken())) {
        return;
      }
      setLaunchBranchDraft("");
      setLaunchBaseRefDraft("");
      setThreadPickerOpen(false);
      if (res.threadId) {
        await handleSelectHostThread(res.threadId);
      }
    } catch (err) {
      if (canCommitPostActionNavigation(captured, readNavToken())) {
        setActionError(err instanceof Error ? err.message : "Launch failed.");
      }
    } finally {
      if (mountedRef.current) {
        setLaunchingThread(false);
      }
    }
  };

  const handleOpenPr = useCallback(
    (safeUrl: string) => {
      setActionError(null);
      void openSafeLinkedPrUrl(safeUrl, onOpenUrl).catch((err: unknown) => {
        setActionError(err instanceof Error ? err.message : "Refused PR link.");
      });
    },
    [onOpenUrl],
  );

  const handleSendPrimary = async () => {
    const submitDestKey = activeDestKeyRef.current;
    const prepared = prepareScopedComposerSubmission(scopedDrafts, submitDestKey);
    if (!prepared || sending) return;
    const targetThreadId = externalTargetThreadId;
    if (
      isOwnerLane &&
      targetThreadId &&
      hostShellStore &&
      !isHostThreadDestinationAligned(hostShellStore.getSnapshot(), targetThreadId)
    ) {
      return;
    }
    setSending(true);
    setActionError(null);
    try {
      if (!isOwnerLane) {
        await onSendAsyncMessage(prepared.text);
      } else if (targetThreadId && hostShellStore) {
        await hostShellStore.sendTurn(prepared.text, { threadId: targetThreadId });
      } else {
        await onSubmitTurn(prepared.text);
      }
      setScopedDrafts((prev) => clearScopedComposerDraft(prev, submitDestKey));
    } catch (err) {
      if (activeDestKeyRef.current === submitDestKey) {
        setActionError(err instanceof Error ? err.message : "Send failed.");
      }
    } finally {
      setSending(false);
    }
  };

  const handleSteer = async () => {
    const submitDestKey = activeDestKeyRef.current;
    const prepared = prepareScopedComposerSubmission(scopedDrafts, submitDestKey);
    if (!prepared || sending || !store || !composerCaps.canSteer) return;
    const targetThreadId = externalTargetThreadId;
    if (
      targetThreadId &&
      hostShellStore &&
      !isHostThreadDestinationAligned(hostShellStore.getSnapshot(), targetThreadId)
    ) {
      return;
    }
    setSending(true);
    setActionError(null);
    try {
      if (targetThreadId && hostShellStore) {
        await hostShellStore.steerTurn(prepared.text, { threadId: targetThreadId });
      } else {
        await store.steerTurn(prepared.text);
      }
      setScopedDrafts((prev) => clearScopedComposerDraft(prev, submitDestKey));
    } catch (err) {
      if (activeDestKeyRef.current === submitDestKey) {
        setActionError(err instanceof Error ? err.message : "Steer failed.");
      }
    } finally {
      setSending(false);
    }
  };

  const handleInterrupt = async () => {
    if (!store || !composerCaps.canInterrupt) return;
    if (
      externalTargetThreadId &&
      hostShellStore &&
      !isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)
    ) {
      return;
    }
    setActionError(null);
    try {
      if (externalTargetThreadId && hostShellStore) {
        await hostShellStore.interruptTurn(externalTargetThreadId);
      } else {
        await store.interruptTurn();
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Interrupt failed.");
    }
  };

  const handleCancelHostQueued = async (queueId: string) => {
    if (!store) return;
    if (
      externalTargetThreadId &&
      hostShellStore &&
      !isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)
    ) {
      return;
    }
    setActionError(null);
    try {
      if (externalTargetThreadId && hostShellStore) {
        await hostShellStore.cancelQueuedTurn(queueId, externalTargetThreadId);
      } else {
        await store.cancelQueuedTurn(queueId);
      }
      if (editingQueueId === queueId) {
        setEditingQueueId(null);
        setEditingQueueText("");
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Cancel failed.");
    }
  };

  const handleSaveHostQueuedEdit = async (queueId: string) => {
    const clean = editingQueueText.trim();
    if (!store || !clean) return;
    if (
      externalTargetThreadId &&
      hostShellStore &&
      !isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)
    ) {
      return;
    }
    setActionError(null);
    try {
      if (externalTargetThreadId && hostShellStore) {
        await hostShellStore.editQueuedTurn(queueId, clean, externalTargetThreadId);
      } else {
        await store.editQueuedTurn(queueId, clean);
      }
      setEditingQueueId(null);
      setEditingQueueText("");
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Edit failed.");
    }
  };

  const handlePromoteHostQueued = async (queueId: string) => {
    if (!store || !state.activeRunId) return;
    if (
      externalTargetThreadId &&
      hostShellStore &&
      !isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)
    ) {
      return;
    }
    setActionError(null);
    try {
      if (externalTargetThreadId && hostShellStore) {
        await hostShellStore.promoteQueuedTurnToSteer(queueId, {
          threadId: externalTargetThreadId,
          targetRunId: state.activeRunId,
        });
      } else {
        await store.promoteQueuedTurnToSteer(queueId, { targetRunId: state.activeRunId });
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Steer failed.");
    }
  };

  const handleTogglePrWatch = async (
    pr: { readonly host?: string; readonly repository: string; readonly number: number; readonly safeUrl: string },
    watching: boolean,
  ) => {
    if (!store || state.mode !== "live_owner" || !hostThreadAligned) return;
    setActionError(null);
    try {
      const prInput = {
        ...(pr.host ? { host: pr.host } : {}),
        repository: pr.repository,
        number: pr.number,
        url: pr.safeUrl,
      };
      if (externalTargetThreadId && hostShellStore) {
        if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
        await hostShellStore.setPullRequestWatch(prInput, watching, { threadId: externalTargetThreadId });
      } else {
        await store.setPullRequestWatch(prInput, watching);
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "PR watch failed.");
    }
  };

  const handleOrganizeActiveThread = async (action: "fork" | "pin" | "settle" | "archive") => {
    if (threadActionBusy || state.mode !== "live_owner" || !hostThreadAligned) return;
    if (
      externalTargetThreadId &&
      hostShellStore &&
      !isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)
    ) {
      return;
    }
    const captured = readNavToken();
    setThreadActionBusy(true);
    setActionError(null);
    try {
      if (action === "fork") {
        const sourceId = externalTargetThreadId ?? inboxThreadId;
        if (hostShellStore && sourceId) {
          const forked = await hostShellStore.forkThread({ sourceThreadId: sourceId, autoSelect: false });
          if (forked.threadId && canCommitPostActionNavigation(captured, readNavToken())) {
            await handleSelectHostThread(forked.threadId);
          }
        }
      } else if (action === "pin") {
        const nextPinned = !(activeSwitcherThread?.pinned ?? false);
        if (externalTargetThreadId && hostShellStore) {
          await hostShellStore.pinThread(nextPinned, externalTargetThreadId);
        } else if (store) {
          await store.pinThread(nextPinned);
        }
      } else if (action === "settle") {
        const nextSettled = !(activeSwitcherThread?.settled ?? false);
        if (externalTargetThreadId && hostShellStore) {
          await hostShellStore.settleThread(nextSettled, externalTargetThreadId);
        } else if (store) {
          await store.settleThread(nextSettled);
        }
      } else if (action === "archive" && externalTargetThreadId && hostShellStore) {
        await hostShellStore.archiveThread(true, externalTargetThreadId);
        if (canCommitPostActionNavigation(captured, readNavToken())) {
          await handleSelectHostThread(inboxThreadId);
        }
      }
      if (canCommitPostActionNavigation(captured, readNavToken())) {
        setThreadPickerOpen(false);
      }
    } catch (err) {
      if (canCommitPostActionNavigation(captured, readNavToken())) {
        setActionError(err instanceof Error ? err.message : "Thread action failed.");
      }
    } finally {
      if (mountedRef.current) {
        setThreadActionBusy(false);
      }
    }
  };

  const handleCancelSubagent = async (subagentId: string) => {
    if (!store) return;
    if (
      externalTargetThreadId &&
      hostShellStore &&
      !isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)
    ) {
      return;
    }
    setActionError(null);
    try {
      if (externalTargetThreadId && hostShellStore) {
        await hostShellStore.cancelSubagent(subagentId, { threadId: externalTargetThreadId });
      } else {
        await store.cancelSubagent(subagentId);
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Cancel failed.");
    }
  };

  const handleSwitchModel = async (patch: {
    readonly provider?: string;
    readonly model?: string;
    readonly runtimeMode?: RuntimeMode;
  }) => {
    if (!store) return;
    if (
      externalTargetThreadId &&
      hostShellStore &&
      !isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)
    ) {
      return;
    }
    const next = buildNextModelSelection(state.modelSelection, patch, modelChoices);
    if (!next) return;
    setActionError(null);
    try {
      if (externalTargetThreadId && hostShellStore) {
        await hostShellStore.switchProvider(next, externalTargetThreadId);
      } else {
        await store.switchProvider(next);
      }
      setModelPickerOpen(false);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Switch failed.");
    }
  };

  const toggleDiffFile = (filePath: string) => {
    setExpandedDiffPaths((prev) => ({ ...prev, [filePath]: !prev[filePath] }));
  };

  return (
    <KeyboardAvoidingView
      style={[styles.root, { backgroundColor: palette.canvas }]}
      behavior={Platform.OS === "ios" ? "padding" : undefined}
    >
      {/* Top Bar */}
      <View style={[styles.topBar, { borderBottomColor: palette.border }]}>
        <Pressable
          accessibilityRole="button"
          style={[styles.backButton, { borderColor: palette.border }]}
          onPress={() => {
            if (parentThreadStack.length > 0) {
              void handleBackToParentThread();
            } else {
              onBack();
            }
          }}
        >
          <Text style={[styles.backButtonText, { color: palette.ink }]}>
            {parentThreadStack.length > 0 ? "‹ Parent" : "‹ Direct"}
          </Text>
        </Pressable>

        <Text numberOfLines={1} style={[styles.threadTitle, { color: palette.ink }]}>
          {title}
        </Text>

        {showHostThreadSwitcher && hostShellStore ? (
          <Pressable
            accessibilityRole="button"
            style={[styles.backButton, { borderColor: palette.border, backgroundColor: palette.subtle }]}
            onPress={handleOpenThreadPicker}
          >
            <Text style={[styles.statusPillText, { color: palette.ink }]}>
              {switcherThreads.length > 0 ? `Threads ${switcherThreads.length} ▾` : "Threads ▾"}
            </Text>
          </Pressable>
        ) : null}

        {isOwnerLane ? (
          <View style={[styles.statusPill, { backgroundColor: palette.subtle, borderColor: palette.border }]}>
            <View
              style={[
                styles.statusDot,
                { backgroundColor: statusDotColor(state.mode, state.runState, palette) },
              ]}
            />
            <Text numberOfLines={1} style={[styles.statusPillText, { color: palette.ink }]}>
              {hostLabel ? `${statusLabel} · ${hostLabel}` : statusLabel}
            </Text>
          </View>
        ) : null}
      </View>

      {/* Truthful Offline Bound Banner + Queued Turn List + Cancel */}
      {isOwnerLane && state.mode === "offline_bound" ? (
        <View
          style={[
            styles.offlineBanner,
            { backgroundColor: palette.needsYouSurface, borderBottomColor: palette.approvalBorder },
          ]}
        >
          <View style={styles.offlineBannerHeader}>
            <Text style={[styles.offlineBannerTitle, { color: palette.needsYouInk }]}>
              {lastSeenLabel ? `Host offline · ${lastSeenLabel}` : "Host offline"}
            </Text>
            {offlineEntries.length > 0 ? (
              <Text style={[styles.monoBadgeText, { color: palette.needsYouInk }]}>
                {offlineEntries.length} queued
              </Text>
            ) : null}
          </View>
          {offlineEntries.map((entry) => (
            <View
              key={entry.commandId}
              style={[styles.queuedRow, { borderColor: palette.approvalBorder, backgroundColor: palette.canvas }]}
            >
              <Text numberOfLines={2} style={[styles.queuedText, { color: palette.ink }]}>
                {entry.text}
              </Text>
              {entry.cancellableLocally ? (
                <Pressable
                  style={[styles.smallCancelButton, { borderColor: palette.border }]}
                  onPress={() => onCancelLocalOfflineTurn(entry.commandId)}
                >
                  <Text style={[styles.smallCancelText, { color: palette.ink }]}>Cancel</Text>
                </Pressable>
              ) : (
                <Text style={[styles.metaLabel, { color: palette.muted }]}>Queued</Text>
              )}
            </View>
          ))}
        </View>
      ) : null}

      {/* Compact Segmented Drawer Tabs (Owner Lane Only) */}
      {isOwnerLane ? (
        <View style={[styles.segmentedBar, { borderBottomColor: palette.border }]}>
          {(
            [
              { id: "thread", label: "Thread" },
              {
                id: "subagents",
                label: state.subagents.length > 0 ? `Subagents ${state.subagents.length}` : "Subagents",
              },
              {
                id: "diffs",
                label: diffSummary.fileCount > 0 ? `Diffs ${diffSummary.fileCount}` : "Diffs",
              },
              {
                id: "prs",
                label: safeLinkedPrs.length > 0 ? `PRs ${safeLinkedPrs.length}` : "PRs",
              },
            ] as const
          ).map((tab) => (
            <Pressable
              key={tab.id}
              style={[
                styles.segmentTab,
                {
                  borderColor: palette.border,
                  backgroundColor: activeTab === tab.id ? palette.selected : palette.canvas,
                },
              ]}
              onPress={() => setActiveTab(tab.id)}
            >
              <Text style={[styles.segmentTabText, { color: palette.ink }]}>{tab.label}</Text>
            </Pressable>
          ))}
        </View>
      ) : null}

      {actionError ? (
        <View style={[styles.errorBanner, { backgroundColor: palette.dangerSurface, borderBottomColor: palette.danger }]}>
          <Text style={[styles.errorLine, { color: palette.dangerInk }]}>{actionError}</Text>
        </View>
      ) : null}

      {/* Main Scrollable Content */}
      <ScrollView
        style={styles.bodyScroll}
        contentContainerStyle={styles.bodyContent}
        keyboardShouldPersistTaps="handled"
      >
        {!isOwnerLane ? (
          /* Clean Native Async DM Fallback (Teammate DM / Unbound Agent — Zero Owner Controls) */
          <View style={styles.sectionStack}>
            {asyncSignals.map((sig) => (
              <View
                key={sig.id}
                style={[styles.messageCard, { borderColor: palette.border, backgroundColor: palette.raised }]}
              >
                <Text style={[styles.roleLabel, { color: palette.muted }]}>{sig.author.displayName}</Text>
                <Text style={[styles.bodyText, { color: palette.ink }]}>{sig.body}</Text>
              </View>
            ))}
          </View>
        ) : activeTab === "thread" ? (
          <View style={styles.sectionStack}>
            {/* Linked PR Chips Strip (https:// only) */}
            {safeLinkedPrs.length > 0 ? (
              <View style={styles.prChipRow}>
                {safeLinkedPrs.map((pr) => (
                  <Pressable
                    key={`${pr.repository}#${pr.number}`}
                    style={[styles.prChip, { borderColor: palette.border, backgroundColor: palette.subtle }]}
                    onPress={() => handleOpenPr(pr.safeUrl)}
                  >
                    <Text style={[styles.prChipText, { color: palette.link }]}>
                      {pr.repository}#{pr.number}
                    </Text>
                    <Text style={[styles.metaLabel, { color: palette.muted }]}>{pr.state}</Text>
                  </Pressable>
                ))}
              </View>
            ) : null}

            {state.hasMoreOnHost ? (
              <Pressable
                accessibilityRole="button"
                disabled={loadingHistory || state.mode !== "live_owner" || !hostThreadAligned}
                style={[
                  styles.loadHistoryButton,
                  {
                    borderColor: palette.border,
                    backgroundColor: palette.subtle,
                    opacity: loadingHistory || state.mode !== "live_owner" || !hostThreadAligned ? 0.5 : 1,
                  },
                ]}
                onPress={() => {
                  void handleLoadFullHistory();
                }}
              >
                <Text style={[styles.metaLabel, { color: palette.ink }]}>
                  {loadingHistory ? "Loading earlier messages…" : "Load earlier messages"}
                </Text>
              </Pressable>
            ) : null}

            {/* Live Streaming Transcript */}
            {state.items.map((item) => (
              <View
                key={item.itemId}
                style={[
                  styles.messageCard,
                  {
                    borderColor: palette.border,
                    backgroundColor: item.role === "owner" ? palette.selected : palette.raised,
                  },
                ]}
              >
                <Text style={[styles.roleLabel, { color: palette.muted }]}>
                  {item.role === "owner" ? "You" : item.role === "agent" ? title : item.role}
                </Text>
                <Text style={[styles.bodyText, { color: palette.ink }]}>{item.text}</Text>
              </View>
            ))}

            {/* Collapsible Work Log / Tool Calls */}
            {toolSummary.total > 0 ? (
              <View style={[styles.workLogBox, { borderColor: palette.border, backgroundColor: palette.raised }]}>
                <Pressable
                  style={styles.workLogHeader}
                  onPress={() => setWorkLogExpanded((prev) => !prev)}
                >
                  <Text style={[styles.workLogTitle, { color: palette.ink }]}>
                    {toolSummary.running > 0
                      ? `Work log · ${toolSummary.total} · ${toolSummary.running} running`
                      : `Work log · ${toolSummary.total}`}
                  </Text>
                  <Text style={[styles.metaLabel, { color: palette.muted }]}>
                    {workLogExpanded ? "▾" : "▸"}
                  </Text>
                </Pressable>
                {workLogExpanded ? (
                  <View style={styles.workLogList}>
                    {state.toolActivities.map((act) => {
                      const bodyText = act.output ?? act.detail ?? null;
                      const expandable = Boolean(act.command || bodyText || act.bodyTruncated);
                      const isExpanded = expandable && Boolean(expandedWorkIds[act.activityId]);
                      const isLoadingItem = loadingTurnItemId === act.activityId;
                      return (
                        <View
                          key={act.activityId}
                          style={[styles.workLogItemWrap, { borderTopColor: palette.border }]}
                        >
                          <Pressable
                            disabled={!expandable}
                            style={styles.workLogItem}
                            onPress={() => {
                              if (expandable) toggleWorkItem(act.activityId);
                            }}
                          >
                            {expandable ? (
                              <Text style={[styles.metaLabel, { color: palette.muted }]}>
                                {isExpanded ? "▾" : "▸"}
                              </Text>
                            ) : null}
                            <View
                              style={[
                                styles.statusDot,
                                {
                                  backgroundColor:
                                    act.status === "running"
                                      ? palette.working
                                      : act.status === "failed" || act.status === "denied"
                                        ? palette.danger
                                        : palette.muted,
                                },
                              ]}
                            />
                            <Text style={[styles.monoText, { color: palette.ink }]}>{act.toolKind}</Text>
                            {act.summary ? (
                              <Text numberOfLines={2} style={[styles.metaLabel, { color: palette.secondary, flex: 1 }]}>
                                {act.summary}
                              </Text>
                            ) : null}
                            {typeof act.exitCode === "number" ? (
                              <Text
                                style={[
                                  styles.monoBadgeText,
                                  { color: act.exitCode === 0 ? palette.workingInk : palette.dangerInk },
                                ]}
                              >
                                exit {act.exitCode}
                              </Text>
                            ) : null}
                          </Pressable>

                          {isExpanded ? (
                            <View style={[styles.workLogDetailBox, { backgroundColor: palette.subtle }]}>
                              {act.command ? (
                                <Text style={[styles.monoText, { color: palette.ink }]}>
                                  $ {act.command}
                                </Text>
                              ) : null}
                              {bodyText ? (
                                <ScrollView nestedScrollEnabled style={styles.workLogOutputScroll}>
                                  <Text style={[styles.diffLine, { color: palette.secondary }]}>
                                    {bodyText}
                                  </Text>
                                </ScrollView>
                              ) : null}
                              {act.bodyTruncated ? (
                                <Pressable
                                  disabled={isLoadingItem || state.mode !== "live_owner" || !hostThreadAligned}
                                  style={[
                                    styles.smallCancelButton,
                                    {
                                      borderColor: palette.border,
                                      alignSelf: "flex-start",
                                      opacity:
                                        isLoadingItem || state.mode !== "live_owner" || !hostThreadAligned ? 0.5 : 1,
                                    },
                                  ]}
                                  onPress={() => {
                                    void handleLoadTurnItem(act.activityId);
                                  }}
                                >
                                  <Text style={[styles.smallCancelText, { color: palette.ink }]}>
                                    {isLoadingItem ? "Loading…" : "Load full output"}
                                  </Text>
                                </Pressable>
                              ) : null}
                            </View>
                          ) : null}
                        </View>
                      );
                    })}
                  </View>
                ) : null}
              </View>
            ) : null}

            {/* Host-Side Queued Turns */}
            {state.queuedTurns.length > 0 ? (
              <View style={styles.sectionStack}>
                {state.queuedTurns.map((qt) => {
                  const isEditing = editingQueueId === qt.queueId;
                  return (
                    <View
                      key={qt.queueId}
                      style={[styles.drawerCard, { borderColor: palette.border, backgroundColor: palette.subtle }]}
                    >
                      {isEditing ? (
                        <View style={styles.sectionStack}>
                          <TextInput
                            value={editingQueueText}
                            onChangeText={setEditingQueueText}
                            placeholder="Queued turn"
                            placeholderTextColor={palette.muted}
                            style={[
                              styles.inlineTextInput,
                              { borderColor: palette.border, backgroundColor: palette.canvas, color: palette.ink },
                            ]}
                          />
                          <View style={styles.actionRow}>
                            <Pressable
                              disabled={!composerCaps.canCancelHostQueue || editingQueueText.trim().length === 0}
                              style={[
                                styles.primaryActionButton,
                                {
                                  backgroundColor: palette.accent,
                                  opacity:
                                    !composerCaps.canCancelHostQueue || editingQueueText.trim().length === 0
                                      ? 0.45
                                      : 1,
                                },
                              ]}
                              onPress={() => {
                                void handleSaveHostQueuedEdit(qt.queueId);
                              }}
                            >
                              <Text style={[styles.primaryActionText, { color: palette.onAccent }]}>Save</Text>
                            </Pressable>
                            <Pressable
                              style={[styles.smallCancelButton, { borderColor: palette.border }]}
                              onPress={() => {
                                setEditingQueueId(null);
                                setEditingQueueText("");
                              }}
                            >
                              <Text style={[styles.smallCancelText, { color: palette.ink }]}>Cancel</Text>
                            </Pressable>
                          </View>
                        </View>
                      ) : (
                        <>
                          <Text numberOfLines={3} style={[styles.queuedText, { color: palette.ink }]}>
                            {qt.text}
                          </Text>
                          <View style={styles.actionRow}>
                            <Pressable
                              disabled={!composerCaps.canCancelHostQueue}
                              style={[
                                styles.smallCancelButton,
                                { borderColor: palette.border, opacity: composerCaps.canCancelHostQueue ? 1 : 0.45 },
                              ]}
                              onPress={() => {
                                setEditingQueueId(qt.queueId);
                                setEditingQueueText(qt.text);
                              }}
                            >
                              <Text style={[styles.smallCancelText, { color: palette.ink }]}>Edit</Text>
                            </Pressable>
                            {composerCaps.canSteer && state.activeRunId ? (
                              <Pressable
                                disabled={!composerCaps.canCancelHostQueue}
                                style={[
                                  styles.smallCancelButton,
                                  { borderColor: palette.border, opacity: composerCaps.canCancelHostQueue ? 1 : 0.45 },
                                ]}
                                onPress={() => {
                                  void handlePromoteHostQueued(qt.queueId);
                                }}
                              >
                                <Text style={[styles.smallCancelText, { color: palette.ink }]}>Steer</Text>
                              </Pressable>
                            ) : null}
                            <Pressable
                              disabled={!composerCaps.canCancelHostQueue}
                              style={[
                                styles.smallCancelButton,
                                { borderColor: palette.border, opacity: composerCaps.canCancelHostQueue ? 1 : 0.45 },
                              ]}
                              onPress={() => {
                                void handleCancelHostQueued(qt.queueId);
                              }}
                            >
                              <Text style={[styles.smallCancelText, { color: palette.ink }]}>Cancel</Text>
                            </Pressable>
                          </View>
                        </>
                      )}
                    </View>
                  );
                })}
              </View>
            ) : null}

            {/* Inline Approval Cards */}
            {state.pendingApprovals.map((approval) => (
              <MobileApprovalCard
                key={`${composerDestinationKey}:${approval.requestId}`}
                approval={approval}
                palette={palette}
                disabled={state.mode !== "live_owner" || !hostThreadAligned}
                onRespond={(requestId, decision) => {
                  if (externalTargetThreadId && hostShellStore) {
                    if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) {
                      return Promise.resolve();
                    }
                    return hostShellStore.respondApproval(requestId, decision, externalTargetThreadId);
                  }
                  if (!store) return Promise.resolve();
                  return store.respondApproval(requestId, decision);
                }}
              />
            ))}

            {/* Inline ask_question Cards */}
            {state.pendingUserInputs.map((userInput) => (
              <MobileUserInputCard
                key={`${composerDestinationKey}:${userInput.requestId}`}
                userInput={userInput}
                palette={palette}
                disabled={state.mode !== "live_owner" || !hostThreadAligned}
                onRespond={(requestId, answers) => {
                  if (externalTargetThreadId && hostShellStore) {
                    if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) {
                      return Promise.resolve();
                    }
                    return hostShellStore.respondUserInput(requestId, answers, externalTargetThreadId);
                  }
                  if (!store) return Promise.resolve();
                  return store.respondUserInput(requestId, answers);
                }}
              />
            ))}

            {/* Inline E2EE request_secret Cards */}
            {state.pendingSecrets.map((secret) => (
              <MobileSecretRequestCard
                key={`${composerDestinationKey}:${secret.requestId}`}
                secret={secret}
                pinnedHost={pinnedHost}
                device={effectiveDevice}
                palette={palette}
                disabled={state.mode !== "live_owner" || !hostThreadAligned}
                onSubmit={(draftValues, clearDraft) => {
                  if (
                    externalTargetThreadId &&
                    hostShellStore &&
                    !isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)
                  ) {
                    return Promise.reject(new Error("Thread switch in progress."));
                  }
                  const secretStore =
                    externalTargetThreadId && hostShellStore
                      ? {
                          respondSecretRequest: (requestId: string, values: Readonly<Record<string, string>>) =>
                            hostShellStore.respondSecretRequest(requestId, values, externalTargetThreadId),
                        }
                      : store;
                  if (!secretStore) {
                    return Promise.reject(new Error("Host thread store is unavailable."));
                  }
                  return submitMobileSecretRequest({
                    store: secretStore,
                    secret,
                    draftValues,
                    pinnedHost,
                    device: effectiveDevice,
                    clearDraft,
                  });
                }}
              />
            ))}
          </View>
        ) : activeTab === "subagents" ? (
          /* Active Subagents Tab */
          <View style={styles.sectionStack}>
            {state.subagents.map((sub) => {
              const active = sub.state === "working" || sub.state === "waiting";
              const displayLabel = sub.title ?? sub.role;
              const childThreadId = sub.childThreadId ?? null;
              return (
                <View
                  key={sub.subagentId}
                  style={[styles.drawerCard, { borderColor: palette.border, backgroundColor: palette.raised }]}
                >
                  <View style={styles.drawerCardRow}>
                    <Text style={[styles.cardTitle, { color: palette.ink, flex: 1 }]}>{displayLabel}</Text>
                    <View style={[styles.badgePill, { backgroundColor: palette.subtle }]}>
                      <Text style={[styles.monoBadgeText, { color: palette.ink }]}>{sub.state}</Text>
                    </View>
                  </View>
                  <View style={styles.actionRow}>
                    {childThreadId && hostShellStore ? (
                      <Pressable
                        style={[styles.secondaryActionButton, { borderColor: palette.border }]}
                        onPress={() => {
                          void handleOpenSubagentThread(childThreadId);
                        }}
                      >
                        <Text style={[styles.secondaryActionText, { color: palette.ink }]}>Open</Text>
                      </Pressable>
                    ) : null}
                    {active && state.mode === "live_owner" ? (
                      <Pressable
                        style={[styles.secondaryActionButton, { borderColor: palette.border }]}
                        onPress={() => {
                          void handleCancelSubagent(sub.subagentId);
                        }}
                      >
                        <Text style={[styles.secondaryActionText, { color: palette.ink }]}>Cancel</Text>
                      </Pressable>
                    ) : null}
                  </View>
                </View>
              );
            })}
          </View>
        ) : activeTab === "diffs" ? (
          /* Compact Diff Summary Tab */
          <View style={styles.sectionStack}>
            {diffSummary.fileCount > 0 ? (
              <Text style={[styles.monoText, { color: palette.muted }]}>
                {diffSummary.fileCount} files · +{diffSummary.totalAdded} -{diffSummary.totalRemoved}
              </Text>
            ) : null}
            {diffSummary.files.map((file) => {
              const isExpanded = Boolean(expandedDiffPaths[file.filePath]);
              return (
                <View
                  key={file.filePath}
                  style={[styles.drawerCard, { borderColor: palette.border, backgroundColor: palette.raised }]}
                >
                  <Pressable style={styles.drawerCardRow} onPress={() => toggleDiffFile(file.filePath)}>
                    <Text numberOfLines={1} style={[styles.monoText, { color: palette.ink, flex: 1 }]}>
                      {file.filePath}
                    </Text>
                    <Text style={[styles.monoBadgeText, { color: palette.working }]}>+{file.addedLines}</Text>
                    <Text style={[styles.monoBadgeText, { color: palette.danger }]}>-{file.removedLines}</Text>
                  </Pressable>
                  {isExpanded ? (
                    <View style={[styles.diffCodeBox, { backgroundColor: palette.subtle }]}>
                      {file.lines.map((line, idx) => (
                        <Text
                          key={`${file.filePath}:${idx}`}
                          style={[
                            styles.diffLine,
                            {
                              color: line.startsWith("+")
                                ? palette.workingInk
                                : line.startsWith("-")
                                  ? palette.dangerInk
                                  : palette.secondary,
                            },
                          ]}
                        >
                          {line}
                        </Text>
                      ))}
                    </View>
                  ) : null}
                </View>
              );
            })}
          </View>
        ) : (
          /* Linked PRs Tab (https:// only) */
          <View style={styles.sectionStack}>
            {safeLinkedPrs.map((pr) => (
              <View
                key={`${pr.repository}#${pr.number}`}
                style={[styles.drawerCard, { borderColor: palette.border, backgroundColor: palette.raised }]}
              >
                <Pressable style={styles.drawerCardRow} onPress={() => handleOpenPr(pr.safeUrl)}>
                  <Text style={[styles.prChipText, { color: palette.link, flex: 1 }]}>
                    {pr.repository}#{pr.number}
                  </Text>
                  <View style={[styles.badgePill, { backgroundColor: palette.subtle }]}>
                    <Text style={[styles.monoBadgeText, { color: palette.ink }]}>{pr.state}</Text>
                  </View>
                </Pressable>
                <View style={styles.actionRow}>
                  {pr.checksState ? (
                    <View style={[styles.badgePill, { backgroundColor: palette.subtle }]}>
                      <Text style={[styles.monoBadgeText, { color: palette.secondary }]}>
                        CI: {pr.checksState}
                      </Text>
                    </View>
                  ) : null}
                  {pr.state === "open" && state.mode === "live_owner" && hostThreadAligned ? (
                    <Pressable
                      style={[
                        styles.smallCancelButton,
                        {
                          borderColor: pr.watching ? palette.accent : palette.border,
                          backgroundColor: pr.watching ? palette.selected : palette.canvas,
                        },
                      ]}
                      onPress={() => {
                        void handleTogglePrWatch(pr, !pr.watching);
                      }}
                    >
                      <Text style={[styles.smallCancelText, { color: palette.ink }]}>
                        {pr.watching ? "Watching" : "Watch"}
                      </Text>
                    </Pressable>
                  ) : null}
                </View>
              </View>
            ))}
          </View>
        )}
      </ScrollView>

      {/* Native Bottom Composer */}
      <View style={[styles.composerContainer, { borderTopColor: palette.border, backgroundColor: palette.raised }]}>
        {isOwnerLane && state.modelSelection ? (
          <View style={styles.modelBarRow}>
            <Pressable
              disabled={!modelChoices.hasSwitchableChoices || state.mode !== "live_owner" || !hostThreadAligned}
              style={[
                styles.modelTrigger,
                {
                  borderColor: palette.border,
                  backgroundColor: palette.subtle,
                  opacity:
                    modelChoices.hasSwitchableChoices && state.mode === "live_owner" && hostThreadAligned ? 1 : 0.75,
                },
              ]}
              onPress={() => setModelPickerOpen(true)}
            >
              <Text numberOfLines={1} style={[styles.monoBadgeText, { color: palette.ink }]}>
                {state.modelSelection.provider} / {state.modelSelection.model} · {state.modelSelection.runtimeMode}
              </Text>
            </Pressable>
          </View>
        ) : null}

        <View style={styles.composerInputRow}>
          <TextInput
            key={composerDestinationKey}
            value={composerText}
            onChangeText={(nextText) =>
              setScopedDrafts((prev) => setScopedComposerDraftText(prev, composerDestinationKey, nextText))
            }
            multiline
            placeholder="Message"
            placeholderTextColor={palette.muted}
            style={[
              styles.composerInput,
              { borderColor: palette.border, backgroundColor: palette.canvas, color: palette.ink },
            ]}
          />
        </View>

        <View style={styles.composerActionsRow}>
          {isOwnerLane && composerCaps.canInterrupt && hostThreadAligned ? (
            <Pressable
              style={[styles.secondaryActionButton, { borderColor: palette.danger }]}
              onPress={() => {
                void handleInterrupt();
              }}
            >
              <Text style={[styles.secondaryActionText, { color: palette.dangerInk }]}>Stop</Text>
            </Pressable>
          ) : null}

          {isOwnerLane && composerCaps.canSteer ? (
            <Pressable
              disabled={sending || !hostThreadAligned || composerText.trim().length === 0}
              style={[
                styles.secondaryActionButton,
                {
                  borderColor: palette.border,
                  opacity: sending || !hostThreadAligned || composerText.trim().length === 0 ? 0.45 : 1,
                },
              ]}
              onPress={() => {
                void handleSteer();
              }}
            >
              <Text style={[styles.secondaryActionText, { color: palette.ink }]}>Steer</Text>
            </Pressable>
          ) : null}

          <Pressable
            disabled={sending || !hostThreadAligned || composerText.trim().length === 0}
            style={[
              styles.primaryActionButton,
              {
                backgroundColor: palette.accent,
                opacity: sending || !hostThreadAligned || composerText.trim().length === 0 ? 0.45 : 1,
              },
            ]}
            onPress={() => {
              void handleSendPrimary();
            }}
          >
            <Text style={[styles.primaryActionText, { color: palette.onAccent }]}>
              {isOwnerLane ? composerCaps.primaryActionLabel : "Send"}
            </Text>
          </Pressable>
        </View>
      </View>

      {/* Native 1:Many Host Thread Switcher Modal (Owner Lane & new_thread_placement) */}
      {showHostThreadSwitcher && hostShellStore ? (
        <Modal
          visible={threadPickerOpen}
          transparent
          animationType="slide"
          onRequestClose={() => setThreadPickerOpen(false)}
        >
          <View style={styles.modalScrim}>
            <View
              style={[
                styles.modalSheet,
                { backgroundColor: palette.raised, borderColor: palette.border },
              ]}
            >
              <View style={styles.drawerCardRow}>
                <Text style={[styles.cardTitle, { color: palette.ink }]}>
                  {hostLabel ? `${hostLabel} threads` : "Host threads"}
                </Text>
                <Pressable
                  style={[styles.secondaryActionButton, { borderColor: palette.border }]}
                  onPress={() => setThreadPickerOpen(false)}
                >
                  <Text style={[styles.secondaryActionText, { color: palette.ink }]}>Close</Text>
                </Pressable>
              </View>

              <ScrollView contentContainerStyle={styles.sectionStack}>
                <Pressable
                  style={[
                    styles.drawerCard,
                    {
                      borderColor: !viewingExternalHostThread ? palette.accent : palette.border,
                      backgroundColor: !viewingExternalHostThread ? palette.selected : palette.canvas,
                    },
                  ]}
                  onPress={() => {
                    void handleSelectHostThread(inboxThreadId);
                  }}
                >
                  <View style={styles.drawerCardRow}>
                    <View
                      style={[
                        styles.statusDot,
                        { backgroundColor: statusDotColor(bindingState.mode, bindingState.runState, palette) },
                      ]}
                    />
                    <Text numberOfLines={1} style={[styles.cardTitle, { color: palette.ink, flex: 1 }]}>
                      {inboxThreadId
                        ? (switcherThreads.find((t) => t.threadId === inboxThreadId)?.title ?? baseTitle)
                        : baseTitle}
                    </Text>
                    <View style={[styles.badgePill, { backgroundColor: palette.subtle }]}>
                      <Text style={[styles.monoBadgeText, { color: palette.ink }]}>
                        {presentation.isNewThreadPlacement ? "Direct" : "Inbox"}
                      </Text>
                    </View>
                  </View>
                </Pressable>

                {switcherThreads
                  .filter((t) => t.threadId !== inboxThreadId)
                  .map((thread) => {
                    const isSelected = viewingExternalHostThread && selectedHostThreadId === thread.threadId;
                    const badge = thread.branch ?? formatMobileHostThreadKindBadge(thread.kind);
                    return (
                      <Pressable
                        key={thread.threadId}
                        style={[
                          styles.drawerCard,
                          {
                            borderColor: isSelected ? palette.accent : palette.border,
                            backgroundColor: isSelected ? palette.selected : palette.canvas,
                          },
                        ]}
                        onPress={() => {
                          void handleSelectHostThread(thread.threadId);
                        }}
                      >
                        <View style={styles.drawerCardRow}>
                          <View
                            style={[
                              styles.statusDot,
                              {
                                backgroundColor: statusDotColor(
                                  hostShellState?.mode ?? "live_owner",
                                  thread.runState,
                                  palette,
                                ),
                              },
                            ]}
                          />
                          <Text numberOfLines={1} style={[styles.cardTitle, { color: palette.ink, flex: 1 }]}>
                            {thread.title}
                          </Text>
                          {badge ? (
                            <View style={[styles.badgePill, { backgroundColor: palette.subtle }]}>
                              <Text style={[styles.monoBadgeText, { color: palette.muted }]}>{badge}</Text>
                            </View>
                          ) : null}
                        </View>
                      </Pressable>
                    );
                  })}

                {isOwnerLane && state.mode === "live_owner" && hostThreadAligned ? (
                  <View style={styles.actionRow}>
                    <Pressable
                      disabled={threadActionBusy}
                      style={[styles.smallCancelButton, { borderColor: palette.border }]}
                      onPress={() => void handleOrganizeActiveThread("fork")}
                    >
                      <Text style={[styles.smallCancelText, { color: palette.ink }]}>Fork</Text>
                    </Pressable>
                    <Pressable
                      disabled={threadActionBusy}
                      style={[styles.smallCancelButton, { borderColor: palette.border }]}
                      onPress={() => void handleOrganizeActiveThread("pin")}
                    >
                      <Text style={[styles.smallCancelText, { color: palette.ink }]}>
                        {activeSwitcherThread?.pinned ? "Unpin" : "Pin"}
                      </Text>
                    </Pressable>
                    <Pressable
                      disabled={threadActionBusy}
                      style={[styles.smallCancelButton, { borderColor: palette.border }]}
                      onPress={() => void handleOrganizeActiveThread("settle")}
                    >
                      <Text style={[styles.smallCancelText, { color: palette.ink }]}>
                        {activeSwitcherThread?.settled ? "Reopen" : "Settle"}
                      </Text>
                    </Pressable>
                    {viewingExternalHostThread ? (
                      <Pressable
                        disabled={threadActionBusy}
                        style={[styles.smallCancelButton, { borderColor: palette.border }]}
                        onPress={() => void handleOrganizeActiveThread("archive")}
                      >
                        <Text style={[styles.smallCancelText, { color: palette.ink }]}>Archive</Text>
                      </Pressable>
                    ) : null}
                  </View>
                ) : null}

                {hostShellState?.hostOnline && launchTargetProjectId ? (
                  <View style={styles.sectionStack}>
                    <TextInput
                      value={launchBranchDraft}
                      onChangeText={setLaunchBranchDraft}
                      autoCapitalize="none"
                      autoCorrect={false}
                      placeholder="Worktree branch (optional)"
                      placeholderTextColor={palette.muted}
                      style={[
                        styles.inlineTextInput,
                        { borderColor: palette.border, backgroundColor: palette.canvas, color: palette.ink },
                      ]}
                    />
                    {launchBranchDraft.trim().length > 0 ? (
                      <>
                        <TextInput
                          value={launchBaseRefDraft}
                          onChangeText={setLaunchBaseRefDraft}
                          autoCapitalize="none"
                          autoCorrect={false}
                          placeholder="Base ref (required, e.g. origin/main)"
                          placeholderTextColor={palette.muted}
                          style={[
                            styles.inlineTextInput,
                            { borderColor: palette.border, backgroundColor: palette.canvas, color: palette.ink },
                          ]}
                        />
                        {launchRefs.length > 0 ? (
                          <View style={styles.actionRow}>
                            {launchRefs.slice(0, 4).map((ref) => {
                              const selected = launchBaseRefDraft.trim() === ref.name;
                              return (
                                <Pressable
                                  key={`${ref.kind}:${ref.name}`}
                                  style={[
                                    styles.smallCancelButton,
                                    {
                                      borderColor: selected ? palette.accent : palette.border,
                                      backgroundColor: selected ? palette.accent : palette.canvas,
                                    },
                                  ]}
                                  onPress={() => setLaunchBaseRefDraft(ref.name)}
                                >
                                  <Text
                                    style={[
                                      styles.smallCancelText,
                                      { color: selected ? palette.onAccent : palette.ink },
                                    ]}
                                  >
                                    {ref.name}
                                  </Text>
                                </Pressable>
                              );
                            })}
                          </View>
                        ) : null}
                        {launchTrackedFolders.length > 0 ? (
                          <View style={styles.actionRow}>
                            {launchTrackedFolders.map((folder) => {
                              const selected = launchRepoPaths.includes(folder.path);
                              return (
                                <Pressable
                                  key={folder.path}
                                  style={[
                                    styles.smallCancelButton,
                                    {
                                      borderColor: selected ? palette.accent : palette.border,
                                      backgroundColor: selected ? palette.accent : palette.canvas,
                                    },
                                  ]}
                                  onPress={() =>
                                    setLaunchRepoPaths((prev) =>
                                      prev.includes(folder.path)
                                        ? prev.filter((p) => p !== folder.path)
                                        : [...prev, folder.path],
                                    )
                                  }
                                >
                                  <Text
                                    style={[
                                      styles.smallCancelText,
                                      { color: selected ? palette.onAccent : palette.ink },
                                    ]}
                                  >
                                    {folder.name}
                                  </Text>
                                </Pressable>
                              );
                            })}
                          </View>
                        ) : null}
                      </>
                    ) : null}
                    <Pressable
                      disabled={
                        launchingThread ||
                        (launchBranchDraft.trim().length > 0 &&
                          !(launchBaseRefDraft.trim() || launchTargetProject?.defaultBranch?.trim()))
                      }
                      style={[
                        styles.primaryActionButton,
                        {
                          backgroundColor: palette.accent,
                          opacity:
                            launchingThread ||
                            (launchBranchDraft.trim().length > 0 &&
                              !(launchBaseRefDraft.trim() || launchTargetProject?.defaultBranch?.trim()))
                              ? 0.5
                              : 1,
                        },
                      ]}
                      onPress={() => {
                        void handleLaunchNewHostThread();
                      }}
                    >
                      <Text style={[styles.primaryActionText, { color: palette.onAccent }]}>
                        {launchingThread ? "Starting…" : launchBranchDraft.trim() ? "New worktree thread" : "New thread"}
                      </Text>
                    </Pressable>
                  </View>
                ) : null}
              </ScrollView>
            </View>
          </View>
        </Modal>
      ) : null}

      {/* Compact Native Provider / Model / Mode Picker Modal */}
      {isOwnerLane ? (
        <Modal
          visible={modelPickerOpen}
          transparent
          animationType="slide"
          onRequestClose={() => setModelPickerOpen(false)}
        >
          <View style={styles.modalScrim}>
            <View
              style={[
                styles.modalSheet,
                { backgroundColor: palette.raised, borderColor: palette.border },
              ]}
            >
              <View style={styles.drawerCardRow}>
                <Text style={[styles.cardTitle, { color: palette.ink }]}>Model & Mode</Text>
                <Pressable
                  style={[styles.secondaryActionButton, { borderColor: palette.border }]}
                  onPress={() => setModelPickerOpen(false)}
                >
                  <Text style={[styles.secondaryActionText, { color: palette.ink }]}>Close</Text>
                </Pressable>
              </View>

              <ScrollView contentContainerStyle={styles.sectionStack}>
                {modelChoices.providers.map((entry) => (
                  <View key={entry.provider} style={styles.sectionStack}>
                    <Text style={[styles.fieldLabel, { color: palette.muted }]}>{entry.provider}</Text>
                    <View style={styles.optionWrap}>
                      {(entry.models.length > 0 ? entry.models : [state.modelSelection?.model ?? entry.provider]).map(
                        (model) => {
                          const selected =
                            state.modelSelection?.provider === entry.provider &&
                            state.modelSelection?.model === model;
                          return (
                            <Pressable
                              key={`${entry.provider}:${model}`}
                              style={[
                                styles.optionChip,
                                {
                                  borderColor: selected ? palette.accent : palette.border,
                                  backgroundColor: selected ? palette.selected : palette.subtle,
                                },
                              ]}
                              onPress={() => {
                                void handleSwitchModel({ provider: entry.provider, model });
                              }}
                            >
                              <Text style={[styles.optionChipText, { color: palette.ink }]}>{model}</Text>
                            </Pressable>
                          );
                        },
                      )}
                    </View>
                  </View>
                ))}

                {modelChoices.runtimeModes.length > 0 ? (
                  <View style={styles.sectionStack}>
                    <Text style={[styles.fieldLabel, { color: palette.muted }]}>Mode</Text>
                    <View style={styles.optionWrap}>
                      {modelChoices.runtimeModes.map((mode) => {
                        const selected = state.modelSelection?.runtimeMode === mode;
                        return (
                          <Pressable
                            key={mode}
                            style={[
                              styles.optionChip,
                              {
                                borderColor: selected ? palette.accent : palette.border,
                                backgroundColor: selected ? palette.selected : palette.subtle,
                              },
                            ]}
                            onPress={() => {
                              void handleSwitchModel({ runtimeMode: mode });
                            }}
                          >
                            <Text style={[styles.optionChipText, { color: palette.ink }]}>{mode}</Text>
                          </Pressable>
                        );
                      })}
                    </View>
                  </View>
                ) : null}
              </ScrollView>
            </View>
          </View>
        </Modal>
      ) : null}
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1 },
  topBar: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    paddingHorizontal: 12,
    paddingVertical: 10,
    borderBottomWidth: 1,
  },
  backButton: {
    minHeight: 44,
    paddingHorizontal: 12,
    borderRadius: 8,
    borderWidth: 1,
    justifyContent: "center",
  },
  backButtonText: { fontSize: 14, fontWeight: "600" },
  threadTitle: { flex: 1, fontSize: 17, fontWeight: "600" },
  statusPill: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    maxWidth: 170,
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 999,
    borderWidth: 1,
  },
  statusDot: { width: 8, height: 8, borderRadius: 4 },
  statusPillText: { fontSize: 12, fontWeight: "600" },
  offlineBanner: {
    paddingHorizontal: 12,
    paddingVertical: 10,
    gap: 8,
    borderBottomWidth: 1,
  },
  offlineBannerHeader: {
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
  },
  offlineBannerTitle: { fontSize: 13, fontWeight: "600" },
  segmentedBar: {
    flexDirection: "row",
    gap: 6,
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderBottomWidth: 1,
  },
  segmentTab: {
    minHeight: 36,
    paddingHorizontal: 10,
    borderRadius: 8,
    borderWidth: 1,
    justifyContent: "center",
  },
  segmentTabText: { fontSize: 13, fontWeight: "500" },
  errorBanner: {
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderBottomWidth: 1,
  },
  bodyScroll: { flex: 1 },
  bodyContent: { padding: 12, gap: 12 },
  sectionStack: { gap: 10 },
  prChipRow: { flexDirection: "row", flexWrap: "wrap", gap: 6 },
  prChip: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 8,
    borderWidth: 1,
  },
  prChipText: { fontSize: 13, fontWeight: "600", fontFamily: MONO_FONT },
  messageCard: {
    padding: 12,
    borderRadius: 10,
    borderWidth: 1,
    gap: 4,
  },
  roleLabel: { fontSize: 12, fontWeight: "600" },
  bodyText: { fontSize: 15, lineHeight: 21 },
  workLogBox: { borderRadius: 10, borderWidth: 1, overflow: "hidden" },
  workLogHeader: {
    minHeight: 44,
    paddingHorizontal: 12,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
  },
  workLogTitle: { fontSize: 13, fontWeight: "600" },
  workLogList: { gap: 0 },
  workLogItemWrap: { borderTopWidth: 1 },
  workLogItem: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    paddingHorizontal: 12,
    paddingVertical: 8,
  },
  workLogDetailBox: {
    paddingHorizontal: 12,
    paddingVertical: 8,
    gap: 6,
  },
  workLogOutputScroll: {
    maxHeight: 200,
  },
  loadHistoryButton: {
    alignSelf: "center",
    minHeight: 36,
    paddingHorizontal: 14,
    borderRadius: 999,
    borderWidth: 1,
    justifyContent: "center",
    alignItems: "center",
  },
  queuedRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 10,
    paddingHorizontal: 10,
    paddingVertical: 8,
    borderRadius: 8,
    borderWidth: 1,
  },
  queuedText: { flex: 1, fontSize: 14 },
  smallCancelButton: {
    minHeight: 36,
    paddingHorizontal: 10,
    borderRadius: 8,
    borderWidth: 1,
    justifyContent: "center",
  },
  smallCancelText: { fontSize: 13, fontWeight: "500" },
  promptCard: {
    padding: 12,
    borderRadius: 12,
    borderWidth: 1,
    gap: 10,
  },
  cardHeaderRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    flexWrap: "wrap",
    gap: 8,
  },
  cardTitle: { fontSize: 15, fontWeight: "600" },
  badgePill: {
    paddingHorizontal: 8,
    paddingVertical: 4,
    borderRadius: 6,
  },
  monoBadgeText: { fontSize: 12, fontWeight: "600", fontFamily: MONO_FONT },
  monoText: { fontSize: 13, fontFamily: MONO_FONT },
  metaLabel: { fontSize: 12 },
  errorLine: { fontSize: 13, fontWeight: "500" },
  actionRow: { flexDirection: "row", flexWrap: "wrap", gap: 8 },
  primaryActionButton: {
    minHeight: 44,
    paddingHorizontal: 16,
    borderRadius: 9,
    alignItems: "center",
    justifyContent: "center",
  },
  primaryActionText: { fontSize: 14, fontWeight: "600" },
  secondaryActionButton: {
    minHeight: 44,
    paddingHorizontal: 14,
    borderRadius: 9,
    borderWidth: 1,
    alignItems: "center",
    justifyContent: "center",
  },
  secondaryActionText: { fontSize: 14, fontWeight: "600" },
  optionWrap: { flexDirection: "row", flexWrap: "wrap", gap: 8 },
  optionChip: {
    minHeight: 40,
    paddingHorizontal: 12,
    borderRadius: 8,
    borderWidth: 1,
    justifyContent: "center",
  },
  optionChipText: { fontSize: 14, fontWeight: "500" },
  inlineInputRow: { flexDirection: "row", alignItems: "center", gap: 8 },
  inlineTextInput: {
    flex: 1,
    minHeight: 44,
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 9,
    borderWidth: 1,
    fontSize: 15,
  },
  secretFieldBlock: { gap: 4 },
  fieldLabel: { fontSize: 12, fontWeight: "600" },
  drawerCard: { padding: 12, borderRadius: 10, borderWidth: 1, gap: 8 },
  drawerCardRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  diffCodeBox: { padding: 8, borderRadius: 8, gap: 2 },
  diffLine: { fontSize: 12, fontFamily: MONO_FONT },
  composerContainer: {
    padding: 12,
    gap: 8,
    borderTopWidth: 1,
  },
  modelBarRow: { flexDirection: "row", alignItems: "center" },
  modelTrigger: {
    minHeight: 36,
    paddingHorizontal: 10,
    borderRadius: 8,
    borderWidth: 1,
    justifyContent: "center",
  },
  composerInputRow: { flexDirection: "row", alignItems: "flex-end" },
  composerInput: {
    flex: 1,
    minHeight: 44,
    maxHeight: 120,
    paddingHorizontal: 12,
    paddingVertical: 10,
    borderRadius: 12,
    borderWidth: 1,
    fontSize: 16,
  },
  composerActionsRow: {
    flexDirection: "row",
    justifyContent: "flex-end",
    alignItems: "center",
    gap: 8,
  },
  modalScrim: {
    flex: 1,
    backgroundColor: "rgba(0,0,0,0.55)",
    justifyContent: "flex-end",
  },
  modalSheet: {
    maxHeight: "70%",
    padding: 16,
    borderTopLeftRadius: 14,
    borderTopRightRadius: 14,
    borderTopWidth: 1,
    gap: 12,
  },
});

export default MobileAgentThreadView;
