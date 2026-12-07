/**
 * Native Agent Thread view (`<MobileAgentThreadView>`) consuming `@commonswarm/session-client`'s
 * `AgentThreadStore` and `HostDeviceShellStore` via `useSyncExternalStore`, plus reusable inline
 * prompt cards shared with the mobile Waiting surface.
 *
 * Security & UI invariants:
 * - Zero `node:*`, `Buffer`, `AsyncStorage`, or `localStorage` usage.
 * - E2EE `request_secret` uses `secureTextEntry={field.secureTextEntry}`, displays the locally
 *   pinned host SAS fingerprint badge, fails closed when unverified, and clears draft state
 *   immediately on submit.
 * - Linked PR chips enforce `https://`-only URLs via `filterSafeLinkedPrs` and `openSafeLinkedPrUrl`.
 * - `async_fallback` renders plain native Async DM without owner-only controls or relay traffic.
 * - All modal sheets, drafts, and async completions are strictly fenced to `contextFenceKey`.
 * - Zero taglines, helper text, or filler labels.
 */
import React, { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import {
  ActivityIndicator,
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  useWindowDimensions,
  View,
} from "react-native";
import * as Clipboard from "expo-clipboard";
import { KeyboardAvoidingView } from "react-native-keyboard-controller";
import type {
  ConversationRecord,
  SignalRecord,
} from "../../../packages/contracts/src/index.ts";
import {
  canCommitPostActionNavigation,
  isHostThreadDestinationAligned,
  prepareScopedComposerSubmission,
  resolveAgentComposerDestinationKey,
  type AgentThreadStore,
  type AgentThreadStoreState,
  type ApprovalDecision,
  type HostDeviceDescriptor,
  type HostDeviceShellStore,
  type HostDeviceShellStoreState,
  type HostThreadNavigationToken,
  type LaunchHostThreadResult,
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
  mergeOfflineQueuedTurns,
  openSafeLinkedPrUrl,
  resolveMobileAgentThreadPresentation,
  resolveSecretFields,
  selectMobileHostSwitcherThreads,
  submitMobileSecretRequest,
  summarizeDiffHunks,
  type MobileDmRouteResolution,
} from "./agent-dm-model.ts";
import { AgentComposer } from "./components/agent/AgentComposer.tsx";
import { AgentDiffViewer } from "./components/agent/AgentDiffViewer.tsx";
import { AgentPlanCard, AgentWorkLog } from "./components/agent/AgentWorkLog.tsx";
import { LaunchHostThreadSheet } from "./components/agent/LaunchHostThreadSheet.tsx";
import { MobileModelPicker } from "./components/agent/MobileModelPicker.tsx";
import {
  MobileThreadHandoffBanner,
  MobileThreadHandoffSheet,
} from "./components/agent/MobileThreadHandoff.tsx";
import type { MobileThemePalette } from "./constants.ts";
import {
  DEFAULT_MOBILE_THREAD_ROW_PREFERENCES,
  resolveMobileMonoFontFamily,
  resolveMobileTextFontFamily,
  resolveMobileThreadRowPresentation,
} from "./lib/mobile-25-preferences.ts";
import {
  applyContextFencedHandoffAction,
  buildMobileHandoffTargets,
  createContextFencedHandoffState,
  deriveMobilePendingPromptHeight,
  executeMobileThreadHandoff,
  hasEligibleMobileHandoffAction,
  reconcileContextFencedHandoffState,
  threadHandoffClosesComposer,
  threadHandoffSendBlockReason,
  type ContextFencedHandoffState,
  type MobileThreadHandoffHandler,
  type MobileThreadHandoffTargetProjectsLoader,
  type ThreadHandoffClientState,
} from "./lib/mobile-orchestration-model.ts";
import {
  clearContextFencedDraft,
  createContextFencedDraftState,
  readContextFencedDraftText,
  reconcileContextFencedDrafts,
  writeContextFencedDraftText,
  type ContextFencedComposerDraftState,
} from "./lib/agent-thread-fence.ts";
import {
  buildLinkedPrViewModels,
  buildThreadFileQuickSummaries,
} from "./lib/host-fleet-model.ts";
import {
  buildWorkLogViewModel,
  deriveComposerToolbarState,
  extractThreadPlanChecklist,
  formatRuntimeModeShortLabel,
} from "./lib/work-log-model.ts";
import { AppSymbol } from "./ui/AppSymbol.tsx";
import { EmptyState, triggerHaptic } from "./ui/Primitives.tsx";
import { useOptionalMobileTheme } from "./ui/ThemeContext.tsx";

const DEFAULT_THREAD_PLATFORM =
  Platform.OS === "ios" ? "ios" : Platform.OS === "android" ? "android" : "web";

type MobileThreadTab = "thread" | "diffs" | "subagents" | "prs";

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

const MONO_FONT = Platform.select({
  ios: "Menlo",
  android: "monospace",
  default: "monospace",
});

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
      triggerHaptic(decision === "deny" ? "warning" : "success");
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : "Failed to respond.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <View
      testID={`approval-card-${approval.requestId}`}
      style={[
        styles.promptCard,
        { backgroundColor: palette.approvalSurface, borderColor: palette.approvalBorder },
      ]}
    >
      <View style={styles.cardHeaderRow}>
        <View style={styles.promptTitleRow}>
          <AppSymbol name="shield" size={15} color={palette.needsYouInk} />
          <Text style={[styles.promptLabel, { color: palette.needsYouInk }]}>Approval</Text>
        </View>
        <View style={[styles.badgePill, { backgroundColor: palette.needsYouSurface }]}>
          <Text style={[styles.monoBadgeText, { color: palette.needsYouInk }]}>
            {approval.toolKind}
          </Text>
        </View>
      </View>

      <Text style={[styles.bodyText, { color: palette.ink }]}>{approval.description}</Text>

      {errorText ? (
        <Text style={[styles.errorLine, { color: palette.dangerInk }]}>{errorText}</Text>
      ) : null}

      <View style={styles.actionRow}>
        <Pressable
          testID={`approval-approve-${approval.requestId}`}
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
            testID={`approval-always-${approval.requestId}`}
            disabled={busy || disabled}
            style={[
              styles.secondaryActionButton,
              {
                borderColor: palette.border,
                backgroundColor: palette.canvas,
                opacity: busy || disabled ? 0.5 : 1,
              },
            ]}
            onPress={() => {
              void handleDecision("approve_always");
            }}
          >
            <Text style={[styles.secondaryActionText, { color: palette.ink }]}>Always</Text>
          </Pressable>
        ) : null}

        <Pressable
          testID={`approval-deny-${approval.requestId}`}
          disabled={busy || disabled}
          style={[
            styles.secondaryActionButton,
            {
              borderColor: palette.border,
              backgroundColor: palette.canvas,
              opacity: busy || disabled ? 0.5 : 1,
            },
          ]}
          onPress={() => {
            void handleDecision("deny");
          }}
        >
          <Text style={[styles.secondaryActionText, { color: palette.dangerInk }]}>Decline</Text>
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
  const [selectedByQuestion, setSelectedByQuestion] = useState<
    Record<string, string | readonly string[]>
  >(() => {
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
      triggerHaptic("success");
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
      testID={`user-input-card-${userInput.requestId}`}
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
                        triggerHaptic("selection");
                        if (isSingleSimple) {
                          void submitAnswers({ [q.id]: submitValue });
                          return;
                        }
                        setSelectedByQuestion((prev) => {
                          if (q.multiSelect) {
                            const current = Array.isArray(prev[q.id])
                              ? [...(prev[q.id] as readonly string[])]
                              : [];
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
                    {
                      borderColor: palette.border,
                      backgroundColor: palette.canvas,
                      color: palette.ink,
                    },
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
                    <Text style={[styles.primaryActionText, { color: palette.onAccent }]}>
                      Send
                    </Text>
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
      {errorText ? (
        <Text style={[styles.errorLine, { color: palette.dangerInk }]}>{errorText}</Text>
      ) : null}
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
      triggerHaptic("success");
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
      testID={`secret-card-${secret.requestId}`}
      style={[
        styles.promptCard,
        { backgroundColor: palette.approvalSurface, borderColor: palette.approvalBorder },
      ]}
    >
      <View style={styles.cardHeaderRow}>
        <View style={styles.promptTitleRow}>
          <AppSymbol
            name="shieldLock"
            size={15}
            color={sasBadge.verified ? palette.workingInk : palette.dangerInk}
          />
          <Text style={[styles.cardTitle, { color: palette.ink }]}>{secret.label}</Text>
        </View>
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

      {secret.reason ? (
        <Text style={[styles.bodyText, { color: palette.secondary }]}>{secret.reason}</Text>
      ) : null}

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

      {errorText ? (
        <Text style={[styles.errorLine, { color: palette.dangerInk }]}>{errorText}</Text>
      ) : null}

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
  readonly onRespondApproval: (
    bindingId: string,
    requestId: string,
    decision: ApprovalDecision,
  ) => Promise<unknown>;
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

export function MobileWaitingEngineCard(
  props: MobileWaitingEngineCardProps,
): React.ReactElement | null {
  const { item, pinnedHost, device, palette, onRespondApproval, onRespondUserInput, onRespondSecret } =
    props;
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

/* ---------------- Main Native <MobileAgentThreadView> ---------------- */

export interface MobileAgentThreadViewProps {
  readonly conversation: ConversationRecord;
  readonly route: MobileDmRouteResolution;
  readonly store: AgentThreadStore | null;
  readonly hostShellStore?: HostDeviceShellStore | null;
  readonly contextFenceKey?: string;
  readonly initialSelectedHostThreadId?: string | null;
  readonly pinnedHost: PinnedHostIdentity | null;
  readonly device: HostDeviceDescriptor | null;
  readonly hostDevices?: readonly HostDeviceDescriptor[];
  readonly pinnedHosts?: readonly PinnedHostIdentity[];
  readonly activeOwnerUserId?: string | null;
  readonly handoffState?: ThreadHandoffClientState | null;
  readonly onLoadHandoffTargetProjects?: MobileThreadHandoffTargetProjectsLoader | null;
  readonly onRequestThreadHandoff?: MobileThreadHandoffHandler | null;
  readonly onOpenHandoffTarget?: (targetThreadId: string, targetDeviceId: string) => void;
  readonly onDismissHandoffFailure?: () => void;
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
    contextFenceKey: propContextFenceKey,
    initialSelectedHostThreadId = null,
    pinnedHost,
    device,
    hostDevices = [],
    pinnedHosts = [],
    activeOwnerUserId = null,
    handoffState = null,
    onLoadHandoffTargetProjects = null,
    onRequestThreadHandoff = null,
    onOpenHandoffTarget,
    onDismissHandoffFailure,
    localOfflineQueue,
    asyncSignals,
    palette,
    onBack,
    onSubmitTurn,
    onCancelLocalOfflineTurn,
    onSendAsyncMessage,
    onOpenUrl,
  } = props;

  const effectiveContextFenceKey = propContextFenceKey ?? conversation.conversationId;
  const mobileTheme = useOptionalMobileTheme();
  const textFontFamily =
    mobileTheme?.textFontFamily ??
    resolveMobileTextFontFamily("system", DEFAULT_THREAD_PLATFORM);
  const monoFontFamily =
    mobileTheme?.monoFontFamily ??
    resolveMobileMonoFontFamily("system", DEFAULT_THREAD_PLATFORM);
  const scaledBodyRole = mobileTheme?.scaleTextRole("body") ?? { fontSize: 15, lineHeight: 22 };
  const threadRowPrefs = mobileTheme?.threadRowPrefs ?? DEFAULT_MOBILE_THREAD_ROW_PREFERENCES;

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
  const [focusedDiffFilePath, setFocusedDiffFilePath] = useState<string | null>(null);
  const [workLogExpanded, setWorkLogExpanded] = useState<boolean>(true);
  const [expandedWorkIds, setExpandedWorkIds] = useState<Readonly<Record<string, boolean>>>({});
  const [loadingTurnItemId, setLoadingTurnItemId] = useState<string | null>(null);
  const [loadingHistory, setLoadingHistory] = useState<boolean>(false);
  const [modelPickerOpen, setModelPickerOpen] = useState<boolean>(false);
  const [threadPickerOpen, setThreadPickerOpen] = useState<boolean>(false);
  const [launchSheetOpen, setLaunchSheetOpen] = useState<boolean>(false);
  const [selectedHostThreadId, setSelectedHostThreadId] = useState<string | null>(
    initialSelectedHostThreadId,
  );
  const [parentThreadStack, setParentThreadStack] = useState<readonly (string | null)[]>([]);
  const [editingQueueId, setEditingQueueId] = useState<string | null>(null);
  const [editingQueueText, setEditingQueueText] = useState<string>("");
  const [threadActionBusy, setThreadActionBusy] = useState<boolean>(false);
  const [fencedDraftState, setFencedDraftState] = useState<ContextFencedComposerDraftState>(() =>
    createContextFencedDraftState(effectiveContextFenceKey),
  );
  const [fencedHandoffState, setFencedHandoffState] = useState<ContextFencedHandoffState>(() =>
    createContextFencedHandoffState(effectiveContextFenceKey),
  );
  const reconciledHandoffState = useMemo(
    () => reconcileContextFencedHandoffState(fencedHandoffState, effectiveContextFenceKey),
    [fencedHandoffState, effectiveContextFenceKey],
  );
  const contextFenceRef = useRef(effectiveContextFenceKey);
  contextFenceRef.current = effectiveContextFenceKey;
  const fencedHandoffRef = useRef(reconciledHandoffState);
  fencedHandoffRef.current = reconciledHandoffState;
  const [handoffBusy, setHandoffBusy] = useState<boolean>(false);
  const { height: windowHeight } = useWindowDimensions();
  const [sending, setSending] = useState<boolean>(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [copiedItemId, setCopiedItemId] = useState<string | null>(null);

  const selectionGenRef = useRef(0);

  // Fence all component & modal state strictly on contextFenceKey / store / conversation changes.
  useEffect(() => {
    selectionGenRef.current += 1;
    setSelectedHostThreadId(initialSelectedHostThreadId);
    setParentThreadStack([]);
    setExpandedWorkIds({});
    setLoadingTurnItemId(null);
    setLoadingHistory(false);
    setThreadPickerOpen(false);
    setModelPickerOpen(false);
    setLaunchSheetOpen(false);
    setActiveTab("thread");
    setFocusedDiffFilePath(null);
    setFencedDraftState(createContextFencedDraftState(effectiveContextFenceKey));
    setFencedHandoffState(createContextFencedHandoffState(effectiveContextFenceKey));
    setHandoffBusy(false);
    setActionError(null);
    setEditingQueueId(null);
    setEditingQueueText("");
  }, [
    store,
    hostShellStore,
    conversation.conversationId,
    effectiveContextFenceKey,
    initialSelectedHostThreadId,
  ]);

  const inboxThreadId =
    bindingState.activeThreadId ??
    bindingState.binding?.inboxThreadId ??
    bindingState.binding?.engineThreadId ??
    null;

  useEffect(() => {
    if (!hostShellStore || !initialSelectedHostThreadId) return;
    if (initialSelectedHostThreadId === inboxThreadId) return;
    let active = true;
    const myGen = selectionGenRef.current;
    const ensureSelected = async () => {
      try {
        if (hostShellStore.getRelayClient().getState() === "idle") {
          await hostShellStore.connect();
        }
        if (!active || selectionGenRef.current !== myGen) return;
        if (hostShellStore.getSnapshot().activeThreadId !== initialSelectedHostThreadId) {
          await hostShellStore.selectThread(initialSelectedHostThreadId);
        }
      } catch {
        // Surface connection state via banner.
      }
    };
    void ensureSelected();
    return () => {
      active = false;
    };
  }, [hostShellStore, initialSelectedHostThreadId, inboxThreadId]);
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

  const presentation = resolveMobileAgentThreadPresentation({
    route,
    hasStore: store !== null || viewingExternalHostThread,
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

  const composerText = readContextFencedDraftText(
    fencedDraftState,
    effectiveContextFenceKey,
    composerDestinationKey,
  );

  useEffect(() => {
    setExpandedWorkIds({});
    setLoadingTurnItemId(null);
    setLoadingHistory(false);
    setEditingQueueId(null);
    setEditingQueueText("");
  }, [composerDestinationKey]);

  const workLogVm = useMemo(
    () => buildWorkLogViewModel(state.toolActivities),
    [state.toolActivities],
  );
  const activePlan = useMemo(
    () =>
      extractThreadPlanChecklist(
        viewingExternalHostThread
          ? hostShellState?.activeThreadProjection
          : state.nativeProjection,
        state.toolActivities,
      ),
    [
      viewingExternalHostThread,
      hostShellState?.activeThreadProjection,
      state.nativeProjection,
      state.toolActivities,
    ],
  );
  const diffSummary = useMemo(() => summarizeDiffHunks(state.diffHunks), [state.diffHunks]);
  const safeLinkedPrs = useMemo(() => filterSafeLinkedPrs(state.linkedPrs), [state.linkedPrs]);
  const modelChoices = useMemo(() => extractOwnerModelChoices(state), [state]);
  const baseToolbarState = useMemo(
    () =>
      deriveComposerToolbarState({
        isOwnerLane,
        state,
        hostThreadAligned,
        hasSwitchableModelChoices: modelChoices.hasSwitchableChoices,
      }),
    [isOwnerLane, state, hostThreadAligned, modelChoices.hasSwitchableChoices],
  );
  const effectiveHandoff = handoffState ?? reconciledHandoffState.handoff;
  const effectiveOwnerId = activeOwnerUserId ?? effectiveDevice?.ownerUserId ?? null;
  const handoffTargets = useMemo(
    () =>
      buildMobileHandoffTargets({
        devices: hostDevices,
        currentDeviceId: effectiveDevice?.deviceId,
        ownerUserId: effectiveOwnerId,
        pinnedHosts,
      }),
    [hostDevices, effectiveDevice?.deviceId, effectiveOwnerId, pinnedHosts],
  );
  const canStartMobileHandoff = hasEligibleMobileHandoffAction({
    targets: handoffTargets,
    handoff: effectiveHandoff,
    onRequestThreadHandoff,
    onLoadTargetProjects: onLoadHandoffTargetProjects,
  });
  const handoffLockReason = threadHandoffSendBlockReason(effectiveHandoff);
  const toolbarState = useMemo(
    () =>
      threadHandoffClosesComposer(effectiveHandoff)
        ? {
            ...baseToolbarState,
            canSend: false,
            canSteer: false,
            disabledReason: handoffLockReason ?? baseToolbarState.disabledReason,
          }
        : baseToolbarState,
    [baseToolbarState, effectiveHandoff, handoffLockReason],
  );
  const pendingDockMaxHeight = useMemo(
    () =>
      deriveMobilePendingPromptHeight({
        windowHeight: windowHeight > 0 ? windowHeight : 844,
        keyboardHeight: 0,
        navigationHeaderHeight: 112,
        composerOverlapHeight: 108,
      }),
    [windowHeight],
  );
  const offlineEntries = useMemo(
    () =>
      mergeOfflineQueuedTurns(
        viewingExternalHostThread ? [] : localOfflineQueue,
        state.offlineQueue,
      ),
    [viewingExternalHostThread, localOfflineQueue, state.offlineQueue],
  );

  const baseTitle =
    conversation.title || conversation.participantNames.join(", ") || conversation.conversationId;
  const title =
    viewingExternalHostThread && activeSwitcherThread ? activeSwitcherThread.title : baseTitle;
  const statusLabel = formatRunStateLabel(state.mode, state.runState);
  const lastSeenLabel = formatCompactLastSeen(state.lastSeenAt);

  const handleOpenThreadPicker = () => {
    triggerHaptic("light");
    setThreadPickerOpen(true);
    if (hostShellStore && hostShellStore.getRelayClient().getState() === "idle") {
      void hostShellStore.connect().catch(() => undefined);
    }
  };

  const handleOpenLaunchSheet = () => {
    triggerHaptic("light");
    setThreadPickerOpen(false);
    setLaunchSheetOpen(true);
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

  const handleLaunchedThread = async (result: LaunchHostThreadResult) => {
    setLaunchSheetOpen(false);
    if (result.threadId) {
      setActiveTab("thread");
      await handleSelectHostThread(result.threadId);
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
        if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) {
          return;
        }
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
        if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) {
          return;
        }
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

  const handleOpenPr = useCallback(
    (safeUrl: string) => {
      setActionError(null);
      void openSafeLinkedPrUrl(safeUrl, onOpenUrl).catch((err: unknown) => {
        setActionError(err instanceof Error ? err.message : "Refused PR link.");
      });
    },
    [onOpenUrl],
  );

  const handleCopyItem = async (itemId: string, text: string) => {
    try {
      await Clipboard.setStringAsync(text);
      triggerHaptic("light");
      setCopiedItemId(itemId);
      setTimeout(() => {
        setCopiedItemId((prev) => (prev === itemId ? null : prev));
      }, 1400);
    } catch {
      // Ignore clipboard failures on headless runtimes.
    }
  };

  const handleSendPrimary = async () => {
    const submitDestKey = activeDestKeyRef.current;
    const alignedDrafts = reconcileContextFencedDrafts(
      fencedDraftState,
      effectiveContextFenceKey,
    ).drafts;
    const prepared = prepareScopedComposerSubmission(alignedDrafts, submitDestKey);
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
      setFencedDraftState((prev) =>
        clearContextFencedDraft(prev, effectiveContextFenceKey, submitDestKey),
      );
      triggerHaptic("success");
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
    const alignedDrafts = reconcileContextFencedDrafts(
      fencedDraftState,
      effectiveContextFenceKey,
    ).drafts;
    const prepared = prepareScopedComposerSubmission(alignedDrafts, submitDestKey);
    if (!prepared || sending || (!store && !hostShellStore) || !toolbarState.canSteer) return;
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
      } else if (store) {
        await store.steerTurn(prepared.text);
      }
      setFencedDraftState((prev) =>
        clearContextFencedDraft(prev, effectiveContextFenceKey, submitDestKey),
      );
      triggerHaptic("success");
    } catch (err) {
      if (activeDestKeyRef.current === submitDestKey) {
        setActionError(err instanceof Error ? err.message : "Steer failed.");
      }
    } finally {
      setSending(false);
    }
  };

  const handleInterrupt = async () => {
    if ((!store && !hostShellStore) || !toolbarState.canInterrupt) return;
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
      } else if (store) {
        await store.interruptTurn();
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Interrupt failed.");
    }
  };

  const handleCancelHostQueued = async (queueId: string) => {
    if (!store && !hostShellStore) return;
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
      } else if (store) {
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
    if ((!store && !hostShellStore) || !clean) return;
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
      } else if (store) {
        await store.editQueuedTurn(queueId, clean);
      }
      setEditingQueueId(null);
      setEditingQueueText("");
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Edit failed.");
    }
  };

  const handlePromoteHostQueued = async (queueId: string) => {
    if ((!store && !hostShellStore) || !state.activeRunId) return;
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
      } else if (store) {
        await store.promoteQueuedTurnToSteer(queueId, { targetRunId: state.activeRunId });
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Steer failed.");
    }
  };

  const handleTogglePrWatch = async (
    pr: {
      readonly host?: string;
      readonly repository: string;
      readonly number: number;
      readonly safeUrl: string;
    },
    watching: boolean,
  ) => {
    if ((!store && !hostShellStore) || state.mode !== "live_owner" || !hostThreadAligned) return;
    setActionError(null);
    try {
      const prInput = {
        ...(pr.host ? { host: pr.host } : {}),
        repository: pr.repository,
        number: pr.number,
        url: pr.safeUrl,
      };
      if (externalTargetThreadId && hostShellStore) {
        if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) {
          return;
        }
        await hostShellStore.setPullRequestWatch(prInput, watching, {
          threadId: externalTargetThreadId,
        });
      } else if (store) {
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
          const forked = await hostShellStore.forkThread({
            sourceThreadId: sourceId,
            autoSelect: false,
          });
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
    if (!store && !hostShellStore) return;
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
      } else if (store) {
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
    if (!store && !hostShellStore) return;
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
      } else if (store) {
        await store.switchProvider(next);
      }
      triggerHaptic("selection");
      setModelPickerOpen(false);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Switch failed.");
    }
  };

  const pendingCount =
    state.pendingApprovals.length + state.pendingUserInputs.length + state.pendingSecrets.length;

  return (
    <KeyboardAvoidingView
      style={[styles.root, { backgroundColor: palette.canvas }]}
      behavior="padding"
      keyboardVerticalOffset={Platform.OS === "ios" ? 90 : 0}
    >
      {/* Top Thread Header */}
      <View
        style={[
          styles.topBar,
          { borderBottomColor: palette.hairline, backgroundColor: palette.raised },
        ]}
      >
        <Pressable
          accessibilityRole="button"
          style={[styles.iconPillButton, { borderColor: palette.hairline }]}
          onPress={() => {
            if (parentThreadStack.length > 0) {
              void handleBackToParentThread();
            } else {
              onBack();
            }
          }}
        >
          <AppSymbol name="chevronLeft" size={14} color={palette.ink} />
          <Text style={[styles.backButtonText, { color: palette.ink }]}>
            {parentThreadStack.length > 0 ? "Parent" : "Back"}
          </Text>
        </Pressable>

        <View style={styles.titleBlock}>
          <Text numberOfLines={1} style={[styles.threadTitle, { color: palette.ink }]}>
            {title}
          </Text>
          {isOwnerLane ? (
            <View style={styles.statusSubRow}>
              <View
                style={[
                  styles.statusDot,
                  { backgroundColor: statusDotColor(state.mode, state.runState, palette) },
                ]}
              />
              <Text numberOfLines={1} style={[styles.statusSubText, { color: palette.muted }]}>
                {hostLabel ? `${statusLabel} · ${hostLabel}` : statusLabel}
              </Text>
            </View>
          ) : null}
        </View>

        <View style={styles.headerTrailing}>
          {showHostThreadSwitcher && hostShellStore ? (
            <>
              <Pressable
                testID="thread-switcher-button"
                accessibilityRole="button"
                style={[
                  styles.headerActionBtn,
                  { borderColor: palette.hairline, backgroundColor: palette.subtle },
                ]}
                onPress={handleOpenThreadPicker}
              >
                <Text style={[styles.headerActionText, { color: palette.ink }]}>
                  {switcherThreads.length > 0 ? `Threads ${switcherThreads.length}` : "Threads"}
                </Text>
                <AppSymbol name="chevronDown" size={11} color={palette.muted} />
              </Pressable>

              <Pressable
                testID="thread-launch-button"
                accessibilityRole="button"
                accessibilityLabel="Launch host thread"
                style={[
                  styles.launchIconBtn,
                  { backgroundColor: palette.accentSurface, borderColor: palette.hairline },
                ]}
                onPress={handleOpenLaunchSheet}
              >
                <AppSymbol name="plus" size={15} color={palette.accentInk} />
              </Pressable>
            </>
          ) : null}
        </View>
      </View>

      {/* Calm Reconnect Banner (Connecting) */}
      {isOwnerLane && state.mode === "connecting" ? (
        <View
          testID="agent-reconnect-banner"
          style={[
            styles.calmBanner,
            { backgroundColor: palette.elevated, borderBottomColor: palette.hairline },
          ]}
        >
          <ActivityIndicator size="small" color={palette.muted} />
          <Text style={[styles.calmBannerText, { color: palette.secondary }]}>
            {hostLabel ? `Reconnecting to ${hostLabel}...` : "Reconnecting..."}
          </Text>
        </View>
      ) : null}

      {/* Truthful Offline Bound Banner + Queued Turn List + Cancel */}
      {isOwnerLane && state.mode === "offline_bound" ? (
        <View
          testID="agent-offline-banner"
          style={[
            styles.offlineBanner,
            { backgroundColor: palette.needsYouSurface, borderBottomColor: palette.approvalBorder },
          ]}
        >
          <View style={styles.offlineBannerHeader}>
            <View style={styles.promptTitleRow}>
              <AppSymbol name="warning" size={14} color={palette.needsYouInk} />
              <Text style={[styles.offlineBannerTitle, { color: palette.needsYouInk }]}>
                {lastSeenLabel ? `Host offline · ${lastSeenLabel}` : "Host offline"}
              </Text>
            </View>
            {offlineEntries.length > 0 ? (
              <Text style={[styles.monoBadgeText, { color: palette.needsYouInk }]}>
                {offlineEntries.length} queued
              </Text>
            ) : null}
          </View>
          {offlineEntries.map((entry) => (
            <View
              key={entry.commandId}
              style={[
                styles.queuedRow,
                { borderColor: palette.approvalBorder, backgroundColor: palette.canvas },
              ]}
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
        <View
          style={[
            styles.segmentedBar,
            { borderBottomColor: palette.hairline, backgroundColor: palette.canvas },
          ]}
        >
          {(
            [
              {
                id: "thread",
                label: pendingCount > 0 ? `Thread · ${pendingCount}` : "Thread",
              },
              {
                id: "diffs",
                label: diffSummary.fileCount > 0 ? `Diffs ${diffSummary.fileCount}` : "Diffs",
              },
              {
                id: "subagents",
                label:
                  state.subagents.length > 0 ? `Agents ${state.subagents.length}` : "Agents",
              },
              {
                id: "prs",
                label: safeLinkedPrs.length > 0 ? `PRs ${safeLinkedPrs.length}` : "PRs",
              },
            ] as const
          ).map((tab) => {
            const selected = activeTab === tab.id;
            return (
              <Pressable
                key={tab.id}
                testID={`agent-tab-${tab.id}`}
                accessibilityRole="tab"
                accessibilityState={{ selected }}
                hitSlop={4}
                style={[
                  styles.segmentTab,
                  {
                    borderColor: selected ? palette.border : "transparent",
                    backgroundColor: selected ? palette.selected : "transparent",
                  },
                ]}
                onPress={() => {
                  triggerHaptic("selection");
                  if (tab.id !== "diffs") {
                    setFocusedDiffFilePath(null);
                  }
                  setActiveTab(tab.id);
                }}
              >
                <Text
                  style={[
                    styles.segmentTabText,
                    { color: selected ? palette.ink : palette.muted },
                  ]}
                >
                  {tab.label}
                </Text>
              </Pressable>
            );
          })}
        </View>
      ) : null}

      {actionError ? (
        <View
          style={[
            styles.errorBanner,
            { backgroundColor: palette.dangerSurface, borderBottomColor: palette.danger },
          ]}
        >
          <Text style={[styles.errorLine, { color: palette.dangerInk }]}>{actionError}</Text>
          <Pressable hitSlop={8} onPress={() => setActionError(null)}>
            <AppSymbol name="close" size={14} color={palette.dangerInk} />
          </Pressable>
        </View>
      ) : null}

      {/* Main Scrollable Content */}
      <ScrollView
        style={styles.bodyScroll}
        contentContainerStyle={styles.bodyContent}
        keyboardShouldPersistTaps="handled"
      >
        {!isOwnerLane ? (
          /* Clean Native Async DM Fallback (Zero Owner Controls) */
          <View style={styles.sectionStack}>
            {asyncSignals.length === 0 ? (
              <EmptyState icon="messages" title={`No messages with ${baseTitle}`} />
            ) : (
              asyncSignals.map((sig) => (
                <View
                  key={sig.id}
                  style={[
                    styles.messageCard,
                    { borderColor: palette.hairline, backgroundColor: palette.raised },
                  ]}
                >
                  <Text
                    style={[
                      styles.roleLabel,
                      { color: palette.muted, fontFamily: textFontFamily },
                    ]}
                  >
                    {sig.author.displayName}
                  </Text>
                  <Text
                    style={[
                      styles.bodyText,
                      {
                        color: palette.ink,
                        fontFamily: textFontFamily,
                        fontSize: scaledBodyRole.fontSize,
                        lineHeight: scaledBodyRole.lineHeight,
                      },
                    ]}
                  >
                    {sig.body}
                  </Text>
                </View>
              ))
            )}
          </View>
        ) : activeTab === "thread" ? (
          <View style={styles.sectionStack}>
            {/* Linked PR Chips Strip (https:// only) */}
            {safeLinkedPrs.length > 0 ? (
              <View style={styles.prChipRow}>
                {safeLinkedPrs.map((pr) => (
                  <Pressable
                    key={`${pr.repository}#${pr.number}`}
                    style={[
                      styles.prChip,
                      { borderColor: palette.hairline, backgroundColor: palette.raised },
                    ]}
                    onPress={() => handleOpenPr(pr.safeUrl)}
                  >
                    <AppSymbol name="gitPullRequest" size={13} color={palette.link} />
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
                    opacity:
                      loadingHistory || state.mode !== "live_owner" || !hostThreadAligned ? 0.5 : 1,
                  },
                ]}
                onPress={() => {
                  void handleLoadFullHistory();
                }}
              >
                <Text style={[styles.metaLabel, { color: palette.ink }]}>
                  {loadingHistory ? "Loading earlier messages..." : "Load earlier messages"}
                </Text>
              </Pressable>
            ) : null}

            {/* Active Plan Checklist */}
            {activePlan ? <AgentPlanCard plan={activePlan} palette={palette} /> : null}

            {/* Live Streaming Transcript */}
            {state.items.length === 0 && workLogVm.total === 0 && pendingCount === 0 ? (
              <EmptyState icon="agent" title={`Ready on ${hostLabel ?? "host"}`} />
            ) : null}

            {state.items.map((item) => {
              const isOwner = item.role === "owner";
              const speaker = isOwner ? "You" : item.role === "agent" ? title : item.role;
              return (
                <View
                  key={item.itemId}
                  testID={`thread-item-${item.itemId}`}
                  style={[
                    styles.messageCard,
                    isOwner ? styles.ownerMessageCard : styles.agentMessageCard,
                    {
                      borderColor: isOwner ? palette.border : palette.hairline,
                      backgroundColor: isOwner ? palette.selected : palette.raised,
                    },
                  ]}
                >
                  <View style={styles.messageHeader}>
                    <Text
                      style={[
                        styles.roleLabel,
                        { color: isOwner ? palette.accentInk : palette.muted, fontFamily: textFontFamily },
                      ]}
                    >
                      {speaker}
                    </Text>
                    <Pressable
                      hitSlop={8}
                      onPress={() => void handleCopyItem(item.itemId, item.text)}
                    >
                      <AppSymbol
                        name={copiedItemId === item.itemId ? "check" : "copy"}
                        size={12}
                        color={copiedItemId === item.itemId ? palette.working : palette.muted}
                      />
                    </Pressable>
                  </View>
                  <Text
                    testID={`thread-item-text-${item.itemId}`}
                    selectable
                    style={[
                      styles.bodyText,
                      {
                        color: palette.ink,
                        fontFamily: textFontFamily,
                        fontSize: scaledBodyRole.fontSize,
                        lineHeight: scaledBodyRole.lineHeight,
                      },
                    ]}
                  >
                    {item.text}
                  </Text>
                </View>
              );
            })}

            {/* Live Streaming Pulse Row */}
            {state.mode === "live_owner" && state.runState === "working" ? (
              <View
                testID="agent-live-working-row"
                style={[
                  styles.streamingRow,
                  { backgroundColor: palette.workingSurface, borderColor: palette.hairline },
                ]}
              >
                <ActivityIndicator size="small" color={palette.workingInk} />
                <Text style={[styles.streamingText, { color: palette.workingInk }]}>
                  Streaming response...
                </Text>
              </View>
            ) : null}

            {/* Collapsible Work Log / Tool Calls */}
            <AgentWorkLog
              viewModel={workLogVm}
              expanded={workLogExpanded}
              expandedItemIds={expandedWorkIds}
              loadingItemId={loadingTurnItemId}
              canHydrateBody={state.mode === "live_owner" && hostThreadAligned}
              palette={palette}
              onToggleExpanded={() => setWorkLogExpanded((prev) => !prev)}
              onToggleItem={toggleWorkItem}
              onLoadFullOutput={(activityId) => void handleLoadTurnItem(activityId)}
            />

            {/* Quick Diff Preview Pill inside Thread when Diffs Exist */}
            {diffSummary.fileCount > 0 ? (
              <Pressable
                testID="thread-open-diffs-pill"
                accessibilityRole="button"
                onPress={() => {
                  triggerHaptic("selection");
                  setActiveTab("diffs");
                }}
                style={[
                  styles.diffBannerCard,
                  { backgroundColor: palette.raised, borderColor: palette.hairline },
                ]}
              >
                <View style={styles.promptTitleRow}>
                  <AppSymbol name="diff" size={15} color={palette.accentInk} />
                  <Text style={[styles.cardTitle, { color: palette.ink }]}>
                    {diffSummary.fileCount} {diffSummary.fileCount === 1 ? "file" : "files"} changed
                  </Text>
                </View>
                <View style={styles.diffBannerRight}>
                  <Text style={[styles.monoBadgeText, { color: palette.workingInk }]}>
                    +{diffSummary.totalAdded}
                  </Text>
                  <Text style={[styles.monoBadgeText, { color: palette.dangerInk }]}>
                    -{diffSummary.totalRemoved}
                  </Text>
                  <AppSymbol name="chevronRight" size={13} color={palette.chevron} />
                </View>
              </Pressable>
            ) : null}
          </View>
        ) : activeTab === "diffs" ? (
          /* Syntax-Highlighted Diff Viewer + Files Sheet */
          <AgentDiffViewer
            diffHunks={state.diffHunks}
            contextFenceKey={`${effectiveContextFenceKey}:${composerDestinationKey}`}
            palette={palette}
            initialFocusedFilePath={focusedDiffFilePath}
          />
        ) : activeTab === "subagents" ? (
          /* Active Subagents Tab */
          <View style={styles.sectionStack}>
            {state.subagents.length === 0 ? (
              <EmptyState icon="agent" title="No subagents" />
            ) : (
              state.subagents.map((sub) => {
                const active = sub.state === "working" || sub.state === "waiting";
                const displayLabel = sub.title ?? sub.role;
                const childThreadId = sub.childThreadId ?? null;
                return (
                  <View
                    key={sub.subagentId}
                    testID={`agent-subagent-card-${sub.subagentId}`}
                    style={[
                      styles.drawerCard,
                      { borderColor: palette.hairline, backgroundColor: palette.raised },
                    ]}
                  >
                    <View style={styles.drawerCardRow}>
                      <View style={styles.promptTitleRow}>
                        <View
                          style={[
                            styles.statusDot,
                            { backgroundColor: statusDotColor("live_owner", sub.state, palette) },
                          ]}
                        />
                        <View style={{ flex: 1, minWidth: 0 }}>
                          <Text
                            numberOfLines={1}
                            style={[styles.cardTitle, { color: palette.ink }]}
                          >
                            {displayLabel}
                          </Text>
                          {sub.title && sub.role && sub.title !== sub.role ? (
                            <Text
                              numberOfLines={1}
                              style={[styles.metaLabel, { color: palette.muted }]}
                            >
                              {sub.role}
                            </Text>
                          ) : null}
                        </View>
                      </View>
                      <View
                        style={[
                          styles.badgePill,
                          {
                            backgroundColor:
                              sub.state === "working"
                                ? palette.workingSurface
                                : sub.state === "waiting"
                                  ? palette.needsYouSurface
                                  : sub.state === "error"
                                    ? palette.dangerSurface
                                    : palette.subtle,
                          },
                        ]}
                      >
                        <Text
                          style={[
                            styles.monoBadgeText,
                            {
                              color:
                                sub.state === "working"
                                  ? palette.workingInk
                                  : sub.state === "waiting"
                                    ? palette.needsYouInk
                                    : sub.state === "error"
                                      ? palette.dangerInk
                                      : palette.ink,
                            },
                          ]}
                        >
                          {sub.state}
                        </Text>
                      </View>
                    </View>
                    <View style={styles.actionRow}>
                      {childThreadId && hostShellStore ? (
                        <Pressable
                          accessibilityRole="button"
                          style={[
                            styles.secondaryActionButton,
                            { borderColor: palette.border, backgroundColor: palette.canvas },
                          ]}
                          onPress={() => {
                            void handleOpenSubagentThread(childThreadId);
                          }}
                        >
                          <Text style={[styles.secondaryActionText, { color: palette.ink }]}>
                            Open thread
                          </Text>
                        </Pressable>
                      ) : null}
                      {active && state.mode === "live_owner" ? (
                        <Pressable
                          accessibilityRole="button"
                          style={[
                            styles.secondaryActionButton,
                            { borderColor: palette.danger, backgroundColor: palette.dangerSurface },
                          ]}
                          onPress={() => {
                            void handleCancelSubagent(sub.subagentId);
                          }}
                        >
                          <Text style={[styles.secondaryActionText, { color: palette.dangerInk }]}>
                            Stop
                          </Text>
                        </Pressable>
                      ) : null}
                    </View>
                  </View>
                );
              })
            )}
          </View>
        ) : (
          /* Linked PRs & Changed Files Inspector Tab (https:// only) */
          <View style={styles.sectionStack}>
            {(() => {
              const prModels = buildLinkedPrViewModels(safeLinkedPrs);
              const fileModels = buildThreadFileQuickSummaries(state.diffHunks);
              return (
                <>
                  {prModels.length === 0 ? (
                    <EmptyState icon="gitPullRequest" title="No linked pull requests" />
                  ) : (
                    prModels.map((item) => {
                      const { pr } = item;
                      const stateBg =
                        item.stateTone === "working"
                          ? palette.workingSurface
                          : item.stateTone === "accent"
                            ? palette.accentSurface
                            : palette.subtle;
                      const stateFg =
                        item.stateTone === "working"
                          ? palette.workingInk
                          : item.stateTone === "accent"
                            ? palette.accentInk
                            : palette.secondary;
                      const checksBg =
                        item.checksTone === "working"
                          ? palette.workingSurface
                          : item.checksTone === "danger"
                            ? palette.dangerSurface
                            : item.checksTone === "needsYou"
                              ? palette.needsYouSurface
                              : palette.subtle;
                      const checksFg =
                        item.checksTone === "working"
                          ? palette.workingInk
                          : item.checksTone === "danger"
                            ? palette.dangerInk
                            : item.checksTone === "needsYou"
                              ? palette.needsYouInk
                              : palette.secondary;
                      return (
                        <View
                          key={item.displayRef}
                          testID={`agent-pr-card-${pr.number}`}
                          style={[
                            styles.drawerCard,
                            { borderColor: palette.hairline, backgroundColor: palette.raised },
                          ]}
                        >
                          <Pressable
                            accessibilityRole="link"
                            accessibilityLabel={`Open ${item.displayRef}`}
                            style={styles.drawerCardRow}
                            onPress={() => handleOpenPr(item.safeUrl)}
                          >
                            <View style={styles.promptTitleRow}>
                              <AppSymbol
                                name={pr.state === "merged" ? "gitMerge" : "gitPullRequest"}
                                size={16}
                                color={stateFg}
                              />
                              <Text
                                numberOfLines={1}
                                style={[styles.prChipText, { color: palette.link, flexShrink: 1 }]}
                              >
                                {item.displayRef}
                              </Text>
                            </View>
                            <View style={[styles.badgePill, { backgroundColor: stateBg }]}>
                              <Text style={[styles.monoBadgeText, { color: stateFg }]}>
                                {item.stateLabel}
                              </Text>
                            </View>
                          </Pressable>

                          <View style={styles.actionRow}>
                            {item.checksLabel ? (
                              <View style={[styles.badgePill, { backgroundColor: checksBg }]}>
                                <Text style={[styles.monoBadgeText, { color: checksFg }]}>
                                  {item.checksLabel}
                                </Text>
                              </View>
                            ) : null}
                            <Pressable
                              accessibilityRole="link"
                              style={[
                                styles.secondaryActionButton,
                                { borderColor: palette.border, backgroundColor: palette.canvas },
                              ]}
                              onPress={() => handleOpenPr(item.safeUrl)}
                            >
                              <AppSymbol name="externalLink" size={14} color={palette.ink} />
                              <Text style={[styles.secondaryActionText, { color: palette.ink }]}>
                                Open
                              </Text>
                            </Pressable>
                            {item.isOpen && state.mode === "live_owner" && hostThreadAligned ? (
                              <Pressable
                                accessibilityRole="button"
                                accessibilityState={{ selected: Boolean(pr.watching) }}
                                style={[
                                  styles.secondaryActionButton,
                                  {
                                    borderColor: pr.watching ? palette.accent : palette.border,
                                    backgroundColor: pr.watching
                                      ? palette.accentSurface
                                      : palette.canvas,
                                  },
                                ]}
                                onPress={() => {
                                  void handleTogglePrWatch({ ...pr, safeUrl: item.safeUrl }, !pr.watching);
                                }}
                              >
                                <Text
                                  style={[
                                    styles.secondaryActionText,
                                    { color: pr.watching ? palette.accentInk : palette.ink },
                                  ]}
                                >
                                  {pr.watching ? "Watching" : "Watch"}
                                </Text>
                              </Pressable>
                            ) : null}
                          </View>
                        </View>
                      );
                    })
                  )}

                  {fileModels.length > 0 ? (
                    <View
                      style={[
                        styles.drawerCard,
                        { borderColor: palette.hairline, backgroundColor: palette.raised },
                      ]}
                    >
                      <View style={styles.drawerCardRow}>
                        <View style={styles.promptTitleRow}>
                          <AppSymbol name="diff" size={15} color={palette.secondary} />
                          <Text style={[styles.cardTitle, { color: palette.ink }]}>
                            {`Changed files (${fileModels.length})`}
                          </Text>
                        </View>
                      </View>
                      {fileModels.map((file) => (
                        <Pressable
                          key={file.filePath}
                          accessibilityRole="button"
                          onPress={() => {
                            triggerHaptic("selection");
                            setFocusedDiffFilePath(file.filePath);
                            setActiveTab("diffs");
                          }}
                          style={[
                            styles.fileQuickRow,
                            { borderTopColor: palette.hairline },
                          ]}
                        >
                          <View style={{ flex: 1, minWidth: 0 }}>
                            <Text
                              numberOfLines={1}
                              style={[styles.cardTitle, { color: palette.ink, fontSize: 13 }]}
                            >
                              {file.fileName}
                            </Text>
                            {file.directory ? (
                              <Text
                                numberOfLines={1}
                                style={[styles.metaLabel, { color: palette.muted }]}
                              >
                                {file.directory}
                              </Text>
                            ) : null}
                          </View>
                          <Text style={[styles.monoBadgeText, { color: palette.workingInk }]}>
                            {file.isBinary ? "bin" : `+${file.addedLines}`}
                          </Text>
                          {!file.isBinary ? (
                            <Text style={[styles.monoBadgeText, { color: palette.dangerInk }]}>
                              {`-${file.removedLines}`}
                            </Text>
                          ) : null}
                          <AppSymbol name="chevronRight" size={14} color={palette.muted} />
                        </Pressable>
                      ))}
                    </View>
                  ) : null}
                </>
              );
            })()}
          </View>
        )}
      </ScrollView>

      {/* Sticky Pending Action Dock (Approvals / User Input / E2EE Secrets, immediately reachable) */}
      {isOwnerLane && activeTab === "thread" && pendingCount > 0 ? (
        <View
          testID="agent-pending-prompt-dock"
          style={[
            styles.pendingDock,
            {
              backgroundColor: palette.canvas,
              borderTopColor: palette.hairline,
              maxHeight: pendingDockMaxHeight,
            },
          ]}
        >
          <ScrollView
            style={styles.pendingDockScroll}
            contentContainerStyle={styles.sectionStack}
            keyboardShouldPersistTaps="handled"
          >
            {state.pendingApprovals.map((approval) => (
              <MobileApprovalCard
                key={`${composerDestinationKey}:${approval.requestId}`}
                approval={approval}
                palette={palette}
                disabled={state.mode !== "live_owner" || !hostThreadAligned}
                onRespond={(requestId, decision) => {
                  if (externalTargetThreadId && hostShellStore) {
                    if (
                      !isHostThreadDestinationAligned(
                        hostShellStore.getSnapshot(),
                        externalTargetThreadId,
                      )
                    ) {
                      return Promise.resolve();
                    }
                    return hostShellStore.respondApproval(
                      requestId,
                      decision,
                      externalTargetThreadId,
                    );
                  }
                  if (!store) return Promise.resolve();
                  return store.respondApproval(requestId, decision);
                }}
              />
            ))}

            {state.pendingUserInputs.map((userInput) => (
              <MobileUserInputCard
                key={`${composerDestinationKey}:${userInput.requestId}`}
                userInput={userInput}
                palette={palette}
                disabled={state.mode !== "live_owner" || !hostThreadAligned}
                onRespond={(requestId, answers) => {
                  if (externalTargetThreadId && hostShellStore) {
                    if (
                      !isHostThreadDestinationAligned(
                        hostShellStore.getSnapshot(),
                        externalTargetThreadId,
                      )
                    ) {
                      return Promise.resolve();
                    }
                    return hostShellStore.respondUserInput(
                      requestId,
                      answers,
                      externalTargetThreadId,
                    );
                  }
                  if (!store) return Promise.resolve();
                  return store.respondUserInput(requestId, answers);
                }}
              />
            ))}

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
                    !isHostThreadDestinationAligned(
                      hostShellStore.getSnapshot(),
                      externalTargetThreadId,
                    )
                  ) {
                    return Promise.reject(new Error("Thread switch in progress."));
                  }
                  const secretStore =
                    externalTargetThreadId && hostShellStore
                      ? {
                          respondSecretRequest: (
                            requestId: string,
                            values: Readonly<Record<string, string>>,
                          ) =>
                            hostShellStore.respondSecretRequest(
                              requestId,
                              values,
                              externalTargetThreadId,
                            ),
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
          </ScrollView>
        </View>
      ) : null}

      {/* Inline Thread Handoff Banner */}
      {isOwnerLane && effectiveHandoff.state !== "idle" ? (
        <MobileThreadHandoffBanner
          handoff={effectiveHandoff}
          palette={palette}
          onOpenTarget={onOpenHandoffTarget}
          onDismissFailure={() => {
            setFencedHandoffState((prev) =>
              applyContextFencedHandoffAction(prev, effectiveContextFenceKey, { type: "dismiss" }),
            );
            onDismissHandoffFailure?.();
          }}
        />
      ) : null}

      {/* Rich Native Bottom Composer + ComposerToolbar */}
      <AgentComposer
        destinationKey={composerDestinationKey}
        text={composerText}
        onChangeText={(nextText) =>
          setFencedDraftState((prev) =>
            writeContextFencedDraftText(
              prev,
              effectiveContextFenceKey,
              composerDestinationKey,
              nextText,
            ),
          )
        }
        toolbar={toolbarState}
        activeBranch={activeSwitcherThread?.branch ?? null}
        sending={sending}
        queuedTurns={state.queuedTurns}
        activeRunId={state.activeRunId}
        editingQueueId={editingQueueId}
        editingQueueText={editingQueueText}
        onStartEditQueue={(queueId, currentText) => {
          setEditingQueueId(queueId);
          setEditingQueueText(currentText);
        }}
        onChangeEditQueueText={setEditingQueueText}
        onSaveEditQueue={(queueId) => void handleSaveHostQueuedEdit(queueId)}
        onCancelEditQueue={() => {
          setEditingQueueId(null);
          setEditingQueueText("");
        }}
        onPromoteQueueToSteer={(queueId) => void handlePromoteHostQueued(queueId)}
        onCancelQueuedTurn={(queueId) => void handleCancelHostQueued(queueId)}
        onOpenModelPicker={() => setModelPickerOpen(true)}
        onSendPrimary={() => void handleSendPrimary()}
        onSteer={() => void handleSteer()}
        onInterrupt={() => void handleInterrupt()}
        palette={palette}
      />

      {/* Native 1:Many Host Thread Switcher Sheet */}
      {isOwnerLane && canStartMobileHandoff ? (
        <MobileThreadHandoffSheet
          visible={reconciledHandoffState.sheetOpen}
          contextFenceKey={effectiveContextFenceKey}
          targets={handoffTargets}
          busy={handoffBusy}
          palette={palette}
          onLoadTargetProjects={onLoadHandoffTargetProjects}
          onClose={() =>
            setFencedHandoffState((prev) => ({ ...prev, sheetOpen: false }))
          }
          onConfirm={async (target, targetProjectId) => {
            if (!onRequestThreadHandoff) return;
            const fenceAtStart = contextFenceRef.current;
            const handoffId = `handoff-${Date.now()}`;
            setHandoffBusy(true);
            try {
              await executeMobileThreadHandoff({
                target,
                targetProjectId,
                handoffId,
                fenceAtStart,
                getCurrentFenceKey: () => contextFenceRef.current,
                getCurrentState: () => fencedHandoffRef.current,
                updateState: (updater) => {
                  setFencedHandoffState((prev) => {
                    const next = updater(prev);
                    fencedHandoffRef.current = next;
                    return next;
                  });
                },
                onRequestThreadHandoff,
              });
            } finally {
              if (contextFenceRef.current === fenceAtStart) {
                setHandoffBusy(false);
              }
            }
          }}
        />
      ) : null}

      {showHostThreadSwitcher && hostShellStore ? (
        <Modal
          visible={threadPickerOpen}
          transparent
          animationType="slide"
          onRequestClose={() => setThreadPickerOpen(false)}
        >
          <View style={styles.modalScrim}>
            <Pressable
              style={styles.modalBackdrop}
              onPress={() => setThreadPickerOpen(false)}
            />
            <View
              style={[
                styles.modalSheet,
                { backgroundColor: palette.raised, borderColor: palette.border },
              ]}
            >
              <View style={styles.handleWrap}>
                <View style={[styles.handle, { backgroundColor: palette.border }]} />
              </View>
              <View style={styles.drawerCardRow}>
                <Text style={[styles.sheetTitle, { color: palette.ink }]}>
                  {hostLabel ? `${hostLabel} threads` : "Host threads"}
                </Text>
                <View style={styles.headerTrailing}>
                  <Pressable
                    testID="switcher-open-launch"
                    style={[styles.primaryCompactBtn, { backgroundColor: palette.accent }]}
                    onPress={handleOpenLaunchSheet}
                  >
                    <AppSymbol name="plus" size={13} color={palette.onAccent} />
                    <Text style={[styles.primaryCompactText, { color: palette.onAccent }]}>
                      Launch
                    </Text>
                  </Pressable>
                  <Pressable
                    style={[styles.closeCircleBtn, { backgroundColor: palette.subtle }]}
                    onPress={() => setThreadPickerOpen(false)}
                  >
                    <AppSymbol name="close" size={14} color={palette.ink} />
                  </Pressable>
                </View>
              </View>

              <ScrollView contentContainerStyle={styles.sectionStack}>
                <Pressable
                  style={[
                    styles.drawerCard,
                    {
                      borderColor: !viewingExternalHostThread ? palette.accent : palette.hairline,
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
                        {
                          backgroundColor: statusDotColor(
                            bindingState.mode,
                            bindingState.runState,
                            palette,
                          ),
                        },
                      ]}
                    />
                    <Text numberOfLines={1} style={[styles.cardTitle, { color: palette.ink, flex: 1 }]}>
                      {inboxThreadId
                        ? (switcherThreads.find((t) => t.threadId === inboxThreadId)?.title ??
                            baseTitle)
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
                    const isSelected =
                      viewingExternalHostThread && selectedHostThreadId === thread.threadId;
                    const rowPres = resolveMobileThreadRowPresentation(threadRowPrefs, {
                      hasBranch: Boolean(thread.branch),
                      hasStatus: true,
                      hasTimestamp: Boolean(thread.updatedAt),
                    });
                    const badge = rowPres.showBranchBadge
                      ? (thread.branch ?? formatMobileHostThreadKindBadge(thread.kind))
                      : null;
                    return (
                      <Pressable
                        key={thread.threadId}
                        testID={`switcher-thread-row-${thread.threadId}`}
                        style={[
                          styles.drawerCard,
                          {
                            borderColor: isSelected ? palette.accent : palette.hairline,
                            backgroundColor: isSelected ? palette.selected : palette.canvas,
                            minHeight: rowPres.minHeight,
                            paddingVertical: rowPres.paddingVertical,
                          },
                        ]}
                        onPress={() => {
                          void handleSelectHostThread(thread.threadId);
                        }}
                      >
                        <View style={styles.drawerCardRow}>
                          {rowPres.showStatusBadge ? (
                            <View
                              testID={`switcher-thread-status-${thread.threadId}`}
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
                          ) : null}
                          <Text
                            numberOfLines={1}
                            style={[
                              styles.cardTitle,
                              { color: palette.ink, flex: 1, fontFamily: textFontFamily },
                            ]}
                          >
                            {thread.title}
                          </Text>
                          {badge ? (
                            <View
                              testID={`switcher-thread-branch-${thread.threadId}`}
                              style={[styles.badgePill, { backgroundColor: palette.subtle }]}
                            >
                              <Text
                                style={[
                                  styles.monoBadgeText,
                                  { color: palette.muted, fontFamily: monoFontFamily },
                                ]}
                              >
                                {badge}
                              </Text>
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
                    {canStartMobileHandoff ? (
                      <Pressable
                        testID="mobile-thread-open-handoff"
                        disabled={threadActionBusy}
                        style={[styles.smallCancelButton, { borderColor: palette.border }]}
                        onPress={() => {
                          setThreadPickerOpen(false);
                          setFencedHandoffState((prev) => ({ ...prev, sheetOpen: true }));
                        }}
                      >
                        <Text style={[styles.smallCancelText, { color: palette.ink }]}>Move</Text>
                      </Pressable>
                    ) : null}
                    {viewingExternalHostThread ? (
                      <Pressable
                        disabled={threadActionBusy}
                        style={[styles.smallCancelButton, { borderColor: palette.border }]}
                        onPress={() => void handleOrganizeActiveThread("archive")}
                      >
                        <Text style={[styles.smallCancelText, { color: palette.dangerInk }]}>
                          Archive
                        </Text>
                      </Pressable>
                    ) : null}
                  </View>
                ) : null}
              </ScrollView>
            </View>
          </View>
        </Modal>
      ) : null}

      {/* Remote Project & Worktree Launch Sheet */}
      {showHostThreadSwitcher && hostShellStore ? (
        <LaunchHostThreadSheet
          visible={launchSheetOpen}
          hostShellStore={hostShellStore}
          contextFenceKey={effectiveContextFenceKey}
          hostLabel={hostLabel}
          initialProjectId={launchTargetProjectId}
          initialModelSelection={state.modelSelection}
          palette={palette}
          onClose={() => setLaunchSheetOpen(false)}
          onLaunched={(result) => void handleLaunchedThread(result)}
        />
      ) : null}

      {/* Provider / Model / Runtime Mode Picker Sheet */}
      {isOwnerLane ? (
        <Modal
          visible={modelPickerOpen}
          transparent
          animationType="slide"
          onRequestClose={() => setModelPickerOpen(false)}
        >
          <View style={styles.modalScrim}>
            <Pressable
              style={styles.modalBackdrop}
              onPress={() => setModelPickerOpen(false)}
            />
            <View
              testID="model-picker-sheet"
              style={[
                styles.modalSheet,
                { backgroundColor: palette.raised, borderColor: palette.border },
              ]}
            >
              <View style={styles.handleWrap}>
                <View style={[styles.handle, { backgroundColor: palette.border }]} />
              </View>
              <View style={styles.drawerCardRow}>
                <Text style={[styles.sheetTitle, { color: palette.ink }]}>Model & Mode</Text>
                <Pressable
                  style={[styles.closeCircleBtn, { backgroundColor: palette.subtle }]}
                  onPress={() => setModelPickerOpen(false)}
                >
                  <AppSymbol name="close" size={14} color={palette.ink} />
                </Pressable>
              </View>

              <ScrollView contentContainerStyle={styles.sectionStack} keyboardShouldPersistTaps="handled">
                <MobileModelPicker
                  choices={modelChoices}
                  activeSelection={state.modelSelection}
                  palette={palette}
                  testIDPrefix="model-picker"
                  onSelectModel={({ provider, model }) => {
                    void handleSwitchModel({ provider, model });
                  }}
                />

                {modelChoices.runtimeModes.length > 0 ? (
                  <View style={styles.sectionStack}>
                    <Text
                      style={[
                        styles.fieldLabel,
                        { color: palette.muted, fontFamily: textFontFamily },
                      ]}
                    >
                      Runtime Mode
                    </Text>
                    <View style={styles.optionWrap}>
                      {modelChoices.runtimeModes.map((mode) => {
                        const selected = state.modelSelection?.runtimeMode === mode;
                        return (
                          <Pressable
                            key={mode}
                            testID={`runtime-mode-option-${mode}`}
                            style={[
                              styles.optionChip,
                              {
                                borderColor: selected ? palette.accent : palette.border,
                                backgroundColor: selected ? palette.accentSurface : palette.canvas,
                              },
                            ]}
                            onPress={() => {
                              void handleSwitchModel({ runtimeMode: mode });
                            }}
                          >
                            <Text
                              style={[
                                styles.optionChipText,
                                {
                                  color: selected ? palette.accentInk : palette.ink,
                                  fontFamily: monoFontFamily,
                                },
                              ]}
                            >
                              {formatRuntimeModeShortLabel(mode)}
                            </Text>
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
    gap: 8,
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  iconPillButton: {
    minHeight: 36,
    paddingHorizontal: 10,
    borderRadius: 9,
    borderWidth: StyleSheet.hairlineWidth,
    flexDirection: "row",
    alignItems: "center",
    gap: 4,
  },
  backButtonText: { fontSize: 13.5, fontWeight: "600" },
  titleBlock: { flex: 1, minWidth: 0, gap: 1 },
  threadTitle: { fontSize: 15.5, fontWeight: "700" },
  statusSubRow: { flexDirection: "row", alignItems: "center", gap: 5 },
  statusSubText: { fontSize: 11.5, fontWeight: "500" },
  statusDot: { width: 7, height: 7, borderRadius: 3.5 },
  headerTrailing: { flexDirection: "row", alignItems: "center", gap: 6 },
  headerActionBtn: {
    minHeight: 34,
    paddingHorizontal: 9,
    borderRadius: 9,
    borderWidth: StyleSheet.hairlineWidth,
    flexDirection: "row",
    alignItems: "center",
    gap: 4,
  },
  headerActionText: { fontSize: 12.5, fontWeight: "600" },
  launchIconBtn: {
    width: 34,
    height: 34,
    borderRadius: 9,
    borderWidth: StyleSheet.hairlineWidth,
    alignItems: "center",
    justifyContent: "center",
  },
  calmBanner: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    paddingHorizontal: 14,
    paddingVertical: 7,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  calmBannerText: { fontSize: 12.5, fontWeight: "500" },
  offlineBanner: {
    paddingHorizontal: 12,
    paddingVertical: 10,
    gap: 8,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  offlineBannerHeader: {
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
  },
  offlineBannerTitle: { fontSize: 13, fontWeight: "600" },
  segmentedBar: {
    flexDirection: "row",
    gap: 4,
    paddingHorizontal: 12,
    paddingVertical: 7,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  segmentTab: {
    minHeight: 32,
    paddingHorizontal: 10,
    borderRadius: 8,
    borderWidth: StyleSheet.hairlineWidth,
    justifyContent: "center",
  },
  segmentTabText: { fontSize: 12.5, fontWeight: "600" },
  errorBanner: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  bodyScroll: { flex: 1 },
  bodyContent: { padding: 12, paddingBottom: 20, gap: 10 },
  pendingDock: {
    borderTopWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 12,
    paddingVertical: 10,
  },
  pendingDockScroll: {
    maxHeight: 240,
  },
  sectionStack: { gap: 10 },
  prChipRow: { flexDirection: "row", flexWrap: "wrap", gap: 6 },
  prChip: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 9,
    borderWidth: StyleSheet.hairlineWidth,
  },
  prChipText: { fontSize: 12.5, fontWeight: "600", fontFamily: MONO_FONT },
  messageCard: {
    padding: 12,
    borderRadius: 13,
    borderWidth: StyleSheet.hairlineWidth,
    gap: 5,
  },
  ownerMessageCard: {
    marginLeft: 18,
  },
  agentMessageCard: {
    marginRight: 8,
  },
  messageHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
  },
  roleLabel: { fontSize: 11.5, fontWeight: "700", letterSpacing: 0.2 },
  bodyText: { fontSize: 15, lineHeight: 21.5 },
  streamingRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    paddingHorizontal: 12,
    paddingVertical: 9,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
  },
  streamingText: { fontSize: 13, fontWeight: "600" },
  diffBannerCard: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 12,
    paddingVertical: 11,
    borderRadius: 12,
    borderWidth: StyleSheet.hairlineWidth,
  },
  diffBannerRight: {
    flexDirection: "row",
    alignItems: "center",
    gap: 7,
  },
  loadHistoryButton: {
    alignSelf: "center",
    minHeight: 34,
    paddingHorizontal: 14,
    borderRadius: 999,
    borderWidth: StyleSheet.hairlineWidth,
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
    borderWidth: StyleSheet.hairlineWidth,
  },
  queuedText: { flex: 1, fontSize: 14 },
  smallCancelButton: {
    minHeight: 34,
    paddingHorizontal: 10,
    borderRadius: 8,
    borderWidth: StyleSheet.hairlineWidth,
    justifyContent: "center",
  },
  smallCancelText: { fontSize: 12.5, fontWeight: "600" },
  promptCard: {
    padding: 13,
    borderRadius: 13,
    borderWidth: StyleSheet.hairlineWidth,
    gap: 10,
  },
  promptTitleRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    flexShrink: 1,
  },
  promptLabel: { fontSize: 13, fontWeight: "700" },
  cardHeaderRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    flexWrap: "wrap",
    gap: 8,
  },
  cardTitle: { fontSize: 14.5, fontWeight: "600" },
  badgePill: {
    paddingHorizontal: 8,
    paddingVertical: 3,
    borderRadius: 6,
  },
  monoBadgeText: { fontSize: 11.5, fontWeight: "600", fontFamily: MONO_FONT },
  metaLabel: { fontSize: 12 },
  errorLine: { fontSize: 13, fontWeight: "500", flex: 1 },
  actionRow: { flexDirection: "row", flexWrap: "wrap", gap: 8 },
  primaryActionButton: {
    flexDirection: "row",
    gap: 6,
    minHeight: 44,
    paddingHorizontal: 16,
    borderRadius: 10,
    alignItems: "center",
    justifyContent: "center",
  },
  primaryActionText: { fontSize: 14, fontWeight: "700" },
  secondaryActionButton: {
    flexDirection: "row",
    gap: 6,
    minHeight: 44,
    paddingHorizontal: 14,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
    alignItems: "center",
    justifyContent: "center",
  },
  secondaryActionText: { fontSize: 14, fontWeight: "600" },
  optionWrap: { flexDirection: "row", flexWrap: "wrap", gap: 8 },
  optionChip: {
    minHeight: 38,
    paddingHorizontal: 12,
    borderRadius: 9,
    borderWidth: StyleSheet.hairlineWidth,
    justifyContent: "center",
  },
  optionChipText: { fontSize: 13.5, fontWeight: "600" },
  inlineInputRow: { flexDirection: "row", alignItems: "center", gap: 8 },
  inlineTextInput: {
    flex: 1,
    minHeight: 42,
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
    fontSize: 15,
  },
  secretFieldBlock: { gap: 4 },
  fieldLabel: { fontSize: 12, fontWeight: "600" },
  drawerCard: { padding: 12, borderRadius: 11, borderWidth: StyleSheet.hairlineWidth, gap: 8 },
  drawerCardRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  fileQuickRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    minHeight: 44,
    paddingTop: 8,
    marginTop: 2,
    borderTopWidth: StyleSheet.hairlineWidth,
  },
  modalScrim: {
    flex: 1,
    backgroundColor: "rgba(0,0,0,0.55)",
    justifyContent: "flex-end",
  },
  modalBackdrop: { flex: 1 },
  modalSheet: {
    maxHeight: "74%",
    paddingHorizontal: 16,
    paddingBottom: 28,
    borderTopLeftRadius: 20,
    borderTopRightRadius: 20,
    borderTopWidth: StyleSheet.hairlineWidth,
    gap: 12,
  },
  handleWrap: { alignItems: "center", paddingTop: 10 },
  handle: { width: 36, height: 4, borderRadius: 2 },
  sheetTitle: { fontSize: 17, fontWeight: "700" },
  primaryCompactBtn: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
    minHeight: 32,
    paddingHorizontal: 11,
    borderRadius: 9,
  },
  primaryCompactText: { fontSize: 12.5, fontWeight: "700" },
  closeCircleBtn: {
    width: 32,
    height: 32,
    borderRadius: 16,
    alignItems: "center",
    justifyContent: "center",
  },
});

export default MobileAgentThreadView;
