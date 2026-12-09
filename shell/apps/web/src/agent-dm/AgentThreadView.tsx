import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  CheckCircle2Icon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  EllipsisIcon,
  GitBranchIcon,
  Loader2Icon,
  PanelRightIcon,
  PlusIcon,
  TerminalSquareIcon,
  WifiOffIcon,
  WrenchIcon,
  XCircleIcon,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
  type ReactNode,
} from "react";
import type {
  AgentSeatRecord,
  BrainTopicSummary,
  LocalExecutionPort,
  PinnedAccountContext,
} from "../../../../packages/contracts/src/index.ts";
import {
  SessionClientError,
  appendScopedComposerStagedImage,
  canCommitPostActionNavigation,
  clearScopedComposerDraft,
  createEmptyHostComposerDraftMap,
  getScopedComposerDraft,
  isHostThreadDestinationAligned,
  removeScopedComposerStagedImage,
  resolveAgentComposerDestinationKey,
  setScopedComposerDraftText,
  type AgentThreadStore,
  type HostComposerDraftMap,
  type HostDeviceDescriptor,
  type HostDeviceShellStore,
  type HostDeviceShellStoreState,
  type HostThreadNavigationToken,
  type RuntimeMode,
  type TurnItem,
} from "../../../../packages/session-client/src/index.ts";
import {
  IDLE_THREAD_HANDOFF_STATE,
  reduceThreadHandoffClientState,
  threadCanStartHandoff,
  threadHandoffClosesComposer,
  threadHandoffSendBlockReason,
  type McpAppFramePolicy,
  type McpSignInNoticeView,
  type ThreadHandoffClientState,
} from "../../../../packages/upstream-orchestration/src/index.ts";
import { McpAppFrame } from "../mcp/McpAppFrame.tsx";
import { McpSignInCard } from "../mcp/McpSignInCard.tsx";
import {
  Avatar,
  Button,
  Input,
  Menu,
  MenuItem,
  MenuPopup,
  MenuTrigger,
  StatusPill,
} from "../kit/index.ts";
import { Markdown } from "../chat/Markdown.tsx";
import type { MarkdownContext } from "../chat/markdown-pipeline.ts";
import { clockTime } from "../chat/timeline-model.ts";
import { boundComposerMutations } from "./native/bound-composer-mutations.ts";
import { useBoundComposer } from "./native/use-bound-composer.ts";
import { BoundThreadFailureNotice } from "./native/BoundThreadFailureNotice.tsx";
import { AgentComposer, type StagedOwnerDmImage } from "./AgentComposer.tsx";
import { ThreadTimeline } from "./native/ThreadTimeline.tsx";
import { ThreadDetailsPanel } from "./native/ThreadDetailsPanel.tsx";
import type { DesktopDeviceBridgePort } from "./DevicePanel.tsx";
import { InspectorPane } from "./InspectorPane.tsx";
import type { DesktopPreviewBridgePort } from "./PreviewPanel.tsx";
import { LaunchHostThreadDialog } from "./LaunchHostThreadDialog.tsx";
import { AgentHostBadge } from "./AgentHostBadge.tsx";
import { ThreadHandoffBanner } from "./ThreadHandoffBanner.tsx";
import { ThreadHandoffDialog } from "./ThreadHandoffDialog.tsx";
import {
  createThreadHandoffId,
  selectHandoffTargetHosts,
  type AgentHostLocation,
  type HandoffTargetHostOption,
  type ThreadHandoffCompletion,
  type ThreadHandoffStartRequest,
} from "./thread-handoff-model.ts";
import { ThreadTerminalDrawer, canUseLocalThreadTerminal } from "./ThreadTerminalDrawer.tsx";
import {
  ApprovalRequestCard,
  SecretRequestCard,
  UserInputRequestCard,
} from "./RequestCards.tsx";
import {
  canSendLiveOwnerAction,
  drainClientOfflineQueue,
  extractAgentThreadDetails,
  formatHostThreadKindBadge,
  formatProviderDisplayName,
  mergeOfflineQueuedTurns,
  projectToolActivitiesToWorkLog,
  readAgentInspectorTab,
  resolveAgentThreadPresentation,
  resolveHostDevicePresence,
  resolveHostSwitcherListStatus,
  sanitizeDisplayText,
  selectHostSwitcherThreads,
  selectRetryableOwnerTurnText,
  writeAgentInspectorTab,
  type AgentInspectorTab,
  type ClientQueuedOwnerTurn,
  type TurnWorkItem,
} from "./model.ts";

const NOOP_SUBSCRIBE = (_listener: () => void): (() => void) => () => {};
const GET_NULL_HOST_SHELL = (): HostDeviceShellStoreState | null => null;

export interface AgentThreadViewProps {
  readonly store: AgentThreadStore;
  readonly hostShellStore?: HostDeviceShellStore | null;
  readonly agent: AgentSeatRecord;
  readonly device: HostDeviceDescriptor | null;
  readonly hostSasFingerprint: string | null;
  /** False once local ControlKeyStore confirms this browser/desktop has no enrolled control key. */
  readonly hasLocalControlKey?: boolean;
  /** Navigates directly to Host & Control Key pairing in Settings. */
  readonly onOpenPairing?: (() => void) | null;
  /** Opens Settings at the workspace connector an MCP failure names. */
  readonly onOpenConnector?: ((serverName: string) => void) | null;
  readonly brainTopics: readonly BrainTopicSummary[];
  readonly onOpenBrainTopic: (topic: string) => void;
  /** Optional host thread ID requested by global navigation (e.g. AgentsView host threads/schedules). */
  readonly requestedHostThreadId?: string | null;
  readonly onConsumeRequestedHostThread?: (() => void) | null;
  /** Optional local Desktop execution port for the embedded thread terminal drawer. */
  readonly localExecution?: LocalExecutionPort | null;
  readonly localHostDeviceId?: string | null;
  readonly workspaceId?: string | null;
  readonly pinContext?: (() => PinnedAccountContext | null) | null;
  /** Optional owner host directory devices for "Continue on another machine" handoff. */
  readonly peerDevices?: readonly HostDeviceDescriptor[];
  readonly pinnedHostFingerprints?: Readonly<Record<string, string>>;
  readonly viewerUserId?: string | null;
  readonly hostShellStatesByDeviceId?: Readonly<Record<string, HostDeviceShellStoreState | null | undefined>>;
  readonly onHandoffThread?: ((request: ThreadHandoffStartRequest) => Promise<ThreadHandoffCompletion>) | null;
  readonly onOpenHandedOffThread?: ((target: { readonly deviceId: string; readonly threadId: string }) => void | Promise<void>) | null;
  /** Monotonic nonce incremented by the stage header host badge to open the move dialog. */
  readonly openHandoffRequestNonce?: number;
  /** Optional pending MCP connector OAuth sign-in notices triggered during this thread. */
  readonly mcpSignInNotices?: readonly McpSignInNoticeView[];
  readonly onLaunchMcpSignIn?: ((notice: McpSignInNoticeView) => void | Promise<void>) | null;
  readonly onDismissMcpSignIn?: ((noticeId: string) => void) | null;
  /** Optional sandboxed MCP Apps attached to this thread. */
  readonly mcpApps?: readonly {
    readonly frameSessionId: string;
    readonly connectorId: string;
    readonly connectorLabel: string;
    readonly html: string;
    readonly policy?: McpAppFramePolicy;
  }[];
  readonly onApprovedMcpAppToolCall?: ((input: {
    readonly frameSessionId: string;
    readonly connectorId: string;
    readonly toolName: string;
    readonly arguments: Record<string, unknown>;
  }) => Promise<{ readonly content: readonly { readonly type: "text"; readonly text: string }[]; readonly isError?: boolean }>) | null;
  /** Rendered cleanly without owner-only controls whenever `mode === "async_fallback"`. */
  readonly asyncFallback: ReactNode;
}

function WorkLogBlock({
  items,
  canLoadDetail,
  onLoadTurnItem,
}: {
  readonly items: readonly TurnWorkItem[];
  readonly canLoadDetail: boolean;
  readonly onLoadTurnItem: (activityId: string) => Promise<void>;
}) {
  const runningCount = items.filter((item) => item.status === "running").length;
  const [userToggled, setUserToggled] = useState<boolean | null>(null);
  const [expandedIds, setExpandedIds] = useState<Readonly<Record<string, boolean>>>({});
  const [loadingId, setLoadingId] = useState<string | null>(null);
  const [loadErrorById, setLoadErrorById] = useState<Readonly<Record<string, string>>>({});
  const open = userToggled ?? runningCount > 0;

  if (items.length === 0) return null;

  const toggleRow = (activityId: string) => {
    setExpandedIds((prev) => ({ ...prev, [activityId]: !prev[activityId] }));
  };

  const handleLoadFull = async (activityId: string) => {
    if (!canLoadDetail || loadingId) return;
    setLoadingId(activityId);
    setLoadErrorById((prev) => {
      if (!(activityId in prev)) return prev;
      const next = { ...prev };
      delete next[activityId];
      return next;
    });
    try {
      await onLoadTurnItem(activityId);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Could not load output.";
      setLoadErrorById((prev) => ({ ...prev, [activityId]: sanitizeDisplayText(msg) }));
    } finally {
      setLoadingId((prev) => (prev === activityId ? null : prev));
    }
  };

  return (
    <section data-slot="agent-worklog" data-open={open ? "" : undefined} aria-label="Work log">
      <button
        type="button"
        data-slot="agent-worklog-toggle"
        aria-expanded={open}
        onClick={() => setUserToggled(!open)}
      >
        {open ? (
          <ChevronDownIcon className="size-3.5 text-ink-muted" aria-hidden="true" />
        ) : (
          <ChevronRightIcon className="size-3.5 text-ink-muted" aria-hidden="true" />
        )}
        <WrenchIcon className="size-3.5 text-ink-muted" aria-hidden="true" />
        <span>
          {runningCount > 0 ? `${runningCount} running` : `${items.length} tool ${items.length === 1 ? "call" : "calls"}`}
        </span>
      </button>

      {open ? (
        <ul data-slot="agent-worklog-list">
          {items.map((item) => {
            const isExpanded = item.expandable && Boolean(expandedIds[item.activityId]);
            const bodyText = item.output ?? item.detail;
            const isLoadingItem = loadingId === item.activityId;
            const loadError = loadErrorById[item.activityId] ?? null;

            const statusIcon =
              item.status === "running" ? (
                <Loader2Icon className="size-3.5 shrink-0 animate-spin text-working" aria-hidden="true" />
              ) : item.status === "completed" ? (
                <CheckCircle2Icon className="size-3.5 shrink-0 text-working" aria-hidden="true" />
              ) : (
                <XCircleIcon className="size-3.5 shrink-0 text-needs-you" aria-hidden="true" />
              );

            const rowHeaderContent = (
              <>
                {item.expandable ? (
                  isExpanded ? (
                    <ChevronDownIcon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
                  ) : (
                    <ChevronRightIcon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
                  )
                ) : null}
                {statusIcon}
                <span data-slot="agent-worklog-kind">{item.label}</span>
                {item.summary ? (
                  <span data-slot="agent-worklog-summary" title={item.summary}>
                    {item.summary}
                  </span>
                ) : null}
                {item.exitCode !== null ? (
                  <span
                    data-slot="agent-worklog-exit"
                    data-exit-ok={item.exitCode === 0 ? "true" : "false"}
                  >
                    exit {item.exitCode}
                  </span>
                ) : null}
              </>
            );

            return (
              <li
                key={item.activityId}
                data-slot="agent-worklog-row"
                data-tool-status={item.status}
                data-expandable={item.expandable ? "" : undefined}
                data-expanded={isExpanded ? "" : undefined}
              >
                {item.expandable ? (
                  <button
                    type="button"
                    data-slot="agent-worklog-row-trigger"
                    aria-expanded={isExpanded}
                    onClick={() => toggleRow(item.activityId)}
                  >
                    {rowHeaderContent}
                  </button>
                ) : (
                  <div data-slot="agent-worklog-row-head">{rowHeaderContent}</div>
                )}

                {isExpanded ? (
                  <div data-slot="agent-worklog-detail">
                    {item.command ? (
                      <div data-slot="agent-worklog-cmd">$ {item.command}</div>
                    ) : null}
                    {bodyText ? (
                      <pre data-slot="agent-worklog-output">{bodyText}</pre>
                    ) : null}
                    {item.bodyTruncated ? (
                      <div data-slot="agent-worklog-detail-actions">
                        <Button
                          tone="quiet"
                          size="xs"
                          type="button"
                          disabled={!canLoadDetail || isLoadingItem}
                          data-load-turn-item={item.activityId}
                          onClick={() => void handleLoadFull(item.activityId)}
                        >
                          {isLoadingItem ? "Loading…" : "Load full output"}
                        </Button>
                      </div>
                    ) : null}
                    {loadError ? (
                      <p role="alert" data-slot="agent-request-error">
                        {loadError}
                      </p>
                    ) : null}
                  </div>
                ) : null}
              </li>
            );
          })}
        </ul>
      ) : null}
    </section>
  );
}

function TranscriptTurnRow({
  item,
  agent,
  markdownContext,
  onOpenBrainTopic,
}: {
  readonly item: TurnItem;
  readonly agent: AgentSeatRecord;
  readonly markdownContext: MarkdownContext;
  readonly onOpenBrainTopic: (topic: string) => void;
}) {
  const senderLabel =
    item.role === "agent"
      ? agent.name
      : item.role === "owner"
        ? "You"
        : item.role === "teammate"
          ? "Teammate"
          : "System";

  return (
    <article data-slot="agent-turn" data-turn-role={item.role} data-item-id={item.itemId}>
      <div data-slot="agent-turn-avatar">
        <Avatar
          id={item.role === "agent" ? agent.principalId : item.role}
          name={senderLabel}
          size="sm"
          shape={item.role === "agent" ? "tile" : "round"}
        />
      </div>
      <div data-slot="agent-turn-content">
        <header data-slot="agent-turn-head">
          <span data-slot="agent-turn-sender">{senderLabel}</span>
          <time dateTime={item.createdAt} data-slot="agent-turn-time">
            {clockTime(item.createdAt)}
          </time>
        </header>
        <Markdown
          text={item.text}
          context={markdownContext}
          mentions={null}
          onOpenTopic={onOpenBrainTopic}
        />
      </div>
    </article>
  );
}

/**
 * Owner-only literal bidirectional Agent DM view backed by `@commonswarm/session-client`'s
 * `AgentThreadStore`.
 *
 * Truthful mode handling:
 * - `live_owner`: live streaming transcript, work log, inline approvals/questions/E2EE secrets,
 *   full owner composer, and 3rd-column resizable `#836` `<DetailPane>` inspector.
 * - `offline_bound`: explicit host-offline banner with cancellable queued turns drained FIFO on
 *   reconnect without duplicating `command_id`.
 * - `async_fallback`: renders `asyncFallback` (`<ChatView>`) immediately with zero owner controls.
 */
export function AgentThreadView({
  store,
  hostShellStore = null,
  agent,
  device,
  hostSasFingerprint,
  hasLocalControlKey = true,
  onOpenPairing = null,
  onOpenConnector = null,
  brainTopics,
  onOpenBrainTopic,
  requestedHostThreadId = null,
  onConsumeRequestedHostThread = null,
  localExecution = null,
  localHostDeviceId = null,
  workspaceId = null,
  pinContext = null,
  peerDevices = [],
  pinnedHostFingerprints,
  viewerUserId = null,
  hostShellStatesByDeviceId,
  onHandoffThread = null,
  onOpenHandedOffThread = null,
  openHandoffRequestNonce = 0,
  mcpSignInNotices = [],
  onLaunchMcpSignIn = null,
  onDismissMcpSignIn = null,
  mcpApps = [],
  onApprovedMcpAppToolCall = null,
  asyncFallback,
}: AgentThreadViewProps) {
  const bindingState = useSyncExternalStore(store.subscribe, store.getSnapshot);
  const hostShellState = useSyncExternalStore(
    hostShellStore ? hostShellStore.subscribe : NOOP_SUBSCRIBE,
    hostShellStore ? hostShellStore.getSnapshot : GET_NULL_HOST_SHELL,
  );
  const [selectedHostThreadId, setSelectedHostThreadId] = useState<string | null>(null);
  const [parentThreadStack, setParentThreadStack] = useState<readonly (string | null)[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [switcherOpen, setSwitcherOpen] = useState(false);
  const [launchDialogOpen, setLaunchDialogOpen] = useState(false);
  const [handoffDialogOpen, setHandoffDialogOpen] = useState(false);
  const [handoffState, setHandoffState] = useState<ThreadHandoffClientState>(IDLE_THREAD_HANDOFF_STATE);
  const [handoffDialogError, setHandoffDialogError] = useState<string | null>(null);
  const [handoffWarning, setHandoffWarning] = useState<string | null>(null);
  const [renamingThread, setRenamingThread] = useState(false);
  const [renameDraft, setRenameDraft] = useState("");
  const [threadActionBusy, setThreadActionBusy] = useState(false);
  const [threadActionError, setThreadActionError] = useState<string | null>(null);
  const [retryingFailedTurn, setRetryingFailedTurn] = useState(false);
  const [scopedDrafts, setScopedDrafts] = useState<HostComposerDraftMap<StagedOwnerDmImage>>(
    createEmptyHostComposerDraftMap,
  );
  const switcherRef = useRef<HTMLDivElement>(null);
  const [checkpointSelection, setCheckpointSelection] = useState<{ threadId: string; ordinal?: number }>();
  const [inspectorOpen, setInspectorOpen] = useState<boolean>(() =>
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(min-width: 900px)").matches
      : true,
  );
  const [terminalOpen, setTerminalOpen] = useState(false);
  const [inspectorTab, setInspectorTab] = useState<AgentInspectorTab>(() => readAgentInspectorTab());
  const selectInspectorTab = useCallback((next: AgentInspectorTab) => {
    setInspectorTab(next);
    writeAgentInspectorTab(next);
    setInspectorOpen(true);
  }, []);
  const [clientOfflineQueue, setClientOfflineQueue] = useState<readonly ClientQueuedOwnerTurn[]>([]);
  const clientOfflineQueueRef = useRef<readonly ClientQueuedOwnerTurn[]>(clientOfflineQueue);
  clientOfflineQueueRef.current = clientOfflineQueue;
  const drainingRef = useRef(false);
  const scrollerRef = useRef<HTMLDivElement>(null);
  const followingRef = useRef(true);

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
  const composerDestinationKey = resolveAgentComposerDestinationKey({
    bindingId: bindingState.binding?.bindingId ?? null,
    principalId: agent.principalId,
    deviceId: (device ?? bindingState.device)?.deviceId ?? null,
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
  const launchNavTokenRef = useRef<HostThreadNavigationToken | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const readNavToken = useCallback(
    (): HostThreadNavigationToken & { readonly mounted: boolean } => ({
      mounted: mountedRef.current,
      storeRef: storeRef.current,
      hostShellStoreRef: hostShellStoreRef.current,
      destinationKey: activeDestKeyRef.current,
      selectionGen: selectionGenRef.current,
      hostSelectionGen: hostShellStoreRef.current?.getSelectionGeneration(),
    }),
    [],
  );
  const activeDraft = getScopedComposerDraft(scopedDrafts, composerDestinationKey);
  const hostThreadAligned = isHostThreadDestinationAligned(hostShellState, externalTargetThreadId);
  const state = useMemo(
    () =>
      viewingExternalHostThread && hostShellStore && hostShellState
        ? hostShellStore.toAgentThreadStateView(bindingState.binding, externalTargetThreadId)
        : bindingState,
    [viewingExternalHostThread, hostShellStore, hostShellState, bindingState, externalTargetThreadId],
  );

  const switcherThreads = useMemo(
    () => selectHostSwitcherThreads(hostShellState?.threads ?? [], inboxThreadId),
    [hostShellState?.threads, inboxThreadId],
  );
  const switcherListStatus = resolveHostSwitcherListStatus(hostShellState);
  const activeSwitcherThread = useMemo(() => {
    const targetId = viewingExternalHostThread ? selectedHostThreadId : inboxThreadId;
    if (!targetId) return null;
    return switcherThreads.find((t) => t.threadId === targetId) ?? null;
  }, [viewingExternalHostThread, selectedHostThreadId, inboxThreadId, switcherThreads]);

  const currentModel = state.modelSelection ?? activeSwitcherThread?.modelSelection ?? null;
  const threadHostDeviceId =
    (device ?? state.device)?.deviceId ?? bindingState.binding?.deviceId ?? null;
  const canUseLocalTerminal = Boolean(
    localExecution &&
      pinContext &&
      canUseLocalThreadTerminal({
        supportsTerminal: localExecution.getCapabilities().supportsTerminal,
        workspaceId,
        localHostDeviceId,
        threadHostDeviceId,
      }),
  );

  useEffect(() => {
    if (!canUseLocalTerminal) {
      setTerminalOpen(false);
    }
  }, [canUseLocalTerminal]);
  const isLive = hostThreadAligned && canSendLiveOwnerAction(state);
  const nativeEnabled = isLive && !viewingExternalHostThread && bindingState.nativeThreadSessionAvailable === true;
  const native = useBoundComposer(store, nativeEnabled);
  const bound = useMemo(() => boundComposerMutations(store, native.actions, (text, opts) => {
    const commandId =
      typeof globalThis.crypto?.randomUUID === "function"
        ? globalThis.crypto.randomUUID()
        : `offline-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    setClientOfflineQueue((prev) => [
      ...prev,
      {
        commandId,
        text,
        ...(opts?.runtimeMode ? { runtimeMode: opts.runtimeMode } : {}),
        ...(opts?.attachments ? { attachments: opts.attachments } : {}),
        queuedAt: new Date().toISOString(),
        cancellable: true,
      },
    ]);
  }), [store, native.actions]);
  const legacyComposer = viewingExternalHostThread || bindingState.nativeThreadSessionAvailable === false;
  const isOfflineBound = hostThreadAligned && state.mode === "offline_bound";
  const presentation = resolveAgentThreadPresentation({
    bindingState,
    hasHostShellStore: hostShellStore !== null,
    viewingExternalHostThread,
  });

  // Clear local client-queued turns, scoped drafts/staged images & external host thread selection
  // whenever the bound store or host shell store changes.
  useEffect(() => {
    selectionGenRef.current += 1;
    launchNavTokenRef.current = null;
    setClientOfflineQueue([]);
    drainingRef.current = false;
    setSelectedHostThreadId(null);
    setParentThreadStack([]);
    setLoadingHistory(false);
    setHistoryError(null);
    setSwitcherOpen(false);
    setLaunchDialogOpen(false);
    setScopedDrafts(createEmptyHostComposerDraftMap());
  }, [store, hostShellStore]);

  useEffect(() => {
    setLoadingHistory(false);
    setHistoryError(null);
    setRenamingThread(false);
    setRenameDraft("");
    setThreadActionError(null);
  }, [composerDestinationKey]);

  // Close thread switcher popover on outside click or Escape.
  useEffect(() => {
    if (!switcherOpen) return;
    const onPointerDown = (event: MouseEvent) => {
      if (switcherRef.current && !switcherRef.current.contains(event.target as Node)) {
        setSwitcherOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setSwitcherOpen(false);
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [switcherOpen]);

  // Automatically drain inbox client-queued offline turns sequentially in FIFO order on reconnect
  // without duplicating `command_id` (external host threads use `hostShellStore`'s own per-thread queue).
  const isInboxLive = bindingState.nativeThreadSessionAvailable === false && canSendLiveOwnerAction(bindingState);
  useEffect(() => {
    if (!isInboxLive || drainingRef.current || clientOfflineQueueRef.current.length === 0) return;
    let active = true;
    drainingRef.current = true;
    const snapshotQueue = clientOfflineQueueRef.current;

    void drainClientOfflineQueue(
      snapshotQueue,
      (text, opts) => store.sendTurn(text, opts),
      (drainedId) => {
        if (!active) return;
        setClientOfflineQueue((prev) => prev.filter((item) => item.commandId !== drainedId));
      },
    )
      .catch(() => {
        // Leave remaining un-drained items intact for retry on next live state.
      })
      .finally(() => {
        drainingRef.current = false;
      });

    return () => {
      active = false;
    };
  }, [isInboxLive, store, clientOfflineQueue.length]);

  // Follow streaming output smoothly while user is anchored at the bottom.
  const lastTextLength = state.items.at(-1)?.text.length ?? 0;
  useEffect(() => {
    const el = scrollerRef.current;
    if (!el || !followingRef.current) return;
    el.scrollTop = el.scrollHeight;
  }, [native.projection, state.items.length, lastTextLength, state.toolActivities.length, state.pendingApprovals.length, state.pendingUserInputs.length, state.pendingSecrets.length]);

  const markdownContext = useMemo<MarkdownContext>(
    () => ({ brainTopics: brainTopics.map((topic) => topic.topic) }),
    [brainTopics],
  );

  const workLog = useMemo(
    () => projectToolActivitiesToWorkLog(state.toolActivities),
    [state.toolActivities],
  );

  const mergedOfflineQueue = useMemo(
    () => mergeOfflineQueuedTurns(viewingExternalHostThread ? [] : clientOfflineQueue, state.offlineQueue),
    [viewingExternalHostThread, clientOfflineQueue, state.offlineQueue],
  );

  const handleSelectHostThread = useCallback(
    async (threadId: string | null, opts?: { readonly preserveParentStack?: boolean }) => {
      const mySelectionGen = ++selectionGenRef.current;
      setSwitcherOpen(false);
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
        if (hostShellStore.getRelayClient().getState() === "idle") {
          await hostShellStore.connect().catch(() => undefined);
        }
        if (
          !mountedRef.current ||
          hostShellStoreRef.current !== hostShellStore ||
          selectionGenRef.current !== mySelectionGen
        ) {
          return;
        }
        await hostShellStore.selectThread(threadId);
      }
    },
    [hostShellStore, inboxThreadId],
  );

  // Honor external jump requests (e.g. clicking a thread or schedule in AgentsView).
  useEffect(() => {
    if (!requestedHostThreadId || !hostShellStore) return;
    void handleSelectHostThread(requestedHostThreadId).catch(() => undefined);
    onConsumeRequestedHostThread?.();
  }, [requestedHostThreadId, hostShellStore, handleSelectHostThread, onConsumeRequestedHostThread]);

  const handleOpenSubagentThread = useCallback(
    async (childThreadId: string) => {
      if (!hostShellStore) return;
      const currentThread = viewingExternalHostThread ? selectedHostThreadId : inboxThreadId;
      if (childThreadId === currentThread) return;
      setParentThreadStack((prev) => [...prev, currentThread]);
      await handleSelectHostThread(childThreadId, { preserveParentStack: true });
    },
    [hostShellStore, viewingExternalHostThread, selectedHostThreadId, inboxThreadId, handleSelectHostThread],
  );

  const handleBackToParentThread = useCallback(async () => {
    if (parentThreadStack.length === 0) return;
    const parentThreadId = parentThreadStack[parentThreadStack.length - 1] ?? null;
    setParentThreadStack((prev) => prev.slice(0, -1));
    await handleSelectHostThread(parentThreadId, { preserveParentStack: true });
  }, [parentThreadStack, handleSelectHostThread]);

  const handleLoadFullHistory = useCallback(async () => {
    if (loadingHistory || !isLive) return;
    const reqDestKey = activeDestKeyRef.current;
    setLoadingHistory(true);
    setHistoryError(null);
    try {
      if (externalTargetThreadId && hostShellStore) {
        if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
        await hostShellStore.loadFullHistory(externalTargetThreadId);
      } else {
        await store.loadFullHistory();
      }
    } catch (err) {
      if (activeDestKeyRef.current === reqDestKey) {
        setHistoryError(err instanceof Error ? sanitizeDisplayText(err.message) : "Could not load earlier messages.");
      }
    } finally {
      if (activeDestKeyRef.current === reqDestKey) {
        setLoadingHistory(false);
      }
    }
  }, [loadingHistory, isLive, externalTargetThreadId, hostShellStore, store]);

  const handleLoadTurnItem = useCallback(
    async (activityId: string) => {
      if (externalTargetThreadId && hostShellStore) {
        if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
        await hostShellStore.fetchTurnItemBody(activityId, externalTargetThreadId);
      } else {
        await store.fetchTurnItemBody(activityId);
      }
    },
    [externalTargetThreadId, hostShellStore, store],
  );

  const handleOpenLaunchDialog = useCallback(() => {
    if (!hostShellStore) return;
    setSwitcherOpen(false);
    launchNavTokenRef.current = readNavToken();
    if (hostShellStore.getRelayClient().getState() === "idle") {
      void hostShellStore.connect().catch(() => undefined);
    }
    setLaunchDialogOpen(true);
  }, [hostShellStore, readNavToken]);

  const handleLaunchedHostThread = useCallback(
    async (threadId: string) => {
      const captured = launchNavTokenRef.current;
      launchNavTokenRef.current = null;
      if (!captured || !canCommitPostActionNavigation(captured, readNavToken())) {
        return;
      }
      await handleSelectHostThread(threadId);
    },
    [readNavToken, handleSelectHostThread],
  );

  const handleRenameActiveThread = useCallback(async () => {
    const clean = renameDraft.trim();
    if (!clean || threadActionBusy || !isLive) return;
    const captured = readNavToken();
    setThreadActionBusy(true);
    setThreadActionError(null);
    try {
      if (externalTargetThreadId && hostShellStore) {
        if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
        await hostShellStore.renameThread(clean, externalTargetThreadId);
      } else {
        await store.renameThread(clean);
      }
      if (canCommitPostActionNavigation(captured, readNavToken())) {
        setRenamingThread(false);
      }
    } catch (err) {
      if (canCommitPostActionNavigation(captured, readNavToken())) {
        setThreadActionError(err instanceof Error ? sanitizeDisplayText(err.message) : "Rename failed.");
      }
    } finally {
      if (mountedRef.current) {
        setThreadActionBusy(false);
      }
    }
  }, [renameDraft, threadActionBusy, isLive, externalTargetThreadId, hostShellStore, store, readNavToken]);

  const handleForkActiveThread = useCallback(async () => {
    if (!hostShellStore || threadActionBusy || !isLive) return;
    if (
      externalTargetThreadId &&
      !isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)
    ) {
      return;
    }
    const sourceThreadId = externalTargetThreadId ?? inboxThreadId;
    if (!sourceThreadId) return;
    const captured = readNavToken();
    setThreadActionBusy(true);
    setThreadActionError(null);
    try {
      const forked = await hostShellStore.forkThread({ sourceThreadId, autoSelect: false });
      if (forked.threadId && canCommitPostActionNavigation(captured, readNavToken())) {
        await handleSelectHostThread(forked.threadId);
      }
    } catch (err) {
      if (canCommitPostActionNavigation(captured, readNavToken())) {
        setThreadActionError(err instanceof Error ? sanitizeDisplayText(err.message) : "Fork failed.");
      }
    } finally {
      if (mountedRef.current) {
        setThreadActionBusy(false);
      }
    }
  }, [hostShellStore, threadActionBusy, isLive, externalTargetThreadId, inboxThreadId, handleSelectHostThread, readNavToken]);

  const handlePinActiveThread = useCallback(
    async (nextPinned: boolean) => {
      if (threadActionBusy || !isLive) return;
      const captured = readNavToken();
      setThreadActionBusy(true);
      setThreadActionError(null);
      try {
        if (externalTargetThreadId && hostShellStore) {
          if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
          await hostShellStore.pinThread(nextPinned, externalTargetThreadId);
        } else {
          await store.pinThread(nextPinned);
        }
      } catch (err) {
        if (canCommitPostActionNavigation(captured, readNavToken())) {
          setThreadActionError(err instanceof Error ? sanitizeDisplayText(err.message) : "Pin update failed.");
        }
      } finally {
        if (mountedRef.current) {
          setThreadActionBusy(false);
        }
      }
    },
    [threadActionBusy, isLive, externalTargetThreadId, hostShellStore, store, readNavToken],
  );

  const handleSettleActiveThread = useCallback(
    async (nextSettled: boolean) => {
      if (threadActionBusy || !isLive) return;
      const captured = readNavToken();
      setThreadActionBusy(true);
      setThreadActionError(null);
      try {
        if (externalTargetThreadId && hostShellStore) {
          if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
          await hostShellStore.settleThread(nextSettled, externalTargetThreadId);
        } else {
          await store.settleThread(nextSettled);
        }
      } catch (err) {
        if (canCommitPostActionNavigation(captured, readNavToken())) {
          setThreadActionError(err instanceof Error ? sanitizeDisplayText(err.message) : "Status update failed.");
        }
      } finally {
        if (mountedRef.current) {
          setThreadActionBusy(false);
        }
      }
    },
    [threadActionBusy, isLive, externalTargetThreadId, hostShellStore, store, readNavToken],
  );

  const handleArchiveActiveThread = useCallback(async () => {
    if (threadActionBusy || !isLive) return;
    const captured = readNavToken();
    setThreadActionBusy(true);
    setThreadActionError(null);
    try {
      if (externalTargetThreadId && hostShellStore) {
        if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
        await hostShellStore.archiveThread(true, externalTargetThreadId);
        if (canCommitPostActionNavigation(captured, readNavToken())) {
          await handleSelectHostThread(inboxThreadId);
        }
      } else {
        await store.archiveThread(true);
      }
    } catch (err) {
      if (canCommitPostActionNavigation(captured, readNavToken())) {
        setThreadActionError(err instanceof Error ? sanitizeDisplayText(err.message) : "Archive failed.");
      }
    } finally {
      if (mountedRef.current) {
        setThreadActionBusy(false);
      }
    }
  }, [threadActionBusy, isLive, externalTargetThreadId, hostShellStore, inboxThreadId, handleSelectHostThread, store, readNavToken]);

  const handleSendTurn = useCallback(
    async (
      text: string,
      opts?: {
        readonly attachments?: readonly string[];
        readonly stagedImages?: readonly StagedOwnerDmImage[];
        readonly runtimeMode?: RuntimeMode;
      },
    ) => {
      const handoffBlock = threadHandoffSendBlockReason(handoffState);
      if (handoffBlock !== null) {
        throw new SessionClientError("invalid_request", handoffBlock, 409);
      }
      if (externalTargetThreadId && hostShellStore) {
        if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) {
          throw new SessionClientError(
            "invalid_request",
            "Thread switch in progress; wait for the selected thread to finish connecting.",
            409,
          );
        }
        await hostShellStore.sendTurn(text, { ...opts, threadId: externalTargetThreadId });
        return;
      }
      await bound.send(text, opts);
    },
    [handoffState, hostShellStore, externalTargetThreadId, bound],
  );

  const retryTurnText = useMemo(() => selectRetryableOwnerTurnText(state.items), [state.items]);
  const canRetryFailedTurn = state.runState === "error" && isLive && retryTurnText !== null;
  const handleRetryFailedTurn = useCallback(async () => {
    if (retryingFailedTurn || retryTurnText === null) return;
    const captured = readNavToken();
    setRetryingFailedTurn(true);
    setThreadActionError(null);
    try {
      await handleSendTurn(retryTurnText, currentModel ? { runtimeMode: currentModel.runtimeMode } : undefined);
    } catch (err) {
      if (canCommitPostActionNavigation(captured, readNavToken())) {
        setThreadActionError(err instanceof Error ? sanitizeDisplayText(err.message) : "Could not retry.");
      }
    } finally {
      if (mountedRef.current) setRetryingFailedTurn(false);
    }
  }, [retryingFailedTurn, retryTurnText, readNavToken, handleSendTurn, currentModel]);

  const hostLabel = sanitizeDisplayText(device?.label ?? state.device?.label ?? "Host");
  const threadDetails = useMemo(
    () =>
      extractAgentThreadDetails({
        state,
        agentName: agent.name,
        hostLabel,
        activeThread: activeSwitcherThread,
        projects: hostShellState?.projects,
        schedules: hostShellState?.schedules,
      }),
    [state, agent.name, hostLabel, activeSwitcherThread, hostShellState?.projects, hostShellState?.schedules],
  );

  useEffect(() => {
    setHandoffState(IDLE_THREAD_HANDOFF_STATE);
    setHandoffDialogOpen(false);
    setHandoffDialogError(null);
  }, [composerDestinationKey]);

  const effectiveSourceDeviceId = (device ?? state.device)?.deviceId ?? bindingState.binding?.deviceId ?? null;
  const effectiveSourceThreadId = externalTargetThreadId ?? inboxThreadId;
  const sourceRepoName = useMemo(() => {
    const root = threadDetails.workspaceRoot ?? threadDetails.worktreePath ?? "";
    const parts = root.replace(/\\/g, "/").split("/").filter(Boolean);
    return parts.at(-1) ?? null;
  }, [threadDetails.workspaceRoot, threadDetails.worktreePath]);
  const handoffTargetOptions = useMemo(
    () =>
      selectHandoffTargetHosts({
        devices: peerDevices,
        viewerUserId,
        sourceDeviceId: effectiveSourceDeviceId,
        ...(pinnedHostFingerprints ? { pinnedHostFingerprints } : {}),
        ...(hostShellStatesByDeviceId ? { hostShellStatesByDeviceId } : {}),
        sourceProjectTitle: threadDetails.projectTitle,
        sourceRepoName,
      }),
    [
      peerDevices,
      viewerUserId,
      effectiveSourceDeviceId,
      pinnedHostFingerprints,
      hostShellStatesByDeviceId,
      threadDetails.projectTitle,
      sourceRepoName,
    ],
  );
  const canMoveOwnedAgentSeat = Boolean(
    !viewingExternalHostThread &&
      bindingState.binding &&
      viewerUserId &&
      bindingState.binding.ownerUserId.toLowerCase() === viewerUserId.toLowerCase(),
  );
  const handoffClosesComposer = threadHandoffClosesComposer(handoffState);
  const canContinueOnAnotherMachine = Boolean(
    isLive &&
      effectiveSourceDeviceId &&
      effectiveSourceThreadId &&
      workspaceId &&
      threadCanStartHandoff(handoffState) &&
      onHandoffThread &&
      handoffTargetOptions.length > 0,
  );

  const lastHandledHandoffNonceRef = useRef(openHandoffRequestNonce);
  useEffect(() => {
    if (openHandoffRequestNonce <= lastHandledHandoffNonceRef.current) return;
    lastHandledHandoffNonceRef.current = openHandoffRequestNonce;
    if (!canContinueOnAnotherMachine) return;
    setHandoffDialogError(null);
    setHandoffDialogOpen(true);
  }, [openHandoffRequestNonce, canContinueOnAnotherMachine]);

  const activeHostLocation: AgentHostLocation | null = useMemo(() => {
    const activeDev = device ?? state.device;
    const activeBinding = bindingState.binding;
    if (
      !activeDev ||
      !activeBinding ||
      !viewerUserId ||
      activeBinding.ownerUserId.toLowerCase() !== viewerUserId.toLowerCase() ||
      activeDev.ownerUserId.toLowerCase() !== viewerUserId.toLowerCase()
    ) {
      return null;
    }
    const devKey = activeDev.deviceId.toLowerCase();
    return {
      deviceId: activeDev.deviceId,
      deviceGeneration: activeDev.deviceGeneration,
      label: hostLabel,
      online: state.mode === "live_owner",
      presence: resolveHostDevicePresence({
        device: activeDev,
        nowMs: Date.now(),
        shell: { mode: state.mode, hostOnline: state.mode === "live_owner", lastError: state.lastError },
        ...(pinnedHostFingerprints && !(localHostDeviceId && localHostDeviceId.toLowerCase() === devKey)
          ? { verified: Boolean(pinnedHostFingerprints[devKey]) }
          : {}),
      }),
      isLocalMac: Boolean(localHostDeviceId && localHostDeviceId.toLowerCase() === devKey),
      sasFingerprint: hostSasFingerprint ?? pinnedHostFingerprints?.[devKey] ?? null,
      bindingId: activeBinding.bindingId,
      bindingEpoch: activeBinding.bindingEpoch,
      ownedByViewer: true,
    };
  }, [
    device,
    state.device,
    state.mode,
    state.lastError,
    bindingState.binding,
    viewerUserId,
    hostLabel,
    localHostDeviceId,
    hostSasFingerprint,
    pinnedHostFingerprints,
  ]);

  const handleConfirmHandoff = useCallback(
    async (selection: { readonly option: HandoffTargetHostOption; readonly projectId: string | null }) => {
      if (!effectiveSourceDeviceId || !effectiveSourceThreadId || !workspaceId) return;
      if (!onHandoffThread) {
        setHandoffDialogError("Host relay handoff handler is not connected in this session.");
        return;
      }
      const captured = readNavToken();
      const handoffId = createThreadHandoffId();
      setHandoffDialogError(null);
      setHandoffWarning(null);
      setHandoffDialogOpen(false);
      setHandoffState((prev) =>
        reduceThreadHandoffClientState(prev, {
          type: "start",
          handoffId,
          targetDeviceId: selection.option.deviceId,
          targetLabel: selection.option.label,
          stage: "packing",
        }),
      );
      try {
        const result = await onHandoffThread({
          handoffId,
          workspaceId,
          sourceDeviceId: effectiveSourceDeviceId,
          sourceThreadId: effectiveSourceThreadId,
          targetDeviceId: selection.option.deviceId,
          targetDeviceGeneration: selection.option.deviceGeneration,
          targetLabel: selection.option.label,
          targetProjectId: selection.projectId,
          ...(canMoveOwnedAgentSeat && bindingState.binding
            ? {
                rebindAgentSeat: {
                  bindingId: bindingState.binding.bindingId,
                  expectedBindingEpoch: bindingState.binding.bindingEpoch,
                  principalId: agent.principalId,
                  engineEnvId: bindingState.binding.engineEnvId || "local",
                },
              }
            : {}),
          onStage: (stage) => {
            if (!canCommitPostActionNavigation(captured, readNavToken())) return;
            setHandoffState((prev) => reduceThreadHandoffClientState(prev, { type: "stage", handoffId, stage }));
          },
        });
        if (!canCommitPostActionNavigation(captured, readNavToken())) return;
        setHandoffState((prev) =>
          reduceThreadHandoffClientState(prev, {
            type: "succeed",
            handoffId,
            targetThreadId: result.targetThreadId,
            ...(result.worktreePath !== undefined ? { worktreePath: result.worktreePath } : {}),
            ...(result.branch !== undefined ? { branch: result.branch } : {}),
          }),
        );
        if (result.rebindWarning) {
          setHandoffWarning(result.rebindWarning);
        }
      } catch (err) {
        if (!canCommitPostActionNavigation(captured, readNavToken())) return;
        const message = err instanceof Error ? sanitizeDisplayText(err.message) : "Could not move thread.";
        setHandoffState((prev) =>
          reduceThreadHandoffClientState(prev, {
            type: "fail",
            handoffId,
            lastError: message,
          }),
        );
      }
    },
    [
      effectiveSourceDeviceId,
      effectiveSourceThreadId,
      workspaceId,
      onHandoffThread,
      readNavToken,
      canMoveOwnedAgentSeat,
      bindingState.binding,
      agent.principalId,
    ],
  );

  const handleCancelOfflineTurn = useCallback((commandId: string) => {
    setClientOfflineQueue((prev) => prev.filter((item) => item.commandId !== commandId));
  }, []);

  // Strict teammate / unbound / revoked fallback: zero owner-only controls, secret cards,
  // provider switcher, thread switcher, or inspector rendered.
  if (presentation.kind === "async_fallback") {
    return <>{asyncFallback}</>;
  }

  const inspectorCount =
    state.subagents.length + state.diffHunks.length + state.linkedPrs.length + workLog.length;
  const switcherTriggerLabel = activeSwitcherThread
    ? sanitizeDisplayText(activeSwitcherThread.title)
    : viewingExternalHostThread && selectedHostThreadId
      ? sanitizeDisplayText(selectedHostThreadId)
      : presentation.isNewThreadPlacement
        ? "Host threads"
        : "Inbox";
  const canLaunchThread = Boolean(
    hostShellStore &&
      hostShellState?.hostOnline &&
      (activeSwitcherThread?.projectId ||
        bindingState.binding?.engineProjectId ||
        hostShellState.projects[0]?.projectId),
  );

  const threadSwitcher = presentation.showHostThreadSwitcher && hostShellStore ? (
    <div ref={switcherRef} data-slot="agent-thread-switcher">
      <button
        type="button"
        data-slot="agent-thread-switcher-trigger"
        data-thread-switcher-trigger=""
        aria-haspopup="listbox"
        aria-expanded={switcherOpen}
        onClick={() => {
          setSwitcherOpen((prev) => {
            const next = !prev;
            if (next && hostShellStore.getRelayClient().getState() === "idle") {
              void hostShellStore.connect().catch(() => undefined);
            }
            return next;
          });
        }}
      >
        <GitBranchIcon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
        <span data-slot="agent-thread-switcher-label">{switcherTriggerLabel}</span>
        {switcherThreads.length > 0 ? (
          <span data-slot="agent-inspector-count">{switcherThreads.length}</span>
        ) : null}
        <ChevronDownIcon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
      </button>

      {switcherOpen ? (
        <div
          role="listbox"
          aria-label="Host threads"
          data-slot="agent-thread-switcher-menu"
        >
          <button
            type="button"
            role="option"
            aria-selected={!viewingExternalHostThread}
            data-slot="agent-thread-switcher-row"
            data-selected={!viewingExternalHostThread ? "" : undefined}
            onClick={() => {
              void handleSelectHostThread(inboxThreadId);
            }}
          >
            <span
              data-slot="agent-thread-switcher-dot"
              data-run-state={bindingState.runState}
            />
            <span data-slot="agent-thread-switcher-title">
              {inboxThreadId
                ? sanitizeDisplayText(
                    switcherThreads.find((t) => t.threadId === inboxThreadId)?.title ?? agent.name,
                  )
                : sanitizeDisplayText(agent.name)}
            </span>
            <span data-slot="agent-thread-switcher-badge">
              {presentation.isNewThreadPlacement ? "Direct" : "Inbox"}
            </span>
            {!viewingExternalHostThread ? (
              <CheckIcon className="size-3.5 shrink-0 text-accent" aria-hidden="true" />
            ) : null}
          </button>

          {switcherThreads
            .filter((t) => t.threadId !== inboxThreadId)
            .map((thread) => {
              const isSelected = viewingExternalHostThread && selectedHostThreadId === thread.threadId;
              const kindBadge = formatHostThreadKindBadge(thread.kind);
              return (
                <button
                  key={thread.threadId}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  data-slot="agent-thread-switcher-row"
                  data-selected={isSelected ? "" : undefined}
                  data-thread-id={thread.threadId}
                  onClick={() => {
                    void handleSelectHostThread(thread.threadId);
                  }}
                >
                  <span
                    data-slot="agent-thread-switcher-dot"
                    data-run-state={thread.runState}
                  />
                  <span data-slot="agent-thread-switcher-title">
                    {sanitizeDisplayText(thread.title)}
                  </span>
                  {thread.branch ? (
                    <span data-slot="agent-thread-switcher-badge">
                      {sanitizeDisplayText(thread.branch)}
                    </span>
                  ) : kindBadge ? (
                    <span data-slot="agent-thread-switcher-badge">{kindBadge}</span>
                  ) : null}
                  {isSelected ? (
                    <CheckIcon className="size-3.5 shrink-0 text-accent" aria-hidden="true" />
                  ) : null}
                </button>
              );
            })}

          {switcherListStatus === "loading" ? (
            <button
              type="button"
              role="option"
              aria-selected={false}
              disabled
              data-slot="agent-thread-switcher-row"
              data-thread-switcher-loading=""
            >
              <span data-slot="agent-thread-switcher-title">Loading threads</span>
            </button>
          ) : switcherListStatus === "failed" ? (
            <div role="alert" data-slot="agent-thread-switcher-status" data-thread-switcher-failed="">
              <span data-slot="agent-thread-switcher-title">Could not load threads</span>
              <Button
                tone="quiet"
                size="xs"
                type="button"
                data-thread-switcher-retry=""
                onClick={() => {
                  void hostShellStore.connect().catch(() => undefined);
                }}
              >
                Retry
              </Button>
            </div>
          ) : null}

          {canLaunchThread ? (
            <button
              type="button"
              data-slot="agent-thread-switcher-new"
              data-thread-switcher-new=""
              onClick={handleOpenLaunchDialog}
            >
              <PlusIcon className="size-3.5 shrink-0" aria-hidden="true" />
              <span>New thread</span>
            </button>
          ) : null}
        </div>
      ) : null}
    </div>
  ) : null;

  // Owner-bound `new_thread_placement` seat before choosing a host thread: render only the
  // compact 1:many host thread switcher bar above clean async DM (zero inbox controls/taglines).
  if (presentation.kind === "placement_switcher") {
    return (
      <div
        data-slot="agent-dm"
        data-mode="placement_switcher"
        className="relative flex min-h-0 flex-1 flex-col"
      >
        <div data-slot="agent-dm-bar">
          <div data-slot="agent-dm-bar-meta">{threadSwitcher}</div>
        </div>
        {asyncFallback}
        {hostShellStore ? (
          <LaunchHostThreadDialog
            open={launchDialogOpen}
            onOpenChange={setLaunchDialogOpen}
            hostShellStore={hostShellStore}
            hostShellState={hostShellState}
            device={device ?? state.device}
            defaultProjectId={activeSwitcherThread?.projectId ?? bindingState.binding?.engineProjectId ?? null}
            defaultModelSelection={state.modelSelection}
            onLaunched={handleLaunchedHostThread}
          />
        ) : null}
      </div>
    );
  }

  return (
    <div
      data-slot="agent-dm"
      data-mode={state.mode}
      data-run-state={state.runState}
      className="relative flex min-h-0 flex-1"
    >
      <div data-slot="agent-dm-main" className="flex min-h-0 min-w-0 flex-1 flex-col">
        <div data-slot="agent-dm-bar">
          <div data-slot="agent-dm-bar-meta">
            {activeHostLocation ? (
              <AgentHostBadge
                compact
                location={activeHostLocation}
                canMove={canContinueOnAnotherMachine}
                onMoveToAnotherComputer={
                  canContinueOnAnotherMachine
                    ? () => {
                        setHandoffDialogError(null);
                        setHandoffDialogOpen(true);
                      }
                    : null
                }
                onOpenPairing={onOpenPairing}
              />
            ) : state.mode === "live_owner" ? (
              <StatusPill tone="working" data-agent-connection="live_owner">
                Live · {hostLabel}
              </StatusPill>
            ) : state.mode === "offline_bound" ? (
              <StatusPill tone="needs-you" data-agent-connection="offline_bound">
                Host offline · {hostLabel}
              </StatusPill>
            ) : (
              <StatusPill tone="idle" data-agent-connection="connecting">
                Connecting · {hostLabel}
              </StatusPill>
            )}

            {state.runState === "working" ? (
              <StatusPill tone="working">Working</StatusPill>
            ) : state.runState === "waiting" ? (
              <StatusPill tone="needs-you">Waiting</StatusPill>
            ) : state.runState === "error" ? (
              <StatusPill tone="needs-you">Error</StatusPill>
            ) : null}

            {parentThreadStack.length > 0 ? (
              <Button
                tone="quiet"
                size="xs"
                type="button"
                data-subagent-back=""
                onClick={() => void handleBackToParentThread()}
              >
                <ArrowLeftIcon className="size-3.5" aria-hidden="true" />
                <span>Parent</span>
              </Button>
            ) : null}

            {threadSwitcher}

            {threadDetails.branch ? (
              <button
                type="button"
                data-slot="agent-chip"
                data-agent-header-branch=""
                title={threadDetails.worktreePath ?? threadDetails.branch}
                onClick={() => selectInspectorTab("details")}
              >
                <GitBranchIcon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
                <span>{threadDetails.branch}</span>
              </button>
            ) : state.modelSelection ? (
              <button
                type="button"
                data-slot="agent-chip"
                data-agent-header-model=""
                onClick={() => selectInspectorTab("details")}
              >
                {formatProviderDisplayName(state.modelSelection.provider)} /{" "}
                {sanitizeDisplayText(state.modelSelection.model)}
              </button>
            ) : null}
          </div>

          <div data-slot="agent-dm-bar-actions">
            {isLive ? (
              <Menu>
                <MenuTrigger
                  render={
                    <Button
                      tone="quiet"
                      size="xs"
                      iconOnly
                      type="button"
                      disabled={threadActionBusy}
                      aria-label="Thread actions"
                      data-thread-actions-trigger=""
                    />
                  }
                >
                  <EllipsisIcon className="size-3.5" aria-hidden="true" />
                </MenuTrigger>
                <MenuPopup align="end">
                  <MenuItem
                    onClick={() => {
                      setRenameDraft(activeSwitcherThread?.title ?? agent.name);
                      setRenamingThread(true);
                    }}
                  >
                    Rename
                  </MenuItem>
                  {hostShellStore ? (
                    <MenuItem onClick={() => void handleForkActiveThread()}>Fork thread</MenuItem>
                  ) : null}
                  {canContinueOnAnotherMachine ? (
                    <MenuItem
                      data-thread-action-handoff=""
                      onClick={() => {
                        setHandoffDialogError(null);
                        setHandoffDialogOpen(true);
                      }}
                    >
                      {canMoveOwnedAgentSeat ? "Move to another computer…" : "Continue on another machine"}
                    </MenuItem>
                  ) : null}
                  <MenuItem onClick={() => void handlePinActiveThread(!(activeSwitcherThread?.pinned ?? false))}>
                    {activeSwitcherThread?.pinned ? "Unpin" : "Pin"}
                  </MenuItem>
                  <MenuItem onClick={() => void handleSettleActiveThread(!(activeSwitcherThread?.settled ?? false))}>
                    {activeSwitcherThread?.settled ? "Reopen" : "Settle"}
                  </MenuItem>
                  {viewingExternalHostThread ? (
                    <MenuItem onClick={() => void handleArchiveActiveThread()}>Archive</MenuItem>
                  ) : null}
                </MenuPopup>
              </Menu>
            ) : null}

            {canUseLocalTerminal ? (
              <Button
                tone={terminalOpen ? "secondary" : "quiet"}
                size="xs"
                type="button"
                aria-expanded={terminalOpen}
                aria-label={terminalOpen ? "Hide terminal" : "Show terminal"}
                data-agent-terminal-toggle=""
                onClick={() => setTerminalOpen((prev) => !prev)}
              >
                <TerminalSquareIcon className="size-3.5" aria-hidden="true" />
                <span>Terminal</span>
              </Button>
            ) : null}

            <Button
              tone={inspectorOpen ? "secondary" : "quiet"}
              size="xs"
              type="button"
              aria-expanded={inspectorOpen}
              aria-label={inspectorOpen ? "Hide inspector" : "Show inspector"}
              data-agent-inspector-toggle=""
              onClick={() => setInspectorOpen((prev) => !prev)}
            >
              <PanelRightIcon className="size-3.5" aria-hidden="true" />
              <span>Inspector</span>
              {inspectorCount > 0 ? (
                <span data-slot="agent-inspector-count">{inspectorCount}</span>
              ) : null}
            </Button>
          </div>
        </div>

        {renamingThread ? (
          <form
            data-slot="agent-thread-rename-bar"
            onSubmit={(event) => {
              event.preventDefault();
              void handleRenameActiveThread();
            }}
          >
            <Input
              aria-label="Thread title"
              autoFocus
              value={renameDraft}
              disabled={threadActionBusy}
              onChange={(event) => setRenameDraft(event.currentTarget.value)}
              onKeyDown={(event) => {
                if (event.key === "Escape") {
                  setRenamingThread(false);
                }
              }}
            />
            <Button
              tone="primary"
              size="xs"
              type="submit"
              disabled={threadActionBusy || renameDraft.trim().length === 0}
              data-thread-rename-save=""
            >
              Save
            </Button>
            <Button
              tone="quiet"
              size="xs"
              type="button"
              disabled={threadActionBusy}
              onClick={() => setRenamingThread(false)}
            >
              Cancel
            </Button>
          </form>
        ) : null}

        {threadActionError ? (
          <div role="alert" data-slot="agent-error-banner">
            <AlertTriangleIcon className="size-3.5 shrink-0" aria-hidden="true" />
            <span>{threadActionError}</span>
          </div>
        ) : null}

        {isOfflineBound ? (
          <div role="status" data-slot="agent-offline-banner">
            <div data-slot="agent-offline-head">
              <WifiOffIcon className="size-4 shrink-0 text-needs-you" aria-hidden="true" />
              <span data-slot="agent-offline-title">{hostLabel} offline</span>
              {state.lastSeenAt ? (
                <time dateTime={state.lastSeenAt} data-slot="waiting-meta">
                  Last seen {clockTime(state.lastSeenAt)}
                </time>
              ) : null}
            </div>
            {mergedOfflineQueue.length > 0 ? (
              <ul data-slot="agent-queue-list" aria-label="Queued offline turns">
                {mergedOfflineQueue.map((entry) => (
                  <li
                    key={entry.commandId}
                    data-slot="agent-queue-row"
                    data-offline-command-id={entry.commandId}
                  >
                    <span data-slot="agent-queue-text">{sanitizeDisplayText(entry.text)}</span>
                    {entry.cancellable ? (
                      <Button
                        tone="quiet"
                        size="xs"
                        data-cancel-offline-turn={entry.commandId}
                        onClick={() => handleCancelOfflineTurn(entry.commandId)}
                      >
                        Cancel
                      </Button>
                    ) : null}
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        ) : null}

        {!hasLocalControlKey && onOpenPairing ? (
          <div role="status" data-slot="agent-error-banner" data-pairing-required="">
            <AlertTriangleIcon className="size-3.5 shrink-0" aria-hidden="true" />
            <span>Control key not paired</span>
            <Button tone="secondary" size="xs" type="button" onClick={onOpenPairing}>
              Pair this client
            </Button>
          </div>
        ) : null}

        {state.lastError && !isOfflineBound ? (
          <div role="alert" data-slot="agent-error-banner">
            <AlertTriangleIcon className="size-3.5 shrink-0" aria-hidden="true" />
            <span>{sanitizeDisplayText(state.lastError.message)}</span>
            {canRetryFailedTurn ? (
              <Button
                tone="secondary"
                size="xs"
                type="button"
                disabled={retryingFailedTurn}
                data-retry-failed-turn=""
                onClick={() => void handleRetryFailedTurn()}
              >
                Retry
              </Button>
            ) : null}
          </div>
        ) : null}

        <ThreadHandoffBanner
          handoff={handoffState}
          warning={handoffWarning}
          onOpenTarget={onOpenHandedOffThread}
          onRetry={
            canContinueOnAnotherMachine
              ? () => {
                  setHandoffDialogError(null);
                  setHandoffWarning(null);
                  setHandoffDialogOpen(true);
                }
              : null
          }
          onDismiss={() => {
            setHandoffWarning(null);
            setHandoffState((prev) => reduceThreadHandoffClientState(prev, { type: "dismiss" }));
          }}
        />

        <div
          ref={scrollerRef}
          data-slot="agent-transcript"
          onScroll={() => {
            const el = scrollerRef.current;
            if (!el) return;
            followingRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
          }}
        >
          <div data-slot="agent-transcript-inner">
            {legacyComposer && state.hasMoreOnHost ? (
              <div data-slot="agent-history-cap">
                <Button
                  tone="quiet"
                  size="xs"
                  type="button"
                  disabled={!isLive || loadingHistory}
                  data-load-earlier-history=""
                  onClick={() => void handleLoadFullHistory()}
                >
                  {loadingHistory ? "Loading earlier messages…" : "Load earlier messages"}
                </Button>
                {historyError ? (
                  <p role="alert" data-slot="agent-request-error">
                    {historyError}
                  </p>
                ) : null}
              </div>
            ) : null}

            {!legacyComposer ? native.projection && native.actions ? (
              <ThreadTimeline readOutput={native.actions.readOutput} projection={native.projection} agent={agent.name}
                onOpenConnector={onOpenConnector}
                renderText={text => <Markdown text={text} context={markdownContext} mentions={null} onOpenTopic={onOpenBrainTopic}/>}
                openDiff={ordinal => {
                  setCheckpointSelection({ threadId: native.projection!.thread.id, ordinal });
                  setInspectorTab("diffs");
                  setInspectorOpen(true);
                }}/>
            ) : <p role="status">Connecting to thread…</p> : <>
            {state.items.map((item) => (
              <TranscriptTurnRow
                key={item.itemId}
                item={item}
                agent={agent}
                markdownContext={markdownContext}
                onOpenBrainTopic={onOpenBrainTopic}
              />
            ))}

            <WorkLogBlock
              key={composerDestinationKey}
              items={workLog}
              canLoadDetail={isLive}
              onLoadTurnItem={handleLoadTurnItem}
            />
            </>}

            {state.pendingApprovals.map((approval) => (
              <ApprovalRequestCard
                key={`${composerDestinationKey}:${approval.requestId}`}
                approval={approval}
                disabled={!isLive}
                onRespond={async (requestId, decision) => {
                  if (externalTargetThreadId && hostShellStore) {
                    if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
                    await hostShellStore.respondApproval(requestId, decision, externalTargetThreadId);
                  } else {
                    await store.respondApproval(requestId, decision);
                  }
                }}
              />
            ))}

            {state.pendingUserInputs.map((userInput) => (
              <UserInputRequestCard
                key={`${composerDestinationKey}:${userInput.requestId}`}
                userInput={userInput}
                disabled={!isLive}
                onRespond={async (requestId, answers) => {
                  if (externalTargetThreadId && hostShellStore) {
                    if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
                    await hostShellStore.respondUserInput(requestId, answers, externalTargetThreadId);
                  } else {
                    await store.respondUserInput(requestId, answers);
                  }
                }}
              />
            ))}

            {state.pendingSecrets.map((secret) => (
              <SecretRequestCard
                key={`${composerDestinationKey}:${secret.requestId}`}
                secret={secret}
                hostSasFingerprint={hostSasFingerprint}
                disabled={!isLive}
                onOpenPairing={onOpenPairing}
                onRespond={async (requestId, values) => {
                  if (externalTargetThreadId && hostShellStore) {
                    if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
                    await hostShellStore.respondSecretRequest(requestId, values, externalTargetThreadId);
                  } else {
                    await store.respondSecretRequest(requestId, values);
                  }
                }}
              />
            ))}

            {onLaunchMcpSignIn
              ? mcpSignInNotices.map((notice) => (
                  <McpSignInCard
                    key={`${composerDestinationKey}:${notice.noticeId}`}
                    notice={notice}
                    disabled={!isLive}
                    onLaunchSystemBrowserSignIn={onLaunchMcpSignIn}
                    {...(onDismissMcpSignIn ? { onDismiss: onDismissMcpSignIn } : {})}
                  />
                ))
              : null}

            {onApprovedMcpAppToolCall
              ? mcpApps.map((app) => (
                  <McpAppFrame
                    key={`${composerDestinationKey}:${app.frameSessionId}`}
                    frameSessionId={app.frameSessionId}
                    connectorId={app.connectorId}
                    connectorLabel={app.connectorLabel}
                    html={app.html}
                    policy={app.policy}
                    theme="dark"
                    onApprovedToolCall={onApprovedMcpAppToolCall}
                  />
                ))
              : null}
          </div>
        </div>

        {native.error && <BoundThreadFailureNotice failure={native.failure} onReconnect={native.reconnect} onPair={onOpenPairing} />}
        <AgentComposer
          key={composerDestinationKey}
          destinationKey={composerDestinationKey}
          agentName={activeSwitcherThread ? sanitizeDisplayText(activeSwitcherThread.title) : agent.name}
          runState={state.runState}
          isLive={isLive && !handoffClosesComposer && (legacyComposer || !!native.actions)}
          isOfflineBound={isOfflineBound && !handoffClosesComposer && legacyComposer}
          attachmentsAvailable={legacyComposer || bindingState.nativeThreadSessionAvailable === true}
          modelSelection={currentModel}
          device={device ?? state.device}
          projectCatalog={native.catalog}
          hostThreads={hostShellState?.threads}
          hostProjects={hostShellState?.projects}
          queuedTurns={state.queuedTurns}
          draft={activeDraft.text}
          stagedImages={activeDraft.stagedImages}
          onDraftChange={(destKey, nextText) =>
            setScopedDrafts((prev) => setScopedComposerDraftText(prev, destKey, nextText))
          }
          onStageImage={(destKey, image) =>
            setScopedDrafts((prev) => appendScopedComposerStagedImage(prev, destKey, image))
          }
          onRemoveStagedImage={(destKey, uploadId) =>
            setScopedDrafts((prev) => removeScopedComposerStagedImage(prev, destKey, uploadId))
          }
          onClearDraft={(destKey) =>
            setScopedDrafts((prev) => clearScopedComposerDraft(prev, destKey))
          }
          onSendTurn={handleSendTurn}
          onSteerTurn={async (text) => {
            const options = currentModel ? { runtimeMode: currentModel.runtimeMode } : {};
            if (externalTargetThreadId && hostShellStore) {
              if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) {
                throw new SessionClientError("invalid_request", "Thread switch in progress.", 409);
              }
              await hostShellStore.steerTurn(text, { threadId: externalTargetThreadId, ...options });
            } else {
              await bound.steer(text, options);
            }
          }}
          onInterruptTurn={async () => {
            if (externalTargetThreadId && hostShellStore) {
              if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
              await hostShellStore.interruptTurn(externalTargetThreadId);
            } else {
              await bound.interrupt();
            }
          }}
          onCancelQueuedTurn={async (queueId) => {
            if (externalTargetThreadId && hostShellStore) {
              if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
              await hostShellStore.cancelQueuedTurn(queueId, externalTargetThreadId);
            } else {
              await bound.cancel(queueId);
            }
          }}
          onEditQueuedTurn={async (queueId, text) => {
            if (externalTargetThreadId && hostShellStore) {
              if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
              await hostShellStore.editQueuedTurn(queueId, text, externalTargetThreadId);
            } else {
              await bound.edit(queueId, text);
            }
          }}
          onPromoteQueuedTurn={async (queueId) => {
            if (externalTargetThreadId && hostShellStore) {
              if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
              await hostShellStore.promoteQueuedTurnToSteer(queueId, {
                threadId: externalTargetThreadId,
                ...(state.activeRunId ? { targetRunId: state.activeRunId } : {}),
              });
            } else {
              await bound.promote(queueId);
            }
          }}
          hasActiveRun={Boolean(state.activeRunId)}
          activeRunId={state.activeRunId}
          onSwitchProvider={async (selection) => {
            if (externalTargetThreadId && hostShellStore) {
              if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
              await hostShellStore.switchProvider(selection, externalTargetThreadId);
            } else {
              await bound.select(selection);
            }
          }}
          onUploadImage={(bytes, fileName) => {
            if (externalTargetThreadId && hostShellStore) {
              if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) {
                return Promise.reject(new SessionClientError("invalid_request", "Thread switch in progress.", 409));
              }
              return hostShellStore.uploadImage(bytes, fileName, externalTargetThreadId);
            }
            return bound.upload(bytes, fileName);
          }}
        />

        {canUseLocalTerminal && localExecution && workspaceId && pinContext ? (
          <ThreadTerminalDrawer
            open={terminalOpen}
            workspaceId={workspaceId}
            threadId={externalTargetThreadId ?? inboxThreadId ?? bindingState.binding?.bindingId ?? agent.principalId}
            localHostDeviceId={localHostDeviceId ?? null}
            threadHostDeviceId={threadHostDeviceId}
            cwd={
              activeSwitcherThread?.worktreePath ??
              hostShellState?.projects.find(
                (p) => p.projectId === (activeSwitcherThread?.projectId ?? bindingState.binding?.engineProjectId),
              )?.workspaceRoot ??
              null
            }
            localExecution={localExecution}
            pinContext={pinContext}
            onClose={() => setTerminalOpen(false)}
          />
        ) : null}
      </div>

      {(() => {
        const pinnedCtx = pinContext?.() ?? null;
        const desktopApi =
          typeof window !== "undefined"
            ? (window as { commonswarmDesktop?: Partial<DesktopPreviewBridgePort & DesktopDeviceBridgePort> }).commonswarmDesktop
            : undefined;
        const activeThreadIdForPanels =
          native.projection?.thread.id ?? externalTargetThreadId ?? bindingState.binding?.engineThreadId ?? agent.principalId;
        const desktopPanels =
          pinnedCtx &&
          desktopApi &&
          typeof desktopApi.previewOpenTab === "function" &&
          typeof desktopApi.previewListTabs === "function" &&
          typeof desktopApi.previewNavigateTab === "function" &&
          typeof desktopApi.previewReloadTab === "function" &&
          typeof desktopApi.previewCloseTab === "function" &&
          typeof desktopApi.previewCloseThread === "function" &&
          typeof desktopApi.deviceList === "function" &&
          typeof desktopApi.deviceOpen === "function" &&
          typeof desktopApi.deviceScreenshot === "function" &&
          typeof desktopApi.deviceClose === "function" &&
          typeof desktopApi.deviceCloseThread === "function"
            ? {
                threadId: activeThreadIdForPanels,
                context: {
                  loginId: pinnedCtx.loginId,
                  workspaceId: pinnedCtx.workspaceId,
                  viewGeneration: pinnedCtx.viewGeneration,
                },
                bridge: desktopApi as DesktopPreviewBridgePort & DesktopDeviceBridgePort,
              }
            : null;
        if (inspectorOpen && !legacyComposer) {
          return (
            <ThreadDetailsPanel
              projection={native.projection}
              readDiff={native.actions?.readDiff}
              readOutput={native.actions?.readOutput}
              checkpointOrdinal={checkpointSelection?.threadId === native.projection?.thread.id ? checkpointSelection?.ordinal : undefined}
              tab={inspectorTab}
              select={(tab) => {
                setInspectorTab(tab);
                writeAgentInspectorTab(tab);
              }}
              desktopPanels={desktopPanels}
              close={() => setInspectorOpen(false)}
            />
          );
        }
        if (inspectorOpen) {
          return (
            <InspectorPane
              details={threadDetails}
              workLog={workLog}
              subagents={state.subagents}
              diffHunks={state.diffHunks}
              linkedPrs={state.linkedPrs}
              canMutate={isLive}
              activeTab={inspectorTab}
              onSelectTab={(tab) => {
                setInspectorTab(tab);
                writeAgentInspectorTab(tab);
              }}
              markdownContext={markdownContext}
              onOpenBrainTopic={onOpenBrainTopic}
              threadActions={{
                busy: threadActionBusy,
                canFork: Boolean(hostShellStore),
                canHandoff: canContinueOnAnotherMachine,
                canArchive: viewingExternalHostThread,
                onRename: () => {
                  setRenameDraft(activeSwitcherThread?.title ?? agent.name);
                  setRenamingThread(true);
                },
                onFork: handleForkActiveThread,
                onHandoff: () => {
                  setHandoffDialogError(null);
                  setHandoffDialogOpen(true);
                },
                onTogglePin: () => handlePinActiveThread(!(activeSwitcherThread?.pinned ?? false)),
                onToggleSettle: () => handleSettleActiveThread(!(activeSwitcherThread?.settled ?? false)),
                onArchive: handleArchiveActiveThread,
              }}
              onLoadTurnItem={handleLoadTurnItem}
              onOpenSubagentThread={hostShellStore ? handleOpenSubagentThread : null}
              onTogglePrWatch={async (pr, watching) => {
                if (externalTargetThreadId && hostShellStore) {
                  if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
                  await hostShellStore.setPullRequestWatch(pr, watching, { threadId: externalTargetThreadId });
                } else {
                  await store.setPullRequestWatch(pr, watching);
                }
              }}
              onCancelSubagent={async (subagentId) => {
                if (externalTargetThreadId && hostShellStore) {
                  if (!isHostThreadDestinationAligned(hostShellStore.getSnapshot(), externalTargetThreadId)) return;
                  await hostShellStore.cancelSubagent(subagentId, { threadId: externalTargetThreadId });
                } else {
                  await store.cancelSubagent(subagentId);
                }
              }}
              desktopPanels={desktopPanels}
              onClose={() => setInspectorOpen(false)}
            />
          );
        }
        return null;
      })()}

      {hostShellStore ? (
        <LaunchHostThreadDialog
          open={launchDialogOpen}
          onOpenChange={setLaunchDialogOpen}
          hostShellStore={hostShellStore}
          hostShellState={hostShellState}
          device={device ?? state.device}
          defaultProjectId={activeSwitcherThread?.projectId ?? bindingState.binding?.engineProjectId ?? null}
          defaultModelSelection={state.modelSelection}
          onLaunched={handleLaunchedHostThread}
        />
      ) : null}

      <ThreadHandoffDialog
        open={handoffDialogOpen}
        onOpenChange={setHandoffDialogOpen}
        options={handoffTargetOptions}
        mode={canMoveOwnedAgentSeat ? "agent" : "thread"}
        submitting={handoffState.state === "departing"}
        error={handoffDialogError}
        onOpenPairing={onOpenPairing}
        onConfirm={handleConfirmHandoff}
      />
    </div>
  );
}
