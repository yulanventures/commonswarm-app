import {
  ArrowLeftIcon,
  ArrowRightIcon,
  BookOpenIcon,
  DownloadIcon,
  EyeIcon,
  FileIcon,
  HashIcon,
  InfoIcon,
  LockIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
  UploadIcon,
  XIcon,
} from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import {
  FILE_CONTENT_WARNING,
  type ActiveFeedTarget,
  type AgentSeatRecord,
  type AskChoiceState,
  type BrainMemoryRecord,
  type BrainPageDetail,
  type BrainTopicSummary,
  type ChannelMemberRecord,
  type ChannelRecord,
  type ConversationRecord,
  type DecisionAsk,
  type TodoItem,
  type WaitingTodoEntry,
  type WorkspaceFileRecord,
  type WorkspaceMemberRecord,
} from "../../../../packages/contracts/src/index.ts";
import {
  CHAT_ATTACHMENT_ACCEPT,
  brainLinkTopicNamesForContext,
  brainMemoriesForChannelView,
  brainTopicsForChannelView,
  canManageChannelForViewer,
  canPreviewWorkspaceFile,
  canonicalBrainTopic,
  channelAccessPermissions,
  resolveChannelAccessLists,
  fileActionErrorMessage,
  filesForChannelView,
  formatAttachmentBytes,
  formatWorkspaceFileAge,
  resolveBrainLinkTarget,
  resolveWorkspaceFileUploader,
  truncateWorkspaceFileName,
  waitingForChannelView,
  type AgentStatusIndicator,
  type AttachmentMediaResult,
  type ChannelAccessActionResult,
  type ChannelMemberTarget,
  type WorkspaceFileRemoveResult,
  type WorkspaceFileUploadResult,
} from "../../../../packages/runtime/src/index.ts";
import { ChannelAgentIdentity, ChannelAgentPicker } from "../shell/ChannelAgents.tsx";
import { ScopeBadge } from "../components/ScopeBadge.tsx";
import type { BrainTopicOpenTarget, BrainTopicSaveInput } from "../components/BrainView.tsx";
import type { LoadWorkspaceFileBlob } from "../files/FilesView.tsx";
import { Avatar, Button, DetailPane, Input, Textarea } from "../kit/index.ts";
import {
  AskCard,
  WaitingTodoCard,
  type WaitingAssignmentProps,
  type WaitingViewProps,
} from "../waiting/WaitingView.tsx";
import { startDesktopAttachmentDownload, resolveAttachmentPreviewSrc, triggerAttachmentDownload } from "./attachment-media.ts";
import { ImageLightbox } from "./ImageLightbox.tsx";
import { Markdown } from "./Markdown.tsx";

const CHANNEL_PANE_WIDTH_KEY = "commonswarm:shell:v1:channel-context-width";

export type ChannelContextTab = "waiting" | "files" | "brain" | "access";

export interface ChannelWaitingPaneData {
  readonly askContext?: (ask: DecisionAsk) => { names: string[]; inThread: boolean } | null;
  readonly waitingAsks: readonly DecisionAsk[];
  readonly waitingAskChoices: Readonly<Record<string, AskChoiceState>>;
  readonly waitingTodos: readonly WaitingTodoEntry[];
  readonly todos: readonly TodoItem[];
  readonly waitingLoaded: boolean;
  readonly waitingFailed: boolean;
  readonly workspaceWaitingCount: number;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly viewerRole: "owner" | "admin" | "member" | null;
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  readonly agentStatusActionFor?: (principalId: string) => (() => void) | null;
  readonly onOpenFeed: (target: ActiveFeedTarget) => void;
  readonly onOpenWaitingQueue: () => void;
  readonly onOpenTodoDetail: (todoId: string) => Promise<void>;
  readonly onRetryWaiting: () => Promise<void>;
  readonly onAnswerChoice: WaitingViewProps["onAnswerChoice"];
  readonly onAnswerPlainAsk: WaitingViewProps["onAnswerPlainAsk"];
  readonly onReadForAssignment: WaitingViewProps["onReadForAssignment"];
  readonly onAssignTodo: WaitingViewProps["onAssignTodo"];
  readonly onDecideApprovalEntry: WaitingViewProps["onDecideApprovalEntry"];
  readonly onAnswerOfferEntry: WaitingViewProps["onAnswerOfferEntry"];
  readonly onMarkWaitingTodoDone: WaitingViewProps["onMarkWaitingTodoDone"];
}

export interface ChannelContextPaneProps {
  readonly channel: ChannelRecord;
  readonly activeTab: ChannelContextTab;
  readonly onSelectTab: (tab: ChannelContextTab) => void;
  readonly onClose: () => void;
  readonly waiting?: ChannelWaitingPaneData | null;
  readonly files: readonly WorkspaceFileRecord[];
  readonly brainTopics: readonly BrainTopicSummary[];
  readonly activeBrainPage: BrainPageDetail | null;
  readonly brainMemories: readonly BrainMemoryRecord[];
  readonly channelMembers: readonly ChannelMemberRecord[];
  readonly channelMembersLoaded: boolean;
  readonly members: readonly WorkspaceMemberRecord[];
  readonly agents: readonly AgentSeatRecord[];
  readonly viewerUserId: string | null;
  readonly onLoadFileBlob: LoadWorkspaceFileBlob;
  readonly onRefreshFiles: () => Promise<void>;
  readonly onUploadFile: (
    file: File,
    options?: { readonly channelId?: string | null; readonly onProgress?: (status: string) => void },
  ) => Promise<WorkspaceFileUploadResult>;
  readonly onRemoveFile: (fileId: string) => Promise<WorkspaceFileRemoveResult>;
  readonly onOpenBrainTopic: (target: BrainTopicOpenTarget) => Promise<BrainPageDetail | null | void>;
  readonly onCloseBrainPage: () => void;
  readonly onSaveBrainTopic: (input: BrainTopicSaveInput) => Promise<BrainPageDetail | null | void>;
  readonly onRefreshBrainMemories?: () => Promise<unknown>;
  readonly onLoadChannelAccess: (channelId: string) => Promise<readonly ChannelMemberRecord[]>;
  readonly onAdmitChannelMembers: (
    channelId: string,
    members: readonly ChannelMemberTarget[],
  ) => Promise<ChannelAccessActionResult>;
  readonly onRemoveChannelMember: (
    channelId: string,
    member: ChannelMemberTarget,
  ) => Promise<ChannelAccessActionResult>;
}

interface PreviewState {
  readonly fileId: string;
  readonly versionN: number | null;
  readonly name: string;
  readonly url: string;
  readonly media: AttachmentMediaResult;
}

/**
 * In-channel 3rd-column drawer for channel-scoped Files, Brain Wiki (+ optional Memories),
 * and calm Agent / Member access controls on open & private channels.
 */
export function ChannelContextPane({
  channel,
  activeTab,
  onSelectTab,
  onClose,
  waiting = null,
  files,
  brainTopics,
  activeBrainPage,
  brainMemories,
  channelMembers,
  channelMembersLoaded,
  members,
  agents,
  viewerUserId,
  onLoadFileBlob,
  onRefreshFiles,
  onUploadFile,
  onRemoveFile,
  onOpenBrainTopic,
  onCloseBrainPage,
  onSaveBrainTopic,
  onRefreshBrainMemories,
  onLoadChannelAccess,
  onAdmitChannelMembers,
  onRemoveChannelMember,
}: ChannelContextPaneProps) {
  const effectiveChannelId = channel.isGeneral ? null : channel.channelId;
  const isArchived = channel.archivedAt !== null;

  const [scopeMode, setScopeMode] = useState<"all" | "channel" | "workspace">("all");
  const [refreshing, setRefreshing] = useState(false);
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);
  const [filesError, setFilesError] = useState<string | null>(null);
  const [downloadingIds, setDownloadingIds] = useState<ReadonlySet<string>>(() => new Set());
  const [removingId, setRemovingId] = useState<string | null>(null);
  const [preview, setPreview] = useState<PreviewState | null>(null);
  const previewRevokeRef = useRef<(() => void) | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Brain inline editor/viewer state
  const [brainEditing, setBrainEditing] = useState(false);
  const [brainEditingExisting, setBrainEditingExisting] = useState(false);
  const [brainEditingFileId, setBrainEditingFileId] = useState<string | null>(null);
  const [brainTopicInput, setBrainTopicInput] = useState("");
  const [brainBodyInput, setBrainBodyInput] = useState("");
  const [brainEditingChannelId, setBrainEditingChannelId] = useState<string | null>(effectiveChannelId);
  const [brainIfVersion, setBrainIfVersion] = useState<number | null>(null);
  const [brainSaving, setBrainSaving] = useState(false);
  const [brainError, setBrainError] = useState<string | null>(null);
  const [openingTopicKey, setOpeningTopicKey] = useState<string | null>(null);

  // Access tab state
  const [accessLoading, setAccessLoading] = useState(false);
  const [verifiedTab, setVerifiedTab] = useState<ChannelContextTab | null>(null);
  const [accessError, setAccessError] = useState<string | null>(null);
  const [busyAccessKeys, setBusyAccessKeys] = useState<ReadonlySet<string>>(() => new Set());

  // Reset per-channel local state when switching channels.
  useEffect(() => {
    setScopeMode("all");
    setFilesError(null);
    setBrainError(null);
    setBrainEditing(false);
    setAccessError(null);
  }, [channel.channelId]);

  // A private source must be readable by the viewer, even if their agent belongs to it.
  const verifyAccess = activeTab === "access" ? !channelMembersLoaded : channel.isPrivate;
  useEffect(() => {
    if (channel.isGeneral || !verifyAccess) {
      setAccessLoading(false);
      return;
    }
    setVerifiedTab(null);
    let cancelled = false;
    setAccessLoading(true);
    setAccessError(null);
    void onLoadChannelAccess(channel.channelId)
      .then(() => {
        if (!cancelled) setVerifiedTab(activeTab);
      })
      .catch(() => {
        if (!cancelled) setAccessError("Channel access could not be verified.");
      })
      .finally(() => {
        if (!cancelled) setAccessLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeTab, channel.channelId, channel.isGeneral, verifyAccess, onLoadChannelAccess]);

  const viewerAdmitted = channelMembers.some((member) => member.kind === "user" && member.id === viewerUserId);
  const canView = !channel.isPrivate || (viewerAdmitted &&
    (activeTab === "access" ? channelMembersLoaded : verifiedTab === activeTab));

  // Refresh files/brain lazily whenever the Brain or Files tab opens (or channel switches while open)
  // so newly written agent Brain pages and uploaded channel files appear without a manual page reload.
  useEffect(() => {
    if (activeTab !== "brain" && activeTab !== "files") return;
    void onRefreshFiles().catch(() => {});
  }, [activeTab, channel.channelId, onRefreshFiles]);

  // Load structured memories lazily when Brain tab opens (no-op when disabled on server).
  useEffect(() => {
    if (activeTab !== "brain" || !onRefreshBrainMemories) return;
    void onRefreshBrainMemories().catch(() => {});
  }, [activeTab, channel.channelId, onRefreshBrainMemories]);

  // Clean up object URL on unmount.
  useEffect(() => {
    return () => {
      if (previewRevokeRef.current) {
        previewRevokeRef.current();
        previewRevokeRef.current = null;
      }
    };
  }, []);

  const closePreview = useCallback(() => {
    if (previewRevokeRef.current) {
      previewRevokeRef.current();
      previewRevokeRef.current = null;
    }
    setPreview(null);
  }, []);

  const visibleFiles = useMemo(
    () => filesForChannelView(files, effectiveChannelId, channel.isGeneral ? "all" : scopeMode),
    [files, effectiveChannelId, channel.isGeneral, scopeMode],
  );

  const visibleTopics = useMemo(
    () => brainTopicsForChannelView(brainTopics, effectiveChannelId, channel.isGeneral ? "all" : scopeMode),
    [brainTopics, effectiveChannelId, channel.isGeneral, scopeMode],
  );

  const visibleMemories = useMemo(
    () => brainMemoriesForChannelView(brainMemories, effectiveChannelId, channel.isGeneral ? "all" : scopeMode),
    [brainMemories, effectiveChannelId, channel.isGeneral, scopeMode],
  );

  const channelWaiting = useMemo(
    () =>
      waiting
        ? waitingForChannelView(channel, waiting.waitingAsks, waiting.waitingTodos)
        : { asks: [], todos: [], count: 0 },
    [channel, waiting],
  );

  const fullTodosById = useMemo(() => {
    const map = new Map<string, TodoItem>();
    if (!waiting) return map;
    for (const todo of waiting.todos) {
      map.set(todo.todoId.toLowerCase(), todo);
    }
    return map;
  }, [waiting]);

  const waitingAssignment = useMemo<WaitingAssignmentProps | null>(() => {
    if (!waiting) return null;
    return {
      members,
      agents,
      viewerUserId,
      viewerRole: waiting.viewerRole,
      onReadForAssignment: waiting.onReadForAssignment,
      onAssignTodo: waiting.onAssignTodo,
    };
  }, [waiting, members, agents, viewerUserId]);

  const brainMarkdownContext = useMemo(
    () => ({ brainTopics: brainLinkTopicNamesForContext(brainTopics, effectiveChannelId) }),
    [brainTopics, effectiveChannelId],
  );

  // Only show activeBrainPage inline if it belongs to this channel or Workspace base.
  const scopedActivePage = useMemo(() => {
    if (!activeBrainPage) return null;
    if (activeBrainPage.scope === "workspace") return activeBrainPage;
    if (effectiveChannelId && activeBrainPage.channelId?.toLowerCase() === effectiveChannelId.toLowerCase()) {
      return activeBrainPage;
    }
    return null;
  }, [activeBrainPage, effectiveChannelId]);

  const viewerRole = useMemo(
    () =>
      viewerUserId
        ? (members.find((m) => m.userId.toLowerCase() === viewerUserId.toLowerCase() && m.revokedAt === null)?.role ?? null)
        : null,
    [members, viewerUserId],
  );

  const canManage = useMemo(
    () =>
      canManageChannelForViewer({
        channel,
        channelMembers,
        viewerUserId,
        viewerRole,
        roster: agents,
      }),
    [channel, channelMembers, viewerUserId, viewerRole, agents],
  );

  const accessPerms = useMemo(
    () => channelAccessPermissions({ channel, canManage: channelMembersLoaded && canManage }),
    [channel, channelMembersLoaded, canManage],
  );

  const { admittedAgents, availableAgents, admittedHumans, availableHumans } = useMemo(
    () => resolveChannelAccessLists({ channelMembers, agents, members }),
    [channelMembers, agents, members],
  );

  const handleFilePicked = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0] ?? null;
    event.target.value = "";
    if (!file || uploadStatus !== null || isArchived) return;
    setFilesError(null);
    setUploadStatus(`Uploading ${file.name}…`);
    try {
      const result = await onUploadFile(file, {
        channelId: effectiveChannelId,
        onProgress: (status) => setUploadStatus(status),
      });
      if (result.status === "refused") {
        setFilesError(result.message);
      }
    } catch (error) {
      setFilesError(fileActionErrorMessage(error, "upload"));
    } finally {
      setUploadStatus(null);
    }
  };

  const handleDownload = async (file: WorkspaceFileRecord) => {
    if (downloadingIds.has(file.fileId)) return;
    setFilesError(null);
    setDownloadingIds((prev) => new Set(prev).add(file.fileId));
    try {
      const desktop = startDesktopAttachmentDownload({
        fileId: file.fileId, versionN: file.currentVersion, filename: file.name,
      });
      if (desktop) {
        await desktop;
        return;
      }
      const media = await onLoadFileBlob({
        fileId: file.fileId,
        versionN: file.currentVersion ?? null,
        sizeBytes: file.sizeBytes,
        purpose: "download",
        forceFresh: true,
      });
      triggerAttachmentDownload(media, file.name);
    } catch (error) {
      setFilesError(fileActionErrorMessage(error, "download"));
    } finally {
      setDownloadingIds((prev) => {
        if (!prev.has(file.fileId)) return prev;
        const next = new Set(prev);
        next.delete(file.fileId);
        return next;
      });
    }
  };

  const handlePreview = async (file: WorkspaceFileRecord) => {
    if (!canPreviewWorkspaceFile(file)) return;
    setFilesError(null);
    try {
      const media = await onLoadFileBlob({
        fileId: file.fileId,
        versionN: file.currentVersion ?? null,
        sizeBytes: file.sizeBytes,
        purpose: "preview",
      });
      const resolved = resolveAttachmentPreviewSrc(media);
      if (!resolved) {
        throw new Error("No preview media returned.");
      }
      if (previewRevokeRef.current) previewRevokeRef.current();
      previewRevokeRef.current = resolved.revoke;
      setPreview({ fileId: file.fileId, versionN: file.currentVersion ?? null, name: file.name, url: resolved.src, media });
    } catch (error) {
      setFilesError(fileActionErrorMessage(error, "preview"));
    }
  };

  const handleRemoveFile = async (file: WorkspaceFileRecord) => {
    if (removingId !== null) return;
    setRemovingId(file.fileId);
    setFilesError(null);
    try {
      const result = await onRemoveFile(file.fileId);
      if (result.status === "refused") {
        setFilesError(result.message);
      }
    } catch (error) {
      setFilesError(fileActionErrorMessage(error, "remove"));
    } finally {
      setRemovingId(null);
    }
  };

  const handleOpenTopic = useCallback(
    async (target: BrainTopicOpenTarget) => {
      const key = target.fileId ?? `${target.channelId ?? "workspace"}:${target.topic ?? ""}`;
      setOpeningTopicKey(key);
      setBrainError(null);
      setBrainEditing(false);
      try {
        await onOpenBrainTopic(target);
      } catch (error) {
        setBrainError(error instanceof Error ? error.message : "Could not open page.");
      } finally {
        setOpeningTopicKey((curr) => (curr === key ? null : curr));
      }
    },
    [onOpenBrainTopic],
  );

  const handleOpenBrainLink = useCallback(
    (clickedTopic: string) => {
      const resolved = resolveBrainLinkTarget(clickedTopic, brainTopics, effectiveChannelId);
      if (resolved) {
        void handleOpenTopic({
          ...(resolved.fileId ? { fileId: resolved.fileId } : {}),
          topic: resolved.topic,
          channelId: resolved.channelId,
        });
      } else {
        void handleOpenTopic({ topic: clickedTopic, channelId: effectiveChannelId });
      }
    },
    [brainTopics, effectiveChannelId, handleOpenTopic],
  );

  const startNewBrainPage = () => {
    if (isArchived) return;
    setBrainError(null);
    setBrainEditingExisting(false);
    setBrainEditingFileId(null);
    setBrainTopicInput("");
    setBrainBodyInput("");
    setBrainEditingChannelId(effectiveChannelId);
    setBrainIfVersion(null);
    setBrainEditing(true);
  };

  const startEditBrainPage = (page: BrainPageDetail) => {
    if (page.scope === "channel" && isArchived) return;
    setBrainError(null);
    setBrainEditingExisting(true);
    setBrainEditingFileId(page.fileId ?? null);
    setBrainTopicInput(page.topic);
    setBrainBodyInput(page.body);
    setBrainEditingChannelId(page.channelId);
    setBrainIfVersion(page.currentVersion ?? null);
    setBrainEditing(true);
  };

  const handleSaveBrain = async (event: FormEvent) => {
    event.preventDefault();
    if (brainSaving) return;
    setBrainError(null);
    let normalized: string;
    try {
      normalized = canonicalBrainTopic(brainTopicInput);
    } catch (error) {
      setBrainError(error instanceof Error ? error.message : "Invalid topic slug.");
      return;
    }
    setBrainSaving(true);
    try {
      await onSaveBrainTopic({
        ...(brainEditingExisting && brainEditingFileId ? { fileId: brainEditingFileId } : {}),
        topic: normalized,
        body: brainBodyInput,
        channelId: brainEditingChannelId,
        ...(brainEditingExisting && brainIfVersion !== null ? { ifVersion: brainIfVersion } : {}),
      });
      setBrainEditing(false);
    } catch (error) {
      setBrainError(error instanceof Error ? error.message : "Could not save page.");
    } finally {
      setBrainSaving(false);
    }
  };

  const runAccessMutation = async (
    key: string,
    fn: () => Promise<ChannelAccessActionResult>,
  ) => {
    if (busyAccessKeys.has(key)) return;
    setAccessError(null);
    setBusyAccessKeys((prev) => new Set(prev).add(key));
    try {
      const res = await fn();
      if (!res.ok) setAccessError(res.message);
    } catch (error) {
      setAccessError(error instanceof Error ? error.message : "Could not update channel access.");
    } finally {
      setBusyAccessKeys((prev) => {
        if (!prev.has(key)) return prev;
        const next = new Set(prev);
        next.delete(key);
        return next;
      });
    }
  };

  const now = Date.now();
  const ChannelGlyph = channel.isPrivate ? LockIcon : HashIcon;
  const effectiveTab: ChannelContextTab =
    channel.isGeneral && activeTab === "access"
      ? "files"
      : !waiting && activeTab === "waiting"
        ? "files"
        : activeTab;

  const tabs = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const opener = document.activeElement;
    const panel = tabs.current?.closest("[data-detail-pane]");
    return () => {
      if (opener instanceof HTMLElement && panel?.contains(document.activeElement)) opener.focus();
    };
  }, []);
  useLayoutEffect(() => {
    tabs.current?.querySelector<HTMLButtonElement>('[aria-selected="true"]')?.focus();
  }, [effectiveTab]);
  useEffect(() => {
    const dismiss = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented || event.isComposing || preview) return;
      if (event.target instanceof Element && event.target.closest('[role="dialog"], [role="menu"], [role="alertdialog"]')) return;
      onClose();
    };
    window.addEventListener("keydown", dismiss);
    return () => window.removeEventListener("keydown", dismiss);
  }, [onClose, preview]);

  return (
    <>
      <DetailPane
        slot="channel-context-pane"
        resizeSlot="channel-context-resize"
        storageKey={CHANNEL_PANE_WIDTH_KEY}
        aria-label={canView ? `#${channel.name} details` : "Channel details"}
        resizeLabel="Resize channel panel"
        defaultWidth={400}
        minWidth={320}
        maxWidth={640}
        mobileMode="overlay"
      >
        <div data-slot="channel-pane-header">
          <div ref={tabs} data-slot="channel-pane-tabs" role="tablist" aria-label="Channel views"
            onKeyDown={(event) => {
              const buttons = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
              const index = buttons.findIndex((button) => button === event.target);
              if (index < 0) return;
              const next = event.key === "Home" ? 0 : event.key === "End" ? buttons.length - 1
                : event.key === "ArrowRight" ? (index + 1) % buttons.length
                : event.key === "ArrowLeft" ? (index + buttons.length - 1) % buttons.length : null;
              if (next === null) return;
              event.preventDefault();
              buttons[next]?.click();
            }}>
            {waiting ? (
              <button
                type="button"
                role="tab"
                tabIndex={effectiveTab === "waiting" ? 0 : -1} aria-selected={effectiveTab === "waiting"}
                data-slot="channel-pane-tab"
                data-channel-tab="waiting"
                onClick={() => onSelectTab("waiting")}
              >
                <span>Waiting</span>
                {canView && channelWaiting.count > 0 ? (
                  <span data-slot="channel-waiting-count">{channelWaiting.count}</span>
                ) : null}
              </button>
            ) : null}
            <button
              type="button"
              role="tab"
              tabIndex={effectiveTab === "files" ? 0 : -1} aria-selected={effectiveTab === "files"}
              data-slot="channel-pane-tab"
              data-channel-tab="files"
              onClick={() => onSelectTab("files")}
            >
              Files
            </button>
            <button
              type="button"
              role="tab"
              tabIndex={effectiveTab === "brain" ? 0 : -1} aria-selected={effectiveTab === "brain"}
              data-slot="channel-pane-tab"
              data-channel-tab="brain"
              onClick={() => onSelectTab("brain")}
            >
              Brain
            </button>
            {!channel.isGeneral ? (
              <button
                type="button"
                role="tab"
                tabIndex={effectiveTab === "access" ? 0 : -1} aria-selected={effectiveTab === "access"}
                data-slot="channel-pane-tab"
                data-channel-tab="access"
                onClick={() => onSelectTab("access")}
              >
                {channel.isPrivate ? "Members" : "Agents"}
              </button>
            ) : null}
          </div>
          <div data-slot="channel-pane-header-right">
            {isArchived ? <span data-slot="brain-archived-badge">Archived</span> : null}
            <Button tone="quiet" size="xs" iconOnly aria-label="Close panel" onClick={onClose}>
              <XIcon className="size-3.5" aria-hidden="true" />
            </Button>
          </div>
        </div>

        {!canView && (
          <div data-slot="channel-pane-empty" role="status">
            {accessError ?? (channelMembersLoaded && !viewerAdmitted ? "Channel access could not be verified."
              : accessLoading || verifiedTab !== activeTab ? "Loading…" : "Channel unavailable")}
          </div>
        )}
        {canView && effectiveTab === "waiting" && waiting && waitingAssignment ? (
          <div
            data-slot="channel-pane-body"
            data-channel-pane-waiting=""
            role="tabpanel"
            aria-label={`Waiting in #${channel.name}`}
          >
            {waiting.waitingFailed ? (
              <div data-slot="waiting-notice" role="status">
                <span>Waiting queue did not load.</span>
                <Button tone="secondary" size="xs" onClick={() => void waiting.onRetryWaiting()}>
                  Try again
                </Button>
              </div>
            ) : null}

            {channelWaiting.asks.length > 0 ? (
              <section data-slot="waiting-section" aria-label={`Questions in #${channel.name}`}>
                <h3 data-slot="waiting-section-head">
                  <span>Questions</span>
                  <span data-slot="waiting-section-count">{channelWaiting.asks.length}</span>
                </h3>
                {channelWaiting.asks.map((ask) => (
                  <AskCard
                    key={ask.signal_id}
                    ask={ask}
                    choiceState={waiting.waitingAskChoices[ask.signal_id.toLowerCase()] ?? null}
                    agentStatus={
                      ask.from.kind === "agent" && waiting.agentStatusFor
                        ? waiting.agentStatusFor(ask.from.id)
                        : null
                    }
                    onOpenAgentStatus={
                      ask.from.kind === "agent" && waiting.agentStatusActionFor
                        ? waiting.agentStatusActionFor(ask.from.id)
                        : null
                    }
                    channels={waiting.channels}
                    conversations={waiting.conversations}
                    markdownContext={brainMarkdownContext}
                    ownedAgentContext={waiting.askContext?.(ask)}
                    onOpenFeed={waiting.onOpenFeed}
                    onOpenBrainTopic={(topic) => {
                      const resolved = resolveBrainLinkTarget(topic, brainTopics, effectiveChannelId);
                      void onOpenBrainTopic(
                        resolved
                          ? { fileId: resolved.fileId, topic: resolved.topic, channelId: resolved.channelId }
                          : { topic, channelId: null },
                      );
                      onSelectTab("brain");
                    }}
                    onAnswerChoice={waiting.onAnswerChoice}
                    onAnswerPlainAsk={waiting.onAnswerPlainAsk}
                  />
                ))}
              </section>
            ) : null}

            {channelWaiting.todos.length > 0 ? (
              <section data-slot="waiting-section" aria-label={`To-dos waiting in #${channel.name}`}>
                <h3 data-slot="waiting-section-head">
                  <span>To-dos waiting on you</span>
                  <span data-slot="waiting-section-count">{channelWaiting.todos.length}</span>
                </h3>
                {channelWaiting.todos.map((entry) => (
                  <WaitingTodoCard
                    key={entry.todo_id}
                    assignment={waitingAssignment}
                    entry={entry}
                    fullTodo={fullTodosById.get(entry.todo_id.toLowerCase()) ?? null}
                    channels={waiting.channels}
                    conversations={waiting.conversations}
                    viewerUserId={viewerUserId}
                    hidePlace
                    onOpenFeed={waiting.onOpenFeed}
                    onOpenDetail={waiting.onOpenTodoDetail}
                    onDecideApprovalEntry={waiting.onDecideApprovalEntry}
                    onAnswerOfferEntry={waiting.onAnswerOfferEntry}
                    onMarkWaitingTodoDone={waiting.onMarkWaitingTodoDone}
                  />
                ))}
              </section>
            ) : null}

            {channelWaiting.count === 0 && waiting.waitingLoaded && !waiting.waitingFailed ? (
              <div data-slot="waiting-notice" data-channel-waiting-empty="">
                <span>Nothing waiting in #{channel.name}.</span>
              </div>
            ) : null}

            <div data-slot="channel-waiting-footer">
              <Button
                tone="dashed"
                size="sm"
                data-channel-open-queue=""
                onClick={waiting.onOpenWaitingQueue}
              >
                <span>
                  {waiting.workspaceWaitingCount > channelWaiting.count
                    ? `Open queue (${waiting.workspaceWaitingCount})`
                    : "Open queue"}
                </span>
                <ArrowRightIcon className="size-3.5" aria-hidden="true" />
              </Button>
            </div>
          </div>
        ) : null}

        {canView && effectiveTab === "files" ? (
          <div data-slot="channel-pane-body" role="tabpanel" aria-label="Channel files">
            <input
              ref={fileInputRef}
              type="file"
              accept={CHAT_ATTACHMENT_ACCEPT}
              className="sr-only"
              aria-label="Upload file to channel"
              tabIndex={-1}
              onChange={(event) => void handleFilePicked(event)}
            />

            <div data-slot="channel-pane-actions">
              <Button
                tone="secondary"
                size="xs"
                disabled={isArchived || uploadStatus !== null}
                data-channel-file-upload=""
                onClick={() => fileInputRef.current?.click()}
              >
                <UploadIcon className="size-3.5" aria-hidden="true" />
                {uploadStatus ? "Uploading…" : "Upload"}
              </Button>
              <Button
                tone="quiet"
                size="xs"
                iconOnly
                disabled={refreshing}
                aria-label="Refresh files"
                onClick={() => {
                  setRefreshing(true);
                  void onRefreshFiles().finally(() => setRefreshing(false));
                }}
              >
                <RefreshCwIcon className="size-3.5" aria-hidden="true" />
              </Button>
            </div>

            {!channel.isGeneral ? (
              <div data-slot="scope-filter" role="group" aria-label="Filter channel files by scope">
                <button
                  type="button"
                  data-slot="scope-filter-chip"
                  aria-pressed={scopeMode === "all"}
                  onClick={() => setScopeMode("all")}
                >
                  All
                </button>
                <button
                  type="button"
                  data-slot="scope-filter-chip"
                  aria-pressed={scopeMode === "channel"}
                  onClick={() => setScopeMode("channel")}
                >
                  <ChannelGlyph data-slot="scope-badge-icon" aria-hidden="true" />
                  <span>{channel.slug}</span>
                </button>
                <button
                  type="button"
                  data-slot="scope-filter-chip"
                  aria-pressed={scopeMode === "workspace"}
                  onClick={() => setScopeMode("workspace")}
                >
                  Workspace
                </button>
              </div>
            ) : null}

            {filesError ? (
              <p role="alert" data-slot="brain-error">
                {filesError}
              </p>
            ) : null}

            {visibleFiles.length > 0 ? (
              <>
                <p role="note" data-slot="files-warning">
                  <InfoIcon data-slot="files-warning-icon" aria-hidden="true" />
                  <span>{FILE_CONTENT_WARNING}</span>
                </p>
                <ul data-slot="channel-file-rows" aria-label="Channel files">
                  {visibleFiles.map((file) => {
                    const canPreview = canPreviewWorkspaceFile(file);
                    const uploader = resolveWorkspaceFileUploader(file, members, agents);
                    const age = formatWorkspaceFileAge(file.uploadedAt, now);
                    const fileReadOnly = file.scope === "channel" && isArchived;

                    return (
                      <li
                        key={file.fileId}
                        data-slot="channel-file-row"
                        data-file-id={file.fileId}
                        data-file-scope={file.scope}
                      >
                        <div data-slot="channel-file-main">
                          <FileIcon data-slot="channel-file-glyph" aria-hidden="true" />
                          <div data-slot="channel-file-body">
                            <div data-slot="file-head">
                              <span data-slot="file-name" title={file.name}>
                                {truncateWorkspaceFileName(file.name, 40)}
                              </span>
                              <ScopeBadge
                                scope={file.scope}
                                channelSlug={file.channelSlug ?? (file.scope === "channel" ? channel.slug : null)}
                                isPrivate={file.scope === "channel" ? channel.isPrivate : false}
                              />
                            </div>
                            <div data-slot="file-meta">
                              <span>{formatAttachmentBytes(file.sizeBytes) || "0 B"}</span>
                              {uploader ? (
                                <>
                                  <span aria-hidden="true">·</span>
                                  <span>{uploader}</span>
                                </>
                              ) : null}
                              {age.relative ? (
                                <>
                                  <span aria-hidden="true">·</span>
                                  <span>{age.relative}</span>
                                </>
                              ) : null}
                            </div>
                          </div>
                        </div>
                        <div data-slot="channel-file-actions">
                          {canPreview ? (
                            <Button
                              tone="quiet"
                              size="xs"
                              iconOnly
                              aria-label={`Preview ${file.name}`}
                              onClick={() => void handlePreview(file)}
                            >
                              <EyeIcon className="size-3.5" aria-hidden="true" />
                            </Button>
                          ) : null}
                          <Button
                            tone="quiet"
                            size="xs"
                            iconOnly
                            disabled={downloadingIds.has(file.fileId)}
                            aria-label={`Download ${file.name}`}
                            onClick={() => void handleDownload(file)}
                          >
                            <DownloadIcon className="size-3.5" aria-hidden="true" />
                          </Button>
                          {!fileReadOnly ? (
                            <Button
                              tone="quiet"
                              size="xs"
                              iconOnly
                              disabled={removingId === file.fileId}
                              aria-label={`Remove ${file.name}`}
                              onClick={() => void handleRemoveFile(file)}
                            >
                              <Trash2Icon className="size-3.5" aria-hidden="true" />
                            </Button>
                          ) : null}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </>
            ) : (
              <div data-slot="channel-pane-empty">No files</div>
            )}
          </div>
        ) : null}

        {canView && effectiveTab === "brain" ? (
          <div data-slot="channel-pane-body" role="tabpanel" aria-label="Channel Brain">
            {brainEditing ? (
              <form data-slot="channel-brain-editor" onSubmit={(event) => void handleSaveBrain(event)}>
                <div data-slot="channel-pane-actions">
                  <ScopeBadge
                    scope={brainEditingChannelId ? "channel" : "workspace"}
                    channelSlug={brainEditingChannelId ? channel.slug : null}
                    isPrivate={Boolean(brainEditingChannelId && channel.isPrivate)}
                  />
                  {brainEditingExisting ? <span data-slot="brain-row-slug">{brainTopicInput}</span> : null}
                </div>
                {!brainEditingExisting ? (
                  <Input
                    value={brainTopicInput}
                    onChange={(event) => setBrainTopicInput(event.target.value)}
                    placeholder="topic-slug"
                    aria-label="Topic slug"
                    required
                    data-channel-brain-topic=""
                  />
                ) : null}
                <Textarea
                  size="sm"
                  data-slot="brain-textarea"
                  rows={12}
                  value={brainBodyInput}
                  onChange={(event) => setBrainBodyInput(event.target.value)}
                  placeholder="# Heading"
                  aria-label="Page content"
                  data-channel-brain-body=""
                />
                {brainError ? (
                  <p role="alert" data-slot="brain-error">
                    {brainError}
                  </p>
                ) : null}
                <div data-slot="brain-editor-actions">
                  <Button type="submit" tone="primary" size="xs" disabled={brainSaving} data-channel-brain-save="">
                    {brainSaving ? "Saving…" : "Save"}
                  </Button>
                  <Button
                    type="button"
                    tone="secondary"
                    size="xs"
                    disabled={brainSaving}
                    onClick={() => setBrainEditing(false)}
                  >
                    Cancel
                  </Button>
                </div>
              </form>
            ) : scopedActivePage ? (
              <div data-slot="channel-brain-viewer">
                <div data-slot="channel-pane-actions">
                  <Button tone="quiet" size="xs" onClick={onCloseBrainPage}>
                    <ArrowLeftIcon className="size-3.5" aria-hidden="true" />
                    Back
                  </Button>
                  <Button
                    tone="secondary"
                    size="xs"
                    disabled={scopedActivePage.scope === "channel" && isArchived}
                    data-channel-brain-edit=""
                    onClick={() => startEditBrainPage(scopedActivePage)}
                  >
                    <PencilIcon className="size-3.5" aria-hidden="true" />
                    Edit
                  </Button>
                </div>
                <div data-slot="channel-brain-viewer-head">
                  <h4 data-slot="brain-pane-title">{scopedActivePage.title}</h4>
                  <ScopeBadge
                    scope={scopedActivePage.scope}
                    channelSlug={scopedActivePage.channelSlug ?? (scopedActivePage.scope === "channel" ? channel.slug : null)}
                    isPrivate={scopedActivePage.scope === "channel" ? channel.isPrivate : false}
                  />
                </div>
                {brainError ? (
                  <p role="alert" data-slot="brain-error">
                    {brainError}
                  </p>
                ) : null}
                <Markdown
                  text={scopedActivePage.body}
                  context={brainMarkdownContext}
                  onOpenTopic={handleOpenBrainLink}
                />
              </div>
            ) : (
              <>
                <div data-slot="channel-pane-actions">
                  <Button
                    tone="secondary"
                    size="xs"
                    disabled={isArchived}
                    data-channel-brain-new=""
                    onClick={startNewBrainPage}
                  >
                    <PlusIcon className="size-3.5" aria-hidden="true" />
                    New page
                  </Button>
                </div>

                {!channel.isGeneral ? (
                  <div data-slot="scope-filter" role="group" aria-label="Filter channel Brain by scope">
                    <button
                      type="button"
                      data-slot="scope-filter-chip"
                      aria-pressed={scopeMode === "all"}
                      onClick={() => setScopeMode("all")}
                    >
                      All
                    </button>
                    <button
                      type="button"
                      data-slot="scope-filter-chip"
                      aria-pressed={scopeMode === "channel"}
                      onClick={() => setScopeMode("channel")}
                    >
                      <ChannelGlyph data-slot="scope-badge-icon" aria-hidden="true" />
                      <span>{channel.slug}</span>
                    </button>
                    <button
                      type="button"
                      data-slot="scope-filter-chip"
                      aria-pressed={scopeMode === "workspace"}
                      onClick={() => setScopeMode("workspace")}
                    >
                      Workspace
                    </button>
                  </div>
                ) : null}

                {brainError ? (
                  <p role="alert" data-slot="brain-error">
                    {brainError}
                  </p>
                ) : null}

                {visibleTopics.length > 0 ? (
                  <ul data-slot="brain-rows" aria-label="Channel Brain pages">
                    {visibleTopics.map((item) => {
                      const key = item.fileId ?? `${item.channelId ?? "workspace"}:${item.topic}`;
                      return (
                        <li key={key} data-slot="brain-row-item">
                          <button
                            type="button"
                            data-slot="brain-row"
                            data-topic={item.topic}
                            data-brain-scope={item.scope}
                            disabled={openingTopicKey === key}
                            onClick={() =>
                              void handleOpenTopic({
                                ...(item.fileId ? { fileId: item.fileId } : {}),
                                topic: item.topic,
                                channelId: item.channelId,
                              })
                            }
                          >
                            <BookOpenIcon data-slot="brain-row-glyph" aria-hidden="true" />
                            <span data-slot="brain-row-body">
                              <span data-slot="brain-row-head">
                                <span data-slot="brain-row-title">{item.title}</span>
                                <ScopeBadge
                                  scope={item.scope}
                                  channelSlug={item.channelSlug ?? (item.scope === "channel" ? channel.slug : null)}
                                  isPrivate={item.scope === "channel" ? channel.isPrivate : false}
                                />
                              </span>
                              <span data-slot="brain-row-meta">
                                <span data-slot="brain-row-slug">{item.topic}</span>
                              </span>
                            </span>
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                ) : visibleMemories.length === 0 ? (
                  <div data-slot="channel-pane-empty">No Brain pages</div>
                ) : null}

                {visibleMemories.length > 0 ? (
                  <section data-slot="brain-memories" aria-label="Memories">
                    <h3 data-slot="brain-section-heading">Memories</h3>
                    <ul data-slot="brain-memory-rows">
                      {visibleMemories.map((memory) => (
                        <li
                          key={memory.memoryId}
                          data-slot="brain-memory-row"
                          data-memory-id={memory.memoryId}
                          data-memory-scope={memory.scope}
                        >
                          <div data-slot="brain-memory-head">
                            <span data-slot="brain-memory-subject">{memory.subject || memory.kind}</span>
                            <ScopeBadge
                              scope={memory.scope}
                              channelSlug={memory.channelSlug ?? (memory.scope === "channel" ? channel.slug : null)}
                              isPrivate={memory.scope === "channel" ? channel.isPrivate : false}
                            />
                          </div>
                          <p data-slot="brain-memory-statement">{memory.statement}</p>
                        </li>
                      ))}
                    </ul>
                  </section>
                ) : null}
              </>
            )}
          </div>
        ) : null}

        {canView && effectiveTab === "access" && !channel.isGeneral ? (
          <div data-slot="channel-pane-body" role="tabpanel" aria-label="Channel access">
            {accessError ? (
              <p role="alert" data-slot="brain-error">
                {accessError}
              </p>
            ) : null}

            {accessLoading && !channelMembersLoaded ? (
              <div data-slot="channel-pane-empty">Loading…</div>
            ) : (
              <>
                <section data-slot="channel-access-section" aria-label={`Agents in #${channel.slug}`}>
                  <div data-slot="channel-access-heading">
                    <h4 data-slot="brain-section-heading">In #{channel.slug}</h4>
                    <span data-slot="channel-access-count">{admittedAgents.length}</span>
                  </div>
                  {admittedAgents.length === 0 ? (
                    <div data-slot="channel-pane-empty">No agents in #{channel.slug}</div>
                  ) : (
                    <ul data-slot="channel-access-rows">
                      {admittedAgents.map((agent) => {
                        const key = `remove:agent:${agent.id}`;
                        return (
                          <li key={agent.id} data-slot="channel-access-row" data-member-kind="agent" data-admitted="">
                            <ChannelAgentIdentity id={agent.id} name={agent.name} admitted />
                            {accessPerms.canManageAgents ? (
                              <Button
                                tone="quiet"
                                size="xs"
                                disabled={accessLoading || busyAccessKeys.size > 0}
                                aria-label={`Remove ${agent.name} from #${channel.slug}`}
                                data-channel-agent-remove={agent.id}
                                onClick={() =>
                                  void runAccessMutation(key, () =>
                                    onRemoveChannelMember(channel.channelId, { kind: "agent", id: agent.id }),
                                  )
                                }
                              >
                                Remove
                              </Button>
                            ) : null}
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </section>

                {accessPerms.canManageAgents && availableAgents.length > 0 ? (
                  <section data-slot="channel-access-section" aria-label={`Agents not in #${channel.slug}`}>
                    <div data-slot="channel-access-heading">
                      <h4 data-slot="brain-section-heading">Not in #{channel.slug}</h4>
                      <span data-slot="channel-access-count">{availableAgents.length}</span>
                    </div>
                    <ChannelAgentPicker
                      agents={availableAgents}
                      disabled={accessLoading || busyAccessKeys.size > 0}
                      onPick={(id) => void runAccessMutation(`admit:agent:${id}`, () =>
                        onAdmitChannelMembers(channel.channelId, [{ kind: "agent", id }]),
                      )}
                    />
                  </section>
                ) : null}

                {channel.isPrivate ? (
                  <>
                    <section data-slot="channel-access-section" aria-label={`People in #${channel.slug}`}>
                      <div data-slot="channel-access-heading">
                        <h4 data-slot="brain-section-heading">People in #{channel.slug}</h4>
                        <span data-slot="channel-access-count">{admittedHumans.length}</span>
                      </div>
                      {admittedHumans.length === 0 ? (
                        <div data-slot="channel-pane-empty">No people in #{channel.slug}</div>
                      ) : (
                        <ul data-slot="channel-access-rows">
                          {admittedHumans.map((person) => {
                            const key = `remove:user:${person.id}`;
                            return (
                              <li
                                key={person.id}
                                data-slot="channel-access-row"
                                data-member-kind="user"
                                data-admitted=""
                              >
                                <div data-slot="channel-access-person">
                                  <Avatar id={person.id} name={person.name} size="sm" cutout="ground" />
                                  <span data-slot="channel-access-name">{person.name}</span>
                                </div>
                                {accessPerms.canManageHumans ? (
                                  <Button
                                    tone="quiet"
                                    size="xs"
                                    disabled={accessLoading || busyAccessKeys.size > 0}
                                    aria-label={`Remove ${person.name} from #${channel.slug}`}
                                    data-channel-user-remove={person.id}
                                    onClick={() =>
                                      void runAccessMutation(key, () =>
                                        onRemoveChannelMember(channel.channelId, { kind: "user", id: person.id }),
                                      )
                                    }
                                  >
                                    Remove
                                  </Button>
                                ) : null}
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </section>

                    {accessPerms.canManageHumans && availableHumans.length > 0 ? (
                      <section data-slot="channel-access-section" aria-label={`People not in #${channel.slug}`}>
                        <div data-slot="channel-access-heading">
                          <h4 data-slot="brain-section-heading">People not in #{channel.slug}</h4>
                          <span data-slot="channel-access-count">{availableHumans.length}</span>
                        </div>
                        <ul data-slot="channel-access-rows" aria-label="Available people">
                          {availableHumans.map((person) => {
                            const key = `admit:user:${person.userId}`;
                            return (
                              <li key={person.userId} data-slot="channel-access-row" data-member-kind="user">
                                <div data-slot="channel-access-person">
                                  <Avatar id={person.userId} name={person.displayName} size="sm" cutout="ground" />
                                  <span data-slot="channel-access-name">{person.displayName}</span>
                                </div>
                                <Button
                                  tone="secondary"
                                  size="xs"
                                  disabled={accessLoading || busyAccessKeys.size > 0}
                                  aria-label={`Add ${person.displayName} to #${channel.slug}`}
                                  data-channel-user-admit={person.userId}
                                  onClick={() =>
                                    void runAccessMutation(key, () =>
                                      onAdmitChannelMembers(channel.channelId, [
                                        { kind: "user", id: person.userId },
                                      ]),
                                    )
                                  }
                                >
                                  Add
                                </Button>
                              </li>
                            );
                          })}
                        </ul>
                      </section>
                    ) : null}
                  </>
                ) : null}
              </>
            )}
          </div>
        ) : null}
      </DetailPane>

      {canView && preview ? (
        <ImageLightbox
          images={[
            {
              id: preview.fileId,
              name: preview.name,
              src: preview.url,
              onDownload: () => {
                const desktop = startDesktopAttachmentDownload({
                  fileId: preview.fileId, versionN: preview.versionN, filename: preview.name,
                });
                if (desktop) void desktop.catch(() => {});
                else triggerAttachmentDownload(preview.media, preview.name);
              },
            },
          ]}
          initialIndex={0}
          onClose={closePreview}
        />
      ) : null}
    </>
  );
}
