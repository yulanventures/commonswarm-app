import { useCallback, useEffect, useMemo } from "react";
import type {
  ActiveFeedTarget,
  AgentSeatRecord,
  BrainMemoryRecord,
  BrainPageDetail,
  BrainTopicSummary,
  ChannelMemberRecord,
  ChannelRecord,
  ConversationRecord,
  SignalReactionActor,
  SignalRecord,
  WorkspaceFileRecord,
  WorkspaceMemberRecord,
} from "../../../../packages/contracts/src/index.ts";
import {
  brainLinkTopicNamesForContext,
  eligibleAttachmentFilesForChannel,
  feedAttachmentEligibility,
  resolveBrainLinkTarget,
  signalReplyMode,
  workspaceMentionTargets,
  type AgentStatusIndicator,
  type ChannelAccessActionResult,
  type ChannelMemberTarget,
  type ComposerDraftScope,
  type ComposerDraftStore,
  type StagedChatAttachment,
  type UnreadReadCursor,
  type WorkspaceFileRemoveResult,
  type WorkspaceFileUploadResult,
} from "../../../../packages/runtime/src/index.ts";
import type { BrainTopicOpenTarget, BrainTopicSaveInput } from "../components/BrainView.tsx";
import type { LoadWorkspaceFileBlob } from "../files/FilesView.tsx";
import {
  ChannelContextPane,
  type ChannelContextTab,
  type ChannelWaitingPaneData,
} from "./ChannelContextPane.tsx";
import { Composer, type ComposerExistingAttachment, type ComposerSendOptions } from "./Composer.tsx";
import type { MarkdownContext, MessageMentions } from "./Markdown.tsx";
import type { MentionCandidate } from "./mention-query.ts";
import type { LoadAttachmentBlob } from "./MessageAttachments.tsx";
import type { ToggleReactionHandler } from "./MessageReactions.tsx";
import { ThreadPanel } from "./ThreadPanel.tsx";
import { PlaceTitle, Timeline } from "./Timeline.tsx";

export interface ChatViewProps {
  readonly activeFeed: ActiveFeedTarget | null;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly signals: readonly SignalRecord[];
  readonly nextCursor: string | null;
  readonly activeThreadRootId: string | null;
  readonly brainTopics: readonly BrainTopicSummary[];
  readonly activeBrainPage?: BrainPageDetail | null;
  readonly brainMemories?: readonly BrainMemoryRecord[];
  readonly files?: readonly WorkspaceFileRecord[];
  readonly channelMembersByChannel?: Readonly<Record<string, readonly ChannelMemberRecord[]>>;
  readonly channelMembersLoaded?: Readonly<Record<string, boolean>>;
  readonly channelPaneTab?: ChannelContextTab | null;
  readonly onSelectChannelPaneTab?: (tab: ChannelContextTab | null) => void;
  readonly channelWaiting?: ChannelWaitingPaneData | null;
  /** The people and agents of the workspace, for mentions. */
  readonly members: readonly WorkspaceMemberRecord[];
  readonly agents: readonly AgentSeatRecord[];
  readonly viewerUserId: string | null;
  /** Signed-in account login id, scoping persisted drafts and scroll memory per account. */
  readonly loginId?: string | null;
  /** Active workspace id, scoping persisted drafts and scroll memory per workspace. */
  readonly workspaceId?: string | null;
  /** Per-account/workspace/surface draft store wired to account sign-out lifecycle. */
  readonly draftStore?: ComposerDraftStore;
  readonly onLoadMore: () => void;
  readonly onPostSignal: (input: {
    body: string;
    parentSignalId?: string | null;
    inReplyToId?: string | null;
    broadcastToChannel?: boolean;
    commandId?: string;
    attachments?: readonly StagedChatAttachment[];
    existingAttachments?: readonly ComposerExistingAttachment[];
    onProgress?: (status: string) => void;
  }) => Promise<void>;
  readonly onLoadAttachment?: LoadAttachmentBlob;
  readonly onLoadFileBlob?: LoadWorkspaceFileBlob;
  readonly onRefreshFiles?: () => Promise<void>;
  readonly onUploadFile?: (
    file: File,
    options?: { readonly channelId?: string | null; readonly onProgress?: (status: string) => void },
  ) => Promise<WorkspaceFileUploadResult>;
  readonly onRemoveFile?: (fileId: string) => Promise<WorkspaceFileRemoveResult>;
  /** Toggles one emoji reaction on a message in channels, threads, or DMs. */
  readonly onToggleReaction?: ToggleReactionHandler;
  /** Resolves live agent status indicators for timelines, threads, and mention candidates. */
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  /** Returns a click handler opening an agent's active live thread (or DM), or null if unavailable. */
  readonly agentStatusActionFor?: (principalId: string) => (() => void) | null;
  readonly onSelectThread: (signalId: string | null) => void;
  readonly onOpenBrainTopic: (target: BrainTopicOpenTarget) => Promise<BrainPageDetail | null | void> | void;
  readonly onCloseBrainPage?: () => void;
  readonly onSaveBrainTopic?: (input: BrainTopicSaveInput) => Promise<BrainPageDetail | null | void>;
  readonly onRefreshBrainMemories?: () => Promise<unknown>;
  readonly onLoadChannelAccess?: (channelId: string) => Promise<readonly ChannelMemberRecord[]>;
  readonly onAdmitChannelMembers?: (
    channelId: string,
    members: readonly ChannelMemberTarget[],
  ) => Promise<ChannelAccessActionResult>;
  readonly onRemoveChannelMember?: (
    channelId: string,
    member: ChannelMemberTarget,
  ) => Promise<ChannelAccessActionResult>;
  /** The reader is at the newest message of the open place. */
  readonly onReadNewest?: () => void;
}

/** A channel or a direct message: timeline, composer and, when open, one thread. */
export function ChatView(props: ChatViewProps) {
  const {
    activeFeed,
    channels,
    conversations,
    signals,
    brainTopics,
    members,
    agents,
    viewerUserId,
    loginId = null,
    workspaceId = null,
    draftStore,
    onPostSignal,
    onSelectThread,
  } = props;

  const place = useMemo(() => {
    if (!activeFeed) return null;
    if (activeFeed.kind === "channel") {
      const channel = channels.find((c) => c.channelId === activeFeed.channelId);
      const name = channel?.name ?? "channel";
      const unreadCursor: UnreadReadCursor | null = channel
        ? {
            unreadCount: channel.unreadCount,
            readThroughAt: channel.readThroughAt ?? null,
            readThroughId: channel.readThroughId ?? null,
          }
        : null;
      return {
        key: `channel:${activeFeed.channelId}`,
        kind: channel?.isPrivate ? ("private" as const) : ("channel" as const),
        name,
        label: `Message #${name}`,
        unreadCursor,
      };
    }
    const conversation = conversations.find((c) => c.conversationId === activeFeed.conversationId);
    const name = conversation?.title ?? "Direct message";
    const unreadCursor: UnreadReadCursor | null = conversation
      ? {
          unreadCount: conversation.unreadCount,
          readThroughAt: conversation.readThroughAt ?? null,
          readThroughId: conversation.readThroughId ?? null,
        }
      : null;
    return {
      key: `conversation:${activeFeed.conversationId}`,
      kind: "dm" as const,
      name,
      label: `Message ${name}`,
      unreadCursor,
    };
  }, [activeFeed, channels, conversations]);

  const activeChannel = useMemo(
    () => activeFeed?.kind === "channel"
      ? (channels.find((channel) => channel.channelId === activeFeed.channelId) ?? null)
      : null,
    [activeFeed, channels],
  );
  const activeChannelKey = activeChannel?.channelId.toLowerCase() ?? "";
  const effectiveChannelId = activeChannel && !activeChannel.isGeneral ? activeChannel.channelId : null;
  const privateChannelId = activeChannel?.isPrivate ? activeChannelKey : null;
  const channelMembers = privateChannelId ? props.channelMembersByChannel?.[privateChannelId] : undefined;
  const channelMembersLoaded = privateChannelId ? props.channelMembersLoaded?.[privateChannelId] : true;
  const loadChannelAccess = props.onLoadChannelAccess;
  useEffect(() => {
    if (privateChannelId && !channelMembersLoaded && loadChannelAccess) {
      void loadChannelAccess(privateChannelId).catch(() => {});
    }
  }, [loginId, workspaceId, privateChannelId, channelMembersLoaded, loadChannelAccess]);

  const people = useMemo<MessageMentions | null>(() => {
    if (!activeChannel) return null;
    const allowed = new Set(channelMembers?.map((member) => `${member.kind}:${member.id.toLowerCase()}`));
    // Filter before deriving labels so an invisible namesake cannot affect a visible target.
    const visibleMembers = members.filter((member) =>
      member.revokedAt === null && (!privateChannelId || allowed.has(`user:${member.userId.toLowerCase()}`)),
    );
    const visibleAgents = privateChannelId ? agents.filter((agent) => allowed.has(`agent:${agent.principalId.toLowerCase()}`)) : agents;
    const mine = new Set(visibleAgents.filter((agent) => agent.ownerUserId === viewerUserId).map((agent) => agent.principalId));
    return {
      targets: workspaceMentionTargets(visibleMembers, visibleAgents),
      isViewer: (entity) => (entity.kind === "person" ? entity.id === viewerUserId : mine.has(entity.id)),
    };
  }, [activeChannel, privateChannelId, channelMembers, members, agents, viewerUserId]);
  const candidates = useMemo<readonly MentionCandidate[] | null>(
    () => people?.targets.map((target) => ({ id: target.entity.id, kind: target.entity.kind, name: target.label ?? target.name })) ?? null,
    [people],
  );

  // Inside channel C, Brain links resolve `[channel C > workspace base]`. Outside C (DMs or #general),
  // Brain links resolve Workspace base topics only, excluding another or private channel's topics.
  const context = useMemo<MarkdownContext>(
    () => ({
      brainTopics: brainLinkTopicNamesForContext(brainTopics, effectiveChannelId),
      workspaceId: workspaceId ?? null,
      ...(people ? { people } : {}),
    }),
    [brainTopics, effectiveChannelId, people, workspaceId],
  );

  const handleOpenBrainLink = useCallback(
    (clickedTopic: string) => {
      const resolved = resolveBrainLinkTarget(clickedTopic, brainTopics, effectiveChannelId);
      if (!resolved) return;
      const target: BrainTopicOpenTarget = {
        ...(resolved.fileId ? { fileId: resolved.fileId } : {}),
        topic: resolved.topic,
        channelId: resolved.channelId,
      };
      if (activeChannel && props.onSelectChannelPaneTab) {
        onSelectThread(null);
        props.onSelectChannelPaneTab("brain");
      }
      void props.onOpenBrainTopic(target);
    },
    [brainTopics, effectiveChannelId, activeChannel, props.onSelectChannelPaneTab, props.onOpenBrainTopic, onSelectThread],
  );

  // Resolve actor display names for reaction tooltips from workspace members, active roster, and
  // any loaded signal authors (so a removed agent that reacted still shows its known name).
  const actorNameLookup = useMemo(() => {
    const users = new Map<string, string>();
    const agentNames = new Map<string, string>();
    for (const signal of signals) {
      const id = signal.author.id.toLowerCase();
      if (signal.author.kind === "agent") agentNames.set(id, signal.author.displayName);
      else users.set(id, signal.author.displayName);
    }
    for (const member of members) {
      users.set(member.userId.toLowerCase(), member.displayName);
    }
    for (const agent of agents) {
      agentNames.set(agent.principalId.toLowerCase(), agent.name);
    }
    return { users, agentNames };
  }, [members, agents, signals]);

  const reactionActorName = useCallback(
    (actor: SignalReactionActor): string => {
      const key = actor.id.toLowerCase();
      if (actor.kind === "agent") return actorNameLookup.agentNames.get(key) ?? "Agent";
      return actorNameLookup.users.get(key) ?? "Member";
    },
    [actorNameLookup],
  );

  const ownedAgentIds = useMemo(
    () =>
      new Set(
        agents
          .filter((agent) => viewerUserId !== null && agent.ownerUserId.toLowerCase() === viewerUserId.toLowerCase())
          .map((agent) => agent.principalId.toLowerCase()),
      ),
    [agents, viewerUserId],
  );

  const requestedThreadRoot = props.activeThreadRootId
    ? (signals.find((s) => s.id === props.activeThreadRootId) ?? null)
    : null;
  const threadMode = requestedThreadRoot ? signalReplyMode(requestedThreadRoot, viewerUserId, ownedAgentIds) : null;
  const threadRoot = threadMode !== null ? requestedThreadRoot : null;
  const threadReplies = useMemo(() => {
    if (!threadRoot || !threadMode) return [];
    if (threadMode === "private-reply") {
      const rootLower = threadRoot.id.toLowerCase();
      return signals.filter((s) => s.inReplyToId?.toLowerCase() === rootLower);
    }
    return signals.filter((s) => s.parentSignalId === threadRoot.id);
  }, [signals, threadRoot, threadMode]);

  // Composer attachments are enabled in unarchived open AND private channels (server-authorized
  // staged upload -> channel-scoped promotion), and blocked in DMs, group DMs, and archived channels.
  const attachmentEligibility = useMemo(
    () => feedAttachmentEligibility({ activeFeed, channels }),
    [activeFeed, channels],
  );
  const attachmentsEnabled = attachmentEligibility.enabled;
  const attachmentsDisabledReason = attachmentEligibility.enabled ? "" : attachmentEligibility.reason;
  // Combine exact channel files + workspace-base files (via shared attachmentScopeMatchesPlacement).
  const attachableFiles = useMemo(
    () => (attachmentsEnabled ? eligibleAttachmentFilesForChannel(props.files ?? [], effectiveChannelId) : []),
    [attachmentsEnabled, props.files, effectiveChannelId],
  );
  const draftScopeBase = useMemo(
    () => (loginId && workspaceId ? { loginId, workspaceId } : null),
    [loginId, workspaceId],
  );
  const draftScope = `${loginId ?? viewerUserId ?? ""}:${workspaceId ?? ""}`;
  const mainDraftScope: ComposerDraftScope | null =
    draftScopeBase && place ? { ...draftScopeBase, surfaceKey: place.key } : null;

  const send = useCallback(
    (body: string, options?: ComposerSendOptions) =>
      onPostSignal({
        body,
        ...(options?.commandId ? { commandId: options.commandId } : {}),
        ...(options?.attachments ? { attachments: options.attachments } : {}),
        ...(options?.existingAttachments ? { existingAttachments: options.existingAttachments } : {}),
        ...(options?.onProgress ? { onProgress: options.onProgress } : {}),
      }),
    [onPostSignal],
  );
  const reply = useCallback(
    (body: string, broadcastToChannel?: boolean, options?: ComposerSendOptions) => {
      if (threadMode === "private-reply" && threadRoot) {
        return onPostSignal({
          body,
          inReplyToId: threadRoot.id,
          ...(options?.commandId ? { commandId: options.commandId } : {}),
        });
      }
      return onPostSignal({
        body,
        parentSignalId: threadRoot?.id ?? null,
        ...(broadcastToChannel ? { broadcastToChannel: true } : {}),
        ...(options?.commandId ? { commandId: options.commandId } : {}),
        ...(options?.attachments ? { attachments: options.attachments } : {}),
        ...(options?.existingAttachments ? { existingAttachments: options.existingAttachments } : {}),
        ...(options?.onProgress ? { onProgress: options.onProgress } : {}),
      });
    },
    [onPostSignal, threadRoot?.id, threadMode],
  );
  const closeThread = useCallback(() => onSelectThread(null), [onSelectThread]);
  const openThread = useCallback(
    (signalId: string | null) => {
      if (signalId !== null) props.onSelectChannelPaneTab?.(null);
      onSelectThread(signalId);
    },
    [onSelectThread, props.onSelectChannelPaneTab],
  );

  const showChannelPane =
    !threadRoot &&
    activeChannel !== null &&
    props.channelPaneTab !== null &&
    props.channelPaneTab !== undefined &&
    props.onSelectChannelPaneTab !== undefined &&
    props.onLoadFileBlob !== undefined &&
    props.onRefreshFiles !== undefined &&
    props.onUploadFile !== undefined &&
    props.onRemoveFile !== undefined &&
    props.onCloseBrainPage !== undefined &&
    props.onSaveBrainTopic !== undefined &&
    props.onLoadChannelAccess !== undefined &&
    props.onAdmitChannelMembers !== undefined &&
    props.onRemoveChannelMember !== undefined;

  if (!place) return <div data-slot="chat" className="flex min-h-0 flex-1" />;

  return (
    <div
      data-slot="chat"
      data-thread-open={threadRoot || showChannelPane ? "" : undefined}
      className="relative flex min-h-0 flex-1"
    >
      <div data-slot="chat-main" className="flex min-h-0 min-w-0 flex-1 flex-col">
        <Timeline
          // Siblings need distinct keys: the same key on the timeline and the composer made React
          // keep the old timeline mounted beside the new one.
          key={`timeline:${draftScope}:${place.key}`}
          placeKey={place.key}
          scrollScopeKey={`${draftScope}:${place.key}`}
          signals={signals}
          context={context}
          hasEarlier={props.nextCursor !== null}
          onLoadEarlier={props.onLoadMore}
          onOpenTopic={handleOpenBrainLink}
          onOpenThread={openThread}
          reactionActorName={reactionActorName}
          {...(props.onToggleReaction ? { onToggleReaction: props.onToggleReaction } : {})}
          {...(props.onLoadAttachment ? { onLoadAttachment: props.onLoadAttachment } : {})}
          {...(props.agentStatusFor ? { agentStatusFor: props.agentStatusFor } : {})}
          {...(props.agentStatusActionFor ? { agentStatusActionFor: props.agentStatusActionFor } : {})}
          activeThreadRootId={threadRoot?.id ?? null}
          viewerUserId={viewerUserId}
          ownedAgentIds={ownedAgentIds}
          initialUnreadCursor={place.unreadCursor}
          emptyTitle={<PlaceTitle kind={place.kind} name={place.name} />}
          {...(props.onReadNewest ? { onAtNewest: props.onReadNewest } : {})}
          // On a phone the right pane is laid over the timeline; this tells it when that changes.
          coverSignal={threadRoot?.id ?? (showChannelPane ? props.channelPaneTab ?? null : null)}
        />
        <Composer
          key={`composer:${draftScope}:${place.key}`}
          label={place.label}
          draftKey={`${draftScope}:${place.key}`}
          {...(draftStore ? { draftStore } : {})}
          draftScope={mainDraftScope}
          attachmentsEnabled={attachmentsEnabled}
          attachmentsDisabledReason={attachmentsDisabledReason}
          attachableFiles={attachableFiles}
          brainTopics={context.brainTopics}
          channels={channels}
          onSend={send}
          {...(props.agentStatusFor ? { agentStatusFor: props.agentStatusFor } : {})}
          {...(candidates ? { people: candidates } : {})}
        />
      </div>
      {threadRoot && threadMode ? (
        <ThreadPanel
          key={`${draftScope}:${threadRoot.id}`}
          root={threadRoot}
          replies={threadReplies}
          mode={threadMode}
          context={context}
          {...(place.kind !== "dm" ? { channelName: place.name } : {})}
          draftPrefix={draftScope}
          {...(draftStore ? { draftStore } : {})}
          draftScopeBase={draftScopeBase}
          viewerUserId={viewerUserId}
          attachmentsEnabled={attachmentsEnabled}
          attachmentsDisabledReason={attachmentsDisabledReason}
          attachableFiles={attachableFiles}
          channels={channels}
          onOpenTopic={handleOpenBrainLink}
          onClose={closeThread}
          onReply={reply}
          reactionActorName={reactionActorName}
          {...(props.onToggleReaction ? { onToggleReaction: props.onToggleReaction } : {})}
          {...(props.onLoadAttachment ? { onLoadAttachment: props.onLoadAttachment } : {})}
          {...(props.agentStatusFor ? { agentStatusFor: props.agentStatusFor } : {})}
          {...(props.agentStatusActionFor ? { agentStatusActionFor: props.agentStatusActionFor } : {})}
          {...(candidates ? { people: candidates } : {})}
        />
      ) : showChannelPane && activeChannel && props.channelPaneTab ? (
        <ChannelContextPane
          key={`${draftScope}:pane:${activeChannel.channelId}`}
          channel={activeChannel}
          activeTab={props.channelPaneTab}
          onSelectTab={(tab) => props.onSelectChannelPaneTab?.(tab)}
          onClose={() => props.onSelectChannelPaneTab?.(null)}
          waiting={props.channelWaiting ?? null}
          files={props.files ?? []}
          brainTopics={brainTopics}
          activeBrainPage={props.activeBrainPage ?? null}
          brainMemories={props.brainMemories ?? []}
          channelMembers={props.channelMembersByChannel?.[activeChannelKey] ?? []}
          channelMembersLoaded={Boolean(props.channelMembersLoaded?.[activeChannelKey])}
          members={members}
          agents={agents}
          viewerUserId={viewerUserId}
          onLoadFileBlob={props.onLoadFileBlob!}
          onRefreshFiles={props.onRefreshFiles!}
          onUploadFile={props.onUploadFile!}
          onRemoveFile={props.onRemoveFile!}
          onOpenBrainTopic={(target) => Promise.resolve(props.onOpenBrainTopic(target))}
          onCloseBrainPage={props.onCloseBrainPage!}
          onSaveBrainTopic={props.onSaveBrainTopic!}
          {...(props.onRefreshBrainMemories ? { onRefreshBrainMemories: props.onRefreshBrainMemories } : {})}
          onLoadChannelAccess={props.onLoadChannelAccess!}
          onAdmitChannelMembers={props.onAdmitChannelMembers!}
          onRemoveChannelMember={props.onRemoveChannelMember!}
        />
      ) : null}
    </div>
  );
}
