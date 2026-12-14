import React, { useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import {
  ActivityIndicator,
  KeyboardAvoidingView,
  Platform,
  Pressable,
  RefreshControl,
  ScrollView,
  Text,
  TextInput,
  View,
} from "react-native";
import IconChevronLeft from "@tabler/icons-react-native/IconChevronLeft";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { MobileWorkspaceHome, type DirectoryProps } from "./MobileWorkspaceHome.tsx";
import type { ActiveFeedTarget, SignalRecord } from "../../../../packages/contracts/src/index.ts";
import {
  clearMobileDraft,
  getMobileDraft,
  mobileDraftKey,
  mobileDraftScope,
  retainMobileDraftScope,
  setMobileDraft,
  type MobileComposerDrafts,
} from "../lib/mobile-composer-drafts.ts";
import {
  presentMobileComposer,
  resolveMobileComposerSendPolicy,
  submitMobileChannelComposer,
} from "../lib/mobile-composer-send.ts";
import { mobileInbox, threadDestination, type InboxTarget } from "../lib/mobile-inbox.ts";
import {
  observeRemoteStock,
  remoteStockEnvironments,
} from "../upstream-shims/lib/stock-transport.ts";
import { formatCompactTimestamp } from "../lib/mobile-format.ts";
import {
  buildMobileFeedLists,
  filterMobileSignalsForView,
  isSameActiveFeedTarget,
  mobileStockScopeKey,
  selectOwnedRosterAgents,
  type MobileFeedListItem,
} from "../lib/mobile-surfaces-model.ts";
import { EnrichedMarkdownText } from "../upstream-shims/_modules/react-native-enriched-markdown.tsx";
import { useCommonSwarmAuth } from "../upstream-shims/features/cloud/CloudAuthProvider.tsx";

const QUICK_REACTIONS = ["\uD83D\uDC4D", "\u2705", "\uD83D\uDC40"] as const;

function feedTitle(
  activeFeed: ActiveFeedTarget | null,
  channels: readonly MobileFeedListItem[],
  dms: readonly MobileFeedListItem[],
): string {
  if (!activeFeed) return "Chat";
  if (activeFeed.kind === "channel") {
    return (
      channels.find(
        (c) =>
          c.target.kind === "channel" &&
          c.target.channelId.toLowerCase() === activeFeed.channelId.toLowerCase(),
      )?.title ?? "#channel"
    );
  }
  return (
    dms.find(
      (d) =>
        d.target.kind === "conversation" &&
        d.target.conversationId.toLowerCase() === activeFeed.conversationId.toLowerCase(),
    )?.title ?? "Direct message"
  );
}

export function MobileChannelsView(
  props: DirectoryProps & {
    threadShells: Parameters<typeof mobileInbox>[0]["threads"];
    onOpenThread: (params: { environmentId: string; threadId: string }) => void;
    onOpenHosts: () => void;
  },
) {
  const registry = useSyncExternalStore(observeRemoteStock, remoteStockEnvironments);
  const { host, authState, workspaceState, selectWorkspace, stockStatus, refreshHosts } =
    useCommonSwarmAuth();
  const [opened, setOpened] = useState<ActiveFeedTarget | null>(null);
  const [reading, setReading] = useState(false);
  const messages = useRef<React.ComponentRef<typeof ScrollView>>(null);
  const followLatest = useRef(true);
  const request = useRef(0);
  const [openingDm, setOpeningDm] = useState(false);
  const insets = useSafeAreaInsets();
  const [drafts, setDrafts] = useState<MobileComposerDrafts>({});
  const [sending, setSending] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const scopeKey = mobileDraftScope(
    authState.activeAccount?.loginId ?? null,
    authState.activeWorkspaceId,
    authState.viewGeneration,
  );

  // Clear local draft & error whenever account or workspace switches.
  useEffect(() => {
    setDrafts((current) => retainMobileDraftScope(current, scopeKey));

    setActionError(null);
    setOpened(null);
    setReading(false);
    setOpeningDm(false);
    return () => {
      request.current++;
    };
  }, [scopeKey, props.visit]);

  const { channels, directMessages } = useMemo(
    () =>
      buildMobileFeedLists(
        workspaceState?.channels ?? [],
        workspaceState?.conversations ?? [],
        workspaceState?.activeFeed ?? null,
      ),
    [workspaceState?.channels, workspaceState?.conversations, workspaceState?.activeFeed],
  );

  const ownedAgents = useMemo(
    () => selectOwnedRosterAgents(workspaceState?.roster ?? [], authState.activeAccount?.userId),
    [workspaceState?.roster, authState.activeAccount?.userId],
  );

  const account = authState.activeAccount;
  const scope = mobileStockScopeKey(
    account && {
      loginId: account.loginId,
      userId: account.userId,
      workspaceId: authState.activeWorkspaceId,
      viewGeneration: authState.viewGeneration,
    },
  );
  const liveScope = mobileStockScopeKey(host?.accounts.pinContext() ?? null);
  const inbox = useMemo(
    () =>
      mobileInbox({
        scope: scope === liveScope ? scope : null,
        viewerId: account?.userId,
        status: stockStatus,
        registry,
        threads: props.threadShells,
        ownedAgents,
        members: workspaceState?.members ?? [],
        conversations: workspaceState?.conversations ?? [],
      }),
    [
      scope,
      liveScope,
      account?.userId,
      stockStatus,
      registry,
      props.threadShells,
      ownedAgents,
      workspaceState?.members,
      workspaceState?.conversations,
    ],
  );

  const activeFeed = workspaceState?.activeFeed ?? null;
  const sendPolicy = useMemo(
    () =>
      resolveMobileComposerSendPolicy({
        viewerUserId: authState.activeAccount?.userId,
        activeFeed,
        conversations: workspaceState?.conversations ?? [],
        roster: workspaceState?.roster ?? [],
        members: workspaceState?.members ?? [],
      }),
    [
      authState.activeAccount?.userId,
      activeFeed,
      workspaceState?.conversations,
      workspaceState?.roster,
      workspaceState?.members,
    ],
  );
  const composer = presentMobileComposer(sendPolicy);

  const activeThreadRootId = workspaceState?.activeThreadRootId ?? null;
  const draftKey = mobileDraftKey(scopeKey, activeFeed, activeThreadRootId);
  const composerText = getMobileDraft(drafts, draftKey);
  const { root: threadRoot, items: visibleSignals } = useMemo(
    () => filterMobileSignalsForView(workspaceState?.signals ?? [], activeThreadRootId),
    [workspaceState?.signals, activeThreadRootId],
  );

  const title = activeThreadRootId
    ? `Thread (${Math.max(0, visibleSignals.length - (threadRoot ? 1 : 0))})`
    : feedTitle(activeFeed, channels, directMessages);

  const handleSelectFeed = async (target: ActiveFeedTarget) => {
    const pinned = host?.accounts.pinContext();
    if (!host || !pinned?.isCurrent(authState.activeWorkspaceId)) return;
    const id = ++request.current;
    setOpeningDm(false);
    followLatest.current = true;
    setOpened(target);
    setReading(true);
    setActionError(null);
    try {
      host.controller.setSection("channels");
      await host.controller.selectFeed(target);
      const state = host.controller.getState();
      if (
        id === request.current &&
        pinned.isCurrent() &&
        !state.error &&
        isSameActiveFeedTarget(target, state.activeFeed)
      ) {
        void host.controller.markActiveRead().catch(() => {});
      }
    } catch {
      if (id === request.current && pinned.isCurrent()) setActionError("Could not load messages.");
    } finally {
      if (id === request.current) setReading(false);
    }
  };

  const handleRefresh = async () => {
    if (!host || refreshing) return;
    const pinned = host.accounts.pinContext();
    setRefreshing(true);
    if (!opened) refreshHosts();
    setActionError(null);
    try {
      if (!authState.activeWorkspaceId) {
        await host.controller.loadAccountOverview();
      } else if (!workspaceState?.listsLoaded && !opened) {
        await selectWorkspace(authState.activeWorkspaceId);
      } else if (opened && workspaceState?.error) {
        await handleSelectFeed(opened);
      } else {
        await host.controller.refreshConversations();
        if (opened && pinned?.isCurrent()) await host.controller.refreshActiveFeed();
      }
    } catch (err) {
      if (pinned && pinned.isCurrent()) {
        setActionError(err instanceof Error ? err.message : "Refresh failed.");
      }
    } finally {
      setRefreshing(false);
    }
  };

  const handleSend = async () => {
    if (!host || sending || !draftKey) return;
    const capturedKey = draftKey;
    const pinned = host.accounts.pinContext();
    if (!pinned) return;
    const state = host.controller.getState();
    const liveScope = mobileDraftScope(pinned.loginId, pinned.workspaceId, pinned.viewGeneration);
    if (capturedKey !== mobileDraftKey(liveScope, state.activeFeed, state.activeThreadRootId))
      return;
    setSending(true);
    setActionError(null);
    try {
      const result = await submitMobileChannelComposer(host, getMobileDraft(drafts, capturedKey));
      if (result.status !== "sent" && pinned.isCurrent()) {
        setActionError("Message could not be sent.");
      } else if (pinned.isCurrent()) {
        setDrafts((current) => clearMobileDraft(current, capturedKey));
      }
    } catch (err) {
      if (pinned.isCurrent()) {
        setActionError(err instanceof Error ? err.message : "Message could not be sent.");
      }
    } finally {
      setSending(false);
    }
  };

  const handleCreateChannel = async (name: string) => {
    if (!host) return;
    if (!name) return;
    const pinned = host.accounts.pinContext();
    setActionError(null);
    try {
      const created = await host.controller.createChannel({ name });
      if (!pinned?.isCurrent()) return;
      if (!created) {
        setActionError("Could not open this channel. Check the name and try again.");
      } else {
        await handleSelectFeed({ kind: "channel", channelId: created.channelId });
      }
    } catch (err) {
      if (!pinned || pinned.isCurrent()) {
        setActionError(err instanceof Error ? err.message : "Could not create channel.");
      }
    }
  };

  const handleOpenDm = async (target: InboxTarget) => {
    if (openingDm) return;
    const pinned = host?.accounts.pinContext();
    if (
      !host ||
      !scope ||
      !pinned?.isCurrent(authState.activeWorkspaceId) ||
      mobileStockScopeKey(pinned) !== scope
    )
      return;
    const id = ++request.current;
    setActionError(null);
    const state = host.controller.getState();
    if (target.kind === "thread") {
      const owned = selectOwnedRosterAgents(state.roster, pinned.userId);
      if (
        !owned.some((a) => a.principalId.toLowerCase() === target.binding.principalId.toLowerCase())
      )
        return;
      const destination = threadDestination(
        target.binding,
        scope,
        stockStatus,
        remoteStockEnvironments(),
      );
      if (destination) props.onOpenThread(destination);
      else {
        refreshHosts();
        props.onOpenHosts();
      }
      return;
    }
    const conversation =
      target.kind === "conversation"
        ? state.conversations.find((c) => c.conversationId === target.conversationId)
        : null;
    const agentId =
      target.kind === "agent"
        ? target.principalId
        : conversation?.kind === "dm"
          ? conversation.peerAgentId
          : null;
    const owned =
      agentId &&
      selectOwnedRosterAgents(state.roster, pinned.userId).find(
        (a) => a.principalId.toLowerCase() === agentId.toLowerCase(),
      );
    if (target.kind === "agent" && !owned) return;
    if (
      target.kind === "user" &&
      (target.userId === pinned.userId ||
        !state.members.some((member) => !member.revokedAt && member.userId === target.userId))
    )
      return;
    setOpeningDm(true);
    try {
      // A tap can beat the first directory poll. Check the existing binding before
      // asking the workspace to create an ordinary conversation for this agent.
      if (owned && stockStatus.scopeKey !== scope && pinned.workspaceId) {
        const resolved = await host.agentDms
          .getBindingResolver()
          ?.resolveForAgent(pinned, owned.principalId, pinned.workspaceId);
        if (!pinned.isCurrent() || id !== request.current) return;
        if (resolved?.binding?.engineThreadId && !resolved.binding.channelWakeOnly) {
          refreshHosts();
          setActionError("Connecting to the agent host. Try again in a moment.");
          return;
        }
      }
      if (target.kind === "conversation") {
        setOpeningDm(false);
        if (conversation) await handleSelectFeed(target);
        return;
      }
      const conversationId =
        target.kind === "user"
          ? await host.controller.openUserDirectMessage(target.userId)
          : await host.controller.openAgentDirectMessage(target.principalId);
      if (!pinned.isCurrent() || id !== request.current) return;
      const current = host.controller.getState();
      if (
        !conversationId ||
        current.activeFeed?.kind !== "conversation" ||
        current.activeFeed.conversationId !== conversationId
      ) {
        setActionError("Could not open direct message.");
        return;
      }
      followLatest.current = true;
      setOpened({ kind: "conversation", conversationId });
      if (!current.error) void host.controller.markActiveRead().catch(() => {});
    } catch {
      if (pinned.isCurrent() && id === request.current)
        setActionError("Could not open direct message.");
    } finally {
      if (id === request.current) setOpeningDm(false);
    }
  };

  const handleReaction = async (signal: SignalRecord, emoji: string) => {
    if (!host) return;
    const pinned = host.accounts.pinContext();
    try {
      const result = await host.controller.toggleReaction(signal.id, emoji);
      if (pinned?.isCurrent()) setActionError(result.ok ? null : result.message);
    } catch (err) {
      if (!pinned || pinned.isCurrent()) {
        setActionError(err instanceof Error ? err.message : "Reaction failed.");
      }
    }
  };

  if (!workspaceState || !activeFeed || !isSameActiveFeedTarget(opened, activeFeed)) {
    return (
      <MobileWorkspaceHome
        key={props.visit}
        section={props.section}
        visit={props.visit}
        onNavigate={props.onNavigate}
        channels={channels}
        dms={inbox.rows}
        contacts={inbox.contacts}
        onCreate={handleCreateChannel}
        onDm={handleOpenDm}
        openingDm={openingDm}
        onSelect={handleSelectFeed}
        refreshing={refreshing}
        onRefresh={handleRefresh}
        actionError={actionError}
      />
    );
  }

  const goBack = () => {
    if (activeThreadRootId) {
      host?.controller.setActiveThreadRoot(null);
    } else {
      request.current++;
      setOpened(null);
      setReading(false);
      setActionError(null);
    }
  };
  return (
    <KeyboardAvoidingView
      style={{ flex: 1 }}
      behavior={Platform.OS === "ios" ? "padding" : undefined}
      keyboardVerticalOffset={insets.top}
    >
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          minHeight: 52,
          paddingRight: 16,
          borderBottomColor: "#22252a",
          borderBottomWidth: 1,
        }}
      >
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Back"
          onPress={goBack}
          style={{ width: 48, height: 48, alignItems: "center", justifyContent: "center" }}
        >
          <IconChevronLeft size={24} color="#f0f0ed" />
        </Pressable>
        <Text
          numberOfLines={1}
          style={{ flex: 1, color: "#f0f0ed", fontSize: 17, fontWeight: "700" }}
        >
          {title}
        </Text>
        {workspaceState.connectionStatus !== "connected" ? (
          <Text style={{ color: "#969ba5" }}>{workspaceState.connectionStatus}</Text>
        ) : null}
      </View>
      {actionError || workspaceState.error ? (
        <Pressable accessibilityRole="button" onPress={handleRefresh} style={{ padding: 14 }}>
          <Text style={{ color: "#f5a6a0" }}>
            {actionError ?? "Could not load messages. Tap to retry."}
          </Text>
        </Pressable>
      ) : null}
      <ScrollView
        ref={messages}
        keyboardShouldPersistTaps="handled"
        keyboardDismissMode="interactive"
        onScroll={({ nativeEvent: { contentOffset, contentSize, layoutMeasurement } }) => {
          followLatest.current =
            contentSize.height - contentOffset.y - layoutMeasurement.height < 80;
        }}
        scrollEventThrottle={64}
        onContentSizeChange={() => {
          if (followLatest.current) messages.current?.scrollToEnd({ animated: false });
        }}
        style={{ flex: 1 }}
        contentContainerStyle={{ padding: 14, gap: 10 }}
        refreshControl={
          <RefreshControl
            refreshing={refreshing}
            onRefresh={() => void handleRefresh()}
            tintColor="#d6f25c"
          />
        }
      >
        {visibleSignals.length === 0 ? (
          <View style={{ paddingVertical: 32, alignItems: "center" }}>
            <Text style={{ color: "#777e88", fontSize: 14 }}>
              {reading ? "Loading messages..." : workspaceState.error ? "" : "No messages yet"}
            </Text>
          </View>
        ) : (
          visibleSignals.map((signal) => (
            <View
              key={signal.id}
              style={{
                paddingVertical: 8,
                gap: 6,
              }}
            >
              <View
                style={{
                  flexDirection: "row",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: 8,
                }}
              >
                <View style={{ flexDirection: "row", alignItems: "center", gap: 6, flex: 1 }}>
                  <Text
                    numberOfLines={1}
                    style={{ color: "#f0f0ed", fontSize: 14, fontWeight: "700" }}
                  >
                    {signal.author.displayName}
                  </Text>
                  {signal.author.kind === "agent" ? (
                    <View
                      style={{
                        backgroundColor: "#1f2618",
                        borderColor: "#425229",
                        borderWidth: 1,
                        borderRadius: 6,
                        paddingHorizontal: 5,
                        paddingVertical: 1,
                      }}
                    >
                      <Text style={{ color: "#d6f25c", fontSize: 10, fontWeight: "700" }}>
                        AGENT
                      </Text>
                    </View>
                  ) : null}
                </View>
                <Text style={{ color: "#777e88", fontSize: 11 }}>
                  {formatCompactTimestamp(signal.createdAt)}
                </Text>
              </View>

              <EnrichedMarkdownText markdown={signal.body} />

              <View
                style={{
                  flexDirection: "row",
                  flexWrap: "wrap",
                  alignItems: "center",
                  gap: 6,
                  paddingTop: 2,
                }}
              >
                {(signal.reactions ?? []).map((group) => (
                  <Pressable
                    key={`${signal.id}:${group.emoji}`}
                    onPress={() => void handleReaction(signal, group.emoji)}
                    style={{
                      backgroundColor: "#1b1f26",
                      borderColor: "#292c31",
                      borderWidth: 1,
                      borderRadius: 999,
                      paddingHorizontal: 8,
                      paddingVertical: 3,
                    }}
                  >
                    <Text style={{ color: "#c5ccd6", fontSize: 12 }}>
                      {group.emoji} {group.count}
                    </Text>
                  </Pressable>
                ))}
                {QUICK_REACTIONS.map((emoji) => (
                  <Pressable
                    key={`${signal.id}:q:${emoji}`}
                    onPress={() => void handleReaction(signal, emoji)}
                    style={{
                      paddingHorizontal: 6,
                      paddingVertical: 3,
                      borderRadius: 999,
                      backgroundColor: "#14171c",
                    }}
                  >
                    <Text style={{ fontSize: 12 }}>{emoji}</Text>
                  </Pressable>
                ))}
                {!activeThreadRootId ? (
                  <Pressable
                    onPress={() => host?.controller.setActiveThreadRoot(signal.id)}
                    style={{
                      marginLeft: "auto",
                      paddingHorizontal: 8,
                      paddingVertical: 3,
                      borderRadius: 8,
                      backgroundColor: "#14171c",
                      borderWidth: 1,
                      borderColor: "#292c31",
                    }}
                  >
                    <Text style={{ color: "#969ba5", fontSize: 12 }}>
                      {signal.replyCount > 0 ? `${signal.replyCount} replies` : "Reply"}
                    </Text>
                  </Pressable>
                ) : null}
              </View>
            </View>
          ))
        )}
      </ScrollView>

      <View
        style={{
          flexDirection: "row",
          alignItems: "flex-end",
          gap: 8,
          paddingHorizontal: 12,
          paddingVertical: 10,
          borderTopWidth: 1,
          borderTopColor: "#22252a",
          backgroundColor: "#0b0c0f",
        }}
      >
        {composer.mode === "compose" ? (
          <>
            <TextInput
              key={draftKey}
              accessibilityLabel="Message"
              value={composerText}
              onChangeText={(text) => {
                if (draftKey) setDrafts((current) => setMobileDraft(current, draftKey, text));
              }}
              placeholder={activeThreadRootId ? "Reply in thread" : `Message ${title}`}
              placeholderTextColor="#777e88"
              multiline
              style={{
                flex: 1,
                minHeight: 44,
                maxHeight: 120,
                backgroundColor: "#14171c",
                borderColor: "#292c31",
                borderWidth: 1,
                borderRadius: 12,
                paddingHorizontal: 12,
                paddingVertical: 10,
                color: "#f0f0ed",
                fontSize: 15,
              }}
            />
            <Pressable
              accessibilityRole="button"
              disabled={sending || composerText.trim().length === 0}
              onPress={() => void handleSend()}
              style={{
                backgroundColor:
                  sending || composerText.trim().length === 0 ? "#22252a" : "#d6f25c",
                borderRadius: 12,
                paddingHorizontal: 14,
                minHeight: 44,
                justifyContent: "center",
              }}
            >
              {sending ? (
                <ActivityIndicator size="small" color="#151b0a" />
              ) : (
                <Text
                  style={{
                    color: composerText.trim().length === 0 ? "#777e88" : "#151b0a",
                    fontSize: 14,
                    fontWeight: "700",
                  }}
                >
                  Send
                </Text>
              )}
            </Pressable>
          </>
        ) : sendPolicy.kind === "unresolved" ? (
          <Pressable
            accessibilityRole="button"
            onPress={() => void host?.controller.refreshPeople().catch(() => {})}
            style={{ minHeight: 44, justifyContent: "center" }}
          >
            <Text style={{ color: "#8ab2ff" }}>Refresh conversation access</Text>
          </Pressable>
        ) : (
          <Text style={{ flex: 1, color: "#969ba5", fontSize: 14 }}>{composer.text}</Text>
        )}
      </View>
    </KeyboardAvoidingView>
  );
}
