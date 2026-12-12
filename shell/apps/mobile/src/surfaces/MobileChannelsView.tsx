import React, { useEffect, useMemo, useState } from "react";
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
import { formatCompactTimestamp } from "../lib/mobile-format.ts";
import {
  buildMobileFeedLists,
  filterMobileSignalsForView,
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

export function MobileChannelsView() {
  const { host, authState, workspaceState, selectWorkspace } = useCommonSwarmAuth();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drafts, setDrafts] = useState<MobileComposerDrafts>({});
  const [sending, setSending] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [creatingChannel, setCreatingChannel] = useState(false);
  const [newChannelName, setNewChannelName] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);

  const scopeKey = mobileDraftScope(
    authState.activeAccount?.loginId ?? null,
    authState.activeWorkspaceId,
    authState.viewGeneration,
  );

  // Clear local draft & error whenever account or workspace switches.
  useEffect(() => {
    setDrafts((current) => retainMobileDraftScope(current, scopeKey));
    setNewChannelName("");
    setCreatingChannel(false);
    setActionError(null);
    setDrawerOpen(false);
  }, [scopeKey]);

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
    if (!host) return;
    const pinned = host.accounts.pinContext();
    setDrawerOpen(false);
    setActionError(null);
    try {
      host.controller.setActiveThreadRoot(null);
      await host.controller.selectFeed(target);
      if (pinned && pinned.isCurrent()) {
        void host.controller.markActiveRead().catch(() => {});
      }
    } catch (err) {
      if (pinned && pinned.isCurrent()) {
        setActionError(err instanceof Error ? err.message : "Failed to load conversation.");
      }
    }
  };

  const handleRefresh = async () => {
    if (!host || refreshing) return;
    const pinned = host.accounts.pinContext();
    setRefreshing(true);
    setActionError(null);
    try {
      await host.controller.refreshConversations();
      if (pinned && pinned.isCurrent()) {
        await host.controller.refreshActiveFeed();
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
    if (capturedKey !== mobileDraftKey(liveScope, state.activeFeed, state.activeThreadRootId)) return;
    setSending(true);
    setActionError(null);
    try {
      const result = await submitMobileChannelComposer(host, getMobileDraft(drafts, capturedKey));
      if (result.status === "sent" && pinned.isCurrent()) {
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

  const handleCreateChannel = async () => {
    if (!host) return;
    const name = newChannelName.trim();
    if (!name) return;
    const pinned = host.accounts.pinContext();
    setActionError(null);
    try {
      const created = await host.controller.createChannel({ name });
      if (created && (!pinned || pinned.isCurrent())) {
        setNewChannelName("");
        setCreatingChannel(false);
        await handleSelectFeed({ kind: "channel", channelId: created.channelId });
      }
    } catch (err) {
      if (!pinned || pinned.isCurrent()) {
        setActionError(err instanceof Error ? err.message : "Could not create channel.");
      }
    }
  };

  const handleOpenAgentDm = async (principalId: string) => {
    if (!host) return;
    const pinned = host.accounts.pinContext();
    setActionError(null);
    try {
      const conversationId = await host.controller.openAgentDirectMessage(principalId);
      if (conversationId && (!pinned || pinned.isCurrent())) {
        setDrawerOpen(false);
        await host.controller.selectFeed({ kind: "conversation", conversationId });
      }
    } catch (err) {
      if (!pinned || pinned.isCurrent()) {
        setActionError(err instanceof Error ? err.message : "Could not open direct message.");
      }
    }
  };

  const handleReaction = async (signal: SignalRecord, emoji: string) => {
    if (!host) return;
    const pinned = host.accounts.pinContext();
    try {
      await host.controller.toggleReaction(signal.id, emoji);
    } catch (err) {
      if (!pinned || pinned.isCurrent()) {
        setActionError(err instanceof Error ? err.message : "Reaction failed.");
      }
    }
  };

  if (!workspaceState || !authState.activeWorkspaceId) {
    const workspaces = workspaceState?.workspaces ?? [];
    return (
      <View
        style={{
          flex: 1,
          backgroundColor: "#0b0c0f",
          padding: 20,
          justifyContent: "center",
          gap: 12,
        }}
      >
        <Text style={{ color: "#f0f0ed", fontSize: 18, fontWeight: "700" }}>Workspaces</Text>
        {workspaces.length === 0 ? (
          <ActivityIndicator color="#d6f25c" />
        ) : (
          workspaces.map((ws) => (
            <Pressable
              key={ws.workspaceId}
              onPress={() => void selectWorkspace(ws.workspaceId)}
              style={{
                backgroundColor: "#111317",
                borderColor: "#292c31",
                borderWidth: 1,
                borderRadius: 10,
                padding: 14,
              }}
            >
              <Text style={{ color: "#f0f0ed", fontSize: 15, fontWeight: "600" }}>{ws.name}</Text>
            </Pressable>
          ))
        )}
      </View>
    );
  }

  return (
    <KeyboardAvoidingView
      style={{ flex: 1, backgroundColor: "#0b0c0f" }}
      behavior={Platform.OS === "ios" ? "padding" : undefined}
      keyboardVerticalOffset={Platform.OS === "ios" ? 88 : 0}
    >
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          paddingHorizontal: 14,
          paddingVertical: 10,
          borderBottomWidth: 1,
          borderBottomColor: "#22252a",
          backgroundColor: "#0b0c0f",
          gap: 8,
        }}
      >
        {activeThreadRootId ? (
          <Pressable
            onPress={() => host?.controller.setActiveThreadRoot(null)}
            style={{
              paddingHorizontal: 10,
              paddingVertical: 6,
              borderRadius: 8,
              backgroundColor: "#14171c",
              borderWidth: 1,
              borderColor: "#292c31",
            }}
          >
            <Text style={{ color: "#f0f0ed", fontSize: 13, fontWeight: "600" }}>Back</Text>
          </Pressable>
        ) : (
          <Pressable
            onPress={() => setDrawerOpen((prev) => !prev)}
            style={{
              paddingHorizontal: 10,
              paddingVertical: 6,
              borderRadius: 8,
              backgroundColor: drawerOpen ? "#d6f25c" : "#14171c",
              borderWidth: 1,
              borderColor: drawerOpen ? "#d6f25c" : "#292c31",
            }}
          >
            <Text
              style={{
                color: drawerOpen ? "#151b0a" : "#f0f0ed",
                fontSize: 13,
                fontWeight: "600",
              }}
            >
              {drawerOpen ? "Close" : "Channels"}
            </Text>
          </Pressable>
        )}
        <Text
          numberOfLines={1}
          style={{ flex: 1, color: "#f0f0ed", fontSize: 16, fontWeight: "700" }}
        >
          {title}
        </Text>
        <Text style={{ color: "#777e88", fontSize: 12 }}>
          {workspaceState.connectionStatus === "connected" ? "Live" : workspaceState.connectionStatus}
        </Text>
      </View>

      {actionError ? (
        <View
          style={{
            backgroundColor: "#2a1214",
            paddingHorizontal: 14,
            paddingVertical: 8,
            borderBottomWidth: 1,
            borderBottomColor: "#6b2321",
          }}
        >
          <Text style={{ color: "#f5a6a0", fontSize: 13 }}>{actionError}</Text>
        </View>
      ) : null}

      {drawerOpen ? (
        <ScrollView
          style={{ flex: 1, backgroundColor: "#0b0c0f" }}
          contentContainerStyle={{ padding: 14, gap: 14 }}
        >
          <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}>
            <Text style={{ color: "#969ba5", fontSize: 12, fontWeight: "700" }}>CHANNELS</Text>
            <Pressable
              onPress={() => setCreatingChannel((v) => !v)}
              style={{
                paddingHorizontal: 10,
                paddingVertical: 4,
                borderRadius: 8,
                backgroundColor: "#14171c",
                borderWidth: 1,
                borderColor: "#292c31",
              }}
            >
              <Text style={{ color: "#d6f25c", fontSize: 12, fontWeight: "600" }}>
                {creatingChannel ? "Cancel" : "+ New"}
              </Text>
            </Pressable>
          </View>

          {creatingChannel ? (
            <View style={{ flexDirection: "row", gap: 8 }}>
              <TextInput
                value={newChannelName}
                onChangeText={setNewChannelName}
                placeholder="channel-name"
                placeholderTextColor="#777e88"
                autoCapitalize="none"
                style={{
                  flex: 1,
                  backgroundColor: "#111317",
                  borderColor: "#292c31",
                  borderWidth: 1,
                  borderRadius: 8,
                  paddingHorizontal: 10,
                  paddingVertical: 8,
                  color: "#f0f0ed",
                  fontSize: 14,
                }}
              />
              <Pressable
                onPress={() => void handleCreateChannel()}
                style={{
                  backgroundColor: "#d6f25c",
                  borderRadius: 8,
                  paddingHorizontal: 14,
                  justifyContent: "center",
                }}
              >
                <Text style={{ color: "#151b0a", fontSize: 13, fontWeight: "700" }}>Create</Text>
              </Pressable>
            </View>
          ) : null}

          <View
            style={{
              backgroundColor: "#111317",
              borderColor: "#292c31",
              borderWidth: 1,
              borderRadius: 12,
              overflow: "hidden",
            }}
          >
            {channels.map((item, idx) => (
              <Pressable
                key={item.key}
                onPress={() => void handleSelectFeed(item.target)}
                style={{
                  paddingHorizontal: 14,
                  paddingVertical: 12,
                  borderTopWidth: idx === 0 ? 0 : 1,
                  borderTopColor: "#22252a",
                  backgroundColor: item.active ? "#1b1f26" : "transparent",
                  flexDirection: "row",
                  justifyContent: "space-between",
                  alignItems: "center",
                }}
              >
                <Text
                  style={{
                    color: item.active ? "#d6f25c" : "#f0f0ed",
                    fontSize: 15,
                    fontWeight: item.active ? "700" : "500",
                  }}
                >
                  {item.title}
                </Text>
                {item.unreadCount > 0 ? (
                  <View
                    style={{
                      backgroundColor: "#d6f25c",
                      borderRadius: 10,
                      paddingHorizontal: 7,
                      paddingVertical: 2,
                    }}
                  >
                    <Text style={{ color: "#151b0a", fontSize: 11, fontWeight: "700" }}>
                      {item.unreadCount}
                    </Text>
                  </View>
                ) : null}
              </Pressable>
            ))}
          </View>

          <Text style={{ color: "#969ba5", fontSize: 12, fontWeight: "700" }}>DIRECT MESSAGES</Text>
          <View
            style={{
              backgroundColor: "#111317",
              borderColor: "#292c31",
              borderWidth: 1,
              borderRadius: 12,
              overflow: "hidden",
            }}
          >
            {directMessages.length === 0 ? (
              <Text style={{ color: "#777e88", fontSize: 13, padding: 14 }}>No direct messages</Text>
            ) : (
              directMessages.map((item, idx) => (
                <Pressable
                  key={item.key}
                  onPress={() => void handleSelectFeed(item.target)}
                  style={{
                    paddingHorizontal: 14,
                    paddingVertical: 12,
                    borderTopWidth: idx === 0 ? 0 : 1,
                    borderTopColor: "#22252a",
                    backgroundColor: item.active ? "#1b1f26" : "transparent",
                    flexDirection: "row",
                    justifyContent: "space-between",
                    alignItems: "center",
                  }}
                >
                  <Text
                    numberOfLines={1}
                    style={{
                      flex: 1,
                      color: item.active ? "#d6f25c" : "#f0f0ed",
                      fontSize: 15,
                      fontWeight: item.active ? "700" : "500",
                    }}
                  >
                    {item.title}
                  </Text>
                  {item.unreadCount > 0 ? (
                    <View
                      style={{
                        backgroundColor: "#d6f25c",
                        borderRadius: 10,
                        paddingHorizontal: 7,
                        paddingVertical: 2,
                      }}
                    >
                      <Text style={{ color: "#151b0a", fontSize: 11, fontWeight: "700" }}>
                        {item.unreadCount}
                      </Text>
                    </View>
                  ) : null}
                </Pressable>
              ))
            )}
          </View>

          {ownedAgents.length > 0 ? (
            <>
              <Text style={{ color: "#969ba5", fontSize: 12, fontWeight: "700" }}>AGENTS</Text>
              <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
                {ownedAgents.map((agent) => (
                  <Pressable
                    key={agent.principalId}
                    onPress={() => void handleOpenAgentDm(agent.principalId)}
                    style={{
                      backgroundColor: "#14171c",
                      borderColor: "#292c31",
                      borderWidth: 1,
                      borderRadius: 999,
                      paddingHorizontal: 12,
                      paddingVertical: 7,
                    }}
                  >
                    <Text style={{ color: "#f0f0ed", fontSize: 13, fontWeight: "500" }}>
                      {agent.name}
                    </Text>
                  </Pressable>
                ))}
              </View>
            </>
          ) : null}
        </ScrollView>
      ) : (
        <>
          <ScrollView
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
                  {workspaceState.loading ? "Loading..." : "No messages"}
                </Text>
              </View>
            ) : (
              visibleSignals.map((signal) => (
                <View
                  key={signal.id}
                  style={{
                    backgroundColor: "#111317",
                    borderColor: "#22252a",
                    borderWidth: 1,
                    borderRadius: 12,
                    padding: 12,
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
                  value={composerText}
                  onChangeText={(text) => {
                    if (draftKey) setDrafts((current) => setMobileDraft(current, draftKey, text));
                  }}
                  placeholder={activeThreadRootId ? "Reply in thread" : `Message ${title}`}
                  placeholderTextColor="#777e88"
                  multiline
                  style={{
                    flex: 1,
                    minHeight: 40,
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
                  disabled={sending || composerText.trim().length === 0}
                  onPress={() => void handleSend()}
                  style={{
                    backgroundColor:
                      sending || composerText.trim().length === 0 ? "#22252a" : "#d6f25c",
                    borderRadius: 12,
                    paddingHorizontal: 14,
                    paddingVertical: 11,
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
            ) : (
              <Text style={{ flex: 1, color: "#969ba5", fontSize: 14 }}>{composer.text}</Text>
            )}
          </View>
        </>
      )}
    </KeyboardAvoidingView>
  );
}
