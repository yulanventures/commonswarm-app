import React, { useCallback, useEffect, useLayoutEffect, useMemo, useState, useSyncExternalStore } from "react";
import {
  Platform,
  RefreshControl,
  StyleSheet,
  View,
} from "react-native";
import { useNavigation } from "@react-navigation/native";
import { SafeAreaView } from "react-native-safe-area-context";
import { LegendList } from "@legendapp/list/react-native";
import { KeyboardAvoidingView } from "react-native-keyboard-controller";
import type {
  ConversationRecord,
  SignalRecord,
} from "../../../../packages/contracts/src/index.ts";
import {
  resolveMobileDmRoute,
  type MobileDmRouteResolution,
} from "../agent-dm-model.ts";
import {
  filterConversations,
  formatCompactTimestamp,
} from "../lib/mobile-format.ts";
import { MOBILE_SHAPE } from "../lib/mobile-theme.ts";
import { MobileAgentThreadView } from "../MobileAgentThreadView.tsx";
import {
  AppText,
  Avatar,
  Chip,
  EmptyState,
  ErrorBanner,
  NavigationRow,
  SearchField,
  triggerHaptic,
} from "../ui/Primitives.tsx";
import { useMobileTheme } from "../ui/ThemeContext.tsx";
import { ComposerBar, SignalCard } from "./ChannelsScreens.tsx";
import { useMobileHost } from "./MobileHostContext.tsx";

const DEFAULT_FALLBACK_ROUTE: MobileDmRouteResolution = Object.freeze({
  routeKind: "async_fallback",
  fallbackReason: "unbound",
  showOwnerControls: false,
  shouldConnectRelay: false,
  hostLabel: null,
});

export interface DirectMessagesScreenProps {
  readonly selectedConversationId?: string | null;
  readonly onSelectConversation: (conversation: ConversationRecord) => void;
}

export function DirectMessagesScreen({
  selectedConversationId = null,
  onSelectConversation,
}: DirectMessagesScreenProps): React.ReactElement {
  const { palette } = useMobileTheme();
  const { host, controllerState, beaconsByPrincipal } = useMobileHost();
  const [query, setQuery] = useState("");
  const [refreshing, setRefreshing] = useState(false);

  const conversations = useMemo(
    () => filterConversations(controllerState.conversations, query),
    [controllerState.conversations, query],
  );

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    try {
      await host.controller.refreshConversations();
    } finally {
      setRefreshing(false);
    }
  }, [host]);

  return (
    <View style={[styles.screen, { backgroundColor: palette.canvas }]}>
      <LegendList
        data={conversations as ConversationRecord[]}
        keyExtractor={(item) => item.conversationId}
        estimatedItemSize={64}
        recycleItems
        contentContainerStyle={styles.listContent}
        refreshControl={
          <RefreshControl
            refreshing={refreshing}
            onRefresh={() => void handleRefresh()}
            tintColor={palette.muted}
          />
        }
        ListHeaderComponent={
          <View style={styles.listHeader}>
            <SearchField
              value={query}
              onChangeText={setQuery}
              placeholder="Filter messages"
              testID="dms-search-input"
            />
          </View>
        }
        ListEmptyComponent={
          <EmptyState
            icon="messages"
            title={query ? "No matching messages" : "No direct messages"}
          />
        }
        renderItem={({ item, index }) => {
          const isSelected = selectedConversationId === item.conversationId;
          const isFirst = index === 0;
          const isLast = index === conversations.length - 1;
          const agentId = item.peerAgentId ?? item.soleActiveAgentId ?? null;
          const isAgent = agentId !== null;
          const beacon = agentId ? beaconsByPrincipal[agentId.toLowerCase()] : undefined;
          const status: "working" | "needs_you" | "online" | "offline" | undefined =
            beacon?.state === "working"
              ? "working"
              : beacon?.state === "waiting"
                ? "needs_you"
                : beacon?.state === "ready"
                  ? "online"
                  : isAgent
                    ? "offline"
                    : undefined;
          const subtitle =
            beacon?.state === "waiting"
              ? "Waiting on you"
              : beacon?.state === "working"
                ? "Working"
                : item.kind === "group_dm"
                  ? "Group"
                  : isAgent
                    ? "Agent"
                    : undefined;

          return (
            <View
              style={[
                styles.groupedItem,
                {
                  backgroundColor: palette.raised,
                  borderColor: palette.hairline,
                  borderTopLeftRadius: isFirst ? MOBILE_SHAPE.group.ios : 0,
                  borderTopRightRadius: isFirst ? MOBILE_SHAPE.group.ios : 0,
                  borderBottomLeftRadius: isLast ? MOBILE_SHAPE.group.ios : 0,
                  borderBottomRightRadius: isLast ? MOBILE_SHAPE.group.ios : 0,
                  borderTopWidth: isFirst ? StyleSheet.hairlineWidth : 0,
                  borderBottomWidth: isLast ? StyleSheet.hairlineWidth : 0,
                },
              ]}
            >
              <NavigationRow
                testID={`dm-row-${item.conversationId}`}
                title={item.title}
                subtitle={subtitle}
                leading={
                  <Avatar
                    name={item.title}
                    seed={agentId ?? item.conversationId}
                    size={36}
                    isAgent={isAgent}
                    status={status}
                  />
                }
                trailing={
                  <View style={styles.dmTrailing}>
                    {beacon?.state === "waiting" ? (
                      <Chip label="Waiting" tone="needsYou" />
                    ) : beacon?.state === "working" ? (
                      <Chip label="Live" tone="working" />
                    ) : null}
                    {item.lastActivityAt ? (
                      <AppText role="micro" tone="muted">
                        {formatCompactTimestamp(item.lastActivityAt)}
                      </AppText>
                    ) : null}
                  </View>
                }
                badgeCount={item.unreadCount ?? 0}
                selected={isSelected}
                isLast={isLast}
                onPress={() => onSelectConversation(item)}
              />
            </View>
          );
        }}
      />
    </View>
  );
}

export interface ConversationScreenProps {
  readonly conversationId: string;
  readonly onBack: () => void;
}

export function ConversationScreen({
  conversationId,
  onBack,
}: ConversationScreenProps): React.ReactElement {
  const { palette } = useMobileTheme();
  const {
    host,
    authState,
    contextFenceKey,
    controllerState,
    hostDevices,
    pinnedHosts,
    knownBrainTopics,
    onOpenExternalUrl,
    onLoadHandoffTargetProjects,
    onRequestThreadHandoff,
    onJumpToBrainTopic,
  } = useMobileHost();

  let navigation: { setOptions?: (opts: Record<string, unknown>) => void } | null = null;
  try {
    navigation = useNavigation() as unknown as {
      setOptions?: (opts: Record<string, unknown>) => void;
    };
  } catch {
    // Rendered inside tablet split pane without stack navigation context.
  }

  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const agentDmSnapshot = useSyncExternalStore(
    (listener) => host.agentDms.subscribe(listener),
    () => host.agentDms.getSnapshot(),
    () => host.agentDms.getSnapshot(),
  );

  const conversation = useMemo(
    () =>
      controllerState.conversations.find((c) => c.conversationId === conversationId) ?? null,
    [controllerState.conversations, conversationId],
  );

  useEffect(() => {
    if (!conversation) return;
    let active = true;
    const pinned = host.accounts.pinContext();
    void host.agentDms
      .openConversation(conversation, { roster: controllerState.roster })
      .then((session) => {
        if (!active || !pinned || !pinned.isCurrent(pinned.workspaceId)) return;
        if (!session || !session.route.showOwnerControls) {
          void host.controller.selectFeed({
            kind: "conversation",
            conversationId: conversation.conversationId,
          });
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setError(err instanceof Error ? err.message : "Could not open conversation.");
        }
      });

    return () => {
      active = false;
      host.agentDms.closeActiveConversation();
    };
  }, [host, conversation, controllerState.roster]);

  const activeSession =
    agentDmSnapshot.activeConversationId === conversationId
      ? agentDmSnapshot.activeSession
      : null;

  const resolvedRoute = useMemo<MobileDmRouteResolution>(() => {
    if (activeSession?.route) return activeSession.route;
    if (!conversation || !authState.activeAccount) return DEFAULT_FALLBACK_ROUTE;
    return (
      resolveMobileDmRoute({
        conversation,
        activeUserId: authState.activeAccount.userId,
        roster: controllerState.roster,
        binding: null,
        device: null,
      }) ?? DEFAULT_FALLBACK_ROUTE
    );
  }, [activeSession, conversation, authState.activeAccount, controllerState.roster]);

  const asyncSignals = useMemo(
    () => controllerState.signals.filter((s) => s.conversationId === conversationId),
    [controllerState.signals, conversationId],
  );

  const handleSendAsync = useCallback(
    async (bodyText?: string) => {
      const body = (bodyText ?? draft).trim();
      if (!body || sending) return;
      setSending(true);
      setError(null);
      try {
        const currentFeed = host.controller.getState().activeFeed;
        if (
          !currentFeed ||
          currentFeed.kind !== "conversation" ||
          currentFeed.conversationId !== conversationId
        ) {
          await host.controller.selectFeed({ kind: "conversation", conversationId });
        }
        await host.controller.postSignal({ body });
        if (bodyText === undefined) setDraft("");
        triggerHaptic("success");
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not send message.");
      } finally {
        setSending(false);
      }
    },
    [draft, sending, host, conversationId],
  );

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    try {
      await host.controller.refreshActiveFeed();
    } finally {
      setRefreshing(false);
    }
  }, [host]);

  useLayoutEffect(() => {
    if (navigation?.setOptions) {
      navigation.setOptions({ headerShown: !resolvedRoute.showOwnerControls });
    }
  }, [navigation, resolvedRoute.showOwnerControls]);

  if (!conversation) {
    return (
      <View style={[styles.screen, { backgroundColor: palette.canvas }]}>
        <EmptyState icon="messages" title="Conversation unavailable" />
      </View>
    );
  }

  // Bound owner agents route directly to the live encrypted MobileAgentThreadView.
  if (resolvedRoute.showOwnerControls) {
    const sourceDeviceId = activeSession?.device?.deviceId ?? null;
    const sourceThreadId =
      activeSession?.hostShellStore?.getSnapshot().activeThreadId ??
      activeSession?.store?.getSnapshot().binding?.inboxThreadId ??
      activeSession?.store?.getSnapshot().binding?.engineThreadId ??
      null;
    return (
      <SafeAreaView
        edges={navigation ? ["top"] : []}
        style={[styles.screen, { backgroundColor: palette.raised }]}
      >
        <MobileAgentThreadView
          conversation={conversation}
          route={resolvedRoute}
          store={activeSession?.store ?? null}
          hostShellStore={activeSession?.hostShellStore ?? null}
          contextFenceKey={contextFenceKey}
          pinnedHost={activeSession?.pinnedHost ?? null}
          device={activeSession?.device ?? null}
          hostDevices={hostDevices}
          pinnedHosts={pinnedHosts}
          activeOwnerUserId={authState.activeAccount?.userId ?? null}
          onLoadHandoffTargetProjects={onLoadHandoffTargetProjects}
          onRequestThreadHandoff={
            sourceDeviceId && sourceThreadId
              ? (req) =>
                  onRequestThreadHandoff({
                    sourceDeviceId,
                    sourceThreadId,
                    targetDeviceId: req.targetDeviceId,
                    targetDeviceGeneration: req.targetDeviceGeneration,
                    targetProjectId: req.targetProjectId,
                    handoffId: req.handoffId,
                    onStage: req.onStage,
                  })
              : null
          }
          localOfflineQueue={activeSession?.localOfflineQueue ?? []}
          asyncSignals={asyncSignals}
          palette={palette}
          onBack={onBack}
          onSubmitTurn={(text, opts) =>
            host.agentDms.submitTurn(conversation.conversationId, text, opts)
          }
          onCancelLocalOfflineTurn={(commandId) => {
            host.agentDms.cancelLocalOfflineTurn(conversation.conversationId, commandId);
          }}
          onSendAsyncMessage={(body) => handleSendAsync(body)}
          onOpenUrl={(safeUrl) => onOpenExternalUrl(safeUrl)}
        />
      </SafeAreaView>
    );
  }

  return (
    <KeyboardAvoidingView
      style={[styles.screen, { backgroundColor: palette.canvas }]}
      behavior="padding"
      keyboardVerticalOffset={Platform.OS === "ios" ? 90 : 0}
    >
      {error ? (
        <View style={styles.bannerInset}>
          <ErrorBanner message={error} onDismiss={() => setError(null)} />
        </View>
      ) : null}

      <LegendList
        data={asyncSignals as SignalRecord[]}
        keyExtractor={(item) => item.id}
        estimatedItemSize={84}
        recycleItems
        maintainScrollAtEnd
        refreshControl={
          <RefreshControl
            refreshing={refreshing}
            onRefresh={() => void handleRefresh()}
            tintColor={palette.muted}
          />
        }
        ListEmptyComponent={
          <EmptyState icon="messages" title={`No messages with ${conversation.title}`} />
        }
        renderItem={({ item }) => (
          <SignalCard
            signal={item}
            knownBrainTopics={knownBrainTopics}
            showThreadButton={false}
            onToggleReaction={(id, emoji) => void host.controller.toggleReaction(id, emoji)}
            onOpenBrainTopic={(topic) => onJumpToBrainTopic(topic)}
          />
        )}
      />

      <ComposerBar
        testID="dm-composer"
        value={draft}
        onChangeText={setDraft}
        onSend={() => void handleSendAsync()}
        placeholder={`Message ${conversation.title}`}
        busy={sending}
      />
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  screen: {
    flex: 1,
  },
  listContent: {
    paddingHorizontal: 16,
    paddingBottom: 28,
  },
  listHeader: {
    paddingVertical: 12,
  },
  groupedItem: {
    overflow: "hidden",
    borderLeftWidth: StyleSheet.hairlineWidth,
    borderRightWidth: StyleSheet.hairlineWidth,
  },
  dmTrailing: {
    alignItems: "flex-end",
    gap: 4,
  },
  bannerInset: {
    paddingHorizontal: 16,
    paddingTop: 10,
  },
});
