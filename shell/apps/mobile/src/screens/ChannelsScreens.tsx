import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Modal,
  Platform,
  Pressable,
  RefreshControl,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { LegendList } from "@legendapp/list/react-native";
import { KeyboardAvoidingView } from "react-native-keyboard-controller";
import type {
  ChannelRecord,
  SignalRecord,
} from "../../../../packages/contracts/src/index.ts";
import {
  filterChannels,
  formatCompactTimestamp,
  selectChannelRootSignals,
  selectThreadReplies,
} from "../lib/mobile-format.ts";
import { MOBILE_SHAPE } from "../lib/mobile-theme.ts";
import { AppSymbol } from "../ui/AppSymbol.tsx";
import { InlineBrainText } from "../ui/BrainRichText.tsx";
import {
  AppText,
  Avatar,
  Button,
  EmptyState,
  ErrorBanner,
  NavigationRow,
  SearchField,
  SwipeableRow,
  triggerHaptic,
} from "../ui/Primitives.tsx";
import { useMobileTheme } from "../ui/ThemeContext.tsx";
import { useMobileHost } from "./MobileHostContext.tsx";

export interface ChannelsListScreenProps {
  readonly selectedChannelId?: string | null;
  readonly onSelectChannel: (channel: ChannelRecord) => void;
  readonly createModalOpen?: boolean;
  readonly onCloseCreateModal?: () => void;
}

export function ChannelsListScreen({
  selectedChannelId = null,
  onSelectChannel,
  createModalOpen = false,
  onCloseCreateModal,
}: ChannelsListScreenProps): React.ReactElement {
  const { palette, textFontFamily, threadRowPrefs } = useMobileTheme();
  const { host, controllerState } = useMobileHost();
  const [query, setQuery] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [newChannelName, setNewChannelName] = useState("");
  const [newChannelPrivate, setNewChannelPrivate] = useState(false);
  const [createBusy, setCreateBusy] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  const channels = useMemo(
    () => filterChannels(controllerState.channels, query),
    [controllerState.channels, query],
  );

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    try {
      await host.controller.refreshConversations();
    } finally {
      setRefreshing(false);
    }
  }, [host]);

  const handleCreateChannel = useCallback(async () => {
    const trimmed = newChannelName.trim().toLowerCase().replace(/^#+/, "");
    if (!trimmed || createBusy) return;
    setCreateBusy(true);
    setCreateError(null);
    try {
      const created = await host.controller.createChannel({
        name: trimmed,
        isPrivate: newChannelPrivate,
      });
      if (created) {
        triggerHaptic("success");
        setNewChannelName("");
        setNewChannelPrivate(false);
        onCloseCreateModal?.();
        onSelectChannel(created);
      }
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : "Could not create channel.");
    } finally {
      setCreateBusy(false);
    }
  }, [newChannelName, newChannelPrivate, createBusy, host, onCloseCreateModal, onSelectChannel]);

  return (
    <View style={[styles.screen, { backgroundColor: palette.canvas }]}>
      <LegendList
        data={channels as ChannelRecord[]}
        keyExtractor={(item) => item.channelId}
        estimatedItemSize={threadRowPrefs.density === "compact" ? 44 : 54}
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
              placeholder="Filter channels"
              testID="channels-search-input"
            />
            {controllerState.error ? <ErrorBanner message={controllerState.error} /> : null}
          </View>
        }
        ListEmptyComponent={
          <EmptyState
            icon="channels"
            title={query ? "No matching channels" : "No channels"}
          />
        }
        renderItem={({ item, index }) => {
          const isSelected = selectedChannelId === item.channelId;
          const isFirst = index === 0;
          const isLast = index === channels.length - 1;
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
                testID={`channel-row-${item.name}`}
                title={item.name}
                subtitle={item.archivedAt ? "Archived" : item.isPrivate ? "Private" : undefined}
                density={threadRowPrefs.density}
                leading={
                  <View style={[styles.channelIconBox, { backgroundColor: palette.subtle }]}>
                    <AppSymbol
                      name={item.isPrivate ? "lock" : "channels"}
                      size={15}
                      color={isSelected ? palette.accentInk : palette.secondary}
                    />
                  </View>
                }
                badgeCount={item.unreadCount ?? 0}
                selected={isSelected}
                isLast={isLast}
                onPress={() => onSelectChannel(item)}
              />
            </View>
          );
        }}
      />

      <Modal
        visible={createModalOpen}
        animationType="slide"
        presentationStyle="pageSheet"
        onRequestClose={onCloseCreateModal}
      >
        <SafeAreaView style={[styles.modalRoot, { backgroundColor: palette.canvas }]}>
          <View style={[styles.modalHeader, { borderBottomColor: palette.hairline }]}>
            <Button label="Cancel" tone="ghost" size="compact" onPress={() => onCloseCreateModal?.()} />
            <AppText role="headline" weight="600">
              New Channel
            </AppText>
            <Button
              label="Create"
              tone="primary"
              size="compact"
              loading={createBusy}
              disabled={createBusy || newChannelName.trim().length === 0}
              onPress={() => void handleCreateChannel()}
            />
          </View>
          <View style={styles.modalBody}>
            {createError ? <ErrorBanner message={createError} /> : null}
            <View
              style={[
                styles.inputCard,
                { backgroundColor: palette.raised, borderColor: palette.hairline },
              ]}
            >
              <View style={styles.inputRow}>
                <AppSymbol name="channels" size={16} color={palette.muted} />
                <TextInput
                  value={newChannelName}
                  onChangeText={setNewChannelName}
                  placeholder="channel-name"
                  placeholderTextColor={palette.muted}
                  autoCapitalize="none"
                  autoCorrect={false}
                  autoFocus
                  style={[styles.textInput, { color: palette.ink, fontFamily: textFontFamily }]}
                />
              </View>
              <View style={[styles.switchRow, { borderTopColor: palette.hairline }]}>
                <AppText role="body" weight="500">
                  Private channel
                </AppText>
                <Switch
                  value={newChannelPrivate}
                  onValueChange={setNewChannelPrivate}
                  trackColor={{ false: palette.subtle, true: palette.accent }}
                />
              </View>
            </View>
          </View>
        </SafeAreaView>
      </Modal>
    </View>
  );
}

export interface SignalCardProps {
  readonly signal: SignalRecord;
  readonly viewerUserId?: string | null;
  readonly knownBrainTopics: readonly string[];
  readonly showThreadButton?: boolean;
  readonly onOpenThread?: (signal: SignalRecord) => void;
  readonly onToggleReaction?: (signalId: string, emoji: string) => void;
  readonly onOpenBrainTopic?: (topic: string) => void;
}

export function SignalCard({
  signal,
  viewerUserId = null,
  knownBrainTopics,
  showThreadButton = true,
  onOpenThread,
  onToggleReaction,
  onOpenBrainTopic,
}: SignalCardProps): React.ReactElement {
  const { palette } = useMobileTheme();
  const replyCount = signal.replyCount ?? 0;

  const content = (
    <View
      style={[
        styles.signalRow,
        { backgroundColor: palette.canvas, borderBottomColor: palette.hairline },
      ]}
    >
      <Avatar
        name={signal.author.displayName}
        seed={signal.author.id}
        size={34}
        isAgent={signal.author.kind === "agent"}
      />
      <View style={styles.signalBody}>
        <View style={styles.signalMeta}>
          <AppText role="footnote" weight="600" numberOfLines={1} style={{ flexShrink: 1 }}>
            {signal.author.displayName}
          </AppText>
          {signal.author.kind === "agent" ? (
            <View style={[styles.agentTag, { backgroundColor: palette.subtle }]}>
              <Text style={[styles.agentTagText, { color: palette.secondary }]}>AGENT</Text>
            </View>
          ) : null}
          <AppText role="micro" tone="muted">
            {formatCompactTimestamp(signal.createdAt)}
          </AppText>
        </View>

        <InlineBrainText
          text={signal.body}
          knownTopics={knownBrainTopics}
          onOpenTopic={onOpenBrainTopic}
        />

        {(signal.reactions && signal.reactions.length > 0) || (showThreadButton && replyCount > 0) ? (
          <View style={styles.signalFooter}>
            {signal.reactions?.map((r) => {
              const reactedByViewer =
                viewerUserId !== null &&
                r.actors.some(
                  (a) => a.kind === "user" && a.id.toLowerCase() === viewerUserId.toLowerCase(),
                );
              return (
                <Pressable
                  key={r.emoji}
                  onPress={() => {
                    triggerHaptic("light");
                    onToggleReaction?.(signal.id, r.emoji);
                  }}
                  style={[
                    styles.reactionPill,
                    {
                      backgroundColor: reactedByViewer ? palette.accentSurface : palette.subtle,
                      borderColor: reactedByViewer ? palette.accent : palette.hairline,
                    },
                  ]}
                >
                  <Text style={{ fontSize: 13 }}>{r.emoji}</Text>
                  <Text
                    style={{
                      fontSize: 12,
                      fontWeight: "600",
                      color: reactedByViewer ? palette.accentInk : palette.secondary,
                    }}
                  >
                    {r.count}
                  </Text>
                </Pressable>
              );
            })}

            {showThreadButton && replyCount > 0 && onOpenThread ? (
              <Pressable
                testID={`thread-pill-${signal.id}`}
                onPress={() => {
                  triggerHaptic("light");
                  onOpenThread(signal);
                }}
                style={[
                  styles.threadPill,
                  { backgroundColor: palette.skySurface, borderColor: palette.hairline },
                ]}
              >
                <AppSymbol name="reply" size={12} color={palette.skyInk} />
                <Text style={{ fontSize: 12, fontWeight: "600", color: palette.skyInk }}>
                  {replyCount === 1 ? "1 reply" : `${replyCount} replies`}
                </Text>
              </Pressable>
            ) : null}
          </View>
        ) : null}
      </View>
    </View>
  );

  if (showThreadButton && onOpenThread) {
    return (
      <SwipeableRow
        rightAction={{
          label: "Thread",
          icon: "reply",
          tone: "sky",
          onPress: () => onOpenThread(signal),
        }}
      >
        {content}
      </SwipeableRow>
    );
  }
  return content;
}

export interface ComposerBarProps {
  readonly value: string;
  readonly onChangeText: (text: string) => void;
  readonly onSend: () => void;
  readonly placeholder: string;
  readonly busy?: boolean;
  readonly testID?: string;
}

export function ComposerBar({
  value,
  onChangeText,
  onSend,
  placeholder,
  busy = false,
  testID,
}: ComposerBarProps): React.ReactElement {
  const { palette, textFontFamily } = useMobileTheme();
  const canSend = value.trim().length > 0 && !busy;

  return (
    <View
      style={[
        styles.composerOuter,
        { backgroundColor: palette.canvas, borderTopColor: palette.hairline },
      ]}
    >
      <View
        style={[
          styles.composerBox,
          { backgroundColor: palette.elevated, borderColor: palette.border },
        ]}
      >
        <TextInput
          testID={testID}
          value={value}
          onChangeText={onChangeText}
          placeholder={placeholder}
          placeholderTextColor={palette.muted}
          multiline
          maxLength={4000}
          style={[styles.composerInput, { color: palette.ink, fontFamily: textFontFamily }]}
        />
        <Pressable
          testID={testID ? `${testID}-send` : undefined}
          accessibilityRole="button"
          accessibilityLabel="Send"
          disabled={!canSend}
          onPress={() => {
            triggerHaptic("light");
            onSend();
          }}
          style={[
            styles.sendButton,
            {
              backgroundColor: canSend ? palette.accent : palette.subtle,
              opacity: canSend ? 1 : 0.6,
            },
          ]}
        >
          <AppSymbol
            name="send"
            size={16}
            color={canSend ? palette.onAccent : palette.muted}
          />
        </Pressable>
      </View>
    </View>
  );
}

export interface ChannelTimelineScreenProps {
  readonly channelId: string;
  readonly channelName: string;
  readonly onOpenThread: (rootSignal: SignalRecord) => void;
}

export function ChannelTimelineScreen({
  channelId,
  channelName,
  onOpenThread,
}: ChannelTimelineScreenProps): React.ReactElement {
  const { palette } = useMobileTheme();
  const { host, controllerState, knownBrainTopics, onJumpToBrainTopic } = useMobileHost();
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [sendError, setSendError] = useState<string | null>(null);

  useEffect(() => {
    void host.controller.selectFeed({ kind: "channel", channelId });
  }, [host, channelId, channelName]);

  const signals = useMemo(
    () => selectChannelRootSignals(controllerState.signals),
    [controllerState.signals],
  );

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    try {
      await host.controller.refreshActiveFeed();
    } finally {
      setRefreshing(false);
    }
  }, [host]);

  const handleSend = useCallback(async () => {
    const body = draft.trim();
    if (!body || sending) return;
    setSending(true);
    setSendError(null);
    try {
      await host.controller.postSignal({ body });
      setDraft("");
      triggerHaptic("success");
    } catch (err) {
      setSendError(err instanceof Error ? err.message : "Could not send message.");
    } finally {
      setSending(false);
    }
  }, [draft, sending, host]);

  return (
    <KeyboardAvoidingView
      style={[styles.screen, { backgroundColor: palette.canvas }]}
      behavior="padding"
      keyboardVerticalOffset={Platform.OS === "ios" ? 90 : 0}
    >
      {sendError ? (
        <View style={styles.bannerInset}>
          <ErrorBanner message={sendError} onDismiss={() => setSendError(null)} />
        </View>
      ) : null}

      <LegendList
        data={signals as SignalRecord[]}
        keyExtractor={(item) => item.id}
        estimatedItemSize={88}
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
          <EmptyState icon="channels" title={`No messages in #${channelName}`} />
        }
        renderItem={({ item }) => (
          <SignalCard
            signal={item}
            viewerUserId={controllerState.activeAccount?.userId ?? null}
            knownBrainTopics={knownBrainTopics}
            onOpenThread={onOpenThread}
            onToggleReaction={(id, emoji) => void host.controller.toggleReaction(id, emoji)}
            onOpenBrainTopic={(topic) => onJumpToBrainTopic(topic)}
          />
        )}
      />

      <ComposerBar
        testID="channel-composer"
        value={draft}
        onChangeText={setDraft}
        onSend={() => void handleSend()}
        placeholder={`Message #${channelName}`}
        busy={sending}
      />
    </KeyboardAvoidingView>
  );
}

export interface ChannelThreadScreenProps {
  readonly rootSignalId: string;
}

export function ChannelThreadScreen({
  rootSignalId,
}: ChannelThreadScreenProps): React.ReactElement {
  const { palette } = useMobileTheme();
  const { host, controllerState, knownBrainTopics, onJumpToBrainTopic } = useMobileHost();
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [sendError, setSendError] = useState<string | null>(null);

  useEffect(() => {
    host.controller.setActiveThreadRoot(rootSignalId);
    return () => {
      host.controller.setActiveThreadRoot(null);
    };
  }, [host, rootSignalId]);

  const rootSignal = useMemo(
    () => controllerState.signals.find((s) => s.id === rootSignalId) ?? null,
    [controllerState.signals, rootSignalId],
  );
  const replies = useMemo(
    () => selectThreadReplies(controllerState.signals, rootSignalId),
    [controllerState.signals, rootSignalId],
  );

  const handleSend = useCallback(async () => {
    const body = draft.trim();
    if (!body || sending) return;
    setSending(true);
    setSendError(null);
    try {
      await host.controller.postSignal({ body, parentSignalId: rootSignalId });
      setDraft("");
      triggerHaptic("success");
    } catch (err) {
      setSendError(err instanceof Error ? err.message : "Could not send reply.");
    } finally {
      setSending(false);
    }
  }, [draft, sending, host, rootSignalId]);

  return (
    <KeyboardAvoidingView
      style={[styles.screen, { backgroundColor: palette.canvas }]}
      behavior="padding"
      keyboardVerticalOffset={Platform.OS === "ios" ? 90 : 0}
    >
      {sendError ? (
        <View style={styles.bannerInset}>
          <ErrorBanner message={sendError} onDismiss={() => setSendError(null)} />
        </View>
      ) : null}

      <LegendList
        data={replies as SignalRecord[]}
        keyExtractor={(item) => item.id}
        estimatedItemSize={80}
        recycleItems
        ListHeaderComponent={
          rootSignal ? (
            <View style={[styles.threadRootWrap, { borderBottomColor: palette.border }]}>
              <SignalCard
                signal={rootSignal}
                knownBrainTopics={knownBrainTopics}
                showThreadButton={false}
                onToggleReaction={(id, emoji) => void host.controller.toggleReaction(id, emoji)}
                onOpenBrainTopic={(topic) => onJumpToBrainTopic(topic)}
              />
            </View>
          ) : null
        }
        ListEmptyComponent={<EmptyState icon="reply" title="No replies yet" />}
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
        testID="thread-composer"
        value={draft}
        onChangeText={setDraft}
        onSend={() => void handleSend()}
        placeholder="Reply in thread"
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
    gap: 10,
  },
  groupedItem: {
    overflow: "hidden",
    borderLeftWidth: StyleSheet.hairlineWidth,
    borderRightWidth: StyleSheet.hairlineWidth,
  },
  channelIconBox: {
    width: 30,
    height: 30,
    borderRadius: 8,
    alignItems: "center",
    justifyContent: "center",
  },
  modalRoot: {
    flex: 1,
  },
  modalHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 14,
    paddingVertical: 12,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  modalBody: {
    padding: 16,
    gap: 14,
  },
  inputCard: {
    borderRadius: 14,
    borderWidth: StyleSheet.hairlineWidth,
    overflow: "hidden",
  },
  inputRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    paddingHorizontal: 14,
    minHeight: 48,
  },
  textInput: {
    flex: 1,
    fontSize: 16,
    paddingVertical: 12,
  },
  switchRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 14,
    paddingVertical: 12,
    borderTopWidth: StyleSheet.hairlineWidth,
  },
  bannerInset: {
    paddingHorizontal: 16,
    paddingTop: 10,
  },
  signalRow: {
    flexDirection: "row",
    alignItems: "flex-start",
    gap: 12,
    paddingHorizontal: 16,
    paddingVertical: 12,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  signalBody: {
    flex: 1,
    minWidth: 0,
    gap: 4,
  },
  signalMeta: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  agentTag: {
    paddingHorizontal: 5,
    paddingVertical: 1.5,
    borderRadius: 5,
  },
  agentTagText: {
    fontSize: 10,
    fontWeight: "700",
    letterSpacing: 0.4,
  },
  signalFooter: {
    flexDirection: "row",
    flexWrap: "wrap",
    alignItems: "center",
    gap: 6,
    marginTop: 4,
  },
  reactionPill: {
    flexDirection: "row",
    alignItems: "center",
    gap: 4,
    paddingHorizontal: 8,
    paddingVertical: 3,
    borderRadius: 999,
    borderWidth: StyleSheet.hairlineWidth,
  },
  threadPill: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
    paddingHorizontal: 9,
    paddingVertical: 3,
    borderRadius: 999,
    borderWidth: StyleSheet.hairlineWidth,
  },
  threadRootWrap: {
    borderBottomWidth: 2,
    marginBottom: 4,
  },
  composerOuter: {
    paddingHorizontal: 12,
    paddingVertical: 10,
    borderTopWidth: StyleSheet.hairlineWidth,
  },
  composerBox: {
    flexDirection: "row",
    alignItems: "flex-end",
    gap: 8,
    borderRadius: MOBILE_SHAPE.composer,
    borderWidth: StyleSheet.hairlineWidth * 2,
    paddingLeft: 14,
    paddingRight: 6,
    paddingVertical: 6,
  },
  composerInput: {
    flex: 1,
    fontSize: 15,
    lineHeight: 20,
    maxHeight: 110,
    paddingTop: 6,
    paddingBottom: 6,
  },
  sendButton: {
    width: 34,
    height: 34,
    borderRadius: 17,
    alignItems: "center",
    justifyContent: "center",
  },
});
