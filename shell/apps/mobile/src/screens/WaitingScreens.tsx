import React, { useCallback, useMemo, useState } from "react";
import {
  Modal,
  Pressable,
  RefreshControl,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import type {
  AskChoiceState,
  DecisionAsk,
  TodoItem,
  WaitingTodoEntry,
} from "../../../../packages/contracts/src/index.ts";
import { formatCompactTimestamp } from "../lib/mobile-format.ts";
import { MOBILE_SHAPE } from "../lib/mobile-theme.ts";
import { MobileWaitingEngineCard } from "../MobileAgentThreadView.tsx";
import { AppSymbol } from "../ui/AppSymbol.tsx";
import {
  AppText,
  Button,
  Chip,
  EmptyState,
  ErrorBanner,
  SwipeableRow,
  triggerHaptic,
} from "../ui/Primitives.tsx";
import { useMobileTheme } from "../ui/ThemeContext.tsx";
import { useMobileHost } from "./MobileHostContext.tsx";

export interface WaitingScreenProps {
  readonly createModalOpen?: boolean;
  readonly onCloseCreateModal?: () => void;
}

function AskCard({
  ask,
  choiceState,
  onAnswerChoice,
  onAnswerPlain,
}: {
  readonly ask: DecisionAsk;
  readonly choiceState?: AskChoiceState;
  readonly onAnswerChoice: (ask: DecisionAsk, optionId: string) => Promise<void>;
  readonly onAnswerPlain: (ask: DecisionAsk, text: string) => Promise<void>;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  const [reply, setReply] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const options = choiceState?.options ?? [];

  const handleOption = async (optionId: string) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await onAnswerChoice(ask, optionId);
      triggerHaptic("success");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not answer.");
    } finally {
      setBusy(false);
    }
  };

  const handlePlain = async () => {
    const trimmed = reply.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    setError(null);
    try {
      await onAnswerPlain(ask, trimmed);
      setReply("");
      triggerHaptic("success");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not reply.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <View
      style={[
        styles.card,
        { backgroundColor: palette.raised, borderColor: palette.hairline },
      ]}
    >
      <View style={styles.cardHeader}>
        <Chip label={ask.from.name || "Question"} tone="needsYou" icon="waiting" />
        <AppText role="micro" tone="muted">
          {formatCompactTimestamp(ask.created_at)}
        </AppText>
      </View>

      <AppText role="body" weight="500">
        {ask.body}
      </AppText>

      {error ? <AppText role="caption" tone="danger">{error}</AppText> : null}

      {options.length > 0 ? (
        <View style={styles.optionRow}>
          {options.map((opt) => (
            <Pressable
              key={opt.id}
              disabled={busy}
              onPress={() => void handleOption(opt.id)}
              style={({ pressed }) => [
                styles.choiceButton,
                {
                  backgroundColor: palette.subtle,
                  borderColor: palette.border,
                  opacity: busy ? 0.5 : pressed ? 0.78 : 1,
                },
              ]}
            >
              <AppText role="footnote" weight="600">
                {opt.label}
              </AppText>
            </Pressable>
          ))}
        </View>
      ) : null}

      <View style={styles.replyRow}>
        <TextInput
          value={reply}
          onChangeText={setReply}
          placeholder="Reply"
          placeholderTextColor={palette.muted}
          editable={!busy}
          returnKeyType="send"
          onSubmitEditing={() => void handlePlain()}
          style={[
            styles.inlineInput,
            {
              backgroundColor: palette.elevated,
              borderColor: palette.border,
              color: palette.ink,
            },
          ]}
        />
        <Button
          label="Send"
          tone="primary"
          size="compact"
          loading={busy}
          disabled={busy || reply.trim().length === 0}
          onPress={() => void handlePlain()}
        />
      </View>
    </View>
  );
}

function WaitingTodoCard({
  entry,
  onApprove,
  onDecline,
  onOfferAccept,
  onOfferDecline,
  onMarkDone,
}: {
  readonly entry: WaitingTodoEntry;
  readonly onApprove: () => Promise<void>;
  readonly onDecline: () => Promise<void>;
  readonly onOfferAccept: () => Promise<void>;
  readonly onOfferDecline: () => Promise<void>;
  readonly onMarkDone: () => Promise<void>;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  const [busy, setBusy] = useState(false);

  const run = async (fn: () => Promise<void>) => {
    if (busy) return;
    setBusy(true);
    try {
      await fn();
      triggerHaptic("success");
    } finally {
      setBusy(false);
    }
  };

  const isApproval = entry.kind === "approval";
  const isOffer = !isApproval && Boolean(entry.offer_id);

  const card = (
    <View
      style={[
        styles.card,
        {
          backgroundColor: isApproval ? palette.approvalSurface : palette.raised,
          borderColor: isApproval ? palette.approvalBorder : palette.hairline,
        },
      ]}
    >
      <View style={styles.cardHeader}>
        <Chip
          label={isApproval ? "Approval" : isOffer ? "Offer" : "To-do"}
          tone={isApproval ? "needsYou" : isOffer ? "sky" : "accent"}
        />
        {entry.due_on ? (
          <AppText role="micro" tone="muted">
            Due {entry.due_on}
          </AppText>
        ) : null}
      </View>

      <AppText role="body" weight="600">
        {entry.title}
      </AppText>

      <View style={styles.actionRow}>
        {isApproval ? (
          <>
            <Button
              label="Approve"
              tone="primary"
              size="compact"
              loading={busy}
              onPress={() => void run(onApprove)}
            />
            <Button
              label="Decline"
              tone="secondary"
              size="compact"
              disabled={busy}
              onPress={() => void run(onDecline)}
            />
          </>
        ) : isOffer ? (
          <>
            <Button
              label="Accept"
              tone="primary"
              size="compact"
              loading={busy}
              onPress={() => void run(onOfferAccept)}
            />
            <Button
              label="Decline"
              tone="secondary"
              size="compact"
              disabled={busy}
              onPress={() => void run(onOfferDecline)}
            />
          </>
        ) : (
          <Button
            label="Mark done"
            icon="check"
            tone="primary"
            size="compact"
            loading={busy}
            onPress={() => void run(onMarkDone)}
          />
        )}
      </View>
    </View>
  );

  return (
    <SwipeableRow
      borderRadius={MOBILE_SHAPE.card}
      leftAction={
        isApproval
          ? {
              label: "Approve",
              icon: "check",
              tone: "working",
              onPress: () => void run(onApprove),
            }
          : !isOffer
            ? {
                label: "Done",
                icon: "check",
                tone: "working",
                onPress: () => void run(onMarkDone),
              }
            : undefined
      }
      rightAction={
        isApproval
          ? {
              label: "Decline",
              icon: "close",
              tone: "danger",
              onPress: () => void run(onDecline),
            }
          : undefined
      }
    >
      {card}
    </SwipeableRow>
  );
}

export function WaitingScreen({
  createModalOpen = false,
  onCloseCreateModal,
}: WaitingScreenProps): React.ReactElement {
  const { palette } = useMobileTheme();
  const { host, controllerState, engineWaitingItems } = useMobileHost();
  const [refreshing, setRefreshing] = useState(false);
  const [filter, setFilter] = useState<"waiting" | "todos">("waiting");
  const [actionError, setActionError] = useState<string | null>(null);
  const [newTitle, setNewTitle] = useState("");
  const [newNotes, setNewNotes] = useState("");
  const [creating, setCreating] = useState(false);

  const openTodos = useMemo(
    () => controllerState.todos.filter((t) => t.state === "open" || t.state === "doing"),
    [controllerState.todos],
  );

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    try {
      await host.controller.refreshWaiting();
    } finally {
      setRefreshing(false);
    }
  }, [host]);

  const handleCreateTodo = useCallback(async () => {
    const title = newTitle.trim();
    if (!title || creating) return;
    setCreating(true);
    setActionError(null);
    try {
      await host.controller.createTodo({
        title,
        notes: newNotes.trim() || undefined,
      });
      setNewTitle("");
      setNewNotes("");
      triggerHaptic("success");
      onCloseCreateModal?.();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Could not create to-do.");
    } finally {
      setCreating(false);
    }
  }, [newTitle, newNotes, creating, host, onCloseCreateModal]);

  const hasWaitingItems =
    engineWaitingItems.length > 0 ||
    controllerState.waitingAsks.length > 0 ||
    controllerState.waitingTodos.length > 0;

  return (
    <View style={[styles.screen, { backgroundColor: palette.canvas }]}>
      <View style={styles.segmentWrap}>
        <View
          style={[
            styles.segmentBar,
            { backgroundColor: palette.elevated, borderColor: palette.hairline },
          ]}
        >
          {(
            [
              ["waiting", `Waiting (${engineWaitingItems.length + controllerState.waitingAsks.length + controllerState.waitingTodos.length})`],
              ["todos", `To-dos (${openTodos.length})`],
            ] as const
          ).map(([id, label]) => {
            const active = filter === id;
            return (
              <Pressable
                key={id}
                testID={`waiting-segment-${id}`}
                onPress={() => {
                  triggerHaptic("light");
                  setFilter(id);
                }}
                style={[
                  styles.segmentButton,
                  active && { backgroundColor: palette.selected },
                ]}
              >
                <Text
                  style={{
                    fontSize: 13,
                    fontWeight: active ? "600" : "500",
                    color: active ? palette.ink : palette.muted,
                  }}
                >
                  {label}
                </Text>
              </Pressable>
            );
          })}
        </View>
      </View>

      <ScrollView
        contentContainerStyle={styles.scrollContent}
        refreshControl={
          <RefreshControl
            refreshing={refreshing}
            onRefresh={() => void handleRefresh()}
            tintColor={palette.muted}
          />
        }
      >
        {actionError ? (
          <ErrorBanner message={actionError} onDismiss={() => setActionError(null)} />
        ) : null}

        {filter === "waiting" ? (
          !hasWaitingItems ? (
            <EmptyState icon="checkCircle" title="All caught up" />
          ) : (
            <View style={styles.stack}>
              {engineWaitingItems.map((item) => {
                const session = host.agentDms.getSessionByBindingId(item.bindingId);
                return (
                  <MobileWaitingEngineCard
                    key={`${item.bindingId}:${item.requestId}`}
                    item={item}
                    pinnedHost={session?.pinnedHost ?? null}
                    device={session?.device ?? null}
                    palette={palette}
                    onRespondApproval={(bindingId, requestId, decision) =>
                      host.agentDms.respondWaitingApproval(bindingId, requestId, decision)
                    }
                    onRespondUserInput={(bindingId, requestId, answers) =>
                      host.agentDms.respondWaitingUserInput(bindingId, requestId, answers)
                    }
                    onRespondSecret={(input) => host.agentDms.respondWaitingSecretRequest(input)}
                  />
                );
              })}

              {controllerState.waitingAsks.map((ask) => {
                const choiceState =
                  controllerState.waitingAskChoices[ask.signal_id.toLowerCase()];
                return (
                  <AskCard
                    key={ask.signal_id}
                    ask={ask}
                    choiceState={choiceState}
                    onAnswerChoice={async (targetAsk, optionId) => {
                      await host.controller.answerChoice(
                        targetAsk.signal_id,
                        choiceState?.multi ?? false,
                        { optionIds: [optionId], otherText: null },
                      );
                    }}
                    onAnswerPlain={async (targetAsk, text) => {
                      await host.controller.answerPlainAsk(targetAsk.signal_id, text);
                    }}
                  />
                );
              })}

              {controllerState.waitingTodos.map((entry) => {
                const entryVersion = entry.version ?? 1;
                return (
                  <WaitingTodoCard
                    key={entry.todo_id}
                    entry={entry}
                    onApprove={async () => {
                      await host.controller.decideApprovalEntry(
                        {
                          todoId: entry.todo_id,
                          version: entryVersion,
                          notesTruncated: entry.notes_truncated,
                        },
                        "approve",
                      );
                    }}
                    onDecline={async () => {
                      await host.controller.decideApprovalEntry(
                        {
                          todoId: entry.todo_id,
                          version: entryVersion,
                          notesTruncated: entry.notes_truncated,
                        },
                        "decline",
                      );
                    }}
                    onOfferAccept={async () => {
                      if (!entry.offer_id) return;
                      await host.controller.answerOfferEntry(
                        {
                          todoId: entry.todo_id,
                          version: entryVersion,
                          offerId: entry.offer_id,
                          notesTruncated: entry.notes_truncated,
                          offerGate: entry.offer_gate,
                        },
                        "accept",
                      );
                    }}
                    onOfferDecline={async () => {
                      if (!entry.offer_id) return;
                      await host.controller.answerOfferEntry(
                        {
                          todoId: entry.todo_id,
                          version: entryVersion,
                          offerId: entry.offer_id,
                          notesTruncated: entry.notes_truncated,
                          offerGate: entry.offer_gate,
                        },
                        "decline",
                      );
                    }}
                    onMarkDone={async () => {
                      await host.controller.markWaitingTodoDone({
                        todoId: entry.todo_id,
                        version: entryVersion,
                      });
                    }}
                  />
                );
              })}
            </View>
          )
        ) : openTodos.length === 0 ? (
          <EmptyState icon="checkCircle" title="No open to-dos" />
        ) : (
          <View style={styles.stack}>
            {openTodos.map((todo: TodoItem) => (
              <SwipeableRow
                key={todo.todoId}
                borderRadius={MOBILE_SHAPE.card}
                leftAction={{
                  label: "Done",
                  icon: "check",
                  tone: "working",
                  onPress: () => void host.controller.setTodoState(todo, "done"),
                }}
              >
                <View
                  style={[
                    styles.card,
                    { backgroundColor: palette.raised, borderColor: palette.hairline },
                  ]}
                >
                  <View style={styles.cardHeader}>
                    <Chip
                      label={todo.kind === "approval" ? "Approval" : todo.state}
                      tone={todo.kind === "approval" ? "needsYou" : todo.state === "doing" ? "working" : "neutral"}
                    />
                    {todo.assignee?.label ? (
                      <AppText role="micro" tone="muted">
                        {todo.assignee.label}
                      </AppText>
                    ) : null}
                  </View>
                  <AppText role="body" weight="600">
                    {todo.title}
                  </AppText>
                  {todo.notes ? (
                    <AppText role="footnote" tone="secondary" numberOfLines={3}>
                      {todo.notes}
                    </AppText>
                  ) : null}
                  <View style={styles.actionRow}>
                    {todo.kind === "approval" ? (
                      <>
                        <Button
                          label="Approve"
                          tone="primary"
                          size="compact"
                          onPress={() => void host.controller.decideApproval(todo, "approve")}
                        />
                        <Button
                          label="Decline"
                          tone="secondary"
                          size="compact"
                          onPress={() => void host.controller.decideApproval(todo, "decline")}
                        />
                      </>
                    ) : (
                      <>
                        {todo.state === "open" ? (
                          <Button
                            label="Start"
                            tone="secondary"
                            size="compact"
                            onPress={() => void host.controller.startTodo(todo)}
                          />
                        ) : null}
                        <Button
                          label="Done"
                          icon="check"
                          tone="primary"
                          size="compact"
                          onPress={() => void host.controller.setTodoState(todo, "done")}
                        />
                      </>
                    )}
                  </View>
                </View>
              </SwipeableRow>
            ))}
          </View>
        )}
      </ScrollView>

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
              New To-do
            </AppText>
            <Button
              label="Create"
              tone="primary"
              size="compact"
              loading={creating}
              disabled={creating || newTitle.trim().length === 0}
              onPress={() => void handleCreateTodo()}
            />
          </View>
          <View style={styles.modalBody}>
            <TextInput
              value={newTitle}
              onChangeText={setNewTitle}
              placeholder="Title"
              placeholderTextColor={palette.muted}
              autoFocus
              style={[
                styles.modalInput,
                { backgroundColor: palette.raised, borderColor: palette.hairline, color: palette.ink },
              ]}
            />
            <TextInput
              value={newNotes}
              onChangeText={setNewNotes}
              placeholder="Notes"
              placeholderTextColor={palette.muted}
              multiline
              style={[
                styles.modalInput,
                styles.modalMultiline,
                { backgroundColor: palette.raised, borderColor: palette.hairline, color: palette.ink },
              ]}
            />
          </View>
        </SafeAreaView>
      </Modal>
    </View>
  );
}

const styles = StyleSheet.create({
  screen: {
    flex: 1,
  },
  segmentWrap: {
    paddingHorizontal: 16,
    paddingTop: 10,
    paddingBottom: 6,
  },
  segmentBar: {
    flexDirection: "row",
    padding: 3,
    borderRadius: 12,
    borderWidth: StyleSheet.hairlineWidth,
  },
  segmentButton: {
    flex: 1,
    minHeight: 34,
    borderRadius: 9,
    alignItems: "center",
    justifyContent: "center",
  },
  scrollContent: {
    padding: 16,
    paddingBottom: 32,
    gap: 12,
  },
  stack: {
    gap: 12,
  },
  card: {
    padding: 14,
    borderRadius: MOBILE_SHAPE.card,
    borderWidth: StyleSheet.hairlineWidth * 2,
    gap: 10,
  },
  cardHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  optionRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
  },
  choiceButton: {
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth * 2,
  },
  replyRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  inlineInput: {
    flex: 1,
    minHeight: 38,
    paddingHorizontal: 12,
    paddingVertical: 7,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth * 2,
    fontSize: 14,
  },
  actionRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    alignItems: "center",
    gap: 8,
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
    gap: 12,
  },
  modalInput: {
    paddingHorizontal: 14,
    paddingVertical: 12,
    borderRadius: 12,
    borderWidth: StyleSheet.hairlineWidth,
    fontSize: 16,
  },
  modalMultiline: {
    minHeight: 110,
    textAlignVertical: "top",
  },
});
