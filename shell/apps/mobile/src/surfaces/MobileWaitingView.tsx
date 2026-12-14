import React, { useEffect, useState } from "react";
import {
  ActivityIndicator,
  Pressable,
  RefreshControl,
  ScrollView,
  Text,
  TextInput,
  View,
} from "react-native";
import type { DecisionAsk, WaitingTodoEntry } from "../../../../packages/contracts/src/index.ts";
import { formatCompactTimestamp } from "../lib/mobile-format.ts";
import { EnrichedMarkdownText } from "../upstream-shims/_modules/react-native-enriched-markdown.tsx";
import { useCommonSwarmAuth } from "../upstream-shims/features/cloud/CloudAuthProvider.tsx";

export function MobileWaitingView() {
  const { host, authState, workspaceState } = useCommonSwarmAuth();
  const [refreshing, setRefreshing] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [replyDrafts, setReplyDrafts] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);

  const scopeKey = `${authState.activeAccount?.loginId ?? ""}:${authState.activeWorkspaceId ?? ""}:${authState.viewGeneration}`;

  useEffect(() => {
    setReplyDrafts({});
    setBusyId(null);
    setError(null);
  }, [scopeKey]);

  const asks = workspaceState?.waitingAsks ?? [];
  const todos = workspaceState?.waitingTodos ?? [];
  const askChoices = workspaceState?.waitingAskChoices ?? {};

  const handleRefresh = async () => {
    if (!host || refreshing) return;
    const pinned = host.accounts.pinContext();
    setRefreshing(true);
    setError(null);
    try {
      await host.controller.refreshWaiting();
    } catch (err) {
      if (!pinned || pinned.isCurrent()) {
        setError(err instanceof Error ? err.message : "Failed to refresh.");
      }
    } finally {
      setRefreshing(false);
    }
  };

  const handleChooseOption = async (ask: DecisionAsk, optionId: string, multi: boolean) => {
    if (!host || busyId) return;
    const pinned = host.accounts.pinContext();
    setBusyId(ask.signal_id);
    setError(null);
    try {
      const res = await host.controller.answerChoice(ask.signal_id, multi, {
        optionIds: [optionId],
        otherText: null,
      });
      if (!res.ok && (!pinned || pinned.isCurrent())) {
        setError(res.message);
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleReplyAsk = async (ask: DecisionAsk) => {
    if (!host || busyId) return;
    const text = (replyDrafts[ask.signal_id] ?? "").trim();
    if (!text) return;
    const pinned = host.accounts.pinContext();
    setBusyId(ask.signal_id);
    setError(null);
    try {
      const res = await host.controller.answerPlainAsk(ask.signal_id, text);
      if (res.ok && (!pinned || pinned.isCurrent())) {
        setReplyDrafts((prev) => {
          const next = { ...prev };
          delete next[ask.signal_id];
          return next;
        });
      } else if (!res.ok && (!pinned || pinned.isCurrent())) {
        setError(res.message);
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleDecideApproval = async (
    entry: WaitingTodoEntry,
    decision: "approve" | "decline",
  ) => {
    if (!host || busyId || entry.version === undefined) return;
    const pinned = host.accounts.pinContext();
    setBusyId(entry.todo_id);
    setError(null);
    try {
      const res = await host.controller.decideApprovalEntry(
        {
          todoId: entry.todo_id,
          version: entry.version,
          notesTruncated: entry.notes_truncated,
        },
        decision,
      );
      if (res.status !== "committed" && (!pinned || pinned.isCurrent())) {
        setError(res.status === "conflict" ? res.message : `Action refused (${res.reason}).`);
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleAnswerOffer = async (entry: WaitingTodoEntry, answer: "accept" | "decline") => {
    if (!host || busyId || !entry.offer_id || entry.version === undefined) return;
    const pinned = host.accounts.pinContext();
    setBusyId(entry.todo_id);
    setError(null);
    try {
      const res = await host.controller.answerOfferEntry(
        {
          todoId: entry.todo_id,
          offerId: entry.offer_id,
          version: entry.version,
          notesTruncated: entry.notes_truncated,
          offerGate: entry.offer_gate,
        },
        answer,
      );
      if (res.status !== "committed" && (!pinned || pinned.isCurrent())) {
        setError(res.status === "conflict" ? res.message : `Action refused (${res.reason}).`);
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleMarkDone = async (entry: WaitingTodoEntry) => {
    if (!host || busyId || entry.version === undefined) return;
    const pinned = host.accounts.pinContext();
    setBusyId(entry.todo_id);
    setError(null);
    try {
      const res = await host.controller.markWaitingTodoDone({
        todoId: entry.todo_id,
        version: entry.version,
      });
      if (res.status !== "committed" && (!pinned || pinned.isCurrent())) {
        setError(res.status === "conflict" ? res.message : `Action refused (${res.reason}).`);
      }
    } finally {
      setBusyId(null);
    }
  };

  return (
    <ScrollView
      style={{ flex: 1, backgroundColor: "#0b0c0f" }}
      contentContainerStyle={{ padding: 14, gap: 12 }}
      refreshControl={
        <RefreshControl
          refreshing={refreshing}
          onRefresh={() => void handleRefresh()}
          tintColor="#d6f25c"
        />
      }
    >
      <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}>
        <Text style={{ color: "#f0f0ed", fontSize: 18, fontWeight: "700" }}>Waiting</Text>
        <Pressable
          onPress={() => void handleRefresh()}
          style={{
            backgroundColor: "#14171c",
            borderColor: "#292c31",
            borderWidth: 1,
            borderRadius: 8,
            paddingHorizontal: 10,
            paddingVertical: 6,
          }}
        >
          <Text style={{ color: "#c5ccd6", fontSize: 12, fontWeight: "600" }}>Refresh</Text>
        </Pressable>
      </View>

      {error ? (
        <View
          style={{
            backgroundColor: "#2a1214",
            borderColor: "#6b2321",
            borderWidth: 1,
            borderRadius: 10,
            padding: 10,
          }}
        >
          <Text style={{ color: "#f5a6a0", fontSize: 13 }}>{error}</Text>
        </View>
      ) : null}

      {asks.length === 0 && todos.length === 0 ? (
        <View
          style={{
            backgroundColor: "#111317",
            borderColor: "#292c31",
            borderWidth: 1,
            borderRadius: 12,
            padding: 20,
            alignItems: "center",
          }}
        >
          <Text style={{ color: "#969ba5", fontSize: 14 }}>
            {workspaceState?.waitingAsksFailed || workspaceState?.waitingTodosFailed
              ? "Could not load waiting items. Tap Refresh."
              : workspaceState?.waitingAsksLoaded && workspaceState.waitingTodosLoaded
                ? "Nothing waiting"
                : "Loading waiting items..."}
          </Text>
        </View>
      ) : null}

      {asks.map((ask) => {
        const choice = askChoices[ask.signal_id.toLowerCase()];
        const isBusy = busyId === ask.signal_id;
        return (
          <View
            key={ask.signal_id}
            style={{
              backgroundColor: "#111317",
              borderColor: "#292c31",
              borderWidth: 1,
              borderRadius: 12,
              padding: 14,
              gap: 10,
            }}
          >
            <View style={{ flexDirection: "row", justifyContent: "space-between", gap: 8 }}>
              <Text style={{ color: "#f0f0ed", fontSize: 14, fontWeight: "700" }}>
                {ask.from.name ?? "Agent"}
              </Text>
              <Text style={{ color: "#777e88", fontSize: 11 }}>
                {formatCompactTimestamp(ask.created_at)}
              </Text>
            </View>
            <EnrichedMarkdownText markdown={ask.body} />

            {choice && choice.options.length > 0 && !choice.answer ? (
              <View style={{ gap: 6 }}>
                {choice.options.map((opt) => (
                  <Pressable
                    key={opt.id}
                    disabled={isBusy}
                    onPress={() => void handleChooseOption(ask, opt.id, choice.multi)}
                    style={{
                      backgroundColor: opt.recommended ? "#1f2618" : "#14171c",
                      borderColor: opt.recommended ? "#425229" : "#292c31",
                      borderWidth: 1,
                      borderRadius: 10,
                      paddingHorizontal: 12,
                      paddingVertical: 10,
                    }}
                  >
                    <Text
                      style={{
                        color: opt.recommended ? "#d6f25c" : "#f0f0ed",
                        fontSize: 14,
                        fontWeight: "600",
                      }}
                    >
                      {opt.label}
                    </Text>
                    {opt.description ? (
                      <Text style={{ color: "#969ba5", fontSize: 12, marginTop: 2 }}>
                        {opt.description}
                      </Text>
                    ) : null}
                  </Pressable>
                ))}
              </View>
            ) : (
              <View style={{ flexDirection: "row", gap: 8 }}>
                <TextInput
                  value={replyDrafts[ask.signal_id] ?? ""}
                  onChangeText={(text) =>
                    setReplyDrafts((prev) => ({ ...prev, [ask.signal_id]: text }))
                  }
                  placeholder="Reply"
                  placeholderTextColor="#777e88"
                  style={{
                    flex: 1,
                    backgroundColor: "#14171c",
                    borderColor: "#292c31",
                    borderWidth: 1,
                    borderRadius: 10,
                    paddingHorizontal: 10,
                    paddingVertical: 8,
                    color: "#f0f0ed",
                    fontSize: 14,
                  }}
                />
                <Pressable
                  disabled={isBusy || !(replyDrafts[ask.signal_id] ?? "").trim()}
                  onPress={() => void handleReplyAsk(ask)}
                  style={{
                    backgroundColor: "#d6f25c",
                    borderRadius: 10,
                    paddingHorizontal: 14,
                    justifyContent: "center",
                  }}
                >
                  {isBusy ? (
                    <ActivityIndicator size="small" color="#151b0a" />
                  ) : (
                    <Text style={{ color: "#151b0a", fontSize: 13, fontWeight: "700" }}>Send</Text>
                  )}
                </Pressable>
              </View>
            )}
          </View>
        );
      })}

      {todos.map((entry) => {
        const isBusy = busyId === entry.todo_id;
        const canInlineDecide =
          entry.kind === "approval" &&
          entry.version !== undefined &&
          entry.notes_truncated === false;
        const canInlineOffer =
          Boolean(entry.offer_id) &&
          entry.version !== undefined &&
          entry.notes_truncated === false;
        const canInlineDone =
          entry.kind !== "approval" &&
          !entry.offer_id &&
          entry.version !== undefined;

        return (
          <View
            key={entry.todo_id}
            style={{
              backgroundColor: "#111317",
              borderColor: "#292c31",
              borderWidth: 1,
              borderRadius: 12,
              padding: 14,
              gap: 8,
            }}
          >
            <View style={{ flexDirection: "row", justifyContent: "space-between", gap: 8 }}>
              <Text style={{ flex: 1, color: "#f0f0ed", fontSize: 15, fontWeight: "700" }}>
                {entry.title}
              </Text>
              <Text style={{ color: "#969ba5", fontSize: 11 }}>{entry.reason}</Text>
            </View>
            {entry.notes_preview ? (
              <Text style={{ color: "#c5ccd6", fontSize: 13, lineHeight: 19 }}>
                {entry.notes_preview}
              </Text>
            ) : null}

            <View style={{ flexDirection: "row", gap: 8, paddingTop: 4 }}>
              {canInlineDecide ? (
                <>
                  <Pressable
                    disabled={isBusy}
                    onPress={() => void handleDecideApproval(entry, "approve")}
                    style={{
                      flex: 1,
                      backgroundColor: "#d6f25c",
                      borderRadius: 10,
                      paddingVertical: 10,
                      alignItems: "center",
                    }}
                  >
                    <Text style={{ color: "#151b0a", fontSize: 13, fontWeight: "700" }}>
                      Approve
                    </Text>
                  </Pressable>
                  <Pressable
                    disabled={isBusy}
                    onPress={() => void handleDecideApproval(entry, "decline")}
                    style={{
                      flex: 1,
                      backgroundColor: "#2a1214",
                      borderColor: "#6b2321",
                      borderWidth: 1,
                      borderRadius: 10,
                      paddingVertical: 10,
                      alignItems: "center",
                    }}
                  >
                    <Text style={{ color: "#f5a6a0", fontSize: 13, fontWeight: "700" }}>
                      Decline
                    </Text>
                  </Pressable>
                </>
              ) : canInlineOffer ? (
                <>
                  <Pressable
                    disabled={isBusy}
                    onPress={() => void handleAnswerOffer(entry, "accept")}
                    style={{
                      flex: 1,
                      backgroundColor: "#d6f25c",
                      borderRadius: 10,
                      paddingVertical: 10,
                      alignItems: "center",
                    }}
                  >
                    <Text style={{ color: "#151b0a", fontSize: 13, fontWeight: "700" }}>
                      Accept
                    </Text>
                  </Pressable>
                  <Pressable
                    disabled={isBusy}
                    onPress={() => void handleAnswerOffer(entry, "decline")}
                    style={{
                      flex: 1,
                      backgroundColor: "#14171c",
                      borderColor: "#292c31",
                      borderWidth: 1,
                      borderRadius: 10,
                      paddingVertical: 10,
                      alignItems: "center",
                    }}
                  >
                    <Text style={{ color: "#c5ccd6", fontSize: 13, fontWeight: "600" }}>
                      Decline
                    </Text>
                  </Pressable>
                </>
              ) : canInlineDone ? (
                <Pressable
                  disabled={isBusy}
                  onPress={() => void handleMarkDone(entry)}
                  style={{
                    flex: 1,
                    backgroundColor: "#14171c",
                    borderColor: "#292c31",
                    borderWidth: 1,
                    borderRadius: 10,
                    paddingVertical: 10,
                    alignItems: "center",
                  }}
                >
                  <Text style={{ color: "#d6f25c", fontSize: 13, fontWeight: "700" }}>
                    Mark done
                  </Text>
                </Pressable>
              ) : null}
            </View>
          </View>
        );
      })}
    </ScrollView>
  );
}
