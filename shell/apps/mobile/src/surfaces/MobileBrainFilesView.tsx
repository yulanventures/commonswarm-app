import React, { useEffect, useMemo, useState } from "react";
import {
  ActivityIndicator,
  Pressable,
  RefreshControl,
  ScrollView,
  Text,
  TextInput,
  View,
} from "react-native";
import { FILE_CONTENT_WARNING } from "../../../../packages/contracts/src/index.ts";
import { formatCompactTimestamp } from "../lib/mobile-format.ts";
import { buildMobileWorkspaceFileRows } from "../lib/mobile-surfaces-model.ts";
import { EnrichedMarkdownText } from "../upstream-shims/_modules/react-native-enriched-markdown.tsx";
import { useCommonSwarmAuth } from "../upstream-shims/features/cloud/CloudAuthProvider.tsx";

type SubView = "brain" | "files";

export function MobileBrainFilesView({ initialView = "brain" }: { initialView?: SubView }) {
  const { host, authState, workspaceState } = useCommonSwarmAuth();
  const [subView, setSubView] = useState<SubView>(initialView);
  const [query, setQuery] = useState("");
  const [loadingTopic, setLoadingTopic] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const scopeKey = `${authState.activeAccount?.loginId ?? ""}:${authState.activeWorkspaceId ?? ""}:${authState.viewGeneration}`;

  useEffect(() => {
    setQuery("");
    setLoadingTopic(false);
    setError(null);
  }, [scopeKey]);

  const activePage = workspaceState?.activeBrainPage ?? null;
  const topics = useMemo(() => {
    const all = workspaceState?.brainTopics ?? [];
    const needle = query.trim().toLowerCase();
    if (!needle) return all;
    return all.filter(
      (t) =>
        t.title.toLowerCase().includes(needle) ||
        t.topic.toLowerCase().includes(needle) ||
        t.excerpt.toLowerCase().includes(needle),
    );
  }, [workspaceState?.brainTopics, query]);

  const fileRows = useMemo(() => {
    const all = workspaceState?.files ?? [];
    const needle = query.trim().toLowerCase();
    const filtered = needle
      ? all.filter((f) => f.name.toLowerCase().includes(needle))
      : all;
    return buildMobileWorkspaceFileRows(filtered, (input) =>
      host ? host.classifyFilePreview(input) : {
        mode: "os-share-sheet",
        reason: "Untrusted file requires OS handoff.",
        warning: FILE_CONTENT_WARNING,
      },
    );
  }, [workspaceState?.files, query, host]);

  const handleOpenTopic = async (topic: string, fileId?: string) => {
    if (!host) return;
    const pinned = host.accounts.pinContext();
    setLoadingTopic(true);
    setError(null);
    try {
      await host.controller.openBrainTopic({ topic, fileId });
    } catch (err) {
      if (!pinned || pinned.isCurrent()) {
        setError(err instanceof Error ? err.message : "Could not open page.");
      }
    } finally {
      setLoadingTopic(false);
    }
  };

  const handleRefresh = async () => {
    if (!host || refreshing) return;
    const pinned = host.accounts.pinContext();
    setRefreshing(true);
    setError(null);
    try {
      await host.controller.refreshFiles();
    } catch (err) {
      if (!pinned || pinned.isCurrent()) {
        setError(err instanceof Error ? err.message : "Refresh failed.");
      }
    } finally {
      setRefreshing(false);
    }
  };

  if (subView === "brain" && activePage) {
    return (
      <View style={{ flex: 1, backgroundColor: "#0b0c0f" }}>
        <View
          style={{
            flexDirection: "row",
            alignItems: "center",
            gap: 10,
            paddingHorizontal: 14,
            paddingVertical: 10,
            borderBottomWidth: 1,
            borderBottomColor: "#22252a",
          }}
        >
          <Pressable
            onPress={() => host?.controller.closeBrainPage()}
            style={{
              backgroundColor: "#14171c",
              borderColor: "#292c31",
              borderWidth: 1,
              borderRadius: 8,
              paddingHorizontal: 10,
              paddingVertical: 6,
            }}
          >
            <Text style={{ color: "#f0f0ed", fontSize: 13, fontWeight: "600" }}>Back</Text>
          </Pressable>
          <Text
            numberOfLines={1}
            style={{ flex: 1, color: "#f0f0ed", fontSize: 16, fontWeight: "700" }}
          >
            {activePage.title}
          </Text>
        </View>
        <ScrollView contentContainerStyle={{ padding: 16, gap: 10 }}>
          {activePage.updatedAt ? (
            <Text style={{ color: "#777e88", fontSize: 12 }}>
              Updated {formatCompactTimestamp(activePage.updatedAt)}
            </Text>
          ) : null}
          <EnrichedMarkdownText markdown={activePage.body} />
        </ScrollView>
      </View>
    );
  }

  return (
    <View style={{ flex: 1, backgroundColor: "#0b0c0f" }}>
      <View
        style={{
          paddingHorizontal: 14,
          paddingTop: 12,
          paddingBottom: 10,
          gap: 10,
          borderBottomWidth: 1,
          borderBottomColor: "#22252a",
        }}
      >
        <View
          style={{
            flexDirection: "row",
            backgroundColor: "#14171c",
            borderRadius: 10,
            padding: 3,
            borderWidth: 1,
            borderColor: "#292c31",
          }}
        >
          {(["brain", "files"] as const).map((tab) => {
            const active = subView === tab;
            return (
              <Pressable
                key={tab}
                onPress={() => setSubView(tab)}
                style={{
                  flex: 1,
                  paddingVertical: 7,
                  borderRadius: 8,
                  alignItems: "center",
                  backgroundColor: active ? "#22252a" : "transparent",
                }}
              >
                <Text
                  style={{
                    color: active ? "#d6f25c" : "#969ba5",
                    fontSize: 13,
                    fontWeight: active ? "700" : "500",
                  }}
                >
                  {tab === "brain" ? "Brain" : "Files"}
                </Text>
              </Pressable>
            );
          })}
        </View>

        <TextInput
          value={query}
          onChangeText={setQuery}
          placeholder={subView === "brain" ? "Search Brain" : "Search Files"}
          placeholderTextColor="#777e88"
          style={{
            backgroundColor: "#111317",
            borderColor: "#292c31",
            borderWidth: 1,
            borderRadius: 10,
            paddingHorizontal: 12,
            paddingVertical: 8,
            color: "#f0f0ed",
            fontSize: 14,
          }}
        />
      </View>

      {error ? (
        <View
          style={{
            backgroundColor: "#2a1214",
            paddingHorizontal: 14,
            paddingVertical: 8,
            borderBottomWidth: 1,
            borderBottomColor: "#6b2321",
          }}
        >
          <Text style={{ color: "#f5a6a0", fontSize: 13 }}>{error}</Text>
        </View>
      ) : null}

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
        {loadingTopic ? <ActivityIndicator color="#d6f25c" /> : null}

        {subView === "brain" ? (
          topics.length === 0 ? (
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
              <Text style={{ color: "#969ba5", fontSize: 14 }}>No Brain pages</Text>
            </View>
          ) : (
            topics.map((topic) => (
              <Pressable
                key={`${topic.scope}:${topic.channelId ?? "ws"}:${topic.topic}`}
                onPress={() => void handleOpenTopic(topic.topic, topic.fileId)}
                style={{
                  backgroundColor: "#111317",
                  borderColor: "#292c31",
                  borderWidth: 1,
                  borderRadius: 12,
                  padding: 14,
                  gap: 4,
                }}
              >
                <View style={{ flexDirection: "row", justifyContent: "space-between", gap: 8 }}>
                  <Text style={{ flex: 1, color: "#f0f0ed", fontSize: 15, fontWeight: "700" }}>
                    {topic.title}
                  </Text>
                  {topic.updatedAt ? (
                    <Text style={{ color: "#777e88", fontSize: 11 }}>
                      {formatCompactTimestamp(topic.updatedAt)}
                    </Text>
                  ) : null}
                </View>
                {topic.excerpt ? (
                  <Text numberOfLines={2} style={{ color: "#969ba5", fontSize: 13 }}>
                    {topic.excerpt}
                  </Text>
                ) : null}
              </Pressable>
            ))
          )
        ) : fileRows.length === 0 ? (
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
            <Text style={{ color: "#969ba5", fontSize: 14 }}>No workspace files</Text>
          </View>
        ) : (
          fileRows.map((row) => (
            <View
              key={row.file.fileId}
              style={{
                backgroundColor: "#111317",
                borderColor: "#292c31",
                borderWidth: 1,
                borderRadius: 12,
                padding: 14,
                gap: 6,
              }}
            >
              <View style={{ flexDirection: "row", justifyContent: "space-between", gap: 8 }}>
                <Text
                  numberOfLines={1}
                  style={{ flex: 1, color: "#f0f0ed", fontSize: 15, fontWeight: "600" }}
                >
                  {row.file.name}
                </Text>
                <Text style={{ color: "#777e88", fontSize: 12 }}>{row.sizeLabel}</Text>
              </View>
              <View style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
                <View
                  style={{
                    backgroundColor: row.canInlinePreview ? "#1f2618" : "#22252a",
                    borderRadius: 6,
                    paddingHorizontal: 7,
                    paddingVertical: 2,
                  }}
                >
                  <Text
                    style={{
                      color: row.canInlinePreview ? "#d6f25c" : "#c5ccd6",
                      fontSize: 11,
                      fontWeight: "600",
                    }}
                  >
                    {row.previewDecision.mode === "inline-raster"
                      ? "Image"
                      : row.previewDecision.mode === "inline-text"
                        ? "Text"
                        : "OS Share Only"}
                  </Text>
                </View>
                <Text numberOfLines={1} style={{ flex: 1, color: "#777e88", fontSize: 11 }}>
                  {row.file.contentType || "application/octet-stream"}
                </Text>
              </View>
            </View>
          ))
        )}
      </ScrollView>
    </View>
  );
}
