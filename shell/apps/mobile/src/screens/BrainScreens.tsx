import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  ActivityIndicator,
  RefreshControl,
  ScrollView,
  StyleSheet,
  View,
} from "react-native";
import { LegendList } from "@legendapp/list/react-native";
import type { BrainTopicSummary } from "../../../../packages/contracts/src/index.ts";
import {
  filterBrainTopics,
  formatCompactTimestamp,
} from "../lib/mobile-format.ts";
import { MOBILE_SHAPE } from "../lib/mobile-theme.ts";
import { AppSymbol } from "../ui/AppSymbol.tsx";
import { BrainMarkdownView } from "../ui/BrainRichText.tsx";
import {
  AppText,
  Chip,
  EmptyState,
  ErrorBanner,
  NavigationRow,
  SearchField,
} from "../ui/Primitives.tsx";
import { useMobileTheme } from "../ui/ThemeContext.tsx";
import { useMobileHost } from "./MobileHostContext.tsx";

export interface BrainListScreenProps {
  readonly selectedTopic?: string | null;
  readonly onOpenTopic: (topic: BrainTopicSummary) => void;
}

export function BrainListScreen({
  selectedTopic = null,
  onOpenTopic,
}: BrainListScreenProps): React.ReactElement {
  const { palette } = useMobileTheme();
  const { host, controllerState } = useMobileHost();
  const [query, setQuery] = useState("");
  const [refreshing, setRefreshing] = useState(false);

  const topics = useMemo(
    () => filterBrainTopics(controllerState.brainTopics, query),
    [controllerState.brainTopics, query],
  );

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    try {
      await host.controller.refreshFiles();
    } finally {
      setRefreshing(false);
    }
  }, [host]);

  return (
    <View style={[styles.screen, { backgroundColor: palette.canvas }]}>
      <LegendList
        data={topics as BrainTopicSummary[]}
        keyExtractor={(item) => item.fileId ?? `${item.scope}:${item.topic}`}
        estimatedItemSize={62}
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
              placeholder="Filter Brain topics"
              testID="brain-search-input"
            />
          </View>
        }
        ListEmptyComponent={
          <EmptyState
            icon="brain"
            title={query ? "No matching topics" : "No Brain topics"}
          />
        }
        renderItem={({ item, index }) => {
          const isSelected = selectedTopic === item.topic;
          const isFirst = index === 0;
          const isLast = index === topics.length - 1;
          const scopeLabel =
            item.scope === "channel" && item.channelSlug
              ? `#${item.channelSlug}`
              : item.topic;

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
                testID={`brain-row-${item.topic}`}
                title={item.title}
                subtitle={scopeLabel}
                leading={
                  <View style={[styles.iconBox, { backgroundColor: palette.subtle }]}>
                    <AppSymbol name="brain" size={16} color={palette.secondary} />
                  </View>
                }
                trailing={
                  item.updatedAt ? (
                    <AppText role="micro" tone="muted">
                      {formatCompactTimestamp(item.updatedAt)}
                    </AppText>
                  ) : null
                }
                selected={isSelected}
                isLast={isLast}
                onPress={() => onOpenTopic(item)}
              />
            </View>
          );
        }}
      />
    </View>
  );
}

export interface BrainTopicScreenProps {
  readonly topic: string;
  readonly fileId?: string | null;
  readonly onOpenLinkedTopic: (topic: string) => void;
}

export function BrainTopicScreen({
  topic,
  fileId = null,
  onOpenLinkedTopic,
}: BrainTopicScreenProps): React.ReactElement {
  const { palette } = useMobileTheme();
  const { host, contextFenceKey, controllerState, knownBrainTopics } = useMobileHost();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const pinned = host.accounts.pinContext();
    setLoading(true);
    setError(null);
    void host.controller
      .openBrainTopic(fileId ? { fileId } : { topic })
      .then((detail) => {
        if (!active || !pinned || !pinned.isCurrent(pinned.workspaceId)) return;
        if (!detail) {
          setError(`Topic "${topic}" was not found.`);
        }
      })
      .catch((err: unknown) => {
        if (active && pinned && pinned.isCurrent(pinned.workspaceId)) {
          setError(err instanceof Error ? err.message : "Could not open topic.");
        }
      })
      .finally(() => {
        if (active && pinned && pinned.isCurrent(pinned.workspaceId)) {
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, [host, contextFenceKey, topic, fileId]);

  const page = controllerState.activeBrainPage;
  const matchesTarget =
    page &&
    ((fileId && page.fileId?.toLowerCase() === fileId.toLowerCase()) ||
      page.topic.toLowerCase() === topic.toLowerCase());

  if (loading && !matchesTarget) {
    return (
      <View style={[styles.center, { backgroundColor: palette.canvas }]}>
        <ActivityIndicator size="small" color={palette.muted} />
      </View>
    );
  }

  if (error) {
    return (
      <View style={[styles.screen, { backgroundColor: palette.canvas, padding: 16 }]}>
        <ErrorBanner message={error} />
      </View>
    );
  }

  if (!matchesTarget || !page) {
    return (
      <View style={[styles.screen, { backgroundColor: palette.canvas }]}>
        <EmptyState icon="brain" title="Topic unavailable" />
      </View>
    );
  }

  return (
    <ScrollView
      style={[styles.screen, { backgroundColor: palette.canvas }]}
      contentContainerStyle={styles.readerContent}
    >
      <View style={styles.metaRow}>
        <Chip label={page.topic} mono tone="accent" />
        {page.updatedBy ? (
          <AppText role="caption" tone="muted">
            {page.updatedBy}
          </AppText>
        ) : null}
        {page.updatedAt ? (
          <AppText role="caption" tone="muted">
            {formatCompactTimestamp(page.updatedAt)}
          </AppText>
        ) : null}
      </View>

      <BrainMarkdownView
        markdown={page.body}
        knownTopics={knownBrainTopics}
        onOpenTopic={onOpenLinkedTopic}
      />
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  screen: {
    flex: 1,
  },
  center: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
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
  iconBox: {
    width: 32,
    height: 32,
    borderRadius: 9,
    alignItems: "center",
    justifyContent: "center",
  },
  readerContent: {
    paddingHorizontal: 18,
    paddingTop: 14,
    paddingBottom: 40,
    gap: 14,
  },
  metaRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    alignItems: "center",
    gap: 8,
  },
});
