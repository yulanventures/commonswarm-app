import React, { useState } from "react";
import {
  ActivityIndicator,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from "react-native";
import * as Clipboard from "expo-clipboard";
import type { MobileThemePalette } from "../../constants.ts";
import type {
  MobilePlanChecklist,
  MobileWorkLogEntry,
  MobileWorkLogViewModel,
  WorkLogCategory,
} from "../../lib/work-log-model.ts";
import { AppSymbol, type AppSymbolId } from "../../ui/AppSymbol.tsx";
import { triggerHaptic } from "../../ui/Primitives.tsx";

const MONO_FONT = Platform.select({
  ios: "Menlo",
  android: "monospace",
  default: "monospace",
});

function categorySymbol(category: WorkLogCategory): AppSymbolId {
  switch (category) {
    case "command":
      return "terminal";
    case "edit":
      return "code";
    case "search":
      return "search";
    case "read":
      return "document";
    case "plan":
      return "listCheck";
    default:
      return "bolt";
  }
}

export interface AgentPlanCardProps {
  readonly plan: MobilePlanChecklist;
  readonly palette: MobileThemePalette;
}

export function AgentPlanCard({
  plan,
  palette,
}: AgentPlanCardProps): React.ReactElement {
  const [collapsed, setCollapsed] = useState(false);

  return (
    <View
      testID="agent-plan-card"
      style={[
        styles.card,
        { backgroundColor: palette.raised, borderColor: palette.hairline },
      ]}
    >
      <Pressable
        accessibilityRole="button"
        onPress={() => {
          triggerHaptic("selection");
          setCollapsed((prev) => !prev);
        }}
        style={styles.headerRow}
      >
        <View style={styles.headerLeft}>
          <AppSymbol name="listCheck" size={15} color={palette.accentInk} />
          <Text style={[styles.headerTitle, { color: palette.ink }]}>
            {plan.title}
          </Text>
          <View
            style={[
              styles.countPill,
              { backgroundColor: palette.accentSurface },
            ]}
          >
            <Text style={[styles.countText, { color: palette.accentInk }]}>
              {plan.completedCount}/{plan.totalCount}
            </Text>
          </View>
        </View>
        <AppSymbol
          name={collapsed ? "chevronRight" : "chevronDown"}
          size={13}
          color={palette.muted}
        />
      </Pressable>

      {!collapsed ? (
        <View
          style={[
            styles.planBody,
            { borderTopColor: palette.hairline },
          ]}
        >
          {plan.explanation ? (
            <Text style={[styles.planExplanation, { color: palette.secondary }]}>
              {plan.explanation}
            </Text>
          ) : null}
          {plan.steps.map((step) => {
            const done = step.status === "completed";
            const running = step.status === "running";
            return (
              <View key={step.id} style={styles.planStepRow}>
                {running ? (
                  <ActivityIndicator
                    size="small"
                    color={palette.working}
                    style={styles.stepSpinner}
                  />
                ) : done ? (
                  <AppSymbol
                    name="checkCircle"
                    size={15}
                    color={palette.working}
                    filled
                  />
                ) : (
                  <View
                    style={[
                      styles.pendingRing,
                      { borderColor: palette.muted },
                    ]}
                  />
                )}
                <Text
                  style={[
                    styles.planStepText,
                    {
                      color: done ? palette.muted : palette.body,
                      textDecorationLine: done ? "line-through" : "none",
                    },
                  ]}
                >
                  {step.text}
                </Text>
              </View>
            );
          })}
        </View>
      ) : null}
    </View>
  );
}

export interface AgentWorkLogProps {
  readonly viewModel: MobileWorkLogViewModel;
  readonly expanded: boolean;
  readonly expandedItemIds: Readonly<Record<string, boolean>>;
  readonly loadingItemId: string | null;
  readonly canHydrateBody: boolean;
  readonly palette: MobileThemePalette;
  readonly onToggleExpanded: () => void;
  readonly onToggleItem: (activityId: string) => void;
  readonly onLoadFullOutput: (activityId: string) => void;
}

export function AgentWorkLog({
  viewModel,
  expanded,
  expandedItemIds,
  loadingItemId,
  canHydrateBody,
  palette,
  onToggleExpanded,
  onToggleItem,
  onLoadFullOutput,
}: AgentWorkLogProps): React.ReactElement | null {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  if (viewModel.total === 0) return null;

  const handleCopy = async (entry: MobileWorkLogEntry) => {
    const content = [entry.command ? `$ ${entry.command}` : null, entry.bodyText]
      .filter(Boolean)
      .join("\n");
    if (!content) return;
    try {
      await Clipboard.setStringAsync(content);
      triggerHaptic("light");
      setCopiedId(entry.activityId);
      setTimeout(() => {
        setCopiedId((prev) => (prev === entry.activityId ? null : prev));
      }, 1500);
    } catch {
      // Ignore clipboard error on headless test runtimes.
    }
  };

  return (
    <View
      testID="agent-work-log"
      style={[
        styles.card,
        { backgroundColor: palette.raised, borderColor: palette.hairline },
      ]}
    >
      <Pressable
        testID="agent-work-log-toggle"
        accessibilityRole="button"
        onPress={() => {
          triggerHaptic("selection");
          onToggleExpanded();
        }}
        style={styles.headerRow}
      >
        <View style={styles.headerLeft}>
          {viewModel.running > 0 ? (
            <ActivityIndicator size="small" color={palette.working} />
          ) : (
            <AppSymbol
              name="terminal"
              size={15}
              color={viewModel.failed > 0 ? palette.danger : palette.secondary}
            />
          )}
          <Text
            numberOfLines={1}
            style={[styles.headerTitle, { color: palette.ink }]}
          >
            {viewModel.headline}
          </Text>
        </View>
        <AppSymbol
          name={expanded ? "chevronDown" : "chevronRight"}
          size={13}
          color={palette.muted}
        />
      </Pressable>

      {expanded ? (
        <View style={styles.listWrap}>
          {viewModel.entries.map((entry) => {
            const isItemExpanded =
              entry.expandable && Boolean(expandedItemIds[entry.activityId]);
            const isLoading = loadingItemId === entry.activityId;
            const statusColor =
              entry.status === "running"
                ? palette.working
                : entry.status === "failed" || entry.status === "denied"
                  ? palette.danger
                  : palette.muted;

            return (
              <View
                key={entry.activityId}
                style={[styles.itemWrap, { borderTopColor: palette.hairline }]}
              >
                <Pressable
                  testID={`work-log-row-${entry.activityId}`}
                  disabled={!entry.expandable}
                  onPress={() => {
                    if (entry.expandable) {
                      triggerHaptic("selection");
                      onToggleItem(entry.activityId);
                    }
                  }}
                  style={styles.itemRow}
                >
                  <View style={styles.itemLeading}>
                    {entry.status === "running" ? (
                      <ActivityIndicator size="small" color={palette.working} />
                    ) : (
                      <View
                        style={[styles.statusDot, { backgroundColor: statusColor }]}
                      />
                    )}
                    <AppSymbol
                      name={categorySymbol(entry.category)}
                      size={14}
                      color={palette.secondary}
                    />
                  </View>

                  <View style={styles.itemCopy}>
                    <Text
                      numberOfLines={1}
                      style={[
                        entry.category === "command"
                          ? styles.commandTitle
                          : styles.toolTitle,
                        { color: palette.ink },
                      ]}
                    >
                      {entry.title}
                    </Text>
                    {entry.subtitle ? (
                      <Text
                        numberOfLines={1}
                        style={[styles.toolSubtitle, { color: palette.muted }]}
                      >
                        {entry.subtitle}
                      </Text>
                    ) : null}
                  </View>

                  <View style={styles.itemTrailing}>
                    {entry.exitCode !== null ? (
                      <View
                        style={[
                          styles.exitPill,
                          {
                            backgroundColor:
                              entry.exitCode === 0
                                ? palette.workingSurface
                                : palette.dangerSurface,
                          },
                        ]}
                      >
                        <Text
                          style={[
                            styles.exitPillText,
                            {
                              color:
                                entry.exitCode === 0
                                  ? palette.workingInk
                                  : palette.dangerInk,
                            },
                          ]}
                        >
                          exit {entry.exitCode}
                        </Text>
                      </View>
                    ) : null}
                    {entry.expandable ? (
                      <AppSymbol
                        name={isItemExpanded ? "chevronDown" : "chevronRight"}
                        size={12}
                        color={palette.chevron}
                      />
                    ) : null}
                  </View>
                </Pressable>

                {isItemExpanded ? (
                  <View
                    style={[
                      styles.detailBox,
                      {
                        backgroundColor: palette.elevated,
                        borderTopColor: palette.hairline,
                      },
                    ]}
                  >
                    <View style={styles.detailToolbar}>
                      <Text style={[styles.detailToolTag, { color: palette.muted }]}>
                        {entry.toolKind}
                      </Text>
                      <Pressable
                        accessibilityRole="button"
                        onPress={() => void handleCopy(entry)}
                        style={[
                          styles.copyButton,
                          { borderColor: palette.border, backgroundColor: palette.canvas },
                        ]}
                      >
                        <AppSymbol
                          name={copiedId === entry.activityId ? "check" : "copy"}
                          size={12}
                          color={
                            copiedId === entry.activityId
                              ? palette.working
                              : palette.secondary
                          }
                        />
                        <Text
                          style={[
                            styles.copyButtonText,
                            { color: palette.secondary },
                          ]}
                        >
                          {copiedId === entry.activityId ? "Copied" : "Copy"}
                        </Text>
                      </Pressable>
                    </View>

                    {entry.command ? (
                      <ScrollView horizontal showsHorizontalScrollIndicator={false}>
                        <Text
                          selectable
                          style={[styles.commandBoxText, { color: palette.ink }]}
                        >
                          $ {entry.command}
                        </Text>
                      </ScrollView>
                    ) : null}

                    {entry.bodyText ? (
                      <ScrollView
                        nestedScrollEnabled
                        style={[
                          styles.outputScroll,
                          {
                            backgroundColor: palette.canvas,
                            borderColor: palette.hairline,
                          },
                        ]}
                      >
                        <ScrollView horizontal showsHorizontalScrollIndicator={false}>
                          <Text
                            selectable
                            style={[styles.outputText, { color: palette.prose }]}
                          >
                            {entry.bodyText}
                          </Text>
                        </ScrollView>
                      </ScrollView>
                    ) : null}

                    {entry.bodyTruncated ? (
                      <Pressable
                        disabled={isLoading || !canHydrateBody}
                        onPress={() => onLoadFullOutput(entry.activityId)}
                        style={[
                          styles.hydrateButton,
                          {
                            borderColor: palette.border,
                            backgroundColor: palette.canvas,
                            opacity: isLoading || !canHydrateBody ? 0.5 : 1,
                          },
                        ]}
                      >
                        <Text
                          style={[styles.hydrateButtonText, { color: palette.ink }]}
                        >
                          {isLoading ? "Loading..." : "Load full output"}
                        </Text>
                      </Pressable>
                    ) : null}
                  </View>
                ) : null}
              </View>
            );
          })}
        </View>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  card: {
    borderRadius: 12,
    borderWidth: StyleSheet.hairlineWidth,
    overflow: "hidden",
  },
  headerRow: {
    minHeight: 44,
    paddingHorizontal: 12,
    paddingVertical: 10,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 10,
  },
  headerLeft: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    flex: 1,
    minWidth: 0,
  },
  headerTitle: {
    fontSize: 13,
    fontWeight: "600",
    flexShrink: 1,
  },
  countPill: {
    paddingHorizontal: 7,
    paddingVertical: 2,
    borderRadius: 999,
  },
  countText: {
    fontSize: 11,
    fontWeight: "600",
    fontFamily: MONO_FONT,
  },
  planBody: {
    borderTopWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 12,
    paddingVertical: 10,
    gap: 8,
  },
  planExplanation: {
    fontSize: 13,
    lineHeight: 18,
  },
  planStepRow: {
    flexDirection: "row",
    alignItems: "flex-start",
    gap: 8,
  },
  stepSpinner: {
    width: 15,
    height: 15,
    marginTop: 2,
  },
  pendingRing: {
    width: 14,
    height: 14,
    borderRadius: 7,
    borderWidth: 1.5,
    marginTop: 2,
  },
  planStepText: {
    flex: 1,
    fontSize: 13,
    lineHeight: 18,
  },
  listWrap: {
    gap: 0,
  },
  itemWrap: {
    borderTopWidth: StyleSheet.hairlineWidth,
  },
  itemRow: {
    minHeight: 44,
    paddingHorizontal: 12,
    paddingVertical: 9,
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  itemLeading: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  statusDot: {
    width: 7,
    height: 7,
    borderRadius: 3.5,
  },
  itemCopy: {
    flex: 1,
    minWidth: 0,
    gap: 2,
  },
  commandTitle: {
    fontSize: 12.5,
    fontWeight: "500",
    fontFamily: MONO_FONT,
  },
  toolTitle: {
    fontSize: 13,
    fontWeight: "500",
  },
  toolSubtitle: {
    fontSize: 11.5,
  },
  itemTrailing: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  exitPill: {
    paddingHorizontal: 7,
    paddingVertical: 2,
    borderRadius: 6,
  },
  exitPillText: {
    fontSize: 11,
    fontWeight: "600",
    fontFamily: MONO_FONT,
  },
  detailBox: {
    borderTopWidth: StyleSheet.hairlineWidth,
    padding: 10,
    gap: 8,
  },
  detailToolbar: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
  },
  detailToolTag: {
    fontSize: 11,
    fontFamily: MONO_FONT,
    fontWeight: "600",
  },
  copyButton: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
    paddingHorizontal: 9,
    paddingVertical: 4,
    borderRadius: 7,
    borderWidth: StyleSheet.hairlineWidth,
  },
  copyButtonText: {
    fontSize: 11.5,
    fontWeight: "500",
  },
  commandBoxText: {
    fontSize: 12,
    fontFamily: MONO_FONT,
    fontWeight: "600",
  },
  outputScroll: {
    maxHeight: 220,
    borderRadius: 8,
    borderWidth: StyleSheet.hairlineWidth,
    padding: 8,
  },
  outputText: {
    fontSize: 11.5,
    lineHeight: 16.5,
    fontFamily: MONO_FONT,
  },
  hydrateButton: {
    alignSelf: "flex-start",
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 8,
    borderWidth: StyleSheet.hairlineWidth,
  },
  hydrateButtonText: {
    fontSize: 12,
    fontWeight: "600",
  },
});
