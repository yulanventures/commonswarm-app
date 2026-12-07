/**
 * Native "Continue on another machine" thread handoff banner and machine picker sheet
 * for CommonSwarm Mobile, backed by `@commonswarm/upstream-orchestration` handoff reducers.
 */
import React, { useEffect, useMemo, useState } from "react";
import {
  ActivityIndicator,
  Modal,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from "react-native";
import type { MobileThemePalette } from "../../constants.ts";
import {
  pickDefaultMobileHandoffTarget,
  type MobileHandoffTargetOption,
  type MobileHandoffTargetProject,
  type MobileThreadHandoffTargetProjectsLoader,
  type ThreadHandoffClientState,
} from "../../lib/mobile-orchestration-model.ts";
import { AppSymbol } from "../../ui/AppSymbol.tsx";
import { triggerHaptic } from "../../ui/Primitives.tsx";

function formatHandoffStageLabel(stage: "packing" | "transferring" | "applying"): string {
  switch (stage) {
    case "packing":
      return "Packing";
    case "transferring":
      return "Transferring";
    case "applying":
      return "Applying";
  }
}

export interface MobileThreadHandoffBannerProps {
  readonly handoff: ThreadHandoffClientState;
  readonly palette: MobileThemePalette;
  readonly onOpenTarget?: (targetThreadId: string, targetDeviceId: string) => void;
  readonly onDismissFailure?: () => void;
}

export function MobileThreadHandoffBanner({
  handoff,
  palette,
  onOpenTarget,
  onDismissFailure,
}: MobileThreadHandoffBannerProps): React.ReactElement | null {
  if (handoff.state === "idle") return null;

  const isFailed = handoff.state === "failed";
  const isDeparting = handoff.state === "departing";
  const borderColor = isFailed ? palette.danger : palette.hairline;
  const bgColor = isFailed ? palette.dangerSurface : palette.raised;

  return (
    <View
      testID={`mobile-thread-handoff-banner-${handoff.state}`}
      style={[styles.banner, { backgroundColor: bgColor, borderColor }]}
    >
      <View style={styles.bannerLeft}>
        {isDeparting ? (
          <ActivityIndicator size="small" color={palette.accentInk} />
        ) : (
          <AppSymbol
            name={isFailed ? "warning" : "host"}
            size={15}
            color={isFailed ? palette.dangerInk : palette.accentInk}
          />
        )}
        <View style={styles.bannerTextWrap}>
          <Text
            numberOfLines={1}
            style={[
              styles.bannerTitle,
              { color: isFailed ? palette.dangerInk : palette.ink },
            ]}
          >
            {isDeparting
              ? `Moving to ${handoff.targetLabel}`
              : handoff.state === "departed"
                ? `Continues on ${handoff.targetLabel}`
                : `Handoff to ${handoff.targetLabel} failed`}
          </Text>
          {isDeparting ? (
            <Text numberOfLines={1} style={[styles.bannerMeta, { color: palette.secondary }]}>
              {formatHandoffStageLabel(handoff.stage)}
            </Text>
          ) : handoff.state === "departed" && handoff.branch ? (
            <Text numberOfLines={1} style={[styles.bannerMeta, { color: palette.secondary }]}>
              {handoff.branch}
            </Text>
          ) : isFailed ? (
            <Text numberOfLines={2} style={[styles.bannerMeta, { color: palette.dangerInk }]}>
              {handoff.lastError}
            </Text>
          ) : null}
        </View>
      </View>

      {handoff.state === "departed" && onOpenTarget ? (
        <Pressable
          testID="mobile-thread-handoff-open-target"
          accessibilityRole="button"
          style={[styles.bannerAction, { backgroundColor: palette.accent }]}
          onPress={() => {
            triggerHaptic("light");
            onOpenTarget(handoff.targetThreadId, handoff.targetDeviceId);
          }}
        >
          <Text style={[styles.bannerActionText, { color: palette.onAccent }]}>Open</Text>
        </Pressable>
      ) : null}

      {isFailed && onDismissFailure ? (
        <Pressable
          testID="mobile-thread-handoff-dismiss"
          accessibilityRole="button"
          style={[
            styles.bannerAction,
            { backgroundColor: palette.canvas, borderColor: palette.border, borderWidth: 1 },
          ]}
          onPress={() => {
            triggerHaptic("selection");
            onDismissFailure();
          }}
        >
          <Text style={[styles.bannerActionText, { color: palette.ink }]}>Dismiss</Text>
        </Pressable>
      ) : null}
    </View>
  );
}

export interface MobileThreadHandoffSheetProps {
  readonly visible: boolean;
  readonly contextFenceKey: string;
  readonly targets: readonly MobileHandoffTargetOption[];
  readonly preferredDeviceId?: string | null;
  readonly busy?: boolean;
  readonly palette: MobileThemePalette;
  readonly onLoadTargetProjects?: MobileThreadHandoffTargetProjectsLoader | null;
  readonly onClose: () => void;
  readonly onConfirm: (
    target: MobileHandoffTargetOption,
    targetProjectId: string,
  ) => Promise<void> | void;
}

export function MobileThreadHandoffSheet({
  visible,
  contextFenceKey,
  targets,
  preferredDeviceId = null,
  busy = false,
  palette,
  onLoadTargetProjects = null,
  onClose,
  onConfirm,
}: MobileThreadHandoffSheetProps): React.ReactElement {
  const defaultTarget = useMemo(
    () => pickDefaultMobileHandoffTarget(targets, preferredDeviceId),
    [targets, preferredDeviceId],
  );
  const [selectedId, setSelectedId] = useState<string | null>(() => defaultTarget?.deviceId ?? null);
  const [targetProjects, setTargetProjects] = useState<readonly MobileHandoffTargetProject[]>([]);
  const [projectsLoading, setProjectsLoading] = useState(false);
  const [projectsError, setProjectsError] = useState<string | null>(null);
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);

  useEffect(() => {
    setSelectedId(defaultTarget?.deviceId ?? null);
  }, [contextFenceKey, visible, defaultTarget?.deviceId]);

  const selectedTarget = useMemo(
    () => targets.find((t) => t.deviceId === selectedId && t.reason === null) ?? null,
    [targets, selectedId],
  );

  useEffect(() => {
    setTargetProjects([]);
    setSelectedProjectId(null);
    setProjectsError(null);
    if (!visible || !selectedTarget || typeof onLoadTargetProjects !== "function") {
      setProjectsLoading(false);
      return;
    }
    let active = true;
    setProjectsLoading(true);
    void onLoadTargetProjects({
      targetDeviceId: selectedTarget.deviceId,
      targetDeviceGeneration: selectedTarget.deviceGeneration,
    })
      .then((projects) => {
        if (!active) return;
        setTargetProjects(projects);
        setSelectedProjectId(projects[0]?.projectId ?? null);
        setProjectsLoading(false);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setTargetProjects([]);
        setSelectedProjectId(null);
        setProjectsError(
          err instanceof Error ? err.message : "Unable to load destination projects.",
        );
        setProjectsLoading(false);
      });
    return () => {
      active = false;
    };
  }, [
    visible,
    contextFenceKey,
    selectedTarget?.deviceId,
    selectedTarget?.deviceGeneration,
    onLoadTargetProjects,
  ]);

  const selectedProject = useMemo(
    () => targetProjects.find((p) => p.projectId === selectedProjectId) ?? null,
    [targetProjects, selectedProjectId],
  );
  const canConfirm = Boolean(selectedTarget && selectedProject && !projectsLoading && !busy);

  return (
    <Modal
      visible={visible}
      animationType="slide"
      transparent
      onRequestClose={onClose}
    >
      <View style={styles.backdrop}>
        <View
          testID="mobile-thread-handoff-sheet"
          style={[
            styles.sheet,
            { backgroundColor: palette.elevated, borderColor: palette.hairline },
          ]}
        >
          <View style={styles.sheetHeader}>
            <Text style={[styles.sheetTitle, { color: palette.ink }]}>
              Continue on another machine
            </Text>
            <Pressable
              accessibilityRole="button"
              onPress={onClose}
              style={[styles.closeButton, { backgroundColor: palette.subtle }]}
            >
              <AppSymbol name="close" size={14} color={palette.secondary} />
            </Pressable>
          </View>

          <ScrollView style={styles.targetList} contentContainerStyle={styles.targetListContent}>
            {targets.length === 0 ? (
              <Text style={[styles.emptyText, { color: palette.muted }]}>
                No other paired hosts
              </Text>
            ) : (
              targets.map((target) => {
                const disabled = target.reason !== null;
                const selected = selectedId === target.deviceId && !disabled;
                return (
                  <Pressable
                    key={target.deviceId}
                    testID={`mobile-handoff-target-${target.deviceId}`}
                    disabled={disabled || busy}
                    accessibilityRole="button"
                    onPress={() => {
                      triggerHaptic("selection");
                      setSelectedId(target.deviceId);
                    }}
                    style={[
                      styles.targetRow,
                      {
                        backgroundColor: selected ? palette.accentSurface : palette.canvas,
                        borderColor: selected ? palette.accent : palette.hairline,
                        opacity: disabled ? 0.55 : 1,
                      },
                    ]}
                  >
                    <View style={styles.targetMeta}>
                      <Text style={[styles.targetLabel, { color: palette.ink }]}>
                        {target.label}
                      </Text>
                      <Text style={[styles.targetSub, { color: palette.secondary }]}>
                        {target.reason ?? target.platformLabel ?? "Online"}
                      </Text>
                    </View>
                    {selected ? (
                      <AppSymbol name="checkCircle" size={16} color={palette.accentInk} />
                    ) : null}
                  </Pressable>
                );
              })
            )}
          </ScrollView>

          {selectedTarget ? (
            <View testID="mobile-handoff-projects-section" style={styles.projectsSection}>
              <Text style={[styles.sectionLabel, { color: palette.secondary }]}>
                Destination project
              </Text>
              {projectsLoading ? (
                <View style={styles.projectsLoadingRow}>
                  <ActivityIndicator size="small" color={palette.accentInk} />
                  <Text style={[styles.targetSub, { color: palette.secondary }]}>
                    Loading projects...
                  </Text>
                </View>
              ) : projectsError ? (
                <Text
                  testID="mobile-handoff-projects-error"
                  style={[styles.targetSub, { color: palette.dangerInk }]}
                >
                  {projectsError}
                </Text>
              ) : targetProjects.length === 0 ? (
                <Text
                  testID="mobile-handoff-projects-empty"
                  style={[styles.targetSub, { color: palette.muted }]}
                >
                  No permitted destination project on this host
                </Text>
              ) : (
                <View style={styles.projectList}>
                  {targetProjects.map((proj) => {
                    const isSelected = selectedProjectId === proj.projectId;
                    return (
                      <Pressable
                        key={proj.projectId}
                        testID={`mobile-handoff-project-${proj.projectId}`}
                        disabled={busy}
                        accessibilityRole="button"
                        onPress={() => {
                          triggerHaptic("selection");
                          setSelectedProjectId(proj.projectId);
                        }}
                        style={[
                          styles.targetRow,
                          {
                            backgroundColor: isSelected ? palette.accentSurface : palette.canvas,
                            borderColor: isSelected ? palette.accent : palette.hairline,
                          },
                        ]}
                      >
                        <View style={styles.targetMeta}>
                          <Text style={[styles.targetLabel, { color: palette.ink }]}>
                            {proj.title}
                          </Text>
                          {proj.defaultBranch ? (
                            <Text style={[styles.targetSub, { color: palette.secondary }]}>
                              {proj.defaultBranch}
                            </Text>
                          ) : null}
                        </View>
                        {isSelected ? (
                          <AppSymbol name="checkCircle" size={16} color={palette.accentInk} />
                        ) : null}
                      </Pressable>
                    );
                  })}
                </View>
              )}
            </View>
          ) : null}

          <View style={styles.sheetFooter}>
            <Pressable
              accessibilityRole="button"
              disabled={busy}
              onPress={onClose}
              style={[
                styles.secondaryBtn,
                { borderColor: palette.border, backgroundColor: palette.canvas },
              ]}
            >
              <Text style={[styles.secondaryBtnText, { color: palette.ink }]}>Cancel</Text>
            </Pressable>
            <Pressable
              testID="mobile-handoff-confirm"
              accessibilityRole="button"
              disabled={!canConfirm}
              onPress={() => {
                if (!selectedTarget || !selectedProject) return;
                triggerHaptic("medium");
                void onConfirm(selectedTarget, selectedProject.projectId);
              }}
              style={[
                styles.primaryBtn,
                {
                  backgroundColor: palette.accent,
                  opacity: !canConfirm ? 0.45 : 1,
                },
              ]}
            >
              <Text style={[styles.primaryBtnText, { color: palette.onAccent }]}>
                {busy ? "Starting..." : "Move thread"}
              </Text>
            </Pressable>
          </View>
        </View>
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  banner: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 10,
    borderWidth: StyleSheet.hairlineWidth,
    borderRadius: 12,
    paddingHorizontal: 12,
    paddingVertical: 10,
    marginHorizontal: 12,
    marginBottom: 8,
  },
  bannerLeft: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    flex: 1,
  },
  bannerTextWrap: {
    flex: 1,
    gap: 2,
  },
  bannerTitle: {
    fontSize: 13,
    fontWeight: "600",
  },
  bannerMeta: {
    fontSize: 12,
  },
  bannerAction: {
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 6,
  },
  bannerActionText: {
    fontSize: 12,
    fontWeight: "600",
  },
  backdrop: {
    flex: 1,
    backgroundColor: "rgba(0,0,0,0.55)",
    justifyContent: "flex-end",
  },
  sheet: {
    borderTopLeftRadius: 18,
    borderTopRightRadius: 18,
    borderWidth: StyleSheet.hairlineWidth,
    padding: 16,
    maxHeight: "72%",
    gap: 12,
  },
  sheetHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
  },
  sheetTitle: {
    fontSize: 16,
    fontWeight: "600",
  },
  closeButton: {
    width: 28,
    height: 28,
    borderRadius: 14,
    alignItems: "center",
    justifyContent: "center",
  },
  targetList: {
    maxHeight: 280,
  },
  targetListContent: {
    gap: 8,
  },
  emptyText: {
    fontSize: 13,
    textAlign: "center",
    paddingVertical: 18,
  },
  targetRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    borderWidth: 1,
    borderRadius: 12,
    paddingHorizontal: 12,
    paddingVertical: 10,
  },
  targetMeta: {
    flex: 1,
    gap: 2,
  },
  targetLabel: {
    fontSize: 14,
    fontWeight: "600",
  },
  targetSub: {
    fontSize: 12,
  },
  projectsSection: {
    gap: 8,
  },
  sectionLabel: {
    fontSize: 12,
    fontWeight: "600",
  },
  projectsLoadingRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    paddingVertical: 6,
  },
  projectList: {
    gap: 6,
  },
  sheetFooter: {
    flexDirection: "row",
    gap: 10,
    justifyContent: "flex-end",
  },
  secondaryBtn: {
    borderWidth: 1,
    borderRadius: 10,
    paddingHorizontal: 14,
    paddingVertical: 10,
  },
  secondaryBtnText: {
    fontSize: 13,
    fontWeight: "600",
  },
  primaryBtn: {
    borderRadius: 10,
    paddingHorizontal: 16,
    paddingVertical: 10,
  },
  primaryBtnText: {
    fontSize: 13,
    fontWeight: "600",
  },
});
