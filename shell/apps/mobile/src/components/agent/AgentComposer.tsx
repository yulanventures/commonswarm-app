import React from "react";
import {
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from "react-native";
import type { QueuedTurn } from "../../../../../packages/session-client/src/index.ts";
import type { MobileThemePalette } from "../../constants.ts";
import {
  resolveMobileMonoFontFamily,
  resolveMobileTextFontFamily,
} from "../../lib/mobile-25-preferences.ts";
import type { MobileComposerToolbarState } from "../../lib/work-log-model.ts";
import { AppSymbol } from "../../ui/AppSymbol.tsx";
import { triggerHaptic } from "../../ui/Primitives.tsx";
import { useOptionalMobileTheme } from "../../ui/ThemeContext.tsx";

const DEFAULT_PLATFORM =
  Platform.OS === "ios" ? "ios" : Platform.OS === "android" ? "android" : "web";
const MONO_FONT = resolveMobileMonoFontFamily("system", DEFAULT_PLATFORM);

export interface AgentComposerProps {
  readonly destinationKey: string;
  readonly text: string;
  readonly onChangeText: (nextText: string) => void;
  readonly toolbar: MobileComposerToolbarState;
  readonly activeBranch?: string | null;
  readonly sending: boolean;
  readonly queuedTurns: readonly QueuedTurn[];
  readonly activeRunId: string | null;
  readonly editingQueueId: string | null;
  readonly editingQueueText: string;
  readonly onStartEditQueue: (queueId: string, currentText: string) => void;
  readonly onChangeEditQueueText: (text: string) => void;
  readonly onSaveEditQueue: (queueId: string) => void;
  readonly onCancelEditQueue: () => void;
  readonly onPromoteQueueToSteer: (queueId: string) => void;
  readonly onCancelQueuedTurn: (queueId: string) => void;
  readonly onOpenModelPicker: () => void;
  readonly onSendPrimary: () => void;
  readonly onSteer: () => void;
  readonly onInterrupt: () => void;
  readonly palette: MobileThemePalette;
}

export function AgentComposer({
  destinationKey,
  text,
  onChangeText,
  toolbar,
  activeBranch = null,
  sending,
  queuedTurns,
  activeRunId,
  editingQueueId,
  editingQueueText,
  onStartEditQueue,
  onChangeEditQueueText,
  onSaveEditQueue,
  onCancelEditQueue,
  onPromoteQueueToSteer,
  onCancelQueuedTurn,
  onOpenModelPicker,
  onSendPrimary,
  onSteer,
  onInterrupt,
  palette,
}: AgentComposerProps): React.ReactElement {
  const theme = useOptionalMobileTheme();
  const textFontFamily =
    theme?.textFontFamily ?? resolveMobileTextFontFamily("system", DEFAULT_PLATFORM);
  const monoFontFamily =
    theme?.monoFontFamily ?? resolveMobileMonoFontFamily("system", DEFAULT_PLATFORM);
  const hasDraft = text.trim().length > 0;
  const primaryDisabled = sending || !toolbar.canSend || !hasDraft;
  const steerDisabled = sending || !toolbar.canSteer || !hasDraft;

  return (
    <View
      testID="agent-composer"
      style={[
        styles.container,
        { borderTopColor: palette.hairline, backgroundColor: palette.raised },
      ]}
    >
      {/* Host-Side Queued Turns Dock */}
      {toolbar.isOwnerLane && queuedTurns.length > 0 ? (
        <View style={styles.queueDock}>
          {queuedTurns.map((qt, idx) => {
            const isEditing = editingQueueId === qt.queueId;
            return (
              <View
                key={qt.queueId}
                style={[
                  styles.queueRow,
                  {
                    backgroundColor: palette.elevated,
                    borderColor: palette.hairline,
                  },
                ]}
              >
                {isEditing ? (
                  <View style={styles.queueEditStack}>
                    <TextInput
                      value={editingQueueText}
                      onChangeText={onChangeEditQueueText}
                      placeholder="Queued turn"
                      placeholderTextColor={palette.muted}
                      style={[
                        styles.queueEditInput,
                        {
                          borderColor: palette.border,
                          backgroundColor: palette.canvas,
                          color: palette.ink,
                        },
                      ]}
                    />
                    <View style={styles.queueActions}>
                      <Pressable
                        disabled={!toolbar.canEditQueue || editingQueueText.trim().length === 0}
                        onPress={() => {
                          triggerHaptic("light");
                          onSaveEditQueue(qt.queueId);
                        }}
                        style={[
                          styles.queuePrimaryBtn,
                          {
                            backgroundColor: palette.accent,
                            opacity:
                              !toolbar.canEditQueue || editingQueueText.trim().length === 0
                                ? 0.45
                                : 1,
                          },
                        ]}
                      >
                        <Text style={[styles.queuePrimaryText, { color: palette.onAccent }]}>
                          Save
                        </Text>
                      </Pressable>
                      <Pressable
                        onPress={onCancelEditQueue}
                        style={[styles.queueGhostBtn, { borderColor: palette.border }]}
                      >
                        <Text style={[styles.queueGhostText, { color: palette.ink }]}>
                          Cancel
                        </Text>
                      </Pressable>
                    </View>
                  </View>
                ) : (
                  <>
                    <View style={styles.queueCopyRow}>
                      <View
                        style={[styles.queueIndexPill, { backgroundColor: palette.subtle }]}
                      >
                        <Text style={[styles.queueIndexText, { color: palette.muted, fontFamily: monoFontFamily }]}>
                          Q{idx + 1}
                        </Text>
                      </View>
                      <Text
                        numberOfLines={2}
                        style={[styles.queueText, { color: palette.ink, fontFamily: textFontFamily }]}
                      >
                        {qt.text}
                      </Text>
                    </View>
                    <View style={styles.queueActions}>
                      <Pressable
                        disabled={!toolbar.canEditQueue}
                        onPress={() => onStartEditQueue(qt.queueId, qt.text)}
                        style={[
                          styles.queueGhostBtn,
                          {
                            borderColor: palette.border,
                            opacity: toolbar.canEditQueue ? 1 : 0.45,
                          },
                        ]}
                      >
                        <AppSymbol name="edit" size={12} color={palette.secondary} />
                        <Text style={[styles.queueGhostText, { color: palette.ink }]}>
                          Edit
                        </Text>
                      </Pressable>
                      {toolbar.canSteer && activeRunId ? (
                        <Pressable
                          disabled={!toolbar.canEditQueue}
                          onPress={() => {
                            triggerHaptic("light");
                            onPromoteQueueToSteer(qt.queueId);
                          }}
                          style={[
                            styles.queueGhostBtn,
                            {
                              borderColor: palette.accent,
                              backgroundColor: palette.accentSurface,
                              opacity: toolbar.canEditQueue ? 1 : 0.45,
                            },
                          ]}
                        >
                          <Text style={[styles.queueGhostText, { color: palette.accentInk }]}>
                            Steer
                          </Text>
                        </Pressable>
                      ) : null}
                      <Pressable
                        disabled={!toolbar.canEditQueue}
                        onPress={() => {
                          triggerHaptic("light");
                          onCancelQueuedTurn(qt.queueId);
                        }}
                        style={[
                          styles.queueGhostBtn,
                          {
                            borderColor: palette.border,
                            opacity: toolbar.canEditQueue ? 1 : 0.45,
                          },
                        ]}
                      >
                        <Text style={[styles.queueGhostText, { color: palette.dangerInk }]}>
                          Cancel
                        </Text>
                      </Pressable>
                    </View>
                  </>
                )}
              </View>
            );
          })}
        </View>
      ) : null}

      {/* ComposerToolbar Strip (Single-Row Scrollable: Model / Runtime Mode / Branch / Offline Status) */}
      {toolbar.isOwnerLane ? (
        <ScrollView
          horizontal
          showsHorizontalScrollIndicator={false}
          contentContainerStyle={styles.toolbarRow}
        >
          {toolbar.modelChipLabel ? (
            <Pressable
              testID="composer-model-chip"
              accessibilityRole="button"
              disabled={!toolbar.canSwitchModel}
              onPress={() => {
                triggerHaptic("selection");
                onOpenModelPicker();
              }}
              style={[
                styles.toolbarChip,
                {
                  backgroundColor: palette.elevated,
                  borderColor: palette.hairline,
                  opacity: toolbar.canSwitchModel ? 1 : 0.65,
                },
              ]}
            >
              <AppSymbol name="sparkles" size={12} color={palette.accentInk} />
              <Text
                numberOfLines={1}
                style={[styles.toolbarChipText, { color: palette.ink, fontFamily: monoFontFamily }]}
              >
                {toolbar.modelChipLabel}
              </Text>
              {toolbar.canSwitchModel ? (
                <AppSymbol name="chevronDown" size={10} color={palette.muted} />
              ) : null}
            </Pressable>
          ) : null}

          {toolbar.runtimeModeLabel ? (
            <Pressable
              testID="composer-mode-chip"
              accessibilityRole="button"
              disabled={!toolbar.canSwitchModel}
              onPress={() => {
                triggerHaptic("selection");
                onOpenModelPicker();
              }}
              style={[
                styles.toolbarChip,
                {
                  backgroundColor: palette.elevated,
                  borderColor: palette.hairline,
                  opacity: toolbar.canSwitchModel ? 1 : 0.65,
                },
              ]}
            >
              <AppSymbol name="shield" size={12} color={palette.secondary} />
              <Text style={[styles.toolbarChipText, { color: palette.secondary, fontFamily: monoFontFamily }]}>
                {toolbar.runtimeModeLabel}
              </Text>
            </Pressable>
          ) : null}

          {activeBranch ? (
            <View
              style={[
                styles.toolbarChip,
                { backgroundColor: palette.subtle, borderColor: palette.hairline },
              ]}
            >
              <AppSymbol name="gitBranch" size={12} color={palette.muted} />
              <Text
                numberOfLines={1}
                style={[styles.toolbarChipText, { color: palette.muted, maxWidth: 110, fontFamily: monoFontFamily }]}
              >
                {activeBranch}
              </Text>
            </View>
          ) : null}

          {toolbar.disabledReason ? (
            <View
              style={[
                styles.toolbarChip,
                {
                  backgroundColor: palette.needsYouSurface,
                  borderColor: palette.approvalBorder,
                },
              ]}
            >
              <Text style={[styles.toolbarChipText, { color: palette.needsYouInk }]}>
                {toolbar.disabledReason}
              </Text>
            </View>
          ) : null}
        </ScrollView>
      ) : null}

      {/* Input + Action Cluster */}
      <View
        style={[
          styles.inputCard,
          {
            backgroundColor: palette.canvas,
            borderColor: palette.border,
          },
        ]}
      >
        <TextInput
          key={destinationKey}
          testID="agent-composer-input"
          value={text}
          onChangeText={onChangeText}
          editable={toolbar.canSend}
          multiline
          placeholder={
            !toolbar.canSend && toolbar.disabledReason
              ? toolbar.disabledReason
              : toolbar.isWorking
                ? "Queue or steer..."
                : "Message agent"
          }
          placeholderTextColor={palette.muted}
          style={[styles.input, { color: palette.ink, fontFamily: textFontFamily }]}
        />

        <View style={styles.actionsRow}>
          {toolbar.isOwnerLane && toolbar.canInterrupt ? (
            <Pressable
              testID="agent-composer-stop"
              accessibilityRole="button"
              accessibilityLabel="Stop run"
              onPress={() => {
                triggerHaptic("warning");
                onInterrupt();
              }}
              style={[
                styles.stopButton,
                {
                  backgroundColor: palette.dangerSurface,
                  borderColor: palette.danger,
                },
              ]}
            >
              <AppSymbol name="stop" size={13} color={palette.dangerInk} />
              <Text style={[styles.stopButtonText, { color: palette.dangerInk }]}>
                Stop
              </Text>
            </Pressable>
          ) : null}

          {toolbar.isOwnerLane && toolbar.canSteer ? (
            <Pressable
              testID="agent-composer-steer"
              accessibilityRole="button"
              disabled={steerDisabled}
              onPress={() => {
                triggerHaptic("light");
                onSteer();
              }}
              style={[
                styles.steerButton,
                {
                  borderColor: palette.border,
                  backgroundColor: palette.subtle,
                  opacity: steerDisabled ? 0.42 : 1,
                },
              ]}
            >
              <Text style={[styles.steerButtonText, { color: palette.ink }]}>
                Steer
              </Text>
            </Pressable>
          ) : null}

          <Pressable
            testID="agent-composer-send"
            accessibilityRole="button"
            accessibilityLabel={toolbar.primaryActionLabel}
            disabled={primaryDisabled}
            onPress={() => {
              triggerHaptic("light");
              onSendPrimary();
            }}
            style={[
              styles.sendButton,
              {
                backgroundColor: palette.accent,
                opacity: primaryDisabled ? 0.4 : 1,
              },
            ]}
          >
            <AppSymbol name="send" size={14} color={palette.onAccent} />
            <Text style={[styles.sendButtonText, { color: palette.onAccent }]}>
              {toolbar.primaryActionLabel}
            </Text>
          </Pressable>
        </View>
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    borderTopWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 12,
    paddingTop: 8,
    paddingBottom: Platform.OS === "ios" ? 12 : 10,
    gap: 8,
  },
  queueDock: {
    gap: 6,
  },
  queueRow: {
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
    padding: 9,
    gap: 7,
  },
  queueCopyRow: {
    flexDirection: "row",
    alignItems: "flex-start",
    gap: 7,
  },
  queueIndexPill: {
    paddingHorizontal: 6,
    paddingVertical: 2,
    borderRadius: 5,
  },
  queueIndexText: {
    fontSize: 10.5,
    fontWeight: "700",
    fontFamily: MONO_FONT,
  },
  queueText: {
    flex: 1,
    fontSize: 13.5,
    lineHeight: 18,
  },
  queueEditStack: {
    gap: 7,
  },
  queueEditInput: {
    minHeight: 40,
    borderRadius: 8,
    borderWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 10,
    paddingVertical: 7,
    fontSize: 14,
  },
  queueActions: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    flexWrap: "wrap",
  },
  queuePrimaryBtn: {
    minHeight: 32,
    paddingHorizontal: 12,
    borderRadius: 8,
    alignItems: "center",
    justifyContent: "center",
  },
  queuePrimaryText: {
    fontSize: 12.5,
    fontWeight: "600",
  },
  queueGhostBtn: {
    minHeight: 32,
    paddingHorizontal: 9,
    borderRadius: 8,
    borderWidth: StyleSheet.hairlineWidth,
    flexDirection: "row",
    alignItems: "center",
    gap: 4,
  },
  queueGhostText: {
    fontSize: 12,
    fontWeight: "600",
  },
  toolbarRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    paddingRight: 4,
  },
  toolbarChip: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
    minHeight: 28,
    paddingHorizontal: 9,
    paddingVertical: 4,
    borderRadius: 999,
    borderWidth: StyleSheet.hairlineWidth,
    maxWidth: 210,
  },
  toolbarChipText: {
    fontSize: 11.5,
    fontWeight: "600",
    fontFamily: MONO_FONT,
    flexShrink: 1,
  },
  inputCard: {
    borderRadius: 14,
    borderWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 12,
    paddingTop: 8,
    paddingBottom: 8,
    gap: 8,
  },
  input: {
    minHeight: 38,
    maxHeight: 128,
    fontSize: 15.5,
    lineHeight: 21,
    paddingVertical: 2,
  },
  actionsRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "flex-end",
    gap: 8,
  },
  stopButton: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
    minHeight: 36,
    paddingHorizontal: 11,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
  },
  stopButtonText: {
    fontSize: 13,
    fontWeight: "600",
  },
  steerButton: {
    minHeight: 36,
    paddingHorizontal: 12,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
    alignItems: "center",
    justifyContent: "center",
  },
  steerButtonText: {
    fontSize: 13,
    fontWeight: "600",
  },
  sendButton: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
    minHeight: 36,
    paddingHorizontal: 13,
    borderRadius: 10,
    justifyContent: "center",
  },
  sendButtonText: {
    fontSize: 13,
    fontWeight: "700",
  },
});
