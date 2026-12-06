import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Platform, Pressable, StyleSheet, Text, TextInput, View } from "react-native";
import * as Clipboard from "expo-clipboard";
import {
  formatHostPairCommand,
  type HostDeviceDescriptor,
  type HostDeviceShellStoreState,
  type OwnerControlKeyMetadata,
  type PinnedHostIdentity,
} from "../../../packages/session-client/src/index.ts";
import type { MobileThemePalette } from "./constants.ts";
import { AgentSheetFenceController } from "./lib/agent-thread-fence.ts";
import {
  armRevokeControlKeyConfirmation,
  armUnpinHostConfirmation,
  buildHostFleetViewModel,
  executeTargetBoundConfirmation,
  matchesRevokeControlKeyConfirmation,
  matchesUnpinHostConfirmation,
  type HostFleetHealth,
  type RevokeControlKeyConfirmationTarget,
  type UnpinHostConfirmationTarget,
} from "./lib/host-fleet-model.ts";
import { MOBILE_SHAPE } from "./lib/mobile-theme.ts";
import type { MobileHost } from "./mobile-host.ts";
import { AppSymbol } from "./ui/AppSymbol.tsx";
import {
  AppText,
  Button,
  Chip,
  EmptyState,
  ErrorBanner,
  MONO_FONT,
  StatusDot,
  triggerHaptic,
} from "./ui/Primitives.tsx";

export interface MobileHostPairingPanelProps {
  readonly host: MobileHost;
  readonly contextKey: string;
  readonly palette: MobileThemePalette;
  readonly onLaunchHostThread?: (
    device: HostDeviceDescriptor,
    pinnedHost: PinnedHostIdentity | null,
  ) => void;
}

function statusDotForHealth(
  health: HostFleetHealth,
): "online" | "needs_you" | "offline" | "danger" {
  if (health === "online") return "online";
  if (health === "degraded") return "needs_you";
  if (health === "revoked") return "danger";
  return "offline";
}

function chipToneForHealth(
  health: HostFleetHealth,
): "working" | "needsYou" | "danger" | "neutral" {
  if (health === "online") return "working";
  if (health === "degraded") return "needsYou";
  if (health === "revoked") return "danger";
  return "neutral";
}

export function MobileHostPairingPanel({
  host,
  contextKey,
  palette,
  onLaunchHostThread,
}: MobileHostPairingPanelProps): React.ReactElement {
  const [localKey, setLocalKey] = useState<OwnerControlKeyMetadata | null>(null);
  const [devices, setDevices] = useState<readonly HostDeviceDescriptor[]>([]);
  const [pinnedByDevice, setPinnedByDevice] = useState<Readonly<Record<string, PinnedHostIdentity>>>({});
  const [label, setLabel] = useState(Platform.OS === "ios" ? "iPhone" : "Mobile device");
  const [pinningDeviceId, setPinningDeviceId] = useState<string | null>(null);
  const [pinSasInput, setPinSasInput] = useState("");
  const [confirmRevokeTarget, setConfirmRevokeTarget] =
    useState<RevokeControlKeyConfirmationTarget | null>(null);
  const [confirmUnpinTarget, setConfirmUnpinTarget] =
    useState<UnpinHostConfirmationTarget | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const fenceRef = useRef<AgentSheetFenceController | null>(null);
  if (!fenceRef.current) {
    fenceRef.current = new AgentSheetFenceController({
      contextFenceKey: contextKey,
      deviceId: null,
      threadKey: null,
    });
  }
  const fence = fenceRef.current;

  const reload = useCallback(async () => {
    const outcome = await fence.runSafe(async () => {
      const [key, pinnedList, dir] = await Promise.all([
        host.getLocalControlKey(),
        host.listPinnedHosts(),
        host.fetchHostDirectory(),
      ]);
      return { key, pinnedList, dir };
    });
    if (outcome.status === "stale") return;
    if (outcome.status === "error") {
      setError(outcome.error instanceof Error ? outcome.error.message : "Could not load host pairing state.");
      return;
    }
    const { key, pinnedList, dir } = outcome.value;
    setLocalKey(key);
    const pinMap: Record<string, PinnedHostIdentity> = {};
    for (const p of pinnedList) {
      pinMap[p.deviceId.toLowerCase()] = p;
    }
    setPinnedByDevice(pinMap);
    const nextDevices = dir.kind === "ok" ? dir.directory.devices : dir.kind === "unauthenticated" ? [] : null;
    if (nextDevices !== null) {
      setDevices(nextDevices);
    }
    // Disarm any two-step confirmation whose displayed target changed during refresh.
    setConfirmRevokeTarget((prev) =>
      matchesRevokeControlKeyConfirmation(prev, contextKey, key) ? prev : null,
    );
    if (nextDevices !== null) {
      setConfirmUnpinTarget((prev) => {
        if (!prev) return null;
        const matchedDevice = nextDevices.find((d) => d.deviceId.toLowerCase() === prev.deviceId) ?? null;
        const matchedPin = pinMap[prev.deviceId] ?? null;
        return matchesUnpinHostConfirmation(prev, contextKey, matchedDevice, matchedPin)
          ? prev
          : null;
      });
    }
  }, [contextKey, fence, host]);

  useEffect(() => {
    fence.updateAnchor({ contextFenceKey: contextKey, deviceId: null, threadKey: null });
    setError(null);
    setPinningDeviceId(null);
    setPinSasInput("");
    setConfirmRevokeTarget(null);
    setConfirmUnpinTarget(null);
    setCopiedId(null);
    setBusyKey(null);
    setLocalKey(null);
    setDevices([]);
    setPinnedByDevice({});
    void reload();
  }, [contextKey, fence, reload]);

  // Immediately disarm confirmations whenever the displayed key or pinned host drifts.
  useEffect(() => {
    setConfirmRevokeTarget((prev) =>
      matchesRevokeControlKeyConfirmation(prev, contextKey, localKey) ? prev : null,
    );
  }, [contextKey, localKey]);

  useEffect(() => {
    setConfirmUnpinTarget((prev) => {
      if (!prev) return null;
      const matchedDevice = devices.find((d) => d.deviceId.toLowerCase() === prev.deviceId) ?? null;
      const matchedPin = pinnedByDevice[prev.deviceId] ?? null;
      return matchesUnpinHostConfirmation(prev, contextKey, matchedDevice, matchedPin)
        ? prev
        : null;
    });
  }, [contextKey, devices, pinnedByDevice]);

  const busy = busyKey !== null;

  const handleCopy = useCallback(async (id: string, text: string) => {
    try {
      await Clipboard.setStringAsync(text);
      triggerHaptic("light");
      setCopiedId(id);
      setTimeout(() => {
        setCopiedId((prev) => (prev === id ? null : prev));
      }, 1500);
    } catch {
      // Clipboard unavailable in test environment.
    }
  }, []);

  const handleEnroll = async (rotate = false) => {
    if (busy) return;
    setBusyKey(rotate ? "rotate" : "enroll");
    setError(null);
    setConfirmRevokeTarget(null);
    const outcome = await fence.runSafe(async () => {
      await host.enrollClientControlKey({
        label: label.trim() || "Mobile device",
        rotate,
        revokePrevious: rotate,
      });
    });
    if (outcome.status === "stale") return;
    setBusyKey(null);
    if (outcome.status === "error") {
      setError(outcome.error instanceof Error ? outcome.error.message : "Could not enroll control key.");
      return;
    }
    triggerHaptic("success");
    await reload();
  };

  const handleRevokeLocal = async (armedTarget: RevokeControlKeyConfirmationTarget | null) => {
    if (busy || !armedTarget) return;
    const initiatingPinned = host.accounts.pinContext();
    if (
      !initiatingPinned ||
      !matchesRevokeControlKeyConfirmation(armedTarget, fence.getAnchor().contextFenceKey, localKey)
    ) {
      setConfirmRevokeTarget(null);
      setError("Control key changed. Tap Revoke again to confirm.");
      return;
    }
    setBusyKey("revoke");
    setError(null);
    const isStillCurrent = () =>
      fence.getAnchor().contextFenceKey === armedTarget.contextFenceKey &&
      initiatingPinned.isCurrent(initiatingPinned.workspaceId);
    const outcome = await fence.runSafe(async () =>
      executeTargetBoundConfirmation({
        isStillCurrent,
        isTargetCurrent: async () => {
          const liveKey = await host.getLocalControlKey({ expectedContext: initiatingPinned });
          return matchesRevokeControlKeyConfirmation(
            armedTarget,
            fence.getAnchor().contextFenceKey,
            liveKey,
          );
        },
        onTargetChanged: () => {
          setConfirmRevokeTarget(null);
        },
        mutate: async () => {
          await host.revokeClientControlKey(armedTarget.keyId, {
            expectedContext: initiatingPinned,
          });
        },
      }),
    );
    if (outcome.status === "stale") return;
    setBusyKey(null);
    setConfirmRevokeTarget(null);
    if (outcome.status === "error") {
      setError(outcome.error instanceof Error ? outcome.error.message : "Could not revoke control key.");
      return;
    }
    if (outcome.value.status === "target_changed") {
      setError("Control key changed. Tap Revoke again to confirm.");
      await reload();
      return;
    }
    triggerHaptic("warning");
    await reload();
  };

  const handleConfirmPin = async (device: HostDeviceDescriptor) => {
    if (busy) return;
    const expectedSas = pinSasInput.trim();
    if (!expectedSas) {
      setError("Enter the host SAS from cswarm host status.");
      return;
    }
    setBusyKey(`pin:${device.deviceId}`);
    setError(null);
    const outcome = await fence.runSafe(async () => {
      await host.pinHostDevice(device, expectedSas);
    });
    if (outcome.status === "stale") return;
    setBusyKey(null);
    if (outcome.status === "error") {
      setError(outcome.error instanceof Error ? outcome.error.message : "Could not pin host.");
      return;
    }
    setPinningDeviceId(null);
    setPinSasInput("");
    triggerHaptic("success");
    await reload();
  };

  const handleUnpin = async (
    armedTarget: UnpinHostConfirmationTarget | null,
    device: HostDeviceDescriptor,
    pinnedHost: PinnedHostIdentity | null,
  ) => {
    if (busy || !armedTarget) return;
    const initiatingPinned = host.accounts.pinContext();
    if (
      !initiatingPinned ||
      !matchesUnpinHostConfirmation(armedTarget, fence.getAnchor().contextFenceKey, device, pinnedHost)
    ) {
      setConfirmUnpinTarget(null);
      setError("Host identity changed. Tap Unpin again to confirm.");
      return;
    }
    setBusyKey(`unpin:${armedTarget.deviceId}`);
    setError(null);
    const isStillCurrent = () =>
      fence.getAnchor().contextFenceKey === armedTarget.contextFenceKey &&
      initiatingPinned.isCurrent(initiatingPinned.workspaceId);
    const outcome = await fence.runSafe(async () =>
      executeTargetBoundConfirmation({
        isStillCurrent,
        isTargetCurrent: async () => {
          const livePinnedList = await host.listPinnedHosts({ expectedContext: initiatingPinned });
          const livePinned =
            livePinnedList.find((p) => p.deviceId.toLowerCase() === armedTarget.deviceId) ?? null;
          return matchesUnpinHostConfirmation(
            armedTarget,
            fence.getAnchor().contextFenceKey,
            device,
            livePinned,
          );
        },
        onTargetChanged: () => {
          setConfirmUnpinTarget(null);
        },
        mutate: async () => {
          await host.unpinHostDevice(armedTarget.deviceId, {
            expectedContext: initiatingPinned,
          });
        },
      }),
    );
    if (outcome.status === "stale") return;
    setBusyKey(null);
    setConfirmUnpinTarget(null);
    if (outcome.status === "error") {
      setError(outcome.error instanceof Error ? outcome.error.message : "Could not unpin host.");
      return;
    }
    if (outcome.value.status === "target_changed") {
      setError("Host identity changed. Tap Unpin again to confirm.");
      await reload();
      return;
    }
    triggerHaptic("warning");
    await reload();
  };

  let pairCommand: string | null = null;
  if (localKey) {
    try {
      pairCommand = formatHostPairCommand(localKey.keyId, localKey.sasFingerprint);
    } catch {
      pairCommand = null;
    }
  }

  const shellStatesByDevice = useMemo(() => {
    const out: Record<string, HostDeviceShellStoreState | null> = {};
    for (const device of devices) {
      const store = host.agentDms.getHostShellStore(device.deviceId);
      out[device.deviceId.toLowerCase()] = store ? store.getSnapshot() : null;
    }
    return out;
  }, [devices, host]);

  const fleet = useMemo(
    () =>
      buildHostFleetViewModel({
        devices,
        pinnedByDevice,
        shellStatesByDevice,
      }),
    [devices, pinnedByDevice, shellStatesByDevice],
  );

  return (
    <View style={styles.root}>
      {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}

      {/* Control Key Card */}
      <View
        style={[
          styles.panel,
          { borderColor: palette.hairline, backgroundColor: palette.raised },
        ]}
      >
        <View style={styles.cardHeader}>
          <View style={styles.titleRow}>
            <AppSymbol name="key" size={16} color={palette.accentInk} />
            <AppText role="headline" weight="600">
              Control key
            </AppText>
          </View>
          {localKey ? <Chip label="Hardware P-256" tone="working" icon="shield" /> : null}
        </View>

        {localKey ? (
          <View style={styles.block}>
            <View style={styles.keyMetaRow}>
              <View style={styles.keyInfo}>
                <AppText role="body" weight="600" numberOfLines={1}>
                  {localKey.label ?? "Mobile device"}
                </AppText>
                <Text selectable style={[styles.mono, { color: palette.secondary }]}>
                  {localKey.sasFingerprint}
                </Text>
              </View>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Copy control key fingerprint"
                onPress={() => void handleCopy("local-key-sas", localKey.sasFingerprint)}
                style={[styles.iconActionBtn, { backgroundColor: palette.subtle }]}
              >
                <AppSymbol
                  name={copiedId === "local-key-sas" ? "check" : "copy"}
                  size={16}
                  color={copiedId === "local-key-sas" ? palette.workingInk : palette.secondary}
                />
              </Pressable>
            </View>

            {pairCommand ? (
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Copy host pair command"
                onPress={() => void handleCopy("pair-cmd", pairCommand)}
                style={[
                  styles.commandBox,
                  { borderColor: palette.border, backgroundColor: palette.canvas },
                ]}
              >
                <Text selectable style={[styles.commandText, { color: palette.ink }]}>
                  {pairCommand}
                </Text>
                <AppSymbol
                  name={copiedId === "pair-cmd" ? "check" : "copy"}
                  size={14}
                  color={copiedId === "pair-cmd" ? palette.workingInk : palette.muted}
                />
              </Pressable>
            ) : null}

            {matchesRevokeControlKeyConfirmation(confirmRevokeTarget, contextKey, localKey) ? (
              <View
                style={[
                  styles.confirmStrip,
                  { borderColor: palette.danger, backgroundColor: palette.dangerSurface },
                ]}
              >
                <AppText role="footnote" weight="600" tone="danger" style={{ flex: 1 }}>
                  Revoke this control key?
                </AppText>
                <Button
                  label={busyKey === "revoke" ? "Revoking" : "Revoke"}
                  tone="danger"
                  size="compact"
                  loading={busyKey === "revoke"}
                  disabled={busy}
                  onPress={() => void handleRevokeLocal(confirmRevokeTarget)}
                />
                <Button
                  label="Cancel"
                  tone="secondary"
                  size="compact"
                  disabled={busy}
                  onPress={() => setConfirmRevokeTarget(null)}
                />
              </View>
            ) : (
              <View style={styles.actionRow}>
                <Button
                  label={busyKey === "rotate" ? "Rotating" : "Rotate"}
                  tone="secondary"
                  size="compact"
                  icon="refresh"
                  loading={busyKey === "rotate"}
                  disabled={busy}
                  onPress={() => void handleEnroll(true)}
                />
                <Button
                  label="Revoke"
                  tone="danger"
                  size="compact"
                  icon="trash"
                  disabled={busy}
                  onPress={() =>
                    setConfirmRevokeTarget(armRevokeControlKeyConfirmation(contextKey, localKey))
                  }
                />
              </View>
            )}
          </View>
        ) : (
          <View style={styles.block}>
            <TextInput
              value={label}
              onChangeText={setLabel}
              editable={!busy}
              maxLength={120}
              placeholder="Device label"
              placeholderTextColor={palette.muted}
              style={[
                styles.input,
                { borderColor: palette.border, backgroundColor: palette.canvas, color: palette.ink },
              ]}
            />
            <Button
              label={busyKey === "enroll" ? "Creating" : "Create control key"}
              tone="primary"
              icon="key"
              loading={busyKey === "enroll"}
              disabled={busy}
              fullWidth
              onPress={() => void handleEnroll(false)}
            />
          </View>
        )}
      </View>

      {/* Host Fleet Section */}
      <View
        style={[
          styles.panel,
          { borderColor: palette.hairline, backgroundColor: palette.raised },
        ]}
      >
        <View style={styles.cardHeader}>
          <View style={styles.titleRow}>
            <AppSymbol name="host" size={16} color={palette.secondary} />
            <AppText role="headline" weight="600">
              Host fleet
            </AppText>
          </View>
          {fleet.total > 0 ? (
            <View style={styles.headerChips}>
              <Chip
                label={`${fleet.onlineCount}/${fleet.total} online`}
                tone={fleet.onlineCount > 0 ? "working" : "neutral"}
              />
              {fleet.pinnedCount > 0 ? (
                <Chip label={`${fleet.pinnedCount} pinned`} tone="accent" />
              ) : null}
            </View>
          ) : null}
        </View>

        {fleet.items.length === 0 ? (
          <EmptyState icon="host" title="No paired hosts" />
        ) : (
          <View style={styles.hostList}>
            {fleet.items.map((item) => {
              const { device, pinnedHost } = item;
              const idLower = device.deviceId.toLowerCase();
              const isPinning = pinningDeviceId === idLower;
              const isConfirmingUnpin = matchesUnpinHostConfirmation(
                confirmUnpinTarget,
                contextKey,
                device,
                pinnedHost,
              );
              const copyKey = `host-fp-${idLower}`;

              return (
                <View
                  key={device.deviceId}
                  testID={`host-fleet-card-${idLower}`}
                  style={[
                    styles.hostCard,
                    { borderColor: palette.border, backgroundColor: palette.canvas },
                  ]}
                >
                  <View style={styles.hostHead}>
                    <View style={styles.hostTitleWrap}>
                      <StatusDot state={statusDotForHealth(item.health)} size={9} />
                      <AppText role="body" weight="600" numberOfLines={1} style={{ flexShrink: 1 }}>
                        {device.label}
                      </AppText>
                    </View>
                    <View style={styles.hostBadges}>
                      <Chip label={item.healthLabel} tone={chipToneForHealth(item.health)} />
                      {item.pinStatus === "pinned" ? (
                        <Chip label="Pinned" tone="accent" icon="shield" />
                      ) : null}
                    </View>
                  </View>

                  <View style={styles.fingerprintRow}>
                    <Text selectable numberOfLines={1} style={[styles.mono, { color: palette.secondary, flex: 1 }]}>
                      {item.fingerprintDisplay}
                    </Text>
                    <AppText role="micro" tone="muted">
                      {item.lastSeenLabel}
                    </AppText>
                    <Pressable
                      accessibilityRole="button"
                      accessibilityLabel={`Copy fingerprint for ${device.label}`}
                      onPress={() => void handleCopy(copyKey, item.fingerprintDisplay)}
                      style={[styles.miniCopyBtn, { backgroundColor: palette.subtle }]}
                    >
                      <AppSymbol
                        name={copiedId === copyKey ? "check" : "copy"}
                        size={14}
                        color={copiedId === copyKey ? palette.workingInk : palette.muted}
                      />
                    </Pressable>
                  </View>

                  {(item.providerLabels.length > 0 || item.activeThreadCount > 0 || item.pendingRequestCount > 0) ? (
                    <View style={styles.metaChipRow}>
                      {item.activeThreadCount > 0 ? (
                        <Chip
                          label={`${item.activeThreadCount} active`}
                          tone="working"
                          icon="activity"
                        />
                      ) : null}
                      {item.pendingRequestCount > 0 ? (
                        <Chip
                          label={`${item.pendingRequestCount} pending`}
                          tone="needsYou"
                          icon="warning"
                        />
                      ) : null}
                      {item.providerLabels.map((providerName) => (
                        <Chip key={providerName} label={providerName} tone="neutral" />
                      ))}
                    </View>
                  ) : null}

                  {item.pinStatus === "pinned" ? (
                    isConfirmingUnpin ? (
                      <View
                        style={[
                          styles.confirmStrip,
                          { borderColor: palette.danger, backgroundColor: palette.dangerSurface },
                        ]}
                      >
                        <AppText role="footnote" weight="600" tone="danger" style={{ flex: 1 }}>
                          Unpin {device.label}?
                        </AppText>
                        <Button
                          label="Unpin"
                          tone="danger"
                          size="compact"
                          loading={busyKey === `unpin:${idLower}`}
                          disabled={busy}
                          onPress={() => void handleUnpin(confirmUnpinTarget, device, pinnedHost)}
                        />
                        <Button
                          label="Cancel"
                          tone="secondary"
                          size="compact"
                          disabled={busy}
                          onPress={() => setConfirmUnpinTarget(null)}
                        />
                      </View>
                    ) : (
                      <View style={styles.actionRow}>
                        {onLaunchHostThread && item.canLaunchAgent ? (
                          <Button
                            testID={`host-launch-btn-${idLower}`}
                            label="Launch agent"
                            tone="primary"
                            size="compact"
                            icon="play"
                            disabled={busy}
                            onPress={() => onLaunchHostThread(device, pinnedHost)}
                          />
                        ) : null}
                        <Button
                          label="Unpin"
                          tone="secondary"
                          size="compact"
                          icon="unlink"
                          disabled={busy}
                          onPress={() =>
                            setConfirmUnpinTarget(
                              armUnpinHostConfirmation(contextKey, device, pinnedHost),
                            )
                          }
                        />
                      </View>
                    )
                  ) : isPinning ? (
                    <View style={styles.block}>
                      <TextInput
                        value={pinSasInput}
                        onChangeText={setPinSasInput}
                        editable={!busy}
                        autoCapitalize="none"
                        autoCorrect={false}
                        placeholder="Paste SAS from cswarm host status"
                        placeholderTextColor={palette.muted}
                        style={[
                          styles.input,
                          { borderColor: palette.border, backgroundColor: palette.raised, color: palette.ink },
                        ]}
                      />
                      <View style={styles.actionRow}>
                        <Button
                          label="Confirm pin"
                          tone="primary"
                          size="compact"
                          icon="shield"
                          loading={busyKey === `pin:${device.deviceId}`}
                          disabled={busy}
                          onPress={() => void handleConfirmPin(device)}
                        />
                        <Button
                          label="Cancel"
                          tone="secondary"
                          size="compact"
                          disabled={busy}
                          onPress={() => {
                            setPinningDeviceId(null);
                            setPinSasInput("");
                          }}
                        />
                      </View>
                    </View>
                  ) : item.health !== "revoked" ? (
                    <View style={styles.actionRow}>
                      <Button
                        label={item.pinStatus === "key_rotated" ? "Re-pin host" : "Pin host"}
                        tone="primary"
                        size="compact"
                        icon="shield"
                        disabled={busy}
                        onPress={() => {
                          setPinningDeviceId(idLower);
                          setPinSasInput("");
                          setError(null);
                        }}
                      />
                    </View>
                  ) : null}
                </View>
              );
            })}
          </View>
        )}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  root: {
    gap: 14,
  },
  panel: {
    borderWidth: StyleSheet.hairlineWidth,
    borderRadius: MOBILE_SHAPE.card,
    padding: 14,
    gap: 12,
  },
  cardHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  titleRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  headerChips: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  block: {
    gap: 10,
  },
  keyMetaRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
  },
  keyInfo: {
    flex: 1,
    minWidth: 0,
    gap: 2,
  },
  iconActionBtn: {
    width: 44,
    height: 44,
    borderRadius: 10,
    alignItems: "center",
    justifyContent: "center",
  },
  miniCopyBtn: {
    width: 36,
    height: 36,
    borderRadius: 8,
    alignItems: "center",
    justifyContent: "center",
  },
  mono: {
    fontFamily: MONO_FONT,
    fontSize: 12,
    lineHeight: 16,
  },
  commandBox: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    borderWidth: StyleSheet.hairlineWidth,
    borderRadius: 10,
    paddingHorizontal: 10,
    paddingVertical: 10,
  },
  commandText: {
    flex: 1,
    fontFamily: MONO_FONT,
    fontSize: 11,
    lineHeight: 16,
  },
  input: {
    minHeight: 44,
    borderWidth: StyleSheet.hairlineWidth * 2,
    borderRadius: MOBILE_SHAPE.control,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 14,
  },
  actionRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
    alignItems: "center",
  },
  confirmStrip: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    paddingHorizontal: 10,
    paddingVertical: 8,
    borderRadius: MOBILE_SHAPE.control,
    borderWidth: StyleSheet.hairlineWidth * 2,
  },
  hostList: {
    gap: 10,
  },
  hostCard: {
    borderWidth: StyleSheet.hairlineWidth,
    borderRadius: MOBILE_SHAPE.control,
    padding: 12,
    gap: 10,
  },
  hostHead: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  hostTitleWrap: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    flex: 1,
    minWidth: 0,
  },
  hostBadges: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  fingerprintRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  metaChipRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 6,
  },
});
