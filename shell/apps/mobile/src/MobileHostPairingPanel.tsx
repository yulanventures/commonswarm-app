import React, { useCallback, useEffect, useState } from "react";
import { Platform, Pressable, StyleSheet, Text, TextInput, View } from "react-native";
import {
  formatHostPairCommand,
  type HostDeviceDescriptor,
  type OwnerControlKeyMetadata,
  type PinnedHostIdentity,
} from "../../../packages/session-client/src/index.ts";
import type { MobileThemePalette } from "./constants.ts";
import type { MobileHost } from "./mobile-host.ts";

const MONO_FONT = Platform.select({ ios: "Menlo", android: "monospace", default: "monospace" });

export interface MobileHostPairingPanelProps {
  readonly host: MobileHost;
  readonly contextKey: string;
  readonly palette: MobileThemePalette;
}

export function MobileHostPairingPanel({
  host,
  contextKey,
  palette,
}: MobileHostPairingPanelProps): React.ReactElement {
  const [localKey, setLocalKey] = useState<OwnerControlKeyMetadata | null>(null);
  const [devices, setDevices] = useState<readonly HostDeviceDescriptor[]>([]);
  const [pinnedByDevice, setPinnedByDevice] = useState<Readonly<Record<string, PinnedHostIdentity>>>({});
  const [label, setLabel] = useState(Platform.OS === "ios" ? "iPhone" : "Mobile device");
  const [pinningDeviceId, setPinningDeviceId] = useState<string | null>(null);
  const [pinSasInput, setPinSasInput] = useState("");
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    try {
      const [key, pinnedList, dir] = await Promise.all([
        host.getLocalControlKey(),
        host.listPinnedHosts(),
        host.fetchHostDirectory(),
      ]);
      setLocalKey(key);
      const pinMap: Record<string, PinnedHostIdentity> = {};
      for (const p of pinnedList) {
        pinMap[p.deviceId.toLowerCase()] = p;
      }
      setPinnedByDevice(pinMap);
      if (dir.kind === "ok") {
        setDevices(dir.directory.devices);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load host pairing state.");
    }
  }, [host]);

  useEffect(() => {
    setError(null);
    setPinningDeviceId(null);
    setPinSasInput("");
    void reload();
  }, [contextKey, reload]);

  const busy = busyKey !== null;

  const handleEnroll = async (rotate = false) => {
    if (busy) return;
    setBusyKey(rotate ? "rotate" : "enroll");
    setError(null);
    try {
      await host.enrollClientControlKey({
        label: label.trim() || "Mobile device",
        rotate,
        revokePrevious: rotate,
      });
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not enroll control key.");
    } finally {
      setBusyKey(null);
    }
  };

  const handleRevokeLocal = async () => {
    if (busy || !localKey) return;
    setBusyKey("revoke");
    setError(null);
    try {
      await host.revokeClientControlKey(localKey.keyId);
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not revoke control key.");
    } finally {
      setBusyKey(null);
    }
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
    try {
      await host.pinHostDevice(device, expectedSas);
      setPinningDeviceId(null);
      setPinSasInput("");
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not pin host.");
    } finally {
      setBusyKey(null);
    }
  };

  const handleUnpin = async (deviceId: string) => {
    if (busy) return;
    setBusyKey(`unpin:${deviceId}`);
    setError(null);
    try {
      await host.unpinHostDevice(deviceId);
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not unpin host.");
    } finally {
      setBusyKey(null);
    }
  };

  let pairCommand: string | null = null;
  if (localKey) {
    try {
      pairCommand = formatHostPairCommand(localKey.keyId, localKey.sasFingerprint);
    } catch {
      pairCommand = null;
    }
  }

  return (
    <View style={[styles.panel, { borderColor: palette.border, backgroundColor: palette.raised }]}>
      <Text style={[styles.sectionTitle, { color: palette.ink }]}>Control key</Text>

      {error ? <Text style={[styles.errorText, { color: palette.dangerInk }]}>{error}</Text> : null}

      {localKey ? (
        <View style={styles.block}>
          <Text style={[styles.itemTitle, { color: palette.ink }]}>
            {localKey.label ?? "Mobile device"}
          </Text>
          <Text selectable style={[styles.mono, { color: palette.secondary }]}>
            {localKey.sasFingerprint}
          </Text>
          {pairCommand ? (
            <Text
              selectable
              style={[
                styles.commandBox,
                { borderColor: palette.border, backgroundColor: palette.canvas, color: palette.ink },
              ]}
            >
              {pairCommand}
            </Text>
          ) : null}
          <View style={styles.actionRow}>
            <Pressable
              disabled={busy}
              style={[styles.secondaryButton, { borderColor: palette.border, opacity: busy ? 0.5 : 1 }]}
              onPress={() => void handleEnroll(true)}
            >
              <Text style={{ color: palette.ink }}>{busyKey === "rotate" ? "Rotating…" : "Rotate"}</Text>
            </Pressable>
            <Pressable
              disabled={busy}
              style={[styles.secondaryButton, { borderColor: palette.border, opacity: busy ? 0.5 : 1 }]}
              onPress={() => void handleRevokeLocal()}
            >
              <Text style={{ color: palette.dangerInk }}>{busyKey === "revoke" ? "Revoking…" : "Revoke"}</Text>
            </Pressable>
          </View>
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
          <Pressable
            disabled={busy}
            style={[styles.primaryButton, { backgroundColor: palette.accent, opacity: busy ? 0.5 : 1 }]}
            onPress={() => void handleEnroll(false)}
          >
            <Text style={[styles.primaryButtonText, { color: palette.onAccent }]}>
              {busyKey === "enroll" ? "Creating…" : "Create control key"}
            </Text>
          </Pressable>
        </View>
      )}

      {devices.length > 0 ? (
        <View style={[styles.hostsSection, { borderTopColor: palette.border }]}>
          <Text style={[styles.sectionTitle, { color: palette.ink }]}>Hosts</Text>
          {devices.map((device) => {
            const idLower = device.deviceId.toLowerCase();
            const pinned = pinnedByDevice[idLower] ?? null;
            const matchesCurrent =
              pinned !== null &&
              pinned.deviceGeneration === device.deviceGeneration &&
              pinned.identityPubEd25519 === device.identityPubEd25519;
            const isPinning = pinningDeviceId === idLower;

            return (
              <View key={device.deviceId} style={[styles.hostRow, { borderColor: palette.border }]}>
                <View style={styles.hostHead}>
                  <Text style={[styles.itemTitle, { color: palette.ink }]}>{device.label}</Text>
                  {matchesCurrent ? (
                    <Text style={[styles.pinnedLabel, { color: palette.workingInk }]}>Pinned</Text>
                  ) : null}
                </View>
                <Text selectable style={[styles.mono, { color: palette.muted }]}>
                  {matchesCurrent ? pinned.identitySasFingerprint : device.deviceId}
                </Text>

                {matchesCurrent ? (
                  <View style={styles.actionRow}>
                    <Pressable
                      disabled={busy}
                      style={[styles.secondaryButton, { borderColor: palette.border, opacity: busy ? 0.5 : 1 }]}
                      onPress={() => void handleUnpin(idLower)}
                    >
                      <Text style={{ color: palette.ink }}>Unpin</Text>
                    </Pressable>
                  </View>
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
                        { borderColor: palette.border, backgroundColor: palette.canvas, color: palette.ink },
                      ]}
                    />
                    <View style={styles.actionRow}>
                      <Pressable
                        disabled={busy}
                        style={[styles.secondaryButton, { borderColor: palette.border }]}
                        onPress={() => {
                          setPinningDeviceId(null);
                          setPinSasInput("");
                        }}
                      >
                        <Text style={{ color: palette.ink }}>Cancel</Text>
                      </Pressable>
                      <Pressable
                        disabled={busy || pinSasInput.trim().length === 0}
                        style={[
                          styles.primaryButton,
                          { backgroundColor: palette.accent, opacity: busy || pinSasInput.trim().length === 0 ? 0.5 : 1 },
                        ]}
                        onPress={() => void handleConfirmPin(device)}
                      >
                        <Text style={[styles.primaryButtonText, { color: palette.onAccent }]}>Confirm pin</Text>
                      </Pressable>
                    </View>
                  </View>
                ) : (
                  <View style={styles.actionRow}>
                    <Pressable
                      disabled={busy || !device.identityPubEd25519}
                      style={[
                        styles.secondaryButton,
                        { borderColor: palette.border, opacity: busy || !device.identityPubEd25519 ? 0.5 : 1 },
                      ]}
                      onPress={() => {
                        setError(null);
                        setPinSasInput("");
                        setPinningDeviceId(idLower);
                      }}
                    >
                      <Text style={{ color: palette.ink }}>Pin host</Text>
                    </Pressable>
                  </View>
                )}
              </View>
            );
          })}
        </View>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  panel: { padding: 12, borderRadius: 10, borderWidth: 1, gap: 10 },
  sectionTitle: { fontSize: 14, fontWeight: "600" },
  block: { gap: 8 },
  itemTitle: { fontSize: 14, fontWeight: "500" },
  mono: { fontFamily: MONO_FONT, fontSize: 12 },
  commandBox: {
    fontFamily: MONO_FONT,
    fontSize: 12,
    padding: 8,
    borderRadius: 6,
    borderWidth: 1,
  },
  input: {
    paddingHorizontal: 10,
    paddingVertical: 8,
    borderRadius: 6,
    borderWidth: 1,
    fontSize: 14,
  },
  actionRow: { flexDirection: "row", alignItems: "center", gap: 8 },
  primaryButton: { paddingHorizontal: 12, paddingVertical: 8, borderRadius: 6, alignItems: "center" },
  primaryButtonText: { fontSize: 13, fontWeight: "600" },
  secondaryButton: { paddingHorizontal: 10, paddingVertical: 6, borderRadius: 6, borderWidth: 1 },
  hostsSection: { paddingTop: 10, borderTopWidth: 1, gap: 8 },
  hostRow: { padding: 10, borderRadius: 8, borderWidth: 1, gap: 6 },
  hostHead: { flexDirection: "row", alignItems: "center", justifyContent: "space-between", gap: 8 },
  pinnedLabel: { fontSize: 12, fontWeight: "600" },
  errorText: { fontSize: 13 },
});
