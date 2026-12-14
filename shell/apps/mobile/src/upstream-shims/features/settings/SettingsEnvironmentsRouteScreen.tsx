import React, { useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { Alert, Platform, Pressable, ScrollView, Text, View } from "react-native";
import type { PinnedHostIdentity } from "../../../../../../packages/session-client/src/index.ts";
import { formatCompactTimestamp } from "../../../lib/mobile-format.ts";
import {
  buildMobileHostDirectoryRows,
  mobileStockScopeKey,
  type MobileScopedValue,
} from "../../../lib/mobile-surfaces-model.ts";
import { observeRemoteStock, remoteStockEnvironments } from "../../lib/stock-transport.ts";
import { useRemoteConnectionStatus } from "../../state/use-remote-environment-registry.ts";
import { useCommonSwarmAuth } from "../cloud/CloudAuthProvider.tsx";

const MONO_FONT = Platform.OS === "ios" ? "Menlo" : "monospace";

const NO_PINS: MobileScopedValue<readonly PinnedHostIdentity[]> = Object.freeze({
  scopeKey: null,
  value: Object.freeze([]),
});

export function SettingsEnvironmentsRouteScreen() {
  const { host, authState, stockStatus, refreshHosts } = useCommonSwarmAuth();
  const { connectedEnvironments, connectionState, connectionError } = useRemoteConnectionStatus();
  const stockEnvironments = useSyncExternalStore(observeRemoteStock, remoteStockEnvironments);
  const [pinnedHosts, setPinnedHosts] =
    useState<MobileScopedValue<readonly PinnedHostIdentity[]>>(NO_PINS);
  const [actionError, setActionError] = useState<string | null>(null);
  const [showEarlierFor, setShowEarlierFor] = useState<string | null>(null);
  const [busyDeviceId, setBusyDeviceId] = useState<string | null>(null);

  const expectedContext = useMemo(
    () =>
      authState.activeAccount
        ? {
            loginId: authState.activeAccount.loginId,
            userId: authState.activeAccount.userId,
            workspaceId: authState.activeWorkspaceId,
            viewGeneration: authState.viewGeneration,
          }
        : null,
    [
      authState.activeAccount,
      authState.activeWorkspaceId,
      authState.viewGeneration,
    ],
  );
  const expectedScopeKey = mobileStockScopeKey(expectedContext);

  // Read synchronously on every render: if the live account scope has moved past the snapshot
  // this screen rendered from, suppress every row and pin until the snapshot catches up.
  const liveScopeKey = host ? mobileStockScopeKey(host.accounts.pinContext()) : null;
  const currentScopeKey =
    expectedScopeKey !== null && expectedScopeKey === liveScopeKey ? expectedScopeKey : null;

  useEffect(() => {
    let active = true;
    setActionError(null);
    if (!host || !expectedContext || expectedScopeKey === null) return;
    const loadedFor = expectedScopeKey;
    void host
      .listPinnedHosts({ expectedContext })
      .then((list) => {
        if (active) setPinnedHosts(Object.freeze({ scopeKey: loadedFor, value: list }));
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [host, expectedContext, expectedScopeKey, stockStatus.scopeKey, stockStatus.pairedCount]);

  const rows = useMemo(
    () =>
      buildMobileHostDirectoryRows({
        currentScopeKey,
        directory: { scopeKey: stockStatus.scopeKey, value: stockStatus.devices },
        pinnedHosts,
        stockEnvironments,
        connectedEnvironments,
      }),
    [
      currentScopeKey,
      stockStatus.scopeKey,
      stockStatus.devices,
      pinnedHosts,
      stockEnvironments,
      connectedEnvironments,
    ],
  );
  const directoryInScope = currentScopeKey !== null && stockStatus.scopeKey === currentScopeKey;
  // The full card owns the fingerprint and Unpin action. Keep those
  // controls available even if a saved pin outlives its installation.
  const current = rows.filter((row) => !row.olderInstallation || row.isPinned);
  const earlier = rows.filter((row) => row.olderInstallation && !row.isPinned);
  const expanded = directoryInScope && showEarlierFor === currentScopeKey;

  const handleUnpin = (deviceId: string, label: string) => {
    if (!host || !expectedContext || busyDeviceId) return;
    const capturedContext = expectedContext;
    const execute = async () => {
      setBusyDeviceId(deviceId);
      setActionError(null);
      const capturedScopeKey = mobileStockScopeKey(capturedContext);
      try {
        await host.unpinHostDevice(deviceId, { expectedContext: capturedContext });
        const refreshed = await host.listPinnedHosts({ expectedContext: capturedContext });
        setPinnedHosts(Object.freeze({ scopeKey: capturedScopeKey, value: refreshed }));
        refreshHosts();
      } catch (err) {
        setActionError(err instanceof Error ? err.message : "Failed to unpin host.");
      } finally {
        setBusyDeviceId(null);
      }
    };
    if (typeof Alert?.alert === "function") {
      Alert.alert("Unpin host?", `Remove saved trust pin for ${label} on this device.`, [
        { text: "Cancel", style: "cancel" },
        { text: "Unpin", style: "destructive", onPress: () => void execute() },
      ]);
      return;
    }
    void execute();
  };

  return (
    <ScrollView
      contentInsetAdjustmentBehavior="automatic"
      style={{ flex: 1, backgroundColor: "#0b0c0f" }}
      contentContainerStyle={{ padding: 16, gap: 12 }}
    >
      <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}>
        <Text style={{ color: "#f0f0ed", fontSize: 18, fontWeight: "700" }}>Computers</Text>
        <Pressable
          onPress={refreshHosts}
          style={{
            backgroundColor: "#14171c",
            borderColor: "#292c31",
            borderWidth: 1,
            borderRadius: 8,
            paddingHorizontal: 10,
            paddingVertical: 6,
          }}
        >
          <Text style={{ color: "#d6f25c", fontSize: 12, fontWeight: "700" }}>Refresh</Text>
        </Pressable>
      </View>

      <View
        style={{
          backgroundColor: "#111317",
          borderColor: "#292c31",
          borderWidth: 1,
          borderRadius: 12,
          padding: 12,
          flexDirection: "row",
          justifyContent: "space-between",
        }}
      >
        <Text style={{ color: "#969ba5", fontSize: 13 }}>Relay: {connectionState}</Text>
        <Text style={{ color: "#d6f25c", fontSize: 13, fontWeight: "600" }}>
          {directoryInScope ? stockStatus.pairedCount : 0}/
          {directoryInScope ? stockStatus.hostCount : 0} paired
        </Text>
      </View>

      {connectionError || actionError ? (
        <Text style={{ color: "#f5a6a0", fontSize: 13 }}>{actionError ?? connectionError}</Text>
      ) : null}

      {rows.length === 0 ? (
        <View
          style={{
            backgroundColor: "#111317",
            borderColor: "#292c31",
            borderWidth: 1,
            borderRadius: 12,
            padding: 16,
          }}
        >
          <Text style={{ color: "#969ba5", fontSize: 14 }}>
            {directoryInScope ? "No computers on this account" : "Checking computers"}
          </Text>
        </View>
      ) : (
        current.map((row) => (
          <View
            key={row.deviceId}
            style={{
              backgroundColor: "#111317",
              borderColor: "#292c31",
              borderWidth: 1,
              borderRadius: 12,
              padding: 14,
              gap: 6,
            }}
          >
            <View style={{ flexDirection: "row", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <Text style={{ flex: 1, color: "#f0f0ed", fontSize: 15, fontWeight: "700" }}>
                {row.label}
              </Text>
              <View
                style={{
                  backgroundColor:
                    row.pairingState === "ready"
                      ? "#1f2618"
                      : "#22252a",
                  borderRadius: 6,
                  paddingHorizontal: 8,
                  paddingVertical: 2,
                }}
              >
                <Text
                  style={{
                    color:
                      row.pairingState === "ready"
                        ? "#d6f25c"
                        : "#c5ccd6",
                    fontSize: 11,
                    fontWeight: "700",
                  }}
                >
                  {row.pairingLabel}
                </Text>
              </View>
            </View>

            <View style={{ flexDirection: "row", gap: 12, flexWrap: "wrap" }}>
              {row.liveConnectionState ? (
                <Text style={{ color: "#969ba5", fontSize: 12 }}>
                  Socket: {row.liveConnectionState}
                </Text>
              ) : null}
              {row.lastSeenAt ? (
                <Text style={{ color: "#777e88", fontSize: 12 }}>
                  Seen {formatCompactTimestamp(row.lastSeenAt)}
                </Text>
              ) : null}
            </View>

            {row.pinnedSasFingerprint ? (
              <Text
                selectable
                style={{
                  color: "#c5ccd6",
                  fontSize: 12,
                  fontFamily: MONO_FONT,
                  backgroundColor: "#14171c",
                  paddingHorizontal: 8,
                  paddingVertical: 5,
                  borderRadius: 6,
                }}
              >
                SAS {row.pinnedSasFingerprint}
              </Text>
            ) : null}

            {row.isPinned ? (
              <View style={{ flexDirection: "row", justifyContent: "flex-end", paddingTop: 4 }}>
                <Pressable
                  disabled={busyDeviceId === row.deviceId}
                  onPress={() => handleUnpin(row.deviceId, row.label)}
                  style={{
                    backgroundColor: "#2a1214",
                    borderColor: "#6b2321",
                    borderWidth: 1,
                    borderRadius: 8,
                    paddingHorizontal: 10,
                    paddingVertical: 6,
                  }}
                >
                  <Text style={{ color: "#f5a6a0", fontSize: 12, fontWeight: "600" }}>Unpin</Text>
                </Pressable>
              </View>
            ) : null}
          </View>
        ))
      )}
      {earlier.length > 0 && (
        <>
          <Pressable
            accessibilityRole="button"
            accessibilityState={{ expanded }}
            onPress={() => setShowEarlierFor(expanded ? null : currentScopeKey)}
            style={{ minHeight: 44, flexDirection: "row", alignItems: "center", justifyContent: "space-between" }}
          >
            <Text style={{ color: "#c5ccd6", fontSize: 14 }}>Older installations ({earlier.length})</Text>
            <Text style={{ color: "#969ba5", fontSize: 13 }}>{expanded ? "Hide" : "Show"}</Text>
          </Pressable>
          {expanded && earlier.map((row) => (
            <View key={row.deviceId} style={{ gap: 4 }}>
              <Text style={{ color: "#c5ccd6", fontWeight: "600" }}>{row.label}</Text>
              <Text style={{ color: "#969ba5", fontSize: 12 }}>
                {row.activeBindings === 1 ? "1 agent" : `${row.activeBindings} agents`}
                {row.lastSeenAt ? ` · Last seen ${formatCompactTimestamp(row.lastSeenAt)}` : ""}
              </Text>
            </View>
          ))}
        </>
      )}
    </ScrollView>
  );
}
