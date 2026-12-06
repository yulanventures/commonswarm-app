import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { RefreshControl, ScrollView, StyleSheet, View } from "react-native";
import type {
  HostDeviceDescriptor,
  HostDeviceShellStoreState,
  PinnedHostIdentity,
} from "../../../../packages/session-client/src/index.ts";
import { AgentSheetFenceController } from "../lib/agent-thread-fence.ts";
import {
  buildHostFleetViewModel,
  extractHostProviderUsage,
  type HostFleetHealth,
  type HostProviderUsageSection,
  type ProviderUsageMeterTone,
} from "../lib/host-fleet-model.ts";
import { MOBILE_SHAPE } from "../lib/mobile-theme.ts";
import { AppSymbol } from "../ui/AppSymbol.tsx";
import {
  AppText,
  Chip,
  EmptyState,
  ErrorBanner,
  StatusDot,
  triggerHaptic,
} from "../ui/Primitives.tsx";
import { useMobileTheme } from "../ui/ThemeContext.tsx";
import { useMobileHost } from "./MobileHostContext.tsx";

function dotStateForHealth(health: HostFleetHealth): "online" | "needs_you" | "offline" | "danger" {
  if (health === "online") return "online";
  if (health === "degraded") return "needs_you";
  if (health === "revoked") return "danger";
  return "offline";
}

function meterColorForTone(
  tone: ProviderUsageMeterTone,
  palette: ReturnType<typeof useMobileTheme>["palette"],
): string {
  if (tone === "danger") return palette.danger;
  if (tone === "needsYou") return palette.needsYou;
  return palette.working;
}

function meterInkForTone(
  tone: ProviderUsageMeterTone,
  palette: ReturnType<typeof useMobileTheme>["palette"],
): string {
  if (tone === "danger") return palette.dangerInk;
  if (tone === "needsYou") return palette.needsYouInk;
  return palette.workingInk;
}

export function ProviderUsageScreen(): React.ReactElement {
  const { palette } = useMobileTheme();
  const { host, contextFenceKey } = useMobileHost();

  const [devices, setDevices] = useState<readonly HostDeviceDescriptor[]>([]);
  const [pinnedByDevice, setPinnedByDevice] = useState<Readonly<Record<string, PinnedHostIdentity>>>({});
  const [probeByDevice, setProbeByDevice] = useState<Readonly<Record<string, Record<string, unknown> | null>>>({});
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fenceRef = useRef<AgentSheetFenceController | null>(null);
  if (!fenceRef.current) {
    fenceRef.current = new AgentSheetFenceController({
      contextFenceKey,
      deviceId: null,
      threadKey: null,
    });
  }
  const fence = fenceRef.current;

  const loadUsage = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) setRefreshing(true);
      else setLoading(true);
      setError(null);

      const outcome = await fence.runSafe(async () => {
        const [pinnedList, dir] = await Promise.all([
          host.listPinnedHosts(),
          host.fetchHostDirectory(),
        ]);
        const pinMap: Record<string, PinnedHostIdentity> = {};
        for (const p of pinnedList) {
          pinMap[p.deviceId.toLowerCase()] = p;
        }
        const hostDevices = dir.kind === "ok" ? dir.directory.devices : [];
        const probes: Record<string, Record<string, unknown> | null> = {};

        // Probe already-connected live host shells over allowlisted `server.probe`
        // without opening unsolicited background sockets for offline hosts.
        await Promise.all(
          hostDevices.map(async (device) => {
            const idLower = device.deviceId.toLowerCase();
            const store = host.agentDms.getHostShellStore(device.deviceId);
            const snap = store?.getSnapshot();
            if (!store || !snap?.connected || !snap.hostOnline) {
              probes[idLower] = null;
              return;
            }
            try {
              const { ack } = await store.readOrchestration("server.probe", {});
              const res =
                ack.result && typeof ack.result === "object" && !Array.isArray(ack.result)
                  ? (ack.result as Record<string, unknown>)
                  : null;
              probes[idLower] = res;
            } catch {
              probes[idLower] = null;
            }
          }),
        );

        return { hostDevices, pinMap, probes };
      });

      if (outcome.status === "stale") return;
      setLoading(false);
      setRefreshing(false);
      if (outcome.status === "error") {
        setError(
          outcome.error instanceof Error
            ? outcome.error.message
            : "Could not load provider usage.",
        );
        return;
      }
      setDevices(outcome.value.hostDevices);
      setPinnedByDevice(outcome.value.pinMap);
      setProbeByDevice(outcome.value.probes);
      if (isRefresh) triggerHaptic("light");
    },
    [fence, host],
  );

  useEffect(() => {
    fence.updateAnchor({ contextFenceKey, deviceId: null, threadKey: null });
    setDevices([]);
    setPinnedByDevice({});
    setProbeByDevice({});
    setError(null);
    void loadUsage(false);
  }, [contextFenceKey, fence, loadUsage]);

  const sections = useMemo<readonly HostProviderUsageSection[]>(() => {
    const shellStatesByDevice: Record<string, HostDeviceShellStoreState | null> = {};
    for (const device of devices) {
      const store = host.agentDms.getHostShellStore(device.deviceId);
      shellStatesByDevice[device.deviceId.toLowerCase()] = store ? store.getSnapshot() : null;
    }
    const fleet = buildHostFleetViewModel({
      devices,
      pinnedByDevice,
      shellStatesByDevice,
    });
    return fleet.items
      .filter((item) => item.pinStatus === "pinned" && item.health !== "revoked")
      .map((item) => {
        const idLower = item.device.deviceId.toLowerCase();
        return extractHostProviderUsage({
          device: item.device,
          hostHealth: item.health,
          shellState: shellStatesByDevice[idLower] ?? null,
          probeResult: probeByDevice[idLower] ?? null,
        });
      });
  }, [devices, pinnedByDevice, probeByDevice, host]);

  return (
    <ScrollView
      testID="provider-usage-screen"
      style={[styles.screen, { backgroundColor: palette.canvas }]}
      contentContainerStyle={styles.content}
      refreshControl={
        <RefreshControl
          refreshing={refreshing}
          onRefresh={() => void loadUsage(true)}
          tintColor={palette.muted}
        />
      }
    >
      {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}

      {loading && sections.length === 0 ? (
        <View style={[styles.card, { borderColor: palette.hairline, backgroundColor: palette.raised }]}>
          <AppText role="footnote" tone="muted">
            Loading provider usage...
          </AppText>
        </View>
      ) : sections.length === 0 ? (
        <EmptyState icon="gauge" title="No paired hosts" />
      ) : (
        sections.map((section) => (
          <View
            key={section.deviceId}
            testID={`usage-host-${section.deviceId.toLowerCase()}`}
            style={[
              styles.hostSection,
              { borderColor: palette.hairline, backgroundColor: palette.raised },
            ]}
          >
            <View style={styles.hostHeader}>
              <View style={styles.hostTitleRow}>
                <StatusDot state={dotStateForHealth(section.hostHealth)} size={9} />
                <AppText role="headline" weight="600" numberOfLines={1} style={{ flexShrink: 1 }}>
                  {section.hostLabel}
                </AppText>
              </View>
              <Chip
                label={
                  section.hostHealth === "online"
                    ? "Online"
                    : section.hostHealth === "degraded"
                      ? "Degraded"
                      : "Offline"
                }
                tone={
                  section.hostHealth === "online"
                    ? "working"
                    : section.hostHealth === "degraded"
                      ? "needsYou"
                      : "neutral"
                }
              />
            </View>

            {section.providers.length === 0 ? (
              <View style={[styles.emptyCard, { backgroundColor: palette.canvas, borderColor: palette.border }]}>
                <AppSymbol name="gauge" size={18} color={palette.muted} />
                <AppText role="footnote" tone="muted">
                  No usage meters available
                </AppText>
              </View>
            ) : (
              <View style={styles.providerList}>
                {section.providers.map((provider) => (
                  <View
                    key={provider.id}
                    testID={`usage-provider-${provider.driver}`}
                    style={[
                      styles.providerCard,
                      { borderColor: palette.border, backgroundColor: palette.canvas },
                    ]}
                  >
                    <View style={styles.providerHead}>
                      <View style={styles.providerTitleGroup}>
                        <AppText role="body" weight="600">
                          {provider.displayName}
                        </AppText>
                        {provider.version ? (
                          <Chip label={provider.version} tone="neutral" mono />
                        ) : null}
                      </View>
                      <View style={styles.providerBadges}>
                        {provider.activeThreadsCount > 0 ? (
                          <Chip
                            label={`${provider.activeThreadsCount} active`}
                            tone="working"
                          />
                        ) : null}
                        {provider.advisory === "behind_latest" && provider.latestVersion ? (
                          <Chip
                            label={`${provider.latestVersion} available`}
                            tone="needsYou"
                          />
                        ) : null}
                      </View>
                    </View>

                    {provider.windows.length > 0 ? (
                      <View style={styles.windowList}>
                        {provider.windows.map((win) => {
                          const barColor = meterColorForTone(win.tone, palette);
                          const pctInk = meterInkForTone(win.tone, palette);
                          const fillWidth = `${Math.max(0, Math.min(100, win.remainingPercent))}%` as const;
                          return (
                            <View key={`${provider.id}:${win.kind}`} style={styles.windowItem}>
                              <View style={styles.windowHeader}>
                                <AppText role="footnote" weight="500" tone="secondary">
                                  {win.label}
                                </AppText>
                                <AppText
                                  role="footnote"
                                  weight="600"
                                  mono
                                  style={{ color: pctInk }}
                                >
                                  {`${win.remainingPercent}% left`}
                                </AppText>
                              </View>
                              <View
                                accessible
                                accessibilityRole="progressbar"
                                accessibilityLabel={`${provider.displayName} ${win.label} remaining`}
                                accessibilityValue={{
                                  min: 0,
                                  max: 100,
                                  now: Math.round(win.remainingPercent),
                                }}
                                style={[styles.meterTrack, { backgroundColor: palette.subtle }]}
                              >
                                <View
                                  style={[
                                    styles.meterFill,
                                    { width: fillWidth, backgroundColor: barColor },
                                  ]}
                                />
                              </View>
                              {win.resetLabel ? (
                                <AppText role="micro" tone="muted">
                                  {win.resetLabel}
                                </AppText>
                              ) : null}
                            </View>
                          );
                        })}
                      </View>
                    ) : (
                      <AppText role="footnote" tone="muted">
                        {provider.statusMessage ?? "No usage meters available"}
                      </AppText>
                    )}
                  </View>
                ))}
              </View>
            )}
          </View>
        ))
      )}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  screen: {
    flex: 1,
  },
  content: {
    padding: 16,
    paddingBottom: 36,
    gap: 16,
  },
  card: {
    borderWidth: StyleSheet.hairlineWidth,
    borderRadius: MOBILE_SHAPE.card,
    padding: 16,
  },
  hostSection: {
    borderWidth: StyleSheet.hairlineWidth,
    borderRadius: MOBILE_SHAPE.card,
    padding: 14,
    gap: 12,
  },
  hostHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  hostTitleRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    flex: 1,
    minWidth: 0,
  },
  emptyCard: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    borderWidth: StyleSheet.hairlineWidth,
    borderRadius: MOBILE_SHAPE.control,
    padding: 14,
  },
  providerList: {
    gap: 10,
  },
  providerCard: {
    borderWidth: StyleSheet.hairlineWidth,
    borderRadius: MOBILE_SHAPE.control,
    padding: 12,
    gap: 10,
  },
  providerHead: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    flexWrap: "wrap",
    gap: 8,
  },
  providerTitleGroup: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  providerBadges: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  windowList: {
    gap: 10,
  },
  windowItem: {
    gap: 5,
  },
  windowHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  meterTrack: {
    height: 7,
    borderRadius: 4,
    overflow: "hidden",
  },
  meterFill: {
    height: "100%",
    borderRadius: 4,
  },
});
