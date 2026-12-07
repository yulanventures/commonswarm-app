import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Modal, RefreshControl, ScrollView, StyleSheet, View } from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import type { ConversationRecord } from "../../../../packages/contracts/src/index.ts";
import type {
  HostDeviceDescriptor,
  HostDeviceShellStore,
  LaunchHostThreadResult,
  PinnedHostIdentity,
} from "../../../../packages/session-client/src/index.ts";
import type { MobileDmRouteResolution } from "../agent-dm-model.ts";
import { LaunchHostThreadSheet } from "../components/agent/LaunchHostThreadSheet.tsx";
import { MobileAgentThreadView } from "../MobileAgentThreadView.tsx";
import { MobileHostPairingPanel } from "../MobileHostPairingPanel.tsx";
import { AppSymbol } from "../ui/AppSymbol.tsx";
import {
  AppText,
  Avatar,
  Button,
  Chip,
  EmptyState,
  ErrorBanner,
  ListSection,
  NavigationRow,
  triggerHaptic,
} from "../ui/Primitives.tsx";
import { useMobileTheme } from "../ui/ThemeContext.tsx";
import { useMobileHost } from "./MobileHostContext.tsx";

interface ActiveHostLaunchSession {
  readonly device: HostDeviceDescriptor;
  readonly pinnedHost: PinnedHostIdentity | null;
  readonly store: HostDeviceShellStore;
  readonly launchedThreadId: string | null;
}

export interface RosterAndHostsScreenProps {
  readonly onOpenSchedules?: () => void;
  readonly onOpenUsage?: () => void;
}

export function RosterAndHostsScreen({
  onOpenSchedules,
  onOpenUsage,
}: RosterAndHostsScreenProps = {}): React.ReactElement {
  const { palette } = useMobileTheme();
  const {
    host,
    authState,
    contextFenceKey,
    controllerState,
    beaconsByPrincipal,
    hostDevices,
    pinnedHosts,
    onOpenExternalUrl,
    onLoadHandoffTargetProjects,
    onRequestThreadHandoff,
    onJumpToConversation,
  } = useMobileHost();
  const [refreshing, setRefreshing] = useState(false);
  const [openingId, setOpeningId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [launchSession, setLaunchSession] = useState<ActiveHostLaunchSession | null>(null);

  // Fence and release any acquired host shell session immediately on account/workspace switch.
  useEffect(() => {
    setLaunchSession((prev) => {
      if (prev) {
        host.agentDms.releaseHostShell(prev.device.deviceId);
      }
      return null;
    });
    setError(null);
  }, [contextFenceKey, host]);

  // Ensure acquired host shell is released cleanly on unmount.
  useEffect(() => {
    return () => {
      setLaunchSession((prev) => {
        if (prev) {
          host.agentDms.releaseHostShell(prev.device.deviceId);
        }
        return null;
      });
    };
  }, [host]);

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    try {
      await host.controller.refreshPeople();
      await host.controller.refreshOverview();
    } finally {
      setRefreshing(false);
    }
  }, [host]);

  const handleMessageAgent = useCallback(
    async (principalId: string) => {
      if (openingId) return;
      setOpeningId(principalId);
      setError(null);
      try {
        const conversationId = await host.controller.openAgentDirectMessage(principalId);
        if (conversationId) {
          triggerHaptic("light");
          onJumpToConversation(conversationId);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not open direct message.");
      } finally {
        setOpeningId(null);
      }
    },
    [openingId, host, onJumpToConversation],
  );

  const handleStartHostLaunch = useCallback(
    (device: HostDeviceDescriptor, pinnedHost: PinnedHostIdentity | null) => {
      const workspaceId = authState.activeWorkspaceId;
      if (!workspaceId) return;
      const acquired = host.agentDms.acquireHostShell(device, workspaceId);
      if (!acquired) {
        setError("Could not connect to host.");
        return;
      }
      if (launchSession && launchSession.device.deviceId !== device.deviceId) {
        host.agentDms.releaseHostShell(launchSession.device.deviceId);
      }
      setError(null);
      setLaunchSession({
        device,
        pinnedHost,
        store: acquired,
        launchedThreadId: null,
      });
    },
    [authState.activeWorkspaceId, host, launchSession],
  );

  const handleCloseLaunchSession = useCallback(() => {
    if (launchSession) {
      host.agentDms.releaseHostShell(launchSession.device.deviceId);
    }
    setLaunchSession(null);
  }, [host, launchSession]);

  const handleHostThreadLaunched = useCallback(
    async (result: LaunchHostThreadResult) => {
      if (!launchSession) return;
      if (!result.threadId) {
        handleCloseLaunchSession();
        return;
      }
      try {
        await launchSession.store.selectThread(result.threadId);
      } catch {
        // Thread view handles reconnect/retry if needed.
      }
      setLaunchSession((prev) =>
        prev ? { ...prev, launchedThreadId: result.threadId } : null,
      );
    },
    [launchSession, handleCloseLaunchSession],
  );

  const syntheticConversation = useMemo<ConversationRecord | null>(() => {
    if (!launchSession || !launchSession.launchedThreadId) return null;
    return {
      conversationId: `host-thread:${launchSession.device.deviceId}:${launchSession.launchedThreadId}`,
      workspaceId: authState.activeWorkspaceId ?? "",
      kind: "dm",
      title: launchSession.device.label,
      participantNames: [launchSession.device.label],
      peerAgentId: launchSession.device.deviceId,
      soleActiveAgentId: null,
      lastActivityAt: null,
      unreadCount: 0,
    };
  }, [launchSession, authState.activeWorkspaceId]);

  const syntheticRoute = useMemo<MobileDmRouteResolution | null>(() => {
    if (!launchSession || !launchSession.launchedThreadId) return null;
    return {
      routeKind: "live_owner",
      fallbackReason: "new_thread_placement",
      showOwnerControls: true,
      shouldConnectRelay: true,
      hostLabel: launchSession.device.label,
    };
  }, [launchSession]);

  return (
    <View style={[styles.screen, { backgroundColor: palette.canvas }]}>
      <ScrollView
        style={styles.screen}
        contentContainerStyle={styles.content}
        refreshControl={
          <RefreshControl
            refreshing={refreshing}
            onRefresh={() => void handleRefresh()}
            tintColor={palette.muted}
          />
        }
      >
        {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}

        <ListSection title={`Agents (${controllerState.roster.length})`}>
          {controllerState.roster.length === 0 ? (
            <EmptyState icon="agent" title="No agents in workspace" />
          ) : (
            controllerState.roster.map((seat, idx) => {
              const beacon = beaconsByPrincipal[seat.principalId.toLowerCase()];
              const status: "working" | "needs_you" | "online" | "offline" =
                beacon?.state === "working"
                  ? "working"
                  : beacon?.state === "waiting"
                    ? "needs_you"
                    : beacon?.state === "ready"
                      ? "online"
                      : "offline";
              const isLast = idx === controllerState.roster.length - 1;
              const subtitle = [seat.model, seat.transport === "hosted_mcp" ? "MCP" : "Local"]
                .filter(Boolean)
                .join(" · ");

              return (
                <View
                  key={seat.principalId}
                  style={[
                    styles.personRow,
                    !isLast && {
                      borderBottomWidth: StyleSheet.hairlineWidth,
                      borderBottomColor: palette.hairline,
                    },
                  ]}
                >
                  <Avatar
                    name={seat.name}
                    seed={seat.principalId}
                    size={36}
                    isAgent
                    status={status}
                  />
                  <View style={styles.personInfo}>
                    <AppText role="body" weight="600" numberOfLines={1}>
                      {seat.name}
                    </AppText>
                    <AppText role="caption" tone="muted" numberOfLines={1}>
                      {subtitle}
                    </AppText>
                  </View>
                  <Button
                    label="Message"
                    size="compact"
                    tone="secondary"
                    loading={openingId === seat.principalId}
                    disabled={openingId !== null}
                    onPress={() => void handleMessageAgent(seat.principalId)}
                  />
                </View>
              );
            })
          )}
        </ListSection>

        {controllerState.members.length > 0 ? (
          <ListSection title={`Members (${controllerState.members.length})`}>
            {controllerState.members.map((member, idx) => {
              const isLast = idx === controllerState.members.length - 1;
              return (
                <View
                  key={member.userId}
                  style={[
                    styles.personRow,
                    !isLast && {
                      borderBottomWidth: StyleSheet.hairlineWidth,
                      borderBottomColor: palette.hairline,
                    },
                  ]}
                >
                  <Avatar name={member.displayName} seed={member.userId} size={34} />
                  <View style={styles.personInfo}>
                    <AppText role="body" weight="500" numberOfLines={1}>
                      {member.displayName}
                    </AppText>
                    {member.email ? (
                      <AppText role="caption" tone="muted" numberOfLines={1}>
                        {member.email}
                      </AppText>
                    ) : null}
                  </View>
                  <Chip
                    label={member.role}
                    tone={member.role === "owner" ? "accent" : "neutral"}
                  />
                </View>
              );
            })}
          </ListSection>
        ) : null}

        <View style={styles.hostPanels}>
          <MobileHostPairingPanel
            host={host}
            contextKey={contextFenceKey}
            palette={palette}
            onLaunchHostThread={handleStartHostLaunch}
          />
          {onOpenSchedules || onOpenUsage ? (
            <ListSection title="Automation & Quotas">
              {onOpenSchedules ? (
                <NavigationRow
                  testID="roster-open-schedules"
                  title="Schedules"
                  leading={
                    <View style={[styles.iconBox, { backgroundColor: palette.subtle }]}>
                      <AppSymbol name="schedule" size={16} color={palette.secondary} />
                    </View>
                  }
                  isLast={!onOpenUsage}
                  onPress={onOpenSchedules}
                />
              ) : null}
              {onOpenUsage ? (
                <NavigationRow
                  testID="roster-open-usage"
                  title="Provider Usage"
                  leading={
                    <View style={[styles.iconBox, { backgroundColor: palette.subtle }]}>
                      <AppSymbol name="gauge" size={16} color={palette.secondary} />
                    </View>
                  }
                  isLast
                  onPress={onOpenUsage}
                />
              ) : null}
            </ListSection>
          ) : null}
        </View>
      </ScrollView>

      {/* Remote Launch Sheet for Paired Host */}
      <LaunchHostThreadSheet
        visible={Boolean(launchSession && !launchSession.launchedThreadId)}
        hostShellStore={launchSession?.store ?? null}
        contextFenceKey={contextFenceKey}
        hostLabel={launchSession?.device.label ?? null}
        palette={palette}
        onClose={handleCloseLaunchSession}
        onLaunched={(result) => void handleHostThreadLaunched(result)}
      />

      {/* Live Thread Modal Immediately Following Remote Host Launch */}
      <Modal
        visible={Boolean(
          launchSession &&
            launchSession.launchedThreadId &&
            syntheticConversation &&
            syntheticRoute,
        )}
        animationType="slide"
        onRequestClose={handleCloseLaunchSession}
      >
        {launchSession &&
        launchSession.launchedThreadId &&
        syntheticConversation &&
        syntheticRoute ? (
          <SafeAreaView
            edges={["top", "bottom"]}
            style={[styles.screen, { backgroundColor: palette.raised }]}
          >
            <MobileAgentThreadView
              conversation={syntheticConversation}
              route={syntheticRoute}
              store={null}
              hostShellStore={launchSession.store}
              contextFenceKey={contextFenceKey}
              initialSelectedHostThreadId={launchSession.launchedThreadId}
              pinnedHost={launchSession.pinnedHost}
              device={launchSession.device}
              hostDevices={hostDevices}
              pinnedHosts={pinnedHosts}
              activeOwnerUserId={authState.activeAccount?.userId ?? null}
              onLoadHandoffTargetProjects={onLoadHandoffTargetProjects}
              onRequestThreadHandoff={(req) =>
                onRequestThreadHandoff({
                  sourceDeviceId: launchSession.device.deviceId,
                  sourceThreadId: launchSession.launchedThreadId!,
                  targetDeviceId: req.targetDeviceId,
                  targetDeviceGeneration: req.targetDeviceGeneration,
                  targetProjectId: req.targetProjectId,
                  handoffId: req.handoffId,
                  onStage: req.onStage,
                })
              }
              localOfflineQueue={[]}
              asyncSignals={[]}
              palette={palette}
              onBack={handleCloseLaunchSession}
              onSubmitTurn={(text, opts) =>
                launchSession.store.sendTurn(text, {
                  ...opts,
                  threadId: launchSession.launchedThreadId!,
                })
              }
              onCancelLocalOfflineTurn={() => {}}
              onSendAsyncMessage={async () => {}}
              onOpenUrl={(safeUrl) => onOpenExternalUrl(safeUrl)}
            />
          </SafeAreaView>
        ) : null}
      </Modal>
    </View>
  );
}

const styles = StyleSheet.create({
  screen: {
    flex: 1,
  },
  content: {
    padding: 16,
    paddingBottom: 36,
    gap: 18,
  },
  personRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 12,
    paddingHorizontal: 14,
    paddingVertical: 11,
  },
  personInfo: {
    flex: 1,
    minWidth: 0,
    gap: 2,
  },
  hostPanels: {
    gap: 14,
  },
  iconBox: {
    width: 32,
    height: 32,
    borderRadius: 9,
    alignItems: "center",
    justifyContent: "center",
  },
});
