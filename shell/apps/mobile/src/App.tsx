/**
 * Production Expo root component for CommonSwarm Mobile.
 *
 * Boots `MobileHost` wired directly to real `CommonSwarmControlKey` (non-extractable
 * iOS Secure Enclave / Keychain and AndroidKeyStore signing handles), `expo-secure-store`,
 * `expo-web-browser`, and `expo-linking` adapters; fails closed into a locked security screen
 * if OS Keychain / Android Keystore is unavailable; renders all 7 cloud workspace surfaces
 * plus native `<MobileAgentThreadView>` drill-down for Direct messages and live engine prompt
 * sync in Waiting with zero taglines or filler labels.
 */
import React, { useEffect, useMemo, useState, useSyncExternalStore } from "react";
import {
  Pressable,
  SafeAreaView,
  ScrollView,
  StyleSheet,
  Text,
  useColorScheme,
  View,
} from "react-native";
import {
  FILE_CONTENT_WARNING,
  SHELL_OPEN_SOURCE_ATTRIBUTION,
  type ConversationRecord,
} from "../../../packages/contracts/src/index.ts";
import type { WorkspaceControllerState } from "../../../packages/runtime/src/index.ts";
import {
  MOBILE_SURFACES,
  MOBILE_THEME_TOKENS,
  type MobileSurfaceId,
} from "./constants.ts";
import {
  resolveMobileDmRoute,
  type MobileDmRouteResolution,
} from "./agent-dm-model.ts";
import type { MobileAgentDmManagerSnapshot } from "./mobile-agent-dm-manager.ts";
import type { MobileAuthStateSnapshot, MobileHost, MobileLinkingPort } from "./mobile-host.ts";
import { MobileAgentThreadView, MobileWaitingEngineCard } from "./MobileAgentThreadView.tsx";
import { MobileHostPairingPanel } from "./MobileHostPairingPanel.tsx";
import { MobileHostSchedulesPanel } from "./MobileHostSchedulesPanel.tsx";
import { createProductionLinkingPort, createProductionMobileHost } from "./native-adapters.ts";

export interface MobileAppProps {
  readonly host?: MobileHost;
  readonly linking?: MobileLinkingPort;
  readonly [extraProp: string]: unknown;
}

const SURFACE_LABELS: Readonly<Record<MobileSurfaceId, string>> = Object.freeze({
  channels: "Channels",
  dms: "Direct",
  brain: "Brain",
  roster: "Roster",
  todos: "Waiting",
  files: "Files",
  invitations: "Invites",
});

const NOOP_SUBSCRIBE = (_listener: () => void): (() => void) => () => {};

const EMPTY_DM_SNAPSHOT: MobileAgentDmManagerSnapshot = Object.freeze({
  activeConversationId: null,
  activeSession: null,
  waitingItems: Object.freeze([]),
  sessionCount: 0,
  statusBeacons: Object.freeze({}),
});

const GET_EMPTY_DM_SNAPSHOT = (): MobileAgentDmManagerSnapshot => EMPTY_DM_SNAPSHOT;

const DEFAULT_FALLBACK_ROUTE: MobileDmRouteResolution = Object.freeze({
  routeKind: "async_fallback",
  fallbackReason: "unbound",
  showOwnerControls: false,
  shouldConnectRelay: false,
  hostLabel: null,
});

export function MobileApp(props: MobileAppProps = {}): React.ReactElement {
  const scheme = useColorScheme();
  const palette = scheme === "dark" ? MOBILE_THEME_TOKENS.dark : MOBILE_THEME_TOKENS.light;

  const hostResult = useMemo<{ host: MobileHost | null; bootError: string | null }>(() => {
    try {
      return { host: props.host ?? createProductionMobileHost(), bootError: null };
    } catch (error) {
      return {
        host: null,
        bootError: error instanceof Error ? error.message : "Secure credential storage is unavailable.",
      };
    }
  }, [props.host]);

  const linking = useMemo<MobileLinkingPort>(
    () => props.linking ?? createProductionLinkingPort(),
    [props.linking],
  );

  const [auth, setAuth] = useState<MobileAuthStateSnapshot | null>(() =>
    hostResult.host ? hostResult.host.getAuthStateSnapshot() : null,
  );
  const [workspaceState, setWorkspaceState] = useState<WorkspaceControllerState | null>(null);
  const [surface, setSurface] = useState<MobileSurfaceId>("channels");
  const [selectedConversationId, setSelectedConversationId] = useState<string | null>(null);
  const [fatalError, setFatalError] = useState<string | null>(hostResult.bootError);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [ready, setReady] = useState<boolean>(false);

  const agentDmSnapshot = useSyncExternalStore(
    hostResult.host ? hostResult.host.agentDms.subscribe : NOOP_SUBSCRIBE,
    hostResult.host ? hostResult.host.agentDms.getSnapshot : GET_EMPTY_DM_SNAPSHOT,
    hostResult.host ? hostResult.host.agentDms.getSnapshot : GET_EMPTY_DM_SNAPSHOT,
  );

  const contextFenceKey = `${auth?.activeAccount?.loginId ?? ""}:${auth?.activeWorkspaceId ?? ""}:${auth?.viewGeneration ?? 0}`;

  useEffect(() => {
    setSelectedConversationId(null);
  }, [contextFenceKey]);

  // Stage 2 WorkspaceStatusBeaconStore lifecycle tied strictly to active (account, workspace).
  useEffect(() => {
    const host = hostResult.host;
    if (!host || !ready || !auth?.activeAccount || !auth?.activeWorkspaceId) {
      host?.agentDms.disposeWorkspaceBeacons();
      return;
    }
    host.agentDms.syncWorkspaceBeacons();
    return () => {
      host.agentDms.disposeWorkspaceBeacons();
    };
  }, [hostResult.host, ready, contextFenceKey, auth?.activeAccount, auth?.activeWorkspaceId]);

  useEffect(() => {
    const host = hostResult.host;
    if (!host) return;

    let disposed = false;
    let detachLinking: (() => void) | null = null;
    let unsubController: (() => void) | null = null;

    const unsubAccounts = host.accounts.onChange(() => {
      if (!disposed) setAuth(host.getAuthStateSnapshot());
    });

    void (async () => {
      try {
        const snapshot = await host.initialize();
        if (disposed) return;
        setAuth(snapshot);
        setWorkspaceState(host.controller.getState());
        unsubController = host.controller.subscribe(() => {
          if (!disposed) setWorkspaceState(host.controller.getState());
        });
        setReady(true);

        detachLinking = await host.attachLinkingListener(linking, {
          onHandled: (outcome) => {
            if (disposed) return;
            setStatusError(null);
            if (outcome.route === "app") {
              if (outcome.surface) setSurface(outcome.surface);
              if (outcome.workspaceId && host.accounts.getActiveAccount()) {
                void host.selectWorkspace(outcome.workspaceId).catch((err: unknown) => {
                  if (!disposed) setStatusError(err instanceof Error ? err.message : "Failed to open workspace.");
                });
              }
            } else if (outcome.route === "invite") {
              setSurface("invitations");
            }
          },
          onRejected: (err) => {
            if (!disposed) {
              setStatusError(err instanceof Error ? err.message : "Deep link rejected.");
            }
          },
        });
      } catch (error) {
        if (!disposed) {
          setFatalError(error instanceof Error ? error.message : "Device secure storage unavailable.");
        }
      }
    })();

    return () => {
      disposed = true;
      detachLinking?.();
      unsubAccounts();
      unsubController?.();
      if (!props.host) {
        void host.destroy();
      }
    };
  }, [hostResult.host, linking, props.host]);

  if (fatalError || !hostResult.host) {
    return (
      <SafeAreaView style={[styles.container, { backgroundColor: palette.canvas }]}>
        <View style={styles.section}>
          <Text style={[styles.heading, { color: palette.ink }]}>CommonSwarm</Text>
          <Text style={[styles.errorText, { color: palette.ink }]}>{fatalError ?? "Keystore unavailable."}</Text>
        </View>
      </SafeAreaView>
    );
  }

  const host = hostResult.host;
  const activeAccount = auth?.activeAccount ?? null;

  const selectedConversation: ConversationRecord | null =
    surface === "dms" && selectedConversationId
      ? (workspaceState?.conversations ?? []).find((c) => c.conversationId === selectedConversationId) ?? null
      : null;

  const activeDmSession =
    selectedConversation && agentDmSnapshot.activeSession?.conversationId === selectedConversation.conversationId
      ? agentDmSnapshot.activeSession
      : selectedConversation
        ? host.agentDms.getSession(selectedConversation.conversationId)
        : null;

  const handleOAuth = (provider: "github" | "google") => {
    setStatusError(null);
    void host
      .signInWithOAuth({
        provider,
        purpose: activeAccount ? "add-account" : "signed-out",
      })
      .catch((err: unknown) => {
        setStatusError(err instanceof Error ? err.message : "Sign-in failed.");
      });
  };

  const handleOpenConversation = (conv: ConversationRecord) => {
    setStatusError(null);
    setSelectedConversationId(conv.conversationId);
    const pinned = host.accounts.pinContext();
    void host.agentDms
      .openConversation(conv, { roster: workspaceState?.roster })
      .then((session) => {
        if (!pinned || !pinned.isCurrent(pinned.workspaceId)) return;
        if (!session || !session.route.showOwnerControls) {
          void host.controller.selectFeed({ kind: "conversation", conversationId: conv.conversationId });
        }
      })
      .catch((err: unknown) => {
        setStatusError(err instanceof Error ? err.message : "Failed to open conversation.");
      });
  };

  const handleBackToDirectList = () => {
    host.agentDms.closeActiveConversation();
    setSelectedConversationId(null);
  };

  const handleOpenExternalUrl = async (safeUrl: string): Promise<unknown> => {
    if (!linking.openURL) {
      throw new Error("External link handler unavailable.");
    }
    return linking.openURL(safeUrl);
  };

  if (ready && activeAccount && surface === "dms" && selectedConversation) {
    const resolvedRoute =
      activeDmSession?.route ??
      resolveMobileDmRoute({
        conversation: selectedConversation,
        activeUserId: activeAccount.userId,
        roster: workspaceState?.roster,
        binding: null,
        device: null,
      }) ??
      DEFAULT_FALLBACK_ROUTE;

    const asyncSignals = (workspaceState?.signals ?? []).filter(
      (sig) => sig.conversationId === selectedConversation.conversationId,
    );

    return (
      <SafeAreaView style={[styles.container, { backgroundColor: palette.canvas }]}>
        <MobileAgentThreadView
          conversation={selectedConversation}
          route={resolvedRoute}
          store={activeDmSession?.store ?? null}
          hostShellStore={activeDmSession?.hostShellStore ?? null}
          pinnedHost={activeDmSession?.pinnedHost ?? null}
          device={activeDmSession?.device ?? null}
          localOfflineQueue={activeDmSession?.localOfflineQueue ?? []}
          asyncSignals={asyncSignals}
          palette={palette}
          onBack={handleBackToDirectList}
          onSubmitTurn={(text, opts) => host.agentDms.submitTurn(selectedConversation.conversationId, text, opts)}
          onCancelLocalOfflineTurn={(commandId) => {
            host.agentDms.cancelLocalOfflineTurn(selectedConversation.conversationId, commandId);
          }}
          onSendAsyncMessage={async (body) => {
            const currentFeed = host.controller.getState().activeFeed;
            if (
              !currentFeed ||
              currentFeed.kind !== "conversation" ||
              currentFeed.conversationId !== selectedConversation.conversationId
            ) {
              await host.controller.selectFeed({
                kind: "conversation",
                conversationId: selectedConversation.conversationId,
              });
            }
            await host.controller.postSignal({ body });
          }}
          onOpenUrl={handleOpenExternalUrl}
        />
      </SafeAreaView>
    );
  }

  const engineWaitingCount = agentDmSnapshot.waitingItems.length;

  return (
    <SafeAreaView style={[styles.container, { backgroundColor: palette.canvas }]}>
      <ScrollView contentContainerStyle={styles.scrollContent}>
        <View style={[styles.header, { borderBottomColor: palette.border }]}>
          <Text style={[styles.heading, { color: palette.ink }]}>CommonSwarm</Text>
          {activeAccount ? (
            <View style={styles.row}>
              <Text style={[styles.label, { color: palette.muted }]}>{activeAccount.label}</Text>
              <Pressable
                style={[styles.button, { borderColor: palette.border }]}
                onPress={() => {
                  setSelectedConversationId(null);
                  void host.signOut().catch((err: unknown) => {
                    setStatusError(err instanceof Error ? err.message : "Sign-out failed.");
                  });
                }}
              >
                <Text style={{ color: palette.ink }}>Sign out</Text>
              </Pressable>
            </View>
          ) : null}
        </View>

        {statusError ? (
          <View style={[styles.banner, { borderColor: palette.border }]}>
            <Text style={{ color: palette.ink }}>{statusError}</Text>
          </View>
        ) : null}

        {!ready ? (
          <View style={styles.section}>
            <Text style={{ color: palette.muted }}>Loading…</Text>
          </View>
        ) : !activeAccount ? (
          <View style={styles.section}>
            <Pressable
              style={[styles.primaryButton, { backgroundColor: palette.accent }]}
              onPress={() => handleOAuth("github")}
            >
              <Text style={styles.primaryButtonText}>Continue with GitHub</Text>
            </Pressable>
            <Pressable
              style={[styles.button, { borderColor: palette.border }]}
              onPress={() => handleOAuth("google")}
            >
              <Text style={{ color: palette.ink }}>Continue with Google</Text>
            </Pressable>
          </View>
        ) : (
          <View style={styles.section}>
            <View style={styles.tabRow}>
              {MOBILE_SURFACES.map((item) => {
                const label =
                  item === "todos" && engineWaitingCount > 0
                    ? `${SURFACE_LABELS[item]} ${engineWaitingCount}`
                    : SURFACE_LABELS[item];
                return (
                  <Pressable
                    key={item}
                    style={[
                      styles.tab,
                      {
                        borderColor: palette.border,
                        backgroundColor: surface === item ? palette.selected : palette.canvas,
                      },
                    ]}
                    onPress={() => {
                      setSurface(item);
                      if (item !== "dms") {
                        setSelectedConversationId(null);
                      }
                    }}
                  >
                    <Text style={{ color: palette.ink }}>{label}</Text>
                  </Pressable>
                );
              })}
            </View>

            {surface === "channels" ? (
              <View style={styles.list}>
                {(workspaceState?.channels ?? []).map((ch) => (
                  <Text key={ch.channelId} style={{ color: palette.ink }}>
                    #{ch.name}
                  </Text>
                ))}
              </View>
            ) : null}

            {surface === "dms" ? (
              <View style={styles.list}>
                {(workspaceState?.conversations ?? []).map((conv) => {
                  const displayName = conv.title || conv.participantNames.join(", ") || conv.conversationId;
                  const liveBeacon = conv.peerAgentId
                    ? agentDmSnapshot.statusBeacons[conv.peerAgentId.toLowerCase()] ?? null
                    : null;
                  return (
                    <Pressable
                      key={conv.conversationId}
                      style={[
                        styles.conversationRow,
                        { borderColor: palette.border, backgroundColor: palette.raised },
                      ]}
                      onPress={() => handleOpenConversation(conv)}
                    >
                      <Text numberOfLines={1} style={[styles.conversationTitle, { color: palette.ink }]}>
                        {displayName}
                      </Text>
                      <View style={styles.row}>
                        {liveBeacon ? (
                          <Text style={[styles.meta, { color: palette.muted }]}>{liveBeacon.state}</Text>
                        ) : null}
                        {conv.unreadCount > 0 ? (
                          <View style={[styles.unreadBadge, { backgroundColor: palette.accent }]}>
                            <Text style={[styles.unreadText, { color: palette.onAccent }]}>{conv.unreadCount}</Text>
                          </View>
                        ) : null}
                        <Text style={{ color: palette.muted }}>›</Text>
                      </View>
                    </Pressable>
                  );
                })}
              </View>
            ) : null}

            {surface === "brain" ? (
              <View style={styles.list}>
                {(workspaceState?.brainTopics ?? []).map((topic) => (
                  <Text key={topic.fileId ?? `${topic.channelId ?? "workspace"}:${topic.topic}`} style={{ color: palette.ink }}>
                    {topic.title}
                  </Text>
                ))}
              </View>
            ) : null}

            {surface === "roster" ? (
              <View style={styles.list}>
                <MobileHostPairingPanel
                  host={host}
                  contextKey={contextFenceKey}
                  palette={palette}
                />
                <MobileHostSchedulesPanel
                  host={host}
                  workspaceId={workspaceState?.activeWorkspaceId ?? null}
                  contextKey={contextFenceKey}
                  palette={palette}
                />
                {(workspaceState?.roster ?? []).map((agent) => {
                  const liveBeacon = agentDmSnapshot.statusBeacons[agent.principalId.toLowerCase()] ?? null;
                  return (
                    <View key={agent.principalId} style={styles.row}>
                      <Text style={{ color: palette.ink }}>{agent.name}</Text>
                      {liveBeacon ? (
                        <Text style={[styles.meta, { color: palette.muted }]}>{liveBeacon.state}</Text>
                      ) : null}
                    </View>
                  );
                })}
              </View>
            ) : null}

            {surface === "todos" ? (
              <View style={styles.list}>
                {agentDmSnapshot.waitingItems.map((item) => {
                  const session = host.agentDms.getSessionByBindingId(item.bindingId);
                  return (
                    <MobileWaitingEngineCard
                      key={item.key}
                      item={item}
                      pinnedHost={session?.pinnedHost ?? null}
                      device={session?.device ?? null}
                      palette={palette}
                      onRespondApproval={(bindingId, requestId, decision) =>
                        host.agentDms.respondWaitingApproval(bindingId, requestId, decision)
                      }
                      onRespondUserInput={(bindingId, requestId, answers) =>
                        host.agentDms.respondWaitingUserInput(bindingId, requestId, answers)
                      }
                      onRespondSecret={(input) => host.agentDms.respondWaitingSecretRequest(input)}
                    />
                  );
                })}
                {(workspaceState?.todos ?? []).map((todo) => (
                  <View key={todo.todoId} style={[styles.card, { borderColor: palette.border }]}>
                    <Text style={{ color: palette.ink }}>{todo.title}</Text>
                    {todo.kind === "approval" && todo.decisionStatus === null ? (
                      <View style={styles.row}>
                        <Pressable
                          style={[styles.primaryButton, { backgroundColor: palette.accent }]}
                          onPress={() => {
                            void host.controller.decideApproval(todo, "approve");
                          }}
                        >
                          <Text style={styles.primaryButtonText}>Approve</Text>
                        </Pressable>
                        <Pressable
                          style={[styles.button, { borderColor: palette.border }]}
                          onPress={() => {
                            void host.controller.decideApproval(todo, "decline");
                          }}
                        >
                          <Text style={{ color: palette.ink }}>Decline</Text>
                        </Pressable>
                      </View>
                    ) : null}
                  </View>
                ))}
              </View>
            ) : null}

            {surface === "files" ? (
              <View style={styles.list}>
                <Text style={[styles.meta, { color: palette.muted }]}>{FILE_CONTENT_WARNING}</Text>
                {(workspaceState?.files ?? []).map((file) => {
                  const decision = host.classifyFilePreview({
                    name: file.name,
                    declaredMimeType: file.contentType,
                    downloadUrl: file.downloadUrl,
                  });
                  return (
                    <Text key={file.fileId} style={{ color: palette.ink }}>
                      {file.name} [{decision.mode}]
                    </Text>
                  );
                })}
              </View>
            ) : null}

            {surface === "invitations" ? (
              <View style={styles.list}>
                {/* Joining a workspace is a review with consent. That review is in the web app;
                    this screen never listed enough to decide on, so it points there instead. */}
                <Text style={{ color: palette.ink }}>Review invitations in the web app.</Text>
              </View>
            ) : null}
          </View>
        )}

        <View style={[styles.footer, { borderTopColor: palette.border }]}>
          <Text style={[styles.meta, { color: palette.muted }]}>
            {SHELL_OPEN_SOURCE_ATTRIBUTION.statement}
          </Text>
        </View>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1 },
  scrollContent: { padding: 16, gap: 16 },
  header: { flexDirection: "row", justifyContent: "space-between", alignItems: "center", paddingBottom: 12, borderBottomWidth: 1 },
  heading: { fontSize: 20, fontWeight: "600" },
  section: { gap: 12 },
  row: { flexDirection: "row", alignItems: "center", gap: 8 },
  tabRow: { flexDirection: "row", flexWrap: "wrap", gap: 8 },
  tab: { paddingHorizontal: 10, paddingVertical: 6, borderRadius: 6, borderWidth: 1 },
  list: { gap: 8 },
  conversationRow: {
    minHeight: 48,
    paddingHorizontal: 12,
    paddingVertical: 10,
    borderRadius: 10,
    borderWidth: 1,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  conversationTitle: { flex: 1, fontSize: 15, fontWeight: "500" },
  unreadBadge: {
    minWidth: 22,
    paddingHorizontal: 6,
    paddingVertical: 2,
    borderRadius: 999,
    alignItems: "center",
  },
  unreadText: { fontSize: 12, fontWeight: "600" },
  card: { padding: 12, borderRadius: 8, borderWidth: 1, gap: 8 },
  banner: { padding: 10, borderRadius: 6, borderWidth: 1 },
  primaryButton: { paddingHorizontal: 14, paddingVertical: 10, borderRadius: 6, alignItems: "center" },
  primaryButtonText: { color: "#ffffff", fontWeight: "600" },
  button: { paddingHorizontal: 12, paddingVertical: 8, borderRadius: 6, borderWidth: 1, alignItems: "center" },
  label: { fontSize: 13 },
  errorText: { fontSize: 14 },
  meta: { fontSize: 12 },
  footer: { paddingTop: 12, borderTopWidth: 1 },
});

export default MobileApp;
