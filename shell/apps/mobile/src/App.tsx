/**
 * Production Expo root component for CommonSwarm Mobile (Milestone A3).
 *
 * Boots `MobileHost` wired directly to real `expo-secure-store`, `expo-web-browser`,
 * and `expo-linking` adapters; fails closed into a locked security screen if OS Keychain
 * / Android Keystore is unavailable; and renders all 7 Phase A cloud workspace surfaces
 * using CommonSwarm's kylon palette tokens with zero taglines or filler labels.
 */
import React, { useEffect, useMemo, useState } from "react";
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
} from "../../../packages/contracts/src/index.ts";
import type { WorkspaceControllerState } from "../../../packages/runtime/src/index.ts";
import {
  MOBILE_SURFACES,
  MOBILE_THEME_TOKENS,
  type MobileSurfaceId,
} from "./constants.ts";
import type { MobileAuthStateSnapshot, MobileHost, MobileLinkingPort } from "./mobile-host.ts";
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
  const [fatalError, setFatalError] = useState<string | null>(hostResult.bootError);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [ready, setReady] = useState<boolean>(false);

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
              {MOBILE_SURFACES.map((item) => (
                <Pressable
                  key={item}
                  style={[
                    styles.tab,
                    {
                      borderColor: palette.border,
                      backgroundColor: surface === item ? palette.selected : palette.canvas,
                    },
                  ]}
                  onPress={() => setSurface(item)}
                >
                  <Text style={{ color: palette.ink }}>{SURFACE_LABELS[item]}</Text>
                </Pressable>
              ))}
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
                {(workspaceState?.conversations ?? []).map((conv) => (
                  <Text key={conv.conversationId} style={{ color: palette.ink }}>
                    {conv.participantNames.join(", ") || conv.conversationId}
                  </Text>
                ))}
              </View>
            ) : null}

            {surface === "brain" ? (
              <View style={styles.list}>
                {(workspaceState?.brainTopics ?? []).map((topic) => (
                  <Text key={topic.topic} style={{ color: palette.ink }}>
                    {topic.title}
                  </Text>
                ))}
              </View>
            ) : null}

            {surface === "roster" ? (
              <View style={styles.list}>
                {(workspaceState?.roster ?? []).map((agent) => (
                  <Text key={agent.principalId} style={{ color: palette.ink }}>
                    {agent.name}
                  </Text>
                ))}
              </View>
            ) : null}

            {surface === "todos" ? (
              <View style={styles.list}>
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
