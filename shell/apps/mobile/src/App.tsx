/**
 * Root React Native entry component for CommonSwarm Mobile (Expo iOS / Android).
 *
 * Security & architecture invariants:
 * - Production builds ALWAYS construct `createProductionMobileHost()` wired directly to
 *   `CommonSwarmControlKey`, `expo-secure-store` (`AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY`),
 *   `expo-web-browser` (`ASWebAuthenticationSession` / Custom Tabs), and `expo-linking`.
 * - Fails closed when OS keystore is unavailable (renders fail-closed `AuthScreen`).
 * - Adaptive native navigation (`MobileNavigator`): 5-tab native stack shell on iPhone/Android
 *   phone, persistent split workspace sidebar + detail pane on iPad/tablet.
 */
import React, { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { ActivityIndicator, AppState, StatusBar, StyleSheet, View } from "react-native";
import { GestureHandlerRootView } from "react-native-gesture-handler";
import { KeyboardProvider } from "react-native-keyboard-controller";
import { SafeAreaProvider } from "react-native-safe-area-context";
import type {
  ShellAuthProvider,
  ShellSignInPurpose,
} from "../../../packages/contracts/src/index.ts";
import type { WorkspaceControllerState } from "../../../packages/runtime/src/index.ts";
import type {
  HostDeviceDescriptor,
  PinnedHostIdentity,
} from "../../../packages/session-client/src/index.ts";
import { buildMobileContextFenceKey } from "./lib/file-inspector-fence.ts";
import {
  createContextFencedWarmResumeState,
  readContextFencedWarmResume,
  reconcileHostDirectorySnapshot,
  reconcilePinnedHostSnapshot,
  writeContextFencedWarmResume,
  type ContextFencedWarmResumeState,
} from "./lib/host-fleet-model.ts";
import {
  normalizeMobileAppearanceSettings,
  normalizeMobileThreadRowPreferences,
  type MobileAppearanceSettings,
  type MobileThreadRowPreferences,
} from "./lib/mobile-25-preferences.ts";
import type {
  MobileThreadHandoffOutcome,
  ThreadHandoffStage,
} from "./lib/mobile-orchestration-model.ts";
import {
  createPreviewMobileHost,
  shouldEnablePreviewFixture,
} from "./lib/preview-fixture.ts";
import type { MobileThemePreference } from "./lib/mobile-theme.ts";
import type {
  MobileAuthStateSnapshot,
  MobileHost,
  MobileLinkingPort,
  MobileWarmResumeSummary,
} from "./mobile-host.ts";
import {
  createProductionLinkingPort,
  createProductionMobileHost,
} from "./native-adapters.ts";
import {
  MobileNavigator,
  mobileNavigationRef,
  type MobilePreviewScreen,
} from "./navigation/MobileNavigator.tsx";
import { AuthScreen } from "./screens/AuthScreen.tsx";
import { MobileHostProvider, type MobileHostContextValue } from "./screens/MobileHostContext.tsx";
import { WorkspaceSwitcherModal } from "./screens/WorkspaceHubAndSettings.tsx";
import { MobileThemeProvider, useMobileTheme } from "./ui/ThemeContext.tsx";

export interface MobileAppProps {
  readonly host?: MobileHost;
  readonly linking?: MobileLinkingPort;
}

declare const process: {
  readonly env: {
    readonly NODE_ENV?: string;
    readonly EXPO_PUBLIC_MOBILE_PREVIEW_FIXTURE?: string;
    readonly EXPO_PUBLIC_MOBILE_PREVIEW_SCREEN?: string;
  };
};

function getRuntimeEnv(): Readonly<Record<string, string | undefined>> {
  return {
    NODE_ENV: process.env.NODE_ENV,
    EXPO_PUBLIC_MOBILE_PREVIEW_FIXTURE: process.env.EXPO_PUBLIC_MOBILE_PREVIEW_FIXTURE,
    EXPO_PUBLIC_MOBILE_PREVIEW_SCREEN: process.env.EXPO_PUBLIC_MOBILE_PREVIEW_SCREEN,
  };
}

function isDevRuntime(): boolean {
  return (globalThis as { __DEV__?: boolean }).__DEV__ === true;
}

function MobileAppInner({
  host: injectedHost,
  linking: injectedLinking,
  activeHostRef,
}: MobileAppProps & {
  readonly activeHostRef: React.MutableRefObject<MobileHost | null>;
}): React.ReactElement {
  const {
    palette,
    scheme,
    setPreference,
    setTextFont,
    setMonoFont,
    setBaseFontSize,
    setCodeFontSize,
    setCodeWordBreak,
    updateThreadRowPrefs,
  } = useMobileTheme();
  const [host, setHost] = useState<MobileHost | null>(() => injectedHost ?? null);
  const [initError, setInitError] = useState<string | null>(null);
  const [ready, setReady] = useState(false);
  const [busyAuth, setBusyAuth] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [switcherOpen, setSwitcherOpen] = useState(false);
  const [fencedWarmResume, setFencedWarmResume] = useState<
    ContextFencedWarmResumeState<MobileWarmResumeSummary>
  >(() => createContextFencedWarmResumeState<MobileWarmResumeSummary>("", null));

  const linkingRef = useRef<MobileLinkingPort | null>(injectedLinking ?? null);
  if (!linkingRef.current) {
    linkingRef.current = createProductionLinkingPort();
  }
  const linking = linkingRef.current;

  useEffect(() => {
    let active = true;
    let ownedHost: MobileHost | null = null;

    const boot = async () => {
      try {
        let resolvedHost = injectedHost ?? null;
        if (!resolvedHost) {
          if (shouldEnablePreviewFixture(isDevRuntime(), getRuntimeEnv())) {
            resolvedHost = await createPreviewMobileHost();
            ownedHost = resolvedHost;
          } else {
            resolvedHost = createProductionMobileHost();
            ownedHost = resolvedHost;
            await resolvedHost.initialize();
          }
        } else {
          await resolvedHost.initialize();
        }
        if (!active) {
          ownedHost?.destroy();
          return;
        }
        const savedPrefs = resolvedHost.prefs.read();
        if (savedPrefs.theme === "dark" || savedPrefs.theme === "light" || savedPrefs.theme === "system") {
          setPreference(savedPrefs.theme);
        }
        const hydratedAppearance = normalizeMobileAppearanceSettings({
          textFont: savedPrefs.textFont,
          monoFont: savedPrefs.monoFont,
          baseFontSize: savedPrefs.baseFontSize,
          codeFontSize: savedPrefs.codeFontSize,
          codeWordBreak: savedPrefs.codeWordBreak,
        });
        setTextFont(hydratedAppearance.textFont);
        setMonoFont(hydratedAppearance.monoFont);
        setBaseFontSize(hydratedAppearance.baseFontSize);
        setCodeFontSize(hydratedAppearance.codeFontSize);
        setCodeWordBreak(hydratedAppearance.codeWordBreak);

        const hydratedRows = normalizeMobileThreadRowPreferences({
          density: savedPrefs.threadRowDensity,
          showStatus: savedPrefs.threadRowShowStatus,
          showBranch: savedPrefs.threadRowShowBranch,
          showTimestamp: savedPrefs.threadRowShowTimestamp,
          showShelves: savedPrefs.threadRowShowShelves,
          rowLayout: savedPrefs.threadRowLayout,
        });
        updateThreadRowPrefs(hydratedRows);

        activeHostRef.current = resolvedHost;
        setHost(resolvedHost);
        setInitError(null);
        setReady(true);
      } catch (err) {
        if (!active) return;
        setInitError(
          err instanceof Error ? err.message : "Secure storage is unavailable on this device.",
        );
        setReady(true);
      }
    };

    void boot();
    return () => {
      active = false;
      activeHostRef.current = null;
      ownedHost?.destroy();
    };
  }, [
    injectedHost,
    activeHostRef,
    setPreference,
    setTextFont,
    setMonoFont,
    setBaseFontSize,
    setCodeFontSize,
    setCodeWordBreak,
    updateThreadRowPrefs,
  ]);

  const [authState, setAuthState] = useState<MobileAuthStateSnapshot>(() =>
    host
      ? host.getAuthStateSnapshot()
      : { accounts: [], activeAccount: null, activeWorkspaceId: null, viewGeneration: 0 },
  );

  useEffect(() => {
    if (!host) return;
    setAuthState(host.getAuthStateSnapshot());
    const unsub = host.accounts.onChange(() => {
      setAuthState(host.getAuthStateSnapshot());
    });
    return unsub;
  }, [host]);

  useEffect(() => {
    if (!host || !ready) return;
    let detach: (() => void) | null = null;
    let active = true;
    void host
      .attachLinkingListener(linking, {
        onHandled: (outcome) => {
          if (!active) return;
          if (outcome.route === "app") {
            if (outcome.workspaceId) {
              void host.selectWorkspace(outcome.workspaceId);
            }
            if (outcome.surface && mobileNavigationRef.isReady()) {
              const nav = mobileNavigationRef as unknown as {
                navigate: (name: string, params?: unknown) => void;
              };
              if (outcome.surface === "channels") {
                nav.navigate("ChannelsTab", { screen: "ChannelsList" });
              } else if (outcome.surface === "dms") {
                nav.navigate("MessagesTab", { screen: "DirectMessagesList" });
              } else if (outcome.surface === "todos") {
                nav.navigate("WaitingTab", { screen: "WaitingQueue" });
              } else if (outcome.surface === "brain") {
                nav.navigate("BrainTab", { screen: "BrainList" });
              } else if (outcome.surface === "files") {
                nav.navigate("MoreTab", { screen: "Files" });
              } else if (outcome.surface === "roster") {
                nav.navigate("MoreTab", { screen: "Roster" });
              }
            }
          }
        },
        onRejected: (err) => {
          if (!active) return;
          setAuthError(err instanceof Error ? err.message : "Rejected incoming link.");
        },
      })
      .then((fn) => {
        if (!active) {
          fn();
        } else {
          detach = fn;
        }
      })
      .catch(() => {});

    return () => {
      active = false;
      detach?.();
    };
  }, [host, ready, linking]);

  const [controllerState, setControllerState] = useState<WorkspaceControllerState | null>(null);

  useEffect(() => {
    if (!host || !ready) return;
    const ctrl = host.controller;
    setControllerState(ctrl.getState());
    const unsub = ctrl.subscribe(() => {
      setControllerState(ctrl.getState());
    });
    if (authState.activeAccount && ctrl.getState().workspaces.length === 0) {
      void ctrl.loadAccountOverview().then(() => {
        const nextWs = ctrl.getState().workspaces[0]?.workspaceId;
        if (nextWs && !host.accounts.getActiveWorkspaceId()) {
          void host.selectWorkspace(nextWs);
        }
      });
    }
    return unsub;
  }, [host, ready, authState.activeAccount?.loginId]);

  const agentDmSnapshot = useSyncExternalStore(
    useCallback(
      (listener: () => void) => (host ? host.agentDms.subscribe(listener) : () => {}),
      [host],
    ),
    useCallback(() => (host ? host.agentDms.getSnapshot() : null), [host]),
    useCallback(() => (host ? host.agentDms.getSnapshot() : null), [host]),
  );

  const onSignIn = useCallback(
    async (provider: ShellAuthProvider, purpose: ShellSignInPurpose) => {
      if (!host || busyAuth) return;
      setBusyAuth(true);
      setAuthError(null);
      try {
        const res = await host.signInWithOAuth({ provider, purpose });
        if (res.status === "signed_in") {
          await host.controller.loadAccountOverview();
          const firstWs = host.controller.getState().workspaces[0]?.workspaceId;
          if (firstWs && !host.accounts.getActiveWorkspaceId()) {
            await host.selectWorkspace(firstWs);
          }
        }
      } catch (err) {
        setAuthError(err instanceof Error ? err.message : "Sign-in failed.");
      } finally {
        setBusyAuth(false);
      }
    },
    [host, busyAuth],
  );

  const onSwitchAccount = useCallback(
    async (loginId: string) => {
      if (!host) return;
      setAuthError(null);
      try {
        await host.switchAccount(loginId);
        await host.controller.loadAccountOverview();
      } catch (err) {
        setAuthError(err instanceof Error ? err.message : "Account switch failed.");
      }
    },
    [host],
  );

  const onSelectWorkspace = useCallback(
    async (workspaceId: string) => {
      if (!host) return;
      setAuthError(null);
      try {
        await host.selectWorkspace(workspaceId);
      } catch (err) {
        setAuthError(err instanceof Error ? err.message : "Workspace switch failed.");
      }
    },
    [host],
  );

  const onSignOut = useCallback(
    async (loginId?: string) => {
      if (!host) return;
      setAuthError(null);
      try {
        await host.signOut(loginId);
      } catch (err) {
        setAuthError(err instanceof Error ? err.message : "Sign-out failed.");
      }
    },
    [host],
  );

  const onSignOutAll = useCallback(async () => {
    if (!host) return;
    setAuthError(null);
    try {
      await host.signOutAll();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Sign-out failed.");
    }
  }, [host]);

  const onOpenExternalUrl = useCallback(
    async (url: string) => {
      if (!linking.openURL) {
        throw new Error("External link handler unavailable.");
      }
      await linking.openURL(url);
    },
    [linking],
  );

  const onJumpToBrainTopic = useCallback((topic: string, fileId?: string | null) => {
    if (mobileNavigationRef.isReady()) {
      (mobileNavigationRef as unknown as { navigate: (name: string, params?: unknown) => void }).navigate(
        "BrainTab",
        {
          screen: "BrainTopic",
          params: { topic, title: topic, fileId: fileId ?? null },
        },
      );
    }
  }, []);

  const onJumpToConversation = useCallback(
    (conversationId: string) => {
      const conv = controllerState?.conversations.find(
        (c) => c.conversationId === conversationId,
      );
      if (mobileNavigationRef.isReady()) {
        (mobileNavigationRef as unknown as { navigate: (name: string, params?: unknown) => void }).navigate(
          "MessagesTab",
          {
            screen: "Conversation",
            params: { conversationId, title: conv?.title ?? "Message" },
          },
        );
      }
    },
    [controllerState?.conversations],
  );

  const knownBrainTopics = useMemo(
    () => (controllerState?.brainTopics ?? []).map((t) => t.topic),
    [controllerState?.brainTopics],
  );

  const engineWaitingItems = agentDmSnapshot?.waitingItems ?? [];
  const waitingBadgeCount =
    engineWaitingItems.length +
    (controllerState?.waitingAsks.length ?? 0) +
    (controllerState?.waitingTodos.length ?? 0);

  const contextFenceKey = buildMobileContextFenceKey(authState);
  const lastWarmResume = useMemo(
    () =>
      authState.activeAccount
        ? readContextFencedWarmResume(fencedWarmResume, contextFenceKey)
        : null,
    [authState.activeAccount, fencedWarmResume, contextFenceKey],
  );

  const [hostDevices, setHostDevices] = useState<readonly HostDeviceDescriptor[]>([]);
  const [pinnedHosts, setPinnedHosts] = useState<readonly PinnedHostIdentity[]>([]);

  // Load authenticated host directory and locally pinned hosts strictly fenced to contextFenceKey.
  useEffect(() => {
    setHostDevices([]);
    setPinnedHosts([]);
    setFencedWarmResume(createContextFencedWarmResumeState<MobileWarmResumeSummary>(contextFenceKey, null));
    if (!host || !ready || !authState.activeAccount || !authState.activeWorkspaceId) return;
    let active = true;
    const expectedContext = {
      loginId: authState.activeAccount.loginId,
      workspaceId: authState.activeWorkspaceId,
      viewGeneration: authState.viewGeneration,
    };
    const fenceAtStart = contextFenceKey;
    void Promise.all([
      host.fetchHostDirectory(),
      host.listPinnedHosts({ expectedContext }),
    ])
      .then(([dirRes, pins]) => {
        if (!active) return;
        if (buildMobileContextFenceKey(host.getAuthStateSnapshot()) !== fenceAtStart) return;
        const nextDevices = dirRes.kind === "ok" ? dirRes.directory.devices : [];
        setHostDevices((prev) => {
          const reconciled = reconcileHostDirectorySnapshot(prev, nextDevices);
          return reconciled.rebuilt ? reconciled.devices : prev;
        });
        setPinnedHosts((prev) => {
          const reconciled = reconcilePinnedHostSnapshot(prev, pins);
          return reconciled.rebuilt ? reconciled.pinnedHosts : prev;
        });
      })
      .catch(() => {
        if (!active) return;
        setHostDevices([]);
        setPinnedHosts([]);
      });
    return () => {
      active = false;
    };
  }, [host, ready, contextFenceKey, authState.activeAccount, authState.activeWorkspaceId, authState.viewGeneration]);

  const onWarmResume = useCallback(async (): Promise<MobileWarmResumeSummary | null> => {
    if (!host || !ready || !authState.activeAccount || !authState.activeWorkspaceId) {
      return null;
    }
    const fenceAtStart = contextFenceKey;
    const summary = await host.resumeAfterDrop();
    if (
      buildMobileContextFenceKey(host.getAuthStateSnapshot()) !== fenceAtStart ||
      summary.contextFenceKey !== fenceAtStart
    ) {
      return null;
    }
    setFencedWarmResume(writeContextFencedWarmResume(fenceAtStart, summary));
    if (summary.status === "resumed") {
      if (summary.directoryRebuilt) {
        setHostDevices((prev) => {
          const reconciled = reconcileHostDirectorySnapshot(prev, summary.devices);
          return reconciled.rebuilt ? reconciled.devices : prev;
        });
      }
      if (summary.pinnedRebuilt) {
        setPinnedHosts((prev) => {
          const reconciled = reconcilePinnedHostSnapshot(prev, summary.pinnedHosts);
          return reconciled.rebuilt ? reconciled.pinnedHosts : prev;
        });
      }
    }
    return summary;
  }, [host, ready, contextFenceKey, authState.activeAccount, authState.activeWorkspaceId]);

  useEffect(() => {
    if (!host || !ready || !authState.activeAccount) return;
    if (typeof AppState?.addEventListener !== "function") return;
    let lastState = AppState.currentState ?? "active";
    const sub = AppState.addEventListener("change", (nextState) => {
      const wasBackground = lastState === "background" || lastState === "inactive";
      lastState = nextState;
      if (wasBackground && nextState === "active") {
        void onWarmResume();
      }
    });
    return () => {
      sub.remove();
    };
  }, [host, ready, authState.activeAccount, onWarmResume]);

  const onLoadHandoffTargetProjects = useCallback(
    async (opts: {
      readonly targetDeviceId: string;
      readonly targetDeviceGeneration: number;
    }) => {
      if (!host || !authState.activeAccount || !authState.activeWorkspaceId) {
        return [];
      }
      return host.listTargetHostProjects({
        expectedContext: {
          loginId: authState.activeAccount.loginId,
          workspaceId: authState.activeWorkspaceId,
          viewGeneration: authState.viewGeneration,
        },
        ...opts,
      });
    },
    [host, authState.activeAccount, authState.activeWorkspaceId, authState.viewGeneration],
  );

  const onRequestThreadHandoff = useCallback(
    async (opts: {
      readonly sourceDeviceId: string;
      readonly sourceThreadId: string;
      readonly targetDeviceId: string;
      readonly targetDeviceGeneration: number;
      readonly targetProjectId: string;
      readonly handoffId: string;
      readonly onStage?: (stage: ThreadHandoffStage) => void;
    }): Promise<MobileThreadHandoffOutcome> => {
      if (!host || !authState.activeAccount || !authState.activeWorkspaceId) {
        return { ok: false, error: "Not signed into an active workspace." };
      }
      return host.requestThreadHandoff({
        expectedContext: {
          loginId: authState.activeAccount.loginId,
          workspaceId: authState.activeWorkspaceId,
          viewGeneration: authState.viewGeneration,
        },
        ...opts,
      });
    },
    [host, authState.activeAccount, authState.activeWorkspaceId, authState.viewGeneration],
  );

  const hostContextValue = useMemo<MobileHostContextValue | null>(() => {
    if (!host || !controllerState) return null;
    return {
      host,
      authState,
      contextFenceKey,
      controllerState,
      engineWaitingItems,
      beaconsByPrincipal: agentDmSnapshot?.statusBeacons ?? {},
      hostDevices,
      pinnedHosts,
      knownBrainTopics,
      waitingBadgeCount,
      busyAuth,
      authError,
      clearAuthError: () => setAuthError(null),
      lastWarmResume,
      onWarmResume,
      onSignIn,
      onSwitchAccount,
      onSelectWorkspace,
      onSignOut,
      onSignOutAll,
      onOpenWorkspaceSwitcher: () => setSwitcherOpen(true),
      onOpenExternalUrl,
      onLoadHandoffTargetProjects,
      onRequestThreadHandoff,
      onJumpToBrainTopic,
      onJumpToConversation,
    };
  }, [
    host,
    controllerState,
    authState,
    contextFenceKey,
    engineWaitingItems,
    agentDmSnapshot?.statusBeacons,
    hostDevices,
    pinnedHosts,
    knownBrainTopics,
    waitingBadgeCount,
    busyAuth,
    authError,
    lastWarmResume,
    onWarmResume,
    onSignIn,
    onSwitchAccount,
    onSelectWorkspace,
    onSignOut,
    onSignOutAll,
    onOpenExternalUrl,
    onLoadHandoffTargetProjects,
    onRequestThreadHandoff,
    onJumpToBrainTopic,
    onJumpToConversation,
  ]);

  return (
    <View style={[styles.root, { backgroundColor: palette.canvas }]}>
      <StatusBar barStyle={scheme === "dark" ? "light-content" : "dark-content"} />
      {!ready ? (
        <View style={styles.loading}>
          <ActivityIndicator size="small" color={palette.muted} />
        </View>
      ) : initError || !host ? (
        <AuthScreen
          secureStoreUnavailable={initError ?? "Secure storage is unavailable on this device."}
          busy={false}
          error={null}
          onSignIn={() => {}}
        />
      ) : !authState.activeAccount ? (
        <AuthScreen
          busy={busyAuth}
          error={authError}
          onDismissError={() => setAuthError(null)}
          onSignIn={(provider) => void onSignIn(provider, "signed-out")}
        />
      ) : hostContextValue ? (
        <MobileHostProvider value={hostContextValue}>
          <MobileNavigator
            key={contextFenceKey}
            previewScreen={
              shouldEnablePreviewFixture(isDevRuntime(), getRuntimeEnv())
                ? (getRuntimeEnv().EXPO_PUBLIC_MOBILE_PREVIEW_SCREEN as
                    | MobilePreviewScreen
                    | undefined)
                : undefined
            }
          />
          <WorkspaceSwitcherModal
            visible={switcherOpen}
            onClose={() => setSwitcherOpen(false)}
          />
        </MobileHostProvider>
      ) : (
        <View style={styles.loading}>
          <ActivityIndicator size="small" color={palette.muted} />
        </View>
      )}
    </View>
  );
}

export function MobileApp(props: MobileAppProps): React.ReactElement {
  const activeHostRef = useRef<MobileHost | null>(props.host ?? null);
  activeHostRef.current = props.host ?? activeHostRef.current;

  const handlePreferenceChange = useCallback((next: MobileThemePreference) => {
    try {
      activeHostRef.current?.prefs.write({ theme: next });
    } catch {
      // Ignore preference write failure if host is not yet mounted.
    }
  }, []);

  const handleAppearanceChange = useCallback((next: MobileAppearanceSettings) => {
    try {
      activeHostRef.current?.prefs.write({
        textFont: next.textFont,
        monoFont: next.monoFont,
        baseFontSize: next.baseFontSize,
        codeFontSize: next.codeFontSize,
        codeWordBreak: next.codeWordBreak,
      });
    } catch {
      // Ignore preference write failure if host is not yet mounted.
    }
  }, []);

  const handleThreadRowPrefsChange = useCallback((next: MobileThreadRowPreferences) => {
    try {
      activeHostRef.current?.prefs.write({
        threadRowDensity: next.density,
        threadRowShowStatus: next.showStatus,
        threadRowShowBranch: next.showBranch,
        threadRowShowTimestamp: next.showTimestamp,
        threadRowShowShelves: next.showShelves,
        threadRowLayout: next.rowLayout,
      });
    } catch {
      // Ignore preference write failure if host is not yet mounted.
    }
  }, []);

  return (
    <GestureHandlerRootView style={styles.root}>
      <SafeAreaProvider>
        <KeyboardProvider>
          <MobileThemeProvider
            onPreferenceChange={handlePreferenceChange}
            onAppearanceChange={handleAppearanceChange}
            onThreadRowPrefsChange={handleThreadRowPrefsChange}
          >
            <MobileAppInner {...props} activeHostRef={activeHostRef} />
          </MobileThemeProvider>
        </KeyboardProvider>
      </SafeAreaProvider>
    </GestureHandlerRootView>
  );
}

const styles = StyleSheet.create({
  root: {
    flex: 1,
  },
  loading: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
  },
});

export default MobileApp;
