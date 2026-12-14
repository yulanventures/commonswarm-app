import React, { useState } from "react";
import { Pressable, StatusBar, Text, View } from "react-native";
import { useNavigation } from "@react-navigation/native";
import { useKeyboardState } from "react-native-keyboard-controller";
import { SafeAreaInsetsContext, useSafeAreaInsets } from "react-native-safe-area-context";
import IconHome from "@tabler/icons-react-native/IconHome";
import IconMessages from "@tabler/icons-react-native/IconMessages";
import IconRobot from "@tabler/icons-react-native/IconRobot";
import IconBell from "@tabler/icons-react-native/IconBell";
import IconBrain from "@tabler/icons-react-native/IconBrain";
import IconChevronLeft from "@tabler/icons-react-native/IconChevronLeft";
import IconPlus from "@tabler/icons-react-native/IconPlus";

import { NativeStackScreenOptions } from "../../../native/StackHeader";
import { useAtomValue } from "@effect/atom-react";
import { steadyNavigationThreadShellsAtom } from "../../../state/threads";
import { useSelectWorkspaceDetail } from "./useSelectWorkspaceDetail";
import { useWorkspaceState } from "../../../state/workspace";
import { HomeRouteScreen } from "../../home/HomeRouteScreen";
import { IssuesScreen } from "../../issues/IssuesScreen";
import { PullRequestsScreen } from "../../pull-requests/PullRequestsScreen";
import { WorkspaceSettingsList } from "../../settings/SettingsRouteScreen";
import { useAdaptiveWorkspaceLayout } from "../AdaptiveWorkspaceLayout";
import { WorkspaceExtraTab } from "./WorkspaceExtraTab";
import {
  WorkspaceTabsContext,
  WorkspaceTabsProvider,
  useWorkspaceTabControls,
  useWorkspaceTabs,
} from "./WorkspaceTabsContext";
import { WorkspaceToolbar } from "./WorkspaceToolbar";
import { resolveMobileTabBadges } from "../../../../lib/mobile-surfaces-model.ts";
import { MobileBrainFilesView } from "../../../../surfaces/MobileBrainFilesView.tsx";
import { MobileChannelsView } from "../../../../surfaces/MobileChannelsView.tsx";
import { MobileWaitingView } from "../../../../surfaces/MobileWaitingView.tsx";
import { useCommonSwarmAuth } from "../../cloud/CloudAuthProvider.tsx";

const tabs = [
  { id: "home", label: "Home", Icon: IconHome },
  { id: "dms", label: "DMs", Icon: IconMessages },
  { id: "agents", label: "Agents", Icon: IconRobot },
  { id: "waiting", label: "Waiting", Icon: IconBell },
  { id: "brain", label: "Brain", Icon: IconBrain },
] as const;

type Surface = (typeof tabs)[number]["id"] | "settings" | "files";
const stockLabels = {
  pullRequests: "Pull Requests",
  issues: "Issues",
  workflows: "Workflows",
  usage: "Usage",
};

function WorkspaceRootContent() {
  const navigation = useNavigation();
  const selectDetail = useSelectWorkspaceDetail();
  const threadShells = useAtomValue(steadyNavigationThreadShellsAtom);
  const { startNewTask } = useAdaptiveWorkspaceLayout();
  const insets = useSafeAreaInsets();
  const keyboardHeight = useKeyboardState((keyboard) => keyboard.height);
  const workspace = useWorkspaceTabs()!;
  const controls = useWorkspaceTabControls()!;
  const { host, workspaceState, stockStatus, refreshHosts } = useCommonSwarmAuth();
  const [surface, setSurface] = useState<Surface>("home");
  const [homeVisit, setHomeVisit] = useState(0);
  const { state } = useWorkspaceState();
  const badges = resolveMobileTabBadges(workspaceState);
  const stockTab = workspace.state.selectedTab;
  const stockPage = surface === "agents" && stockTab !== "threads";
  const threads =
    surface === "agents" && !stockPage && state.hasConnections && !state.isLoadingConnections;
  const nativeHeader = threads || stockPage;
  const select = (next: Surface) => {
    setSurface(next);
    if (next === "agents") {
      controls.dispatch({ type: "select", tab: "threads" });
      refreshHosts();
    } else if (next === "waiting") {
      void host?.controller.refreshWaiting({ ifIdle: true }).catch(() => {});
    } else if (next === "brain" || next === "files") {
      void host?.controller.refreshFiles().catch(() => {});
    } else if (next === "home" || next === "dms") {
      if (next === "dms") {
        refreshHosts();
        void host?.controller.refreshPeople({ ifIdle: true }).catch(() => {});
      }
      setHomeVisit((n) => n + 1);
      void host?.controller.refreshConversations().catch(() => {});
    }
  };
  const stockTitle =
    stockPage && stockTab in stockLabels
      ? stockLabels[stockTab as keyof typeof stockLabels]
      : "Agents";

  return (
    <WorkspaceTabsContext value={{ ...controls, bottomClearance: 12 }}>
      <NativeStackScreenOptions
        optionsVersion={[surface, stockTab, nativeHeader]}
        options={{
          title: stockTitle,
          headerShown: nativeHeader,
          headerTransparent: false,
          statusBarStyle: nativeHeader ? "auto" : "light",
          ...(nativeHeader ? {} : { headerSearchBarOptions: undefined }),
        }}
      />
      <StatusBar barStyle={nativeHeader ? "default" : "light-content"} />
      <View
        style={{
          flex: 1,
          backgroundColor: "#0b0c0f",
          paddingTop: nativeHeader ? 0 : insets.top,
          paddingLeft: insets.left,
          paddingRight: insets.right,
        }}
      >
        {stockPage || surface === "settings" ? (
          <Pressable
            accessibilityRole="button"
            onPress={() => select(stockPage ? "settings" : "home")}
            style={{
              flexDirection: "row",
              alignItems: "center",
              minHeight: 48,
              paddingHorizontal: 12,
              gap: 6,
            }}
          >
            <IconChevronLeft color="#d6f25c" size={22} />
            <Text style={{ color: "#f0f0ed", fontSize: 17, fontWeight: "700" }}>
              {stockPage ? "Back to Settings" : "Settings"}
            </Text>
          </Pressable>
        ) : null}
        <View style={{ flex: 1 }}>
          <SafeAreaInsetsContext value={{ ...insets, bottom: 0 }}>
            {surface === "home" || surface === "dms" ? (
              <MobileChannelsView
                section={surface}
                visit={homeVisit}
                onNavigate={select}
                threadShells={threadShells}
                onOpenThread={(params) => selectDetail({ name: "Thread", params })}
                onOpenHosts={() => navigation.navigate("SettingsEnvironments")}
              />
            ) : surface === "waiting" ? (
              <MobileWaitingView />
            ) : surface === "brain" || surface === "files" ? (
              <MobileBrainFilesView key={surface} initialView={surface} />
            ) : surface === "settings" ? (
              <WorkspaceSettingsList
                onOpenStockTab={(tab) => {
                  controls.dispatch({ type: "select", tab });
                  setSurface("agents");
                }}
              />
            ) : stockTab === "pullRequests" ? (
              <PullRequestsScreen />
            ) : stockTab === "issues" ? (
              <IssuesScreen />
            ) : stockTab === "usage" || stockTab === "workflows" ? (
              <WorkspaceExtraTab tab={stockTab} />
            ) : threads ? (
              <HomeRouteScreen />
            ) : (
              <View style={{ padding: 18, gap: 12 }}>
                <Text style={{ color: "#f0f0ed", fontSize: 22, fontWeight: "700" }}>Agents</Text>
                <Text style={{ color: "#c5ccd6", fontSize: 16 }}>
                  {stockStatus.pairedCount
                    ? "Waiting for an agent host to connect"
                    : "No connected agent hosts"}
                </Text>
                <Pressable
                  accessibilityRole="button"
                  onPress={() => navigation.navigate("SettingsEnvironments")}
                  style={{ minHeight: 48, justifyContent: "center" }}
                >
                  <Text style={{ color: "#d6f25c", fontSize: 16, fontWeight: "600" }}>
                    Hosts &amp; Pairing
                  </Text>
                </Pressable>
                <Pressable
                  accessibilityRole="button"
                  onPress={refreshHosts}
                  style={{ minHeight: 44 }}
                >
                  <Text style={{ color: "#8ab2ff", fontSize: 16 }}>Refresh hosts</Text>
                </Pressable>
              </View>
            )}
          </SafeAreaInsetsContext>
        </View>
        {nativeHeader ? <WorkspaceToolbar onNewTask={startNewTask} /> : null}
        {threads && keyboardHeight === 0 ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="New agent thread"
            onPress={startNewTask}
            style={{
              position: "absolute",
              bottom: insets.bottom + 80,
              right: 18,
              padding: 14,
              borderRadius: 28,
              backgroundColor: "#d6f25c",
            }}
          >
            <IconPlus size={24} color="#151b0a" />
          </Pressable>
        ) : null}
        {keyboardHeight === 0 ? (
          <View
            style={{
              flexDirection: "row",
              paddingHorizontal: 8,
              paddingTop: 6,
              paddingBottom: Math.max(8, insets.bottom),
              borderTopWidth: 1,
              borderTopColor: "#22252a",
              backgroundColor: "#111317",
            }}
          >
            {tabs.map(({ id, label, Icon }) => {
              const active = surface === id || (surface === "files" && id === "brain");
              const count =
                id === "home" ? badges.chatUnread : id === "waiting" ? badges.waitingCount : 0;
              const color = active ? "#d6f25c" : "#969ba5";
              return (
                <Pressable
                  key={id}
                  accessibilityRole="tab"
                  accessibilityState={{ selected: active }}
                  accessibilityLabel={count ? label + ", " + count : label}
                  onPress={() => select(id)}
                  style={{
                    flex: 1,
                    minHeight: 52,
                    alignItems: "center",
                    justifyContent: "center",
                    gap: 3,
                  }}
                >
                  <View style={{ width: 23, height: 23 }}>
                    <Icon size={23} color={color} strokeWidth={active ? 2.3 : 1.8} />
                    {count > 0 ? (
                      <View
                        style={{
                          position: "absolute",
                          left: 16,
                          top: -4,
                          backgroundColor: "#d6f25c",
                          borderRadius: 10,
                          paddingHorizontal: 4,
                          minWidth: 16,
                        }}
                      >
                        <Text
                          style={{
                            color: "#151b0a",
                            fontSize: 11,
                            fontWeight: "700",
                            textAlign: "center",
                          }}
                        >
                          {count > 99 ? "99+" : count}
                        </Text>
                      </View>
                    ) : null}
                  </View>
                  <Text
                    numberOfLines={1}
                    style={{ color, fontSize: 12, fontWeight: active ? "700" : "500" }}
                  >
                    {label}
                  </Text>
                </Pressable>
              );
            })}
          </View>
        ) : null}
      </View>
    </WorkspaceTabsContext>
  );
}

export function WorkspaceRootScreen() {
  const workspace = useWorkspaceTabControls();
  const { authState } = useCommonSwarmAuth();
  const root = (
    <WorkspaceRootContent
      key={JSON.stringify([
        authState.activeAccount?.loginId,
        authState.activeWorkspaceId,
        authState.viewGeneration,
      ])}
    />
  );
  return workspace ? root : <WorkspaceTabsProvider>{root}</WorkspaceTabsProvider>;
}
