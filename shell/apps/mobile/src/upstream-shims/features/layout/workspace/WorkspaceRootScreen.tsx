import React, { use, useEffect, useState } from "react";
import { Pressable, Text, View, useWindowDimensions } from "react-native";
import { useNavigation } from "@react-navigation/native";
import { useKeyboardState } from "react-native-keyboard-controller";
import { SafeAreaInsetsContext, useSafeAreaInsets } from "react-native-safe-area-context";

import { CompactBrandTitle } from "../../../components/CompactBrandTitle";
import { HeaderItemsWidthContext } from "../../../native/header-items-width";
import { NativeStackScreenOptions } from "../../../native/StackHeader";
import { NATIVE_LIQUID_GLASS_SUPPORTED } from "../../../native/native-glass";
import { useNativeColumnLayoutMetrics } from "../../../native/native-layout-metrics";
import { HomeRouteScreen } from "../../home/HomeRouteScreen";
import { WorkspaceConnectionTitle } from "../../home/WorkspaceConnectionTitle";
import { IssuesScreen } from "../../issues/IssuesScreen";
import { PullRequestsScreen } from "../../pull-requests/PullRequestsScreen";
import { WorkspaceSettingsList } from "../../settings/SettingsRouteScreen";
import { openSettings } from "../../settings/settings-navigation";
import { useAdaptiveWorkspaceLayout } from "../AdaptiveWorkspaceLayout";
import { WorkspaceExtraTab } from "./WorkspaceExtraTab";
import {
  WorkspaceTabsContext,
  WorkspaceTabsProvider,
  useWorkspaceTabControls,
  useWorkspaceTabs,
} from "./WorkspaceTabsContext";
import { WorkspaceToolbar } from "./WorkspaceToolbar";
import { workspaceUsesColumns } from "./workspace-tabs-state";
import { resolveMobileTabBadges } from "../../../../lib/mobile-surfaces-model.ts";
import { MobileBrainFilesView } from "../../../../surfaces/MobileBrainFilesView.tsx";
import { MobileChannelsView } from "../../../../surfaces/MobileChannelsView.tsx";
import { MobileWaitingView } from "../../../../surfaces/MobileWaitingView.tsx";
import { useCommonSwarmAuth } from "../../cloud/CloudAuthProvider.tsx";

type CommonSwarmSurface = "agents" | "chat" | "waiting" | "brain" | "settings";

const SURFACE_TABS: ReadonlyArray<{
  readonly id: CommonSwarmSurface;
  readonly label: string;
}> = [
  { id: "agents", label: "Agents" },
  { id: "chat", label: "Chat" },
  { id: "waiting", label: "Waiting" },
  { id: "brain", label: "Brain" },
  { id: "settings", label: "Settings" },
];

const SURFACE_TITLES: Readonly<Record<CommonSwarmSurface, string>> = {
  agents: "Agents",
  chat: "Chat",
  waiting: "Waiting",
  brain: "Brain",
  settings: "Settings",
};

const STOCK_SUB_VIEW_LABELS: Readonly<Record<string, string>> = {
  pullRequests: "Pull Requests",
  issues: "Issues",
  workflows: "Workflows",
  usage: "Usage",
};

const BOTTOM_TAB_BAR_HEIGHT = 56;

function WorkspaceRootTitle(props: {
  readonly columnWidth: number;
  readonly surface: CommonSwarmSurface;
  readonly onOpenEnvironments: () => void;
}) {
  const maxWidth = Math.max(0, props.columnWidth - (use(HeaderItemsWidthContext) ?? 160));
  return (
    <View style={{ width: maxWidth, minHeight: 32, justifyContent: "center" }}>
      <WorkspaceConnectionTitle
        brand={
          <CompactBrandTitle
            accessibilityLabel={`CommonSwarm, ${SURFACE_TITLES[props.surface]}`}
            fit
          />
        }
        maxWidth={maxWidth}
        onPress={props.onOpenEnvironments}
      />
    </View>
  );
}

function WorkspaceRootContent() {
  const navigation = useNavigation();
  const { width: windowWidth } = useWindowDimensions();
  const { startNewTask } = useAdaptiveWorkspaceLayout();
  const columnMetrics = useNativeColumnLayoutMetrics();
  const width = columnMetrics?.width ?? windowWidth;
  const insets = useSafeAreaInsets();
  const keyboardHeight = useKeyboardState((keyboard) => keyboard.height);
  const workspace = useWorkspaceTabs()!;
  const controls = useWorkspaceTabControls()!;
  const { host, authState, workspaceState } = useCommonSwarmAuth();
  const [surface, setSurface] = useState<CommonSwarmSurface>("agents");

  const activeLoginId = authState.activeAccount?.loginId ?? "";
  useEffect(() => {
    setSurface("agents");
  }, [activeLoginId]);

  const badges = resolveMobileTabBadges(workspaceState);
  const stockTab = workspace.state.selectedTab;
  const showingStockSubView = surface === "agents" && stockTab !== "threads";

  const handleSelectSurface = (next: CommonSwarmSurface) => {
    setSurface(next);
    if (next === "agents") {
      controls.dispatch({ type: "select", tab: "threads" });
      return;
    }
    if (next === "waiting") {
      void host?.controller.refreshWaiting({ ifIdle: true }).catch(() => {});
    } else if (next === "brain") {
      void host?.controller.refreshFiles().catch(() => {});
    } else if (next === "chat") {
      void host?.controller.refreshConversations().catch(() => {});
    }
  };

  const handleOpenStockSubTab = (tab: "pullRequests" | "issues" | "workflows" | "usage") => {
    controls.dispatch({ type: "select", tab });
    setSurface("agents");
  };

  const bottomClearance = Math.max(insets.bottom + BOTTOM_TAB_BAR_HEIGHT, keyboardHeight) + 12;
  const context = { ...controls, bottomClearance };

  const renderHeaderTitle = () => (
    <WorkspaceRootTitle
      columnWidth={width}
      surface={surface}
      onOpenEnvironments={() => openSettings(navigation, "SettingsEnvironments")}
    />
  );

  return (
    <WorkspaceTabsContext value={context}>
      <View style={{ flex: 1, backgroundColor: "#0b0c0f" }}>
        <NativeStackScreenOptions
          optionsVersion={[surface, stockTab, width]}
          options={{
            title: SURFACE_TITLES[surface],
            headerShown: true,
            headerTransparent: NATIVE_LIQUID_GLASS_SUPPORTED,
            headerStyle: NATIVE_LIQUID_GLASS_SUPPORTED
              ? { backgroundColor: "transparent" }
              : { backgroundColor: "#0b0c0f" },
            unstable_headerLeftItems: () => [],
            headerTitle: renderHeaderTitle,
          }}
        />

        {showingStockSubView ? (
          <View
            style={{
              flexDirection: "row",
              alignItems: "center",
              justifyContent: "space-between",
              paddingHorizontal: 14,
              paddingVertical: 8,
              borderBottomWidth: 1,
              borderBottomColor: "#22252a",
              backgroundColor: "#0b0c0f",
            }}
          >
            <Pressable
              onPress={() => controls.dispatch({ type: "select", tab: "threads" })}
              style={{
                backgroundColor: "#14171c",
                borderColor: "#292c31",
                borderWidth: 1,
                borderRadius: 8,
                paddingHorizontal: 10,
                paddingVertical: 5,
              }}
            >
              <Text style={{ color: "#f0f0ed", fontSize: 12, fontWeight: "600" }}>
                Back to Agents
              </Text>
            </Pressable>
            <Text style={{ color: "#969ba5", fontSize: 13, fontWeight: "600" }}>
              {STOCK_SUB_VIEW_LABELS[stockTab] ?? stockTab}
            </Text>
          </View>
        ) : null}

        <View style={{ flex: 1 }}>
          <SafeAreaInsetsContext value={{ ...insets, bottom: 0 }}>
            {surface === "chat" ? (
              <MobileChannelsView />
            ) : surface === "waiting" ? (
              <MobileWaitingView />
            ) : surface === "brain" ? (
              <MobileBrainFilesView />
            ) : surface === "settings" ? (
              <WorkspaceSettingsList onOpenStockTab={handleOpenStockSubTab} />
            ) : stockTab === "pullRequests" ? (
              <PullRequestsScreen />
            ) : stockTab === "issues" ? (
              <IssuesScreen />
            ) : stockTab === "usage" || stockTab === "workflows" ? (
              <WorkspaceExtraTab tab={stockTab} />
            ) : (
              <HomeRouteScreen />
            )}
          </SafeAreaInsetsContext>
        </View>

        {surface === "agents" && workspaceUsesColumns(stockTab) ? (
          <WorkspaceToolbar onNewTask={startNewTask} />
        ) : null}

        <View
          style={{
            flexDirection: "row",
            alignItems: "center",
            paddingHorizontal: 8,
            paddingTop: 6,
            paddingBottom: Math.max(8, insets.bottom),
            backgroundColor: "#0b0c0f",
            borderTopWidth: 1,
            borderTopColor: "#22252a",
            gap: 4,
          }}
        >
          {SURFACE_TABS.map((tab) => {
            const active = surface === tab.id;
            const badge =
              tab.id === "chat"
                ? badges.chatUnread
                : tab.id === "waiting"
                  ? badges.waitingCount
                  : 0;
            return (
              <Pressable
                key={tab.id}
                accessibilityRole="tab"
                accessibilityState={{ selected: active }}
                onPress={() => handleSelectSurface(tab.id)}
                style={{
                  flex: 1,
                  paddingVertical: 8,
                  paddingHorizontal: 4,
                  borderRadius: 10,
                  alignItems: "center",
                  justifyContent: "center",
                  backgroundColor: active ? "#1b1f26" : "transparent",
                }}
              >
                <View style={{ flexDirection: "row", alignItems: "center", gap: 4 }}>
                  <Text
                    numberOfLines={1}
                    style={{
                      color: active ? "#d6f25c" : "#969ba5",
                      fontSize: 12,
                      fontWeight: active ? "700" : "500",
                    }}
                  >
                    {tab.label}
                  </Text>
                  {badge > 0 ? (
                    <View
                      style={{
                        backgroundColor: "#d6f25c",
                        borderRadius: 999,
                        minWidth: 16,
                        paddingHorizontal: 4,
                        paddingVertical: 1,
                        alignItems: "center",
                      }}
                    >
                      <Text style={{ color: "#151b0a", fontSize: 10, fontWeight: "700" }}>
                        {badge > 99 ? "99+" : badge}
                      </Text>
                    </View>
                  ) : null}
                </View>
              </Pressable>
            );
          })}
          {surface === "agents" ? (
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="New agent thread"
              onPress={startNewTask}
              style={{
                backgroundColor: "#d6f25c",
                borderRadius: 10,
                paddingHorizontal: 11,
                paddingVertical: 8,
              }}
            >
              <Text style={{ color: "#151b0a", fontSize: 12, fontWeight: "700" }}>+ New</Text>
            </Pressable>
          ) : null}
        </View>
      </View>
    </WorkspaceTabsContext>
  );
}

export function WorkspaceRootScreen() {
  const workspace = useWorkspaceTabControls();
  return workspace ? (
    <WorkspaceRootContent />
  ) : (
    <WorkspaceTabsProvider>
      <WorkspaceRootContent />
    </WorkspaceTabsProvider>
  );
}
