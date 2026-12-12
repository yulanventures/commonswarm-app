import React from "react";
import { Pressable, Text, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { selectedNavigationTab, visibleNavigationTabs } from "./navigation-tab-order";
import { useHiddenNavigationTabs, useNavigationTabOrder } from "./navigation-tabs";
import { useSelectWorkspaceTab } from "./useSelectWorkspaceTab";
import { useWorkspaceCompose } from "./useWorkspaceCompose";
import { useWorkspaceTabs } from "./WorkspaceTabsContext";

const TAB_SHORT_LABELS: Readonly<Record<string, string>> = {
  threads: "Agents",
  pullRequests: "PRs",
  issues: "Issues",
  workflows: "Flows",
  usage: "Usage",
  settings: "Settings",
};

/**
 * Pure React Native Alloy replacement for the upstream `T3NativeControls` SidebarTabBar
 * (used when split-view / column placement renders a tab dock on iPad / wide screens).
 */
export function WorkspaceTabDock(props: { readonly placement: "column" | "window" }) {
  const workspace = useWorkspaceTabs();
  const insets = useSafeAreaInsets();
  const order = useNavigationTabOrder();
  const hidden = useHiddenNavigationTabs();
  const selectTab = useSelectWorkspaceTab();
  const compose = useWorkspaceCompose();
  if (!workspace) return null;

  const tabs = [...visibleNavigationTabs(order, hidden), "settings" as const];
  const selected = selectedNavigationTab(
    order,
    workspace.state.selectedTab,
    workspace.settingsOpen,
    hidden,
  );

  return (
    <View
      style={{
        position: props.placement === "window" ? "absolute" : "relative",
        left: 0,
        right: 0,
        bottom: 0,
        paddingHorizontal: 12,
        paddingTop: 8,
        paddingBottom: Math.max(10, insets.bottom),
        backgroundColor: "#0b0c0f",
        borderTopWidth: 1,
        borderTopColor: "#22252a",
        flexDirection: "row",
        alignItems: "center",
        gap: 6,
      }}
    >
      <View style={{ flex: 1, flexDirection: "row", gap: 4 }}>
        {tabs.map((tab) => {
          const active = tab === selected;
          return (
            <Pressable
              key={tab}
              accessibilityRole="tab"
              accessibilityState={{ selected: active }}
              onPress={() => selectTab(tab)}
              style={{
                flex: 1,
                paddingVertical: 8,
                paddingHorizontal: 6,
                borderRadius: 10,
                alignItems: "center",
                backgroundColor: active ? "#1b1f26" : "transparent",
              }}
            >
              <Text
                numberOfLines={1}
                style={{
                  color: active ? "#d6f25c" : "#969ba5",
                  fontSize: 12,
                  fontWeight: active ? "600" : "500",
                }}
              >
                {TAB_SHORT_LABELS[tab] ?? tab}
              </Text>
            </Pressable>
          );
        })}
      </View>
      {compose ? (
        <Pressable
          accessibilityRole="button"
          accessibilityLabel={compose.label}
          onPress={compose.onPress}
          style={{
            backgroundColor: "#d6f25c",
            borderRadius: 10,
            paddingHorizontal: 12,
            paddingVertical: 8,
          }}
        >
          <Text style={{ color: "#151b0a", fontSize: 12, fontWeight: "700" }}>New</Text>
        </Pressable>
      ) : null}
    </View>
  );
}
