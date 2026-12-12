import React from "react";
import { useNavigation } from "@react-navigation/native";
import { Pressable, ScrollView, Text, View } from "react-native";
import { SHELL_OPEN_SOURCE_ATTRIBUTION } from "../../../../../../packages/contracts/src/attribution.ts";
import { useCommonSwarmAuth } from "../cloud/CloudAuthProvider.tsx";
import { useWorkspaceTabControls } from "../layout/workspace/WorkspaceTabsContext";

const SETTINGS_ROWS: ReadonlyArray<{ readonly route: string; readonly label: string }> = [
  { route: "SettingsAuth", label: "Account" },
  { route: "SettingsEnvironments", label: "Hosts & Pairing" },
  { route: "SettingsAppearance", label: "Appearance" },
  { route: "SettingsNotifications", label: "Notifications" },
  { route: "SettingsDiagnostics", label: "Diagnostics" },
  { route: "SettingsAbout", label: "About" },
];

const STOCK_VIEW_ROWS: ReadonlyArray<{
  readonly tab: "pullRequests" | "issues" | "workflows" | "usage";
  readonly label: string;
}> = [
  { tab: "pullRequests", label: "Pull Requests" },
  { tab: "issues", label: "Issues" },
  { tab: "workflows", label: "Workflows" },
  { tab: "usage", label: "Usage" },
];

export function WorkspaceSettingsList(props: {
  readonly onOpenStockTab?: (tab: "pullRequests" | "issues" | "workflows" | "usage") => void;
}) {
  const navigation = useNavigation() as unknown as { navigate: (name: string) => void };
  const { authState, workspaceState, stockStatus, selectWorkspace } = useCommonSwarmAuth();
  const controls = useWorkspaceTabControls();
  const workspaces = workspaceState?.workspaces ?? [];
  const activeWorkspace = workspaces.find((w) => w.workspaceId === authState.activeWorkspaceId);

  const openStockTab = (tab: "pullRequests" | "issues" | "workflows" | "usage") => {
    if (props.onOpenStockTab) {
      props.onOpenStockTab(tab);
      return;
    }
    controls?.dispatch({ type: "select", tab });
  };

  return (
    <ScrollView
      style={{ flex: 1, backgroundColor: "#0b0c0f" }}
      contentContainerStyle={{ padding: 16, gap: 14 }}
    >
      {workspaces.length > 0 ? (
        <View style={{ gap: 6 }}>
          <Text style={{ color: "#969ba5", fontSize: 12, fontWeight: "700", paddingHorizontal: 4 }}>
            WORKSPACE
          </Text>
          <View
            style={{
              backgroundColor: "#111317",
              borderColor: "#292c31",
              borderWidth: 1,
              borderRadius: 12,
              overflow: "hidden",
            }}
          >
            {workspaces.map((ws, idx) => {
              const selected = ws.workspaceId === activeWorkspace?.workspaceId;
              return (
                <Pressable
                  key={ws.workspaceId}
                  onPress={() => void selectWorkspace(ws.workspaceId)}
                  style={{
                    paddingHorizontal: 14,
                    paddingVertical: 12,
                    borderTopWidth: idx === 0 ? 0 : 1,
                    borderTopColor: "#22252a",
                    backgroundColor: selected ? "#1b1f26" : "transparent",
                    flexDirection: "row",
                    justifyContent: "space-between",
                    alignItems: "center",
                  }}
                >
                  <Text
                    style={{
                      color: selected ? "#d6f25c" : "#f0f0ed",
                      fontSize: 15,
                      fontWeight: selected ? "700" : "500",
                    }}
                  >
                    {ws.name}
                  </Text>
                  {selected ? (
                    <Text style={{ color: "#d6f25c", fontSize: 12, fontWeight: "700" }}>
                      Active
                    </Text>
                  ) : null}
                </Pressable>
              );
            })}
          </View>
        </View>
      ) : null}

      <View
        style={{
          backgroundColor: "#111317",
          borderColor: "#292c31",
          borderWidth: 1,
          borderRadius: 12,
          overflow: "hidden",
        }}
      >
        {SETTINGS_ROWS.map((row, idx) => (
          <Pressable
            key={row.route}
            onPress={() => navigation.navigate(row.route)}
            style={{
              paddingHorizontal: 14,
              paddingVertical: 13,
              borderTopWidth: idx === 0 ? 0 : 1,
              borderTopColor: "#22252a",
              flexDirection: "row",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 8,
            }}
          >
            <Text style={{ color: "#f0f0ed", fontSize: 15 }}>{row.label}</Text>
            {row.route === "SettingsAuth" && authState.activeAccount?.email ? (
              <Text numberOfLines={1} style={{ color: "#969ba5", fontSize: 13, maxWidth: "55%" }}>
                {authState.activeAccount.email}
              </Text>
            ) : row.route === "SettingsEnvironments" ? (
              <Text style={{ color: "#d6f25c", fontSize: 13, fontWeight: "600" }}>
                {stockStatus.pairedCount}/{stockStatus.hostCount}
              </Text>
            ) : null}
          </Pressable>
        ))}
      </View>

      <View style={{ gap: 6 }}>
        <Text style={{ color: "#969ba5", fontSize: 12, fontWeight: "700", paddingHorizontal: 4 }}>
          CODE & RUNS
        </Text>
        <View
          style={{
            backgroundColor: "#111317",
            borderColor: "#292c31",
            borderWidth: 1,
            borderRadius: 12,
            overflow: "hidden",
          }}
        >
          {STOCK_VIEW_ROWS.map((row, idx) => (
            <Pressable
              key={row.tab}
              onPress={() => openStockTab(row.tab)}
              style={{
                paddingHorizontal: 14,
                paddingVertical: 13,
                borderTopWidth: idx === 0 ? 0 : 1,
                borderTopColor: "#22252a",
                flexDirection: "row",
                justifyContent: "space-between",
                alignItems: "center",
              }}
            >
              <Text style={{ color: "#f0f0ed", fontSize: 15 }}>{row.label}</Text>
            </Pressable>
          ))}
        </View>
      </View>

      <Text style={{ color: "#777e88", fontSize: 12, lineHeight: 17, paddingHorizontal: 4 }}>
        {SHELL_OPEN_SOURCE_ATTRIBUTION.statement}
      </Text>
    </ScrollView>
  );
}

export function SettingsListScreen() {
  return <WorkspaceSettingsList />;
}

export function SettingsRouteScreen() {
  return <WorkspaceSettingsList />;
}
