import React from "react";
import { useNavigation } from "@react-navigation/native";
import { Pressable, ScrollView, Text, View } from "react-native";
import { SHELL_OPEN_SOURCE_ATTRIBUTION } from "../../../../../../packages/contracts/src/attribution.ts";
import { useCommonSwarmAuth } from "../cloud/CloudAuthProvider.tsx";

const SETTINGS_ROWS: ReadonlyArray<{ readonly route: string; readonly label: string }> = [
  { route: "SettingsAuth", label: "Account" },
  { route: "SettingsEnvironments", label: "Hosts" },
  { route: "SettingsAppearance", label: "Appearance" },
  { route: "SettingsNotifications", label: "Notifications" },
  { route: "SettingsDiagnostics", label: "Diagnostics" },
  { route: "SettingsAbout", label: "About" },
];

export function WorkspaceSettingsList() {
  const navigation = useNavigation() as unknown as { navigate: (name: string) => void };
  const { authState } = useCommonSwarmAuth();

  return (
    <ScrollView
      style={{ flex: 1, backgroundColor: "#0b0c0f" }}
      contentContainerStyle={{ padding: 16, gap: 10 }}
    >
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
            }}
          >
            <Text style={{ color: "#f0f0ed", fontSize: 15 }}>{row.label}</Text>
            {row.route === "SettingsAuth" && authState.activeAccount?.email ? (
              <Text style={{ color: "#969ba5", fontSize: 13 }}>
                {authState.activeAccount.email}
              </Text>
            ) : null}
          </Pressable>
        ))}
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
