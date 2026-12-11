import React from "react";
import Constants from "expo-constants";
import { ScrollView, Text, View } from "react-native";

export function SettingsDiagnosticsRouteScreen() {
  const version = Constants.expoConfig?.version ?? "0.1.0";
  return (
    <ScrollView
      style={{ flex: 1, backgroundColor: "#0b0c0f" }}
      contentContainerStyle={{ padding: 20, gap: 10 }}
    >
      <Text style={{ color: "#f0f0ed", fontSize: 18, fontWeight: "600" }}>Diagnostics</Text>
      <View
        style={{
          backgroundColor: "#111317",
          borderColor: "#292c31",
          borderWidth: 1,
          borderRadius: 10,
          padding: 14,
          gap: 4,
        }}
      >
        <Text style={{ color: "#969ba5", fontSize: 13 }}>App version: {version}</Text>
        <Text style={{ color: "#969ba5", fontSize: 13 }}>Telemetry: disabled</Text>
      </View>
    </ScrollView>
  );
}
