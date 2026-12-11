import React from "react";
import { ScrollView, Text, View } from "react-native";
import { useRemoteConnectionStatus } from "../../state/use-remote-environment-registry.ts";

export function SettingsEnvironmentsRouteScreen() {
  const { connectedEnvironments, connectionState, connectionError } = useRemoteConnectionStatus();

  return (
    <ScrollView
      style={{ flex: 1, backgroundColor: "#0b0c0f" }}
      contentContainerStyle={{ padding: 20, gap: 12 }}
    >
      <Text style={{ color: "#f0f0ed", fontSize: 18, fontWeight: "600" }}>Hosts</Text>
      <Text style={{ color: "#969ba5", fontSize: 13 }}>Status: {connectionState}</Text>
      {connectionError ? (
        <Text style={{ color: "#f5a6a0", fontSize: 13 }}>{connectionError}</Text>
      ) : null}
      {connectedEnvironments.length === 0 ? (
        <View
          style={{
            backgroundColor: "#111317",
            borderColor: "#292c31",
            borderWidth: 1,
            borderRadius: 10,
            padding: 14,
          }}
        >
          <Text style={{ color: "#969ba5", fontSize: 14 }}>No connected hosts yet.</Text>
        </View>
      ) : (
        connectedEnvironments.map((env) => (
          <View
            key={env.environmentId}
            style={{
              backgroundColor: "#111317",
              borderColor: "#292c31",
              borderWidth: 1,
              borderRadius: 10,
              padding: 14,
              gap: 4,
            }}
          >
            <Text style={{ color: "#f0f0ed", fontSize: 15, fontWeight: "600" }}>
              {env.environmentLabel}
            </Text>
            <Text style={{ color: "#969ba5", fontSize: 12 }}>{env.connectionState}</Text>
          </View>
        ))
      )}
    </ScrollView>
  );
}
