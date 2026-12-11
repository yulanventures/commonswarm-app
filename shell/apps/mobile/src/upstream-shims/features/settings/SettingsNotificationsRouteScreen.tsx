import React from "react";
import { Text, View } from "react-native";

export function SettingsNotificationsRouteScreen() {
  return (
    <View style={{ flex: 1, backgroundColor: "#0b0c0f", padding: 20, gap: 8 }}>
      <Text style={{ color: "#f0f0ed", fontSize: 18, fontWeight: "600" }}>Notifications</Text>
      <Text style={{ color: "#969ba5", fontSize: 14 }}>
        Opaque push wakes refresh signed-in workspaces directly from api.commonswarm.com.
      </Text>
    </View>
  );
}
