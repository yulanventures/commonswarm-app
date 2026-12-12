import React from "react";
import { Pressable, Text, View } from "react-native";
import { useCommonSwarmAuth } from "../cloud/CloudAuthProvider.tsx";

export function ConnectionsNewRouteScreen() {
  const { stockStatus, refreshHosts } = useCommonSwarmAuth();

  return (
    <View style={{ flex: 1, backgroundColor: "#0b0c0f", padding: 20, gap: 14 }}>
      <Text style={{ color: "#f0f0ed", fontSize: 18, fontWeight: "700" }}>Hosts</Text>
      <View
        style={{
          backgroundColor: "#111317",
          borderColor: "#292c31",
          borderWidth: 1,
          borderRadius: 12,
          padding: 14,
          gap: 6,
        }}
      >
        <Text style={{ color: "#f0f0ed", fontSize: 14, fontWeight: "600" }}>
          {stockStatus.pairedCount} of {stockStatus.hostCount} hosts paired
        </Text>
        <Text style={{ color: "#969ba5", fontSize: 13 }}>
          Signed-in account hosts pair automatically over PQ E2EE v2 relay.
        </Text>
      </View>
      <Pressable
        onPress={refreshHosts}
        style={{
          backgroundColor: "#d6f25c",
          borderRadius: 10,
          paddingVertical: 12,
          alignItems: "center",
        }}
      >
        <Text style={{ color: "#151b0a", fontSize: 14, fontWeight: "700" }}>Refresh hosts</Text>
      </Pressable>
    </View>
  );
}
