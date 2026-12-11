import React from "react";
import { Text, View } from "react-native";

export function ConnectionsNewRouteScreen() {
  return (
    <View style={{ flex: 1, backgroundColor: "#0b0c0f", padding: 20, gap: 10 }}>
      <Text style={{ color: "#f0f0ed", fontSize: 17, fontWeight: "600" }}>Hosts</Text>
      <Text style={{ color: "#969ba5", fontSize: 14 }}>
        CommonSwarm hosts connect automatically over encrypted relay after sign-in.
      </Text>
    </View>
  );
}
