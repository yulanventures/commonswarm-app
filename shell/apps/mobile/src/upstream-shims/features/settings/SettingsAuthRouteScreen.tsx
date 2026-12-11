import React from "react";
import { Pressable, Text, View } from "react-native";
import { useCommonSwarmAuth } from "../cloud/CloudAuthProvider.tsx";

export function SettingsAuthRouteScreen() {
  const { authState, busy, error, signIn, signOut } = useCommonSwarmAuth();
  const active = authState.activeAccount;

  return (
    <View style={{ flex: 1, backgroundColor: "#0b0c0f", padding: 20, gap: 14 }}>
      <Text style={{ color: "#f0f0ed", fontSize: 18, fontWeight: "600" }}>Account</Text>
      {error ? <Text style={{ color: "#f5a6a0", fontSize: 13 }}>{error}</Text> : null}
      {active ? (
        <View style={{ gap: 12 }}>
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
            <Text style={{ color: "#f0f0ed", fontSize: 15, fontWeight: "600" }}>
              {active.label ?? active.email ?? "CommonSwarm account"}
            </Text>
            {active.email ? (
              <Text style={{ color: "#969ba5", fontSize: 13 }}>{active.email}</Text>
            ) : null}
          </View>
          <Pressable
            disabled={busy}
            onPress={() => void signOut()}
            style={{
              backgroundColor: "#2a1214",
              borderColor: "#6b2321",
              borderWidth: 1,
              borderRadius: 10,
              paddingVertical: 12,
              alignItems: "center",
            }}
          >
            <Text style={{ color: "#f5a6a0", fontSize: 14, fontWeight: "600" }}>Sign out</Text>
          </Pressable>
        </View>
      ) : (
        <View style={{ gap: 10 }}>
          <Pressable
            disabled={busy}
            onPress={() => void signIn("github")}
            style={{
              backgroundColor: "#d6f25c",
              borderRadius: 10,
              paddingVertical: 12,
              alignItems: "center",
            }}
          >
            <Text style={{ color: "#151b0a", fontSize: 14, fontWeight: "600" }}>
              Sign in with GitHub
            </Text>
          </Pressable>
          <Pressable
            disabled={busy}
            onPress={() => void signIn("google")}
            style={{
              backgroundColor: "#14171c",
              borderColor: "#343944",
              borderWidth: 1,
              borderRadius: 10,
              paddingVertical: 12,
              alignItems: "center",
            }}
          >
            <Text style={{ color: "#f0f0ed", fontSize: 14, fontWeight: "600" }}>
              Sign in with Google
            </Text>
          </Pressable>
        </View>
      )}
    </View>
  );
}
