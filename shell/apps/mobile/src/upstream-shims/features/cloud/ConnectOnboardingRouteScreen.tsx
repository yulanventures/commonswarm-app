import React from "react";
import { ActivityIndicator, Pressable, Text, View } from "react-native";
import { CommonSwarmWordmark } from "../../components/CommonSwarmWordmark.tsx";
import { useCommonSwarmAuth } from "./CloudAuthProvider.tsx";

export function ConnectOnboardingRouteScreen() {
  const { authState, initError, busy, error, signIn } = useCommonSwarmAuth();
  const signedIn = authState.activeAccount !== null;

  return (
    <View
      style={{
        flex: 1,
        backgroundColor: "#0b0c0f",
        padding: 24,
        justifyContent: "center",
        gap: 16,
      }}
    >
      <View style={{ flexDirection: "row", alignItems: "center", gap: 10 }}>
        <CommonSwarmWordmark height={24} />
        <Text style={{ color: "#f0f0ed", fontSize: 22, fontWeight: "700" }}>CommonSwarm</Text>
      </View>
      {initError ? (
        <Text style={{ color: "#f5a6a0", fontSize: 14 }}>{initError}</Text>
      ) : signedIn ? (
        <Text style={{ color: "#c5ccd6", fontSize: 15 }}>
          Signed in as {authState.activeAccount?.email ?? authState.activeAccount?.label ?? "account"}.
        </Text>
      ) : (
        <View style={{ gap: 10 }}>
          {error ? <Text style={{ color: "#f5a6a0", fontSize: 13 }}>{error}</Text> : null}
          <Pressable
            disabled={busy}
            onPress={() => void signIn("github")}
            style={{
              backgroundColor: "#d6f25c",
              borderRadius: 10,
              paddingVertical: 13,
              alignItems: "center",
            }}
          >
            {busy ? (
              <ActivityIndicator color="#151b0a" />
            ) : (
              <Text style={{ color: "#151b0a", fontSize: 15, fontWeight: "600" }}>
                Sign in with GitHub
              </Text>
            )}
          </Pressable>
          <Pressable
            disabled={busy}
            onPress={() => void signIn("google")}
            style={{
              backgroundColor: "#14171c",
              borderColor: "#343944",
              borderWidth: 1,
              borderRadius: 10,
              paddingVertical: 13,
              alignItems: "center",
            }}
          >
            <Text style={{ color: "#f0f0ed", fontSize: 15, fontWeight: "600" }}>
              Sign in with Google
            </Text>
          </Pressable>
        </View>
      )}
    </View>
  );
}
