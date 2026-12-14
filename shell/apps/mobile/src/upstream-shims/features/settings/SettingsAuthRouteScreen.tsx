import React, { useEffect, useState } from "react";
import { Alert, Pressable, ScrollView, Text, View } from "react-native";
import {
  isTrustResetConfirmationCurrent,
  type TrustResetConfirmation,
} from "../../../lib/trust-reset-confirmation.ts";
import { useCommonSwarmAuth } from "../cloud/CloudAuthProvider.tsx";

export function SettingsAuthRouteScreen() {
  const {
    authState,
    workspaceState,
    busy,
    error,
    signIn,
    signOut,
    signOutAll,
    switchAccount,
    selectWorkspace,
    openForgetTrustedHosts,
    forgetTrustedHosts,
  } = useCommonSwarmAuth();
  const [pendingForget, setPendingForget] = useState<TrustResetConfirmation | null>(null);
  // Checked on every render, so a confirmation opened under another login, user, workspace or
  // generation (including a same-user re-login) is never shown or accepted.
  const confirmingForget = isTrustResetConfirmationCurrent(pendingForget) ? pendingForget : null;

  useEffect(() => {
    if (pendingForget !== null && confirmingForget === null) setPendingForget(null);
  }, [pendingForget, confirmingForget]);

  const active = authState.activeAccount;
  const otherAccounts = authState.accounts.filter((acc) => acc.loginId !== active?.loginId);
  const workspaces = workspaceState?.workspaces ?? [];

  const handleConfirmForgetTrustedHosts = () => {
    const confirmation = openForgetTrustedHosts();
    if (!confirmation) return;
    if (typeof Alert?.alert === "function") {
      Alert.alert(
        "Forget trusted hosts?",
        "Removes saved host pins and control keys for this account on this device.",
        [
          { text: "Cancel", style: "cancel" },
          {
            text: "Forget",
            style: "destructive",
            onPress: () => {
              void forgetTrustedHosts(confirmation);
            },
          },
        ],
      );
      return;
    }
    setPendingForget(confirmation);
  };

  return (
    <ScrollView
      contentInsetAdjustmentBehavior="automatic"
      style={{ flex: 1, backgroundColor: "#0b0c0f" }}
      contentContainerStyle={{ padding: 16, gap: 14 }}
    >
      <Text style={{ color: "#f0f0ed", fontSize: 18, fontWeight: "700" }}>Account</Text>
      {error ? <Text style={{ color: "#f5a6a0", fontSize: 13 }}>{error}</Text> : null}

      {active ? (
        <View style={{ gap: 14 }}>
          <View
            style={{
              backgroundColor: "#111317",
              borderColor: "#292c31",
              borderWidth: 1,
              borderRadius: 12,
              padding: 14,
              gap: 4,
            }}
          >
            <Text style={{ color: "#f0f0ed", fontSize: 15, fontWeight: "700" }}>
              {active.label ?? active.email ?? "CommonSwarm account"}
            </Text>
            {active.email ? (
              <Text style={{ color: "#969ba5", fontSize: 13 }}>{active.email}</Text>
            ) : null}
          </View>

          {workspaces.length > 0 ? (
            <View style={{ gap: 8 }}>
              <Text style={{ color: "#969ba5", fontSize: 12, fontWeight: "700" }}>WORKSPACES</Text>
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
                  const selected = ws.workspaceId === authState.activeWorkspaceId;
                  return (
                    <Pressable
                      key={ws.workspaceId}
                      disabled={busy || selected}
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

          {otherAccounts.length > 0 ? (
            <View style={{ gap: 8 }}>
              <Text style={{ color: "#969ba5", fontSize: 12, fontWeight: "700" }}>
                OTHER ACCOUNTS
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
                {otherAccounts.map((acc, idx) => (
                  <Pressable
                    key={acc.loginId}
                    disabled={busy}
                    onPress={() => void switchAccount(acc.loginId)}
                    style={{
                      paddingHorizontal: 14,
                      paddingVertical: 12,
                      borderTopWidth: idx === 0 ? 0 : 1,
                      borderTopColor: "#22252a",
                      flexDirection: "row",
                      justifyContent: "space-between",
                      alignItems: "center",
                    }}
                  >
                    <Text style={{ color: "#f0f0ed", fontSize: 14, fontWeight: "600" }}>
                      {acc.email ?? acc.label ?? acc.loginId}
                    </Text>
                    <Text style={{ color: "#d6f25c", fontSize: 12, fontWeight: "600" }}>
                      Switch
                    </Text>
                  </Pressable>
                ))}
              </View>
            </View>
          ) : null}

          <View style={{ flexDirection: "row", gap: 8 }}>
            <Pressable
              disabled={busy}
              onPress={() => void signIn("github", "add-account")}
              style={{
                flex: 1,
                backgroundColor: "#14171c",
                borderColor: "#292c31",
                borderWidth: 1,
                borderRadius: 10,
                paddingVertical: 11,
                alignItems: "center",
              }}
            >
              <Text style={{ color: "#f0f0ed", fontSize: 13, fontWeight: "600" }}>
                Add GitHub
              </Text>
            </Pressable>
            <Pressable
              disabled={busy}
              onPress={() => void signIn("google", "add-account")}
              style={{
                flex: 1,
                backgroundColor: "#14171c",
                borderColor: "#292c31",
                borderWidth: 1,
                borderRadius: 10,
                paddingVertical: 11,
                alignItems: "center",
              }}
            >
              <Text style={{ color: "#f0f0ed", fontSize: 13, fontWeight: "600" }}>
                Add Google
              </Text>
            </Pressable>
          </View>

          <View style={{ gap: 8 }}>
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

            {authState.accounts.length > 1 ? (
              <Pressable
                disabled={busy}
                onPress={() => void signOutAll()}
                style={{
                  backgroundColor: "#14171c",
                  borderColor: "#6b2321",
                  borderWidth: 1,
                  borderRadius: 10,
                  paddingVertical: 11,
                  alignItems: "center",
                }}
              >
                <Text style={{ color: "#f5a6a0", fontSize: 13, fontWeight: "600" }}>
                  Sign out all accounts
                </Text>
              </Pressable>
            ) : null}

            {confirmingForget ? (
              <View style={{ flexDirection: "row", gap: 8 }}>
                <Pressable
                  disabled={busy}
                  onPress={() => {
                    setPendingForget(null);
                    void forgetTrustedHosts(confirmingForget);
                  }}
                  style={{
                    flex: 1,
                    backgroundColor: "#6b2321",
                    borderRadius: 10,
                    paddingVertical: 11,
                    alignItems: "center",
                  }}
                >
                  <Text style={{ color: "#f0f0ed", fontSize: 13, fontWeight: "700" }}>
                    Confirm reset
                  </Text>
                </Pressable>
                <Pressable
                  onPress={() => setPendingForget(null)}
                  style={{
                    flex: 1,
                    backgroundColor: "#14171c",
                    borderColor: "#292c31",
                    borderWidth: 1,
                    borderRadius: 10,
                    paddingVertical: 11,
                    alignItems: "center",
                  }}
                >
                  <Text style={{ color: "#c5ccd6", fontSize: 13, fontWeight: "600" }}>Cancel</Text>
                </Pressable>
              </View>
            ) : (
              <Pressable
                disabled={busy}
                onPress={handleConfirmForgetTrustedHosts}
                style={{
                  backgroundColor: "#14171c",
                  borderColor: "#292c31",
                  borderWidth: 1,
                  borderRadius: 10,
                  paddingVertical: 11,
                  alignItems: "center",
                }}
              >
                <Text style={{ color: "#969ba5", fontSize: 13, fontWeight: "600" }}>
                  Forget trusted hosts
                </Text>
              </Pressable>
            )}
          </View>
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
    </ScrollView>
  );
}
