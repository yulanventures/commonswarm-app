import React, { useState } from "react";
import { Modal, Pressable, ScrollView, StyleSheet, View } from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { SHELL_OPEN_SOURCE_ATTRIBUTION } from "../../../../packages/contracts/src/index.ts";
import { AppSymbol } from "../ui/AppSymbol.tsx";
import { AppText, Button, ErrorBanner } from "../ui/Primitives.tsx";
import { useMobileTheme } from "../ui/ThemeContext.tsx";

export interface AuthScreenProps {
  readonly secureStoreUnavailable?: string | null;
  readonly busy: boolean;
  readonly error: string | null;
  readonly onSignIn: (provider: "github" | "google") => void;
  readonly onDismissError?: () => void;
}

export function AuthScreen({
  secureStoreUnavailable,
  busy,
  error,
  onSignIn,
  onDismissError,
}: AuthScreenProps): React.ReactElement {
  const { palette } = useMobileTheme();
  const [noticesOpen, setNoticesOpen] = useState(false);

  return (
    <SafeAreaView style={[styles.root, { backgroundColor: palette.canvas }]}>
      <View style={styles.center}>
        <View style={[styles.mark, { backgroundColor: palette.accent }]}>
          <AppSymbol name="workspace" size={26} color={palette.onAccent} />
        </View>

        <AppText role="largeTitle" weight="700" style={{ letterSpacing: -0.5 }}>
          CommonSwarm
        </AppText>

        {secureStoreUnavailable ? (
          <View style={styles.card}>
            <ErrorBanner message={secureStoreUnavailable} />
          </View>
        ) : (
          <View style={styles.card}>
            {error ? <ErrorBanner message={error} onDismiss={onDismissError} /> : null}
            <Button
              testID="auth-github-button"
              label="Continue with GitHub"
              tone="primary"
              fullWidth
              loading={busy}
              disabled={busy}
              onPress={() => onSignIn("github")}
            />
            <Button
              testID="auth-google-button"
              label="Continue with Google"
              tone="secondary"
              fullWidth
              disabled={busy}
              onPress={() => onSignIn("google")}
            />
          </View>
        )}
      </View>

      <View style={styles.footer}>
        <Pressable
          accessibilityRole="button"
          onPress={() => setNoticesOpen(true)}
          style={({ pressed }) => ({ opacity: pressed ? 0.6 : 1, paddingVertical: 8 })}
        >
          <AppText role="caption" tone="muted">
            Open Source Notices
          </AppText>
        </Pressable>
      </View>

      <Modal
        visible={noticesOpen}
        animationType="slide"
        presentationStyle="pageSheet"
        onRequestClose={() => setNoticesOpen(false)}
      >
        <SafeAreaView style={[styles.modalRoot, { backgroundColor: palette.canvas }]}>
          <View style={[styles.modalHeader, { borderBottomColor: palette.hairline }]}>
            <AppText role="headline" weight="600">
              Open Source Notices
            </AppText>
            <Button label="Done" size="compact" tone="ghost" onPress={() => setNoticesOpen(false)} />
          </View>
          <ScrollView contentContainerStyle={styles.modalBody}>
            <AppText role="body" tone="prose">
              {SHELL_OPEN_SOURCE_ATTRIBUTION.statement}
            </AppText>
          </ScrollView>
        </SafeAreaView>
      </Modal>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: {
    flex: 1,
    justifyContent: "space-between",
  },
  center: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 28,
    gap: 18,
  },
  mark: {
    width: 56,
    height: 56,
    borderRadius: 16,
    alignItems: "center",
    justifyContent: "center",
  },
  card: {
    width: "100%",
    maxWidth: 340,
    gap: 12,
    marginTop: 8,
  },
  footer: {
    alignItems: "center",
    paddingBottom: 16,
  },
  modalRoot: {
    flex: 1,
  },
  modalHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 18,
    paddingVertical: 14,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  modalBody: {
    padding: 20,
    gap: 12,
  },
});
