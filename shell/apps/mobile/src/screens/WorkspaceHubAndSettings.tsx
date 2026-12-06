import React, { useState } from "react";
import { Modal, Pressable, ScrollView, StyleSheet, View } from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { SHELL_OPEN_SOURCE_ATTRIBUTION } from "../../../../packages/contracts/src/index.ts";
import type { MobileThemePreference } from "../lib/mobile-theme.ts";
import { AppSymbol } from "../ui/AppSymbol.tsx";
import {
  AppText,
  Avatar,
  Button,
  Chip,
  ErrorBanner,
  ListSection,
  NavigationRow,
  triggerHaptic,
} from "../ui/Primitives.tsx";
import { useMobileTheme } from "../ui/ThemeContext.tsx";
import { useMobileHost } from "./MobileHostContext.tsx";

export interface WorkspaceHubScreenProps {
  readonly onOpenFiles: () => void;
  readonly onOpenRoster: () => void;
  readonly onOpenSchedules: () => void;
  readonly onOpenUsage: () => void;
  readonly onOpenSettings: () => void;
}

export function WorkspaceHubScreen({
  onOpenFiles,
  onOpenRoster,
  onOpenSchedules,
  onOpenUsage,
  onOpenSettings,
}: WorkspaceHubScreenProps): React.ReactElement {
  const { palette } = useMobileTheme();
  const { authState, controllerState, onOpenWorkspaceSwitcher } = useMobileHost();

  const activeWorkspace = controllerState.workspaces.find(
    (w) => w.workspaceId === authState.activeWorkspaceId,
  );

  return (
    <ScrollView
      style={[styles.screen, { backgroundColor: palette.canvas }]}
      contentContainerStyle={styles.content}
    >
      <ListSection title="Workspace">
        <NavigationRow
          testID="hub-workspace-switcher"
          title={activeWorkspace?.name ?? "Select workspace"}
          subtitle={authState.activeAccount?.label ?? authState.activeAccount?.email ?? undefined}
          leading={
            <Avatar
              name={activeWorkspace?.name ?? "CS"}
              seed={activeWorkspace?.workspaceId ?? "ws"}
              size={34}
              isAgent
            />
          }
          trailing={<Chip label={`${controllerState.workspaces.length}`} />}
          isLast
          onPress={onOpenWorkspaceSwitcher}
        />
      </ListSection>

      <ListSection title="Hosts & Automation">
        <NavigationRow
          testID="hub-open-roster"
          title="Hosts & Roster"
          subtitle={`${controllerState.roster.length} agents`}
          leading={
            <View style={[styles.iconBox, { backgroundColor: palette.subtle }]}>
              <AppSymbol name="host" size={16} color={palette.secondary} />
            </View>
          }
          onPress={onOpenRoster}
        />
        <NavigationRow
          testID="hub-open-schedules"
          title="Schedules"
          leading={
            <View style={[styles.iconBox, { backgroundColor: palette.subtle }]}>
              <AppSymbol name="schedule" size={16} color={palette.secondary} />
            </View>
          }
          onPress={onOpenSchedules}
        />
        <NavigationRow
          testID="hub-open-usage"
          title="Provider Usage"
          leading={
            <View style={[styles.iconBox, { backgroundColor: palette.subtle }]}>
              <AppSymbol name="gauge" size={16} color={palette.secondary} />
            </View>
          }
          isLast
          onPress={onOpenUsage}
        />
      </ListSection>

      <ListSection title="Workspace Data">
        <NavigationRow
          testID="hub-open-files"
          title="Files"
          subtitle={`${controllerState.files.length} items`}
          leading={
            <View style={[styles.iconBox, { backgroundColor: palette.subtle }]}>
              <AppSymbol name="files" size={16} color={palette.secondary} />
            </View>
          }
          isLast
          onPress={onOpenFiles}
        />
      </ListSection>

      <ListSection title="Preferences">
        <NavigationRow
          testID="hub-open-settings"
          title="Settings"
          leading={
            <View style={[styles.iconBox, { backgroundColor: palette.subtle }]}>
              <AppSymbol name="settings" size={16} color={palette.secondary} />
            </View>
          }
          isLast
          onPress={onOpenSettings}
        />
      </ListSection>
    </ScrollView>
  );
}

export function SettingsScreen(): React.ReactElement {
  const { palette, preference, setPreference } = useMobileTheme();
  const {
    authState,
    busyAuth,
    authError,
    clearAuthError,
    onSignIn,
    onSwitchAccount,
    onSignOut,
    onSignOutAll,
  } = useMobileHost();
  const [noticesOpen, setNoticesOpen] = useState(false);

  const themeOptions: ReadonlyArray<readonly [MobileThemePreference, string]> = [
    ["system", "System"],
    ["dark", "Dark"],
    ["light", "Light"],
  ];

  return (
    <ScrollView
      style={[styles.screen, { backgroundColor: palette.canvas }]}
      contentContainerStyle={styles.content}
    >
      {authError ? <ErrorBanner message={authError} onDismiss={clearAuthError} /> : null}

      <ListSection title="Appearance">
        <View style={styles.themeRow}>
          {themeOptions.map(([value, label]) => {
            const active = preference === value;
            return (
              <Pressable
                key={value}
                testID={`theme-option-${value}`}
                onPress={() => {
                  triggerHaptic("light");
                  setPreference(value);
                }}
                style={[
                  styles.themeChip,
                  {
                    backgroundColor: active ? palette.accent : palette.subtle,
                    borderColor: active ? palette.accent : palette.border,
                  },
                ]}
              >
                <AppText
                  role="footnote"
                  weight="600"
                  style={{ color: active ? palette.onAccent : palette.ink }}
                >
                  {label}
                </AppText>
              </Pressable>
            );
          })}
        </View>
      </ListSection>

      <ListSection title="Accounts">
        {authState.accounts.map((acc, idx) => {
          const isCurrent = acc.loginId === authState.activeAccount?.loginId;
          const isLast = idx === authState.accounts.length - 1;
          return (
            <NavigationRow
              key={acc.loginId}
              title={acc.label}
              subtitle={acc.email ?? acc.userId}
              leading={<Avatar name={acc.label} seed={acc.userId} size={32} />}
              trailing={
                isCurrent ? (
                  <AppSymbol name="check" size={16} color={palette.accentInk} />
                ) : undefined
              }
              showChevron={false}
              isLast={isLast}
              onPress={() => {
                if (!isCurrent) void onSwitchAccount(acc.loginId);
              }}
            />
          );
        })}
      </ListSection>

      <View style={styles.actions}>
        <Button
          label="Add GitHub account"
          tone="secondary"
          fullWidth
          disabled={busyAuth}
          onPress={() => void onSignIn("github", "add-account")}
        />
        <Button
          label="Add Google account"
          tone="secondary"
          fullWidth
          disabled={busyAuth}
          onPress={() => void onSignIn("google", "add-account")}
        />
        <Button
          testID="settings-sign-out"
          label="Sign out"
          icon="signOut"
          tone="danger"
          fullWidth
          disabled={busyAuth}
          onPress={() => void onSignOut()}
        />
        {authState.accounts.length > 1 ? (
          <Button
            label="Sign out all accounts"
            tone="danger"
            fullWidth
            disabled={busyAuth}
            onPress={() => void onSignOutAll()}
          />
        ) : null}
      </View>

      <ListSection title="About">
        <NavigationRow
          title="Open Source Notices"
          isLast
          onPress={() => setNoticesOpen(true)}
        />
      </ListSection>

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
            <Button label="Done" tone="ghost" size="compact" onPress={() => setNoticesOpen(false)} />
          </View>
          <ScrollView contentContainerStyle={styles.content}>
            <AppText role="body" tone="prose">
              {SHELL_OPEN_SOURCE_ATTRIBUTION.statement}
            </AppText>
          </ScrollView>
        </SafeAreaView>
      </Modal>
    </ScrollView>
  );
}

export function WorkspaceSwitcherModal({
  visible,
  onClose,
}: {
  readonly visible: boolean;
  readonly onClose: () => void;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  const { authState, controllerState, onSelectWorkspace, onSwitchAccount } = useMobileHost();

  return (
    <Modal
      visible={visible}
      animationType="slide"
      presentationStyle="pageSheet"
      onRequestClose={onClose}
    >
      <SafeAreaView style={[styles.modalRoot, { backgroundColor: palette.canvas }]}>
        <View style={[styles.modalHeader, { borderBottomColor: palette.hairline }]}>
          <AppText role="headline" weight="600">
            Workspaces
          </AppText>
          <Button label="Done" tone="ghost" size="compact" onPress={onClose} />
        </View>
        <ScrollView contentContainerStyle={styles.content}>
          <ListSection title="Workspaces">
            {controllerState.workspaces.map((ws, idx) => {
              const active = ws.workspaceId === authState.activeWorkspaceId;
              const isLast = idx === controllerState.workspaces.length - 1;
              return (
                <NavigationRow
                  key={ws.workspaceId}
                  testID={`workspace-option-${ws.workspaceId}`}
                  title={ws.name}
                  subtitle={ws.role}
                  leading={<Avatar name={ws.name} seed={ws.workspaceId} size={32} isAgent />}
                  trailing={
                    active ? (
                      <AppSymbol name="check" size={16} color={palette.accentInk} />
                    ) : undefined
                  }
                  showChevron={false}
                  selected={active}
                  isLast={isLast}
                  onPress={() => {
                    void onSelectWorkspace(ws.workspaceId);
                    onClose();
                  }}
                />
              );
            })}
          </ListSection>

          {authState.accounts.length > 1 ? (
            <ListSection title="Accounts">
              {authState.accounts.map((acc, idx) => {
                const active = acc.loginId === authState.activeAccount?.loginId;
                const isLast = idx === authState.accounts.length - 1;
                return (
                  <NavigationRow
                    key={acc.loginId}
                    title={acc.label}
                    subtitle={acc.email ?? undefined}
                    leading={<Avatar name={acc.label} seed={acc.userId} size={30} />}
                    trailing={
                      active ? (
                        <AppSymbol name="check" size={16} color={palette.accentInk} />
                      ) : undefined
                    }
                    showChevron={false}
                    selected={active}
                    isLast={isLast}
                    onPress={() => {
                      void onSwitchAccount(acc.loginId);
                      onClose();
                    }}
                  />
                );
              })}
            </ListSection>
          ) : null}
        </ScrollView>
      </SafeAreaView>
    </Modal>
  );
}

const styles = StyleSheet.create({
  screen: {
    flex: 1,
  },
  content: {
    padding: 16,
    paddingBottom: 36,
    gap: 18,
  },
  iconBox: {
    width: 32,
    height: 32,
    borderRadius: 9,
    alignItems: "center",
    justifyContent: "center",
  },
  themeRow: {
    flexDirection: "row",
    gap: 8,
    padding: 12,
  },
  themeChip: {
    flex: 1,
    minHeight: 44,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth * 2,
    alignItems: "center",
    justifyContent: "center",
  },
  actions: {
    gap: 10,
  },
  modalRoot: {
    flex: 1,
  },
  modalHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 18,
    paddingVertical: 12,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
});
