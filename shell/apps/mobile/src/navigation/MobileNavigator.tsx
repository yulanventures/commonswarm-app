import React, { useCallback, useMemo, useState } from "react";
import {
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  useWindowDimensions,
  View,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { createBottomTabNavigator } from "@react-navigation/bottom-tabs";
import {
  NavigationContainer,
  createNavigationContainerRef,
} from "@react-navigation/native";
import { createNativeStackNavigator } from "@react-navigation/native-stack";
import type {
  BrainTopicSummary,
  ChannelRecord,
  ConversationRecord,
  SignalRecord,
} from "../../../../packages/contracts/src/index.ts";
import { deriveMobileShellLayout } from "../lib/mobile-format.ts";
import { AppSymbol, type AppSymbolId } from "../ui/AppSymbol.tsx";
import {
  AppText,
  Avatar,
  ScreenHeaderButton,
  triggerHaptic,
} from "../ui/Primitives.tsx";
import { useMobileTheme } from "../ui/ThemeContext.tsx";
import { BrainListScreen, BrainTopicScreen } from "../screens/BrainScreens.tsx";
import {
  ChannelsListScreen,
  ChannelThreadScreen,
  ChannelTimelineScreen,
} from "../screens/ChannelsScreens.tsx";
import { FilesScreen } from "../screens/FilesScreen.tsx";
import {
  ConversationScreen,
  DirectMessagesScreen,
} from "../screens/MessagesScreens.tsx";
import { useMobileHost } from "../screens/MobileHostContext.tsx";
import { ProviderUsageScreen } from "../screens/ProviderUsageScreen.tsx";
import { RosterAndHostsScreen } from "../screens/RosterAndHostsScreen.tsx";
import { SchedulesScreen } from "../screens/SchedulesScreen.tsx";
import { WaitingScreen } from "../screens/WaitingScreens.tsx";
import {
  SettingsScreen,
  WorkspaceHubScreen,
} from "../screens/WorkspaceHubAndSettings.tsx";

export type ChannelsStackParamList = {
  ChannelsList: undefined;
  ChannelTimeline: { readonly channelId: string; readonly channelName: string };
  ChannelThread: { readonly rootSignalId: string; readonly channelName: string };
};

export type MessagesStackParamList = {
  DirectMessagesList: undefined;
  Conversation: { readonly conversationId: string; readonly title: string };
};

export type WaitingStackParamList = {
  WaitingQueue: undefined;
};

export type BrainStackParamList = {
  BrainList: undefined;
  BrainTopic: { readonly topic: string; readonly title: string; readonly fileId?: string | null };
};

export type MoreStackParamList = {
  WorkspaceHub: undefined;
  Files: undefined;
  Roster: undefined;
  Schedules: undefined;
  Usage: undefined;
  Settings: undefined;
};

export type RootTabParamList = {
  ChannelsTab: undefined;
  MessagesTab: undefined;
  WaitingTab: undefined;
  BrainTab: undefined;
  MoreTab: undefined;
};

const ChannelsStack = createNativeStackNavigator<ChannelsStackParamList>();
const MessagesStack = createNativeStackNavigator<MessagesStackParamList>();
const WaitingStack = createNativeStackNavigator<WaitingStackParamList>();
const BrainStack = createNativeStackNavigator<BrainStackParamList>();
const MoreStack = createNativeStackNavigator<MoreStackParamList>();
const Tab = createBottomTabNavigator<RootTabParamList>();

export const mobileNavigationRef = createNavigationContainerRef<RootTabParamList>();

function WorkspaceHeaderButton(): React.ReactElement {
  const { palette } = useMobileTheme();
  const { authState, controllerState, onOpenWorkspaceSwitcher } = useMobileHost();
  const activeWorkspace = controllerState.workspaces.find(
    (w) => w.workspaceId === authState.activeWorkspaceId,
  );
  const label = activeWorkspace?.name ?? "CommonSwarm";

  return (
    <Pressable
      testID="header-workspace-switcher"
      accessibilityRole="button"
      accessibilityLabel={`Workspace ${label}`}
      onPress={() => {
        triggerHaptic("light");
        onOpenWorkspaceSwitcher();
      }}
      style={({ pressed }) => [
        styles.wsButton,
        Platform.OS !== "ios" && {
          backgroundColor: pressed ? palette.subtle : palette.elevated,
          borderColor: palette.hairline,
          borderWidth: StyleSheet.hairlineWidth,
        },
        Platform.OS === "ios" && { opacity: pressed ? 0.65 : 1 },
      ]}
    >
      <Avatar
        name={label}
        seed={activeWorkspace?.workspaceId ?? "ws"}
        size={22}
        isAgent
      />
      <AppSymbol name="chevronDown" size={11} color={palette.muted} />
    </Pressable>
  );
}

export type MobilePreviewScreen =
  | "channels"
  | "channel-timeline"
  | "channel-thread"
  | "messages"
  | "agent-thread"
  | "waiting"
  | "brain"
  | "brain-topic"
  | "more"
  | "files"
  | "roster"
  | "schedules"
  | "usage"
  | "settings";

function ChannelsTabNavigator({
  previewScreen,
}: {
  readonly previewScreen?: MobilePreviewScreen;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  const { controllerState } = useMobileHost();
  const [createOpen, setCreateOpen] = useState(false);
  const firstChannel = controllerState.channels[0];

  const initialRouteName: keyof ChannelsStackParamList =
    previewScreen === "channel-timeline" && firstChannel
      ? "ChannelTimeline"
      : "ChannelsList";

  return (
    <ChannelsStack.Navigator
      initialRouteName={initialRouteName}
      screenOptions={{
        headerStyle: { backgroundColor: palette.canvas },
        headerTintColor: palette.ink,
        headerShadowVisible: false,
        contentStyle: { backgroundColor: palette.canvas },
      }}
    >
      <ChannelsStack.Screen
        name="ChannelsList"
        options={{
          title: "Channels",
          headerLeft: () => <WorkspaceHeaderButton />,
          headerRight: () => (
            <ScreenHeaderButton
              testID="channels-new-button"
              icon="plus"
              onPress={() => setCreateOpen(true)}
            />
          ),
        }}
      >
        {({ navigation }) => (
          <ChannelsListScreen
            createModalOpen={createOpen}
            onCloseCreateModal={() => setCreateOpen(false)}
            onSelectChannel={(ch: ChannelRecord) =>
              navigation.navigate("ChannelTimeline", {
                channelId: ch.channelId,
                channelName: ch.name,
              })
            }
          />
        )}
      </ChannelsStack.Screen>

      <ChannelsStack.Screen
        name="ChannelTimeline"
        initialParams={
          firstChannel
            ? { channelId: firstChannel.channelId, channelName: firstChannel.name }
            : undefined
        }
        options={({ route }) => ({
          title: `#${route.params.channelName}`,
          headerBackButtonDisplayMode: "minimal",
        })}
      >
        {({ route, navigation }) => (
          <ChannelTimelineScreen
            channelId={route.params.channelId}
            channelName={route.params.channelName}
            onOpenThread={(root: SignalRecord) =>
              navigation.navigate("ChannelThread", {
                rootSignalId: root.id,
                channelName: route.params.channelName,
              })
            }
          />
        )}
      </ChannelsStack.Screen>

      <ChannelsStack.Screen
        name="ChannelThread"
        options={{
          title: "Thread",
          headerBackButtonDisplayMode: "minimal",
        }}
      >
        {({ route }) => <ChannelThreadScreen rootSignalId={route.params.rootSignalId} />}
      </ChannelsStack.Screen>
    </ChannelsStack.Navigator>
  );
}

function MessagesTabNavigator({
  previewScreen,
}: {
  readonly previewScreen?: MobilePreviewScreen;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  const { controllerState } = useMobileHost();
  const firstAgentDm =
    controllerState.conversations.find((c) => Boolean(c.peerAgentId)) ??
    controllerState.conversations[0];
  const initialRouteName: keyof MessagesStackParamList =
    previewScreen === "agent-thread" && firstAgentDm
      ? "Conversation"
      : "DirectMessagesList";

  return (
    <MessagesStack.Navigator
      initialRouteName={initialRouteName}
      screenOptions={{
        headerStyle: { backgroundColor: palette.canvas },
        headerTintColor: palette.ink,
        headerShadowVisible: false,
        contentStyle: { backgroundColor: palette.canvas },
      }}
    >
      <MessagesStack.Screen
        name="DirectMessagesList"
        options={{
          title: "Messages",
          headerLeft: () => <WorkspaceHeaderButton />,
        }}
      >
        {({ navigation }) => (
          <DirectMessagesScreen
            onSelectConversation={(conv: ConversationRecord) =>
              navigation.navigate("Conversation", {
                conversationId: conv.conversationId,
                title: conv.title,
              })
            }
          />
        )}
      </MessagesStack.Screen>

      <MessagesStack.Screen
        name="Conversation"
        initialParams={
          firstAgentDm
            ? { conversationId: firstAgentDm.conversationId, title: firstAgentDm.title }
            : undefined
        }
        options={({ route }) => ({
          title: route.params.title,
          headerBackButtonDisplayMode: "minimal",
        })}
      >
        {({ route, navigation }) => (
          <ConversationScreen
            conversationId={route.params.conversationId}
            onBack={() =>
              navigation.canGoBack()
                ? navigation.goBack()
                : navigation.navigate("DirectMessagesList")
            }
          />
        )}
      </MessagesStack.Screen>
    </MessagesStack.Navigator>
  );
}

function WaitingTabNavigator(): React.ReactElement {
  const { palette } = useMobileTheme();
  const [createOpen, setCreateOpen] = useState(false);

  return (
    <WaitingStack.Navigator
      screenOptions={{
        headerStyle: { backgroundColor: palette.canvas },
        headerTintColor: palette.ink,
        headerShadowVisible: false,
        contentStyle: { backgroundColor: palette.canvas },
      }}
    >
      <WaitingStack.Screen
        name="WaitingQueue"
        options={{
          title: "Waiting",
          headerLeft: () => <WorkspaceHeaderButton />,
          headerRight: () => (
            <ScreenHeaderButton
              testID="waiting-new-todo"
              icon="plus"
              onPress={() => setCreateOpen(true)}
            />
          ),
        }}
      >
        {() => (
          <WaitingScreen
            createModalOpen={createOpen}
            onCloseCreateModal={() => setCreateOpen(false)}
          />
        )}
      </WaitingStack.Screen>
    </WaitingStack.Navigator>
  );
}

function BrainTabNavigator({
  previewScreen,
}: {
  readonly previewScreen?: MobilePreviewScreen;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  const { controllerState } = useMobileHost();
  const firstTopic = controllerState.brainTopics[0];
  const initialRouteName: keyof BrainStackParamList =
    previewScreen === "brain-topic" && firstTopic ? "BrainTopic" : "BrainList";

  return (
    <BrainStack.Navigator
      initialRouteName={initialRouteName}
      screenOptions={{
        headerStyle: { backgroundColor: palette.canvas },
        headerTintColor: palette.ink,
        headerShadowVisible: false,
        contentStyle: { backgroundColor: palette.canvas },
      }}
    >
      <BrainStack.Screen
        name="BrainList"
        options={{
          title: "Brain",
          headerLeft: () => <WorkspaceHeaderButton />,
        }}
      >
        {({ navigation }) => (
          <BrainListScreen
            onOpenTopic={(topic: BrainTopicSummary) =>
              navigation.navigate("BrainTopic", {
                topic: topic.topic,
                title: topic.title,
                fileId: topic.fileId ?? null,
              })
            }
          />
        )}
      </BrainStack.Screen>

      <BrainStack.Screen
        name="BrainTopic"
        initialParams={
          firstTopic
            ? { topic: firstTopic.topic, title: firstTopic.title, fileId: firstTopic.fileId ?? null }
            : undefined
        }
        options={({ route }) => ({
          title: route.params.title,
          headerBackButtonDisplayMode: "minimal",
        })}
      >
        {({ route, navigation }) => (
          <BrainTopicScreen
            topic={route.params.topic}
            fileId={route.params.fileId}
            onOpenLinkedTopic={(nextTopic: string) =>
              navigation.push("BrainTopic", {
                topic: nextTopic,
                title: nextTopic,
              })
            }
          />
        )}
      </BrainStack.Screen>
    </BrainStack.Navigator>
  );
}

function MoreTabNavigator({
  previewScreen,
}: {
  readonly previewScreen?: MobilePreviewScreen;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  const initialRouteName: keyof MoreStackParamList =
    previewScreen === "files"
      ? "Files"
      : previewScreen === "roster"
        ? "Roster"
        : previewScreen === "schedules"
          ? "Schedules"
          : previewScreen === "usage"
            ? "Usage"
            : previewScreen === "settings"
              ? "Settings"
              : "WorkspaceHub";

  return (
    <MoreStack.Navigator
      initialRouteName={initialRouteName}
      screenOptions={{
        headerStyle: { backgroundColor: palette.canvas },
        headerTintColor: palette.ink,
        headerShadowVisible: false,
        contentStyle: { backgroundColor: palette.canvas },
      }}
    >
      <MoreStack.Screen
        name="WorkspaceHub"
        options={{
          title: "More",
          headerLeft: () => <WorkspaceHeaderButton />,
        }}
      >
        {({ navigation }) => (
          <WorkspaceHubScreen
            onOpenFiles={() => navigation.navigate("Files")}
            onOpenRoster={() => navigation.navigate("Roster")}
            onOpenSchedules={() => navigation.navigate("Schedules")}
            onOpenUsage={() => navigation.navigate("Usage")}
            onOpenSettings={() => navigation.navigate("Settings")}
          />
        )}
      </MoreStack.Screen>
      <MoreStack.Screen
        name="Files"
        options={{ title: "Files", headerBackButtonDisplayMode: "minimal" }}
        component={FilesScreen}
      />
      <MoreStack.Screen
        name="Roster"
        options={{ title: "Hosts & Roster", headerBackButtonDisplayMode: "minimal" }}
      >
        {({ navigation }) => (
          <RosterAndHostsScreen
            onOpenSchedules={() => navigation.navigate("Schedules")}
            onOpenUsage={() => navigation.navigate("Usage")}
          />
        )}
      </MoreStack.Screen>
      <MoreStack.Screen
        name="Schedules"
        options={{ title: "Schedules", headerBackButtonDisplayMode: "minimal" }}
        component={SchedulesScreen}
      />
      <MoreStack.Screen
        name="Usage"
        options={{ title: "Provider Usage", headerBackButtonDisplayMode: "minimal" }}
        component={ProviderUsageScreen}
      />
      <MoreStack.Screen
        name="Settings"
        options={{ title: "Settings", headerBackButtonDisplayMode: "minimal" }}
        component={SettingsScreen}
      />
    </MoreStack.Navigator>
  );
}

/* ---------------- Adaptive iPad / Tablet Split Shell ---------------- */

type TabletSurface =
  | "channels"
  | "dms"
  | "waiting"
  | "brain"
  | "files"
  | "roster"
  | "schedules"
  | "usage"
  | "settings";

function resolveInitialTabletSurface(previewScreen?: MobilePreviewScreen): TabletSurface {
  if (previewScreen === "messages" || previewScreen === "agent-thread") return "dms";
  if (previewScreen === "waiting") return "waiting";
  if (previewScreen === "brain" || previewScreen === "brain-topic") return "brain";
  if (previewScreen === "files") return "files";
  if (previewScreen === "roster") return "roster";
  if (previewScreen === "schedules") return "schedules";
  if (previewScreen === "usage") return "usage";
  if (previewScreen === "settings") return "settings";
  return "channels";
}

function TabletSplitShell({
  sidebarWidth,
  previewScreen,
}: {
  readonly sidebarWidth: number;
  readonly previewScreen?: MobilePreviewScreen;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  const {
    authState,
    controllerState,
    waitingBadgeCount,
    onOpenWorkspaceSwitcher,
  } = useMobileHost();

  const [surface, setSurface] = useState<TabletSurface>(() =>
    resolveInitialTabletSurface(previewScreen),
  );
  const [selectedChannel, setSelectedChannel] = useState<ChannelRecord | null>(null);
  const [threadRootId, setThreadRootId] = useState<string | null>(null);
  const [selectedConversationId, setSelectedConversationId] = useState<string | null>(null);
  const [selectedBrainTopic, setSelectedBrainTopic] = useState<{
    readonly topic: string;
    readonly fileId?: string | null;
  } | null>(null);
  const [createChannelOpen, setCreateChannelOpen] = useState(false);
  const [createTodoOpen, setCreateTodoOpen] = useState(false);

  const activeWorkspace = controllerState.workspaces.find(
    (w) => w.workspaceId === authState.activeWorkspaceId,
  );

  const activeChannel = useMemo(
    () =>
      selectedChannel
        ? controllerState.channels.find((c) => c.channelId === selectedChannel.channelId) ??
          selectedChannel
        : controllerState.channels[0] ?? null,
    [selectedChannel, controllerState.channels],
  );

  const navItems: ReadonlyArray<{
    readonly id: TabletSurface;
    readonly label: string;
    readonly icon: AppSymbolId;
    readonly badge?: number;
  }> = [
    { id: "channels", label: "Channels", icon: "channels" },
    { id: "dms", label: "Messages", icon: "messages" },
    { id: "waiting", label: "Waiting", icon: "waiting", badge: waitingBadgeCount },
    { id: "brain", label: "Brain", icon: "brain" },
    { id: "files", label: "Files", icon: "files" },
    { id: "roster", label: "Hosts & Roster", icon: "host" },
    { id: "schedules", label: "Schedules", icon: "schedule" },
    { id: "usage", label: "Provider Usage", icon: "gauge" },
    { id: "settings", label: "Settings", icon: "settings" },
  ];

  const handleSelectSurface = useCallback((next: TabletSurface) => {
    triggerHaptic("light");
    setSurface(next);
    setThreadRootId(null);
  }, []);

  return (
    <SafeAreaView style={[styles.tabletRoot, { backgroundColor: palette.canvas }]}>
      <View
        style={[
          styles.tabletSidebar,
          {
            width: sidebarWidth,
            backgroundColor: palette.rail,
            borderRightColor: palette.hairline,
          },
        ]}
      >
        <Pressable
          onPress={onOpenWorkspaceSwitcher}
          style={[styles.tabletWsHeader, { borderBottomColor: palette.hairline }]}
        >
          <Avatar
            name={activeWorkspace?.name ?? "CS"}
            seed={activeWorkspace?.workspaceId ?? "ws"}
            size={30}
            isAgent
          />
          <View style={{ flex: 1, minWidth: 0 }}>
            <AppText role="body" weight="700" numberOfLines={1}>
              {activeWorkspace?.name ?? "CommonSwarm"}
            </AppText>
            <AppText role="micro" tone="muted" numberOfLines={1}>
              {authState.activeAccount?.label ?? ""}
            </AppText>
          </View>
          <AppSymbol name="chevronDown" size={14} color={palette.muted} />
        </Pressable>

        <ScrollView contentContainerStyle={styles.tabletSidebarBody}>
          <View style={styles.tabletNavGroup}>
            {navItems.map((item) => {
              const active = surface === item.id;
              return (
                <Pressable
                  key={item.id}
                  onPress={() => handleSelectSurface(item.id)}
                  style={[
                    styles.tabletNavRow,
                    active && { backgroundColor: palette.selected },
                  ]}
                >
                  <AppSymbol
                    name={item.icon}
                    size={17}
                    filled={active}
                    color={active ? palette.accentInk : palette.secondary}
                  />
                  <AppText
                    role="footnote"
                    weight={active ? "600" : "500"}
                    style={{ flex: 1 }}
                    numberOfLines={1}
                  >
                    {item.label}
                  </AppText>
                  {item.badge && item.badge > 0 ? (
                    <View style={[styles.tabletBadge, { backgroundColor: palette.needsYouSurface }]}>
                      <Text style={{ fontSize: 11, fontWeight: "700", color: palette.needsYouInk }}>
                        {item.badge}
                      </Text>
                    </View>
                  ) : null}
                </Pressable>
              );
            })}
          </View>

          {controllerState.channels.length > 0 ? (
            <View style={styles.tabletSubList}>
              <View style={styles.tabletSubHeader}>
                <AppText role="micro" weight="600" tone="muted" style={{ letterSpacing: 0.4 }}>
                  CHANNELS
                </AppText>
                <ScreenHeaderButton icon="plus" onPress={() => setCreateChannelOpen(true)} />
              </View>
              {controllerState.channels.map((ch) => {
                const active = surface === "channels" && activeChannel?.channelId === ch.channelId;
                return (
                  <Pressable
                    key={ch.channelId}
                    onPress={() => {
                      setSurface("channels");
                      setSelectedChannel(ch);
                      setThreadRootId(null);
                    }}
                    style={[
                      styles.tabletNavRow,
                      active && { backgroundColor: palette.selected },
                    ]}
                  >
                    <AppSymbol
                      name={ch.isPrivate ? "lock" : "channels"}
                      size={14}
                      color={active ? palette.accentInk : palette.muted}
                    />
                    <AppText
                      role="footnote"
                      weight={active ? "600" : "400"}
                      tone={active ? "ink" : "secondary"}
                      numberOfLines={1}
                      style={{ flex: 1 }}
                    >
                      {ch.name}
                    </AppText>
                  </Pressable>
                );
              })}
            </View>
          ) : null}
        </ScrollView>
      </View>

      <View style={styles.tabletDetail}>
        {surface === "channels" ? (
          activeChannel ? (
            <View style={{ flex: 1 }}>
              <View style={[styles.tabletDetailHeader, { borderBottomColor: palette.hairline }]}>
                <AppText role="headline" weight="700">
                  {threadRootId ? `Thread · #${activeChannel.name}` : `#${activeChannel.name}`}
                </AppText>
                {threadRootId ? (
                  <ScreenHeaderButton label="Back" onPress={() => setThreadRootId(null)} />
                ) : null}
              </View>
              {threadRootId ? (
                <ChannelThreadScreen rootSignalId={threadRootId} />
              ) : (
                <ChannelTimelineScreen
                  channelId={activeChannel.channelId}
                  channelName={activeChannel.name}
                  onOpenThread={(root) => setThreadRootId(root.id)}
                />
              )}
            </View>
          ) : (
            <ChannelsListScreen
              createModalOpen={createChannelOpen}
              onCloseCreateModal={() => setCreateChannelOpen(false)}
              onSelectChannel={(ch) => setSelectedChannel(ch)}
            />
          )
        ) : surface === "dms" ? (
          selectedConversationId ? (
            <View style={{ flex: 1 }}>
              <View style={[styles.tabletDetailHeader, { borderBottomColor: palette.hairline }]}>
                <ScreenHeaderButton label="Messages" onPress={() => setSelectedConversationId(null)} />
                <AppText role="headline" weight="700">
                  {controllerState.conversations.find((c) => c.conversationId === selectedConversationId)?.title ??
                    "Conversation"}
                </AppText>
                <View style={{ width: 64 }} />
              </View>
              <ConversationScreen
                conversationId={selectedConversationId}
                onBack={() => setSelectedConversationId(null)}
              />
            </View>
          ) : (
            <DirectMessagesScreen
              selectedConversationId={selectedConversationId}
              onSelectConversation={(c) => setSelectedConversationId(c.conversationId)}
            />
          )
        ) : surface === "waiting" ? (
          <View style={{ flex: 1 }}>
            <View style={[styles.tabletDetailHeader, { borderBottomColor: palette.hairline }]}>
              <AppText role="headline" weight="700">Waiting</AppText>
              <ScreenHeaderButton icon="plus" onPress={() => setCreateTodoOpen(true)} />
            </View>
            <WaitingScreen
              createModalOpen={createTodoOpen}
              onCloseCreateModal={() => setCreateTodoOpen(false)}
            />
          </View>
        ) : surface === "brain" ? (
          selectedBrainTopic ? (
            <View style={{ flex: 1 }}>
              <View style={[styles.tabletDetailHeader, { borderBottomColor: palette.hairline }]}>
                <ScreenHeaderButton label="Brain" onPress={() => setSelectedBrainTopic(null)} />
                <AppText role="headline" weight="700" numberOfLines={1}>
                  {selectedBrainTopic.topic}
                </AppText>
                <View style={{ width: 48 }} />
              </View>
              <BrainTopicScreen
                topic={selectedBrainTopic.topic}
                fileId={selectedBrainTopic.fileId}
                onOpenLinkedTopic={(next) => setSelectedBrainTopic({ topic: next })}
              />
            </View>
          ) : (
            <BrainListScreen
              onOpenTopic={(t) =>
                setSelectedBrainTopic({ topic: t.topic, fileId: t.fileId ?? null })
              }
            />
          )
        ) : surface === "files" ? (
          <View style={{ flex: 1 }}>
            <View style={[styles.tabletDetailHeader, { borderBottomColor: palette.hairline }]}>
              <AppText role="headline" weight="700">Files</AppText>
            </View>
            <FilesScreen />
          </View>
        ) : surface === "roster" ? (
          <View style={{ flex: 1 }}>
            <View style={[styles.tabletDetailHeader, { borderBottomColor: palette.hairline }]}>
              <AppText role="headline" weight="700">Hosts & Roster</AppText>
            </View>
            <RosterAndHostsScreen
              onOpenSchedules={() => setSurface("schedules")}
              onOpenUsage={() => setSurface("usage")}
            />
          </View>
        ) : surface === "schedules" ? (
          <View style={{ flex: 1 }}>
            <View style={[styles.tabletDetailHeader, { borderBottomColor: palette.hairline }]}>
              <AppText role="headline" weight="700">Schedules</AppText>
            </View>
            <SchedulesScreen />
          </View>
        ) : surface === "usage" ? (
          <View style={{ flex: 1 }}>
            <View style={[styles.tabletDetailHeader, { borderBottomColor: palette.hairline }]}>
              <AppText role="headline" weight="700">Provider Usage</AppText>
            </View>
            <ProviderUsageScreen />
          </View>
        ) : (
          <View style={{ flex: 1 }}>
            <View style={[styles.tabletDetailHeader, { borderBottomColor: palette.hairline }]}>
              <AppText role="headline" weight="700">Settings</AppText>
            </View>
            <SettingsScreen />
          </View>
        )}
      </View>
    </SafeAreaView>
  );
}

/* ---------------- Root Adaptive Navigator ---------------- */

export function MobileNavigator({
  previewScreen,
}: {
  readonly previewScreen?: MobilePreviewScreen;
} = {}): React.ReactElement {
  const { width } = useWindowDimensions();
  const layout = deriveMobileShellLayout(width);
  const { palette, navigationTheme } = useMobileTheme();
  const { waitingBadgeCount } = useMobileHost();

  const initialTabName: keyof RootTabParamList =
    previewScreen === "messages" || previewScreen === "agent-thread"
      ? "MessagesTab"
      : previewScreen === "waiting"
        ? "WaitingTab"
        : previewScreen === "brain" || previewScreen === "brain-topic"
          ? "BrainTab"
          : previewScreen === "more" ||
              previewScreen === "files" ||
              previewScreen === "roster" ||
              previewScreen === "schedules" ||
              previewScreen === "usage" ||
              previewScreen === "settings"
            ? "MoreTab"
            : "ChannelsTab";

  if (layout.isTablet) {
    return (
      <TabletSplitShell
        sidebarWidth={layout.sidebarWidth}
        previewScreen={previewScreen}
      />
    );
  }

  return (
    <NavigationContainer ref={mobileNavigationRef} theme={navigationTheme}>
      <Tab.Navigator
        initialRouteName={initialTabName}
        screenOptions={{
          headerShown: false,
          tabBarActiveTintColor: palette.accent,
          tabBarInactiveTintColor: palette.muted,
          tabBarStyle: {
            backgroundColor: palette.raised,
            borderTopColor: palette.hairline,
            borderTopWidth: StyleSheet.hairlineWidth,
          },
          tabBarLabelStyle: {
            fontSize: 11,
            fontWeight: "600",
          },
        }}
      >
        <Tab.Screen
          name="ChannelsTab"
          options={{
            title: "Channels",
            tabBarButtonTestID: "tab-channels",
            tabBarIcon: ({ color, focused }) => (
              <AppSymbol name="channels" size={21} color={color} filled={focused} />
            ),
          }}
        >
          {() => <ChannelsTabNavigator previewScreen={previewScreen} />}
        </Tab.Screen>
        <Tab.Screen
          name="MessagesTab"
          options={{
            title: "Messages",
            tabBarButtonTestID: "tab-messages",
            tabBarIcon: ({ color, focused }) => (
              <AppSymbol name="messages" size={21} color={color} filled={focused} />
            ),
          }}
        >
          {() => <MessagesTabNavigator previewScreen={previewScreen} />}
        </Tab.Screen>
        <Tab.Screen
          name="WaitingTab"
          component={WaitingTabNavigator}
          options={{
            title: "Waiting",
            tabBarButtonTestID: "tab-waiting",
            tabBarBadge: waitingBadgeCount > 0 ? waitingBadgeCount : undefined,
            tabBarBadgeStyle: {
              backgroundColor: palette.needsYou,
              color: palette.onAccent,
              fontSize: 11,
              fontWeight: "700",
            },
            tabBarIcon: ({ color, focused }) => (
              <AppSymbol name="waiting" size={21} color={color} filled={focused} />
            ),
          }}
        />
        <Tab.Screen
          name="BrainTab"
          options={{
            title: "Brain",
            tabBarButtonTestID: "tab-brain",
            tabBarIcon: ({ color, focused }) => (
              <AppSymbol name="brain" size={21} color={color} filled={focused} />
            ),
          }}
        >
          {() => <BrainTabNavigator previewScreen={previewScreen} />}
        </Tab.Screen>
        <Tab.Screen
          name="MoreTab"
          options={{
            title: "More",
            tabBarButtonTestID: "tab-more",
            tabBarIcon: ({ color, focused }) => (
              <AppSymbol name="more" size={21} color={color} filled={focused} />
            ),
          }}
        >
          {() => <MoreTabNavigator previewScreen={previewScreen} />}
        </Tab.Screen>
      </Tab.Navigator>
    </NavigationContainer>
  );
}

const styles = StyleSheet.create({
  wsButton: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
    paddingHorizontal: 6,
    paddingVertical: 4,
    borderRadius: 10,
  },
  wsButtonText: {
    fontSize: 13,
    fontWeight: "600",
    flexShrink: 1,
  },
  tabletRoot: {
    flex: 1,
    flexDirection: "row",
  },
  tabletSidebar: {
    borderRightWidth: StyleSheet.hairlineWidth,
  },
  tabletWsHeader: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    paddingHorizontal: 14,
    paddingVertical: 14,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  tabletSidebarBody: {
    padding: 10,
    gap: 18,
  },
  tabletNavGroup: {
    gap: 2,
  },
  tabletNavRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    minHeight: 44,
    paddingHorizontal: 10,
    borderRadius: 9,
  },
  tabletBadge: {
    minWidth: 20,
    height: 20,
    borderRadius: 10,
    paddingHorizontal: 6,
    alignItems: "center",
    justifyContent: "center",
  },
  tabletSubList: {
    gap: 2,
  },
  tabletSubHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingLeft: 10,
    paddingBottom: 2,
  },
  tabletDetail: {
    flex: 1,
    minWidth: 0,
  },
  tabletDetailHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    minHeight: 52,
    paddingHorizontal: 18,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
});
