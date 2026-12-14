import React, { useEffect, useState } from "react";
import {
  ActivityIndicator,
  Pressable,
  RefreshControl,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from "react-native";
import IconChevronDown from "@tabler/icons-react-native/IconChevronDown";
import IconChevronUp from "@tabler/icons-react-native/IconChevronUp";
import IconHash from "@tabler/icons-react-native/IconHash";
import IconLock from "@tabler/icons-react-native/IconLock";
import IconSearch from "@tabler/icons-react-native/IconSearch";
import IconPlus from "@tabler/icons-react-native/IconPlus";
import IconInbox from "@tabler/icons-react-native/IconInbox";
import IconBell from "@tabler/icons-react-native/IconBell";
import IconFolder from "@tabler/icons-react-native/IconFolder";
import IconRobot from "@tabler/icons-react-native/IconRobot";
import IconX from "@tabler/icons-react-native/IconX";
import { CommonSwarmWordmark } from "../upstream-shims/components/CommonSwarmWordmark.tsx";
import { useCommonSwarmAuth } from "../upstream-shims/features/cloud/CloudAuthProvider.tsx";
import { resolveMobileTabBadges, type MobileFeedListItem } from "../lib/mobile-surfaces-model.ts";
import {
  groupAgentRows, sameThreadBinding, type InboxRow, type InboxTarget, type ThreadOpenAttempt,
} from "../lib/mobile-inbox.ts";
import type { ActiveFeedTarget } from "../../../../packages/contracts/src/index.ts";

export interface DirectoryProps {
  section: "home" | "dms" | "agents";
  onShowThreads?: () => void;
  visit: number;
  onNavigate: (page: "settings" | "waiting" | "files") => void;
}

function Group({ title, children }: { title: string; children: React.ReactNode }) {
  const [expanded, setExpanded] = useState(true);
  const Chevron = expanded ? IconChevronUp : IconChevronDown;
  return (
    <View style={styles.group}>
      <Pressable
        accessibilityRole="button"
        accessibilityState={{ expanded }}
        onPress={() => setExpanded(!expanded)}
        style={styles.row}
      >
        <Text style={styles.heading}>{title}</Text>
        <Chevron size={18} color="#969ba5" />
      </Pressable>
      {expanded ? children : null}
    </View>
  );
}

export function MobileWorkspaceHome(
  props: DirectoryProps & {
    channels: readonly MobileFeedListItem[];
    dms: readonly InboxRow[];
    contacts: readonly InboxRow[];
    onSelect: (target: ActiveFeedTarget) => void;
    onDm: (target: InboxTarget) => void;
    openingDm: boolean;
    discovering: boolean;
    threadAttempt: ThreadOpenAttempt | null;
    onCreate: (name: string) => Promise<void>;
    onRefresh: () => void;
    refreshing: boolean;
    actionError: string | null;
  },
) {
  const {
    workspaceState: state,
    authState,
    selectWorkspace,
    busy,
    error,
    initError,
  } = useCommonSwarmAuth();
  const [switching, setSwitching] = useState(false);
  const [searching, setSearching] = useState(false);
  const [query, setQuery] = useState("");
  const [unread, setUnread] = useState(false);
  const [picking, setPicking] = useState(false);
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [slow, setSlow] = useState(false);
  const loading = Boolean(
    (state?.loading && !state.listsLoaded) ||
    (props.section !== "home" && props.discovering && !props.dms.some((row) => row.agent)),
  );
  useEffect(() => {
    setSlow(false);
    if (!loading) return;
    const timer = setTimeout(() => setSlow(true), 8000);
    return () => clearTimeout(timer);
  }, [loading]);

  const workspaces = state?.workspaces ?? [];
  const active = workspaces.find((w) => w.workspaceId === authState.activeWorkspaceId);
  const account = authState.activeAccount;
  const initial = (account?.label || account?.email || "Me").trim().slice(0, 1).toUpperCase();
  const home = props.section === "home";
  const agents = props.section === "agents";
  const badges = resolveMobileTabBadges(state, props.dms);
  const match = (text: string) => text.toLowerCase().includes(query.trim().toLowerCase());
  const visible = (item: MobileFeedListItem) =>
    (!unread || item.unreadCount > 0) && match(item.title);
  const channels = home ? props.channels.filter(visible) : [];
  const starred = channels.filter((c) => c.isStarred);
  const regular = channels.filter((c) => !c.isStarred);
  const dms = props.dms.filter(
    (row) =>
      (!agents || row.agent) &&
      (!unread || row.unreadCount > 0) &&
      (match(row.title) ||
        (row.detail && match(row.detail)) ||
        (row.computer && match(row.computer.label))),
  );
  const groups = groupAgentRows(agents ? dms : []);
  const contacts =
    !home && !agents && (picking || query.trim())
      ? props.contacts.filter((row) => match(row.title))
      : [];
  const problem =
    props.actionError ??
    error ??
    initError ??
    (state?.error && !state.listsLoaded ? "Could not load this workspace." : null);
  const feed = (item: MobileFeedListItem | InboxRow) => {
    const channel = "isPrivate" in item;
    const selected =
      !channel &&
      item.target.kind === "thread" &&
      props.threadAttempt && sameThreadBinding(item.target.binding, props.threadAttempt.binding);
    const retry = selected && props.threadAttempt?.failed;
    const connecting = selected && !retry;
    const status = channel ? null : retry && item.detail === "Connecting" ? "Unavailable" : item.detail;
    const detail = channel
      ? null
      : [!agents && item.computer?.label, connecting ? "Connecting" : status]
          .filter(Boolean)
          .join(" · ");
    const Icon = channel && item.isPrivate ? IconLock : IconHash;
    const color = item.unreadCount ? "#f0f0ed" : "#c5ccd6";
    return (
      <Pressable
        key={item.key}
        accessibilityRole="button"
        onPress={() => (channel ? props.onSelect(item.target) : props.onDm(item.target))}
        style={({ pressed }) => [
          styles.row,
          !channel && { minHeight: 52 },
          pressed && styles.selected,
        ]}
      >
        {channel ? (
          <Icon size={20} color={color} />
        ) : item.agent ? (
          <View style={styles.avatar}>
            <IconRobot size={18} color="#d6f25c" />
          </View>
        ) : (
          <View style={styles.avatar}>
            <Text style={styles.initial}>{item.title.slice(0, 1).toUpperCase()}</Text>
          </View>
        )}
        <View style={{ flex: 1, gap: 2 }}>
          <Text
            numberOfLines={1}
            style={{ fontSize: 16, color, fontWeight: item.unreadCount ? "700" : "400" }}
          >
            {channel ? item.title.slice(1) : item.title}
          </Text>
          {detail ? (
            <Text numberOfLines={1} style={{ fontSize: 13, color: "#969ba5" }}>
              {detail}
            </Text>
          ) : null}
        </View>
        {retry ? (
          <Text style={styles.accent}>Retry</Text>
        ) : connecting ? (
          <ActivityIndicator color="#d6f25c" />
        ) : item.unreadCount > 0 ? (
          <Text style={styles.count}>{item.unreadCount}</Text>
        ) : null}
      </Pressable>
    );
  };
  return (
    <View style={{ flex: 1 }}>
      <View style={styles.header}>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel={`Switch workspace, ${active?.name ?? "Workspaces"}`}
          accessibilityState={{ expanded: switching }}
          onPress={() => setSwitching(!switching)}
          style={[styles.row, { flex: 1 }]}
        >
          <CommonSwarmWordmark height={30} />
          <Text numberOfLines={1} style={styles.title}>
            {active?.name ?? "Workspaces"}
          </Text>
          <IconChevronDown color="#c5ccd6" size={18} />
        </Pressable>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel={searching ? "Close search" : "Find channels and DMs"}
          onPress={() => {
            setPicking(false);
            setSearching(!searching);
            setQuery("");
            setSwitching(false);
          }}
          style={styles.button}
        >
          {searching ? (
            <IconX size={22} color="#f0f0ed" />
          ) : (
            <IconSearch size={22} color="#f0f0ed" />
          )}
        </Pressable>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Settings"
          style={styles.button}
          onPress={() => props.onNavigate("settings")}
        >
          <View style={[styles.avatar, { width: 32, height: 32 }]}>
            <Text style={styles.initial}>{initial}</Text>
          </View>
        </Pressable>
      </View>
      <ScrollView
        automaticallyAdjustKeyboardInsets
        keyboardShouldPersistTaps="handled"
        keyboardDismissMode="on-drag"
        contentContainerStyle={{ paddingBottom: 24 }}
        refreshControl={
          <RefreshControl
            refreshing={props.refreshing}
            onRefresh={props.onRefresh}
            tintColor="#d6f25c"
          />
        }
      >
        {switching || !active
          ? workspaces.map((w) => (
              <Pressable
                key={w.workspaceId}
                accessibilityRole="button"
                disabled={busy}
                onPress={() => {
                  setSwitching(false);
                  if (w !== active) void selectWorkspace(w.workspaceId);
                }}
                style={[styles.row, w === active && styles.selected]}
              >
                <Text style={[styles.label, w === active && styles.accent]}>{w.name}</Text>
              </Pressable>
            ))
          : null}
        {problem || slow ? (
          <View style={styles.row}>
            <Text style={styles.label}>{problem ?? "Taking longer than expected."}</Text>
            <Pressable accessibilityRole="button" onPress={props.onRefresh} style={styles.button}>
              <Text style={styles.accent}>Retry</Text>
            </Pressable>
          </View>
        ) : null}
        {props.openingDm || (loading && !slow) ? (
          <ActivityIndicator style={{ margin: 20 }} color="#d6f25c" />
        ) : null}
        {!active && !workspaces.length && !loading && !problem ? (
          <Pressable accessibilityRole="button" onPress={props.onRefresh} style={styles.row}>
            <Text style={styles.label}>No workspaces</Text>
            <Text style={styles.accent}>Refresh</Text>
          </Pressable>
        ) : null}
        {active && !switching ? (
          <>
            {searching ? (
              <TextInput
                autoFocus
                autoCapitalize="none"
                style={styles.input}
                value={query}
                onChangeText={setQuery}
                placeholder={
                  home
                    ? "Find a channel or DM"
                    : agents
                      ? "Find an agent or computer"
                      : "Find a person or agent"
                }
                placeholderTextColor="#969ba5"
              />
            ) : null}
            {home ? (
              <View style={styles.shortcuts}>
                {(
                  [
                    ["Unread", IconInbox, badges.chatUnread, () => setUnread(!unread)],
                    ["Waiting", IconBell, badges.waitingCount, () => props.onNavigate("waiting")],
                    ["Files", IconFolder, state?.files.length, () => props.onNavigate("files")],
                  ] as const
                ).map(([label, Icon, count, press]) => {
                  const selected = label === "Unread" && unread;
                  return (
                    <Pressable
                      key={label}
                      accessibilityRole="button"
                      accessibilityState={{ selected }}
                      onPress={press}
                      style={[styles.shortcut, selected && styles.selected]}
                    >
                      <View style={{ flexDirection: "row", justifyContent: "space-between" }}>
                        <Icon size={21} color={selected ? "#d6f25c" : "#c5ccd6"} />
                        {count ? <Text style={styles.accent}>{count}</Text> : null}
                      </View>
                      <Text style={styles.shortcutLabel}>{label}</Text>
                    </Pressable>
                  );
                })}
              </View>
            ) : null}
            {!loading &&
            !problem &&
            !channels.length &&
            !dms.length &&
            !contacts.length &&
            (unread || query) ? (
              <Text style={styles.empty}>{query ? "No matches" : "All caught up"}</Text>
            ) : null}
            {starred.length ? <Group title="Starred">{starred.map(feed)}</Group> : null}
            {home && (regular.length > 0 || (!unread && !query)) ? (
              <Group title="Channels">
                {regular.map(feed)}
                {!unread && !query ? (
                  <Pressable
                    accessibilityRole="button"
                    style={styles.row}
                    onPress={() => setCreating(!creating)}
                  >
                    {creating ? (
                      <IconX size={20} color="#969ba5" />
                    ) : (
                      <IconPlus size={20} color="#969ba5" />
                    )}
                    <Text style={styles.label}>{creating ? "Cancel" : "Add channel"}</Text>
                  </Pressable>
                ) : null}
                {creating ? (
                  <View style={styles.row}>
                    <TextInput
                      autoFocus
                      value={name}
                      onChangeText={setName}
                      autoCapitalize="none"
                      placeholder="channel-name"
                      placeholderTextColor="#969ba5"
                      style={[styles.input, { flex: 1, marginHorizontal: 0 }]}
                    />
                    <Pressable
                      accessibilityRole="button"
                      style={styles.button}
                      disabled={!name.trim() || submitting}
                      onPress={() => {
                        setSubmitting(true);
                        void props.onCreate(name.trim()).finally(() => setSubmitting(false));
                      }}
                    >
                      <Text style={styles.accent}>Create</Text>
                    </Pressable>
                  </View>
                ) : null}
              </Group>
            ) : null}
            {agents ? (
              <>
                <View style={styles.row}>
                  <Text accessibilityRole="header" style={styles.heading}>
                    Agents
                  </Text>
                  {props.onShowThreads ? (
                    <Pressable
                      accessibilityRole="button"
                      onPress={props.onShowThreads}
                      style={styles.button}
                    >
                      <Text style={styles.accent}>All threads</Text>
                    </Pressable>
                  ) : null}
                </View>
                {[...groups].map(([deviceId, group]) => (
                  <Group key={deviceId} title={group.title}>
                    {group.rows.map(feed)}
                  </Group>
                ))}
                {!dms.length && !query && !loading && !problem ? (
                  <Text style={styles.empty}>No agent threads in this workspace</Text>
                ) : null}
              </>
            ) : null}
            {!home && !agents && props.contacts.length && !query ? (
              <Pressable
                accessibilityRole="button"
                onPress={() => {
                  setPicking(!picking);
                  setSearching(!picking);
                  setQuery("");
                }}
                style={styles.row}
              >
                {picking ? (
                  <IconX size={20} color="#d6f25c" />
                ) : (
                  <IconPlus size={20} color="#d6f25c" />
                )}
                <Text style={styles.accent}>{picking ? "Cancel" : "New message"}</Text>
              </Pressable>
            ) : null}
            {contacts.length ? <Group title="People">{contacts.map(feed)}</Group> : null}
            {!agents && (dms.length || (!home && !query && !contacts.length)) ? (
              <Group title="Direct messages">
                {dms.map(feed)}
                {!dms.length && !loading && !problem ? (
                  <Text style={styles.empty}>No direct messages</Text>
                ) : null}
              </Group>
            ) : null}
          </>
        ) : null}
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  header: { flexDirection: "row", alignItems: "center", paddingVertical: 6, paddingRight: 12 },
  title: { flexShrink: 1, fontSize: 22, fontWeight: "700", color: "#f0f0ed", letterSpacing: -0.44 },
  avatar: {
    width: 24,
    height: 24,
    borderRadius: 10,
    backgroundColor: "#252932",
    alignItems: "center",
    justifyContent: "center",
  },
  initial: { fontSize: 14, fontWeight: "700", color: "#8ab2ff" },
  group: { borderTopWidth: StyleSheet.hairlineWidth, borderColor: "#343944", paddingVertical: 6 },
  row: {
    flexDirection: "row",
    alignItems: "center",
    gap: 12,
    paddingHorizontal: 18,
    minHeight: 44,
  },
  button: { minWidth: 44, minHeight: 44, alignItems: "center", justifyContent: "center" },
  heading: { flex: 1, fontSize: 16, fontWeight: "700", color: "#f0f0ed" },
  label: { flex: 1, fontSize: 16, color: "#c5ccd6" },
  selected: { backgroundColor: "#252932", borderColor: "#80963a" },
  accent: { color: "#d6f25c", fontSize: 15, fontWeight: "600" },
  count: {
    color: "#151b0a",
    backgroundColor: "#d6f25c",
    fontSize: 12,
    fontWeight: "700",
    paddingHorizontal: 8,
    paddingVertical: 2,
    borderRadius: 10,
    overflow: "hidden",
  },
  shortcuts: {
    flexDirection: "row",
    gap: 8,
    paddingHorizontal: 16,
    paddingTop: 6,
    paddingBottom: 16,
  },
  shortcut: {
    flex: 1,
    padding: 12,
    gap: 10,
    borderRadius: 12,
    backgroundColor: "#14171c",
    borderWidth: 1,
    borderColor: "#292c31",
  },
  shortcutLabel: { fontSize: 14, fontWeight: "600", color: "#f0f0ed" },
  input: {
    borderRadius: 10,
    backgroundColor: "#14171c",
    marginHorizontal: 16,
    marginVertical: 6,
    paddingHorizontal: 12,
    minHeight: 44,
    color: "#f0f0ed",
    fontSize: 16,
  },
  empty: { color: "#969ba5", fontSize: 15, padding: 18 },
});
