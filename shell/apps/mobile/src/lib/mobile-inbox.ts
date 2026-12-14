import type {
  ConversationRecord,
  SignalRecord,
  WorkspaceMemberRecord,
} from "../../../../packages/contracts/src/index.ts";
import type {
  RemoteStockEnvironment,
  StockRelayPairingKind,
} from "../../../../packages/session-client/src/index.ts";
import type { MobileStockDirectoryStatus, MobileThreadBinding } from "./mobile-stock-directory.ts";

type RegistryRow = Pick<
  RemoteStockEnvironment,
  "id" | "seatId" | "hostId" | "threadId" | "presence"
>;
type Directory = Pick<
  MobileStockDirectoryStatus,
  "scopeKey" | "threads" | "pairingStatesByDeviceId"
> & {
  devices?: readonly { deviceId: string; label: string }[];
};
type ThreadSummary = {
  environmentId: string;
  id: string;
  title: string;
  updatedAt: string;
  unread?: boolean;
};
type Agent = { principalId: string; name: string };
type Peer = Pick<WorkspaceMemberRecord, "userId" | "displayName" | "revokedAt">;

export type InboxTarget =
  | { kind: "thread"; binding: MobileThreadBinding }
  | { kind: "conversation"; conversationId: string }
  | { kind: "user"; userId: string };

export interface InboxRow {
  key: string;
  title: string;
  agent: boolean;
  detail: string | null;
  computer?: { id: string; label: string };
  unreadCount: number;
  target: InboxTarget;
}

const id = (value?: string | null) => value?.trim().toLowerCase() ?? "";

export function threadRegistration<T extends RegistryRow>(
  binding: MobileThreadBinding,
  scope: string | null,
  status: Directory,
  registry: readonly T[],
) {
  if (
    !scope ||
    scope !== status.scopeKey ||
    status.pairingStatesByDeviceId[binding.deviceId] !== "ready"
  )
    return null;
  const matches = status.threads.some(
    (row) =>
      row.environmentId === binding.environmentId &&
      row.deviceId === binding.deviceId &&
      row.principalId === binding.principalId &&
      row.threadId === binding.threadId,
  );
  if (!matches) return null;
  const entry = registry.find(
    (row) =>
      row.id === binding.environmentId &&
      row.hostId === binding.deviceId &&
      row.seatId === binding.principalId &&
      row.threadId === binding.threadId,
  );
  return entry ?? null;
}

export function threadDestination(
  binding: MobileThreadBinding,
  scope: string | null,
  status: Directory,
  registry: readonly RegistryRow[],
) {
  const entry = threadRegistration(binding, scope, status, registry);
  return entry?.presence === "connected"
    ? { environmentId: entry.id, threadId: entry.threadId }
    : null;
}

export function connectionIssue(state: StockRelayPairingKind | undefined): string | null {
  switch (state) {
    case "identity_changed":
      return "Computer identity changed";
    case "host_update_required":
      return "Update CommonSwarm on this computer";
    case "key_revoked":
      return "Device access revoked";
    case "device_limit":
      return "Device limit reached";
    case "manual_pairing_required":
      return "Verification required";
    case "sign_in_required":
      return "Sign in again";
    default:
      return null;
  }
}

/** Group by stable device id, even if two computers have the same display name. */
export function groupAgentRows(rows: readonly InboxRow[]) {
  const computers = new Map<string, { title: string; rows: InboxRow[] }>();
  for (const row of rows) {
    if (row.target.kind !== "thread" || !row.computer) continue;
    const group = computers.get(row.computer.id) ?? { title: row.computer.label, rows: [] };
    group.rows.push(row);
    computers.set(row.computer.id, group);
  }
  return computers;
}

/** A channel author can open only an unambiguous thread from this workspace's inbox. */
export function channelAuthorThreads(rows: readonly InboxRow[], workspaceId: string | null) {
  const threads = new Map<string, InboxRow | null>();
  for (const row of rows) {
    if (row.target.kind !== "thread" || !row.computer) continue;
    const principal = id(row.target.binding.principalId);
    if (principal) threads.set(principal, threads.has(principal) ? null : row);
  }
  return (signal: Pick<SignalRecord, "author" | "workspaceId" | "channelId">) =>
    workspaceId &&
    workspaceId === signal.workspaceId &&
    signal.channelId &&
    signal.author.kind === "agent"
      ? (threads.get(id(signal.author.id)) ?? null)
      : null;
}

/** A legacy agent DM, even with unread history, is not a native thread. */
export function isPeopleConversation(conversation: ConversationRecord, viewerId?: string) {
  if (conversation.peerAgentId || conversation.soleActiveAgentId) return false;
  if (conversation.kind === "group_dm") return conversation.participantNames.length > 0;
  const peer = id(conversation.peerUserId);
  return Boolean(peer && peer !== id(viewerId));
}

/** Match people and agents by identity, never by their mutable display names. */
export function mobileInbox(input: {
  viewerId: string | undefined;
  scope: string | null;
  status: Directory;
  registry: readonly RegistryRow[];
  threads: readonly ThreadSummary[];
  ownedAgents: readonly Agent[];
  members: readonly Peer[];
  conversations: readonly ConversationRecord[];
  isChannelOnly?: (environmentId: string) => boolean;
}) {
  const { scope, status, registry } = input;
  const owned = new Map(input.ownedAgents.map((a) => [id(a.principalId), a]));
  const rows: Array<InboxRow & { time: number }> = [];
  const seen = new Set<string>();
  const people = new Set<string>([id(input.viewerId), ""]);
  if (scope && scope === status.scopeKey) {
    for (const binding of status.threads) {
      const agent = owned.get(id(binding.principalId));
      if (
        !agent ||
        !id(binding.principalId) ||
        !binding.threadId.trim() ||
        seen.has(binding.environmentId) ||
        input.isChannelOnly?.(binding.environmentId)
      )
        continue;
      seen.add(binding.environmentId);
      const entry = threadRegistration(binding, scope, status, registry);
      const shell =
        entry?.presence === "connected" &&
        input.threads.find((t) => t.environmentId === entry.id && t.id === entry.threadId);
      const computer = status.devices?.find((device) => device.deviceId === binding.deviceId);
      const issue = connectionIssue(status.pairingStatesByDeviceId[binding.deviceId]);
      rows.push({
        key: "thread:" + binding.environmentId,
        title: (shell && shell.title.trim()) || agent.name,
        computer: { id: binding.deviceId, label: computer?.label || "Computer" },
        detail:
          entry?.presence === "connected"
            ? null
            : (issue ?? (entry?.presence === "offline" ? "Offline" : "Connecting")),
        agent: true,
        time: Date.parse((shell && shell.updatedAt) || "") || 0,
        unreadCount: shell && shell.unread ? 1 : 0,
        target: { kind: "thread", binding },
      });
    }
  }
  for (const c of input.conversations) {
    if (!isPeopleConversation(c, input.viewerId)) continue;
    if (c.kind === "dm") people.add(id(c.peerUserId));
    rows.push({
      key: "dm:" + c.conversationId,
      title: c.title || c.participantNames.join(", ") || "Direct message",
      agent: false,
      detail: null,
      time: Date.parse(c.lastActivityAt ?? "") || 0,
      unreadCount: c.unreadCount,
      target: { kind: "conversation", conversationId: c.conversationId },
    });
  }
  rows.sort((a, b) => b.time - a.time || a.title.localeCompare(b.title));
  const contacts: InboxRow[] = [];
  for (const member of input.members) {
    const key = id(member.userId);
    if (member.revokedAt || people.has(key)) continue;
    people.add(key);
    contacts.push({
      key: "user:" + key,
      title: member.displayName,
      agent: false,
      detail: null,
      unreadCount: 0,
      target: { kind: "user", userId: member.userId },
    });
  }
  return { rows, contacts: contacts.sort((a, b) => a.title.localeCompare(b.title)) };
}
