import type {
  ConversationRecord,
  WorkspaceMemberRecord,
} from "../../../../packages/contracts/src/index.ts";
import type { RemoteStockEnvironment } from "../../../../packages/session-client/src/index.ts";
import type { MobileStockDirectoryStatus, MobileThreadBinding } from "./mobile-stock-directory.ts";

type RegistryRow = Pick<
  RemoteStockEnvironment,
  "id" | "seatId" | "hostId" | "threadId" | "presence"
>;
type Directory = Pick<
  MobileStockDirectoryStatus,
  "scopeKey" | "threads" | "pairingStatesByDeviceId"
>;
type ThreadSummary = { environmentId: string; id: string; title: string; updatedAt: string };
type Agent = { principalId: string; name: string };
type Peer = Pick<WorkspaceMemberRecord, "userId" | "displayName" | "revokedAt">;

export type InboxTarget =
  | { kind: "thread"; binding: MobileThreadBinding }
  | { kind: "conversation"; conversationId: string }
  | { kind: "agent"; principalId: string }
  | { kind: "user"; userId: string };

export interface InboxRow {
  key: string;
  title: string;
  agent: boolean;
  detail: string | null;
  unreadCount: number;
  target: InboxTarget;
}

const id = (value?: string | null) => value?.trim().toLowerCase() ?? "";

export function threadDestination(
  binding: MobileThreadBinding,
  scope: string | null,
  status: Directory,
  registry: readonly RegistryRow[],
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
      row.threadId === binding.threadId &&
      row.presence === "connected",
  );
  return entry ? { environmentId: entry.id, threadId: entry.threadId } : null;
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
}) {
  const { scope, status, registry } = input;
  const owned = new Map(input.ownedAgents.map((a) => [id(a.principalId), a]));
  const rows: Array<InboxRow & { time: number }> = [];
  const native = new Set<string>();
  const seen = new Set<string>();
  const people = new Set<string>([id(input.viewerId), ""]);
  const existing = new Map<string, ConversationRecord>();
  for (const c of input.conversations) {
    if (c.kind !== "dm") continue;
    if (c.peerAgentId) existing.set(id(c.peerAgentId), c);
    if (c.peerUserId) people.add(id(c.peerUserId));
  }
  if (scope && scope === status.scopeKey) {
    for (const binding of status.threads) {
      const seat = id(binding.principalId);
      const agent = owned.get(seat);
      if (!agent || !seat || seen.has(binding.environmentId)) continue;
      seen.add(binding.environmentId);
      const destination = threadDestination(binding, scope, status, registry);
      const shell =
        destination &&
        input.threads.find(
          (t) => t.environmentId === destination.environmentId && t.id === destination.threadId,
        );
      const dm = existing.get(seat);
      const paired = status.pairingStatesByDeviceId[binding.deviceId] === "ready";
      rows.push({
        key: "thread:" + binding.environmentId,
        title: agent.name,
        detail: destination
          ? shell?.title && shell.title !== agent.name
            ? shell.title
            : "Agent thread"
          : paired
            ? "Reconnect host"
            : "Hosts & Pairing",
        agent: true,
        time: Date.parse(shell?.updatedAt || dm?.lastActivityAt || "") || 0,
        unreadCount: native.has(seat) ? 0 : (dm?.unreadCount ?? 0),
        target: { kind: "thread", binding },
      });
      native.add(seat);
    }
  }
  for (const c of input.conversations) {
    if (c.kind === "dm" && native.has(id(c.peerAgentId))) continue;
    rows.push({
      key: "dm:" + c.conversationId,
      title: c.title || c.participantNames.join(", ") || "Direct message",
      agent: c.kind === "dm" && Boolean(c.peerAgentId),
      detail: null,
      time: Date.parse(c.lastActivityAt ?? "") || 0,
      unreadCount: c.unreadCount,
      target: { kind: "conversation", conversationId: c.conversationId },
    });
  }
  for (const [seat, a] of owned) {
    if (!seat || native.has(seat) || existing.has(seat)) continue;
    rows.push({
      key: "agent:" + seat,
      title: a.name,
      agent: true,
      detail: null,
      time: 0,
      unreadCount: 0,
      target: { kind: "agent", principalId: a.principalId },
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
