/**
 * Pure, unit-testable view models for CommonSwarm Mobile Slice 2 surfaces
 * (Channels/DMs, Waiting, Brain/Files, and Host Directory / PQ Pairing).
 *
 * Zero `react-native`, zero `node:*`, zero `Buffer`.
 */
import type {
  ActiveFeedTarget,
  ChannelRecord,
  ConversationRecord,
  SignalRecord,
  WorkspaceFileRecord,
} from "../../../../packages/contracts/src/index.ts";
import type { WorkspaceControllerState } from "../../../../packages/runtime/src/index.ts";
import type {
  PinnedHostIdentity,
  StockRelayPairingKind,
} from "../../../../packages/session-client/src/index.ts";
import {
  classifyMobileFilePreview,
  type MobileFilePreviewDecision,
  type MobileFilePreviewInput,
} from "../file-preview.ts";
import { isPeopleConversation } from "./mobile-inbox.ts";
import type { MobileHostDirectoryDeviceSummary } from "./mobile-stock-directory.ts";

export interface MobileTabBadges {
  readonly chatUnread: number;
  readonly waitingCount: number;
}

export function resolveMobileTabBadges(
  state: Pick<
    WorkspaceControllerState,
    "channels" | "waitingAsksTotal" | "waitingTodosTotal" | "waitingAsks" | "waitingTodos"
  > | null,
  directMessages: readonly { readonly unreadCount: number }[],
): MobileTabBadges {
  if (!state) {
    return Object.freeze({ chatUnread: 0, waitingCount: 0 });
  }
  let chatUnread = 0;
  for (const ch of state.channels) {
    if (!ch.archivedAt && ch.unreadCount > 0) chatUnread += ch.unreadCount;
  }
  for (const conv of directMessages) {
    if (conv.unreadCount > 0) chatUnread += conv.unreadCount;
  }
  const asks = Math.max(state.waitingAsksTotal, state.waitingAsks.length);
  const todos = Math.max(state.waitingTodosTotal, state.waitingTodos.length);
  return Object.freeze({
    chatUnread,
    waitingCount: asks + todos,
  });
}

/** A directory binding can outlive its thread. Older rosters omit the flag,
 * so the inbox must still verify the binding with the current host. */
export function selectOwnedRosterAgents<T extends {
  readonly ownerUserId: string;
  readonly isThreadAgent?: boolean;
  readonly transport?: string;
}>(
  roster: readonly T[],
  viewerUserId: string | null | undefined,
): readonly T[] {
  const viewerId = viewerUserId?.trim().toLowerCase();
  if (!viewerId) return Object.freeze([]);
  return Object.freeze(roster.filter((agent) =>
    agent.ownerUserId.trim().toLowerCase() === viewerId &&
    agent.isThreadAgent !== false &&
    (agent.transport === undefined || agent.transport === "local"),
  ));
}

export interface MobileFeedListItem {
  readonly key: string;
  readonly target: ActiveFeedTarget;
  readonly kind: "channel" | "dm" | "group_dm";
  readonly title: string;
  readonly isPrivate: boolean;
  readonly isStarred: boolean;
  readonly unreadCount: number;
  readonly active: boolean;
}

export function isSameActiveFeedTarget(
  a: ActiveFeedTarget | null,
  b: ActiveFeedTarget | null,
): boolean {
  if (!a || !b || a.kind !== b.kind) return false;
  if (a.kind === "channel" && b.kind === "channel") {
    return a.channelId.toLowerCase() === b.channelId.toLowerCase();
  }
  if (a.kind === "conversation" && b.kind === "conversation") {
    return a.conversationId.toLowerCase() === b.conversationId.toLowerCase();
  }
  return false;
}

export function buildMobileFeedLists(
  channels: readonly ChannelRecord[],
  conversations: readonly ConversationRecord[],
  activeFeed: ActiveFeedTarget | null,
): {
  readonly channels: readonly MobileFeedListItem[];
  readonly directMessages: readonly MobileFeedListItem[];
} {
  const channelItems: MobileFeedListItem[] = channels
    .filter((ch) => !ch.archivedAt)
    .sort((a, b) => {
      if (a.isGeneral !== b.isGeneral) return a.isGeneral ? -1 : 1;
      if (Boolean(a.starred) !== Boolean(b.starred)) return a.starred ? -1 : 1;
      return a.name.localeCompare(b.name);
    })
    .map((ch) => {
      const target: ActiveFeedTarget = { kind: "channel", channelId: ch.channelId };
      return Object.freeze({
        key: `ch:${ch.channelId}`,
        target,
        kind: "channel",
        title: `#${ch.name}`,
        isPrivate: ch.isPrivate,
        isStarred: Boolean(ch.starred),
        unreadCount: ch.unreadCount,
        active: isSameActiveFeedTarget(activeFeed, target),
      });
    });

  const dmItems: MobileFeedListItem[] = conversations
    .filter((conv) => isPeopleConversation(conv))
    .sort((a, b) => {
      const timeA = a.lastActivityAt ? Date.parse(a.lastActivityAt) : 0;
      const timeB = b.lastActivityAt ? Date.parse(b.lastActivityAt) : 0;
      if (timeA !== timeB) return timeB - timeA;
      return a.title.localeCompare(b.title);
    })
    .map((conv) => {
      const target: ActiveFeedTarget = { kind: "conversation", conversationId: conv.conversationId };
      return Object.freeze({
        key: `dm:${conv.conversationId}`,
        target,
        kind: conv.kind,
        title: conv.title || conv.participantNames.join(", ") || "Direct message",
        isPrivate: true,
        isStarred: false,
        unreadCount: conv.unreadCount,
        active: isSameActiveFeedTarget(activeFeed, target),
      });
    });

  return Object.freeze({
    channels: Object.freeze(channelItems),
    directMessages: Object.freeze(dmItems),
  });
}

export function filterMobileSignalsForView(
  signals: readonly SignalRecord[],
  activeThreadRootId: string | null,
): {
  readonly root: SignalRecord | null;
  readonly items: readonly SignalRecord[];
} {
  if (!activeThreadRootId) {
    const topLevel = signals.filter(
      (sig) => !sig.parentSignalId || sig.broadcastToChannel === true,
    );
    return Object.freeze({ root: null, items: Object.freeze(topLevel) });
  }
  const needle = activeThreadRootId.toLowerCase();
  const root = signals.find((sig) => sig.id.toLowerCase() === needle) ?? null;
  const replies = signals.filter(
    (sig) => sig.parentSignalId && sig.parentSignalId.toLowerCase() === needle,
  );
  return Object.freeze({
    root,
    items: Object.freeze(root ? [root, ...replies] : replies),
  });
}

export interface MobileWorkspaceFileRow {
  readonly file: WorkspaceFileRecord;
  readonly sizeLabel: string;
  readonly previewDecision: MobileFilePreviewDecision;
  readonly canInlinePreview: boolean;
}

export function formatMobileByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function buildMobileWorkspaceFileRows(
  files: readonly WorkspaceFileRecord[],
  classifier: (input: MobileFilePreviewInput) => MobileFilePreviewDecision = classifyMobileFilePreview,
): readonly MobileWorkspaceFileRow[] {
  return Object.freeze(
    files.map((file) => {
      const previewDecision = classifier({
        name: file.name,
        declaredMimeType: file.contentType,
      });
      return Object.freeze({
        file,
        sizeLabel: formatMobileByteSize(file.sizeBytes),
        previewDecision,
        canInlinePreview:
          previewDecision.mode === "inline-raster" || previewDecision.mode === "inline-text",
      });
    }),
  );
}

/** Live transport state for one stock environment, keyed by its scoped environment ID. */
export interface MobileConnectedHostSummary {
  readonly environmentId: string;
  readonly connectionState: string;
}

/**
 * Authoritative stock registry row: the scoped environment ID (derived from binding, epoch and
 * device generation) and the directory device it was built from. This is the only join key
 * between live transport and directory devices; display labels are never used.
 */
export interface MobileStockEnvironmentBinding {
  readonly id: string;
  readonly hostId: string;
}

/** A value tagged with the account scope it was loaded for. */
export interface MobileScopedValue<T> {
  readonly scopeKey: string | null;
  readonly value: T;
}

export interface MobileHostDirectoryRow {
  readonly olderInstallation: boolean;
  readonly deviceId: string;
  readonly label: string;
  readonly pairingState: StockRelayPairingKind;
  readonly pairingLabel: string;
  readonly liveConnectionState: string | null;
  readonly pqProtocolFloor: 1 | 2;
  readonly activeBindings: number;
  readonly channelWakeOnlyBindings: number;
  readonly pinnedSasFingerprint: string | null;
  readonly isPinned: boolean;
  readonly lastSeenAt: string | null;
}

/**
 * Scope key for the mobile stock directory and everything derived from it. Matches the key the
 * directory controller stamps on `MobileStockDirectoryStatus.scopeKey`.
 */
export function mobileStockScopeKey(
  context: {
    readonly loginId: string;
    readonly userId: string;
    readonly workspaceId: string | null;
    readonly viewGeneration: number;
  } | null,
): string | null {
  if (!context || !context.workspaceId) return null;
  return `${context.loginId}:${context.userId}:${context.workspaceId}:${context.viewGeneration}`;
}

export function formatPairingStateLabel(state: StockRelayPairingKind): string {
  switch (state) {
    case "ready":
      return "PQ E2EE v2 paired";
    case "pending":
      return "Pairing";
    case "manual_pairing_required":
      return "Verify SAS";
    case "host_update_required":
      return "Waiting for computer";
    case "identity_changed":
      return "Identity changed";
    case "key_revoked":
      return "Key revoked";
    case "sign_in_required":
      return "Sign in required";
    case "device_limit":
      return "Device limit";
    default:
      return String(state);
  }
}

const CONNECTION_STATE_RANK: Readonly<Record<string, number>> = Object.freeze({
  connected: 3,
  connecting: 2,
  reconnecting: 2,
});

export interface BuildMobileHostDirectoryRowsInput {
  /** Scope of the currently signed-in account, computed synchronously at render time. */
  readonly currentScopeKey: string | null;
  readonly directory: MobileScopedValue<readonly MobileHostDirectoryDeviceSummary[]>;
  readonly pinnedHosts: MobileScopedValue<readonly PinnedHostIdentity[]>;
  /** Registry rows for the same scope (the registry returns none when its scope is stale). */
  readonly stockEnvironments: readonly MobileStockEnvironmentBinding[];
  readonly connectedEnvironments: readonly MobileConnectedHostSummary[];
}

/**
 * Host directory rows for the Hosts settings screen.
 *
 * - Rows come only from directory devices whose scope matches the current account scope; on a
 *   mismatch the result is empty, so a stale directory never renders under a new account.
 * - Pins are used only when their scope matches too; otherwise no row shows pin state.
 * - Live connection state attaches to a device only through the registry's
 *   `environment.id -> hostId` mapping. Environments with no directory device add no row and
 *   never claim pairing.
 */
export function buildMobileHostDirectoryRows(
  input: BuildMobileHostDirectoryRowsInput,
): readonly MobileHostDirectoryRow[] {
  const { currentScopeKey } = input;
  if (currentScopeKey === null || input.directory.scopeKey !== currentScopeKey) {
    return Object.freeze([]);
  }

  const pinnedByDevice = new Map<string, PinnedHostIdentity>();
  if (input.pinnedHosts.scopeKey === currentScopeKey) {
    for (const pin of input.pinnedHosts.value) {
      pinnedByDevice.set(pin.deviceId.toLowerCase(), pin);
    }
  }

  const hostIdByEnvironment = new Map<string, string>();
  for (const env of input.stockEnvironments) {
    hostIdByEnvironment.set(env.id, env.hostId.toLowerCase());
  }

  const liveByDevice = new Map<string, string>();
  for (const env of input.connectedEnvironments) {
    const hostId = hostIdByEnvironment.get(env.environmentId);
    if (hostId === undefined) continue;
    const prior = liveByDevice.get(hostId);
    if (
      prior === undefined ||
      (CONNECTION_STATE_RANK[env.connectionState] ?? 0) > (CONNECTION_STATE_RANK[prior] ?? 0)
    ) {
      liveByDevice.set(hostId, env.connectionState);
    }
  }

  const rows = input.directory.value.map((device) => {
    const idLower = device.deviceId.toLowerCase();
    const pin = pinnedByDevice.get(idLower) ?? null;
    return Object.freeze({
      deviceId: device.deviceId,
      label: device.label,
      pairingState: device.pairingState,
      olderInstallation: Boolean(device.olderInstallation),
      pairingLabel: device.olderInstallation ? "Older installation" : formatPairingStateLabel(device.pairingState),
      liveConnectionState: liveByDevice.get(idLower) ?? null,
      pqProtocolFloor: device.pqProtocolFloor,
      activeBindings: device.activeBindings,
      channelWakeOnlyBindings: device.channelWakeOnlyBindings,
      pinnedSasFingerprint: pin?.identitySasFingerprint ?? null,
      isPinned: pin !== null,
      lastSeenAt: device.lastSeenAt,
    });
  });

  return Object.freeze(rows);
}
