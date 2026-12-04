/**
 * Per-account last-used workspace & last-viewed UI persistence.
 *
 * Security & isolation invariants (matching `ComposerDraftStore`):
 * - Stored strictly under `commonswarm:shell:v1:view:<originHash>:<loginId>` (one isolated
 *   bucket per signed-in account and deployment origin; zero cross-account bleed).
 * - Schema-validated array payload (`v: 1`), strict allowlists for `section` and
 *   `channelPaneTab`, bounded ID lengths, bounded workspace count (LRU), and bounded
 *   UTF-8 byte size (zero dynamic object keys, zero prototype-pollution surface).
 * - Lock-serialized durable ownership fencing: durable writes NEVER write without an
 *   ownership coordinator (`ShellAccountManager` or `DraftOwnershipCoordinator`). Every
 *   durable write runs inside `withOwnedLoginLock(loginId, ...)`, rechecking durable
 *   ownership inside the lock before writing; `onLockedLoginErasure` clears both memory
 *   and storage synchronously inside the lock before release so a stale tab can NEVER
 *   resurrect a signed-out account's last workspace or channel.
 * - Fails closed to memory-only when durable storage or ownership coordination is absent.
 */
import {
  shellViewStateStorageKey,
  shellViewStateStoragePrefix,
  type ActiveFeedTarget,
  type AgentSeatRecord,
  type ChannelRecord,
  type ConversationRecord,
  type ShellAccountRecord,
  type ShellWorkspaceSection,
  type WorkspaceSummary,
} from "../../contracts/src/index.ts";
import type { ShellAccountManager } from "./account-manager.ts";
import type { DraftOwnershipCoordinator, DraftStoragePort } from "./composer-drafts.ts";

export const VIEW_STATE_MAX_WORKSPACES_PER_ACCOUNT = 30;
export const VIEW_STATE_MAX_BUCKET_BYTES = 32 * 1024;
const MAX_ID_LEN = 256;
const VALID_LOGIN_ID_RE = /^[A-Za-z0-9._:-]{1,256}$/;

const VALID_SECTIONS: ReadonlySet<ShellWorkspaceSection> = Object.freeze(
  new Set<ShellWorkspaceSection>([
    "channels",
    "brain",
    "roster",
    "todos",
    "files",
    "invitations",
    "settings",
  ]),
);

export type PersistedChannelPaneTab = "waiting" | "files" | "brain" | "access";

const VALID_CHANNEL_PANE_TABS: ReadonlySet<PersistedChannelPaneTab> = Object.freeze(
  new Set<PersistedChannelPaneTab>(["waiting", "files", "brain", "access"]),
);

export interface PersistedWorkspaceView {
  readonly section: ShellWorkspaceSection;
  readonly activeFeed: ActiveFeedTarget | null;
  readonly directAgentId: string | null;
  readonly channelPaneTab: PersistedChannelPaneTab | null;
  readonly updatedAt: number;
}

export interface PersistedWorkspaceViewEntry {
  readonly workspaceId: string;
  readonly view: PersistedWorkspaceView;
}

export interface PersistedAccountViewState {
  readonly lastWorkspaceId: string | null;
  readonly byWorkspace: readonly PersistedWorkspaceViewEntry[];
}

export interface PersistedWorkspaceViewPatch {
  readonly section?: ShellWorkspaceSection;
  readonly activeFeed?: ActiveFeedTarget | null;
  readonly directAgentId?: string | null;
  readonly channelPaneTab?: PersistedChannelPaneTab | null;
}

export interface LastViewStoreOptions {
  readonly originHash: string;
  readonly storage?: DraftStoragePort | null;
  readonly accounts?: ShellAccountManager | DraftOwnershipCoordinator | null;
  readonly now?: () => number;
}

interface WireWorkspaceViewEntry {
  readonly w: string;
  readonly s: ShellWorkspaceSection;
  readonly f: { readonly k: "channel"; readonly id: string } | { readonly k: "conversation"; readonly id: string } | null;
  readonly a: string | null;
  readonly p: PersistedChannelPaneTab | null;
  readonly u: number;
}

interface WireAccountViewBucket {
  readonly v: 1;
  readonly w: string | null;
  readonly ws: readonly WireWorkspaceViewEntry[];
}

type ViewWriteOp =
  | { readonly kind: "workspace"; readonly workspaceId: string; readonly updatedAt: number }
  | {
      readonly kind: "view";
      readonly workspaceId: string;
      readonly patch: PersistedWorkspaceViewPatch;
      readonly updatedAt: number;
    };

function isValidId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= MAX_ID_LEN &&
    !/[\u0000-\u001f\u007f]/.test(value)
  );
}

function isValidLoginId(value: unknown): value is string {
  return typeof value === "string" && VALID_LOGIN_ID_RE.test(value);
}

function sameId(a: string | null | undefined, b: string | null | undefined): boolean {
  return typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
}

function parseSection(value: unknown): ShellWorkspaceSection | null {
  if (typeof value !== "string") return null;
  return VALID_SECTIONS.has(value as ShellWorkspaceSection) ? (value as ShellWorkspaceSection) : null;
}

function parseChannelPaneTab(value: unknown): PersistedChannelPaneTab | null {
  if (typeof value !== "string") return null;
  return VALID_CHANNEL_PANE_TABS.has(value as PersistedChannelPaneTab)
    ? (value as PersistedChannelPaneTab)
    : null;
}

function parseWireFeed(value: unknown): ActiveFeedTarget | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const obj = value as Record<string, unknown>;
  if (obj.k === "channel" && isValidId(obj.id)) {
    return { kind: "channel", channelId: obj.id };
  }
  if (obj.k === "conversation" && isValidId(obj.id)) {
    return { kind: "conversation", conversationId: obj.id };
  }
  return null;
}

function sanitizeActiveFeed(value: ActiveFeedTarget | null | undefined): ActiveFeedTarget | null {
  if (!value) return null;
  if (value.kind === "channel" && isValidId(value.channelId)) {
    return { kind: "channel", channelId: value.channelId };
  }
  if (value.kind === "conversation" && isValidId(value.conversationId)) {
    return { kind: "conversation", conversationId: value.conversationId };
  }
  return null;
}

function parseBucket(raw: string | null): PersistedAccountViewState | null {
  if (!raw || raw.length > VIEW_STATE_MAX_BUCKET_BYTES * 2) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;
  if (obj.v !== 1) return null;

  const lastWorkspaceId = isValidId(obj.w) ? obj.w : null;
  const rawEntries = Array.isArray(obj.ws) ? obj.ws : [];
  const seen = new Set<string>();
  const byWorkspace: PersistedWorkspaceViewEntry[] = [];

  for (const item of rawEntries) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    if (!isValidId(rec.w)) continue;
    const normWs = rec.w.toLowerCase();
    if (seen.has(normWs)) continue;
    const section = parseSection(rec.s) ?? "channels";
    const activeFeed = parseWireFeed(rec.f);
    const directAgentId = isValidId(rec.a) ? rec.a : null;
    const channelPaneTab = parseChannelPaneTab(rec.p);
    const updatedAt =
      typeof rec.u === "number" && Number.isFinite(rec.u) && rec.u >= 0 ? Math.trunc(rec.u) : 0;
    seen.add(normWs);
    byWorkspace.push(
      Object.freeze({
        workspaceId: rec.w,
        view: Object.freeze({
          section,
          activeFeed,
          directAgentId,
          channelPaneTab,
          updatedAt,
        }),
      }),
    );
  }

  byWorkspace.sort((a, b) => b.view.updatedAt - a.view.updatedAt);
  const capped = byWorkspace.slice(0, VIEW_STATE_MAX_WORKSPACES_PER_ACCOUNT);
  if (!lastWorkspaceId && capped.length === 0) return null;
  return Object.freeze({
    lastWorkspaceId,
    byWorkspace: Object.freeze(capped),
  });
}

function serializeBucket(state: PersistedAccountViewState): string | null {
  let entries = [...state.byWorkspace].sort((a, b) => b.view.updatedAt - a.view.updatedAt);
  entries = entries.slice(0, VIEW_STATE_MAX_WORKSPACES_PER_ACCOUNT);

  const encode = (list: readonly PersistedWorkspaceViewEntry[]): string => {
    const wire: WireAccountViewBucket = {
      v: 1,
      w: state.lastWorkspaceId,
      ws: list.map((entry) => ({
        w: entry.workspaceId,
        s: entry.view.section,
        f: entry.view.activeFeed
          ? entry.view.activeFeed.kind === "channel"
            ? { k: "channel", id: entry.view.activeFeed.channelId }
            : { k: "conversation", id: entry.view.activeFeed.conversationId }
          : null,
        a: entry.view.directAgentId,
        p: entry.view.channelPaneTab,
        u: entry.view.updatedAt,
      })),
    };
    return JSON.stringify(wire);
  };

  let serialized = encode(entries);
  while (serialized.length > VIEW_STATE_MAX_BUCKET_BYTES && entries.length > 0) {
    entries.pop();
    serialized = encode(entries);
  }
  return serialized.length <= VIEW_STATE_MAX_BUCKET_BYTES ? serialized : null;
}

function applyOps(
  base: PersistedAccountViewState | null,
  ops: readonly ViewWriteOp[],
): PersistedAccountViewState | null {
  let lastWorkspaceId = base?.lastWorkspaceId ?? null;
  const map = new Map<string, PersistedWorkspaceViewEntry>();
  for (const entry of base?.byWorkspace ?? []) {
    map.set(entry.workspaceId.toLowerCase(), entry);
  }

  for (const op of ops) {
    const normWs = op.workspaceId.toLowerCase();
    lastWorkspaceId = op.workspaceId;
    if (op.kind === "workspace") {
      const existing = map.get(normWs);
      if (existing) {
        map.set(
          normWs,
          Object.freeze({
            workspaceId: op.workspaceId,
            view: Object.freeze({ ...existing.view, updatedAt: op.updatedAt }),
          }),
        );
      }
      continue;
    }

    const existing = map.get(normWs)?.view;
    const section =
      op.patch.section !== undefined
        ? (parseSection(op.patch.section) ?? existing?.section ?? "channels")
        : (existing?.section ?? "channels");
    const activeFeed =
      op.patch.activeFeed !== undefined
        ? sanitizeActiveFeed(op.patch.activeFeed)
        : (existing?.activeFeed ?? null);
    const directAgentId =
      op.patch.directAgentId !== undefined
        ? (isValidId(op.patch.directAgentId) ? op.patch.directAgentId : null)
        : (existing?.directAgentId ?? null);
    const channelPaneTab =
      op.patch.channelPaneTab !== undefined
        ? (op.patch.channelPaneTab === null ? null : parseChannelPaneTab(op.patch.channelPaneTab))
        : (existing?.channelPaneTab ?? null);

    map.set(
      normWs,
      Object.freeze({
        workspaceId: op.workspaceId,
        view: Object.freeze({
          section,
          activeFeed,
          directAgentId,
          channelPaneTab,
          updatedAt: op.updatedAt,
        }),
      }),
    );
  }

  const sorted = [...map.values()]
    .sort((a, b) => b.view.updatedAt - a.view.updatedAt)
    .slice(0, VIEW_STATE_MAX_WORKSPACES_PER_ACCOUNT);

  if (!lastWorkspaceId && sorted.length === 0) return null;
  return Object.freeze({
    lastWorkspaceId,
    byWorkspace: Object.freeze(sorted),
  });
}

/* ---------------- Pure Restore Resolvers ---------------- */

/**
 * Picks the workspace to open on load/reload or account switch:
 * prefers the remembered workspace when still accessible, else the first active (non-archived)
 * workspace, else the first workspace in the list.
 */
export function resolveInitialWorkspaceId(
  workspaces: readonly WorkspaceSummary[],
  rememberedWorkspaceId: string | null | undefined,
): string | null {
  if (workspaces.length === 0) return null;
  if (isValidId(rememberedWorkspaceId)) {
    const match = workspaces.find((ws) => sameId(ws.workspaceId, rememberedWorkspaceId));
    if (match) return match.workspaceId;
  }
  const firstActive = workspaces.find((ws) => ws.archivedAt === null);
  return (firstActive ?? workspaces[0]!).workspaceId;
}

/**
 * Picks the channel or DM feed to open when hydrating a workspace:
 * restores the remembered feed only if it still exists in this workspace, else falls back
 * to `#general` -> first channel -> first conversation.
 */
export function resolveRestoredFeed(
  channels: readonly ChannelRecord[],
  conversations: readonly ConversationRecord[],
  rememberedFeed: ActiveFeedTarget | null | undefined,
): ActiveFeedTarget | null {
  if (rememberedFeed) {
    if (rememberedFeed.kind === "channel") {
      const ch = channels.find((c) => sameId(c.channelId, rememberedFeed.channelId));
      if (ch) return { kind: "channel", channelId: ch.channelId };
    } else if (rememberedFeed.kind === "conversation") {
      const conv = conversations.find((c) => sameId(c.conversationId, rememberedFeed.conversationId));
      if (conv) return { kind: "conversation", conversationId: conv.conversationId };
    }
  }
  const defaultChannel = channels.find((c) => c.isGeneral) ?? channels[0] ?? null;
  if (defaultChannel) return { kind: "channel", channelId: defaultChannel.channelId };
  return conversations[0] ? { kind: "conversation", conversationId: conversations[0].conversationId } : null;
}

/** Restores a remembered channel right-hand pane tab only when compatible with the active channel. */
export function resolveRestoredChannelPaneTab(
  channel: ChannelRecord | null | undefined,
  rememberedTab: PersistedChannelPaneTab | null | undefined,
): PersistedChannelPaneTab | null {
  if (!channel || !rememberedTab) return null;
  if (!VALID_CHANNEL_PANE_TABS.has(rememberedTab)) return null;
  if (channel.isGeneral && rememberedTab === "access") return null;
  return rememberedTab;
}

/** Restores a remembered owner Agent DM target only when the agent still exists in the workspace roster. */
export function resolveRestoredDirectAgentId(
  roster: readonly AgentSeatRecord[],
  rememberedAgentId: string | null | undefined,
): string | null {
  if (!isValidId(rememberedAgentId)) return null;
  const match = roster.find((agent) => sameId(agent.principalId, rememberedAgentId));
  return match ? match.principalId : null;
}

/* ---------------- Context-Scoped Overlay Commit & Persistence ---------------- */

export interface ScopedWorkspaceOverlay {
  readonly contextKey: string | null;
  readonly directAgentId: string | null;
  readonly channelPaneTab: PersistedChannelPaneTab | null;
}

export const EMPTY_SCOPED_WORKSPACE_OVERLAY: ScopedWorkspaceOverlay = Object.freeze({
  contextKey: null,
  directAgentId: null,
  channelPaneTab: null,
});

export interface PendingWorkspaceOverlayRestore {
  readonly contextKey: string;
  readonly directAgentId: string | null;
  readonly channelPaneTab: PersistedChannelPaneTab | null;
}

export function workspaceViewContextKey(
  loginId: string | null | undefined,
  workspaceId: string | null | undefined,
): string | null {
  return loginId && workspaceId ? `${loginId}:${workspaceId}` : null;
}

/**
 * Reads the committed overlay for `activeContextKey`. While switching accounts or workspaces
 * (before the destination overlay has committed), returns `{ committed: false, directAgentId: null, channelPaneTab: null }`
 * so neither the UI nor the persistence effect can observe outgoing overlay state.
 */
export function readScopedWorkspaceOverlay(
  overlay: ScopedWorkspaceOverlay,
  activeContextKey: string | null,
): {
  readonly committed: boolean;
  readonly directAgentId: string | null;
  readonly channelPaneTab: PersistedChannelPaneTab | null;
} {
  if (!activeContextKey || overlay.contextKey !== activeContextKey) {
    return { committed: false, directAgentId: null, channelPaneTab: null };
  }
  return {
    committed: true,
    directAgentId: overlay.directAgentId,
    channelPaneTab: overlay.channelPaneTab,
  };
}

/**
 * Computes the next `ScopedWorkspaceOverlay` to commit for the active context once workspace
 * lists have hydrated. Returns `null` when no state transition is needed (either still loading
 * or already committed for `activeContextKey`).
 */
export function resolveNextCommittedOverlay(input: {
  readonly activeContextKey: string | null;
  readonly listsLoaded: boolean;
  readonly currentOverlay: ScopedWorkspaceOverlay;
  readonly pendingRestore: PendingWorkspaceOverlayRestore | null;
  readonly section: ShellWorkspaceSection;
  readonly activeFeed: ActiveFeedTarget | null;
  readonly roster: readonly AgentSeatRecord[];
  readonly channels: readonly ChannelRecord[];
}): {
  readonly nextOverlay: ScopedWorkspaceOverlay;
  readonly consumePendingRestore: boolean;
} | null {
  if (!input.activeContextKey) {
    if (
      input.currentOverlay.contextKey === null &&
      input.currentOverlay.directAgentId === null &&
      input.currentOverlay.channelPaneTab === null
    ) {
      return null;
    }
    return {
      nextOverlay: EMPTY_SCOPED_WORKSPACE_OVERLAY,
      consumePendingRestore: false,
    };
  }

  if (!input.listsLoaded) return null;
  if (input.currentOverlay.contextKey === input.activeContextKey) return null;

  const pending =
    input.pendingRestore && input.pendingRestore.contextKey === input.activeContextKey
      ? input.pendingRestore
      : null;

  let directAgentId: string | null = null;
  let channelPaneTab: PersistedChannelPaneTab | null = null;

  if (pending && input.section === "channels") {
    const restoredAgent = resolveRestoredDirectAgentId(input.roster, pending.directAgentId);
    if (restoredAgent) {
      directAgentId = restoredAgent;
    } else if (input.activeFeed?.kind === "channel") {
      const targetChannelId = input.activeFeed.channelId;
      const channel =
        input.channels.find((entry) => sameId(entry.channelId, targetChannelId)) ?? null;
      channelPaneTab = resolveRestoredChannelPaneTab(channel, pending.channelPaneTab);
    }
  }

  return {
    nextOverlay: Object.freeze({
      contextKey: input.activeContextKey,
      directAgentId,
      channelPaneTab,
    }),
    consumePendingRestore: pending !== null,
  };
}

/**
 * Builds the workspace view patch to persist, or returns `null` when persistence MUST be deferred
 * (missing account/workspace, workspace lists not yet loaded, pending restore unconsumed, or the
 * destination overlay has not yet committed for `activeContextKey`).
 */
export function buildPersistableWorkspaceView(input: {
  readonly loginId: string | null | undefined;
  readonly workspaceId: string | null | undefined;
  readonly listsLoaded: boolean;
  readonly overlay: ScopedWorkspaceOverlay;
  readonly pendingRestoreContextKey: string | null;
  readonly section: ShellWorkspaceSection;
  readonly activeFeed: ActiveFeedTarget | null;
}): PersistedWorkspaceViewPatch | null {
  const activeContextKey = workspaceViewContextKey(input.loginId, input.workspaceId);
  if (!activeContextKey || !input.listsLoaded) return null;
  if (input.pendingRestoreContextKey === activeContextKey) return null;
  const scoped = readScopedWorkspaceOverlay(input.overlay, activeContextKey);
  if (!scoped.committed) return null;

  return {
    section: input.section,
    activeFeed: input.activeFeed,
    directAgentId: input.section === "channels" ? scoped.directAgentId : null,
    channelPaneTab:
      input.section === "channels" && !scoped.directAgentId && input.activeFeed?.kind === "channel"
        ? scoped.channelPaneTab
        : null,
  };
}

/* ---------------- Lock-Fenced Per-Account Store ---------------- */

export class LastViewStore {
  private readonly originHash: string;
  private readonly keyPrefix: string;
  private readonly storage: DraftStoragePort | null;
  private readonly now: () => number;
  private ownership: ShellAccountManager | DraftOwnershipCoordinator | null = null;
  private unbindOwnership: (() => void) | null = null;
  private readonly memoryState = new Map<string, PersistedAccountViewState>();
  private readonly pendingOps = new Map<string, ViewWriteOp[]>();
  private readonly flushChains = new Map<string, Promise<void>>();
  private readonly flushNeedsRerun = new Set<string>();
  private readonly touchedLoginIds = new Set<string>();
  private knownAccountIds = new Set<string>();
  private lastOpTime = 0;

  constructor(options: LastViewStoreOptions) {
    this.originHash = options.originHash;
    this.keyPrefix = shellViewStateStoragePrefix(options.originHash);
    this.storage = options.storage ?? null;
    this.now = options.now ?? (() => Date.now());
    if (options.accounts) {
      this.bindAccounts(options.accounts);
    }
  }

  private get durableEnabled(): boolean {
    return this.storage !== null && this.ownership !== null;
  }

  private bucketKey(loginId: string): string {
    return shellViewStateStorageKey(this.originHash, loginId);
  }

  private nextTimestamp(): number {
    const current = this.now();
    this.lastOpTime = current > this.lastOpTime ? current : this.lastOpTime + 1;
    return this.lastOpTime;
  }

  private safeReadStorage(loginId: string): PersistedAccountViewState | null {
    if (!this.storage) return null;
    try {
      return parseBucket(this.storage.getItem(this.bucketKey(loginId)));
    } catch {
      return null;
    }
  }

  private safeWriteStorage(loginId: string, state: PersistedAccountViewState | null): void {
    if (!this.storage) return;
    const key = this.bucketKey(loginId);
    try {
      if (!state) {
        this.storage.removeItem(key);
        return;
      }
      const serialized = serializeBucket(state);
      if (!serialized) {
        this.storage.removeItem(key);
        return;
      }
      this.storage.setItem(key, serialized);
    } catch {
      // Blocked or full storage fails quietly; in-memory state stays usable for the active session.
    }
  }

  private safeRemoveStorageKey(key: string): void {
    if (!this.storage) return;
    try {
      this.storage.removeItem(key);
    } catch {
      // Best-effort removal when storage is unavailable.
    }
  }

  private readEffectiveState(loginId: string): PersistedAccountViewState | null {
    const base = this.durableEnabled
      ? (this.safeReadStorage(loginId) ?? this.memoryState.get(loginId) ?? null)
      : (this.memoryState.get(loginId) ?? null);
    const pending = this.pendingOps.get(loginId);
    if (!pending || pending.length === 0) return base;
    return applyOps(base, pending);
  }

  private enqueueDurableOp(loginId: string, op: ViewWriteOp): void {
    const queue = this.pendingOps.get(loginId) ?? [];
    queue.push(op);
    this.pendingOps.set(loginId, queue);

    const existing = this.memoryState.get(loginId) ?? this.safeReadStorage(loginId);
    const updated = applyOps(existing, [op]);
    if (updated) this.memoryState.set(loginId, updated);

    if (this.flushChains.has(loginId)) {
      this.flushNeedsRerun.add(loginId);
      return;
    }

    const chain = this.runFlushLoop(loginId).finally(() => {
      if (this.flushChains.get(loginId) === chain) {
        this.flushChains.delete(loginId);
      }
    });
    this.flushChains.set(loginId, chain);
  }

  private async runFlushLoop(loginId: string): Promise<void> {
    do {
      this.flushNeedsRerun.delete(loginId);
      const ownership = this.ownership;
      if (!ownership || !this.storage) return;
      const queued = this.pendingOps.get(loginId);
      if (!queued || queued.length === 0) return;
      const batch = queued.splice(0, queued.length);
      if (queued.length === 0) this.pendingOps.delete(loginId);

      try {
        await ownership.withOwnedLoginLock(loginId, (owned) => {
          if (!owned) {
            this.purgeMemoryForLogin(loginId);
            this.safeRemoveStorageKey(this.bucketKey(loginId));
            return;
          }
          const current = this.safeReadStorage(loginId);
          const next = applyOps(current, batch);
          if (next) {
            this.memoryState.set(loginId, next);
          } else {
            this.memoryState.delete(loginId);
          }
          this.safeWriteStorage(loginId, next);
        });
      } catch {
        // Lock or storage rejection fails closed without crashing UI state.
      }
    } while (this.flushNeedsRerun.has(loginId) || (this.pendingOps.get(loginId)?.length ?? 0) > 0);
  }

  private purgeMemoryForLogin(loginId: string): void {
    this.memoryState.delete(loginId);
    this.pendingOps.delete(loginId);
    this.flushNeedsRerun.delete(loginId);
    this.touchedLoginIds.delete(loginId);
  }

  /** Wait for any pending durable writes to settle (useful in tests). */
  async flush(): Promise<void> {
    while (this.flushChains.size > 0) {
      await Promise.all([...this.flushChains.values()]);
    }
  }

  getAccountView(loginId: string | null | undefined): PersistedAccountViewState | null {
    if (!isValidLoginId(loginId)) return null;
    if (this.ownership && !this.ownership.hasDurableOwnership(loginId)) {
      this.purgeMemoryForLogin(loginId);
      return null;
    }
    return this.readEffectiveState(loginId);
  }

  getWorkspaceView(
    loginId: string | null | undefined,
    workspaceId: string | null | undefined,
  ): PersistedWorkspaceView | null {
    if (!isValidLoginId(loginId) || !isValidId(workspaceId)) return null;
    const accountView = this.getAccountView(loginId);
    if (!accountView) return null;
    const match = accountView.byWorkspace.find((entry) => sameId(entry.workspaceId, workspaceId));
    return match ? match.view : null;
  }

  rememberWorkspace(loginId: string | null | undefined, workspaceId: string | null | undefined): void {
    if (!isValidLoginId(loginId) || !isValidId(workspaceId)) return;
    if (this.ownership && !this.ownership.hasDurableOwnership(loginId)) {
      this.purgeMemoryForLogin(loginId);
      return;
    }
    this.touchedLoginIds.add(loginId);
    const op: ViewWriteOp = { kind: "workspace", workspaceId, updatedAt: this.nextTimestamp() };
    if (this.durableEnabled) {
      this.enqueueDurableOp(loginId, op);
      return;
    }
    const next = applyOps(this.memoryState.get(loginId) ?? null, [op]);
    if (next) this.memoryState.set(loginId, next);
  }

  rememberWorkspaceView(
    loginId: string | null | undefined,
    workspaceId: string | null | undefined,
    patch: PersistedWorkspaceViewPatch,
  ): void {
    if (!isValidLoginId(loginId) || !isValidId(workspaceId)) return;
    if (this.ownership && !this.ownership.hasDurableOwnership(loginId)) {
      this.purgeMemoryForLogin(loginId);
      return;
    }
    this.touchedLoginIds.add(loginId);
    const op: ViewWriteOp = {
      kind: "view",
      workspaceId,
      patch,
      updatedAt: this.nextTimestamp(),
    };
    if (this.durableEnabled) {
      this.enqueueDurableOp(loginId, op);
      return;
    }
    const next = applyOps(this.memoryState.get(loginId) ?? null, [op]);
    if (next) this.memoryState.set(loginId, next);
  }

  clearAccount(loginId: string): void {
    if (!isValidLoginId(loginId)) return;
    this.purgeMemoryForLogin(loginId);
    this.safeRemoveStorageKey(this.bucketKey(loginId));
  }

  clearAll(): void {
    const loginIds = new Set<string>([
      ...this.touchedLoginIds,
      ...this.knownAccountIds,
      ...this.pendingOps.keys(),
      ...this.memoryState.keys(),
    ]);
    this.pendingOps.clear();
    this.flushNeedsRerun.clear();
    this.memoryState.clear();
    this.touchedLoginIds.clear();
    for (const loginId of loginIds) {
      this.safeRemoveStorageKey(this.bucketKey(loginId));
    }
    for (const key of this.enumerateOriginViewKeys()) {
      this.safeRemoveStorageKey(key);
    }
  }

  pruneOrphans(ownedLoginIds: ReadonlySet<string>): void {
    const tracked = new Set<string>([
      ...this.pendingOps.keys(),
      ...this.memoryState.keys(),
      ...this.touchedLoginIds,
    ]);
    for (const loginId of tracked) {
      if (!ownedLoginIds.has(loginId)) {
        this.purgeMemoryForLogin(loginId);
        this.safeRemoveStorageKey(this.bucketKey(loginId));
      }
    }
    for (const key of this.enumerateOriginViewKeys()) {
      const loginId = key.slice(this.keyPrefix.length);
      if (!ownedLoginIds.has(loginId)) {
        this.safeRemoveStorageKey(key);
      }
    }
  }

  reconcileAccounts(accounts: readonly ShellAccountRecord[], _activeLoginId: string | null): void {
    const owned = new Set(accounts.map((account) => account.loginId));
    if (owned.size === 0) {
      this.clearAll();
      this.knownAccountIds = owned;
      return;
    }
    for (const previous of this.knownAccountIds) {
      if (!owned.has(previous)) {
        this.clearAccount(previous);
      }
    }
    this.pruneOrphans(owned);
    this.knownAccountIds = owned;
  }

  bindAccounts(accounts: ShellAccountManager | DraftOwnershipCoordinator): () => void {
    this.unbindOwnership?.();
    this.ownership = accounts;

    const unsubLockedErasure = accounts.onLockedLoginErasure((loginIds, options) => {
      if (options.all) {
        this.clearAll();
        return;
      }
      for (const loginId of loginIds) {
        this.clearAccount(loginId);
      }
    });

    const sync = () => {
      this.reconcileAccounts(accounts.getAccounts(), accounts.getActiveAccount()?.loginId ?? null);
    };
    sync();
    const unsubChange = accounts.onChange(sync);

    const unbind = () => {
      unsubLockedErasure();
      unsubChange();
      if (this.ownership === accounts) {
        this.ownership = null;
      }
      if (this.unbindOwnership === unbind) {
        this.unbindOwnership = null;
      }
    };
    this.unbindOwnership = unbind;
    return unbind;
  }

  private enumerateOriginViewKeys(): string[] {
    if (!this.storage?.keys) return [];
    try {
      return this.storage.keys().filter((key) => key.startsWith(this.keyPrefix));
    } catch {
      return [];
    }
  }
}
