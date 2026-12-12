/**
 * Per-surface composer draft persistence and memory-only staged attachment drafts.
 *
 * Security & isolation invariants:
 * - Stored strictly under `commonswarm:shell:v1:drafts:<originHash>:<loginId>` (one isolated
 *   bucket per signed-in account and deployment origin; zero collision with `site/` or auth slots).
 * - Every draft entry is explicitly scoped by `(loginId, workspaceId, surfaceKey)` inside a
 *   schema-validated array (zero dynamic object keys, zero prototype-pollution surface, zero
 *   delimiter-collision risk).
 * - Strictly bounded: per-draft character cap, per-account LRU entry cap, and serialized UTF-8
 *   byte cap. Blank whitespace is never persisted; emptying the last draft deletes the key.
 * - Binary `File` staged attachments live strictly in memory (never written to storage) and are
 *   purged on account switch, sign-out, or account removal.
 * - Lock-serialized durable ownership fencing: durable writes (`setDraft`, `clearDraft`) NEVER
 *   write without an ownership coordinator (`ShellAccountManager` or `DraftOwnershipCoordinator`).
 *   Every durable write runs inside the exact same `registry -> slot` lock boundary as `signOut`,
 *   `signOutAll`, and same-user login replacement, rechecking durable login ownership inside the
 *   lock before writing; erasure hooks also run synchronously inside that lock before release so
 *   a surviving stale tab can NEVER recreate a removed/replaced login's bucket, even before
 *   cross-tab `storage` events are delivered.
 */
import {
  isBlankWhitespace,
  shellDraftsStorageKey,
  shellDraftsStoragePrefix,
  type KeyValueStoragePort,
  type ShellAccountRecord,
} from "../../contracts/src/index.ts";
import type { LockedLoginErasureHook, ShellAccountManager } from "./account-manager.ts";
import type { StagedChatAttachment } from "./chat-attachments.ts";

/** Twice the 8,000-char server post_signal limit so users can edit down an oversized draft safely. */
export const COMPOSER_DRAFT_MAX_CHARS = 16_000;
export const COMPOSER_DRAFT_MAX_ENTRIES_PER_ACCOUNT = 50;
export const COMPOSER_DRAFT_MAX_BUCKET_BYTES = 128 * 1024;
const MAX_SCOPE_SEGMENT_LEN = 256;

export interface ComposerDraftScope {
  readonly loginId: string;
  readonly workspaceId: string;
  /** Surface identifier within the workspace, e.g. `channel:<id>`, `conversation:<id>`, `thread:<rootId>`. */
  readonly surfaceKey: string;
}

export interface DraftStoragePort extends KeyValueStoragePort {
  /** Optional key enumeration (available on `window.localStorage`) for orphan & sign-out-all sweeps. */
  keys?(): readonly string[];
}

/**
 * Ownership and lock coordinator synchronizing durable draft writes and erasure with durable
 * account ownership mutations (`ShellAccountManager`). Without one, durable storage is never
 * written (fails closed to memory-only).
 */
export interface DraftOwnershipCoordinator {
  hasDurableOwnership(loginId: string): boolean;
  withOwnedLoginLock<T>(loginId: string, fn: (owned: boolean) => T): Promise<T>;
  onLockedLoginErasure(hook: LockedLoginErasureHook): () => void;
  getAccounts(): readonly ShellAccountRecord[];
  getActiveAccount(): ShellAccountRecord | null;
  onChange(listener: () => void): () => void;
}

export interface ComposerDraftLimits {
  readonly maxDraftChars?: number;
  readonly maxEntriesPerAccount?: number;
  readonly maxBucketBytes?: number;
}

export interface ComposerDraftStoreOptions {
  readonly originHash: string;
  readonly storage?: DraftStoragePort | null;
  /** Authoritative account/lock coordinator. Required for durable persistence; omitted -> memory-only. */
  readonly accounts?: ShellAccountManager | DraftOwnershipCoordinator | null;
  readonly now?: () => number;
  readonly limits?: ComposerDraftLimits;
}

/** Only identity and the spelling in the draft. Never persist picker actions or host details. */
export interface DraftMention {
  readonly kind: "person" | "agent";
  readonly id: string;
  readonly name: string;
}

interface PersistedDraftEntry {
  readonly mentions?: readonly DraftMention[];
  readonly w: string;
  readonly s: string;
  readonly t: string;
  readonly u: number;
}

interface PersistedDraftBucket {
  readonly v: 1;
  readonly entries: readonly PersistedDraftEntry[];
}

type PendingDraftOp =
  | ({ readonly kind: "set" } & PersistedDraftEntry)
  | { readonly kind: "clear"; readonly w: string; readonly s: string };

const utf8Encoder = new TextEncoder();

function utf8ByteLength(value: string): number {
  return utf8Encoder.encode(value).byteLength;
}

function isValidLoginId(loginId: string): boolean {
  return (
    typeof loginId === "string" &&
    loginId.length > 0 &&
    loginId.length <= MAX_SCOPE_SEGMENT_LEN &&
    !loginId.includes(":") &&
    !/[\r\n\0]/.test(loginId)
  );
}

function isValidScopeSegment(segment: string): boolean {
  return (
    typeof segment === "string" &&
    segment.length > 0 &&
    segment.length <= MAX_SCOPE_SEGMENT_LEN &&
    !/[\r\n\0]/.test(segment)
  );
}

export function isValidComposerDraftScope(scope: ComposerDraftScope | null | undefined): scope is ComposerDraftScope {
  return Boolean(
    scope &&
      isValidLoginId(scope.loginId) &&
      isValidScopeSegment(scope.workspaceId) &&
      isValidScopeSegment(scope.surfaceKey),
  );
}

/** Clamp UTF-16 string without splitting a surrogate pair at the boundary. */
function clampDraftText(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  if (maxChars <= 0) return "";
  let end = maxChars;
  const lastCode = text.charCodeAt(end - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    end -= 1;
  }
  return text.slice(0, end);
}

function surfaceMemoryKey(workspaceId: string, surfaceKey: string): string {
  return `${workspaceId}\0${surfaceKey}`;
}

function sameEntry(entry: PersistedDraftEntry, workspaceId: string, surfaceKey: string): boolean {
  return entry.w === workspaceId && entry.s === surfaceKey;
}

export class ComposerDraftStore {
  readonly originHash: string;
  readonly maxDraftChars: number;
  readonly maxEntriesPerAccount: number;
  readonly maxBucketBytes: number;

  private readonly storage: DraftStoragePort | null;
  private readonly now: () => number;
  private readonly keyPrefix: string;
  private ownership: DraftOwnershipCoordinator | null = null;
  private unbindOwnership: (() => void) | null = null;
  /** Per-account in-memory text fallback (used when durable storage/coordinator is absent or quota throws). */
  private readonly memoryDrafts = new Map<string, Map<string, PersistedDraftEntry>>();
  /** Coalesced pending durable ops awaiting their `registry -> slot` locked commit. */
  private readonly pendingOps = new Map<string, Map<string, PendingDraftOp>>();
  /** Per-login monotonic timestamp counter so rapid updates preserve deterministic LRU ordering. */
  private readonly lastOpTime = new Map<string, number>();
  /** In-flight serialized locked flush promises per loginId. */
  private readonly flushPromises = new Map<string, Promise<void>>();
  private readonly flushNeedsRerun = new Set<string>();
  /** Per-account memory-only staged file attachments (never written to persistent storage). */
  private readonly memoryStaged = new Map<string, Map<string, readonly StagedChatAttachment[]>>();
  /** Account loginIds observed by this store so signOut/signOutAll can erase even without `keys()`. */
  private readonly touchedLoginIds = new Set<string>();
  private lastActiveLoginId: string | null = null;
  private knownAccountIds = new Set<string>();

  constructor(options: ComposerDraftStoreOptions) {
    this.originHash = options.originHash;
    this.storage = options.storage ?? null;
    this.now = options.now ?? (() => Date.now());
    this.maxDraftChars = Math.max(1, options.limits?.maxDraftChars ?? COMPOSER_DRAFT_MAX_CHARS);
    this.maxEntriesPerAccount = Math.max(1, options.limits?.maxEntriesPerAccount ?? COMPOSER_DRAFT_MAX_ENTRIES_PER_ACCOUNT);
    this.maxBucketBytes = Math.max(256, options.limits?.maxBucketBytes ?? COMPOSER_DRAFT_MAX_BUCKET_BYTES);
    this.keyPrefix = shellDraftsStoragePrefix(this.originHash);
    if (options.accounts) {
      this.bindAccounts(options.accounts);
    }
  }

  private get durableEnabled(): boolean {
    return this.storage !== null && this.ownership !== null;
  }

  private bucketKey(loginId: string): string {
    return shellDraftsStorageKey(this.originHash, loginId);
  }

  private nextTimestamp(loginId: string): number {
    const prev = this.lastOpTime.get(loginId) ?? 0;
    const next = Math.max(this.now(), prev + 1);
    this.lastOpTime.set(loginId, next);
    return next;
  }

  private purgeMemoryForLogin(loginId: string): void {
    this.pendingOps.delete(loginId);
    this.flushNeedsRerun.delete(loginId);
    this.memoryDrafts.delete(loginId);
    this.memoryStaged.delete(loginId);
    this.lastOpTime.delete(loginId);
    this.touchedLoginIds.delete(loginId);
  }

  private readDurableBucketEntries(loginId: string): PersistedDraftEntry[] {
    if (!this.storage) return [];
    const key = this.bucketKey(loginId);
    let raw: string | null = null;
    try {
      raw = this.storage.getItem(key);
    } catch {
      return [];
    }
    if (!raw) return [];
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      this.safeRemoveStorageKey(key);
      return [];
    }
    if (
      !parsed ||
      typeof parsed !== "object" ||
      Array.isArray(parsed) ||
      (parsed as Partial<PersistedDraftBucket>).v !== 1 ||
      !Array.isArray((parsed as Partial<PersistedDraftBucket>).entries)
    ) {
      this.safeRemoveStorageKey(key);
      return [];
    }

    const valid: PersistedDraftEntry[] = [];
    const seen = new Set<string>();
    for (const item of (parsed as PersistedDraftBucket).entries) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const rec = item as Partial<PersistedDraftEntry>;
      if (
        typeof rec.w !== "string" ||
        !isValidScopeSegment(rec.w) ||
        typeof rec.s !== "string" ||
        !isValidScopeSegment(rec.s) ||
        typeof rec.t !== "string" ||
        isBlankWhitespace(rec.t) ||
        typeof rec.u !== "number" ||
        !Number.isFinite(rec.u)
      ) {
        continue;
      }
      const dedupeKey = surfaceMemoryKey(rec.w, rec.s);
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      const mentions = Array.isArray(rec.mentions) ? rec.mentions.flatMap((item: DraftMention) =>
        item && (item.kind === "person" || item.kind === "agent") && typeof item.id === "string" &&
          typeof item.name === "string" ? [{ kind: item.kind, id: item.id, name: item.name }] : []) : [];
      valid.push({
        ...(mentions.length ? { mentions } : {}),
        w: rec.w,
        s: rec.s,
        t: clampDraftText(rec.t, this.maxDraftChars),
        u: rec.u,
      });
    }
    return this.enforceLimits(valid);
  }

  private readEffectiveEntries(loginId: string): PersistedDraftEntry[] {
    const base =
      !this.durableEnabled || this.memoryDrafts.has(loginId)
        ? [...(this.memoryDrafts.get(loginId)?.values() ?? [])].sort((a, b) => a.u - b.u)
        : this.readDurableBucketEntries(loginId);
    const pending = this.pendingOps.get(loginId);
    if (!pending || pending.size === 0) return base;
    return this.applyOps(base, [...pending.values()]);
  }

  private applyOps(entries: readonly PersistedDraftEntry[], ops: readonly PendingDraftOp[]): PersistedDraftEntry[] {
    let next = [...entries];
    const ordered = [...ops].sort((a, b) => {
      const aTime = a.kind === "set" ? a.u : 0;
      const bTime = b.kind === "set" ? b.u : 0;
      return aTime - bTime;
    });
    for (const op of ordered) {
      next = next.filter((entry) => !sameEntry(entry, op.w, op.s));
      if (op.kind === "set" && !isBlankWhitespace(op.t)) {
        const clamped = clampDraftText(op.t, this.maxDraftChars);
        if (!isBlankWhitespace(clamped)) {
          const maxExisting = next.reduce((max, item) => Math.max(max, item.u), 0);
          next.push({
            w: op.w,
            s: op.s,
            t: clamped,
            ...(op.mentions ? { mentions: op.mentions } : {}),
            u: Math.max(op.u, maxExisting + 1),
          });
        }
      }
    }
    return this.enforceLimits(next);
  }

  private enforceLimits(entries: readonly PersistedDraftEntry[]): PersistedDraftEntry[] {
    const sorted = [...entries].sort((a, b) => a.u - b.u);
    while (sorted.length > this.maxEntriesPerAccount) {
      sorted.shift();
    }
    while (sorted.length > 0) {
      const serialized = JSON.stringify({ v: 1, entries: sorted } satisfies PersistedDraftBucket);
      if (utf8ByteLength(serialized) <= this.maxBucketBytes) {
        return sorted;
      }
      if (sorted.length === 1) {
        const only = sorted[0]!;
        const overhead = utf8ByteLength(JSON.stringify({ v: 1, entries: [{ ...only, t: "" }] }));
        const budget = Math.max(0, this.maxBucketBytes - overhead);
        const shrunk = this.shrinkToUtf8Bytes(only.t, budget);
        if (!shrunk || isBlankWhitespace(shrunk)) return [];
        sorted[0] = { ...only, t: shrunk };
        return sorted;
      }
      sorted.shift();
    }
    return sorted;
  }

  private shrinkToUtf8Bytes(text: string, maxBytes: number): string {
    if (maxBytes <= 0) return "";
    let low = 0;
    let high = text.length;
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      const candidate = clampDraftText(text, mid);
      if (utf8ByteLength(JSON.stringify(candidate)) <= maxBytes) {
        low = mid;
      } else {
        high = mid - 1;
      }
    }
    return clampDraftText(text, low);
  }

  private safeRemoveStorageKey(key: string): void {
    if (!this.storage) return;
    try {
      this.storage.removeItem(key);
    } catch {
      // Best-effort storage cleanup.
    }
  }

  private writeMemoryOnlyEntries(loginId: string, entries: readonly PersistedDraftEntry[]): void {
    const bounded = this.enforceLimits(entries);
    if (bounded.length === 0) {
      this.memoryDrafts.delete(loginId);
      return;
    }
    const mem = new Map<string, PersistedDraftEntry>();
    for (const entry of bounded) {
      mem.set(surfaceMemoryKey(entry.w, entry.s), entry);
    }
    this.memoryDrafts.set(loginId, mem);
  }

  /** Must ONLY be invoked inside `ownership.withOwnedLoginLock(loginId, ...)` after verifying `owned === true`. */
  private writeDurableBucketEntriesLocked(loginId: string, entries: readonly PersistedDraftEntry[]): void {
    const bounded = this.enforceLimits(entries);
    const key = this.bucketKey(loginId);
    if (bounded.length === 0) {
      this.memoryDrafts.delete(loginId);
      this.safeRemoveStorageKey(key);
      return;
    }

    const payload = JSON.stringify({ v: 1, entries: bounded } satisfies PersistedDraftBucket);
    try {
      this.storage!.setItem(key, payload);
      // Durable write succeeded; clear any stale in-memory quota fallback for this account.
      this.memoryDrafts.delete(loginId);
    } catch {
      // QuotaExceededError or disabled storage: retry once with only the newest entry, else keep in memory.
      const newestOnly = bounded.slice(-1);
      try {
        this.storage!.setItem(key, JSON.stringify({ v: 1, entries: newestOnly } satisfies PersistedDraftBucket));
        this.memoryDrafts.delete(loginId);
      } catch {
        this.writeMemoryOnlyEntries(loginId, bounded);
      }
    }
  }

  private enqueueDurableOp(loginId: string, op: PendingDraftOp): void {
    let ops = this.pendingOps.get(loginId);
    if (!ops) {
      ops = new Map();
      this.pendingOps.set(loginId, ops);
    }
    const key = surfaceMemoryKey(op.w, op.s);
    ops.delete(key);
    ops.set(key, op);
    this.scheduleDurableFlush(loginId);
  }

  private scheduleDurableFlush(loginId: string): void {
    if (!this.durableEnabled) return;
    if (this.flushPromises.has(loginId)) {
      this.flushNeedsRerun.add(loginId);
      return;
    }
    const run = (async () => {
      try {
        do {
          this.flushNeedsRerun.delete(loginId);
          const coordinator = this.ownership;
          if (!coordinator || !this.storage) return;
          await coordinator.withOwnedLoginLock(loginId, (owned) => {
            if (!owned) {
              // Stale tab fence: login was signed out or replaced before or during lock wait.
              this.purgeMemoryForLogin(loginId);
              this.safeRemoveStorageKey(this.bucketKey(loginId));
              return;
            }
            const ops = this.pendingOps.get(loginId);
            if (!ops || ops.size === 0) return;
            const batch = [...ops.values()];
            this.pendingOps.delete(loginId);
            const base = this.memoryDrafts.has(loginId)
              ? [...(this.memoryDrafts.get(loginId)?.values() ?? [])].sort((a, b) => a.u - b.u)
              : this.readDurableBucketEntries(loginId);
            const merged = this.applyOps(base, batch);
            this.writeDurableBucketEntriesLocked(loginId, merged);
          });
        } while (this.flushNeedsRerun.has(loginId) && (this.pendingOps.get(loginId)?.size ?? 0) > 0);
      } finally {
        this.flushPromises.delete(loginId);
        if (this.durableEnabled && (this.pendingOps.get(loginId)?.size ?? 0) > 0) {
          this.scheduleDurableFlush(loginId);
        }
      }
    })();
    this.flushPromises.set(loginId, run);
  }

  /** Wait for all currently queued locked durable writes to finish (for deterministic tests and shutdown). */
  async flush(): Promise<void> {
    while (this.flushPromises.size > 0) {
      await Promise.all([...this.flushPromises.values()]);
    }
  }

  getDraft(scope: ComposerDraftScope | null | undefined): string {
    return this.readDraft(scope)?.text ?? "";
  }

  readDraft(scope: ComposerDraftScope | null | undefined) {
    if (!isValidComposerDraftScope(scope)) return;
    if (this.ownership && !this.ownership.hasDurableOwnership(scope.loginId)) {
      this.purgeMemoryForLogin(scope.loginId);
      return;
    }
    this.touchedLoginIds.add(scope.loginId);
    const entry = this.readEffectiveEntries(scope.loginId).find((item) => sameEntry(item, scope.workspaceId, scope.surfaceKey));
    return entry && { text: entry.t, mentions: entry.mentions };
  }

  setDraft(scope: ComposerDraftScope | null | undefined, text: string, mentions?: readonly DraftMention[]): void {
    if (!isValidComposerDraftScope(scope)) return;
    if (this.ownership && !this.ownership.hasDurableOwnership(scope.loginId)) {
      // Fail closed immediately when durable ownership has already been revoked.
      this.purgeMemoryForLogin(scope.loginId);
      return;
    }
    if (isBlankWhitespace(text)) {
      this.clearDraft(scope);
      return;
    }
    const clamped = clampDraftText(text, this.maxDraftChars);
    if (isBlankWhitespace(clamped)) {
      this.clearDraft(scope);
      return;
    }
    this.touchedLoginIds.add(scope.loginId);
    const op: PendingDraftOp = {
      kind: "set",
      w: scope.workspaceId,
      s: scope.surfaceKey,
      t: clamped,
      ...(mentions?.length ? { mentions: mentions.map(({ kind, id, name }) => ({ kind, id, name })) } : {}),
      u: this.nextTimestamp(scope.loginId),
    };
    if (this.durableEnabled) {
      this.enqueueDurableOp(scope.loginId, op);
      return;
    }
    const existing = this.readEffectiveEntries(scope.loginId);
    this.writeMemoryOnlyEntries(scope.loginId, this.applyOps(existing, [op]));
  }

  clearDraft(scope: ComposerDraftScope | null | undefined): void {
    if (!isValidComposerDraftScope(scope)) return;
    if (this.ownership && !this.ownership.hasDurableOwnership(scope.loginId)) {
      this.purgeMemoryForLogin(scope.loginId);
      return;
    }
    const op: PendingDraftOp = {
      kind: "clear",
      w: scope.workspaceId,
      s: scope.surfaceKey,
    };
    if (this.durableEnabled) {
      this.enqueueDurableOp(scope.loginId, op);
      return;
    }
    const existing = this.readEffectiveEntries(scope.loginId);
    const next = this.applyOps(existing, [op]);
    if (next.length !== existing.length) {
      this.writeMemoryOnlyEntries(scope.loginId, next);
    }
  }

  getStaged(scope: ComposerDraftScope | null | undefined): readonly StagedChatAttachment[] {
    if (!isValidComposerDraftScope(scope)) return [];
    if (this.ownership && !this.ownership.hasDurableOwnership(scope.loginId)) {
      this.purgeMemoryForLogin(scope.loginId);
      return [];
    }
    const bySurface = this.memoryStaged.get(scope.loginId);
    if (!bySurface) return [];
    return bySurface.get(surfaceMemoryKey(scope.workspaceId, scope.surfaceKey)) ?? [];
  }

  setStaged(scope: ComposerDraftScope | null | undefined, files: readonly StagedChatAttachment[]): void {
    if (!isValidComposerDraftScope(scope)) return;
    if (this.ownership && !this.ownership.hasDurableOwnership(scope.loginId)) {
      this.purgeMemoryForLogin(scope.loginId);
      return;
    }
    this.touchedLoginIds.add(scope.loginId);
    const key = surfaceMemoryKey(scope.workspaceId, scope.surfaceKey);
    if (files.length === 0) {
      const bySurface = this.memoryStaged.get(scope.loginId);
      if (!bySurface) return;
      bySurface.delete(key);
      if (bySurface.size === 0) this.memoryStaged.delete(scope.loginId);
      return;
    }
    let bySurface = this.memoryStaged.get(scope.loginId);
    if (!bySurface) {
      bySurface = new Map();
      this.memoryStaged.set(scope.loginId, bySurface);
    }
    bySurface.set(key, files);
  }

  clearStaged(scope: ComposerDraftScope | null | undefined): void {
    this.setStaged(scope, []);
  }

  /** Erase every persisted and in-memory draft and staged file for one signed-out/removed account. */
  clearAccount(loginId: string): void {
    if (!isValidLoginId(loginId)) return;
    this.purgeMemoryForLogin(loginId);
    this.safeRemoveStorageKey(this.bucketKey(loginId));
  }

  /** Erase every draft bucket under this deployment origin and clear all in-memory drafts/files. */
  clearAll(): void {
    const loginIds = new Set<string>([
      ...this.touchedLoginIds,
      ...this.knownAccountIds,
      ...this.pendingOps.keys(),
      ...this.memoryDrafts.keys(),
      ...this.memoryStaged.keys(),
    ]);
    this.pendingOps.clear();
    this.flushNeedsRerun.clear();
    this.memoryDrafts.clear();
    this.memoryStaged.clear();
    this.lastOpTime.clear();
    this.touchedLoginIds.clear();
    for (const loginId of loginIds) {
      this.safeRemoveStorageKey(this.bucketKey(loginId));
    }
    for (const key of this.enumerateOriginDraftKeys()) {
      this.safeRemoveStorageKey(key);
    }
  }

  /** Sweep any persisted or in-memory draft bucket whose `loginId` is no longer durably owned. */
  pruneOrphans(ownedLoginIds: ReadonlySet<string>): void {
    const tracked = new Set<string>([
      ...this.pendingOps.keys(),
      ...this.memoryDrafts.keys(),
      ...this.memoryStaged.keys(),
      ...this.touchedLoginIds,
    ]);
    for (const loginId of tracked) {
      if (!ownedLoginIds.has(loginId)) {
        this.purgeMemoryForLogin(loginId);
        this.safeRemoveStorageKey(this.bucketKey(loginId));
      }
    }
    for (const key of this.enumerateOriginDraftKeys()) {
      const loginId = key.slice(this.keyPrefix.length);
      if (!ownedLoginIds.has(loginId)) {
        this.safeRemoveStorageKey(key);
      }
    }
  }

  /**
   * Synchronize draft storage and memory caches against the current durable account list and active login.
   * - Removed/signed-out accounts have both durable storage and memory erased immediately.
   * - When no accounts remain (`signOutAll`), sweeps every draft key for this origin.
   * - On account switch, clears in-memory staged files and fallback cache for the departing account.
   */
  reconcileAccounts(accounts: readonly ShellAccountRecord[], activeLoginId: string | null): void {
    const owned = new Set(accounts.map((account) => account.loginId));
    if (owned.size === 0) {
      this.clearAll();
      this.knownAccountIds = owned;
      this.lastActiveLoginId = null;
      return;
    }

    for (const previous of this.knownAccountIds) {
      if (!owned.has(previous)) {
        this.clearAccount(previous);
      }
    }
    this.pruneOrphans(owned);

    if (this.lastActiveLoginId && this.lastActiveLoginId !== activeLoginId) {
      // On account switch, purge in-memory File objects for the departing account so raw local
      // file handles never linger in memory while another account is active.
      this.memoryStaged.delete(this.lastActiveLoginId);
      if (this.durableEnabled) {
        this.memoryDrafts.delete(this.lastActiveLoginId);
      }
    }

    this.knownAccountIds = owned;
    this.lastActiveLoginId = activeLoginId;
  }

  /**
   * Bind to `ShellAccountManager` (or a `DraftOwnershipCoordinator`) so durable writes and
   * sign-out / re-auth erasure serialize inside the exact same `registry -> slot` lock boundary.
   */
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

  private enumerateOriginDraftKeys(): string[] {
    if (!this.storage?.keys) return [];
    try {
      return this.storage.keys().filter((key) => key.startsWith(this.keyPrefix));
    } catch {
      return [];
    }
  }
}
