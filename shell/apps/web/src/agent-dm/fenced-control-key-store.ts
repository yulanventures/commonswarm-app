/**
 * Tracked, fail-closed control-key erasure lifecycle for the Web & Desktop shell.
 *
 * Security invariants:
 * - Each `(origin, userId)` scope has its OWN dedicated durable fence key in synchronous
 *   storage (`commonswarm:shell:v1:control-key-fence:<originHash>:<encodedScope>`), eliminating
 *   cross-scope read-modify-write races across browser tabs.
 * - Positive active-scope sealing + negative erasing-fence state machine:
 *   - Before writing a scope to persistent storage (`putControlKey`, `putPinnedHost`,
 *     `nextClientSeq`), a durable `{ version: 1, state: "active", sealId, loginId }` record is
 *     written to the scope key (failing closed if storage rejects the write or residual unsealed
 *     data exists in the inner store).
 *   - Sign-out synchronously generates a unique `erasureId`, fences the scope in memory, and
 *     writes `{ version: 1, state: "erasing", erasureId, origin, userId }` inside
 *     `ShellAccountManager`'s `registry -> slot` lock boundary BEFORE locks release or UI
 *     listeners observe the departed account.
 *   - If writing the durable `"erasing"` fence fails, the store immediately attempts to destroy
 *     the `"active"` seal via `removeItem`, still attempts `inner.clearScope`, and FAILS CLOSED
 *     on sign-out. On reload, any residual inner record without a matching `"active"` seal (or
 *     with a superseded `loginId`) fails closed with `SessionClientError("storage_unavailable")`
 *     so a pre-sign-out private `CryptoKey` handle or pinned host identity can NEVER be exposed.
 *   - Durable fence reads fail closed on ANY `getItem` exception or malformed/corrupt payload
 *     (NEVER treating an unreadable fence record as an empty/clear fence).
 *   - Removing a durable `"erasing"` fence after `inner.clearScope` succeeds uses a
 *     lock-guarded compare-and-swap on the exact `erasureId`, ensuring one tab's earlier
 *     cleanup can NEVER remove a newer fence installed by another tab.
 * - In-flight reads re-check the per-scope erasure epoch after awaiting the inner store, and
 *   in-flight writes that race with sign-out re-trigger erasure and fail closed.
 */
import {
  shellRegistryLockName,
  type ExclusiveLockPort,
  type KeyValueStoragePort,
  type PinnedAccountContext,
  type ShellSignOutResult,
} from "../../../../packages/contracts/src/index.ts";
import type {
  DepartedLoginSession,
  DraftStoragePort,
  ShellAccountManager,
} from "../../../../packages/runtime/src/index.ts";
import {
  IndexedDbControlKeyStore,
  MemoryControlKeyStore,
  PQ_PROTOCOL_FLOOR_LEGACY,
  SessionClientError,
  evaluateAccountPinCommit,
  type CommitAccountPinnedHostResult,
  type ControlKeyScope,
  type ControlKeyStore,
  type CreateControlKeyIfAbsentOptions,
  type CreateControlKeyIfAbsentResult,
  type PinnedHostIdentity,
  type PqProtocolFloor,
  type StoredControlKeyRecord,
} from "../../../../packages/session-client/src/index.ts";


export const CONTROL_KEY_ERASURE_FENCE_STORAGE_PREFIX = "commonswarm:shell:v1:control-key-fence:" as const;
export const CONTROL_KEY_PENDING_REVOCATION_STORAGE_PREFIX = "commonswarm:shell:v1:pending-key-revocations:" as const;

export interface PendingControlKeyRevocation {
  readonly keyId: string;
  readonly userId: string;
  readonly loginId: string | null;
  readonly label: string | null;
  readonly fingerprintSha256: string | null;
  readonly hybridFingerprintSha384: string | null;
  readonly requestedAt: string;
  readonly status: "revocation_pending";
  readonly lastAttemptAt: string | null;
  readonly lastError: string | null;
}

export interface TrackedControlKeyMetadata {
  readonly keyId: string;
  readonly loginId: string | null;
  readonly label: string | null;
  readonly fingerprintSha256: string | null;
  readonly hybridFingerprintSha384: string | null;
}

export type CloudControlKeyRevokeResult =
  | { readonly status: "revoked"; readonly keyId: string }
  | { readonly status: "already_revoked"; readonly keyId: string }
  | { readonly status: "key_not_found"; readonly keyId: string };

export type CloudControlKeyRevoker = (input: {
  readonly userId: string;
  readonly loginId: string | null;
  readonly keyId: string;
  readonly accessToken?: string;
  readonly pinned?: PinnedAccountContext;
  readonly signal?: AbortSignal;
}) => Promise<CloudControlKeyRevokeResult>;

export function pendingControlKeyRevocationsStorageKey(originHash: string, userId: string): string {
  return `${CONTROL_KEY_PENDING_REVOCATION_STORAGE_PREFIX}${originHash}:${encodeURIComponent(userId.trim().toLowerCase())}`;
}

export type ScopeErasureFenceState = "clear" | "pending" | "failed";

export interface ScopeErasureFailure {
  readonly scopeKey: string;
  readonly scope: ControlKeyScope;
  readonly error: SessionClientError;
}

export interface ScopeErasureReconcileResult {
  readonly cleared: readonly string[];
  readonly failed: readonly ScopeErasureFailure[];
}

export type DurableFenceStoragePort = KeyValueStoragePort & {
  readonly keys?: () => readonly string[];
};

export interface FencedControlKeyStoreOptions {
  readonly inner: ControlKeyStore;
  /** Optional synchronous durable storage (e.g. `localStorage`) so fences survive page reloads and cross-tab sign-outs. */
  readonly fenceStorage?: DurableFenceStoragePort | null;
  /** Required when `fenceStorage` is provided: deployment origin hash scoping per-scope fence keys. */
  readonly fenceOriginHash?: string;
  /** Optional exclusive lock port (e.g. `navigator.locks`) serializing compare-and-swap fence removal with account sign-out locks. */
  readonly locks?: ExclusiveLockPort | null;
  /** Optional lookup returning the currently active `loginId` for a signed-in userId so stale pre-sign-out seals fail closed even if both `setItem` and `removeItem` failed. */
  readonly getActiveLoginIdForUser?: (userId: string) => string | null;
}

interface ScopeFenceEntry {
  status: "pending" | "failed";
  readonly generation: number;
  readonly erasureId: string;
  readonly scope: ControlKeyScope;
  readonly promise: Promise<void>;
  error: SessionClientError | null;
}

interface DurableActiveFenceRecord {
  readonly version: 1;
  readonly state: "active";
  readonly sealId: string;
  readonly loginId: string | null;
  readonly origin: string;
  readonly userId: string;
  readonly keyId?: string | null;
  readonly label?: string | null;
  readonly fingerprintSha256?: string | null;
  readonly hybridFingerprintSha384?: string | null;
}

interface DurableErasingFenceRecord {
  readonly version: 1;
  readonly state: "erasing";
  readonly erasureId: string;
  readonly origin: string;
  readonly userId: string;
}

type DurableFenceRecord = DurableActiveFenceRecord | DurableErasingFenceRecord;

export function controlKeyErasureFenceKeyPrefix(originHash: string): string {
  return `${CONTROL_KEY_ERASURE_FENCE_STORAGE_PREFIX}${originHash}:`;
}

export function controlKeyErasureFenceStorageKey(originHash: string, scope: ControlKeyScope): string {
  return `${controlKeyErasureFenceKeyPrefix(originHash)}${encodeURIComponent(normalizeControlKeyScopeKey(scope))}`;
}

export function normalizeControlKeyOrigin(origin: string): string {
  try {
    return new URL(origin).origin;
  } catch {
    return origin.trim();
  }
}

export function normalizeControlKeyScopeKey(scope: ControlKeyScope): string {
  return `${normalizeControlKeyOrigin(scope.origin)}::${scope.userId.trim().toLowerCase()}`;
}

function normalizeScope(scope: ControlKeyScope): ControlKeyScope {
  return {
    origin: normalizeControlKeyOrigin(scope.origin),
    userId: scope.userId.trim(),
  };
}

function toStorageUnavailableError(err: unknown, fallbackMessage: string): SessionClientError {
  if (err instanceof SessionClientError && err.code === "storage_unavailable") {
    return err;
  }
  const detail = err instanceof Error && err.message.trim().length > 0 ? err.message.trim() : null;
  return new SessionClientError(
    "storage_unavailable",
    detail ? `${fallbackMessage} (${detail})` : fallbackMessage,
  );
}

function generateNonceId(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
}

function parseDurableFenceRecord(raw: string, expectedScopeKey?: string): DurableFenceRecord {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new SessionClientError(
      "storage_unavailable",
      "Control-key durable fence record is malformed JSON.",
    );
  }
  if (!parsed || typeof parsed !== "object") {
    throw new SessionClientError(
      "storage_unavailable",
      "Control-key durable fence record must be an object.",
    );
  }
  const obj = parsed as Record<string, unknown>;
  if (
    obj.version !== 1 ||
    typeof obj.origin !== "string" ||
    obj.origin.trim().length === 0 ||
    typeof obj.userId !== "string" ||
    obj.userId.trim().length === 0
  ) {
    throw new SessionClientError(
      "storage_unavailable",
      "Control-key durable fence record has invalid metadata.",
    );
  }
  const scope: ControlKeyScope = {
    origin: normalizeControlKeyOrigin(obj.origin),
    userId: obj.userId.trim(),
  };
  if (expectedScopeKey && normalizeControlKeyScopeKey(scope) !== expectedScopeKey) {
    throw new SessionClientError(
      "storage_unavailable",
      "Control-key durable fence record scope does not match its storage key.",
    );
  }
  if (obj.state === "erasing") {
    if (typeof obj.erasureId !== "string" || obj.erasureId.trim().length === 0) {
      throw new SessionClientError(
        "storage_unavailable",
        "Control-key erasing fence record is missing erasureId.",
      );
    }
    return {
      version: 1,
      state: "erasing",
      erasureId: obj.erasureId,
      origin: scope.origin,
      userId: scope.userId,
    };
  }
  if (obj.state === "active") {
    if (
      typeof obj.sealId !== "string" ||
      obj.sealId.trim().length === 0 ||
      (obj.loginId !== null && obj.loginId !== undefined && (typeof obj.loginId !== "string" || obj.loginId.trim().length === 0))
    ) {
      throw new SessionClientError(
        "storage_unavailable",
        "Control-key active seal record is malformed.",
      );
    }
    return {
      version: 1,
      state: "active",
      sealId: obj.sealId,
      loginId: typeof obj.loginId === "string" ? obj.loginId : null,
      origin: scope.origin,
      userId: scope.userId,
      ...(typeof obj.keyId === "string" && obj.keyId.trim().length > 0 ? { keyId: obj.keyId.trim().toLowerCase() } : {}),
      ...(typeof obj.label === "string" && obj.label.trim().length > 0 ? { label: obj.label.trim() } : {}),
      ...(typeof obj.fingerprintSha256 === "string" && obj.fingerprintSha256.trim().length > 0
        ? { fingerprintSha256: obj.fingerprintSha256.trim().toLowerCase() }
        : {}),
      ...(typeof obj.hybridFingerprintSha384 === "string" && obj.hybridFingerprintSha384.trim().length > 0
        ? { hybridFingerprintSha384: obj.hybridFingerprintSha384.trim().toLowerCase() }
        : {}),
    };
  }
  throw new SessionClientError(
    "storage_unavailable",
    "Control-key durable fence record has unknown state.",
  );
}

/**
 * `ControlKeyStore` decorator that tracks sign-out scope erasure, persists per-scope
 * active/erasing fences with compare-and-swap `erasureId` removal, and fails closed on
 * pending erasures, failed erasures, failed durable fence I/O, corrupt fence records,
 * and unsealed residual inner records.
 */
export class FencedControlKeyStore implements ControlKeyStore {
  private readonly inner: ControlKeyStore;
  private readonly fenceStorage: DurableFenceStoragePort | null;
  private readonly fenceOriginHash: string | null;
  private readonly locks: ExclusiveLockPort | null;
  private readonly getActiveLoginIdForUser: ((userId: string) => string | null) | null;
  private readonly fences = new Map<string, ScopeFenceEntry>();
  private readonly scopeMutationEpoch = new Map<string, number>();
  private readonly trackedControlKeyMeta = new Map<string, TrackedControlKeyMetadata>();
  private readonly accountPinQueues = new Map<string, Promise<unknown>>();
  private generationCounter = 0;

  constructor(options: FencedControlKeyStoreOptions) {
    this.inner = options.inner;
    this.fenceStorage = options.fenceStorage ?? null;
    this.fenceOriginHash =
      options.fenceStorage && options.fenceOriginHash ? options.fenceOriginHash : null;
    this.locks = options.locks ?? null;
    this.getActiveLoginIdForUser = options.getActiveLoginIdForUser ?? null;
  }

  private get hasDurableBackend(): boolean {
    return Boolean(this.fenceStorage && this.fenceOriginHash);
  }

  private storageKeyFor(scope: ControlKeyScope): string {
    return controlKeyErasureFenceStorageKey(this.fenceOriginHash!, scope);
  }

  private bumpScopeEpoch(key: string): number {
    const next = (this.scopeMutationEpoch.get(key) ?? 0) + 1;
    this.scopeMutationEpoch.set(key, next);
    return next;
  }

  /**
   * Read the durable per-scope fence record. Fails closed (throws `storage_unavailable`)
   * if `fenceStorage.getItem` throws OR the stored value is malformed/corrupt.
   */
  private readDurableRecordOrThrow(scope: ControlKeyScope): DurableFenceRecord | null {
    if (!this.hasDurableBackend) return null;
    const normalized = normalizeScope(scope);
    const scopeKey = normalizeControlKeyScopeKey(normalized);
    const storageKey = this.storageKeyFor(normalized);
    let raw: string | null;
    try {
      raw = this.fenceStorage!.getItem(storageKey);
    } catch (err) {
      throw toStorageUnavailableError(err, "Failed to read control-key durable fence state.");
    }
    if (raw === null) return null;
    return parseDurableFenceRecord(raw, scopeKey);
  }

  private writeDurableRecordOrThrow(scope: ControlKeyScope, record: DurableFenceRecord): void {
    if (!this.hasDurableBackend) return;
    const storageKey = this.storageKeyFor(scope);
    try {
      this.fenceStorage!.setItem(storageKey, JSON.stringify(record));
    } catch (err) {
      throw toStorageUnavailableError(err, "Failed to persist control-key durable fence state.");
    }
  }

  private async runWithFenceLock<T>(fn: () => T | Promise<T>): Promise<T> {
    if (this.locks && this.fenceOriginHash) {
      return this.locks.request(shellRegistryLockName(this.fenceOriginHash), async () => fn());
    }
    return fn();
  }

  /**
   * Compare-and-swap durable fence removal: removes the per-scope key ONLY if the currently
   * persisted record is still `{ state: "erasing", erasureId === expectedErasureId }`.
   * Returns `true` if removed (or absent), `false` if a newer fence took ownership.
   * Throws `storage_unavailable` on any read/parse/remove failure.
   */
  private async removeDurableErasingFenceIfMatches(
    scope: ControlKeyScope,
    expectedErasureId: string,
  ): Promise<boolean> {
    if (!this.hasDurableBackend) return true;
    const normalized = normalizeScope(scope);
    const scopeKey = normalizeControlKeyScopeKey(normalized);
    const storageKey = this.storageKeyFor(normalized);
    return this.runWithFenceLock(() => {
      let raw: string | null;
      try {
        raw = this.fenceStorage!.getItem(storageKey);
      } catch (err) {
        throw toStorageUnavailableError(err, "Failed to verify control-key durable fence before clearing.");
      }
      if (raw === null) {
        return true;
      }
      const record = parseDurableFenceRecord(raw, scopeKey);
      if (record.state !== "erasing" || record.erasureId !== expectedErasureId) {
        // Another tab (or a newer erasure) owns a different fence; NEVER remove it.
        return false;
      }
      try {
        this.fenceStorage!.removeItem(storageKey);
      } catch (err) {
        throw toStorageUnavailableError(err, "Failed to clear control-key durable fence after erasure.");
      }
      return true;
    });
  }

  /**
   * Refresh an existing `"active"` seal's `loginId` when the SAME user replaces their login
   * session without signing out. Never converts an `"erasing"` fence to `"active"`.
   */
  refreshActiveSealLoginId(scope: ControlKeyScope, nextLoginId: string): void {
    if (!this.hasDurableBackend) return;
    const normalized = normalizeScope(scope);
    const key = normalizeControlKeyScopeKey(normalized);
    if (this.fences.has(key)) return;
    let record: DurableFenceRecord | null;
    try {
      record = this.readDurableRecordOrThrow(normalized);
    } catch {
      return;
    }
    if (record?.state === "active" && record.loginId !== nextLoginId) {
      try {
        this.writeDurableRecordOrThrow(normalized, {
          ...record,
          loginId: nextLoginId,
        });
      } catch {
        // If updating the active seal fails, the next read/write will fail closed on loginId mismatch.
      }
    }
  }

  private assertActiveSealValid(scope: ControlKeyScope, record: DurableActiveFenceRecord): void {
    if (!this.getActiveLoginIdForUser || !record.loginId) return;
    const currentLoginId = this.getActiveLoginIdForUser(scope.userId);
    if (currentLoginId !== record.loginId) {
      throw new SessionClientError(
        "storage_unavailable",
        "Control-key seal belongs to a previous or inactive login session; scope is fenced until clearScope succeeds.",
      );
    }
  }

  /**
   * List all scopes currently carrying a durable `"erasing"` fence in `fenceStorage`.
   * Throws `storage_unavailable` if `fenceStorage.keys()` or reading any fence key fails.
   */
  listDurableFencedScopes(): readonly ControlKeyScope[] {
    if (!this.hasDurableBackend || !this.fenceStorage!.keys) return Object.freeze([]);
    const prefix = controlKeyErasureFenceKeyPrefix(this.fenceOriginHash!);
    let keys: readonly string[];
    try {
      keys = this.fenceStorage!.keys();
    } catch (err) {
      throw toStorageUnavailableError(err, "Failed to enumerate control-key durable fences.");
    }
    const out: ControlKeyScope[] = [];
    for (const storageKey of keys) {
      if (!storageKey.startsWith(prefix)) continue;
      let raw: string | null;
      try {
        raw = this.fenceStorage!.getItem(storageKey);
      } catch (err) {
        throw toStorageUnavailableError(err, "Failed to read control-key durable fence entry.");
      }
      if (raw === null) continue;
      const expectedScopeKey = decodeURIComponent(storageKey.slice(prefix.length));
      const record = parseDurableFenceRecord(raw, expectedScopeKey);
      if (record.state === "erasing") {
        out.push({ origin: record.origin, userId: record.userId });
      }
    }
    return Object.freeze(out);
  }

  getScopeFenceState(scope: ControlKeyScope): ScopeErasureFenceState {
    const normalized = normalizeScope(scope);
    const key = normalizeControlKeyScopeKey(normalized);
    const entry = this.fences.get(key);
    if (entry) return entry.status;
    if (!this.hasDurableBackend) return "clear";
    try {
      const record = this.readDurableRecordOrThrow(normalized);
      if (!record) return "clear";
      if (record.state === "erasing") return "failed";
      this.assertActiveSealValid(normalized, record);
      return "clear";
    } catch {
      return "failed";
    }
  }

  isScopeFenced(scope: ControlKeyScope): boolean {
    return this.getScopeFenceState(scope) !== "clear";
  }

  getScopeFenceError(scope: ControlKeyScope): SessionClientError | null {
    const normalized = normalizeScope(scope);
    const key = normalizeControlKeyScopeKey(normalized);
    const entry = this.fences.get(key);
    if (entry?.status === "failed") {
      return entry.error;
    }
    if (entry?.status === "pending") {
      return new SessionClientError(
        "storage_unavailable",
        "Control-key scope is fenced while sign-out erasure is pending.",
      );
    }
    if (!this.hasDurableBackend) return null;
    try {
      const record = this.readDurableRecordOrThrow(normalized);
      if (record?.state === "erasing") {
        return new SessionClientError(
          "storage_unavailable",
          "Control-key scope is fenced until pending sign-out erasure completes.",
        );
      }
      if (record?.state === "active") {
        this.assertActiveSealValid(normalized, record);
      }
      return null;
    } catch (err) {
      return toStorageUnavailableError(err, "Control-key durable fence check failed closed.");
    }
  }

  private assertScopeUnfenced(scope: ControlKeyScope): DurableActiveFenceRecord | null {
    const normalized = normalizeScope(scope);
    const key = normalizeControlKeyScopeKey(normalized);
    const entry = this.fences.get(key);
    if (entry?.status === "pending") {
      throw new SessionClientError(
        "storage_unavailable",
        "Control-key scope is fenced while sign-out erasure is pending.",
      );
    }
    if (entry?.status === "failed") {
      throw (
        entry.error ??
        new SessionClientError(
          "storage_unavailable",
          "Control-key scope is fenced after failed sign-out erasure.",
        )
      );
    }
    const record = this.readDurableRecordOrThrow(normalized);
    if (record?.state === "erasing") {
      throw new SessionClientError(
        "storage_unavailable",
        "Control-key scope is fenced until pending sign-out erasure completes.",
      );
    }
    if (record?.state === "active") {
      this.assertActiveSealValid(normalized, record);
      return record;
    }
    return null;
  }

  private trackControlKeyMetadata(scope: ControlKeyScope, record: StoredControlKeyRecord | null): void {
    const normalized = normalizeScope(scope);
    const key = normalizeControlKeyScopeKey(normalized);
    if (!record) {
      this.trackedControlKeyMeta.delete(key);
      return;
    }
    const meta: TrackedControlKeyMetadata = Object.freeze({
      keyId: record.metadata.keyId.trim().toLowerCase(),
      loginId: record.wrappedHybridKey?.loginId ?? null,
      label: record.metadata.label ?? null,
      fingerprintSha256: record.metadata.fingerprintSha256 ?? null,
      hybridFingerprintSha384: record.metadata.pqV2?.hybridFingerprintSha384 ?? null,
    });
    this.trackedControlKeyMeta.set(key, meta);
    if (!this.hasDurableBackend) return;
    try {
      const existing = this.readDurableRecordOrThrow(normalized);
      if (existing?.state === "active" && existing.keyId !== meta.keyId) {
        this.writeDurableRecordOrThrow(normalized, {
          ...existing,
          keyId: meta.keyId,
          label: meta.label,
          fingerprintSha256: meta.fingerprintSha256,
          hybridFingerprintSha384: meta.hybridFingerprintSha384,
        });
      }
    } catch {
      // Non-fatal metadata enrichment; fail-closed checks still govern active seal validity.
    }
  }

  /**
   * Synchronously read the last tracked non-secret control-key metadata for `scope` from memory
   * or the durable active seal so sign-out and same-user re-login can schedule cloud revocation
   * without blocking on IndexedDB.
   */
  peekTrackedControlKeyMetadata(scope: ControlKeyScope): TrackedControlKeyMetadata | null {
    const normalized = normalizeScope(scope);
    const key = normalizeControlKeyScopeKey(normalized);
    const cached = this.trackedControlKeyMeta.get(key);
    if (cached) return cached;
    if (!this.hasDurableBackend) return null;
    try {
      const record = this.readDurableRecordOrThrow(normalized);
      if (record?.state === "active" && record.keyId) {
        return Object.freeze({
          keyId: record.keyId,
          loginId: record.loginId,
          label: record.label ?? null,
          fingerprintSha256: record.fingerprintSha256 ?? null,
          hybridFingerprintSha384: record.hybridFingerprintSha384 ?? null,
        });
      }
    } catch {
      // Ignore corrupt/unreadable fence here; read/write paths still fail closed.
    }
    return null;
  }

  /**
   * Synchronously fence `scope` in memory and persist a unique per-scope `"erasing"` fence
   * (`erasureId`) before invoking credential erasure (`clearControlKeyState`, retaining
   * per-owner public host pins and monotonic protocol floors across sign-out per D5, or full
   * `clearScope` when `includePublicPins` is requested or the inner store lacks `clearControlKeyState`).
   *
   * If persisting the durable `"erasing"` fence fails, destroys any existing `"active"` seal
   * via `removeItem`, still attempts inner erasure, keeps the scope fenced in `"failed"` state,
   * and rejects with `SessionClientError("storage_unavailable")`.
   *
   * On cleanup success, removes the durable fence ONLY via compare-and-swap on `erasureId`
   * so one tab's earlier completion can never delete a newer fence installed by another tab.
   */
  beginScopeErasure(
    scope: ControlKeyScope,
    options?: { readonly includePublicPins?: boolean },
  ): Promise<void> {
    const normalizedScope = normalizeScope(scope);
    const key = normalizeControlKeyScopeKey(normalizedScope);
    const existing = this.fences.get(key);
    if (existing?.status === "pending" && !options?.includePublicPins) {
      return existing.promise;
    }

    const generation = ++this.generationCounter;
    const erasureId = generateNonceId();
    this.bumpScopeEpoch(key);
    this.trackedControlKeyMeta.delete(key);

    // Synchronously persist the per-scope durable erasing fence BEFORE any await.
    let durablePersistError: SessionClientError | null = null;
    if (this.hasDurableBackend) {
      const erasingRecord: DurableErasingFenceRecord = {
        version: 1,
        state: "erasing",
        erasureId,
        origin: normalizedScope.origin,
        userId: normalizedScope.userId,
      };
      try {
        this.writeDurableRecordOrThrow(normalizedScope, erasingRecord);
      } catch (err) {
        durablePersistError = toStorageUnavailableError(
          err,
          "Failed to persist durable control-key erasure fence.",
        );
        // Best-effort revoke the positive active-scope seal (`removeItem` frees quota)
        // so any post-reload access detects residual unsealed inner records and fails closed.
        try {
          this.fenceStorage!.removeItem(this.storageKeyFor(normalizedScope));
        } catch {
          // Even if removeItem also fails, loginId seal validation catches re-login on reload.
        }
      }
    }

    let rawPromise: Promise<void>;
    try {
      const eraseOp =
        !options?.includePublicPins && typeof this.inner.clearControlKeyState === "function"
          ? this.inner.clearControlKeyState(normalizedScope)
          : this.inner.clearScope(normalizedScope);
      rawPromise = Promise.resolve(eraseOp);
    } catch (err) {
      rawPromise = Promise.reject(err);
    }

    const tracked = rawPromise.then(
      async () => {
        if (durablePersistError) {
          throw durablePersistError;
        }
        const removed = await this.removeDurableErasingFenceIfMatches(normalizedScope, erasureId);
        const current = this.fences.get(key);
        if (current && current.generation === generation) {
          if (removed) {
            this.fences.delete(key);
          } else {
            // A newer fence from another tab superseded ours; do NOT clear or treat as clear.
            this.fences.delete(key);
          }
        }
      },
      (err: unknown) => {
        const innerError = toStorageUnavailableError(err, "Failed to erase control-key scope on sign-out.");
        const finalError = durablePersistError
          ? new SessionClientError(
              "storage_unavailable",
              `${durablePersistError.message}; ${innerError.message}`,
            )
          : innerError;
        const current = this.fences.get(key);
        if (current && current.generation === generation) {
          current.status = "failed";
          current.error = finalError;
        }
        throw finalError;
      },
    ).catch((err: unknown) => {
      const finalError = toStorageUnavailableError(err, "Failed to complete control-key scope erasure.");
      const current = this.fences.get(key);
      if (current && current.generation === generation) {
        current.status = "failed";
        current.error = finalError;
      }
      throw finalError;
    });

    const entry: ScopeFenceEntry = {
      status: "pending",
      generation,
      erasureId,
      scope: normalizedScope,
      promise: tracked,
      error: null,
    };
    this.fences.set(key, entry);

    // Avoid unhandledRejection noise when a synchronous lock hook initiates erasure before
    // `signOutAccount` awaits `tracked`; callers awaiting `tracked` or `awaitScopeErasures`
    // still observe the exact rejection.
    tracked.catch(() => undefined);
    return tracked;
  }

  /**
   * Await all tracked/pending/failed erasures for `scopes` and fail closed if ANY scope
   * failed cleanup OR still has a newer durable `"erasing"` fence owned by another tab.
   */
  async awaitScopeErasures(scopes: readonly ControlKeyScope[]): Promise<void> {
    const uniqueByKey = new Map<string, ControlKeyScope>();
    for (const scope of scopes) {
      const normalized = normalizeScope(scope);
      uniqueByKey.set(normalizeControlKeyScopeKey(normalized), normalized);
    }

    const failures: SessionClientError[] = [];
    const tasks: Promise<void>[] = [];
    for (const [key, scope] of uniqueByKey) {
      const entry = this.fences.get(key);
      if (entry?.status === "pending") {
        tasks.push(
          entry.promise.catch((err: unknown) => {
            failures.push(toStorageUnavailableError(err, "Failed to erase control-key scope on sign-out."));
          }),
        );
      } else if (entry?.status === "failed") {
        failures.push(
          entry.error ??
            new SessionClientError(
              "storage_unavailable",
              "Control-key scope erasure failed on sign-out.",
            ),
        );
      } else if (this.hasDurableBackend) {
        try {
          const record = this.readDurableRecordOrThrow(scope);
          if (record?.state === "erasing") {
            failures.push(
              new SessionClientError(
                "storage_unavailable",
                "Control-key scope still has an active durable erasure fence.",
              ),
            );
          }
        } catch (err) {
          failures.push(toStorageUnavailableError(err, "Failed to verify control-key durable fence."));
        }
      }
    }

    await Promise.all(tasks);
    if (failures.length === 1) {
      throw failures[0]!;
    }
    if (failures.length > 1) {
      throw new SessionClientError(
        "storage_unavailable",
        `Failed to erase ${failures.length} control-key scopes on sign-out: ${failures.map((f) => f.message).join("; ")}`,
      );
    }
  }

  /**
   * Attempt cleanup for every durable `"erasing"` fence persisted across reloads/tabs.
   * Any scope that still fails cleanup (or any malformed durable fence key) stays fenced
   * and is reported in `failed`.
   */
  async reconcileDurableFences(): Promise<ScopeErasureReconcileResult> {
    if (!this.hasDurableBackend || !this.fenceStorage!.keys) {
      return { cleared: [], failed: [] };
    }
    const prefix = controlKeyErasureFenceKeyPrefix(this.fenceOriginHash!);
    let keys: readonly string[];
    try {
      keys = this.fenceStorage!.keys();
    } catch (err) {
      return {
        cleared: [],
        failed: [
          {
            scopeKey: prefix,
            scope: { origin: "", userId: "" },
            error: toStorageUnavailableError(err, "Failed to enumerate durable control-key fences."),
          },
        ],
      };
    }

    const cleared: string[] = [];
    const failed: ScopeErasureFailure[] = [];
    const scopesToErase: ControlKeyScope[] = [];

    for (const storageKey of keys) {
      if (!storageKey.startsWith(prefix)) continue;
      const expectedScopeKey = decodeURIComponent(storageKey.slice(prefix.length));
      try {
        const raw = this.fenceStorage!.getItem(storageKey);
        if (raw === null) continue;
        const record = parseDurableFenceRecord(raw, expectedScopeKey);
        if (record.state === "erasing") {
          scopesToErase.push({ origin: record.origin, userId: record.userId });
        } else if (
          record.state === "active" &&
          this.getActiveLoginIdForUser &&
          record.loginId !== null &&
          this.getActiveLoginIdForUser(record.userId) !== record.loginId
        ) {
          scopesToErase.push({ origin: record.origin, userId: record.userId });
        }
      } catch (err) {
        failed.push({
          scopeKey: expectedScopeKey,
          scope: { origin: "", userId: "" },
          error: toStorageUnavailableError(err, "Corrupt or unreadable durable control-key fence."),
        });
      }
    }

    await Promise.all(
      scopesToErase.map(async (scope) => {
        const key = normalizeControlKeyScopeKey(scope);
        try {
          await this.beginScopeErasure(scope);
          cleared.push(key);
        } catch (err) {
          failed.push({
            scopeKey: key,
            scope,
            error: toStorageUnavailableError(err, "Failed to reconcile pending control-key erasure."),
          });
        }
      }),
    );

    return { cleared, failed };
  }

  private async runFencedRead<T>(
    scope: ControlKeyScope,
    op: (normalized: ControlKeyScope) => Promise<T>,
    hasResidualValue: (value: T) => boolean,
    options?: { readonly publicTofuData?: boolean },
  ): Promise<T> {
    const normalized = normalizeScope(scope);
    const key = normalizeControlKeyScopeKey(normalized);
    const activeSeal = this.assertScopeUnfenced(normalized);
    const epochBefore = this.scopeMutationEpoch.get(key) ?? 0;
    const result = await op(normalized);
    const activeSealAfter = this.assertScopeUnfenced(normalized);
    if ((this.scopeMutationEpoch.get(key) ?? 0) !== epochBefore) {
      throw new SessionClientError(
        "storage_unavailable",
        "Control-key scope was erased while read was in flight.",
      );
    }
    // Fail closed if persistent storage holds residual unsealed PRIVATE data without a valid
    // positive active seal (e.g. durable erasing fence write failed before reload and inner
    // deletion also failed). Per-owner public host pins and monotonic protocol floors survive
    // clean sign-out (D5), so public reads fail closed only when an unsealed private control key
    // still lingers in inner storage.
    if (this.hasDurableBackend && (!activeSeal || !activeSealAfter) && hasResidualValue(result)) {
      if (!options?.publicTofuData) {
        throw new SessionClientError(
          "storage_unavailable",
          "Residual unsealed control-key data detected; scope is fenced until clearScope succeeds.",
        );
      }
      const residualPrivateKey = await this.inner.getControlKey(normalized);
      if (residualPrivateKey !== null) {
        throw new SessionClientError(
          "storage_unavailable",
          "Residual unsealed control-key data detected; scope is fenced until clearScope succeeds.",
        );
      }
    }
    return result;
  }

  private async ensureActiveSealBeforeWrite(
    normalized: ControlKeyScope,
    epochBefore: number,
    capturedLoginId: string | null,
  ): Promise<void> {
    if (!this.hasDurableBackend) return;
    const key = normalizeControlKeyScopeKey(normalized);
    const existing = this.assertScopeUnfenced(normalized);
    if (existing) return;

    if (this.getActiveLoginIdForUser && !capturedLoginId) {
      throw new SessionClientError(
        "storage_unavailable",
        "Cannot seal control-key scope when no login session is active for this user.",
      );
    }

    // No active seal exists yet: refuse to seal over residual uncleaned PRIVATE control-key
    // records! Retained per-owner public host pins and floors are allowed under D5.
    const existingKey = await this.inner.getControlKey(normalized);
    if (existingKey !== null) {
      throw new SessionClientError(
        "storage_unavailable",
        "Residual unsealed control-key data detected; scope is fenced until clearScope succeeds.",
      );
    }

    // Serialize active seal publication under the shared registry lock and re-verify
    // both the durable record and the captured loginId so a concurrent erasure in another
    // tab can never be overwritten by a resuming seal write.
    await this.runWithFenceLock(() => {
      if ((this.scopeMutationEpoch.get(key) ?? 0) !== epochBefore) {
        throw new SessionClientError(
          "storage_unavailable",
          "Control-key scope was fenced by sign-out while preparing active seal.",
        );
      }
      const latestRecord = this.assertScopeUnfenced(normalized);
      if (this.getActiveLoginIdForUser) {
        const currentLoginId = this.getActiveLoginIdForUser(normalized.userId);
        if (!currentLoginId || currentLoginId !== capturedLoginId) {
          throw new SessionClientError(
            "storage_unavailable",
            "Active login session changed while preparing control-key seal.",
          );
        }
      }
      if (latestRecord?.state === "active") {
        return;
      }
      const activeRecord: DurableActiveFenceRecord = {
        version: 1,
        state: "active",
        sealId: generateNonceId(),
        loginId: capturedLoginId,
        origin: normalized.origin,
        userId: normalized.userId,
      };
      this.writeDurableRecordOrThrow(normalized, activeRecord);
    });
  }

  private async runFencedWrite<T>(
    scope: ControlKeyScope,
    op: (normalized: ControlKeyScope) => Promise<T>,
    requiresActiveSeal: boolean,
  ): Promise<T> {
    const normalized = normalizeScope(scope);
    const key = normalizeControlKeyScopeKey(normalized);
    this.assertScopeUnfenced(normalized);
    const epochBefore = this.scopeMutationEpoch.get(key) ?? 0;
    const capturedLoginId = this.getActiveLoginIdForUser
      ? this.getActiveLoginIdForUser(normalized.userId)
      : null;
    if (requiresActiveSeal) {
      await this.ensureActiveSealBeforeWrite(normalized, epochBefore, capturedLoginId);
      if ((this.scopeMutationEpoch.get(key) ?? 0) !== epochBefore) {
        throw new SessionClientError(
          "storage_unavailable",
          "Control-key scope was fenced by sign-out before write began.",
        );
      }
      this.assertScopeUnfenced(normalized);
    }
    const result = await op(normalized);
    const loginChanged = Boolean(
      this.getActiveLoginIdForUser &&
        capturedLoginId !== this.getActiveLoginIdForUser(normalized.userId),
    );
    if (
      (this.scopeMutationEpoch.get(key) ?? 0) !== epochBefore ||
      loginChanged ||
      this.isScopeFenced(normalized)
    ) {
      // A sign-out erasure raced with this write. Re-trigger erasure so the late write cannot
      // survive sign-out, and fail closed to the caller.
      void this.beginScopeErasure(normalized);
      throw new SessionClientError(
        "storage_unavailable",
        "Control-key scope was fenced by sign-out while write was in flight.",
      );
    }
    return result;
  }

  async getControlKey(scope: ControlKeyScope): Promise<StoredControlKeyRecord | null> {
    const record = await this.runFencedRead(
      scope,
      (normalized) => this.inner.getControlKey(normalized),
      (value) => value !== null,
    );
    if (record) this.trackControlKeyMetadata(scope, record);
    return record;
  }

  async putControlKey(scope: ControlKeyScope, record: StoredControlKeyRecord): Promise<void> {
    await this.runFencedWrite(scope, (normalized) => this.inner.putControlKey(normalized, record), true);
    this.trackControlKeyMetadata(scope, record);
  }

  async createIfAbsent(
    scope: ControlKeyScope,
    candidate: StoredControlKeyRecord,
    options?: CreateControlKeyIfAbsentOptions,
  ): Promise<CreateControlKeyIfAbsentResult> {
    const res = await this.runFencedWrite(
      scope,
      async (normalized) => {
        if (typeof this.inner.createIfAbsent === "function") {
          return this.inner.createIfAbsent(normalized, candidate, options);
        }
        const existing = await this.inner.getControlKey(normalized);
        if (existing !== null && !options?.shouldReplace?.(existing)) {
          return { record: existing, created: false };
        }
        await this.inner.putControlKey(normalized, candidate);
        return { record: candidate, created: true };
      },
      true,
    );
    this.trackControlKeyMetadata(scope, res.record);
    return res;
  }

  async deleteControlKey(scope: ControlKeyScope): Promise<void> {
    await this.runFencedWrite(scope, (normalized) => this.inner.deleteControlKey(normalized), false);
    this.trackControlKeyMetadata(scope, null);
  }

  getPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<PinnedHostIdentity | null> {
    return this.runFencedRead(
      scope,
      (normalized) => this.inner.getPinnedHost(normalized, deviceId),
      (pin) => pin !== null,
      { publicTofuData: true },
    );
  }

  putPinnedHost(scope: ControlKeyScope, identity: PinnedHostIdentity): Promise<void> {
    return this.runFencedWrite(scope, (normalized) => this.inner.putPinnedHost(normalized, identity), true);
  }

  listPinnedHosts(scope: ControlKeyScope): Promise<readonly PinnedHostIdentity[]> {
    return this.runFencedRead(
      scope,
      (normalized) => this.inner.listPinnedHosts(normalized),
      (pins) => pins.length > 0,
      { publicTofuData: true },
    );
  }

  deletePinnedHost(scope: ControlKeyScope, deviceId: string): Promise<void> {
    return this.runFencedWrite(scope, (normalized) => this.inner.deletePinnedHost(normalized, deviceId), false);
  }

  getAccountPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<PinnedHostIdentity | null> {
    return this.runFencedRead(
      scope,
      (normalized) =>
        this.inner.getAccountPinnedHost
          ? this.inner.getAccountPinnedHost(normalized, deviceId)
          : Promise.resolve(null),
      (pin) => pin !== null,
      { publicTofuData: true },
    );
  }

  putAccountPinnedHost(scope: ControlKeyScope, identity: PinnedHostIdentity): Promise<void> {
    return this.runFencedWrite(
      scope,
      (normalized) => {
        if (!this.inner.putAccountPinnedHost) {
          return this.inner.putPinnedHost(normalized, identity);
        }
        return this.inner.putAccountPinnedHost(normalized, identity);
      },
      true,
    );
  }

  commitAccountPinnedHost(
    scope: ControlKeyScope,
    candidate: PinnedHostIdentity,
  ): Promise<CommitAccountPinnedHostResult> {
    return this.runFencedWrite(
      scope,
      async (normalized) => {
        if (this.inner.commitAccountPinnedHost) {
          return this.inner.commitAccountPinnedHost(normalized, candidate);
        }
        const deviceId = candidate.deviceId.trim().toLowerCase();
        const queueKey = `${normalizeControlKeyScopeKey(normalized)}::${deviceId}`;
        const prev = this.accountPinQueues.get(queueKey) ?? Promise.resolve();
        const run = prev
          .catch(() => {})
          .then(async (): Promise<CommitAccountPinnedHostResult> => {
            const [existingSasPin, existingAccountPin] = await Promise.all([
              this.inner.getPinnedHost(normalized, deviceId),
              this.inner.getAccountPinnedHost
                ? this.inner.getAccountPinnedHost(normalized, deviceId)
                : Promise.resolve(null),
            ]);
            const decision = evaluateAccountPinCommit({
              candidate,
              existingSasPin,
              existingAccountPin,
            });
            if (decision.action === "refused") {
              return Object.freeze({ kind: "refused", reason: decision.reason });
            }
            if (decision.action === "identity_changed") {
              return Object.freeze({
                kind: "identity_changed",
                existingPin: decision.existingPin,
                reason: decision.reason,
              });
            }
            if (decision.action === "noop") {
              return Object.freeze({ kind: "pinned", identity: decision.identity, changed: false });
            }
            if (this.inner.putAccountPinnedHost) {
              await this.inner.putAccountPinnedHost(normalized, decision.identity);
            } else if (!existingSasPin || existingSasPin.trustSource === "account") {
              await this.inner.putPinnedHost(normalized, decision.identity);
            }
            return Object.freeze({ kind: "pinned", identity: decision.identity, changed: true });
          });
        this.accountPinQueues.set(queueKey, run);
        void run.finally(() => {
          if (this.accountPinQueues.get(queueKey) === run) {
            this.accountPinQueues.delete(queueKey);
          }
        });
        return run;
      },
      true,
    );
  }

  listAccountPinnedHosts(scope: ControlKeyScope): Promise<readonly PinnedHostIdentity[]> {
    return this.runFencedRead(
      scope,
      (normalized) =>
        this.inner.listAccountPinnedHosts
          ? this.inner.listAccountPinnedHosts(normalized)
          : Promise.resolve([]),
      (pins) => pins.length > 0,
      { publicTofuData: true },
    );
  }

  deleteAccountPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<void> {
    return this.runFencedWrite(
      scope,
      (normalized) =>
        this.inner.deleteAccountPinnedHost
          ? this.inner.deleteAccountPinnedHost(normalized, deviceId)
          : Promise.resolve(),
      false,
    );
  }

  getHostProtocolFloor(scope: ControlKeyScope, deviceId: string): Promise<PqProtocolFloor> {
    return this.runFencedRead(
      scope,
      (normalized) =>
        this.inner.getHostProtocolFloor
          ? this.inner.getHostProtocolFloor(normalized, deviceId)
          : Promise.resolve(PQ_PROTOCOL_FLOOR_LEGACY),
      (floor) => floor > PQ_PROTOCOL_FLOOR_LEGACY,
      { publicTofuData: true },
    );
  }

  advanceHostProtocolFloor(
    scope: ControlKeyScope,
    deviceId: string,
    nextFloor: PqProtocolFloor,
  ): Promise<PqProtocolFloor> {
    return this.runFencedWrite(
      scope,
      (normalized) =>
        this.inner.advanceHostProtocolFloor
          ? this.inner.advanceHostProtocolFloor(normalized, deviceId, nextFloor)
          : Promise.resolve(nextFloor),
      true,
    );
  }

  nextClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number> {
    return this.runFencedWrite(scope, (normalized) => this.inner.nextClientSeq(normalized, deviceId, keyId), true);
  }

  getLastClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number> {
    return this.runFencedRead(
      scope,
      (normalized) => this.inner.getLastClientSeq(normalized, deviceId, keyId),
      (seq) => seq > 0,
    );
  }

  clearControlKeyState(scope: ControlKeyScope): Promise<void> {
    return this.beginScopeErasure(scope, { includePublicPins: false });
  }

  clearScope(scope: ControlKeyScope): Promise<void> {
    return this.beginScopeErasure(scope, { includePublicPins: true });
  }
}

export interface WebControlKeyLifecycleOptions {
  readonly accounts: ShellAccountManager;
  readonly apiUrl: string;
  readonly controlKeyStore?: ControlKeyStore;
  readonly fenceStorage?: DraftStoragePort | DurableFenceStoragePort | null;
  readonly locks?: ExclusiveLockPort | null;
  /** Best-effort cloud revocation callback used on sign-out, same-user re-login, and retries. */
  readonly revokeCloudControlKey?: CloudControlKeyRevoker;
  readonly nowMs?: () => number;
}

export interface WebControlKeyLifecycle {
  readonly controlKeyStore: FencedControlKeyStore;
  signOutAccount(
    loginId: string,
    options?: { readonly expectedContext?: PinnedAccountContext },
  ): Promise<ShellSignOutResult>;
  signOutAllAccounts(
    options?: { readonly expectedContext?: PinnedAccountContext },
  ): Promise<{ readonly allSignOutGen: number; readonly clearedLoginIds: readonly string[] }>;
  listPendingControlKeyRevocations(userId: string): readonly PendingControlKeyRevocation[];
  reconcilePendingControlKeyRevocations(
    userId: string,
    cloudKeys: readonly {
      readonly keyId: string;
      readonly userId?: string;
      readonly revokedAt: string | null;
      readonly revoked?: boolean;
    }[],
  ): void;
  retryPendingControlKeyRevocations(
    pinned: PinnedAccountContext,
    options?: { readonly signal?: AbortSignal; readonly accessToken?: string },
  ): Promise<{
    readonly cleared: readonly string[];
    readonly pending: readonly PendingControlKeyRevocation[];
  }>;
  awaitScopeErasureIfPending(userId: string): Promise<void>;
  reconcileExternalAccountChange(): Promise<ScopeErasureReconcileResult>;
  reconcilePendingErasures(): Promise<ScopeErasureReconcileResult>;
  dispose(): void;
}

/**
 * Coordinates `ShellAccountManager` sign-out with `FencedControlKeyStore` so IndexedDB
 * control-key + pinned-host erasure is synchronously fenced under the account lock, tracked
 * and awaited as part of `signOutAccount` / `signOutAllAccounts`, and never suppressed.
 *
 * When durable account persistence is unavailable and no custom `controlKeyStore` is supplied,
 * fails closed to an ephemeral `MemoryControlKeyStore` so persistent IndexedDB handles are
 * never written without a paired durable fence store.
 */
export function createWebControlKeyLifecycle(
  options: WebControlKeyLifecycleOptions,
): WebControlKeyLifecycle {
  const { accounts } = options;
  const apiOrigin = normalizeControlKeyOrigin(options.apiUrl);
  const durableFenceStorage = options.fenceStorage ?? null;
  const revokeCloudControlKey = options.revokeCloudControlKey ?? null;
  const nowMs = options.nowMs ?? (() => Date.now());
  const innerStore =
    options.controlKeyStore ??
    (durableFenceStorage && typeof globalThis.indexedDB !== "undefined"
      ? new IndexedDbControlKeyStore() : new MemoryControlKeyStore());

  const getActiveLoginIdForUser = (userId: string): string | null => {
    const norm = userId.trim().toLowerCase();
    const match = accounts.getAccounts().find((acc) => acc.userId.trim().toLowerCase() === norm);
    return match?.loginId ?? null;
  };

  const fencedStore =
    innerStore instanceof FencedControlKeyStore
      ? innerStore
      : new FencedControlKeyStore({
          inner: innerStore,
          fenceStorage: durableFenceStorage,
          fenceOriginHash: accounts.originHash,
          locks: options.locks ?? null,
          getActiveLoginIdForUser,
        });

  const memoryPendingRevocations = new Map<string, PendingControlKeyRevocation[]>();

  const readPendingRevocationsRaw = (userId: string): PendingControlKeyRevocation[] => {
    const normUser = userId.trim().toLowerCase();
    if (!normUser) return [];
    if (durableFenceStorage) {
      const storageKey = pendingControlKeyRevocationsStorageKey(accounts.originHash, normUser);
      try {
        const raw = durableFenceStorage.getItem(storageKey);
        if (!raw) return [];
        const parsed = JSON.parse(raw) as unknown;
        if (!Array.isArray(parsed)) return [];
        const out: PendingControlKeyRevocation[] = [];
        for (const item of parsed) {
          if (!item || typeof item !== "object" || Array.isArray(item)) continue;
          const rec = item as Record<string, unknown>;
          if (
            typeof rec.keyId !== "string" ||
            rec.keyId.trim().length === 0 ||
            typeof rec.userId !== "string" ||
            rec.userId.trim().toLowerCase() !== normUser ||
            typeof rec.requestedAt !== "string"
          ) {
            continue;
          }
          out.push(
            Object.freeze({
              keyId: rec.keyId.trim().toLowerCase(),
              userId: normUser,
              loginId: typeof rec.loginId === "string" && rec.loginId.trim().length > 0 ? rec.loginId.trim() : null,
              label: typeof rec.label === "string" && rec.label.trim().length > 0 ? rec.label.trim() : null,
              fingerprintSha256:
                typeof rec.fingerprintSha256 === "string" && rec.fingerprintSha256.trim().length > 0
                  ? rec.fingerprintSha256.trim().toLowerCase()
                  : null,
              hybridFingerprintSha384:
                typeof rec.hybridFingerprintSha384 === "string" && rec.hybridFingerprintSha384.trim().length > 0
                  ? rec.hybridFingerprintSha384.trim().toLowerCase()
                  : null,
              requestedAt: rec.requestedAt,
              status: "revocation_pending" as const,
              lastAttemptAt: typeof rec.lastAttemptAt === "string" ? rec.lastAttemptAt : null,
              lastError: typeof rec.lastError === "string" ? rec.lastError : null,
            }),
          );
        }
        return out;
      } catch {
        return memoryPendingRevocations.get(normUser) ?? [];
      }
    }
    return [...(memoryPendingRevocations.get(normUser) ?? [])];
  };

  const writePendingRevocationsRaw = (userId: string, entries: readonly PendingControlKeyRevocation[]): void => {
    const normUser = userId.trim().toLowerCase();
    if (!normUser) return;
    const deduped = new Map<string, PendingControlKeyRevocation>();
    for (const entry of entries) {
      if (entry.userId.trim().toLowerCase() !== normUser) continue;
      deduped.set(entry.keyId.trim().toLowerCase(), entry);
    }
    const list = [...deduped.values()];
    if (list.length === 0) {
      memoryPendingRevocations.delete(normUser);
    } else {
      memoryPendingRevocations.set(normUser, list);
    }
    if (durableFenceStorage) {
      const storageKey = pendingControlKeyRevocationsStorageKey(accounts.originHash, normUser);
      try {
        if (list.length === 0) {
          durableFenceStorage.removeItem(storageKey);
        } else {
          durableFenceStorage.setItem(storageKey, JSON.stringify(list));
        }
      } catch {
        // Keep in-memory fallback if quota or privacy mode rejects localStorage write.
      }
    }
  };

  const enqueuePendingRevocation = (userId: string, meta: TrackedControlKeyMetadata): void => {
    const normUser = userId.trim().toLowerCase();
    const keyId = meta.keyId.trim().toLowerCase();
    if (!normUser || !keyId) return;
    const current = readPendingRevocationsRaw(normUser);
    if (current.some((entry) => entry.keyId === keyId)) return;
    const next: PendingControlKeyRevocation = Object.freeze({
      keyId,
      userId: normUser,
      loginId: meta.loginId,
      label: meta.label,
      fingerprintSha256: meta.fingerprintSha256,
      hybridFingerprintSha384: meta.hybridFingerprintSha384,
      requestedAt: new Date(nowMs()).toISOString(),
      status: "revocation_pending",
      lastAttemptAt: null,
      lastError: null,
    });
    writePendingRevocationsRaw(normUser, [...current, next]);
  };

  const listPendingControlKeyRevocations = (userId: string): readonly PendingControlKeyRevocation[] => {
    return Object.freeze(readPendingRevocationsRaw(userId));
  };

  const reconcilePendingControlKeyRevocations = (
    userId: string,
    cloudKeys: readonly {
      readonly keyId: string;
      readonly userId?: string;
      readonly revokedAt: string | null;
      readonly revoked?: boolean;
    }[],
  ): void => {
    const normUser = userId.trim().toLowerCase();
    if (!normUser) return;
    const current = readPendingRevocationsRaw(normUser);
    if (current.length === 0) return;
    // Clear a pending receipt ONLY when the server explicitly reports that exact keyId as revoked
    // for this owner (`revokedAt` non-empty or `revoked === true`). Missing, malformed, dropped,
    // filtered, foreign, or still-active rows NEVER clear a pending receipt.
    const explicitlyRevokedIds = new Set<string>();
    for (const row of cloudKeys) {
      if (!row || typeof row !== "object") continue;
      if (typeof row.userId === "string" && row.userId.trim().toLowerCase() !== normUser) continue;
      const rowKeyId = typeof row.keyId === "string" ? row.keyId.trim().toLowerCase() : "";
      if (!rowKeyId) continue;
      const isExplicitlyRevoked =
        (typeof row.revokedAt === "string" && row.revokedAt.trim().length > 0) ||
        row.revoked === true;
      if (isExplicitlyRevoked) {
        explicitlyRevokedIds.add(rowKeyId);
      }
    }
    if (explicitlyRevokedIds.size === 0) return;
    const remaining = current.filter((entry) => !explicitlyRevokedIds.has(entry.keyId));
    if (remaining.length !== current.length) {
      writePendingRevocationsRaw(normUser, remaining);
    }
  };

  const attemptRevokePendingForUser = async (input: {
    readonly userId: string;
    readonly accessToken?: string;
    readonly pinned?: PinnedAccountContext;
    readonly signal?: AbortSignal;
  }): Promise<{
    readonly cleared: readonly string[];
    readonly pending: readonly PendingControlKeyRevocation[];
  }> => {
    const normUser = input.userId.trim().toLowerCase();
    const initial = readPendingRevocationsRaw(normUser);
    if (initial.length === 0 || !revokeCloudControlKey) {
      return { cleared: [], pending: Object.freeze(initial) };
    }
    const cleared: string[] = [];
    const updated: PendingControlKeyRevocation[] = [];
    for (const entry of initial) {
      if (input.signal?.aborted) {
        updated.push(entry);
        continue;
      }
      const attemptAt = new Date(nowMs()).toISOString();
      try {
        const outcome = await revokeCloudControlKey({
          userId: normUser,
          loginId: entry.loginId,
          keyId: entry.keyId,
          ...(input.accessToken ? { accessToken: input.accessToken } : {}),
          ...(input.pinned ? { pinned: input.pinned } : {}),
          ...(input.signal ? { signal: input.signal } : {}),
        });
        const ackKeyId =
          outcome && typeof outcome === "object" && typeof outcome.keyId === "string"
            ? outcome.keyId.trim().toLowerCase()
            : "";
        if (
          ackKeyId === entry.keyId &&
          (outcome.status === "revoked" ||
            outcome.status === "already_revoked" ||
            outcome.status === "key_not_found")
        ) {
          cleared.push(entry.keyId);
        } else {
          updated.push(
            Object.freeze({
              ...entry,
              lastAttemptAt: attemptAt,
              lastError: "Revocation acknowledgement did not confirm this exact key.",
            }),
          );
        }
      } catch (err) {
        const msg = err instanceof Error && err.message.trim().length > 0 ? err.message.trim().slice(0, 160) : "Offline or server unavailable.";
        updated.push(
          Object.freeze({
            ...entry,
            lastAttemptAt: attemptAt,
            lastError: msg,
          }),
        );
      }
    }
    // Preserve any newly queued pending revocations added concurrently while network calls were in flight.
    const latest = readPendingRevocationsRaw(normUser);
    const clearedSet = new Set(cleared);
    const updatedById = new Map(updated.map((e) => [e.keyId, e] as const));
    const merged: PendingControlKeyRevocation[] = [];
    for (const entry of latest) {
      if (clearedSet.has(entry.keyId)) continue;
      merged.push(updatedById.get(entry.keyId) ?? entry);
    }
    writePendingRevocationsRaw(normUser, merged);
    return { cleared: Object.freeze(cleared), pending: Object.freeze(merged) };
  };

  const knownUsersByLogin = new Map<string, string>();
  const trackedErasuresByLogin = new Map<string, { readonly scope: ControlKeyScope; readonly promise: Promise<void> }>();
  const signOutAllCaptures = new Set<Map<string, { readonly scope: ControlKeyScope; readonly promise: Promise<void> }>>();

  const recordKnownAccounts = () => {
    for (const acc of accounts.getAccounts()) {
      knownUsersByLogin.set(acc.loginId, acc.userId);
    }
  };
  recordKnownAccounts();
  const unsubChange = accounts.onChange(recordKnownAccounts);

  const unsubErasure = accounts.onLockedLoginErasure((removedLoginIds, { all }) => {
    const userIdsByNorm = new Map<string, string>();
    const erasedLoginToUser = new Map<string, string>();

    if (all) {
      for (const [loginId, userId] of knownUsersByLogin.entries()) {
        userIdsByNorm.set(userId.trim().toLowerCase(), userId);
        erasedLoginToUser.set(loginId, userId);
      }
      knownUsersByLogin.clear();
    } else {
      for (const loginId of removedLoginIds) {
        const userId = knownUsersByLogin.get(loginId);
        knownUsersByLogin.delete(loginId);
        if (!userId) continue;
        const normUserId = userId.trim().toLowerCase();
        // Both sign-out AND same-user re-login MUST immediately erase the departing login's
        // private control key while D5 retains per-owner public host pins and protocol floors.
        userIdsByNorm.set(normUserId, userId);
        erasedLoginToUser.set(loginId, userId);
      }
    }

    const promiseByNormUser = new Map<string, { readonly scope: ControlKeyScope; readonly promise: Promise<void> }>();
    for (const [normUserId, userId] of userIdsByNorm) {
      const scope: ControlKeyScope = { origin: apiOrigin, userId };
      // Capture departing control-key metadata BEFORE beginScopeErasure wipes private keys
      // so offline/failed cloud revocation is honestly tracked as "revocation_pending".
      const departingMeta = fencedStore.peekTrackedControlKeyMetadata(scope);
      if (departingMeta) {
        enqueuePendingRevocation(userId, departingMeta);
      }
      const promise = fencedStore.beginScopeErasure(scope);
      const tracked = { scope, promise };
      promiseByNormUser.set(normUserId, tracked);
      if (all) {
        for (const capture of signOutAllCaptures) {
          capture.set(normUserId, tracked);
        }
      }
    }
    for (const [loginId, userId] of erasedLoginToUser) {
      const tracked = promiseByNormUser.get(userId.trim().toLowerCase());
      if (tracked) {
        trackedErasuresByLogin.set(loginId, tracked);
      }
    }
  });

  const hasBeforeRemoteSignOut = typeof accounts.onBeforeRemoteSignOut === "function";
  const unsubBeforeRemoteSignOut = hasBeforeRemoteSignOut
    ? accounts.onBeforeRemoteSignOut(async (departed: readonly DepartedLoginSession[]) => {
        if (!revokeCloudControlKey) return;
        await Promise.allSettled(
          departed.map((session) =>
            attemptRevokePendingForUser({
              userId: session.userId,
              accessToken: session.accessToken,
            }),
          ),
        );
      })
    : () => {};

  const captureLocalKeyBeforeSignOut = async (userId: string): Promise<TrackedControlKeyMetadata | null> => {
    const scope: ControlKeyScope = { origin: apiOrigin, userId };
    const cached = fencedStore.peekTrackedControlKeyMetadata(scope);
    if (cached) return cached;
    if (!revokeCloudControlKey || fencedStore.isScopeFenced(scope)) return null;
    try {
      const stored = await fencedStore.getControlKey(scope);
      if (!stored) return null;
      return Object.freeze({
        keyId: stored.metadata.keyId.trim().toLowerCase(),
        loginId: stored.wrappedHybridKey?.loginId ?? null,
        label: stored.metadata.label ?? null,
        fingerprintSha256: stored.metadata.fingerprintSha256 ?? null,
        hybridFingerprintSha384: stored.metadata.pqV2?.hybridFingerprintSha384 ?? null,
      });
    } catch {
      return null;
    }
  };

  async function signOutAccount(
    loginId: string,
    signOutOptions: { readonly expectedContext?: PinnedAccountContext } = {},
  ): Promise<ShellSignOutResult> {
    recordKnownAccounts();
    const targetUserId =
      accounts.getAccounts().find((acc) => acc.loginId === loginId)?.userId ??
      knownUsersByLogin.get(loginId) ??
      null;
    trackedErasuresByLogin.delete(loginId);

    // Ensure any persisted local key is tracked as pending revocation before local erasure.
    if (targetUserId) {
      const departingMeta = await captureLocalKeyBeforeSignOut(targetUserId);
      if (departingMeta) {
        enqueuePendingRevocation(targetUserId, departingMeta);
        // On Desktop (no browser accessToken / onBeforeRemoteSignOut hook), erase local private
        // key immediately and attempt best-effort cloud revocation via main-process pinned context
        // BEFORE accounts.signOut removes the Desktop session.
        if (!hasBeforeRemoteSignOut && revokeCloudControlKey) {
          const scope: ControlKeyScope = { origin: apiOrigin, userId: targetUserId };
          await fencedStore.deleteControlKey(scope).catch(() => undefined);
          const pinned = accounts.pinContext?.();
          if (pinned && pinned.loginId === loginId) {
            await attemptRevokePendingForUser({ userId: targetUserId, pinned }).catch(() => undefined);
          }
        }
      }
    }

    const result = await accounts.signOut(loginId, signOutOptions);

    const triggered = trackedErasuresByLogin.get(loginId) ?? null;
    trackedErasuresByLogin.delete(loginId);
    if (triggered) {
      await triggered.promise;
      await fencedStore.awaitScopeErasures([triggered.scope]);
      return result;
    }

    if (targetUserId) {
      const stillSignedIn = accounts
        .getAccounts()
        .some((acc) => acc.userId.trim().toLowerCase() === targetUserId.trim().toLowerCase());
      if (!stillSignedIn) {
        await fencedStore.clearControlKeyState({ origin: apiOrigin, userId: targetUserId });
      }
    }

    return result;
  }

  async function signOutAllAccounts(
    signOutOptions: { readonly expectedContext?: PinnedAccountContext } = {},
  ): Promise<{ readonly allSignOutGen: number; readonly clearedLoginIds: readonly string[] }> {
    recordKnownAccounts();
    const preUserByNorm = new Map<string, string>();
    for (const userId of knownUsersByLogin.values()) {
      preUserByNorm.set(userId.trim().toLowerCase(), userId);
    }
    for (const acc of accounts.getAccounts()) {
      preUserByNorm.set(acc.userId.trim().toLowerCase(), acc.userId);
    }

    for (const userId of preUserByNorm.values()) {
      const departingMeta = await captureLocalKeyBeforeSignOut(userId);
      if (departingMeta) {
        enqueuePendingRevocation(userId, departingMeta);
        if (!hasBeforeRemoteSignOut && revokeCloudControlKey) {
          const scope: ControlKeyScope = { origin: apiOrigin, userId };
          await fencedStore.deleteControlKey(scope).catch(() => undefined);
          const pinned = accounts.pinContext?.();
          if (pinned && pinned.userId.trim().toLowerCase() === userId.trim().toLowerCase()) {
            await attemptRevokePendingForUser({ userId, pinned }).catch(() => undefined);
          }
        }
      }
    }

    const runCapture = new Map<string, { readonly scope: ControlKeyScope; readonly promise: Promise<void> }>();
    signOutAllCaptures.add(runCapture);
    let result: { allSignOutGen: number; clearedLoginIds: string[] };
    try {
      result = await accounts.signOutAll(signOutOptions);
    } finally {
      signOutAllCaptures.delete(runCapture);
    }

    for (const loginId of result.clearedLoginIds) {
      trackedErasuresByLogin.delete(loginId);
    }

    const failures: SessionClientError[] = [];
    const trackedTasks: Promise<void>[] = [];
    const scopesToVerify: ControlKeyScope[] = [];
    const seen = new Set<string>();
    const addVerifyScope = (scope: ControlKeyScope) => {
      const key = normalizeControlKeyScopeKey(scope);
      if (!seen.has(key)) {
        seen.add(key);
        scopesToVerify.push(scope);
      }
    };

    for (const tracked of runCapture.values()) {
      addVerifyScope(tracked.scope);
      trackedTasks.push(
        tracked.promise.catch((err: unknown) => {
          failures.push(toStorageUnavailableError(err, "Failed to erase control-key scope on sign-out."));
        }),
      );
    }

    const remainingUsers = new Set(accounts.getAccounts().map((acc) => acc.userId.trim().toLowerCase()));
    for (const [normUserId, userId] of preUserByNorm) {
      if (runCapture.has(normUserId)) continue;
      const scope: ControlKeyScope = { origin: apiOrigin, userId };
      addVerifyScope(scope);
      if (!remainingUsers.has(normUserId)) {
        trackedTasks.push(
          fencedStore.beginScopeErasure(scope).catch((err: unknown) => {
            failures.push(toStorageUnavailableError(err, "Failed to erase control-key scope on sign-out."));
          }),
        );
      }
    }

    try {
      for (const durableScope of fencedStore.listDurableFencedScopes()) {
        if (normalizeControlKeyOrigin(durableScope.origin) === apiOrigin) {
          addVerifyScope(durableScope);
        }
      }
    } catch (err) {
      failures.push(toStorageUnavailableError(err, "Failed to inspect durable control-key fences."));
    }

    await Promise.all(trackedTasks);
    if (failures.length === 1) {
      throw failures[0]!;
    }
    if (failures.length > 1) {
      throw new SessionClientError(
        "storage_unavailable",
        `Failed to erase ${failures.length} control-key scopes on sign-out: ${failures.map((f) => f.message).join("; ")}`,
      );
    }

    await fencedStore.awaitScopeErasures(scopesToVerify);
    return result;
  }

  async function retryPendingControlKeyRevocations(
    pinned: PinnedAccountContext,
    retryOptions?: { readonly signal?: AbortSignal; readonly accessToken?: string },
  ): Promise<{
    readonly cleared: readonly string[];
    readonly pending: readonly PendingControlKeyRevocation[];
  }> {
    if (!pinned.isCurrent()) {
      return { cleared: [], pending: listPendingControlKeyRevocations(pinned.userId) };
    }
    return attemptRevokePendingForUser({
      userId: pinned.userId,
      pinned,
      ...(retryOptions?.accessToken ? { accessToken: retryOptions.accessToken } : {}),
      ...(retryOptions?.signal ? { signal: retryOptions.signal } : {}),
    });
  }

  async function awaitScopeErasureIfPending(userId: string): Promise<void> {
    const scope: ControlKeyScope = { origin: apiOrigin, userId };
    if (fencedStore.getScopeFenceState(scope) === "pending") {
      await fencedStore.awaitScopeErasures([scope]);
    }
  }

  async function reconcileExternalAccountChange(): Promise<ScopeErasureReconcileResult> {
    const currentAccounts = accounts.getAccounts();
    const currentLoginIds = new Set(currentAccounts.map((acc) => acc.loginId));
    const currentUsers = new Set(currentAccounts.map((acc) => acc.userId.trim().toLowerCase()));

    const disappearedByNorm = new Map<string, string>();
    for (const [loginId, userId] of [...knownUsersByLogin.entries()]) {
      if (!currentLoginIds.has(loginId)) {
        knownUsersByLogin.delete(loginId);
        if (!currentUsers.has(userId.trim().toLowerCase())) {
          disappearedByNorm.set(userId.trim().toLowerCase(), userId);
        }
      }
    }
    recordKnownAccounts();

    const cleared: string[] = [];
    const failed: ScopeErasureFailure[] = [];
    await Promise.all(
      [...disappearedByNorm.values()].map(async (userId) => {
        const scope: ControlKeyScope = { origin: apiOrigin, userId };
        const key = normalizeControlKeyScopeKey(scope);
        try {
          await fencedStore.beginScopeErasure(scope);
          cleared.push(key);
        } catch (err) {
          failed.push({
            scopeKey: key,
            scope,
            error: toStorageUnavailableError(err, "Failed to erase control-key scope after external sign-out."),
          });
        }
      }),
    );

    return { cleared, failed };
  }

  function reconcilePendingErasures(): Promise<ScopeErasureReconcileResult> {
    return fencedStore.reconcileDurableFences();
  }

  function dispose(): void {
    unsubChange();
    unsubErasure();
    unsubBeforeRemoteSignOut();
    trackedErasuresByLogin.clear();
  }

  return {
    controlKeyStore: fencedStore,
    signOutAccount,
    signOutAllAccounts,
    listPendingControlKeyRevocations,
    reconcilePendingControlKeyRevocations,
    retryPendingControlKeyRevocations,
    awaitScopeErasureIfPending,
    reconcileExternalAccountChange,
    reconcilePendingErasures,
    dispose,
  };
}
