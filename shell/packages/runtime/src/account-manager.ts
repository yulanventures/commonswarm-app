/**
 * Multi-account session manager for CommonSwarm Shell (Milestone A0).
 *
 * Enforces all Phase 0 / security review invariants:
 * - Isolated versioned storage/lock namespace (`commonswarm:shell:v1:`), zero collision with `site/` `/app`.
 * - Single outstanding, expiring, single-use S256 PKCE OAuth attempt bound to exact callback URL,
 *   initiating loginGeneration, and allSignOutGen.
 * - Synchronous callback URL scrubbing; strict refusal of bearer fragments, token_hash, recovery,
 *   and email_change callbacks.
 * - Durable ownership written before slot deletion; strict lock order (registry -> slot).
 * - F-05 invariant: every account switch, active departure, promotion, or sign-out clears
 *   `activeWorkspaceId = null` and bumps `viewGeneration`, invalidating all prior PinnedAccountContext tokens.
 */
import {
  credentialGenerationKey,
  deploymentOriginHash,
  sessionIdFromAccessToken,
} from "../../../../shared/browser-session/identity.ts";
import {
  MAX_SIGNED_IN_ACCOUNTS,
  SIGN_IN_ATTEMPT_TTL_MS,
  shellAccountsStorageKey,
  shellOAuthAttemptStorageKey,
  shellRegistryLockName,
  shellSlotLockName,
  shellSlotStorageKey,
  validatePublicShellConfig,
  type DurableShellOwnershipTable,
  type ExclusiveLockPort,
  type GoTrueAuthPort,
  type KeyValueStoragePort,
  type OAuthCallbackAttempt,
  type PinnedAccountContext,
  type PublicShellConfig,
  type ShellAccountRecord,
  type ShellAuthProvider,
  type ShellSessionTokens,
  type ShellSignInPurpose,
  type ShellSignOutResult,
  type ValidatePublicShellConfigOptions,
} from "../../contracts/src/index.ts";

import { scrubAuthCallbackUrl } from "./oauth-callback-url.ts";

export { credentialGenerationKey, deploymentOriginHash, sessionIdFromAccessToken };
export type { PinnedAccountContext };

export { scrubAuthCallbackUrl, type ScrubbedCallbackUrl } from "./oauth-callback-url.ts";

const FORBIDDEN_HASH_PARAMS = ["access_token", "refresh_token", "provider_token", "provider_refresh_token"] as const;
const FORBIDDEN_QUERY_PARAMS = ["token_hash", "access_token", "refresh_token"] as const;
const FORBIDDEN_CALLBACK_TYPES = new Set(["recovery", "email_change", "magiclink", "invite"]);

export class ShellAuthError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "ShellAuthError";
    this.code = code;
  }
}


const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function encodeBase64Url(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]!;
    const b1 = i + 1 < bytes.length ? bytes[i + 1]! : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2]! : 0;
    out += BASE64URL_ALPHABET[b0 >> 2];
    out += BASE64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
    if (i + 1 < bytes.length) out += BASE64URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
    if (i + 2 < bytes.length) out += BASE64URL_ALPHABET[b2 & 0x3f];
  }
  return out;
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Synchronous FIPS 180-4 SHA-256 (browser + Node + Electron + Expo safe, zero node:crypto import). */
function sha256Bytes(input: Uint8Array): Uint8Array {
  const bitLen = input.length * 8;
  const paddedLen = Math.ceil((input.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(input);
  padded[input.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i += 1) {
      const w15 = w[i - 15]!;
      const w2 = w[i - 2]!;
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false); outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false); outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false); outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false); outView.setUint32(28, h7, false);
  return out;
}

function generateBase64UrlToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return encodeBase64Url(bytes);
}

export function derivePkceS256Challenge(verifier: string): string {
  return encodeBase64Url(sha256Bytes(new TextEncoder().encode(verifier)));
}

function constantTimeStringEqual(left: string, right: string): boolean {
  const enc = new TextEncoder();
  const a = enc.encode(left);
  const b = enc.encode(right);
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

function canonicalCallbackOriginPath(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  if (parsed.protocol === "http:" || parsed.protocol === "https:") {
    return `${parsed.origin}${parsed.pathname}`;
  }
  return `${parsed.protocol}//${parsed.host.toLowerCase()}${parsed.pathname}`;
}

export function createMemoryKeyValueStorage(): KeyValueStoragePort {
  const map = new Map<string, string>();
  return {
    getItem(key) {
      return map.has(key) ? map.get(key)! : null;
    },
    setItem(key, value) {
      map.set(key, value);
    },
    removeItem(key) {
      map.delete(key);
    },
  };
}

export function createInProcessLockPort(): ExclusiveLockPort {
  const tails = new Map<string, Promise<void>>();
  return {
    async request<T>(name: string, fn: () => Promise<T>): Promise<T> {
      const prior = tails.get(name) ?? Promise.resolve();
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const tail = prior.then(() => gate);
      tails.set(name, tail);
      await prior;
      try {
        return await fn();
      } finally {
        release();
        if (tails.get(name) === tail) {
          tails.delete(name);
        }
      }
    },
  };
}

export interface ShellAccountManagerOptions {
  readonly config: { apiUrl?: unknown; anonKey?: unknown; mcpOrigin?: unknown };
  readonly configOptions?: ValidatePublicShellConfigOptions;
  readonly goTrue: GoTrueAuthPort;
  readonly storage?: KeyValueStoragePort | null;
  readonly locks?: ExclusiveLockPort | null;
  /** Optional tab-scoped sessionStorage for surviving top-level browser OAuth redirects. */
  readonly attemptStorage?: KeyValueStoragePort | null;
  readonly now?: () => number;
  readonly registeredCallbackUrls?: readonly string[];
  /** Web ingress hook that synchronously replaces the visible browser URL (e.g. history.replaceState). */
  readonly replaceUrl?: (cleanUrl: string) => void;
}

export interface WebLocationLike {
  readonly href: string;
}

export interface WebHistoryLike {
  replaceState(data: unknown, unused: string, url: string): void;
}

/**
 * Synchronous cleanup hook invoked inside `ShellAccountManager`'s `registry -> slot` lock boundary
 * immediately after durable ownership removal and session slot deletion, before locks are released.
 */
export type LockedLoginErasureHook = (
  loginIds: readonly string[],
  options: { readonly all: boolean },
) => void;

export interface DepartedLoginSession {
  readonly loginId: string;
  readonly userId: string;
  readonly accessToken: string;
  readonly reason: "sign_out" | "sign_out_all" | "same_user_relogin";
}

/**
 * Async hook invoked outside locks AFTER local session slots and erasure hooks have run,
 * and BEFORE GoTrue remote session revocation runs, so callers can best-effort revoke
 * per-login cloud control keys while the bearer token is still accepted.
 */
export type BeforeRemoteSignOutHook = (
  departed: readonly DepartedLoginSession[],
) => Promise<void> | void;

export class ShellAccountManager {
  readonly config: PublicShellConfig;
  readonly originHash: string;
  readonly sharedPersistenceAvailable: boolean;

  private readonly goTrue: GoTrueAuthPort;
  private readonly storage: KeyValueStoragePort;
  private readonly locks: ExclusiveLockPort;
  private readonly attemptStorage: KeyValueStoragePort | null;
  private readonly now: () => number;
  private readonly registeredCallbacks: ReadonlySet<string>;
  private readonly replaceUrl: ((cleanUrl: string) => void) | null;
  private readonly listeners = new Set<() => void>();
  private readonly lockedErasureHooks = new Set<LockedLoginErasureHook>();
  private readonly beforeRemoteSignOutHooks = new Set<BeforeRemoteSignOutHook>();

  private activeLoginId: string | null = null;
  private activeWorkspaceId: string | null = null;
  private viewGeneration = 0;
  private loginGeneration = 0;
  private outstandingAttempt: OAuthCallbackAttempt | null = null;
  private activeEphemeralCallback: string | null = null;
  private destroyed = false;

  constructor(options: ShellAccountManagerOptions) {
    this.config = validatePublicShellConfig(options.config, options.configOptions);
    this.originHash = deploymentOriginHash(this.config.apiUrl);
    this.goTrue = options.goTrue;
    this.now = options.now ?? (() => Date.now());
    this.sharedPersistenceAvailable = Boolean(options.storage && options.locks);
    this.storage = this.sharedPersistenceAvailable ? options.storage! : createMemoryKeyValueStorage();
    this.locks = this.sharedPersistenceAvailable ? options.locks! : createInProcessLockPort();
    this.attemptStorage = options.attemptStorage ?? null;
    this.registeredCallbacks = new Set(
      (options.registeredCallbackUrls ?? []).map((u) => canonicalCallbackOriginPath(u)),
    );
    this.replaceUrl = options.replaceUrl ?? null;
  }

  onChange(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /**
   * Register a synchronous cleanup callback that runs inside the `registry -> slot` lock boundary
   * during `signOut`, `signOutAll`, and same-user login replacement before locks are released.
   */
  onLockedLoginErasure(hook: LockedLoginErasureHook): () => void {
    this.lockedErasureHooks.add(hook);
    return () => {
      this.lockedErasureHooks.delete(hook);
    };
  }

  onBeforeRemoteSignOut(hook: BeforeRemoteSignOutHook): () => void {
    this.beforeRemoteSignOutHooks.add(hook);
    return () => {
      this.beforeRemoteSignOutHooks.delete(hook);
    };
  }

  private async runBeforeRemoteSignOutHooks(departed: readonly DepartedLoginSession[]): Promise<void> {
    if (departed.length === 0 || this.beforeRemoteSignOutHooks.size === 0) return;
    await Promise.allSettled(
      [...this.beforeRemoteSignOutHooks].map(async (hook) => {
        await hook(departed);
      }),
    );
  }

  private runLockedErasureHooks(loginIds: readonly string[], options: { readonly all: boolean }): void {
    for (const hook of this.lockedErasureHooks) {
      try {
        hook(loginIds, options);
      } catch {
        // Isolate non-auth cleanup errors so credential erasure always finishes.
      }
    }
  }

  /** Synchronously check whether `loginId` is durably owned with a live session slot right now. */
  hasDurableOwnership(loginId: string): boolean {
    if (this.destroyed || !loginId) return false;
    return (
      this.readOwnershipUnlocked().accounts.some((account) => account.loginId === loginId) &&
      this.readSlotUnlocked(loginId) !== null
    );
  }

  /**
   * Serialize a per-login storage operation with account ownership mutations (`signOut`,
   * `signOutAll`, `commitSignedInSession`) using the strict `registry -> slot` lock order,
   * rechecking durable ownership inside the lock boundary before invoking `fn`.
   */
  async withOwnedLoginLock<T>(loginId: string, fn: (owned: boolean) => T): Promise<T> {
    if (this.destroyed || !loginId) {
      return fn(false);
    }
    return this.locks.request(shellRegistryLockName(this.originHash), async () => {
      if (this.destroyed) {
        return fn(false);
      }
      return this.locks.request(shellSlotLockName(this.originHash, loginId), async () => {
        const owned = this.hasDurableOwnership(loginId);
        return fn(owned);
      });
    });
  }

  private emitChange(): void {
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // Isolate subscriber errors from auth state transitions.
      }
    }
  }

  private assertNotDestroyed(): void {
    if (this.destroyed) {
      throw new ShellAuthError("manager_destroyed", "Account manager has been destroyed.");
    }
  }

  private readOwnershipUnlocked(): DurableShellOwnershipTable {
    const raw = this.storage.getItem(shellAccountsStorageKey(this.originHash));
    if (!raw) {
      return { version: 1, allSignOutGen: 1, accounts: [] };
    }
    try {
      const parsed = JSON.parse(raw) as Partial<DurableShellOwnershipTable>;
      if (
        parsed?.version === 1 &&
        typeof parsed.allSignOutGen === "number" &&
        Number.isSafeInteger(parsed.allSignOutGen) &&
        parsed.allSignOutGen >= 1 &&
        Array.isArray(parsed.accounts)
      ) {
        return {
          version: 1,
          allSignOutGen: parsed.allSignOutGen,
          accounts: parsed.accounts,
        };
      }
    } catch {
      // Fall through to clean fail-closed empty table.
    }
    return { version: 1, allSignOutGen: 1, accounts: [] };
  }

  private writeOwnershipUnlocked(table: DurableShellOwnershipTable): void {
    this.storage.setItem(shellAccountsStorageKey(this.originHash), JSON.stringify(table));
  }

  private readSlotUnlocked(loginId: string): ShellSessionTokens | null {
    const raw = this.storage.getItem(shellSlotStorageKey(this.originHash, loginId));
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as Partial<ShellSessionTokens>;
      if (
        typeof parsed?.accessToken === "string" &&
        typeof parsed?.refreshToken === "string" &&
        typeof parsed?.expiresAt === "number" &&
        parsed.user &&
        typeof parsed.user.id === "string"
      ) {
        return parsed as ShellSessionTokens;
      }
    } catch {
      return null;
    }
    return null;
  }

  private writeSlotUnlocked(loginId: string, tokens: ShellSessionTokens): void {
    // Strip any stray provider tokens explicitly; retain only clean ShellSessionTokens.
    const clean: ShellSessionTokens = {
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      expiresAt: tokens.expiresAt,
      user: {
        id: tokens.user.id,
        email: tokens.user.email ?? null,
        displayName: tokens.user.displayName ?? null,
      },
    };
    this.storage.setItem(shellSlotStorageKey(this.originHash, loginId), JSON.stringify(clean));
  }

  private deleteSlotUnlocked(loginId: string): void {
    this.storage.removeItem(shellSlotStorageKey(this.originHash, loginId));
  }

  /**
   * Restore the most recently used persisted account whose slot still exists in durable storage
   * (used on Web page reload when no fresh OAuth callback just promoted an account).
   */
  async restorePersistedAccount(): Promise<ShellAccountRecord | null> {
    this.assertNotDestroyed();
    if (this.activeLoginId) {
      return this.getActiveAccount();
    }
    return this.locks.request(shellRegistryLockName(this.originHash), async () => {
      if (this.activeLoginId) {
        return this.getActiveAccount();
      }
      const table = this.readOwnershipUnlocked();
      const sorted = [...table.accounts].sort((a, b) => b.lastUsedAt.localeCompare(a.lastUsedAt));
      for (const candidate of sorted) {
        const hasSlot = await this.locks.request(shellSlotLockName(this.originHash, candidate.loginId), async () => {
          return this.readSlotUnlocked(candidate.loginId) !== null;
        });
        if (hasSlot) {
          this.activeLoginId = candidate.loginId;
          this.activeWorkspaceId = null;
          this.viewGeneration += 1;
          this.emitChange();
          return candidate;
        }
      }
      return null;
    });
  }

  getAccounts(): readonly ShellAccountRecord[] {
    return this.readOwnershipUnlocked().accounts;
  }

  getActiveAccount(): ShellAccountRecord | null {
    if (!this.activeLoginId) return null;
    return this.readOwnershipUnlocked().accounts.find((a) => a.loginId === this.activeLoginId) ?? null;
  }

  getActiveWorkspaceId(): string | null {
    return this.activeWorkspaceId;
  }

  getViewGeneration(): number {
    return this.viewGeneration;
  }

  getAllSignOutGeneration(): number {
    return this.readOwnershipUnlocked().allSignOutGen;
  }

  /**
   * Capture a PinnedAccountContext BEFORE any async work.
   * Callers recheck `pinned.isCurrent(workspaceId)` before sending, retrying, subscribing, or committing UI state.
   */
  pinContext(): PinnedAccountContext | null {
    const active = this.getActiveAccount();
    if (!active || this.destroyed) return null;
    const capturedUserId = active.userId;
    const capturedLoginId = active.loginId;
    const capturedWorkspaceId = this.activeWorkspaceId;
    const capturedViewGen = this.viewGeneration;
    const capturedSignOutGen = this.readOwnershipUnlocked().allSignOutGen;

    return Object.freeze({
      userId: capturedUserId,
      loginId: capturedLoginId,
      workspaceId: capturedWorkspaceId,
      viewGeneration: capturedViewGen,
      isCurrent: (expectedWorkspaceId?: string | null): boolean => {
        if (this.destroyed) return false;
        const current = this.getActiveAccount();
        if (!current) return false;
        if (current.loginId !== capturedLoginId || current.userId !== capturedUserId) return false;
        if (this.viewGeneration !== capturedViewGen) return false;
        if (this.readOwnershipUnlocked().allSignOutGen !== capturedSignOutGen) return false;
        if (expectedWorkspaceId !== undefined && this.activeWorkspaceId !== expectedWorkspaceId) return false;
        return true;
      },
    });
  }

  /**
   * Select an active workspace for the current account, bumping viewGeneration to fence
   * any in-flight operations from the previous workspace.
   * When `expectedContext` is provided, refuses mutation if the active account, workspace,
   * or viewGeneration changed before this mutation ran.
   */
  setActiveWorkspace(
    workspaceId: string | null,
    options: { readonly expectedContext?: PinnedAccountContext } = {},
  ): void {
    this.assertNotDestroyed();
    if (options.expectedContext && !options.expectedContext.isCurrent(options.expectedContext.workspaceId)) {
      throw new ShellAuthError("stale_context", "Account or view context changed before setting active workspace.");
    }
    if (workspaceId !== null && !this.getActiveAccount()) {
      throw new ShellAuthError("not_signed_in", "Cannot select a workspace without an active account.");
    }
    if (this.activeWorkspaceId !== workspaceId) {
      this.activeWorkspaceId = workspaceId;
      this.viewGeneration += 1;
      this.emitChange();
    }
  }

  /**
   * Switch active account. Enforces F-05 invariant: ALWAYS clears activeWorkspaceId = null
   * and bumps viewGeneration so previous-account workspace state cannot carry over.
   * When `expectedContext` is provided, revalidates both before and after acquiring the
   * registry lock right before performing the synchronous mutation.
   */
  async switchAccount(
    loginId: string,
    options: { readonly expectedContext?: PinnedAccountContext } = {},
  ): Promise<ShellAccountRecord> {
    this.assertNotDestroyed();
    if (options.expectedContext && !options.expectedContext.isCurrent(options.expectedContext.workspaceId)) {
      throw new ShellAuthError("stale_context", "Account or view context changed before switching accounts.");
    }
    return this.locks.request(shellRegistryLockName(this.originHash), async () => {
      this.assertNotDestroyed();
      if (options.expectedContext && !options.expectedContext.isCurrent(options.expectedContext.workspaceId)) {
        throw new ShellAuthError("stale_context", "Account or view context changed while awaiting registry lock.");
      }
      const table = this.readOwnershipUnlocked();
      const target = table.accounts.find((a) => a.loginId === loginId);
      if (!target) {
        throw new ShellAuthError("account_not_found", "Requested account is not signed in.");
      }
      const nowIso = new Date(this.now()).toISOString();
      const updatedAccounts = table.accounts.map((a) =>
        a.loginId === loginId ? { ...a, lastUsedAt: nowIso } : a,
      );
      this.writeOwnershipUnlocked({ ...table, accounts: updatedAccounts });
      this.activeLoginId = target.loginId;
      this.activeWorkspaceId = null;
      this.viewGeneration += 1;
      this.emitChange();
      return { ...target, lastUsedAt: nowIso };
    });
  }

  /**
   * Register the single active ephemeral loopback OAuth callback endpoint (`http://127.0.0.1:<port>/callback`)
   * for Desktop native OAuth flows. Cleared automatically when the attempt is consumed or cancelled.
   */
  setEphemeralLoopbackCallback(callbackUrl: string | null): void {
    this.assertNotDestroyed();
    if (callbackUrl === null) {
      this.activeEphemeralCallback = null;
      return;
    }
    const parsed = new URL(callbackUrl);
    const port = Number(parsed.port);
    if (
      parsed.protocol !== "http:" ||
      parsed.hostname !== "127.0.0.1" ||
      !Number.isInteger(port) ||
      port < 1024 ||
      port > 65535 ||
      parsed.pathname !== "/callback" ||
      parsed.search ||
      parsed.hash
    ) {
      throw new ShellAuthError(
        "unregistered_callback",
        "Ephemeral loopback callback must be http://127.0.0.1:<port>/callback with a valid unprivileged port.",
      );
    }
    this.activeEphemeralCallback = `${parsed.origin}${parsed.pathname}`;
  }

  private isCallbackRegistered(canonicalCallback: string): boolean {
    return (
      this.registeredCallbacks.has(canonicalCallback) ||
      (this.activeEphemeralCallback !== null && this.activeEphemeralCallback === canonicalCallback)
    );
  }

  /**
   * Start a single outstanding, expiring, single-use S256 PKCE OAuth sign-in attempt
   * bound to an exact registered callback endpoint and initiating loginGeneration.
   */
  beginOAuthSignIn(input: {
    provider: ShellAuthProvider;
    purpose: ShellSignInPurpose;
    callbackUrl: string;
    verificationSelection?: string;
  }): { attempt: OAuthCallbackAttempt; authorizeUrl: string } {
    this.assertNotDestroyed();
    if (this.registeredCallbacks.size === 0 && this.activeEphemeralCallback === null) {
      throw new ShellAuthError(
        "unregistered_callback",
        "No registered OAuth callback endpoints are configured.",
      );
    }
    const canonicalCallback = canonicalCallbackOriginPath(input.callbackUrl);
    if (!this.isCallbackRegistered(canonicalCallback)) {
      throw new ShellAuthError(
        "unregistered_callback",
        `Callback endpoint ${canonicalCallback} is not in the registered callback allowlist.`,
      );
    }

    const current = input.purpose === "verify-account" ? this.pinContext() : null;
    if (input.purpose === "verify-account" && (!current || !current.isCurrent())) {
      throw new ShellAuthError("not_signed_in", "Open your account before verifying this device.");
    }
    const nowMs = this.now();
    this.loginGeneration += 1;
    const state = generateBase64UrlToken(32);
    const pkceVerifier = generateBase64UrlToken(32);
    const pkceChallenge = derivePkceS256Challenge(pkceVerifier);
    const allSignOutGen = this.readOwnershipUnlocked().allSignOutGen;

    const attempt: OAuthCallbackAttempt = Object.freeze({
      attemptId: globalThis.crypto.randomUUID(),
      provider: input.provider,
      purpose: input.purpose,
      ...(current ? { verification: Object.freeze({
        loginId: current.loginId, userId: current.userId, workspaceId: current.workspaceId,
        viewGeneration: current.viewGeneration,
        ...(input.verificationSelection ? { selection: input.verificationSelection } : {}),
      }) } : {}),
      state,
      pkceVerifier,
      pkceChallenge,
      callbackUrl: canonicalCallback,
      loginGeneration: this.loginGeneration,
      allSignOutGen,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + SIGN_IN_ATTEMPT_TTL_MS,
    });

    // Replace any earlier uncompleted attempt (strictly single outstanding attempt).
    this.outstandingAttempt = attempt;
    if (this.attemptStorage) {
      try {
        this.attemptStorage.setItem(shellOAuthAttemptStorageKey(this.originHash), JSON.stringify(attempt));
      } catch {
        // Best-effort persistence for top-level browser redirect.
      }
    }

    const authorizeUrl = this.goTrue.buildPkceAuthorizeUrl({
      provider: input.provider,
      redirectTo: canonicalCallback,
      codeChallenge: pkceChallenge,
      state,
    });
    return { attempt, authorizeUrl };
  }

  /**
   * Web OAuth callback ingress: reads the visible URL, replaces it synchronously via
   * `history.replaceState` BEFORE any validation throw or async network call, and
   * forwards the captured raw callback URL to `completeOAuthCallback`.
   */
  handleWebOAuthCallback(
    location: WebLocationLike,
    history: WebHistoryLike,
    options: { signal?: AbortSignal } = {},
  ): Promise<{ account: ShellAccountRecord; scrubbedUrl: string }> {
    const rawCallbackUrl = location.href;
    const scrubbed = scrubAuthCallbackUrl(rawCallbackUrl);
    if (scrubbed.hadAuthParams) {
      history.replaceState(null, "", scrubbed.cleanUrl);
    }
    return this.completeOAuthCallback({
      rawCallbackUrl,
      // Already synchronously replaced visible URL above before entering validation/awaits.
      replaceUrl: () => {},
      signal: options.signal,
    });
  }

  private peekOutstandingAttempt(): OAuthCallbackAttempt | null {
    if (this.outstandingAttempt) return this.outstandingAttempt;
    if (!this.attemptStorage) return null;
    const key = shellOAuthAttemptStorageKey(this.originHash);
    try {
      const raw = this.attemptStorage.getItem(key);
      if (!raw) return null;
      const parsed = JSON.parse(raw) as Partial<OAuthCallbackAttempt>;
      if (
        typeof parsed.attemptId === "string" &&
        (parsed.purpose === "signed-out" || parsed.purpose === "add-account" ||
          parsed.purpose === "invite" || parsed.purpose === "verify-account") &&
        (parsed.purpose === "verify-account"
          ? typeof parsed.verification?.loginId === "string" && typeof parsed.verification.userId === "string" &&
            (parsed.verification.workspaceId === null || typeof parsed.verification.workspaceId === "string") &&
            Number.isSafeInteger(parsed.verification.viewGeneration) &&
            (parsed.verification.selection === undefined || typeof parsed.verification.selection === "string")
          : parsed.verification === undefined) &&
        (parsed.provider === "github" || parsed.provider === "google") &&
        typeof parsed.state === "string" &&
        typeof parsed.pkceVerifier === "string" &&
        typeof parsed.pkceChallenge === "string" &&
        typeof parsed.callbackUrl === "string" &&
        typeof parsed.loginGeneration === "number" &&
        typeof parsed.allSignOutGen === "number" &&
        typeof parsed.createdAtMs === "number" &&
        typeof parsed.expiresAtMs === "number"
      ) {
        const attempt = Object.freeze(parsed as OAuthCallbackAttempt);
        this.outstandingAttempt = attempt;
        if (attempt.loginGeneration > this.loginGeneration) {
          this.loginGeneration = attempt.loginGeneration;
        }
        return attempt;
      }
      this.attemptStorage.removeItem(key);
    } catch {
      // Ignore corrupt persisted attempt.
    }
    return null;
  }

  private clearOutstandingAttempt(): void {
    this.outstandingAttempt = null;
    this.activeEphemeralCallback = null;
    if (this.attemptStorage) {
      try {
        this.attemptStorage.removeItem(shellOAuthAttemptStorageKey(this.originHash));
      } catch {
        // Best-effort clear.
      }
    }
  }

  /**
   * Read-only non-secret summary of the currently pending OAuth attempt, if any.
   * Never exposes `state` or `codeVerifier`.
   */
  getOutstandingOAuthAttemptMeta(): { readonly attemptId: string; readonly callbackUrl: string } | null {
    if (this.destroyed) return null;
    const current = this.peekOutstandingAttempt();
    if (!current) return null;
    return Object.freeze({ attemptId: current.attemptId, callbackUrl: current.callbackUrl });
  }

  /**
   * Cancel a specific outstanding OAuth attempt (e.g. when a mobile ASWebAuthenticationSession
   * or Custom Tabs sign-in sheet is explicitly cancelled or fails to open).
   * Only clears if `attemptId` matches the currently outstanding attempt.
   */
  cancelOAuthAttempt(attemptId: string): boolean {
    this.assertNotDestroyed();
    const current = this.peekOutstandingAttempt();
    if (!current || current.attemptId !== attemptId) {
      return false;
    }
    this.clearOutstandingAttempt();
    return true;
  }

  /**
   * Validate and complete an OAuth callback URL against the single outstanding attempt.
   * Synchronously scrubs the visible URL via `replaceUrl` BEFORE any validation refusal
   * or network await. Rejects bearer fragments, token_hash, recovery/email_change callbacks,
   * empty/unregistered callback allowlists, mismatched endpoints, expired/replayed/cross-generation
   * attempts, and mismatched verified identities.
   */
  async completeOAuthCallback(input: {
    rawCallbackUrl: string;
    replaceUrl?: (cleanUrl: string) => void;
    signal?: AbortSignal | undefined;
  }): Promise<{ account: ShellAccountRecord; scrubbedUrl: string; verifiedExistingLogin?: NonNullable<OAuthCallbackAttempt["verification"]> }> {
    this.assertNotDestroyed();
    const parsed = new URL(input.rawCallbackUrl);
    const scrubbed = scrubAuthCallbackUrl(input.rawCallbackUrl);

    // C1: Synchronously replace the visible URL BEFORE any validation throw or async await,
    // ensuring rejected callbacks never leave codes, tokens, or fragments in address bar/history.
    const urlReplacer = input.replaceUrl ?? this.replaceUrl;
    if (scrubbed.hadAuthParams && urlReplacer) {
      urlReplacer(scrubbed.cleanUrl);
    }

    // C1: Refuse implicit/bearer hash fragments and dangerous non-PKCE auth callbacks immediately.
    const hashParams = new URLSearchParams(parsed.hash.replace(/^#/, ""));
    for (const forbidden of FORBIDDEN_HASH_PARAMS) {
      if (hashParams.has(forbidden)) {
        throw new ShellAuthError("forbidden_bearer_fragment", `Refused forbidden callback fragment parameter: ${forbidden}.`);
      }
    }
    for (const forbidden of FORBIDDEN_QUERY_PARAMS) {
      if (parsed.searchParams.has(forbidden)) {
        throw new ShellAuthError("forbidden_callback_param", `Refused forbidden callback query parameter: ${forbidden}.`);
      }
    }
    const callbackType = parsed.searchParams.get("type")?.trim().toLowerCase() ?? hashParams.get("type")?.trim().toLowerCase();
    if (callbackType && FORBIDDEN_CALLBACK_TYPES.has(callbackType)) {
      throw new ShellAuthError("forbidden_callback_type", `Refused unsupported callback type: ${callbackType}.`);
    }

    if (this.registeredCallbacks.size === 0 && this.activeEphemeralCallback === null) {
      throw new ShellAuthError("unregistered_callback", "No registered OAuth callback endpoints are configured.");
    }

    const receivedCallback = canonicalCallbackOriginPath(input.rawCallbackUrl);
    if (!this.isCallbackRegistered(receivedCallback)) {
      throw new ShellAuthError("unregistered_callback", "Callback endpoint is not registered.");
    }

    const attempt = this.peekOutstandingAttempt();
    if (!attempt) {
      throw new ShellAuthError("no_outstanding_attempt", "No active OAuth sign-in attempt exists (stale or already consumed).");
    }

    if (receivedCallback !== attempt.callbackUrl) {
      throw new ShellAuthError("callback_endpoint_mismatch", "Callback endpoint does not match the registered initiating endpoint.");
    }

    if (this.now() >= attempt.expiresAtMs) {
      this.clearOutstandingAttempt();
      throw new ShellAuthError("attempt_expired", "Sign-in attempt expired before callback arrived.");
    }

    if (attempt.loginGeneration !== this.loginGeneration) {
      throw new ShellAuthError("stale_login_generation", "Callback belongs to a superseded login generation.");
    }

    const state = parsed.searchParams.get("state") ?? "";
    if (!state || !constantTimeStringEqual(state, attempt.state)) {
      throw new ShellAuthError("state_mismatch", "OAuth state did not match the active sign-in attempt.");
    }

    const oauthError = parsed.searchParams.get("error");
    if (oauthError) {
      this.clearOutstandingAttempt();
      throw new ShellAuthError("oauth_error", parsed.searchParams.get("error_description") ?? oauthError);
    }

    const code = parsed.searchParams.get("code")?.trim() ?? "";
    if (!code) {
      throw new ShellAuthError("missing_code", "OAuth callback is missing authorization code.");
    }

    // Consume the attempt synchronously BEFORE any network await (strict single-use).
    this.clearOutstandingAttempt();

    const exchanged = await this.goTrue.exchangePkceCode({
      code,
      codeVerifier: attempt.pkceVerifier,
      signal: input.signal,
    });
    const verifiedUser = await this.goTrue.verifyUser(exchanged.accessToken, input.signal);
    if (verifiedUser.id !== exchanged.user.id) {
      throw new ShellAuthError("identity_mismatch", "Verified GoTrue user id did not match exchanged session user.");
    }

    const verifiedTokens: ShellSessionTokens = {
      accessToken: exchanged.accessToken,
      refreshToken: exchanged.refreshToken,
      expiresAt: exchanged.expiresAt,
      user: verifiedUser,
    };

    if (attempt.purpose === "verify-account") {
      const account = await this.verifyExistingLogin(verifiedTokens, attempt);
      return { account, scrubbedUrl: scrubbed.cleanUrl, verifiedExistingLogin: attempt.verification! };
    }
    const account = await this.commitSignedInSession(verifiedTokens, {
      expectedAllSignOutGen: attempt.allSignOutGen,
      expectedLoginGeneration: attempt.loginGeneration,
    });
    return { account, scrubbedUrl: scrubbed.cleanUrl };
  }

  /** Refresh the verified login in its own slot, preserving the workspace, drafts and keys.
   * A browser redirect starts a new manager. Only an existing, still-owned login can resume.
   * Desktop keeps its manager, so the exact initiating view must also be current. */
  private async verifyExistingLogin(tokens: ShellSessionTokens, attempt: OAuthCallbackAttempt): Promise<ShellAccountRecord> {
    const identity = attempt.verification;
    try {
      if (!identity || tokens.user.id !== identity.userId) {
        throw new ShellAuthError("identity_mismatch", "Choose the account already open in CommonSwarm.");
      }
      return await this.withOwnedLoginLock(identity.loginId, (owned) => {
        const table = this.readOwnershipUnlocked();
        const record = table.accounts.find(a => a.loginId === identity.loginId && a.userId === identity.userId);
        const restoring = this.attemptStorage !== null && this.activeLoginId === null && this.viewGeneration === 0;
        if (!owned || !record || this.destroyed || this.loginGeneration !== attempt.loginGeneration ||
            this.now() >= attempt.expiresAtMs || table.allSignOutGen !== attempt.allSignOutGen ||
            this.readSlotUnlocked(identity.loginId)?.user.id !== identity.userId ||
            (!restoring && (this.activeLoginId !== identity.loginId ||
              this.activeWorkspaceId !== identity.workspaceId || this.viewGeneration !== identity.viewGeneration))) {
          throw new ShellAuthError("stale_context", "This verification is no longer current.");
        }
        this.writeSlotUnlocked(identity.loginId, tokens);
        if (restoring) {
          this.activeLoginId = identity.loginId;
          this.viewGeneration += 1;
          this.emitChange();
        }
        return record;
      });
    } catch (error) {
      // Discard only the unused exchange, outside the ownership lock.
      await this.goTrue.signOutLocal(tokens.accessToken).catch(() => {});
      throw error;
    }
  }

  /**
   * Persist a verified session under strict registry -> slot lock ordering,
   * re-verifying both `allSignOutGen` and initiating `loginGeneration` at the actual
   * locked write (including after slot-lock waits) before writing any slot or promoting.
   */
  async commitSignedInSession(
    tokens: ShellSessionTokens,
    fences: { expectedAllSignOutGen?: number; expectedLoginGeneration?: number } = {},
  ): Promise<ShellAccountRecord> {
    this.assertNotDestroyed();
    const loginId = globalThis.crypto.randomUUID();
    const nowIso = new Date(this.now()).toISOString();

    let fencedError: ShellAuthError | null = null;
    let replacedSameUserLogin: DepartedLoginSession | null = null;
    const committed = await this.locks.request(shellRegistryLockName(this.originHash), async (): Promise<ShellAccountRecord | null> => {
      const checkFences = (table: DurableShellOwnershipTable): ShellAuthError | null => {
        if (this.destroyed) {
          return new ShellAuthError("manager_destroyed", "Account manager was destroyed while sign-in was in flight.");
        }
        if (fences.expectedAllSignOutGen !== undefined && table.allSignOutGen !== fences.expectedAllSignOutGen) {
          return new ShellAuthError("fenced_by_sign_out_all", "Sign-in was superseded by sign-out-all.");
        }
        if (fences.expectedLoginGeneration !== undefined && this.loginGeneration !== fences.expectedLoginGeneration) {
          return new ShellAuthError("stale_login_generation", "Sign-in was superseded by a newer login attempt.");
        }
        return null;
      };

      const table = this.readOwnershipUnlocked();
      const preLockFence = checkFences(table);
      if (preLockFence) {
        fencedError = preLockFence;
        return null;
      }

      const existingSameUser = table.accounts.find((a) => a.userId === tokens.user.id);
      if (!existingSameUser && table.accounts.length >= MAX_SIGNED_IN_ACCOUNTS) {
        throw new ShellAuthError(
          "account_limit_reached",
          `Cannot exceed ${MAX_SIGNED_IN_ACCOUNTS} signed-in accounts per browser profile.`,
        );
      }

      const record: ShellAccountRecord = {
        userId: tokens.user.id,
        loginId,
        label: tokens.user.displayName ?? tokens.user.email ?? tokens.user.id,
        email: tokens.user.email,
        addedAt: existingSameUser?.addedAt ?? nowIso,
        lastUsedAt: nowIso,
      };

      const slotLocksToAcquire = existingSameUser
        ? [existingSameUser.loginId, loginId].sort()
        : [loginId];

      let wrote = false;
      const writeSlots = async (remaining: string[]): Promise<void> => {
        if (remaining.length === 0) {
          // Re-check BOTH allSignOutGen and initiating loginGeneration AFTER all slot-lock waits,
          // then perform durable writes AND active account promotion in ONE synchronous turn
          // (zero await gap before activeLoginId/workspace/viewGeneration update).
          const latestTable = this.readOwnershipUnlocked();
          const postSlotLockFence = checkFences(latestTable);
          if (postSlotLockFence) {
            fencedError = postSlotLockFence;
            return;
          }
          const latestSameUser = latestTable.accounts.find((a) => a.userId === tokens.user.id);
          this.writeSlotUnlocked(loginId, tokens);
          const nextAccounts = latestSameUser
            ? latestTable.accounts.map((a) => (a.userId === tokens.user.id ? record : a))
            : [...latestTable.accounts, record];
          this.writeOwnershipUnlocked({ ...latestTable, accounts: nextAccounts });
          if (latestSameUser && latestSameUser.loginId !== loginId) {
            this.deleteSlotUnlocked(latestSameUser.loginId);
            this.runLockedErasureHooks([latestSameUser.loginId], { all: false });
            replacedSameUserLogin = {
              loginId: latestSameUser.loginId,
              userId: tokens.user.id,
              accessToken: tokens.accessToken,
              reason: "same_user_relogin",
            };
          }
          // Promote newly signed-in account and enforce F-05 invariant synchronously here.
          this.activeLoginId = loginId;
          this.activeWorkspaceId = null;
          this.viewGeneration += 1;
          wrote = true;
          return;
        }
        const [head, ...rest] = remaining;
        await this.locks.request(shellSlotLockName(this.originHash, head!), () => writeSlots(rest));
      };

      await writeSlots(slotLocksToAcquire);
      if (!wrote) {
        return null;
      }

      this.emitChange();
      return record;
    });

    if (fencedError) {
      // Best-effort local revocation of discarded session outside locks.
      await this.goTrue.signOutLocal(tokens.accessToken).catch(() => {});
      throw fencedError;
    }
    if (replacedSameUserLogin) {
      await this.runBeforeRemoteSignOutHooks([replacedSameUserLogin]);
    }
    return committed!;
  }

  /**
   * Read the access token for a pinned context, re-verifying positive durable ownership
   * and refreshing under the slot lock if expiring within `refreshSkewSeconds`.
   */
  async getValidAccessToken(
    pinned: PinnedAccountContext,
    options: { refreshSkewSeconds?: number; signal?: AbortSignal } = {},
  ): Promise<string> {
    this.assertNotDestroyed();
    if (!pinned.isCurrent()) {
      throw new ShellAuthError("stale_context", "Account or view context changed before reading token.");
    }
    const skewSeconds = options.refreshSkewSeconds ?? 30;

    return this.locks.request(shellRegistryLockName(this.originHash), async () => {
      if (!pinned.isCurrent()) {
        throw new ShellAuthError("stale_context", "Account or view context changed while awaiting registry lock.");
      }
      const table = this.readOwnershipUnlocked();
      const owned = table.accounts.some(
        (a) => a.loginId === pinned.loginId && a.userId === pinned.userId,
      );
      if (!owned) {
        throw new ShellAuthError("ownership_revoked", "Login is no longer durably owned.");
      }

      return this.locks.request(shellSlotLockName(this.originHash, pinned.loginId), async () => {
        const slot = this.readSlotUnlocked(pinned.loginId);
        if (!slot) {
          throw new ShellAuthError("session_missing", "Session slot is missing.");
        }
        const nowSeconds = Math.floor(this.now() / 1000);
        if (slot.expiresAt > nowSeconds + skewSeconds) {
          return slot.accessToken;
        }
        const refreshed = await this.goTrue.refreshSession(slot.refreshToken, options.signal);
        if (refreshed.user.id !== pinned.userId) {
          throw new ShellAuthError("identity_mismatch", "Refreshed session user id changed unexpectedly.");
        }
        // Re-check durable ownership before writing rotated token back.
        const stillOwned = this.readOwnershipUnlocked().accounts.some(
          (a) => a.loginId === pinned.loginId && a.userId === pinned.userId,
        );
        if (!stillOwned || !pinned.isCurrent()) {
          throw new ShellAuthError("ownership_revoked", "Login ownership revoked during refresh.");
        }
        this.writeSlotUnlocked(pinned.loginId, refreshed);
        return refreshed.accessToken;
      });
    });
  }

  /**
   * Explicit local-scope sign-out (`scope = "local"`) for one loginId.
   * Removes durable ownership FIRST, then clears slot, clears activeWorkspaceId = null,
   * promotes the next remaining account (if any), and performs best-effort remote logout.
   * When `expectedContext` is provided, revalidates after BOTH registry-lock and slot-lock
   * waits right before the synchronous durable ownership removal, slot deletion, and active
   * account mutation (zero await gap).
   */
  async signOut(
    loginId: string,
    options: { readonly expectedContext?: PinnedAccountContext } = {},
  ): Promise<ShellSignOutResult> {
    this.assertNotDestroyed();
    if (options.expectedContext && !options.expectedContext.isCurrent(options.expectedContext.workspaceId)) {
      throw new ShellAuthError("stale_context", "Account or view context changed before signing out.");
    }
    let accessTokenToRevoke: string | null = null;
    let departedSession: DepartedLoginSession | null = null;
    let nextActiveLoginId: string | null = null;

    await this.locks.request(shellRegistryLockName(this.originHash), async () => {
      this.assertNotDestroyed();
      if (options.expectedContext && !options.expectedContext.isCurrent(options.expectedContext.workspaceId)) {
        throw new ShellAuthError("stale_context", "Account or view context changed while awaiting registry lock.");
      }
      const initialTable = this.readOwnershipUnlocked();
      if (!initialTable.accounts.some((a) => a.loginId === loginId)) {
        nextActiveLoginId = this.activeLoginId;
        return;
      }

      let mutated = false;
      await this.locks.request(shellSlotLockName(this.originHash, loginId), async () => {
        this.assertNotDestroyed();
        if (options.expectedContext && !options.expectedContext.isCurrent(options.expectedContext.workspaceId)) {
          throw new ShellAuthError("stale_context", "Account or view context changed while awaiting slot lock.");
        }
        const table = this.readOwnershipUnlocked();
        const target = table.accounts.find((a) => a.loginId === loginId);
        if (!target) {
          nextActiveLoginId = this.activeLoginId;
          return;
        }

        const remaining = table.accounts.filter((a) => a.loginId !== loginId);
        // C3: Write durable ownership removal FIRST before deleting slot, then update
        // active account/workspace/viewGeneration in the same synchronous turn.
        this.writeOwnershipUnlocked({ ...table, accounts: remaining });
        accessTokenToRevoke = this.readSlotUnlocked(loginId)?.accessToken ?? null;
        if (accessTokenToRevoke) {
          departedSession = {
            loginId,
            userId: target.userId,
            accessToken: accessTokenToRevoke,
            reason: "sign_out",
          };
        }
        this.deleteSlotUnlocked(loginId);
        this.runLockedErasureHooks([loginId], { all: false });

        if (this.activeLoginId === loginId) {
          this.activeLoginId = remaining[0]?.loginId ?? null;
          // F-05 invariant: active departure / promotion MUST clear activeWorkspaceId = null.
          this.activeWorkspaceId = null;
          this.viewGeneration += 1;
        }
        nextActiveLoginId = this.activeLoginId;
        mutated = true;
      });

      if (mutated) {
        this.emitChange();
      }
    });

    if (departedSession) {
      await this.runBeforeRemoteSignOutHooks([departedSession]);
    }

    let remoteRevoked = false;
    if (accessTokenToRevoke) {
      const res = await this.goTrue.signOutLocal(accessTokenToRevoke).catch(() => ({ revoked: false }));
      remoteRevoked = res.revoked;
    }

    return {
      loginId,
      scope: "local",
      localCleared: true,
      remoteRevoked,
      nextActiveLoginId,
    };
  }

  /**
   * Sign out all accounts on this device, bumping allSignOutGen to fence any in-flight sign-ins
   * and cancelling any outstanding OAuth attempt.
   * When `expectedContext` is provided, revalidates after registry-lock and all slot-lock waits
   * right before performing the synchronous wipe.
   */
  async signOutAll(
    options: { readonly expectedContext?: PinnedAccountContext } = {},
  ): Promise<{ allSignOutGen: number; clearedLoginIds: string[] }> {
    this.assertNotDestroyed();
    if (options.expectedContext && !options.expectedContext.isCurrent(options.expectedContext.workspaceId)) {
      throw new ShellAuthError("stale_context", "Account or view context changed before signing out all accounts.");
    }
    const tokensToRevoke: string[] = [];
    const departedSessions: DepartedLoginSession[] = [];
    let clearedLoginIds: string[] = [];
    let nextGen = 1;

    await this.locks.request(shellRegistryLockName(this.originHash), async () => {
      this.assertNotDestroyed();
      if (options.expectedContext && !options.expectedContext.isCurrent(options.expectedContext.workspaceId)) {
        throw new ShellAuthError("stale_context", "Account or view context changed while awaiting registry lock.");
      }
      const initialTable = this.readOwnershipUnlocked();
      const slotLocksToAcquire = initialTable.accounts.map((a) => a.loginId).sort();

      const clearAllWithSlotsLocked = async (remainingLocks: string[]): Promise<void> => {
        if (remainingLocks.length === 0) {
          this.assertNotDestroyed();
          if (options.expectedContext && !options.expectedContext.isCurrent(options.expectedContext.workspaceId)) {
            throw new ShellAuthError("stale_context", "Account or view context changed while awaiting slot lock.");
          }
          const table = this.readOwnershipUnlocked();
          clearedLoginIds = table.accounts.map((a) => a.loginId).sort();
          nextGen = table.allSignOutGen + 1;

          this.clearOutstandingAttempt();
          this.loginGeneration += 1;
          // C3: Write durable ownership removal FIRST before deleting slots.
          this.writeOwnershipUnlocked({
            version: 1,
            allSignOutGen: nextGen,
            accounts: [],
          });

          const userIdByLogin = new Map(table.accounts.map((a) => [a.loginId, a.userId] as const));
          for (const loginId of clearedLoginIds) {
            const slot = this.readSlotUnlocked(loginId);
            if (slot) {
              tokensToRevoke.push(slot.accessToken);
              const departedUserId = userIdByLogin.get(loginId);
              if (departedUserId) {
                departedSessions.push({
                  loginId,
                  userId: departedUserId,
                  accessToken: slot.accessToken,
                  reason: "sign_out_all",
                });
              }
            }
            this.deleteSlotUnlocked(loginId);
          }
          this.runLockedErasureHooks(clearedLoginIds, { all: true });

          this.activeLoginId = null;
          this.activeWorkspaceId = null;
          this.viewGeneration += 1;
          return;
        }
        const [head, ...rest] = remainingLocks;
        await this.locks.request(shellSlotLockName(this.originHash, head!), () => clearAllWithSlotsLocked(rest));
      };

      await clearAllWithSlotsLocked(slotLocksToAcquire);
      this.emitChange();
    });

    if (departedSessions.length > 0) {
      await this.runBeforeRemoteSignOutHooks(departedSessions);
    }

    await Promise.allSettled(tokensToRevoke.map((token) => this.goTrue.signOutLocal(token)));
    return { allSignOutGen: nextGen, clearedLoginIds };
  }

  destroy(): void {
    this.destroyed = true;
    this.outstandingAttempt = null;
    this.activeLoginId = null;
    this.activeWorkspaceId = null;
    this.viewGeneration += 1;
    this.listeners.clear();
    this.lockedErasureHooks.clear();
    this.beforeRemoteSignOutHooks.clear();
  }
}
