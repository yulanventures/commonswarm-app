/**
 * Multi-account authentication, versioned storage/lock namespace, OAuth callback binding,
 * and pinned account/workspace fencing contracts for CommonSwarm Shell.
 *
 * Pre-cutover isolation invariant (blueprint §3.2):
 *   Uses a strictly versioned `commonswarm:shell:v1:` storage and Web Locks namespace so
 *   Milestone A0/A1 staging NEVER collides with live `site/` `/app` slots (`commonswarm:accounts:v1:`
 *   / `commonswarm:auth:v1:` / `sb-<ref>-auth-token`).
 */

export const SHELL_STORAGE_NAMESPACE = "commonswarm:shell:v1";
export const MAX_SIGNED_IN_ACCOUNTS = 5;
export const SIGN_IN_ATTEMPT_TTL_MS = 10 * 60_000;

export function shellAccountsStorageKey(originHash: string): string {
  return `${SHELL_STORAGE_NAMESPACE}:accounts:${originHash}`;
}

export function shellSlotStorageKey(originHash: string, loginId: string): string {
  return `${SHELL_STORAGE_NAMESPACE}:slot:${originHash}:${loginId}`;
}

export function shellRegistryLockName(originHash: string): string {
  return `lock:${shellAccountsStorageKey(originHash)}`;
}

export function shellSlotLockName(originHash: string, loginId: string): string {
  return `lock:${shellSlotStorageKey(originHash, loginId)}`;
}

export function shellOAuthAttemptStorageKey(originHash: string): string {
  return `${SHELL_STORAGE_NAMESPACE}:oauth-attempt:${originHash}`;
}

export function shellDraftsStoragePrefix(originHash: string): string {
  return `${SHELL_STORAGE_NAMESPACE}:drafts:${originHash}:`;
}

export function shellDraftsStorageKey(originHash: string, loginId: string): string {
  return `${shellDraftsStoragePrefix(originHash)}${loginId}`;
}

export function shellViewStateStoragePrefix(originHash: string): string {
  return `${SHELL_STORAGE_NAMESPACE}:view:${originHash}:`;
}

export function shellViewStateStorageKey(originHash: string, loginId: string): string {
  return `${shellViewStateStoragePrefix(originHash)}${loginId}`;
}

export type ShellAuthProvider = "github" | "google";
export type ShellSignInMethod = "oauth" | "email-otp" | "password";
export type ShellSignInPurpose = "signed-out" | "add-account" | "invite" | "verify-account";

export interface ShellUserIdentity {
  readonly id: string;
  readonly email: string | null;
  readonly displayName: string | null;
}

/**
 * Credential bundle stored strictly inside the platform's secret storage backend
 * (Web per-login slot under Web Locks, Electron main-process safeStorage, or Expo SecureStore).
 * Upstream provider tokens (provider_token / provider_refresh_token) are NEVER retained.
 */
export interface ShellSessionTokens {
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly expiresAt: number; // Unix seconds
  readonly user: ShellUserIdentity;
}

export interface ShellAccountRecord {
  readonly userId: string;
  readonly loginId: string;
  readonly label: string;
  readonly email: string | null;
  readonly addedAt: string;
  readonly lastUsedAt: string;
}

export interface DurableShellOwnershipTable {
  readonly version: 1;
  readonly allSignOutGen: number;
  readonly accounts: readonly ShellAccountRecord[];
}

/**
 * Single outstanding, expiring, single-use OAuth PKCE attempt bound to an exact
 * registered callback endpoint and initiating login generation (security review Phase 0 criterion #3).
 */
export interface OAuthCallbackAttempt {
  readonly attemptId: string;
  readonly provider: ShellAuthProvider;
  readonly purpose: ShellSignInPurpose;
  /** Only a fresh proof for the login already in use. Never an account switch. */
  readonly verification?: Pick<PinnedAccountContext, "loginId" | "userId" | "workspaceId" | "viewGeneration"> & {
    /** Opaque UI hint only. Never used as a URL or as authentication/authorization. */
    readonly selection?: string;
  };
  readonly state: string;
  readonly pkceVerifier: string;
  readonly pkceChallenge: string;
  readonly callbackUrl: string;
  readonly loginGeneration: number;
  readonly allSignOutGen: number;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}

/**
 * Immutable context captured BEFORE any async operation and re-verified BEFORE every
 * HTTP send, 401 retry, Realtime join, and UI commit (F-05 multi-account/workspace fence).
 */
export interface PinnedAccountContext {
  readonly userId: string;
  readonly loginId: string;
  readonly workspaceId: string | null;
  readonly viewGeneration: number;
  isCurrent(expectedWorkspaceId?: string | null): boolean;
}

export interface ShellSignOutResult {
  readonly loginId: string;
  readonly scope: "local";
  readonly localCleared: boolean;
  readonly remoteRevoked: boolean;
  readonly nextActiveLoginId: string | null;
}

/**
 * Platform-neutral storage port so @commonswarm/shell-runtime runs identically across
 * Web (localStorage + Web Locks), Desktop (Electron safeStorage in main process), and
 * Mobile (Expo SecureStore).
 */
export interface KeyValueStoragePort {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface ExclusiveLockPort {
  request<T>(name: string, fn: () => Promise<T>): Promise<T>;
}

/**
 * Direct GoTrue auth wire adapter port (implemented by @commonswarm/cloud-transport).
 * Zero third-party auth SDK or cloud relay dependencies.
 */
export interface GoTrueAuthPort {
  buildPkceAuthorizeUrl(input: {
    provider: ShellAuthProvider;
    redirectTo: string;
    codeChallenge: string;
    state: string;
  }): string;
  exchangePkceCode(input: {
    code: string;
    codeVerifier: string;
    signal?: AbortSignal | undefined;
  }): Promise<ShellSessionTokens>;
  verifyUser(accessToken: string, signal?: AbortSignal): Promise<ShellUserIdentity>;
  refreshSession(refreshToken: string, signal?: AbortSignal): Promise<ShellSessionTokens>;
  signOutLocal(accessToken: string, signal?: AbortSignal): Promise<{ revoked: boolean }>;
}
