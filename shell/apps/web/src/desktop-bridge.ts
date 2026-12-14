/**
 * Renderer-side Electron Desktop bridge for `@commonswarm/shell-web`.
 *
 * Pure browser-safe module (zero Node or Electron main-process imports).
 *
 * When the web shell is hosted inside packaged CommonSwarm Desktop (`app://commonswarm`),
 * `window.commonswarmDesktop` owns ALL credentials, OAuth PKCE attempts, external-browser
 * launches, and authenticated Cloud API requests strictly inside the Electron main process:
 * - Zero access tokens, refresh tokens, or PKCE verifiers ever enter the renderer.
 * - OAuth opens in the user's real external browser via `shell.openExternal` and returns
 *   to main process over ephemeral `127.0.0.1` loopback (or manual callback URL paste).
 * - `WorkspaceController` and invitation review route reads/commands through main-process IPC
 *   fenced on authoritative `(loginId, workspaceId, viewGeneration)`.
 */
import {
  ALLOWED_DIAGNOSTIC_COMMAND_KINDS,
  ALLOWED_DIAGNOSTIC_READ_RESOURCES,
  CHAT_ATTACHMENT_MAX_BYTES,
  resolveSafeStorageUrl,
  type DesktopDebugLogSnapshot,
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type PinnedAccountContext,
  type ShellAccountRecord,
  type ShellAuthProvider,
  type ShellSignInPurpose,
  type ShellSignOutResult,
  type SubscriptionHandle,
  type TransportCommandRequest,
  type TransportReadRequest,
  type TransportStorageDownloadRequest,
  type TransportStorageUploadRequest,
  type WorkspaceSignalEvent,
} from "../../../packages/contracts/src/index.ts";
import { recordRendererError } from "./lib/debug-log.ts";
import {
  createInProcessLockPort,
  type DraftOwnershipCoordinator,
  type InvitationAccount,
  type InvitationApi,
  type LockedLoginErasureHook,
  type ShellAccountManager,
} from "../../../packages/runtime/src/index.ts";
import {
  HOUSEHOLD_JOIN_CONSENT_VERSION,
  type HumanInviteCommand,
  type HumanInviteRef,
} from "../../../../src/protocol/household-invitations.ts";
import {
  HumanInviteRefused,
  HumanInviteUnknown,
  type HumanInviteJoined,
  type HumanInvitePreview,
} from "../../../../src/cloud/human-invitation-transport.ts";

export interface DesktopAuthoritativeClaim {
  readonly loginId: string;
  readonly workspaceId: string | null;
  readonly viewGeneration: number;
}

export interface DesktopAuthStateSnapshot {
  readonly accounts: readonly ShellAccountRecord[];
  readonly activeAccount: ShellAccountRecord | null;
  readonly activeWorkspaceId: string | null;
  readonly viewGeneration: number;
}

export interface DesktopSanitizedIpcError {
  readonly code: string;
  readonly message: string;
  readonly status?: number;
  readonly detail?: string;
}

export type DesktopIpcResult<T = unknown> =
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly error: DesktopSanitizedIpcError };

export type DesktopRealtimeEvent =
  | {
      readonly subscriptionId: string;
      readonly loginId: string;
      readonly workspaceId: string;
      readonly viewGeneration: number;
      readonly kind: "subscribed";
    }
  | {
      readonly subscriptionId: string;
      readonly loginId: string;
      readonly workspaceId: string;
      readonly viewGeneration: number;
      readonly kind: "signal";
      readonly event: WorkspaceSignalEvent;
    }
  | {
      readonly subscriptionId: string;
      readonly loginId: string;
      readonly workspaceId: string;
      readonly viewGeneration: number;
      readonly kind: "disconnect";
      readonly reason: string;
    }
  | {
      readonly subscriptionId: string;
      readonly loginId: string;
      readonly workspaceId: string;
      readonly viewGeneration: number;
      readonly kind: "auth_expired";
      readonly reason: string;
    }
  | {
      readonly subscriptionId: "*";
      readonly loginId: string;
      readonly workspaceId: string;
      readonly viewGeneration: number;
      readonly kind: "system_resume";
      readonly reason: "system_resume";
    };

export interface DesktopSignOutIpcData extends DesktopAuthStateSnapshot {
  readonly signOutResult?: ShellSignOutResult;
}

export interface DesktopSignOutAllIpcData extends DesktopAuthStateSnapshot {
  readonly signOutAllResult?: {
    readonly allSignOutGen: number;
    readonly clearedLoginIds: readonly string[];
  };
}

export type DesktopLocalHostingState =
  | "running"
  | "stopped"
  | "stopped_by_owner"
  | "revoked"
  | "uninitialized"
  | "foreign_owner"
  | "ambiguous_state";

/** Hosting state of this Mac for the signed-in account. Carries no keys, tickets, paths or errors. */
export interface DesktopLocalHostingStatus {
  readonly state: DesktopLocalHostingState;
  readonly hostProfile: "embedded" | "hardened" | "external";
  /** False for another account's host, which is otherwise described by nothing but its state. */
  readonly ownedByThisAccount: boolean;
  readonly deviceId: string | null;
  readonly deviceGeneration: number | null;
  readonly pairingMode: "account_auto" | "manual_sas" | null;
  readonly pairingModeExplicit: boolean | null;
}

/**
 * Local owner actions. Desktop main accepts them only from the app's top frame, for the account
 * that owns this Mac's host, and checks both again when it commits.
 */
export interface DesktopLocalOwnerBridge {
  getLocalHostStatus(input: {
    readonly context: DesktopAuthoritativeClaim;
  }): Promise<DesktopIpcResult<{ readonly hosting?: DesktopLocalHostingStatus }>>;
  setLocalPairingMode(input: {
    readonly context: DesktopAuthoritativeClaim;
    readonly pairingMode: "account_auto" | "manual_sas";
  }): Promise<DesktopIpcResult<DesktopLocalHostingStatus>>;
  stopHostingOnThisMac(input: {
    readonly context: DesktopAuthoritativeClaim;
  }): Promise<DesktopIpcResult<DesktopLocalHostingStatus>>;
  resumeHostingOnThisMac(input: {
    readonly context: DesktopAuthoritativeClaim;
  }): Promise<DesktopIpcResult<DesktopLocalHostingStatus>>;
}

export interface DesktopShellBridge extends Partial<Omit<DesktopLocalOwnerBridge, "getLocalHostStatus">> {
  saveAttachment?(input: { fileId: string; versionN?: number | null; filename: string }): Promise<boolean>;
  getAuthState(): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  beginOAuthSignIn(input: {
    provider: ShellAuthProvider;
    purpose: ShellSignInPurpose;
    context?: DesktopAuthoritativeClaim;
  }): Promise<DesktopIpcResult<{ started: boolean; callbackMode: string }>>;
  completeManualOAuthCallback(input: {
    callbackUrl: string;
  }): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  switchAccount(input: {
    context: DesktopAuthoritativeClaim;
    targetLoginId: string;
  }): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  signOut(input: {
    context: DesktopAuthoritativeClaim;
    targetLoginId?: string;
  }): Promise<DesktopIpcResult<DesktopSignOutIpcData>>;
  signOutAll(input?: {
    context?: DesktopAuthoritativeClaim;
  }): Promise<DesktopIpcResult<DesktopSignOutAllIpcData>>;
  setActiveWorkspace(input: {
    context: DesktopAuthoritativeClaim;
    workspaceId: string | null;
  }): Promise<DesktopIpcResult<DesktopAuthStateSnapshot>>;
  getCapabilities(): Promise<DesktopIpcResult<EnvironmentCapabilities>>;
  read<T = Record<string, unknown>>(input: {
    context: DesktopAuthoritativeClaim;
    resource: string;
    workspaceId?: string;
    payload?: Readonly<Record<string, unknown>>;
  }): Promise<DesktopIpcResult<T>>;
  command<T = Record<string, unknown>>(input: {
    context: DesktopAuthoritativeClaim;
    commandId: string;
    workspaceId: string;
    scope?: "workspace" | "account";
    command: Readonly<Record<string, unknown>>;
  }): Promise<DesktopIpcResult<T>>;
  uploadStorage?(input: {
    context: DesktopAuthoritativeClaim;
    workspaceId: string;
    uploadPath: string;
    contentType: string;
    bytes: Uint8Array | ArrayBuffer;
  }): Promise<DesktopIpcResult<{ readonly ok: boolean; readonly status: number }>>;
  downloadStorage?(input: {
    context: DesktopAuthoritativeClaim;
    workspaceId: string;
    downloadPath: string;
    maxBytes?: number;
  }): Promise<DesktopIpcResult<{ readonly bytes: Uint8Array; readonly contentType: string }>>;
  subscribeWorkspaceSignals?(input: {
    context: DesktopAuthoritativeClaim;
    workspaceId: string;
  }): Promise<DesktopIpcResult<{ readonly subscriptionId: string }>>;
  unsubscribeWorkspaceSignals?(input: {
    subscriptionId: string;
  }): Promise<DesktopIpcResult<{ readonly unsubscribed: boolean }>>;
  onRealtimeEvent?(listener: (event: DesktopRealtimeEvent) => void): () => void;
  getDebugLog?(): Promise<DesktopIpcResult<DesktopDebugLogSnapshot>>;
  onCopyDebugLogRequested?(
    listener: (event: { readonly source: string; readonly requestedAt: string }) => void,
  ): () => void;
  onSetupLocalHostRequested?(
    listener: (event: { readonly source: string; readonly requestedAt: string }) => void,
  ): () => void;
  onStateChanged(listener: (snapshot: DesktopAuthStateSnapshot) => void): () => void;
}

export interface DesktopAuthController {
  readonly waitForPendingSync: () => Promise<void>;
  readonly beginOAuthSignIn: (input: {
    readonly provider: ShellAuthProvider;
    readonly purpose: ShellSignInPurpose;
  }) => Promise<{ readonly callbackMode: string }>;
  readonly completeManualCallback: (callbackUrl: string) => Promise<void>;
}

export class DesktopBridgeTransportError extends Error {
  readonly code: string;
  readonly status?: number;
  readonly detail: string | null;

  constructor(
    code: string,
    message: string,
    options?: { readonly status?: number; readonly detail?: string | null },
  ) {
    super(message);
    this.name =
      code === "auth_expired"
        ? "CloudAuthExpiredError"
        : code === "request_timeout"
          ? "CloudRequestTimeoutError"
          : "DesktopIpcTransportError";
    this.code = code;
    if (typeof options?.status === "number" && Number.isSafeInteger(options.status)) {
      this.status = options.status;
    }
    this.detail =
      typeof options?.detail === "string" && options.detail.trim().length > 0
        ? options.detail.trim()
        : null;
  }
}

const EMPTY_DESKTOP_SNAPSHOT: DesktopAuthStateSnapshot = Object.freeze({
  accounts: Object.freeze([]),
  activeAccount: null,
  activeWorkspaceId: null,
  viewGeneration: 0,
});

const DEFAULT_DESKTOP_CAPABILITIES: EnvironmentCapabilities = Object.freeze({
  supportsCloudWorkspaces: true,
  supportsRealtimeSignals: true,
  supportsLocalWorktrees: false,
  supportsInlineDiffs: false,
  supportsTerminal: false,
  supportsAcpProviders: false,
});

function fnv1aHex(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

function unwrapIpc<T>(res: DesktopIpcResult<T>, fallbackMessage: string): T {
  if (!res.ok) {
    throw new DesktopBridgeTransportError(res.error.code, res.error.message || fallbackMessage, {
      status: res.error.status,
      detail: res.error.detail,
    });
  }
  return res.data;
}

export function detectDesktopShellBridge(
  win: unknown = typeof window !== "undefined" ? window : undefined,
): DesktopShellBridge | null {
  if (!win || typeof win !== "object") return null;
  const candidate = (win as { commonswarmDesktop?: unknown }).commonswarmDesktop;
  if (!candidate || typeof candidate !== "object") return null;
  const obj = candidate as Partial<DesktopShellBridge>;
  if (
    typeof obj.getAuthState !== "function" ||
    typeof obj.beginOAuthSignIn !== "function" ||
    typeof obj.completeManualOAuthCallback !== "function" ||
    typeof obj.switchAccount !== "function" ||
    typeof obj.signOut !== "function" ||
    typeof obj.signOutAll !== "function" ||
    typeof obj.setActiveWorkspace !== "function" ||
    typeof obj.getCapabilities !== "function" ||
    typeof obj.read !== "function" ||
    typeof obj.command !== "function" ||
    typeof obj.onStateChanged !== "function"
  ) {
    return null;
  }
  return obj as DesktopShellBridge;
}

/**
 * Renderer-side adapter presenting main-owned `DesktopHost` auth state through the
 * `ShellAccountManager` surface expected by `WorkspaceController` and shell views.
 * Never holds or exposes bearer tokens.
 */
export class DesktopAccountManagerAdapter implements DraftOwnershipCoordinator {
  readonly originHash: string;
  readonly sharedPersistenceAvailable = false;

  private readonly bridge: DesktopShellBridge;
  private readonly locks = createInProcessLockPort();
  private snapshot: DesktopAuthStateSnapshot = EMPTY_DESKTOP_SNAPSHOT;
  private allSignOutGeneration = 0;
  private readonly listeners = new Set<() => void>();
  private readonly lockedErasureHooks = new Set<LockedLoginErasureHook>();
  private readonly unsubscribeBridge: () => void;
  private pendingSync: Promise<void> = Promise.resolve();
  private pendingWorkspaceOps = 0;
  private destroyed = false;

  constructor(options: { readonly bridge: DesktopShellBridge; readonly apiUrl: string }) {
    this.bridge = options.bridge;
    this.originHash = `desktop-${fnv1aHex(`app://commonswarm|${options.apiUrl}`)}`;
    this.unsubscribeBridge = this.bridge.onStateChanged((next) => {
      if (this.destroyed) return;
      if (
        this.pendingWorkspaceOps > 0 &&
        next.activeAccount?.loginId === this.snapshot.activeAccount?.loginId &&
        next.viewGeneration < this.snapshot.viewGeneration
      ) {
        return;
      }
      this.applySnapshot(next);
    });
  }

  private emit(): void {
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // isolate subscriber errors
      }
    }
  }

  private runLockedErasureHooks(loginIds: readonly string[], options: { readonly all: boolean }): void {
    for (const hook of this.lockedErasureHooks) {
      try {
        hook(loginIds, options);
      } catch {
        // isolate non-auth cleanup errors so sign-out erasure always completes
      }
    }
  }

  private applySnapshot(
    next: DesktopAuthStateSnapshot,
    options?: { readonly all?: boolean; readonly allSignOutGen?: number },
  ): void {
    const prev = this.snapshot;
    const nextLoginIds = new Set(next.accounts.map((acc) => acc.loginId));
    const removedLoginIds = prev.accounts
      .map((acc) => acc.loginId)
      .filter((loginId) => !nextLoginIds.has(loginId));

    this.snapshot = Object.freeze({
      accounts: Object.freeze([...next.accounts]),
      activeAccount: next.activeAccount,
      activeWorkspaceId: next.activeWorkspaceId,
      viewGeneration: next.viewGeneration,
    });

    const isAllSignOut = Boolean(options?.all);
    if (typeof options?.allSignOutGen === "number") {
      this.allSignOutGeneration = Math.max(this.allSignOutGeneration, options.allSignOutGen);
    } else if (isAllSignOut) {
      this.allSignOutGeneration += 1;
    }
    if (removedLoginIds.length > 0 || isAllSignOut) {
      this.runLockedErasureHooks(removedLoginIds, { all: isAllSignOut });
    }

    if (
      prev.viewGeneration !== this.snapshot.viewGeneration ||
      prev.activeWorkspaceId !== this.snapshot.activeWorkspaceId ||
      prev.activeAccount?.loginId !== this.snapshot.activeAccount?.loginId ||
      prev.accounts.length !== this.snapshot.accounts.length
    ) {
      this.emit();
    }
  }

  private currentClaim(): DesktopAuthoritativeClaim {
    const active = this.snapshot.activeAccount;
    if (!active) {
      throw new DesktopBridgeTransportError("unauthenticated", "No active signed-in account.");
    }
    return {
      loginId: active.loginId,
      workspaceId: this.snapshot.activeWorkspaceId,
      viewGeneration: this.snapshot.viewGeneration,
    };
  }

  async restorePersistedAccount(): Promise<ShellAccountRecord | null> {
    const state = unwrapIpc(await this.bridge.getAuthState(), "Could not read desktop sign-in state.");
    this.applySnapshot(state);
    return this.snapshot.activeAccount;
  }

  async waitForPendingSync(): Promise<void> {
    await this.pendingSync;
  }

  getAccounts(): readonly ShellAccountRecord[] {
    return this.snapshot.accounts;
  }

  getActiveAccount(): ShellAccountRecord | null {
    return this.snapshot.activeAccount;
  }

  getActiveWorkspaceId(): string | null {
    return this.snapshot.activeWorkspaceId;
  }

  getViewGeneration(): number {
    return this.snapshot.viewGeneration;
  }

  getAllSignOutGeneration(): number {
    return this.allSignOutGeneration;
  }

  hasDurableOwnership(loginId: string): boolean {
    if (this.destroyed || !loginId) return false;
    return this.snapshot.accounts.some((account) => account.loginId === loginId);
  }

  async withOwnedLoginLock<T>(loginId: string, fn: (owned: boolean) => T): Promise<T> {
    if (this.destroyed || !loginId) {
      return fn(false);
    }
    return this.locks.request(`desktop:registry:${this.originHash}`, async () => {
      if (this.destroyed) return fn(false);
      return this.locks.request(`desktop:slot:${this.originHash}:${loginId}`, async () =>
        fn(this.hasDurableOwnership(loginId)),
      );
    });
  }

  onLockedLoginErasure(hook: LockedLoginErasureHook): () => void {
    this.lockedErasureHooks.add(hook);
    return () => {
      this.lockedErasureHooks.delete(hook);
    };
  }

  pinContext(): PinnedAccountContext | null {
    const active = this.snapshot.activeAccount;
    if (!active) return null;
    const pinnedLoginId = active.loginId;
    const pinnedWorkspaceId = this.snapshot.activeWorkspaceId;
    const pinnedViewGen = this.snapshot.viewGeneration;
    return Object.freeze({
      userId: active.userId,
      loginId: pinnedLoginId,
      workspaceId: pinnedWorkspaceId,
      viewGeneration: pinnedViewGen,
      isCurrent: (expectedWorkspaceId?: string | null): boolean => {
        if (this.destroyed) return false;
        const current = this.snapshot.activeAccount;
        if (!current || current.loginId !== pinnedLoginId) return false;
        if (this.snapshot.viewGeneration !== pinnedViewGen) return false;
        if (expectedWorkspaceId !== undefined) {
          return this.snapshot.activeWorkspaceId === expectedWorkspaceId;
        }
        return this.snapshot.activeWorkspaceId === pinnedWorkspaceId;
      },
    });
  }

  onChange(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  setActiveWorkspace(workspaceId: string | null): void {
    if (this.destroyed) return;
    const active = this.snapshot.activeAccount;
    if (!active) return;
    if (this.snapshot.activeWorkspaceId === workspaceId) return;

    const prevContext = this.currentClaim();
    const optimisticNext: DesktopAuthStateSnapshot = Object.freeze({
      accounts: this.snapshot.accounts,
      activeAccount: active,
      activeWorkspaceId: workspaceId,
      viewGeneration: prevContext.viewGeneration + 1,
    });
    this.applySnapshot(optimisticNext);

    this.pendingWorkspaceOps += 1;
    this.pendingSync = this.pendingSync
      .then(async () => {
        if (this.destroyed) return;
        const res = await this.bridge.setActiveWorkspace({
          context: prevContext,
          workspaceId,
        });
        if (this.destroyed) return;
        if (res.ok) {
          if (this.pendingWorkspaceOps === 1) {
            this.applySnapshot(res.data);
          }
        } else {
          const latest = await this.bridge.getAuthState().catch(() => null);
          if (latest?.ok && !this.destroyed) {
            this.applySnapshot(latest.data);
          }
        }
      })
      .finally(() => {
        this.pendingWorkspaceOps = Math.max(0, this.pendingWorkspaceOps - 1);
      });
  }

  async switchAccount(targetLoginId: string): Promise<ShellAccountRecord> {
    await this.waitForPendingSync();
    const claim = this.currentClaim();
    const next = unwrapIpc(
      await this.bridge.switchAccount({ context: claim, targetLoginId }),
      "Could not switch desktop account.",
    );
    this.applySnapshot(next);
    if (!next.activeAccount) {
      throw new DesktopBridgeTransportError("unauthenticated", "Account switch resulted in no active account.");
    }
    return next.activeAccount;
  }

  async signOut(
    targetLoginId?: string,
    options?: { readonly expectedContext?: PinnedAccountContext },
  ): Promise<ShellSignOutResult> {
    await this.waitForPendingSync();
    if (options?.expectedContext && !options.expectedContext.isCurrent(options.expectedContext.workspaceId)) {
      throw new DesktopBridgeTransportError("stale_context", "Account or view context changed before signing out.");
    }
    const claim = this.currentClaim();
    const resolvedLoginId = targetLoginId ?? claim.loginId;
    const next = unwrapIpc(
      await this.bridge.signOut({
        context: claim,
        ...(targetLoginId ? { targetLoginId } : {}),
      }),
      "Could not sign out desktop account.",
    );
    this.applySnapshot(next);
    const actual = next.signOutResult;
    if (actual) {
      return {
        loginId: actual.loginId,
        scope: actual.scope,
        localCleared: actual.localCleared === true,
        remoteRevoked: actual.remoteRevoked === true,
        nextActiveLoginId: actual.nextActiveLoginId ?? null,
      };
    }
    return {
      loginId: resolvedLoginId,
      scope: "local",
      localCleared: true,
      remoteRevoked: false,
      nextActiveLoginId: next.activeAccount?.loginId ?? null,
    };
  }

  async signOutAll(
    options?: { readonly expectedContext?: PinnedAccountContext },
  ): Promise<{ allSignOutGen: number; clearedLoginIds: string[] }> {
    await this.waitForPendingSync();
    if (options?.expectedContext && !options.expectedContext.isCurrent(options.expectedContext.workspaceId)) {
      throw new DesktopBridgeTransportError("stale_context", "Account or view context changed before signing out all accounts.");
    }
    const fallbackClearedLoginIds = this.snapshot.accounts.map((a) => a.loginId).sort();
    const claim = this.snapshot.activeAccount ? this.currentClaim() : undefined;
    const next = unwrapIpc(
      await this.bridge.signOutAll(claim ? { context: claim } : undefined),
      "Could not sign out all desktop accounts.",
    );
    const actual = next.signOutAllResult;
    this.applySnapshot(next, {
      all: true,
      ...(actual && typeof actual.allSignOutGen === "number" ? { allSignOutGen: actual.allSignOutGen } : {}),
    });
    return {
      allSignOutGen: actual ? actual.allSignOutGen : this.allSignOutGeneration,
      clearedLoginIds: actual ? [...actual.clearedLoginIds] : fallbackClearedLoginIds,
    };
  }

  async getValidAccessToken(): Promise<never> {
    throw new DesktopBridgeTransportError(
      "forbidden_renderer_token",
      "Desktop renderer never holds access tokens; use DesktopHost IPC.",
    );
  }

  beginOAuthSignIn(): never {
    throw new DesktopBridgeTransportError(
      "desktop_oauth_required",
      "Use DesktopHost external-browser OAuth IPC in Electron Desktop.",
    );
  }

  async completeOAuthCallback(): Promise<never> {
    throw new DesktopBridgeTransportError(
      "desktop_oauth_required",
      "Complete OAuth callbacks through DesktopHost main process.",
    );
  }

  createDesktopAuthController(): DesktopAuthController {
    return Object.freeze({
      waitForPendingSync: () => this.waitForPendingSync(),
      beginOAuthSignIn: async (input: {
        readonly provider: ShellAuthProvider;
        readonly purpose: ShellSignInPurpose;
      }): Promise<{ readonly callbackMode: string }> => {
        const context = input.purpose === "verify-account" ? this.currentClaim() : null;
        await this.waitForPendingSync();
        const res = unwrapIpc(
          await this.bridge.beginOAuthSignIn({
            provider: input.provider,
            purpose: input.purpose,
            ...(context ? { context } : {}),
          }),
          "Could not start external browser sign-in.",
        );
        return { callbackMode: res.callbackMode };
      },
      completeManualCallback: async (callbackUrl: string): Promise<void> => {
        await this.waitForPendingSync();
        const next = unwrapIpc(
          await this.bridge.completeManualOAuthCallback({ callbackUrl }),
          "Could not complete sign-in from that callback URL.",
        );
        this.applySnapshot(next);
      },
    });
  }

  destroy(): void {
    this.destroyed = true;
    this.unsubscribeBridge();
    this.listeners.clear();
    this.lockedErasureHooks.clear();
  }

  /** View this adapter as the ShellAccountManager interface expected by shared runtime classes. */
  asShellAccountManager(): ShellAccountManager {
    return this as unknown as ShellAccountManager;
  }
}

/**
 * Pure renderer `EnvironmentTransportPort` backed by `window.commonswarmDesktop`,
 * synchronizing every IPC call behind any queued optimistic `setActiveWorkspace` commit.
 */
export function createSyncedDesktopTransport(
  bridge: DesktopShellBridge,
  accounts: DesktopAccountManagerAdapter,
): EnvironmentTransportPort {
  let capabilities: EnvironmentCapabilities = DEFAULT_DESKTOP_CAPABILITIES;
  const ensureSynced = async (pinned: PinnedAccountContext): Promise<DesktopAuthoritativeClaim> => {
    await accounts.waitForPendingSync();
    if (!pinned.isCurrent()) {
      throw new DesktopBridgeTransportError("stale_context", "Pinned desktop context is no longer current.");
    }
    return {
      loginId: pinned.loginId,
      workspaceId: pinned.workspaceId,
      viewGeneration: pinned.viewGeneration,
    };
  };

  return {
    getCapabilities(): EnvironmentCapabilities {
      return capabilities;
    },
    async connect(pinned: PinnedAccountContext): Promise<void> {
      await ensureSynced(pinned);
      const res = await bridge.getCapabilities();
      if (!res.ok) {
        const err = new DesktopBridgeTransportError(res.error.code, res.error.message, {
          status: res.error.status,
          detail: res.error.detail,
        });
        recordRendererError("transport", "connect", err);
        throw err;
      }
      capabilities = res.data;
    },
    async disconnect(): Promise<void> {},
    async read<T = Record<string, unknown>>(
      pinned: PinnedAccountContext,
      request: TransportReadRequest,
    ): Promise<T> {
      const context = await ensureSynced(pinned);
      const res = await bridge.read<T>({
        context,
        resource: request.resource,
        ...(request.workspaceId ? { workspaceId: request.workspaceId } : {}),
        ...(request.payload ? { payload: request.payload } : {}),
      });
      if (!res.ok) {
        const err = new DesktopBridgeTransportError(res.error.code, res.error.message, {
          status: res.error.status,
          detail: res.error.detail,
        });
        const action = ALLOWED_DIAGNOSTIC_READ_RESOURCES.has(request.resource)
          ? `read:${request.resource}`
          : "read";
        recordRendererError("transport", action, err);
        throw err;
      }
      return res.data;
    },
    async command<T = Record<string, unknown>>(
      pinned: PinnedAccountContext,
      request: TransportCommandRequest,
    ): Promise<T> {
      const context = await ensureSynced(pinned);
      const res = await bridge.command<T>({
        context,
        commandId: request.commandId,
        workspaceId: request.workspaceId,
        ...(request.scope ? { scope: request.scope } : {}),
        command: request.command,
      });
      if (!res.ok) {
        const err = new DesktopBridgeTransportError(res.error.code, res.error.message, {
          status: res.error.status,
          detail: res.error.detail,
        });
        const kind = typeof request.command.kind === "string" ? request.command.kind : "";
        const action = ALLOWED_DIAGNOSTIC_COMMAND_KINDS.has(kind) ? `command:${kind}` : "command";
        recordRendererError("transport", action, err);
        throw err;
      }
      return res.data;
    },
    async uploadStorageBytes(
      pinned: PinnedAccountContext,
      request: TransportStorageUploadRequest,
    ): Promise<{ readonly ok: boolean; readonly status: number }> {
      if (typeof bridge.uploadStorage !== "function") {
        const err = new DesktopBridgeTransportError(
          "unsupported_transport",
          "This Desktop bridge does not support file uploads.",
          { status: 501 },
        );
        recordRendererError("storage", "upload_storage", err);
        throw err;
      }
      if (request.body.size > CHAT_ATTACHMENT_MAX_BYTES) {
        const err = new DesktopBridgeTransportError(
          "file_too_large",
          "Attachment exceeds maximum allowed size (25 MB).",
          { status: 413 },
        );
        recordRendererError("storage", "upload_storage", err);
        throw err;
      }
      try {
        resolveSafeStorageUrl("https://storage.local", request.uploadPath);
      } catch {
        const err = new DesktopBridgeTransportError(
          "unsafe_storage_path",
          "CommonSwarm did not return a safe upload path.",
          { status: 502 },
        );
        recordRendererError("storage", "upload_storage", err);
        throw err;
      }
      const context = await ensureSynced(pinned);
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new DesktopBridgeTransportError("stale_context", "Pinned desktop context is no longer current.", {
          status: 409,
        });
      }
      const bytes = new Uint8Array(await request.body.arrayBuffer());
      if (bytes.byteLength > CHAT_ATTACHMENT_MAX_BYTES) {
        const err = new DesktopBridgeTransportError(
          "file_too_large",
          "Attachment exceeds maximum allowed size (25 MB).",
          { status: 413 },
        );
        recordRendererError("storage", "upload_storage", err);
        throw err;
      }
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new DesktopBridgeTransportError("stale_context", "Pinned desktop context changed before upload.", {
          status: 409,
        });
      }
      const res = await bridge.uploadStorage({
        context,
        workspaceId: request.workspaceId,
        uploadPath: request.uploadPath,
        contentType: request.contentType,
        bytes,
      });
      if (!res.ok) {
        const err = new DesktopBridgeTransportError(res.error.code, res.error.message, {
          status: res.error.status,
          detail: res.error.detail,
        });
        recordRendererError("storage", "upload_storage", err);
        throw err;
      }
      return { ok: Boolean(res.data.ok), status: Number(res.data.status) };
    },
    async downloadStorageBytes(
      pinned: PinnedAccountContext,
      request: TransportStorageDownloadRequest,
    ): Promise<Blob> {
      if (typeof bridge.downloadStorage !== "function") {
        const err = new DesktopBridgeTransportError(
          "unsupported_transport",
          "This Desktop bridge does not support file downloads.",
          { status: 501 },
        );
        recordRendererError("storage", "download_storage", err);
        throw err;
      }
      try {
        resolveSafeStorageUrl("https://storage.local", request.downloadPath);
      } catch {
        const err = new DesktopBridgeTransportError(
          "unsafe_storage_path",
          "CommonSwarm did not return a safe download path.",
          { status: 502 },
        );
        recordRendererError("storage", "download_storage", err);
        throw err;
      }
      const maxBytes =
        typeof request.maxBytes === "number" && Number.isSafeInteger(request.maxBytes) && request.maxBytes > 0
          ? Math.min(request.maxBytes, CHAT_ATTACHMENT_MAX_BYTES)
          : CHAT_ATTACHMENT_MAX_BYTES;
      const context = await ensureSynced(pinned);
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new DesktopBridgeTransportError("stale_context", "Pinned desktop context is no longer current.", {
          status: 409,
        });
      }
      const res = await bridge.downloadStorage({
        context,
        workspaceId: request.workspaceId,
        downloadPath: request.downloadPath,
        maxBytes,
      });
      if (!res.ok) {
        const err = new DesktopBridgeTransportError(res.error.code, res.error.message, {
          status: res.error.status,
          detail: res.error.detail,
        });
        recordRendererError("storage", "download_storage", err);
        throw err;
      }
      const raw = res.data.bytes;
      const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw as ArrayBuffer);
      if (bytes.byteLength > maxBytes) {
        const err = new DesktopBridgeTransportError(
          "file_too_large",
          "Attachment exceeds maximum allowed size.",
          { status: 413 },
        );
        recordRendererError("storage", "download_storage", err);
        throw err;
      }
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      return new Blob([copy], { type: res.data.contentType || "" });
    },
    async subscribeWorkspaceSignals(
      pinned: PinnedAccountContext,
      workspaceId: string,
      handlers: {
        readonly signal?: AbortSignal;
        onSubscribed?(): void;
        onSignal(event: WorkspaceSignalEvent): void;
        onDisconnect(reason: string): void;
        onAuthExpired(reason: string): void;
      },
    ): Promise<SubscriptionHandle> {
      if (
        typeof bridge.subscribeWorkspaceSignals !== "function" ||
        typeof bridge.onRealtimeEvent !== "function"
      ) {
        return { unsubscribe() {} };
      }
      if (handlers.signal?.aborted || !pinned.isCurrent(workspaceId)) {
        throw new DesktopBridgeTransportError("stale_context", "Pinned desktop context is no longer current.", {
          status: 409,
        });
      }
      const context = await ensureSynced(pinned);
      if (handlers.signal?.aborted || !pinned.isCurrent(workspaceId)) {
        throw new DesktopBridgeTransportError("stale_context", "Pinned desktop context is no longer current.", {
          status: 409,
        });
      }

      const MAX_PENDING_EVENTS = 64;
      let active = true;
      let subscriptionId: string | null = null;
      const pending: DesktopRealtimeEvent[] = [];
      let detachListener: (() => void) | null = null;

      const cleanup = (notifyMain: boolean): void => {
        if (!active) return;
        active = false;
        pending.length = 0;
        try {
          detachListener?.();
        } catch {
          // Best-effort listener cleanup.
        }
        detachListener = null;
        if (notifyMain && subscriptionId && typeof bridge.unsubscribeWorkspaceSignals === "function") {
          const subId = subscriptionId;
          void bridge.unsubscribeWorkspaceSignals({ subscriptionId: subId }).catch(() => {});
        }
      };

      const matchesScope = (ev: DesktopRealtimeEvent): boolean =>
        ev.loginId === pinned.loginId &&
        ev.workspaceId === workspaceId &&
        ev.viewGeneration === pinned.viewGeneration;

      const deliver = (ev: DesktopRealtimeEvent): void => {
        if (!active) return;
        if (!pinned.isCurrent(workspaceId)) {
          cleanup(true);
          return;
        }
        if (!matchesScope(ev) || ev.subscriptionId !== subscriptionId) return;
        if (ev.kind === "subscribed") {
          handlers.onSubscribed?.();
          return;
        }
        if (ev.kind === "signal") {
          if (ev.event.workspaceId === workspaceId) {
            handlers.onSignal(ev.event);
          }
          return;
        }
        if (ev.kind === "disconnect") {
          cleanup(false);
          handlers.onDisconnect(ev.reason);
          return;
        }
        if (ev.kind === "auth_expired") {
          cleanup(false);
          handlers.onAuthExpired(ev.reason);
        }
      };

      detachListener = bridge.onRealtimeEvent((ev) => {
        if (!active) return;
        if (subscriptionId === null) {
          if (
            ev.subscriptionId !== "*" &&
            matchesScope(ev) &&
            pinned.isCurrent(workspaceId) &&
            pending.length < MAX_PENDING_EVENTS
          ) {
            pending.push(ev);
          }
          return;
        }
        deliver(ev);
      });

      let res: DesktopIpcResult<{ readonly subscriptionId: string }>;
      try {
        res = await bridge.subscribeWorkspaceSignals({ context, workspaceId });
      } catch (error) {
        cleanup(false);
        throw error;
      }

      if (!res.ok) {
        cleanup(false);
        const err = new DesktopBridgeTransportError(res.error.code, res.error.message, {
          status: res.error.status,
          detail: res.error.detail,
        });
        recordRendererError("transport", "realtime_subscribe", err);
        throw err;
      }

      const assignedSubId = res.data.subscriptionId;
      if (!active || handlers.signal?.aborted || !pinned.isCurrent(workspaceId)) {
        cleanup(false);
        if (typeof bridge.unsubscribeWorkspaceSignals === "function") {
          void bridge.unsubscribeWorkspaceSignals({ subscriptionId: assignedSubId }).catch(() => {});
        }
        throw new DesktopBridgeTransportError("stale_context", "Pinned desktop context changed while subscribing.", {
          status: 409,
        });
      }

      subscriptionId = assignedSubId;
      const buffered = pending.splice(0, pending.length);
      for (const ev of buffered) {
        if (!active) break;
        deliver(ev);
      }

      return {
        unsubscribe() {
          cleanup(true);
        },
      };
    },
  };
}

/**
 * Main-process-backed `InvitationApi` for Electron Desktop so invitation inbox, preview,
 * accept, and decline work with zero bearer tokens in the renderer.
 */
export function desktopInvitationApi(options: {
  readonly bridge: DesktopShellBridge;
  readonly accounts: DesktopAccountManagerAdapter;
  readonly account: InvitationAccount;
  readonly uuid: () => string;
  readonly onSessionExpired?: () => void;
}): InvitationApi {
  const { bridge, accounts, account, uuid, onSessionExpired } = options;

  const pinAccountContext = async (): Promise<PinnedAccountContext> => {
    await accounts.waitForPendingSync();
    const pinned = accounts.pinContext();
    if (!pinned || pinned.userId !== account.userId || pinned.loginId !== account.loginId) {
      throw new Error("Your active account changed. Review the invitation again as the account you want to use.");
    }
    return pinned;
  };

  const toClaim = (pinned: PinnedAccountContext): DesktopAuthoritativeClaim => ({
    loginId: pinned.loginId,
    workspaceId: pinned.workspaceId,
    viewGeneration: pinned.viewGeneration,
  });

  const throwIpcError = (err: DesktopSanitizedIpcError, pinned: PinnedAccountContext): never => {
    if (err.code === "auth_expired" || err.code === "unauthenticated") {
      if (pinned.isCurrent()) onSessionExpired?.();
      const authErr = new Error("CommonSwarm could not check your sign-in.");
      authErr.name = "AuthRecoveryRequired";
      throw authErr;
    }
    throw new HumanInviteRefused(err.message || err.code || "request_refused");
  };

  const sendCommand = async (
    commandId: string,
    command: HumanInviteCommand,
  ): Promise<Record<string, unknown>> => {
    const pinned = await pinAccountContext();
    const res = await bridge.command<Record<string, unknown>>({
      context: toClaim(pinned),
      commandId,
      workspaceId: "account",
      scope: "account",
      command: command as unknown as Readonly<Record<string, unknown>>,
    });
    if (!pinned.isCurrent()) {
      throw new Error("This was not sent: the signed-in session changed first. Try again.");
    }
    if (!res.ok) {
      return throwIpcError(res.error, pinned);
    }
    const body = res.data;
    const expected =
      command.action === "preview"
        ? ["preview", "joined"]
        : command.action === "decline"
          ? ["declined"]
          : ["joined"];
    if (!expected.includes(String(body.status))) {
      throw new HumanInviteUnknown();
    }
    return body;
  };

  return {
    preview: async (invitation: HumanInviteRef) =>
      (await sendCommand(`inv-preview-${uuid()}`, {
        kind: "household_invitation",
        action: "preview",
        invitation,
      })) as unknown as HumanInvitePreview | HumanInviteJoined,
    prepareAcceptance(invitation: HumanInviteRef, preview: HumanInvitePreview, contentRole: "reader" | "editor") {
      if (preview.consent_version !== HOUSEHOLD_JOIN_CONSENT_VERSION) {
        throw new HumanInviteRefused("consent_version_changed");
      }
      const requestId = `inv-accept-${uuid()}`;
      const command: HumanInviteCommand = {
        kind: "household_invitation",
        action: "accept",
        invitation,
        consent_version: preview.consent_version,
        preview_digest: preview.preview_digest,
        content_role: contentRole,
      };
      let receipt: Record<string, unknown> | null = null;
      return {
        requestId,
        send: async () => receipt ?? (receipt = await sendCommand(requestId, command)),
      };
    },
    async inbox() {
      const pinned = await pinAccountContext();
      const res = await bridge.read<{ invitations?: unknown }>({
        context: toClaim(pinned),
        resource: "human_invitations",
      });
      if (!pinned.isCurrent()) {
        throw new Error("This was not sent: the signed-in session changed first. Try again.");
      }
      if (!res.ok) {
        return throwIpcError(res.error, pinned);
      }
      if (!Array.isArray(res.data.invitations)) {
        throw new HumanInviteUnknown();
      }
      return res.data.invitations as {
        invitation_id: string;
        workspace_name: string;
        inviter_display_name: string;
        expires_at: string;
      }[];
    },
    prepareDecline(invitationId: string) {
      const requestId = `inv-decline-${uuid()}`;
      const command: HumanInviteCommand = {
        kind: "household_invitation",
        action: "decline",
        invitation: { source: "delegated", invitation_id: invitationId },
      };
      let receipt: Record<string, unknown> | null = null;
      return {
        requestId,
        send: async () => receipt ?? (receipt = await sendCommand(requestId, command)),
      };
    },
  };
}
