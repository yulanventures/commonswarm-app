/**
 * Main mobile shell host for CommonSwarm Mobile (Expo iOS / Android, Milestone A3).
 *
 * Security & parity invariants (blueprint §3.2, §4, §7, §8):
 * - Credentials stored strictly in OS Keychain / Android Keystore via
 *   `MobileSecureCredentialStore` (`AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY`), failing
 *   closed if keystore is unavailable (zero plaintext AsyncStorage/SQLite fallback).
 * - OAuth uses `ASWebAuthenticationSession` (iOS) / Custom Tabs (Android) via
 *   `MobileWebBrowserPort` (never embedded WebView), preferring claimed HTTPS
 *   Universal Links / App Links (`https://commonswarm.com/auth/callback`) over
 *   `commonswarm://auth/callback`, bound to a single outstanding expiring S256 PKCE attempt.
 * - Deep links strictly allowlist `/auth/callback`, `/invite`, and `/app`, rejecting
 *   untrusted origins, disallowed schemes, traversal, and secret query/fragment parameters.
 * - Account/workspace transitions tear down active Realtime subscriptions & in-flight
 *   fetches, clear volatile memory caches synchronously, and revalidate `PinnedAccountContext`
 *   BOTH after teardown AND at the actual storage-locked mutation (`expectedContext`).
 * - Sign-out / sign-out-all revoke local sessions, wipe SecureStore entries, and clear
 *   image/HTTP caches ONLY after fenced sign-out succeeds.
 * - Opaque-wake push payloads never surface unverified push text; they trigger
 *   `PinnedAccountContext`-fenced cloud reads directly from `api.commonswarm.com`.
 * - Full Phase A parity across all 7 surfaces via shared `WorkspaceController` (explicitly
 *   closing legacy Swift F-06/F-05 Waiting/Todo decode & approval-gate gaps).
 */
import {
  validatePublicShellConfig,
  type EnvironmentTransportPort,
  type ExclusiveLockPort,
  type GoTrueAuthPort,
  type KeyValueStoragePort,
  type PinnedAccountContext,
  type PublicShellConfig,
  type ShellAccountRecord,
  type ShellAuthProvider,
  type ShellSignInPurpose,
  type ValidatePublicShellConfigOptions,
} from "../../../packages/contracts/src/index.ts";
import {
  CloudTransportAdapter,
  DirectGoTrueAuth,
} from "../../../packages/cloud-transport/src/index.ts";
import {
  ShellAccountManager,
  ShellAuthError,
  ShellConnectionManager,
  WorkspaceController,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
} from "../../../packages/runtime/src/index.ts";
import {
  MOBILE_CLAIMED_HTTPS_CALLBACK_URL,
  MOBILE_CUSTOM_CALLBACK_URL,
  MOBILE_CUSTOM_SCHEME,
  MOBILE_UNIVERSAL_LINK_ORIGIN,
  type MobileSurfaceId,
} from "./constants.ts";
import {
  parseMobileDeepLink,
  type ParsedMobileDeepLink,
} from "./deep-links.ts";
import {
  classifyMobileFilePreview,
  type MobileFilePreviewDecision,
  type MobileFilePreviewInput,
} from "./file-preview.ts";
import {
  resolveMobileCallbackUrl,
  validateMobileAuthorizeUrl,
  type MobileWebBrowserPort,
} from "./mobile-auth.ts";
import {
  parseOpaqueWakePayload,
  type OpaqueWakeSignal,
} from "./push-wake.ts";
import {
  MobilePrefsStore,
  MobileSecureCredentialStore,
  type MobileSecureStorePort,
} from "./secure-storage.ts";
import {
  MobileLocalVaultV2StorageAdapter,
  type MobileNativeVaultKeyHandlePort,
  type MobileVaultPersistencePort,
} from "./vault-v2.ts";
import {
  SecureStoreControlKeyStore,
  enrollMobileOwnerControlKey,
  type NativeKeyHandleProvider,
} from "./secure-control-key-store.ts";
import {
  MobileAgentDmManager,
  createProductionMobileBindingResolver,
  type MobileAgentBindingResolver,
} from "./mobile-agent-dm-manager.ts";
import {
  fetchOwnerControlKeysResult,
  fetchOwnerHostDirectoryResult,
  pinHostDeviceIdentity,
  registerClientControlKey,
  resolveControlKeyScope,
  revokeClientControlKey,
  unpinHostDeviceIdentity,
  type HostDeviceDescriptor,
  type OwnerControlKeyMetadata,
  type OwnerControlKeysFetchResult,
  type OwnerHostDirectoryFetchResult,
  type PinnedHostIdentity,
  type RegisterClientControlKeyResult,
  type RelayWebSocketFactory,
  type RevokeClientControlKeyResult,
  type SessionCryptoProvider,
} from "../../../packages/session-client/src/index.ts";

export interface MobileAuthStateSnapshot {
  readonly accounts: readonly ShellAccountRecord[];
  readonly activeAccount: ShellAccountRecord | null;
  readonly activeWorkspaceId: string | null;
  readonly viewGeneration: number;
}

export type MobileExpectedAccountContext =
  | PinnedAccountContext
  | {
      readonly loginId: string;
      readonly workspaceId?: string | null;
      readonly viewGeneration?: number;
    };

export interface MobileHostVaultV2Options {
  readonly enabled: boolean;
  readonly persistence: MobileVaultPersistencePort;
  readonly nativeKeyHandle?: MobileNativeVaultKeyHandlePort | null;
  readonly provisionedUnlockKey?: Uint8Array | null;
  readonly provisionedHandleId?: string;
  readonly vaultId?: string;
  readonly migrateLegacyV1Keys?: readonly string[];
}

export interface MobileHostVaultV2Status {
  readonly enabled: boolean;
  readonly locked: boolean;
  readonly migratedFromV1: boolean;
  readonly activeKeyVersion: string | null;
}

export interface MobileHostOptions {
  readonly config: { apiUrl?: unknown; anonKey?: unknown; mcpOrigin?: unknown };
  readonly configOptions?: ValidatePublicShellConfigOptions;
  readonly secureStore: MobileSecureStorePort;
  readonly vaultV2?: MobileHostVaultV2Options;
  readonly prefsStorage?: KeyValueStoragePort;
  readonly webBrowser: MobileWebBrowserPort;
  readonly supportsClaimedHttpsLinks?: boolean;
  readonly claimedHttpsCallbackUrl?: string | null;
  readonly universalLinkOrigin?: string;
  readonly customScheme?: string;
  readonly clearMemoryCaches?: () => void;
  readonly clearImageAndHttpCaches?: () => Promise<void> | void;
  readonly onStateChanged?: (snapshot: MobileAuthStateSnapshot) => void;
  readonly goTrue?: GoTrueAuthPort;
  readonly transport?: EnvironmentTransportPort;
  readonly locks?: ExclusiveLockPort;
  readonly controlKeyStore?: SecureStoreControlKeyStore;
  readonly nativeKeyHandleProvider?: NativeKeyHandleProvider | null;
  readonly requireNativeKeyHandle?: boolean;
  readonly agentDmBindingResolver?: MobileAgentBindingResolver;
  readonly useProductionBindingResolver?: boolean;
  readonly agentDmRelayUrl?: string;
  readonly agentDmCryptoProvider?: SessionCryptoProvider;
  readonly agentDmFetch?: typeof globalThis.fetch;
  readonly agentDmWebSocketFactory?: RelayWebSocketFactory;
  readonly agentDmMaxActiveSessions?: number;
  readonly enableStatusBeacons?: boolean;
  readonly allowInsecureLoopbackRelayForTests?: boolean;
  readonly now?: () => number;
}

export type MobileDeepLinkOutcome =
  | { readonly route: "auth-callback"; readonly account: ShellAccountRecord }
  | { readonly route: "invite"; readonly inviteToken: string | null }
  | { readonly route: "app"; readonly workspaceId: string | null; readonly surface: MobileSurfaceId | null };

export interface MobileLinkingSubscriptionLike {
  remove(): void;
}

export interface MobileLinkingPort {
  getInitialURL(): Promise<string | null>;
  addEventListener(type: "url", listener: (event: { readonly url: string }) => void): MobileLinkingSubscriptionLike;
  clearInitialURL?(): void;
  openURL?(url: string): Promise<unknown>;
}

export interface MobilePushWakeOutcome {
  readonly wake: OpaqueWakeSignal;
  readonly fetched: boolean;
  readonly reason?: "unauthenticated" | "non_active_workspace" | "stale_context";
}

export class MobileHost {
  readonly config: PublicShellConfig;
  readonly credentials: MobileSecureCredentialStore;
  readonly vaultV2Credentials: MobileLocalVaultV2StorageAdapter | null;
  readonly controlKeys: SecureStoreControlKeyStore;
  readonly agentDms: MobileAgentDmManager;
  readonly prefs: MobilePrefsStore;
  readonly accounts: ShellAccountManager;
  readonly connection: ShellConnectionManager;

  private _controller: WorkspaceController | null = null;
  private readonly webBrowser: MobileWebBrowserPort;
  private readonly supportsClaimedHttpsLinks: boolean;
  private readonly claimedHttpsCallbackUrl: string | null;
  private readonly universalLinkOrigin: string;
  private readonly customScheme: string;
  private readonly allowLocalhostHttp: boolean;
  private readonly clearMemoryCachesCb: (() => void) | null;
  private readonly clearImageAndHttpCachesCb: (() => Promise<void> | void) | null;
  private readonly onStateChanged: ((snapshot: MobileAuthStateSnapshot) => void) | null;
  private readonly enableStatusBeacons: boolean;
  private readonly agentDmFetch: typeof globalThis.fetch | undefined;
  private readonly pairingCryptoProvider: SessionCryptoProvider;
  private readonly nowMs: () => number;
  private readonly unsubAccounts: () => void;
  private lastObservedContextKey = "";

  constructor(options: MobileHostOptions) {
    this.config = validatePublicShellConfig(options.config, options.configOptions);
    this.allowLocalhostHttp = Boolean(options.configOptions?.allowLoopbackHttp);
    this.webBrowser = options.webBrowser;
    this.supportsClaimedHttpsLinks = options.supportsClaimedHttpsLinks ?? true;
    this.claimedHttpsCallbackUrl = options.claimedHttpsCallbackUrl ?? MOBILE_CLAIMED_HTTPS_CALLBACK_URL;
    this.universalLinkOrigin = options.universalLinkOrigin ?? MOBILE_UNIVERSAL_LINK_ORIGIN;
    this.customScheme = options.customScheme ?? MOBILE_CUSTOM_SCHEME;
    this.clearMemoryCachesCb = options.clearMemoryCaches ?? null;
    this.clearImageAndHttpCachesCb = options.clearImageAndHttpCaches ?? null;
    this.onStateChanged = options.onStateChanged ?? null;
    this.enableStatusBeacons = options.enableStatusBeacons === true;
    this.agentDmFetch = options.agentDmFetch;
    this.nowMs = options.now ?? (() => Date.now());

    // Fails closed immediately if OS Keychain / Keystore is unavailable.
    this.credentials = new MobileSecureCredentialStore(options.secureStore);
    this.vaultV2Credentials = options.vaultV2?.enabled
      ? new MobileLocalVaultV2StorageAdapter({
          vaultId: options.vaultV2.vaultId ?? "commonswarm-mobile-credentials-v2",
          persistence: options.vaultV2.persistence,
          nativeKeyHandle: options.vaultV2.nativeKeyHandle,
          provisionedUnlockKey: options.vaultV2.provisionedUnlockKey,
          provisionedHandleId: options.vaultV2.provisionedHandleId,
          legacyStore: this.credentials,
          migrateLegacyV1Keys: options.vaultV2.migrateLegacyV1Keys,
        })
      : null;
    this.controlKeys =
      options.controlKeyStore ??
      new SecureStoreControlKeyStore({
        credentials: this.credentials,
        cryptoProvider: options.agentDmCryptoProvider,
        nativeKeyHandleProvider: options.nativeKeyHandleProvider,
        requireNativeKeyHandle: options.requireNativeKeyHandle,
      });
    this.pairingCryptoProvider = options.agentDmCryptoProvider ?? this.controlKeys.getCryptoProvider();
    this.prefs = new MobilePrefsStore(options.prefsStorage ?? createMemoryKeyValueStorage());

    const registeredCallbacks: string[] = [MOBILE_CUSTOM_CALLBACK_URL];
    if (this.claimedHttpsCallbackUrl) {
      registeredCallbacks.push(this.claimedHttpsCallbackUrl);
    }

    const goTrue =
      options.goTrue ??
      new DirectGoTrueAuth({
        config: this.config,
        configOptions: options.configOptions,
      });

    this.accounts = new ShellAccountManager({
      config: this.config,
      configOptions: options.configOptions,
      goTrue,
      storage: this.vaultV2Credentials ?? this.credentials,
      locks: options.locks ?? createInProcessLockPort(),
      registeredCallbackUrls: registeredCallbacks,
      now: options.now,
    });

    const transport =
      options.transport ??
      new CloudTransportAdapter({
        config: this.config,
        configOptions: options.configOptions,
        getAccessToken: (pinned, signal) => this.accounts.getValidAccessToken(pinned, { signal }),
      });

    this.connection = new ShellConnectionManager({ transport });

    const bindingResolver =
      options.agentDmBindingResolver ??
      (options.useProductionBindingResolver
        ? createProductionMobileBindingResolver({
            apiUrl: this.config.apiUrl,
            anonKey: this.config.anonKey,
            getAccessToken: (pinned, signal) => this.accounts.getValidAccessToken(pinned, { signal }),
            fetchFn: options.agentDmFetch,
            cryptoProvider: options.agentDmCryptoProvider ?? this.controlKeys.getCryptoProvider(),
            nowMs: options.now,
          })
        : undefined);

    this.agentDms = new MobileAgentDmManager({
      apiUrl: this.config.apiUrl,
      anonKey: this.config.anonKey,
      relayUrl: options.agentDmRelayUrl,
      getPinnedContext: () => this.accounts.pinContext(),
      getAccessToken: (pinned) => this.accounts.getValidAccessToken(pinned),
      controlKeyStore: this.controlKeys,
      cryptoProvider: options.agentDmCryptoProvider ?? this.controlKeys.getCryptoProvider(),
      bindingResolver,
      fetchFn: options.agentDmFetch,
      webSocketFactory: options.agentDmWebSocketFactory,
      allowInsecureLoopbackForTests: options.allowInsecureLoopbackRelayForTests,
      maxActiveSessions: options.agentDmMaxActiveSessions,
      nowMs: options.now,
    });

    this.unsubAccounts = this.accounts.onChange(() => {
      const snap = this.getAuthStateSnapshot();
      const contextKey = `${snap.activeAccount?.loginId ?? ""}:${snap.activeWorkspaceId ?? ""}:${snap.viewGeneration}`;
      if (this.lastObservedContextKey && this.lastObservedContextKey !== contextKey) {
        this.agentDms.disposeAll();
        this.controlKeys.clearInMemoryHandles();
      }
      this.lastObservedContextKey = contextKey;
      if (this.enableStatusBeacons && snap.activeAccount && snap.activeWorkspaceId) {
        this.agentDms.syncWorkspaceBeacons();
      } else {
        this.agentDms.disposeWorkspaceBeacons();
      }
      this.onStateChanged?.(snap);
    });
  }

  get controller(): WorkspaceController {
    if (!this._controller) {
      if (!this.credentials.isAvailable()) {
        throw new ShellAuthError("secure_store_unavailable", "Secure storage availability must be verified before accessing workspace controller.");
      }
      this._controller = new WorkspaceController({
        accounts: this.accounts,
        connection: this.connection,
      });
    }
    return this._controller;
  }

  async initialize(): Promise<MobileAuthStateSnapshot> {
    await this.credentials.verifyAvailability();
    void this.controller;
    await this.accounts.restorePersistedAccount();
    const snap = this.getAuthStateSnapshot();
    if (this.enableStatusBeacons && snap.activeAccount && snap.activeWorkspaceId) {
      this.agentDms.syncWorkspaceBeacons();
    }
    return snap;
  }

  getAuthStateSnapshot(): MobileAuthStateSnapshot {
    if (!this.credentials.isAvailable()) {
      return Object.freeze({
        accounts: [],
        activeAccount: null,
        activeWorkspaceId: null,
        viewGeneration: 0,
      });
    }
    return Object.freeze({
      accounts: this.accounts.getAccounts(),
      activeAccount: this.accounts.getActiveAccount(),
      activeWorkspaceId: this.accounts.getActiveWorkspaceId(),
      viewGeneration: this.accounts.getViewGeneration(),
    });
  }

  /**
   * Launch system-browser S256 PKCE OAuth (`ASWebAuthenticationSession` / Custom Tabs).
   * Prefers claimed HTTPS Universal Links / App Links over `commonswarm://auth/callback`.
   */
  async signInWithOAuth(input: {
    readonly provider: ShellAuthProvider;
    readonly purpose: ShellSignInPurpose;
    readonly preferEphemeralSession?: boolean;
  }): Promise<
    | { readonly status: "signed_in"; readonly account: ShellAccountRecord; readonly callbackMode: "claimed-https" | "custom-scheme" }
    | { readonly status: "cancelled"; readonly callbackMode: "claimed-https" | "custom-scheme" }
  > {
    await this.credentials.verifyAvailability();
    const resolved = resolveMobileCallbackUrl({
      supportsClaimedHttpsLinks: this.supportsClaimedHttpsLinks,
      claimedHttpsCallbackUrl: this.claimedHttpsCallbackUrl,
      customCallbackUrl: MOBILE_CUSTOM_CALLBACK_URL,
    });

    const { attempt, authorizeUrl } = this.accounts.beginOAuthSignIn({
      provider: input.provider,
      purpose: input.purpose,
      callbackUrl: resolved.callbackUrl,
    });
    let safeAuthorizeUrl: string;
    try {
      safeAuthorizeUrl = validateMobileAuthorizeUrl(authorizeUrl, this.config, {
        allowLocalhostHttp: this.allowLocalhostHttp,
      });
    } catch (error) {
      this.accounts.cancelOAuthAttempt(attempt.attemptId);
      throw error;
    }

    let browserResult;
    try {
      browserResult = await this.webBrowser.openAuthSessionAsync(
        safeAuthorizeUrl,
        resolved.callbackUrl,
        { preferEphemeralSession: input.preferEphemeralSession ?? false },
      );
    } catch (error) {
      this.accounts.cancelOAuthAttempt(attempt.attemptId);
      throw error;
    }

    if (browserResult.type !== "success") {
      // Clear the matching outstanding attempt on BOTH `cancel` and `dismiss` so a
      // dismissed or cancelled sign-in can NEVER remain consumable until expiry.
      this.accounts.cancelOAuthAttempt(attempt.attemptId);
      return { status: "cancelled", callbackMode: resolved.mode };
    }

    const outcome = await this.handleIncomingUrl(browserResult.url);
    if (outcome.route !== "auth-callback") {
      throw new ShellAuthError("callback_endpoint_mismatch", "OAuth browser session returned a non-callback route.");
    }
    return {
      status: "signed_in",
      account: outcome.account,
      callbackMode: resolved.mode,
    };
  }

  /**
   * Handle an incoming Universal Link, App Link, or `commonswarm://` deep link.
   * Allowlists `/auth/callback`, `/invite`, and `/app` only.
   */
  async handleIncomingUrl(rawUrl: string): Promise<MobileDeepLinkOutcome> {
    const parsed: ParsedMobileDeepLink = parseMobileDeepLink(rawUrl, {
      universalLinkOrigin: this.universalLinkOrigin,
      customScheme: this.customScheme,
    });

    switch (parsed.route) {
      case "auth-callback": {
        await this.credentials.verifyAvailability();
        const res = await this.accounts.completeOAuthCallback({ rawCallbackUrl: parsed.rawUrl });
        this.clearMemoryCachesCb?.();
        return { route: "auth-callback", account: res.account };
      }
      case "invite": {
        return { route: "invite", inviteToken: parsed.inviteToken };
      }
      case "app": {
        return {
          route: "app",
          workspaceId: parsed.workspaceId,
          surface: parsed.surface,
        };
      }
    }
  }

  /**
   * Wire `expo-linking` initial launch URL + live URL event stream strictly through
   * `handleIncomingUrl` (Universal Links, App Links, and `commonswarm://` callbacks).
   */
  async attachLinkingListener(
    linking: MobileLinkingPort,
    handlers: {
      readonly onHandled?: (outcome: MobileDeepLinkOutcome) => void;
      readonly onRejected?: (error: unknown, rawUrl: string) => void;
    } = {},
  ): Promise<() => void> {
    const dispatch = async (rawUrl: string): Promise<void> => {
      try {
        const outcome = await this.handleIncomingUrl(rawUrl);
        handlers.onHandled?.(outcome);
      } catch (error) {
        handlers.onRejected?.(error, rawUrl);
      }
    };

    const subscription = linking.addEventListener("url", (event) => {
      if (event && typeof event.url === "string" && event.url.length > 0) {
        void dispatch(event.url);
      }
    });

    const initialUrl = await linking.getInitialURL();
    if (initialUrl) {
      linking.clearInitialURL?.();
      await dispatch(initialUrl);
    }

    return () => {
      subscription.remove();
    };
  }

  /**
   * Select active workspace with post-teardown revalidation and storage-fenced mutation
   * so a concurrent OAuth promotion or account switch can NEVER carry the previous
   * account's workspace ID into the new account's view.
   */
  async selectWorkspace(workspaceId: string | null): Promise<MobileAuthStateSnapshot> {
    const pinned = this.requirePinnedContext();
    this.agentDms.disposeAll();
    await this.connection.disconnect("workspace_switch");
    this.clearMemoryCachesCb?.();
    this.assertStillCurrent(pinned);
    this.accounts.setActiveWorkspace(workspaceId, { expectedContext: pinned });
    if (workspaceId !== null) {
      await this.controller.selectWorkspace(workspaceId);
    }
    return this.getAuthStateSnapshot();
  }

  /**
   * Switch active account: tears down active Realtime channels and Agent DM relay sockets,
   * cancels in-flight fetches, clears volatile memory caches synchronously, revalidates pinned
   * context both after teardown and inside the registry lock before mutating, and purges the
   * outgoing account's control keys cleanly.
   */
  async switchAccount(targetLoginId: string): Promise<MobileAuthStateSnapshot> {
    const pinned = this.requirePinnedContext();
    this.agentDms.disposeAll();
    this.controlKeys.clearInMemoryHandles(pinned.userId);
    await this.connection.disconnect("account_switch");
    this.clearMemoryCachesCb?.();
    this.assertStillCurrent(pinned);
    await this.accounts.switchAccount(targetLoginId, { expectedContext: pinned });
    const nextActive = this.accounts.getActiveAccount();
    if (!nextActive || nextActive.userId !== pinned.userId) {
      await this.controlKeys.clearAccount(pinned.userId);
    }
    this.clearMemoryCachesCb?.();
    return this.getAuthStateSnapshot();
  }

  /**
   * Local-scope sign-out for one account: revokes local session, removes SecureStore slot
   * and account control keys, tears down subscriptions and relay sockets, and clears image/HTTP
   * caches ONLY after fenced sign-out succeeds.
   */
  async signOut(targetLoginId?: string): Promise<MobileAuthStateSnapshot> {
    const pinned = this.requirePinnedContext();
    const loginToClear = targetLoginId && targetLoginId.length > 0 ? targetLoginId : pinned.loginId;
    const targetAccount = this.accounts.getAccounts().find((a) => a.loginId === loginToClear) ?? null;
    const userIdToClear = targetAccount?.userId ?? pinned.userId;
    this.agentDms.disposeAll();
    await this.connection.disconnect("sign_out");
    this.clearMemoryCachesCb?.();
    this.assertStillCurrent(pinned);
    await this.accounts.signOut(loginToClear, { expectedContext: pinned });
    const remainingSameUser = this.accounts.getAccounts().some((a) => a.userId === userIdToClear);
    if (!remainingSameUser) {
      await this.controlKeys.clearAccount(userIdToClear);
    }
    await this.credentials.flushPendingDeletes();
    this.clearMemoryCachesCb?.();
    await this.clearImageAndHttpCachesCb?.();
    return this.getAuthStateSnapshot();
  }

  /**
   * Sign out all accounts on this device, bumping allSignOutGen, clearing SecureStore entries
   * and control keys, tearing down subscriptions and relay sockets, and clearing image/HTTP caches.
   */
  async signOutAll(options: { readonly requireCurrentContext?: boolean } = {}): Promise<MobileAuthStateSnapshot> {
    const pinned = options.requireCurrentContext ? this.requirePinnedContext() : null;
    this.agentDms.disposeAll();
    await this.connection.disconnect("sign_out_all");
    this.clearMemoryCachesCb?.();
    if (pinned) {
      this.assertStillCurrent(pinned);
    }
    await this.accounts.signOutAll(pinned ? { expectedContext: pinned } : undefined);
    await this.controlKeys.clearAllAccounts();
    await this.credentials.flushPendingDeletes();
    this.clearMemoryCachesCb?.();
    await this.clearImageAndHttpCachesCb?.();
    return this.getAuthStateSnapshot();
  }

  /**
   * Handle an opaque APNs / FCM wake notification:
   * strips any unexpected/non-opaque fields and fetches fresh workspace state directly from
   * `api.commonswarm.com` ONLY under the currently pinned matching workspace context.
   */
  async handleOpaquePushWake(rawPayload: unknown): Promise<MobilePushWakeOutcome> {
    const wake = parseOpaqueWakePayload(rawPayload);
    const pinned = this.accounts.pinContext();
    if (!pinned) {
      return { wake, fetched: false, reason: "unauthenticated" };
    }
    if (pinned.workspaceId !== wake.workspaceId) {
      return { wake, fetched: false, reason: "non_active_workspace" };
    }
    await this.controller.selectWorkspace(wake.workspaceId);
    if (!pinned.isCurrent(wake.workspaceId)) {
      return { wake, fetched: false, reason: "stale_context" };
    }
    return { wake, fetched: true };
  }

  classifyFilePreview(input: MobileFilePreviewInput): MobileFilePreviewDecision {
    return classifyMobileFilePreview(input);
  }

  /* ---------------- Owner Control Key & Host SAS Pairing ---------------- */

  async getLocalControlKey(
    options?: { readonly expectedContext?: MobileExpectedAccountContext },
  ): Promise<OwnerControlKeyMetadata | null> {
    let pinned: PinnedAccountContext | null;
    if (options?.expectedContext) {
      try {
        pinned = this.resolveExpectedPinnedContext(options.expectedContext);
      } catch {
        return null;
      }
    } else {
      pinned = this.accounts.pinContext();
    }
    if (!pinned) return null;
    const scope = resolveControlKeyScope(this.config.apiUrl, pinned.userId);
    const stored = await this.controlKeys.getControlKey(scope);
    if (!pinned.isCurrent(pinned.workspaceId)) return null;
    return stored ? stored.metadata : null;
  }

  async listPinnedHosts(
    options?: { readonly expectedContext?: MobileExpectedAccountContext },
  ): Promise<readonly PinnedHostIdentity[]> {
    let pinned: PinnedAccountContext | null;
    if (options?.expectedContext) {
      try {
        pinned = this.resolveExpectedPinnedContext(options.expectedContext);
      } catch {
        return Object.freeze([]);
      }
    } else {
      pinned = this.accounts.pinContext();
    }
    if (!pinned) return Object.freeze([]);
    const scope = resolveControlKeyScope(this.config.apiUrl, pinned.userId);
    const list = await this.controlKeys.listPinnedHosts(scope);
    if (!pinned.isCurrent(pinned.workspaceId)) return Object.freeze([]);
    return list;
  }

  async fetchHostDirectory(): Promise<OwnerHostDirectoryFetchResult> {
    const pinned = this.accounts.pinContext();
    if (!pinned) {
      return { kind: "unauthenticated", status: 401, message: "No active signed-in account on mobile device." };
    }
    return fetchOwnerHostDirectoryResult({
      apiUrl: this.config.apiUrl,
      anonKey: this.config.anonKey,
      pinned,
      expectedWorkspaceId: pinned.workspaceId,
      getAccessToken: (ctx, signal) => this.accounts.getValidAccessToken(ctx, { signal }),
      ...(this.agentDmFetch ? { fetchFn: this.agentDmFetch } : {}),
      cryptoProvider: this.pairingCryptoProvider,
    });
  }

  async listCloudControlKeys(): Promise<OwnerControlKeysFetchResult> {
    const pinned = this.accounts.pinContext();
    if (!pinned) {
      return { kind: "unauthenticated", status: 401, message: "No active signed-in account on mobile device." };
    }
    return fetchOwnerControlKeysResult({
      apiUrl: this.config.apiUrl,
      anonKey: this.config.anonKey,
      pinned,
      expectedWorkspaceId: pinned.workspaceId,
      getAccessToken: (ctx, signal) => this.accounts.getValidAccessToken(ctx, { signal }),
      ...(this.agentDmFetch ? { fetchFn: this.agentDmFetch } : {}),
      cryptoProvider: this.pairingCryptoProvider,
    });
  }

  /**
   * Generate a hardware-backed / SecureStore non-extractable ECDSA P-256 `OwnerControlKey`
   * via `enrollMobileOwnerControlKey` and register it with cloud `register_owner_control_key`.
   */
  async enrollClientControlKey(
    opts: {
      readonly label?: string;
      readonly rotate?: boolean;
      readonly revokePrevious?: boolean;
    } = {},
  ): Promise<RegisterClientControlKeyResult> {
    const pinned = this.requirePinnedContext();
    return registerClientControlKey({
      apiUrl: this.config.apiUrl,
      anonKey: this.config.anonKey,
      pinned,
      expectedWorkspaceId: pinned.workspaceId,
      getAccessToken: (ctx, signal) => this.accounts.getValidAccessToken(ctx, { signal }),
      controlKeyStore: this.controlKeys,
      clientKind: "mobile",
      label: opts.label ?? "Mobile device",
      ...(opts.rotate !== undefined ? { rotate: opts.rotate } : {}),
      ...(opts.revokePrevious !== undefined ? { revokePrevious: opts.revokePrevious } : {}),
      generateAndPersistKey: (scope, keyOpts) =>
        enrollMobileOwnerControlKey(this.controlKeys, scope, {
          label: keyOpts.label,
          now: keyOpts.now,
          cryptoProvider: this.pairingCryptoProvider,
        }),
      ...(this.agentDmFetch ? { fetchFn: this.agentDmFetch } : {}),
      cryptoProvider: this.pairingCryptoProvider,
      nowMs: this.nowMs,
    });
  }

  async revokeClientControlKey(
    keyId: string,
    options?: { readonly expectedContext?: MobileExpectedAccountContext },
  ): Promise<RevokeClientControlKeyResult> {
    const pinned = this.resolveExpectedPinnedContext(options?.expectedContext);
    return revokeClientControlKey({
      apiUrl: this.config.apiUrl,
      anonKey: this.config.anonKey,
      pinned,
      expectedWorkspaceId: pinned.workspaceId,
      getAccessToken: (ctx, signal) => this.accounts.getValidAccessToken(ctx, { signal }),
      controlKeyStore: this.controlKeys,
      keyId,
      ...(this.agentDmFetch ? { fetchFn: this.agentDmFetch } : {}),
      cryptoProvider: this.pairingCryptoProvider,
    });
  }

  async pinHostDevice(
    device: HostDeviceDescriptor,
    expectedSasFingerprint: string,
  ): Promise<PinnedHostIdentity> {
    const pinned = this.requirePinnedContext();
    const identity = await pinHostDeviceIdentity({
      apiUrl: this.config.apiUrl,
      pinned,
      expectedWorkspaceId: pinned.workspaceId,
      device,
      controlKeyStore: this.controlKeys,
      expectedSasFingerprint,
      cryptoProvider: this.pairingCryptoProvider,
      nowMs: this.nowMs,
    });
    if (pinned.isCurrent(pinned.workspaceId)) {
      await this.agentDms.refreshAllPinnedHosts();
    }
    return identity;
  }

  async unpinHostDevice(
    deviceId: string,
    options?: { readonly expectedContext?: MobileExpectedAccountContext },
  ): Promise<void> {
    const pinned = this.resolveExpectedPinnedContext(options?.expectedContext);
    await unpinHostDeviceIdentity({
      apiUrl: this.config.apiUrl,
      pinned,
      expectedWorkspaceId: pinned.workspaceId,
      deviceId,
      controlKeyStore: this.controlKeys,
    });
    if (pinned.isCurrent(pinned.workspaceId)) {
      await this.agentDms.refreshAllPinnedHosts();
    }
  }

  private resolveExpectedPinnedContext(
    expectedContext?: MobileExpectedAccountContext,
  ): PinnedAccountContext {
    if (!expectedContext) {
      return this.requirePinnedContext();
    }
    if ("isCurrent" in expectedContext && typeof expectedContext.isCurrent === "function") {
      this.assertStillCurrent(expectedContext);
      return expectedContext;
    }
    const pinned = this.requirePinnedContext();
    if (pinned.loginId !== expectedContext.loginId) {
      throw new ShellAuthError(
        "stale_context",
        "Account changed before host or control key mutation.",
      );
    }
    if (
      expectedContext.workspaceId !== undefined &&
      pinned.workspaceId !== expectedContext.workspaceId
    ) {
      throw new ShellAuthError(
        "stale_context",
        "Workspace changed before host or control key mutation.",
      );
    }
    if (
      expectedContext.viewGeneration !== undefined &&
      pinned.viewGeneration !== expectedContext.viewGeneration
    ) {
      throw new ShellAuthError(
        "stale_context",
        "View generation changed before host or control key mutation.",
      );
    }
    return pinned;
  }

  private requirePinnedContext(): PinnedAccountContext {
    const pinned = this.accounts.pinContext();
    if (!pinned) {
      throw new ShellAuthError("unauthenticated", "No active signed-in account on mobile device.");
    }
    return pinned;
  }

  private assertStillCurrent(pinned: PinnedAccountContext): void {
    if (!pinned.isCurrent(pinned.workspaceId)) {
      throw new ShellAuthError("stale_context", "Account or view context changed while operation was in flight.");
    }
  }

  getVaultV2Status(): MobileHostVaultV2Status {
    if (!this.vaultV2Credentials) {
      return {
        enabled: false,
        locked: false,
        migratedFromV1: false,
        activeKeyVersion: null,
      };
    }
    const locked = this.vaultV2Credentials.isLocked();
    return {
      enabled: true,
      locked,
      migratedFromV1: this.vaultV2Credentials.wasMigratedFromV1(),
      activeKeyVersion: locked ? null : this.vaultV2Credentials.vault.vault.getActiveKeyVersion().toString(10),
    };
  }

  /**
   * Startup/migration and restart unlock entrypoint for opt-in `MobileLocalVaultV2`.
   * Migrates legacy v1 SecureStore slots atomically in-process with verified readback
   * before deleting legacy slots; remains strictly locked on missing, synced, or
   * unavailable native key handles.
   */
  async initializeVaultV2(): Promise<MobileHostVaultV2Status> {
    if (!this.vaultV2Credentials) {
      return this.getVaultV2Status();
    }
    try {
      await this.vaultV2Credentials.initializeOrMigrate();
      return this.getVaultV2Status();
    } catch (err) {
      this.vaultV2Credentials.lock();
      throw err;
    }
  }

  async flushVaultV2(): Promise<void> {
    await this.vaultV2Credentials?.flushPendingWrites();
  }

  async destroy(): Promise<void> {
    this.unsubAccounts();
    this.agentDms.disposeAll();
    this.controlKeys.clearInMemoryHandles();
    this._controller?.destroy();
    await this.connection.disconnect("mobile_shutdown");
    this.clearMemoryCachesCb?.();
    this.accounts.destroy();
    await this.vaultV2Credentials?.destroy();
  }
}
