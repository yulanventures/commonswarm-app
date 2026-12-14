/**
 * Main mobile shell host for CommonSwarm Mobile (Expo iOS / Android, Milestone A3).
 *
 * Security & parity invariants (blueprint §3.2, §4, §7, §8):
 * - Credentials stored strictly in OS Keychain / Android Keystore via
 *   `MobileSecureCredentialStore` (`AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY`), failing
 *   closed if keystore is unavailable (zero plaintext AsyncStorage/SQLite fallback).
 * - OAuth uses `ASWebAuthenticationSession` (iOS) / Custom Tabs (Android) via
 *   `MobileWebBrowserPort` (never embedded WebView), defaulting to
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
  LastViewStore,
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
  createHostEnvironmentStabilityTracker,
  reconcileHostDirectorySnapshot,
  reconcileHostThreadListSnapshot,
  reconcilePinnedHostSnapshot,
  runBoundedHostReconnectBatch,
  type BoundedHostReconnectBatchResult,
  type HostEnvironmentStabilitySnapshot,
} from "./lib/host-fleet-model.ts";
import {
  createMobileNetworkState,
  type MobileNetworkAdapter,
} from "./kit/upstream-mobile.ts";
import {
  openAuthenticatedMobileMcpSignIn,
  resolveAuthenticatedMobileMcpSignIn,
  type McpConnectorView,
  type McpSignInNoticeView,
  type MobileHandoffTargetProject,
  type MobileMcpHostSnapshot,
  type MobileMcpHostTransaction,
  type MobileMcpScopeIdentity,
  type MobileMcpSignInVerificationResult,
  type MobileThreadHandoffOutcome,
  type ThreadHandoffStage,
} from "./lib/mobile-orchestration-model.ts";
import {
  fetchOwnerControlKeysResult,
  fetchOwnerHostDirectoryResult,
  pinHostDeviceIdentity,
  registerClientControlKey,
  resolveControlKeyScope,
  revokeClientControlKey,
  unpinHostDeviceIdentity,
  type HostDeviceDescriptor,
  type HostThreadSummary,
  type OwnerControlKeyMetadata,
  type OwnerControlKeysFetchResult,
  type OwnerHostDirectoryFetchResult,
  type PinnedHostIdentity,
  type PqCryptoProvider,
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

export interface MobileMcpConnectorAuthorityPort {
  getSnapshot(scope: MobileMcpScopeIdentity): {
    readonly connectors: readonly McpConnectorView[];
    readonly signInNotices: readonly McpSignInNoticeView[];
  };
  resolveIssuedTransaction(
    noticeId: string,
    connectorId: string,
    scope: MobileMcpScopeIdentity,
  ): MobileMcpHostTransaction | null;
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
  readonly pqProvider?: PqCryptoProvider;
  readonly agentDmFetch?: typeof globalThis.fetch;
  readonly agentDmWebSocketFactory?: RelayWebSocketFactory;
  readonly agentDmMaxActiveSessions?: number;
  readonly enableStatusBeacons?: boolean;
  readonly allowInsecureLoopbackRelayForTests?: boolean;
  readonly mcpConnectorAuthority?: MobileMcpConnectorAuthorityPort | null;
  readonly networkAdapter?: MobileNetworkAdapter;
  readonly warmResumeHostTimeoutMs?: number;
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

export interface MobileWarmResumeSummary {
  readonly status: "resumed" | "offline" | "unauthenticated" | "stale_context";
  readonly contextFenceKey: string | null;
  readonly coalesced: boolean;
  readonly networkOnline: boolean;
  readonly directoryRebuilt: boolean;
  readonly pinnedRebuilt: boolean;
  readonly environmentsRebuilt: boolean;
  readonly threadListsRebuilt: number;
  readonly wokenRowIds: readonly string[];
  readonly devices: readonly HostDeviceDescriptor[];
  readonly pinnedHosts: readonly PinnedHostIdentity[];
  readonly threadsByDevice: Readonly<Record<string, readonly HostThreadSummary[]>>;
  readonly reconnectBatch: BoundedHostReconnectBatchResult | null;
  readonly elapsedMs: number;
}

export interface MobileWarmResumeOptions {
  readonly hostTimeoutMs?: number;
  readonly targetDeviceIds?: readonly string[];
  readonly reconnectHost?: (deviceId: string) => Promise<void>;
  readonly readHostThreads?: (deviceId: string) => readonly HostThreadSummary[] | null;
}

function createDefaultMobileNetworkAdapter(): MobileNetworkAdapter {
  return {
    getNetworkState: async () => ({
      isConnected: true,
      isInternetReachable: true,
    }),
    addNetworkStateListener: () => ({ remove() {} }),
    addAppStateListener: () => ({ remove() {} }),
  };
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
  private lastView: LastViewStore | null = null;
  private workspaceSelection: PinnedAccountContext | null = null;
  private workspaceLoad: Promise<void> | null = null;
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
  readonly pqProvider: PqCryptoProvider | undefined;
  private readonly mcpConnectorAuthority: MobileMcpConnectorAuthorityPort | null;
  private readonly networkState: ReturnType<typeof createMobileNetworkState>;
  private readonly warmResumeHostTimeoutMs: number;
  private readonly environmentTracker = createHostEnvironmentStabilityTracker();
  private readonly nowMs: () => number;
  private readonly unsubAccounts: () => void;
  private lastObservedContextKey = "";
  private cachedWarmResumeFenceKey: string | null = null;
  private cachedDirectoryDevices: readonly HostDeviceDescriptor[] = Object.freeze([]);
  private cachedPinnedHosts: readonly PinnedHostIdentity[] = Object.freeze([]);
  private cachedThreadsByDevice = new Map<string, readonly HostThreadSummary[]>();
  private inFlightWarmResume: Promise<MobileWarmResumeSummary> | null = null;
  private inFlightWarmResumeFenceKey: string | null = null;
  private lastWarmResumeSummary: MobileWarmResumeSummary | null = null;

  constructor(options: MobileHostOptions) {
    this.config = validatePublicShellConfig(options.config, options.configOptions);
    this.allowLocalhostHttp = Boolean(options.configOptions?.allowLoopbackHttp);
    this.webBrowser = options.webBrowser;
    this.supportsClaimedHttpsLinks = options.supportsClaimedHttpsLinks ?? false;
    this.claimedHttpsCallbackUrl = options.claimedHttpsCallbackUrl ?? MOBILE_CLAIMED_HTTPS_CALLBACK_URL;
    this.universalLinkOrigin = options.universalLinkOrigin ?? MOBILE_UNIVERSAL_LINK_ORIGIN;
    this.customScheme = options.customScheme ?? MOBILE_CUSTOM_SCHEME;
    this.clearMemoryCachesCb = options.clearMemoryCaches ?? null;
    this.clearImageAndHttpCachesCb = options.clearImageAndHttpCaches ?? null;
    this.onStateChanged = options.onStateChanged ?? null;
    this.enableStatusBeacons = options.enableStatusBeacons === true;
    this.agentDmFetch = options.agentDmFetch;
    this.mcpConnectorAuthority = options.mcpConnectorAuthority ?? null;
    this.networkState = createMobileNetworkState(
      options.networkAdapter ?? createDefaultMobileNetworkAdapter(),
    );
    this.warmResumeHostTimeoutMs = options.warmResumeHostTimeoutMs ?? 2500;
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
    this.pqProvider = options.pqProvider;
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
        this.clearWarmResumeCache();
      } else if (
        this.cachedWarmResumeFenceKey !== null &&
        this.cachedWarmResumeFenceKey !== contextKey
      ) {
        this.clearWarmResumeCache();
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
    const storage = this.vaultV2Credentials ?? this.credentials;
    this.lastView ??= new LastViewStore({
      originHash: this.accounts.originHash,
      storage: {
        getItem: (key) => storage.getItem(key),
        setItem: (key, value) => storage.setItem(key, value),
        removeItem: (key) => {
          // Login erasure and reconciliation both run on sign-out. Never queue
          // another native delete for an absent or already tombstoned preference.
          try {
            if (storage.getItem(key) === null) return;
          } catch {
            // Still request erasure if the store could not confirm absence.
          }
          storage.removeItem(key);
        },
      },
      accounts: this.accounts,
    });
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
   * Defaults to the custom scheme `commonswarm://auth/callback`. On iOS, claimed
   * HTTPS requires Associated Domains and a live apple-app-site-association file.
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
        expected: { callbackUrl: resolved.callbackUrl, state: attempt.state },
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

  rememberedWorkspaceId(): string | null {
    const login = this.accounts.getActiveAccount()?.loginId;
    return this.lastView?.getAccountView(login)?.lastWorkspaceId ?? null;
  }

  private async loadWorkspace(workspaceId: string, directoryFirst: boolean): Promise<void> {
    const load = this.controller.selectWorkspace(workspaceId, { directoryFirst });
    this.workspaceLoad = load;
    try {
      await load;
    } finally {
      if (this.workspaceLoad === load) this.workspaceLoad = null;
    }
  }

  // Commands invalidate pending workspace reads. Let the initial lists settle
  // before registering a new key, and release a superseded login immediately.
  async waitForWorkspaceLoad(signal?: AbortSignal): Promise<void> {
    while (this.workspaceLoad) {
      if (signal?.aborted) throw new ShellAuthError("stale_context", "Workspace changed.");
      const load = this.workspaceLoad;
      await new Promise<void>((resolve, reject) => {
        const cancel = () => reject(new ShellAuthError("stale_context", "Workspace changed."));
        signal?.addEventListener("abort", cancel, { once: true });
        void load.then(resolve, reject).finally(() => signal?.removeEventListener("abort", cancel));
      });
    }
  }

  /**
   * Select active workspace with post-teardown revalidation and storage-fenced mutation
   * so a concurrent OAuth promotion or account switch can NEVER carry the previous
   * account's workspace ID into the new account's view.
   */
  async selectWorkspace(
    workspaceId: string | null,
    options: { readonly initial?: boolean } = {},
  ): Promise<MobileAuthStateSnapshot> {
    // A tap takes priority over launch discovery even while disconnect() is pending.
    if (options.initial && this.workspaceSelection?.isCurrent(null)) return this.getAuthStateSnapshot();
    const pinned = this.requirePinnedContext();
    this.workspaceSelection = pinned;
    try {
      this.agentDms.disposeAll();
      await this.connection.disconnect("workspace_switch");
      if (this.workspaceSelection !== pinned) return this.getAuthStateSnapshot();
      this.assertStillCurrent(pinned);
      this.clearMemoryCachesCb?.();
      this.accounts.setActiveWorkspace(workspaceId, { expectedContext: pinned });
      if (workspaceId !== null) {
        // Do not save a first-run fallback during an outage as an explicit choice.
        if (!options.initial) this.lastView?.rememberWorkspace(pinned.loginId, workspaceId);
        await this.loadWorkspace(workspaceId, true);
      }
      return this.getAuthStateSnapshot();
    } finally {
      if (this.workspaceSelection === pinned) this.workspaceSelection = null;
    }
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
      await this.controlKeys.clearAccountControlKeyState(pinned.userId);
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
      await this.controlKeys.clearAccountControlKeyState(userIdToClear);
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
    await this.controlKeys.clearAllControlKeyState();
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
    await this.loadWorkspace(wake.workspaceId, false);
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
      pqProvider: this.pqProvider,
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
      pqProvider: this.pqProvider,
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

  getActiveMcpScope(): MobileMcpScopeIdentity | null {
    const pinned = this.accounts.pinContext();
    if (!pinned || !pinned.workspaceId) return null;
    return Object.freeze({
      loginId: pinned.loginId,
      userId: pinned.userId,
      workspaceId: pinned.workspaceId,
      viewGeneration: pinned.viewGeneration,
    });
  }

  /**
   * Read authenticated host MCP connectors and scoped sign-in notices bound strictly to the
   * active `(loginId, userId, workspaceId, viewGeneration)` scope. Returns empty lists when
   * no host connector authority is attached or context does not match.
   */
  getMcpConnectorSnapshot(
    options?: { readonly expectedContext?: MobileExpectedAccountContext },
  ): MobileMcpHostSnapshot | null {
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
    if (!pinned || !pinned.workspaceId) return null;
    const scope: MobileMcpScopeIdentity = Object.freeze({
      loginId: pinned.loginId,
      userId: pinned.userId,
      workspaceId: pinned.workspaceId,
      viewGeneration: pinned.viewGeneration,
    });
    const contextFenceKey = `${scope.loginId}:${scope.workspaceId}:${scope.viewGeneration}`;
    if (!this.mcpConnectorAuthority) {
      return Object.freeze({
        scope,
        contextFenceKey,
        connectors: Object.freeze([]),
        signInNotices: Object.freeze([]),
      });
    }
    const raw = this.mcpConnectorAuthority.getSnapshot(scope);
    if (!pinned.isCurrent(pinned.workspaceId)) return null;
    return Object.freeze({
      scope,
      contextFenceKey,
      connectors: Object.freeze([...raw.connectors]),
      signInNotices: Object.freeze([...raw.signInNotices]),
    });
  }

  /**
   * Verify a scoped MCP Sign-In notice strictly against authenticated `MobileHost` state
   * (active account/workspace/generation, configured HTTPS connector endpoint/issuer, and
   * exact host-issued OAuth transaction URL and expiry).
   */
  resolveAuthenticatedMcpSignIn(opts: {
    readonly expectedContext?: MobileExpectedAccountContext;
    readonly noticeId: string;
    readonly connectorId: string;
    readonly callerAuthorizationUrl?: string | null;
  }): MobileMcpSignInVerificationResult {
    const snapshot = this.getMcpConnectorSnapshot({
      ...(opts.expectedContext ? { expectedContext: opts.expectedContext } : {}),
    });
    if (!snapshot || !this.mcpConnectorAuthority) {
      return Object.freeze({
        ok: false as const,
        reason: "Authenticated host connector authority is unavailable for this account/workspace.",
      });
    }
    const authority = this.mcpConnectorAuthority;
    return resolveAuthenticatedMobileMcpSignIn({
      noticeId: opts.noticeId,
      connectorId: opts.connectorId,
      expectedScope: snapshot.scope,
      currentScope: this.getActiveMcpScope(),
      connectors: snapshot.connectors,
      resolveHostIssuedTransaction: (noticeId, connectorId, scope) =>
        authority.resolveIssuedTransaction(noticeId, connectorId, scope),
      callerAuthorizationUrl: opts.callerAuthorizationUrl,
      nowMs: this.nowMs(),
    });
  }

  /**
   * Open a host-verified MCP connector Sign-In URL via `openExternal`, re-verifying active
   * account/workspace/generation and host-issued transaction immediately before launch.
   * Any mismatched URL, stale/expired notice, or context switch causes ZERO opens.
   */
  async openAuthenticatedMcpSignIn(
    opts: {
      readonly expectedContext?: MobileExpectedAccountContext;
      readonly noticeId: string;
      readonly connectorId: string;
      readonly callerAuthorizationUrl?: string | null;
    },
    openExternal: (safeUrl: string) => Promise<void> | void,
  ): Promise<MobileMcpSignInVerificationResult> {
    const snapshot = this.getMcpConnectorSnapshot({
      ...(opts.expectedContext ? { expectedContext: opts.expectedContext } : {}),
    });
    if (!snapshot || !this.mcpConnectorAuthority) {
      return Object.freeze({
        ok: false as const,
        reason: "Authenticated host connector authority is unavailable for this account/workspace.",
      });
    }
    const authority = this.mcpConnectorAuthority;
    return openAuthenticatedMobileMcpSignIn(
      {
        noticeId: opts.noticeId,
        connectorId: opts.connectorId,
        expectedScope: snapshot.scope,
        currentScope: this.getActiveMcpScope(),
        getCurrentScope: () => this.getActiveMcpScope(),
        connectors: snapshot.connectors,
        resolveHostIssuedTransaction: (noticeId, connectorId, scope) =>
          authority.resolveIssuedTransaction(noticeId, connectorId, scope),
        callerAuthorizationUrl: opts.callerAuthorizationUrl,
        nowMs: this.nowMs(),
      },
      openExternal,
    );
  }

  /**
   * Load permitted destination projects from a same-owner, exact-generation locally pinned
   * target host shell. Fails closed (empty list) on stale context, unpinned host, key drift,
   * or any generation mismatch (older or newer than the local pin).
   */
  async listTargetHostProjects(opts: {
    readonly expectedContext?: MobileExpectedAccountContext;
    readonly targetDeviceId: string;
    readonly targetDeviceGeneration: number;
  }): Promise<readonly MobileHandoffTargetProject[]> {
    let pinned: PinnedAccountContext;
    try {
      pinned = this.resolveExpectedPinnedContext(opts.expectedContext);
    } catch {
      return Object.freeze([]);
    }
    if (!pinned.workspaceId) return Object.freeze([]);
    const targetId = opts.targetDeviceId.trim();
    if (!targetId) return Object.freeze([]);

    const [dirResult, pinnedHosts] = await Promise.all([
      this.fetchHostDirectory(),
      this.listPinnedHosts({ expectedContext: pinned }),
    ]);
    if (!pinned.isCurrent(pinned.workspaceId) || dirResult.kind !== "ok") {
      return Object.freeze([]);
    }
    const targetDevice = dirResult.directory.devices.find((d) => d.deviceId === targetId) ?? null;
    if (!targetDevice || targetDevice.revokedAt) return Object.freeze([]);
    if (targetDevice.ownerUserId !== pinned.userId) return Object.freeze([]);
    if (targetDevice.deviceGeneration !== opts.targetDeviceGeneration) return Object.freeze([]);
    const targetPin = pinnedHosts.find((p) => p.deviceId === targetDevice.deviceId) ?? null;
    if (
      !targetPin ||
      targetPin.identityPubEd25519 !== targetDevice.identityPubEd25519 ||
      targetDevice.deviceGeneration !== targetPin.deviceGeneration
    ) {
      return Object.freeze([]);
    }
    if (
      !targetDevice.identityPubEd25519.trim() ||
      !targetDevice.secretBoxPubX25519.trim() ||
      !targetDevice.secretBoxPubSig.trim()
    ) {
      return Object.freeze([]);
    }

    const targetShell = this.agentDms.acquireHostShell(targetDevice, pinned.workspaceId);
    if (!targetShell) return Object.freeze([]);
    try {
      let projects = targetShell.getSnapshot().projects;
      if (
        projects.length === 0 &&
        typeof targetShell.connect === "function" &&
        targetShell.getRelayClient?.().getState() === "idle"
      ) {
        await targetShell.connect();
        projects = targetShell.getSnapshot().projects;
      }
      if (!pinned.isCurrent(pinned.workspaceId)) {
        return Object.freeze([]);
      }
      return Object.freeze(
        projects
          .filter((p) => typeof p.projectId === "string" && p.projectId.trim().length > 0)
          .map((p) =>
            Object.freeze({
              projectId: p.projectId.trim(),
              title: p.title?.trim() || p.projectId.trim(),
              workspaceRoot: p.workspaceRoot ?? null,
              defaultBranch: p.defaultBranch ?? null,
            }),
          ),
      );
    } catch {
      return Object.freeze([]);
    } finally {
      this.agentDms.releaseHostShell(targetDevice.deviceId);
    }
  }

  /**
   * Execute an authenticated, same-owner, exact-generation pinned E2EE thread handoff
   * (`thread.handoff.pack` on source host -> `thread.handoff.apply` on target host)
   * strictly fenced to `expectedContext`, exact `(targetDeviceId, targetDeviceGeneration)`,
   * and a permitted destination `targetProjectId` verified on target host BEFORE packing.
   */
  async requestThreadHandoff(opts: {
    readonly expectedContext?: MobileExpectedAccountContext;
    readonly sourceDeviceId: string;
    readonly sourceThreadId: string;
    readonly targetDeviceId: string;
    readonly targetDeviceGeneration: number;
    readonly targetProjectId: string;
    readonly handoffId?: string;
    readonly onStage?: (stage: ThreadHandoffStage) => void;
  }): Promise<MobileThreadHandoffOutcome> {
    let pinned: PinnedAccountContext;
    try {
      pinned = this.resolveExpectedPinnedContext(opts.expectedContext);
    } catch (err) {
      return Object.freeze({
        ok: false as const,
        error: err instanceof Error ? err.message : "Account or workspace context is stale.",
      });
    }
    if (!pinned.workspaceId) {
      return Object.freeze({ ok: false as const, error: "No active workspace selected." });
    }
    const sourceId = opts.sourceDeviceId.trim();
    const targetId = opts.targetDeviceId.trim();
    const threadId = opts.sourceThreadId.trim();
    const targetProjectId = opts.targetProjectId?.trim() || "";
    if (!sourceId || !targetId || !threadId || sourceId === targetId) {
      return Object.freeze({ ok: false as const, error: "Invalid handoff source or target." });
    }
    if (!targetProjectId) {
      return Object.freeze({
        ok: false as const,
        error: "Select a permitted destination project on the target host.",
      });
    }

    const [dirResult, pinnedHosts] = await Promise.all([
      this.fetchHostDirectory(),
      this.listPinnedHosts({ expectedContext: pinned }),
    ]);
    if (!pinned.isCurrent(pinned.workspaceId)) {
      return Object.freeze({ ok: false as const, error: "Context switched before handoff started." });
    }
    if (dirResult.kind !== "ok") {
      return Object.freeze({
        ok: false as const,
        error:
          "message" in dirResult && typeof dirResult.message === "string" && dirResult.message
            ? dirResult.message
            : "Unable to load workspace host directory.",
      });
    }

    const sourceDevice = dirResult.directory.devices.find((d) => d.deviceId === sourceId) ?? null;
    const targetDevice = dirResult.directory.devices.find((d) => d.deviceId === targetId) ?? null;
    if (!sourceDevice || !targetDevice) {
      return Object.freeze({ ok: false as const, error: "Source or target host was not found." });
    }
    if (sourceDevice.revokedAt || targetDevice.revokedAt) {
      return Object.freeze({ ok: false as const, error: "Cannot hand off with a revoked host." });
    }
    if (sourceDevice.ownerUserId !== pinned.userId || targetDevice.ownerUserId !== pinned.userId) {
      return Object.freeze({
        ok: false as const,
        error: "Thread handoff is permitted only between hosts owned by the signed-in owner.",
      });
    }
    if (targetDevice.deviceGeneration !== opts.targetDeviceGeneration) {
      return Object.freeze({
        ok: false as const,
        error: "Target host generation changed; re-verify target host before retrying.",
      });
    }
    const targetPin = pinnedHosts.find((p) => p.deviceId === targetDevice.deviceId) ?? null;
    if (
      !targetPin ||
      targetPin.identityPubEd25519 !== targetDevice.identityPubEd25519 ||
      targetDevice.deviceGeneration !== targetPin.deviceGeneration
    ) {
      return Object.freeze({
        ok: false as const,
        error: "Target host identity or generation does not match local pin; re-pin required.",
      });
    }
    if (
      !targetDevice.identityPubEd25519.trim() ||
      !targetDevice.secretBoxPubX25519.trim() ||
      !targetDevice.secretBoxPubSig.trim()
    ) {
      return Object.freeze({
        ok: false as const,
        error: "Target host lacks attested E2EE handoff keys.",
      });
    }

    const sourceShell = this.agentDms.acquireHostShell(sourceDevice, pinned.workspaceId);
    const targetShell = this.agentDms.acquireHostShell(targetDevice, pinned.workspaceId);
    if (!sourceShell || !targetShell) {
      if (sourceShell) this.agentDms.releaseHostShell(sourceDevice.deviceId);
      if (targetShell) this.agentDms.releaseHostShell(targetDevice.deviceId);
      return Object.freeze({
        ok: false as const,
        error: "Unable to open authenticated relay sessions for source and target hosts.",
      });
    }

    const handoffId = opts.handoffId?.trim() || `handoff-${this.nowMs()}`;
    try {
      if (!pinned.isCurrent(pinned.workspaceId)) {
        return Object.freeze({ ok: false as const, error: "Context switched before pack." });
      }
      let targetProjects = targetShell.getSnapshot().projects;
      if (
        targetProjects.length === 0 &&
        typeof targetShell.connect === "function" &&
        targetShell.getRelayClient?.().getState() === "idle"
      ) {
        await targetShell.connect();
        targetProjects = targetShell.getSnapshot().projects;
      }
      if (!pinned.isCurrent(pinned.workspaceId)) {
        return Object.freeze({ ok: false as const, error: "Context switched before pack." });
      }
      const permittedProject =
        targetProjects.find((p) => p.projectId.trim() === targetProjectId) ?? null;
      if (!permittedProject) {
        return Object.freeze({
          ok: false as const,
          error: "Selected destination project is not permitted on the target host.",
        });
      }
      opts.onStage?.("packing");
      const packed = await sourceShell.packThreadHandoff({
        handoffId,
        threadId,
        targetDevice,
      });
      if (!pinned.isCurrent(pinned.workspaceId)) {
        return Object.freeze({ ok: false as const, error: "Context switched during pack." });
      }
      opts.onStage?.("transferring");
      opts.onStage?.("applying");
      const applied = await targetShell.applyThreadHandoff({
        envelope: packed.envelope,
        projectId: permittedProject.projectId.trim(),
      });
      if (!pinned.isCurrent(pinned.workspaceId)) {
        return Object.freeze({ ok: false as const, error: "Context switched during apply." });
      }
      return Object.freeze({
        ok: true as const,
        handoffId: applied.handoffId || packed.handoffId || handoffId,
        targetDeviceId: targetDevice.deviceId,
        targetDeviceGeneration: targetDevice.deviceGeneration,
        targetThreadId: applied.threadId,
        worktreePath: applied.worktreePath,
        branch: applied.branch,
      });
    } catch (err) {
      return Object.freeze({
        ok: false as const,
        error: err instanceof Error ? err.message : "Thread handoff failed.",
      });
    } finally {
      this.agentDms.releaseHostShell(sourceDevice.deviceId);
      this.agentDms.releaseHostShell(targetDevice.deviceId);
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

  private currentWarmResumeFenceKey(pinned?: PinnedAccountContext | null): string | null {
    const ctx = pinned === undefined ? this.accounts.pinContext() : pinned;
    if (!ctx) return null;
    return `${ctx.loginId}:${ctx.workspaceId ?? ""}:${ctx.viewGeneration}`;
  }

  private clearWarmResumeCache(): void {
    this.cachedWarmResumeFenceKey = null;
    this.cachedDirectoryDevices = Object.freeze([]);
    this.cachedPinnedHosts = Object.freeze([]);
    this.cachedThreadsByDevice.clear();
    this.inFlightWarmResume = null;
    this.inFlightWarmResumeFenceKey = null;
    this.lastWarmResumeSummary = null;
  }

  /**
   * Fast warm resume after a dropped connection or foreground return:
   * 1. Coalesces concurrent callers within the same pinned context onto a single in-flight network
   *    state read and host refresh.
   * 2. Short-circuits immediately when OS network state reports offline.
   * 3. Uses bounded per-host reconnect timeouts so an offline host never blocks healthy hosts.
   * 4. Reconciles host directory (including all security/PQ fields), environment configs
   *    (`createThreadListEnvironmentsAtom`), and per-host thread lists via shallow equality so
   *    idle hosts with unchanged state skip rebuilding thread-list arrays and avoid waking rows.
   * 5. Strictly fences cached summaries and in-flight joins to the pinned login/workspace/view
   *    generation so switching contexts or signing out never exposes prior context data.
   */
  async resumeAfterDrop(
    options: MobileWarmResumeOptions = {},
  ): Promise<MobileWarmResumeSummary> {
    const pinnedAtEntry = this.accounts.pinContext();
    const fenceAtEntry = this.currentWarmResumeFenceKey(pinnedAtEntry);

    if (
      fenceAtEntry !== null &&
      this.inFlightWarmResume !== null &&
      this.inFlightWarmResumeFenceKey === fenceAtEntry
    ) {
      const shared = await this.inFlightWarmResume;
      if (!pinnedAtEntry?.isCurrent(pinnedAtEntry.workspaceId)) {
        return Object.freeze({
          status: "stale_context",
          contextFenceKey: null,
          coalesced: true,
          networkOnline: shared.networkOnline,
          directoryRebuilt: false,
          pinnedRebuilt: false,
          environmentsRebuilt: false,
          threadListsRebuilt: 0,
          wokenRowIds: Object.freeze([]),
          devices: Object.freeze([]),
          pinnedHosts: Object.freeze([]),
          threadsByDevice: Object.freeze({}),
          reconnectBatch: null,
          elapsedMs: shared.elapsedMs,
        });
      }
      return Object.freeze({ ...shared, coalesced: true });
    }

    const startedMs = this.nowMs();
    const run = (async (): Promise<MobileWarmResumeSummary> => {
      const pinned = pinnedAtEntry;
      const fenceKey = fenceAtEntry;
      if (!pinned || !fenceKey) {
        this.clearWarmResumeCache();
        return Object.freeze({
          status: "unauthenticated",
          contextFenceKey: null,
          coalesced: false,
          networkOnline: false,
          directoryRebuilt: false,
          pinnedRebuilt: false,
          environmentsRebuilt: false,
          threadListsRebuilt: 0,
          wokenRowIds: Object.freeze([]),
          devices: Object.freeze([]),
          pinnedHosts: Object.freeze([]),
          threadsByDevice: Object.freeze({}),
          reconnectBatch: null,
          elapsedMs: Math.max(0, this.nowMs() - startedMs),
        });
      }

      if (this.cachedWarmResumeFenceKey !== fenceKey) {
        this.cachedWarmResumeFenceKey = fenceKey;
        this.cachedDirectoryDevices = Object.freeze([]);
        this.cachedPinnedHosts = Object.freeze([]);
        this.cachedThreadsByDevice.clear();
        this.lastWarmResumeSummary = null;
      }

      const staleSummary = (networkOnline: boolean): MobileWarmResumeSummary =>
        Object.freeze({
          status: "stale_context",
          contextFenceKey: null,
          coalesced: false,
          networkOnline,
          directoryRebuilt: false,
          pinnedRebuilt: false,
          environmentsRebuilt: false,
          threadListsRebuilt: 0,
          wokenRowIds: Object.freeze([]),
          devices: Object.freeze([]),
          pinnedHosts: Object.freeze([]),
          threadsByDevice: Object.freeze({}),
          reconnectBatch: null,
          elapsedMs: Math.max(0, this.nowMs() - startedMs),
        });

      const netState = await this.networkState.readNetworkState();
      if (!pinned.isCurrent(pinned.workspaceId) || this.currentWarmResumeFenceKey() !== fenceKey) {
        return staleSummary(netState.isConnected !== false);
      }

      if (netState.isConnected === false) {
        const offlineSummary: MobileWarmResumeSummary = Object.freeze({
          status: "offline",
          contextFenceKey: fenceKey,
          coalesced: false,
          networkOnline: false,
          directoryRebuilt: false,
          pinnedRebuilt: false,
          environmentsRebuilt: false,
          threadListsRebuilt: 0,
          wokenRowIds: Object.freeze([]),
          devices:
            this.cachedWarmResumeFenceKey === fenceKey
              ? this.cachedDirectoryDevices
              : Object.freeze([]),
          pinnedHosts:
            this.cachedWarmResumeFenceKey === fenceKey
              ? this.cachedPinnedHosts
              : Object.freeze([]),
          threadsByDevice:
            this.cachedWarmResumeFenceKey === fenceKey
              ? Object.freeze(Object.fromEntries(this.cachedThreadsByDevice))
              : Object.freeze({}),
          reconnectBatch: null,
          elapsedMs: Math.max(0, this.nowMs() - startedMs),
        });
        this.lastWarmResumeSummary = offlineSummary;
        return offlineSummary;
      }

      const [dirRes, nextPins] = await Promise.all([
        this.fetchHostDirectory(),
        this.listPinnedHosts({ expectedContext: pinned }),
      ]);
      if (!pinned.isCurrent(pinned.workspaceId) || this.currentWarmResumeFenceKey() !== fenceKey) {
        return staleSummary(true);
      }

      const nextDevices =
        dirRes.kind === "ok" ? dirRes.directory.devices : this.cachedDirectoryDevices;
      const dirReconciled = reconcileHostDirectorySnapshot(this.cachedDirectoryDevices, nextDevices);
      const pinReconciled = reconcilePinnedHostSnapshot(this.cachedPinnedHosts, nextPins);
      this.cachedWarmResumeFenceKey = fenceKey;
      this.cachedDirectoryDevices = dirReconciled.devices;
      this.cachedPinnedHosts = pinReconciled.pinnedHosts;

      const deviceIds =
        options.targetDeviceIds ?? this.agentDms.listOpenHostShellDeviceIds();
      const timeoutMs = options.hostTimeoutMs ?? this.warmResumeHostTimeoutMs;

      const reconnectBatch =
        deviceIds.length > 0
          ? await runBoundedHostReconnectBatch({
              deviceIds,
              timeoutMs,
              nowMs: this.nowMs,
              reconnectHost: async (deviceId) => {
                if (options.reconnectHost) {
                  await options.reconnectHost(deviceId);
                  return;
                }
                const shellStore = this.agentDms.getHostShellStore(deviceId);
                if (!shellStore) return;
                const snap = shellStore.getSnapshot();
                if (!snap.connected || !snap.hostOnline) {
                  await shellStore.connect();
                }
              },
            })
          : null;

      if (!pinned.isCurrent(pinned.workspaceId) || this.currentWarmResumeFenceKey() !== fenceKey) {
        return staleSummary(true);
      }

      // Reconcile environment stability via mirrored `createThreadListEnvironmentsAtom`
      const reconnectedSet = new Set(reconnectBatch?.reconnectedIds ?? []);
      const envSnapshots: HostEnvironmentStabilitySnapshot[] = this.cachedDirectoryDevices.map(
        (dev) => {
          const rawProviders = dev.capabilities?.providers;
          const providers = Array.isArray(rawProviders)
            ? rawProviders.filter((p): p is string => typeof p === "string" && p.trim().length > 0)
            : [];
          const shell = this.agentDms.getHostShellStore(dev.deviceId);
          const connected =
            reconnectedSet.has(dev.deviceId) ||
            reconnectedSet.has(dev.deviceId.toLowerCase()) ||
            Boolean(shell?.getSnapshot().connected && shell?.getSnapshot().hostOnline);
          return {
            deviceId: dev.deviceId,
            providers,
            connected,
          };
        },
      );
      const envReconciled = this.environmentTracker.reconcile(envSnapshots);

      // Reconcile per-host thread summaries with shallow equality so idle hosts skip row wakes
      let threadListsRebuilt = 0;
      const wokenRowIds: string[] = [];
      const devicesToCheck = new Set<string>([
        ...deviceIds.map((id) => id.toLowerCase()),
        ...this.agentDms.listOpenHostShellDeviceIds(),
      ]);
      for (const devId of devicesToCheck) {
        const nextThreads =
          options.readHostThreads?.(devId) ??
          this.agentDms.getHostShellStore(devId)?.getSnapshot().threads ??
          null;
        if (!nextThreads) continue;
        const priorThreads = this.cachedThreadsByDevice.get(devId);
        if (!priorThreads) {
          this.cachedThreadsByDevice.set(devId, nextThreads);
          continue;
        }
        const reconciled = reconcileHostThreadListSnapshot(priorThreads, nextThreads);
        this.cachedThreadsByDevice.set(devId, reconciled.threads);
        if (reconciled.rebuilt) {
          threadListsRebuilt += 1;
          wokenRowIds.push(...reconciled.wokenRowIds);
        }
      }

      const summary: MobileWarmResumeSummary = Object.freeze({
        status: "resumed",
        contextFenceKey: fenceKey,
        coalesced: false,
        networkOnline: true,
        directoryRebuilt: dirReconciled.rebuilt,
        pinnedRebuilt: pinReconciled.rebuilt,
        environmentsRebuilt: envReconciled.rebuilt,
        threadListsRebuilt,
        wokenRowIds: Object.freeze(wokenRowIds),
        devices: this.cachedDirectoryDevices,
        pinnedHosts: this.cachedPinnedHosts,
        threadsByDevice: Object.freeze(Object.fromEntries(this.cachedThreadsByDevice)),
        reconnectBatch,
        elapsedMs: Math.max(0, this.nowMs() - startedMs),
      });
      this.lastWarmResumeSummary = summary;
      return summary;
    })().finally(() => {
      if (this.inFlightWarmResume === run) {
        this.inFlightWarmResume = null;
        this.inFlightWarmResumeFenceKey = null;
      }
    });

    if (fenceAtEntry !== null) {
      this.inFlightWarmResume = run;
      this.inFlightWarmResumeFenceKey = fenceAtEntry;
    }
    return run;
  }

  getLastWarmResumeSummary(): MobileWarmResumeSummary | null {
    const currentFence = this.currentWarmResumeFenceKey();
    if (!currentFence || !this.lastWarmResumeSummary) {
      return null;
    }
    if (this.lastWarmResumeSummary.contextFenceKey !== currentFence) {
      return null;
    }
    return this.lastWarmResumeSummary;
  }

  async destroy(): Promise<void> {
    this.unsubAccounts();
    this.clearWarmResumeCache();
    this.environmentTracker.dispose();
    this.agentDms.disposeAll();
    this.controlKeys.clearInMemoryHandles();
    this._controller?.destroy();
    await this.connection.disconnect("mobile_shutdown");
    this.clearMemoryCachesCb?.();
    await this.lastView?.flush();
    this.accounts.destroy();
    await this.vaultV2Credentials?.destroy();
  }
}
