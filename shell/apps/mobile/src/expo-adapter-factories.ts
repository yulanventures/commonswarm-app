/**
 * Production adapter factories binding CommonSwarm Mobile security ports directly to
 * `expo-secure-store`, `expo-web-browser`, `expo-linking`, and `expo-constants`.
 */
import type { PublicShellConfig, ValidatePublicShellConfigOptions } from "../../../packages/contracts/src/index.ts";
import { validatePublicShellConfig } from "../../../packages/contracts/src/index.ts";
import {
  createNativeControlKeyHandleProvider,
  loadOptionalCommonSwarmControlKeyModule,
  type CommonSwarmControlKeyNativeModule,
  type OptionalNativeModuleLoader,
} from "../modules/commonswarm-control-key/index.ts";
import { MOBILE_KEYCHAIN_ACCESSIBILITY } from "./constants.ts";
import { createProductionMobileBindingResolver } from "./mobile-agent-dm-manager.ts";
import type { MobileAuthSessionOptions, MobileAuthSessionResult, MobileWebBrowserPort } from "./mobile-auth.ts";
import { MobileHost, type MobileHostOptions, type MobileLinkingPort, type MobileLinkingSubscriptionLike } from "./mobile-host.ts";
import type { NativeKeyHandleProvider } from "./secure-control-key-store.ts";
import {
  MobileStorageSecurityError,
  type MobileSecureStoreOptions,
  type MobileSecureStorePort,
} from "./secure-storage.ts";

export interface ExpoSecureStoreModuleLike {
  readonly AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: number;
  isAvailableAsync(): Promise<boolean>;
  getItem(key: string, options?: { keychainAccessible?: number }): string | null;
  setItem(key: string, value: string, options?: { keychainAccessible?: number }): void;
  deleteItemAsync(key: string, options?: { keychainAccessible?: number }): Promise<void>;
}

export interface ExpoWebBrowserModuleLike {
  openAuthSessionAsync(
    url: string,
    redirectUrl?: string | null,
    options?: { preferEphemeralSession?: boolean },
  ): Promise<{ readonly type: string; readonly url?: string }>;
}

export interface ExpoLinkingModuleLike {
  getInitialURL(): Promise<string | null>;
  addEventListener(type: "url", handler: (event: { url: string }) => void): MobileLinkingSubscriptionLike;
  clearInitialURL?(): void;
  openURL(url: string): Promise<true>;
}

export interface ExpoConstantsModuleLike {
  readonly expoConfig?: {
    readonly extra?: Record<string, unknown>;
  } | null;
}

/**
 * Wrap real `expo-secure-store` enforcing:
 * - Fail-closed availability until `isAvailableAsync()` resolves `true`.
 * - Mandatory `SecureStore.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY` on every read/write/delete.
 * - Immediate tombstone + awaited `deleteItemAsync()` tracking via `flushPendingDeletes()`
 *   so sign-out never resolves while a native Keychain/Keystore deletion is still in flight.
 */
export function createExpoSecureStorePort(secureStore: ExpoSecureStoreModuleLike): MobileSecureStorePort {
  const accessibilityConstant = secureStore.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY;
  if (typeof accessibilityConstant !== "number" || !Number.isFinite(accessibilityConstant)) {
    throw new MobileStorageSecurityError(
      "secure_store_unavailable",
      "expo-secure-store AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY constant is unavailable.",
    );
  }

  let verifiedAvailable = false;
  let opSeq = 0;
  const keyGen = new Map<string, number>();
  const deletedKeys = new Set<string>();
  const pendingDeletes = new Map<string, Promise<void>>();
  const failedDeletes = new Map<string, { readonly error: unknown; readonly options: { keychainAccessible: number } }>();

  const assertPolicy = (options: MobileSecureStoreOptions): { keychainAccessible: number } => {
    if (options.keychainAccessible !== MOBILE_KEYCHAIN_ACCESSIBILITY) {
      throw new MobileStorageSecurityError(
        "weak_keychain_accessibility",
        "Refused insecure keychain accessibility level.",
      );
    }
    return { keychainAccessible: accessibilityConstant };
  };

  return {
    isAvailable(): boolean {
      return verifiedAvailable;
    },
    async isAvailableAsync(): Promise<boolean> {
      const ok = await secureStore.isAvailableAsync();
      verifiedAvailable = ok === true;
      return verifiedAvailable;
    },
    getItem(key: string, options: MobileSecureStoreOptions): string | null {
      if (!verifiedAvailable) {
        throw new MobileStorageSecurityError("secure_store_unavailable", "SecureStore availability has not been verified.");
      }
      const nativeOpts = assertPolicy(options);
      if (deletedKeys.has(key)) return null;
      return secureStore.getItem(key, nativeOpts);
    },
    setItem(key: string, value: string, options: MobileSecureStoreOptions): void {
      if (!verifiedAvailable) {
        throw new MobileStorageSecurityError("secure_store_unavailable", "SecureStore availability has not been verified.");
      }
      const nativeOpts = assertPolicy(options);
      opSeq += 1;
      keyGen.set(key, opSeq);
      deletedKeys.delete(key);
      failedDeletes.delete(key);
      secureStore.setItem(key, value, nativeOpts);
    },
    deleteItem(key: string, options: MobileSecureStoreOptions): void {
      if (!verifiedAvailable) {
        throw new MobileStorageSecurityError("secure_store_unavailable", "SecureStore availability has not been verified.");
      }
      const nativeOpts = assertPolicy(options);
      opSeq += 1;
      const myGen = opSeq;
      keyGen.set(key, myGen);
      deletedKeys.add(key);
      failedDeletes.delete(key);

      const prior = pendingDeletes.get(key) ?? Promise.resolve();
      // Observe rejections immediately so native delete failures while remote logout is
      // pending can NEVER become unhandled rejections or vanish before flushPendingDeletes().
      const pending = prior
        .then(() => {
          if (keyGen.get(key) !== myGen) return;
          return secureStore.deleteItemAsync(key, nativeOpts);
        })
        .then(
          () => {
            if (keyGen.get(key) === myGen) {
              failedDeletes.delete(key);
            }
          },
          (error: unknown) => {
            if (keyGen.get(key) === myGen) {
              failedDeletes.set(key, { error, options: nativeOpts });
            }
          },
        )
        .finally(() => {
          if (pendingDeletes.get(key) === pending) {
            pendingDeletes.delete(key);
          }
        });
      pendingDeletes.set(key, pending);
    },
    async flushPendingDeletes(): Promise<void> {
      while (pendingDeletes.size > 0) {
        await Promise.all([...pendingDeletes.values()]);
      }
      if (failedDeletes.size === 0) return;

      const retained = [...failedDeletes.entries()];
      for (const [key, entry] of retained) {
        if (!deletedKeys.has(key)) {
          failedDeletes.delete(key);
          continue;
        }
        try {
          await secureStore.deleteItemAsync(key, entry.options);
          if (deletedKeys.has(key)) {
            failedDeletes.delete(key);
          }
        } catch (retryError) {
          if (deletedKeys.has(key)) {
            failedDeletes.set(key, { error: retryError, options: entry.options });
          }
        }
      }

      if (failedDeletes.size > 0) {
        const first = [...failedDeletes.values()][0]!;
        const detail = first.error instanceof Error ? first.error.message : String(first.error);
        throw new MobileStorageSecurityError(
          "secure_store_delete_failed",
          `Failed to delete ${failedDeletes.size} credential item(s) from OS keystore: ${detail}`,
        );
      }
    },
  };
}

/**
 * Wrap real `expo-web-browser` `openAuthSessionAsync` (`ASWebAuthenticationSession` on iOS,
 * Custom Tabs on Android; never embedded WebView).
 */
export function createExpoWebBrowserPort(webBrowser: ExpoWebBrowserModuleLike): MobileWebBrowserPort {
  return {
    async openAuthSessionAsync(
      authorizeUrl: string,
      redirectUrl: string,
      options?: MobileAuthSessionOptions,
    ): Promise<MobileAuthSessionResult> {
      const result = await webBrowser.openAuthSessionAsync(authorizeUrl, redirectUrl, {
        preferEphemeralSession: options?.preferEphemeralSession ?? false,
      });
      if (result.type === "success" && typeof result.url === "string" && result.url.length > 0) {
        return { type: "success", url: result.url };
      }
      if (result.type === "cancel") {
        return { type: "cancel" };
      }
      return { type: "dismiss" };
    },
  };
}

/**
 * Wrap real `expo-linking` for initial launch URL, live deep-link listener, and safe HTTPS openURL.
 */
export function createExpoLinkingPort(linking: ExpoLinkingModuleLike): MobileLinkingPort {
  return {
    getInitialURL: () => linking.getInitialURL(),
    addEventListener: (type, listener) => linking.addEventListener(type, listener),
    clearInitialURL: () => {
      linking.clearInitialURL?.();
    },
    openURL: async (rawUrl: string) => {
      const parsed = new URL(rawUrl);
      if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
        throw new Error("Refused non-HTTPS or credential-bearing external URL on mobile.");
      }
      return linking.openURL(parsed.toString());
    },
  };
}

/**
 * Resolve and validate public mobile deployment configuration from Expo `Constants.expoConfig.extra`
 * and `EXPO_PUBLIC_*` environment variables (public anon key only; rejects service_role & cleartext).
 */
export function resolveExpoPublicConfig(
  constants: ExpoConstantsModuleLike,
  env: Record<string, string | undefined> = {},
  options?: ValidatePublicShellConfigOptions,
): PublicShellConfig {
  const extra = constants.expoConfig?.extra ?? {};
  const apiUrl = env.EXPO_PUBLIC_SUPABASE_URL ?? extra.apiUrl;
  const anonKey = env.EXPO_PUBLIC_SUPABASE_ANON_KEY ?? extra.anonKey;
  const mcpOrigin = env.EXPO_PUBLIC_MCP_ORIGIN ?? extra.mcpOrigin;
  return validatePublicShellConfig({ apiUrl, anonKey, mcpOrigin }, options);
}

/**
 * Bind an optional Expo `CommonSwarmControlKey` native module (or loader such as
 * `requireOptionalNativeModule`) into a fail-closed `NativeKeyHandleProvider`.
 */
export function createExpoNativeKeyHandleProvider(
  nativeModuleOrLoader?: CommonSwarmControlKeyNativeModule | OptionalNativeModuleLoader | null,
): NativeKeyHandleProvider {
  if (typeof nativeModuleOrLoader === "function") {
    return createNativeControlKeyHandleProvider(
      loadOptionalCommonSwarmControlKeyModule(nativeModuleOrLoader),
    );
  }
  return createNativeControlKeyHandleProvider(nativeModuleOrLoader);
}

export interface ExpoProductionHostDependencies {
  readonly constants: ExpoConstantsModuleLike;
  readonly env?: Record<string, string | undefined>;
  readonly secureStore: ExpoSecureStoreModuleLike;
  readonly webBrowser: ExpoWebBrowserModuleLike;
  readonly nativeControlKeyModule?: CommonSwarmControlKeyNativeModule | OptionalNativeModuleLoader | null;
  /**
   * Strictly dark/opt-in PQC Slice D/E1 app-owned 256-bit local vault v2 configuration.
   * When omitted or `enabled !== true`, Mobile remains on legacy v1 SecureStore with zero
   * behavior change.
   */
  readonly vaultV2?: MobileHostOptions["vaultV2"];
}

/**
 * Pure Expo-SDK-injected implementation of `createProductionMobileHost()` enforcing
 * `requireNativeKeyHandle: true` and wiring the fail-closed `NativeKeyHandleProvider`,
 * `MobileSecureStorePort`, `MobileWebBrowserPort`, production binding resolver, Stage 2 beacons,
 * and optional strictly dark opt-in `vaultV2` configuration.
 */
export function createExpoProductionMobileHost(
  deps: ExpoProductionHostDependencies,
  overrides: Partial<MobileHostOptions> = {},
): MobileHost {
  const config = overrides.config ?? resolveExpoPublicConfig(deps.constants, deps.env ?? {}, overrides.configOptions);
  const candidateVaultV2 = overrides.vaultV2 !== undefined ? overrides.vaultV2 : deps.vaultV2;
  const resolvedVaultV2 = candidateVaultV2?.enabled === true ? candidateVaultV2 : undefined;
  const { vaultV2: _ignoredVaultV2, ...restOverrides } = overrides;
  const host = new MobileHost({
    ...restOverrides,
    ...(resolvedVaultV2 ? { vaultV2: resolvedVaultV2 } : {}),
    config,
    secureStore: overrides.secureStore ?? createExpoSecureStorePort(deps.secureStore),
    webBrowser: overrides.webBrowser ?? createExpoWebBrowserPort(deps.webBrowser),
    nativeKeyHandleProvider:
      overrides.nativeKeyHandleProvider !== undefined
        ? overrides.nativeKeyHandleProvider
        : createExpoNativeKeyHandleProvider(deps.nativeControlKeyModule),
    requireNativeKeyHandle: overrides.requireNativeKeyHandle ?? true,
    useProductionBindingResolver: overrides.agentDmBindingResolver === undefined,
    enableStatusBeacons: overrides.enableStatusBeacons ?? true,
  });
  if (!overrides.agentDmBindingResolver && !host.agentDms.getBindingResolver()) {
    host.agentDms.setBindingResolver(
      createProductionMobileBindingResolver({
        apiUrl: host.config.apiUrl,
        anonKey: host.config.anonKey,
        getAccessToken: (pinned, signal) => host.accounts.getValidAccessToken(pinned, { signal }),
        fetchFn: overrides.agentDmFetch,
        cryptoProvider: overrides.agentDmCryptoProvider ?? host.controlKeys.getCryptoProvider(),
        nowMs: overrides.now,
      }),
    );
  }
  return host;
}

/**
 * Production startup entrypoint for an Expo `MobileHost`. When dark opt-in `vaultV2` is
 * enabled, initializes/migrates the v2 vault strictly BEFORE `host.initialize()` so any
 * missing/weak handle or migration readback failure fails closed with the vault locked and
 * legacy v1 entries preserved intact.
 */
export async function initializeExpoProductionMobileHost(
  host: MobileHost,
): Promise<Awaited<ReturnType<MobileHost["initialize"]>>> {
  if (host.getVaultV2Status().enabled) {
    await host.initializeVaultV2();
  }
  return await host.initialize();
}
