/**
 * Production native bindings wiring CommonSwarm Mobile directly to real Expo SDK modules:
 * - `CommonSwarmControlKey` (local Expo native module: iOS Secure Enclave / Keychain & AndroidKeyStore)
 * - `expo-secure-store` (OS Keychain / Android Keystore with AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY)
 * - `expo-web-browser` (ASWebAuthenticationSession / Custom Tabs S256 PKCE)
 * - `expo-linking` (Universal Links / App Links / `commonswarm://` deep links)
 * - `expo-constants` (validated public deployment config)
 */
import { requireOptionalNativeModule } from "expo";
import Constants from "expo-constants";
import * as Linking from "expo-linking";
import * as SecureStore from "expo-secure-store";
import * as WebBrowser from "expo-web-browser";
import {
  createExpoLinkingPort,
  createExpoNativeKeyHandleProvider,
  createExpoSecureStorePort,
  createExpoWebBrowserPort,
  resolveExpoPublicConfig,
} from "./expo-adapter-factories.ts";
import { createProductionMobileBindingResolver } from "./mobile-agent-dm-manager.ts";
import { MobileHost, type MobileHostOptions, type MobileLinkingPort } from "./mobile-host.ts";
import type { NativeKeyHandleProvider } from "./secure-control-key-store.ts";

export function createProductionSecureStorePort() {
  return createExpoSecureStorePort(SecureStore);
}

export function createProductionWebBrowserPort() {
  return createExpoWebBrowserPort(WebBrowser);
}

export function createProductionLinkingPort(): MobileLinkingPort {
  return createExpoLinkingPort(Linking);
}

/**
 * Bind the local `CommonSwarmControlKey` Expo native module into a `NativeKeyHandleProvider`.
 * If the native binary was built without `CommonSwarmControlKey`, returns a fail-closed
 * provider throwing `SessionClientError("crypto_unavailable", ...)` rather than falling
 * back to extractable JWK export.
 */
export function createProductionNativeKeyHandleProvider(): NativeKeyHandleProvider {
  return createExpoNativeKeyHandleProvider(requireOptionalNativeModule);
}

export function createProductionMobileHost(
  overrides: Partial<MobileHostOptions> = {},
): MobileHost {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const env = proc?.env ?? {};
  const config = overrides.config ?? resolveExpoPublicConfig(Constants, env, overrides.configOptions);
  const host = new MobileHost({
    ...overrides,
    config,
    secureStore: overrides.secureStore ?? createProductionSecureStorePort(),
    webBrowser: overrides.webBrowser ?? createProductionWebBrowserPort(),
    nativeKeyHandleProvider:
      overrides.nativeKeyHandleProvider !== undefined
        ? overrides.nativeKeyHandleProvider
        : createProductionNativeKeyHandleProvider(),
    requireNativeKeyHandle: true,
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
