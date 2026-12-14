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
  createMobilePqCryptoProvider,
  loadOptionalCommonSwarmControlKeyModule,
} from "../modules/commonswarm-control-key/index.ts";
import { MOBILE_UNIVERSAL_LINK_ORIGIN } from "./constants.ts";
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
import type {
  PqCryptoProvider,
  RelayWebSocketFactory,
  RelayWebSocketLike,
} from "../../../packages/session-client/src/index.ts";

/**
 * React Native's iOS `RCTWebSocketModule` synthesizes `Origin: https://<ws-host>`
 * (e.g. `https://api.commonswarm.com`) when no `Origin` header is provided, which
 * `services/host-relay` rejects because its allowlist expects the app origin
 * (`https://commonswarm.com`). Passing `{ headers: { Origin } }` ensures native iOS
 * and Android sockets authenticate cleanly against the production relay allowlist.
 */
export function createMobileRelayWebSocketFactory(
  origin: string = MOBILE_UNIVERSAL_LINK_ORIGIN,
): RelayWebSocketFactory {
  return (url: string): RelayWebSocketLike => {
    const WsCtor = globalThis.WebSocket as unknown as new (
      u: string,
      protocols?: string | string[] | null,
      options?: { readonly headers?: Readonly<Record<string, string>> },
    ) => RelayWebSocketLike;
    if (typeof WsCtor !== "function") {
      throw new Error("WebSocket global is unavailable on this mobile runtime.");
    }
    return new WsCtor(url, undefined, { headers: { origin } });
  };
}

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

/**
 * Bind the local `CommonSwarmControlKey` Apple CryptoKit PQ primitives into a Hermes-safe
 * `PqCryptoProvider`. Fails closed if any native PQ primitive is unavailable.
 */
export function createProductionPqCryptoProvider(): PqCryptoProvider {
  return createMobilePqCryptoProvider(
    loadOptionalCommonSwarmControlKeyModule(requireOptionalNativeModule),
  );
}

declare const process:
  | {
      readonly env?: Record<string, string | undefined>;
    }
  | undefined;

export function createProductionMobileHost(
  overrides: Partial<MobileHostOptions> = {},
): MobileHost {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const env: Record<string, string | undefined> = {
    ...(proc?.env ?? {}),
    ...(typeof process !== "undefined" && process.env && process.env.EXPO_PUBLIC_SUPABASE_URL
      ? { EXPO_PUBLIC_SUPABASE_URL: process.env.EXPO_PUBLIC_SUPABASE_URL }
      : {}),
    ...(typeof process !== "undefined" && process.env && process.env.EXPO_PUBLIC_SUPABASE_ANON_KEY
      ? { EXPO_PUBLIC_SUPABASE_ANON_KEY: process.env.EXPO_PUBLIC_SUPABASE_ANON_KEY }
      : {}),
    ...(typeof process !== "undefined" && process.env && process.env.EXPO_PUBLIC_MCP_ORIGIN
      ? { EXPO_PUBLIC_MCP_ORIGIN: process.env.EXPO_PUBLIC_MCP_ORIGIN }
      : {}),
  };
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
    pqProvider: overrides.pqProvider ?? createProductionPqCryptoProvider(),
    useProductionBindingResolver: overrides.agentDmBindingResolver === undefined,
    agentDmWebSocketFactory:
      overrides.agentDmWebSocketFactory ?? createMobileRelayWebSocketFactory(),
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
