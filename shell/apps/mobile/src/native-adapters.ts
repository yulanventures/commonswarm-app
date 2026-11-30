/**
 * Production native bindings wiring CommonSwarm Mobile directly to real Expo SDK modules:
 * - `expo-secure-store` (OS Keychain / Android Keystore with AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY)
 * - `expo-web-browser` (ASWebAuthenticationSession / Custom Tabs S256 PKCE)
 * - `expo-linking` (Universal Links / App Links / `commonswarm://` deep links)
 * - `expo-constants` (validated public deployment config)
 */
import Constants from "expo-constants";
import * as Linking from "expo-linking";
import * as SecureStore from "expo-secure-store";
import * as WebBrowser from "expo-web-browser";
import {
  createExpoLinkingPort,
  createExpoSecureStorePort,
  createExpoWebBrowserPort,
  resolveExpoPublicConfig,
} from "./expo-adapter-factories.ts";
import { MobileHost, type MobileHostOptions, type MobileLinkingPort } from "./mobile-host.ts";

export function createProductionSecureStorePort() {
  return createExpoSecureStorePort(SecureStore);
}

export function createProductionWebBrowserPort() {
  return createExpoWebBrowserPort(WebBrowser);
}

export function createProductionLinkingPort(): MobileLinkingPort {
  return createExpoLinkingPort(Linking);
}

export function createProductionMobileHost(
  overrides: Partial<MobileHostOptions> = {},
): MobileHost {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const env = proc?.env ?? {};
  const config = overrides.config ?? resolveExpoPublicConfig(Constants, env, overrides.configOptions);
  return new MobileHost({
    ...overrides,
    config,
    secureStore: overrides.secureStore ?? createProductionSecureStorePort(),
    webBrowser: overrides.webBrowser ?? createProductionWebBrowserPort(),
  });
}
