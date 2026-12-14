import React, { useEffect, useRef, useState } from "react";
import { ActivityIndicator, StatusBar, View } from "react-native";
import { GestureHandlerRootView } from "react-native-gesture-handler";
import { KeyboardProvider } from "react-native-keyboard-controller";
import { SafeAreaProvider } from "react-native-safe-area-context";
import * as Linking from "expo-linking";
import * as SplashScreen from "expo-splash-screen";
import { createStaticNavigation } from "@react-navigation/native";
import { RegistryContext, useAtomValue } from "@effect/atom-react";

import { OverlayPortalHost } from "./components/ui/OverlayPortal";
import * as Dialog from "./components/ui/Dialog";
import { CloudAuthProvider, useCommonSwarmAuth } from "./features/cloud/CloudAuthProvider";
import { ConnectOnboardingRouteScreen } from "./features/cloud/ConnectOnboardingRouteScreen";
import {
  AppearancePreferencesProvider,
  useAppearancePreferences,
} from "./features/settings/appearance/AppearancePreferencesProvider";
import { ThreadArrangementHost } from "./features/threads/ThreadArrangementSheet";
import { I18nProvider } from "./i18n/I18nProvider";
import { useMobileNavigationTheme } from "./lib/useMobileNavigationTheme";
import { NativeLayoutMetricsProvider } from "./native/native-layout-metrics";
import { RootStack } from "./Stack";
import { appAtomRegistry } from "./state/atom-registry";
import { shellCachesReadAtom } from "./state/shell";
import type { MobileHost, MobileLinkingPort } from "../mobile-host.ts";

const Navigation = createStaticNavigation(RootStack);

const appLinking = {
  prefixes: [Linking.createURL("/"), "commonswarm://", "https://commonswarm.com/app"],
};

const SPLASH_WAIT_MS = 1_500;

function SplashScreenCoordinator() {
  const { isReady } = useAppearancePreferences();
  const shellCachesRead = useAtomValue(shellCachesReadAtom);
  const [waitEnded, setWaitEnded] = useState(false);
  const hidden = useRef(false);

  useEffect(() => {
    const timer = setTimeout(() => setWaitEnded(true), SPLASH_WAIT_MS);
    return () => clearTimeout(timer);
  }, []);

  useEffect(() => {
    if (hidden.current) return;
    if ((isReady && shellCachesRead) || waitEnded) {
      hidden.current = true;
      void SplashScreen.hideAsync().catch(() => {});
    }
  }, [isReady, shellCachesRead, waitEnded]);

  return null;
}

function AppContent() {
  const { themeAppearance } = useAppearancePreferences();
  const navigationTheme = useMobileNavigationTheme();
  const { ready, authState } = useCommonSwarmAuth();
  const signedIn = authState.activeAccount !== null;

  return (
    <>
      <SplashScreenCoordinator />
      <GestureHandlerRootView style={{ flex: 1 }}>
        <KeyboardProvider statusBarTranslucent>
          <SafeAreaProvider>
            <StatusBar
              barStyle={themeAppearance === "dark" ? "light-content" : "dark-content"}
            />
            {!ready ? (
              <View style={{ flex: 1, backgroundColor: "#0b0c0f", justifyContent: "center" }}>
                <ActivityIndicator color="#d6f25c" />
              </View>
            ) : !signedIn ? (
              <ConnectOnboardingRouteScreen />
            ) : (
              <NativeLayoutMetricsProvider>
                <Navigation linking={appLinking} theme={navigationTheme} />
                <Dialog.Host />
                <ThreadArrangementHost />
              </NativeLayoutMetricsProvider>
            )}
            <OverlayPortalHost />
          </SafeAreaProvider>
        </KeyboardProvider>
      </GestureHandlerRootView>
    </>
  );
}

export interface MobileAppProps {
  readonly host?: MobileHost;
  readonly linking?: MobileLinkingPort;
}

export function MobileApp(props: MobileAppProps) {
  return (
    <RegistryContext.Provider value={appAtomRegistry}>
      <CloudAuthProvider host={props.host} linking={props.linking}>
        <AppearancePreferencesProvider>
          <I18nProvider>
            <AppContent />
          </I18nProvider>
        </AppearancePreferencesProvider>
      </CloudAuthProvider>
    </RegistryContext.Provider>
  );
}

export default MobileApp;
