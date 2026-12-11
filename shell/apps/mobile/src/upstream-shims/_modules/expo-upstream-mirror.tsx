/**
 * Scoped `expo` wrapper ONLY for mirrored upstream UI modules under `apps/mobile/upstream/src/`.
 *
 * Security invariants:
 * - Authored CommonSwarm modules (`apps/mobile/src/**`, `modules/commonswarm-control-key/**`)
 *   NEVER import this shim and always use real `expo` directly.
 * - Real Expo modules (`Expo*`, `EX*`, `RCT*`) and `CommonSwarm*` native modules ALWAYS delegate
 *   strictly to `RealExpo.requireNativeModule` / `RealExpo.requireNativeView` (fail-closed).
 * - Only absent upstream-only native UI control modules (which do not exist in the CommonSwarm
 *   native target) fall back to safe no-op UI stubs so stock screens boot cleanly on Simulator/iOS.
 */
import React from "react";
import { View } from "react-native";
import * as RealExpo from "expo";

export * from "expo";

const PROTECTED_MODULE_PREFIXES = ["CommonSwarm", "Expo", "EX", "RCT"];

function isProtectedNativeModule(moduleName: string): boolean {
  return PROTECTED_MODULE_PREFIXES.some((prefix) => moduleName.startsWith(prefix));
}

function createUnavailableUiControlsStub(moduleName: string): Record<string, unknown> {
  const base: Record<string, unknown> = {
    is24HourFormat: () => false,
    isProtectedDataAvailable: async () => false,
    addListener: () => ({ remove() {} }),
    removeAllListeners: () => {},
    setAudioSessionActive: async () => {},
    openFile: async () => {},
    presentFile: async () => {},
    presentVideo: async () => {},
    shareFile: async () => {},
    saveToMediaLibrary: async () => {},
    ViewPrototypes: Object.freeze({}),
  };
  return new Proxy(base, {
    get(target, prop) {
      if (typeof prop === "string" && prop in target) {
        return target[prop];
      }
      if (typeof prop === "symbol") {
        return undefined;
      }
      return (..._args: unknown[]) => {
        if (typeof prop === "string" && prop.startsWith("is")) {
          return false;
        }
        return Promise.reject(new Error(`Optional UI control module ${moduleName}.${String(prop)} is unavailable.`));
      };
    },
  });
}

function FallbackNativeView(props: { readonly style?: unknown; readonly children?: React.ReactNode }) {
  return <View style={props.style as never}>{props.children}</View>;
}

export function requireNativeModule<ModuleType = unknown>(moduleName: string): ModuleType {
  if (isProtectedNativeModule(moduleName)) {
    return RealExpo.requireNativeModule<ModuleType>(moduleName);
  }
  const existing = RealExpo.requireOptionalNativeModule<ModuleType>(moduleName);
  if (existing != null) {
    return existing;
  }
  return createUnavailableUiControlsStub(moduleName) as unknown as ModuleType;
}

export function requireNativeView<P = Record<string, unknown>>(
  moduleName: string,
  viewName?: string,
): React.ComponentType<P> {
  if (isProtectedNativeModule(moduleName)) {
    return viewName !== undefined
      ? RealExpo.requireNativeView<P>(moduleName, viewName)
      : RealExpo.requireNativeView<P>(moduleName);
  }
  const existing = RealExpo.requireOptionalNativeModule(moduleName);
  if (existing != null) {
    return viewName !== undefined
      ? RealExpo.requireNativeView<P>(moduleName, viewName)
      : RealExpo.requireNativeView<P>(moduleName);
  }
  return FallbackNativeView as unknown as React.ComponentType<P>;
}
