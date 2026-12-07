import type { ProjectProviderTarget } from "../../../../packages/contracts/src/project-providers.ts";
import type { LocalProviderUsage } from "../../../../../src/host/engine-adapter/provider-usage-types.ts";
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { copySanitizedDebugLog, subscribeDesktopCopyDebugLogMenu } from "../lib/debug-log.ts";
import {
  applyDesktopAppInfo,
  applyDesktopUpdateCheckResult,
  applyDesktopUpdateState,
  checkWebBuildUpdate,
  createInitialAppUpdatesState,
  detectDesktopUpdatesBridge,
  readRunningWebAssets,
  type AppUpdatesViewState,
  type DesktopUpdatesBridgeLike,
} from "./app-version-updates.ts";

export interface AppUpdatesContextValue {
  readonly state: AppUpdatesViewState;
  readonly usageBridge?: DesktopUpdatesBridgeLike | null;
  readonly popoverOpen: boolean;
  readonly setPopoverOpen: (open: boolean) => void;
  readonly checkForUpdates: () => Promise<void>;
  readonly downloadDesktopUpdate: () => Promise<void>;
  readonly installDesktopUpdate: () => Promise<void>;
  readonly reloadWebApp: () => void;
}

const AppUpdatesContext = createContext<AppUpdatesContextValue | null>(null);

export interface AppUpdatesProviderProps {
  readonly children: ReactNode;
  readonly bridgeOverride?: DesktopUpdatesBridgeLike | null;
}

export function AppUpdatesProvider({ children, bridgeOverride }: AppUpdatesProviderProps) {
  const bridge = useMemo(
    () => (bridgeOverride !== undefined ? bridgeOverride : detectDesktopUpdatesBridge()),
    [bridgeOverride],
  );
  const [state, setState] = useState<AppUpdatesViewState>(() =>
    createInitialAppUpdatesState({ runtime: bridge ? "desktop" : "web" }),
  );
  const [popoverOpen, setPopoverOpen] = useState(false);
  const inFlightRef = useRef<Promise<void> | null>(null);
  const stateRef = useRef(state);
  stateRef.current = state;
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Load installed Desktop + bundled engine metadata and current updater state on mount (pure local IPC).
  useEffect(() => {
    if (!bridge) return;
    let active = true;
    void bridge
      .getAppInfo()
      .then((res) => {
        if (!active || !mountedRef.current || !res.ok) return;
        setState((prev) => applyDesktopAppInfo(prev, res.data));
      })
      .catch(() => {});

    if (typeof bridge.getUpdateState === "function") {
      void bridge
        .getUpdateState()
        .then((res) => {
          if (!active || !mountedRef.current || !res.ok) return;
          setState((prev) => applyDesktopUpdateState(prev, res.data));
        })
        .catch(() => {});
    }

    const unsub =
      typeof bridge.onUpdateStateChanged === "function"
        ? bridge.onUpdateStateChanged((next) => {
            if (!active || !mountedRef.current) return;
            setState((prev) => applyDesktopUpdateState(prev, next));
          })
        : null;

    return () => {
      active = false;
      unsub?.();
    };
  }, [bridge]);

  const checkForUpdates = useCallback(async () => {
    if (inFlightRef.current) {
      await inFlightRef.current;
      return;
    }

    const run = (async () => {
      if (mountedRef.current && stateRef.current.status !== "downloading") {
        setState((prev) => Object.freeze({ ...prev, status: "checking", errorMessage: null }));
      }
      if (bridge) {
        try {
          const res = await bridge.checkForUpdates();
          if (!mountedRef.current) return;
          if (res.ok) {
            if (typeof bridge.getUpdateState === "function") {
              const latestState = await bridge.getUpdateState().catch(() => null);
              if (mountedRef.current && latestState?.ok) {
                setState((prev) => applyDesktopUpdateState(prev, latestState.data));
                return;
              }
            }
            setState((prev) => applyDesktopUpdateCheckResult(prev, res.data));
          } else {
            setState((prev) =>
              Object.freeze({
                ...prev,
                status: "error",
                checkedAt: new Date().toISOString(),
                errorContext: "check",
                canRetry: true,
                errorMessage: res.error.message || "Could not check for updates.",
              }),
            );
          }
        } catch {
          if (!mountedRef.current) return;
          setState((prev) =>
            Object.freeze({
              ...prev,
              status: "error",
              checkedAt: new Date().toISOString(),
              errorContext: "check",
              canRetry: true,
              errorMessage: "Could not check for updates.",
            }),
          );
        }
        return;
      }

      const base = (import.meta.env as Record<string, string | undefined>).BASE_URL ?? "/";
      const runningAssets = readRunningWebAssets(base);
      const outcome = await checkWebBuildUpdate({
        base,
        runningAssets,
        fetchPage: async () => {
          const response = await fetch(window.location.pathname, {
            cache: "no-store",
            credentials: "same-origin",
            headers: { accept: "text/html" },
          });
          return response.ok ? await response.text() : null;
        },
      });
      if (!mountedRef.current) return;
      setState((prev) =>
        Object.freeze({
          ...prev,
          status: outcome.status,
          checkedAt: outcome.checkedAt,
          errorMessage: outcome.errorMessage,
        }),
      );
    })().finally(() => {
      if (inFlightRef.current === run) {
        inFlightRef.current = null;
      }
    });

    inFlightRef.current = run;
    await run;
  }, [bridge]);

  const downloadDesktopUpdate = useCallback(async () => {
    if (!bridge || typeof bridge.downloadUpdate !== "function") return;
    try {
      const res = await bridge.downloadUpdate();
      if (!mountedRef.current) return;
      if (res.ok) {
        setState((prev) => applyDesktopUpdateState(prev, res.data.state));
      } else {
        setState((prev) =>
          Object.freeze({
            ...prev,
            status: prev.latestVersion ? "update_available" : "error",
            errorContext: "download",
            canRetry: prev.latestVersion !== null,
            errorMessage: res.error.message || "Could not download update.",
          }),
        );
      }
    } catch {
      if (!mountedRef.current) return;
      setState((prev) =>
        Object.freeze({
          ...prev,
          status: prev.latestVersion ? "update_available" : "error",
          errorContext: "download",
          canRetry: prev.latestVersion !== null,
          errorMessage: "Could not download update.",
        }),
      );
    }
  }, [bridge]);

  const installDesktopUpdate = useCallback(async () => {
    if (!bridge || typeof bridge.installUpdate !== "function") return;
    const expectedVersion = stateRef.current.downloadedVersion ?? undefined;
    try {
      const res = await bridge.installUpdate(expectedVersion ? { expectedVersion } : undefined);
      if (!mountedRef.current) return;
      if (res.ok) {
        setState((prev) => applyDesktopUpdateState(prev, res.data.state));
      } else {
        setState((prev) =>
          Object.freeze({
            ...prev,
            errorContext: "install",
            canRetry: true,
            errorMessage: res.error.message || "Could not restart to install update.",
          }),
        );
      }
    } catch {
      if (!mountedRef.current) return;
      setState((prev) =>
        Object.freeze({
          ...prev,
          errorContext: "install",
          canRetry: true,
          errorMessage: "Could not restart to install update.",
        }),
      );
    }
  }, [bridge]);

  // Wire native macOS / Desktop menu "CommonSwarm -> Check for Updates…" to the exact same flow.
  useEffect(() => {
    if (!bridge) return;
    const unsubscribe = bridge.onCheckForUpdatesRequested(() => {
      if (!mountedRef.current) return;
      setPopoverOpen(true);
      void checkForUpdates();
    });
    return () => {
      unsubscribe();
    };
  }, [bridge, checkForUpdates]);

  // Wire Desktop Help -> "Copy Debug Log" menu item to export merged main + renderer sanitized logs.
  useEffect(() => {
    return subscribeDesktopCopyDebugLogMenu(() => {
      if (!mountedRef.current) return;
      void copySanitizedDebugLog({ appVersion: state.appVersion });
    });
  }, [state.appVersion]);

  const reloadWebApp = useCallback(() => {
    if (typeof window !== "undefined") {
      window.location.reload();
    }
  }, []);

  const value = useMemo<AppUpdatesContextValue>(
    () => ({
      state,
      usageBridge: bridge,
      popoverOpen,
      setPopoverOpen,
      checkForUpdates,
      downloadDesktopUpdate,
      installDesktopUpdate,
      reloadWebApp,
    }),
    [state, bridge, popoverOpen, checkForUpdates, downloadDesktopUpdate, installDesktopUpdate, reloadWebApp],
  );

  return <AppUpdatesContext.Provider value={value}>{children}</AppUpdatesContext.Provider>;
}

const FALLBACK_STATE = createInitialAppUpdatesState({ runtime: "web" });
const FALLBACK_CONTEXT: AppUpdatesContextValue = {
  state: FALLBACK_STATE,
  popoverOpen: false,
  setPopoverOpen: () => {},
  checkForUpdates: async () => {},
  downloadDesktopUpdate: async () => {},
  installDesktopUpdate: async () => {},
  reloadWebApp: () => {},
};

export function useAppUpdates(): AppUpdatesContextValue {
  return useContext(AppUpdatesContext) ?? FALLBACK_CONTEXT;
}

export function useHasAppUpdatesProvider(): boolean {
  return useContext(AppUpdatesContext) !== null;
}

export const ProviderUsageTarget = createContext<ProjectProviderTarget | null>(null);

export function useLocalProviderUsage() {
  const target = useContext(ProviderUsageTarget);
  const { state, usageBridge } = useAppUpdates();
  const [snapshot, setSnapshot] = useState<{ target: ProjectProviderTarget; rows: LocalProviderUsage[] | null } | null>(null);
  useEffect(() => {
    if (!target || !usageBridge?.readProviderUsage) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function read() {
      if (!target || !usageBridge?.readProviderUsage) return;
      const result = await usageBridge.readProviderUsage(target).catch(() => null);
      if (!active) return;
      setSnapshot({ target, rows: result?.ok ? result.data : null });
      timer = setTimeout(() => void read(), 30_000);
    }
    void read();
    return () => { active = false; clearTimeout(timer); };
  }, [target, usageBridge, state.checkedAt]);
  if (!target || !usageBridge?.readProviderUsage) return null;
  return snapshot?.target === target ? snapshot.rows : undefined;
}
