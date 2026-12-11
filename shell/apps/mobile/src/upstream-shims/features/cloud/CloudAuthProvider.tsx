import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { AppState } from "react-native";
import type { ShellAuthProvider } from "../../../../../../packages/contracts/src/index.ts";
import type { PqCryptoProvider, RelayWebSocketFactory } from "../../../../../../packages/session-client/src/index.ts";
import {
  EMPTY_MOBILE_STOCK_DIRECTORY_STATUS,
  startMobileStockDirectory,
  type MobileStockDirectoryController,
  type MobileStockDirectoryStatus,
} from "../../../lib/mobile-stock-directory.ts";
import type { MobileAuthStateSnapshot, MobileHost, MobileLinkingPort } from "../../../mobile-host.ts";
import {
  createMobileRelayWebSocketFactory,
  createProductionLinkingPort,
  createProductionMobileHost,
  createProductionPqCryptoProvider,
} from "../../../native-adapters.ts";
import { releaseRemoteStock } from "../../lib/stock-transport.ts";

export interface CommonSwarmAuthContextValue {
  readonly ready: boolean;
  readonly host: MobileHost | null;
  readonly authState: MobileAuthStateSnapshot;
  readonly stockStatus: MobileStockDirectoryStatus;
  readonly initError: string | null;
  readonly busy: boolean;
  readonly error: string | null;
  readonly signIn: (provider: ShellAuthProvider) => Promise<void>;
  readonly signOut: () => Promise<void>;
  readonly refreshHosts: () => void;
}

const EMPTY_AUTH: MobileAuthStateSnapshot = {
  accounts: [],
  activeAccount: null,
  activeWorkspaceId: null,
  viewGeneration: 0,
};

const CommonSwarmAuthContext = createContext<CommonSwarmAuthContextValue>({
  ready: false,
  host: null,
  authState: EMPTY_AUTH,
  stockStatus: EMPTY_MOBILE_STOCK_DIRECTORY_STATUS,
  initError: null,
  busy: false,
  error: null,
  signIn: async () => {},
  signOut: async () => {},
  refreshHosts: () => {},
});

export function useCommonSwarmAuth(): CommonSwarmAuthContextValue {
  return useContext(CommonSwarmAuthContext);
}

export function CloudAuthProvider({
  children,
  host: injectedHost,
  linking: injectedLinking,
  pqProvider: injectedPqProvider,
  webSocketFactory: injectedWebSocketFactory,
}: {
  readonly children: ReactNode;
  readonly host?: MobileHost;
  readonly linking?: MobileLinkingPort;
  readonly pqProvider?: PqCryptoProvider;
  readonly webSocketFactory?: RelayWebSocketFactory;
}) {
  const [host, setHost] = useState<MobileHost | null>(() => injectedHost ?? null);
  const [ready, setReady] = useState(false);
  const [initError, setInitError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [authState, setAuthState] = useState<MobileAuthStateSnapshot>(() =>
    injectedHost ? injectedHost.getAuthStateSnapshot() : EMPTY_AUTH,
  );
  const [stockStatus, setStockStatus] = useState<MobileStockDirectoryStatus>(
    EMPTY_MOBILE_STOCK_DIRECTORY_STATUS,
  );
  const directoryRef = useRef<MobileStockDirectoryController | null>(null);

  useEffect(() => {
    let active = true;
    let ownedHost: MobileHost | null = null;
    let detachLinking: (() => void) | null = null;
    let unsubAccounts: (() => void) | null = null;
    let directoryController: MobileStockDirectoryController | null = null;

    const boot = async () => {
      try {
        const resolvedHost = injectedHost ?? createProductionMobileHost();
        if (!injectedHost) ownedHost = resolvedHost;
        await resolvedHost.initialize();
        if (!active) {
          ownedHost?.destroy();
          return;
        }
        setHost(resolvedHost);
        setAuthState(resolvedHost.getAuthStateSnapshot());
        unsubAccounts = resolvedHost.accounts.onChange(() => {
          if (active) setAuthState(resolvedHost.getAuthStateSnapshot());
        });
        const linkingPort = injectedLinking ?? createProductionLinkingPort();
        detachLinking = await resolvedHost.attachLinkingListener(linkingPort, {
          onRejected: (err) => {
            if (active) setError(err instanceof Error ? err.message : "Rejected incoming link.");
          },
        });
        if (!active) {
          detachLinking?.();
          unsubAccounts?.();
          ownedHost?.destroy();
          return;
        }

        const resolvedPqProvider = injectedPqProvider ?? createProductionPqCryptoProvider();
        const resolvedWsFactory = injectedWebSocketFactory ?? createMobileRelayWebSocketFactory();
        directoryController = startMobileStockDirectory({
          host: resolvedHost,
          pqProvider: resolvedPqProvider,
          webSocketFactory: resolvedWsFactory,
          isHidden: () => AppState.currentState !== "active",
          onWake: (trigger) => {
            const sub = AppState.addEventListener("change", (nextState) => {
              if (nextState === "active") trigger();
            });
            return () => sub.remove();
          },
          onStatusChange: (nextStatus) => {
            if (active) setStockStatus(nextStatus);
          },
        });
        directoryRef.current = directoryController;

        setInitError(null);
        setReady(true);
      } catch (err) {
        if (!active) return;
        setInitError(
          err instanceof Error ? err.message : "Secure storage is unavailable on this device.",
        );
        setReady(true);
      }
    };

    void boot();
    return () => {
      active = false;
      directoryRef.current = null;
      directoryController?.stop();
      releaseRemoteStock();
      detachLinking?.();
      unsubAccounts?.();
      ownedHost?.destroy();
    };
  }, [injectedHost, injectedLinking, injectedPqProvider, injectedWebSocketFactory]);

  const signIn = useCallback(
    async (provider: ShellAuthProvider) => {
      if (!host || busy) return;
      setBusy(true);
      setError(null);
      try {
        await host.signInWithOAuth({ provider, purpose: "signed-out" });
      } catch (err) {
        setError(err instanceof Error ? err.message : "Sign-in failed.");
      } finally {
        setBusy(false);
      }
    },
    [host, busy],
  );

  const signOut = useCallback(async () => {
    if (!host || busy) return;
    setBusy(true);
    setError(null);
    directoryRef.current?.suspendForSignOut();
    releaseRemoteStock();
    try {
      await host.signOut();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-out failed.");
    } finally {
      directoryRef.current?.resumeIfSignedIn();
      setBusy(false);
    }
  }, [host, busy]);

  const refreshHosts = useCallback(() => {
    directoryRef.current?.refreshNow();
  }, []);

  const value = useMemo<CommonSwarmAuthContextValue>(
    () => ({ ready, host, authState, stockStatus, initError, busy, error, signIn, signOut, refreshHosts }),
    [ready, host, authState, stockStatus, initError, busy, error, signIn, signOut, refreshHosts],
  );

  return (
    <CommonSwarmAuthContext.Provider value={value}>{children}</CommonSwarmAuthContext.Provider>
  );
}
