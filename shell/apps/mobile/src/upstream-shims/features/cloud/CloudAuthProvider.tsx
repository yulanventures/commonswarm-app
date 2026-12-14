import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { AppState } from "react-native";
import type { ShellAuthProvider } from "../../../../../../packages/contracts/src/index.ts";
import type { WorkspaceControllerState } from "../../../../../../packages/runtime/src/index.ts";
import {
  acceptTrustResetConfirmation,
  isTrustResetConfirmationCurrent,
  openTrustResetConfirmation,
  type TrustResetConfirmation,
} from "../../../lib/trust-reset-confirmation.ts";
import type {
  PqCryptoProvider,
  RelayWebSocketFactory,
} from "../../../../../../packages/session-client/src/index.ts";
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
import { installThreadOutboxDelivery } from "../../state/threadOutboxDelivery";

export interface CommonSwarmAuthContextValue {
  readonly ready: boolean;
  readonly host: MobileHost | null;
  readonly authState: MobileAuthStateSnapshot;
  readonly workspaceState: WorkspaceControllerState | null;
  readonly stockStatus: MobileStockDirectoryStatus;
  readonly initError: string | null;
  readonly busy: boolean;
  readonly error: string | null;
  readonly signIn: (
    provider: ShellAuthProvider,
    purpose?: "signed-out" | "add-account",
  ) => Promise<void>;
  readonly signOut: (targetLoginId?: string) => Promise<void>;
  readonly signOutAll: () => Promise<void>;
  readonly switchAccount: (targetLoginId: string) => Promise<void>;
  readonly selectWorkspace: (workspaceId: string | null) => Promise<void>;
  readonly openForgetTrustedHosts: () => TrustResetConfirmation | null;
  readonly forgetTrustedHosts: (confirmation: TrustResetConfirmation) => Promise<void>;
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
  workspaceState: null,
  stockStatus: EMPTY_MOBILE_STOCK_DIRECTORY_STATUS,
  initError: null,
  busy: false,
  error: null,
  signIn: async () => {},
  signOut: async () => {},
  signOutAll: async () => {},
  switchAccount: async () => {},
  selectWorkspace: async () => {},
  openForgetTrustedHosts: () => null,
  forgetTrustedHosts: async () => {},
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
  const [workspaceState, setWorkspaceState] = useState<WorkspaceControllerState | null>(() =>
    injectedHost ? injectedHost.controller.getState() : null,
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
    let unsubController: (() => void) | null = null;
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
        setWorkspaceState(resolvedHost.controller.getState());
        unsubAccounts = resolvedHost.accounts.onChange(() => {
          if (active) setAuthState(resolvedHost.getAuthStateSnapshot());
        });
        unsubController = resolvedHost.controller.subscribe(() => {
          if (active) setWorkspaceState(resolvedHost.controller.getState());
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
          unsubController?.();
          ownedHost?.destroy();
          return;
        }

        const resolvedPqProvider = injectedPqProvider ?? resolvedHost.pqProvider ?? createProductionPqCryptoProvider();
        const resolvedWsFactory = injectedWebSocketFactory ?? createMobileRelayWebSocketFactory();
        directoryController = startMobileStockDirectory({
          host: resolvedHost,
          installThreadOutboxDelivery,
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
      unsubController?.();
      ownedHost?.destroy();
    };
  }, [injectedHost, injectedLinking, injectedPqProvider, injectedWebSocketFactory]);

  const signIn = useCallback(
    async (
      provider: ShellAuthProvider,
      purpose: "signed-out" | "add-account" = "signed-out",
    ) => {
      if (!host || busy) return;
      setBusy(true);
      setError(null);
      try {
        await host.signInWithOAuth({ provider, purpose });
      } catch (err) {
        setError(err instanceof Error ? err.message : "Sign-in failed.");
      } finally {
        setBusy(false);
      }
    },
    [host, busy],
  );

  const signOut = useCallback(
    async (targetLoginId?: string) => {
      if (!host || busy) return;
      setBusy(true);
      setError(null);
      directoryRef.current?.suspendForSignOut();
      releaseRemoteStock();
      try {
        await host.signOut(targetLoginId);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Sign-out failed.");
      } finally {
        directoryRef.current?.resumeIfSignedIn();
        setBusy(false);
      }
    },
    [host, busy],
  );

  const signOutAll = useCallback(async () => {
    if (!host || busy) return;
    setBusy(true);
    setError(null);
    directoryRef.current?.suspendForSignOut();
    releaseRemoteStock();
    try {
      await host.signOutAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-out failed.");
    } finally {
      directoryRef.current?.resumeIfSignedIn();
      setBusy(false);
    }
  }, [host, busy]);

  const switchAccount = useCallback(
    async (targetLoginId: string) => {
      if (!host || busy) return;
      setBusy(true);
      setError(null);
      directoryRef.current?.suspendForSignOut();
      releaseRemoteStock();
      try {
        await host.switchAccount(targetLoginId);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Account switch failed.");
      } finally {
        directoryRef.current?.resumeIfSignedIn();
        setBusy(false);
      }
    },
    [host, busy],
  );

  const selectWorkspace = useCallback(
    async (workspaceId: string | null) => {
      if (!host || busy) return;
      setBusy(true);
      setError(null);
      try {
        await host.selectWorkspace(workspaceId);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Workspace switch failed.");
      } finally {
        setBusy(false);
      }
    },
    [host, busy],
  );

  const openForgetTrustedHosts = useCallback(
    () => (host ? openTrustResetConfirmation(host.accounts.pinContext()) : null),
    [host],
  );

  const forgetTrustedHosts = useCallback(
    async (confirmation: TrustResetConfirmation) => {
      if (!host || busy) return;
      // Discard before any side effect if the account context moved since the prompt opened.
      if (!isTrustResetConfirmationCurrent(confirmation)) return;
      setBusy(true);
      setError(null);
      directoryRef.current?.suspendForSignOut();
      releaseRemoteStock();
      try {
        await acceptTrustResetConfirmation(confirmation, (userId) =>
          host.controlKeys.clearAccount(userId),
        );
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to reset trusted hosts.");
      } finally {
        directoryRef.current?.resumeIfSignedIn();
        setBusy(false);
      }
    },
    [host, busy],
  );

  const refreshHosts = useCallback(() => {
    directoryRef.current?.refreshNow();
  }, []);

  const value = useMemo<CommonSwarmAuthContextValue>(
    () => ({
      ready,
      host,
      authState,
      workspaceState,
      stockStatus,
      initError,
      busy,
      error,
      signIn,
      signOut,
      signOutAll,
      switchAccount,
      selectWorkspace,
      openForgetTrustedHosts,
      forgetTrustedHosts,
      refreshHosts,
    }),
    [
      ready,
      host,
      authState,
      workspaceState,
      stockStatus,
      initError,
      busy,
      error,
      signIn,
      signOut,
      signOutAll,
      switchAccount,
      selectWorkspace,
      openForgetTrustedHosts,
      forgetTrustedHosts,
      refreshHosts,
    ],
  );

  return (
    <CommonSwarmAuthContext.Provider value={value}>{children}</CommonSwarmAuthContext.Provider>
  );
}
