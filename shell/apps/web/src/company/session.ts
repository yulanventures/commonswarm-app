import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import type { ShellAuthProvider } from "../../../../packages/contracts/src/index.ts";
import { resolveWebOAuthCallbackUrl, type WebShellRuntime } from "../bootstrap.ts";
import { pruneRememberedTimelineScroll } from "../chat/timeline-scroll-memory.ts";

export function useWorkspaceSession(runtime: WebShellRuntime | null) {
  const [authError, setAuthError] = useState<string | null>(runtime?.authCallbackError ?? null);
  const [desktopOAuthPending, setDesktopOAuthPending] = useState<{
    readonly provider: ShellAuthProvider;
    readonly callbackMode: string;
  } | null>(null);

  const subscribeController = useCallback(
    (onStoreChange: () => void) => (runtime ? runtime.controller.subscribe(onStoreChange) : () => {}),
    [runtime],
  );
  const getControllerState = useCallback(() => (runtime ? runtime.controller.getState() : null), [runtime]);
  const state = useSyncExternalStore(subscribeController, getControllerState);

  useEffect(() => {
    pruneRememberedTimelineScroll(new Set((state?.accounts ?? []).map((account) => account.loginId)));
  }, [state?.accounts]);

  useEffect(() => {
    if (state?.activeAccount) {
      setDesktopOAuthPending(null);
    }
  }, [state?.activeAccount?.loginId]);

  function startOAuth(provider: ShellAuthProvider) {
    setAuthError(null);
    if (!runtime) return;
    const purpose = state?.activeAccount ? "add-account" : "signed-out";
    if (runtime.desktopAuth) {
      void runtime.desktopAuth
        .beginOAuthSignIn({ provider, purpose })
        .then(({ callbackMode }) => {
          setDesktopOAuthPending({ provider, callbackMode });
        })
        .catch((err) => {
          setDesktopOAuthPending(null);
          setAuthError(err instanceof Error ? err.message : String(err));
        });
      return;
    }
    try {
      const callbackUrl = resolveWebOAuthCallbackUrl();
      const { authorizeUrl } = runtime.accounts.beginOAuthSignIn({
        provider,
        purpose,
        callbackUrl,
      });
      window.location.assign(authorizeUrl);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : String(err));
    }
  }

  async function completeManualDesktopCallback(callbackUrl: string): Promise<void> {
    if (!runtime?.desktopAuth) return;
    setAuthError(null);
    try {
      await runtime.desktopAuth.completeManualCallback(callbackUrl);
      setDesktopOAuthPending(null);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      setAuthError(message);
      throw err;
    }
  }

  return {
    state,
    setAuthError,
    startOAuth,
    signInProps: {
      error: authError,
      onSignIn: startOAuth,
      desktopOAuthPending,
      onSubmitManualCallback: runtime?.desktopAuth ? completeManualDesktopCallback : undefined,
    },
  };
}
