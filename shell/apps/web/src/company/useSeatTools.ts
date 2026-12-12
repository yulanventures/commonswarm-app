import { useCallback, useEffect, useRef, useState } from "react";
import { detectDesktopOnboardingBridge, type SeatToolsRow } from "../agents/desktop-onboarding.ts";
import type { SeatToolsControls } from "../agents/seat-tools.ts";
import { formatOwnerDirectoryScopeKey } from "./host-directory-view.ts";
import { useCompanyWorkspace } from "./workspace.tsx";

export function useSeatTools(scope: string): SeatToolsControls | undefined {
  const { runtime, state } = useCompanyWorkspace();
  const bridge = detectDesktopOnboardingBridge();
  const [snapshot, setSnapshot] = useState<{ scope: string; rows: readonly SeatToolsRow[] }>();
  const latest = useRef(0);

  const pin = useCallback(async () => {
    const pinned = runtime.accounts.pinContext();
    if (!pinned || !scope || formatOwnerDirectoryScopeKey(pinned.loginId, pinned.workspaceId, pinned.viewGeneration) !== scope) return;
    await runtime.desktopAuth?.waitForPendingSync();
    if (!pinned.isCurrent()) return;
    const { loginId, workspaceId, viewGeneration } = pinned;
    return { pinned, context: { loginId, workspaceId, viewGeneration } };
  }, [runtime, scope]);

  const refresh = useCallback(async () => {
    if (!bridge?.listSeatTools || !bridge.setSeatTools) return;
    const request = ++latest.current;
    try {
      const current = await pin();
      if (!current) return;
      const result = await bridge.listSeatTools({ context: current.context });
      if (request === latest.current && current.pinned.isCurrent()) {
        setSnapshot({ scope, rows: result.ok ? result.data.rows : [] });
      }
    } catch {
      if (request === latest.current) setSnapshot(undefined);
    }
  }, [bridge, pin, scope]);

  useEffect(() => {
    void refresh();
    return () => { latest.current++; };
  }, [refresh, state.roster]);

  const setSeatTools = bridge?.setSeatTools;
  if (!setSeatTools || snapshot?.scope !== scope) return;
  const setter = (update: typeof setSeatTools): SeatToolsControls["set"] => async change => {
    const current = await pin().catch(() => undefined);
    if (!current) return "account_changed";
    try {
      const result = await update({ ...change, context: current.context });
      return result.ok ? null : result.error.code;
    } catch {
      return "setup_failed";
    } finally {
      if (current.pinned.isCurrent()) await refresh();
    }
  };
  return {
    rows: snapshot.rows,
    set: setter(setSeatTools),
    setOwnerWake: bridge.setOwnerWake && setter(bridge.setOwnerWake),
  };
}
