import "@fontsource-variable/inter";
import "../styles/index.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserUpdateNotice } from "../shell/BrowserUpdateNotice.tsx";
import { startAppServices } from "~/appInit";
import { useDesktopUpdateState } from "~/state/desktopUpdate";
import { Button } from "../kit/button.tsx";
import { AppRoot } from "~/AppRoot";
import { whenLocaleReady } from "~/i18n/runtime";

function UpdateWaitNotice() {
  const state = useDesktopUpdateState();
  const bridge = window.desktopBridge as { cancelUpdateWait?: () => Promise<boolean> };
  if (!state || !("installPhase" in state) || state.installPhase !== "finishing_turn") return null;
  return (
    <aside data-slot="update-notice" aria-label="Update pending">
      <p data-slot="update-notice-text" role="status">Finishing current turn</p>
      <Button tone="quiet" size="sm" onClick={() => void bridge.cancelUpdateWait?.()}>Cancel</Button>
    </aside>
  );
}

export async function mountStockAppRuntime(element: HTMLElement): Promise<void> {
  const router = startAppServices();
  await Promise.all([router.load(), whenLocaleReady()]);
  createRoot(element).render(
    <StrictMode>
      <AppRoot router={router as never} />
      {window.desktopBridge && <UpdateWaitNotice />}
      {window.location.protocol !== "app:" && !window.desktopBridge && <BrowserUpdateNotice />}
    </StrictMode>,
  );
}
