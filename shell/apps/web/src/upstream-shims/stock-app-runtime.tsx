import "@fontsource-variable/inter";
import "../styles/index.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserUpdateNotice } from "../shell/BrowserUpdateNotice.tsx";
import { startAppServices } from "~/appInit";
import { AppRoot } from "~/AppRoot";
import { whenLocaleReady } from "~/i18n/runtime";

export async function mountStockAppRuntime(element: HTMLElement): Promise<void> {
  const router = startAppServices();
  await Promise.all([router.load(), whenLocaleReady()]);
  createRoot(element).render(
    <StrictMode>
      <AppRoot router={router as never} />
      {window.location.protocol !== "app:" && !window.desktopBridge && <BrowserUpdateNotice />}
    </StrictMode>,
  );
}
