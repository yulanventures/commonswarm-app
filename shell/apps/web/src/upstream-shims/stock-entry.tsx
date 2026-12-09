import "@fontsource-variable/inter";
import { installStockThemeSync } from "../dark.ts";
import "../styles/index.css";
import { StrictMode } from "react";
import { BrowserUpdateNotice } from "../shell/BrowserUpdateNotice.tsx";
import { installMacOSInset } from "../shell/macos-inset.ts";
import { createRoot } from "react-dom/client";
import { prepareCompanyLocation } from "#company";
import { startAppServices } from "~/appInit";
import { AppRoot } from "~/AppRoot";
import { whenLocaleReady } from "~/i18n/runtime";
import { showBootError } from "~/lib/bootError";

async function mount() {
  const element = document.getElementById("root");
  if (!element || window.self !== window.top) return;
  installStockThemeSync();
  installMacOSInset();
  prepareCompanyLocation();
  const router = startAppServices();
  await router.load();
  await whenLocaleReady();
  createRoot(element).render(
    <StrictMode>
      <AppRoot router={router} />
      {window.location.protocol !== "app:" && !window.desktopBridge && <BrowserUpdateNotice />}
    </StrictMode>,
  );
}

void mount().catch(showBootError);
