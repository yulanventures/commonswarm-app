import "@fontsource-variable/inter";
import "~/index.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { prepareCompanyLocation } from "#company";
import { startAppServices } from "~/appInit";
import { AppRoot } from "~/AppRoot";
import { whenLocaleReady } from "~/i18n/runtime";
import { showBootError } from "~/lib/bootError";

async function mount() {
  const element = document.getElementById("root");
  if (!element || window.self !== window.top) return;
  prepareCompanyLocation();
  const router = startAppServices();
  await router.load();
  await whenLocaleReady();
  createRoot(element).render(<StrictMode><AppRoot router={router} /></StrictMode>);
}

void mount().catch(showBootError);
