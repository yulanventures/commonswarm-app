import "./lib/stock-stream";
import { installStockThemeSync } from "../dark.ts";
import "../styles/boot.css";
import { installMacOSInset } from "../shell/macos-inset.ts";
import { prepareCompanyLocation } from "../company/callback.ts";
import { showBootError } from "~/lib/bootError";

function renderBootFrame(element: HTMLElement): void {
  const frame = document.createElement("div");
  frame.className = "cs-boot-frame";
  frame.dataset.bootStage = "shell";
  frame.setAttribute("aria-busy", "true");
  const sidebar = document.createElement("div");
  sidebar.className = "cs-boot-sidebar";
  const main = document.createElement("div");
  main.className = "cs-boot-main";
  frame.append(sidebar, main);
  element.replaceChildren(frame);
}

function mount() {
  const element = document.getElementById("root");
  if (!element || window.self !== window.top) return;
  installStockThemeSync();
  installMacOSInset();
  prepareCompanyLocation();
  renderBootFrame(element);

  // Let the browser paint the minimal Stage 1 boot shell before appending
  // Stage 2 modulepreload links and full CSS/JS runtime chunks.
  const startStage2 = () => {
    void import("#company")
      .then((m) => m.warmupCompanyBootstrap())
      .catch(() => {});
    void import("./stock-app-runtime.tsx")
      .then((m) => m.mountStockAppRuntime(element))
      .catch((error) => {
        showBootError(error);
      });
  };
  if (typeof window.requestAnimationFrame === "function") {
    window.requestAnimationFrame(() => window.setTimeout(startStage2, 0));
  } else {
    window.setTimeout(startStage2, 0);
  }
}

try {
  mount();
} catch (error) {
  showBootError(error);
}
