/**
 * Initialize unified CommonSwarm `/app` surface and dark/light appearance before React mounts.
 * Defaults to dark (`data-theme="dark"` + `.dark` class) without editing `index.html`, keeping
 * the release validator's `<html lang="en">` check intact while honoring saved light preference.
 */
import { initAppTheme } from "./theme/appearance.ts";

initAppTheme();

let themeObserver: MutationObserver | null = null;

/**
 * Keep CommonSwarm's `data-theme` attribute in lockstep with the stock theme controller's
 * `.dark` class on `<html>` so switching Dark / Light / System updates both layers together.
 */
export function installStockThemeSync(): () => void {
  initAppTheme();
  if (typeof document === "undefined" || typeof MutationObserver === "undefined") {
    return () => {};
  }
  const root = document.documentElement;
  root.setAttribute("data-surface", "app");
  if (themeObserver) {
    return () => {
      themeObserver?.disconnect();
      themeObserver = null;
    };
  }
  let syncing = false;
  const observer = new MutationObserver((records) => {
    if (syncing) return;
    syncing = true;
    try {
      for (const record of records) {
        if (record.attributeName === "class") {
          const nextTheme = root.classList.contains("dark") ? "dark" : "light";
          if (root.getAttribute("data-theme") !== nextTheme) {
            root.setAttribute("data-theme", nextTheme);
            root.style.removeProperty("background-color");
            document.body?.style.removeProperty("background-color");
          }
        } else if (record.attributeName === "data-theme") {
          const wantDark = root.getAttribute("data-theme") !== "light";
          if (root.classList.contains("dark") !== wantDark) {
            root.classList.toggle("dark", wantDark);
          }
          root.style.removeProperty("background-color");
          document.body?.style.removeProperty("background-color");
        }
      }
    } finally {
      syncing = false;
    }
  });
  observer.observe(root, { attributes: true, attributeFilter: ["class", "data-theme"] });
  themeObserver = observer;
  return () => {
    observer.disconnect();
    if (themeObserver === observer) themeObserver = null;
  };
}
