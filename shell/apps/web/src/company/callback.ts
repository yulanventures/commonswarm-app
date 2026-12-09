import { scrubAuthCallbackUrlOnArrival } from "../lib/auth-callback.ts";
import { detectDesktopShellBridge } from "../desktop-bridge.ts";

const publicAppBase = (import.meta.env?.BASE_URL ?? "/") !== "/";
let initialCallback: string | null = null;

export function prepareCompanyLocation() {
  const desktop = Boolean(detectDesktopShellBridge());
  initialCallback = scrubAuthCallbackUrlOnArrival(desktop || publicAppBase);
  const url = new URL(window.location.href);
  if (desktop && url.hash.startsWith("#/")) {
    url.pathname = url.hash.slice(1).split(/[?#]/, 1)[0] ?? "/";
    url.hash = "";
  }
  if (!desktop && publicAppBase) {
    // The public shell is served as a static document at the configured base.
    if (!url.hash.startsWith("#/")) url.hash = "/company/channels";
  } else if (url.pathname === "/" || url.pathname === "/index.html") {
    url.pathname = "/company/channels";
  }
  if (url.href !== window.location.href) window.history.replaceState(window.history.state, "", url.href);
}

export function takeCompanyCallback() {
  const callback = initialCallback;
  initialCallback = null;
  return callback ?? scrubAuthCallbackUrlOnArrival(Boolean(detectDesktopShellBridge()) || publicAppBase);
}
