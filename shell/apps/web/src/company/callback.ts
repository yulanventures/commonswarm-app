import { scrubAuthCallbackUrlOnArrival } from "../lib/auth-callback.ts";
import { detectDesktopShellBridge } from "../desktop-bridge.ts";

let initialCallback: string | null = null;

export function prepareCompanyLocation() {
  const desktop = Boolean(detectDesktopShellBridge());
  initialCallback = scrubAuthCallbackUrlOnArrival(desktop);
  const url = new URL(window.location.href);
  if (desktop && url.hash.startsWith("#/")) {
    url.pathname = url.hash.slice(1).split(/[?#]/, 1)[0] ?? "/";
    url.hash = "";
  }
  if (url.pathname === "/" || url.pathname === "/index.html") url.pathname = "/company/channels";
  if (url.href !== window.location.href) window.history.replaceState(window.history.state, "", url.href);
}

export function takeCompanyCallback() {
  const callback = initialCallback;
  initialCallback = null;
  return callback ?? scrubAuthCallbackUrlOnArrival(Boolean(detectDesktopShellBridge()));
}
