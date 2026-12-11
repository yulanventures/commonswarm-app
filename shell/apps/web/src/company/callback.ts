import { scrubAuthCallbackUrlOnArrival } from "../lib/auth-callback.ts";

const publicAppBase = (import.meta.env?.BASE_URL ?? "/") !== "/";
let initialCallback: string | null = null;

function hasDesktopShellBridge(): boolean {
  if (typeof window === "undefined") return false;
  const candidate = (window as { commonswarmDesktop?: Record<string, unknown> }).commonswarmDesktop;
  if (!candidate || typeof candidate !== "object") return false;
  return (
    typeof candidate.getAuthState === "function" &&
    typeof candidate.beginOAuthSignIn === "function" &&
    typeof candidate.completeManualOAuthCallback === "function" &&
    typeof candidate.switchAccount === "function" &&
    typeof candidate.signOut === "function" &&
    typeof candidate.signOutAll === "function" &&
    typeof candidate.setActiveWorkspace === "function" &&
    typeof candidate.getCapabilities === "function" &&
    typeof candidate.read === "function" &&
    typeof candidate.command === "function" &&
    typeof candidate.onStateChanged === "function"
  );
}

export function prepareCompanyLocation() {
  const desktop = hasDesktopShellBridge();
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
  return callback ?? scrubAuthCallbackUrlOnArrival(hasDesktopShellBridge() || publicAppBase);
}
