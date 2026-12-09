import { scrubAuthCallbackUrl } from "../../../../packages/runtime/src/oauth-callback-url.ts";

/** Capture credentials once and remove them from visible history before router or account initialization. */
export function scrubAuthCallbackUrlOnArrival(hashHistory = false): string | null {
  if (typeof window === "undefined") return null;
  const href = window.location.href;
  const callback = scrubAuthCallbackUrl(href, hashHistory);
  if (!callback.hadAuthParams) return null;
  window.history.replaceState(hashHistory ? window.history.state : null, "", callback.cleanUrl);
  return href;
}
