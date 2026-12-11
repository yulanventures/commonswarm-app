const DENIED_SERVICE_HOST = /(?:^|\.)(?:t3\.codes|t3\.tools|clerk\.com|clerk\.accounts\.dev|gtx\.dev|posthog\.com)$/;
const UPSTREAM_SCHEME = ["t3", "code:"].join("");
const UPSTREAM_REPOSITORY_PATH = /^\/(?:repos\/)?pingdotgg\/t3[c]ode(?:\/|$)/i;

export function isDeniedDesktopDestination(url) {
  const host = url.hostname.replace(/\.+$/, "").toLowerCase();
  return url.protocol === UPSTREAM_SCHEME || DENIED_SERVICE_HOST.test(host) ||
    ((host === "github.com" || host === "api.github.com" || host === "raw.githubusercontent.com") && UPSTREAM_REPOSITORY_PATH.test(url.pathname));
}
