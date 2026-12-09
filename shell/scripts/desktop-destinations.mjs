export function isDeniedDesktopDestination(url) {
  const host = url.hostname.replace(/\.+$/, "").toLowerCase();
  return /(?:^|\.)(?:t3\.codes|t3\.tools|clerk\.com|clerk\.accounts\.dev|gtx\.dev|posthog\.com)$/.test(host) ||
    (host === "github.com" && /^\/pingdotgg\/t3[c]ode(?:\/|$)/i.test(url.pathname));
}
