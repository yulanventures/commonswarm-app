import { browserImports, isDeniedBrowserImport, isDeniedBrowserUrl } from "./web-source-security.mjs";

const DESKTOP_DENIED_PATH = /^(?:app\/(?:DesktopClerk|DesktopCustomFrontend|DesktopManagedPolicy|DesktopObservability)\.ts|electron\/(?:ElectronProtocol|FrontendServer)\.ts|i18n\/(?:messages|runtime)\.ts|telemetry\/|window\/DesktopFrontend|preview(?:\/|-)|preload\.ts$)/;
const DENIED_PACKAGE = /^(?:@opentelemetry(?:\/(?!api(?:\/|$))|$)|@sentry(?:\/|$)|posthog(?:-|\/|$)|analytics-node(?:\/|$))/i;
const DENIED_SERVICE_HOOK = /\b(?:CLERK_PUBLISHABLE_KEY|RELAY_TELEMETRY_URL|OTEL_EXPORTER_OTLP(?:_ENDPOINT)?)\b/i;
const UPSTREAM_RELEASE_LINK = /https?:\/\/github\.com\/pingdotgg\/t3[c]ode\//i;

export function isDeniedDesktopMirrorFile(relativePath) {
  return DESKTOP_DENIED_PATH.test(relativePath);
}

export function isDeniedDesktopImport(specifier) {
  return isDeniedBrowserImport(specifier) || DENIED_PACKAGE.test(specifier);
}

export function desktopSourceViolations(source) {
  const problems = [];
  if (isDeniedBrowserUrl(source) || UPSTREAM_RELEASE_LINK.test(source)) {
    problems.push("denied upstream service URL");
  }
  if (DENIED_SERVICE_HOOK.test(source)) problems.push("denied upstream service configuration");
  for (const specifier of new Set(browserImports(source))) {
    if (isDeniedDesktopImport(specifier)) problems.push("denied desktop dependency");
  }
  return problems;
}
