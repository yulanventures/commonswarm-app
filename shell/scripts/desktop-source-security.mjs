import { isDeniedDesktopDestination } from "./desktop-destinations.mjs";
import { browserImports, isDeniedBrowserImport } from "./web-source-security.mjs";

const DESKTOP_DENIED_PATH = /^(?:app\/(?:DesktopClerk|DesktopCustomFrontend|DesktopManagedPolicy|DesktopObservability)\.ts|electron\/(?:ElectronProtocol|FrontendServer)\.ts|i18n\/(?:messages|runtime)\.ts|telemetry\/|window\/DesktopFrontend|preview(?:\/|-)|preload\.ts$)/;
const DENIED_PACKAGE = /^(?:@opentelemetry(?:\/(?!api(?:\/|$))|$)|@sentry(?:\/|$)|posthog(?:-|\/|$)|analytics-node(?:\/|$))/i;
const DENIED_SERVICE_HOOK = /\b(?:CLERK_PUBLISHABLE_KEY|RELAY_TELEMETRY_URL|OTEL_EXPORTER_OTLP(?:_ENDPOINT)?)\b/i;
const SOURCE_URL = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'`<>\\]+/gi;

function containsDeniedDestination(source) {
  for (const [candidate] of source.replace(/^\s*\/\/[^\n]*/gm, "").matchAll(SOURCE_URL)) {
    try {
      if (isDeniedDesktopDestination(new URL(candidate))) return true;
    } catch {
      // Ignore tokens that do not parse as URL literals.
    }
  }
  return false;
}

export function isDeniedDesktopMirrorFile(relativePath) {
  return DESKTOP_DENIED_PATH.test(relativePath);
}

export function isDeniedDesktopImport(specifier) {
  return isDeniedBrowserImport(specifier) || DENIED_PACKAGE.test(specifier);
}

export function desktopSourceViolations(source) {
  const problems = [];
  if (containsDeniedDestination(source)) {
    problems.push("denied upstream service URL");
  }
  if (DENIED_SERVICE_HOOK.test(source)) problems.push("denied upstream service configuration");
  for (const specifier of new Set(browserImports(source))) {
    if (isDeniedDesktopImport(specifier)) problems.push("denied desktop dependency");
  }
  return problems;
}
