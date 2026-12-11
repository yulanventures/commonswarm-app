import { browserImports, isDeniedBrowserImport, isDeniedBrowserUrl } from "./web-source-security.mjs";

const MOBILE_DENIED_PATH =
  /^(?:App\.tsx$|connection\/platform\.ts$|lib\/runtime\.ts$|test-fixtures\.ts$|i18n\/(?:translations\/|I18nProvider\.tsx$|locales\.ts$|intl-polyfills\.ts$)|components\/(?:BrandMark\.tsx$|CompactBrandTitle\.tsx$|RenderErrorBoundary\.tsx$|T3(?:Wordmark)\.tsx$|brandAssets\.ts$)|features\/(?:cloud\/|observability\/|updates\/|showcase\/|diagnostics\/SettingsDiagnosticsRouteScreen\.tsx$|agent-awareness\/(?:agentLiveActivity\.ts$|remoteRegistration\.ts$)|connection\/(?:CloudEnvironmentRows\.tsx$|ConnectionsNewRouteScreen\.tsx$)|settings\/(?:SettingsAuthRouteScreen\.tsx$|SettingsEnvironmentsRouteScreen\.tsx$|SettingsNotificationsRouteScreen\.tsx$|SettingsRouteScreen\.tsx$|lib\/legal-document-url\.ts$))|state\/use-remote-environment-registry\.ts$|widgets\/)|(?:\.test-support|\.testing)\.[cm]?[jt]sx?$/;

const MOBILE_DENIED_PACKAGE = /^(?:expo-observe|expo-updates|expo-widgets|@sentry(?:\/|$)|posthog(?:-|\/|$)|node:)/i;
const MOBILE_DENIED_URL = /\b(?:https?|wss?):\/\/[^\s/"'`]*\b(?:axiom\.co|exp\.host\/--\/api\/v2\/observe)(?=[:/\s"'`]|$)/i;

export function isDeniedMobileMirrorFile(relativePath) {
  return MOBILE_DENIED_PATH.test(relativePath);
}

export function isDeniedMobileImport(specifier) {
  return isDeniedBrowserImport(specifier) || MOBILE_DENIED_PACKAGE.test(specifier);
}

export function isDeniedMobileUrl(source) {
  return isDeniedBrowserUrl(source) || MOBILE_DENIED_URL.test(source.replace(/^\s*\/\/[^\n]*/gm, ""));
}

export function mobileSourceViolations(manifest, upstreamPath, source) {
  const problems = [];
  if (isDeniedMobileUrl(source)) {
    problems.push(`${upstreamPath}: denied upstream service URL`);
  }
  for (const rawSpecifier of new Set(browserImports(source))) {
    const specifier = rawSpecifier.split("?")[0];
    if (isDeniedMobileImport(specifier) && !Object.hasOwn(manifest.moduleShims ?? {}, specifier)) {
      problems.push(`${upstreamPath}: unreviewed denied-module import ${specifier}`);
    }
  }
  return problems;
}
