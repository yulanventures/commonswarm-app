import { stockHttpOrigin, STOCK_SOCKET_ORIGIN } from "../../lib/stock-ipc";

export interface PrimaryEnvironmentTarget {
  readonly source: "desktop-managed";
  readonly target: { readonly httpBaseUrl: string; readonly wsBaseUrl: string };
}

export function readPrimaryEnvironmentTarget(): PrimaryEnvironmentTarget {
  return { source: "desktop-managed", target: { httpBaseUrl: stockHttpOrigin(), wsBaseUrl: STOCK_SOCKET_ORIGIN } };
}

export function resolvePrimaryEnvironmentHttpUrl(pathname: string, query?: Record<string, string>): string {
  const url = new URL(stockHttpOrigin());
  url.pathname = pathname;
  if (query) url.search = new URLSearchParams(query).toString();
  return url.toString();
}

export {
  DesktopEnvironmentBootstrapIncompleteError,
  PrimaryEnvironmentProtocolUnsupportedError,
  PrimaryEnvironmentUrlInvalidError,
  isLoopbackHostname,
} from "../../../../upstream/src/environments/primary/target";
