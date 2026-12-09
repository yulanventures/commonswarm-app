import { canonicalRepositoryPath } from "../../generated/shared/git.ts";
import { parseUrl } from "../../generated/shared/url.ts";

// Only repository identity crosses this boundary. The PR list already has the
// host and repository from each row when a link uses an unrecognized route.
function canonicalRepositoryKey(key: string): string {
  const slash = key.indexOf("/");
  if (slash < 0) return key;
  const host = key.slice(0, slash).toLowerCase();
  const path = canonicalRepositoryPath(key.slice(slash + 1));
  if (host === "source.tanstack.com") return `${host}/${path.replace(/^(?:%40|@)/u, "").replace(/\.private$/u, "")}`;
  return `${host}/${path}`
    .replace(/^altssh\.gitlab\.com\//u, "gitlab.com/")
    .replace(/^(?:alt)?ssh\.bitbucket\.org\//u, "bitbucket.org/")
    .replace(/^(?:ssh\.dev\.azure\.com|vs-ssh\.visualstudio\.com)\/v3\/([^/]+)\/([^/]+)\/([^/]+)$/u,
      "dev.azure.com/$1/$2/_git/$3")
    .replace(/^([^./]+)\.visualstudio\.com\/(?:defaultcollection\/)?((?:[^/]+\/)?_git\/[^/]+)$/u,
      "dev.azure.com/$1/$2")
    .replace(/^(dev\.azure\.com\/[^/]+)\/(?:defaultcollection\/)?_git\/([^/]+)$/u, "$1/$2/_git/$2");
}

function parseChangeRequestUrl(value: string) {
  const url = parseUrl(value);
  if (!url || (url.protocol !== "https:" && url.protocol !== "http:")) return null;
  const { hostname, host, pathname } = url;
  const originPage = (hostname === "cursor.com" || hostname === "www.cursor.com") && pathname.startsWith("/codebase/");
  const path = originPage ? pathname.slice("/codebase".length) : pathname;
  const match = /^\/([^/]+\/[^/]+)\/pull\/(\d+)(?:\/|$)/u.exec(path)
    ?? /^\/(.+?)(?:\/-\/merge_requests|\/pulls)\/(\d+)(?:\/|$)/u.exec(path)
    ?? /^\/((?:[^/]+\/)*_git\/[^/]+)\/pullrequest\/(\d+)(?:\/|$)/u.exec(path)
    ?? (hostname === "bitbucket.org" ? /^\/([^/]+\/[^/]+)\/pull-requests\/(\d+)(?:\/|$)/u.exec(path) : null);
  if (!match || !Number.isSafeInteger(Number(match[2])) || Number(match[2]) < 1) return null;
  const authority = originPage ? "origin.cursor.com" : host;
  return { link: { host: authority, authority, repository: canonicalRepositoryPath(match[1]!) } };
}

export const sourceControlClients = { canonicalRepositoryKey, parseChangeRequestUrl };
