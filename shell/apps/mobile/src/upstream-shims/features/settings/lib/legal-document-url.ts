const DEFAULT_SITE_URL = "https://commonswarm.com/";

export const LEGAL_URL = new URL("legal", DEFAULT_SITE_URL).toString();
const ALLOWED_LEGAL_DOCUMENT_URLS = [
  LEGAL_URL,
  new URL("privacy", DEFAULT_SITE_URL).toString(),
  new URL("terms", DEFAULT_SITE_URL).toString(),
  new URL("security", DEFAULT_SITE_URL).toString(),
] as const;

function documentIdentity(value: string): string | null {
  try {
    const url = new URL(value);
    if (url.protocol !== "https:") return null;
    const pathname = url.pathname.replace(/\/+$/, "") || "/";
    return `${url.origin}${pathname}`;
  } catch {
    return null;
  }
}

const ALLOWED_IDENTITIES = new Set(
  ALLOWED_LEGAL_DOCUMENT_URLS.map(documentIdentity).filter(
    (entry): entry is string => entry !== null,
  ),
);

export function isLegalDocumentUrl(value: string): boolean {
  const identity = documentIdentity(value);
  return identity !== null && ALLOWED_IDENTITIES.has(identity);
}
