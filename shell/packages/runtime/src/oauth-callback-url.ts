const ALL_AUTH_CALLBACK_PARAMS = [
  "code",
  "state",
  "error",
  "error_description",
  "error_code",
  "token_hash",
  "type",
  "access_token",
  "refresh_token",
  "provider_token",
  "provider_refresh_token",
] as const;

export interface ScrubbedCallbackUrl {
  readonly cleanUrl: string;
  readonly hadAuthParams: boolean;
}

/**
 * Synchronously remove all OAuth/GoTrue auth query params and URL hash fragments before app work.
 */
export function scrubAuthCallbackUrl(rawUrl: string, hashHistory = false): ScrubbedCallbackUrl {
  const parsed = new URL(rawUrl);
  let hadAuthParams = false;
  for (const param of ALL_AUTH_CALLBACK_PARAMS) {
    if (parsed.searchParams.has(param)) {
      hadAuthParams = true;
      parsed.searchParams.delete(param);
    }
  }
  if (hashHistory && /^#\/(?!\/)/.test(parsed.hash)) {
    // Desktop stores its route in the fragment. Scrub its search as well as the outer search.
    const route = new URL(parsed.hash.slice(1), parsed);
    const scrubbed = scrubAuthCallbackUrl(route.href);
    if (scrubbed.hadAuthParams) {
      const clean = new URL(scrubbed.cleanUrl);
      parsed.hash = clean.pathname + clean.search;
      hadAuthParams = true;
    }
  } else if (parsed.hash) {
    hadAuthParams = true;
    parsed.hash = "";
  }
  return { cleanUrl: parsed.toString(), hadAuthParams };
}
