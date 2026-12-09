export const FRESH_INTERACTIVE_AUTH_SECONDS = 300;

/**
 * Auth-service (GoTrue claims timestamps) versus command-path database
 * `statement_timestamp()` can disagree by a small amount. A just-signed-in user
 * whose interactive AMR is a few seconds "in the future" relative to the DB
 * clock must not loop forever on a freshness refusal. This bound is only a
 * negative-age allowance; the 300-second upper freshness window is unchanged.
 */
export const FRESH_INTERACTIVE_AUTH_CLOCK_SKEW_SECONDS = 5;

const INTERACTIVE_METHODS = new Set([
  "oauth",
  "password",
  "otp",
  "totp",
  "sso/saml",
  "magiclink",
  "email/signup",
]);

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

/**
 * Primary sign-in methods accepted by the account trust registration gate: the
 * person completed an independent external IdP or email magic-link primary
 * sign-in at the recorded instant. This list deliberately leaves out:
 *
 * - `totp` and every `mfa/...` method. A first second-factor credential can be
 *   enrolled and verified from an existing bearer session without re-entering
 *   a primary credential.
 * - `otp`. GoTrue writes generic `otp` for multiple verification flows
 *   including recovery and email change, not solely primary sign-in.
 * - `password` and `passkey`. Where an existing bearer session can set or
 *   replace a password (or enroll a passkey) without independent proof in all
 *   supported auth configurations, a fresh AMR timestamp alone does not prove
 *   an independent primary sign-in.
 * - `recovery`, `invite`, `email/signup` and `email_change` (account lifecycle
 *   links, not a sign-in), `token_refresh` (a refresh), `anonymous` and `web3`.
 *
 * Ordinary interactive login (`INTERACTIVE_METHODS`) is unchanged. An unknown
 * or future method string fails closed.
 */
const PRIMARY_SIGN_IN_METHODS = new Set([
  "oauth",
  "magiclink",
  "sso/saml",
]);

/** Maximum age of the primary sign-in accepted by the account trust gate. */
export const FRESH_PRIMARY_SIGN_IN_SECONDS = 300;

function newestAmrSeconds(
  claims: unknown,
  methods: ReadonlySet<string>,
): number | null {
  const entries = record(claims)?.amr;
  if (!Array.isArray(entries)) return null;
  let newest: number | null = null;
  for (const entry of entries) {
    const amr = record(entry);
    if (!amr || typeof amr.method !== "string") continue;
    const method = amr.method.toLowerCase();
    const timestamp = amr.timestamp;
    if (
      !methods.has(method) ||
      typeof timestamp !== "number" ||
      !Number.isFinite(timestamp) ||
      timestamp < 0
    ) {
      continue;
    }
    newest = newest === null ? timestamp : Math.max(newest, timestamp);
  }
  return newest;
}

/**
 * Returns the newest verified interactive authentication timestamp in epoch
 * seconds. The caller must pass claims produced by auth.getClaims() for the
 * currently presented JWT; unverified JWT payloads are never accepted here.
 *
 * AMR entries must be objects `{ method, timestamp }` as defined by Supabase
 * JWT Claims (`Array<{ method: string; timestamp: number }>`). Bare method
 * strings without timestamps cannot prove freshness and are ignored (fail
 * closed when no object entry qualifies).
 */
export function newestInteractiveAmrSeconds(claims: unknown): number | null {
  return newestAmrSeconds(claims, INTERACTIVE_METHODS);
}

/**
 * Returns the newest verified primary sign-in timestamp in epoch seconds, or
 * null when the session carries none. Same input contract as
 * `newestInteractiveAmrSeconds`: verified claims only, object AMR entries only.
 *
 * Only the AMR entries of the presented session count. The token's `iat`, a
 * refresh, a second factor and possession of any key are never consulted.
 */
export function newestPrimarySignInAmrSeconds(claims: unknown): number | null {
  return newestAmrSeconds(claims, PRIMARY_SIGN_IN_METHODS);
}

export function hasFreshInteractiveAuth(
  interactiveAtSeconds: number | null,
  serverNowMs: number,
): boolean {
  if (
    interactiveAtSeconds === null ||
    !Number.isFinite(interactiveAtSeconds) ||
    !Number.isFinite(serverNowMs)
  ) {
    return false;
  }
  const ageSeconds = serverNowMs / 1000 - interactiveAtSeconds;
  return (
    ageSeconds >= -FRESH_INTERACTIVE_AUTH_CLOCK_SKEW_SECONDS &&
    ageSeconds <= FRESH_INTERACTIVE_AUTH_SECONDS
  );
}

/**
 * True when the newest primary sign-in is at most 300 seconds old on the
 * server clock, with the same small negative-age allowance as
 * `hasFreshInteractiveAuth`.
 */
export function hasFreshPrimarySignIn(
  primarySignInAtSeconds: number | null,
  serverNowMs: number,
): boolean {
  if (
    primarySignInAtSeconds === null ||
    !Number.isFinite(primarySignInAtSeconds) ||
    !Number.isFinite(serverNowMs)
  ) {
    return false;
  }
  const ageSeconds = serverNowMs / 1000 - primarySignInAtSeconds;
  return (
    ageSeconds >= -FRESH_INTERACTIVE_AUTH_CLOCK_SKEW_SECONDS &&
    ageSeconds <= FRESH_PRIMARY_SIGN_IN_SECONDS
  );
}
