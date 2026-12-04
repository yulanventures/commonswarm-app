const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

export interface CredentialGenerationSessionLike {
  readonly access_token?: string | null;
  readonly expires_at?: number | null;
  readonly user?: { readonly id?: string | null } | null;
}

/**
 * Read GoTrue's refresh-stable `session_id` claim from an access JWT for non-authoritative
 * client-side coordination. Returns `null` when the token is not a decodable JWT or carries
 * no non-empty `session_id` claim.
 */
export function sessionIdFromAccessToken(accessToken: string | null | undefined): string | null {
  if (typeof accessToken !== "string" || !accessToken) return null;
  const parts = accessToken.split(".");
  if (parts.length !== 3 || !parts[1] || !BASE64URL_RE.test(parts[1]) || parts[1].length % 4 === 1) {
    return null;
  }
  try {
    const padded = parts[1]
      .replace(/-/g, "+")
      .replace(/_/g, "/")
      .padEnd(Math.ceil(parts[1].length / 4) * 4, "=");
    let json: string;
    if (typeof globalThis.atob === "function") {
      const binary = globalThis.atob(padded);
      if (typeof TextDecoder === "function") {
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
        json = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      } else {
        json = binary;
      }
    } else {
      return null;
    }
    const parsed: unknown = JSON.parse(json);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const sessionId = (parsed as Record<string, unknown>).session_id;
    if (typeof sessionId !== "string") return null;
    const trimmed = sessionId.trim();
    return trimmed.length > 0 ? trimmed : null;
  } catch {
    return null;
  }
}

/**
 * Non-secret credential generation key for cross-tab refresh backoff coordination.
 * Combines the access JWT's `session_id` claim (unique per login), `user.id`, and
 * `expires_at` (advances on each rotation). Falls back to `user.id` plus `expires_at`
 * when `session_id` is absent. Never copies raw tokens or session payloads.
 */
export function credentialGenerationKey(
  session: CredentialGenerationSessionLike | null | undefined,
): string | null {
  if (!session) return null;
  const userId = typeof session.user?.id === "string" ? session.user.id.trim() : "";
  const expiresAt =
    typeof session.expires_at === "number" && Number.isFinite(session.expires_at)
      ? String(session.expires_at)
      : "";
  const sessionId = sessionIdFromAccessToken(session.access_token);
  if (sessionId) {
    return `v1:sid:${encodeURIComponent(userId)}:${encodeURIComponent(sessionId)}:${expiresAt}`;
  }
  if (!userId && !expiresAt) return null;
  return `v1:uid:${encodeURIComponent(userId)}:${expiresAt}`;
}

/** Deterministic 12-hex origin hash (dual FNV-1a 32-bit) matching multi-account storage key scoping. */
export function deploymentOriginHash(url: string): string {
  const normalized = new URL(url).origin.toLowerCase();
  let h1 = 0x811c9dc5;
  let h2 = 0x811c9dc5 ^ 0x9e3779b9;
  for (let i = 0; i < normalized.length; i += 1) {
    const c = normalized.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= c + i;
    h2 = Math.imul(h2, 0x01000193) >>> 0;
  }
  return `${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0").slice(0, 4)}`;
}
