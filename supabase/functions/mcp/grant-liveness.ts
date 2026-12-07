import type postgres from "npm:postgres@3.4.9";
// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import type { ProviderGrantStatus } from "../_shared/hosted-seat-auth.ts";

type Sql = postgres.TransactionSql<Record<string, unknown>>;

export type HostedGrantReauthLiveness = "active" | "dead" | "unknown";

/**
 * Grant-only liveness check executed under the production `swarm_command` role.
 *
 * Strictly separates OAuth grant validity from workspace/membership/seat claim eligibility:
 * - Provider family liveness (including `commonswarm_oauth.refresh_family_tombstones`) is
 *   evaluated via `providerStatus` (`SECURITY DEFINER commonswarm_oauth.provider_family_active`).
 * - Durable grant validity checks only `swarm.hosted_mcp_grants` and grant-kind rows in
 *   `swarm.revocation_tombstones` (both explicitly granted SELECT to `swarm_command`).
 * - Never couples grant validity to workspace archive state, membership state, or stream state,
 *   because re-authenticating a live grant cannot restore workspace or seat access.
 *
 * Returns:
 * - `"active"`: provider family and durable grant are both active (do not emit `invalid_token`).
 * - `"dead"`: provider family is inactive or the durable grant is missing, revoked, expired,
 *   or tombstoned (emit `invalid_token` reconnect challenge).
 * - `"unknown"`: transient provider or database failure (do not emit `invalid_token`).
 */
export async function checkHostedGrantLiveness(
  token: { readonly providerGrantId: string; readonly subject: string },
  deps: {
    readonly withAuthTransaction: <T>(run: (tx: Sql) => Promise<T>) => Promise<T>;
    readonly providerStatus: ProviderGrantStatus;
  },
): Promise<HostedGrantReauthLiveness> {
  try {
    const provider = await deps.providerStatus(token.providerGrantId);
    if (provider.active !== true) return "dead";
    const active = await deps.withAuthTransaction(async (tx) => {
      const rows = await tx<{ active: boolean }[]>`
        SELECT
          g.state = 'active'
          AND g.revoked_at IS NULL
          AND g.connection_expired_at IS NULL
          AND (g.connection_expires_at IS NULL OR g.connection_expires_at > clock_timestamp())
          AND NOT EXISTS (
            SELECT 1 FROM swarm.revocation_tombstones AS t
            WHERE t.kind = 'hosted_grant' AND t.target_id = g.grant_id
          ) AS active
        FROM swarm.hosted_mcp_grants AS g
        WHERE g.provider_grant_id = ${token.providerGrantId}
          AND g.owner_user_id = ${token.subject}::uuid
        LIMIT 2
      `;
      return rows.length === 1 && rows[0]!.active === true;
    });
    return active ? "active" : "dead";
  } catch {
    return "unknown";
  }
}
