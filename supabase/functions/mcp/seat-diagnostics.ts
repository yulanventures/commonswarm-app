import type postgres from "npm:postgres@3.4.9";
// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import type { ProviderGrantStatus } from "../_shared/hosted-seat-auth.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import { evaluateCrossGrantReclaim } from "../_shared/hosted-reclaim.ts";

type Sql = postgres.TransactionSql<Record<string, unknown>>;

export type HostedSeatDenialCode =
  | "hosted_seat_forbidden"
  | "hosted_seat_prior_grant"
  | "hosted_seat_revoked"
  | "hosted_seat_unavailable"
  | "hosted_workspace_archived"
  | "hosted_workspace_access_lost";

export interface HostedSeatDenialDiagnosis {
  readonly code: HostedSeatDenialCode;
  readonly requiresReauth: boolean;
  readonly agentId?: string;
  readonly workspaceId?: string;
}

/**
 * Classifies a seat-tool denial under the production `swarm_command` role without
 * ever leaking foreign owners' or unapproved workspaces' identifiers.
 *
 * Strictly separates:
 * - Dead/expired/revoked OAuth grant -> `hosted_seat_forbidden` with `requiresReauth: true`
 * - Handle bound to a prior OAuth grant of the SAME owner -> `hosted_seat_prior_grant`
 *   with `requiresReauth: false` (and `agentId` + `workspaceId` only when reclaimable on this grant)
 * - Handle on THIS grant whose principal was retired -> `hosted_seat_revoked` (`requiresReauth: false`)
 * - Handle on THIS grant whose seat/handle was released or superseded -> `hosted_seat_unavailable` (`requiresReauth: false`)
 * - Handle on THIS grant whose workspace was archived -> `hosted_workspace_archived` (`requiresReauth: false`)
 * - Handle on THIS grant whose workspace membership/consent was removed -> `hosted_workspace_access_lost` (`requiresReauth: false`)
 * - Unknown handle, foreign owner's handle, endpoint-level denial, or transient error ->
 *   generic `hosted_seat_forbidden` with `requiresReauth: false` (no existence oracle, no spurious reconnect loop).
 */
export async function diagnoseHostedSeatDenial(
  token: { readonly providerGrantId: string; readonly subject: string },
  handle: string,
  deps: {
    readonly withAuthTransaction: <T>(run: (tx: Sql) => Promise<T>) => Promise<T>;
    readonly providerStatus: ProviderGrantStatus;
  },
): Promise<HostedSeatDenialDiagnosis> {
  try {
    const provider = await deps.providerStatus(token.providerGrantId);
    if (provider.active !== true) {
      return { code: "hosted_seat_forbidden", requiresReauth: true };
    }
    return await deps.withAuthTransaction(async (tx): Promise<HostedSeatDenialDiagnosis> => {
      const grants = await tx<{
        grant_id: string;
        owner_user_id: string;
        active: boolean;
      }[]>`
        SELECT
          g.grant_id,
          g.owner_user_id,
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
      if (grants.length !== 1 || grants[0]!.active !== true) {
        return { code: "hosted_seat_forbidden", requiresReauth: true };
      }
      const grant = grants[0]!;

      const rows = await tx<{
        seat_grant_id: string;
        principal_id: string;
        workspace_id: string;
        principal_revoked: boolean;
        seat_or_handle_revoked: boolean;
        workspace_archived: boolean;
        workspace_access_ok: boolean;
        already_bound_to_current: boolean;
        reclaim_candidate: boolean;
      }[]>`
        SELECT
          s.grant_id AS seat_grant_id,
          s.principal_id,
          s.workspace_id,
          (
            p.revoked_at IS NOT NULL
            OR p.transport <> 'hosted_mcp'
            OR p.turn_only IS DISTINCT FROM true
            OR EXISTS (
              SELECT 1 FROM swarm.revocation_tombstones AS z
              WHERE z.kind = 'principal' AND z.target_id = p.principal_id
            )
          ) AS principal_revoked,
          (s.revoked_at IS NOT NULL OR h.revoked_at IS NOT NULL) AS seat_or_handle_revoked,
          (w.archived_at IS NOT NULL) AS workspace_archived,
          (
            EXISTS (
              SELECT 1 FROM swarm.memberships AS m
              WHERE m.workspace_id = s.workspace_id
                AND m.user_id = ${grant.owner_user_id}::uuid
                AND m.revoked_at IS NULL
            )
            AND EXISTS (
              SELECT 1 FROM swarm.agent_workspace_memberships AS am
              WHERE am.principal_id = s.principal_id
                AND am.workspace_id = s.workspace_id
                AND am.owner_user_id = ${grant.owner_user_id}::uuid
                AND am.revoked_at IS NULL
            )
            AND swarm.hosted_binding_eligible(${grant.grant_id}::uuid, s.workspace_id, s.principal_id)
          ) AS workspace_access_ok,
          (
            EXISTS (
              SELECT 1 FROM swarm.hosted_mcp_grant_agents AS ga
              WHERE ga.grant_id = ${grant.grant_id}::uuid
                AND ga.principal_id = p.principal_id
                AND ga.owner_user_id = ${grant.owner_user_id}::uuid
                AND ga.revoked_at IS NULL
            )
            AND swarm.hosted_binding_eligible(${grant.grant_id}::uuid, s.workspace_id, p.principal_id)
          ) AS already_bound_to_current,
          (
            p.revoked_at IS NULL
            AND p.transport = 'hosted_mcp'
            AND p.turn_only = true
            AND w.archived_at IS NULL
            AND NOT EXISTS (
              SELECT 1 FROM swarm.revocation_tombstones AS z
              WHERE z.kind = 'principal' AND z.target_id = p.principal_id
            )
            AND EXISTS (
              SELECT 1 FROM swarm.agent_workspace_memberships AS am
              WHERE am.principal_id = p.principal_id
                AND am.workspace_id = s.workspace_id
                AND am.owner_user_id = ${grant.owner_user_id}::uuid
                AND am.revoked_at IS NULL
            )
            AND NOT EXISTS (
              SELECT 1 FROM swarm.hosted_mcp_grant_agents AS revoked_ga
              WHERE revoked_ga.grant_id = ${grant.grant_id}::uuid
                AND revoked_ga.principal_id = p.principal_id
                AND revoked_ga.revoked_at IS NOT NULL
            )
            AND EXISTS (
              SELECT 1 FROM swarm.resolve_hosted_grant_authorization(
                ${grant.grant_id}::uuid,
                ${grant.owner_user_id}::uuid,
                s.workspace_id,
                'claim_hosted_seat'
              ) AS a
              WHERE a.provider_grant_id = ${token.providerGrantId}
            )
            AND (
              (EXISTS (
                SELECT 1 FROM swarm.hosted_mcp_grant_agents AS ga
                WHERE ga.grant_id = ${grant.grant_id}::uuid
                  AND ga.principal_id = p.principal_id
                  AND ga.owner_user_id = ${grant.owner_user_id}::uuid
                  AND ga.revoked_at IS NULL
              ) AND swarm.hosted_binding_eligible(${grant.grant_id}::uuid, s.workspace_id, p.principal_id))
              OR (EXISTS (
                SELECT 1 FROM swarm.hosted_mcp_grants AS cur_g
                JOIN swarm.hosted_mcp_grant_workspaces AS gw
                  USING (grant_id, owner_user_id, manifest_digest)
                WHERE cur_g.grant_id = ${grant.grant_id}::uuid
                  AND gw.workspace_id = s.workspace_id
                  AND gw.workspace_id = ANY(cur_g.selected_workspace_ids)
                  AND gw.revoked_at IS NULL
              ) AND swarm.hosted_binding_eligible(${grant.grant_id}::uuid, p.workspace_id, NULL))
            )
          ) AS reclaim_candidate
        FROM swarm.hosted_mcp_seat_handles AS h
        JOIN swarm.hosted_mcp_seats AS s ON s.seat_id = h.seat_id
        JOIN swarm.agent_principals AS p ON p.principal_id = s.principal_id
        JOIN swarm.workspaces AS w ON w.workspace_id = s.workspace_id
        WHERE h.handle = ${handle}
          AND s.owner_user_id = ${grant.owner_user_id}::uuid
        LIMIT 2
      `;
      if (rows.length !== 1) {
        return { code: "hosted_seat_forbidden", requiresReauth: false };
      }
      const row = rows[0]!;
      if (row.seat_grant_id !== grant.grant_id) {
        let reclaimable = false;
        if (row.reclaim_candidate) {
          if (row.already_bound_to_current) {
            reclaimable = true;
          } else {
            const evaluation = await evaluateCrossGrantReclaim(tx, {
              currentGrantId: grant.grant_id,
              ownerUserId: grant.owner_user_id,
              workspaceId: row.workspace_id,
              principalId: row.principal_id,
              providerStatus: deps.providerStatus,
            });
            reclaimable = evaluation.eligible;
          }
        }
        return reclaimable
          ? {
              code: "hosted_seat_prior_grant",
              requiresReauth: false,
              agentId: row.principal_id,
              workspaceId: row.workspace_id,
            }
          : { code: "hosted_seat_prior_grant", requiresReauth: false };
      }
      if (row.principal_revoked) {
        return { code: "hosted_seat_revoked", requiresReauth: false };
      }
      if (row.seat_or_handle_revoked) {
        return { code: "hosted_seat_unavailable", requiresReauth: false };
      }
      if (row.workspace_archived) {
        return { code: "hosted_workspace_archived", requiresReauth: false };
      }
      if (!row.workspace_access_ok) {
        return { code: "hosted_workspace_access_lost", requiresReauth: false };
      }
      return { code: "hosted_seat_forbidden", requiresReauth: false };
    });
  } catch {
    return { code: "hosted_seat_forbidden", requiresReauth: false };
  }
}
