import type postgres from "npm:postgres@3.4.9";
// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import type { ProviderGrantStatus } from "./hosted-seat-auth.ts";

type Sql = postgres.TransactionSql<Record<string, unknown>>;

export interface CrossGrantReclaimEvaluation {
  readonly eligible: boolean;
  readonly retiredPredecessorGrantIds: readonly string[];
  readonly hasUsableCompetingHolder: boolean;
}

interface CompetingGrantRow {
  principal_id: string;
  workspace_id: string;
  grant_id: string;
  provider_grant_id: string;
  durable_active: boolean;
  same_owner: boolean;
  refresh_family_tombstoned: boolean;
}

function pairKey(principalId: string, workspaceId: string): string {
  return `${principalId.toLowerCase()}:${workspaceId.toLowerCase()}`;
}

/**
 * Shared cross-grant reclaim eligibility check executed under the production
 * `swarm_command` role.
 *
 * Positive retirement evidence invariant:
 * - Refresh-family retirement is NEVER inferred from `providerStatus` returning
 *   `active = false` alone, because `commonswarm_oauth.provider_family_active`
 *   also returns `false` when a grant expires or is revoked without a refresh-family
 *   tombstone.
 * - Instead, retirement requires a POSITIVE boolean from the narrowly scoped
 *   `SECURITY DEFINER` projection `swarm.hosted_grant_refresh_family_tombstoned(grant_id, owner_user_id)`
 *   evaluated in the same `swarm_command` transaction (zero direct table access to
 *   `commonswarm_oauth.refresh_family_tombstones`).
 *
 * A cross-grant reclaim (including across a fresh DCR `client_id`) is eligible
 * for `(principalId, workspaceId)` onto `currentGrantId` ONLY when:
 * 1. At least one same-owner predecessor grant (`grant_id <> currentGrantId`) holding
 *    a live binding or live seat for that principal is durably active (not owner-revoked,
 *    not owner-expired, not grant-tombstoned) AND has positive `refresh_family_tombstoned = true`
 *    AND `providerStatus(provider_grant_id).active === false`.
 * 2. ZERO competing grants (`grant_id <> currentGrantId`) holding a live binding or
 *    live seat for that principal remain usable (`durable_active === true` with no
 *    positive refresh-family tombstone, or `providerStatus` active/failing).
 * 3. When `recheckDurableAfterProvider` is enabled (used in the locked mutation
 *    transaction after `FOR UPDATE` locks on predecessor `hosted_mcp_grants` rows),
 *    every candidate retired predecessor is re-checked at fresh `clock_timestamp()`
 *    AFTER `providerStatus` returns so even wall-clock expiry crossing during the
 *    provider check is caught and refused before any mutation commits.
 */
export async function evaluateCrossGrantReclaimAcrossWorkspaces(
  tx: Sql,
  input: {
    readonly currentGrantId: string;
    readonly ownerUserId: string;
    readonly candidates: ReadonlyArray<{ readonly principalId: string; readonly workspaceId: string }>;
    readonly providerStatus: ProviderGrantStatus;
    readonly recheckDurableAfterProvider?: boolean;
  },
): Promise<Map<string, CrossGrantReclaimEvaluation>> {
  const results = new Map<string, CrossGrantReclaimEvaluation>();
  if (input.candidates.length === 0) return results;

  const normalized = new Map<string, { principalId: string; workspaceId: string }>();
  for (const candidate of input.candidates) {
    const principalId = candidate.principalId.toLowerCase();
    const workspaceId = candidate.workspaceId.toLowerCase();
    normalized.set(pairKey(principalId, workspaceId), { principalId, workspaceId });
  }
  const uniquePrincipals = [...new Set([...normalized.values()].map((c) => c.principalId))];
  const uniqueWorkspaces = [...new Set([...normalized.values()].map((c) => c.workspaceId))];

  const rows = await tx<CompetingGrantRow[]>`
    SELECT DISTINCT
      holder.principal_id,
      holder.workspace_id,
      o.grant_id,
      o.provider_grant_id,
      (
        o.state = 'active'
        AND o.revoked_at IS NULL
        AND o.connection_expired_at IS NULL
        AND (o.connection_expires_at IS NULL OR o.connection_expires_at > clock_timestamp())
        AND NOT EXISTS (
          SELECT 1 FROM swarm.revocation_tombstones AS t
          WHERE t.kind = 'hosted_grant' AND t.target_id = o.grant_id
        )
      ) AS durable_active,
      (o.owner_user_id = ${input.ownerUserId}::uuid) AS same_owner,
      swarm.hosted_grant_refresh_family_tombstoned(o.grant_id, ${input.ownerUserId}::uuid) AS refresh_family_tombstoned
    FROM swarm.hosted_mcp_grants AS o
    JOIN (
      SELECT ga.grant_id, ga.principal_id, am.workspace_id
      FROM swarm.hosted_mcp_grant_agents AS ga
      JOIN swarm.agent_workspace_memberships AS am
        ON am.principal_id = ga.principal_id
       AND am.owner_user_id = ga.owner_user_id
       AND am.revoked_at IS NULL
      WHERE ga.principal_id = ANY(${uniquePrincipals}::uuid[])
        AND am.workspace_id = ANY(${uniqueWorkspaces}::uuid[])
        AND ga.revoked_at IS NULL
      UNION
      SELECT hs.grant_id, hs.principal_id, hs.workspace_id
      FROM swarm.hosted_mcp_seats AS hs
      WHERE hs.principal_id = ANY(${uniquePrincipals}::uuid[])
        AND hs.workspace_id = ANY(${uniqueWorkspaces}::uuid[])
        AND hs.revoked_at IS NULL
    ) AS holder ON holder.grant_id = o.grant_id
    WHERE o.grant_id <> ${input.currentGrantId}::uuid
    ORDER BY holder.principal_id, holder.workspace_id, o.grant_id
  `;

  // Defense-in-depth: confirm providerStatus agrees every positively tombstoned
  // candidate is inactive. Fail-closed: any throw treats the grant as still active.
  const providerActiveCache = new Map<string, boolean>();
  for (const row of rows) {
    if (row.durable_active !== true || row.refresh_family_tombstoned !== true) continue;
    if (providerActiveCache.has(row.provider_grant_id)) continue;
    try {
      const status = await input.providerStatus(row.provider_grant_id);
      providerActiveCache.set(row.provider_grant_id, status.active === true);
    } catch {
      providerActiveCache.set(row.provider_grant_id, true);
    }
  }

  // In the locked mutation transaction, re-verify durable eligibility at fresh
  // `clock_timestamp()` AFTER `providerStatus` returns so wall-clock expiry or
  // concurrent grant changes can never slip between reads.
  let postRecheckEligibleIds: Set<string> | null = null;
  if (input.recheckDurableAfterProvider === true) {
    const candidateRetiredIds = [
      ...new Set(
        rows
          .filter(
            (row) =>
              row.durable_active === true &&
              row.same_owner === true &&
              row.refresh_family_tombstoned === true &&
              providerActiveCache.get(row.provider_grant_id) === false,
          )
          .map((row) => row.grant_id),
      ),
    ].sort();
    if (candidateRetiredIds.length > 0) {
      const stillEligible = await tx<{ grant_id: string }[]>`
        SELECT o.grant_id
        FROM swarm.hosted_mcp_grants AS o
        WHERE o.grant_id = ANY(${candidateRetiredIds}::uuid[])
          AND o.owner_user_id = ${input.ownerUserId}::uuid
          AND o.state = 'active'
          AND o.revoked_at IS NULL
          AND o.connection_expired_at IS NULL
          AND (o.connection_expires_at IS NULL OR o.connection_expires_at > clock_timestamp())
          AND NOT EXISTS (
            SELECT 1 FROM swarm.revocation_tombstones AS t
            WHERE t.kind = 'hosted_grant' AND t.target_id = o.grant_id
          )
          AND swarm.hosted_grant_refresh_family_tombstoned(o.grant_id, ${input.ownerUserId}::uuid)
      `;
      postRecheckEligibleIds = new Set(stillEligible.map((row) => row.grant_id));
    } else {
      postRecheckEligibleIds = new Set();
    }
  }

  const grouped = new Map<string, CompetingGrantRow[]>();
  for (const row of rows) {
    const key = pairKey(row.principal_id, row.workspace_id);
    if (!normalized.has(key)) continue;
    const list = grouped.get(key) ?? [];
    list.push(row);
    grouped.set(key, list);
  }

  for (const key of normalized.keys()) {
    const competing = grouped.get(key) ?? [];
    let hasUsableCompetingHolder = false;
    const retiredPredecessorGrantIds: string[] = [];
    for (const row of competing) {
      if (row.durable_active !== true) {
        // Owner-revoked, owner-expired, or grant-tombstoned: neither usable nor a
        // retired-refresh-family predecessor (preserves owner revocation/expiry intent).
        continue;
      }
      if (row.refresh_family_tombstoned !== true) {
        // No positive refresh-family tombstone: ALWAYS treated as a still-usable
        // competing holder, even if a separate provider read observes expiry/revocation.
        hasUsableCompetingHolder = true;
        continue;
      }
      const familyActive = providerActiveCache.get(row.provider_grant_id) !== false;
      if (familyActive) {
        hasUsableCompetingHolder = true;
      } else if (row.same_owner === true) {
        if (postRecheckEligibleIds === null || postRecheckEligibleIds.has(row.grant_id)) {
          retiredPredecessorGrantIds.push(row.grant_id);
        }
      } else {
        hasUsableCompetingHolder = true;
      }
    }
    const eligible = !hasUsableCompetingHolder && retiredPredecessorGrantIds.length > 0;
    results.set(key, {
      eligible,
      retiredPredecessorGrantIds: eligible ? [...new Set(retiredPredecessorGrantIds)].sort() : [],
      hasUsableCompetingHolder,
    });
  }

  return results;
}

export async function evaluateCrossGrantReclaim(
  tx: Sql,
  input: {
    readonly currentGrantId: string;
    readonly ownerUserId: string;
    readonly workspaceId: string;
    readonly principalId: string;
    readonly providerStatus: ProviderGrantStatus;
    readonly recheckDurableAfterProvider?: boolean;
  },
): Promise<CrossGrantReclaimEvaluation> {
  const map = await evaluateCrossGrantReclaimAcrossWorkspaces(tx, {
    currentGrantId: input.currentGrantId,
    ownerUserId: input.ownerUserId,
    candidates: [{ principalId: input.principalId, workspaceId: input.workspaceId }],
    providerStatus: input.providerStatus,
    recheckDurableAfterProvider: input.recheckDurableAfterProvider,
  });
  return map.get(pairKey(input.principalId, input.workspaceId)) ?? {
    eligible: false,
    retiredPredecessorGrantIds: [],
    hasUsableCompetingHolder: false,
  };
}
