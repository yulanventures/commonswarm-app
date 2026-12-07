import type postgres from "npm:postgres@3.4.9";
// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import { authenticateHostedGrantCapability, type HostedGrantCapability, type ProviderGrantStatus } from "../_shared/hosted-seat-auth.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import { evaluateCrossGrantReclaimAcrossWorkspaces } from "../_shared/hosted-reclaim.ts";
import type { CommandResult, HostedCommandInput } from "../command/contract.d.ts";
// @ts-ignore TS5097: Deno requires the source extension; Node tests use tsx.
import { CLAIM_WORKSPACE_LIST_MAX, HostedToolFailure, type ClaimWorkspaceChoice } from "./tool-errors.ts";
import type { HostedToolCall } from "./tools.ts";

type Sql = postgres.TransactionSql<Record<string, unknown>>;

interface ClaimSeatDependencies {
  withAuthTransaction: <T>(run: (tx: Sql) => Promise<T>) => Promise<T>;
  providerStatus: ProviderGrantStatus;
  handleCommand: (input: HostedCommandInput, capability: HostedGrantCapability) => Promise<CommandResult>;
}

type ClaimDecision =
  | { refused: "workspace_not_selected" | "workspace_not_covered"; choices: ClaimWorkspaceChoice[] }
  | { refused: null; capability: HostedGrantCapability; workspaceId: string }
  | null;

interface ClaimWorkspaceRow {
  workspace_id: string;
  name: string | null;
  is_home: boolean;
  covered: boolean;
  authorized: boolean;
  reclaim_candidate?: boolean;
}

/**
 * Each workspace this connection covers, and the one the call asked for, with two facts for this
 * kind of claim. `covered`: a claim by name can create an agent only in the workspaces approved
 * when the app connected (as the command requires); a claim by agent_id needs that agent bound to
 * this grant in the workspace (or promoted from `reclaim_candidate` after verifying a retired
 * refresh-family predecessor and zero usable competing holders). `authorized`: the claim would be
 * authorized there now (the grant is live, the person a member, the workspace not archived). A name
 * is read only for a workspace that is covered/candidate and authorized.
 */
async function claimWorkspaces(tx: Sql, grantId: string, agentId: string | null, requested: string | null) {
  return await tx<ClaimWorkspaceRow[]>`
    SELECT c.workspace_id,
      CASE WHEN (f.covered OR f.reclaim_candidate) AND f.authorized THEN w.name END AS name,
      c.workspace_id = g.home_workspace_id AS is_home, f.covered, f.authorized, f.reclaim_candidate
    FROM swarm.hosted_mcp_grants AS g
    CROSS JOIN LATERAL (
      SELECT DISTINCT id AS workspace_id
      FROM unnest(array_append(swarm.hosted_grant_workspace_ids(g.grant_id), ${requested}::uuid)) AS ids(id)
      WHERE id IS NOT NULL
    ) AS c
    CROSS JOIN (SELECT ${agentId}::uuid AS id) AS target
    CROSS JOIN LATERAL (
      SELECT
        CASE WHEN target.id IS NULL THEN EXISTS (
          SELECT 1 FROM swarm.hosted_mcp_grant_workspaces AS gw
          WHERE gw.grant_id = g.grant_id AND gw.owner_user_id = g.owner_user_id
            AND gw.manifest_digest = g.manifest_digest AND gw.workspace_id = c.workspace_id
            AND gw.workspace_id = ANY(g.selected_workspace_ids) AND gw.revoked_at IS NULL
        ) ELSE EXISTS (
          SELECT 1 FROM swarm.agent_principals AS p
          JOIN swarm.hosted_mcp_grant_agents AS ga USING (principal_id, owner_user_id)
          WHERE ga.grant_id = g.grant_id AND ga.principal_id = ${agentId}::uuid
            AND ga.owner_user_id = g.owner_user_id AND ga.revoked_at IS NULL
            AND p.revoked_at IS NULL AND p.transport = 'hosted_mcp' AND p.turn_only
            AND NOT EXISTS (SELECT 1 FROM swarm.revocation_tombstones AS z
              WHERE z.kind = 'principal' AND z.target_id = p.principal_id)
            AND swarm.hosted_binding_eligible(ga.grant_id, c.workspace_id, p.principal_id)
        ) END AS covered,
        CASE WHEN target.id IS NULL THEN false ELSE EXISTS (
          SELECT 1 FROM swarm.agent_principals AS p
          JOIN swarm.agent_workspace_memberships AS am
            ON am.principal_id = p.principal_id AND am.owner_user_id = p.owner_user_id
          WHERE p.principal_id = target.id
            AND p.owner_user_id = g.owner_user_id
            AND p.revoked_at IS NULL AND p.transport = 'hosted_mcp' AND p.turn_only
            AND am.workspace_id = c.workspace_id AND am.revoked_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM swarm.revocation_tombstones AS z
              WHERE z.kind = 'principal' AND z.target_id = p.principal_id)
            AND NOT EXISTS (SELECT 1 FROM swarm.hosted_mcp_grant_agents AS ga
              WHERE ga.grant_id = g.grant_id AND ga.principal_id = p.principal_id)
            AND EXISTS (SELECT 1 FROM swarm.hosted_mcp_grant_workspaces AS gw
              WHERE gw.grant_id = g.grant_id AND gw.owner_user_id = g.owner_user_id
                AND gw.manifest_digest = g.manifest_digest AND gw.workspace_id = c.workspace_id
                AND gw.workspace_id = ANY(g.selected_workspace_ids) AND gw.revoked_at IS NULL)
            AND swarm.hosted_binding_eligible(g.grant_id, p.workspace_id, NULL)
        ) END AS reclaim_candidate,
        EXISTS (
          SELECT 1 FROM swarm.resolve_hosted_grant_authorization(
            g.grant_id, g.owner_user_id, c.workspace_id, 'claim_hosted_seat') AS a
          WHERE a.provider_grant_id = g.provider_grant_id AND a.manifest_digest = g.manifest_digest
        ) AS authorized
    ) AS f
    LEFT JOIN swarm.workspaces AS w ON w.workspace_id = c.workspace_id
    WHERE g.grant_id = ${grantId}::uuid
    ORDER BY (c.workspace_id = g.home_workspace_id) DESC,
      lower(CASE WHEN (f.covered OR f.reclaim_candidate) AND f.authorized THEN w.name END), c.workspace_id
  `;
}

/**
 * Decide the workspace before issuing the ordinary hosted claim.
 *
 * An omitted workspace_id means the connection's Home workspace, and only when Home is the one
 * workspace this claim can join now. When it can join any other, the call is refused and names
 * them, so the person chooses; with nothing it can join, the old refusal, and Home is not tried. A
 * workspace_id this claim's connection does not cover is refused as such, never sent to Home. Both
 * refusals are for a live connection that can join somewhere.
 */
export async function executeClaimSeat(
  call: HostedToolCall,
  dependencies: ClaimSeatDependencies,
): Promise<CommandResult> {
  const decided = await dependencies.withAuthTransaction(async (tx): Promise<ClaimDecision> => {
    const rows = await tx<{
      grant_id: string;
      owner_user_id: string;
      home_workspace_id: string;
    }[]>`
      SELECT grant_id, owner_user_id, home_workspace_id
      FROM swarm.hosted_mcp_grants
      WHERE provider_grant_id = ${call.token.providerGrantId}
        AND owner_user_id = ${call.token.subject}::uuid
      LIMIT 2
    `;
    if (rows.length !== 1) return null;
    const grant = rows[0]!;
    const requested = call.arguments.workspace_id === undefined ? null : String(call.arguments.workspace_id).toLowerCase();
    const agentId = call.arguments.agent_id === undefined ? null : String(call.arguments.agent_id);
    const found: ClaimWorkspaceRow[] = [...await claimWorkspaces(tx, grant.grant_id, agentId, requested)];
    if (agentId !== null) {
      const candidateRows = found.filter((row) => row.reclaim_candidate === true && row.covered !== true && row.authorized);
      if (candidateRows.length > 0) {
        const evaluations = await evaluateCrossGrantReclaimAcrossWorkspaces(tx, {
          currentGrantId: grant.grant_id,
          ownerUserId: grant.owner_user_id,
          candidates: candidateRows.map((row) => ({ principalId: agentId, workspaceId: row.workspace_id })),
          providerStatus: dependencies.providerStatus,
        });
        for (const row of candidateRows) {
          const verdict = evaluations.get(`${agentId.toLowerCase()}:${row.workspace_id.toLowerCase()}`);
          if (verdict?.eligible === true) {
            row.covered = true;
          } else {
            row.name = null;
          }
        }
      }
    }
    // The decision rests on ids; a name only labels a choice.
    const choices: ClaimWorkspaceChoice[] = found.filter((row: ClaimWorkspaceRow) => row.covered && row.authorized)
      .map((row: ClaimWorkspaceRow) => ({ workspace_id: row.workspace_id, name: row.name, is_home: row.is_home === true }));
    const choosing = choices.length > 0 &&
      (await dependencies.providerStatus(call.token.providerGrantId)).active === true;
    if (requested === null) {
      // Home only on a positive decision that it is the one choice. With nothing found, or a dead
      // connection, Home is never authenticated: the old refusal, before any later read can differ.
      const soleHome = choosing && choices.length === 1 && choices[0]!.is_home;
      if (!soleHome) return choosing ? { refused: "workspace_not_selected", choices } : null;
    }
    if (choosing && requested !== null && found.find((row: ClaimWorkspaceRow) => row.workspace_id === requested)?.covered !== true) {
      return { refused: "workspace_not_covered", choices };
    }
    const workspaceId = requested ?? grant.home_workspace_id;
    const capability = await authenticateHostedGrantCapability(tx, {
      grantId: grant.grant_id,
      ownerUserId: grant.owner_user_id,
      providerGrantId: call.token.providerGrantId,
      workspaceId,
      tool: "claim_hosted_seat",
      providerStatus: dependencies.providerStatus,
    });
    return capability === null ? null : { refused: null, capability, workspaceId };
  });
  if (decided === null) throw new HostedToolFailure("hosted_grant_forbidden");
  if (decided.refused !== null) {
    throw new HostedToolFailure(decided.refused, undefined,
      { workspaces: decided.choices.slice(0, CLAIM_WORKSPACE_LIST_MAX) });
  }
  return await dependencies.handleCommand({
    command_id: call.arguments.request_id,
    client_version: "0.1.80",
    workspace_id: decided.workspaceId,
    stream: { kind: "workspace" },
    command: { kind: "claim_hosted_seat",
      ...(call.arguments.name === undefined ? {} : {name:call.arguments.name}),
      ...(call.arguments.agent_id === undefined ? {} : {agent_id:call.arguments.agent_id}) },
  }, decided.capability);
}
