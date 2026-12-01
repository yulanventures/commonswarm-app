/**
 * A person's own agents, as the account directory (`swarm_read.account_agents`) lists them, and
 * which of them could be added to a workspace. Shared by the site and the new app.
 *
 * Pure: no DOM, no network. The site keeps its own drawing code in `site/src/lib/account-agents.ts`
 * and re-exports the types and the filter from here.
 */

export interface AccountAgentWorkspace {
  id: string;
  name: string;
  orgId: string;
  orgName: string;
  revokedAt: string | null;
  archivedAt: string | null;
}

export interface AccountAgent {
  id: string;
  name: string;
  model: string | null;
  transport: string;
  revokedAt: string | null;
  workspaces: AccountAgentWorkspace[];
}

/** The columns of `swarm_read.account_agents` a row is read from. */
export const ACCOUNT_AGENT_COLUMNS = ["principal_id", "name", "model", "transport", "revoked_at", "workspaces"] as const;
/** The keys of each entry of a row's `workspaces`. */
export const ACCOUNT_AGENT_WORKSPACE_KEYS = ["workspace_id", "workspace_name", "org_id", "org_name", "revoked_at", "archived_at"] as const;

const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
const stringOrNull = (value: unknown): string | null => (value == null ? null : String(value));

/** One row of the directory. Null when it has no id: such a row is not an agent anyone can act on. */
export function accountAgentFromRow(row: unknown): AccountAgent | null {
  if (!isRecord(row) || typeof row.principal_id !== "string" || row.principal_id === "") return null;
  return {
    id: row.principal_id,
    name: String(row.name ?? ""),
    model: stringOrNull(row.model),
    transport: String(row.transport ?? ""),
    revokedAt: stringOrNull(row.revoked_at),
    workspaces: (Array.isArray(row.workspaces) ? row.workspaces : []).filter(isRecord).map((workspace) => ({
      id: String(workspace.workspace_id),
      name: String(workspace.workspace_name),
      orgId: String(workspace.org_id),
      orgName: String(workspace.org_name),
      revokedAt: stringOrNull(workspace.revoked_at),
      archivedAt: stringOrNull(workspace.archived_at),
    })),
  };
}

/**
 * The agents that could be added to a workspace: not removed, not already in it, and with a
 * place in a workspace of the same organization that is not archived (for a local agent that
 * place must be live, or be this workspace's own earlier one).
 *
 * This is what a browser can know. The server asks for more (a hosted agent needs a live grant;
 * a local one must not be turn-only), so an agent offered here can still be refused.
 */
export function addableAccountAgents(agents: readonly AccountAgent[], workspaceId: string, orgId: string): AccountAgent[] {
  return agents.filter(
    (agent) =>
      ["local", "hosted_mcp"].includes(agent.transport) &&
      agent.revokedAt === null &&
      !agent.workspaces.some((w) => w.id === workspaceId && w.revokedAt === null) &&
      agent.workspaces.some((w) => w.orgId === orgId && w.archivedAt === null && (agent.transport === "hosted_mcp" || w.revokedAt === null || w.id === workspaceId)),
  );
}

/**
 * Whether the directory shows this agent in this workspace, now: the agent not removed, and its
 * place there not removed. This is the only thing that proves an add happened. An agent that is
 * merely no longer offered proves nothing: it may have been removed for good, or its row may
 * not have been returned.
 */
export function isLiveInWorkspace(agent: AccountAgent, workspaceId: string): boolean {
  return agent.revokedAt === null && agent.workspaces.some((w) => w.id === workspaceId && w.revokedAt === null);
}

/** How an agent connects, in the words the account directory uses. */
export function accountAgentKind(agent: Pick<AccountAgent, "transport">): string {
  return agent.transport === "hosted_mcp" ? "Connected app" : "Terminal";
}
