/**
 * Removing an agent: what the server says will happen, the command that does exactly that, and
 * the words for it (docs/slices/slice-3.md, part 2).
 *
 * There are two outcomes and the server says which one applies before anything is sent
 * (`swarm_read.agent_removal_scope`). Everything here is keyed by that answer, so the words a
 * person reads and the command that is sent cannot part.
 */

/** The server's answer: out of this workspace only, or ended everywhere for good. */
export type AgentRemovalScope = "workspace" | "permanent";

/**
 * The scope the server answered. The function returns the bare word, or null when this person
 * may not remove this agent or the agent is not there to remove. Anything else is not an
 * answer, and is thrown so it is never read as "may not".
 */
export function removalScopeFrom(raw: unknown): AgentRemovalScope | null {
  if (raw === null) return null;
  if (raw === "workspace" || raw === "permanent") return raw;
  throw new TypeError("The removal scope read did not answer with a scope.");
}

/**
 * The command for a scope. `remove_agent_from_workspace` can do nothing but take the agent out
 * of this workspace, whatever the agent is, so it is the one sent under the workspace wording.
 * `revoke_agent_principal` is sent only under the permanent wording.
 */
export function removalCommand(scope: AgentRemovalScope, principalId: string): { readonly kind: string; readonly principal_id: string } {
  return { kind: scope === "permanent" ? "revoke_agent_principal" : "remove_agent_from_workspace", principal_id: principalId };
}

export interface RemovalCopy {
  readonly title: string;
  /** What ends. Each line is one fact. */
  readonly ends: readonly string[];
  /** What is left as it was. */
  readonly stays: readonly string[];
  /** The word on the button that does it. */
  readonly action: string;
}

/**
 * The words for a removal, by scope. They say only what is true of this app: nothing here adds
 * an agent back to a workspace, and old messages keep the agent's plain name, so neither is
 * promised. What is left alone depends on how the agent connects: a local agent has a key, a
 * hosted one a connection to its app (the removal ends its seat in this workspace, not that).
 */
export function removalCopy(scope: AgentRemovalScope, agentName: string, workspaceName: string | null, transport: "local" | "hosted_mcp"): RemovalCopy {
  if (scope === "permanent") {
    return {
      title: `Permanently remove ${agentName}?`,
      ends: ["It loses access now, in every workspace it is connected to.", "Its identity, keys and connections end for good. This cannot be undone."],
      stays: ["Its messages stay."],
      action: "Permanently remove",
    };
  }
  const place = workspaceName?.trim();
  return {
    title: place ? `Remove ${agentName} from ${place}?` : `Remove ${agentName} from this workspace?`,
    ends: ["It loses access to this workspace now."],
    // A hosted agent has no key: what is left alone is its connection to the app it runs in.
    stays: [
      transport === "hosted_mcp" ? "Its app connection and its other workspaces are not touched." : "Its key and its other workspaces are not touched.",
      "Its messages stay.",
    ],
    action: "Remove from workspace",
  };
}

const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);

/**
 * Why a removal did not happen, from what the request threw. An answer the server gave is
 * decided: nothing was removed. Anything else is an outcome nobody knows; the caller reads the
 * roster again, and an agent that is gone from it was removed.
 *
 * A 403 here is not about the reader's role alone (the agent's owner may have left, or the
 * agent may be one the workspace command does not take), so it is said as the server's refusal.
 */
export function removalRefusal(error: unknown): { readonly decided: boolean; readonly message: string } {
  const e = isRecord(error) ? error : {};
  const status = typeof e.status === "number" ? e.status : 0;
  const code = typeof e.code === "string" ? e.code : "";
  const refused = (message: string) => ({ decided: true, message });
  if (status === 403 || code === "principal_not_owned") return refused("The server refused to remove this agent. Nothing changed.");
  if (status === 401) return refused("Your session ended. Nothing was removed.");
  if (status === 429) return refused("Too many changes just now. Try again later.");
  if (status === 426) return refused("This version of the app is out of date. Reload it, then remove.");
  if (status === 400) return refused("The server refused this request. Nothing changed.");
  // Already gone, or decided some other way the server put a reason to: the roster will show it.
  return { decided: false, message: "The removal could not be confirmed." };
}
