/**
 * Adding one of a person's own agents to a workspace (docs/slices/slice-3.md, part 3).
 *
 * Which agents can be offered is the repository's shared filter over the account directory
 * (`src/protocol/account-agents.ts`), the one the site uses. The server judges the add itself,
 * and asks for more than a browser can see, so an agent that is offered can still be refused.
 */
export { accountAgentFromRow, accountAgentKind, type AccountAgent } from "../../../../src/protocol/account-agents.ts";

/** The command that adds an agent to a workspace: exactly the two keys the edge takes. */
export function addAgentCommand(principalId: string): { readonly kind: "add_agent_to_workspace"; readonly principal_id: string } {
  return { kind: "add_agent_to_workspace", principal_id: principalId };
}

const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);

/** The one thing said when nobody knows whether the agent was added. */
export const ADD_UNCONFIRMED = "The add could not be confirmed.";
/**
 * Said when a request was refused after an earlier one whose outcome nobody knows, and the
 * directory shows the agent outside this workspace. It says what is true now and nothing about
 * what the earlier request did.
 */
export const ADD_REFUSED_NOT_HERE = "The server refused this request. The agent is not in this workspace now.";

/**
 * Why an add did not happen, from what the request threw. An answer the server gave is decided:
 * this request added nothing. Anything else is an outcome nobody knows.
 *
 * The edge refuses an add with a bare 403 for every reason it has (the agent's app has no live
 * connection, its owner is not a member here, it is a kind this command does not take), so the
 * sentence says only what is known: the server refused.
 */
export function addRefusal(error: unknown): { readonly decided: boolean; readonly message: string } {
  const e = isRecord(error) ? error : {};
  const status = typeof e.status === "number" ? e.status : 0;
  const refused = (message: string) => ({ decided: true, message });
  if (status === 403) return refused("The server refused to add this agent. Nothing changed.");
  if (status === 401) return refused("Your session ended. Nothing was added.");
  if (status === 429) return refused("Too many changes just now. Try again later.");
  if (status === 426) return refused("This version of the app is out of date. Reload it, then add.");
  if (status === 400) return refused("The server refused this request. Nothing changed.");
  return { decided: false, message: ADD_UNCONFIRMED };
}

/**
 * What the directory shows for the agent: in this workspace and live; shown out of it (the agent
 * itself removed, or its place here marked removed); or neither shown (no row, or no entry for
 * this workspace, which proves nothing).
 */
export type AddSeen = "member" | "not_member" | "unknown";

/**
 * Whether the directory is worth asking after a request that did not come back accepted: when
 * something is not known, this answer or an earlier one for the same agent in this opening.
 */
export function addNeedsDirectory(error: unknown, afterUnknown: boolean): boolean {
  return !addRefusal(error).decided || afterUnknown;
}

/**
 * What a row says after a request that did not come back accepted. The same rule as a removal's
 * (`settleRemoval`), the other way round.
 *
 * `afterUnknown`: an earlier press for this agent ended with an outcome nobody knows. From then
 * on a refusal speaks for its own request only, and nothing read later tells what the earlier
 * one did: it may have added the agent, and someone may have taken it out since. So "nothing
 * changed" is not said again for that row. What can be said is what is true now: the agent's
 * directory row with a live place in this workspace means it is here; a row that shows it out
 * means it is not here now; anything else says neither.
 *
 * `seen` is the directory's answer when it was asked (`addNeedsDirectory`), otherwise null.
 */
export function settleAdd(
  error: unknown,
  afterUnknown: boolean,
  seen: AddSeen | null,
): { readonly added: true } | { readonly added: false; readonly message: string; readonly unknown: boolean } {
  const refusal = addRefusal(error);
  if (seen === "member") return { added: true };
  if (!refusal.decided) return { added: false, message: ADD_UNCONFIRMED, unknown: true };
  if (!afterUnknown) return { added: false, message: refusal.message, unknown: false };
  if (seen === "not_member") return { added: false, message: ADD_REFUSED_NOT_HERE, unknown: false };
  return { added: false, message: ADD_UNCONFIRMED, unknown: true };
}
