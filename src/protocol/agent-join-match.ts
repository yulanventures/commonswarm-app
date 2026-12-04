/*
 * Which new agent is this attempt's. No imports, on purpose: a client's controller loads this
 * without loading the host catalog.
 *
 * THIS ATTEMPT, NOT ANY NEW AGENT. A watch for a join runs for connector apps only, so the agent
 * must have joined over the hosted connection, and a typed name must match, ignoring case. With
 * the name left blank the agent names itself, so any new hosted agent of the person's is the best
 * match a client can make; exact matching needs the server to echo the attempt.
 */
export interface JoinCandidate {
  principalId: string;
  name: string;
  ownerUserId: string | null;
  transport?: string | null;
}

/** The agent this attempt is waiting for, or null. `known` holds the agents present when it began. */
export function joinAttemptMatch<T extends JoinCandidate>(agents: readonly T[], attempt: {
  ownerUserId: string;
  known: ReadonlySet<string>;
  name: string;
}): T | null {
  const wanted = attempt.name.trim().toLocaleLowerCase();
  return agents.find((agent) => agent.ownerUserId === attempt.ownerUserId
    && !attempt.known.has(agent.principalId)
    && agent.transport === "hosted_mcp"
    && (!wanted || agent.name.trim().toLocaleLowerCase() === wanted)) ?? null;
}
