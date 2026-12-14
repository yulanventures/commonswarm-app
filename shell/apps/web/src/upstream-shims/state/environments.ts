import { useMemo } from "react";
import {
  useConnectedEnvironmentIds as stockConnectedEnvironmentIds,
  useEnvironmentIdentities as stockEnvironmentIdentities,
} from "~upstream/state/environments";
import { useAgentThreadDirectory } from "../lib/stock-sidebar-slots";

export * from "~upstream/state/environments";

// Each agent can have its own transport. The label in a T3 row identifies the
// computer where it runs, regardless of which transport is currently primary.
export function useEnvironmentIdentities() {
  const identities = stockEnvironmentIdentities();
  const threads = useAgentThreadDirectory();
  return useMemo(() => !threads ? identities : identities.flatMap((identity) => {
    const thread = threads.environments.get(identity.environmentId);
    return thread ? [{ ...identity, label: thread.hostLabel }] : [];
  }), [identities, threads]);
}

export function useConnectedEnvironmentIds() {
  const ids = stockConnectedEnvironmentIds();
  const threads = useAgentThreadDirectory();
  return useMemo(() => !threads ? ids : ids.filter((id) => threads.environments.has(id)), [ids, threads]);
}
