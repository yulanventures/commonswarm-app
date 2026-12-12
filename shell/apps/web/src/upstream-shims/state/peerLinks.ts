import type { linkableMachines } from "@stock/client-runtime/link-request";
import type { EnvironmentId } from "@stock/contracts";

export * from "~upstream/state/peerLinks";

const NO_MACHINES: ReturnType<typeof linkableMachines> = [];
const NO_ROUTES = new Map();

/**
 * On CommonSwarm Desktop every connected environment is a binding of the same local engine, and
 * client pairing and hosted discovery stay closed. No connected binding is a machine to link or
 * to link through, so a link is made from an address and a pairing code only.
 */
export function useLinkableMachines(_environmentId: EnvironmentId, _enabled: boolean) {
  return NO_MACHINES;
}

export function useLinkThroughRoutes(_sourceId: EnvironmentId, _enabled: boolean) {
  return NO_ROUTES;
}
