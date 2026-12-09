import type { EnvironmentCloudLinkStateResult, EnvironmentId } from "@stock/contracts";

export function useCloudLinkState(_environmentId: EnvironmentId | null) {
  return {
    data: null as EnvironmentCloudLinkStateResult | null,
    error: null,
    isPending: false,
    refresh() {},
    target: null as { environmentId: EnvironmentId } | null,
  };
}

export function usePrimaryCloudLinkState() { return useCloudLinkState(null); }
