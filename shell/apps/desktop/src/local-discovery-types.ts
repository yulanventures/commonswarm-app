import type { InboundPolicy } from "../../../packages/session-client/src/types.ts";

export interface DiscoveredLocalHost {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly identityPubEd25519: string;
  readonly label?: string;
  readonly providers?: readonly string[];
  readonly bindings: ReadonlyArray<{
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly principalId: string;
    readonly inboundPolicy: InboundPolicy;
    readonly engineEnvId: string;
    readonly engineProjectId: string;
    readonly engineThreadId: string | null;
  }>;
}
