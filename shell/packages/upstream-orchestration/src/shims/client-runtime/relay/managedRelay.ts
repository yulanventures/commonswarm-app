import type { EnvironmentId } from "@stock/contracts";
import type { RelayDpopAccessTokenScope, RelayEnvironmentConnectResponse, RelayProtectedError } from "@stock/contracts/relay";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";

interface DisabledSigner {
  readonly thumbprint: Effect.Effect<string, Error>;
  readonly createProof: (input: { method: string; url: string; accessToken?: string }) => Effect.Effect<string, Error>;
}

export type ManagedRelayClientError = Error & (
  | { readonly _tag: "ManagedRelayRequestFailedError"; readonly relayError?: RelayProtectedError; readonly status?: number; readonly traceId?: string }
  | { readonly _tag:
      | "ManagedRelayRequestTimeoutError"
      | "ManagedRelayUrlInvalidError"
      | "ManagedRelayAccessTokenScopesUnexpectedError"
      | "ManagedRelayDpopKeyLoadError"
      | "ManagedRelayTokenProofCreationError"
      | "ManagedRelayRequestProofCreationError" }
);

export class ManagedRelayDpopSigner extends Context.Service<ManagedRelayDpopSigner, DisabledSigner>()("commonswarm/disabled-signer") {}

export class ManagedRelayClient extends Context.Service<ManagedRelayClient, {
  readonly connectEnvironment: (input: {
    readonly clerkToken: string;
    readonly scopes: readonly RelayDpopAccessTokenScope[];
    readonly environmentId: EnvironmentId;
    readonly deviceId?: string;
  }) => Effect.Effect<RelayEnvironmentConnectResponse, ManagedRelayClientError>;
}>()("commonswarm/disabled-relay") {}

const unavailable = Object.assign(new Error("Remote tunnel is unavailable."), { _tag: "ManagedRelayUrlInvalidError" as const });

export const disabledRelayLayer = Layer.mergeAll(
  Layer.succeed(ManagedRelayDpopSigner, { thumbprint: Effect.fail(unavailable), createProof: () => Effect.fail(unavailable) }),
  Layer.succeed(ManagedRelayClient, { connectEnvironment: () => Effect.fail(unavailable) }),
);
