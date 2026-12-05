// Native session service contract. The Desktop owner adapter supplies its implementation.
import * as Context from "effect/Context";
import type * as Effect from "effect/Effect";
import type * as Scope from "effect/Scope";
import type * as Stream from "effect/Stream";
import type * as Rpc from "effect/rpc/Rpc";
import type * as RpcClientError from "effect/rpc/RpcClientError";
import type { ServerConfig, ServerConfigStreamEvent } from "../../../generated/contracts/server.ts";
import type { WsSubscribeServerConfigRpc, WS_METHODS } from "../../../generated/contracts/rpc.ts";
import type { WsRpcProtocolClient } from "../../../generated/client-runtime/rpc/protocol.ts";
import type { ConnectionAttemptError, PreparedConnection } from "../../../generated/client-runtime/connection/model.ts";

export interface RpcSession {
  readonly client: WsRpcProtocolClient;
  readonly initialConfig: Effect.Effect<ServerConfig, ConnectionAttemptError>;
  readonly subscribeServerConfig: (
    input?: ServerConfigSubscriptionInput,
  ) => ServerConfigSubscription;
  readonly ready: Effect.Effect<void, ConnectionAttemptError>;
  readonly probe: Effect.Effect<void, ConnectionAttemptError>;
  /** Frames received so far: proof the socket is alive that needs no reply. */
  readonly inboundFrames: Effect.Effect<number>;
  /** Whether a request went out after the last frame came in. */
  readonly awaitingReply: Effect.Effect<boolean>;
  readonly closed: Effect.Effect<never, ConnectionAttemptError>;
}

export class RpcSessionFactory extends Context.Service<
  RpcSessionFactory,
  {
    readonly connect: (
      connection: PreparedConnection,
    ) => Effect.Effect<RpcSession, ConnectionAttemptError, Scope.Scope>;
  }
>()("@commonswarm/upstream-orchestration/rpc/session/RpcSessionFactory") {}

type ServerConfigSubscriptionError =
  | Rpc.ErrorExit<typeof WsSubscribeServerConfigRpc>
  | RpcClientError.RpcClientError;
type ServerConfigSubscription = Stream.Stream<
  ServerConfigStreamEvent,
  ServerConfigSubscriptionError
>;
type ServerConfigSubscriptionInput = Parameters<
  WsRpcProtocolClient[typeof WS_METHODS.subscribeServerConfig]
>[0];
