import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as ManagedRuntime from "effect/ManagedRuntime";
import { layerWebCrypto } from "effect/crypto/SecureRandom";
import { disabledRelayLayer } from "@stock/client-runtime/relay";
import { layerRemoteHttpClient } from "@stock/client-runtime/rpc";

import * as EnvironmentCacheStore from "../connection/environment-cache-store";
import * as PullRequestCacheStore from "../connection/pull-request-cache-store";
import * as NativeWebSocket from "../native/nativeWebSocket";
import * as Persistence from "../persistence/layer";
import { isProtectedDataAvailableSync, whenProtectedDataAvailable } from "./protectedData";
import { stockFetch } from "./stock-transport";

const layerHttpClient = layerRemoteHttpClient(stockFetch);
const layerFailClosedCaches = Layer.merge(
  EnvironmentCacheStore.layer,
  PullRequestCacheStore.layer,
);

export function makeRuntimeLayer<ROut, E>(
  persistenceLayer: Layer.Layer<ROut, E>,
  waitForProtectedData: () => Effect.Effect<void> = () =>
    Effect.suspend(() =>
      isProtectedDataAvailableSync() ? Effect.void : Effect.promise(whenProtectedDataAvailable),
    ),
) {
  // Defense-in-depth: override EnvironmentCacheStore and EnvironmentQueryStore AFTER
  // merging persistenceLayer so unprovenanced cache persistence stays disabled even if
  // persistenceLayer provides a SQLite or recording implementation.
  return Layer.mergeAll(
    // T3 resolves its managed relay services at startup even for bearer-only registrations.
    // Supply the same disabled services as Desktop. Only stockFetch and stockSocket carry data.
    disabledRelayLayer,
    layerWebCrypto,
    Layer.merge(NativeWebSocket.layer, layerHttpClient).pipe(
      Layer.provideMerge(persistenceLayer),
    ),
    layerFailClosedCaches,
  ).pipe(Layer.provide(Layer.effectDiscard(waitForProtectedData())));
}

const layerRuntime = makeRuntimeLayer(Persistence.layer);

export const runtime: ManagedRuntime.ManagedRuntime<
  Layer.Success<typeof layerRuntime>,
  Layer.Error<typeof layerRuntime>
> = ManagedRuntime.make(layerRuntime);

export const layer: Layer.Layer<
  Layer.Success<typeof layerRuntime>,
  Layer.Error<typeof layerRuntime>
> = Layer.effectContext(runtime.contextEffect);
