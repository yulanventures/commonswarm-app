import * as ManagedRuntime from "effect/ManagedRuntime";
import type * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { layerWebCrypto } from "effect/crypto/SecureRandom";
import * as Socket from "effect/socket/Socket";

import { disabledRelayLayer } from "@stock/client-runtime/relay";
import { layerRemoteHttpClient } from "@stock/client-runtime/rpc";
import * as PrimaryEnvironmentHttpClient from "../environments/primary/httpClient";
import * as PrimaryEnvironmentHttpLayer from "../environments/primary/httpLayer";

import { stockFetch, stockSocket } from "./stock-ipc";

const layerHttpClient = layerRemoteHttpClient(stockFetch);
const layerRuntime = Layer.mergeAll(layerHttpClient, Layer.succeed(Socket.WebSocketConstructor, stockSocket), layerWebCrypto, disabledRelayLayer);
export const runtime = ManagedRuntime.make(layerRuntime);
export const layer = Layer.effectContext(runtime.contextEffect);

const primaryHttpRuntime = ManagedRuntime.make(
  PrimaryEnvironmentHttpClient.layer.pipe(Layer.provide(PrimaryEnvironmentHttpLayer.layer)),
);

export type PrimaryHttpEffectRunner = <A, E>(
  effect: Effect.Effect<A, E, PrimaryEnvironmentHttpClient.PrimaryEnvironmentHttpClient>,
) => Promise<A>;

const livePrimaryHttpRunner: PrimaryHttpEffectRunner = (effect) =>
  primaryHttpRuntime.runPromise(effect);

let primaryHttpRunner = livePrimaryHttpRunner;

export const runPrimaryHttp = <A, E>(
  effect: Effect.Effect<A, E, PrimaryEnvironmentHttpClient.PrimaryEnvironmentHttpClient>,
) => primaryHttpRunner(effect);

export function __setPrimaryHttpRunnerForTests(runner?: PrimaryHttpEffectRunner): void {
  primaryHttpRunner = runner ?? livePrimaryHttpRunner;
}
