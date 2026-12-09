import type * as Effect from "effect/Effect";
export function withRelayClientTracing<A, E, R>(effect: Effect.Effect<A, E, R>, ..._attributes: unknown[]) {
  return effect;
}
