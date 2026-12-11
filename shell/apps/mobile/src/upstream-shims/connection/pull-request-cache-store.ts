import { EnvironmentQueryStore } from "@stock/client-runtime/state/query-persistence";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";

// Fail-closed no-op PR query cache store (prevents SQLite persistence of unprovenanced query caches).
export const layer = Layer.succeed(EnvironmentQueryStore, {
  load: () => Effect.succeedNone,
  save: () => Effect.void,
} satisfies NonNullable<typeof EnvironmentQueryStore.Service>);
