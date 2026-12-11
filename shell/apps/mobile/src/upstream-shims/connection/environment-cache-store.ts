import { Persistence } from "@stock/client-runtime/platform";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";

// Fail-closed no-op cache store matching Web PR #1079 (no unprovenanced remote cache retention).
export const make = Effect.fn("MobileEnvironmentCacheStore.make")(function* () {
  return Persistence.EnvironmentCacheStore.of({
    loadShell: () => Effect.succeedNone,
    saveShell: () => Effect.void,
    loadThread: () => Effect.succeedNone,
    saveThread: () => Effect.void,
    removeThread: () => Effect.void,
    loadServerConfig: () => Effect.succeedNone,
    saveServerConfig: () => Effect.void,
    loadVcsRefs: () => Effect.succeedNone,
    saveVcsRefs: () => Effect.void,
    removeVcsRefs: () => Effect.void,
    clearVcsRefs: () => Effect.void,
    clear: () => Effect.void,
  });
});

export const layer: Layer.Layer<Persistence.EnvironmentCacheStore> = Layer.effect(
  Persistence.EnvironmentCacheStore,
  make(),
);
