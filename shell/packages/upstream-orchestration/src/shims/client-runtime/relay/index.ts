import { Atom } from "effect/reactivity";
import * as Stream from "effect/Stream";
import type * as Effect from "effect/Effect";
import type { CloudSessionIdentity } from "../platform/capabilities.ts";

export * as Discovery from "./discovery.ts";

type InertSession = CloudSessionIdentity & { readonly readClerkToken: () => Effect.Effect<null, Error> };
export const disconnectedSession = Atom.make<InertSession | null>(null);
export function disabledAccountChanges(_registry: unknown) { return Stream.empty; }

export { disabledAccountChanges as managedRelayAccountChanges, disconnectedSession as managedRelaySessionAtom };
export { disabledRelayLayer } from "./managedRelay.ts";
