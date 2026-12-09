import {
  makeThreadTriageOutboxStore,
  ThreadTriageOutboxStorageError,
} from "@stock/client-runtime/platform";
import * as Effect from "effect/Effect";

let rawOutbox: string | null = null;

/** Memory-only triage outbox cleared on account, workspace, or scope change. */
export const browserThreadTriageOutboxStore = makeThreadTriageOutboxStore((next) =>
  Effect.try({
    try: () => {
      const value = next(rawOutbox);
      if (value !== null) rawOutbox = value;
    },
    catch: (cause) => new ThreadTriageOutboxStorageError({ cause }),
  }),
);

export function resetThreadTriageOutboxStore(): void {
  rawOutbox = null;
}
