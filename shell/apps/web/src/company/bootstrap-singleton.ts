import { bootstrapWebShell } from "../bootstrap.ts";
import { prepareCompanyLocation as prepareLocation, takeCompanyCallback } from "./callback.ts";

// A single account manager owns storage listeners and the active desktop session across route visits.
let bootstrapPromise: ReturnType<typeof bootstrapWebShell> | undefined;

export function startCompanyBootstrap(): ReturnType<typeof bootstrapWebShell> {
  bootstrapPromise ??= bootstrapWebShell({ capturedCallbackUrl: takeCompanyCallback() }).catch(
    (error: unknown) => {
      bootstrapPromise = undefined;
      throw error;
    },
  );
  return bootstrapPromise;
}

export function prepareCompanyLocationBoot(): void {
  prepareLocation();
  void startCompanyBootstrap().catch(() => {});
}
