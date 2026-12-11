import { ServerNpmReleaseError } from "@stock/contracts";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { Atom } from "effect/reactivity";
import { msg } from "gt-react";

import { m, type MessageResolver } from "../i18n/messages";
import { fetchLatestCommonSwarmCliRelease } from "../lib/fleet-host-update";

const isServerNpmReleaseError = Schema.is(ServerNpmReleaseError);

function isSupportedCommonSwarmTrack(spec: string): boolean {
  const normalized = spec.trim().toLowerCase();
  return normalized === "latest" || normalized === "stable";
}

export function npmReleaseFailureMessage(
  cause: Cause.Cause<unknown>,
  resolve: MessageResolver = m,
): string {
  const error = Option.getOrUndefined(Cause.findErrorOption(cause));
  return isServerNpmReleaseError(error)
    ? error.message
    : resolve(
        msg(
          "Could not check CommonSwarm CLI releases. Check your connection and try again.",
        ),
      );
}

/**
 * CommonSwarm release lookup shim for `UpdateEverythingDialog` and release-track checks.
 * Queries pinned `yulanventures/commonswarm-app` CLI release metadata instead of the denied
 * engine `server.getNpmRelease` RPC or any upstream package registry.
 */
export const npmReleaseAtom = Atom.family((spec: string) =>
  Atom.make(() => {
    if (!isSupportedCommonSwarmTrack(spec)) {
      return Effect.fail(
        new ServerNpmReleaseError({
          reason: m(msg("Only the stable CommonSwarm release channel is available.")),
        }),
      );
    }
    return Effect.tryPromise({
      try: async () => {
        const release = await fetchLatestCommonSwarmCliRelease();
        return release === null
          ? null
          : {
              version: release.version,
              databaseMigration: undefined as number | undefined,
            };
      },
      catch: (error) =>
        new ServerNpmReleaseError({
          reason:
            error instanceof Error && error.message.trim().length > 0
              ? error.message
              : m(msg("Could not check CommonSwarm CLI releases.")),
        }),
    });
  }).pipe(Atom.withLabel(`commonswarm-cli-release:${spec}`)),
);
