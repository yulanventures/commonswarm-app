import { Navigate } from "@tanstack/react-router";

export * from "~upstream/components/settings/ConnectionsSettings";

/**
 * The Environments and Sharing & access pages stay closed on CommonSwarm Desktop. The local owner
 * holds the access scopes only to answer a thread's link request and to move a thread; client
 * pairing, pairing links and network access have no CommonSwarm route, so an in-app link to
 * either page lands on General.
 */
export function ConnectionsSettings(_props: { readonly view: "environments" | "access" }) {
  return <Navigate to="/settings/general" replace />;
}
