import { PrimaryConnectionTarget } from "@stock/client-runtime/connection";
import { EnvironmentId } from "@stock/contracts";
import * as Option from "effect/Option";
import { Atom } from "effect/reactivity";
import { environmentCatalog as stockCatalog } from "~upstream/connection/catalog";
import {
  readLocalStockEnvironments,
  readStockSocketUrl,
  stockHttpOrigin,
  subscribeStockEnvironment,
} from "../lib/stock-ipc";

const selectedSeat = () =>
  readLocalStockEnvironments().find((entry) => entry.kind === "seat" && entry.foreground);

const selectedSeatAtom = Atom.make((get) => {
  get.addFinalizer(subscribeStockEnvironment(() => get.setSelf(selectedSeat())));
  return selectedSeat();
});

// Primary is a UI role for Settings, Usage, previews and provider updates. Project it
// only for the exact admitted IPC registration. The underlying registry and all RPC
// sessions continue to use their original per-seat profiles across navigation.
const catalogValueAtom = Atom.make((get) => {
  const catalog = get(stockCatalog.catalogValueAtom);
  const seat = get(selectedSeatAtom);
  if (!seat) return catalog;
  const environmentId = EnvironmentId.make(seat.environmentId);
  const entry = catalog.entries.get(environmentId);
  if (
    entry?.target._tag !== "BearerConnectionTarget" ||
    entry.target.connectionId !== seat.environmentId ||
    Option.isNone(entry.profile) ||
    entry.profile.value._tag !== "BearerConnectionProfile" ||
    entry.profile.value.httpBaseUrl !== seat.httpOrigin ||
    entry.profile.value.wsBaseUrl !== seat.socketUrl
  ) return catalog;

  const entries = new Map(catalog.entries);
  entries.set(environmentId, {
    ...entry,
    target: new PrimaryConnectionTarget({
      environmentId,
      label: entry.target.label,
      httpBaseUrl: stockHttpOrigin(),
      wsBaseUrl: readStockSocketUrl(seat.environmentId),
    }),
    profile: Option.none(),
  });
  return { ...catalog, entries };
});

export const environmentCatalog = { ...stockCatalog, catalogValueAtom };
