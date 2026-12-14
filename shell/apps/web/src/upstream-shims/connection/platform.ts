import {
  BearerConnectionCredential, BearerConnectionProfile, BearerConnectionRegistration, BearerConnectionTarget,
  ConnectionBlockedError, Connectivity, CredentialStore, ProfileStore, PrimaryConnectionRegistration, PrimaryConnectionTarget, Wakeups,
  type PlatformConnectionRegistration,
} from "@stock/client-runtime/connection";
import { TokenStore } from "@stock/client-runtime/authorization";
import { ClientCapabilities, Persistence, PlatformConnectionSource } from "@stock/client-runtime/platform";
import { EnvironmentId } from "@stock/contracts";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Queue from "effect/Queue";
import * as Stream from "effect/Stream";

import { APP_VERSION } from "../branding";
import {
  observeLocalStockEnvironments,
  readLocalStockEnvironments,
  readStockMarker,
  type LocalStockEnvironment,
} from "../lib/stock-ipc";
import { stockEnvironmentCache } from "../lib/stock-cache-fence";
import { clientPresentationMetadata } from "./clientMetadata";
import { observeRemoteStock, remoteStockEnvironments, type RemoteStockEnvironment } from "../lib/stock-remote";

export function currentClientMetadata() {
  return clientPresentationMetadata({
    appVersion: APP_VERSION,
    hosted: false,
    identity: { userAgent: navigator.userAgent, platform: navigator.platform, maxTouchPoints: navigator.maxTouchPoints },
    desktopBridge: undefined,
  });
}

const unavailable = () => Effect.fail(new ConnectionBlockedError({
  reason: "unsupported", detail: "This environment connection is unavailable.",
}));

interface BearerEnvironmentDescriptor {
  readonly id: string;
  readonly label: string;
  readonly httpOrigin: string;
  readonly socketUrl: string;
  readonly marker: string;
}

const profile = (host: BearerEnvironmentDescriptor) => new BearerConnectionProfile({
  connectionId: host.id, environmentId: EnvironmentId.make(host.id), label: host.label,
  httpBaseUrl: host.httpOrigin, wsBaseUrl: host.socketUrl,
});
const credential = (host: BearerEnvironmentDescriptor) => new BearerConnectionCredential({ token: host.marker });

function localAsBearer(local: LocalStockEnvironment): BearerEnvironmentDescriptor {
  return {
    id: local.environmentId,
    label: local.label,
    httpOrigin: local.httpOrigin,
    socketUrl: local.socketUrl,
    marker: local.marker,
  };
}

function bearerEnvironments(): readonly BearerEnvironmentDescriptor[] {
  const locals = readLocalStockEnvironments()
    .filter((entry) => entry.kind === "seat")
    .map(localAsBearer);
  return [...locals, ...remoteStockEnvironments()];
}

function registrationSignature(
  locals: readonly LocalStockEnvironment[],
  hosts: readonly RemoteStockEnvironment[],
): string {
  return JSON.stringify([
    hosts.map((host) => [host.id, host.label, host.httpOrigin, host.socketUrl, host.marker]),
    locals.map((local) => [local.environmentId, local.label, local.httpOrigin, local.socketUrl, local.marker]),
  ]);
}

function buildPlatformRegistrations(
  locals: readonly LocalStockEnvironment[],
  hosts: readonly RemoteStockEnvironment[],
): ReadonlyArray<PlatformConnectionRegistration> {
  const registrations: PlatformConnectionRegistration[] = hosts.map(host => new BearerConnectionRegistration({
    target: new BearerConnectionTarget({
      connectionId: host.id, environmentId: EnvironmentId.make(host.id), label: host.label,
    }),
    profile: profile(host), credential: credential(host),
  }));
  for (const local of locals) {
    // The registry tears down a running session when its target type changes. Keep every
    // seat on its own scoped address throughout selection. Only the threadless host uses
    // the primary transport. The catalog projects the selected seat for the stock UI.
    if (local.kind === "host") {
      registrations.unshift(new PrimaryConnectionRegistration({
        target: new PrimaryConnectionTarget({
          environmentId: EnvironmentId.make(local.environmentId), label: local.label,
          httpBaseUrl: local.httpOrigin, wsBaseUrl: local.socketUrl,
        }),
      }));
    } else {
      const descriptor = localAsBearer(local);
      registrations.push(new BearerConnectionRegistration({
        target: new BearerConnectionTarget({
          connectionId: descriptor.id, environmentId: EnvironmentId.make(descriptor.id), label: descriptor.label,
        }),
        profile: profile(descriptor), credential: credential(descriptor),
      }));
    }
  }
  return registrations;
}

const connectionSource = Layer.succeed(PlatformConnectionSource.PlatformConnectionSource, {
  registrations: Stream.unwrap(
    Effect.gen(function* () {
      const dirty = yield* Queue.sliding<void>(1);
      let lastSignature: string | undefined;
      const onSourceChange = (force = false) => {
        const locals = readLocalStockEnvironments();
        const hosts = remoteStockEnvironments();
        const signature = registrationSignature(locals, hosts);
        if (!force && signature === lastSignature) return;
        lastSignature = signature;
        Queue.offerUnsafe(dirty, undefined);
      };
      yield* Effect.acquireRelease(
        Effect.sync(() => {
          const desktop = observeLocalStockEnvironments(() => onSourceChange(false), { allowHostFallback: true });
          const remote = observeRemoteStock(() => onSourceChange(false));
          onSourceChange(true);
          return () => {
            desktop();
            remote();
          };
        }),
        (unsubscribe) => Effect.sync(unsubscribe).pipe(Effect.andThen(Queue.shutdown(dirty))),
      );
      return Stream.fromQueue(dirty).pipe(
        Stream.map(() => {
          const locals = readLocalStockEnvironments();
          const hosts = remoteStockEnvironments();
          return buildPlatformRegistrations(locals, hosts);
        }),
      );
    }),
  ),
});

const targetStore = Layer.succeed(Persistence.ConnectionTargetStore, {
  list: Effect.succeed([]), listDisabled: Effect.succeed([]), listRemoved: Effect.succeed([]), listPinned: Effect.succeed([]),
});

const readOnly = () => Effect.fail(new Persistence.ConnectionPersistenceError({
  operation: "register-connection", message: "Environment registration is managed by CommonSwarm.",
}));

const registrationStore = Layer.succeed(Persistence.ConnectionRegistrationStore, {
  register: readOnly, setRoutes: readOnly, remove: readOnly, setEnabled: readOnly,
  forgetRemoved: Effect.void, setPinned: readOnly,
});

const clearCache = (id: EnvironmentId) => Effect.sync(() => {
  stockEnvironmentCache.clear(id);
});

const cacheStore = Layer.succeed(Persistence.EnvironmentCacheStore, {
  loadShell: (id) => Effect.sync(() => Option.fromNullishOr(stockEnvironmentCache.loadShell(id))),
  saveShell: (id, snapshot, origin) => Effect.sync(() => {
    stockEnvironmentCache.saveShell(id, snapshot, origin);
  }),
  loadThread: (id, threadId) => Effect.sync(() => Option.fromNullishOr(stockEnvironmentCache.loadThread(id, threadId))),
  saveThread: (id, snapshot) => Effect.sync(() => {
    stockEnvironmentCache.saveThread(id, snapshot);
  }),
  removeThread: (id, threadId) => Effect.sync(() => {
    stockEnvironmentCache.removeThread(id, threadId);
  }),
  loadServerConfig: (id) => Effect.sync(() => Option.fromNullishOr(stockEnvironmentCache.loadServerConfig(id))),
  saveServerConfig: (id, config) => Effect.sync(() => {
    stockEnvironmentCache.saveServerConfig(id, config);
  }),
  loadVcsRefs: () => Effect.succeedNone, saveVcsRefs: () => Effect.void,
  removeVcsRefs: () => Effect.void, clearVcsRefs: () => Effect.void, clear: clearCache,
});

export const layer = Layer.mergeAll(
  connectionSource, targetStore, registrationStore, cacheStore,
  Layer.succeed(CredentialStore.ConnectionCredentialStore, {
    get: id => Effect.sync(() => Option.fromNullishOr(bearerEnvironments().find(host => host.id === id)).pipe(Option.map(credential))),
    put: (id, value) => Effect.suspend(() => value._tag === "BearerConnectionCredential" &&
      bearerEnvironments().some(host => host.id === id && host.marker === value.token) ? Effect.void : unavailable()),
    remove: () => Effect.void,
  }),
  Layer.succeed(ProfileStore.ConnectionProfileStore, {
    get: id => Effect.sync(() => Option.fromNullishOr(bearerEnvironments().find(host => host.id === id)).pipe(Option.map(profile))),
    put: value => Effect.suspend(() => value._tag === "BearerConnectionProfile" && bearerEnvironments().some(host =>
      host.id === value.connectionId && host.httpOrigin === value.httpBaseUrl && host.socketUrl === value.wsBaseUrl
    ) ? Effect.void : unavailable()),
    remove: () => Effect.void,
  }),
  Layer.succeed(TokenStore.RemoteDpopAccessTokenStore, {
    get: () => Effect.succeedNone, put: unavailable, remove: () => Effect.void,
  }),
  Connectivity.layer({ status: Effect.succeed("online"), changes: Stream.empty }),
  Wakeups.layer({ changes: Stream.empty }),
  Layer.succeed(ClientCapabilities.CloudSession, { identity: Effect.succeedNone, clerkToken: unavailable() }),
  Layer.succeed(ClientCapabilities.RelayDeviceIdentity, { deviceId: Effect.succeedNone }),
  Layer.sync(ClientCapabilities.ClientPresentation, () => ({ metadata: currentClientMetadata() })),
  Layer.succeed(ClientCapabilities.PrimaryEnvironmentAuth, {
    bearerToken: Effect.sync(() => Option.fromNullishOr(readStockMarker())),
  }),
  Layer.succeed(ClientCapabilities.SshEnvironmentGateway, {
    provision: unavailable, prepare: unavailable, disconnect: unavailable,
  }),
  Layer.succeed(Persistence.EnvironmentOwnedDataCleanup, {
    clear: clearCache,
  }),
);
