import {
  BearerConnectionCredential, BearerConnectionProfile, BearerConnectionRegistration, BearerConnectionTarget,
  ConnectionBlockedError, Connectivity, CredentialStore, ProfileStore, PrimaryConnectionRegistration, PrimaryConnectionTarget, Wakeups,
  type PlatformConnectionRegistration,
} from "@stock/client-runtime/connection";
import { TokenStore } from "@stock/client-runtime/authorization";
import { ClientCapabilities, Persistence, PlatformConnectionSource } from "@stock/client-runtime/platform";
import { EnvironmentId, type OrchestrationV2ThreadDetailSnapshot, type ServerConfig } from "@stock/contracts";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Queue from "effect/Queue";
import * as Stream from "effect/Stream";

import { APP_VERSION } from "../branding";
import { observeStockEnvironment, readStockEnvironment, readStockMarker, readStockSocketUrl, stockHttpOrigin } from "../lib/stock-ipc";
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

const profile = (host: RemoteStockEnvironment) => new BearerConnectionProfile({
  connectionId: host.id, environmentId: EnvironmentId.make(host.id), label: host.label,
  httpBaseUrl: host.httpOrigin, wsBaseUrl: host.socketUrl,
});
const credential = (host: RemoteStockEnvironment) => new BearerConnectionCredential({ token: host.marker });

const connectionSource = Layer.succeed(PlatformConnectionSource.PlatformConnectionSource, {
  registrations: Stream.callback<ReadonlyArray<PlatformConnectionRegistration>>((queue) =>
    Effect.acquireRelease(
      Effect.sync(() => {
        const publish = () => {
          const id = readStockEnvironment();
          const hosts = remoteStockEnvironments();
          const live = new Map(hosts.map(host => [host.id, host.marker]));
          if (id) live.set(id, readStockMarker() ?? "");
          for (const [environment, cached] of cache) {
            if (cached.marker !== live.get(environment)) cache.delete(environment);
          }
          const registrations: PlatformConnectionRegistration[] = hosts.map(host => new BearerConnectionRegistration({
            target: new BearerConnectionTarget({
              connectionId: host.id, environmentId: EnvironmentId.make(host.id), label: host.label,
            }),
            profile: profile(host), credential: credential(host),
          }));
          if (id) registrations.unshift(new PrimaryConnectionRegistration({
            target: new PrimaryConnectionTarget({
              environmentId: EnvironmentId.make(id), label: "Local",
              httpBaseUrl: stockHttpOrigin(), wsBaseUrl: readStockSocketUrl(id),
            }),
          }));
          Queue.offerUnsafe(queue, registrations);
        };
        const desktop = observeStockEnvironment(publish);
        const remote = observeRemoteStock(publish);
        return () => { desktop(); remote(); };
      }),
      (unsubscribe) => Effect.sync(unsubscribe),
    ).pipe(Effect.asVoid),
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

// IDs are issued by main for one account, workspace, seat, device and binding epoch.
interface ScopedCache {
  readonly marker: string;
  shell?: Persistence.CachedShellSnapshot;
  thread?: OrchestrationV2ThreadDetailSnapshot;
  config?: ServerConfig;
}
const cache = new Map<string, ScopedCache>();

const withCache = <A>(id: EnvironmentId, use: (entry: ScopedCache | undefined) => A) =>
  Effect.sync(() => {
    const marker = id === readStockEnvironment() ? readStockMarker() : remoteStockEnvironments().find(host => host.id === id)?.marker;
    if (!marker) return use(undefined);
    let entry = cache.get(id);
    if (!entry || entry.marker !== marker) {
      entry = { marker };
      cache.set(id, entry);
    }
    return use(entry);
  });

const clearCache = (id: EnvironmentId) => Effect.sync(() => {
  cache.delete(id);
});

const cacheStore = Layer.succeed(Persistence.EnvironmentCacheStore, {
  loadShell: (id) => withCache(id, (entry) => Option.fromNullishOr(entry?.shell)),
  saveShell: (id, snapshot, origin) => withCache(id, (entry) => {
    if (entry) entry.shell = { ...snapshot, ...(origin ? { origin } : {}) };
  }),
  loadThread: (id, threadId) => withCache(id, (entry) =>
    Option.fromNullishOr(entry?.thread?.projection.thread.id === threadId ? entry.thread : undefined)),
  saveThread: (id, snapshot) => withCache(id, (entry) => { if (entry) entry.thread = snapshot; }),
  removeThread: (id, threadId) => withCache(id, (entry) => {
    if (entry?.thread?.projection.thread.id === threadId) delete entry.thread;
  }),
  loadServerConfig: (id) => withCache(id, (entry) => Option.fromNullishOr(entry?.config)),
  saveServerConfig: (id, config) => withCache(id, (entry) => { if (entry) entry.config = config; }),
  loadVcsRefs: () => Effect.succeedNone, saveVcsRefs: () => Effect.void,
  removeVcsRefs: () => Effect.void, clearVcsRefs: () => Effect.void, clear: clearCache,
});

export const layer = Layer.mergeAll(
  connectionSource, targetStore, registrationStore, cacheStore,
  Layer.succeed(CredentialStore.ConnectionCredentialStore, {
    get: id => Effect.sync(() => Option.fromNullishOr(remoteStockEnvironments().find(host => host.id === id)).pipe(Option.map(credential))),
    put: (id, value) => Effect.suspend(() => value._tag === "BearerConnectionCredential" &&
      remoteStockEnvironments().some(host => host.id === id && host.marker === value.token) ? Effect.void : unavailable()),
    remove: () => Effect.void,
  }),
  Layer.succeed(ProfileStore.ConnectionProfileStore, {
    get: id => Effect.sync(() => Option.fromNullishOr(remoteStockEnvironments().find(host => host.id === id)).pipe(Option.map(profile))),
    put: value => Effect.suspend(() => value._tag === "BearerConnectionProfile" && remoteStockEnvironments().some(host =>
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
