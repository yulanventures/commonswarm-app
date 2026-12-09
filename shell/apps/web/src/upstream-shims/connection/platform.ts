import {
  ConnectionBlockedError, Connectivity, CredentialStore, ProfileStore, PrimaryConnectionRegistration, PrimaryConnectionTarget, Wakeups,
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

const connectionSource = Layer.succeed(PlatformConnectionSource.PlatformConnectionSource, {
  registrations: Stream.callback<ReadonlyArray<PrimaryConnectionRegistration>>((queue) =>
    Effect.acquireRelease(
      Effect.sync(() => observeStockEnvironment((id) => {
        if (cache?.id !== id) cache = undefined;
        Queue.offerUnsafe(queue, id ? [new PrimaryConnectionRegistration({
          target: new PrimaryConnectionTarget({
            environmentId: EnvironmentId.make(id), label: "Local",
            httpBaseUrl: stockHttpOrigin(), wsBaseUrl: readStockSocketUrl(id),
          }),
        })] : []);
      })),
      (unsubscribe) => Effect.sync(unsubscribe),
    ).pipe(Effect.asVoid),
  ),
});

const targetStore = Layer.succeed(Persistence.ConnectionTargetStore, {
  list: Effect.succeed([]), listDisabled: Effect.succeed([]), listRemoved: Effect.succeed([]), listPinned: Effect.succeed([]),
});

const readOnly = () => Effect.fail(new Persistence.ConnectionPersistenceError({
  operation: "register-connection", message: "Environment registration is managed by Desktop.",
}));

const registrationStore = Layer.succeed(Persistence.ConnectionRegistrationStore, {
  register: readOnly, setRoutes: readOnly, remove: readOnly, setEnabled: readOnly,
  forgetRemoved: Effect.void, setPinned: readOnly,
});

// IDs are issued by main for one account, workspace, seat, device and binding epoch.
interface ScopedCache {
  readonly id: EnvironmentId;
  shell?: Persistence.CachedShellSnapshot;
  thread?: OrchestrationV2ThreadDetailSnapshot;
  config?: ServerConfig;
}
let cache: ScopedCache | undefined;

const withCache = <A>(id: EnvironmentId, use: (entry: ScopedCache | undefined) => A) =>
  Effect.sync(() => {
    if (id !== readStockEnvironment()) return use(undefined);
    if (cache?.id !== id) cache = { id };
    return use(cache);
  });

const clearCache = (id: EnvironmentId) => Effect.sync(() => {
  if (cache?.id === id) cache = undefined;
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
    get: () => Effect.succeedNone, put: unavailable, remove: () => Effect.void,
  }),
  Layer.succeed(ProfileStore.ConnectionProfileStore, {
    get: () => Effect.succeedNone, put: unavailable, remove: () => Effect.void,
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
