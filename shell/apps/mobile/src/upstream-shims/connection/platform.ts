import {
  BearerConnectionCredential,
  BearerConnectionProfile,
  BearerConnectionRegistration,
  BearerConnectionTarget,
  ConnectionBlockedError,
  CredentialStore,
  ProfileStore,
  Wakeups,
  type PlatformConnectionRegistration,
} from "@stock/client-runtime/connection";
import { TokenStore } from "@stock/client-runtime/authorization";
import { ClientCapabilities, Persistence, PlatformConnectionSource } from "@stock/client-runtime/platform";
import { EnvironmentId } from "@stock/contracts";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Queue from "effect/Queue";
import * as Stream from "effect/Stream";
import Constants from "expo-constants";
import * as Network from "expo-network";
import { AppState } from "react-native";

import { authClientMetadata } from "../lib/authClientMetadata";
import * as Runtime from "../lib/runtime";
import {
  observeRemoteStock,
  remoteStockEnvironments,
  type RemoteStockEnvironment,
} from "../lib/stock-transport";
import { mobileApplicationActiveWakeup } from "./app-state-wakeups";
import * as EnvironmentCacheStore from "./environment-cache-store";
import { createMobileNetworkState } from "./network-state";
import * as PullRequestCacheStore from "./pull-request-cache-store";

const unavailable = () =>
  Effect.fail(
    new ConnectionBlockedError({
      reason: "unsupported",
      detail: "This environment connection is managed by CommonSwarm.",
    }),
  );

const profile = (host: RemoteStockEnvironment) =>
  new BearerConnectionProfile({
    connectionId: host.id,
    environmentId: EnvironmentId.make(host.id),
    label: host.label,
    httpBaseUrl: host.httpOrigin,
    wsBaseUrl: host.socketUrl,
  });

const credential = (host: RemoteStockEnvironment) =>
  new BearerConnectionCredential({ token: host.marker });

function registrationSignature(hosts: readonly RemoteStockEnvironment[]): string {
  return JSON.stringify(
    hosts.map((host) => [host.id, host.label, host.httpOrigin, host.socketUrl, host.marker]),
  );
}

function buildPlatformRegistrations(
  hosts: readonly RemoteStockEnvironment[],
): ReadonlyArray<PlatformConnectionRegistration> {
  return hosts.map(
    (host) =>
      new BearerConnectionRegistration({
        target: new BearerConnectionTarget({
          connectionId: host.id,
          environmentId: EnvironmentId.make(host.id),
          label: host.label,
        }),
        profile: profile(host),
        credential: credential(host),
      }),
  );
}

const mobileNetworkState = createMobileNetworkState({
  getNetworkState: () => Network.getNetworkStateAsync(),
  addNetworkStateListener: (listener) => Network.addNetworkStateListener(listener),
  addAppStateListener: (listener) => AppState.addEventListener("change", listener),
});

const layerWakeups = Wakeups.layer({
  changes: Stream.mergeAll(
    [
      Stream.callback<"application-active-probe" | "application-active-long">((queue) =>
        Effect.acquireRelease(
          Effect.gen(function* () {
            const nowMs = yield* Clock.currentTimeMillis;
            let backgroundedAtMs = AppState.currentState === "background" ? nowMs : null;
            return AppState.addEventListener("change", (state) => {
              if (state === "background") {
                backgroundedAtMs = Date.now();
                return;
              }
              if (state === "active") {
                const wakeup = mobileApplicationActiveWakeup(backgroundedAtMs, Date.now());
                if (wakeup !== null) Queue.offerUnsafe(queue, wakeup);
                backgroundedAtMs = null;
              }
            });
          }),
          (subscription) => Effect.sync(() => subscription.remove()),
        ).pipe(Effect.asVoid),
      ),
      mobileNetworkState.networkPathChanges,
    ],
    { concurrency: "unbounded" },
  ),
});

const readOnlyStore = () =>
  Effect.fail(
    new Persistence.ConnectionPersistenceError({
      operation: "register-connection",
      message: "Environment registration is managed by CommonSwarm.",
    }),
  );

const cacheStore = Layer.merge(EnvironmentCacheStore.layer, PullRequestCacheStore.layer);

const connectionSource = Layer.succeed(PlatformConnectionSource.PlatformConnectionSource, {
  registrations: Stream.unwrap(
    Effect.gen(function* () {
      const dirty = yield* Queue.sliding<void>(1);
      let lastSignature: string | undefined;
      const onSourceChange = (force = false) => {
        const hosts = remoteStockEnvironments();
        const signature = registrationSignature(hosts);
        if (!force && signature === lastSignature) return;
        lastSignature = signature;
        Queue.offerUnsafe(dirty, undefined);
      };
      yield* Effect.acquireRelease(
        Effect.sync(() => {
          const remote = observeRemoteStock(() => onSourceChange(false));
          onSourceChange(true);
          return () => {
            remote();
          };
        }),
        (unsubscribe) => Effect.sync(unsubscribe).pipe(Effect.andThen(Queue.shutdown(dirty))),
      );
      return Stream.fromQueue(dirty).pipe(
        Stream.map(() => buildPlatformRegistrations(remoteStockEnvironments())),
      );
    }),
  ),
});

export const layer = Layer.mergeAll(
  Runtime.layer,
  connectionSource,
  cacheStore,
  mobileNetworkState.layerConnectivity,
  layerWakeups,
  Layer.succeed(Persistence.ConnectionTargetStore, {
    list: Effect.succeed([]),
    listDisabled: Effect.succeed([]),
    listRemoved: Effect.succeed([]),
    listPinned: Effect.succeed([]),
  }),
  Layer.succeed(Persistence.ConnectionRegistrationStore, {
    register: readOnlyStore,
    setRoutes: readOnlyStore,
    remove: readOnlyStore,
    setEnabled: readOnlyStore,
    forgetRemoved: Effect.void,
    setPinned: readOnlyStore,
  }),
  Layer.succeed(CredentialStore.ConnectionCredentialStore, {
    get: (id) =>
      Effect.sync(() =>
        Option.fromNullishOr(remoteStockEnvironments().find((host) => host.id === id)).pipe(
          Option.map(credential),
        ),
      ),
    put: (id, value) =>
      Effect.suspend(() =>
        value._tag === "BearerConnectionCredential" &&
        remoteStockEnvironments().some((host) => host.id === id && host.marker === value.token)
          ? Effect.void
          : unavailable(),
      ),
    remove: () => Effect.void,
  }),
  Layer.succeed(ProfileStore.ConnectionProfileStore, {
    get: (id) =>
      Effect.sync(() =>
        Option.fromNullishOr(remoteStockEnvironments().find((host) => host.id === id)).pipe(
          Option.map(profile),
        ),
      ),
    put: (value) =>
      Effect.suspend(() =>
        value._tag === "BearerConnectionProfile" &&
        remoteStockEnvironments().some(
          (host) =>
            host.id === value.connectionId &&
            host.httpOrigin === value.httpBaseUrl &&
            host.socketUrl === value.wsBaseUrl,
        )
          ? Effect.void
          : unavailable(),
      ),
    remove: () => Effect.void,
  }),
  Layer.succeed(TokenStore.RemoteDpopAccessTokenStore, {
    get: () => Effect.succeedNone,
    put: unavailable,
    remove: () => Effect.void,
  }),
  Layer.succeed(ClientCapabilities.CloudSession, {
    identity: Effect.succeedNone,
    clerkToken: unavailable(),
  }),
  Layer.succeed(ClientCapabilities.PrimaryEnvironmentAuth, {
    bearerToken: Effect.succeedNone,
  }),
  Layer.succeed(ClientCapabilities.AnalyticsDevice, {
    id: Effect.succeedNone,
  }),
  Layer.succeed(ClientCapabilities.RelayDeviceIdentity, {
    deviceId: Effect.succeedNone,
  }),
  Layer.sync(ClientCapabilities.ClientPresentation, () => ({
    metadata: authClientMetadata(Constants.expoConfig?.version),
  })),
  Layer.succeed(ClientCapabilities.SshEnvironmentGateway, {
    provision: unavailable,
    prepare: unavailable,
    disconnect: unavailable,
  }),
  Layer.succeed(Persistence.EnvironmentOwnedDataCleanup, {
    clear: () => Effect.void,
  }),
);
