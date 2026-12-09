import * as Cause from "effect/Cause";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Queue from "effect/Queue";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";
import { RpcClient, RpcClientError, RpcSerialization } from "effect/rpc";
import { makeWsRpcProtocolClient } from "../../../../packages/upstream-orchestration/src/generated/client-runtime/rpc/protocol.ts";
import { ConnectionBlockedError, ConnectionTransientError } from "../../../../packages/upstream-orchestration/src/generated/client-runtime/connection/model.ts";
import { RpcSessionFactory } from "../../../../packages/upstream-orchestration/src/shipping-shims/client-runtime/rpc/session.ts";
import { ServerConfig, type ServerConfigStreamEvent } from "../../../../packages/upstream-orchestration/src/generated/contracts/server.ts";
import { ServerSettings } from "../../../../packages/upstream-orchestration/src/generated/contracts/settings.ts";

const encodeConfig = Schema.encodeSync(Schema.toCodecJson(ServerConfig));
const encodeSettings = Schema.encodeSync(Schema.toCodecJson(ServerSettings));

function rpcFailure(message: string) {
  return new RpcClientError.RpcClientError({ reason: new RpcClientError.RpcClientDefect({ message, cause: message }) });
}

interface NativeSessionBridge {
  readonly deviceId: string;
  readonly workspaceId: string | null;
  open(label: string, sessionId: string, publish: (config: ServerConfig) => void, close: (reason: string) => void): () => void;
  request(method: string, payload: unknown, config: () => ServerConfig, sessionId: string):
    Promise<{ value: () => unknown; confirmed?: () => boolean }>;
  probe?(): Promise<{ readonly serverTime?: string }>;
  refreshConfig?(): Promise<ServerConfig>;
  isCurrent?(): boolean;
  subscribeThread?(payload: unknown, publish: (value: unknown) => void, fail: (reason: string) => void): () => void;
}

export function configRpcSessionFactory(bridge: NativeSessionBridge) {
  return RpcSessionFactory.of({
    connect: Effect.fn(function* (connection) {
      if (connection.environmentId !== bridge.deviceId || !bridge.workspaceId) {
        return yield* Effect.fail(new ConnectionBlockedError({ reason: "permission", detail: "Select the current workspace host." }));
      }
      const first = yield* Deferred.make<ServerConfig, ConnectionTransientError>();
      const closed = yield* Deferred.make<never, ConnectionTransientError>();
      let current: ServerConfig | null = null;
      let failure: ConnectionTransientError | null = null;
      let frames = 0;
      let outstanding = 0;
      const listeners = new Set<() => void>();
      const notify = () => { for (const listener of [...listeners]) listener(); };
      const disconnect = (detail: string) => {
        if (failure) return;
        failure = new ConnectionTransientError({ reason: "transport", detail });
        current = null;
        Deferred.doneUnsafe(first, Effect.fail(failure));
        Deferred.doneUnsafe(closed, Effect.fail(failure));
        notify();
      };
      const sessionId = crypto.randomUUID();
      const publishConfig = (config: ServerConfig) => {
        if (failure) return;
        frames++;
        current = config;
        Deferred.doneUnsafe(first, Effect.succeed(config));
        notify();
      };
      const stop = bridge.open(connection.label, sessionId, publishConfig, disconnect);
      yield* Effect.addFinalizer(() => Effect.sync(() => { stop(); disconnect("Host session closed."); }));
      const subscribe = () => Stream.callback<ServerConfigStreamEvent, RpcClientError.RpcClientError>(queue =>
        Effect.acquireRelease(Effect.sync(() => {
          const send = () => {
            if (failure) Queue.failCauseUnsafe(queue, Cause.fail(rpcFailure(failure.detail)));
            else if (current) Queue.offerUnsafe(queue, { version: 1, type: "snapshot", config: current });
          };
          listeners.add(send);
          send();
          return send;
        }), send => Effect.sync(() => { listeners.delete(send); })),
        { bufferSize: 1, strategy: "sliding" });
      const ready = Effect.suspend(() => failure ? Effect.fail(failure) : Deferred.await(first)).pipe(
        Effect.timeoutOrElse({ duration: "15 seconds", orElse: () => Effect.fail(
          new ConnectionTransientError({ reason: "timeout", detail: "Timed out waiting for host configuration." })) }),
      );
      const runRequest = async (method: string, payload: unknown) => {
        if (bridge.isCurrent?.() === false) disconnect("The workspace view changed.");
        if (failure || !current) throw new Error("Host session is disconnected.");
        if (bridge.refreshConfig && (method === "server.getConfig" || method === "server.getSettings" || method === "server.probe")) {
          try {
            const config = await bridge.refreshConfig();
            if (failure || bridge.isCurrent?.() === false) throw new Error("The workspace view changed.");
            publishConfig(config);
          } catch (error) {
            disconnect("Thread configuration is unavailable.");
            throw error;
          }
          if (method === "server.probe") return {};
        }
        switch (method) {
          case "server.getConfig": return encodeConfig(current);
          case "server.getSettings": return encodeSettings(current.settings);
          case "server.probe": return bridge.probe?.() ?? {};
          default: {
            const config = () => {
              if (failure || !current) throw new Error("Host session is disconnected.");
              return current;
            };
            const result = await bridge.request(method, payload, config, sessionId);
            if (result.confirmed && !result.confirmed()) await new Promise<void>((resolve, reject) => {
              const finish = () => {
                if (!failure && !result.confirmed!()) return;
                clearTimeout(timer);
                listeners.delete(finish);
                if (failure) reject(new Error(failure.detail));
                else resolve();
              };
              const timer = setTimeout(() => { listeners.delete(finish); reject(new Error("The host has not confirmed the change.")); }, 5000);
              listeners.add(finish);
              finish();
            });
            config();
            return result.value();
          }
        }
      };
      const protocol = yield* RpcClient.Protocol.make(write => Effect.gen(function* () {
        const subscriptions = new Map<string, () => void>();
        yield* Effect.addFinalizer(() => Effect.sync(() => { subscriptions.forEach(unsub => unsub()); }));
        return {
          supportsAck: false, supportsTransferables: false, codecFor: RpcSerialization.json.codecFor,
          send: (clientId, message) => {
            if (message._tag === "Interrupt") {
              const key = clientId + "/" + message.requestId;
              subscriptions.get(key)?.();
              subscriptions.delete(key);
              return Effect.void;
            }
            if (message._tag !== "Request") return Effect.void;
            if (message.tag === "subscribeServerConfig") {
              const send = () => {
                if (failure) Effect.runFork(write(clientId, { _tag: "ClientProtocolError", requestIds: [message.id], error: rpcFailure(failure.detail) }));
                else if (current) Effect.runFork(write(clientId, { _tag: "Chunk", requestId: message.id,
                  values: [{ version: 1, type: "snapshot", config: encodeConfig(current) }] }));
              };
              listeners.add(send);
              subscriptions.set(clientId + "/" + message.id, () => { listeners.delete(send); });
              send();
              return Effect.void;
            }
            if (message.tag === "orchestration.subscribeThread" && bridge.subscribeThread && current && !failure) {
              const key = clientId + "/" + message.id;
              const stop = bridge.subscribeThread(message.payload, value => {
                if (failure) return;
                frames++;
                Effect.runFork(write(clientId, { _tag: "Chunk", requestId: message.id, values: [value] }));
              }, reason => {
                subscriptions.get(key)?.();
                subscriptions.delete(key);
                Effect.runFork(write(clientId, { _tag: "ClientProtocolError", requestIds: [message.id], error: rpcFailure(reason) }));
              });
              subscriptions.set(key, stop);
              return Effect.void;
            }
            return Effect.tryPromise({
              try: async () => {
                outstanding++;
                try { const value = await runRequest(message.tag, message.payload); frames++; return value; }
                finally { outstanding--; }
              },
              catch: error => rpcFailure(error instanceof Error ? error.message : "Host request failed."),
            }).pipe(Effect.matchEffect({
              onSuccess: value => write(clientId, { _tag: "Exit", requestId: message.id, exit: { _tag: "Success", value } }),
              onFailure: error => write(clientId, { _tag: "ClientProtocolError", requestIds: [message.id], error }),
            }));
          },
        };
      }));
      const client = yield* makeWsRpcProtocolClient.pipe(Effect.provideService(RpcClient.Protocol, protocol));
      return {
        client, initialConfig: ready, ready: Effect.asVoid(ready), subscribeServerConfig: subscribe,
        probe: client["server.probe"]({}).pipe(Effect.asVoid, Effect.mapError(() =>
          new ConnectionTransientError({ reason: "transport", detail: "Host probe failed." }))),
        closed: Deferred.await(closed), inboundFrames: Effect.sync(() => frames),
        awaitingReply: Effect.sync(() => outstanding > 0 || (!current && !failure)),
      };
    }),
  });
}
