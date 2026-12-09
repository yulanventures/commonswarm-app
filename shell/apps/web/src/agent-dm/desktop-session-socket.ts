/**
 * Renderer-side `RelayWebSocketFactory` adapter for packaged Electron Desktop.
 *
 * Bridges `@commonswarm/session-client`'s `RelaySessionClient`, `AgentThreadStore`, and
 * `WorkspaceStatusBeaconStore` over Electron preload's narrow typed session IPC methods
 * (`openSessionSocket`, `sendSessionFrame`, `closeSessionSocket`, `onSessionEvent`) so:
 * - Remote hosts connect from Electron main without the rejected `app://commonswarm` Origin header.
 * - Local hosts matching the machine's enrolled Host Broker UDS (`0600`) take the local fast path
 *   even when Cloud Relay is offline/unreachable.
 * - Zero Node or Electron modules are ever imported in renderer code.
 */
import type {
  PinnedHostIdentity,
  RelayWebSocketFactory,
  RelayWebSocketFactoryContext,
  RelayWebSocketLike,
} from "../../../../packages/session-client/src/index.ts";

import type { DiscoveredLocalHost } from "../../../desktop/src/local-discovery-types.ts";

export interface DesktopSessionAuthoritativeClaim {
  readonly loginId: string;
  readonly workspaceId: string | null;
  readonly viewGeneration: number;
}

export type DesktopSessionBridgeEvent =
  | { readonly sessionId: string; readonly kind: "open"; readonly transportKind: "relay" | "local_broker_uds" }
  | { readonly sessionId: string; readonly kind: "message"; readonly data: string }
  | { readonly sessionId: string; readonly kind: "close"; readonly code: number; readonly reason: string }
  | { readonly sessionId: string; readonly kind: "error"; readonly message: string };

export interface DesktopSessionBridgeResult<T> {
  readonly ok: boolean;
  readonly data?: T;
  readonly error?: { readonly code: string; readonly message: string };
}

export interface DesktopSessionBridgeLike {
  discoverLocalHost?(input: {
    readonly context: DesktopSessionAuthoritativeClaim;
    readonly pins: readonly Pick<PinnedHostIdentity, "deviceId" | "deviceGeneration" | "identityPubEd25519">[];
  }): Promise<DesktopSessionBridgeResult<DiscoveredLocalHost | null>>;
  openSessionSocket(input: {
    readonly context: DesktopSessionAuthoritativeClaim;
    readonly lane: "owner" | "workspace_status";
    readonly relayUrl?: string;
    readonly deviceId?: string;
    readonly deviceGeneration?: number;
    readonly bindingId?: string;
    readonly bindingEpoch?: number;
    readonly stockControlKeyEpoch?: number;
    readonly workspaceId?: string;
    readonly localOnly?: boolean;
  }): Promise<
    DesktopSessionBridgeResult<{
      readonly sessionId: string;
      readonly transportKind: "relay" | "local_broker_uds";
    }>
  >;
  sendSessionFrame(input: {
    readonly context: DesktopSessionAuthoritativeClaim;
    readonly sessionId: string;
    readonly frameJson: string;
  }): Promise<DesktopSessionBridgeResult<{ readonly sent: boolean }>>;
  closeSessionSocket(input: {
    readonly context?: DesktopSessionAuthoritativeClaim;
    readonly sessionId: string;
    readonly code?: number;
    readonly reason?: string;
  }): Promise<DesktopSessionBridgeResult<{ readonly closed: boolean }>>;
  onSessionEvent(listener: (event: DesktopSessionBridgeEvent) => void): () => void;
}

export function detectDesktopSessionBridge(
  win: unknown = typeof window !== "undefined" ? window : undefined,
): DesktopSessionBridgeLike | null {
  if (!win || typeof win !== "object") return null;
  const candidate = (win as { commonswarmDesktop?: unknown }).commonswarmDesktop;
  if (!candidate || typeof candidate !== "object") return null;
  const obj = candidate as Partial<DesktopSessionBridgeLike>;
  if (
    typeof obj.openSessionSocket !== "function" ||
    typeof obj.sendSessionFrame !== "function" ||
    typeof obj.closeSessionSocket !== "function" ||
    typeof obj.onSessionEvent !== "function"
  ) {
    return null;
  }
  return obj as DesktopSessionBridgeLike;
}

interface ActiveSocketSink {
  handleEvent(event: DesktopSessionBridgeEvent): void;
}

/**
 * Create a `RelayWebSocketFactory` backed by Electron's hardened main-process session IPC bridge.
 */
export function createDesktopSessionWebSocketFactory(
  bridge: DesktopSessionBridgeLike,
  getAuthoritativeClaim: () => DesktopSessionAuthoritativeClaim | null,
): RelayWebSocketFactory & { readonly dispose: () => void } {
  const activeSockets = new Map<string, ActiveSocketSink>();
  const earlyEventBuffers = new Map<string, DesktopSessionBridgeEvent[]>();
  const MAX_EARLY_EVENTS_PER_SESSION = 64;

  const unsubscribeBridge = bridge.onSessionEvent((event) => {
    if (!event || typeof event.sessionId !== "string") return;
    const sink = activeSockets.get(event.sessionId);
    if (sink) {
      sink.handleEvent(event);
      return;
    }
    let buf = earlyEventBuffers.get(event.sessionId);
    if (!buf) {
      buf = [];
      earlyEventBuffers.set(event.sessionId, buf);
    }
    if (buf.length < MAX_EARLY_EVENTS_PER_SESSION) {
      buf.push(event);
    }
  });

  const factory = ((url: string, context?: RelayWebSocketFactoryContext): RelayWebSocketLike => {
    const openListeners = new Set<() => void>();
    const messageListeners = new Set<(event: { readonly data: unknown }) => void>();
    const closeListeners = new Set<(event: { readonly code?: number; readonly reason?: string }) => void>();
    const errorListeners = new Set<(event: unknown) => void>();

    let readyState = 0; // CONNECTING
    let sessionId: string | null = null;
    let closedLocally = false;
    let closeRequestedCode = 1000;
    let closeRequestedReason = "client_close";
    const pendingOutbound: string[] = [];

    const emitOpen = () => {
      if (readyState !== 0) return;
      readyState = 1;
      for (const listener of openListeners) {
        try {
          listener();
        } catch {
          // isolate listener errors
        }
      }
      while (pendingOutbound.length > 0 && readyState === 1 && sessionId !== null) {
        const frameJson = pendingOutbound.shift()!;
        void sendNow(frameJson);
      }
    };

    const emitMessage = (data: string) => {
      if (readyState === 3) return;
      for (const listener of messageListeners) {
        try {
          listener({ data });
        } catch {
          // isolate listener errors
        }
      }
    };

    const emitError = (message: string) => {
      for (const listener of errorListeners) {
        try {
          listener(new Error(message));
        } catch {
          // isolate listener errors
        }
      }
    };

    const emitClose = (code: number, reason: string) => {
      if (readyState === 3) return;
      readyState = 3;
      if (sessionId !== null) {
        activeSockets.delete(sessionId);
        earlyEventBuffers.delete(sessionId);
      }
      pendingOutbound.length = 0;
      for (const listener of closeListeners) {
        try {
          listener({ code, reason });
        } catch {
          // isolate listener errors
        }
      }
    };

    const claimAtOpen = getAuthoritativeClaim();
    const isClaimCurrent = () => {
      const current = getAuthoritativeClaim();
      return current !== null && claimAtOpen !== null &&
        current.loginId === claimAtOpen.loginId &&
        current.workspaceId === claimAtOpen.workspaceId &&
        current.viewGeneration === claimAtOpen.viewGeneration;
    };

    const sendNow = async (frameJson: string): Promise<void> => {
      if (readyState !== 1 || sessionId === null) return;
      if (!claimAtOpen || !isClaimCurrent()) {
        emitClose(1000, "stale_context");
        return;
      }
      try {
        const res = await bridge.sendSessionFrame({
          context: claimAtOpen,
          sessionId,
          frameJson,
        });
        if (!res.ok) {
          emitError(res.error?.message ?? "Desktop session frame rejected.");
        }
      } catch (err) {
        emitError(err instanceof Error ? err.message : "Desktop session frame send failed.");
      }
    };

    const sink: ActiveSocketSink = {
      handleEvent(event) {
        if (closedLocally || readyState === 3) return;
        if (!isClaimCurrent()) {
          emitClose(1000, "stale_context");
          return;
        }
        switch (event.kind) {
          case "open":
            emitOpen();
            return;
          case "message":
            emitMessage(event.data);
            return;
          case "error":
            emitError(event.message);
            return;
          case "close":
            emitClose(event.code, event.reason);
            return;
        }
      },
    };

    if (!claimAtOpen) {
      queueMicrotask(() => {
        emitError("No authoritative desktop account context available.");
        emitClose(4401, "unauthenticated");
      });
    } else {
      void bridge
        .openSessionSocket({
          context: claimAtOpen,
          lane: context?.lane ?? "owner",
          relayUrl: url,
          ...(context?.deviceId ? { deviceId: context.deviceId } : {}),
          ...(context?.deviceGeneration !== undefined ? { deviceGeneration: context.deviceGeneration } : {}),
          ...(context?.bindingId ? { bindingId: context.bindingId } : {}),
          ...(context?.bindingEpoch !== undefined ? { bindingEpoch: context.bindingEpoch } : {}),
          ...(context?.workspaceId ? { workspaceId: context.workspaceId } : {}),
          ...(context?.localOnly === true ? { localOnly: true } : {}),
          ...(context?.stockControlKeyEpoch !== undefined ? { stockControlKeyEpoch: context.stockControlKeyEpoch } : {}),
        })
        .then((res) => {
          if (!res.ok || !res.data?.sessionId) {
            emitError(res.error?.message ?? "Failed to open desktop session socket.");
            emitClose(1006, res.error?.code ?? "session_open_failed");
            return;
          }
          const openedId = res.data.sessionId;
          sessionId = openedId;
          if (closedLocally || readyState === 3 || !isClaimCurrent()) {
            emitClose(1000, "stale_context");
            earlyEventBuffers.delete(openedId);
            void bridge
              .closeSessionSocket({
                sessionId: openedId,
                code: closeRequestedCode,
                reason: closeRequestedReason,
              })
              .catch(() => {});
            return;
          }
          activeSockets.set(openedId, sink);
          const buffered = earlyEventBuffers.get(openedId);
          if (buffered && buffered.length > 0) {
            earlyEventBuffers.delete(openedId);
            for (const ev of buffered) {
              sink.handleEvent(ev);
            }
          }
        })
        .catch((err: unknown) => {
          emitError(err instanceof Error ? err.message : "Desktop session socket open failed.");
          emitClose(1006, "session_open_error");
        });
    }

    return {
      get readyState() {
        return readyState;
      },
      send(data: string) {
        if (readyState === 3 || closedLocally) {
          throw new Error("Desktop session socket is closed.");
        }
        if (readyState === 0 || sessionId === null) {
          pendingOutbound.push(data);
          return;
        }
        void sendNow(data);
      },
      close(code = 1000, reason = "client_close") {
        if (closedLocally || readyState === 3) return;
        closedLocally = true;
        closeRequestedCode = code;
        closeRequestedReason = reason;
        const idToClose = sessionId;
        emitClose(code, reason);
        if (idToClose !== null) {
          void bridge.closeSessionSocket({ sessionId: idToClose, code, reason }).catch(() => {});
        }
      },
      addEventListener(type: "open" | "message" | "close" | "error", listener: (...args: never[]) => void) {
        if (type === "open") openListeners.add(listener as () => void);
        else if (type === "message") messageListeners.add(listener as (event: { readonly data: unknown }) => void);
        else if (type === "close") closeListeners.add(listener as (event: { readonly code?: number; readonly reason?: string }) => void);
        else if (type === "error") errorListeners.add(listener as (event: unknown) => void);
      },
    };
  }) as RelayWebSocketFactory & { readonly dispose: () => void };

  Object.defineProperty(factory, "dispose", {
    value: () => {
      unsubscribeBridge();
      activeSockets.clear();
      earlyEventBuffers.clear();
    },
    enumerable: false,
  });
  Object.defineProperty(factory, "supportsLocalBrokerDirect", {
    value: true,
    enumerable: false,
  });

  return factory;
}
