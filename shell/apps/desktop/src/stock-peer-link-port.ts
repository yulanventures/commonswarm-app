/**
 * The stock bridge's peer link port for CommonSwarm Desktop: listing, linking and unlinking the
 * owner's linked environments and answering an agent's link request, run on the owner's own
 * engine session with the access scopes the lease never holds.
 *
 * Security invariants:
 * - Only the local owner's own writable, paired binding reaches the engine: the bound seat, or the
 *   admitted local owner host scope. A viewer, a relayed or shared binding or a binding without a
 *   device key is refused before any engine call.
 * - Settings authority is read before the session opens, again after it opens, and after the
 *   call. A link request answer may only name the bound thread.
 * - The send itself is fenced: at the moment the request leaves, the abort signal, the pinned
 *   account context, the bridge registration and the host's live local authority must all still
 *   match what was admitted, or the request never reaches the engine.
 * - Every call opens its own owner session and closes it when the call ends or is aborted.
 */
import type { StockPeerLinkPort } from "../../../../src/host/broker/stock-engine-bridge.js";
import type { EngineTransport } from "../../../../src/host/engine-adapter/client.js";
import {
  isAdmittedHostScopedStockBinding, isHostScopedStockBinding, isLocalOwnerStockScope, type StockBinding,
} from "../../../packages/contracts/src/stock-scope.js";
import type { PinnedAccountContext } from "../../../packages/runtime/src/index.ts";

/** The engine scopes the peer link session asks for; nothing broader. */
export const STOCK_PEER_LINK_SCOPES = ["orchestration:read", "access:read", "access:write"] as const;

export interface StockPeerLinkPortOptions<TAccess> {
  readonly openTransport: (
    scopes: typeof STOCK_PEER_LINK_SCOPES,
  ) => Promise<{ readonly transport: EngineTransport; readonly close: () => Promise<void> }>;
  readonly authorizeSettings: (
    pinned: PinnedAccountContext, scope: StockBinding, write: boolean, signal: AbortSignal,
  ) => Promise<TAccess>;
  /**
   * Synchronous check run at the moment of send. Throws when the host's live local authority no
   * longer matches the access the last authorization admitted.
   */
  readonly assertLive: (pinned: PinnedAccountContext, scope: StockBinding, access: TAccess) => void;
}

function refuse(): Error {
  return new Error("Stock peer links are unavailable.");
}

function aborted(signal: AbortSignal): Promise<never> {
  return new Promise((_, rejectAbort) => {
    if (signal.aborted) {
      rejectAbort(refuse());
      return;
    }
    signal.addEventListener("abort", () => rejectAbort(refuse()), { once: true });
  });
}

export function createStockPeerLinkPort<TAccess>(options: StockPeerLinkPortOptions<TAccess>): StockPeerLinkPort {
  const current = (pinned: PinnedAccountContext, scope: StockBinding) =>
    Boolean(scope.workspaceId) && pinned.isCurrent(scope.workspaceId);
  return {
    call: async (pinned, scope, input, signal, isLive) => {
      const hostScoped = isHostScopedStockBinding(scope);
      if (!isLocalOwnerStockScope(scope) || scope.canWrite !== true || scope.role === "viewer" || !scope.keyId ||
          (hostScoped && !isAdmittedHostScopedStockBinding(scope)) || (!hostScoped && !scope.projectId)) {
        throw refuse();
      }
      // A link request lives on a thread, so only the bound thread's seat may answer it.
      if (input.method === "peerLinks.answerRequest" &&
          (hostScoped || input.payload.threadId !== scope.threadId)) throw refuse();
      const write = input.method !== "peerLinks.list";
      const authorize = async (): Promise<TAccess> => {
        const access = await options.authorizeSettings(pinned, scope, write, signal);
        if (signal.aborted || !current(pinned, scope) || (isLive && !isLive())) throw refuse();
        return access;
      };
      await authorize();
      const opened = await options.openTransport(STOCK_PEER_LINK_SCOPES);
      const close = () => { void opened.close().catch(() => undefined); };
      signal.addEventListener("abort", close, { once: true });
      try {
        if (signal.aborted) throw refuse();
        // Opening the session awaited, so authority is read again before anything is sent.
        const access = await authorize();
        const fence = () => {
          if (signal.aborted || !current(pinned, scope) || (isLive && !isLive())) throw refuse();
          options.assertLive(pinned, scope, access);
        };
        const result = await Promise.race([
          opened.transport.call(input.method, { ...input.payload }, fence),
          aborted(signal),
        ]);
        await authorize();
        return result;
      } finally {
        signal.removeEventListener("abort", close);
        await opened.close().catch(() => undefined);
      }
    },
  };
}
