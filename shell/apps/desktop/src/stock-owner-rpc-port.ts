/**
 * The stock bridge's owner settings port for CommonSwarm Desktop: issue tracker connections,
 * source control sign-in, MCP sign-in, agent MCP configs and ACP registry writes, run on the
 * owner's own engine session.
 *
 * Security invariants:
 * - Only the local owner's own writable, paired binding reaches the engine. A viewer, a relayed
 *   or shared binding, or a binding without a device key is refused before any engine call.
 *   Environment-wide methods need the admitted host binding; project settings need the owner's
 *   project binding; every other method also needs a bound thread. A call may only name the
 *   bound project and thread.
 * - Settings write authority and the method's allowlist (providers or ACP agents) are read from
 *   the host before the session opens, again after it opens, and after the call.
 * - The send itself is fenced: at the moment the request leaves, the abort signal, the pinned
 *   account context, the bridge registration and the host's live local authority must all still
 *   match what was admitted, or the request never reaches the engine.
 * - Every call opens its own owner session and closes it when the call ends or is aborted, so a
 *   device or MCP sign-in that waits on the user never holds the shared owner transport.
 */
import type { StockOwnerRpcPort } from "../../../../src/host/broker/stock-engine-bridge.js";
import {
  isStockOwnerRpcWrite, stockOwnerRpcBindingAdmits, type StockOwnerRpcInput,
} from "../../../../src/host/broker/stock-provider-setup.js";
import type { EngineTransport } from "../../../../src/host/engine-adapter/client.js";
import type { StockBinding } from "../../../packages/contracts/src/stock-scope.js";
import type { PinnedAccountContext } from "../../../packages/runtime/src/index.ts";

/** The engine scopes the owner settings session asks for; nothing broader. */
export const STOCK_OWNER_RPC_SCOPES = ["orchestration:read", "settings:write", "providers:manage"] as const;

export interface StockOwnerRpcPortOptions<TAccess> {
  readonly openTransport: (
    scopes: typeof STOCK_OWNER_RPC_SCOPES,
  ) => Promise<{ readonly transport: EngineTransport; readonly close: () => Promise<void> }>;
  readonly authorizeSettings: (
    pinned: PinnedAccountContext, scope: StockBinding, write: true, signal: AbortSignal,
  ) => Promise<TAccess>;
  /** Whether the admitted access allows this input: an allowlisted ACP agent or provider instance. */
  readonly admits: (input: StockOwnerRpcInput, access: TAccess) => boolean;
  /**
   * Synchronous check run at the moment of send. Throws when the host's live local authority no
   * longer matches the access the last authorization admitted.
   */
  readonly assertLive: (pinned: PinnedAccountContext, scope: StockBinding, access: TAccess) => void;
}

function contextCurrentForScope(pinned: PinnedAccountContext, scope: StockBinding): boolean {
  return Boolean(scope.workspaceId) && pinned.isCurrent(scope.workspaceId);
}

function refuse(): Error {
  return new Error("Stock owner settings are unavailable.");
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

/** The binding kind and the named project and thread must match what the method needs. */
function bindingAdmits(scope: StockBinding, input: StockOwnerRpcInput): boolean {
  if (!isStockOwnerRpcWrite(input.method) || !stockOwnerRpcBindingAdmits(input.method, scope)) return false;
  const payload = input.payload;
  if ("projectId" in payload && payload.projectId !== scope.projectId) return false;
  if ("threadId" in payload && payload.threadId !== scope.threadId) return false;
  return true;
}

export function createStockOwnerRpcPort<TAccess>(options: StockOwnerRpcPortOptions<TAccess>): StockOwnerRpcPort {
  const authorize = async (
    pinned: PinnedAccountContext, scope: StockBinding, input: StockOwnerRpcInput, signal: AbortSignal,
  ): Promise<TAccess> => {
    if (!bindingAdmits(scope, input)) throw refuse();
    const access = await options.authorizeSettings(pinned, scope, true, signal);
    if (signal.aborted || !contextCurrentForScope(pinned, scope) || !options.admits(input, access)) throw refuse();
    return access;
  };
  return {
    call: async (pinned, scope, input, signal, isLive) => {
      await authorize(pinned, scope, input, signal);
      if (isLive && !isLive()) throw refuse();
      const opened = await options.openTransport(STOCK_OWNER_RPC_SCOPES);
      const close = () => { void opened.close().catch(() => undefined); };
      signal.addEventListener("abort", close, { once: true });
      try {
        if (signal.aborted) throw refuse();
        // Opening the session awaited, so authority is read again before anything is sent.
        const access = await authorize(pinned, scope, input, signal);
        const fence = () => {
          if (signal.aborted || !contextCurrentForScope(pinned, scope) || (isLive && !isLive())) throw refuse();
          options.assertLive(pinned, scope, access);
        };
        const result = await Promise.race([
          opened.transport.call(input.method, { ...input.payload }, fence),
          aborted(signal),
        ]);
        await authorize(pinned, scope, input, signal);
        if (isLive && !isLive()) throw refuse();
        return result;
      } finally {
        signal.removeEventListener("abort", close);
        await opened.close().catch(() => undefined);
      }
    },
  };
}
