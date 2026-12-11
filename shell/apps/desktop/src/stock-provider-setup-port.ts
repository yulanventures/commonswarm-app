/**
 * The stock bridge's provider setup port for CommonSwarm Desktop.
 *
 * Security invariants:
 * - Only the local owner's own writable, paired binding reaches the provider manager. A viewer,
 *   a relayed or shared binding, or a binding without a device key is refused before any engine
 *   call.
 * - Settings write authority and the provider allowlist are read from the host before and after
 *   every manager call, on top of the manager's own owner checks. Losing either during a call
 *   ends every flow the view started.
 */
import type { StockProviderSetupPort } from "../../../../src/host/broker/stock-engine-bridge.js";
import {
  isAdmittedHostScopedStockBinding, isHostScopedStockBinding, isLocalOwnerStockScope, type StockBinding,
} from "../../../packages/contracts/src/stock-scope.js";
import type { PinnedAccountContext } from "../../../packages/runtime/src/index.ts";
import type { DesktopLocalProviderAuthManager } from "./local-provider-auth.ts";

export interface StockProviderSetupPortOptions {
  readonly manager: Pick<DesktopLocalProviderAuthManager, "call" | "subscribe" | "reset"> &
    Partial<Pick<DesktopLocalProviderAuthManager, "configureProvider">>;
  readonly authorizeSettings: (
    pinned: PinnedAccountContext, scope: StockBinding, write: true, signal: AbortSignal,
  ) => Promise<{ readonly allowedProviders: readonly string[] }>;
}

function contextCurrentForScope(pinned: PinnedAccountContext, scope: StockBinding): boolean {
  return Boolean(scope.workspaceId) && pinned.isCurrent(scope.workspaceId);
}

export function createStockProviderSetupPort(options: StockProviderSetupPortOptions): StockProviderSetupPort {
  const authorize = async (
    pinned: PinnedAccountContext, scope: StockBinding, provider: string, signal: AbortSignal,
  ): Promise<void> => {
    const refuse = () => new Error("Stock provider setup is unavailable.");
    if (!isLocalOwnerStockScope(scope) || scope.canWrite !== true || !scope.keyId) throw refuse();
    if (isHostScopedStockBinding(scope) && !isAdmittedHostScopedStockBinding(scope)) throw refuse();
    const access = await options.authorizeSettings(pinned, scope, true, signal);
    signal.throwIfAborted();
    if (!contextCurrentForScope(pinned, scope) || !access.allowedProviders.includes(provider)) throw refuse();
  };
  return {
    call: async (pinned, scope, input, signal) => {
      await authorize(pinned, scope, input.provider, signal);
      const result = await options.manager.call(pinned, input, signal);
      try {
        await authorize(pinned, scope, input.provider, signal);
      } catch (error) {
        // Authority lost while the engine worked: nothing this view started may stay answerable.
        if (!signal.aborted || !contextCurrentForScope(pinned, scope)) await options.manager.reset().catch(() => undefined);
        throw error;
      }
      return result;
    },
    subscribe: async (pinned, scope, input, handlers, signal) => {
      await authorize(pinned, scope, input.provider, signal);
      const stop = await options.manager.subscribe(pinned, input, handlers, signal);
      try {
        await authorize(pinned, scope, input.provider, signal);
      } catch (error) {
        stop();
        throw error;
      }
      return stop;
    },
    configureProvider: async (pinned, scope, input, signal) => {
      if (!options.manager.configureProvider) throw new Error("Stock provider setup is unavailable.");
      await authorize(pinned, scope, input.instanceId, signal);
      await options.manager.configureProvider(pinned, input, signal);
      try {
        await authorize(pinned, scope, input.instanceId, signal);
      } catch (error) {
        if (!signal.aborted || !contextCurrentForScope(pinned, scope)) await options.manager.reset().catch(() => undefined);
        throw error;
      }
    },
  };
}
