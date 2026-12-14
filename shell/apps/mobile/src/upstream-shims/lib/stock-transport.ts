import {
  createRemoteOnlyStockFetch,
  createRemoteOnlyStockSocket,
  createStockRemoteRegistry,
  isChannelWakeOnlyEnvironment,
  observeRemoteStock,
  openRemoteStock,
  releaseRemoteStock,
  remoteStockEnvironments,
  requestStockDirectoryRefresh,
  subscribeStockDirectory,
  updateRemoteStock,
  type RemoteStockEnvironment,
} from "../../../../../packages/session-client/src/index.ts";

export {
  createRemoteOnlyStockFetch,
  createRemoteOnlyStockSocket,
  createStockRemoteRegistry,
  isChannelWakeOnlyEnvironment,
  observeRemoteStock,
  openRemoteStock,
  releaseRemoteStock,
  remoteStockEnvironments,
  requestStockDirectoryRefresh,
  subscribeStockDirectory,
  updateRemoteStock,
  type RemoteStockEnvironment,
};

/**
 * Fail-closed remote-only stock HTTP fetch for CommonSwarm Mobile.
 * Only dispatches to active registered CommonSwarm remote-stock environments with exact
 * virtual `httpOrigin` and bearer `marker`; rejects all unregistered/foreign URLs with
 * zero fallback to ambient global `fetch`.
 */
export const stockFetch: typeof globalThis.fetch = createRemoteOnlyStockFetch();

/**
 * Fail-closed remote-only stock WebSocket constructor for CommonSwarm Mobile.
 * Only dispatches to active registered CommonSwarm remote-stock environments with exact
 * virtual `socketUrl` and (when supplied) bearer `marker`; throws on all unregistered or
 * foreign URLs with zero fallback to ambient global `WebSocket`.
 */
export const stockSocket = createRemoteOnlyStockSocket();
