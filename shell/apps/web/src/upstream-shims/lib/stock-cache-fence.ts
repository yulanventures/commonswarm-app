/**
 * Fail-closed no-op environment cache backing `Persistence.EnvironmentCacheStore`.
 *
 * Mirrored upstream `state/{shell,threads,server}.ts` buffer snapshots in deferred persistence
 * queues and disconnect/unmount finalizers without carrying a producing registration or epoch
 * token through commit. Because producing provenance cannot be bound before deferred persistence
 * without modifying mirrored upstream files, cross-close/re-admission cache retention is disabled
 * (matching `loadVcsRefs` / `saveVcsRefs`).
 */
export interface DisabledEnvironmentCacheStore {
  readonly loadShell: (_environmentId: string) => undefined;
  readonly saveShell: (_environmentId: string, _snapshot: unknown, _origin?: unknown) => false;
  readonly loadThread: (_environmentId: string, _threadId: string) => undefined;
  readonly saveThread: (_environmentId: string, _snapshot: unknown) => false;
  readonly removeThread: (_environmentId: string, _threadId: string) => void;
  readonly loadServerConfig: (_environmentId: string) => undefined;
  readonly saveServerConfig: (_environmentId: string, _config: unknown) => false;
  readonly clear: (_environmentId: string) => void;
}

export function createDisabledEnvironmentCacheStore(): DisabledEnvironmentCacheStore {
  return Object.freeze({
    loadShell: () => undefined,
    saveShell: () => false,
    loadThread: () => undefined,
    saveThread: () => false,
    removeThread: () => {},
    loadServerConfig: () => undefined,
    saveServerConfig: () => false,
    clear: () => {},
  });
}

export const stockEnvironmentCache: DisabledEnvironmentCacheStore = createDisabledEnvironmentCacheStore();
