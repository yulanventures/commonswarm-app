/**
 * CommonSwarm stand-in for the upstream client-settings store.
 * Upstream syncs these through its own server; the shell has fixed values from `style.md`.
 */
export interface ClientSettings {
  /** `--duration-dialog` in style.md: drawer and dialog entrance. */
  readonly panelAnimationDurationMs: number;
}

const CLIENT_SETTINGS: ClientSettings = { panelAnimationDurationMs: 160 };

export function useClientSettings<T = ClientSettings>(selector?: (settings: ClientSettings) => T): T {
  return selector ? selector(CLIENT_SETTINGS) : (CLIENT_SETTINGS as T);
}
