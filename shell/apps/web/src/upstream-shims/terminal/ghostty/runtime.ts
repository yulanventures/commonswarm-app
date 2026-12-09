export type GhosttyRuntime = never;
export async function loadGhosttyRuntime(): Promise<GhosttyRuntime> {
  throw new Error("The terminal is unavailable under this document's security policy.");
}
