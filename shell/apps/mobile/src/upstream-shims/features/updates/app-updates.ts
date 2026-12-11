export type AppUpdateCheckState =
  | { readonly status: "idle" }
  | { readonly status: "unavailable" };

export function isAppUpdateCheckAvailable(): boolean {
  return false;
}

export function installAppUpdateChecks(): () => void {
  return () => {};
}

export function registerHiddenUpdateTap(): void {}

export async function runAppUpdateCheck(): Promise<AppUpdateCheckState> {
  return { status: "unavailable" };
}
