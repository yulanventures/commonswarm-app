import type { HostDeviceDescriptor } from "./types.ts";

export const OWNER_HOST_PRESENCE_WINDOW_MS = 90_000;

/** Display only. A missing account identity is not a version check. Never
 * hide a recent installation or a sleeping computer with a current identity. */
export function isOlderHostInstallation(
  device: Pick<HostDeviceDescriptor, "accountIdentity" | "pqV2" | "createdAt" | "lastSeenAt">,
  nowMs: number,
): boolean {
  const recent = (at: string | null | undefined) =>
    Boolean(at && nowMs - Date.parse(at) < OWNER_HOST_PRESENCE_WINDOW_MS);
  return !device.accountIdentity && !device.pqV2 && !recent(device.lastSeenAt) && !recent(device.createdAt);
}
