import type { AgentThreadBindingDescriptor } from "../../../../packages/session-client/src/types.ts";
import type { DesktopLocalHostStatusSnapshot } from "../agents/desktop-onboarding.ts";

/** Only a complete read may add a thread. A missed IPC or superseded read
 * can still remove a thread if the other source reports a change. Desktop
 * independently monitors each registration and checks every promotion. */
export function reconcileLocalThreadBindings(
  previous: readonly AgentThreadBindingDescriptor[],
  host: Pick<DesktopLocalHostStatusSnapshot, "state" | "deviceId" | "deviceGeneration" | "hosting" |
    "ownerUserId" | "enrollmentRevoked"> | null | undefined,
  bindings: readonly AgentThreadBindingDescriptor[] | undefined,
  userId: string,
  workspaceId: string,
): readonly AgentThreadBindingDescriptor[] {
  if (host === null || host?.enrollmentRevoked || (host?.ownerUserId && host.ownerUserId !== userId)) return [];
  if (host && host.state !== "running") return [];
  const local = host?.hosting;
  if (local && (!local.ownedByThisAccount || local.state !== "running" ||
      (host.deviceId != null && local.deviceId !== host.deviceId) ||
      (host.deviceGeneration != null && local.deviceGeneration !== host.deviceGeneration))) return [];
  const identity = local ?? host;
  const current = (bindings ?? previous).filter((row) =>
    row.ownerUserId === userId && row.primaryWorkspaceId === workspaceId && !row.revokedAt && row.engineThreadId &&
    (!identity || (row.deviceId === identity.deviceId && row.deviceGeneration === identity.deviceGeneration)));
  if (host || !bindings) return current;
  return previous.filter((old) => current.some((row) =>
    row.bindingId === old.bindingId && row.bindingEpoch === old.bindingEpoch &&
    row.principalId === old.principalId && row.engineThreadId === old.engineThreadId &&
    row.deviceId === old.deviceId && row.deviceGeneration === old.deviceGeneration &&
    Boolean(row.channelWakeOnly) === Boolean(old.channelWakeOnly)));
}
