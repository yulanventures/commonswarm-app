import { realpathSync } from "node:fs";
import { join } from "node:path";
import { readHostEnrollmentFile, resolveHostStatePaths } from "../cli/state.js";
import { readDesktopProjectFolder } from "./desktop-project-folders.js";
import { effectiveWorkspaceRoots, getEffectiveSeatPolicy, hostPolicyAllowedAcpAgents, readPrivateBrokerJsonSync, resolveAllowedWorkspacePath, validateHostPolicy, type TrustedControlKeyRecord } from "./policy.js";

export interface DesktopProviderOwner {
  readonly ownerUserId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly keyId: string;
}

/**
 * Says whether a control key is admitted on this host right now. The broker passes its single
 * key authority resolver, so provider access follows tombstones, the pairing mode and account
 * trust exactly as the relay handshake does.
 */
export type DesktopProviderKeyAdmission = (keyId: string) => boolean;

/**
 * The local owner process outside the broker has no resolver. It may only vouch for a key the
 * owner approved on this host, which is what `trusted_control_keys.json` records. This is local
 * management, never remote admission: every broker call site passes `isKeyAdmitted` instead.
 */
function isKeyApprovedOnThisHost(trustedControlKeysPath: string, keyId: string): boolean {
  const keys = readPrivateBrokerJsonSync<TrustedControlKeyRecord[]>(trustedControlKeysPath);
  return Array.isArray(keys) && keys.some(key => key.key_id === keyId && !key.revoked_at);
}

export function assertDesktopProviderEnrollment(
  stateDir: string, owner: DesktopProviderOwner, isKeyAdmitted?: DesktopProviderKeyAdmission,
) {
  const paths = resolveHostStatePaths(stateDir);
  const enrollment = readHostEnrollmentFile(paths);
  if (!enrollment || enrollment.version !== 1 || enrollment.owner_user_id !== owner.ownerUserId ||
      enrollment.device_id !== owner.deviceId || enrollment.device_generation !== owner.deviceGeneration) {
    throw new Error("Local device enrollment changed.");
  }
  const admitted = isKeyAdmitted
    ? isKeyAdmitted(owner.keyId)
    : isKeyApprovedOnThisHost(paths.trustedControlKeysPath, owner.keyId);
  if (!admitted) {
    throw new Error("The local installation is no longer paired.");
  }
  return paths;
}

/**
 * Engine projects belong to the enrolled device owner. A workspace fences the
 * renderer view; the later seat binding determines workspace access to a thread.
 * Both local owner processes read the same durable authority before disclosing
 * a snapshot or sending an override. A cache cannot outlive unenrollment.
 */
export function authorizeDesktopProviderProject(
  stateDir: string, owner: DesktopProviderOwner, projectId: string, engineRoot: string, seatPrincipalId?: string,
  isKeyAdmitted?: DesktopProviderKeyAdmission,
  managedWorkspace: string | null = join(realpathSync(stateDir), "Workspace"),
) {
  const paths = assertDesktopProviderEnrollment(stateDir, owner, isKeyAdmitted);
  const policy = validateHostPolicy(readPrivateBrokerJsonSync(paths.policyPath));
  let roots = effectiveWorkspaceRoots(policy, managedWorkspace ?? undefined);
  if (!policy.allowed_workspace_roots.length && roots.length) {
    const selected = readDesktopProjectFolder(stateDir, owner, projectId);
    if (selected) roots = [selected];
  }
  const workspaceRoot = resolveAllowedWorkspacePath({
    candidatePath: engineRoot, devicePolicy: { ...policy, allowed_workspace_roots: roots },
    ...(seatPrincipalId ? { seatPolicy: getEffectiveSeatPolicy(policy, seatPrincipalId) } : {}),
  });
  return { workspaceRoot, allowedProviders: policy.allowed_providers, allowedAcpAgents: hostPolicyAllowedAcpAgents(policy) };
}
