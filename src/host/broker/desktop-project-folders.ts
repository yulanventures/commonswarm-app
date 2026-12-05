import { createHash } from "node:crypto";
import { lstatSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { readPrivateBrokerJsonSync, writePrivateBrokerJsonSync } from "./policy.js";

interface DesktopProjectScope {
  readonly ownerUserId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
}

interface DesktopProjectFolder {
  readonly root: string;
  readonly dev: string;
  readonly ino: string;
}

function grantFile(stateDir: string, scope: DesktopProjectScope, projectId: string) {
  const key = createHash("sha256").update(JSON.stringify([
    scope.ownerUserId, scope.deviceId, scope.deviceGeneration, projectId,
  ])).digest("hex");
  return join(stateDir, `desktop-project-${key}.json`);
}

function contains(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || (rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel));
}

export function inspectDesktopProjectFolder(stateDir: string, selectedPath: string): DesktopProjectFolder {
  const root = realpathSync(selectedPath);
  const state = realpathSync(stateDir);
  if (!isAbsolute(selectedPath) || /[\x00-\x1f\x7f]/.test(root) || dirname(root) === root || contains(root, state) || contains(state, root)) {
    throw new Error("Choose a project folder outside the host state directory.");
  }
  const stat = lstatSync(root, { bigint: true });
  if (!stat.isDirectory()) throw new Error("Select an existing project directory.");
  return { root, dev: String(stat.dev), ino: String(stat.ino) };
}

/** Called only after Electron's native directory picker returns and its account claim is rechecked. */
export function rememberDesktopProjectFolder(
  stateDir: string, scope: DesktopProjectScope, projectId: string, folder: DesktopProjectFolder,
): void {
  writePrivateBrokerJsonSync(grantFile(stateDir, scope, projectId), folder);
}

/** A replaced directory or a symlink at an old selection requires picking the new folder. */
export function readDesktopProjectFolder(
  stateDir: string, scope: DesktopProjectScope, projectId: string,
): string | null {
  const grant = readPrivateBrokerJsonSync<DesktopProjectFolder>(grantFile(stateDir, scope, projectId));
  if (!grant) return null;
  try {
    const current = inspectDesktopProjectFolder(stateDir, grant.root);
    return current.root === grant.root && current.dev === grant.dev && current.ino === grant.ino ? current.root : null;
  } catch {
    return null;
  }
}
