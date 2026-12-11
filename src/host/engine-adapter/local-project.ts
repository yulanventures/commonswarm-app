import { randomUUID } from "node:crypto";
import { basename } from "node:path";
import { EngineAdapter, type EngineTransport } from "./client.js";

export type EngineProject = { readonly id: string; readonly workspaceRoot: string; readonly archivedAt?: string | null };
export type EngineShellThread = {
  readonly id: string;
  readonly projectId: string;
  readonly runtimeMode?: string;
  readonly archivedAt?: string | null;
  readonly deletedAt?: string | null;
};

export async function readLocalEngineShell(transport: EngineTransport): Promise<{
  readonly projects: readonly EngineProject[];
  readonly threads: readonly EngineShellThread[];
}> {
  const adapter = new EngineAdapter({ transport });
  let unsubscribe: (() => void | Promise<void>) | undefined;
  let active = true;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await new Promise<{ readonly projects: readonly EngineProject[]; readonly threads: readonly EngineShellThread[] }>(
      (resolve, reject) => {
        timer = setTimeout(() => reject(new Error("Timed out loading the host project list.")), 10_000);
        void adapter.subscribeShell({
          onItem(item) {
            if (item.resolvedRepositoryIdentityRoots !== undefined) return;
            const view = item.snapshot as { projects?: EngineProject[]; threads?: EngineShellThread[] } | undefined;
            if (Array.isArray(view?.projects)) {
              resolve({
                projects: view.projects,
                threads: Array.isArray(view.threads) ? view.threads : [],
              });
            }
          },
          onError: reject,
          onEnd: () => reject(new Error("The project list closed before loading.")),
        }).then(async (cancel) => {
          if (active) unsubscribe = cancel;
          else await cancel();
        }).catch(reject);
      },
    );
  } finally {
    active = false;
    clearTimeout(timer);
    await unsubscribe?.();
  }
}

export async function readLocalEngineProjects(transport: EngineTransport): Promise<readonly EngineProject[]> {
  return (await readLocalEngineShell(transport)).projects;
}

export async function openLocalProject(
  transport: EngineTransport,
  root: string,
  assertCurrent: () => void,
  prefetchedProjects?: readonly EngineProject[],
): Promise<EngineProject> {
  const projects = prefetchedProjects ?? (await readLocalEngineProjects(transport));
  const existing = projects.find((project) => project.workspaceRoot === root);
  assertCurrent();
  if (existing?.archivedAt) {
    return transport.call<EngineProject>("projects.mutate", {
      type: "project.update", projectId: existing.id, commandId: randomUUID(), archived: false,
    });
  }
  if (existing) return existing;
  return transport.call<EngineProject>("projects.mutate", {
    type: "project.create", projectId: randomUUID(), commandId: randomUUID(), title: basename(root),
    workspaceRoot: root, defaultModelSelection: null,
  });
}
