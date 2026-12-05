import { randomUUID } from "node:crypto";
import { basename } from "node:path";
import { EngineAdapter, type EngineTransport } from "./client.js";

type EngineProject = { readonly id: string; readonly workspaceRoot: string; readonly archivedAt?: string | null };

export async function readLocalEngineProjects(transport: EngineTransport): Promise<readonly EngineProject[]> {
  const adapter = new EngineAdapter({ transport });
  let unsubscribe: (() => void | Promise<void>) | undefined;
  let active = true;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await new Promise<readonly EngineProject[]>((resolve, reject) => {
      timer = setTimeout(() => reject(new Error("Timed out loading the host project list.")), 10_000);
      void adapter.subscribeShell({
        onItem(item) {
          const view = item.snapshot as { projects?: EngineProject[] } | undefined;
          if (Array.isArray(view?.projects)) resolve(view.projects);
        },
        onError: reject,
        onEnd: () => reject(new Error("The project list closed before loading.")),
      }).then(async (cancel) => {
        if (active) unsubscribe = cancel;
        else await cancel();
      }).catch(reject);
    });
  } finally {
    active = false;
    clearTimeout(timer);
    await unsubscribe?.();
  }
}

export async function openLocalProject(transport: EngineTransport, root: string, assertCurrent: () => void): Promise<EngineProject> {
  const existing = (await readLocalEngineProjects(transport)).find((project) => project.workspaceRoot === root);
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
