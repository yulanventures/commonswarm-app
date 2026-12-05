import { useEffect, useState, useSyncExternalStore } from "react";
import type { HostDeviceShellStore } from "../../../../packages/session-client/src/index.ts";
import { Button } from "../kit/index.ts";

export interface LocalProjectActions {
  deviceId: string;
  pick(): Promise<unknown>;
  close?: (projectId: string) => Promise<unknown>;
}

export function LocalProjectsSection({ actions, acquire, release }: {
  actions: LocalProjectActions;
  acquire(id: string): HostDeviceShellStore | null;
  release(id: string): void;
}) {
  const [open, setOpen] = useState(false);
  const [store, setStore] = useState<HostDeviceShellStore | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const id = actions.deviceId;
  useEffect(() => {
    if (!open) return;
    const current = acquire(id);
    setStore(current);
    if (current?.getRelayClient().getState() === "idle") {
      void current.connect().catch(() => {});
    }
    return () => release(id);
  }, [open, acquire, release, id]);
  const snapshot = useSyncExternalStore(store?.subscribe ?? emptySubscribe, store?.getSnapshot ?? emptySnapshot);
  const change = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError("");
    try { await action(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : "Could not update the project list."); }
    finally { setBusy(false); }
  };
  return (
    <div data-slot="host-schedules">
      <div data-slot="host-schedules-bar">
        <button type="button" data-slot="host-schedules-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
          <span aria-hidden="true">{open ? "▾" : "▸"}</span> Projects
        </button>
        {open && <Button size="xs" tone="quiet" disabled={busy} onClick={() => void change(actions.pick)}>Choose a folder…</Button>}
      </div>
      {open && <div data-slot="host-schedules-body">
        {error && <p role="alert" data-slot="host-schedules-error">{error}</p>}
        {!snapshot?.projects.length && <p data-slot="host-schedules-empty">
          {snapshot?.lastError?.message || (snapshot?.hostOnline ? "No open folders" : "Loading folders…")}
        </p>}
        {snapshot?.projects.map(project => <div key={project.projectId} data-slot="local-project-folder">
          <span>{project.workspaceRoot || project.title}</span>
          {actions.close && <Button size="xs" tone="quiet" disabled={busy} aria-label={`Close ${project.title}`}
            onClick={() => void change(() => actions.close!(project.projectId))}>Close</Button>}
        </div>)}
      </div>}
    </div>
  );
}
const emptySubscribe = () => () => {};
const emptySnapshot = () => null;
