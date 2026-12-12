import { useState, useSyncExternalStore, type FormEvent } from "react";
import { useNavigate } from "@tanstack/react-router";
import type { WebShellRuntime } from "../bootstrap.ts";
import { InvitationsView } from "../invitations/InvitationsView.tsx";
import { Button, Field } from "../kit/index.ts";

export function WorkspaceOnboarding({ runtime }: { runtime: WebShellRuntime }) {
  const { controller, invitations, config } = runtime;
  const navigate = useNavigate();
  const pending = useSyncExternalStore(invitations.subscribe, invitations.getView).invitations.length;
  const [joining, setJoining] = useState(false);
  const [name, setName] = useState(controller.pendingWorkspaceName ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!name.trim() || busy) return;
    setBusy(true);
    setError(null);
    try {
      const workspaceId = await controller.createWorkspace(name);
      if (controller.getState().activeWorkspaceId === workspaceId) {
        void navigate({ to: "/company/channels", replace: true });
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Workspace creation failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="flex h-dvh flex-col overflow-y-auto bg-ground px-4 pb-12 text-ink">
      <div data-slot="stage-header" aria-hidden="true" className="h-header shrink-0" />
      <section className="mx-auto my-auto flex w-full max-w-sm shrink-0 flex-col gap-3">
        <h1 className="mb-2 font-semibold text-dialog-title tracking-tighter">
          {joining ? "Join with an invitation" : "Your workspace"}
        </h1>
        {joining ? (
          <>
            <InvitationsView
              review={invitations}
              linkDeployment={{ url: config.apiUrl, anonKey: config.anonKey }}
              canInvite={false}
              onJoined={(workspaceId) => {
                runtime.connection.invalidateReadCache();
                void navigate({ to: "/company/channels", replace: true });
                void controller.bootstrapInitialWorkspace({ preferredWorkspaceId: workspaceId, preferredSection: "channels" });
              }}
              onOpenWorkspace={(id) => void controller.openWorkspace(id)}
            />
            <Button size="lg" tone="quiet" onClick={() => setJoining(false)}>Back</Button>
          </>
        ) : (
          <>
            <form className="flex flex-col gap-3" onSubmit={create}>
              <Field
                label="Workspace name"
                autoComplete="off"
                value={name}
                onChange={(event) => {
                  setName(event.currentTarget.value);
                  setError(null);
                }}
                maxLength={80}
                required
                readOnly={busy || Boolean(controller.pendingWorkspaceName)}
                error={error}
              />
              <Button type="submit" tone="primary" size="lg" block disabled={busy || !name.trim()}>
                {busy ? "Creating..." : controller.pendingWorkspaceName ? "Retry creation" : "Create workspace"}
              </Button>
            </form>
            <Button size="lg" disabled={busy} onClick={() => setJoining(true)}>
              Join with an invitation{pending ? ` (${pending})` : ""}
            </Button>
          </>
        )}
      </section>
    </main>
  );
}
