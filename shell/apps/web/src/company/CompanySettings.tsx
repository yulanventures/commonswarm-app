import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { canRenameWorkspace } from "../../../../packages/runtime/src/index.ts";
import { detectDesktopOnboardingBridge, type DesktopLocalHostStatusSnapshot } from "../agents/desktop-onboarding.ts";
import { renameActiveSettingsWorkspace } from "../settings/workspace-settings-model.ts";
import { LocalStockPairing, StockPairingSettings } from "./StockPairingSettings.tsx";
import { useCompanyWorkspace } from "./workspace.tsx";

export type CompanySettingsSection = "workspace" | "accounts" | "hosts" | "control-keys";

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="min-h-0 flex-1 overflow-auto p-6">
      <h1 className="mb-4 text-xl font-semibold">{title}</h1>
      {children}
    </section>
  );
}

function useAction() {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState(false);
  const run = async (action: () => Promise<unknown>) => {
    setPending(true);
    setError(false);
    try {
      await action();
    } catch {
      setError(true);
    } finally {
      setPending(false);
    }
  };
  return { pending, error, run };
}

function WorkspaceSettings() {
  const { runtime, state } = useCompanyWorkspace();
  const workspace = state.workspaces.find(({ workspaceId }) => workspaceId === state.activeWorkspaceId);
  const [draft, setDraft] = useState<string>();
  const action = useAction();
  if (!workspace || !state.activeAccount) return null;
  const name = draft ?? workspace.name;
  const rename = canRenameWorkspace(workspace);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const pinned = runtime.accounts.pinContext();
    if (!rename || !pinned) return;
    void action.run(async () => {
      await renameActiveSettingsWorkspace({
        expected: { loginId: pinned.loginId, workspaceId: workspace.workspaceId, viewGeneration: pinned.viewGeneration },
        name: name.trim(),
        pinContext: () => runtime.accounts.pinContext(),
        getActiveWorkspaceId: () => runtime.controller.getState().activeWorkspaceId,
        renameWorkspace: (id, next, options) => runtime.controller.renameWorkspace(id, next, options),
      });
      setDraft(undefined);
    });
  };
  return (
    <Section title="Workspace">
      <form onSubmit={submit} className="flex flex-wrap items-end gap-2">
        <label className="flex flex-col gap-1">
          Name
          <input className="rounded border px-2 py-1" required readOnly={!rename} value={name} onChange={(event) => setDraft(event.target.value)} />
        </label>
        {rename && <button type="submit" disabled={action.pending || !name.trim() || name.trim() === workspace.name}>Save</button>}
      </form>
      {action.error && <p role="alert">Could not rename the workspace.</p>}
    </Section>
  );
}

function AccountsSettings() {
  const { runtime, state } = useCompanyWorkspace();
  const action = useAction();
  const [confirm, setConfirm] = useState<string>();
  return (
    <Section title="Accounts">
      <ul className="space-y-3">
        {state.accounts.map((account) => (
          <li key={account.loginId} className="flex flex-wrap items-center gap-3">
            <span>{account.email ?? account.label ?? account.userId}</span>
            {account.loginId === state.activeAccount?.loginId ? <span>Active</span> :
              <button type="button" disabled={action.pending} onClick={() => void action.run(() => runtime.accounts.switchAccount(account.loginId))}>Switch</button>}
            {runtime.signOutAccount && (confirm === account.loginId ? (
              <>
                <button type="button" disabled={action.pending} onClick={() => void action.run(async () => {
                  await runtime.signOutAccount?.(account.loginId);
                  setConfirm(undefined);
                })}>Confirm sign out</button>
                <button type="button" disabled={action.pending} onClick={() => setConfirm(undefined)}>Cancel</button>
              </>
            ) : (
              <button type="button" disabled={action.pending} onClick={() => setConfirm(account.loginId)}>Sign out</button>
            ))}
          </li>
        ))}
      </ul>
      {action.error && <p role="alert">Could not update the account.</p>}
    </Section>
  );
}

function HostSettings({ keys }: { keys: boolean }) {
  const { runtime } = useCompanyWorkspace();
  const bridge = detectDesktopOnboardingBridge();
  const [status, setStatus] = useState<DesktopLocalHostStatusSnapshot>();
  const action = useAction();
  useEffect(() => {
    if (!bridge) return;
    const context = runtime.accounts.pinContext();
    if (!context?.workspaceId) return;
    const workspaceId = context.workspaceId;
    let active = true;
    let revision = 0;
    const read = async () => {
      const current = ++revision;
      await runtime.desktopAuth?.waitForPendingSync();
      if (!active || !context.isCurrent()) return;
      const result = await bridge.getLocalHostStatus({
        context: { loginId: context.loginId, workspaceId, viewGeneration: context.viewGeneration },
      });
      if (active && current === revision && context.isCurrent()) setStatus(result.ok ? result.data : undefined);
    };
    const refresh = () => void read().catch(() => { if (active) setStatus(undefined); });
    refresh();
    const stop = bridge.onLocalHostStatusChanged(refresh);
    return () => { active = false; stop(); };
  }, [bridge, runtime]);
  if (keys) return (
    <Section title="Control keys">
      {status?.installationKey ? (
        <dl>
          <dt>Installation key</dt>
          <dd className="break-all font-mono">{status.installationKey.keyId}</dd>
        </dl>
      ) : <p>No approved installation key.</p>}
    </Section>
  );
  return (
    <Section title="Hosts & pairing">
      {status && <p>Local host: {status.state.replaceAll("_", " ")}</p>}
      {status?.identitySasFingerprint && <p>Verification fingerprint <code>{status.identitySasFingerprint}</code></p>}
      {bridge && status && (status.state === "needs_setup" || status.state === "idle") && (
        <button type="button" disabled={action.pending} onClick={() => void action.run(async () => {
          const pinned = runtime.accounts.pinContext();
          if (!pinned?.workspaceId) return;
          await runtime.desktopAuth?.waitForPendingSync();
          if (!pinned.isCurrent()) return;
          const result = await bridge.setupLocalHost({
            context: { loginId: pinned.loginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration },
          });
          if (!result.ok) throw new Error();
        })}>Set up local host</button>
      )}
      {action.error && <p role="alert">Could not set up the local host.</p>}
      {status?.state === "running" && bridge?.pairStockClient && <LocalStockPairing pair={bridge.pairStockClient} />}
      <StockPairingSettings desktop={Boolean(bridge)} />
    </Section>
  );
}

export function CompanySettingsPage({ section }: { section: CompanySettingsSection }) {
  switch (section) {
    case "workspace": return <WorkspaceSettings />;
    case "accounts": return <AccountsSettings />;
    case "hosts": return <HostSettings keys={false} />;
    case "control-keys": return <HostSettings keys />;
  }
}
