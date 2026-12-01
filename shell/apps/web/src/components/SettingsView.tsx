import {
  SHELL_OPEN_SOURCE_ATTRIBUTION,
  SHELL_STORAGE_NAMESPACE,
  type ShellAccountRecord,
} from "../../../../packages/contracts/src/index.ts";

export interface SettingsViewProps {
  readonly accounts: readonly ShellAccountRecord[];
  readonly activeAccount: ShellAccountRecord | null;
  readonly onSignOutAll: () => Promise<void>;
}

export function SettingsView({ accounts, activeAccount, onSignOutAll }: SettingsViewProps) {
  return (
    <div className="cs-stage">
      <header className="cs-topbar">
        <span className="cs-topbar-title">Settings</span>
      </header>

      <div className="cs-pane">
        <section className="cs-card" aria-label="Signed-in accounts">
          <div className="cs-row">
            <strong>Signed-in accounts ({accounts.length})</strong>
            <button type="button" className="cs-btn-danger" onClick={() => void onSignOutAll()}>
              Sign out all
            </button>
          </div>
          {accounts.map((acc) => (
            <div key={acc.loginId} className="cs-row">
              <span>
                {acc.label} {acc.loginId === activeAccount?.loginId ? "(active)" : ""}
              </span>
              <span className="cs-mono cs-meta">{acc.email ?? acc.userId.slice(0, 8)}</span>
            </div>
          ))}
          <div className="cs-mono cs-meta">{SHELL_STORAGE_NAMESPACE}</div>
        </section>

        <section className="cs-card" aria-label="Open source notices">
          <strong>Open Source Notices</strong>
          <p className="cs-pre">{SHELL_OPEN_SOURCE_ATTRIBUTION.statement}</p>
          <p className="cs-pre cs-meta">{SHELL_OPEN_SOURCE_ATTRIBUTION.upstreamCopyright}</p>
          <div className="cs-mono cs-meta">
            {SHELL_OPEN_SOURCE_ATTRIBUTION.upstreamLicense} · {SHELL_OPEN_SOURCE_ATTRIBUTION.upstreamPinnedCommit.slice(0, 12)}
          </div>
        </section>
      </div>
    </div>
  );
}
