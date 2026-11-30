import {
  SHELL_OPEN_SOURCE_ATTRIBUTION,
  SHELL_STORAGE_NAMESPACE,
  type ShellAccountRecord,
} from "../../../../packages/contracts/src/index.ts";

export interface SettingsViewProps {
  readonly accounts: readonly ShellAccountRecord[];
  readonly activeAccount: ShellAccountRecord | null;
  readonly theme: "system" | "light" | "dark";
  readonly onThemeChange: (theme: "system" | "light" | "dark") => void;
  readonly onSignOutAll: () => Promise<void>;
}

export function SettingsView({ accounts, activeAccount, theme, onThemeChange, onSignOutAll }: SettingsViewProps) {
  return (
    <div className="cs-stage">
      <header className="cs-topbar">
        <span className="cs-topbar-title">Settings</span>
      </header>

      <div className="cs-pane">
        <section className="cs-card">
          <div className="cs-row">
            <strong>Appearance</strong>
            <select
              aria-label="Theme"
              className="cs-select cs-w-150"
              value={theme}
              onChange={(e) => onThemeChange(e.target.value as "system" | "light" | "dark")}
            >
              <option value="system">System</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </select>
          </div>
        </section>

        <section className="cs-card">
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
