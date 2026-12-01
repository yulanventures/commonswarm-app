import { useState } from "react";
import type {
  AgentSeatRecord,
  EnvironmentCapabilities,
} from "../../../../packages/contracts/src/index.ts";

export interface RosterViewProps {
  readonly roster: readonly AgentSeatRecord[];
  readonly capabilities: EnvironmentCapabilities;
  readonly onRenameAgent: (principalId: string, name: string) => Promise<void>;
  readonly onRevokeAgent: (principalId: string) => Promise<void>;
}

export function RosterView(props: RosterViewProps) {
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameText, setRenameText] = useState("");

  return (
    <div className="cs-split">
      <div className="cs-stage">
        <header className="cs-topbar">
          <span className="cs-topbar-title">Agents</span>
          <span className="cs-badge">
            {props.capabilities.supportsAcpProviders ? "Cloud + Local" : "Cloud"}
          </span>
        </header>

        <div className="cs-pane">
          <table className="cs-table">
            <thead>
              <tr>
                <th>Agent</th>
                <th>Status</th>
                <th>Transport</th>
                <th>Model</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {props.roster.map((agent) => (
                <tr key={agent.principalId}>
                  <td>
                    {renamingId === agent.principalId ? (
                      <form
                        className="cs-row"
                        onSubmit={(e) => {
                          e.preventDefault();
                          if (!renameText.trim()) return;
                          void props.onRenameAgent(agent.principalId, renameText).then(() => {
                            setRenamingId(null);
                            setRenameText("");
                          });
                        }}
                      >
                        <input
                          className="cs-input"
                          value={renameText}
                          onChange={(e) => setRenameText(e.target.value)}
                        />
                        <button type="submit" className="cs-btn-primary">
                          Save
                        </button>
                      </form>
                    ) : (
                      <div>
                        <strong>{agent.name}</strong>
                        {agent.doingTitle ? <div className="cs-meta">{agent.doingTitle}</div> : null}
                      </div>
                    )}
                  </td>
                  <td>
                    <span className="cs-badge">{agent.status}</span>
                  </td>
                  <td className="cs-mono">{agent.transport}</td>
                  <td className="cs-mono">{agent.model ?? "—"}</td>
                  <td>
                    <div className="cs-topbar-actions">
                      <button
                        type="button"
                        className="cs-btn"
                        onClick={() => {
                          setRenamingId(agent.principalId);
                          setRenameText(agent.name);
                        }}
                      >
                        Rename
                      </button>
                      {agent.status !== "revoked" ? (
                        <button
                          type="button"
                          className="cs-btn-danger"
                          onClick={() => void props.onRevokeAgent(agent.principalId)}
                        >
                          Retire
                        </button>
                      ) : null}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

    </div>
  );
}
