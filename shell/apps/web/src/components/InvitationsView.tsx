import { useState } from "react";
import type { HumanInvitationRecord } from "../../../../packages/contracts/src/index.ts";

export interface InvitationsViewProps {
  readonly invitations: readonly HumanInvitationRecord[];
  readonly activeWorkspaceId: string | null;
  readonly authRecoveryRequired: boolean;
  readonly onAccept: (invitation: HumanInvitationRecord) => Promise<void>;
  readonly onRevoke: (invitation: HumanInvitationRecord) => Promise<void>;
  readonly onInviteMember: (email: string, role: "admin" | "member") => Promise<void>;
  readonly onReauthenticate: () => void;
}

export function InvitationsView(props: InvitationsViewProps) {
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<"admin" | "member">("member");

  return (
    <div className="cs-stage">
      <header className="cs-topbar">
        <span className="cs-topbar-title">Invitations</span>
      </header>

      {props.authRecoveryRequired ? (
        <div className="cs-banner cs-banner-error" role="alert">
          <span>Session verification required before acting on invitations.</span>
          <button type="button" className="cs-btn-primary" onClick={props.onReauthenticate}>
            Sign in again
          </button>
        </div>
      ) : null}

      <div className="cs-pane">
        {props.activeWorkspaceId ? (
          <form
            className="cs-card"
            onSubmit={(e) => {
              e.preventDefault();
              if (!email.trim()) return;
              void props.onInviteMember(email.trim(), role).then(() => setEmail(""));
            }}
          >
            <div className="cs-row">
              <input
                type="email"
                className="cs-input"
                placeholder="person@company.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
              <select
                aria-label="Role"
                className="cs-select cs-w-130"
                value={role}
                onChange={(e) => setRole(e.target.value as "admin" | "member")}
              >
                <option value="member">Member</option>
                <option value="admin">Admin</option>
              </select>
              <button type="submit" className="cs-btn-primary">
                Invite
              </button>
            </div>
          </form>
        ) : null}

        {props.invitations.map((inv) => (
          <article key={inv.invitationId} className="cs-card">
            <div className="cs-row">
              <strong>{inv.workspaceName}</strong>
              <span className="cs-badge">{inv.status}</span>
            </div>
            <div className="cs-meta">
              {inv.role}
              {inv.inviterName ? ` · ${inv.inviterName}` : ""}
              {inv.email ? ` · ${inv.email}` : ""}
            </div>
            {inv.status === "pending" && !props.authRecoveryRequired ? (
              <div className="cs-topbar-actions">
                <button
                  type="button"
                  className="cs-btn-primary"
                  onClick={() => void props.onAccept(inv)}
                >
                  Accept
                </button>
                <button
                  type="button"
                  className="cs-btn-danger"
                  onClick={() => void props.onRevoke(inv)}
                >
                  Decline
                </button>
              </div>
            ) : null}
          </article>
        ))}
      </div>
    </div>
  );
}
