import { useState } from "react";
import type { HumanInvitationRecord } from "../../../../packages/contracts/src/index.ts";

export interface InvitationsViewProps {
  readonly invitations: readonly HumanInvitationRecord[];
  readonly activeWorkspaceId: string | null;
  readonly authRecoveryRequired: boolean;
  readonly onInviteMember: (email: string) => Promise<void>;
  readonly onReauthenticate: () => void;
}

export function InvitationsView(props: InvitationsViewProps) {
  const [email, setEmail] = useState("");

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
              void props.onInviteMember(email.trim()).then(() => setEmail(""));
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
              <button type="submit" className="cs-btn-primary">
                Invite
              </button>
            </div>
          </form>
        ) : null}

        {props.invitations.map((inv) => (
          <article key={inv.invitationId} className="cs-card">
            {/* The read lists invitations to this person that are still open: a workspace and who
                invited them. Accepting one is a review with consent, which this app does not have
                yet, so nothing here offers it. */}
            <strong>{inv.workspaceName}</strong>
            {inv.inviterName ? <div className="cs-meta">From {inv.inviterName}</div> : null}
            <div className="cs-meta">Reviewing an invitation is not in this app yet.</div>
          </article>
        ))}
      </div>
    </div>
  );
}
