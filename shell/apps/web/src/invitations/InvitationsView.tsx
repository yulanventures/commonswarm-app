import { useEffect, useId, useRef, useState, useSyncExternalStore } from "react";
import { CONTENT_ROLES, CONTENT_ROLE_COPY } from "../../../../../src/protocol/household-access-copy.ts";
import { assertInviteDeployment, decodeMemberInvite } from "../../../../../site/src/lib/member-invite.ts";
import type { InvitationAccessRole, InvitationReviewStore, LinkReview } from "../../../../packages/runtime/src/index.ts";
import {
  Button,
  Card,
  Dialog,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  Field,
} from "../kit/index.ts";
import { StageNotice } from "../shell/AuthScreen.tsx";

export interface InvitationsViewProps {
  /** The review of invitations addressed to whoever is signed in. */
  readonly review: InvitationReviewStore;
  readonly linkDeployment?: { url: string; anonKey: string };
  /** A workspace is open, so an invitation can be sent from it. */
  readonly canInvite: boolean;
  readonly onInviteMember?: (email: string) => Promise<void>;
  /** The person joined a workspace: read the list of workspaces again. */
  readonly onJoined: (workspaceId: string | null) => void;
  readonly onOpenWorkspace: (workspaceId: string) => void;
}

const DAY = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });
/** One invitation: the sentence, then its buttons. On a narrow screen the buttons go under it. */
const ROW = "flex-row flex-wrap items-center gap-x-4 gap-y-3 px-4 py-3";

/** The server sends the expiry as a number; seconds or milliseconds, it is one day either way. */
function expiryLabel(expiresAt: number): string {
  const at = new Date(expiresAt < 1e12 ? expiresAt * 1000 : expiresAt);
  return Number.isNaN(at.getTime()) ? "" : `Expires ${DAY.format(at)}`;
}

/**
 * Invitations to the signed-in person, and the review that joining one requires.
 *
 * The steps and their sentences are the shared controller's. This draws its view. What the
 * person is asked, and that nothing is chosen for them, is fixed (docs/slices/invitations.md).
 */
export function InvitationsView({ review, linkDeployment, canInvite, onInviteMember, onJoined, onOpenWorkspace }: InvitationsViewProps) {
  const formId = useId();
  /** The invitation open in the dialog, with the workspace its preview named. */
  const [open, setOpen] = useState<{ id: string; workspace: string; link?: LinkReview } | null>(null);
  const activeReview = open?.link ?? review;
  const view = useSyncExternalStore(activeReview.subscribe, activeReview.getView);
  const [linkError, setLinkError] = useState<string | null>(null);
  const linkInput = useRef<HTMLInputElement>(null);
  const [role, setRole] = useState<InvitationAccessRole | null>(null);
  const [consent, setConsent] = useState(false);
  /** The row whose Decline was pressed once and waits for the second press. */
  const [declining, setDeclining] = useState<string | null>(null);
  /** What the last request was for, so its sentence is shown where it belongs. */
  const [last, setLast] = useState<"list" | "review" | "join" | "decline">("list");
  const [joined, setJoined] = useState<{ readonly workspaceId: string; readonly name: string } | null>(null);
  const [email, setEmail] = useState("");
  const rootRef = useRef<HTMLDivElement>(null);
  const reviewed = useRef<{ readonly workspaceId: string; readonly name: string } | null>(null);

  // The preview names the workspace by id; it is kept for the step after joining. Only the
  // preview of the invitation that is open counts: an earlier review's workspace is not this one's.
  if (open && view.preview && (open.link || view.preview.invitation_id === open.id)) {
    reviewed.current = { workspaceId: view.preview.workspace_id, name: view.preview.workspace_name };
  }

  // The list is read when the page is opened, so it is never older than the visit.
  useEffect(() => {
    void review.load();
  }, [review]);

  // The join landed: close the review, remember where, and let the app read its workspaces again.
  useEffect(() => {
    if (!view.joined || !open) return;
    const where = reviewed.current;
    setOpen(null);
    setJoined(where ?? { workspaceId: "", name: open.workspace });
    onJoined(where?.workspaceId ?? null);
    void review.load();
  }, [view.joined, open, onJoined, review]);

  // The workspace changed since the review: what was agreed to no longer stands, so it is cleared.
  useEffect(() => {
    if (open && !view.preview && view.failed) {
      setRole(null);
      setConsent(false);
    }
  }, [open, view.preview, view.failed]);

  const startReview = (id: string, workspace: string, link?: LinkReview) => {
    reviewed.current = null;
    setJoined(null);
    setOpen({ id, workspace, link });
    setRole(null);
    setConsent(false);
    setDeclining(null);
    setLast("review");
    void (link ? link.review() : review.review(id));
  };

  const closeReview = () => {
    // A join that is out cannot be walked away from: it would land with nobody told. The review
    // stays until the answer is in.
    if (view.busy) return;
    const id = open?.link ? null : open?.id;
    setOpen(null);
    // Focus goes back to the button that opened the review.
    if (id) {
      requestAnimationFrame(() => {
        for (const button of rootRef.current?.querySelectorAll<HTMLButtonElement>("[data-review-invitation]") ?? []) {
          if (button.dataset.reviewInvitation === id) button.focus();
        }
      });
    }
  };

  const preview = open ? view.preview : null;
  /* Once a join has been prepared its access and consent are part of that request, and a retry
     sends that same request. The choices are held as they were, so what is shown is what is sent. */
  const locked = view.busy || view.confirmed_role !== null;
  const shownRole = view.confirmed_role ?? role;
  const unknownResult = open !== null && preview !== null && view.failed && last === "join";
  const reviewGone = open !== null && preview === null && view.failed && !view.busy;
  const listFailed = view.failed && last === "list" && !open;

  return (
    <div ref={rootRef} data-slot="invitations" className={linkDeployment ? "flex flex-col gap-3" : "flex min-h-0 flex-1 flex-col overflow-y-auto"}>
      {linkDeployment ? (
        <form
          className="flex flex-col gap-3"
          onSubmit={(event) => {
            event.preventDefault();
            // Leave the capability out of form serialization and clear it before the preview.
            const input = linkInput.current;
            if (!input) return;
            const value = input.value.trim();
            input.value = "";
            try {
              const url = new URL(value);
              if (url.protocol !== "https:" || url.pathname !== "/invite" || url.search || !url.hash.startsWith("#invite=")) {
                throw new Error();
              }
              const payload = decodeMemberInvite(url.hash.slice("#invite=".length));
              assertInviteDeployment(payload, linkDeployment);
              const link = review.forLink(payload.invitation_token);
              if (!link) throw new Error();
              setLinkError(null);
              startReview("", "workspace", link);
            } catch {
              setLinkError("Enter a valid invitation link for this deployment.");
            }
          }}
        >
          {/* Not `required`: the field is cleared on submit, and an empty value gets the same message. */}
          <Field
            ref={linkInput}
            label="Invitation link"
            nativeInput
            className="invitation-link"
            type="text"
            autoComplete="off"
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            data-1p-ignore
            data-lpignore="true"
            data-form-type="other"
            error={linkError}
          />
          <Button type="submit" tone="primary" size="lg" block>Review invitation</Button>
        </form>
      ) : null}
      {listFailed ? (
        <StageNotice
          title="Invitations did not load"
          action={{
            label: "Try again",
            onSelect: () => {
              setLast("list");
              void review.load();
            },
          }}
        />
      ) : (
        <div className={linkDeployment ? "flex flex-col gap-3" : "flex w-full max-w-[calc(var(--spacing-message-max)+48px)] flex-col gap-3 px-3 pt-4 md:px-pad-header"}>
          {joined ? (
            <Card data-invitation="joined" className={ROW}>
              <p className="min-w-0 flex-1 text-ink-body text-sm" role="status">
                You joined <strong className="font-semibold text-ink">{joined.name}</strong>.
              </p>
              {joined.workspaceId ? (
                <div data-slot="invitation-actions">
                  {/* The name says what it opens: read out alone, "Open" says nothing. */}
                  <Button tone="secondary" aria-label={`Open ${joined.name}`} onClick={() => onOpenWorkspace(joined.workspaceId)}>
                    Open
                  </Button>
                </div>
              ) : null}
            </Card>
          ) : null}

          {view.invitations.map((invitation) => (
            <Card key={invitation.invitation_id} data-invitation="open" className={ROW}>
              {declining === invitation.invitation_id ? (
                <>
                  <p className="min-w-0 flex-1 text-ink-body text-sm">
                    Decline <strong className="font-semibold text-ink">{invitation.workspace_name}</strong>?
                  </p>
                  <div data-slot="invitation-actions">
                    <Button
                      tone="danger"
                      disabled={view.busy}
                      onClick={() => {
                        setLast("decline");
                        void review.decline(invitation.invitation_id).then(() => setDeclining(null));
                      }}
                    >
                      Decline
                    </Button>
                    <Button tone="quiet" onClick={() => setDeclining(null)}>
                      Keep
                    </Button>
                  </div>
                </>
              ) : (
                <>
                  <p className="min-w-0 flex-1 text-ink-body text-sm">
                    <strong className="font-semibold text-ink">{invitation.inviter_display_name}</strong> invited you to{" "}
                    <strong className="font-semibold text-ink">{invitation.workspace_name}</strong>.
                  </p>
                  <div data-slot="invitation-actions">
                    <Button tone="secondary" data-review-invitation={invitation.invitation_id} onClick={() => startReview(invitation.invitation_id, invitation.workspace_name)}>
                      Review
                    </Button>
                    <Button tone="quiet" onClick={() => setDeclining(invitation.invitation_id)}>
                      Decline
                    </Button>
                  </div>
                </>
              )}
            </Card>
          ))}

          {view.failed && last === "decline" && !open ? (
            <p role="alert" data-slot="invitation-status" className="text-needs-you-ink text-xs leading-snug">
              {view.message}
            </p>
          ) : null}

          {canInvite && onInviteMember ? (
            <form
              data-slot="invite-form"
              className="flex items-end gap-2"
              onSubmit={(event) => {
                event.preventDefault();
                const address = email.trim();
                if (!address) return;
                void onInviteMember(address).then(() => setEmail(""));
              }}
            >
              <Field
                className="min-w-0 flex-1"
                label="Invite by email"
                id={`${formId}-email`}
                type="email"
                autoComplete="off"
                placeholder="person@company.com"
                value={email}
                onChange={(event) => setEmail(event.currentTarget.value)}
              />
              {/* The field reserves a row under it for an error; the button sits on the input's line. */}
              <Button tone="primary" type="submit" className="mb-[22px]" disabled={!email.trim()}>
                Invite
              </Button>
            </form>
          ) : null}
        </div>
      )}

      <Dialog
        open={open !== null}
        onOpenChange={(next) => {
          if (!next) closeReview();
        }}
      >
        <DialogPopup className="sm:max-w-[520px]" showCloseButton={false} data-invitation-review="">
          <DialogHeader>
            <DialogTitle>Join {preview?.workspace_name ?? open?.workspace}?</DialogTitle>
          </DialogHeader>
          <DialogPanel scrollFade={false}>
            {preview ? (
              <div className="flex flex-col gap-4">
                <section>
                  <h3 data-slot="facet">Who is here</h3>
                  <p data-slot="audience" className="text-ink-body text-sm">
                    {preview.audience.map((person, index) => (
                      <span key={`${person.display_name}-${index}`} data-slot="audience-person">
                        {person.display_name} <span className="text-ink-muted">{person.role}</span>
                      </span>
                    ))}
                  </p>
                </section>
                <section>
                  <h3 data-slot="facet">What you will see</h3>
                  {/* The server's words, as sent. Nothing is added to them and nothing is cut. */}
                  <p data-slot="disclosure" className="text-ink-prose text-sm leading-relaxed">
                    {preview.disclosure}
                  </p>
                  <p className="mt-1.5 text-ink-body text-sm">
                    <strong className="font-semibold text-ink">What stays private:</strong> your other workspaces.
                  </p>
                </section>
                <fieldset data-slot="access" disabled={locked}>
                  <legend data-slot="facet">Your access</legend>
                  <div data-slot="access-choices">
                    {CONTENT_ROLES.map((choice) => (
                      <label key={choice} data-slot="access-choice" data-selected={shownRole === choice || undefined}>
                        <input
                          type="radio"
                          name={`${formId}-access`}
                          value={choice}
                          checked={shownRole === choice}
                          onChange={() => setRole(choice)}
                        />
                        <span data-slot="choice-mark" data-shape="round" aria-hidden="true" />
                        <span className="flex min-w-0 flex-col">
                          <strong className="font-semibold text-ink text-sm">{CONTENT_ROLE_COPY[choice].label}</strong>
                          <span className="text-ink-muted text-xs leading-snug">{CONTENT_ROLE_COPY[choice].detail}</span>
                        </span>
                      </label>
                    ))}
                  </div>
                </fieldset>
                <label data-slot="consent">
                  <input type="checkbox" checked={consent} disabled={locked} onChange={(event) => setConsent(event.currentTarget.checked)} />
                  <span data-slot="choice-mark" data-shape="square" aria-hidden="true" />
                  <span className="text-ink-body text-sm">I'm joining as myself.</span>
                </label>
                {unknownResult ? (
                  <p role="alert" data-slot="invitation-status" className="text-needs-you-ink text-xs leading-snug">
                    {view.message}
                  </p>
                ) : null}
                <p data-slot="expiry" className="text-ink-muted text-xs">
                  {expiryLabel(preview.expires_at)}
                </p>
              </div>
            ) : reviewGone ? (
              <p role="alert" data-slot="invitation-status" className="text-needs-you-ink text-sm leading-snug">
                {view.message}
              </p>
            ) : (
              <div data-slot="invitation-loading" aria-busy="true" className="flex flex-col gap-3">
                <span className="h-4 w-2/5 rounded-tag bg-subtle" />
                <span className="h-4 w-4/5 rounded-tag bg-subtle" />
                <span className="h-4 w-3/5 rounded-tag bg-subtle" />
              </div>
            )}
          </DialogPanel>
          <DialogFooter variant="bare">
            <Button tone="quiet" disabled={view.busy} onClick={closeReview}>
              Not now
            </Button>
            {reviewGone ? (
              <Button tone="primary" data-slot="dialog-action" onClick={() => open && startReview(open.id, open.workspace, open.link)}>
                Review again
              </Button>
            ) : (
              <Button
                tone="primary"
                data-slot="dialog-action"
                // Join does nothing without an access and the tick, so it does not offer to.
                disabled={!preview || shownRole === null || !consent || view.busy}
                onClick={() => {
                  setLast("join");
                  void activeReview.accept(shownRole ?? "", consent);
                }}
              >
                {unknownResult ? "Check again" : `Join ${preview?.workspace_name ?? open?.workspace ?? ""}`}
              </Button>
            )}
          </DialogFooter>
        </DialogPopup>
      </Dialog>
    </div>
  );
}
