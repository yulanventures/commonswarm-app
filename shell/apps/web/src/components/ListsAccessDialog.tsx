import { useEffect, useRef, useState } from "react";
import {
  CONTENT_ROLE_COPY,
  CONTENT_ROLES,
  LISTS_TURN_ON_SETTING,
  listsAccessLabel,
  listsAccessNeedsReadBack,
  listsAccessTitle,
  settleListsAccess,
  type HouseholdContentRole,
  type ListsAccessQuestion,
} from "../../../../packages/runtime/src/index.ts";
import { Button, Dialog, DialogFooter, DialogHeader, DialogPanel, DialogPopup, DialogTitle } from "../kit/index.ts";

export interface ListsAccessDialogProps {
  readonly open: boolean;
  /** What was offered when it was opened: confirm one's own access, or (an owner) turn Lists & docs on. */
  readonly offer: "confirm" | "turn-on";
  /** The person is the workspace's owner, as known when it was opened. */
  readonly owner: boolean;
  readonly onClose: () => void;
  /** Open the question, bound to the account and workspace open at that moment. */
  readonly onBegin: () => ListsAccessQuestion;
  /** Confirmed: read the to-do list again. */
  readonly onConfirmed: () => Promise<void>;
  /** It has finished closing after a confirmation. Focus can be placed on the page now: until then the dialog keeps it. */
  readonly onClosedConfirmed?: () => void;
}

interface Opening {
  readonly bound: ListsAccessQuestion;
  readonly role: HouseholdContentRole | null;
  readonly busy: boolean;
  readonly failed: string | null;
  /** The last answer could not be read, and nothing has settled it yet. The choice is held until it is. */
  readonly unknown: boolean;
  /** An answer of this opening was once not known. It stays so: nothing read later tells what that request did. */
  readonly doubted: boolean;
}

/**
 * Confirm one's own access to Lists & docs, or, for an owner, turn it on (docs/slices/slice-3.md,
 * part 5). One choice, the person's own access, with nothing preselected. Who can use it is not a
 * choice here: this app turns it on only for "me and people I invite".
 */
export function ListsAccessDialog({ open, offer: offered, owner: ownerNow, onClose, onBegin, onConfirmed, onClosedConfirmed }: ListsAccessDialogProps) {
  const [opening, setOpening] = useState<Opening | null>(null);
  // What it was opened for is held while it closes, so the title does not change on the way out.
  const held = useRef({ offer: offered, owner: ownerNow });
  if (open) held.current = { offer: offered, owner: ownerNow };
  const { offer, owner } = held.current;
  /** The question of the opening on screen. An answer for any other one is dropped. */
  const current = useRef<ListsAccessQuestion | null>(null);
  /** Closed because it was confirmed: the page places focus once the dialog has finished closing (the button that opened it goes with the notice). */
  const confirmed = useRef(false);

  useEffect(() => {
    if (!open) {
      current.current = null;
      setOpening(null);
      return;
    }
    const bound = onBegin();
    current.current = bound;
    confirmed.current = false;
    setOpening({ bound, role: null, busy: false, failed: null, unknown: false, doubted: false });
    // One question per opening.
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const send = async () => {
    const asked = opening;
    if (!asked || asked.busy || !asked.role) return;
    const { bound, role, doubted } = asked;
    const isMine = (now: Opening | null): now is Opening => now !== null && now.bound === bound && current.current === bound;
    setOpening((now) => (isMine(now) ? { ...now, busy: true, failed: null } : now));
    const done = () => {
      confirmed.current = true;
      onClose();
      void onConfirmed().catch(() => {});
    };
    try {
      await bound.confirm(role);
      if (!bound.isCurrent()) return;
      done();
    } catch (error) {
      // Its account or workspace is no longer the open one: nothing was sent, and the page resets.
      if (!bound.isCurrent()) return;
      // Whether the list is read back, and what is said after, is one rule (`settleListsAccess`).
      const seen = listsAccessNeedsReadBack(error, doubted) ? await bound.readBack().catch(() => null) : null;
      if (!bound.isCurrent()) return;
      const settled = settleListsAccess(error, doubted, seen, owner);
      if (settled.done) return done();
      setOpening((now) => (isMine(now) ? { ...now, busy: false, failed: settled.message, unknown: settled.unknown, doubted: now.doubted || settled.unknown } : now));
    }
  };

  const role = opening?.role ?? null;
  const busy = opening?.busy ?? false;
  const unknown = opening?.unknown ?? false;
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        // A confirmation that is out cannot be walked away from: it would land with nobody told.
        if (!next && !busy) onClose();
      }}
      onOpenChangeComplete={(nowOpen) => {
        if (!nowOpen && confirmed.current) onClosedConfirmed?.();
      }}
    >
      <DialogPopup showCloseButton={false} data-lists-access={offer}>
        <DialogHeader>
          <DialogTitle>{listsAccessTitle(offer)}</DialogTitle>
        </DialogHeader>
        <DialogPanel scrollFade={false}>
          {/* Who can use Lists & docs here is the workspace's setting, not a choice in this dialog:
              said once, before the person's own access, and kept on screen. */}
          {offer === "turn-on" ? <p data-slot="lists-access-setting">{LISTS_TURN_ON_SETTING}</p> : null}
          <fieldset data-slot="lists-access-roles" disabled={busy || unknown}>
            <legend>Your access</legend>
            {CONTENT_ROLES.map((choice) => (
              <label key={choice} data-slot="lists-access-role" data-checked={role === choice ? "" : undefined}>
                <input
                  type="radio"
                  name="lists-access-role"
                  value={choice}
                  checked={role === choice}
                  onChange={() => setOpening((now) => (now && !now.busy && !now.unknown ? { ...now, role: choice, failed: null } : now))}
                />
                <span data-slot="lists-access-role-text">
                  <span data-slot="lists-access-role-label">{CONTENT_ROLE_COPY[choice].label}</span>
                  <span data-slot="lists-access-role-detail">{CONTENT_ROLE_COPY[choice].detail}</span>
                </span>
              </label>
            ))}
          </fieldset>
          {opening?.failed ? (
            <p role="alert" data-slot="lists-access-failed" data-unknown={unknown ? "" : undefined}>
              {opening.failed}
            </p>
          ) : null}
        </DialogPanel>
        <DialogFooter variant="bare">
          <Button tone="quiet" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button tone="primary" disabled={busy || !role} data-lists-access-send="" onClick={() => void send()}>
            {unknown ? "Check again" : listsAccessLabel(offer, role)}
          </Button>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
