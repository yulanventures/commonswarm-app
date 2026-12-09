import { useEffect, useId, useState } from "react";
import {
  Button,
  Dialog,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  Input,
} from "../kit/index.ts";

export interface InvitePersonDialogProps {
  readonly open: boolean;
  readonly onClose: () => void;
  readonly workspaceName: string | null;
  readonly onInvite: (email: string) => Promise<void>;
}

export function InvitePersonDialog({ open, onClose, workspaceName, onInvite }: InvitePersonDialogProps) {
  const emailInputId = useId();
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sentTo, setSentTo] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
      setEmail("");
      setBusy(false);
      setError(null);
      setSentTo(null);
    }
  }, [open]);

  const trimmed = email.trim();

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!trimmed || busy) return;
    setBusy(true);
    setError(null);
    setSentTo(null);
    try {
      await onInvite(trimmed);
      setSentTo(trimmed);
      setEmail("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not send invitation.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next && !busy) onClose();
      }}
    >
      <DialogPopup showCloseButton={!busy} data-slot="invite-person-dialog">
        <DialogHeader>
          <DialogTitle>{workspaceName ? `Invite to ${workspaceName}` : "Invite a person"}</DialogTitle>
        </DialogHeader>
        <form onSubmit={(event) => void handleSubmit(event)}>
          <DialogPanel scrollFade={false} className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <label htmlFor={emailInputId} className="text-xs font-medium text-ink-secondary">
                Email
              </label>
              <Input
                id={emailInputId}
                type="email"
                autoFocus
                placeholder="name@company.com"
                value={email}
                disabled={busy}
                data-slot="invite-person-email-input"
                onChange={(event) => setEmail(event.currentTarget.value)}
              />
            </div>
            {error ? (
              <p role="alert" data-slot="invite-person-error" className="text-xs text-danger-ink">
                {error}
              </p>
            ) : null}
            {sentTo ? (
              <p role="status" data-slot="invite-person-sent" className="text-xs text-ink-secondary">
                Invitation sent to {sentTo}.
              </p>
            ) : null}
          </DialogPanel>
          <DialogFooter variant="bare">
            <Button tone="quiet" size="sm" type="button" disabled={busy} onClick={onClose}>
              {sentTo ? "Done" : "Cancel"}
            </Button>
            <Button
              tone="primary"
              size="sm"
              type="submit"
              disabled={busy || !trimmed}
              data-slot="invite-person-submit"
            >
              {busy ? "Sending..." : "Send invite"}
            </Button>
          </DialogFooter>
        </form>
      </DialogPopup>
    </Dialog>
  );
}
