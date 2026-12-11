import { useEffect, useState } from "react";
import { isBlankWhitespace } from "../../../../packages/contracts/src/index.ts";
import {
  Button,
  Dialog,
  DialogClose,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  Field,
} from "../kit/index.ts";

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export interface NavRenameRequest {
  /** Changes with every opening, so a reopened dialog starts from the current name. */
  readonly key: string;
  readonly title: string;
  readonly label: string;
  readonly action: string;
  readonly initial: string;
  readonly maxLength?: number;
  readonly onRename: (name: string) => Promise<void>;
}

/** One field, one action: rename the row the menu was opened on. */
export function NavRenameDialog({ request, onClose }: {
  readonly request: NavRenameRequest | null;
  readonly onClose: () => void;
}) {
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const key = request?.key ?? null;
  useEffect(() => {
    if (!request) return;
    setName(request.initial);
    setError(null);
    setBusy(false);
    // Keyed by the opening: the caller builds a new request object on every render.
  }, [key]);
  const blank = isBlankWhitespace(name);
  const unchanged = request !== null && name.trim() === request.initial.trim();

  async function submit() {
    if (!request || blank || busy) return;
    if (unchanged) return onClose();
    setBusy(true);
    setError(null);
    try {
      await request.onRename(name.trim());
      onClose();
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open={request !== null}
      onOpenChange={(next) => {
        if (!next && !busy) onClose();
      }}
    >
      <DialogPopup className="sm:max-w-[440px]" showCloseButton={false} data-slot="nav-rename-dialog">
        <form
          className="contents"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <DialogHeader>
            <DialogTitle>{request?.title ?? "Rename"}</DialogTitle>
          </DialogHeader>
          <DialogPanel scrollFade={false}>
            <Field
              label={request?.label ?? "Name"}
              name="nav-rename"
              autoComplete="off"
              autoFocus
              value={name}
              error={error}
              {...(request?.maxLength ? { maxLength: request.maxLength } : {})}
              onChange={(event) => setName(event.currentTarget.value)}
            />
          </DialogPanel>
          <DialogFooter variant="bare">
            <DialogClose render={<Button tone="ghost" disabled={busy} />}>Cancel</DialogClose>
            <Button tone="primary" type="submit" data-slot="dialog-action" disabled={blank || busy}>
              {request?.action ?? "Rename"}
            </Button>
          </DialogFooter>
        </form>
      </DialogPopup>
    </Dialog>
  );
}

export interface NavConfirmRequest {
  readonly key: string;
  readonly title: string;
  /** One line saying what ends. */
  readonly detail: string;
  readonly action: string;
  readonly onConfirm: () => Promise<void>;
}

/** A destructive row action is asked once before it is sent. */
export function NavConfirmDialog({ request, onClose }: {
  readonly request: NavConfirmRequest | null;
  readonly onClose: () => void;
}) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const key = request?.key ?? null;
  useEffect(() => {
    setError(null);
    setBusy(false);
  }, [key]);

  async function confirm() {
    if (!request || busy) return;
    setBusy(true);
    setError(null);
    try {
      await request.onConfirm();
      onClose();
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open={request !== null}
      onOpenChange={(next) => {
        if (!next && !busy) onClose();
      }}
    >
      <DialogPopup className="sm:max-w-[440px]" showCloseButton={false} data-slot="nav-confirm-dialog">
        <DialogHeader>
          <DialogTitle>{request?.title ?? "Confirm"}</DialogTitle>
        </DialogHeader>
        <DialogPanel scrollFade={false}>
          <p data-slot="nav-confirm-detail" className="text-ink-secondary text-row">
            {request?.detail}
          </p>
          {error ? (
            <p role="alert" data-slot="nav-confirm-error" className="pt-2 text-danger-ink text-row">
              {error}
            </p>
          ) : null}
        </DialogPanel>
        <DialogFooter variant="bare">
          <DialogClose render={<Button tone="ghost" disabled={busy} />}>Cancel</DialogClose>
          <Button tone="danger" data-slot="dialog-action" disabled={busy} onClick={() => void confirm()}>
            {request?.action ?? "Confirm"}
          </Button>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
