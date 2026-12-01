import { useState } from "react";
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

export interface CreateChannelDialogProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly onCreate: (name: string) => Promise<void>;
}

/** One purpose, one field, one action. Cancel, Esc and the scrim close it, so there is no corner X. */
export function CreateChannelDialog({ open, onOpenChange, onCreate }: CreateChannelDialogProps) {
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const blank = isBlankWhitespace(name);

  async function submit() {
    if (blank || busy) return;
    setBusy(true);
    setError(null);
    try {
      await onCreate(name.trim());
      setName("");
      onOpenChange(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) setError(null);
        onOpenChange(next);
      }}
    >
      <DialogPopup className="sm:max-w-[440px]" showCloseButton={false}>
        <form
          className="contents"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <DialogHeader>
            <DialogTitle>New channel</DialogTitle>
          </DialogHeader>
          <DialogPanel scrollFade={false}>
            <Field
              label="Name"
              name="channel-name"
              autoComplete="off"
              placeholder="launch-plan"
              value={name}
              error={error}
              onChange={(event) => setName(event.currentTarget.value)}
            />
          </DialogPanel>
          <DialogFooter variant="bare">
            <DialogClose render={<Button tone="ghost" />}>Cancel</DialogClose>
            <Button tone="primary" type="submit" data-slot="dialog-action" disabled={blank || busy}>
              Create channel
            </Button>
          </DialogFooter>
        </form>
      </DialogPopup>
    </Dialog>
  );
}
