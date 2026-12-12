import { useState } from "react";
import { ChannelAgentPicker } from "./ChannelAgents.tsx";
import { isBlankWhitespace, type AgentSeatRecord } from "../../../../packages/contracts/src/index.ts";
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
  readonly agents: readonly AgentSeatRecord[];
  readonly onCreate: (name: string, agentIds?: readonly string[]) => Promise<void>;
}

export function CreateChannelDialog({ agents, open, onOpenChange, onCreate }: CreateChannelDialogProps) {
  const [selected, setSelected] = useState<readonly string[]>([]);
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const blank = isBlankWhitespace(name);

  async function submit() {
    if (blank || busy) return;
    setBusy(true);
    setError(null);
    try {
      await onCreate(name.trim(), selected);
      setSelected([]);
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
        if (busy) return;
        if (!next) {
          setError(null);
          setSelected([]);
          setName("");
        }
        onOpenChange(next);
      }}
    >
      <DialogPopup data-create-channel="" className="sm:max-w-[440px]" showCloseButton={false}>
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
              disabled={busy}
              value={name}
              error={error}
              onChange={(event) => setName(event.currentTarget.value)}
            />
            {open && agents.length > 0 && (
              <details>
                <summary className="min-h-touch cursor-pointer py-3 text-sm text-ink">
                  Add agents{selected.length ? ` (${selected.length})` : ""}
                </summary>
                <ChannelAgentPicker agents={agents} selected={selected} disabled={busy}
                  onPick={(id) => setSelected((ids) => ids.includes(id)
                    ? ids.filter((item) => item !== id) : [...ids, id])} />
              </details>
            )}
          </DialogPanel>
          <DialogFooter variant="bare">
            <DialogClose render={<Button tone="ghost" disabled={busy} />}>Cancel</DialogClose>
            <Button tone="primary" type="submit" data-slot="dialog-action" disabled={blank || busy}>
              Create channel
            </Button>
          </DialogFooter>
        </form>
      </DialogPopup>
    </Dialog>
  );
}
