import { useEffect, useRef, useState } from "react";
import {
  Button, Dialog, DialogFooter, DialogHeader, DialogPanel, DialogPopup, DialogTitle, Input,
} from "../kit/index.ts";
import {
  agentChannels, channelLabel, channelQuestion, needsManagerRead, runChannelAction, type ChannelPicker,
  type AgentChannel, type AgentChannelAction,
} from "./agent-channels.ts";

export function AgentChannelPicker({ picker, onClose }: { picker: ChannelPicker; onClose: () => void }) {
  const { session } = picker;
  const { controller, label, principalId } = session;
  const [joining, setJoining] = useState(picker.joining);
  const [query, setQuery] = useState("");
  const [permissions, setPermissions] = useState<ReadonlyMap<string, boolean>>();
  const rows = agentChannels(controller.getState(), principalId, permissions);
  const [loading, setLoading] = useState(() => needsManagerRead(controller.getState()));
  const [selection, setSelection] = useState<{ action: "join" | "remove"; row: AgentChannel } | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const question = selection && channelQuestion(selection.action, selection.row, label);

  useEffect(() => {
    if (!loading || !session.isCurrent()) return;
    let active = true;
    void session.readPermissions().then((permissions) => {
      if (!active || !session.isCurrent()) return;
      setPermissions(permissions);
      setLoading(false);
    }, () => {
      if (!active || !session.isCurrent()) return;
      setError("Could not check channel permissions.");
      setLoading(false);
    });
    return () => { active = false; };
  }, [loading, session]);

  async function act(action: AgentChannelAction, row: AgentChannel, confirmed = false) {
    if (submitting.current) return;
    if (action !== "open" && !confirmed) {
      setError("");
      setSelection({ action, row });
      return;
    }
    submitting.current = true;
    setBusy(true);
    try {
      await runChannelAction(session, action, row, confirmed);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update channel access.");
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  const search = query.trim().replace(/^#/, "").toLowerCase();
  const matches = rows.filter((row) => (joining ? row.canJoin : row.joined) && row.slug.toLowerCase().includes(search));
  return (
    <Dialog open onOpenChange={(open) => { if (!open && !busy) onClose(); }}>
      <DialogPopup showCloseButton={false}>
        <DialogHeader>
          <DialogTitle>{question?.title ?? `${joining ? "Join channel" : "Channels"} · ${label}`}</DialogTitle>
        </DialogHeader>
        {(!question || question.detail || error) && <DialogPanel scrollFade={false}>
          {question ? question.detail && <p className="text-row text-ink-secondary">{question.detail}</p> : (
            <div className="flex flex-col gap-2">
              <Input type="search" autoFocus aria-label="Search channels" placeholder="Search channels"
                value={query} onChange={(event) => setQuery(event.currentTarget.value)} />
              {!loading && matches.map((row) => (
                <div key={row.id} className="flex min-w-0 items-center gap-2">
                  <Button tone="quiet" size="sm" className="min-w-0 flex-1 justify-start"
                    disabled={busy || (!joining && !row.canOpen)}
                    onClick={() => void act(joining ? "join" : "open", row)}>
                    <span className="truncate">{channelLabel(row)}{row.isPrivate ? " · Private" : ""}</span>
                  </Button>
                  {!joining && row.canRemove && (
                    <Button tone="quiet" size="sm" disabled={busy} aria-label={`Remove from #${row.slug}`}
                      onClick={() => void act("remove", row)}>Remove</Button>
                  )}
                </div>
              ))}
              {loading ? (
                <p role="status" className="text-row text-ink-muted">Checking channel access</p>
              ) : !matches.length && <p role="status" className="text-row text-ink-muted">No matching channels</p>}
            </div>
          )}
          {error && <p role="alert" className="pt-2 text-row text-danger-ink">{error}</p>}
        </DialogPanel>}
        <DialogFooter variant="bare">
          <Button tone="quiet" disabled={busy} onClick={onClose}>Cancel</Button>
          {question && selection ? (
            <Button tone={selection.action === "join" ? "primary" : "danger"} disabled={busy}
              onClick={() => void act(selection.action, selection.row, true)}>{question.button}</Button>
          ) : !loading && !joining && rows.some((row) => row.canJoin) ? (
            <Button tone="primary" disabled={busy} onClick={() => { setJoining(true); setQuery(""); }}>Join channel</Button>
          ) : null}
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
