import { CheckIcon, ChevronDownIcon, CrownIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { ChannelRecord, WorkspaceMemberRecord } from "../../../../packages/contracts/src/index.ts";
import {
  canManageChannelForViewer, channelLeadOptions, type ChannelLead, type WorkspaceController,
  type WorkspaceControllerState,
} from "../../../../packages/runtime/src/index.ts";
import { Button, Popover, PopoverPopup, PopoverTrigger } from "../kit/index.ts";

export function ChannelLeadControl({ channel, state, controller, viewerRole }: {
  channel: ChannelRecord;
  state: WorkspaceControllerState;
  controller: WorkspaceController;
  viewerRole?: WorkspaceMemberRecord["role"];
}) {
  const [open, setOpen] = useState(false);
  const [readState, setReadState] = useState<"loading" | "failed" | "ready">("loading");
  const [confirmedAgents, setConfirmedAgents] = useState<ReadonlySet<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const reading = useRef(0);
  const submitting = useRef(false);
  const { channelId } = channel;
  useEffect(() => {
    if (!channel.isGeneral) void controller.loadChannelAccess(channelId).catch(() => {});
  }, [controller, channelId, channel.isGeneral]);

  const admitted = state.channelMembersByChannel[channelId] ?? [];
  const editable = canManageChannelForViewer({
    channel, viewerUserId: state.activeAccount?.userId ?? null, viewerRole, roster: state.roster, channelMembers: admitted,
  });
  const options = channelLeadOptions(state.roster, state.members, admitted);
  const workspace = state.workspaces.find((item) => item.workspaceId === state.activeWorkspaceId);
  const workspaceLead = (channel.isGeneral ? state.roster : options.filter((seat) => seat.admitted))
    .find((agent) => agent.principalId === workspace?.workspaceLeadAgentPrincipalId);
  const stored = channel.leadMode === "agent" ? channel.leadAgentPrincipalId : null;
  const mode = channel.isGeneral ? "workspace" : channel.leadMode;
  const agent = stored ? state.roster.find((seat) => seat.principalId === stored) : workspaceLead;
  const label = mode === "none" ? "No lead" : mode && agent ? `Lead · ${agent.name}`
    : mode === "workspace" ? "Workspace lead" : "Channel lead";
  const chip = <>
    <CrownIcon className="size-3.5 shrink-0 sm:hidden" aria-hidden="true" />
    <span className="sr-only sm:not-sr-only sm:truncate">{label}</span>
  </>;
  if (!editable) return <span title={label} className="min-w-0 truncate text-xs text-ink-muted">{chip}</span>;

  async function changeOpen(next: boolean) {
    if (submitting.current) return;
    const seq = ++reading.current;
    setOpen(next);
    setError("");
    if (!next) return;
    setReadState("loading");
    try {
      const members = await controller.loadChannelAccess(channelId);
      if (seq === reading.current) {
        setConfirmedAgents(new Set(members.filter((member) => member.kind === "agent").map((member) => member.id)));
        setReadState("ready");
      }
    } catch {
      if (seq === reading.current) {
        setError("Could not load channel members.");
        setReadState("failed");
      }
    }
  }
  async function save(lead: ChannelLead) {
    if (submitting.current) return;
    submitting.current = true;
    setBusy(true);
    try {
      const result = await controller.setChannelLead(channelId, lead);
      if (result.ok) setOpen(false);
      else setError(result.message);
    } catch {
      setError("Could not save the channel lead.");
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }
  function option(title: string, lead: ChannelLead, selected: boolean, disabled = false) {
    return <Button key={lead.mode === "agent" ? lead.principalId : lead.mode} tone="quiet" size="sm"
      className="w-full justify-between" aria-pressed={selected} disabled={busy || disabled}
      onClick={() => void save(lead)}>
      <span className="truncate">{title}</span>{selected && <CheckIcon className="size-3.5 shrink-0" />}
    </Button>;
  }
  return <Popover open={open} onOpenChange={(next) => void changeOpen(next)}>
    <PopoverTrigger render={<Button size="xs" tone="quiet" className="min-w-0 shrink rounded-pill" aria-label={`Channel lead, ${label}`} />}>
      {chip}<ChevronDownIcon className="size-3 shrink-0" />
    </PopoverTrigger>
    <PopoverPopup width="sm" padding="compact" align="start" aria-label="Channel lead" touchBackdrop>
      {option(workspaceLead ? `Workspace lead (${workspaceLead.name})` : "Workspace lead", { mode: "workspace" }, mode === "workspace")}
      {stored && !options.some((seat) => seat.principalId === stored) &&
        option(agent?.name ?? "Unavailable agent", { mode: "agent", principalId: stored }, true, true)}
      {options.map((seat) => {
        const eligible = readState === "ready" && seat.admitted && confirmedAgents.has(seat.principalId);
        const name = readState === "ready" && !seat.admitted ? `${seat.name} · Not in channel` : seat.name;
        return option(name, { mode: "agent", principalId: seat.principalId }, stored === seat.principalId, !eligible);
      })}
      {option("No lead", { mode: "none" }, mode === "none")}
      {error && <p role="alert" className="px-3 py-2 text-xs text-needs-you-ink">{error}</p>}
    </PopoverPopup>
  </Popover>;
}
