import { CheckIcon, ChevronDownIcon } from "lucide-react";
import { useRef, useState } from "react";
import type { ChannelRecord, WorkspaceMemberRecord } from "../../../../packages/contracts/src/index.ts";
import {
  canManageChannelForViewer, channelLeadOptions, ownedAgentIdsForViewer, type ChannelLead,
  type WorkspaceControllerState,
} from "../../../../packages/runtime/src/index.ts";
import type { ChannelAccess } from "../company/channel-access.ts";
import { Button, Popover, PopoverPopup, PopoverTrigger } from "../kit/index.ts";

export function ChannelLeadControl({ channel, state, access, viewerRole }: {
  channel: ChannelRecord;
  state: WorkspaceControllerState;
  access: ChannelAccess;
  viewerRole: WorkspaceMemberRecord["role"] | undefined;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const submitting = useRef(false);
  const { channelId } = channel;
  const loaded = state.channelMembersLoaded[channelId];
  const admitted = state.channelMembersByChannel[channelId] ?? [];
  const editable = canManageChannelForViewer({
    channel, viewerUserId: state.activeAccount?.userId ?? null, viewerRole, roster: state.roster, channelMembers: admitted,
  });
  const options = channelLeadOptions(state.roster, state.members, admitted);
  const owned = ownedAgentIdsForViewer(state.roster, state.activeAccount?.userId ?? null);
  const workspace = state.workspaces.find((item) => item.workspaceId === state.activeWorkspaceId);
  const workspaceLead = options.find((seat) => (channel.isGeneral || seat.admitted) &&
    seat.principalId === workspace?.workspaceLeadAgentPrincipalId);
  const mode = channel.isGeneral ? "workspace" : channel.leadMode;
  const stored = mode === "agent" ? channel.leadAgentPrincipalId : null;
  const agent = mode === "workspace" ? workspaceLead : options.find((seat) => seat.admitted && seat.principalId === stored);
  const label = agent ? `Lead · ${agent.name}` : mode === "none" ? "No lead"
    : !mode || (!channel.isGeneral && !state.channelMembersLoaded[channelId]) ? "Channel lead"
    : mode === "workspace" && workspace?.workspaceLeadAgentPrincipalId === undefined ? "Workspace lead" : "No lead";
  const chip = <span className="truncate">{label}</span>;
  if (!editable) return <span data-channel-lead="" title={label} className="min-w-0 truncate text-xs text-ink-muted">{chip}</span>;

  async function save(lead: ChannelLead) {
    if (submitting.current) return;
    submitting.current = true;
    setBusy(true);
    try {
      const result = await access.setLead(channelId, lead);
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
      className="h-auto min-h-touch w-full justify-between py-2 sm:h-auto" aria-pressed={selected} disabled={busy || disabled}
      onClick={() => void save(lead)}>
      <span className="truncate">{title}</span>
      {selected && <CheckIcon className="size-3.5 shrink-0" />}
    </Button>;
  }
  return <Popover open={open} onOpenChange={(next) => {
    if (submitting.current) return;
    setError("");
    setOpen(next);
  }}>
    <PopoverTrigger render={<Button size="xs" tone="quiet" data-channel-lead="" className="min-w-0 shrink rounded-pill" aria-label={`Channel lead, ${label}`} />}>
      {chip}<ChevronDownIcon className="size-3 shrink-0" />
    </PopoverTrigger>
    <PopoverPopup data-channel-lead-options="" width="sm" padding="compact" align="start" aria-label="Channel lead" touchBackdrop>
      {(!workspace?.workspaceLeadAgentPrincipalId || owned.has(workspace.workspaceLeadAgentPrincipalId.toLowerCase())) &&
        option(workspaceLead ? `Workspace lead (${workspaceLead.name})` : "Workspace lead", { mode: "workspace" }, mode === "workspace")}
      {stored && !options.some((seat) => seat.principalId === stored) &&
        option("Unavailable agent", { mode: "agent", principalId: stored }, true, true)}
      {options.filter((seat) => owned.has(seat.principalId.toLowerCase())).map((seat) => {
        const eligible = loaded && seat.admitted;
        const name = loaded && !seat.admitted ? `${seat.name} · Not in channel` : seat.name;
        return option(name, { mode: "agent", principalId: seat.principalId }, stored === seat.principalId, !eligible);
      })}
      {option("No lead", { mode: "none" }, mode === "none")}
      {error && <p role="alert" className="px-3 py-2 text-xs text-needs-you-ink">{error}</p>}
    </PopoverPopup>
  </Popover>;
}
