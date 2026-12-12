import { ArrowUpRightIcon } from "lucide-react";
import { createContext, useContext, useState } from "react";
import type { AgentSeatRecord } from "../../../../packages/contracts/src/index.ts";
import { Avatar, Button, Input, type AvatarStatus } from "../kit/index.ts";

// Keep thread metadata and device identifiers out of the channel UI.
export type ChannelAgentResolver = (id: string) => {
  tone: AvatarStatus | null;
  host: string | null;
  openThread: (() => void) | null;
};
const ChannelAgentContext = createContext<ChannelAgentResolver | null>(null);
export const ChannelAgentProvider = ChannelAgentContext.Provider;

export function ChannelAgentIdentity({ id, name, admitted = false }: {
  id: string;
  name: string;
  admitted?: boolean;
}) {
  const info = useContext(ChannelAgentContext)?.(id);
  const availability = info?.tone === "working" ? "Working" : info?.tone === "ready" ? "Available"
    : info?.tone === "offline" ? "Offline" : info?.tone === "needs-you" ? "Needs attention" : null;
  const identity = <>
    <Avatar id={id} name={name} size="sm" shape="tile" cutout="raised" status={info?.tone ?? null} />
    <span data-slot="channel-access-name">{name}</span>
    {availability && <span className="sr-only">{availability}</span>}
    {info?.host && <span className="max-w-[40%] truncate text-xs text-ink-muted">{info.host}</span>}
  </>;
  return admitted && info?.openThread ? (
    <button type="button" data-slot="channel-access-person" aria-label={`Open ${name} thread`}
      className="rounded-row hover:bg-subtle" onClick={info.openThread}>
      {identity}
      <ArrowUpRightIcon className="size-4 shrink-0 text-ink-muted" aria-hidden="true" />
    </button>
  ) : <div data-slot="channel-access-person">{identity}</div>;
}

export function ChannelAgentPicker({ agents, selected, onPick, disabled }: {
  agents: readonly Pick<AgentSeatRecord, "principalId" | "name">[];
  selected?: readonly string[];
  onPick: (id: string) => void;
  disabled: boolean;
}) {
  const [query, setQuery] = useState("");
  const term = query.trim().toLowerCase();
  const matches = agents.filter((agent) => agent.name.toLowerCase().includes(term));
  return <>
    <Input type="search" aria-label="Search agents" placeholder="Search agents" value={query}
      onChange={(event) => setQuery(event.currentTarget.value)}
      onKeyDown={(event) => {
        if (event.key === "Enter") event.preventDefault();
      }} />
    <ul data-slot="channel-access-rows" aria-label="Available agents">
      {matches.map(({ principalId, name }) => {
        const picked = selected?.includes(principalId);
        const action = picked ? "Remove" : "Add";
        return (
          <li key={principalId} data-slot="channel-access-row" data-member-kind="agent">
            <ChannelAgentIdentity id={principalId} name={name} />
            <Button tone={picked ? "quiet" : "secondary"} size="xs" type="button"
              disabled={disabled || (!picked && selected?.length === 100)}
              aria-label={`${action} ${name}`} data-channel-agent-admit={principalId}
              onClick={() => onPick(principalId)}>
              {action}
            </Button>
          </li>
        );
      })}
    </ul>
    {!matches.length && <div data-slot="channel-pane-empty">No matching agents</div>}
  </>;
}
