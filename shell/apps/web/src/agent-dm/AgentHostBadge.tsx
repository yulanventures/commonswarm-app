import { ArrowRightLeftIcon, ChevronDownIcon, LaptopIcon, MonitorIcon } from "lucide-react";
import { useState } from "react";
import {
  Button,
  MiddleTruncate,
  Popover,
  PopoverPopup,
  PopoverTrigger,
  StatusPill,
} from "../kit/index.ts";
import type { AgentHostLocation } from "./thread-handoff-model.ts";

export interface AgentHostBadgeProps {
  readonly location: AgentHostLocation;
  readonly canMove?: boolean;
  readonly onMoveToAnotherComputer?: (() => void) | null;
  readonly onOpenPairing?: ((deviceId?: string) => void) | null;
  readonly compact?: boolean;
}

/**
 * Prominent host computer badge + mirrored Popover showing where an owned agent runs
 * and exposing the one-click "Move to another computer…" action strictly for owned agents.
 */
export function AgentHostBadge({
  location,
  canMove = false,
  onMoveToAnotherComputer = null,
  onOpenPairing = null,
  compact = false,
}: AgentHostBadgeProps) {
  const [open, setOpen] = useState(false);
  const showMoveAction = Boolean(location.ownedByViewer && canMove && onMoveToAnotherComputer);
  const showPairAction = Boolean(location.ownedByViewer && !canMove && onOpenPairing);
  const HostIcon = location.isLocalMac ? LaptopIcon : MonitorIcon;
  const presence = location.presence;

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger
        render={
          <button
            type="button"
            data-slot="agent-host-pill"
            data-agent-host-device-id={location.deviceId}
            data-online={location.online ? "true" : "false"}
            data-host-presence={presence.kind}
            aria-label={`Running on ${location.label} (${presence.label})`}
            className={
              compact
                ? "inline-flex max-w-44 min-w-0 cursor-pointer items-center gap-1.5 rounded-full border border-border/70 bg-muted/40 px-2 py-0.5 text-xs text-ink-secondary transition-colors hover:bg-muted/70 hover:text-ink"
                : "inline-flex max-w-56 min-w-0 cursor-pointer items-center gap-1.5 rounded-full border border-border/70 bg-muted/40 px-2.5 py-1 text-xs font-medium text-ink-secondary transition-colors hover:bg-muted/70 hover:text-ink"
            }
          />
        }
      >
        <span
          aria-hidden="true"
          data-slot="agent-host-pill-dot"
          className={
            presence.tone === "working"
              ? "size-1.5 shrink-0 rounded-full bg-working"
              : presence.tone === "needs-you"
                ? "size-1.5 shrink-0 rounded-full bg-needs-you"
                : "size-1.5 shrink-0 rounded-full bg-muted-foreground"
          }
        />
        <HostIcon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
        <span className="min-w-0 flex-1">
          <MiddleTruncate value={location.label} />
        </span>
        <ChevronDownIcon className="size-3 shrink-0 opacity-70" aria-hidden="true" />
      </PopoverTrigger>

      <PopoverPopup
        align="start"
        side="bottom"
        sideOffset={6}
        className="w-72 max-w-[calc(100vw-16px)] p-3"
        data-agent-host-popover=""
      >
        <div className="flex flex-col gap-2.5">
          <div className="flex items-start justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <HostIcon className="size-4 shrink-0 text-ink-muted" aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <div className="text-sm font-medium text-ink">
                  <MiddleTruncate value={location.label} />
                </div>
                {location.isLocalMac ? (
                  <div className="text-xs text-ink-muted">This Mac</div>
                ) : null}
              </div>
            </div>
            <StatusPill tone={presence.tone} data-host-presence={presence.kind}>
              {presence.label}
            </StatusPill>
          </div>

          {(presence.action === "pair" || presence.action === "verify") && onOpenPairing ? (
            <Button
              tone="primary"
              size="xs"
              type="button"
              className="w-full justify-center"
              data-agent-host-presence-action={presence.action}
              onClick={() => {
                setOpen(false);
                onOpenPairing(location.deviceId);
              }}
            >
              {presence.action === "pair" ? "Pair" : "Verify"}
            </Button>
          ) : null}

          {showMoveAction ? (
            <Button
              tone="secondary"
              size="xs"
              type="button"
              className="w-full justify-center"
              data-agent-host-move-trigger=""
              onClick={() => {
                setOpen(false);
                onMoveToAnotherComputer?.();
              }}
            >
              <ArrowRightLeftIcon className="size-3.5" aria-hidden="true" />
              Move to another computer…
            </Button>
          ) : showPairAction ? (
            <Button
              tone="quiet"
              size="xs"
              type="button"
              className="w-full justify-center"
              data-agent-host-pair-trigger=""
              onClick={() => {
                setOpen(false);
                onOpenPairing?.();
              }}
            >
              Pair another computer…
            </Button>
          ) : null}
        </div>
      </PopoverPopup>
    </Popover>
  );
}
