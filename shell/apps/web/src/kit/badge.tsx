import type { ComponentProps } from "react";
import type { AgentStatusIndicator } from "../../../../packages/runtime/src/index.ts";
import { Tooltip, TooltipPopup, TooltipTrigger } from "~/components/ui/tooltip";
import { cn } from "~/lib/utils";

export type CountTone = "neutral" | "needs-you" | "brand";

const COUNT_TONE: Record<CountTone, string> = {
  neutral: "bg-subtle text-ink-strong",
  "needs-you": "bg-needs-you text-on-needs-you",
  brand: "bg-brand text-on-brand",
};

/** Compact counter (unread, waiting). Renders nothing at zero. Caps at 99+. */
export function CountBadge({ count, tone = "neutral", label, className }: {
  readonly count: number;
  readonly tone?: CountTone;
  /** Screen-reader text, for example "3 unread". */
  readonly label?: string;
  readonly className?: string;
}) {
  if (count <= 0) return null;
  return (
    <span
      data-slot="count-badge"
      data-tone={tone}
      className={cn(
        "inline-flex h-[18px] min-w-[18px] shrink-0 items-center justify-center rounded-pill px-1.5 font-semibold text-2xs tabular-nums",
        COUNT_TONE[tone],
        className,
      )}
    >
      <span aria-hidden={label ? true : undefined}>{count > 99 ? "99+" : count}</span>
      {label ? <span className="sr-only">{label}</span> : null}
    </span>
  );
}

export type StatusTone = "working" | "needs-you" | "idle" | "brand";

const STATUS_TONE: Record<StatusTone, string> = {
  working: "bg-working-surface text-working-ink",
  "needs-you": "bg-needs-you-surface text-needs-you-ink",
  idle: "bg-subtle text-ink-secondary",
  brand: "bg-brand-surface text-brand-ink",
};

/** Status chip with a leading state dot. */
export function StatusPill({ tone = "idle", className, children, ...props }: ComponentProps<"span"> & { readonly tone?: StatusTone }) {
  return (
    <span
      data-slot="status-pill"
      data-tone={tone}
      className={cn(
        "inline-flex h-[22px] shrink-0 items-center gap-1.5 rounded-pill px-2 font-medium text-2xs",
        STATUS_TONE[tone],
        className,
      )}
      {...props}
    >
      <span data-slot="status-dot" data-tone={tone} />
      {children}
    </span>
  );
}

/** Live count beside a navigation row: a working dot and how many are working right now. */
export function LiveCount({ count, label }: { readonly count: number; readonly label: string }) {
  if (count <= 0) return null;
  return (
    <span data-slot="live-count" className="inline-flex shrink-0 items-center gap-1.5 pr-1 font-medium text-2xs text-working-ink tabular-nums">
      <span data-slot="status-dot" data-tone="working" />
      <span aria-hidden="true">{count}</span>
      <span className="sr-only">{label}</span>
    </span>
  );
}

/** Truthful 6px status mark (dot, ring, or diamond) matching Agents and upstream thread indicators. */
export function AgentStatusMark({ status }: { readonly status: Pick<AgentStatusIndicator, "tone" | "shape" | "pulse"> }) {
  return (
    <span
      data-slot="agent-status-mark"
      data-tone={status.tone}
      data-shape={status.shape}
      data-pulse={status.pulse ? "" : undefined}
      aria-hidden="true"
    />
  );
}

/**
 * Compact T3-Code-style inline agent status beside an agent's name in channels, threads, DMs,
 * and Waiting on you cards. Renders nothing for calm idle states so conversations stay quiet;
 * hovers/focuses reveal the full authoritative `classifySeatStatus` detail.
 */
export function AgentStatusInline({
  status,
  agentName,
  onClick,
  plain = false,
  className,
}: {
  readonly status: AgentStatusIndicator | null | undefined;
  readonly agentName?: string | null;
  readonly onClick?: (() => void) | null;
  /** Mark and label only, for a row whose own hover card already says the detail. */
  readonly plain?: boolean;
  readonly className?: string;
}) {
  if (!status || !status.inlineLabel) return null;
  if (plain) {
    return (
      <span data-slot="agent-status-inline" data-status={status.kind} data-tone={status.tone} className={className}>
        <AgentStatusMark status={status} />
        <span>{status.inlineLabel}</span>
        <span className="sr-only">{status.detail}</span>
      </span>
    );
  }
  const interactive = typeof onClick === "function";
  const cleanName = typeof agentName === "string" && agentName.trim().length > 0 ? agentName.trim() : null;
  const label = interactive
    ? cleanName
      ? `Open ${cleanName}'s live thread (${status.detail})`
      : `Open live thread (${status.detail})`
    : status.detail;
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          interactive ? (
            <button
              type="button"
              data-slot="agent-status-inline"
              data-interactive=""
              data-status={status.kind}
              data-tone={status.tone}
              aria-label={label}
              onClick={onClick}
              className={className}
            />
          ) : (
            <span
              data-slot="agent-status-inline"
              data-status={status.kind}
              data-tone={status.tone}
              tabIndex={0}
              aria-label={label}
              className={className}
            />
          )
        }
      >
        <AgentStatusMark status={status} />
        <span>{status.inlineLabel}</span>
      </TooltipTrigger>
      <TooltipPopup>{interactive ? `${status.detail} · Open thread` : status.detail}</TooltipPopup>
    </Tooltip>
  );
}
