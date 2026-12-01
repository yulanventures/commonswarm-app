import type { ComponentProps } from "react";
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
