import type { ComponentProps } from "react";
import { cn } from "~/lib/utils";

/**
 * Card parts. Structure from the shadcn/ui card (MIT): each part pads itself on the inline
 * axis and the root owns block padding and gap, so any part can be left out. The `interactive`
 * and `selected` states and the whole-card hit area follow the beUI card (MIT).
 * Every value is a style.md token: raised fill, card border, 12px radius, 18/16 padding.
 */
export interface CardProps extends ComponentProps<"div"> {
  /** Hover feedback for a card that is one target. Stretch its control with `CARD_TARGET_CLASS`. */
  readonly interactive?: boolean;
  readonly selected?: boolean;
  readonly tone?: "default" | "approval";
}

/** Put on the one control that owns an interactive card so its hit area covers the card. */
export const CARD_TARGET_CLASS = "after:absolute after:inset-0 after:rounded-card";

export function Card({ className, interactive = false, selected = false, tone = "default", ...props }: CardProps) {
  return (
    <div
      data-slot="card"
      data-tone={tone}
      data-selected={selected || undefined}
      className={cn(
        "relative flex flex-col gap-3 rounded-card border py-pad-card-y text-sm text-ink-body",
        tone === "approval" ? "border-approval-border bg-approval-surface" : "border-card-border bg-raised",
        interactive && "transition-colors duration-(--cs-duration-fast) hover:border-border-strong hover:bg-elevated",
        selected && "border-brand-border bg-brand-surface",
        className,
      )}
      {...props}
    />
  );
}

export function CardHeader({ className, ...props }: ComponentProps<"div">) {
  return (
    <div
      data-slot="card-header"
      className={cn(
        "grid auto-rows-min items-start gap-1 px-pad-card-x has-data-[slot=card-action]:grid-cols-[1fr_auto]",
        className,
      )}
      {...props}
    />
  );
}

export function CardTitle({ className, ...props }: ComponentProps<"div">) {
  return <div data-slot="card-title" className={cn("font-semibold text-ink tracking-tight", className)} {...props} />;
}

export function CardMeta({ className, ...props }: ComponentProps<"div">) {
  return <div data-slot="card-meta" className={cn("text-xs text-ink-muted", className)} {...props} />;
}

export function CardAction({ className, ...props }: ComponentProps<"div">) {
  return (
    <div
      data-slot="card-action"
      className={cn("relative z-10 col-start-2 row-span-2 row-start-1 self-start justify-self-end", className)}
      {...props}
    />
  );
}

export function CardContent({ className, ...props }: ComponentProps<"div">) {
  return <div data-slot="card-content" className={cn("px-pad-card-x", className)} {...props} />;
}

export function CardFooter({ className, ...props }: ComponentProps<"div">) {
  return (
    <div data-slot="card-footer" className={cn("relative z-10 flex items-center gap-2 px-pad-card-x", className)} {...props} />
  );
}
