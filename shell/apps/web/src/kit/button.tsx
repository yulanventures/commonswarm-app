import type { ComponentProps } from "react";
import { Button as UpstreamButton } from "~/components/ui/button";
import { cn } from "~/lib/utils";

export type ButtonTone = "primary" | "secondary" | "ghost" | "quiet" | "danger";
export type ButtonSize = "xs" | "sm" | "md" | "lg";

type UpstreamProps = ComponentProps<typeof UpstreamButton>;

const TONE: Record<ButtonTone, { readonly variant: NonNullable<UpstreamProps["variant"]>; readonly className: string }> = {
  primary: {
    variant: "default",
    className: "[:hover,[data-pressed]]:bg-brand-ink [:hover,[data-pressed]]:border-brand-ink",
  },
  secondary: {
    variant: "secondary",
    className:
      "border-control-border text-ink-body [:hover,[data-pressed]]:border-border-strong [:hover,[data-pressed]]:bg-active [:active,[data-pressed]]:bg-active",
  },
  ghost: {
    variant: "ghost",
    className: "text-ink-secondary [:hover,[data-pressed]]:bg-subtle [:hover,[data-pressed]]:text-ink",
  },
  quiet: {
    variant: "ghost-muted",
    className: "[:hover,[data-pressed]]:bg-subtle [:hover,[data-pressed]]:text-ink-strong",
  },
  danger: {
    variant: "secondary",
    className:
      "border-approval-border bg-needs-you-surface text-needs-you-ink [:hover,[data-pressed]]:border-needs-you [:hover,[data-pressed]]:bg-needs-you-surface [:active,[data-pressed]]:bg-needs-you-surface",
  },
};

/** style.md button heights: 28 / 32 / 36 / 42. Phone widths keep a 44px target through the upstream hit area. */
const SIZE: Record<ButtonSize, string> = {
  xs: "h-btn-xs gap-1.5 rounded-row px-2.5 text-xs sm:h-btn-xs sm:text-xs",
  sm: "h-btn-sm gap-1.5 rounded-row px-3 text-row sm:h-btn-sm sm:text-row",
  md: "h-btn-md gap-2 rounded-control px-3.5 text-sm sm:h-btn-md sm:text-sm",
  lg: "h-btn-lg gap-2.5 rounded-control px-4 text-sm sm:h-btn-lg sm:text-sm",
};

const ICON_SIZE: Record<ButtonSize, string> = {
  xs: "size-btn-xs rounded-row p-0 sm:size-btn-xs",
  sm: "size-btn-sm rounded-row p-0 sm:size-btn-sm",
  md: "size-btn-md rounded-control p-0 sm:size-btn-md",
  lg: "size-btn-lg rounded-control p-0 sm:size-btn-lg",
};

export interface ButtonProps extends Omit<UpstreamProps, "variant" | "size"> {
  readonly tone?: ButtonTone;
  readonly size?: ButtonSize;
  /** Square button holding one icon. Give it an `aria-label`. */
  readonly iconOnly?: boolean;
  /** Stretch to the container width. */
  readonly block?: boolean;
}

/**
 * CommonSwarm button: the upstream button primitive with style.md tones and heights.
 * `data-tone` and `data-size` are set for tests and the token audit.
 */
export function Button({ tone = "secondary", size = "md", iconOnly = false, block = false, className, ...props }: ButtonProps) {
  const mapped = TONE[tone];
  return (
    <UpstreamButton
      variant={mapped.variant}
      data-tone={tone}
      data-size={size}
      className={cn(mapped.className, iconOnly ? ICON_SIZE[size] : SIZE[size], block && "w-full", className)}
      {...props}
    />
  );
}
