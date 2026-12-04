import type { ComponentProps } from "react";
import { Button as UpstreamButton } from "~/components/ui/button";
import { cn } from "~/lib/utils";

export type ButtonTone = "primary" | "sky" | "secondary" | "dashed" | "ghost" | "quiet" | "danger";
export type ButtonSize = "xs" | "sm" | "md" | "lg";

type UpstreamProps = ComponentProps<typeof UpstreamButton>;

const TONE: Record<ButtonTone, { readonly variant: NonNullable<UpstreamProps["variant"]>; readonly className: string }> = {
  primary: {
    variant: "default",
    className: "",
  },
  sky: {
    variant: "secondary",
    className:
      "border-sky bg-sky text-on-sky [:hover]:bg-sky-hover [:hover]:border-sky-hover [:active,[data-pressed]]:bg-sky-pressed [:active,[data-pressed]]:border-sky-pressed",
  },
  secondary: {
    variant: "secondary",
    className:
      "border-control-border text-ink-body [:hover,[data-pressed]]:border-border-strong [:hover,[data-pressed]]:bg-active [:active,[data-pressed]]:bg-active",
  },
  dashed: {
    variant: "ghost",
    className: "text-ink-secondary",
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
      "border-danger-border bg-danger-surface text-danger-ink [:hover,[data-pressed]]:border-danger [:hover,[data-pressed]]:bg-danger-surface [:active,[data-pressed]]:bg-danger-surface",
  },
};

/** style.md button heights: 28 / 32 / 36 / 42. Pill radius per APP-UI-SPEC; dashed utility uses 12px radius. */
const SIZE: Record<ButtonSize, string> = {
  xs: "h-btn-xs gap-1.5 rounded-pill px-3 text-xs sm:h-btn-xs sm:text-xs",
  sm: "h-btn-sm gap-1.5 rounded-pill px-3.5 text-row sm:h-btn-sm sm:text-row",
  md: "h-btn-md gap-2 rounded-pill px-4 text-sm sm:h-btn-md sm:text-sm",
  lg: "h-btn-lg gap-2.5 rounded-pill px-5 text-sm sm:h-btn-lg sm:text-sm",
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
  /** Optional embedded keyboard hint chip (`↵`, `Esc`, `⌘K`), only when the key is wired. */
  readonly keycap?: string;
}

/**
 * CommonSwarm button: the upstream button primitive with unified APP-UI-SPEC tones (obsidian
 * primary pill, porcelain secondary pill, dashed 12px utility rect) and optional embedded keycap.
 * `data-tone` and `data-size` are set for tests and the token audit.
 */
export function Button({ tone = "secondary", size = "md", iconOnly = false, block = false, keycap, className, children, ...props }: ButtonProps) {
  const mapped = TONE[tone];
  return (
    <UpstreamButton
      variant={mapped.variant}
      data-tone={tone}
      data-size={size}
      className={cn(mapped.className, iconOnly ? ICON_SIZE[size] : SIZE[size], block && "w-full", className)}
      {...props}
    >
      {children}
      {keycap ? (
        <kbd data-slot="keycap" className="app-keycap" aria-hidden="true">
          {keycap}
        </kbd>
      ) : null}
    </UpstreamButton>
  );
}
