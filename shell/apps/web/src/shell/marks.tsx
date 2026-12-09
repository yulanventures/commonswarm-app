import type { ComponentProps } from "react";
import { cn } from "../kit/index.ts";
import { SwarmMark } from "./swarm-mark.tsx";

export { SwarmMark };

/** The canonical mark on its dark tile with subtle hairline edge, sized for the workspace rail. */
export function SwarmTile({ className }: { readonly className?: string }) {
  return (
    <span
      data-slot="swarm-tile"
      className={cn(
        "inline-flex size-9 items-center justify-center rounded-panel border border-hairline bg-ground text-ink",
        className,
      )}
    >
      <SwarmMark className="size-[22px]" />
    </span>
  );
}

/** Top-left CommonSwarm brand lockup (compact obsidian tile + wordmark). */
export function AppBrand({ className }: { readonly className?: string }) {
  return (
    <span
      data-slot="app-brand"
      className={cn("inline-flex min-w-0 items-center gap-2 select-none", className)}
    >
      <SwarmTile className="size-6 shrink-0 rounded-row [&>svg]:size-4" />
      <span className="truncate font-semibold text-ink text-sm tracking-tight">CommonSwarm</span>
    </span>
  );
}

/** Provider marks for the sign-in buttons, single colour so they take the button's ink. */
export function GitHubMark({ className, ...props }: ComponentProps<"svg">) {
  return (
    <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true" className={cn("size-4", className)} {...props}>
      <path d="M8 .2a8 8 0 0 0-2.53 15.59c.4.07.55-.17.55-.38l-.01-1.49c-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.4 7.4 0 0 1 4 0c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48l-.01 2.2c0 .21.15.46.55.38A8.01 8.01 0 0 0 8 .2Z" />
    </svg>
  );
}

export function GoogleMark({ className, ...props }: ComponentProps<"svg">) {
  return (
    <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true" className={cn("size-4", className)} {...props}>
      <path d="M15.5 8.18c0-.52-.05-1.02-.13-1.5H8v2.84h4.2a3.6 3.6 0 0 1-1.56 2.36v1.96h2.52c1.48-1.36 2.34-3.37 2.34-5.66Z" />
      <path d="M8 15.8c2.1 0 3.87-.7 5.16-1.9l-2.52-1.96c-.7.47-1.6.75-2.64.75-2.03 0-3.75-1.37-4.36-3.21H1.03v2.02A7.8 7.8 0 0 0 8 15.8Z" opacity=".78" />
      <path d="M3.64 9.48a4.68 4.68 0 0 1 0-2.96V4.5H1.03a7.8 7.8 0 0 0 0 7l2.61-2.02Z" opacity=".56" />
      <path d="M8 3.3c1.14 0 2.17.4 2.98 1.16l2.23-2.23A7.8 7.8 0 0 0 1.03 4.5l2.61 2.02C4.25 4.68 5.97 3.3 8 3.3Z" opacity=".9" />
    </svg>
  );
}
