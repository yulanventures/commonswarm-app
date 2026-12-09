import type { ComponentProps } from "react";

/** CommonSwarm canonical junction-C mark matching commonswarm.com (`Wordmark.astro`). */
export function SwarmMark({
  className,
  monochrome = false,
  ...props
}: ComponentProps<"svg"> & { readonly monochrome?: boolean }) {
  const mergedClassName = className ? `size-5 ${className}` : "size-5";
  return (
    <svg viewBox="0 0 32 32" fill="none" aria-hidden="true" className={mergedClassName} {...props}>
      <path d="M22.6 8.15a9.7 9.7 0 1 0 0 15.7" stroke="currentColor" strokeWidth="4.8" strokeLinecap="round" />
      <rect
        x="18.35"
        y="11.4"
        width="9.2"
        height="9.2"
        rx="2.35"
        fill={monochrome ? "currentColor" : "var(--cs-color-accent)"}
      />
    </svg>
  );
}
