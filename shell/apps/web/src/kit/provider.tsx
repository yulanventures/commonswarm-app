import { CSPProvider } from "@base-ui/react/csp-provider";
import type { ReactNode } from "react";

/**
 * Root wrapper for every kit surface.
 *
 * The shell ships `style-src 'self'`, so the primitives library must not inject `<style>`
 * elements at runtime. The two rules it would have injected are in `styles/theme.css`.
 */
export function KitProvider({ children }: { readonly children: ReactNode }) {
  return <CSPProvider disableStyleElements>{children}</CSPProvider>;
}
