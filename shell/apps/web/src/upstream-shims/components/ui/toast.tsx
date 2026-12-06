/**
 * CommonSwarm minimal stand-in for upstream `components/ui/toast.tsx`.
 * Keeps mirrored copy-error notifications non-blocking without pulling in an external toast runtime.
 */
export interface AnchoredToastOptions {
  readonly type?: "error" | "success" | "info" | "warning";
  readonly positionerProps?: { readonly anchor?: HTMLElement | null };
  readonly title?: string;
  readonly description?: string;
}

export const anchoredToastManager = {
  add(options: AnchoredToastOptions): void {
    if (options.type === "error" && typeof console !== "undefined") {
      console.warn("[commonswarm]", options.title ?? "Notice", options.description ?? "");
    }
  },
};

export const toastManager = anchoredToastManager;
