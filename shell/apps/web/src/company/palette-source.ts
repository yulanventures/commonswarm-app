import { useLayoutEffect, useSyncExternalStore } from "react";
import type { WorkspaceController } from "../../../../packages/runtime/src/index.ts";

// The stock palette is mounted above the routed company layout.
const layouts = new Map<symbol, WorkspaceController>();
const listeners = new Set<() => void>();
const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
};
const emit = () => { for (const listener of listeners) listener(); };

export function readCompanyPaletteController(): WorkspaceController | null {
  return [...layouts.values()].at(-1) ?? null;
}

export function useCompanyPaletteRegistration(controller: WorkspaceController | null): void {
  useLayoutEffect(() => {
    if (!controller) return;
    const layout = Symbol();
    layouts.set(layout, controller);
    emit();
    return () => {
      layouts.delete(layout);
      emit();
    };
  }, [controller]);
}

export function useCompanyPaletteController(): WorkspaceController | null {
  return useSyncExternalStore(subscribe, readCompanyPaletteController, () => null);
}
