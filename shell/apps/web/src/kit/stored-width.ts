import * as Schema from "effect/Schema";
import { getLocalStorageItem, setLocalStorageItem } from "~/hooks/useLocalStorage";

/** Upstream's pointer drag along one edge, the one its sidebar rail uses. */
export { useResizeDrag } from "~/hooks/useResizeDrag";

/**
 * Width the person last dragged a resizable panel to, or null.
 * The upstream sidebar writes this key when a drag ends but leaves restoring it to its caller.
 */
export function readStoredWidth(storageKey: string, bounds: { readonly minWidth: number; readonly maxWidth: number }): number | null {
  try {
    const stored = getLocalStorageItem(storageKey, Schema.Finite);
    if (stored === null || stored === undefined) return null;
    return Math.min(bounds.maxWidth, Math.max(bounds.minWidth, stored));
  } catch {
    return null;
  }
}

/** Keep a width the person chose. A width that cannot be kept still applies for this visit. */
export function storeWidth(storageKey: string, width: number): void {
  try {
    setLocalStorageItem(storageKey, width, Schema.Finite);
  } catch {
    // Storage full or blocked: nothing else to do.
  }
}
