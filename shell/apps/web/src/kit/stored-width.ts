import * as Schema from "effect/Schema";
import { getLocalStorageItem } from "~/hooks/useLocalStorage";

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
