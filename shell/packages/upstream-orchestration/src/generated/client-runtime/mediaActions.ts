// GENERATED from byte-identical upstream mirror (packages/client-runtime/src/mediaActions.ts); do not hand-edit.
import { isWindowsAbsolutePath } from "../shared/path.ts";

// The file host can use a different path style from the client.
export function formatFilePathForClipboard(path: string, hostPath = path): string {
  return isWindowsAbsolutePath(hostPath) ? path.replaceAll("/", "\\") : path;
}

export type MediaActionId =
  | "copy-full-path"
  | "copy-relative-path"
  | "copy-url"
  | "open-file"
  | "save"
  | "save-to-library"
  | "copy-image";
