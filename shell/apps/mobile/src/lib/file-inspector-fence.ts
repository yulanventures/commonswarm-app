/**
 * View-fenced async file preview and download helpers for CommonSwarm Mobile.
 *
 * Ensures that switching accounts, switching workspaces, unmounting the inspector,
 * or selecting a different file/version immediately invalidates any in-flight
 * `loadAttachmentBlob` or `resolveAttachmentDownloadUrl` completion so stale file
 * bytes or signed URLs from a prior context can never render or open.
 */
import type {
  PinnedAccountContext,
  WorkspaceFileRecord,
} from "../../../../packages/contracts/src/index.ts";
import { classifyMobileFilePreview } from "../file-preview.ts";
import type { MobileAuthStateSnapshot } from "../mobile-host.ts";

export function buildMobileContextFenceKey(authState: MobileAuthStateSnapshot): string {
  return `${authState.activeAccount?.loginId ?? ""}:${authState.activeWorkspaceId ?? ""}:${authState.viewGeneration}`;
}

export interface FileInspectorFenceCheck {
  readonly pinned: PinnedAccountContext | null;
  readonly fenceKey: string;
  readonly seq: number;
  readonly fileId: string;
  readonly versionN: number | null;
  readonly getCurrentFenceKey: () => string;
  readonly getCurrentSeq: () => number;
  readonly getSelectedFileKey: () => string | null;
  readonly isMounted: () => boolean;
}

export function formatSelectedFileKey(fileId: string, versionN: number | null | undefined): string {
  return `${fileId.toLowerCase()}:${versionN ?? "latest"}`;
}

export function isFencedFileRequestCurrent(check: FileInspectorFenceCheck): boolean {
  if (!check.isMounted()) return false;
  if (!check.pinned || !check.pinned.isCurrent(check.pinned.workspaceId)) return false;
  if (check.getCurrentFenceKey() !== check.fenceKey) return false;
  if (check.getCurrentSeq() !== check.seq) return false;
  const expectedFileKey = formatSelectedFileKey(check.fileId, check.versionN);
  if (check.getSelectedFileKey() !== expectedFileKey) return false;
  return true;
}

export type FencedFilePreviewResult =
  | { readonly status: "stale" }
  | { readonly status: "skipped" }
  | { readonly status: "ready"; readonly text: string }
  | { readonly status: "handoff_required"; readonly message: string }
  | { readonly status: "error"; readonly message: string };

export async function loadFencedFilePreview(input: {
  readonly file: WorkspaceFileRecord;
  readonly fence: FileInspectorFenceCheck;
  readonly loadAttachmentBlob: (req: {
    readonly fileId: string;
    readonly versionN: number | null;
  }) => Promise<{ readonly blob: Blob }>;
  readonly maxInlineBytes?: number;
}): Promise<FencedFilePreviewResult> {
  const { file, fence, loadAttachmentBlob, maxInlineBytes = 256 * 1024 } = input;
  const decision = classifyMobileFilePreview({
    name: file.name,
    declaredMimeType: file.contentType,
  });
  if (decision.mode !== "inline-text" || file.sizeBytes > maxInlineBytes) {
    return { status: "skipped" };
  }
  if (!isFencedFileRequestCurrent(fence)) {
    return { status: "stale" };
  }
  try {
    const { blob } = await loadAttachmentBlob({
      fileId: file.fileId,
      versionN: file.currentVersion ?? null,
    });
    if (!isFencedFileRequestCurrent(fence)) {
      return { status: "stale" };
    }
    const bytes = new Uint8Array(await blob.arrayBuffer());
    if (!isFencedFileRequestCurrent(fence)) {
      return { status: "stale" };
    }
    const verified = classifyMobileFilePreview({
      name: file.name,
      declaredMimeType: file.contentType,
      bytes,
    });
    if (verified.mode !== "inline-text") {
      return { status: "handoff_required", message: "Content requires external handoff." };
    }
    return {
      status: "ready",
      text: new TextDecoder("utf-8", { fatal: false }).decode(bytes),
    };
  } catch (err) {
    if (!isFencedFileRequestCurrent(fence)) {
      return { status: "stale" };
    }
    return {
      status: "error",
      message: err instanceof Error ? err.message : "Could not load file preview.",
    };
  }
}

export type FencedFileDownloadResult =
  | { readonly status: "stale" }
  | { readonly status: "ready"; readonly url: string }
  | { readonly status: "unavailable"; readonly message: string }
  | { readonly status: "error"; readonly message: string };

export async function resolveFencedFileDownload(input: {
  readonly file: WorkspaceFileRecord;
  readonly fence: FileInspectorFenceCheck;
  readonly resolveAttachmentDownloadUrl: (req: {
    readonly fileId: string;
    readonly versionN: number | null;
  }) => Promise<{ readonly url: string } | null>;
}): Promise<FencedFileDownloadResult> {
  const { file, fence, resolveAttachmentDownloadUrl } = input;
  if (!isFencedFileRequestCurrent(fence)) {
    return { status: "stale" };
  }
  try {
    const resolved = file.downloadUrl
      ? file.downloadUrl
      : (
          await resolveAttachmentDownloadUrl({
            fileId: file.fileId,
            versionN: file.currentVersion ?? null,
          })
        )?.url ?? null;
    if (!isFencedFileRequestCurrent(fence)) {
      return { status: "stale" };
    }
    if (!resolved) {
      return { status: "unavailable", message: "Download link unavailable." };
    }
    return { status: "ready", url: resolved };
  } catch (err) {
    if (!isFencedFileRequestCurrent(fence)) {
      return { status: "stale" };
    }
    return {
      status: "error",
      message: err instanceof Error ? err.message : "Could not open file.",
    };
  }
}
