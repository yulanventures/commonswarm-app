import {
  createPreviewStreamClient as createClient, type PreviewStreamEvents, type PreviewStreamTarget,
} from "@stock/client-runtime/preview/server-browser-stream";

export * from "@stock/client-runtime/preview/server-browser-stream";

// Same parameter shape as upstream. Only the fenced handle reaches the owner port.
export function previewStreamDownloadUrl(target: Pick<PreviewStreamTarget, "access" | "threadId" | "tabId">, handle: string) {
  return target.access.httpBase + "/download/" + encodeURIComponent(handle);
}

// The pinned client builds download URLs inside its message listener as well as via its export.
export function createPreviewStreamClient(target: PreviewStreamTarget, events: PreviewStreamEvents) {
  const bounded = { ...target, maxWidth: Math.min(4096, target.maxWidth), maxHeight: Math.min(4096, target.maxHeight) };
  return createClient(bounded, {
    ...events,
    onDownload(download) {
      const handle = new URL(download.url).searchParams.get("id");
      if (handle) events.onDownload?.({ ...download, url: previewStreamDownloadUrl(target, handle) });
    },
  });
}
