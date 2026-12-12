import { useImperativeHandle, useRef, type ComponentProps } from "react";
import type { ScopedThreadRef, PreviewViewportSetting } from "@stock/contracts";
import { ServerBrowserSurface as Surface, type ServerBrowserHandle } from "~upstream/browser/ServerBrowserSurface";
import { openPreviewSession } from "~/components/preview/openPreviewSession";
import { toastManager } from "~/components/ui/toast";
import { useRightPanelStore } from "~/rightPanelStore";
import { previewEnvironment } from "~/state/preview";
import { useAtomCommand } from "~/state/use-atom-command";
import { openPreviewPopup } from "../lib/stock-stream";

export * from "~upstream/browser/ServerBrowserSurface";

// Navigation and viewport changes take the scoped RPC path. The input socket has neither privilege.
export function ServerBrowserSurface({ ref, ...props }: ComponentProps<typeof Surface>) {
  const surface = useRef<ServerBrowserHandle>(null);
  const open = useAtomCommand(previewEnvironment.open);
  const resize = useAtomCommand(previewEnvironment.resize);
  const { environmentId, threadId, tabId } = props;
  useImperativeHandle(ref, () => {
    const threadRef = { environmentId, threadId } as ScopedThreadRef;
    return {
      ...surface.current!,
      navigate(url: string) {
        void openPreviewSession({ openPreview: open, threadRef, url }).then((result) => {
          if (result._tag === "Success") useRightPanelStore.getState().openBrowser(threadRef, result.value.tabId);
        });
      },
      viewport(viewport: PreviewViewportSetting) {
        void resize({ environmentId, input: { threadId: threadRef.threadId, tabId, viewport } });
      },
      canvas: () => surface.current?.canvas() ?? null,
    };
  }, [environmentId, threadId, tabId, open, resize]);
  return <Surface {...props} ref={surface} onPopup={(handle) => {
    const id = toastManager.add({
      type: "info", title: "Page requested a new window",
      actionProps: { children: "Open externally", onClick: () => {
        toastManager.close(id);
        openPreviewPopup(handle);
      } },
    });
  }} />;
}
