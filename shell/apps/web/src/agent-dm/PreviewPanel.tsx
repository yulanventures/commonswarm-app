import { GlobeIcon, RefreshCwIcon, XIcon } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Button, Input, describePreviewError } from "../kit/index.ts";
import type { DesktopAuthoritativeClaim, DesktopIpcResult } from "../desktop-bridge.ts";

export interface PreviewPanelTabItem {
  readonly tabId: string;
  readonly threadId: string;
  readonly url: string;
  readonly origin: string;
  readonly targetClass: "public_https" | "loopback_dev";
  readonly title: string;
  readonly status: "loading" | "ready" | "error";
  readonly errorMessage: string | null;
}

export interface DesktopPreviewBridgePort {
  previewListTabs(input: {
    context: DesktopAuthoritativeClaim;
    threadId?: string;
  }): Promise<DesktopIpcResult<{ readonly tabs: readonly PreviewPanelTabItem[] }>>;
  previewOpenTab(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
    url: string;
  }): Promise<DesktopIpcResult<{ readonly tab: PreviewPanelTabItem }>>;
  previewNavigateTab(input: {
    context: DesktopAuthoritativeClaim;
    tabId: string;
    url: string;
  }): Promise<DesktopIpcResult<{ readonly tab: PreviewPanelTabItem }>>;
  previewReloadTab(input: {
    context: DesktopAuthoritativeClaim;
    tabId: string;
  }): Promise<DesktopIpcResult<{ readonly tab: PreviewPanelTabItem }>>;
  previewCloseTab(input: {
    context: DesktopAuthoritativeClaim;
    tabId: string;
  }): Promise<DesktopIpcResult<{ readonly closed: boolean }>>;
  previewCloseThread(input: {
    context: DesktopAuthoritativeClaim;
    threadId: string;
  }): Promise<DesktopIpcResult<{ readonly closedCount: number }>>;
}

export interface PreviewPanelProps {
  readonly threadId: string;
  readonly context: DesktopAuthoritativeClaim;
  readonly bridge: DesktopPreviewBridgePort;
}

/**
 * Hardened Desktop Preview panel surface backed exclusively by main-process
 * `DesktopPreviewManager` (isolated Electron guest WebContentsView, zero renderer iframes
 * with same-origin access, automatic teardown on thread/workspace/account switch).
 */
export function PreviewPanel({ threadId, context, bridge }: PreviewPanelProps) {
  const [tabs, setTabs] = useState<readonly PreviewPanelTabItem[]>([]);
  const [activeTabId, setActiveTabId] = useState<string | null>(null);
  const [urlInput, setUrlInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const activeTab = tabs.find((t) => t.tabId === activeTabId) ?? tabs[0] ?? null;
  const bridgeRef = useRef(bridge);
  bridgeRef.current = bridge;
  const contextRef = useRef(context);
  contextRef.current = context;

  const refresh = useCallback(async () => {
    const res = await bridgeRef.current.previewListTabs({ context: contextRef.current, threadId });
    if (res.ok) {
      setTabs(res.data.tabs);
      setActiveTabId((prev) => {
        if (prev && res.data.tabs.some((t) => t.tabId === prev)) return prev;
        const first = res.data.tabs[0] ?? null;
        if (first) setUrlInput(first.url);
        return first ? first.tabId : null;
      });
    }
  }, [threadId]);

  useEffect(() => {
    const scopeContext: DesktopAuthoritativeClaim = {
      loginId: context.loginId,
      workspaceId: context.workspaceId,
      viewGeneration: context.viewGeneration,
    };
    void refresh();
    return () => {
      void bridgeRef.current.previewCloseThread({ context: scopeContext, threadId }).catch(() => {});
    };
  }, [threadId, context.loginId, context.workspaceId, context.viewGeneration, refresh]);

  const handleSubmit = async (ev: FormEvent) => {
    ev.preventDefault();
    const targetUrl = urlInput.trim();
    if (!targetUrl || busy) return;
    setBusy(true);
    setError(null);
    try {
      const res = activeTab
        ? await bridge.previewNavigateTab({ context, tabId: activeTab.tabId, url: targetUrl })
        : await bridge.previewOpenTab({ context, threadId, url: targetUrl });
      if (!res.ok) {
        setError(describePreviewError(res.error.message));
        return;
      }
      const tab = res.data.tab;
      setTabs((prev) => {
        const exists = prev.some((t) => t.tabId === tab.tabId);
        return exists ? prev.map((t) => (t.tabId === tab.tabId ? tab : t)) : [...prev, tab];
      });
      setActiveTabId(tab.tabId);
      setUrlInput(tab.url);
    } finally {
      setBusy(false);
    }
  };

  const handleReload = async () => {
    if (!activeTab || busy) return;
    setBusy(true);
    setError(null);
    try {
      const res = await bridge.previewReloadTab({ context, tabId: activeTab.tabId });
      if (!res.ok) setError(res.error.message);
    } finally {
      setBusy(false);
    }
  };

  const handleClose = async (tabId: string) => {
    setBusy(true);
    setError(null);
    try {
      await bridge.previewCloseTab({ context, tabId });
      setTabs((prev) => prev.filter((t) => t.tabId !== tabId));
      if (activeTabId === tabId) {
        setActiveTabId(null);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <section data-slot="desktop-preview-panel" className="flex flex-col gap-2">
      <form onSubmit={handleSubmit} className="flex items-center gap-1.5">
        <Input
          type="url"
          value={urlInput}
          onChange={(ev) => setUrlInput(ev.target.value)}
          placeholder="https://... or http://127.0.0.1:3000"
          aria-label="Preview URL"
        />
        <Button type="submit" size="xs" disabled={busy || !urlInput.trim()}>
          {activeTab ? "Go" : "Open"}
        </Button>
        {activeTab ? (
          <Button type="button" size="xs" iconOnly tone="ghost" aria-label="Reload preview" onClick={handleReload} disabled={busy}>
            <RefreshCwIcon className="size-3.5" />
          </Button>
        ) : null}
      </form>
      {error ? (
        <div data-slot="desktop-preview-error" role="alert" className="text-xs text-destructive">
          {error}
        </div>
      ) : null}
      {tabs.length > 0 ? (
        <div data-slot="desktop-preview-tabs" className="flex flex-wrap gap-1">
          {tabs.map((tab) => (
            <div key={tab.tabId} data-slot="desktop-preview-tab" className="inline-flex items-center gap-1 text-xs">
              <Button
                type="button"
                size="xs"
                tone={tab.tabId === activeTab?.tabId ? "secondary" : "ghost"}
                onClick={() => {
                  setActiveTabId(tab.tabId);
                  setUrlInput(tab.url);
                }}
              >
                <GlobeIcon className="size-3" />
                <span>{tab.title}</span>
              </Button>
              <Button
                type="button"
                size="xs"
                iconOnly
                tone="ghost"
                aria-label={`Close ${tab.title}`}
                onClick={() => void handleClose(tab.tabId)}
              >
                <XIcon className="size-3" />
              </Button>
            </div>
          ))}
        </div>
      ) : null}
    </section>
  );
}
