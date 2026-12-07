/**
 * Browser-safe macOS integrated desktop window chrome state (`hiddenInset` titlebar +
 * fullscreen inset collapse) for CommonSwarm Desktop.
 *
 * - Zero `node:*` or Electron imports.
 * - Inactive on regular web browsers (`/app`) and non-macOS platforms so web layouts
 *   remain 100% unchanged.
 */
import { useEffect, useState } from "react";

export interface DesktopWindowChromeSnapshot {
  readonly platform: string;
  readonly titleBarStyle: "hiddenInset" | "default";
  readonly isFullScreen: boolean;
}

export interface DesktopChromeState {
  readonly active: boolean;
  readonly isFullScreen: boolean;
}

interface DesktopChromeIpcResult {
  readonly ok: boolean;
  readonly data?: DesktopWindowChromeSnapshot;
}

export interface DesktopChromeBridgeLike {
  getWindowChrome?(): Promise<DesktopChromeIpcResult>;
  onWindowChromeChanged?(listener: (state: DesktopWindowChromeSnapshot) => void): () => void;
}

export const MACOS_INSET_CHROME_ATTR = "macos-inset";

export function detectDesktopChromeBridge(
  win: unknown = typeof window !== "undefined" ? window : undefined,
): DesktopChromeBridgeLike | null {
  if (!win || typeof win !== "object") return null;
  const candidate = (win as Record<string, unknown>).commonswarmDesktop;
  if (!candidate || typeof candidate !== "object") return null;
  const bridge = candidate as Record<string, unknown>;
  if (typeof bridge.getWindowChrome !== "function") return null;
  return candidate as DesktopChromeBridgeLike;
}

function isMacUserAgent(nav: unknown = typeof navigator !== "undefined" ? navigator : undefined): boolean {
  if (!nav || typeof nav !== "object") return false;
  const record = nav as { platform?: unknown; userAgent?: unknown };
  if (typeof record.platform === "string" && /mac/i.test(record.platform)) return true;
  if (typeof record.userAgent === "string" && /macintosh|mac os x/i.test(record.userAgent)) return true;
  return false;
}

export function resolveDesktopChromeFromSnapshot(
  snapshot: DesktopWindowChromeSnapshot | null | undefined,
): DesktopChromeState {
  if (!snapshot || snapshot.platform !== "darwin" || snapshot.titleBarStyle !== "hiddenInset") {
    return Object.freeze({ active: false, isFullScreen: false });
  }
  return Object.freeze({
    active: true,
    isFullScreen: snapshot.isFullScreen === true,
  });
}

export function resolveInitialDesktopChrome(options: {
  readonly win?: unknown;
  readonly nav?: unknown;
  readonly doc?: { readonly documentElement?: { getAttribute?(name: string): string | null } } | null;
} = {}): DesktopChromeState {
  const doc = options.doc !== undefined ? options.doc : typeof document !== "undefined" ? document : null;
  const attr = doc?.documentElement?.getAttribute?.("data-desktop-chrome");
  if (attr === MACOS_INSET_CHROME_ATTR) {
    const fsAttr = doc?.documentElement?.getAttribute?.("data-desktop-fullscreen");
    return Object.freeze({ active: true, isFullScreen: fsAttr === "true" });
  }
  const bridge = detectDesktopChromeBridge(options.win);
  if (bridge && isMacUserAgent(options.nav)) {
    return Object.freeze({ active: true, isFullScreen: false });
  }
  return Object.freeze({ active: false, isFullScreen: false });
}

export function applyDesktopChromeAttributes(
  chrome: DesktopChromeState,
  root: {
    setAttribute(name: string, value: string): void;
    removeAttribute(name: string): void;
  } | null = typeof document !== "undefined" ? document.documentElement : null,
): void {
  if (!root) return;
  if (chrome.active) {
    root.setAttribute("data-desktop-chrome", MACOS_INSET_CHROME_ATTR);
    root.setAttribute("data-desktop-fullscreen", chrome.isFullScreen ? "true" : "false");
  } else {
    root.removeAttribute("data-desktop-chrome");
    root.removeAttribute("data-desktop-fullscreen");
  }
}

export function useDesktopChrome(): DesktopChromeState {
  const [chrome, setChrome] = useState<DesktopChromeState>(() => resolveInitialDesktopChrome());

  useEffect(() => {
    applyDesktopChromeAttributes(chrome);
  }, [chrome]);

  useEffect(() => {
    const bridge = detectDesktopChromeBridge();
    if (!bridge) return;
    let cancelled = false;

    const applySnapshot = (snapshot: DesktopWindowChromeSnapshot | null | undefined) => {
      if (cancelled) return;
      const next = resolveDesktopChromeFromSnapshot(snapshot);
      setChrome((prev) =>
        prev.active === next.active && prev.isFullScreen === next.isFullScreen ? prev : next,
      );
    };

    void bridge
      .getWindowChrome?.()
      .then((res) => {
        if (res && res.ok && res.data) {
          applySnapshot(res.data);
        }
      })
      .catch(() => {});

    const unsubscribe = bridge.onWindowChromeChanged?.((snapshot) => {
      applySnapshot(snapshot);
    });

    return () => {
      cancelled = true;
      unsubscribe?.();
    };
  }, []);

  return chrome;
}
