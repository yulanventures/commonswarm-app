type DesktopWindow = Window & {
  desktopBridge?: {
    getClientPlatform?(): string;
    getWindowFullscreenState?(): boolean;
    onWindowFullscreenStateChange?(listener: (fullscreen: boolean) => void): () => void;
  };
};

export function hasMacOSInset(): boolean {
  return typeof window !== "undefined" && (window as DesktopWindow).desktopBridge?.getClientPlatform?.() === "darwin";
}

export function installMacOSInset(): void {
  if (!hasMacOSInset()) return;
  const bridge = (window as DesktopWindow).desktopBridge;
  const root = document.documentElement;
  const syncFullscreen = (fullscreen: boolean) => {
    root.dataset.desktopFullscreen = String(fullscreen);
  };
  root.dataset.desktopChrome = "macos-inset";
  syncFullscreen(bridge?.getWindowFullscreenState?.() ?? false);
  bridge?.onWindowFullscreenStateChange?.(syncFullscreen);
}
