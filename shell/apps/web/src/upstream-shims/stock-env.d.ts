declare const __COMMONSWARM_APP_VERSION__: string;

interface Window {
  desktopBridge?: import("@stock/contracts").DesktopBridge;
  t3dev?: {
    readonly replayScenarios: () => ReadonlyArray<string>;
    readonly replay: (scenario?: string) => Promise<import("@stock/contracts").ThreadId>;
  };
}
